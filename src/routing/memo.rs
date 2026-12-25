use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use crate::storage::{AccessIndex, RouteRecords};

/// REQ-0095: ネガティブキャッシュに保持する件数の既定の上限。
pub const DEFAULT_NEGATIVE_CACHE_MAX_ENTRIES: usize = 10_000;

/// リポジトリ参照と、その参照を解決した上流レジストリの対応の記録。
///
/// `Router` が依存するインターフェース。再起動後も保持する実装（REQ-0106）は
/// [`InMemoryRoutingMemo::persistent`]。
///
/// `generation` は設定順序（指紋）が変わるたびに進む世代番号。同じメモを
/// 複数の `Router` で共有する場合、設定の再読み込みで新しい `Router` が
/// 作られた後も、まだ探索を続けていた古い `Router` が `put` を呼び出せる
/// （`resolve` の `await` 中に再読み込みが起きうるため）。古い `Router` は
/// 自身が生成された時点の世代を渡すので、実装はそれが現在の世代と一致する
/// 場合だけ書き込みを反映し、古い順序の結果が再読み込み後のメモへ書き戻る
/// のを防ぐ。
pub trait RoutingMemoStore: Send + Sync {
    /// 記録された上流レジストリの識別子を返す。
    fn get(&self, repository: &str) -> Option<String>;
    /// 解決結果を記録する（REQ-0003）。`generation` が現在の世代と一致しない
    /// 場合、書き込みは無視される。
    fn put(&self, repository: &str, upstream_id: &str, generation: u64);
    /// 1件の記録を破棄する（REQ-0056）。
    fn discard(&self, repository: &str);
    /// 設定順序の指紋を有効化する（REQ-0058）。記録済みの指紋と異なれば、
    /// 記録を消去して世代を1つ進める。呼び出し元（`Router::new`）が以降の
    /// `put` に使う世代を返す。
    ///
    /// 指紋の比較・消去・世代の採番を1回の呼び出しに閉じ込めているのは、
    /// これらを別々の呼び出しに分けると、異なる設定順序で `Router::new` が
    /// 並行に呼ばれた際に、両方が同じ世代を採番してしまいうるため
    /// （それぞれの指紋比較が互いの消去より前に行われた場合）。
    fn activate_order(&self, fingerprint: &str) -> u64;

    /// 全上流でリポジトリ参照が不存在だった記録を、`expires_at` を有効期限
    /// として残す（REQ-0004）。`Router` は `RoutingError::NotFoundOnAnyUpstream`
    /// を確定できた場合にのみ呼び出す。`generation` が現在の世代と一致しない
    /// 場合、`put` 同様に書き込みは無視される（CodeRabbit レビュー指摘:
    /// 設定順序の変更中に探索を続けていた古い `Router` が、新しい設定の下で
    /// 存在するはずのリポジトリを誤って不存在として記録してしまうのを防ぐ）。
    fn put_negative(&self, repository: &str, expires_at: tokio::time::Instant, generation: u64);
    /// `repository` の不存在記録が `now` の時点でまだ有効期限内であれば
    /// `true` を返す。有効期限を過ぎた記録は破棄する。
    fn is_negative_cached(&self, repository: &str, now: tokio::time::Instant) -> bool;
}

/// 記録された上流と、その記録の版。整理（REQ-0082）が、判定の後に記録し直された
/// ものを消さないために使う。
struct Recorded {
    upstream_id: String,
    version: u64,
}

/// 不存在の記録（REQ-0004）。件数を `limit` 以下に保ち、超える時は記録の古いものから
/// 捨てる（REQ-0095）。順序は記録の連番で引くので、上限に達していても、追加と削除は
/// 件数の対数の時間で済む。
struct NegativeCache {
    limit: usize,
    next: u64,
    /// リポジトリ参照 → 有効期限と連番。
    entries: HashMap<String, (tokio::time::Instant, u64)>,
    /// 連番 → リポジトリ参照（`entries` と同じ件数）。
    order: BTreeMap<u64, String>,
}

impl Default for NegativeCache {
    fn default() -> Self {
        Self {
            limit: DEFAULT_NEGATIVE_CACHE_MAX_ENTRIES,
            next: 0,
            entries: HashMap::new(),
            order: BTreeMap::new(),
        }
    }
}

impl NegativeCache {
    fn insert(&mut self, repository: String, expires_at: tokio::time::Instant) {
        let seq = self.next;
        self.next += 1;
        if let Some((_, old)) = self.entries.insert(repository.clone(), (expires_at, seq)) {
            self.order.remove(&old);
        }
        self.order.insert(seq, repository);
        self.trim();
    }

    fn trim(&mut self) {
        while self.entries.len() > self.limit {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }

    fn contains(&mut self, repository: &str, now: tokio::time::Instant) -> bool {
        match self.entries.get(repository) {
            Some((expires_at, _)) if *expires_at > now => true,
            Some(&(_, seq)) => {
                self.entries.remove(repository);
                self.order.remove(&seq);
                false
            }
            None => false,
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

#[derive(Default)]
struct Inner {
    entries: HashMap<String, Recorded>,
    /// 記録の版を採る連番。設定順序の変更で記録を消しても戻さない（消した記録と
    /// 同じ版が、後から記録し直した別の記録に付かないように）。
    next_version: u64,
    negative: NegativeCache,
    order_fingerprint: Option<String>,
    generation: u64,
}

/// `RoutingMemoStore` のインメモリ実装。
///
/// [`InMemoryRoutingMemo::persistent`] で作ると、記録の追加・破棄と設定順序の
/// 指紋を `index.redb` へも反映する（REQ-0106）。反映は索引の主記憶上の
/// 変更に積むだけで、redb への書き込み（fsync）は索引の定期の書き出しが
/// 行う。応答の経路で書き込みを待たないため。負の記録（REQ-0004）は保持しない。
#[derive(Default)]
pub struct InMemoryRoutingMemo {
    inner: Mutex<Inner>,
    persist: Option<Arc<AccessIndex>>,
}

impl InMemoryRoutingMemo {
    /// `index` に保持された記録を読み込んで始める（REQ-0106）。読み込めなければ
    /// 空から始める（設定順序の指紋も無いため、最初の `activate_order` が
    /// 永続側も作り直す）。
    pub fn persistent(index: Arc<AccessIndex>) -> Self {
        let mut inner = Inner::default();
        match index.load_routing() {
            Ok(stored) => {
                for (repository, upstream_id) in stored.entries {
                    let version = inner.next_version;
                    inner.next_version += 1;
                    inner.entries.insert(
                        repository,
                        Recorded {
                            upstream_id,
                            version,
                        },
                    );
                }
                inner.order_fingerprint = stored.fingerprint;
            }
            Err(err) => {
                tracing::warn!(%err, "ルーティングメモを読み込めませんでした。空から始めます");
            }
        }
        Self {
            inner: Mutex::new(inner),
            persist: Some(index),
        }
    }
}

impl InMemoryRoutingMemo {
    /// REQ-0095: ネガティブキャッシュの件数の上限を変える。
    pub fn set_negative_limit(&self, limit: usize) {
        let mut inner = self.inner.lock().unwrap();
        inner.negative.limit = limit;
        inner.negative.trim();
    }
}

/// REQ-0082: 保存内容が残っていないリポジトリ参照の記録を、定期メンテナンスが整理する。
impl RouteRecords for InMemoryRoutingMemo {
    fn routes(&self) -> Vec<(String, u64)> {
        self.inner
            .lock()
            .unwrap()
            .entries
            .iter()
            .map(|(repository, recorded)| (repository.clone(), recorded.version))
            .collect()
    }

    fn remove_route_if_unchanged(&self, repository: &str, version: u64) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if inner
            .entries
            .get(repository)
            .is_none_or(|recorded| recorded.version != version)
        {
            return false;
        }
        inner.entries.remove(repository);
        if let Some(index) = &self.persist {
            index.forget_route(repository);
        }
        true
    }
}

impl RoutingMemoStore for InMemoryRoutingMemo {
    fn get(&self, repository: &str) -> Option<String> {
        self.inner
            .lock()
            .unwrap()
            .entries
            .get(repository)
            .map(|recorded| recorded.upstream_id.clone())
    }

    fn put(&self, repository: &str, upstream_id: &str, generation: u64) {
        let mut inner = self.inner.lock().unwrap();
        if inner.generation != generation {
            // 古い世代からの書き込みは無視する（設定再読み込みのレース対策）
            return;
        }
        let version = inner.next_version;
        inner.next_version += 1;
        inner.entries.insert(
            repository.to_string(),
            Recorded {
                upstream_id: upstream_id.to_string(),
                version,
            },
        );
        if let Some(index) = &self.persist {
            index.record_route(repository, upstream_id);
        }
    }

    fn discard(&self, repository: &str) {
        let mut inner = self.inner.lock().unwrap();
        inner.entries.remove(repository);
        if let Some(index) = &self.persist {
            index.forget_route(repository);
        }
    }

    fn activate_order(&self, fingerprint: &str) -> u64 {
        let mut inner = self.inner.lock().unwrap();
        if inner.order_fingerprint.as_deref() != Some(fingerprint) {
            inner.entries.clear();
            // REQ-0058 は正の記録（`entries`）の破棄しか述べていないが、
            // ネガティブキャッシュも順序フォールバックの結果を前提とする
            // 記録である以上、古い設定順序の下での不存在が新しい順序でも
            // 成り立つとは限らない。ここで消さないと、設定変更後に新しい
            // 上流を追加しても、既に不存在として記録済みのリポジトリは
            // 有効期限（既定30分）が切れるまで再探索されない
            inner.negative.clear();
            inner.generation += 1;
            inner.order_fingerprint = Some(fingerprint.to_string());
            if let Some(index) = &self.persist {
                // REQ-0058 / REQ-0106: 設定順序が変わっていれば、永続側も破棄する。
                index.reset_routes(fingerprint);
                // 接続先が変わった以上、旧い接続先で確かめたタグの再検証状態も
                // 信用しない（REQ-0107）。
                index.reset_tags();
            }
        }
        inner.generation
    }

    fn put_negative(&self, repository: &str, expires_at: tokio::time::Instant, generation: u64) {
        let mut inner = self.inner.lock().unwrap();
        if inner.generation != generation {
            // 古い世代からの書き込みは無視する（`put` と同じレース対策）
            return;
        }
        inner.negative.insert(repository.to_string(), expires_at);
    }

    fn is_negative_cached(&self, repository: &str, now: tokio::time::Instant) -> bool {
        self.inner
            .lock()
            .unwrap()
            .negative
            .contains(repository, now)
    }
}

// 同じメモを複数の `Router` から共有できるようにする（設定再読み込みの表現に使う）。
impl<T: RoutingMemoStore + ?Sized> RoutingMemoStore for Arc<T> {
    fn get(&self, repository: &str) -> Option<String> {
        (**self).get(repository)
    }

    fn put(&self, repository: &str, upstream_id: &str, generation: u64) {
        (**self).put(repository, upstream_id, generation)
    }

    fn discard(&self, repository: &str) {
        (**self).discard(repository)
    }

    fn activate_order(&self, fingerprint: &str) -> u64 {
        (**self).activate_order(fingerprint)
    }

    fn put_negative(&self, repository: &str, expires_at: tokio::time::Instant, generation: u64) {
        (**self).put_negative(repository, expires_at, generation)
    }

    fn is_negative_cached(&self, repository: &str, now: tokio::time::Instant) -> bool {
        (**self).is_negative_cached(repository, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::Instant;

    /// REQ-0095: 上限に達した後も、記録と順序の索引はどちらも増えない。
    /// 記録し直したものは新しい扱いになり、期限切れの破棄は両方から消える。
    #[tokio::test]
    async fn negative_records_stay_within_the_limit() {
        let mut cache = NegativeCache {
            limit: 3,
            ..Default::default()
        };
        let later = Instant::now() + Duration::from_secs(60);
        for i in 0..100 {
            cache.insert(format!("repo{i}"), later);
        }
        assert_eq!((cache.entries.len(), cache.order.len()), (3, 3));

        cache.insert("repo97".to_string(), later);
        cache.insert("new".to_string(), later);
        let now = Instant::now();
        assert!(cache.contains("repo97", now), "記録し直した分は残る");
        assert!(!cache.contains("repo98", now));

        assert!(!cache.contains("new", later));
        assert_eq!((cache.entries.len(), cache.order.len()), (2, 2));
    }
}
