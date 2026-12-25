//! 永続化した記録の整理（REQ-0082）。
//!
//! タグの再検証状態（REQ-0107）とルーティングメモ（REQ-0106）は、追加の経路しか
//! 無いと `index.redb` と起動時の読み込みが際限なく増える。保存内容と連動させて、
//! 実体が残っていない記録を定期メンテナンスで削除する。基準に時間や件数の数値は
//! 使わない。タグ索引の項目は長く参照されなければ外れる（REQ-0094）。外れた内容が
//! 容量による退避で消えると、再検証状態とメモもここで整理される。
//!
//! 記録の本体は呼び出し側（`ManifestCache` / ルーティングメモ）の主記憶にある。
//! ここでは [`Layout`] が判定に使う窓口だけを定め、判定から削除までの間に記録が
//! 更新された時に新しい記録を消さないよう、削除は「判定した時の状態のままなら」
//! という条件付きにする。条件の確認と削除は、記録側が自分のロックの中で行う。

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use super::Layout;

/// タグの再検証状態の 1 件（判定の入力）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagStateKey {
    pub upstream: String,
    pub repository: String,
    pub tag: String,
    pub digest: String,
}

/// タグの再検証状態の記録（`ManifestCache` が実装する）。
pub trait TagStateRecords: Send + Sync {
    /// 現在の記録の写し。
    fn tag_states(&self) -> Vec<TagStateKey>;
    /// 記録が `key.digest` のままで、かつ `still_prunable()` が真の時だけ、主記憶と
    /// 永続側から削除する。確認と削除は同じロックの中で行う。削除したかを返す。
    fn remove_tag_state_if(&self, key: &TagStateKey, still_prunable: &dyn Fn() -> bool) -> bool;
    /// 記録が無ければ、期限切れの状態として記録する（REQ-0105）。
    fn restore_expired_tag_state(&self, key: &TagStateKey);
}

/// ルーティングメモの記録（メモが実装する）。
pub trait RouteRecords: Send + Sync {
    /// 記録されたリポジトリ参照と、その記録の版（記録し直すたびに進む）。
    fn routes(&self) -> Vec<(String, u64)>;
    /// 記録が `version` のままの時だけ、主記憶と永続側から削除する。
    /// 削除したかを返す。
    fn remove_route_if_unchanged(&self, repository: &str, version: u64) -> bool;
}

/// 整理の節目（テスト用の差し込み口。[`Layout::set_prune_hook`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PruneStage {
    /// タグの再検証状態の判定の後、削除の前。
    TagStatesJudged,
    /// ルーティングメモの判定の後、削除の前。
    RoutesJudged,
    /// 期限切れのタグの判定の後、削除の前（REQ-0094。タグ索引の排他を持っている）。
    ExpiredTagsJudged,
    /// 期限切れの記録から落とす内容を確かめた後、記録を書き換える前（保存の確定を
    /// 止めている）。
    ExpiredRecordJudged,
}

/// 節目で呼ぶ非同期の関数。完了を待ってから整理を続ける。
pub type PruneHook =
    Arc<dyn Fn(PruneStage) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// [`Layout::prune_records`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PruneReport {
    pub tag_states: usize,
    pub routes: usize,
}

/// 1 区切りで処理する件数。区切りごとに他のタスクへ実行を譲り、記録のロックを
/// 長く持たない。
const PRUNE_CHUNK: usize = 256;

/// 実体が無いと確認できた時だけ真。確認自体が失敗した時は偽（記録を残す）。
/// パスが決まらない（ダイジェストの形式が不正）場合は、保存できないので真。
fn is_confirmed_missing(path: Option<&std::path::Path>) -> bool {
    path.is_none_or(|path| path.try_exists().is_ok_and(|exists| !exists))
}

impl Layout {
    /// 整理の対象にする記録の置き場を登録する（組み立ての時に 1 回）。
    pub fn set_record_stores(
        &mut self,
        tag_states: Arc<dyn TagStateRecords>,
        routes: Arc<dyn RouteRecords>,
    ) {
        self.tag_state_records = Some(tag_states);
        self.route_records = Some(routes);
    }

    /// 整理の節目で呼ぶ関数を差し込む（テスト用）。
    pub fn set_prune_hook(&mut self, hook: PruneHook) {
        self.prune_hook = Some(hook);
    }

    pub(super) async fn at_prune_stage(&self, stage: PruneStage) {
        if let Some(hook) = &self.prune_hook {
            hook(stage).await;
        }
    }

    /// REQ-0082: 保存内容が残っていない記録を削除する。
    /// - タグの再検証状態: 指すマニフェストが blob として保存されていないもの
    /// - ルーティングメモ: どの上流のタグ索引にも保存済みのタグが無く、タグの
    ///   再検証状態も残っていないリポジトリ参照のもの
    ///
    /// 判定できなかった記録（実体の確認や索引の読み込みの失敗）は残す。消し過ぎる
    /// ことは、残し過ぎることより害が大きい。
    pub async fn prune_records(&self) -> PruneReport {
        let mut report = PruneReport::default();
        if let Some(records) = &self.tag_state_records {
            report.tag_states = self.prune_tag_states(records.as_ref()).await;
        }
        if let Some(records) = &self.route_records {
            report.routes = self.prune_routes(records.as_ref()).await;
        }
        report
    }

    async fn prune_tag_states(&self, records: &dyn TagStateRecords) -> usize {
        let mut missing = Vec::new();
        // 実体の確認に失敗した記録の数と最初の失敗（パスの末尾に 1 回だけ警告する）。
        let mut check_failures = 0usize;
        let mut first_failure: Option<(String, std::io::Error)> = None;
        for chunk in records.tag_states().chunks(PRUNE_CHUNK) {
            for state in chunk {
                // ダイジェストの形式が不正な記録は、実体を保存できないので配信にも使えない。
                let stored = match self.blobs.blob_path(&state.digest) {
                    Ok(path) => match tokio::fs::try_exists(&path).await {
                        Ok(exists) => exists,
                        Err(err) => {
                            check_failures += 1;
                            if first_failure.is_none() {
                                first_failure = Some((state.digest.clone(), err));
                            }
                            continue;
                        }
                    },
                    Err(_) => false,
                };
                // 捨てて取り直しを待つ内容の記録は残す（タグの記録の作り直しと、
                // 取り直しの起点になる）。
                if !stored && !self.is_discarded(&state.digest) {
                    missing.push(state.clone());
                }
            }
            tokio::task::yield_now().await;
        }
        if let Some((digest, err)) = first_failure {
            tracing::warn!(
                failures = check_failures,
                %digest,
                %err,
                "実体の確認に失敗したタグの再検証状態は残しました"
            );
        }
        self.at_prune_stage(PruneStage::TagStatesJudged).await;
        let mut removed = 0;
        for chunk in missing.chunks(PRUNE_CHUNK) {
            for state in chunk {
                // 判定の後に同じダイジェストの実体が再取得されていれば消さない
                // （ロックの中で確かめ直す。短い stat だけ）。
                let path = self.blobs.blob_path(&state.digest).ok();
                let still_missing = || is_confirmed_missing(path.as_deref());
                if records.remove_tag_state_if(state, &still_missing) {
                    removed += 1;
                }
            }
            tokio::task::yield_now().await;
        }
        removed
    }

    async fn prune_routes(&self, records: &dyn RouteRecords) -> usize {
        let routes = records.routes();
        if routes.is_empty() {
            return 0;
        }
        // 記録した直後（タグを記録する前）のメモは、この間に整理が走ると消えることが
        // ある。害は無く、次の要求で順序フォールバックにより同じ結果へ決定的に解決し
        // 直すだけである。
        // 保存内容が残っているリポジトリ参照。タグ索引を読めなければ判定できないので、
        // 何も消さない。
        let mut kept: HashSet<String> = match self.catalog().await {
            Ok(entries) => entries.into_iter().map(|e| e.repository).collect(),
            Err(err) => {
                tracing::warn!(%err, "タグ索引を読めないため、ルーティングメモの整理を見送ります");
                return 0;
            }
        };
        // タグの再検証状態が残っているリポジトリ参照（整理の後の状態で判断する）。
        if let Some(tags) = &self.tag_state_records {
            kept.extend(tags.tag_states().into_iter().map(|s| s.repository));
        }
        let candidates: Vec<(String, u64)> = routes
            .into_iter()
            .filter(|(repository, _)| !kept.contains(repository))
            .collect();
        self.at_prune_stage(PruneStage::RoutesJudged).await;
        let mut removed = 0;
        for chunk in candidates.chunks(PRUNE_CHUNK) {
            for (repository, version) in chunk {
                if records.remove_route_if_unchanged(repository, *version) {
                    removed += 1;
                }
            }
            tokio::task::yield_now().await;
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::is_confirmed_missing;

    #[test]
    fn confirmed_missing_only_when_absence_is_certain() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        // 存在する
        assert!(!is_confirmed_missing(Some(&file)));
        // 存在しないと確認できた
        assert!(is_confirmed_missing(Some(&dir.path().join("none"))));
        // 確認自体が失敗した（ファイルの下は ENOTDIR）。残す
        assert!(!is_confirmed_missing(Some(&file.join("child"))));
        // パスが決まらない
        assert!(is_confirmed_missing(None));
    }
}
