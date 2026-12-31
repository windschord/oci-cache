//! 上流のエラーの短時間の記録（REQ-0112 〜 REQ-0114）。
//!
//! 主記憶にだけ持つ。対象は上流ごとの、存在確認（リポジトリ単位）と、マニフェスト・
//! blob の取得（参照ごと）。

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

/// REQ-0113: 記録する時間の既定。
pub const DEFAULT_UPSTREAM_ERROR_TTL: Duration = Duration::from_secs(60);

/// REQ-0114: 記録の件数の上限。超える時は記録の古いものから捨てる。
pub const UPSTREAM_ERROR_MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum ErrorTarget {
    /// リポジトリの存在確認。
    Probe,
    /// マニフェストの取得。上流へ送る Accept の範囲が違えば別の対象にする（狭い範囲への
    /// 不存在の答えを、他のクライアントへ及ぼさないため）。
    Manifest {
        reference: String,
        accept: Vec<&'static str>,
    },
    Blob(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ErrorKey {
    pub upstream: String,
    pub repository: String,
    pub target: ErrorTarget,
}

impl ErrorKey {
    pub(crate) fn new(upstream: &str, repository: &str, target: ErrorTarget) -> Self {
        Self {
            upstream: upstream.to_string(),
            repository: repository.to_string(),
            target,
        }
    }
}

struct Entry {
    status: u16,
    expires_at: Instant,
    seq: u64,
}

/// 問い合わせ中の対象。全ての問い合わせが終われば消す。
#[derive(Default)]
struct InFlight {
    count: usize,
    /// 最後に成功した時の連番。
    succeeded: u64,
}

struct Inner {
    ttl: Duration,
    limit: usize,
    next: u64,
    entries: HashMap<ErrorKey, Entry>,
    /// 連番 → 対象（`entries` と同じ件数）。
    order: BTreeMap<u64, ErrorKey>,
    in_flight: HashMap<ErrorKey, InFlight>,
}

impl Inner {
    fn next_seq(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    fn remove(&mut self, key: &ErrorKey) {
        if let Some(entry) = self.entries.remove(key) {
            self.order.remove(&entry.seq);
        }
    }

    fn succeed(&mut self, key: &ErrorKey) {
        self.remove(key);
        let seq = self.next_seq();
        if let Some(in_flight) = self.in_flight.get_mut(key) {
            in_flight.succeeded = seq;
        }
    }

    fn trim(&mut self) {
        while self.entries.len() > self.limit {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }
}

pub(crate) struct ErrorCache {
    inner: Mutex<Inner>,
}

impl Default for ErrorCache {
    fn default() -> Self {
        Self {
            inner: Mutex::new(Inner {
                ttl: DEFAULT_UPSTREAM_ERROR_TTL,
                limit: UPSTREAM_ERROR_MAX_ENTRIES,
                next: 0,
                entries: HashMap::new(),
                order: BTreeMap::new(),
                in_flight: HashMap::new(),
            }),
        }
    }
}

impl ErrorCache {
    /// 0 なら記録しない（REQ-0112）。
    pub(crate) fn set_ttl(&self, ttl: Duration) {
        self.inner.lock().unwrap().ttl = ttl;
    }

    pub(crate) fn set_limit(&self, limit: usize) {
        let mut inner = self.inner.lock().unwrap();
        inner.limit = limit;
        inner.trim();
    }

    /// 期限内の記録の状態コード。
    pub(crate) fn get(&self, key: &ErrorKey) -> Option<u16> {
        let mut inner = self.inner.lock().unwrap();
        let entry = inner.entries.get(key)?;
        if entry.expires_at > Instant::now() {
            return Some(entry.status);
        }
        inner.remove(key);
        None
    }

    /// 問い合わせを始める前に呼び、結果を返り値へ伝える。問い合わせの間に同じ対象が
    /// 成功していれば、後から届いた失敗は記録しない。
    pub(crate) fn begin(self: &Arc<Self>, key: ErrorKey) -> Ticket {
        let mut inner = self.inner.lock().unwrap();
        let started = inner.next_seq();
        inner.in_flight.entry(key.clone()).or_default().count += 1;
        Ticket {
            cache: Arc::clone(self),
            key,
            started,
        }
    }

    /// 強制再取得が成功した時に、そのタグと存在確認の記録を消す。
    pub(crate) fn clear_tag(&self, upstream: &str, repository: &str, tag: &str) {
        let mut inner = self.inner.lock().unwrap();
        let keys: Vec<ErrorKey> = inner
            .entries
            .keys()
            .chain(inner.in_flight.keys())
            .filter(|key| {
                key.upstream == upstream
                    && key.repository == repository
                    && match &key.target {
                        ErrorTarget::Probe => true,
                        ErrorTarget::Manifest { reference, .. } => reference == tag,
                        ErrorTarget::Blob(_) => false,
                    }
            })
            .cloned()
            .collect();
        for key in keys {
            inner.succeed(&key);
        }
    }
}

pub(crate) struct Ticket {
    cache: Arc<ErrorCache>,
    key: ErrorKey,
    started: u64,
}

impl Ticket {
    pub(crate) fn succeed(self) {
        self.cache.inner.lock().unwrap().succeed(&self.key);
    }

    pub(crate) fn fail(self, status: u16) {
        let mut inner = self.cache.inner.lock().unwrap();
        if inner.ttl.is_zero()
            || inner
                .in_flight
                .get(&self.key)
                .is_some_and(|in_flight| in_flight.succeeded > self.started)
        {
            return;
        }
        // 表せない大きさの期限は記録しない。
        let Some(expires_at) = Instant::now().checked_add(inner.ttl) else {
            return;
        };
        inner.remove(&self.key);
        let seq = inner.next_seq();
        inner.order.insert(seq, self.key.clone());
        inner.entries.insert(
            self.key.clone(),
            Entry {
                status,
                expires_at,
                seq,
            },
        );
        inner.trim();
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut inner = self.cache.inner.lock().unwrap();
        if let Some(in_flight) = inner.in_flight.get_mut(&self.key) {
            in_flight.count -= 1;
            if in_flight.count == 0 {
                inner.in_flight.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(reference: &str) -> ErrorKey {
        ErrorKey::new(
            "docker.io",
            "library/app",
            ErrorTarget::Blob(reference.into()),
        )
    }

    /// REQ-0114: 上限を超えたら、記録の古いものから捨てる。
    #[tokio::test]
    async fn the_oldest_record_is_dropped_beyond_the_limit() {
        let cache = Arc::new(ErrorCache::default());
        cache.set_limit(2);
        for reference in ["a", "b", "c"] {
            cache.begin(key(reference)).fail(500);
        }
        assert_eq!(cache.get(&key("a")), None);
        assert_eq!(cache.get(&key("b")), Some(500));
        assert_eq!(cache.get(&key("c")), Some(500));
        assert!(cache.inner.lock().unwrap().in_flight.is_empty());
    }

    /// REQ-0112: 後から始めた問い合わせが成功した後で、先の問い合わせの失敗が届いても
    /// 記録しない。
    #[tokio::test]
    async fn a_late_failure_does_not_override_a_newer_success() {
        let cache = Arc::new(ErrorCache::default());
        let older = cache.begin(key("a"));
        cache.begin(key("a")).succeed();
        older.fail(500);
        assert_eq!(cache.get(&key("a")), None);
        cache.begin(key("a")).fail(500);
        assert_eq!(cache.get(&key("a")), Some(500));
    }

    /// REQ-0112: 期限を過ぎた記録は使わない。
    #[tokio::test(start_paused = true)]
    async fn a_record_expires() {
        let cache = Arc::new(ErrorCache::default());
        cache.begin(key("a")).fail(404);
        tokio::time::advance(DEFAULT_UPSTREAM_ERROR_TTL - Duration::from_secs(1)).await;
        assert_eq!(cache.get(&key("a")), Some(404));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(cache.get(&key("a")), None);
    }
}
