//! ファイル記述子の上限（`RLIMIT_NOFILE`）の確認と引き上げ（REQ-0089）。
//!
//! 接続数の上限（既定でクライアント向け 1024、管理用 64）を、OS の
//! ファイル記述子の上限（soft。既定が 1024 の環境が多い）より先に使い切れる
//! ようにしておかないと、上限に達する前に `accept` が失敗し、管理用と
//! クライアント向けが共倒れになる。接続のほかに、上流との通信、blob の
//! ファイル、索引も記述子を使うため、余裕（`RESERVE`）を見込む。

/// 接続以外（上流との通信・blob のファイル・索引など）に見込む記述子の数。
pub const RESERVE: u64 = 256;

/// 必要な記述子の数に対して `soft` が足りなければ、その必要数を返す。
pub fn shortfall(soft: Option<u64>, connections: u64) -> Option<u64> {
    let needed = connections.saturating_add(RESERVE);
    match soft {
        Some(soft) if soft < needed => Some(needed),
        _ => None,
    }
}

/// 引き上げが要るとき、引き上げ後の soft（`None` は無制限）を返す。
/// 既に hard と同じなら `None`（引き上げない）。
fn raise_target(soft: Option<u64>, hard: Option<u64>) -> Option<Option<u64>> {
    (soft != hard).then_some(hard)
}

/// 記述子の上限（soft）を hard まで引き上げる。引き上げた後の soft
/// （`None` は無制限）を返す。取得・設定に失敗したら、現在の値を返す。
#[cfg(unix)]
pub fn raise_soft_limit() -> Option<u64> {
    use rustix::process::{getrlimit, setrlimit, Resource};
    let current = getrlimit(Resource::Nofile);
    let Some(target) = raise_target(current.current, current.maximum) else {
        return current.current;
    };
    let mut raised = current;
    raised.current = target;
    match setrlimit(Resource::Nofile, raised) {
        Ok(()) => getrlimit(Resource::Nofile).current,
        Err(err) => {
            tracing::debug!(%err, "ファイル記述子の上限（soft）を引き上げられませんでした");
            current.current
        }
    }
}

#[cfg(not(unix))]
pub fn raise_soft_limit() -> Option<u64> {
    None
}

/// 起動時に呼ぶ。soft を引き上げ、接続数の上限の合計（`connections`）と
/// 余裕に足りなければ警告する。
pub fn prepare(connections: usize) {
    #[cfg(unix)]
    {
        let soft = raise_soft_limit();
        if let Some(needed) = shortfall(soft, connections as u64) {
            tracing::warn!(
                soft = ?soft,
                needed,
                "ファイル記述子の上限が、接続数の上限の合計に余裕を加えた値より小さいです。\
                 上限に達する前に接続を受け入れられなくなる可能性があります（ulimit -n または接続数の上限を見直してください）"
            );
        }
    }
    #[cfg(not(unix))]
    let _ = connections;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortfall_reports_needed_when_soft_is_too_small() {
        assert_eq!(shortfall(Some(1024), 1088), Some(1088 + RESERVE));
        assert_eq!(shortfall(Some(1088 + RESERVE), 1088), None);
        assert_eq!(shortfall(None, 1_000_000), None);
    }

    #[test]
    fn soft_limit_is_raised_to_the_hard_limit_only_when_lower() {
        assert_eq!(raise_target(Some(1024), Some(65536)), Some(Some(65536)));
        assert_eq!(raise_target(Some(1024), None), Some(None));
        assert_eq!(raise_target(Some(65536), Some(65536)), None);
        assert_eq!(raise_target(None, None), None);
    }

    #[cfg(unix)]
    #[test]
    fn raise_soft_limit_reaches_hard_limit() {
        let soft = raise_soft_limit();
        let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
        assert_eq!(soft, limit.current);
    }
}
