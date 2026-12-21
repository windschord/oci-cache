//! ファイル記述子の上限（`RLIMIT_NOFILE`）の確認と引き上げ（REQ-0089）。
//!
//! 接続数の上限（既定でクライアント向け 1024、管理用 64）を、OS の
//! ファイル記述子の上限（soft。既定が 1024 の環境が多い）より先に使い切れる
//! ようにしておかないと、上限に達する前に `accept` が失敗し、管理用と
//! クライアント向けが共倒れになる。接続のほかに、上流との通信、blob の
//! ファイル、索引も記述子を使うため、余裕（`RESERVE`）を見込む。
//!
//! h2 は 1 接続で複数の要求（最大 `H2_MAX_CONCURRENT_STREAMS` ストリーム）を
//! 同時に処理し、要求ごとに blob のファイルを開きうる。最悪の場合に合わせ、
//! 接続 1 本あたり、その本数だけ追加で見込む（実際の使用はこれより少ない
//! ことが多く、足りない配備では警告が出るだけで、起動は止めない）。

/// 接続以外（上流との通信・blob のファイル・索引など）に見込む記述子の数。
pub const RESERVE: u64 = 256;

/// 接続 1 本あたり、接続そのもののほかに見込む記述子の数（応答のために開く
/// blob のファイル。h2 の同時ストリームがすべて開く最悪の場合）。
pub const PER_CONNECTION_FILES: u64 = super::tls::H2_MAX_CONCURRENT_STREAMS as u64;

/// macOS 系で hard が無制限と報告されたときに、soft として試す上限。
/// 実際に設定できる値（`kern.maxfilesperproc`）はこれ以下のことがあり、
/// 失敗したら `OPEN_MAX` まで下げて試す。
#[cfg(unix)]
const UNLIMITED_FALLBACKS: [u64; 2] = [65536, 10240];

/// 必要な記述子の数に対して `soft` が足りなければ、その必要数を返す。
pub fn shortfall(soft: Option<u64>, connections: u64) -> Option<u64> {
    let needed = connections
        .saturating_mul(1 + PER_CONNECTION_FILES)
        .saturating_add(RESERVE);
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
    // macOS 系は、hard が無制限でも soft をそれ以上にはできない（無制限を
    // 指定すると EINVAL）ので、現実的な値を順に試す。Linux などでは hard が
    // 無制限なら無制限へ引き上げられる。
    let candidates: Vec<Option<u64>> = if target.is_none() && cfg!(target_vendor = "apple") {
        UNLIMITED_FALLBACKS.iter().copied().map(Some).collect()
    } else {
        vec![target]
    };
    let mut last_err = None;
    for candidate in candidates {
        let mut raised = current;
        raised.current = candidate;
        match setrlimit(Resource::Nofile, raised) {
            Ok(()) => return getrlimit(Resource::Nofile).current,
            Err(err) => last_err = Some(err),
        }
    }
    if let Some(err) = last_err {
        tracing::warn!(
            %err,
            soft = ?current.current,
            hard = ?current.maximum,
            "ファイル記述子の上限（soft）を引き上げられませんでした"
        );
    }
    current.current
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
        let needed = 1088 * (1 + PER_CONNECTION_FILES) + RESERVE;
        assert_eq!(shortfall(Some(1024), 1088), Some(needed));
        assert_eq!(shortfall(Some(needed), 1088), None);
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
