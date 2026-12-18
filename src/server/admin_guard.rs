//! 管理用待ち受けの認証の強化（REQ-0083 〜 0086）。
//!
//! 送信元アドレスごとの認証失敗を数え、遅延（REQ-0084）、締め出し
//! （REQ-0083）、記録（REQ-0085）を行う。送信元の許可範囲（REQ-0086）も
//! ここで判定する。
//!
//! # 送信元アドレス
//!
//! 接続の相手アドレス（`ConnectInfo<SocketAddr>`）だけを使う。
//! `X-Forwarded-For` などのヘッダは**読まない**。ヘッダは要求の送り手が
//! 自由に書けるため、読むと攻撃者が送信元を偽って許可範囲を抜け、失敗の
//! 回数を他人に付け替えられる。リバースプロキシの背後に置く構成は対象外
//! （プロキシの宛先が送信元に見えるので、その場合は制限が実質効かない）。
//!
//! IPv6 は完全なアドレス（/128）を鍵にする。/64 でまとめると 1 つの利用者
//! 回線が締め出しに巻き込まれる範囲が広がる一方、攻撃者は /64 内の別
//! アドレスを使えるので、まとめない案も比較したが、運用者の想定は
//! ホームラボの小さな範囲であり、単純さを優先して完全一致とした。
//!
//! # 状態と主記憶
//!
//! 送信元ごとの状態は `Mutex<HashMap>` に持つ。ロックは判定と更新の間だけ
//! 持ち、待機（`sleep`）の間は保持しない。件数は [`MAX_TRACKED_SOURCES`]
//! （10,000）で頭打ちにする。超えそうな時は、期限切れの項目を捨て、
//! それでも足りなければ締め出し中でないもののうち最後の活動が最も古い項目を
//! 捨てる。

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::Duration;

use axum::extract::connect_info::{ConnectInfo, MockConnectInfo};
use axum::extract::Request;
use tokio::time::Instant;

/// REQ-0083: 失敗を数える期間。
pub const FAILURE_WINDOW: Duration = Duration::from_secs(5 * 60);
/// REQ-0083: 締め出しに至る失敗の回数。
pub const LOCKOUT_THRESHOLD: usize = 10;
/// REQ-0083: 締め出しの期間。
pub const LOCKOUT_DURATION: Duration = Duration::from_secs(15 * 60);
/// REQ-0084: 1 回目の失敗の後の遅延。以後、倍々にする。
pub const BASE_DELAY: Duration = Duration::from_millis(500);
/// REQ-0084: 遅延の上限。
pub const MAX_DELAY: Duration = Duration::from_secs(5);
/// 追跡する送信元の件数の上限（主記憶を有界にする）。
pub const MAX_TRACKED_SOURCES: usize = 10_000;
/// 期限切れの項目を定期的に掃除する間隔。
const PRUNE_INTERVAL: Duration = Duration::from_secs(60);

/// REQ-0086: 許可する送信元アドレスの範囲（CIDR）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

/// CIDR として解釈できない文字列。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("'{0}' を CIDR（例: 10.0.0.0/8、::1/128）として解釈できません")]
pub struct InvalidCidr(pub String);

impl FromStr for Cidr {
    type Err = InvalidCidr;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || InvalidCidr(text.to_string());
        let (addr, prefix) = text.trim().split_once('/').ok_or_else(invalid)?;
        let addr: IpAddr = addr.parse().map_err(|_| invalid())?;
        let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(invalid());
        }
        // `10.0.0.1/8` のようにホスト部が立っていても、範囲としては `10.0.0.0/8`。
        Ok(Self {
            network: mask(addr.to_canonical(), prefix),
            prefix,
        })
    }
}

impl Cidr {
    /// `ip` がこの範囲に入るか。IPv4 射影の IPv6 アドレス（`::ffff:a.b.c.d`）は
    /// IPv4 として扱う（両方のアドレス族で待ち受ける環境で、IPv4 の利用者が
    /// その形で見えるため）。
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_ipv4() == self.network.is_ipv4() && mask(ip, self.prefix) == self.network
    }
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let m = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V4((bits & m).into())
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let m = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V6((bits & m).into())
        }
    }
}

/// 要求の送信元アドレス。接続情報が無い（テストで組み立てたルーターを直接
/// 呼ぶ場合など）時は `None`。
///
/// axum の `ConnectInfo` 抽出器と同じく、テスト用に差し込む
/// `MockConnectInfo` も受け付ける（実際の待ち受けでは接続情報が優先される）。
pub fn source_of(request: &Request) -> Option<IpAddr> {
    let extensions = request.extensions();
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0)
        .or_else(|| {
            extensions
                .get::<MockConnectInfo<SocketAddr>>()
                .map(|mock| mock.0)
        })
        .map(|addr| addr.ip().to_canonical())
}

#[derive(Debug, Default)]
struct Entry {
    /// 窓の中の失敗の時刻（古い順）。件数は `LOCKOUT_THRESHOLD` で頭打ち。
    failures: VecDeque<Instant>,
    locked_until: Option<Instant>,
    last_seen: Option<Instant>,
}

/// 締め出し中の要求の判定結果。
pub enum Admission {
    Allowed,
    /// 許可範囲の外（HTTP 403）。
    Forbidden,
    /// 締め出し中（HTTP 429）。残りの秒数。
    LockedOut {
        retry_after_secs: u64,
    },
}

/// 認証失敗を記録した結果。呼び出し側が `delay` だけ待ってから 401 を返す。
pub struct FailureOutcome {
    pub delay: Duration,
}

pub struct AdminGuard {
    allowed: Vec<Cidr>,
    state: Mutex<State>,
}

struct State {
    entries: HashMap<Option<IpAddr>, Entry>,
    last_prune: Instant,
}

/// REQ-0084: `n` 回目（1 始まり）の連続失敗の後の遅延。
pub fn delay_for(n: usize) -> Duration {
    let shift = n.saturating_sub(1).min(16) as u32;
    BASE_DELAY.saturating_mul(1 << shift).min(MAX_DELAY)
}

impl AdminGuard {
    pub fn new(allowed: Vec<Cidr>) -> Self {
        Self {
            allowed,
            state: Mutex::new(State {
                entries: HashMap::new(),
                last_prune: Instant::now(),
            }),
        }
    }

    /// REQ-0086 → REQ-0083 の順に判定する（認証より前）。
    pub fn admit(&self, source: Option<IpAddr>) -> Admission {
        // 許可範囲が設定されている時、送信元が分からない要求は通さない
        // （確かめられないものは範囲内と見なさない）。
        if !self.allowed.is_empty() {
            let permitted = source.is_some_and(|ip| self.allowed.iter().any(|c| c.contains(ip)));
            if !permitted {
                return Admission::Forbidden;
            }
        }
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        state.prune_if_due(now);
        let Some(entry) = state.entries.get_mut(&source) else {
            return Admission::Allowed;
        };
        entry.last_seen = Some(now);
        match entry.locked_until {
            Some(until) if until > now => {
                let remaining = until - now;
                Admission::LockedOut {
                    // 切り上げ。0 秒と示して即座に再試行させない。
                    retry_after_secs: remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0),
                }
            }
            Some(_) => {
                // 締め出しの終了（REQ-0085）。期限後の最初の要求で記録する。
                entry.locked_until = None;
                log_lockout_end(source);
                Admission::Allowed
            }
            None => Admission::Allowed,
        }
    }

    /// 認証に失敗した要求を数える（REQ-0083 / 0084 / 0085）。
    pub fn record_failure(&self, source: Option<IpAddr>, path: &str) -> FailureOutcome {
        let now = Instant::now();
        let (count, locked) = {
            let mut state = self.state.lock().unwrap();
            state.make_room(&source, now);
            let entry = state.entries.entry(source).or_default();
            entry.last_seen = Some(now);
            while entry
                .failures
                .front()
                .is_some_and(|t| now.duration_since(*t) >= FAILURE_WINDOW)
            {
                entry.failures.pop_front();
            }
            entry.failures.push_back(now);
            let count = entry.failures.len();
            let locked = count >= LOCKOUT_THRESHOLD;
            if locked {
                entry.locked_until = Some(now + LOCKOUT_DURATION);
                // 締め出しの後は数え直す。期限後に 1 回の失敗で再び締め出さない。
                entry.failures.clear();
            }
            (count, locked)
        };
        // トークンの値（示された値を含む）は記録しない（REQ-0085）。
        tracing::warn!(
            source = %display_source(source),
            path = %path,
            consecutive_failures = count,
            "管理用待ち受けで認証に失敗しました"
        );
        if locked {
            tracing::warn!(
                source = %display_source(source),
                lockout_secs = LOCKOUT_DURATION.as_secs(),
                "管理用待ち受けの送信元を締め出しました"
            );
        }
        FailureOutcome {
            delay: delay_for(count),
        }
    }

    /// 認証に成功したら連続失敗を数え直す（REQ-0084）。
    pub fn record_success(&self, source: Option<IpAddr>) {
        let mut state = self.state.lock().unwrap();
        if let Some(entry) = state.entries.get_mut(&source) {
            entry.failures.clear();
            if entry.locked_until.is_none() {
                state.entries.remove(&source);
            }
        }
    }
}

impl State {
    fn prune_if_due(&mut self, now: Instant) {
        if now.duration_since(self.last_prune) >= PRUNE_INTERVAL {
            self.last_prune = now;
            self.prune_expired(now);
        }
    }

    /// 窓も締め出しも終わった項目を捨てる。締め出しが終わっていた項目は
    /// ここで終了を記録する（要求が来ないまま期限が過ぎた場合）。
    fn prune_expired(&mut self, now: Instant) {
        self.entries.retain(|source, entry| {
            if entry.locked_until.is_some_and(|until| until <= now) {
                entry.locked_until = None;
                log_lockout_end(*source);
            }
            entry.locked_until.is_some()
                || entry
                    .failures
                    .back()
                    .is_some_and(|t| now.duration_since(*t) < FAILURE_WINDOW)
        });
    }

    /// 新しい送信元を足す前に、上限を超えないよう場所を空ける。
    fn make_room(&mut self, source: &Option<IpAddr>, now: Instant) {
        if self.entries.len() < MAX_TRACKED_SOURCES || self.entries.contains_key(source) {
            return;
        }
        self.prune_expired(now);
        if self.entries.len() < MAX_TRACKED_SOURCES {
            return;
        }
        // 締め出し中でないもののうち、最後の活動が最も古いものを捨てる。
        // 締め出し中の項目を捨てると締め出しが解けてしまうため最後に回す。
        let victim = self
            .entries
            .iter()
            .min_by_key(|(_, e)| (e.locked_until.is_some(), e.last_seen))
            .map(|(k, _)| *k);
        if let Some(victim) = victim {
            self.entries.remove(&victim);
        }
    }
}

fn display_source(source: Option<IpAddr>) -> String {
    source.map_or_else(|| "不明".to_string(), |ip| ip.to_string())
}

fn log_lockout_end(source: Option<IpAddr>) {
    tracing::warn!(
        source = %display_source(source),
        "管理用待ち受けの送信元の締め出しを終了しました"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_parses_and_matches() {
        let net: Cidr = "10.0.0.0/8".parse().unwrap();
        assert!(net.contains("10.1.2.3".parse().unwrap()));
        assert!(!net.contains("11.0.0.1".parse().unwrap()));
        assert!(!net.contains("::1".parse().unwrap()));
        let host: Cidr = "::1/128".parse().unwrap();
        assert!(host.contains("::1".parse().unwrap()));
        assert!(!host.contains("::2".parse().unwrap()));
        // IPv4 射影は IPv4 として照合する
        assert!(net.contains("::ffff:10.0.0.1".parse().unwrap()));
        let all: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("1.2.3.4".parse().unwrap()));
        for bad in ["10.0.0.0", "10.0.0.0/33", "::1/129", "x/8", "10.0.0.0/", ""] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad}");
        }
    }

    #[test]
    fn delay_doubles_up_to_the_cap() {
        let secs: Vec<f64> = (1..=7).map(|n| delay_for(n).as_secs_f64()).collect();
        assert_eq!(secs, [0.5, 1.0, 2.0, 4.0, 5.0, 5.0, 5.0]);
    }
}
