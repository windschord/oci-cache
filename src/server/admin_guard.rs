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
//! # 送信元の単位（グループ化）
//!
//! 失敗の回数・遅延・締め出し（REQ-0083 / 0084）は「同じ送信元」ごとに数える。
//! IPv4（IPv4 射影の IPv6 は `to_canonical` で IPv4 にしてから）はアドレスごと。
//! IPv6 は上位 `ipv6_prefix` ビットが同じものを 1 つの送信元とし、既定は
//! [`DEFAULT_IPV6_PREFIX`]（/64）にする。/64 は IPv6 の末端利用者（家庭・
//! 拠点）に配る典型的な最小の割り当てで、その利用者は /64 内の約 2^64 個の
//! アドレスを自由に使える。アドレス全体（/128）で数えると、攻撃者がアドレスを
//! 替えるだけで失敗の計数と締め出しを避けられる。設定 `[admin] ipv6_prefix`
//! で [`MIN_IPV6_PREFIX`]（48）〜[`MAX_IPV6_PREFIX`]（128）に変えられる。
//! 小さくするほど（/48 など）広い範囲をまとめて締め出し、攻撃者の回避は難しく
//! なるが、同じ範囲の正当な利用者が巻き込まれる。128 にすると従来どおり
//! アドレスごと。許可範囲（REQ-0086）の判定は、グループ化せず正確な
//! アドレスで行う。
//!
//! # 状態と主記憶
//!
//! 送信元ごとの状態は `Mutex<HashMap>` に持つ。ロックは判定と更新の間だけ
//! 持ち、待機（`sleep`）と記録（`tracing`）の間は保持しない。件数は [`MAX_TRACKED_SOURCES`]
//! （10,000）で頭打ちにする。超えそうな時は、期限切れの項目を捨て、
//! それでも足りなければ締め出し中でないもののうち最後の活動が最も古い項目を
//! 捨てる。**締め出し中の項目は捨てない**（捨てると締め出しが 15 分より前に
//! 解け、REQ-0083 に反する）。
//!
//! ## 表が締め出し中の項目で埋まった時（閉じる側に倒す）
//!
//! 全ての項目が締め出し中だと、新しい（追跡していない）送信元は表に入れられ
//! ない。その送信元は、追跡できないまま通すと失敗を数えられず締め出しを避け
//! られるので、`admit` / `record_failure` とも締め出し中（429）として扱う。
//! `Retry-After` は最も早い締め出しの終了まで（最短 1 秒）。警告は掃除の間隔
//! （[`PRUNE_INTERVAL`]）につき 1 回まで記録する。
//!
//! トレードオフ: これを起こすには攻撃者が上限件数以上の別々の送信元グループで
//! 締め出されなければならない（IPv6 は /64 単位なので、多数の /64 を使える
//! 攻撃者に限られる）。その間は無関係な新しい送信元も最長 15 分使えなくなる
//! が、可用性より締め出しの維持を優先する。管理用待ち受けの既定はループバック
//! で、`allowed_sources`（REQ-0086）で範囲を絞れば、範囲外は表を埋められない。

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Mutex, MutexGuard, PoisonError};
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
/// REQ-0083 / 0084: IPv6 の送信元をまとめる接頭辞長の既定。
pub const DEFAULT_IPV6_PREFIX: u8 = 64;
/// 設定できる IPv6 の接頭辞長の下限（これより短いと無関係な利用者を巻き込みすぎる）。
pub const MIN_IPV6_PREFIX: u8 = 48;
/// 設定できる IPv6 の接頭辞長の上限（アドレスごと）。
pub const MAX_IPV6_PREFIX: u8 = 128;
/// 追跡する送信元の件数の上限（主記憶を有界にする）。
pub const MAX_TRACKED_SOURCES: usize = 10_000;
/// 期限切れの項目を定期的に掃除する間隔。
const PRUNE_INTERVAL: Duration = Duration::from_secs(60);
/// 許可範囲の外からの要求を、同じ送信元につき記録する最短の間隔。
const FORBIDDEN_LOG_INTERVAL: Duration = Duration::from_secs(60);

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
        // IPv4 射影の IPv6 アドレス（`::ffff:a.b.c.d/N`）は IPv4 の範囲として
        // 扱う（`contains` が IPv4 射影を IPv4 に正規化するため）。前半の 96 ビット
        // （`::ffff:0:0/96`）より短い接頭辞は、IPv4 以外のアドレスも含む範囲に
        // なり IPv4 の範囲として表せないので、誤設定として拒否する。
        let (addr, prefix) = match addr {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => {
                    let v4_prefix = prefix.checked_sub(96).ok_or_else(invalid)?;
                    (IpAddr::V4(v4), v4_prefix)
                }
                None => (addr, prefix),
            },
            IpAddr::V4(_) => (addr, prefix),
        };
        // `10.0.0.1/8` のようにホスト部が立っていても、範囲としては `10.0.0.0/8`。
        Ok(Self {
            network: mask(addr, prefix),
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

/// `prefix` ビットの上位だけを残す。接頭辞が幅を超える値が来ても panic せず、
/// 全ビット一致（最も狭い範囲）として扱う。
fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let m = match 32u32.checked_sub(u32::from(prefix)) {
                Some(shift) => u32::MAX.checked_shl(shift).unwrap_or(0),
                None => u32::MAX,
            };
            IpAddr::V4((u32::from(v4) & m).into())
        }
        IpAddr::V6(v6) => {
            let m = match 128u32.checked_sub(u32::from(prefix)) {
                Some(shift) => u128::MAX.checked_shl(shift).unwrap_or(0),
                None => u128::MAX,
            };
            IpAddr::V6((u128::from(v6) & m).into())
        }
    }
}

/// REQ-0083 / 0084: 失敗の計数・遅延・締め出しの鍵になる「同じ送信元」の代表
/// アドレス。IPv4（IPv4 射影の IPv6 を含む）はそのまま、IPv6 は上位
/// `ipv6_prefix` ビットだけを残す。
pub fn source_key(ip: IpAddr, ipv6_prefix: u8) -> IpAddr {
    match ip.to_canonical() {
        v4 @ IpAddr::V4(_) => v4,
        v6 => mask(v6, ipv6_prefix),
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
    /// REQ-0083 の窓: 直近 5 分の失敗の時刻（古い順）。件数は
    /// `LOCKOUT_THRESHOLD` で頭打ち。**認証の成功では消さない**（成功を
    /// 挟んで推測を続けても、窓の中の失敗は積み上がる）。
    failures: VecDeque<Instant>,
    /// REQ-0084 の連続失敗の回数。成功、または最後の失敗から
    /// `FAILURE_WINDOW` が経った時に数え直す。窓（`failures`）とは別に持つ。
    consecutive: usize,
    last_failure: Option<Instant>,
    locked_until: Option<Instant>,
    /// 締め出しを始めた失敗（10 回目）の実際の送信元アドレス。締め出しの終了の
    /// 記録に添える（REQ-0085。グループ化した鍵だけでは実際のアドレスが残らない）。
    locked_source: Option<IpAddr>,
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

/// 認証失敗を記録した結果。
pub enum FailureOutcome {
    /// `delay` だけ待ってから 401 を返す。
    Delay(Duration),
    /// 判定の後、記録の前に締め出された（並行する要求）。数えず、待たせず、
    /// 429 を返す。締め出しの期間は延びない。
    LockedOut { retry_after_secs: u64 },
}

/// 認証に成功した要求を記録した結果。
#[derive(Debug, PartialEq, Eq)]
pub enum SuccessOutcome {
    /// 通してよい。
    Ok,
    /// `admit` を通った後、成功の記録の前に締め出しが始まった（並行する
    /// 要求）。正しいトークンでも通さず 429 を返す。通すと、締め出しの前後で
    /// 応答が変わり、推測の成否が分かってしまう。
    LockedOut { retry_after_secs: u64 },
}

pub struct AdminGuard {
    allowed: Vec<Cidr>,
    /// IPv6 の送信元をまとめる接頭辞長（`source_key`）。
    ipv6_prefix: u8,
    state: Mutex<State>,
    /// 許可範囲の外からの要求の記録の間引き用（グループ化した送信元ごとに
    /// 直近の記録時刻）。
    forbidden_log: Mutex<ForbiddenLog>,
    /// 追跡する送信元の件数の上限（本番は [`MAX_TRACKED_SOURCES`]）。
    max_tracked: usize,
}

struct ForbiddenLog {
    seen: HashMap<Option<IpAddr>, Instant>,
    last_prune: Instant,
}

/// 締め出しが終わった送信元（計数の鍵、締め出しを始めた実際のアドレス）と、
/// その終了時刻（記録用）。
type Ended = Vec<(Option<IpAddr>, Option<IpAddr>, Instant)>;

struct State {
    entries: HashMap<Option<IpAddr>, Entry>,
    last_prune: Instant,
    /// 追跡の表が締め出し中の項目で埋まった警告を最後に出した時刻（間引き用）。
    last_saturation_log: Option<Instant>,
}

/// REQ-0084: `n` 回目（1 始まり）の連続失敗の後の遅延。
pub fn delay_for(n: usize) -> Duration {
    let shift = n.saturating_sub(1).min(16) as u32;
    BASE_DELAY.saturating_mul(1 << shift).min(MAX_DELAY)
}

fn retry_after(remaining: Duration) -> u64 {
    // 切り上げ。0 秒と示して即座に再試行させない。
    remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0)
}

impl AdminGuard {
    pub fn new(allowed: Vec<Cidr>, ipv6_prefix: u8) -> Self {
        Self::with_capacity(allowed, ipv6_prefix, MAX_TRACKED_SOURCES)
    }

    /// 追跡件数の上限を指定して作る（上限の振る舞いを少ない件数で試すため）。
    #[doc(hidden)]
    pub fn with_capacity(allowed: Vec<Cidr>, ipv6_prefix: u8, max_tracked: usize) -> Self {
        let now = Instant::now();
        Self {
            allowed,
            ipv6_prefix,
            state: Mutex::new(State {
                entries: HashMap::new(),
                last_prune: now,
                last_saturation_log: None,
            }),
            forbidden_log: Mutex::new(ForbiddenLog {
                seen: HashMap::new(),
                last_prune: now,
            }),
            max_tracked,
        }
    }

    /// 別のスレッドが panic してロックが汚れても、状態はそのまま使う
    /// （認証の可否の判断を止めない）。
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 計数用の鍵（グループ化した送信元）。送信元が不明なら `None`。
    fn key(&self, source: Option<IpAddr>) -> Option<IpAddr> {
        source.map(|ip| source_key(ip, self.ipv6_prefix))
    }

    /// REQ-0086 → REQ-0083 の順に判定する（認証より前）。
    pub fn admit(&self, source: Option<IpAddr>) -> Admission {
        // 許可範囲が設定されている時、送信元が分からない要求は通さない
        // （確かめられないものは範囲内と見なさない）。
        if !self.allowed.is_empty() {
            let permitted = source.is_some_and(|ip| self.allowed.iter().any(|c| c.contains(ip)));
            if !permitted {
                self.log_forbidden(source);
                return Admission::Forbidden;
            }
        }
        let key = self.key(source);
        let now = Instant::now();
        let mut ended = Ended::new();
        let mut saturated = None;
        let admission = {
            let mut state = self.lock();
            state.prune_if_due(now, &mut ended);
            match state.entries.get_mut(&key) {
                None => match state.saturation(now, self.max_tracked) {
                    // 表が締め出し中の項目で埋まっている時、新しい送信元は
                    // 追跡できない。追跡できないまま通すと失敗を数えられず
                    // 締め出しを避けられるので、通さない（閉じる側に倒す）。
                    Some(wait) => {
                        saturated = Some((retry_after(wait), state.saturation_log_due(now)));
                        Admission::Allowed
                    }
                    None => Admission::Allowed,
                },
                Some(entry) => {
                    entry.last_seen = Some(now);
                    match entry.locked_until {
                        Some(until) if until > now => Admission::LockedOut {
                            retry_after_secs: retry_after(until - now),
                        },
                        Some(until) => {
                            // 締め出しの終了（REQ-0085）。期限後の最初の要求で記録する。
                            entry.locked_until = None;
                            ended.push((key, entry.locked_source.take(), until));
                            Admission::Allowed
                        }
                        None => Admission::Allowed,
                    }
                }
            }
        };
        // 記録はロックの外で行う。
        log_lockout_ends(&ended, now, self.ipv6_prefix);
        if let Some((retry_after_secs, log_due)) = saturated {
            if log_due {
                warn_saturated(self.max_tracked);
            }
            return Admission::LockedOut { retry_after_secs };
        }
        admission
    }

    /// 認証に失敗した要求を数える（REQ-0083 / 0084 / 0085）。
    ///
    /// 締め出し中の送信元の失敗は数えない（`admit` と記録の間に締め出しが
    /// 始まった並行要求で、締め出しを延ばさないため）。
    pub fn record_failure(&self, source: Option<IpAddr>, path: &str) -> FailureOutcome {
        let key = self.key(source);
        let now = Instant::now();
        let mut ended = Ended::new();
        let (outcome, locked_now) = {
            let mut state = self.lock();
            if let Err(wait) = state.make_room(&key, now, self.max_tracked, &mut ended) {
                let log_due = state.saturation_log_due(now);
                drop(state);
                log_lockout_ends(&ended, now, self.ipv6_prefix);
                if log_due {
                    warn_saturated(self.max_tracked);
                }
                return FailureOutcome::LockedOut {
                    retry_after_secs: retry_after(wait),
                };
            }
            let entry = state.entries.entry(key).or_default();
            entry.last_seen = Some(now);
            match entry.locked_until {
                Some(until) if until > now => {
                    drop(state);
                    log_lockout_ends(&ended, now, self.ipv6_prefix);
                    return FailureOutcome::LockedOut {
                        retry_after_secs: retry_after(until - now),
                    };
                }
                Some(until) => {
                    entry.locked_until = None;
                    ended.push((key, entry.locked_source.take(), until));
                }
                None => {}
            }
            // REQ-0084: 最後の失敗から窓が経っていれば連続失敗を数え直す。
            if entry
                .last_failure
                .is_some_and(|t| now.duration_since(t) >= FAILURE_WINDOW)
            {
                entry.consecutive = 0;
            }
            entry.consecutive += 1;
            entry.last_failure = Some(now);
            // REQ-0083: 窓の中の失敗。
            while entry
                .failures
                .front()
                .is_some_and(|t| now.duration_since(*t) >= FAILURE_WINDOW)
            {
                entry.failures.pop_front();
            }
            entry.failures.push_back(now);
            let locked = entry.failures.len() >= LOCKOUT_THRESHOLD;
            if locked {
                entry.locked_until = Some(now + LOCKOUT_DURATION);
                entry.locked_source = source;
                // 締め出しの後は数え直す。期限後に 1 回の失敗で再び締め出さない。
                entry.failures.clear();
            }
            (
                FailureOutcome::Delay(delay_for(entry.consecutive)),
                (entry.consecutive, locked),
            )
        };
        // 記録はロックの外で行う。トークンの値（示された値を含む）は
        // 記録しない（REQ-0085）。
        log_lockout_ends(&ended, now, self.ipv6_prefix);
        tracing::warn!(
            source = %display_source(source),
            group = %display_group(key, self.ipv6_prefix),
            path = %path,
            consecutive_failures = locked_now.0,
            "管理用待ち受けで認証に失敗しました"
        );
        if locked_now.1 {
            tracing::warn!(
                source = %display_source(source),
                group = %display_group(key, self.ipv6_prefix),
                lockout_secs = LOCKOUT_DURATION.as_secs(),
                "管理用待ち受けの送信元を締め出しました"
            );
        }
        outcome
    }

    /// 認証に成功したら連続失敗（REQ-0084）を数え直す。締め出しの窓
    /// （REQ-0083）の失敗は消さない。
    ///
    /// `admit` を通った後に別の要求の失敗で締め出しが始まっていたら、同じ
    /// ロックの下で検出して [`SuccessOutcome::LockedOut`] を返す（正しい
    /// トークンの要求が締め出しの後に通ると、応答の差から推測の成否が分かる）。
    pub fn record_success(&self, source: Option<IpAddr>) -> SuccessOutcome {
        let key = self.key(source);
        let now = Instant::now();
        let mut state = self.lock();
        if let Some(entry) = state.entries.get_mut(&key) {
            if let Some(until) = entry.locked_until.filter(|until| *until > now) {
                entry.last_seen = Some(now);
                return SuccessOutcome::LockedOut {
                    retry_after_secs: retry_after(until - now),
                };
            }
            entry.consecutive = 0;
            entry.last_failure = None;
            if !entry.is_live(now) {
                state.entries.remove(&key);
            }
        }
        SuccessOutcome::Ok
    }

    /// REQ-0086 の拒否を、同じ送信元（REQ-0083 と同じ単位）につき 1 分に
    /// 1 回まで記録する（走査や誤設定で記録が溢れないように）。トークンや
    /// ヘッダは記録しない。
    fn log_forbidden(&self, source: Option<IpAddr>) {
        if self.forbidden_log_due(source, Instant::now()) {
            tracing::warn!(
                source = %display_source(source),
                group = %display_group(self.key(source), self.ipv6_prefix),
                "許可範囲の外の送信元から管理用待ち受けへ要求がありました（403 で拒否）"
            );
        }
    }

    /// 403 の記録を今出すべきか。出すなら間引きの記録に残す。
    fn forbidden_log_due(&self, source: Option<IpAddr>, now: Instant) -> bool {
        // 範囲外のアドレスを /128 で数えると、攻撃者がアドレスを替えて
        // 間引きと主記憶の上限の両方を避けられる。
        let key = self.key(source);
        let mut log = self
            .forbidden_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if log
            .seen
            .get(&key)
            .is_some_and(|t| now.duration_since(*t) < FORBIDDEN_LOG_INTERVAL)
        {
            return false;
        }
        if log.seen.len() >= self.max_tracked && !log.seen.contains_key(&key) {
            // 満杯の時の全走査は、掃除の間隔につき 1 回まで。そうでないと、
            // 満杯のまま新しい送信元が来るたびに全件を走査してしまう。
            if now.duration_since(log.last_prune) >= PRUNE_INTERVAL {
                log.last_prune = now;
                log.seen
                    .retain(|_, t| now.duration_since(*t) < FORBIDDEN_LOG_INTERVAL);
            }
            // 満杯のままなら、新しい送信元は記録を諦める（主記憶を有界にする）。
            if log.seen.len() >= self.max_tracked {
                return false;
            }
        }
        log.seen.insert(key, now);
        true
    }
}

impl Entry {
    /// 追跡を続ける必要があるか（締め出し中、または窓・連続失敗が有効）。
    fn is_live(&self, now: Instant) -> bool {
        self.locked_until.is_some_and(|until| until > now)
            || self
                .failures
                .back()
                .is_some_and(|t| now.duration_since(*t) < FAILURE_WINDOW)
            || self
                .last_failure
                .is_some_and(|t| now.duration_since(t) < FAILURE_WINDOW)
    }
}

impl State {
    fn prune_if_due(&mut self, now: Instant, ended: &mut Ended) {
        if now.duration_since(self.last_prune) >= PRUNE_INTERVAL {
            self.last_prune = now;
            self.prune_expired(now, ended);
        }
    }

    /// 窓も締め出しも終わった項目を捨てる。締め出しが終わっていた項目は
    /// `ended` へ積む（呼び出し側がロックの外で終了を記録する。要求が来ない
    /// まま期限が過ぎた場合）。
    fn prune_expired(&mut self, now: Instant, ended: &mut Ended) {
        self.entries.retain(|source, entry| {
            if let Some(until) = entry.locked_until.filter(|until| *until <= now) {
                entry.locked_until = None;
                ended.push((*source, entry.locked_source.take(), until));
            }
            entry.is_live(now)
        });
    }

    /// 表が上限に達していて、全ての項目が締め出し中の時、最も早い締め出しの
    /// 終了までの時間（1 秒以上）。そうでなければ `None`。
    fn saturation(&self, now: Instant, cap: usize) -> Option<Duration> {
        if self.entries.len() < cap {
            return None;
        }
        let mut earliest: Option<Instant> = None;
        for entry in self.entries.values() {
            let until = entry.locked_until.filter(|until| *until > now)?;
            earliest = Some(earliest.map_or(until, |e| e.min(until)));
        }
        earliest.map(|e| (e - now).max(Duration::from_secs(1)))
    }

    /// 満杯の警告を今出すべきか（掃除の間隔につき 1 回まで）。出すなら時刻を残す。
    fn saturation_log_due(&mut self, now: Instant) -> bool {
        if self
            .last_saturation_log
            .is_some_and(|t| now.duration_since(t) < PRUNE_INTERVAL)
        {
            return false;
        }
        self.last_saturation_log = Some(now);
        true
    }

    /// 新しい送信元を足す前に、上限を超えないよう場所を空ける。
    ///
    /// 締め出し中の項目は捨てない（捨てると締め出しが期限前に解ける。REQ-0083）。
    /// 全てが締め出し中で場所を空けられない時は `Err(待つべき時間)`。呼び出し側は
    /// 新しい送信元を締め出し中として扱う（閉じる側に倒す）。
    fn make_room(
        &mut self,
        source: &Option<IpAddr>,
        now: Instant,
        cap: usize,
        ended: &mut Ended,
    ) -> Result<(), Duration> {
        if self.entries.len() < cap || self.entries.contains_key(source) {
            return Ok(());
        }
        self.prune_expired(now, ended);
        if self.entries.len() < cap {
            return Ok(());
        }
        // 締め出し中でないもののうち、最後の活動が最も古いものを捨てる。
        let victim = self
            .entries
            .iter()
            .filter(|(_, e)| !e.locked_until.is_some_and(|until| until > now))
            .min_by_key(|(_, e)| e.last_seen)
            .map(|(k, _)| *k);
        match victim {
            Some(victim) => {
                self.entries.remove(&victim);
                Ok(())
            }
            None => Err(self.saturation(now, cap).unwrap_or(Duration::from_secs(1))),
        }
    }
}

fn warn_saturated(cap: usize) {
    tracing::warn!(
        tracked = cap,
        "管理用待ち受けの追跡の表が締め出し中の送信元で埋まりました。新しい送信元は締め出し中として扱います"
    );
}

fn display_source(source: Option<IpAddr>) -> String {
    source.map_or_else(|| "不明".to_string(), |ip| ip.to_string())
}

/// 計数の鍵の表示。IPv6 は `2001:db8:1:2::/64` の形、IPv4 はアドレスのまま。
fn display_group(key: Option<IpAddr>, ipv6_prefix: u8) -> String {
    match key {
        Some(IpAddr::V6(v6)) => format!("{v6}/{ipv6_prefix}"),
        other => display_source(other),
    }
}

fn log_lockout_ends(ended: &Ended, now: Instant, ipv6_prefix: u8) {
    for (key, source, until) in ended {
        // 終了は期限後の最初の要求か掃除で気づくので、実際の終了時刻は
        // 記録の時刻より前になる。何秒前に終わっていたかを添える。
        tracing::warn!(
            source = %display_source(*source),
            group = %display_group(*key, ipv6_prefix),
            ended_secs_ago = now.saturating_duration_since(*until).as_secs(),
            "管理用待ち受けの送信元の締め出しを終了しました"
        );
    }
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
    fn ipv4_mapped_cidr_is_an_ipv4_range_with_prefix_minus_96() {
        // ::ffff:192.168.1.0/120 は 192.168.1.0/24 と同じ
        let net: Cidr = "::ffff:192.168.1.0/120".parse().unwrap();
        assert_eq!(net, "192.168.1.0/24".parse().unwrap());
        assert!(net.contains("192.168.1.5".parse().unwrap()));
        assert!(net.contains("::ffff:192.168.1.5".parse().unwrap()));
        assert!(!net.contains("192.168.2.5".parse().unwrap()));
        assert!(!net.contains("8.8.8.8".parse().unwrap()));
        // /96 は IPv4 全体（/0 相当）として受け付ける
        let all: Cidr = "::ffff:0.0.0.0/96".parse().unwrap();
        assert!(all.contains("8.8.8.8".parse().unwrap()));
        // /128 は 1 アドレス
        let one: Cidr = "::ffff:10.0.0.1/128".parse().unwrap();
        assert!(one.contains("10.0.0.1".parse().unwrap()));
        assert!(!one.contains("10.0.0.2".parse().unwrap()));
        // 96 ビットより短い接頭辞は IPv4 の範囲として表せないので拒否する
        for bad in [
            "::ffff:10.0.0.0/8",
            "::ffff:10.0.0.0/95",
            "::ffff:10.0.0.0/0",
        ] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad}");
        }
    }

    #[test]
    fn mask_never_panics_on_any_prefix() {
        for prefix in 0..=u8::MAX {
            let _ = mask("192.168.1.0".parse().unwrap(), prefix);
            let _ = mask("::1".parse().unwrap(), prefix);
        }
    }

    #[test]
    fn delay_doubles_up_to_the_cap() {
        let secs: Vec<f64> = (1..=7).map(|n| delay_for(n).as_secs_f64()).collect();
        assert_eq!(secs, [0.5, 1.0, 2.0, 4.0, 5.0, 5.0, 5.0]);
    }

    fn ip(text: &str) -> Option<IpAddr> {
        Some(text.parse().unwrap())
    }

    /// 表の項目を作る。`locked`: 締め出し中か、`age`: 最後の活動からの経過。
    fn entry(now: Instant, locked: bool, age_secs: u64) -> Entry {
        let seen = now - Duration::from_secs(age_secs);
        Entry {
            failures: VecDeque::from([seen]),
            consecutive: 1,
            last_failure: Some(seen),
            locked_until: locked.then(|| now + LOCKOUT_DURATION),
            locked_source: None,
            last_seen: Some(seen),
        }
    }

    fn state_with(entries: Vec<(&str, Entry)>, now: Instant) -> State {
        State {
            entries: entries.into_iter().map(|(k, e)| (ip(k), e)).collect(),
            last_prune: now,
            last_saturation_log: None,
        }
    }

    /// 上限に達した時、期限切れの項目を先に捨てる（生きている項目は残す）。
    #[tokio::test(start_paused = true)]
    async fn make_room_drops_expired_entries_first() {
        let now = Instant::now();
        tokio::time::advance(FAILURE_WINDOW + Duration::from_secs(10)).await;
        let later = Instant::now();
        // 期限切れの項目は、窓の記録は古いが最後の活動は最も新しい（最後の活動で
        // 選ぶと、生きている項目の方が先に捨てられてしまう配置）。
        let mut expired = entry(now, false, 0);
        expired.last_seen = Some(later);
        let mut state = state_with(
            vec![
                ("10.0.0.1", expired),
                ("10.0.0.2", entry(later, false, 50)), // 生きている
                ("10.0.0.3", entry(later, true, 100)), // 締め出し中
            ],
            later,
        );
        let mut ended = Ended::new();
        state
            .make_room(&ip("10.0.0.9"), later, 3, &mut ended)
            .unwrap();
        assert!(!state.entries.contains_key(&ip("10.0.0.1")));
        assert!(state.entries.contains_key(&ip("10.0.0.2")));
        assert!(state.entries.contains_key(&ip("10.0.0.3")));
    }

    /// 期限切れが無ければ、締め出し中でないもののうち最後の活動が最も古い項目を
    /// 捨てる。締め出し中の項目は、より古くても残す。
    #[tokio::test(start_paused = true)]
    async fn make_room_evicts_oldest_non_locked_and_keeps_locked() {
        let now = Instant::now();
        let mut state = state_with(
            vec![
                ("10.0.0.1", entry(now, true, 200)), // 締め出し中で最も古い
                ("10.0.0.2", entry(now, false, 50)), // 捨てる対象（非締め出しで最古）
                ("10.0.0.3", entry(now, false, 10)),
            ],
            now,
        );
        let mut ended = Ended::new();
        state
            .make_room(&ip("10.0.0.9"), now, 3, &mut ended)
            .unwrap();
        assert_eq!(state.entries.len(), 2);
        assert!(
            state.entries.contains_key(&ip("10.0.0.1")),
            "締め出し中は残す"
        );
        assert!(!state.entries.contains_key(&ip("10.0.0.2")));
        assert!(state.entries.contains_key(&ip("10.0.0.3")));
    }

    /// 全てが締め出し中なら何も捨てず、新しい送信元は拒む（待つ時間は最も早い
    /// 終了まで）。既に追跡中の送信元の更新は通る。
    #[tokio::test(start_paused = true)]
    async fn make_room_never_evicts_locked_entries_and_rejects_new_source() {
        let now = Instant::now();
        let mut state = state_with(
            vec![
                ("10.0.0.1", entry(now, true, 30)),
                ("10.0.0.2", entry(now, true, 90)),
                ("10.0.0.3", entry(now, true, 60)),
            ],
            now,
        );
        let mut ended = Ended::new();
        let wait = state
            .make_room(&ip("10.0.0.9"), now, 3, &mut ended)
            .unwrap_err();
        assert_eq!(wait, LOCKOUT_DURATION);
        assert_eq!(state.entries.len(), 3);
        // 既に追跡中の送信元の更新では何もしない
        assert!(state.make_room(&ip("10.0.0.1"), now, 3, &mut ended).is_ok());
        // 終了まで 1 秒未満でも待ちは 1 秒以上
        let mut almost = entry(now, true, 0);
        almost.locked_until = Some(now + Duration::from_millis(100));
        state.entries.insert(ip("10.0.0.2"), almost);
        let wait = state
            .make_room(&ip("10.0.0.9"), now, 3, &mut ended)
            .unwrap_err();
        assert_eq!(wait, Duration::from_secs(1));
    }

    /// cap=2 が締め出し中で埋まると、3 つ目の送信元は拒まれ、締め出し中の 2 つは
    /// 期限まで解けない。期限後は 3 つ目も通る。
    #[tokio::test(start_paused = true)]
    async fn saturated_table_fails_closed_and_keeps_lockouts_until_expiry() {
        let guard = AdminGuard::with_capacity(Vec::new(), 64, 2);
        let a = ip("198.51.100.1");
        let b = ip("198.51.100.2");
        let c = ip("198.51.100.3");
        for src in [a, b] {
            for _ in 0..LOCKOUT_THRESHOLD {
                guard.record_failure(src, "/x");
            }
        }
        assert!(matches!(guard.admit(a), Admission::LockedOut { .. }));
        assert!(matches!(guard.admit(b), Admission::LockedOut { .. }));
        // 新しい送信元は、admit でも record_failure でも締め出し中として扱う
        assert!(matches!(guard.admit(c), Admission::LockedOut { .. }));
        assert!(matches!(
            guard.record_failure(c, "/x"),
            FailureOutcome::LockedOut { .. }
        ));
        assert_eq!(guard.lock().entries.len(), 2, "c は追跡しない");
        tokio::time::advance(LOCKOUT_DURATION - Duration::from_secs(1)).await;
        assert!(matches!(guard.admit(a), Admission::LockedOut { .. }));
        assert!(matches!(guard.admit(b), Admission::LockedOut { .. }));
        assert!(matches!(guard.admit(c), Admission::LockedOut { .. }));
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(matches!(guard.admit(c), Admission::Allowed));
        assert!(matches!(guard.admit(a), Admission::Allowed));
    }

    /// 守り全体でも上限を超えず、締め出し中の送信元は押し出されない。
    #[tokio::test(start_paused = true)]
    async fn guard_keeps_locked_source_when_table_is_full() {
        let guard = AdminGuard::with_capacity(Vec::new(), 64, 3);
        let victim = ip("198.51.100.5");
        for _ in 0..LOCKOUT_THRESHOLD {
            guard.record_failure(victim, "/x");
        }
        for i in 1..=10 {
            guard.record_failure(ip(&format!("203.0.113.{i}")), "/x");
        }
        assert!(guard.lock().entries.len() <= 3);
        assert!(matches!(guard.admit(victim), Admission::LockedOut { .. }));
    }

    /// 403 の記録の間引きは、IPv6 では同じ /64 を 1 つの送信元として行う
    /// （アドレスを替えても記録の頻度と主記憶の使用量を増やせない）。
    #[tokio::test(start_paused = true)]
    async fn forbidden_log_throttle_groups_by_source_key() {
        let guard = AdminGuard::new(Vec::new(), 64);
        let now = Instant::now();
        assert!(guard.forbidden_log_due(ip("2001:db8:1:2::1"), now));
        assert!(
            !guard.forbidden_log_due(ip("2001:db8:1:2::2"), now),
            "同じ /64"
        );
        assert!(
            guard.forbidden_log_due(ip("2001:db8:1:3::1"), now),
            "別の /64"
        );
        assert_eq!(guard.forbidden_log.lock().unwrap().seen.len(), 2);
        // 間隔が過ぎれば同じ /64 でも再び記録する
        tokio::time::advance(FORBIDDEN_LOG_INTERVAL).await;
        assert!(guard.forbidden_log_due(ip("2001:db8:1:2::3"), Instant::now()));
        // /128 ならアドレスごと
        let exact = AdminGuard::new(Vec::new(), 128);
        let now = Instant::now();
        assert!(exact.forbidden_log_due(ip("2001:db8:1:2::1"), now));
        assert!(exact.forbidden_log_due(ip("2001:db8:1:2::2"), now));
    }

    /// 403 の記録の表が満杯の時は、新しい送信元の記録を諦める。期限切れの項目を
    /// 掃除して場所を空けるのは、掃除の間隔が過ぎた後だけ。
    #[tokio::test(start_paused = true)]
    async fn forbidden_log_when_full_skips_new_keys_until_prune_is_due() {
        let guard = AdminGuard::with_capacity(Vec::new(), 64, 2);
        let t0 = Instant::now();
        assert!(guard.forbidden_log_due(ip("10.0.0.1"), t0));
        assert!(guard.forbidden_log_due(ip("10.0.0.2"), t0));
        assert!(!guard.forbidden_log_due(ip("10.0.0.3"), t0), "満杯");
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(
            !guard.forbidden_log_due(ip("10.0.0.3"), Instant::now()),
            "項目は有効で、掃除の間隔も経っていない"
        );
        assert_eq!(guard.forbidden_log.lock().unwrap().seen.len(), 2);
        tokio::time::advance(PRUNE_INTERVAL).await;
        assert!(
            guard.forbidden_log_due(ip("10.0.0.3"), Instant::now()),
            "掃除の間隔が過ぎて、期限切れの項目が捨てられた"
        );
        assert_eq!(guard.forbidden_log.lock().unwrap().seen.len(), 1);
    }
}
