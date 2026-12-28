//! 待ち受け（平文・TLS）と、その期限・接続数の上限（REQ-0054 / REQ-0089 / REQ-0096 / REQ-0097）。
//!
//! 接続の受け入れから要求の処理までを自前で駆動する。`axum::serve` や
//! `axum_server` は、ヘッダの読み取りの期限や同時接続数の上限を持たず、
//! 要求の先頭を送らない（または極端に遅く送る）接続が資源を占有し続けられる
//! ため。
//!
//! # 接続数の上限の意味
//!
//! 全体の上限（REQ-0089）に達している間は `accept` を呼ばない（受け入れを
//! 待たせる）。超過分の接続は OS の待ち行列（バックログ）に置かれたままで、
//! 保持中の接続が閉じて空きができてから受け入れて処理する。接続を受け入れて
//! から閉じる方式にしないのは、正当なクライアントの接続を無用に失敗させず、
//! 受け入れ済みの接続（ファイル記述子と処理の資源）の数を上限で抑えられる
//! ため。
//!
//! 一方、送信元ごとの上限（REQ-0097）と管理用の許可範囲（REQ-0086）は、
//! 受け入れた直後（TLS やヘッダの読み取りより前）に判定し、超過・範囲外の
//! 接続は即座に閉じる。これらは正当な利用者の通常の振る舞いの範囲を超える
//! 接続なので待たせる意味が無く、全体の枠を使わせないことが目的のため。
//!
//! # 進まない入出力の打ち切り（REQ-0096）
//!
//! ソケットへの書き込みが `Pending` のまま進まない時間と、要求本文の
//! 読み取りが進まない時間を、それぞれ期限で測る。測るのは「進捗が無い
//! 時間」で、転送が遅くても進んでいれば打ち切らない。
//!
//! 進んでいるかどうかは、Linux では TCP の確認応答済みバイト数
//! （`TCP_INFO` の `tcpi_bytes_acked`）で確かめる。送信バッファが十分に空く
//! まで書き込み可能が通知されない OS の挙動（Linux は空きがおよそ半分に
//! なるまで）のため、読み手が遅いと、データが進んでいても `poll_write` が
//! 長く `Pending` のままになるため。期限に達したとき、測り始めてから
//! [`MIN_PROGRESS_BYTES`] 以上が確認応答されていれば測り直す。Linux 以外では
//! この確認ができないので、書き込みが `Pending` のままの時間だけで判断する
//! （遅い読み手は、送信バッファの空きが戻るまで打ち切られうる）。
//!
//! h2 では、応答が h2 のフロー制御で止まっていてもソケットの書き込みは
//! `Pending` にならない。そこで、応答の本文が「データを渡したのに（または
//! 応答を返したのに）次に poll されない」時間も同じ期限で測る
//! （[`ConnState`]）。本文自身が上流やディスクを待っている間（poll された
//! うえで `Pending`）は含めない。

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum_server::tls_rustls::RustlsConfig;
use bytes::Bytes;
use hyper::body::{Frame, Incoming, SizeHint};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore};
use tokio::time::{Instant, Sleep};
use tower::Service;

use super::admin_guard::{source_key, Cidr, DEFAULT_IPV6_PREFIX};
use crate::config::{
    DEFAULT_IO_STALL_TIMEOUT_SECS, DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_CONNECTIONS_PER_SOURCE,
};

/// REQ-0096: 期限に達したとき、測り始めてからこれだけ確認応答されていれば
/// 「進んでいる」とみなして測り直す（Linux のみ）。制御フレーム（PING の
/// 応答など）の数十バイトでは足りず、正常に遅い読み手（数 KB/s 以上）は
/// 満たす大きさ。
const MIN_PROGRESS_BYTES: u64 = 4096;

/// REQ-0096: 1 つの本文の待ちを、TCP が進んでいることを理由に測り直せる長さの
/// 上限（期限の何倍まで待つか）。接続全体の確認応答は他のストリームの転送でも
/// 進むため、窓が 0 のストリームがその陰に隠れ続けるのを防ぐ。1 つの断片の
/// 受け入れに期限の 10 倍かかる相手は、止まっているとみなす。
const STALL_REARM_LIMIT: u32 = 10;

/// REQ-0089 / REQ-0096: 1 回の書き込みがこの大きさ以上なら、応答のデータを
/// 書いたとみなす（PING の応答などの制御フレームだけの書き込みは数十バイトで、
/// 数えない）。
const DATA_WRITE_BYTES: usize = 1024;

/// REQ-0089: `graceful_shutdown` の後、処理中の要求が無い接続を捨てるまでの
/// 猶予の上限。穏やかに閉じない相手を、期限を伸ばしすぎずに捨てる。
const SHUTDOWN_GRACE_MAX: Duration = Duration::from_secs(5);

/// REQ-0089: h2 の接続 1 本で同時に処理する要求（ストリーム）の数。
/// 既定は無制限に近く、1 本の接続が全体の接続数の上限をすり抜けて処理中の
/// 要求（上流の取得や blob のファイル）を積み上げられるため。通常のクライアントは
/// 並列の層の取得を数本から十数本に絞る。超える要求は、クライアントの h2 実装が
/// 空きを待って送る。
pub const H2_MAX_CONCURRENT_STREAMS: u32 = 16;

/// REQ-0089: 要求のヘッダの読み取りの期限の既定。
pub const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// 待ち受けの期限と上限（REQ-0089 / REQ-0096 / REQ-0097）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerLimits {
    /// 要求のヘッダを読み終えるまでの期限。超えた接続は打ち切る。TLS では
    /// ハンドシェイクの完了までも同じ期限に含める。
    pub header_read_timeout: Duration,
    /// 同時に保持する接続数の上限。
    pub max_connections: usize,
    /// REQ-0096: 書き込み・要求本文の読み取りが進まない状態がこの時間続いた
    /// 接続を打ち切る。
    pub io_stall_timeout: Duration,
    /// REQ-0097: 同じ送信元から同時に保持する接続数の上限。
    pub max_connections_per_source: usize,
    /// REQ-0097: 「同じ送信元」とみなす IPv6 の接頭辞長（IPv4 はアドレスごと）。
    pub source_ipv6_prefix: u8,
    /// REQ-0086: 許可する送信元の範囲（管理用）。空なら受け入れ時には絞らない。
    /// 範囲外の接続は、受け入れた直後に閉じる。
    pub allowed_sources: Vec<Cidr>,
}

impl Default for ListenerLimits {
    fn default() -> Self {
        Self {
            header_read_timeout: DEFAULT_HEADER_READ_TIMEOUT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            io_stall_timeout: Duration::from_secs(DEFAULT_IO_STALL_TIMEOUT_SECS),
            max_connections_per_source: DEFAULT_MAX_CONNECTIONS_PER_SOURCE,
            source_ipv6_prefix: DEFAULT_IPV6_PREFIX,
            allowed_sources: Vec::new(),
        }
    }
}

/// 既に bind 済みの `TcpListener` に対して TLS で待ち受ける。
///
/// 呼び出し側が listener を用意する形にしているのは、テストで OS に
/// 空きポートを選ばせたうえ（`TcpListener::bind("127.0.0.1:0")`）で、実際に
/// 割り当てられたアドレスを `local_addr()` から取得できるようにするため。
pub async fn serve_tls_on(
    listener: std::net::TcpListener,
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
    app: axum::Router,
) -> std::io::Result<()> {
    serve_tls_on_with_limits(
        listener,
        cert_path,
        key_path,
        app,
        ListenerLimits::default(),
    )
    .await
}

/// [`serve_tls_on`] に期限と上限（REQ-0089）を指定する版。
pub async fn serve_tls_on_with_limits(
    listener: std::net::TcpListener,
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
    app: axum::Router,
    limits: ListenerLimits,
) -> std::io::Result<()> {
    // 証明書と鍵の読み込みは `axum_server` のものをそのまま使う（ALPN も
    // 同じ設定になる）。接続の駆動だけを自前にする。
    let config = RustlsConfig::from_pem_file(cert_path, key_path).await?;
    let acceptor = tokio_rustls::TlsAcceptor::from(config.get_inner());
    accept_loop(listener, Some(acceptor), app, limits).await
}

/// `listener` で `app` を配信する。TLS が設定されていれば TLS で
/// 待ち受ける（REQ-0054）。期限と上限は既定値。
pub async fn serve(
    listener: std::net::TcpListener,
    tls: Option<(std::path::PathBuf, std::path::PathBuf)>,
    app: axum::Router,
) -> std::io::Result<()> {
    serve_with_limits(listener, tls, app, ListenerLimits::default()).await
}

/// [`serve`] に期限と上限（REQ-0089）を指定する版。
pub async fn serve_with_limits(
    listener: std::net::TcpListener,
    tls: Option<(std::path::PathBuf, std::path::PathBuf)>,
    app: axum::Router,
    limits: ListenerLimits,
) -> std::io::Result<()> {
    match tls {
        Some((cert, key)) => serve_tls_on_with_limits(listener, cert, key, app, limits).await,
        None => accept_loop(listener, None, app, limits).await,
    }
}

/// 受け入れの失敗が、その接続だけの問題（相手が待ち行列の中で切った、
/// 接続に伴う経路の通知など）か。そうなら待たずに次の接続を受け入れる。
/// ファイル記述子の枯渇（EMFILE / ENFILE / ENOBUFS / ENOMEM）のような、
/// 待たないと同じ失敗を繰り返す失敗とは区別する（hyper / tokio の
/// 受け入れの扱いと同じ分類）。
fn is_per_connection_accept_error(err: &std::io::Error) -> bool {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionRefused, ConnectionReset};
    if matches!(
        err.kind(),
        ConnectionAborted | ConnectionReset | ConnectionRefused
    ) {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        // accept(2) は、新しい接続に伴うネットワーク側の失敗（Linux の man に
        // 挙げられたもの）をそのまま返すことがある。
        let per_connection = [
            libc::ENETDOWN,
            libc::EPROTO,
            libc::ENOPROTOOPT,
            libc::EHOSTDOWN,
            libc::EHOSTUNREACH,
            libc::EOPNOTSUPP,
            libc::ENETUNREACH,
        ];
        if per_connection.contains(&code) {
            return true;
        }
        #[cfg(target_os = "linux")]
        if code == libc::ENONET {
            return true;
        }
    }
    false
}

async fn accept_loop(
    listener: std::net::TcpListener,
    tls: Option<tokio_rustls::TlsAcceptor>,
    app: axum::Router,
    limits: ListenerLimits,
) -> std::io::Result<()> {
    // `tokio` の `TcpListener::from_std` はブロッキングモードの listener を
    // 受け付けない（非同期ランタイムに登録できないため）。呼び出し側に
    // この前提を強いないよう、ここで明示的に切り替える。
    listener.set_nonblocking(true)?;
    let listener = tokio::net::TcpListener::from_std(listener)?;
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let sources = Arc::new(SourceCounts::new(
        limits.max_connections_per_source,
        limits.source_ipv6_prefix,
    ));
    let allowed_sources: Arc<[Cidr]> = limits.allowed_sources.clone().into();
    loop {
        // 空きを得てから受け入れる。上限の間は受け入れを待たせる。
        let permit = Arc::clone(&slots)
            .acquire_owned()
            .await
            .expect("接続数の上限の Semaphore は閉じない");
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) if is_per_connection_accept_error(&err) => continue,
            Err(err) => {
                // ファイル記述子の枯渇など、一時的な失敗。待ち受けは止めない
                // （同じ失敗で busy loop にならないよう少し待つ）。
                tracing::warn!(%err, "接続の受け入れに失敗しました");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        // REQ-0086: 許可範囲の外は、TLS もヘッダの読み取りもせずに閉じる。
        // 要求の段階の判定（403）は別に残してあり、これは占有を防ぐ前段。
        if !allowed_sources.is_empty() && !allowed_sources.iter().any(|c| c.contains(peer.ip())) {
            tracing::debug!(%peer, "許可範囲外の送信元の接続を閉じました");
            continue;
        }
        // REQ-0097: 同じ送信元の接続が上限に達していたら、即座に閉じる。
        // 閉じた接続の `permit` は、ここで（`continue` により）直ちに返る。
        let Some(source_permit) = sources.try_acquire(peer.ip()) else {
            tracing::debug!(%peer, "送信元ごとの接続数の上限に達したため接続を閉じました");
            continue;
        };
        let app = app.clone();
        let tls = tls.clone();
        let conn_limits = ConnLimits {
            header_read_timeout: limits.header_read_timeout,
            io_stall_timeout: limits.io_stall_timeout,
        };
        tokio::spawn(async move {
            // 接続が終わる（または打ち切られる）まで枠を保持する。
            let _permit = permit;
            let _source_permit = source_permit;
            serve_connection(stream, peer, tls, app, conn_limits).await;
        });
    }
}

/// 送信元ごとの同時接続数（REQ-0097）。「同じ送信元」は、IPv4 はアドレス、
/// IPv6 は上位 `prefix` ビットが同じもの（REQ-0083 / 0084 の締め出しと
/// 同じ単位。`source_key`）。表の大きさは全体の接続数の上限で抑えられる
/// （0 になった項目は消す）。
struct SourceCounts {
    max: usize,
    prefix: u8,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

impl SourceCounts {
    fn new(max: usize, prefix: u8) -> Self {
        Self {
            max,
            prefix,
            counts: Mutex::new(HashMap::new()),
        }
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<SourcePermit> {
        let key = source_key(ip, self.prefix);
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let count = counts.entry(key).or_insert(0);
        if *count >= self.max {
            return None;
        }
        *count += 1;
        Some(SourcePermit {
            owner: Arc::clone(self),
            key,
        })
    }
}

/// 送信元ごとの枠。Drop で返す。
struct SourcePermit {
    owner: Arc<SourceCounts>,
    key: IpAddr,
}

impl Drop for SourcePermit {
    fn drop(&mut self) {
        let mut counts = self.owner.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = counts.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

#[derive(Clone, Copy)]
struct ConnLimits {
    header_read_timeout: Duration,
    io_stall_timeout: Duration,
}

/// 接続のソケットを指す識別子（TCP の進捗を問い合わせるのに使う）。
#[cfg(unix)]
type SockId = std::os::fd::RawFd;
#[cfg(not(unix))]
type SockId = ();

#[cfg(unix)]
fn sock_id<T: std::os::fd::AsRawFd>(stream: &T) -> SockId {
    stream.as_raw_fd()
}
#[cfg(not(unix))]
fn sock_id<T>(_stream: &T) -> SockId {}

/// ソケットに送ったデータのうち、相手に確認応答されたバイト数の累計
/// （`TCP_INFO` の `tcpi_bytes_acked`）。Linux 以外、または取得に失敗したら
/// `None`（呼び出し側は進捗を確かめられないものとして扱う）。
///
/// `sock` は、接続を保持している間だけ渡す（接続を閉じた後の記述子を渡さない）。
#[cfg(target_os = "linux")]
fn acked_bytes(sock: SockId) -> Option<u64> {
    // `struct tcp_info` の `tcpi_bytes_acked`（カーネル 4.1 以降）の位置。
    // u8 × 8、u32 × 24 の次の u64 が、pacing_rate・max_pacing_rate・bytes_acked の順。
    const BYTES_ACKED_OFFSET: usize = 8 + 24 * 4 + 2 * 8;
    let mut buf = [0u8; 256];
    let mut len = buf.len() as libc::socklen_t;
    // SAFETY: `buf` と `len` は有効で、`len` は `buf` の大きさを超えない。
    // 記述子が不正でも、失敗が返るだけでメモリは壊れない。
    let rc = unsafe {
        libc::getsockopt(
            sock,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 || (len as usize) < BYTES_ACKED_OFFSET + 8 {
        return None;
    }
    let bytes = buf[BYTES_ACKED_OFFSET..BYTES_ACKED_OFFSET + 8]
        .try_into()
        .ok()?;
    Some(u64::from_ne_bytes(bytes))
}

#[cfg(not(target_os = "linux"))]
fn acked_bytes(_sock: SockId) -> Option<u64> {
    None
}

/// ソケットへの書き込みの様子（`StallIo` が更新し、`ConnState` が読む）。
#[derive(Default)]
struct IoProgress {
    /// 書いた応答のデータ（[`DATA_WRITE_BYTES`] 以上の書き込み）の累計。
    written: AtomicU64,
    /// 書き込みが `Pending` で、書き出せていないデータが残っている間は `true`。
    blocked: AtomicBool,
    /// ソケットを閉じ始めたら `true`。接続より後に終わる要求（h2 のストリーム）が、
    /// 閉じた記述子へ問い合わせないようにする。問い合わせる間は錠を持つので、
    /// 閉じる処理と重ならない。
    closed: Mutex<bool>,
}

/// 1 つの接続の、処理中の要求の数とアイドルの開始時刻（REQ-0089）、および
/// 本文が poll されないまま待っている応答（h2。REQ-0096）。
///
/// 「要求を 1 件も処理していない状態」が `header_read_timeout` 続いた接続を
/// 閉じるために使う。開始時刻は接続を受けた時刻で、TLS のハンドシェイクに
/// 使った時間も期限に含まれる（最初の要求のヘッダまでの残り時間になる）。
/// h2 は hyper 側に要求の合間の期限が無いため、TLS の HTTP/1.1 と同様に
/// この追跡で補う。
struct ConnState {
    inner: Mutex<ConnInner>,
    changed: Notify,
    /// 確認応答済みバイト数の取得（テストで差し替える）。
    probe: Box<dyn Fn() -> Option<u64> + Send + Sync>,
    /// 書き込みの様子。応答の本文を渡し終えた後も、書き出されていないデータが残って
    /// いることがあるので、アイドルの判定が「書き出しが進んでいない」ことを確かめるのに使う。
    io: Arc<IoProgress>,
    /// 応答の本文の待ち（`awaiting`）を数えるか。h2 だけ。HTTP/1.1 は、本文を
    /// 送れない間はソケットの書き込みが `Pending` になるので `StallIo` が測る。
    track_awaiting: AtomicBool,
}

struct ConnInner {
    active: usize,
    idle_since: Instant,
    /// アイドルが始まった（または延ばした）ときの `written` と確認応答済みバイト数。
    idle_mark: u64,
    idle_acked: Option<u64>,
    /// h2 で応答の本文を持つ要求（id 別）。値は「本文が送れる状態なのに poll
    /// されない」待ちの始まり。本文自身が `Pending` の間は `None`。
    bodies: HashMap<u64, Option<Instant>>,
    next_id: u64,
    stall: StallPeriod,
}

/// 本文の待ちが進んでいるかの測定。待ちの始まりから少し（`stall_tick`）
/// 経ったところで確認応答済みバイト数を控え、期限に達したときの増加で
/// 判断する（控えを待ちの始まりそのものに取ると、本文を渡すたびに
/// システムコールが要るため）。
struct StallPeriod {
    start: Instant,
    acked: Option<u64>,
    sampled: bool,
}

/// 本文の待ちの測定で、控えを取るまでの遅れと、待ちが無いときの見直しの間隔。
fn stall_tick(timeout: Duration) -> Duration {
    (timeout / 10).min(Duration::from_millis(250))
}

impl ConnState {
    fn new(started: Instant, sock: SockId) -> Arc<Self> {
        Self::with_probe(started, Box::new(move || acked_bytes(sock)))
    }

    fn with_probe(
        started: Instant,
        probe: Box<dyn Fn() -> Option<u64> + Send + Sync>,
    ) -> Arc<Self> {
        Arc::new(Self {
            probe,
            io: Arc::new(IoProgress::default()),
            inner: Mutex::new(ConnInner {
                active: 0,
                idle_since: started,
                idle_mark: 0,
                idle_acked: None,
                bodies: HashMap::new(),
                next_id: 0,
                stall: StallPeriod {
                    start: started,
                    acked: None,
                    sampled: false,
                },
            }),
            changed: Notify::new(),
            track_awaiting: AtomicBool::new(false),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ConnInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 要求の処理の開始。返す値を（応答の本文を送り終えるまで）保持する。
    fn begin(self: &Arc<Self>) -> ActiveRequest {
        self.lock().active += 1;
        ActiveRequest(Arc::clone(self))
    }

    /// 接続の確立（TLS のハンドシェイク）が済んだ。ここまでの書き込みは
    /// アイドルの間の進捗に数えない。
    fn mark_idle(&self) {
        let written = self.io.written.load(Ordering::Relaxed);
        let acked = (self.probe)();
        let mut inner = self.lock();
        inner.idle_mark = written;
        inner.idle_acked = acked;
    }

    /// アイドルの期限に達したとき、応答のデータの書き出しがまだ進んでいれば、
    /// アイドルを測り直して `true`。本文を渡し終えた（`Body` が捨てられた）後も、
    /// hyper の書き込みバッファや h2 の送信の待ち行列に未送信のデータが残るため、
    /// それを「アイドル」として切らないための確認。進んだとみなすのは、応答の
    /// データの書き込みが増えたとき、または書き込みが待ちのまま（未送信のデータが
    /// ある）で TCP の確認応答が進んだとき（遅い読み手は、送信バッファの空きが
    /// 戻るまで書き込みが進まない）。制御フレームだけでは進んだとみなさない。
    fn extend_idle_if_writing(&self) -> bool {
        let written = self.io.written.load(Ordering::Relaxed);
        let blocked = self.io.blocked.load(Ordering::Relaxed);
        let mut inner = self.lock();
        if inner.active != 0 {
            return false;
        }
        let acked = if blocked { (self.probe)() } else { None };
        let wrote = written >= inner.idle_mark.saturating_add(MIN_PROGRESS_BYTES);
        let acked_up = matches!((inner.idle_acked, acked),
            (Some(before), Some(after)) if after >= before.saturating_add(MIN_PROGRESS_BYTES));
        if wrote || acked_up {
            inner.idle_since = Instant::now();
            inner.idle_mark = written;
            inner.idle_acked = acked.or(inner.idle_acked);
            return true;
        }
        false
    }

    /// アイドルが始まった時刻。処理中の要求があれば `None`。
    fn idle_since(&self) -> Option<Instant> {
        let inner = self.lock();
        (inner.active == 0).then_some(inner.idle_since)
    }

    /// 応答を返した。ここから最初の poll までが待ち。
    fn register_body(&self) -> u64 {
        let id = {
            let mut inner = self.lock();
            inner.next_id += 1;
            let id = inner.next_id;
            inner.bodies.insert(id, Some(Instant::now()));
            id
        };
        self.changed.notify_one();
        id
    }

    /// 本文が poll された（以降、本文自身の `Pending` は待ちに含めない）。
    fn body_polled(&self, id: u64) {
        if let Some(entry) = self.lock().bodies.get_mut(&id) {
            *entry = None;
        }
    }

    /// 本文がデータを渡した。次に poll されるまでが待ち。
    fn body_yielded(&self, id: u64) {
        if let Some(entry) = self.lock().bodies.get_mut(&id) {
            *entry = Some(Instant::now());
        }
    }

    fn body_dropped(&self, id: u64) {
        self.lock().bodies.remove(&id);
    }

    /// 次に本文の待ちを確かめる時刻。本文を持つ要求が無ければ `None`。
    fn next_stall_check(&self, timeout: Duration) -> Option<Instant> {
        let mut inner = self.lock();
        if inner.bodies.is_empty() {
            return None;
        }
        let tick = stall_tick(timeout);
        let Some(earliest) = inner.bodies.values().flatten().min().copied() else {
            return Some(Instant::now() + tick);
        };
        if inner.stall.sampled && earliest > inner.stall.start {
            // 待ちが解けた（本文が poll された）。測り直す。
            inner.stall.sampled = false;
        }
        Some(if inner.stall.sampled {
            inner.stall.start + timeout
        } else {
            earliest + tick
        })
    }

    /// 本文の待ちが `timeout` を超えていて、かつ TCP も進んでいないか。
    /// TCP が進んでいれば測り直して `false`。
    fn is_stalled(&self, timeout: Duration) -> bool {
        let mut inner = self.lock();
        let Some(earliest) = inner.bodies.values().flatten().min().copied() else {
            inner.stall.sampled = false;
            return false;
        };
        if inner.stall.sampled && earliest > inner.stall.start {
            inner.stall.sampled = false;
        }
        let now = Instant::now();
        if !inner.stall.sampled {
            if now >= earliest + stall_tick(timeout) {
                // 測る窓は、控えを取った今から期限まで（待ちの始まりからではない。
                // 控えを取るのが遅れても、窓が短くならないように）
                inner.stall = StallPeriod {
                    start: now,
                    acked: (self.probe)(),
                    sampled: true,
                };
            }
            return false;
        }
        if now < inner.stall.start + timeout {
            return false;
        }
        // 1 つの待ちを測り直し続けられる長さには上限がある
        if now.duration_since(earliest) >= timeout * STALL_REARM_LIMIT {
            return true;
        }
        match (inner.stall.acked, (self.probe)()) {
            (Some(before), Some(after)) if after >= before.saturating_add(MIN_PROGRESS_BYTES) => {
                inner.stall.start = now;
                inner.stall.acked = Some(after);
                false
            }
            _ => true,
        }
    }
}

struct ActiveRequest(Arc<ConnState>);

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        {
            let mut inner = self.0.lock();
            inner.active -= 1;
            if inner.active == 0 {
                inner.idle_since = Instant::now();
                inner.idle_mark = self.0.io.written.load(Ordering::Relaxed);
                let closed = self.0.io.closed.lock().unwrap_or_else(|e| e.into_inner());
                inner.idle_acked = if *closed { None } else { (self.0.probe)() };
            }
        }
        self.0.changed.notify_one();
    }
}

/// 応答の本文を送り終える（または捨てる）まで、要求を処理中として数える。
/// h2 では、本文を渡してから（または応答を返してから）次に poll されない
/// 時間も記録する（REQ-0096）。
struct TrackedBody {
    inner: Body,
    _active: ActiveRequest,
    /// h2 のとき、待ちの記録先と本文の id。
    awaiting: Option<(Arc<ConnState>, u64)>,
}

impl TrackedBody {
    fn new(inner: Body, active: ActiveRequest) -> Self {
        let state = Arc::clone(&active.0);
        // 応答を返した時点から、最初の poll までが待ち
        let awaiting = state
            .track_awaiting
            .load(Ordering::Relaxed)
            .then(|| (Arc::clone(&state), state.register_body()));
        Self {
            inner,
            _active: active,
            awaiting,
        }
    }
}

impl Drop for TrackedBody {
    fn drop(&mut self) {
        if let Some((state, id)) = &self.awaiting {
            state.body_dropped(*id);
        }
    }
}

impl hyper::body::Body for TrackedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        // poll された。本文自身が上流やディスクを待って `Pending` を返す間は、
        // こちらの待ちではない。
        if let Some((state, id)) = &self.awaiting {
            state.body_polled(*id);
        }
        let poll = Pin::new(&mut self.inner).poll_frame(cx);
        if let (Some((state, id)), Poll::Ready(Some(Ok(_)))) = (&self.awaiting, &poll) {
            // データを渡した。次に poll されるまでが、相手側（フロー制御）の待ち
            state.body_yielded(*id);
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// 要求本文の読み取りが進まない時間を測る（REQ-0096）。本文を読もうとして
/// 待っている間だけ測り、フレームが届くたびに測り直す。
struct StallBody {
    inner: Body,
    timeout: Duration,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl hyper::body::Body for StallBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Pending => {
                let timeout = this.timeout;
                let sleep = this
                    .sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                if sleep.as_mut().poll(cx).is_ready() {
                    this.sleep = None;
                    Poll::Ready(Some(Err(axum::Error::new(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "要求本文の読み取りが進みませんでした",
                    )))))
                } else {
                    Poll::Pending
                }
            }
            ready => {
                this.sleep = None;
                ready
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// ソケットへの書き込みが進まない時間を測る（REQ-0096）。書き込みが
/// `Pending` の間だけ測り、少しでも書けたら測り直す。応答の本文が
/// 生成されるのを待つ時間（書く物が無い間）は含めない。期限に達したとき、
/// TCP の確認応答が進んでいれば（遅い読み手）、打ち切らず測り直す。
struct StallIo<T> {
    inner: T,
    timeout: Duration,
    sleep: Pin<Box<Sleep>>,
    armed: bool,
    sock: SockId,
    /// 測り始めたときの確認応答済みバイト数。
    acked: Option<u64>,
    /// 書き込みの様子の記録先（`ConnState::io`）。
    io: Arc<IoProgress>,
}

impl<T> StallIo<T> {
    fn new(inner: T, timeout: Duration, sock: SockId, io: Arc<IoProgress>) -> Self {
        Self {
            inner,
            timeout,
            sleep: Box::pin(tokio::time::sleep(timeout)),
            armed: false,
            sock,
            acked: None,
            io,
        }
    }

    fn record_write(&self, poll: &Poll<std::io::Result<usize>>) {
        if let Poll::Ready(Ok(n)) = poll {
            if *n >= DATA_WRITE_BYTES {
                self.io.written.fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
    }

    fn watch<R>(
        &mut self,
        cx: &mut Context<'_>,
        poll: Poll<std::io::Result<R>>,
    ) -> Poll<std::io::Result<R>> {
        match poll {
            Poll::Pending => {
                self.io.blocked.store(true, Ordering::Relaxed);
                if !self.armed {
                    self.armed = true;
                    self.sleep.as_mut().reset(Instant::now() + self.timeout);
                    self.acked = acked_bytes(self.sock);
                }
                loop {
                    if self.sleep.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                    // 期限に達した。TCP が進んでいれば、遅いだけなので測り直す。
                    if let (Some(before), Some(now)) = (self.acked, acked_bytes(self.sock)) {
                        if now >= before.saturating_add(MIN_PROGRESS_BYTES) {
                            self.acked = Some(now);
                            self.sleep.as_mut().reset(Instant::now() + self.timeout);
                            continue;
                        }
                    }
                    self.armed = false;
                    self.io.blocked.store(false, Ordering::Relaxed);
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "応答の書き込みが進みませんでした",
                    )));
                }
            }
            ready => {
                self.armed = false;
                self.io.blocked.store(false, Ordering::Relaxed);
                ready
            }
        }
    }
}

impl<T> Drop for StallIo<T> {
    fn drop(&mut self) {
        // この後に `inner`（ソケット）が閉じる。
        *self.io.closed.lock().unwrap_or_else(|e| e.into_inner()) = true;
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for StallIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for StallIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.record_write(&poll);
        self.watch(cx, poll)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.record_write(&poll);
        self.watch(cx, poll)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_flush(cx);
        self.watch(cx, poll)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.watch(cx, poll)
    }
}

/// 1 つの接続を処理する。失敗（相手の切断、期限切れ、プロトコル違反）は
/// その接続だけの問題なので、記録に留めて待ち受けには伝えない。
async fn serve_connection(
    stream: TcpStream,
    peer: SocketAddr,
    tls: Option<tokio_rustls::TlsAcceptor>,
    app: axum::Router,
    limits: ConnLimits,
) {
    let started = Instant::now();
    let sock = sock_id(&stream);
    let state = ConnState::new(started, sock);
    let io_stall_timeout = limits.io_stall_timeout;
    // 管理用待ち受けが送信元アドレスで制限・締め出しするため、接続の
    // 相手アドレスを要求へ載せる（REQ-0083 / 0086）。`axum::serve` が
    // `into_make_service_with_connect_info` で載せるのと同じ拡張。
    let service = service_fn({
        let state = Arc::clone(&state);
        move |request: hyper::Request<Incoming>| {
            let mut app = app.clone();
            let active = state.begin();
            async move {
                let mut request = request.map(|body| {
                    Body::new(StallBody {
                        inner: Body::new(body),
                        timeout: io_stall_timeout,
                        sleep: None,
                    })
                });
                request.extensions_mut().insert(ConnectInfo(peer));
                let response = app.call(request).await;
                response
                    .map(|response| response.map(|body| Body::new(TrackedBody::new(body, active))))
            }
        }
    });

    let stream = StallIo::new(stream, limits.io_stall_timeout, sock, Arc::clone(&state.io));
    let result = match tls {
        None => {
            // 何も送らない接続も、hyper の期限（接続を受けた時点から数える）で切れる。
            serve_http1(TokioIo::new(stream), service, limits.header_read_timeout).await
        }
        Some(acceptor) => {
            // ハンドシェイクが期限内に終わらない接続も打ち切る。
            let deadline = started + limits.header_read_timeout;
            let accepted = tokio::time::timeout_at(deadline, acceptor.accept(stream)).await;
            let Ok(Ok(tls_stream)) = accepted else {
                return;
            };
            // TLS では ALPN で版が決まる。平文の待ち受けは HTTP/1.1 のみ
            // （先頭の読み取りで版を判別する方式は、判別の段階が hyper の期限の外になる）。
            state.mark_idle();
            let h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
            let idle = limits.header_read_timeout;
            if h2 {
                let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                // 応答しない相手（ping に答えない）の接続も閉じる。
                builder
                    .timer(TokioTimer::new())
                    .keep_alive_interval(Some(idle))
                    .keep_alive_timeout(idle)
                    .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS);
                // フロー制御で止まった応答を測る（REQ-0096）
                state.track_awaiting.store(true, Ordering::Relaxed);
                let conn = builder.serve_connection(TokioIo::new(tls_stream), service);
                drive_with_idle_limit(conn, &state, idle, limits.io_stall_timeout, |conn| {
                    conn.graceful_shutdown()
                })
                .await
            } else {
                // ハンドシェイクに使った時間も含めて、最初の要求が来るまでを
                // `header_read_timeout` に収める（hyper の期限は 1 件ごとに全量を
                // 取るため、残り時間の分は `drive_with_idle_limit` が受け持つ）。
                let conn = http1_builder(idle)
                    .serve_connection(TokioIo::new(tls_stream), service)
                    .with_upgrades();
                drive_with_idle_limit(conn, &state, idle, limits.io_stall_timeout, |conn| {
                    conn.graceful_shutdown()
                })
                .await
            }
        }
    };
    if let Err(err) = result {
        tracing::debug!(%err, %peer, "接続の処理を終えました（異常終了）");
    }
}

/// 処理中の要求が 1 件も無い状態が `idle`（受けた時刻または直前の要求の終了から）
/// 続いたら、接続を穏やかに閉じる（`graceful_shutdown`）。その後は、処理中の
/// 要求が無い状態が `min(idle, 5 秒)` 続いたときだけ接続を捨てる。穏やかに
/// 閉じるのと行き違いに届いた要求は、最後まで処理させる（進まなくなった応答は
/// `StallIo` と本文の待ちの測定が打ち切る）。悪意のある接続が居座れるのは、
/// 最大でも `idle + min(idle, 5 秒)`。
///
/// h2 では、応答の本文がフロー制御で `io_stall_timeout` 以上止まった接続も捨てる。
async fn drive_with_idle_limit<C>(
    conn: C,
    state: &ConnState,
    idle: Duration,
    io_stall_timeout: Duration,
    graceful_shutdown: impl FnOnce(Pin<&mut C>),
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    C: Future<Output = hyper::Result<()>>,
{
    let grace = idle.min(SHUTDOWN_GRACE_MAX);
    let mut graceful_shutdown = Some(graceful_shutdown);
    // 穏やかに閉じ始めた時刻
    let mut shutdown_at: Option<Instant> = None;
    tokio::pin!(conn);
    loop {
        let idle_deadline = state.idle_since().map(|since| match shutdown_at {
            None => since + idle,
            Some(at) => since.max(at) + grace,
        });
        let stall_check = state.next_stall_check(io_stall_timeout);
        tokio::select! {
            result = conn.as_mut() => return result.map_err(Into::into),
            () = sleep_until_or_never(idle_deadline) => {
                // 行き違いに要求が始まっていないか、確かめ直す
                let Some(since) = state.idle_since() else { continue };
                let due = match shutdown_at {
                    None => since + idle,
                    Some(at) => since.max(at) + grace,
                };
                if Instant::now() >= due && state.extend_idle_if_writing() {
                    // 本文を渡し終えた後も、応答のデータの書き出しが進んでいる
                    continue;
                }
                match shutdown_at {
                    None if since.elapsed() >= idle => {
                        shutdown_at = Some(Instant::now());
                        if let Some(shutdown) = graceful_shutdown.take() {
                            shutdown(conn.as_mut());
                        }
                    }
                    Some(at) if since.max(at).elapsed() >= grace => return Ok(()),
                    _ => {}
                }
            }
            () = sleep_until_or_never(stall_check) => {
                if state.is_stalled(io_stall_timeout) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "応答の本文が、相手側の都合で進みませんでした",
                    )));
                }
            }
            () = state.changed.notified() => {}
        }
    }
}

async fn sleep_until_or_never(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

fn http1_builder(header_read_timeout: Duration) -> hyper::server::conn::http1::Builder {
    let mut builder = hyper::server::conn::http1::Builder::new();
    // 期限の計測には Timer が要る。無いと設定しても働かない。
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(header_read_timeout);
    builder
}

async fn serve_http1<I, S>(
    io: I,
    service: S,
    header_read_timeout: Duration,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    S: hyper::service::HttpService<Incoming, ResBody = Body>,
    S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    http1_builder(header_read_timeout)
        .serve_connection(io, service)
        .with_upgrades()
        .await
        .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    /// 接続を閉じた後に終わった要求（h2 のストリーム）は、閉じた記述子へ
    /// 確認応答の量を問い合わせない（番号が別の接続に使い回されうるため）。
    #[tokio::test]
    async fn request_ending_after_the_connection_does_not_probe_the_socket() {
        let calls = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&calls);
        let state = ConnState::with_probe(
            Instant::now(),
            Box::new(move || {
                counted.fetch_add(1, Ordering::Relaxed);
                None
            }),
        );
        let (stream, _peer) = tokio::io::duplex(64);
        let io = StallIo::new(
            stream,
            Duration::from_secs(1),
            SockId::default(),
            Arc::clone(&state.io),
        );
        let open = state.begin();
        drop(open);
        assert_eq!(calls.load(Ordering::Relaxed), 1, "接続中は問い合わせる");

        let late = state.begin();
        drop(io);
        drop(late);

        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// REQ-0097: IPv4 はアドレスごと、IPv6 は /64 を 1 つの送信元として数える。
    /// IPv4 射影の IPv6 は IPv4 と同じ送信元。
    #[test]
    fn source_counts_group_ipv6_by_prefix_and_ipv4_by_address() {
        let counts = Arc::new(SourceCounts::new(1, 64));
        let a = counts.try_acquire(ip("192.0.2.1")).expect("1 件目");
        assert!(counts.try_acquire(ip("192.0.2.1")).is_none());
        assert!(counts.try_acquire(ip("192.0.2.2")).is_some());
        // IPv4 射影は IPv4 と同じ送信元
        assert!(counts.try_acquire(ip("::ffff:192.0.2.1")).is_none());
        let v6 = counts.try_acquire(ip("2001:db8:0:1::1")).expect("1 件目");
        // 同じ /64 のアドレスを替えても、同じ送信元
        assert!(counts.try_acquire(ip("2001:db8:0:1:ffff::9")).is_none());
        // 別の /64 は別の送信元
        assert!(counts.try_acquire(ip("2001:db8:0:2::1")).is_some());
        // 枠は Drop で返る。表に 0 件の項目を残さない
        drop(v6);
        assert!(counts.try_acquire(ip("2001:db8:0:1::2")).is_some());
        drop(a);
        assert!(counts.try_acquire(ip("192.0.2.1")).is_some());
    }

    /// REQ-0097: 管理用の `ipv6_prefix` に合わせて、IPv6 の単位を変えられる。
    #[test]
    fn source_counts_follow_the_configured_ipv6_prefix() {
        let counts = Arc::new(SourceCounts::new(1, 128));
        let _a = counts.try_acquire(ip("2001:db8:0:1::1")).unwrap();
        assert!(counts.try_acquire(ip("2001:db8:0:1::2")).is_some());
    }

    /// 接続単位の失敗は待たずに続け、それ以外（記述子の枯渇など）は待つ。
    #[test]
    fn only_per_connection_accept_errors_skip_the_wait() {
        for kind in [
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionRefused,
        ] {
            assert!(
                is_per_connection_accept_error(&std::io::Error::from(kind)),
                "{kind:?}"
            );
        }
        for kind in [
            ErrorKind::Other,
            ErrorKind::OutOfMemory,
            ErrorKind::PermissionDenied,
            ErrorKind::TimedOut,
        ] {
            assert!(
                !is_per_connection_accept_error(&std::io::Error::from(kind)),
                "{kind:?}"
            );
        }
    }

    /// accept が返す errno のうち、接続に伴うネットワーク側の失敗は待たずに続け、
    /// 記述子・メモリの枯渇は待つ。
    #[cfg(unix)]
    #[test]
    fn accept_errno_is_classified_by_whether_waiting_helps() {
        for code in [
            libc::ENETDOWN,
            libc::EPROTO,
            libc::ENOPROTOOPT,
            libc::EHOSTDOWN,
            libc::EHOSTUNREACH,
            libc::EOPNOTSUPP,
            libc::ENETUNREACH,
            libc::ECONNABORTED,
        ] {
            assert!(
                is_per_connection_accept_error(&std::io::Error::from_raw_os_error(code)),
                "errno {code}"
            );
        }
        #[cfg(target_os = "linux")]
        assert!(is_per_connection_accept_error(
            &std::io::Error::from_raw_os_error(libc::ENONET)
        ));
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert!(
                !is_per_connection_accept_error(&std::io::Error::from_raw_os_error(code)),
                "errno {code}"
            );
        }
    }

    /// `drive_with_idle_limit` の検証用に、`graceful_shutdown` の呼び出しと
    /// 接続の完了を外から操れる接続を作る。
    #[cfg(unix)]
    struct FakeConn {
        state: Arc<ConnState>,
        shutdown_called: Arc<std::sync::atomic::AtomicBool>,
        finish: tokio::sync::oneshot::Sender<()>,
        completed: Arc<std::sync::atomic::AtomicBool>,
        driver: tokio::task::JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>,
    }

    #[cfg(unix)]
    fn spawn_fake_conn(idle: Duration) -> FakeConn {
        spawn_fake_conn_with(idle, Box::new(|| None))
    }

    #[cfg(unix)]
    fn spawn_fake_conn_with(
        idle: Duration,
        probe: Box<dyn Fn() -> Option<u64> + Send + Sync>,
    ) -> FakeConn {
        use std::sync::atomic::{AtomicBool, Ordering};
        let state = ConnState::with_probe(Instant::now(), probe);
        let shutdown_called = Arc::new(AtomicBool::new(false));
        let completed = Arc::new(AtomicBool::new(false));
        let (finish, finished) = tokio::sync::oneshot::channel::<()>();
        let conn = {
            let completed = Arc::clone(&completed);
            async move {
                let _ = finished.await;
                completed.store(true, Ordering::SeqCst);
                Ok(())
            }
        };
        let driver = {
            let state = Arc::clone(&state);
            let shutdown_called = Arc::clone(&shutdown_called);
            tokio::spawn(async move {
                drive_with_idle_limit(conn, &state, idle, Duration::from_secs(3600), |_conn| {
                    shutdown_called.store(true, Ordering::SeqCst);
                })
                .await
            })
        };
        FakeConn {
            state,
            shutdown_called,
            finish,
            completed,
            driver,
        }
    }

    /// REQ-0089: 穏やかに閉じ始めた後に始まった（アイドルの期限と行き違いの）要求は、
    /// 処理中の間は捨てられず、終わるまで接続が保たれる。
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn request_arriving_after_graceful_shutdown_is_not_dropped() {
        use std::sync::atomic::Ordering;
        let fake = spawn_fake_conn(Duration::from_secs(10));
        // アイドルの期限（10 秒）に達して、穏やかに閉じ始める
        tokio::time::sleep(Duration::from_secs(11)).await;
        assert!(fake.shutdown_called.load(Ordering::SeqCst));
        // 行き違いに始まった要求が、猶予（5 秒）と期限（10 秒）の両方を超えて処理中でも、
        // 捨てられない
        let active = fake.state.begin();
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(!fake.driver.is_finished(), "処理中の要求がある接続を捨てた");
        // 要求が終わり、接続が自分で終わる
        drop(active);
        fake.finish.send(()).unwrap();
        fake.driver.await.unwrap().unwrap();
        assert!(fake.completed.load(Ordering::SeqCst));
    }

    /// REQ-0089: 穏やかに閉じない接続は、処理中の要求が無いまま `min(idle, 5 秒)` で捨てる
    /// （期限の 2 倍までは居座れない）。
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn connection_not_closing_after_graceful_shutdown_is_dropped_after_short_grace() {
        use std::sync::atomic::Ordering;
        let started = Instant::now();
        let fake = spawn_fake_conn(Duration::from_secs(30));
        tokio::time::sleep(Duration::from_secs(31)).await;
        assert!(fake.shutdown_called.load(Ordering::SeqCst));
        assert!(!fake.driver.is_finished());
        fake.driver.await.unwrap().unwrap();
        let elapsed = started.elapsed();
        // 30 秒（アイドル）+ 5 秒（猶予）。さらに 30 秒待たない
        assert!(elapsed >= Duration::from_secs(35), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(36), "{elapsed:?}");
        assert!(!fake.completed.load(Ordering::SeqCst));
    }

    /// REQ-0096: ソケットの確認応答済みバイト数が取れ、送った分だけ増える
    /// （`TCP_INFO` の構造体の位置が正しい）。
    #[cfg(target_os = "linux")]
    #[test]
    fn acked_bytes_follows_the_data_the_peer_received() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let before = acked_bytes(client.as_raw_fd()).expect("TCP_INFO が取れない");
        let reader = std::thread::spawn(move || {
            let mut remaining = 1_000_000usize;
            let mut buf = vec![0u8; 64 * 1024];
            while remaining > 0 {
                let n = server.read(&mut buf).unwrap();
                assert!(n > 0);
                remaining -= n.min(remaining);
            }
        });
        client.write_all(&vec![0u8; 1_000_000]).unwrap();
        reader.join().unwrap();
        let mut after = 0;
        for _ in 0..100 {
            after = acked_bytes(client.as_raw_fd()).unwrap();
            if after >= before + 1_000_000 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(after >= before + 1_000_000, "{before} -> {after}");
        assert!(after < before + 2_000_000, "{before} -> {after}");
    }

    /// 本文の待ちの測定の検証。応答の本文（1 本）を模した動きと、確認応答済み
    /// バイト数（`growth_per_ms` バイト/ミリ秒で増える）を与えた `drive_with_idle_limit`
    /// を `run` の間動かし、接続が打ち切られたか（打ち切られたなら、その時刻）を返す。
    /// 本文は `offset` の後に始まり、データを渡してから `wait` 後に poll される
    /// ことを繰り返す（`wait` が `None` なら、渡したきり poll されない）。
    #[cfg(unix)]
    async fn stall_scenario(
        offset: Duration,
        wait: Option<Duration>,
        growth_per_ms: u64,
        run: Duration,
    ) -> Option<Duration> {
        let t0 = Instant::now();
        let state = ConnState::with_probe(
            t0,
            Box::new(move || Some(t0.elapsed().as_millis() as u64 * growth_per_ms)),
        );
        let driver = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let conn = std::future::pending::<hyper::Result<()>>();
                drive_with_idle_limit(
                    conn,
                    &state,
                    Duration::from_secs(3600),
                    Duration::from_secs(1),
                    |_conn| {},
                )
                .await
            })
        };
        let body = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                tokio::time::sleep(offset).await;
                let _active = state.begin();
                let id = state.register_body();
                state.body_polled(id);
                loop {
                    state.body_yielded(id);
                    match wait {
                        Some(wait) => tokio::time::sleep(wait).await,
                        None => std::future::pending::<()>().await,
                    }
                    state.body_polled(id);
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
        };
        let cut = tokio::time::timeout(run, driver).await.ok().map(|result| {
            assert!(result.unwrap().is_err());
            t0.elapsed()
        });
        body.abort();
        cut
    }

    /// REQ-0096: 渡したデータの待ちが期限を何度もまたいでも、TCP が進んでいる間は、
    /// 待ちの始まりと確認の時刻の位相によらず打ち切らない。
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn progressing_stream_waits_are_not_cut_whatever_the_phase() {
        for wait in [300, 900, 1500, 2700, 3400, 4300] {
            for offset in (0..20).map(|i| i * 53) {
                let cut = stall_scenario(
                    Duration::from_millis(offset),
                    Some(Duration::from_millis(wait)),
                    8,
                    Duration::from_secs(25),
                )
                .await;
                assert!(cut.is_none(), "wait={wait}ms offset={offset}ms: {cut:?}");
            }
        }
    }

    /// REQ-0096: TCP も進まない待ちは、位相によらず期限（1 秒）の少し後までに打ち切る。
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn stalled_stream_wait_is_cut_after_the_timeout_whatever_the_phase() {
        for offset in [0, 130, 370, 730] {
            let cut = stall_scenario(
                Duration::from_millis(offset),
                None,
                0,
                Duration::from_secs(5),
            )
            .await
            .unwrap_or_else(|| panic!("offset={offset}ms: 打ち切られなかった"));
            let waited = cut - Duration::from_millis(offset);
            assert!(waited >= Duration::from_millis(900), "{waited:?}");
            assert!(waited <= Duration::from_millis(1500), "{waited:?}");
        }
    }

    /// REQ-0096: 接続全体の TCP が（他のストリームの転送で）進んでいても、1 つの
    /// 待ちを測り直し続けられるのは期限の 10 倍まで。
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn stalled_stream_wait_cannot_hide_behind_other_traffic_forever() {
        let cut = stall_scenario(Duration::ZERO, None, 19, Duration::from_secs(30))
            .await
            .expect("他の転送の陰に隠れた待ちが打ち切られなかった");
        assert!(cut >= Duration::from_secs(9), "{cut:?}");
        assert!(cut <= Duration::from_secs(12), "{cut:?}");
    }

    /// REQ-0089: 本文を渡し終えた後でも、応答のデータの書き出しが進んでいる間は
    /// アイドルとして切らない。書き出しが止まれば、通常どおり閉じる。
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn connection_still_writing_after_the_body_ended_is_not_idle() {
        use std::sync::atomic::Ordering;
        let fake = spawn_fake_conn(Duration::from_secs(10));
        // 応答を返し終えた（本文は捨てられた）直後から、書き出しだけが続く
        drop(fake.state.begin());
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_secs(4)).await;
            fake.state.io.written.fetch_add(8192, Ordering::Relaxed);
        }
        assert!(!fake.driver.is_finished(), "書き出し中の接続を切った");
        assert!(!fake.shutdown_called.load(Ordering::SeqCst));
        // 制御フレームだけ（小さい書き込みは数えない）では延びない
        fake.driver.await.unwrap().unwrap();
        assert!(fake.shutdown_called.load(Ordering::SeqCst));
    }

    /// REQ-0089: 書き込みが待ちのまま（未送信のデータがある）で TCP の確認応答が
    /// 進んでいる間はアイドルとして切らない。書き込みが待ちでなければ、確認応答が
    /// 進んでいても（相手が PING などを送り続けているだけでも）延ばさない。
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn idle_is_extended_only_while_blocked_writes_are_being_acked() {
        use std::sync::atomic::Ordering;
        for blocked in [true, false] {
            let t0 = Instant::now();
            let fake = spawn_fake_conn_with(
                Duration::from_secs(10),
                Box::new(move || Some(t0.elapsed().as_millis() as u64 * 10)),
            );
            drop(fake.state.begin());
            fake.state.io.blocked.store(blocked, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_secs(40)).await;
            assert_eq!(!fake.driver.is_finished(), blocked, "blocked={blocked}");
            fake.driver.abort();
        }
    }
}
