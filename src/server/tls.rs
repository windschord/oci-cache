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

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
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

/// 受け入れの失敗が、その接続だけの問題（相手が待ち行列の中で切った等）か。
/// そうなら待たずに次の接続を受け入れる。ファイル記述子の枯渇のような、
/// 待たないと同じ失敗を繰り返す失敗とは区別する。
fn is_per_connection_accept_error(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionRefused, ConnectionReset};
    matches!(
        kind,
        ConnectionAborted | ConnectionReset | ConnectionRefused
    )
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
            Err(err) if is_per_connection_accept_error(err.kind()) => continue,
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

/// 1 つの接続の、処理中の要求の数とアイドルの開始時刻（REQ-0089）。
///
/// 「要求を 1 件も処理していない状態」が `header_read_timeout` 続いた接続を
/// 閉じるために使う。開始時刻は接続を受けた時刻で、TLS のハンドシェイクに
/// 使った時間も期限に含まれる（最初の要求のヘッダまでの残り時間になる）。
/// h2 は hyper 側に要求の合間の期限が無いため、TLS の HTTP/1.1 と同様に
/// この追跡で補う。
struct ConnState {
    inner: Mutex<ConnInner>,
    changed: Notify,
}

struct ConnInner {
    active: usize,
    idle_since: Instant,
}

impl ConnState {
    fn new(started: Instant) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(ConnInner {
                active: 0,
                idle_since: started,
            }),
            changed: Notify::new(),
        })
    }

    /// 要求の処理の開始。返す値を（応答の本文を送り終えるまで）保持する。
    fn begin(self: &Arc<Self>) -> ActiveRequest {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).active += 1;
        ActiveRequest(Arc::clone(self))
    }

    /// アイドルが始まった時刻。処理中の要求があれば `None`。
    fn idle_since(&self) -> Option<Instant> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (inner.active == 0).then_some(inner.idle_since)
    }
}

struct ActiveRequest(Arc<ConnState>);

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        {
            let mut inner = self.0.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.active -= 1;
            if inner.active == 0 {
                inner.idle_since = Instant::now();
            }
        }
        self.0.changed.notify_one();
    }
}

/// 応答の本文を送り終える（または捨てる）まで、要求を処理中として数える。
struct TrackedBody {
    inner: Body,
    _active: ActiveRequest,
}

impl hyper::body::Body for TrackedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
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
/// 生成されるのを待つ時間（書く物が無い間）は含めない。
struct StallIo<T> {
    inner: T,
    timeout: Duration,
    sleep: Pin<Box<Sleep>>,
    armed: bool,
}

impl<T> StallIo<T> {
    fn new(inner: T, timeout: Duration) -> Self {
        Self {
            inner,
            timeout,
            sleep: Box::pin(tokio::time::sleep(timeout)),
            armed: false,
        }
    }

    fn watch<R>(
        &mut self,
        cx: &mut Context<'_>,
        poll: Poll<std::io::Result<R>>,
    ) -> Poll<std::io::Result<R>> {
        match poll {
            Poll::Pending => {
                if !self.armed {
                    self.armed = true;
                    self.sleep.as_mut().reset(Instant::now() + self.timeout);
                }
                if self.sleep.as_mut().poll(cx).is_ready() {
                    self.armed = false;
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "応答の書き込みが進みませんでした",
                    )))
                } else {
                    Poll::Pending
                }
            }
            ready => {
                self.armed = false;
                ready
            }
        }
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
        self.watch(cx, poll)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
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
    let state = ConnState::new(started);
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
                response.map(|response| {
                    response.map(|body| {
                        Body::new(TrackedBody {
                            inner: body,
                            _active: active,
                        })
                    })
                })
            }
        }
    });

    let stream = StallIo::new(stream, limits.io_stall_timeout);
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
            let h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
            let idle = limits.header_read_timeout;
            if h2 {
                let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                // 応答しない相手（ping に答えない）の接続も閉じる。
                builder
                    .timer(TokioTimer::new())
                    .keep_alive_interval(Some(idle))
                    .keep_alive_timeout(idle);
                let conn = builder.serve_connection(TokioIo::new(tls_stream), service);
                drive_with_idle_limit(conn, &state, idle, |conn| conn.graceful_shutdown()).await
            } else {
                // ハンドシェイクに使った時間も含めて、最初の要求が来るまでを
                // `header_read_timeout` に収める（hyper の期限は 1 件ごとに全量を
                // 取るため、残り時間の分は `drive_with_idle_limit` が受け持つ）。
                let conn = http1_builder(idle)
                    .serve_connection(TokioIo::new(tls_stream), service)
                    .with_upgrades();
                drive_with_idle_limit(conn, &state, idle, |conn| conn.graceful_shutdown()).await
            }
        }
    };
    if let Err(err) = result {
        tracing::debug!(%err, %peer, "接続の処理を終えました（異常終了）");
    }
}

/// 処理中の要求が 1 件も無い状態が `idle`（受けた時刻または直前の要求の終了から）
/// 続いたら、接続を穏やかに閉じる。穏やかに閉じない相手には、さらに `idle` 待って
/// 接続を捨てる。
async fn drive_with_idle_limit<C>(
    conn: C,
    state: &ConnState,
    idle: Duration,
    graceful_shutdown: impl FnOnce(Pin<&mut C>),
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    C: Future<Output = hyper::Result<()>>,
{
    tokio::pin!(conn);
    loop {
        let expires = state.idle_since().map(|since| since + idle);
        tokio::select! {
            result = conn.as_mut() => return result.map_err(Into::into),
            () = async {
                match expires {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => {
                if state.idle_since().is_some_and(|since| since.elapsed() >= idle) {
                    break;
                }
            }
            () = state.changed.notified() => {}
        }
    }
    graceful_shutdown(conn.as_mut());
    match tokio::time::timeout(idle, conn).await {
        Ok(result) => result.map_err(Into::into),
        Err(_) => Ok(()),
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
            assert!(is_per_connection_accept_error(kind), "{kind:?}");
        }
        for kind in [
            ErrorKind::Other,
            ErrorKind::OutOfMemory,
            ErrorKind::PermissionDenied,
            ErrorKind::TimedOut,
        ] {
            assert!(!is_per_connection_accept_error(kind), "{kind:?}");
        }
    }
}
