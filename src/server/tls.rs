//! 待ち受け（平文・TLS）と、その期限・接続数の上限（REQ-0054 / REQ-0089）。
//!
//! 接続の受け入れから要求の処理までを自前で駆動する。`axum::serve` や
//! `axum_server` は、ヘッダの読み取りの期限や同時接続数の上限を持たず、
//! 要求の先頭を送らない（または極端に遅く送る）接続が資源を占有し続けられる
//! ため。
//!
//! # 接続数の上限の意味
//!
//! 上限に達している間は `accept` を呼ばない（受け入れを待たせる）。超過分の
//! 接続は OS の待ち行列（バックログ）に置かれたままで、保持中の接続が閉じて
//! 空きができてから受け入れて処理する。接続を受け入れてから閉じる方式に
//! しないのは、正当なクライアントの接続を無用に失敗させず、受け入れ済みの
//! 接続（ファイル記述子と処理の資源）の数を上限で抑えられるため。

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum_server::tls_rustls::RustlsConfig;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tower::Service;

use crate::config::DEFAULT_MAX_CONNECTIONS;

/// REQ-0089: 要求のヘッダの読み取りの期限の既定。
pub const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// 待ち受けの期限と上限（REQ-0089）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenerLimits {
    /// 要求のヘッダを読み終えるまでの期限。超えた接続は打ち切る。TLS では
    /// ハンドシェイクの完了までも同じ期限に含める。
    pub header_read_timeout: Duration,
    /// 同時に保持する接続数の上限。
    pub max_connections: usize,
}

impl Default for ListenerLimits {
    fn default() -> Self {
        Self {
            header_read_timeout: DEFAULT_HEADER_READ_TIMEOUT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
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
    loop {
        // 空きを得てから受け入れる。上限の間は受け入れを待たせる。
        let permit = Arc::clone(&slots)
            .acquire_owned()
            .await
            .expect("接続数の上限の Semaphore は閉じない");
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) => {
                // ファイル記述子の枯渇など、一時的な失敗。待ち受けは止めない
                // （同じ失敗で busy loop にならないよう少し待つ）。
                tracing::warn!(%err, "接続の受け入れに失敗しました");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let app = app.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            // 接続が終わる（または打ち切られる）まで枠を保持する。
            let _permit = permit;
            serve_connection(stream, peer, tls, app, limits.header_read_timeout).await;
        });
    }
}

/// 1 つの接続を処理する。失敗（相手の切断、期限切れ、プロトコル違反）は
/// その接続だけの問題なので、記録に留めて待ち受けには伝えない。
async fn serve_connection(
    stream: TcpStream,
    peer: SocketAddr,
    tls: Option<tokio_rustls::TlsAcceptor>,
    app: axum::Router,
    header_read_timeout: Duration,
) {
    // 管理用待ち受けが送信元アドレスで制限・締め出しするため、接続の
    // 相手アドレスを要求へ載せる（REQ-0083 / 0086）。`axum::serve` が
    // `into_make_service_with_connect_info` で載せるのと同じ拡張。
    let service = service_fn(move |request: hyper::Request<Incoming>| {
        let mut app = app.clone();
        async move {
            let mut request = request.map(Body::new);
            request.extensions_mut().insert(ConnectInfo(peer));
            app.call(request).await
        }
    });

    let result = match tls {
        None => {
            // 何も送らない接続も、hyper の期限（接続を受けた時点から数える）で切れる。
            serve_http1(TokioIo::new(stream), service, header_read_timeout).await
        }
        Some(acceptor) => {
            // ハンドシェイクが期限内に終わらない接続も打ち切る。
            let accepted = tokio::time::timeout(header_read_timeout, acceptor.accept(stream)).await;
            let Ok(Ok(tls_stream)) = accepted else {
                return;
            };
            // TLS では ALPN で版が決まる。平文の待ち受けは HTTP/1.1 のみ
            // （先頭の読み取りで版を判別する方式は、判別の段階が hyper の期限の外になる）。
            let h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
            if h2 {
                let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                builder.timer(TokioTimer::new());
                builder
                    .serve_connection(TokioIo::new(tls_stream), service)
                    .await
                    .map_err(Into::into)
            } else {
                serve_http1(TokioIo::new(tls_stream), service, header_read_timeout).await
            }
        }
    };
    if let Err(err) = result {
        tracing::debug!(%err, %peer, "接続の処理を終えました（異常終了）");
    }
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
    let mut builder = hyper::server::conn::http1::Builder::new();
    // 期限の計測には Timer が要る。無いと設定しても働かない。
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(header_read_timeout);
    builder
        .serve_connection(io, service)
        .with_upgrades()
        .await
        .map_err(Into::into)
}
