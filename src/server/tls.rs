//! TLS での待ち受け（REQ-0054）。
//!
//! Docker Engine は既定で TLS による接続を要求するため、証明書と秘密鍵が
//! 設定されていれば TLS で待ち受ける。

use std::path::Path;

use axum_server::tls_rustls::RustlsConfig;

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
    // tokio の `TcpListener::from_std` はブロッキングモードの listener を
    // 受け付けない（非同期ランタイムに登録できないため）。呼び出し側に
    // この前提を強いないよう、ここで明示的に切り替える。
    listener.set_nonblocking(true)?;
    let config = RustlsConfig::from_pem_file(cert_path, key_path).await?;
    axum_server::tls_rustls::from_tcp_rustls(listener, config)?
        .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .await
}

/// `listener` で `app` を配信する。TLS が設定されていれば TLS で
/// 待ち受ける（REQ-0054）。
pub async fn serve(
    listener: std::net::TcpListener,
    tls: Option<(std::path::PathBuf, std::path::PathBuf)>,
    app: axum::Router,
) -> std::io::Result<()> {
    match tls {
        Some((cert, key)) => serve_tls_on(listener, cert, key, app).await,
        None => {
            listener.set_nonblocking(true)?;
            let listener = tokio::net::TcpListener::from_std(listener)?;
            // 管理用待ち受けが送信元アドレスで制限・締め出しするため、接続の
            // 相手アドレスを要求へ載せる（REQ-0083 / 0086）。
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
        }
    }
}
