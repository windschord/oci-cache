//! 実行基盤に関わる要求のテスト。
//!
//! 対象要求: REQ-0051（`CLAUDE.md` の実装順序 2.）/ REQ-0054（TLS の受け付け）。
//! `tests/platform.rs::large_blob_relay_does_not_buffer_whole_body` は
//! `docs/requirements/generated/traceability.md` の REQ-0051 の検証手段。

use std::net::TcpListener;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use oci_cache::cache::{BlobSource, OciBlobSource};
use oci_cache::config::Config;
use oci_cache::routing::{RoutingConfig, Upstream};
use oci_cache::server::{
    build_admin_router, build_router, serve_tls_on, serve_with_limits, AppState, ListenerLimits,
};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWrite;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn digest_of(content: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(content)))
}

/// 書き込み内容とサイズを記録するだけの `AsyncWrite`。
///
/// 全体を主記憶に保持していないことを直接計測する手段が無いため、代わりに
/// 「1回の書き込みが本文全体を1つのチャンクにまとめていないこと」を見る。
/// もし取得コードが `bytes_stream` を使わずに応答全体をバッファしてから
/// 一度に書き込んでいれば、書き込み回数は1、サイズは本文全体と一致するはず
#[derive(Clone, Default)]
struct RecordingWriter {
    state: Arc<Mutex<RecordingState>>,
}

#[derive(Default)]
struct RecordingState {
    buffer: Vec<u8>,
    write_sizes: Vec<usize>,
}

impl RecordingWriter {
    fn buffer(&self) -> Vec<u8> {
        self.state.lock().unwrap().buffer.clone()
    }

    fn write_sizes(&self) -> Vec<usize> {
        self.state.lock().unwrap().write_sizes.clone()
    }
}

impl AsyncWrite for RecordingWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut state = self.state.lock().unwrap();
        state.write_sizes.push(buf.len());
        state.buffer.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// REQ-0051: blob を上流レジストリから取得してクライアントへ中継する時、
/// その blob の全体を主記憶上に保持してはならない。
#[tokio::test]
async fn large_blob_relay_does_not_buffer_whole_body() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    // TCP/HTTP の実装がチャンク単位で配送せざるを得ない大きさにする
    let content = vec![0xABu8; 16 * 1024 * 1024];
    let digest = digest_of(&content);

    // 認証方式の確認（GET /v2/）に challenge の無い成功応答を返す。未登録
    // だと wiremock の既定応答（404）になり、匿名上流と誤認せず取得を
    // 失敗させる（`OciBlobSource::auth_shape` 参照）。
    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.clone()))
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let source = OciBlobSource::new();
    let writer = RecordingWriter::default();

    source
        .fetch_into(&upstream, repository, &digest, writer.clone())
        .await
        .unwrap();

    assert_eq!(writer.buffer(), content);

    let write_sizes = writer.write_sizes();
    assert!(
        write_sizes.len() > 1,
        "書き込みが1回にまとまっている(応答全体を主記憶にバッファしている疑いがある)"
    );
    let max_write = write_sizes.iter().copied().max().unwrap();
    assert!(
        max_write < content.len() / 4,
        "1回の書き込みサイズが本文全体に対して大きすぎる(応答全体を主記憶に保持している疑いがある): {max_write}"
    );
}

/// REQ-0054: 運用者が証明書と秘密鍵を設定した時、システムは TLS による
/// 接続を受け付けなければならない。
#[tokio::test]
async fn tls_listener_accepts_configured_certificate() {
    // 接続に使う 127.0.0.1 を SAN に含める（IP 経由で接続するため、
    // ホスト名 "localhost" だけでは証明書検証がホスト名不一致で失敗する）
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let cert_pem = cert.pem();
    let cert_dir = tempfile::tempdir().unwrap();
    let cert_path = cert_dir.path().join("cert.pem");
    let key_path = cert_dir.path().join("key.pem");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, signing_key.serialize_pem()).unwrap();

    // OS に空きポートを選ばせ、実際に割り当てられたアドレスへ接続する
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let store_dir = tempfile::tempdir().unwrap();
    let state = AppState::new(RoutingConfig::default(), store_dir.path());
    let app = build_router(state);
    let server = tokio::spawn(serve_tls_on(listener, cert_path, key_path, app));

    // `serve_tls_on` へ渡したのと同じ証明書だけを信頼するクライアントを
    // 使う（CodeRabbit レビュー指摘: `danger_accept_invalid_certs` では
    // 任意の証明書を受け入れてしまい、`cert_path` / `key_path` が実際に
    // 使われたことを検証できていなかった）。これにより、提示された証明書が
    // 設定したものと異なれば検証が失敗するようになる
    let root_cert = reqwest::Certificate::from_pem(cert_pem.as_bytes()).unwrap();
    let client = reqwest::Client::builder()
        .add_root_certificate(root_cert)
        .build()
        .unwrap();
    let url = format!("https://127.0.0.1:{}/v2/", addr.port());
    let mut last_err = None;
    let mut response = None;
    for _ in 0..20 {
        if server.is_finished() {
            let result = server.await;
            panic!("TLS サーバーのタスクが早期に終了した: {result:?}");
        }
        match client.get(&url).send().await {
            Ok(r) => {
                response = Some(r);
                break;
            }
            Err(err) => {
                last_err = Some(err);
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    }
    let response = response.unwrap_or_else(|| panic!("接続に失敗し続けた: {last_err:?}"));

    assert_eq!(response.status(), reqwest::StatusCode::OK);

    server.abort();
}

/// 配布物の版をタグと突き合わせられるよう、`--version` が版を表示して正常終了する
/// （リリースワークフローの検査が依存する。REQ-0053）。
#[test]
fn version_flag_prints_package_version() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_oci-cache"))
        .arg("--version")
        .output()
        .expect("実行ファイルを起動できること");
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        format!("oci-cache {}", env!("CARGO_PKG_VERSION"))
    );
}

/// 短縮形 `-V` も `--version` と同じ表示になる（REQ-0053）。
#[test]
fn short_version_flag_prints_package_version() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_oci-cache"))
        .arg("-V")
        .output()
        .expect("実行ファイルを起動できること");
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        format!("oci-cache {}", env!("CARGO_PKG_VERSION"))
    );
}

// ---------------------------------------------------------------------------
// REQ-0089: 待ち受けの期限と上限
//
// 実際の TCP 接続で確かめる。`serve_with_limits` は `main` が使うのと同じ
// 待ち受けの経路で、配信するルータは `build_router` / `build_admin_router`。
// ---------------------------------------------------------------------------

use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// 期限と上限を指定した待ち受けで、クライアント向けのルータを配信する。
fn spawn_client_listener(limits: ListenerLimits) -> (std::net::SocketAddr, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let app = build_router(AppState::new(RoutingConfig::default(), dir.path()));
    (spawn_listener(app, limits), dir)
}

/// 管理用のルータ（静的な画面 `/` は認証なしで応答する）を配信する。
fn spawn_admin_listener(limits: ListenerLimits) -> (std::net::SocketAddr, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(AppState::new(RoutingConfig::default(), dir.path()));
    let app = build_admin_router(state, "0123456789abcdef0123456789abcdef");
    (spawn_listener(app, limits), dir)
}

fn spawn_listener(app: axum::Router, limits: ListenerLimits) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_with_limits(listener, None, app, limits));
    addr
}

fn limits(header_read_timeout: Duration, max_connections: usize) -> ListenerLimits {
    ListenerLimits {
        header_read_timeout,
        max_connections,
    }
}

const REQUEST: &[u8] = b"GET /v2/ HTTP/1.1\r\nHost: localhost\r\n\r\n";

/// keep-alive の要求を 1 件送り、応答の先頭（ステータス行）を返す。接続は閉じない。
async fn request_on(stream: &mut TcpStream, wait: Duration) -> Option<String> {
    stream.write_all(REQUEST).await.ok()?;
    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(wait, stream.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    (n > 0).then(|| {
        String::from_utf8_lossy(&buf[..n])
            .lines()
            .next()
            .unwrap()
            .to_string()
    })
}

/// 相手が接続を閉じる（EOF か reset）まで待つ。期限内に閉じたら経過時間を返す。
async fn closed_after(stream: &mut TcpStream, wait: Duration) -> Option<Duration> {
    closed_since(Instant::now(), stream, wait).await
}

/// `started`（接続した時刻）からの経過時間で、接続が閉じられるのを待つ。
async fn closed_since(
    started: Instant,
    stream: &mut TcpStream,
    wait: Duration,
) -> Option<Duration> {
    let mut buf = [0u8; 512];
    loop {
        match tokio::time::timeout(
            wait.saturating_sub(started.elapsed()),
            stream.read(&mut buf),
        )
        .await
        {
            Err(_) => return None,
            Ok(Ok(0)) | Ok(Err(_)) => return Some(started.elapsed()),
            // 応答（408 など）が先に来ても、閉じるまで読み続ける
            Ok(Ok(_)) => {}
        }
    }
}

/// REQ-0089: ヘッダを読み終えない接続は、期限で打ち切られる。途中まで送って止めた
/// 接続も、何も送らない接続も同じ。期限の内に完結する通常の要求は影響を受けない。
#[tokio::test]
async fn listener_cuts_off_connections_that_do_not_finish_headers_in_time() {
    let (addr, _dir) = spawn_client_listener(limits(Duration::from_secs(1), 16));

    let started = Instant::now();
    // ヘッダの途中まで送って止める
    let mut partial = TcpStream::connect(addr).await.unwrap();
    partial
        .write_all(b"GET /v2/ HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .unwrap();
    // 何も送らない
    let mut silent = TcpStream::connect(addr).await.unwrap();
    // 通常の要求は同じ待ち受けで応答される
    let mut normal = TcpStream::connect(addr).await.unwrap();
    assert_eq!(
        request_on(&mut normal, Duration::from_secs(5))
            .await
            .as_deref(),
        Some("HTTP/1.1 200 OK")
    );

    let wait = Duration::from_secs(8);
    let partial_closed = closed_since(started, &mut partial, wait)
        .await
        .expect("途中で止めた接続が期限内に閉じられなかった");
    let silent_closed = closed_since(started, &mut silent, wait)
        .await
        .expect("何も送らない接続が期限内に閉じられなかった");
    // 設定した 1 秒より早く切れず、既定（30 秒）にも依らない
    assert!(
        partial_closed >= Duration::from_millis(700),
        "{partial_closed:?}"
    );
    assert!(
        silent_closed >= Duration::from_millis(500),
        "{silent_closed:?}"
    );
}

/// REQ-0089: 同時接続数が上限に達している間は新しい接続を受け付けず（処理を待たせ）、
/// 保持中の接続が閉じて空きができたら処理を始める。
#[tokio::test]
async fn listener_does_not_serve_connections_beyond_the_cap_until_a_slot_frees() {
    let (addr, _dir) = spawn_client_listener(limits(Duration::from_secs(30), 2));

    let mut first = TcpStream::connect(addr).await.unwrap();
    let mut second = TcpStream::connect(addr).await.unwrap();
    for stream in [&mut first, &mut second] {
        assert_eq!(
            request_on(stream, Duration::from_secs(5)).await.as_deref(),
            Some("HTTP/1.1 200 OK")
        );
    }

    // 3 つ目は（OS の待ち行列には入るが）処理されない
    let mut third = TcpStream::connect(addr).await.unwrap();
    assert_eq!(
        request_on(&mut third, Duration::from_millis(700)).await,
        None,
        "上限に達しているのに 3 つ目の接続が処理された"
    );

    // 1 つ閉じて空きを作ると、待っていた接続が処理される。
    // 送信済みの要求への応答をそのまま読む（再送しない）
    drop(first);
    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(5), third.read(&mut buf))
        .await
        .expect("空きができても 3 つ目の接続が処理されなかった")
        .unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200 OK"));
}

/// REQ-0089: 管理用待ち受けにも、同じ仕組みで接続数の上限が効く。
#[tokio::test]
async fn admin_listener_does_not_serve_connections_beyond_the_cap_until_a_slot_frees() {
    let (addr, _dir) = spawn_admin_listener(limits(Duration::from_secs(30), 1));

    let mut first = TcpStream::connect(addr).await.unwrap();
    assert!(request_on(&mut first, Duration::from_secs(5))
        .await
        .is_some());

    let mut second = TcpStream::connect(addr).await.unwrap();
    assert_eq!(
        request_on(&mut second, Duration::from_millis(700)).await,
        None,
        "上限に達しているのに管理用待ち受けが 2 つ目の接続を処理した"
    );
    drop(first);
    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(5), second.read(&mut buf))
        .await
        .expect("空きができても 2 つ目の接続が処理されなかった")
        .unwrap();
    assert!(n > 0);
}

/// REQ-0089: TLS の待ち受けでも、ハンドシェイクを終えない接続は期限で打ち切られ、
/// 接続数の上限が同じように効く。
#[tokio::test]
async fn tls_listener_cuts_off_connections_that_do_not_finish_the_handshake() {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let cert_dir = tempfile::tempdir().unwrap();
    let cert_path = cert_dir.path().join("cert.pem");
    let key_path = cert_dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, signing_key.serialize_pem()).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let app = build_router(AppState::new(RoutingConfig::default(), store_dir.path()));
    tokio::spawn(serve_with_limits(
        listener,
        Some((cert_path, key_path)),
        app,
        limits(Duration::from_secs(1), 1),
    ));

    // ハンドシェイクを始めない接続が、唯一の枠を占有しても期限で解放される
    let started = Instant::now();
    let mut stalled = TcpStream::connect(addr).await.unwrap();
    stalled.write_all(&[0x16, 0x03, 0x01]).await.unwrap();
    closed_since(started, &mut stalled, Duration::from_secs(8))
        .await
        .expect("ハンドシェイクを終えない接続が期限内に閉じられなかった");

    // 解放された枠で、通常の TLS 接続が処理される
    let root_cert = reqwest::Certificate::from_pem(cert.pem().as_bytes()).unwrap();
    let client = reqwest::Client::builder()
        .add_root_certificate(root_cert)
        .build()
        .unwrap();
    let response = client
        .get(format!("https://127.0.0.1:{}/v2/", addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
}

fn write_config(dir: &std::path::Path, body: &str) -> std::path::PathBuf {
    let path = dir.join("config.toml");
    std::fs::write(&path, body).unwrap();
    path
}

/// REQ-0089 / REQ-0090: 既定値は、ヘッダ 30 秒・接続数 1024（管理用 64）・上流への
/// 接続 10 秒・読み取り 60 秒。設定で変えられ、0 や範囲外は起動を失敗させる。
#[test]
fn listener_and_upstream_limits_have_defaults_and_are_configurable() {
    let dir = tempfile::tempdir().unwrap();
    let config = Config::load(&write_config(dir.path(), "")).unwrap();
    assert_eq!(config.listener.header_read_timeout, Duration::from_secs(30));
    assert_eq!(config.listener.max_connections, 1024);
    assert_eq!(config.upstream_timeouts.connect, Duration::from_secs(10));
    assert_eq!(config.upstream_timeouts.read, Duration::from_secs(60));
    let token = "0123456789abcdef0123456789abcdef";
    let admin_toml = format!("[admin]\ntoken = \"{token}\"\n");
    let config = Config::load(&write_config(dir.path(), &admin_toml)).unwrap();
    assert_eq!(config.admin.unwrap().max_connections, 64);

    let config = Config::load(&write_config(
        dir.path(),
        &format!(
            "[server]\nheader_read_timeout = \"5s\"\nmax_connections = 7\n\
             [admin]\ntoken = \"{token}\"\nmax_connections = 3\n\
             [upstream]\nconnect_timeout = \"2s\"\nread_timeout = \"15s\"\n"
        ),
    ))
    .unwrap();
    assert_eq!(config.listener.header_read_timeout, Duration::from_secs(5));
    assert_eq!(config.listener.max_connections, 7);
    assert_eq!(config.admin.unwrap().max_connections, 3);
    assert_eq!(config.upstream_timeouts.connect, Duration::from_secs(2));
    assert_eq!(config.upstream_timeouts.read, Duration::from_secs(15));

    for invalid in [
        "[server]\nheader_read_timeout = \"0s\"\n",
        "[server]\nheader_read_timeout = \"soon\"\n",
        "[server]\nmax_connections = 0\n",
        "[server]\nmax_connections = -1\n",
        "[admin]\nmax_connections = 0\n",
        "[upstream]\nconnect_timeout = \"0s\"\n",
        "[upstream]\nread_timeout = \"0\"\n",
    ] {
        assert!(
            Config::load(&write_config(dir.path(), invalid)).is_err(),
            "拒否されるべき設定が通った: {invalid}"
        );
    }
}

/// REQ-0089: 設定の値が実行ファイルの待ち受けへ届いている（クライアント向けの
/// ヘッダ期限、管理用の接続数の上限）。
#[tokio::test]
async fn executable_applies_configured_listener_limits() {
    let free_port = || {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let (client_port, admin_port) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(
        dir.path(),
        &format!(
            "[server]\nlisten = \"127.0.0.1:{client_port}\"\nheader_read_timeout = \"1s\"\n\
             [storage]\npath = \"{}\"\n\
             [admin]\nlisten = \"127.0.0.1:{admin_port}\"\nmax_connections = 1\n\
             token = \"0123456789abcdef0123456789abcdef\"\n",
            dir.path().join("data").display()
        ),
    );
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_oci-cache"))
        .arg("--config")
        .arg(&config)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let connect = |port: u16| async move {
        for _ in 0..100 {
            if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)).await {
                return stream;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("実行ファイルの待ち受けに接続できなかった（{port}）");
    };

    let mut silent = connect(client_port).await;
    assert!(
        closed_after(&mut silent, Duration::from_secs(8))
            .await
            .is_some(),
        "設定したヘッダ期限で接続が閉じられなかった"
    );

    let mut first = connect(admin_port).await;
    assert!(request_on(&mut first, Duration::from_secs(5))
        .await
        .is_some());
    let mut second = connect(admin_port).await;
    assert_eq!(
        request_on(&mut second, Duration::from_millis(700)).await,
        None
    );

    child.kill().unwrap();
    child.wait().unwrap();
}
