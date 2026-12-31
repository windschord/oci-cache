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
use oci_cache::server::admin_guard::Cidr;
use oci_cache::server::{
    build_admin_router, build_router, build_router_shared, serve_tls_on, serve_with_limits,
    AppState, ListenerLimits,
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

/// 設定ファイルの内容・環境変数・表示に含まれるはずの文言。
type LoadErrorCase = (
    String,
    &'static [(&'static str, &'static str)],
    &'static str,
);

/// 設定の誤りの表示は、場所と項目と種類だけで、該当の行や値を含まない（トークンや
/// パスワードでありうる）。
#[test]
fn config_load_errors_do_not_print_values() {
    // 値には、どの表示にも現れないはずの印を含める
    let auth = "[upstreams.\"docker.io\".auth]\nusername = \"u\"\n";
    let cases: [LoadErrorCase; 8] = [
        (
            "[storage]\nfoo = 7777300000000000001\n".to_string(),
            &[],
            "項目 storage.foo: 知らない項目",
        ),
        (
            "[admin]\ntoken = \"zqsecret0123456789\n".to_string(),
            &[],
            "line 2, column",
        ),
        (
            "[admin]\ntoken = 7777300000000000001\n".to_string(),
            &[],
            "項目 admin.token: 型の誤り",
        ),
        (
            format!("{auth}password = \"zqsecret0123456789\n"),
            &[],
            "line 3, column",
        ),
        (
            format!("{auth}password = 7777300000000000001\n"),
            &[],
            "password: 型の誤り",
        ),
        (
            "[upstreams.\"docker.io\"]\nauth = \"zqsecret0123456789\"\n".to_string(),
            &[],
            "auth: 型の誤り",
        ),
        (
            String::new(),
            &[("OCI_CACHE_ADMIN__TOKEN", "7777300000000000001")],
            "項目 admin.token: 型の誤り",
        ),
        (
            String::new(),
            &[(
                "OCI_CACHE_UPSTREAMS",
                "{ghcr={auth={username=\"u\",password=7777300000000000001}}}",
            )],
            "password: 型の誤り",
        ),
    ];
    for (body, envs, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(&config, &body).unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_oci-cache"))
            .arg("--config")
            .arg(&config)
            .envs(envs.iter().copied())
            .current_dir(dir.path())
            .output()
            .expect("実行ファイルを起動できること");
        let printed = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!output.status.success(), "{printed}");
        assert!(printed.contains(expected), "{expected}: {printed}");
        for secret in ["zqsecret", "77773"] {
            assert!(!printed.contains(secret), "値が出ている: {printed}");
        }
    }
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
        ..ListenerLimits::default()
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

/// REQ-0089: 要求の合間（keep-alive）に次の要求が来ない接続は、直前の要求から
/// 期限で打ち切られる。通常の要求は、その前に何度でも使い回せる。
#[tokio::test]
async fn listener_cuts_off_idle_keep_alive_connection_between_requests() {
    let (addr, _dir) = spawn_client_listener(limits(Duration::from_secs(1), 16));

    let mut stream = TcpStream::connect(addr).await.unwrap();
    for _ in 0..2 {
        assert_eq!(
            request_on(&mut stream, Duration::from_secs(5))
                .await
                .as_deref(),
            Some("HTTP/1.1 200 OK")
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    // 最後の要求の後は何も送らない。そこから期限で閉じられる
    let idle_from = Instant::now();
    let closed = closed_since(idle_from, &mut stream, Duration::from_secs(8))
        .await
        .expect("要求の合間に居座る接続が期限内に閉じられなかった");
    assert!(closed >= Duration::from_millis(500), "{closed:?}");
}

// ---------------------------------------------------------------------------
// TLS（ALPN の h2 と http/1.1）の待ち受け。実際の ALPN で張る。
// ---------------------------------------------------------------------------

struct TlsFixture {
    addr: std::net::SocketAddr,
    connector: tokio_rustls::TlsConnector,
    _dirs: (tempfile::TempDir, tempfile::TempDir),
}

fn tls_connector(cert: &rcgen::Certificate, alpn: &[&[u8]]) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

fn spawn_tls_listener(limits: ListenerLimits, alpn: &[&[u8]]) -> TlsFixture {
    spawn_tls_with_router(limits, alpn, |app| app)
}

/// 一度に渡して終わる、メモリ上の応答（`/mem`）の大きさ。
const MEM_BODY_BYTES: usize = 8 * 1024 * 1024;

/// 大きな応答（24 MiB。実際の blob の配信と同じく 64 KiB ずつの断片）を返す
/// `/big` を足したルータで TLS の待ち受けを立てる。
fn spawn_tls_big_listener(limits: ListenerLimits, alpn: &[&[u8]]) -> TlsFixture {
    spawn_tls_with_router(limits, alpn, |app| {
        app.route(
            "/big",
            axum::routing::get(|| async {
                let chunks = futures_util::stream::iter((0..24 * 16).map(|_| {
                    Ok::<_, std::convert::Infallible>(bytes::Bytes::from(vec![b'x'; 64 * 1024]))
                }));
                axum::body::Body::from_stream(chunks)
            }),
        )
        .route(
            "/mem",
            axum::routing::get(|| async { axum::body::Body::from(vec![b'x'; MEM_BODY_BYTES]) }),
        )
    })
}

fn spawn_tls_with_router(
    limits: ListenerLimits,
    alpn: &[&[u8]],
    customize: impl FnOnce(axum::Router) -> axum::Router,
) -> TlsFixture {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let cert_dir = tempfile::tempdir().unwrap();
    let cert_path = cert_dir.path().join("cert.pem");
    let key_path = cert_dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, signing_key.serialize_pem()).unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let app = customize(build_router(AppState::new(
        RoutingConfig::default(),
        store_dir.path(),
    )));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_with_limits(
        listener,
        Some((cert_path, key_path)),
        app,
        limits,
    ));
    TlsFixture {
        addr,
        connector: tls_connector(&cert, alpn),
        _dirs: (cert_dir, store_dir),
    }
}

fn localhost() -> rustls::pki_types::ServerName<'static> {
    rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap()
}

/// REQ-0089: ALPN で h2 を選んだ接続が、ハンドシェイクの後に何も送らなくても、
/// 期限で閉じられる（枠を占有し続けられない）。
#[tokio::test]
async fn tls_h2_connection_that_sends_nothing_after_handshake_is_closed() {
    let fixture = spawn_tls_listener(limits(Duration::from_secs(1), 1), &[b"h2"]);

    let started = Instant::now();
    let tcp = TcpStream::connect(fixture.addr).await.unwrap();
    let mut tls = fixture.connector.connect(localhost(), tcp).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let mut buf = [0u8; 512];
    let closed = loop {
        match tokio::time::timeout(Duration::from_secs(8), tls.read(&mut buf)).await {
            Err(_) => panic!("h2 の無送信の接続が期限内に閉じられなかった"),
            Ok(Ok(0)) | Ok(Err(_)) => break started.elapsed(),
            // サーバの設定フレームなどは読み捨てる
            Ok(Ok(_)) => {}
        }
    };
    assert!(closed >= Duration::from_millis(700), "{closed:?}");
    drop(tls);

    // 唯一の枠が解放され、後続の接続が処理される
    let tcp = TcpStream::connect(fixture.addr).await.unwrap();
    let tls = fixture.connector.connect(localhost(), tcp).await.unwrap();
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(conn);
    let request = http::Request::get("https://127.0.0.1/v2/")
        .body(())
        .unwrap();
    send = send.ready().await.unwrap();
    let (response, _) = send.send_request(request, true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), response)
        .await
        .expect("解放された枠で応答がなかった")
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
}

/// REQ-0089: h2 の接続は、要求を処理し終えた後、新しい要求が来ないまま期限が
/// 過ぎると閉じられる。処理中の要求がある間は閉じられない。
#[tokio::test]
async fn tls_h2_connection_idle_after_a_request_is_closed() {
    let fixture = spawn_tls_listener(limits(Duration::from_secs(1), 4), &[b"h2"]);

    let tcp = TcpStream::connect(fixture.addr).await.unwrap();
    let tls = fixture.connector.connect(localhost(), tcp).await.unwrap();
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    let conn_task = tokio::spawn(conn);
    // 期限の半分ごとに要求を重ねても、アイドルにならない間は閉じられない
    for _ in 0..3 {
        let request = http::Request::get("https://127.0.0.1/v2/")
            .body(())
            .unwrap();
        send = send.ready().await.unwrap();
        let (response, _) = send.send_request(request, true).unwrap();
        assert_eq!(response.await.unwrap().status(), http::StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!conn_task.is_finished(), "アイドルになる前に閉じられた");
    }
    // 最後の要求から期限（1 秒）で閉じられる。直前の待ち（0.5 秒）の分は経過済みなので、
    // 残りは約 0.5 秒
    let idle_from = Instant::now();
    tokio::time::timeout(Duration::from_secs(8), conn_task)
        .await
        .expect("アイドルの h2 の接続が期限内に閉じられなかった")
        .unwrap()
        .ok();
    assert!(
        idle_from.elapsed() >= Duration::from_millis(200),
        "{:?}",
        idle_from.elapsed()
    );
    drop(send);
}

/// REQ-0089: TLS の http/1.1 でも、ハンドシェイクに使った時間を含めて、最初の要求の
/// ヘッダが届くまでが期限に収まる（ハンドシェイクと読み取りで期限が二重にならない）。
#[tokio::test]
async fn tls_http1_handshake_and_header_wait_share_one_deadline() {
    let fixture = spawn_tls_listener(limits(Duration::from_secs(2), 4), &[b"http/1.1"]);

    let started = Instant::now();
    let tcp = TcpStream::connect(fixture.addr).await.unwrap();
    // 接続してから 1.2 秒後にハンドシェイクを始める（期限の半分以上を使う）
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let mut tls = fixture.connector.connect(localhost(), tcp).await.unwrap();
    let mut buf = [0u8; 512];
    let closed = loop {
        match tokio::time::timeout(Duration::from_secs(8), tls.read(&mut buf)).await {
            Err(_) => panic!("期限内に閉じられなかった"),
            Ok(Ok(0)) | Ok(Err(_)) => break started.elapsed(),
            Ok(Ok(_)) => {}
        }
    };
    // 期限は接続から 2 秒。ハンドシェイクの後にさらに 2 秒（合計 3.2 秒）待たない
    assert!(closed < Duration::from_millis(3000), "{closed:?}");
    assert!(closed >= Duration::from_millis(1700), "{closed:?}");
}

// ---------------------------------------------------------------------------
// REQ-0096: 進まない書き込み・本文の読み取りの打ち切り
// ---------------------------------------------------------------------------

fn stall_limits(io_stall_timeout: Duration) -> ListenerLimits {
    ListenerLimits {
        // ヘッダの期限は長くして、進まない入出力の期限だけを確かめる
        header_read_timeout: Duration::from_secs(60),
        io_stall_timeout,
        ..ListenerLimits::default()
    }
}

/// REQ-0096: 要求を重ねて送り続け、応答を読まない接続は、書き込みが進まなく
/// なってから期限で打ち切られる。
#[tokio::test]
async fn listener_cuts_off_connection_that_never_reads_responses() {
    let (addr, _dir) = spawn_client_listener(stall_limits(Duration::from_secs(1)));
    const REQUESTS: usize = 300_000;

    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut reader, mut writer) = stream.into_split();
    let batch = REQUEST.repeat(1000);
    let sender = tokio::spawn(async move {
        for _ in 0..REQUESTS / 1000 {
            if writer.write_all(&batch).await.is_err() {
                return;
            }
        }
        // 全部送り終えても閉じず、サーバが閉じるのを待つ
        std::future::pending::<()>().await;
    });

    // 応答を読まないまま、期限を十分に過ぎるまで待つ
    tokio::time::sleep(Duration::from_secs(4)).await;

    // 打ち切られていれば、積まれていた応答の途中で終わる（全件は届かない）
    let mut received = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let outcome = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    received.extend_from_slice(&chunk[..n]);
                    // 全件分の応答が届いたら、打ち切られなかったということ
                    if received
                        .windows(15)
                        .filter(|w| *w == b"HTTP/1.1 200 OK")
                        .count()
                        >= REQUESTS
                    {
                        break;
                    }
                }
            }
        }
    })
    .await;
    sender.abort();
    assert!(outcome.is_ok(), "接続が閉じられず、応答も尽きなかった");
    let answered = received
        .windows(15)
        .filter(|w| *w == b"HTTP/1.1 200 OK")
        .count();
    assert!(
        answered < REQUESTS,
        "応答を読まない接続が打ち切られず、全件が応答された（{answered}）"
    );
}

/// REQ-0096: 管理用待ち受けで、認証済みの POST の本文が途中で止まった接続は、
/// 読み取りが進まなくなってから期限で打ち切られる。
#[tokio::test]
async fn admin_listener_cuts_off_connection_with_stalled_request_body() {
    let (addr, _dir) = spawn_admin_listener(stall_limits(Duration::from_secs(1)));

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let started = Instant::now();
    stream
        .write_all(
            b"POST /admin/api/denylist HTTP/1.1\r\nHost: localhost\r\n\
              Authorization: Bearer 0123456789abcdef0123456789abcdef\r\n\
              Content-Type: application/json\r\nContent-Length: 200\r\n\r\n{\"kind\":",
        )
        .await
        .unwrap();
    let closed = closed_since(started, &mut stream, Duration::from_secs(10))
        .await
        .expect("本文が止まった接続が期限内に閉じられなかった");
    assert!(closed >= Duration::from_millis(700), "{closed:?}");
}

/// REQ-0096: 遅くても進んでいる転送は打ち切らない。本文を期限より遅い間隔の
/// 断片で送り続ける要求も、応答を期限をまたぐ時間をかけて少しずつ読む接続も、
/// 最後まで処理される。
#[tokio::test]
async fn slow_but_progressing_transfers_are_not_cut_off() {
    use axum::routing::get;
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(AppState::new(RoutingConfig::default(), dir.path()));
    let cut = Arc::new(AtomicBool::new(false));
    // 管理用ルータに、ソケットの待ち行列を超える大きさ（64 MiB）の応答を、少しずつ
    // 生成して返す経路を足す。接続が途中で閉じられると、本文は出し切る前に捨てられ、
    // `cut` が立つ。
    struct DropFlag {
        finished: AtomicBool,
        cut: Arc<AtomicBool>,
    }
    impl Drop for DropFlag {
        fn drop(&mut self) {
            if !self.finished.load(Ordering::SeqCst) {
                self.cut.store(true, Ordering::SeqCst);
            }
        }
    }
    let route_cut = Arc::clone(&cut);
    let app = build_admin_router(state, "0123456789abcdef0123456789abcdef").route(
        "/endless",
        get(move || {
            let guard = DropFlag {
                finished: AtomicBool::new(false),
                cut: Arc::clone(&route_cut),
            };
            async move {
                let chunks =
                    futures_util::stream::unfold((0usize, guard), |(i, guard)| async move {
                        if i >= 64 {
                            guard.finished.store(true, Ordering::SeqCst);
                            return None;
                        }
                        let chunk = bytes::Bytes::from(vec![b'x'; 1024 * 1024]);
                        Some((Ok::<_, std::convert::Infallible>(chunk), (i + 1, guard)))
                    });
                axum::body::Body::from_stream(chunks)
            }
        }),
    );
    let addr = spawn_listener(app, stall_limits(Duration::from_secs(2)));

    // 本文: 期限の 2 秒より短い間隔（0.4 秒）で 1 バイトずつ、合計 2.4 秒以上かけて送る
    let body = br#"{"kind":"digest","value":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}"#;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            format!(
                "POST /admin/api/denylist HTTP/1.1\r\nHost: localhost\r\n\
                 Authorization: Bearer 0123456789abcdef0123456789abcdef\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let (head, tail) = body.split_at(body.len() - 6);
    stream.write_all(head).await.unwrap();
    for byte in tail {
        tokio::time::sleep(Duration::from_millis(400)).await;
        stream.write_all(&[*byte]).await.unwrap();
    }
    let mut buf = [0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("進んでいる本文の要求に応答がなかった")
        .unwrap();
    let response = String::from_utf8_lossy(&buf[..n]).to_string();
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "進んでいる本文の要求が打ち切られた: {response}"
    );

    // 応答: 送信バッファに収まらない大きさの応答を、期限（2 秒）を何度もまたぐ間、
    // ゆっくり（約 100 KB/s）読む。Linux は送信バッファの空きが戻るまで書き込み可能を
    // 知らせないため、読み手が遅いと `poll_write` が期限より長く `Pending` のままになる。
    // それでも読み手は進んでいるので、サーバは打ち切ってはならない。
    // （ループバックの受信側は、MSS（約 64 KB）ずつしか窓を開けない。この読み速度は、
    // 1 つの期限の間に窓が開く程度の遅さに選んである。）
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /endless HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let started = Instant::now();
    let mut total = 0usize;
    let mut chunk = vec![0u8; 8 * 1024];
    while started.elapsed() < Duration::from_secs(7) {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .expect("進んでいる転送が止まった")
            .expect("進んでいる転送が打ち切られた");
        assert!(n > 0, "進んでいる転送が途中で閉じられた（{total}）");
        total += n;
    }
    // 期限（2 秒）の 3 倍以上の時間をかけても、本文の生成が途中で捨てられていない
    // （接続が閉じられると、本文は最後まで出し切らずに捨てられる）
    assert!(
        !cut.load(Ordering::SeqCst),
        "遅くても進んでいる読み手の接続が打ち切られた（{total} バイト受信）"
    );
}

/// REQ-0096: TLS でも、要求を重ねて送り続け、応答を読まない接続は、書き込みが進まなく
/// なってから期限で打ち切られる（TLS の下のソケットへの書き込みが測られる）。
#[tokio::test]
async fn tls_listener_cuts_off_connection_that_never_reads_responses() {
    let fixture = spawn_tls_listener(stall_limits(Duration::from_secs(1)), &[b"http/1.1"]);
    const REQUESTS: usize = 300_000;

    let tcp = TcpStream::connect(fixture.addr).await.unwrap();
    let tls = fixture.connector.connect(localhost(), tcp).await.unwrap();
    let (mut reader, mut writer) = tokio::io::split(tls);
    let batch = REQUEST.repeat(1000);
    let sender = tokio::spawn(async move {
        for _ in 0..REQUESTS / 1000 {
            if writer.write_all(&batch).await.is_err() {
                return;
            }
        }
        std::future::pending::<()>().await;
    });

    // 応答を読まないまま、期限を十分に過ぎるまで待つ
    tokio::time::sleep(Duration::from_secs(4)).await;

    let mut received = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let outcome = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    received.extend_from_slice(&chunk[..n]);
                    if received
                        .windows(15)
                        .filter(|w| *w == b"HTTP/1.1 200 OK")
                        .count()
                        >= REQUESTS
                    {
                        break;
                    }
                }
            }
        }
    })
    .await;
    sender.abort();
    assert!(outcome.is_ok(), "接続が閉じられず、応答も尽きなかった");
    let answered = received
        .windows(15)
        .filter(|w| *w == b"HTTP/1.1 200 OK")
        .count();
    assert!(
        answered < REQUESTS,
        "TLS で応答を読まない接続が打ち切られず、全件が応答された（{answered}）"
    );
}

/// h2 のクライアントで、`/big` を `streams` 本要求する。応答の窓の初期値は `window`。
async fn h2_client_requesting_big(
    fixture: &TlsFixture,
    path: &str,
    window: u32,
    streams: usize,
) -> (
    tokio::task::JoinHandle<Result<(), h2::Error>>,
    Vec<h2::RecvStream>,
) {
    let tcp = TcpStream::connect(fixture.addr).await.unwrap();
    let tls = fixture.connector.connect(localhost(), tcp).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut send, conn) = h2::client::Builder::new()
        .initial_window_size(window)
        .handshake::<_, bytes::Bytes>(tls)
        .await
        .unwrap();
    let conn_task = tokio::spawn(conn);
    let mut bodies = Vec::new();
    for _ in 0..streams {
        let request = http::Request::get(format!("https://127.0.0.1{path}"))
            .body(())
            .unwrap();
        send = send.ready().await.unwrap();
        let (response, _) = send.send_request(request, true).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(5), response)
            .await
            .expect("応答のヘッダが届かなかった")
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        bodies.push(response.into_body());
    }
    // 要求を送る側は、接続の寿命を保つため手放さない
    std::mem::forget(send);
    (conn_task, bodies)
}

/// REQ-0096: h2 で、ストリームの窓を 0 にして応答を受け取らない接続は、応答が
/// フロー制御で止まっていても（ソケットへの書き込みは止まらない）、期限で打ち切られる。
/// 処理中の要求があるので、REQ-0089 のアイドルの期限（ここでは 60 秒）では切れない。
#[tokio::test]
async fn tls_h2_connection_whose_responses_are_blocked_by_flow_control_is_cut_off() {
    let fixture = spawn_tls_big_listener(stall_limits(Duration::from_secs(1)), &[b"h2"]);

    let started = Instant::now();
    let (conn_task, _bodies) = h2_client_requesting_big(&fixture, "/big", 0, 8).await;
    tokio::time::timeout(Duration::from_secs(8), conn_task)
        .await
        .expect("フロー制御で止まった応答の接続が期限内に閉じられなかった")
        .unwrap()
        .ok();
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(700), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
}

/// REQ-0096: h2 で、窓を少しずつ広げながら（約 30 KB/s）読む接続は、応答が期限（1 秒）の
/// 10 倍以上の間続いても打ち切られない。
#[tokio::test]
async fn tls_h2_slow_but_progressing_client_is_not_cut_off() {
    let fixture = spawn_tls_big_listener(stall_limits(Duration::from_secs(1)), &[b"h2"]);

    let (conn_task, mut bodies) = h2_client_requesting_big(&fixture, "/big", 8192, 1).await;
    let mut body = bodies.pop().unwrap();
    let mut flow = body.flow_control().clone();
    let started = Instant::now();
    let mut total = 0usize;
    while started.elapsed() < Duration::from_secs(12) {
        let data = tokio::time::timeout(Duration::from_secs(3), body.data())
            .await
            .expect("進んでいる h2 の転送が止まった")
            .expect("応答が途中で終わった")
            .expect("進んでいる h2 の転送が打ち切られた");
        total += data.len();
        flow.release_capacity(data.len()).unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(!conn_task.is_finished(), "接続が閉じられた（{total}）");
    assert!(total > 128 * 1024, "{total}");
    conn_task.abort();
}

/// REQ-0089: 本文を一度に渡して終わる大きな応答（8 MiB）を、TLS の HTTP/1.1 で
/// 約 1 MB/s の遅さで読んでも、本文を渡し終えた後の書き出しがアイドルとして
/// 切られず、最後まで届く（期限は 1 秒）。
#[tokio::test]
async fn tls_http1_large_in_memory_response_read_slowly_is_delivered_in_full() {
    let fixture = spawn_tls_big_listener(
        ListenerLimits {
            header_read_timeout: Duration::from_secs(1),
            io_stall_timeout: Duration::from_secs(1),
            ..ListenerLimits::default()
        },
        &[b"http/1.1"],
    );
    let tcp = TcpStream::connect(fixture.addr).await.unwrap();
    let mut tls = fixture.connector.connect(localhost(), tcp).await.unwrap();
    tls.write_all(b"GET /mem HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut chunk = vec![0u8; 64 * 1024];
    let mut total = 0usize;
    let mut expected = usize::MAX;
    while total < expected {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut chunk))
            .await
            .expect("応答が止まった")
            .unwrap_or_else(|err| panic!("応答が途中で切られた（{total} バイト）: {err}"));
        assert!(n > 0, "応答が途中で閉じられた（{total} バイト）");
        if total == 0 {
            let head_end = chunk[..n]
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("先頭の読み取りにヘッダが収まらなかった")
                + 4;
            expected = head_end + MEM_BODY_BYTES;
        }
        total += n;
    }
    assert_eq!(total, expected);
}

/// REQ-0089: 同じ応答を、TLS の h2 で約 1 MB/s の遅さで読んでも、最後まで届く。
#[tokio::test]
async fn tls_h2_large_in_memory_response_read_slowly_is_delivered_in_full() {
    let fixture = spawn_tls_big_listener(
        ListenerLimits {
            header_read_timeout: Duration::from_secs(1),
            io_stall_timeout: Duration::from_secs(1),
            ..ListenerLimits::default()
        },
        &[b"h2"],
    );
    // 窓を小さくして、本文を渡し終えた後の送信が、読む速さに待たされる状態を通す
    let (conn_task, mut bodies) = h2_client_requesting_big(&fixture, "/mem", 1 << 16, 1).await;
    let mut body = bodies.pop().unwrap();
    let mut flow = body.flow_control().clone();
    let mut total = 0usize;
    while total < MEM_BODY_BYTES {
        let data = tokio::time::timeout(Duration::from_secs(5), body.data())
            .await
            .expect("応答が止まった")
            .unwrap_or_else(|| panic!("応答が途中で終わった（{total} バイト）"))
            .unwrap_or_else(|err| panic!("応答が途中で切られた（{total} バイト）: {err}"));
        total += data.len();
        flow.release_capacity(data.len()).unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(total, MEM_BODY_BYTES);
    conn_task.abort();
}

// ---------------------------------------------------------------------------
// REQ-0097: 送信元ごとの同時接続数の上限、管理用の許可範囲の受け入れ時の判定
// ---------------------------------------------------------------------------

/// 受け入れた直後に閉じられた（要求を送らなくても EOF / reset になる）か。
async fn closed_immediately(stream: &mut TcpStream) -> bool {
    closed_after(stream, Duration::from_secs(2)).await.is_some()
}

/// REQ-0097: 同じ送信元からの同時接続が上限に達すると、超えた接続は受け入れ直後に
/// 閉じられ、全体の枠は使わない。保持中の接続が閉じれば、また受け付ける。
#[tokio::test]
async fn listener_closes_connections_beyond_the_per_source_cap_immediately() {
    let (addr, _dir) = spawn_client_listener(ListenerLimits {
        max_connections: 16,
        max_connections_per_source: 2,
        ..ListenerLimits::default()
    });

    let mut first = TcpStream::connect(addr).await.unwrap();
    let mut second = TcpStream::connect(addr).await.unwrap();
    for stream in [&mut first, &mut second] {
        assert_eq!(
            request_on(stream, Duration::from_secs(5)).await.as_deref(),
            Some("HTTP/1.1 200 OK")
        );
    }
    // 3 つ目以降は、要求を待たず閉じられる（待たされるのではない）。何度繰り返しても、
    // 閉じられた接続が全体の枠を占有し続けない
    for _ in 0..40 {
        let mut over = TcpStream::connect(addr).await.unwrap();
        assert!(
            closed_immediately(&mut over).await,
            "送信元ごとの上限を超えた接続が閉じられなかった"
        );
    }
    // 保持中の接続は影響を受けない
    assert_eq!(
        request_on(&mut first, Duration::from_secs(5))
            .await
            .as_deref(),
        Some("HTTP/1.1 200 OK")
    );
    // 1 つ閉じると、同じ送信元から再び受け付けられる
    drop(second);
    let mut again = None;
    for _ in 0..50 {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        if request_on(&mut stream, Duration::from_millis(500))
            .await
            .is_some()
        {
            again = Some(stream);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(again.is_some(), "空きができても受け付けなかった");
}

/// REQ-0097: 管理用待ち受けでも、同じ送信元の接続数の上限が受け入れ直後に効く。
#[tokio::test]
async fn admin_listener_closes_connections_beyond_the_per_source_cap_immediately() {
    let (addr, _dir) = spawn_admin_listener(ListenerLimits {
        max_connections: 16,
        max_connections_per_source: 1,
        ..ListenerLimits::default()
    });
    let mut first = TcpStream::connect(addr).await.unwrap();
    assert!(request_on(&mut first, Duration::from_secs(5))
        .await
        .is_some());
    let mut over = TcpStream::connect(addr).await.unwrap();
    assert!(
        closed_immediately(&mut over).await,
        "管理用待ち受けで送信元ごとの上限を超えた接続が閉じられなかった"
    );
}

/// REQ-0086 / 0097: 管理用の許可範囲（`allowed_sources`）の外の接続は、受け入れた
/// 直後（要求を読む前）に閉じられる。範囲内の接続は処理される。
#[tokio::test]
async fn admin_listener_closes_connections_outside_allowed_sources_immediately() {
    let outside: Cidr = "10.0.0.0/8".parse().unwrap();
    let (addr, _dir) = spawn_admin_listener(ListenerLimits {
        allowed_sources: vec![outside],
        ..ListenerLimits::default()
    });
    let mut stream = TcpStream::connect(addr).await.unwrap();
    assert!(
        closed_immediately(&mut stream).await,
        "許可範囲外の接続が受け入れた直後に閉じられなかった"
    );

    let inside: Cidr = "127.0.0.0/8".parse().unwrap();
    let (addr, _dir) = spawn_admin_listener(ListenerLimits {
        allowed_sources: vec![inside],
        ..ListenerLimits::default()
    });
    let mut stream = TcpStream::connect(addr).await.unwrap();
    // 範囲内の接続は、要求を処理される（応答の内容は問わない）
    assert!(request_on(&mut stream, Duration::from_secs(5))
        .await
        .is_some());
}

fn write_config(dir: &std::path::Path, body: &str) -> std::path::PathBuf {
    let path = dir.join("config.toml");
    std::fs::write(&path, body).unwrap();
    path
}

/// REQ-0089 / 0090 / 0096 / 0097: 既定値は、ヘッダ 30 秒・接続数 1024（管理用 64）・停滞 60 秒・
/// 送信元ごと 64（管理用 16）・上流への
/// 接続 10 秒・読み取り 60 秒。設定で変えられ、0 や範囲外は起動を失敗させる。
#[test]
fn listener_and_upstream_limits_have_defaults_and_are_configurable() {
    let dir = tempfile::tempdir().unwrap();
    let config = Config::load(&write_config(dir.path(), "")).unwrap();
    assert_eq!(config.listener.header_read_timeout, Duration::from_secs(30));
    assert_eq!(config.listener.max_connections, 1024);
    assert_eq!(config.listener.io_stall_timeout, Duration::from_secs(60));
    assert_eq!(config.listener.max_connections_per_source, 64);
    assert_eq!(config.upstream_timeouts.connect, Duration::from_secs(10));
    assert_eq!(config.upstream_timeouts.read, Duration::from_secs(60));
    let token = "0123456789abcdef0123456789abcdef";
    let admin_toml = format!("[admin]\ntoken = \"{token}\"\n");
    let config = Config::load(&write_config(dir.path(), &admin_toml)).unwrap();
    let admin = config.admin.unwrap();
    assert_eq!(admin.max_connections, 64);
    assert_eq!(admin.max_connections_per_source, 16);

    let config = Config::load(&write_config(
        dir.path(),
        &format!(
            "[server]\nheader_read_timeout = \"5s\"\nmax_connections = 7\n\
             io_stall_timeout = \"9s\"\nmax_connections_per_source = 5\n\
             [admin]\ntoken = \"{token}\"\nmax_connections = 3\n\
             max_connections_per_source = 2\n\
             [upstream]\nconnect_timeout = \"2s\"\nread_timeout = \"15s\"\n"
        ),
    ))
    .unwrap();
    assert_eq!(config.listener.header_read_timeout, Duration::from_secs(5));
    assert_eq!(config.listener.max_connections, 7);
    assert_eq!(config.listener.io_stall_timeout, Duration::from_secs(9));
    assert_eq!(config.listener.max_connections_per_source, 5);
    let admin = config.admin.unwrap();
    assert_eq!(admin.max_connections, 3);
    assert_eq!(admin.max_connections_per_source, 2);
    assert_eq!(config.upstream_timeouts.connect, Duration::from_secs(2));
    assert_eq!(config.upstream_timeouts.read, Duration::from_secs(15));

    // 単位を省いた数値は、書き方（単位つきの文字列）を示して拒否する
    let message = Config::load(&write_config(
        dir.path(),
        "[server]\nheader_read_timeout = 30\n",
    ))
    .err()
    .expect("単位のない数値は拒否される")
    .to_string();
    assert!(message.contains("\"30s\""), "{message}");

    for invalid in [
        "[server]\nheader_read_timeout = \"0s\"\n",
        "[server]\nheader_read_timeout = \"soon\"\n",
        "[server]\nmax_connections = 0\n",
        "[server]\nmax_connections = -1\n",
        "[admin]\nmax_connections = 0\n",
        "[server]\nio_stall_timeout = \"0s\"\n",
        "[server]\nmax_connections_per_source = 0\n",
        "[admin]\nmax_connections_per_source = 0\n",
        "[upstream]\nconnect_timeout = \"0s\"\n",
        "[upstream]\nread_timeout = \"0\"\n",
    ] {
        assert!(
            Config::load(&write_config(dir.path(), invalid)).is_err(),
            "拒否されるべき設定が通った: {invalid}"
        );
    }
}

/// 起動した実行ファイルを、テストが途中で失敗しても必ず止める。
struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// 設定本文（クライアント向けと管理用のポートから組み立てる）で実行ファイルを起動する。
/// 空きポートを調べてから起動するまでの間に他のプロセスに取られることがあるため、
/// 起動直後に終了していたら、別のポートでやり直す。
async fn start_executable(
    dir: &std::path::Path,
    body: impl Fn(u16, u16) -> String,
) -> (KillOnDrop, u16, u16) {
    start_executable_logging(dir, body, None).await
}

/// `log` があれば、実行ファイルのログをそこへ書き出し、上流への通信は閉じた
/// プロキシへ向ける（実在の上流へ問い合わせず、届かない状態にする）。
async fn start_executable_logging(
    dir: &std::path::Path,
    body: impl Fn(u16, u16) -> String,
    log: Option<&std::path::Path>,
) -> (KillOnDrop, u16, u16) {
    // 2 つを同時に待ち受けて番号を取り、同じ番号にならないようにする。
    let free_ports = || {
        let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
        let (client, admin) = (bind(), bind());
        let port = |listener: &TcpListener| listener.local_addr().unwrap().port();
        (port(&client), port(&admin))
    };
    // ログは最初に 1 回だけ空にする。起動の処理の一部は待ち受けより先に済むので、
    // やり直しで消すと、先の起動が書いた内容が失われる。
    if let Some(log) = log {
        std::fs::File::create(log).unwrap();
    }
    for _ in 0..5 {
        let (client_port, admin_port) = free_ports();
        let config = write_config(dir, &body(client_port, admin_port));
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_oci-cache"));
        command
            .arg("--config")
            .arg(&config)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        if let Some(log) = log {
            command
                .stdout(std::fs::File::options().append(true).open(log).unwrap())
                .env_remove("RUST_LOG")
                .env_remove("NO_PROXY")
                .env_remove("no_proxy");
            for name in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
                command.env(name, "http://127.0.0.1:1");
            }
        }
        let mut child = KillOnDrop(command.spawn().unwrap());
        tokio::time::sleep(Duration::from_millis(500)).await;
        if child.0.try_wait().unwrap().is_none() {
            return (child, client_port, admin_port);
        }
    }
    panic!("実行ファイルが起動しなかった（ポートの競合が続いた）");
}

async fn connect_to(port: u16) -> TcpStream {
    for _ in 0..100 {
        if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)).await {
            return stream;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("実行ファイルの待ち受けに接続できなかった（{port}）");
}

/// REQ-0086 / 0097: 設定の管理用の許可範囲と送信元ごとの上限が、実行ファイルの
/// 管理用待ち受けの受け入れへ届いている。
#[tokio::test]
async fn executable_applies_admin_source_limits() {
    let dir = tempfile::tempdir().unwrap();
    let (_child, _client_port, admin_port) = start_executable(dir.path(), |client, admin| {
        format!(
            "[server]\nlisten = \"127.0.0.1:{client}\"\n\
             [storage]\npath = \"{}\"\n\
             [admin]\nlisten = \"127.0.0.1:{admin}\"\nmax_connections_per_source = 1\n\
             allowed_sources = [\"127.0.0.0/8\"]\n\
             token = \"0123456789abcdef0123456789abcdef\"\n",
            dir.path().join("data").display()
        )
    })
    .await;
    let mut first = connect_to(admin_port).await;
    assert!(request_on(&mut first, Duration::from_secs(5))
        .await
        .is_some());
    let mut over = connect_to(admin_port).await;
    assert!(
        closed_after(&mut over, Duration::from_secs(2))
            .await
            .is_some(),
        "管理用の送信元ごとの上限が実行ファイルに届いていない"
    );
    drop(first);

    // 許可範囲の外だけを許可する設定では、受け入れ直後に閉じられる
    let dir2 = tempfile::tempdir().unwrap();
    let (_child2, _c, admin_port) = start_executable(dir2.path(), |client, admin| {
        format!(
            "[server]\nlisten = \"127.0.0.1:{client}\"\n\
             [storage]\npath = \"{}\"\n\
             [admin]\nlisten = \"127.0.0.1:{admin}\"\nallowed_sources = [\"10.0.0.0/8\"]\n\
             token = \"0123456789abcdef0123456789abcdef\"\n",
            dir2.path().join("data").display()
        )
    })
    .await;
    let mut outside = connect_to(admin_port).await;
    assert!(
        closed_after(&mut outside, Duration::from_secs(2))
            .await
            .is_some(),
        "管理用の許可範囲が実行ファイルの受け入れに届いていない"
    );
}

/// REQ-0089: 設定の値が実行ファイルの待ち受けへ届いている（クライアント向けの
/// ヘッダ期限、管理用の接続数の上限）。
#[tokio::test]
async fn executable_applies_configured_listener_limits() {
    let dir = tempfile::tempdir().unwrap();
    let (_child, client_port, admin_port) = start_executable(dir.path(), |client, admin| {
        format!(
            "[server]\nlisten = \"127.0.0.1:{client}\"\nheader_read_timeout = \"1s\"\n\
             max_connections_per_source = 1\n\
             [storage]\npath = \"{}\"\n\
             [admin]\nlisten = \"127.0.0.1:{admin}\"\nmax_connections = 1\n\
             token = \"0123456789abcdef0123456789abcdef\"\n",
            dir.path().join("data").display()
        )
    })
    .await;
    let connect = connect_to;

    let mut silent = connect(client_port).await;
    // REQ-0097: 設定した送信元ごとの上限（1）を超えた接続は、ヘッダの期限（1 秒）を
    // 待たず、受け入れ直後に閉じられる
    let mut over = connect(client_port).await;
    let over_closed = closed_after(&mut over, Duration::from_secs(5))
        .await
        .expect("送信元ごとの上限を超えた接続が閉じられなかった");
    assert!(over_closed < Duration::from_millis(700), "{over_closed:?}");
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
}

/// REQ-0093: 実行ファイルは、導出を持たないリポジトリの拒否（この要求より前の版の
/// 登録）について、配信を始める前にタグから辿れる内容の拒否を導出する。
#[tokio::test]
async fn startup_completes_repository_denials_registered_without_derived_digests() {
    let server = MockServer::start().await;
    let manifest = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"x","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":0},"layers":[]}"#;
    let digest = digest_of(manifest);
    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v2/library/nginx/manifests/1.27"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(manifest.to_vec()))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    {
        let config = RoutingConfig {
            upstreams: vec![Upstream::new("docker.io", server.uri())],
            probe_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let state = Arc::new(AppState::new(config, &data));
        let response = tower::ServiceExt::oneshot(
            build_router_shared(state.clone()),
            axum::http::Request::get("/v2/library/nginx/manifests/1.27?ns=docker.io")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        state.flush_pending().await.unwrap();
    }
    oci_cache::storage::DenyIndex::open(data.join("denylist.redb"))
        .unwrap()
        .add(
            oci_cache::storage::DenyKind::Repository,
            "library/nginx",
            "以前の登録",
        )
        .unwrap();

    let (_child, _, admin_port) = start_executable(dir.path(), |client, admin| {
        format!(
            "[server]\nlisten = \"127.0.0.1:{client}\"\n\
             [storage]\npath = \"{}\"\n\
             [admin]\nlisten = \"127.0.0.1:{admin}\"\n\
             token = \"0123456789abcdef0123456789abcdef\"\n",
            data.display()
        )
    })
    .await;
    let mut stream = connect_to(admin_port).await;
    stream
        .write_all(
            b"GET /admin/api/denylist HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
              Authorization: Bearer 0123456789abcdef0123456789abcdef\r\n\r\n",
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
        .await
        .expect("一覧の応答が返らなかった")
        .unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(response.contains(&digest), "{response}");
}

/// REQ-0098 / REQ-0099 / REQ-0100: 壊れたタグの記録と壊れたマニフェストがある保存
/// 領域でも、実行ファイルは上流に届かないまま起動して待ち受け、記録を作り直し、
/// 壊れた内容を捨て、壊れていたことと修復の経過をログに出す。
#[tokio::test]
async fn executable_repairs_broken_storage_and_logs_it_while_upstream_is_down() {
    let server = MockServer::start().await;
    let manifest = |config: char| {
        format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"x","digest":"sha256:{}","size":0}},"layers":[]}}"#,
            config.to_string().repeat(64)
        )
        .into_bytes()
    };
    let (intact, damaged) = (manifest('1'), manifest('2'));
    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    for (tag, body) in [("intact", &intact), ("damaged", &damaged)] {
        Mock::given(method("GET"))
            .and(path(format!("/v2/library/nginx/manifests/{tag}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
            .mount(&server)
            .await;
    }

    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    {
        let config = RoutingConfig {
            upstreams: vec![Upstream::new("docker.io", server.uri())],
            probe_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let state = Arc::new(AppState::new(config, &data));
        for tag in ["intact", "damaged"] {
            let response = tower::ServiceExt::oneshot(
                build_router_shared(state.clone()),
                axum::http::Request::get(format!("/v2/library/nginx/manifests/{tag}?ns=docker.io"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), axum::http::StatusCode::OK);
        }
        state.flush_pending().await.unwrap();
    }
    let digest = digest_of(&damaged);
    let file = data
        .join("blobs/sha256")
        .join(digest.strip_prefix("sha256:").unwrap());
    std::fs::write(&file, b"damaged").unwrap();
    // 上流の接続先が実行ファイルと違うので、再検証状態は起動時に破棄される。壊す索引は、
    // タグを持たない上流のものにして、docker.io の記録から壊れた内容を見つけさせる。
    std::fs::create_dir_all(data.join("upstreams/ghcr.io")).unwrap();
    std::fs::write(data.join("upstreams/ghcr.io/index.json"), b"").unwrap();

    let log = dir.path().join("log");
    let (_child, client_port, _) = start_executable_logging(
        dir.path(),
        |client, admin| {
            format!(
                "[server]\nlisten = \"127.0.0.1:{client}\"\n\
                 [storage]\npath = \"{}\"\n\
                 [admin]\nlisten = \"127.0.0.1:{admin}\"\n\
                 token = \"0123456789abcdef0123456789abcdef\"\n",
                data.display()
            )
        },
        Some(&log),
    )
    .await;

    // 保存済みの内容は、起動の直後から返る。
    let mut stream = connect_to(client_port).await;
    let request = format!(
        "GET /v2/library/nginx/manifests/{}?ns=docker.io HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        digest_of(&intact)
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
        .await
        .expect("応答が返らなかった")
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200"));

    let expected = [
        "タグの記録が壊れています",
        "タグの記録を作り直して修復しました",
        "壊れた保存内容を捨てました",
        "保存内容を取り直せませんでした",
    ];
    let mut text = String::new();
    for _ in 0..600 {
        text = std::fs::read_to_string(&log).unwrap();
        if expected.iter().all(|line| text.contains(line)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for line in expected {
        assert!(text.contains(line), "{line} がログに無い:\n{text}");
    }
    assert!(data.join("upstreams/ghcr.io/index.json.broken").exists());
    assert!(!file.exists(), "壊れた内容が残っている");
}

// ---------------------------------------------------------------------------
// Issue 48（情報）: 保存先の権限と、秘密を含む設定ファイルの権限
// ---------------------------------------------------------------------------

/// このプログラムが作る保存先は、所有者だけが読める（0700）。既にあるディレクトリ
/// （コンテナのボリュームなど）の権限は変えない。
#[cfg(unix)]
#[tokio::test]
async fn created_storage_directory_is_private_and_existing_one_is_left_alone() {
    use std::os::unix::fs::PermissionsExt;
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let dir = tempfile::tempdir().unwrap();

    let created = dir.path().join("parent").join("data");
    AppState::try_new(RoutingConfig::default(), &created).unwrap();
    assert_eq!(mode(&created), 0o700);

    let existing = dir.path().join("volume");
    std::fs::create_dir(&existing).unwrap();
    std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o755)).unwrap();
    AppState::try_new(RoutingConfig::default(), &existing).unwrap();
    assert_eq!(mode(&existing), 0o755);
}

/// 秘密（管理用トークン・上流の認証情報）を書いた設定ファイルを、他の利用者が
/// 読める時だけ知らせる。
#[cfg(unix)]
#[test]
fn config_with_secrets_readable_by_others_is_reported() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let exposed = |body: &str, mode: u32| {
        let path = write_config(dir.path(), body);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        Config::load(&path).unwrap().secrets_exposed
    };
    let token = "[admin]\ntoken = \"0123456789abcdef\"\n";
    let auth = "[upstreams.\"docker.io\".auth]\nusername = \"u\"\npassword = \"p\"\n";

    assert!(exposed(token, 0o644));
    assert!(exposed(auth, 0o604));
    assert!(!exposed(token, 0o640));
    assert!(!exposed("[cache]\n", 0o644));

    // TLS の秘密鍵も同じ基準で知らせる（証明書は公開の情報なので見ない）
    let key = dir.path().join("key.pem");
    let body = format!(
        "[server]\ntls_cert = \"cert.pem\"\ntls_key = \"{}\"\n",
        key.display()
    );
    std::fs::write(&key, "key").unwrap();
    for (mode, expected) in [(0o644, true), (0o640, false)] {
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
        let config = Config::load(&write_config(dir.path(), &body)).unwrap();
        assert_eq!(config.tls_key_exposed, expected, "{mode:o}");
    }
}

/// ファイルだけでは解釈できず、環境変数で直したり補ったりして読める設定でも、ファイルの
/// 秘密を他の利用者が読めることを知らせる。
#[test]
#[cfg(unix)]
fn exposed_secrets_are_reported_when_the_environment_completes_the_file() {
    use std::os::unix::fs::PermissionsExt;
    let cases: [(&str, &str, &str); 3] = [
        // トークンの型の誤りを、環境変数が直す
        (
            "[server]\nlisten = \"127.0.0.1:0\"\n[admin]\nlisten = \"127.0.0.1:0\"\ntoken = 7777300000000000001\n",
            "OCI_CACHE_ADMIN__TOKEN",
            "zqsecret-0123456789",
        ),
        // 認証情報に足りない項目を、環境変数が補う
        (
            "[server]\nlisten = \"127.0.0.1:0\"\n[upstreams.\"ghcr.io\".auth]\nusername = \"zqsecret-user\"\n",
            "OCI_CACHE_UPSTREAMS",
            "{\"ghcr.io\"={auth={password=\"zqsecret-password\"}}}",
        ),
        // 秘密でない項目の型の誤りを、環境変数が直す
        (
            "[server]\nlisten = \"127.0.0.1:0\"\nmax_connections = \"many\"\n[admin]\nlisten = \"127.0.0.1:0\"\ntoken = \"zqsecret-0123456789\"\n",
            "OCI_CACHE_SERVER__MAX_CONNECTIONS",
            "10",
        ),
    ];
    for (body, name, value) in cases {
        let dir = tempfile::tempdir().unwrap();
        let config = write_config(dir.path(), body);
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644)).unwrap();
        let log = dir.path().join("log");
        let mut child = KillOnDrop(
            std::process::Command::new(env!("CARGO_BIN_EXE_oci-cache"))
                .arg("--config")
                .arg(&config)
                .current_dir(dir.path())
                .env(name, value)
                .env_remove("RUST_LOG")
                .stdout(std::fs::File::create(&log).unwrap())
                .stderr(std::fs::File::options().append(true).open(&log).unwrap())
                .spawn()
                .unwrap(),
        );
        let warning = "トークンや認証情報を含む設定ファイルを、他の利用者も読めます";
        let mut printed = String::new();
        for _ in 0..200 {
            printed = std::fs::read_to_string(&log).unwrap();
            if printed.contains(warning) || child.0.try_wait().unwrap().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(printed.contains(warning), "{name}: {printed}");
        assert!(!printed.contains("zqsecret"), "値が出ている: {printed}");
        assert!(!printed.contains("77773"), "値が出ている: {printed}");
    }
}
