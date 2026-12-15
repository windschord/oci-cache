//! 拒否リストと管理用待ち受けのテスト。
//!
//! 対象要求: REQ-0060 〜 REQ-0068（`docs/requirements/access.yaml`）。
//! テスト名は同ファイルの `verification.ref` と一致させてある。

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request as HttpRequest, StatusCode};
use oci_cache::config::{Config, ConfigError};
use oci_cache::routing::{RoutingConfig, Upstream};
use oci_cache::server::{build_admin_router, build_router_shared, AppState};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tower::ServiceExt;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TOKEN: &str = "correct-horse-battery-staple";
const REPO: &str = "library/nginx";

fn digest_of(content: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(content)))
}

async fn register_anonymous_v2(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(server)
        .await;
}

async fn register_blob(server: &MockServer, repository: &str, digest: &str, content: &[u8]) {
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.to_vec()))
        .mount(server)
        .await;
}

async fn register_manifest(server: &MockServer, repository: &str, reference: &str, content: &[u8]) {
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/manifests/{reference}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.to_vec()))
        .mount(server)
        .await;
}

fn manifest_bytes() -> Vec<u8> {
    br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"x","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":0},"layers":[]}"#.to_vec()
}

fn new_state(root: &std::path::Path, upstream_uri: &str) -> Arc<AppState> {
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", upstream_uri.to_string())],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    Arc::new(AppState::new(config, root))
}

struct Apps {
    client: axum::Router,
    admin: axum::Router,
    _dir: TempDir,
}

fn build_apps(upstream_uri: &str) -> Apps {
    let dir = tempfile::tempdir().unwrap();
    let state = new_state(dir.path(), upstream_uri);
    Apps {
        client: build_router_shared(state.clone()),
        admin: build_admin_router(state, TOKEN),
        _dir: dir,
    }
}

async fn send(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<serde_json::Value>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut builder = HttpRequest::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    let request = match body {
        Some(json) => builder
            .header("Content-Type", "application/json")
            .body(Body::from(serde_json::to_vec(&json).unwrap()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, headers, bytes)
}

async fn deny(app: &axum::Router, kind: &str, value: &str) -> StatusCode {
    send(
        app,
        "POST",
        "/admin/api/denylist",
        Some(TOKEN),
        Some(serde_json::json!({"kind": kind, "value": value, "reason": "テスト"})),
    )
    .await
    .0
}

/// REQ-0060: 拒否リストに登録されたリポジトリ参照に該当する取得要求は、
/// 保存済みの内容であっても返さず、HTTP 403 を返す。
#[tokio::test]
async fn denied_repository_is_not_served_even_when_cached() {
    let server = MockServer::start().await;
    let content = manifest_bytes();
    let blob = b"layer-content".to_vec();
    let blob_digest = digest_of(&blob);
    register_anonymous_v2(&server).await;
    register_manifest(&server, REPO, "latest", &content).await;
    register_blob(&server, REPO, &blob_digest, &blob).await;
    let apps = build_apps(&server.uri());

    let manifest_uri = format!("/v2/{REPO}/manifests/latest?ns=docker.io");
    let blob_uri = format!("/v2/{REPO}/blobs/{blob_digest}?ns=docker.io");
    // 保存させる
    assert_eq!(
        send(&apps.client, "GET", &manifest_uri, None, None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        send(&apps.client, "GET", &blob_uri, None, None).await.0,
        StatusCode::OK
    );

    assert_eq!(deny(&apps.admin, "repository", REPO).await, StatusCode::OK);

    for uri in [&manifest_uri, &blob_uri] {
        let (status, _, body) = send(&apps.client, "GET", uri, None, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["errors"][0]["code"], "DENIED", "{uri}");
    }
    // 無関係なリポジトリは影響を受けない
    let (status, _, _) = send(
        &apps.client,
        "GET",
        "/v2/library/other/manifests/latest?ns=docker.io",
        None,
        None,
    )
    .await;
    assert_ne!(status, StatusCode::FORBIDDEN);
}

/// REQ-0060: 拒否リストに登録されたダイジェストに該当する取得要求は、
/// 保存済みの blob・マニフェストであっても返さない。他のリポジトリ参照
/// 経由の要求も同様に止める（blob はリポジトリ間で共有されるため）。
#[tokio::test]
async fn denied_digest_is_not_served_even_when_cached() {
    let server = MockServer::start().await;
    let content = manifest_bytes();
    let manifest_digest = digest_of(&content);
    let blob = b"layer-content".to_vec();
    let blob_digest = digest_of(&blob);
    register_anonymous_v2(&server).await;
    register_manifest(&server, REPO, &manifest_digest, &content).await;
    register_blob(&server, REPO, &blob_digest, &blob).await;
    register_blob(&server, "library/other", &blob_digest, &blob).await;
    let apps = build_apps(&server.uri());

    let manifest_uri = format!("/v2/{REPO}/manifests/{manifest_digest}?ns=docker.io");
    let blob_uri = format!("/v2/{REPO}/blobs/{blob_digest}?ns=docker.io");
    let other_blob_uri = format!("/v2/library/other/blobs/{blob_digest}?ns=docker.io");
    for uri in [&manifest_uri, &blob_uri] {
        assert_eq!(
            send(&apps.client, "GET", uri, None, None).await.0,
            StatusCode::OK
        );
    }

    assert_eq!(
        deny(&apps.admin, "digest", &blob_digest).await,
        StatusCode::OK
    );
    assert_eq!(
        deny(&apps.admin, "digest", &manifest_digest).await,
        StatusCode::OK
    );

    for uri in [&manifest_uri, &blob_uri, &other_blob_uri] {
        assert_eq!(
            send(&apps.client, "GET", uri, None, None).await.0,
            StatusCode::FORBIDDEN,
            "{uri}"
        );
    }
}

/// REQ-0060: タグ参照が拒否リストに登録されたダイジェストのマニフェストを
/// 指す場合も該当とする。
#[tokio::test]
async fn tag_resolving_to_denied_digest_is_not_served() {
    let server = MockServer::start().await;
    let content = manifest_bytes();
    let digest = digest_of(&content);
    register_anonymous_v2(&server).await;
    register_manifest(&server, REPO, "latest", &content).await;
    let apps = build_apps(&server.uri());

    let uri = format!("/v2/{REPO}/manifests/latest?ns=docker.io");
    let (status, headers, _) = send(&apps.client, "GET", &uri, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["docker-content-digest"], digest.as_str());

    assert_eq!(deny(&apps.admin, "digest", &digest).await, StatusCode::OK);

    assert_eq!(
        send(&apps.client, "GET", &uri, None, None).await.0,
        StatusCode::FORBIDDEN
    );
}

/// REQ-0061: 登録の応答を返した時点以降の取得要求から拒否が有効になる。
/// 解除すると、再び配信される。
#[tokio::test]
async fn denial_takes_effect_immediately_after_registration() {
    let server = MockServer::start().await;
    let content = manifest_bytes();
    register_anonymous_v2(&server).await;
    register_manifest(&server, REPO, "latest", &content).await;
    let apps = build_apps(&server.uri());
    let uri = format!("/v2/{REPO}/manifests/latest?ns=docker.io");

    assert_eq!(
        send(&apps.client, "GET", &uri, None, None).await.0,
        StatusCode::OK
    );
    assert_eq!(deny(&apps.admin, "repository", REPO).await, StatusCode::OK);
    // 登録の応答の直後の最初の要求から止まっている
    assert_eq!(
        send(&apps.client, "GET", &uri, None, None).await.0,
        StatusCode::FORBIDDEN
    );

    let (status, _, _) = send(
        &apps.admin,
        "DELETE",
        &format!("/admin/api/denylist?kind=repository&value={REPO}"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        send(&apps.client, "GET", &uri, None, None).await.0,
        StatusCode::OK
    );

    // 登録されていない対象の解除は 404
    let (status, _, _) = send(
        &apps.admin,
        "DELETE",
        &format!("/admin/api/denylist?kind=repository&value={REPO}"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// REQ-0062: 拒否リストの登録内容は再起動後も有効で、解除するまで続く。
#[tokio::test]
async fn denylist_survives_restart() {
    let server = MockServer::start().await;
    let content = manifest_bytes();
    register_anonymous_v2(&server).await;
    register_manifest(&server, REPO, "latest", &content).await;
    let dir = tempfile::tempdir().unwrap();
    let uri = format!("/v2/{REPO}/manifests/latest?ns=docker.io");

    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state, TOKEN);
        assert_eq!(
            send(&client, "GET", &uri, None, None).await.0,
            StatusCode::OK
        );
        assert_eq!(deny(&admin, "repository", REPO).await, StatusCode::OK);
        // `AppState`（と、その中の redb）をここで手放す
    }

    // 同じ保存先で作り直す = 再起動
    let state = new_state(dir.path(), &server.uri());
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state, TOKEN);
    assert_eq!(
        send(&client, "GET", &uri, None, None).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, _, body) = send(&admin, "GET", "/admin/api/denylist", Some(TOKEN), None).await;
    assert_eq!(status, StatusCode::OK);
    let list: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        list.as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "repository" && e["value"] == REPO),
        "再起動後に登録内容が見つからない: {list}"
    );
}

/// REQ-0063: 拒否リストの操作は、クライアント向けの待ち受けでは受け付けない。
#[tokio::test]
async fn admin_operations_not_available_on_client_listener() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let apps = build_apps(&server.uri());

    let body = serde_json::json!({"kind": "repository", "value": REPO});
    // トークンを付けても、クライアント向けの待ち受けでは登録できない
    let (status, _, _) = send(
        &apps.client,
        "POST",
        "/admin/api/denylist",
        Some(TOKEN),
        Some(body),
    )
    .await;
    assert!(
        status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED,
        "クライアント向けの待ち受けが拒否リストの登録を処理した: {status}"
    );
    let (status, _, _) = send(
        &apps.client,
        "GET",
        "/admin/api/denylist",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // 登録されていないので、管理用待ち受けの一覧も空のまま
    let (_, _, list) = send(&apps.admin, "GET", "/admin/api/denylist", Some(TOKEN), None).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&list).unwrap(),
        serde_json::json!([])
    );
    // 管理画面の静的資産もクライアント向けでは配信しない。パスの表記を変えても
    // （デバッグビルドの rust-embed はファイルシステムを正規化して読むため、
    // 文字列でパスを弾く実装では `/./admin.html` が通っていた）配信しない
    for uri in [
        "/admin.html",
        "/admin.js",
        "/./admin.html",
        "/.//admin.js",
        "/x/../admin.html",
        "//admin.html",
        "/ADMIN.html",
        "/%61dmin.html",
        "/admin/api/denylist/",
    ] {
        let (status, _, _) = send(&apps.client, "GET", uri, None, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }
}

/// REQ-0064: トークンを示さない要求は 401 を返し、何も変更しない。
#[tokio::test]
async fn admin_operation_without_token_is_unauthorized() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let apps = build_apps(&server.uri());
    let body = serde_json::json!({"kind": "repository", "value": REPO});

    async fn list(apps: &Apps) -> serde_json::Value {
        let (_, _, list) = send(&apps.admin, "GET", "/admin/api/denylist", Some(TOKEN), None).await;
        serde_json::from_slice(&list).unwrap()
    }

    // 未認証の一覧・登録は 401 になり、登録は実際には行われていない。
    for (method, body) in [("GET", None), ("POST", Some(body.clone()))] {
        let uri = "/admin/api/denylist";
        let (status, headers, _) = send(&apps.admin, method, uri, None, body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        assert!(headers.contains_key("www-authenticate"), "{method} {uri}");
        assert_eq!(list(&apps).await, serde_json::json!([]), "{method} {uri}");
    }

    // 未認証の削除は 401 になり、正しいトークンで登録済みの対象が残る。
    let (status, _, _) = send(
        &apps.admin,
        "POST",
        "/admin/api/denylist",
        Some(TOKEN),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let before = list(&apps).await;
    assert_eq!(before.as_array().map(Vec::len), Some(1));

    let uri = format!("/admin/api/denylist?kind=repository&value={REPO}");
    let (status, headers, _) = send(&apps.admin, "DELETE", &uri, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "DELETE {uri}");
    assert!(headers.contains_key("www-authenticate"), "DELETE {uri}");
    assert_eq!(list(&apps).await, before, "未認証の削除で登録が消えた");
}

/// REQ-0064: 一致しないトークン（長さだけ同じもの、前方一致するものを含む）
/// を示した要求は 401 を返す。
#[tokio::test]
async fn admin_operation_with_wrong_token_is_unauthorized() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let apps = build_apps(&server.uri());

    let same_length = "x".repeat(TOKEN.len());
    let prefix = &TOKEN[..TOKEN.len() - 1];
    let longer = format!("{TOKEN}-extra");
    for wrong in [same_length.as_str(), prefix, longer.as_str(), ""] {
        let (status, _, _) =
            send(&apps.admin, "GET", "/admin/api/denylist", Some(wrong), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "token={wrong:?}");
    }
    // Bearer 以外の方式は受け付けない
    let request = HttpRequest::builder()
        .uri("/admin/api/denylist")
        .header("Authorization", format!("Basic {TOKEN}"))
        .body(Body::empty())
        .unwrap();
    let response = apps.admin.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

fn write_config(dir: &std::path::Path, extra: &str) -> std::path::PathBuf {
    let path = dir.join("config.toml");
    std::fs::write(&path, extra).unwrap();
    path
}

/// REQ-0065: 管理用トークンが設定されていない時は、管理用待ち受けを
/// 開始しない（設定上も `admin` が無い）。
#[test]
fn admin_listener_is_disabled_without_token() {
    let dir = tempfile::tempdir().unwrap();
    let config = Config::load(&write_config(dir.path(), "")).unwrap();
    assert!(config.admin.is_none());

    // 宛先だけを書いてもトークンが無ければ無効のまま
    let config = Config::load(&write_config(
        dir.path(),
        "[admin]\nlisten = \"127.0.0.1:6000\"\n",
    ))
    .unwrap();
    assert!(config.admin.is_none());
}

/// REQ-0066: 管理用待ち受けの既定の宛先はループバックの 127.0.0.1:5001。
#[test]
fn admin_listen_defaults_to_loopback() {
    let dir = tempfile::tempdir().unwrap();
    let config = Config::load(&write_config(
        dir.path(),
        &format!("[admin]\ntoken = \"{TOKEN}\"\n"),
    ))
    .unwrap();
    let admin = config.admin.expect("トークンがあれば管理用待ち受けが有効");
    assert_eq!(admin.listen, "127.0.0.1:5001");
    assert_eq!(admin.token, TOKEN);
}

/// REQ-0067: 16 文字に満たない管理用トークンは受け付けず、起動を失敗させる。
#[test]
fn admin_token_shorter_than_16_characters_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let short = "a".repeat(15);
    let result = Config::load(&write_config(
        dir.path(),
        &format!("[admin]\ntoken = \"{short}\"\n"),
    ));
    assert!(matches!(result, Err(ConfigError::AdminTokenTooShort)));

    let ok = "a".repeat(16);
    assert!(Config::load(&write_config(
        dir.path(),
        &format!("[admin]\ntoken = \"{ok}\"\n"),
    ))
    .is_ok());

    // `Authorization` ヘッダで送れない非 ASCII のトークンは、長さが足りていても
    // 設定で拒否する（通すと、正しい値を送っても常に 401 になる）
    let non_ascii = "あ".repeat(16);
    assert!(matches!(
        Config::load(&write_config(
            dir.path(),
            &format!("[admin]\ntoken = \"{non_ascii}\"\n"),
        )),
        Err(ConfigError::AdminTokenTooShort)
    ));
    // 空白を含むものも拒否する
    let spaced = "a".repeat(8) + " " + &"b".repeat(8);
    assert!(matches!(
        Config::load(&write_config(
            dir.path(),
            &format!("[admin]\ntoken = \"{spaced}\"\n"),
        )),
        Err(ConfigError::AdminTokenTooShort)
    ));
}

/// REQ-0068: 管理用待ち受けの Web UI は、拒否リストの一覧と、登録・解除の
/// 操作を備える。
#[tokio::test]
async fn admin_ui_offers_denylist_controls() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let apps = build_apps(&server.uri());

    let (status, _, html) = send(&apps.admin, "GET", "/admin.html", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let html = String::from_utf8(html).unwrap();
    for role in [
        "denylist-table",
        "denylist-form",
        "admin-token",
        "denylist-kind",
        "denylist-value",
    ] {
        assert!(html.contains(role), "管理画面に {role} が無い");
    }
    // 管理用待ち受けは、クライアント向けの画面（index.html など）を配信しない
    // が、共通の style.css は配信する
    let (status, _, _) = send(&apps.admin, "GET", "/index.html", None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = send(&apps.admin, "GET", "/style.css", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, js) = send(&apps.admin, "GET", "/admin.js", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let js = String::from_utf8(js).unwrap();
    assert!(js.contains("/admin/api/denylist"));
    assert!(js.contains("DELETE"));
}

/// REQ-0060: 拒否リストに登録されたリポジトリ参照は、認証のない
/// `POST /api/refresh` からも上流から取り直させない（保存も、カタログへの
/// 記録もしない）。取り直した結果が拒否ダイジェストを指す場合も返さない。
#[tokio::test]
async fn denied_repository_cannot_be_refreshed() {
    let server = MockServer::start().await;
    let content = manifest_bytes();
    let digest = digest_of(&content);
    register_anonymous_v2(&server).await;
    register_manifest(&server, REPO, "latest", &content).await;
    let apps = build_apps(&server.uri());
    let refresh = |repository: &str| serde_json::json!({"upstream": "docker.io", "repository": repository, "tag": "latest"});

    // 拒否前は取り直せる（比較対象）
    let (status, _, _) = send(
        &apps.client,
        "POST",
        "/api/refresh",
        None,
        Some(refresh(REPO)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    assert_eq!(deny(&apps.admin, "repository", REPO).await, StatusCode::OK);
    let requests_before = server.received_requests().await.unwrap().len();
    let (status, _, body) = send(
        &apps.client,
        "POST",
        "/api/refresh",
        None,
        Some(refresh(REPO)),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!String::from_utf8_lossy(&body).contains(&digest));
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        requests_before,
        "拒否中のリポジトリ参照のために上流へ問い合わせた"
    );

    // 取り直した結果が拒否ダイジェストを指す場合（新しい状態から確かめる）
    let apps = build_apps(&server.uri());
    assert_eq!(deny(&apps.admin, "digest", &digest).await, StatusCode::OK);
    let (status, _, body) = send(
        &apps.client,
        "POST",
        "/api/refresh",
        None,
        Some(refresh(REPO)),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!String::from_utf8_lossy(&body).contains(&digest));
    // カタログにも記録されていない
    let (_, _, catalog) = send(&apps.client, "GET", "/api/catalog", None, None).await;
    let catalog: serde_json::Value = serde_json::from_slice(&catalog).unwrap();
    assert_eq!(catalog, serde_json::json!([]));
}

/// REQ-0060: リポジトリ参照の拒否は、パスの書き方を変えても回避できない。
/// 上流への取得は URL を組み立てる際に `.` / `..` / `%2e` の区切りを畳むため、
/// 文字列のまま照合すると、別の文字列が同じリポジトリを指してしまう。形式が
/// 正しくないリポジトリ参照・タグは、照合や上流への問い合わせより前に 404 で
/// 退ける。
#[tokio::test]
async fn path_spellings_cannot_bypass_a_repository_denial() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    // 拒否前は、どの書き方でも上流の同じリポジトリへ届いてしまう（比較対象）
    register_manifest(&server, REPO, "latest", &manifest_bytes()).await;
    let apps = build_apps(&server.uri());
    assert_eq!(deny(&apps.admin, "repository", REPO).await, StatusCode::OK);
    let requests_before = server.received_requests().await.unwrap().len();

    for uri in [
        "/v2/library/%2e/nginx/manifests/latest?ns=docker.io",
        "/v2/library/%2E/nginx/manifests/latest?ns=docker.io",
        "/v2/library/./nginx/manifests/latest?ns=docker.io",
        "/v2/x/../library/nginx/manifests/latest?ns=docker.io",
        "/v2/x/%2e%2e/library/nginx/manifests/latest?ns=docker.io",
        "/v2/library%5cnginx/manifests/latest?ns=docker.io",
        "/v2/library/ng%09inx/manifests/latest?ns=docker.io",
        "/v2/library/ng%0ainx/manifests/latest?ns=docker.io",
        "/v2/Library/Nginx/manifests/latest?ns=docker.io",
        "/v2/library/nginx/manifests/lat%09est?ns=docker.io",
        "/v2/library/nginx/manifests/%2e%2e?ns=docker.io",
    ] {
        let status = status_of(&apps.client, uri).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{uri}: 形式の誤りは 404 で退ける"
        );
    }
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        requests_before,
        "形式の誤った参照のために上流へ問い合わせた"
    );

    // 取り直しの経路も、形式の誤りを上流へ渡さない
    for (repository, tag) in [("library/./nginx", "latest"), ("library/nginx", "la\test")] {
        let (status, _, _) = send(
            &apps.client,
            "POST",
            "/api/refresh",
            None,
            Some(
                serde_json::json!({"upstream": "docker.io", "repository": repository, "tag": tag}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{repository}:{tag}");
    }
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        requests_before
    );
}

/// 形式が正しいリポジトリ参照・タグは、これまでどおり扱う（誤って退けない）。
#[tokio::test]
async fn well_formed_names_are_still_served() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    for (repository, tag) in [
        ("library/nginx", "latest"),
        ("a/b/c", "v1.2.3-rc_1"),
        ("my-org/my_repo.name", "_x"),
        ("a__b/c--d", "1"),
    ] {
        register_manifest(&server, repository, tag, &manifest_bytes()).await;
    }
    let apps = build_apps(&server.uri());
    for (repository, tag) in [
        ("library/nginx", "latest"),
        ("a/b/c", "v1.2.3-rc_1"),
        ("my-org/my_repo.name", "_x"),
        ("a__b/c--d", "1"),
    ] {
        assert_eq!(
            status_of(
                &apps.client,
                &format!("/v2/{repository}/manifests/{tag}?ns=docker.io")
            )
            .await,
            StatusCode::OK,
            "{repository}:{tag}"
        );
    }
}

async fn status_of(app: &axum::Router, uri: &str) -> StatusCode {
    send(app, "GET", uri, None, None).await.0
}

/// REQ-0060: ダイジェストは正規形（小文字 16 進。sha256 は 64 桁、sha512 は 128 桁）だけを
/// 受け付ける。取得の経路は保存先のパスを組み立てるだけで、大文字の 16 進などの
/// 別の書き方も通してしまうため、文字列の完全一致で照合する拒否リストを、同じ
/// 内容を指す別の書き方ですり抜けられる。sha512 も、取得できる以上は拒否できる。
#[tokio::test]
async fn digests_are_matched_in_canonical_form_only() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let apps = build_apps(&server.uri());
    let sha256 = format!("sha256:{}", "ab".repeat(32));
    let sha512 = format!("sha512:{}", "cd".repeat(64));

    // sha512 も登録でき、取得を止める
    assert_eq!(deny(&apps.admin, "digest", &sha256).await, StatusCode::OK);
    assert_eq!(deny(&apps.admin, "digest", &sha512).await, StatusCode::OK);
    for digest in [&sha256, &sha512] {
        for verb in ["blobs", "manifests"] {
            assert_eq!(
                status_of(
                    &apps.client,
                    &format!("/v2/{REPO}/{verb}/{digest}?ns=docker.io")
                )
                .await,
                StatusCode::FORBIDDEN,
                "{verb} {digest}"
            );
        }
    }

    // 正規形でない書き方は、照合の前に退ける（上流へも問い合わせない）
    let requests_before = server.received_requests().await.unwrap().len();
    for digest in [
        format!("sha256:{}", "AB".repeat(32)),
        format!("sha512:{}", "CD".repeat(64)),
        format!("sha256:{}", "ab".repeat(31)),
        format!("sha512:{}", "cd".repeat(32)),
        format!("sha384:{}", "ab".repeat(48)),
        format!("blake3:{}", "ab".repeat(32)),
    ] {
        for verb in ["blobs", "manifests"] {
            assert_eq!(
                status_of(
                    &apps.client,
                    &format!("/v2/{REPO}/{verb}/{digest}?ns=docker.io")
                )
                .await,
                StatusCode::NOT_FOUND,
                "{verb} {digest}"
            );
        }
    }
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        requests_before,
        "正規形でないダイジェストのために上流へ問い合わせた"
    );

    // 正規形でない値は、拒否リストへも登録できない（止めたつもりを避ける）
    for bad in [
        format!("sha256:{}", "AB".repeat(32)),
        format!("sha512:{}", "cd".repeat(32)),
        format!("blake3:{}", "ab".repeat(32)),
    ] {
        assert_eq!(
            deny(&apps.admin, "digest", &bad).await,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
}
