//! 拒否リストと管理用待ち受けのテスト。
//!
//! 対象要求: REQ-0061 〜 REQ-0073 / REQ-0093（`docs/requirements/access.yaml`）。
//! テスト名は同ファイルの `verification.ref` と一致させてある。

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request as HttpRequest, StatusCode};
use oci_cache::config::{Config, ConfigError};
use oci_cache::routing::{RoutingConfig, Upstream};
use oci_cache::server::{build_admin_router, build_router_shared, AppState};
use oci_cache::storage::{DenyIndex, DenyKind};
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

/// REQ-0093: 拒否リストに登録されたリポジトリ参照に該当する取得要求は、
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

/// REQ-0093: 拒否リストに登録されたダイジェストに該当する取得要求は、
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

/// REQ-0093: タグ参照が拒否リストに登録されたダイジェストのマニフェストを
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

/// REQ-0093: 拒否リストに登録されたリポジトリ参照は、認証のない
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

// ---------------------------------------------------------------------------
// タグを指定した拒否（REQ-0069 〜 REQ-0073）
// ---------------------------------------------------------------------------

/// config と 1 つの layer を持つイメージ。
struct Image {
    manifest: Vec<u8>,
    manifest_digest: String,
    config: Vec<u8>,
    config_digest: String,
    layer: Vec<u8>,
    layer_digest: String,
}

fn image(config: &str, layer: &str) -> Image {
    let config = config.as_bytes().to_vec();
    let layer = layer.as_bytes().to_vec();
    let (config_digest, layer_digest) = (digest_of(&config), digest_of(&layer));
    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest,
            "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": layer_digest,
            "size": layer.len(),
        }],
    })
    .to_string()
    .into_bytes();
    Image {
        manifest_digest: digest_of(&manifest),
        manifest,
        config,
        config_digest,
        layer,
        layer_digest,
    }
}

/// 上流に、`repository` の `tag`（とそのダイジェスト参照）として `image` を置く。
async fn publish(server: &MockServer, repository: &str, tag: &str, image: &Image) {
    register_manifest(server, repository, tag, &image.manifest).await;
    register_manifest(server, repository, &image.manifest_digest, &image.manifest).await;
    register_blob(server, repository, &image.config_digest, &image.config).await;
    register_blob(server, repository, &image.layer_digest, &image.layer).await;
}

async fn get_status(app: &axum::Router, uri: &str) -> StatusCode {
    send(app, "GET", uri, None, None).await.0
}

/// `repository:tag` を、そのタグ・マニフェスト・config・layer を取得して
/// キャッシュさせる。
async fn cache_image(app: &axum::Router, repository: &str, tag: &str, image: &Image) {
    for uri in [
        format!("/v2/{repository}/manifests/{tag}?ns=docker.io"),
        format!(
            "/v2/{repository}/blobs/{}?ns=docker.io",
            image.config_digest
        ),
        format!("/v2/{repository}/blobs/{}?ns=docker.io", image.layer_digest),
    ] {
        assert_eq!(get_status(app, &uri).await, StatusCode::OK, "{uri}");
    }
}

async fn deny_tag(
    app: &axum::Router,
    value: &str,
    include_layers: bool,
) -> (StatusCode, serde_json::Value) {
    let (status, _, body) = send(
        app,
        "POST",
        "/admin/api/denylist",
        Some(TOKEN),
        Some(serde_json::json!({
            "kind": "tag",
            "value": value,
            "reason": "テスト",
            "include_layers": include_layers,
        })),
    )
    .await;
    (
        status,
        serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
    )
}

async fn lift(app: &axum::Router, kind: &str, value: &str) -> (StatusCode, serde_json::Value) {
    let query = format!("kind={kind}&value={value}");
    let (status, _, body) = send(
        app,
        "DELETE",
        &format!("/admin/api/denylist?{query}"),
        Some(TOKEN),
        None,
    )
    .await;
    (
        status,
        serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
    )
}

/// REQ-0069: 運用者が指定したタグでの取得は、保存済みでも返さず 403 を返す。
/// 同じイメージの他のタグは影響を受けない。
#[tokio::test]
async fn denied_tag_is_not_served_even_when_cached() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (old, new) = (image("c-old", "l-old"), image("c-new", "l-new"));
    publish(&server, REPO, "1.27", &old).await;
    publish(&server, REPO, "1.28", &new).await;
    let apps = build_apps(&server.uri());
    cache_image(&apps.client, REPO, "1.27", &old).await;
    cache_image(&apps.client, REPO, "1.28", &new).await;

    let (status, entry) = deny_tag(&apps.admin, &format!("{REPO}:1.27"), false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(entry["kind"], "tag");

    let uri = format!("/v2/{REPO}/manifests/1.27?ns=docker.io");
    let (status, _, body) = send(&apps.client, "GET", &uri, None, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["errors"][0]["code"], "DENIED");
    assert_eq!(
        get_status(
            &apps.client,
            &format!("/v2/{REPO}/manifests/1.28?ns=docker.io")
        )
        .await,
        StatusCode::OK,
        "拒否していないタグまで止まった"
    );
    // 取り直しの経路からも、止めたタグは取得できない
    let (status, _, _) = send(
        &apps.client,
        "POST",
        "/api/refresh",
        None,
        Some(serde_json::json!({"upstream": "docker.io", "repository": REPO, "tag": "1.27"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// REQ-0069: キャッシュにないタグは導出できないので受け付けず、形式の誤りは
/// 400 を返す。拒否リストには何も残らない。
#[tokio::test]
async fn tag_that_is_not_cached_or_malformed_is_rejected() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let apps = build_apps(&server.uri());

    let (status, _) = deny_tag(&apps.admin, &format!("{REPO}:9.9"), false).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    for bad in [
        REPO,
        "library/nginx:",
        ":1.27",
        "Library/Nginx:1.27",
        "a/b:-x",
    ] {
        let (status, _) = deny_tag(&apps.admin, bad, false).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (_, _, list) = send(&apps.admin, "GET", "/admin/api/denylist", Some(TOKEN), None).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&list).unwrap(),
        serde_json::json!([])
    );
}

/// REQ-0104: タグを拒否すると、そのタグが指すマニフェストのダイジェストも
/// 拒否する。別のリポジトリ参照とダイジェストでの取得（#22）も止まる。
#[tokio::test]
async fn denying_a_tag_also_denies_its_manifest_digests() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let nginx = image("c", "l");
    publish(&server, REPO, "1.27", &nginx).await;
    // 別の名前でも、同じダイジェストを取得できる状態にしておく
    publish(&server, "library/alias", "x", &nginx).await;
    let apps = build_apps(&server.uri());
    cache_image(&apps.client, REPO, "1.27", &nginx).await;

    let by_other_name = format!(
        "/v2/library/alias/manifests/{}?ns=docker.io",
        nginx.manifest_digest
    );
    assert_eq!(
        get_status(&apps.client, &by_other_name).await,
        StatusCode::OK,
        "拒否前は別の名前でも取得できる（比較対象）"
    );

    let (status, _) = deny_tag(&apps.admin, &format!("{REPO}:1.27"), false).await;
    assert_eq!(status, StatusCode::OK);

    assert_eq!(
        get_status(&apps.client, &by_other_name).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(
            &apps.client,
            &format!(
                "/v2/{REPO}/manifests/{}?ns=docker.io",
                nginx.manifest_digest
            )
        )
        .await,
        StatusCode::FORBIDDEN
    );
}

/// REQ-0104: `library/nginx:1.27` と書いて登録しても、別の上流に短縮名 `nginx`
/// として保存された同じ内容のダイジェストが拒否に加わる（入力の表記で結果が
/// 変わらない）。
#[tokio::test]
async fn denying_library_tag_also_denies_content_stored_under_short_name() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let nginx = image("c", "l");
    // 上流には短縮名 `nginx` で置く。クライアントは `nginx` で取得して保存させる
    publish(&server, "nginx", "1.27", &nginx).await;
    publish(&server, "library/alias", "x", &nginx).await;
    let apps = build_apps(&server.uri());
    cache_image(&apps.client, "nginx", "1.27", &nginx).await;

    let by_digest = format!(
        "/v2/library/alias/manifests/{}?ns=docker.io",
        nginx.manifest_digest
    );
    assert_eq!(
        get_status(&apps.client, &by_digest).await,
        StatusCode::OK,
        "拒否前は取得できる（比較対象）"
    );

    let (status, _) = deny_tag(&apps.admin, "library/nginx:1.27", false).await;
    assert_eq!(status, StatusCode::OK);

    assert_eq!(
        get_status(&apps.client, &by_digest).await,
        StatusCode::FORBIDDEN
    );
}

/// REQ-0069 / REQ-0104: 取得経路で有効な 250 文字の 1 要素名のタグも、管理 API から
/// 拒否できる（正規形 `library/<名前>` は 255 文字を超えるが、検証は入力に対して行う）。
#[tokio::test]
async fn long_single_element_tag_can_be_denied_through_the_admin_api() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let name = "a".repeat(250);
    let content = image("c-long", "l-long");
    // 取得経路の上限は 255 文字なので、この名前は `library/` を付けずに届く
    // （docker.io 以外の上流で 1 要素名を使う場合など）。
    publish(&server, &name, "1.0", &content).await;
    let apps = build_apps(&server.uri());
    cache_image(&apps.client, &name, "1.0", &content).await;

    let (status, _) = deny_tag(&apps.admin, &format!("{name}:1.0"), false).await;
    assert_eq!(status, StatusCode::OK, "250 文字の 1 要素名を登録できない");
    assert_eq!(
        get_status(
            &apps.client,
            &format!("/v2/{name}/manifests/1.0?ns=docker.io")
        )
        .await,
        StatusCode::FORBIDDEN
    );
}

/// REQ-0104: タグが Image Index を指す場合は、その子のマニフェストも拒否する。
#[tokio::test]
async fn denying_an_image_index_tag_denies_its_child_manifests() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (amd64, arm64) = (image("c-a", "l-a"), image("c-b", "l-b"));
    let index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {"mediaType": "application/vnd.oci.image.manifest.v1+json",
             "digest": amd64.manifest_digest, "size": amd64.manifest.len(),
             "platform": {"architecture": "amd64", "os": "linux"}},
            {"mediaType": "application/vnd.oci.image.manifest.v1+json",
             "digest": arm64.manifest_digest, "size": arm64.manifest.len(),
             "platform": {"architecture": "arm64", "os": "linux"}},
        ],
    })
    .to_string()
    .into_bytes();
    let index_digest = digest_of(&index);
    register_manifest(&server, REPO, "1.27", &index).await;
    publish(&server, "library/alias", "a", &amd64).await;
    publish(&server, "library/alias", "b", &arm64).await;
    let apps = build_apps(&server.uri());
    assert_eq!(
        get_status(
            &apps.client,
            &format!("/v2/{REPO}/manifests/1.27?ns=docker.io")
        )
        .await,
        StatusCode::OK
    );

    assert_eq!(
        deny_tag(&apps.admin, &format!("{REPO}:1.27"), false)
            .await
            .0,
        StatusCode::OK
    );

    for digest in [
        &index_digest,
        &amd64.manifest_digest,
        &arm64.manifest_digest,
    ] {
        assert_eq!(
            get_status(
                &apps.client,
                &format!("/v2/library/alias/manifests/{digest}?ns=docker.io")
            )
            .await,
            StatusCode::FORBIDDEN,
            "{digest}"
        );
    }
}

/// REQ-0071: タグの拒否は、config・layer を既定では止めない（他のイメージと
/// 共有されていても巻き添えを出さない）。運用者が指定した時だけ止める。
#[tokio::test]
async fn layers_are_denied_only_when_requested() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let nginx = image("c", "shared-base-layer");
    // 別のイメージも、同じ layer を使っている
    let other = image("c-other", "shared-base-layer");
    publish(&server, REPO, "1.27", &nginx).await;
    publish(&server, "library/other", "1", &other).await;
    let apps = build_apps(&server.uri());
    cache_image(&apps.client, REPO, "1.27", &nginx).await;
    cache_image(&apps.client, "library/other", "1", &other).await;
    assert_eq!(nginx.layer_digest, other.layer_digest);

    let layer_uri = format!(
        "/v2/library/other/blobs/{}?ns=docker.io",
        nginx.layer_digest
    );
    let config_uri = format!("/v2/{REPO}/blobs/{}?ns=docker.io", nginx.config_digest);

    assert_eq!(
        deny_tag(&apps.admin, &format!("{REPO}:1.27"), false)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(get_status(&apps.client, &layer_uri).await, StatusCode::OK);
    assert_eq!(get_status(&apps.client, &config_uri).await, StatusCode::OK);
    // 無関係なイメージのタグは配信できる
    assert_eq!(
        get_status(&apps.client, "/v2/library/other/manifests/1?ns=docker.io").await,
        StatusCode::OK
    );

    // 同じタグを、layer も止める指定で登録し直す
    assert_eq!(
        deny_tag(&apps.admin, &format!("{REPO}:1.27"), true).await.0,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&apps.client, &layer_uri).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(&apps.client, &config_uri).await,
        StatusCode::FORBIDDEN
    );
}

/// REQ-0072: タグの拒否を解除すると、そのタグだけに由来する拒否もまとめて
/// 解除する。他のタグや運用者の直接登録でも拒否しているダイジェストは残す。
#[tokio::test]
async fn lifting_a_tag_denial_keeps_digests_denied_by_other_entries() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    // 2 つのタグが同じ内容を指す
    let nginx = image("c", "l");
    publish(&server, REPO, "1.27", &nginx).await;
    publish(&server, REPO, "stable", &nginx).await;
    publish(&server, "library/alias", "x", &nginx).await;
    // 別のタグは、運用者が直接ダイジェストも登録している
    let direct = image("c-direct", "l-direct");
    publish(&server, REPO, "direct", &direct).await;
    publish(&server, "library/alias", "y", &direct).await;
    let apps = build_apps(&server.uri());
    cache_image(&apps.client, REPO, "1.27", &nginx).await;
    cache_image(&apps.client, REPO, "stable", &nginx).await;
    cache_image(&apps.client, REPO, "direct", &direct).await;

    let alias_nginx = format!(
        "/v2/library/alias/manifests/{}?ns=docker.io",
        nginx.manifest_digest
    );
    let alias_direct = format!(
        "/v2/library/alias/manifests/{}?ns=docker.io",
        direct.manifest_digest
    );
    for tag in ["1.27", "stable"] {
        assert_eq!(
            deny_tag(&apps.admin, &format!("{REPO}:{tag}"), false)
                .await
                .0,
            StatusCode::OK
        );
    }
    assert_eq!(
        deny(&apps.admin, "digest", &direct.manifest_digest).await,
        StatusCode::OK
    );
    assert_eq!(
        deny_tag(&apps.admin, &format!("{REPO}:direct"), false)
            .await
            .0,
        StatusCode::OK
    );

    // 1.27 を解除しても、stable が同じ内容を止めているので、ダイジェストは残る
    let (status, _) = lift(&apps.admin, "tag", &format!("{REPO}:1.27")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        get_status(&apps.client, &alias_nginx).await,
        StatusCode::FORBIDDEN
    );
    // タグ名は止まらなくなるが、指す先のダイジェストが拒否中なので、まだ返らない
    assert_eq!(
        get_status(
            &apps.client,
            &format!("/v2/{REPO}/manifests/1.27?ns=docker.io")
        )
        .await,
        StatusCode::FORBIDDEN
    );

    // stable も解除すると、由来するダイジェストはすべて外れて、配信が戻る
    assert_eq!(
        lift(&apps.admin, "tag", &format!("{REPO}:stable")).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(get_status(&apps.client, &alias_nginx).await, StatusCode::OK);
    assert_eq!(
        get_status(
            &apps.client,
            &format!("/v2/{REPO}/manifests/1.27?ns=docker.io")
        )
        .await,
        StatusCode::OK
    );

    // 運用者が直接登録したダイジェストは、タグの解除では外れない
    assert_eq!(
        lift(&apps.admin, "tag", &format!("{REPO}:direct")).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        get_status(&apps.client, &alias_direct).await,
        StatusCode::FORBIDDEN
    );
    // 残った拒否リストは、直接登録したダイジェスト 1 件だけ
    let (_, _, list) = send(&apps.admin, "GET", "/admin/api/denylist", Some(TOKEN), None).await;
    let list: serde_json::Value = serde_json::from_slice(&list).unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1, "{list}");
    assert_eq!(list[0]["value"], direct.manifest_digest.as_str());
}

/// REQ-0072: タグの拒否に由来するだけのダイジェストは、単独では解除できない
/// （解除の取りこぼしを避ける）。タグを解除すれば外れる。
#[tokio::test]
async fn derived_digest_cannot_be_lifted_on_its_own() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let nginx = image("c", "l");
    publish(&server, REPO, "1.27", &nginx).await;
    let apps = build_apps(&server.uri());
    cache_image(&apps.client, REPO, "1.27", &nginx).await;
    assert_eq!(
        deny_tag(&apps.admin, &format!("{REPO}:1.27"), false)
            .await
            .0,
        StatusCode::OK
    );

    let (status, body) = lift(&apps.admin, "digest", &nginx.manifest_digest).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains(&format!("{REPO}:1.27")));
    // 解除できていないので、まだ止まっている
    assert_eq!(
        get_status(
            &apps.client,
            &format!(
                "/v2/{REPO}/manifests/{}?ns=docker.io",
                nginx.manifest_digest
            )
        )
        .await,
        StatusCode::FORBIDDEN
    );
}

/// REQ-0062 / REQ-0104: タグの拒否と、それに由来するダイジェストは、再起動後も
/// 有効で、タグの解除でまとめて外れる。
#[tokio::test]
async fn tag_denial_and_derived_digests_survive_restart() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let nginx = image("c", "l");
    publish(&server, REPO, "1.27", &nginx).await;
    publish(&server, "library/alias", "x", &nginx).await;
    let dir = tempfile::tempdir().unwrap();
    let alias = format!(
        "/v2/library/alias/manifests/{}?ns=docker.io",
        nginx.manifest_digest
    );
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state, TOKEN);
        cache_image(&client, REPO, "1.27", &nginx).await;
        assert_eq!(
            deny_tag(&admin, &format!("{REPO}:1.27"), false).await.0,
            StatusCode::OK
        );
    }

    let state = new_state(dir.path(), &server.uri());
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state, TOKEN);
    assert_eq!(
        get_status(&client, &format!("/v2/{REPO}/manifests/1.27?ns=docker.io")).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(get_status(&client, &alias).await, StatusCode::FORBIDDEN);

    assert_eq!(
        lift(&admin, "tag", &format!("{REPO}:1.27")).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(get_status(&client, &alias).await, StatusCode::OK);
}

/// REQ-0073: 管理用待ち受けは、拒否するタグを選ぶための、キャッシュ済みの
/// イメージとタグの一覧を返す（トークンが要る）。
#[tokio::test]
async fn admin_images_lists_cached_tags() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (a, b) = (image("c-a", "l-a"), image("c-b", "l-b"));
    publish(&server, REPO, "1.27", &a).await;
    publish(&server, "library/redis", "7", &b).await;
    let apps = build_apps(&server.uri());
    cache_image(&apps.client, REPO, "1.27", &a).await;
    cache_image(&apps.client, "library/redis", "7", &b).await;

    assert_eq!(
        send(&apps.admin, "GET", "/admin/api/images", None, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    // クライアント向けの待ち受けには載せない
    assert_eq!(
        get_status(&apps.client, "/admin/api/images").await,
        StatusCode::NOT_FOUND
    );

    let images = |apps: &Apps| {
        let admin = apps.admin.clone();
        async move {
            let (status, _, body) =
                send(&admin, "GET", "/admin/api/images", Some(TOKEN), None).await;
            assert_eq!(status, StatusCode::OK);
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()
        }
    };
    let list = images(&apps).await;
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 2, "{list:?}");
    let nginx = list.iter().find(|e| e["repository"] == REPO).unwrap();
    assert_eq!(nginx["tag"], "1.27");
    assert_eq!(
        nginx["upstreams"],
        serde_json::json!([{"upstream": "docker.io", "digest": a.manifest_digest}])
    );
    assert_eq!(nginx["denied"], false);

    assert_eq!(
        deny_tag(&apps.admin, &format!("{REPO}:1.27"), false)
            .await
            .0,
        StatusCode::OK
    );
    let list = images(&apps).await;
    let denied: Vec<_> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["repository"].as_str().unwrap().to_string(),
                e["denied"].as_bool().unwrap(),
            )
        })
        .collect();
    assert!(denied.contains(&(REPO.to_string(), true)), "{denied:?}");
    assert!(
        denied.contains(&("library/redis".to_string(), false)),
        "{denied:?}"
    );
}

/// REQ-0073: 管理画面は、キャッシュ済みのイメージとタグを選んで拒否・解除する
/// 操作を備える。
#[tokio::test]
async fn admin_ui_offers_tag_selection() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let apps = build_apps(&server.uri());

    let (status, _, html) = send(&apps.admin, "GET", "/admin.html", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let html = String::from_utf8(html).unwrap();
    for role in [
        "image-repository",
        "image-tags",
        "image-include-layers",
        "image-deny",
    ] {
        assert!(html.contains(role), "管理画面に {role} が無い");
    }
    let (status, _, js) = send(&apps.admin, "GET", "/admin.js", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let js = String::from_utf8(js).unwrap();
    assert!(js.contains("/admin/api/images"));
    assert!(js.contains("include_layers"));
}

/// REQ-0069: タグの拒否は、タグが後から別の内容を指すようになっても続く。
/// 導出したダイジェストでは止められない内容（新しい版）も、タグ名で止まる。
/// 取り直しの経路でも、上流へ問い合わせずに止まる。
#[tokio::test]
async fn denied_tag_stays_denied_after_it_points_elsewhere() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (old, new) = (image("c-old", "l-old"), image("c-new", "l-new"));
    // 最初の 1 回だけ旧版を返し、それ以降は新版を返す
    Mock::given(method("GET"))
        .and(path(format!("/v2/{REPO}/manifests/1.27")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(old.manifest.clone()))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    register_manifest(&server, REPO, "1.27", &new.manifest).await;

    // 有効期間を 0 にして、タグ参照のたびに上流へ確かめさせる
    let dir = tempfile::tempdir().unwrap();
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", server.uri())],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let state = Arc::new(AppState::new(config, dir.path()).with_tag_manifest_ttl(Duration::ZERO));
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state, TOKEN);
    let uri = format!("/v2/{REPO}/manifests/1.27?ns=docker.io");

    let (status, headers, _) = send(&client, "GET", &uri, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers["docker-content-digest"],
        old.manifest_digest.as_str()
    );
    assert_eq!(
        deny_tag(&admin, &format!("{REPO}:1.27"), false).await.0,
        StatusCode::OK
    );

    // 上流のタグは新版を指しているが、新版のダイジェストは拒否していない。
    // それでもタグ名で止まる。
    assert!(!new.manifest_digest.is_empty() && new.manifest_digest != old.manifest_digest);
    assert_eq!(get_status(&client, &uri).await, StatusCode::FORBIDDEN);

    let requests_before = server.received_requests().await.unwrap().len();
    let (status, _, _) = send(
        &client,
        "POST",
        "/api/refresh",
        None,
        Some(serde_json::json!({"upstream": "docker.io", "repository": REPO, "tag": "1.27"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(get_status(&client, &uri).await, StatusCode::FORBIDDEN);
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        requests_before,
        "拒否中のタグのために上流へ問い合わせた"
    );
}
/// REQ-0093: リポジトリ参照の拒否は、パスの書き方を変えても回避できない。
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

/// REQ-0072: 運用者が直接登録したダイジェストが、タグの拒否にも由来している時、
/// 直接登録の分だけを解除しても、タグが拒否されている間は止まったままになる。
#[tokio::test]
async fn lifting_a_direct_digest_denial_keeps_the_tag_derived_denial() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let nginx = image("c", "l");
    publish(&server, REPO, "1.27", &nginx).await;
    publish(&server, "library/alias", "x", &nginx).await;
    let apps = build_apps(&server.uri());
    cache_image(&apps.client, REPO, "1.27", &nginx).await;
    let alias = format!(
        "/v2/library/alias/manifests/{}?ns=docker.io",
        nginx.manifest_digest
    );

    // タグ → 直接登録 → 直接登録だけを解除、の順
    assert_eq!(
        deny_tag(&apps.admin, &format!("{REPO}:1.27"), false)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        deny(&apps.admin, "digest", &nginx.manifest_digest).await,
        StatusCode::OK
    );
    assert_eq!(
        lift(&apps.admin, "digest", &nginx.manifest_digest).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        get_status(&apps.client, &alias).await,
        StatusCode::FORBIDDEN,
        "タグの拒否が続いているのに、導出したダイジェストが外れた"
    );

    // タグを解除すると、ようやく外れる
    assert_eq!(
        lift(&apps.admin, "tag", &format!("{REPO}:1.27")).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(get_status(&apps.client, &alias).await, StatusCode::OK);
}

/// REQ-0071: タグが Image Index を指す場合、config と層も止める指定は、子の
/// マニフェストが指す config・層まで及ぶ（子を辿って導出する）。
#[tokio::test]
async fn layer_denial_follows_image_index_children() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (amd64, arm64) = (image("c-a", "l-a"), image("c-b", "l-b"));
    let index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {"mediaType": "application/vnd.oci.image.manifest.v1+json",
             "digest": amd64.manifest_digest, "size": amd64.manifest.len()},
            {"mediaType": "application/vnd.oci.image.manifest.v1+json",
             "digest": arm64.manifest_digest, "size": arm64.manifest.len()},
        ],
    })
    .to_string()
    .into_bytes();
    register_manifest(&server, REPO, "1.27", &index).await;
    publish(&server, REPO, "amd64", &amd64).await;
    publish(&server, REPO, "arm64", &arm64).await;
    let apps = build_apps(&server.uri());
    // インデックスと、その子（マニフェストと config・層）を保存させる
    assert_eq!(
        get_status(
            &apps.client,
            &format!("/v2/{REPO}/manifests/1.27?ns=docker.io")
        )
        .await,
        StatusCode::OK
    );
    for child in [&amd64, &arm64] {
        for uri in [
            format!(
                "/v2/{REPO}/manifests/{}?ns=docker.io",
                child.manifest_digest
            ),
            format!("/v2/{REPO}/blobs/{}?ns=docker.io", child.config_digest),
            format!("/v2/{REPO}/blobs/{}?ns=docker.io", child.layer_digest),
        ] {
            assert_eq!(
                get_status(&apps.client, &uri).await,
                StatusCode::OK,
                "{uri}"
            );
        }
    }

    assert_eq!(
        deny_tag(&apps.admin, &format!("{REPO}:1.27"), true).await.0,
        StatusCode::OK
    );
    for child in [&amd64, &arm64] {
        for digest in [&child.config_digest, &child.layer_digest] {
            assert_eq!(
                get_status(
                    &apps.client,
                    &format!("/v2/library/alias/blobs/{digest}?ns=docker.io")
                )
                .await,
                StatusCode::FORBIDDEN,
                "{digest}"
            );
        }
    }
}

/// REQ-0104: 同じ `リポジトリ:タグ` が複数の上流に別の内容で記録されている時、
/// どちらの内容も拒否する（タグ空間は上流ごとだが、拒否はパスの名前に掛かる）。
#[tokio::test]
async fn tag_denial_covers_every_upstream_that_holds_the_tag() {
    let (docker, ghcr) = (MockServer::start().await, MockServer::start().await);
    let (from_docker, from_ghcr) = (image("c-d", "l-d"), image("c-g", "l-g"));
    register_anonymous_v2(&docker).await;
    register_anonymous_v2(&ghcr).await;
    publish(&docker, REPO, "1.27", &from_docker).await;
    publish(&ghcr, REPO, "1.27", &from_ghcr).await;
    publish(&docker, "library/alias", "x", &from_docker).await;
    publish(&docker, "library/alias", "y", &from_ghcr).await;

    let dir = tempfile::tempdir().unwrap();
    let config = RoutingConfig {
        upstreams: vec![
            Upstream::new("docker.io", docker.uri()),
            Upstream::new("ghcr.io", ghcr.uri()),
        ],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let state = Arc::new(AppState::new(config, dir.path()));
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state, TOKEN);
    for ns in ["docker.io", "ghcr.io"] {
        assert_eq!(
            get_status(&client, &format!("/v2/{REPO}/manifests/1.27?ns={ns}")).await,
            StatusCode::OK,
            "{ns}"
        );
    }

    assert_eq!(
        deny_tag(&admin, &format!("{REPO}:1.27"), false).await.0,
        StatusCode::OK
    );
    for digest in [&from_docker.manifest_digest, &from_ghcr.manifest_digest] {
        assert_eq!(
            get_status(
                &client,
                &format!("/v2/library/alias/manifests/{digest}?ns=docker.io")
            )
            .await,
            StatusCode::FORBIDDEN,
            "{digest}"
        );
    }
    // 画面の一覧は、どの上流のタグがどのダイジェストを指すかを、組で示す
    let (_, _, body) = send(&admin, "GET", "/admin/api/images", Some(TOKEN), None).await;
    let list: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let mut pairs: Vec<(String, String)> = list[0]["upstreams"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| {
            (
                u["upstream"].as_str().unwrap().to_string(),
                u["digest"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    pairs.sort();
    assert_eq!(
        pairs,
        [
            ("docker.io".to_string(), from_docker.manifest_digest.clone()),
            ("ghcr.io".to_string(), from_ghcr.manifest_digest.clone()),
        ]
    );
}

/// REQ-0103 / REQ-0099: タグが指すマニフェストを読めなくても、タグの名前と分かった
/// ダイジェストは拒否し、登録済みだが成功ではないと応答する。修復がマニフェストを
/// 取り直すと、config と層も拒否に加わる。
#[tokio::test]
async fn denying_a_tag_whose_manifest_cannot_be_read_is_registered_and_completed_by_repair() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c-x", "l-x");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    let state = new_state(dir.path(), &server.uri());
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state.clone(), TOKEN);
    cache_image(&client, REPO, "1.27", &img).await;
    let manifest_file = dir
        .path()
        .join("blobs/sha256")
        .join(img.manifest_digest.strip_prefix("sha256:").unwrap());
    std::fs::remove_file(&manifest_file).unwrap();

    let (status, body) = deny_tag(&admin, &format!("{REPO}:1.27"), true).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["registered"], true, "{body}");
    assert_eq!(
        get_status(&client, &tag_uri(REPO, "1.27")).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(&client, &alias_manifest(&img.manifest_digest)).await,
        StatusCode::FORBIDDEN
    );

    state.run_repair_once().await;
    assert!(manifest_file.exists(), "マニフェストが取り直されていない");
    for digest in [&img.config_digest, &img.layer_digest] {
        assert_eq!(
            get_status(&client, &alias_blob(digest)).await,
            StatusCode::FORBIDDEN,
            "{digest}"
        );
    }
    assert_eq!(
        get_status(&client, &alias_manifest(&img.manifest_digest)).await,
        StatusCode::FORBIDDEN
    );
}

/// REQ-0069 / REQ-0104: 上流の内容に取得できない書き方のダイジェストが含まれていても、
/// タグの拒否は成立する（緊急の停止が、上流の内容次第で使えなくなってはならない）。
/// 取得できる sha256 と sha512 は、導出して拒否する。
#[tokio::test]
async fn tag_denial_covers_sha512_and_skips_unsupported_digests() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let child = image("c", "l");
    let sha512 = format!("sha512:{}", "ab".repeat(64));
    let blake3 = format!("blake3:{}", "ab".repeat(32));
    let index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {"mediaType": "application/vnd.oci.image.manifest.v1+json",
             "digest": child.manifest_digest, "size": child.manifest.len()},
            {"mediaType": "application/vnd.oci.image.manifest.v1+json",
             "digest": sha512, "size": 1},
            {"mediaType": "application/vnd.oci.image.manifest.v1+json",
             "digest": blake3, "size": 1},
        ],
    })
    .to_string()
    .into_bytes();
    register_manifest(&server, REPO, "1.27", &index).await;
    publish(&server, "library/alias", "x", &child).await;
    let apps = build_apps(&server.uri());
    assert_eq!(
        get_status(
            &apps.client,
            &format!("/v2/{REPO}/manifests/1.27?ns=docker.io")
        )
        .await,
        StatusCode::OK
    );

    let (status, _) = deny_tag(&apps.admin, &format!("{REPO}:1.27"), false).await;
    assert_eq!(status, StatusCode::OK);
    for digest in [&child.manifest_digest, &sha512] {
        assert_eq!(
            get_status(
                &apps.client,
                &format!("/v2/library/alias/manifests/{digest}?ns=docker.io")
            )
            .await,
            StatusCode::FORBIDDEN,
            "{digest}"
        );
    }
    // 取得できない書き方は、取得の経路が退ける（拒否に加えなくても穴にならない）
    assert_eq!(
        get_status(
            &apps.client,
            &format!("/v2/library/alias/manifests/{blake3}?ns=docker.io")
        )
        .await,
        StatusCode::NOT_FOUND
    );
}

/// REQ-0069 / REQ-0104: 取得している間にタグが拒否された要求は、解決した内容を返さず、
/// その内容（登録が導出した内容とは別の、新しい内容）のダイジェストも拒否に加える。
/// 取りこぼすと、タグ名は止まっているのに、新しい内容が別の名前とダイジェストで
/// 取得できてしまう。
#[tokio::test]
async fn tag_denied_while_a_fetch_is_in_flight_denies_what_it_resolved() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (old, new) = (image("c-old", "l-old"), image("c-new", "l-new"));
    // 最初の 1 回は旧版をすぐ返し、それ以降は新版を遅れて返す
    Mock::given(method("GET"))
        .and(path(format!("/v2/{REPO}/manifests/1.27")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(old.manifest.clone()))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{REPO}/manifests/1.27")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(new.manifest.clone())
                .set_delay(Duration::from_millis(700)),
        )
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", server.uri())],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let state = Arc::new(AppState::new(config, dir.path()).with_tag_manifest_ttl(Duration::ZERO));
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state, TOKEN);
    let uri = format!("/v2/{REPO}/manifests/1.27?ns=docker.io");
    assert_eq!(get_status(&client, &uri).await, StatusCode::OK);

    // 新版を取得している最中に、タグを拒否する（登録は旧版を導出する）
    let in_flight = {
        let (client, uri) = (client.clone(), uri.clone());
        tokio::spawn(async move { get_status(&client, &uri).await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        deny_tag(&admin, &format!("{REPO}:1.27"), false).await.0,
        StatusCode::OK
    );

    assert_eq!(in_flight.await.unwrap(), StatusCode::FORBIDDEN);
    // 新版のダイジェストも、別の名前では取得できない
    assert_eq!(
        get_status(
            &client,
            &format!(
                "/v2/library/alias/manifests/{}?ns=docker.io",
                new.manifest_digest
            )
        )
        .await,
        StatusCode::FORBIDDEN
    );
    // タグ索引は新版に更新されていない
    let (_, _, body) = send(&admin, "GET", "/admin/api/images", Some(TOKEN), None).await;
    let list: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        list[0]["upstreams"][0]["digest"],
        old.manifest_digest.as_str()
    );
}

/// REQ-0093: ダイジェストは正規形（小文字 16 進。sha256 は 64 桁、sha512 は 128 桁）だけを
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

/// REQ-0093 / REQ-0062: docker.io の 1 要素の名前（`nginx`）で登録した拒否は、
/// 実際に流れてくる `library/nginx` の要求を止める。登録の応答と一覧は正規形で
/// 返り、解除も `nginx` の書き方で行える。
#[tokio::test]
async fn single_element_repository_is_denied_as_library_path() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let content = manifest_bytes();
    register_manifest(&server, REPO, "latest", &content).await;
    let apps = build_apps(&server.uri());
    let uri = format!("/v2/{REPO}/manifests/latest?ns=docker.io");
    assert_eq!(get_status(&apps.client, &uri).await, StatusCode::OK);

    assert_eq!(
        deny(&apps.admin, "repository", "nginx").await,
        StatusCode::OK
    );
    assert_eq!(get_status(&apps.client, &uri).await, StatusCode::FORBIDDEN);
    let (_, _, list) = send(&apps.admin, "GET", "/admin/api/denylist", Some(TOKEN), None).await;
    let list: serde_json::Value = serde_json::from_slice(&list).unwrap();
    // 導出したダイジェスト（REQ-0093）の行は数えない
    let repositories = |list: &serde_json::Value| -> Vec<String> {
        list.as_array()
            .unwrap()
            .iter()
            .filter(|e| e["kind"] == "repository")
            .map(|e| e["value"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(repositories(&list), [REPO]);

    // 正規形で登録し直しても 1 件のまま
    assert_eq!(deny(&apps.admin, "repository", REPO).await, StatusCode::OK);
    let (_, _, list) = send(&apps.admin, "GET", "/admin/api/denylist", Some(TOKEN), None).await;
    let list: serde_json::Value = serde_json::from_slice(&list).unwrap();
    assert_eq!(repositories(&list), [REPO]);

    // 1 要素の書き方で解除できる
    assert_eq!(
        lift(&apps.admin, "repository", "nginx").await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(get_status(&apps.client, &uri).await, StatusCode::OK);
    // 取得要求の経路は変えない: 2 要素以上の名前は補わない
    assert_eq!(
        deny(&apps.admin, "repository", "myorg/nginx").await,
        StatusCode::OK
    );
    assert_eq!(get_status(&apps.client, &uri).await, StatusCode::OK);
}

/// REQ-0069 / REQ-0104: タグを `nginx:1.27` と書いて選んでも、`library/nginx:1.27`
/// として登録し、そのタグとマニフェストを止める。
#[tokio::test]
async fn single_element_tag_is_denied_as_library_path() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let nginx = image("c", "l");
    publish(&server, REPO, "1.27", &nginx).await;
    let apps = build_apps(&server.uri());
    cache_image(&apps.client, REPO, "1.27", &nginx).await;

    let (status, entry) = deny_tag(&apps.admin, "nginx:1.27", false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(entry["value"], format!("{REPO}:1.27"));
    assert_eq!(
        get_status(
            &apps.client,
            &format!("/v2/{REPO}/manifests/1.27?ns=docker.io")
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(
            &apps.client,
            &format!(
                "/v2/{REPO}/manifests/{}?ns=docker.io",
                nginx.manifest_digest
            )
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        lift(&apps.admin, "tag", "nginx:1.27").await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        get_status(
            &apps.client,
            &format!("/v2/{REPO}/manifests/1.27?ns=docker.io")
        )
        .await,
        StatusCode::OK
    );
}

/// REQ-0104: docker.io 以外の上流は `nginx` を 1 要素の名前のまま保存する。
/// `library/nginx` と `nginx` の両方に同じタグがある時、どちらの内容の
/// ダイジェストも拒否する（正規形でしか引かないと `nginx` 側が漏れる）。
#[tokio::test]
async fn tag_denial_covers_single_element_name_stored_on_other_upstream() {
    let (docker, ghcr) = (MockServer::start().await, MockServer::start().await);
    let (from_docker, from_ghcr) = (image("c-d", "l-d"), image("c-g", "l-g"));
    register_anonymous_v2(&docker).await;
    register_anonymous_v2(&ghcr).await;
    publish(&docker, REPO, "1.27", &from_docker).await;
    publish(&ghcr, "nginx", "1.27", &from_ghcr).await;

    let dir = tempfile::tempdir().unwrap();
    let config = RoutingConfig {
        upstreams: vec![
            Upstream::new("docker.io", docker.uri()),
            Upstream::new("ghcr.io", ghcr.uri()),
        ],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let state = Arc::new(AppState::new(config, dir.path()));
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state, TOKEN);
    assert_eq!(
        get_status(&client, &format!("/v2/{REPO}/manifests/1.27?ns=docker.io")).await,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&client, "/v2/nginx/manifests/1.27?ns=ghcr.io").await,
        StatusCode::OK
    );

    assert_eq!(
        deny_tag(&admin, "nginx:1.27", false).await.0,
        StatusCode::OK
    );
    assert_eq!(
        get_status(
            &client,
            &format!(
                "/v2/{REPO}/manifests/{}?ns=docker.io",
                from_docker.manifest_digest
            )
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(
            &client,
            &format!(
                "/v2/nginx/manifests/{}?ns=ghcr.io",
                from_ghcr.manifest_digest
            )
        )
        .await,
        StatusCode::FORBIDDEN
    );
}

/// REQ-0040: 拒否中の対象もカタログから消さず、`denied: true` を付けて返す
/// （リポジトリ・タグ・ダイジェストのいずれの拒否でも）。拒否していないものは
/// `denied: false`。
#[tokio::test]
async fn catalog_marks_denied_entries_without_hiding_them() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (a, b, c) = (
        image("c-a", "l-a"),
        image("c-b", "l-b"),
        image("c-c", "l-c"),
    );
    publish(&server, REPO, "1.27", &a).await;
    publish(&server, "library/redis", "7", &b).await;
    publish(&server, "library/alpine", "3", &c).await;
    let apps = build_apps(&server.uri());
    for (repo, tag, img) in [
        (REPO, "1.27", &a),
        ("library/redis", "7", &b),
        ("library/alpine", "3", &c),
    ] {
        cache_image(&apps.client, repo, tag, img).await;
    }

    let denied_of = |catalog: &serde_json::Value, repo: &str| {
        catalog
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["repository"] == repo)
            .unwrap_or_else(|| panic!("{repo} が一覧に無い: {catalog:?}"))["denied"]
            .clone()
    };
    let catalog = |apps: &Apps| {
        let client = apps.client.clone();
        async move {
            let (_, _, body) = send(&client, "GET", "/api/catalog", None, None).await;
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()
        }
    };
    let before = catalog(&apps).await;
    for repo in [REPO, "library/redis", "library/alpine"] {
        assert_eq!(denied_of(&before, repo), false, "{repo}");
    }

    assert_eq!(
        deny(&apps.admin, "repository", "nginx").await,
        StatusCode::OK
    );
    assert_eq!(
        deny_tag(&apps.admin, "library/redis:7", false).await.0,
        StatusCode::OK
    );
    let after = catalog(&apps).await;
    assert_eq!(
        after.as_array().unwrap().len(),
        3,
        "一覧から消してはならない"
    );
    assert_eq!(denied_of(&after, REPO), true);
    assert_eq!(denied_of(&after, "library/redis"), true);
    assert_eq!(denied_of(&after, "library/alpine"), false);

    assert_eq!(
        deny(&apps.admin, "digest", &c.manifest_digest).await,
        StatusCode::OK
    );
    assert_eq!(denied_of(&catalog(&apps).await, "library/alpine"), true);
}

/// REQ-0068: 管理画面は、Accept によってタグが指すマニフェストが変わりうること
/// と、イメージ全体を止める方法を運用者に説明する。
#[tokio::test]
async fn admin_ui_explains_tag_denial_limits() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let apps = build_apps(&server.uri());
    let (_, _, html) = send(&apps.admin, "GET", "/admin.html", None, None).await;
    let html = String::from_utf8(html).unwrap();
    assert!(html.contains("accept-note"));
    assert!(html.contains("Accept"));
    assert!(html.contains("すべてのダイジェスト"));
    assert!(html.contains("別名での配信も止まります"));
}

/// REQ-0040: 利用者向けの画面は、カタログの `denied` を「拒否中」と表示する。
#[tokio::test]
async fn user_ui_shows_denied_mark() {
    let server = MockServer::start().await;
    let apps = build_apps(&server.uri());
    let (status, _, js) = send(&apps.client, "GET", "/app.js", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let js = String::from_utf8(js).unwrap();
    assert!(js.contains("entry.denied"));
    assert!(js.contains("拒否中"));
}

/// REQ-0093: `.` や `..` を含む対象は、リポジトリ・タグのどちらでも登録を
/// 受け付けない（取得の経路で退けられる書き方を「止めたつもり」で登録させない）。
#[tokio::test]
async fn dot_segments_are_rejected_when_registering() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let apps = build_apps(&server.uri());
    for bad in ["a/../b", "a/./b", "..", ".", "../a", "./a", "a/..", "a/."] {
        assert_eq!(
            deny(&apps.admin, "repository", bad).await,
            StatusCode::BAD_REQUEST,
            "repository {bad:?}"
        );
        assert_eq!(
            deny_tag(&apps.admin, &format!("{bad}:1.0"), false).await.0,
            StatusCode::BAD_REQUEST,
            "tag {bad:?}"
        );
    }
    let (_, _, list) = send(&apps.admin, "GET", "/admin/api/denylist", Some(TOKEN), None).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&list).unwrap(),
        serde_json::json!([])
    );
}

// ---------------------------------------------------------------------------
// 管理用待ち受けの認証の強化（REQ-0083 〜 0086）
//
// 時間は `start_paused = true` で止めてあり、`sleep` と `advance` は実時間を
// 使わずに進む。送信元アドレスは `MockConnectInfo` で与える（実際の待ち受けでは
// `into_make_service_with_connect_info` が接続の相手アドレスを載せる）。
// ---------------------------------------------------------------------------

use axum::extract::connect_info::MockConnectInfo;
use oci_cache::server::admin_guard::Cidr;
use oci_cache::server::build_admin_router_with_sources;
use std::net::SocketAddr;
use tokio::time::Instant;

fn admin_with_sources(sources: &[&str]) -> (axum::Router, TempDir) {
    admin_with_prefix(sources, 64)
}

fn admin_with_prefix(sources: &[&str], ipv6_prefix: u8) -> (axum::Router, TempDir) {
    let dir = tempfile::tempdir().unwrap();
    // 管理用待ち受けしか使わないので、上流には届かない宛先でよい
    let state = new_state(dir.path(), "http://127.0.0.1:9");
    let allowed = sources.iter().map(|s| s.parse::<Cidr>().unwrap()).collect();
    (
        build_admin_router_with_sources(state, TOKEN, allowed, ipv6_prefix),
        dir,
    )
}

/// `router` を、接続元が `ip` であるものとして呼べるようにする。状態は共有される。
fn from(router: &axum::Router, ip: &str) -> axum::Router {
    let addr = SocketAddr::new(ip.parse().unwrap(), 40000);
    router.clone().layer(MockConnectInfo(addr))
}

async fn list_with(
    router: &axum::Router,
    token: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap) {
    let (status, headers, _) = send(router, "GET", "/admin/api/denylist", token, None).await;
    (status, headers)
}

async fn fail_times(router: &axum::Router, times: usize) {
    for _ in 0..times {
        let (status, _) = list_with(router, Some("wrong-token-wrong-token")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}

/// REQ-0083: 同じ送信元からの失敗が 5 分以内に 10 回に達すると、正しい
/// トークンでも HTTP 429 で拒否し、Retry-After で残りの秒数を示す。
#[tokio::test(start_paused = true)]
async fn admin_source_is_locked_out_after_ten_failures_even_with_correct_token() {
    let (admin, _dir) = admin_with_sources(&[]);
    let client = from(&admin, "198.51.100.5");

    // 9 回目までは 401 のまま。まだ締め出されていないので正しいトークンは通る
    fail_times(&client, 9).await;
    // 10 回目の失敗で締め出しが始まる（この応答自体は 401）
    fail_times(&client, 1).await;

    let (status, headers) = list_with(&client, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let retry_after: u64 = headers["retry-after"].to_str().unwrap().parse().unwrap();
    // 10 回目の応答は 5 秒の遅延を挟むため、残りは 900 秒より少し短い
    assert!((890..=900).contains(&retry_after), "{retry_after}");

    // 間違ったトークンでも 429（認証を確かめない）
    let (status, _) = list_with(&client, Some("wrong-token-wrong-token")).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

/// REQ-0083: 締め出しは送信元ごと。ほかの送信元には及ばず、管理画面の
/// 静的資産を含む待ち受け全体で効く。
#[tokio::test(start_paused = true)]
async fn admin_lockout_is_per_source_and_covers_static_assets() {
    let (admin, _dir) = admin_with_sources(&[]);
    let attacker = from(&admin, "198.51.100.5");
    let operator = from(&admin, "198.51.100.6");
    fail_times(&attacker, 10).await;

    let (status, _, _) = send(&attacker, "GET", "/", None, None).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    let (status, _) = list_with(&operator, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send(&operator, "GET", "/", None, None).await;
    assert_eq!(status, StatusCode::OK);
}

/// REQ-0083: 締め出しは 15 分で終わる。
#[tokio::test(start_paused = true)]
async fn admin_lockout_ends_after_fifteen_minutes() {
    let (admin, _dir) = admin_with_sources(&[]);
    let client = from(&admin, "198.51.100.5");
    fail_times(&client, 10).await;
    // 10 回目の応答は 5 秒の遅延を挟むので、締め出しの開始から 5 秒経っている
    tokio::time::advance(Duration::from_secs(14 * 60 + 54)).await;
    let (status, _) = list_with(&client, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "15 分の手前");

    tokio::time::advance(Duration::from_secs(2)).await;
    let (status, _) = list_with(&client, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "15 分を過ぎた");

    // 締め出しが明けた後は数え直し。1 回の失敗で再び締め出さない
    fail_times(&client, 1).await;
    let (status, _) = list_with(&client, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
}

/// REQ-0083: 5 分より前の失敗は数えない。5 分以内なら積み上がる。
#[tokio::test(start_paused = true)]
async fn admin_failures_older_than_five_minutes_do_not_count() {
    let (admin, _dir) = admin_with_sources(&[]);

    // 5 分より前の 9 回は数えない。続く 9 回を足しても締め出されない
    let old = from(&admin, "198.51.100.5");
    fail_times(&old, 9).await;
    tokio::time::advance(Duration::from_secs(5 * 60)).await;
    fail_times(&old, 9).await;
    let (status, _) = list_with(&old, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);

    // 5 分以内（窓の内側）に分けた 5 回と 5 回は合わせて 10 回になる
    let recent = from(&admin, "198.51.100.6");
    fail_times(&recent, 5).await;
    tokio::time::advance(Duration::from_secs(2 * 60)).await;
    fail_times(&recent, 5).await;
    let (status, _) = list_with(&recent, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

async fn timed_failure(router: &axum::Router) -> Duration {
    let started = Instant::now();
    let (status, _) = list_with(router, Some("wrong-token-wrong-token")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    started.elapsed()
}

fn assert_delay(actual: Duration, expected_ms: u64) {
    let expected = Duration::from_millis(expected_ms);
    assert!(
        actual >= expected && actual < expected + Duration::from_millis(5),
        "{actual:?} != {expected:?}"
    );
}

/// REQ-0084: 失敗への遅延は 0.5 → 1 → 2 → 4 → 5 秒（上限）。
#[tokio::test(start_paused = true)]
async fn admin_failure_delay_doubles_up_to_five_seconds() {
    let (admin, _dir) = admin_with_sources(&[]);
    let client = from(&admin, "198.51.100.5");
    for expected_ms in [500, 1000, 2000, 4000, 5000, 5000, 5000, 5000, 5000] {
        assert_delay(timed_failure(&client).await, expected_ms);
    }
}

/// REQ-0084: 連続失敗の回数は、成功した時と、窓（5 分）が過ぎた時に数え直す。
/// 遅延はほかの送信元の失敗に影響されない。
#[tokio::test(start_paused = true)]
async fn admin_failure_counter_resets_on_success_and_after_window() {
    let (admin, _dir) = admin_with_sources(&[]);
    let client = from(&admin, "198.51.100.5");
    let other = from(&admin, "198.51.100.6");

    for expected_ms in [500, 1000, 2000] {
        assert_delay(timed_failure(&client).await, expected_ms);
    }
    // ほかの送信元の失敗は数えない
    assert_delay(timed_failure(&other).await, 500);
    // 成功で数え直す
    let (status, _) = list_with(&client, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
    assert_delay(timed_failure(&client).await, 500);
    assert_delay(timed_failure(&client).await, 1000);

    // 窓が過ぎても数え直す
    tokio::time::advance(Duration::from_secs(5 * 60)).await;
    assert_delay(timed_failure(&client).await, 500);
}

/// `tracing` の出力を取り込む書き込み先。
#[derive(Clone, Default)]
struct LogCapture(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogCapture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
    type Writer = LogCapture;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// このテストバイナリ全体の記録を 1 か所へ集める。スレッドごとの購読者は、
/// 並列に動く他のテストの呼び出し箇所の登録と競合して取りこぼすことがある
/// ため、全体で 1 つだけ入れる。他のテストの記録も混ざるので、使う側は
/// 自分の送信元アドレスで行を絞ること。
fn captured_log() -> &'static LogCapture {
    static CAPTURE: std::sync::OnceLock<LogCapture> = std::sync::OnceLock::new();
    CAPTURE.get_or_init(|| {
        let capture = LogCapture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        capture
    })
}

/// REQ-0085: 認証失敗・締め出しの開始と終了が送信元アドレス付きで記録され、
/// トークン（示された値を含む）は記録に含まれない。
#[tokio::test(start_paused = true)]
async fn admin_failures_and_lockout_are_logged_with_source_but_not_token() {
    let capture = captured_log();

    let leaked = "leaky-wrong-token-12345";
    let (admin, _dir) = admin_with_sources(&[]);
    let client = from(&admin, "203.0.113.7");
    for _ in 0..10 {
        let (status, _) = list_with(&client, Some(leaked)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    // 締め出し中は、正しいトークンを示しても記録にその値を残さない
    let (status, _) = list_with(&client, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    tokio::time::advance(Duration::from_secs(15 * 60)).await;
    let (status, _) = list_with(&client, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    let mine: Vec<&str> = log.lines().filter(|l| l.contains("203.0.113.7")).collect();
    let has = |text: &str| mine.iter().any(|l| l.contains(text));
    assert!(has("認証に失敗しました"), "{mine:#?}");
    assert!(has("締め出しました"), "{mine:#?}");
    assert!(has("締め出しを終了しました"), "{mine:#?}");
    // 失敗 10 回分と、開始・終了の記録
    assert_eq!(mine.len(), 12, "{mine:#?}");
    assert!(!log.contains(leaked), "{log}");
    assert!(!log.contains(TOKEN), "{log}");
}

/// REQ-0085: 締め出しの終了の記録に、実際の終了時刻（何秒前に終わったか）を
/// 添える。終了は期限後の最初の要求で気づくので、記録の時刻とは異なる。
#[tokio::test(start_paused = true)]
async fn admin_lockout_end_log_includes_actual_end_time() {
    let capture = captured_log();
    let (admin, _dir) = admin_with_sources(&[]);
    let client = from(&admin, "203.0.113.77");
    fail_times(&client, 10).await;
    // 10 回目の失敗の記録（= 締め出しの開始）の 5 秒の遅延の後。期限の 3 分後に来る
    tokio::time::advance(Duration::from_secs(15 * 60 - 5 + 180)).await;
    let (status, _) = list_with(&client, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    let end: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("203.0.113.77") && l.contains("締め出しを終了しました"))
        .collect();
    assert_eq!(end.len(), 1, "{log}");
    assert!(end[0].contains("ended_secs_ago=180"), "{}", end[0]);
}

/// REQ-0085: IPv6 の /64 でまとめて締め出した場合も、終了の記録に締め出しを
/// 始めた実際の送信元アドレスを含める（グループの表示だけでは足りない）。
#[tokio::test(start_paused = true)]
async fn admin_lockout_end_log_includes_real_ipv6_source_address() {
    let capture = captured_log();
    let (admin, _dir) = admin_with_sources(&[]);
    // 10 回目（締め出しを始める失敗）は ::123。それ以前は同じ /64 の別アドレス。
    let others = from(&admin, "2001:db8:1:2::1");
    fail_times(&others, 9).await;
    let trigger = from(&admin, "2001:db8:1:2::123");
    fail_times(&trigger, 1).await;
    tokio::time::advance(Duration::from_secs(15 * 60)).await;
    // 終了に気づくのは、同じ /64 の別アドレスの最初の要求
    let (status, _) = list_with(&from(&admin, "2001:db8:1:2::999"), Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    let end: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("2001:db8:1:2::/64") && l.contains("締め出しを終了しました"))
        .collect();
    assert_eq!(end.len(), 1, "{log}");
    assert!(end[0].contains("2001:db8:1:2::123"), "{}", end[0]);
    assert!(!end[0].contains("2001:db8:1:2::999"), "{}", end[0]);
}

/// REQ-0086: 許可範囲の外の送信元は、認証より前に HTTP 403 で拒否する
/// （正しいトークンでも、静的資産でも、送信元が分からない要求でも）。
#[tokio::test(start_paused = true)]
async fn admin_source_outside_allowed_range_is_forbidden_before_auth() {
    let (admin, _dir) = admin_with_sources(&["10.0.0.0/8", "::1/128"]);
    let outside = from(&admin, "192.0.2.1");

    let (status, _) = list_with(&outside, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // トークンが無くても 401 ではなく 403（認証の成否を見せない）
    let (status, _) = list_with(&outside, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = send(&outside, "GET", "/", None, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // 範囲の外は IPv6 でも
    let (status, _) = list_with(&from(&admin, "::2"), Some(TOKEN)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // 送信元が分からない要求は、範囲内と確かめられないので通さない
    let (status, _) = list_with(&admin, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// REQ-0086: 範囲の中の送信元は認証へ進む。範囲が未設定なら、どの送信元も
/// 制限しない。
#[tokio::test(start_paused = true)]
async fn admin_source_inside_allowed_range_passes_and_unset_allows_all() {
    let (admin, _dir) = admin_with_sources(&["10.0.0.0/8", "::1/128"]);
    let (status, _) = list_with(&from(&admin, "10.1.2.3"), Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = list_with(&from(&admin, "10.1.2.3"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = list_with(&from(&admin, "::1"), Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);

    let (open, _dir) = admin_with_sources(&[]);
    for ip in ["192.0.2.1", "10.1.2.3", "2001:db8::1"] {
        let (status, _) = list_with(&from(&open, ip), Some(TOKEN)).await;
        assert_eq!(status, StatusCode::OK, "{ip}");
    }
}

/// REQ-0086: CIDR として解釈できない値は、起動（設定の読み込み）を失敗させる。
/// トークンが無くても同じ。
#[test]
fn admin_invalid_allowed_source_fails_startup() {
    let dir = tempfile::tempdir().unwrap();
    for bad in ["10.0.0.0/33", "10.0.0.0", "not-an-address/8", ""] {
        let result = Config::load(&write_config(
            dir.path(),
            &format!(
                "[admin]\ntoken = \"{TOKEN}\"\nallowed_sources = [\"10.0.0.0/8\", \"{bad}\"]\n"
            ),
        ));
        assert!(
            matches!(result, Err(ConfigError::InvalidAllowedSource(_))),
            "{bad}"
        );
    }
    let result = Config::load(&write_config(
        dir.path(),
        "[admin]\nallowed_sources = [\"10.0.0.0/33\"]\n",
    ));
    assert!(matches!(result, Err(ConfigError::InvalidAllowedSource(_))));

    let ok = Config::load(&write_config(
        dir.path(),
        &format!("[admin]\ntoken = \"{TOKEN}\"\nallowed_sources = [\"10.0.0.0/8\", \"::1/128\"]\n"),
    ))
    .unwrap();
    assert_eq!(ok.admin.unwrap().allowed_sources.len(), 2);
}

/// REQ-0083: 認証の成功は、締め出しの窓（5 分で 10 回）の失敗を消さない。
/// 成功を挟んでも、窓の中の失敗は積み上がる。
#[tokio::test(start_paused = true)]
async fn admin_success_does_not_clear_lockout_window() {
    let (admin, _dir) = admin_with_sources(&[]);
    let client = from(&admin, "198.51.100.5");

    fail_times(&client, 9).await;
    let (status, _) = list_with(&client, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "成功は通る");
    // 10 回目の失敗（窓の中では 9 回 + 1 回）で締め出される
    fail_times(&client, 1).await;
    let (status, _) = list_with(&client, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

/// REQ-0084: 連続失敗の回数は「最後の失敗から 5 分」で数え直す。失敗が
/// 0 分・4 分・8 分に起きた時、3 回目は窓（5 分）から 0 分の失敗が外れていても
/// 連続しているので 2 秒。最後の失敗から 5 分が経てば 0.5 秒へ戻る。
#[tokio::test(start_paused = true)]
async fn admin_failure_delay_counts_from_last_failure_not_from_window() {
    let (admin, _dir) = admin_with_sources(&[]);
    let client = from(&admin, "198.51.100.5");
    let start = Instant::now();

    assert_delay(timed_failure(&client).await, 500); // 0 分
    tokio::time::advance(Duration::from_secs(4 * 60) - start.elapsed()).await;
    assert_delay(timed_failure(&client).await, 1000); // 4 分
    tokio::time::advance(Duration::from_secs(8 * 60) - start.elapsed()).await;
    assert_delay(timed_failure(&client).await, 2000); // 8 分

    // 最後の失敗（8 分）の記録の 5 分後。ちょうどで数え直す
    let last_failure = start + Duration::from_secs(8 * 60);
    tokio::time::advance(Duration::from_secs(5 * 60) - last_failure.elapsed()).await;
    assert_delay(timed_failure(&client).await, 500);
}

/// REQ-0083: 締め出し中の失敗は数えず、締め出しの期間を延ばさない
/// （判定の後に締め出された並行要求は 429 になり、待たされない）。
#[tokio::test(start_paused = true)]
async fn admin_failure_during_lockout_does_not_extend_it() {
    use oci_cache::server::admin_guard::{AdminGuard, Admission, FailureOutcome};
    let guard = AdminGuard::new(Vec::new(), 64);
    let ip = Some("198.51.100.5".parse().unwrap());
    for _ in 0..10 {
        assert!(matches!(
            guard.record_failure(ip, "/admin/api/denylist"),
            FailureOutcome::Delay(_)
        ));
    }
    tokio::time::advance(Duration::from_secs(14 * 60)).await;
    // 締め出し中に記録に来た失敗は 429 側へ回り、期間は変わらない
    assert!(matches!(
        guard.record_failure(ip, "/admin/api/denylist"),
        FailureOutcome::LockedOut { .. }
    ));
    tokio::time::advance(Duration::from_secs(61)).await;
    assert!(matches!(guard.admit(ip), Admission::Allowed));
}

/// 実際の待ち受け（`serve`。`main` と同じ経路）で、接続の相手アドレスが
/// 管理用待ち受けへ届くこと（`ConnectInfo` の結線）を確かめる。
/// 許可範囲（REQ-0086）と締め出し（REQ-0083）が、実接続の送信元 127.0.0.1 で効く。
///
/// 実接続では一時停止した時計が接続の待ちの間に進み、窓（5 分）を越えて
/// しまうので、時計は止めない。失敗への遅延（合計 約 40 秒）は、失敗を並行して
/// 送って約 5 秒に収める（失敗の記録は待つ前に済むため）。
#[tokio::test]
async fn admin_listener_sees_real_peer_address_over_a_socket() {
    async fn spawn(sources: &[&str]) -> (String, TempDir) {
        let (router, dir) = admin_with_sources(sources);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(oci_cache::server::serve(listener, None, router));
        (url, dir)
    }
    async fn get(url: String, token: &'static str) -> u16 {
        reqwest::Client::new()
            .get(format!("{url}/admin/api/denylist"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    // 許可範囲の外（10.0.0.0/8）なら、接続元 127.0.0.1 は 403
    let (outside, _d1) = spawn(&["10.0.0.0/8"]).await;
    assert_eq!(get(outside, TOKEN).await, 403);

    // 許可範囲の中（127.0.0.0/8）なら認証へ進み、失敗が 127.0.0.1 に数えられる
    let (inside, _d2) = spawn(&["127.0.0.0/8"]).await;
    assert_eq!(get(inside.clone(), TOKEN).await, 200);
    let failures: Vec<_> = (0..10)
        .map(|_| tokio::spawn(get(inside.clone(), "wrong-token-wrong-token")))
        .collect();
    for failure in failures {
        assert_eq!(failure.await.unwrap(), 401);
    }
    assert_eq!(get(inside, TOKEN).await, 429);
}

/// REQ-0083: IPv6 は既定で上位 64 ビットが同じ送信元をまとめて数える。同じ /64 の
/// 10 個の別アドレスで失敗を分散しても、その /64 の別のアドレスは締め出される。
/// 別の /64 は巻き込まない。
#[tokio::test(start_paused = true)]
async fn admin_ipv6_failures_are_grouped_by_prefix() {
    let (admin, _dir) = admin_with_prefix(&[], 64);
    for i in 1..=10 {
        let client = from(&admin, &format!("2001:db8:1:2::{i:x}"));
        let (status, _) = list_with(&client, Some("wrong-token-wrong-token")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{i} 回目");
    }
    // 11 個目の別アドレス（正しいトークンでも）は同じ /64 なので 429
    let (status, _) = list_with(&from(&admin, "2001:db8:1:2:ffff::1"), Some(TOKEN)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    // 別の /64 は影響を受けない
    let (status, _) = list_with(&from(&admin, "2001:db8:1:3::1"), Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
}

/// REQ-0083: `ipv6_prefix = 128` ならアドレスごとに数える。同じ回転で締め出されない。
#[tokio::test(start_paused = true)]
async fn admin_ipv6_prefix_128_does_not_group_addresses() {
    let (admin, _dir) = admin_with_prefix(&[], 128);
    for i in 1..=10 {
        let client = from(&admin, &format!("2001:db8:1:2::{i:x}"));
        let (status, _) = list_with(&client, Some("wrong-token-wrong-token")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{i} 回目");
    }
    let (status, _) = list_with(&from(&admin, "2001:db8:1:2::ff"), Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
}

/// REQ-0083: IPv4 はアドレスごと。同じ /24 の別アドレスはまとめない。
#[tokio::test(start_paused = true)]
async fn admin_ipv4_addresses_are_not_grouped() {
    let (admin, _dir) = admin_with_prefix(&[], 64);
    for i in 1..=10 {
        let client = from(&admin, &format!("198.51.100.{i}"));
        let (status, _) = list_with(&client, Some("wrong-token-wrong-token")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{i} 回目");
    }
    let (status, _) = list_with(&from(&admin, "198.51.100.200"), Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
}

/// REQ-0083: IPv4 射影の IPv6 アドレス（`::ffff:10.0.0.1`）は IPv4 の
/// `10.0.0.1` と同じ送信元として数える（両方のアドレス族で待ち受ける環境で
/// 同じ利用者が 2 つの形で見える。形を替えて締め出しを避けられない）。
#[tokio::test(start_paused = true)]
async fn admin_ipv4_mapped_ipv6_is_counted_with_the_ipv4_address() {
    let (admin, _dir) = admin_with_prefix(&[], 64);
    let mapped = from(&admin, "::ffff:10.0.0.1");
    let plain = from(&admin, "10.0.0.1");
    for _ in 0..5 {
        fail_times(&mapped, 1).await;
        fail_times(&plain, 1).await;
    }
    // 合わせて 10 回。どちらの形でも、正しいトークンで 429
    let (status, _) = list_with(&mapped, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let (status, _) = list_with(&plain, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    // 別の IPv4 アドレスは巻き込まない
    let (status, _) = list_with(&from(&admin, "10.0.0.2"), Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
}

/// REQ-0083: `admit` を通った後、成功の記録の前に別の要求の失敗で締め出しが
/// 始まった並行要求は、正しいトークンでも通さない（通すと、締め出しの後に
/// 応答の差から推測の成否が分かる）。ミドルウェアが使う守りの API を、
/// その順序（admit → 10 回目の失敗 → record_success）で呼んで確かめる。
#[tokio::test(start_paused = true)]
async fn admin_success_after_lockout_began_is_rejected() {
    use oci_cache::server::admin_guard::{AdminGuard, Admission, FailureOutcome, SuccessOutcome};
    let guard = AdminGuard::new(Vec::new(), 64);
    let ip = Some("198.51.100.5".parse().unwrap());
    // 並行要求 A は締め出しの前に admit を通る
    assert!(matches!(guard.admit(ip), Admission::Allowed));
    for _ in 0..10 {
        assert!(matches!(
            guard.record_failure(ip, "/admin/api/denylist"),
            FailureOutcome::Delay(_)
        ));
    }
    // A が正しいトークンで成功を記録しに来た時は、締め出し中として拒否する
    match guard.record_success(ip) {
        SuccessOutcome::LockedOut { retry_after_secs } => {
            assert!(
                (899..=900).contains(&retry_after_secs),
                "{retry_after_secs}"
            );
        }
        SuccessOutcome::Ok => panic!("締め出しの後の成功を通した"),
    }
    // 別の送信元は影響を受けない。締め出しが明ければ通る
    assert_eq!(
        guard.record_success(Some("198.51.100.6".parse().unwrap())),
        SuccessOutcome::Ok
    );
    tokio::time::advance(Duration::from_secs(15 * 60 + 1)).await;
    assert_eq!(guard.record_success(ip), SuccessOutcome::Ok);
}

/// REQ-0084: 連続失敗の遅延も同じ /64 で共有する。別アドレスの 2 回目の失敗は 1 秒。
#[tokio::test(start_paused = true)]
async fn admin_failure_delay_is_shared_within_an_ipv6_prefix() {
    let (admin, _dir) = admin_with_prefix(&[], 64);
    assert_delay(timed_failure(&from(&admin, "2001:db8:1:2::1")).await, 500);
    assert_delay(timed_failure(&from(&admin, "2001:db8:1:2::2")).await, 1000);
    // 別の /64 は 1 回目から数える
    assert_delay(timed_failure(&from(&admin, "2001:db8:1:3::1")).await, 500);
}

/// REQ-0083: `[admin] ipv6_prefix` は 48〜128（既定 64）。範囲外は起動を失敗させる。
#[test]
fn admin_ipv6_prefix_config_is_validated() {
    let dir = tempfile::tempdir().unwrap();
    let load = |extra: &str| {
        Config::load(&write_config(
            dir.path(),
            &format!("[admin]\ntoken = \"{TOKEN}\"\n{extra}\n"),
        ))
    };
    assert_eq!(load("").unwrap().admin.unwrap().ipv6_prefix, 64);
    for ok in [48u8, 64, 128] {
        let config = load(&format!("ipv6_prefix = {ok}")).unwrap();
        assert_eq!(config.admin.unwrap().ipv6_prefix, ok);
    }
    for bad in ["47", "129", "0", "-1", "256"] {
        assert!(
            matches!(
                load(&format!("ipv6_prefix = {bad}")),
                Err(ConfigError::InvalidIpv6Prefix(_))
            ),
            "{bad}"
        );
    }
}

// ---------------------------------------------------------------------------
// リポジトリの拒否が、タグから辿れる内容にも及ぶ（REQ-0093）
// ---------------------------------------------------------------------------

/// 拒否していない別のリポジトリ参照。同じ内容を指す要求を送るのに使う。
const ALIAS: &str = "library/alias";

fn alias_manifest(digest: &str) -> String {
    format!("/v2/{ALIAS}/manifests/{digest}?ns=docker.io")
}

fn alias_blob(digest: &str) -> String {
    format!("/v2/{ALIAS}/blobs/{digest}?ns=docker.io")
}

fn tag_uri(repository: &str, tag: &str) -> String {
    format!("/v2/{repository}/manifests/{tag}?ns=docker.io")
}

async fn deny_repository(
    app: &axum::Router,
    repository: &str,
    include_layers: bool,
) -> (StatusCode, serde_json::Value) {
    let (status, _, body) = send(
        app,
        "POST",
        "/admin/api/denylist",
        Some(TOKEN),
        Some(serde_json::json!({
            "kind": "repository",
            "value": repository,
            "reason": "テスト",
            "include_layers": include_layers,
        })),
    )
    .await;
    (
        status,
        serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
    )
}

async fn denylist(app: &axum::Router) -> Vec<serde_json::Value> {
    let (_, _, body) = send(app, "GET", "/admin/api/denylist", Some(TOKEN), None).await;
    serde_json::from_slice(&body).unwrap()
}

fn image_index(children: &[&Image]) -> Vec<u8> {
    let manifests: Vec<_> = children
        .iter()
        .map(|child| {
            serde_json::json!({
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": child.manifest_digest,
                "size": child.manifest.len(),
            })
        })
        .collect();
    serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": manifests,
    })
    .to_string()
    .into_bytes()
}

fn blob_file(root: &std::path::Path, digest: &str) -> std::path::PathBuf {
    root.join("blobs/sha256")
        .join(digest.strip_prefix("sha256:").unwrap())
}

/// REQ-0093: リポジトリを拒否すると、そのリポジトリのタグから辿れるマニフェストは、
/// 別のリポジトリ参照とダイジェストを指定した要求にも返さない。無関係な内容は返す。
#[tokio::test]
async fn denying_a_repository_also_denies_the_manifests_of_its_tags() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (v1, v2, other) = (image("c1", "l1"), image("c2", "l2"), image("c-o", "l-o"));
    publish(&server, REPO, "v1", &v1).await;
    publish(&server, REPO, "v2", &v2).await;
    publish(&server, "library/other", "x", &other).await;
    let apps = build_apps(&server.uri());
    cache_image(&apps.client, REPO, "v1", &v1).await;
    cache_image(&apps.client, REPO, "v2", &v2).await;
    cache_image(&apps.client, "library/other", "x", &other).await;
    for img in [&v1, &v2] {
        assert_eq!(
            get_status(&apps.client, &alias_manifest(&img.manifest_digest)).await,
            StatusCode::OK
        );
    }

    let (status, entry) = deny_repository(&apps.admin, REPO, false).await;
    assert_eq!(status, StatusCode::OK, "{entry}");

    for img in [&v1, &v2] {
        assert_eq!(
            get_status(&apps.client, &alias_manifest(&img.manifest_digest)).await,
            StatusCode::FORBIDDEN
        );
    }
    for uri in [
        tag_uri("library/other", "x"),
        format!(
            "/v2/library/other/manifests/{}?ns=docker.io",
            other.manifest_digest
        ),
        format!(
            "/v2/library/other/blobs/{}?ns=docker.io",
            other.layer_digest
        ),
    ] {
        assert_eq!(
            get_status(&apps.client, &uri).await,
            StatusCode::OK,
            "{uri}"
        );
    }
    let list = denylist(&apps.admin).await;
    let derived = list
        .iter()
        .find(|e| e["value"] == v1.manifest_digest.as_str())
        .expect("導出したダイジェストが一覧にない");
    assert_eq!(derived["manual"], false);
    assert_eq!(derived["sources"], serde_json::json!([REPO]));
    // 由来するだけのダイジェストは、単独では解除できない
    assert_eq!(
        lift(&apps.admin, "digest", &v1.manifest_digest).await.0,
        StatusCode::CONFLICT
    );
}

/// REQ-0093: タグがマニフェストリストを指す場合は、子のマニフェストも拒否する。
#[tokio::test]
async fn repository_denial_covers_image_index_children() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (amd64, arm64) = (image("c-a", "l-a"), image("c-b", "l-b"));
    let index = image_index(&[&amd64, &arm64]);
    register_manifest(&server, REPO, "multi", &index).await;
    publish(&server, REPO, "amd64", &amd64).await;
    publish(&server, ALIAS, "arm64", &arm64).await;
    let apps = build_apps(&server.uri());
    assert_eq!(
        get_status(&apps.client, &tag_uri(REPO, "multi")).await,
        StatusCode::OK
    );

    assert_eq!(
        deny_repository(&apps.admin, REPO, false).await.0,
        StatusCode::OK
    );
    for digest in [
        &digest_of(&index),
        &amd64.manifest_digest,
        &arm64.manifest_digest,
    ] {
        assert_eq!(
            get_status(&apps.client, &alias_manifest(digest)).await,
            StatusCode::FORBIDDEN,
            "{digest}"
        );
    }
}

/// REQ-0093: config と層は、運用者が指定した場合に限って拒否する。指定は、後から
/// 登録し直して加えられ、指定の無い登録し直しでは外れない。
#[tokio::test]
async fn repository_denial_denies_layers_only_when_requested() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c", "l");
    publish(&server, REPO, "1.27", &img).await;
    register_blob(&server, ALIAS, &img.config_digest, &img.config).await;
    register_blob(&server, ALIAS, &img.layer_digest, &img.layer).await;
    let apps = build_apps(&server.uri());
    cache_image(&apps.client, REPO, "1.27", &img).await;

    assert_eq!(
        deny_repository(&apps.admin, REPO, false).await.0,
        StatusCode::OK
    );
    for digest in [&img.config_digest, &img.layer_digest] {
        assert_eq!(
            get_status(&apps.client, &alias_blob(digest)).await,
            StatusCode::OK,
            "指定していないのに止まった: {digest}"
        );
    }

    let (status, entry) = deny_repository(&apps.admin, REPO, true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(entry["include_layers"], true);
    let (_, entry) = deny_repository(&apps.admin, REPO, false).await;
    assert_eq!(entry["include_layers"], true);
    for digest in [&img.config_digest, &img.layer_digest] {
        assert_eq!(
            get_status(&apps.client, &alias_blob(digest)).await,
            StatusCode::FORBIDDEN,
            "{digest}"
        );
    }
}

/// REQ-0093: そのリポジトリのタグを持つすべての上流の内容を拒否する。docker.io の
/// 1 要素の名前は、短い名前で保存された分も含める。
#[tokio::test]
async fn repository_denial_covers_every_upstream_and_the_short_name() {
    let (docker, ghcr) = (MockServer::start().await, MockServer::start().await);
    let (from_docker, from_ghcr) = (image("c-d", "l-d"), image("c-g", "l-g"));
    register_anonymous_v2(&docker).await;
    register_anonymous_v2(&ghcr).await;
    publish(&docker, REPO, "1.27", &from_docker).await;
    publish(&ghcr, "nginx", "2", &from_ghcr).await;

    let dir = tempfile::tempdir().unwrap();
    let config = RoutingConfig {
        upstreams: vec![
            Upstream::new("docker.io", docker.uri()),
            Upstream::new("ghcr.io", ghcr.uri()),
        ],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let state = Arc::new(AppState::new(config, dir.path()));
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state, TOKEN);
    for uri in [
        format!("/v2/{REPO}/manifests/1.27?ns=docker.io"),
        "/v2/nginx/manifests/2?ns=ghcr.io".to_string(),
    ] {
        assert_eq!(get_status(&client, &uri).await, StatusCode::OK, "{uri}");
    }

    assert_eq!(
        deny_repository(&admin, "nginx", false).await.0,
        StatusCode::OK
    );
    for digest in [&from_docker.manifest_digest, &from_ghcr.manifest_digest] {
        assert_eq!(
            get_status(&client, &alias_manifest(digest)).await,
            StatusCode::FORBIDDEN,
            "{digest}"
        );
    }
}

/// REQ-0093: 解除すると、そのリポジトリだけに由来する拒否は外れる。直接登録や、
/// 他のタグ・リポジトリの拒否でも止めているダイジェストは、拒否を続ける。
#[tokio::test]
async fn lifting_a_repository_denial_keeps_digests_denied_by_other_entries() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (only, direct, tagged, shared) = (
        image("c-1", "l-1"),
        image("c-2", "l-2"),
        image("c-3", "l-3"),
        image("c-4", "l-4"),
    );
    for (tag, img) in [
        ("only", &only),
        ("direct", &direct),
        ("tagged", &tagged),
        ("shared", &shared),
    ] {
        publish(&server, REPO, tag, img).await;
    }
    publish(&server, "library/mirror", "x", &shared).await;
    publish(&server, "library/other", "x", &tagged).await;
    let apps = build_apps(&server.uri());
    for (tag, img) in [
        ("only", &only),
        ("direct", &direct),
        ("tagged", &tagged),
        ("shared", &shared),
    ] {
        cache_image(&apps.client, REPO, tag, img).await;
    }
    cache_image(&apps.client, "library/mirror", "x", &shared).await;
    cache_image(&apps.client, "library/other", "x", &tagged).await;

    assert_eq!(
        deny(&apps.admin, "digest", &direct.manifest_digest).await,
        StatusCode::OK
    );
    assert_eq!(
        deny_tag(&apps.admin, "library/other:x", false).await.0,
        StatusCode::OK
    );
    assert_eq!(
        deny_repository(&apps.admin, "library/mirror", false)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        deny_repository(&apps.admin, REPO, false).await.0,
        StatusCode::OK
    );
    assert_eq!(
        lift(&apps.admin, "repository", REPO).await.0,
        StatusCode::NO_CONTENT
    );

    assert_eq!(
        get_status(&apps.client, &alias_manifest(&only.manifest_digest)).await,
        StatusCode::OK
    );
    for img in [&direct, &tagged, &shared] {
        assert_eq!(
            get_status(&apps.client, &alias_manifest(&img.manifest_digest)).await,
            StatusCode::FORBIDDEN
        );
    }
    let list = denylist(&apps.admin).await;
    let entry = list
        .iter()
        .find(|e| e["value"] == shared.manifest_digest.as_str())
        .unwrap();
    assert_eq!(entry["sources"], serde_json::json!(["library/mirror"]));
}

/// REQ-0093 / REQ-0062: 導出したダイジェストと層の指定は、再起動後も保たれる。
#[tokio::test]
async fn repository_denial_and_derived_digests_survive_restart() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c", "l");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        cache_image(&client, REPO, "1.27", &img).await;
        assert_eq!(deny_repository(&admin, REPO, true).await.0, StatusCode::OK);
        state.flush_pending().await.unwrap();
    }
    let state = new_state(dir.path(), &server.uri());
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state, TOKEN);
    assert_eq!(
        get_status(&client, &alias_manifest(&img.manifest_digest)).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(&client, &alias_blob(&img.layer_digest)).await,
        StatusCode::FORBIDDEN
    );
    let list = denylist(&admin).await;
    let entry = list.iter().find(|e| e["kind"] == "repository").unwrap();
    assert_eq!(entry["include_layers"], true);
}

/// REQ-0093: 導出を持たない登録（この要求より前の版で登録した拒否）は、起動時に
/// 導出する。理由と登録時刻は変えない。
#[tokio::test]
async fn repository_denial_without_derived_digests_is_completed_on_startup() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c", "l");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        cache_image(&client, REPO, "1.27", &img).await;
        state.flush_pending().await.unwrap();
    }
    let before = {
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        index.add(DenyKind::Repository, REPO, "以前の登録").unwrap()
    };

    let state = new_state(dir.path(), &server.uri());
    state.derive_denials().await.unwrap();
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state, TOKEN);
    assert_eq!(
        get_status(&client, &alias_manifest(&img.manifest_digest)).await,
        StatusCode::FORBIDDEN
    );
    let list = denylist(&admin).await;
    let entry = list.iter().find(|e| e["kind"] == "repository").unwrap();
    assert_eq!(entry["reason"], "以前の登録");
    assert_eq!(entry["registered_at"], before.registered_at);
}

/// REQ-0093: タグ索引から外れていても、再検証状態に残る内容は導出に含める（応答の
/// 途中で打ち切られた取得は、再検証状態にだけ残ることがある）。
#[tokio::test]
async fn repository_denial_covers_content_recorded_only_for_revalidation() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c", "l");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    let state = new_state(dir.path(), &server.uri());
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state.clone(), TOKEN);
    cache_image(&client, REPO, "1.27", &img).await;
    state
        .layout()
        .remove_tag("docker.io", REPO, "1.27")
        .await
        .unwrap();

    assert_eq!(deny_repository(&admin, REPO, false).await.0, StatusCode::OK);
    assert_eq!(
        get_status(&client, &alias_manifest(&img.manifest_digest)).await,
        StatusCode::FORBIDDEN
    );
}

/// パス → (応答する本文, 許可を待つか)。
type GatedTable = Arc<std::sync::Mutex<std::collections::HashMap<String, (Vec<u8>, bool)>>>;

/// 指定したタグの `GET` を、テストが許すまで返さない上流。順序を待ち時間に頼らず
/// 作るために使う。
struct GatedUpstream {
    uri: String,
    /// 保留した要求が届くたびに 1 件届く。
    arrived: tokio::sync::mpsc::UnboundedReceiver<()>,
    release: Arc<tokio::sync::Semaphore>,
    manifests: GatedTable,
    server: tokio::task::JoinHandle<()>,
}

impl GatedUpstream {
    async fn start() -> Self {
        let manifests = GatedTable::default();
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let (tx, arrived) = tokio::sync::mpsc::unbounded_channel();
        let (table, gate) = (manifests.clone(), release.clone());
        let app = axum::Router::new().fallback(move |request: axum::extract::Request| {
            let (table, gate, tx) = (table.clone(), gate.clone(), tx.clone());
            async move {
                let path = request.uri().path().to_string();
                if path == "/v2/" {
                    return (StatusCode::OK, Vec::new());
                }
                if request.method() != axum::http::Method::GET {
                    return (StatusCode::NOT_FOUND, Vec::new());
                }
                let found = table.lock().unwrap().get(&path).cloned();
                let Some((body, gated)) = found else {
                    return (StatusCode::NOT_FOUND, Vec::new());
                };
                if gated {
                    tx.send(()).unwrap();
                    gate.acquire().await.unwrap().forget();
                }
                (StatusCode::OK, body)
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            uri,
            arrived,
            release,
            manifests,
            server,
        }
    }

    fn set(&self, repository: &str, reference: &str, body: &[u8], gated: bool) {
        self.manifests.lock().unwrap().insert(
            format!("/v2/{repository}/manifests/{reference}"),
            (body.to_vec(), gated),
        );
    }
}

impl Drop for GatedUpstream {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// REQ-0093: 拒否の登録より前に始まった取得が、登録の後で新しいタグを記録する
/// 場合や、タグの指す先を移す場合も、解決した内容を返さず、拒否に加える。
#[tokio::test]
async fn repository_denied_while_a_fetch_is_in_flight_denies_what_it_resolved() {
    for moved in [false, true] {
        let mut upstream = GatedUpstream::start().await;
        let (old, new) = (image("c-old", "l-old"), image("c-new", "l-new"));
        let dir = tempfile::tempdir().unwrap();
        let config = RoutingConfig {
            upstreams: vec![Upstream::new("docker.io", upstream.uri.clone())],
            probe_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let state =
            Arc::new(AppState::new(config, dir.path()).with_tag_manifest_ttl(Duration::ZERO));
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state, TOKEN);
        let uri = tag_uri(REPO, "1.27");
        if moved {
            upstream.set(REPO, "1.27", &old.manifest, false);
            assert_eq!(get_status(&client, &uri).await, StatusCode::OK);
        }
        upstream.set(REPO, "1.27", &new.manifest, true);
        let in_flight = {
            let (client, uri) = (client.clone(), uri.clone());
            tokio::spawn(async move { get_status(&client, &uri).await })
        };
        upstream.arrived.recv().await.unwrap();
        assert_eq!(deny_repository(&admin, REPO, true).await.0, StatusCode::OK);
        upstream.release.add_permits(1);

        assert_eq!(in_flight.await.unwrap(), StatusCode::FORBIDDEN, "{moved}");
        assert_eq!(
            get_status(&client, &alias_manifest(&new.manifest_digest)).await,
            StatusCode::FORBIDDEN,
            "{moved}"
        );
        // config・層の指定は、後から解決した内容にも適用する
        for digest in [&new.config_digest, &new.layer_digest] {
            assert_eq!(
                get_status(&client, &alias_blob(digest)).await,
                StatusCode::FORBIDDEN,
                "{moved} {digest}"
            );
        }
    }
}

/// REQ-0093: 進行中の強制再取得が解決した内容も同じく拒否に加える。
#[tokio::test]
async fn repository_denied_during_a_refresh_denies_what_it_resolved() {
    let mut upstream = GatedUpstream::start().await;
    let img = image("c", "l");
    upstream.set(REPO, "1.27", &img.manifest, true);
    let dir = tempfile::tempdir().unwrap();
    let state = new_state(dir.path(), &upstream.uri);
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state, TOKEN);
    let in_flight = {
        let client = client.clone();
        tokio::spawn(async move {
            send(
                &client,
                "POST",
                "/api/refresh",
                None,
                Some(
                    serde_json::json!({"upstream": "docker.io", "repository": REPO, "tag": "1.27"}),
                ),
            )
            .await
            .0
        })
    };
    upstream.arrived.recv().await.unwrap();
    assert_eq!(deny_repository(&admin, REPO, false).await.0, StatusCode::OK);
    upstream.release.add_permits(1);

    assert_eq!(in_flight.await.unwrap(), StatusCode::FORBIDDEN);
    assert_eq!(
        get_status(&client, &alias_manifest(&img.manifest_digest)).await,
        StatusCode::FORBIDDEN
    );
}

/// REQ-0093: 登録が内容を読んでいる間（拒否を確定する前）に記録されたタグの内容も
/// 拒否する。
#[tokio::test]
async fn tag_recorded_while_a_repository_is_being_denied_is_included() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (first, late) = (image("c1", "l1"), image("c2", "l2"));
    publish(&server, REPO, "first", &first).await;
    publish(&server, REPO, "late", &late).await;
    let dir = tempfile::tempdir().unwrap();
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", server.uri())],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let client_slot: Arc<std::sync::OnceLock<axum::Router>> = Default::default();
    let slot = client_slot.clone();
    let state = Arc::new(
        AppState::new(config, dir.path()).with_repository_denial_hook_for_test(Arc::new(
            move || {
                let client = slot.get().unwrap().clone();
                Box::pin(async move {
                    // まだ拒否が確定していないので、取得は通り、タグが記録される
                    assert_eq!(
                        get_status(&client, &tag_uri(REPO, "late")).await,
                        StatusCode::OK
                    );
                })
            },
        )),
    );
    let client = build_router_shared(state.clone());
    client_slot.set(client.clone()).unwrap();
    let admin = build_admin_router(state, TOKEN);
    assert_eq!(
        get_status(&client, &tag_uri(REPO, "first")).await,
        StatusCode::OK
    );

    assert_eq!(deny_repository(&admin, REPO, false).await.0, StatusCode::OK);
    assert_eq!(
        get_status(&client, &alias_manifest(&late.manifest_digest)).await,
        StatusCode::FORBIDDEN
    );
}

/// REQ-0093: 内容を読めず導出し切れない場合は、成功と応答しない。リポジトリ参照と
/// 導出できた分の拒否は有効にする。起動時の導出も、読めた分は拒否する。
#[tokio::test]
async fn repository_denial_with_an_unreadable_manifest_is_not_reported_as_success() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (good, bad) = (image("c-g", "l-g"), image("c-b", "l-b"));
    publish(&server, REPO, "good", &good).await;
    publish(&server, REPO, "bad", &bad).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        cache_image(&client, REPO, "good", &good).await;
        cache_image(&client, REPO, "bad", &bad).await;
        std::fs::write(blob_file(dir.path(), &bad.manifest_digest), b"not json").unwrap();

        let (status, body) = deny_repository(&admin, REPO, false).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["registered"], true, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("library/nginx:bad"),
            "{body}"
        );
        assert_eq!(
            get_status(&client, &tag_uri(REPO, "good")).await,
            StatusCode::FORBIDDEN
        );
        for img in [&good, &bad] {
            assert_eq!(
                get_status(&client, &alias_manifest(&img.manifest_digest)).await,
                StatusCode::FORBIDDEN
            );
        }
        state.flush_pending().await.unwrap();
    }
    let state = new_state(dir.path(), &server.uri());
    state.derive_denials().await.unwrap();
    let client = build_router_shared(state);
    assert_eq!(
        get_status(&client, &alias_manifest(&good.manifest_digest)).await,
        StatusCode::FORBIDDEN
    );
}

/// REQ-0093 / REQ-0068: 管理画面は、リポジトリの拒否でも config と層を選べる。
#[tokio::test]
async fn admin_ui_offers_layers_for_a_repository_denial() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let apps = build_apps(&server.uri());
    let (_, _, html) = send(&apps.admin, "GET", "/admin.html", None, None).await;
    let html = String::from_utf8(html).unwrap();
    assert!(html.contains("denylist-include-layers"));
}

/// REQ-0093 / REQ-0104: 取得している間にタグとリポジトリの両方が拒否された場合は、
/// 解決した内容を両方に由来するものとして拒否する。リポジトリの拒否だけを解除
/// しても、タグの拒否が続く間は返さない。
#[tokio::test]
async fn content_resolved_while_tag_and_repository_are_denied_keeps_both_sources() {
    for refresh in [false, true] {
        let mut upstream = GatedUpstream::start().await;
        let (old, new) = (image("c-old", "l-old"), image("c-new", "l-new"));
        let dir = tempfile::tempdir().unwrap();
        let config = RoutingConfig {
            upstreams: vec![Upstream::new("docker.io", upstream.uri.clone())],
            probe_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let state =
            Arc::new(AppState::new(config, dir.path()).with_tag_manifest_ttl(Duration::ZERO));
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state, TOKEN);
        upstream.set(REPO, "1.27", &old.manifest, false);
        assert_eq!(
            get_status(&client, &tag_uri(REPO, "1.27")).await,
            StatusCode::OK
        );

        upstream.set(REPO, "1.27", &new.manifest, true);
        let in_flight = {
            let client = client.clone();
            tokio::spawn(async move {
                if refresh {
                    let body = serde_json::json!(
                        {"upstream": "docker.io", "repository": REPO, "tag": "1.27"}
                    );
                    send(&client, "POST", "/api/refresh", None, Some(body))
                        .await
                        .0
                } else {
                    get_status(&client, &tag_uri(REPO, "1.27")).await
                }
            })
        };
        upstream.arrived.recv().await.unwrap();
        assert_eq!(
            deny_tag(&admin, &format!("{REPO}:1.27"), false).await.0,
            StatusCode::OK
        );
        assert_eq!(deny_repository(&admin, REPO, false).await.0, StatusCode::OK);
        upstream.release.add_permits(1);
        assert_eq!(in_flight.await.unwrap(), StatusCode::FORBIDDEN, "{refresh}");

        assert_eq!(
            lift(&admin, "repository", REPO).await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            get_status(&client, &alias_manifest(&new.manifest_digest)).await,
            StatusCode::FORBIDDEN,
            "{refresh}"
        );
        // タグも解除すると外れる
        assert_eq!(
            lift(&admin, "tag", &format!("{REPO}:1.27")).await.0,
            StatusCode::NO_CONTENT
        );
        assert!(denylist(&admin).await.is_empty(), "{refresh}");
    }
}

/// REQ-0093: 拒否を確定した後の書き込みに失敗した場合は、失敗と応答しつつ、登録
/// されていることを機械で読める形で示す。何も登録しない失敗には、その印を付けない。
#[tokio::test]
async fn a_partly_saved_repository_denial_says_it_is_registered() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", server.uri())],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let state =
        Arc::new(AppState::new(config, dir.path()).with_second_denial_write_failure_for_test());
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state, TOKEN);

    let (status, body) = deny_repository(&admin, "Not A Name", false).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.get("registered").is_none(), "{body}");

    let (status, body) = deny_repository(&admin, REPO, false).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["registered"], true, "{body}");
    assert_eq!(
        get_status(&client, &tag_uri(REPO, "latest")).await,
        StatusCode::FORBIDDEN
    );
}

/// REQ-0093: 拒否を確定した後の書き込みのタスクが異常終了しても、登録されている
/// ことを示して応答する。
#[tokio::test]
async fn a_panicked_second_write_still_says_the_repository_is_registered() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", server.uri())],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let state = Arc::new(AppState::new(config, dir.path()).with_denial_extend_panic_for_test());
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state, TOKEN);

    let (status, body) = deny_repository(&admin, REPO, false).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["registered"], true, "{body}");
    assert_eq!(
        get_status(&client, &tag_uri(REPO, "latest")).await,
        StatusCode::FORBIDDEN
    );
}

/// REQ-0093: 導出が揃っていれば、起動時に拒否リストへ書き込まない。
#[tokio::test]
async fn unchanged_startup_does_not_write_the_denylist() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c", "l");
    publish(&server, REPO, "1.27", &img).await;
    publish(&server, "library/other", "x", &img).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        cache_image(&client, REPO, "1.27", &img).await;
        cache_image(&client, "library/other", "x", &img).await;
        for repository in [REPO, "library/other"] {
            assert_eq!(
                deny_repository(&admin, repository, false).await.0,
                StatusCode::OK
            );
        }
        state.flush_pending().await.unwrap();
    }
    let state = new_state(dir.path(), &server.uri());
    state.derive_denials().await.unwrap();
    assert_eq!(state.deny_write_count_for_test(), 0);
}

/// 一度だけ、`repository` の拒否を解除して「config と層も止める」なしで登録し直す
/// フックを持つ状態を作る。`armed` を立てた後の最初の節目で動く。
struct Reregistration {
    armed: Arc<std::sync::atomic::AtomicBool>,
    client: axum::Router,
    admin: axum::Router,
    _dir: TempDir,
}

fn reregistering_apps(upstream_uri: &str) -> Reregistration {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", upstream_uri.to_string())],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let armed = Arc::new(AtomicBool::new(false));
    let admin_slot: Arc<std::sync::OnceLock<axum::Router>> = Default::default();
    let (flag, slot) = (armed.clone(), admin_slot.clone());
    let state = Arc::new(
        AppState::new(config, dir.path()).with_repository_denial_hook_for_test(Arc::new(
            move || {
                let run = flag.swap(false, Ordering::SeqCst);
                let admin = slot.get().unwrap().clone();
                Box::pin(async move {
                    if run {
                        assert_eq!(
                            lift(&admin, "repository", REPO).await.0,
                            StatusCode::NO_CONTENT
                        );
                        assert_eq!(deny_repository(&admin, REPO, false).await.0, StatusCode::OK);
                    }
                })
            },
        )),
    );
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state, TOKEN);
    admin_slot.set(admin.clone()).unwrap();
    Reregistration {
        armed,
        client,
        admin,
        _dir: dir,
    }
}

async fn assert_layers_served_and_manifest_denied(apps: &Reregistration, img: &Image) {
    assert_eq!(
        get_status(&apps.client, &alias_manifest(&img.manifest_digest)).await,
        StatusCode::FORBIDDEN
    );
    for digest in [&img.config_digest, &img.layer_digest] {
        assert_eq!(
            get_status(&apps.client, &alias_blob(digest)).await,
            StatusCode::OK,
            "指定の無い登録に config・層が加わった: {digest}"
        );
    }
}

/// REQ-0093: 内容を導出している間に、指定を外して登録し直された場合、先の導出の
/// config・層は加えない。登録の操作の途中でも、取得が解決した内容を加える途中でも
/// 同じ。マニフェストは加える。
#[tokio::test]
async fn layers_from_an_outdated_derivation_are_not_added() {
    use std::sync::atomic::Ordering;
    // 登録の操作の途中
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c", "l");
    publish(&server, REPO, "1.27", &img).await;
    register_blob(&server, ALIAS, &img.config_digest, &img.config).await;
    register_blob(&server, ALIAS, &img.layer_digest, &img.layer).await;
    let apps = reregistering_apps(&server.uri());
    cache_image(&apps.client, REPO, "1.27", &img).await;
    assert_eq!(
        deny_repository(&apps.admin, REPO, true).await.0,
        StatusCode::OK
    );
    assert_eq!(
        lift(&apps.admin, "repository", REPO).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        deny_repository(&apps.admin, REPO, true).await.0,
        StatusCode::OK
    );
    apps.armed.store(true, Ordering::SeqCst);
    assert_eq!(
        deny_repository(&apps.admin, REPO, false).await.0,
        StatusCode::OK
    );
    assert_layers_served_and_manifest_denied(&apps, &img).await;

    // 取得が解決した内容を加える途中
    let mut upstream = GatedUpstream::start().await;
    let img = image("c-new", "l-new");
    upstream.set(REPO, "1.27", &img.manifest, true);
    let apps = reregistering_apps(&upstream.uri);
    let in_flight = {
        let client = apps.client.clone();
        tokio::spawn(async move { get_status(&client, &tag_uri(REPO, "1.27")).await })
    };
    upstream.arrived.recv().await.unwrap();
    assert_eq!(
        deny_repository(&apps.admin, REPO, true).await.0,
        StatusCode::OK
    );
    apps.armed.store(true, Ordering::SeqCst);
    upstream.release.add_permits(1);
    assert_eq!(in_flight.await.unwrap(), StatusCode::FORBIDDEN);
    assert_eq!(
        get_status(&apps.client, &alias_manifest(&img.manifest_digest)).await,
        StatusCode::FORBIDDEN
    );
    for digest in [&img.config_digest, &img.layer_digest] {
        // 上流に無いので、拒否されていなければ 403 以外になる
        assert_ne!(
            get_status(&apps.client, &alias_blob(digest)).await,
            StatusCode::FORBIDDEN,
            "指定の無い登録に config・層が加わった: {digest}"
        );
    }
}

/// REQ-0093 / REQ-0104: 取得している間にタグが拒否され、解決した内容も別のリポジトリの
/// 拒否で既に止まっている場合も、タグの由来を記録する。記録しないと、そのリポジトリの
/// 拒否を解除した時に、タグの拒否が残っていても内容が別の名前で取得できてしまう。
#[tokio::test]
async fn tag_denial_keeps_content_that_was_already_denied_when_resolved() {
    const OTHER: &str = "library/other";
    for refresh in [false, true] {
        let mut upstream = GatedUpstream::start().await;
        let (old, new) = (image("c-old", "l-old"), image("c-new", "l-new"));
        let dir = tempfile::tempdir().unwrap();
        let config = RoutingConfig {
            upstreams: vec![Upstream::new("docker.io", upstream.uri.clone())],
            probe_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let state =
            Arc::new(AppState::new(config, dir.path()).with_tag_manifest_ttl(Duration::ZERO));
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state, TOKEN);
        upstream.set(REPO, "1.27", &old.manifest, false);
        assert_eq!(
            get_status(&client, &tag_uri(REPO, "1.27")).await,
            StatusCode::OK
        );
        upstream.set(REPO, "1.27", &new.manifest, true);
        upstream.set(OTHER, "x", &new.manifest, false);
        let in_flight = {
            let client = client.clone();
            tokio::spawn(async move {
                if refresh {
                    let body = serde_json::json!(
                        {"upstream": "docker.io", "repository": REPO, "tag": "1.27"}
                    );
                    send(&client, "POST", "/api/refresh", None, Some(body))
                        .await
                        .0
                } else {
                    get_status(&client, &tag_uri(REPO, "1.27")).await
                }
            })
        };
        upstream.arrived.recv().await.unwrap();
        assert_eq!(
            deny_tag(&admin, &format!("{REPO}:1.27"), false).await.0,
            StatusCode::OK
        );
        assert_eq!(
            get_status(&client, &tag_uri(OTHER, "x")).await,
            StatusCode::OK
        );
        assert_eq!(
            deny_repository(&admin, OTHER, false).await.0,
            StatusCode::OK
        );
        upstream.release.add_permits(1);
        assert_eq!(in_flight.await.unwrap(), StatusCode::FORBIDDEN, "{refresh}");

        assert_eq!(
            lift(&admin, "repository", OTHER).await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            get_status(&client, &alias_manifest(&new.manifest_digest)).await,
            StatusCode::FORBIDDEN,
            "{refresh}"
        );
    }
}

/// REQ-0093: 拒否されていないタグが、拒否されたダイジェストを指すだけの要求は、何度
/// 繰り返しても拒否リストへ書かず、そのタグを由来にもしない。
#[tokio::test]
async fn repeated_requests_for_a_denied_digest_do_not_write_the_denylist() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c", "l");
    publish(&server, REPO, "1.27", &img).await;
    publish(&server, "library/other", "x", &img).await;
    let dir = tempfile::tempdir().unwrap();
    let state = new_state(dir.path(), &server.uri());
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state.clone(), TOKEN);
    cache_image(&client, REPO, "1.27", &img).await;
    cache_image(&client, "library/other", "x", &img).await;
    assert_eq!(
        deny_repository(&admin, "library/other", false).await.0,
        StatusCode::OK
    );
    let writes = state.deny_write_count_for_test();

    for _ in 0..3 {
        assert_eq!(
            get_status(&client, &tag_uri(REPO, "1.27")).await,
            StatusCode::FORBIDDEN
        );
        let body = serde_json::json!({"upstream": "docker.io", "repository": REPO, "tag": "1.27"});
        let status = send(&client, "POST", "/api/refresh", None, Some(body))
            .await
            .0;
        assert!(
            status == StatusCode::FORBIDDEN || status == StatusCode::TOO_MANY_REQUESTS,
            "{status}"
        );
    }
    assert_eq!(state.deny_write_count_for_test(), writes);
    // このタグが由来に加わっていなければ、解除で取得できるようになる
    assert_eq!(
        lift(&admin, "repository", "library/other").await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        get_status(&client, &alias_manifest(&img.manifest_digest)).await,
        StatusCode::OK
    );
}

/// タグの指す先を差し替えられる上流（`GatedUpstream`）につないだ状態。タグ参照は
/// 毎回上流へ問い合わせる。
fn moving_tag_state(root: &std::path::Path, upstream_uri: &str) -> AppState {
    let config = RoutingConfig {
        upstreams: vec![
            Upstream::new("docker.io", upstream_uri.to_string()),
            Upstream::new("ghcr.io", upstream_uri.to_string()),
        ],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    AppState::new(config, root).with_tag_manifest_ttl(Duration::ZERO)
}

/// `repository:1.27` を、`refresh` なら強制再取得で、そうでなければ取得要求で解決する。
async fn resolve_tag(
    client: &axum::Router,
    repository: &str,
    upstream: &str,
    refresh: bool,
) -> StatusCode {
    if refresh {
        let body =
            serde_json::json!({"upstream": upstream, "repository": repository, "tag": "1.27"});
        send(client, "POST", "/api/refresh", None, Some(body))
            .await
            .0
    } else {
        let uri = format!("/v2/{repository}/manifests/1.27?ns={upstream}");
        get_status(client, &uri).await
    }
}

/// 別の名前で取得した時の、マニフェスト・config・layer の状態が拒否かどうか。
async fn assert_denied(client: &axum::Router, uri: &str, denied: bool) {
    let status = get_status(client, uri).await;
    assert_eq!(status == StatusCode::FORBIDDEN, denied, "{uri}: {status}");
}

async fn assert_image_denied(client: &axum::Router, img: &Image, layers: bool) {
    assert_denied(client, &alias_manifest(&img.manifest_digest), true).await;
    for digest in [&img.config_digest, &img.layer_digest] {
        assert_denied(client, &alias_blob(digest), layers).await;
    }
}

/// REQ-0104 / REQ-0071 / REQ-0072: タグが解決した新しい内容が別の拒否で止まっていて、
/// タグ索引が古い内容のままでも、タグの拒否はその内容も導出する。別の拒否を解除しても
/// 配信は再開せず、タグの拒否を解除するとまとめて外れる。
#[tokio::test]
async fn tag_denial_derives_content_the_tag_already_resolved_to() {
    const OTHER: &str = "library/other";
    let cases = [
        (REPO, "docker.io", REPO),
        // 別の上流が短い名前で解決した内容を、`library/` 付きの登録で止める
        ("nginx", "ghcr.io", "library/nginx"),
        ("library/nginx", "ghcr.io", "nginx"),
    ];
    for (repository, upstream_id, denied_name) in cases {
        for refresh in [false, true] {
            let context = format!("{repository} {upstream_id} {refresh}");
            let upstream = GatedUpstream::start().await;
            let (old, new) = (image("c-old", "l-old"), image("c-new", "l-new"));
            upstream.set(repository, "1.27", &old.manifest, false);
            upstream.set(OTHER, "x", &new.manifest, false);
            let dir = tempfile::tempdir().unwrap();
            {
                let state = Arc::new(moving_tag_state(dir.path(), &upstream.uri));
                let client = build_router_shared(state.clone());
                let admin = build_admin_router(state.clone(), TOKEN);
                assert_eq!(
                    resolve_tag(&client, repository, upstream_id, false).await,
                    StatusCode::OK,
                    "{context}"
                );
                assert_eq!(
                    get_status(&client, &tag_uri(OTHER, "x")).await,
                    StatusCode::OK
                );
                assert_eq!(
                    deny_repository(&admin, OTHER, false).await.0,
                    StatusCode::OK
                );
                upstream.set(repository, "1.27", &new.manifest, false);
                assert_eq!(
                    resolve_tag(&client, repository, upstream_id, refresh).await,
                    StatusCode::FORBIDDEN,
                    "{context}"
                );

                let writes = state.deny_write_count_for_test();
                assert_eq!(
                    deny_tag(&admin, &format!("{denied_name}:1.27"), true)
                        .await
                        .0,
                    StatusCode::OK,
                    "{context}"
                );
                // タグ名と導出したダイジェストは 1 回の書き込みで登録する
                assert_eq!(state.deny_write_count_for_test(), writes + 1, "{context}");
                assert_eq!(
                    lift(&admin, "repository", OTHER).await.0,
                    StatusCode::NO_CONTENT
                );
                assert_image_denied(&client, &new, true).await;
                assert_image_denied(&client, &old, true).await;
                state.flush_pending().await.unwrap();
            }
            let state = Arc::new(moving_tag_state(dir.path(), &upstream.uri));
            let client = build_router_shared(state.clone());
            let admin = build_admin_router(state, TOKEN);
            assert_image_denied(&client, &new, true).await;
            assert_eq!(
                lift(&admin, "tag", &format!("{denied_name}:1.27")).await.0,
                StatusCode::NO_CONTENT
            );
            assert_denied(&client, &alias_manifest(&new.manifest_digest), false).await;
            assert!(denylist(&admin).await.is_empty(), "{context}");
        }
    }
}

/// REQ-0104: 最初の解決が別の拒否で止まってタグ索引に記録されていないタグも、解決した
/// 内容は保存されているので、タグの拒否を登録できる。
#[tokio::test]
async fn a_tag_known_only_to_revalidation_can_be_denied() {
    let upstream = GatedUpstream::start().await;
    let img = image("c", "l");
    upstream.set(REPO, "1.27", &img.manifest, false);
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(moving_tag_state(dir.path(), &upstream.uri));
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state, TOKEN);
    assert_eq!(
        deny(&admin, "digest", &img.manifest_digest).await,
        StatusCode::OK
    );
    assert_eq!(
        resolve_tag(&client, REPO, "docker.io", false).await,
        StatusCode::FORBIDDEN
    );

    let (status, body) = deny_tag(&admin, &format!("{REPO}:1.27"), false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        lift(&admin, "digest", &img.manifest_digest).await.0,
        StatusCode::NO_CONTENT
    );
    assert_denied(&client, &alias_manifest(&img.manifest_digest), true).await;
}

/// タグの拒否の登録が記録を読んでから確定するまでの間に、タグが別の拒否で止まっている
/// 内容（直接登録した `new`）を解決する状態を作る。
struct LateResolution {
    client: axum::Router,
    admin: axum::Router,
    state: Arc<AppState>,
    old: Image,
    new: Image,
    upstream: GatedUpstream,
    dir: TempDir,
    /// フックが持つクライアント。空にすると状態を手放せる。
    client_slot: Arc<std::sync::Mutex<Option<axum::Router>>>,
}

async fn late_resolution(
    refresh: bool,
    configure: impl FnOnce(AppState) -> AppState,
) -> LateResolution {
    let upstream = GatedUpstream::start().await;
    let (old, new) = (image("c-old", "l-old"), image("c-new", "l-new"));
    upstream.set(REPO, "1.27", &old.manifest, false);
    let dir = tempfile::tempdir().unwrap();
    let client_slot: Arc<std::sync::Mutex<Option<axum::Router>>> = Default::default();
    let (slot, table, moved) = (
        client_slot.clone(),
        upstream.manifests.clone(),
        new.manifest.clone(),
    );
    let state = moving_tag_state(dir.path(), &upstream.uri).with_tag_denial_hook_for_test(
        Arc::new(move || {
            let client = slot.lock().unwrap().clone().unwrap();
            table
                .lock()
                .unwrap()
                .insert(format!("/v2/{REPO}/manifests/1.27"), (moved.clone(), false));
            Box::pin(async move {
                assert_eq!(
                    resolve_tag(&client, REPO, "docker.io", refresh).await,
                    StatusCode::FORBIDDEN
                );
            })
        }),
    );
    let state = Arc::new(configure(state));
    let client = build_router_shared(state.clone());
    *client_slot.lock().unwrap() = Some(client.clone());
    let admin = build_admin_router(state.clone(), TOKEN);
    assert_eq!(
        resolve_tag(&client, REPO, "docker.io", false).await,
        StatusCode::OK
    );
    assert_eq!(
        deny(&admin, "digest", &new.manifest_digest).await,
        StatusCode::OK
    );
    LateResolution {
        client,
        admin,
        state,
        old,
        new,
        upstream,
        dir,
        client_slot,
    }
}

/// REQ-0104 / REQ-0071 / REQ-0072: タグの拒否の登録が記録を読んだ後、確定する前に
/// タグが解決した内容も、別の拒否で既に止まっていてもタグの由来にする。
#[tokio::test]
async fn tag_denial_covers_content_resolved_before_it_was_committed() {
    for refresh in [false, true] {
        let run = late_resolution(refresh, |state| state).await;
        let reference = format!("{REPO}:1.27");
        assert_eq!(
            deny_tag(&run.admin, &reference, true).await.0,
            StatusCode::OK
        );
        assert_eq!(
            lift(&run.admin, "digest", &run.new.manifest_digest).await.0,
            StatusCode::NO_CONTENT
        );
        assert_image_denied(&run.client, &run.new, true).await;
        assert_image_denied(&run.client, &run.old, true).await;
        run.state.flush_pending().await.unwrap();

        let LateResolution {
            client,
            admin,
            state,
            new,
            upstream,
            dir,
            client_slot,
            ..
        } = run;
        // ハンドルを手放して、同じ保存先を開き直す
        client_slot.lock().unwrap().take();
        drop((client, admin, state));
        let state = Arc::new(moving_tag_state(dir.path(), &upstream.uri));
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state, TOKEN);
        assert_image_denied(&client, &new, true).await;
        assert_eq!(
            lift(&admin, "tag", &reference).await.0,
            StatusCode::NO_CONTENT
        );
        assert_denied(&client, &alias_manifest(&new.manifest_digest), false).await;
        assert!(denylist(&admin).await.is_empty(), "{refresh}");
    }
}

/// REQ-0104: タグの拒否を確定した後、増えた分を保存できない場合は、成功と応答せず、
/// タグの拒否は登録されていることを示す。
#[tokio::test]
async fn a_partly_saved_tag_denial_says_it_is_registered() {
    let run = late_resolution(false, |state| {
        state.with_second_denial_write_failure_for_test()
    })
    .await;
    let (status, body) = deny_tag(&run.admin, &format!("{REPO}:1.27"), false).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["registered"], true, "{body}");
    assert_eq!(
        get_status(&run.client, &tag_uri(REPO, "1.27")).await,
        StatusCode::FORBIDDEN
    );
}

/// REQ-0104 / REQ-0071 / REQ-0072: 取得している間にタグが拒否され、解決した内容が
/// マニフェストリストなら、子のマニフェスト（指定があれば保存済みの子の config と層も）を
/// タグの由来にする。
#[tokio::test]
async fn tag_denied_while_an_image_index_is_in_flight_denies_its_children() {
    for (layers, refresh) in [(false, false), (false, true), (true, false), (true, true)] {
        let context = format!("{layers} {refresh}");
        let mut upstream = GatedUpstream::start().await;
        let old = image("c-old", "l-old");
        // `stored` は子を取得済み、`absent` は未取得（別アーキテクチャの分）
        let (stored, absent) = (image("c-amd", "l-amd"), image("c-arm", "l-arm"));
        let index = image_index(&[&stored, &absent]);
        upstream.set(REPO, "1.27", &old.manifest, false);
        upstream.set(REPO, &stored.manifest_digest, &stored.manifest, false);
        let dir = tempfile::tempdir().unwrap();
        let reference = format!("{REPO}:1.27");
        {
            let state = Arc::new(moving_tag_state(dir.path(), &upstream.uri));
            let client = build_router_shared(state.clone());
            let admin = build_admin_router(state.clone(), TOKEN);
            for uri in [
                tag_uri(REPO, "1.27"),
                tag_uri(REPO, &stored.manifest_digest),
            ] {
                assert_eq!(get_status(&client, &uri).await, StatusCode::OK, "{uri}");
            }
            upstream.set(REPO, "1.27", &index, true);
            let in_flight = {
                let client = client.clone();
                tokio::spawn(async move { resolve_tag(&client, REPO, "docker.io", refresh).await })
            };
            upstream.arrived.recv().await.unwrap();
            assert_eq!(
                deny_tag(&admin, &reference, layers).await.0,
                StatusCode::OK,
                "{context}"
            );
            upstream.release.add_permits(1);
            assert_eq!(in_flight.await.unwrap(), StatusCode::FORBIDDEN, "{context}");
            state.flush_pending().await.unwrap();
        }
        let state = Arc::new(moving_tag_state(dir.path(), &upstream.uri));
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state, TOKEN);
        assert_denied(&client, &alias_manifest(&digest_of(&index)), true).await;
        assert_denied(&client, &alias_manifest(&absent.manifest_digest), true).await;
        assert_image_denied(&client, &stored, layers).await;

        assert_eq!(
            lift(&admin, "tag", &reference).await.0,
            StatusCode::NO_CONTENT
        );
        assert!(denylist(&admin).await.is_empty(), "{context}");
    }
}

fn break_tag_index(root: &std::path::Path, upstream: &str) {
    let dir = root.join("upstreams").join(upstream);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("index.json"), "{").unwrap();
}

/// `docker.io` のタグ索引にだけ記録される（再検証状態を持たない）タグを作る。
async fn record_in_index_only(state: &AppState, client: &axum::Router, img: &Image) {
    assert_eq!(
        get_status(client, &tag_uri(REPO, &img.manifest_digest)).await,
        StatusCode::OK
    );
    state
        .layout()
        .put_tag("docker.io", REPO, "indexed", &img.manifest_digest)
        .await
        .unwrap();
}

/// REQ-0093: 1 つの上流のタグ索引が壊れていても、起動時の導出は、読める上流の分と
/// 再検証状態の分を拒否する。上流の一覧を読めない場合も、再検証状態の分は拒否する。
#[tokio::test]
async fn startup_derives_from_readable_records_when_a_tag_index_is_broken() {
    for list_fails in [false, true] {
        let server = MockServer::start().await;
        register_anonymous_v2(&server).await;
        let (tagged, indexed) = (image("c1", "l1"), image("c2", "l2"));
        publish(&server, REPO, "1.27", &tagged).await;
        publish(&server, REPO, "other", &indexed).await;
        let dir = tempfile::tempdir().unwrap();
        {
            let state = new_state(dir.path(), &server.uri());
            let client = build_router_shared(state.clone());
            cache_image(&client, REPO, "1.27", &tagged).await;
            record_in_index_only(&state, &client, &indexed).await;
            state.flush_pending().await.unwrap();
        }
        DenyIndex::open(dir.path().join("denylist.redb"))
            .unwrap()
            .add(DenyKind::Repository, REPO, "")
            .unwrap();
        if list_fails {
            std::fs::remove_dir_all(dir.path().join("upstreams")).unwrap();
            std::fs::write(dir.path().join("upstreams"), "").unwrap();
        } else {
            break_tag_index(dir.path(), "ghcr.io");
        }

        let state = new_state(dir.path(), &server.uri());
        state.derive_denials().await.unwrap();
        let client = build_router_shared(state);
        assert_denied(&client, &alias_manifest(&tagged.manifest_digest), true).await;
        assert_denied(
            &client,
            &alias_manifest(&indexed.manifest_digest),
            !list_fails,
        )
        .await;
    }
}

/// REQ-0093: 1 つの上流のタグ索引が壊れていても、登録は読める分を拒否し、読めなかった
/// ものを示して、登録済みだが成功ではないと応答する。内部のパスは応答に含めない。
#[tokio::test]
async fn repository_denial_covers_readable_upstreams_when_a_tag_index_is_broken() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (tagged, indexed) = (image("c1", "l1"), image("c2", "l2"));
    publish(&server, REPO, "1.27", &tagged).await;
    publish(&server, REPO, "other", &indexed).await;
    let dir = tempfile::tempdir().unwrap();
    let state = new_state(dir.path(), &server.uri());
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state.clone(), TOKEN);
    cache_image(&client, REPO, "1.27", &tagged).await;
    record_in_index_only(&state, &client, &indexed).await;
    break_tag_index(dir.path(), "ghcr.io");

    let (status, body) = deny_repository(&admin, REPO, false).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["registered"], true, "{body}");
    let message = body["error"].as_str().unwrap();
    assert!(message.contains("ghcr.io"), "{message}");
    for internal in [dir.path().to_str().unwrap(), "index.json"] {
        assert!(!message.contains(internal), "{message}");
    }
    assert_denied(&client, &alias_manifest(&tagged.manifest_digest), true).await;
    assert_denied(&client, &alias_manifest(&indexed.manifest_digest), true).await;
}

// ---------------------------------------------------------------------------
// 起動時の自動修復（REQ-0098 〜 REQ-0103）
// ---------------------------------------------------------------------------

/// 保存領域を開き直し、実行ファイルの起動と同じ順で、修復と導出を済ませる。
async fn restart(root: &std::path::Path, upstream_uri: &str) -> Arc<AppState> {
    let state = new_state(root, upstream_uri);
    state.repair_storage().await;
    state.backfill_manifest_records().await.unwrap();
    state.derive_denials().await.unwrap();
    state
}

/// 上流の `repository` のマニフェスト `reference` への GET の回数。
async fn manifest_gets(server: &MockServer, repository: &str, reference: &str) -> usize {
    let target = format!("/v2/{repository}/manifests/{reference}");
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.method.as_str() == "GET" && request.url.path() == target)
        .count()
}

/// `reference` の取得が、最初の `times` 回だけ 500 になる上流にする。
async fn fail_manifest(server: &MockServer, repository: &str, reference: &str, times: u64) {
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/manifests/{reference}")))
        .respond_with(ResponseTemplate::new(500))
        .up_to_n_times(times)
        .with_priority(1)
        .mount(server)
        .await;
}

fn index_json(root: &std::path::Path) -> String {
    std::fs::read_to_string(root.join("upstreams/docker.io/index.json")).unwrap()
}

/// `repository:tag` をキャッシュして、状態を永続化して閉じる。
async fn cache_and_close(root: &std::path::Path, server: &MockServer, tags: &[(&str, &Image)]) {
    let state = new_state(root, &server.uri());
    let client = build_router_shared(state.clone());
    for (tag, img) in tags {
        cache_image(&client, REPO, tag, img).await;
    }
    state.flush_pending().await.unwrap();
}

/// REQ-0098: 壊れたタグの記録は、起動し直すと退避されて作り直され、保存済みの内容は
/// 上流へ問い合わせずに返る。退避先は 1 つで、繰り返しても増えない。
#[tokio::test]
async fn broken_tag_index_is_rebuilt_on_startup() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("1.27", &img)]).await;
    let before = manifest_gets(&server, REPO, "1.27").await;

    for round in 0..2 {
        // 2 回目は、退避した後に停止した状態（前の退避先が残っている）も兼ねる。
        let broken = format!("{{broken-{round}");
        std::fs::write(dir.path().join("upstreams/docker.io/index.json"), &broken).unwrap();
        let state = restart(dir.path(), &server.uri()).await;
        assert!(index_json(dir.path()).contains(&img.manifest_digest));
        let kept = dir.path().join("upstreams/docker.io/index.json.broken");
        assert_eq!(std::fs::read_to_string(kept).unwrap(), broken);
        let admin = build_admin_router(state.clone(), TOKEN);
        let (status, _, body) = send(&admin, "GET", "/admin/api/images", Some(TOKEN), None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&body).contains("1.27"));
        let client = build_router_shared(state.clone());
        assert_eq!(
            get_status(&client, &tag_uri(REPO, "1.27")).await,
            StatusCode::OK
        );
        state.flush_pending().await.unwrap();
    }
    let names: Vec<String> = std::fs::read_dir(dir.path().join("upstreams/docker.io"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("index.json"))
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
    assert_eq!(manifest_gets(&server, REPO, "1.27").await, before);
}

/// `index.redb` を壊す（先頭の識別子を残さない）。
fn break_access_index(root: &std::path::Path, content: &str) {
    std::fs::write(root.join("index.redb"), content).unwrap();
}

/// REQ-0105: 壊れた索引は起動し直すと 1 つだけ退避して作り直され、保存済みのマニフェストは
/// （索引の子を含めて）上流なしで返り、拒否は残り、使用量が戻り、回収も動く。
#[tokio::test]
async fn a_corrupted_access_index_is_rebuilt_on_startup() {
    let capture = captured_log();
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (child, denied) = (image("c1", "l1"), image("c2", "l2"));
    let index = image_index(&[&child]);
    let index_digest = digest_of(&index);
    register_manifest(&server, REPO, "multi", &index).await;
    publish(&server, REPO, &child.manifest_digest, &child).await;
    publish(&server, REPO, "denied", &denied).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        assert_eq!(
            get_status(&client, &tag_uri(REPO, "multi")).await,
            StatusCode::OK
        );
        cache_image(&client, REPO, &child.manifest_digest, &child).await;
        cache_image(&client, REPO, "denied", &denied).await;
        assert_eq!(
            deny_tag(&admin, &format!("{REPO}:denied"), true).await.0,
            StatusCode::OK
        );
        state.flush_pending().await.unwrap();
    }
    server.reset().await;
    register_anonymous_v2(&server).await;

    for round in ["broken-1", "broken-2"] {
        break_access_index(dir.path(), round);
        // 索引の記録が先にできていても（印の残る親）、子を記録し直す。
        std::fs::write(
            blob_file(dir.path(), &index_digest).with_extension("damaged"),
            b"",
        )
        .unwrap();
        let state = restart(dir.path(), &server.uri()).await;
        let kept = std::fs::read_to_string(dir.path().join("index.redb.broken")).unwrap();
        assert_eq!(kept, round);
        let client = build_router_shared(state.clone());
        for uri in [
            tag_uri(REPO, &index_digest),
            tag_uri(REPO, &child.manifest_digest),
            format!("/v2/{REPO}/blobs/{}?ns=docker.io", child.layer_digest),
        ] {
            assert_eq!(get_status(&client, &uri).await, StatusCode::OK, "{uri}");
        }
        for uri in [
            tag_uri(REPO, "denied"),
            alias_manifest(&denied.manifest_digest),
            alias_blob(&denied.layer_digest),
        ] {
            assert_eq!(
                get_status(&client, &uri).await,
                StatusCode::FORBIDDEN,
                "{uri}"
            );
        }
        state.layout().run_maintenance_once().await.unwrap();
        let stored: usize = [&child, &denied]
            .iter()
            .map(|img| img.manifest.len() + img.config.len() + img.layer.len())
            .sum::<usize>()
            + index.len();
        assert_eq!(state.layout().stored_bytes(), stored as u64);
        let orphan = store_orphan(&state).await;
        state.layout().collect_garbage().await.unwrap();
        assert!(!blob_file(dir.path(), &orphan).exists());
        assert!(blob_file(dir.path(), &child.layer_digest).exists());
        state.flush_pending().await.unwrap();
    }
    let kept = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("index.redb"))
        .count();
    assert_eq!(kept, 2);
    let log = String::from_utf8_lossy(&capture.0.lock().unwrap()).into_owned();
    let mine = dir.path().to_string_lossy();
    for message in [
        "索引（index.redb）が壊れています",
        "タグの再検証の時刻は失われました",
    ] {
        assert!(
            log.lines()
                .any(|line| line.contains(message) && line.contains(&*mine)),
            "{message}"
        );
    }
    assert!(log.contains("マニフェストの記録を揃えました"));
    // 破棄の時の検証は、同期の中で非同期のロックを待つ。タスクの協調実行の枠を
    // 使い切っていると、そのまま返らなくなるので、枠の制限の外で破棄する。
    tokio::task::unconstrained(async move { drop(server) }).await;
}

/// REQ-0105: 作り直した索引のマニフェストの記録が揃うまで回収せず、次の巡回を予約して、
/// 起動し直さなくても読めるようになれば揃える。
#[tokio::test]
async fn collection_waits_until_the_records_of_a_rebuilt_index_are_complete() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let child = image("c1", "l1");
    let index = image_index(&[&child]);
    register_manifest(&server, REPO, "multi", &index).await;
    publish(&server, REPO, &child.manifest_digest, &child).await;
    let child_file = child
        .manifest_digest
        .trim_start_matches("sha256:")
        .to_string();
    for unreadable in ["index.json", child_file.as_str()] {
        let dir = tempfile::tempdir().unwrap();
        {
            let state = new_state(dir.path(), &server.uri());
            let client = build_router_shared(state.clone());
            assert_eq!(
                get_status(&client, &tag_uri(REPO, "multi")).await,
                StatusCode::OK
            );
            cache_image(&client, REPO, &child.manifest_digest, &child).await;
            state.flush_pending().await.unwrap();
        }
        break_access_index(dir.path(), "broken");
        let on = switch(true);
        let state = restart_with_fault(dir.path(), &server.uri(), unreadable, on.clone()).await;
        let orphan = store_orphan(&state).await;
        // 揃わない間は、次の巡回を予約する。
        let report = state.run_repair_once().await;
        assert!(report.waiting > 0, "{report:?}");
        state.layout().collect_garbage().await.unwrap();
        assert!(blob_file(dir.path(), &orphan).exists(), "{unreadable}");

        on.store(false, std::sync::atomic::Ordering::SeqCst);
        let report = state.run_repair_once().await;
        assert_eq!(report.waiting, 0, "{report:?}");
        state.layout().collect_garbage().await.unwrap();
        assert!(!blob_file(dir.path(), &orphan).exists(), "{unreadable}");
        assert!(blob_file(dir.path(), &child.layer_digest).exists());
    }
}

/// REQ-0105: 索引とタグの記録の両方が壊れていても、拒否と保存内容は残り、タグは次の
/// 要求で記録し直される。
#[tokio::test]
async fn denials_and_content_survive_when_both_indexes_are_broken() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (kept, denied) = (image("c1", "l1"), image("c2", "l2"));
    publish(&server, REPO, "1.27", &kept).await;
    publish(&server, REPO, "denied", &denied).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        cache_image(&client, REPO, "1.27", &kept).await;
        cache_image(&client, REPO, "denied", &denied).await;
        assert_eq!(
            deny_tag(&admin, &format!("{REPO}:denied"), true).await.0,
            StatusCode::OK
        );
        state.flush_pending().await.unwrap();
    }
    break_access_index(dir.path(), "broken");
    break_tag_index(dir.path(), "docker.io");

    let state = restart(dir.path(), &server.uri()).await;
    state.run_repair_once().await;
    let client = build_router_shared(state.clone());
    for uri in [tag_uri(REPO, "denied"), alias_blob(&denied.layer_digest)] {
        assert_eq!(
            get_status(&client, &uri).await,
            StatusCode::FORBIDDEN,
            "{uri}"
        );
    }
    for img in [&kept, &denied] {
        assert!(blob_file(dir.path(), &img.layer_digest).exists());
    }
    assert_eq!(
        get_status(&client, &tag_uri(REPO, "1.27")).await,
        StatusCode::OK
    );
    assert!(index_json(dir.path()).contains(&kept.manifest_digest));
}

/// REQ-0105: タグが指す親や、その子も壊れているか無い場合は、取り直して子を記録するまで回収しない。
/// 取り直せないと確かめられたら、回収を止め続けない。
#[tokio::test]
async fn a_lost_parent_holds_collection_until_its_children_are_recorded() {
    for (deleted, gone, lost_child) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (false, true, true),
    ] {
        let server = MockServer::start().await;
        register_anonymous_v2(&server).await;
        let child = image("c1", "l1");
        let index = image_index(&[&child]);
        let parent = digest_of(&index);
        register_manifest(&server, REPO, "multi", &index).await;
        register_manifest(&server, REPO, &parent, &index).await;
        publish(&server, REPO, &child.manifest_digest, &child).await;
        let dir = tempfile::tempdir().unwrap();
        {
            let state = new_state(dir.path(), &server.uri());
            let client = build_router_shared(state.clone());
            assert_eq!(
                get_status(&client, &tag_uri(REPO, "multi")).await,
                StatusCode::OK
            );
            cache_image(&client, REPO, &child.manifest_digest, &child).await;
            state.flush_pending().await.unwrap();
        }
        break_access_index(dir.path(), "broken");
        let lost = if lost_child {
            &child.manifest_digest
        } else {
            &parent
        };
        if deleted {
            std::fs::remove_file(blob_file(dir.path(), lost)).unwrap();
        } else {
            std::fs::write(blob_file(dir.path(), lost), b"damaged").unwrap();
        }
        if gone {
            server.reset().await;
            register_anonymous_v2(&server).await;
        }
        let state = restart(dir.path(), &server.uri()).await;
        assert!(state.layout().access_index().records_pending());
        let orphan = store_orphan(&state).await;
        state.layout().collect_garbage().await.unwrap();
        assert!(blob_file(dir.path(), &orphan).exists());

        if gone {
            hourly_passes(&state, 4).await;
        } else {
            state.run_repair_once().await;
        }
        assert!(!state.layout().access_index().records_pending());
        state.layout().collect_garbage().await.unwrap();
        assert!(!blob_file(dir.path(), &orphan).exists());
        if !gone {
            server.reset().await;
            let client = build_router_shared(state.clone());
            let uri = tag_uri(REPO, &child.manifest_digest);
            assert_eq!(get_status(&client, &uri).await, StatusCode::OK);
        }
    }
}

/// REQ-0110 / REQ-0105: 索引を作り直した後（手で消した場合も）、上流の障害中でも、記録
/// 済みのタグは再検証されていないことを示して返し、拒否は続く。
#[tokio::test]
async fn recorded_tags_are_served_stale_after_the_access_index_is_rebuilt() {
    for deleted in [false, true] {
        let server = MockServer::start().await;
        register_anonymous_v2(&server).await;
        let (kept, by_tag, by_digest) = (image("c1", "l1"), image("c2", "l2"), image("c3", "l3"));
        publish(&server, REPO, "1.27", &kept).await;
        publish(&server, REPO, "by-tag", &by_tag).await;
        publish(&server, REPO, "by-digest", &by_digest).await;
        let dir = tempfile::tempdir().unwrap();
        {
            let state = new_state(dir.path(), &server.uri());
            let client = build_router_shared(state.clone());
            let admin = build_admin_router(state.clone(), TOKEN);
            cache_image(&client, REPO, "1.27", &kept).await;
            cache_image(&client, REPO, "by-tag", &by_tag).await;
            cache_image(&client, REPO, "by-digest", &by_digest).await;
            let name = format!("{REPO}:by-tag");
            assert_eq!(deny_tag(&admin, &name, false).await.0, StatusCode::OK);
            assert_eq!(
                deny(&admin, "digest", &by_digest.manifest_digest).await,
                StatusCode::OK
            );
            state.flush_pending().await.unwrap();
        }
        if deleted {
            std::fs::remove_file(dir.path().join("index.redb")).unwrap();
        } else {
            break_access_index(dir.path(), "broken");
        }
        server.reset().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(429))
            .mount(&server)
            .await;

        // 2 回目は、戻した状態を書き出して起動し直した後。
        for _ in 0..2 {
            let state = restart(dir.path(), &server.uri()).await;
            let client = build_router_shared(state.clone());
            for uri in [tag_uri(REPO, "1.27"), format!("/v2/{REPO}/manifests/1.27")] {
                let (status, headers, body) = send(&client, "GET", &uri, None, None).await;
                assert_eq!(status, StatusCode::OK, "{uri}");
                assert!(headers.contains_key("warning"), "{uri}");
                assert_eq!(body, kept.manifest);
            }
            for tag in ["by-tag", "by-digest"] {
                assert_eq!(
                    get_status(&client, &tag_uri(REPO, tag)).await,
                    StatusCode::FORBIDDEN,
                    "{tag}"
                );
            }
            state.flush_pending().await.unwrap();
        }
    }
}

/// REQ-0105: 同じ保存先を使うプロセスがある間は、索引に触れない。
#[tokio::test]
async fn the_access_index_is_not_touched_while_the_denylist_is_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let _held = new_state(dir.path(), "http://127.0.0.1:1");
    let other = tempfile::tempdir().unwrap();
    std::fs::hard_link(
        dir.path().join("denylist.redb"),
        other.path().join("denylist.redb"),
    )
    .unwrap();
    break_access_index(other.path(), "broken");
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", "http://127.0.0.1:1".to_string())],
        ..Default::default()
    };
    assert!(AppState::try_new(config, other.path()).is_err());
    assert_eq!(
        std::fs::read(other.path().join("index.redb")).unwrap(),
        b"broken"
    );
    assert!(!other.path().join("index.redb.broken").exists());
}

/// REQ-0100: 消せない印の知らせは、最初の 1 回だけ出す。
#[tokio::test]
async fn a_marker_that_cannot_be_removed_is_logged_once() {
    let capture = captured_log();
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("marker-once-c", "marker-once-l");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("1.27", &img)]).await;
    std::fs::write(blob_file(dir.path(), &img.manifest_digest), b"damaged").unwrap();
    let state = restart(dir.path(), &server.uri()).await;
    let marker = blob_file(dir.path(), &img.manifest_digest).with_extension("damaged");
    std::fs::remove_file(&marker).unwrap();
    std::fs::create_dir(&marker).unwrap();
    for _ in 0..3 {
        state.run_repair_once().await;
    }
    let log = String::from_utf8_lossy(&capture.0.lock().unwrap()).into_owned();
    let count = log
        .lines()
        .filter(|line| line.contains(&img.manifest_digest))
        .filter(|line| line.contains("取り直しの印を消せませんでした"))
        .count();
    assert_eq!(count, 1);
}

/// REQ-0098: タグの記録を読めない間も、退避は保存領域の上限を守り、タグの再検証状態が
/// 指すマニフェストは残す。回収は見送り、他のタグと共有する層を消さない。
#[tokio::test]
async fn unreadable_tag_index_neither_stops_eviction_nor_loses_shared_layers() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (first, second) = (image("c1", "shared"), image("c2", "shared"));
    publish(&server, REPO, "a", &first).await;
    publish(&server, REPO, "b", &second).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("a", &first), ("b", &second)]).await;
    break_tag_index(dir.path(), "docker.io");

    let state = Arc::new(
        AppState::new(
            RoutingConfig {
                upstreams: vec![Upstream::new("docker.io", server.uri())],
                probe_timeout: Duration::from_secs(5),
                ..Default::default()
            },
            dir.path(),
        )
        .with_storage_capacity(1),
    );
    state.layout().run_maintenance_once().await.unwrap();
    let kept = [&first.manifest_digest, &second.manifest_digest]
        .iter()
        .all(|digest| blob_file(dir.path(), digest).exists());
    assert!(kept, "再検証状態が指すマニフェストが退避された");
    let evicted = [&first.layer_digest, &first.config_digest]
        .iter()
        .any(|digest| !blob_file(dir.path(), digest).exists());
    assert!(evicted, "上限が効いていない");
}

/// REQ-0098: タグの記録を作り直した後は、置き換えられたタグの回収が、残るタグと
/// 共有する層を消さない。
#[tokio::test]
async fn rebuilt_tag_index_protects_shared_layers_from_collection() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (first, second) = (image("c1", "shared"), image("c2", "shared"));
    let third = image("c3", "l3");
    publish(&server, REPO, "a", &first).await;
    publish(&server, REPO, "b", &second).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("a", &first), ("b", &second)]).await;
    break_tag_index(dir.path(), "docker.io");

    let state = restart(dir.path(), &server.uri()).await;
    publish(&server, REPO, "c", &third).await;
    cache_image(&build_router_shared(state.clone()), REPO, "c", &third).await;
    state
        .layout()
        .put_tag("docker.io", REPO, "a", &third.manifest_digest)
        .await
        .unwrap();
    state.layout().collect_pending_garbage().await.unwrap();
    assert!(!blob_file(dir.path(), &first.manifest_digest).exists());
    assert!(blob_file(dir.path(), &second.layer_digest).exists());
}

/// REQ-0099: 壊れたマニフェストは起動時に捨て、上流から取り直す。取り直すまで
/// 内容は返さず、他の拒否は効いたままになる。
#[tokio::test]
async fn damaged_manifest_is_discarded_and_fetched_again() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("1.27", &img)]).await;
    let file = blob_file(dir.path(), &img.manifest_digest);
    std::fs::write(&file, b"damaged").unwrap();

    let state = restart(dir.path(), &server.uri()).await;
    assert!(!file.exists(), "壊れた内容が残っている");
    let report = state.run_repair_once().await;
    assert_eq!(report.fetched, vec![img.manifest_digest.clone()]);
    assert_eq!(std::fs::read(&file).unwrap(), img.manifest);
    // 修復の後は、何も残らない（取り直しを繰り返さない）。
    let report = state.run_repair_once().await;
    assert!(report.fetched.is_empty() && report.waiting == 0);
}

/// REQ-0099: 取り直した記録を書き出せない間は印を残して次の巡回を予約し、書き出せて
/// から消す。
#[tokio::test]
async fn a_marker_is_kept_until_the_refetched_record_is_written() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("1.27", &img)]).await;
    std::fs::write(blob_file(dir.path(), &img.manifest_digest), b"damaged").unwrap();

    let state = restart(dir.path(), &server.uri()).await;
    state.layout().access_index().fail_flush_for_test(true);
    // 取り直しの直後と、手元で読めることを確かめるだけの次の巡回の両方。
    for _ in 0..2 {
        let report = state.run_repair_once().await;
        assert!(report.waiting > 0, "{report:?}");
        assert_eq!(damage_markers(dir.path()), 1);
    }

    state.layout().access_index().fail_flush_for_test(false);
    let report = state.run_repair_once().await;
    assert_eq!(report.waiting, 0, "{report:?}");
    assert_eq!(damage_markers(dir.path()), 0);
}

/// REQ-0099: 取り直せた後に印だけを消せない時は、次の巡回を予約し、回収は見送らない。
#[tokio::test]
async fn a_leftover_marker_of_refetched_content_neither_stops_collection_nor_is_forgotten() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("1.27", &img)]).await;
    std::fs::write(blob_file(dir.path(), &img.manifest_digest), b"damaged").unwrap();

    let state = restart(dir.path(), &server.uri()).await;
    // ディレクトリはファイルとして消せない。
    let marker = blob_file(dir.path(), &img.manifest_digest).with_extension("damaged");
    std::fs::remove_file(&marker).unwrap();
    std::fs::create_dir(&marker).unwrap();
    let report = state.run_repair_once().await;
    assert_eq!(report.fetched, vec![img.manifest_digest.clone()]);
    assert!(report.waiting > 0, "{report:?}");
    let orphan = store_orphan(&state).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(!blob_file(dir.path(), &orphan).exists());

    std::fs::remove_dir(&marker).unwrap();
    std::fs::write(&marker, b"").unwrap();
    let report = state.run_repair_once().await;
    assert_eq!(report.waiting, 0, "{report:?}");
    assert_eq!(damage_markers(dir.path()), 0);
}

/// REQ-0099: 起動時に上流へ届かなくても起動を続け、裏の再試行で、再起動せずに直る。
#[tokio::test]
async fn repair_is_retried_in_the_background_until_the_upstream_returns() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("1.27", &img)]).await;
    let file = blob_file(dir.path(), &img.manifest_digest);
    std::fs::write(&file, b"damaged").unwrap();
    fail_manifest(&server, REPO, &img.manifest_digest, 2).await;

    let state = restart(dir.path(), &server.uri()).await;
    let (sender, mut reports) = tokio::sync::mpsc::unbounded_channel();
    let worker = state.spawn_repair(
        oci_cache::server::RepairSchedule {
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(4),
        },
        Some(sender),
    );
    let mut failed = 0;
    loop {
        let report = tokio::time::timeout(Duration::from_secs(30), reports.recv())
            .await
            .expect("修復の巡回が止まった")
            .unwrap();
        if !report.fetched.is_empty() {
            break;
        }
        assert_eq!(report.waiting, 1);
        failed += 1;
    }
    assert_eq!(failed, 2);
    assert_eq!(std::fs::read(&file).unwrap(), img.manifest);
    worker.abort();
}

const HOUR: Duration = Duration::from_secs(60 * 60);

/// `reference` の取得が `status` になる上流にする。
async fn answer_manifest(server: &MockServer, repository: &str, reference: &str, status: u16) {
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/manifests/{reference}")))
        .respond_with(ResponseTemplate::new(status))
        .with_priority(1)
        .mount(server)
        .await;
}

/// 1 時間ごとの再試行を `times` 回分進める。
async fn hourly_passes(state: &Arc<AppState>, times: usize) {
    for _ in 0..times {
        state.advance_repair_clock_for_test(HOUR);
        state.run_repair_once().await;
    }
}

/// REQ-0099: 上流に無い内容は断念せず、間隔を空けて問い合わせ続ける。タグの記録は、
/// 404 が 3 回以上・2 時間以上続いた時だけ消す。戻ってくれば直る。
#[tokio::test]
async fn content_missing_upstream_is_retried_and_its_record_removed_only_when_persistent() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    let dir = damaged_cache(&server, &img).await;
    answer_manifest(&server, REPO, &img.manifest_digest, 404).await;
    let asked = || manifest_gets(&server, REPO, &img.manifest_digest);

    let state = restart(dir.path(), &server.uri()).await;
    let report = state.run_repair_once().await;
    assert_eq!(report.unavailable, vec![img.manifest_digest.clone()]);
    assert_eq!(report.waiting, 0);
    assert!(report.next_retry.is_some_and(|wait| wait <= HOUR));
    // 次の時刻までは問い合わせない。
    state.run_repair_once().await;
    assert_eq!(asked().await, 1);
    hourly_passes(&state, 1).await;
    assert_eq!(asked().await, 2);
    assert!(index_json(dir.path()).contains(&img.manifest_digest));
    hourly_passes(&state, 1).await;
    assert!(!index_json(dir.path()).contains(&img.manifest_digest));
    // 記録を消した後も試し続ける。
    hourly_passes(&state, 1).await;
    assert_eq!(asked().await, 4);

    server.reset().await;
    register_anonymous_v2(&server).await;
    publish(&server, REPO, "1.27", &img).await;
    state.advance_repair_clock_for_test(HOUR);
    assert_eq!(
        state.run_repair_once().await.fetched,
        vec![img.manifest_digest.clone()]
    );
}

/// REQ-0099: 起動し直すと、404 の回数は数え直す。
#[tokio::test]
async fn a_restart_counts_the_missing_answers_again() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    let dir = damaged_cache(&server, &img).await;
    answer_manifest(&server, REPO, &img.manifest_digest, 404).await;
    for _ in 0..2 {
        let state = restart(dir.path(), &server.uri()).await;
        state.run_repair_once().await;
        hourly_passes(&state, 1).await;
        assert!(index_json(dir.path()).contains(&img.manifest_digest));
    }
}

/// REQ-0099: 短い間に何度 404 が返っても、2 時間に満たなければタグの記録は消さない。
#[tokio::test]
async fn many_missing_answers_in_a_short_time_do_not_remove_the_record() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    let dir = damaged_cache(&server, &img).await;
    answer_manifest(&server, REPO, &img.manifest_digest, 404).await;
    let state = restart(dir.path(), &server.uri()).await;
    let (sender, mut reports) = tokio::sync::mpsc::unbounded_channel();
    let worker = state.spawn_repair(
        oci_cache::server::RepairSchedule {
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(1),
        },
        Some(sender),
    );
    let mut answered = 0;
    while answered < 5 {
        let report = tokio::time::timeout(Duration::from_secs(30), reports.recv())
            .await
            .expect("修復の巡回が止まった")
            .unwrap();
        answered += report.unavailable.len();
    }
    worker.abort();
    assert!(index_json(dir.path()).contains(&img.manifest_digest));
}

/// REQ-0099: 2 時間以上離れていても、404 が 3 回に満たなければタグの記録は消さない。
#[tokio::test]
async fn two_missing_answers_far_apart_do_not_remove_the_record() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    let dir = damaged_cache(&server, &img).await;
    answer_manifest(&server, REPO, &img.manifest_digest, 404).await;
    let state = restart(dir.path(), &server.uri()).await;
    state.run_repair_once().await;
    state.advance_repair_clock_for_test(3 * HOUR);
    state.run_repair_once().await;
    assert!(index_json(dir.path()).contains(&img.manifest_digest));
    hourly_passes(&state, 1).await;
    assert!(!index_json(dir.path()).contains(&img.manifest_digest));
}

/// REQ-0099: 匿名では取得できないという答えや、トークンの失敗がどれだけ続いても、
/// タグの記録は消さない。
#[tokio::test]
async fn denials_and_token_failures_never_remove_the_tag_record() {
    for (token_status, manifest_status) in [(200, 401), (200, 403), (503, 200), (403, 200)] {
        let server = MockServer::start().await;
        register_bearer(&server).await;
        let img = image("c1", "l1");
        let dir = damaged_cache(&server, &img).await;
        if token_status != 200 {
            Mock::given(method("GET"))
                .and(path("/token"))
                .respond_with(ResponseTemplate::new(token_status))
                .with_priority(1)
                .mount(&server)
                .await;
        }
        if manifest_status != 200 {
            answer_manifest(&server, REPO, &img.manifest_digest, manifest_status).await;
        }
        let state = restart(dir.path(), &server.uri()).await;
        state.run_repair_once().await;
        hourly_passes(&state, 4).await;
        assert!(
            index_json(dir.path()).contains(&img.manifest_digest),
            "{token_status} {manifest_status}"
        );
    }
}

/// REQ-0099: 本文が認可の拒否を示す 404 が続いても、タグの記録は消さない。
#[tokio::test]
async fn a_404_that_names_a_denial_never_removes_the_tag_record() {
    for code in ["DENIED", "UNAUTHORIZED"] {
        let server = MockServer::start().await;
        register_anonymous_v2(&server).await;
        let img = image("c1", "l1");
        let dir = damaged_cache(&server, &img).await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v2/{REPO}/manifests/{}",
                img.manifest_digest
            )))
            .respond_with(ResponseTemplate::new(404).set_body_string(format!(
                r#"{{"errors":[{{"code":"{code}","message":"x"}}]}}"#
            )))
            .with_priority(1)
            .mount(&server)
            .await;
        let state = restart(dir.path(), &server.uri()).await;
        state.run_repair_once().await;
        hourly_passes(&state, 4).await;
        assert!(
            index_json(dir.path()).contains(&img.manifest_digest),
            "{code}"
        );
    }
}

/// マニフェストの要求に、404 のヘッダを返してから少し待って認可の拒否の本文を返す
/// 上流と、その要求の回数。
async fn slow_denial_upstream() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("http://{}", listener.local_addr().unwrap());
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let count = Arc::clone(&count);
            tokio::spawn(async move {
                let mut buffer = [0; 4096];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
                let denied = request.contains("/manifests/");
                let (status, body) = if denied {
                    (404, r#"{"errors":[{"code":"DENIED","message":"x"}]}"#)
                } else {
                    (200, "{}")
                };
                let head = format!(
                    "HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                if denied {
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(1300)).await;
                }
                let _ = socket.write_all(body.as_bytes()).await;
            });
        }
    });
    (uri, asked)
}

/// REQ-0099: 認可の拒否を示す本文が、ヘッダより 1 秒以上遅れて届いても読み、タグの
/// 記録を消さない。
#[tokio::test]
async fn a_late_denial_body_keeps_the_tag_record() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    let dir = damaged_cache(&server, &img).await;
    let (upstream, asked) = slow_denial_upstream().await;
    let state = restart(dir.path(), &upstream).await;
    state.run_repair_once().await;
    hourly_passes(&state, 3).await;
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 4);
    assert!(index_json(dir.path()).contains(&img.manifest_digest));
}

/// REQ-0099: 拒否しているタグの記録は、404 が続いても消さない。
#[tokio::test]
async fn a_denied_tag_keeps_its_record() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    let dir = damaged_cache(&server, &img).await;
    DenyIndex::open(dir.path().join("denylist.redb"))
        .unwrap()
        .add(DenyKind::Tag, &format!("{REPO}:1.27"), "")
        .unwrap();
    answer_manifest(&server, REPO, &img.manifest_digest, 404).await;
    let state = restart(dir.path(), &server.uri()).await;
    state.run_repair_once().await;
    hourly_passes(&state, 4).await;
    assert!(index_json(dir.path()).contains(&img.manifest_digest));
}

/// REQ-0099 / REQ-0025: 取得できない状態が続くマニフェストの記録が残っていても、
/// 回収は進む。続いたと分かるまでは見送る。
#[tokio::test]
async fn collection_resumes_once_a_missing_manifest_is_confirmed() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (gone, old, new) = (image("c1", "l1"), image("c2", "l2"), image("c3", "l3"));
    publish(&server, REPO, "gone", &gone).await;
    publish(&server, REPO, "moving", &old).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("gone", &gone), ("moving", &old)]).await;
    std::fs::remove_file(blob_file(dir.path(), &gone.manifest_digest)).unwrap();
    answer_manifest(&server, REPO, &gone.manifest_digest, 401).await;
    publish(&server, REPO, "new", &new).await;

    let state = restart(dir.path(), &server.uri()).await;
    cache_image(&build_router_shared(state.clone()), REPO, "new", &new).await;
    state
        .layout()
        .put_tag("docker.io", REPO, "moving", &new.manifest_digest)
        .await
        .unwrap();
    state.run_repair_once().await;
    state.layout().collect_pending_garbage().await.unwrap();
    assert!(blob_file(dir.path(), &old.manifest_digest).exists());
    hourly_passes(&state, 2).await;
    state.layout().collect_pending_garbage().await.unwrap();
    assert!(!blob_file(dir.path(), &old.layer_digest).exists());
    assert!(blob_file(dir.path(), &new.layer_digest).exists());
    assert!(index_json(dir.path()).contains(&gone.manifest_digest));
}

/// 読み取りの失敗を、`on` の間だけ `name` を含むパスに起こす保存領域で、起動の順を
/// 済ませる。
async fn restart_with_fault(
    root: &std::path::Path,
    upstream_uri: &str,
    name: &str,
    on: Arc<std::sync::atomic::AtomicBool>,
) -> Arc<AppState> {
    let name = name.to_string();
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", upstream_uri.to_string())],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let state = Arc::new(
        AppState::new(config, root).with_read_fault_for_test(Arc::new(
            move |path: &std::path::Path| {
                (on.load(std::sync::atomic::Ordering::SeqCst)
                    && path.to_string_lossy().ends_with(&name))
                // Linux の EIO。
                .then(|| std::io::Error::from_raw_os_error(5))
            },
        )),
    );
    state.repair_storage().await;
    state.backfill_manifest_records().await.unwrap();
    state.derive_denials().await.unwrap();
    state
}

fn switch(on: bool) -> Arc<std::sync::atomic::AtomicBool> {
    Arc::new(std::sync::atomic::AtomicBool::new(on))
}

/// REQ-0099: 装置の誤りで読めないだけの内容は消さず、照合できる取り直しに成功して
/// から置き換える。
#[tokio::test]
async fn an_unreadable_manifest_is_kept_until_a_verified_refetch_replaces_it() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    let dir = damaged_cache(&server, &img).await;
    let file = blob_file(dir.path(), &img.manifest_digest);
    let hex = img.manifest_digest.strip_prefix("sha256:").unwrap();
    fail_manifest(&server, REPO, &img.manifest_digest, 1).await;

    let state = restart_with_fault(dir.path(), &server.uri(), hex, switch(true)).await;
    assert_eq!(
        std::fs::read(&file).unwrap(),
        b"damaged",
        "消してはならない"
    );
    assert_eq!(state.run_repair_once().await.waiting, 1);
    assert_eq!(std::fs::read(&file).unwrap(), b"damaged");
    assert_eq!(
        state.run_repair_once().await.fetched,
        vec![img.manifest_digest.clone()]
    );
    assert_eq!(std::fs::read(&file).unwrap(), img.manifest);
}

/// REQ-0099: 後で読めるようになり、内容が一致すれば、問い合わせずに対象から外す。
/// 上流に無くても、実体がある間はタグの記録を消さない。
#[tokio::test]
async fn a_manifest_that_becomes_readable_is_dropped_from_the_repair_list() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("1.27", &img)]).await;
    answer_manifest(&server, REPO, &img.manifest_digest, 404).await;
    let hex = img.manifest_digest.strip_prefix("sha256:").unwrap();
    let fault = switch(true);
    let state = restart_with_fault(dir.path(), &server.uri(), hex, fault.clone()).await;
    state.run_repair_once().await;
    hourly_passes(&state, 3).await;
    assert!(index_json(dir.path()).contains(&img.manifest_digest));

    fault.store(false, std::sync::atomic::Ordering::SeqCst);
    let asked = manifest_gets(&server, REPO, &img.manifest_digest).await;
    state.advance_repair_clock_for_test(HOUR);
    assert_eq!(
        state.run_repair_once().await.fetched,
        vec![img.manifest_digest.clone()]
    );
    assert_eq!(
        manifest_gets(&server, REPO, &img.manifest_digest).await,
        asked
    );
}

/// REQ-0099: 1 回だけの読み違いでは捨てない（読み直して一致すれば残す）。
#[tokio::test]
async fn a_single_bad_read_does_not_discard_a_healthy_manifest() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("1.27", &img)]).await;
    let file = blob_file(dir.path(), &img.manifest_digest);
    let reads = std::sync::atomic::AtomicUsize::new(0);
    let (target, content) = (file.clone(), img.manifest.clone());
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", server.uri())],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    // 1 回目の読み取りの直前だけ違う内容にして、2 回目の前に戻す。
    let state = AppState::new(config, dir.path()).with_read_fault_for_test(Arc::new(
        move |path: &std::path::Path| {
            if path == target {
                match reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                    0 => std::fs::write(path, b"misread").unwrap(),
                    1 => std::fs::write(path, &content).unwrap(),
                    _ => {}
                }
            }
            None
        },
    ));
    state.repair_storage().await;
    assert_eq!(std::fs::read(&file).unwrap(), img.manifest);
}

/// REQ-0098: 読み取りに失敗するタグの記録は退避も作り直しもせず、裏で読み直す。
/// 読めるようになれば、再起動せずに起動時の検査をやり直す。
#[tokio::test]
async fn a_tag_index_that_cannot_be_read_is_kept_and_read_again() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    let dir = damaged_cache(&server, &img).await;
    // 再検証状態が無くても、記録を読めるようになれば見つかることを確かめる。
    std::fs::remove_file(dir.path().join("index.redb")).unwrap();
    let before = index_json(dir.path());
    let fault = switch(true);
    let state = restart_with_fault(dir.path(), &server.uri(), "index.json", fault.clone()).await;
    let report = state.run_repair_once().await;
    assert_eq!(report.waiting, 1);
    assert!(report.fetched.is_empty());
    assert_eq!(index_json(dir.path()), before);
    assert!(!dir
        .path()
        .join("upstreams/docker.io/index.json.broken")
        .exists());

    fault.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        state.run_repair_once().await.fetched,
        vec![img.manifest_digest.clone()]
    );
}

/// REQ-0098: 作り直しに失敗しても起動を続け、起動し直さずに後でやり直す。
#[tokio::test]
async fn a_failed_rebuild_is_retried_in_the_background() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("1.27", &img)]).await;
    break_tag_index(dir.path(), "docker.io");
    // 退避先が空でないディレクトリだと、退避できない（管理者でも同じ）。
    let broken = dir.path().join("upstreams/docker.io/index.json.broken");
    std::fs::create_dir_all(broken.join("occupied")).unwrap();

    let state = restart(dir.path(), &server.uri()).await;
    assert_eq!(state.run_repair_once().await.waiting, 1);
    std::fs::remove_dir_all(&broken).unwrap();
    assert_eq!(state.run_repair_once().await.waiting, 0);
    assert!(index_json(dir.path()).contains(&img.manifest_digest));
}

/// REQ-0102: 一覧は、最後の巡回か登録で分かった分を返し、そのたびに内容を読み直さ
/// ない。巡回で数え直す。
#[tokio::test]
async fn the_denylist_reports_pending_counts_without_reading_the_manifests() {
    let server = MockServer::start().await;
    let (amd64, arm64) = partly_cached_index(&server).await;
    publish_child(&server, &arm64).await;
    let dir = tempfile::tempdir().unwrap();
    let state = new_state(dir.path(), &server.uri());
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state.clone(), TOKEN);
    assert_eq!(
        get_status(&client, &tag_uri(REPO, "multi")).await,
        StatusCode::OK
    );
    assert_eq!(deny_repository(&admin, REPO, true).await.0, StatusCode::OK);
    std::fs::remove_file(blob_file(dir.path(), &amd64.manifest_digest)).unwrap();
    for entry in denylist(&admin).await {
        assert!(entry.get("pending_manifests").is_none(), "{entry}");
    }
    assert_eq!(
        state.run_repair_once().await.fetched,
        vec![amd64.manifest_digest.clone()]
    );
}

/// REQ-0099 / REQ-0101: config と層を指定しない拒否の登録でも、指すマニフェストが
/// 無ければ、すぐに取り直しを始める。
#[tokio::test]
async fn registering_without_layers_still_wakes_the_repair_for_a_missing_root() {
    for kind in ["tag", "repository"] {
        let server = MockServer::start().await;
        register_anonymous_v2(&server).await;
        let img = image("c1", "l1");
        publish(&server, REPO, "1.27", &img).await;
        let dir = tempfile::tempdir().unwrap();
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        cache_image(&client, REPO, "1.27", &img).await;
        std::fs::remove_file(blob_file(dir.path(), &img.manifest_digest)).unwrap();
        let (sender, mut reports) = tokio::sync::mpsc::unbounded_channel();
        let worker = state.spawn_repair(oci_cache::server::RepairSchedule::default(), Some(sender));
        reports.recv().await.unwrap();

        if kind == "tag" {
            deny_tag(&admin, &format!("{REPO}:1.27"), false).await;
        } else {
            deny_repository(&admin, REPO, false).await;
        }
        let report = tokio::time::timeout(Duration::from_secs(20), reports.recv())
            .await
            .expect("取り直しが始まらない")
            .unwrap();
        assert_eq!(report.fetched, vec![img.manifest_digest.clone()], "{kind}");
        worker.abort();
    }
}

/// REQ-0100: 取り直したことと、上流から取得できないことを、対象の分かるログに出す。
/// 取得できないことは、状態が変わった時にだけ出す。
#[tokio::test]
async fn refetching_and_being_unavailable_are_logged() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let (back, gone) = (image("log-c1", "l1"), image("log-c2", "l2"));
    publish(&server, REPO, "back", &back).await;
    publish(&server, REPO, "gone", &gone).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("back", &back), ("gone", &gone)]).await;
    for img in [&back, &gone] {
        std::fs::write(blob_file(dir.path(), &img.manifest_digest), b"damaged").unwrap();
    }
    answer_manifest(&server, REPO, &gone.manifest_digest, 404).await;
    let log = captured_log();
    let state = restart(dir.path(), &server.uri()).await;
    state.run_repair_once().await;
    hourly_passes(&state, 3).await;

    let text = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
    let lines = |digest: &str, message: &str| {
        text.lines()
            .filter(|line| line.contains(digest) && line.contains(message))
            .count()
    };
    assert_eq!(
        lines(&back.manifest_digest, "上流から取り直して修復しました"),
        1
    );
    assert_eq!(lines(&gone.manifest_digest, "上流から取得できないため"), 1);
    assert_eq!(lines(&gone.manifest_digest, "タグの記録を消しました"), 1);
}

/// REQ-0099: ダイジェストが一致するのに解析できない内容は、上流が同じものを返すので、
/// 捨てず、取り直しも繰り返さない。
#[tokio::test]
async fn unparsable_content_matching_its_digest_is_not_refetched() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let body = b"not json".to_vec();
    register_manifest(&server, REPO, "1.27", &body).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        assert_eq!(
            get_status(&client, &tag_uri(REPO, "1.27")).await,
            StatusCode::OK
        );
        state.flush_pending().await.unwrap();
    }
    for _ in 0..2 {
        let state = restart(dir.path(), &server.uri()).await;
        let report = state.run_repair_once().await;
        assert!(report.fetched.is_empty() && report.unavailable.is_empty() && report.waiting == 0);
        assert!(blob_file(dir.path(), &digest_of(&body)).exists());
    }
    assert_eq!(manifest_gets(&server, REPO, &digest_of(&body)).await, 0);
}

/// REQ-0088: 1 つの上流のタグの記録が読めなくても、他の上流の分は記録する。
#[tokio::test]
async fn backfill_continues_past_a_broken_tag_index() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("1.27", &img)]).await;
    std::fs::remove_file(dir.path().join("index.redb")).unwrap();
    break_tag_index(dir.path(), "ghcr.io");

    let state = new_state(dir.path(), &server.uri());
    assert_eq!(state.backfill_manifest_records().await.unwrap(), 1);
}

/// REQ-0101: 名前だけが保存されたタグの拒否（登録の途中で停止した状態）は、
/// 配信を始める前に導出する。上流は問わない。
#[tokio::test]
async fn startup_completes_tag_denials_interrupted_during_registration() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("1.27", &img)]).await;
    DenyIndex::open(dir.path().join("denylist.redb"))
        .unwrap()
        .add(DenyKind::Tag, &format!("{REPO}:1.27"), "")
        .unwrap();

    let state = restart(dir.path(), &server.uri()).await;
    let client = build_router_shared(state);
    assert_eq!(
        get_status(&client, &alias_manifest(&img.manifest_digest)).await,
        StatusCode::FORBIDDEN
    );
}

/// 2 つの子を持つインデックス `multi` を取得し、片方（amd64）だけを保存させた状態。
/// もう片方の config と層は、別の名前 `ALIAS` から取得できる。
async fn partly_cached_index(server: &MockServer) -> (Image, Image) {
    register_anonymous_v2(server).await;
    let (amd64, arm64) = (image("c-a", "l-a"), image("c-b", "l-b"));
    let index = image_index(&[&amd64, &arm64]);
    register_manifest(server, REPO, "multi", &index).await;
    register_manifest(server, REPO, &amd64.manifest_digest, &amd64.manifest).await;
    register_blob(server, ALIAS, &arm64.config_digest, &arm64.config).await;
    register_blob(server, ALIAS, &arm64.layer_digest, &arm64.layer).await;
    (amd64, arm64)
}

/// 子を取得できるようにする（`fail_manifest` より後に呼んでも、500 が先に効く）。
async fn publish_child(server: &MockServer, child: &Image) {
    register_manifest(server, REPO, &child.manifest_digest, &child.manifest).await;
}

async fn assert_child_denied(client: &axum::Router, child: &Image) {
    for uri in [
        alias_manifest(&child.manifest_digest),
        tag_uri(REPO, &child.manifest_digest),
        alias_blob(&child.config_digest),
        alias_blob(&child.layer_digest),
    ] {
        assert_eq!(
            get_status(client, &uri).await,
            StatusCode::FORBIDDEN,
            "{uri}"
        );
    }
}

/// REQ-0102: config と層も止める拒否は、保存していない子のマニフェストを上流から
/// 取得して、その config と層も拒否する。取得した内容は配信しない。
#[tokio::test]
async fn denial_with_layers_covers_children_that_are_not_cached() {
    for kind in ["repository", "tag"] {
        let server = MockServer::start().await;
        let (_, arm64) = partly_cached_index(&server).await;
        publish_child(&server, &arm64).await;
        let apps = build_apps(&server.uri());
        assert_eq!(
            get_status(&apps.client, &tag_uri(REPO, "multi")).await,
            StatusCode::OK
        );

        let (status, body) = if kind == "tag" {
            deny_tag(&apps.admin, &format!("{REPO}:multi"), true).await
        } else {
            deny_repository(&apps.admin, REPO, true).await
        };
        assert_eq!(status, StatusCode::OK, "{kind}: {body}");
        assert_child_denied(&apps.client, &arm64).await;
        for entry in denylist(&apps.admin).await {
            assert!(entry.get("pending_manifests").is_none(), "{entry}");
        }
    }
}

/// REQ-0102: 子を取得できない間は、登録済みだが成功ではないと応答し、一覧に示す。
/// 再起動を挟んでも、後で取得できれば止まる。
#[tokio::test]
async fn pending_children_are_reported_and_completed_later() {
    let server = MockServer::start().await;
    let (_, arm64) = partly_cached_index(&server).await;
    fail_manifest(&server, REPO, &arm64.manifest_digest, 2).await;
    publish_child(&server, &arm64).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        assert_eq!(
            get_status(&client, &tag_uri(REPO, "multi")).await,
            StatusCode::OK
        );
        let (status, body) = deny_repository(&admin, REPO, true).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["registered"], true, "{body}");
        let listed = denylist(&admin).await;
        let entry = listed.iter().find(|e| e["kind"] == "repository").unwrap();
        assert_eq!(
            entry["pending_manifests"],
            serde_json::json!([arm64.manifest_digest])
        );
        // 子のマニフェストは、取得できていない間も拒否している。
        assert_eq!(
            get_status(&client, &alias_manifest(&arm64.manifest_digest)).await,
            StatusCode::FORBIDDEN
        );
        state.flush_pending().await.unwrap();
    }

    let state = restart(dir.path(), &server.uri()).await;
    assert_eq!(state.run_repair_once().await.waiting, 1);
    assert_eq!(
        state.run_repair_once().await.fetched,
        vec![arm64.manifest_digest.clone()]
    );
    let client = build_router_shared(state.clone());
    assert_child_denied(&client, &arm64).await;
    let admin = build_admin_router(state, TOKEN);
    for entry in denylist(&admin).await {
        assert!(entry.get("pending_manifests").is_none(), "{entry}");
    }
}

/// REQ-0102: 上流に無い子は一覧に残し、繰り返し問い合わせない。登録し直すと、
/// もう一度試す。
#[tokio::test]
async fn children_gone_upstream_stay_listed_without_hammering() {
    let server = MockServer::start().await;
    let (_, arm64) = partly_cached_index(&server).await;
    let apps = build_apps(&server.uri());
    assert_eq!(
        get_status(&apps.client, &tag_uri(REPO, "multi")).await,
        StatusCode::OK
    );
    let (status, body) = deny_tag(&apps.admin, &format!("{REPO}:multi"), true).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["registered"], true, "{body}");
    let asked = manifest_gets(&server, REPO, &arm64.manifest_digest).await;
    assert!(asked > 0);
    let listed = denylist(&apps.admin).await;
    assert!(listed
        .iter()
        .any(|e| e["pending_manifests"] == serde_json::json!([arm64.manifest_digest])));

    publish_child(&server, &arm64).await;
    let (status, body) = deny_tag(&apps.admin, &format!("{REPO}:multi"), true).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_child_denied(&apps.client, &arm64).await;
}

/// REQ-0102: 上流が応答しなくても、登録の応答は待ち続けない。
#[tokio::test]
async fn registration_does_not_wait_for_a_slow_upstream() {
    // 本番の上限。
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        new_state(dir.path(), "http://127.0.0.1:1").registration_wait(),
        Duration::from_secs(5)
    );
    let server = MockServer::start().await;
    let (_, arm64) = partly_cached_index(&server).await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/v2/{REPO}/manifests/{}",
            arm64.manifest_digest
        )))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(600)))
        .with_priority(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(
        AppState::new(
            RoutingConfig {
                upstreams: vec![Upstream::new("docker.io", server.uri())],
                probe_timeout: Duration::from_secs(5),
                ..Default::default()
            },
            dir.path(),
        )
        .with_registration_wait_for_test(Duration::from_millis(50)),
    );
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state.clone(), TOKEN);
    assert_eq!(
        get_status(&client, &tag_uri(REPO, "multi")).await,
        StatusCode::OK
    );
    let (status, body) =
        tokio::time::timeout(Duration::from_secs(20), deny_repository(&admin, REPO, true))
            .await
            .expect("登録が上流の応答を待ち続けた");
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["registered"], true, "{body}");
    assert_eq!(
        get_status(&client, &alias_manifest(&arm64.manifest_digest)).await,
        StatusCode::FORBIDDEN
    );

    // 上流が答えないと分かった後の登録は、待たずに返る。
    state.set_registration_wait_for_test(Duration::from_secs(600));
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(20),
        deny_tag(&admin, &format!("{REPO}:multi"), true),
    )
    .await
    .expect("2 件目の登録が上流の応答を待った");
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
}

/// REQ-0103: 1 つの上流のタグの記録が読めなくても、タグの拒否は登録する。
#[tokio::test]
async fn tag_denial_is_registered_when_a_tag_index_is_broken() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let apps = build_apps(&server.uri());
    cache_image(&apps.client, REPO, "1.27", &img).await;
    break_tag_index(apps._dir.path(), "ghcr.io");

    for tag in ["1.27", "unknown"] {
        let (status, body) = deny_tag(&apps.admin, &format!("{REPO}:{tag}"), false).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["registered"], true, "{body}");
        assert!(
            body["error"].as_str().unwrap().contains("ghcr.io"),
            "{body}"
        );
        assert_eq!(
            get_status(&apps.client, &tag_uri(REPO, tag)).await,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        get_status(&apps.client, &alias_manifest(&img.manifest_digest)).await,
        StatusCode::FORBIDDEN
    );
}

/// REQ-0101 / REQ-0093: 壊れた索引と壊れたマニフェストの両方があっても、拒否した
/// 内容は、修復の前も途中も後も返さない。複数の上流の分を含む。
#[tokio::test]
async fn denied_content_stays_denied_through_every_repair_step() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        cache_image(&client, REPO, "1.27", &img).await;
        assert_eq!(deny_repository(&admin, REPO, true).await.0, StatusCode::OK);
        state.flush_pending().await.unwrap();
    }
    std::fs::write(blob_file(dir.path(), &img.manifest_digest), b"damaged").unwrap();
    break_tag_index(dir.path(), "docker.io");
    break_tag_index(dir.path(), "ghcr.io");
    let uris = [
        tag_uri(REPO, "1.27"),
        alias_manifest(&img.manifest_digest),
        alias_blob(&img.config_digest),
        alias_blob(&img.layer_digest),
    ];

    let state = restart(dir.path(), &server.uri()).await;
    let client = build_router_shared(state.clone());
    for step in 0..2 {
        for uri in &uris {
            assert_eq!(
                get_status(&client, uri).await,
                StatusCode::FORBIDDEN,
                "{step}: {uri}"
            );
        }
        if step == 0 {
            state.run_repair_once().await;
            assert!(blob_file(dir.path(), &img.manifest_digest).exists());
        }
    }
}

/// REQ-0099: 取り直しが失敗し続けるものがあっても、同じ上流の他の取り直しは進む。
#[tokio::test]
async fn a_failing_repair_does_not_block_the_others() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let mut images = [image("c1", "l1"), image("c2", "l2"), image("c3", "l3")];
    // 取り直しはダイジェストの順に始まるので、先になる 2 件（同時に取る数）を
    // 失敗させ続ける。
    images.sort_by(|a, b| a.manifest_digest.cmp(&b.manifest_digest));
    let [first, second, last] = &images;
    let tags = [("a", first), ("b", second), ("c", last)];
    for (tag, img) in tags {
        publish(&server, REPO, tag, img).await;
    }
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &tags).await;
    for (_, img) in tags {
        std::fs::write(blob_file(dir.path(), &img.manifest_digest), b"damaged").unwrap();
    }
    for img in [first, second] {
        fail_manifest(&server, REPO, &img.manifest_digest, u64::MAX).await;
    }

    let state = restart(dir.path(), &server.uri()).await;
    let mut fetched = Vec::new();
    for _ in 0..3 {
        fetched.extend(state.run_repair_once().await.fetched);
    }
    assert_eq!(fetched, vec![last.manifest_digest.clone()]);
}

/// REQ-0099 / REQ-0092: 空きが下限を割っている間は取り直さず、後で再試行する。
#[tokio::test]
async fn repair_waits_while_free_space_is_below_the_floor() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("1.27", &img)]).await;
    std::fs::write(blob_file(dir.path(), &img.manifest_digest), b"damaged").unwrap();

    let state = Arc::new(
        AppState::new(
            RoutingConfig {
                upstreams: vec![Upstream::new("docker.io", server.uri())],
                probe_timeout: Duration::from_secs(5),
                ..Default::default()
            },
            dir.path(),
        )
        .with_free_space_provider_for_test(Arc::new(|_| Ok(0))),
    );
    state.repair_storage().await;
    let report = state.run_repair_once().await;
    assert_eq!(report.waiting, 1);
    assert_eq!(manifest_gets(&server, REPO, &img.manifest_digest).await, 0);
}

/// Bearer 認証の上流にする。`/token` は匿名のトークンを返し、マニフェストの匿名の
/// 確認（`HEAD`）は通る。
async fn register_bearer(server: &MockServer) {
    let challenge = format!("Bearer realm=\"{}/token\",service=\"test\"", server.uri());
    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(
            ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
        )
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"token": "opaque"})),
        )
        .mount(server)
        .await;
    Mock::given(method("HEAD"))
        .respond_with(ResponseTemplate::new(200))
        .mount(server)
        .await;
}

/// マニフェストを壊した保存領域を用意する。
async fn damaged_cache(server: &MockServer, img: &Image) -> TempDir {
    publish(server, REPO, "1.27", img).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), server, &[("1.27", img)]).await;
    std::fs::write(blob_file(dir.path(), &img.manifest_digest), b"damaged").unwrap();
    dir
}

/// REQ-0099: トークンの取得の失敗は、対象についての答えではない。後で再試行し、
/// タグの記録は消さない。
#[tokio::test]
async fn a_failing_token_endpoint_is_retried_not_given_up() {
    for status in [429, 503, 200] {
        let server = MockServer::start().await;
        register_bearer(&server).await;
        let img = image("c1", "l1");
        let dir = damaged_cache(&server, &img).await;
        Mock::given(method("GET"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(status).set_body_string("unavailable"))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;

        let state = restart(dir.path(), &server.uri()).await;
        assert_eq!(state.run_repair_once().await.waiting, 1, "{status}");
        assert!(index_json(dir.path()).contains(&img.manifest_digest));
        assert_eq!(
            state.run_repair_once().await.fetched,
            vec![img.manifest_digest.clone()],
            "{status}"
        );
    }
}

/// REQ-0099: 上流が 1 回「無い」「取得できない」と答えても断念せず、タグの記録も
/// 消さない。
#[tokio::test]
async fn one_negative_answer_neither_gives_up_nor_removes_the_tag_record() {
    for status in [404, 401, 403] {
        let server = MockServer::start().await;
        register_anonymous_v2(&server).await;
        let img = image("c1", "l1");
        let dir = damaged_cache(&server, &img).await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v2/{REPO}/manifests/{}",
                img.manifest_digest
            )))
            .respond_with(ResponseTemplate::new(status))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;

        let state = restart(dir.path(), &server.uri()).await;
        state.run_repair_once().await;
        assert!(
            index_json(dir.path()).contains(&img.manifest_digest),
            "{status}"
        );
    }
}

/// REQ-0098: `mediaType` の無い `index.json` は正しい OCI Image Index なので、壊れている
/// とみなさない。
#[tokio::test]
async fn a_tag_index_without_a_media_type_is_accepted() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("1.27", &img)]).await;
    let path = dir.path().join("upstreams/docker.io/index.json");
    let mut index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    index.as_object_mut().unwrap().remove("mediaType");
    std::fs::write(&path, serde_json::to_vec(&index).unwrap()).unwrap();

    restart(dir.path(), &server.uri()).await;
    assert!(!dir
        .path()
        .join("upstreams/docker.io/index.json.broken")
        .exists());
}

/// REQ-0098: 作り直しで、内容の有無を確かめられないタグは落とさない。
#[tokio::test]
async fn rebuild_keeps_tags_whose_content_cannot_be_checked() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("1.27", &img)]).await;
    // 自分自身を指すリンクは、有無の確認が失敗する（管理者でも同じ）。
    let file = blob_file(dir.path(), &img.manifest_digest);
    std::fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink(&file, &file).unwrap();
    break_tag_index(dir.path(), "docker.io");

    restart(dir.path(), &server.uri()).await;
    assert!(index_json(dir.path()).contains(&img.manifest_digest));
}

/// REQ-0102: 子を取得できても拒否に加え終えるまでは、成功と応答せず、一覧に示す。
#[tokio::test]
async fn a_fetched_child_that_is_not_yet_denied_is_still_pending() {
    for kind in ["repository", "tag"] {
        let server = MockServer::start().await;
        let (_, arm64) = partly_cached_index(&server).await;
        publish_child(&server, &arm64).await;
        let dir = tempfile::tempdir().unwrap();
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        assert_eq!(
            get_status(&client, &tag_uri(REPO, "multi")).await,
            StatusCode::OK
        );
        state.fail_denial_extend_for_test(true);
        let (status, body) = if kind == "tag" {
            deny_tag(&admin, &format!("{REPO}:multi"), true).await
        } else {
            deny_repository(&admin, REPO, true).await
        };
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{kind}: {body}");
        assert_eq!(body["registered"], true, "{kind}: {body}");
        let listed = denylist(&admin).await;
        let arm64_listed = serde_json::json!(arm64.manifest_digest);
        assert!(
            listed.iter().any(|entry| entry["pending_manifests"]
                .as_array()
                .is_some_and(|pending| pending.contains(&arm64_listed))),
            "{kind}: {listed:?}"
        );

        state.fail_denial_extend_for_test(false);
        state.run_repair_once().await;
        assert_child_denied(&client, &arm64).await;
        for entry in denylist(&admin).await {
            assert!(entry.get("pending_manifests").is_none(), "{entry}");
        }
    }
}

/// REQ-0099 / REQ-0102: 同じダイジェストを指す取得元はすべて試す。1 つが「無い」と
/// 答えても、別の取得元から取り直す。
#[tokio::test]
async fn every_source_of_a_shared_digest_is_tried() {
    for serving in [REPO, ALIAS] {
        let server = MockServer::start().await;
        register_anonymous_v2(&server).await;
        let child = image("c1", "l1");
        let index = image_index(&[&child]);
        for repository in [REPO, ALIAS] {
            register_manifest(&server, repository, "multi", &index).await;
        }
        let dir = tempfile::tempdir().unwrap();
        {
            let state = new_state(dir.path(), &server.uri());
            let client = build_router_shared(state.clone());
            let admin = build_admin_router(state.clone(), TOKEN);
            for repository in [REPO, ALIAS] {
                assert_eq!(
                    get_status(&client, &tag_uri(repository, "multi")).await,
                    StatusCode::OK
                );
            }
            for repository in [REPO, ALIAS] {
                deny_repository(&admin, repository, true).await;
            }
            state.flush_pending().await.unwrap();
        }
        register_manifest(&server, serving, &child.manifest_digest, &child.manifest).await;
        let state = restart(dir.path(), &server.uri()).await;
        assert_eq!(
            state.run_repair_once().await.fetched,
            vec![child.manifest_digest.clone()],
            "{serving}"
        );
    }
}

/// REQ-0099: ダイジェストで拒否している子が壊れていても、親のタグの取得元から取り直す。
#[tokio::test]
async fn a_damaged_child_denied_by_digest_is_refetched_through_its_parent() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let child = image("c1", "l1");
    register_manifest(&server, REPO, "multi", &image_index(&[&child])).await;
    register_manifest(&server, REPO, &child.manifest_digest, &child.manifest).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        for uri in [
            tag_uri(REPO, "multi"),
            tag_uri(REPO, &child.manifest_digest),
        ] {
            assert_eq!(get_status(&client, &uri).await, StatusCode::OK);
        }
        assert_eq!(
            deny(&admin, "digest", &child.manifest_digest).await,
            StatusCode::OK
        );
        state.flush_pending().await.unwrap();
    }
    std::fs::write(blob_file(dir.path(), &child.manifest_digest), b"damaged").unwrap();
    let state = restart(dir.path(), &server.uri()).await;
    assert_eq!(
        state.run_repair_once().await.fetched,
        vec![child.manifest_digest.clone()]
    );
}

/// REQ-0099: 親を取り直したら、そこから辿れる保存済みの子も確かめる。
#[tokio::test]
async fn children_of_a_restored_parent_are_checked_too() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let child = image("c1", "l1");
    let index = image_index(&[&child]);
    register_manifest(&server, REPO, "multi", &index).await;
    register_manifest(&server, REPO, &digest_of(&index), &index).await;
    register_manifest(&server, REPO, &child.manifest_digest, &child.manifest).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        for uri in [
            tag_uri(REPO, "multi"),
            tag_uri(REPO, &child.manifest_digest),
        ] {
            assert_eq!(get_status(&client, &uri).await, StatusCode::OK);
        }
        state.flush_pending().await.unwrap();
    }
    for digest in [&digest_of(&index), &child.manifest_digest] {
        std::fs::write(blob_file(dir.path(), digest), b"damaged").unwrap();
    }
    let state = restart(dir.path(), &server.uri()).await;
    state.run_repair_once().await;
    state.run_repair_once().await;
    assert_eq!(
        std::fs::read(blob_file(dir.path(), &child.manifest_digest)).unwrap(),
        child.manifest
    );
}

/// REQ-0099: 同じ子を指す複数の根がある時、子の取得元には全ての根の分が入る。
#[tokio::test]
async fn a_child_shared_by_several_roots_keeps_every_source() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let child = image("c1", "l1");
    let other = image("c2", "l2");
    let indexes = [image_index(&[&child]), image_index(&[&child, &other])];
    register_manifest(&server, REPO, "a", &indexes[0]).await;
    register_manifest(&server, ALIAS, "b", &indexes[1]).await;
    let dir = tempfile::tempdir().unwrap();
    let state = new_state(dir.path(), &server.uri());
    let client = build_router_shared(state.clone());
    for uri in [tag_uri(REPO, "a"), tag_uri(ALIAS, "b")] {
        assert_eq!(get_status(&client, &uri).await, StatusCode::OK);
    }
    let (recorded, _) = state.layout().recorded_roots().await;
    let walk = state
        .layout()
        .walk_detail(recorded.into_iter().map(|(_, root)| root).collect())
        .await;
    let mut repositories: Vec<&str> = walk.missing_children[&child.manifest_digest]
        .iter()
        .map(|source| source.repository.as_str())
        .collect();
    repositories.sort_unstable();
    repositories.dedup();
    let mut expected = [REPO, ALIAS];
    expected.sort_unstable();
    assert_eq!(repositories, expected);
}

/// REQ-0099: タグの記録を消せなかった時は、後でもう一度消す。
#[tokio::test]
async fn removing_a_tag_record_is_retried_after_a_failure() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    let dir = damaged_cache(&server, &img).await;
    answer_manifest(&server, REPO, &img.manifest_digest, 404).await;
    let fault = switch(false);
    let state = restart_with_fault(dir.path(), &server.uri(), "index.json", fault.clone()).await;
    state.run_repair_once().await;
    hourly_passes(&state, 1).await;
    fault.store(true, std::sync::atomic::Ordering::SeqCst);
    hourly_passes(&state, 1).await;
    assert!(index_json(dir.path()).contains(&img.manifest_digest));
    fault.store(false, std::sync::atomic::Ordering::SeqCst);
    hourly_passes(&state, 1).await;
    assert!(!index_json(dir.path()).contains(&img.manifest_digest));
}

/// 起動し直して、`dir` の保存領域で状態を組み立てる前に `adjust` を適用する。
async fn restart_with(
    root: &std::path::Path,
    upstream_uri: &str,
    adjust: impl FnOnce(AppState) -> AppState,
) -> Arc<AppState> {
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", upstream_uri.to_string())],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let state = Arc::new(adjust(AppState::new(config, root)));
    state.repair_storage().await;
    state.backfill_manifest_records().await.unwrap();
    state.derive_denials().await.unwrap();
    state
}

/// 修復の節目 `point` で `action` を 1 度だけ行う。
fn once_at<F>(state: &Arc<AppState>, point: &'static str, action: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let action = std::sync::Mutex::new(Some(action));
    state.set_repair_hook_for_test(Arc::new(move |reached| {
        let action = (reached == point)
            .then(|| action.lock().unwrap().take())
            .flatten();
        Box::pin(async move {
            if let Some(action) = action {
                action.await;
            }
        })
    }));
}

fn damage_markers(root: &std::path::Path) -> usize {
    std::fs::read_dir(root.join("blobs/sha256"))
        .unwrap()
        .filter(|entry| {
            entry
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".damaged")
        })
        .count()
}

/// REQ-0099: 壊れた子のマニフェストを捨てた後、取り直す前に停止しても、次の起動で
/// 取り直す。
#[tokio::test]
async fn a_discarded_child_is_refetched_after_an_interrupted_repair() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let child = image("c1", "l1");
    register_manifest(&server, REPO, "multi", &image_index(&[&child])).await;
    register_manifest(&server, REPO, &child.manifest_digest, &child.manifest).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        for uri in [
            tag_uri(REPO, "multi"),
            tag_uri(REPO, &child.manifest_digest),
        ] {
            assert_eq!(get_status(&client, &uri).await, StatusCode::OK);
        }
        state.flush_pending().await.unwrap();
    }
    std::fs::write(blob_file(dir.path(), &child.manifest_digest), b"damaged").unwrap();
    restart(dir.path(), &server.uri())
        .await
        .flush_pending()
        .await
        .unwrap();
    assert!(!blob_file(dir.path(), &child.manifest_digest).exists());

    let state = restart(dir.path(), &server.uri()).await;
    assert_eq!(
        state.run_repair_once().await.fetched,
        vec![child.manifest_digest.clone()]
    );
    assert_eq!(damage_markers(dir.path()), 0);
}

/// REQ-0099: 内容を捨てられなくても、取り直して置き換える。
#[tokio::test]
async fn a_damaged_manifest_that_cannot_be_removed_is_still_refetched() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    let dir = damaged_cache(&server, &img).await;
    let hex = img
        .manifest_digest
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    let state = restart_with(dir.path(), &server.uri(), |state| {
        state.with_remove_fault_for_test(Arc::new(move |path: &std::path::Path| {
            path.ends_with(&hex)
                .then(|| std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        }))
    })
    .await;
    assert_eq!(
        state.run_repair_once().await.fetched,
        vec![img.manifest_digest.clone()]
    );
    assert_eq!(
        std::fs::read(blob_file(dir.path(), &img.manifest_digest)).unwrap(),
        img.manifest
    );
}

/// REQ-0104 / REQ-0101: 巡回が内容を読んでから書くまでの間に、拒否を解除して、移った
/// タグで登録し直すと、古い内容は新しい登録に加えない。
#[tokio::test]
async fn a_pass_does_not_add_old_content_to_a_new_registration() {
    for kind in ["tag", "repository"] {
        let server = MockServer::start().await;
        register_anonymous_v2(&server).await;
        let (old, new) = (image("c-old", "l-old"), image("c-new", "l-new"));
        publish(&server, REPO, "1.27", &old).await;
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(moving_tag_state(dir.path(), &server.uri()));
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        cache_image(&client, REPO, "1.27", &old).await;
        let value = if kind == "tag" {
            format!("{REPO}:1.27")
        } else {
            REPO.to_string()
        };
        if kind == "tag" {
            deny_tag(&admin, &value, false).await;
        } else {
            deny_repository(&admin, &value, false).await;
        }

        server.reset().await;
        register_anonymous_v2(&server).await;
        publish(&server, REPO, "1.27", &new).await;
        {
            let (client, admin, value) = (client.clone(), admin.clone(), value.clone());
            once_at(&state, "derive", async move {
                assert_eq!(lift(&admin, kind, &value).await.0, StatusCode::NO_CONTENT);
                assert_eq!(
                    resolve_tag(&client, REPO, "docker.io", false).await,
                    StatusCode::OK
                );
                if kind == "tag" {
                    deny_tag(&admin, &value, false).await;
                } else {
                    deny_repository(&admin, &value, false).await;
                }
            });
        }
        state.run_repair_once().await;

        assert_denied(&client, &alias_manifest(&old.manifest_digest), false).await;
        assert_denied(&client, &alias_manifest(&new.manifest_digest), true).await;
    }
}

/// REQ-0102: 取得した子の config・層を拒否に加えたと確かめられない間は、子を読めない
/// ことがあっても、成功と応答しない。
#[tokio::test]
async fn a_child_that_cannot_be_read_again_is_not_counted_as_denied() {
    // 奇数回目と偶数回目のどちらの読み取りが失敗しても、同じ結果になる。
    for failing in [0, 1] {
        let server = MockServer::start().await;
        register_anonymous_v2(&server).await;
        let child = image("c1", "l1");
        register_manifest(&server, REPO, "multi", &image_index(&[&child])).await;
        register_manifest(&server, REPO, &child.manifest_digest, &child.manifest).await;
        let dir = tempfile::tempdir().unwrap();
        let hex = child
            .manifest_digest
            .strip_prefix("sha256:")
            .unwrap()
            .to_string();
        let reads = std::sync::atomic::AtomicUsize::new(0);
        let state = restart_with(dir.path(), &server.uri(), |state| {
            state.with_read_fault_for_test(Arc::new(move |path: &std::path::Path| {
                // 保存された後、1 回おきに読めない。
                (path.ends_with(&hex)
                    && path.exists()
                    && reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) % 2 == failing)
                    .then(|| std::io::Error::from_raw_os_error(5))
            }))
        })
        .await;
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        assert_eq!(
            get_status(&client, &tag_uri(REPO, "multi")).await,
            StatusCode::OK
        );
        state.fail_denial_extend_for_test(true);
        let (status, body) = deny_tag(&admin, &format!("{REPO}:multi"), true).await;
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{failing}: {body}"
        );
        assert_eq!(body["registered"], true, "{body}");
    }
}

/// REQ-0102: 取得した子を解析できず、config・層が分からない時は、成功と応答しない。
#[tokio::test]
async fn a_fetched_child_that_cannot_be_parsed_stays_pending() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let child = b"not a manifest".to_vec();
    let index = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": digest_of(&child),
            "size": child.len(),
        }],
    }))
    .unwrap();
    register_manifest(&server, REPO, "multi", &index).await;
    register_manifest(&server, REPO, &digest_of(&child), &child).await;
    let apps = build_apps(&server.uri());
    assert_eq!(
        get_status(&apps.client, &tag_uri(REPO, "multi")).await,
        StatusCode::OK
    );
    let (status, body) = deny_repository(&apps.admin, REPO, true).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["registered"], true, "{body}");
    assert!(denylist(&apps.admin)
        .await
        .iter()
        .any(|entry| entry["pending_manifests"] == serde_json::json!([digest_of(&child)])));
}

/// REQ-0101 / REQ-0102: 保存内容を読めず導出し切れない拒否は、一覧に未完了として
/// 出し、起動し直さなくても、読めるようになれば加える。
#[tokio::test]
async fn a_denial_blocked_by_unreadable_content_is_pending_and_retried() {
    for layers in [false, true] {
        let server = MockServer::start().await;
        register_anonymous_v2(&server).await;
        let img = image("c1", "l1");
        publish(&server, REPO, "1.27", &img).await;
        let dir = tempfile::tempdir().unwrap();
        let hex = img
            .manifest_digest
            .strip_prefix("sha256:")
            .unwrap()
            .to_string();
        let fault = switch(false);
        let on = fault.clone();
        let state = restart_with(dir.path(), &server.uri(), |state| {
            state.with_read_fault_for_test(Arc::new(move |path: &std::path::Path| {
                (on.load(std::sync::atomic::Ordering::SeqCst) && path.ends_with(&hex))
                    .then(|| std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            }))
        })
        .await;
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        cache_image(&client, REPO, "1.27", &img).await;
        fault.store(true, std::sync::atomic::Ordering::SeqCst);
        let (status, body) = deny_tag(&admin, &format!("{REPO}:1.27"), layers).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        let pending = serde_json::json!([img.manifest_digest]);
        assert!(denylist(&admin)
            .await
            .iter()
            .any(|entry| entry["pending_manifests"] == pending));
        assert_eq!(state.run_repair_once().await.waiting, 1);

        fault.store(false, std::sync::atomic::Ordering::SeqCst);
        state.run_repair_once().await;
        assert_denied(&client, &alias_blob(&img.layer_digest), layers).await;
        for entry in denylist(&admin).await {
            assert!(entry.get("pending_manifests").is_none(), "{entry}");
        }
    }
}

/// REQ-0099 / REQ-0102: 拒否の書き込みに失敗しても、他の取り直しは続ける。
#[tokio::test]
async fn a_failing_denial_write_does_not_stop_other_repairs() {
    let server = MockServer::start().await;
    let (_, arm64) = partly_cached_index(&server).await;
    publish_child(&server, &arm64).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    let state = new_state(dir.path(), &server.uri());
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state.clone(), TOKEN);
    assert_eq!(
        get_status(&client, &tag_uri(REPO, "multi")).await,
        StatusCode::OK
    );
    cache_image(&client, REPO, "1.27", &img).await;
    state.fail_denial_extend_for_test(true);
    deny_tag(&admin, &format!("{REPO}:multi"), true).await;

    std::fs::write(blob_file(dir.path(), &img.manifest_digest), b"damaged").unwrap();
    state.repair_storage().await;
    let report = state.run_repair_once().await;
    assert_eq!(report.fetched, vec![img.manifest_digest.clone()]);
    assert!(report.waiting > 0);
}

/// REQ-0099: 同じ上流の 1 つのリポジトリが失敗し続けても、次の巡回で別のリポジトリ
/// から取り直す。
#[tokio::test]
async fn a_failing_repository_does_not_hide_another_on_the_same_upstream() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let child = image("c1", "l1");
    let index = image_index(&[&child]);
    for repository in [REPO, ALIAS] {
        register_manifest(&server, repository, "multi", &index).await;
    }
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        for repository in [REPO, ALIAS] {
            assert_eq!(
                get_status(&client, &tag_uri(repository, "multi")).await,
                StatusCode::OK
            );
        }
        for repository in [REPO, ALIAS] {
            deny_repository(&admin, repository, true).await;
        }
        state.flush_pending().await.unwrap();
    }
    // 取得元は名前の順に試すので、先になる `library/alias` を失敗させる。
    fail_manifest(&server, ALIAS, &child.manifest_digest, u64::MAX).await;
    register_manifest(&server, REPO, &child.manifest_digest, &child.manifest).await;
    let state = restart(dir.path(), &server.uri()).await;
    assert_eq!(state.run_repair_once().await.waiting, 1);
    assert_eq!(
        state.run_repair_once().await.fetched,
        vec![child.manifest_digest.clone()]
    );
}

/// REQ-0099: 404 の間に一時的な失敗が挟まったら、回数と時刻を数え直す。
#[tokio::test]
async fn a_passing_failure_restarts_the_count_of_missing_answers() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    let dir = damaged_cache(&server, &img).await;
    let target = format!("/v2/{REPO}/manifests/{}", img.manifest_digest);
    for (priority, status, times) in [(1, 404, 2), (2, 500, 1), (3, 404, u64::MAX)] {
        Mock::given(method("GET"))
            .and(path(target.clone()))
            .respond_with(ResponseTemplate::new(status))
            .up_to_n_times(times)
            .with_priority(priority)
            .mount(&server)
            .await;
    }
    let state = restart(dir.path(), &server.uri()).await;
    state.run_repair_once().await;
    hourly_passes(&state, 3).await;
    assert!(index_json(dir.path()).contains(&img.manifest_digest));
    hourly_passes(&state, 2).await;
    assert!(!index_json(dir.path()).contains(&img.manifest_digest));
}

/// REQ-0099: 消す直前に内容が保存されたタグの記録は、消さない。
#[tokio::test]
async fn a_record_whose_content_was_just_stored_is_not_removed() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    let dir = damaged_cache(&server, &img).await;
    answer_manifest(&server, REPO, &img.manifest_digest, 404).await;
    let state = restart(dir.path(), &server.uri()).await;
    let file = blob_file(dir.path(), &img.manifest_digest);
    let content = img.manifest.clone();
    once_at(&state, "forget", async move {
        std::fs::write(file, content).unwrap();
    });
    state.run_repair_once().await;
    hourly_passes(&state, 2).await;
    assert!(index_json(dir.path()).contains(&img.manifest_digest));
}

/// REQ-0099: 実体が無いことを確かめた後、記録を消し終える前に内容が保存されても、
/// タグの記録は残る。
#[tokio::test]
async fn a_record_whose_content_arrives_during_removal_is_put_back() {
    let img = image("c1", "l1");
    let dir = tempfile::tempdir().unwrap();
    let layout = oci_cache::storage::Layout::new(dir.path(), Some(u64::MAX)).unwrap();
    layout
        .put_tag("docker.io", REPO, "1.27", &img.manifest_digest)
        .await
        .unwrap();
    let source = oci_cache::storage::ManifestSource {
        upstream: "docker.io".to_string(),
        repository: REPO.to_string(),
        tag: "1.27".to_string(),
    };
    let file = blob_file(dir.path(), &img.manifest_digest);
    // `denied` は、実体の有無を確かめた後、記録を消す前に呼ばれる。
    let removed = layout
        .forget_tag_if(&source, &img.manifest_digest, || {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, &img.manifest).unwrap();
            false
        })
        .await
        .unwrap();
    assert!(!removed);
    assert!(index_json(dir.path()).contains(&img.manifest_digest));
}

/// REQ-0099: 消す直前に拒否されたタグの記録は、消さない。
#[tokio::test]
async fn a_record_denied_just_before_removal_is_kept() {
    for kind in ["tag", "repository"] {
        let server = MockServer::start().await;
        register_anonymous_v2(&server).await;
        let img = image("c1", "l1");
        let dir = damaged_cache(&server, &img).await;
        answer_manifest(&server, REPO, &img.manifest_digest, 404).await;
        let state = restart(dir.path(), &server.uri()).await;
        let admin = build_admin_router(state.clone(), TOKEN);
        once_at(&state, "forget", async move {
            if kind == "tag" {
                deny_tag(&admin, &format!("{REPO}:1.27"), false).await;
            } else {
                deny_repository(&admin, REPO, false).await;
            }
        });
        state.run_repair_once().await;
        hourly_passes(&state, 2).await;
        assert!(
            index_json(dir.path()).contains(&img.manifest_digest),
            "{kind}"
        );
    }
}

/// REQ-0100: 作り直しに失敗し続けても、同じ知らせを繰り返さない。
#[tokio::test]
async fn a_rebuild_that_keeps_failing_is_logged_once() {
    const UPSTREAM: &str = "rebuild-log.example";
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let upstream = dir.path().join("upstreams").join(UPSTREAM);
    std::fs::create_dir_all(upstream.join("index.json.broken/occupied")).unwrap();
    std::fs::write(upstream.join("index.json"), b"{broken").unwrap();
    let log = captured_log();
    let state = restart(dir.path(), &server.uri()).await;
    for _ in 0..3 {
        assert_eq!(state.run_repair_once().await.waiting, 1);
    }
    let text = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
    for message in [
        "タグの記録が壊れています",
        "タグの記録を作り直せませんでした",
    ] {
        let lines = text
            .lines()
            .filter(|line| line.contains(UPSTREAM) && line.contains(message))
            .count();
        assert_eq!(lines, 1, "{message}");
    }
}

/// REQ-0101: 拒否への追加を書けない間は、その拒否の対象から辿れるマニフェストを
/// 取り直して保存しない（共有の保存先へ入れると、別の名前で返る）。
#[tokio::test]
async fn a_child_of_an_uncommitted_denial_is_not_stored_by_the_repair() {
    // 未保存の子と、起動時の検査で捨てた子の両方。
    for damaged in [false, true] {
        let server = MockServer::start().await;
        let (amd64, arm64) = partly_cached_index(&server).await;
        publish_child(&server, &arm64).await;
        let index = image_index(&[&amd64, &arm64]);
        let dir = tempfile::tempdir().unwrap();
        let hex = digest_of(&index).replace("sha256:", "");
        let fault = switch(false);
        let on = fault.clone();
        let state = restart_with(dir.path(), &server.uri(), |state| {
            state.with_read_fault_for_test(Arc::new(move |path: &std::path::Path| {
                (on.load(std::sync::atomic::Ordering::SeqCst) && path.ends_with(&hex))
                    .then(|| std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            }))
        })
        .await;
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        let mut cached = vec!["multi", amd64.manifest_digest.as_str()];
        if damaged {
            cached.push(&arm64.manifest_digest);
        }
        for reference in cached {
            let status = get_status(&client, &tag_uri(REPO, reference)).await;
            assert_eq!(status, StatusCode::OK, "{reference}");
        }
        // 親を読めない間に登録するので、子はまだ拒否に入らない。
        fault.store(true, std::sync::atomic::Ordering::SeqCst);
        deny_tag(&admin, &format!("{REPO}:multi"), true).await;
        state.fail_denial_extend_for_test(true);
        fault.store(false, std::sync::atomic::Ordering::SeqCst);
        let file = blob_file(dir.path(), &arm64.manifest_digest);
        if damaged {
            std::fs::write(&file, b"damaged").unwrap();
            state.repair_storage().await;
        }

        for _ in 0..2 {
            let report = state.run_repair_once().await;
            assert!(report.waiting > 0, "{damaged}");
            assert!(!file.exists(), "{damaged}");
        }
        assert_ne!(
            get_status(&client, &alias_manifest(&arm64.manifest_digest)).await,
            StatusCode::OK
        );

        state.fail_denial_extend_for_test(false);
        assert_eq!(
            state.run_repair_once().await.fetched,
            vec![arm64.manifest_digest.clone()],
            "{damaged}"
        );
        assert_child_denied(&client, &arm64).await;
    }
}

/// 子だけが参照する層を持つマルチアーキのイメージを保存して閉じ、子を壊す。
async fn damaged_child_cache(server: &MockServer) -> (TempDir, Image) {
    register_anonymous_v2(server).await;
    let child = image("c1", "l1");
    publish(server, REPO, "child", &child).await;
    register_manifest(server, REPO, "multi", &image_index(&[&child])).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        for uri in [
            tag_uri(REPO, "multi"),
            tag_uri(REPO, &child.manifest_digest),
            format!("/v2/{REPO}/blobs/{}?ns=docker.io", child.config_digest),
            format!("/v2/{REPO}/blobs/{}?ns=docker.io", child.layer_digest),
        ] {
            assert_eq!(get_status(&client, &uri).await, StatusCode::OK, "{uri}");
        }
        state.flush_pending().await.unwrap();
    }
    std::fs::write(blob_file(dir.path(), &child.manifest_digest), b"damaged").unwrap();
    (dir, child)
}

/// REQ-0099: 捨てた子のマニフェストを取り直せていない間は、その層を回収しない。
/// 取り直せないと確かめられた後は、回収を続ける。
#[tokio::test]
async fn collection_waits_for_a_discarded_child_to_be_refetched() {
    let server = MockServer::start().await;
    let (dir, child) = damaged_child_cache(&server).await;
    fail_manifest(&server, REPO, &child.manifest_digest, u64::MAX).await;
    let state = restart(dir.path(), &server.uri()).await;
    let layer = blob_file(dir.path(), &child.layer_digest);
    state.layout().collect_garbage().await.unwrap();
    assert!(layer.exists(), "取り直す前");
    state.run_repair_once().await;
    state.layout().collect_garbage().await.unwrap();
    assert!(layer.exists(), "一時的な失敗");

    server.reset().await;
    register_anonymous_v2(&server).await;
    answer_manifest(&server, REPO, &child.manifest_digest, 404).await;
    hourly_passes(&state, 2).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(layer.exists(), "確かめる前");
    hourly_passes(&state, 1).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(!layer.exists(), "確かめた後");
}

/// REQ-0099: 取り直せる上流が分からない子のために、回収を止め続けない。
#[tokio::test]
async fn collection_is_not_postponed_forever_without_a_source() {
    let server = MockServer::start().await;
    let (dir, child) = damaged_child_cache(&server).await;
    // タグの記録がある上流を、設定から外して起動する。
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("ghcr.io", server.uri())],
        ..Default::default()
    };
    let state = Arc::new(AppState::new(config, dir.path()));
    state.repair_storage().await;
    let layer = blob_file(dir.path(), &child.layer_digest);
    state.run_repair_once().await;
    hourly_passes(&state, 1).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(layer.exists());
    hourly_passes(&state, 1).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(!layer.exists());
}

/// REQ-0101: タグの記録を読めない間は、拒否を未完了として一覧に出し続ける。
#[tokio::test]
async fn a_denial_with_an_unreadable_tag_record_stays_visible() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    let state = new_state(dir.path(), &server.uri());
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state.clone(), TOKEN);
    cache_image(&client, REPO, "1.27", &img).await;
    let broken = dir.path().join("upstreams/ghcr.io");
    std::fs::create_dir_all(&broken).unwrap();
    std::fs::write(broken.join("index.json"), b"{broken").unwrap();

    let (status, body) = deny_tag(&admin, &format!("{REPO}:1.27"), false).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let flagged = |entries: Vec<serde_json::Value>| {
        entries
            .iter()
            .filter(|entry| entry["unreadable_tag_records"] == true)
            .count()
    };
    assert_eq!(flagged(denylist(&admin).await), 1);
    assert!(state.run_repair_once().await.waiting > 0);
    assert_eq!(flagged(denylist(&admin).await), 1);

    std::fs::remove_dir_all(&broken).unwrap();
    // 別の拒否の登録は、他の拒否を導出し直さないので、表示を消さない。
    deny_repository(&admin, ALIAS, false).await;
    assert!(flagged(denylist(&admin).await) > 0);
    // 読めるようになっても、導出を加え終えるまでは表示を消さない。
    let during = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let (admin, during) = (admin.clone(), during.clone());
        once_at(&state, "derive", async move {
            let listed = denylist(&admin).await;
            *during.lock().unwrap() = listed;
        });
    }
    state.run_repair_once().await;
    assert!(flagged(during.lock().unwrap().clone()) > 0);
    assert_eq!(flagged(denylist(&admin).await), 0);
}

/// REQ-0098: 使えない記録の数が同じでも、読めるようになった上流があれば検査を
/// やり直す。
#[tokio::test]
async fn a_recovered_tag_index_is_checked_even_if_another_becomes_unreadable() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    let other = image("c2", "l2");
    {
        let layout = oci_cache::storage::Layout::new(dir.path(), Some(u64::MAX)).unwrap();
        for (upstream, digest) in [
            ("docker.io", &img.manifest_digest),
            ("ghcr.io", &other.manifest_digest),
        ] {
            layout
                .put_tag(upstream, REPO, "1.27", digest)
                .await
                .unwrap();
        }
    }
    let kept = blob_file(dir.path(), &other.manifest_digest);
    std::fs::create_dir_all(kept.parent().unwrap()).unwrap();
    std::fs::write(&kept, &other.manifest).unwrap();
    let file = blob_file(dir.path(), &img.manifest_digest);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, b"damaged").unwrap();

    let first = switch(true);
    let second = switch(false);
    let (a, b) = (first.clone(), second.clone());
    let state = restart_with(dir.path(), &server.uri(), |state| {
        state.with_read_fault_for_test(Arc::new(move |path: &std::path::Path| {
            let on = |switch: &std::sync::atomic::AtomicBool, name: &str| {
                switch.load(std::sync::atomic::Ordering::SeqCst) && path.ends_with(name)
            };
            (on(&a, "docker.io/index.json") || on(&b, "ghcr.io/index.json"))
                .then(|| std::io::Error::from_raw_os_error(5))
        }))
    })
    .await;
    // docker.io の記録だけが指すので、起動時には確かめられない。
    first.store(false, std::sync::atomic::Ordering::SeqCst);
    second.store(true, std::sync::atomic::Ordering::SeqCst);
    state.run_repair_once().await;
    assert_eq!(std::fs::read(&file).unwrap(), img.manifest);
}

/// `damaged_child_cache` の子を起動時の検査で捨てて、取り直しを待たせた状態。子の
/// 取得元は `REPO:multi` と、拒否しない `ALIAS:copy` の 2 つ。2 つ目は、親の読み取り
/// を失敗させる切り替え。
async fn waiting_child(
    server: &MockServer,
) -> (
    TempDir,
    Image,
    Arc<AppState>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    let (dir, child) = damaged_child_cache(server).await;
    let parent = digest_of(&image_index(&[&child]));
    oci_cache::storage::Layout::new(dir.path(), Some(u64::MAX))
        .unwrap()
        .put_tag("docker.io", ALIAS, "copy", &parent)
        .await
        .unwrap();
    let hex = parent.replace("sha256:", "");
    let fault = switch(false);
    let on = fault.clone();
    let state = restart_with(dir.path(), &server.uri(), |state| {
        state.with_read_fault_for_test(Arc::new(move |path: &std::path::Path| {
            (on.load(std::sync::atomic::Ordering::SeqCst) && path.ends_with(&hex))
                .then(|| std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        }))
    })
    .await;
    (dir, child, state, fault)
}

/// REQ-0101: 捨てた子の親を辿れない間に、取得元のリポジトリ参照かタグを拒否した
/// 場合は、子のダイジェストを拒否に加えるまで取り直さない。
#[tokio::test]
async fn a_waiting_child_of_a_denied_source_is_not_stored_until_it_is_denied() {
    for parent in ["unreadable", "evicted", "moved and collected"] {
        for (kind, value) in [("repository", "nginx"), ("tag", "nginx:multi")] {
            let server = MockServer::start().await;
            let (dir, child, state, fault) = waiting_child(&server).await;
            let admin = build_admin_router(state.clone(), TOKEN);
            let client = build_router_shared(state.clone());
            let index = digest_of(&image_index(&[&child]));
            if parent == "unreadable" {
                fault.store(true, std::sync::atomic::Ordering::SeqCst);
            } else {
                std::fs::remove_file(blob_file(dir.path(), &index)).unwrap();
            }
            if parent == "moved and collected" {
                let other = image("c2", "l2");
                for (repository, tag) in [(REPO, "multi"), (ALIAS, "copy")] {
                    state
                        .layout()
                        .put_tag("docker.io", repository, tag, &other.manifest_digest)
                        .await
                        .unwrap();
                }
            }
            let (status, body) = if kind == "tag" {
                deny_tag(&admin, value, true).await
            } else {
                deny_repository(&admin, value, true).await
            };
            let case = format!("{parent}/{kind}: {status} {body}");
            assert_eq!(body["registered"], true, "{case}");

            let file = blob_file(dir.path(), &child.manifest_digest);
            let asked = manifest_gets(&server, REPO, &child.manifest_digest).await;
            for _ in 0..2 {
                assert!(state.run_repair_once().await.waiting > 0, "{case}");
                assert!(!file.exists(), "{case}");
            }
            // 保存しないものは、上流へも問い合わせない。
            assert_eq!(
                manifest_gets(&server, REPO, &child.manifest_digest).await,
                asked,
                "{case}"
            );
            assert_ne!(
                get_status(&client, &alias_manifest(&child.manifest_digest)).await,
                StatusCode::OK,
                "{case}"
            );

            // 解除するか、ダイジェストを直接登録すれば取り直す。
            if kind == "tag" {
                assert_eq!(
                    deny(&admin, "digest", &child.manifest_digest).await,
                    StatusCode::OK,
                    "{case}"
                );
            } else {
                assert_eq!(
                    lift(&admin, kind, value).await.0,
                    StatusCode::NO_CONTENT,
                    "{case}"
                );
            }
            let fetched = state.run_repair_once().await.fetched;
            assert!(fetched.contains(&child.manifest_digest), "{case}");
        }
    }
}

/// REQ-0101: 取り直しで上流へ問い合わせている間に取得元を拒否した場合も、子を保存
/// しない。
#[tokio::test]
async fn a_denial_registered_during_a_refetch_stops_the_store() {
    let server = MockServer::start().await;
    let (dir, child, state, fault) = waiting_child(&server).await;
    fault.store(true, std::sync::atomic::Ordering::SeqCst);
    let admin = build_admin_router(state.clone(), TOKEN);
    once_at(&state, "store", async move {
        let (_, body) = deny_repository(&admin, REPO, false).await;
        assert_eq!(body["registered"], true, "{body}");
    });
    let report = state.run_repair_once().await;
    assert!(report.fetched.is_empty(), "{report:?}");
    assert!(report.waiting > 0, "{report:?}");
    assert!(!blob_file(dir.path(), &child.manifest_digest).exists());
}

/// REQ-0099: 稼働中の巡回で、ダイジェストが一致しない内容を捨てた後に取得が一時的に
/// 失敗しても、次の巡回で取り直す。
#[tokio::test]
async fn content_discarded_by_a_pass_is_retried_after_a_passing_failure() {
    let server = MockServer::start().await;
    let (amd64, _) = partly_cached_index(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let state = new_state(dir.path(), &server.uri());
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state.clone(), TOKEN);
    for reference in ["multi", amd64.manifest_digest.as_str()] {
        assert_eq!(
            get_status(&client, &tag_uri(REPO, reference)).await,
            StatusCode::OK
        );
    }
    assert_eq!(deny_repository(&admin, REPO, false).await.0, StatusCode::OK);
    let file = blob_file(dir.path(), &amd64.manifest_digest);
    std::fs::write(&file, b"damaged").unwrap();
    server.reset().await;
    register_anonymous_v2(&server).await;
    fail_manifest(&server, REPO, &amd64.manifest_digest, 1).await;
    register_manifest(&server, REPO, &amd64.manifest_digest, &amd64.manifest).await;

    assert!(state.run_repair_once().await.fetched.is_empty());
    assert!(!file.exists());
    assert_eq!(
        state.run_repair_once().await.fetched,
        vec![amd64.manifest_digest.clone()]
    );
}

/// REQ-0099: 印が残っていても、取り直せないと確かめた後は回収を止めない。
#[tokio::test]
async fn a_leftover_marker_does_not_stop_collection() {
    let server = MockServer::start().await;
    let (_, arm64) = partly_cached_index(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let state = new_state(dir.path(), &server.uri());
    let client = build_router_shared(state.clone());
    assert_eq!(
        get_status(&client, &tag_uri(REPO, "multi")).await,
        StatusCode::OK
    );
    let marker = blob_file(dir.path(), &arm64.manifest_digest).with_extension("damaged");
    std::fs::write(marker, b"").unwrap();
    let orphan = store_orphan(&state).await;
    state.run_repair_once().await;
    hourly_passes(&state, 2).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(!blob_file(dir.path(), &orphan).exists());
}

/// REQ-0099: 捨てて取り直しを待つ子があれば、起動し直した後も層を回収しない。
#[tokio::test]
async fn a_discarded_child_still_blocks_collection_after_another_restart() {
    let server = MockServer::start().await;
    let (dir, child) = damaged_child_cache(&server).await;
    fail_manifest(&server, REPO, &child.manifest_digest, u64::MAX).await;
    restart(dir.path(), &server.uri())
        .await
        .flush_pending()
        .await
        .unwrap();
    let state = restart(dir.path(), &server.uri()).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(blob_file(dir.path(), &child.layer_digest).exists());
}

/// REQ-0098 / REQ-0099: タグの記録を作り直す時、捨てて取り直しを待つ内容のタグは
/// 残し、その層を回収しない。
#[tokio::test]
async fn rebuild_keeps_a_tag_whose_discarded_content_waits_for_repair() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    let dir = damaged_cache(&server, &img).await;
    fail_manifest(&server, REPO, &img.manifest_digest, u64::MAX).await;
    restart(dir.path(), &server.uri())
        .await
        .flush_pending()
        .await
        .unwrap();
    break_tag_index(dir.path(), "docker.io");

    let state = restart(dir.path(), &server.uri()).await;
    assert!(index_json(dir.path()).contains(&img.manifest_digest));
    state.layout().collect_garbage().await.unwrap();
    assert!(blob_file(dir.path(), &img.layer_digest).exists());
}

/// REQ-0099: 捨てていないのに無い内容も、取り直せる上流が分からない状態が続けば、
/// 回収を止める理由にしない。
#[tokio::test]
async fn collection_resumes_for_missing_content_without_a_source() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    cache_and_close(dir.path(), &server, &[("1.27", &img)]).await;
    std::fs::remove_file(blob_file(dir.path(), &img.manifest_digest)).unwrap();
    // タグの記録がある上流を、設定から外して起動する。
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("ghcr.io", server.uri())],
        ..Default::default()
    };
    let state = Arc::new(AppState::new(config, dir.path()));
    state.repair_storage().await;
    let layer = blob_file(dir.path(), &img.layer_digest);
    state.run_repair_once().await;
    hourly_passes(&state, 1).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(layer.exists());
    hourly_passes(&state, 1).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(!layer.exists());
}

/// REQ-0099: 印の置き場所に書けないものがあっても、捨てた内容の印は残り、起動し直した
/// 後も層を回収しない。
#[tokio::test]
async fn a_discarded_child_keeps_its_marker_across_a_restart() {
    let server = MockServer::start().await;
    let (dir, child) = damaged_child_cache(&server).await;
    // 行き先の無いシンボリックリンクを置く（中へ書き込む方式では作れない）。
    let marker = blob_file(dir.path(), &child.manifest_digest).with_extension("damaged");
    std::os::unix::fs::symlink(dir.path().join("none/none"), marker).unwrap();
    fail_manifest(&server, REPO, &child.manifest_digest, u64::MAX).await;
    restart(dir.path(), &server.uri())
        .await
        .flush_pending()
        .await
        .unwrap();
    let state = restart(dir.path(), &server.uri()).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(blob_file(dir.path(), &child.layer_digest).exists());
}

/// どこからも参照されない blob を保存する（回収が走ったかを確かめる目印）。
async fn store_orphan(state: &AppState) -> String {
    let orphan = image("orphan-c", "orphan-l");
    state
        .layout()
        .store_blob(&orphan.layer_digest, &orphan.layer)
        .await
        .unwrap();
    orphan.layer_digest
}

/// REQ-0099: 取り直しの巡回の間は回収しない（保存してから記録するまでの内容を、
/// 回収が読み落とさないように）。
#[tokio::test]
async fn collection_does_not_run_during_a_repair_pass() {
    let server = MockServer::start().await;
    let (_, arm64) = partly_cached_index(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let state = new_state(dir.path(), &server.uri());
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state.clone(), TOKEN);
    assert_eq!(
        get_status(&client, &tag_uri(REPO, "multi")).await,
        StatusCode::OK
    );
    deny_repository(&admin, REPO, true).await;
    publish_child(&server, &arm64).await;
    state.advance_repair_clock_for_test(HOUR);
    let orphan = store_orphan(&state).await;
    let during = switch(false);
    {
        let (state_in, during, file) = (
            state.clone(),
            during.clone(),
            blob_file(dir.path(), &orphan),
        );
        once_at(&state, "store", async move {
            state_in.layout().collect_garbage().await.unwrap();
            during.store(file.exists(), std::sync::atomic::Ordering::SeqCst);
        });
    }
    assert!(!state.run_repair_once().await.fetched.is_empty());
    assert!(during.load(std::sync::atomic::Ordering::SeqCst));
    state.layout().collect_garbage().await.unwrap();
    assert!(!blob_file(dir.path(), &orphan).exists());
}

/// REQ-0101: 拒否中の親と、拒否していない参照も持つ子を同じ巡回で取り直す場合も、
/// 子は拒否を加えるまで保存しない。
#[tokio::test]
async fn a_child_is_not_stored_in_the_pass_that_restores_its_denied_parent() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let child = image("c1", "l1");
    let index = image_index(&[&child]);
    register_manifest(&server, REPO, "multi", &index).await;
    register_manifest(&server, REPO, &digest_of(&index), &index).await;
    register_manifest(&server, REPO, &child.manifest_digest, &child.manifest).await;
    register_manifest(&server, ALIAS, &child.manifest_digest, &child.manifest).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        assert_eq!(
            get_status(&client, &tag_uri(REPO, "multi")).await,
            StatusCode::OK
        );
        state
            .layout()
            .put_tag("docker.io", ALIAS, "copy", &child.manifest_digest)
            .await
            .unwrap();
        state.flush_pending().await.unwrap();
    }
    std::fs::remove_file(blob_file(dir.path(), &digest_of(&index))).unwrap();
    let state = restart(dir.path(), &server.uri()).await;
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state.clone(), TOKEN);
    let (_, body) = deny_repository(&admin, REPO, false).await;
    assert_eq!(body["registered"], true, "{body}");

    // 導出の節目ごとに、子が保存されているかを控える。2 回目は親を取り直した直後。
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let file = blob_file(dir.path(), &child.manifest_digest);
    {
        let (seen, file, admin) = (seen.clone(), file.clone(), admin.clone());
        state.set_repair_hook_for_test(Arc::new(move |point| {
            let (seen, file, admin) = (seen.clone(), file.clone(), admin.clone());
            Box::pin(async move {
                if point == "derive" {
                    let denied = denylist(&admin).await.len();
                    seen.lock().unwrap().push((file.exists(), denied));
                }
            })
        }));
    }
    state.run_repair_once().await;
    assert_eq!(seen.lock().unwrap()[1], (false, 2), "親を取り直した直後");
    assert!(file.exists(), "子を拒否に加えた後は取り直す");
    assert_denied(&client, &alias_manifest(&child.manifest_digest), true).await;
}

/// REQ-0099: 取得元の分からない壊れた内容は、取り直せないと確かめた後、印を消して
/// 対象から外す。
#[tokio::test]
async fn a_discarded_manifest_without_a_source_is_dropped() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, &img.manifest_digest, &img).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        assert_eq!(
            get_status(&client, &tag_uri(REPO, &img.manifest_digest)).await,
            StatusCode::OK
        );
        assert_eq!(
            deny(&admin, "digest", &img.manifest_digest).await,
            StatusCode::OK
        );
        state.flush_pending().await.unwrap();
    }
    std::fs::write(blob_file(dir.path(), &img.manifest_digest), b"damaged").unwrap();
    let state = restart(dir.path(), &server.uri()).await;
    let orphan = store_orphan(&state).await;
    state.run_repair_once().await;
    hourly_passes(&state, 1).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(blob_file(dir.path(), &orphan).exists());
    assert_eq!(damage_markers(dir.path()), 1);
    hourly_passes(&state, 1).await;
    assert_eq!(damage_markers(dir.path()), 0);
    let report = state.run_repair_once().await;
    assert_eq!((report.waiting, report.next_retry), (0, None), "{report:?}");
    state.layout().collect_garbage().await.unwrap();
    assert!(!blob_file(dir.path(), &orphan).exists());
}

/// REQ-0099: 起動時に親を読めず辿れなかった子の印も、回収を見送らせ、親が読めるように
/// なれば起動し直さずに取り直す。
#[tokio::test]
async fn a_discarded_child_of_an_unreadable_parent_is_still_waiting() {
    let server = MockServer::start().await;
    let (dir, child) = damaged_child_cache(&server).await;
    fail_manifest(&server, REPO, &child.manifest_digest, 1).await;
    // 子を捨てる起動と、親を読めない起動。
    restart(dir.path(), &server.uri())
        .await
        .flush_pending()
        .await
        .unwrap();
    let parent = digest_of(&image_index(&[&child])).replace("sha256:", "");
    let fault = switch(true);
    let state = restart_with(dir.path(), &server.uri(), {
        let on = fault.clone();
        |state| {
            state.with_read_fault_for_test(Arc::new(move |path: &std::path::Path| {
                (on.load(std::sync::atomic::Ordering::SeqCst) && path.ends_with(&parent))
                    .then(|| std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            }))
        }
    })
    .await;
    fault.store(false, std::sync::atomic::Ordering::SeqCst);
    state.layout().collect_garbage().await.unwrap();
    assert!(blob_file(dir.path(), &child.layer_digest).exists());
    assert!(state.run_repair_once().await.fetched.is_empty());
    assert_eq!(
        state.run_repair_once().await.fetched,
        vec![child.manifest_digest.clone()]
    );
}

/// [`waiting_child`] の親を消してタグを別の内容へ移し、取得元を拒否した状態。子は
/// 保存を控える対象として残り、回収を見送らせるのは子の印だけになる。
async fn hold_the_waiting_child(dir: &TempDir, child: &Image, state: &Arc<AppState>) {
    let index = digest_of(&image_index(&[child]));
    std::fs::remove_file(blob_file(dir.path(), &index)).unwrap();
    let other = image("c2", "l2");
    state
        .layout()
        .store_blob(&other.manifest_digest, &other.manifest)
        .await
        .unwrap();
    for (repository, tag) in [(REPO, "multi"), (ALIAS, "copy")] {
        state
            .layout()
            .put_tag("docker.io", repository, tag, &other.manifest_digest)
            .await
            .unwrap();
    }
    let admin = build_admin_router(state.clone(), TOKEN);
    let (status, body) = deny_repository(&admin, REPO, false).await;
    assert!(
        status == StatusCode::OK || body["registered"] == true,
        "{body}"
    );
}

/// REQ-0099: 保存を控えている間も、取り直せない状態の時間を数え、回収を止め続けない。
#[tokio::test]
async fn a_held_child_does_not_postpone_collection_forever() {
    let server = MockServer::start().await;
    let (dir, child, state, _) = waiting_child(&server).await;
    hold_the_waiting_child(&dir, &child, &state).await;
    let layer = blob_file(dir.path(), &child.layer_digest);
    state.run_repair_once().await;
    hourly_passes(&state, 1).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(layer.exists());
    hourly_passes(&state, 1).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(!layer.exists());
}

/// REQ-0099: 保存を控えた対象の過ぎた期限で、間を置かない巡回を繰り返さない。
#[tokio::test]
async fn a_held_target_leaves_no_expired_deadline() {
    let server = MockServer::start().await;
    let (dir, child, state, _) = waiting_child(&server).await;
    answer_manifest(&server, REPO, &child.manifest_digest, 404).await;
    answer_manifest(&server, ALIAS, &child.manifest_digest, 404).await;
    assert!(state.run_repair_once().await.next_retry.is_some());
    hold_the_waiting_child(&dir, &child, &state).await;
    state.advance_repair_clock_for_test(HOUR);
    let report = state.run_repair_once().await;
    assert_eq!(report.next_retry, None, "{report:?}");
    assert!(report.waiting > 0, "{report:?}");
}

/// REQ-0099 / REQ-0082: 捨てて取り直しを待つ内容の再検証状態は、記録の整理で消さない。
#[tokio::test]
async fn pruning_keeps_the_tag_state_of_discarded_content() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    let dir = damaged_cache(&server, &img).await;
    fail_manifest(&server, REPO, &img.manifest_digest, u64::MAX).await;
    let state = restart(dir.path(), &server.uri()).await;
    assert_eq!(state.layout().prune_records().await.tag_states, 0);
}

/// REQ-0101: 巡回がタグの記録を読んだ後に分かった「読めない記録」の表示を、その巡回は
/// 消さない。
#[tokio::test]
async fn an_older_pass_does_not_clear_the_unreadable_record_flag() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    let state = new_state(dir.path(), &server.uri());
    let client = build_router_shared(state.clone());
    let admin = build_admin_router(state.clone(), TOKEN);
    cache_image(&client, REPO, "1.27", &img).await;
    deny_repository(&admin, REPO, false).await;
    let broken = dir.path().join("upstreams/ghcr.io");
    {
        let admin = admin.clone();
        once_at(&state, "derive", async move {
            std::fs::create_dir_all(&broken).unwrap();
            std::fs::write(broken.join("index.json"), b"{broken").unwrap();
            deny_repository(&admin, ALIAS, false).await;
        });
    }
    state.run_repair_once().await;
    let listed = denylist(&admin).await;
    assert!(
        listed.iter().any(|e| e["unreadable_tag_records"] == true),
        "{listed:?}"
    );
}

/// REQ-0099: 1 回の上限を超えて試さなかったものの過ぎた期限では、次の巡回を急がない。
#[tokio::test]
async fn targets_over_the_limit_leave_no_expired_deadline() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let children: Vec<Image> = (0..70)
        .map(|i| image(&format!("c{i}"), &format!("l{i}")))
        .collect();
    let index = image_index(&children.iter().collect::<Vec<_>>());
    register_manifest(&server, REPO, "multi", &index).await;
    let dir = tempfile::tempdir().unwrap();
    let state = new_state(dir.path(), &server.uri());
    let client = build_router_shared(state.clone());
    assert_eq!(
        get_status(&client, &tag_uri(REPO, "multi")).await,
        StatusCode::OK
    );
    // 子は上流に無い。待たずに返る登録で、巡回はここから行う。
    state.set_registration_wait_for_test(Duration::ZERO);
    let admin = build_admin_router(state.clone(), TOKEN);
    deny_repository(&admin, REPO, true).await;
    state.run_repair_once().await;
    state.run_repair_once().await;
    state.advance_repair_clock_for_test(HOUR);
    let report = state.run_repair_once().await;
    assert_eq!(report.unavailable.len(), 64, "{report:?}");
    assert!(
        report.next_retry.is_none_or(|wait| !wait.is_zero()),
        "{report:?}"
    );
}

/// REQ-0102: 拒否した親を取り直して初めて分かった子は、次の合図を待たずに取りに行く。
#[tokio::test]
async fn a_child_revealed_by_a_restored_parent_is_fetched_without_a_signal() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let child = image("c1", "l1");
    let index = image_index(&[&child]);
    let parent = digest_of(&index);
    register_manifest(&server, REPO, "multi", &index).await;
    register_manifest(&server, REPO, &parent, &index).await;
    register_manifest(&server, REPO, &child.manifest_digest, &child.manifest).await;
    register_blob(&server, ALIAS, &child.layer_digest, &child.layer).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        assert_eq!(
            get_status(&client, &tag_uri(REPO, "multi")).await,
            StatusCode::OK
        );
        state.flush_pending().await.unwrap();
    }
    std::fs::remove_file(blob_file(dir.path(), &parent)).unwrap();
    // 親を取れないうちに拒否を登録し、子が分からないまま閉じる。
    fail_manifest(&server, REPO, &parent, 1).await;
    {
        let state = restart(dir.path(), &server.uri()).await;
        let admin = build_admin_router(state.clone(), TOKEN);
        let (_, body) = deny_repository(&admin, REPO, true).await;
        assert_eq!(body["registered"], true, "{body}");
    }

    let state = restart(dir.path(), &server.uri()).await;
    let (sender, mut reports) = tokio::sync::mpsc::unbounded_channel();
    let worker = state.spawn_repair(oci_cache::server::RepairSchedule::default(), Some(sender));
    let mut fetched = Vec::new();
    while !fetched.contains(&child.manifest_digest) {
        let report = tokio::time::timeout(Duration::from_secs(20), reports.recv())
            .await
            .expect("子を取りに行かない")
            .unwrap();
        fetched.extend(report.fetched);
    }
    assert_eq!(fetched, [parent, child.manifest_digest.clone()]);
    let client = build_router_shared(state.clone());
    assert_denied(&client, &alias_blob(&child.layer_digest), true).await;
    worker.abort();
}

/// REQ-0099: 空きが下限を割って取り直せない間も時間を数え、回収を止め続けない。
#[tokio::test]
async fn low_free_space_does_not_postpone_collection_forever() {
    let server = MockServer::start().await;
    let (dir, child) = damaged_child_cache(&server).await;
    let state = restart_with(dir.path(), &server.uri(), |state| {
        state.with_free_space_provider_for_test(Arc::new(|_| Ok(0)))
    })
    .await;
    let layer = blob_file(dir.path(), &child.layer_digest);
    state.run_repair_once().await;
    hourly_passes(&state, 1).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(layer.exists());
    hourly_passes(&state, 1).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(!layer.exists());
}

/// REQ-0100: 捨てる改名に失敗し続けても、同じ知らせを繰り返さない。
#[tokio::test]
async fn a_discard_that_keeps_failing_is_logged_once() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c-discard-log", "l-discard-log");
    let dir = damaged_cache(&server, &img).await;
    fail_manifest(&server, REPO, &img.manifest_digest, u64::MAX).await;
    let hex = img.manifest_digest.replace("sha256:", "");
    let log = captured_log();
    let state = restart_with(dir.path(), &server.uri(), |state| {
        state.with_remove_fault_for_test(Arc::new(move |path: &std::path::Path| {
            path.ends_with(&hex)
                .then(|| std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        }))
    })
    .await;
    hourly_passes(&state, 3).await;
    let text = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
    let lines = text
        .lines()
        .filter(|line| line.contains(&img.manifest_digest) && line.contains("捨てられません"))
        .count();
    assert_eq!(lines, 1);
}

/// REQ-0099: 通常の取得で保存し直した内容は、巡回を待たずに取り直し待ちから外れる。
#[tokio::test]
async fn storing_discarded_content_by_a_request_removes_its_marker() {
    let server = MockServer::start().await;
    let (dir, child) = damaged_child_cache(&server).await;
    let state = restart(dir.path(), &server.uri()).await;
    assert_eq!(damage_markers(dir.path()), 1);
    let client = build_router_shared(state.clone());
    assert_eq!(
        get_status(&client, &tag_uri(REPO, &child.manifest_digest)).await,
        StatusCode::OK
    );
    assert_eq!(damage_markers(dir.path()), 0);
}

/// REQ-0099: 取り直した子の記録が永続化される前に停止しても、次の起動で記録し直し、
/// その層を回収しない。
#[tokio::test]
async fn a_restored_child_is_recorded_again_after_an_interrupted_flush() {
    let server = MockServer::start().await;
    let (dir, child) = damaged_child_cache(&server).await;
    // 捨てた起動で、記録の削除を永続化する。
    restart(dir.path(), &server.uri())
        .await
        .flush_pending()
        .await
        .unwrap();
    {
        let state = restart(dir.path(), &server.uri()).await;
        assert_eq!(
            state.run_repair_once().await.fetched,
            vec![child.manifest_digest.clone()]
        );
    }
    let state = restart(dir.path(), &server.uri()).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(blob_file(dir.path(), &child.layer_digest).exists());
}

/// REQ-0099: 取り直せないと確かめた後に一時的な失敗があれば、数え直す間は回収を
/// 見送る。
#[tokio::test]
async fn a_passing_failure_withdraws_the_confirmed_absence() {
    let server = MockServer::start().await;
    let (dir, child) = damaged_child_cache(&server).await;
    answer_manifest(&server, REPO, &child.manifest_digest, 404).await;
    let state = restart(dir.path(), &server.uri()).await;
    state.run_repair_once().await;
    hourly_passes(&state, 2).await;
    server.reset().await;
    register_anonymous_v2(&server).await;
    answer_manifest(&server, REPO, &child.manifest_digest, 500).await;
    hourly_passes(&state, 1).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(blob_file(dir.path(), &child.layer_digest).exists());
}

/// REQ-0099: 取得元の無い内容の印を消せない間も、確かめた状態は保って回収を続け、
/// 後でもう一度消す。
#[tokio::test]
async fn a_marker_that_cannot_be_removed_stays_confirmed() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, &img.manifest_digest, &img).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        assert_eq!(
            get_status(&client, &tag_uri(REPO, &img.manifest_digest)).await,
            StatusCode::OK
        );
        assert_eq!(
            deny(&admin, "digest", &img.manifest_digest).await,
            StatusCode::OK
        );
        state.flush_pending().await.unwrap();
    }
    std::fs::write(blob_file(dir.path(), &img.manifest_digest), b"damaged").unwrap();
    let state = restart(dir.path(), &server.uri()).await;
    // ディレクトリはファイルとして消せない。
    let marker = blob_file(dir.path(), &img.manifest_digest).with_extension("damaged");
    std::fs::remove_file(&marker).unwrap();
    std::fs::create_dir(&marker).unwrap();
    let orphan = store_orphan(&state).await;
    state.run_repair_once().await;
    hourly_passes(&state, 2).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(!blob_file(dir.path(), &orphan).exists());

    std::fs::remove_dir(&marker).unwrap();
    std::fs::write(&marker, b"").unwrap();
    hourly_passes(&state, 1).await;
    assert_eq!(damage_markers(dir.path()), 0);
}

/// REQ-0101: 取り直した後の導出で初めて分かった読めないタグの記録も、後で再試行する。
#[tokio::test]
async fn an_unreadable_record_found_after_a_refetch_is_retried() {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    let img = image("c1", "l1");
    publish(&server, REPO, "1.27", &img).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let state = new_state(dir.path(), &server.uri());
        let client = build_router_shared(state.clone());
        let admin = build_admin_router(state.clone(), TOKEN);
        cache_image(&client, REPO, "1.27", &img).await;
        deny_repository(&admin, REPO, false).await;
        state.flush_pending().await.unwrap();
    }
    std::fs::write(blob_file(dir.path(), &img.manifest_digest), b"damaged").unwrap();
    let state = restart(dir.path(), &server.uri()).await;
    let broken = dir.path().join("upstreams/ghcr.io");
    once_at(&state, "derive", async move {
        std::fs::create_dir_all(&broken).unwrap();
        std::fs::write(broken.join("index.json"), b"{broken").unwrap();
    });
    let report = state.run_repair_once().await;
    assert_eq!(report.fetched, vec![img.manifest_digest.clone()]);
    assert!(report.waiting > 0, "{report:?}");
}

/// REQ-0099: 取り直した内容を保存し、記録を書き出す前に停止した場合（印が残る）も、
/// 次の起動で記録し直す。
#[tokio::test]
async fn a_stored_child_with_its_marker_left_is_recorded_at_the_next_start() {
    let server = MockServer::start().await;
    let (dir, child) = damaged_child_cache(&server).await;
    restart(dir.path(), &server.uri())
        .await
        .flush_pending()
        .await
        .unwrap();
    // 保存までは済んだ状態にする。
    std::fs::write(
        blob_file(dir.path(), &child.manifest_digest),
        &child.manifest,
    )
    .unwrap();
    assert_eq!(damage_markers(dir.path()), 1);
    restart(dir.path(), &server.uri()).await;
    assert_eq!(damage_markers(dir.path()), 0);
    let state = restart(dir.path(), &server.uri()).await;
    state.layout().collect_garbage().await.unwrap();
    assert!(blob_file(dir.path(), &child.layer_digest).exists());
}
