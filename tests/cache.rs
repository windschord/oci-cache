//! 上流からの取得と中継のテスト。
//!
//! このフェーズで対象とする要求: REQ-0010 / REQ-0051（`CLAUDE.md` の実装順序 2.）。
//! `tests/cache.rs::blob_served_from_store_without_upstream_call` は
//! `docs/requirements/generated/traceability.md` の REQ-0010 の検証手段。
//!
//! 上流レジストリは wiremock でモックし、`GET /v2/<repository>/blobs/<digest>`
//! への応答を blob 本体として扱う。

use std::sync::Arc;
use std::time::Duration;

use oci_cache::cache::{
    BlobCache, BlobFetchError, BlobSource, ManifestCache, ManifestReference, OciBlobSource,
};
use oci_cache::routing::{RoutingConfig, Upstream, UpstreamCredentials};
use oci_cache::server::{build_router_shared, serve_with_limits, AppState, ListenerLimits};
use oci_cache::UpstreamTimeouts;
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use tower::ServiceExt;
use wiremock::matchers::{header, header_exists, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

fn digest_of(content: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(content)))
}

/// RFC 4648 の base64url（パディング無し）で符号化する。本番コードの
/// `src/cache/blob.rs::decode_base64url` の逆を、JWT 形状のテスト用
/// トークンを組み立てるためだけにここで持つ（新規の依存を増やさない）。
fn base64url_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(n & 0x3F) as usize] as char);
        }
    }
    out
}

/// `access` クレームだけを持つ、署名未検証の JWT 形状のトークン文字列を
/// 組み立てる（本番コードは署名を検証しないため、テストでも検証鍵は
/// 要らない）。
fn fake_jwt_with_access(access: serde_json::Value) -> String {
    let header = base64url_encode(br#"{"alg":"none"}"#);
    let payload = base64url_encode(
        serde_json::json!({ "access": access })
            .to_string()
            .as_bytes(),
    );
    format!("{header}.{payload}.sig")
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

/// マニフェストへの、指定した方式（`GET` / `HEAD`）の要求回数。
fn manifest_requests_count_by_method(
    requests: &[wiremock::Request],
    repository: &str,
    reference: &str,
    http_method: &str,
) -> usize {
    let manifest_path = format!("/v2/{repository}/manifests/{reference}");
    requests
        .iter()
        .filter(|request| {
            request.url.path() == manifest_path && request.method.as_str() == http_method
        })
        .count()
}

/// マニフェストへの `GET` の回数。再検証の `HEAD`（REQ-0011）は数えない
/// （`HEAD` は `GET` と違い Docker Hub の回数制限に数えられないため）。
/// `HEAD` の混入を見たい検証は `manifest_requests_count_by_method` を使う。
fn manifest_requests_count(
    requests: &[wiremock::Request],
    repository: &str,
    reference: &str,
) -> usize {
    manifest_requests_count_by_method(requests, repository, reference, "GET")
}

/// 認証方式の確認（`GET /v2/`）に対して、challenge の無い成功応答を返す
/// よう登録する。未登録のままだと wiremock の既定応答（404）になり、
/// 匿名上流と誤認せず取得を失敗させる（`OciBlobSource::auth_shape` 参照）。
async fn register_anonymous_v2(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(server)
        .await;
}

/// REQ-0010: 上流レジストリから取得した blob はダイジェストを鍵として
/// 保存され、以降の同一ダイジェストへの要求は上流レジストリへ問い合わせず
/// 保存内容から応答する。
#[tokio::test]
async fn blob_served_from_store_without_upstream_call() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let content = b"this is a fake layer blob for the test".to_vec();
    let digest = digest_of(&content);
    register_anonymous_v2(&server).await;
    register_blob(&server, repository, &digest, &content).await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = BlobCache::new(store_dir.path(), OciBlobSource::new());

    let first_path = cache.get(&upstream, repository, &digest).await.unwrap();
    assert_eq!(tokio::fs::read(&first_path).await.unwrap(), content);
    // 認証確認だけで複数回問い合わせる oci-client の内部動作を含むため、
    // ここでは絶対数ではなく「2回目で増えないこと」だけを見る
    let requests_after_first = server.received_requests().await.unwrap().len();
    assert!(requests_after_first >= 1);

    let second_path = cache.get(&upstream, repository, &digest).await.unwrap();
    assert_eq!(second_path, first_path);
    assert_eq!(tokio::fs::read(&second_path).await.unwrap(), content);

    // 2回目の要求で上流への問い合わせが増えていないこと(保存内容から応答したこと)を確認する
    let requests_after_second = server.received_requests().await.unwrap().len();
    assert_eq!(requests_after_second, requests_after_first);
}

/// 保存先は OCI Image Layout に沿った `blobs/<algorithm>/<hex>`
/// （README の保存レイアウト）に配置される。
#[tokio::test]
async fn blob_is_stored_under_digest_addressed_path() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let content = b"another fake layer blob".to_vec();
    let digest = digest_of(&content);
    let hex = digest.strip_prefix("sha256:").unwrap();
    register_anonymous_v2(&server).await;
    register_blob(&server, repository, &digest, &content).await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = BlobCache::new(store_dir.path(), OciBlobSource::new());

    let stored_path = cache.get(&upstream, repository, &digest).await.unwrap();

    assert_eq!(
        stored_path,
        store_dir.path().join("blobs").join("sha256").join(hex)
    );
}

/// 上流が `WWW-Authenticate` で Bearer challenge を返す場合、`realm` が
/// 上流の設定と一致する信頼できる発行元であればトークンを取得して blob を
/// 取得できる。docker.io は匿名 pull でもこの手順を要求する。
#[tokio::test]
async fn blob_fetch_succeeds_after_bearer_challenge() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let content = b"blob behind a bearer challenge".to_vec();
    let digest = digest_of(&content);
    let realm = format!("{}/token", server.uri());

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(r#"Bearer realm="{realm}",service="registry.docker.io""#),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "test-token",
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .and(header("authorization", "Bearer test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.clone()))
        .mount(&server)
        .await;
    // トークン発行の成功だけでなく、その対象への実際の匿名アクセスも
    // `HEAD` で確認する（セキュリティレビュー指摘。下の
    // `token_issuance_success_without_object_access_is_refused` 参照）。
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .and(header("authorization", "Bearer test-token"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = BlobCache::new(store_dir.path(), OciBlobSource::new());

    let stored_path = cache.get(&upstream, repository, &digest).await.unwrap();

    assert_eq!(tokio::fs::read(&stored_path).await.unwrap(), content);
}

/// `WWW-Authenticate` の `realm` が上流の設定（`base_url` / `token_host`）と
/// 異なるホストを指す場合、トークンを取得せず取得を失敗させる
/// （CodeRabbit レビュー指摘: 上流が返す `realm` を無条件に信頼すると、
/// 設定した上流1つが悪意を持つだけでこのサーバーに任意のホストへ
/// リクエストさせられる SSRF になる）。
#[tokio::test]
async fn blob_fetch_rejects_bearer_realm_with_untrusted_host() {
    let server = MockServer::start().await;
    let attacker = MockServer::start().await;
    let repository = "library/nginx";
    let content = b"should never be fetched".to_vec();
    let digest = digest_of(&content);
    let forged_realm = format!("{}/token", attacker.uri());

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(r#"Bearer realm="{forged_realm}",service="registry.docker.io""#),
        ))
        .mount(&server)
        .await;
    // 攻撃者側のトークンエンドポイントが呼ばれたかどうかを確かめられるよう
    // 応答は用意しておく
    Mock::given(method("GET"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "stolen-token",
        })))
        .mount(&attacker)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = BlobCache::new(store_dir.path(), OciBlobSource::new());

    let result = cache.get(&upstream, repository, &digest).await;

    assert!(result.is_err());
    assert!(attacker.received_requests().await.unwrap().is_empty());
}

/// 同一ダイジェストへの並行な要求は、最初の1件だけが実際に上流へ
/// 問い合わせ、残りはその完了を待って保存済みの内容を返す。無ければ
/// 未保存の同じ blob への同時要求がそれぞれ独立に取得してしまい、帯域と
/// 上流の要求回数制限を無駄に消費する。
#[tokio::test]
async fn concurrent_requests_for_same_digest_are_coalesced() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let content = b"coalesced blob content".to_vec();
    let digest = digest_of(&content);

    register_anonymous_v2(&server).await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .respond_with(
            // 並行に来た要求が確実に「取得中」のタイミングで重なるよう、
            // 応答を少し遅らせる
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(200))
                .set_body_bytes(content.clone()),
        )
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = Arc::new(BlobCache::new(store_dir.path(), OciBlobSource::new()));

    let handles: Vec<_> = (0..8)
        .map(|_| {
            let cache = Arc::clone(&cache);
            let upstream = upstream.clone();
            let digest = digest.clone();
            tokio::spawn(async move { cache.get(&upstream, repository, &digest).await })
        })
        .collect();

    for handle in handles {
        let path = handle.await.unwrap().unwrap();
        assert_eq!(tokio::fs::read(&path).await.unwrap(), content);
    }

    let blob_path = format!("/v2/{repository}/blobs/{digest}");
    let blob_requests = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|request| request.url.path() == blob_path)
        .count();
    assert_eq!(blob_requests, 1);
}

async fn fetch_to_temp_file(
    source: &OciBlobSource,
    upstream: &Upstream,
    repository: &str,
    digest: &str,
) -> Vec<u8> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("out");
    let file = tokio::fs::File::create(&path).await.unwrap();
    source
        .fetch_into(upstream, repository, digest, file)
        .await
        .unwrap();
    tokio::fs::read(&path).await.unwrap()
}

/// 匿名上流（`WWW-Authenticate` challenge を返さない）で複数回 blob を
/// 取得しても、認証方式の確認（`GET /v2/`）は初回の1回だけで済む。
#[tokio::test]
async fn repeated_fetch_reuses_cached_auth_shape_for_anonymous_upstream() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let first = b"first blob".to_vec();
    let second = b"second blob".to_vec();
    let first_digest = digest_of(&first);
    let second_digest = digest_of(&second);
    register_anonymous_v2(&server).await;
    register_blob(&server, repository, &first_digest, &first).await;
    register_blob(&server, repository, &second_digest, &second).await;

    let upstream = Upstream::new("docker.io", server.uri());
    let source = OciBlobSource::new();

    let out1 = fetch_to_temp_file(&source, &upstream, repository, &first_digest).await;
    assert_eq!(out1, first);
    let out2 = fetch_to_temp_file(&source, &upstream, repository, &second_digest).await;
    assert_eq!(out2, second);

    let v2_requests = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|request| request.url.path() == "/v2/")
        .count();
    assert_eq!(v2_requests, 1);
}

/// 認証方式の確認（`GET /v2/`）がリダイレクトを返しても追従しない
/// （CodeRabbit レビュー指摘: 設定済みの上流が悪意を持つ、または乗っ取ら
/// れた場合、リダイレクト先として任意のホストを指定してこのサーバーに
/// 問い合わせさせられる SSRF になる）。
#[tokio::test]
async fn blob_fetch_does_not_follow_redirect_from_auth_probe() {
    let server = MockServer::start().await;
    let attacker = MockServer::start().await;
    let repository = "library/nginx";
    let content = b"should never be fetched via redirect".to_vec();
    let digest = digest_of(&content);

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("Location", format!("{}/v2/", as_other_host(&attacker))),
        )
        .mount(&server)
        .await;
    // 攻撃者側が呼ばれたかどうかを確かめられるよう応答は用意しておく
    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&attacker)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = BlobCache::new(store_dir.path(), OciBlobSource::new());

    let result = cache.get(&upstream, repository, &digest).await;

    assert!(result.is_err());
    assert!(attacker.received_requests().await.unwrap().is_empty());
}

/// 認証方式の確認（`GET /v2/`）が一時的に 5xx を返しても、その結果を
/// 「匿名」としてキャッシュしない。上流が回復すれば次の要求で正しく
/// 認証方式を再確認できる（CodeRabbit レビュー指摘）。
#[tokio::test]
async fn transient_auth_probe_failure_is_not_cached_as_anonymous() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let content = b"blob after upstream recovers".to_vec();
    let digest = digest_of(&content);

    // 最初の1回だけ 503 を返し、それ以降は正常な匿名応答に切り替わる
    // （優先度が同じ mock は先に mount した方が優先されるため、この順序で
    // 「1回だけ落ちて、以降は回復する」上流を再現できる）。
    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    register_anonymous_v2(&server).await;
    register_blob(&server, repository, &digest, &content).await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = BlobCache::new(store_dir.path(), OciBlobSource::new());

    let first_attempt = cache.get(&upstream, repository, &digest).await;
    assert!(first_attempt.is_err());

    let second_attempt = cache.get(&upstream, repository, &digest).await.unwrap();
    assert_eq!(tokio::fs::read(&second_attempt).await.unwrap(), content);
}

/// REQ-0012: ダイジェストを指定してマニフェストを要求した時、保存済み
/// マニフェストが存在すれば有効期間を確認せずに応答する（内容が不変な
/// ダイジェスト参照は再検証の必要が無い）。
#[tokio::test]
async fn digest_manifest_never_revalidated() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let content =
        br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}"#.to_vec();
    let digest = digest_of(&content);
    register_anonymous_v2(&server).await;
    register_manifest(&server, repository, &digest, &content).await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = ManifestCache::new(store_dir.path(), OciBlobSource::new());
    let reference = ManifestReference::Digest(digest.clone());

    let first = cache.get(&upstream, repository, &reference).await.unwrap();
    assert_eq!(first.content, content);
    assert!(!first.stale);

    let second = cache.get(&upstream, repository, &reference).await.unwrap();
    assert_eq!(second.content, content);

    let requests = server.received_requests().await.unwrap();
    // ダイジェスト参照は保存済みなら再問い合わせしないため、2回目で
    // manifests エンドポイントへの要求は増えない。`HEAD` による再検証が
    // 混入しても検出できるよう、方式別に数える（`GET` は最初の1回だけ、
    // `HEAD` は一度も送らない）
    for (http_method, expected) in [("GET", 1), ("HEAD", 0)] {
        assert_eq!(
            manifest_requests_count_by_method(&requests, repository, &digest, http_method),
            expected,
            "ダイジェスト参照で {http_method} の回数が想定と違う"
        );
    }
}

/// 同じ上流で複数のリポジトリのマニフェストを取得しても、後続のリポジトリが
/// 先に取得したリポジトリのトークンを使い回さない。
#[tokio::test]
async fn manifest_fetch_uses_correct_token_per_repository() {
    let server = MockServer::start().await;
    let realm = format!("{}/token", server.uri());
    let nginx_repo = "library/nginx";
    let redis_repo = "library/redis";
    let nginx_content = br#"{"schemaVersion":2,"name":"nginx"}"#.to_vec();
    let redis_content = br#"{"schemaVersion":2,"name":"redis"}"#.to_vec();

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(r#"Bearer realm="{realm}",service="registry.docker.io""#),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/token"))
        .and(query_param(
            "scope",
            format!("repository:{nginx_repo}:pull"),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "nginx-token",
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/token"))
        .and(query_param(
            "scope",
            format!("repository:{redis_repo}:pull"),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "redis-token",
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{nginx_repo}/manifests/latest")))
        .and(header("authorization", "Bearer nginx-token"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(nginx_content.clone()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{redis_repo}/manifests/latest")))
        .and(header("authorization", "Bearer redis-token"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(redis_content.clone()))
        .mount(&server)
        .await;
    // トークン発行の成功だけでなく、その対象への実際の匿名アクセスも
    // `HEAD` で確認する（セキュリティレビュー指摘）。
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{nginx_repo}/manifests/latest")))
        .and(header("authorization", "Bearer nginx-token"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{redis_repo}/manifests/latest")))
        .and(header("authorization", "Bearer redis-token"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    // 1つの ManifestCache（＝1つの Client）を2つのリポジトリで使い回す
    let cache = ManifestCache::new(store_dir.path(), OciBlobSource::new());
    let reference = ManifestReference::Tag("latest".to_string());

    let nginx_response = cache.get(&upstream, nginx_repo, &reference).await.unwrap();
    assert_eq!(nginx_response.content, nginx_content);

    let redis_response = cache.get(&upstream, redis_repo, &reference).await.unwrap();
    assert_eq!(redis_response.content, redis_content);
}

/// REQ-0013 相当のセキュリティ判断（続き、マニフェスト取得側）:
/// `token_issuance_success_without_object_access_is_refused`（blob 側）と
/// 同じ懸念が、マニフェストの取得経路（`cache::manifest::OciManifestSource`）
/// でも同様に成り立つことを確認する。トークン発行自体が 200 で成功しても、
/// 要求したタグ参照へ実際に匿名で到達できなければ、運用者の認証情報での
/// 取得・キャッシュへは進まない（Opus によるセキュリティレビュー指摘）。
#[tokio::test]
async fn manifest_token_issuance_success_without_object_access_is_refused() {
    let server = MockServer::start().await;
    let repository = "library/private";
    let tag = "latest";
    let content = br#"{"schemaVersion":2,"should":"never-be-persisted"}"#.to_vec();
    let realm = format!("{}/token", server.uri());

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(r#"Bearer realm="{realm}",service="registry.docker.io""#),
        ))
        .mount(&server)
        .await;
    // トークン発行自体は常に成功する（docker.io の access: [] 相当）。
    Mock::given(method("GET"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "scope-narrowed-token",
        })))
        .mount(&server)
        .await;
    // しかしタグ参照そのものへは、そのトークンでも匿名では到達できない。
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{repository}/manifests/{tag}")))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/manifests/{tag}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.clone()))
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = ManifestCache::new(store_dir.path(), OciBlobSource::new());
    let reference = ManifestReference::Tag(tag.to_string());

    let result = cache.get(&upstream, repository, &reference).await;

    assert!(result.is_err());
    let manifest_path = format!("/v2/{repository}/manifests/{tag}");
    let get_requests = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|request| request.url.path() == manifest_path && request.method.as_str() == "GET")
        .count();
    assert_eq!(get_requests, 0);
}

/// 同一のリポジトリ参照とタグが複数の上流に存在する時、タグの再検証状態を
/// 上流ごとに分離する（CodeRabbit レビュー指摘: `(repository, tag)` だけを
/// キーにすると、ある上流から保存した内容を別の上流（`?ns=` による明示的な
/// 指定や REQ-0007 の名前衝突解決を経て到達した場合）にも誤って使い回す）。
#[tokio::test]
async fn manifest_tag_cache_is_scoped_per_upstream() {
    let server_a = MockServer::start().await;
    let server_b = MockServer::start().await;
    let repository = "library/nginx";
    let tag = "latest";
    let content_a = br#"{"schemaVersion":2,"upstream":"a"}"#.to_vec();
    let content_b = br#"{"schemaVersion":2,"upstream":"b"}"#.to_vec();

    register_anonymous_v2(&server_a).await;
    register_anonymous_v2(&server_b).await;
    register_manifest(&server_a, repository, tag, &content_a).await;
    register_manifest(&server_b, repository, tag, &content_b).await;

    let upstream_a = Upstream::new("docker.io", server_a.uri());
    let upstream_b = Upstream::new("ghcr.io", server_b.uri());
    let store_dir = tempdir().unwrap();
    let cache = ManifestCache::new(store_dir.path(), OciBlobSource::new());
    let reference = ManifestReference::Tag(tag.to_string());

    let response_a = cache
        .get(&upstream_a, repository, &reference)
        .await
        .unwrap();
    assert_eq!(response_a.content, content_a);

    let response_b = cache
        .get(&upstream_b, repository, &reference)
        .await
        .unwrap();
    assert_eq!(response_b.content, content_b);
}

/// REQ-0013 相当のセキュリティ判断: タグの再検証で上流が
/// 「認証情報なしでは取得できない」と応答するようになった（＝非公開化
/// された）時、保存済みの内容を stale として配信し続けない
/// （CodeRabbit レビュー指摘: Authorization Bypass。一時的な到達不能
/// エラーと違い、この場合は内容そのものへのアクセス制御が変わっている）。
///
/// `start_paused = true`（仮想時刻）は使わない理由は
/// `transient_anonymous_access_probe_failure_falls_back_to_stale` の
/// doc comment を参照（確認用 HEAD の実時間タイムアウトと競合する）。
#[tokio::test]
async fn stale_response_not_served_when_content_becomes_private() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let tag = "latest";
    let content = br#"{"schemaVersion":2,"was":"public"}"#.to_vec();
    let realm = format!("{}/token", server.uri());

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(r#"Bearer realm="{realm}",service="registry.docker.io""#),
        ))
        .mount(&server)
        .await;
    // 最初の1回だけトークンを発行する（公開状態）
    Mock::given(method("GET"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "public-token",
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    // 以降のトークン要求は拒否される（非公開化された状態を再現する）
    Mock::given(method("GET"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/manifests/{tag}")))
        .and(header("authorization", "Bearer public-token"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.clone()))
        .mount(&server)
        .await;
    // トークン発行の成功だけでなく、その対象への実際の匿名アクセスも
    // `HEAD` で確認する（セキュリティレビュー指摘）。最初の1回（公開時）
    // だけ必要で、2回目は上の `up_to_n_times(1)` によりトークン発行自体が
    // 拒否されるためここまで到達しない。
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{repository}/manifests/{tag}")))
        .and(header("authorization", "Bearer public-token"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let custom_ttl = Duration::from_millis(50);
    let cache = ManifestCache::with_tag_ttl(store_dir.path(), OciBlobSource::new(), custom_ttl);
    let reference = ManifestReference::Tag(tag.to_string());

    let first = cache.get(&upstream, repository, &reference).await.unwrap();
    assert_eq!(first.content, content);

    // 有効期間を過ぎさせ、再検証を発生させる
    tokio::time::sleep(custom_ttl + Duration::from_millis(50)).await;

    let result = cache.get(&upstream, repository, &reference).await;

    assert!(result.is_err());
}

/// REQ-0013 相当のセキュリティ判断（続き）: 上流自体は匿名で応答する
/// （`GET /v2/` は成功）が、個別のリポジトリが非公開化され、マニフェスト
/// 取得そのものが HTTP 401 を返すようになった場合も、stale フォールバック
/// せずエラーをそのまま返す（CodeRabbit レビュー指摘2回目: 上の
/// `stale_response_not_served_when_content_becomes_private` は
/// `resolve_auth`（トークン発行元の確認）での失敗だけを再現しており、
/// `pull_manifest_raw` 自体が 401 を返す経路を見落としていた）。
#[tokio::test(start_paused = true)]
async fn stale_response_not_served_when_manifest_fetch_itself_is_unauthorized() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let tag = "latest";
    let content = br#"{"schemaVersion":2,"was":"public"}"#.to_vec();

    register_anonymous_v2(&server).await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/manifests/{tag}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.clone()))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    // 以降は非公開化され、このリポジトリへの要求だけが 401 になる
    // （上流全体の認証方式が変わったわけではない）
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/manifests/{tag}")))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = ManifestCache::new(store_dir.path(), OciBlobSource::without_timeouts());
    let reference = ManifestReference::Tag(tag.to_string());

    let first = cache.get(&upstream, repository, &reference).await.unwrap();
    assert_eq!(first.content, content);

    tokio::time::advance(ManifestCache::DEFAULT_TAG_TTL + Duration::from_secs(1)).await;

    let result = cache.get(&upstream, repository, &reference).await;

    assert!(
        result.is_err(),
        "リポジトリが非公開化された後も保存済みの内容を stale として配信してしまっている"
    );
}

/// REQ-0011: タグを指定してマニフェストを要求し、かつ保存済みマニフェスト
/// の有効期間が経過している時、上流レジストリへ再問い合わせする。
#[tokio::test(start_paused = true)]
async fn expired_tag_manifest_triggers_revalidation() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let tag = "latest";
    register_anonymous_v2(&server).await;
    let first_content = br#"{"schemaVersion":2,"first":true}"#.to_vec();
    let second_content = br#"{"schemaVersion":2,"first":false}"#.to_vec();
    // 優先度が同じ mock は先に mount した方が優先されるため、
    // up_to_n_times(1) の枠を使い切った後は2件目の応答に切り替わる
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/manifests/{tag}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(first_content.clone()))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    register_manifest(&server, repository, tag, &second_content).await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = ManifestCache::new(store_dir.path(), OciBlobSource::without_timeouts());
    let reference = ManifestReference::Tag(tag.to_string());

    let first = cache.get(&upstream, repository, &reference).await.unwrap();
    assert_eq!(first.content, first_content);

    // 既定の有効期間（30分）を超えて時間を進める
    tokio::time::advance(ManifestCache::DEFAULT_TAG_TTL + Duration::from_secs(1)).await;

    let second = cache.get(&upstream, repository, &reference).await.unwrap();

    assert_eq!(second.content, second_content);
    assert!(!second.stale);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(manifest_requests_count(&requests, repository, tag), 2);
}

/// REQ-0110: 再検証のための上流への問い合わせが失敗した時、保存済みの
/// 内容が存在すればそれを返し、再検証されていないことを示す。
#[tokio::test(start_paused = true)]
async fn stale_content_served_when_upstream_unreachable() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let tag = "latest";
    let content = br#"{"schemaVersion":2,"stale":"candidate"}"#.to_vec();
    register_anonymous_v2(&server).await;
    register_manifest(&server, repository, tag, &content).await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = ManifestCache::new(store_dir.path(), OciBlobSource::without_timeouts());
    let reference = ManifestReference::Tag(tag.to_string());

    let first = cache.get(&upstream, repository, &reference).await.unwrap();
    assert_eq!(first.content, content);

    // 有効期間を過ぎさせたうえで、上流が応答しなくなった状況を再現する
    tokio::time::advance(ManifestCache::DEFAULT_TAG_TTL + Duration::from_secs(1)).await;
    // 同じ上流を、待ち受けの無い（接続が拒否される）アドレスに向ける
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let upstream = Upstream::new("docker.io", closed);

    let second = cache.get(&upstream, repository, &reference).await.unwrap();

    assert_eq!(second.content, content);
    assert!(second.stale);
}

/// REQ-0110（続き）: 匿名アクセスの確認（`HEAD`）自体が一時的な上流障害
/// （429）で失敗しても、`stale_response_not_served_when_content_becomes_private`
/// の明確な拒否（401/403）とは区別し、保存済みの内容を stale として
/// 返す（セキュリティレビュー2回目の指摘: 一時的な不調を非公開化と
/// 誤認して REQ-0110 の stale フォールバックを壊してはならない）。
///
/// `start_paused = true`（仮想時刻）は使わない。確認用 `HEAD` には実時間の
/// タイムアウト（セキュリティレビュー: CodeRabbit 指摘、`blob.rs` の
/// `ANONYMOUS_ACCESS_PROBE_TIMEOUT`）を設定しており、tokio の時刻一時停止
/// は「他に待つものが無い」と判断すると実際の wiremock への応答を待たず
/// 仮想時刻だけを進めてしまい、1回目の要求からこのタイムアウトが即座に
/// 発火してしまう（実際に確認した）。タグの有効期間を短く設定し、実時間で
/// 少しだけ待つことで同じ検証を行う。
#[tokio::test]
async fn transient_anonymous_access_probe_failure_falls_back_to_stale() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let tag = "latest";
    let content = br#"{"schemaVersion":2,"was":"public"}"#.to_vec();
    let realm = format!("{}/token", server.uri());

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(r#"Bearer realm="{realm}",service="registry.docker.io""#),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "public-token",
        })))
        .mount(&server)
        .await;
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{repository}/manifests/{tag}")))
        .respond_with(ResponseTemplate::new(200))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    // 2回目以降の確認用 HEAD は回数の制限（429）になる
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{repository}/manifests/{tag}")))
        .respond_with(ResponseTemplate::new(429))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/manifests/{tag}")))
        .and(header("authorization", "Bearer public-token"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.clone()))
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let custom_ttl = Duration::from_millis(50);
    let cache = ManifestCache::with_tag_ttl(store_dir.path(), OciBlobSource::new(), custom_ttl);
    let reference = ManifestReference::Tag(tag.to_string());

    let first = cache.get(&upstream, repository, &reference).await.unwrap();
    assert_eq!(first.content, content);

    tokio::time::sleep(custom_ttl + Duration::from_millis(50)).await;

    let second = cache.get(&upstream, repository, &reference).await.unwrap();

    assert_eq!(second.content, content);
    assert!(second.stale);
}

/// REQ-0015: タグ参照マニフェストの既定の有効期間は30分。
#[test]
fn tag_manifest_default_ttl_is_30_minutes() {
    assert_eq!(ManifestCache::DEFAULT_TAG_TTL, Duration::from_secs(30 * 60));
}

/// REQ-0018: 運用者がタグ参照マニフェストの有効期間を設定した時、
/// システムは既定値ではなく設定された値を使う。
#[tokio::test(start_paused = true)]
async fn configured_ttl_overrides_default() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let tag = "latest";
    register_anonymous_v2(&server).await;
    let first_content = br#"{"schemaVersion":2,"first":true}"#.to_vec();
    let second_content = br#"{"schemaVersion":2,"first":false}"#.to_vec();
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/manifests/{tag}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(first_content.clone()))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    register_manifest(&server, repository, tag, &second_content).await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let custom_ttl = Duration::from_millis(50);
    let cache = ManifestCache::with_tag_ttl(
        store_dir.path(),
        OciBlobSource::without_timeouts(),
        custom_ttl,
    );
    let reference = ManifestReference::Tag(tag.to_string());

    let first = cache.get(&upstream, repository, &reference).await.unwrap();
    assert_eq!(first.content, first_content);

    // 既定値（30分）よりはるかに短いが、設定した TTL は超える時間だけ進める
    tokio::time::advance(custom_ttl + Duration::from_millis(50)).await;

    let second = cache.get(&upstream, repository, &reference).await.unwrap();

    // 既定値のままなら再検証は起きないはずだが、設定した短い TTL が効いて
    // いれば再検証され、新しい内容に更新される
    assert_eq!(second.content, second_content);
}

struct MissingAuthorizationHeader;

impl wiremock::Match for MissingAuthorizationHeader {
    fn matches(&self, request: &Request) -> bool {
        !request.headers.contains_key("authorization")
    }
}

/// REQ-0016: 運用者が上流レジストリの認証情報を設定した時、その認証情報を
/// 当該上流レジストリへの問い合わせに使う。ただし、認証情報を実際に使った
/// 問い合わせは HTTPS の上流に対してのみ行う（CodeRabbit レビュー指摘:
/// CWE-319 Cleartext Transmission。ネットワーク上の第三者に平文で読み取ら
/// れうる HTTP 経路へは送らない）。
///
/// wiremock は TLS を提供できないため、この統合テストでは HTTP の上流に
/// 認証情報を設定した場合に要求そのものが拒否され、認証情報はもちろん
/// 匿名トークンによる取得さえ試みられないことを確認する。認証情報の
/// 使用そのもの（Basic 認証ヘッダの付与）とスキームの組み合わせ判定は
/// `src/registry_auth.rs` の単体テスト（`uses_https_requires_both_...` /
/// `credentials_are_not_sent_over_plain_http`）で検証する。
#[tokio::test]
async fn configured_credentials_used_for_upstream_request() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let digest = digest_of(b"gated behind configured credentials");
    let realm = format!("{}/token", server.uri());

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(r#"Bearer realm="{realm}",service="registry.docker.io""#),
        ))
        .mount(&server)
        .await;
    // 認証情報が実際に使われるなら呼ばれるはずのエンドポイント。呼ばれない
    // ことを below で確認する
    Mock::given(method("GET"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "should-never-be-issued",
        })))
        .mount(&server)
        .await;
    // 匿名での対象アクセス確認（セキュリティレビュー指摘）には成功させて
    // おく。この HEAD 自体はトークンの中身に関わらず常に行われるため、
    // ここで失敗させると下の「認証情報を使った問い合わせが行われない」
    // という本題の確認（CWE-319）より手前で止まってしまう。
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri())
        .with_credentials(UpstreamCredentials::new("produser", "s3cr3t"));
    let store_dir = tempdir().unwrap();
    let cache = BlobCache::new(store_dir.path(), OciBlobSource::new());

    let result = cache.get(&upstream, repository, &digest).await;

    assert!(result.is_err());
    // 匿名でのトークン確認・対象アクセス確認（REQ-0013 / REQ-0019 向け）は
    // HTTP でも行うが、認証情報を使った問い合わせ（Authorization ヘッダ
    // 付きのトークン要求）は一切行われない。当然、blob 本体の取得（GET）
    // にも到達しない（匿名確認のための HEAD は到達してよい）。
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.url.path() == "/token"
                && request.headers.contains_key("authorization"))
            .count(),
        0
    );
    let blob_path = format!("/v2/{repository}/blobs/{digest}");
    assert!(requests
        .iter()
        .all(|request| !(request.url.path() == blob_path && request.method.as_str() == "GET")));
}

/// REQ-0013: 上流レジストリから取得したイメージが認証情報なしでは取得
/// できないものである時、その内容を保存しない。たとえ設定された認証情報
/// なら取得できたとしても、非公開イメージを認証を持たない利用者へ配信
/// する経路になるため、取得そのものを行わない。
#[tokio::test]
async fn authenticated_content_is_not_persisted() {
    let server = MockServer::start().await;
    let repository = "library/private";
    let content = b"should never be persisted".to_vec();
    let digest = digest_of(&content);
    let hex = digest.strip_prefix("sha256:").unwrap();
    let realm = format!("{}/token", server.uri());

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(r#"Bearer realm="{realm}",service="registry.docker.io""#),
        ))
        .mount(&server)
        .await;
    // 匿名でのトークン要求は拒否される（非公開リポジトリ）
    Mock::given(method("GET"))
        .and(path("/token"))
        .and(MissingAuthorizationHeader)
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    // 設定した認証情報なら取得できてしまう状況を用意しておき、それが
    // 使われていないことを確かめる
    Mock::given(method("GET"))
        .and(path("/token"))
        .and(header_exists("authorization"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "credentialed-token",
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .and(header("authorization", "Bearer credentialed-token"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.clone()))
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri())
        .with_credentials(UpstreamCredentials::new("produser", "s3cr3t"));
    let store_dir = tempdir().unwrap();
    let cache = BlobCache::new(store_dir.path(), OciBlobSource::new());

    let result = cache.get(&upstream, repository, &digest).await;

    assert!(result.is_err());
    assert!(
        !tokio::fs::try_exists(store_dir.path().join("blobs").join("sha256").join(hex))
            .await
            .unwrap()
    );
    // 認証情報を使った実際の取得が一切試みられていないことも確認する
    let blob_path = format!("/v2/{repository}/blobs/{digest}");
    let blob_requests = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|request| request.url.path() == blob_path)
        .count();
    assert_eq!(blob_requests, 0);
}

/// REQ-0013 相当のセキュリティ判断（続き）: 匿名トークンの発行元が
/// トークンの発行自体に成功しても（HTTP 200 を返しても）、そのトークンで
/// 対象へ実際にアクセスできるとは限らない。標準の Docker Registry v2
/// トークン仕様は、要求と実際の許可の積集合をそのまま 200 で返してよいと
/// 定めており、quay.io は実際にスコープを静かに縮退させる実装を持つ
/// （`quay/quay` の `_authorize_or_downscope_request`）。docker.io でも
/// 非公開・不存在リポジトリへの要求が `access: []` を含む 200 を返す
/// ことを実機で確認した（Opus によるセキュリティレビュー指摘）。
/// トークン発行の成功だけで「匿名で取得可能」と判断すると、この積集合が
/// 空（＝実際には何も許可されていない）トークンでも通ってしまい、
/// 非公開イメージが運用者の認証情報で取得・キャッシュされてしまう。
#[tokio::test]
async fn token_issuance_success_without_object_access_is_refused() {
    let server = MockServer::start().await;
    let repository = "library/private";
    let content = b"should never be persisted".to_vec();
    let digest = digest_of(&content);
    let hex = digest.strip_prefix("sha256:").unwrap();
    let realm = format!("{}/token", server.uri());

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(r#"Bearer realm="{realm}",service="registry.docker.io""#),
        ))
        .mount(&server)
        .await;
    // トークン発行自体は常に成功する（docker.io の access: [] 相当）。
    Mock::given(method("GET"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "scope-narrowed-token",
        })))
        .mount(&server)
        .await;
    // しかし実際の対象へは、そのトークンでも匿名では到達できない
    // （リソースサーバー側がスコープを認めていない）。
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    // 万一 GET まで進んでしまった場合に備え、本文が返ってしまうことも
    // 用意しておく（進んでいないことを下で確認する）。
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.clone()))
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = BlobCache::new(store_dir.path(), OciBlobSource::new());

    let result = cache.get(&upstream, repository, &digest).await;

    assert!(result.is_err());
    assert!(
        !tokio::fs::try_exists(store_dir.path().join("blobs").join("sha256").join(hex))
            .await
            .unwrap()
    );
    let blob_path = format!("/v2/{repository}/blobs/{digest}");
    let get_requests = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|request| request.url.path() == blob_path && request.method.as_str() == "GET")
        .count();
    assert_eq!(get_requests, 0);
}

/// セキュリティレビュー3回目の指摘（ブロッカー）: 匿名トークンが JWT で
/// `access` クレームを持つ場合（docker.io・quay.io）、そのクレームから
/// 判定できるので匿名 `HEAD` を一切送らない。常に匿名 `HEAD` を送る
/// 実装では、匿名トークンを使うため Docker Hub の匿名要求回数制限
/// そのものを消費してしまい、運用者が認証情報を設定した意味（REQ-0016）
/// が、まさにその制限に当たった場面で無くなる（実機で確認済み: 匿名
/// HEAD が 429 を受け取る）。`access` が空（リポジトリへの `pull` を
/// 含まない）なら、認証情報があっても取得・キャッシュへ進まない。
#[tokio::test]
async fn jwt_access_claim_denial_skips_anonymous_head_even_with_credentials() {
    let server = MockServer::start().await;
    let repository = "library/private";
    let content = b"should never be fetched";
    let digest = digest_of(content);
    let realm = format!("{}/token", server.uri());
    let anonymous_token = fake_jwt_with_access(serde_json::json!([]));

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(r#"Bearer realm="{realm}",service="registry.docker.io""#),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": anonymous_token,
        })))
        .mount(&server)
        .await;
    // 万一 HEAD/GET が送られてしまった場合に検出する（送られないはず）
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri())
        .with_credentials(UpstreamCredentials::new("produser", "s3cr3t"));
    let store_dir = tempdir().unwrap();
    let cache = BlobCache::new(store_dir.path(), OciBlobSource::new());

    let err = cache.get(&upstream, repository, &digest).await.unwrap_err();

    // セキュリティレビュー4回目の指摘: `is_err()` だけでは、`access`
    // クレームによる拒否判定自体が壊れて素通りしていても、HTTP の上流へ
    // 認証情報を送れない既存の保護（CWE-319、`registry_auth.rs` の
    // `uses_https`）が別の理由（`UntrustedRealm`）でエラーにしてしまい、
    // この判定自体のテストにならない（変異テストで確認: `Some(false)` を
    // `Some(true)` に変えても本アサーションだけでは検出できなかった）。
    // 具体的なエラー種別まで確認する。
    assert!(
        matches!(err, BlobFetchError::AuthenticationRequired { .. }),
        "access クレームが空の場合は AuthenticationRequired を返すはず: {err:?}"
    );
    let probe_requests = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|request| request.method.as_str() == "HEAD")
        .count();
    assert_eq!(
        probe_requests, 0,
        "JWT の access クレームで判定できる場合、匿名 HEAD を送ってはならない"
    );
}

/// セキュリティレビュー3回目の指摘（続き）: 匿名トークンの `access`
/// クレームがリポジトリへの `pull` を含む場合は、匿名 `HEAD` を送らずに
/// そのまま取得・キャッシュへ進む。認証情報を使う場合の経路は
/// `jwt_access_claim_denial_skips_anonymous_head_even_with_credentials`
/// が確認する（wiremock は TLS を提供できず、実際の認証情報付き取得は
/// HTTPS の上流でしか起こらないため、この HTTP 上のテストでは認証情報を
/// 設定しない側で確認する。`configured_credentials_used_for_upstream_request`
/// 参照）。
#[tokio::test]
async fn jwt_access_claim_allows_fetch_without_anonymous_head() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let content = b"public content via anonymous token".to_vec();
    let digest = digest_of(&content);
    let realm = format!("{}/token", server.uri());
    let anonymous_token = fake_jwt_with_access(serde_json::json!([
        {"type": "repository", "name": repository, "actions": ["pull"]}
    ]));

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(r#"Bearer realm="{realm}",service="registry.docker.io""#),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": anonymous_token,
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .and(header("authorization", format!("Bearer {anonymous_token}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.clone()))
        .mount(&server)
        .await;

    // 認証情報は設定しない（上の doc comment 参照）
    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = BlobCache::new(store_dir.path(), OciBlobSource::new());

    let stored_path = cache.get(&upstream, repository, &digest).await.unwrap();

    assert_eq!(tokio::fs::read(&stored_path).await.unwrap(), content);
    let probe_requests = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|request| request.method.as_str() == "HEAD")
        .count();
    assert_eq!(probe_requests, 0);
}

/// セキュリティレビュー3回目の指摘: マニフェストは対応する3上流
/// （docker.io・ghcr.io・quay.io）いずれもリダイレクトしないため、
/// 匿名アクセスの確認で 3xx を受け取っても「許可」とはしない（前段の
/// プロキシ等が未認証の要求をログインページへ 302 する場合を想定）。
/// opaque トークン（JWT として解釈できない）の上流を使い、
/// `verify_anonymous_access` の実際の `HEAD` 経路を確実に通す。
#[tokio::test]
async fn manifest_probe_redirect_is_not_treated_as_allowed() {
    let server = MockServer::start().await;
    let repository = "library/private";
    let tag = "latest";
    let realm = format!("{}/token", server.uri());

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(r#"Bearer realm="{realm}",service="registry.docker.io""#),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            // opaque トークン（JWT ではない）
            "token": "opaque-anonymous-token",
        })))
        .mount(&server)
        .await;
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{repository}/manifests/{tag}")))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/login"))
        .mount(&server)
        .await;
    // 万一「許可」と誤認されて進んでしまった場合に検出できるよう、
    // 実際に取得できてしまう応答を用意しておく（これが返ってしまうと
    // テストは失敗する）。
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/manifests/{tag}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(br#"{"schemaVersion":2}"#.to_vec()))
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = ManifestCache::new(store_dir.path(), OciBlobSource::new());
    let reference = ManifestReference::Tag(tag.to_string());

    let result = cache.get(&upstream, repository, &reference).await;

    assert!(
        result.is_err(),
        "マニフェストへの 3xx を許可として扱ってはならない"
    );
}

/// セキュリティレビュー3回目の指摘（続き）: blob の取得では、ストレージ
/// 層への一時的なリダイレクト（302/303/307）は「許可」として扱うが、
/// 恒久的なリダイレクト（301/308。スキームやパスの正規化等、認可と
/// 無関係な理由でも起こりうる）は対象に含めない。
#[tokio::test]
async fn blob_probe_permanent_redirect_is_not_treated_as_allowed() {
    let server = MockServer::start().await;
    let repository = "library/private";
    let content = b"should never be fetched";
    let digest = digest_of(content);
    let realm = format!("{}/token", server.uri());

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(r#"Bearer realm="{realm}",service="registry.docker.io""#),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "opaque-anonymous-token",
        })))
        .mount(&server)
        .await;
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .respond_with(
            ResponseTemplate::new(301).insert_header("Location", "https://example.invalid/moved"),
        )
        .mount(&server)
        .await;
    // 万一「許可」と誤認されて進んでしまった場合に検出できるよう、
    // 実際に取得できてしまう応答を用意しておく（これが返ってしまうと
    // テストは失敗する）。
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.to_vec()))
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = BlobCache::new(store_dir.path(), OciBlobSource::new());

    let result = cache.get(&upstream, repository, &digest).await;

    assert!(
        result.is_err(),
        "blob への恒久的なリダイレクト（301/308）を許可として扱ってはならない"
    );
}

/// セキュリティレビュー3回目の指摘（続き）: blob の取得では、ストレージ
/// 層への一時的なリダイレクト（302/303/307）は「許可」として扱い、
/// 運用者の認証情報での取得・キャッシュへ進む。
#[tokio::test]
async fn blob_probe_temporary_redirect_is_treated_as_allowed() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let content = b"redirected to storage".to_vec();
    let digest = digest_of(&content);
    let realm = format!("{}/token", server.uri());

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(r#"Bearer realm="{realm}",service="registry.docker.io""#),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "opaque-anonymous-token",
        })))
        .mount(&server)
        .await;
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .respond_with(
            ResponseTemplate::new(307).insert_header("Location", "https://cdn.example.invalid/x"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .and(header("authorization", "Bearer opaque-anonymous-token"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.clone()))
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = BlobCache::new(store_dir.path(), OciBlobSource::new());

    let stored_path = cache.get(&upstream, repository, &digest).await.unwrap();

    assert_eq!(tokio::fs::read(&stored_path).await.unwrap(), content);
}

/// REQ-0019: 認証情報を用いない問い合わせで取得できることを確認できた
/// イメージは保存する。
#[tokio::test]
async fn persistence_requires_anonymous_pull_success() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let content = b"publicly available blob".to_vec();
    let digest = digest_of(&content);
    let realm = format!("{}/token", server.uri());

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(r#"Bearer realm="{realm}",service="registry.docker.io""#),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/token"))
        .and(MissingAuthorizationHeader)
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "anonymous-token",
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .and(header("authorization", "Bearer anonymous-token"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.clone()))
        .mount(&server)
        .await;
    // トークン発行の成功だけでなく、その対象への実際の匿名アクセスも
    // `HEAD` で確認する（セキュリティレビュー指摘）。
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .and(header("authorization", "Bearer anonymous-token"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    // 認証情報は設定しない
    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = BlobCache::new(store_dir.path(), OciBlobSource::new());

    let stored_path = cache.get(&upstream, repository, &digest).await.unwrap();

    assert_eq!(tokio::fs::read(&stored_path).await.unwrap(), content);
    assert!(tokio::fs::try_exists(&stored_path).await.unwrap());
}

// ---------------------------------------------------------------------------
// サーバ（`build_router_shared`）経由の検証。US-004 / Issue #13
//
// 上のテストは `BlobCache` / `ManifestCache` を直接呼ぶもので、配信経路（上流の
// 決定 → 保存済みの内容の確認 → 取得）が結線されているかは見ない。ここでは
// クライアントからの HTTP 要求として、保存済みの内容が上流の状態に左右されずに
// 返ることを確かめる。
// ---------------------------------------------------------------------------

const SERVER_REPO: &str = "library/nginx";

fn server_state(
    root: &std::path::Path,
    upstream_uri: &str,
    ttl: Option<Duration>,
) -> Arc<AppState> {
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", upstream_uri.to_string())],
        probe_timeout: Duration::from_secs(2),
        ..Default::default()
    };
    let state = AppState::new(config, root);
    Arc::new(match ttl {
        Some(ttl) => state.with_tag_manifest_ttl(ttl),
        None => state,
    })
}

async fn server_get(
    app: &axum::Router,
    uri: &str,
) -> (axum::http::StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(uri)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, headers, body)
}

/// 匿名の `GET /v2/`、リポジトリの存在確認（`tags/list`）、マニフェスト、blob
/// を返す上流を用意する。
async fn serving_upstream(manifest: &[u8], blob: &[u8]) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&server)
        .await;
    for reference in ["latest".to_string(), digest_of(manifest)] {
        Mock::given(method("GET"))
            .and(path(format!("/v2/{SERVER_REPO}/manifests/{reference}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(manifest.to_vec()))
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path(format!("/v2/{SERVER_REPO}/blobs/{}", digest_of(blob))))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(blob.to_vec()))
        .mount(&server)
        .await;
    server
}

/// 上流の一時的な不調を再現する。すべての要求に 429 を返す状態へ切り替える（存在確認も
/// 取得も失敗し、保存済みの内容は stale で返せる。REQ-0110）。応答を得られない場合は
/// 別のテストで確かめる。
async fn take_down(upstream: &MockServer) {
    upstream.reset().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(429))
        .mount(upstream)
        .await;
}

fn server_manifest() -> Vec<u8> {
    br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":0},"layers":[]}"#.to_vec()
}

/// REQ-0010: 保存済みの blob は、上流が停止していても返す。`?ns=` の無い要求で
/// 確かめる（ルーティング解決は上流への問い合わせを伴うため、保存済みの内容を
/// 先に返さないと 502 になる）。
#[tokio::test]
async fn stored_blob_is_served_through_the_server_while_upstream_is_down() {
    let manifest = server_manifest();
    let blob = b"layer-bytes".to_vec();
    let blob_uri = format!("/v2/{SERVER_REPO}/blobs/{}", digest_of(&blob));
    let upstream = serving_upstream(&manifest, &blob).await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));

    let (status, _, body) = server_get(&app, &blob_uri).await;
    assert_eq!((status, body), (axum::http::StatusCode::OK, blob.clone()));

    take_down(&upstream).await;
    let (status, _, body) = server_get(&app, &blob_uri).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, blob);
}

/// US-004 / REQ-0010 / REQ-0011 / REQ-0012: 保存済みで有効な blob・ダイジェスト参照
/// のマニフェスト・有効期間内のタグ参照のマニフェストは、上流へ1件も問い合わせずに
/// 返す（ルーティング解決の存在確認も含む）。
#[tokio::test]
async fn cache_hits_through_the_server_make_no_upstream_requests() {
    let manifest = server_manifest();
    let blob = b"layer-bytes".to_vec();
    let upstream = serving_upstream(&manifest, &blob).await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
    let uris = [
        format!("/v2/{SERVER_REPO}/manifests/latest"),
        format!("/v2/{SERVER_REPO}/manifests/{}", digest_of(&manifest)),
        format!("/v2/{SERVER_REPO}/blobs/{}", digest_of(&blob)),
    ];
    for uri in &uris {
        assert_eq!(
            server_get(&app, uri).await.0,
            axum::http::StatusCode::OK,
            "初回の取得: {uri}"
        );
    }
    let before = upstream.received_requests().await.unwrap().len();
    assert!(before > 0);

    for uri in &uris {
        let (status, _, _) = server_get(&app, uri).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{uri}");
    }
    assert_eq!(
        upstream.received_requests().await.unwrap().len(),
        before,
        "保存済みで有効な内容を返すのに、上流へ問い合わせている"
    );
}

/// REQ-0011 / REQ-0015: 有効期間内のタグ参照のマニフェストは、上流が停止していても
/// エラーにせず、再検証済みの応答として返す（`Warning` を付けない）。
#[tokio::test]
async fn fresh_tag_manifest_is_served_through_the_server_while_upstream_is_down() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
    let uri = format!("/v2/{SERVER_REPO}/manifests/latest");
    assert_eq!(server_get(&app, &uri).await.0, axum::http::StatusCode::OK);

    take_down(&upstream).await;
    let (status, headers, body) = server_get(&app, &uri).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, manifest);
    assert!(
        headers.get("warning").is_none(),
        "有効期間内の応答は stale ではない"
    );
}

/// REQ-0110: 有効期間を過ぎたタグ参照のマニフェストは、上流に届かない時、保存済みの
/// 内容を返し、再検証されていないことを `Warning` で示す。
#[tokio::test]
async fn expired_tag_manifest_is_served_stale_through_the_server_while_upstream_is_down() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(
        dir.path(),
        &upstream.uri(),
        Some(Duration::ZERO),
    ));
    let uri = format!("/v2/{SERVER_REPO}/manifests/latest");
    assert_eq!(server_get(&app, &uri).await.0, axum::http::StatusCode::OK);

    take_down(&upstream).await;
    let (status, headers, body) = server_get(&app, &uri).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, manifest);
    assert!(
        headers
            .get("warning")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("110")),
        "再検証されていないことを示していない: {headers:?}"
    );
}

/// REQ-0011: 有効期間を過ぎたタグ参照は、サーバ経由でも上流へ再問い合わせし、
/// 上流で更新された内容を返す（保存済みの古い内容を返さない）。
#[tokio::test]
async fn expired_tag_manifest_is_revalidated_through_the_server() {
    let old_manifest = server_manifest();
    let upstream = serving_upstream(&old_manifest, b"x").await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(
        dir.path(),
        &upstream.uri(),
        Some(Duration::ZERO),
    ));
    let uri = format!("/v2/{SERVER_REPO}/manifests/latest");
    let (status, _, body) = server_get(&app, &uri).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, old_manifest);

    // 上流のタグが別の内容を指すようになった状態へ切り替える。
    let new_manifest = String::from_utf8(old_manifest.clone())
        .unwrap()
        .replace(
            "\"layers\":[]",
            "\"layers\":[],\"annotations\":{\"v\":\"2\"}",
        )
        .into_bytes();
    assert_ne!(new_manifest, old_manifest);
    upstream.reset().await;
    for (route, response) in [
        ("/v2/".to_string(), ResponseTemplate::new(200)),
        (
            format!("/v2/{SERVER_REPO}/tags/list"),
            ResponseTemplate::new(200).set_body_string("{}"),
        ),
        (
            format!("/v2/{SERVER_REPO}/manifests/latest"),
            ResponseTemplate::new(200).set_body_bytes(new_manifest.clone()),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(response)
            .mount(&upstream)
            .await;
    }

    let (status, _, body) = server_get(&app, &uri).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, new_manifest, "期限切れの後に古い内容を返している");
}

/// 有効期間切れの再検証用に、`HEAD`（`head_response`）と `GET`（`get_manifest`）を
/// 返す上流へ切り替える。`GET /v2/` と存在確認は常に通す。
async fn switch_upstream_for_head_revalidation(
    upstream: &MockServer,
    head_response: ResponseTemplate,
    get_manifest: Option<&[u8]>,
) {
    upstream.reset().await;
    for (route, response) in [
        ("/v2/".to_string(), ResponseTemplate::new(200)),
        (
            format!("/v2/{SERVER_REPO}/tags/list"),
            ResponseTemplate::new(200).set_body_string("{}"),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(response)
            .mount(upstream)
            .await;
    }
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{SERVER_REPO}/manifests/latest")))
        .respond_with(head_response)
        .mount(upstream)
        .await;
    if let Some(content) = get_manifest {
        Mock::given(method("GET"))
            .and(path(format!("/v2/{SERVER_REPO}/manifests/latest")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(content.to_vec()))
            .mount(upstream)
            .await;
    }
}

/// 上流の manifests への `(HEAD の回数, GET の回数)`。
async fn manifest_head_and_get_counts(upstream: &MockServer) -> (usize, usize) {
    let manifest_path = format!("/v2/{SERVER_REPO}/manifests/latest");
    let requests = upstream.received_requests().await.unwrap();
    let count = |m: &str| {
        requests
            .iter()
            .filter(|r| r.url.path() == manifest_path && r.method.as_str() == m)
            .count()
    };
    (count("HEAD"), count("GET"))
}

/// 期限切れのタグを持つルータを用意する（1回取得して保存済みにしてある）。
async fn expired_tag_server(
    upstream: &MockServer,
    dir: &std::path::Path,
) -> (axum::Router, String) {
    let app = build_router_shared(server_state(dir, &upstream.uri(), Some(Duration::ZERO)));
    let uri = format!("/v2/{SERVER_REPO}/manifests/latest");
    assert_eq!(server_get(&app, &uri).await.0, axum::http::StatusCode::OK);
    (app, uri)
}

/// REQ-0011 / US-004: 有効期間を過ぎたタグ参照は、上流へ `HEAD` で問い合わせ、
/// ダイジェストが保存済みと一致すれば `GET` せず保存済みの内容を返す
/// （Docker Hub の `HEAD` は pull の回数制限に数えられない）。
#[tokio::test]
async fn expired_tag_manifest_matching_head_digest_skips_get() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    let (app, uri) = expired_tag_server(&upstream, dir.path()).await;

    switch_upstream_for_head_revalidation(
        &upstream,
        ResponseTemplate::new(200)
            .insert_header("Docker-Content-Digest", digest_of(&manifest).as_str()),
        Some(&manifest),
    )
    .await;
    let (status, headers, body) = server_get(&app, &uri).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, manifest);
    assert_eq!(
        headers
            .get("docker-content-digest")
            .unwrap()
            .to_str()
            .unwrap(),
        digest_of(&manifest)
    );
    let (heads, gets) = manifest_head_and_get_counts(&upstream).await;
    assert!(heads >= 1, "HEAD で再検証していない");
    assert_eq!(gets, 0, "ダイジェスト一致なのに GET している");
}

/// REQ-0011: `HEAD` のダイジェストが保存済みと異なれば `GET` で取り直し、
/// 新しい内容を返す。
#[tokio::test]
async fn expired_tag_manifest_with_changed_head_digest_fetches_new_content() {
    let old_manifest = server_manifest();
    let upstream = serving_upstream(&old_manifest, b"x").await;
    let dir = tempdir().unwrap();
    let (app, uri) = expired_tag_server(&upstream, dir.path()).await;

    let new_manifest = String::from_utf8(old_manifest.clone())
        .unwrap()
        .replace(
            "\"layers\":[]",
            "\"layers\":[],\"annotations\":{\"v\":\"2\"}",
        )
        .into_bytes();
    assert_ne!(new_manifest, old_manifest);
    switch_upstream_for_head_revalidation(
        &upstream,
        ResponseTemplate::new(200)
            .insert_header("Docker-Content-Digest", digest_of(&new_manifest).as_str()),
        Some(&new_manifest),
    )
    .await;
    let (status, _, body) = server_get(&app, &uri).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(
        body, new_manifest,
        "ダイジェスト不一致なのに古い内容を返している"
    );
    assert_eq!(manifest_head_and_get_counts(&upstream).await.1, 1);
}

/// REQ-0011: `HEAD` がダイジェストを返さない・`HEAD` に対応しない上流では、
/// `GET` で取り直す（保存済みの内容を確認なしに返さない）。
#[tokio::test]
async fn expired_tag_manifest_falls_back_to_get_when_head_has_no_digest() {
    for head in [ResponseTemplate::new(200), ResponseTemplate::new(405)] {
        let old_manifest = server_manifest();
        let upstream = serving_upstream(&old_manifest, b"x").await;
        let dir = tempdir().unwrap();
        let (app, uri) = expired_tag_server(&upstream, dir.path()).await;

        let new_manifest = String::from_utf8(old_manifest.clone())
            .unwrap()
            .replace(
                "\"layers\":[]",
                "\"layers\":[],\"annotations\":{\"v\":\"3\"}",
            )
            .into_bytes();
        switch_upstream_for_head_revalidation(&upstream, head, Some(&new_manifest)).await;
        let (status, _, body) = server_get(&app, &uri).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(
            body, new_manifest,
            "HEAD で確認できないのに保存済みを返している"
        );
        assert_eq!(manifest_head_and_get_counts(&upstream).await.1, 1);
    }
}

/// REQ-0011 / REQ-0013 / REQ-0110: `HEAD` が認可の拒否（401/403）を返す時は、
/// 既存の `GET` 失敗時と同じ扱いにする。保存済みの内容を stale として返さず、
/// `HEAD` の拒否を理由に `GET` を省いて保存済みを返すこともしない。
#[tokio::test]
async fn expired_tag_manifest_is_not_served_when_head_is_denied() {
    for status_code in [401u16, 403] {
        let manifest = server_manifest();
        let upstream = serving_upstream(&manifest, b"x").await;
        let dir = tempdir().unwrap();
        let (app, uri) = expired_tag_server(&upstream, dir.path()).await;

        // 非公開化された上流: HEAD も GET も拒否する
        upstream.reset().await;
        Mock::given(method("GET"))
            .and(path("/v2/"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&upstream)
            .await;
        Mock::given(method("HEAD"))
            .respond_with(ResponseTemplate::new(status_code))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v2/{SERVER_REPO}/manifests/latest")))
            .respond_with(ResponseTemplate::new(status_code))
            .mount(&upstream)
            .await;
        let (status, _, body) = server_get(&app, &uri).await;
        assert_ne!(
            status,
            axum::http::StatusCode::OK,
            "HEAD が {status_code} なのに配信している"
        );
        assert_ne!(body, manifest);
    }
}

/// REQ-0011: `HEAD` だけが拒否され（401）、`GET` は成功する上流では、`GET` の
/// 結果（新しい内容）を返す。`HEAD` の拒否を、再検証の失敗として扱わない。
#[tokio::test]
async fn expired_tag_manifest_is_fetched_by_get_when_only_head_is_rejected() {
    let old_manifest = server_manifest();
    let upstream = serving_upstream(&old_manifest, b"x").await;
    let dir = tempdir().unwrap();
    let (app, uri) = expired_tag_server(&upstream, dir.path()).await;

    let new_manifest = String::from_utf8(old_manifest.clone())
        .unwrap()
        .replace(
            "\"layers\":[]",
            "\"layers\":[],\"annotations\":{\"v\":\"4\"}",
        )
        .into_bytes();
    assert_ne!(new_manifest, old_manifest);
    switch_upstream_for_head_revalidation(
        &upstream,
        ResponseTemplate::new(401),
        Some(&new_manifest),
    )
    .await;
    let (status, _, body) = server_get(&app, &uri).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(
        body, new_manifest,
        "HEAD だけ拒否されたのに GET の結果を返していない"
    );
    let (heads, gets) = manifest_head_and_get_counts(&upstream).await;
    assert!(heads >= 1, "HEAD を試みていない");
    assert_eq!(gets, 1);
}

/// REQ-0013: 取得時は公開（匿名トークンの `access` に `pull` を含む）だった
/// リポジトリが非公開化され、匿名トークンの `access` が空になった時は、
/// 運用者の認証情報なら `HEAD` がダイジェスト一致の 200 を返す状況でも、
/// 期限切れのタグに対して保存済みの内容を返さない。`HEAD` の一致だけを
/// 根拠に保存済みを配信すると、匿名では取れない内容を認証を持たない利用者へ
/// 配信し続けてしまう。
///
/// `ManifestCache` を直接呼ぶ（`kind: test`）。認証情報を使う経路は HTTPS の
/// 上流に限られ（CWE-319、`configured_credentials_used_for_upstream_request`
/// 参照）、wiremock は TLS を提供できないため、認証情報を設定した上流では
/// サーバ経由で最初の公開状態の取得を成立させられない。そこで同じ上流 ID の
/// 認証情報なしの `Upstream` で保存し、期限切れ後は認証情報ありの `Upstream`
/// で要求する（保存は上流 ID を鍵とするため同じ保存内容を指す）。
#[tokio::test(start_paused = true)]
async fn expired_tag_manifest_is_not_served_when_made_private_even_if_credentialed_head_matches() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let tag = "latest";
    let content = br#"{"schemaVersion":2,"visibility":"public"}"#.to_vec();
    let realm = format!("{}/token", server.uri());
    let manifest_path = format!("/v2/{repository}/manifests/{tag}");
    let mount_bearer_upstream = |token: String| {
        let realm = realm.clone();
        let server = &server;
        async move {
            Mock::given(method("GET"))
                .and(path("/v2/"))
                .respond_with(ResponseTemplate::new(401).insert_header(
                    "WWW-Authenticate",
                    format!(r#"Bearer realm="{realm}",service="registry.docker.io""#),
                ))
                .mount(server)
                .await;
            Mock::given(method("GET"))
                .and(path("/token"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({"token": token})),
                )
                .mount(server)
                .await;
        }
    };

    // 公開状態: 匿名トークンで取得できる
    mount_bearer_upstream(fake_jwt_with_access(serde_json::json!([
        {"type": "repository", "name": repository, "actions": ["pull"]}
    ])))
    .await;
    register_manifest(&server, repository, tag, &content).await;
    let anonymous = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = ManifestCache::new(store_dir.path(), OciBlobSource::without_timeouts());
    let reference = ManifestReference::Tag(tag.to_string());
    let first = cache.get(&anonymous, repository, &reference).await.unwrap();
    assert_eq!(first.content, content);

    // 非公開化: 匿名トークンの access は空。認証情報付きの HEAD ならダイジェスト一致の
    // 200 を返し、GET も成功する（認証情報を使えば取れてしまう状況）
    server.reset().await;
    mount_bearer_upstream(fake_jwt_with_access(serde_json::json!([]))).await;
    Mock::given(method("HEAD"))
        .and(path(manifest_path.clone()))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Docker-Content-Digest", digest_of(&content).as_str()),
        )
        .mount(&server)
        .await;
    register_manifest(&server, repository, tag, &content).await;
    tokio::time::advance(ManifestCache::DEFAULT_TAG_TTL + Duration::from_secs(1)).await;

    let credentialed = Upstream::new("docker.io", server.uri())
        .with_credentials(UpstreamCredentials::new("produser", "s3cr3t"));
    let result = cache.get(&credentialed, repository, &reference).await;

    assert!(
        matches!(result, Err(BlobFetchError::AuthenticationRequired { .. })),
        "非公開化後も保存済みを配信している、または別の失敗: {:?}",
        result.map(|response| response.stale)
    );
    // 匿名では取れないと判定した時点で止まり、認証情報を使った HEAD / GET を送らない
    let requests = server.received_requests().await.unwrap();
    for http_method in ["HEAD", "GET"] {
        assert_eq!(
            manifest_requests_count_by_method(&requests, repository, tag, http_method),
            0,
            "{http_method} を送っている"
        );
    }
}

/// REQ-0013: 期限切れのタグの再検証で、ダイジェスト確認の前の匿名アクセス確認が
/// 拒否（403）され、続く `GET` 側の確認が一時障害（429）になっても、保存済みの
/// 内容を stale として返さない。拒否を捨てて `GET` へ進むと、2 回目の確認の
/// 一時障害が stale 応答への道を開き、非公開化された内容を配信してしまう。
/// 不透明トークン（JWT でない）の上流で、確認が実際の匿名 `HEAD` になる経路。
#[tokio::test]
async fn expired_tag_manifest_is_not_served_stale_when_denial_is_followed_by_throttling() {
    let manifest = server_manifest();
    let upstream = MockServer::start().await;
    let realm = format!("{}/token", upstream.uri());
    let manifest_path = format!("/v2/{SERVER_REPO}/manifests/latest");
    let mount_common = || async {
        Mock::given(method("GET"))
            .and(path("/v2/"))
            .respond_with(ResponseTemplate::new(401).insert_header(
                "WWW-Authenticate",
                format!(r#"Bearer realm="{realm}",service="registry.docker.io""#),
            ))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"token": "opaque-token"})),
            )
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(manifest_path.clone()))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(manifest.clone()))
            .mount(&upstream)
            .await;
    };
    // 公開状態: 匿名確認の HEAD は 200
    mount_common().await;
    Mock::given(method("HEAD"))
        .and(path(manifest_path.clone()))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Docker-Content-Digest", digest_of(&manifest).as_str()),
        )
        .mount(&upstream)
        .await;
    let dir = tempdir().unwrap();
    let (app, uri) = expired_tag_server(&upstream, dir.path()).await;

    // 非公開化: 匿名確認の HEAD が 1 回目は 403、2 回目以降は 429
    upstream.reset().await;
    mount_common().await;
    Mock::given(method("HEAD"))
        .and(path(manifest_path.clone()))
        .respond_with(ResponseTemplate::new(403))
        .up_to_n_times(1)
        .mount(&upstream)
        .await;
    Mock::given(method("HEAD"))
        .and(path(manifest_path))
        .respond_with(ResponseTemplate::new(429))
        .mount(&upstream)
        .await;

    let (status, headers, body) = server_get(&app, &uri).await;
    assert_ne!(
        status,
        axum::http::StatusCode::OK,
        "非公開化後も保存済みを配信している: {headers:?}"
    );
    assert_ne!(body, manifest);
}

/// 上流が到達不能と判定された後の再取得は `HEAD` を省いて `GET` だけにする。
/// 外側の期限（`probe_timeout`）に遅い `HEAD` が含まれると、`GET` の時間が
/// 無くなって、取れたはずの内容の代わりに stale を返してしまう。
#[tokio::test]
async fn refetch_after_unreachable_skips_slow_head_and_uses_get() {
    let old_manifest = server_manifest();
    let upstream = serving_upstream(&old_manifest, b"x").await;
    let dir = tempdir().unwrap();
    let (app, uri) = expired_tag_server(&upstream, dir.path()).await;

    // 存在確認は応答しない（到達不能の判定）。HEAD は遅く（ダイジェストは保存済みと一致）、
    // GET は即座に新しい内容を返す
    let new_manifest = String::from_utf8(old_manifest.clone())
        .unwrap()
        .replace(
            "\"layers\":[]",
            "\"layers\":[],\"annotations\":{\"v\":\"2\"}",
        )
        .into_bytes();
    assert_ne!(new_manifest, old_manifest);
    upstream.reset().await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(60)))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{SERVER_REPO}/manifests/latest")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Docker-Content-Digest", digest_of(&old_manifest).as_str())
                .set_delay(Duration::from_secs(10)),
        )
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{SERVER_REPO}/manifests/latest")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(new_manifest.clone()))
        .mount(&upstream)
        .await;

    let (status, headers, body) = server_get(&app, &uri).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, new_manifest, "GET の結果ではなく stale を返している");
    assert!(headers.get("warning").is_none(), "{headers:?}");
    assert_eq!(manifest_head_and_get_counts(&upstream).await.0, 0);
}

/// REQ-0017: `HEAD` の待ち中に強制再取得が新しいダイジェストを保存した時、
/// `HEAD` 前に読んだ古いダイジェストで状態を書き戻さず、現在のタグの内容を返す。
#[tokio::test]
async fn head_match_does_not_overwrite_digest_stored_by_concurrent_force_refresh() {
    let old_manifest = server_manifest();
    let upstream = serving_upstream(&old_manifest, b"x").await;
    let dir = tempdir().unwrap();
    let cache = Arc::new(ManifestCache::with_tag_ttl(
        dir.path(),
        OciBlobSource::new(),
        Duration::from_millis(50),
    ));
    let docker = Upstream::new("docker.io", upstream.uri());
    let reference = ManifestReference::Tag("latest".to_string());
    let first = cache.get(&docker, SERVER_REPO, &reference).await.unwrap();
    assert_eq!(first.content, old_manifest);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let new_manifest = String::from_utf8(old_manifest.clone())
        .unwrap()
        .replace(
            "\"layers\":[]",
            "\"layers\":[],\"annotations\":{\"v\":\"2\"}",
        )
        .into_bytes();
    upstream.reset().await;
    for route in ["/v2/".to_string()] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200))
            .mount(&upstream)
            .await;
    }
    // HEAD は古いダイジェストを遅れて返す。GET は新しい内容を返す
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{SERVER_REPO}/manifests/latest")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Docker-Content-Digest", digest_of(&old_manifest).as_str())
                .set_delay(Duration::from_millis(800)),
        )
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{SERVER_REPO}/manifests/latest")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(new_manifest.clone()))
        .mount(&upstream)
        .await;

    let revalidating = {
        let (cache, docker, reference) = (Arc::clone(&cache), docker.clone(), reference.clone());
        tokio::spawn(async move { cache.get(&docker, SERVER_REPO, &reference).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    let forced = cache
        .force_refresh(&docker, SERVER_REPO, "latest")
        .await
        .unwrap();
    assert_eq!(forced.content, new_manifest);

    let revalidated = revalidating.await.unwrap().unwrap();
    assert_eq!(
        revalidated.content, new_manifest,
        "強制再取得の後に古い内容へ巻き戻している"
    );
}

/// REQ-0110 / REQ-0013 の趣旨: 有効期間を過ぎたタグ参照が、上流の認可の拒否
/// （非公開化）で再検証できない時は、保存済みの内容を stale として返さない。
/// 上流に届かない時の stale 応答への道を、非公開化の抜け道にしない。
#[tokio::test]
async fn expired_tag_manifest_is_not_served_when_upstream_denies_access() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(
        dir.path(),
        &upstream.uri(),
        Some(Duration::ZERO),
    ));
    let uri = format!("/v2/{SERVER_REPO}/manifests/latest");
    assert_eq!(server_get(&app, &uri).await.0, axum::http::StatusCode::OK);

    // 非公開化された上流: どの要求にも 403 を返す
    upstream.reset().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&upstream)
        .await;
    let (status, headers, body) = server_get(&app, &uri).await;
    assert_ne!(
        status,
        axum::http::StatusCode::OK,
        "非公開化後も配信している: {headers:?}"
    );
    assert_ne!(body, manifest);
}

/// 上流の応答 1 件（状態コード、本文）。本文は OCI の誤りの封筒か、そうでない文字列。
fn error_answer(status: u16, code: Option<&str>) -> (u16, String) {
    let body = match code {
        Some(code) => format!(r#"{{"errors":[{{"code":"{code}","message":"x"}}]}}"#),
        None => "not a json body".to_string(),
    };
    (status, body)
}

/// 期限切れのタグを持つ状態から、マニフェストの要求に `answer` を返す上流へ
/// 切り替えて取り直し、応答と、保存済みの内容を返す。
async fn refetch_expired_tag(
    answer: &(u16, String),
) -> (
    axum::http::StatusCode,
    axum::http::HeaderMap,
    Vec<u8>,
    Vec<u8>,
) {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    let (app, uri) = expired_tag_server(&upstream, dir.path()).await;

    upstream.reset().await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&upstream)
        .await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(answer.0).set_body_string(answer.1.clone()))
        .mount(&upstream)
        .await;
    let (status, headers, body) = server_get(&app, &uri).await;
    (status, headers, body, manifest)
}

/// REQ-0013 / REQ-0110 / REQ-0111: 上流が認可の拒否（401 / 403）、不存在（404）、
/// そのほかの 4xx（429 を除く）を返したら、本文のエラーコードによらず保存済みの内容を
/// 返さず、同じ状態コード（401 は 403）を返す。
#[tokio::test]
async fn stored_content_is_not_served_when_the_upstream_status_refuses() {
    use axum::http::StatusCode;
    let mut cases = Vec::new();
    for status in [401, 403, 404] {
        for code in [
            Some("UNSUPPORTED"),
            Some("TOOMANYREQUESTS"),
            Some("NAME_UNKNOWN"),
            Some("MANIFEST_UNKNOWN"),
            Some("SOMETHING_ELSE"),
            None,
        ] {
            cases.push(error_answer(status, code));
        }
    }
    for status in [400, 405, 408, 410, 451] {
        for code in [Some("UNSUPPORTED"), Some("DENIED"), None] {
            cases.push(error_answer(status, code));
        }
    }

    let mut wrong = Vec::new();
    for case in cases {
        let (status, _, body, manifest) = refetch_expired_tag(&case).await;
        let expected = match case.0 {
            401 => StatusCode::FORBIDDEN,
            other => StatusCode::from_u16(other).unwrap(),
        };
        if status != expected || body == manifest {
            wrong.push(format!("{} {} -> {status}", case.0, case.1));
        }
    }
    assert!(wrong.is_empty(), "期待と異なる応答:\n{}", wrong.join("\n"));
}

/// REQ-0110 / REQ-0111: 保存済みの内容を返すのは 429 の時だけで、本文のエラーコードに
/// よらず、再検証していない印を付ける。5xx は同じ状態コードを返す。
#[tokio::test]
async fn stored_content_is_served_stale_only_when_the_upstream_status_is_429() {
    let mut wrong = Vec::new();
    for upstream_status in [429, 500, 503] {
        for code in [
            Some("TOOMANYREQUESTS"),
            Some("DENIED"),
            Some("SOMETHING_ELSE"),
            None,
        ] {
            let case = error_answer(upstream_status, code);
            let (status, headers, body, manifest) = refetch_expired_tag(&case).await;
            let stale = status == axum::http::StatusCode::OK
                && body == manifest
                && headers.contains_key(axum::http::header::WARNING);
            let as_expected = if upstream_status == 429 {
                stale
            } else {
                status.as_u16() == upstream_status && body != manifest
            };
            if !as_expected {
                wrong.push(format!("{} {} -> {status}", case.0, case.1));
            }
        }
    }
    assert!(wrong.is_empty(), "期待と異なる応答:\n{}", wrong.join("\n"));
}

/// REQ-0111: 保存済みの内容が無い時の応答も、上流の状態コードで決める。本文のエラー
/// コードは使わない。
#[tokio::test]
async fn uncached_manifest_response_follows_the_upstream_status() {
    use axum::http::StatusCode;
    let mut wrong = Vec::new();
    for (answer, expected) in [
        (
            error_answer(403, Some("NAME_UNKNOWN")),
            StatusCode::FORBIDDEN,
        ),
        (
            error_answer(400, Some("MANIFEST_UNKNOWN")),
            StatusCode::BAD_REQUEST,
        ),
        (error_answer(404, Some("DENIED")), StatusCode::NOT_FOUND),
        (
            error_answer(404, Some("SOMETHING_ELSE")),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let upstream = MockServer::start().await;
        register_anonymous_v2(&upstream).await;
        Mock::given(method("GET"))
            .and(path(format!("/v2/{SERVER_REPO}/manifests/latest")))
            .respond_with(ResponseTemplate::new(answer.0).set_body_string(answer.1.clone()))
            .mount(&upstream)
            .await;
        let dir = tempdir().unwrap();
        let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
        let uri = format!("/v2/{SERVER_REPO}/manifests/latest?ns=docker.io");
        let status = server_get(&app, &uri).await.0;
        if status != expected {
            wrong.push(format!("{} {} -> {status}", answer.0, answer.1));
        }
    }
    assert!(wrong.is_empty(), "期待と異なる応答:\n{}", wrong.join("\n"));
}

/// REQ-0013 / REQ-0110: 不透明トークンの上流で、匿名で読めることの確認（`HEAD`）の
/// 答えも状態コードで決める。429 だけが保存済みの内容を返せる。
#[tokio::test]
async fn anonymous_check_status_decides_whether_stored_content_is_served() {
    let mut wrong = Vec::new();
    for (probe_status, serve_stored) in [
        (400, false),
        (404, false),
        (405, false),
        (410, false),
        (429, true),
        (503, false),
    ] {
        let manifest = server_manifest();
        let upstream = MockServer::start().await;
        let realm = format!("{}/token", upstream.uri());
        let manifest_path = format!("/v2/{SERVER_REPO}/manifests/latest");
        let mount_common = || async {
            Mock::given(method("GET"))
                .and(path("/v2/"))
                .respond_with(ResponseTemplate::new(401).insert_header(
                    "WWW-Authenticate",
                    format!(r#"Bearer realm="{realm}",service="registry.docker.io""#),
                ))
                .mount(&upstream)
                .await;
            Mock::given(method("GET"))
                .and(path("/token"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({"token": "opaque-token"})),
                )
                .mount(&upstream)
                .await;
            Mock::given(method("GET"))
                .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
                .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
                .mount(&upstream)
                .await;
            Mock::given(method("GET"))
                .and(path(manifest_path.clone()))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(manifest.clone()))
                .mount(&upstream)
                .await;
        };
        mount_common().await;
        Mock::given(method("HEAD"))
            .and(path(manifest_path.clone()))
            .respond_with(ResponseTemplate::new(200))
            .mount(&upstream)
            .await;
        let dir = tempdir().unwrap();
        let (app, uri) = expired_tag_server(&upstream, dir.path()).await;

        // 確認の答えは 1 回目が `probe_status`、以降は 429。1 回目の答えで判定する。
        upstream.reset().await;
        mount_common().await;
        Mock::given(method("HEAD"))
            .and(path(manifest_path.clone()))
            .respond_with(ResponseTemplate::new(probe_status))
            .up_to_n_times(1)
            .mount(&upstream)
            .await;
        Mock::given(method("HEAD"))
            .and(path(manifest_path.clone()))
            .respond_with(ResponseTemplate::new(429))
            .mount(&upstream)
            .await;

        let (status, _, body) = server_get(&app, &uri).await;
        if (body == manifest) != serve_stored {
            wrong.push(format!("HEAD {probe_status} -> {status}"));
        }
    }
    assert!(wrong.is_empty(), "期待と異なる応答:\n{}", wrong.join("\n"));
}

/// REQ-0013 / REQ-0110: 再起動後の最初の認証方式の確認（`GET /v2/`）の答えも状態
/// コードで決める。429 だけが保存済みの内容を返せる。
#[tokio::test]
async fn version_check_status_after_restart_decides_whether_stored_content_is_served() {
    let mut wrong = Vec::new();
    for (check_status, serve_stored) in [
        (401, false),
        (403, false),
        (404, false),
        (410, false),
        (429, true),
        (503, false),
    ] {
        let manifest = server_manifest();
        let upstream = serving_upstream(&manifest, b"x").await;
        let dir = tempdir().unwrap();
        first_run_fetching_latest(dir.path(), &upstream, &manifest).await;
        let uri = format!("/v2/{SERVER_REPO}/manifests/latest");

        upstream.reset().await;
        Mock::given(method("GET"))
            .and(path("/v2/"))
            .respond_with(ResponseTemplate::new(check_status))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&upstream)
            .await;
        let app = build_router_shared(server_state(
            dir.path(),
            &upstream.uri(),
            Some(Duration::ZERO),
        ));
        let (status, _, body) = server_get(&app, &uri).await;
        if (body == manifest) != serve_stored {
            wrong.push(format!("GET /v2/ {check_status} -> {status}"));
        }
    }
    assert!(wrong.is_empty(), "期待と異なる応答:\n{}", wrong.join("\n"));
}

/// タグの再検証で `HEAD` に `head_status` を返し、`GET` は `get` を返す上流へ
/// 切り替える。
async fn switch_upstream_to_refused_head(
    upstream: &MockServer,
    head_status: u16,
    get: ResponseTemplate,
) {
    switch_upstream_for_head_revalidation(upstream, ResponseTemplate::new(head_status), None).await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{SERVER_REPO}/manifests/latest")))
        .respond_with(get)
        .mount(upstream)
        .await;
}

/// `HEAD` の状態コードに対応する、クライアントへの応答。
fn status_for_refused_head(head_status: u16) -> axum::http::StatusCode {
    match head_status {
        401 => axum::http::StatusCode::FORBIDDEN,
        other => axum::http::StatusCode::from_u16(other).unwrap(),
    }
}

/// REQ-0110 / REQ-0111: 再検証の `HEAD` が 4xx / 5xx（429 / 405 / 501 を除く）で、続く
/// `GET` が成功しない時は、保存済みの内容を返さない。`GET` で答えを得られない（429、時間切れ）
/// なら `HEAD` の状態コード、`GET` がエラーならその状態コード、使えない応答なら 502。
/// クライアントの `GET` と `HEAD` で同じ。
#[tokio::test]
async fn refused_head_decides_the_response_when_get_does_not_succeed() {
    let mut wrong = Vec::new();
    for head_status in [400u16, 401, 403, 404, 410, 451, 500, 502, 503, 504] {
        let gets = [
            ("429", ResponseTemplate::new(429), None),
            ("503", ResponseTemplate::new(503), Some(503)),
            (
                "時間切れ",
                ResponseTemplate::new(200).set_delay(Duration::from_secs(60)),
                None,
            ),
            (
                "形式不正のダイジェスト",
                ResponseTemplate::new(200)
                    .set_body_bytes(server_manifest())
                    .insert_header("Docker-Content-Digest", "sha256:garbage"),
                Some(502),
            ),
        ];
        for (get_name, get, get_decides) in gets {
            let manifest = server_manifest();
            let upstream = serving_upstream(&manifest, b"x").await;
            let dir = tempdir().unwrap();
            let app = build_router_shared(server_state_with_short_read_and_zero_ttl(
                dir.path(),
                &upstream.uri(),
            ));
            let uri = format!("/v2/{SERVER_REPO}/manifests/latest");
            assert_eq!(server_get(&app, &uri).await.0, axum::http::StatusCode::OK);

            switch_upstream_to_refused_head(&upstream, head_status, get).await;
            for client_method in ["GET", "HEAD"] {
                let response = app
                    .clone()
                    .oneshot(
                        axum::http::Request::builder()
                            .method(client_method)
                            .uri(&uri)
                            .body(axum::body::Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = response.status();
                let has_digest = response.headers().contains_key("docker-content-digest");
                let expected = get_decides.map_or(status_for_refused_head(head_status), |get| {
                    axum::http::StatusCode::from_u16(get).unwrap()
                });
                if status != expected || has_digest {
                    wrong.push(format!(
                        "{client_method}: HEAD {head_status} / GET {get_name} -> {status}"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "期待と異なる応答:\n{}", wrong.join("\n"));
}

/// REQ-0013 / REQ-0110: 同時の要求のそれぞれと、再起動後の要求も、`HEAD` の
/// 状態コードで応答する。
#[tokio::test]
async fn refused_head_decides_concurrent_requests_and_requests_after_restart() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    first_run_fetching_latest(dir.path(), &upstream, &manifest).await;
    switch_upstream_to_refused_head(&upstream, 404, ResponseTemplate::new(429)).await;
    let app = build_router_shared(server_state(
        dir.path(),
        &upstream.uri(),
        Some(Duration::ZERO),
    ));
    let uri = format!("/v2/{SERVER_REPO}/manifests/latest");

    let requests: Vec<_> = (0..8)
        .map(|_| {
            let (app, uri) = (app.clone(), uri.clone());
            tokio::spawn(async move { server_get(&app, &uri).await })
        })
        .collect();
    for request in requests {
        let (status, _, body) = request.await.unwrap();
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        assert_ne!(body, manifest);
    }
}

/// REQ-0110: `HEAD` の 429 と、`HEAD` に対応しないことを示す 405 / 501 は、
/// `GET` が 429 なら応答を左右せず、保存済みの内容を返す。`GET` がエラーなら、`HEAD` に
/// かかわらず `GET` の状態コードを返す。
#[tokio::test]
async fn other_head_failures_leave_stale_to_the_get_result() {
    for head_status in [405u16, 429, 501] {
        for get_status in [429u16, 503] {
            let manifest = server_manifest();
            let upstream = serving_upstream(&manifest, b"x").await;
            let dir = tempdir().unwrap();
            let (app, uri) = expired_tag_server(&upstream, dir.path()).await;

            let get = ResponseTemplate::new(get_status);
            switch_upstream_to_refused_head(&upstream, head_status, get).await;
            let (status, headers, body) = server_get(&app, &uri).await;
            let context = format!("HEAD {head_status} / GET {get_status}");
            if get_status == 429 {
                assert_eq!(status, axum::http::StatusCode::OK, "{context}");
                assert_eq!(body, manifest);
                assert!(headers.contains_key(axum::http::header::WARNING));
            } else {
                assert_eq!(status.as_u16(), get_status, "{context}");
            }
        }
    }
}

/// タグへの `HEAD` に、非対応（405）を返す。
async fn reject_head_as_unsupported(upstream: &MockServer, reference: &str) {
    Mock::given(method("HEAD"))
        .and(path(format!("/v2/{SERVER_REPO}/manifests/{reference}")))
        .respond_with(ResponseTemplate::new(405))
        .mount(upstream)
        .await;
}

/// 短い読み取りの期限と、有効期間 0、エラーを記録しないサーバ状態。
fn server_state_with_short_read_and_zero_ttl(
    root: &std::path::Path,
    upstream_uri: &str,
) -> Arc<AppState> {
    let state = Arc::into_inner(server_state_with_read_timeout(root, upstream_uri)).unwrap();
    Arc::new(
        state
            .with_tag_manifest_ttl(Duration::ZERO)
            .with_upstream_error_ttl(Duration::ZERO),
    )
}

/// 保存済みの内容が無ければ、上流に届かない時は従来どおり 502 を返す。
#[tokio::test]
async fn uncached_content_is_bad_gateway_while_upstream_is_down() {
    // 待ち受けのない（接続が拒否される）アドレス。
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let uri = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(dir.path(), &uri, None));

    for request in [
        format!("/v2/{SERVER_REPO}/manifests/latest"),
        format!("/v2/{SERVER_REPO}/blobs/{}", digest_of(b"x")),
    ] {
        assert_eq!(
            server_get(&app, &request).await.0,
            axum::http::StatusCode::BAD_GATEWAY,
            "{request}"
        );
    }
}

/// `?ns=` で設定順序が後の上流の内容を保存した後、`?ns=` の無い要求は、従来どおり
/// 設定順序が先の上流の内容を返す（REQ-0007）。保存済みの内容を先に探す時に、
/// 後ろの上流の状態へ落ちてはいけない。
#[tokio::test]
async fn name_collision_keeps_the_configured_order_when_a_later_upstream_is_cached() {
    let first_manifest = server_manifest();
    let second_manifest = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","size":0},"layers":[]}"#.to_vec();
    let first = serving_upstream(&first_manifest, b"x").await;
    let second = serving_upstream(&second_manifest, b"x").await;
    let dir = tempdir().unwrap();
    let config = RoutingConfig {
        upstreams: vec![
            Upstream::new("docker.io", first.uri()),
            Upstream::new("ghcr.io", second.uri()),
        ],
        probe_timeout: Duration::from_secs(2),
        ..Default::default()
    };
    let app = build_router_shared(Arc::new(AppState::new(config, dir.path())));

    // 後ろの上流だけを `?ns=` で温める
    let (status, _, body) = server_get(
        &app,
        &format!("/v2/{SERVER_REPO}/manifests/latest?ns=ghcr.io"),
    )
    .await;
    assert_eq!(
        (status, body),
        (axum::http::StatusCode::OK, second_manifest)
    );

    let (status, _, body) = server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/latest")).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(
        body, first_manifest,
        "設定順序が先の上流ではなく、`?ns=` で保存した後ろの上流の内容を返している"
    );
}

/// 上流が停止ではなく拒否・不存在・想定外の応答を返す時に、保存済みの内容を stale
/// として返さない。存在確認の失敗を「一時的な不調」と混同すると、非公開化された
/// 内容を配信し続ける抜け道になる。
#[tokio::test]
async fn stale_is_not_served_when_the_probe_is_denied_and_the_fetch_is_missing_or_refused() {
    // (存在確認の応答, マニフェスト取得の応答)
    let cases: [(u16, &str, u16, &str); 3] = [
        // 認証の方式を示さない 401、取得は「存在しない」で隠す
        (
            401,
            "",
            404,
            r#"{"errors":[{"code":"NAME_UNKNOWN","message":"x"}]}"#,
        ),
        // 403、取得も OCI の封筒だが、認可系ではないコード
        (
            403,
            "",
            403,
            r#"{"errors":[{"code":"TOOMANYREQUESTS","message":"x"}]}"#,
        ),
        // 想定外の 3xx 以外の 4xx
        (410, "", 404, ""),
    ];
    for (probe_status, probe_body, fetch_status, fetch_body) in cases {
        let manifest = server_manifest();
        let upstream = serving_upstream(&manifest, b"x").await;
        let dir = tempdir().unwrap();
        let app = build_router_shared(server_state(
            dir.path(),
            &upstream.uri(),
            Some(Duration::ZERO),
        ));
        let uri = format!("/v2/{SERVER_REPO}/manifests/latest");
        assert_eq!(server_get(&app, &uri).await.0, axum::http::StatusCode::OK);

        upstream.reset().await;
        Mock::given(method("GET"))
            .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
            .respond_with(ResponseTemplate::new(probe_status).set_body_string(probe_body))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(fetch_status).set_body_string(fetch_body))
            .mount(&upstream)
            .await;

        let (status, headers, body) = server_get(&app, &uri).await;
        assert_ne!(
            body, manifest,
            "存在確認 {probe_status} / 取得 {fetch_status} で保存済みの内容を配信している: {status} {headers:?}"
        );
    }
}

/// 設定に無い上流を `?ns=` に指定した要求は、保存済みの内容があっても 400。
#[tokio::test]
async fn unknown_namespace_is_bad_request_even_when_the_content_is_stored() {
    let manifest = server_manifest();
    let blob = b"layer-bytes".to_vec();
    let upstream = serving_upstream(&manifest, &blob).await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
    for uri in [
        format!("/v2/{SERVER_REPO}/manifests/{}", digest_of(&manifest)),
        format!("/v2/{SERVER_REPO}/blobs/{}", digest_of(&blob)),
    ] {
        assert_eq!(server_get(&app, &uri).await.0, axum::http::StatusCode::OK);
        assert_eq!(
            server_get(&app, &format!("{uri}?ns=nope.example")).await.0,
            axum::http::StatusCode::BAD_REQUEST,
            "{uri}"
        );
    }
}

/// REQ-0035: 保存済みの blob への Range 要求（上流へ問い合わせずに返す経路）も、
/// 指定された範囲だけを 206 で返す。
#[tokio::test]
async fn range_request_on_a_stored_blob_returns_partial_content_without_the_upstream() {
    let manifest = server_manifest();
    let blob = b"0123456789".to_vec();
    let upstream = serving_upstream(&manifest, &blob).await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
    let uri = format!("/v2/{SERVER_REPO}/blobs/{}", digest_of(&blob));
    assert_eq!(server_get(&app, &uri).await.0, axum::http::StatusCode::OK);
    let before = upstream.received_requests().await.unwrap().len();

    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(&uri)
                .header("Range", "bytes=2-5")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        response
            .headers()
            .get("content-range")
            .and_then(|value| value.to_str().ok()),
        Some("bytes 2-5/10")
    );
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(&body[..], b"2345");
    assert_eq!(upstream.received_requests().await.unwrap().len(), before);
}

/// REQ-0033: 保存済みの内容に `mediaType` が無くても、提供できるメディアタイプと
/// `Accept` の交差が空なら 406 を返す（保存済みの内容を先に返す経路でも）。
#[tokio::test]
async fn stored_tag_without_media_type_is_not_acceptable_for_a_disjoint_accept() {
    let manifest = br#"{"schemaVersion":2,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":0},"layers":[]}"#.to_vec();
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
    let uri = format!("/v2/{SERVER_REPO}/manifests/latest");
    assert_eq!(server_get(&app, &uri).await.0, axum::http::StatusCode::OK);

    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(&uri)
                .header("Accept", "text/plain")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::NOT_ACCEPTABLE);
}

/// 存在確認が打ち切られた上流が、再取得の途中でも応答しない時は、再取得を存在確認と
/// 同じ待ち時間で打ち切り、保存済みの内容を stale として返す。打ち切らないと、
/// 保存済みの内容があっても応答が返らない。
#[tokio::test]
async fn expired_tag_manifest_is_served_stale_when_the_refetch_hangs() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(
        dir.path(),
        &upstream.uri(),
        Some(Duration::ZERO),
    ));
    let uri = format!("/v2/{SERVER_REPO}/manifests/latest");
    assert_eq!(server_get(&app, &uri).await.0, axum::http::StatusCode::OK);

    // 存在確認は応答せず、取得は接続を受け付けたまま応答しない
    upstream.reset().await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(60)))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(60)))
        .mount(&upstream)
        .await;

    let started = std::time::Instant::now();
    let (status, headers, body) = server_get(&app, &uri).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, manifest);
    assert!(headers.get("warning").is_some(), "{headers:?}");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "再取得を打ち切っていない: {:?}",
        started.elapsed()
    );
}

// ---------------------------------------------------------------------------
// 保存領域（`storage::Layout`）との結線。Issue #14
//
// 配信した内容の参照が `Layout` の索引へ記録され、容量による退避が実際の
// 配信経路で効くことを、HTTP 要求として確かめる。
// ---------------------------------------------------------------------------

/// 上限を指定して `AppState` を組み立てる。
fn capped_server_state(root: &std::path::Path, upstream_uri: &str, capacity: u64) -> Arc<AppState> {
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", upstream_uri.to_string())],
        probe_timeout: Duration::from_secs(2),
        ..Default::default()
    };
    Arc::new(AppState::new(config, root).with_storage_capacity(capacity))
}

async fn mount_blob(upstream: &MockServer, content: &[u8]) {
    Mock::given(method("GET"))
        .and(path(format!(
            "/v2/{SERVER_REPO}/blobs/{}",
            digest_of(content)
        )))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.to_vec()))
        .mount(upstream)
        .await;
}

fn blob_uri(content: &[u8]) -> String {
    format!("/v2/{SERVER_REPO}/blobs/{}", digest_of(content))
}

/// REQ-0023: 配信したマニフェストと blob の参照が、保存領域の索引に記録される
/// （記録が無いと容量の合計にも退避の対象にも入らない）。
#[tokio::test]
async fn served_manifest_and_blob_are_recorded_in_the_storage_index() {
    let manifest = server_manifest();
    let blob = b"layer-bytes".to_vec();
    let upstream = serving_upstream(&manifest, &blob).await;
    let dir = tempdir().unwrap();
    let state = server_state(dir.path(), &upstream.uri(), None);
    let app = build_router_shared(Arc::clone(&state));

    assert_eq!(
        server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/latest"))
            .await
            .0,
        axum::http::StatusCode::OK
    );
    assert_eq!(
        server_get(&app, &blob_uri(&blob)).await.0,
        axum::http::StatusCode::OK
    );

    assert_eq!(
        state.layout().stored_bytes(),
        (manifest.len() + blob.len()) as u64
    );
}

/// REQ-0023 / REQ-0028: 上限を超えると、維持管理が最も古い blob を退避し、
/// 次の要求ではサーバが上流から取得し直して返す。
#[tokio::test]
async fn evicted_blob_is_refetched_by_the_server() {
    let manifest = server_manifest();
    let (a, b) = (vec![0xAAu8; 100], vec![0xBBu8; 100]);
    let upstream = serving_upstream(&manifest, &a).await;
    mount_blob(&upstream, &b).await;
    let dir = tempdir().unwrap();
    let state = capped_server_state(dir.path(), &upstream.uri(), 150);
    let app = build_router_shared(Arc::clone(&state));

    assert_eq!(
        server_get(&app, &blob_uri(&a)).await.0,
        axum::http::StatusCode::OK
    );
    assert_eq!(
        server_get(&app, &blob_uri(&b)).await.0,
        axum::http::StatusCode::OK
    );
    state.layout().run_maintenance_once().await.unwrap();
    let on_disk = |content: &[u8]| {
        dir.path()
            .join("blobs/sha256")
            .join(digest_of(content).strip_prefix("sha256:").unwrap())
            .exists()
    };
    assert!(!on_disk(&a), "上限を超えたのに最も古い blob が残っている");
    assert!(on_disk(&b));

    let (status, _, body) = server_get(&app, &blob_uri(&a)).await;

    assert_eq!((status, body), (axum::http::StatusCode::OK, a.clone()));
    assert!(on_disk(&a), "退避された blob が取得し直されていない");
}

/// REQ-0023: 保存済みの blob への命中（上流へ問い合わせない配信）も最終参照
/// 時刻を更新する。最近命中した blob は、保存の順が古くても退避されない。
#[tokio::test]
async fn a_cache_hit_through_the_server_keeps_the_blob_from_eviction() {
    let manifest = server_manifest();
    let (a, b, c) = (vec![1u8; 100], vec![2u8; 100], vec![3u8; 100]);
    let upstream = serving_upstream(&manifest, &a).await;
    mount_blob(&upstream, &b).await;
    mount_blob(&upstream, &c).await;
    let dir = tempdir().unwrap();
    let state = capped_server_state(dir.path(), &upstream.uri(), 250);
    let app = build_router_shared(Arc::clone(&state));

    for content in [&a, &b] {
        server_get(&app, &blob_uri(content)).await;
    }
    server_get(&app, &blob_uri(&a)).await; // 命中。a が b より新しくなる
    server_get(&app, &blob_uri(&c)).await;
    state.layout().run_maintenance_once().await.unwrap();

    let on_disk = |content: &[u8]| {
        dir.path()
            .join("blobs/sha256")
            .join(digest_of(content).strip_prefix("sha256:").unwrap())
            .exists()
    };
    assert!(on_disk(&a), "命中した blob が退避された");
    assert!(!on_disk(&b), "最も古い blob が残っている");
    assert!(on_disk(&c));
}

/// タグ参照のマニフェストを、指定した `Docker-Content-Digest`（`None` なら
/// ヘッダ無し）付きで返す上流を用意する。
async fn tag_upstream_with_digest_header(
    manifest: &[u8],
    digest_header: Option<&str>,
) -> MockServer {
    let server = serving_upstream(manifest, b"x").await;
    server.reset().await;
    for (route, body) in [
        ("/v2/".to_string(), String::new()),
        (format!("/v2/{SERVER_REPO}/tags/list"), "{}".to_string()),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
    }
    let mut response = ResponseTemplate::new(200).set_body_bytes(manifest.to_vec());
    if let Some(digest) = digest_header {
        response = response.insert_header("Docker-Content-Digest", digest);
    }
    Mock::given(method("GET"))
        .and(path(format!("/v2/{SERVER_REPO}/manifests/latest")))
        .respond_with(response)
        .mount(&server)
        .await;
    server
}

/// REQ-0076: タグ指定で取得したマニフェストの `Docker-Content-Digest` が受信内容の
/// ダイジェストと食い違う時、内容を保存せず誤りを返す。食い違う内容は次の要求でも
/// 返さない（有効期間内の保存済みとして残らない）。
#[tokio::test]
async fn tag_manifest_with_mismatched_digest_header_is_rejected_and_not_stored() {
    let manifest = server_manifest();
    let wrong = digest_of(b"some other manifest");
    let upstream = tag_upstream_with_digest_header(&manifest, Some(&wrong)).await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
    let uri = format!("/v2/{SERVER_REPO}/manifests/latest");

    let (status, _, body) = server_get(&app, &uri).await;
    assert_eq!(status, axum::http::StatusCode::BAD_GATEWAY);
    assert_ne!(body, manifest);
    // 内容は保存されない（どちらのダイジェストでも）
    for d in [&wrong, &digest_of(&manifest)] {
        let hex = d.strip_prefix("sha256:").unwrap();
        assert!(!dir.path().join("blobs/sha256").join(hex).exists());
    }

    // 次の要求でも保存内容として返さず、上流へ取り直して同じく拒否する
    let (status, _, _) = server_get(&app, &uri).await;
    assert_eq!(status, axum::http::StatusCode::BAD_GATEWAY);
}

/// REQ-0076: 食い違いを検出した時は、保存済みの古い内容による stale 応答にも
/// 切り替えない（上流は到達不能ではなく、応答が信用できないため）。
#[tokio::test]
async fn tag_manifest_digest_mismatch_is_not_masked_by_stale_content() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(
        dir.path(),
        &upstream.uri(),
        Some(Duration::ZERO),
    ));
    let uri = format!("/v2/{SERVER_REPO}/manifests/latest");
    let (status, _, _) = server_get(&app, &uri).await;
    assert_eq!(status, axum::http::StatusCode::OK);

    // 期限切れの後、上流が食い違うダイジェストを付けて返すようになる
    upstream.reset().await;
    for (route, body) in [
        ("/v2/".to_string(), String::new()),
        (format!("/v2/{SERVER_REPO}/tags/list"), "{}".to_string()),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&upstream)
            .await;
    }
    Mock::given(method("GET"))
        .and(path(format!("/v2/{SERVER_REPO}/manifests/latest")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(manifest.clone())
                .insert_header("Docker-Content-Digest", digest_of(b"tampered").as_str()),
        )
        .mount(&upstream)
        .await;
    let (status, _, _) = server_get(&app, &uri).await;
    assert_eq!(status, axum::http::StatusCode::BAD_GATEWAY);
}

/// REQ-0110 / REQ-0111: 形式が不正な `Docker-Content-Digest`（アルゴリズムを欠く等）は
/// 使えない応答であり、応答なしでも 429 でもないので、保存済みの内容を返さず 502。
#[tokio::test]
async fn tag_manifest_with_malformed_digest_header_is_not_served_stale() {
    // アルゴリズム名すら無いもの、アルゴリズム名は正しいが値が不正なもの、値が空のもの。
    // 後の 2 つでも `VerificationError` になるため、形式で区別する必要がある。
    for malformed in ["garbage", "sha256:garbage", "sha256:"] {
        let manifest = server_manifest();
        let upstream = serving_upstream(&manifest, b"x").await;
        let dir = tempdir().unwrap();
        let app = build_router_shared(server_state(
            dir.path(),
            &upstream.uri(),
            Some(Duration::ZERO),
        ));
        let uri = format!("/v2/{SERVER_REPO}/manifests/latest");
        let (status, _, _) = server_get(&app, &uri).await;
        assert_eq!(status, axum::http::StatusCode::OK);

        // 期限切れの後、上流が形式不正のダイジェストを付けて返すようになる
        upstream.reset().await;
        for (route, body) in [
            ("/v2/".to_string(), String::new()),
            (format!("/v2/{SERVER_REPO}/tags/list"), "{}".to_string()),
        ] {
            Mock::given(method("GET"))
                .and(path(route))
                .respond_with(ResponseTemplate::new(200).set_body_string(body))
                .mount(&upstream)
                .await;
        }
        Mock::given(method("GET"))
            .and(path(format!("/v2/{SERVER_REPO}/manifests/latest")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(manifest.clone())
                    .insert_header("Docker-Content-Digest", malformed),
            )
            .mount(&upstream)
            .await;
        reject_head_as_unsupported(&upstream, "latest").await;
        let (status, _, body) = server_get(&app, &uri).await;
        assert_eq!(status, axum::http::StatusCode::BAD_GATEWAY, "{malformed}");
        assert_ne!(body, manifest, "{malformed}");
    }
}

/// REQ-0076: 一致する `Docker-Content-Digest` なら通常どおり保存・配信する。
#[tokio::test]
async fn tag_manifest_with_matching_digest_header_is_stored_and_served() {
    let manifest = server_manifest();
    let digest = digest_of(&manifest);
    let upstream = tag_upstream_with_digest_header(&manifest, Some(&digest)).await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
    let uri = format!("/v2/{SERVER_REPO}/manifests/latest");

    let (status, headers, body) = server_get(&app, &uri).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, manifest);
    assert_eq!(
        headers
            .get("Docker-Content-Digest")
            .and_then(|v| v.to_str().ok()),
        Some(digest.as_str())
    );
    let hex = digest.strip_prefix("sha256:").unwrap();
    assert!(dir.path().join("blobs/sha256").join(hex).exists());
}

// タグの再検証状態の再起動後の保持（REQ-0107）。
//
// 「再起動」は、同じデータディレクトリに対して `AppState` を作り直すことで
// 表す。`index.redb` は同時に 1 か所しか開けないので、先に作った状態は
// 破棄してから作り直す。

/// 最初の起動でタグ `latest` を取得して保存し、索引を書き出して終了する。
async fn first_run_fetching_latest(dir: &std::path::Path, upstream: &MockServer, manifest: &[u8]) {
    let state = server_state(dir, &upstream.uri(), None);
    let app = build_router_shared(state.clone());
    let (status, _, body) = server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/latest")).await;
    assert_eq!(
        (status, body.as_slice()),
        (axum::http::StatusCode::OK, manifest)
    );
    state.layout().flush_access().await.unwrap();
}

/// REQ-0107: 再起動の直後でも、有効期間内のタグは上流へ問い合わせない（`HEAD` も
/// `GET` も 0 回）。
#[tokio::test]
async fn fresh_tag_state_survives_restart_through_the_server() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    first_run_fetching_latest(dir.path(), &upstream, &manifest).await;
    upstream.reset().await;

    let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
    let (status, _, body) = server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/latest")).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, manifest);
    assert!(
        upstream.received_requests().await.unwrap().is_empty(),
        "再起動後に有効期間内のタグを上流へ問い合わせている"
    );
}

/// REQ-0107 / REQ-0011: 有効期間を過ぎていれば、再起動後でも上流へ再検証する。
#[tokio::test]
async fn expired_tag_state_is_revalidated_after_restart_through_the_server() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    first_run_fetching_latest(dir.path(), &upstream, &manifest).await;
    upstream.reset().await;
    switch_upstream_for_head_revalidation(
        &upstream,
        ResponseTemplate::new(200).insert_header("Docker-Content-Digest", digest_of(&manifest)),
        Some(&manifest),
    )
    .await;

    // 有効期間 0（常に期限切れ）で再起動する。
    let app = build_router_shared(server_state(
        dir.path(),
        &upstream.uri(),
        Some(Duration::ZERO),
    ));
    let (status, _, body) = server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/latest")).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, manifest);
    let heads = upstream
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| {
            request.method.as_str() == "HEAD"
                && request.url.path() == format!("/v2/{SERVER_REPO}/manifests/latest")
        })
        .count();
    assert_eq!(heads, 1, "期限切れのタグを再検証していない");
}

/// REQ-0107: 保存時刻が現在より未来（時計が戻った）の状態は信用せず、上流へ
/// 問い合わせる。
#[tokio::test]
async fn tag_state_saved_in_the_future_is_not_trusted_after_restart() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    first_run_fetching_latest(dir.path(), &upstream, &manifest).await;
    {
        let index = oci_cache::storage::AccessIndex::open(dir.path().join("index.redb")).unwrap();
        let mut states = index.load_tag_states().unwrap();
        assert_eq!(states.len(), 1, "再検証状態が永続化されていない");
        let mut state = states.remove(0);
        state.fetched_at_unix_ms += 24 * 60 * 60 * 1000;
        index.record_tag_state(&state);
        index.flush().unwrap();
    }
    upstream.reset().await;
    switch_upstream_for_head_revalidation(
        &upstream,
        ResponseTemplate::new(200).insert_header("Docker-Content-Digest", digest_of(&manifest)),
        Some(&manifest),
    )
    .await;

    let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
    let (status, _, _) = server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/latest")).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert!(
        !upstream.received_requests().await.unwrap().is_empty(),
        "未来の時刻の状態を有効期間内として扱っている"
    );
}

/// REQ-0107 / REQ-0110: 保存時刻が未来の状態は読み捨てず期限切れとして読み込むので、
/// 再起動後に上流へ届かなくても、保存済みの内容を stale（Warning 110）で返せる。
#[tokio::test]
async fn tag_state_saved_in_the_future_is_served_stale_when_upstream_is_down() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    first_run_fetching_latest(dir.path(), &upstream, &manifest).await;
    {
        let index = oci_cache::storage::AccessIndex::open(dir.path().join("index.redb")).unwrap();
        let mut state = index.load_tag_states().unwrap().remove(0);
        state.fetched_at_unix_ms += 24 * 60 * 60 * 1000;
        index.record_tag_state(&state);
        index.flush().unwrap();
    }
    take_down(&upstream).await;

    let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
    let (status, headers, body) =
        server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/latest")).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, manifest);
    assert!(
        headers
            .get("warning")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("110")),
        "未来の時刻の状態が stale として返されていない: {headers:?}"
    );
}

/// REQ-0107: 上流の id と順序が同じでも接続先（`base_url`）が変わっていれば、
/// 旧い接続先で確かめたタグの再検証状態は使わず、新しい接続先へ問い合わせる。
#[tokio::test]
async fn tag_state_is_discarded_on_restart_when_upstream_base_url_changed() {
    let manifest = server_manifest();
    let old_upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    first_run_fetching_latest(dir.path(), &old_upstream, &manifest).await;

    // 同じ id・同じ順序で、接続先だけ別のサーバへ差し替えて再起動する。
    let new_upstream = serving_upstream(&manifest, b"x").await;
    let app = build_router_shared(server_state(dir.path(), &new_upstream.uri(), None));
    let (status, _, body) = server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/latest")).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, manifest);
    let asked = new_upstream
        .received_requests()
        .await
        .unwrap()
        .iter()
        .any(|request| request.url.path() == format!("/v2/{SERVER_REPO}/manifests/latest"));
    assert!(
        asked,
        "旧い接続先で検証した状態を新しい接続先でも使っている"
    );
}

/// REQ-0107: 秒で保存していた旧形式の値は誤って解釈せず読み捨てる。
#[tokio::test]
async fn legacy_second_based_tag_state_is_ignored() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    first_run_fetching_latest(dir.path(), &upstream, &manifest).await;
    {
        let db = redb::Database::create(dir.path().join("index.redb")).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let legacy: redb::TableDefinition<&str, (&str, u64)> =
                redb::TableDefinition::new("tag_state");
            let mut table = txn.open_table(legacy).unwrap();
            table
                .insert("a\0b\0c", ("sha256:x", 1_700_000_000u64))
                .unwrap();
        }
        txn.commit().unwrap();
    }
    let index = oci_cache::storage::AccessIndex::open(dir.path().join("index.redb")).unwrap();
    assert!(
        index
            .load_tag_states()
            .unwrap()
            .iter()
            .all(|state| state.digest != "sha256:x"),
        "旧形式の値を読み込んでいる"
    );
}

/// REQ-0107: 通常の停止前に呼ぶ `flush_pending` が、定期の書き出しを待たずに
/// 保留中のタグの再検証状態を `index.redb` へ書き出す。
#[tokio::test]
async fn flush_pending_writes_tag_state_before_shutdown() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    let state = server_state(dir.path(), &upstream.uri(), None);
    let app = build_router_shared(state.clone());
    let (status, _, _) = server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/latest")).await;
    assert_eq!(status, axum::http::StatusCode::OK);

    state.flush_pending().await.unwrap();
    drop(app);
    drop(state);

    let index = oci_cache::storage::AccessIndex::open(dir.path().join("index.redb")).unwrap();
    assert_eq!(index.load_tag_states().unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// REQ-0090: 上流との通信の期限
// ---------------------------------------------------------------------------

/// 短い読み取りの期限（1 秒）を課した状態で、サーバ（`build_router_shared`）を作る。
/// 存在確認の待ち時間（`probe_timeout`）は長くして、読み取りの期限だけが効く
/// ようにする。
fn server_state_with_read_timeout(root: &std::path::Path, upstream_uri: &str) -> Arc<AppState> {
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", upstream_uri.to_string())],
        probe_timeout: Duration::from_secs(60),
        ..Default::default()
    };
    let timeouts = UpstreamTimeouts {
        connect: Duration::from_secs(2),
        read: Duration::from_secs(1),
    };
    Arc::new(AppState::try_new_with_timeouts(config, root, timeouts).unwrap())
}

/// REQ-0090: 上流が応答を返さないまま止まっても、読み取りの期限で取得を打ち切り
/// 502 を返す（全体の期限は無く、止まっていなければ長い転送は続く）。打ち切った後は
/// 同じダイジェストの取得を妨げない（ダイジェストごとのロックを解放する）。
#[tokio::test]
async fn stalled_upstream_blob_fetch_is_cut_off_by_read_timeout_and_does_not_block_retry() {
    let manifest = server_manifest();
    let blob = b"layer-bytes".to_vec();
    let blob_uri = format!("/v2/{SERVER_REPO}/blobs/{}", digest_of(&blob));
    let upstream = serving_upstream(&manifest, &blob).await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state_with_read_timeout(dir.path(), &upstream.uri()));

    // blob の本体だけが、期限よりずっと長く応答しない
    Mock::given(method("GET"))
        .and(path(&blob_uri))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(30))
                .set_body_bytes(blob.clone()),
        )
        .with_priority(1)
        .mount(&upstream)
        .await;
    let started = std::time::Instant::now();
    let (status, _, _) = tokio::time::timeout(Duration::from_secs(15), server_get(&app, &blob_uri))
        .await
        .expect("読み取りの期限で打ち切られず、取得が止まったままになった");
    assert_eq!(status, axum::http::StatusCode::BAD_GATEWAY);
    assert!(started.elapsed() < Duration::from_secs(10));

    // 上流が回復したら、同じダイジェストをすぐ取得できる（ロックが残っていない）
    upstream.reset().await;
    let upstream = {
        // `reset` で応答が消えるので、通常の応答を戻す
        Mock::given(method("GET"))
            .and(path("/v2/"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(&blob_uri))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(blob.clone()))
            .mount(&upstream)
            .await;
        upstream
    };
    let _keep = &upstream;
    let (status, _, body) =
        tokio::time::timeout(Duration::from_secs(10), server_get(&app, &blob_uri))
            .await
            .expect("打ち切り後の同じダイジェストの取得がロックで止まった");
    assert_eq!((status, body), (axum::http::StatusCode::OK, blob));
}

/// REQ-0091 / REQ-0090: 応答しないまま止まった上流の取得が取得の枠を握り続けても、読み取りの
/// 期限で打ち切られて枠が空き、枠待ちだった別のダイジェストの取得が進む（枠は 1 件に絞る）。
#[tokio::test]
async fn stalled_upstream_releases_the_fetch_slot_within_the_read_timeout() {
    let stalled = b"blob the upstream never finishes sending".to_vec();
    let other = b"another blob that waits for the slot".to_vec();
    let upstream = serving_upstream(&server_manifest(), &stalled).await;
    mount_blob(&upstream, &other).await;
    Mock::given(method("GET"))
        .and(path(blob_uri(&stalled)))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(30))
                .set_body_bytes(stalled.clone()),
        )
        .with_priority(1)
        .mount(&upstream)
        .await;
    let dir = tempdir().unwrap();
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", upstream.uri())],
        probe_timeout: Duration::from_secs(60),
        ..Default::default()
    };
    let timeouts = UpstreamTimeouts {
        connect: Duration::from_secs(2),
        read: Duration::from_secs(1),
    };
    let state = AppState::try_new_with_timeouts(config, dir.path(), timeouts)
        .unwrap()
        .with_blob_fetch_limit_for_test(1);
    let app = build_router_shared(Arc::new(state));

    let first = tokio::spawn({
        let (app, uri) = (app.clone(), blob_uri(&stalled));
        async move { server_get(&app, &uri).await }
    });
    // 止まった取得が枠を握ってから、別のダイジェストを要求する（枠待ちになる）。
    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = std::time::Instant::now();
    let (status, _, body) =
        tokio::time::timeout(Duration::from_secs(10), server_get(&app, &blob_uri(&other)))
            .await
            .expect("止まった取得が枠を手放さず、別のダイジェストの取得が進まない");
    assert_eq!((status, body), (axum::http::StatusCode::OK, other.clone()));
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "読み取りの期限（1 秒）の頃に枠が空いていない"
    );
    let (first_status, _, _) = first.await.unwrap();
    assert_eq!(first_status, axum::http::StatusCode::BAD_GATEWAY);
}

/// REQ-0090: 接続は受けるが何も返さない上流（存在確認・認証方式の確認の段階）も、
/// 読み取りの期限で打ち切る（存在確認全体の待ち時間 `probe_timeout` に先んじる）。
#[tokio::test]
async fn silent_upstream_is_cut_off_by_read_timeout_before_probe_timeout() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("http://{}", listener.local_addr().unwrap());
    // 接続は受けて保持するだけで、一切応答しない
    let held = tokio::spawn(async move {
        let mut streams = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            streams.push(stream);
        }
    });
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state_with_read_timeout(dir.path(), &uri));

    let blob_uri = format!("/v2/{SERVER_REPO}/blobs/{}", digest_of(b"anything"));
    let started = std::time::Instant::now();
    let (status, _, _) = tokio::time::timeout(Duration::from_secs(15), server_get(&app, &blob_uri))
        .await
        .expect("応答しない上流への問い合わせが打ち切られなかった");
    assert_eq!(status, axum::http::StatusCode::BAD_GATEWAY);
    assert!(started.elapsed() < Duration::from_secs(10));
    held.abort();
}

/// REQ-0090: 上流が応答のヘッダを返した後、本文の途中で送るのを止めても、読み取りの
/// 期限で取得を打ち切り 502 を返す。途中までの内容は blob として保存せず、
/// ダイジェストごとのロックも残さないので、上流が回復したら同じダイジェストを取得できる。
#[tokio::test]
async fn upstream_that_stalls_mid_body_is_cut_off_without_storing_partial_blob() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let blob = vec![b'z'; 4096];
    let digest = digest_of(&blob);
    let blob_uri = format!("/v2/{SERVER_REPO}/blobs/{digest}");
    let healthy = Arc::new(AtomicBool::new(false));

    // 簡素な上流: `/v2/` には空の 200、blob には、回復するまで本文の途中で止まる応答を返す
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("http://{}", listener.local_addr().unwrap());
    let server = {
        let (blob, healthy, blob_uri) = (blob.clone(), healthy.clone(), blob_uri.clone());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (blob, healthy, blob_uri) = (blob.clone(), healthy.clone(), blob_uri.clone());
                tokio::spawn(async move {
                    let mut pending = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                            let request = String::from_utf8_lossy(&pending[..end]).to_string();
                            pending.drain(..end + 4);
                            let target = request.split_whitespace().nth(1).unwrap_or("");
                            if target == blob_uri {
                                let header = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                                    blob.len()
                                );
                                let _ = stream.write_all(header.as_bytes()).await;
                                if healthy.load(Ordering::SeqCst) {
                                    let _ = stream.write_all(&blob).await;
                                } else {
                                    let _ = stream.write_all(&blob[..16]).await;
                                    // 本文の途中で止まる（接続は閉じない）
                                    std::future::pending::<()>().await;
                                }
                            } else {
                                let _ = stream
                                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                                    .await;
                            }
                        }
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => pending.extend_from_slice(&buf[..n]),
                        }
                    }
                });
            }
        })
    };

    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state_with_read_timeout(dir.path(), &uri));
    let started = std::time::Instant::now();
    let (status, _, _) = tokio::time::timeout(Duration::from_secs(15), server_get(&app, &blob_uri))
        .await
        .expect("本文の途中で止まった上流の取得が打ち切られなかった");
    assert_eq!(status, axum::http::StatusCode::BAD_GATEWAY);
    assert!(started.elapsed() < Duration::from_secs(10));

    // 途中までの内容は blob として保存されない
    let stored = dir
        .path()
        .join("blobs/sha256")
        .join(digest.trim_start_matches("sha256:"));
    assert!(!stored.exists(), "途中までの blob が保存された");

    // 上流が回復したら、同じダイジェストをすぐ取得できる（ロックが残っていない）
    healthy.store(true, Ordering::SeqCst);
    let (status, _, body) =
        tokio::time::timeout(Duration::from_secs(10), server_get(&app, &blob_uri))
            .await
            .expect("打ち切り後の同じダイジェストの取得がロックで止まった");
    assert_eq!((status, body), (axum::http::StatusCode::OK, blob));
    // 保存先の見方が正しいこと（回復後は同じ場所に保存される）
    assert!(stored.exists(), "保存先の確認が実際の配置と合っていない");
    server.abort();
}

// ---------------------------------------------------------------------------
// REQ-0087（マニフェストの大きさの上限）/ REQ-0088（マニフェストとして保存した内容だけの応答）
// ---------------------------------------------------------------------------

/// 大きさがちょうど `total` バイトの、有効なマニフェスト（annotations で水増しする）。
fn manifest_of_size(total: usize) -> Vec<u8> {
    let head = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":0},"layers":[],"annotations":{"pad":""#;
    let tail = br#""}}"#;
    assert!(total > head.len() + tail.len());
    let mut content = head.to_vec();
    content.extend(std::iter::repeat_n(b'a', total - head.len() - tail.len()));
    content.extend_from_slice(tail);
    assert_eq!(content.len(), total);
    content
}

fn state_with_limit(root: &std::path::Path, upstream_uri: &str, limit: u64) -> Arc<AppState> {
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", upstream_uri.to_string())],
        probe_timeout: Duration::from_secs(2),
        ..Default::default()
    };
    Arc::new(AppState::new(config, root).with_max_manifest_size(limit))
}

/// 保存領域（`blobs/sha256/`）にあるファイルの数。
fn stored_blob_count(root: &std::path::Path) -> usize {
    std::fs::read_dir(root.join("blobs/sha256"))
        .map(|entries| entries.count())
        .unwrap_or(0)
}

fn blob_file(root: &std::path::Path, digest: &str) -> std::path::PathBuf {
    root.join("blobs/sha256")
        .join(digest.strip_prefix("sha256:").unwrap())
}

/// REQ-0087: タグで取得したマニフェストが上限を超える時、保存も中継もしない
/// （クライアントへは上流の失敗として 502）。再度要求しても同じ。
#[tokio::test]
async fn oversized_tag_manifest_is_neither_stored_nor_relayed() {
    let manifest = manifest_of_size(4096);
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(state_with_limit(dir.path(), &upstream.uri(), 2048));

    for _ in 0..2 {
        let (status, _, body) =
            server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/latest")).await;
        assert_eq!(status, axum::http::StatusCode::BAD_GATEWAY);
        assert!(body.is_empty(), "上限を超えた内容を中継している");
    }
    assert!(
        !blob_file(dir.path(), &digest_of(&manifest)).exists(),
        "上限を超えた内容を保存している"
    );
    assert_eq!(stored_blob_count(dir.path()), 0);
}

/// REQ-0087: ダイジェストで取得したマニフェストが上限を超える時も、保存も中継もしない。
#[tokio::test]
async fn oversized_digest_manifest_is_neither_stored_nor_relayed() {
    let manifest = manifest_of_size(4096);
    let digest = digest_of(&manifest);
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(state_with_limit(dir.path(), &upstream.uri(), 2048));

    let (status, _, body) =
        server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/{digest}")).await;
    assert_eq!(status, axum::http::StatusCode::BAD_GATEWAY);
    assert!(body.is_empty(), "上限を超えた内容を中継している");
    assert!(!blob_file(dir.path(), &digest).exists());
    assert_eq!(stored_blob_count(dir.path()), 0);
}

/// 長さを宣言せずに（分割転送で）本文を送り続ける上流。送り出した量を数える。
/// 受け手が読むのをやめて接続を閉じると、書き込みが失敗して止まる。
async fn spawn_endless_chunked_upstream() -> (
    String,
    Arc<std::sync::atomic::AtomicU64>,
    tokio::task::JoinHandle<()>,
) {
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const SEND_LIMIT: u64 = 256 * 1024 * 1024;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("http://{}", listener.local_addr().unwrap());
    let sent = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&sent);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buffer = [0u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => request.extend_from_slice(&buffer[..read]),
                    }
                }
                let line = String::from_utf8_lossy(&request);
                let target = line.split_whitespace().nth(1).unwrap_or("").to_string();
                if !target.contains("/manifests/") {
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                }
                if stream
                    .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let chunk = vec![b'a'; 64 * 1024];
                while counter.load(Ordering::SeqCst) < SEND_LIMIT {
                    let mut frame = format!("{:x}\r\n", chunk.len()).into_bytes();
                    frame.extend_from_slice(&chunk);
                    frame.extend_from_slice(b"\r\n");
                    if stream.write_all(&frame).await.is_err() {
                        return;
                    }
                    counter.fetch_add(chunk.len() as u64, Ordering::SeqCst);
                }
            });
        }
    });
    (uri, sent, handle)
}

/// REQ-0087: 長さを宣言しない（分割転送の）応答でも、読み進めながら上限で打ち切る。
/// 打ち切らずに最後まで読むと、主記憶を使い切られる。
#[tokio::test]
async fn oversized_manifest_with_chunked_body_is_cut_off_while_reading() {
    let (uri, sent, server) = spawn_endless_chunked_upstream().await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(state_with_limit(dir.path(), &uri, 1024 * 1024));

    let (status, _, body) = server_get(
        &app,
        &format!("/v2/{SERVER_REPO}/manifests/latest?ns=docker.io"),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::BAD_GATEWAY);
    assert!(body.is_empty());
    assert_eq!(
        stored_blob_count(dir.path()),
        0,
        "途中までの内容を保存している"
    );
    // 接続が閉じられて送り手が止まるまでの猶予を見て、上限に近い量で止まっていること。
    tokio::time::sleep(Duration::from_millis(300)).await;
    let sent = sent.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        sent < 64 * 1024 * 1024,
        "上限を超えても読み続けている（{sent} バイト）"
    );
    server.abort();
}

/// REQ-0087: 上限ちょうどの大きさは受け入れる（超えた時だけ拒む）。
#[tokio::test]
async fn manifest_exactly_at_the_limit_is_stored_and_relayed() {
    let manifest = manifest_of_size(2048);
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(state_with_limit(dir.path(), &upstream.uri(), 2048));

    let (status, _, body) = server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/latest")).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, manifest);
    assert!(blob_file(dir.path(), &digest_of(&manifest)).exists());
}

/// REQ-0087: 設定ファイルの `[cache] max_manifest_size` が、配信経路の上限として使われる。
#[tokio::test]
async fn manifest_limit_from_the_config_file_is_applied_to_the_server() {
    use oci_cache::config::Config;

    let small = manifest_of_size(600);
    let large = manifest_of_size(3000);
    let upstream = serving_upstream(&small, b"x").await;
    register_manifest(&upstream, SERVER_REPO, "large", &large).await;
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            "[storage]\npath = \"{}\"\n[cache]\nmax_manifest_size = \"2KiB\"\n",
            dir.path().join("data").display()
        ),
    )
    .unwrap();
    let mut config = Config::load(&config_path).unwrap();
    assert_eq!(config.max_manifest_size, 2048);
    config.routing = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", upstream.uri())],
        probe_timeout: Duration::from_secs(2),
        ..Default::default()
    };
    let app = build_router_shared(Arc::new(AppState::from_config(&config).unwrap()));

    let (status, _, body) = server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/latest")).await;
    assert_eq!((status, body), (axum::http::StatusCode::OK, small));
    let (status, _, _) = server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/large")).await;
    assert_eq!(status, axum::http::StatusCode::BAD_GATEWAY);
}

/// REQ-0087: 設定の既定は 4 MiB。0 や解釈できない値は起動を失敗させる。
#[test]
fn manifest_limit_defaults_to_4_mib_and_rejects_zero_or_garbage() {
    use oci_cache::config::Config;

    let dir = tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    let load = |body: &str| {
        std::fs::write(&config_path, body).unwrap();
        Config::load(&config_path)
    };
    assert_eq!(load("").unwrap().max_manifest_size, 4 * 1024 * 1024);
    assert_eq!(
        load("[cache]\nmax_manifest_size = \"8MiB\"\n")
            .unwrap()
            .max_manifest_size,
        8 * 1024 * 1024
    );
    assert!(load("[cache]\nmax_manifest_size = \"0\"\n").is_err());
    assert!(load("[cache]\nmax_manifest_size = \"0MiB\"\n").is_err());
    assert!(load("[cache]\nmax_manifest_size = \"big\"\n").is_err());
}

/// REQ-0087: 上限の範囲内でも入れ子の深い本文で、解析の資源を使い切られたり異常終了
/// したりしない。本文はそのまま保存して中継し、保存領域の回収も異常終了しない。
#[tokio::test]
async fn deeply_nested_manifest_is_relayed_as_bytes_without_crashing() {
    let depth = 10_000;
    let mut manifest = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":0},"layers":[],"annotations":{"deep":"#.to_vec();
    manifest.extend(std::iter::repeat_n(b'[', depth));
    manifest.extend(std::iter::repeat_n(b']', depth));
    manifest.extend_from_slice(b"}}");
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    let state = server_state(dir.path(), &upstream.uri(), None);
    let app = build_router_shared(state.clone());

    for _ in 0..2 {
        let (status, _, body) =
            server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/latest")).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(body, manifest);
    }
    // 参照を辿れない本文なので、回収は何も消さずに見送る（異常終了しない）。
    state.layout().collect_garbage().await.unwrap();
    assert!(blob_file(dir.path(), &digest_of(&manifest)).exists());
}

/// REQ-0087（保存済みの内容を読む側）: 保存後に上限を下げた時、上限を超える保存済みの
/// マニフェストは読んで返さない。
#[tokio::test]
async fn stored_manifest_over_a_lowered_limit_is_not_read() {
    let manifest = manifest_of_size(4096);
    let digest = digest_of(&manifest);
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    {
        let state = server_state(dir.path(), &upstream.uri(), None);
        let app = build_router_shared(state.clone());
        let (status, _, _) = server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/latest")).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        state.layout().flush_access().await.unwrap();
    }
    take_down(&upstream).await;

    let app = build_router_shared(state_with_limit(dir.path(), &upstream.uri(), 2048));
    let (status, _, body) =
        server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/{digest}")).await;
    assert_ne!(status, axum::http::StatusCode::OK);
    assert!(body.is_empty(), "上限を超える保存済みの内容を返している");
}

/// REQ-0088: blob として保存した内容は、たとえマニフェストの形をしていても、
/// manifests/<ダイジェスト> では返さない（上流がマニフェストとして返さない限り 404）。
#[tokio::test]
async fn stored_blob_is_not_served_as_a_manifest_by_digest() {
    // blob の内容がマニフェストの形をしている場合でも通さない。
    let content = server_manifest();
    let digest = digest_of(&content);
    let upstream = MockServer::start().await;
    register_anonymous_v2(&upstream).await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&upstream)
        .await;
    register_blob(&upstream, SERVER_REPO, &digest, &content).await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));

    let (status, _, body) = server_get(&app, &format!("/v2/{SERVER_REPO}/blobs/{digest}")).await;
    assert_eq!(
        (status, body),
        (axum::http::StatusCode::OK, content.clone())
    );
    assert!(blob_file(dir.path(), &digest).exists());

    let (status, headers, body) =
        server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/{digest}")).await;
    assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
    assert_ne!(body, content, "blob をマニフェストとして返している");
    assert!(headers.get("Docker-Content-Digest").is_none());
}

/// REQ-0088 / REQ-0087: 大きな blob を manifests/<ダイジェスト> で要求されても、
/// 読まず（主記憶に載せず）、返さない。
#[tokio::test]
async fn stored_blob_is_not_read_when_requested_as_a_manifest() {
    let content = manifest_of_size(64 * 1024);
    let digest = digest_of(&content);
    let upstream = MockServer::start().await;
    register_anonymous_v2(&upstream).await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&upstream)
        .await;
    register_blob(&upstream, SERVER_REPO, &digest, &content).await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(state_with_limit(dir.path(), &upstream.uri(), 1024));

    let (status, _, _) = server_get(&app, &format!("/v2/{SERVER_REPO}/blobs/{digest}")).await;
    assert_eq!(status, axum::http::StatusCode::OK);

    let (status, _, body) =
        server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/{digest}")).await;
    assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
    assert!(
        body.is_empty(),
        "大きな blob をマニフェストとして返している"
    );
}

/// REQ-0088: マニフェストとして保存した記録は再起動後も残り、上流へ問い合わせずに
/// ダイジェストで返せる。
#[tokio::test]
async fn manifest_record_survives_restart_through_the_server() {
    let manifest = server_manifest();
    let digest = digest_of(&manifest);
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    first_run_fetching_latest(dir.path(), &upstream, &manifest).await;
    upstream.reset().await;

    let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
    let (status, _, body) =
        server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/{digest}")).await;
    assert_eq!((status, body), (axum::http::StatusCode::OK, manifest));
    assert!(
        upstream.received_requests().await.unwrap().is_empty(),
        "再起動後に、記録済みのマニフェストを上流へ問い合わせている"
    );
}

/// この要求より前に保存された状態（マニフェストの記録が無い）を作る。タグが指す
/// Image Index・その子のマニフェストと、タグから辿れない別の内容（blob）を保存する。
async fn legacy_store(root: &std::path::Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    use oci_cache::storage::Layout;

    let child = server_manifest();
    let index = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{}","size":{}}}]}}"#,
        digest_of(&child),
        child.len()
    )
    .into_bytes();
    let stray = br#"{"schemaVersion":2,"layers":[]}"#.to_vec();
    let layout = Layout::new(root, Some(u64::MAX)).unwrap();
    layout.store_blob(&digest_of(&child), &child).await.unwrap();
    layout.store_blob(&digest_of(&index), &index).await.unwrap();
    layout.store_blob(&digest_of(&stray), &stray).await.unwrap();
    layout
        .put_tag("docker.io", SERVER_REPO, "latest", &digest_of(&index))
        .await
        .unwrap();
    layout.flush_access().await.unwrap();
    (index, child, stray)
}

/// REQ-0088: 記録の無い旧い保存は、起動時にタグから辿れるマニフェストだけが記録され、
/// 上流へ問い合わせずに返せる。タグから辿れない内容は記録されず、返さない。
#[tokio::test]
async fn legacy_stored_manifests_are_recorded_at_startup_and_served() {
    let dir = tempdir().unwrap();
    let (index, child, stray) = legacy_store(dir.path()).await;
    let upstream = MockServer::start().await;
    let state = server_state(dir.path(), &upstream.uri(), None);

    assert_eq!(state.backfill_manifest_records().await.unwrap(), 2);
    // 2 回目は記録済みなので何もしない。
    assert_eq!(state.backfill_manifest_records().await.unwrap(), 0);
    let app = build_router_shared(state);

    for expected in [&index, &child] {
        let (status, _, body) = server_get(
            &app,
            &format!("/v2/{SERVER_REPO}/manifests/{}", digest_of(expected)),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(&body, expected);
    }
    assert!(
        upstream.received_requests().await.unwrap().is_empty(),
        "記録した保存済みのマニフェストを上流へ問い合わせている"
    );
    let (status, _, body) = server_get(
        &app,
        &format!("/v2/{SERVER_REPO}/manifests/{}", digest_of(&stray)),
    )
    .await;
    assert_ne!(status, axum::http::StatusCode::OK);
    assert!(body.is_empty() || body != stray);
}

/// REQ-0088: 記録の無い保存済みの内容は読まずに上流へマニフェストとして取り直して確かめ、
/// 上流が返せばその時に記録して、以降は上流へ問い合わせずに返す。
#[tokio::test]
async fn stored_content_without_a_record_is_confirmed_with_the_upstream_as_a_manifest() {
    use oci_cache::storage::Layout;

    let manifest = server_manifest();
    let digest = digest_of(&manifest);
    let dir = tempdir().unwrap();
    {
        let layout = Layout::new(dir.path(), Some(u64::MAX)).unwrap();
        layout.store_blob(&digest, &manifest).await.unwrap();
        layout.flush_access().await.unwrap();
    }
    let upstream = serving_upstream(&manifest, b"x").await;
    let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
    let uri = format!("/v2/{SERVER_REPO}/manifests/{digest}");

    let (status, _, body) = server_get(&app, &uri).await;
    assert_eq!(
        (status, body.as_slice()),
        (axum::http::StatusCode::OK, manifest.as_slice())
    );
    let gets =
        |requests: &[wiremock::Request]| manifest_requests_count(requests, SERVER_REPO, &digest);
    assert_eq!(gets(&upstream.received_requests().await.unwrap()), 1);

    let (status, _, _) = server_get(&app, &uri).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(
        gets(&upstream.received_requests().await.unwrap()),
        1,
        "確かめて記録した後も、上流へ問い合わせている"
    );
}

/// REQ-0088 / US-004: 記録の無いダイジェスト参照のマニフェストを同時に何本要求されても、
/// 上流への GET は 1 回にまとまる（回数制限を消費しない）。まとまらないと、複数のノードが
/// 同じ `image@sha256:...` を同時に要求した時に、その数だけ上流へ問い合わせる。
#[tokio::test]
async fn concurrent_requests_for_an_unrecorded_digest_manifest_reach_the_upstream_once() {
    let manifest = server_manifest();
    let digest = digest_of(&manifest);
    let upstream = MockServer::start().await;
    register_anonymous_v2(&upstream).await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{SERVER_REPO}/manifests/{digest}")))
        .respond_with(
            // 同時の要求が確実に取得中に重なるよう、応答を遅らせる。
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(300))
                .set_body_bytes(manifest.clone()),
        )
        .expect(1)
        .mount(&upstream)
        .await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
    let uri = format!("/v2/{SERVER_REPO}/manifests/{digest}");

    let handles: Vec<_> = (0..8)
        .map(|_| {
            let (app, uri) = (app.clone(), uri.clone());
            tokio::spawn(async move { server_get(&app, &uri).await })
        })
        .collect();
    for handle in handles {
        let (status, _, body) = handle.await.unwrap();
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(body, manifest);
    }

    let gets = manifest_requests_count(
        &upstream.received_requests().await.unwrap(),
        SERVER_REPO,
        &digest,
    );
    assert_eq!(gets, 1, "同時の要求が 1 本にまとまっていない");
}

/// REQ-0087 / REQ-0110 / REQ-0111: タグで取得した新しい内容が上限を超えた時、その内容は
/// 保存も中継もしない。応答なしでも 429 でもないので、以前の保存済みの内容も返さず 502。
#[tokio::test]
async fn oversized_tag_revalidation_is_bad_gateway_and_stores_nothing_new() {
    let old_manifest = server_manifest();
    let upstream = serving_upstream(&old_manifest, b"x").await;
    let dir = tempdir().unwrap();
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", upstream.uri())],
        probe_timeout: Duration::from_secs(2),
        ..Default::default()
    };
    let app = build_router_shared(Arc::new(
        AppState::new(config, dir.path())
            .with_max_manifest_size(2048)
            .with_tag_manifest_ttl(Duration::ZERO),
    ));
    let uri = format!("/v2/{SERVER_REPO}/manifests/latest");
    let (status, _, body) = server_get(&app, &uri).await;
    assert_eq!((status, &body), (axum::http::StatusCode::OK, &old_manifest));

    // 上流のタグが、上限を超える内容を指すようになった。
    let oversized = manifest_of_size(4096);
    upstream.reset().await;
    for (route, response) in [
        ("/v2/".to_string(), ResponseTemplate::new(200)),
        (
            format!("/v2/{SERVER_REPO}/tags/list"),
            ResponseTemplate::new(200).set_body_string("{}"),
        ),
        (
            format!("/v2/{SERVER_REPO}/manifests/latest"),
            ResponseTemplate::new(200).set_body_bytes(oversized.clone()),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(response)
            .mount(&upstream)
            .await;
    }

    reject_head_as_unsupported(&upstream, "latest").await;

    let (status, _, body) = server_get(&app, &uri).await;
    assert_eq!(status, axum::http::StatusCode::BAD_GATEWAY);
    assert!(body != old_manifest, "保存済みの内容を返している");
    assert!(body != oversized, "上限を超えた内容を中継している");
    assert!(
        !blob_file(dir.path(), &digest_of(&oversized)).exists(),
        "上限を超えた内容を保存している"
    );
    assert_eq!(stored_blob_count(dir.path()), 1);
}

// ---------------------------------------------------------------------------
// REQ-0091 / REQ-0092: 同時に取得する blob の数の上限と、空き容量の下限
// ---------------------------------------------------------------------------

/// 上流が blob の要求を受けた時刻を記録し、`delay` だけ応答を遅らせる。
struct TimedBlob {
    content: Vec<u8>,
    delay: Duration,
    starts: Arc<std::sync::Mutex<Vec<std::time::Instant>>>,
}

impl wiremock::Respond for TimedBlob {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        self.starts.lock().unwrap().push(std::time::Instant::now());
        ResponseTemplate::new(200)
            .set_body_bytes(self.content.clone())
            .set_delay(self.delay)
    }
}

async fn mount_timed_blob(
    upstream: &MockServer,
    content: &[u8],
    delay: Duration,
    starts: &Arc<std::sync::Mutex<Vec<std::time::Instant>>>,
) {
    Mock::given(method("GET"))
        .and(path(format!(
            "/v2/{SERVER_REPO}/blobs/{}",
            digest_of(content)
        )))
        .respond_with(TimedBlob {
            content: content.to_vec(),
            delay,
            starts: Arc::clone(starts),
        })
        .mount(upstream)
        .await;
}

/// ある要求の受付から `window` の間に受け付けた要求の数（その要求を含む）の最大値。
/// 応答には最低でも `window` かかるので、同時に取得中だった数の下限になる。
fn max_overlap(starts: &[std::time::Instant], window: Duration) -> usize {
    starts
        .iter()
        .map(|a| {
            starts
                .iter()
                .filter(|b| *b >= a && b.duration_since(*a) < window)
                .count()
        })
        .max()
        .unwrap_or(0)
}

fn routing_to(upstream_uri: &str) -> RoutingConfig {
    RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", upstream_uri.to_string())],
        probe_timeout: Duration::from_secs(2),
        ..Default::default()
    }
}

async fn blob_requests_to(upstream: &MockServer, content: &[u8]) -> usize {
    let blob_path = format!("/v2/{SERVER_REPO}/blobs/{}", digest_of(content));
    upstream
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.method.as_str() == "GET" && request.url.path() == blob_path)
        .count()
}

/// REQ-0091: 異なるダイジェストの取得が上限を超えて同時に来た時、超えた分は空きが
/// できるまで待たされる（失敗しない）。上限を 2 に下げ、5 件を同時に要求して、
/// 上流が同時に受けた数が 2 を超えず、全て成功することを確かめる。
#[tokio::test]
async fn distinct_blob_fetches_beyond_the_limit_wait_for_a_free_slot() {
    let delay = Duration::from_millis(400);
    let upstream = serving_upstream(&server_manifest(), b"seed").await;
    let starts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let blobs: Vec<Vec<u8>> = (0..5)
        .map(|i| format!("distinct blob number {i}").into_bytes())
        .collect();
    for blob in &blobs {
        mount_timed_blob(&upstream, blob, delay, &starts).await;
    }
    let dir = tempdir().unwrap();
    let state =
        AppState::new(routing_to(&upstream.uri()), dir.path()).with_blob_fetch_limit_for_test(2);
    let app = build_router_shared(Arc::new(state));

    let responses = futures_util::future::join_all(blobs.iter().map(|blob| {
        let app = app.clone();
        let uri = blob_uri(blob);
        async move { server_get(&app, &uri).await }
    }))
    .await;

    for (blob, (status, _, body)) in blobs.iter().zip(responses) {
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(&body, blob, "待たされた取得も正しい内容を返す");
    }
    let starts = starts.lock().unwrap().clone();
    assert_eq!(starts.len(), 5);
    assert_eq!(
        max_overlap(&starts, delay),
        2,
        "上流が同時に受けた取得の数が、上限（2）と一致しない"
    );
}

/// REQ-0091: 待っている間にクライアントが接続を閉じた要求は、上流へ問い合わせず、
/// 取得の枠も減らさない（枠は取得を始めた時にだけ使う）。上限を 1 にして、取得中の
/// 1 件の後ろで待つ要求を取り消し、その後の取得が詰まらないことを確かめる。
#[tokio::test]
async fn a_waiting_blob_request_dropped_by_the_client_does_not_take_a_slot() {
    let upstream = serving_upstream(&server_manifest(), b"seed").await;
    let starts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let slow = b"slow blob holding the only slot".to_vec();
    let waiting = b"blob that waits for the slot".to_vec();
    let later = b"blob requested after the client gave up".to_vec();
    mount_timed_blob(&upstream, &slow, Duration::from_millis(700), &starts).await;
    mount_blob(&upstream, &waiting).await;
    mount_blob(&upstream, &later).await;
    let dir = tempdir().unwrap();
    let state =
        AppState::new(routing_to(&upstream.uri()), dir.path()).with_blob_fetch_limit_for_test(1);
    let app = build_router_shared(Arc::new(state));

    let slow_request = tokio::spawn({
        let app = app.clone();
        let uri = blob_uri(&slow);
        async move { server_get(&app, &uri).await }
    });
    for _ in 0..200 {
        if !starts.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        starts.lock().unwrap().len(),
        1,
        "取得中の 1 件が始まっていない"
    );

    let gave_up = tokio::time::timeout(
        Duration::from_millis(150),
        server_get(&app, &blob_uri(&waiting)),
    )
    .await;
    assert!(gave_up.is_err(), "枠の空きを待っているはずの要求が完了した");

    let (status, _, body) = slow_request.await.unwrap();
    assert_eq!((status, body), (axum::http::StatusCode::OK, slow.clone()));
    let (status, _, body) =
        tokio::time::timeout(Duration::from_secs(5), server_get(&app, &blob_uri(&later)))
            .await
            .expect("取り消した要求が枠を握ったままになっている");
    assert_eq!((status, body), (axum::http::StatusCode::OK, later.clone()));
    assert_eq!(
        blob_requests_to(&upstream, &waiting).await,
        0,
        "待っていた間に取り消された要求は、上流へ問い合わせない"
    );
}

/// REQ-0091: 同じダイジェストへの同時の要求は 1 回の取得にまとまり、上流への問い合わせも
/// 取得の枠も 1 件分しか使わない（上限を 1 にしても全て成功する）。
#[tokio::test]
async fn concurrent_requests_for_the_same_blob_use_one_upstream_fetch_and_one_slot() {
    let upstream = serving_upstream(&server_manifest(), b"seed").await;
    let starts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let blob = b"one blob requested by many clients at once".to_vec();
    mount_timed_blob(&upstream, &blob, Duration::from_millis(300), &starts).await;
    let dir = tempdir().unwrap();
    let state =
        AppState::new(routing_to(&upstream.uri()), dir.path()).with_blob_fetch_limit_for_test(1);
    let app = build_router_shared(Arc::new(state));
    let uri = blob_uri(&blob);

    let responses = futures_util::future::join_all((0..3).map(|_| server_get(&app, &uri))).await;

    for (status, _, body) in responses {
        assert_eq!((status, body), (axum::http::StatusCode::OK, blob.clone()));
    }
    assert_eq!(
        blob_requests_to(&upstream, &blob).await,
        1,
        "同じダイジェストの同時の要求が 1 回の取得にまとまっていない"
    );
}

/// REQ-0091: 上限は固定の 32 件（本番の既定。設定項目は無い）。
#[test]
fn blob_fetch_limit_is_fixed_at_32_by_default() {
    let dir = tempdir().unwrap();
    let state = AppState::new(routing_to("http://127.0.0.1:1"), dir.path());

    assert_eq!(state.layout().blob_fetch_limit(), Some(32));
    assert_eq!(oci_cache::cache::MAX_CONCURRENT_BLOB_FETCHES, 32);
}

const GIB: u64 = 1024 * 1024 * 1024;

/// 空き容量を `free` の値として返し、保存領域の上限を 10 GiB（下限は最低値の 1 GiB）に
/// した `AppState`。
fn free_space_state(
    root: &std::path::Path,
    upstream_uri: &str,
    free: &Arc<std::sync::atomic::AtomicU64>,
) -> Arc<AppState> {
    let free = Arc::clone(free);
    Arc::new(
        AppState::new(routing_to(upstream_uri), root)
            .with_storage_capacity(10 * GIB)
            .with_free_space_provider_for_test(Arc::new(move |_| {
                Ok(free.load(std::sync::atomic::Ordering::SeqCst))
            })),
    )
}

fn free_space(bytes: u64) -> Arc<std::sync::atomic::AtomicU64> {
    Arc::new(std::sync::atomic::AtomicU64::new(bytes))
}

fn set_free_space(free: &Arc<std::sync::atomic::AtomicU64>, bytes: u64) {
    free.store(bytes, std::sync::atomic::Ordering::SeqCst);
}

fn stored_blob_file(root: &std::path::Path, content: &[u8]) -> std::path::PathBuf {
    root.join("blobs/sha256")
        .join(digest_of(content).strip_prefix("sha256:").unwrap())
}

/// `blobs/sha256/` に取得途中の一時ファイルが残っていないか。
fn temp_files(root: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(root.join("blobs/sha256"))
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name.contains(".tmp."))
                .collect()
        })
        .unwrap_or_default()
}

thread_local! {
    /// このスレッドで記録された警告以上の内容（`capture_warnings` が空にする）。
    static WARNINGS: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// 記録した警告の内容を取り出すための書き込み先（実体はスレッドごとの `WARNINGS`）。
#[derive(Default)]
struct LogBuffer;

struct ThreadWriter;

impl std::io::Write for ThreadWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        WARNINGS.with(|w| w.borrow_mut().extend_from_slice(buf));
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuffer {
    fn text(&self) -> String {
        WARNINGS.with(|w| String::from_utf8_lossy(&w.borrow()).into_owned())
    }
}

/// このスレッドの警告以上の記録を `buffer` へ集める（以前の内容は捨てる）。
///
/// 購読者はこのテストの実行ファイルで 1 回だけ、全体の既定として入れる。テストごとに
/// `set_default`（スレッドごとの購読者）を入れると、並行して走る別のテストが、購読者の
/// 居ない状態で同じ警告の発生箇所を先に通した時に「記録しない」という判定が使い回され、
/// 記録が届かないことがあるため。書き込み先はスレッドごとなので、並行するテストの記録とは混ざらない。
///
/// 前提: `#[tokio::test]` の既定（current_thread のランタイム）では、テストの本体も、
/// そこから呼ぶ非同期の処理も同じスレッドで動くため集められる。`flavor = "multi_thread"` にしたり、
/// `tokio::spawn` した先で記録したりすると、別のスレッドの記録は集まらない。
fn capture_warnings(_buffer: &LogBuffer) {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(|| ThreadWriter)
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("購読者は 1 回だけ入れる");
    });
    WARNINGS.with(|w| w.borrow_mut().clear());
}

/// REQ-0092: 空きが下限を割る時、blob は保存せず、内容と長さをそのまま中継する。
/// 取得のたびに上流へ問い合わせ、一時ファイルも残さない。警告は間隔を空けて 1 件にまとまる。
#[tokio::test]
async fn blob_is_relayed_without_being_stored_when_free_space_is_below_the_floor() {
    let log = LogBuffer;
    capture_warnings(&log);
    let blob = b"layer relayed because the disk is nearly full".to_vec();
    let upstream = serving_upstream(&server_manifest(), &blob).await;
    let dir = tempdir().unwrap();
    let free = free_space(GIB - 1);
    let app = build_router_shared(free_space_state(dir.path(), &upstream.uri(), &free));

    let (status, headers, body) = server_get(&app, &blob_uri(&blob)).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, blob, "中継した内容が上流の内容と一致しない");
    assert_eq!(
        headers.get("content-length").unwrap(),
        &blob.len().to_string()
    );
    assert!(
        !stored_blob_file(dir.path(), &blob).exists(),
        "保存してはならない"
    );
    assert!(temp_files(dir.path()).is_empty());

    let (status, _, body) = server_get(&app, &blob_uri(&blob)).await;
    assert_eq!((status, body), (axum::http::StatusCode::OK, blob.clone()));
    assert_eq!(
        blob_requests_to(&upstream, &blob).await,
        2,
        "保存していないので、要求のたびに上流から取得する"
    );
    assert!(
        log.text().contains("中継だけ行います"),
        "警告が無い: {}",
        log.text()
    );
    assert_eq!(
        log.text().matches("中継だけ行います").count(),
        1,
        "警告は間隔を空けて 1 件にまとまる"
    );
}

/// REQ-0092: 空きが十分なら、従来どおり保存し、以降は上流へ問い合わせない。
#[tokio::test]
async fn blob_is_stored_when_free_space_is_enough() {
    let blob = b"layer stored because there is enough room".to_vec();
    let upstream = serving_upstream(&server_manifest(), &blob).await;
    let dir = tempdir().unwrap();
    let free = free_space(GIB + blob.len() as u64);
    let app = build_router_shared(free_space_state(dir.path(), &upstream.uri(), &free));

    let (status, _, body) = server_get(&app, &blob_uri(&blob)).await;
    assert_eq!((status, body), (axum::http::StatusCode::OK, blob.clone()));
    assert!(stored_blob_file(dir.path(), &blob).exists());

    let (status, _, _) = server_get(&app, &blob_uri(&blob)).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(blob_requests_to(&upstream, &blob).await, 1);
}

/// REQ-0092: 判定は、空きからこの blob の大きさ（上流が示した長さ）を引いた残りが
/// 下限に満たないか。残りがちょうど下限なら保存し、1 バイト足りなければ中継する。
#[tokio::test]
async fn relay_decision_counts_the_expected_size_of_the_blob() {
    let short = b"blob that would leave one byte too little".to_vec();
    let exact = b"blob that would leave exactly the floor".to_vec();
    let upstream = serving_upstream(&server_manifest(), &short).await;
    mount_blob(&upstream, &exact).await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = build_router_shared(free_space_state(dir.path(), &upstream.uri(), &free));

    set_free_space(&free, GIB + short.len() as u64 - 1);
    let (status, _, body) = server_get(&app, &blob_uri(&short)).await;
    assert_eq!((status, body), (axum::http::StatusCode::OK, short.clone()));
    assert!(
        !stored_blob_file(dir.path(), &short).exists(),
        "保存すると下限を割るので中継だけにする"
    );

    set_free_space(&free, GIB + exact.len() as u64);
    let (status, _, body) = server_get(&app, &blob_uri(&exact)).await;
    assert_eq!((status, body), (axum::http::StatusCode::OK, exact.clone()));
    assert!(
        stored_blob_file(dir.path(), &exact).exists(),
        "保存しても下限を割らないなら保存する"
    );
}

/// 取得を始めたまま、読み進める側が許すまで内容を返さない取得元（REQ-0092 の判定が、
/// 取得中の他の保存の見込みを数えることを確かめるための部品）。
struct GatedSource {
    gates: std::sync::Mutex<std::collections::HashMap<String, tokio::sync::oneshot::Receiver<()>>>,
    contents: std::collections::HashMap<String, Vec<u8>>,
}

impl BlobSource for GatedSource {
    async fn fetch_into<W>(
        &self,
        _upstream: &Upstream,
        _repository: &str,
        _digest: &str,
        _writer: W,
    ) -> Result<(), BlobFetchError>
    where
        W: tokio::io::AsyncWrite + Send + Unpin,
    {
        unreachable!("この取得元は open だけを使う")
    }
}

impl oci_cache::cache::BlobOpener for GatedSource {
    async fn open(
        &self,
        _upstream: &Upstream,
        _repository: &str,
        digest: &str,
    ) -> Result<oci_cache::cache::OpenedBlob, BlobFetchError> {
        use futures_util::StreamExt;
        let content = self.contents[digest].clone();
        let gate = self.gates.lock().unwrap().remove(digest);
        let length = content.len() as u64;
        let stream = futures_util::stream::once(async move {
            if let Some(gate) = gate {
                let _ = gate.await;
            }
            Ok(bytes::Bytes::from(content))
        })
        .boxed();
        Ok(oci_cache::cache::OpenedBlob {
            content_length: Some(length),
            stream,
        })
    }
}

/// REQ-0092: 判定は、取得中の他の保存がこれから書く見込みの量も引く（ファイルシステムの
/// 空きには、まだ書かれていない分が反映されないため）。その保存が終われば見込みは戻る。
#[tokio::test]
async fn relay_decision_counts_what_other_fetches_are_still_to_write() {
    use oci_cache::cache::BlobSupply;
    let big = vec![1u8; 1000];
    let small_a = vec![2u8; 10];
    let small_b = vec![3u8; 10];
    let small_c = vec![4u8; 10];
    let contents: std::collections::HashMap<String, Vec<u8>> = [&big, &small_a, &small_b, &small_c]
        .into_iter()
        .map(|content| (digest_of(content), content.clone()))
        .collect();
    let (release, gate) = tokio::sync::oneshot::channel();
    let source = GatedSource {
        gates: std::sync::Mutex::new([(digest_of(&big), gate)].into_iter().collect()),
        contents,
    };
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let mut cache = BlobCache::new(dir.path(), source);
    let provider_free = Arc::clone(&free);
    cache.set_free_space(Arc::new(move |_| {
        Ok(provider_free.load(std::sync::atomic::Ordering::SeqCst))
    }));
    let cache = Arc::new(cache);
    let upstream = Upstream::new("docker.io", "http://127.0.0.1:1".to_string());
    let floor = 5000;

    // 1000 バイトの保存が進行中（まだ 1 バイトも書かれていない）。
    set_free_space(&free, floor + 1000);
    let big_fetch = tokio::spawn({
        let (cache, upstream, digest) = (Arc::clone(&cache), upstream.clone(), digest_of(&big));
        async move { cache.get_or_relay(&upstream, "r", &digest, floor).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 空きは下限 + 1000 + 9。進行中の見込み 1000 と自身の 10 を引くと下限に 1 足りない。
    set_free_space(&free, floor + 1000 + 9);
    let supply = cache
        .get_or_relay(&upstream, "r", &digest_of(&small_a), floor)
        .await
        .unwrap();
    assert!(
        matches!(supply, BlobSupply::Relayed(_)),
        "進行中の保存の見込みを数えていない"
    );

    set_free_space(&free, floor + 1000 + 10);
    let supply = cache
        .get_or_relay(&upstream, "r", &digest_of(&small_b), floor)
        .await
        .unwrap();
    assert!(matches!(supply, BlobSupply::Stored(_)), "ちょうど足りる");

    // 進行中の保存が終われば、その見込みは戻る。
    release.send(()).unwrap();
    assert!(matches!(
        big_fetch.await.unwrap().unwrap(),
        BlobSupply::Stored(_)
    ));
    set_free_space(&free, floor + 10);
    let supply = cache
        .get_or_relay(&upstream, "r", &digest_of(&small_c), floor)
        .await
        .unwrap();
    assert!(
        matches!(supply, BlobSupply::Stored(_)),
        "終わった保存の見込みが残っている"
    );
}

/// REQ-0092: 空きの判定の途中（空きを読んだ後、見込みを足す前）で、他の保存が書き終えて
/// 見込みを戻しても、古い空きと戻った後の見込みを組み合わせて、空きを多く見積もらない。
/// 判定の途中で他の保存を終わらせるため、空きを返す関数の中で終わらせる。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_decision_is_consistent_when_another_fetch_finishes_during_the_check() {
    use oci_cache::cache::BlobSupply;
    let big = vec![1u8; 1000];
    let medium = vec![2u8; 500];
    let contents: std::collections::HashMap<String, Vec<u8>> = [&big, &medium]
        .into_iter()
        .map(|content| (digest_of(content), content.clone()))
        .collect();
    let (release, gate) = tokio::sync::oneshot::channel();
    let source = GatedSource {
        gates: std::sync::Mutex::new([(digest_of(&big), gate)].into_iter().collect()),
        contents,
    };
    let dir = tempdir().unwrap();
    let floor = 5000u64;
    let free = free_space(floor + 1000);
    type Hook = Box<dyn FnOnce() + Send>;
    let hook: Arc<std::sync::Mutex<Option<Hook>>> = Arc::new(std::sync::Mutex::new(None));
    let mut cache = BlobCache::new(dir.path(), source);
    let (provider_free, provider_hook) = (Arc::clone(&free), Arc::clone(&hook));
    cache.set_free_space(Arc::new(move |_| {
        let value = provider_free.load(std::sync::atomic::Ordering::SeqCst);
        let armed = provider_hook.lock().unwrap().take();
        if let Some(armed) = armed {
            armed();
        }
        Ok(value)
    }));
    let cache = Arc::new(cache);
    let upstream = Upstream::new("docker.io", "http://127.0.0.1:1".to_string());

    // 1000 バイトの保存が進行中（まだ書かれていない）。
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let big_fetch = tokio::spawn({
        let (cache, upstream, digest) = (Arc::clone(&cache), upstream.clone(), digest_of(&big));
        async move {
            let result = cache.get_or_relay(&upstream, "r", &digest, floor).await;
            let _ = done_tx.send(());
            result
        }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;

    // 空きを読んだ（下限 + 1010。進行中の 1000 は未反映）直後に、進行中の保存が書き終える。
    *hook.lock().unwrap() = Some(Box::new(move || {
        let _ = release.send(());
        let _ = done_rx.recv_timeout(Duration::from_millis(500));
    }));
    set_free_space(&free, floor + 1010);
    let supply = cache
        .get_or_relay(&upstream, "r", &digest_of(&medium), floor)
        .await
        .unwrap();
    assert!(
        matches!(supply, BlobSupply::Relayed(_)),
        "古い空きと、戻った後の見込みを組み合わせて、空きを多く見積もっている"
    );
    assert!(matches!(
        big_fetch.await.unwrap().unwrap(),
        BlobSupply::Stored(_)
    ));
}

/// 本文を 2 つに分け、2 つ目の前で止まる取得元（途中まで書いた状態を作る）。
struct HalfGatedSource {
    gate: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    contents: std::collections::HashMap<String, Vec<u8>>,
    first_len: usize,
}

impl BlobSource for HalfGatedSource {
    async fn fetch_into<W>(
        &self,
        _upstream: &Upstream,
        _repository: &str,
        _digest: &str,
        _writer: W,
    ) -> Result<(), BlobFetchError>
    where
        W: tokio::io::AsyncWrite + Send + Unpin,
    {
        unreachable!("この取得元は open だけを使う")
    }
}

impl oci_cache::cache::BlobOpener for HalfGatedSource {
    async fn open(
        &self,
        _upstream: &Upstream,
        _repository: &str,
        digest: &str,
    ) -> Result<oci_cache::cache::OpenedBlob, BlobFetchError> {
        use futures_util::StreamExt;
        let content = self.contents[digest].clone();
        let length = content.len() as u64;
        let gate = self.gate.lock().unwrap().take();
        let stream = match gate {
            Some(gate) => {
                let (head, tail) = content.split_at(self.first_len);
                let (head, tail) = (
                    bytes::Bytes::from(head.to_vec()),
                    bytes::Bytes::from(tail.to_vec()),
                );
                futures_util::stream::once(async move { Ok(head) })
                    .chain(futures_util::stream::once(async move {
                        let _ = gate.await;
                        Ok(tail)
                    }))
                    .boxed()
            }
            None => {
                futures_util::stream::once(async move { Ok(bytes::Bytes::from(content)) }).boxed()
            }
        };
        Ok(oci_cache::cache::OpenedBlob {
            content_length: Some(length),
            stream,
        })
    }
}

/// REQ-0092: 見込みは、書き込みがファイルシステムへ届いた後にだけ戻す。緩衝に入れただけの
/// 分（まだ空きに反映されない）は、見込みに残す。
#[tokio::test]
async fn relay_decision_keeps_unflushed_bytes_reserved() {
    use oci_cache::cache::BlobSupply;
    let big = vec![1u8; 1000];
    let small = vec![2u8; 10];
    let contents: std::collections::HashMap<String, Vec<u8>> = [&big, &small]
        .into_iter()
        .map(|content| (digest_of(content), content.clone()))
        .collect();
    let (release, gate) = tokio::sync::oneshot::channel();
    let source = HalfGatedSource {
        gate: std::sync::Mutex::new(Some(gate)),
        contents,
        first_len: 100,
    };
    let dir = tempdir().unwrap();
    let floor = 5000u64;
    let free = free_space(floor + 1000);
    let mut cache = BlobCache::new(dir.path(), source);
    let provider_free = Arc::clone(&free);
    cache.set_free_space(Arc::new(move |_| {
        Ok(provider_free.load(std::sync::atomic::Ordering::SeqCst))
    }));
    let cache = Arc::new(cache);
    let upstream = Upstream::new("docker.io", "http://127.0.0.1:1".to_string());

    let big_fetch = tokio::spawn({
        let (cache, upstream, digest) = (Arc::clone(&cache), upstream.clone(), digest_of(&big));
        async move { cache.get_or_relay(&upstream, "r", &digest, floor).await }
    });
    // 最初の 100 バイトを受け取って、緩衝に入れた（flush はまだ）。
    tokio::time::sleep(Duration::from_millis(300)).await;

    // 見込みが 1000 のままなら、下限 + 950 の空きでは 10 バイトも保存できない
    // （100 バイトを緩衝に入れた分だけ戻すと、残り 900 + 10 で足りてしまう）。
    set_free_space(&free, floor + 950);
    let supply = cache
        .get_or_relay(&upstream, "r", &digest_of(&small), floor)
        .await
        .unwrap();
    assert!(
        matches!(supply, BlobSupply::Relayed(_)),
        "緩衝に入れただけの分の見込みを戻している"
    );

    release.send(()).unwrap();
    assert!(matches!(
        big_fetch.await.unwrap().unwrap(),
        BlobSupply::Stored(_)
    ));
}

/// REQ-0092: 中継でも検証は省かない。内容がダイジェストと一致しない時は、本文を足りない
/// まま異常終了させ（最後の 1 チャンクを検証の後まで送らない）、保存もしない。
#[tokio::test]
async fn relayed_blob_with_a_wrong_digest_aborts_the_response_and_stores_nothing() {
    use futures_util::StreamExt;
    let genuine = b"the content that the digest was computed from".to_vec();
    let tampered = b"the content that the upstream sent instead!!!".to_vec();
    assert_eq!(genuine.len(), tampered.len());
    let upstream = serving_upstream(&server_manifest(), b"seed").await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/v2/{SERVER_REPO}/blobs/{}",
            digest_of(&genuine)
        )))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tampered.clone()))
        .mount(&upstream)
        .await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = build_router_shared(free_space_state(dir.path(), &upstream.uri(), &free));

    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(blob_uri(&genuine))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let mut body = Box::pin(response.into_body().into_data_stream());
    let mut received = 0usize;
    let mut failed = false;
    while let Some(item) = body.next().await {
        match item {
            Ok(chunk) => received += chunk.len(),
            Err(_) => {
                failed = true;
                break;
            }
        }
    }

    assert!(failed, "ダイジェストの不一致で応答が異常終了しない");
    assert!(
        received < genuine.len(),
        "不一致の内容が長さを満たすまで送られている（成功として完結してしまう）"
    );
    assert!(!stored_blob_file(dir.path(), &genuine).exists());
    assert!(temp_files(dir.path()).is_empty());
}

/// REQ-0092 / REQ-0035: 範囲指定つきの中継は、指定された範囲だけを 206 で返す。
#[tokio::test]
async fn relayed_range_request_returns_only_the_requested_window() {
    let blob = b"0123456789abcdefghij".to_vec();
    let upstream = serving_upstream(&server_manifest(), &blob).await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = build_router_shared(free_space_state(dir.path(), &upstream.uri(), &free));

    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(blob_uri(&blob))
                .header("Range", "bytes=5-9")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let content_range = response.headers().get("content-range").cloned();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();

    assert_eq!(status, axum::http::StatusCode::PARTIAL_CONTENT);
    assert_eq!(content_range.unwrap(), "bytes 5-9/20");
    assert_eq!(&body[..], b"56789");
    assert!(!stored_blob_file(dir.path(), &blob).exists());
}

/// 実際の待ち受けでルータを動かし、本文を最後まで読んだ結果を返す（HTTP の完結まで観測する）。
/// 本文の読み取りが失敗した（応答が異常終了した）時は `Err` で、それまでに受け取った量を返す。
async fn fetch_over_socket(
    app: axum::Router,
    uri: &str,
    range: Option<&str>,
) -> (u16, Result<Vec<u8>, usize>) {
    use futures_util::StreamExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut request = client.get(format!("http://{addr}{uri}"));
    if let Some(range) = range {
        request = request.header("Range", range);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let mut stream = response.bytes_stream();
    let mut received = Vec::new();
    let mut failed = false;
    while let Some(item) = stream.next().await {
        match item {
            Ok(chunk) => received.extend_from_slice(&chunk),
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    server.abort();
    if failed {
        (status, Err(received.len()))
    } else {
        (status, Ok(received))
    }
}

/// 複数のチャンクに分かれる大きさの内容（範囲が末尾のチャンクにかからない状況を作る）。
fn multi_chunk_blob() -> Vec<u8> {
    (0..512 * 1024u32).map(|i| (i % 251) as u8).collect()
}

/// REQ-0092: 範囲指定つきの中継でも、ダイジェストが一致しなければ、範囲が先頭・中間・末尾の
/// どこでも、クライアントは完結した 206 を受け取らない（保留は範囲で切り出した後の最後の
/// 出力片にかける）。実際の待ち受けで、HTTP としての完結まで確かめる。
#[tokio::test]
async fn relayed_range_with_a_wrong_digest_never_completes_as_a_success() {
    let genuine = multi_chunk_blob();
    let mut tampered = genuine.clone();
    tampered[0] ^= 0xff;
    let upstream = serving_upstream(&server_manifest(), b"seed").await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/v2/{SERVER_REPO}/blobs/{}",
            digest_of(&genuine)
        )))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tampered))
        .mount(&upstream)
        .await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = build_router_shared(free_space_state(dir.path(), &upstream.uri(), &free));
    let middle = genuine.len() / 2;

    for (name, range, expected_len) in [
        ("先頭", "bytes=0-99".to_string(), 100usize),
        ("中間", format!("bytes={middle}-{}", middle + 99), 100usize),
        ("末尾", "bytes=-100".to_string(), 100usize),
    ] {
        let (status, result) =
            fetch_over_socket(app.clone(), &blob_uri(&genuine), Some(&range)).await;
        assert_eq!(status, 206, "{name}: 検証の前に応答の状態が決まる");
        match result {
            Err(received) => assert!(
                received < expected_len,
                "{name}: 範囲の全体を送り切ってから異常終了している（{received} バイト）"
            ),
            Ok(body) => panic!(
                "{name}: 不一致なのに完結した 206 を返した（{} バイト）",
                body.len()
            ),
        }
    }
    assert!(!stored_blob_file(dir.path(), &genuine).exists());
    assert!(temp_files(dir.path()).is_empty());
}

/// REQ-0092: ダイジェストが一致する中継では、範囲指定の窓の全体が（先頭・中間・末尾で）届く。
#[tokio::test]
async fn relayed_range_with_the_correct_digest_delivers_the_whole_window() {
    let blob = multi_chunk_blob();
    let upstream = serving_upstream(&server_manifest(), &blob).await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = build_router_shared(free_space_state(dir.path(), &upstream.uri(), &free));
    let middle = blob.len() / 2;

    for (name, range, window) in [
        ("先頭", "bytes=0-99".to_string(), 0..100usize),
        (
            "中間",
            format!("bytes={middle}-{}", middle + 99),
            middle..middle + 100,
        ),
        (
            "末尾",
            "bytes=-100".to_string(),
            blob.len() - 100..blob.len(),
        ),
    ] {
        let (status, result) = fetch_over_socket(app.clone(), &blob_uri(&blob), Some(&range)).await;
        assert_eq!(status, 206, "{name}");
        assert_eq!(
            result.unwrap_or_else(|got| panic!("{name}: 異常終了した（{got} バイト）")),
            blob[window],
            "{name}"
        );
    }
    assert!(!stored_blob_file(dir.path(), &blob).exists());
}

/// 長さを示さずに内容を返す取得元（REQ-0092 の、長さが分からない時の判定を確かめるための部品）。
struct UnknownLengthSource(Vec<u8>);

impl BlobSource for UnknownLengthSource {
    async fn fetch_into<W>(
        &self,
        _upstream: &Upstream,
        _repository: &str,
        _digest: &str,
        _writer: W,
    ) -> Result<(), BlobFetchError>
    where
        W: tokio::io::AsyncWrite + Send + Unpin,
    {
        unreachable!("この取得元は open だけを使う")
    }
}

impl oci_cache::cache::BlobOpener for UnknownLengthSource {
    async fn open(
        &self,
        _upstream: &Upstream,
        _repository: &str,
        _digest: &str,
    ) -> Result<oci_cache::cache::OpenedBlob, BlobFetchError> {
        use futures_util::StreamExt;
        let content = self.0.clone();
        Ok(oci_cache::cache::OpenedBlob {
            content_length: None,
            stream: futures_util::stream::once(async move { Ok(bytes::Bytes::from(content)) })
                .boxed(),
        })
    }
}

/// REQ-0092: 上流が長さを示さない blob は、書く量が分からないので、下限に加えて
/// max(下限, 1 GiB) の余裕が無ければ中継にする（途中で保存から中継へは切り替えられない）。
#[tokio::test]
async fn blob_of_unknown_length_is_relayed_unless_there_is_a_margin_beyond_the_floor() {
    use oci_cache::cache::BlobSupply;
    let content = vec![9u8; 64];
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let mut cache = BlobCache::new(dir.path(), UnknownLengthSource(content.clone()));
    let provider_free = Arc::clone(&free);
    cache.set_free_space(Arc::new(move |_| {
        Ok(provider_free.load(std::sync::atomic::Ordering::SeqCst))
    }));
    let upstream = Upstream::new("docker.io", "http://127.0.0.1:1".to_string());
    let floor = 5000;

    // 下限は満たすが、余裕（最低 1 GiB）に 1 バイト足りない。
    set_free_space(&free, floor + GIB - 1);
    let supply = cache
        .get_or_relay(&upstream, "r", &digest_of(&content), floor)
        .await
        .unwrap();
    assert!(
        matches!(supply, BlobSupply::Relayed(_)),
        "長さが分からないのに余裕を見ずに保存を始めている"
    );
    drop(supply);

    set_free_space(&free, floor + GIB);
    let supply = cache
        .get_or_relay(&upstream, "r", &digest_of(&content), floor)
        .await
        .unwrap();
    assert!(
        matches!(supply, BlobSupply::Stored(_)),
        "余裕があれば保存する"
    );
}

/// 空き容量が下限を割る状態（中継のみ）で、`method` の要求を送る。
async fn relay_request(
    app: &axum::Router,
    method: axum::http::Method,
    uri: &str,
) -> (axum::http::StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .map(|b| b.to_vec())
        .unwrap_or_default();
    (status, headers, body)
}

/// REQ-0092: 長さ 0 の blob の中継でも、ダイジェストを検証する（本文が無いので、読まれない
/// ストリームの検証が省かれてはならない）。一致する空の blob は成功、一致しなければ成功にしない。
#[tokio::test]
async fn relayed_empty_blob_is_verified_before_the_response_completes() {
    let upstream = serving_upstream(&server_manifest(), b"").await;
    let wanted = b"content that the digest was computed from".to_vec();
    Mock::given(method("GET"))
        .and(path(format!(
            "/v2/{SERVER_REPO}/blobs/{}",
            digest_of(&wanted)
        )))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(Vec::<u8>::new()))
        .mount(&upstream)
        .await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = build_router_shared(free_space_state(dir.path(), &upstream.uri(), &free));

    let (status, _, body) = relay_request(&app, axum::http::Method::GET, &blob_uri(b"")).await;
    assert_eq!((status, body), (axum::http::StatusCode::OK, Vec::new()));

    let (status, _, _) = relay_request(&app, axum::http::Method::GET, &blob_uri(&wanted)).await;
    assert_ne!(
        status,
        axum::http::StatusCode::OK,
        "ダイジェストが一致しない空の応答が成功として完結した"
    );
    assert!(!stored_blob_file(dir.path(), &wanted).exists());
}

/// REQ-0092: 中継のみの時の `HEAD` は、本文を送らないので、上流の内容を最後まで読んで
/// 検証してから応答する（検証できていない内容に成功を返さない）。保存はしない。
#[tokio::test]
async fn head_in_relay_mode_is_verified_before_reporting_success() {
    let genuine = multi_chunk_blob();
    let mut tampered = genuine.clone();
    tampered[0] ^= 0xff;
    let upstream = serving_upstream(&server_manifest(), &genuine).await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/v2/{SERVER_REPO}/blobs/{}",
            digest_of(&genuine)
        )))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tampered))
        .with_priority(1)
        .mount(&upstream)
        .await;
    let intact = b"a blob whose content matches its digest".to_vec();
    mount_blob(&upstream, &intact).await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = build_router_shared(free_space_state(dir.path(), &upstream.uri(), &free));

    let (status, _, _) = relay_request(&app, axum::http::Method::HEAD, &blob_uri(&genuine)).await;
    assert_ne!(
        status,
        axum::http::StatusCode::OK,
        "検証できていない内容に HEAD が成功を返した"
    );

    let (status, headers, body) =
        relay_request(&app, axum::http::Method::HEAD, &blob_uri(&intact)).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(
        headers.get("content-length").unwrap(),
        &intact.len().to_string()
    );
    assert!(body.is_empty());
    assert!(!stored_blob_file(dir.path(), &intact).exists());
    assert!(temp_files(dir.path()).is_empty());
}

/// REQ-0091 / REQ-0092: 中継の間は、本文を受け取り終えて破棄するまで取得の枠（1 件）を持つ。
/// 持っている間、別のダイジェストの取得は枠を待ち、手放した後に進む。
#[tokio::test]
async fn relayed_body_holds_the_fetch_slot_until_it_is_consumed() {
    use futures_util::StreamExt;
    let first = b"first blob that is relayed to the client".to_vec();
    let second = b"second blob that waits for the slot".to_vec();
    let upstream = serving_upstream(&server_manifest(), &first).await;
    mount_blob(&upstream, &second).await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let state = Arc::new(
        AppState::new(routing_to(&upstream.uri()), dir.path())
            .with_storage_capacity(10 * GIB)
            .with_free_space_provider_for_test({
                let free = Arc::clone(&free);
                Arc::new(move |_| Ok(free.load(std::sync::atomic::Ordering::SeqCst)))
            })
            .with_blob_fetch_limit_for_test(1),
    );
    let app = build_router_shared(state);

    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(blob_uri(&first))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let waiting = tokio::spawn({
        let (app, uri) = (app.clone(), blob_uri(&second));
        async move { server_get(&app, &uri).await }
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!waiting.is_finished(), "本文を読み終える前に枠が空いた");

    let mut body = Box::pin(response.into_body().into_data_stream());
    let mut received = Vec::new();
    while let Some(item) = body.next().await {
        received.extend_from_slice(&item.unwrap());
    }
    assert_eq!(received, first);
    drop(body);
    let (status, _, got) = tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("本文を受け取り終えても枠が空かない")
        .unwrap();
    assert_eq!((status, got), (axum::http::StatusCode::OK, second));
}

/// REQ-0092: 空き容量を調べられない間に始まった保存の、書く見込みも足す。調べられるように
/// なった後の判定が、書き込み中のその分を数え落とさない。
#[tokio::test]
async fn store_started_while_free_space_is_unmeasurable_stays_reserved() {
    use oci_cache::cache::BlobSupply;
    let big = vec![1u8; 1000];
    let small = vec![2u8; 10];
    let contents: std::collections::HashMap<String, Vec<u8>> = [&big, &small]
        .into_iter()
        .map(|content| (digest_of(content), content.clone()))
        .collect();
    let (release, gate) = tokio::sync::oneshot::channel();
    let source = GatedSource {
        gates: std::sync::Mutex::new([(digest_of(&big), gate)].into_iter().collect()),
        contents,
    };
    let dir = tempdir().unwrap();
    let floor = 5000u64;
    let free = free_space(floor + 1005);
    let failing = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let mut cache = BlobCache::new(dir.path(), source);
    let (provider_free, provider_failing) = (Arc::clone(&free), Arc::clone(&failing));
    let (reached, failed_branch) = tokio::sync::oneshot::channel();
    let reached = std::sync::Mutex::new(Some(reached));
    cache.set_free_space(Arc::new(move |_| {
        if provider_failing.load(std::sync::atomic::Ordering::SeqCst) {
            if let Some(reached) = reached.lock().unwrap().take() {
                let _ = reached.send(());
            }
            Err(std::io::Error::other("statvfs に失敗"))
        } else {
            Ok(provider_free.load(std::sync::atomic::Ordering::SeqCst))
        }
    }));
    let cache = Arc::new(cache);
    let upstream = Upstream::new("docker.io", "http://127.0.0.1:1".to_string());

    // 空きを調べられない間に、1000 バイトの保存が始まる（書き込みは止まっている）。
    let big_fetch = tokio::spawn({
        let (cache, upstream, digest) = (Arc::clone(&cache), upstream.clone(), digest_of(&big));
        async move { cache.get_or_relay(&upstream, "r", &digest, floor).await }
    });
    // 空きの判定は錠の中で行うので、通知の後の判定は、大きい方の見込みの加算の後になる。
    tokio::time::timeout(Duration::from_secs(5), failed_branch)
        .await
        .expect("空きの取得の失敗の分岐へ到達しない")
        .unwrap();

    // 調べられるようになった。空き = 下限 + 1005 では、書き込み中の 1000 と自身の 10 を
    // 引くと下限に足りない。
    failing.store(false, std::sync::atomic::Ordering::SeqCst);
    let supply = cache
        .get_or_relay(&upstream, "r", &digest_of(&small), floor)
        .await
        .unwrap();
    assert!(
        matches!(supply, BlobSupply::Relayed(_)),
        "調べられない間に始まった保存の見込みを数え落としている"
    );

    release.send(()).unwrap();
    assert!(matches!(
        big_fetch.await.unwrap().unwrap(),
        BlobSupply::Stored(_)
    ));
}

/// REQ-0092: マニフェストはこの要求の対象にせず、空きが下限を割っていても保存する
/// （タグの再検証・参照の追跡・回収が保存済みであることを前提とするため）。
#[tokio::test]
async fn manifests_are_still_stored_when_free_space_is_below_the_floor() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"seed").await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = build_router_shared(free_space_state(dir.path(), &upstream.uri(), &free));

    let (status, _, body) = server_get(&app, &format!("/v2/{SERVER_REPO}/manifests/latest")).await;

    assert_eq!(
        (status, body),
        (axum::http::StatusCode::OK, manifest.clone())
    );
    assert!(stored_blob_file(dir.path(), &manifest).exists());
}

/// 本文の前半を送ったところで止まり、残りを送らない上流（取得の途中を再現する）。
/// 戻り値は待ち受けの URL。
async fn stalling_upstream(blob: &[u8]) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("http://{}", listener.local_addr().unwrap());
    let blob_path = format!("/v2/{SERVER_REPO}/blobs/{}", digest_of(blob));
    let blob = blob.to_vec();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let (blob_path, blob) = (blob_path.clone(), blob.clone());
            tokio::spawn(async move {
                let mut pending = Vec::new();
                let mut buffer = [0u8; 4096];
                loop {
                    let Ok(read) = stream.read(&mut buffer).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    pending.extend_from_slice(&buffer[..read]);
                    while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&pending[..end]).into_owned();
                        pending.drain(..end + 4);
                        let target = head
                            .lines()
                            .next()
                            .and_then(|line| line.split(' ').nth(1))
                            .unwrap_or("")
                            .to_string();
                        if target == blob_path {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                                blob.len()
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(&blob[..blob.len() / 2]).await;
                            // 残りは送らず、接続を開いたままにする。
                            std::future::pending::<()>().await;
                        }
                        let body = if target.ends_with("/tags/list") {
                            "{}"
                        } else {
                            ""
                        };
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                    }
                }
            });
        }
    });
    uri
}

/// REQ-0074: 取得の途中で呼び出し側が接続を閉じ、取得の処理が破棄された時、その取得の
/// 一時ファイルは直ちに消える（定期の掃除（1 時間より古いもの）に任せない）。
#[tokio::test]
async fn client_disconnect_removes_the_temp_file_immediately() {
    let blob = vec![7u8; 64 * 1024];
    let uri = stalling_upstream(&blob).await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(Arc::new(AppState::new(routing_to(&uri), dir.path())));

    let request = tokio::spawn({
        let (app, blob_uri) = (app.clone(), blob_uri(&blob));
        async move { server_get(&app, &blob_uri).await }
    });
    let mut started = false;
    for _ in 0..300 {
        if !temp_files(dir.path()).is_empty() {
            started = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(started, "取得の途中の一時ファイルができていない");

    // クライアントが接続を閉じた（要求の処理が破棄された）。
    request.abort();
    let _ = request.await;

    let mut removed = false;
    for _ in 0..300 {
        if temp_files(dir.path()).is_empty() {
            removed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(removed, "接続を閉じた後も一時ファイルが残っている");
    assert!(!stored_blob_file(dir.path(), &blob).exists());
}

// ---------------------------------------------------------------------------
// REQ-0091 / REQ-0092: 中継の間、同じ blob への後続の要求は先の要求が終わるまで待つ。
// 待っている要求は何も確保しない。終わった後は、保存済みかの確認と空きの判定をやり直す。
// 本文や応答を待つ箇所は、退行した時にハングせず失敗するよう、必ず期限を付ける。
// ---------------------------------------------------------------------------

const RELAY_TEST_LIMIT: Duration = Duration::from_secs(5);

async fn held_request(
    app: &axum::Router,
    method: axum::http::Method,
    uri: &str,
) -> axum::response::Response {
    tokio::time::timeout(
        RELAY_TEST_LIMIT,
        app.clone().oneshot(
            axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .body(axum::body::Body::empty())
                .unwrap(),
        ),
    )
    .await
    .expect("応答が返らない（待ちが解けていない）")
    .unwrap()
}

/// 本文を最後まで読む。異常終了（ダイジェスト不一致など）なら `Err`。
async fn read_held_body(response: axum::response::Response) -> Result<Vec<u8>, ()> {
    use futures_util::StreamExt;
    let mut body = Box::pin(response.into_body().into_data_stream());
    let mut received = Vec::new();
    loop {
        match tokio::time::timeout(RELAY_TEST_LIMIT, body.next())
            .await
            .expect("本文が読み終わらない")
        {
            Some(Ok(chunk)) => received.extend_from_slice(&chunk),
            Some(Err(_)) => return Err(()),
            None => return Ok(received),
        }
    }
}

fn spawn_held_get(app: &axum::Router, uri: &str) -> tokio::task::JoinHandle<Result<Vec<u8>, ()>> {
    let (app, uri) = (app.clone(), uri.to_string());
    tokio::spawn(async move {
        let response = held_request(&app, axum::http::Method::GET, &uri).await;
        read_held_body(response).await
    })
}

async fn finishes_within(
    task: tokio::task::JoinHandle<Result<Vec<u8>, ()>>,
) -> Result<Vec<u8>, ()> {
    tokio::time::timeout(RELAY_TEST_LIMIT, task)
        .await
        .expect("待っていた要求が、先の要求の終了後も進まない")
        .unwrap()
}

/// 中継の途中（先頭を 1 回読んだだけ）の要求を作る。
async fn leader_in_the_middle_of_a_relay(
    app: &axum::Router,
    uri: &str,
) -> std::pin::Pin<Box<axum::body::BodyDataStream>> {
    use futures_util::StreamExt;
    let response = held_request(app, axum::http::Method::GET, uri).await;
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let mut body = Box::pin(response.into_body().into_data_stream());
    let _ = tokio::time::timeout(RELAY_TEST_LIMIT, body.next()).await;
    body
}

/// 先の要求が終わるまで、同じ blob の後続の要求は上流へ取りに行かない。終わった後に初めて
/// 進み、検証済みの全体を受け取る（上流への取得は常に 1 本ずつ）。
#[tokio::test]
async fn concurrent_relay_requests_for_the_same_blob_wait_for_the_first_to_finish() {
    let blob = vec![9u8; 256 * 1024];
    let upstream = serving_upstream(&server_manifest(), &blob).await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = build_router_shared(free_space_state(dir.path(), &upstream.uri(), &free));
    let uri = blob_uri(&blob);

    let leader = held_request(&app, axum::http::Method::GET, &uri).await;
    let waiter = spawn_held_get(&app, &uri);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!waiter.is_finished(), "先の中継が終わる前に後続が進んだ");
    assert_eq!(
        blob_requests_to(&upstream, &blob).await,
        1,
        "先の中継の間に、後続が上流へ取りに行った（同時に 2 本）"
    );

    assert_eq!(read_held_body(leader).await, Ok(blob.clone()));
    assert_eq!(finishes_within(waiter).await, Ok(blob.clone()));
    assert_eq!(
        blob_requests_to(&upstream, &blob).await,
        2,
        "後続は先の終了後に、改めて上流から取得する（中継のまま）"
    );
    assert!(!stored_blob_file(dir.path(), &blob).exists());
}

/// 先の中継が終わった時に空きが回復していれば、待っていた要求が保存し、さらに待っていた
/// 要求と以降の要求は、保存済みの内容を（上流へ問い合わせずに）受け取る。
#[tokio::test]
async fn waiters_recheck_storage_and_free_space_after_the_relay_finishes() {
    let blob = vec![5u8; 256 * 1024];
    let upstream = serving_upstream(&server_manifest(), &blob).await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = build_router_shared(free_space_state(dir.path(), &upstream.uri(), &free));
    let uri = blob_uri(&blob);

    let leader = held_request(&app, axum::http::Method::GET, &uri).await;
    let first_waiter = spawn_held_get(&app, &uri);
    let second_waiter = spawn_held_get(&app, &uri);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(blob_requests_to(&upstream, &blob).await, 1);

    set_free_space(&free, GIB + blob.len() as u64 + 1024 * 1024);
    assert_eq!(read_held_body(leader).await, Ok(blob.clone()));
    assert_eq!(finishes_within(first_waiter).await, Ok(blob.clone()));
    assert_eq!(finishes_within(second_waiter).await, Ok(blob.clone()));
    assert!(
        stored_blob_file(dir.path(), &blob).exists(),
        "空きが回復した後の要求が保存していない"
    );
    assert_eq!(
        blob_requests_to(&upstream, &blob).await,
        2,
        "さらに待っていた要求は、保存済みの内容を受け取るので、上流へ取りに行かない"
    );

    let (status, _, body) = server_get(&app, &uri).await;
    assert_eq!((status, body), (axum::http::StatusCode::OK, blob.clone()));
    assert_eq!(blob_requests_to(&upstream, &blob).await, 2);
}

/// 待っている間に接続を閉じた要求は、何も確保していないので何も減らさず、上流へも取りに行かない。
/// 先の中継と、その後の要求には影響しない。
#[tokio::test]
async fn a_waiting_relay_request_that_disconnects_has_no_side_effects() {
    let blob = vec![3u8; 256 * 1024];
    let other = b"another blob that needs the only slot".to_vec();
    let upstream = serving_upstream(&server_manifest(), &blob).await;
    mount_blob(&upstream, &other).await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let state = Arc::new(
        AppState::new(routing_to(&upstream.uri()), dir.path())
            .with_storage_capacity(10 * GIB)
            .with_free_space_provider_for_test({
                let free = Arc::clone(&free);
                Arc::new(move |_| Ok(free.load(std::sync::atomic::Ordering::SeqCst)))
            })
            .with_blob_fetch_limit_for_test(1),
    );
    let app = build_router_shared(state);
    let uri = blob_uri(&blob);

    let leader = held_request(&app, axum::http::Method::GET, &uri).await;
    let waiter = spawn_held_get(&app, &uri);
    tokio::time::sleep(Duration::from_millis(300)).await;
    waiter.abort();
    let _ = waiter.await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        blob_requests_to(&upstream, &blob).await,
        1,
        "待っていた要求が、接続を閉じても上流へ取りに行っている"
    );

    // 取得の枠（1 件）は先の中継のまま。待っていた要求が減らしていない（足してもいない）。
    let other_waiter = spawn_held_get(&app, &blob_uri(&other));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !other_waiter.is_finished(),
        "待っていた要求が枠を手放させた"
    );

    assert_eq!(read_held_body(leader).await, Ok(blob.clone()));
    assert_eq!(finishes_within(other_waiter).await, Ok(other));
    let (status, _, body) = server_get(&app, &uri).await;
    assert_eq!((status, body), (axum::http::StatusCode::OK, blob.clone()));
    assert_eq!(blob_requests_to(&upstream, &blob).await, 2);
}

/// 先の要求のクライアントが、本文の途中で接続を閉じても、待っていた要求は進む。
#[tokio::test]
async fn a_waiter_proceeds_when_the_leader_client_disconnects_mid_stream() {
    let blob = vec![8u8; 1024 * 1024];
    let upstream = serving_upstream(&server_manifest(), &blob).await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = build_router_shared(free_space_state(dir.path(), &upstream.uri(), &free));
    let uri = blob_uri(&blob);

    let leader = leader_in_the_middle_of_a_relay(&app, &uri).await;
    let waiter = spawn_held_get(&app, &uri);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiter.is_finished());

    drop(leader);
    assert_eq!(finishes_within(waiter).await, Ok(blob.clone()));
    assert_eq!(blob_requests_to(&upstream, &blob).await, 2);
}

/// 先の要求の上流の内容がダイジェストと一致せず異常終了しても、待っていた要求は進む
/// （ハングも、成功としての完結もしない）。
#[tokio::test]
async fn a_waiter_proceeds_when_the_leader_fails_the_digest_check() {
    let genuine = b"the content that the digest was computed from".to_vec();
    let tampered = b"the content that the upstream sent instead!!!".to_vec();
    let upstream = serving_upstream(&server_manifest(), b"seed").await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/v2/{SERVER_REPO}/blobs/{}",
            digest_of(&genuine)
        )))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tampered))
        .mount(&upstream)
        .await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = build_router_shared(free_space_state(dir.path(), &upstream.uri(), &free));
    let uri = blob_uri(&genuine);

    let leader = held_request(&app, axum::http::Method::GET, &uri).await;
    let waiter = spawn_held_get(&app, &uri);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiter.is_finished());

    assert_eq!(read_held_body(leader).await, Err(()));
    assert_eq!(finishes_within(waiter).await, Err(()));
    assert_eq!(blob_requests_to(&upstream, &genuine).await, 2);
    assert!(!stored_blob_file(dir.path(), &genuine).exists());
}

/// 中継の途中の blob への `HEAD` も、先の中継が終わるまで待ち、終わった後に応答する。
#[tokio::test]
async fn a_head_request_waits_for_the_relay_in_progress() {
    let blob = vec![2u8; 256 * 1024];
    let upstream = serving_upstream(&server_manifest(), &blob).await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = build_router_shared(free_space_state(dir.path(), &upstream.uri(), &free));
    let uri = blob_uri(&blob);

    let leader = held_request(&app, axum::http::Method::GET, &uri).await;
    let head = tokio::spawn({
        let (app, uri) = (app.clone(), uri.clone());
        async move {
            held_request(&app, axum::http::Method::HEAD, &uri)
                .await
                .status()
        }
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!head.is_finished(), "先の中継が終わる前に HEAD が進んだ");
    assert_eq!(blob_requests_to(&upstream, &blob).await, 1);

    assert_eq!(read_held_body(leader).await, Ok(blob.clone()));
    let status = tokio::time::timeout(RELAY_TEST_LIMIT, head)
        .await
        .expect("HEAD が進まない")
        .unwrap();
    assert_eq!(status, axum::http::StatusCode::OK);
}

// ---------------------------------------------------------------------------
// REQ-0091: 中継の後ろで待つ時間の上限。超えた後続は、独立に中継する（保存はしない）。
// ---------------------------------------------------------------------------

/// テストで使う、短い待ちの上限（本番は 60 秒）。
const SHORT_RELAY_WAIT: Duration = Duration::from_millis(300);

/// 空き容量が `free`、中継の後ろの待ちの上限が [`SHORT_RELAY_WAIT`]、取得の枠が `slots` の
/// ルータ。
fn short_wait_app(
    root: &std::path::Path,
    upstream_uri: &str,
    free: &Arc<std::sync::atomic::AtomicU64>,
    slots: usize,
) -> axum::Router {
    build_router_shared(short_wait_state(root, upstream_uri, free, slots))
}

/// [`short_wait_app`] の元になる `AppState`。
fn short_wait_state(
    root: &std::path::Path,
    upstream_uri: &str,
    free: &Arc<std::sync::atomic::AtomicU64>,
    slots: usize,
) -> Arc<AppState> {
    let free = Arc::clone(free);
    Arc::new(
        AppState::new(routing_to(upstream_uri), root)
            .with_storage_capacity(10 * GIB)
            .with_free_space_provider_for_test(Arc::new(move |_| {
                Ok(free.load(std::sync::atomic::Ordering::SeqCst))
            }))
            .with_blob_fetch_limit_for_test(slots)
            .with_relay_wait_limit_for_test(SHORT_RELAY_WAIT),
    )
}

/// `digest` の錠を持つ・待つ要求が `count` 件になるまで待つ。
async fn blob_requests_in_flight_reach(state: &AppState, digest: &str, count: usize) {
    tokio::time::timeout(RELAY_TEST_LIMIT, async {
        while state.layout().blob_requests_in_flight(digest) < count {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("要求が錠の待ち行列に入らない");
}

/// 本番の待ちの上限は固定の 60 秒。59 秒の時点では待ち、60 秒を超えると、先の中継が
/// 終わっていなくても独立に中継して、全体を受け取る。
///
/// 時計は最初から止める。仮想時刻は、全てのタスクが待ちに入り、ブロッキングの処理も無い時に
/// だけ次の期限まで進むので、後続が上限の計時を始める前に時刻が進むことはない（実時間の
/// 待ちで順序を仮定しない）。
#[tokio::test(start_paused = true)]
async fn relay_wait_limit_is_60_seconds() {
    use futures_util::StreamExt;
    use oci_cache::cache::BlobSupply;
    assert_eq!(oci_cache::cache::RELAY_WAIT_LIMIT, Duration::from_secs(60));
    let content = b"content relayed behind a leader that never finishes".to_vec();
    let dir = tempdir().unwrap();
    let mut cache = BlobCache::new(dir.path(), UnknownLengthSource(content.clone()));
    assert_eq!(cache.relay_wait_limit(), Duration::from_secs(60));
    cache.set_free_space(Arc::new(|_| Ok(0)));
    let cache = Arc::new(cache);
    let upstream = Upstream::new("docker.io", "http://127.0.0.1:1".to_string());
    let digest = digest_of(&content);

    let leader = cache
        .get_or_relay(&upstream, "r", &digest, GIB)
        .await
        .unwrap();
    let follower = tokio::spawn({
        let (cache, upstream, digest) = (Arc::clone(&cache), upstream.clone(), digest.clone());
        async move { cache.get_or_relay(&upstream, "r", &digest, GIB).await }
    });
    tokio::time::sleep(Duration::from_secs(59)).await;
    assert!(!follower.is_finished(), "60 秒より前に待ちを打ち切った");

    // 61 秒の時点で打ち切られていること（上限が 61 秒より長ければ、ここで期限に掛かる）。
    tokio::time::sleep(Duration::from_secs(2)).await;
    let supply = tokio::time::timeout(Duration::from_millis(500), follower)
        .await
        .expect("60 秒を超えても待ち続けている")
        .unwrap()
        .unwrap();
    let BlobSupply::Relayed(mut relayed) = supply else {
        panic!("中継になっていない");
    };
    let mut received = Vec::new();
    while let Some(item) = tokio::time::timeout(RELAY_TEST_LIMIT, relayed.stream.next())
        .await
        .expect("本文が読み終わらない")
    {
        received.extend_from_slice(&item.unwrap());
    }
    assert_eq!(received, content);
    drop(leader);
}

/// 読まない先の要求の後ろで上限を超えて待った要求は、独立に上流から取得して、検証済みの
/// 全体を受け取る。その時点で上流への取得は 2 本になる。
#[tokio::test]
async fn a_follower_relays_independently_after_the_wait_limit() {
    let blob = vec![6u8; 256 * 1024];
    let upstream = serving_upstream(&server_manifest(), &blob).await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = short_wait_app(dir.path(), &upstream.uri(), &free, 32);
    let uri = blob_uri(&blob);

    let leader = held_request(&app, axum::http::Method::GET, &uri).await;
    let follower = spawn_held_get(&app, &uri);
    assert_eq!(finishes_within(follower).await, Ok(blob.clone()));
    assert_eq!(blob_requests_to(&upstream, &blob).await, 2);

    assert_eq!(read_held_body(leader).await, Ok(blob.clone()));
    assert!(!stored_blob_file(dir.path(), &blob).exists());
}

/// 待ちを打ち切った要求は、錠を持たないので、空きが回復していても保存しない。
#[tokio::test]
async fn a_timed_out_follower_never_stores() {
    let blob = vec![4u8; 256 * 1024];
    let upstream = serving_upstream(&server_manifest(), &blob).await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = short_wait_app(dir.path(), &upstream.uri(), &free, 32);
    let uri = blob_uri(&blob);

    let leader = held_request(&app, axum::http::Method::GET, &uri).await;
    set_free_space(&free, 5 * GIB);
    let follower = spawn_held_get(&app, &uri);
    assert_eq!(finishes_within(follower).await, Ok(blob.clone()));
    assert!(
        !stored_blob_file(dir.path(), &blob).exists(),
        "待ちを打ち切った要求が保存した"
    );
    assert!(temp_files(dir.path()).is_empty());
    drop(leader);
}

/// 待ちを打ち切った要求も、ダイジェストが一致しなければ成功にしない。
#[tokio::test]
async fn a_timed_out_follower_fails_on_a_digest_mismatch() {
    let genuine = b"the content that the digest was computed from".to_vec();
    let tampered = b"the content that the upstream sent instead!!!".to_vec();
    let upstream = serving_upstream(&server_manifest(), b"seed").await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/v2/{SERVER_REPO}/blobs/{}",
            digest_of(&genuine)
        )))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tampered))
        .mount(&upstream)
        .await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = short_wait_app(dir.path(), &upstream.uri(), &free, 32);
    let uri = blob_uri(&genuine);

    let leader = held_request(&app, axum::http::Method::GET, &uri).await;
    let follower = spawn_held_get(&app, &uri);
    assert_eq!(finishes_within(follower).await, Err(()));
    assert_eq!(blob_requests_to(&upstream, &genuine).await, 2);
    assert!(!stored_blob_file(dir.path(), &genuine).exists());
    drop(leader);
}

/// REQ-0035: 待ちを打ち切った要求の範囲指定は、指定された範囲だけを 206 で返し、保存しない。
#[tokio::test]
async fn a_timed_out_follower_serves_a_range_request() {
    let blob = multi_chunk_blob();
    let upstream = serving_upstream(&server_manifest(), &blob).await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = short_wait_app(dir.path(), &upstream.uri(), &free, 32);
    let uri = blob_uri(&blob);

    let leader = held_request(&app, axum::http::Method::GET, &uri).await;
    let request = axum::http::Request::builder()
        .uri(&uri)
        .header("Range", "bytes=100000-300000")
        .body(axum::body::Body::empty())
        .unwrap();
    let response = tokio::time::timeout(RELAY_TEST_LIMIT, app.clone().oneshot(request))
        .await
        .expect("範囲指定の応答が返らない")
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        response.headers().get("content-range").unwrap(),
        &format!("bytes 100000-300000/{}", blob.len())
    );
    assert_eq!(response.headers().get("content-length").unwrap(), "200001");
    assert_eq!(
        read_held_body(response).await,
        Ok(blob[100000..=300000].to_vec())
    );
    assert_eq!(blob_requests_to(&upstream, &blob).await, 2);
    assert!(!stored_blob_file(dir.path(), &blob).exists());
    drop(leader);
}

/// 待ちを打ち切った要求の `HEAD` は、独立に取得して検証してから 200 を返し、保存しない。
/// 内容がダイジェストと一致しなければ 502 にする。
#[tokio::test]
async fn a_timed_out_follower_verifies_before_answering_head() {
    let genuine = b"the content that the digest was computed from".to_vec();
    let tampered = b"the content that the upstream sent instead!!!".to_vec();
    for (served, expected) in [
        (genuine.clone(), axum::http::StatusCode::OK),
        (tampered, axum::http::StatusCode::BAD_GATEWAY),
    ] {
        let upstream = serving_upstream(&server_manifest(), b"seed").await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v2/{SERVER_REPO}/blobs/{}",
                digest_of(&genuine)
            )))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(served))
            .mount(&upstream)
            .await;
        let dir = tempdir().unwrap();
        let free = free_space(0);
        let app = short_wait_app(dir.path(), &upstream.uri(), &free, 32);
        let uri = blob_uri(&genuine);

        let leader = held_request(&app, axum::http::Method::GET, &uri).await;
        let response = held_request(&app, axum::http::Method::HEAD, &uri).await;
        assert_eq!(response.status(), expected);
        if expected == axum::http::StatusCode::OK {
            assert_eq!(
                response.headers().get("content-length").unwrap(),
                &genuine.len().to_string()
            );
        }
        assert_eq!(blob_requests_to(&upstream, &genuine).await, 2);
        assert!(!stored_blob_file(dir.path(), &genuine).exists());
        drop(leader);
    }
}

/// 待ちを打ち切った要求も、取得の枠は通常どおり待つ。
#[tokio::test]
async fn a_timed_out_follower_still_waits_for_a_fetch_slot() {
    let blob = vec![1u8; 256 * 1024];
    let upstream = serving_upstream(&server_manifest(), &blob).await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = short_wait_app(dir.path(), &upstream.uri(), &free, 1);
    let uri = blob_uri(&blob);

    let leader = held_request(&app, axum::http::Method::GET, &uri).await;
    let follower = spawn_held_get(&app, &uri);
    tokio::time::sleep(SHORT_RELAY_WAIT * 3).await;
    assert!(!follower.is_finished());
    assert_eq!(blob_requests_to(&upstream, &blob).await, 1);

    assert_eq!(read_held_body(leader).await, Ok(blob.clone()));
    assert_eq!(finishes_within(follower).await, Ok(blob.clone()));
}

/// 上限を超えた時点で錠の持ち主がまだ中継を始めていなくても、後で中継が始まれば、
/// その時点で待ちをやめる。
#[tokio::test]
async fn a_follower_past_the_limit_gives_up_when_the_relay_starts_later() {
    let blob = vec![11u8; 256 * 1024];
    let (first, second) = (vec![12u8; 1024], vec![13u8; 1024]);
    let upstream = serving_upstream(&server_manifest(), &blob).await;
    mount_blob(&upstream, &first).await;
    mount_blob(&upstream, &second).await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let state = short_wait_state(dir.path(), &upstream.uri(), &free, 2);
    let app = build_router_shared(Arc::clone(&state));
    let uri = blob_uri(&blob);
    let digest = digest_of(&blob);

    // 枠を 2 件とも別の中継で塞ぐ。先の要求は、錠を持ったまま枠を待つ。
    let held_first = held_request(&app, axum::http::Method::GET, &blob_uri(&first)).await;
    let held_second = held_request(&app, axum::http::Method::GET, &blob_uri(&second)).await;
    let leader = tokio::spawn({
        let (app, uri) = (app.clone(), uri.clone());
        async move { held_request(&app, axum::http::Method::GET, &uri).await }
    });
    // 先の要求が錠を取ってから後続を始める（錠の待ち行列に入ったことを観測する）。
    blob_requests_in_flight_reach(&state, &digest, 1).await;
    let follower = spawn_held_get(&app, &uri);
    // 後続が待ち行列に入れば上限の計時は始まっているので、この待ちで上限を確実に超える。
    blob_requests_in_flight_reach(&state, &digest, 2).await;
    tokio::time::sleep(SHORT_RELAY_WAIT * 2).await;
    assert!(!follower.is_finished(), "中継が始まる前に待ちをやめた");
    // 待ちをやめた要求は待ち行列の予約を手放すので、2 件のままなら待ち続けている。
    assert_eq!(state.layout().blob_requests_in_flight(&digest), 2);
    assert_eq!(blob_requests_to(&upstream, &blob).await, 0);

    drop(held_first);
    let leader = tokio::time::timeout(RELAY_TEST_LIMIT, leader)
        .await
        .expect("先の要求が進まない")
        .unwrap();
    drop(held_second);
    assert_eq!(finishes_within(follower).await, Ok(blob.clone()));
    drop(leader);
}

/// 保存する要求の後ろでは、上限を超えても待ち続け、保存された内容を受け取る（上流への
/// 取得は 1 回）。
#[tokio::test]
async fn followers_of_a_storing_leader_keep_waiting_beyond_the_wait_limit() {
    let blob = vec![14u8; 64 * 1024];
    let upstream = serving_upstream(&server_manifest(), &blob).await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/v2/{SERVER_REPO}/blobs/{}",
            digest_of(&blob)
        )))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(blob.clone())
                .set_delay(SHORT_RELAY_WAIT * 4),
        )
        .with_priority(1)
        .mount(&upstream)
        .await;
    let dir = tempdir().unwrap();
    let free = free_space(5 * GIB);
    let app = short_wait_app(dir.path(), &upstream.uri(), &free, 32);
    let uri = blob_uri(&blob);

    let leader = spawn_held_get(&app, &uri);
    let follower = spawn_held_get(&app, &uri);
    assert_eq!(finishes_within(leader).await, Ok(blob.clone()));
    assert_eq!(finishes_within(follower).await, Ok(blob.clone()));
    assert_eq!(blob_requests_to(&upstream, &blob).await, 1);
    assert!(stored_blob_file(dir.path(), &blob).exists());
}

// ---------------------------------------------------------------------------
// REQ-0091: 実際の接続（`serve_with_limits`。`main` と同じ待ち受け）でも、先の接続が
// 終われば、待っていた要求が進む。待ちの上限（60 秒）より短い期限で確かめる。
// ---------------------------------------------------------------------------

/// 中継の本文を送り切る前に書き込みが止まる大きさ（ソケットの緩衝より十分に大きい）。
/// 大きすぎると、遅い CI で後続の受信が期限に掛かるので、緩衝を超える範囲で小さくする。
const SOCKET_BLOB_BYTES: usize = 8 * 1024 * 1024;

/// 中継のみのルータを実際の待ち受けで配信し、本文をまだ読んでいない先の接続と、待っている
/// 後続の要求を作る。
async fn socket_leader_and_follower(
    io_stall_timeout: Duration,
) -> (
    tokio::net::TcpStream,
    tokio::task::JoinHandle<Vec<u8>>,
    Vec<u8>,
    wiremock::MockServer,
    tempfile::TempDir,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let blob = vec![15u8; SOCKET_BLOB_BYTES];
    let upstream = serving_upstream(&server_manifest(), &blob).await;
    let dir = tempdir().unwrap();
    let free = free_space(0);
    let app = build_router_shared(free_space_state(dir.path(), &upstream.uri(), &free));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_with_limits(
        listener,
        None,
        app,
        ListenerLimits {
            io_stall_timeout,
            ..ListenerLimits::default()
        },
    ));
    let uri = blob_uri(&blob);

    let mut leader = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!("GET {uri} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    leader.write_all(request.as_bytes()).await.unwrap();
    let mut head = [0u8; 1024];
    let read = tokio::time::timeout(RELAY_TEST_LIMIT, leader.read(&mut head))
        .await
        .expect("先の要求の応答が始まらない")
        .unwrap();
    assert!(head[..read].starts_with(b"HTTP/1.1 200"));

    let follower = tokio::spawn(async move {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let response = client
            .get(format!("http://{addr}{uri}"))
            .send()
            .await
            .unwrap();
        response.bytes().await.unwrap().to_vec()
    });
    (leader, follower, blob, upstream, dir)
}

async fn follower_receives(follower: tokio::task::JoinHandle<Vec<u8>>, blob: &[u8]) {
    let received = tokio::time::timeout(Duration::from_secs(30), follower)
        .await
        .expect("先の接続が終わっても後続が進まない")
        .unwrap();
    assert!(received == blob, "後続が受け取った内容が違う");
}

/// 先の接続のクライアントが本文の途中で接続を閉じると、待っていた要求が進む。
#[tokio::test]
async fn a_socket_leader_closing_mid_body_lets_the_follower_proceed() {
    let (leader, follower, blob, upstream, _dir) =
        socket_leader_and_follower(Duration::from_secs(60)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!follower.is_finished(), "先の接続があるのに後続が進んだ");
    assert_eq!(blob_requests_to(&upstream, &blob).await, 1);

    drop(leader);
    follower_receives(follower, &blob).await;
    assert_eq!(blob_requests_to(&upstream, &blob).await, 2);
}

/// 本文を読まない先の接続は、書き込み停止の期限（REQ-0096）で打ち切られ、待っていた
/// 要求が進む。
#[tokio::test]
async fn a_socket_leader_that_never_reads_is_cut_off_and_the_follower_proceeds() {
    let (leader, follower, blob, upstream, _dir) =
        socket_leader_and_follower(Duration::from_secs(3)).await;
    // 期限より前は後続が進まないこと（先の中継が本文を送り切れず、止まっていること）。
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!follower.is_finished(), "先の接続があるのに後続が進んだ");
    follower_receives(follower, &blob).await;
    assert_eq!(blob_requests_to(&upstream, &blob).await, 2);
    drop(leader);
}

/// REQ-0074: 取得中の一時ファイルは、更新時刻が古くても定期の掃除で消さない（上流が
/// 少しずつ送る取得は、緩衝が満ちるまで更新時刻が進まない）。
#[tokio::test]
async fn temp_sweep_keeps_the_temp_file_of_an_active_fetch_even_when_old() {
    let blob = vec![16u8; 64 * 1024];
    let uri = stalling_upstream(&blob).await;
    let dir = tempdir().unwrap();
    let state = Arc::new(AppState::new(routing_to(&uri), dir.path()));
    let app = build_router_shared(Arc::clone(&state));

    let request = tokio::spawn({
        let (app, blob_uri) = (app.clone(), blob_uri(&blob));
        async move { server_get(&app, &blob_uri).await }
    });
    let mut files = Vec::new();
    for _ in 0..300 {
        files = temp_files(dir.path());
        if !files.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(files.len(), 1, "取得の途中の一時ファイルができていない");
    let active = dir.path().join("blobs/sha256").join(&files[0]);
    let orphan = dir.path().join("blobs/sha256/0000.tmp.1.1");
    std::fs::write(&orphan, b"left over").unwrap();
    let old = std::time::SystemTime::now() - Duration::from_secs(2 * 60 * 60);
    for path in [&active, &orphan] {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(old)
            .unwrap();
    }

    let removed = state.layout().sweep_temp_files_once().await.unwrap();
    assert_eq!(removed, 1);
    assert!(active.exists(), "取得中の一時ファイルを掃除が消した");
    assert!(!orphan.exists());

    request.abort();
    let _ = request.await;
}

/// 認証が要らないと判定した上流が、その後の取得に 401 と `realm` を返しても、
/// `realm`（`realm_is_trusted` を通っていない宛先）へは問い合わせない。
#[tokio::test]
async fn anonymous_upstream_never_contacts_an_unchecked_realm() {
    let server = MockServer::start().await;
    let elsewhere = MockServer::start().await;
    let repository = "library/nginx";
    let digest = digest_of(b"never served");

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let challenge = ResponseTemplate::new(401).insert_header(
        "WWW-Authenticate",
        format!(r#"Bearer realm="{}/token""#, elsewhere.uri()),
    );
    Mock::given(path(format!("/v2/{repository}/blobs/{digest}")))
        .respond_with(challenge.clone())
        .mount(&server)
        .await;
    Mock::given(path(format!("/v2/{repository}/manifests/latest")))
        .respond_with(challenge)
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let blobs = BlobCache::new(store_dir.path(), OciBlobSource::new());
    let manifests = ManifestCache::new(store_dir.path(), OciBlobSource::new());

    assert!(blobs.get(&upstream, repository, &digest).await.is_err());
    let reference = ManifestReference::Tag("latest".to_string());
    assert!(manifests
        .get(&upstream, repository, &reference)
        .await
        .is_err());
    assert!(elsewhere.received_requests().await.unwrap().is_empty());
}

/// blob は保存先（CDN）へのリダイレクトを追うが、別の宛先へは認証情報を渡さない。
#[tokio::test]
async fn blob_redirect_to_another_host_is_followed_without_credentials() {
    let server = MockServer::start().await;
    let cdn = MockServer::start().await;
    let repository = "library/nginx";
    let content = b"served by the storage backend".to_vec();
    let digest = digest_of(&content);

    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(r#"Bearer realm="{}/token""#, server.uri()),
        ))
        .mount(&server)
        .await;
    Mock::given(path("/token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"token": "opaque"})),
        )
        .mount(&server)
        .await;
    Mock::given(path(format!("/v2/{repository}/blobs/{digest}")))
        .respond_with(
            ResponseTemplate::new(307).insert_header("Location", format!("{}/x", cdn.uri())),
        )
        .mount(&server)
        .await;
    Mock::given(path("/x"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.clone()))
        .mount(&cdn)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = BlobCache::new(store_dir.path(), OciBlobSource::new());

    let path = cache.get(&upstream, repository, &digest).await.unwrap();

    assert_eq!(std::fs::read(path).unwrap(), content);
    let requests = cdn.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(!requests[0].headers.contains_key("authorization"));
}

/// 受け付けないアルゴリズム（sha384）のダイジェストを上流が付けても、その名前では
/// 保存しない（退避・掃除の対象外で、取得の経路からも使われないため）。
#[tokio::test]
async fn upstream_sha384_digest_is_not_stored() {
    let server = MockServer::start().await;
    let repository = "library/nginx";
    let body = br#"{"schemaVersion":2}"#.to_vec();
    let sha384 = format!("sha384:{}", hex::encode(sha2::Sha384::digest(&body)));
    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    Mock::given(path(format!("/v2/{repository}/manifests/latest")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Docker-Content-Digest", sha384.as_str())
                .set_body_bytes(body),
        )
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = ManifestCache::new(store_dir.path(), OciBlobSource::new());
    let reference = ManifestReference::Tag("latest".to_string());

    let result = cache.get(&upstream, repository, &reference).await;

    assert!(result.is_err());
    assert!(!store_dir.path().join("blobs").join("sha384").exists());
}

// ---------------------------------------------------------------------------
// REQ-0108: 別の宛先へのリダイレクトを追わない（blob の取得は対象外）
// ---------------------------------------------------------------------------

const REDIRECT_REPO: &str = "library/nginx";
const REDIRECT_BODY: &[u8] = br#"{"schemaVersion":2}"#;

/// 同じ待ち受けを別のホスト名（`localhost`）で指す URL。
fn as_other_host(server: &MockServer) -> String {
    server.uri().replace("127.0.0.1", "localhost")
}

/// リダイレクトの宛先。追っていれば要求が届き、成功の応答を返す。
async fn redirect_target() -> MockServer {
    let target = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"token": "t", "schemaVersion": 2})),
        )
        .mount(&target)
        .await;
    target
}

fn redirect_to(target: &MockServer) -> ResponseTemplate {
    ResponseTemplate::new(302).insert_header("Location", format!("{}/moved", as_other_host(target)))
}

async fn mount(server: &MockServer, verb: &str, at: String, response: ResponseTemplate) {
    Mock::given(method(verb))
        .and(path(at))
        .respond_with(response)
        .mount(server)
        .await;
}

fn manifest_path(reference: &str) -> String {
    format!("/v2/{REDIRECT_REPO}/manifests/{reference}")
}

fn tags_path() -> String {
    format!("/v2/{REDIRECT_REPO}/tags/list")
}

/// 認証の要らない上流（存在確認と `GET /v2/` が成功する）。
async fn open_upstream() -> MockServer {
    let server = MockServer::start().await;
    mount(&server, "GET", tags_path(), ResponseTemplate::new(200)).await;
    mount(
        &server,
        "GET",
        "/v2/".to_string(),
        ResponseTemplate::new(200),
    )
    .await;
    server
}

/// タグの有効期間を 0 にしたサーバ。
fn redirect_app(servers: &[(&str, &MockServer)], dir: &std::path::Path) -> axum::Router {
    let config = RoutingConfig {
        upstreams: servers
            .iter()
            .map(|(id, server)| Upstream::new(*id, server.uri()))
            .collect(),
        probe_timeout: Duration::from_secs(2),
        ..Default::default()
    };
    build_router_shared(Arc::new(
        AppState::new(config, dir).with_tag_manifest_ttl(Duration::ZERO),
    ))
}

/// 状態コードと、stale を示す `Warning` があるか。
async fn manifest_result(app: &axum::Router, reference: &str) -> (u16, bool) {
    let request = axum::http::Request::builder()
        .uri(manifest_path(reference))
        .body(axum::body::Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    (
        response.status().as_u16(),
        response.headers().contains_key("warning"),
    )
}

async fn requests_to(server: &MockServer, verb: &str, at: &str) -> usize {
    let requests = server.received_requests().await.unwrap();
    requests
        .iter()
        .filter(|r| r.method.as_str() == verb && r.url.path() == at)
        .count()
}

async fn untouched(target: &MockServer) -> bool {
    target.received_requests().await.unwrap().is_empty()
}

/// 存在確認が 3xx なら、その上流は失敗として次の上流へ進む。
#[tokio::test]
async fn redirected_existence_check_falls_back_to_the_next_upstream() {
    let target = redirect_target().await;
    let first = MockServer::start().await;
    mount(&first, "GET", tags_path(), redirect_to(&target)).await;
    let second = open_upstream().await;
    let ok = ResponseTemplate::new(200).set_body_bytes(REDIRECT_BODY.to_vec());
    mount(&second, "GET", manifest_path("latest"), ok).await;
    let dir = tempdir().unwrap();
    let app = redirect_app(&[("docker.io", &first), ("ghcr.io", &second)], dir.path());

    assert_eq!(manifest_result(&app, "latest").await, (200, false));
    assert!(untouched(&target).await);
}

/// 他の上流が無ければ 502。不存在としては記録せず、次の要求で問い合わせ直す。
#[tokio::test]
async fn redirected_existence_check_is_an_error_and_is_not_cached_as_absent() {
    let target = redirect_target().await;
    let server = MockServer::start().await;
    mount(&server, "GET", tags_path(), redirect_to(&target)).await;
    let dir = tempdir().unwrap();
    let app = redirect_app(&[("docker.io", &server)], dir.path());

    assert_eq!(manifest_result(&app, "latest").await, (502, false));
    assert_eq!(manifest_result(&app, "latest").await, (502, false));
    assert_eq!(requests_to(&server, "GET", &tags_path()).await, 2);
    assert!(untouched(&target).await);
}

fn bearer_challenge(server: &MockServer) -> ResponseTemplate {
    ResponseTemplate::new(401).insert_header(
        "WWW-Authenticate",
        format!(r#"Bearer realm="{}/token""#, server.uri()),
    )
}

/// 存在確認の途中のトークン取得が 3xx なら、次の上流へ進む。
#[tokio::test]
async fn redirected_token_during_existence_check_falls_back_to_the_next_upstream() {
    let target = redirect_target().await;
    let first = MockServer::start().await;
    mount(&first, "GET", tags_path(), bearer_challenge(&first)).await;
    mount(&first, "GET", "/token".to_string(), redirect_to(&target)).await;
    let second = open_upstream().await;
    let ok = ResponseTemplate::new(200).set_body_bytes(REDIRECT_BODY.to_vec());
    mount(&second, "GET", manifest_path("latest"), ok).await;
    let dir = tempdir().unwrap();
    let app = redirect_app(&[("docker.io", &first), ("ghcr.io", &second)], dir.path());

    assert_eq!(manifest_result(&app, "latest").await, (200, false));
    assert_eq!(requests_to(&first, "GET", "/token").await, 1);
    assert!(untouched(&target).await);
}

/// 取得の前のトークン取得が 3xx なら 502。保存済みのタグがあっても返さない。
#[tokio::test]
async fn redirected_token_for_a_manifest_is_an_error() {
    let target = redirect_target().await;
    let server = MockServer::start().await;
    mount(&server, "GET", tags_path(), ResponseTemplate::new(200)).await;
    mount(
        &server,
        "GET",
        "/v2/".to_string(),
        bearer_challenge(&server),
    )
    .await;
    mount(&server, "GET", "/token".to_string(), redirect_to(&target)).await;
    let dir = tempdir().unwrap();
    let app = redirect_app(&[("docker.io", &server)], dir.path());

    assert_eq!(manifest_result(&app, "latest").await, (502, false));
    assert_eq!(requests_to(&server, "GET", "/token").await, 1);
    assert!(untouched(&target).await);

    // 一度取得して保存した後に、トークンの取得だけがリダイレクトになる
    server.reset().await;
    mount(&server, "GET", tags_path(), ResponseTemplate::new(200)).await;
    mount(
        &server,
        "GET",
        "/v2/".to_string(),
        bearer_challenge(&server),
    )
    .await;
    let token = ResponseTemplate::new(200).set_body_json(serde_json::json!({"token": "t"}));
    mount(&server, "GET", "/token".to_string(), token).await;
    let ok = ResponseTemplate::new(200).set_body_bytes(REDIRECT_BODY.to_vec());
    for verb in ["HEAD", "GET"] {
        mount(&server, verb, manifest_path("latest"), ok.clone()).await;
    }
    assert_eq!(manifest_result(&app, "latest").await, (200, false));

    server.reset().await;
    // 存在確認にもトークンが要る上流にする
    mount(&server, "GET", tags_path(), bearer_challenge(&server)).await;
    mount(&server, "GET", "/token".to_string(), redirect_to(&target)).await;
    assert_eq!(manifest_result(&app, "latest").await, (502, false));
    assert!(requests_to(&server, "GET", "/token").await >= 1);
    assert!(untouched(&target).await);
}

/// 認証方式の確認（`GET /v2/`）が 3xx なら 502。
#[tokio::test]
async fn redirected_auth_check_is_an_error_through_the_server() {
    let target = redirect_target().await;
    let server = MockServer::start().await;
    mount(&server, "GET", tags_path(), ResponseTemplate::new(200)).await;
    mount(&server, "GET", "/v2/".to_string(), redirect_to(&target)).await;
    let dir = tempdir().unwrap();
    let app = redirect_app(&[("docker.io", &server)], dir.path());

    assert_eq!(manifest_result(&app, "latest").await, (502, false));
    assert_eq!(requests_to(&server, "GET", "/v2/").await, 1);
    assert!(untouched(&target).await);
}

/// マニフェストの `GET` が 3xx なら、保存済みのタグがあっても 502（使えない応答）。
/// 再検証の `HEAD` が 3xx の時も追わず、`GET` で確かめ直す。
#[tokio::test]
async fn redirected_manifest_requests_are_not_followed() {
    let target = redirect_target().await;
    let server = open_upstream().await;
    let ok = ResponseTemplate::new(200).set_body_bytes(REDIRECT_BODY.to_vec());
    Mock::given(method("GET"))
        .and(path(manifest_path("latest")))
        .respond_with(ok)
        .up_to_n_times(2)
        .mount(&server)
        .await;
    mount(
        &server,
        "HEAD",
        manifest_path("latest"),
        redirect_to(&target),
    )
    .await;
    mount(
        &server,
        "GET",
        manifest_path("latest"),
        redirect_to(&target),
    )
    .await;
    let missing = digest_of(b"not stored");
    for reference in ["other", missing.as_str()] {
        mount(
            &server,
            "GET",
            manifest_path(reference),
            redirect_to(&target),
        )
        .await;
    }
    let dir = tempdir().unwrap();
    let app = redirect_app(&[("docker.io", &server)], dir.path());

    assert_eq!(manifest_result(&app, "latest").await, (200, false));
    // `HEAD` は 3xx、`GET` は成功
    assert_eq!(manifest_result(&app, "latest").await, (200, false));
    // `HEAD` も `GET` も 3xx。使えない応答なので、保存済みの内容は返さない
    assert_eq!(manifest_result(&app, "latest").await, (502, false));
    assert_eq!(
        requests_to(&server, "HEAD", &manifest_path("latest")).await,
        2
    );
    assert_eq!(manifest_result(&app, "other").await, (502, false));
    assert_eq!(manifest_result(&app, &missing).await, (502, false));
    assert!(untouched(&target).await);
}

/// 上流の sha384 の `Docker-Content-Digest` は受け付けない。使えない応答なので、保存済み
/// のタグがあっても 502。
#[tokio::test]
async fn upstream_sha384_digest_gives_502_even_with_a_stored_manifest() {
    let server = open_upstream().await;
    let sha384 = format!(
        "sha384:{}",
        hex::encode(sha2::Sha384::digest(REDIRECT_BODY))
    );
    let ok = ResponseTemplate::new(200).set_body_bytes(REDIRECT_BODY.to_vec());
    Mock::given(method("GET"))
        .and(path(manifest_path("latest")))
        .respond_with(ok.clone())
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let rejected = ok.insert_header("Docker-Content-Digest", sha384.as_str());
    for reference in ["latest", "other"] {
        mount(&server, "GET", manifest_path(reference), rejected.clone()).await;
    }
    reject_head_as_unsupported(&server, "latest").await;
    let dir = tempdir().unwrap();
    let app = redirect_app(&[("docker.io", &server)], dir.path());

    assert_eq!(manifest_result(&app, "latest").await, (200, false));
    assert_eq!(manifest_result(&app, "latest").await, (502, false));
    assert_eq!(manifest_result(&app, "other").await, (502, false));
}

fn moved_to(location: impl AsRef<str>) -> ResponseTemplate {
    ResponseTemplate::new(302).insert_header("Location", location.as_ref())
}

fn manifest_answer() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_raw(
        REDIRECT_BODY.to_vec(),
        "application/vnd.oci.image.manifest.v1+json",
    )
}

/// `Bearer` の認証を求める上流の、認証の確認（`check`）とトークンの取得（`token`）。
async fn mount_bearer(server: &MockServer, check: &str, token: &str) {
    let challenge = format!(r#"Bearer realm="{}/token",service="r""#, server.uri());
    mount(
        server,
        "GET",
        check.to_string(),
        ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
    )
    .await;
    mount(
        server,
        "GET",
        token.to_string(),
        ResponseTemplate::new(200).set_body_json(serde_json::json!({"token": "opaque"})),
    )
    .await;
}

/// 存在確認・認証方式の確認・トークンの取得・マニフェストの取得は、同じ宛先の
/// リダイレクトなら追って成功する。匿名の確認の `HEAD` も同じ。
#[tokio::test]
async fn redirects_within_the_same_host_are_followed() {
    let server = MockServer::start().await;
    let tags = ResponseTemplate::new(200).set_body_json(serde_json::json!({"tags": []}));
    mount(&server, "GET", tags_path(), moved_to("/a/tags")).await;
    mount(&server, "GET", "/a/tags".to_string(), tags).await;
    mount(&server, "GET", "/v2/".to_string(), moved_to("/a/v2")).await;
    mount(&server, "GET", "/token".to_string(), moved_to("/a/token")).await;
    mount_bearer(&server, "/a/v2", "/a/token").await;
    for verb in ["HEAD", "GET"] {
        mount(&server, verb, manifest_path("latest"), moved_to("/a/m")).await;
        mount(&server, verb, "/a/m".to_string(), manifest_answer()).await;
    }
    let dir = tempdir().unwrap();
    let app = redirect_app(&[("docker.io", &server)], dir.path());

    assert_eq!(manifest_result(&app, "latest").await, (200, false));
    for (verb, at) in [
        ("GET", "/a/tags"),
        ("GET", "/a/v2"),
        ("GET", "/a/token"),
        ("HEAD", "/a/m"),
        ("GET", "/a/m"),
    ] {
        assert!(requests_to(&server, verb, at).await >= 1, "{verb} {at}");
    }
}

/// 同じホストの段の後の別のホストは追わない。どの問い合わせでも同じ。
#[tokio::test]
async fn a_redirect_chain_stops_before_another_host() {
    for at in [tags_path(), "/v2/".to_string(), manifest_path("latest")] {
        let target = redirect_target().await;
        let server = MockServer::start().await;
        mount(&server, "GET", at.clone(), moved_to("/a/next")).await;
        mount(&server, "GET", "/a/next".to_string(), redirect_to(&target)).await;
        mount(&server, "GET", tags_path(), ResponseTemplate::new(200)).await;
        mount(
            &server,
            "GET",
            "/v2/".to_string(),
            ResponseTemplate::new(200),
        )
        .await;
        let dir = tempdir().unwrap();
        let app = redirect_app(&[("docker.io", &server)], dir.path());

        assert_eq!(manifest_result(&app, "latest").await, (502, false), "{at}");
        assert_eq!(requests_to(&server, "GET", "/a/next").await, 1, "{at}");
        assert!(untouched(&target).await, "{at}");
    }
    let target = redirect_target().await;
    let server = MockServer::start().await;
    let challenge = format!(r#"Bearer realm="{}/token""#, server.uri());
    mount(&server, "GET", tags_path(), ResponseTemplate::new(200)).await;
    mount(
        &server,
        "GET",
        "/v2/".to_string(),
        ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
    )
    .await;
    mount(&server, "GET", "/token".to_string(), moved_to("/a/token")).await;
    mount(&server, "GET", "/a/token".to_string(), redirect_to(&target)).await;
    let dir = tempdir().unwrap();
    let app = redirect_app(&[("docker.io", &server)], dir.path());

    assert_eq!(manifest_result(&app, "latest").await, (502, false));
    assert_eq!(requests_to(&server, "GET", "/a/token").await, 1);
    assert!(untouched(&target).await);
}

/// 繰り返すリダイレクトは段数の上限で打ち切る。
#[tokio::test]
async fn a_redirect_loop_ends() {
    let server = open_upstream().await;
    mount(
        &server,
        "GET",
        manifest_path("latest"),
        moved_to(manifest_path("latest")),
    )
    .await;
    let dir = tempdir().unwrap();
    let app = redirect_app(&[("docker.io", &server)], dir.path());

    assert_eq!(manifest_result(&app, "latest").await, (502, false));
    assert_eq!(
        requests_to(&server, "GET", &manifest_path("latest")).await,
        6
    );
}

/// 同じホスト名でもポートが違えば追わず、要求を送らない。
#[tokio::test]
async fn another_port_is_not_followed() {
    let server = MockServer::start().await;
    let other = redirect_target().await;
    mount(&server, "GET", tags_path(), ResponseTemplate::new(200)).await;
    mount_bearer(&server, "/v2/", "/token").await;
    mount(&server, "HEAD", manifest_path("latest"), manifest_answer()).await;
    mount(
        &server,
        "GET",
        manifest_path("latest"),
        moved_to(format!("{}/a", other.uri())),
    )
    .await;
    let dir = tempdir().unwrap();
    let app = redirect_app(&[("docker.io", &server)], dir.path());

    assert_eq!(manifest_result(&app, "latest").await, (502, false));
    assert!(untouched(&other).await);
}

/// 同じホストの別のページ（ログイン画面など）へ移った先の 200 は、存在・匿名での
/// 到達・マニフェストのいずれとも扱わない。
#[tokio::test]
async fn a_followed_redirect_to_another_page_is_not_success() {
    let page = || ResponseTemplate::new(200).set_body_raw(b"<html>".to_vec(), "text/html");
    // 存在確認
    let first = MockServer::start().await;
    mount(&first, "GET", tags_path(), moved_to("/login")).await;
    mount(&first, "GET", "/login".to_string(), page()).await;
    let second = open_upstream().await;
    mount(&second, "GET", manifest_path("latest"), manifest_answer()).await;
    let dir = tempdir().unwrap();
    let app = redirect_app(&[("docker.io", &first), ("ghcr.io", &second)], dir.path());
    assert_eq!(manifest_result(&app, "latest").await, (200, false));
    assert_eq!(
        requests_to(&second, "GET", &manifest_path("latest")).await,
        1
    );

    // 匿名の確認の HEAD と、マニフェストの GET
    for verb in ["HEAD", "GET"] {
        let server = MockServer::start().await;
        mount(&server, "GET", tags_path(), ResponseTemplate::new(200)).await;
        mount_bearer(&server, "/v2/", "/token").await;
        mount(&server, verb, manifest_path("latest"), moved_to("/login")).await;
        mount(&server, verb, "/login".to_string(), page()).await;
        mount(&server, "HEAD", manifest_path("latest"), manifest_answer()).await;
        mount(&server, "GET", manifest_path("latest"), manifest_answer()).await;
        let dir = tempdir().unwrap();
        let app = redirect_app(&[("docker.io", &server)], dir.path());

        let (status, _) = manifest_result(&app, "latest").await;
        assert_ne!(status, 200, "{verb}");
        assert_eq!(requests_to(&server, verb, "/login").await, 1, "{verb}");
    }
}

/// 認証方式の確認がリダイレクトの先で成功しても、匿名であることは覚えない。
#[tokio::test]
async fn an_auth_check_answered_after_a_redirect_is_not_remembered_as_anonymous() {
    let server = MockServer::start().await;
    mount(&server, "GET", tags_path(), ResponseTemplate::new(200)).await;
    mount(&server, "GET", "/v2/".to_string(), moved_to("/login")).await;
    mount(
        &server,
        "GET",
        "/login".to_string(),
        ResponseTemplate::new(200),
    )
    .await;
    mount(&server, "GET", manifest_path("latest"), manifest_answer()).await;
    let dir = tempdir().unwrap();
    let app = redirect_app(&[("docker.io", &server)], dir.path());

    assert_eq!(manifest_result(&app, "latest").await, (200, false));
    assert_eq!(manifest_result(&app, "latest").await.0, 200);
    assert!(requests_to(&server, "GET", "/v2/").await >= 2);
}

// ---------------------------------------------------------------------------
// 上流のエラーの返し方と記録（REQ-0110 〜 REQ-0114）
// ---------------------------------------------------------------------------

/// 表で確かめる、上流の状態コードとクライアントへの状態コード。
const ERROR_STATUSES: [(u16, u16); 11] = [
    (400, 400),
    (401, 403),
    (403, 403),
    (404, 404),
    (410, 410),
    (451, 451),
    (429, 429),
    (500, 500),
    (502, 502),
    (503, 503),
    (504, 504),
];

/// 認証方式の確認と存在確認には成功し、他の全ての要求に `status` を返す上流へ
/// 切り替える。`probe_too` なら存在確認にも `status` を返す。
async fn switch_to_status(upstream: &MockServer, status: u16, probe_too: bool) {
    upstream.reset().await;
    register_anonymous_v2(upstream).await;
    if !probe_too {
        Mock::given(method("GET"))
            .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(upstream)
            .await;
    }
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(status).set_body_string("upstream detail"))
        .mount(upstream)
        .await;
}

async fn upstream_requests(upstream: &MockServer) -> usize {
    upstream.received_requests().await.unwrap().len()
}

fn latest_uri() -> String {
    format!("/v2/{SERVER_REPO}/manifests/latest")
}

/// タグ指定・ダイジェスト指定のマニフェストと blob の要求先。
fn target_uris(manifest: &[u8], blob: &[u8]) -> [String; 3] {
    [
        latest_uri(),
        format!("/v2/{SERVER_REPO}/manifests/{}", digest_of(manifest)),
        format!("/v2/{SERVER_REPO}/blobs/{}", digest_of(blob)),
    ]
}

/// REQ-0111: 保存済みの内容が無ければ、存在確認と取得のどちらのエラーも同じ状態コード
/// （401 は 403）で返し、上流の本文やヘッダは渡さない。
#[tokio::test]
async fn upstream_error_status_is_passed_through_when_nothing_is_stored() {
    let mut wrong = Vec::new();
    for (status, expected) in ERROR_STATUSES {
        for probe_too in [false, true] {
            let upstream = MockServer::start().await;
            switch_to_status(&upstream, status, probe_too).await;
            let dir = tempdir().unwrap();
            let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
            for uri in target_uris(&server_manifest(), b"layer") {
                let (got, headers, body) = server_get(&app, &uri).await;
                if got.as_u16() != expected
                    || !body.is_empty()
                    || headers.contains_key("www-authenticate")
                {
                    wrong.push(format!("{status} probe={probe_too} {uri} -> {got}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "期待と異なる応答:\n{}", wrong.join("\n"));
}

/// REQ-0110 / REQ-0111: 保存済みの内容がある時、期限切れのタグは 429 だけが stale で、
/// 他は同じ状態コード。ダイジェスト指定のマニフェストと blob は上流へ問い合わせない。
#[tokio::test]
async fn upstream_errors_with_stored_content() {
    let mut wrong = Vec::new();
    for (status, expected) in ERROR_STATUSES {
        for probe_too in [false, true] {
            let manifest = server_manifest();
            let upstream = serving_upstream(&manifest, b"layer").await;
            let dir = tempdir().unwrap();
            let app = build_router_shared(server_state(
                dir.path(),
                &upstream.uri(),
                Some(Duration::ZERO),
            ));
            let [tag, by_digest, blob] = target_uris(&manifest, b"layer");
            for uri in [&tag, &by_digest, &blob] {
                assert_eq!(server_get(&app, uri).await.0, axum::http::StatusCode::OK);
            }
            switch_to_status(&upstream, status, probe_too).await;

            // 2 回目は記録から答える。
            for round in 0..2 {
                let (got, headers, body) = server_get(&app, &tag).await;
                let ok = if status == 429 {
                    got == axum::http::StatusCode::OK
                        && body == manifest
                        && headers.contains_key("warning")
                } else {
                    got.as_u16() == expected && body != manifest
                };
                if !ok {
                    wrong.push(format!("{status} probe={probe_too} {round} -> {got}"));
                }
            }
            let before = upstream_requests(&upstream).await;
            for uri in [&by_digest, &blob] {
                assert_eq!(server_get(&app, uri).await.0, axum::http::StatusCode::OK);
            }
            assert_eq!(upstream_requests(&upstream).await, before);
        }
    }
    assert!(wrong.is_empty(), "期待と異なる応答:\n{}", wrong.join("\n"));
}

/// 要求を上流へ中継する。止めると、以後の接続は拒否される。
struct Forwarder {
    uri: String,
    task: tokio::task::JoinHandle<()>,
}

async fn forwarder(upstream: &MockServer) -> Forwarder {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("http://{}", listener.local_addr().unwrap());
    let to = *upstream.address();
    let task = tokio::spawn(async move {
        // この集合は、タスクを止めると中の接続ごと破棄される。
        let mut connections = tokio::task::JoinSet::new();
        while let Ok((mut from, _)) = listener.accept().await {
            connections.spawn(async move {
                if let Ok(mut to) = tokio::net::TcpStream::connect(to).await {
                    let _ = tokio::io::copy_bidirectional(&mut from, &mut to).await;
                }
            });
        }
    });
    Forwarder { uri, task }
}

/// REQ-0110 / REQ-0111: 接続が拒否される時は、保存済みのタグを stale で返し、保存して
/// いない内容は 502。記録しないので、上流が戻れば次の要求で取得する。
#[tokio::test]
async fn refused_connection_serves_stale_or_bad_gateway() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"layer").await;
    let forward = forwarder(&upstream).await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(dir.path(), &forward.uri, Some(Duration::ZERO)));
    let [tag, _, blob] = target_uris(&manifest, b"layer");
    assert_eq!(server_get(&app, &tag).await.0, axum::http::StatusCode::OK);
    forward.task.abort();
    let _ = forward.task.await;

    for _ in 0..2 {
        let (status, headers, body) = server_get(&app, &tag).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(body, manifest);
        assert!(headers.contains_key("warning"));
        assert_eq!(
            server_get(&app, &blob).await.0,
            axum::http::StatusCode::BAD_GATEWAY
        );
    }
}

/// 要求のパスに応じた生の応答を返す上流。`None` は何も返さずに閉じる。
async fn raw_upstream(answer: impl Fn(&str) -> Option<String> + Send + Sync + 'static) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buffer = [0; 4096];
            let read = socket.read(&mut buffer).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
            let path = request.split_whitespace().nth(1).unwrap_or_default();
            if let Some(answer) = answer(path) {
                let _ = socket.write_all(answer.as_bytes()).await;
            }
        }
    });
    uri
}

fn raw_response(length: usize, body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {length}\r\n\r\n{body}")
}

/// REQ-0110 / REQ-0111: 応答の途中で切断された時は、保存済みのタグを stale で返し、
/// 保存していない内容は 502。
#[tokio::test]
async fn disconnection_mid_response_serves_stale_or_bad_gateway() {
    let manifest = String::from_utf8(server_manifest()).unwrap();
    let cut = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let uri = raw_upstream({
        let (manifest, cut) = (manifest.clone(), Arc::clone(&cut));
        move |path| {
            if !path.contains("/manifests/") && !path.contains("/blobs/") {
                return Some(raw_response(2, "{}"));
            }
            let length = manifest.len();
            Some(if cut.load(std::sync::atomic::Ordering::SeqCst) {
                raw_response(length, &manifest[..10])
            } else {
                raw_response(length, &manifest)
            })
        }
    })
    .await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(dir.path(), &uri, Some(Duration::ZERO)));
    assert_eq!(
        server_get(&app, &latest_uri()).await.0,
        axum::http::StatusCode::OK
    );
    cut.store(true, std::sync::atomic::Ordering::SeqCst);

    let (status, headers, body) = server_get(&app, &latest_uri()).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, manifest.as_bytes());
    assert!(headers.contains_key("warning"));
    let other = format!("/v2/{SERVER_REPO}/manifests/other");
    assert_eq!(
        server_get(&app, &other).await.0,
        axum::http::StatusCode::BAD_GATEWAY
    );
}

/// トークンが要る上流。存在確認にもトークンが要る。
async fn token_upstream(manifest: &[u8]) -> MockServer {
    let server = MockServer::start().await;
    mount_token_upstream(
        &server,
        manifest,
        ResponseTemplate::new(200).set_body_json(serde_json::json!({"token": "opaque"})),
    )
    .await;
    server
}

async fn mount_token_upstream(server: &MockServer, manifest: &[u8], token: ResponseTemplate) {
    let challenge = format!(r#"Bearer realm="{}/token""#, server.uri());
    let unauthorized =
        ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str());
    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(unauthorized.clone())
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/token"))
        .respond_with(token)
        .mount(server)
        .await;
    let tags = format!("/v2/{SERVER_REPO}/tags/list");
    Mock::given(method("GET"))
        .and(path(tags.clone()))
        .and(header_exists("authorization"))
        .respond_with(ResponseTemplate::new(200))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(tags))
        .respond_with(unauthorized)
        .mount(server)
        .await;
    for verb in ["GET", "HEAD"] {
        Mock::given(method(verb))
            .and(path(latest_uri()))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(manifest.to_vec()))
            .mount(server)
            .await;
    }
}

/// REQ-0110 / REQ-0111: トークン発行元の失敗も、上流レジストリと同じに扱う。
#[tokio::test]
async fn token_issuer_failures_are_answered_like_upstream_failures() {
    let slow = ResponseTemplate::new(200).set_delay(Duration::from_secs(60));
    let unreadable = ResponseTemplate::new(200).set_body_string("not a token");
    // (発行元の応答, 保存済みが無い時の応答, 保存済みがある時に stale か)
    let cases = [
        ("時間切れ", slow, 502, true),
        ("500", ResponseTemplate::new(500), 500, false),
        ("503", ResponseTemplate::new(503), 503, false),
        ("429", ResponseTemplate::new(429), 429, true),
        ("401", ResponseTemplate::new(401), 403, false),
        ("403", ResponseTemplate::new(403), 403, false),
        ("404", ResponseTemplate::new(404), 404, false),
        ("読めない", unreadable, 502, false),
    ];
    let mut wrong = Vec::new();
    for (name, token, uncached, stale) in cases {
        for stored in [false, true] {
            let manifest = server_manifest();
            let upstream = token_upstream(&manifest).await;
            let dir = tempdir().unwrap();
            // 認証方式の確認を覚えた状態にするため、同じサーバ状態を使い続ける。
            let app = build_router_shared(server_state_with_short_read_and_zero_ttl(
                dir.path(),
                &upstream.uri(),
            ));
            if stored {
                assert_eq!(
                    server_get(&app, &latest_uri()).await.0,
                    axum::http::StatusCode::OK
                );
            }
            upstream.reset().await;
            mount_token_upstream(&upstream, &manifest, token.clone()).await;

            let (status, headers, body) = server_get(&app, &latest_uri()).await;
            let ok = if stored && stale {
                status == axum::http::StatusCode::OK
                    && body == manifest
                    && headers.contains_key("warning")
            } else {
                status.as_u16() == uncached && body != manifest
            };
            if !ok {
                wrong.push(format!("{name} stored={stored} -> {status}"));
            }
        }
    }
    assert!(wrong.is_empty(), "期待と異なる応答:\n{}", wrong.join("\n"));
}

/// 存在確認（`tags/list`）の答え。
enum ProbeAnswer {
    Status(u16),
    Silent,
    Redirected,
}

/// REQ-0111: 複数の上流を探す時は、見つかった上流を使う。どこにも無ければ、設定順序で
/// 最初にエラー（不存在を除く）を返した上流の状態コード。
#[tokio::test]
async fn fallback_answers_with_the_first_error_in_configured_order() {
    use ProbeAnswer::{Redirected, Silent, Status};
    let cases = [
        ([Status(500), Status(403), Status(200)], 200),
        ([Status(404), Status(503), Status(403)], 503),
        ([Silent, Status(404), Status(403)], 403),
        ([Redirected, Status(404), Status(500)], 500),
        ([Silent, Status(404), Status(404)], 502),
        ([Redirected, Silent, Status(404)], 502),
        ([Status(401), Status(500), Status(404)], 403),
        ([Status(404), Status(404), Status(404)], 404),
    ];
    for (index, (answers, expected)) in cases.into_iter().enumerate() {
        let manifest = server_manifest();
        let mut servers = Vec::new();
        for answer in answers {
            let server = serving_upstream(&manifest, b"x").await;
            let response = match answer {
                Status(200) => None,
                Status(status) => Some(ResponseTemplate::new(status)),
                Silent => Some(ResponseTemplate::new(200).set_delay(Duration::from_secs(60))),
                Redirected => Some(
                    ResponseTemplate::new(302)
                        .insert_header("Location", "http://elsewhere.invalid/"),
                ),
            };
            if let Some(response) = response {
                server.reset().await;
                Mock::given(wiremock::matchers::any())
                    .respond_with(response)
                    .mount(&server)
                    .await;
            }
            servers.push(server);
        }
        let config = RoutingConfig {
            upstreams: ["docker.io", "ghcr.io", "quay.io"]
                .iter()
                .zip(&servers)
                .map(|(id, server)| Upstream::new(*id, server.uri()))
                .collect(),
            probe_timeout: Duration::from_millis(500),
            ..Default::default()
        };
        let dir = tempdir().unwrap();
        let app = build_router_shared(Arc::new(AppState::new(config, dir.path())));
        let status = server_get(&app, &latest_uri()).await.0;
        assert_eq!(status.as_u16(), expected, "case {index}");
    }
}

/// REQ-0112: エラーを返した対象は、記録している間は上流へ問い合わせない。
#[tokio::test]
async fn recorded_errors_are_answered_without_asking_the_upstream() {
    for probe_too in [false, true] {
        let upstream = MockServer::start().await;
        switch_to_status(&upstream, 500, probe_too).await;
        let dir = tempdir().unwrap();
        let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
        for base in target_uris(&server_manifest(), b"layer") {
            for uri in [base.clone(), format!("{base}?ns=docker.io")] {
                assert_eq!(server_get(&app, &uri).await.0.as_u16(), 500, "{uri}");
                let before = upstream_requests(&upstream).await;
                assert_eq!(server_get(&app, &uri).await.0.as_u16(), 500, "{uri}");
                assert_eq!(
                    upstream_requests(&upstream).await,
                    before,
                    "probe={probe_too} {uri}"
                );
            }
        }
    }
}

/// REQ-0112 / REQ-0113: 記録は既定で 1 分。期限の後は問い合わせ直す。
#[tokio::test]
async fn recorded_errors_expire_after_one_minute_by_default() {
    let upstream = MockServer::start().await;
    switch_to_status(&upstream, 500, false).await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
    assert_eq!(server_get(&app, &latest_uri()).await.0.as_u16(), 500);
    let asked = upstream_requests(&upstream).await;

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(59)).await;
    assert_eq!(server_get(&app, &latest_uri()).await.0.as_u16(), 500);
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::time::resume();
    assert_eq!(upstream_requests(&upstream).await, asked);

    assert_eq!(server_get(&app, &latest_uri()).await.0.as_u16(), 500);
    assert!(upstream_requests(&upstream).await > asked);
}

fn state_with_error_ttl(root: &std::path::Path, upstream_uri: &str, ttl: Duration) -> axum::Router {
    let state = Arc::into_inner(server_state(root, upstream_uri, None)).unwrap();
    build_router_shared(Arc::new(state.with_upstream_error_ttl(ttl)))
}

/// REQ-0112: 時間に 0 を設定した時は記録しない。
#[tokio::test]
async fn zero_error_ttl_records_nothing() {
    let upstream = MockServer::start().await;
    switch_to_status(&upstream, 500, false).await;
    let dir = tempdir().unwrap();
    let app = state_with_error_ttl(dir.path(), &upstream.uri(), Duration::ZERO);
    for uri in target_uris(&server_manifest(), b"layer") {
        assert_eq!(server_get(&app, &uri).await.0.as_u16(), 500);
        let before = upstream_requests(&upstream).await;
        assert_eq!(server_get(&app, &uri).await.0.as_u16(), 500);
        assert!(upstream_requests(&upstream).await > before, "{uri}");
    }
}

async fn get_with_accept(app: &axum::Router, uri: &str, accept: &str) -> u16 {
    let request = axum::http::Request::builder()
        .uri(uri)
        .header("Accept", accept)
        .body(axum::body::Body::empty())
        .unwrap();
    app.clone()
        .oneshot(request)
        .await
        .unwrap()
        .status()
        .as_u16()
}

/// REQ-0112: 記録は対象ごと。タグ、上流へ送る Accept の範囲、上流、リポジトリが違えば
/// 別の対象。
#[tokio::test]
async fn recorded_errors_are_kept_per_target() {
    const OCI: &str = "application/vnd.oci.image.manifest.v1+json";
    const DOCKER: &str = "application/vnd.docker.distribution.manifest.v2+json";
    let first = MockServer::start().await;
    let second = MockServer::start().await;
    for server in [&first, &second] {
        switch_to_status(server, 404, false).await;
    }
    let dir = tempdir().unwrap();
    let app = redirect_app(&[("docker.io", &first), ("ghcr.io", &second)], dir.path());
    let uri = format!("{}?ns=docker.io", latest_uri());
    assert_eq!(get_with_accept(&app, &uri, OCI).await, 404);

    for (other, accept, server) in [
        (uri.clone(), DOCKER, &first),
        (uri.replace("latest", "other"), OCI, &first),
        (uri.replace("docker.io", "ghcr.io"), OCI, &second),
        (uri.replace("library/nginx", "library/redis"), OCI, &first),
    ] {
        let before = upstream_requests(server).await;
        get_with_accept(&app, &other, accept).await;
        assert!(upstream_requests(server).await > before, "{other} {accept}");
    }
    let before = upstream_requests(&first).await;
    assert_eq!(get_with_accept(&app, &uri, OCI).await, 404);
    assert_eq!(upstream_requests(&first).await, before);
}

/// REQ-0110 / REQ-0112: 429 を記録している間は、上流へ問い合わせずに stale を返し、
/// 保存していなければ 429 を返す。
#[tokio::test]
async fn recorded_throttling_serves_stale_without_asking() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    let (app, uri) = expired_tag_server(&upstream, dir.path()).await;
    switch_to_status(&upstream, 429, false).await;
    let other = format!("/v2/{SERVER_REPO}/manifests/other");
    assert_eq!(server_get(&app, &uri).await.0, axum::http::StatusCode::OK);
    assert_eq!(server_get(&app, &other).await.0.as_u16(), 429);

    let before = upstream_requests(&upstream).await;
    let (status, headers, body) = server_get(&app, &uri).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, manifest);
    assert!(headers.contains_key("warning"));
    assert_eq!(server_get(&app, &other).await.0.as_u16(), 429);
    assert_eq!(upstream_requests(&upstream).await, before);
}

/// REQ-0110 / REQ-0112: `HEAD` が断った後の 429 は、記録している間も保存済みの内容を
/// 返さない。
#[tokio::test]
async fn throttling_after_a_refused_head_is_not_recorded_as_throttling() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"x").await;
    let dir = tempdir().unwrap();
    let (app, uri) = expired_tag_server(&upstream, dir.path()).await;
    switch_upstream_to_refused_head(&upstream, 403, ResponseTemplate::new(429)).await;
    for _ in 0..2 {
        let (status, _, body) = server_get(&app, &uri).await;
        assert_eq!(status.as_u16(), 403);
        assert_ne!(body, manifest);
    }
}

/// REQ-0111 / REQ-0112: ダイジェストの不一致と大きさの上限の超過は 502 で、保存済みの
/// 内容を返さず、記録もしない。
#[tokio::test]
async fn unusable_responses_are_bad_gateway_and_not_recorded() {
    let mismatch = ResponseTemplate::new(200)
        .set_body_bytes(server_manifest())
        .insert_header("Docker-Content-Digest", digest_of(b"other").as_str());
    let oversized = ResponseTemplate::new(200).set_body_bytes(vec![b' '; 4 * 1024 * 1024 + 1]);
    for response in [mismatch, oversized] {
        for stored in [false, true] {
            let manifest = server_manifest();
            let upstream = serving_upstream(&manifest, b"x").await;
            let dir = tempdir().unwrap();
            let app = build_router_shared(server_state(
                dir.path(),
                &upstream.uri(),
                Some(Duration::ZERO),
            ));
            if stored {
                assert_eq!(
                    server_get(&app, &latest_uri()).await.0,
                    axum::http::StatusCode::OK
                );
            }
            upstream.reset().await;
            register_anonymous_v2(&upstream).await;
            Mock::given(method("GET"))
                .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
                .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
                .mount(&upstream)
                .await;
            Mock::given(method("GET"))
                .and(path(latest_uri()))
                .respond_with(response.clone())
                .mount(&upstream)
                .await;
            for round in 1..=2 {
                assert_eq!(
                    server_get(&app, &latest_uri()).await.0,
                    axum::http::StatusCode::BAD_GATEWAY,
                    "stored={stored}"
                );
                let requests = upstream.received_requests().await.unwrap();
                assert_eq!(
                    manifest_requests_count(&requests, SERVER_REPO, "latest"),
                    round
                );
            }
        }
    }
}

/// REQ-0114: 件数の上限を超えたら、古い記録から捨てる。
#[tokio::test]
async fn recorded_errors_are_limited_oldest_first() {
    let upstream = MockServer::start().await;
    switch_to_status(&upstream, 500, false).await;
    let dir = tempdir().unwrap();
    let state = Arc::into_inner(server_state(dir.path(), &upstream.uri(), None)).unwrap();
    let app = build_router_shared(Arc::new(state.with_upstream_error_max_entries(2)));
    let uri = |name: &str| format!("/v2/{SERVER_REPO}/blobs/{}", digest_of(name.as_bytes()));
    // 存在確認は成功して記録しないので、記録は blob の分だけ。
    for name in ["a", "b", "c"] {
        assert_eq!(server_get(&app, &uri(name)).await.0.as_u16(), 500);
    }
    for (name, asked) in [("c", false), ("b", false), ("a", true)] {
        let blob = format!("/v2/{SERVER_REPO}/blobs/{}", digest_of(name.as_bytes()));
        let count = || async {
            let requests = upstream.received_requests().await.unwrap();
            requests
                .iter()
                .filter(|request| request.url.path() == blob)
                .count()
        };
        let before = count().await;
        server_get(&app, &uri(name)).await;
        assert_eq!(count().await > before, asked, "{name}");
    }
}

async fn refresh(app: &axum::Router) -> u16 {
    let body = serde_json::json!({
        "upstream": "docker.io", "repository": SERVER_REPO, "tag": "latest",
    });
    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/api/refresh")
        .header("Content-Type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    app.clone()
        .oneshot(request)
        .await
        .unwrap()
        .status()
        .as_u16()
}

/// REQ-0112 / REQ-0017: 強制再取得は記録があっても問い合わせ、成功すれば記録を消す。
#[tokio::test]
async fn forced_refresh_asks_despite_the_record_and_clears_it() {
    for probe_too in [false, true] {
        let manifest = server_manifest();
        let upstream = MockServer::start().await;
        switch_to_status(&upstream, 500, probe_too).await;
        let dir = tempdir().unwrap();
        let state = Arc::into_inner(server_state(dir.path(), &upstream.uri(), None)).unwrap();
        let app = build_router_shared(Arc::new(state.with_refresh_cooldown(Duration::ZERO)));
        assert_eq!(server_get(&app, &latest_uri()).await.0.as_u16(), 500);
        // 管理画面の応答コードは、上流のエラーによらず 502。
        assert_eq!(refresh(&app).await, 502);

        upstream.reset().await;
        register_anonymous_v2(&upstream).await;
        Mock::given(method("GET"))
            .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&upstream)
            .await;
        register_manifest(&upstream, SERVER_REPO, "latest", &manifest).await;
        assert_eq!(server_get(&app, &latest_uri()).await.0.as_u16(), 500);
        assert_eq!(refresh(&app).await, 200);

        // 有効期間内の保存内容ではなく記録を確かめるため、Accept を絞って問い合わせる
        // 経路も含める。
        let oci = "application/vnd.oci.image.manifest.v1+json";
        assert_eq!(get_with_accept(&app, &latest_uri(), oci).await, 200);
        assert_eq!(server_get(&app, &latest_uri()).await.0.as_u16(), 200);
    }
}

/// REQ-0112: 同じ取得を待っていた要求も、エラーを受け取ったら問い合わせ直さない。
#[tokio::test]
async fn requests_waiting_for_a_failing_fetch_do_not_ask_again() {
    let manifest = server_manifest();
    for uri in [
        format!("/v2/{SERVER_REPO}/blobs/{}", digest_of(b"layer")),
        format!("/v2/{SERVER_REPO}/manifests/{}", digest_of(&manifest)),
    ] {
        let upstream = MockServer::start().await;
        register_anonymous_v2(&upstream).await;
        Mock::given(method("GET"))
            .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(uri.clone()))
            .respond_with(ResponseTemplate::new(503).set_delay(Duration::from_millis(500)))
            .mount(&upstream)
            .await;
        let dir = tempdir().unwrap();
        let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
        let requests: Vec<_> = (0..8)
            .map(|_| {
                let (app, uri) = (app.clone(), uri.clone());
                tokio::spawn(async move { server_get(&app, &uri).await.0.as_u16() })
            })
            .collect();
        for request in requests {
            assert_eq!(request.await.unwrap(), 503, "{uri}");
        }
        let asked = upstream.received_requests().await.unwrap();
        let fetches = asked.iter().filter(|r| r.url.path() == uri).count();
        assert_eq!(fetches, 1, "{uri}");
    }
}

/// REQ-0112 / REQ-0113: 記録する時間は設定の `[cache] upstream_error_ttl` で変わる。
/// 省略すると 1 分、`0s` なら記録しない。
#[tokio::test]
async fn upstream_error_ttl_is_read_from_the_configuration() {
    for (setting, ttl, recorded) in [
        ("", Duration::from_secs(60), true),
        ("upstream_error_ttl = \"0s\"", Duration::ZERO, false),
    ] {
        let upstream = MockServer::start().await;
        switch_to_status(&upstream, 500, false).await;
        let dir = tempdir().unwrap();
        let file = dir.path().join("config.toml");
        std::fs::write(&file, format!("[cache]\n{setting}\n")).unwrap();
        let mut config = oci_cache::config::Config::load(&file).unwrap();
        assert_eq!(config.upstream_error_ttl, ttl);
        config.routing.upstreams = vec![Upstream::new("docker.io", upstream.uri())];
        config.storage_path = dir.path().join("data");
        let app = build_router_shared(Arc::new(AppState::from_config(&config).unwrap()));

        assert_eq!(server_get(&app, &latest_uri()).await.0.as_u16(), 500);
        let before = upstream_requests(&upstream).await;
        assert_eq!(server_get(&app, &latest_uri()).await.0.as_u16(), 500);
        assert_eq!(upstream_requests(&upstream).await == before, recorded);
    }
}

/// 存在確認に `probe` を返し、他の要求には 404 を返す上流。
async fn probe_answering_upstream(probe: ResponseTemplate) -> MockServer {
    let server = MockServer::start().await;
    register_anonymous_v2(&server).await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{SERVER_REPO}/tags/list")))
        .respond_with(probe)
        .mount(&server)
        .await;
    server
}

async fn requests_at(server: &MockServer, at: &str) -> usize {
    requests_to(server, "GET", at).await
}

/// REQ-0112: 存在確認の不存在も、上流とリポジトリごとに記録する。
#[tokio::test]
async fn absent_answers_of_the_existence_check_are_recorded() {
    let silent = ResponseTemplate::new(200).set_delay(Duration::from_secs(60));
    for (other, expected, other_asked) in [(ResponseTemplate::new(403), 403, 1), (silent, 502, 4)] {
        let absent = probe_answering_upstream(ResponseTemplate::new(404)).await;
        let failing = probe_answering_upstream(other).await;
        let config = RoutingConfig {
            upstreams: vec![
                Upstream::new("docker.io", absent.uri()),
                Upstream::new("ghcr.io", failing.uri()),
            ],
            probe_timeout: Duration::from_millis(300),
            ..Default::default()
        };
        let dir = tempdir().unwrap();
        let app = build_router_shared(Arc::new(AppState::new(config, dir.path())));
        for _ in 0..4 {
            assert_eq!(
                server_get(&app, &latest_uri()).await.0.as_u16(),
                expected,
                "{expected}"
            );
        }
        assert_eq!(requests_at(&absent, &tags_path()).await, 1);
        assert_eq!(requests_at(&failing, &tags_path()).await, other_asked);
    }
}

/// REQ-0112 / REQ-0017: 不存在を記録した上流へは、`?ns=` で別のタグを要求しても存在確認を
/// 繰り返さない（取得は行う）。強制再取得が成功すれば記録を消す。
#[tokio::test]
async fn recorded_absence_is_used_with_ns_and_cleared_by_forced_refresh() {
    let upstream = probe_answering_upstream(ResponseTemplate::new(404)).await;
    let dir = tempdir().unwrap();
    let state = Arc::into_inner(server_state(dir.path(), &upstream.uri(), None)).unwrap();
    let app = build_router_shared(Arc::new(state.with_refresh_cooldown(Duration::ZERO)));
    let by_ns = |tag: &str| format!("/v2/{SERVER_REPO}/manifests/{tag}?ns=docker.io");
    for tag in ["a", "b", "c"] {
        assert_eq!(server_get(&app, &by_ns(tag)).await.0.as_u16(), 404);
        let manifest = format!("/v2/{SERVER_REPO}/manifests/{tag}");
        assert_eq!(requests_at(&upstream, &manifest).await, 1);
    }
    assert_eq!(requests_at(&upstream, &tags_path()).await, 1);

    register_manifest(&upstream, SERVER_REPO, "latest", &server_manifest()).await;
    assert_eq!(refresh(&app).await, 200);
    assert_eq!(server_get(&app, &by_ns("d")).await.0.as_u16(), 404);
    assert_eq!(requests_at(&upstream, &tags_path()).await, 2);
}

/// `(命中, 不命中)` のマニフェストの回数。
async fn manifest_stats(app: &axum::Router) -> (u64, u64) {
    let (_, _, body) = server_get(app, "/api/stats").await;
    let stats: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let count = |name: &str| stats[name].as_u64().unwrap();
    (count("manifest_hits"), count("manifest_misses"))
}

/// REQ-0042 / REQ-0112: 受け取ったばかりの 429 で返した stale は不命中、記録した 429 だけで
/// 返した stale は命中に数える。
#[tokio::test]
async fn stale_answered_from_the_record_counts_as_a_hit() {
    for probe_too in [false, true] {
        let upstream = serving_upstream(&server_manifest(), b"x").await;
        let dir = tempdir().unwrap();
        let (app, uri) = expired_tag_server(&upstream, dir.path()).await;
        switch_to_status(&upstream, 429, probe_too).await;
        assert_eq!(manifest_stats(&app).await, (0, 1));

        assert_eq!(server_get(&app, &uri).await.0, axum::http::StatusCode::OK);
        assert_eq!(manifest_stats(&app).await, (0, 2), "probe={probe_too}");
        // 存在確認が成功する時は、取得（`GET`）が 429 を受け取っている。
        let fetched = requests_at(&upstream, &latest_uri()).await;
        assert_eq!(fetched > 0, !probe_too);

        let before = upstream_requests(&upstream).await;
        assert_eq!(server_get(&app, &uri).await.0, axum::http::StatusCode::OK);
        assert_eq!(upstream_requests(&upstream).await, before);
        assert_eq!(manifest_stats(&app).await, (1, 2), "probe={probe_too}");
    }
}

/// REQ-0110: 再起動の後、認証方式の確認に応答が無い時は、保存済みのタグを stale で返す。
#[tokio::test]
async fn unanswered_auth_probe_after_restart_serves_stale() {
    let manifest = String::from_utf8(server_manifest()).unwrap();
    let cut = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let uri = raw_upstream({
        let (manifest, cut) = (manifest.clone(), Arc::clone(&cut));
        move |path| {
            if path == "/v2/" && cut.load(std::sync::atomic::Ordering::SeqCst) {
                None
            } else if path.contains("/manifests/") {
                Some(raw_response(manifest.len(), &manifest))
            } else {
                Some(raw_response(2, "{}"))
            }
        }
    })
    .await;
    let dir = tempdir().unwrap();
    {
        let state = server_state(dir.path(), &uri, Some(Duration::ZERO));
        let app = build_router_shared(Arc::clone(&state));
        assert_eq!(
            server_get(&app, &latest_uri()).await.0,
            axum::http::StatusCode::OK
        );
        state.flush_pending().await.unwrap();
    }
    cut.store(true, std::sync::atomic::Ordering::SeqCst);
    let app = build_router_shared(server_state(dir.path(), &uri, Some(Duration::ZERO)));

    let (status, headers, body) = server_get(&app, &latest_uri()).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, manifest.as_bytes());
    assert!(headers.contains_key("warning"));
    let other = format!("/v2/{SERVER_REPO}/manifests/other");
    assert_eq!(
        server_get(&app, &other).await.0,
        axum::http::StatusCode::BAD_GATEWAY
    );
}

/// REQ-0110: 匿名で読めることの確認が時間切れの時は、保存済みのタグを stale で返す。
#[tokio::test]
async fn timed_out_anonymous_check_serves_stale() {
    let manifest = server_manifest();
    let upstream = token_upstream(&manifest).await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state_with_short_read_and_zero_ttl(
        dir.path(),
        &upstream.uri(),
    ));
    assert_eq!(
        server_get(&app, &latest_uri()).await.0,
        axum::http::StatusCode::OK
    );
    upstream.reset().await;
    Mock::given(method("HEAD"))
        .and(path(latest_uri()))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(60)))
        .mount(&upstream)
        .await;
    mount_token_upstream(
        &upstream,
        &manifest,
        ResponseTemplate::new(200).set_body_json(serde_json::json!({"token": "opaque"})),
    )
    .await;

    let (status, headers, body) = server_get(&app, &latest_uri()).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, manifest);
    assert!(headers.contains_key("warning"));
}

/// REQ-0112: 解決して初めて分かった上流についても、記録があれば取得しない。
#[tokio::test]
async fn a_record_is_used_after_the_upstream_is_resolved() {
    let upstream = MockServer::start().await;
    switch_to_status(&upstream, 500, false).await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(dir.path(), &upstream.uri(), None));
    let by_ns = format!("{}?ns=docker.io", latest_uri());
    for uri in [by_ns, latest_uri()] {
        assert_eq!(server_get(&app, &uri).await.0.as_u16(), 500, "{uri}");
    }
    assert_eq!(requests_at(&upstream, &latest_uri()).await, 1);
}

/// REQ-0112 / REQ-0017: 強制再取得が成功した後で届いた、先の要求の失敗は記録しない。
#[tokio::test]
async fn a_failure_arriving_after_a_forced_refresh_is_not_recorded() {
    let manifest = server_manifest();
    let upstream = serving_upstream(&manifest, b"x").await;
    upstream.reset().await;
    register_anonymous_v2(&upstream).await;
    Mock::given(method("GET"))
        .and(path(tags_path()))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path(latest_uri()))
        .respond_with(ResponseTemplate::new(503).set_delay(Duration::from_secs(1)))
        .up_to_n_times(1)
        .mount(&upstream)
        .await;
    register_manifest(&upstream, SERVER_REPO, "latest", &manifest).await;
    let dir = tempdir().unwrap();
    let app = build_router_shared(server_state(
        dir.path(),
        &upstream.uri(),
        Some(Duration::ZERO),
    ));
    // 強制再取得とは別の対象（絞った Accept）の要求。
    let oci = "application/vnd.oci.image.manifest.v1+json";
    let slow = tokio::spawn({
        let app = app.clone();
        async move { get_with_accept(&app, &latest_uri(), oci).await }
    });
    while requests_at(&upstream, &latest_uri()).await == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(refresh(&app).await, 200);
    assert_eq!(slow.await.unwrap(), 503);

    assert_eq!(get_with_accept(&app, &latest_uri(), oci).await, 200);
}

/// blob とダイジェスト指定のマニフェストへ、2 つのリポジトリの要求を交互に同時に送り、
/// 上流への取得の回数をリポジトリごとに返す。
async fn concurrent_failing_fetches(ttl: Duration) -> Vec<usize> {
    const REPOSITORIES: [&str; 2] = [SERVER_REPO, "library/redis"];
    let mut counts = Vec::new();
    for target in [
        format!("blobs/{}", digest_of(b"layer")),
        format!("manifests/{}", digest_of(&server_manifest())),
    ] {
        let upstream = MockServer::start().await;
        register_anonymous_v2(&upstream).await;
        let paths = REPOSITORIES.map(|repository| format!("/v2/{repository}/{target}"));
        for (repository, at) in REPOSITORIES.iter().zip(&paths) {
            Mock::given(method("GET"))
                .and(path(format!("/v2/{repository}/tags/list")))
                .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
                .mount(&upstream)
                .await;
            Mock::given(method("GET"))
                .and(path(at.clone()))
                .respond_with(ResponseTemplate::new(503).set_delay(Duration::from_millis(300)))
                .mount(&upstream)
                .await;
        }
        let dir = tempdir().unwrap();
        let app = state_with_error_ttl(dir.path(), &upstream.uri(), ttl);
        let requests: Vec<_> = (0..8)
            .map(|n| {
                let (app, uri) = (app.clone(), paths[n % 2].clone());
                tokio::spawn(async move { server_get(&app, &uri).await.0.as_u16() })
            })
            .collect();
        for request in requests {
            assert_eq!(request.await.unwrap(), 503);
        }
        for at in &paths {
            counts.push(requests_at(&upstream, at).await);
        }
    }
    counts
}

/// REQ-0112: 待っていた要求へ分ける失敗は、別のリポジトリの失敗で上書きされない。
#[tokio::test]
async fn shared_failures_are_kept_per_repository() {
    assert_eq!(
        concurrent_failing_fetches(Duration::from_secs(60)).await,
        [1, 1, 1, 1]
    );
}

/// REQ-0112: 時間に 0 を設定した時は、待っていた要求もそれぞれ問い合わせる。
#[tokio::test]
async fn zero_error_ttl_does_not_share_failures() {
    assert_eq!(
        concurrent_failing_fetches(Duration::ZERO).await,
        [4, 4, 4, 4]
    );
}

/// 上流の答えを、`tags/list` が `tags`、`latest` のマニフェストがある状態に置き換える。
async fn switch_repository(server: &MockServer, tags: u16) {
    server.reset().await;
    register_anonymous_v2(server).await;
    Mock::given(method("GET"))
        .and(path(tags_path()))
        .respond_with(ResponseTemplate::new(tags).set_body_string("{}"))
        .mount(server)
        .await;
    if tags == 200 {
        register_manifest(server, SERVER_REPO, "latest", &server_manifest()).await;
    }
}

fn two_upstreams(
    first: &MockServer,
    second: &MockServer,
    negative_cache_ttl: Duration,
    dir: &std::path::Path,
) -> axum::Router {
    let config = RoutingConfig {
        upstreams: vec![
            Upstream::new("docker.io", first.uri()),
            Upstream::new("ghcr.io", second.uri()),
        ],
        probe_timeout: Duration::from_millis(300),
        negative_cache_ttl,
    };
    let state = AppState::new(config, dir).with_tag_manifest_ttl(Duration::ZERO);
    build_router_shared(Arc::new(state))
}

async fn advance(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

async fn latest_status(app: &axum::Router) -> u16 {
    server_get(app, &latest_uri()).await.0.as_u16()
}

const NEGATIVE_TTL: Duration = Duration::from_secs(30 * 60);

/// REQ-0004 / REQ-0112: 記録した不存在を使った探索の結果は、ネガティブキャッシュに
/// 入れない。上流ごとの記録の期限の後は問い合わせ直す。
#[tokio::test]
async fn recorded_absence_does_not_enter_the_negative_cache() {
    let first = probe_answering_upstream(ResponseTemplate::new(404)).await;
    let silent = ResponseTemplate::new(200).set_delay(Duration::from_secs(60));
    let second = probe_answering_upstream(silent).await;
    let dir = tempdir().unwrap();
    let app = two_upstreams(&first, &second, NEGATIVE_TTL, dir.path());
    assert_eq!(latest_status(&app).await, 502);

    switch_repository(&first, 200).await;
    switch_repository(&second, 404).await;
    assert_eq!(latest_status(&app).await, 404);
    assert_eq!(requests_at(&first, &tags_path()).await, 0);

    advance(61).await;
    assert_eq!(latest_status(&app).await, 200);
    assert_eq!(requests_at(&first, &tags_path()).await, 1);
}

/// REQ-0004 / REQ-0056: `?ns=` の要求が付けた不存在の記録を、メモの上流が不存在になった
/// 後の再探索で使っても、ネガティブキャッシュに入れない。
#[tokio::test]
async fn a_record_left_by_ns_does_not_enter_the_negative_cache() {
    let first = probe_answering_upstream(ResponseTemplate::new(404)).await;
    let second = MockServer::start().await;
    switch_repository(&second, 200).await;
    let dir = tempdir().unwrap();
    let app = two_upstreams(&first, &second, NEGATIVE_TTL, dir.path());
    assert_eq!(latest_status(&app).await, 200);
    let by_ns = format!("{}?ns=docker.io", latest_uri());
    assert_eq!(server_get(&app, &by_ns).await.0.as_u16(), 404);

    switch_repository(&first, 200).await;
    switch_repository(&second, 404).await;
    assert_eq!(latest_status(&app).await, 404);
    assert_eq!(requests_at(&first, &tags_path()).await, 0);

    advance(61).await;
    assert_eq!(latest_status(&app).await, 200);
    assert_eq!(requests_at(&first, &tags_path()).await, 1);
}

/// REQ-0004: 上流ごとの記録の時刻がずれていても、期限の後はまとめて聞き直して
/// ネガティブキャッシュに入る。
#[tokio::test]
async fn staggered_absence_records_still_reach_the_negative_cache() {
    let first = probe_answering_upstream(ResponseTemplate::new(404)).await;
    let silent = ResponseTemplate::new(200).set_delay(Duration::from_secs(60));
    let second = probe_answering_upstream(silent).await;
    let dir = tempdir().unwrap();
    let app = two_upstreams(&first, &second, NEGATIVE_TTL, dir.path());
    assert_eq!(latest_status(&app).await, 502);
    switch_repository(&second, 404).await;
    advance(30).await;
    assert_eq!(latest_status(&app).await, 404);

    // 時刻は、最初の記録の期限の直後、後の記録の期限の直後、その次の期限の直後。
    for seconds in [31, 30, 31] {
        advance(seconds).await;
        assert_eq!(latest_status(&app).await, 404);
    }
    assert_eq!(requests_at(&first, &tags_path()).await, 2);
    assert_eq!(requests_at(&second, &tags_path()).await, 2);
}

/// REQ-0112: ネガティブキャッシュの有効期間が 0 なら、全上流が不存在でも上流ごとの
/// 不存在の記録を残し、その間は聞き直さない。
#[tokio::test]
async fn zero_negative_cache_ttl_keeps_the_absence_records() {
    let first = probe_answering_upstream(ResponseTemplate::new(404)).await;
    let second = probe_answering_upstream(ResponseTemplate::new(404)).await;
    let dir = tempdir().unwrap();
    let app = two_upstreams(&first, &second, Duration::ZERO, dir.path());
    for _ in 0..3 {
        assert_eq!(latest_status(&app).await, 404);
    }
    for server in [&first, &second] {
        assert_eq!(requests_at(server, &tags_path()).await, 1);
    }
    advance(61).await;
    assert_eq!(latest_status(&app).await, 404);
    for server in [&first, &second] {
        assert_eq!(requests_at(server, &tags_path()).await, 2);
    }
}

/// REQ-0004 / REQ-0056: メモの上流が不存在になった再探索で、その場で聞いた答えは
/// ネガティブキャッシュに入れる。
#[tokio::test]
async fn an_answer_heard_from_the_memo_upstream_enters_the_negative_cache() {
    let first = MockServer::start().await;
    switch_repository(&first, 200).await;
    let second = probe_answering_upstream(ResponseTemplate::new(404)).await;
    let dir = tempdir().unwrap();
    let app = two_upstreams(&first, &second, NEGATIVE_TTL, dir.path());
    assert_eq!(latest_status(&app).await, 200);

    switch_repository(&first, 404).await;
    assert_eq!(latest_status(&app).await, 404);
    advance(61).await;
    assert_eq!(latest_status(&app).await, 404);
    assert_eq!(requests_at(&first, &tags_path()).await, 1);
    assert_eq!(requests_at(&second, &tags_path()).await, 1);
}

/// `switchable_upstream` の答え方。
#[derive(Clone, Copy)]
enum Answering {
    /// 存在確認とマニフェストに正常に答える。
    Normally,
    /// マニフェストには、状態コードとヘッダだけを返して本文を止める。`silent_probe` なら
    /// 存在確認には答えない。`trickle` なら本文を少しずつ送り続ける。
    Stalled {
        status: u16,
        silent_probe: bool,
        trickle: bool,
    },
}

/// 接続を開いたまま、指定の答え方をする上流。
async fn switchable_upstream(answering: Arc<std::sync::Mutex<Answering>>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("http://{}", listener.local_addr().unwrap());
    let manifest = String::from_utf8(server_manifest()).unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let (answering, manifest) = (Arc::clone(&answering), manifest.clone());
            tokio::spawn(async move {
                let mut buffer = [0; 4096];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or_default();
                let answering = *answering.lock().unwrap();
                let response = if !path.contains("/manifests/") {
                    if let Answering::Stalled {
                        silent_probe: true, ..
                    } = answering
                    {
                        if path.ends_with("/tags/list") {
                            std::future::pending::<()>().await;
                        }
                    }
                    raw_response(2, "{}")
                } else {
                    match answering {
                        Answering::Normally => raw_response(manifest.len(), &manifest),
                        Answering::Stalled {
                            status, trickle, ..
                        } => {
                            let head = format!(
                                "HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: 1000\r\n\r\n"
                            );
                            let _ = socket.write_all(head.as_bytes()).await;
                            while trickle && socket.write_all(b"x").await.is_ok() {
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                            std::future::pending::<()>().await;
                            unreachable!()
                        }
                    }
                };
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    uri
}

/// 保存した後で上流を `then` の答え方に変え、`uri` への応答を返す。
async fn answer_from_stalling_upstream(
    then: Answering,
    probe_timeout: Duration,
    uri: &str,
) -> (u16, bool) {
    let answering = Arc::new(std::sync::Mutex::new(Answering::Normally));
    let upstream = switchable_upstream(Arc::clone(&answering)).await;
    let dir = tempdir().unwrap();
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", upstream)],
        probe_timeout,
        ..Default::default()
    };
    let state = AppState::new(config, dir.path()).with_tag_manifest_ttl(Duration::ZERO);
    let app = build_router_shared(Arc::new(state));
    assert_eq!(latest_status(&app).await, 200);
    *answering.lock().unwrap() = then;
    let (status, headers, _) = tokio::time::timeout(Duration::from_secs(10), server_get(&app, uri))
        .await
        .expect("本文を待ち続けています");
    (status.as_u16(), headers.contains_key("warning"))
}

fn stalled(status: u16, silent_probe: bool, trickle: bool) -> Answering {
    Answering::Stalled {
        status,
        silent_probe,
        trickle,
    }
}

/// REQ-0110 / REQ-0111: 存在確認に応答が無い後の取得でも、状態コードが届いたら本文が
/// 止まっても状態コードで応答する。429 と、200 の本文の途中で止まった時は stale。
#[tokio::test]
async fn a_status_decides_even_when_the_body_stalls_after_an_unanswered_probe() {
    let short = Duration::from_millis(300);
    let long = Duration::from_secs(2);
    // (答え方, 存在確認の待ち時間, 応答, stale か)
    let cases = [
        (stalled(503, true, false), short, 503, false),
        (stalled(403, true, false), short, 403, false),
        (stalled(404, true, false), short, 404, false),
        (stalled(401, true, false), short, 403, false),
        (stalled(503, true, false), long, 503, false),
        (stalled(403, true, true), short, 403, false),
        (stalled(429, true, false), short, 200, true),
        (stalled(200, true, false), short, 200, true),
    ];
    let uri = latest_uri();
    // 同時に動かすと、状態の組み立てが他の存在確認の待ち時間を使うので、順に試す。
    let mut answers = Vec::new();
    for (then, probe, ..) in &cases {
        answers.push(answer_from_stalling_upstream(*then, *probe, &uri).await);
    }
    let expected: Vec<(u16, bool)> = cases.iter().map(|case| (case.2, case.3)).collect();
    assert_eq!(answers, expected);
}

/// REQ-0111: 存在確認に応答がある時も、エラー応答の本文を待ち続けない（タグ指定と
/// ダイジェスト指定）。
#[tokio::test]
async fn a_stalled_error_body_is_not_awaited_for_long() {
    let other = format!(
        "/v2/{SERVER_REPO}/manifests/{}",
        digest_of(b"not stored manifest")
    );
    let long = Duration::from_secs(5);
    for uri in [latest_uri(), other] {
        for trickle in [false, true] {
            let answer =
                answer_from_stalling_upstream(stalled(503, false, trickle), long, &uri).await;
            assert_eq!(answer, (503, false), "{uri} trickle={trickle}");
        }
    }
}

/// 存在確認は認証なしで通り、取得には匿名のトークンが要る上流。
async fn mount_fetch_only_token_upstream(
    server: &MockServer,
    manifest: &[u8],
    token: ResponseTemplate,
) {
    let challenge = format!(r#"Bearer realm="{}/token""#, server.uri());
    let unauthorized =
        ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str());
    mount(server, "GET", "/v2/".to_string(), unauthorized).await;
    mount(server, "GET", "/token".to_string(), token).await;
    let tags = ResponseTemplate::new(200).set_body_string("{}");
    mount(server, "GET", tags_path(), tags).await;
    for verb in ["GET", "HEAD"] {
        let found = ResponseTemplate::new(200).set_body_bytes(manifest.to_vec());
        mount(server, verb, latest_uri(), found).await;
    }
}

/// REQ-0110 / REQ-0111: 取得だけがトークンを要る上流で、発行元が失敗した時も、429 は
/// stale（保存済みが無ければ 429）、他はその状態コード（401 は 403）。
#[tokio::test]
async fn token_failures_only_on_the_fetch_are_answered_with_the_issuer_status() {
    let mut wrong = Vec::new();
    for (issuer, expected) in [(429u16, 429u16), (503, 503), (404, 404), (401, 403)] {
        for stored in [false, true] {
            let manifest = server_manifest();
            let upstream = MockServer::start().await;
            let token =
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"token": "opaque"}));
            mount_fetch_only_token_upstream(&upstream, &manifest, token).await;
            let dir = tempdir().unwrap();
            let app = build_router_shared(server_state_with_short_read_and_zero_ttl(
                dir.path(),
                &upstream.uri(),
            ));
            if stored {
                assert_eq!(latest_status(&app).await, 200);
            }
            upstream.reset().await;
            let failure = ResponseTemplate::new(issuer);
            mount_fetch_only_token_upstream(&upstream, &manifest, failure).await;

            let (status, headers, _) = server_get(&app, &latest_uri()).await;
            let stale = stored && issuer == 429;
            let expected = if stale { 200 } else { expected };
            if status.as_u16() != expected || headers.contains_key("warning") != stale {
                wrong.push(format!("{issuer} stored={stored} -> {status}"));
            }
            // 失敗したのはトークンの取得で、存在確認は通っている。
            assert!(requests_at(&upstream, "/token").await > 0);
        }
    }
    assert!(wrong.is_empty(), "期待と異なる応答:\n{}", wrong.join("\n"));
}
