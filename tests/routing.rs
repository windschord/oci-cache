//! ルーティング解決のテスト。
//!
//! 対象要求: REQ-0001 / REQ-0002 / REQ-0003 / REQ-0006 〜 REQ-0009 /
//! REQ-0056〜REQ-0059。
//! テスト名は `docs/requirements/routing.yaml` の `verification.ref` と一致させてある。
//!
//! 上流レジストリは wiremock でモックし、`GET /v2/<repository>/tags/list` への
//! 応答でリポジトリ参照の存在確認（`UpstreamProbe`）を再現する。

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request as HttpRequest, StatusCode};
use oci_cache::routing::{
    HttpUpstreamProbe, InMemoryRoutingMemo, ProbeOutcome, ResolutionSource, Router, RoutingConfig,
    RoutingError, RoutingMemoStore, Upstream, UpstreamProbe,
};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

async fn spawn_upstream(id: &str) -> (Upstream, MockServer) {
    let server = MockServer::start().await;
    (Upstream::new(id, server.uri()), server)
}

async fn register_found(server: &MockServer, repository: &str) {
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/tags/list")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": repository,
            "tags": [],
        })))
        .mount(server)
        .await;
}

async fn register_not_found(server: &MockServer, repository: &str) {
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/tags/list")))
        .respond_with(ResponseTemplate::new(404))
        .mount(server)
        .await;
}

async fn register_delayed_found(server: &MockServer, repository: &str, delay: Duration) {
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/tags/list")))
        .respond_with(ResponseTemplate::new(200).set_delay(delay))
        .mount(server)
        .await;
}

fn probe() -> HttpUpstreamProbe {
    HttpUpstreamProbe::new(reqwest::Client::new())
}

/// REQ-0001: 名前空間ヒントが示す上流レジストリのみに問い合わせる。
#[tokio::test]
async fn ns_hint_selects_single_upstream() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let (quay, quay_server) = spawn_upstream("quay.io").await;
    let repo = "library/nginx";
    register_found(&docker_server, repo).await;
    register_found(&ghcr_server, repo).await;
    register_found(&quay_server, repo).await;

    let config = RoutingConfig {
        upstreams: vec![docker, ghcr, quay],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let router = Router::new(config, probe(), InMemoryRoutingMemo::default());

    let resolution = router.resolve(repo, Some("ghcr.io")).await.unwrap();

    assert_eq!(resolution.upstream, "ghcr.io");
    assert_eq!(resolution.source, ResolutionSource::NsHint);
    assert_eq!(ghcr_server.received_requests().await.unwrap().len(), 1);
    assert!(docker_server.received_requests().await.unwrap().is_empty());
    assert!(quay_server.received_requests().await.unwrap().is_empty());
}

/// REQ-0006: クライアントが指定するイメージ参照に、上流レジストリを識別
/// するための追加のパス要素を要求しない。`/v2/<repository>/manifests/...`
/// だけで要求が届き、上流の決定にはクエリパラメータ（`?ns=`、REQ-0001）
/// だけを使う。
#[tokio::test]
async fn pull_path_has_no_upstream_prefix() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let repo = "library/nginx";
    let content = b"manifest content for path transparency test".to_vec();
    register_found(&docker_server, repo).await;
    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&docker_server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repo}/manifests/latest")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.clone()))
        .mount(&docker_server)
        .await;

    let config = RoutingConfig {
        upstreams: vec![docker],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let store_dir = tempfile::tempdir().unwrap();
    let state = oci_cache::server::AppState::new(config, store_dir.path());
    let app = oci_cache::server::build_router(state);

    // 上流を識別するパス要素（例: `/docker.io/library/nginx/...`）を
    // 一切含まない
    let request = HttpRequest::builder()
        .uri(format!("/v2/{repo}/manifests/latest?ns=docker.io"))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    // REQ-0032: マニフェスト応答には Docker-Content-Digest ヘッダを含め、
    // 応答本文から計算したダイジェストと一致させる
    let expected_digest = format!("sha256:{}", hex::encode(Sha256::digest(&content)));
    assert_eq!(
        response
            .headers()
            .get("Docker-Content-Digest")
            .and_then(|value| value.to_str().ok()),
        Some(expected_digest.as_str())
    );
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(body.as_ref(), content.as_slice());
}

/// REQ-0002: 名前空間ヒントもルーティングメモも無い時、設定順序で問い合わせ、
/// 最初に成功した上流の結果を返す。
#[tokio::test]
async fn ordered_fallback_returns_first_success() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let (quay, quay_server) = spawn_upstream("quay.io").await;
    let repo = "library/nginx";
    register_not_found(&docker_server, repo).await;
    register_found(&ghcr_server, repo).await;
    // quay.io には何も登録しない。ghcr.io で成功した時点で問い合わせが
    // 打ち切られることを、リクエスト件数 0 で確かめる

    let config = RoutingConfig {
        upstreams: vec![docker, ghcr, quay],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let router = Router::new(config, probe(), InMemoryRoutingMemo::default());

    let resolution = router.resolve(repo, None).await.unwrap();

    assert_eq!(resolution.upstream, "ghcr.io");
    assert_eq!(resolution.source, ResolutionSource::Fallback);
    assert!(quay_server.received_requests().await.unwrap().is_empty());
}

/// REQ-0003: 順序フォールバックで上流が確定した後は、同一リポジトリ参照への
/// 要求で他の上流を再探索しない。
#[tokio::test]
async fn routing_memo_skips_probe_on_second_request() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let (quay, quay_server) = spawn_upstream("quay.io").await;
    let repo = "library/nginx";
    register_found(&docker_server, repo).await;

    let config = RoutingConfig {
        upstreams: vec![docker, ghcr, quay],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let router = Router::new(config, probe(), InMemoryRoutingMemo::default());

    let first = router.resolve(repo, None).await.unwrap();
    assert_eq!(first.source, ResolutionSource::Fallback);

    let second = router.resolve(repo, None).await.unwrap();
    assert_eq!(second.upstream, "docker.io");
    assert_eq!(second.source, ResolutionSource::Memo);

    // ghcr.io と quay.io は一度も探索されていない（順序フォールバックの再実行が無い）
    assert!(ghcr_server.received_requests().await.unwrap().is_empty());
    assert!(quay_server.received_requests().await.unwrap().is_empty());
}

/// REQ-0007: 同一のリポジトリ参照が複数の上流に存在する時、設定順序が最も
/// 先である上流の応答を返す。
#[tokio::test]
async fn name_collision_resolved_by_configured_order() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let (quay, quay_server) = spawn_upstream("quay.io").await;
    let repo = "library/nginx";
    register_found(&docker_server, repo).await;
    register_found(&ghcr_server, repo).await;

    let config = RoutingConfig {
        upstreams: vec![docker, ghcr, quay],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let router = Router::new(config, probe(), InMemoryRoutingMemo::default());

    let resolution = router.resolve(repo, None).await.unwrap();

    assert_eq!(resolution.upstream, "docker.io");
    // 設定順序で先に成功した docker.io で打ち切られ、ghcr.io へは問い合わせない
    assert!(ghcr_server.received_requests().await.unwrap().is_empty());
    assert!(quay_server.received_requests().await.unwrap().is_empty());
}

/// REQ-0009: 運用者が設定した順序を上流への問い合わせ順序として使う。
#[tokio::test]
async fn configured_upstream_order_is_used() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let (quay, quay_server) = spawn_upstream("quay.io").await;
    let repo = "library/nginx";
    register_found(&docker_server, repo).await;
    register_found(&quay_server, repo).await;

    // 既定 (docker.io → ghcr.io → quay.io) とは異なる順序を設定する
    let config = RoutingConfig {
        upstreams: vec![quay, ghcr, docker],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let router = Router::new(config, probe(), InMemoryRoutingMemo::default());

    let resolution = router.resolve(repo, None).await.unwrap();

    assert_eq!(resolution.upstream, "quay.io");
    // 設定順序で quay.io が先頭に来ているため、docker.io へは問い合わせない
    assert!(docker_server.received_requests().await.unwrap().is_empty());
    let _ = ghcr_server; // ghcr.io には何も登録していないため、成功しても失敗しても結果は変わらない
}

/// REQ-0056: 記録された上流が不存在を返した時、記録を破棄して順序
/// フォールバックを再実行する。
#[tokio::test]
async fn routing_memo_discarded_when_recorded_upstream_misses() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let (quay, quay_server) = spawn_upstream("quay.io").await;
    let repo = "library/nginx";
    register_found(&docker_server, repo).await;

    let config = RoutingConfig {
        upstreams: vec![docker, ghcr, quay],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let router = Router::new(config, probe(), InMemoryRoutingMemo::default());

    let first = router.resolve(repo, None).await.unwrap();
    assert_eq!(first.upstream, "docker.io");

    // docker.io からイメージが削除された状況を再現し、ghcr.io に用意する
    docker_server.reset().await;
    register_not_found(&docker_server, repo).await;
    register_found(&ghcr_server, repo).await;

    let second = router.resolve(repo, None).await.unwrap();

    assert_eq!(second.upstream, "ghcr.io");
    assert_eq!(second.source, ResolutionSource::Fallback);
    assert!(quay_server.received_requests().await.unwrap().is_empty());
}

/// REQ-0057: 設定された待ち時間を超えて応答しない上流は失敗として扱い、
/// 次の上流へ進める。
#[tokio::test]
async fn unresponsive_upstream_advances_to_next() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let (quay, quay_server) = spawn_upstream("quay.io").await;
    let repo = "library/nginx";
    // 設定した待ち時間より十分長く応答を遅らせ、打ち切りの対象にする
    register_delayed_found(&docker_server, repo, Duration::from_millis(500)).await;
    register_found(&ghcr_server, repo).await;

    let config = RoutingConfig {
        upstreams: vec![docker, ghcr, quay],
        // テストを高速に保つため既定値 (5秒) より短い待ち時間を使う
        probe_timeout: Duration::from_millis(50),
        ..Default::default()
    };
    let router = Router::new(config, probe(), InMemoryRoutingMemo::default());

    let resolution = router.resolve(repo, None).await.unwrap();

    assert_eq!(resolution.upstream, "ghcr.io");
    assert!(quay_server.received_requests().await.unwrap().is_empty());
}

/// REQ-0058: 上流の設定順序が変更された時、ルーティングメモの記録を破棄し、
/// 以降の要求では順序フォールバックを再実行する。
#[tokio::test]
async fn routing_memo_discarded_when_upstream_order_changes() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let (quay, quay_server) = spawn_upstream("quay.io").await;
    let repo = "library/nginx";
    register_found(&docker_server, repo).await;
    register_found(&ghcr_server, repo).await;

    // 設定の再読み込みを、同じメモを共有した2つの Router で表現する
    let memo = Arc::new(InMemoryRoutingMemo::default());

    let config_a = RoutingConfig {
        upstreams: vec![docker.clone(), ghcr.clone(), quay.clone()],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let router_a = Router::new(config_a, probe(), memo.clone());
    let first = router_a.resolve(repo, None).await.unwrap();
    assert_eq!(first.upstream, "docker.io");

    // docker.io と ghcr.io の順序を入れ替える
    let config_b = RoutingConfig {
        upstreams: vec![ghcr, docker, quay],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let router_b = Router::new(config_b, probe(), memo);
    let second = router_b.resolve(repo, None).await.unwrap();

    assert_eq!(second.upstream, "ghcr.io");
    // メモが破棄されていなければ docker.io の記録が使われ、ghcr.io へは
    // 問い合わせが発生しないはず
    assert!(!ghcr_server.received_requests().await.unwrap().is_empty());
    let _ = quay_server;
}

/// REQ-0004: 全上流が不存在を返した結果を記録し、有効期間内は再探索しない。
#[tokio::test]
async fn negative_cache_suppresses_reprobe() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let repo = "library/nginx";
    register_not_found(&docker_server, repo).await;
    register_not_found(&ghcr_server, repo).await;

    let config = RoutingConfig {
        upstreams: vec![docker, ghcr],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let router = Router::new(config, probe(), InMemoryRoutingMemo::default());

    let first = router.resolve(repo, None).await.unwrap_err();
    assert!(matches!(first, RoutingError::NotFoundOnAnyUpstream));
    assert_eq!(docker_server.received_requests().await.unwrap().len(), 1);
    assert_eq!(ghcr_server.received_requests().await.unwrap().len(), 1);

    let second = router.resolve(repo, None).await.unwrap_err();

    assert!(matches!(second, RoutingError::NotFoundOnAnyUpstream));
    // ネガティブキャッシュが効いていれば、2回目の要求で上流へは問い合わせない
    assert_eq!(docker_server.received_requests().await.unwrap().len(), 1);
    assert_eq!(ghcr_server.received_requests().await.unwrap().len(), 1);
}

/// REQ-0004 と REQ-0058 の相互作用: 上流の設定順序が変更された時、
/// ネガティブキャッシュの記録も破棄され、新しい上流に存在するリポジトリを
/// 有効期限が切れるまで誤って不存在のまま返し続けない
/// （CodeRabbit レビュー指摘: `put_negative` が世代を見ておらず、
/// `activate_order` も `negative_entries` を消していなかった）。
#[tokio::test]
async fn negative_cache_discarded_when_upstream_order_changes() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let repo = "library/nginx";
    register_not_found(&docker_server, repo).await;
    register_not_found(&ghcr_server, repo).await;

    // 設定の再読み込みを、同じメモを共有した2つの Router で表現する
    let memo = Arc::new(InMemoryRoutingMemo::default());

    let config_a = RoutingConfig {
        upstreams: vec![docker.clone(), ghcr.clone()],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let router_a = Router::new(config_a, probe(), memo.clone());
    let first = router_a.resolve(repo, None).await.unwrap_err();
    assert!(matches!(first, RoutingError::NotFoundOnAnyUpstream));

    // 新しい上流（quay.io）を追加した設定へ切り替える
    let (quay, quay_server) = spawn_upstream("quay.io").await;
    register_found(&quay_server, repo).await;

    let config_b = RoutingConfig {
        upstreams: vec![docker, ghcr, quay],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let router_b = Router::new(config_b, probe(), memo);

    let second = router_b.resolve(repo, None).await.unwrap();

    // ネガティブキャッシュの記録が残っていれば NotFoundOnAnyUpstream に
    // なるはずだが、設定変更で破棄されていれば quay.io まで探索が届く
    assert_eq!(second.upstream, "quay.io");
}

/// REQ-0005: ネガティブキャッシュの既定の有効期間は30分。
#[test]
fn negative_cache_default_ttl_is_30_minutes() {
    assert_eq!(
        RoutingConfig::default().negative_cache_ttl,
        Duration::from_secs(30 * 60)
    );
}

/// REQ-0008: 設定された3つの上流レジストリすべてに問い合わせできる。
#[tokio::test]
async fn all_configured_upstreams_reachable() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let (quay, quay_server) = spawn_upstream("quay.io").await;
    let repo = "library/nginx";
    register_not_found(&docker_server, repo).await;
    register_not_found(&ghcr_server, repo).await;
    register_found(&quay_server, repo).await;

    let config = RoutingConfig {
        upstreams: vec![docker, ghcr, quay],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let router = Router::new(config, probe(), InMemoryRoutingMemo::default());

    let resolution = router.resolve(repo, None).await.unwrap();

    // 末尾の quay.io まで到達できたということは、先頭2つ（docker.io /
    // ghcr.io）にも実際に問い合わせが行われたことを意味する
    assert_eq!(resolution.upstream, "quay.io");
    assert_eq!(docker_server.received_requests().await.unwrap().len(), 1);
    assert_eq!(ghcr_server.received_requests().await.unwrap().len(), 1);
    assert_eq!(quay_server.received_requests().await.unwrap().len(), 1);
}

/// REQ-0059: 上流レジストリへの問い合わせの既定の待ち時間は5秒。
#[test]
fn upstream_probe_timeout_default_is_5_seconds() {
    assert_eq!(
        RoutingConfig::default().probe_timeout,
        Duration::from_secs(5)
    );
}

/// 到達不能な上流が1件でもあれば「すべての上流で不存在」とは報告しない
/// （CodeRabbit レビュー指摘: Unreachable と NotFound の混同）。
#[tokio::test]
async fn fallback_reports_unreachable_when_some_upstream_times_out() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let repo = "library/nginx";
    register_delayed_found(&docker_server, repo, Duration::from_millis(200)).await;
    register_not_found(&ghcr_server, repo).await;

    let config = RoutingConfig {
        upstreams: vec![docker, ghcr],
        probe_timeout: Duration::from_millis(50),
        ..Default::default()
    };
    let router = Router::new(config, probe(), InMemoryRoutingMemo::default());

    let error = router.resolve(repo, None).await.unwrap_err();

    assert!(matches!(error, RoutingError::Unreachable(_)));
}

/// すべての上流が明確に不存在を返した時だけ「不存在」を報告する。
#[tokio::test]
async fn fallback_reports_not_found_when_all_upstreams_miss() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let repo = "library/nginx";
    register_not_found(&docker_server, repo).await;
    register_not_found(&ghcr_server, repo).await;

    let config = RoutingConfig {
        upstreams: vec![docker, ghcr],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let router = Router::new(config, probe(), InMemoryRoutingMemo::default());

    let error = router.resolve(repo, None).await.unwrap_err();

    assert!(matches!(error, RoutingError::NotFoundOnAnyUpstream));
}

/// `negative_cache_ttl` に極端に大きい値（設定ファイルの `parse_duration`
/// は `u64` 秒まで受け付ける）を与えても、`Instant` の加算がパニックして
/// 要求全体を落としてはならない（CodeRabbit レビュー指摘）。
#[tokio::test]
async fn negative_cache_ttl_overflow_does_not_panic() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let repo = "library/nginx";
    register_not_found(&docker_server, repo).await;

    let config = RoutingConfig {
        upstreams: vec![docker],
        probe_timeout: Duration::from_secs(5),
        negative_cache_ttl: Duration::MAX,
    };
    let router = Router::new(config, probe(), InMemoryRoutingMemo::default());

    let error = router.resolve(repo, None).await.unwrap_err();

    assert!(matches!(error, RoutingError::NotFoundOnAnyUpstream));
}

/// 設定再読み込み中（新しい `Router` が作られた後）に、探索を続けていた古い
/// `Router` の結果がメモへ書き戻らないことを確かめる
/// （CodeRabbit レビュー指摘: 世代をまたいだ書き込みのレース）。
#[tokio::test]
async fn routing_memo_rejects_write_from_stale_generation() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, _ghcr_server) = spawn_upstream("ghcr.io").await;
    let repo = "library/nginx";
    // 旧 Router の探索を長引かせ、その間に設定の再読み込みを起こす
    register_delayed_found(&docker_server, repo, Duration::from_millis(150)).await;

    let memo = Arc::new(InMemoryRoutingMemo::default());

    let config_a = RoutingConfig {
        upstreams: vec![docker.clone(), ghcr.clone()],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let router_a = Router::new(config_a, probe(), memo.clone());

    // 旧 Router の解決を開始するが、まだ完了させない
    let stale_resolution = tokio::spawn({
        let repo = repo.to_string();
        async move { router_a.resolve(&repo, None).await }
    });

    // 旧 Router がまだ探索中のうちに、設定順序を変えて Router を作り直す
    tokio::time::sleep(Duration::from_millis(30)).await;
    let config_b = RoutingConfig {
        upstreams: vec![ghcr, docker],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let _router_b = Router::new(config_b, probe(), memo.clone());

    // 旧 Router の探索自体は成功するが、もう有効でない世代の書き込みは
    // 反映されない
    let stale_result = stale_resolution.await.unwrap().unwrap();
    assert_eq!(stale_result.upstream, "docker.io");
    assert!(memo.get(repo).is_none());
}

struct MissingAuthorizationHeader;

impl wiremock::Match for MissingAuthorizationHeader {
    fn matches(&self, request: &Request) -> bool {
        !request.headers.contains_key("authorization")
    }
}

/// 401 に対して `WWW-Authenticate` の Bearer challenge を解決し、トークンを
/// 使って再試行する。docker.io は匿名 pull でもこの手順を要求するため、これが
/// 無いと既定の最優先上流（docker.io）が実質的に機能しない
/// （CodeRabbit レビュー指摘）。
#[tokio::test]
async fn probe_retries_after_bearer_challenge() {
    let server = MockServer::start().await;
    let repo = "library/nginx";
    let realm = format!("{}/token", server.uri());

    Mock::given(method("GET"))
        .and(path(format!("/v2/{repo}/tags/list")))
        .and(MissingAuthorizationHeader)
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(
                r#"Bearer realm="{realm}",service="registry.docker.io",scope="repository:{repo}:pull""#
            ),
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
        .and(path(format!("/v2/{repo}/tags/list")))
        .and(header("authorization", "Bearer test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": repo,
            "tags": [],
        })))
        .mount(&server)
        .await;

    let upstream = Upstream::new("docker.io", server.uri());
    let outcome = probe().probe(&upstream, repo).await;

    assert_eq!(outcome, ProbeOutcome::Found);
}

/// `WWW-Authenticate` の `realm` が上流の設定（`base_url` / `token_host`）と
/// 異なるホストを指す場合、トークンを取得せず `Unreachable` として扱う
/// （CodeRabbit レビュー指摘: 上流が返す `realm` を無条件に信頼すると、
/// 設定した上流1つが悪意を持つだけでこのサーバーに任意のホストへ
/// リクエストさせられる SSRF になる）。
#[tokio::test]
async fn probe_rejects_bearer_realm_with_untrusted_host() {
    let server = MockServer::start().await;
    let attacker = MockServer::start().await;
    let repo = "library/nginx";
    let forged_realm = format!("{}/token", attacker.uri());

    Mock::given(method("GET"))
        .and(path(format!("/v2/{repo}/tags/list")))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "WWW-Authenticate",
            format!(
                r#"Bearer realm="{forged_realm}",service="registry.docker.io",scope="repository:{repo}:pull""#
            ),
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
    let outcome = probe().probe(&upstream, repo).await;

    assert_eq!(outcome, ProbeOutcome::Unusable);
    assert!(attacker.received_requests().await.unwrap().is_empty());
}

/// `activate_order` は指紋が変わるたびに世代を進め、同じ指紋の再呼び出しでは
/// 進めない。
#[test]
fn activate_order_increments_generation_for_distinct_fingerprints() {
    let memo = InMemoryRoutingMemo::default();

    let g1 = memo.activate_order("docker.io\u{0}ghcr.io");
    let g2 = memo.activate_order("docker.io\u{0}ghcr.io");
    let g3 = memo.activate_order("ghcr.io\u{0}docker.io");

    assert_eq!(g1, g2);
    assert_ne!(g2, g3);
}

/// `activate_order` を異なる指紋で並行に呼び出しても、返る世代番号が
/// 衝突しない（CodeRabbit レビュー指摘: 指紋の比較・消去・採番を別々の
/// 呼び出しに分けていた旧実装は、異なる設定順序で `Router::new` が並行に
/// 呼ばれた際、互いの消去より前に指紋比較が行われることで同じ世代を
/// 採番しうる欠陥があった。`std::sync::Barrier` で複数スレッドの呼び出し
/// 開始を揃え、この欠陥が再現する条件を強制的に作る）。
#[test]
fn concurrent_activate_order_calls_yield_distinct_generations() {
    use std::sync::Barrier;
    use std::thread;

    let memo = Arc::new(InMemoryRoutingMemo::default());
    let fingerprints = ["a\u{0}b", "b\u{0}a", "a\u{0}b\u{0}c", "c\u{0}b\u{0}a"];
    let barrier = Arc::new(Barrier::new(fingerprints.len()));

    let handles: Vec<_> = fingerprints
        .iter()
        .map(|fingerprint| {
            let memo = memo.clone();
            let barrier = barrier.clone();
            let fingerprint = fingerprint.to_string();
            thread::spawn(move || {
                barrier.wait();
                memo.activate_order(&fingerprint)
            })
        })
        .collect();

    let mut generations: Vec<u64> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();
    generations.sort_unstable();
    generations.dedup();

    assert_eq!(generations.len(), fingerprints.len());
}

/// 存在確認の応答は、エラーの状態コードを保ち、不存在（404）と区別する。保存済みの
/// 内容を stale として返してよいかは状態コードで決まる（REQ-0110 / REQ-0111）。
#[tokio::test]
async fn probe_separates_transient_failure_from_denial() {
    for (status, expected) in [
        (200, ProbeOutcome::Found),
        (404, ProbeOutcome::NotFound),
        (500, ProbeOutcome::Error(500)),
        (503, ProbeOutcome::Error(503)),
        (429, ProbeOutcome::Error(429)),
        (401, ProbeOutcome::Error(401)), // 認証の方式を示さない 401
        (403, ProbeOutcome::Error(403)),
        (410, ProbeOutcome::Error(410)),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/library/nginx/tags/list"))
            .respond_with(ResponseTemplate::new(status))
            .mount(&server)
            .await;
        let upstream = Upstream::new("docker.io", server.uri());
        assert_eq!(
            probe().probe(&upstream, "library/nginx").await,
            expected,
            "HTTP {status}"
        );
    }
}

/// エラーを返した上流が1件でもあれば、設定順序が先の上流が応答なしでも、解決は
/// そのエラーを報告する（REQ-0111）。
#[tokio::test]
async fn fallback_reports_denied_over_unreachable() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let repo = "library/nginx";
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repo}/tags/list")))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(10)))
        .mount(&docker_server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repo}/tags/list")))
        .respond_with(ResponseTemplate::new(403))
        .mount(&ghcr_server)
        .await;
    let config = RoutingConfig {
        upstreams: vec![docker, ghcr],
        probe_timeout: Duration::from_secs(2),
        ..Default::default()
    };
    let router = Router::new(config, probe(), InMemoryRoutingMemo::default());

    let error = router.resolve(repo, None).await.unwrap_err();

    assert!(
        matches!(error, RoutingError::UpstreamError { status: 403, .. }),
        "{error:?}"
    );
}

/// REQ-0078: containerd の hosts.toml が付ける `?ns=`（ghcr.io / quay.io）で、
/// イメージ参照（パス）を書き換えずに、それぞれの上流だけへ要求が届く。
#[tokio::test]
async fn ns_hint_for_ghcr_and_quay_reaches_each_upstream_without_rewriting_the_reference() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let (quay, quay_server) = spawn_upstream("quay.io").await;
    let repo = "myorg/app";
    let contents = [
        ("ghcr.io", &ghcr_server, b"manifest served by ghcr".to_vec()),
        ("quay.io", &quay_server, b"manifest served by quay".to_vec()),
    ];
    for server in [&docker_server, &ghcr_server, &quay_server] {
        register_found(server, repo).await;
        Mock::given(method("GET"))
            .and(path("/v2/"))
            .respond_with(ResponseTemplate::new(200))
            .mount(server)
            .await;
    }
    for (_, server, content) in &contents {
        Mock::given(method("GET"))
            .and(path(format!("/v2/{repo}/manifests/latest")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(content.clone()))
            .mount(server)
            .await;
    }

    let config = RoutingConfig {
        upstreams: vec![docker, ghcr, quay],
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let store_dir = tempfile::tempdir().unwrap();
    let app =
        oci_cache::server::build_router(oci_cache::server::AppState::new(config, store_dir.path()));

    for (ns, server, content) in &contents {
        let request = HttpRequest::builder()
            .uri(format!("/v2/{repo}/manifests/latest?ns={ns}"))
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "ns={ns}");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), content.as_slice(), "ns={ns}");
        let manifest_requests = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == format!("/v2/{repo}/manifests/latest"))
            .count();
        assert_eq!(manifest_requests, 1, "ns={ns}");
    }
    // docker.io へは一切届かない
    assert!(docker_server.received_requests().await.unwrap().is_empty());
}

// ルーティングメモの再起動後の保持（REQ-0106）。
//
// 「再起動」は、同じデータディレクトリに対して `AppState` を作り直すことで
// 表す。`index.redb` は同時に 1 か所しか開けないので、先に作った状態は
// 破棄してから作り直す。

/// リポジトリの存在確認（`tags/list`）と、タグ `latest` / `v2` のマニフェストを返す。
async fn serve_repository(server: &MockServer, repository: &str) {
    register_found(server, repository).await;
    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(server)
        .await;
    for tag in ["latest", "v2"] {
        Mock::given(method("GET"))
            .and(path(format!("/v2/{repository}/manifests/{tag}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(
                format!(
                    r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":0}},"layers":[],"annotations":{{"tag":"{tag}"}}}}"#
                )
                .into_bytes(),
            ))
            .mount(server)
            .await;
    }
}

/// `app` へ `GET /v2/<repo>/manifests/<tag>` を送り、状態符号を返す。
async fn get_manifest(app: &axum::Router, repo: &str, tag: &str) -> StatusCode {
    let request = HttpRequest::builder()
        .uri(format!("/v2/{repo}/manifests/{tag}"))
        .body(Body::empty())
        .unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

/// `server` が受けた、マニフェスト `tag` への要求の数。
async fn manifest_requests(server: &MockServer, repo: &str, tag: &str) -> usize {
    let target = format!("/v2/{repo}/manifests/{tag}");
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path() == target)
        .count()
}

/// 設定した上流で `AppState` を組み立てる。索引を書き出してから `state` を
/// 破棄すると、同じディレクトリでの再起動を表せる。
fn restart_state(
    upstreams: Vec<Upstream>,
    root: &std::path::Path,
) -> Arc<oci_cache::server::AppState> {
    let config = RoutingConfig {
        upstreams,
        probe_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    Arc::new(oci_cache::server::AppState::new(config, root))
}

/// REQ-0106: 再起動の後も、記録された上流へ直接問い合わせる（探索しない）。
#[tokio::test]
async fn routing_memo_survives_restart_through_the_server() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let repo = "acme/tool";
    register_not_found(&docker_server, repo).await;
    serve_repository(&ghcr_server, repo).await;
    let root = tempfile::tempdir().unwrap();

    // 起動前: 順序フォールバックで ghcr.io に解決され、記録される。
    {
        let state = restart_state(vec![docker.clone(), ghcr.clone()], root.path());
        let app = oci_cache::server::build_router_shared(state.clone());
        assert_eq!(get_manifest(&app, repo, "latest").await, StatusCode::OK);
        state.layout().flush_access().await.unwrap();
    }
    let docker_before = docker_server.received_requests().await.unwrap().len();
    assert!(docker_before > 0, "最初の解決では docker.io も探索される");

    // 再起動後: 保存していない別のタグを要求しても、docker.io へは問い合わせない。
    let state = restart_state(vec![docker, ghcr], root.path());
    let app = oci_cache::server::build_router_shared(state);
    assert_eq!(get_manifest(&app, repo, "v2").await, StatusCode::OK);
    assert_eq!(manifest_requests(&ghcr_server, repo, "v2").await, 1);
    assert_eq!(
        docker_server.received_requests().await.unwrap().len(),
        docker_before,
        "再起動後に他の上流を探索している"
    );
}

/// REQ-0106 / REQ-0058: 再起動で設定順序が変わっていれば、保持した記録を破棄する。
#[tokio::test]
async fn routing_memo_is_discarded_on_restart_when_upstream_order_changed() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let repo = "acme/tool";
    // 同じリポジトリ参照が両方の上流にある（名前衝突。REQ-0007）。
    serve_repository(&docker_server, repo).await;
    serve_repository(&ghcr_server, repo).await;
    let root = tempfile::tempdir().unwrap();

    {
        let state = restart_state(vec![docker.clone(), ghcr.clone()], root.path());
        let app = oci_cache::server::build_router_shared(state.clone());
        assert_eq!(get_manifest(&app, repo, "latest").await, StatusCode::OK);
        state.layout().flush_access().await.unwrap();
    }
    assert_eq!(manifest_requests(&docker_server, repo, "latest").await, 1);

    // 順序を入れ替えて再起動する。記録（docker.io）が残っていれば docker.io へ
    // 行くが、破棄されていれば設定順序の先頭の ghcr.io に解決される。
    let state = restart_state(vec![ghcr, docker], root.path());
    let app = oci_cache::server::build_router_shared(state);
    assert_eq!(get_manifest(&app, repo, "v2").await, StatusCode::OK);
    assert_eq!(manifest_requests(&ghcr_server, repo, "v2").await, 1);
    assert_eq!(manifest_requests(&docker_server, repo, "v2").await, 0);
}

/// REQ-0106 / REQ-0058: 上流の id と順序が同じでも、再起動で接続先（`base_url`）が
/// 変わっていれば、旧い接続先で記録したメモは使わず、新しい接続先を探索する。
#[tokio::test]
async fn routing_memo_is_discarded_on_restart_when_upstream_base_url_changed() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let repo = "acme/tool";
    register_not_found(&docker_server, repo).await;
    serve_repository(&ghcr_server, repo).await;
    let root = tempfile::tempdir().unwrap();

    {
        let state = restart_state(vec![docker, ghcr], root.path());
        let app = oci_cache::server::build_router_shared(state.clone());
        assert_eq!(get_manifest(&app, repo, "latest").await, StatusCode::OK);
        state.layout().flush_access().await.unwrap();
    }

    // id と順序はそのままで、ghcr.io の接続先だけ別のサーバに替える。
    // 記録（ghcr.io）が使われていれば docker.io は探索されない。
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    register_not_found(&docker_server, repo).await;
    serve_repository(&ghcr_server, repo).await;
    let state = restart_state(vec![docker, ghcr], root.path());
    let app = oci_cache::server::build_router_shared(state);
    assert_eq!(get_manifest(&app, repo, "v2").await, StatusCode::OK);
    assert!(
        !docker_server.received_requests().await.unwrap().is_empty(),
        "接続先が変わったのに、旧い記録のまま探索していない"
    );
}

/// REQ-0106 / REQ-0056: 破棄した記録は、再起動後に復活しない。古い世代からの
/// 書き込みは永続側にも反映しない。
#[test]
fn discarded_routing_memo_entry_stays_discarded_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("index.redb");
    {
        let index = Arc::new(oci_cache::storage::AccessIndex::open(&path).unwrap());
        let memo = InMemoryRoutingMemo::persistent(Arc::clone(&index));
        let generation = memo.activate_order("docker.io\0ghcr.io");
        memo.put("acme/kept", "ghcr.io", generation);
        memo.put("acme/gone", "docker.io", generation);
        index.flush().unwrap();

        memo.discard("acme/gone");
        // 古い世代の書き込み（設定の再読み込み前に始まった探索の結果）
        memo.put("acme/stale", "docker.io", generation + 1);
        index.flush().unwrap();
    }

    let index = Arc::new(oci_cache::storage::AccessIndex::open(&path).unwrap());
    let memo = InMemoryRoutingMemo::persistent(index);
    assert_eq!(memo.get("acme/kept").as_deref(), Some("ghcr.io"));
    assert_eq!(memo.get("acme/gone"), None);
    assert_eq!(memo.get("acme/stale"), None);
    // 同じ設定順序なら破棄されない。
    memo.activate_order("docker.io\0ghcr.io");
    assert_eq!(memo.get("acme/kept").as_deref(), Some("ghcr.io"));
}

/// 存在確認は、別のホストへのリダイレクトを追わない（REQ-0108）。3xx は想定外の応答
/// （`Unusable`）として扱う。
#[tokio::test]
async fn probe_does_not_follow_redirects_to_another_host() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (_, elsewhere) = spawn_upstream("ghcr.io").await;
    let repo = "library/nginx";
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repo}/tags/list")))
        .respond_with(ResponseTemplate::new(302).insert_header(
            "Location",
            format!(
                "{}/v2/{repo}/tags/list",
                elsewhere.uri().replace("127.0.0.1", "localhost")
            ),
        ))
        .mount(&docker_server)
        .await;
    register_found(&elsewhere, repo).await;

    let probe = HttpUpstreamProbe::with_timeouts(oci_cache::UpstreamTimeouts::default());
    let outcome = probe.probe(&docker, repo).await;

    assert_eq!(outcome, ProbeOutcome::Unusable);
    assert!(elsewhere.received_requests().await.unwrap().is_empty());
}

/// REQ-0095: ネガティブキャッシュは設定された件数を超えると古い記録から捨てる。
/// 設定ファイルの値が、組み立てたサーバの探索の回数に効くことで確かめる。
#[tokio::test]
async fn negative_cache_drops_the_oldest_record_beyond_the_configured_limit() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    for repo in ["library/a", "library/b", "library/c"] {
        register_not_found(&docker_server, repo).await;
    }
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.toml");
    std::fs::write(
        &file,
        format!(
            "[storage]\npath = \"{}\"\n[routing]\nnegative_cache_max_entries = 2\n",
            dir.path().join("data").display()
        ),
    )
    .unwrap();
    let mut config = oci_cache::config::Config::load(&file).unwrap();
    config.routing = RoutingConfig {
        upstreams: vec![docker],
        ..Default::default()
    };
    let app =
        oci_cache::server::build_router(oci_cache::server::AppState::from_config(&config).unwrap());

    // a, b を記録し、c の記録で最も古い a が捨てられる。b と c は残る
    for repo in [
        "library/a",
        "library/b",
        "library/c",
        "library/b",
        "library/c",
    ] {
        assert_eq!(
            get_manifest(&app, repo, "latest").await,
            StatusCode::NOT_FOUND
        );
    }
    let probes = |repo: &'static str| {
        let server = &docker_server;
        async move {
            let wanted = format!("/v2/{repo}/tags/list");
            let requests = server.received_requests().await.unwrap();
            requests.iter().filter(|r| r.url.path() == wanted).count()
        }
    };
    assert_eq!(probes("library/b").await, 1);
    assert_eq!(probes("library/c").await, 1);

    assert_eq!(
        get_manifest(&app, "library/a", "latest").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(probes("library/a").await, 2, "捨てた記録は再び探索する");
}

/// REQ-0095: 件数の上限の既定は 10,000 件で、1 以上の整数だけを受け付ける。
#[test]
fn negative_cache_limit_defaults_to_10000_and_rejects_invalid_values() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.toml");
    let load = |body: &str| {
        std::fs::write(&file, body).unwrap();
        oci_cache::config::Config::load(&file)
    };

    assert_eq!(load("").unwrap().negative_cache_max_entries, 10_000);
    for value in ["0", "-1", "1000001"] {
        let body = format!("[routing]\nnegative_cache_max_entries = {value}\n");
        assert!(load(&body).is_err(), "{value} を受け付けた");
    }
}
