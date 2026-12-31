//! Web UI と観測（REQ-0040 〜 REQ-0047 / REQ-0017 / REQ-0044）。
//!
//! `crate::server::AppState` が持つ状態（`crate::storage::Layout` による
//! 保持内容の記録、`crate::cache::ManifestCache` の強制再取得）をそのまま
//! 使い、Web UI 向けの API（カタログ・統計・メトリクス・強制再取得）と
//! 静的資産の配信（REQ-0043）をここに集める。`crate::server` は OCI
//! Distribution Specification のエンドポイントに専念させるため、分離した。
//!
//! Web UI 自体（`ui/` 配下）は依存を持たない静的資産として実行ファイルへ
//! 埋め込む（REQ-0043）。これらの API を fetch して表示する。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use axum::extract::{Json, State};
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use rust_embed::Embed;
use serde::{Deserialize, Serialize};
use tokio::time::{Duration, Instant};

use crate::cache::{upstream_accept, ManifestReference};
use crate::error_cache::{ErrorKey, ErrorTarget};
use crate::server::AppState;
use crate::storage::Layout;

const CONTENT_TYPE: &str = "Content-Type";
const RETRY_AFTER: &str = "Retry-After";

/// `ui/` 配下の静的資産（REQ-0043）。実行ファイルへ埋め込む。デバッグ
/// ビルドでは `rust-embed` の既定動作によりファイルシステムから都度読む
/// ため、UI の見た目を調整するたびに再ビルドする必要が無い。
///
/// 管理画面（`ui-admin/`）はここに含めない。パスの文字列で弾くのではなく、
/// 埋め込む対象のフォルダそのものを分けることで、パスの正規化の違い
/// （`/./admin.html` など）で迂回される余地を無くす（REQ-0063）。
#[derive(Embed)]
#[folder = "ui/"]
struct UiAssets;

/// 管理用待ち受けだけが配信する静的資産（REQ-0068）。
#[derive(Embed)]
#[folder = "ui-admin/"]
struct AdminAssets;

/// 全要求の計測対象ごとの命中・不命中（REQ-0042）。`AppState` が1つ持ち、
/// サーバーの生存期間だけ数える（再起動で失われる。永続化は要求されて
/// いない）。
#[derive(Default)]
pub struct CacheStats {
    blob_hits: AtomicU64,
    blob_misses: AtomicU64,
    manifest_hits: AtomicU64,
    manifest_misses: AtomicU64,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct CacheStatsSnapshot {
    pub blob_hits: u64,
    pub blob_misses: u64,
    pub manifest_hits: u64,
    pub manifest_misses: u64,
}

impl CacheStats {
    /// 上流へ問い合わせずに応答できた（`hit`）か、問い合わせが必要だった
    /// （`miss`）かを blob 1件について記録する。あわせて Prometheus の
    /// グローバルレコーダへも計上する（REQ-0044）。
    pub fn record_blob(&self, hit: bool) {
        if hit {
            self.blob_hits.fetch_add(1, Ordering::Relaxed);
            metrics::counter!("oci_cache_blob_hits_total").increment(1);
        } else {
            self.blob_misses.fetch_add(1, Ordering::Relaxed);
            metrics::counter!("oci_cache_blob_misses_total").increment(1);
        }
    }

    /// マニフェスト1件について同様に記録する。
    pub fn record_manifest(&self, hit: bool) {
        if hit {
            self.manifest_hits.fetch_add(1, Ordering::Relaxed);
            metrics::counter!("oci_cache_manifest_hits_total").increment(1);
        } else {
            self.manifest_misses.fetch_add(1, Ordering::Relaxed);
            metrics::counter!("oci_cache_manifest_misses_total").increment(1);
        }
    }

    pub fn snapshot(&self) -> CacheStatsSnapshot {
        CacheStatsSnapshot {
            blob_hits: self.blob_hits.load(Ordering::Relaxed),
            blob_misses: self.blob_misses.load(Ordering::Relaxed),
            manifest_hits: self.manifest_hits.load(Ordering::Relaxed),
            manifest_misses: self.manifest_misses.load(Ordering::Relaxed),
        }
    }
}

/// `(upstream, repository, tag)` ごとの強制再取得の抑止（REQ-0045）。
pub struct RefreshGate {
    cooldown: Duration,
    last_refresh: Mutex<HashMap<(String, String, String), Instant>>,
}

impl RefreshGate {
    /// REQ-0046: 既定の抑止時間は60秒。
    pub const DEFAULT_COOLDOWN: Duration = Duration::from_secs(60);

    pub fn new(cooldown: Duration) -> Self {
        Self {
            cooldown,
            last_refresh: Mutex::new(HashMap::new()),
        }
    }

    /// REQ-0045: 抑止時間内なら記録を変えずに残り時間を返す
    /// （`Err`）。抑止時間外なら現在時刻を記録して受け付ける（`Ok`）。
    pub fn try_acquire(&self, key: &(String, String, String)) -> Result<(), Duration> {
        let now = Instant::now();
        let mut guard = self.last_refresh.lock().unwrap();
        // CodeRabbit レビュー指摘: 抑止時間を過ぎた記録を消さずに溜め続ける
        // と、認証の要らない `POST /api/refresh` へ任意の repository・tag
        // を送り続けるだけでマップが再起動まで無制限に増える。ここで
        // ついでに掃除すれば、大きさは抑止時間内に実際に来た要求数で
        // 頭打ちになる。
        guard.retain(|_, last| now.saturating_duration_since(*last) < self.cooldown);
        if let Some(last) = guard.get(key) {
            let elapsed = now.saturating_duration_since(*last);
            if elapsed < self.cooldown {
                return Err(self.cooldown - elapsed);
            }
        }
        guard.insert(key.clone(), now);
        Ok(())
    }

    /// REQ-0047: 現在の抑止残り時間。抑止中でなければ `Duration::ZERO`。
    /// `try_acquire` と異なり記録を変えない（表示のためだけに呼べる）。
    pub fn remaining(&self, key: &(String, String, String)) -> Duration {
        let now = Instant::now();
        let guard = self.last_refresh.lock().unwrap();
        match guard.get(key) {
            Some(last) => {
                let elapsed = now.saturating_duration_since(*last);
                self.cooldown.saturating_sub(elapsed)
            }
            None => Duration::ZERO,
        }
    }

    /// 現在記録されている `(upstream, repository, tag)` の件数。抑止時間を
    /// 過ぎた記録を溜め込んでいないことを確認するテストのためだけに公開
    /// する。
    #[doc(hidden)]
    pub fn active_entries(&self) -> usize {
        self.last_refresh.lock().unwrap().len()
    }
}

impl Default for RefreshGate {
    fn default() -> Self {
        Self::new(Self::DEFAULT_COOLDOWN)
    }
}

/// Prometheus のグローバルレコーダは1プロセスに1個しか設定できない
/// （`metrics::set_global_recorder` が2回目以降はエラーを返す）。
/// 1つのテストバイナリ内で複数の `AppState` を作っても同じハンドルを
/// 使い回すよう、プロセス単位で一度だけ初期化する。
static PROMETHEUS_HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();

pub(crate) fn prometheus_handle() -> PrometheusHandle {
    PROMETHEUS_HANDLE
        .get_or_init(|| {
            let handle = PrometheusBuilder::new()
                .install_recorder()
                .expect("Prometheus レコーダの初期化に失敗した");
            // 破損を一度も検出していなくても、起動直後から系列を出す（REQ-0077）。
            // 記録先の用意後に登録しないと、0 の登録が捨てられて系列が出ない。
            metrics::counter!("oci_cache_integrity_corrupted_total").increment(0);
            handle
        })
        .clone()
}

/// `ui/` 配下の静的資産を配信する（REQ-0043）。`/v2/`・`/api/`・`/metrics`
/// に当たらない要求はすべてここへフォールバックする。ルート（`/`）は
/// `index.html` に読み替える。
pub(crate) async fn serve_asset(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };
    asset_response::<UiAssets>(path)
}

/// 管理用待ち受けの静的資産（REQ-0068）。ルート（`/`）は管理画面
/// （`admin.html`）に読み替える。
pub(crate) async fn serve_admin_asset(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let path = if path.is_empty() { "admin.html" } else { path };
    // 見た目は共通の `style.css` を使う。`ui/` から配信するのはこの1つだけで、
    // クライアント向けの画面（`index.html` など）は管理用待ち受けへ出さない。
    if path == "style.css" {
        return asset_response::<UiAssets>(path);
    }
    asset_response::<AdminAssets>(path)
}

fn asset_response<E: Embed>(path: &str) -> Response {
    match E::get(path) {
        Some(file) => {
            let mime = file.metadata.mimetype().to_string();
            ([(CONTENT_TYPE, mime)], file.data.into_owned()).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[derive(Serialize)]
struct CatalogEntryJson {
    upstream: String,
    repository: String,
    tag: String,
    digest: String,
    /// REQ-0047: 0 なら強制再取得を受け付けられる状態。
    refresh_cooldown_remaining_seconds: u64,
    /// 拒否リストにより配信を止めている対象か（リポジトリ・タグ・ダイジェスト
    /// のいずれかに該当）。一覧からは消さず、利用者に止まっていることを示す。
    denied: bool,
}

/// REQ-0040 / REQ-0041: 保存済みのリポジトリ参照・タグと、その取得元の
/// 上流の一覧。
pub(crate) async fn get_catalog(State(state): State<std::sync::Arc<AppState>>) -> Response {
    let entries = match state.layout().catalog().await {
        Ok(entries) => entries,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let json: Vec<CatalogEntryJson> = entries
        .into_iter()
        .map(|entry| {
            let key = (
                entry.upstream_id.clone(),
                entry.repository.clone(),
                entry.tag.clone(),
            );
            let remaining = state.refresh_gate().remaining(&key).as_secs();
            let deny = state.deny();
            let denied = deny.is_repository_denied(&entry.repository)
                || deny.is_tag_denied(&entry.repository, &entry.tag)
                || deny.is_digest_denied(&entry.digest);
            CatalogEntryJson {
                denied,
                upstream: entry.upstream_id,
                repository: entry.repository,
                tag: entry.tag,
                digest: entry.digest,
                refresh_cooldown_remaining_seconds: remaining,
            }
        })
        .collect();
    axum::Json(json).into_response()
}

#[derive(Serialize)]
struct StatsJson {
    blob_hits: u64,
    blob_misses: u64,
    manifest_hits: u64,
    manifest_misses: u64,
    storage_bytes_used: u64,
}

/// REQ-0042: キャッシュの命中・不命中回数と保存領域の使用量。
pub(crate) async fn get_stats(State(state): State<std::sync::Arc<AppState>>) -> Response {
    let snapshot = state.stats().snapshot();
    // 要求のたびに保存先を走査しないで、索引が持つ合計を使う。取得途中の一時
    // ファイルと、捨てて取り直しを待つ内容は、保存済みではないので含まない。
    // 索引を作り直した起動の直後は、保存先の確認が終わるまで実際より小さい。
    // 確認は保存量に比例して時間がかかるので、待たずに現在の合計を返す。
    let storage_bytes_used = state.layout().stored_bytes();
    axum::Json(StatsJson {
        blob_hits: snapshot.blob_hits,
        blob_misses: snapshot.blob_misses,
        manifest_hits: snapshot.manifest_hits,
        manifest_misses: snapshot.manifest_misses,
        storage_bytes_used,
    })
    .into_response()
}

/// REQ-0044: 監視系（Prometheus / VictoriaMetrics）向けの公開。
pub(crate) async fn get_metrics(State(state): State<std::sync::Arc<AppState>>) -> Response {
    let body = state.prometheus_handle().render();
    ([(CONTENT_TYPE, "text/plain; version=0.0.4")], body).into_response()
}

#[derive(Deserialize)]
pub(crate) struct RefreshRequest {
    upstream: String,
    repository: String,
    tag: String,
}

/// REQ-0017: 有効期間の残りにかかわらず上流レジストリへ問い合わせ、
/// 保存内容を更新する。REQ-0045: 同一イメージへの連続した指示は、設定
/// された抑止時間（REQ-0046）が経過するまで受け付けない。
pub(crate) async fn post_refresh(
    State(state): State<std::sync::Arc<AppState>>,
    Json(request): Json<RefreshRequest>,
) -> Response {
    let Some(upstream) = state.upstreams().find(&request.upstream) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    // 形式の誤った参照は、拒否リストの照合をすり抜けて上流へ届きうるので、
    // 照合より前に退ける（`crate::names` 参照）。
    if !crate::names::is_valid_repository_name(&request.repository)
        || !crate::names::is_valid_tag(&request.tag)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    // REQ-0093: 拒否リストに登録されたリポジトリ参照は、上流から取り直して
    // 保存することもさせない（認証のない経路から、止めた対象の再取得と
    // 上流への問い合わせを起こせてしまうため）。
    if state.deny().is_repository_denied(&request.repository)
        || state
            .deny()
            .is_tag_denied(&request.repository, &request.tag)
    {
        return crate::server::denied_response();
    }
    let key = (
        request.upstream.clone(),
        request.repository.clone(),
        request.tag.clone(),
    );
    if let Err(remaining) = state.refresh_gate().try_acquire(&key) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(RETRY_AFTER, remaining.as_secs().to_string())],
        )
            .into_response();
    }

    // REQ-0112: 強制再取得は記録を見ずに問い合わせる。失敗は記録し、成功すれば
    // このタグと存在確認の記録を消す。
    let ticket = state.errors().begin(ErrorKey::new(
        &upstream.id,
        &request.repository,
        ErrorTarget::Manifest {
            reference: request.tag.clone(),
            accept: upstream_accept(&ManifestReference::Tag(request.tag.clone()), None),
        },
    ));
    let fetched = state
        .manifest_cache()
        .force_refresh(upstream, &request.repository, &request.tag)
        .await;
    if matches!(&fetched, Ok(response) if !response.stale) {
        state
            .errors()
            .clear_tag(&upstream.id, &request.repository, &request.tag);
    }
    crate::server::record_manifest_outcome(Some(ticket), &fetched);
    match fetched {
        Ok(response) => {
            // REQ-0093: 取り直している間にリポジトリが拒否されたら、解決した内容を
            // 拒否に加える。取得の記録からここまで `await` を挟まないこと。
            if state.deny().is_repository_denied(&request.repository) {
                crate::server::deny_resolved(
                    &state,
                    &request.repository,
                    &request.tag,
                    &response.digest,
                )
                .await;
                return crate::server::denied_response();
            }
            // REQ-0093: 取り直した結果が拒否ダイジェストを指すなら、カタログへ
            // 記録せず、ダイジェストも返さない。
            if state.deny().is_digest_denied(&response.digest) {
                // 取り直している間にタグが拒否された場合は、由来を記録する
                // （`crate::server` の取得経路と同じ理由）。
                if state.deny().needs_tag_source(
                    &request.repository,
                    &request.tag,
                    &response.digest,
                ) {
                    crate::server::deny_resolved(
                        &state,
                        &request.repository,
                        &request.tag,
                        &response.digest,
                    )
                    .await;
                }
                return crate::server::denied_response();
            }
            // カタログに反映する。保存自体は force_refresh が既に行って
            // いるため、ここはタグ→ダイジェストの記録だけを更新する
            // （REQ-0040 / REQ-0041）。
            // 取り直している間にこのタグが拒否されていたら、記録せず、解決した内容の
            // ダイジェストを拒否に加えて止める（REQ-0069 / 0070）。
            let recorded = state
                .layout()
                .put_tag_unless(
                    &request.upstream,
                    &request.repository,
                    &request.tag,
                    &response.digest,
                    || {
                        state
                            .deny()
                            .is_tag_denied(&request.repository, &request.tag)
                            || state.deny().is_repository_denied(&request.repository)
                    },
                )
                .await;
            if matches!(recorded, Ok(false)) {
                crate::server::deny_resolved(
                    &state,
                    &request.repository,
                    &request.tag,
                    &response.digest,
                )
                .await;
                return crate::server::denied_response();
            }
            axum::Json(serde_json::json!({ "digest": response.digest })).into_response()
        }
        Err(_) => StatusCode::BAD_GATEWAY.into_response(),
    }
}

/// `AppState::try_new` が `crate::storage::Layout` を組み立てる際に使う既定の
/// 容量（`None` = ファイルシステム全容量の50%、REQ-0026）。
pub(crate) fn new_layout(
    root: PathBuf,
    source: std::sync::Arc<crate::cache::OciBlobSource>,
) -> std::io::Result<Layout> {
    Layout::with_source(root, None, source)
}
