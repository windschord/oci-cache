//! クライアント向けの HTTP サーバー。
//!
//! 対象要求: REQ-0006（イメージ参照に上流を識別するパス要素を要求しない）
//! / REQ-0054（TLS の受け付け）/ REQ-0030 〜 REQ-0036（OCI Distribution
//! Specification が定める取得系エンドポイントへの準拠）。
//!
//! 書き込み系エンドポイント（REQ-0031）は axum のルーティングに実装しない
//! ことで満たす。`/v2/` と `/v2/{*rest}` のいずれも `GET` しか登録しない
//! ため、他のメソッドは axum の既定動作により HTTP 405（REQ-0036）になる。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use axum::extract::{Path as PathExtractor, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router as AxumRouter;
use futures_util::StreamExt;
use metrics_exporter_prometheus::PrometheusHandle;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::cache::{
    upstream_accept, BlobFetchError, BlobSupply, FreeSpaceFn, ManifestCache, ManifestFetchError,
    ManifestReference, OciBlobSource, UPSTREAM_ANSWERED,
};
use crate::error_cache::{ErrorCache, ErrorKey, ErrorTarget, Recorded, Ticket};
use crate::registry_auth::UpstreamTimeouts;
use crate::routing::{
    HttpUpstreamProbe, InMemoryRoutingMemo, Router as UpstreamRouter, RoutingConfig, RoutingError,
};
use crate::storage::{DenyIndex, Layout};
use crate::ui::{CacheStats, RefreshGate};
use crate::upstream_failure::UpstreamFailure;

mod admin;
pub mod admin_guard;
pub mod fd_limit;
mod repair;
mod repository_denial;
mod security_headers;
mod tls;

pub use admin::{build_admin_router, build_admin_router_with_sources};
pub use repair::{RepairReport, RepairSchedule};
pub(crate) use repository_denial::deny_resolved;
pub use repository_denial::RepositoryDenialHook;

/// 修復の節目で呼ぶ関数（テスト用）。
#[doc(hidden)]
pub type RepairHook = Arc<
    dyn Fn(&'static str) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;
pub use tls::{serve, serve_tls_on, serve_with_limits, ListenerLimits};

/// マニフェスト応答が本文の内容から計算したダイジェストを示すヘッダ
/// （REQ-0032）。`ManifestResponse::digest` は `oci-client` が本文から計算
/// した値（`src/cache/manifest.rs` 参照）なので、ここでそのまま反映すれば
/// 本文との一致が保証される。
const DOCKER_CONTENT_DIGEST: &str = "Docker-Content-Digest";

/// マニフェスト応答の `Content-Type`（REQ-0033）。クライアントが Accept
/// ヘッダで範囲を絞った場合、その範囲に収まるメディアタイプで応答する。
const CONTENT_TYPE: &str = "Content-Type";

/// マニフェストに `mediaType` フィールドが無い場合の既定の応答
/// `Content-Type`。OCI Distribution Specification が Accept 未指定時の
/// 既定として定める値と揃える。
const DEFAULT_MANIFEST_MEDIA_TYPE: &str = oci_client::manifest::OCI_IMAGE_MEDIA_TYPE;

/// 既知のマニフェストの種別ではない `mediaType` を持つ本文の応答 `Content-Type`。
const UNKNOWN_CONTENT_TYPE: &str = "application/octet-stream";

/// 応答の内容を、宣言された `Content-Type` 以外として解釈させない。
const X_CONTENT_TYPE_OPTIONS: &str = "X-Content-Type-Options";
const NOSNIFF: &str = "nosniff";

/// クライアントからの要求を捌くのに必要な状態一式。
///
/// `layout`（REQ-0020〜0029）は blob の取得・保存、参照の記録（REQ-0023 の
/// 退避の根拠）、カタログ（REQ-0040 / 0041）のタグ記録、GC を担う。
/// マニフェストの取得・保存は `manifest_cache` が担い（同じ `root` を指す
/// ため blob の保存先は共有される）、配信した内容の参照は `layout` へ記録する。
pub struct AppState {
    router: UpstreamRouter<HttpUpstreamProbe, Arc<InMemoryRoutingMemo>>,
    upstreams: RoutingConfig,
    /// `router` が使うルーティングメモ。件数の上限（REQ-0095）を設定するために持つ。
    memo: Arc<InMemoryRoutingMemo>,
    /// REQ-0112: 上流のエラーの記録。`router` と共有する。
    errors: Arc<ErrorCache>,
    manifest_cache: ManifestCache,
    layout: Arc<Layout>,
    /// REQ-0093 / 0061 / 0062: 運用者が登録した拒否リスト。
    deny: Arc<DenyIndex>,
    stats: CacheStats,
    refresh_gate: RefreshGate,
    prometheus_handle: PrometheusHandle,
    fail_second_denial_write: bool,
    panic_in_denial_extend: bool,
    repository_denial_hook: Option<RepositoryDenialHook>,
    tag_denial_hook: Option<RepositoryDenialHook>,
    repair_hook: std::sync::Mutex<Option<RepairHook>>,
    /// REQ-0099 / REQ-0102: 上流へ問い合わせる修復の状態。
    repairs: repair::Repairs,
    fail_denial_extend: std::sync::atomic::AtomicBool,
}

/// 起動時の組み立てで保存先を開けなかったときのエラー。別のプロセスが
/// 保存先を開いている場合などに、panic ではなく原因の分かる終了にする（#23 L5）。
#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    #[error("保存領域（{path}）を初期化できませんでした: {source}")]
    Storage {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("拒否リスト（{path}）を開けませんでした: {source}{}", data_dir_hint(.source))]
    DenyList {
        path: PathBuf,
        #[source]
        source: crate::storage::DenyError,
    },
}

/// 保存先のディレクトリを作る。ここで作る場合は、所有者だけが読める権限（0700）に
/// する。既にあるディレクトリ（コンテナのボリュームや、運用者が用意した場所）の
/// 権限は変えない。途中の親ディレクトリは通常の権限で作る。
fn create_private_dir(root: &Path) -> std::io::Result<()> {
    if let Some(parent) = root.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    match builder.create(root) {
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && root.is_dir() => Ok(()),
        result => result,
    }
}

/// 拒否リストは最初に開くので、保存先そのものの問題もここで分かる（REQ-0105）。
fn data_dir_hint(source: &crate::storage::DenyError) -> &'static str {
    use std::io::ErrorKind::{PermissionDenied, ReadOnlyFilesystem};
    let about_dir = match source {
        crate::storage::DenyError::Storage(redb::Error::DatabaseAlreadyOpen) => true,
        crate::storage::DenyError::Storage(redb::Error::Io(err)) => {
            matches!(err.kind(), PermissionDenied | ReadOnlyFilesystem)
        }
        _ => false,
    };
    if about_dir {
        "（保存先のディレクトリを別のプロセスが使っているか、書き込めない可能性があります）"
    } else {
        ""
    }
}

impl AppState {
    /// 組み立てに失敗したら panic する。テストなど、失敗を扱わない呼び出し用。
    /// 実行ファイルは [`AppState::try_new`] を使う。
    pub fn new(config: RoutingConfig, root: impl Into<PathBuf>) -> Self {
        Self::try_new(config, root).expect("AppState の組み立てに失敗した")
    }

    pub fn try_new(config: RoutingConfig, root: impl Into<PathBuf>) -> Result<Self, StartupError> {
        Self::try_new_with_timeouts(config, root, UpstreamTimeouts::default())
    }

    /// REQ-0090: 上流との通信の期限を指定して組み立てる。
    pub fn try_new_with_timeouts(
        config: RoutingConfig,
        root: impl Into<PathBuf>,
        timeouts: UpstreamTimeouts,
    ) -> Result<Self, StartupError> {
        let root = root.into();
        let probe = HttpUpstreamProbe::with_timeouts(timeouts);
        // 上流ごとの認証状態は取得元が持つため、3つの取得経路で1つを共有する。
        let source = Arc::new(OciBlobSource::with_timeouts(timeouts));
        // 拒否リストを先に開く。開いている間は他のプロセスが開けないので、同じ
        // 保存先の索引を 2 つのプロセスが同時に作り直さない（REQ-0105）。
        create_private_dir(&root).map_err(|source| StartupError::Storage {
            path: root.clone(),
            source,
        })?;
        let deny_path = root.join("denylist.redb");
        let deny = DenyIndex::open(&deny_path).map_err(|source| StartupError::DenyList {
            path: deny_path,
            source,
        })?;
        let mut layout =
            crate::ui::new_layout(root.clone(), Arc::clone(&source)).map_err(|source| {
                StartupError::Storage {
                    path: root.clone(),
                    source,
                }
            })?;
        // REQ-0106 / REQ-0107: ルーティングメモとタグの再検証状態は、保存領域の
        // 索引（`index.redb`）に保持する。同じファイルを開けるのは 1 か所だけなので、
        // `Layout` が開いた索引を共有する。
        let index = layout.access_index();
        let memo = Arc::new(InMemoryRoutingMemo::persistent(Arc::clone(&index)));
        let errors = Arc::new(ErrorCache::default());
        let router = UpstreamRouter::new(config.clone(), probe, Arc::clone(&memo))
            .with_error_cache(Arc::clone(&errors));
        let manifest_cache = ManifestCache::new(root.clone(), source).with_persistence(index);
        // REQ-0082: 定期メンテナンスが、保存内容の残っていない記録を整理できるようにする。
        layout.set_record_stores(manifest_cache.tag_state_records(), Arc::clone(&memo) as _);
        // REQ-0094: 拒否しているリポジトリ参照・タグの記録は、期限が過ぎても外さない。
        let deny = Arc::new(deny);
        let guarded = Arc::clone(&deny);
        layout.set_tag_guard(Arc::new(move |repository, tag| {
            guarded.is_repository_denied(repository) || guarded.is_tag_denied(repository, tag)
        }));
        Ok(Self {
            router,
            upstreams: config,
            memo,
            errors,
            manifest_cache,
            layout: Arc::new(layout),
            deny,
            stats: CacheStats::default(),
            refresh_gate: RefreshGate::default(),
            prometheus_handle: crate::ui::prometheus_handle(),
            repository_denial_hook: None,
            tag_denial_hook: None,
            repair_hook: Default::default(),
            repairs: repair::Repairs::default(),
            fail_denial_extend: Default::default(),
            fail_second_denial_write: false,
            panic_in_denial_extend: false,
        })
    }

    /// 読み込み済みの設定から組み立てる（`main` の組み立てと、その検証が同じ
    /// 経路を通るようにする）。保存領域の上限は、設定が無ければ REQ-0026 の
    /// 既定（全容量の 50 パーセント）のまま。
    pub fn from_config(config: &crate::config::Config) -> Result<Self, StartupError> {
        let mut state = Self::try_new_with_timeouts(
            config.routing.clone(),
            config.storage_path.clone(),
            config.upstream_timeouts,
        )?
        .with_tag_manifest_ttl(config.tag_manifest_ttl)
        .with_refresh_cooldown(config.force_refresh_cooldown)
        .with_tag_retention(config.tag_retention)
        .with_max_manifest_size(config.max_manifest_size)
        .with_negative_cache_max_entries(config.negative_cache_max_entries)
        .with_upstream_error_ttl(config.upstream_error_ttl);
        if let Some(capacity) = config.storage_capacity {
            state = state.with_storage_capacity(capacity);
        }
        Ok(state)
    }

    /// REQ-0095: ネガティブキャッシュの件数の上限を、運用者が設定した値にする。
    pub fn with_negative_cache_max_entries(self, limit: usize) -> Self {
        self.memo.set_negative_limit(limit);
        self
    }

    /// REQ-0112 / REQ-0113: 上流のエラーを記録する時間を、運用者が設定した値にする。
    /// 0 なら記録しない。
    pub fn with_upstream_error_ttl(self, ttl: std::time::Duration) -> Self {
        self.errors.set_ttl(ttl);
        self.layout.set_fetch_failure_ttl(ttl);
        self.manifest_cache.set_failure_ttl(ttl);
        self
    }

    /// エラーの記録の件数の上限を変える（テスト用。REQ-0114 の値は固定）。
    #[doc(hidden)]
    pub fn with_upstream_error_max_entries(self, limit: usize) -> Self {
        self.errors.set_limit(limit);
        self
    }

    /// REQ-0046: 既定値ではなく運用者が設定した抑止時間を使う
    /// （`ManifestCache::with_tag_ttl` と同じ、既定値の上書きという形）。
    pub fn with_refresh_cooldown(mut self, cooldown: std::time::Duration) -> Self {
        self.refresh_gate = RefreshGate::new(cooldown);
        self
    }

    /// REQ-0018: 既定値ではなく運用者が設定したタグ参照マニフェストの
    /// 有効期間を使う。組み立て済みの `ManifestCache` の期間だけを差し替える
    /// （作り直すと取得元の認証状態を共有できなくなる）。
    pub fn with_tag_manifest_ttl(mut self, ttl: std::time::Duration) -> Self {
        self.manifest_cache.set_tag_ttl(ttl);
        self
    }

    /// REQ-0094: 既定値（30 日）ではなく、運用者が設定した、タグの記録を保持する期間を
    /// 使う。組み立ての途中で呼ぶこと。
    pub fn with_tag_retention(mut self, retention: std::time::Duration) -> Self {
        Arc::get_mut(&mut self.layout)
            .expect("組み立ての途中で保存領域が共有されている")
            .set_tag_retention(retention);
        self
    }

    /// REQ-0087: 既定値（4 MiB）ではなく、運用者が設定した、上流から受け取る
    /// マニフェストの大きさの上限を使う。取得（`ManifestCache`）と、保存済みの内容を
    /// 読む側（`Layout`）の双方へ反映する。組み立ての途中（保存領域を共有する操作より
    /// 前）で呼ぶこと。
    pub fn with_max_manifest_size(mut self, max_bytes: u64) -> Self {
        self.manifest_cache.set_max_manifest_bytes(max_bytes);
        Arc::get_mut(&mut self.layout)
            .expect("組み立ての途中で保存領域が共有されている")
            .set_max_manifest_bytes(max_bytes);
        self
    }

    /// REQ-0088: この要求より前に保存された内容を、マニフェストとして記録する
    /// （[`Layout::backfill_manifest_records`]）。配信を始める前に呼ぶ。
    pub async fn backfill_manifest_records(&self) -> Result<usize, BlobFetchError> {
        self.layout.backfill_manifest_records().await
    }

    /// REQ-0098 / REQ-0099: 壊れたタグの記録を作り直し、壊れたマニフェストを捨てる。
    /// 上流へは問い合わせない。取り直しは [`AppState::spawn_repair`] が行う。
    /// 配信を始める前に、[`AppState::backfill_manifest_records`] より先に呼ぶ。
    pub async fn repair_storage(&self) {
        self.layout.rebuild_broken_tag_indexes(None).await;
        let faulty = self.layout.faulty_tag_indexes().await;
        self.repairs.set_faulty_indexes(faulty.upstream_ids);
        self.discard_damaged().await;
    }

    /// 壊れたマニフェストを捨てて、取り直しの対象にする（REQ-0099）。
    async fn discard_damaged(&self) {
        let denied: Vec<String> = self
            .deny
            .list()
            .into_iter()
            .filter(|entry| entry.kind == crate::storage::DenyKind::Digest)
            .map(|entry| entry.value)
            .collect();
        for damaged in self.layout.discard_damaged_manifests(&denied).await {
            self.repairs.add_damaged(damaged.digest, damaged.sources);
        }
    }

    /// REQ-0101: 登録済みのタグとリポジトリの拒否の導出を揃える（導出を持たない版で
    /// 登録した拒否と、登録の途中で停止した分を含む）。配信を始める前に、
    /// [`AppState::backfill_manifest_records`] の後で呼ぶ。
    pub async fn derive_denials(self: &Arc<Self>) -> Result<(), crate::storage::DenyError> {
        match repair::derive_denials(self).await.failed {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// 修復の節目（`derive`: タグの記録を読んでから拒否へ書くまで、`forget`: タグの
    /// 記録を消す前）で呼ぶ関数を差し込む（テスト用）。
    #[doc(hidden)]
    pub fn set_repair_hook_for_test(&self, hook: RepairHook) {
        *self.repair_hook.lock().unwrap() = Some(hook);
    }

    pub(crate) async fn run_repair_hook(&self, point: &'static str) {
        let hook = self.repair_hook.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(point).await;
        }
    }

    /// 保存内容の削除を失敗させる（テスト用）。
    #[doc(hidden)]
    pub fn with_remove_fault_for_test(mut self, fault: crate::storage::ReadFault) -> Self {
        Arc::get_mut(&mut self.layout)
            .expect("組み立ての途中で呼ぶ")
            .set_remove_fault(fault);
        self
    }

    /// 上流の一覧の取得を失敗させる（テスト用）。
    #[doc(hidden)]
    pub fn with_list_fault_for_test(mut self, fault: crate::storage::ReadFault) -> Self {
        Arc::get_mut(&mut self.layout)
            .expect("組み立ての途中で呼ぶ")
            .set_list_fault(fault);
        self
    }

    /// 修復と拒否の導出を 1 回巡回する。
    pub async fn run_repair_once(self: &Arc<Self>) -> RepairReport {
        repair::run_pass(self.clone(), Default::default()).await
    }

    /// 修復の巡回を裏で続ける。`reports` は巡回の結果の受け取り先（テスト用）。
    pub fn spawn_repair(
        self: &Arc<Self>,
        schedule: RepairSchedule,
        reports: Option<tokio::sync::mpsc::UnboundedSender<RepairReport>>,
    ) -> tokio::task::JoinHandle<()> {
        repair::spawn(self.clone(), schedule, reports)
    }

    /// 拒否の登録が子のマニフェストの取得を待つ上限を差し替える（テスト用。本番は
    /// 固定値の 5 秒）。
    #[doc(hidden)]
    pub fn with_registration_wait_for_test(self, wait: std::time::Duration) -> Self {
        self.repairs.set_registration_wait(wait);
        self
    }

    /// 起動後に登録の待ちの上限を差し替える（テスト用）。
    #[doc(hidden)]
    pub fn set_registration_wait_for_test(&self, wait: std::time::Duration) {
        self.repairs.set_registration_wait(wait);
    }

    /// 拒否の登録が上流の応答を待つ上限（REQ-0102）。
    pub fn registration_wait(&self) -> std::time::Duration {
        self.repairs.registration_wait()
    }

    /// 拒否に加える内容があっても書き込めないようにする（テスト用）。
    #[doc(hidden)]
    pub fn fail_denial_extend_for_test(&self, fail: bool) {
        self.fail_denial_extend
            .store(fail, std::sync::atomic::Ordering::SeqCst);
    }

    /// 未登録の内容がある時だけ、テスト用の書き込みの失敗を返す。
    pub(crate) fn check_denial_extend_failure(
        &self,
        blobs: &[String],
    ) -> Result<(), crate::storage::DenyError> {
        if self
            .fail_denial_extend
            .load(std::sync::atomic::Ordering::SeqCst)
            && blobs
                .iter()
                .any(|digest| !self.deny.is_digest_denied(digest))
        {
            let err = std::io::Error::other("テスト用の書き込み失敗");
            return Err(redb::Error::Io(err).into());
        }
        Ok(())
    }

    /// 修復の再試行の時計を進める（テスト用）。
    #[doc(hidden)]
    pub fn advance_repair_clock_for_test(&self, by: std::time::Duration) {
        self.repairs.advance_clock(by);
    }

    /// 保存内容とタグの記録の読み取りを失敗させる（テスト用）。
    #[doc(hidden)]
    pub fn with_read_fault_for_test(mut self, fault: crate::storage::ReadFault) -> Self {
        Arc::get_mut(&mut self.layout)
            .expect("組み立ての途中で呼ぶ")
            .set_read_fault(fault);
        self
    }

    /// リポジトリの拒否の登録の節目で呼ぶ関数を差し込む（テスト用）。
    #[doc(hidden)]
    pub fn with_repository_denial_hook_for_test(mut self, hook: RepositoryDenialHook) -> Self {
        self.repository_denial_hook = Some(hook);
        self
    }

    /// タグの拒否の登録が、タグの記録を読んでから拒否を確定するまでの間に呼ぶ関数を
    /// 差し込む（テスト用）。
    #[doc(hidden)]
    pub fn with_tag_denial_hook_for_test(mut self, hook: RepositoryDenialHook) -> Self {
        self.tag_denial_hook = Some(hook);
        self
    }

    pub(crate) fn tag_denial_hook(&self) -> Option<&RepositoryDenialHook> {
        self.tag_denial_hook.as_ref()
    }

    /// 拒否の登録で、2 回目の書き込みを失敗させる（テスト用）。
    #[doc(hidden)]
    pub fn with_second_denial_write_failure_for_test(mut self) -> Self {
        self.fail_second_denial_write = true;
        self
    }

    pub(crate) fn check_second_write_failure(&self) -> Result<(), crate::storage::DenyError> {
        if self.fail_second_denial_write {
            let err = std::io::Error::other("テスト用の書き込み失敗");
            return Err(redb::Error::Io(err).into());
        }
        Ok(())
    }

    /// リポジトリの拒否に内容を加える書き込みのタスクを、異常終了させる（テスト用）。
    #[doc(hidden)]
    pub fn with_denial_extend_panic_for_test(mut self) -> Self {
        self.panic_in_denial_extend = true;
        self
    }

    pub(crate) fn check_denial_extend_panic(&self) {
        if self.panic_in_denial_extend {
            panic!("テスト用の異常終了");
        }
    }

    /// 拒否リストの、開いた後の書き込みの回数（テスト用）。
    #[doc(hidden)]
    pub fn deny_write_count_for_test(&self) -> u64 {
        self.deny.write_count_for_test()
    }

    pub(crate) fn repository_denial_hook(&self) -> Option<&RepositoryDenialHook> {
        self.repository_denial_hook.as_ref()
    }

    /// REQ-0027: 既定値（保存先ファイルシステムの全容量の50%）ではなく、運用者が
    /// 設定した保存領域の上限を使う。組み立ての途中（`spawn_maintenance` など、
    /// 保存領域を共有する操作より前）で呼ぶこと。
    pub fn with_storage_capacity(mut self, capacity_bytes: u64) -> Self {
        Arc::get_mut(&mut self.layout)
            .expect("組み立ての途中で保存領域が共有されている")
            .set_capacity_bytes(capacity_bytes);
        self
    }

    /// 上流から同時に取得する blob の数の上限を差し替える（テスト用。本番は REQ-0091 の
    /// 固定値 32 件で、設定項目は無い）。組み立ての途中で呼ぶこと。
    #[doc(hidden)]
    pub fn with_blob_fetch_limit_for_test(mut self, limit: usize) -> Self {
        Arc::get_mut(&mut self.layout)
            .expect("組み立ての途中で保存領域が共有されている")
            .set_blob_fetch_limit(limit);
        self
    }

    /// 中継中の blob の後ろで待つ時間の上限を差し替える（テスト用。本番は REQ-0091 の
    /// 固定値 60 秒で、設定項目は無い）。組み立ての途中で呼ぶこと。
    #[doc(hidden)]
    pub fn with_relay_wait_limit_for_test(mut self, limit: std::time::Duration) -> Self {
        Arc::get_mut(&mut self.layout)
            .expect("組み立ての途中で保存領域が共有されている")
            .set_relay_wait_limit(limit);
        self
    }

    /// 保存先ファイルシステムの空き容量の取得方法を差し替える（テスト用。REQ-0092）。
    /// 組み立ての途中で呼ぶこと。
    #[doc(hidden)]
    pub fn with_free_space_provider_for_test(mut self, provider: FreeSpaceFn) -> Self {
        Arc::get_mut(&mut self.layout)
            .expect("組み立ての途中で保存領域が共有されている")
            .set_free_space_provider(provider);
        self
    }

    pub(crate) fn upstreams(&self) -> &RoutingConfig {
        &self.upstreams
    }

    pub(crate) fn manifest_cache(&self) -> &ManifestCache {
        &self.manifest_cache
    }

    pub(crate) fn deny(&self) -> &DenyIndex {
        &self.deny
    }

    /// 保存領域の定期メンテナンス（REQ-0074 / REQ-0081）のタスクを起動する。
    /// 起動は配信を始める前後のどちらでもよい。戻り値のハンドルで止められる。
    pub fn spawn_maintenance(
        &self,
        schedule: crate::storage::MaintenanceSchedule,
    ) -> tokio::task::JoinHandle<()> {
        crate::storage::spawn_maintenance(Arc::clone(&self.layout), schedule)
    }

    /// 保留中の変更（アクセス記録・ルーティングメモ・タグの再検証状態。いずれも
    /// `index.redb` へ定期に書き出される）を今すぐ書き出す。通常の停止
    /// （SIGTERM / Ctrl-C）の前に呼び、定期の書き出しの間に溜まった変更を
    /// 失わないようにする（REQ-0106 / REQ-0107）。
    pub async fn flush_pending(&self) -> Result<(), crate::cache::BlobFetchError> {
        self.layout.flush_for_shutdown().await
    }

    /// 記録の整理（REQ-0082）の節目で呼ぶ関数を差し込む（テスト用）。
    /// 組み立ての途中（保存領域を共有する操作より前）で呼ぶこと。
    pub fn with_prune_hook(mut self, hook: crate::storage::PruneHook) -> Self {
        Arc::get_mut(&mut self.layout)
            .expect("組み立ての途中で保存領域が共有されている")
            .set_prune_hook(hook);
        self
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub(crate) fn stats(&self) -> &CacheStats {
        &self.stats
    }

    pub(crate) fn errors(&self) -> &Arc<ErrorCache> {
        &self.errors
    }

    pub(crate) fn refresh_gate(&self) -> &RefreshGate {
        &self.refresh_gate
    }

    pub(crate) fn prometheus_handle(&self) -> &PrometheusHandle {
        &self.prometheus_handle
    }
}

/// アプリケーションを組み立てる。REQ-0006: `/v2/<repository>/...` に上流を
/// 識別する追加のパス要素は無い。`{*rest}` はリポジトリ参照に含まれる `/`
/// をそのまま受け取るために使う（マニフェスト・blob の別と参照は、末尾から
/// 2要素として `rest` の中から取り出す。REQ-0006 は要素を「追加」しない
/// ことを求めるものであり、リポジトリ参照自身が持つ `/` を禁じるものでは
/// ない）。
pub fn build_router(state: AppState) -> AxumRouter {
    build_router_shared(Arc::new(state))
}

/// `build_router` と同じだが、管理用待ち受け（`build_admin_router`）と
/// 状態を共有できるよう `Arc` で受け取る。
pub fn build_router_shared(state: Arc<AppState>) -> AxumRouter {
    // 画面と API（`/v2/` 以外）。応答にセキュリティ関係のヘッダを付ける。
    let web = AxumRouter::new()
        // REQ-0040〜0047 / REQ-0017 / REQ-0044: Web UI と観測。
        // `crate::ui` が実装を持つ（`crate::server` は OCI のエンドポイント
        // に専念させる）。
        .route("/api/catalog", get(crate::ui::get_catalog))
        .route("/api/stats", get(crate::ui::get_stats))
        .route("/api/refresh", post(crate::ui::post_refresh))
        .route("/metrics", get(crate::ui::get_metrics))
        // REQ-0043: 埋め込んだ Web UI の静的資産。上記以外の経路すべてを
        // 受け、`/` は `index.html` に読み替える。
        .fallback(get(crate::ui::serve_asset))
        .layer(axum::middleware::map_response(security_headers::add));
    AxumRouter::new()
        .route("/v2/", get(handle_base_check))
        .route("/v2/{*rest}", get(handle_v2_request))
        .merge(web)
        .with_state(state)
}

async fn handle_base_check() -> StatusCode {
    StatusCode::OK
}

async fn handle_v2_request(
    State(state): State<Arc<AppState>>,
    PathExtractor(rest): PathExtractor<String>,
    Query(params): Query<HashMap<String, String>>,
    method: axum::http::Method,
    headers: HeaderMap,
) -> Response {
    let Some((repository, verb, reference)) = split_v2_path(&rest) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    // リポジトリ参照とタグの形式を、拒否リストの照合や上流への問い合わせより前に
    // 検証する。上流への取得は URL を組み立てる際に `.` / `..` / `%2e` の区切りを
    // 畳み、`\` を `/` に読み替え、タブや改行を除くため、文字列のまま照合
    // すると、拒否したリポジトリやタグを別の書き方で指せてしまう（REQ-0093）。
    // ダイジェスト参照は正規形（小文字 16 進）だけを通す。拒否リストの照合は文字列の
    // 完全一致なので、大文字の 16 進などの別の書き方で照合をすり抜けさせない。
    let valid_reference = if is_digest(reference) {
        crate::names::is_valid_digest(reference)
    } else {
        crate::names::is_valid_tag(reference)
    };
    if !crate::names::is_valid_repository_name(repository) || !valid_reference {
        return StatusCode::NOT_FOUND.into_response();
    }

    // ダイジェスト参照の形式検証は上流への問い合わせより前に行う。`?ns=`
    // が無い要求では `router.resolve` がまず上流への到達性を確かめる
    // ため、ここで検証しないと形式が不正な参照でも上流が不通なだけで
    // 502（上流の答えを得られない）を返してしまい、要求自体が不正であることが伝わらない
    // （CodeRabbit レビュー指摘）。`layout.blob_path` はマニフェスト・
    // blob のいずれのダイジェストにも同じ形式検証を使う。
    if is_digest(reference) && state.layout.blob_path(reference).is_err() {
        return StatusCode::NOT_FOUND.into_response();
    }

    // REQ-0093 / REQ-0061: 拒否リストに登録された対象は、保存済みでも、
    // 上流へ問い合わせる前に止める。照合は主記憶だけで済む。
    // REQ-0069: タグ名での取得も、拒否リストのタグに該当すれば止める。
    // タグが指す先が後から変わっても、タグ名の拒否は続く。
    if state.deny.is_repository_denied(repository)
        || (is_digest(reference) && state.deny.is_digest_denied(reference))
        || (verb == "manifests"
            && !is_digest(reference)
            && state.deny.is_tag_denied(repository, reference))
    {
        return denied_response();
    }

    let ns_hint = params.get("ns").map(String::as_str);
    // 保存済みの内容を先に返す経路でも、設定に無い上流の指定は従来どおり 400 にする。
    if ns_hint.is_some_and(|hint| state.upstreams.find(hint).is_none()) {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // REQ-0033: クライアントの Accept ヘッダが示す範囲に収まるメディアタイプ
    // だけを返す。ヘッダが無い、または `*/*` を含む場合は既定の全範囲を許容
    // する（絞らない）。
    let accept_types = headers
        .get(axum::http::header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .map(parse_accept_media_types)
        .filter(|types| !types.is_empty() && !types.iter().any(|t| t == "*/*"));
    let accept_refs: Option<Vec<&str>> = accept_types
        .as_ref()
        .map(|types| types.iter().map(String::as_str).collect());

    // US-004 / REQ-0010 / REQ-0011 / REQ-0012: 保存済みで有効な内容は、上流への
    // 到達性を確かめる前に返す。ルーティング解決（`router.resolve`）は上流へ
    // 問い合わせるため、先に行うと、上流に届かない間は保存済みの内容があっても
    // 502 になる。上流の状態は、有効期間内の応答に影響させない。
    match verb {
        "manifests" => {
            let manifest_reference = if is_digest(reference) {
                ManifestReference::Digest(reference.to_string())
            } else {
                ManifestReference::Tag(reference.to_string())
            };
            let candidates = cache_candidates(&state, repository, ns_hint);
            let candidate_ids: Vec<&str> = candidates.iter().map(String::as_str).collect();
            match state
                .manifest_cache
                .cached(
                    &candidate_ids,
                    repository,
                    &manifest_reference,
                    accept_refs.as_deref(),
                )
                .await
            {
                Ok(Some(cached)) => {
                    let upstream_id = cached.upstream.unwrap_or_default();
                    return manifest_response(
                        &state,
                        &upstream_id,
                        repository,
                        &manifest_reference,
                        cached.response,
                    )
                    .await;
                }
                Ok(None) => {}
                Err(ManifestFetchError::NotAcceptable) => {
                    return StatusCode::NOT_ACCEPTABLE.into_response();
                }
                Err(ManifestFetchError::Blob(err)) => {
                    return failure_response(&err);
                }
            }
        }
        "blobs" => {
            if let Ok(path) = state.layout.blob_path(reference) {
                // 存在確認と開く操作を分けると、その間に退避・回収で消えた
                // 時に500になる（REQ-0028）。開けなければ保存されていない
                // ものとして、下の上流からの取得へ進める。
                if let Ok(file) = tokio::fs::File::open(&path).await {
                    // REQ-0035: クライアントが Range を指定した場合は、
                    // その範囲だけを返す。
                    let range = headers
                        .get(axum::http::header::RANGE)
                        .and_then(|value| value.to_str().ok());
                    let size = file.metadata().await.map(|m| m.len()).ok();
                    let response = serve_file(file, range).await;
                    // 返せなかった応答は命中として数えない
                    if response.status().is_success() {
                        state.stats.record_blob(true);
                        // REQ-0023: 命中も最終参照時刻を更新する。
                        if let Some(size) = size {
                            state.layout.record_hit(reference, size).await;
                        }
                    }
                    return response;
                }
            }
        }
        _ => {}
    }

    let target = match verb {
        "manifests" => {
            let manifest_reference = if is_digest(reference) {
                ManifestReference::Digest(reference.to_string())
            } else {
                ManifestReference::Tag(reference.to_string())
            };
            Some(ErrorTarget::Manifest {
                reference: reference.to_string(),
                accept: upstream_accept(&manifest_reference, accept_refs.as_deref()),
            })
        }
        "blobs" => Some(ErrorTarget::Blob(reference.to_string())),
        _ => None,
    };
    // 提供できるメディアタイプが無い要求は、下で上流へ問い合わせずに 406 になる。
    let target = target.filter(
        |target| !matches!(target, ErrorTarget::Manifest { accept, .. } if accept.is_empty()),
    );
    let recorded_error = |upstream_id: &str| {
        let key = ErrorKey::new(upstream_id, repository, target.clone()?);
        match state.errors.get(&key)? {
            Recorded::Status(status) => Some(status),
            // 不存在の記録は存在確認だけのもの。
            Recorded::Absent => None,
        }
    };

    // REQ-0112: 記録したエラーがあれば、存在確認も含めて上流へ問い合わせない。
    for upstream_id in cache_candidates(&state, repository, ns_hint) {
        if let Some(status) = recorded_error(&upstream_id) {
            let request = (repository, verb, reference, accept_refs.as_deref());
            return error_response(&state, &upstream_id, request, status, false).await;
        }
    }

    // 上流に届かないと判定された後の再取得か（下の `Unreachable` の経路）。
    let mut after_unreachable = false;
    let resolved_upstream = match state.router.resolve(repository, ns_hint).await {
        Ok(resolution) => resolution.upstream,
        Err(RoutingError::NotFoundOnAnyUpstream) => return StatusCode::NOT_FOUND.into_response(),
        Err(RoutingError::UnknownUpstream(_)) => return StatusCode::BAD_REQUEST.into_response(),
        // REQ-0110: 上流に届かなくても、そのタグ参照の保存済みの状態があれば、
        // 取得を試みる。取得が一時的に失敗すれば stale 応答になり、認証・認可の
        // 拒否（非公開化）であれば `ManifestCache` が従来どおり拒否する。
        Err(RoutingError::Unreachable(id))
            if verb == "manifests"
                && !is_digest(reference)
                && state
                    .manifest_cache
                    .has_tag_state(&id, repository, reference) =>
        {
            after_unreachable = true;
            id
        }
        Err(RoutingError::Unreachable(_) | RoutingError::Unusable(_)) => {
            return StatusCode::BAD_GATEWAY.into_response();
        }
        Err(RoutingError::UpstreamError {
            upstream,
            status,
            asked,
        }) => {
            let request = (repository, verb, reference, accept_refs.as_deref());
            return error_response(&state, &upstream, request, status, asked).await;
        }
    };
    let Some(upstream) = state.upstreams.find(&resolved_upstream) else {
        // ルーティングメモに記録された上流が設定から取り除かれている場合。
        // `Router` が次回の要求では記録を破棄して解決し直すため、この要求
        // に限っては応答できない
        return StatusCode::BAD_GATEWAY.into_response();
    };
    // 記録の無い上流（解決して初めて分かった上流）の記録も確かめる。
    if let Some(status) = recorded_error(&upstream.id) {
        let request = (repository, verb, reference, accept_refs.as_deref());
        return error_response(&state, &upstream.id, request, status, true).await;
    }
    let ticket = target.map(|target| {
        state
            .errors
            .begin(ErrorKey::new(&upstream.id, repository, target))
    });

    match verb {
        "manifests" => {
            let manifest_reference = if is_digest(reference) {
                ManifestReference::Digest(reference.to_string())
            } else {
                ManifestReference::Tag(reference.to_string())
            };
            // 到達不能と判定された後は `HEAD` を省いて `GET` だけにする。外側の
            // 期限（`probe_timeout`）に `HEAD`（期限 5 秒）が含まれると、遅い `HEAD`
            // が `GET` の時間を使い切って stale を返してしまうため。
            let fetch = async {
                if after_unreachable {
                    state
                        .manifest_cache
                        .get_filtered_without_head(
                            upstream,
                            repository,
                            &manifest_reference,
                            accept_refs.as_deref(),
                        )
                        .await
                } else {
                    state
                        .manifest_cache
                        .get_filtered(
                            upstream,
                            repository,
                            &manifest_reference,
                            accept_refs.as_deref(),
                        )
                        .await
                }
            };
            let fetched = if after_unreachable {
                // 存在確認が打ち切られた上流は、再取得の途中（トークンの要求など）でも
                // 応答しないことがある。存在確認と同じ待ち時間で打ち切り、保存済みの
                // 内容を stale として返す。時間内に失敗した場合の判定（認可の拒否は
                // 返さない）は `ManifestCache` がそのまま行う。取得がエラーの状態コードを
                // 受け取っていれば打ち切らない（本文を読む時間は別に絞ってある）。
                let answered = Arc::new(AtomicBool::new(false));
                let fetch = UPSTREAM_ANSWERED.scope(Arc::clone(&answered), fetch);
                tokio::pin!(fetch);
                match tokio::time::timeout(state.upstreams.probe_timeout, &mut fetch).await {
                    Ok(result) => result,
                    Err(_) if answered.load(Ordering::SeqCst) => fetch.await,
                    Err(_) => match state
                        .manifest_cache
                        .stale(&upstream.id, repository, reference, accept_refs.as_deref())
                        .await
                    {
                        Some(response) => Ok(response),
                        None => return StatusCode::BAD_GATEWAY.into_response(),
                    },
                }
            } else {
                fetch.await
            };
            record_manifest_outcome(ticket, &fetched);
            match fetched {
                Ok(response) => {
                    manifest_response(
                        &state,
                        &upstream.id,
                        repository,
                        &manifest_reference,
                        response,
                    )
                    .await
                }
                Err(ManifestFetchError::NotAcceptable) => {
                    StatusCode::NOT_ACCEPTABLE.into_response()
                }
                Err(ManifestFetchError::Blob(err)) => failure_response(&err),
            }
        }
        "blobs" => {
            // REQ-0042: 命中・不命中の判定は取得前の存在確認で行う。保存済みなら
            // 上で返しているので、ここへ来るのは不命中の取得だけ。
            let range = headers
                .get(axum::http::header::RANGE)
                .and_then(|value| value.to_str().ok());
            // 取得・保存の完了から開くまでの間に退避・回収で消えることが
            // ありうる（REQ-0028）。その時は1度だけ取得し直す。
            let mut attempts = 0;
            loop {
                attempts += 1;
                match state
                    .layout
                    .serve_blob(upstream, repository, reference)
                    .await
                {
                    Ok(BlobSupply::Stored(path)) => match tokio::fs::File::open(&path).await {
                        Ok(file) => {
                            if let Some(ticket) = ticket {
                                ticket.succeed();
                            }
                            state.stats.record_blob(false);
                            break serve_file(file, range).await;
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound && attempts < 2 => {
                            continue;
                        }
                        Err(_) => break StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    },
                    // REQ-0092: 空きが下限を割りそうなので、保存せず中継する。
                    Ok(BlobSupply::Relayed(relayed)) => {
                        if let Some(ticket) = ticket {
                            ticket.succeed();
                        }
                        state.stats.record_blob(false);
                        break relay_response(relayed, range, method == axum::http::Method::HEAD)
                            .await;
                    }
                    Err(err) => {
                        if let Some(ticket) = ticket {
                            ticket.fail_with(&err);
                        }
                        break failure_response(&err);
                    }
                }
            }
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

/// 保存済みのタグ参照を探す上流。ルーティング解決が選ぶはずの上流だけを返す。
/// `?ns=` があればそれ、無ければルーティングメモが記録した上流。どちらも無い時は
/// 空にして、通常の解決（設定順序の探索）へ進める。
///
/// 複数の上流から探すと、`?ns=` 付きの要求で別の上流の内容が保存されている時に、
/// 名前が衝突するリポジトリで設定順序が後の上流の内容を返してしまう（REQ-0007）。
fn cache_candidates(state: &AppState, repository: &str, ns_hint: Option<&str>) -> Vec<String> {
    match ns_hint {
        Some(hint) => vec![hint.to_string()],
        None => state
            .router
            .recorded_upstream(repository)
            .into_iter()
            .collect(),
    }
}

/// 解決できたマニフェストをクライアントへ返す応答にする。統計・タグの記録・
/// 拒否リストの照合を、保存済みの内容を返す経路と上流から取得した経路で
/// 共通にする。
async fn manifest_response(
    state: &Arc<AppState>,
    upstream_id: &str,
    repository: &str,
    reference: &ManifestReference,
    response: crate::cache::ManifestResponse,
) -> Response {
    // REQ-0093: 取得している間にリポジトリが拒否されたら返さない。タグで解決した
    // 内容は拒否に加える。取得の記録からここまで `await` を挟まないこと。
    if state.deny.is_repository_denied(repository) {
        if let ManifestReference::Tag(tag) = reference {
            repository_denial::deny_resolved(state, repository, tag, &response.digest).await;
        }
        return denied_response();
    }
    // REQ-0093: タグ参照が拒否リストに登録されたダイジェストのマニフェストを
    // 指す場合も止める。一覧（カタログ）や統計には記録しない。
    if state.deny.is_digest_denied(&response.digest) {
        // 取得している間にタグが拒否され、内容は別の拒否で既に止まっている場合も、
        // タグの由来を記録する。記録しないと、別の拒否の解除で配信が再開する。
        if let ManifestReference::Tag(tag) = reference {
            if state
                .deny
                .needs_tag_source(repository, tag, &response.digest)
            {
                repository_denial::deny_resolved(state, repository, tag, &response.digest).await;
            }
        }
        return denied_response();
    }
    // REQ-0042: 命中・不命中を記録する。
    state.stats.record_manifest(response.hit);
    // REQ-0040 / REQ-0041: タグ参照が解決できた時に、保持内容の一覧
    // （`crate::storage::Layout`）へ記録する。ダイジェスト参照は、それ自体が
    // 何らかのタグの指すマニフェストを辿った結果として既に記録されている
    // はずなので、ここでは記録しない。
    if let ManifestReference::Tag(tag) = reference {
        // 取得している間にこのタグが拒否されていたら、記録せず、解決した
        // 内容のダイジェストを拒否に加えて止める（REQ-0069 / 0070）。
        let recorded = state
            .layout
            .put_tag_unless(upstream_id, repository, tag, &response.digest, || {
                state.deny.is_tag_denied(repository, tag)
                    || state.deny.is_repository_denied(repository)
            })
            .await;
        if matches!(recorded, Ok(false)) {
            repository_denial::deny_resolved(state, repository, tag, &response.digest).await;
            return denied_response();
        }
    }
    // REQ-0023: 配信するマニフェストの最終参照時刻を更新する（マニフェスト
    // 自体の保存は `ManifestCache` が行うため、ここでは参照だけを記録する）。
    // 拒否して返さない応答は記録しない。
    state
        .layout
        .record_hit(&response.digest, response.content.len() as u64)
        .await;
    // 本文の `mediaType` は上流が書いた任意の文字列なので、そのまま `Content-Type`
    // に使わない（ブラウザが別の種類として扱うおそれがある）。既知のマニフェストの
    // 種別だけを通し、それ以外は種別を持たない扱いにする。
    let content_type = match response.media_type {
        None => DEFAULT_MANIFEST_MEDIA_TYPE.to_string(),
        Some(media_type) if crate::cache::is_known_manifest_media_type(&media_type) => media_type,
        Some(_) => UNKNOWN_CONTENT_TYPE.to_string(),
    };
    let mut http = (
        StatusCode::OK,
        [
            (DOCKER_CONTENT_DIGEST, response.digest),
            (CONTENT_TYPE, content_type),
            (X_CONTENT_TYPE_OPTIONS, NOSNIFF.to_string()),
        ],
        response.content,
    )
        .into_response();
    // REQ-0110: 上流で再検証できず、保存済みの内容をそのまま返したことを示す。
    if response.stale {
        http.headers_mut().insert(
            axum::http::header::WARNING,
            axum::http::HeaderValue::from_static("110 - \"Response is stale\""),
        );
    }
    http
}

/// 取得の失敗への応答（REQ-0111）。状態コードだけを返し、上流の本文やヘッダは渡さない。
fn failure_response(err: &BlobFetchError) -> Response {
    UpstreamFailure::of(err).client_status().into_response()
}

/// 上流のエラー（今受け取ったもの、または記録したもの）への応答。429 は、保存済みの
/// タグの内容があれば stale として返す（REQ-0110 / REQ-0111）。`asked` はこの要求で
/// 上流へ問い合わせたか。記録だけで返した内容は命中に数える（REQ-0042）。
async fn error_response(
    state: &Arc<AppState>,
    upstream_id: &str,
    (repository, verb, reference, accept): (&str, &str, &str, Option<&[&str]>),
    status: u16,
    asked: bool,
) -> Response {
    let failure = UpstreamFailure::Status(status);
    if failure.allows_stale() && verb == "manifests" && !is_digest(reference) {
        if let Some(mut response) = state
            .manifest_cache
            .stale(upstream_id, repository, reference, accept)
            .await
        {
            response.hit = !asked;
            let reference = ManifestReference::Tag(reference.to_string());
            return manifest_response(state, upstream_id, repository, &reference, response).await;
        }
    }
    failure.client_status().into_response()
}

/// マニフェストの取得の結果を、エラーの記録へ反映する（REQ-0112）。
pub(crate) fn record_manifest_outcome<E>(
    ticket: Option<Ticket>,
    fetched: &Result<crate::cache::ManifestResponse, E>,
) where
    E: AsBlobError,
{
    let Some(ticket) = ticket else { return };
    match fetched {
        Ok(response) if !response.stale => ticket.succeed(),
        Ok(response) => {
            if let Some(UpstreamFailure::Status(status)) = response.failure {
                ticket.fail(status);
            }
        }
        Err(err) => {
            if let Some(err) = err.as_blob_error() {
                ticket.fail_with(err);
            }
        }
    }
}

/// 取得の失敗を持つ誤りの型。
pub(crate) trait AsBlobError {
    fn as_blob_error(&self) -> Option<&BlobFetchError>;
}

impl AsBlobError for BlobFetchError {
    fn as_blob_error(&self) -> Option<&BlobFetchError> {
        Some(self)
    }
}

impl AsBlobError for ManifestFetchError {
    fn as_blob_error(&self) -> Option<&BlobFetchError> {
        match self {
            ManifestFetchError::Blob(err) => Some(err),
            ManifestFetchError::NotAcceptable => None,
        }
    }
}

/// `Accept` ヘッダの値をメディアタイプの一覧へ分解する（REQ-0033）。
/// `;q=0.9` のような品質値はこの実装では区別せず、タイプの判定にだけ使う。
fn parse_accept_media_types(header_value: &str) -> Vec<String> {
    header_value
        .split(',')
        .map(|part| part.split(';').next().unwrap_or("").trim().to_string())
        .filter(|part| !part.is_empty())
        .collect()
}

/// `<repository>/<manifests|blobs>/<reference>` を末尾から分解する。
/// リポジトリ参照は `/` を含みうる（例: `library/nginx`）ため、先頭からの
/// 分解ではなく末尾2要素を切り出す。
fn split_v2_path(rest: &str) -> Option<(&str, &str, &str)> {
    let (head, reference) = rest.rsplit_once('/')?;
    let (repository, verb) = head.rsplit_once('/')?;
    if repository.is_empty() || verb.is_empty() || reference.is_empty() {
        return None;
    }
    Some((repository, verb, reference))
}

/// REQ-0093: 拒否リストに該当する要求への応答。OCI Distribution
/// Specification のエラー封筒（コード `DENIED`）を HTTP 403 で返す。理由や
/// 登録の内容は利用者へ明かさない。
pub(crate) fn denied_response() -> Response {
    (
        StatusCode::FORBIDDEN,
        [(CONTENT_TYPE, "application/json")],
        r#"{"errors":[{"code":"DENIED","message":"このイメージは運用者によって配信が停止されています"}]}"#,
    )
        .into_response()
}

/// マニフェストへの参照がダイジェスト（`sha256:...`）かタグかを判別する。
/// タグは `:` を含めない文法のため、`:` の有無で区別できる。
fn is_digest(reference: &str) -> bool {
    reference.contains(':')
}

/// REQ-0051 の趣旨（blob 全体を主記憶に載せない）は取得元（上流／保存済み
/// キャッシュ）を問わないため、保存済みファイルもストリームとして応答する。
/// `range` は `Range` ヘッダの生の値（REQ-0035）。無ければ全体を返す。
async fn serve_file(file: tokio::fs::File, range: Option<&str>) -> Response {
    let total = match file.metadata().await {
        Ok(metadata) => metadata.len(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };

    match range.and_then(parse_range_header) {
        None => (
            [
                (ACCEPT_RANGES, "bytes".to_string()),
                (CONTENT_LENGTH, total.to_string()),
                (CONTENT_TYPE, UNKNOWN_CONTENT_TYPE.to_string()),
                (X_CONTENT_TYPE_OPTIONS, NOSNIFF.to_string()),
            ],
            axum::body::Body::from_stream(tokio_util::io::ReaderStream::new(file)),
        )
            .into_response(),
        Some(range) => match range.resolve(total) {
            None => (
                StatusCode::RANGE_NOT_SATISFIABLE,
                [(CONTENT_RANGE, format!("bytes */{total}"))],
            )
                .into_response(),
            Some((start, end)) => {
                let mut file = file;
                if file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                let len = end - start + 1;
                let stream = tokio_util::io::ReaderStream::new(file.take(len));
                (
                    StatusCode::PARTIAL_CONTENT,
                    [
                        (ACCEPT_RANGES, "bytes".to_string()),
                        (CONTENT_RANGE, format!("bytes {start}-{end}/{total}")),
                        (CONTENT_LENGTH, len.to_string()),
                        (CONTENT_TYPE, UNKNOWN_CONTENT_TYPE.to_string()),
                        (X_CONTENT_TYPE_OPTIONS, NOSNIFF.to_string()),
                    ],
                    axum::body::Body::from_stream(stream),
                )
                    .into_response()
            }
        },
    }
}

/// 保存せずに中継する blob の応答（REQ-0092）。
///
/// 本文は上流から読み進めながら返す。ダイジェストの不一致は、ストリームの最後の
/// 要素の `Err` として届き、本文がそこで異常終了する（クライアントは成功として受け取らない）。
/// 範囲指定（REQ-0035）は、全体の長さが分かる時だけ受け付け、全体を受信して検証しながら
/// 指定された範囲だけを返す。長さが分からない時は、範囲指定を無視して全体を返す。
///
/// 検証は上流を最後まで読み終えた時に行われる。そのため、送り出す側（範囲で切り出した後）の
/// 最後の 1 チャンクを、上流が `Ok` で終わるまで保留する。上流のストリームの末尾を保留する
/// だけでは、範囲が手前に収まる時に、検証の前に範囲の全体を送り切ってしまう。不一致なら
/// 保留した分は送らず、本文が足りないまま異常終了する（REQ-0092）。保留は 1 チャンクだけで、
/// blob 全体は主記憶に載せない（REQ-0051）。
///
/// 中継の間は、クライアントが受信を終えるまで取得の枠（REQ-0091）と、同じダイジェストの
/// 錠を持つ（同じ blob への後続の要求は、その間待たされ、終わった後に保存済みかの確認と
/// 空きの判定をやり直す）。本文を読まない接続は、書き込み停止の期限（REQ-0096）と
/// 送信元ごとの接続数の上限（REQ-0097）で抑える。
async fn relay_response(
    relayed: crate::cache::RelayedBlob,
    range: Option<&str>,
    head_only: bool,
) -> Response {
    let crate::cache::RelayedBlob {
        content_length,
        mut stream,
    } = relayed;
    // 本文が 1 バイトも送られない応答（長さ 0 の blob、`HEAD`）は、hyper が本文を読まず、
    // 上流のストリームも読まれないので、ダイジェストが検証されないまま成功として完結する。
    // その場合は、応答を返す前に上流を最後まで読んで検証する（保存はしない）。不一致なら
    // 成功とせず 502 を返す。`HEAD` は、保存する経路（取得して検証してから返す）と同じく、
    // 検証できていない内容について成功を返さないために、この読み取りを行う（長さが
    // 大きい blob の `HEAD` は、上流から全体を受信するぶん遅い）。
    if head_only || content_length == Some(0) {
        while let Some(item) = stream.next().await {
            if item.is_err() {
                return StatusCode::BAD_GATEWAY.into_response();
            }
        }
        stream = futures_util::stream::empty().boxed();
    }
    let ranged = content_length.zip(range.and_then(parse_range_header));
    match ranged {
        None => {
            let stream = crate::cache::withhold_last_chunk(stream);
            let mut response = axum::body::Body::from_stream(stream).into_response();
            let headers = response.headers_mut();
            headers.insert(CONTENT_TYPE_HEADER, UNKNOWN_CONTENT_TYPE.parse().unwrap());
            headers.insert(X_CONTENT_TYPE_OPTIONS, NOSNIFF.parse().unwrap());
            if let Some(total) = content_length {
                headers.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
                headers.insert(CONTENT_LENGTH, total.to_string().parse().unwrap());
            }
            response
        }
        Some((total, range)) => match range.resolve(total) {
            None => (
                StatusCode::RANGE_NOT_SATISFIABLE,
                [(CONTENT_RANGE, format!("bytes */{total}"))],
            )
                .into_response(),
            Some((start, end)) => {
                // 範囲の外も最後まで読む（読み終えた時にダイジェストが検証される）。
                let mut position = 0u64;
                let window = stream.filter_map(move |item| {
                    let out = match item {
                        Err(err) => Some(Err(err)),
                        Ok(chunk) => {
                            let chunk_start = position;
                            position += chunk.len() as u64;
                            let from = start.max(chunk_start);
                            let to = (end + 1).min(position);
                            (from < to).then(|| {
                                Ok(chunk.slice(
                                    (from - chunk_start) as usize..(to - chunk_start) as usize,
                                ))
                            })
                        }
                    };
                    std::future::ready(out)
                });
                let window = crate::cache::withhold_last_chunk(window.boxed());
                (
                    StatusCode::PARTIAL_CONTENT,
                    [
                        (ACCEPT_RANGES, "bytes".to_string()),
                        (CONTENT_RANGE, format!("bytes {start}-{end}/{total}")),
                        (CONTENT_LENGTH, (end - start + 1).to_string()),
                        (CONTENT_TYPE_HEADER, UNKNOWN_CONTENT_TYPE.to_string()),
                        (X_CONTENT_TYPE_OPTIONS, NOSNIFF.to_string()),
                    ],
                    axum::body::Body::from_stream(window),
                )
                    .into_response()
            }
        },
    }
}

const ACCEPT_RANGES: &str = "Accept-Ranges";
const CONTENT_RANGE: &str = "Content-Range";
const CONTENT_LENGTH: &str = "Content-Length";
const CONTENT_TYPE_HEADER: &str = "Content-Type";

/// `Range: bytes=<start>-<end>` 形式のヘッダから範囲を取り出す
/// （REQ-0035）。複数範囲（コンマ区切り）や解釈できない値は非対応として
/// `None` を返し、呼び出し側は全体を返す応答にフォールバックする。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ByteRange {
    start: Option<u64>,
    end: Option<u64>,
}

fn parse_range_header(value: &str) -> Option<ByteRange> {
    let spec = value.strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    let start = match start_s {
        "" => None,
        s => Some(s.parse::<u64>().ok()?),
    };
    let end = match end_s {
        "" => None,
        s => Some(s.parse::<u64>().ok()?),
    };
    if start.is_none() && end.is_none() {
        return None;
    }
    Some(ByteRange { start, end })
}

impl ByteRange {
    /// `total` は資源全体のバイト数。範囲を満たせない場合は `None`
    /// （416 Range Not Satisfiable）。満たせる場合は両端を含む
    /// `(start, end)` を返す。`end` は `-<N>`（末尾から N バイト）の
    /// サフィックス形式も扱うため `start.is_none()` の場合は `end` を
    /// 長さとして解釈する。
    fn resolve(&self, total: u64) -> Option<(u64, u64)> {
        if total == 0 {
            return None;
        }
        match (self.start, self.end) {
            (Some(start), Some(end)) => {
                if start > end || start >= total {
                    None
                } else {
                    Some((start, end.min(total - 1)))
                }
            }
            (Some(start), None) => {
                if start >= total {
                    None
                } else {
                    Some((start, total - 1))
                }
            }
            (None, Some(suffix_len)) => {
                if suffix_len == 0 {
                    None
                } else {
                    let len = suffix_len.min(total);
                    Some((total - len, total - 1))
                }
            }
            (None, None) => None,
        }
    }
}

#[cfg(test)]
mod range_tests {
    use super::*;

    #[test]
    fn parses_bounded_range() {
        assert_eq!(
            parse_range_header("bytes=2-5"),
            Some(ByteRange {
                start: Some(2),
                end: Some(5)
            })
        );
    }

    #[test]
    fn parses_open_ended_range() {
        assert_eq!(
            parse_range_header("bytes=10-"),
            Some(ByteRange {
                start: Some(10),
                end: None
            })
        );
    }

    #[test]
    fn parses_suffix_range() {
        assert_eq!(
            parse_range_header("bytes=-500"),
            Some(ByteRange {
                start: None,
                end: Some(500)
            })
        );
    }

    #[test]
    fn rejects_multi_range_and_malformed_values() {
        assert_eq!(parse_range_header("bytes=0-1,2-3"), None);
        assert_eq!(parse_range_header("bytes=abc-5"), None);
        assert_eq!(parse_range_header("not-bytes=0-5"), None);
    }

    #[test]
    fn resolves_bounded_range_clamped_to_total() {
        // 要求の終端が全体を超える場合は全体の末尾まで切り詰める
        let range = ByteRange {
            start: Some(2),
            end: Some(100),
        };
        assert_eq!(range.resolve(16), Some((2, 15)));
    }

    #[test]
    fn resolves_open_ended_range() {
        let range = ByteRange {
            start: Some(10),
            end: None,
        };
        assert_eq!(range.resolve(16), Some((10, 15)));
    }

    #[test]
    fn resolves_suffix_range_clamped_to_total() {
        // 末尾 500 バイトを要求しても全体が 16 バイトしか無ければ全体を返す
        let range = ByteRange {
            start: None,
            end: Some(500),
        };
        assert_eq!(range.resolve(16), Some((0, 15)));
    }

    #[test]
    fn rejects_range_starting_beyond_total() {
        let range = ByteRange {
            start: Some(16),
            end: Some(20),
        };
        assert_eq!(range.resolve(16), None);
    }

    #[test]
    fn rejects_inverted_range() {
        let range = ByteRange {
            start: Some(5),
            end: Some(2),
        };
        assert_eq!(range.resolve(16), None);
    }
}
