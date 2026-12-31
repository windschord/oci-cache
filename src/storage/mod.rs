//! OCI Image Layout による永続化（REQ-0020 〜 REQ-0029）。
//!
//! 保存レイアウトは README のとおり:
//!
//! ```text
//! <root>/
//!   blobs/sha256/<digest>            全上流で共有（重複排除, REQ-0021）
//!   upstreams/<registry>/oci-layout  上流ごとに独立した OCI Image Layout
//!   upstreams/<registry>/index.json  タグ空間は上流ごと（REQ-0022）
//!   upstreams/<registry>/blobs       共有ストアへのシンボリックリンク
//!   index.redb                      最終参照時刻・使用量（REQ-0023）
//!   denylist.redb                   拒否リスト（REQ-0093 / 0061 / 0062）
//! ```
//!
//! `upstreams/<registry>/` 配下に `oci-layout` と、共有 `blobs/` への
//! シンボリックリンクを揃えることで、重複排除（REQ-0021）を保ったまま
//! 上流ごとのディレクトリ単体を skopeo/crane から検査できる有効な
//! OCI Image Layout にできる（REQ-0020 / REQ-0022 の両立）。

mod access_index;
mod deny_index;
mod expire;
mod expired_index;
mod integrity;
mod maintenance;
mod prune;
mod repair;
mod tag_index;

pub use access_index::{AccessIndex, AccessRecord, StoredRouting, StoredTagState, TakenRecord};
pub use deny_index::{
    canonical_repository, tag_ref, validate_value, DenyEntry, DenyError, DenyIndex, DenyKind,
};
pub use expire::{TagGuard, DEFAULT_TAG_RETENTION};
pub use integrity::{IntegrityHook, IntegrityReport, IntegrityStage, INTEGRITY_SAMPLE_BYTES};
pub use maintenance::{spawn_maintenance, MaintenanceSchedule};
pub use prune::{PruneHook, PruneReport, PruneStage, RouteRecords, TagStateKey, TagStateRecords};
pub use repair::{DamagedManifest, ManifestSource};
pub(crate) use repair::{ExpiredCheck, LocalManifest};
pub use tag_index::{ReadFault, TagIndex};

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::io::AsyncReadExt;
use tokio::sync::Mutex as AsyncMutex;

use crate::cache::{
    BlobCache, BlobFetchError, BlobSupply, FreeSpaceFn, OciBlobSource, MAX_CONCURRENT_BLOB_FETCHES,
};
use crate::routing::Upstream;

const IMAGE_LAYOUT_VERSION: &str = "1.0.0";

/// 取得途中の一時ファイルを残骸と見なす経過時間。取得に時間のかかる巨大な
/// blob でも、書き込みのたびに更新時刻が進むため、取得中のものは対象にならない。
const STALE_TEMP_FILE_AGE: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// blob の保存先になるアルゴリズム（`blobs/<algorithm>/`）。OCI Image Specification が
/// 定めるダイジェストのうち、このシステムが受け付けるもの（`crate::names::is_valid_digest`）。
const BLOB_ALGORITHMS: [&str; 2] = ["sha256", "sha512"];

/// 退避で保存済みデータの合計サイズを下げる先（上限に対する割合）。
const LOW_WATERMARK_PERCENT: u64 = 90;

/// 保存領域全体を束ねる。blob の取得・保存（REQ-0010 / REQ-0051 は
/// `crate::cache` が担う）に加えて、容量に基づく退避（REQ-0023）、
/// 上流ごとのタグ管理（REQ-0022）、参照されない blob の回収（REQ-0025）を
/// 行う。
pub struct Layout {
    root: PathBuf,
    blobs: BlobCache<Arc<OciBlobSource>>,
    access: Arc<AccessIndex>,
    capacity_bytes: u64,
    /// 容量を超えた時に退避を促す（バックグラウンドの維持管理が待つ）。
    maintenance_requested: tokio::sync::Notify,
    /// 起動後の最初の維持管理で、索引を実体から再構成したか。
    reconciled: tokio::sync::OnceCell<()>,
    /// タグから外れ、まだ回収していないマニフェスト（置換・削除された旧い側）。
    /// 回収は維持管理が行う（[`Layout::collect_pending_garbage`]）。
    pending_released: std::sync::Mutex<Vec<String>>,
    /// 回収待ちができた時に、維持管理へ知らせる。
    gc_requested: tokio::sync::Notify,
    /// タグ索引の読み書きを直列化する。読み・変更・書き込みの間に別の
    /// 書き込みが割り込むと、どちらかの更新が失われる（lost update）ため。
    tag_write_lock: AsyncMutex<()>,
    /// 保存内容の抜き取り検査（REQ-0077）で、最後に検査した順序（主記憶のみ）。
    verified: std::sync::Mutex<integrity::VerifiedLog>,
    /// 1 回の抜き取り検査で読む量の上限（バイト）。
    integrity_budget_bytes: u64,
    /// 検査の節目で呼ぶ関数（テスト用）。
    integrity_hook: Option<IntegrityHook>,
    /// 整理（REQ-0082）の対象にする記録の置き場。組み立ての時に登録する。
    tag_state_records: Option<Arc<dyn TagStateRecords>>,
    route_records: Option<Arc<dyn RouteRecords>>,
    /// タグの記録を保持する期間（REQ-0094）。
    tag_retention: std::time::Duration,
    /// 記録を外してはならないタグの判定。
    tag_guard: Option<TagGuard>,
    /// 時刻の飛びを見分ける基準（壁時計のミリ秒と単調時計）。
    clock_anchor: std::sync::Mutex<(u64, std::time::Instant)>,
    /// 壁時計のずれ（テスト用）。
    clock_shift_ms: std::sync::atomic::AtomicI64,
    /// 整理の節目で呼ぶ関数（テスト用）。
    prune_hook: Option<PruneHook>,
    /// 参照を辿るために読み込むマニフェストの最大の大きさ（バイト。REQ-0087）。
    max_manifest_bytes: u64,
    /// 上流に繰り返し無いと答えられたマニフェスト（主記憶のみ。[`Layout::mark_missing`]）。
    known_missing: std::sync::Mutex<HashSet<String>>,
    /// 取り直しの巡回は同時に 1 つだけで、その間は回収もしない。
    repair_pass: AsyncMutex<()>,
    /// 読み取りを失敗させる差し込み口（テスト用）。
    read_fault: Option<ReadFault>,
    remove_fault: Option<ReadFault>,
    /// 上流の一覧の取得を失敗させる差し込み口（テスト用）。
    list_fault: Option<ReadFault>,
    /// 使えないタグ索引について知らせた（上流, 状態）。
    index_reports: std::sync::Mutex<HashSet<(String, &'static str)>>,
    /// 稼働中の記録の見張り（[`Layout::check_records`]）。
    record_watch: AsyncMutex<repair::RecordWatch>,
}

impl Layout {
    /// `capacity_bytes` が `None` なら、保存先ファイルシステムの全容量の
    /// 50% を既定値として使う（REQ-0026）。`Some` を渡せばそれを使う
    /// （REQ-0027）。
    ///
    /// 同じ保存先に対する組み立ては、同時に 1 つだけにすること（索引の作り直しが
    /// 重なると壊れる）。サーバは `denylist.redb` を先に開くことでこれを保証する。
    pub fn new(root: impl Into<PathBuf>, capacity_bytes: Option<u64>) -> std::io::Result<Self> {
        Self::with_source(root, capacity_bytes, Arc::new(OciBlobSource::new()))
    }

    /// 上流からの取得元を呼び出し側と共有する。認証状態を取得経路ごとに
    /// 別々に持たないため（`AppState` が blob・マニフェスト・保存領域で
    /// 1つを共有する）。
    ///
    /// 同じ保存先に対する組み立ては、同時に 1 つだけにすること（索引の作り直しが
    /// 重なると壊れる）。サーバは `denylist.redb` を先に開くことでこれを保証する。
    pub fn with_source(
        root: impl Into<PathBuf>,
        capacity_bytes: Option<u64>,
        source: Arc<OciBlobSource>,
    ) -> std::io::Result<Self> {
        let root = root.into();
        std::fs::create_dir_all(root.join("blobs").join("sha256"))?;
        let capacity_bytes = match capacity_bytes {
            Some(bytes) => bytes,
            None => default_capacity_bytes(&root)?,
        };
        let access = AccessIndex::open_or_rebuild(root.join("index.redb")).map_err(redb_to_io)?;
        // 前回の終了時に取得の途中だった一時ファイルの残骸。`Layout` は起動時に
        // 1度だけ作られ、その時点では取得が始まっていないため、全て消してよい。
        for algorithm in BLOB_ALGORITHMS {
            remove_stale_temp_files(&root.join("blobs").join(algorithm))?;
        }
        let layout = Self {
            blobs: BlobCache::new(root.clone(), source)
                .with_fetch_limit(MAX_CONCURRENT_BLOB_FETCHES),
            root,
            access: Arc::new(access),
            capacity_bytes,
            maintenance_requested: tokio::sync::Notify::new(),
            reconciled: tokio::sync::OnceCell::new(),
            pending_released: std::sync::Mutex::new(Vec::new()),
            gc_requested: tokio::sync::Notify::new(),
            tag_write_lock: AsyncMutex::new(()),
            verified: std::sync::Mutex::new(integrity::VerifiedLog::new()),
            integrity_budget_bytes: INTEGRITY_SAMPLE_BYTES,
            integrity_hook: None,
            tag_state_records: None,
            route_records: None,
            prune_hook: None,
            tag_retention: DEFAULT_TAG_RETENTION,
            tag_guard: None,
            clock_anchor: Self::new_clock_anchor(),
            clock_shift_ms: Default::default(),
            max_manifest_bytes: crate::cache::DEFAULT_MAX_MANIFEST_BYTES,
            known_missing: Default::default(),
            repair_pass: AsyncMutex::new(()),
            read_fault: None,
            remove_fault: None,
            list_fault: None,
            index_reports: Default::default(),
            record_watch: Default::default(),
        };
        layout.resume_tag_clock();
        Ok(layout)
    }

    /// アクセス記録の索引（`index.redb`）。ルーティングメモとタグの再検証状態
    /// （REQ-0106 / REQ-0107）も同じファイルに保持するため、共有する。
    pub fn access_index(&self) -> Arc<AccessIndex> {
        Arc::clone(&self.access)
    }

    pub fn capacity_bytes(&self) -> u64 {
        self.capacity_bytes
    }

    /// 保存済みならそのパスを返し、無ければ上流から取得して保存する
    /// （REQ-0010 は `BlobCache` が担う）。取得・既存の双方で最終参照時刻を
    /// 更新する（REQ-0023）。退避は応答の経路では行わず、容量を超えていれば
    /// [`Layout::wait_for_maintenance_request`] を待つ側に知らせる。退避済み
    /// でも `BlobCache::get` が上流から再取得するため（REQ-0028）、ここでの
    /// 特別な処理は不要。
    ///
    /// 注意: これは保存領域の空き容量の下限（REQ-0092）を判定しない。クライアントへ
    /// 配信する経路では使わず、[`Layout::serve_blob`] を使うこと（空きが下限を割って
    /// いても保存してしまう）。同じダイジェストの錠を期限なしで待つので、配信経路で
    /// [`Layout::serve_blob`] と併用してもならない（中継の後ろに入ると REQ-0091 の待ちの
    /// 上限が効かない。[`BlobCache::get`] を参照）。
    pub async fn get_blob(
        &self,
        upstream: &Upstream,
        repository: &str,
        digest: &str,
    ) -> Result<PathBuf, BlobFetchError> {
        // 保存済みと判定してから記録するまでの間に、維持管理の退避がその blob を
        // 消すことがある。消えていたら、もう一度（上流から）取得する。
        let mut attempts = 0;
        loop {
            attempts += 1;
            let path = self.blobs.get(upstream, repository, digest).await?;
            match self.record_access(digest, &path).await {
                Err(BlobFetchError::Io(err))
                    if err.kind() == std::io::ErrorKind::NotFound && attempts < 3 => {}
                other => return other.map(|()| path),
            }
        }
    }

    /// [`Layout::get_blob`] と同じだが、保存領域のファイルシステムの空きが下限を割りそうな時は、
    /// 保存せず上流から受け取る内容を中継する（REQ-0092）。中継では最終参照時刻を
    /// 記録しない（保存していないため、退避の対象にもならない）。
    pub async fn serve_blob(
        &self,
        upstream: &Upstream,
        repository: &str,
        digest: &str,
    ) -> Result<BlobSupply, BlobFetchError> {
        let floor = free_space_floor(self.capacity_bytes);
        let mut attempts = 0;
        loop {
            attempts += 1;
            match self
                .blobs
                .get_or_relay(upstream, repository, digest, floor)
                .await?
            {
                BlobSupply::Stored(path) => match self.record_access(digest, &path).await {
                    Err(BlobFetchError::Io(err))
                        if err.kind() == std::io::ErrorKind::NotFound && attempts < 3 => {}
                    other => return other.map(|()| BlobSupply::Stored(path)),
                },
                relayed @ BlobSupply::Relayed(_) => return Ok(relayed),
            }
        }
    }

    /// 中継の後ろで待つ時間の上限を差し替える（テスト用。本番は REQ-0091 の固定値）。
    /// 組み立ての途中で呼ぶこと。
    pub(crate) fn set_relay_wait_limit(&mut self, limit: std::time::Duration) {
        self.blobs.set_relay_wait_limit(limit);
    }

    pub fn relay_wait_limit(&self) -> std::time::Duration {
        self.blobs.relay_wait_limit()
    }

    /// `digest` の錠を持っている、または待っている blob の要求の数（テスト用）。
    #[doc(hidden)]
    pub fn blob_requests_in_flight(&self, digest: &str) -> usize {
        self.blobs.in_flight_requests(digest)
    }

    /// 期限切れの記録の整理が終わるのを待っている、保存の確定の数（テスト用）。
    #[doc(hidden)]
    pub fn waiting_commits_for_test(&self) -> usize {
        self.blobs.commit_gate().waiting_commits()
    }

    /// 上流から同時に取得する blob の数の上限を差し替える（テスト用。本番は REQ-0091 の
    /// 固定値）。組み立ての途中で呼ぶこと。
    #[doc(hidden)]
    pub fn set_blob_fetch_limit(&mut self, limit: usize) {
        self.blobs.set_fetch_limit(limit);
    }

    /// 同時に取得する blob の数の上限。
    pub fn blob_fetch_limit(&self) -> Option<usize> {
        self.blobs.fetch_limit()
    }

    /// 上流のエラーを、同じ取得を待つ要求へ分ける時間を変える（REQ-0112）。
    pub(crate) fn set_fetch_failure_ttl(&self, ttl: std::time::Duration) {
        self.blobs.set_failure_ttl(ttl);
    }

    /// 保存先ファイルシステムの空き容量の取得方法を差し替える（テスト用）。
    /// 組み立ての途中で呼ぶこと。
    #[doc(hidden)]
    pub fn set_free_space_provider(&mut self, provider: FreeSpaceFn) {
        self.blobs.set_free_space(provider);
    }

    /// 既に取得済みの内容（マニフェストを含む）をダイジェストを鍵として保存する。
    ///
    /// 注意: 同じダイジェストの錠を期限なしで待つので、クライアントへ配信する経路で
    /// [`Layout::serve_blob`] と併用してはならない（中継の後ろに入ると REQ-0091 の待ちの
    /// 上限が効かない。[`BlobCache::store`] を参照）。
    pub async fn store_blob(
        &self,
        digest: &str,
        content: &[u8],
    ) -> Result<PathBuf, BlobFetchError> {
        let mut attempts = 0;
        loop {
            attempts += 1;
            let path = self.blobs.store(digest, content).await?;
            match self.record_access(digest, &path).await {
                Err(BlobFetchError::Io(err))
                    if err.kind() == std::io::ErrorKind::NotFound && attempts < 3 => {}
                other => return other.map(|()| path),
            }
        }
    }

    /// 参照を主記憶上の索引へ記録する。命中の経路（記録済み）はファイルへの
    /// 問い合わせも永続化も伴わない。永続化は [`Layout::flush_access`] が
    /// まとめて行う。
    async fn record_access(&self, digest: &str, path: &Path) -> Result<(), BlobFetchError> {
        if !self.access.touch_known(digest) {
            let size = tokio::fs::metadata(path)
                .await
                .map_err(BlobFetchError::Io)?
                .len();
            // 大きさを調べた後に消えた内容は記録しない。呼び出し側は、大きさを
            // 調べる前に消えた時と同じく取り直す。
            if !self
                .access
                .touch_stored(digest, size, &self.blobs.blob_path(digest)?)
            {
                return Err(BlobFetchError::Io(std::io::ErrorKind::NotFound.into()));
            }
        }
        self.request_maintenance_if_over_capacity();
        Ok(())
    }

    fn request_maintenance_if_over_capacity(&self) {
        if self.access.total_size() > self.capacity_bytes {
            self.maintenance_requested.notify_one();
        }
    }

    /// 保存先のパス（存在の有無は問わない）。ダイジェストの形式が不正なら誤り。
    pub fn blob_path(&self, digest: &str) -> Result<PathBuf, BlobFetchError> {
        self.blobs.blob_path(digest)
    }

    /// 保存済みの内容（blob・マニフェスト）を配信したことを記録する（REQ-0023）。
    /// ファイルを開いた側がサイズを知っているため、問い合わせ直さない。保存
    /// 自体は `BlobCache` / `ManifestCache` が行うので、ここでは参照だけを記録する。
    ///
    /// 開いてから記録するまでの間に退避・回収で実体が消えていることがある。
    /// 索引に記録が無い時は、実体がまだあることを確かめてから記録する
    /// （実体の無い記録を作ると、使用量の合計が実際より大きくなる）。
    pub async fn record_hit(&self, digest: &str, size: u64) {
        if !self.access.touch_known(digest) {
            let exists = match self.blobs.blob_path(digest) {
                Ok(path) => tokio::fs::try_exists(&path).await.unwrap_or(false),
                Err(_) => false,
            };
            if let (true, Ok(path)) = (exists, self.blobs.blob_path(digest)) {
                self.access.touch_stored(digest, size, &path);
            }
        }
        self.request_maintenance_if_over_capacity();
    }

    /// REQ-0087: 参照を辿るために読み込むマニフェストの最大の大きさを差し替える
    /// （組み立て時の設定の反映に使う）。
    pub fn set_max_manifest_bytes(&mut self, max_bytes: u64) {
        self.max_manifest_bytes = max_bytes;
    }

    /// REQ-0027: 上限を差し替える（組み立て時の設定の反映に使う）。
    pub fn set_capacity_bytes(&mut self, capacity_bytes: u64) {
        self.capacity_bytes = capacity_bytes;
    }

    /// 保存済みデータの合計サイズが上限を超えた時に完了する。バックグラウンドの
    /// 維持管理が、定期の起動に加えて待つ（超過を放置しないため）。
    pub async fn wait_for_maintenance_request(&self) {
        self.maintenance_requested.notified().await;
    }

    /// 索引に記録されている保存済みデータの合計サイズ（バイト）。
    pub fn stored_bytes(&self) -> u64 {
        self.access.total_size()
    }

    /// 永続化されていないアクセス記録があるか。
    pub fn has_unflushed_access(&self) -> bool {
        self.access.has_unflushed_changes()
    }

    /// 主記憶上のアクセス記録を永続化する（まとめて 1 回の書き込み）。
    /// redb の書き込みは fsync を伴いスレッドを塞ぐため、専用のスレッドで行う。
    pub async fn flush_access(&self) -> Result<(), BlobFetchError> {
        self.note_alive();
        let access = Arc::clone(&self.access);
        tokio::task::spawn_blocking(move || access.flush())
            .await
            .map_err(|err| BlobFetchError::Io(std::io::Error::other(err)))?
            .map_err(redb_to_blob_error)
    }

    /// 通常の停止の前の書き出し。動いていた時刻も書き出す（REQ-0094）。
    pub async fn flush_for_shutdown(&self) -> Result<(), BlobFetchError> {
        self.note_alive();
        self.access.require_alive_write();
        self.flush_access().await
    }

    /// 維持管理のうち短い周期で行うもの（REQ-0074）。起動後の最初の呼び出しでは、
    /// 先に索引を実体から再構成する。容量を超えていれば退避し、アクセス記録を
    /// 永続化する。
    pub async fn run_maintenance_once(&self) -> Result<MaintenanceReport, BlobFetchError> {
        self.reconciled
            .get_or_try_init(|| async { self.reconcile().await })
            .await?;
        let evicted = self.evict_once().await?;
        self.flush_access().await?;
        Ok(MaintenanceReport {
            evicted,
            ..Default::default()
        })
    }

    /// 維持管理のうち長い周期で行うもの（REQ-0074 / REQ-0081）。blob の退避とは
    /// 別の周期で、次を行う。
    /// - タグから外れたマニフェストと、それが参照していたものの回収（REQ-0025）
    /// - 取得途中の残骸（古い一時ファイル）の削除
    /// - 長く参照されないタグの記録の削除（REQ-0094）
    /// - 保存内容が残っていないタグの再検証状態・ルーティングメモの削除（REQ-0082）
    /// - 索引ファイルの最適化
    ///
    /// 保存内容の抜き取り検査（REQ-0077）は、読む量が大きく他の手順を長く止める
    /// ため、ここでは行わない（[`Layout::verify_integrity_once`] を別のタスクが呼ぶ）。
    pub async fn run_housekeeping_once(&self) -> Result<MaintenanceReport, BlobFetchError> {
        // 4 つの作業は互いに従属しない。回収が失敗し続けても、残骸の削除・記録の整理・
        // 索引の最適化は行う（失敗は最後に返す）。
        let collected = self.collect_pending_garbage().await;
        let temp_files_removed = self.remove_old_temp_files(STALE_TEMP_FILE_AGE).await;
        // 最適化の失敗は、回収・残骸の削除の結果を失わせない（ログに残して続ける）。
        let access = Arc::clone(&self.access);
        // タグの記録の期限切れ（REQ-0094）。整理より前に行う。
        let expired_tags = self.expire_tags().await;
        if expired_tags > 0 {
            tracing::info!(expired_tags, "長く参照されないタグの記録を外しました");
        }
        // 記録の整理（REQ-0082）は索引の最適化より前に行う（減らした分を詰められる）。
        let pruned = self.prune_records().await;
        if pruned.tag_states > 0 || pruned.routes > 0 {
            // 後続の `?` で Err を返しても、整理した件数を失わないよう先に残す。
            tracing::info!(
                tag_states = pruned.tag_states,
                routes = pruned.routes,
                "保存内容が残っていない記録を整理しました"
            );
        }
        let compacted = match tokio::task::spawn_blocking(move || access.compact()).await {
            Ok(Ok(compacted)) => compacted,
            Ok(Err(err)) => {
                tracing::warn!(%err, "索引ファイルの最適化に失敗しました");
                false
            }
            Err(err) => {
                tracing::warn!(%err, "索引ファイルの最適化のタスクが異常終了しました");
                false
            }
        };
        Ok(MaintenanceReport {
            collected: collected?,
            temp_files_removed: temp_files_removed?,
            index_compacted: compacted,
            pruned_tag_states: pruned.tag_states,
            pruned_routes: pruned.routes,
            expired_tags,
            ..Default::default()
        })
    }

    /// 回収待ち（[`Layout::put_tag_unless`] / [`Layout::remove_tag`] が積んだ、
    /// タグから外れたマニフェスト）を回収する。回収したダイジェストを返す。
    ///
    /// 回収の判定はタグ索引の更新と直列にする（`tag_write_lock`）。回収の最中に
    /// 別のタグが、回収対象の共有レイヤーを指すマニフェストへ更新されると、
    /// そのレイヤーを消してしまうため。失敗した分は回収待ちへ戻す。
    pub async fn collect_pending_garbage(&self) -> Result<Vec<String>, BlobFetchError> {
        if self.lock_pending().is_empty() {
            return Ok(Vec::new());
        }
        let Some(_permit) = self.collection_permit().await? else {
            return Ok(Vec::new());
        };
        let pending: Vec<String> = std::mem::take(&mut *self.lock_pending());
        let _guard = self.tag_write_lock.lock().await;
        // 排他の間はタグの集合が変わらないため、現行の集合は 1 回だけ求める。
        let live = match self.compute_live_set().await {
            Ok(live) => live,
            Err(err) => {
                self.lock_pending().extend(pending);
                return Err(err);
            }
        };
        // 現役のタグが指すマニフェスト（またはその子）を辿れないと、その先の
        // config・layers は live に入らず、別のタグと共有していても未参照に見える。
        // 「辿れない」と「参照されていない」は別なので、この回は何も消さずに先送りする。
        if !live.unreadable.is_empty() {
            tracing::warn!(
                unreadable = ?live.unreadable,
                "タグが指すマニフェストを読めないため、今回の回収は見送ります"
            );
            self.lock_pending().extend(pending);
            return Ok(Vec::new());
        }
        let mut collected = Vec::new();
        let mut remaining = pending.into_iter();
        while let Some(released) = remaining.next() {
            match self.collect_released(&released, &live).await {
                Ok(removed) => collected.extend(removed),
                Err(err) => {
                    let mut pending = self.lock_pending();
                    pending.push(released);
                    pending.extend(remaining);
                    return Err(err);
                }
            }
        }
        Ok(collected)
    }

    fn lock_pending(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
        self.pending_released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn defer_collection(&self, released: String) {
        self.lock_pending().push(released);
        self.gc_requested.notify_one();
    }

    /// タグから外れた内容の回収待ちができた時に完了する。
    pub async fn wait_for_gc_request(&self) {
        self.gc_requested.notified().await;
    }

    /// `blobs/sha256/` と `blobs/sha512/` に残った一時ファイルのうち、`min_age` より古いものを
    /// 削除する。取得中のもの（このプロセスが所有しているもの）には、古くても触れない。
    ///
    /// 更新時刻だけでは取得中かを判断できない。書き込みは緩衝（64 KiB）にまとめるため、
    /// 上流が読み取りの期限（REQ-0090）より短い間隔で少しずつ送り続けると、`min_age` を
    /// 超えてもファイルが更新されない。消すと、取得の確定（rename）が失敗する。
    async fn remove_old_temp_files(
        &self,
        min_age: std::time::Duration,
    ) -> Result<usize, BlobFetchError> {
        let mut removed = 0;
        for algorithm in BLOB_ALGORITHMS {
            let blobs_dir = self.root.join("blobs").join(algorithm);
            let mut entries = match tokio::fs::read_dir(&blobs_dir).await {
                Ok(entries) => entries,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(BlobFetchError::Io(err)),
            };
            while let Some(entry) = entries.next_entry().await.map_err(BlobFetchError::Io)? {
                if !entry.file_name().to_string_lossy().contains(".tmp.")
                    || crate::cache::is_active_temp_file(&entry.file_name())
                {
                    continue;
                }
                let Ok(meta) = entry.metadata().await else {
                    continue;
                };
                let age = meta
                    .modified()
                    .ok()
                    .and_then(|modified| modified.elapsed().ok())
                    .unwrap_or_default();
                if age >= min_age && tokio::fs::remove_file(entry.path()).await.is_ok() {
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    /// 取得途中の残骸（古い一時ファイル）だけを削除する。長い周期の維持管理
    /// （[`Layout::run_housekeeping_once`]）とは別に、1 時間ごとに呼ばれる（REQ-0074）。
    /// 削除した件数を返す。
    pub async fn sweep_temp_files_once(&self) -> Result<usize, BlobFetchError> {
        self.remove_old_temp_files(STALE_TEMP_FILE_AGE).await
    }

    /// 索引と `blobs/<algorithm>/`（sha256 と sha512）の実体の食い違いを直す。索引が空のまま運用して
    /// きた保存領域（実体だけがある）や、手作業で消された実体に備える。
    /// 実体だけがあるものは最も古い参照として登録する。
    async fn reconcile(&self) -> Result<(), BlobFetchError> {
        let mut on_disk = Vec::new();
        for algorithm in BLOB_ALGORITHMS {
            let blobs_dir = self.root.join("blobs").join(algorithm);
            match tokio::fs::read_dir(&blobs_dir).await {
                Ok(mut entries) => {
                    while let Some(entry) =
                        entries.next_entry().await.map_err(BlobFetchError::Io)?
                    {
                        let digest = format!("{algorithm}:{}", entry.file_name().to_string_lossy());
                        if !crate::names::is_valid_digest(&digest) {
                            continue;
                        }
                        // 読み出しの間に消えたものは数えない。
                        if let Ok(meta) = entry.metadata().await {
                            on_disk.push((digest, meta.len()));
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(BlobFetchError::Io(err)),
            }
        }

        // 実体の無い記録を消す。一覧の取得後に保存されたものを誤って消さない
        // よう、消す直前にもう一度実体を確かめる。
        let present: HashSet<&str> = on_disk.iter().map(|(digest, _)| digest.as_str()).collect();
        for record in self.access.snapshot() {
            if present.contains(record.digest.as_str()) {
                continue;
            }
            let exists = match self.blobs.blob_path(&record.digest) {
                Ok(path) => tokio::fs::try_exists(&path).await.unwrap_or(true),
                Err(_) => false,
            };
            if !exists {
                self.access.remove(&record.digest);
            }
        }
        for (digest, size) in &on_disk {
            // 一覧を作った後に消えたものは、記録に残さない。
            if self.access.register_untracked(digest, *size) {
                if let Ok(path) = self.blobs.blob_path(digest) {
                    self.access.forget_if_absent(digest, &path);
                }
            }
        }
        Ok(())
    }

    /// REQ-0023: 保存済みデータの合計サイズが上限を超えている時、最終参照時刻が
    /// 古い blob から順に削除する。削除したダイジェストを返す。
    ///
    /// 上限ちょうどまでではなく、上限の [`LOW_WATERMARK_PERCENT`] パーセントまで
    /// 下げる。上限すれすれで 1 件ずつ退避すると、取得のたびに退避が走るため。
    ///
    /// 次のものは削除しない。
    /// - 最も新しく参照された 1 件。単体で上限を超える blob しか無い場合に、
    ///   それ自身を消して空にしてしまわないため（CodeRabbit レビュー指摘）。
    ///   容量を満たせない場合は超過を許容する。配信の直前に消えた blob は
    ///   取得し直される（REQ-0028）ので、配信中の読み手を守る規則ではない。
    /// - タグから辿れるマニフェスト。stale 応答（REQ-0110）とタグ拒否の導出
    ///   （REQ-0104 / 0071）が保存済みの内容を読むため。どのタグからも辿れ
    ///   ないマニフェストは、他の blob と同じ扱いで退避する。
    ///
    /// タグ索引の更新と直列にする（`tag_write_lock`）。辿れるかどうかを調べて
    /// から消すまでの間に、タグがそのマニフェストを指すようになると、タグが
    /// 指す内容を消してしまうため。
    pub async fn evict_once(&self) -> Result<Vec<String>, BlobFetchError> {
        let mut remaining = self.access.total_size();
        if remaining <= self.capacity_bytes {
            return Ok(Vec::new());
        }
        let target = u64::try_from(
            u128::from(self.capacity_bytes) * u128::from(LOW_WATERMARK_PERCENT) / 100,
        )
        .unwrap_or(u64::MAX);

        let _guard = self.tag_write_lock.lock().await;
        let live = self.compute_protected_set().await?;
        let records = self.access.snapshot();
        let newest = records.last().map(|record| record.digest.clone());
        let mut evicted = Vec::new();
        let mut first_error = None;
        for record in records {
            if remaining <= target {
                break;
            }
            if newest.as_deref() == Some(record.digest.as_str())
                || live.manifests.contains(&record.digest)
            {
                continue;
            }
            // 候補を選んでから消すまでの間に参照されたものは残す。
            let Some(taken) = self.access.take_if_unchanged(&record.digest, record.seq) else {
                continue;
            };
            let removed = match self.unlink_blob(&record.digest).await {
                Ok(removed) => removed,
                Err(err) => {
                    // 消せなかった実体を、索引の外に置き去りにしない。元の連番のまま
                    // 戻すので、失敗が続いても参照の順序は失われない。ここで止まると
                    // 次の実行も同じ候補で失敗し、他に消せるものがあっても容量を
                    // 下げられないため、次の候補へ進む。
                    self.access.restore(&record.digest, taken);
                    first_error.get_or_insert(err);
                    continue;
                }
            };
            remaining = remaining.saturating_sub(record.size);
            // 実体が既に無かった記録は、索引から外しただけで退避ではない。
            if removed {
                evicted.push(record.digest);
            }
        }
        // 何も退避できず、削除の失敗があった時だけ失敗として返す（進んだ分は有効）。
        match first_error {
            Some(err) if evicted.is_empty() => Err(err),
            Some(err) => {
                tracing::warn!(%err, "一部の blob を退避できませんでした");
                Ok(evicted)
            }
            None => Ok(evicted),
        }
    }

    /// 記録と実体を削除する。何かを削除したかを返す（元から無ければ `false`）。
    async fn remove_blob(&self, digest: &str) -> Result<bool, BlobFetchError> {
        let tracked = self.access.remove(digest);
        Ok(self.unlink_blob(digest).await? || tracked)
    }

    /// 実体を削除する。実体があって削除したら `true`。
    async fn unlink_blob(&self, digest: &str) -> Result<bool, BlobFetchError> {
        let path = self.blobs.blob_path(digest)?;
        let removed = match tokio::fs::remove_file(&path).await {
            Ok(()) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => return Err(BlobFetchError::Io(err)),
        };
        self.access.forget_if_absent(digest, &path);
        Ok(removed)
    }

    /// `upstream_id` のタグ情報ディレクトリを用意し、このディレクトリ単体が
    /// 有効な OCI Image Layout になるようにする（REQ-0020 / REQ-0022）。
    fn ensure_upstream_layout(&self, upstream_id: &str) -> std::io::Result<PathBuf> {
        let dir = self.root.join("upstreams").join(upstream_id);
        std::fs::create_dir_all(&dir)?;

        let layout_marker = dir.join("oci-layout");
        if !layout_marker.exists() {
            std::fs::write(
                &layout_marker,
                format!(r#"{{"imageLayoutVersion":"{IMAGE_LAYOUT_VERSION}"}}"#),
            )?;
        }

        let blobs_link = dir.join("blobs");
        if !blobs_link.exists() {
            // 相対シンボリックリンクで共有の blobs/ を参照する。実体を
            // 複製すると REQ-0021 の重複排除が崩れるため
            std::os::unix::fs::symlink("../../blobs", &blobs_link)?;
        }

        Ok(dir)
    }

    fn tag_index(&self, upstream_id: &str) -> Result<TagIndex, BlobFetchError> {
        let dir = self
            .ensure_upstream_layout(upstream_id)
            .map_err(BlobFetchError::Io)?;
        Ok(TagIndex::new(dir).with_read_fault(self.read_fault.clone()))
    }

    pub async fn get_tag(
        &self,
        upstream_id: &str,
        repository: &str,
        tag: &str,
    ) -> Result<Option<String>, BlobFetchError> {
        self.tag_index(upstream_id)?
            .get(repository, tag)
            .await
            .map_err(BlobFetchError::Io)
    }

    /// タグを記録する。既存の記録を別のダイジェストへ置き換えた場合は、
    /// 参照されなくなった blob を回収の対象に加える（REQ-0025。回収自体は
    /// 応答の経路から外し、維持管理が行う）。
    pub async fn put_tag(
        &self,
        upstream_id: &str,
        repository: &str,
        tag: &str,
        digest: &str,
    ) -> Result<(), BlobFetchError> {
        self.put_tag_unless(upstream_id, repository, tag, digest, || false)
            .await
            .map(|_| ())
    }

    /// タグ索引の更新を、他のタグ索引の更新・タグの拒否の登録（[`Layout::lock_tags`]）
    /// と直列にしたうえで、`denied()` が真なら記録せず `Ok(false)` を返す。
    ///
    /// 取得している間にそのタグが拒否された要求が、拒否の登録の後でタグ索引を新しい
    /// 内容へ更新してしまうと、拒否の登録が導出したダイジェストに、その新しい内容が
    /// 含まれない。判定と記録を同じ排他の中で行い、登録の前なら登録が新しい内容を
    /// 読み、後なら記録しないことで、どちらの順でも取りこぼさない（REQ-0104）。
    pub async fn put_tag_unless(
        &self,
        upstream_id: &str,
        repository: &str,
        tag: &str,
        digest: &str,
        denied: impl FnOnce() -> bool,
    ) -> Result<bool, BlobFetchError> {
        let _guard = self.tag_write_lock.lock().await;
        if denied() {
            return Ok(false);
        }
        let index = self.tag_index(upstream_id)?;
        let previous = index
            .put(repository, tag, digest)
            .await
            .map_err(BlobFetchError::Io)?;
        if let Some(previous) = previous {
            self.defer_collection(previous);
        }
        // REQ-0094: 要求のたびにここを通る。排他の中で記録するので、期限切れの判定と
        // 競合しない。
        self.record_tag_use(upstream_id, repository, tag);
        Ok(true)
    }

    /// タグ索引の更新と直列にするための排他。タグの拒否の登録は、これを持った
    /// まま「タグが指す内容を読む → 拒否を確定する」を行う（[`Layout::put_tag_unless`]）。
    pub async fn lock_tags(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.tag_write_lock.lock().await
    }

    pub async fn remove_tag(
        &self,
        upstream_id: &str,
        repository: &str,
        tag: &str,
    ) -> Result<(), BlobFetchError> {
        let _guard = self.tag_write_lock.lock().await;
        let index = self.tag_index(upstream_id)?;
        let removed = index
            .remove(repository, tag)
            .await
            .map_err(BlobFetchError::Io)?;
        if let Some(removed) = removed {
            self.defer_collection(removed);
        }
        Ok(())
    }

    /// REQ-0025: タグから外れた（置換・削除された）マニフェスト `released` と、
    /// それが参照していたもののうち、どのタグからも辿れなくなったものを削除する。
    ///
    /// 保存領域の全体を走査しない。`blobs/` のうち、ダイジェストを指定して
    /// 取得されただけでタグに載らないもの（未参照に見える）は対象外で、退避
    /// （REQ-0023）に任せる。回収の対象を「いま外れたものが参照していた範囲」に
    /// 限るのはそのため。置き換えられたマニフェストの実体が読めない（既に退避
    /// された・壊れている）場合は、そのマニフェスト自身だけが対象になり、
    /// config・layers は残る（誤って消さない側に倒し、退避に任せる）。
    async fn collect_released(
        &self,
        released: &str,
        live: &LiveSet,
    ) -> Result<Vec<String>, BlobFetchError> {
        let candidates = self.walk(vec![released.to_string()]).await;
        let mut removed = Vec::new();
        // 葉（config・layers）を先に、マニフェストを後に消す。途中で失敗して
        // 再試行する時に、マニフェストが残っていれば参照先をもう一度辿れる。
        for digest in candidates.blobs.iter().chain(candidates.manifests.iter()) {
            if !live.contains(digest) && self.remove_blob(digest).await? {
                removed.push(digest.clone());
            }
        }
        Ok(removed)
    }

    /// REQ-0025: どのタグ（どの上流も含む）からも辿れなくなった blob を
    /// 削除する。戻り値は削除したダイジェストの一覧。
    pub async fn collect_garbage(&self) -> Result<Vec<String>, BlobFetchError> {
        let mut removed = Vec::new();
        let Some(_permit) = self.collection_permit().await? else {
            return Ok(removed);
        };
        let live = self.compute_live_set().await?;
        if !live.unreadable.is_empty() {
            tracing::warn!(
                unreadable = ?live.unreadable,
                "タグが指すマニフェストを読めないため、今回の回収は見送ります"
            );
            return Ok(removed);
        }

        for algorithm in BLOB_ALGORITHMS {
            let blobs_dir = self.root.join("blobs").join(algorithm);
            let mut entries = match tokio::fs::read_dir(&blobs_dir).await {
                Ok(entries) => entries,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(BlobFetchError::Io(err)),
            };
            while let Some(entry) = entries.next_entry().await.map_err(BlobFetchError::Io)? {
                let hex = entry.file_name().to_string_lossy().into_owned();
                let digest = format!("{algorithm}:{hex}");
                // 取得途中の一時ファイル（`<hex>.tmp.<pid>.<n>`）など、blob の
                // 名前として正しくないものは回収の対象ではない。取得中のものを
                // 消すと取得が壊れ、残骸の掃除は `remove_stale_temp_files` が担う。
                if !crate::names::is_valid_digest(&digest) {
                    continue;
                }
                if !live.contains(&digest) {
                    self.remove_blob(&digest).await?;
                    removed.push(digest);
                }
            }
        }
        Ok(removed)
    }

    /// `upstreams/` 配下に実在する上流 ID の一覧（ディレクトリ名）。
    /// `compute_live_set`・`catalog`・`recorded_roots` が、記録済みのタグを
    /// 上流ごとに読むために使う。
    async fn list_upstream_ids(&self) -> Result<Vec<String>, BlobFetchError> {
        let upstreams_dir = self.root.join("upstreams");
        if let Some(err) = self
            .list_fault
            .as_ref()
            .and_then(|fault| fault(&upstreams_dir))
        {
            return Err(BlobFetchError::Io(err));
        }
        let mut upstream_ids = Vec::new();
        match tokio::fs::read_dir(&upstreams_dir).await {
            Ok(mut entries) => {
                while let Some(entry) = entries.next_entry().await.map_err(BlobFetchError::Io)? {
                    if entry
                        .file_type()
                        .await
                        .map_err(BlobFetchError::Io)?
                        .is_dir()
                    {
                        upstream_ids.push(entry.file_name().to_string_lossy().into_owned());
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(BlobFetchError::Io(err)),
        }
        Ok(upstream_ids)
    }

    /// 期限切れの記録を確かめる対象の上流。ディレクトリがある上流と、記録の印が
    /// ある上流（ディレクトリごと失われた記録を、空としない）。
    async fn list_record_upstream_ids(&self) -> Result<Vec<String>, BlobFetchError> {
        let mut upstream_ids = self.list_upstream_ids().await?;
        for marked in self.access.expired_marks() {
            if !upstream_ids.contains(&marked) {
                upstream_ids.push(marked);
            }
        }
        Ok(upstream_ids)
    }

    /// 保存済みのリポジトリ参照とタグの一覧（REQ-0040）。各項目は取得元の
    /// 上流（REQ-0041）を伴う。
    pub async fn catalog(&self) -> Result<Vec<CatalogEntry>, BlobFetchError> {
        let mut entries = Vec::new();
        for upstream_id in self.list_upstream_ids().await? {
            entries.extend(self.upstream_catalog(&upstream_id).await?);
        }
        Ok(entries)
    }

    /// 1 つの上流のタグ索引の内容。
    async fn upstream_catalog(
        &self,
        upstream_id: &str,
    ) -> Result<Vec<CatalogEntry>, BlobFetchError> {
        Ok(self
            .tag_index(upstream_id)?
            .list()
            .await
            .map_err(BlobFetchError::Io)?
            .into_iter()
            .map(|(repository, tag, digest)| CatalogEntry {
                upstream_id: upstream_id.to_string(),
                repository,
                tag,
                digest,
            })
            .collect())
    }

    /// `repositories` の `tag` が指すマニフェストを、どの上流に記録されたものも
    /// 合わせて返す（REQ-0104 / REQ-0071）。タグ索引に加えて、タグの再検証状態が
    /// 指す内容も返す（解決した内容が別の拒否で止まっていると、索引は古いままに
    /// なる）。読めなかった索引があっても、読めた分は返す。3 つ目は、キャッシュに
    /// あるか（索引に記録があるか、再検証状態の指す内容が保存されている）。
    ///
    /// 呼び出し側が [`Layout::lock_tags`] の排他を持っていること。
    pub async fn tag_roots_locked(
        &self,
        repositories: &[&str],
        tag: &str,
    ) -> (Vec<TagRoot>, Vec<UnreadableRecord>, bool) {
        let mut roots = Vec::new();
        let mut unreadable = Vec::new();
        let upstream_ids = self.list_upstream_ids().await.unwrap_or_else(|error| {
            unreadable.push(UnreadableRecord {
                upstream: None,
                error,
                incomplete: false,
            });
            Vec::new()
        });
        for upstream_id in upstream_ids {
            for repository in repositories {
                let found = match self.tag_index(&upstream_id) {
                    Ok(index) => index.get(repository, tag).await.map_err(BlobFetchError::Io),
                    Err(error) => Err(error),
                };
                match found {
                    Ok(Some(digest)) => roots.push(TagRoot {
                        upstream: upstream_id.clone(),
                        label: format!("{repository}:{tag}"),
                        digest,
                        indexed: true,
                        recorded_blobs: Vec::new(),
                    }),
                    Ok(None) => {}
                    Err(error) => {
                        unreadable.push(UnreadableRecord {
                            upstream: Some(upstream_id.clone()),
                            error,
                            incomplete: false,
                        });
                        break;
                    }
                }
            }
        }
        let mut expired = Vec::new();
        // 2 回目の取得も、失敗を「記録が無い」とは扱わない。
        let upstream_ids = self
            .list_record_upstream_ids()
            .await
            .unwrap_or_else(|error| {
                unreadable.push(UnreadableRecord {
                    upstream: None,
                    error,
                    incomplete: false,
                });
                Vec::new()
            });
        for upstream_id in upstream_ids {
            match self.expired_roots(&upstream_id).await {
                Ok((found, incomplete)) => {
                    expired.extend(
                        found
                            .into_iter()
                            .filter(|(repository, root)| {
                                repositories.contains(&repository.as_str())
                                    && root.label == format!("{repository}:{tag}")
                            })
                            .map(|(_, root)| root),
                    );
                    if incomplete {
                        unreadable.push(UnreadableRecord::incomplete(upstream_id));
                    }
                }
                Err(error) => unreadable.push(UnreadableRecord {
                    upstream: Some(upstream_id),
                    error,
                    incomplete: false,
                }),
            }
        }
        let revalidated = self.revalidated_tag_roots(repositories, tag);
        // 期限切れの記録は、保存されなくなった分を定期メンテナンスで落とす。
        let cached = !roots.is_empty()
            || expired
                .iter()
                .any(|root| self.is_held_content(&root.digest))
            || expired
                .iter()
                .flat_map(|root| &root.recorded_blobs)
                .any(|digest| self.is_held_content(digest))
            || revalidated
                .iter()
                .any(|root| self.is_held_content(&root.digest));
        roots.extend(expired);
        roots.extend(revalidated);
        (roots, unreadable, cached)
    }

    /// `repositories` の `tag` の再検証状態（全上流）が指すマニフェスト。主記憶
    /// だけを読む。
    pub fn revalidated_tag_roots(&self, repositories: &[&str], tag: &str) -> Vec<TagRoot> {
        let Some(records) = &self.tag_state_records else {
            return Vec::new();
        };
        records
            .tag_states()
            .into_iter()
            .filter(|state| state.tag == tag && repositories.contains(&state.repository.as_str()))
            .map(|state| TagRoot {
                upstream: state.upstream,
                label: format!("{}:{}", state.repository, state.tag),
                digest: state.digest,
                indexed: false,
                recorded_blobs: Vec::new(),
            })
            .collect()
    }

    /// `repositories` の記録済みのタグが指すマニフェスト（REQ-0093）と、読めなかった
    /// 記録。[`Layout::recorded_roots`] と同じく、読める分は返す。
    pub async fn repository_roots(
        &self,
        repositories: &[&str],
    ) -> (Vec<TagRoot>, Vec<UnreadableRecord>) {
        let (roots, unreadable) = self.recorded_roots().await;
        let roots = roots
            .into_iter()
            .filter(|(repository, _)| repositories.contains(&repository.as_str()))
            .map(|(_, root)| root)
            .collect();
        (roots, unreadable)
    }

    /// 記録済みの全タグが指すマニフェストを、リポジトリ参照と組で返す。全上流の
    /// タグ索引と、タグの再検証状態の両方を見る（応答の途中で打ち切られた取得は、
    /// 再検証状態にだけ残ることがある）。
    ///
    /// 拒否の導出に使うので、一部を読めなくても全体を失敗にせず、読めた分と
    /// 読めなかった記録を返す（1 つの上流の索引が壊れているだけで、他の上流の
    /// 内容まで拒否から漏れないようにする）。再検証状態は、上流の一覧を読めなくても
    /// 含める。削除の判断に使う [`Layout::catalog`] と `compute_live_set` は、部分的な
    /// 結果を根拠に消さないよう、読めなければ誤りにする。
    ///
    /// タグ索引の排他は、一覧を読む間だけ持つ。判定を終えて書き込み中の記録を
    /// 読み落とさないためで、マニフェストの内容は排他の外で読む。
    pub async fn recorded_roots(&self) -> (Vec<(String, TagRoot)>, Vec<UnreadableRecord>) {
        let mut roots = Vec::new();
        let mut unreadable = Vec::new();
        {
            let _guard = self.tag_write_lock.lock().await;
            let upstream_ids = self
                .list_record_upstream_ids()
                .await
                .unwrap_or_else(|error| {
                    unreadable.push(UnreadableRecord {
                        upstream: None,
                        error,
                        incomplete: false,
                    });
                    Vec::new()
                });
            for upstream_id in upstream_ids {
                match self.expired_roots(&upstream_id).await {
                    Ok((expired, incomplete)) => {
                        roots.extend(expired);
                        if incomplete {
                            unreadable.push(UnreadableRecord::incomplete(upstream_id.clone()));
                        }
                    }
                    Err(error) => unreadable.push(UnreadableRecord {
                        upstream: Some(upstream_id.clone()),
                        error,
                        incomplete: false,
                    }),
                }
                let entries = match self.upstream_catalog(&upstream_id).await {
                    Ok(entries) => entries,
                    Err(error) => {
                        unreadable.push(UnreadableRecord {
                            upstream: Some(upstream_id),
                            error,
                            incomplete: false,
                        });
                        continue;
                    }
                };
                for entry in entries {
                    let root = TagRoot {
                        upstream: entry.upstream_id,
                        label: format!("{}:{}", entry.repository, entry.tag),
                        digest: entry.digest,
                        indexed: true,
                        recorded_blobs: Vec::new(),
                    };
                    roots.push((entry.repository, root));
                }
            }
        }
        if let Some(records) = &self.tag_state_records {
            for state in records.tag_states() {
                let root = TagRoot {
                    upstream: state.upstream,
                    label: format!("{}:{}", state.repository, state.tag),
                    digest: state.digest,
                    indexed: false,
                    recorded_blobs: Vec::new(),
                };
                roots.push((state.repository, root));
            }
        }
        (roots, unreadable)
    }

    /// `roots` から辿れる内容と、内容を読めず先を辿れなかったタグの一覧。読めない
    /// ものがあっても、辿れた分は返す（根のダイジェストは読めなくても含む）。
    ///
    /// 子の保存が無いのは普通（選ばれたプラットフォームの分だけ保存される）。
    /// 根の保存が無いのは、タグ索引に載っているものだけを読めないものとする。
    /// 再検証状態にだけ残る内容は、退避されていることがある。
    pub async fn walk_contents(&self, roots: Vec<TagRoot>) -> (TagContents, Vec<String>) {
        let walked = self.walk_detail(roots).await;
        (walked.contents, walked.unreadable)
    }

    /// [`Layout::walk_contents`] に加えて、保存されていないために先を辿れなかった
    /// マニフェストと、その取得元を返す（REQ-0099 / REQ-0102）。
    pub async fn walk_detail(&self, roots: Vec<TagRoot>) -> Walk {
        let mut manifests = std::collections::BTreeSet::new();
        let mut blobs = std::collections::BTreeSet::new();
        let mut unreadable = std::collections::BTreeSet::new();
        let mut walked = Walk::default();
        let mut queue = Vec::new();
        // 根のダイジェスト → (タグの表示名, タグ索引に載っているか)
        let mut direct: std::collections::HashMap<String, (String, bool)> = Default::default();
        // ダイジェスト → そこへ辿り着く全ての根の取得元
        let mut sources: std::collections::HashMap<
            String,
            std::collections::BTreeSet<ManifestSource>,
        > = Default::default();
        for root in roots {
            if root.digest.is_empty() {
                blobs.extend(root.recorded_blobs);
                continue;
            }
            sources
                .entry(root.digest.clone())
                .or_default()
                .extend(ManifestSource::of(&root));
            let known = direct
                .entry(root.digest.clone())
                .or_insert((root.label, false));
            known.1 |= root.indexed;
            if manifests.insert(root.digest.clone()) {
                queue.push((root.digest.clone(), root.digest));
            }
        }
        // ダイジェスト → 子。読むのは 1 回だけで、取得元が増えた時は子へ伝え直す。
        let mut children: std::collections::HashMap<String, Vec<String>> = Default::default();
        let mut missing: Vec<(String, u8)> = Vec::new();
        let mut retryable = Vec::new();
        while let Some((digest, root)) = queue.pop() {
            if !children.contains_key(&digest) {
                let referenced = self.referenced_digests(&digest, true).await;
                let (label, _) = &direct[&root];
                let is_root = direct.contains_key(&digest);
                let indexed = direct.get(&digest).is_some_and(|known| known.1);
                let missing_indexed_root = referenced.missing && indexed;
                if referenced.unreadable || missing_indexed_root {
                    unreadable.insert(label.clone());
                }
                if referenced.missing {
                    let class = match (missing_indexed_root, is_root) {
                        (true, _) => 0,
                        (false, true) => 1,
                        (false, false) => 2,
                    };
                    missing.push((digest.clone(), class));
                }
                if referenced.unreadable {
                    walked.unusable.insert(digest.clone());
                }
                if referenced.retryable {
                    retryable.push(digest.clone());
                }
                if !referenced.leaves.is_empty() {
                    walked
                        .leaves
                        .insert(digest.clone(), referenced.leaves.clone());
                }
                blobs.extend(referenced.leaves);
                children.insert(digest.clone(), referenced.children);
            }
            let inherited = sources.get(&digest).cloned().unwrap_or_default();
            for child in &children[&digest] {
                let known = sources.entry(child.clone()).or_default();
                let before = known.len();
                known.extend(inherited.iter().cloned());
                let grown = known.len() > before;
                if manifests.insert(child.clone()) || grown {
                    queue.push((child.clone(), root.clone()));
                }
            }
        }
        walked.reached = manifests
            .iter()
            .map(|digest| {
                let found = sources.get(digest).cloned().unwrap_or_default();
                (digest.clone(), found.into_iter().collect())
            })
            .collect();
        for (digest, class) in missing {
            let target = match class {
                0 => &mut walked.missing_roots,
                1 => &mut walked.missing_revalidated,
                _ => &mut walked.missing_children,
            };
            let found = sources.get(&digest).cloned().unwrap_or_default();
            target.insert(digest, found.into_iter().collect());
        }
        for digest in retryable {
            let found = sources.get(&digest).cloned().unwrap_or_default();
            walked
                .unreadable_files
                .insert(digest, found.into_iter().collect());
        }
        // マニフェストと config・layers が同じダイジェストになることは
        // ないが、万一重なっても、止める範囲を広げないよう前者を優先する。
        blobs.retain(|digest| !manifests.contains(digest));
        walked.contents = TagContents {
            manifests: manifests.into_iter().collect(),
            blobs: blobs.into_iter().collect(),
        };
        walked.unreadable = unreadable.into_iter().collect();
        walked
    }

    /// REQ-0088: この要求より前に保存された内容を、マニフェストとして記録する。
    ///
    /// それまでは、マニフェストとして保存した記録を持たなかった。タグ索引と
    /// タグの再検証状態が指すダイジェストと、そこから Image Index の子として
    /// 辿れるダイジェストのうち、記録が無く、実体があり、大きさが上限以下で、
    /// マニフェストの形をしているものを記録する。記録済みのものは読まない。
    /// 大きさを確かめてから読むので、巨大な実体を主記憶に載せない。
    /// 記録した件数を返す。起動時（配信を始める前）に呼ぶ。
    ///
    /// 索引を作り直した後（REQ-0105）は、記録のあるマニフェストの子も辿り、記録済みの
    /// タグの再検証状態を期限切れとして戻す。全てのタグ索引と、辿る先の内容を読めた
    /// 時に、記録が揃ったことにして回収を再開する。揃うまでは修復の巡回のたびに呼ぶ。
    pub async fn backfill_manifest_records(&self) -> Result<usize, BlobFetchError> {
        let pending = self.access.records_pending();
        let mut complete = true;
        let mut roots = Vec::new();
        let mut tagged = HashSet::new();
        // 1 つの上流の索引が読めなくても、他の上流の分は記録する。
        for upstream_id in self.list_upstream_ids().await? {
            match self.upstream_catalog(&upstream_id).await {
                Ok(entries) => {
                    self.clear_index_report(&upstream_id, "backfill");
                    for entry in entries {
                        if pending {
                            tagged.insert(entry.digest.clone());
                            if let Some(records) = &self.tag_state_records {
                                records.restore_expired_tag_state(&TagStateKey {
                                    upstream: entry.upstream_id,
                                    repository: entry.repository,
                                    tag: entry.tag,
                                    digest: entry.digest.clone(),
                                });
                            }
                        }
                        roots.push(entry.digest);
                    }
                }
                Err(err) => {
                    complete = false;
                    if self.first_index_report(&upstream_id, "backfill") {
                        tracing::warn!(
                            upstream = %upstream_id,
                            %err,
                            "タグの記録を読めないため、この上流の分はマニフェストとして記録できません"
                        );
                    }
                }
            }
        }
        if let Some(records) = &self.tag_state_records {
            roots.extend(records.tag_states().into_iter().map(|key| key.digest));
        }
        // 期限切れのタグが辿っていたマニフェストも記録し直す。
        for upstream_id in self.list_record_upstream_ids().await? {
            match self.expired_roots(&upstream_id).await {
                // 不完全な記録でも、ある分は記録し直す（回収は止めない）。
                Ok((expired, _)) => {
                    self.clear_index_report(&upstream_id, "expired-backfill");
                    roots.extend(
                        expired
                            .into_iter()
                            .map(|(_, root)| root.digest)
                            .filter(|digest| !digest.is_empty()),
                    );
                }
                Err(err) => {
                    complete = false;
                    if self.first_index_report(&upstream_id, "expired-backfill") {
                        tracing::warn!(upstream = %upstream_id, %err, "期限切れのタグの記録を読めません");
                    }
                }
            }
        }
        let mut seen = HashSet::new();
        let mut queue: Vec<String> = roots
            .into_iter()
            .filter(|digest| seen.insert(digest.clone()))
            .collect();
        let mut recorded = 0;
        while let Some(digest) = queue.pop() {
            let recorded_before = self.access.is_manifest(&digest);
            if recorded_before && !pending {
                continue;
            }
            let doc = if pending {
                match self.account(&digest, tagged.contains(&digest)).await {
                    Some(doc) => doc,
                    None => {
                        complete = false;
                        continue;
                    }
                }
            } else {
                self.read_manifest_doc(&digest).await
            };
            let Some(doc) = doc else {
                continue;
            };
            if !doc.looks_like_manifest() {
                continue;
            }
            if !recorded_before {
                self.access.record_manifest(&digest);
                recorded += 1;
            }
            for child in doc.child_digests() {
                if seen.insert(child.clone()) {
                    queue.push(child);
                }
            }
        }
        if pending {
            if !complete {
                if self.first_index_report("", "records") {
                    tracing::warn!(
                        "マニフェストの記録を揃えられないため、揃うまで回収を見送ります"
                    );
                }
            } else if let Err(err) = self.access.finish_record_rebuild() {
                tracing::warn!(%err, "マニフェストの記録を書き出せないため、回収を見送ります");
            } else {
                tracing::info!(recorded, "作り直した索引のマニフェストの記録を揃えました");
            }
        }
        Ok(recorded)
    }

    /// 作り直した索引の記録を揃える上で、`digest` を数え終えたなら、辿るための解析
    /// 結果（無ければ `Some(None)`）を返す。`None` は揃っていない。捨てたもの、
    /// 読めないもの、タグ索引が指すのに無いもの（`tagged`）は、取り直せないと
    /// 確かめられる（REQ-0099）まで数え終えない。判定と解析が食い違わないように、
    /// 内容の読み取りは 1 回にする。
    async fn account(
        &self,
        digest: &str,
        tagged: bool,
    ) -> Option<Option<crate::cache::ManifestDoc>> {
        match self.inspect_manifest(digest).await {
            repair::LocalManifest::Intact(doc) => Some(doc),
            _ if self.lock_missing().contains(digest) => Some(None),
            repair::LocalManifest::Absent => {
                (!tagged && !self.is_discarded(digest)).then_some(None)
            }
            repair::LocalManifest::Oversize => (!tagged).then_some(None),
            _ => None,
        }
    }

    /// 保存済みのダイジェストの内容を、大きさが上限以下の時だけ読んで解釈する。
    async fn read_manifest_doc(&self, digest: &str) -> Option<crate::cache::ManifestDoc> {
        let path = self.blobs.blob_path(digest).ok()?;
        let file = tokio::fs::File::open(&path).await.ok()?;
        if file.metadata().await.ok()?.len() > self.max_manifest_bytes {
            return None;
        }
        let mut bytes = Vec::new();
        file.take(self.max_manifest_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .await
            .ok()?;
        if bytes.len() as u64 > self.max_manifest_bytes {
            return None;
        }
        crate::cache::ManifestDoc::parse(&bytes)
    }

    /// 現在どの上流のどのタグからも（直接・間接に）辿れるダイジェストの集合。
    ///
    /// タグが直接指すダイジェストだけでなく、そこから `referenced_digests`
    /// で新たに見つかったダイジェストも作業キューで再帰的に辿る。マニフェ
    /// ストリスト（Image Index）がタグから指される場合、その子マニフェスト
    /// 自体は1階層目で live に入るが、子マニフェストが参照する config・
    /// layers は2階層目であり、1階層分しか辿らないと誤って回収してしまう
    /// （CodeRabbit レビュー指摘）。
    async fn compute_live_set(&self) -> Result<LiveSet, BlobFetchError> {
        let mut roots = Vec::new();
        for upstream_id in self.list_upstream_ids().await? {
            roots.extend(
                self.tag_index(&upstream_id)?
                    .all_digests()
                    .await
                    .map_err(BlobFetchError::Io)?,
            );
        }
        Ok(self.walk(roots).await)
    }

    /// 退避（REQ-0023）で守る集合。回収と違い、索引を読めない上流があっても誤りに
    /// せず、その上流はタグの再検証状態が指すもので代える。退避した内容は取り直せる
    /// 一方、退避を止めると保存領域の上限が効かなくなるため（REQ-0098）。
    async fn compute_protected_set(&self) -> Result<LiveSet, BlobFetchError> {
        let mut roots = Vec::new();
        for upstream_id in self.list_upstream_ids().await? {
            match self.upstream_catalog(&upstream_id).await {
                Ok(entries) => {
                    self.clear_index_report(&upstream_id, "protect");
                    roots.extend(entries.into_iter().map(|entry| entry.digest));
                }
                Err(err) => {
                    if self.first_index_report(&upstream_id, "protect") {
                        tracing::warn!(
                            upstream = %upstream_id,
                            %err,
                            "タグの記録を読めないため、退避では再検証状態を代わりに使います"
                        );
                    }
                    if let Some(records) = &self.tag_state_records {
                        roots.extend(
                            records
                                .tag_states()
                                .into_iter()
                                .filter(|state| state.upstream == upstream_id)
                                .map(|state| state.digest),
                        );
                    }
                }
            }
        }
        Ok(self.walk(roots).await)
    }

    /// `roots`（マニフェスト）から辿れるマニフェストと、config・layers の集合。
    async fn walk(&self, roots: Vec<String>) -> LiveSet {
        let mut live = LiveSet::default();
        let mut queue = Vec::new();
        let mut direct = HashSet::new();
        for root in roots {
            direct.insert(root.clone());
            if live.manifests.insert(root.clone()) {
                queue.push(root);
            }
        }

        while let Some(digest) = queue.pop() {
            // タグが直接指すマニフェストが上限を超える場合は、辿れないものとして回収を
            // 見送る（読み飛ばすと、その子が未参照に見えて回収される）。Image Index の
            // 子として挙げられただけの、上限を超える実体（blob として保存された大きな
            // 内容など）は、マニフェストとして保存したものではないので、参照を持たない
            // ものとして扱う（辿れないとして回収を止めると、要求だけで回収を止められる）。
            let referenced = self
                .referenced_digests(&digest, direct.contains(&digest))
                .await;
            // タグが直接指すマニフェストが無い場合も、辿れない（子が無いのは普通）。
            // 上流に繰り返し無いと答えられたマニフェストは、参照を持たないものとする。
            // そのマニフェストだけが指す層は回収されうるが、戻れば取得し直せる。
            // 保存し直されたものは、その印を外す。
            let known_missing = if referenced.missing {
                self.lock_missing().contains(&digest)
            } else {
                // 読まずに済ませた子は、実体がある時だけ印を外す。
                if self
                    .blobs
                    .blob_path(&digest)
                    .is_ok_and(|path| path.exists())
                {
                    self.lock_missing().remove(&digest);
                }
                false
            };
            if referenced.unreadable
                || (referenced.missing && !known_missing && direct.contains(&digest))
            {
                live.unreadable.push(digest.clone());
            }
            // config・layers はマニフェストが指す葉であり、OCI の仕様上
            // それ自体がさらに他の blob を参照することは無いため、live へ
            // 加えるだけでキューには積まない。積んでしまうと、次の周回で
            // `referenced_digests` がその digest を本文として読み込もうと
            // する。layer は JSON ではない任意サイズの実体（最大で
            // 数ギガバイト）であり、`tokio::fs::read` で丸ごと主記憶に
            // 載せた後に解釈へ失敗するだけに終わる（CodeRabbit レビュー
            // 指摘: REQ-0051 の趣旨に反する処理遅延・メモリ消費）。
            live.blobs.extend(referenced.leaves);
            // manifests（Image Index の子マニフェスト）はさらに config・
            // layers を参照しうるマニフェストそのものなので、引き続き
            // 辿る必要がある。
            for child in referenced.children {
                if live.manifests.insert(child.clone()) {
                    queue.push(child);
                }
            }
        }
        live
    }

    /// マニフェストの内容が参照するダイジェストを、キューに積んでよいか
    /// どうかで分けて返す。読めない・解釈できない場合は両方とも空
    /// （そのマニフェスト自身は呼び出し元が既に live 集合へ加えている）。
    ///
    /// 読むのは [`Layout::max_manifest_bytes`] 以下のものだけで（REQ-0087）、
    /// Image Index が子として巨大な blob を指していても、それを主記憶に載せない
    /// （REQ-0051 の趣旨）。上限を超えるものは、`oversize_is_unreadable` なら
    /// 参照を辿れないもの（`unreadable`）、そうでなければ参照を持たないものとして扱う。
    async fn referenced_digests(
        &self,
        manifest_digest: &str,
        oversize_is_unreadable: bool,
    ) -> ReferencedDigests {
        // タグが直接指していない子は、マニフェストとして保存した記録（REQ-0088）が
        // あるものだけを読む。記録の無いもの（blob として保存された内容など）は、
        // 小さくても JSON でなくても、参照を持たないものとして扱う。読んで解釈に
        // 失敗した内容が「辿れない」として回収を止めるのを避ける。
        if !oversize_is_unreadable && !self.access.is_manifest(manifest_digest) {
            return ReferencedDigests::default();
        }
        let Ok(path) = self.blobs.blob_path(manifest_digest) else {
            return ReferencedDigests::unreadable();
        };
        let missing = || ReferencedDigests {
            missing: true,
            ..ReferencedDigests::default()
        };
        if self.read_fault.as_ref().and_then(|f| f(&path)).is_some() {
            return ReferencedDigests::retryable();
        }
        let file = match tokio::fs::File::open(&path).await {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return missing(),
            Err(_) => return ReferencedDigests::retryable(),
        };
        let too_large = if file
            .metadata()
            .await
            .is_ok_and(|meta| meta.len() <= self.max_manifest_bytes)
        {
            None
        } else {
            Some(if oversize_is_unreadable {
                ReferencedDigests::unreadable()
            } else {
                ReferencedDigests::default()
            })
        };
        if let Some(result) = too_large {
            return result;
        }
        // 確認の後に差し替えられても超えて読まないよう、読む量も打ち切る。
        let mut bytes = Vec::new();
        if file
            .take(self.max_manifest_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .await
            .is_err()
        {
            return ReferencedDigests::retryable();
        }
        if bytes.len() as u64 > self.max_manifest_bytes {
            return if oversize_is_unreadable {
                ReferencedDigests::unreadable()
            } else {
                ReferencedDigests::default()
            };
        }
        // 必要な項目だけを型付きで解釈する（入れ子の深い本文は解釈に失敗し、
        // 辿れないものとして扱う）。
        let Some(doc) = crate::cache::ManifestDoc::parse(&bytes) else {
            // 保存名と一致しない内容は、稼働中に壊れたもので、取り直せば直る。
            // 一致する内容は上流が同じものを返すので、取り直さない。
            return if crate::names::digest_matches(manifest_digest, &bytes) {
                ReferencedDigests::unreadable()
            } else {
                ReferencedDigests::retryable()
            };
        };
        ReferencedDigests {
            leaves: doc.leaf_digests(),
            children: doc.child_digests(),
            ..ReferencedDigests::default()
        }
    }
}

/// タグから辿れる内容。マニフェスト（Image Index の子を含む）と、それらが
/// 指す config・layers を分けて持つ。
#[derive(Default)]
struct LiveSet {
    manifests: HashSet<String>,
    blobs: HashSet<String>,
    /// 辿れなかったマニフェストがある。その先の config・layers が live に
    /// 入っていないので、この集合を根拠に blob を削除してはならない。
    unreadable: Vec<String>,
}

impl LiveSet {
    fn contains(&self, digest: &str) -> bool {
        self.manifests.contains(digest) || self.blobs.contains(digest)
    }
}

/// [`Layout::run_maintenance_once`] の結果。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MaintenanceReport {
    /// 容量による退避で削除したダイジェスト。
    pub evicted: Vec<String>,
    /// タグから外れたために回収したダイジェスト。
    pub collected: Vec<String>,
    /// 削除した古い一時ファイルの数。
    pub temp_files_removed: usize,
    /// 索引ファイルの最適化で領域を詰めたか。
    pub index_compacted: bool,
    /// 長く参照されず、タグ索引から外したタグの数（REQ-0094）。
    pub expired_tags: usize,
    /// 整理で削除したタグの再検証状態の件数（REQ-0082）。
    pub pruned_tag_states: usize,
    /// 整理で削除したルーティングメモの件数（REQ-0082）。
    pub pruned_routes: usize,
}

/// [`Layout::referenced_digests`] の戻り値。`leaves`（config・layers）は
/// live 集合に加えるだけでよく、`children`（Image Index の子マニフェスト）
/// はさらに辿る必要がある（作業キューに積む）という区別を型で表す。
#[derive(Default)]
struct ReferencedDigests {
    leaves: Vec<String>,
    children: Vec<String>,
    /// マニフェストを読めない・上限を超える・解釈できないために、参照を辿れ
    /// なかった。参照が無いことを意味しない。
    unreadable: bool,
    /// 辿れない原因が読み取りの失敗か内容の破損で、後で直りうる。
    retryable: bool,
    /// 実体が保存されていない。Image Index の子は、クライアントが選んだ
    /// プラットフォームの分しか保存されないのが普通なので、子については
    /// 異常ではない。タグが直接指すマニフェストなら、消えた（検査が削除した等）
    /// ことを意味する。
    missing: bool,
}

impl ReferencedDigests {
    fn unreadable() -> Self {
        Self {
            unreadable: true,
            ..Self::default()
        }
    }

    fn retryable() -> Self {
        Self {
            retryable: true,
            ..Self::unreadable()
        }
    }
}

/// 読めなかったタグの記録（[`Layout::recorded_roots`]）。
#[derive(Debug)]
pub struct UnreadableRecord {
    /// タグ索引を読めなかった上流。`None` は上流の一覧そのもの。
    pub upstream: Option<String>,
    /// 原因。内部のパスを含みうるので、応答には出さずログにだけ残す。
    pub error: BlobFetchError,
    /// 読めてはいるが、期限切れのタグの記録が不完全（REQ-0094）。
    pub incomplete: bool,
}

impl UnreadableRecord {
    fn incomplete(upstream_id: String) -> Self {
        Self {
            upstream: Some(upstream_id),
            error: BlobFetchError::Io(std::io::Error::other(
                "期限切れのタグの記録が不完全です。確認して expired.json.broken を消すと終わります",
            )),
            incomplete: true,
        }
    }

    /// 応答にも出せる呼び名。
    pub fn label(&self) -> String {
        match &self.upstream {
            Some(upstream) if self.incomplete => {
                format!("上流 {upstream} の期限切れのタグの記録（不完全）")
            }
            Some(upstream) => format!("上流 {upstream} のタグの記録"),
            None => "上流のタグの記録の一覧".to_string(),
        }
    }
}

/// [`Layout::walk_detail`] の結果。
#[derive(Debug, Default)]
pub struct Walk {
    pub contents: TagContents,
    /// 内容を読めず先を辿れなかったタグ。
    pub unreadable: Vec<String>,
    /// 保存されているが内容を読めないか解析できず、先を辿れないマニフェスト。
    pub unusable: std::collections::BTreeSet<String>,
    /// `unusable` のうち、読めるようになるか取り直せば直りうるものと、その取得元。
    pub unreadable_files: std::collections::BTreeMap<String, Vec<ManifestSource>>,
    /// マニフェストごとの config と layers（`contents` を作った時に読んだもの）。
    pub leaves: std::collections::BTreeMap<String, Vec<String>>,
    /// タグ索引が直接指すのに保存されていないマニフェストと、その取得元。
    pub missing_roots: std::collections::BTreeMap<String, Vec<ManifestSource>>,
    /// 再検証状態だけが指し、保存されていないマニフェスト（退避されたものを含む）。
    pub missing_revalidated: std::collections::BTreeMap<String, Vec<ManifestSource>>,
    /// 保存されていない子のマニフェスト（取得していないプラットフォームの分など）。
    pub missing_children: std::collections::BTreeMap<String, Vec<ManifestSource>>,
    /// 辿った全てのマニフェストと、その取得元。
    pub reached: std::collections::BTreeMap<String, Vec<ManifestSource>>,
}

/// タグが直接指すマニフェスト（[`Layout::walk_contents`] の起点）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TagRoot {
    /// 記録した上流。取り直しの取得元になる。分からなければ空。
    pub upstream: String,
    /// `リポジトリ参照:タグ`。読めない時の知らせに使う。
    pub label: String,
    pub digest: String,
    /// タグ索引に載っているか（`false` は再検証状態か、期限切れの記録）。
    pub indexed: bool,
    /// マニフェストを読まずに分かる config と層（期限切れの記録。REQ-0094）。この根は
    /// `digest` が空で、マニフェストを持たない。
    pub recorded_blobs: Vec<String>,
}

/// [`Layout::tag_contents`] の戻り値。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TagContents {
    /// タグが指すマニフェスト。Image Index なら、その子マニフェストも含む。
    pub manifests: Vec<String>,
    /// マニフェストが指す config と layers。
    pub blobs: Vec<String>,
}

/// 保存済みのリポジトリ参照・タグ1件（REQ-0040 / REQ-0041）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEntry {
    pub upstream_id: String,
    pub repository: String,
    pub tag: String,
    pub digest: String,
}

/// 空き容量の下限の最小値（REQ-0092）。
const FREE_SPACE_FLOOR_MINIMUM: u64 = 1024 * 1024 * 1024;

/// 保存先ファイルシステムの空き容量の下限（バイト）。保存領域の上限の 5%、ただし最低 1 GiB
/// （REQ-0092）。空きがこれを割りそうな時、新しい blob は保存せず中継だけ行う。
pub fn free_space_floor(capacity_bytes: u64) -> u64 {
    (capacity_bytes / 20).max(FREE_SPACE_FLOOR_MINIMUM)
}

/// 保存先ファイルシステムの全容量（バイト）。
pub fn filesystem_capacity(path: &Path) -> std::io::Result<u64> {
    let stat = rustix::fs::statvfs(path).map_err(std::io::Error::from)?;
    Ok(stat.f_blocks * stat.f_frsize)
}

/// REQ-0026: 既定の上限はファイルシステム全容量の50%。
fn default_capacity_bytes(root: &Path) -> std::io::Result<u64> {
    Ok(filesystem_capacity(root)? / 2)
}

/// `blobs/sha256/` に残った取得途中の一時ファイル（`<hex>.tmp.<pid>.<n>`、
/// `BlobCache` が作る）を消す。blob の名前（ダイジェストの16進表記）だけの
/// ファイルには触れない。
fn remove_stale_temp_files(blobs_dir: &Path) -> std::io::Result<()> {
    let entries = match std::fs::read_dir(blobs_dir) {
        Ok(entries) => entries,
        // sha512 の保存先は、sha512 の blob を最初に保存する時まで無い。
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_string_lossy().contains(".tmp.") {
            match std::fs::remove_file(entry.path()) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
    }
    Ok(())
}

fn redb_to_io(err: redb::Error) -> std::io::Error {
    std::io::Error::other(err)
}

fn redb_to_blob_error(err: redb::Error) -> BlobFetchError {
    BlobFetchError::Io(redb_to_io(err))
}

#[cfg(test)]
mod removal_tests {
    /// REQ-0042: 実体を消している間に作られた記録は、使用量に残さない。
    #[tokio::test]
    async fn removing_content_leaves_no_record_behind() {
        let dir = tempfile::tempdir().unwrap();
        let layout = super::Layout::new(dir.path(), None).unwrap();
        let digest = format!("sha256:{}", "a".repeat(64));
        // 削除の側が記録を外した後で、記録が作られた状態。
        layout.access.touch(&digest, 10);

        layout.unlink_blob(&digest).await.unwrap();

        assert_eq!(layout.stored_bytes(), 0);
    }

    /// REQ-0042: 大きさを調べた後に消えた内容は、記録せず取り直しに回す。
    #[tokio::test]
    async fn content_removed_after_it_is_measured_is_not_counted() {
        let dir = tempfile::tempdir().unwrap();
        let layout = super::Layout::new(dir.path(), None).unwrap();
        let digest = format!("sha256:{}", "a".repeat(64));
        // 大きさは調べられたが、記録する時には保存先に無い状態。
        let measured = dir.path().join("measured");
        std::fs::write(&measured, b"x").unwrap();

        let result = layout.record_access(&digest, &measured).await;

        assert!(matches!(
            result,
            Err(super::BlobFetchError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound
        ));
        assert_eq!(layout.stored_bytes(), 0);
    }
}
