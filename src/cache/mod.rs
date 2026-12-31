//! 上流からの取得と中継。
//!
//! 対象要求: REQ-0010（ダイジェストによる blob キャッシュ）/ REQ-0051
//! （blob 全体を主記憶に載せない）/ REQ-0011・0012・0014・0015・0018
//! （マニフェストのキャッシュと再検証）/ REQ-0013・0016・0019（上流の
//! 認証情報と、非公開イメージを保存しない判定）。取得元の決定
//! （`crate::routing`）が終わった後、この段階で実際に blob・マニフェスト
//! を取得・保存する。
//!
//! OCI Image Layout による永続化（REQ-0020 〜 REQ-0029）は `crate::storage`
//! として実装済み。`crate::server::AppState` が持つ `crate::storage::Layout` が
//! blob の取得・保存と、配信した blob・マニフェストの参照の記録（REQ-0023 の
//! 退避の根拠）を担う。マニフェストの取得・保存と、タグの再検証状態
//! （再起動で失われる前提）は、この `cache` モジュールの `ManifestCache` が
//! 担い、`Layout` と同じ保存先を共有する。

mod blob;
mod manifest;

pub(crate) use blob::is_active_temp_file;
pub use blob::{
    filesystem_free_space, BlobCache, BlobFetchError, BlobOpener, BlobSource, BlobSupply,
    FreeSpaceFn, OciBlobSource, OpenedBlob, RelayedBlob, MAX_CONCURRENT_BLOB_FETCHES,
    RELAY_WAIT_LIMIT,
};
pub(crate) use blob::{read_capped_body, withhold_last_chunk, CappedReadError, UPSTREAM_ANSWERED};
pub(crate) use manifest::{
    is_authorization_denial, is_known_manifest_media_type, upstream_accept, upstream_status,
    ManifestDoc,
};
pub use manifest::{
    CachedManifest, ManifestCache, ManifestFetchError, ManifestReference, ManifestResponse,
    DEFAULT_MAX_MANIFEST_BYTES,
};
