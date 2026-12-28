//! マニフェストの取得と再検証によるキャッシュ。
//!
//! 対象要求: REQ-0011（タグ参照の再検証）/ REQ-0012（ダイジェスト参照は
//! 再検証しない）/ REQ-0014（上流障害時の stale 応答）/ REQ-0015（タグ
//! 参照マニフェストの既定 TTL）/ REQ-0018（TTL の設定上書き）。
//!
//! ダイジェスト参照（REQ-0012）は内容が不変なため、blob と同じダイジェスト
//! 方式の保存（[`BlobCache`]）にそのまま委ねる。マニフェストも OCI Image
//! Layout ではダイジェストで参照される blob の一種であるため（README の
//! 保存レイアウトを参照）。タグ参照（REQ-0011 / REQ-0014 / REQ-0015 /
//! REQ-0018）は上流の指す先が変わりうるため、ここで別に有効期間つきの
//! 再検証状態を持つ。この状態の永続化（`index.redb`）は保存領域を扱う
//! フェーズ（REQ-0020）で行う。

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oci_client::errors::{DigestError, OciDistributionError, OciErrorCode};
use oci_client::Reference;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::routing::Upstream;
use crate::storage::{AccessIndex, StoredTagState};

use super::blob::{BlobCache, BlobFetchError, BlobSource, HeadAnswer, OciBlobSource};

/// マニフェストの取得で受け入れるメディアタイプの既定値。
///
/// クライアントが Accept ヘッダで範囲を絞らなかった場合（REQ-0033）は、
/// Docker/OCI の単一マニフェストとマニフェストリストの双方を受け入れる。
/// `server` モジュールがクライアントの Accept ヘッダと照合するため
/// `pub(crate)`。
pub(crate) const ACCEPTED_MEDIA_TYPES: &[&str] = &[
    oci_client::manifest::OCI_IMAGE_INDEX_MEDIA_TYPE,
    oci_client::manifest::OCI_IMAGE_MEDIA_TYPE,
    oci_client::manifest::IMAGE_MANIFEST_LIST_MEDIA_TYPE,
    oci_client::manifest::IMAGE_MANIFEST_MEDIA_TYPE,
];

/// マニフェストへの参照。タグは可変（REQ-0011）、ダイジェストは不変
/// （REQ-0012）という前提の違いが、以降のキャッシュ挙動を分ける。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestReference {
    Tag(String),
    Digest(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestResponse {
    pub content: Vec<u8>,
    pub digest: String,
    /// REQ-0014: 上流への再検証に失敗し、保存済みの内容をそのまま返した
    /// 場合に `true`。
    pub stale: bool,
    /// 本文の `mediaType` フィールド（REQ-0033 の Content-Type 応答・
    /// Accept との適合判定に使う）。本文が解釈できない、または
    /// `mediaType` を含まない場合は `None`。
    pub media_type: Option<String>,
    /// 上流へ問い合わせずに保存済みの内容を返せた場合に `true`
    /// （REQ-0042 のキャッシュ命中率表示が使う）。タグ参照の有効期間切れ
    /// 再検証・強制再取得・stale 応答はいずれも上流へ実際に問い合わせて
    /// いるため `false`。
    pub hit: bool,
}

/// 上流へ問い合わせずに返せた保存済みのマニフェスト（[`ManifestCache::cached`]）。
#[derive(Debug, Clone)]
pub struct CachedManifest {
    /// 内容を保持していた上流。タグ参照のときだけ決まる（ダイジェスト参照は
    /// 上流に依らない）。
    pub upstream: Option<String>,
    pub response: ManifestResponse,
}

/// マニフェストの取得に伴う失敗。[`BlobFetchError`] に加えて、クライアント
/// が指定した Accept の範囲に収まるメディアタイプを提供できない場合
/// （REQ-0033）を区別する。
#[derive(Debug, thiserror::Error)]
pub enum ManifestFetchError {
    #[error(transparent)]
    Blob(#[from] BlobFetchError),
    #[error("クライアントが指定した Accept ヘッダに合致するメディアタイプのマニフェストを提供できません")]
    NotAcceptable,
}

/// REQ-0087: 受け取るマニフェストの大きさの既定の上限（バイト）。
pub const DEFAULT_MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

/// マニフェスト（Image Manifest / Image Index）のうち、このシステムが読む項目
/// だけを持つ型。他の項目（annotations など）は読み飛ばす。値全体を汎用の木
/// （`serde_json::Value`）へ展開すると、本文の大きさと入れ子の深さに比例して
/// 解析の資源を使うため（REQ-0087）。
#[derive(Debug, Default, serde::Deserialize)]
pub(crate) struct ManifestDoc {
    #[serde(rename = "schemaVersion")]
    schema_version: Option<i64>,
    #[serde(rename = "mediaType")]
    media_type: Option<String>,
    config: Option<DescriptorDoc>,
    layers: Option<Vec<DescriptorDoc>>,
    manifests: Option<Vec<DescriptorDoc>>,
}

#[derive(Debug, Default, serde::Deserialize)]
struct DescriptorDoc {
    digest: Option<String>,
}

impl ManifestDoc {
    /// 本文を解釈する。解釈できなければ `None`（入れ子が深すぎる本文を含む。
    /// `serde_json` の再帰の上限が働く）。
    pub(crate) fn parse(content: &[u8]) -> Option<Self> {
        serde_json::from_slice(content).ok()
    }

    pub(crate) fn media_type(&self) -> Option<&str> {
        self.media_type.as_deref()
    }

    /// config・layers が指すダイジェスト（マニフェストが指す葉）。
    pub(crate) fn leaf_digests(&self) -> Vec<String> {
        let config = self.config.iter();
        let layers = self.layers.iter().flatten();
        config
            .chain(layers)
            .filter_map(|descriptor| descriptor.digest.clone())
            .collect()
    }

    /// Image Index の子マニフェストのダイジェスト。
    pub(crate) fn child_digests(&self) -> Vec<String> {
        self.manifests
            .iter()
            .flatten()
            .filter_map(|descriptor| descriptor.digest.clone())
            .collect()
    }

    /// マニフェストの形をしているか（REQ-0088 の既存内容の記録で、blob を
    /// 取り込まないために使う）。`schemaVersion` が 2 で、既知のメディアタイプ
    /// を持つか、config・layers・manifests のいずれかを持つもの。
    pub(crate) fn looks_like_manifest(&self) -> bool {
        self.schema_version == Some(2)
            && (self.media_type().is_some_and(is_known_manifest_media_type)
                || self.config.is_some()
                || self.layers.is_some()
                || self.manifests.is_some())
    }
}

/// このシステムが応答の `Content-Type` に使ってよいマニフェストのメディアタイプか。
pub(crate) fn is_known_manifest_media_type(media_type: &str) -> bool {
    ACCEPTED_MEDIA_TYPES.contains(&media_type)
}

/// 本文から `mediaType` フィールドを取り出す。解釈できない、または
/// フィールドが無ければ `None`（REQ-0033: 無ければ Accept で制限しない）。
fn parse_media_type(content: &[u8]) -> Option<String> {
    ManifestDoc::parse(content)?.media_type
}

/// `media_type` が `accept`（クライアントが指定した Accept の範囲）に
/// 収まっているかを判定する。`accept` が `None`（Accept 指定なし、または
/// `*/*`）なら常に適合する。`media_type` が不明なら保守的に適合させる
/// （どの範囲にも収まらないと断定する根拠が無いため）。
fn is_acceptable(media_type: Option<&str>, accept: Option<&[&str]>) -> bool {
    match (media_type, accept) {
        (_, None) => true,
        (None, Some(_)) => true,
        (Some(media_type), Some(accept)) => accept.contains(&media_type),
    }
}

/// マニフェストの取得。blob の取得（[`OciBlobSource`]）と上流ごとの
/// クライアント・認証方式のキャッシュを共有するため、それを包んで使う。
struct OciManifestSource {
    inner: Arc<OciBlobSource>,
    /// REQ-0087: 受け取るマニフェストの大きさの上限（バイト）。
    max_bytes: AtomicU64,
}

impl OciManifestSource {
    fn new(inner: Arc<OciBlobSource>) -> Self {
        Self {
            inner,
            max_bytes: AtomicU64::new(DEFAULT_MAX_MANIFEST_BYTES),
        }
    }

    async fn pull(
        &self,
        upstream: &Upstream,
        repository: &str,
        reference: &Reference,
        accepted_media_types: &[&str],
    ) -> Result<(bytes::Bytes, String), BlobFetchError> {
        // タグ・ダイジェストのどちらか一方が必ず設定されている
        // （`Reference::with_tag` / `with_digest` でしか組み立てないため）。
        let object_ref = reference.tag().or_else(|| reference.digest()).unwrap_or("");
        let object_path = format!("manifests/{object_ref}");
        // ghcr.io は `Accept` の無い確認用 `HEAD`/`GET` に対して、本来
        // 許可されるはずのマニフェストでも 404 を返す（実機で確認）ため、
        // 実際の取得と同じ Accept を匿名アクセス確認にも渡す
        // （`resolve_auth` 参照。セキュリティレビュー2回目の指摘）。
        let auth = self
            .inner
            .resolve_auth(
                upstream,
                repository,
                &object_path,
                Some(accepted_media_types),
            )
            .await?;
        // REQ-0087: 本文は読み進めながら大きさを数え、上限を超えたら打ち切る
        // （`oci-client` の `pull_manifest_raw` は本文を丸ごと読むため使わない）。
        self.inner
            .get_manifest_capped(
                upstream,
                repository,
                object_ref,
                reference.digest(),
                &auth,
                accepted_media_types,
                self.max_bytes.load(Ordering::Relaxed),
            )
            .await
    }

    /// タグ参照で取得する（REQ-0011 の再検証で使う）。呼び出し側が結果を
    /// ダイジェストを鍵として保存するため、ダイジェストも合わせて返す。
    /// `accepted_media_types` はクライアントの Accept ヘッダと交差させた
    /// 範囲（REQ-0033）。タグの指す先は Accept によって変わりうるため、
    /// 上流への問い合わせ自体をこの範囲に絞る。
    async fn fetch_by_tag(
        &self,
        upstream: &Upstream,
        repository: &str,
        tag: &str,
        accepted_media_types: &[&str],
    ) -> Result<(bytes::Bytes, String), BlobFetchError> {
        let registry = self.inner.registry_of(upstream)?;
        let reference = Reference::with_tag(registry, repository.to_string(), tag.to_string());
        self.pull(upstream, repository, &reference, accepted_media_types)
            .await
    }

    /// タグ参照の現在のダイジェストを `HEAD` で問い合わせる（REQ-0011 の
    /// 再検証。Docker Hub は manifests への `HEAD` を pull の回数制限に数えない
    /// ため、US-004 のために `GET` より先に使う）。
    ///
    /// 匿名確認の認可の拒否や不存在など、保存済みの内容を返せない失敗
    /// （[`allows_stale`]）は `Err` で返す（REQ-0013）。
    async fn head_digest_by_tag(
        &self,
        upstream: &Upstream,
        repository: &str,
        tag: &str,
        accepted_media_types: &[&str],
    ) -> Result<HeadAnswer, BlobFetchError> {
        let auth = match self
            .inner
            .resolve_auth(
                upstream,
                repository,
                &format!("manifests/{tag}"),
                Some(accepted_media_types),
            )
            .await
        {
            Ok(auth) => auth,
            Err(err) if !allows_stale(&err) => return Err(err),
            Err(_) => return Ok(HeadAnswer::Unknown),
        };
        Ok(self
            .inner
            .head_manifest_digest(upstream, repository, tag, &auth, accepted_media_types)
            .await)
    }

    /// ダイジェスト参照で取得する（REQ-0012、`BlobSource` 経由で
    /// `BlobCache` から呼ばれる）。内容はダイジェストで不変に決まるため、
    /// クライアントの Accept では上流への問い合わせを絞らず、常に既定の
    /// 全範囲（`ACCEPTED_MEDIA_TYPES`）で取得する。Accept との適合判定は
    /// 呼び出し側（[`ManifestCache::get_filtered`]）が取得後の内容に対して
    /// 行う。
    async fn fetch_by_digest(
        &self,
        upstream: &Upstream,
        repository: &str,
        digest: &str,
    ) -> Result<bytes::Bytes, BlobFetchError> {
        let registry = self.inner.registry_of(upstream)?;
        let reference =
            Reference::with_digest(registry, repository.to_string(), digest.to_string());
        let (content, _returned_digest) = self
            .pull(upstream, repository, &reference, ACCEPTED_MEDIA_TYPES)
            .await?;
        Ok(content)
    }
}

/// ダイジェスト参照のマニフェスト取得を `BlobSource` として `BlobCache` に
/// 橋渡しする。ダイジェスト参照は内容が不変なため（REQ-0012）、`BlobCache`
/// が既に備える「保存済みなら再取得しない」「同時要求を1件にまとめる」
/// 「一時ファイル経由の原子的な書き込み」をそのまま再利用できる。
struct ManifestByDigestSource(Arc<OciManifestSource>);

impl BlobSource for ManifestByDigestSource {
    async fn fetch_into<W>(
        &self,
        upstream: &Upstream,
        repository: &str,
        digest: &str,
        mut writer: W,
    ) -> Result<(), BlobFetchError>
    where
        W: AsyncWrite + Send + Unpin,
    {
        let content = self.0.fetch_by_digest(upstream, repository, digest).await?;
        writer
            .write_all(&content)
            .await
            .map_err(BlobFetchError::Io)?;
        writer.flush().await.map_err(BlobFetchError::Io)?;
        Ok(())
    }
}

/// タグ参照の再検証状態。
#[derive(Debug, Clone)]
struct TagState {
    digest: String,
    /// 最終再検証の時刻。`None` は「いつか分からないので期限切れとして扱う」
    /// （再起動で読み込んだ状態の時計が戻っていた場合など。REQ-0107）。
    fetched_at: Option<tokio::time::Instant>,
}

/// `(upstream.id, repository, tag)` ごとの再検証状態。
type SharedTagStates = Arc<Mutex<HashMap<(String, String, String), TagState>>>;

/// 再検証状態を、定期メンテナンスの整理（REQ-0082）へ渡す窓口。
struct TagStateRecordsHandle {
    tag_state: SharedTagStates,
    persist: Option<Arc<AccessIndex>>,
}

impl crate::storage::TagStateRecords for TagStateRecordsHandle {
    fn tag_states(&self) -> Vec<crate::storage::TagStateKey> {
        self.tag_state
            .lock()
            .unwrap()
            .iter()
            .map(
                |((upstream, repository, tag), state)| crate::storage::TagStateKey {
                    upstream: upstream.clone(),
                    repository: repository.clone(),
                    tag: tag.clone(),
                    digest: state.digest.clone(),
                },
            )
            .collect()
    }

    fn remove_tag_state_if(
        &self,
        key: &crate::storage::TagStateKey,
        still_prunable: &dyn Fn() -> bool,
    ) -> bool {
        // `put_tag_state` と同じ排他の中で、確認・主記憶の削除・永続側の削除を行う。
        let mut tag_state = self.tag_state.lock().unwrap();
        let map_key = (
            key.upstream.clone(),
            key.repository.clone(),
            key.tag.clone(),
        );
        if !tag_state
            .get(&map_key)
            .is_some_and(|current| current.digest == key.digest)
            || !still_prunable()
        {
            return false;
        }
        tag_state.remove(&map_key);
        if let Some(index) = &self.persist {
            index.forget_tag_state(&key.upstream, &key.repository, &key.tag);
        }
        true
    }

    fn restore_expired_tag_state(&self, key: &crate::storage::TagStateKey) {
        let mut tag_state = self.tag_state.lock().unwrap();
        let map_key = (
            key.upstream.clone(),
            key.repository.clone(),
            key.tag.clone(),
        );
        if tag_state.contains_key(&map_key) {
            return;
        }
        tag_state.insert(
            map_key,
            TagState {
                digest: key.digest.clone(),
                fetched_at: None,
            },
        );
        if let Some(index) = &self.persist {
            index.record_tag_state(&StoredTagState {
                upstream: key.upstream.clone(),
                repository: key.repository.clone(),
                tag: key.tag.clone(),
                digest: key.digest.clone(),
                // 未来の時刻は、読み込む時に期限切れになる。
                fetched_at_unix_ms: u64::MAX,
            });
        }
    }
}

/// マニフェストのキャッシュ。
pub struct ManifestCache {
    digest_store: BlobCache<ManifestByDigestSource>,
    source: Arc<OciManifestSource>,
    /// `(upstream.id, repository, tag)` ごとの再検証状態。有効期限が切れて
    /// いても保持し続ける（REQ-0014 の stale 応答で使うため、破棄しない）。
    /// `upstream.id` を含めるのは、REQ-0007 の名前衝突や `?ns=` による
    /// 明示的な上流指定により、同じ `(repository, tag)` が複数の上流を
    /// 指しうるため（CodeRabbit レビュー指摘: 含めないと、ある上流から
    /// 保存した内容を別の上流への要求にも誤って使い回す）。
    tag_state: SharedTagStates,
    tag_ttl: Duration,
    /// 再検証状態の永続化先（REQ-0107）。`None` なら主記憶だけ。
    persist: Option<Arc<AccessIndex>>,
    /// 永続化先が無い時の、マニフェストとして保存したダイジェストの記録
    /// （REQ-0088）。永続化先がある時は、そちらが記録を持つ。
    local_records: Mutex<HashSet<String>>,
    /// 記録の無いダイジェスト参照の初回取得を、ダイジェストごとに 1 本へまとめる
    /// ための待ち合わせ（REQ-0088 / US-004）。同じ内容を同時に要求されても、
    /// 上流への問い合わせ（回数制限を消費する）は 1 回で済ませる。
    confirm_flights: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
}

/// `confirm_flights` の予約。drop（キャンセル時を含む）で、待っている呼び出しが
/// 無ければ表から外す。
struct ConfirmReservation {
    map: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    digest: String,
    entry: Option<Arc<tokio::sync::Mutex<()>>>,
}

impl Drop for ConfirmReservation {
    fn drop(&mut self) {
        // 自分の参照を先に手放し、残りが表の 1 本だけなら待ち手はいない。
        drop(self.entry.take());
        let mut map = self.map.lock().unwrap();
        if map
            .get(&self.digest)
            .is_some_and(|entry| Arc::strong_count(entry) == 1)
        {
            map.remove(&self.digest);
        }
    }
}

impl ManifestCache {
    /// REQ-0015: タグ参照マニフェストの既定の有効期間。
    pub const DEFAULT_TAG_TTL: Duration = Duration::from_secs(30 * 60);

    pub fn new(root: impl Into<PathBuf>, blob_source: impl Into<Arc<OciBlobSource>>) -> Self {
        Self::with_tag_ttl(root, blob_source, Self::DEFAULT_TAG_TTL)
    }

    /// REQ-0018: 既定値ではなく運用者が設定した有効期間を使う。
    pub fn with_tag_ttl(
        root: impl Into<PathBuf>,
        blob_source: impl Into<Arc<OciBlobSource>>,
        tag_ttl: Duration,
    ) -> Self {
        let source = Arc::new(OciManifestSource::new(blob_source.into()));
        let digest_store = BlobCache::new(root, ManifestByDigestSource(Arc::clone(&source)));
        Self {
            digest_store,
            source,
            tag_state: Arc::new(Mutex::new(HashMap::new())),
            tag_ttl,
            persist: None,
            local_records: Mutex::new(HashSet::new()),
            confirm_flights: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// REQ-0087: 受け取るマニフェストの大きさの上限（バイト）を差し替える。
    pub fn set_max_manifest_bytes(&mut self, max_bytes: u64) {
        self.source.max_bytes.store(max_bytes, Ordering::Relaxed);
    }

    /// REQ-0087: 受け取るマニフェストの大きさの上限（バイト）。
    pub fn max_manifest_bytes(&self) -> u64 {
        self.source.max_bytes.load(Ordering::Relaxed)
    }

    /// REQ-0088: `digest` がマニフェストとして保存した内容として記録されているか。
    fn is_recorded(&self, digest: &str) -> bool {
        match &self.persist {
            Some(index) => index.is_manifest(digest),
            None => self.local_records.lock().unwrap().contains(digest),
        }
    }

    /// REQ-0088: マニフェストとして保存した内容として記録する。
    fn record(&self, digest: &str, size: usize) {
        match &self.persist {
            Some(index) => {
                // 使用量の表示（REQ-0042）は索引の合計を使うので、保存した内容を
                // 配信しない場合もサイズを記録する。保存したばかりの内容は、最も
                // 新しい参照として扱う（REQ-0023）。
                // 印と合わせて 1 回で記録し、実体が既に無ければ両方を外す。
                match self.digest_store.blob_path(digest) {
                    Ok(path) => {
                        index.record_stored_manifest(digest, size as u64, &path);
                    }
                    Err(_) => index.record_manifest(digest),
                }
            }
            None => {
                self.local_records
                    .lock()
                    .unwrap()
                    .insert(digest.to_string());
            }
        }
        self.remove_damage_marker(digest);
    }

    /// 保存できた内容は、取り直しを待たない（REQ-0099）。回収が読み落とさないように、
    /// 消すのは保存した後で、記録を書き出してからにする（書き出す前に停止しても、
    /// 次の起動で記録し直せるように）。
    fn remove_damage_marker(&self, digest: &str) {
        let Ok(path) = self.digest_store.blob_path(digest) else {
            return;
        };
        let marker = path.with_extension("damaged");
        if marker.symlink_metadata().is_err() {
            return;
        }
        if let Some(Err(err)) = self.persist.as_ref().map(|index| index.flush()) {
            tracing::warn!(%digest, %err, "取り直した記録を書き出せません");
            return;
        }
        if let Err(err) = std::fs::remove_file(marker) {
            if err.kind() != std::io::ErrorKind::NotFound {
                // 知らせるのは、修復の巡回が同じ印を消そうとした時に 1 回だけ。
                tracing::debug!(%digest, %err, "取り直しの印を消せませんでした");
            }
        }
    }

    /// 再検証状態を `index` へも保持する（REQ-0107）。保持済みの状態を読み込み、
    /// 以降の更新を索引の主記憶上の変更に積む（redb への書き込みは索引の定期の
    /// 書き出しが行う）。
    ///
    /// 最終再検証の時刻は壁時計（UNIX 時刻）で保存し、読み込み時に経過時間を
    /// 求めて `Instant` へ直す。保存時刻が現在より未来（時計が戻った）の状態や、
    /// `Instant` で表せないほど古い状態は、経過時間を判定できないので「期限切れ」
    /// として読み込む。読み捨てると、上流に届かない時に保存済みの内容を stale で
    /// 返せなくなる（REQ-0014）が、期限切れなら次の要求で再検証し、届かなければ
    /// stale で返せる。
    pub fn with_persistence(mut self, index: Arc<AccessIndex>) -> Self {
        match index.load_tag_states() {
            Ok(stored) => {
                let now_unix_ms = unix_now_ms();
                let now = tokio::time::Instant::now();
                let mut states = self.tag_state.lock().unwrap();
                for item in stored {
                    let fetched_at = now_unix_ms
                        .checked_sub(item.fetched_at_unix_ms)
                        .and_then(|elapsed| now.checked_sub(Duration::from_millis(elapsed)));
                    states.insert(
                        (item.upstream, item.repository, item.tag),
                        TagState {
                            digest: item.digest,
                            fetched_at,
                        },
                    );
                }
            }
            Err(err) => {
                tracing::warn!(%err, "タグの再検証状態を読み込めませんでした。空から始めます");
            }
        }
        self.persist = Some(index);
        self
    }

    /// 再検証状態を更新する。永続化先があれば、そちらにも積む（REQ-0107）。
    /// `only_if_digest` を渡すと、現在の状態がそのダイジェストのままの時だけ
    /// 更新する（確認と更新を同じロックの中で行う）。更新したかを返す。
    fn put_tag_state(
        &self,
        key: (String, String, String),
        state: TagState,
        only_if_digest: Option<&str>,
    ) -> bool {
        let mut tag_state = self.tag_state.lock().unwrap();
        if let Some(expected) = only_if_digest {
            if !tag_state
                .get(&key)
                .is_some_and(|current| current.digest == expected)
            {
                return false;
            }
        }
        if let Some(index) = &self.persist {
            // `fetched_at` は `Instant`。壁時計へは、現在との差を引いて直す。
            // 時刻が不明（期限切れ扱い）の状態は 0（UNIX 時刻の起点）で保存し、
            // 読み込み時にも期限切れへ戻る。
            let fetched_at_unix_ms = state.fetched_at.map_or(0, |fetched_at| {
                let age = tokio::time::Instant::now().saturating_duration_since(fetched_at);
                let age_ms = u64::try_from(age.as_millis()).unwrap_or(u64::MAX);
                unix_now_ms().saturating_sub(age_ms)
            });
            let (upstream, repository, tag) = key.clone();
            index.record_tag_state(&StoredTagState {
                upstream,
                repository,
                tag,
                digest: state.digest.clone(),
                fetched_at_unix_ms,
            });
        }
        tag_state.insert(key, state);
        true
    }

    /// 再検証状態の整理（REQ-0082）の窓口。`with_persistence` の後に取る。
    pub fn tag_state_records(&self) -> Arc<dyn crate::storage::TagStateRecords> {
        Arc::new(TagStateRecordsHandle {
            tag_state: Arc::clone(&self.tag_state),
            persist: self.persist.clone(),
        })
    }

    /// REQ-0018: 組み立て済みの `ManifestCache` の有効期間だけを差し替える。
    /// 取得元や保存済みの状態を作り直さずに済む（作り直すと、共有している
    /// 取得元の認証状態まで別物になる）。
    pub fn set_tag_ttl(&mut self, tag_ttl: Duration) {
        self.tag_ttl = tag_ttl;
    }

    pub async fn get(
        &self,
        upstream: &Upstream,
        repository: &str,
        reference: &ManifestReference,
    ) -> Result<ManifestResponse, BlobFetchError> {
        match self
            .get_filtered(upstream, repository, reference, None)
            .await
        {
            Ok(response) => Ok(response),
            Err(ManifestFetchError::Blob(err)) => Err(err),
            // `accept: None` は常に適合させる（`is_acceptable` 参照）ため、
            // この枝には到達しない。
            Err(ManifestFetchError::NotAcceptable) => {
                unreachable!("accept が None の取得は NotAcceptable を返さない")
            }
        }
    }

    /// REQ-0033: クライアントが Accept ヘッダで範囲を絞った場合
    /// （`accept: Some(..)`）、その範囲に収まるメディアタイプのマニフェスト
    /// だけを返す。`None` は範囲指定なし（既定の全範囲を許容）を表す。
    pub async fn get_filtered(
        &self,
        upstream: &Upstream,
        repository: &str,
        reference: &ManifestReference,
        accept: Option<&[&str]>,
    ) -> Result<ManifestResponse, ManifestFetchError> {
        match reference {
            // REQ-0012: ダイジェスト参照は保存済みなら有効期間を確認せずに
            // 応答する（`BlobCache::get` がその判定を担う）。内容は不変なので
            // 上流への問い合わせ自体は絞らず、取得後に Accept と照合する。
            ManifestReference::Digest(digest) => {
                // REQ-0042: 既存ファイルの有無を取得前に見ておくことで、
                // 上流へ問い合わせずに済んだか（hit）を判定する。
                // `BlobCache::get` 自身は命中・不命中を返り値で区別しない。
                // REQ-0088: マニフェストとして記録されていない内容は命中にしない。
                let hit = match self.digest_store.blob_path(digest) {
                    Ok(path) => {
                        self.is_recorded(digest)
                            && tokio::fs::try_exists(&path).await.unwrap_or(false)
                    }
                    Err(_) => false,
                };
                // 取得（または命中）から読み込みまでの間に、定期的な退避が実体を
                // 消すことがある。その時は取得し直す（blob の配信経路と同じ扱い）。
                let mut attempt = 0;
                let content = loop {
                    if !self.is_recorded(digest) {
                        // REQ-0088: マニフェストとして保存した記録が無い内容（blob として
                        // 保存されたもの、記録を持たない旧い保存を含む）は読まず、上流へ
                        // マニフェストとして取りに行く。上流が返せば、その時に記録する。
                        break self
                            .confirm_manifest_by_digest(upstream, repository, digest)
                            .await?;
                    }
                    let path = self.digest_store.get(upstream, repository, digest).await?;
                    match self.read_capped(&path).await {
                        Ok(content) => break content,
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound && attempt < 2 => {
                            attempt += 1;
                        }
                        Err(err) => return Err(BlobFetchError::Io(err).into()),
                    }
                };
                let media_type = parse_media_type(&content);
                if !is_acceptable(media_type.as_deref(), accept) {
                    return Err(ManifestFetchError::NotAcceptable);
                }
                Ok(ManifestResponse {
                    content,
                    digest: digest.clone(),
                    stale: false,
                    media_type,
                    hit,
                })
            }
            ManifestReference::Tag(tag) => {
                self.get_by_tag(upstream, repository, tag, accept, false, true)
                    .await
            }
        }
    }

    /// [`Self::get_filtered`] と同じだが、再検証で `HEAD` を省いて `GET` だけで
    /// 取り直す。上流が到達不能と判定された後の再取得用: 呼び出し側は
    /// `probe_timeout` 全体で取得を打ち切るため、遅い `HEAD`（期限 5 秒）が
    /// `GET` の時間を使い切って、取れたはずの内容の代わりに stale を返す
    /// のを避ける。ダイジェスト参照は `HEAD` を使わないので `get_filtered` と同じ。
    pub async fn get_filtered_without_head(
        &self,
        upstream: &Upstream,
        repository: &str,
        reference: &ManifestReference,
        accept: Option<&[&str]>,
    ) -> Result<ManifestResponse, ManifestFetchError> {
        match reference {
            ManifestReference::Digest(_) => {
                self.get_filtered(upstream, repository, reference, accept)
                    .await
            }
            ManifestReference::Tag(tag) => {
                self.get_by_tag(upstream, repository, tag, accept, false, false)
                    .await
            }
        }
    }

    /// REQ-0017: 利用者が Web UI から再取得を指示した時、有効期間の残りに
    /// かかわらず上流レジストリへ問い合わせる。再検証の抑止時間
    /// （REQ-0045 / REQ-0046）は呼び出し側（`crate::ui`）が別に管理する。
    pub async fn force_refresh(
        &self,
        upstream: &Upstream,
        repository: &str,
        tag: &str,
    ) -> Result<ManifestResponse, BlobFetchError> {
        match self
            .get_by_tag(upstream, repository, tag, None, true, true)
            .await
        {
            Ok(response) => Ok(response),
            Err(ManifestFetchError::Blob(err)) => Err(err),
            Err(ManifestFetchError::NotAcceptable) => {
                unreachable!("accept が None の取得は NotAcceptable を返さない")
            }
        }
    }

    async fn get_by_tag(
        &self,
        upstream: &Upstream,
        repository: &str,
        tag: &str,
        accept: Option<&[&str]>,
        force: bool,
        use_head: bool,
    ) -> Result<ManifestResponse, ManifestFetchError> {
        let key = (upstream.id.clone(), repository.to_string(), tag.to_string());
        let now = tokio::time::Instant::now();

        // REQ-0033: 上流への問い合わせはクライアントの Accept と既定の全
        // 範囲の交差に絞る。交差が空なら、そもそも提供できるメディア
        // タイプが無いということなので上流へ問い合わせずに拒否する。
        let fetch_types: Vec<&str> = match accept {
            Some(requested) => {
                let intersected: Vec<&str> = ACCEPTED_MEDIA_TYPES
                    .iter()
                    .copied()
                    .filter(|supported| requested.contains(supported))
                    .collect();
                if intersected.is_empty() {
                    return Err(ManifestFetchError::NotAcceptable);
                }
                intersected
            }
            None => ACCEPTED_MEDIA_TYPES.to_vec(),
        };

        // REQ-0011: 有効期間が残っていれば、保存済みの内容をそのまま返す。
        // ただし保存済みの内容が今回の Accept に適合しない場合は、新鮮で
        // あっても使えないため上流へ取り直す（下へ続く）。REQ-0017 の強制
        // 再取得（`force`）はこの判定自体を行わず、常に上流へ問い合わせる。
        if !force {
            if let Some(state) = self.fresh_tag_state(&key, now) {
                if let Ok(content) = self.read_stored(&state.digest).await {
                    let media_type = parse_media_type(&content);
                    if is_acceptable(media_type.as_deref(), accept) {
                        return Ok(ManifestResponse {
                            content,
                            digest: state.digest,
                            stale: false,
                            media_type,
                            hit: true,
                        });
                    }
                }
            }
        }

        // REQ-0011 / US-004: 有効期間を過ぎた保存済みの内容があれば、まず `HEAD`
        // でダイジェストだけ確認する。保存済みと一致すれば `GET` せずに保存済みの
        // 内容を返し、有効期間を更新する（`HEAD` は Docker Hub の回数制限に
        // 数えられない）。不一致・確認できない場合は下の `GET` で取り直す。
        // REQ-0017 の強制再取得は、利用者が内容そのものの取り直しを求める
        // 操作のため `HEAD` で済ませず、常に `GET` する。
        // REQ-0013 / REQ-0014: `HEAD` が 401 / 403 / 404 / 410 / 451 の場合も `GET` を試みる。
        // `GET` が成功しなければ、保存済みの内容は返さない。`GET` の失敗が stale の
        // 対象（[`allows_stale`]）なら、この状態コードで応答する。
        let mut refused_by_head = None;
        if !force && use_head {
            let stored = self.tag_state.lock().unwrap().get(&key).cloned();
            if let Some(state) = stored {
                if let Ok(content) = self.read_stored(&state.digest).await {
                    let media_type = parse_media_type(&content);
                    if is_acceptable(media_type.as_deref(), accept) {
                        // REQ-0013: 匿名で読めることの確認の拒否や不存在は、`GET` へ進まず返す。
                        let head = self
                            .source
                            .head_digest_by_tag(upstream, repository, tag, &fetch_types)
                            .await
                            .map_err(ManifestFetchError::Blob)?;
                        if let HeadAnswer::Refused(status) = head {
                            refused_by_head = Some(status);
                        }
                        if head == HeadAnswer::Digest(state.digest.clone()) {
                            // `HEAD` の待ち中に強制再取得（REQ-0017）が新しい
                            // ダイジェストを保存していることがある。その時に
                            // `HEAD` 前に読んだ古いダイジェストで有効期間付きに
                            // 書き戻すと、新しい状態を巻き戻してしまう。現在の
                            // 状態が `HEAD` 前と同じ時だけ書き戻し、違えば書き戻さず
                            // 下の `GET` で現在のタグの内容を取り直す。
                            let unchanged = self.put_tag_state(
                                key.clone(),
                                TagState {
                                    digest: state.digest.clone(),
                                    fetched_at: Some(now),
                                },
                                Some(&state.digest),
                            );
                            if unchanged {
                                return Ok(ManifestResponse {
                                    content,
                                    digest: state.digest,
                                    stale: false,
                                    media_type,
                                    // 上流へ問い合わせている（`HEAD`）ため命中扱いにしない
                                    hit: false,
                                });
                            }
                        }
                    }
                }
            }
        }

        match self
            .source
            .fetch_by_tag(upstream, repository, tag, &fetch_types)
            .await
        {
            Ok((content, digest)) => {
                self.digest_store.store(&digest, &content).await?;
                // REQ-0088: マニフェストとして保存した内容として記録する。
                self.record(&digest, content.len());
                self.put_tag_state(
                    key,
                    TagState {
                        digest: digest.clone(),
                        fetched_at: Some(now),
                    },
                    None,
                );
                Ok(ManifestResponse {
                    media_type: parse_media_type(&content),
                    content: content.to_vec(),
                    digest,
                    stale: false,
                    hit: false,
                })
            }
            // 保存済みという理由だけで配信を続けると、取得時点では公開だった内容が
            // 非公開化・削除された後も、認証情報を持たない利用者へ配信し続ける
            // （REQ-0013）。また、受信内容を信用できない応答（REQ-0076）は到達不能
            // ではない。stale にしてよい失敗は [`allows_stale`] で決める。
            Err(err) if !allows_stale(&err) => Err(err.into()),
            Err(err) => {
                if let Some(status) = refused_by_head {
                    return Err(head_refusal(status, upstream, repository).into());
                }
                // REQ-0087 の `ManifestTooLarge`（上流が上限を超える本文を返した）も
                // ここへ来る。超えた新しい内容は保存も中継もしない（受け取る前に打ち切る）
                // が、以前に確かめて保存した内容は、新しい内容を受け取れなかった時の
                // 扱い（REQ-0014）と同じく stale として返してよい、という判断にしている。
                // REQ-0076（ダイジェストの食い違い）と違い、保存済みの内容自体は
                // 検証済みで信用できるため。
                // REQ-0014: 再検証（上流への問い合わせ）が失敗しても、
                // 保存済みの内容があればそれを stale として返す。有効期限を
                // 過ぎていても、より新しい内容が確認できなかっただけなので
                // 使ってよい。ただし Accept に適合しない内容は、取得できる
                // 保証が無い以上 stale としても返さない。
                let stored = self.tag_state.lock().unwrap().get(&key).cloned();
                if let Some(state) = stored {
                    if let Ok(content) = self.read_stored(&state.digest).await {
                        let media_type = parse_media_type(&content);
                        if is_acceptable(media_type.as_deref(), accept) {
                            return Ok(ManifestResponse {
                                content,
                                digest: state.digest,
                                stale: true,
                                media_type,
                                hit: false,
                            });
                        }
                    }
                }
                Err(err.into())
            }
        }
    }

    /// 上流へ問い合わせずに返せる保存済みの内容を返す（REQ-0010 / REQ-0011 / REQ-0012）。
    ///
    /// ルーティング解決（上流への到達性の確認）より前に使う。ダイジェスト参照は
    /// 保存済みなら常に最新、タグ参照は `upstream_ids` の優先順で最初に有効期間内の
    /// 状態を持つ上流の内容を返す。有効期間が切れた、または今回の Accept に適合
    /// しないタグ参照は `None` にして、呼び出し側が通常の取得（再検証）へ進める。
    /// 保存済みのダイジェスト参照が Accept に適合しない場合は、取り直しても
    /// 同じ内容なので `NotAcceptable` を返す。
    pub async fn cached(
        &self,
        upstream_ids: &[&str],
        repository: &str,
        reference: &ManifestReference,
        accept: Option<&[&str]>,
    ) -> Result<Option<CachedManifest>, ManifestFetchError> {
        match reference {
            ManifestReference::Digest(digest) => {
                let Ok(path) = self.digest_store.blob_path(digest) else {
                    return Ok(None);
                };
                // REQ-0088: マニフェストとして記録された内容だけを返す。
                if !self.is_recorded(digest) {
                    return Ok(None);
                }
                // REQ-0087: 上限を超えるものは読まない。
                let Ok(content) = self.read_capped(&path).await else {
                    return Ok(None);
                };
                let media_type = parse_media_type(&content);
                if !is_acceptable(media_type.as_deref(), accept) {
                    return Err(ManifestFetchError::NotAcceptable);
                }
                Ok(Some(CachedManifest {
                    upstream: None,
                    response: ManifestResponse {
                        content,
                        digest: digest.clone(),
                        stale: false,
                        media_type,
                        hit: true,
                    },
                }))
            }
            ManifestReference::Tag(tag) => {
                // REQ-0033: 提供できるメディアタイプと Accept の交差が空なら、保存済みの
                // 内容の `mediaType` に依らず提供できない（`get_by_tag` と同じ判定）。
                if let Some(requested) = accept {
                    if !ACCEPTED_MEDIA_TYPES
                        .iter()
                        .any(|supported| requested.contains(supported))
                    {
                        return Err(ManifestFetchError::NotAcceptable);
                    }
                }
                let now = tokio::time::Instant::now();
                for upstream_id in upstream_ids {
                    let key = (
                        (*upstream_id).to_string(),
                        repository.to_string(),
                        tag.clone(),
                    );
                    let Some(state) = self.fresh_tag_state(&key, now) else {
                        continue;
                    };
                    let Ok(content) = self.read_stored(&state.digest).await else {
                        continue;
                    };
                    let media_type = parse_media_type(&content);
                    if !is_acceptable(media_type.as_deref(), accept) {
                        continue;
                    }
                    return Ok(Some(CachedManifest {
                        upstream: Some((*upstream_id).to_string()),
                        response: ManifestResponse {
                            content,
                            digest: state.digest,
                            stale: false,
                            media_type,
                            hit: true,
                        },
                    }));
                }
                Ok(None)
            }
        }
    }

    /// 有効期間を過ぎていても、保存済みのタグ参照の内容を stale として返す
    /// （REQ-0014）。上流への再取得が時間内に終わらなかった時に使う。Accept に
    /// 適合しない内容は返さない。
    pub async fn stale(
        &self,
        upstream_id: &str,
        repository: &str,
        tag: &str,
        accept: Option<&[&str]>,
    ) -> Option<ManifestResponse> {
        let key = (
            upstream_id.to_string(),
            repository.to_string(),
            tag.to_string(),
        );
        let state = self.tag_state.lock().unwrap().get(&key).cloned()?;
        let content = self.read_stored(&state.digest).await.ok()?;
        let media_type = parse_media_type(&content);
        if !is_acceptable(media_type.as_deref(), accept) {
            return None;
        }
        Some(ManifestResponse {
            content,
            digest: state.digest,
            stale: true,
            media_type,
            hit: false,
        })
    }

    /// タグ参照について、有効期間を過ぎていても保存済みの状態があるか。上流へ
    /// 到達できない時に、取得を試みて stale 応答（REQ-0014）へ落とせるかの判断に使う。
    pub fn has_tag_state(&self, upstream_id: &str, repository: &str, tag: &str) -> bool {
        self.tag_state.lock().unwrap().contains_key(&(
            upstream_id.to_string(),
            repository.to_string(),
            tag.to_string(),
        ))
    }

    fn fresh_tag_state(
        &self,
        key: &(String, String, String),
        now: tokio::time::Instant,
    ) -> Option<TagState> {
        let state = self.tag_state.lock().unwrap().get(key).cloned()?;
        let fetched_at = state.fetched_at?;
        (now.saturating_duration_since(fetched_at) < self.tag_ttl).then_some(state)
    }

    /// 保存済みのマニフェストを読む。マニフェストとして記録された内容に限る
    /// （REQ-0088）。上限を超えるものは読まない（REQ-0087）。
    async fn read_stored(&self, digest: &str) -> Result<Vec<u8>, BlobFetchError> {
        let path = self.digest_store.blob_path(digest)?;
        if !self.is_recorded(digest) {
            return Err(BlobFetchError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "マニフェストとして記録されていません",
            )));
        }
        self.read_capped(&path).await.map_err(BlobFetchError::Io)
    }

    /// 大きさが上限（REQ-0087）以下のファイルだけを読む。開いたファイルの大きさを
    /// 確かめ、読む量も上限で打ち切る（確認の後に差し替えられても超えさせない）。
    async fn read_capped(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
        use tokio::io::AsyncReadExt;
        let limit = self.max_manifest_bytes();
        let file = tokio::fs::File::open(path).await?;
        let too_large = || {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "保存済みの内容がマニフェストの大きさの上限を超えています",
            )
        };
        if file.metadata().await?.len() > limit {
            return Err(too_large());
        }
        let mut content = Vec::new();
        file.take(limit.saturating_add(1))
            .read_to_end(&mut content)
            .await?;
        if content.len() as u64 > limit {
            return Err(too_large());
        }
        Ok(content)
    }

    /// REQ-0099 / REQ-0102: 保存内容が無いか使えないマニフェストを、ダイジェストで
    /// 上流から取得し、内容を照合してから保存（読めない実体があれば置き換え）して
    /// 記録する。大きさ（バイト）を返す。配信はしない。`permit` が `None` を返した
    /// 時は保存せず `None`（取得の間に拒否された場合。[`BlobCache::replace`]）。
    pub(crate) async fn restore<P>(
        &self,
        upstream: &Upstream,
        repository: &str,
        digest: &str,
        permit: impl std::future::Future<Output = Option<P>>,
    ) -> Result<Option<u64>, BlobFetchError> {
        let content = self
            .source
            .fetch_by_digest(upstream, repository, digest)
            .await?;
        if !crate::names::digest_matches(digest, &content) {
            return Err(BlobFetchError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "取得した内容がダイジェストと一致しません",
            )));
        }
        if !self.digest_store.replace(digest, &content, permit).await? {
            return Ok(None);
        }
        self.record(digest, content.len());
        Ok(Some(content.len() as u64))
    }

    /// ダイジェスト参照のマニフェストを、記録が無いときに上流から取り直して
    /// 確かめ、保存して記録する（REQ-0088）。保存名がダイジェストなので、既に同じ名前の
    /// 実体があれば内容は同一で、書き直さない。
    ///
    /// 同じダイジェストへの同時の呼び出しは 1 本にまとめる（US-004）。先頭の呼び出しが
    /// 取得して記録し、待っていた呼び出しは、記録された内容を読むだけで上流へ
    /// 問い合わせない。
    async fn confirm_manifest_by_digest(
        &self,
        upstream: &Upstream,
        repository: &str,
        digest: &str,
    ) -> Result<Vec<u8>, BlobFetchError> {
        let entry = Arc::clone(
            self.confirm_flights
                .lock()
                .unwrap()
                .entry(digest.to_string())
                .or_default(),
        );
        let reservation = ConfirmReservation {
            map: Arc::clone(&self.confirm_flights),
            digest: digest.to_string(),
            entry: Some(entry),
        };
        let _guard = reservation.entry.as_ref().expect("予約は直後").lock().await;

        // ロック待ちの間に先頭の呼び出しが記録を終えていれば、それを読む。
        if self.is_recorded(digest) {
            if let Ok(content) = self.read_stored(digest).await {
                return Ok(content);
            }
        }
        let content = self
            .source
            .fetch_by_digest(upstream, repository, digest)
            .await?;
        self.digest_store.store(digest, &content).await?;
        self.record(digest, content.len());
        Ok(content.to_vec())
    }
}

/// 現在の UNIX 時刻（ミリ秒）。再検証状態の永続化に使う（REQ-0107）。
/// 秒単位だと復元時に有効期間が最大 1 秒ずれるため、ミリ秒で持つ。
fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// `err` が上流の付けたダイジェストと受信内容の食い違い（REQ-0076）かを判定する。
///
/// `DigestError` のうち本当の不一致である `VerificationError` だけを対象にする。
/// ヘッダの形式不正（`InvalidHeader` / `UnsupportedAlgorithm` / `MissingAlgorithm`）
/// は「一致しない」ではなく不一致でない誤りで、REQ-0076 の対象外のため、
/// 従来どおり `Err(err)` 節（stale 可）で扱う。
///
/// 受信内容の検証（`validate_manifest_digest`）は、`sha256:garbage` や `sha256:` の
/// ようにアルゴリズム名だけ正しく値が不正なヘッダでも、本文と比べて
/// `VerificationError` を返す。これも「上流が付けたダイジェストと一致しない」では
/// なくヘッダの形式不正なので、上流が付けた値（`expected`）が正しい形式のダイジェストである時だけ不一致とする。
fn is_digest_mismatch(err: &BlobFetchError) -> bool {
    matches!(
        err,
        BlobFetchError::Pull {
            source: OciDistributionError::DigestError(DigestError::VerificationError { expected, .. }),
            ..
        } if crate::names::is_valid_digest(expected)
    )
}

/// 上流の応答の HTTP の状態コード。応答を受け取っていない誤りは `None`。
///
/// 認可の拒否と不存在は、本文の誤りの封筒が何のコードを挙げていても、この状態コードで
/// 判定する。
pub(crate) fn upstream_status(err: &OciDistributionError) -> Option<u16> {
    match err {
        OciDistributionError::RegistryError { code, .. }
        | OciDistributionError::ServerError { code, .. } => Some(*code),
        OciDistributionError::UnauthorizedError { .. } => Some(401),
        OciDistributionError::RequestError(err) => err.status().map(|status| status.as_u16()),
        _ => None,
    }
}

/// 上流が対象について断った状態コードか。429 を除く 4xx。429 と 5xx は一時的な
/// 不調で、そのほかの応答とともに stale の対象にする。
fn is_refusal_status(status: u16) -> bool {
    (400..500).contains(&status) && status != 429
}

/// 取得に失敗した時に、保存済みの内容を stale として返してよいか（REQ-0014）。
///
/// 返さないのは、認可の拒否（[`is_authorization_denial`]）、上流が 4xx（429 を除く。
/// 不存在の 404 を含む）で答えた場合、ダイジェストの不一致（REQ-0076）。
/// 通信の失敗、時間切れ、429、5xx などは返してよい。
fn allows_stale(err: &BlobFetchError) -> bool {
    if is_authorization_denial(err) || is_digest_mismatch(err) {
        return false;
    }
    let status = match err {
        BlobFetchError::Pull { source, .. } => upstream_status(source),
        BlobFetchError::UnexpectedAuthProbeStatus { status, .. } => Some(*status),
        BlobFetchError::AnonymousAccessUnavailable { status, .. } => *status,
        BlobFetchError::AnonymousAccessNotFound { .. } => Some(404),
        _ => None,
    };
    !status.is_some_and(is_refusal_status)
}

/// `HEAD` の 401 / 403 / 404 / 410 / 451 を、応答を決める失敗にする。
fn head_refusal(status: u16, upstream: &Upstream, repository: &str) -> BlobFetchError {
    let upstream = upstream.id.clone();
    let repository = repository.to_string();
    if status == 404 {
        BlobFetchError::AnonymousAccessNotFound {
            upstream,
            repository,
        }
    } else {
        BlobFetchError::AuthenticationRequired {
            upstream,
            repository,
        }
    }
}

/// `err` が認証・認可の拒否（≒非公開化）を表すかを判定する。
///
/// `resolve_auth` 内で検出される `AuthenticationRequired` / `UntrustedRealm`
/// だけでなく、匿名確認（`GET /v2/`）自体は成功したがこのリポジトリ個別に
/// 401/403 が返る経路（実際の取得の `BlobFetchError::Pull`）も対象にする。`Pull` は
/// ネットワーク断や応答の解釈失敗でも返るので、`source` の内容で判定する。
pub(crate) fn is_authorization_denial(err: &BlobFetchError) -> bool {
    match err {
        BlobFetchError::AuthenticationRequired { .. }
        | BlobFetchError::AnonymousTokenUnavailable { .. }
        | BlobFetchError::UntrustedRealm { .. } => true,
        BlobFetchError::Pull { source, .. } => is_unauthorized_or_denied(source),
        _ => false,
    }
}

/// 401 / 403 は拒否。429 と 5xx は、本文が何であっても拒否にしない。そのほかの 4xx は、
/// 本文の封筒が `UNAUTHORIZED` / `DENIED` を挙げていれば拒否にする。
fn is_unauthorized_or_denied(err: &OciDistributionError) -> bool {
    // `oci-client` の誤りの型で、認証そのものの失敗を表すもの。
    if matches!(err, OciDistributionError::AuthenticationFailure { .. }) {
        return true;
    }
    match upstream_status(err) {
        Some(401 | 403) => true,
        Some(status) if is_refusal_status(status) => matches!(
            err,
            OciDistributionError::RegistryError { envelope, .. }
                if envelope.errors.iter().any(|e| matches!(
                    e.code,
                    OciErrorCode::Unauthorized | OciErrorCode::Denied
                ))
        ),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    /// REQ-0042: 記録するまでの間に退避された内容は、使用量に数えない。
    #[tokio::test]
    async fn a_manifest_removed_before_it_is_recorded_is_not_counted() {
        let dir = tempfile::tempdir().unwrap();
        let index = std::sync::Arc::new(
            crate::storage::AccessIndex::open(dir.path().join("index.redb")).unwrap(),
        );
        let source = crate::cache::OciBlobSource::new();
        let cache = super::ManifestCache::new(dir.path(), source).with_persistence(index.clone());
        let digest = format!("sha256:{}", "a".repeat(64));

        cache.record(&digest, 10);

        assert_eq!(index.total_size(), 0);
        assert!(!index.is_manifest(&digest));
    }

    use super::*;

    #[test]
    fn authentication_failure_is_treated_as_authorization_denial() {
        let err = BlobFetchError::Pull {
            upstream: "docker.io".to_string(),
            source: OciDistributionError::AuthenticationFailure {
                status: 401,
                reason: "denied".to_string(),
            },
        };
        assert!(is_authorization_denial(&err));
    }

    #[test]
    fn a_general_failure_is_not_treated_as_authorization_denial() {
        // CodeRabbit レビュー指摘: 取得の失敗を一律に認可拒否と
        // 断定すると、認可とは無関係な一時的な失敗（ここでは汎用エラーで
        // 代用）まで stale フォールバックの対象外にしてしまう。
        let err = BlobFetchError::Pull {
            upstream: "docker.io".to_string(),
            source: OciDistributionError::GenericError(Some("timeout".to_string())),
        };
        assert!(!is_authorization_denial(&err));
    }

    /// 認可の拒否の判定は状態コードが先。本文の `DENIED` は、429 と 5xx 以外の
    /// 4xx でだけ効く。
    #[test]
    fn authorization_denial_is_decided_by_the_status_before_the_body_code() {
        let denial = |code: u16, body_code: &str| {
            let envelope = serde_json::from_str(&format!(
                r#"{{"errors":[{{"code":"{body_code}","message":"x"}}]}}"#
            ))
            .unwrap();
            is_authorization_denial(&BlobFetchError::Pull {
                upstream: "docker.io".to_string(),
                source: OciDistributionError::RegistryError {
                    code,
                    envelope,
                    url: String::new(),
                },
            })
        };
        assert!(denial(403, "TOOMANYREQUESTS"));
        assert!(denial(400, "DENIED"));
        assert!(denial(404, "UNAUTHORIZED"));
        assert!(!denial(400, "UNSUPPORTED"));
        assert!(!denial(429, "DENIED"));
    }
}
