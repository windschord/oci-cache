//! 上流レジストリごとのタグ情報（README の `upstreams/<registry>/index.json`）。
//!
//! OCI Image Index の形式（`schemaVersion` / `mediaType` / `manifests`）に
//! 従う。タグ名は `org.opencontainers.image.ref.name` アノテーションで表す
//! （OCI Image Layout が定める慣例）。これにより `upstreams/<id>/` 配下に
//! `oci-layout` と `blobs`（共有ストアへのシンボリックリンク）を揃えれば、
//! 上流ごとのディレクトリ単体が skopeo/crane から検査できる有効な
//! OCI Image Layout になる（REQ-0020 / REQ-0022）。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

const REF_NAME_ANNOTATION: &str = "org.opencontainers.image.ref.name";
const MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
const INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ManifestDescriptor {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    size: u64,
    /// OCI の記述子では `annotations` は任意（REQ-0022 で参照する OCI
    /// Image Layout の慣例上は `org.opencontainers.image.ref.name` を
    /// 期待するが、仕様上は省略できる）。無い記述子も読み込めるよう既定値
    /// を許す（CodeRabbit レビュー指摘）。
    #[serde(default)]
    annotations: HashMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct IndexFile {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    /// OCI Image Index では省略できる。
    #[serde(rename = "mediaType", default = "index_media_type")]
    media_type: String,
    manifests: Vec<ManifestDescriptor>,
}

fn index_media_type() -> String {
    INDEX_MEDIA_TYPE.to_string()
}

impl Default for IndexFile {
    fn default() -> Self {
        Self {
            schema_version: 2,
            media_type: index_media_type(),
            manifests: Vec::new(),
        }
    }
}

fn descriptor(ref_name: String, digest: &str) -> ManifestDescriptor {
    ManifestDescriptor {
        media_type: MANIFEST_MEDIA_TYPE.to_string(),
        digest: digest.to_string(),
        size: 0,
        annotations: HashMap::from([(REF_NAME_ANNOTATION.to_string(), ref_name)]),
    }
}

/// 読み取りに失敗させる差し込み口（テスト用。装置の誤りは実物では起こせない）。
#[doc(hidden)]
pub type ReadFault = Arc<dyn Fn(&Path) -> Option<std::io::Error> + Send + Sync>;

/// 1つの上流レジストリに対応するタグ情報。
pub struct TagIndex {
    path: PathBuf,
    read_fault: Option<ReadFault>,
}

impl TagIndex {
    /// `dir` は呼び出し側が事前に用意した `upstreams/<id>/` ディレクトリ。
    pub fn new(dir: PathBuf) -> Self {
        Self {
            path: dir.join("index.json"),
            read_fault: None,
        }
    }

    pub(super) fn with_read_fault(mut self, fault: Option<ReadFault>) -> Self {
        self.read_fault = fault;
        self
    }

    fn ref_name(repository: &str, tag: &str) -> String {
        format!("{repository}:{tag}")
    }

    pub async fn get(&self, repository: &str, tag: &str) -> std::io::Result<Option<String>> {
        let index = self.read().await?;
        let ref_name = Self::ref_name(repository, tag);
        Ok(index
            .manifests
            .iter()
            .find(|m| m.annotations.get(REF_NAME_ANNOTATION) == Some(&ref_name))
            .map(|m| m.digest.clone()))
    }

    /// `digest` を記録する。既存の記録を置き換えた場合は、その旧ダイジェスト
    /// を返す（REQ-0025 の GC 契機の判定に使う）。
    pub async fn put(
        &self,
        repository: &str,
        tag: &str,
        digest: &str,
    ) -> std::io::Result<Option<String>> {
        let mut index = self.read().await?;
        let ref_name = Self::ref_name(repository, tag);
        let position = index
            .manifests
            .iter()
            .position(|m| m.annotations.get(REF_NAME_ANNOTATION) == Some(&ref_name));
        let previous_digest = position.map(|i| index.manifests[i].digest.clone());
        // CodeRabbit レビュー指摘: ダイジェストが変わっていなければ書き込む
        // 内容も無い。`crate::server` はタグ参照が解決できるたびに
        // （キャッシュ命中かどうかにかかわらず）`put` を呼ぶため、これが
        // 無いと命中時にも毎回 index.json の読み書きが発生する。
        if previous_digest.as_deref() == Some(digest) {
            return Ok(None);
        }

        let descriptor = descriptor(ref_name, digest);
        match position {
            Some(i) => index.manifests[i] = descriptor,
            None => index.manifests.push(descriptor),
        }
        self.write(&index).await?;
        Ok(previous_digest.filter(|previous| previous != digest))
    }

    /// 記録を削除する。削除した記録が指していたダイジェストを返す
    /// （記録が無ければ `None`）。
    pub async fn remove(&self, repository: &str, tag: &str) -> std::io::Result<Option<String>> {
        let mut index = self.read().await?;
        let ref_name = Self::ref_name(repository, tag);
        let removed = index
            .manifests
            .iter()
            .find(|m| m.annotations.get(REF_NAME_ANNOTATION) == Some(&ref_name))
            .map(|m| m.digest.clone());
        if removed.is_some() {
            index
                .manifests
                .retain(|m| m.annotations.get(REF_NAME_ANNOTATION) != Some(&ref_name));
            self.write(&index).await?;
        }
        Ok(removed)
    }

    /// `entries`（リポジトリ参照・タグ）の記録を、1 回の書き込みで削除する。
    pub(super) async fn remove_all(&self, entries: &[(String, String)]) -> std::io::Result<()> {
        let names: std::collections::HashSet<String> = entries
            .iter()
            .map(|(repository, tag)| Self::ref_name(repository, tag))
            .collect();
        let mut index = self.read().await?;
        index.manifests.retain(|m| {
            m.annotations
                .get(REF_NAME_ANNOTATION)
                .is_none_or(|name| !names.contains(name))
        });
        self.write(&index).await
    }

    /// 記録済みのすべてのマニフェストダイジェスト（GC の到達判定の起点）。
    pub async fn all_digests(&self) -> std::io::Result<Vec<String>> {
        Ok(self
            .read()
            .await?
            .manifests
            .into_iter()
            .map(|m| m.digest)
            .collect())
    }

    /// 記録済みの `(repository, tag, digest)` の一覧（REQ-0040 の保持内容
    /// 一覧表示が使う）。`org.opencontainers.image.ref.name`
    /// アノテーション（`"{repository}:{tag}"`）を分解して復元する。
    /// リポジトリ名・タグ名のいずれも `:` を含まない文法のため、最後の
    /// `:` で区切れば一意に戻せる。アノテーションが無い、または形式が
    /// 想定と異なる記述子（REQ-0022 の慣例に従わない外部ツールによる
    /// 追記等）は一覧から静かに除く。
    pub async fn list(&self) -> std::io::Result<Vec<(String, String, String)>> {
        Ok(self
            .read()
            .await?
            .manifests
            .into_iter()
            .filter_map(|m| {
                let ref_name = m.annotations.get(REF_NAME_ANNOTATION)?;
                let (repository, tag) = ref_name.rsplit_once(':')?;
                Some((repository.to_string(), tag.to_string(), m.digest))
            })
            .collect())
    }

    async fn read(&self) -> std::io::Result<IndexFile> {
        let content = match self.read_fault.as_ref().and_then(|fault| fault(&self.path)) {
            Some(err) => Err(err),
            None => tokio::fs::read(&self.path).await,
        };
        match content {
            // 解析に失敗した内容を空の索引として扱うと、以降の put/remove が
            // それを「正しく読めた空の索引」として上書き保存し、既存の
            // タグ記録を黙って失う。GC（`compute_live_set`）もこの索引を
            // 空と誤認し、まだ参照されている blob を回収してしまう
            // （CodeRabbit レビュー指摘）。壊れている場合は呼び出し元に
            // エラーとして伝える。
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(IndexFile::default()),
            Err(err) => Err(err),
        }
    }

    async fn write(&self, index: &IndexFile) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let content =
            serde_json::to_vec_pretty(index).expect("IndexFile のシリアライズに失敗することはない");
        // REQ-0098: 電源断で中身の欠けた索引が残らないように、内容を同期してから
        // 置き換え、置き換え（ディレクトリの変更）も同期する。
        let tmp_path = self.path.with_extension("json.tmp");
        let mut file = tokio::fs::File::create(&tmp_path).await?;
        file.write_all(&content).await?;
        file.sync_all().await?;
        drop(file);
        tokio::fs::rename(&tmp_path, &self.path).await?;
        if let Some(parent) = self.path.parent() {
            // 置き換えは済んでいる。ここで失敗にすると、書けた内容を呼び出し側が
            // 書けなかったものとして扱う。
            if let Err(err) = sync_dir(parent).await {
                tracing::warn!(%err, path = %self.path.display(), "タグの記録の置き換えを同期できませんでした");
            }
        }
        Ok(())
    }

    /// 索引を解析できないなら、その原因を返す。読み取りそのものの失敗（装置の誤り、
    /// 権限の不足など）は、内容は無事かもしれないので `Err`。
    pub(super) async fn damage(&self) -> std::io::Result<Option<std::io::Error>> {
        match self.read().await {
            Ok(_) => Ok(None),
            Err(err) if err.kind() == std::io::ErrorKind::InvalidData => Ok(Some(err)),
            Err(err) => Err(err),
        }
    }

    /// 壊れた索引を `index.json.broken` に残し、`entries`（リポジトリ参照・タグ・
    /// ダイジェスト）から作り直す（REQ-0098）。退避先は 1 つだけで、前の分は
    /// 上書きする（繰り返し壊れても写しが増え続けないように）。壊れた索引は、
    /// 作り直した内容で置き換えるまで残すので、途中で停止しても次の起動でやり直す。
    pub(super) async fn rebuild(
        &self,
        entries: &[(String, String, String)],
    ) -> std::io::Result<()> {
        let broken = self.path.with_extension("json.broken");
        match tokio::fs::remove_file(&broken).await {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err),
            _ => {}
        }
        preserve(&self.path, &broken, |from, to| std::fs::hard_link(from, to)).await?;
        let mut index = IndexFile::default();
        let mut entries: Vec<_> = entries.to_vec();
        entries.sort();
        entries.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
        for (repository, tag, digest) in entries {
            index
                .manifests
                .push(descriptor(Self::ref_name(&repository, &tag), &digest));
        }
        self.write(&index).await
    }
}

async fn sync_dir(dir: &Path) -> std::io::Result<()> {
    tokio::fs::File::open(dir).await?.sync_all().await
}

/// `from` の内容を `to` に残す。ハードリンクを作れないファイルシステムでは、写して
/// 同期する。
async fn preserve(
    from: &Path,
    to: &Path,
    link: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    if link(from, to).is_ok() {
        return Ok(());
    }
    tokio::fs::copy(from, to).await?;
    tokio::fs::File::open(to).await?.sync_all().await
}

#[cfg(test)]
mod tests {
    use super::preserve;

    /// REQ-0098: ハードリンクを作れない時は、写して残す。
    #[tokio::test]
    async fn preserving_falls_back_to_a_copy_when_links_are_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to) = (dir.path().join("index.json"), dir.path().join("broken"));
        std::fs::write(&from, b"{broken").unwrap();
        preserve(&from, &to, |_, _| {
            Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
        })
        .await
        .unwrap();
        assert_eq!(std::fs::read(&to).unwrap(), b"{broken");
    }
}
