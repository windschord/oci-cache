//! 期限切れでタグ索引から外したタグが、辿っていた内容の記録（REQ-0094）。
//!
//! `upstreams/<id>/expired.json` に置く。`index.redb` を作り直しても、接続先の設定を
//! 変えて再検証状態を破棄しても残り、拒否の導出（REQ-0093 / REQ-0104）の起点になる。
//! タグ索引（`index.json`）とは別のファイルなので、一覧、タグの参照、退避の保護の
//! 対象にならない。
//!
//! 持つのはダイジェストだけで、保存されなくなった分は定期メンテナンスで落とす。
//! ダイジェストが 1 つでも保存されている間は項目が残る（ベース層を共有するタグの
//! 記録は、その層がある限り残る）。
//!
//! 写し `expired.json.bak` を持ち、書き込みは写し、元の順に行う（それぞれ置き換え）。
//! このため、索引から外したタグの分は、元と写しの両方に必ずある。元が壊れた時は、
//! 写しとタグの再検証状態の和集合から作り直す。項目が多い分には拒否が広くなるだけ
//! なので、写しが古くても害は無い。空になってもファイルは消さず、元だけが無いのは
//! 破損として扱う。
//!
//! 記録が空でない上流には、`index.redb` にも印を残す。元と写しが両方なくなっても
//! 印があれば、空ではなく失われた記録として扱う。印は、記録を空にして書けた時だけ
//! 外す。`index.redb` を作り直すと印は失われ、次に記録を確かめた時に付け直す。
//!
//! 元も写しも使えずに作り直した記録には、不完全の印（`incomplete`）を付ける。印は
//! 運用者が `expired.json.broken` を消すまで有効。

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use super::access_index::AccessIndex;

/// 1 つのタグが辿っていた内容。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct ExpiredTag {
    pub repository: String,
    pub tag: String,
    /// タグが指していたマニフェストと、その子。
    pub manifests: BTreeSet<String>,
    /// それらが指す config と層。
    pub blobs: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct ExpiredRecord {
    pub tags: Vec<ExpiredTag>,
    /// 一部を失った可能性がある（元も写しも使えずに作り直した）。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub incomplete: bool,
}

impl ExpiredRecord {
    /// 同じタグの項目はまとめて加える。
    pub fn merge(&mut self, added: Vec<ExpiredTag>) {
        for new in added {
            match self
                .tags
                .iter_mut()
                .find(|old| old.repository == new.repository && old.tag == new.tag)
            {
                Some(old) => {
                    old.manifests.extend(new.manifests);
                    old.blobs.extend(new.blobs);
                }
                None => self.tags.push(new),
            }
        }
    }
}

pub(super) struct ExpiredIndex {
    path: PathBuf,
    upstream_id: String,
    access: Arc<AccessIndex>,
}

impl ExpiredIndex {
    /// `dir` は `upstreams/<id>/`。
    pub fn new(dir: &Path, upstream_id: &str, access: Arc<AccessIndex>) -> Self {
        Self {
            path: dir.join("expired.json"),
            upstream_id: upstream_id.to_string(),
            access,
        }
    }

    /// 印があるのに、元も写しも無い（記録を失った）か。
    pub fn is_lost(&self) -> std::io::Result<bool> {
        Ok(self.access.has_expired_mark(&self.upstream_id)
            && !self.path.try_exists()?
            && !self.copy_path().try_exists()?)
    }

    /// `record` が空でなければ印を付け、空なら外す。
    pub fn mark(&self, record: &ExpiredRecord) -> std::io::Result<()> {
        let held = !record.tags.is_empty() || record.incomplete;
        self.access
            .set_expired_mark(&self.upstream_id, held)
            .map_err(std::io::Error::other)
    }

    fn copy_path(&self) -> PathBuf {
        self.path.with_extension("json.bak")
    }

    fn broken_path(&self) -> PathBuf {
        self.path.with_extension("json.broken")
    }

    /// 記録を読む。どちらのファイルも無く、印も無ければ空。解析できないか、写しか
    /// 印があるのに元が無ければ `InvalidData`（作り直すまで、空とはみなさない）。
    pub async fn read(&self) -> std::io::Result<ExpiredRecord> {
        let mut record = match self.read_main().await? {
            Some(record) => record,
            None if self.copy_path().try_exists()? => {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    "写しがあるのに記録がありません",
                ))
            }
            None if self.is_lost()? => {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    "記録も写しも失われています",
                ))
            }
            None => ExpiredRecord::default(),
        };
        record.incomplete &= self.has_broken();
        Ok(record)
    }

    /// 元のファイルをそのまま読む。無ければ `None`。
    pub async fn read_main(&self) -> std::io::Result<Option<ExpiredRecord>> {
        read_file(&self.path).await
    }

    /// 写しをそのまま読む。無ければ `None`。
    pub async fn read_copy(&self) -> std::io::Result<Option<ExpiredRecord>> {
        read_file(&self.copy_path()).await
    }

    pub fn has_copy(&self) -> std::io::Result<bool> {
        self.copy_path().try_exists()
    }

    /// 不完全の印を終わらせる操作（`expired.json.broken` の削除）がされていないか。
    /// 確かめられない時は、残っているとみなす。
    pub fn has_broken(&self) -> bool {
        !matches!(self.broken_path().try_exists(), Ok(false))
    }

    /// `added` を、同じタグの記録とまとめて加える。
    pub async fn add(&self, added: Vec<ExpiredTag>) -> std::io::Result<()> {
        let mut record = self.read().await?;
        record.merge(added);
        self.write(&record).await
    }

    /// 写し、元の順に、内容を同期してから置き換える（REQ-0098 のタグ索引と同じ）。
    /// 途中で失敗や停止があっても、写しが元より古くなることはない。印は最後に
    /// 付け外しする。
    pub async fn write(&self, record: &ExpiredRecord) -> std::io::Result<()> {
        let content =
            serde_json::to_vec(record).expect("ExpiredRecord のシリアライズに失敗することはない");
        replace(&self.copy_path(), &content).await?;
        replace(&self.path, &content).await?;
        self.mark(record)
    }

    /// 壊れた内容の写しを `expired.json.broken` に残す。元があれば元、無ければ写し。
    /// どちらも無ければ、空の `expired.json.broken` を置く（不完全の印を終わらせる
    /// 操作の対象にする）。元は、作り直した内容で置き換える（[`ExpiredIndex::write`]）まで残すので、
    /// 途中で失敗や停止があっても、次の回に作り直せる。
    pub async fn keep_broken(&self) -> std::io::Result<()> {
        let broken = self.broken_path();
        if let Some(dir) = broken.parent() {
            tokio::fs::create_dir_all(dir).await?;
        }
        match tokio::fs::copy(&self.path, &broken).await {
            Err(err) if err.kind() == ErrorKind::NotFound => {
                match tokio::fs::copy(self.copy_path(), &broken).await {
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        tokio::fs::File::create(&broken).await?;
                    }
                    copied => {
                        copied?;
                    }
                }
            }
            copied => {
                copied?;
            }
        }
        tokio::fs::File::open(&broken).await?.sync_all().await?;
        sync_parent(&broken).await
    }
}

async fn read_file(path: &Path) -> std::io::Result<Option<ExpiredRecord>> {
    match tokio::fs::read(path).await {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|err| std::io::Error::new(ErrorKind::InvalidData, err)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

async fn replace(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut file = tokio::fs::File::create(&tmp).await?;
    file.write_all(content).await?;
    file.sync_all().await?;
    drop(file);
    tokio::fs::rename(&tmp, path).await?;
    sync_parent(path).await
}

async fn sync_parent(path: &Path) -> std::io::Result<()> {
    match path.parent() {
        Some(dir) => tokio::fs::File::open(dir).await?.sync_all().await,
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 印は、空でない記録を書けた時に付き、空の記録を書けた時だけ外れる（REQ-0094）。
    #[tokio::test]
    async fn the_mark_follows_whether_the_record_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let access = Arc::new(AccessIndex::open(dir.path().join("index.redb")).unwrap());
        let index = ExpiredIndex::new(dir.path(), "docker.io", Arc::clone(&access));
        let tag = ExpiredTag {
            repository: "library/app".to_string(),
            tag: "a".to_string(),
            manifests: BTreeSet::from(["sha256:a".to_string()]),
            blobs: BTreeSet::new(),
        };
        index.add(vec![tag]).await.unwrap();
        drop((index, access));

        // 開き直しても印は残る。
        let access = Arc::new(AccessIndex::open(dir.path().join("index.redb")).unwrap());
        let index = ExpiredIndex::new(dir.path(), "docker.io", Arc::clone(&access));
        std::fs::remove_file(&index.path).unwrap();
        std::fs::remove_file(index.copy_path()).unwrap();
        assert_eq!(
            index.read().await.unwrap_err().kind(),
            ErrorKind::InvalidData
        );

        index.write(&ExpiredRecord::default()).await.unwrap();
        std::fs::remove_file(&index.path).unwrap();
        std::fs::remove_file(index.copy_path()).unwrap();
        assert_eq!(index.read().await.unwrap(), ExpiredRecord::default());
    }
}
