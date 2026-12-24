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

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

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

#[derive(Default, Serialize, Deserialize)]
struct ExpiredFile {
    tags: Vec<ExpiredTag>,
}

pub(super) struct ExpiredIndex {
    path: PathBuf,
}

impl ExpiredIndex {
    /// `dir` は `upstreams/<id>/`。
    pub fn new(dir: &Path) -> Self {
        Self {
            path: dir.join("expired.json"),
        }
    }

    pub async fn read(&self) -> std::io::Result<Vec<ExpiredTag>> {
        match tokio::fs::read(&self.path).await {
            Ok(bytes) => serde_json::from_slice::<ExpiredFile>(&bytes)
                .map(|file| file.tags)
                .map_err(|err| std::io::Error::new(ErrorKind::InvalidData, err)),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            Err(err) => Err(err),
        }
    }

    /// `added` を、同じタグの記録とまとめて加える。
    pub async fn add(&self, added: Vec<ExpiredTag>) -> std::io::Result<()> {
        let mut tags = self.read().await?;
        for new in added {
            match tags
                .iter_mut()
                .find(|old| old.repository == new.repository && old.tag == new.tag)
            {
                Some(old) => {
                    old.manifests.extend(new.manifests);
                    old.blobs.extend(new.blobs);
                }
                None => tags.push(new),
            }
        }
        self.write(tags).await
    }

    /// 内容を同期してから置き換える（REQ-0098 のタグ索引と同じ）。空なら消す。
    pub async fn write(&self, tags: Vec<ExpiredTag>) -> std::io::Result<()> {
        if tags.is_empty() {
            return match tokio::fs::remove_file(&self.path).await {
                Err(err) if err.kind() != ErrorKind::NotFound => Err(err),
                _ => Ok(()),
            };
        }
        let content = serde_json::to_vec(&ExpiredFile { tags })
            .expect("ExpiredFile のシリアライズに失敗することはない");
        let tmp = self.path.with_extension("json.tmp");
        let mut file = tokio::fs::File::create(&tmp).await?;
        file.write_all(&content).await?;
        file.sync_all().await?;
        drop(file);
        tokio::fs::rename(&tmp, &self.path).await?;
        if let Some(dir) = self.path.parent() {
            tokio::fs::File::open(dir).await?.sync_all().await?;
        }
        Ok(())
    }

    /// 解析できない記録の写しを `expired.json.broken` に残す。元の記録は、作り直した
    /// 内容で置き換える（[`ExpiredIndex::write`]）まで残すので、途中で失敗や停止が
    /// あっても、次の起動で作り直せる。
    pub async fn keep_copy(&self) -> std::io::Result<()> {
        let broken = self.path.with_extension("json.broken");
        tokio::fs::copy(&self.path, &broken).await?;
        tokio::fs::File::open(&broken).await?.sync_all().await
    }
}
