//! 起動時の保存内容の検査と修復のうち、上流へ問い合わせずに済むもの
//! （REQ-0098 / REQ-0099）。
//!
//! 行うことは次の順で、配信を始める前に済ませる。
//!
//! 1. 壊れたタグ索引（`index.json`）を退避し、タグの再検証状態と保存内容から
//!    作り直す。作り直せなかったタグは、次の要求で記録し直される。
//! 2. タグの記録と拒否リストから辿れるマニフェストを読み、保存名と内容が一致
//!    しないもの・読めないものを捨てる。
//!
//! 捨てたものと、タグ索引が指すのに無いものは、呼び出し側が上流から取り直す。
//! 何を取り直すかは別に保存しない。タグ索引が指したまま実体が無いことが、
//! そのまま「未修復」の記録になり、途中で停止しても次の起動で見つかる。
//!
//! 読むのはマニフェスト（大きさは REQ-0087 の上限以下）だけで、config と層は
//! 読まない。層まで読むと起動が保存量に比例して延びるためで、層の破損は抜き取り
//! 検査（REQ-0077）が見つける。

use std::collections::{BTreeMap, HashSet};

use sha2::{Digest, Sha256, Sha512};
use tokio::io::AsyncReadExt;

use super::tag_index::is_damage;
use super::{Layout, TagRoot, TagStateKey};
use crate::cache::ManifestDoc;

/// マニフェストの取り直しの取得元。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ManifestSource {
    pub upstream: String,
    pub repository: String,
    pub tag: String,
}

impl ManifestSource {
    pub(super) fn of(root: &TagRoot) -> Option<Self> {
        let (repository, tag) = root.label.rsplit_once(':')?;
        (!root.upstream.is_empty()).then(|| Self {
            upstream: root.upstream.clone(),
            repository: repository.to_string(),
            tag: tag.to_string(),
        })
    }
}

/// 取り直しが要るマニフェスト。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DamagedManifest {
    pub digest: String,
    pub sources: Vec<ManifestSource>,
}

/// 1 件のマニフェストを確かめた結果。
enum Checked {
    /// 保存されていない。
    Absent,
    /// 壊れているので捨てた。
    Discarded,
    /// 保存名と一致する。子のダイジェストを持つ。
    Intact(Vec<String>),
    /// 確かめられないので、そのまま残す。
    Kept,
}

impl Layout {
    /// 壊れたタグ索引を作り直す（REQ-0098）。作り直した上流の数を返す。
    ///
    /// 失敗しても起動は続ける。索引が壊れたままの上流は、回収を見送り、退避は
    /// 再検証状態を代わりに使う（`compute_protected_set`）。
    pub async fn rebuild_broken_tag_indexes(&self) -> usize {
        let upstream_ids = match self.list_upstream_ids().await {
            Ok(ids) => ids,
            Err(err) => {
                tracing::error!(%err, "上流のタグの記録の一覧を読めず、壊れた記録を確かめられません");
                return 0;
            }
        };
        let states: Vec<TagStateKey> = self
            .tag_state_records
            .as_ref()
            .map(|records| records.tag_states())
            .unwrap_or_default();
        let mut rebuilt = 0;
        for upstream_id in upstream_ids {
            let _guard = self.tag_write_lock.lock().await;
            let index = match self.tag_index(&upstream_id) {
                Ok(index) => index,
                Err(err) => {
                    tracing::error!(upstream = %upstream_id, %err, "タグの記録の置き場を用意できません");
                    continue;
                }
            };
            let damage = match index.damage().await {
                Ok(None) => continue,
                Ok(Some(damage)) => damage,
                Err(err) => {
                    tracing::error!(
                        upstream = %upstream_id,
                        %err,
                        "タグの記録を読めません。内容の破損ではないため、そのまま残します"
                    );
                    continue;
                }
            };
            tracing::error!(
                upstream = %upstream_id,
                error = %damage,
                "タグの記録が壊れています。退避して作り直します"
            );
            let mut entries = Vec::new();
            for state in states.iter().filter(|state| state.upstream == upstream_id) {
                let stored = match self.blobs.blob_path(&state.digest) {
                    Ok(path) => tokio::fs::try_exists(&path).await.unwrap_or(false),
                    Err(_) => false,
                };
                if stored {
                    entries.push((
                        state.repository.clone(),
                        state.tag.clone(),
                        state.digest.clone(),
                    ));
                }
            }
            match index.rebuild(&entries).await {
                Ok(()) => {
                    rebuilt += 1;
                    tracing::warn!(
                        upstream = %upstream_id,
                        tags = entries.len(),
                        "タグの記録を作り直して修復しました。壊れた内容は index.json.broken に残します"
                    );
                }
                Err(err) => tracing::error!(
                    upstream = %upstream_id,
                    %err,
                    "タグの記録を作り直せませんでした。次の起動でやり直します"
                ),
            }
        }
        rebuilt
    }

    /// タグの記録と `denied`（拒否リストのダイジェスト）から辿れるマニフェストを
    /// 確かめ、壊れたものを捨てて、取り直しが要るものを返す（REQ-0099）。
    pub async fn discard_damaged_manifests(&self, denied: &[String]) -> Vec<DamagedManifest> {
        let (recorded, _) = self.recorded_roots().await;
        // ダイジェスト → (タグ索引が直接指すか, 取得元)
        let mut targets: BTreeMap<String, (bool, Vec<ManifestSource>)> = BTreeMap::new();
        for (_, root) in &recorded {
            let target = targets.entry(root.digest.clone()).or_default();
            target.0 |= root.indexed;
            target.1.extend(ManifestSource::of(root));
        }
        // 拒否したダイジェストは、マニフェストとして保存したものだけを読む。
        for digest in denied {
            if self.access.is_manifest(digest) {
                targets.entry(digest.clone()).or_default();
            }
        }

        let mut queue: Vec<String> = targets.keys().cloned().collect();
        let mut seen: HashSet<String> = queue.iter().cloned().collect();
        let mut damaged = Vec::new();
        while let Some(digest) = queue.pop() {
            let (indexed, sources) = targets.get(&digest).cloned().unwrap_or_default();
            let expects_manifest = indexed || self.access.is_manifest(&digest);
            match self.check_manifest(&digest, expects_manifest).await {
                Checked::Intact(children) => {
                    for child in children {
                        if seen.insert(child.clone()) {
                            targets.insert(child.clone(), (false, sources.clone()));
                            queue.push(child);
                        }
                    }
                }
                Checked::Discarded => damaged.push(DamagedManifest { digest, sources }),
                Checked::Absent if indexed => {
                    tracing::error!(
                        %digest,
                        "タグの記録が指すマニフェストがありません。上流から取り直します"
                    );
                    damaged.push(DamagedManifest { digest, sources });
                }
                // 子が無いのは普通（取得していないプラットフォーム）。再検証状態
                // だけが指すものは、退避されていることがある。
                Checked::Absent | Checked::Kept => {}
            }
        }
        damaged
    }

    async fn check_manifest(&self, digest: &str, expects_manifest: bool) -> Checked {
        let Ok(path) = self.blobs.blob_path(digest) else {
            return Checked::Kept;
        };
        let read = async {
            let file = tokio::fs::File::open(&path).await?;
            if file.metadata().await?.len() > self.max_manifest_bytes {
                return Ok(None);
            }
            let mut bytes = Vec::new();
            file.take(self.max_manifest_bytes.saturating_add(1))
                .read_to_end(&mut bytes)
                .await?;
            Ok::<_, std::io::Error>(Some(bytes))
        };
        let reason = match read.await {
            Ok(Some(bytes)) if digest_matches(digest, &bytes) => {
                return match ManifestDoc::parse(&bytes) {
                    Some(doc) => Checked::Intact(doc.child_digests()),
                    None => {
                        // 保存名と一致するので、上流が同じ内容を返す。取り直しても
                        // 直らないため、捨てずに記録だけする（繰り返さない）。
                        if expects_manifest {
                            tracing::error!(
                                %digest,
                                "マニフェストを解析できません。上流から受け取ったままの内容なので、修復できません"
                            );
                        }
                        Checked::Kept
                    }
                };
            }
            // 上限を超える実体は、上限の設定を下げただけかもしれないので残す。
            Ok(None) => return Checked::Kept,
            Ok(Some(_)) => "保存名と内容が一致しません".to_string(),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Checked::Absent,
            Err(err) if is_damage(&err) => err.to_string(),
            // 権限の不足やファイル記述子の不足などは、内容の破損ではないので捨てない。
            Err(err) => {
                tracing::error!(%digest, %err, "保存内容を読めません。内容の破損ではないため残します");
                return Checked::Kept;
            }
        };
        match tokio::fs::remove_file(&path).await {
            Ok(()) => {
                self.access.remove(digest);
                tracing::error!(%digest, %reason, "壊れた保存内容を捨てました。上流から取り直します");
                Checked::Discarded
            }
            Err(err) => {
                tracing::error!(%digest, %reason, %err, "壊れた保存内容を捨てられませんでした");
                Checked::Kept
            }
        }
    }

    /// 上流にも無いマニフェストを指すタグの記録を消す。指す先が `digest` のままの
    /// 時だけ消し、消したら `true`。
    pub async fn forget_tag_if(&self, source: &ManifestSource, digest: &str) -> bool {
        let _guard = self.tag_write_lock.lock().await;
        let Ok(index) = self.tag_index(&source.upstream) else {
            return false;
        };
        let current = index.get(&source.repository, &source.tag).await;
        if !matches!(current, Ok(Some(ref current)) if current == digest) {
            return false;
        }
        index.remove(&source.repository, &source.tag).await.is_ok()
    }

    /// 保存先の空きが下限（REQ-0092）以上あるか。調べられない時は `true`。
    pub fn has_free_space(&self) -> bool {
        self.blobs
            .free_bytes()
            .is_none_or(|free| free > super::free_space_floor(self.capacity_bytes))
    }
}

fn digest_matches(digest: &str, content: &[u8]) -> bool {
    match digest.split_once(':') {
        Some(("sha256", hex_part)) => hex::encode(Sha256::digest(content)) == hex_part,
        Some(("sha512", hex_part)) => hex::encode(Sha512::digest(content)) == hex_part,
        _ => false,
    }
}
