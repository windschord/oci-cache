//! 起動時の保存内容の検査と修復のうち、上流へ問い合わせずに済むもの
//! （REQ-0098 / REQ-0099）。
//!
//! 行うことは次の順で、配信を始める前に済ませる。
//!
//! 1. 解析できないタグ索引（`index.json`）を退避し、タグの再検証状態と保存内容から
//!    作り直す。作り直せなかったタグは、次の要求で記録し直される。読み取りそのもの
//!    に失敗した索引は、そのまま残して裏で読み直す。
//! 2. タグの記録と拒否リストから辿れるマニフェストを読み、保存名と内容が一致
//!    しないものを捨てる。装置の誤りで読めないものは、壊れた証拠が無いので残し、
//!    取り直せた時に置き換える。
//!
//! 捨てたもの、読めないもの、タグ索引が指すのに無いものは、呼び出し側が上流から
//! 取り直す。
//!
//! 捨てる時は `blobs/<algorithm>/<hex>` を `<hex>.damaged` へ改名する。1 回の操作で
//! 配信されなくなり、取り直し待ちの印も残る（空き容量は要らず、順序も無い）。印の
//! あるものは、取り直せたか、取り直せないと確かめられるまで回収を見送らせる。
//! 保存名ではないので、配信と回収の対象にも、退避の容量の合計にも、使用量の表示にも
//! 含まれない。壊れた内容を
//! 残したまま取り直しを待つ方式は、配信の経路がマニフェストの内容を照合しないので
//! 採らない。
//!
//! 読むのはマニフェスト（大きさは REQ-0087 の上限以下）だけで、config と層は
//! 読まない。層まで読むと起動が保存量に比例して延びるためで、層の破損は抜き取り
//! 検査（REQ-0077）が見つける。

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;

use super::{Layout, ReadFault, TagRoot, TagStateKey};
use crate::cache::ManifestDoc;
use crate::names::digest_matches;

/// 確かめる対象の（タグ索引が直接指すか, 取得元）。
type Target = (bool, BTreeSet<ManifestSource>);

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

/// 使えないタグ索引（[`Layout::faulty_tag_indexes`]）。
pub(crate) struct FaultyIndexes {
    /// 読み取れないか解析できない索引がある上流。上流の一覧そのものを読めない時は
    /// 空文字列を 1 つ持つ。
    pub upstream_ids: BTreeSet<String>,
    /// そのうち、解析できないものの数。
    pub broken: usize,
}

/// 見張る期限切れの記録のファイル。`.broken` は、不完全の印の終わりを知るために見る。
const EXPIRED_FILES: [&str; 3] = ["expired.json", "expired.json.bak", "expired.json.broken"];

/// ファイルごとの inode・大きさ・更新時刻。無ければ `None`。
type RecordStamps = [Option<(u64, u64, i64, i64, i64, i64)>; EXPIRED_FILES.len()];

/// 上流ごとの、前に読んだ時のファイルの情報と、正しかったか。
#[derive(Default)]
pub(super) struct RecordWatch {
    records: HashMap<String, (RecordStamps, bool)>,
    full_at: Option<Instant>,
}

/// [`Layout::repair_expired_records`] の結果。
#[derive(Default)]
pub(crate) struct ExpiredCheck {
    /// 壊れていた記録を直した。
    pub repaired: bool,
    /// 直せない記録が新しくできた。
    pub newly_faulty: bool,
    /// 直せていない記録がある。
    pub failing: bool,
}

/// 保存されているマニフェストを読んだ結果。
pub(crate) enum LocalManifest {
    /// 保存されていない。
    Absent,
    /// 保存名と内容が一致する。解析できれば解析結果を持つ。
    Intact(Option<ManifestDoc>),
    /// 読み直しても保存名と内容が一致しない。
    Mismatch,
    /// 装置の誤りで読めない。内容が壊れているとは限らない。
    DeviceError(std::io::Error),
    /// 大きさの上限を超える。上限の設定を下げただけかもしれない。
    Oversize,
    /// 権限の不足やファイル記述子の不足などで読めない。
    Unreadable(std::io::Error),
}

/// Linux の `EIO`。装置が内容を返せない。
const EIO: i32 = 5;

impl Layout {
    /// 壊れたタグ索引を作り直す（REQ-0098）。作り直した上流の数を返す。起動の時と、
    /// 起動の時に使えなかった索引の再試行で呼ぶ。再試行では `only` に起動の時に
    /// 使えなかった上流を渡し、後で壊れた索引は次の起動まで残す。
    ///
    /// 失敗しても起動は続ける。索引を使えない上流があるうちは、回収を見送り、退避は
    /// 再検証状態を代わりに使う（`compute_protected_set`）。
    pub async fn rebuild_broken_tag_indexes(&self, only: Option<&BTreeSet<String>>) -> usize {
        let upstream_ids = match self.list_record_upstream_ids().await {
            Ok(ids) => {
                self.clear_index_report("", "list");
                ids
            }
            Err(err) => {
                if self.first_index_report("", "list") {
                    tracing::error!(%err, "上流のタグの記録の一覧を読めず、壊れた記録を確かめられません");
                }
                return 0;
            }
        };
        let mut rebuilt = 0;
        for upstream_id in upstream_ids {
            if only.is_some_and(|only| !only.contains(&upstream_id)) {
                continue;
            }
            let _guard = self.tag_write_lock.lock().await;
            // 配信中にも作り直すので、排他の中で読む（直前に解決したタグを落とさない）。
            let states = self.tag_states_snapshot();
            self.check_expired_index(&upstream_id, &states).await;
            let index = match self.tag_index(&upstream_id) {
                Ok(index) => index,
                Err(err) => {
                    tracing::error!(upstream = %upstream_id, %err, "タグの記録の置き場を用意できません");
                    continue;
                }
            };
            let damage = match index.damage().await {
                Ok(None) => {
                    self.clear_tag_index_reports(&upstream_id);
                    continue;
                }
                Ok(Some(damage)) => damage,
                Err(err) => {
                    if self.first_index_report(&upstream_id, "unreadable") {
                        tracing::error!(
                            upstream = %upstream_id,
                            %err,
                            "タグの記録を読み取れません。壊れているとは限らないため残し、裏で読み直します"
                        );
                    }
                    continue;
                }
            };
            if self.first_index_report(&upstream_id, "broken") {
                tracing::error!(
                    upstream = %upstream_id,
                    error = %damage,
                    "タグの記録が壊れています。退避して作り直します"
                );
            }
            let mut entries = Vec::new();
            for state in states.iter().filter(|state| state.upstream == upstream_id) {
                let stored = match self.blobs.blob_path(&state.digest) {
                    // 有無を確かめられない時は、落とさない（指す先が無ければ取り直す）。
                    Ok(path) => tokio::fs::try_exists(&path).await.unwrap_or(true),
                    Err(_) => false,
                };
                // 捨てて取り直しを待つ内容のタグは残す（落とすと、健全な層が回収
                // される）。
                if stored || self.is_discarded(&state.digest) {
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
                    self.clear_tag_index_reports(&upstream_id);
                    tracing::warn!(
                        upstream = %upstream_id,
                        tags = entries.len(),
                        "タグの記録を作り直して修復しました。壊れた内容は index.json.broken に残します"
                    );
                }
                Err(err) => {
                    if self.first_index_report(&upstream_id, "rebuild") {
                        tracing::error!(
                            upstream = %upstream_id,
                            %err,
                            "タグの記録を作り直せませんでした。後でやり直します"
                        );
                    }
                }
            }
        }
        rebuilt
    }

    /// 期限切れの記録の分は、それ自身の確認で消す。
    fn clear_tag_index_reports(&self, upstream_id: &str) {
        self.lock_index_reports().retain(|(upstream, state)| {
            upstream != upstream_id || super::expire::EXPIRED_REPORTS.contains(state)
        });
    }

    fn lock_index_reports(&self) -> std::sync::MutexGuard<'_, HashSet<(String, &'static str)>> {
        self.index_reports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn clear_index_report(&self, upstream_id: &str, state: &'static str) {
        self.lock_index_reports()
            .remove(&(upstream_id.to_string(), state));
    }

    /// 同じ対象（上流かダイジェスト）の同じ状態を、戻るまで繰り返し知らせない
    /// （REQ-0100）。
    pub(super) fn first_index_report(&self, upstream_id: &str, state: &'static str) -> bool {
        self.lock_index_reports()
            .insert((upstream_id.to_string(), state))
    }

    /// 使えないタグ索引がある上流を返す。
    pub(crate) async fn faulty_tag_indexes(&self) -> FaultyIndexes {
        let mut faulty = FaultyIndexes {
            upstream_ids: BTreeSet::new(),
            broken: 0,
        };
        let Ok(upstream_ids) = self.list_upstream_ids().await else {
            faulty.upstream_ids.insert(String::new());
            return faulty;
        };
        for upstream_id in upstream_ids {
            let _guard = self.tag_write_lock.lock().await;
            let damage = match self.tag_index(&upstream_id) {
                Ok(index) => index.damage().await.map(|damage| damage.is_some()),
                Err(_) => Err(std::io::ErrorKind::Other.into()),
            };
            match damage {
                Ok(false) => continue,
                Ok(true) => faulty.broken += 1,
                Err(_) => {}
            }
            faulty.upstream_ids.insert(upstream_id);
        }
        faulty
    }

    /// 期限切れの記録を確かめ、壊れていれば作り直す（REQ-0094）。起動の時だけでなく
    /// 稼働中にも呼ぶ。タグ索引はここでは作り直さない。
    ///
    /// ファイルの情報（置き換え・大きさ・時刻）が前に正しいと確かめた時と同じ上流は
    /// 読み直さない。情報が変わらない壊れ方と読み取りの誤りのために、`full_after` が
    /// 経っていれば全て読み直す。直せていない記録は、`retry_failed` の時（間隔を
    /// 延ばしながら繰り返す巡回）か、ファイルの情報が変わった時に読み直す。作り直しは
    /// タグの排他の中で再検証状態を全て調べるため、定期の確認のたびには試さない。
    pub(crate) async fn repair_expired_records(
        &self,
        full_after: Duration,
        retry_failed: bool,
    ) -> ExpiredCheck {
        let mut check = ExpiredCheck::default();
        let mut watch = self.record_watch.lock().await;
        let upstream_ids = match self.list_record_upstream_ids().await {
            Ok(ids) => ids,
            Err(err) => {
                if self.first_index_report("", "list") {
                    tracing::error!(%err, "上流のタグの記録の一覧を読めず、壊れた記録を確かめられません");
                }
                return check;
            }
        };
        self.clear_index_report("", "list");
        let full = watch.full_at.is_none_or(|at| at.elapsed() >= full_after);
        if full {
            watch.full_at = Some(Instant::now());
        }
        for upstream_id in upstream_ids {
            // 読む前に取る（読んでいる間の変更を、次の回に見落とさない）。
            let seen = self.expired_stamps(&upstream_id).await;
            let previous = watch.records.get(&upstream_id);
            let was_sound = previous.is_none_or(|(_, sound)| *sound);
            let unchanged = previous.is_some_and(|(stamps, _)| *stamps == seen);
            if !full && unchanged && (was_sound || !retry_failed) {
                check.failing |= !was_sound;
                continue;
            }
            let _guard = self.tag_write_lock.lock().await;
            let damaged = !matches!(self.expired_index_damaged(&upstream_id).await, Ok(false));
            // 配信中にも作り直すので、排他の中で読む（直前に解決したタグを落とさない）。
            let states = if damaged {
                self.tag_states_snapshot()
            } else {
                Vec::new()
            };
            // 正しい記録でも呼ぶ（終わった不完全の印を外し、知らせを戻す）。
            self.check_expired_index(&upstream_id, &states).await;
            let sound =
                !damaged || matches!(self.expired_index_damaged(&upstream_id).await, Ok(false));
            check.repaired |= sound && (damaged || !was_sound);
            check.newly_faulty |= was_sound && !sound;
            check.failing |= !sound;
            // 直せなかった試み自身が書いたファイルは、変化と数えない。
            let seen = if sound {
                seen
            } else {
                self.expired_stamps(&upstream_id).await
            };
            watch.records.insert(upstream_id, (seen, sound));
        }
        check
    }

    fn tag_states_snapshot(&self) -> Vec<TagStateKey> {
        self.tag_state_records
            .as_ref()
            .map(|records| records.tag_states())
            .unwrap_or_default()
    }

    async fn expired_stamps(&self, upstream_id: &str) -> RecordStamps {
        let dir = self.root.join("upstreams").join(upstream_id);
        let mut stamps = RecordStamps::default();
        for (stamp, name) in stamps.iter_mut().zip(EXPIRED_FILES) {
            // 無いことと調べられないことは区別しない（どちらも読んで確かめる側が扱う）。
            *stamp = tokio::fs::metadata(dir.join(name)).await.ok().map(|meta| {
                (
                    meta.ino(),
                    meta.len(),
                    meta.mtime(),
                    meta.mtime_nsec(),
                    meta.ctime(),
                    meta.ctime_nsec(),
                )
            });
        }
        stamps
    }

    /// タグの記録、`denied`（拒否リストのダイジェスト）、捨てた印から辿れる
    /// マニフェストを確かめ、壊れたものを捨てて、取り直しが要るものを返す
    /// （REQ-0099）。
    pub async fn discard_damaged_manifests(&self, denied: &[String]) -> Vec<DamagedManifest> {
        let (recorded, _) = self.recorded_roots().await;
        let mut targets = BTreeMap::new();
        for (_, root) in &recorded {
            if root.digest.is_empty() {
                continue;
            }
            let target: &mut Target = targets.entry(root.digest.clone()).or_default();
            target.0 |= root.indexed;
            target.1.extend(ManifestSource::of(root));
        }
        // 拒否したダイジェストは、マニフェストとして保存したものだけを読む。
        for digest in denied {
            if self.access.is_manifest(digest) {
                targets.entry(digest.clone()).or_default();
            }
        }
        // 前の起動で捨てて、取り直す前に止まったもの。
        match self.discarded_manifests().await {
            Ok(discarded) => {
                for digest in discarded {
                    targets.entry(digest).or_default();
                }
            }
            Err(err) => tracing::error!(%err, "取り直しを待つ内容の一覧を読めません"),
        }
        self.discard_damaged_from(targets).await
    }

    /// `digest` とそこから辿れるマニフェストを確かめる。取り直した親から、保存済みの
    /// 子が新しく辿れるようになった時に使う（REQ-0099）。
    pub(crate) async fn discard_damaged_below(
        &self,
        digest: &str,
        sources: &[ManifestSource],
    ) -> Vec<DamagedManifest> {
        let sources = sources.iter().cloned().collect();
        self.discard_damaged_from(BTreeMap::from([(digest.to_string(), (false, sources))]))
            .await
    }

    async fn discard_damaged_from(
        &self,
        mut targets: BTreeMap<String, Target>,
    ) -> Vec<DamagedManifest> {
        let mut queue: Vec<String> = targets.keys().cloned().collect();
        // ダイジェスト → 子。確かめるのは 1 回だけで、取得元が増えた時は子へ伝え直す。
        let mut checked: HashMap<String, Vec<String>> = HashMap::new();
        let mut damaged: HashSet<String> = HashSet::new();
        while let Some(digest) = queue.pop() {
            let (indexed, sources) = targets.get(&digest).cloned().unwrap_or_default();
            if !checked.contains_key(&digest) {
                let expects_manifest = indexed || self.access.is_manifest(&digest);
                let (broken, children) = self.check_one(&digest, indexed, expects_manifest).await;
                if broken {
                    damaged.insert(digest.clone());
                }
                checked.insert(digest.clone(), children);
            }
            for child in &checked[&digest] {
                let new = !targets.contains_key(child);
                let target = targets.entry(child.clone()).or_default();
                let before = target.1.len();
                target.1.extend(sources.iter().cloned());
                if new || target.1.len() > before {
                    queue.push(child.clone());
                }
            }
        }
        targets
            .into_iter()
            .filter(|(digest, _)| damaged.contains(digest))
            .map(|(digest, (_, sources))| DamagedManifest {
                digest,
                sources: sources.into_iter().collect(),
            })
            .collect()
    }

    /// 1 件を確かめて、壊れたものは捨てる。取り直しが要るかと、子を返す。
    async fn check_one(
        &self,
        digest: &str,
        indexed: bool,
        expects_manifest: bool,
    ) -> (bool, Vec<String>) {
        let broken = match self.inspect_manifest(digest).await {
            LocalManifest::Intact(Some(doc)) => {
                let children = doc.child_digests();
                // 内容があるのに印が残るのは、取り直した記録を書き出す前に止まった
                // 場合がある。記録し直して、書き出してから印を消す。
                if self.is_discarded(digest) {
                    self.access.record_manifest(digest);
                    if let Err(err) = self.flush_access().await {
                        tracing::warn!(%digest, %err, "取り直した記録を書き出せません");
                        return (false, children);
                    }
                }
                self.clear_damage_marker(digest);
                return (false, children);
            }
            // 保存名と一致するので、上流が同じ内容を返す。取り直しても直らない
            // ため、捨てずに記録だけする（繰り返さない）。
            LocalManifest::Intact(None) => {
                self.clear_damage_marker(digest);
                if expects_manifest {
                    tracing::error!(
                        %digest,
                        "マニフェストを解析できません。上流から受け取ったままの内容なので、修復できません"
                    );
                }
                false
            }
            // 捨てられなくても、取り直して置き換える。
            LocalManifest::Mismatch => {
                self.discard_manifest(digest).await;
                true
            }
            LocalManifest::DeviceError(err) => {
                tracing::error!(
                    %digest,
                    %err,
                    "保存内容を読み取れません。壊れているとは限らないため残し、取り直せた時に置き換えます"
                );
                true
            }
            LocalManifest::Unreadable(err) => {
                tracing::error!(%digest, %err, "保存内容を読めません。内容の破損ではないため残します");
                false
            }
            LocalManifest::Absent if indexed => {
                tracing::error!(
                    %digest,
                    "タグの記録が指すマニフェストがありません。上流から取り直します"
                );
                true
            }
            // 前の起動で壊れていて捨てたものは、取得していない子とは区別する。
            // 子が無いのは普通（取得していないプラットフォーム）。再検証状態
            // だけが指すものは、退避されていることがある。
            LocalManifest::Absent => self.is_discarded(digest),
            LocalManifest::Oversize => false,
        };
        (broken, Vec::new())
    }

    /// 保存されているマニフェストを読んで確かめる。内容は変えない。
    pub(crate) async fn inspect_manifest(&self, digest: &str) -> LocalManifest {
        let Ok(path) = self.blobs.blob_path(digest) else {
            return LocalManifest::Absent;
        };
        let mut read = self.read_for_check(&path).await;
        // 一時的な読み違いで、健全な内容を捨てないように、一度だけ読み直す。
        if matches!(&read, Ok(Some(bytes)) if !digest_matches(digest, bytes)) {
            read = self.read_for_check(&path).await;
        }
        match read {
            Ok(Some(bytes)) if digest_matches(digest, &bytes) => {
                LocalManifest::Intact(ManifestDoc::parse(&bytes))
            }
            Ok(Some(_)) => LocalManifest::Mismatch,
            Ok(None) => LocalManifest::Oversize,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => LocalManifest::Absent,
            Err(err) if err.raw_os_error() == Some(EIO) => LocalManifest::DeviceError(err),
            Err(err) => LocalManifest::Unreadable(err),
        }
    }

    /// 上限以下の大きさなら内容を返す。超える時は `None`。
    async fn read_for_check(&self, path: &Path) -> std::io::Result<Option<Vec<u8>>> {
        if let Some(err) = self.read_fault.as_ref().and_then(|fault| fault(path)) {
            return Err(err);
        }
        let file = tokio::fs::File::open(path).await?;
        if file.metadata().await?.len() > self.max_manifest_bytes {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        file.take(self.max_manifest_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .await?;
        Ok(Some(bytes))
    }

    /// 内容が保存名と一致しないマニフェストを、`<hex>.damaged` へ改名して捨てる。
    /// 捨てたら `true`。改名できなければ内容は残り、呼び出し側が取り直して置き換える。
    pub(crate) async fn discard_manifest(&self, digest: &str) -> bool {
        let (Ok(path), Some(marker)) = (self.blobs.blob_path(digest), self.damage_marker(digest))
        else {
            return false;
        };
        let renamed = match self.remove_fault.as_ref().and_then(|fault| fault(&path)) {
            Some(err) => Err(err),
            None => tokio::fs::rename(&path, &marker).await,
        };
        if let Err(err) = renamed {
            // 巡回のたびに繰り返さない（REQ-0100）。
            if self.first_index_report(digest, "discard") {
                tracing::error!(%digest, %err, "保存名と内容が一致しない内容を捨てられませんでした");
            }
            return false;
        }
        self.access.remove(digest);
        // 改名を電源断の後も残す。
        if let Some(parent) = path.parent() {
            let synced = match tokio::fs::File::open(parent).await {
                Ok(dir) => dir.sync_all().await,
                Err(err) => Err(err),
            };
            if let Err(err) = synced {
                tracing::warn!(%digest, %err, "保存先の同期に失敗しました");
            }
        }
        tracing::error!(
            %digest,
            reason = "保存名と内容が一致しません",
            "壊れた保存内容を捨てました。上流から取り直します"
        );
        true
    }

    /// 捨てたマニフェストの置き場所（`<hex>.damaged`）。
    fn damage_marker(&self, digest: &str) -> Option<std::path::PathBuf> {
        let path = self.blobs.blob_path(digest).ok()?;
        Some(path.with_extension("damaged"))
    }

    /// 壊れていて捨てた内容で、まだ取り直せていないか。
    pub(crate) fn is_discarded(&self, digest: &str) -> bool {
        // 一覧（[`Layout::discarded_manifests`]）と同じく、名前があれば数える
        // （リンクは辿らない）。
        self.damage_marker(digest)
            .is_some_and(|path| path.symlink_metadata().is_ok())
    }

    /// 捨てて、まだ取り直せていないマニフェストの一覧。
    pub(crate) async fn discarded_manifests(&self) -> std::io::Result<Vec<String>> {
        let mut discarded = Vec::new();
        for algorithm in super::BLOB_ALGORITHMS {
            let dir = self.root.join("blobs").join(algorithm);
            let mut entries = match tokio::fs::read_dir(&dir).await {
                Ok(entries) => entries,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            while let Some(entry) = entries.next_entry().await? {
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(hex) = name.strip_suffix(".damaged") {
                    let digest = format!("{algorithm}:{hex}");
                    if crate::names::is_valid_digest(&digest) {
                        discarded.push(digest);
                    }
                }
            }
        }
        Ok(discarded)
    }

    /// 印が残らなければ `true`。
    pub(crate) fn clear_damage_marker(&self, digest: &str) -> bool {
        self.clear_index_report(digest, "discard");
        let Some(marker) = self.damage_marker(digest) else {
            return true;
        };
        match std::fs::remove_file(marker) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                if self.first_index_report(digest, "marker") {
                    tracing::warn!(%digest, %err, "取り直しの印を消せませんでした");
                }
                false
            }
            _ => {
                self.clear_index_report(digest, "marker");
                true
            }
        }
    }

    /// 回収してよいなら、回収の間だけ持つ巡回の排他を返す。次の間は回収しない
    /// （REQ-0099）。
    /// - 取り直しの巡回中（保存してから記録するまでの内容を読み落とさない）。
    /// - 作り直した索引で、マニフェストの記録が揃っていない（REQ-0105）。
    /// - 捨てて取り直しを待つマニフェストがあり、取り直せないとまだ確かめられて
    ///   いない（何を参照していたか分からない）。
    ///
    /// どれが辿れるかは判定しない。判定に穴があると、必要な層を失うため。
    pub(super) async fn collection_permit(
        &self,
    ) -> Result<Option<tokio::sync::MutexGuard<'_, ()>>, crate::cache::BlobFetchError> {
        let Ok(permit) = self.repair_pass.try_lock() else {
            return Ok(None);
        };
        if self.access.records_pending() {
            return Ok(None);
        }
        let discarded = self
            .discarded_manifests()
            .await
            .map_err(crate::cache::BlobFetchError::Io)?;
        let waiting: Vec<String> = {
            let missing = self.lock_missing();
            discarded
                .into_iter()
                // 取り直して記録した内容は、印が残っていても待たない。
                .filter(|digest| !missing.contains(digest) && !self.is_restored(digest))
                .collect()
        };
        if !waiting.is_empty() {
            // 回収のたびに繰り返し知らせない（REQ-0100）。
            if self.first_index_report("", "collection") {
                tracing::warn!(
                    waiting = ?waiting,
                    "取り直しを待つマニフェストがある間は、回収を見送ります"
                );
            }
            return Ok(None);
        }
        self.clear_index_report("", "collection");
        Ok(Some(permit))
    }

    /// 内容があり、マニフェストとして記録されている。
    fn is_restored(&self, digest: &str) -> bool {
        self.access.is_manifest(digest) && self.blob_path(digest).is_ok_and(|path| path.exists())
    }

    /// 取り直しの巡回を始める。返した値を持つ間は、回収しない。
    pub(crate) async fn lock_repair_pass(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.repair_pass.lock().await
    }

    /// 回収待ちが残っていれば、維持管理へもう一度知らせる。
    pub(crate) fn request_gc_if_pending(&self) {
        if !self.lock_pending().is_empty() {
            self.gc_requested.notify_one();
        }
    }

    /// 上流に繰り返し無いと答えられた、保存していないマニフェスト。回収では参照を
    /// 持たないものとして扱い、残ったタグの記録のために回収が止まり続けないように
    /// する（REQ-0099）。内容が保存し直されれば、次の回収から通常どおり辿る。
    pub(crate) fn mark_missing(&self, digest: &str) {
        self.lock_missing().insert(digest.to_string());
        // 見送っていた回収をやり直す。
        self.gc_requested.notify_one();
    }

    pub(crate) fn clear_missing(&self, digest: &str) {
        self.lock_missing().remove(digest);
    }

    pub(super) fn lock_missing(&self) -> std::sync::MutexGuard<'_, HashSet<String>> {
        self.known_missing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// 保存内容とタグ索引の読み取りを失敗させる（テスト用）。組み立ての途中で呼ぶこと。
    #[doc(hidden)]
    pub fn set_read_fault(&mut self, fault: ReadFault) {
        self.read_fault = Some(fault);
    }

    /// 保存内容の削除を失敗させる（テスト用）。組み立ての途中で呼ぶこと。
    #[doc(hidden)]
    pub(crate) fn set_list_fault(&mut self, fault: ReadFault) {
        self.list_fault = Some(fault);
    }

    pub fn set_remove_fault(&mut self, fault: ReadFault) {
        self.remove_fault = Some(fault);
    }

    /// 上流にも無いと繰り返し答えられたマニフェストを指すタグの記録を消す。指す先が
    /// `digest` のままで、実体が無く、`denied` が偽の時だけ消して `true`。これらは
    /// タグ索引の排他の中で確かめる（確かめてから消すまでの間に、内容が保存されたり
    /// 拒否が登録されたりした記録を消さない）。消している間に内容が保存された時は、
    /// 記録を戻して `false`（戻せなかった場合も `false` で、ログに残す。次の要求で
    /// 記録し直す）。読み書きの失敗は `Err`（呼び出し側は後でやり直す）。
    pub async fn forget_tag_if(
        &self,
        source: &ManifestSource,
        digest: &str,
        denied: impl FnOnce() -> bool,
    ) -> Result<bool, crate::cache::BlobFetchError> {
        let _guard = self.tag_write_lock.lock().await;
        // 実体が残っている（読めないだけの）内容を指す記録は、消さない。
        let exists = || async {
            match self.blobs.blob_path(digest) {
                Ok(path) => tokio::fs::try_exists(&path).await.unwrap_or(true),
                Err(_) => false,
            }
        };
        if exists().await || denied() {
            return Ok(false);
        }
        let index = self.tag_index(&source.upstream)?;
        let io = crate::cache::BlobFetchError::Io;
        let current = index
            .get(&source.repository, &source.tag)
            .await
            .map_err(io)?;
        if current.as_deref() != Some(digest) {
            return Ok(false);
        }
        index
            .remove(&source.repository, &source.tag)
            .await
            .map_err(io)?;
        // 内容の保存はこの排他を取らないので、確かめてから消すまでの間に保存され
        // うる。保存されていれば、記録を戻す。
        if !exists().await {
            return Ok(true);
        }
        if let Err(err) = index.put(&source.repository, &source.tag, digest).await {
            tracing::error!(
                %digest,
                upstream = %source.upstream,
                repository = %source.repository,
                tag = %source.tag,
                %err,
                "消したタグの記録を戻せませんでした。次の要求で記録し直します"
            );
        }
        Ok(false)
    }

    /// 手元で読めることを確かめたマニフェストを、保存の記録へ戻す。
    pub(crate) async fn record_restored(&self, digest: &str, size: u64) {
        match self.blobs.blob_path(digest) {
            Ok(path) => {
                self.access.record_stored_manifest(digest, size, &path);
            }
            Err(_) => self.record_hit(digest, size).await,
        }
        self.request_maintenance_if_over_capacity();
    }

    /// 保存先の空きが下限（REQ-0092）以上あるか。調べられない時は `true`。
    pub fn has_free_space(&self) -> bool {
        self.blobs
            .free_bytes()
            .is_none_or(|free| free > super::free_space_floor(self.capacity_bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(60 * 60);

    /// 上流 1 つの期限切れの記録を持つレイアウトと、その元のファイル。
    fn layout_with_broken_record() -> (tempfile::TempDir, Layout, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path(), None).unwrap();
        let upstream = dir.path().join("upstreams/docker.io");
        std::fs::create_dir_all(&upstream).unwrap();
        let record = upstream.join("expired.json");
        std::fs::write(&record, b"{broken").unwrap();
        (dir, layout, record)
    }

    fn is_json(path: &std::path::Path) -> bool {
        serde_json::from_slice::<serde_json::Value>(&std::fs::read(path).unwrap()).is_ok()
    }

    /// 直せない記録は、定期の確認では試し直さず、再試行の巡回かファイルの変化で
    /// 試し直す（REQ-0094）。
    #[tokio::test]
    async fn a_failing_record_is_retried_only_by_a_retry_or_a_change() {
        for by_change in [false, true] {
            let (_dir, layout, record) = layout_with_broken_record();
            // 一時ファイルの名前にディレクトリを置き、書き込みを失敗させる。
            let blocker = record.with_extension("json.tmp");
            std::fs::create_dir(&blocker).unwrap();
            let first = layout.repair_expired_records(HOUR, false).await;
            assert!(first.newly_faulty && first.failing);
            std::fs::remove_dir(&blocker).unwrap();

            let watched = layout.repair_expired_records(HOUR, false).await;
            assert!(!watched.repaired && watched.failing);
            assert!(!is_json(&record));

            if by_change {
                std::fs::write(&record, b"{broken again").unwrap();
            }
            let retried = layout.repair_expired_records(HOUR, !by_change).await;
            assert!(retried.repaired && !retried.failing);
            assert!(is_json(&record));
        }
    }

    /// 稼働中の破損は、ファイルの情報の変化か、間隔の長い全件の読み直しで見つける。
    #[tokio::test]
    async fn damage_is_found_by_file_information_or_by_the_full_read() {
        // ファイルの情報の変化（全件の読み直しはしない）。
        let (_dir, layout, record) = layout_with_broken_record();
        assert!(layout.repair_expired_records(HOUR, false).await.repaired);
        std::fs::write(&record, b"{broken").unwrap();
        assert!(layout.repair_expired_records(HOUR, false).await.repaired);
        assert!(is_json(&record));

        // 情報が変わらない破損（覚えている情報を破損後のものにする）。
        std::fs::write(&record, b"{broken").unwrap();
        let stamps = layout.expired_stamps("docker.io").await;
        let seen = (stamps, true);
        layout
            .record_watch
            .lock()
            .await
            .records
            .insert("docker.io".to_string(), seen);
        assert!(!layout.repair_expired_records(HOUR, false).await.repaired);
        assert!(!is_json(&record));
        assert!(
            layout
                .repair_expired_records(Duration::ZERO, false)
                .await
                .repaired
        );
        assert!(is_json(&record));
    }
}
