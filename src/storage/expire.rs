//! 長く参照されないタグの記録の削除（REQ-0094）。
//!
//! タグ索引の項目がある間、そのタグから辿れるマニフェストは退避の対象にならない。
//! 最後に参照されてから保持期間を過ぎた項目を外し、内容を通常の退避（REQ-0023）の
//! 対象にする。ここでは内容を削除せず、回収の待ち行列にも積まない。外したタグが
//! 後で別の内容を指しても、以前の内容は回収の対象にならず、退避だけで消える。
//! 同じ内容を指すタグとして記録し直した後の置き換えは、通常のタグと同じで、回収の
//! 対象になる（REQ-0025）。
//!
//! 外す前に、タグから辿れる全ての内容のダイジェストを、タグ索引とは別の記録
//! （[`super::expired_index`]）に残す。後から登録する拒否は、内容が保存されている
//! 間、この記録から辿る。辿る先を確かめられないタグは外さない。
//!
//! タグの再検証状態（REQ-0107）は残すので、指す内容が保存されている間は、上流に
//! 届かない時に stale で返せる（REQ-0014）。内容が退避されれば、記録の整理
//! （REQ-0082）が削除する。
//!
//! 拒否リストに登録されたリポジトリ参照・タグの記録は外さない。拒否の導出が
//! 終わっていない内容を、手元に残すため。
//!
//! 経過にシステムが停止していた時間は含めない。動いていた時刻を、他の書き出しに
//! 合わせて（それが無ければ 1 時間ごとと通常の停止の時に）残し、起動時に、停止して
//! いた分だけ参照の時刻を進める。
//!
//! 参照の記録と削除の判定は、どちらもタグ索引の排他の中で行う。判定の後に参照された
//! タグは、参照した側が記録し直すので残る。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::access_index::tag_key;
use super::expired_index::{ExpiredIndex, ExpiredRecord, ExpiredTag};
use super::{Layout, PruneStage, TagRoot, TagStateKey};

/// 保持期間の既定値（REQ-0094）。
pub const DEFAULT_TAG_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// 壁時計と単調時計の進みの差がこれを超えたら、壁時計が飛んだとみなす。
const CLOCK_JUMP_TOLERANCE_MS: u64 = 60 * 60 * 1000;

/// 期限切れの記録の状態の知らせ（同じ状態は、戻るまで繰り返さない）。
pub(super) const EXPIRED_REPORTS: [&str; 5] = [
    "expired-broken",
    "expired-write",
    "expired-unreadable",
    "expired-incomplete",
    "expired-backfill",
];

/// これより短い停止は、数え方を直さない。
const DOWNTIME_TOLERANCE_MS: u64 = 60 * 1000;

/// リポジトリ参照とタグを受け取り、記録を外してはならないかを返す。
pub type TagGuard = Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;

impl Layout {
    pub fn set_tag_retention(&mut self, retention: Duration) {
        self.tag_retention = retention;
    }

    pub fn tag_retention(&self) -> Duration {
        self.tag_retention
    }

    /// 記録を外してはならないタグの判定を登録する（組み立ての時に 1 回）。
    pub fn set_tag_guard(&mut self, guard: TagGuard) {
        self.tag_guard = Some(guard);
    }

    /// 壁時計の現在時刻（UNIX 時刻・ミリ秒）。
    fn wall_now_ms(&self) -> u64 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        now.saturating_add_signed(self.clock_shift_ms.load(Ordering::SeqCst))
    }

    /// 壁時計を `delta_ms` だけ飛ばす（テスト用）。
    #[doc(hidden)]
    pub fn shift_clock_for_test(&self, delta_ms: i64) {
        self.clock_shift_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }

    /// 記録済みの全てのタグの参照から `elapsed` が経ったことにする（テスト用）。
    #[doc(hidden)]
    pub fn age_tags_for_test(&self, elapsed: Duration) {
        let delta = i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX);
        self.access.shift_tag_uses(-delta, self.wall_now_ms());
    }

    /// タグが参照されたことを記録する。呼び出し側はタグ索引の排他を持つこと。
    ///
    /// 時刻の変化を先に反映してから、同じ排他の中で記録する。記録した時刻は、後の
    /// 補正でずらさない（REQ-0094）。
    pub(super) fn record_tag_use(&self, upstream_id: &str, repository: &str, tag: &str) {
        let mut anchor = self.lock_clock_anchor();
        let now = self.correct_locked(&mut anchor);
        self.access
            .record_tag_use(tag_key(upstream_id, repository, tag), now);
    }

    /// タグが保持期間を過ぎたかを判定する。記録が無い、記録が現在より後、拒否中の
    /// タグは、今から数え直す。
    ///
    /// 時刻の変化の反映、現在時刻の取得、参照時刻の読み書きを同じ排他の中で行い、
    /// 補正の前後の時刻を比べない（REQ-0094）。
    fn judge_tag_use(&self, key: String, guarded: bool, retention_ms: u64) -> bool {
        let mut anchor = self.lock_clock_anchor();
        let now = self.correct_locked(&mut anchor);
        match self.access.tag_use(&key) {
            Some(used) if !guarded && used <= now => now - used > retention_ms,
            _ => {
                self.access.record_tag_use(key, now);
                false
            }
        }
    }

    /// 稼働中に壁時計が飛んだ（時刻合わせなど）時は、記録した参照時刻を同じだけ
    /// ずらし、経過時間を保つ。停止中の飛びは、停止していた時間と区別できないので
    /// 扱わない。
    pub(super) fn correct_clock_jump(&self) {
        let mut anchor = self.lock_clock_anchor();
        self.correct_locked(&mut anchor);
    }

    fn lock_clock_anchor(&self) -> std::sync::MutexGuard<'_, (u64, Instant)> {
        self.clock_anchor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// 基準からの飛びを打ち消し、基準を進めて、現在時刻を返す。
    fn correct_locked(&self, anchor: &mut (u64, Instant)) -> u64 {
        let (now, monotonic) = (self.wall_now_ms(), Instant::now());
        let elapsed = monotonic.saturating_duration_since(anchor.1).as_millis();
        let expected = anchor
            .0
            .saturating_add(u64::try_from(elapsed).unwrap_or(u64::MAX));
        if now.abs_diff(expected) > CLOCK_JUMP_TOLERANCE_MS {
            let delta = i64::try_from(now.abs_diff(expected)).unwrap_or(i64::MAX);
            let delta = if now > expected { delta } else { -delta };
            tracing::warn!(
                delta_ms = delta,
                "時刻が大きく変わりました。タグの参照時刻を同じだけずらします"
            );
            self.access.note_alive(now, Some(delta));
        }
        // 基準は、ずれを打ち消した時だけでなく毎回進める（時刻の微調整を積み上げない）。
        *anchor = (now, monotonic);
        now
    }

    /// 起動の時に、停止していた分（停止中の時刻の変更を含む）だけ参照の時刻を
    /// ずらし、経過に数えない。
    pub(super) fn resume_tag_clock(&self) {
        let Some(last) = self.access.last_alive() else {
            return;
        };
        // ずらした量と基準を、同じ読み取りの時刻にする。
        let mut anchor = self.lock_clock_anchor();
        let now = self.wall_now_ms();
        *anchor = (now, Instant::now());
        if now.abs_diff(last) > DOWNTIME_TOLERANCE_MS {
            let delta = i64::try_from(now.abs_diff(last)).unwrap_or(i64::MAX);
            let delta = if now > last { delta } else { -delta };
            self.access.note_alive(now, Some(delta));
        }
    }

    /// 時刻の変化を反映してから、動いていた時刻を次の書き出しに含める。
    ///
    /// 参照の時刻と同じ排他の中で、同じ読み取りの時刻を記録する（REQ-0094）。
    pub(super) fn note_alive(&self) {
        let mut anchor = self.lock_clock_anchor();
        let now = self.correct_locked(&mut anchor);
        self.access.note_alive(now, None);
    }

    /// 期限切れの記録を、拒否の導出の起点にする。2 つ目は、記録が不完全か
    /// （[`super::expired_index`]）。
    pub(super) async fn expired_roots(
        &self,
        upstream_id: &str,
    ) -> Result<(Vec<(String, TagRoot)>, bool), crate::cache::BlobFetchError> {
        let record = self
            .expired_index(upstream_id)
            .read()
            .await
            .map_err(crate::cache::BlobFetchError::Io)?;
        let mut roots = Vec::new();
        for entry in record.tags {
            let root = |digest: String, recorded_blobs: Vec<String>| {
                (
                    entry.repository.clone(),
                    TagRoot {
                        upstream: upstream_id.to_string(),
                        label: format!("{}:{}", entry.repository, entry.tag),
                        digest,
                        indexed: false,
                        recorded_blobs,
                    },
                )
            };
            roots.extend(
                entry
                    .manifests
                    .iter()
                    .map(|digest| root(digest.clone(), Vec::new())),
            );
            if !entry.blobs.is_empty() {
                roots.push(root(String::new(), entry.blobs.iter().cloned().collect()));
            }
        }
        Ok((roots, record.incomplete))
    }

    fn expired_index(&self, upstream_id: &str) -> ExpiredIndex {
        ExpiredIndex::new(
            &self.root.join("upstreams").join(upstream_id),
            upstream_id,
            Arc::clone(&self.access),
        )
    }

    /// 内容を保存しているか（取り直しを待つものを含む）。確かめられない時は `true`。
    pub(super) fn is_held_content(&self, digest: &str) -> bool {
        let Ok(path) = self.blobs.blob_path(digest) else {
            return false;
        };
        path.try_exists().unwrap_or(true) || self.is_discarded(digest)
    }

    /// 期限切れの記録を確かめる。元が壊れていれば作り直し、写しが元と違えば
    /// 書き直す。呼び出し側はタグ索引の排他を持つこと。
    pub(super) async fn check_expired_index(&self, upstream_id: &str, states: &[TagStateKey]) {
        let index = self.expired_index(upstream_id);
        match index.read_main().await {
            Ok(Some(record)) => self.sync_expired_copy(upstream_id, &index, record).await,
            Ok(None) => match index.has_copy() {
                Ok(true) => {
                    self.rebuild_expired_index(upstream_id, &index, states)
                        .await
                }
                // 印があれば、失われた記録。
                Ok(false) => match index.is_lost() {
                    Ok(true) => {
                        self.rebuild_expired_index(upstream_id, &index, states)
                            .await
                    }
                    Ok(false) => self.clear_expired_reports(upstream_id),
                    Err(err) => self.report_unreadable_expired(upstream_id, &err),
                },
                Err(err) => self.report_unreadable_expired(upstream_id, &err),
            },
            Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
                self.rebuild_expired_index(upstream_id, &index, states)
                    .await;
            }
            Err(err) => self.report_unreadable_expired(upstream_id, &err),
        }
    }

    /// 期限切れの記録に、直す必要があるものが残っているか。読めないものは
    /// `Err`、作り直すか写しを書き直すものは `Ok(true)`。
    pub(super) async fn expired_index_damaged(&self, upstream_id: &str) -> std::io::Result<bool> {
        let index = self.expired_index(upstream_id);
        let main = match index.read_main().await {
            Ok(Some(record)) => record,
            Ok(None) => return Ok(index.has_copy()? || index.is_lost()?),
            Err(err) if err.kind() == std::io::ErrorKind::InvalidData => return Ok(true),
            Err(err) => return Err(err),
        };
        match index.read_copy().await {
            Ok(copy) => Ok(copy != Some(main)),
            Err(err) if err.kind() == std::io::ErrorKind::InvalidData => Ok(true),
            Err(err) => Err(err),
        }
    }

    /// 元が正しい時に、写しを揃え、終わった不完全の印を外す。
    async fn sync_expired_copy(
        &self,
        upstream_id: &str,
        index: &ExpiredIndex,
        mut record: ExpiredRecord,
    ) {
        let ended = record.incomplete && !index.has_broken();
        record.incomplete &= !ended;
        let copy = match index.read_copy().await {
            Ok(copy) => copy,
            Err(err) if err.kind() == std::io::ErrorKind::InvalidData => None,
            Err(err) => return self.report_unreadable_expired(upstream_id, &err),
        };
        // 揃っていても、印が無ければ付ける（印を持たない版の記録、索引の作り直し）。
        let written = if ended || copy.as_ref() != Some(&record) {
            index.write(&record).await
        } else {
            index.mark(&record)
        };
        if let Err(err) = written {
            if self.first_index_report(upstream_id, "expired-write") {
                tracing::error!(upstream = %upstream_id, %err, "期限切れのタグの記録の写しか印を書けません。後でやり直します");
            }
            return;
        }
        if ended {
            tracing::info!(upstream = %upstream_id, "expired.json.broken が無いため、期限切れのタグの記録の不完全の印を外しました");
        }
        if record.incomplete {
            self.report_incomplete_expired(upstream_id);
        } else {
            self.clear_expired_reports(upstream_id);
        }
    }

    /// 壊れた記録を、写しとタグの再検証状態の和集合から作り直す。写しが読めない
    /// だけの時は、何も変えずに後でやり直す。
    async fn rebuild_expired_index(
        &self,
        upstream_id: &str,
        index: &ExpiredIndex,
        states: &[TagStateKey],
    ) {
        let mut record = match index.read_copy().await {
            Ok(Some(mut copy)) => {
                copy.incomplete &= index.has_broken();
                copy
            }
            // 写しも使えないので、外したタグの分を失った可能性がある。
            Ok(None) => ExpiredRecord {
                incomplete: true,
                ..ExpiredRecord::default()
            },
            Err(err) if err.kind() == std::io::ErrorKind::InvalidData => ExpiredRecord {
                incomplete: true,
                ..ExpiredRecord::default()
            },
            Err(err) => return self.report_unreadable_expired(upstream_id, &err),
        };
        if self.first_index_report(upstream_id, "expired-broken") {
            tracing::error!(upstream = %upstream_id, "期限切れのタグの記録が壊れているか、ありません。壊れた内容を残して作り直します");
        }
        let mut entries = Vec::new();
        for state in states.iter().filter(|state| state.upstream == upstream_id) {
            if !self.is_held_content(&state.digest) {
                continue;
            }
            if let Some(entry) = self
                .reach_of(&state.repository, &state.tag, &state.digest)
                .await
            {
                entries.push(entry);
            }
        }
        record.merge(entries);
        // 印を持つ記録より先に残す（印は、このファイルがある間だけ有効）。
        let rebuilt = match index.keep_broken().await {
            Ok(()) => index.write(&record).await,
            Err(err) => Err(err),
        };
        match rebuilt {
            Ok(()) => {
                self.clear_expired_reports(upstream_id);
                tracing::warn!(upstream = %upstream_id, tags = record.tags.len(), "期限切れのタグの記録を作り直しました。壊れた内容は expired.json.broken に残します");
                if record.incomplete {
                    self.report_incomplete_expired(upstream_id);
                }
            }
            Err(err) => {
                if self.first_index_report(upstream_id, "expired-write") {
                    tracing::error!(upstream = %upstream_id, %err, "期限切れのタグの記録を作り直せません。後でやり直します");
                }
            }
        }
    }

    fn report_unreadable_expired(&self, upstream_id: &str, err: &std::io::Error) {
        if self.first_index_report(upstream_id, "expired-unreadable") {
            tracing::error!(upstream = %upstream_id, %err, "期限切れのタグの記録を読み取れません。壊れているとは限らないため残し、後で読み直します");
        }
    }

    fn report_incomplete_expired(&self, upstream_id: &str) {
        if self.first_index_report(upstream_id, "expired-incomplete") {
            tracing::error!(upstream = %upstream_id, "期限切れのタグの記録は不完全です。タグとリポジトリの拒否が、一覧から外れたタグの内容に及ばない可能性があります。確認して expired.json.broken を消すまで、拒否の登録で知らせます");
        }
    }

    fn clear_expired_reports(&self, upstream_id: &str) {
        for state in EXPIRED_REPORTS {
            self.clear_index_report(upstream_id, state);
        }
    }

    /// タグから辿れる内容。辿る先を確かめられなければ `None`。
    async fn reach_of(&self, repository: &str, tag: &str, digest: &str) -> Option<ExpiredTag> {
        let walked = self
            .walk_detail(vec![TagRoot {
                upstream: String::new(),
                label: format!("{repository}:{tag}"),
                digest: digest.to_string(),
                indexed: true,
                recorded_blobs: Vec::new(),
            }])
            .await;
        // 子は一部だけを取得していてよいが、タグが直接指す内容が無ければ辿れない。
        (walked.unreadable.is_empty()
            && walked.missing_roots.is_empty()
            && walked.unusable.is_empty()
            && walked.unreadable_files.is_empty())
        .then(|| ExpiredTag {
            repository: repository.to_string(),
            tag: tag.to_string(),
            manifests: walked.contents.manifests.into_iter().collect(),
            blobs: walked.contents.blobs.into_iter().collect(),
        })
    }

    /// 期限切れの記録にあるうち、保存されていないダイジェストを上流ごとに調べる。
    /// 件数が多くなりうるので、タグ索引の排他の外で、専用のスレッドで確かめる。
    async fn absent_recorded_content(&self) -> HashMap<String, Vec<String>> {
        let mut recorded = Vec::new();
        for upstream_id in self.list_upstream_ids().await.unwrap_or_default() {
            let Ok(record) = self.expired_index(&upstream_id).read().await else {
                continue; // 読めないことは、起動時と拒否の登録で知らせる。
            };
            for digest in record
                .tags
                .into_iter()
                .flat_map(|entry| entry.manifests.into_iter().chain(entry.blobs))
            {
                let Ok(path) = self.blobs.blob_path(&digest) else {
                    continue;
                };
                recorded.push((upstream_id.clone(), digest, path));
            }
        }
        tokio::task::spawn_blocking(move || {
            let mut absent: HashMap<String, Vec<String>> = HashMap::new();
            for (upstream_id, digest, path) in recorded {
                if matches!(path.try_exists(), Ok(false)) {
                    absent.entry(upstream_id).or_default().push(digest);
                }
            }
            absent
        })
        .await
        .unwrap_or_default()
    }

    /// 期限切れの記録から、保存されなくなった内容を落とす。呼び出し側はタグ索引の
    /// 排他を持つこと。`absent` は排他の外で調べた結果で、その後に保存された内容を
    /// 落とさないように、保存の確定を止めて、確かめ直してから書き換える。
    async fn prune_expired_index(
        &self,
        upstream_id: &str,
        absent: &[String],
    ) -> std::io::Result<()> {
        if absent.is_empty() {
            return Ok(());
        }
        let _no_commits = self.blobs.commit_gate().exclude_commits().await;
        let gone: HashSet<&str> = absent
            .iter()
            .map(String::as_str)
            .filter(|digest| !self.is_held_content(digest))
            .collect();
        if gone.is_empty() {
            return Ok(());
        }
        self.at_prune_stage(PruneStage::ExpiredRecordJudged).await;
        let index = self.expired_index(upstream_id);
        let mut record = index.read().await?;
        for entry in &mut record.tags {
            entry
                .manifests
                .retain(|digest| !gone.contains(digest.as_str()));
            entry.blobs.retain(|digest| !gone.contains(digest.as_str()));
        }
        record
            .tags
            .retain(|entry| !entry.manifests.is_empty() || !entry.blobs.is_empty());
        index.write(&record).await
    }

    pub(super) fn new_clock_anchor() -> std::sync::Mutex<(u64, Instant)> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        std::sync::Mutex::new((now, Instant::now()))
    }

    /// REQ-0094: 保持期間を過ぎたタグの記録をタグ索引から外し、外した件数を返す。
    ///
    /// 参照時刻の記録が無いタグと、記録が現在より後のタグ（時計が戻った）は、今から
    /// 数え始める。取り直しの巡回中、記録が揃っていない間、取り直しを待つ内容がある
    /// 間は、回収（REQ-0025）と同じく何もしない。読めないタグ索引は変えない。
    pub async fn expire_tags(&self) -> usize {
        self.correct_clock_jump();
        let _permit = match self.collection_permit().await {
            Ok(Some(permit)) => permit,
            Ok(None) => return 0,
            Err(err) => {
                tracing::warn!(%err, "タグの記録の期限切れを確かめられません");
                return 0;
            }
        };
        let absent = self.absent_recorded_content().await;
        let _guard = self.tag_write_lock.lock().await;
        let upstream_ids = match self.list_upstream_ids().await {
            Ok(ids) => ids,
            Err(err) => {
                tracing::warn!(%err, "上流のタグの記録の一覧を読めません");
                return 0;
            }
        };
        let retention = u64::try_from(self.tag_retention.as_millis()).unwrap_or(u64::MAX);
        let mut present = HashSet::new();
        let mut all_readable = true;
        let mut removed = 0;
        for upstream_id in upstream_ids {
            let gone = absent.get(&upstream_id).map_or(&[][..], Vec::as_slice);
            if let Err(err) = self.prune_expired_index(&upstream_id, gone).await {
                tracing::warn!(upstream = %upstream_id, %err, "期限切れのタグの記録を整理できません");
            }
            let listed = match self.tag_index(&upstream_id) {
                Ok(index) => index
                    .list()
                    .await
                    .map(|entries| (index, entries))
                    .map_err(crate::cache::BlobFetchError::Io),
                Err(err) => Err(err),
            };
            let (index, entries) = match listed {
                Ok(listed) => listed,
                Err(err) => {
                    all_readable = false;
                    tracing::warn!(upstream = %upstream_id, %err, "タグの記録を読めません");
                    continue;
                }
            };
            let mut expired = Vec::new();
            let mut targets = BTreeMap::new();
            for (repository, tag, digest) in entries {
                let key = tag_key(&upstream_id, &repository, &tag);
                present.insert(key.clone());
                // 拒否している間は参照と同じに扱い、解除の後から数え直す。
                let guarded = self
                    .tag_guard
                    .as_ref()
                    .is_some_and(|guard| guard(&repository, &tag));
                if self.judge_tag_use(key, guarded, retention) {
                    targets.insert((repository.clone(), tag.clone()), digest);
                    expired.push((repository, tag));
                }
            }
            // 辿る先を確かめられないタグは残す。
            let mut reached = Vec::new();
            let mut removable = Vec::new();
            for (repository, tag) in expired {
                let digest = &targets[&(repository.clone(), tag.clone())];
                if let Some(entry) = self.reach_of(&repository, &tag, digest).await {
                    reached.push(entry);
                    removable.push((repository, tag));
                }
            }
            let expired = removable;
            if expired.is_empty() {
                continue;
            }
            self.at_prune_stage(PruneStage::ExpiredTagsJudged).await;
            // 記録を残してから索引を消す（間で停止しても、辿れる状態を保つ）。
            if let Err(err) = self.expired_index(&upstream_id).add(reached).await {
                tracing::warn!(upstream = %upstream_id, %err, "期限切れのタグの記録を残せません");
                continue;
            }
            if let Err(err) = index.remove_all(&expired).await {
                tracing::warn!(upstream = %upstream_id, %err, "タグの記録を削除できません");
                continue;
            }
            for (repository, tag) in &expired {
                self.access
                    .forget_tag_use(&tag_key(&upstream_id, repository, tag));
            }
            removed += expired.len();
        }
        // タグ索引から別の経路で消えた分の時刻を残さない。
        if all_readable {
            self.access.retain_tag_uses(&present);
        }
        if removed > 0 {
            self.request_maintenance_if_over_capacity();
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY_MS: u64 = 24 * 60 * 60 * 1000;

    /// REQ-0094: 稼働時刻は、参照の時刻を直したのと同じ時刻で残す。時刻が変わった
    /// 直後に稼働時刻だけが進むと、強制終了の後の起動で差を戻せない。
    #[test]
    fn the_alive_time_is_recorded_on_the_same_clock_as_the_reference_times() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path(), None).unwrap();
        layout.record_tag_use("docker.io", "library/nginx", "a");
        layout.shift_clock_for_test(2 * i64::try_from(DAY_MS).unwrap());
        layout.note_alive();

        let used = layout
            .access
            .tag_use(&tag_key("docker.io", "library/nginx", "a"))
            .unwrap();
        let alive = layout.access.last_alive().unwrap();
        assert!(alive.abs_diff(used) < 60_000, "{used} {alive}");
    }
}
