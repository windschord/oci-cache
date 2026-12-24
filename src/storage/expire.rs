//! 長く参照されないタグの記録の削除（REQ-0094）。
//!
//! タグ索引の項目がある間、そのタグから辿れるマニフェストは退避の対象にならない。
//! 最後に参照されてから保持期間を過ぎた項目を外し、内容を通常の退避（REQ-0023）の
//! 対象にする。ここでは内容を削除せず、回収の待ち行列にも積まない。
//!
//! タグの再検証状態（REQ-0107）は残す。指す内容が保存されている間は、拒否の導出
//! （REQ-0093 / REQ-0104）が引き続き辿れ、上流に届かない時は stale で返せる
//! （REQ-0014）。内容が退避されれば、記録の整理（REQ-0082）が削除する。
//!
//! 拒否リストに登録されたリポジトリ参照・タグの記録は外さない。拒否の導出が
//! 終わっていない内容を、手元に残すため。
//!
//! 参照の記録と削除の判定は、どちらもタグ索引の排他の中で行う。判定の後に参照された
//! タグは、参照した側が記録し直すので残る。

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::access_index::tag_key;
use super::{Layout, PruneStage};

/// 保持期間の既定値（REQ-0094）。
pub const DEFAULT_TAG_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// 壁時計と単調時計の進みの差がこれを超えたら、壁時計が飛んだとみなす。
const CLOCK_JUMP_TOLERANCE_MS: u64 = 60 * 60 * 1000;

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
    pub(super) fn record_tag_use(&self, upstream_id: &str, repository: &str, tag: &str) {
        self.access
            .record_tag_use(tag_key(upstream_id, repository, tag), self.wall_now_ms());
    }

    /// 稼働中に壁時計が飛んだ（時刻合わせなど）時は、記録した参照時刻を同じだけ
    /// ずらし、経過時間を保つ。停止中の飛びは、停止していた時間と区別できないので
    /// 扱わない。
    pub(super) fn correct_clock_jump(&self) {
        let mut anchor = self
            .clock_anchor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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
            self.access.shift_tag_uses(delta, now);
        }
        // 基準は、ずれを打ち消した時だけでなく毎回進める（時刻の微調整を積み上げない）。
        *anchor = (now, monotonic);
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
        let _guard = self.tag_write_lock.lock().await;
        let upstream_ids = match self.list_upstream_ids().await {
            Ok(ids) => ids,
            Err(err) => {
                tracing::warn!(%err, "上流のタグの記録の一覧を読めません");
                return 0;
            }
        };
        let now = self.wall_now_ms();
        let retention = u64::try_from(self.tag_retention.as_millis()).unwrap_or(u64::MAX);
        let mut present = HashSet::new();
        let mut all_readable = true;
        let mut removed = 0;
        for upstream_id in upstream_ids {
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
            for (repository, tag, _) in entries {
                let key = tag_key(&upstream_id, &repository, &tag);
                present.insert(key.clone());
                // 拒否している間は参照と同じに扱い、解除の後から数え直す。
                let guarded = self
                    .tag_guard
                    .as_ref()
                    .is_some_and(|guard| guard(&repository, &tag));
                match self.access.tag_use(&key) {
                    Some(used) if !guarded && used <= now => {
                        if now - used > retention {
                            expired.push((repository, tag));
                        }
                    }
                    _ => self.access.record_tag_use(key, now),
                }
            }
            if expired.is_empty() {
                continue;
            }
            self.at_prune_stage(PruneStage::ExpiredTagsJudged).await;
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
