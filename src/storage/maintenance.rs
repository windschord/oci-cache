//! 保存領域の定期メンテナンス（REQ-0074 / REQ-0081）。
//!
//! クライアントからの要求の処理とは別のタスクで、次を周期的に行う。
//!
//! | 処理 | 周期 |
//! |---|---|
//! | アクセス記録の永続化 | 短い（`flush_interval`） |
//! | 容量超過の blob の退避（起動直後は索引の再構成も） | 短い（`evict_interval`）。容量超過の通知でも起動 |
//! | 取得途中の残骸（古い一時ファイル）の削除 | 1 時間（`temp_sweep_interval`）。長い周期の作業にも含まれる |
//! | タグから外れたマニフェストの回収、残骸の削除、記録の整理（REQ-0082）、索引の最適化 | 長い（`housekeeping_interval`）。回収はタグの置換・削除の通知でも起動 |
//!
//! マニフェストの回収を blob の退避と別の周期にしているのは、前者がタグ索引の
//! 排他とマニフェストの読み込みを伴い、後者より急がないため。
//!
//! 保存内容の抜き取り検査（REQ-0077）は、最大 1 GiB を読むため、上の手順とは
//! 独立したタスクで `integrity_interval` ごとに行う。同じタスクで行うと、読んでいる
//! 間はアクセス記録の書き出しも退避も止まってしまう。
//!
//! 通知による起動は、前回の起動から `min_gap` 以上空ける。容量を満たせない状態
//! （保護対象だけで上限を超える）では参照のたびに通知が出るため、空振りが
//! 続く間は間隔を倍々に延ばす（上限 10 分）。間隔を待っている間も、周期の
//! 処理は止まらない。

use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::{interval, interval_at, sleep_until, Instant, MissedTickBehavior};

use super::Layout;

/// 維持管理の周期。
#[derive(Debug, Clone, Copy)]
pub struct MaintenanceSchedule {
    /// アクセス記録を永続化する間隔。
    pub flush_interval: Duration,
    /// 容量超過の blob を退避する間隔。
    pub evict_interval: Duration,
    /// 回収・残骸の削除・索引の最適化の間隔。
    pub housekeeping_interval: Duration,
    /// 取得途中の残骸（古い一時ファイル）だけを削除する間隔。長い周期の作業を待たず、
    /// 中断された取得が残した一時ファイルが保存領域の空きを使い続けないようにする。
    pub temp_sweep_interval: Duration,
    /// 保存内容の抜き取り検査の間隔（REQ-0077）。
    pub integrity_interval: Duration,
    /// 通知による起動の最小の間隔。
    pub min_gap: Duration,
}

impl Default for MaintenanceSchedule {
    fn default() -> Self {
        Self {
            flush_interval: Duration::from_secs(30),
            evict_interval: Duration::from_secs(60),
            housekeeping_interval: Duration::from_secs(6 * 60 * 60),
            temp_sweep_interval: Duration::from_secs(60 * 60),
            integrity_interval: Duration::from_secs(6 * 60 * 60),
            min_gap: Duration::from_secs(10),
        }
    }
}

/// 通知による退避を、続けて空振りした時に空ける間隔の上限。
const MAX_EVICTION_BACKOFF: Duration = Duration::from_secs(10 * 60);

/// 維持管理のタスクを起動する。戻り値のハンドルを `abort` すると止まる。
///
/// 作業を行うタスクが panic で終わった場合は、`min_gap` を空けて起動し直す。
/// 誰も監視していないタスクが無音で止まると、退避も回収も行われなくなるため。
pub fn spawn_maintenance(layout: Arc<Layout>, schedule: MaintenanceSchedule) -> JoinHandle<()> {
    tokio::spawn(async move {
        // 検査（長く読む）は他の手順と独立して動かし、互いに止めない。
        // どちらかが panic しても、それぞれ別に起動し直す。
        tokio::join!(
            supervise(Arc::clone(&layout), schedule, |layout, schedule| {
                tokio::spawn(maintenance_loop(layout, schedule))
            }),
            supervise(layout, schedule, |layout, schedule| {
                tokio::spawn(integrity_loop(layout, schedule))
            }),
        );
    })
}

async fn supervise(
    layout: Arc<Layout>,
    schedule: MaintenanceSchedule,
    start: impl Fn(Arc<Layout>, MaintenanceSchedule) -> JoinHandle<()>,
) {
    loop {
        let mut worker = AbortOnDrop(start(Arc::clone(&layout), schedule));
        match (&mut worker.0).await {
            Err(err) if err.is_panic() => {
                tracing::error!(%err, "保存領域の維持管理のタスクが異常終了しました。起動し直します");
                tokio::time::sleep(schedule.min_gap).await;
            }
            _ => return,
        }
    }
}

/// 待っている間に取り消されたら、作業のタスクも止める。
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// 保存内容の抜き取り検査（REQ-0077）。起動の直後には行わない。
async fn integrity_loop(layout: Arc<Layout>, schedule: MaintenanceSchedule) {
    let mut ticker = interval_at(
        Instant::now() + schedule.integrity_interval,
        schedule.integrity_interval,
    );
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        match layout
            .verify_integrity_once(layout.integrity_budget_bytes())
            .await
        {
            Ok(report) => tracing::info!(
                checked = report.checked,
                checked_bytes = report.checked_bytes,
                corrupted = report.corrupted.len(),
                "保存内容の抜き取り検査を行いました"
            ),
            Err(err) => tracing::warn!(%err, "保存内容の抜き取り検査に失敗しました"),
        }
    }
}

async fn maintenance_loop(layout: Arc<Layout>, schedule: MaintenanceSchedule) {
    let mut flush = interval(schedule.flush_interval);
    let mut evict = interval(schedule.evict_interval);
    // 長い周期の作業は起動の直後には行わない（起動時の負荷を重ねない）。
    let mut housekeeping = interval_at(
        Instant::now() + schedule.housekeeping_interval,
        schedule.housekeeping_interval,
    );
    // 残骸の掃除。起動時には `Layout` の組み立てが済ませているので、最初は 1 周期後。
    let mut temp_sweep = interval_at(
        Instant::now() + schedule.temp_sweep_interval,
        schedule.temp_sweep_interval,
    );
    for ticker in [&mut flush, &mut evict, &mut housekeeping, &mut temp_sweep] {
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    }
    // 通知による起動が許される時刻。起動直後の周期の処理と重ねないため、
    // 起動から `min_gap` は待つ。
    let mut evict_allowed_at = Instant::now() + schedule.min_gap;
    let mut gc_allowed_at = Instant::now() + schedule.min_gap;
    let mut eviction_gap = schedule.min_gap;

    loop {
        tokio::select! {
            _ = flush.tick() => {
                if let Err(err) = layout.flush_access().await {
                    tracing::warn!(%err, "アクセス記録の永続化に失敗しました");
                }
            }
            _ = evict.tick() => {
                run_eviction(&layout).await;
            }
            _ = async {
                sleep_until(evict_allowed_at).await;
                layout.wait_for_maintenance_request().await;
            } => {
                let evicted = run_eviction(&layout).await;
                // 空振り（保護対象だけで上限を超えている等）が続く間は間隔を延ばす。
                eviction_gap = next_eviction_gap(eviction_gap, schedule.min_gap, evicted);
                evict_allowed_at = Instant::now() + eviction_gap;
            }
            _ = housekeeping.tick() => {
                run_housekeeping(&layout).await;
            }
            _ = temp_sweep.tick() => {
                match layout.sweep_temp_files_once().await {
                    Ok(0) => {}
                    Ok(removed) => tracing::info!(removed, "取得途中の残骸を削除しました"),
                    Err(err) => tracing::warn!(%err, "取得途中の残骸の削除に失敗しました"),
                }
            }
            _ = async {
                sleep_until(gc_allowed_at).await;
                layout.wait_for_gc_request().await;
            } => {
                // タグの更新は続けて起きやすいため、起動の間隔を空けてまとめて回収する。
                match layout.collect_pending_garbage().await {
                    Ok(collected) if !collected.is_empty() => {
                        tracing::info!(count = collected.len(), "タグから外れた内容を回収しました");
                    }
                    Ok(_) => {}
                    Err(err) => tracing::warn!(%err, "タグから外れた内容の回収に失敗しました"),
                }
                gc_allowed_at = Instant::now() + schedule.min_gap;
            }
        }
    }
}

/// 通知による退避の次の間隔。何も退避できなかった（空振り）なら倍にして
/// （上限 [`MAX_EVICTION_BACKOFF`]）、退避できたら `min_gap` へ戻す。
fn next_eviction_gap(current: Duration, min_gap: Duration, evicted: usize) -> Duration {
    if evicted == 0 {
        (current * 2).min(MAX_EVICTION_BACKOFF)
    } else {
        min_gap
    }
}

/// 退避を行い、退避した件数を返す（失敗は 0 件として扱う）。
async fn run_eviction(layout: &Layout) -> usize {
    match layout.run_maintenance_once().await {
        Ok(report) => {
            if !report.evicted.is_empty() {
                tracing::info!(
                    count = report.evicted.len(),
                    "容量超過のため blob を退避しました"
                );
            }
            report.evicted.len()
        }
        Err(err) => {
            tracing::warn!(%err, "保存領域の維持管理（退避）に失敗しました");
            0
        }
    }
}

async fn run_housekeeping(layout: &Layout) {
    match layout.run_housekeeping_once().await {
        Ok(report) => tracing::info!(
            collected = report.collected.len(),
            temp_files_removed = report.temp_files_removed,
            pruned_tag_states = report.pruned_tag_states,
            pruned_routes = report.pruned_routes,
            index_compacted = report.index_compacted,
            "保存領域の定期メンテナンスを行いました"
        ),
        Err(err) => tracing::warn!(%err, "保存領域の定期メンテナンスに失敗しました"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eviction_gap_doubles_while_nothing_can_be_evicted_and_resets_after_progress() {
        let min_gap = Duration::from_secs(10);
        let mut gap = min_gap;
        gap = next_eviction_gap(gap, min_gap, 0);
        assert_eq!(gap, Duration::from_secs(20));
        gap = next_eviction_gap(gap, min_gap, 0);
        assert_eq!(gap, Duration::from_secs(40));
        for _ in 0..20 {
            gap = next_eviction_gap(gap, min_gap, 0);
        }
        assert_eq!(gap, MAX_EVICTION_BACKOFF, "上限を超えて延びない");
        assert_eq!(next_eviction_gap(gap, min_gap, 3), min_gap);
    }
}
