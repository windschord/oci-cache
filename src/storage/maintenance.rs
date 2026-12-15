//! 保存領域の定期メンテナンス（REQ-0074 / REQ-0075）。
//!
//! クライアントからの要求の処理とは別のタスクで、次を周期的に行う。
//!
//! | 処理 | 周期 |
//! |---|---|
//! | アクセス記録の永続化 | 短い（`flush_interval`） |
//! | 容量超過の blob の退避（起動後の最初は索引の再構成） | 短い（`evict_interval`）。容量超過の通知でも起動 |
//! | タグから外れたマニフェストの回収、残骸の削除、索引の最適化 | 長い（`housekeeping_interval`）。回収はタグの置換・削除の通知でも起動 |
//!
//! マニフェストの回収を blob の退避と別の周期にしているのは、前者がタグ索引の
//! 排他とマニフェストの読み込みを伴い、後者より急がないため。通知による
//! 起動は `min_gap` 以上の間隔を空け、容量を満たせない状態（保護対象だけで
//! 上限を超える）で、参照のたびに維持管理が走り続けないようにする。

use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::{interval, interval_at, Instant, MissedTickBehavior};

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
    /// 通知による起動の最小の間隔。
    pub min_gap: Duration,
}

impl Default for MaintenanceSchedule {
    fn default() -> Self {
        Self {
            flush_interval: Duration::from_secs(30),
            evict_interval: Duration::from_secs(60),
            housekeeping_interval: Duration::from_secs(6 * 60 * 60),
            min_gap: Duration::from_secs(10),
        }
    }
}

/// 維持管理のタスクを起動する。戻り値のハンドルを `abort` すると止まる。
pub fn spawn_maintenance(layout: Arc<Layout>, schedule: MaintenanceSchedule) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut flush = interval(schedule.flush_interval);
        let mut evict = interval(schedule.evict_interval);
        // 長い周期の作業は起動の直後には行わない（起動時の負荷を重ねない）。
        let mut housekeeping = interval_at(
            Instant::now() + schedule.housekeeping_interval,
            schedule.housekeeping_interval,
        );
        for ticker in [&mut flush, &mut evict, &mut housekeeping] {
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        }

        loop {
            tokio::select! {
                _ = flush.tick() => {
                    if let Err(err) = layout.flush_access().await {
                        tracing::warn!(%err, "アクセス記録の永続化に失敗しました");
                    }
                }
                _ = evict.tick() => run_eviction(&layout).await,
                _ = layout.wait_for_maintenance_request() => {
                    run_eviction(&layout).await;
                    tokio::time::sleep(schedule.min_gap).await;
                }
                _ = housekeeping.tick() => run_housekeeping(&layout).await,
                _ = layout.wait_for_gc_request() => {
                    // タグの更新は続けて起きやすいため、少し待ってまとめて回収する。
                    tokio::time::sleep(schedule.min_gap).await;
                    match layout.collect_pending_garbage().await {
                        Ok(collected) if !collected.is_empty() => {
                            tracing::info!(count = collected.len(), "タグから外れた内容を回収しました");
                        }
                        Ok(_) => {}
                        Err(err) => tracing::warn!(%err, "タグから外れた内容の回収に失敗しました"),
                    }
                }
            }
        }
    })
}

async fn run_eviction(layout: &Layout) {
    match layout.run_maintenance_once().await {
        Ok(report) if !report.evicted.is_empty() => {
            tracing::info!(
                count = report.evicted.len(),
                "容量超過のため blob を退避しました"
            );
        }
        Ok(_) => {}
        Err(err) => tracing::warn!(%err, "保存領域の維持管理（退避）に失敗しました"),
    }
}

async fn run_housekeeping(layout: &Layout) {
    match layout.run_housekeeping_once().await {
        Ok(report) => tracing::info!(
            collected = report.collected.len(),
            temp_files_removed = report.temp_files_removed,
            index_compacted = report.index_compacted,
            "保存領域の定期メンテナンスを行いました"
        ),
        Err(err) => tracing::warn!(%err, "保存領域の定期メンテナンスに失敗しました"),
    }
}
