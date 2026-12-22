//! 上流へ問い合わせる修復と、拒否の導出のやり直し（REQ-0099 / REQ-0101 / REQ-0102）。
//!
//! 修復の状態機械:
//!
//! ```text
//! 未修復 ──取得に成功──────────────→ 修復済み（拒否を導出し直す）
//!   │ └─上流に無い・匿名で取得できない→ 断念（起動し直すか、拒否を登録し直すまで）
//!   └───一時的な失敗──────────────→ 未修復のまま、間隔を倍々に延ばして再試行
//! ```
//!
//! 「未修復」は専用には保存しない。起動時に捨てた内容は主記憶の表に持ち、タグ
//! 索引が指すのに無いマニフェストと、「config と層も止める」拒否の未保存の子は、
//! 毎回の導出で数え直す。どちらも保存済みの記録から求まるので、途中で停止しても
//! 次の起動で同じ続きから始まる。
//!
//! 取得は `ManifestCache` を通すので、匿名の取得だけ（REQ-0013）、上流との通信の
//! 期限（REQ-0090）、大きさの上限（REQ-0087）、ダイジェストの照合がそのまま効く。

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use super::repository_denial::{extend_repository, extend_tag, stored_names};
use super::{upstream_error_status, AppState};
use crate::cache::BlobFetchError;
use crate::storage::{
    validate_value, DenyEntry, DenyError, DenyKind, ManifestSource, TagRoot, Walk,
};

/// 同時に取り直す数。利用者の要求より控えめにする（上流の回数制限と回線を使い
/// 切らない）。
const REPAIR_CONCURRENCY: usize = 2;
/// 1 回の巡回で取り直す数の上限。子を大量に並べたマニフェストリストがあっても、
/// 1 度に問い合わせ続けない。残りは次の巡回へ回す。
const MAX_FETCHES_PER_PASS: usize = 64;
/// 拒否の登録の応答が、子の取得を待つ上限。超えた分は裏で続ける。
const REGISTRATION_WAIT: Duration = Duration::from_secs(5);

/// 一時的な失敗の後の再試行の間隔。
#[derive(Debug, Clone, Copy)]
pub struct RepairSchedule {
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for RepairSchedule {
    fn default() -> Self {
        Self {
            // 止まった上流を叩き続けず、復旧の後は 1 時間以内に直る値。
            initial_backoff: Duration::from_secs(30),
            max_backoff: Duration::from_secs(60 * 60),
        }
    }
}

/// 1 回の巡回の結果。
#[derive(Debug, Clone, Default)]
pub struct RepairReport {
    /// 取り直したマニフェスト。
    pub fetched: Vec<String>,
    /// 取り直せないと分かって断念したマニフェスト。
    pub gone: Vec<String>,
    /// 後で再試行するものの数。
    pub waiting: usize,
    /// 上限を超えて次の巡回へ回した分がある。
    more: bool,
}

#[derive(Default)]
pub(crate) struct Repairs {
    /// 起動時に捨てた（または無かった）マニフェストと、その取得元。
    damaged: Mutex<BTreeMap<String, Vec<ManifestSource>>>,
    /// 一時的な失敗の回数。少ないものから取りに行き、失敗し続ける 1 件が同じ上流の
    /// 他の取り直しを塞ぎ続けないようにする。
    failures: Mutex<BTreeMap<String, u32>>,
    /// 断念したもの。
    gone: Mutex<BTreeSet<String>>,
    /// 同じ知らせを巡回のたびに繰り返さないための記録。
    reported: Mutex<HashSet<String>>,
    /// 登録が待つ上限の差し替え（テスト用）。
    registration_wait: Option<Duration>,
    /// 巡回は同時に 1 つだけ。
    pass: tokio::sync::Mutex<()>,
    wake: Notify,
}

impl Repairs {
    pub(crate) fn set_registration_wait(&mut self, wait: Duration) {
        self.registration_wait = Some(wait);
    }

    pub(crate) fn add_damaged(&self, digest: String, sources: Vec<ManifestSource>) {
        self.damaged.lock().unwrap().insert(digest, sources);
    }

    pub(crate) fn wake(&self) {
        self.wake.notify_one();
    }

    /// `key` を初めて知らせる時だけ `true`。
    fn first_time(&self, key: String) -> bool {
        self.reported.lock().unwrap().insert(key)
    }
}

/// `entry`（タグかリポジトリの拒否）の対象になる、記録済みのタグの指すもの。
fn roots_for(entry: &DenyEntry, recorded: &[(String, TagRoot)]) -> Vec<TagRoot> {
    let (repository, tag) = match entry.kind {
        DenyKind::Tag => match entry.value.rsplit_once(':') {
            Some((repository, tag)) => (repository, Some(tag)),
            None => return Vec::new(),
        },
        DenyKind::Repository => (entry.value.as_str(), None),
        DenyKind::Digest => return Vec::new(),
    };
    let names = stored_names(repository);
    recorded
        .iter()
        .filter(|(recorded_repository, root)| {
            names.contains(recorded_repository)
                && tag.is_none_or(|tag| root.label == format!("{recorded_repository}:{tag}"))
        })
        .map(|(_, root)| root.clone())
        .collect()
}

/// 拒否し切るために、まだ取得できていないマニフェスト。config と層を止める拒否
/// では、未保存の子と、再検証状態だけが指す未保存のものも数える。
fn unobtained(entry: &DenyEntry, walk: &Walk) -> BTreeMap<String, Vec<ManifestSource>> {
    let mut missing = walk.missing_roots.clone();
    if entry.include_layers {
        missing.extend(walk.missing_children.clone());
        missing.extend(walk.missing_revalidated.clone());
    }
    missing.retain(|digest, _| validate_value(DenyKind::Digest, digest).is_ok());
    missing
}

fn denials(state: &AppState) -> Vec<DenyEntry> {
    state
        .deny()
        .list()
        .into_iter()
        .filter(|entry| entry.kind != DenyKind::Digest)
        .collect()
}

/// 各拒否の、まだ取得できていないマニフェスト（一覧の表示と、登録の応答に使う）。
/// 保存済みの記録だけから求める。
pub(crate) async fn pending_manifests(
    state: &AppState,
    entries: &[DenyEntry],
) -> Vec<BTreeMap<String, Vec<ManifestSource>>> {
    if entries.iter().all(|entry| entry.kind == DenyKind::Digest) {
        return vec![BTreeMap::new(); entries.len()];
    }
    let (recorded, _) = state.layout().recorded_roots().await;
    let mut pending = Vec::with_capacity(entries.len());
    for entry in entries {
        let roots = roots_for(entry, &recorded);
        pending.push(if roots.is_empty() {
            BTreeMap::new()
        } else {
            unobtained(entry, &state.layout().walk_detail(roots).await)
        });
    }
    pending
}

/// 登録済みのタグとリポジトリの拒否の導出を揃え、まだ取得できていないマニフェスト
/// を返す（REQ-0101）。2 つ目は、読めないタグの記録があったか。
///
/// 導出を持たない版で登録した拒否と、書き込みの前に停止した分を補う。内容を
/// 読めないタグがあっても続ける（拒否の名前と読めた分は有効で、起動を止めると
/// 管理操作もできなくなる）。拒否リストへ書けない場合は、拒否が欠けたまま配信
/// しないよう誤りにする。
pub(crate) async fn derive_denials(
    state: &Arc<AppState>,
) -> Result<(BTreeMap<String, Vec<ManifestSource>>, bool), DenyError> {
    let entries = denials(state);
    let mut targets = BTreeMap::new();
    if entries.is_empty() {
        return Ok((targets, false));
    }
    // タグの記録は、拒否の数によらず一度だけ読む。
    let (recorded, unreadable_records) = state.layout().recorded_roots().await;
    for record in &unreadable_records {
        if state.repairs.first_time(record.label()) {
            tracing::error!(record = %record.label(), error = %record.error, "タグの記録を読めません。拒否した内容は、別の名前での取得を止め切れていない可能性があります");
        }
    }
    for entry in entries {
        let mut walk = state
            .layout()
            .walk_detail(roots_for(&entry, &recorded))
            .await;
        let supported = |digest: &String| validate_value(DenyKind::Digest, digest).is_ok();
        walk.contents.manifests.retain(supported);
        walk.contents.blobs.retain(supported);
        if !walk.unreadable.is_empty()
            && state
                .repairs
                .first_time(format!("unreadable:{}:{:?}", entry.value, walk.unreadable))
        {
            tracing::error!(
                target = %entry.value,
                tags = %walk.unreadable.join(", "),
                "拒否した対象の内容を読めないタグがあります。別の名前での取得を止め切れていない可能性があります"
            );
        }
        // 指定が無いのに層がこの拒否の由来を持つのは、指定を保存しない版の登録と
        // 見られる。推測で指定を付け足さず、そのまま残して知らせる。
        if !entry.include_layers
            && walk
                .contents
                .blobs
                .iter()
                .any(|digest| state.deny().has_source(digest, &entry.value))
            && state.repairs.first_time(format!("layers:{}", entry.value))
        {
            tracing::warn!(
                target = %entry.value,
                "config と層の一部が拒否されていますが、登録に「config と層も止める」の指定がありません。そのままにします。全て止めるには指定して登録し直してください"
            );
        }
        targets.extend(unobtained(&entry, &walk));
        match entry.kind {
            DenyKind::Repository => extend_repository(state, &entry.value, walk.contents).await?,
            DenyKind::Tag => {
                if let Some((repository, tag)) = entry.value.rsplit_once(':') {
                    extend_tag(state, repository, tag, walk.contents).await?;
                }
            }
            DenyKind::Digest => {}
        }
    }
    Ok((targets, !unreadable_records.is_empty()))
}

enum Fetched {
    Done,
    Gone,
    Later,
}

async fn fetch_one(
    state: &Arc<AppState>,
    digest: &str,
    sources: &[ManifestSource],
    blocked: &Mutex<HashSet<String>>,
) -> Fetched {
    // REQ-0092: 空きが下限を割っている間は保存しない。
    if !state.layout().has_free_space() {
        if state.repairs.first_time("free-space".to_string()) {
            tracing::warn!("保存領域の空きが下限を割っているため、取り直しを後に回します");
        }
        return Fetched::Later;
    }
    let mut tried = BTreeSet::new();
    let mut later = false;
    for source in sources {
        if !tried.insert((&source.upstream, &source.repository)) {
            continue;
        }
        let Some(upstream) = state.upstreams().find(&source.upstream) else {
            continue;
        };
        // この巡回で一時的に失敗した上流へは、重ねて問い合わせない。
        if blocked.lock().unwrap().contains(&source.upstream) {
            later = true;
            continue;
        }
        match state
            .manifest_cache()
            .restore(upstream, &source.repository, digest)
            .await
        {
            Ok(size) => {
                state.layout().record_hit(digest, size).await;
                tracing::warn!(%digest, upstream = %source.upstream, "保存内容を上流から取り直して修復しました");
                return Fetched::Done;
            }
            Err(err) if is_permanent(&err) => {}
            Err(err) => {
                later = true;
                *state
                    .repairs
                    .failures
                    .lock()
                    .unwrap()
                    .entry(digest.to_string())
                    .or_default() += 1;
                blocked.lock().unwrap().insert(source.upstream.clone());
                if state.repairs.first_time(format!("later:{digest}")) {
                    tracing::warn!(%digest, upstream = %source.upstream, %err, "保存内容を取り直せませんでした。後で再試行します");
                }
            }
        }
    }
    if later {
        Fetched::Later
    } else {
        Fetched::Gone
    }
}

/// 繰り返しても結果が変わらない失敗か。上流に無い、匿名では取得できない
/// （REQ-0013 により保存できない）、上限を超える（REQ-0087）。
fn is_permanent(err: &BlobFetchError) -> bool {
    upstream_error_status(err) == axum::http::StatusCode::NOT_FOUND
        || crate::cache::is_authorization_denial(err)
        || matches!(err, BlobFetchError::ManifestTooLarge { .. })
}

/// 修復と導出を 1 回巡回する。
pub(crate) async fn run_pass(state: Arc<AppState>) -> RepairReport {
    let _pass = state.repairs.pass.lock().await;
    let mut report = RepairReport::default();
    let (mut targets, unreadable_records) = match derive_denials(&state).await {
        Ok(derived) => derived,
        Err(err) => {
            tracing::error!(error = %err, "拒否の導出を保存できませんでした。後で再試行します");
            report.waiting = 1;
            return report;
        }
    };
    targets.extend(state.repairs.damaged.lock().unwrap().clone());
    {
        let gone = state.repairs.gone.lock().unwrap();
        targets.retain(|digest, _| !gone.contains(digest));
    }
    let mut targets: Vec<(String, Vec<ManifestSource>)> = targets.into_iter().collect();
    {
        let failures = state.repairs.failures.lock().unwrap();
        targets.sort_by_key(|(digest, _)| failures.get(digest).copied().unwrap_or(0));
    }
    report.more = targets.len() > MAX_FETCHES_PER_PASS;
    let held = targets.len().saturating_sub(MAX_FETCHES_PER_PASS);
    let blocked = Mutex::new(HashSet::new());
    let outcomes: Vec<(String, Vec<ManifestSource>, Fetched)> =
        futures_util::stream::iter(targets.into_iter().take(MAX_FETCHES_PER_PASS))
            .map(|(digest, sources)| {
                let (state, blocked) = (&state, &blocked);
                async move {
                    let outcome = fetch_one(state, &digest, &sources, blocked).await;
                    (digest, sources, outcome)
                }
            })
            .buffer_unordered(REPAIR_CONCURRENCY)
            .collect()
            .await;
    report.waiting = held + usize::from(unreadable_records);
    for (digest, sources, outcome) in outcomes {
        match outcome {
            Fetched::Done => {
                state.repairs.damaged.lock().unwrap().remove(&digest);
                state.repairs.failures.lock().unwrap().remove(&digest);
                report.fetched.push(digest);
            }
            Fetched::Gone => {
                give_up(&state, &digest, &sources).await;
                report.gone.push(digest);
            }
            Fetched::Later => report.waiting += 1,
        }
    }
    // 取り直した内容から、拒否を導出し直す（REQ-0101）。子の下の子が分かった時は
    // 次の巡回で取りに行く。
    if !report.fetched.is_empty() {
        match derive_denials(&state).await {
            Ok((next, _)) => {
                let gone = state.repairs.gone.lock().unwrap();
                // 取り直したばかりのものだけが残る場合は続けない（退避との繰り返しで、
                // 間を置かずに取り直し続けないように）。
                if next
                    .keys()
                    .any(|digest| !gone.contains(digest) && !report.fetched.contains(digest))
                    && report.waiting == 0
                {
                    report.more = true;
                }
            }
            Err(err) => {
                tracing::error!(error = %err, "拒否の導出を保存できませんでした。後で再試行します");
                report.waiting += 1;
            }
        }
    }
    report
}

async fn give_up(state: &Arc<AppState>, digest: &str, sources: &[ManifestSource]) {
    state
        .repairs
        .gone
        .lock()
        .unwrap()
        .insert(digest.to_string());
    state.repairs.damaged.lock().unwrap().remove(digest);
    tracing::error!(
        %digest,
        "上流から取得できないため修復できません。内容は捨てたままにします（拒否した対象の場合、その config と層は止め切れていない可能性があります）"
    );
    for source in sources {
        // 拒否しているタグの記録は残す。消すと、何が取得できていないかが一覧から
        // 分からなくなる。
        if state.upstreams().find(&source.upstream).is_none()
            || state.deny().is_repository_denied(&source.repository)
            || state.deny().is_tag_denied(&source.repository, &source.tag)
        {
            continue;
        }
        if state.layout().forget_tag_if(source, digest).await {
            tracing::warn!(
                upstream = %source.upstream,
                repository = %source.repository,
                tag = %source.tag,
                "修復できない内容を指すタグの記録を消しました。次の要求で記録し直します"
            );
        }
    }
}

/// 拒否の登録の直後に、足りないマニフェストの取得を始め、少しだけ待つ。
/// まだ取得できていない件数を返す。
pub(crate) async fn settle(state: &Arc<AppState>, entry: &DenyEntry) -> usize {
    let entries = std::slice::from_ref(entry);
    let missing = pending_manifests(state, entries).await.remove(0);
    if missing.is_empty() {
        return 0;
    }
    // 登録し直しは、断念したものをもう一度試す操作でもある。
    state
        .repairs
        .gone
        .lock()
        .unwrap()
        .retain(|digest| !missing.contains_key(digest));
    let pass = tokio::spawn(run_pass(state.clone()));
    // 上限を超えても取得は止めない（タスクは切り離されて続く）。
    let wait = state.repairs.registration_wait.unwrap_or(REGISTRATION_WAIT);
    let _ = tokio::time::timeout(wait, pass).await;
    state.repairs.wake();
    let left = pending_manifests(state, entries).await.remove(0).len();
    if left > 0 {
        tracing::warn!(
            target = %entry.value,
            pending = left,
            "拒否の対象のマニフェストの一部をまだ取得できていません。裏で再試行します"
        );
    }
    left
}

/// 停止で取り消された時に、実行中の巡回も止める。
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// 修復の巡回を裏で続ける。一時的な失敗が残る間は間隔を延ばしながら再試行し、
/// 何も残っていなければ、拒否の登録などの合図まで待つ。
pub(crate) fn spawn(
    state: Arc<AppState>,
    schedule: RepairSchedule,
    reports: Option<UnboundedSender<RepairReport>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut delay = schedule.initial_backoff;
        loop {
            // 巡回の異常終了で、以後の再試行まで止めない。
            let mut pass = AbortOnDrop(tokio::spawn(run_pass(state.clone())));
            let report = (&mut pass.0).await.unwrap_or_else(|err| {
                tracing::error!(%err, "保存内容の修復の処理が異常終了しました");
                RepairReport {
                    waiting: 1,
                    ..RepairReport::default()
                }
            });
            let progressed = !report.fetched.is_empty() || !report.gone.is_empty();
            if let Some(reports) = &reports {
                let _ = reports.send(report.clone());
            }
            if progressed {
                delay = schedule.initial_backoff;
                if report.more {
                    continue;
                }
            }
            if report.waiting > 0 {
                tokio::select! {
                    () = tokio::time::sleep(delay) => {
                        delay = (delay * 2).min(schedule.max_backoff);
                    }
                    () = state.repairs.wake.notified() => {}
                }
            } else {
                delay = schedule.initial_backoff;
                state.repairs.wake.notified().await;
            }
        }
    })
}
