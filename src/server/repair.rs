//! 上流へ問い合わせる修復と、拒否の導出のやり直し（REQ-0099 / REQ-0101 / REQ-0102）。
//!
//! 修復の状態機械（断念はしない）:
//!
//! ```text
//! 未修復 ──取得に成功・読めた──────→ 修復済み（拒否を導出し直す）
//!   │ └─上流に無い・匿名で取得できない→ 最長の間隔で再試行を続ける
//!   └───一時的な失敗──────────────→ 間隔を倍々に延ばして再試行
//! ```
//!
//! 同じ答えが 3 回以上、2 時間以上にわたって続いた時だけ、次を行う。
//! - 404: そのダイジェストを指すタグの記録を消す（拒否中のタグは残す）。
//! - 404 か匿名の拒否: 回収で、そのマニフェストを参照を持たないものとして扱う。
//!
//! 回数と時刻は主記憶だけに持つので、起動し直すと数え直す。
//!
//! 「未修復」の一覧は保存しない。起動時に捨てた内容は主記憶の表に持ち、タグ
//! 索引が指すのに無いマニフェストと、「config と層も止める」拒否の未保存の子は、
//! 毎回の導出で数え直す。捨てた内容は印が残る（`crate::storage` の修復）ので、
//! 途中で停止しても次の起動で同じ続きから始まる。
//!
//! 取得は `ManifestCache` を通すので、匿名の取得だけ（REQ-0013）、上流との通信の
//! 期限（REQ-0090）、大きさの上限（REQ-0087）、ダイジェストの照合がそのまま効く。

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::repository_denial::{extend_repository, extend_tag, stored_names};
use super::{upstream_error_status, AppState};
use crate::cache::BlobFetchError;
use crate::storage::{
    validate_value, DenyEntry, DenyError, DenyKind, LocalManifest, ManifestSource, TagContents,
    TagRoot, Walk,
};
use oci_client::errors::OciDistributionError;

/// 同時に取り直す数。利用者の要求より控えめにする（上流の回数制限と回線を使い
/// 切らない）。
const REPAIR_CONCURRENCY: usize = 2;
/// 1 回の巡回で取り直す数の上限。子を大量に並べたマニフェストリストがあっても、
/// 1 度に問い合わせ続けない。残りは次の巡回へ回す。
const MAX_FETCHES_PER_PASS: usize = 64;
/// 拒否の登録の応答が、子の取得を待つ上限。超えた分は裏で続ける。
pub(crate) const REGISTRATION_WAIT: Duration = Duration::from_secs(5);
/// 同じ答えがこの回数以上、かつ [`CONFIRM_SPAN`] 以上にわたって続いたら、確かな
/// ものとする。1 回の誤った応答や、数分から 1 時間ほどの上流や中継の不調では
/// 達しない値（1 時間ごとの再試行で 3 回目が 2 時間後になる）。
const CONFIRM_COUNT: u32 = 3;
const CONFIRM_SPAN: Duration = Duration::from_secs(2 * 60 * 60);

/// 失敗の後の再試行の間隔。`max_backoff` は、上流に無い・匿名で取得できないと
/// 答えられたものの再試行の間隔にもなる。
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
    /// 修復できたマニフェスト（取り直したか、読めるようになった）。
    pub fetched: Vec<String>,
    /// この巡回で、上流に無いか匿名で取得できないと答えられたマニフェスト。
    pub unavailable: Vec<String>,
    /// 間隔を延ばしながら再試行するものの数。
    pub waiting: usize,
    /// 上流に無い・取得できないと答えられたものを、次に試すまでの時間。
    pub next_retry: Option<Duration>,
    /// 上限を超えて次の巡回へ回した分がある。
    more: bool,
}

/// 上流が対象について明確に答えた「取得できない」。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    NotFound,
    Denied,
    TooLarge,
}

impl Answer {
    fn describe(self) -> &'static str {
        match self {
            Answer::NotFound => "上流にありません（404）",
            Answer::Denied => "匿名では取得できません",
            Answer::TooLarge => "大きさの上限を超えます",
        }
    }
}

/// 同じ答えが続いた回数と、最初の時刻。
#[derive(Debug, Clone, Copy)]
struct Streak {
    count: u32,
    since: Instant,
}

impl Streak {
    fn starting(now: Instant) -> Self {
        Self {
            count: 0,
            since: now,
        }
    }

    fn confirmed(&self, now: Instant) -> bool {
        self.count >= CONFIRM_COUNT && now.duration_since(self.since) >= CONFIRM_SPAN
    }
}

/// 取得できないと答えられたマニフェストの状態。
struct Absence {
    /// 次に試す時刻。`None` は時刻を待たない（一時的な失敗があり、間隔を延ばす
    /// 再試行に任せる）。
    next_at: Option<Instant>,
    /// どの取得元も明確に答えた回数。
    definite: Streak,
    /// 取得元（上流とリポジトリ参照）ごとの、続いている 404。
    not_found: BTreeMap<(String, String), Streak>,
    /// 最後にログへ出した答え（変わった時だけ出す）。
    logged: Option<Answer>,
}

/// 登録の番号と、その登録の未完了のマニフェスト。
type PendingOf = (u64, Vec<String>);

#[derive(Default)]
pub(crate) struct Repairs {
    /// 起動時に捨てた（または無かった、読めなかった）マニフェストと、その取得元。
    damaged: Mutex<BTreeMap<String, Vec<ManifestSource>>>,
    /// 一時的な失敗の回数。少ないものから取りに行き、失敗し続ける 1 件が同じ上流の
    /// 他の取り直しを塞ぎ続けないようにする。
    failures: Mutex<BTreeMap<String, u32>>,
    /// 取得元ごとの一時的な失敗の回数（次に試す取得元を選ぶ）。
    source_failures: Mutex<BTreeMap<SourceKey, u32>>,
    absent: Mutex<BTreeMap<String, Absence>>,
    /// 拒否ごとの、登録の番号と、まだ取得できていないマニフェスト（一覧の表示に使う）。
    pending: Mutex<BTreeMap<(&'static str, String), PendingOf>>,
    /// 最後の巡回か登録で、読めないタグの記録があった。どの拒否の対象を指すかは
    /// 分からないので、全てのタグとリポジトリの拒否が未完了になる。
    unreadable_records: AtomicBool,
    /// 同じ知らせを巡回のたびに繰り返さないための記録。
    reported: Mutex<HashSet<String>>,
    /// 取得できないと答えられたものを次に試すまでの時間（`None` は既定）。
    retry_interval: Mutex<Option<Duration>>,
    /// 時計を進める量（テスト用）。
    clock_offset: Mutex<Duration>,
    /// 登録が待つ上限の差し替え（テスト用）。
    registration_wait: Mutex<Option<Duration>>,
    /// 直前の登録の待ちが時間切れになり、その後の巡回がまだ終わっていない。
    upstream_slow: AtomicBool,
    /// 使えないタグの記録がある上流。空でなければ裏でやり直す。
    faulty_indexes: Mutex<BTreeSet<String>>,
    /// 巡回は同時に 1 つだけ。
    pass: tokio::sync::Mutex<()>,
    wake: Notify,
}

fn pending_key(entry: &DenyEntry) -> (&'static str, String) {
    let kind = match entry.kind {
        DenyKind::Digest => "digest",
        DenyKind::Tag => "tag",
        DenyKind::Repository => "repository",
    };
    (kind, entry.value.clone())
}

impl Repairs {
    pub(crate) fn set_registration_wait(&self, wait: Duration) {
        *self.registration_wait.lock().unwrap() = Some(wait);
    }

    pub(crate) fn registration_wait(&self) -> Duration {
        self.registration_wait
            .lock()
            .unwrap()
            .unwrap_or(REGISTRATION_WAIT)
    }

    pub(crate) fn advance_clock(&self, by: Duration) {
        *self.clock_offset.lock().unwrap() += by;
    }

    fn now(&self) -> Instant {
        Instant::now() + *self.clock_offset.lock().unwrap()
    }

    pub(crate) fn add_damaged(&self, digest: String, sources: Vec<ManifestSource>) {
        merge_targets(
            &mut self.damaged.lock().unwrap(),
            BTreeMap::from([(digest, sources)]),
        );
    }

    pub(crate) fn set_faulty_indexes(&self, upstream_ids: BTreeSet<String>) {
        *self.faulty_indexes.lock().unwrap() = upstream_ids;
    }

    fn set_unreadable_records(&self, unreadable: bool) {
        self.unreadable_records.store(unreadable, Ordering::Relaxed);
    }

    /// 最後の巡回か登録で、読めないタグの記録があったか。
    pub(crate) fn has_unreadable_records(&self) -> bool {
        self.unreadable_records.load(Ordering::Relaxed)
    }

    pub(crate) fn wake(&self) {
        self.wake.notify_one();
    }

    /// `key` を初めて知らせる時だけ `true`。
    fn first_time(&self, key: String) -> bool {
        self.reported.lock().unwrap().insert(key)
    }

    /// 状態が戻ったものは、次に起きた時に改めて知らせる。
    fn forget_report(&self, key: &str) {
        self.reported.lock().unwrap().remove(key);
    }

    fn forget_reports_under(&self, prefix: &str) {
        self.reported
            .lock()
            .unwrap()
            .retain(|key| !key.starts_with(prefix));
    }

    /// まだ取得できていないものと、拒否に加え終えていないものを覚える。件数を返す。
    fn set_pending(
        &self,
        entry: &DenyEntry,
        missing: &BTreeMap<String, Vec<ManifestSource>>,
        mut uncommitted: BTreeSet<String>,
    ) -> usize {
        uncommitted.extend(missing.keys().cloned());
        let count = uncommitted.len();
        let mut pending = self.pending.lock().unwrap();
        let slot = pending.entry(pending_key(entry)).or_default();
        // 前の登録のための集計で、登録し直した分を上書きしない。
        if slot.0 <= entry.generation {
            *slot = (entry.generation, uncommitted.into_iter().collect());
        }
        count
    }

    /// 最後の巡回か登録で分かった、まだ取得できていないか拒否に加え終えていない
    /// マニフェスト。保存内容は
    /// 読まない。
    pub(crate) fn pending_of(&self, entry: &DenyEntry) -> Vec<String> {
        self.pending
            .lock()
            .unwrap()
            .get(&pending_key(entry))
            .filter(|(generation, _)| *generation == entry.generation)
            .map(|(_, manifests)| manifests.clone())
            .unwrap_or_default()
    }

    /// 解除された拒否の分を消す。
    pub(crate) fn retain_pending(&self, entries: &[DenyEntry]) {
        let keys: HashSet<_> = entries.iter().map(pending_key).collect();
        self.pending
            .lock()
            .unwrap()
            .retain(|key, _| keys.contains(key));
    }
}

/// 同じダイジェストの取得元は足し合わせる（上書きすると、取得できる取得元を
/// 試さなくなる）。
fn merge_targets(
    targets: &mut BTreeMap<String, Vec<ManifestSource>>,
    more: BTreeMap<String, Vec<ManifestSource>>,
) {
    for (digest, sources) in more {
        let known = targets.entry(digest).or_default();
        known.extend(sources);
        known.sort();
        known.dedup();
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

/// 拒否し切るために、まだ取得できていないか読めないマニフェスト。config と層を
/// 止める拒否では、未保存の子と、再検証状態だけが指す未保存のものも数える。
fn unobtained(entry: &DenyEntry, walk: &Walk) -> BTreeMap<String, Vec<ManifestSource>> {
    let mut missing = walk.missing_roots.clone();
    merge_targets(&mut missing, walk.unreadable_files.clone());
    if entry.include_layers {
        merge_targets(&mut missing, walk.missing_children.clone());
        merge_targets(&mut missing, walk.missing_revalidated.clone());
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

/// `walk` で分かった内容のうち、拒否し切れていないマニフェスト。この拒否の由来で
/// まだ拒否していないものを含むか、読めずに先を辿れないもの。
///
/// 内容は読み直さず、`walk` が読んだものだけで判断する。読み直す間に退避などで
/// 読めなくなると、「含むものが無い」と取り違える。
fn uncommitted(state: &AppState, entry: &DenyEntry, walk: &Walk) -> BTreeSet<String> {
    let committed = |digest: &String| {
        validate_value(DenyKind::Digest, digest).is_err()
            || state.deny().has_source(digest, &entry.value)
    };
    let mut found: BTreeSet<String> = walk
        .contents
        .manifests
        .iter()
        .filter(|digest| !committed(digest))
        .cloned()
        .collect();
    if entry.include_layers {
        found.extend(
            walk.leaves
                .iter()
                .filter(|(_, leaves)| !leaves.iter().all(committed))
                .map(|(manifest, _)| manifest.clone()),
        );
    }
    found.extend(walk.unusable.iter().cloned());
    found
}

/// この拒否の未完了（未取得と、拒否に加え終えていないもの）を数え直して覚える。
/// 件数と、未取得のダイジェストを返す。
async fn refresh_pending(state: &AppState, entry: &DenyEntry) -> (usize, BTreeSet<String>) {
    let (recorded, unreadable) = state.layout().recorded_roots().await;
    let roots = roots_for(entry, &recorded);
    let walk = if roots.is_empty() {
        Walk::default()
    } else {
        state.layout().walk_detail(roots).await
    };
    let missing = unobtained(entry, &walk);
    let uncommitted = uncommitted(state, entry, &walk);
    let count = state.repairs.set_pending(entry, &missing, uncommitted);
    // ここで数え直すのは 1 件の拒否だけなので、表示は消さない（消すのは、全ての
    // 拒否を導出し直す巡回）。
    if !unreadable.is_empty() {
        state.repairs.set_unreadable_records(true);
    }
    (count, missing.into_keys().collect())
}

/// 登録済みのタグとリポジトリの拒否の導出を揃え、まだ取得できていないマニフェスト
/// を返す（REQ-0101）。2 つ目は、読めないタグの記録があったか。
///
/// 導出を持たない版で登録した拒否と、書き込みの前に停止した分を補う。内容を
/// 読めないタグがあっても続ける（拒否の名前と読めた分は有効で、起動を止めると
/// 管理操作もできなくなる）。拒否リストへ書けない拒否があっても残りを続け、最初の
/// 誤りを返す。起動時は、拒否が欠けたまま配信しないようこの誤りで中止する。
pub(crate) async fn derive_denials(state: &Arc<AppState>) -> Derivation {
    // 登録の世代は、タグの記録を読む前に控える。読んだ後で解除と再登録があれば、
    // 読んだ内容は新しい登録のものではないので、書き込まない。
    let entries = denials(state);
    let mut derived = Derivation::default();
    state.repairs.retain_pending(&entries);
    if entries.is_empty() {
        return derived;
    }
    // タグの記録は、拒否の数によらず一度だけ読む。
    let (recorded, unreadable_records) = state.layout().recorded_roots().await;
    // 一覧の表示は、増える方はすぐに付け、消すのは導出を加え終えてからにする。
    if !unreadable_records.is_empty() {
        state.repairs.set_unreadable_records(true);
    }
    for record in &unreadable_records {
        if state.repairs.first_time(record.label()) {
            tracing::error!(record = %record.label(), error = %record.error, "タグの記録を読めません。拒否した内容は、別の名前での取得を止め切れていない可能性があります");
        }
    }
    state.run_repair_hook("derive").await;
    for entry in entries {
        let mut walk = state
            .layout()
            .walk_detail(roots_for(&entry, &recorded))
            .await;
        let supported = |digest: &String| validate_value(DenyKind::Digest, digest).is_ok();
        walk.contents.manifests.retain(supported);
        walk.contents.blobs.retain(supported);
        if walk.unreadable.is_empty() {
            state
                .repairs
                .forget_reports_under(&format!("unreadable:{}:", entry.value));
        } else if state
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
        let missing = unobtained(&entry, &walk);
        merge_targets(&mut derived.targets, missing.clone());
        let manifests = walk.contents.manifests.clone();
        let contents = TagContents {
            manifests: walk.contents.manifests.clone(),
            blobs: walk.contents.blobs.clone(),
        };
        let extended = match entry.kind {
            DenyKind::Repository => {
                extend_repository(state, &entry.value, entry.generation, contents).await
            }
            DenyKind::Tag => match entry.value.rsplit_once(':') {
                Some((repository, tag)) => {
                    extend_tag(state, repository, tag, entry.generation, contents).await
                }
                None => Ok(()),
            },
            DenyKind::Digest => Ok(()),
        };
        // 解除されたか登録し直された拒否の分は、覚えない。
        if state.deny().is_current(&entry) {
            // 書き込みに失敗した分も、未完了として一覧に出す。
            let uncommitted = uncommitted(state, &entry, &walk);
            state.repairs.set_pending(&entry, &missing, uncommitted);
        }
        if let Err(err) = extended {
            derived.failed.get_or_insert(err);
        }
        derived.held.extend(
            manifests
                .into_iter()
                .filter(|digest| !state.deny().has_source(digest, &entry.value)),
        );
    }
    derived.unreadable_records = !unreadable_records.is_empty();
    state
        .repairs
        .set_unreadable_records(derived.unreadable_records);
    derived
}

/// [`derive_denials`] の結果。
#[derive(Default)]
pub(crate) struct Derivation {
    /// 取り直すか読み直すマニフェストと、その取得元。
    targets: BTreeMap<String, Vec<ManifestSource>>,
    /// 拒否の対象から辿れるのに、拒否への追加を終えていないマニフェスト。共有の
    /// 保存先へ入れると別の名前で返るので、追加できるまで取り直さない（REQ-0101）。
    held: BTreeSet<String>,
    /// 読めないタグの記録があった。
    unreadable_records: bool,
    /// 拒否リストへ書けなかった最初の誤り。
    pub(crate) failed: Option<DenyError>,
}

/// 取得元が拒否しているリポジトリ参照かタグで、`digest` をまだ拒否していないか。
///
/// 親を辿れない間は、拒否の対象に含まれるかを確かめられないので、保存を控える。
/// 拒否していない取得元が他にあっても控える（保存した内容は全ての名前で共有する）。
fn held_by_source(state: &AppState, digest: &str, sources: &[ManifestSource]) -> bool {
    !state.deny().is_digest_denied(digest)
        && sources.iter().any(|source| {
            state.deny().is_repository_denied(&source.repository)
                || state.deny().is_tag_denied(&source.repository, &source.tag)
        })
}

/// 書き込めない状態が続く間は、一度だけ知らせる。
fn report_derive_failure(state: &AppState, err: &DenyError) {
    if state.repairs.first_time("derive".to_string()) {
        tracing::error!(error = %err, "拒否の導出を保存できませんでした。後で再試行します");
    }
}

/// 取得元（ダイジェスト、上流、リポジトリ参照）。
type SourceKey = (String, String, String);

/// 1 件の修復を試みた結果。
#[derive(Default)]
struct Attempt {
    done: bool,
    /// 後で結果が変わりうる失敗があった。
    later: bool,
    /// 取得元（上流とリポジトリ参照）ごとの明確な答え。
    answers: Vec<((String, String), Answer)>,
    /// 一時的に失敗した取得元。
    transient: Vec<(String, String)>,
}

async fn fetch_one(
    state: &Arc<AppState>,
    digest: &str,
    sources: &[ManifestSource],
    blocked: &Mutex<HashSet<String>>,
) -> Attempt {
    let mut attempt = Attempt::default();
    // 先に手元を読む。読めるようになっていれば、上流へ問い合わせない。
    match state.layout().inspect_manifest(digest).await {
        LocalManifest::Intact(_) => {
            if let Ok(path) = state.layout().blob_path(digest) {
                if let Ok(meta) = tokio::fs::metadata(path).await {
                    state.layout().record_restored(digest, meta.len()).await;
                }
            }
            tracing::warn!(%digest, "保存内容を読めることを確かめました");
            attempt.done = true;
            return attempt;
        }
        // 上限を下げただけかもしれないので、残して対象から外す。
        LocalManifest::Oversize => {
            attempt.done = true;
            return attempt;
        }
        LocalManifest::Mismatch => {
            state.layout().discard_manifest(digest).await;
            // 今回の取得が失敗しても、次の巡回で取り直す。
            state
                .repairs
                .add_damaged(digest.to_string(), sources.to_vec());
        }
        LocalManifest::Absent | LocalManifest::DeviceError(_) => {}
        LocalManifest::Unreadable(err) => {
            if state
                .repairs
                .first_time(format!("unreadable-file:{digest}"))
            {
                tracing::error!(%digest, %err, "保存内容を読めません。後で再試行します");
            }
            attempt.later = true;
            return attempt;
        }
    }
    // REQ-0092: 空きが下限を割っている間は保存しない。
    if state.layout().has_free_space() {
        state.repairs.forget_report("free-space");
    } else {
        if state.repairs.first_time("free-space".to_string()) {
            tracing::warn!("保存領域の空きが下限を割っているため、取り直しを後に回します");
        }
        attempt.later = true;
        return attempt;
    }
    // 一時的な失敗の少ない取得元から試す。同じ上流の 1 つのリポジトリが失敗し
    // 続けても、次の巡回では別のリポジトリを試す（上流へは 1 回の巡回で失敗を
    // 重ねない）。
    let mut ordered: Vec<&ManifestSource> = sources.iter().collect();
    {
        let failed = state.repairs.source_failures.lock().unwrap();
        ordered.sort_by_key(|source| {
            let key = (
                digest.to_string(),
                source.upstream.clone(),
                source.repository.clone(),
            );
            failed.get(&key).copied().unwrap_or(0)
        });
    }
    let mut tried = BTreeSet::new();
    for source in ordered {
        if !tried.insert((&source.upstream, &source.repository)) {
            continue;
        }
        let Some(upstream) = state.upstreams().find(&source.upstream) else {
            continue;
        };
        // この巡回で一時的に失敗した上流へは、重ねて問い合わせない。
        if blocked.lock().unwrap().contains(&source.upstream) {
            attempt.later = true;
            continue;
        }
        // 取得の間に拒否が登録されうるので、保存の直前にもう一度確かめる。拒否の
        // 登録と同じ排他を持ったまま書く。
        let permit = async {
            state.run_repair_hook("store").await;
            let tags = state.layout().lock_tags().await;
            (!held_by_source(state, digest, sources)).then_some(tags)
        };
        match state
            .manifest_cache()
            .restore(upstream, &source.repository, digest, permit)
            .await
        {
            Ok(None) => {
                attempt.later = true;
                return attempt;
            }
            Ok(Some(size)) => {
                state.layout().record_hit(digest, size).await;
                tracing::warn!(%digest, upstream = %source.upstream, "保存内容を上流から取り直して修復しました");
                attempt.done = true;
                return attempt;
            }
            Err(err) => match definite_answer(&err) {
                Some(answer) => attempt
                    .answers
                    .push(((source.upstream.clone(), source.repository.clone()), answer)),
                None => {
                    attempt.later = true;
                    let key = (source.upstream.clone(), source.repository.clone());
                    attempt.transient.push(key.clone());
                    *state
                        .repairs
                        .source_failures
                        .lock()
                        .unwrap()
                        .entry((digest.to_string(), key.0, key.1))
                        .or_default() += 1;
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
            },
        }
    }
    attempt
}

/// 上流が対象について明確に答えた失敗か。上流に無い、匿名では取得できない
/// （REQ-0013 により保存できない）、上限を超える（REQ-0087）。匿名のトークンを
/// 取得できないなど、対象についての答えでないものは `None`。
fn definite_answer(err: &BlobFetchError) -> Option<Answer> {
    if upstream_error_status(err) == axum::http::StatusCode::NOT_FOUND {
        return Some(Answer::NotFound);
    }
    match err {
        BlobFetchError::ManifestTooLarge { .. } => Some(Answer::TooLarge),
        BlobFetchError::AuthenticationRequired { .. } => Some(Answer::Denied),
        BlobFetchError::Pull { source, .. }
            if !matches!(source, OciDistributionError::AuthenticationFailure(_))
                && crate::cache::is_authorization_denial(err) =>
        {
            Some(Answer::Denied)
        }
        _ => None,
    }
}

/// 対象を、今回取りに行くものと、次の巡回へ回す数に分ける。`skip`（直前に修復
/// できたものと、次の時刻を待つもの）は除く。除かないと、対象に残り続けるものが
/// ある時に、間を置かない巡回が終わらなくなる。
///
/// 取りに行くものは、上流（`upstream_of`）ごとに順番に選ぶ。応答しない上流の分は
/// 問い合わせずに残る（失敗の回数が増えない）ので、並び順のままだと上限を占め、
/// 他の上流の取り直しが後回しになる。
fn select_batch<T>(
    targets: impl IntoIterator<Item = (String, T)>,
    skip: &HashSet<String>,
    failures: &BTreeMap<String, u32>,
    upstream_of: impl Fn(&T) -> String,
) -> (Vec<(String, T)>, usize) {
    let mut eligible: Vec<(String, T)> = targets
        .into_iter()
        .filter(|(digest, _)| !skip.contains(digest))
        .collect();
    eligible.sort_by_key(|(digest, _)| failures.get(digest).copied().unwrap_or(0));
    let mut ranks: BTreeMap<String, usize> = BTreeMap::new();
    let mut ranked: Vec<(usize, (String, T))> = eligible
        .into_iter()
        .map(|target| {
            let rank = ranks.entry(upstream_of(&target.1)).or_default();
            *rank += 1;
            (*rank, target)
        })
        .collect();
    ranked.sort_by_key(|(rank, _)| *rank);
    let mut eligible: Vec<(String, T)> = ranked.into_iter().map(|(_, target)| target).collect();
    let held = eligible.len().saturating_sub(MAX_FETCHES_PER_PASS);
    eligible.truncate(MAX_FETCHES_PER_PASS);
    (eligible, held)
}

/// 次の時刻を待っているダイジェスト。
fn deferred(state: &AppState) -> HashSet<String> {
    let now = state.repairs.now();
    state
        .repairs
        .absent
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, absence)| absence.next_at.is_some_and(|at| at > now))
        .map(|(digest, _)| digest.clone())
        .collect()
}

/// 読めなかったタグの記録が読めるようになっていれば、起動時の検査をやり直す。
/// 使えない記録がまだあれば `false`。
async fn retry_tag_indexes(state: &Arc<AppState>) -> bool {
    let before = state.repairs.faulty_indexes.lock().unwrap().clone();
    if before.is_empty() {
        return true;
    }
    // 解析できないもの（作り直しに失敗した分を含む）は、作り直しをやり直す。
    let rebuilt = if state.layout().faulty_tag_indexes().await.broken > 0 {
        state.layout().rebuild_broken_tag_indexes().await
    } else {
        0
    };
    let now = state.layout().faulty_tag_indexes().await.upstream_ids;
    // 使えるようになった記録が無ければ、検査はやり直さない（同じ内容を何度も
    // 知らせる）。数ではなく上流で比べる（1 つ直って別の 1 つが壊れることがある）。
    if rebuilt == 0 && before.is_subset(&now) {
        state.repairs.set_faulty_indexes(now);
        return false;
    }
    tracing::warn!("タグの記録を使えるようになったため、起動時の検査をやり直します");
    state.repair_storage().await;
    if let Err(err) = state.backfill_manifest_records().await {
        tracing::warn!(%err, "保存済みのマニフェストを記録できませんでした");
    }
    state.repairs.faulty_indexes.lock().unwrap().is_empty()
}

/// 修復と導出を 1 回巡回する。`restored` は、間を置かない巡回の中ですでに修復
/// できたもの（対象に残り続けても、続けて取り直さない）。
pub(crate) async fn run_pass(state: Arc<AppState>, restored: HashSet<String>) -> RepairReport {
    let _pass = state.repairs.pass.lock().await;
    let report = pass(&state, &restored).await;
    state.repairs.upstream_slow.store(false, Ordering::Relaxed);
    report
}

async fn pass(state: &Arc<AppState>, restored: &HashSet<String>) -> RepairReport {
    let mut report = RepairReport::default();
    let indexes_readable = retry_tag_indexes(state).await;
    let derived = derive_denials(state).await;
    let (mut targets, unreadable_records) = (derived.targets, derived.unreadable_records);
    // 拒否の書き込みに失敗しても、他の取り直しは続ける。
    if let Some(err) = &derived.failed {
        report_derive_failure(state, err);
        report.waiting += 1;
    }
    let damaged = state.repairs.damaged.lock().unwrap().clone();
    merge_targets(&mut targets, damaged);
    state
        .repairs
        .absent
        .lock()
        .unwrap()
        .retain(|digest, _| targets.contains_key(digest));
    let mut skip = deferred(state);
    report.waiting += restored
        .iter()
        .filter(|digest| targets.contains_key(*digest))
        .count();
    skip.extend(restored.iter().cloned());
    state
        .repairs
        .source_failures
        .lock()
        .unwrap()
        .retain(|key, _| targets.contains_key(&key.0));
    // 拒否への追加が済むまで保留する（状態は残し、後の巡回でやり直す）。
    let before = targets.len();
    targets.retain(|digest, sources| {
        !derived.held.contains(digest) && !held_by_source(state, digest, sources)
    });
    report.waiting += before - targets.len();
    let (batch, held) = select_batch(
        targets,
        &skip,
        &state.repairs.failures.lock().unwrap(),
        |sources| {
            sources
                .first()
                .map(|source| source.upstream.clone())
                .unwrap_or_default()
        },
    );
    report.more = held > 0;
    report.waiting += held + usize::from(unreadable_records || !indexes_readable);
    let blocked = Mutex::new(HashSet::new());
    let outcomes: Vec<(String, Vec<ManifestSource>, Attempt)> = futures_util::stream::iter(batch)
        .map(|(digest, sources)| {
            let (state, blocked) = (&state, &blocked);
            async move {
                let attempt = fetch_one(state, &digest, &sources, blocked).await;
                (digest, sources, attempt)
            }
        })
        .buffer_unordered(REPAIR_CONCURRENCY)
        .collect()
        .await;
    for (digest, sources, attempt) in outcomes {
        if attempt.done {
            // 親が壊れていた間は辿れなかった、保存済みの子を確かめる。
            let damaged = state
                .layout()
                .discard_damaged_below(&digest, &sources)
                .await;
            for child in damaged.into_iter().filter(|child| child.digest != digest) {
                report.more |= !restored.contains(&child.digest);
                merge_targets(
                    &mut state.repairs.damaged.lock().unwrap(),
                    BTreeMap::from([(child.digest, child.sources)]),
                );
            }
            state.repairs.damaged.lock().unwrap().remove(&digest);
            state.repairs.failures.lock().unwrap().remove(&digest);
            state
                .repairs
                .source_failures
                .lock()
                .unwrap()
                .retain(|key, _| key.0 != digest);
            state.layout().clear_damage_marker(&digest);
            state.repairs.absent.lock().unwrap().remove(&digest);
            state.layout().clear_missing(&digest);
            // 次に壊れた時は、改めて知らせる。
            {
                let mut reported = state.repairs.reported.lock().unwrap();
                for kind in ["later", "missing", "no-source", "unreadable-file", "forget"] {
                    reported.remove(&format!("{kind}:{digest}"));
                }
            }
            report.fetched.push(digest);
            continue;
        }
        if note_answers(state, &digest, &sources, &attempt).await {
            report.unavailable.push(digest);
        } else {
            report.waiting += 1;
        }
    }
    // 取り直した内容から、拒否を導出し直す（REQ-0101）。子の下の子が分かった時は
    // 次の巡回で取りに行く。
    if !report.fetched.is_empty() {
        let next = derive_denials(state).await;
        let mut skip = deferred(state);
        skip.extend(restored.iter().cloned());
        skip.extend(report.fetched.iter().cloned());
        report.more |= next.targets.keys().any(|digest| !skip.contains(digest));
        if let Some(err) = &next.failed {
            report_derive_failure(state, err);
            report.waiting += 1;
        } else {
            state.repairs.forget_report("derive");
        }
    } else if derived.failed.is_none() {
        state.repairs.forget_report("derive");
    }
    let now = state.repairs.now();
    report.next_retry = state
        .repairs
        .absent
        .lock()
        .unwrap()
        .values()
        // 時刻を過ぎて次の巡回へ回したものは、すぐに試す。
        .filter_map(|absence| absence.next_at)
        .map(|at| at.saturating_duration_since(now))
        .min();
    report
}

/// 取得できなかった結果を覚える。どの取得元も明確に答えた（か、取得元が無い）なら、
/// 次に試す時刻を先へ延ばして `true`。
async fn note_answers(
    state: &Arc<AppState>,
    digest: &str,
    sources: &[ManifestSource],
    attempt: &Attempt,
) -> bool {
    let now = state.repairs.now();
    let interval = state
        .repairs
        .retry_interval
        .lock()
        .unwrap()
        .unwrap_or_else(|| RepairSchedule::default().max_backoff);
    let mut forget = Vec::new();
    let mut confirmed = false;
    let settled = !attempt.later;
    {
        let mut absent = state.repairs.absent.lock().unwrap();
        // 「続いた」の数え直し: 一時的な失敗が挟まったら、その取得元の 404 と、
        // 取得できない状態の回数を、最初から数える（REQ-0099）。
        if !attempt.transient.is_empty() {
            if let Some(absence) = absent.get_mut(digest) {
                for source in &attempt.transient {
                    absence.not_found.remove(source);
                }
                absence.definite = Streak::starting(now);
            }
        }
        if !settled {
            if let Some(absence) = absent.get_mut(digest) {
                absence.next_at = None;
            }
            if attempt.answers.is_empty() {
                return false;
            }
        }
        // 捨てた内容や無い内容を取り直せる上流が 1 つも無い場合も、同じ回数と時間で
        // 確かめる（回収を止め続けないように）。
        let absent_content = state.layout().is_damaged(digest)
            || state
                .layout()
                .blob_path(digest)
                .is_ok_and(|path| !path.exists());
        let no_source = settled && attempt.answers.is_empty() && absent_content;
        let absence = absent.entry(digest.to_string()).or_insert_with(|| Absence {
            next_at: None,
            definite: Streak::starting(now),
            not_found: BTreeMap::new(),
            logged: None,
        });
        for (source, answer) in &attempt.answers {
            if *answer != Answer::NotFound {
                absence.not_found.remove(source);
                continue;
            }
            let streak = absence
                .not_found
                .entry(source.clone())
                .or_insert_with(|| Streak::starting(now));
            streak.count += 1;
            if streak.confirmed(now) {
                forget.push(source.clone());
            }
        }
        if settled {
            absence.next_at = Some(now + interval);
            if no_source || !attempt.answers.is_empty() {
                if absence.definite.count == 0 {
                    absence.definite.since = now;
                }
                absence.definite.count += 1;
                confirmed = absence.definite.confirmed(now);
            }
            if let Some((_, answer)) = attempt.answers.last() {
                if absence.logged != Some(*answer) {
                    absence.logged = Some(*answer);
                    tracing::error!(
                        %digest,
                        reason = answer.describe(),
                        "上流から取得できないため、まだ修復できません。間隔を空けて試し続けます（拒否した対象の場合、その config と層は止め切れていない可能性があります）"
                    );
                }
            } else if state.repairs.first_time(format!("no-source:{digest}")) {
                tracing::error!(%digest, "取り直せる上流が分からないため、まだ修復できません");
            }
        }
    }
    if !forget.is_empty() {
        forget_tags(state, digest, sources, &forget).await;
    }
    if confirmed {
        state.layout().mark_missing(digest);
        if state.repairs.first_time(format!("missing:{digest}")) {
            tracing::warn!(%digest, "取得できない状態が続くため、回収ではこのマニフェストを参照の無いものとして扱います");
        }
    }
    settled
}

/// 繰り返し 404 と答えた取得元の、`digest` を指すタグの記録を消す。
async fn forget_tags(
    state: &Arc<AppState>,
    digest: &str,
    sources: &[ManifestSource],
    confirmed: &[(String, String)],
) {
    state.run_repair_hook("forget").await;
    for source in sources {
        let key = (source.upstream.clone(), source.repository.clone());
        if !confirmed.contains(&key) {
            continue;
        }
        // 拒否しているタグの記録は残す。消すと、取り直しと拒否の導出の起点が
        // 失われる。確かめるのは、記録を消すのと同じ排他の中で行う。
        let denied = || {
            state.deny().is_repository_denied(&source.repository)
                || state.deny().is_tag_denied(&source.repository, &source.tag)
        };
        match state.layout().forget_tag_if(source, digest, denied).await {
            Ok(true) => tracing::warn!(
                %digest,
                upstream = %source.upstream,
                repository = %source.repository,
                tag = %source.tag,
                "上流に無い状態が続くため、タグの記録を消しました。次の要求で記録し直します"
            ),
            // 消す対象ではない（拒否中、実体がある、別の内容を指している）。
            Ok(false) => {}
            // 次の再試行でもう一度消す。
            Err(err) => {
                if state.repairs.first_time(format!("forget:{digest}")) {
                    tracing::warn!(
                        %digest,
                        upstream = %source.upstream,
                        %err,
                        "タグの記録を消せませんでした。後でもう一度消します"
                    );
                }
            }
        }
    }
}

/// 拒否の登録の直後に、足りないマニフェストの取得を始める。config と層も止める
/// 登録は、少しだけ待つ。まだ取得できていない件数（待った場合）を返す。
pub(crate) async fn settle(state: &Arc<AppState>, entry: &DenyEntry) -> usize {
    let (count, missing) = refresh_pending(state, entry).await;
    if count == 0 {
        // 読めないタグの記録があれば、裏でやり直させる。
        if state.repairs.has_unreadable_records() {
            state.repairs.wake();
        }
        return 0;
    }
    // 登録し直しは、取得できなかったものをすぐにもう一度試す操作でもある。
    {
        let now = state.repairs.now();
        let mut absent = state.repairs.absent.lock().unwrap();
        for (digest, absence) in absent.iter_mut() {
            if missing.contains(digest) {
                absence.next_at = Some(now);
            }
        }
    }
    if !entry.include_layers {
        state.repairs.wake();
        return 0;
    }
    // 直前の登録で上流が待ちの上限までに答えなかった間は、待たない（多くのタグを
    // 続けて登録しても、1 件ごとに待たせない）。
    if !state.repairs.upstream_slow.load(Ordering::Relaxed) {
        let pass = tokio::spawn(run_pass(state.clone(), HashSet::new()));
        // 上限を超えても取得は止めない（タスクは切り離されて続く）。
        if tokio::time::timeout(state.repairs.registration_wait(), pass)
            .await
            .is_err()
        {
            state.repairs.upstream_slow.store(true, Ordering::Relaxed);
        }
    }
    state.repairs.wake();
    let (left, _) = refresh_pending(state, entry).await;
    if left > 0 {
        tracing::warn!(
            target = %entry.value,
            pending = left,
            "拒否の対象のマニフェストの一部を、まだ取得できていないか拒否に加え終えていません。裏で再試行します"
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

/// 修復の巡回を裏で続ける。失敗が残る間は間隔を空けて再試行し、何も残って
/// いなければ、拒否の登録などの合図まで待つ。
pub(crate) fn spawn(
    state: Arc<AppState>,
    schedule: RepairSchedule,
    reports: Option<UnboundedSender<RepairReport>>,
) -> JoinHandle<()> {
    *state.repairs.retry_interval.lock().unwrap() = Some(schedule.max_backoff);
    tokio::spawn(async move {
        let mut delay = schedule.initial_backoff;
        // 直前の待ちの後に修復できたもの。
        let mut restored = HashSet::new();
        loop {
            // 巡回の異常終了で、以後の再試行まで止めない。
            let mut pass = AbortOnDrop(tokio::spawn(run_pass(state.clone(), restored.clone())));
            let report = (&mut pass.0).await.unwrap_or_else(|err| {
                tracing::error!(%err, "保存内容の修復の処理が異常終了しました");
                RepairReport {
                    waiting: 1,
                    ..RepairReport::default()
                }
            });
            if let Some(reports) = &reports {
                let _ = reports.send(report.clone());
            }
            if !report.fetched.is_empty() {
                delay = schedule.initial_backoff;
            }
            restored.extend(report.fetched.iter().cloned());
            // 修復できたものと取得できないと分かったものは対象から外れるので、
            // 間を置かない巡回は必ず終わる。
            if report.more && !(report.fetched.is_empty() && report.unavailable.is_empty()) {
                continue;
            }
            restored.clear();
            let backoff = (report.waiting > 0).then_some(delay);
            if backoff.is_none() {
                delay = schedule.initial_backoff;
            }
            let Some(wait) = backoff.into_iter().chain(report.next_retry).min() else {
                state.repairs.wake.notified().await;
                continue;
            };
            tokio::select! {
                () = tokio::time::sleep(wait) => {
                    if backoff == Some(wait) {
                        delay = (delay * 2).min(schedule.max_backoff);
                    }
                }
                () = state.repairs.wake.notified() => {}
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ-0099: 同じダイジェストの取得元は、重ならないように足し合わせる。
    #[test]
    fn merging_targets_keeps_every_source_once() {
        let source = |repository: &str| ManifestSource {
            upstream: "docker.io".to_string(),
            repository: repository.to_string(),
            tag: "t".to_string(),
        };
        let digest = "d".to_string();
        let mut targets = BTreeMap::from([(digest.clone(), vec![source("a"), source("b")])]);
        merge_targets(
            &mut targets,
            BTreeMap::from([(digest.clone(), vec![source("b"), source("c")])]),
        );
        assert_eq!(targets[&digest], ["a", "b", "c"].map(source));
    }

    /// REQ-0101: 取り直した後の最後の導出が成功したら、次の失敗は改めて知らせる。
    #[tokio::test]
    async fn a_successful_derivation_after_a_refetch_clears_the_report() {
        let dir = tempfile::tempdir().unwrap();
        let config = crate::routing::RoutingConfig {
            upstreams: vec![crate::routing::Upstream::new(
                "docker.io",
                "http://127.0.0.1:1".to_string(),
            )],
            ..Default::default()
        };
        let state = Arc::new(AppState::new(config, dir.path()));
        // 手元で読めるので、上流へ問い合わせずに修復できる対象になる。
        let digest = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
        state.layout().store_blob(digest, b"{}").await.unwrap();
        state.repairs.add_damaged(digest.to_string(), Vec::new());
        assert!(state.repairs.first_time("derive".to_string()));
        let report = run_pass(state.clone(), HashSet::new()).await;
        assert_eq!(report.fetched, [digest]);
        assert!(state.repairs.first_time("derive".to_string()));
    }

    /// REQ-0102: 前の登録のための集計は、新しい登録の未完了を上書きしない。
    #[test]
    fn a_former_registration_does_not_overwrite_pending_state() {
        let entry = |generation| DenyEntry {
            kind: DenyKind::Repository,
            value: "library/a".to_string(),
            reason: String::new(),
            registered_at: 0,
            manual: true,
            sources: Vec::new(),
            include_layers: true,
            generation,
        };
        let (old, new) = (entry(1), entry(2));
        let repairs = Repairs::default();
        let pending = BTreeSet::from(["sha256:a".to_string()]);
        repairs.set_pending(&new, &BTreeMap::new(), pending);
        repairs.set_pending(&old, &BTreeMap::new(), BTreeSet::new());
        assert_eq!(repairs.pending_of(&new), ["sha256:a"]);
        assert!(repairs.pending_of(&old).is_empty());
    }

    /// REQ-0099: 1 回の巡回の上限は、上流ごとに分け合う。
    #[test]
    fn upstreams_share_the_batch() {
        let targets = (0..MAX_FETCHES_PER_PASS * 2)
            .map(|i| (format!("{i:04}"), "down"))
            .chain([("z".to_string(), "up")]);
        let (batch, _) = select_batch(targets, &HashSet::new(), &BTreeMap::new(), |upstream| {
            upstream.to_string()
        });
        assert!(batch.iter().any(|(_, upstream)| *upstream == "up"));
    }

    /// REQ-0099: 修復できたのに対象に残り続けるものがあっても、間を置かない巡回は
    /// 続かない。
    #[test]
    fn restored_targets_do_not_keep_the_immediate_pass_running() {
        let targets: Vec<(String, ())> = (0..MAX_FETCHES_PER_PASS * 2)
            .map(|i| (format!("{i:04}"), ()))
            .collect();
        let mut restored = HashSet::new();
        let mut passes = 0;
        loop {
            let (batch, held) = select_batch(targets.clone(), &restored, &BTreeMap::new(), |()| {
                String::new()
            });
            passes += 1;
            restored.extend(batch.into_iter().map(|(digest, ())| digest));
            if held == 0 {
                break;
            }
            assert!(passes <= 2, "巡回が終わらない");
        }
        let (batch, held) = select_batch(targets, &restored, &BTreeMap::new(), |()| String::new());
        assert!(batch.is_empty() && held == 0);
    }
}
