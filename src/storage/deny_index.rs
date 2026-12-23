//! 拒否リスト（REQ-0093 / REQ-0061 / REQ-0062 / REQ-0069 〜 REQ-0072）。
//!
//! 運用者が登録した、配信してはならないリポジトリ参照・タグ・ダイジェストの
//! 一覧。永続化は redb（`<root>/denylist.redb`）で行い、起動時に全件を
//! 主記憶へ読み込む。取得要求のたびに照合するため、照合は主記憶上の
//! 集合だけで済ませ、上流へも redb へも問い合わせない（REQ-0010 / 0012
//! の「上流へ問い合わせずに応答」を損なわないため）。件数は運用者が手で
//! 登録する数に限られるので、全件を主記憶に置いても REQ-0055 の趣旨
//! （blob のような大きな対象を載せない）には反しない。
//!
//! 登録・解除は redb への書き込みが完了してから主記憶へ反映する。書き込み
//! に失敗した時は主記憶を変えず、呼び出し側へ誤りを返す。これにより
//! 「応答を返した時点で有効」（REQ-0061）と「再起動後も有効」（REQ-0062）
//! が食い違わない。
//!
//! タグの拒否（`Tag`）は、タグ名そのものに加えて、その時点でタグが指して
//! いた内容のダイジェストも拒否する（REQ-0104）。後者は「由来」として元の
//! タグを記録し、タグの解除でまとめて外せるようにする（REQ-0072）。タグ名と
//! その時点で導出できたダイジェストの登録は 1 回の書き込みにまとめる。登録の間に
//! 解決した内容と、後で取得できた内容は、同じ登録が続いている場合に限り後から
//! 加える。
//!
//! リポジトリの拒否（`Repository`）も同じ形で、そのリポジトリのタグから辿れる
//! 内容のダイジェストを拒否する（REQ-0093）。由来にはリポジトリ参照を記録する。
//! リポジトリ参照は `:` を含まないので、タグの由来（`リポジトリ:タグ`）と
//! 取り違えない。

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

const DENY_TABLE: TableDefinition<&str, &str> = TableDefinition::new("denylist");

/// 理由として受け付ける最大の文字数。
pub const MAX_REASON_CHARS: usize = 500;

/// 拒否の対象の種類。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DenyKind {
    /// リポジトリ参照（例: `library/nginx`）。配下のマニフェスト・blob の
    /// すべての要求が対象になる。
    Repository,
    /// ダイジェスト（例: `sha256:...`）。どのリポジトリ参照経由でも対象に
    /// なる（blob はリポジトリ間で共有されるため）。
    Digest,
    /// リポジトリ参照とタグの組（例: `library/nginx:1.27`）。そのタグ名での
    /// マニフェスト取得が対象になる。
    Tag,
}

impl DenyKind {
    fn as_str(self) -> &'static str {
        match self {
            DenyKind::Repository => "repository",
            DenyKind::Digest => "digest",
            DenyKind::Tag => "tag",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "repository" => Some(DenyKind::Repository),
            "digest" => Some(DenyKind::Digest),
            "tag" => Some(DenyKind::Tag),
            _ => None,
        }
    }
}

/// 拒否リストの1件。
#[derive(Debug, Clone, Serialize)]
pub struct DenyEntry {
    pub kind: DenyKind,
    pub value: String,
    pub reason: String,
    /// 登録した時刻（UNIX 時刻の秒）。
    pub registered_at: u64,
    /// 運用者が直接登録した対象か（`false` は、タグの拒否から導出しただけ）。
    pub manual: bool,
    /// この対象を拒否している理由となるタグ（`リポジトリ:タグ`）とリポジトリ参照。
    /// ダイジェストだけが持つ。空でなければ、由来の解除で一緒に外れる
    /// （REQ-0072 / REQ-0093）。
    pub sources: Vec<String>,
    /// config・層のダイジェストも拒否する指定。タグとリポジトリの拒否が持つ。
    /// 登録の後で解決した内容にも同じ指定を適用するために保持する（REQ-0071 /
    /// REQ-0093）。
    pub include_layers: bool,
    /// 登録を区別する番号（主記憶だけ）。解除して登録し直すと変わる。内容を読んで
    /// から書くまでの間の登録し直しを、書き込みの時に見分ける。
    #[serde(skip)]
    pub generation: u64,
}

impl PartialEq for DenyEntry {
    /// 内容の比較。`generation` は開き直すと変わるので含めない。
    fn eq(&self, other: &Self) -> bool {
        let Self {
            kind,
            value,
            reason,
            registered_at,
            manual,
            sources,
            include_layers,
            generation: _,
        } = self;
        (
            kind,
            value,
            reason,
            registered_at,
            manual,
            sources,
            include_layers,
        ) == (
            &other.kind,
            &other.value,
            &other.reason,
            &other.registered_at,
            &other.manual,
            &other.sources,
            &other.include_layers,
        )
    }
}

impl Eq for DenyEntry {}

/// 開いてから払い出した [`DenyEntry::generation`]。
static GENERATIONS: AtomicU64 = AtomicU64::new(1);

fn next_generation() -> u64 {
    GENERATIONS.fetch_add(1, Ordering::Relaxed)
}

/// 登録・解除で起こりうる誤り。
#[derive(Debug, thiserror::Error)]
pub enum DenyError {
    #[error("対象の形式が正しくありません: {0}")]
    InvalidValue(&'static str),
    #[error("理由は {MAX_REASON_CHARS} 文字以内にしてください")]
    ReasonTooLong,
    /// タグの拒否に由来するだけのダイジェストを、単独では解除できない
    /// （タグの解除で外れる）。解除の取りこぼしを避けるため、黙って部分的
    /// に外すことはしない。
    #[error("このダイジェストは次の拒否に由来します（{0}）。由来のタグ・リポジトリの拒否を解除してください")]
    Derived(String),
    #[error("拒否リストの保存に失敗しました: {0}")]
    Storage(#[from] redb::Error),
    /// 書き込みを行うタスクが異常終了した。書き込めたかは分からないので、呼び出し
    /// 側が失敗として扱えるようにする。
    #[error("拒否リストの書き込みのタスクが異常終了しました: {0}")]
    Task(#[from] tokio::task::JoinError),
    /// 保存済みの行を解釈できない。読み飛ばすと、その対象の配信が気付かない
    /// うちに再開される（REQ-0062）ため、起動を止める。
    #[error("拒否リスト（denylist.redb）の行 '{0}' を解釈できません。配信が再開されないよう、起動を中止しました")]
    Corrupt(String),
}

fn default_true() -> bool {
    true
}

#[derive(Serialize, Deserialize)]
struct StoredValue {
    reason: String,
    registered_at: u64,
    /// 以前の版が保存した行（このフィールドが無い）は、運用者が直接登録した
    /// ものとして読む。
    #[serde(default = "default_true")]
    manual: bool,
    #[serde(default)]
    sources: Vec<String>,
    #[serde(default)]
    include_layers: bool,
}

/// 1 回の書き込みにまとめる変更。
enum Change {
    Put(DenyEntry),
    Delete(DenyKind, String),
}

pub struct DenyIndex {
    db: Database,
    /// 登録・解除を直列にする。redb への書き込み（fsync）の間は、これだけを
    /// 持つ。`entries` の書き込みロックは、書き込みが成功した後の反映の一瞬
    /// だけ取る。永続化の間も取得要求の照合（`entries` の読み取り）が待たされ
    /// ないようにするため。
    writer: Mutex<()>,
    entries: RwLock<BTreeMap<(DenyKind, String), DenyEntry>>,
    /// 開いた後の書き込みの回数（テストで、変更の無い時に書かないことを確かめる）。
    writes: AtomicU64,
}

impl DenyIndex {
    /// `path` の redb を開き（無ければ作り）、登録済みの全件を読み込む。
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DenyError> {
        let db = Database::create(path).map_err(redb::Error::from)?;
        let mut entries = BTreeMap::new();
        let mut stale_keys: Vec<String> = Vec::new();
        let mut dirty = false;
        {
            // 初回起動で表が無い場合に備えて、書き込みで表を作ってから読む。
            let write_txn = db.begin_write().map_err(redb::Error::from)?;
            write_txn
                .open_table(DENY_TABLE)
                .map_err(redb::Error::from)?;
            write_txn.commit().map_err(redb::Error::from)?;
            let read_txn = db.begin_read().map_err(redb::Error::from)?;
            let table = read_txn.open_table(DENY_TABLE).map_err(redb::Error::from)?;
            for item in table.iter().map_err(redb::Error::from)? {
                let (key, value) = item.map_err(redb::Error::from)?;
                let key = key.value();
                let corrupt = || DenyError::Corrupt(key.to_string());
                let (kind, target) = key.split_once(':').ok_or_else(corrupt)?;
                let kind = DenyKind::parse(kind).ok_or_else(corrupt)?;
                let stored =
                    serde_json::from_str::<StoredValue>(value.value()).map_err(|_| corrupt())?;
                // 以前の版が保存した `nginx` のような 1 要素の行は、登録・照合と
                // 同じ正規形（`library/nginx`）へ読み替える（L2）。
                let canonical = canonical_value(kind, target);
                if canonical != target {
                    stale_keys.push(key.to_string());
                    dirty = true;
                }
                let sources = canonical_sources(&stored.sources);
                dirty |= sources != stored.sources;
                let incoming = DenyEntry {
                    kind,
                    value: canonical.clone(),
                    reason: stored.reason,
                    registered_at: stored.registered_at,
                    manual: stored.manual,
                    sources,
                    include_layers: stored.include_layers,
                    generation: next_generation(),
                };
                match entries.entry((kind, canonical)) {
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        slot.insert(incoming);
                    }
                    std::collections::btree_map::Entry::Occupied(mut slot) => {
                        // 正規化で重複した行は 1 つにまとめる。
                        dirty = true;
                        merge_entry(slot.get_mut(), incoming);
                    }
                }
            }
            // 対応する登録の無い由来は外す。残すと、そのダイジェストを解除する
            // 手段が無くなる。全行を読み替えた後で照合する。
            let (dropped_sources, removed) = drop_unregistered_sources(&mut entries);
            if dropped_sources > 0 {
                tracing::warn!(
                    sources = dropped_sources,
                    rows = removed.len(),
                    "拒否リストから、対応する登録の無い由来を外しました"
                );
                stale_keys.extend(removed);
                dirty = true;
            }
            if dirty {
                // 読み替えた結果を保存し、古い書き方の行が再起動で復活したり、
                // 解除しても残ったりしないようにする。
                drop(table);
                drop(read_txn);
                let write_txn = db.begin_write().map_err(redb::Error::from)?;
                {
                    let mut table = write_txn
                        .open_table(DENY_TABLE)
                        .map_err(redb::Error::from)?;
                    for key in &stale_keys {
                        table.remove(key.as_str()).map_err(redb::Error::from)?;
                    }
                    for entry in entries.values() {
                        let key = format!("{}:{}", entry.kind.as_str(), entry.value);
                        table
                            .insert(key.as_str(), stored_json(entry).as_str())
                            .map_err(redb::Error::from)?;
                    }
                }
                write_txn.commit().map_err(redb::Error::from)?;
            }
        }
        Ok(Self {
            db,
            writer: Mutex::new(()),
            entries: RwLock::new(entries),
            writes: AtomicU64::new(0),
        })
    }

    /// 開いた後の書き込みの回数（テスト用）。
    #[doc(hidden)]
    pub fn write_count_for_test(&self) -> u64 {
        self.writes.load(Ordering::Relaxed)
    }

    /// `repository` が拒否されているか（主記憶のみで判定する）。
    pub fn is_repository_denied(&self, repository: &str) -> bool {
        self.contains(DenyKind::Repository, &canonical_repository(repository))
    }

    /// `digest` が拒否されているか（主記憶のみで判定する）。
    pub fn is_digest_denied(&self, digest: &str) -> bool {
        self.contains(DenyKind::Digest, digest)
    }

    /// `repository` の `tag` が拒否されているか（主記憶のみで判定する）。
    pub fn is_tag_denied(&self, repository: &str, tag: &str) -> bool {
        self.contains(
            DenyKind::Tag,
            &tag_ref(&canonical_repository(repository), tag),
        )
    }

    /// `repository` の `tag` が拒否されていて、`digest` の由来にそのタグがまだ無いか
    /// （主記憶のみで判定する）。認証のない要求が繰り返し通る経路で、書き込みの
    /// 要否を先に確かめるために使う。
    pub fn needs_tag_source(&self, repository: &str, tag: &str, digest: &str) -> bool {
        let reference = tag_ref(&canonical_repository(repository), tag);
        let entries = self.entries.read().expect("拒否リストのロックが汚染された");
        entries.contains_key(&(DenyKind::Tag, reference.clone()))
            && !entries
                .get(&(DenyKind::Digest, digest.to_string()))
                .is_some_and(|entry| entry.sources.contains(&reference))
    }

    /// `digest` が `reference`（タグかリポジトリ参照）に由来して拒否されているか。
    pub fn has_source(&self, digest: &str, reference: &str) -> bool {
        self.get(DenyKind::Digest, digest)
            .is_some_and(|entry| entry.sources.iter().any(|source| source == reference))
    }

    fn contains(&self, kind: DenyKind, value: &str) -> bool {
        self.entries
            .read()
            .expect("拒否リストのロックが汚染された")
            .contains_key(&(kind, value.to_string()))
    }

    /// 登録済みの全件を登録の古い順に返す。
    pub fn list(&self) -> Vec<DenyEntry> {
        let mut all: Vec<DenyEntry> = self
            .entries
            .read()
            .expect("拒否リストのロックが汚染された")
            .values()
            .cloned()
            .collect();
        all.sort_by(|a, b| {
            a.registered_at
                .cmp(&b.registered_at)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.value.cmp(&b.value))
        });
        all
    }

    /// 運用者が直接登録する。同じ対象が既にあれば理由を更新する（登録時刻は
    /// 保つ）。`Tag` はタグ名だけを登録する（導出したダイジェストを伴う
    /// 登録は [`DenyIndex::add_tag`]）。
    pub fn add(&self, kind: DenyKind, value: &str, reason: &str) -> Result<DenyEntry, DenyError> {
        // 検証は入力のまま行う。正規形は `library/` を足して 255 文字を超えうるが、
        // 内部のキーなので長さは制限しない（取得経路で有効な名前を拒まないため）。
        validate_value(kind, value)?;
        let value = &canonical_value(kind, value);
        validate_reason(reason)?;
        let _writer = self.lock_writer();
        let entry = self.manual_entry(kind, value, reason);
        self.commit(vec![Change::Put(entry.clone())])?;
        Ok(entry)
    }

    /// タグ（`repository:tag`）を拒否し、その時点でタグが指していた内容の
    /// ダイジェストも、このタグに由来するものとして拒否する（REQ-0104）。1 回の
    /// 書き込みで行い、途中の状態は永続化されない。`blobs` と `include_layers` の
    /// 扱いは [`DenyIndex::add_repository`] と同じ（REQ-0071）。
    pub fn add_tag(
        &self,
        repository: &str,
        tag: &str,
        manifests: &[String],
        blobs: &[String],
        include_layers: bool,
        reason: &str,
    ) -> Result<DenyEntry, DenyError> {
        validate_value(DenyKind::Tag, &tag_ref(repository, tag))?;
        let reference = tag_ref(&canonical_repository(repository), tag);
        validate_reason(reason)?;
        for digest in manifests.iter().chain(blobs) {
            validate_value(DenyKind::Digest, digest)?;
        }
        let _writer = self.lock_writer();
        let mut tag_entry = self.manual_entry(DenyKind::Tag, &reference, reason);
        tag_entry.include_layers |= include_layers;
        let digests = selected_digests(manifests, blobs, tag_entry.include_layers);
        let mut changes = vec![Change::Put(tag_entry.clone())];
        changes.extend(self.derive_changes(&reference, &digests));
        self.commit(changes)?;
        Ok(tag_entry)
    }

    /// リポジトリ参照を拒否し、そのタグから辿れる内容のダイジェストも、この
    /// リポジトリに由来するものとして拒否する（REQ-0093）。1 回の書き込みで行う。
    /// `include_layers` の指定は、一度付けたら解除するまで残る。
    ///
    /// `blobs`（config・層）は、書き込む時点の登録に指定がある場合だけ加える。
    /// 導出の間に指定が変わりうるので、呼び出し側は指定によらず渡す。
    pub fn add_repository(
        &self,
        repository: &str,
        manifests: &[String],
        blobs: &[String],
        include_layers: bool,
        reason: &str,
    ) -> Result<DenyEntry, DenyError> {
        validate_value(DenyKind::Repository, repository)?;
        let repository = canonical_repository(repository);
        validate_reason(reason)?;
        for digest in manifests.iter().chain(blobs) {
            validate_value(DenyKind::Digest, digest)?;
        }
        let _writer = self.lock_writer();
        let mut entry = self.manual_entry(DenyKind::Repository, &repository, reason);
        entry.include_layers |= include_layers;
        let digests = selected_digests(manifests, blobs, entry.include_layers);
        let mut changes = vec![Change::Put(entry.clone())];
        changes.extend(self.derive_changes(&repository, &digests));
        self.commit(changes)?;
        Ok(entry)
    }

    /// 既に拒否されているリポジトリに、導出した内容を由来として加える。登録の後で
    /// 記録されたタグの内容と、起動時の導出に使う。拒否されていなければ何もせず
    /// `Ok(false)`。`blobs` の扱いは [`DenyIndex::add_repository`] と同じ。
    pub fn extend_repository(
        &self,
        repository: &str,
        generation: u64,
        manifests: &[String],
        blobs: &[String],
    ) -> Result<bool, DenyError> {
        let repository = canonical_repository(repository);
        for digest in manifests.iter().chain(blobs) {
            validate_value(DenyKind::Digest, digest)?;
        }
        let _writer = self.lock_writer();
        let Some(entry) = self
            .get(DenyKind::Repository, &repository)
            .filter(|entry| entry.generation == generation)
        else {
            return Ok(false);
        };
        let digests = selected_digests(manifests, blobs, entry.include_layers);
        self.commit(self.derive_changes(&repository, &digests))?;
        Ok(true)
    }

    /// `repository` の `tag` の拒否の登録の番号。
    pub fn tag_generation(&self, repository: &str, tag: &str) -> Option<u64> {
        let reference = tag_ref(&canonical_repository(repository), tag);
        self.get(DenyKind::Tag, &reference)
            .map(|entry| entry.generation)
    }

    /// `entry` を読んだ時の登録が、今も続いているか。
    pub fn is_current(&self, entry: &DenyEntry) -> bool {
        self.get(entry.kind, &entry.value)
            .is_some_and(|current| current.generation == entry.generation)
    }

    /// `repository` の拒否の登録（主記憶のみで引く）。
    pub fn repository_entry(&self, repository: &str) -> Option<DenyEntry> {
        self.get(DenyKind::Repository, &canonical_repository(repository))
    }

    /// 既に拒否されているタグ（`repository:tag`）に、導出した内容を由来として加える。
    /// 取得している間にタグが拒否され、その要求が解決した内容を止めるために使う。
    /// タグが拒否されていなければ何もせず `Ok(false)`。`blobs` は、書き込む時点の
    /// 登録に指定がある場合だけ加える。
    pub fn extend_tag(
        &self,
        repository: &str,
        tag: &str,
        generation: u64,
        manifests: &[String],
        blobs: &[String],
    ) -> Result<bool, DenyError> {
        let reference = tag_ref(&canonical_repository(repository), tag);
        for digest in manifests.iter().chain(blobs) {
            validate_value(DenyKind::Digest, digest)?;
        }
        let _writer = self.lock_writer();
        let Some(entry) = self
            .get(DenyKind::Tag, &reference)
            .filter(|entry| entry.generation == generation)
        else {
            return Ok(false);
        };
        let digests = selected_digests(manifests, blobs, entry.include_layers);
        self.commit(self.derive_changes(&reference, &digests))?;
        Ok(true)
    }

    /// `digests` を、`reference`（タグまたはリポジトリ参照）に由来するものとして
    /// 拒否する変更を作る。既に拒否されているものには由来を加える。由来だけの行の
    /// 理由は、現在の由来から組み立てる（解除されたものの名前を残さない）。既に
    /// この由来を持つ行は書き直さない。
    fn derive_changes(&self, reference: &str, digests: &[String]) -> Vec<Change> {
        let now = now_secs();
        digests
            .iter()
            .filter_map(|digest| {
                let mut entry = self
                    .get(DenyKind::Digest, digest)
                    .unwrap_or_else(|| DenyEntry {
                        generation: next_generation(),
                        kind: DenyKind::Digest,
                        value: digest.clone(),
                        reason: String::new(),
                        registered_at: now,
                        manual: false,
                        sources: Vec::new(),
                        include_layers: false,
                    });
                if entry.sources.iter().any(|s| s == reference) {
                    return None;
                }
                entry.sources.push(reference.to_string());
                if !entry.manual {
                    entry.reason = derived_reason(&entry.sources);
                }
                Some(Change::Put(entry))
            })
            .collect()
    }

    /// 解除する。登録されていなければ `Ok(false)`。
    ///
    /// - `Tag` / `Repository`: その登録と、それだけに由来するダイジェストをまとめて
    ///   外す。他のタグ・リポジトリや運用者の直接登録でも拒否しているダイジェストは
    ///   残す。
    /// - `Digest`: 由来するだけのものは外せない（[`DenyError::Derived`]）。運用者の
    ///   直接登録でもあり、かつ由来も持つものは、直接登録の分だけを外して拒否は
    ///   続ける。
    pub fn remove(&self, kind: DenyKind, value: &str) -> Result<bool, DenyError> {
        let value = &canonical_value(kind, value);
        let _writer = self.lock_writer();
        let Some(existing) = self.get(kind, value) else {
            return Ok(false);
        };
        let mut changes = Vec::new();
        match kind {
            DenyKind::Digest => {
                if existing.sources.is_empty() {
                    changes.push(Change::Delete(kind, value.to_string()));
                } else if existing.manual {
                    // 直接登録の理由は外れるので、由来だけの理由に改める
                    changes.push(Change::Put(DenyEntry {
                        manual: false,
                        reason: derived_reason(&existing.sources),
                        ..existing
                    }));
                } else {
                    return Err(DenyError::Derived(existing.sources.join(", ")));
                }
            }
            DenyKind::Tag | DenyKind::Repository => {
                changes.push(Change::Delete(kind, value.to_string()));
                let derived: Vec<DenyEntry> = self
                    .entries
                    .read()
                    .expect("拒否リストのロックが汚染された")
                    .values()
                    .filter(|e| e.kind == DenyKind::Digest && e.sources.iter().any(|s| s == value))
                    .cloned()
                    .collect();
                for mut entry in derived {
                    entry.sources.retain(|s| s != value);
                    if entry.sources.is_empty() && !entry.manual {
                        changes.push(Change::Delete(DenyKind::Digest, entry.value));
                    } else {
                        if !entry.manual {
                            entry.reason = derived_reason(&entry.sources);
                        }
                        changes.push(Change::Put(entry));
                    }
                }
            }
        }
        self.commit(changes)?;
        Ok(true)
    }

    fn lock_writer(&self) -> std::sync::MutexGuard<'_, ()> {
        // 登録・解除を直列にし、永続化と主記憶の反映の間に他の登録・解除を
        // 挟まないようにする。照合（読み取り）は、この間も待たせない。
        self.writer.lock().expect("拒否リストのロックが汚染された")
    }

    fn get(&self, kind: DenyKind, value: &str) -> Option<DenyEntry> {
        self.entries
            .read()
            .expect("拒否リストのロックが汚染された")
            .get(&(kind, value.to_string()))
            .cloned()
    }

    /// 運用者が直接登録する 1 件を作る。既にあれば登録時刻と由来を引き継ぐ。
    fn manual_entry(&self, kind: DenyKind, value: &str, reason: &str) -> DenyEntry {
        let existing = self.get(kind, value);
        DenyEntry {
            generation: existing
                .as_ref()
                .map(|e| e.generation)
                .unwrap_or_else(next_generation),
            kind,
            value: value.to_string(),
            reason: reason.to_string(),
            registered_at: existing
                .as_ref()
                .map(|e| e.registered_at)
                .unwrap_or_else(now_secs),
            manual: true,
            include_layers: existing.as_ref().is_some_and(|e| e.include_layers),
            sources: existing.map(|e| e.sources).unwrap_or_default(),
        }
    }

    /// 変更を 1 回の書き込みで永続化し、成功してから主記憶へ反映する。成功を
    /// 返すより前なので、REQ-0061（応答の時点以降は有効）は保たれる。
    /// 呼び出し側は `writer` を持っていること。
    fn commit(&self, changes: Vec<Change>) -> Result<(), DenyError> {
        if changes.is_empty() {
            return Ok(());
        }
        self.writes.fetch_add(1, Ordering::Relaxed);
        let write_txn = self.db.begin_write().map_err(redb::Error::from)?;
        {
            let mut table = write_txn
                .open_table(DENY_TABLE)
                .map_err(redb::Error::from)?;
            for change in &changes {
                match change {
                    Change::Put(entry) => {
                        let stored = stored_json(entry);
                        let key = format!("{}:{}", entry.kind.as_str(), entry.value);
                        table
                            .insert(key.as_str(), stored.as_str())
                            .map_err(redb::Error::from)?;
                    }
                    Change::Delete(kind, value) => {
                        let key = format!("{}:{}", kind.as_str(), value);
                        table.remove(key.as_str()).map_err(redb::Error::from)?;
                    }
                }
            }
        }
        write_txn.commit().map_err(redb::Error::from)?;

        // 永続化に成功してから、書き込みロックを一瞬だけ取って反映する。
        let mut entries = self
            .entries
            .write()
            .expect("拒否リストのロックが汚染された");
        for change in changes {
            match change {
                Change::Put(entry) => {
                    entries.insert((entry.kind, entry.value.clone()), entry);
                }
                Change::Delete(kind, value) => {
                    entries.remove(&(kind, value));
                }
            }
        }
        Ok(())
    }
}

fn stored_json(entry: &DenyEntry) -> String {
    serde_json::to_string(&StoredValue {
        reason: entry.reason.clone(),
        registered_at: entry.registered_at,
        manual: entry.manual,
        sources: entry.sources.clone(),
        include_layers: entry.include_layers,
    })
    .expect("StoredValue は直列化できる")
}

/// リポジトリ参照の正規形。`/` を含まない 1 要素の名前（例: `nginx`）は
/// docker.io の公式イメージを指すので `library/nginx` に補う（L2）。
///
/// 拒否リストは上流を指定せずにリポジトリ参照だけで登録するため、登録時に
/// 上流を見て補うかを決められない。実際に 1 要素の名前を使うのは docker.io
/// だけ（ghcr.io や quay.io は所有者との 2 要素以上が要る）なので、拒否リストの
/// 扱いに限って常に補う。取得要求の経路・保存名は変えない（クライアントは自分で
/// `library/` を付けて送る）。
pub fn canonical_repository(name: &str) -> String {
    if !name.is_empty() && !name.contains('/') {
        format!("library/{name}")
    } else {
        name.to_string()
    }
}

/// 種類ごとの対象の正規形。タグは `リポジトリ参照:タグ` のリポジトリ部分だけを補う。
pub fn canonical_value(kind: DenyKind, value: &str) -> String {
    match kind {
        DenyKind::Repository => canonical_repository(value),
        DenyKind::Tag => match value.rsplit_once(':') {
            Some((repository, tag)) => tag_ref(&canonical_repository(repository), tag),
            None => value.to_string(),
        },
        DenyKind::Digest => value.to_string(),
    }
}

fn canonical_sources(sources: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for source in sources {
        let canonical = canonical_value(source_kind(source), source);
        if !out.contains(&canonical) {
            out.push(canonical);
        }
    }
    out
}

/// リポジトリの拒否に加えるダイジェスト。
fn selected_digests(manifests: &[String], blobs: &[String], include_layers: bool) -> Vec<String> {
    let blobs = if include_layers { blobs } else { &[] };
    manifests.iter().chain(blobs).cloned().collect()
}

/// 由来の種類。リポジトリ参照は `:` を含まないので、タグの由来と取り違えない。
fn source_kind(source: &str) -> DenyKind {
    if source.contains(':') {
        DenyKind::Tag
    } else {
        DenyKind::Repository
    }
}

/// 由来のうち、形はタグかリポジトリ参照で、対応する登録が無いものを外す。由来が
/// 無くなり直接登録でもない行は消す。形の分からない由来と、もともと由来の無い行は
/// 残す（有効な拒否を失う方が、古い行が残るより悪いため）。戻り値は外した由来の
/// 件数と、消した行のキー。
fn drop_unregistered_sources(
    entries: &mut BTreeMap<(DenyKind, String), DenyEntry>,
) -> (usize, Vec<String>) {
    let registered: BTreeSet<(DenyKind, String)> = entries
        .keys()
        .filter(|(kind, _)| *kind != DenyKind::Digest)
        .cloned()
        .collect();
    let mut dropped = 0;
    let mut removed = Vec::new();
    entries.retain(|_, entry| {
        let before = entry.sources.len();
        entry.sources.retain(|source| {
            let kind = source_kind(source);
            // `library/` を補った正規形は長さの上限を超えうるので、外して確かめる。
            let name = source.strip_prefix("library/").unwrap_or(source);
            validate_value(kind, name).is_err() || registered.contains(&(kind, source.clone()))
        });
        let count = before - entry.sources.len();
        dropped += count;
        if count == 0 || entry.manual {
            return true;
        }
        if entry.sources.is_empty() {
            removed.push(format!("{}:{}", entry.kind.as_str(), entry.value));
            return false;
        }
        entry.reason = derived_reason(&entry.sources);
        true
    });
    (dropped, removed)
}

/// 正規化で重複した 2 行を `base` に 1 つにまとめる。
fn merge_entry(base: &mut DenyEntry, other: DenyEntry) {
    // 理由は `registered_at` を採った行（古い方＝最初に登録した方）に揃える。
    // redb のキー順で決まると、登録時刻と理由の基準が食い違うため。ただし手動登録の
    // 理由は、由来から組み立てただけの理由より優先する。
    let other_is_older = other.registered_at < base.registered_at;
    if (other.manual && !base.manual) || (other.manual == base.manual && other_is_older) {
        base.reason = other.reason;
    }
    base.registered_at = base.registered_at.min(other.registered_at);
    base.manual |= other.manual;
    base.include_layers |= other.include_layers;
    for source in other.sources {
        if !base.sources.contains(&source) {
            base.sources.push(source);
        }
    }
    if !base.manual {
        base.reason = derived_reason(&base.sources);
    }
}

/// タグの拒否に由来するだけのダイジェストの理由。現在の由来から組み立てる。
fn derived_reason(sources: &[String]) -> String {
    format!("{} の拒否に由来", sources.join(", "))
}

/// `リポジトリ参照:タグ`。拒否リストでのタグの表記。
pub fn tag_ref(repository: &str, tag: &str) -> String {
    format!("{repository}:{tag}")
}

fn validate_reason(reason: &str) -> Result<(), DenyError> {
    if reason.chars().count() > MAX_REASON_CHARS {
        return Err(DenyError::ReasonTooLong);
    }
    Ok(())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 対象の形式を検証する。取得要求の経路にあるリポジトリ参照・ダイジェスト
/// と同じ形式だけを受け付け、照合で決して一致しない値（大文字のダイジェスト
/// など）を登録して「止めたつもり」になることを避ける。
pub fn validate_value(kind: DenyKind, value: &str) -> Result<(), DenyError> {
    match kind {
        DenyKind::Digest => {
            if crate::names::is_valid_digest(value) {
                Ok(())
            } else {
                Err(DenyError::InvalidValue(
                    "ダイジェストは sha256: に続く小文字 16 進 64 桁、または sha512: に続く小文字 16 進 128 桁にしてください",
                ))
            }
        }
        DenyKind::Repository => validate_repository(value),
        DenyKind::Tag => {
            // タグ名は `:` を含まないので、最後の `:` で分ければ一意に戻せる。
            let (repository, tag) = value.rsplit_once(':').ok_or(DenyError::InvalidValue(
                "タグは リポジトリ参照:タグ の形で指定してください",
            ))?;
            validate_repository(repository)?;
            if crate::names::is_valid_tag(tag) {
                Ok(())
            } else {
                Err(DenyError::InvalidValue(
                    "タグは英数字と . _ - だけで、128 文字以内にしてください",
                ))
            }
        }
    }
}

/// 取得要求が通る形式（`crate::names`）と同じものだけを受け付ける。要求の経路で
/// 退けられる形式（`a/./b` など）を登録して「止めたつもり」になることを避ける。
fn validate_repository(value: &str) -> Result<(), DenyError> {
    if crate::names::is_valid_repository_name(value) {
        Ok(())
    } else {
        Err(DenyError::InvalidValue(
            "リポジトリ参照は OCI の文法（小文字英数字と . _ - を区切りとし、/ で階層を分ける）で、255 文字以内にしてください",
        ))
    }
}

#[cfg(test)]
mod tests {
    fn tag_of(index: &super::DenyIndex) -> u64 {
        index.tag_generation("a/b", "x").unwrap_or(0)
    }

    fn repository_of(index: &super::DenyIndex) -> u64 {
        index.repository_entry("a/b").map_or(0, |e| e.generation)
    }

    use super::*;

    fn digest(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    #[test]
    fn add_list_remove_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        assert!(!index.is_repository_denied("library/nginx"));

        let added = index
            .add(DenyKind::Repository, "library/nginx", "テスト")
            .unwrap();
        assert!(index.is_repository_denied("library/nginx"));
        assert!(!index.is_digest_denied("library/nginx"));
        assert_eq!(index.list(), vec![added]);

        assert!(index.remove(DenyKind::Repository, "library/nginx").unwrap());
        assert!(!index.is_repository_denied("library/nginx"));
        assert!(!index.remove(DenyKind::Repository, "library/nginx").unwrap());
    }

    #[test]
    fn entries_survive_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("denylist.redb");
        let added = {
            let index = DenyIndex::open(&path).unwrap();
            index.add(DenyKind::Digest, &digest('a'), "理由").unwrap()
        };
        let index = DenyIndex::open(&path).unwrap();
        assert!(index.is_digest_denied(&digest('a')));
        assert_eq!(index.list(), vec![added]);
    }

    #[test]
    fn re_adding_updates_reason_and_keeps_registered_at() {
        let dir = tempfile::tempdir().unwrap();
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        let first = index.add(DenyKind::Repository, "a/b", "one").unwrap();
        let second = index.add(DenyKind::Repository, "a/b", "two").unwrap();
        assert_eq!(second.registered_at, first.registered_at);
        assert_eq!(second.reason, "two");
        assert_eq!(index.list().len(), 1);
    }

    /// 248〜255 文字の 1 要素名は取得経路では有効なので、`library/` を補っても
    /// 登録・照合・解除できる（正規形には長さ制限をかけない）。
    #[test]
    fn long_single_component_name_can_be_added_matched_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        let name = "a".repeat(250);
        index.add(DenyKind::Repository, &name, "長い名前").unwrap();
        assert!(index.is_repository_denied(&name));
        assert!(index.is_repository_denied(&format!("library/{name}")));
        assert!(index.remove(DenyKind::Repository, &name).unwrap());
        assert!(!index.is_repository_denied(&name));

        index
            .add_tag(&name, "1.0", &[digest('a')], &[], false, "")
            .unwrap();
        assert!(index.is_tag_denied(&name, "1.0"));
        assert!(index.remove(DenyKind::Tag, &format!("{name}:1.0")).unwrap());
        assert!(!index.is_tag_denied(&name, "1.0"));
        assert!(!index.is_digest_denied(&digest('a')));

        // 256 文字以上の元の名前は、従来どおり退ける
        assert!(matches!(
            index.add(DenyKind::Repository, &"a".repeat(256), ""),
            Err(DenyError::InvalidValue(_))
        ));
    }

    #[test]
    fn rejects_values_that_could_never_match() {
        let dir = tempfile::tempdir().unwrap();
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        for bad in [
            "",
            "Library/Nginx",
            "/abs",
            "trailing/",
            "a//b",
            "has space",
            "a:b",
        ] {
            assert!(
                matches!(
                    index.add(DenyKind::Repository, bad, ""),
                    Err(DenyError::InvalidValue(_))
                ),
                "{bad:?}"
            );
        }
        for bad in [
            "sha256:ABC",
            &format!("sha256:{}", "A".repeat(64)),
            &format!("sha512:{}", "a".repeat(64)),
            &"a".repeat(64),
            &format!("sha256:{}", "a".repeat(63)),
        ] {
            assert!(
                matches!(
                    index.add(DenyKind::Digest, bad, ""),
                    Err(DenyError::InvalidValue(_))
                ),
                "{bad:?}"
            );
        }
        assert!(index.list().is_empty());
    }

    #[test]
    fn unreadable_row_fails_startup_instead_of_being_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("denylist.redb");
        {
            let db = Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut table = txn.open_table(DENY_TABLE).unwrap();
                table
                    .insert("repository:library/nginx", "not json")
                    .unwrap();
            }
            txn.commit().unwrap();
        }
        assert!(matches!(
            DenyIndex::open(&path),
            Err(DenyError::Corrupt(key)) if key == "repository:library/nginx"
        ));
    }

    /// 永続化の間（`writer` を保持している間）も、照合は待たされない。
    /// `commit()` の fsync を待つ間に、無関係な取得要求が止まらないようにする。
    #[test]
    fn lookups_do_not_wait_while_a_writer_is_persisting() {
        let dir = tempfile::tempdir().unwrap();
        let index = std::sync::Arc::new(DenyIndex::open(dir.path().join("denylist.redb")).unwrap());
        index.add(DenyKind::Repository, "a/b", "").unwrap();

        let held = index.writer.lock().unwrap();
        let reader = {
            let index = index.clone();
            std::thread::spawn(move || {
                (
                    index.is_repository_denied("a/b"),
                    index.is_repository_denied("c/d"),
                    index.list().len(),
                )
            })
        };
        // 書き込み側が `writer` を持ったままでも、読み取りは完了する
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !reader.is_finished() {
            assert!(
                std::time::Instant::now() < deadline,
                "照合が永続化の完了を待っている"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(reader.join().unwrap(), (true, false, 1));
        drop(held);
    }

    #[test]
    fn tag_source_is_needed_only_while_the_tag_is_denied_and_unrecorded() {
        let dir = tempfile::tempdir().unwrap();
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        // タグが拒否されていなければ、内容が拒否されていても要らない
        index.add(DenyKind::Digest, &digest('b'), "").unwrap();
        assert!(!index.needs_tag_source("nginx", "1.27", &digest('b')));
        index
            .add_tag("library/nginx", "1.27", &[digest('a')], &[], false, "")
            .unwrap();
        assert!(!index.needs_tag_source("nginx", "1.27", &digest('a')));
        assert!(index.needs_tag_source("nginx", "1.27", &digest('b')));
        index
            .extend_tag(
                "nginx",
                "1.27",
                index.tag_generation("nginx", "1.27").unwrap(),
                &[digest('b')],
                &[],
            )
            .unwrap();
        assert!(!index.needs_tag_source("nginx", "1.27", &digest('b')));
    }

    #[test]
    fn tag_denial_carries_derived_digests_and_lifts_them_together() {
        let dir = tempfile::tempdir().unwrap();
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        index
            .add_tag(
                "library/nginx",
                "1.27",
                &[digest('a'), digest('b')],
                &[],
                false,
                "理由",
            )
            .unwrap();
        assert!(index.is_tag_denied("library/nginx", "1.27"));
        assert!(!index.is_tag_denied("library/nginx", "1.28"));
        assert!(!index.is_tag_denied("library/other", "1.27"));
        assert!(index.is_digest_denied(&digest('a')));
        let derived = index
            .list()
            .into_iter()
            .find(|e| e.value == digest('a'))
            .unwrap();
        assert!(!derived.manual);
        assert_eq!(derived.sources, vec!["library/nginx:1.27".to_string()]);

        assert!(index.remove(DenyKind::Tag, "library/nginx:1.27").unwrap());
        assert!(!index.is_tag_denied("library/nginx", "1.27"));
        assert!(!index.is_digest_denied(&digest('a')));
        assert!(index.list().is_empty());
        assert!(!index.remove(DenyKind::Tag, "library/nginx:1.27").unwrap());
    }

    #[test]
    fn digest_shared_by_two_tags_stays_until_both_are_lifted() {
        let dir = tempfile::tempdir().unwrap();
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        index
            .add_tag("a/b", "x", &[digest('a')], &[], false, "")
            .unwrap();
        index
            .add_tag("a/b", "y", &[digest('a')], &[], false, "")
            .unwrap();
        index.remove(DenyKind::Tag, "a/b:x").unwrap();
        assert!(index.is_digest_denied(&digest('a')));
        index.remove(DenyKind::Tag, "a/b:y").unwrap();
        assert!(!index.is_digest_denied(&digest('a')));
    }

    #[test]
    fn manually_registered_digest_outlives_the_tag_and_derived_one_cannot_be_lifted_alone() {
        let dir = tempfile::tempdir().unwrap();
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        index
            .add_tag("a/b", "x", &[digest('a')], &[], false, "")
            .unwrap();
        // タグに由来するだけの間は、単独では解除できない
        assert!(matches!(
            index.remove(DenyKind::Digest, &digest('a')),
            Err(DenyError::Derived(_))
        ));
        assert!(index.is_digest_denied(&digest('a')));
        // 運用者が直接登録すると、タグを解除しても残る
        index.add(DenyKind::Digest, &digest('a'), "直接").unwrap();
        index.remove(DenyKind::Tag, "a/b:x").unwrap();
        assert!(index.is_digest_denied(&digest('a')));
        // 直接登録の分は解除できる
        assert!(index.remove(DenyKind::Digest, &digest('a')).unwrap());
        assert!(!index.is_digest_denied(&digest('a')));
    }

    #[test]
    fn tag_entries_and_provenance_survive_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("denylist.redb");
        {
            let index = DenyIndex::open(&path).unwrap();
            index
                .add_tag("a/b", "x", &[digest('a')], &[], false, "理由")
                .unwrap();
        }
        let index = DenyIndex::open(&path).unwrap();
        assert!(index.is_tag_denied("a/b", "x"));
        assert!(matches!(
            index.remove(DenyKind::Digest, &digest('a')),
            Err(DenyError::Derived(_))
        ));
        index.remove(DenyKind::Tag, "a/b:x").unwrap();
        assert!(index.list().is_empty());
    }

    /// 由来を記録する前の版が保存した行（`manual` / `sources` が無い）は、運用者が
    /// 直接登録したものとして読む。
    #[test]
    fn rows_saved_before_provenance_are_read_as_manual() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("denylist.redb");
        {
            let db = Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut table = txn.open_table(DENY_TABLE).unwrap();
                table
                    .insert(
                        "repository:library/nginx",
                        r#"{"reason":"旧","registered_at":7}"#,
                    )
                    .unwrap();
            }
            txn.commit().unwrap();
        }
        let index = DenyIndex::open(&path).unwrap();
        let entry = index.list().remove(0);
        assert!(entry.manual);
        assert!(entry.sources.is_empty());
        assert_eq!(entry.registered_at, 7);
    }

    /// タグに由来するだけの行の理由は、現在の由来から組み立てる。解除したタグの名前や、
    /// 外した直接登録の理由を残さない。
    #[test]
    fn derived_reason_follows_the_remaining_sources() {
        let dir = tempfile::tempdir().unwrap();
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        let reason_of = |index: &DenyIndex| {
            index
                .list()
                .into_iter()
                .find(|e| e.value == digest('a'))
                .map(|e| e.reason)
        };
        index
            .add_tag("a/b", "x", &[digest('a')], &[], false, "")
            .unwrap();
        index
            .add_tag("a/b", "y", &[digest('a')], &[], false, "")
            .unwrap();
        index.remove(DenyKind::Tag, "a/b:x").unwrap();
        let reason = reason_of(&index).unwrap();
        assert!(
            reason.contains("a/b:y") && !reason.contains("a/b:x"),
            "{reason}"
        );

        // 直接登録の理由は、直接登録が有効な間だけ保つ
        index
            .add(DenyKind::Digest, &digest('a'), "運用者の理由")
            .unwrap();
        assert_eq!(reason_of(&index).unwrap(), "運用者の理由");
        index.remove(DenyKind::Digest, &digest('a')).unwrap();
        let reason = reason_of(&index).unwrap();
        assert!(
            !reason.contains("運用者の理由") && reason.contains("a/b:y"),
            "{reason}"
        );
    }

    /// config・層を加えるかは、書き込む時点のタグの登録で決める（REQ-0071）。
    #[test]
    fn extend_tag_takes_the_layers_choice_from_the_current_registration() {
        let dir = tempfile::tempdir().unwrap();
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        let (manifest, blob) = ([digest('a')], [digest('b')]);
        index.add_tag("a/b", "x", &[], &[], false, "").unwrap();
        assert!(index
            .extend_tag("a/b", "x", tag_of(&index), &manifest, &blob)
            .unwrap());
        assert!(index.is_digest_denied(&manifest[0]));
        assert!(!index.is_digest_denied(&blob[0]));
        index.add_tag("a/b", "x", &[], &[], true, "").unwrap();
        assert!(index
            .extend_tag("a/b", "x", tag_of(&index), &manifest, &blob)
            .unwrap());
        assert!(index.is_digest_denied(&blob[0]));
    }

    /// REQ-0104: 解除して登録し直した拒否には、前の登録の番号では加えられない。
    #[test]
    fn digests_are_not_added_to_a_registration_made_after_they_were_read() {
        let dir = tempfile::tempdir().unwrap();
        let index = super::DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        let digest = format!("sha256:{}", "a".repeat(64));
        for repository in [false, true] {
            let register = || {
                if repository {
                    index.add_repository("a/b", &[], &[], false, "").unwrap()
                } else {
                    index.add_tag("a/b", "x", &[], &[], false, "").unwrap()
                }
            };
            let first = register();
            assert!(index.remove(first.kind, &first.value).unwrap());
            let second = register();
            let extend = |generation| {
                if repository {
                    index.extend_repository("a/b", generation, std::slice::from_ref(&digest), &[])
                } else {
                    index.extend_tag("a/b", "x", generation, std::slice::from_ref(&digest), &[])
                }
                .unwrap()
            };
            assert!(!extend(first.generation));
            assert!(!index.is_digest_denied(&digest));
            assert!(extend(second.generation));
            assert!(index.remove(second.kind, &second.value).unwrap());
        }
    }

    #[test]
    fn extend_tag_adds_digests_only_to_a_denied_tag() {
        let dir = tempfile::tempdir().unwrap();
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        // 拒否されていないタグには加えない
        assert!(!index
            .extend_tag("a/b", "x", tag_of(&index), &[digest('a')], &[])
            .unwrap());
        assert!(!index.is_digest_denied(&digest('a')));

        index
            .add_tag("a/b", "x", &[digest('b')], &[], false, "")
            .unwrap();
        assert!(index
            .extend_tag("a/b", "x", tag_of(&index), &[digest('a')], &[])
            .unwrap());
        assert!(index.is_digest_denied(&digest('a')));
        // タグの解除で、後から加えた分も外れる
        index.remove(DenyKind::Tag, "a/b:x").unwrap();
        assert!(index.list().is_empty());
        assert!(matches!(
            index.extend_tag("a/b", "x", tag_of(&index), &["sha256:xyz".to_string()], &[]),
            Err(DenyError::InvalidValue(_))
        ));
    }

    #[test]
    fn rejects_malformed_tags() {
        let dir = tempfile::tempdir().unwrap();
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        for (repository, tag) in [
            ("a/b", ""),
            ("a/b", "-x"),
            ("a/b", ".x"),
            ("a/b", "x y"),
            ("a/b", "x:y"),
            ("A/b", "x"),
            ("", "x"),
        ] {
            assert!(
                matches!(
                    index.add_tag(repository, tag, &[], &[], false, ""),
                    Err(DenyError::InvalidValue(_))
                ),
                "{repository}:{tag}"
            );
        }
        assert!(matches!(
            index.add_tag("a/b", "x", &["sha256:xyz".to_string()], &[], false, ""),
            Err(DenyError::InvalidValue(_))
        ));
        // 不正な導出ダイジェストを含む登録は、タグ名も含めて何も残さない
        assert!(index.list().is_empty());
        assert!(index
            .add_tag("a/b", &"x".repeat(128), &[], &[], false, "")
            .is_ok());
        assert!(index
            .add_tag("a/b", &"x".repeat(129), &[], &[], false, "")
            .is_err());
        assert!(index.add_tag("a/b", "_ok-1.2", &[], &[], false, "").is_ok());
    }

    #[test]
    fn rejects_overlong_reason() {
        let dir = tempfile::tempdir().unwrap();
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        let reason = "あ".repeat(MAX_REASON_CHARS + 1);
        assert!(matches!(
            index.add(DenyKind::Repository, "a/b", &reason),
            Err(DenyError::ReasonTooLong)
        ));
        let reason = "あ".repeat(MAX_REASON_CHARS);
        assert!(index.add(DenyKind::Repository, "a/b", &reason).is_ok());
    }

    #[test]
    fn single_element_names_are_canonicalized_on_add_match_and_remove() {
        let dir = tempfile::tempdir().unwrap();
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        let entry = index.add(DenyKind::Repository, "nginx", "").unwrap();
        assert_eq!(entry.value, "library/nginx");
        assert!(index.is_repository_denied("nginx"));
        assert!(index.is_repository_denied("library/nginx"));
        assert!(!index.is_repository_denied("myorg/nginx"));
        index
            .add(DenyKind::Repository, "library/nginx", "")
            .unwrap();
        assert_eq!(index.list().len(), 1);
        index.add(DenyKind::Tag, "redis:7", "").unwrap();
        assert!(index.is_tag_denied("library/redis", "7"));
        assert!(index.is_tag_denied("redis", "7"));
        assert!(index.remove(DenyKind::Repository, "nginx").unwrap());
        assert!(!index.is_repository_denied("library/nginx"));
    }

    #[test]
    fn rows_saved_as_single_element_are_merged_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("denylist.redb");
        {
            let db = Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut table = txn.open_table(DENY_TABLE).unwrap();
                let row = |reason: &str, at: u64| {
                    format!(r#"{{"reason":"{reason}","registered_at":{at}}}"#)
                };
                table
                    .insert("repository:nginx", row("古い", 10).as_str())
                    .unwrap();
                table
                    .insert("repository:library/nginx", row("新しい", 20).as_str())
                    .unwrap();
                table.insert("tag:redis:7", row("t", 5).as_str()).unwrap();
            }
            txn.commit().unwrap();
        }
        {
            let index = DenyIndex::open(&path).unwrap();
            let list = index.list();
            assert_eq!(list.len(), 2, "{list:?}");
            let repo = list
                .iter()
                .find(|e| e.kind == DenyKind::Repository)
                .unwrap();
            assert_eq!(repo.value, "library/nginx");
            assert_eq!(repo.registered_at, 10);
            // 理由も、古い方（最初に登録した行）に揃える
            assert_eq!(repo.reason, "古い");
            assert!(index.is_tag_denied("library/redis", "7"));
            // 解除が再起動で巻き戻らない
            assert!(index.remove(DenyKind::Repository, "nginx").unwrap());
        }
        let index = DenyIndex::open(&path).unwrap();
        assert!(!index.is_repository_denied("nginx"));
        assert!(index.is_tag_denied("redis", "7"));
    }

    #[test]
    fn rejects_dot_segments_in_repository_and_tag_values() {
        let dir = tempfile::tempdir().unwrap();
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        for bad in [
            "a/../b",
            "a/./b",
            "..",
            ".",
            "../a",
            "./a",
            "a/..",
            "a/.",
            "a/b/../..",
            "a/%2e%2e/b",
        ] {
            assert!(
                matches!(
                    index.add(DenyKind::Repository, bad, ""),
                    Err(DenyError::InvalidValue(_))
                ),
                "repository {bad:?}"
            );
            assert!(
                matches!(
                    index.add(DenyKind::Tag, &format!("{bad}:1.0"), ""),
                    Err(DenyError::InvalidValue(_))
                ),
                "tag {bad:?}"
            );
        }
        assert!(index.list().is_empty());
    }

    /// 行を直接書き込んでから開く。
    fn open_with_rows(rows: &[(&str, &str)]) -> (tempfile::TempDir, DenyIndex) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("denylist.redb");
        {
            let db = Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut table = txn.open_table(DENY_TABLE).unwrap();
                for (key, value) in rows {
                    table.insert(key, value).unwrap();
                }
            }
            txn.commit().unwrap();
        }
        let index = DenyIndex::open(&path).unwrap();
        (dir, index)
    }

    fn row(manual: bool, sources: &[&str]) -> String {
        serde_json::json!({
            "reason": "理由", "registered_at": 7, "manual": manual, "sources": sources,
        })
        .to_string()
    }

    /// 対応する登録の無い由来（旧版がリポジトリの登録だけを消した場合など）は、
    /// 読み込み時に外す。由来が無くなり直接登録でもない行は消し、結果を保存する。
    #[test]
    fn sources_without_a_registration_are_dropped_on_open() {
        let (a, b, c) = (digest('a'), digest('b'), digest('c'));
        let keys = [
            format!("digest:{a}"),
            format!("digest:{b}"),
            format!("digest:{c}"),
        ];
        let registered = row(true, &[]);
        let long_gone = format!("library/{}", "z".repeat(250));
        let (dir, index) = open_with_rows(&[
            // `library/` を補うと上限を超える長い名前も、登録が無ければ外す
            (
                &keys[0],
                &row(false, &["gone/repo", "gone/repo:1", &long_gone]),
            ),
            (&keys[1], &row(true, &["gone/repo"])),
            (&keys[2], &row(false, &["gone/repo", "kept/repo"])),
            ("repository:kept/repo", &registered),
        ]);
        let check = |index: &DenyIndex| {
            assert!(!index.is_digest_denied(&a));
            let list = index.list();
            let find = |d: &str| list.iter().find(|e| e.value == d).unwrap().clone();
            assert!(find(&b).manual && find(&b).sources.is_empty());
            assert_eq!(find(&b).reason, "理由");
            assert_eq!(find(&c).sources, ["kept/repo"]);
            assert_eq!(find(&c).reason, derived_reason(&find(&c).sources));
        };
        check(&index);
        drop(index);
        // 消した行は、保存先にも残らない
        {
            let db = Database::create(dir.path().join("denylist.redb")).unwrap();
            let txn = db.begin_read().unwrap();
            let table = txn.open_table(DENY_TABLE).unwrap();
            assert!(table.get(keys[0].as_str()).unwrap().is_none());
        }
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        check(&index);
        assert!(index.remove(DenyKind::Digest, &b).unwrap());
        drop(index);
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        assert!(!index.is_digest_denied(&a) && !index.is_digest_denied(&b));
        assert!(index.is_digest_denied(&c));
    }

    /// 対応する登録がある由来は、短い名前・以前の版の行でも外さない。形の分からない
    /// 由来と、由来の無い行も残す。
    #[test]
    fn valid_or_unrecognized_sources_are_kept_on_open() {
        let long = "a".repeat(250);
        let digests: Vec<String> = ['a', 'b', 'c', 'd', 'e', 'f', '0', '1']
            .into_iter()
            .map(digest)
            .collect();
        let keys: Vec<String> = digests.iter().map(|d| format!("digest:{d}")).collect();
        let old = r#"{"reason":"旧","registered_at":7}"#;
        let long_tag = format!("tag:{long}:1");
        let long_source = format!("library/{long}:1");
        let long_repo = format!("repository:{}", "b".repeat(250));
        let long_repo_source = format!("library/{}", "b".repeat(250));
        let (_dir, index) = open_with_rows(&[
            // 正規形の行と短い名前の由来、短い名前の行と正規形の由来
            ("tag:library/nginx:1.27", old),
            ("tag:redis:7", old),
            ("repository:busybox", old),
            ("repository:library/alpine", old),
            (&long_tag, old),
            (&long_repo, old),
            (&keys[0], &row(false, &["nginx:1.27"])),
            (&keys[1], &row(false, &["library/redis:7"])),
            (&keys[2], &row(false, &["library/busybox"])),
            (&keys[3], &row(false, &["alpine"])),
            (&keys[4], &row(false, &[&long_source])),
            (&keys[5], &row(false, &[&long_repo_source])),
            (&keys[6], &row(false, &["Not A Name"])),
            (&keys[7], &row(false, &[])),
        ]);
        for d in &digests {
            assert!(index.is_digest_denied(d), "{d}");
        }
        for (kind, value, d) in [
            (DenyKind::Tag, "library/nginx:1.27", 0),
            (DenyKind::Tag, "redis:7", 1),
            (DenyKind::Repository, "busybox", 2),
            (DenyKind::Repository, "library/alpine", 3),
        ] {
            assert!(index.remove(kind, value).unwrap());
            assert!(!index.is_digest_denied(&digests[d]), "{value}");
        }
    }

    /// 指定の有無は、書き込む時点の登録で決める。指定を外した状態で始めた導出が、
    /// 指定を付けた後に終わっても、config・層を取りこぼさない。
    #[test]
    fn repository_blobs_follow_the_current_registration() {
        let dir = tempfile::tempdir().unwrap();
        let index = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        let (manifest, blob) = ([digest('a')], [digest('b')]);
        index.add_repository("a/b", &[], &[], false, "").unwrap();
        assert!(index
            .extend_repository("a/b", repository_of(&index), &manifest, &blob)
            .unwrap());
        assert!(index.is_digest_denied(&manifest[0]));
        assert!(!index.is_digest_denied(&blob[0]));
        index.add_repository("a/b", &[], &[], true, "").unwrap();
        assert!(index
            .extend_repository("a/b", repository_of(&index), &manifest, &blob)
            .unwrap());
        assert!(index.is_digest_denied(&blob[0]));
    }
}
