//! blob ごとの最終参照時刻とサイズの索引（REQ-0023 の LRU 退避、
//! README の `index.redb` に相当）。
//!
//! 「最終参照時刻」は壁時計ではなく、参照のたびに増える論理的な連番で表す。
//! 壁時計（秒単位）では同じ秒内の複数回の参照が区別できず、退避順序が不定に
//! なるため。
//!
//! 記録の本体は主記憶に持つ。配信の命中ごとに永続化すると、redb の書き込み
//! （fsync を伴う）が応答の経路に載ってしまうため、命中は主記憶上の連番の更新
//! だけで済ませ、変更は [`AccessIndex::flush`] がまとめて 1 回の書き込みで
//! 永続化する。永続化前にプロセスが終了しても失われるのは直近の参照順序の
//! 更新だけで、blob 本体は失われない（再起動後は実体から再構成する）。
//!
//! 同じファイルに、ルーティングメモ（REQ-0106）とタグの再検証状態（REQ-0107）
//! も保持する。これらも同じ方式で、記録は呼び出し側の主記憶に持ち、変更だけを
//! ここへ積んで [`AccessIndex::flush`] が同じ書き込みで永続化する（応答の経路で
//! redb の書き込みを待たない）。負のキャッシュ（REQ-0004）と統計は保持しない。
//!
//! 壊れたファイルは、起動時に [`AccessIndex::open_or_rebuild`] が作り直す
//! （REQ-0105）。

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

use redb::{Builder, CompactionMode, Database, ReadableDatabase, ReadableTable, TableDefinition};

const SIZE_TABLE: TableDefinition<&str, u64> = TableDefinition::new("blob_size");
const ACCESS_TABLE: TableDefinition<&str, u64> = TableDefinition::new("blob_last_access");
/// ルーティングメモ（REQ-0106）。リポジトリ参照 → 上流の識別子。
const ROUTING_TABLE: TableDefinition<&str, &str> = TableDefinition::new("routing_memo");
/// ルーティングメモを記録した時の設定順序の指紋など、単独の値。
const META_TABLE: TableDefinition<&str, &str> = TableDefinition::new("meta");
const ROUTING_FINGERPRINT_KEY: &str = "routing_order_fingerprint";
/// 動いていた最後の時刻（UNIX 時刻・ミリ秒。REQ-0094 の停止時間の判定に使う）。
const LAST_ALIVE_KEY: &str = "last_alive_unix_ms";
/// 作り直した索引で、マニフェストの記録がまだ揃っていない印（REQ-0105）。値は使わない。
const RECORDS_PENDING_KEY: &str = "manifest_records_pending";
/// タグの再検証状態（REQ-0107）。`上流 NUL リポジトリ NUL タグ` → (ダイジェスト, 最終再検証の UNIX 時刻（ミリ秒）)。
///
/// 秒で保存していた旧形式の表（`tag_state`）とは名前を分けてある。同じ名前で
/// 単位だけ変えると、旧い値をミリ秒として読んでしまい、誤って「大昔」に解釈する。
const TAG_TABLE: TableDefinition<&str, (&str, u64)> = TableDefinition::new("tag_state_ms");
/// マニフェストとして取得し保存したダイジェスト（REQ-0088）。値は使わない。
const MANIFEST_TABLE: TableDefinition<&str, u8> = TableDefinition::new("manifest_digests");
/// タグが最後に参照された時刻（REQ-0094）。`上流 NUL リポジトリ NUL タグ` → UNIX 時刻（ミリ秒）。
const TAG_USE_TABLE: TableDefinition<&str, u64> = TableDefinition::new("tag_last_used");
/// 旧形式（秒）の表。起動時に捨てる（期限切れ扱いで再検証される）。
/// 空でない期限切れのタグの記録（`expired.json`）がある上流の印（REQ-0094）。
/// 記録と写しが両方なくなった場合に、空の記録と見分ける。
const EXPIRED_MARK_TABLE: TableDefinition<&str, u8> = TableDefinition::new("expired_record_marks");
const LEGACY_TAG_TABLE: TableDefinition<&str, (&str, u64)> = TableDefinition::new("tag_state");

/// 永続化されたタグの再検証状態の 1 件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTagState {
    pub upstream: String,
    pub repository: String,
    pub tag: String,
    pub digest: String,
    /// 最終再検証の時刻（UNIX 時刻・ミリ秒。壁時計）。
    pub fetched_at_unix_ms: u64,
}

/// 永続化されたルーティングメモ。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredRouting {
    /// 記録した時の設定順序の指紋。
    pub fingerprint: Option<String>,
    pub entries: Vec<(String, String)>,
}

/// 表ひとつ分の、永続化されていない変更。`clear` は「表の全消去が先にある」。
#[derive(Debug)]
struct Pending<V> {
    clear: bool,
    ops: HashMap<String, Option<V>>,
}

impl<V> Default for Pending<V> {
    fn default() -> Self {
        Self {
            clear: false,
            ops: HashMap::new(),
        }
    }
}

impl<V> Pending<V> {
    fn is_empty(&self) -> bool {
        !self.clear && self.ops.is_empty()
    }

    /// 書き込みに失敗した古い変更 `older` を、より新しい現在の変更の下へ戻す。
    fn restore(&mut self, older: Pending<V>) {
        if self.clear {
            // 現在の変更は全消去を含むので、それより古い変更は意味を持たない。
            return;
        }
        let newer = std::mem::take(&mut self.ops);
        self.clear = older.clear;
        self.ops = older.ops;
        self.ops.extend(newer);
    }
}

/// 1 件の記録。退避の候補を選ぶために [`AccessIndex::snapshot`] が返す。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessRecord {
    pub digest: String,
    pub size: u64,
    pub seq: u64,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    size: u64,
    seq: u64,
}

/// [`AccessIndex::take`] が外した記録。[`AccessIndex::restore`] で戻せる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TakenRecord {
    pub size: u64,
    pub seq: u64,
    /// マニフェストとして保存した記録（REQ-0088）も持っていたか。
    pub manifest: bool,
}

#[derive(Default)]
struct State {
    entries: HashMap<String, Entry>,
    /// `entries` の `size` の合計。
    total: u64,
    /// 永続化されていない変更（追加・更新）のあるダイジェスト。
    dirty: HashSet<String>,
    /// 永続化されていない削除。
    removed: HashSet<String>,
    routing: Pending<String>,
    /// 永続化されていない、設定順序の指紋の更新。
    routing_fingerprint: Option<String>,
    tags: Pending<(String, u64)>,
    /// タグが最後に参照された時刻（REQ-0094）。全件を主記憶にも持つ。
    tag_uses: HashMap<String, u64>,
    /// 永続化されていない、参照時刻の変更。
    tag_use_ops: Pending<u64>,
    /// 動いていた最後の時刻、永続化した値、それだけでも書き出す必要があるか。
    last_alive: Option<u64>,
    alive_persisted: Option<u64>,
    alive_dirty: bool,
    /// マニフェストとして保存したダイジェスト（REQ-0088）。
    manifests: HashSet<String>,
    /// 永続化されていない、マニフェストの記録の変更（`None` は削除）。
    manifest_ops: HashMap<String, Option<u8>>,
    /// 期限切れの記録の印。永続化した分だけを持つ。
    expired_marks: HashSet<String>,
}

impl State {
    fn insert(&mut self, digest: &str, entry: Entry) {
        if let Some(old) = self.entries.insert(digest.to_string(), entry) {
            self.total -= old.size;
        }
        self.total += entry.size;
        self.dirty.insert(digest.to_string());
        self.removed.remove(digest);
    }

    fn remove(&mut self, digest: &str) -> bool {
        self.take(digest).is_some()
    }

    /// 記録を外し、外した記録を返す。マニフェストとしての記録も外す（実体を消すので、
    /// 取り直した時に記録し直す）。戻す時のために、その記録の有無も返す。
    fn take(&mut self, digest: &str) -> Option<TakenRecord> {
        let old = self.entries.remove(digest)?;
        self.total -= old.size;
        self.dirty.remove(digest);
        self.removed.insert(digest.to_string());
        let manifest = self.manifests.remove(digest);
        if manifest {
            self.manifest_ops.insert(digest.to_string(), None);
        }
        Some(TakenRecord {
            size: old.size,
            seq: old.seq,
            manifest,
        })
    }
}

/// 他に書き出す変更が無い時に、動いていた時刻だけを書き直す間隔。停止時間の判定は
/// 日単位の保持期間に対するものなので、粗くてよい。
const ALIVE_WRITE_INTERVAL_MS: u64 = 60 * 60 * 1000;

fn shift(state: &mut State, delta_ms: i64, now_unix_ms: u64) {
    for (key, used) in &mut state.tag_uses {
        *used = used.saturating_add_signed(delta_ms).min(now_unix_ms);
        state.tag_use_ops.ops.insert(key.clone(), Some(*used));
    }
}

pub(super) fn tag_key(upstream: &str, repository: &str, tag: &str) -> String {
    format!("{upstream}\0{repository}\0{tag}")
}

pub struct AccessIndex {
    /// 通常の読み書きは共有で、最適化（`compact`）だけが排他で取る。
    db: RwLock<Database>,
    state: Mutex<State>,
    next_seq: AtomicU64,
    /// `flush` 同士を直列にする。スナップショットの取得と書き込みの間に別の
    /// `flush` が割り込むと、古い内容が新しい内容を上書きして永続化される。
    flush_lock: Mutex<()>,
    /// [`RECORDS_PENDING_KEY`] があるか。
    records_pending: AtomicBool,
    /// 書き出しを失敗させる（テスト用）。
    fail_flush: AtomicBool,
}

/// 索引ファイルが壊れていると言える誤りか（REQ-0105）。それ以外（別のプロセスが
/// 使っている、権限や空き容量、装置の誤り、形式の版の違い、表の型の違い）は、
/// 作り直すと健全な記録を失うので、起動を中止する。
fn proves_corruption(err: &redb::Error) -> bool {
    match err {
        // 版の番号は、新しい形式なのか破損なのかを区別できない。
        redb::Error::Corrupted(message) => !message.starts_with("Expected file format version"),
        // 先頭の識別子の不一致と、内容の指す位置より短いファイル。どちらも redb と
        // 標準ライブラリが作る種類で、OS の誤り（装置・権限・空き容量など）は
        // この種類にならない。
        redb::Error::Io(err) => matches!(
            err.kind(),
            ErrorKind::InvalidData | ErrorKind::UnexpectedEof
        ),
        _ => false,
    }
}

/// 保存先（`root/blobs/`）に、取得途中の一時ファイル以外のものがあるか。
fn has_stored_content(root: &Path) -> std::io::Result<bool> {
    for algorithm in ["sha256", "sha512"] {
        let entries = match std::fs::read_dir(root.join("blobs").join(algorithm)) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        for entry in entries {
            if !entry?.file_name().to_string_lossy().contains(".tmp.") {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn remove_if_exists(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(err) if err.kind() != ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

/// `from` を残したまま、同じ内容を `to`（前のものは置き換える）にも置く。
/// ハードリンクを作れないファイルシステムでは、写して同期する。
fn preserve(
    from: &Path,
    to: &Path,
    link: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    remove_if_exists(to)?;
    if link(from, to).is_ok() {
        return Ok(());
    }
    std::fs::copy(from, to)?;
    std::fs::File::open(to)?.sync_all()
}

/// 失敗しても置き換えは済んでいるので、警告にとどめる。
fn sync_parent(path: &Path) {
    let Some(dir) = path.parent() else { return };
    if let Err(err) = std::fs::File::open(dir).and_then(|dir| dir.sync_all()) {
        tracing::warn!(%err, "保存先の同期に失敗しました");
    }
}

impl AccessIndex {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, redb::Error> {
        // 開く時に全体の検査値を確かめる。確かめないと、壊れた内容を読んだ時に
        // redb が異常終了し、壊れたと判定できない（REQ-0105）。
        let db = Builder::new()
            .set_check_integrity_on_open(true)
            .create(path)?;
        let mut state = State::default();
        let mut max_seq = 0u64;
        let write_txn = db.begin_write()?;
        {
            // 表を作っておく（初回の読み取りで「表が無い」にならないように）。
            write_txn.open_table(SIZE_TABLE)?;
            write_txn.open_table(ACCESS_TABLE)?;
            write_txn.open_table(ROUTING_TABLE)?;
            write_txn.open_table(META_TABLE)?;
            write_txn.open_table(TAG_TABLE)?;
            write_txn.open_table(MANIFEST_TABLE)?;
            write_txn.open_table(TAG_USE_TABLE)?;
            write_txn.open_table(EXPIRED_MARK_TABLE)?;
        }
        // 秒で保存していた旧形式の表は読み捨てる。
        write_txn.delete_table(LEGACY_TAG_TABLE)?;
        write_txn.commit()?;

        let read_txn = db.begin_read()?;
        let sizes = read_txn.open_table(SIZE_TABLE)?;
        let access = read_txn.open_table(ACCESS_TABLE)?;
        for item in access.iter()? {
            let (key, value) = item?;
            let digest = key.value().to_string();
            let seq = value.value();
            max_seq = max_seq.max(seq);
            let size = sizes.get(digest.as_str())?.map_or(0, |guard| guard.value());
            state.total += size;
            state.entries.insert(digest, Entry { size, seq });
        }
        drop((sizes, access));
        let manifests = read_txn.open_table(MANIFEST_TABLE)?;
        for item in manifests.iter()? {
            let (key, _) = item?;
            state.manifests.insert(key.value().to_string());
        }
        drop(manifests);
        let marks = read_txn.open_table(EXPIRED_MARK_TABLE)?;
        for item in marks.iter()? {
            let (key, _) = item?;
            state.expired_marks.insert(key.value().to_string());
        }
        drop(marks);
        let tag_uses = read_txn.open_table(TAG_USE_TABLE)?;
        for item in tag_uses.iter()? {
            let (key, value) = item?;
            state
                .tag_uses
                .insert(key.value().to_string(), value.value());
        }
        drop(tag_uses);
        let meta = read_txn.open_table(META_TABLE)?;
        let records_pending = meta.get(RECORDS_PENDING_KEY)?.is_some();
        state.last_alive = meta
            .get(LAST_ALIVE_KEY)?
            .and_then(|value| value.value().parse().ok());
        state.alive_persisted = state.last_alive;
        drop(meta);
        drop(read_txn);

        Ok(Self {
            db: RwLock::new(db),
            state: Mutex::new(state),
            next_seq: AtomicU64::new(max_seq + 1),
            flush_lock: Mutex::new(()),
            records_pending: AtomicBool::new(records_pending),
            fail_flush: AtomicBool::new(false),
        })
    }

    /// [`AccessIndex::open`] と同じだが、壊れていると判定できるファイルは、1 つだけ
    /// 退避して（`index.redb.broken`）空の索引に置き換える（REQ-0105）。ファイルが
    /// 無いか空なのに保存内容がある場合も、作り直しと同じ扱いにする（運用者が手で
    /// 消した場合など）。
    ///
    /// 置き換えは別名で作った索引の改名 1 回なので、どこで停止しても、次の起動で
    /// 開くのは壊れたままのファイル（やり直す）か、作り直し終えた索引になる。
    ///
    /// 同じ保存先に対する組み立ては、同時に 1 つだけにすること（索引の作り直しが
    /// 重なると壊れる）。サーバは `denylist.redb` を先に開くことでこれを保証する。
    pub fn open_or_rebuild(path: impl AsRef<Path>) -> Result<Self, redb::Error> {
        let path = path.as_ref();
        let new = path.with_extension("redb.new");
        let empty = match std::fs::metadata(path) {
            Ok(meta) => meta.is_file() && meta.len() == 0,
            Err(err) => err.kind() == ErrorKind::NotFound,
        };
        if empty && has_stored_content(path.parent().unwrap_or(Path::new(".")))? {
            tracing::warn!(
                path = %path.display(),
                "索引（index.redb）がありません。保存内容があるため作り直します。最後に参照した順序、ルーティングメモ、タグを参照した時刻、タグの再検証の時刻は引き継げません"
            );
            Self::create_pending(&new)?;
            std::fs::rename(&new, path)?;
            sync_parent(path);
            return Self::open(path);
        }
        let damage = match Self::open(path) {
            Err(err) if proves_corruption(&err) => err,
            opened => return opened,
        };
        let broken = path.with_extension("redb.broken");
        tracing::error!(
            path = %path.display(),
            error = %damage,
            "索引（index.redb）が壊れています。退避して作り直します"
        );
        Self::create_pending(&new)?;
        preserve(path, &broken, |from, to| std::fs::hard_link(from, to))?;
        sync_parent(path);
        std::fs::rename(&new, path)?;
        sync_parent(path);
        tracing::warn!(
            kept = %broken.display(),
            "索引を作り直しました。使用量とマニフェストの記録は保存内容とタグの記録から作り直します。最後に参照した順序、ルーティングメモ、タグを参照した時刻、タグの再検証の時刻は失われました"
        );
        Self::open(path)
    }

    /// マニフェストの記録が揃っていない印を持つ空の索引を、`path` に作る。
    fn create_pending(path: &Path) -> Result<(), redb::Error> {
        remove_if_exists(path)?;
        Self::open(path)?.set_records_pending(true)
    }

    /// 作り直した索引で、マニフェストの記録がまだ揃っていないか。揃うまで回収
    /// しない（記録の無い子が参照する層を、参照が無いと取り違える）。
    pub fn records_pending(&self) -> bool {
        self.records_pending.load(Ordering::SeqCst)
    }

    /// マニフェストの記録を書き出してから、揃っていない印を消す。
    pub fn finish_record_rebuild(&self) -> Result<(), redb::Error> {
        self.flush()?;
        self.set_records_pending(false)
    }

    fn set_records_pending(&self, pending: bool) -> Result<(), redb::Error> {
        let db = self
            .db
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let write_txn = db.begin_write()?;
        {
            let mut meta = write_txn.open_table(META_TABLE)?;
            if pending {
                meta.insert(RECORDS_PENDING_KEY, "")?;
            } else {
                meta.remove(RECORDS_PENDING_KEY)?;
            }
        }
        write_txn.commit()?;
        self.records_pending.store(pending, Ordering::SeqCst);
        Ok(())
    }

    /// 空でない期限切れの記録がある（はずの）上流か。
    pub(super) fn has_expired_mark(&self, upstream_id: &str) -> bool {
        self.lock().expired_marks.contains(upstream_id)
    }

    pub(super) fn expired_marks(&self) -> Vec<String> {
        self.lock().expired_marks.iter().cloned().collect()
    }

    /// 期限切れの記録の印を付け外しする。まとめて書き出さず、戻る前に永続化する
    /// （タグを索引から外す前に残っている必要がある）。呼び出し側はタグ索引の排他を
    /// 持つこと。
    pub(super) fn set_expired_mark(
        &self,
        upstream_id: &str,
        marked: bool,
    ) -> Result<(), redb::Error> {
        if self.has_expired_mark(upstream_id) == marked {
            return Ok(());
        }
        let db = self
            .db
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let write_txn = db.begin_write()?;
        {
            let mut marks = write_txn.open_table(EXPIRED_MARK_TABLE)?;
            if marked {
                marks.insert(upstream_id, 1)?;
            } else {
                marks.remove(upstream_id)?;
            }
        }
        write_txn.commit()?;
        let mut state = self.lock();
        if marked {
            state.expired_marks.insert(upstream_id.to_string());
        } else {
            state.expired_marks.remove(upstream_id);
        }
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // 保持中に panic しても、記録自体は壊れない（単純な表の更新だけ）。
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `digest` を参照済みとして記録する。既存の記録があれば上書きする。
    pub fn touch(&self, digest: &str, size: u64) -> u64 {
        let mut state = self.lock();
        // 連番はロックの中で採る。外で採ると、同じダイジェストへの並行した
        // 参照で、古い連番が後から書き込まれて順序が後退する。
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        state.insert(digest, Entry { size, seq });
        seq
    }

    /// 保存内容の `digest` を参照済みとして記録し、実体（`path`）が既に無ければ記録を
    /// 取り消して `false` を返す（実体の無い記録は、使用量を実際より大きくする）。
    /// 有無を確かめられない（I/O の誤り）時は、あるとみなして記録を残す。
    ///
    /// 削除の側は実体を消した後に [`AccessIndex::forget_if_absent`] を呼ぶ。記録して
    /// から確かめ、消してから確かめるので、どちらが先でも記録は残らず、排他は要らない。
    pub(crate) fn touch_stored(&self, digest: &str, size: u64, path: &Path) -> bool {
        self.touch(digest, size);
        if matches!(path.try_exists(), Ok(false)) {
            self.forget_if_absent(digest, path);
            return false;
        }
        true
    }

    /// マニフェストの印（REQ-0088）とサイズの記録を、1 回の操作で付ける。実体が既に
    /// 無ければ両方を取り消して `false` を返す（[`AccessIndex::touch_stored`]）。
    ///
    /// 別々に付けると、間に入った削除が片方だけを外し、実体があるのに印の無い記録が
    /// 残る。連番を進めるのと同じ排他で付けるので、削除の側の確認の後に保存し直した
    /// 内容は、印ごと残る。
    pub(crate) fn record_stored_manifest(&self, digest: &str, size: u64, path: &Path) -> bool {
        {
            let mut state = self.lock();
            if state.manifests.insert(digest.to_string()) {
                state.manifest_ops.insert(digest.to_string(), Some(1));
            }
            let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
            state.insert(digest, Entry { size, seq });
        }
        if matches!(path.try_exists(), Ok(false)) {
            self.forget_if_absent(digest, path);
            return false;
        }
        true
    }

    /// 実体（`path`）を消した後に呼び、消している間に作られた記録を取り消す。
    pub(crate) fn forget_if_absent(&self, digest: &str, path: &Path) {
        self.forget_while_absent(digest, || path.try_exists());
    }

    /// 連番を読んでから実体を確かめ、無ければ、連番が同じ間に取り消す。連番が
    /// 変わっていたら読み直す。保存し直された内容は、連番を読んだ後の確認で「ある」に
    /// なるので、記録が残る。繰り返すのは確認と取り消しの間に参照が入った時だけで、
    /// 実体の無い内容への参照は、消える前に開いた処理の分しか無いので終わる。
    fn forget_while_absent(&self, digest: &str, mut exists: impl FnMut() -> std::io::Result<bool>) {
        loop {
            let seq = self.lock().entries.get(digest).map(|entry| entry.seq);
            let Some(seq) = seq else { return };
            if !matches!(exists(), Ok(false)) || self.remove_if_unchanged(digest, seq) {
                return;
            }
        }
    }

    /// 既に記録のある `digest` の連番だけを進める（配信の命中の経路）。
    /// 記録が無ければ `false`。サイズの取得（ファイルの問い合わせ）を伴わない。
    pub fn touch_known(&self, digest: &str) -> bool {
        let mut state = self.lock();
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        match state.entries.get_mut(digest) {
            Some(entry) => {
                entry.seq = seq;
                state.dirty.insert(digest.to_string());
                true
            }
            None => false,
        }
    }

    /// 記録が無い `digest` を、最も古い参照として登録する（起動時に実体から
    /// 索引を再構成する時に使う）。記録があれば何もしない。
    /// 登録したかを返す。
    pub fn register_untracked(&self, digest: &str, size: u64) -> bool {
        let mut state = self.lock();
        let new = !state.entries.contains_key(digest);
        if new {
            state.insert(digest, Entry { size, seq: 0 });
        }
        new
    }

    /// 記録が無い `digest` を、元の連番のまま登録し直す。退避で消せなかった候補を、
    /// 参照の順序を失わずに索引へ戻すために使う（記録があれば、より新しい参照を
    /// 優先して何もしない）。マニフェストとしての記録も、外す前にあれば戻す
    /// （戻さないと、実体が残っているのに stale / 保存済みの応答が返せなくなる）。
    pub fn restore(&self, digest: &str, record: TakenRecord) {
        let mut state = self.lock();
        if !state.entries.contains_key(digest) {
            state.insert(
                digest,
                Entry {
                    size: record.size,
                    seq: record.seq,
                },
            );
            if record.manifest && state.manifests.insert(digest.to_string()) {
                state.manifest_ops.insert(digest.to_string(), Some(1));
            }
        }
    }

    /// `digest` の記録を削除する（blob 本体を消す前後に使う）。
    pub fn remove(&self, digest: &str) -> bool {
        self.lock().remove(digest)
    }

    /// `digest` の記録を外し、外した記録を返す。実体の削除に失敗した時に
    /// [`AccessIndex::restore`] で戻せるようにするために使う。
    pub fn take(&self, digest: &str) -> Option<TakenRecord> {
        self.lock().take(digest)
    }

    /// 連番が `seq` のままなら削除する。退避の候補を選んでから消すまでの間に
    /// 参照された blob を、消さないために使う。
    pub fn remove_if_unchanged(&self, digest: &str, seq: u64) -> bool {
        self.take_if_unchanged(digest, seq).is_some()
    }

    /// [`AccessIndex::remove_if_unchanged`] と同じだが、外した記録を返す
    /// （削除に失敗した時に [`AccessIndex::restore`] で戻すため）。
    pub fn take_if_unchanged(&self, digest: &str, seq: u64) -> Option<TakenRecord> {
        let mut state = self.lock();
        match state.entries.get(digest) {
            Some(entry) if entry.seq == seq => state.take(digest),
            _ => None,
        }
    }

    /// `digest` がマニフェストとして保存した内容として記録されているか（REQ-0088）。
    pub fn is_manifest(&self, digest: &str) -> bool {
        self.lock().manifests.contains(digest)
    }

    /// `digest` をマニフェストとして保存した内容として記録する（REQ-0088）。
    /// 次の `flush` で永続化する。
    pub fn record_manifest(&self, digest: &str) {
        let mut state = self.lock();
        if state.manifests.insert(digest.to_string()) {
            state.manifest_ops.insert(digest.to_string(), Some(1));
        }
    }

    /// 永続化されたルーティングメモを読む（起動時に 1 回、REQ-0106）。
    pub fn load_routing(&self) -> Result<StoredRouting, redb::Error> {
        let db = self
            .db
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let read_txn = db.begin_read()?;
        let meta = read_txn.open_table(META_TABLE)?;
        let fingerprint = meta
            .get(ROUTING_FINGERPRINT_KEY)?
            .map(|guard| guard.value().to_string());
        let table = read_txn.open_table(ROUTING_TABLE)?;
        let mut entries = Vec::new();
        for item in table.iter()? {
            let (key, value) = item?;
            entries.push((key.value().to_string(), value.value().to_string()));
        }
        Ok(StoredRouting {
            fingerprint,
            entries,
        })
    }

    /// ルーティングメモの 1 件の記録を、次の `flush` で永続化する。
    pub fn record_route(&self, repository: &str, upstream_id: &str) {
        self.lock()
            .routing
            .ops
            .insert(repository.to_string(), Some(upstream_id.to_string()));
    }

    /// ルーティングメモの 1 件の破棄を、次の `flush` で永続化する（REQ-0056）。
    pub fn forget_route(&self, repository: &str) {
        self.lock().routing.ops.insert(repository.to_string(), None);
    }

    /// ルーティングメモを全て破棄し、以降の記録の前提となる設定順序の指紋を
    /// 改める（REQ-0058）。次の `flush` で永続化する。
    pub fn reset_routes(&self, fingerprint: &str) {
        let mut state = self.lock();
        state.routing.clear = true;
        state.routing.ops.clear();
        state.routing_fingerprint = Some(fingerprint.to_string());
    }

    /// タグの再検証状態を全て破棄する（接続先の設定が変わった時。REQ-0107）。
    /// 次の `flush` で永続化する。
    pub fn reset_tags(&self) {
        let mut state = self.lock();
        state.tags.clear = true;
        state.tags.ops.clear();
    }

    /// 永続化されたタグの再検証状態を全件読む（起動時に 1 回、REQ-0107）。
    /// 全消去が未反映なら、表に残っている内容は破棄済みとして空を返す。
    pub fn load_tag_states(&self) -> Result<Vec<StoredTagState>, redb::Error> {
        if self.lock().tags.clear {
            return Ok(Vec::new());
        }
        let db = self
            .db
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let read_txn = db.begin_read()?;
        let table = read_txn.open_table(TAG_TABLE)?;
        let mut states = Vec::new();
        for item in table.iter()? {
            let (key, value) = item?;
            let mut parts = key.value().splitn(3, '\0');
            let (Some(upstream), Some(repository), Some(tag)) =
                (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let (digest, fetched_at_unix_ms) = value.value();
            states.push(StoredTagState {
                upstream: upstream.to_string(),
                repository: repository.to_string(),
                tag: tag.to_string(),
                digest: digest.to_string(),
                fetched_at_unix_ms,
            });
        }
        Ok(states)
    }

    /// タグの再検証状態を、次の `flush` で永続化する。
    pub fn record_tag_state(&self, state: &StoredTagState) {
        self.lock().tags.ops.insert(
            tag_key(&state.upstream, &state.repository, &state.tag),
            Some((state.digest.clone(), state.fetched_at_unix_ms)),
        );
    }

    /// タグの再検証状態の 1 件の削除を、次の `flush` で永続化する（REQ-0082）。
    pub fn forget_tag_state(&self, upstream: &str, repository: &str, tag: &str) {
        self.lock()
            .tags
            .ops
            .insert(tag_key(upstream, repository, tag), None);
    }

    /// タグの参照時刻を記録する（REQ-0094）。`key` は [`tag_key`]。次の `flush` で
    /// 永続化する。
    pub(super) fn record_tag_use(&self, key: String, unix_ms: u64) {
        let mut state = self.lock();
        state.tag_uses.insert(key.clone(), unix_ms);
        state.tag_use_ops.ops.insert(key, Some(unix_ms));
    }

    pub(super) fn tag_use(&self, key: &str) -> Option<u64> {
        self.lock().tag_uses.get(key).copied()
    }

    pub(super) fn forget_tag_use(&self, key: &str) {
        let mut state = self.lock();
        if state.tag_uses.remove(key).is_some() {
            state.tag_use_ops.ops.insert(key.to_string(), None);
        }
    }

    /// `keep` に無いタグの参照時刻を捨てる。
    pub(super) fn retain_tag_uses(&self, keep: &HashSet<String>) {
        let mut state = self.lock();
        let gone: Vec<String> = state
            .tag_uses
            .keys()
            .filter(|key| !keep.contains(*key))
            .cloned()
            .collect();
        for key in gone {
            state.tag_uses.remove(&key);
            state.tag_use_ops.ops.insert(key, None);
        }
    }

    /// 全ての参照時刻を `delta_ms` だけずらす（経過に数えない時間を打ち消す）。
    /// `now_unix_ms` より後にはしない。
    pub(super) fn shift_tag_uses(&self, delta_ms: i64, now_unix_ms: u64) {
        shift(&mut self.lock(), delta_ms, now_unix_ms);
    }

    pub(super) fn last_alive(&self) -> Option<u64> {
        self.lock().last_alive
    }

    /// 動いていた時刻を記録する。永続化は他の変更の書き出しに合わせ、それだけなら
    /// [`ALIVE_WRITE_INTERVAL_MS`] ごとにする。`shift_ms` があれば、参照時刻も同じ
    /// 排他の中でずらし、次の書き出しで両方を一緒に永続化する（片方だけ残ると、次の
    /// 起動で二重にずれる）。
    pub(super) fn note_alive(&self, now_unix_ms: u64, shift_ms: Option<i64>) {
        let mut state = self.lock();
        if let Some(delta) = shift_ms {
            shift(&mut state, delta, now_unix_ms);
        }
        state.last_alive = Some(now_unix_ms);
        let stale = state
            .alive_persisted
            .is_none_or(|last| now_unix_ms.abs_diff(last) >= ALIVE_WRITE_INTERVAL_MS);
        state.alive_dirty |= stale || shift_ms.is_some();
    }

    /// 次の `flush` で、動いていた時刻を必ず書き出す（通常の停止の時）。
    pub(super) fn require_alive_write(&self) {
        let mut state = self.lock();
        state.alive_dirty = state.last_alive.is_some();
    }

    /// 永続化されていない変更があるか。
    pub fn has_unflushed_changes(&self) -> bool {
        let state = self.lock();
        !state.dirty.is_empty()
            || !state.removed.is_empty()
            || !state.routing.is_empty()
            || state.routing_fingerprint.is_some()
            || !state.tags.is_empty()
            || !state.tag_use_ops.is_empty()
            || state.alive_dirty
            || !state.manifest_ops.is_empty()
    }

    pub fn contains(&self, digest: &str) -> bool {
        self.lock().entries.contains_key(digest)
    }

    /// 記録済みの blob サイズの合計（REQ-0023 の退避要否判定に使う）。
    pub fn total_size(&self) -> u64 {
        self.lock().total
    }

    /// 記録済みの全件を、参照の古い順に返す。
    pub fn snapshot(&self) -> Vec<AccessRecord> {
        let mut records: Vec<AccessRecord> = self
            .lock()
            .entries
            .iter()
            .map(|(digest, entry)| AccessRecord {
                digest: digest.clone(),
                size: entry.size,
                seq: entry.seq,
            })
            .collect();
        records.sort_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.digest.cmp(&b.digest)));
        records
    }

    /// 主記憶上の変更をまとめて 1 回の書き込みで永続化する。書き込みに失敗
    /// した変更は未永続化のまま残し、次の呼び出しで再び試す。
    pub fn flush(&self) -> Result<(), redb::Error> {
        let _serial = self
            .flush_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (upserts, removals, routing, fingerprint, tags, tag_uses, alive, manifest_ops) = {
            let mut state = self.lock();
            if state.dirty.is_empty()
                && state.removed.is_empty()
                && state.routing.is_empty()
                && state.routing_fingerprint.is_none()
                && state.tags.is_empty()
                && state.tag_use_ops.is_empty()
                && !state.alive_dirty
                && state.manifest_ops.is_empty()
            {
                return Ok(());
            }
            let routing = std::mem::take(&mut state.routing);
            let fingerprint = state.routing_fingerprint.take();
            let tags = std::mem::take(&mut state.tags);
            let tag_uses = std::mem::take(&mut state.tag_use_ops);
            // 他の書き出しがある時は、動いていた時刻も同じ書き込みに含める。
            state.alive_dirty = false;
            let alive = state.last_alive;
            let manifest_ops = std::mem::take(&mut state.manifest_ops);
            let dirty = std::mem::take(&mut state.dirty);
            let removed = std::mem::take(&mut state.removed);
            let upserts: Vec<(String, Entry)> = dirty
                .into_iter()
                .filter_map(|digest| state.entries.get(&digest).map(|entry| (digest, *entry)))
                .collect();
            (
                upserts,
                removed,
                routing,
                fingerprint,
                tags,
                tag_uses,
                alive,
                manifest_ops,
            )
        };

        let result = (|| -> Result<(), redb::Error> {
            if self.fail_flush.load(Ordering::SeqCst) {
                return Err(std::io::Error::from(std::io::ErrorKind::StorageFull).into());
            }
            let db = self
                .db
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let write_txn = db.begin_write()?;
            {
                let mut sizes = write_txn.open_table(SIZE_TABLE)?;
                let mut access = write_txn.open_table(ACCESS_TABLE)?;
                for digest in &removals {
                    sizes.remove(digest.as_str())?;
                    access.remove(digest.as_str())?;
                }
                for (digest, entry) in &upserts {
                    sizes.insert(digest.as_str(), entry.size)?;
                    access.insert(digest.as_str(), entry.seq)?;
                }
                let mut routes = write_txn.open_table(ROUTING_TABLE)?;
                if routing.clear {
                    routes.retain(|_, _| false)?;
                }
                for (repository, upstream) in &routing.ops {
                    match upstream {
                        Some(upstream) => routes.insert(repository.as_str(), upstream.as_str())?,
                        None => routes.remove(repository.as_str())?,
                    };
                }
                if let Some(fingerprint) = &fingerprint {
                    let mut meta = write_txn.open_table(META_TABLE)?;
                    meta.insert(ROUTING_FINGERPRINT_KEY, fingerprint.as_str())?;
                }
                let mut tag_table = write_txn.open_table(TAG_TABLE)?;
                if tags.clear {
                    tag_table.retain(|_, _| false)?;
                }
                for (key, value) in &tags.ops {
                    match value {
                        Some((digest, fetched_at)) => {
                            tag_table.insert(key.as_str(), (digest.as_str(), *fetched_at))?
                        }
                        None => tag_table.remove(key.as_str())?,
                    };
                }
                if let Some(alive) = alive {
                    let mut meta = write_txn.open_table(META_TABLE)?;
                    meta.insert(LAST_ALIVE_KEY, alive.to_string().as_str())?;
                }
                let mut tag_use_table = write_txn.open_table(TAG_USE_TABLE)?;
                for (key, value) in &tag_uses.ops {
                    match value {
                        Some(used) => tag_use_table.insert(key.as_str(), *used)?,
                        None => tag_use_table.remove(key.as_str())?,
                    };
                }
                let mut manifest_table = write_txn.open_table(MANIFEST_TABLE)?;
                for (digest, value) in &manifest_ops {
                    match value {
                        Some(marker) => manifest_table.insert(digest.as_str(), *marker)?,
                        None => manifest_table.remove(digest.as_str())?,
                    };
                }
            }
            write_txn.commit()?;
            Ok(())
        })();
        if result.is_ok() {
            self.lock().alive_persisted = alive;
        }

        if result.is_err() {
            // 書けなかった分を戻す。その間に更新・削除されたものは、新しい
            // 状態を優先する（再度 dirty / removed になっている）。
            let mut state = self.lock();
            for (digest, _) in upserts {
                if state.entries.contains_key(&digest) && !state.removed.contains(&digest) {
                    state.dirty.insert(digest);
                }
            }
            for digest in removals {
                if !state.entries.contains_key(&digest) {
                    state.removed.insert(digest);
                }
            }
            state.routing.restore(routing);
            if state.routing_fingerprint.is_none() {
                state.routing_fingerprint = fingerprint;
            }
            state.tags.restore(tags);
            state.tag_use_ops.restore(tag_uses);
            state.alive_dirty |= alive != state.alive_persisted;
            // 書けなかった分を戻す。その間に変更されたものは、新しい状態を優先する。
            for (digest, value) in manifest_ops {
                state.manifest_ops.entry(digest).or_insert(value);
            }
        }
        result
    }

    /// 書き出しを失敗させる（テスト用）。
    #[doc(hidden)]
    pub fn fail_flush_for_test(&self, fail: bool) {
        self.fail_flush.store(fail, Ordering::SeqCst);
    }

    /// 索引ファイルを最適化する（REQ-0081）。削除で空いた領域を詰めてファイルの
    /// 肥大を抑える。永続化されていない変更を先に書き出してから行う。
    /// 戻り値は、領域を詰める作業をしたか（これ以上詰められなければ `false`）。
    pub fn compact(&self) -> Result<bool, redb::Error> {
        self.flush()?;
        let _serial = self
            .flush_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut db = self
            .db
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // `Balanced` は redb 4 の `compact()` と同じ方式（redb 5 の既定）で、
        // 依存の更新で挙動を変えないために選ぶ。`Maximum` はページの中の空きも
        // 詰め直すが、その分長くかかり（その間は定期の書き出しが待たされる）、
        // 詰めた直後の挿入が遅くなる。こちらは 6 時間ごとに記録の更新が続く
        // ファイルに呼ぶので、ページの中の空きは以降の挿入で埋まればよい。
        db.compact(CompactionMode::Balanced)
            .map_err(redb::Error::from)
    }
}

#[cfg(test)]
mod tests {
    /// 重なりを起こすために繰り返す回数。
    const ROUNDS: usize = 20_000;

    use std::io::{Error as IoError, ErrorKind};
    use std::sync::atomic::Ordering;

    use super::{preserve, proves_corruption, AccessIndex, ALIVE_WRITE_INTERVAL_MS};

    /// REQ-0094: 動いていた時刻は他の書き出しに合わせ、それだけの書き込みは間隔を空ける。
    #[test]
    fn the_last_alive_time_does_not_cause_frequent_writes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.redb");
        let index = AccessIndex::open(&path).unwrap();
        let start = 1_000_000_000;
        index.note_alive(start, None);
        assert!(index.has_unflushed_changes());
        index.flush().unwrap();
        index.note_alive(start + ALIVE_WRITE_INTERVAL_MS - 1, None);
        assert!(!index.has_unflushed_changes(), "これだけでは書かない");
        index.touch("sha256:aa", 1);
        index.flush().unwrap();
        drop(index);
        let index = AccessIndex::open(&path).unwrap();
        assert_eq!(
            index.last_alive(),
            Some(start + ALIVE_WRITE_INTERVAL_MS - 1),
            "他の書き出しに含める"
        );
        index.note_alive(start + 2 * ALIVE_WRITE_INTERVAL_MS, None);
        assert!(index.has_unflushed_changes(), "間隔が空けば書く");
        index.flush().unwrap();
        index.note_alive(start + 2 * ALIVE_WRITE_INTERVAL_MS + 5, None);
        index.require_alive_write();
        index.flush().unwrap();
        drop(index);
        assert_eq!(
            AccessIndex::open(&path).unwrap().last_alive(),
            Some(start + 2 * ALIVE_WRITE_INTERVAL_MS + 5),
            "通常の停止では書く"
        );
    }

    /// REQ-0042: 取り消す間に参照されても、実体の無い記録は残らない。
    #[test]
    fn a_reference_during_removal_does_not_keep_a_record_without_content() {
        let dir = tempfile::tempdir().unwrap();
        let index = AccessIndex::open(dir.path().join("index.redb")).unwrap();
        index.touch("sha256:aa", 10);
        let mut referenced = false;
        index.forget_while_absent("sha256:aa", || {
            if !referenced {
                referenced = index.touch_known("sha256:aa");
            }
            Ok(false)
        });
        assert!(referenced);
        assert_eq!(index.total_size(), 0);
    }

    /// REQ-0042: 取り消す間に保存し直された内容の記録は残る。
    #[test]
    fn a_record_of_content_stored_again_during_removal_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let index = AccessIndex::open(dir.path().join("index.redb")).unwrap();
        index.touch("sha256:aa", 10);
        let mut stored_again = false;
        index.forget_while_absent("sha256:aa", || {
            if stored_again {
                return Ok(true);
            }
            // 「無い」と確かめた直後に、保存と記録が入る。
            stored_again = true;
            index.touch("sha256:aa", 10);
            Ok(false)
        });
        assert_eq!(index.total_size(), 10);
    }

    /// REQ-0088: 印とサイズの記録は、削除と重なっても、片方だけにはならない。
    #[test]
    fn a_manifest_mark_is_never_separated_from_its_record_by_a_removal() {
        let dir = tempfile::tempdir().unwrap();
        let index = AccessIndex::open(dir.path().join("index.redb")).unwrap();
        let path = dir.path().join("content");
        std::fs::write(&path, b"manifest").unwrap();
        let finished = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            // 記録がある限り、外し続ける。外れる記録には、必ず印が付いている。
            let remover = scope.spawn(|| {
                let mut unmarked = 0;
                while !finished.load(Ordering::SeqCst) {
                    if let Some(record) = index.take("sha256:aa") {
                        unmarked += usize::from(!record.manifest);
                    }
                    std::hint::spin_loop();
                }
                unmarked
            });
            for _ in 0..ROUNDS {
                index.record_stored_manifest("sha256:aa", 8, &path);
            }
            finished.store(true, Ordering::SeqCst);
            assert_eq!(remover.join().unwrap(), 0, "印の無い記録が残りました");
        });
    }

    /// REQ-0088: 削除の側が「無い」と確かめた後に保存し直した内容は、印ごと残る。
    #[test]
    fn a_manifest_stored_again_during_removal_keeps_its_mark() {
        let dir = tempfile::tempdir().unwrap();
        let index = AccessIndex::open(dir.path().join("index.redb")).unwrap();
        let path = dir.path().join("content");
        std::fs::write(&path, b"manifest").unwrap();
        assert!(index.record_stored_manifest("sha256:aa", 8, &path));
        let mut stored_again = false;
        index.forget_while_absent("sha256:aa", || {
            if stored_again {
                return Ok(true);
            }
            stored_again = true;
            index.record_stored_manifest("sha256:aa", 8, &path);
            Ok(false)
        });
        assert!(index.is_manifest("sha256:aa"));
        assert_eq!(index.total_size(), 8);
    }

    /// REQ-0105: 作り直すのは、壊れていると言える誤りだけ。
    #[test]
    fn only_proven_corruption_is_rebuilt() {
        let io = |kind| redb::Error::Io(IoError::from(kind));
        for corrupt in [
            redb::Error::Corrupted("Primary is corrupted despite 2-phase commit".to_string()),
            io(ErrorKind::InvalidData),
            io(ErrorKind::UnexpectedEof),
        ] {
            assert!(proves_corruption(&corrupt), "{corrupt}");
        }
        // EACCES / EIO / ENOSPC / EROFS
        let os = [13, 5, 28, 30].map(|code| redb::Error::Io(IoError::from_raw_os_error(code)));
        for kept in os.into_iter().chain([
            redb::Error::Corrupted("Expected file format version <= 3, found 4".to_string()),
            redb::Error::DatabaseAlreadyOpen,
            redb::Error::UpgradeRequired(2),
            redb::Error::LockProtocolMismatch,
            redb::Error::RepairAborted,
            redb::Error::PreviousIo,
            redb::Error::TableIsMultimap("blob_size".to_string()),
            io(ErrorKind::PermissionDenied),
            io(ErrorKind::StorageFull),
            io(ErrorKind::Other),
        ]) {
            assert!(!proves_corruption(&kept), "{kept}");
        }
    }

    /// REQ-0105: ハードリンクを作れない時は、写して残す。前の退避先は置き換える。
    #[test]
    fn preserving_falls_back_to_a_copy_when_links_are_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to) = (dir.path().join("index.redb"), dir.path().join("broken"));
        std::fs::write(&from, b"new").unwrap();
        std::fs::write(&to, b"former").unwrap();
        preserve(&from, &to, |_, _| {
            Err(IoError::from(ErrorKind::Unsupported))
        })
        .unwrap();
        assert_eq!(std::fs::read(&to).unwrap(), b"new");
    }

    /// 記録を持つ索引を作って、閉じたファイルの内容を返す。
    fn closed_index(path: &std::path::Path) -> Vec<u8> {
        let index = AccessIndex::open(path).unwrap();
        for i in 0..200 {
            index.touch(&format!("sha256:{i:064}"), 1);
        }
        index.flush().unwrap();
        drop(index);
        std::fs::read(path).unwrap()
    }

    /// REQ-0105: ファイルが無いか空でも、保存内容があれば、揃っていない印を付ける。
    #[test]
    fn a_new_index_beside_stored_content_is_marked() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = dir.path().join("blobs/sha256");
        std::fs::create_dir_all(&blobs).unwrap();
        std::fs::write(blobs.join("a.tmp.1.1"), b"x").unwrap();
        assert!(!reopen(dir.path()).unwrap().records_pending());
        std::fs::write(blobs.join("a"), b"x").unwrap();
        for empty in [None, Some(b"")] {
            let path = dir.path().join("index.redb");
            std::fs::remove_file(&path).unwrap();
            if let Some(content) = empty {
                std::fs::write(&path, content).unwrap();
            }
            assert!(reopen(dir.path()).unwrap().records_pending());
        }
    }

    fn reopen(dir: &std::path::Path) -> Result<AccessIndex, redb::Error> {
        AccessIndex::open_or_rebuild(dir.join("index.redb"))
    }

    /// REQ-0105: 切り詰め、先頭の上書き、途中のページの上書きは、退避して作り直す。
    /// 前の起動の作りかけがあっても作り直せる。
    #[test]
    fn damaged_files_are_set_aside_and_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.redb");
        let good = closed_index(&path);
        let mut zeroed = good.clone();
        for page in zeroed.chunks_mut(4096).skip(1) {
            page.fill(0);
        }
        for damaged in [
            good[..100].to_vec(),
            good[..good.len() / 2].to_vec(),
            vec![b'x'; 5000],
            zeroed,
        ] {
            std::fs::write(&path, &damaged).unwrap();
            std::fs::write(dir.path().join("index.redb.new"), b"half").unwrap();
            let index = reopen(dir.path()).unwrap();
            assert!(index.records_pending() && index.total_size() == 0);
            let kept = std::fs::read(dir.path().join("index.redb.broken")).unwrap();
            assert_eq!(kept, damaged);
            assert!(!dir.path().join("index.redb.new").exists());
            drop(index);
            // 揃っていない印は、起動し直しても残る。
            let index = reopen(dir.path()).unwrap();
            assert!(index.records_pending());
            index.finish_record_rebuild().unwrap();
            drop(index);
            assert!(!reopen(dir.path()).unwrap().records_pending());
        }
    }

    /// REQ-0105: 使用中、新しい版の形式、開けないパス、異常終了の後は、作り直さない。
    #[test]
    fn healthy_or_unknown_files_are_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.redb");
        let good = closed_index(&path);
        let broken = dir.path().join("index.redb.broken");

        let held = AccessIndex::open(&path).unwrap();
        assert!(matches!(
            reopen(dir.path()),
            Err(redb::Error::DatabaseAlreadyOpen)
        ));
        // 開いたままの写しは、異常終了の後と同じ状態になる。redb が自分で直す。
        held.touch("sha256:unflushed", 1);
        let crashed = std::fs::read(&path).unwrap();
        drop(held);
        std::fs::write(&path, &crashed).unwrap();
        assert_eq!(reopen(dir.path()).unwrap().total_size(), 200);

        // 2 つの commit slot の版の番号を、新しい版にする。
        let mut newer = good;
        newer[64] = 4;
        newer[192] = 4;
        std::fs::write(&path, &newer).unwrap();
        assert!(reopen(dir.path()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), newer);

        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(reopen(dir.path()).is_err());
        assert!(path.is_dir() && !broken.exists());
    }
}
