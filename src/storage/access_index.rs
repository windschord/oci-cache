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

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};

const SIZE_TABLE: TableDefinition<&str, u64> = TableDefinition::new("blob_size");
const ACCESS_TABLE: TableDefinition<&str, u64> = TableDefinition::new("blob_last_access");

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

#[derive(Default)]
struct State {
    entries: HashMap<String, Entry>,
    /// `entries` の `size` の合計。
    total: u64,
    /// 永続化されていない変更（追加・更新）のあるダイジェスト。
    dirty: HashSet<String>,
    /// 永続化されていない削除。
    removed: HashSet<String>,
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
        match self.entries.remove(digest) {
            Some(old) => {
                self.total -= old.size;
                self.dirty.remove(digest);
                self.removed.insert(digest.to_string());
                true
            }
            None => false,
        }
    }
}

pub struct AccessIndex {
    /// 通常の読み書きは共有で、最適化（`compact`）だけが排他で取る。
    db: RwLock<Database>,
    state: Mutex<State>,
    next_seq: AtomicU64,
    /// `flush` 同士を直列にする。スナップショットの取得と書き込みの間に別の
    /// `flush` が割り込むと、古い内容が新しい内容を上書きして永続化される。
    flush_lock: Mutex<()>,
}

impl AccessIndex {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, redb::Error> {
        let db = Database::create(path)?;
        let mut state = State::default();
        let mut max_seq = 0u64;
        let write_txn = db.begin_write()?;
        {
            // 表を作っておく（初回の読み取りで「表が無い」にならないように）。
            write_txn.open_table(SIZE_TABLE)?;
            write_txn.open_table(ACCESS_TABLE)?;
        }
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
        drop(read_txn);

        Ok(Self {
            db: RwLock::new(db),
            state: Mutex::new(state),
            next_seq: AtomicU64::new(max_seq + 1),
            flush_lock: Mutex::new(()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // 保持中に panic しても、記録自体は壊れない（単純な表の更新だけ）。
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `digest` を参照済みとして記録する。既存の記録があれば上書きする。
    pub fn touch(&self, digest: &str, size: u64) {
        let mut state = self.lock();
        // 連番はロックの中で採る。外で採ると、同じダイジェストへの並行した
        // 参照で、古い連番が後から書き込まれて順序が後退する。
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        state.insert(digest, Entry { size, seq });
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
    pub fn register_untracked(&self, digest: &str, size: u64) {
        let mut state = self.lock();
        if !state.entries.contains_key(digest) {
            state.insert(digest, Entry { size, seq: 0 });
        }
    }

    /// 記録が無い `digest` を、元の連番のまま登録し直す。退避で消せなかった候補を、
    /// 参照の順序を失わずに索引へ戻すために使う（記録があれば、より新しい参照を
    /// 優先して何もしない）。
    pub fn restore(&self, digest: &str, size: u64, seq: u64) {
        let mut state = self.lock();
        if !state.entries.contains_key(digest) {
            state.insert(digest, Entry { size, seq });
        }
    }

    /// `digest` の記録を削除する（blob 本体を消す前後に使う）。
    pub fn remove(&self, digest: &str) -> bool {
        self.lock().remove(digest)
    }

    /// `digest` の記録を外し、外した記録（サイズと連番）を返す。実体の削除に
    /// 失敗した時に [`AccessIndex::restore`] で戻せるようにするために使う。
    pub fn take(&self, digest: &str) -> Option<(u64, u64)> {
        let mut state = self.lock();
        let entry = state.entries.get(digest).copied()?;
        state.remove(digest);
        Some((entry.size, entry.seq))
    }

    /// 連番が `seq` のままなら削除する。退避の候補を選んでから消すまでの間に
    /// 参照された blob を、消さないために使う。
    pub fn remove_if_unchanged(&self, digest: &str, seq: u64) -> bool {
        let mut state = self.lock();
        match state.entries.get(digest) {
            Some(entry) if entry.seq == seq => state.remove(digest),
            _ => false,
        }
    }

    /// 永続化されていない変更があるか。
    pub fn has_unflushed_changes(&self) -> bool {
        let state = self.lock();
        !state.dirty.is_empty() || !state.removed.is_empty()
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
        let (upserts, removals) = {
            let mut state = self.lock();
            if state.dirty.is_empty() && state.removed.is_empty() {
                return Ok(());
            }
            let dirty = std::mem::take(&mut state.dirty);
            let removed = std::mem::take(&mut state.removed);
            let upserts: Vec<(String, Entry)> = dirty
                .into_iter()
                .filter_map(|digest| state.entries.get(&digest).map(|entry| (digest, *entry)))
                .collect();
            (upserts, removed)
        };

        let result = (|| -> Result<(), redb::Error> {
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
            }
            write_txn.commit()?;
            Ok(())
        })();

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
        }
        result
    }

    /// 索引ファイルを最適化する（REQ-0075）。削除で空いた領域を詰めてファイルの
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
        db.compact().map_err(redb::Error::from)
    }
}
