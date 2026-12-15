//! 拒否リスト（REQ-0060 〜 REQ-0062）。
//!
//! 運用者が登録した、配信してはならないリポジトリ参照とダイジェストの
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

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

const DENY_TABLE: TableDefinition<&str, &str> = TableDefinition::new("denylist");

/// 理由として受け付ける最大の文字数。
pub const MAX_REASON_CHARS: usize = 500;
/// リポジトリ参照として受け付ける最大の長さ（OCI Distribution Specification
/// の `<name>` は 255 文字まで）。
const MAX_REPOSITORY_LEN: usize = 255;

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
}

impl DenyKind {
    fn as_str(self) -> &'static str {
        match self {
            DenyKind::Repository => "repository",
            DenyKind::Digest => "digest",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "repository" => Some(DenyKind::Repository),
            "digest" => Some(DenyKind::Digest),
            _ => None,
        }
    }
}

/// 拒否リストの1件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DenyEntry {
    pub kind: DenyKind,
    pub value: String,
    pub reason: String,
    /// 登録した時刻（UNIX 時刻の秒）。
    pub registered_at: u64,
}

/// 登録・解除で起こりうる誤り。
#[derive(Debug, thiserror::Error)]
pub enum DenyError {
    #[error("対象の形式が正しくありません: {0}")]
    InvalidValue(&'static str),
    #[error("理由は {MAX_REASON_CHARS} 文字以内にしてください")]
    ReasonTooLong,
    #[error("拒否リストの保存に失敗しました: {0}")]
    Storage(#[from] redb::Error),
    /// 保存済みの行を解釈できない。読み飛ばすと、その対象の配信が気付かない
    /// うちに再開される（REQ-0062）ため、起動を止める。
    #[error("拒否リスト（denylist.redb）の行 '{0}' を解釈できません。配信が再開されないよう、起動を中止しました")]
    Corrupt(String),
}

#[derive(Serialize, Deserialize)]
struct StoredValue {
    reason: String,
    registered_at: u64,
}

pub struct DenyIndex {
    db: Database,
    /// 登録・解除を直列にする。redb への書き込み（fsync）の間は、これだけを
    /// 持つ。`entries` の書き込みロックは、書き込みが成功した後の反映の一瞬
    /// だけ取る。永続化の間も取得要求の照合（`entries` の読み取り）が待たされ
    /// ないようにするため。
    writer: Mutex<()>,
    entries: RwLock<BTreeMap<(DenyKind, String), DenyEntry>>,
}

impl DenyIndex {
    /// `path` の redb を開き（無ければ作り）、登録済みの全件を読み込む。
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DenyError> {
        let db = Database::create(path).map_err(redb::Error::from)?;
        let mut entries = BTreeMap::new();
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
                entries.insert(
                    (kind, target.to_string()),
                    DenyEntry {
                        kind,
                        value: target.to_string(),
                        reason: stored.reason,
                        registered_at: stored.registered_at,
                    },
                );
            }
        }
        Ok(Self {
            db,
            writer: Mutex::new(()),
            entries: RwLock::new(entries),
        })
    }

    /// `repository` が拒否されているか（主記憶のみで判定する）。
    pub fn is_repository_denied(&self, repository: &str) -> bool {
        self.contains(DenyKind::Repository, repository)
    }

    /// `digest` が拒否されているか（主記憶のみで判定する）。
    pub fn is_digest_denied(&self, digest: &str) -> bool {
        self.contains(DenyKind::Digest, digest)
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

    /// 登録する。同じ対象が既にあれば理由を更新する（登録時刻は保つ）。
    pub fn add(&self, kind: DenyKind, value: &str, reason: &str) -> Result<DenyEntry, DenyError> {
        validate_value(kind, value)?;
        if reason.chars().count() > MAX_REASON_CHARS {
            return Err(DenyError::ReasonTooLong);
        }
        // 登録・解除を直列にし、永続化と主記憶の反映の間に他の登録・解除を
        // 挟まないようにする。照合（読み取り）は、この間も待たせない。
        let _writer = self.writer.lock().expect("拒否リストのロックが汚染された");
        let registered_at = self
            .entries
            .read()
            .expect("拒否リストのロックが汚染された")
            .get(&(kind, value.to_string()))
            .map(|e| e.registered_at)
            .unwrap_or_else(now_secs);
        let stored = serde_json::to_string(&StoredValue {
            reason: reason.to_string(),
            registered_at,
        })
        .expect("StoredValue は直列化できる");
        let key = format!("{}:{}", kind.as_str(), value);
        let write_txn = self.db.begin_write().map_err(redb::Error::from)?;
        {
            let mut table = write_txn
                .open_table(DENY_TABLE)
                .map_err(redb::Error::from)?;
            table
                .insert(key.as_str(), stored.as_str())
                .map_err(redb::Error::from)?;
        }
        write_txn.commit().map_err(redb::Error::from)?;

        let entry = DenyEntry {
            kind,
            value: value.to_string(),
            reason: reason.to_string(),
            registered_at,
        };
        // 永続化に成功してから、書き込みロックを一瞬だけ取って反映する。成功を
        // 返すより前なので、REQ-0061（応答の時点以降は有効）は保たれる。
        self.entries
            .write()
            .expect("拒否リストのロックが汚染された")
            .insert((kind, value.to_string()), entry.clone());
        Ok(entry)
    }

    /// 解除する。登録されていなければ `Ok(false)`。
    pub fn remove(&self, kind: DenyKind, value: &str) -> Result<bool, DenyError> {
        let _writer = self.writer.lock().expect("拒否リストのロックが汚染された");
        if !self.contains(kind, value) {
            return Ok(false);
        }
        let key = format!("{}:{}", kind.as_str(), value);
        let write_txn = self.db.begin_write().map_err(redb::Error::from)?;
        {
            let mut table = write_txn
                .open_table(DENY_TABLE)
                .map_err(redb::Error::from)?;
            table.remove(key.as_str()).map_err(redb::Error::from)?;
        }
        write_txn.commit().map_err(redb::Error::from)?;
        self.entries
            .write()
            .expect("拒否リストのロックが汚染された")
            .remove(&(kind, value.to_string()));
        Ok(true)
    }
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
            let ok = value
                .strip_prefix("sha256:")
                .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(is_lower_hex));
            if ok {
                Ok(())
            } else {
                Err(DenyError::InvalidValue(
                    "ダイジェストは sha256: に続く小文字 16 進 64 桁にしてください",
                ))
            }
        }
        DenyKind::Repository => {
            // OCI Distribution Specification の `<name>`:
            //   [a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*
            // 厳密な正規表現ではなく、使える文字と区切りの位置だけを見る。
            let valid_chars = value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-/".contains(&b));
            let valid_shape = !value.is_empty()
                && value.len() <= MAX_REPOSITORY_LEN
                && !value.starts_with(['/', '.', '_', '-'])
                && !value.ends_with(['/', '.', '_', '-'])
                && !value.contains("//");
            if valid_chars && valid_shape {
                Ok(())
            } else {
                Err(DenyError::InvalidValue(
                    "リポジトリ参照は小文字英数字と . _ - / だけで、255 文字以内にしてください",
                ))
            }
        }
    }
}

fn is_lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

#[cfg(test)]
mod tests {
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
}
