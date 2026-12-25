//! 保存内容の抜き取り検査（REQ-0077）。
//!
//! 保存後の破損（ディスク障害・手作業による改変）は、取得時の検証（REQ-0029）では
//! 見つからない。定期メンテナンスで保存済みの blob とマニフェストの一部を読み、
//! 内容から計算したダイジェストが保存名と一致しないものを削除する。削除したものは
//! 次に要求された時に、通常の取得で上流から取り直される（REQ-0028 と同じ経路）。
//!
//! 全件を毎回読むと保存領域が大きい時に I/O を占有するため、1 回の検査量に上限
//! を設け、検査してから最も時間が経ったもの（未検査を最優先）から順に進める。
//! 「最後に検査した順」は主記憶にだけ持つ。再起動で順序が初期化されても、
//! 未検査として最初からやり直すだけで、検査の網羅性は損なわれない。ただし
//! 未検査どうしの順を毎回ダイジェスト順にすると、頻繁に再起動する運用では
//! 後ろの blob に順番が回らないため、未検査どうしは起動ごとに乱数で決めた
//! 位置から巡回する。
//!
//! 仕様上の限界: 未検査を最優先にするため、新しい blob が 1 周期（6 時間）に
//! 1 回の検査量（1 GiB）以上入り続ける間は、検査済みのものの再検査は行われない。
//! 検査は保存済みの内容のうち未検査のものを確かめる抜き取りであり、再検査の
//! 周期を保証するものではない。
//!
//! 検査は退避・回収と並行して動く。同じ blob を両方が消す場合は、先に消した
//! 側だけが数え、後から来た側は「既に無い」として何もしない。

use std::collections::HashMap;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

use sha2::{Digest, Sha256, Sha512};

use super::Layout;
use crate::cache::BlobFetchError;

/// 1 回の検査で読む量の上限（バイト）。REQ-0077 の measures（1 GiB）。
pub const INTEGRITY_SAMPLE_BYTES: u64 = 1024 * 1024 * 1024;

/// 検査の結果。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IntegrityReport {
    /// 内容を読んで確かめた件数。
    pub checked: usize,
    /// 読んだ合計サイズ（バイト）。
    pub checked_bytes: u64,
    /// 保存名と内容が一致せず、削除したダイジェスト。
    pub corrupted: Vec<String>,
}

/// 検査の進み具合の節目（テスト用の差し込み口。[`Layout::set_integrity_hook`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityStage {
    /// 1 件を読み始める直前。
    Reading,
    /// 読み終えてダイジェストを計算した後、破損の判定と削除へ進む前。
    Hashed,
    /// 破損と判定した後、実体を隔離して削除する直前。
    Removing,
    /// 実体を隔離名へ移した後、同一性の確認と削除（または復元）へ進む前。
    Quarantined,
}

/// 節目で呼ばれる関数。検査の読み込みを行う専用スレッドの上で呼ばれるため、
/// 中で待っても他の処理は止まらない。
pub type IntegrityHook = Arc<dyn Fn(IntegrityStage, &str) + Send + Sync>;

/// 読んだ時点のファイルの同一性。保存は一時ファイルから rename で置き換えるため、
/// 置き換えられると inode が変わる。
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: (i64, i64),
}

impl FileIdentity {
    fn of(meta: &std::fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
        }
    }
}

/// 検査の順序を決める、主記憶上の記録。
pub(super) struct VerifiedLog {
    /// ダイジェスト → 最後に検査した時の連番（大きいほど新しい）。
    last_checked: HashMap<String, u64>,
    next_seq: u64,
    /// 未検査どうしの巡回の開始位置（起動ごとに乱数で決める 16 進 64 文字）。
    /// ダイジェスト順の固定にすると、頻繁に再起動する運用では順序の後ろの
    /// blob が永久に検査されないため。
    start: String,
}

impl VerifiedLog {
    pub(super) fn new() -> Self {
        use std::hash::{BuildHasher, RandomState};
        let state = RandomState::new();
        let start: String = (0u64..4)
            .map(|n| format!("{:016x}", state.hash_one(n)))
            .collect();
        Self {
            last_checked: HashMap::new(),
            next_seq: 0,
            start,
        }
    }
}

impl Layout {
    /// 1 回の検査で読む量の上限（バイト）。
    pub fn integrity_budget_bytes(&self) -> u64 {
        self.integrity_budget_bytes
    }

    /// 1 回の検査量の上限を差し替える（テスト用。既定は [`INTEGRITY_SAMPLE_BYTES`]）。
    pub fn set_integrity_budget_bytes(&mut self, bytes: u64) {
        self.integrity_budget_bytes = bytes;
    }

    /// 検査の節目で呼ぶ関数を差し込む（テスト用）。
    pub fn set_integrity_hook(&mut self, hook: IntegrityHook) {
        self.integrity_hook = Some(hook);
    }

    /// REQ-0077: 検査してから最も時間が経ったもの（未検査が最優先）から順に、読んだ
    /// 合計が `budget_bytes` を超えない範囲で blob とマニフェストを検査する。
    ///
    /// 次の 1 件を読むと上限を超える場合は、そこで止める（次回はその 1 件が最も
    /// 古い検査になるため先頭になる）。ただし 1 件も読んでいない時は、上限より
    /// 大きい 1 件でも読む。そうしないと、上限より大きい blob が永久に検査されない。
    ///
    /// 読めなかったもの（検査中に退避で消えた・読み込みエラー）は破損とは扱わず、
    /// 検査済みの順序だけを進める。取得途中の一時ファイルは、ダイジェストの名前
    /// ではないため対象にならない。
    pub async fn verify_integrity_once(
        &self,
        budget_bytes: u64,
    ) -> Result<IntegrityReport, BlobFetchError> {
        self.remove_leftover_quarantine().await;
        let plan = self.plan_integrity_check(budget_bytes).await?;
        let mut report = IntegrityReport::default();
        for (digest, size) in plan {
            let path = self.blobs.blob_path(&digest)?;
            let hook = self.integrity_hook.clone();
            let name = digest.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                if let Some(hook) = &hook {
                    hook(IntegrityStage::Reading, &name);
                }
                let result = hash_file(&path, &name);
                if let Some(hook) = &hook {
                    hook(IntegrityStage::Hashed, &name);
                }
                result
            })
            .await
            .map_err(|err| BlobFetchError::Io(std::io::Error::other(err)))?;
            self.mark_checked(&digest);
            match outcome {
                Ok(Some((actual, identity))) => {
                    report.checked += 1;
                    report.checked_bytes += size;
                    if actual != digest {
                        self.discard_corrupted(&digest, &actual, &identity, &mut report)
                            .await;
                    }
                }
                // 検査の間に退避・回収で消えた。
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(%digest, %err, "保存内容の検査で読み込めませんでした");
                }
            }
        }
        Ok(report)
    }

    /// 異常終了で取り残された隔離ファイル（`<hex>.quarantine.<pid>.<n>`）を消す。
    ///
    /// 検査は 1 本のタスクで逐次に動き（`maintenance::integrity_loop`）、隔離は
    /// 1 件の処理の中で完結する。そのため検査の開始時に残っている隔離ファイルは、
    /// すべて取り残しである。同じ保存領域に対して検査を並行して走らせる経路は
    /// 無い前提（並行させるなら、処理中の名前を主記憶の集合で保護すること）。
    async fn remove_leftover_quarantine(&self) {
        for algorithm in ["sha256", "sha512"] {
            let dir = self.root.join("blobs").join(algorithm);
            let Ok(mut entries) = tokio::fs::read_dir(&dir).await else {
                continue;
            };
            while let Ok(Some(entry)) = entries.next_entry().await {
                if entry.file_name().to_string_lossy().contains(".quarantine.") {
                    let _ = tokio::fs::remove_file(entry.path()).await;
                }
            }
        }
    }

    /// 今回検査する対象を、検査が古い順に選ぶ。
    async fn plan_integrity_check(
        &self,
        budget_bytes: u64,
    ) -> Result<Vec<(String, u64)>, BlobFetchError> {
        let mut on_disk = Vec::new();
        // 保存済みのアルゴリズムすべてを対象にする（受け付けるのは sha256 / sha512）。
        for algorithm in ["sha256", "sha512"] {
            let blobs_dir = self.root.join("blobs").join(algorithm);
            let mut entries = match tokio::fs::read_dir(&blobs_dir).await {
                Ok(entries) => entries,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(BlobFetchError::Io(err)),
            };
            while let Some(entry) = entries.next_entry().await.map_err(BlobFetchError::Io)? {
                let digest = format!("{algorithm}:{}", entry.file_name().to_string_lossy());
                if !crate::names::is_valid_digest(&digest) {
                    continue;
                }
                if let Ok(meta) = entry.metadata().await {
                    if meta.is_file() {
                        on_disk.push((digest, meta.len()));
                    }
                }
            }
        }

        let mut log = self.lock_verified();
        // 実体の無くなったものの記録は捨てる（主記憶を増やし続けない）。
        let present: std::collections::HashSet<&str> =
            on_disk.iter().map(|(digest, _)| digest.as_str()).collect();
        log.last_checked
            .retain(|digest, _| present.contains(digest.as_str()));
        // 未検査は 0 として最優先にする。同順位はダイジェスト順に並べた上で、
        // 未検査の部分だけ起動時に決めた開始位置から巡回する。
        on_disk.sort_by(|a, b| {
            let seq_a = log.last_checked.get(&a.0).copied().unwrap_or(0);
            let seq_b = log.last_checked.get(&b.0).copied().unwrap_or(0);
            seq_a.cmp(&seq_b).then_with(|| a.0.cmp(&b.0))
        });
        let unchecked = on_disk
            .iter()
            .take_while(|(digest, _)| !log.last_checked.contains_key(digest))
            .count();
        let start_at = format!("sha256:{}", log.start);
        let offset = on_disk[..unchecked].partition_point(|(digest, _)| *digest < start_at);
        if unchecked > 0 {
            on_disk[..unchecked].rotate_left(offset % unchecked);
        }
        let mut plan = Vec::new();
        let mut consumed = 0u64;
        for (digest, size) in on_disk {
            if !plan.is_empty() && consumed.saturating_add(size) > budget_bytes {
                break;
            }
            consumed = consumed.saturating_add(size);
            plan.push((digest, size));
            if consumed >= budget_bytes {
                break;
            }
        }
        Ok(plan)
    }

    fn mark_checked(&self, digest: &str) {
        let mut log = self.lock_verified();
        log.next_seq += 1;
        let seq = log.next_seq;
        log.last_checked.insert(digest.to_string(), seq);
    }

    fn lock_verified(&self) -> std::sync::MutexGuard<'_, VerifiedLog> {
        self.verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// 破損した内容を削除し、アクセス記録からも外す。タグ情報は退避（REQ-0023）と
    /// 同じく触らない。タグが指すマニフェストが無くなれば、次の要求で上流から
    /// 取り直される。
    ///
    /// 読んでから削除するまでの間に、同じダイジェストの正常な実体が再取得されて
    /// 置き換わっていることがある（保存は rename で置き換える）。パスで同一性を
    /// 確かめてから unlink すると、確認と削除の間に置き換わった正常な実体を消す隙が
    /// 残る。そこで、まず同じディレクトリ内の隔離名（`.tmp.` を含むので、一時ファイルの
    /// 掃除の対象になり、blob の一覧にも出ない）へ rename で原子的に移す。rename は
    /// inode を保つため、移した先で取った同一性は、まさに移したファイルのものになる。
    /// 読んだ時と同じなら隔離したものを削除し、違えば（置き換わっていた正常な実体を
    /// 移してしまった）元のパスへ上書きせずに戻す。破損にも数えない。
    ///
    /// 破損の件数は、実体を実際に削除できた時だけ数える。失敗したら、
    /// 外した記録（サイズと連番）を戻す。戻さないと実体が残ったまま使用量から
    /// 漏れ、容量の退避が働かなくなる。
    async fn discard_corrupted(
        &self,
        digest: &str,
        actual: &str,
        read: &FileIdentity,
        report: &mut IntegrityReport,
    ) {
        let Ok(path) = self.blobs.blob_path(digest) else {
            return;
        };
        tracing::warn!(
            %digest, %actual,
            "保存内容が保存名のダイジェストと一致しません。破損として削除します"
        );
        let taken = self.access.take(digest);
        if let Some(hook) = &self.integrity_hook {
            hook(IntegrityStage::Removing, digest);
        }
        let restore_record = || {
            if let Some(record) = taken {
                self.access.restore(digest, record);
            }
        };
        static QUARANTINE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        // 隔離名に `.tmp.` を含めない。含めると一時ファイルの掃除（更新時刻が古い
        // ものを消す）の対象になり、rename では更新時刻が変わらないため、置き換わって
        // いた古い正常な実体が、確認と復元の前に消える。
        let mut quarantine_name = path.file_name().unwrap_or_default().to_os_string();
        quarantine_name.push(format!(
            ".quarantine.{}.{}",
            std::process::id(),
            QUARANTINE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let quarantine = path.with_file_name(quarantine_name);
        // 移した実体を戻すことがあるので、戻し終えるまで「無い」と確かめさせない。
        let _commit = self.blobs.commit_gate().commit().await;

        match tokio::fs::rename(&path, &quarantine).await {
            Ok(()) => {}
            // 退避・回収が先に消していた。破損の削除としては数えない。
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) => {
                restore_record();
                tracing::warn!(%digest, %err, "破損した内容を隔離できませんでした");
                return;
            }
        }
        if let Some(hook) = &self.integrity_hook {
            hook(IntegrityStage::Quarantined, digest);
        }
        let moved = tokio::fs::symlink_metadata(&quarantine)
            .await
            .map(|meta| FileIdentity::of(&meta));
        if matches!(&moved, Ok(identity) if identity == read) {
            match tokio::fs::remove_file(&quarantine).await {
                Ok(()) => {
                    self.access.forget_if_absent(digest, &path);
                    metrics::counter!("oci_cache_integrity_corrupted_total").increment(1);
                    report.corrupted.push(digest.to_string());
                }
                Err(err) => {
                    // 消せなかった実体は元の名前へ戻し、記録も戻す。
                    let _ = tokio::fs::hard_link(&quarantine, &path).await;
                    restore_record();
                    tracing::warn!(%digest, %err, "破損した内容を削除できませんでした");
                }
            }
            return;
        }

        // 読んだものと別の実体（置き換わった正常な実体など）を移した。破損とは扱わず戻す。
        tracing::info!(
            %digest,
            "検査の間に実体が置き換わっていたため、削除しませんでした"
        );
        match tokio::fs::hard_link(&quarantine, &path).await {
            // 元のパスへ戻せた。隔離名は不要。
            Ok(()) => {
                let _ = tokio::fs::remove_file(&quarantine).await;
            }
            // さらに新しい実体が元のパスにある。上書きせず、隔離したものを捨てる。
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = tokio::fs::remove_file(&quarantine).await;
            }
            // ハードリンクできない種類（ディレクトリなど）は、元のパスが空いている時だけ戻す。
            Err(_) => {
                if tokio::fs::symlink_metadata(&path).await.is_err() {
                    let _ = tokio::fs::rename(&quarantine, &path).await;
                }
            }
        }
        restore_record();
    }
}

/// ファイル全体を一定の大きさずつ読んで、ダイジェストと読んだファイルの同一性を
/// 返す（全体を主記憶に載せない。REQ-0051）。ダイジェストのアルゴリズムは
/// `digest` の接頭辞に合わせる。ファイルが無ければ `None`。
fn hash_file(path: &Path, digest: &str) -> std::io::Result<Option<(String, FileIdentity)>> {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    // 開いたファイルから取る。パスで取り直すと、読むファイルと別物を指しうる。
    let identity = FileIdentity::of(&file.metadata()?);
    let sha512 = digest.starts_with("sha512:");
    let mut sha256_hasher = Sha256::new();
    let mut sha512_hasher = Sha512::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if sha512 {
            sha512_hasher.update(&buffer[..read]);
        } else {
            sha256_hasher.update(&buffer[..read]);
        }
    }
    let actual = if sha512 {
        format!("sha512:{}", hex::encode(sha512_hasher.finalize()))
    } else {
        format!("sha256:{}", hex::encode(sha256_hasher.finalize()))
    };
    Ok(Some((actual, identity)))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    /// 隔離した実体は戻すことがあるので、隔離している間は、内容の有無に基づく記録の
    /// 整理を始めさせない（REQ-0094）。
    #[tokio::test]
    async fn a_quarantine_excludes_pruning_of_records() {
        let dir = tempfile::tempdir().unwrap();
        let mut layout = Layout::new(dir.path(), Some(1 << 30)).unwrap();
        let digest = "sha256:ed7002b439e9ac845f22357d822bac1444730fbdb6016d3ec9432297b9ec9f73";
        let path = layout.store_blob(digest, b"content").await.unwrap();
        std::fs::write(path, b"damaged").unwrap();
        let excluded = Arc::new(AtomicBool::new(false));
        let (seen, root) = (excluded.clone(), dir.path().to_path_buf());
        let cache = crate::cache::BlobCache::new(root, ());
        layout.set_integrity_hook(Arc::new(move |stage, _| {
            if stage == IntegrityStage::Quarantined {
                let pruning = cache.commit_gate().try_exclude_commits();
                seen.store(!pruning, Ordering::SeqCst);
            }
        }));

        layout.verify_integrity_once(1 << 20).await.unwrap();

        assert!(excluded.load(Ordering::SeqCst));
    }
}
