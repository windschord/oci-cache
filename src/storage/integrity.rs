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
use std::path::PathBuf;

use sha2::{Digest, Sha256};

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
        let plan = self.plan_integrity_check(budget_bytes).await?;
        let mut report = IntegrityReport::default();
        for (digest, size) in plan {
            let path = self.blobs.blob_path(&digest)?;
            let outcome = tokio::task::spawn_blocking(move || hash_file(&path))
                .await
                .map_err(|err| BlobFetchError::Io(std::io::Error::other(err)))?;
            self.mark_checked(&digest);
            match outcome {
                Ok(Some(actual)) => {
                    report.checked += 1;
                    report.checked_bytes += size;
                    if actual != digest {
                        self.discard_corrupted(&digest, &actual, &mut report).await;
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

    /// 今回検査する対象を、検査が古い順に選ぶ。
    async fn plan_integrity_check(
        &self,
        budget_bytes: u64,
    ) -> Result<Vec<(String, u64)>, BlobFetchError> {
        let blobs_dir = self.root.join("blobs").join("sha256");
        let mut on_disk = Vec::new();
        let mut entries = match tokio::fs::read_dir(&blobs_dir).await {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(BlobFetchError::Io(err)),
        };
        while let Some(entry) = entries.next_entry().await.map_err(BlobFetchError::Io)? {
            let digest = format!("sha256:{}", entry.file_name().to_string_lossy());
            if !crate::names::is_valid_digest(&digest) {
                continue;
            }
            if let Ok(meta) = entry.metadata().await {
                if meta.is_file() {
                    on_disk.push((digest, meta.len()));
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
    async fn discard_corrupted(&self, digest: &str, actual: &str, report: &mut IntegrityReport) {
        tracing::warn!(
            %digest, %actual,
            "保存内容が保存名のダイジェストと一致しません。破損として削除します"
        );
        match self.remove_blob(digest).await {
            Ok(true) => {
                metrics::counter!("oci_cache_integrity_corrupted_total").increment(1);
                report.corrupted.push(digest.to_string());
            }
            // 退避・回収が先に消していた。破損の削除としては数えない。
            Ok(false) => {}
            Err(err) => {
                tracing::warn!(%digest, %err, "破損した内容を削除できませんでした");
            }
        }
    }
}

/// ファイル全体を一定の大きさずつ読んでダイジェストを返す（全体を主記憶に載せない。
/// REQ-0051）。ファイルが無ければ `None`。
fn hash_file(path: &PathBuf) -> std::io::Result<Option<String>> {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        hasher.update(&buffer[..read]);
    }
    Ok(Some(format!("sha256:{}", hex::encode(hasher.finalize()))))
}
