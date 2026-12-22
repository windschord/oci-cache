//! リポジトリの拒否（REQ-0093）。
//!
//! blob とマニフェストはダイジェストで全リポジトリが共有するため、リポジトリ参照の
//! 照合だけでは、拒否した内容が別のリポジトリ参照の要求に返る。そこで、拒否した
//! リポジトリのタグから辿れるマニフェストのダイジェストも拒否する。
//!
//! タグが新たに記録される経路（拒否の登録と並行して進む取得）との競合は、次の
//! 2 つで閉じる。
//!
//! 1. 登録は、拒否を確定した後にもう一度タグの記録を読み、増えた分を加える。
//! 2. 取得した側は、再検証状態を記録した後で拒否を確かめ、拒否されていれば解決
//!    した内容を加える（[`deny_resolved`]）。
//!
//! 記録が 1 の読み直しより前なら 1 が拾い、後なら拒否の確定より後なので 2 が拾う。
//! どちらも内容を読む間はタグ索引の排他を持たず、配信を待たせない。

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use super::AppState;
use crate::storage::{
    canonical_repository, validate_value, DenyEntry, DenyError, DenyKind, TagRoot,
};

/// 登録の「内容を読み終えてから拒否を確定するまで」に呼ぶ関数（テスト用）。
#[doc(hidden)]
pub type RepositoryDenialHook =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// 登録で起こりうる誤り。
pub(crate) enum RepositoryDenyError {
    Deny(DenyError),
    /// リポジトリ参照と導出できた分は拒否したが、内容を読めず導出できなかった
    /// タグがある。成功として返すと、止め切れていないことに運用者が気付けない。
    Incomplete(Vec<String>),
    Internal,
}

/// 保存内容の検索に使う名前。拒否リストの正規形が `library/<1要素>` なら、
/// docker.io 以外の上流が短い名前のまま保存した分も探す。
fn stored_names(repository: &str) -> Vec<String> {
    let canonical = canonical_repository(repository);
    let short = canonical
        .strip_prefix("library/")
        .filter(|rest| !rest.contains('/'))
        .map(str::to_string);
    let mut names = vec![canonical];
    names.extend(short);
    names
}

async fn roots_of(state: &AppState, repository: &str) -> Result<Vec<TagRoot>, ()> {
    let names = stored_names(repository);
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    state
        .layout()
        .repository_roots(&names)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "タグの記録を読めませんでした");
        })
}

/// `roots` から拒否するダイジェストと、導出できなかったタグを求める。
async fn derive(
    state: &AppState,
    roots: Vec<TagRoot>,
    include_layers: bool,
) -> (Vec<String>, Vec<String>) {
    let (contents, unreadable) = state.layout().walk_contents(roots).await;
    let mut digests = contents.manifests;
    if include_layers {
        digests.extend(contents.blobs);
    }
    // 取得の経路が受け付けない書き方のダイジェストは 404 で退けるので、除いても
    // 穴にならない（タグの拒否と同じ扱い）。
    digests.retain(|digest| validate_value(DenyKind::Digest, digest).is_ok());
    (digests, unreadable)
}

async fn extend(
    state: &Arc<AppState>,
    repository: &str,
    digests: Vec<String>,
) -> Result<(), DenyError> {
    let (state, repository) = (state.clone(), repository.to_string());
    tokio::task::spawn_blocking(move || {
        state
            .deny()
            .extend_repository(&repository, &digests)
            .map(|_| ())
    })
    .await
    .expect("拒否リストの書き込みのタスクが異常終了した")
}

/// リポジトリを拒否する。要求した側の接続が切れても途中で止まらないよう、
/// 別のタスクで最後まで行う。
pub(crate) async fn register(
    state: Arc<AppState>,
    repository: String,
    include_layers: bool,
    reason: String,
) -> Result<DenyEntry, RepositoryDenyError> {
    tokio::spawn(register_task(state, repository, include_layers, reason))
        .await
        .map_err(|_| RepositoryDenyError::Internal)?
}

async fn register_task(
    state: Arc<AppState>,
    repository: String,
    include_layers: bool,
    reason: String,
) -> Result<DenyEntry, RepositoryDenyError> {
    // 形式の誤りは、内容を読む前に退ける。
    validate_value(DenyKind::Repository, &repository).map_err(RepositoryDenyError::Deny)?;
    // 一度付けた指定は残る（`DenyIndex::add_repository`）ので、導出にも使う。
    let include_layers = include_layers
        || state
            .deny()
            .repository_entry(&repository)
            .is_some_and(|entry| entry.include_layers);

    // タグの記録を読めなくても、リポジトリ参照の拒否は有効にする（緊急の停止が、
    // 保存内容の状態次第で使えなくなってはならない）。
    let mut incomplete = Vec::new();
    let roots = roots_of(&state, &repository).await.unwrap_or_else(|()| {
        incomplete.push("タグの記録".to_string());
        Vec::new()
    });
    let seen: HashSet<TagRoot> = roots.iter().cloned().collect();
    let (digests, unreadable) = derive(&state, roots, include_layers).await;
    incomplete.extend(unreadable);
    if let Some(hook) = state.repository_denial_hook() {
        hook().await;
    }
    let entry = {
        let (state, repository) = (state.clone(), repository.clone());
        tokio::task::spawn_blocking(move || {
            state
                .deny()
                .add_repository(&repository, &digests, include_layers, &reason)
        })
        .await
        .map_err(|_| RepositoryDenyError::Internal)?
        .map_err(RepositoryDenyError::Deny)?
    };

    // 内容を読んでいる間に記録されたタグを加える。
    match roots_of(&state, &repository).await {
        Ok(mut roots) => {
            roots.retain(|root| !seen.contains(root));
            let (digests, unreadable) = derive(&state, roots, include_layers).await;
            incomplete.extend(unreadable);
            extend(&state, &repository, digests)
                .await
                .map_err(RepositoryDenyError::Deny)?;
        }
        Err(()) => incomplete.push("タグの記録".to_string()),
    }

    if incomplete.is_empty() {
        Ok(entry)
    } else {
        incomplete.sort();
        incomplete.dedup();
        Err(RepositoryDenyError::Incomplete(incomplete))
    }
}

/// 拒否されたリポジトリへの取得が解決した内容を、拒否に加える。
///
/// 呼び出し側は、タグの再検証状態を記録してから `await` を挟まずに拒否を確かめて
/// これを呼ぶこと。加える処理は別のタスクで行うので、要求した側の接続が切れても
/// 取りこぼさない。
pub(crate) async fn deny_resolved(state: &Arc<AppState>, repository: &str, digest: &str) {
    let (state, repository, digest) = (state.clone(), repository.to_string(), digest.to_string());
    let task = tokio::spawn(async move {
        let Some(entry) = state.deny().repository_entry(&repository) else {
            return;
        };
        let root = TagRoot {
            label: repository.clone(),
            digest,
            indexed: true,
        };
        let (digests, unreadable) = derive(&state, vec![root], entry.include_layers).await;
        if !unreadable.is_empty() {
            tracing::error!(repository = %repository, "拒否したリポジトリが解決した内容を読めず、一部を拒否へ加えられません");
        }
        if let Err(err) = extend(&state, &repository, digests).await {
            tracing::error!(error = %err, repository = %repository, "拒否したリポジトリが解決した内容を拒否へ加えられませんでした");
        }
    });
    if task.await.is_err() {
        tracing::error!("拒否したリポジトリが解決した内容を拒否へ加える処理が失敗しました");
    }
}

/// 登録済みのリポジトリの拒否について、導出を揃える。導出を持たない版で登録した
/// 拒否と、書き込みの前に停止した分のためで、配信を始める前に呼ぶ。
///
/// 内容を読めないタグがあっても起動は続ける（リポジトリ参照と読めた分の拒否は
/// 有効で、起動を止めると管理操作もできなくなる）。何が残ったかは記録する。
/// 拒否リストへ書けない場合は、拒否が欠けたまま配信しないよう誤りにする。
pub(crate) async fn reconcile(state: &Arc<AppState>) -> Result<(), DenyError> {
    let repositories: Vec<DenyEntry> = state
        .deny()
        .list()
        .into_iter()
        .filter(|entry| entry.kind == DenyKind::Repository)
        .collect();
    for entry in repositories {
        let Ok(roots) = roots_of(state, &entry.value).await else {
            tracing::error!(repository = %entry.value, "拒否したリポジトリの内容を調べられません。別の名前での取得を止め切れていない可能性があります");
            continue;
        };
        let (digests, unreadable) = derive(state, roots, entry.include_layers).await;
        if !unreadable.is_empty() {
            tracing::error!(
                repository = %entry.value,
                tags = %unreadable.join(", "),
                "拒否したリポジトリの内容を読めないタグがあります。別の名前での取得を止め切れていない可能性があります"
            );
        }
        extend(state, &entry.value, digests).await?;
    }
    Ok(())
}
