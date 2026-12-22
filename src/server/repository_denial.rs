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
    canonical_repository, validate_value, DenyEntry, DenyError, DenyKind, TagContents, TagRoot,
};

/// 内容を導出してから書き込むまでの間に呼ぶ関数（テスト用）。
#[doc(hidden)]
pub type RepositoryDenialHook =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// 登録で起こりうる誤り。
pub(crate) enum RepositoryDenyError {
    Deny(DenyError),
    /// リポジトリ参照と導出できた分は拒否したが、内容を読めず導出できなかった
    /// タグがある。成功として返すと、止め切れていないことに運用者が気付けない。
    Incomplete(Vec<String>),
    /// リポジトリ参照の拒否は確定したが、登録の間に増えた分を保存できなかった。
    PartlySaved(DenyError),
    Internal,
}

/// 保存内容の検索に使う名前。拒否リストの正規形が `library/<1要素>` なら、
/// docker.io 以外の上流が短い名前のまま保存した分も探す。
pub(super) fn stored_names(repository: &str) -> Vec<String> {
    let canonical = canonical_repository(repository);
    let short = canonical
        .strip_prefix("library/")
        .filter(|rest| !rest.contains('/'))
        .map(str::to_string);
    let mut names = vec![canonical];
    names.extend(short);
    names
}

/// `repository` の記録済みのタグと、読めなかった記録の呼び名。
async fn roots_of(state: &AppState, repository: &str) -> (Vec<TagRoot>, Vec<String>) {
    let names = stored_names(repository);
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let (roots, unreadable) = state.layout().repository_roots(&names).await;
    for record in &unreadable {
        tracing::error!(record = %record.label(), error = %record.error, "タグの記録を読めませんでした");
    }
    let unreadable = unreadable.iter().map(|record| record.label()).collect();
    (roots, unreadable)
}

/// `roots` から辿れる内容と、導出できなかったタグを求める。config・層を拒否に
/// 加えるかは、書き込む時点の登録で決める（[`crate::storage::DenyIndex`]）。
pub(super) async fn derive(state: &AppState, roots: Vec<TagRoot>) -> (TagContents, Vec<String>) {
    let (mut contents, unreadable) = state.layout().walk_contents(roots).await;
    // 取得の経路が受け付けない書き方のダイジェストは 404 で退けるので、除いても
    // 穴にならない（タグの拒否と同じ扱い）。
    let supported = |digest: &String| validate_value(DenyKind::Digest, digest).is_ok();
    contents.manifests.retain(supported);
    contents.blobs.retain(supported);
    (contents, unreadable)
}

async fn extend(
    state: &Arc<AppState>,
    repository: &str,
    contents: TagContents,
) -> Result<(), DenyError> {
    let (state, repository) = (state.clone(), repository.to_string());
    // タスクの異常終了は panic にせず誤りとして返す。呼び出し側が、リポジトリの拒否は
    // 登録済みであることの応答や、何が止め切れていないかの記録を失わないようにする。
    tokio::task::spawn_blocking(move || {
        state.check_denial_extend_panic();
        state
            .deny()
            .extend_repository(&repository, &contents.manifests, &contents.blobs)
            .map(|_| ())
    })
    .await?
}

/// タグが拒否されていれば、導出した内容をそのタグの由来として加える。
pub(super) async fn extend_tag(
    state: &Arc<AppState>,
    repository: &str,
    tag: &str,
    contents: TagContents,
) -> Result<(), DenyError> {
    let (state, repository, tag) = (state.clone(), repository.to_string(), tag.to_string());
    tokio::task::spawn_blocking(move || {
        state
            .deny()
            .extend_tag(&repository, &tag, &contents.manifests, &contents.blobs)
            .map(|_| ())
    })
    .await?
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
    // タグの記録を読めなくても、リポジトリ参照の拒否は有効にする（緊急の停止が、
    // 保存内容の状態次第で使えなくなってはならない）。
    // 読めなかった記録は、タグより先に示す（応答には一部しか並べないため）。
    let (roots, mut records) = roots_of(&state, &repository).await;
    let seen: HashSet<TagRoot> = roots.iter().cloned().collect();
    let (contents, mut incomplete) = derive(&state, roots).await;
    if let Some(hook) = state.repository_denial_hook() {
        hook().await;
    }
    let entry = {
        let (state, repository) = (state.clone(), repository.clone());
        tokio::task::spawn_blocking(move || {
            state.deny().add_repository(
                &repository,
                &contents.manifests,
                &contents.blobs,
                include_layers,
                &reason,
            )
        })
        .await
        .map_err(|_| RepositoryDenyError::Internal)?
        .map_err(RepositoryDenyError::Deny)?
    };

    // 内容を読んでいる間に記録されたタグを加える。
    let (mut roots, unread) = roots_of(&state, &repository).await;
    records.extend(unread);
    roots.retain(|root| !seen.contains(root));
    let (contents, unreadable) = derive(&state, roots).await;
    incomplete.extend(unreadable);
    state
        .check_second_write_failure()
        .map_err(RepositoryDenyError::PartlySaved)?;
    extend(&state, &repository, contents)
        .await
        .map_err(RepositoryDenyError::PartlySaved)?;

    for names in [&mut records, &mut incomplete] {
        names.sort();
        names.dedup();
    }
    records.append(&mut incomplete);
    if records.is_empty() {
        Ok(entry)
    } else {
        Err(RepositoryDenyError::Incomplete(records))
    }
}

/// 取得している間に拒否されたリポジトリ・タグが解決した内容を、拒否に加える。
/// `tag` のタグも拒否されていれば、タグの由来も記録する（REQ-0070）。片方の由来
/// だけだと、そちらを解除した時に、もう片方の拒否が効かなくなる。
///
/// 呼び出し側は、タグの再検証状態を記録してから `await` を挟まずに拒否を確かめて
/// これを呼ぶこと。加える処理は別のタスクで行うので、要求した側の接続が切れても
/// 取りこぼさない。
pub(crate) async fn deny_resolved(
    state: &Arc<AppState>,
    repository: &str,
    tag: &str,
    digest: &str,
) {
    let (state, repository) = (state.clone(), repository.to_string());
    let (tag, digest) = (tag.to_string(), digest.to_string());
    let task = tokio::spawn(async move {
        let root = TagRoot {
            label: format!("{repository}:{tag}"),
            digest,
            indexed: true,
        };
        let (contents, unreadable) = derive(&state, vec![root]).await;
        if !unreadable.is_empty() {
            tracing::error!(repository = %repository, "拒否した対象が解決した内容を読めず、一部を拒否へ加えられません");
        }
        // タグの拒否にも、登録した時と同じ範囲（子のマニフェスト、指定があれば
        // config・層）を加える。
        let tagged = extend_tag(&state, &repository, &tag, contents.clone()).await;
        if let Err(err) = tagged {
            tracing::error!(error = %err, "拒否されたタグが解決した内容を拒否へ加えられませんでした");
        }
        if !state.deny().is_repository_denied(&repository) {
            return;
        }
        if let Some(hook) = state.repository_denial_hook() {
            hook().await;
        }
        if let Err(err) = extend(&state, &repository, contents).await {
            tracing::error!(error = %err, repository = %repository, "拒否したリポジトリが解決した内容を拒否へ加えられませんでした");
        }
    });
    if task.await.is_err() {
        tracing::error!("解決した内容を拒否へ加える処理が失敗しました");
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
    if repositories.is_empty() {
        return Ok(());
    }
    // タグの記録は、拒否するリポジトリの数によらず一度だけ読む。
    let (recorded, unreadable) = state.layout().recorded_roots().await;
    for record in &unreadable {
        tracing::error!(record = %record.label(), error = %record.error, "タグの記録を読めません。拒否したリポジトリの内容は、別の名前での取得を止め切れていない可能性があります");
    }
    for entry in repositories {
        let names = stored_names(&entry.value);
        let roots = recorded
            .iter()
            .filter(|(repository, _)| names.contains(repository))
            .map(|(_, root)| root.clone())
            .collect();
        let (contents, unreadable) = derive(state, roots).await;
        if !unreadable.is_empty() {
            tracing::error!(
                repository = %entry.value,
                tags = %unreadable.join(", "),
                "拒否したリポジトリの内容を読めないタグがあります。別の名前での取得を止め切れていない可能性があります"
            );
        }
        extend(state, &entry.value, contents).await?;
    }
    Ok(())
}
