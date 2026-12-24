//! 管理用待ち受け（REQ-0063 〜 REQ-0068）。
//!
//! 拒否リストの登録・解除・一覧と、拒否するタグを選ぶためのキャッシュ済み
//! イメージの一覧だけを受け付ける。クライアント向けの
//! 待ち受け（`build_router_shared`）には、これらの経路を一切載せない
//! （REQ-0063）。`/admin/api/*` はすべて、設定された管理用トークンを
//! `Authorization: Bearer` で示した要求だけを通す（REQ-0064）。静的資産
//! （管理画面）は認証なしで配信する。画面自体に秘密は無く、操作の際に
//! 運用者が入力したトークンを `/admin/api/*` へ付けて送るため。
//!
//! 待ち受け全体（静的資産を含む）に、送信元の許可範囲（REQ-0086）と
//! 締め出し（REQ-0083）を適用する。認証の失敗への遅延と記録は
//! REQ-0084 / 0085（`admin_guard`）。

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use axum::extract::{Query, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router as AxumRouter};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::admin_guard::{
    source_of, AdminGuard, Admission, Cidr, FailureOutcome, SuccessOutcome, DEFAULT_IPV6_PREFIX,
};
use super::repair;
use super::repository_denial::{self, derive, extend_tag, stored_names, RepositoryDenyError};
use super::AppState;
use crate::storage::{validate_value, DenyEntry, DenyError, DenyKind, TagRoot};

struct AdminState {
    app: Arc<AppState>,
    /// 設定されたトークンの SHA-256。比較の際に長さの違いを漏らさず、
    /// 平文のトークンを要求の処理の間じゅう持ち回らないために、ハッシュ
    /// にしてから照合する。
    token_hash: [u8; 32],
    guard: AdminGuard,
}

/// 管理用待ち受けのルーターを作る。`token` は呼び出し側（`Config::load`）が
/// 最小長を検証済みであること（REQ-0067）。送信元は制限しない。
pub fn build_admin_router(state: Arc<AppState>, token: &str) -> AxumRouter {
    build_admin_router_with_sources(state, token, Vec::new(), DEFAULT_IPV6_PREFIX)
}

/// `build_admin_router` に、許可する送信元の範囲（REQ-0086）を足したもの。
/// `allowed_sources` が空なら送信元で制限しない。送信元は接続の相手アドレス
/// （`ConnectInfo<SocketAddr>`）で判定するため、待ち受けは
/// `into_make_service_with_connect_info::<SocketAddr>()` で動かすこと。
/// `ipv6_prefix` は、失敗の計数と締め出しで IPv6 の送信元をまとめる接頭辞長
/// （REQ-0083 / 0084。既定 [`DEFAULT_IPV6_PREFIX`]）。
pub fn build_admin_router_with_sources(
    state: Arc<AppState>,
    token: &str,
    allowed_sources: Vec<Cidr>,
    ipv6_prefix: u8,
) -> AxumRouter {
    let admin = Arc::new(AdminState {
        app: state,
        token_hash: Sha256::digest(token.as_bytes()).into(),
        guard: AdminGuard::new(allowed_sources, ipv6_prefix),
    });
    let api = AxumRouter::new()
        .route(
            "/admin/api/denylist",
            get(list_denylist)
                .post(add_to_denylist)
                .delete(remove_from_denylist),
        )
        .route("/admin/api/images", get(list_images))
        .route_layer(middleware::from_fn_with_state(admin.clone(), require_token))
        .with_state(admin.clone());
    // `layer` は fallback（静的資産）も包む。許可範囲と締め出しは待ち受け全体に
    // 効かせる（認証の失敗を数えるのは `/admin/api/*` だけ）。
    api.fallback(get(crate::ui::serve_admin_asset))
        .layer(middleware::from_fn_with_state(admin, admit_source))
        // 一番外側に置き、拒否の応答（403 / 429）にも付ける。
        .layer(middleware::map_response(super::security_headers::add))
}

/// REQ-0086 → REQ-0083: 認証より前に、送信元の許可範囲と締め出しを判定する。
async fn admit_source(
    State(admin): State<Arc<AdminState>>,
    request: Request,
    next: Next,
) -> Response {
    match admin.guard.admit(source_of(&request)) {
        Admission::Allowed => next.run(request).await,
        Admission::Forbidden => (
            StatusCode::FORBIDDEN,
            Json(
                serde_json::json!({"error": "この送信元アドレスからは管理用待ち受けを使えません"}),
            ),
        )
            .into_response(),
        Admission::LockedOut { retry_after_secs } => locked_out_response(retry_after_secs),
    }
}

/// REQ-0064: `Authorization: Bearer <token>` が設定されたトークンと一致する
/// 要求だけを通す。
async fn require_token(
    State(admin): State<Arc<AdminState>>,
    request: Request,
    next: Next,
) -> Response {
    let presented = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            let (scheme, rest) = value.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then_some(rest.trim())
        });
    let authorized = presented.is_some_and(|token| {
        let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        constant_time_eq(&hash, &admin.token_hash)
    });
    let source = source_of(&request);
    if authorized {
        // `admit` の後に別の要求の失敗で締め出しが始まっていたら、正しい
        // トークンでも通さない（REQ-0083。応答の差から推測の成否が分かるため）。
        match admin.guard.record_success(source) {
            SuccessOutcome::Ok => next.run(request).await,
            SuccessOutcome::LockedOut { retry_after_secs } => locked_out_response(retry_after_secs),
        }
    } else {
        // 失敗を数えて記録し（REQ-0083 / 0085。トークンの値は記録しない）、
        // 連続失敗に応じて待ってから返す（REQ-0084）。待つ間はロックを持たない。
        match admin.guard.record_failure(source, request.uri().path()) {
            FailureOutcome::Delay(delay) => {
                tokio::time::sleep(delay).await;
                (
                    StatusCode::UNAUTHORIZED,
                    [(header::WWW_AUTHENTICATE, "Bearer realm=\"oci-cache-admin\"")],
                    Json(serde_json::json!({"error": "管理用トークンが必要です"})),
                )
                    .into_response()
            }
            // 判定の後に締め出された並行要求。待たせず 429 で返す。
            FailureOutcome::LockedOut { retry_after_secs } => locked_out_response(retry_after_secs),
        }
    }
}

fn locked_out_response(retry_after_secs: u64) -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, retry_after_secs.to_string())],
        Json(serde_json::json!({"error": "認証の失敗が続いたため、しばらく受け付けません"})),
    )
        .into_response()
}

/// 同じ長さの 2 つのバイト列を、先頭からの不一致の位置に実行時間が
/// 依存しないように比較する。
fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

#[derive(serde::Serialize)]
struct ListedEntry {
    #[serde(flatten)]
    entry: DenyEntry,
    /// REQ-0102: この拒否のために必要で、まだ取得できていないマニフェスト。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pending_manifests: Vec<String>,
    /// REQ-0101: 読めないタグの記録があり、導出し切れていない。
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    unreadable_tag_records: bool,
}

async fn list_denylist(State(admin): State<Arc<AdminState>>) -> Response {
    let listed: Vec<ListedEntry> = admin
        .app
        .deny()
        .list()
        .into_iter()
        .map(|entry| ListedEntry {
            // 巡回は未完了の件数を書いてからこの表示を消すので、逆の順に読む。
            unreadable_tag_records: entry.kind != DenyKind::Digest
                && admin.app.repairs.has_unreadable_records(),
            pending_manifests: admin.app.repairs.pending_of(&entry),
            entry,
        })
        .collect();
    Json(listed).into_response()
}

#[derive(Deserialize)]
struct AddRequest {
    kind: DenyKind,
    value: String,
    #[serde(default)]
    reason: String,
    /// `kind` が `tag`・`repository` の時だけ使う。タグが指す config・layers も
    /// 拒否する（REQ-0071 / REQ-0093）。既定では止めない。
    #[serde(default)]
    include_layers: bool,
}

async fn add_to_denylist(
    State(admin): State<Arc<AdminState>>,
    Json(request): Json<AddRequest>,
) -> Response {
    // redb への書き込み（fsync）は同期 I/O のため、非同期のワーカーを塞がない
    // ように専用のスレッドで行う。
    let app = admin.app.clone();
    let result = if request.kind == DenyKind::Tag {
        // 要求した側の接続が切れても、確定の後の読み直しまで行う（[`add_tag`]）。
        tokio::spawn(add_tag(app, request))
            .await
            .unwrap_or(Err(AddError::Internal))
    } else if request.kind == DenyKind::Repository {
        add_repository(app, request).await
    } else {
        tokio::task::spawn_blocking(move || {
            app.deny()
                .add(request.kind, &request.value, &request.reason)
                .inspect(|entry| {
                    // 要求した側の接続が切れても記録が残るよう、登録する側で出す。
                    tracing::warn!(kind = ?entry.kind, value = %entry.value, "拒否リストへ登録しました");
                })
        })
        .await
        .map_err(|_| AddError::Internal)
        .and_then(|result| result.map_err(AddError::Deny))
    };
    match result {
        Ok(entry) => Json(entry).into_response(),
        Err(err) => err.into_response(),
    }
}

/// 登録で起こりうる誤り。応答へ変える。
enum AddError {
    Deny(DenyError),
    NotCached,
    /// タグの拒否は有効にしたが、読めない記録・内容があって導出し切れなかった。
    TagIncomplete(Vec<String>),
    /// 拒否は有効にしたが、まだ取得できていないマニフェストがある。
    Pending(usize),
    /// リポジトリの拒否は有効にしたが、導出し切れなかったタグがある。
    Incomplete(Vec<String>),
    /// リポジトリの拒否は確定したが、続きを保存できなかった。
    PartlySaved(DenyError),
    /// タグの拒否は確定したが、登録の間に解決した内容を加え切れなかった。
    TagPartly,
    Internal,
}

impl AddError {
    fn into_response(self) -> Response {
        match self {
            AddError::Deny(err) => deny_error_response(err),
            AddError::NotCached => error_json(
                StatusCode::NOT_FOUND,
                "キャッシュにないタグです。キャッシュ済みのタグから選んでください",
            ),
            AddError::TagIncomplete(records) => {
                let shown = records.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
                tracing::error!(records = %records.join(", "), "タグの拒否で導出し切れないものがあります");
                registered_error_json(&format!(
                    "タグの拒否は登録しました。ただし内容を読めないものがあり（{shown}、計 {} 件）、別の名前とダイジェストでの取得を止め切れていない可能性があります。正しく保存されていても解析できない内容は、未完了のままになります（大きさの上限を超える内容は、上限を上げて起動し直せば解消します）。止めたいダイジェストを直接登録してください",
                    records.len()
                ))
            }
            AddError::Pending(count) => registered_error_json(&format!(
                "拒否は登録しました。ただし {count} 件のマニフェストは、取得できていないか、読めないか、拒否への追加が済んでおらず、その config と層が止まっていない可能性があります。一時的な失敗は自動で再試行します（拒否の一覧で確認できます）。上流に無いものは取得できないので、止めたいダイジェストを直接登録してください"
            )),
            AddError::Incomplete(tags) => {
                // 応答が長くなりすぎないよう、並べるタグは一部にする（全件はログに残る）。
                let shown = tags.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
                tracing::error!(tags = %tags.join(", "), "リポジトリの拒否で導出し切れないタグがあります");
                registered_error_json(
                    &format!(
                        "リポジトリの拒否は登録しました。ただし内容を読めないものがあり（{shown}、計 {} 件）、別の名前とダイジェストでの取得を止め切れていない可能性があります。正しく保存されていても解析できない内容は、未完了のままになります（大きさの上限を超える内容は、上限を上げて起動し直せば解消します）。止めたいダイジェストを直接登録してください",
                        tags.len()
                    ),
                )
            }
            AddError::PartlySaved(err) => {
                tracing::error!(error = %err, "リポジトリの拒否は登録しましたが、続きを保存できませんでした");
                registered_error_json(
                    "リポジトリの拒否は登録しました。ただし登録の間に増えた分を保存できず、別の名前とダイジェストでの取得を止め切れていない可能性があります。同じ登録をやり直してください",
                )
            }
            AddError::TagPartly => registered_error_json(
                "タグの拒否は登録しました。ただし登録の間にタグが解決した内容を加え切れず、別の名前とダイジェストでの取得を止め切れていない可能性があります。同じ登録をやり直してください",
            ),
            AddError::Internal => error_json(StatusCode::INTERNAL_SERVER_ERROR, "内部エラー"),
        }
    }
}

/// REQ-0093: リポジトリを拒否し、そのタグから辿れる内容のダイジェストも拒否する。
async fn add_repository(app: Arc<AppState>, request: AddRequest) -> Result<DenyEntry, AddError> {
    repository_denial::register(app, request.value, request.include_layers, request.reason)
        .await
        .map_err(|err| match err {
            RepositoryDenyError::Deny(err) => AddError::Deny(err),
            RepositoryDenyError::Incomplete(tags) => AddError::Incomplete(tags),
            RepositoryDenyError::PartlySaved(err) => AddError::PartlySaved(err),
            RepositoryDenyError::Pending(count) => AddError::Pending(count),
            RepositoryDenyError::Internal => AddError::Internal,
        })
}

/// REQ-0069 / REQ-0104: タグを拒否し、そのタグが今指している内容のダイジェスト
/// も導出して拒否する。導出はキャッシュ済みの内容だけから行い、上流へは
/// 問い合わせない。キャッシュに無いタグは導出できないので受け付けない。
async fn add_tag(app: Arc<AppState>, request: AddRequest) -> Result<DenyEntry, AddError> {
    validate_value(DenyKind::Tag, &request.value).map_err(AddError::Deny)?;
    let (repository, tag) = request
        .value
        .rsplit_once(':')
        .expect("validate_value が : を含むことを確かめた");
    // 保存名は `library/nginx` だが、docker.io 以外の上流は `nginx` のまま保存する
    // ことがある。入力の表記（`nginx` / `library/nginx`）によらず、どちらで保存
    // された内容も拒否に加える（REQ-0104）。
    // 登録には入力どおりの名前を渡す（長さなどの検証は正規化前の入力に対して行い、
    // 正規形は `DenyIndex` の中で作る）。正規形はキャッシュの検索にだけ使う。
    let names = stored_names(repository);
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    // 「タグが指す内容を読む → 拒否を確定する」の間、タグ索引の更新を止める。
    // 読んだ後で別の要求がタグを新しい内容へ更新すると、新しい内容が導出から漏れる。
    let tags = app.layout().lock_tags().await;
    let (roots, unreadable_records, cached) = app.layout().tag_roots_locked(&names, tag).await;
    // 読めない記録がある時は、キャッシュに無いとは言えないので、名前は登録する。
    if !cached && unreadable_records.is_empty() {
        return Err(AddError::NotCached);
    }
    for record in &unreadable_records {
        tracing::error!(record = %record.label(), error = %record.error, "タグの記録を読めませんでした");
    }
    let mut problems: Vec<String> = unreadable_records
        .iter()
        .map(|record| record.label())
        .collect();
    let (contents, unreadable) = app.layout().walk_contents(roots).await;
    problems.extend(unreadable);
    let mut manifests: BTreeSet<String> = contents.manifests.into_iter().collect();
    let mut blobs: BTreeSet<String> = contents.blobs.into_iter().collect();
    // 上流が置いた内容に、取得の経路が受け付けない書き方のダイジェスト（sha256・
    // sha512 の正規形以外 / `crate::names::is_valid_digest`）があっても、タグの拒否
    // そのものは成立させる（緊急の停止が、上流の内容次第で使えなくなってはならない）。
    // そのダイジェストは取得の経路が 404 で退けるので、止めなくても穴にならない。
    let supported = |digest: &String| {
        let supported = validate_value(DenyKind::Digest, digest).is_ok();
        if !supported {
            tracing::warn!(
                digest = %digest,
                tag = %request.value,
                "取得できない書き方のダイジェストは拒否の対象にしませんでした"
            );
        }
        supported
    };
    manifests.retain(supported);
    blobs.retain(supported);
    if let Some(hook) = app.tag_denial_hook() {
        hook().await;
    }
    let derived = manifests.clone();
    let entry = {
        let app = app.clone();
        let (repository, tag) = (repository.to_string(), tag.to_string());
        let (reason, include_layers) = (request.reason.clone(), request.include_layers);
        let manifests: Vec<String> = manifests.into_iter().collect();
        let blobs: Vec<String> = blobs.into_iter().collect();
        tokio::task::spawn_blocking(move || {
            app.deny().add_tag(
                &repository,
                &tag,
                &manifests,
                &blobs,
                include_layers,
                &reason,
            )
        })
        .await
        .map_err(|_| AddError::Internal)?
        .map_err(AddError::Deny)?
    };
    drop(tags);

    // 解決した内容が別の拒否で止まっている要求は、拒否が主記憶に反映される前だと
    // このタグの拒否に気付かず、何も記録しない（`DenyIndex::needs_tag_source`）。
    // その内容は再検証状態に残っているので、確定の後に読み直して加える。拒否された
    // ダイジェストの要求（認証が要らず、何度でも繰り返せる）にディスク I/O の間の
    // 排他を待たせる方式は採らない。読み直すのは主記憶の再検証状態だけで足りる。
    // タグ索引は、上の排他の間は更新されず、確定の後は拒否したタグを記録しない。
    let late: Vec<TagRoot> = names
        .iter()
        .flat_map(|name| app.layout().revalidated_tag_roots(&[name], tag))
        .filter(|root| !derived.contains(&root.digest))
        .collect();
    if !late.is_empty() {
        let (contents, unreadable) = derive(&app, late).await;
        let saved = match app.check_second_write_failure() {
            Ok(()) => extend_tag(&app, repository, tag, entry.generation, contents).await,
            Err(err) => Err(err),
        };
        if let Err(err) = saved {
            tracing::error!(error = %err, "タグの拒否は登録しましたが、続きを保存できませんでした");
            return Err(AddError::TagPartly);
        }
        problems.extend(unreadable);
    }
    // config と層を止めない登録でも、足りないマニフェストがあれば取りに行かせる。
    let pending = repair::settle(&app, &entry).await;
    // 要求した側の接続が切れても記録が残るよう、登録する側のタスクで出す。
    tracing::warn!(kind = ?entry.kind, value = %entry.value, "拒否リストへ登録しました");
    problems.sort();
    problems.dedup();
    if !problems.is_empty() {
        Err(AddError::TagIncomplete(problems))
    } else if pending > 0 {
        Err(AddError::Pending(pending))
    } else {
        Ok(entry)
    }
}

async fn remove_from_denylist(
    State(admin): State<Arc<AdminState>>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let kind = match params.get("kind").map(String::as_str) {
        Some("repository") => DenyKind::Repository,
        Some("digest") => DenyKind::Digest,
        Some("tag") => DenyKind::Tag,
        _ => {
            return error_json(
                StatusCode::BAD_REQUEST,
                "kind は repository・tag・digest のいずれかにしてください",
            )
        }
    };
    let Some(value) = params.get("value") else {
        return error_json(StatusCode::BAD_REQUEST, "value が必要です");
    };
    let app = admin.app.clone();
    let target = value.clone();
    let result = tokio::task::spawn_blocking(move || app.deny().remove(kind, &target)).await;
    let Ok(result) = result else {
        return error_json(StatusCode::INTERNAL_SERVER_ERROR, "内部エラー");
    };
    match result {
        Ok(true) => {
            tracing::warn!(kind = ?kind, value = %value, "拒否リストから解除しました");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => error_json(StatusCode::NOT_FOUND, "登録されていません"),
        Err(err) => deny_error_response(err),
    }
}

#[derive(serde::Serialize)]
struct ImageTag {
    repository: String,
    tag: String,
    /// このタグを取得できる上流と、その上流でタグが指すダイジェスト。タグ空間は
    /// 上流ごとなので、同じタグでも上流によって指す先が違いうる（REQ-0022）。
    upstreams: Vec<UpstreamDigest>,
    denied: bool,
}

#[derive(serde::Serialize)]
struct UpstreamDigest {
    upstream: String,
    digest: String,
}

/// REQ-0073: 拒否するタグを選ぶための、キャッシュ済みのイメージとタグの一覧。
async fn list_images(State(admin): State<Arc<AdminState>>) -> Response {
    let entries = match admin.app.layout().catalog().await {
        Ok(entries) => entries,
        Err(err) => {
            tracing::error!(error = %err, "キャッシュ済みの一覧を読めませんでした");
            return error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "キャッシュ済みの一覧を読めませんでした",
            );
        }
    };
    let mut images: std::collections::BTreeMap<(String, String), ImageTag> =
        std::collections::BTreeMap::new();
    for entry in entries {
        let denied = admin
            .app
            .deny()
            .is_tag_denied(&entry.repository, &entry.tag);
        images
            .entry((entry.repository.clone(), entry.tag.clone()))
            .or_insert_with(|| ImageTag {
                repository: entry.repository,
                tag: entry.tag,
                upstreams: Vec::new(),
                denied,
            })
            .upstreams
            .push(UpstreamDigest {
                upstream: entry.upstream_id,
                digest: entry.digest,
            });
    }
    Json(images.into_values().collect::<Vec<_>>()).into_response()
}

fn deny_error_response(err: DenyError) -> Response {
    match err {
        DenyError::InvalidValue(_) | DenyError::ReasonTooLong => {
            error_json(StatusCode::BAD_REQUEST, &err.to_string())
        }
        DenyError::Derived(_) => error_json(StatusCode::CONFLICT, &err.to_string()),
        // 永続化に失敗した時は主記憶も変えていない（`DenyIndex` 参照）。
        // 内部の詳細は応答へ出さず、運用者がログで追えるようにする。
        DenyError::Storage(_) | DenyError::Task(_) | DenyError::Corrupt(_) => {
            tracing::error!(error = %err, "拒否リストの保存に失敗しました");
            error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "拒否リストの保存に失敗しました",
            )
        }
    }
}

/// 失敗だが、拒否は登録されていることを示す応答（`registered`）。呼び出し側が、
/// 何も登録されなかった失敗と区別できるようにする。
fn registered_error_json(message: &str) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({ "error": message, "registered": true })),
    )
        .into_response()
}

fn error_json(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}
