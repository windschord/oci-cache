//! 管理用待ち受け（REQ-0063 〜 REQ-0068）。
//!
//! 拒否リストの登録・解除・一覧と、拒否するタグを選ぶためのキャッシュ済み
//! イメージの一覧だけを受け付ける。クライアント向けの
//! 待ち受け（`build_router_shared`）には、これらの経路を一切載せない
//! （REQ-0063）。`/admin/api/*` はすべて、設定された管理用トークンを
//! `Authorization: Bearer` で示した要求だけを通す（REQ-0064）。静的資産
//! （管理画面）は認証なしで配信する。画面自体に秘密は無く、操作の際に
//! 運用者が入力したトークンを `/admin/api/*` へ付けて送るため。

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Query, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router as AxumRouter};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::AppState;
use crate::storage::{validate_value, DenyError, DenyKind};

struct AdminState {
    app: Arc<AppState>,
    /// 設定されたトークンの SHA-256。比較の際に長さの違いを漏らさず、
    /// 平文のトークンを要求の処理の間じゅう持ち回らないために、ハッシュ
    /// にしてから照合する。
    token_hash: [u8; 32],
}

/// 管理用待ち受けのルーターを作る。`token` は呼び出し側（`Config::load`）が
/// 最小長を検証済みであること（REQ-0067）。
pub fn build_admin_router(state: Arc<AppState>, token: &str) -> AxumRouter {
    let admin = Arc::new(AdminState {
        app: state,
        token_hash: Sha256::digest(token.as_bytes()).into(),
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
        .with_state(admin);
    api.fallback(get(crate::ui::serve_admin_asset))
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
    if authorized {
        next.run(request).await
    } else {
        // 総当たりの兆候を運用者が追えるよう、失敗を記録する（トークンの値は
        // 記録しない）。
        tracing::warn!(
            path = %request.uri().path(),
            "管理用待ち受けで認証に失敗しました"
        );
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"oci-cache-admin\"")],
            Json(serde_json::json!({"error": "管理用トークンが必要です"})),
        )
            .into_response()
    }
}

/// 同じ長さの 2 つのバイト列を、先頭からの不一致の位置に実行時間が
/// 依存しないように比較する。
fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

async fn list_denylist(State(admin): State<Arc<AdminState>>) -> Response {
    Json(admin.app.deny().list()).into_response()
}

#[derive(Deserialize)]
struct AddRequest {
    kind: DenyKind,
    value: String,
    #[serde(default)]
    reason: String,
    /// `kind` が `tag` の時だけ使う。タグが指す config・layers も拒否する
    /// （REQ-0071）。既定では止めない。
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
        add_tag(app, &request).await
    } else {
        tokio::task::spawn_blocking(move || {
            app.deny()
                .add(request.kind, &request.value, &request.reason)
        })
        .await
        .map_err(|_| AddError::Internal)
        .and_then(|result| result.map_err(AddError::Deny))
    };
    match result {
        Ok(entry) => {
            tracing::warn!(
                kind = ?entry.kind,
                value = %entry.value,
                "拒否リストへ登録しました"
            );
            Json(entry).into_response()
        }
        Err(err) => err.into_response(),
    }
}

/// 登録で起こりうる誤り。応答へ変える。
enum AddError {
    Deny(DenyError),
    NotCached,
    DeriveFailed,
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
            AddError::DeriveFailed => error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "タグの内容を調べられませんでした",
            ),
            AddError::Internal => error_json(StatusCode::INTERNAL_SERVER_ERROR, "内部エラー"),
        }
    }
}

/// REQ-0069 / REQ-0070: タグを拒否し、そのタグが今指している内容のダイジェスト
/// も導出して拒否する。導出はキャッシュ済みの内容だけから行い、上流へは
/// 問い合わせない。キャッシュに無いタグは導出できないので受け付けない。
async fn add_tag(
    app: Arc<AppState>,
    request: &AddRequest,
) -> Result<crate::storage::DenyEntry, AddError> {
    validate_value(DenyKind::Tag, &request.value).map_err(AddError::Deny)?;
    let (repository, tag) = request
        .value
        .rsplit_once(':')
        .expect("validate_value が : を含むことを確かめた");
    // 保存名は `library/nginx` だが、docker.io 以外の上流は `nginx` のまま保存する
    // ことがある。入力の表記（`nginx` / `library/nginx`）によらず、正規形が
    // `library/<1要素>` なら短縮名 `<1要素>` も引き、どちらで保存された内容も
    // 拒否に加える（REQ-0070）。それ以外の名前は正規形だけを引く。
    // 登録には入力どおりの名前を渡す（長さなどの検証は正規化前の入力に対して行い、
    // 正規形は `DenyIndex` の中で作る）。正規形はキャッシュの検索にだけ使う。
    let original = repository;
    let canonical = crate::storage::canonical_repository(repository);
    let repository = canonical.as_str();
    let short = repository
        .strip_prefix("library/")
        .filter(|rest| !rest.contains('/'));
    // 「タグが指す内容を読む → 拒否を確定する」の間、タグ索引の更新を止める。
    // 読んだ後で別の要求がタグを新しい内容へ更新すると、新しい内容が導出から漏れる。
    let _tags = app.layout().lock_tags().await;
    let mut names = vec![repository];
    names.extend(short);
    let mut found = false;
    let mut digests: Vec<String> = Vec::new();
    for name in names {
        match app.layout().tag_contents(name, tag).await {
            Ok(Some(contents)) => {
                found = true;
                digests.extend(contents.manifests);
                if request.include_layers {
                    digests.extend(contents.blobs);
                }
            }
            Ok(None) => {}
            Err(err) => {
                tracing::error!(error = %err, "タグの内容を調べられませんでした");
                return Err(AddError::DeriveFailed);
            }
        }
    }
    if !found {
        return Err(AddError::NotCached);
    }
    // 両方の名前で同じ内容を指すことがあるので、重複を除く。
    digests.sort();
    digests.dedup();
    // 上流が置いた内容に、取得の経路が受け付けない書き方のダイジェスト（sha256・
    // sha512 の正規形以外 / `crate::names::is_valid_digest`）があっても、タグの拒否
    // そのものは成立させる（緊急の停止が、上流の内容次第で使えなくなってはならない）。
    // そのダイジェストは取得の経路が 404 で退けるので、止めなくても穴にならない。
    digests.retain(|digest| {
        let supported = validate_value(DenyKind::Digest, digest).is_ok();
        if !supported {
            tracing::warn!(
                digest = %digest,
                tag = %request.value,
                "取得できない書き方のダイジェストは拒否の対象にしませんでした"
            );
        }
        supported
    });
    let (repository, tag, reason) = (
        original.to_string(),
        tag.to_string(),
        request.reason.clone(),
    );
    let blocking_app = app.clone();
    tokio::task::spawn_blocking(move || {
        blocking_app
            .deny()
            .add_tag(&repository, &tag, &digests, &reason)
    })
    .await
    .map_err(|_| AddError::Internal)?
    .map_err(AddError::Deny)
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
        DenyError::DerivedFromTag(_) => error_json(StatusCode::CONFLICT, &err.to_string()),
        // 永続化に失敗した時は主記憶も変えていない（`DenyIndex` 参照）。
        // 内部の詳細は応答へ出さず、運用者がログで追えるようにする。
        DenyError::Storage(_) | DenyError::Corrupt(_) => {
            tracing::error!(error = %err, "拒否リストの保存に失敗しました");
            error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "拒否リストの保存に失敗しました",
            )
        }
    }
}

fn error_json(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}
