mod fetch;

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use oci_client::errors::OciDistributionError;
use oci_client::secrets::RegistryAuth;
use tokio::io::{AsyncWrite, BufWriter};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::registry_auth::{self, BearerChallenge, UpstreamTimeouts};
use crate::routing::Upstream;
use crate::upstream_failure::UpstreamFailure;

#[derive(Debug, thiserror::Error)]
pub enum BlobFetchError {
    #[error("ダイジェスト '{0}' の形式が不正です")]
    InvalidDigest(String),
    #[error("上流レジストリの URL '{0}' を解釈できません")]
    InvalidUpstreamUrl(String),
    #[error("上流レジストリ '{upstream}' の認証方式の確認に失敗しました")]
    AuthProbe {
        upstream: String,
        #[source]
        source: registry_auth::FollowError,
    },
    #[error(
        "上流レジストリ '{upstream}' の認証方式の確認で予期しない応答（HTTP {status}）を受け取りました"
    )]
    UnexpectedAuthProbeStatus { upstream: String, status: u16 },
    #[error("上流レジストリ '{upstream}' が要求するトークン発行元 '{realm}' を信頼できません")]
    UntrustedRealm { upstream: String, realm: String },
    #[error(
        "上流レジストリ '{upstream}' のリポジトリ '{repository}' は認証情報なしでは取得できないため、保存も配信もしません"
    )]
    AuthenticationRequired {
        upstream: String,
        repository: String,
    },
    /// トークンを取得できなかった（匿名のトークンが 401 / 403 で断られた場合は
    /// [`BlobFetchError::AuthenticationRequired`]）。保存内容の取り直しでは後で再試行する。
    #[error(
        "上流レジストリ '{upstream}' のリポジトリ '{repository}' のトークンを取得できないため、保存も配信もしません"
    )]
    TokenUnavailable {
        upstream: String,
        repository: String,
        failure: UpstreamFailure,
    },
    /// 匿名で読めることの確認が、追わないリダイレクトか、別のページを返した。
    #[error(
        "上流レジストリ '{upstream}' のリポジトリ '{repository}' の匿名アクセスの確認がリダイレクトされたため、保存も配信もしません"
    )]
    AnonymousAccessRedirected {
        upstream: String,
        repository: String,
    },
    /// 先に受け取った上流のエラーを、この要求の答えにする。タグの再検証の `HEAD` が
    /// エラーを返して `GET` で内容を得られなかった時。
    #[error("上流レジストリ '{upstream}' が HTTP {status} を返しました")]
    UpstreamStatus { upstream: String, status: u16 },
    /// 同じ取得を待っていた要求が受け取る、先の要求の上流のエラー。`expires_at` は
    /// 元のエラーを覚えておく期限。
    #[error("上流レジストリ '{upstream}' が HTTP {status} を返しました")]
    SharedUpstreamStatus {
        upstream: String,
        status: u16,
        expires_at: tokio::time::Instant,
    },
    #[error(
        "上流レジストリ '{upstream}' のリポジトリ '{repository}' には要求した対象が存在しません"
    )]
    AnonymousAccessNotFound {
        upstream: String,
        repository: String,
    },
    #[error(
        "上流レジストリ '{upstream}' のリポジトリ '{repository}' への匿名アクセスを一時的に確認できませんでした"
    )]
    AnonymousAccessUnavailable {
        upstream: String,
        repository: String,
        /// 確認への応答の状態コード。応答を受け取れなかった時は `None`。
        status: Option<u16>,
    },
    #[error("上流レジストリ '{upstream}' からの blob 取得に失敗しました")]
    Pull {
        upstream: String,
        #[source]
        source: OciDistributionError,
    },
    /// 上流から受け取るマニフェストが大きさの上限を超えた（REQ-0087）。
    #[error("上流レジストリ '{upstream}' のマニフェストが大きさの上限（{limit} バイト）を超えたため、保存も中継もしません")]
    ManifestTooLarge { upstream: String, limit: u64 },
    #[error("blob の保存に失敗しました")]
    Io(#[source] std::io::Error),
}

/// 上流レジストリから blob を取得する。
///
/// REQ-0051: blob の全体を主記憶に載せてはならないため、取得した内容は
/// 都度 `writer` へ書き出すストリームとして扱う（呼び出し側で完全に
/// バッファリングしない）。
pub trait BlobSource: Send + Sync {
    fn fetch_into<W>(
        &self,
        upstream: &Upstream,
        repository: &str,
        digest: &str,
        writer: W,
    ) -> impl Future<Output = Result<(), BlobFetchError>> + Send
    where
        W: AsyncWrite + Send + Unpin;
}

/// 取得元を共有するための委譲実装。
///
/// 上流ごとのトークンや認証方式の判定結果は取得元が内部に持つため、
/// blob 用・マニフェスト用・保存領域用に別々に作ると同じ上流へ
/// 認証と判定を重複して行う。`Arc` で1つを共有できるようにする。
impl<T: BlobSource + ?Sized> BlobSource for std::sync::Arc<T> {
    fn fetch_into<W>(
        &self,
        upstream: &Upstream,
        repository: &str,
        digest: &str,
        writer: W,
    ) -> impl Future<Output = Result<(), BlobFetchError>> + Send
    where
        W: AsyncWrite + Send + Unpin,
    {
        (**self).fetch_into(upstream, repository, digest, writer)
    }
}

/// 上流から開いた blob の本体（まだ読み始めていない）。
///
/// 内容のダイジェストの検証は、ストリームを最後まで読み進めた時に行われ、
/// 一致しなければ最後の要素が `Err` になる（REQ-0024）。保存する側も中継する側も、
/// この `Err` を成功として扱ってはならない。
pub struct OpenedBlob {
    /// 上流が `Content-Length` で示した大きさ（示さなければ `None`）。
    pub content_length: Option<u64>,
    pub stream: futures_util::stream::BoxStream<'static, std::io::Result<bytes::Bytes>>,
}

/// 上流から blob を開いて、読み進める側へ渡す（REQ-0092 の中継に使う）。
///
/// [`BlobSource::fetch_into`] は書き込み先へ全てを書き終えるまで戻らないため、
/// 内容を保存せずクライアントへ中継する用途には、読み進める側が主導できるこの形が要る。
pub trait BlobOpener: BlobSource {
    fn open(
        &self,
        upstream: &Upstream,
        repository: &str,
        digest: &str,
    ) -> impl Future<Output = Result<OpenedBlob, BlobFetchError>> + Send;
}

impl<T: BlobOpener + ?Sized> BlobOpener for std::sync::Arc<T> {
    fn open(
        &self,
        upstream: &Upstream,
        repository: &str,
        digest: &str,
    ) -> impl Future<Output = Result<OpenedBlob, BlobFetchError>> + Send {
        (**self).open(upstream, repository, digest)
    }
}

/// 上流ごとの認証方式（`GET /v2/` の応答から判明する範囲）。
///
/// `realm` / `service` は上流ごとに固定なので使い回してよいが、`scope` は
/// リポジトリに依存するためここには含めない（呼び出しのたびに組み立てる）。
#[derive(Debug, Clone)]
enum AuthShape {
    Anonymous,
    Bearer {
        realm: String,
        service: Option<String>,
        /// この確認がリダイレクトを経た。
        redirected: bool,
    },
}

/// [`OciBlobSource::resolve_auth`] の結果。
pub(crate) struct ResolvedAuth {
    pub auth: RegistryAuth,
    /// `auth` が運用者の認証情報で得たトークンの時の、匿名のトークン。
    /// そのトークンの要求がリダイレクトされたら、こちらで取り直す。
    anonymous: Option<String>,
}

impl ResolvedAuth {
    fn anonymous(auth: RegistryAuth) -> Self {
        Self {
            auth,
            anonymous: None,
        }
    }
}

/// 上流からの実際の取得。
pub struct OciBlobSource {
    /// 上流ごとに一度確認した認証方式（`AuthShape`）。`realm` の検証は
    /// 初回確認時に済んでいるため、以降は `GET /v2/` への再問い合わせを
    /// 省略できる。
    auth_shapes: Mutex<HashMap<String, AuthShape>>,
    /// リダイレクトを追う時間の上限（REQ-0108 / REQ-0109）。
    redirect_budget: Duration,
    /// 確認がリダイレクトされて認証情報を使わないことを、知らせた上流。
    unused_credentials_reported: Mutex<std::collections::HashSet<String>>,
    /// 認証方式の確認（`GET /v2/`）専用のクライアント。設定済みの
    /// `Upstream.base_url` へ問い合わせるとはいえ、応答がリダイレクトを
    /// 返す場合に無条件で追従すると、悪意ある（または乗っ取られた）上流の
    /// 設定1つで任意の宛先へリクエストさせられる（SSRF）ため、
    /// `token_client` と同様に自分ではリダイレクトを追わず、追う時は
    /// `registry_auth::send_following` を通す（REQ-0108）。
    probe_client: reqwest::Client,
    /// トークン取得専用のクライアント（SSRF 対策）。詳細は
    /// `registry_auth::new_token_client` を参照。
    token_client: reqwest::Client,
}

/// `OciBlobSource::verify_anonymous_access` の確認用 `HEAD` 自体の期限
/// （ルーティングの `probe_timeout` とは別。下の `verify_anonymous_access`
/// 参照）。ルーティング確認の既定値（REQ-0057/0059）と同じ 5 秒を使う。
const ANONYMOUS_ACCESS_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// クライアントの要求で、マニフェストのエラー応答の本文を読む時間の上限（全体）。
/// 応答は状態コードで決まるので、本文は待ちすぎない。
pub(crate) const ERROR_BODY_TIMEOUT: Duration = Duration::from_secs(1);

tokio::task_local! {
    /// 上流が 200 以外の状態コードを返したことを、取得を打ち切る側へ伝える。
    pub(crate) static UPSTREAM_ANSWERED: Arc<AtomicBool>;
}

impl OciBlobSource {
    pub fn new() -> Self {
        Self::with_timeouts(UpstreamTimeouts::default())
    }

    /// 上流との通信に期限を課さずに作る。仮想時計（`start_paused`）のテスト専用。
    /// 仮想時計の下では、実際の I/O を待つ間にも時計が進むため、期限が
    /// 即座に切れてしまう。
    #[doc(hidden)]
    pub fn without_timeouts() -> Self {
        Self::build(None)
    }

    /// REQ-0090: 上流との通信の期限（接続・読み取り）を指定して作る。
    /// 認証の確認・トークン取得・取得のクライアントの全てに同じ期限を課す。
    pub fn with_timeouts(timeouts: UpstreamTimeouts) -> Self {
        Self::build(Some(timeouts))
    }

    fn build(timeouts: Option<UpstreamTimeouts>) -> Self {
        Self {
            auth_shapes: Mutex::new(HashMap::new()),
            redirect_budget: registry_auth::REDIRECT_BUDGET,
            unused_credentials_reported: Mutex::default(),
            probe_client: registry_auth::new_token_client_with(timeouts),
            token_client: registry_auth::new_token_client_with(timeouts),
        }
    }

    /// マニフェストの参照に使うレジストリホスト（`manifest` モジュール用）。
    pub(crate) fn registry_of(&self, upstream: &Upstream) -> Result<String, BlobFetchError> {
        parse_upstream_url(&upstream.base_url)
    }

    /// 上流が要求する認証方式（`AuthShape`）を確認する。初回はキャッシュに
    /// 無いので `GET /v2/` で確認し、以降はキャッシュから返す。
    ///
    /// この確認自体（`realm` が信頼できるかの判定）は
    /// `registry_auth::realm_is_trusted` が担う。ここでキャッシュするのは
    /// 「確認した結果」であって、検証をスキップするわけではない。
    async fn auth_shape(&self, upstream: &Upstream) -> Result<AuthShape, BlobFetchError> {
        if let Some(shape) = self.auth_shapes.lock().unwrap().get(&upstream.id).cloned() {
            return Ok(shape);
        }

        let url = format!("{}/v2/", upstream.base_url);
        let (response, followed) = registry_auth::send_following(self.probe_client.get(&url))
            .await
            .map_err(|source| BlobFetchError::AuthProbe {
                upstream: upstream.id.clone(),
                source,
            })?;
        let status = response.status();
        // 成功応答だけを匿名と見なし、401 は有効な Bearer challenge が
        // 付いている場合に限って扱う。5xx・429・リダイレクトやパース不能な
        // 401 まで匿名として記録すると、上流が一時的に不調なだけで
        // 「この上流は匿名で取得できる」という誤った判定を `OciBlobSource`
        // の寿命いっぱいキャッシュしてしまい、以降の取得が401で失敗し
        // 続ける（このキャッシュ自体は再起動まで消えないため）。
        let shape = if status.is_success() {
            AuthShape::Anonymous
        } else if status == reqwest::StatusCode::UNAUTHORIZED {
            let challenge = response
                .headers()
                .get(reqwest::header::WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok())
                .and_then(registry_auth::parse_bearer_challenge);
            match challenge {
                Some(challenge) => AuthShape::Bearer {
                    realm: challenge.realm,
                    service: challenge.service,
                    redirected: followed,
                },
                None => {
                    return Err(BlobFetchError::UnexpectedAuthProbeStatus {
                        upstream: upstream.id.clone(),
                        status: status.as_u16(),
                    });
                }
            }
        } else {
            return Err(BlobFetchError::UnexpectedAuthProbeStatus {
                upstream: upstream.id.clone(),
                status: status.as_u16(),
            });
        };
        // リダイレクトを追った先の成功応答は、認証の要らないレジストリの答えとは
        // 限らないので、匿名であることを覚えずに次も確かめる。
        if !(followed && matches!(shape, AuthShape::Anonymous)) {
            self.auth_shapes
                .lock()
                .unwrap()
                .insert(upstream.id.clone(), shape.clone());
        }
        Ok(shape)
    }

    /// 上流が要求する認証方式を確認する。
    ///
    /// トークンは、`registry_auth::realm_is_trusted` で確かめた発行元からだけ
    /// 取得する（SSRF を防ぐ）。
    /// `manifest` モジュールもマニフェストの取得で同じ認証解決を再利用する
    /// ため `pub(crate)`。
    ///
    /// REQ-0013 / REQ-0019: 認証情報を使う前に、認証情報なしで同じ範囲の
    /// トークンを取得できるかを必ず確かめる。これに失敗すれば、たとえ
    /// `upstream.credentials`（REQ-0016）で取得できたとしても
    /// `AuthenticationRequired` を返し、それ以上（実際の取得も含めて）
    /// 一切進めない。非公開イメージが、認証情報を持たない下流の利用者へ
    /// 配信される経路になるのを防ぐため（保存の可否だけの判定ではない）。
    ///
    /// `object_path` は実際に取得しようとしている対象（例:
    /// `manifests/<タグまたはダイジェスト>` / `blobs/<ダイジェスト>`）。
    /// トークンが発行できたことだけでは不十分で、その対象へ実際に匿名で
    /// 到達できるかまで確認する（下の `verify_anonymous_access` 参照。
    /// セキュリティレビュー指摘）。
    ///
    /// `accept` はマニフェスト取得時の Accept ヘッダ（REQ-0033 と同じ
    /// 範囲）。ghcr.io は `Accept` の無い `HEAD`/`GET` に対して
    /// （本来許可されるはずの）マニフェストでも 404 を返す（実機で確認）
    /// ため、確認用の `HEAD` にも実際の取得と同じ `Accept` を付けないと、
    /// 公開リポジトリへの正当な取得まで誤って拒否してしまう
    /// （セキュリティレビュー2回目の指摘）。blob の取得（`accept: None`）
    /// には関係しない。
    pub(crate) async fn resolve_auth(
        &self,
        upstream: &Upstream,
        repository: &str,
        object_path: &str,
        accept: Option<&[&str]>,
    ) -> Result<ResolvedAuth, BlobFetchError> {
        match self.auth_shape(upstream).await? {
            AuthShape::Anonymous => Ok(ResolvedAuth::anonymous(RegistryAuth::Anonymous)),
            AuthShape::Bearer {
                realm,
                service,
                redirected,
            } => {
                // `scope` はリポジトリごとに異なるため、キャッシュ済みの
                // `realm` / `service` に対して呼び出しのたびに組み立てる
                // (challenge の scope は使わない)。
                let challenge = BearerChallenge {
                    realm,
                    service,
                    scope: Some(format!("repository:{repository}:pull")),
                };
                if !registry_auth::realm_is_trusted(upstream, &challenge.realm) {
                    return Err(BlobFetchError::UntrustedRealm {
                        upstream: upstream.id.clone(),
                        realm: challenge.realm.clone(),
                    });
                }

                let (anonymous_token, token_redirected) = registry_auth::request_bearer_token(
                    &self.token_client,
                    upstream,
                    &challenge,
                    None,
                    self.redirect_budget,
                )
                .await
                .map_err(|failure| {
                    let (upstream, repository) = (upstream.id.clone(), repository.to_string());
                    match failure {
                        UpstreamFailure::Status(401 | 403) => {
                            BlobFetchError::AuthenticationRequired {
                                upstream,
                                repository,
                            }
                        }
                        failure => BlobFetchError::TokenUnavailable {
                            upstream,
                            repository,
                            failure,
                        },
                    }
                })?;

                // トークンが発行できたことは「要求したスコープが実際に
                // 許可された」ことを意味しない。標準の Docker Registry v2
                // トークン仕様は、要求と実際の許可の積集合をそのまま
                // HTTP 200 で返してよいと定めており、quay.io は実際に
                // スコープを静かに縮退させる実装を持つ（quay/quay の
                // `_authorize_or_downscope_request`）。docker.io でも
                // 非公開・不存在リポジトリへの要求が `access: []` を含む
                // 200 を返すことを実機で確認した。
                //
                // 判定はまず `access_claim_grants_pull` で、追加の通信を
                // 伴わずに匿名トークン自身（JWT）の `access` クレームから
                // 行う。JWT として解釈できない（opaque トークン、例:
                // ghcr.io）場合に限り、`verify_anonymous_access` による
                // 実際の匿名 `HEAD` へ落ちる（Opus によるセキュリティ
                // レビュー3回目の指摘: 匿名 `HEAD` は匿名トークンを使うため
                // 常に送ると Docker Hub の匿名要求回数制限そのものを消費
                // してしまい、運用者が認証情報を設定した意味（REQ-0016）が
                // まさにその場面で無くなる。実機で確認済み: 匿名 HEAD が
                // 429 を受け取る）。
                let (outcome, check_redirected) =
                    match access_claim_grants_pull(&anonymous_token, repository) {
                        Some(true) => (AnonymousAccessOutcome::Allowed, false),
                        Some(false) => (AnonymousAccessOutcome::Denied, false),
                        None => {
                            self.verify_anonymous_access(
                                upstream,
                                repository,
                                object_path,
                                &anonymous_token,
                                accept,
                            )
                            .await
                        }
                    };
                // 401/403（または JWT の `access` が空）は拒否、追わないリダイレクトと
                // 404 はそれぞれ区別し、それ以外は状態コードを添えて「確認できなかった」
                // とする。応答と、保存済みの内容を返せるかは `UpstreamFailure` が決める。
                match outcome {
                    AnonymousAccessOutcome::Allowed => {}
                    AnonymousAccessOutcome::Denied => {
                        return Err(BlobFetchError::AuthenticationRequired {
                            upstream: upstream.id.clone(),
                            repository: repository.to_string(),
                        });
                    }
                    AnonymousAccessOutcome::Redirected => {
                        return Err(BlobFetchError::AnonymousAccessRedirected {
                            upstream: upstream.id.clone(),
                            repository: repository.to_string(),
                        });
                    }
                    AnonymousAccessOutcome::NotFound => {
                        return Err(BlobFetchError::AnonymousAccessNotFound {
                            upstream: upstream.id.clone(),
                            repository: repository.to_string(),
                        });
                    }
                    AnonymousAccessOutcome::Unavailable(status) => {
                        return Err(BlobFetchError::AnonymousAccessUnavailable {
                            status,
                            upstream: upstream.id.clone(),
                            repository: repository.to_string(),
                        });
                    }
                }

                // REQ-0016: 実際の取得には、設定されていれば運用者の認証
                // 情報を使う（Docker Hub の要求回数制限緩和のため）。認証
                // 情報が無ければ、上で確認した匿名トークンをそのまま使う
                // （scope・realm は同一なので、もう一度問い合わせる必要が
                // ない）。
                //
                // REQ-0013: 確認のどこかがリダイレクトを経た時は、同じホストの
                // 別の場所が読めることしか分からないので、認証情報を使わない
                // （匿名で取得できた内容だけを扱う）。
                let redirected = redirected || token_redirected || check_redirected;
                if redirected
                    && upstream.credentials.is_some()
                    && self
                        .unused_credentials_reported
                        .lock()
                        .unwrap()
                        .insert(upstream.id.clone())
                {
                    tracing::warn!(
                        upstream = %upstream.id,
                        "匿名で読めることの確認がリダイレクトされたため、認証情報を使いません。要求回数の制限の緩和は効きません"
                    );
                }
                let credentials = upstream.credentials.as_ref().filter(|_| !redirected);
                match credentials {
                    Some(credentials) => registry_auth::request_bearer_token(
                        &self.token_client,
                        upstream,
                        &challenge,
                        Some(credentials),
                        self.redirect_budget,
                    )
                    .await
                    .map_err(|failure| BlobFetchError::TokenUnavailable {
                        upstream: upstream.id.clone(),
                        repository: repository.to_string(),
                        failure,
                    })
                    .map(|(token, _)| ResolvedAuth {
                        auth: RegistryAuth::Bearer(token),
                        anonymous: Some(anonymous_token),
                    }),
                    None => Ok(ResolvedAuth::anonymous(RegistryAuth::Bearer(
                        anonymous_token,
                    ))),
                }
            }
        }
    }

    /// マニフェストの要求を送る。運用者の認証情報で得たトークンの要求は追わず、
    /// リダイレクトされたら匿名のトークンで送り直す（REQ-0013: 認証情報で
    /// 取得してよいのは、匿名で読めることを確かめた場所の内容だけ）。
    async fn send_manifest(
        &self,
        request: reqwest::RequestBuilder,
        resolved: &ResolvedAuth,
    ) -> Result<(reqwest::Response, bool), registry_auth::FollowError> {
        let RegistryAuth::Bearer(token) = &resolved.auth else {
            return registry_auth::send_following_within(request, self.redirect_budget).await;
        };
        let Some(anonymous) = &resolved.anonymous else {
            return registry_auth::send_following_within(
                request.bearer_auth(token),
                self.redirect_budget,
            )
            .await;
        };
        let retry = request.try_clone();
        let started = tokio::time::Instant::now();
        let response = request.bearer_auth(token).send().await?;
        match retry {
            Some(retry) if response.status().is_redirection() => {
                let (client, retry) = retry.bearer_auth(anonymous).build_split();
                let mut retry = retry?;
                // 取り直しは、直接の応答でも、追う段と本文まで含めて 1 つの上限に
                // 収める。呼び出し元の期限があれば、その残りを超えない。
                let limit = retry.timeout().map_or(self.redirect_budget, |timeout| {
                    self.redirect_budget
                        .min(timeout.saturating_sub(started.elapsed()))
                });
                // 全体の期限として指定するので、中の呼び出しで新しい上限は始まらない。
                *retry.timeout_mut() = Some(limit);
                let retry = reqwest::RequestBuilder::from_parts(client, retry);
                registry_auth::send_following_within(retry, limit).await
            }
            _ => Ok((response, false)),
        }
    }

    /// タグ参照マニフェストの再検証用に、`HEAD` で `Docker-Content-Digest` だけを
    /// 取得する（REQ-0011 / US-004）。Docker Hub は manifests への `HEAD` を
    /// pull の回数制限に数えないため、`GET` の前にこれで済ませられれば回数制限を
    /// 消費しない。
    ///
    /// ダイジェストが分からない場合、呼び出し側は `GET` で取り直す。エラー（4xx、5xx）は
    /// [`HeadAnswer::Error`] で区別し、`GET` で答えを得られない時の応答に使う。
    /// そのほかの失敗は [`HeadAnswer::Unknown`]。
    /// `auth` は `resolve_auth` が返したもの（匿名アクセスの確認を通過済み）。
    pub(crate) async fn head_manifest_digest(
        &self,
        upstream: &Upstream,
        repository: &str,
        tag: &str,
        auth: &ResolvedAuth,
        accept: &[&str],
    ) -> HeadAnswer {
        let url = format!("{}/v2/{repository}/manifests/{tag}", upstream.base_url);
        let request = self
            .probe_client
            .head(&url)
            .header(reqwest::header::ACCEPT, accept.join(","))
            .timeout(ANONYMOUS_ACCESS_PROBE_TIMEOUT);
        let Ok((response, _)) = self.send_manifest(request, auth).await else {
            return HeadAnswer::Unknown;
        };
        let status = response.status();
        if status.is_client_error() || status.is_server_error() {
            return HeadAnswer::Error(status.as_u16());
        }
        if !status.is_success() {
            return HeadAnswer::Unknown;
        }
        // 保存済みのダイジェストと文字列で比べるだけだが、不正な値は一致しても
        // 意味が無いので形式を確かめる（`sha256:` + 64 桁の16進のみ受け入れる）。
        response
            .headers()
            .get("docker-content-digest")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|digest| {
                digest.strip_prefix("sha256:").is_some_and(|hex| {
                    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
                })
            })
            .map_or(HeadAnswer::Unknown, |digest| {
                HeadAnswer::Digest(digest.to_string())
            })
    }

    /// マニフェストを `GET` する（REQ-0087）。本文は読み進めながら大きさを数え、
    /// `max_bytes` を超えた時点で読むのをやめる（宣言された長さの確認だけでは、
    /// 長さを偽る応答や長さを持たない分割転送で主記憶を使い切られる）。
    ///
    /// 上流のエラー応答と受信内容のダイジェスト検証は、`oci-client` の
    /// `pull_manifest_raw` と同じ誤りの型（[`OciDistributionError`]）で返す。
    /// 認可の拒否・不存在・ダイジェストの不一致（REQ-0013 / REQ-0076）の判定が
    /// その型に基づくため。リダイレクトは同じ宛先の間だけ追う（REQ-0108）。
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn get_manifest_capped(
        &self,
        upstream: &Upstream,
        repository: &str,
        reference: &str,
        reference_digest: Option<&str>,
        auth: &ResolvedAuth,
        accept: &[&str],
        max_bytes: u64,
        error_body_timeout: Option<Duration>,
    ) -> Result<(bytes::Bytes, String), BlobFetchError> {
        let url = format!(
            "{}/v2/{repository}/manifests/{reference}",
            upstream.base_url
        );
        let pull_err = |source: OciDistributionError| BlobFetchError::Pull {
            upstream: upstream.id.clone(),
            source,
        };
        let request = self
            .probe_client
            .get(&url)
            .header(reqwest::header::ACCEPT, accept.join(","));
        let (mut response, followed) = self.send_manifest(request, auth).await.map_err(|err| {
            pull_err(match err {
                registry_auth::FollowError::Request(err) => OciDistributionError::RequestError(err),
                // 通信の失敗として扱う（認可の拒否にも不存在にもしない）。
                out_of_time => OciDistributionError::GenericError(Some(out_of_time.to_string())),
            })
        })?;
        let status = response.status();
        if followed && status.is_success() && !is_manifest_answer(&response, accept) {
            return Err(pull_err(OciDistributionError::SpecViolationError(
                "リダイレクトの先の応答がマニフェストではありません".to_string(),
            )));
        }
        let digest_header = response
            .headers()
            .get("docker-content-digest")
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
            .map(str::to_string);

        if status != reqwest::StatusCode::OK {
            // 状態コードが届いたら、本文が届くかどうかに関わらず、それが上流の答え。
            let _ = UPSTREAM_ANSWERED.try_with(|answered| answered.store(true, Ordering::SeqCst));
            // 本文は診断と拒否の判定のためだけに読む。大きさと時間は別に絞る。
            let read = read_capped_body(&mut response, ERROR_BODY_LIMIT);
            let body = match error_body_timeout {
                Some(limit) => tokio::time::timeout(limit, read)
                    .await
                    .ok()
                    .and_then(Result::ok),
                None => read.await.ok(),
            }
            .unwrap_or_default();
            return Err(pull_err(registry_error(status, &body, &url)));
        }

        if response
            .content_length()
            .is_some_and(|length| length > max_bytes)
        {
            return Err(BlobFetchError::ManifestTooLarge {
                upstream: upstream.id.clone(),
                limit: max_bytes,
            });
        }
        let body = match read_capped_body(&mut response, max_bytes).await {
            Ok(body) => body,
            Err(CappedReadError::TooLarge) => {
                return Err(BlobFetchError::ManifestTooLarge {
                    upstream: upstream.id.clone(),
                    limit: max_bytes,
                });
            }
            Err(CappedReadError::Request(err)) => {
                return Err(pull_err(OciDistributionError::RequestError(err)));
            }
        };

        let digest = validate_manifest_digest(&body, digest_header.as_deref(), reference_digest)
            .map_err(|err| pull_err(OciDistributionError::DigestError(err)))?;
        Ok((body, digest))
    }

    /// 匿名トークンで、取得しようとしている対象（`object_path`）へ実際に
    /// 到達できるかを `HEAD` で確認する。`GET` ではなく `HEAD` を使うのは
    /// 本文を転送せずに済むうえ、ghcr.io は `GET` にだけリダイレクト
    /// （307）を返し `HEAD` は直接 200 を返すため（実機で確認。転送先は
    /// 別のホストで追わないので、`GET` だと誤って失敗扱いになる）。
    /// distribution spec 上 `HEAD`/`GET` は同じ `pull` 権限で判定される。
    ///
    /// blob の確認（`accept: None`）はリダイレクトを追わない（REQ-0108 の対象外）。
    /// 302/303/307（ストレージ層への一時的なリダイレクト）は「許可」として扱う
    /// （Opus によるセキュリティレビュー2回目の指摘: `is_success` だけで
    /// 判定すると、リダイレクトを返す上流の公開対象まで誤って拒否して
    /// しまう）。301/308（恒久的なリダイレクト）はスキームやパスの正規化
    /// 等、認可と無関係な理由でも起こりうるため対象に含めない。
    ///
    /// マニフェストの確認（`accept: Some`）は同じ宛先の間だけ追う（REQ-0108）。
    /// 追わない 3xx は「拒否」とし、追った先の 2xx はマニフェストの応答だけを
    /// 「許可」とする。前段のプロキシ等が未認証の要求をログインページへ
    /// 302 する場合に、それを「許可」と誤認すると認証情報での取得・キャッシュへ
    /// 進んでしまうため（Opus によるセキュリティレビュー3回目の指摘）。
    async fn verify_anonymous_access(
        &self,
        upstream: &Upstream,
        repository: &str,
        object_path: &str,
        anonymous_token: &str,
        accept: Option<&[&str]>,
    ) -> (AnonymousAccessOutcome, bool) {
        let url = format!("{}/v2/{repository}/{object_path}", upstream.base_url);
        let mut request = self
            .probe_client
            .head(&url)
            .bearer_auth(anonymous_token)
            // `probe_client`（`registry_auth::new_token_client`）自体には
            // タイムアウトを設定していない。ルーティングの
            // `probe_timeout`（REQ-0057/0059）はこの確認用 HEAD を保護
            // しないため、ここで明示的に期限を切らないと、応答しない
            // 上流に対して tag 再検証が stale 分岐へ到達できず、blob 側
            // も同一ダイジェストの取得ロック（単一化、REQ-0051 と同じ
            // 仕組み）を無期限に握ったままになる（CodeRabbit レビュー
            // 指摘）。期限切れは下の `send().await` の失敗として扱われ、
            // `Unavailable(None)` の経路（stale フォールバックを妨げない）
            // にそのまま乗る。
            .timeout(ANONYMOUS_ACCESS_PROBE_TIMEOUT);
        if let Some(media_types) = accept {
            request = request.header(reqwest::header::ACCEPT, media_types.join(","));
        }
        let answer = match accept {
            Some(_) => registry_auth::send_following_within(request, self.redirect_budget).await,
            // blob の確認は追わない（REQ-0108 の対象外）。
            None => request
                .send()
                .await
                .map(|response| (response, false))
                .map_err(Into::into),
        };
        let Ok((response, followed)) = answer else {
            return (AnonymousAccessOutcome::Unavailable(None), false);
        };
        let status = response.status();
        let is_trusted_redirect = accept.is_none()
            && matches!(
                status,
                reqwest::StatusCode::FOUND
                    | reqwest::StatusCode::SEE_OTHER
                    | reqwest::StatusCode::TEMPORARY_REDIRECT
            );
        let other_page = followed
            && status.is_success()
            && !is_manifest_answer(&response, accept.unwrap_or_default());
        let outcome = if other_page {
            AnonymousAccessOutcome::Redirected
        } else if status.is_success() || is_trusted_redirect {
            AnonymousAccessOutcome::Allowed
        } else if status.is_redirection() {
            AnonymousAccessOutcome::Redirected
        } else if status == reqwest::StatusCode::NOT_FOUND {
            AnonymousAccessOutcome::NotFound
        } else if status == reqwest::StatusCode::UNAUTHORIZED
            || status == reqwest::StatusCode::FORBIDDEN
        {
            AnonymousAccessOutcome::Denied
        } else {
            // そのほかの応答。非公開化（Denied）とは区別し、状態コードを添える。
            AnonymousAccessOutcome::Unavailable(Some(status.as_u16()))
        };
        (outcome, followed)
    }
}

/// 応答がマニフェストのものか（要求した型か、ダイジェストを示している）。
/// リダイレクトを追った先の 2xx を確かめる（同じホストのログイン画面などを
/// マニフェストと扱わない）。
fn is_manifest_answer(response: &reqwest::Response, accept: &[&str]) -> bool {
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
    };
    let media_type = header("content-type")
        .and_then(|value| value.split(';').next())
        .map(str::trim);
    header("docker-content-digest").is_some()
        || media_type.is_some_and(|value| accept.contains(&value))
}

/// 匿名トークンが Docker Registry v2 トークン仕様の JWT（`access`
/// クレームを持つ）であれば、追加の通信なしでそのクレームから
/// `repository` への `pull` 権限の有無を判定する。JWT として解釈できない
/// （opaque トークン、例: ghcr.io）場合や、クレームの形式が予期しない
/// 場合は `None` を返し、呼び出し元が実際の匿名 `HEAD`
/// （`verify_anonymous_access`）で確認する。
///
/// 署名は検証しない。この関数が読むのは、既に `realm_is_trusted` で検証
/// 済みの発行元へ、このプロセス自身が直接問い合わせて得た応答そのもの
/// であり、不特定の第三者から受け取ったアサーションではない。ただし
/// `realm_is_trusted` は HTTPS を要求しないため、上流が `http://` の
/// 場合はこの問い合わせ自体が平文で、経路上の第三者がトークンの中身を
/// 書き換えられる可能性は残る（Opus によるセキュリティレビュー4回目の
/// 指摘）。それでも安全なのは、ここで偽って `access` を「許可」に見せ
/// かけても、以降の実取得は匿名トークン（運用者の認証情報は `https` の
/// 上流にしか使わない。`registry_auth::fetch_bearer_token` の
/// `uses_https` 参照）のままであり、匿名の第三者が直接その `http` の
/// エンドポイントへ問い合わせて得られる以上のものを渡せないため。
/// クレームの中身は申告にすぎないが、quay.io は発行時に構築したのと
/// 同じ `access` をトークン検証時にも読む実装であり（`quay/quay` の
/// `endpoints/v2/v2auth.py` で確認済み）、申告内容と実際の判定は一致する。
///
/// この経路を優先するのは、`verify_anonymous_access` の実際の匿名 `HEAD`
/// が匿名トークンを使うため、Docker Hub の匿名要求回数制限そのものを
/// 消費してしまい、運用者が認証情報を設定した意味（REQ-0016）が、まさに
/// その制限に当たった場面で無くなるため（Opus によるセキュリティ
/// レビュー3回目の指摘。実機で確認済み: 匿名 HEAD が 429 を受け取る）。
fn access_claim_grants_pull(anonymous_token: &str, repository: &str) -> Option<bool> {
    let mut parts = anonymous_token.split('.');
    let _header = parts.next()?;
    let payload = parts.next()?;
    let _signature = parts.next()?;
    if parts.next().is_some() {
        // JWT は3部構成（header.payload.signature）のはず。
        return None;
    }
    let decoded = decode_base64url(payload)?;
    // 必要な `access` の形だけを型付きで解釈する（任意の入れ子を持つ値として
    // 読まない）。形が合わない場合は `None`（実際の匿名 HEAD で確認する）。
    let claims: AccessClaims = serde_json::from_slice(&decoded).ok()?;
    Some(claims.access.iter().any(|entry| {
        let Lenient::Value(entry) = entry else {
            return false;
        };
        entry.kind.value().map(String::as_str) == Some("repository")
            && entry.name.value().map(String::as_str) == Some(repository)
            && entry.actions.value().is_some_and(|actions| {
                actions
                    .iter()
                    .any(|action| action.value().map(String::as_str) == Some("pull"))
            })
    }))
}

/// JWT のペイロードのうち、判定に使う `access` だけ。`access` が配列でなければ
/// 解釈に失敗する（呼び出し側は実際の匿名 HEAD で確認する）。
#[derive(serde::Deserialize)]
struct AccessClaims {
    access: Vec<Lenient<AccessClaimEntry>>,
}

#[derive(serde::Deserialize)]
struct AccessClaimEntry {
    #[serde(rename = "type", default)]
    kind: Lenient<String>,
    #[serde(default)]
    name: Lenient<String>,
    #[serde(default)]
    actions: Lenient<Vec<Lenient<String>>>,
}

/// 型が合わない要素を、全体の失敗にせず「該当なし」として読み飛ばす。
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Lenient<T> {
    Value(T),
    Other(serde::de::IgnoredAny),
}

impl<T> Default for Lenient<T> {
    fn default() -> Self {
        Self::Other(serde::de::IgnoredAny)
    }
}

impl<T> Lenient<T> {
    fn value(&self) -> Option<&T> {
        match self {
            Self::Value(value) => Some(value),
            Self::Other(_) => None,
        }
    }
}

/// RFC 4648 の base64url（パディング無し）を復号する。JWT のペイロード
/// 部分の復号にだけ使う。新規の依存を増やさないための素朴な実装
/// （`config.rs` の時間表現パーサーと同じ方針）。
fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some((byte - b'A') as u32),
            b'a'..=b'z' => Some((byte - b'a') as u32 + 26),
            b'0'..=b'9' => Some((byte - b'0') as u32 + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len() * 3 / 4 + 3);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in input.bytes() {
        buffer = (buffer << 6) | value(byte)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Some(out)
}

/// タグ参照への `HEAD` の答え（[`OciBlobSource::head_manifest_digest`]）。
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HeadAnswer {
    /// 上流が示した現在のダイジェスト。
    Digest(String),
    /// 4xx、5xx。
    Error(u16),
    /// どちらとも分からない。
    Unknown,
}

/// `OciBlobSource::verify_anonymous_access` の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnonymousAccessOutcome {
    /// 匿名で実際に到達できた（2xx、またはストレージ層へのリダイレクトを
    /// 示す 3xx）。
    Allowed,
    /// 明確に拒否された（401/403）。非公開化と判断し、stale フォール
    /// バックもしない。
    Denied,
    /// 追わないリダイレクトか、追った先が別のページだった。
    Redirected,
    /// 対象そのものが存在しない（404）。恒久的な上流障害ではないため
    /// `AuthenticationRequired` とは区別する。
    NotFound,
    /// 確認できなかった。持つのは応答の状態コード（応答を受け取れなければ `None`）。
    Unavailable(Option<u16>),
}

impl Default for OciBlobSource {
    fn default() -> Self {
        Self::new()
    }
}

impl BlobSource for OciBlobSource {
    async fn fetch_into<W>(
        &self,
        upstream: &Upstream,
        repository: &str,
        digest: &str,
        mut writer: W,
    ) -> Result<(), BlobFetchError>
    where
        W: AsyncWrite + Send + Unpin,
    {
        use tokio::io::AsyncWriteExt;

        let mut opened = self.open(upstream, repository, digest).await?;
        while let Some(chunk) = opened.stream.next().await {
            let chunk = chunk.map_err(BlobFetchError::Io)?;
            writer.write_all(&chunk).await.map_err(BlobFetchError::Io)?;
        }
        // tokio::fs::File はバックグラウンドのブロッキングタスクへ書き込みを
        // 委ねるため、flush するまで実際にディスクへ書き終える保証が無い。
        // これを省くと、書き終わっていない一時ファイルを rename してしまう
        // (不完全な内容を保存済みとして扱う) おそれがある。
        writer.flush().await.map_err(BlobFetchError::Io)?;
        Ok(())
    }
}

impl BlobOpener for OciBlobSource {
    async fn open(
        &self,
        upstream: &Upstream,
        repository: &str,
        digest: &str,
    ) -> Result<OpenedBlob, BlobFetchError> {
        let object_path = format!("blobs/{digest}");
        let auth = self
            .resolve_auth(upstream, repository, &object_path, None)
            .await?
            .auth;
        let token = match &auth {
            RegistryAuth::Bearer(token) => Some(token.as_str()),
            _ => None,
        };
        let base_url = upstream.base_url.trim_end_matches('/');
        let url = format!("{base_url}/v2/{repository}/{object_path}");
        fetch::open(
            &self.probe_client,
            &url,
            token,
            digest,
            self.redirect_budget,
        )
        .await
        .map_err(|source| BlobFetchError::Pull {
            upstream: upstream.id.clone(),
            source,
        })
    }
}

/// `base_url`（例: `https://registry-1.docker.io`）から、参照の組み立てに使う
/// レジストリホストを取り出す。
fn parse_upstream_url(base_url: &str) -> Result<String, BlobFetchError> {
    base_url
        .strip_prefix("https://")
        .or_else(|| base_url.strip_prefix("http://"))
        .map(|host| host.trim_end_matches('/').to_string())
        .ok_or_else(|| BlobFetchError::InvalidUpstreamUrl(base_url.to_string()))
}

/// 一時ファイル名の重複排除に使う、プロセス内で共有する連番。
///
/// 同じ `root` を指す `BlobCache` が複数存在しても（`BlobCache::new` は
/// これを禁止していない）一時ファイル名が衝突しないよう、インスタンスでは
/// なくプロセスで共有する。それでも理論上の衝突（他プロセスが同じ名前を
/// 使う等）に備え、実際の予約は `create_new` で行い、失敗したら
/// 採番をやり直す。
static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(0);

/// ディスクへの書き込みをまとめる緩衝サイズ。ネットワークから届くチャンクを
/// 逐一 `tokio::fs::File` へ書くと、書き込みのたびに内部の
/// `spawn_blocking` 呼び出しが発生する。`BufWriter` でまとめることで
/// その回数を減らす。
const WRITE_BUFFER_SIZE: usize = 64 * 1024;

/// `path` を書き込み先として、まだ存在しない一時ファイルを予約して開く。
///
/// 開く処理は `spawn_blocking` で動き、この Future が途中で破棄されても止まらない。
/// そのため、破棄の後に一時ファイルだけが作られて残る競合を、[`TmpFileGuard`] と開く側が
/// 共有する状態で防ぐ（破棄の時に「作成中」なら「放棄」に変え、開く側が作成に成功した時に
/// 放棄されていれば、自分で消す）。
async fn create_unique_tmp_file(
    path: &Path,
) -> Result<(TmpFileGuard, BufWriter<tokio::fs::File>), BlobFetchError> {
    create_unique_tmp_file_with(path, || {}).await
}

/// [`create_unique_tmp_file`]。`before_open` は、開く直前に（ブロッキングの処理の中で）
/// 呼ばれる。テストが、開く処理を遅らせて破棄との競合を作るために使う。
async fn create_unique_tmp_file_with(
    path: &Path,
    before_open: impl FnOnce() + Send + 'static,
) -> Result<(TmpFileGuard, BufWriter<tokio::fs::File>), BlobFetchError> {
    let guard = TmpFileGuard::creating();
    let state = Arc::clone(&guard.state);
    let path = path.to_path_buf();
    let opened = tokio::task::spawn_blocking(move || {
        before_open();
        loop {
            let n = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
            let candidate = path.with_extension(format!("tmp.{}.{n}", std::process::id()));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(file) => {
                    let mut state = state.lock().unwrap();
                    if matches!(*state, TmpState::Abandoned) {
                        // 開いている間に呼び出し側が破棄された。誰も消さないので、ここで消す。
                        drop(file);
                        let _ = std::fs::remove_file(&candidate);
                        return Err(std::io::Error::other("一時ファイルの作成が放棄された"));
                    }
                    set_temp_file_active(&candidate, true);
                    *state = TmpState::Created(candidate);
                    return Ok(file);
                }
                // 他が作ったファイルは、所有せず（消さず）、別の名前でやり直す。
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
    })
    .await
    .map_err(|err| BlobFetchError::Io(std::io::Error::other(err)))?
    .map_err(BlobFetchError::Io)?;
    Ok((
        guard,
        BufWriter::with_capacity(WRITE_BUFFER_SIZE, tokio::fs::File::from_std(opened)),
    ))
}

/// 1 つの錠で残す上流のエラーの数の上限。超える時は古いものから捨てる（捨てた分を
/// 待っていた要求は、上流へ問い合わせ直すだけ）。
const SHARED_FAILURES_MAX: usize = 32;

struct SharedFailure {
    upstream: String,
    repository: String,
    status: u16,
    expires_at: tokio::time::Instant,
}

/// 同じ取得の錠を持っていた要求が受け取った上流のエラー。待っていた要求は、同じ上流と
/// リポジトリなら、期限の間は問い合わせ直さずにこれを返す（REQ-0112）。
#[derive(Default)]
pub(crate) struct FailureSlot(Mutex<Vec<SharedFailure>>);

impl FailureSlot {
    pub(crate) fn check(
        &self,
        upstream: &Upstream,
        repository: &str,
    ) -> Result<(), BlobFetchError> {
        let now = tokio::time::Instant::now();
        match self.0.lock().unwrap().iter().find(|failure| {
            failure.upstream == upstream.id
                && failure.repository == repository
                && failure.expires_at > now
        }) {
            Some(failure) => Err(BlobFetchError::SharedUpstreamStatus {
                upstream: upstream.id.clone(),
                status: failure.status,
                expires_at: failure.expires_at,
            }),
            None => Ok(()),
        }
    }

    /// 取得の結果を反映する。上流のエラーは `ttl` の間残し（0 なら残さない）、成功したら
    /// 同じ上流とリポジトリの分を消す。
    pub(crate) fn keep<T>(
        &self,
        upstream: &Upstream,
        repository: &str,
        ttl: Duration,
        result: Result<T, BlobFetchError>,
    ) -> Result<T, BlobFetchError> {
        let now = tokio::time::Instant::now();
        let added = match &result {
            Ok(_) => None,
            Err(err) => match UpstreamFailure::of(err) {
                UpstreamFailure::Status(status) if !ttl.is_zero() => {
                    now.checked_add(ttl).map(|expires_at| SharedFailure {
                        upstream: upstream.id.clone(),
                        repository: repository.to_string(),
                        status,
                        expires_at,
                    })
                }
                _ => return result,
            },
        };
        let mut failures = self.0.lock().unwrap();
        failures.retain(|failure| {
            failure.expires_at > now
                && (failure.upstream != upstream.id || failure.repository != repository)
        });
        failures.extend(added);
        if failures.len() > SHARED_FAILURES_MAX {
            failures.remove(0);
        }
        result
    }
}

/// ダイジェストごとに進行中の取得を1件に絞るための予約。
///
/// `waiters` はこのエントリを掴んでいる（掴もうとしている）呼び出しの数。
/// 0 になったエントリだけを `BlobCache::in_flight` から取り除くことで、
/// 「削除した直後に別の呼び出しが同じ digest で新しいエントリを作ってしまい
/// 取りこぼす」競合を避ける。
#[derive(Default)]
struct InFlightEntry {
    /// 所有できる錠（`lock_owned`）にするため `Arc`。中継では、錠を中継の本文が
    /// 破棄されるまで持ち続ける（`get_or_relay` を参照）。
    lock: Arc<tokio::sync::Mutex<()>>,
    /// いま錠を持っている要求が中継中かどうか。待ちの上限（[`RELAY_WAIT_LIMIT`]）は、
    /// 中継の後ろで待つ場合にだけ適用する。
    relaying: tokio::sync::watch::Sender<bool>,
    waiters: AtomicUsize,
    failed: FailureSlot,
}

type InFlightMap = Mutex<HashMap<String, Arc<InFlightEntry>>>;

/// `acquire_in_flight` が返す予約。`Drop` で必ず1回だけ解放する。
///
/// 呼び出し元が `entry.lock` を待っている間、または取得処理中に
/// キャンセルされる（呼び出し元の Future が途中で破棄される）と、以降の
/// コードは実行されない。解放を関数内の明示的な呼び出しに頼ると、その
/// パスを踏めないまま `waiters` が戻らず、そのダイジェストのエントリが
/// 永遠に片付かなくなる（`in_flight` に残り続ける）。`Drop` はキャンセル
/// されても必ず走るため、ここに解放処理を置く。
///
/// 予約表（`map`）は `Arc` で持つ。中継の本文（`'static` のストリーム）が予約を持って
/// 呼び出しの外へ出るため、`BlobCache` への借用に頼れない。
struct InFlightReservation {
    map: Arc<InFlightMap>,
    digest: String,
    entry: Arc<InFlightEntry>,
}

impl Drop for InFlightReservation {
    fn drop(&mut self) {
        release_in_flight(&self.map, &self.digest, &self.entry);
    }
}

fn release_in_flight(map: &InFlightMap, digest: &str, entry: &Arc<InFlightEntry>) {
    let mut map = map.lock().unwrap();
    if entry.waiters.fetch_sub(1, Ordering::SeqCst) == 1 {
        // 自分が最後の待機者だった場合のみ削除する。削除する前に
        // map の中身が自分の掴んでいたエントリと同じかを確かめるのは、
        // このチェックの直前に別の呼び出しが数え終えて新しいエントリを
        // 作り直していた場合、それを消してしまわないようにするため。
        if let Some(current) = map.get(digest) {
            if Arc::ptr_eq(current, entry) {
                map.remove(digest);
            }
        }
    }
}

/// 中継の間、同じダイジェストの後続の要求を待たせるための持ち物（REQ-0091）。
/// 中継の本文（ストリーム）が持ち、破棄された時（読み終えた・接続が閉じた・上流の
/// 失敗・ダイジェスト不一致・panic のいずれでも）に全てを手放す。
/// 宣言順に破棄されるので、取得の枠、中継中の印、錠、予約の順に空く。印は錠より先に消し、
/// 次に錠を取る要求の後ろで待つ要求が、前の中継の印を見て待ちを打ち切らないようにする。
struct RelayHold {
    _slot: Option<OwnedSemaphorePermit>,
    _relaying: RelayingMark,
    _lock: tokio::sync::OwnedMutexGuard<()>,
    _reservation: InFlightReservation,
}

/// 錠を持つ要求が中継中であることの印。破棄で消す。
struct RelayingMark(Arc<InFlightEntry>);

impl RelayingMark {
    fn set(entry: &Arc<InFlightEntry>) -> Self {
        entry.relaying.send_replace(true);
        Self(Arc::clone(entry))
    }
}

impl Drop for RelayingMark {
    fn drop(&mut self) {
        self.0.relaying.send_replace(false);
    }
}

/// 上流のストリームに `hold`（取得の枠など）を持たせて、中継の結果にする。
/// `hold` はストリームが破棄されるまで残る。
fn relayed_supply<H: Send + 'static>(
    content_length: Option<u64>,
    stream: futures_util::stream::BoxStream<'static, std::io::Result<bytes::Bytes>>,
    hold: H,
) -> BlobSupply {
    let stream = stream
        .map(move |item| {
            let _held = &hold;
            item
        })
        .boxed();
    BlobSupply::Relayed(RelayedBlob {
        content_length,
        stream,
    })
}

/// エラー応答の本文として読む量の上限（診断用。エラーの解釈に足りる大きさ）。
const ERROR_BODY_LIMIT: u64 = 64 * 1024;

pub(crate) enum CappedReadError {
    TooLarge,
    Request(reqwest::Error),
}

/// 応答の本文を `limit` バイトまで読む。超えたら `TooLarge`（残りは読まない）。
pub(crate) async fn read_capped_body(
    response: &mut reqwest::Response,
    limit: u64,
) -> Result<bytes::Bytes, CappedReadError> {
    let mut body = bytes::BytesMut::new();
    while let Some(chunk) = response.chunk().await.map_err(CappedReadError::Request)? {
        if (body.len() as u64).saturating_add(chunk.len() as u64) > limit {
            return Err(CappedReadError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body.freeze())
}

/// 200 以外の応答を `oci-client` の誤りの型へ写す。呼び出し側の分類（認可の拒否・
/// 不存在）は、写した誤りが持つ状態コードで行う。3xx は `ServerError` にする。
fn registry_error(status: reqwest::StatusCode, body: &[u8], url: &str) -> OciDistributionError {
    match status {
        reqwest::StatusCode::UNAUTHORIZED => OciDistributionError::UnauthorizedError {
            url: url.to_string(),
        },
        s if s.is_success() => OciDistributionError::SpecViolationError(format!(
            "Expected HTTP Status {}, got {} instead",
            reqwest::StatusCode::OK,
            status
        )),
        s if s.is_client_error() => {
            match serde_json::from_slice::<oci_client::errors::OciEnvelope>(body) {
                Ok(envelope) => OciDistributionError::RegistryError {
                    code: s.as_u16(),
                    envelope,
                    url: url.to_string(),
                },
                Err(_) => OciDistributionError::ServerError {
                    code: s.as_u16(),
                    url: url.to_string(),
                    message: String::from_utf8_lossy(body).to_string(),
                },
            }
        }
        s => OciDistributionError::ServerError {
            code: s.as_u16(),
            url: url.to_string(),
            message: String::from_utf8_lossy(body).to_string(),
        },
    }
}

/// 受信したマニフェスト本文のダイジェストを検証して返す。上流が付けた `Docker-Content-Digest` と要求の
/// ダイジェストの双方があれば両方と照合し、どちらも無ければ sha256 を計算する。
/// 受け付けるのは、保存と取得の経路が扱う sha256 / sha512 だけ（`crate::names::is_valid_digest`。
/// 他の名前で保存すると、退避の対象から漏れる）。上流の sha384 を拒むのは意図した
/// もので、使えない応答として 502 になる（保存済みの内容は返さない。REQ-0111）。
fn validate_manifest_digest(
    body: &[u8],
    header: Option<&str>,
    reference: Option<&str>,
) -> Result<String, oci_client::errors::DigestError> {
    use oci_client::errors::DigestError;
    use sha2::Digest as _;

    fn calculate_and_validate(body: &[u8], expected: &str) -> Result<String, DigestError> {
        let (algorithm, hex_value) = expected
            .split_once(':')
            .ok_or(DigestError::MissingAlgorithm)?;
        let calculated = match algorithm {
            "sha256" => hex::encode(sha2::Sha256::digest(body)),
            "sha512" => hex::encode(sha2::Sha512::digest(body)),
            other => return Err(DigestError::UnsupportedAlgorithm(other.to_string())),
        };
        if calculated != hex_value {
            return Err(DigestError::VerificationError {
                expected: expected.to_string(),
                actual: format!("{algorithm}:{calculated}"),
            });
        }
        Ok(expected.to_string())
    }

    match (header, reference) {
        (Some(header), Some(reference)) if header == reference => {
            calculate_and_validate(body, header)
        }
        (Some(header), Some(reference)) => {
            calculate_and_validate(body, reference)?;
            calculate_and_validate(body, header)
        }
        (Some(digest), None) | (None, Some(digest)) => calculate_and_validate(body, digest),
        (None, None) => Ok(format!(
            "sha256:{}",
            hex::encode(sha2::Sha256::digest(body))
        )),
    }
}

/// ダイジェストを鍵とした blob の保存（REQ-0010）。
///
/// 保存先は OCI Image Layout に沿った `<root>/blobs/<algorithm>/<hex>`
/// （README の保存レイアウトを参照）。上流ごとの分離は行わない。全上流で
/// 共有して重複排除するのが REQ-0021 の前提であるため。
pub struct BlobCache<S> {
    root: PathBuf,
    source: S,
    /// 同一ダイジェストへの並行な要求を順番にする予約表。無ければ、未保存の同じ blob へ
    /// 同時に来た要求がそれぞれ独立に上流へ問い合わせてしまう（内容が壊れはしないが、
    /// 帯域と要求回数制限を無駄に消費する）。保存する場合は、先頭の 1 件が取得して残りは
    /// 保存済みの内容を使う。保存せず中継する場合（REQ-0092）は内容が残らないので、
    /// 1 件ずつ順に取得し、後続は先の終了後に保存の有無と空きの判定をやり直す。ただし
    /// 中継の後ろで [`RELAY_WAIT_LIMIT`] を超えて待った要求は、独立に中継する。
    in_flight: Arc<InFlightMap>,
    /// 上流のエラーを、同じ取得を待つ要求へ分ける時間（0 なら分けない）。
    failure_ttl: Mutex<Duration>,
    /// 中継の後ろで待つ時間の上限（[`RELAY_WAIT_LIMIT`]。テストで差し替える）。
    relay_wait_limit: Duration,
    /// 上流から同時に取得する blob の数の枠（REQ-0091）。`None` は無制限。
    /// 枠は、上流から取得している間だけ使う（待っている間は使わない）。
    fetch_slots: Option<Arc<Semaphore>>,
    fetch_limit: Option<usize>,
    /// 保存先ファイルシステムの空き容量（REQ-0092）。テストで差し替える。
    free_space: FreeSpaceFn,
    commit_gate: Arc<CommitGate>,
    /// 取得中の保存が、これから書く見込みの量の合計（REQ-0092）。ファイルシステムの
    /// 空きには、まだ書かれていない分が反映されないため、判定で別に引く。
    reserved_bytes: Arc<AtomicU64>,
    /// 空きの判定（空きの読み取りから見込みの加算まで）と、見込みの減算を直列にする錠。
    /// 無いと、判定の途中で他の保存が書き終えて見込みを戻した時に、古い空きと
    /// 新しい見込みを組み合わせて、空きを多く見積もる。
    space_lock: Arc<std::sync::Mutex<()>>,
    /// 中継のみに切り替えた警告を最後に記録した時刻（頻発しても記録があふれないように）。
    last_relay_warning: Mutex<Option<std::time::Instant>>,
}

/// 内容を保存先の名前にする操作と、「保存されていない」という確認をもとに記録を
/// 書き換える操作を排他にする（REQ-0094）。同じ保存先の [`BlobCache`] は共有する。
/// 持つのは改名の間だけで、取得の間は持たない（REQ-0051）。持ったまま他の錠を
/// 待たないこと。
#[derive(Default)]
pub(crate) struct CommitGate {
    lock: Arc<tokio::sync::RwLock<()>>,
    /// 記録の書き換えが終わるのを待っている確定の数（テスト用）。
    waiting: std::sync::atomic::AtomicUsize,
}

impl CommitGate {
    fn of(root: &Path) -> Arc<Self> {
        static GATES: std::sync::Mutex<Vec<(PathBuf, std::sync::Weak<CommitGate>)>> =
            std::sync::Mutex::new(Vec::new());
        let mut gates = GATES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        gates.retain(|(_, gate)| gate.strong_count() > 0);
        if let Some(gate) = gates
            .iter()
            .find(|(path, _)| path == root)
            .and_then(|(_, gate)| gate.upgrade())
        {
            return gate;
        }
        let gate = Arc::new(Self::default());
        gates.push((root.to_path_buf(), Arc::downgrade(&gate)));
        gate
    }

    /// 内容を保存先の名前にする間、または一時的に外して戻す間、持つ。
    pub(crate) async fn commit(&self) -> tokio::sync::OwnedRwLockReadGuard<()> {
        if let Ok(guard) = Arc::clone(&self.lock).try_read_owned() {
            return guard;
        }
        self.waiting.fetch_add(1, Ordering::SeqCst);
        let guard = Arc::clone(&self.lock).read_owned().await;
        self.waiting.fetch_sub(1, Ordering::SeqCst);
        guard
    }

    /// 有無の確認から記録の書き換えまで持つ。
    pub(crate) async fn exclude_commits(&self) -> tokio::sync::OwnedRwLockWriteGuard<()> {
        Arc::clone(&self.lock).write_owned().await
    }

    /// 今すぐ確定を止められるか（テスト用）。
    #[cfg(test)]
    pub(crate) fn try_exclude_commits(&self) -> bool {
        self.lock.try_write().is_ok()
    }

    pub(crate) fn waiting_commits(&self) -> usize {
        self.waiting.load(Ordering::SeqCst)
    }
}

/// 保存先ファイルシステムの空き容量（バイト。特権の無い利用者が使える量）を返す関数。
pub type FreeSpaceFn = Arc<dyn Fn(&Path) -> std::io::Result<u64> + Send + Sync>;

/// 上流から同時に取得する blob の数の上限（REQ-0091。固定値）。
pub const MAX_CONCURRENT_BLOB_FETCHES: usize = 32;

/// 中継中の要求の後ろで、同じダイジェストの後続の要求が待つ時間の上限（REQ-0091。固定値）。
/// 遅くても受信を続けるクライアントは打ち切られない（REQ-0096）ため、これが無いと後続を
/// 実質無期限に待たせられる。
pub const RELAY_WAIT_LIMIT: Duration = Duration::from_secs(60);

/// 上流が長さを示さない blob を保存する時に、下限に加えて残す余裕の最小値（REQ-0092）。
const UNKNOWN_LENGTH_MARGIN_MINIMUM: u64 = 1024 * 1024 * 1024;

/// 中継のみへの切り替えの警告を、これより短い間隔では繰り返さない（REQ-0092）。
const RELAY_WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// `path` を含むファイルシステムの、特権の無い利用者が使える空き容量（バイト）。
///
/// `statvfs` は同期の呼び出しだが、メタデータを読むだけで短時間に終わる（保存を始める前に
/// 1 回だけ呼ぶ）ため、`spawn_blocking` には移さず、非同期の処理の中で直接呼ぶ。
pub fn filesystem_free_space(path: &Path) -> std::io::Result<u64> {
    let stat = rustix::fs::statvfs(path).map_err(std::io::Error::from)?;
    Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
}

/// [`BlobCache::get_or_relay`] の結果。
pub enum BlobSupply {
    /// 保存済み（または、いま保存した）内容のパス。
    Stored(PathBuf),
    /// 保存せずに中継する内容（REQ-0092）。
    Relayed(RelayedBlob),
}

/// 保存せずに上流から中継する blob。ストリームを最後まで読み終えた時にダイジェストが
/// 検証され、一致しなければ最後の要素が `Err` になる。呼び出し側は、その `Err` を
/// 受けて応答を異常終了させなければならない。ストリームを破棄すると上流からの
/// 取得も止まり、取得の枠と同じダイジェストの錠が空く。
///
/// このストリームは、最後のチャンクを保留しない。範囲指定（REQ-0035）で切り出す場合に
/// 上流の最後のチャンクを保留しても、範囲が手前に収まれば検証の前に送り切ってしまうため、
/// 保留は呼び出し側が、送り出す側（切り出しの後）で [`withhold_last_chunk`] によって行う。
///
/// 中継の間、取得の枠と同じダイジェストの錠（REQ-0091。同じ blob への後続の要求は、
/// この錠で最長 [`RELAY_WAIT_LIMIT`] 待たされる）は、このストリームが破棄される
/// （クライアントが受信を終える、または接続を閉じる）まで持ち続ける（待ちを打ち切って
/// 独立に中継する要求は、枠だけを持つ）。本文を読まない接続が枠を占める
/// 長さは、書き込みが止まった接続を打ち切る期限（REQ-0096）と、送信元ごとの接続数の
/// 上限（REQ-0097）で抑える（本文の送信には、この層の独自の期限は無い）。
pub struct RelayedBlob {
    pub content_length: Option<u64>,
    pub stream: futures_util::stream::BoxStream<'static, std::io::Result<bytes::Bytes>>,
}

/// 取得中の保存が確保した空き容量の見込み。書いた分だけ減らし、破棄時に残りを返す。
struct SpaceReservation {
    pool: Arc<AtomicU64>,
    /// 空きの判定と、見込みの増減を直列にする錠（[`BlobCache::space_lock`]）。
    lock: Arc<std::sync::Mutex<()>>,
    remaining: u64,
}

impl SpaceReservation {
    /// `written` バイトが、ファイルシステムへ書き込まれた（空きに反映された）ので、
    /// その分の見込みを戻す。呼び出し側は、書き込みの完了（flush の後）にだけ呼ぶ。
    /// 錠を取るのは、空きの判定が、空きの読み取りから見込みの加算までの間に、
    /// 書き込み済みの分の見込みが戻される（古い空きと新しい見込みが混ざる）のを防ぐため。
    fn consume(&mut self, written: u64) {
        let released = written.min(self.remaining);
        if released > 0 {
            let _serialized = self.lock.lock().unwrap();
            self.pool.fetch_sub(released, Ordering::SeqCst);
            self.remaining -= released;
        }
    }
}

impl Drop for SpaceReservation {
    fn drop(&mut self) {
        if self.remaining > 0 {
            let _serialized = self.lock.lock().unwrap();
            self.pool.fetch_sub(self.remaining, Ordering::SeqCst);
        }
    }
}

/// 最後の 1 チャンクを、ストリームの終わり（ダイジェストの検証）まで手元に置く。
///
/// ダイジェストの不一致は、全てのチャンクを読み終えた後の `Err` として届く。そのまま
/// 流すと、クライアントは `Content-Length` 分の本文を受け取ってから異常を知ることになり、
/// 応答が完結したように見える。最後のチャンクを検証の後まで送らなければ、不一致の時に
/// 本文が必ず足りないまま終わる（応答が成功として完結しない）。
///
/// 保留するのは、クライアントへ送り出す側の最後の 1 チャンクだけである（REQ-0051。
/// 溜めるのは 1 チャンクで、全体は載せない）。範囲指定の応答では、範囲で切り出した後の
/// ストリームにかける。上流のストリームにかけると、範囲が末尾より手前なら、検証の前に
/// 範囲の全体を送り切ってしまう。
pub(crate) fn withhold_last_chunk(
    stream: futures_util::stream::BoxStream<'static, std::io::Result<bytes::Bytes>>,
) -> futures_util::stream::BoxStream<'static, std::io::Result<bytes::Bytes>> {
    WithholdLast {
        source: stream,
        held: None,
        finished: false,
    }
    .boxed()
}

/// [`withhold_last_chunk`] の実体。上流のストリーム（`source`）は、最後のチャンクを
/// 送り終えた後も、この Stream が破棄されるまで持ち続ける。それが取得の枠と同じダイジェストの
/// 錠（REQ-0091。`RelayHold`）の持ち主で、最後のチャンクを送る前や、読み終えた時点で
/// 手放すと、本文を送り終える前に枠が空き、待たせている後続の要求が動き出してしまう。読み終えた後の `source` は、もう一度は読まない（検証がやり直される）。
struct WithholdLast {
    source: futures_util::stream::BoxStream<'static, std::io::Result<bytes::Bytes>>,
    held: Option<bytes::Bytes>,
    finished: bool,
}

impl futures_util::Stream for WithholdLast {
    type Item = std::io::Result<bytes::Bytes>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use std::task::Poll;
        let this = &mut *self;
        if this.finished {
            return Poll::Ready(None);
        }
        loop {
            match this.source.poll_next_unpin(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) if chunk.is_empty() => continue,
                Poll::Ready(Some(Ok(chunk))) => {
                    if let Some(previous) = this.held.replace(chunk) {
                        return Poll::Ready(Some(Ok(previous)));
                    }
                }
                Poll::Ready(Some(Err(err))) => {
                    this.finished = true;
                    this.held = None;
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(None) => {
                    this.finished = true;
                    return Poll::Ready(this.held.take().map(Ok));
                }
            }
        }
    }
}

/// このプロセスの [`TmpFileGuard`] が所有している一時ファイルの名前（連番を含むので
/// プロセス内で一意）。定期の掃除が、取得中のものを消さないために使う。
static ACTIVE_TMP_FILES: Mutex<BTreeSet<std::ffi::OsString>> = Mutex::new(BTreeSet::new());

/// `name` が、取得中の一時ファイルか（REQ-0074）。
pub(crate) fn is_active_temp_file(name: &std::ffi::OsStr) -> bool {
    ACTIVE_TMP_FILES.lock().unwrap().contains(name)
}

fn set_temp_file_active(path: &Path, active: bool) {
    if let Some(name) = path.file_name() {
        let mut files = ACTIVE_TMP_FILES.lock().unwrap();
        if active {
            files.insert(name.to_os_string());
        } else {
            files.remove(name);
        }
    }
}

/// 取得途中の一時ファイルの後始末。破棄された時（取得が失敗した時に加え、呼び出し側が
/// 接続を閉じて取得の Future ごと破棄された時も）に、一時ファイルを直ちに消す。
/// 定期の掃除（古い一時ファイルの削除）は、これを逃れたものだけが対象になる。
struct TmpFileGuard {
    state: Arc<std::sync::Mutex<TmpState>>,
}

/// 一時ファイルの作成と後始末の状態。作成を行う側（`spawn_blocking`）と
/// [`TmpFileGuard`] が共有する。
enum TmpState {
    /// 作成中（まだ作られていないか、作られた直後）。
    Creating,
    /// 作成して、このガードが所有している（破棄で消す）。
    Created(PathBuf),
    /// 作成中に呼び出し側が破棄された。作成する側が、作れたら自分で消す。
    Abandoned,
    /// blob へ確定した（消してはならない）。
    Disarmed,
}

impl TmpFileGuard {
    fn creating() -> Self {
        Self {
            state: Arc::new(std::sync::Mutex::new(TmpState::Creating)),
        }
    }

    fn path(&self) -> PathBuf {
        match &*self.state.lock().unwrap() {
            TmpState::Created(path) => path.clone(),
            _ => panic!("作成済みの一時ファイルのパス"),
        }
    }

    /// 一時ファイルが blob へ確定した（もう消してはならない）。
    fn disarm(&mut self) {
        let mut state = self.state.lock().unwrap();
        if let TmpState::Created(path) = std::mem::replace(&mut *state, TmpState::Disarmed) {
            set_temp_file_active(&path, false);
        }
    }
}

impl Drop for TmpFileGuard {
    /// 同期の `remove_file` を直接呼ぶ。`Drop` からは非同期の処理を待てず、unlink は
    /// 短時間で終わる。`spawn_blocking` に移すと、ランタイムの終了時や、破棄の直後に
    /// 一時ファイルの有無を確かめる処理（REQ-0074）に対して後始末が遅れるため、そのままにしている。
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap();
        match std::mem::replace(&mut *state, TmpState::Disarmed) {
            TmpState::Created(path) => {
                let _ = std::fs::remove_file(&path);
                set_temp_file_active(&path, false);
            }
            // 作成中。作成する側が、作れたら消す。
            TmpState::Creating => *state = TmpState::Abandoned,
            TmpState::Abandoned | TmpState::Disarmed => {}
        }
    }
}

impl<S> BlobCache<S> {
    pub fn new(root: impl Into<PathBuf>, source: S) -> Self {
        let root = root.into();
        Self {
            commit_gate: CommitGate::of(&root),
            root,
            source,
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            failure_ttl: Mutex::new(crate::error_cache::DEFAULT_UPSTREAM_ERROR_TTL),
            relay_wait_limit: RELAY_WAIT_LIMIT,
            fetch_slots: None,
            fetch_limit: None,
            free_space: Arc::new(filesystem_free_space),
            reserved_bytes: Arc::new(AtomicU64::new(0)),
            space_lock: Arc::new(std::sync::Mutex::new(())),
            last_relay_warning: Mutex::new(None),
        }
    }

    /// 上流から同時に取得する数を `limit` 件までにする（REQ-0091）。
    pub fn with_fetch_limit(mut self, limit: usize) -> Self {
        self.set_fetch_limit(limit);
        self
    }

    pub fn set_fetch_limit(&mut self, limit: usize) {
        self.fetch_slots = Some(Arc::new(Semaphore::new(limit)));
        self.fetch_limit = Some(limit);
    }

    pub fn fetch_limit(&self) -> Option<usize> {
        self.fetch_limit
    }

    /// 中継の後ろで待つ時間の上限を差し替える（テスト用。本番は [`RELAY_WAIT_LIMIT`]）。
    pub fn set_relay_wait_limit(&mut self, limit: Duration) {
        self.relay_wait_limit = limit;
    }

    pub fn relay_wait_limit(&self) -> Duration {
        self.relay_wait_limit
    }

    /// `digest` の錠を持っている、または待っている要求の数（テスト用）。要求が錠の待ち行列に
    /// 入ったことを、固定の待ち時間に頼らず確かめるため。
    #[doc(hidden)]
    pub fn in_flight_requests(&self, digest: &str) -> usize {
        self.in_flight
            .lock()
            .unwrap()
            .get(digest)
            .map_or(0, |entry| entry.waiters.load(Ordering::SeqCst))
    }

    /// 空き容量の取得方法を差し替える（テスト用）。
    pub(crate) fn free_bytes(&self) -> Option<u64> {
        (self.free_space)(&self.root).ok()
    }

    pub(crate) fn set_failure_ttl(&self, ttl: Duration) {
        *self.failure_ttl.lock().unwrap() = ttl;
    }

    pub(crate) fn failure_ttl(&self) -> Duration {
        *self.failure_ttl.lock().unwrap()
    }

    pub fn set_free_space(&mut self, free_space: FreeSpaceFn) {
        self.free_space = free_space;
    }

    /// 上流から取得する枠を 1 つ確保する。空きが無ければ空くまで待つ。待っている間に
    /// 呼び出し元の Future が破棄されても、枠は何も確保していないので減らない。
    async fn acquire_fetch_slot(&self) -> Option<OwnedSemaphorePermit> {
        let slots = self.fetch_slots.as_ref()?;
        // セマフォは閉じない。
        Some(
            Arc::clone(slots)
                .acquire_owned()
                .await
                .expect("取得の枠のセマフォは閉じない"),
        )
    }

    async fn exists(&self, path: &Path) -> Result<bool, BlobFetchError> {
        tokio::fs::try_exists(path)
            .await
            .map_err(BlobFetchError::Io)
    }

    /// ダイジェストごとの進行中ロックを予約する。返り値を drop すると
    /// （キャンセルされた場合を含め）必ず1回だけ解放される。
    fn acquire_in_flight(&self, digest: &str) -> InFlightReservation {
        let entry = {
            let mut map = self.in_flight.lock().unwrap();
            let entry = map.entry(digest.to_string()).or_default().clone();
            entry.waiters.fetch_add(1, Ordering::SeqCst);
            entry
        };
        InFlightReservation {
            map: Arc::clone(&self.in_flight),
            digest: digest.to_string(),
            entry,
        }
    }

    /// 同じダイジェストの錠を待つ。`None` は、待ちが上限を超え、かつ錠を持つ要求が中継中
    /// なので、待つのをやめる、という意味。保存する要求の後ろでは上限を超えても待ち続ける
    /// （保存が終われば内容を使えるので、独立に取得すると上流への取得が無駄に増える）。
    /// 上限を超えた後に中継が始まれば、その時点でやめる。
    ///
    /// `timeout` で錠の待ちを打ち切って取り直すと待ち順を失うため、同じ待ちを持ち続ける。
    /// この Future を破棄しても（クライアントの切断）、待ち行列から外れるだけで何も残らない。
    async fn lock_unless_relay_outlasts(
        &self,
        entry: &InFlightEntry,
    ) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        let mut relaying = entry.relaying.subscribe();
        let limit = self.relay_wait_limit;
        let give_up = async move {
            tokio::time::sleep(limit).await;
            // 送り手は `entry` が持つので、閉じることはない。
            let _ = relaying.wait_for(|relaying| *relaying).await;
        };
        tokio::select! {
            biased;
            guard = Arc::clone(&entry.lock).lock_owned() => Some(guard),
            () = give_up => None,
        }
    }

    pub(crate) fn commit_gate(&self) -> &CommitGate {
        &self.commit_gate
    }

    /// `manifest` モジュールが、既知のダイジェストから保存済みの内容を
    /// 読み戻すために使うため `pub(crate)`。
    pub(crate) fn blob_path(&self, digest: &str) -> Result<PathBuf, BlobFetchError> {
        let (algorithm, hex) = digest
            .split_once(':')
            .ok_or_else(|| BlobFetchError::InvalidDigest(digest.to_string()))?;
        let is_valid_algorithm = !algorithm.is_empty()
            && algorithm
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let is_valid_hex = !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
        if !is_valid_algorithm || !is_valid_hex {
            return Err(BlobFetchError::InvalidDigest(digest.to_string()));
        }
        Ok(self.root.join("blobs").join(algorithm).join(hex))
    }
}

impl<S> BlobCache<S>
where
    S: BlobSource,
{
    /// 保存済みならそのパスを返し（上流へは問い合わせない）、無ければ
    /// 上流から取得して保存してからパスを返す。
    ///
    /// 同じダイジェストへの並行な要求は、最初の1件だけが実際に取得を行い、
    /// 残りはその完了を待ってから保存済みの内容を返す。
    ///
    /// 注意: これは保存領域の空き容量の下限（REQ-0092）を判定しない。空きが下限を割って
    /// いても保存する。クライアントへ配信する経路では使わず、[`BlobCache::get_or_relay`]
    /// を使うこと（このメソッドは、部品の単体テストと、空きの判定が要らない内部の用途のため）。
    ///
    /// また、クライアントへ配信する経路で、同じインスタンスの [`BlobCache::get_or_relay`] と
    /// 併用してはならない。このメソッドは同じダイジェストの錠を期限なしで待つため、中継の
    /// 後ろに入ると、REQ-0091 の待ちの上限（[`RELAY_WAIT_LIMIT`]）が効かず、遅いクライアントが
    /// 受信を終えるまで待たされる。
    pub async fn get(
        &self,
        upstream: &Upstream,
        repository: &str,
        digest: &str,
    ) -> Result<PathBuf, BlobFetchError> {
        let path = self.blob_path(digest)?;
        if self.exists(&path).await? {
            return Ok(path);
        }

        let reservation = self.acquire_in_flight(digest);
        let guard = reservation.entry.lock.lock().await;

        // ロック待ちの間に別の呼び出しが取得を終えているかもしれないので
        // 再確認する。ここでヒットすれば上流へは一切問い合わせずに済む。
        let result = if self.exists(&path).await? {
            Ok(path)
        } else {
            reservation.entry.failed.check(upstream, repository)?;
            let fetched = self
                .fetch_and_store(upstream, repository, digest, &path)
                .await;
            reservation
                .entry
                .failed
                .keep(upstream, repository, self.failure_ttl(), fetched)
        };

        drop(guard);
        result
        // `reservation` はここで drop され、進行中ロックを解放する
        // （途中でキャンセルされた場合も同様）。
    }

    async fn fetch_and_store(
        &self,
        upstream: &Upstream,
        repository: &str,
        digest: &str,
        path: &Path,
    ) -> Result<PathBuf, BlobFetchError> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(BlobFetchError::Io)?;
        }

        // 上流から取得する枠。一時ファイルを作る前に待つ（待っている間は何も確保しない）。
        let _slot = self.acquire_fetch_slot().await;
        let (mut tmp, mut writer) = create_unique_tmp_file(path).await?;
        self.source
            .fetch_into(upstream, repository, digest, &mut writer)
            .await?;
        finalize_tmp_file(&mut tmp, writer, path, &self.commit_gate).await
    }
}

impl<S> BlobCache<S>
where
    S: BlobOpener,
{
    /// 保存済みならそのパスを返し、無ければ上流から取得して保存する（[`BlobCache::get`]
    /// と同じ）。ただし、保存領域のファイルシステムの空きが下限を割りそうな時は、
    /// 保存せず、上流から受け取る内容を中継する（REQ-0092）。
    ///
    /// `free_space_floor` は空き容量の下限（バイト）。判定は、保存を始める前に 1 回だけ行い、
    /// 取得の途中では切り替えない。中継の間は、同じダイジェストの後続の要求を、中継が
    /// 終わるまで待たせる（上流からの取得を 1 本に保つため。共有のバッファは持たない）。
    /// 待たされた要求は、終わった後に保存済みかの確認と空きの判定をやり直す。
    /// ただし、待ちが [`RELAY_WAIT_LIMIT`] を超えても中継が続いている時は、待つのをやめて
    /// 独立に中継する（REQ-0091）。この要求は錠を持たないので、保存はしない
    /// （錠を持つ要求の保存と競合するため）。
    pub async fn get_or_relay(
        &self,
        upstream: &Upstream,
        repository: &str,
        digest: &str,
        free_space_floor: u64,
    ) -> Result<BlobSupply, BlobFetchError> {
        let path = self.blob_path(digest)?;
        if self.exists(&path).await? {
            return Ok(BlobSupply::Stored(path));
        }

        let reservation = self.acquire_in_flight(digest);
        let Some(guard) = self.lock_unless_relay_outlasts(&reservation.entry).await else {
            drop(reservation);
            // 取得の枠は通常どおり待つ。待つ間に保存されていれば、それを使う。
            let slot = self.acquire_fetch_slot().await;
            if self.exists(&path).await? {
                return Ok(BlobSupply::Stored(path));
            }
            let opened = self.source.open(upstream, repository, digest).await?;
            return Ok(relayed_supply(opened.content_length, opened.stream, slot));
        };
        if self.exists(&path).await? {
            return Ok(BlobSupply::Stored(path));
        }
        reservation.entry.failed.check(upstream, repository)?;

        // 取得の枠。他のダイジェストの取得が 32 件を超えている間はここで待つ。
        let slot = self.acquire_fetch_slot().await;
        let opened = self.source.open(upstream, repository, digest).await;
        let OpenedBlob {
            content_length,
            mut stream,
        } = reservation
            .entry
            .failed
            .keep(upstream, repository, self.failure_ttl(), opened)?;

        let Some(mut space) = self.reserve_space(content_length, free_space_floor) else {
            // 中継。取得の枠と、同じダイジェストの錠・予約は、中継が終わる（クライアントが
            // 受信を終えるか、接続を閉じてストリームが破棄される）まで持つ（REQ-0091）。
            // 同じダイジェストの後続の要求は、その間この錠で待ち、手放された後に、
            // 保存済みかの確認と空きの判定を最初からやり直す。待つ側は何も確保しない
            // （バッファも枠も持たない）。待ちが上限を超えた要求は、独立に中継する（上を参照）。
            // 本文を読まない接続が枠を占める長さは、書き込み停止の期限（REQ-0096）と送信元ごとの
            // 接続数の上限（REQ-0097）で抑える。最後のチャンクの保留は、範囲の切り出しの後に
            // 呼び出し側が行う（`RelayedBlob` を参照）。
            let hold = RelayHold {
                _slot: slot,
                _relaying: RelayingMark::set(&reservation.entry),
                _lock: guard,
                _reservation: reservation,
            };
            return Ok(relayed_supply(content_length, stream, hold));
        };

        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(BlobFetchError::Io)?;
        }
        let (mut tmp, mut writer) = create_unique_tmp_file(&path).await?;
        {
            use tokio::io::AsyncWriteExt;
            // 緩衝（`BufWriter`）に入れただけの分は、まだファイルシステムの空きに反映されない。
            // 見込みは、flush で書き込みが終わってから戻す（先に戻すと、空きの判定が、
            // 書かれていない分を数え落とす）。
            //
            // 書き込みの途中で破棄された（クライアントの切断）時は、`space` の破棄で見込みを
            // すぐ戻すが、tokio のブロッキングの書き込みは 1 回分（高々 2 MiB）だけ後から
            // 完了しうる。その間は見込みがその分少ない。一時ファイルは破棄で削除され、書き込みが
            // 終わって閉じれば全て解放されるので、ずれは一瞬で、下限（最低 1 GiB）に比べて小さい。
            // これを埋めるには破棄の後まで書き込みを追う処理が要るため、受け入れる。
            let mut unflushed = 0u64;
            while let Some(chunk) = stream.next().await {
                // ダイジェストの不一致は最後の要素の `Err` として届く（REQ-0024）。
                let chunk = chunk.map_err(BlobFetchError::Io)?;
                writer.write_all(&chunk).await.map_err(BlobFetchError::Io)?;
                unflushed += chunk.len() as u64;
                if unflushed >= WRITE_BUFFER_SIZE as u64 {
                    writer.flush().await.map_err(BlobFetchError::Io)?;
                    space.consume(std::mem::take(&mut unflushed));
                }
            }
            writer.flush().await.map_err(BlobFetchError::Io)?;
            space.consume(unflushed);
        }
        drop(space);
        drop(slot);
        let stored = finalize_tmp_file(&mut tmp, writer, &path, &self.commit_gate).await?;
        drop(guard);
        Ok(BlobSupply::Stored(stored))
    }

    /// 保存を始めてよいかを判定し、よければ書く見込みの量を確保する。
    /// `None` は、空きが下限を割りそうなので保存せず中継する、という意味。
    ///
    /// 空き（利用者が使える量）から、取得中の他の保存がこれから書く見込みの量と、
    /// この blob の大きさを引いた残りが下限に満たなければ中継する。
    /// 空きを調べられない時は、従来どおり保存する。
    ///
    /// 上流が長さを示さない時は、大きさが分からないので、保守的に見る。取得の途中で
    /// 保存から中継へは切り替えられない（すでに書いた内容を捨てて取り直すことになる）ため、
    /// 保存を始める前に、下限に加えて `max(下限, 1 GiB)` の余裕（長さの分からない blob が
    /// 書く量の見込み）が残らなければ中継にする。余裕を見込んでも書く量は予約しない
    /// （長さが分からず、予約する値が無い）。
    fn reserve_space(&self, size: Option<u64>, floor: u64) -> Option<SpaceReservation> {
        let margin = if size.is_none() {
            floor.max(UNKNOWN_LENGTH_MARGIN_MINIMUM)
        } else {
            0
        };
        let size = size.unwrap_or(0);
        // 空きの読み取りから見込みの加算までを、見込みの減算（`SpaceReservation::consume` /
        // `drop`）と直列にする。間に他の保存が書き終えて見込みを戻すと、書く前の古い空きと
        // 戻った後の見込みを組み合わせて、空きを多く見積もってしまう。
        let serialized = self.space_lock.lock().unwrap();
        let free = match (self.free_space)(&self.root) {
            Ok(free) => free,
            Err(err) => {
                tracing::warn!(%err, "保存領域の空き容量を調べられないため、そのまま保存します");
                // 判定はできないが、長さが分かっていれば、書く見込みは足す。足さないと、
                // 空きを調べられるようになった後の判定が、この保存の書き込み中の分を数え落とす。
                self.reserved_bytes.fetch_add(size, Ordering::SeqCst);
                return Some(SpaceReservation {
                    pool: Arc::clone(&self.reserved_bytes),
                    lock: Arc::clone(&self.space_lock),
                    remaining: size,
                });
            }
        };
        let others = self.reserved_bytes.fetch_add(size, Ordering::SeqCst);
        let needed = floor
            .saturating_add(others)
            .saturating_add(size)
            .saturating_add(margin);
        if free < needed {
            self.reserved_bytes.fetch_sub(size, Ordering::SeqCst);
            drop(serialized);
            self.warn_relay_only(free, floor);
            return None;
        }
        Some(SpaceReservation {
            pool: Arc::clone(&self.reserved_bytes),
            lock: Arc::clone(&self.space_lock),
            remaining: size,
        })
    }

    fn warn_relay_only(&self, free: u64, floor: u64) {
        let mut last = self.last_relay_warning.lock().unwrap();
        let now = std::time::Instant::now();
        if last.is_none_or(|at| now.duration_since(at) >= RELAY_WARNING_INTERVAL) {
            *last = Some(now);
            tracing::warn!(
                free_bytes = free,
                floor_bytes = floor,
                "保存領域の空き容量が下限を割りそうなため、blob を保存せず中継だけ行います"
            );
        }
    }
}

impl<S> BlobCache<S> {
    /// 上流から別の経路（例: タグ参照でのマニフェスト取得）で内容を取得
    /// 済みの場合に、そのダイジェストを鍵として保存する。既に保存済みなら
    /// そのパスを返すだけで書き込みは行わない。
    ///
    /// `get` と異なり `source` を使わず、呼び出し側が既に持っている内容を
    /// そのまま書き込む。マニフェストのタグ参照はダイジェストを事前に
    /// 知り得ないため、`get`（ダイジェストが既知であることが前提）は使えない。
    ///
    /// 注意: クライアントへ配信する経路で、同じインスタンスの [`BlobCache::get_or_relay`] と
    /// 併用してはならない。[`BlobCache::get`] と同じく、同じダイジェストの錠を期限なしで待つため、
    /// 中継の後ろに入ると REQ-0091 の待ちの上限が効かない。
    pub async fn store(&self, digest: &str, content: &[u8]) -> Result<PathBuf, BlobFetchError> {
        let path = self.blob_path(digest)?;
        if self.exists(&path).await? {
            return Ok(path);
        }

        let reservation = self.acquire_in_flight(digest);
        let guard = reservation.entry.lock.lock().await;

        let result = if self.exists(&path).await? {
            Ok(path)
        } else {
            self.write_and_store(content, &path).await
        };

        drop(guard);
        result
    }

    /// 保存済みの内容があっても、`content` に置き換える（読めなくなった内容の
    /// 取り直しに使う。REQ-0099）。一時ファイルを改名して重ねるので、途中で失敗
    /// しても元の内容は残る。
    ///
    /// `permit` は、同じダイジェストの錠を取った後に待つ。`None` なら書かずに
    /// `false` を返し、値は書き終えるまで持つ。
    pub(crate) async fn replace<P>(
        &self,
        digest: &str,
        content: &[u8],
        permit: impl std::future::Future<Output = Option<P>>,
    ) -> Result<bool, BlobFetchError> {
        let path = self.blob_path(digest)?;
        let reservation = self.acquire_in_flight(digest);
        let _guard = reservation.entry.lock.lock().await;
        let Some(_permit) = permit.await else {
            return Ok(false);
        };
        self.write_and_store(content, &path).await?;
        Ok(true)
    }

    async fn write_and_store(
        &self,
        content: &[u8],
        path: &Path,
    ) -> Result<PathBuf, BlobFetchError> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(BlobFetchError::Io)?;
        }

        let (mut tmp, mut writer) = create_unique_tmp_file(path).await?;
        write_all_and_flush(&mut writer, content)
            .await
            .map_err(BlobFetchError::Io)?;
        finalize_tmp_file(&mut tmp, writer, path, &self.commit_gate).await
    }
}

/// `BufWriter` に書き込んだ内容を明示的に flush する。`finalize_tmp_file`
/// が呼ぶ `sync_all` は内側の `File` に対して直接行われ、`BufWriter` の
/// バッファを経由しないため、flush していない内容は永続化されない。
async fn write_all_and_flush(
    writer: &mut BufWriter<tokio::fs::File>,
    content: &[u8],
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    writer.write_all(content).await?;
    writer.flush().await
}

/// 一時ファイルへの書き込み完了後の後始末（`fetch_and_store` /
/// `write_and_store` で共通）。flush だけでは write の完了が保証される
/// だけで、電源断からの復旧を保証しない。rename の前に一時ファイルを
/// fsync し、rename 後は親ディレクトリも fsync してディレクトリエントリ
/// の更新自体を永続化する。
async fn finalize_tmp_file(
    tmp: &mut TmpFileGuard,
    writer: BufWriter<tokio::fs::File>,
    path: &Path,
    gate: &Arc<CommitGate>,
) -> Result<PathBuf, BlobFetchError> {
    writer
        .get_ref()
        .sync_all()
        .await
        .map_err(BlobFetchError::Io)?;
    drop(writer);
    let shared = gate.commit().await;
    let (from, to) = (tmp.path().to_path_buf(), path.to_path_buf());
    // 呼び出し元が破棄されても改名は走りきるので、排他は改名の側が持つ。
    tokio::task::spawn_blocking(move || {
        let _shared = shared;
        std::fs::rename(from, to)
    })
    .await
    .map_err(|err| BlobFetchError::Io(std::io::Error::other(err)))?
    .map_err(BlobFetchError::Io)?;
    // 確定した。以降は blob そのもので、一時ファイルとして消してはならない。
    tmp.disarm();
    if let Some(parent) = path.parent() {
        let dir = tokio::fs::File::open(parent)
            .await
            .map_err(BlobFetchError::Io)?;
        dir.sync_all().await.map_err(BlobFetchError::Io)?;
    }
    Ok(path.to_path_buf())
}

#[cfg(test)]
mod withhold_tests {
    use super::withhold_last_chunk;
    use futures_util::StreamExt;
    use std::sync::Arc;

    /// REQ-0091 / REQ-0092: 保留していた最後のチャンクを送る時にも、上流のストリーム
    /// （取得の枠の持ち主）は手放さない。送り終えて、ストリームが破棄された時に手放す。
    #[tokio::test]
    async fn withheld_stream_keeps_the_source_alive_until_it_is_dropped() {
        let owner = Arc::new(());
        let kept = Arc::clone(&owner);
        let source = futures_util::stream::iter([
            Ok(bytes::Bytes::from_static(b"first")),
            Ok(bytes::Bytes::from_static(b"last")),
        ])
        .map(move |item| {
            let _held = &kept;
            item
        })
        .boxed();
        let mut stream = withhold_last_chunk(source);

        assert_eq!(stream.next().await.unwrap().unwrap(), "first");
        assert_eq!(stream.next().await.unwrap().unwrap(), "last");
        assert_eq!(
            Arc::strong_count(&owner),
            2,
            "最後のチャンクを送る時に手放した"
        );
        assert!(stream.next().await.is_none());
        assert_eq!(Arc::strong_count(&owner), 2, "読み終えても、破棄までは持つ");
        drop(stream);
        assert_eq!(Arc::strong_count(&owner), 1);
    }
}

#[cfg(test)]
mod tmp_file_cancellation_tests {
    use super::{create_unique_tmp_file, create_unique_tmp_file_with};
    use std::time::Duration;

    fn tmp_files(dir: &std::path::Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp."))
            .collect()
    }

    /// REQ-0074: 一時ファイルを開いている最中に呼び出し側の Future が破棄されても、
    /// 開く処理（`spawn_blocking`）はそのまま完了する。その結果の一時ファイルは残らない。
    #[tokio::test]
    async fn temp_file_opened_after_the_caller_was_dropped_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("blob");
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (proceed_tx, proceed_rx) = std::sync::mpsc::channel::<()>();

        let creation = create_unique_tmp_file_with(&target, move || {
            let _ = entered_tx.send(());
            let _ = proceed_rx.recv_timeout(Duration::from_secs(10));
        });
        // 開く直前（ブロッキングの処理の中）で止まっている間に、呼び出し側を破棄する。
        let timed_out = tokio::time::timeout(Duration::from_millis(200), creation)
            .await
            .is_err();
        assert!(timed_out, "開く処理が止まっていない");
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("開く処理が始まっていない");
        proceed_tx.send(()).unwrap();

        // 開く処理が終わり、放棄を見て消すまで待つ。
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(tmp_files(dir.path()), Vec::<String>::new());
    }

    /// 作成に成功して受け取った後の破棄は、従来どおり一時ファイルを消す。確定したら消さない。
    #[tokio::test]
    async fn created_temp_file_is_removed_on_drop_unless_disarmed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("blob");
        let (guard, writer) = create_unique_tmp_file(&target).await.unwrap();
        assert_eq!(tmp_files(dir.path()).len(), 1);
        drop(writer);
        drop(guard);
        assert!(tmp_files(dir.path()).is_empty());

        let (mut guard, writer) = create_unique_tmp_file(&target).await.unwrap();
        drop(writer);
        guard.disarm();
        drop(guard);
        assert_eq!(tmp_files(dir.path()).len(), 1, "確定した後は消さない");
    }
}

#[cfg(test)]
mod access_claim_tests {
    use super::{access_claim_grants_pull, decode_base64url};

    /// `tests/cache.rs::fake_jwt_with_access` と同じ方針（新規の依存を
    /// 増やさず素朴に組み立てる）。単体テストはクレートをまたげないため
    /// ここに同じものを持つ。
    fn base64url_encode(bytes: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);
            if chunk.len() > 1 {
                out.push(ALPHABET[((n >> 6) & 0x3F) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(ALPHABET[(n & 0x3F) as usize] as char);
            }
        }
        out
    }

    fn fake_jwt(payload_json: &serde_json::Value) -> String {
        let header = base64url_encode(br#"{"alg":"none"}"#);
        let payload = base64url_encode(payload_json.to_string().as_bytes());
        format!("{header}.{payload}.sig")
    }

    /// セキュリティレビュー4回目の指摘: `access_claim_grants_pull` 自体には
    /// 単体テストが無く、`Some(false)` を `Some(true)` に変えたり
    /// `name` の一致を外したりする変異が統合テストをすり抜けていた
    /// （統合テストは HTTP の上流に認証情報を送れず別の理由で失敗する
    /// ため、この判定自体の正しさを検出できていなかった）。

    #[test]
    fn grants_pull_when_access_contains_matching_repository_and_pull() {
        let token = fake_jwt(&serde_json::json!({
            "access": [{"type": "repository", "name": "library/nginx", "actions": ["pull"]}]
        }));
        assert_eq!(
            access_claim_grants_pull(&token, "library/nginx"),
            Some(true)
        );
    }

    #[test]
    fn denies_when_access_is_empty() {
        let token = fake_jwt(&serde_json::json!({ "access": [] }));
        assert_eq!(
            access_claim_grants_pull(&token, "library/nginx"),
            Some(false)
        );
    }

    #[test]
    fn denies_when_repository_name_does_not_match() {
        let token = fake_jwt(&serde_json::json!({
            "access": [{"type": "repository", "name": "library/other", "actions": ["pull"]}]
        }));
        assert_eq!(
            access_claim_grants_pull(&token, "library/nginx"),
            Some(false)
        );
    }

    #[test]
    fn denies_when_actions_does_not_contain_pull() {
        let token = fake_jwt(&serde_json::json!({
            "access": [{"type": "repository", "name": "library/nginx", "actions": ["push"]}]
        }));
        assert_eq!(
            access_claim_grants_pull(&token, "library/nginx"),
            Some(false)
        );
    }

    /// セキュリティレビュー5回目の指摘: `actions` が空配列の場合（上流が
    /// スコープを「何も許可しない」まで縮退させた場合に実際に起こる
    /// 形）、`any` を誤って `all` にする変異が既存のテストをすり抜けて
    /// いた（空配列に対する `all` は空虚な真で `true` を返すため）。
    #[test]
    fn denies_when_actions_is_empty() {
        let token = fake_jwt(&serde_json::json!({
            "access": [{"type": "repository", "name": "library/nginx", "actions": []}]
        }));
        assert_eq!(
            access_claim_grants_pull(&token, "library/nginx"),
            Some(false)
        );
    }

    #[test]
    fn denies_when_type_is_not_repository() {
        let token = fake_jwt(&serde_json::json!({
            "access": [{"type": "registry", "name": "library/nginx", "actions": ["pull"]}]
        }));
        assert_eq!(
            access_claim_grants_pull(&token, "library/nginx"),
            Some(false)
        );
    }

    #[test]
    fn denies_when_actions_is_not_an_array() {
        let token = fake_jwt(&serde_json::json!({
            "access": [{"type": "repository", "name": "library/nginx", "actions": "pull"}]
        }));
        assert_eq!(
            access_claim_grants_pull(&token, "library/nginx"),
            Some(false)
        );
    }

    #[test]
    fn falls_back_when_token_has_two_parts() {
        assert_eq!(
            access_claim_grants_pull("header.payload", "library/nginx"),
            None
        );
    }

    #[test]
    fn falls_back_when_token_has_four_parts() {
        assert_eq!(access_claim_grants_pull("a.b.c.d", "library/nginx"), None);
    }

    #[test]
    fn falls_back_when_payload_has_standard_base64_padding() {
        // `=` は base64url の文字集合に含まれない（RFC 4648 §5）ため、
        // パディング付きの標準 base64 はこの関数では復号できない。
        assert_eq!(
            access_claim_grants_pull("header.cGF5bG9hZA==.sig", "library/nginx"),
            None
        );
    }

    #[test]
    fn falls_back_when_payload_uses_non_url_safe_base64_alphabet() {
        // `+` / `/` は base64url ではなく標準 base64 の文字集合。
        assert_eq!(
            access_claim_grants_pull("header.payload+with/slash.sig", "library/nginx"),
            None
        );
    }

    #[test]
    fn falls_back_when_payload_is_not_valid_json() {
        let payload = base64url_encode(b"not json");
        let token = format!("header.{payload}.sig");
        assert_eq!(access_claim_grants_pull(&token, "library/nginx"), None);
    }

    #[test]
    fn falls_back_when_access_claim_is_missing() {
        let token = fake_jwt(&serde_json::json!({ "iss": "auth.docker.io" }));
        assert_eq!(access_claim_grants_pull(&token, "library/nginx"), None);
    }

    #[test]
    fn decode_base64url_rejects_standard_base64_characters() {
        assert_eq!(decode_base64url("a+b"), None);
        assert_eq!(decode_base64url("a/b"), None);
        assert_eq!(decode_base64url("a=b"), None);
    }

    #[test]
    fn decode_base64url_roundtrips_with_encoder() {
        let encoded = base64url_encode(b"hello world");
        assert_eq!(decode_base64url(&encoded).unwrap(), b"hello world");
    }

    /// セキュリティレビュー5回目の指摘: `decode_base64url` の `-`/`_` の
    /// 値（62/63）を入れ替える変異は、`base64url_encode` と組み合わせた
    /// 往復テストだけでは検出できない（符号化・復号の双方を同じ変異で
    /// 通すと打ち消し合うため）。既知の固定値で確認する。
    #[test]
    fn decode_base64url_matches_known_fixed_vector() {
        // 標準 base64 の "YWJj" は "abc" に等しい（base64url でも同じ
        // 文字がすべて A-Za-z0-9 の範囲に収まるため同一）。
        assert_eq!(decode_base64url("YWJj").unwrap(), b"abc");
        // '-' (62) と '_' (63) を使う既知の固定値。
        assert_eq!(decode_base64url("-_").unwrap(), [0xFB]);
    }

    /// セキュリティレビュー5回目の指摘: 入力長が4の倍数（端数の無い完全な
    /// グループのみ）の場合に最後の1バイトを取りこぼす変異
    /// （`bits >= 8` を `bits > 8` にする等）は、`decode_base64url_roundtrips_with_encoder`
    /// が使う入力（3の倍数でないバイト列）では検出できない。
    #[test]
    fn decode_base64url_does_not_drop_trailing_byte_on_exact_groups() {
        let encoded = base64url_encode(b"abc"); // 3バイト = 4文字ちょうど
        assert_eq!(decode_base64url(&encoded).unwrap(), b"abc");
    }
}

/// 運用者の認証情報を使う経路のリダイレクト（REQ-0013 / REQ-0108）。認証情報は
/// HTTPS の上流にしか使わないため、テスト用の上流（HTTP）で通せるようにして、
/// サーバを通して確かめる。
#[cfg(test)]
mod credential_redirect_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use tower::ServiceExt;
    use wiremock::matchers::{header, header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::registry_auth::PLAINTEXT_CREDENTIALS_FOR_TEST;
    use crate::routing::{RoutingConfig, Upstream, UpstreamCredentials};
    use crate::server::{build_router_shared, AppState};

    const MANIFEST: &str = "/v2/library/app/manifests/latest";

    fn manifest() -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_raw(
            br#"{"schemaVersion":2}"#.to_vec(),
            "application/vnd.oci.image.manifest.v1+json",
        )
    }

    fn moved_to(location: &str) -> ResponseTemplate {
        ResponseTemplate::new(302).insert_header("Location", location)
    }

    async fn mount(server: &MockServer, verb: &str, at: &str, response: ResponseTemplate) {
        Mock::given(method(verb))
            .and(path(at))
            .respond_with(response)
            .mount(server)
            .await;
    }

    /// 認証情報つきのトークン要求には `operator`、無ければ `anon` を返す上流。
    /// `redirect` の問い合わせは 1 段移す。
    async fn upstream(redirect: &str) -> MockServer {
        let server = MockServer::start().await;
        let challenge = format!(r#"Bearer realm="{}/token""#, server.uri());
        mount(
            &server,
            "GET",
            "/v2/library/app/tags/list",
            ResponseTemplate::new(200),
        )
        .await;
        let check =
            ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str());
        if redirect == "auth-check" {
            mount(&server, "GET", "/v2/", moved_to("/moved/v2")).await;
            mount(&server, "GET", "/moved/v2", check).await;
        } else {
            mount(&server, "GET", "/v2/", check).await;
        }
        Mock::given(method("GET"))
            .and(path("/token"))
            .and(header_exists("authorization"))
            .respond_with(token("operator"))
            .mount(&server)
            .await;
        if redirect == "token" {
            mount(&server, "GET", "/token", moved_to("/moved/token")).await;
            mount(&server, "GET", "/moved/token", token("anon")).await;
        } else {
            mount(&server, "GET", "/token", token("anon")).await;
        }
        for verb in ["HEAD", "GET"] {
            let moved = redirect == "check" && verb == "HEAD";
            if redirect == "fetch" && verb == "GET" {
                // 認証情報のトークンだけが移される場所と、匿名の場所。
                Mock::given(method("GET"))
                    .and(path(MANIFEST))
                    .and(header("authorization", "Bearer operator"))
                    .respond_with(moved_to("/moved/private"))
                    .mount(&server)
                    .await;
                mount(&server, "GET", MANIFEST, moved_to("/moved/m")).await;
            } else if moved {
                mount(&server, verb, MANIFEST, moved_to("/moved/m")).await;
            } else {
                mount(&server, verb, MANIFEST, manifest()).await;
            }
            mount(&server, verb, "/moved/m", manifest()).await;
        }
        server
    }

    fn token(value: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": value }))
    }

    /// 認証情報を付けて取得した場所と、状態コードを返す。
    async fn fetched_with_credentials(server: &MockServer) -> (u16, Vec<String>) {
        fetched_from("docker.io", server).await
    }

    async fn fetched_from(id: &str, server: &MockServer) -> (u16, Vec<String>) {
        PLAINTEXT_CREDENTIALS_FOR_TEST.with(|flag| flag.set(true));
        let mut upstream = Upstream::new(id, server.uri());
        upstream.credentials = Some(UpstreamCredentials::new("user", "secret"));
        let dir = tempfile::tempdir().unwrap();
        let config = RoutingConfig {
            upstreams: vec![upstream],
            probe_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let state = AppState::new(config, dir.path()).with_tag_manifest_ttl(Duration::ZERO);
        let app = build_router_shared(Arc::new(state));
        let mut status = 0;
        // 2 回目は再検証（`HEAD`）。
        for _ in 0..2 {
            let request = axum::http::Request::builder()
                .uri(MANIFEST)
                .body(axum::body::Body::empty())
                .unwrap();
            status = app
                .clone()
                .oneshot(request)
                .await
                .unwrap()
                .status()
                .as_u16();
        }
        let used = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| {
                request
                    .headers
                    .get("authorization")
                    .is_some_and(|value| value == "Bearer operator")
            })
            .map(|request| format!("{} {}", request.method, request.url.path()))
            .collect();
        (status, used)
    }

    /// リダイレクトが無ければ、認証情報で取得する。
    #[tokio::test]
    async fn credentials_are_used_when_nothing_is_redirected() {
        let server = upstream("").await;
        let (status, used) = fetched_with_credentials(&server).await;
        assert_eq!(status, 200);
        assert!(used.contains(&format!("GET {MANIFEST}")), "{used:?}");
    }

    /// REQ-0013: 匿名の確認のどこかがリダイレクトを経たら、認証情報で取得しない。
    #[tokio::test]
    async fn credentials_are_not_used_after_a_redirected_check() {
        for redirect in ["check", "token", "auth-check"] {
            let server = upstream(redirect).await;
            let (status, used) = fetched_with_credentials(&server).await;
            assert_eq!(status, 200, "{redirect}");
            assert!(used.is_empty(), "{redirect}: {used:?}");
        }
    }

    /// REQ-0108: 追った先の本文が少しずつ届き続けても、上限で打ち切り、保存済みの
    /// 内容を stale で返す（REQ-0110）。
    #[tokio::test]
    async fn a_trickling_body_after_a_redirect_is_cut_off_and_answered_stale() {
        let base = crate::registry_auth::trickle::server().await;
        let source = super::OciBlobSource {
            redirect_budget: Duration::from_secs(2),
            ..super::OciBlobSource::new()
        };
        let dir = tempfile::tempdir().unwrap();
        let cache = crate::cache::ManifestCache::with_tag_ttl(dir.path(), source, Duration::ZERO);
        let upstream = Upstream::new("docker.io", base);
        let reference = crate::cache::ManifestReference::Tag("latest".to_string());
        let first = cache.get(&upstream, "library/app", &reference).await;
        assert!(!first.unwrap().stale);

        // 遅い実行環境でも落ちないよう、待つ上限は打ち切りより十分に長くする。
        let second = tokio::time::timeout(
            Duration::from_secs(20),
            cache.get(&upstream, "library/app", &reference),
        )
        .await
        .expect("打ち切られません");

        assert!(second.unwrap().stale);
    }

    /// REQ-0110 / REQ-0111: 認証情報を付けたトークンの取得の失敗も、ほかの失敗と同じに扱う。
    #[tokio::test]
    async fn credentialed_token_failures_are_answered_like_upstream_failures() {
        PLAINTEXT_CREDENTIALS_FOR_TEST.with(|flag| flag.set(true));
        let slow = ResponseTemplate::new(200).set_delay(Duration::from_secs(60));
        // (認証情報つきの要求への応答, 保存済みが無い時の応答, 保存済みがある時に stale か)
        let cases = [
            (slow, 502, true),
            (ResponseTemplate::new(429), 429, true),
            (ResponseTemplate::new(500), 500, false),
            (ResponseTemplate::new(503), 503, false),
            (ResponseTemplate::new(401), 403, false),
        ];
        for (answer, uncached, stale) in cases {
            for stored in [false, true] {
                let server = upstream("").await;
                mount(&server, "GET", "/v2/library/app/tags/list", token("tags")).await;
                let mut target = Upstream::new("docker.io", server.uri());
                target.credentials = Some(UpstreamCredentials::new("user", "secret"));
                let dir = tempfile::tempdir().unwrap();
                let config = RoutingConfig {
                    upstreams: vec![target],
                    probe_timeout: Duration::from_secs(2),
                    ..Default::default()
                };
                let timeouts = crate::registry_auth::UpstreamTimeouts {
                    connect: Duration::from_secs(2),
                    read: Duration::from_millis(500),
                };
                let state = AppState::try_new_with_timeouts(config, dir.path(), timeouts)
                    .unwrap()
                    .with_tag_manifest_ttl(Duration::ZERO)
                    .with_upstream_error_ttl(Duration::ZERO);
                let app = build_router_shared(Arc::new(state));
                let get = || async {
                    let request = axum::http::Request::builder()
                        .uri(MANIFEST)
                        .body(axum::body::Body::empty())
                        .unwrap();
                    app.clone().oneshot(request).await.unwrap()
                };
                if stored {
                    assert_eq!(get().await.status().as_u16(), 200);
                }
                Mock::given(method("GET"))
                    .and(path("/token"))
                    .and(header_exists("authorization"))
                    .respond_with(answer.clone())
                    .with_priority(1)
                    .mount(&server)
                    .await;

                let response = get().await;
                let expected = if stored && stale { 200 } else { uncached };
                assert_eq!(response.status().as_u16(), expected, "stored={stored}");
                assert_eq!(
                    response.headers().contains_key("warning"),
                    stored && stale,
                    "{expected} stored={stored}"
                );
            }
        }
    }

    /// 上流の応答を、直接の 200 から同じ宛先への転送に切り替える。
    async fn moved_upstream(at: &str, direct: bool) -> MockServer {
        let server = MockServer::start().await;
        mount(&server, "GET", "/v2/", ResponseTemplate::new(200)).await;
        for verb in ["HEAD", "GET"] {
            if direct {
                mount(&server, verb, at, manifest()).await;
            } else {
                mount(&server, verb, at, moved_to("/moved")).await;
                // 転送先は、時間の上限より後に答える。
                let late = manifest().set_delay(Duration::from_millis(500));
                mount(&server, verb, "/moved", late).await;
            }
        }
        server
    }

    /// REQ-0110: 転送を追う段の間で時間が尽きた取得は、応答が無いのと同じに扱う。
    #[tokio::test]
    async fn running_out_of_time_between_hops_is_treated_as_no_answer() {
        let source = super::OciBlobSource {
            redirect_budget: Duration::ZERO,
            ..super::OciBlobSource::new()
        };
        let dir = tempfile::tempdir().unwrap();
        let cache = crate::cache::ManifestCache::with_tag_ttl(dir.path(), source, Duration::ZERO);
        let server = moved_upstream(MANIFEST, true).await;
        let upstream = Upstream::new("docker.io", server.uri());
        let reference = crate::cache::ManifestReference::Tag("latest".to_string());
        cache
            .get(&upstream, "library/app", &reference)
            .await
            .unwrap();
        server.reset().await;
        mount(&server, "GET", "/v2/", ResponseTemplate::new(200)).await;
        for verb in ["HEAD", "GET"] {
            mount(&server, verb, MANIFEST, moved_to("/moved")).await;
            mount(&server, verb, "/moved", manifest()).await;
        }
        let second = cache.get(&upstream, "library/app", &reference).await;
        assert!(second.unwrap().stale);

        let digest = format!("sha256:{}", "0".repeat(64));
        let at = format!("/v2/library/app/blobs/{digest}");
        let server = moved_upstream(&at, false).await;
        let source = super::OciBlobSource {
            redirect_budget: Duration::ZERO,
            ..super::OciBlobSource::new()
        };
        let blobs = super::BlobCache::new(dir.path(), source);
        let err = blobs
            .get(
                &Upstream::new("docker.io", server.uri()),
                "library/app",
                &digest,
            )
            .await
            .unwrap_err();
        assert_eq!(
            crate::upstream_failure::UpstreamFailure::of(&err),
            crate::upstream_failure::UpstreamFailure::NoAnswer
        );
    }

    /// このテストバイナリの記録を 1 か所へ集める（スレッドごとの購読者は、並列に
    /// 動くテストと競合して取りこぼすことがある）。
    fn captured_log() -> &'static std::sync::Mutex<Vec<u8>> {
        struct Sink(&'static std::sync::Mutex<Vec<u8>>);
        impl std::io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        static LOG: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());
        static INSTALL: std::sync::Once = std::sync::Once::new();
        INSTALL.call_once(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_writer(|| Sink(&LOG))
                .with_ansi(false)
                .finish();
            tracing::subscriber::set_global_default(subscriber).unwrap();
        });
        &LOG
    }

    /// 匿名で読めることの確認が、段の間で時間切れになった場合は、拒否ではなく
    /// 「確かめられなかった」にする（REQ-0108）。
    #[tokio::test]
    async fn a_check_that_runs_out_of_time_is_not_a_refusal() {
        let server = upstream("check").await;
        let source = super::OciBlobSource {
            redirect_budget: Duration::ZERO,
            ..super::OciBlobSource::new()
        };

        let (outcome, _) = source
            .verify_anonymous_access(
                &Upstream::new("docker.io", server.uri()),
                "library/app",
                "manifests/latest",
                "anon",
                Some(&["application/vnd.oci.image.manifest.v1+json"]),
            )
            .await;

        assert!(matches!(
            outcome,
            super::AnonymousAccessOutcome::Unavailable(None)
        ));
    }

    /// 認証情報を使わないことは、上流ごとに 1 回だけ、秘密を含めずに知らせる。
    #[tokio::test]
    async fn unused_credentials_are_reported_once() {
        let log = captured_log();
        for redirect in ["check", "token", "auth-check"] {
            let server = upstream(redirect).await;
            let id = format!("once-{redirect}");
            fetched_from(&id, &server).await;

            let text = String::from_utf8(log.lock().unwrap().clone()).unwrap();
            let lines: Vec<&str> = text
                .lines()
                .filter(|line| line.contains(&id) && line.contains("認証情報を使いません"))
                .collect();
            assert_eq!(lines.len(), 1, "{redirect}: {lines:?}");
            for secret in ["secret", "operator", "anon", "?", "http://"] {
                assert!(!lines[0].contains(secret), "{}", lines[0]);
            }
        }
    }

    /// REQ-0013: 認証情報の取得がリダイレクトされたら追わず、匿名で取り直す。
    #[tokio::test]
    async fn a_redirected_fetch_with_credentials_is_repeated_anonymously() {
        let server = upstream("fetch").await;
        let (status, used) = fetched_with_credentials(&server).await;
        assert_eq!(status, 200);
        assert!(!used.is_empty());
        assert!(used.iter().all(|at| !at.contains("/moved/")), "{used:?}");
    }

    /// 認証情報のトークンがリダイレクトされた後の匿名の取り直しは、直接応答が
    /// 返る場合も、本文の読み取りまで上限で打ち切る（REQ-0108）。
    #[tokio::test]
    async fn the_anonymous_repeat_is_bounded_when_answered_directly() {
        let base = crate::registry_auth::trickle::server().await;
        let mut source = super::OciBlobSource::new();
        source.redirect_budget = Duration::from_secs(2);
        let resolved = super::ResolvedAuth {
            auth: oci_client::secrets::RegistryAuth::Bearer("operator".to_string()),
            anonymous: Some("anon".to_string()),
        };
        let request = source.probe_client.get(format!("{base}/private"));
        let (mut response, followed) = source.send_manifest(request, &resolved).await.unwrap();
        assert!(!followed && response.status().is_success());

        let read = tokio::time::timeout(Duration::from_secs(20), async {
            while response.chunk().await?.is_some() {}
            Ok::<_, reqwest::Error>(())
        })
        .await
        .expect("打ち切られません");

        assert!(read.unwrap_err().is_timeout());
    }
}

#[cfg(test)]
mod failure_slot_tests {
    use super::*;

    fn upstream() -> Upstream {
        Upstream::new("docker.io", "http://upstream.invalid")
    }

    fn fail(slot: &FailureSlot, repository: &str, status: u16, ttl: Duration) {
        let result: Result<(), _> = Err(BlobFetchError::UpstreamStatus {
            upstream: "docker.io".into(),
            status,
        });
        let _ = slot.keep(&upstream(), repository, ttl, result);
    }

    fn shared(slot: &FailureSlot, repository: &str) -> Option<u16> {
        match slot.check(&upstream(), repository) {
            Err(BlobFetchError::SharedUpstreamStatus { status, .. }) => Some(status),
            _ => None,
        }
    }

    const TTL: Duration = Duration::from_secs(10);

    /// REQ-0112: 期限を過ぎた失敗は分けない。TTL が 0 なら残さない。
    #[tokio::test(start_paused = true)]
    async fn a_failure_is_shared_only_until_it_expires() {
        let slot = FailureSlot::default();
        fail(&slot, "a", 503, Duration::ZERO);
        assert_eq!(shared(&slot, "a"), None);
        fail(&slot, "a", 503, TTL);
        tokio::time::advance(TTL - Duration::from_secs(1)).await;
        assert_eq!(shared(&slot, "a"), Some(503));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(shared(&slot, "a"), None);
    }

    /// REQ-0112: 別の対象の失敗で上書きしない。数には上限がある。
    #[tokio::test]
    async fn failures_are_kept_per_repository_up_to_a_limit() {
        let slot = FailureSlot::default();
        fail(&slot, "a", 503, TTL);
        fail(&slot, "b", 403, TTL);
        assert_eq!(shared(&slot, "a"), Some(503));
        assert_eq!(shared(&slot, "b"), Some(403));
        for n in 0..SHARED_FAILURES_MAX {
            fail(&slot, &n.to_string(), 500, TTL);
        }
        assert_eq!(shared(&slot, "a"), None);
        assert_eq!(slot.0.lock().unwrap().len(), SHARED_FAILURES_MAX);
    }

    /// REQ-0112: 成功した対象の失敗は消す。
    #[tokio::test]
    async fn a_success_clears_the_shared_failure() {
        let slot = FailureSlot::default();
        fail(&slot, "a", 503, TTL);
        fail(&slot, "b", 503, TTL);
        let _ = slot.keep(&upstream(), "a", TTL, Ok(()));
        assert_eq!(shared(&slot, "a"), None);
        assert_eq!(shared(&slot, "b"), Some(503));
    }
}
