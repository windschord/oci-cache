use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use oci_client::client::{Client, ClientConfig, ClientProtocol};
use oci_client::errors::OciDistributionError;
use oci_client::secrets::RegistryAuth;
use oci_client::{Reference, RegistryOperation};
use tokio::io::{AsyncWrite, BufWriter};

use crate::registry_auth::{self, BearerChallenge, UpstreamTimeouts};
use crate::routing::Upstream;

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
        source: reqwest::Error,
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
    },
    #[error("上流レジストリ '{upstream}' への認証に失敗しました")]
    Auth {
        upstream: String,
        #[source]
        source: OciDistributionError,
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
    },
}

/// `oci-client` の `pull_blob_stream` による実際の取得。
///
/// 上流ごとに `oci_client::Client` を保持する。`Client` はトークン
/// キャッシュを内部に持つため、上流ごとに使い回さないと匿名取得でも
/// 必要になる docker.io のトークン取得を毎回やり直すことになる。
pub struct OciBlobSource {
    clients: Mutex<HashMap<String, Client>>,
    /// 上流ごとに一度確認した認証方式（`AuthShape`）。`realm` の検証は
    /// 初回確認時に済んでいるため、以降は `GET /v2/` への再問い合わせを
    /// 省略できる。
    auth_shapes: Mutex<HashMap<String, AuthShape>>,
    /// REQ-0090: 上流との通信の期限。
    timeouts: Option<UpstreamTimeouts>,
    /// 認証方式の確認（`GET /v2/`）専用のクライアント。設定済みの
    /// `Upstream.base_url` へ問い合わせるとはいえ、応答がリダイレクトを
    /// 返す場合に無条件で追従すると、悪意ある（または乗っ取られた）上流の
    /// 設定1つで任意の宛先へリクエストさせられる（SSRF）ため、
    /// `token_client` と同様にリダイレクトを追わない。
    probe_client: reqwest::Client,
    /// トークン取得専用のクライアント（SSRF 対策）。詳細は
    /// `registry_auth::new_token_client` を参照。
    token_client: reqwest::Client,
}

/// `OciBlobSource::verify_anonymous_access` の確認用 `HEAD` 自体の期限
/// （ルーティングの `probe_timeout` とは別。下の `verify_anonymous_access`
/// 参照）。ルーティング確認の既定値（REQ-0057/0059）と同じ 5 秒を使う。
const ANONYMOUS_ACCESS_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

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
    /// 取得に使う `oci_client::Client` と、認証の確認・トークン取得の
    /// クライアントの全てに同じ期限を課す。
    pub fn with_timeouts(timeouts: UpstreamTimeouts) -> Self {
        Self::build(Some(timeouts))
    }

    fn build(timeouts: Option<UpstreamTimeouts>) -> Self {
        Self {
            clients: Mutex::new(HashMap::new()),
            auth_shapes: Mutex::new(HashMap::new()),
            timeouts,
            probe_client: registry_auth::new_token_client_with(timeouts),
            token_client: registry_auth::new_token_client_with(timeouts),
        }
    }

    /// `manifest` モジュールもマニフェストの取得で同じクライアント・認証
    /// キャッシュを再利用するため `pub(crate)`。
    pub(crate) fn client_and_registry(
        &self,
        upstream: &Upstream,
    ) -> Result<(Client, String), BlobFetchError> {
        let (registry, protocol) = parse_upstream_url(&upstream.base_url)?;
        let mut clients = self.clients.lock().unwrap();
        let client = match clients.get(&upstream.id) {
            Some(client) => client.clone(),
            None => {
                let client = Client::new(ClientConfig {
                    protocol,
                    connect_timeout: self.timeouts.map(|t| t.connect),
                    read_timeout: self.timeouts.map(|t| t.read),
                    ..Default::default()
                });
                clients.insert(upstream.id.clone(), client.clone());
                client
            }
        };
        Ok((client, registry))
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
        let response = self.probe_client.get(&url).send().await.map_err(|source| {
            BlobFetchError::AuthProbe {
                upstream: upstream.id.clone(),
                source,
            }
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
        self.auth_shapes
            .lock()
            .unwrap()
            .insert(upstream.id.clone(), shape.clone());
        Ok(shape)
    }

    /// 上流が要求する認証方式を確認する。
    ///
    /// `oci_client::Client::auth` は `WWW-Authenticate` の `realm` を検証
    /// せずに使う（`RegistryAuth::Anonymous` / `Basic` を渡した場合、
    /// challenge が示す `realm` へ無条件にトークンを取りに行く）ため、
    /// ここで `registry_auth::realm_is_trusted` による検証を済ませてから
    /// `RegistryAuth::Bearer` として渡す。これにより `oci_client` 内部が
    /// 未検証の `realm` へリクエストする経路（SSRF）を経由しない。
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
    ) -> Result<RegistryAuth, BlobFetchError> {
        match self.auth_shape(upstream).await? {
            AuthShape::Anonymous => Ok(RegistryAuth::Anonymous),
            AuthShape::Bearer { realm, service } => {
                // `scope` はリポジトリごとに異なるため、キャッシュ済みの
                // `realm` / `service` に対して呼び出しのたびに組み立てる
                // (oci_client 自身も challenge の scope は使わず、こう
                // 組み立てる)。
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

                let anonymous_token = registry_auth::fetch_bearer_token(
                    &self.token_client,
                    upstream,
                    &challenge,
                    None,
                )
                .await
                .ok_or_else(|| BlobFetchError::AuthenticationRequired {
                    upstream: upstream.id.clone(),
                    repository: repository.to_string(),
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
                let outcome = match access_claim_grants_pull(&anonymous_token, repository) {
                    Some(true) => AnonymousAccessOutcome::Allowed,
                    Some(false) => AnonymousAccessOutcome::Denied,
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
                // 応答は4通りに分ける（Opus によるセキュリティレビュー
                // 2回目の指摘）。401/403（または JWT の `access` が空）は
                // 明確な拒否として扱い（stale フォールバックもしない。
                // 既存の `is_authorization_denial` と同じ扱い）、404 は
                // 「この対象自体が存在しない」という確定情報として区別する
                // （恒久的な上流障害ではないため 502 ではなく 404 を返し、
                // またタグ参照の再検証ではこれを一般の `Err` と同じく
                // stale フォールバック対象とする — 既存の
                // `pull_manifest_raw` 自体が 404 を返す場合と同じ扱いに
                // 揃える）。それ以外（429・5xx・通信エラー等）は「確認
                // できなかった」だけであり、上流の一時的な不調にすぎない
                // 可能性があるため、こちらも stale フォールバック対象に
                // する（一時的な不調を非公開化と誤認してはならない）。
                match outcome {
                    AnonymousAccessOutcome::Allowed => {}
                    AnonymousAccessOutcome::Denied => {
                        return Err(BlobFetchError::AuthenticationRequired {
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
                    AnonymousAccessOutcome::Unavailable => {
                        return Err(BlobFetchError::AnonymousAccessUnavailable {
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
                let token = match upstream.credentials.as_ref() {
                    Some(credentials) => registry_auth::fetch_bearer_token(
                        &self.token_client,
                        upstream,
                        &challenge,
                        Some(credentials),
                    )
                    .await
                    .ok_or_else(|| BlobFetchError::UntrustedRealm {
                        upstream: upstream.id.clone(),
                        realm: challenge.realm.clone(),
                    })?,
                    None => anonymous_token,
                };
                Ok(RegistryAuth::Bearer(token))
            }
        }
    }

    /// タグ参照マニフェストの再検証用に、`HEAD` で `Docker-Content-Digest` だけを
    /// 取得する（REQ-0011 / US-004）。Docker Hub は manifests への `HEAD` を
    /// pull の回数制限に数えないため、`GET` の前にこれで済ませられれば回数制限を
    /// 消費しない。
    ///
    /// 成功してダイジェストが得られた時だけ `Some` を返す。拒否（401/403）・不存在・
    /// `HEAD` 非対応（405 等）・ヘッダ欠落・通信失敗はすべて `None` にして、
    /// 呼び出し側に `GET` で取り直させる。判断を `GET` の結果に一本化することで、
    /// 認可拒否や stale 応答の扱い（非公開化を stale で迂回させない）を既存の
    /// 取得処理から変えない。`auth` は `resolve_auth` が返したもの（匿名アクセスの
    /// 確認を通過済み）。
    pub(crate) async fn head_manifest_digest(
        &self,
        upstream: &Upstream,
        repository: &str,
        tag: &str,
        auth: &RegistryAuth,
        accept: &[&str],
    ) -> Option<String> {
        let url = format!("{}/v2/{repository}/manifests/{tag}", upstream.base_url);
        let mut request = self
            .probe_client
            .head(&url)
            .header(reqwest::header::ACCEPT, accept.join(","))
            .timeout(ANONYMOUS_ACCESS_PROBE_TIMEOUT);
        if let RegistryAuth::Bearer(token) = auth {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.ok()?;
        if !response.status().is_success() {
            return None;
        }
        let digest = response
            .headers()
            .get("docker-content-digest")?
            .to_str()
            .ok()?
            .trim();
        // 保存済みのダイジェストと文字列で比べるだけだが、不正な値は一致しても
        // 意味が無いので形式を確かめる（`sha256:` + 64 桁の16進のみ受け入れる）。
        let hex = digest.strip_prefix("sha256:")?;
        (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then(|| digest.to_string())
    }

    /// マニフェストを `GET` する（REQ-0087）。本文は読み進めながら大きさを数え、
    /// `max_bytes` を超えた時点で読むのをやめる（宣言された長さの確認だけでは、
    /// 長さを偽る応答や長さを持たない分割転送で主記憶を使い切られる）。
    ///
    /// 上流のエラー応答と受信内容のダイジェスト検証は、`oci-client` の
    /// `pull_manifest_raw` と同じ誤りの型（[`OciDistributionError`]）で返す。
    /// 認可の拒否・不存在・ダイジェストの不一致（REQ-0013 / REQ-0076）の判定が
    /// その型に基づくため。リダイレクトは追わない（`probe_client`。SSRF 対策）。
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn get_manifest_capped(
        &self,
        upstream: &Upstream,
        repository: &str,
        reference: &str,
        reference_digest: Option<&str>,
        auth: &RegistryAuth,
        accept: &[&str],
        max_bytes: u64,
    ) -> Result<(bytes::Bytes, String), BlobFetchError> {
        let url = format!(
            "{}/v2/{repository}/manifests/{reference}",
            upstream.base_url
        );
        let pull_err = |source: OciDistributionError| BlobFetchError::Pull {
            upstream: upstream.id.clone(),
            source,
        };
        let mut request = self
            .probe_client
            .get(&url)
            .header(reqwest::header::ACCEPT, accept.join(","));
        if let RegistryAuth::Bearer(token) = auth {
            request = request.bearer_auth(token);
        }
        let mut response = request
            .send()
            .await
            .map_err(|err| pull_err(OciDistributionError::RequestError(err)))?;
        let status = response.status();
        let digest_header = response
            .headers()
            .get("docker-content-digest")
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
            .map(str::to_string);

        if status != reqwest::StatusCode::OK {
            // エラー応答の本文は診断のためだけに読む。大きさは別に絞る。
            let body = read_capped_body(&mut response, ERROR_BODY_LIMIT)
                .await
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
    /// （307）を返し `HEAD` は直接 200 を返すため（実機で確認。
    /// `probe_client` はリダイレクトを追わない SSRF 対策を持つので、
    /// `GET` だと誤って失敗扱いになる）。distribution spec 上
    /// `HEAD`/`GET` は同じ `pull` 権限で判定される。
    ///
    /// 302/303/307（ストレージ層への一時的なリダイレクト）は、blob の
    /// 取得（`accept: None`）に限り「許可」として扱う（実際には追わない。
    /// Opus によるセキュリティレビュー2回目の指摘: `is_success` だけで
    /// 判定すると、リダイレクトを返す上流の公開対象まで誤って拒否して
    /// しまう）。301/308（恒久的なリダイレクト）はスキームやパスの正規化
    /// 等、認可と無関係な理由でも起こりうるため対象に含めない。また、
    /// 対応する3上流はいずれもマニフェストをリダイレクトしないため、
    /// マニフェストの確認（`accept: Some`）では 3xx を一律「拒否」とする
    /// （前段のプロキシ等が未認証の要求をログインページへ 302 する場合、
    /// それを「許可」と誤認すると認証情報での取得・キャッシュへ進んで
    /// しまう。Opus によるセキュリティレビュー3回目の指摘）。
    async fn verify_anonymous_access(
        &self,
        upstream: &Upstream,
        repository: &str,
        object_path: &str,
        anonymous_token: &str,
        accept: Option<&[&str]>,
    ) -> AnonymousAccessOutcome {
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
            // 既存の `Unavailable` 経路（stale フォールバックを妨げない）
            // にそのまま乗る。
            .timeout(ANONYMOUS_ACCESS_PROBE_TIMEOUT);
        if let Some(media_types) = accept {
            request = request.header(reqwest::header::ACCEPT, media_types.join(","));
        }
        let Ok(response) = request.send().await else {
            return AnonymousAccessOutcome::Unavailable;
        };
        let status = response.status();
        let is_trusted_redirect = accept.is_none()
            && matches!(
                status,
                reqwest::StatusCode::FOUND
                    | reqwest::StatusCode::SEE_OTHER
                    | reqwest::StatusCode::TEMPORARY_REDIRECT
            );
        if status.is_success() || is_trusted_redirect {
            AnonymousAccessOutcome::Allowed
        } else if status.is_redirection() {
            AnonymousAccessOutcome::Denied
        } else if status == reqwest::StatusCode::NOT_FOUND {
            AnonymousAccessOutcome::NotFound
        } else if status == reqwest::StatusCode::UNAUTHORIZED
            || status == reqwest::StatusCode::FORBIDDEN
        {
            AnonymousAccessOutcome::Denied
        } else {
            // 429・5xx・その他の予期しない応答。上流の一時的な不調の
            // 可能性があり、非公開化（Denied）と区別する
            // （セキュリティレビュー2回目の指摘）。
            AnonymousAccessOutcome::Unavailable
        }
    }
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
/// `realm_is_trusted` はスキームの一致しか見ないため、上流が `http://` の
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

/// `OciBlobSource::verify_anonymous_access` の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnonymousAccessOutcome {
    /// 匿名で実際に到達できた（2xx、またはストレージ層へのリダイレクトを
    /// 示す 3xx）。
    Allowed,
    /// 明確に拒否された（401/403）。非公開化と判断し、stale フォール
    /// バックもしない。
    Denied,
    /// 対象そのものが存在しない（404）。恒久的な上流障害ではないため
    /// `AuthenticationRequired`（502 扱い）とは区別する。
    NotFound,
    /// 確認できなかった（429・5xx・通信エラー等）。上流の一時的な不調の
    /// 可能性があるため、非公開化（Denied）と区別し stale フォール
    /// バックを妨げない。
    Unavailable,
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

        let object_path = format!("blobs/{digest}");
        let auth = self
            .resolve_auth(upstream, repository, &object_path, None)
            .await?;
        let (client, registry) = self.client_and_registry(upstream)?;
        let reference =
            Reference::with_digest(registry, repository.to_string(), digest.to_string());

        // `oci_client::Client::auth` は `RegistryAuth::Anonymous` を渡しても
        // 内部でもう一度 `GET /v2/` を行う（`Bearer` だけが即座に返る）。
        // 匿名だと判明している上流ではこの呼び出し自体を省略する。トークン
        // を要求されない上流では `auth_store` に何も登録されないため、
        // 実際の blob 取得も無認証のまま正しく進む。
        if !matches!(auth, RegistryAuth::Anonymous) {
            client
                .auth(&reference, &auth, RegistryOperation::Pull)
                .await
                .map_err(|source| BlobFetchError::Auth {
                    upstream: upstream.id.clone(),
                    source,
                })?;
        }

        let mut sized_stream =
            client
                .pull_blob_stream(&reference, digest)
                .await
                .map_err(|source| BlobFetchError::Pull {
                    upstream: upstream.id.clone(),
                    source,
                })?;

        while let Some(chunk) = sized_stream.stream.next().await {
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

/// `base_url`（例: `https://registry-1.docker.io`）を `oci-client` が扱う
/// レジストリホストとプロトコルに分ける。
fn parse_upstream_url(base_url: &str) -> Result<(String, ClientProtocol), BlobFetchError> {
    if let Some(host) = base_url.strip_prefix("https://") {
        Ok((
            host.trim_end_matches('/').to_string(),
            ClientProtocol::Https,
        ))
    } else if let Some(host) = base_url.strip_prefix("http://") {
        Ok((host.trim_end_matches('/').to_string(), ClientProtocol::Http))
    } else {
        Err(BlobFetchError::InvalidUpstreamUrl(base_url.to_string()))
    }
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
async fn create_unique_tmp_file(
    path: &Path,
) -> Result<(PathBuf, BufWriter<tokio::fs::File>), BlobFetchError> {
    loop {
        let n = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let candidate = path.with_extension(format!("tmp.{}.{n}", std::process::id()));
        match tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
            .await
        {
            Ok(file) => return Ok((candidate, BufWriter::with_capacity(WRITE_BUFFER_SIZE, file))),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(BlobFetchError::Io(err)),
        }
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
    lock: tokio::sync::Mutex<()>,
    waiters: AtomicUsize,
}

/// `acquire_in_flight` が返す予約。`Drop` で必ず1回だけ解放する。
///
/// 呼び出し元が `entry.lock` を待っている間、または取得処理中に
/// キャンセルされる（呼び出し元の Future が途中で破棄される）と、以降の
/// コードは実行されない。解放を関数内の明示的な呼び出しに頼ると、その
/// パスを踏めないまま `waiters` が戻らず、そのダイジェストのエントリが
/// 永遠に片付かなくなる（`in_flight` に残り続ける）。`Drop` はキャンセル
/// されても必ず走るため、ここに解放処理を置く。
struct InFlightReservation<'a, S> {
    cache: &'a BlobCache<S>,
    digest: String,
    entry: Arc<InFlightEntry>,
}

impl<S> Drop for InFlightReservation<'_, S> {
    fn drop(&mut self) {
        self.cache
            .release_in_flight(&self.digest, Arc::clone(&self.entry));
    }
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

/// 200 以外の応答を、`oci-client`（`validate_registry_response`）と同じ種類の
/// 誤りへ写す。呼び出し側の分類（認可の拒否・不存在）がその型に依るため。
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

/// 受信したマニフェスト本文のダイジェストを検証して返す（`oci-client` の
/// `validate_digest` と同じ規則）。上流が付けた `Docker-Content-Digest` と要求の
/// ダイジェストの双方があれば両方と照合し、どちらも無ければ sha256 を計算する。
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
            "sha384" => hex::encode(sha2::Sha384::digest(body)),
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
    /// 同一ダイジェストへの並行な要求を1回の取得にまとめるための予約表。
    /// 無ければ、未保存の同じ blob へ同時に来た要求がそれぞれ独立に上流へ
    /// 問い合わせてしまう（内容が壊れはしないが、帯域と要求回数制限を
    /// 無駄に消費する）。
    in_flight: Mutex<HashMap<String, Arc<InFlightEntry>>>,
}

impl<S> BlobCache<S> {
    pub fn new(root: impl Into<PathBuf>, source: S) -> Self {
        Self {
            root: root.into(),
            source,
            in_flight: Mutex::new(HashMap::new()),
        }
    }

    async fn exists(&self, path: &Path) -> Result<bool, BlobFetchError> {
        tokio::fs::try_exists(path)
            .await
            .map_err(BlobFetchError::Io)
    }

    /// ダイジェストごとの進行中ロックを予約する。返り値を drop すると
    /// （キャンセルされた場合を含め）必ず1回だけ解放される。
    fn acquire_in_flight(&self, digest: &str) -> InFlightReservation<'_, S> {
        let entry = {
            let mut map = self.in_flight.lock().unwrap();
            let entry = map.entry(digest.to_string()).or_default().clone();
            entry.waiters.fetch_add(1, Ordering::SeqCst);
            entry
        };
        InFlightReservation {
            cache: self,
            digest: digest.to_string(),
            entry,
        }
    }

    fn release_in_flight(&self, digest: &str, entry: Arc<InFlightEntry>) {
        let mut map = self.in_flight.lock().unwrap();
        if entry.waiters.fetch_sub(1, Ordering::SeqCst) == 1 {
            // 自分が最後の待機者だった場合のみ削除する。削除する前に
            // map の中身が自分の掴んでいたエントリと同じかを確かめるのは、
            // このチェックの直前に別の呼び出しが数え終えて新しいエントリを
            // 作り直していた場合、それを消してしまわないようにするため。
            if let Some(current) = map.get(digest) {
                if Arc::ptr_eq(current, &entry) {
                    map.remove(digest);
                }
            }
        }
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
            self.fetch_and_store(upstream, repository, digest, &path)
                .await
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

        let (tmp_path, mut writer) = create_unique_tmp_file(path).await?;
        if let Err(err) = self
            .source
            .fetch_into(upstream, repository, digest, &mut writer)
            .await
        {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(err);
        }
        finalize_tmp_file(tmp_path, writer, path).await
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

        let (tmp_path, mut writer) = create_unique_tmp_file(path).await?;
        if let Err(err) = write_all_and_flush(&mut writer, content).await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(BlobFetchError::Io(err));
        }
        finalize_tmp_file(tmp_path, writer, path).await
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
    tmp_path: PathBuf,
    writer: BufWriter<tokio::fs::File>,
    path: &Path,
) -> Result<PathBuf, BlobFetchError> {
    writer
        .get_ref()
        .sync_all()
        .await
        .map_err(BlobFetchError::Io)?;
    drop(writer);
    tokio::fs::rename(&tmp_path, path)
        .await
        .map_err(BlobFetchError::Io)?;
    if let Some(parent) = path.parent() {
        let dir = tokio::fs::File::open(parent)
            .await
            .map_err(BlobFetchError::Io)?;
        dir.sync_all().await.map_err(BlobFetchError::Io)?;
    }
    Ok(path.to_path_buf())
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
