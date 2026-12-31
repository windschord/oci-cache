use std::future::Future;

use crate::registry_auth::{self, BearerChallenge};
use crate::upstream_failure::UpstreamFailure;

use super::config::Upstream;

/// 上流レジストリへの存在確認の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    Found,
    NotFound,
    /// 接続の失敗・待ち時間の超過などで、応答を得られなかった。保存済みの内容を
    /// stale として返してよい（REQ-0110）。
    NoAnswer,
    /// 上流レジストリかトークン発行元がエラー（404 は `NotFound`。発行元の 404 は
    /// ここ）を返した。
    Error(u16),
    /// 応答はあったが使えない（追わないリダイレクト、信頼できないトークン発行元など）。
    Unusable,
}

impl From<UpstreamFailure> for ProbeOutcome {
    fn from(failure: UpstreamFailure) -> Self {
        match failure {
            UpstreamFailure::NoAnswer => Self::NoAnswer,
            UpstreamFailure::Status(status) => Self::Error(status),
            UpstreamFailure::Unusable => Self::Unusable,
        }
    }
}

/// リポジトリ参照が上流レジストリに存在するかを確認する。
///
/// 待ち時間の管理（REQ-0057 / REQ-0059）は呼び出し側（`Router`）が担うため、
/// 実装はここで独自のタイムアウトを設ける必要はない。
pub trait UpstreamProbe: Send + Sync {
    fn probe(
        &self,
        upstream: &Upstream,
        repository: &str,
    ) -> impl Future<Output = ProbeOutcome> + Send;
}

/// `GET /v2/<repository>/tags/list` を用いた実際の HTTP による存在確認。
///
/// タグの列挙で確認するのは、リポジトリ参照（タグを含まない）の存在確認に
/// 必要な情報がこれで足りるため。
#[derive(Debug, Clone)]
pub struct HttpUpstreamProbe {
    client: reqwest::Client,
    /// トークン取得専用のクライアント（SSRF 対策）。詳細は
    /// `registry_auth::new_token_client` を参照。
    token_client: reqwest::Client,
}

impl HttpUpstreamProbe {
    pub fn new(client: reqwest::Client) -> Self {
        Self::with_client(client, Some(registry_auth::UpstreamTimeouts::default()))
    }

    /// REQ-0090: 上流との通信の期限（接続・読み取り）を課した確認用クライアントで作る。
    /// 存在確認全体の待ち時間（REQ-0057 / REQ-0059 の `probe_timeout`）は
    /// 呼び出し側が別に課すため、ここの期限はそれより長い通信の停滞を防ぐ備え。
    pub fn with_timeouts(timeouts: registry_auth::UpstreamTimeouts) -> Self {
        // リダイレクトは同じ宛先の間だけ追う（REQ-0108）。追わなかった 3xx は
        // `Unusable` になる。
        let client = registry_auth::new_token_client_with(Some(timeouts));
        Self::with_client(client, Some(timeouts))
    }

    fn with_client(
        client: reqwest::Client,
        timeouts: Option<registry_auth::UpstreamTimeouts>,
    ) -> Self {
        Self {
            client,
            token_client: registry_auth::new_token_client_with(timeouts),
        }
    }

    /// 401 に Bearer challenge が付いていれば、トークンを取得して1回だけ
    /// 再試行する。docker.io は匿名 pull でもこの手順を要求するため、これが
    /// 無いと既定の最優先上流（docker.io）が実質的に機能しない。
    async fn probe_with_bearer_retry(
        &self,
        upstream: &Upstream,
        url: &str,
        challenge: &BearerChallenge,
    ) -> ProbeOutcome {
        // 存在確認は認証情報を使わない（配信・保存の可否判定は
        // `cache::blob::OciBlobSource::resolve_auth` が別に行う）。
        let token = match registry_auth::request_bearer_token(
            &self.token_client,
            upstream,
            challenge,
            None,
            registry_auth::REDIRECT_BUDGET,
        )
        .await
        {
            Ok((token, _)) => token,
            Err(failure) => return failure.into(),
        };
        match registry_auth::send_following(self.client.get(url).bearer_auth(token)).await {
            Ok((response, followed)) => outcome_from_response(&response, followed),
            Err(_) => ProbeOutcome::NoAnswer,
        }
    }
}

impl UpstreamProbe for HttpUpstreamProbe {
    async fn probe(&self, upstream: &Upstream, repository: &str) -> ProbeOutcome {
        let url = format!("{}/v2/{repository}/tags/list", upstream.base_url);
        let (response, followed) = match registry_auth::send_following(self.client.get(&url)).await
        {
            Ok(answer) => answer,
            Err(_) => return ProbeOutcome::NoAnswer,
        };

        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            let challenge = response
                .headers()
                .get(reqwest::header::WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok())
                .and_then(registry_auth::parse_bearer_challenge);
            return match challenge {
                Some(challenge) => {
                    self.probe_with_bearer_retry(upstream, &url, &challenge)
                        .await
                }
                // 認証の方式を示さない 401
                None => ProbeOutcome::Error(401),
            };
        }

        outcome_from_response(&response, followed)
    }
}

/// リダイレクトを追った先の 2xx は、JSON の応答だけをタグの一覧と見なす（同じ
/// ホストのログイン画面などを「ある」と扱わない）。
fn outcome_from_response(response: &reqwest::Response, followed: bool) -> ProbeOutcome {
    let is_json = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("json"));
    if followed && response.status().is_success() && !is_json {
        return ProbeOutcome::Unusable;
    }
    outcome_from_status(response.status())
}

fn outcome_from_status(status: reqwest::StatusCode) -> ProbeOutcome {
    match status {
        reqwest::StatusCode::OK => ProbeOutcome::Found,
        reqwest::StatusCode::NOT_FOUND => ProbeOutcome::NotFound,
        status => UpstreamFailure::from_status(status.as_u16()).into(),
    }
}
