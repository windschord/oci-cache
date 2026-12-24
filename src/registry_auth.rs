//! 上流レジストリとの Bearer トークン認証に共通する処理。
//!
//! `WWW-Authenticate` の `realm` を無条件に信頼すると、設定した上流が
//! （あるいはそれを騙る中間者が）任意のホストへこのサーバーにリクエスト
//! させられる（SSRF）。`routing::probe`（存在確認）と `cache::blob`
//! （blob 本体の取得）の双方がこの検証を必要とするため、ここに集約する。

use reqwest::Url;
use serde::Deserialize;

use crate::routing::{Upstream, UpstreamCredentials};

pub struct BearerChallenge {
    pub realm: String,
    pub service: Option<String>,
    pub scope: Option<String>,
}

/// `WWW-Authenticate: Bearer realm="...",service="...",scope="..."` を解析する。
pub fn parse_bearer_challenge(header_value: &str) -> Option<BearerChallenge> {
    let rest = header_value.strip_prefix("Bearer ")?;
    let mut realm = None;
    let mut service = None;
    let mut scope = None;
    for part in rest.split(',') {
        let (key, value) = part.split_once('=')?;
        let value = value.trim().trim_matches('"');
        match key.trim() {
            "realm" => realm = Some(value.to_string()),
            "service" => service = Some(value.to_string()),
            "scope" => scope = Some(value.to_string()),
            _ => {}
        }
    }
    Some(BearerChallenge {
        realm: realm?,
        service,
        scope,
    })
}

/// `realm` が、この上流について信頼してよいトークン発行元かを判定する。
///
/// スキームは `base_url` と一致させる。`upstream.token_host` が明示されて
/// いればそのホストと一致するかだけを見る（ポートは問わない。運用者が
/// 明示的に指定した発行元なので、標準ポートを使う前提で足りる）。
/// 明示が無ければ `base_url` と同一のホスト・ポートに限定する。ポートまで
/// 見ないと、例えば同一ホスト上の別ポートで動く別サービスへ誘導される
/// 攻撃を防げない。上流が返す `realm` を無条件に信頼すると、悪意ある
/// （または乗っ取られた）上流の設定1つでこのサーバーに任意の宛先へ
/// リクエストさせられてしまう（SSRF）。
pub fn realm_is_trusted(upstream: &Upstream, realm: &str) -> bool {
    let Ok(base) = Url::parse(&upstream.base_url) else {
        return false;
    };
    let Ok(realm_url) = Url::parse(realm) else {
        return false;
    };
    if realm_url.scheme() != base.scheme() {
        return false;
    }
    match &upstream.token_host {
        Some(token_host) => realm_url.host_str() == Some(token_host.as_str()),
        None => {
            realm_url.host_str().is_some()
                && realm_url.host_str() == base.host_str()
                && realm_url.port_or_known_default() == base.port_or_known_default()
        }
    }
}

/// `upstream.base_url` と `realm` の双方が `https` かを確認する。
fn uses_https(upstream: &Upstream, realm: &str) -> bool {
    let Ok(base) = Url::parse(&upstream.base_url) else {
        return false;
    };
    let Ok(realm_url) = Url::parse(realm) else {
        return false;
    };
    base.scheme() == "https" && realm_url.scheme() == "https"
}

/// トークン発行元の応答として読む量の上限（トークンは通常 数 KiB）。
const TOKEN_RESPONSE_LIMIT: u64 = 1024 * 1024;

// トークンを含むので `Debug` は実装しない。
#[derive(Deserialize)]
struct TokenResponse {
    token: Option<String>,
    access_token: Option<String>,
}

/// `realm` を検証したうえでトークンを取得する。信頼できない `realm` なら
/// 何もリクエストせずに `None` を返す（SSRF 対策）。
///
/// `credentials` を渡すと、トークン要求に HTTP Basic 認証として付与する
/// （REQ-0016）。呼び出し側は、非公開イメージを保存・配信しないための
/// 判定（REQ-0013 / REQ-0019）を別途 `credentials: None` での呼び出しで
/// 行う責任を持つ（`cache::blob::OciBlobSource::resolve_auth` 参照）。
pub async fn fetch_bearer_token(
    token_client: &reqwest::Client,
    upstream: &Upstream,
    challenge: &BearerChallenge,
    credentials: Option<&UpstreamCredentials>,
) -> Option<String> {
    request_bearer_token(token_client, upstream, challenge, credentials)
        .await
        .ok()
}

/// トークンを取得できなかった理由。
pub(crate) enum TokenFailure {
    /// 発行元が 401 / 403 で断った。
    Refused,
    /// それ以外（信頼できない `realm`、通信の失敗、429、5xx、解釈できない応答など）。
    /// 対象についての答えではなく、後で結果が変わりうる。
    Unavailable,
}

/// [`fetch_bearer_token`] と同じだが、失敗の理由を返す。
pub(crate) async fn request_bearer_token(
    token_client: &reqwest::Client,
    upstream: &Upstream,
    challenge: &BearerChallenge,
    credentials: Option<&UpstreamCredentials>,
) -> Result<String, TokenFailure> {
    use TokenFailure::{Refused, Unavailable};
    if !realm_is_trusted(upstream, &challenge.realm) {
        return Err(Unavailable);
    }
    // REQ-0016: 運用者の認証情報は、ネットワーク上の第三者に平文で読み取ら
    // れうる HTTP 経路へは送らない。`realm_is_trusted` は `realm` と
    // `base_url` のスキームが一致することしか見ないため（両方 `http` でも
    // 通る）、認証情報を使う場合はここで別途 `https` を要求する
    // （CodeRabbit レビュー指摘: CWE-319 Cleartext Transmission）。
    if credentials.is_some() && !uses_https(upstream, &challenge.realm) {
        return Err(Unavailable);
    }
    let mut query = Vec::new();
    if let Some(service) = &challenge.service {
        query.push(("service", service.as_str()));
    }
    if let Some(scope) = &challenge.scope {
        query.push(("scope", scope.as_str()));
    }
    let mut request = token_client.get(&challenge.realm).query(&query);
    if let Some(credentials) = credentials {
        request = request.basic_auth(&credentials.username, Some(&credentials.password));
    }
    let mut response = request.send().await.map_err(|_| Unavailable)?;
    match response.status() {
        status if status.is_success() => {}
        reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN => return Err(Refused),
        _ => return Err(Unavailable),
    }
    // トークン発行元の応答も上限つきで読む。上限を超えるものは認証の失敗として扱い、
    // 巨大な本文を主記憶に載せない。
    let body = crate::cache::read_capped_body(&mut response, TOKEN_RESPONSE_LIMIT)
        .await
        .map_err(|_| Unavailable)?;
    let token_response: TokenResponse = serde_json::from_slice(&body).map_err(|_| Unavailable)?;
    token_response
        .token
        .or(token_response.access_token)
        .ok_or(Unavailable)
}

/// 上流との通信の期限（REQ-0090）。全体の期限は設けない。大きな層の取得を
/// 途中で止めてしまうため、「接続の確立」と「読み取りが進まない時間」だけを
/// 区切る。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpstreamTimeouts {
    /// 接続の確立にかける時間（既定 10 秒）。
    pub connect: std::time::Duration,
    /// 読み取りが進まないまま待つ時間（既定 60 秒）。受信のたびに数え直す。
    pub read: std::time::Duration,
}

impl Default for UpstreamTimeouts {
    fn default() -> Self {
        Self {
            connect: std::time::Duration::from_secs(10),
            read: std::time::Duration::from_secs(60),
        }
    }
}

/// リダイレクトを追わない reqwest クライアントを作る（SSRF 対策）。
///
/// `realm` の信頼はホスト名の一致で判定しているが、応答がリダイレクトを
/// 返す場合はその判定をすり抜けてしまう。トークン取得先だけでなく、
/// 設定済みの上流へ直接問い合わせる箇所（認証方式の確認など）でも、
/// 悪意ある（または乗っ取られた）上流の設定1つで任意の宛先へ
/// リクエストさせられるのを防ぐために使う。
///
/// 上流との通信の期限（REQ-0090）も課す。`None` は期限なしで、仮想時計
/// （`start_paused`）の下のテスト専用（`OciBlobSource::without_timeouts`）。
pub fn new_token_client_with(timeouts: Option<UpstreamTimeouts>) -> reqwest::Client {
    let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    if let Some(timeouts) = timeouts {
        builder = builder
            .connect_timeout(timeouts.connect)
            .read_timeout(timeouts.read);
    }
    builder
        .build()
        // リダイレクトを追う既定クライアントへフォールバックすると、SSRF
        // 対策の前提（リダイレクトを追わない）が崩れる。既定設定からの
        // ビルドが失敗するのは環境自体が壊れている場合のみなので、黙って
        // 迂回させず起動時に失敗させる。
        .expect("リダイレクトを無効化した reqwest クライアントの構築に失敗しました")
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// `uses_https` は `base_url` と `realm` の両方が `https` の場合のみ
    /// 真を返す。
    #[test]
    fn uses_https_requires_both_base_url_and_realm_to_be_https() {
        let https_upstream = Upstream::new("docker.io", "https://registry-1.docker.io");
        let http_upstream = Upstream::new("docker.io", "http://registry-1.docker.io");

        assert!(uses_https(&https_upstream, "https://auth.docker.io/token"));
        assert!(!uses_https(&https_upstream, "http://auth.docker.io/token"));
        assert!(!uses_https(&http_upstream, "https://auth.docker.io/token"));
        assert!(!uses_https(&http_upstream, "http://auth.docker.io/token"));
    }

    /// REQ-0016 / CodeRabbit レビュー指摘（CWE-319）: 認証情報が設定されて
    /// いても、上流が HTTP の場合はトークン要求そのものを行わない。
    #[tokio::test]
    async fn credentials_are_not_sent_over_plain_http() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "should-never-be-issued",
            })))
            .mount(&server)
            .await;

        let upstream = Upstream::new("docker.io", server.uri());
        let challenge = BearerChallenge {
            realm: format!("{}/token", server.uri()),
            service: None,
            scope: None,
        };
        let credentials = UpstreamCredentials::new("produser", "s3cr3t");
        let token_client = new_token_client_with(Some(UpstreamTimeouts::default()));

        let token =
            fetch_bearer_token(&token_client, &upstream, &challenge, Some(&credentials)).await;

        assert!(token.is_none());
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    /// トークン発行元が上限（1 MiB）を超える応答を返したら、トークンは得られず
    /// （認証の失敗）、パニックもしない。上限ちょうどまでの応答は受け入れる。
    #[tokio::test]
    async fn oversized_token_response_is_treated_as_authentication_failure() {
        let server = MockServer::start().await;
        let padding = "a".repeat(TOKEN_RESPONSE_LIMIT as usize + 1);
        Mock::given(method("GET"))
            .and(path("/big"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "t", "padding": padding,
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/ok"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"token": "t"})),
            )
            .mount(&server)
            .await;
        let upstream = Upstream::new("docker.io", server.uri());
        let challenge = |name: &str| BearerChallenge {
            realm: format!("{}/{name}", server.uri()),
            service: None,
            scope: None,
        };
        let token_client = new_token_client_with(None);

        let oversized = fetch_bearer_token(&token_client, &upstream, &challenge("big"), None).await;
        let normal = fetch_bearer_token(&token_client, &upstream, &challenge("ok"), None).await;

        assert!(oversized.is_none(), "上限を超える応答からトークンを得た");
        assert_eq!(normal.as_deref(), Some("t"));
    }
}
