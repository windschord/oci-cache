//! 上流レジストリとの Bearer トークン認証に共通する処理。
//!
//! `WWW-Authenticate` の `realm` を無条件に信頼すると、設定した上流が
//! （あるいはそれを騙る中間者が）任意のホストへこのサーバーにリクエスト
//! させられる（SSRF）。`routing::probe`（存在確認）と `cache::blob`
//! （blob 本体の取得）の双方がこの検証を必要とするため、ここに集約する。

use reqwest::header::{AUTHORIZATION, LOCATION};
use reqwest::{StatusCode, Url};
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
    let (mut response, _) = send_following(request).await.map_err(|_| Unavailable)?;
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

/// 1 つの問い合わせで追うリダイレクトの段数の上限。
const MAX_REDIRECTS: usize = 5;

/// 最初のリダイレクトより後の全ての段にかける時間の上限（段ごとの接続と読み取りの
/// 期限、問い合わせに指定した期限とは別に、段数で待ち時間が積み上がらないようにする）。
const REDIRECT_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// `next` へのリダイレクトを追ってよいか（REQ-0108）。`first` は最初に問い合わせた
/// URL、`from` は直前の URL。ホスト名の全体が最初と同じ場合だけ追い、HTTPS から
/// HTTP へは変えない。ポートは問わない。
fn redirect_is_allowed(first: &Url, from: &Url, next: &Url) -> bool {
    // 大文字小文字と IP アドレスの表記は `Url` が揃える。末尾の `.` は同じ名前。
    let host = |url: &Url| {
        url.host_str()
            .map(|host| host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase())
    };
    let downgrade =
        next.scheme() == "http" && (first.scheme() == "https" || from.scheme() == "https");
    matches!(next.scheme(), "http" | "https")
        && !downgrade
        && host(next).is_some()
        && host(next) == host(first)
}

/// 認証情報を送ってよい同じ宛先（スキーム・ホスト・ポート）か。
fn same_origin(a: &Url, b: &Url) -> bool {
    a.origin() == b.origin()
}

/// 問い合わせを送り、同じホストのリダイレクトを追う（REQ-0108）。戻り値の `bool` は
/// リダイレクトを追ったか。追わないリダイレクトは、3xx の応答のまま返す。
///
/// クライアントは自分では追わないもの（[`new_token_client_with`]）を渡すこと。
/// `Authorization` は、最初の宛先と同じスキーム・ホスト・ポートの段にだけ付ける。
pub(crate) async fn send_following(
    builder: reqwest::RequestBuilder,
) -> reqwest::Result<(reqwest::Response, bool)> {
    let (client, request) = builder.build_split();
    let mut request = request?;
    let original = request.try_clone();
    let first = request.url().clone();
    let mut from = first.clone();
    let mut response = client.execute(request).await?;
    let Some(original) = original else {
        return Ok((response, false));
    };
    let deadline = tokio::time::Instant::now() + REDIRECT_BUDGET;
    // 認証情報を外すことになった段のリダイレクト応答。
    let mut withheld = None;
    let mut followed = false;
    for _ in 0..MAX_REDIRECTS {
        if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            break;
        }
        let Some(next) = response
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|location| from.join(location).ok())
        else {
            break;
        };
        if !redirect_is_allowed(&first, &from, &next) {
            break;
        }
        let Some(cloned) = original.try_clone() else {
            break;
        };
        request = cloned;
        let drop_credentials =
            !same_origin(&first, &next) && request.headers_mut().remove(AUTHORIZATION).is_some();
        *request.url_mut() = next.clone();
        let Ok(answer) = tokio::time::timeout_at(deadline, client.execute(request)).await else {
            break;
        };
        let previous = std::mem::replace(&mut response, answer?);
        if drop_credentials && withheld.is_none() {
            withheld = Some(previous);
        }
        from = next;
        followed = true;
    }
    // こちらが認証情報を外したための 401 / 403 は、対象についての拒否ではないので、
    // 追わなかったリダイレクトと同じに扱う。
    match withheld {
        Some(redirect)
            if matches!(
                response.status(),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ) =>
        {
            Ok((redirect, followed))
        }
        _ => Ok((response, followed)),
    }
}

/// 上流への確認と取得に使う reqwest クライアントを作る。自分ではリダイレクトを
/// 追わない。追う場合は [`send_following`] を通し、追ってよい宛先を限る（REQ-0108）。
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
        // リダイレクトを追う既定クライアントへフォールバックすると、宛先の
        // 制限（REQ-0108）が効かなくなる。既定設定からの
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

    /// REQ-0108: 追うのはホスト名の全体が同じ宛先だけで、HTTPS から HTTP へは
    /// 変えない。
    #[test]
    fn redirects_are_allowed_only_within_the_same_host() {
        let allowed = |first: &str, from: &str, next: &str| {
            let url = |value| Url::parse(value).unwrap();
            redirect_is_allowed(&url(first), &url(from), &url(next))
        };
        let same = |first, next| allowed(first, first, next);
        let base = "https://registry.example.com/v2/";

        assert!(same(base, "https://registry.example.com/v2"));
        assert!(same(base, "https://REGISTRY.Example.COM./v2/"));
        assert!(same(base, "https://registry.example.com:8443/v2/"));
        assert!(same("http://registry.example.com/", base));
        assert!(same("http://127.0.0.1:5000/", "http://127.1:5001/"));
        assert!(same("http://[::1]:5000/", "http://[0:0:0:0:0:0:0:1]/"));

        assert!(!same(base, "http://registry.example.com/v2/"));
        assert!(!same(base, "ftp://registry.example.com/v2/"));
        assert!(!same(base, "https://cdn.registry.example.com/v2/"));
        assert!(!same(base, "https://example.com/v2/"));
        assert!(!same(base, "https://evilregistry.example.com/v2/"));
        assert!(!same(base, "https://registry.example.com.evil.test/v2/"));
        assert!(!same("http://localhost/", "http://127.0.0.1/"));
        // 途中で HTTPS になった後の HTTP も追わない
        assert!(!allowed(
            "http://registry.example.com/",
            base,
            "http://registry.example.com/"
        ));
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

    /// REQ-0108: 認証情報（`Basic`）は、別のポートへ移った後の段には付けない。
    /// REQ-0016 の認証情報は `https` の上流にだけ使うため、ここは送り方を直接
    /// 確かめる。
    #[tokio::test]
    async fn basic_credentials_are_not_sent_to_another_port() {
        let server = MockServer::start().await;
        let other = MockServer::start().await;
        let moved = |location: String| {
            ResponseTemplate::new(307).insert_header("Location", location.as_str())
        };
        Mock::given(path("/token"))
            .respond_with(moved("/same".to_string()))
            .mount(&server)
            .await;
        Mock::given(path("/same"))
            .respond_with(moved(format!("{}/a", other.uri())))
            .mount(&server)
            .await;
        Mock::given(path("/a"))
            .respond_with(moved("/b".to_string()))
            .mount(&other)
            .await;
        Mock::given(path("/b"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&other)
            .await;
        let client = new_token_client_with(None);
        let request = client
            .get(format!("{}/token", server.uri()))
            .basic_auth("user", Some("secret"));

        let (response, followed) = send_following(request).await.unwrap();

        assert!(followed && response.status().is_success());
        let authorized = |requests: Vec<wiremock::Request>| {
            requests
                .iter()
                .map(|r| r.headers.contains_key("authorization"))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            authorized(server.received_requests().await.unwrap()),
            [true, true]
        );
        assert_eq!(
            authorized(other.received_requests().await.unwrap()),
            [false, false]
        );
    }
}
