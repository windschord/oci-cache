//! 上流レジストリとの Bearer トークン認証に共通する処理。
//!
//! `WWW-Authenticate` の `realm` を無条件に信頼すると、設定した上流が
//! （あるいはそれを騙る中間者が）任意のホストへこのサーバーにリクエスト
//! させられる（SSRF）。`routing::probe`（存在確認）と `cache::blob`
//! （blob 本体の取得）の双方がこの検証を必要とするため、ここに集約する。

use reqwest::header::LOCATION;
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
/// `upstream.token_host` が明示されていれば、そのホストの、スキームの既定のポートに
/// 限定する。スキームは `base_url` と一致させる。明示が無ければ `base_url` と同じ宛先
/// （ホスト・スキーム・ポート）に限定する。ポートまで見ないと、例えば同一ホスト上の
/// 別ポートで動く別サービスへ誘導される攻撃を防げない。どちらも、HTTP の既定の
/// ポートから HTTPS の既定のポートへの移行は、リダイレクト（REQ-0108）と同じく
/// 認める。上流が返す `realm` を無条件に信頼すると、悪意ある（または乗っ取られた）
/// 上流の設定1つでこのサーバーに任意の宛先へリクエストさせられてしまう（SSRF）。
pub fn realm_is_trusted(upstream: &Upstream, realm: &str) -> bool {
    let Ok(base) = Url::parse(&upstream.base_url) else {
        return false;
    };
    let Ok(realm_url) = Url::parse(realm) else {
        return false;
    };
    match &upstream.token_host {
        Some(token_host) => {
            (realm_url.scheme() == base.scheme() || is_default_port_upgrade(&base, &realm_url))
                // `port` は既定のポートなら `None`。
                && realm_url.port().is_none()
                && realm_url.host_str() == Some(token_host.as_str())
        }
        None => is_same_destination(&base, &realm_url),
    }
}

/// `upstream.base_url` と `realm` の双方が `https` かを確認する。
fn uses_https(upstream: &Upstream, realm: &str) -> bool {
    // テストの上流（HTTP）で、認証情報を使う経路を通すため。
    #[cfg(test)]
    if PLAINTEXT_CREDENTIALS_FOR_TEST.with(std::cell::Cell::get) {
        return true;
    }
    let Ok(base) = Url::parse(&upstream.base_url) else {
        return false;
    };
    let Ok(realm_url) = Url::parse(realm) else {
        return false;
    };
    base.scheme() == "https" && realm_url.scheme() == "https"
}

#[cfg(test)]
thread_local! {
    pub(crate) static PLAINTEXT_CREDENTIALS_FOR_TEST: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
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
    request_bearer_token(
        token_client,
        upstream,
        challenge,
        credentials,
        REDIRECT_BUDGET,
    )
    .await
    .ok()
    .map(|(token, _)| token)
}

/// トークンを取得できなかった理由。
pub(crate) enum TokenFailure {
    /// 発行元が 401 / 403 で断った。
    Refused,
    /// それ以外（信頼できない `realm`、通信の失敗、429、5xx、解釈できない応答など）。
    /// 対象についての答えではなく、後で結果が変わりうる。
    Unavailable,
}

/// [`fetch_bearer_token`] と同じだが、失敗の理由と、リダイレクトを追ったかを返す。
pub(crate) async fn request_bearer_token(
    token_client: &reqwest::Client,
    upstream: &Upstream,
    challenge: &BearerChallenge,
    credentials: Option<&UpstreamCredentials>,
    budget: std::time::Duration,
) -> Result<(String, bool), TokenFailure> {
    use TokenFailure::{Refused, Unavailable};
    if !realm_is_trusted(upstream, &challenge.realm) {
        return Err(Unavailable);
    }
    // REQ-0016: 運用者の認証情報は、ネットワーク上の第三者に平文で読み取ら
    // れうる HTTP 経路へは送らない。`realm_is_trusted` は両方 `http` でも
    // 通り、上流が `http` で発行元が `https` の場合も通るため、認証情報を
    // 使う場合はここで別途、両方の `https` を要求する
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
    let (mut response, followed) = send_following_within(request, budget)
        .await
        .map_err(|_| Unavailable)?;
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
        .map(|token| (token, followed))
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
pub(crate) const MAX_REDIRECTS: usize = 5;

/// 最初の応答より後の、追う全ての段と本文の読み取りにかける時間の上限（段ごとの
/// 接続と読み取りの期限とは別に、段数や少しずつ届く本文で待ち時間が延び続けない
/// ようにする）。
pub(crate) const REDIRECT_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// [`send_following`] の失敗。
#[derive(Debug, thiserror::Error)]
pub enum FollowError {
    #[error(transparent)]
    Request(#[from] reqwest::Error),
    /// 次の段へ進む前に時間が尽きた。上流の答えは得られていないので、3xx の応答は
    /// 返さず、通信の失敗として扱う。
    #[error("リダイレクトを追う時間の上限を超えました")]
    OutOfTime,
}

/// HTTP の既定のポートから HTTPS の既定のポートへの移行か。
fn is_default_port_upgrade(first: &Url, next: &Url) -> bool {
    // `port` は既定のポートなら `None`。
    first.scheme() == "http"
        && first.port().is_none()
        && next.scheme() == "https"
        && next.port().is_none()
}

/// `next` が `first` と同じ宛先か（REQ-0108）。ホスト名の全体と、スキームとポートが
/// 同じ。例外は、HTTP の既定のポートから HTTPS の既定のポートへの移行。
/// リダイレクトと、トークン発行元（`token_host` の指定が無い場合）の判定で使う。
fn is_same_destination(first: &Url, next: &Url) -> bool {
    // 大文字小文字と IP アドレスの表記は `Url` が揃える。末尾の `.` は同じ名前。
    let host = |url: &Url| {
        url.host_str()
            .map(|host| host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase())
    };
    let same_scheme_and_port = next.scheme() == first.scheme()
        && next.port_or_known_default() == first.port_or_known_default();
    (same_scheme_and_port || is_default_port_upgrade(first, next))
        && host(next).is_some()
        && host(next) == host(first)
}

/// `next` へのリダイレクトを追ってよいか（REQ-0108）。`first` は最初に問い合わせた
/// URL、`from` は直前の URL。最初と同じ宛先（[`is_same_destination`]）だけを追う。
/// HTTPS になった後は HTTP へ戻らない。
fn redirect_is_allowed(first: &Url, from: &Url, next: &Url) -> bool {
    let downgrade = from.scheme() == "https" && next.scheme() == "http";
    matches!(next.scheme(), "http" | "https") && !downgrade && is_same_destination(first, next)
}

/// 問い合わせを送り、同じ宛先のリダイレクトを追う（REQ-0108）。戻り値の `bool` は
/// リダイレクトを追ったか。追わないリダイレクトは、3xx の応答のまま返す。
///
/// クライアントは自分では追わないもの（[`new_token_client_with`]）を渡すこと。
/// 追う段には、最初の問い合わせと同じヘッダを付ける。問い合わせに指定した期限
/// （`timeout`）は全ての段を合わせた期限とする。
pub(crate) async fn send_following(
    builder: reqwest::RequestBuilder,
) -> Result<(reqwest::Response, bool), FollowError> {
    send_following_within(builder, REDIRECT_BUDGET).await
}

/// [`send_following`] を、追う段にかける時間の上限（`budget`）を指定して呼ぶ。
pub(crate) async fn send_following_within(
    builder: reqwest::RequestBuilder,
    budget: std::time::Duration,
) -> Result<(reqwest::Response, bool), FollowError> {
    let (client, request) = builder.build_split();
    let mut request = request?;
    let original = request.try_clone();
    let first = request.url().clone();
    let mut from = first.clone();
    let caller = request
        .timeout()
        .map(|timeout| tokio::time::Instant::now() + *timeout);
    let mut response = client.execute(request).await?;
    let Some(original) = original else {
        return Ok((response, false));
    };
    let budget_end = tokio::time::Instant::now() + budget;
    let deadline = caller.map_or(budget_end, |caller| caller.min(budget_end));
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
        *request.url_mut() = next.clone();
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(FollowError::OutOfTime);
        }
        // 追った段の期限は、本文の読み取りまで含む。
        *request.timeout_mut() = Some(remaining);
        response = client.execute(request).await?;
        from = next;
        followed = true;
    }
    Ok((response, followed))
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

/// 本文が少しずつ届き続ける応答を返す、テスト用の上流。
#[cfg(test)]
pub(crate) mod trickle {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

    /// `/v2/library/app/manifests/latest` の 1 回目はマニフェストを返し、以後は
    /// `/slow` へ移す。`/slow` は本文を終わらせない。`/hop` は 200ms 後に自身へ移す。
    /// `/private` は認証情報のトークンだけを移し、他は `/slow` と同じに返す。
    pub(crate) async fn server() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let gets = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let gets = gets.clone();
                tokio::spawn(async move {
                    let mut buffer = [0; 4096];
                    let read = socket.read(&mut buffer).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
                    let mut words = request.split_whitespace();
                    let verb = words.next().unwrap_or_default();
                    let path = words.next().unwrap_or_default();
                    let head = |status: &str, extra: &str| {
                        format!("HTTP/1.1 {status}\r\nConnection: close\r\n{extra}\r\n")
                    };
                    let moved = |to: &str| {
                        head(
                            "302 Found",
                            &format!("Location: {to}\r\nContent-Length: 0\r\n"),
                        )
                    };
                    let body = r#"{"schemaVersion":2}"#;
                    let answer = match (verb, path) {
                        ("GET", "/v2/") => head("200 OK", "Content-Length: 0\r\n"),
                        ("HEAD", _) => head("405 Method Not Allowed", "Content-Length: 0\r\n"),
                        (_, "/hop") => {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            moved("/hop")
                        }
                        (_, "/private")
                            if request.to_ascii_lowercase().contains("bearer operator") =>
                        {
                            moved("/elsewhere")
                        }
                        (_, "/slow" | "/private") => {
                            let start = head(
                                "200 OK",
                                &format!("Content-Type: {TYPE}\r\nTransfer-Encoding: chunked\r\n"),
                            );
                            let _ = socket.write_all(start.as_bytes()).await;
                            while socket.write_all(b"1\r\n \r\n").await.is_ok() {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                            return;
                        }
                        _ if gets.fetch_add(1, Ordering::SeqCst) == 0 => {
                            let length = body.len();
                            let extra =
                                format!("Content-Type: {TYPE}\r\nContent-Length: {length}\r\n");
                            head("200 OK", &extra) + body
                        }
                        _ => moved("/slow"),
                    };
                    let _ = socket.write_all(answer.as_bytes()).await;
                });
            }
        });
        format!("http://{address}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// REQ-0108: HTTP の既定のポートの上流は、同じホストの HTTPS の既定のポートの
    /// 発行元を信頼する。認証情報は、上流が HTTP なら使わない（REQ-0016）。
    #[test]
    fn a_realm_may_step_from_http_to_https_on_the_default_ports() {
        let http = Upstream::new("r", "http://registry.example");
        assert!(realm_is_trusted(&http, "https://registry.example/token"));
        assert!(!uses_https(&http, "https://registry.example/token"));
        for realm in [
            "https://registry.example:8443/token",
            "https://auth.registry.example/token",
            "https://other.example/token",
        ] {
            assert!(!realm_is_trusted(&http, realm), "{realm}");
        }
        let custom_port = Upstream::new("r", "http://registry.example:5000");
        assert!(!realm_is_trusted(
            &custom_port,
            "https://registry.example/token"
        ));
        let https = Upstream::new("r", "https://registry.example");
        assert!(!realm_is_trusted(&https, "http://registry.example/token"));
        let named = http.with_token_host("auth.example");
        assert!(realm_is_trusted(&named, "https://auth.example/token"));
        assert!(!realm_is_trusted(&named, "https://auth.example:8443/token"));
        assert!(!realm_is_trusted(&named, "https://registry.example/token"));
    }

    /// `token_host` の発行元は、スキームの既定のポートに限る（REQ-0016）。
    #[test]
    fn the_token_host_is_trusted_only_on_the_default_port() {
        for (base, realm, trusted) in [
            ("https://r.example", "https://auth.example/token", true),
            ("https://r.example", "https://auth.example:443/token", true),
            (
                "https://r.example",
                "https://auth.example:8443/token",
                false,
            ),
            ("https://r.example", "https://auth.example:80/token", false),
            ("https://r.example", "http://auth.example/token", false),
            ("https://r.example:5000", "https://auth.example/token", true),
            (
                "https://r.example:5000",
                "https://auth.example:5000/token",
                false,
            ),
            ("http://r.example", "http://auth.example/token", true),
            ("http://r.example", "http://auth.example:80/token", true),
            ("http://r.example", "http://auth.example:8080/token", false),
            ("http://r.example", "https://auth.example:443/token", true),
            ("http://r.example", "https://auth.example:8443/token", false),
            ("http://r.example:5000", "https://auth.example/token", false),
        ] {
            let upstream = Upstream::new("r", base).with_token_host("auth.example");
            assert_eq!(
                realm_is_trusted(&upstream, realm),
                trusted,
                "{base} {realm}"
            );
        }
    }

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

    /// REQ-0108: 追うのはホスト名・スキーム・ポートが同じ宛先と、HTTP の既定の
    /// ポートから HTTPS の既定のポートへの転送だけ。
    #[test]
    fn redirects_are_allowed_only_to_the_same_destination() {
        let allowed = |first: &str, from: &str, next: &str| {
            let url = |value| Url::parse(value).unwrap();
            redirect_is_allowed(&url(first), &url(from), &url(next))
        };
        let same = |first, next| allowed(first, first, next);
        let base = "https://registry.example.com/v2/";
        let plain = "http://registry.example.com/v2/";

        assert!(same(base, "https://registry.example.com/v2"));
        assert!(same(base, "https://REGISTRY.Example.COM./v2/"));
        assert!(same(base, "https://registry.example.com:443/a"));
        assert!(same(plain, base));
        assert!(same("http://registry.example.com:80/", base));
        assert!(same("http://127.0.0.1:5000/", "http://127.1:5000/a"));
        assert!(same("http://[::1]:5000/", "http://[0:0:0:0:0:0:0:1]:5000/"));
        assert!(allowed(plain, base, "https://registry.example.com/a"));

        assert!(!same(base, "https://registry.example.com:8443/v2/"));
        assert!(!same(plain, "http://registry.example.com:8080/v2/"));
        assert!(!same(plain, "https://registry.example.com:8443/v2/"));
        assert!(!same("http://registry.example.com:5000/", base));
        assert!(!same(base, plain));
        assert!(!same(base, "http://registry.example.com:443/v2/"));
        assert!(!same(base, "ftp://registry.example.com/v2/"));
        assert!(!same(base, "https://cdn.registry.example.com/v2/"));
        assert!(!same(base, "https://example.com/v2/"));
        assert!(!same(base, "https://evilregistry.example.com/v2/"));
        assert!(!same(base, "https://registry.example.com.evil.test/v2/"));
        assert!(!same("http://localhost/", "http://127.0.0.1/"));
        // HTTPS になった後は、最初と同じ HTTP へも戻らない
        assert!(!allowed(plain, base, plain));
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

    /// 問い合わせに指定した期限は、追う全ての段を合わせた期限（REQ-0108）。
    #[tokio::test]
    async fn the_callers_timeout_covers_all_hops() {
        // 1 段は 200ms。期限は 1 段には十分で、全ての段（約 1.2 秒）には足りない。
        let url = format!("{}/hop", trickle::server().await);
        let request = new_token_client_with(None)
            .get(url)
            .timeout(std::time::Duration::from_millis(900));

        let result = send_following(request).await;

        assert!(match result.unwrap_err() {
            FollowError::Request(err) => err.is_timeout(),
            FollowError::OutOfTime => true,
        });
    }

    /// 段の間で時間が尽きた場合は、3xx の応答ではなく失敗にする（REQ-0108）。
    #[tokio::test]
    async fn running_out_of_time_between_hops_is_a_failure() {
        let base = trickle::server().await;
        let client = new_token_client_with(None);

        let result =
            send_following_within(client.get(format!("{base}/hop")), std::time::Duration::ZERO)
                .await;

        assert!(matches!(result, Err(FollowError::OutOfTime)));
    }

    /// 追う段と本文の読み取りは、合わせて上限で打ち切る（REQ-0108）。
    #[tokio::test]
    async fn the_redirect_budget_covers_the_body() {
        let base = trickle::server().await;
        let client = new_token_client_with(None);
        // `HEAD` ではない要求の 2 回目以降が `/slow` へ移る。
        let url = format!("{base}/v2/library/app/manifests/latest");
        client.get(&url).send().await.unwrap();
        let budget = std::time::Duration::from_secs(2);
        let (mut response, followed) = send_following_within(client.get(&url), budget)
            .await
            .unwrap();
        assert!(followed);

        let read = tokio::time::timeout(std::time::Duration::from_secs(20), async {
            while response.chunk().await?.is_some() {}
            Ok::<_, reqwest::Error>(())
        })
        .await
        .expect("打ち切られません");

        assert!(read.unwrap_err().is_timeout());
    }
}
