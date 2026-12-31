//! blob の取得（REQ-0109）。
//!
//! blob の本体を取得する要求では、認証情報とトークンを、設定した取得元にだけ送る。
//! レジストリは blob を別のホスト（配信網や
//! オブジェクトストレージ）から配ることがあるので、リダイレクトはここで 1 段ずつ追い、
//! 段ごとに送るものを決める。転送先の URL は署名を含みうるので、書き換えず、誤りにも
//! 含めない。

use std::time::Duration;

use futures_util::stream::{BoxStream, StreamExt};
use oci_client::errors::{DigestError, OciDistributionError};
use reqwest::header::{LOCATION, USER_AGENT};
use reqwest::Url;
use sha2::{Digest, Sha256, Sha384, Sha512};

use super::OpenedBlob;
use crate::registry_auth::MAX_REDIRECTS;

const AGENT: &str = concat!("oci-cache/", env!("CARGO_PKG_VERSION"));

/// `url`（設定した取得元の blob）を開く。`client` は自分ではリダイレクトを追わない
/// ものを渡すこと。`token` は、取得元の宛先（スキーム・ホスト・ポート）にいる間だけ
/// 送る。一度離れた後は、どこへの要求にも送らない。
///
/// 本文に全体の期限は無い（大きな層を遅い回線でも受け取れるように）。最初の応答より
/// 後は、転送先の応答が始まるまで、合わせて `hop_budget` で打ち切る。
pub(super) async fn open(
    client: &reqwest::Client,
    url: &str,
    token: Option<&str>,
    digest: &str,
    hop_budget: Duration,
) -> Result<OpenedBlob, OciDistributionError> {
    let mut url =
        Url::parse(url).map_err(|err| OciDistributionError::UrlParseError(err.to_string()))?;
    let origin = url.origin();
    let mut on_origin = true;
    let mut deadline = None;
    for hop in 0..=MAX_REDIRECTS {
        let mut request = client.get(url.clone()).header(USER_AGENT, AGENT);
        if let Some(token) = token.filter(|_| on_origin) {
            request = request.bearer_auth(token);
        }
        let sent = match deadline {
            None => request.send().await,
            Some(deadline) => tokio::time::timeout_at(deadline, request.send())
                .await
                .map_err(|_| timed_out("リダイレクトを追う時間の上限を超えました"))?,
        };
        let response = sent.map_err(transport)?;
        if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            return opened(response, digest);
        }
        if hop == MAX_REDIRECTS {
            break;
        }
        let next = response
            .headers()
            .get(LOCATION)
            .and_then(|value| std::str::from_utf8(value.as_bytes()).ok())
            .and_then(|location| next_url(&url, location))
            .ok_or_else(|| unusable("追えないリダイレクトです"))?;
        on_origin = on_origin && next.origin() == origin;
        url = next;
        deadline.get_or_insert_with(|| tokio::time::Instant::now() + hop_budget);
    }
    Err(unusable("リダイレクトが上限を超えました"))
}

/// 追う先の URL。HTTP と HTTPS だけで、HTTPS から HTTP へは移らない。URL に
/// 利用者名とパスワードがあっても使わない。
fn next_url(current: &Url, location: &str) -> Option<Url> {
    let mut next = current.join(location).ok()?;
    let downgrade = current.scheme() == "https" && next.scheme() == "http";
    if !matches!(next.scheme(), "http" | "https") || downgrade || next.host_str().is_none() {
        return None;
    }
    next.set_username("").ok()?;
    next.set_password(None).ok()?;
    Some(next)
}

/// 時間切れ。上流の答えを得られていない。
fn timed_out(reason: &str) -> OciDistributionError {
    OciDistributionError::GenericError(Some(reason.to_string()))
}

/// 応答はあったが使えない。
fn unusable(reason: &str) -> OciDistributionError {
    OciDistributionError::SpecViolationError(reason.to_string())
}

fn transport(err: reqwest::Error) -> OciDistributionError {
    OciDistributionError::RequestError(err.without_url())
}

/// 最後の応答を、ダイジェストを検証しながら読むストリームにする。
fn opened(response: reqwest::Response, digest: &str) -> Result<OpenedBlob, OciDistributionError> {
    let response = response.error_for_status().map_err(transport)?;
    if !response.status().is_success() {
        return Err(unusable("blob の応答を解釈できません"));
    }
    let mut checks = vec![(Hasher::new(digest)?, digest.to_string())];
    if let Some(value) = response.headers().get("docker-content-digest") {
        let value = value.to_str().map_err(DigestError::from)?;
        if !value.is_empty() && value != digest {
            checks.push((Hasher::new(value)?, value.to_string()));
        }
    }
    let content_length = response.content_length();
    let body = response
        .bytes_stream()
        .map(|chunk| chunk.map_err(|err| std::io::Error::other(err.without_url())))
        .boxed();
    Ok(OpenedBlob {
        content_length,
        stream: verified(body, checks),
    })
}

/// 読み終えた内容が `checks` の全てのダイジェストに一致しなければ、最後の要素を
/// 誤りにする（REQ-0024 / REQ-0076）。内容は溜めない（REQ-0051）。
fn verified(
    body: BoxStream<'static, std::io::Result<bytes::Bytes>>,
    checks: Vec<(Hasher, String)>,
) -> BoxStream<'static, std::io::Result<bytes::Bytes>> {
    futures_util::stream::unfold((body, Some(checks)), |(mut body, checks)| async move {
        let mut checks = checks?;
        match body.next().await {
            Some(Ok(chunk)) => {
                for (hasher, _) in &mut checks {
                    hasher.update(&chunk);
                }
                Some((Ok(chunk), (body, Some(checks))))
            }
            Some(Err(err)) => Some((Err(err), (body, Some(checks)))),
            None => {
                let mismatch = checks.into_iter().find_map(|(hasher, expected)| {
                    let actual = hasher.finish();
                    (actual != expected)
                        .then_some(DigestError::VerificationError { expected, actual })
                })?;
                Some((Err(std::io::Error::other(mismatch)), (body, None)))
            }
        }
    })
    .boxed()
}

enum Hasher {
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl Hasher {
    fn new(digest: &str) -> Result<Self, DigestError> {
        match digest.split_once(':').map(|(algorithm, _)| algorithm) {
            Some("sha256") => Ok(Self::Sha256(Sha256::new())),
            Some("sha384") => Ok(Self::Sha384(Sha384::new())),
            Some("sha512") => Ok(Self::Sha512(Sha512::new())),
            Some(other) => Err(DigestError::UnsupportedAlgorithm(other.to_string())),
            None => Err(DigestError::MissingAlgorithm),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(hasher) => hasher.update(data),
            Self::Sha384(hasher) => hasher.update(data),
            Self::Sha512(hasher) => hasher.update(data),
        }
    }

    /// `<アルゴリズム>:<16進>` の形。
    fn finish(self) -> String {
        let (name, bytes) = match self {
            Self::Sha256(hasher) => ("sha256", hasher.finalize().to_vec()),
            Self::Sha384(hasher) => ("sha384", hasher.finalize().to_vec()),
            Self::Sha512(hasher) => ("sha512", hasher.finalize().to_vec()),
        };
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("{name}:{hex}")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use futures_util::StreamExt;
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tower::ServiceExt;
    use wiremock::matchers::{header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::super::{BlobOpener, OciBlobSource};
    use super::next_url;
    use crate::registry_auth::PLAINTEXT_CREDENTIALS_FOR_TEST;
    use crate::routing::{RoutingConfig, Upstream, UpstreamCredentials};
    use crate::server::{build_router_shared, AppState};

    const CONTENT: &[u8] = b"layer content";

    fn digest() -> String {
        let hex: String = Sha256::digest(CONTENT)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        format!("sha256:{hex}")
    }

    fn blob() -> String {
        format!("/v2/library/app/blobs/{}", digest())
    }

    async fn mount(server: &MockServer, verb: &str, at: &str, response: ResponseTemplate) {
        Mock::given(method(verb))
            .and(path(at))
            .respond_with(response)
            .mount(server)
            .await;
    }

    fn moved_to(location: &str) -> ResponseTemplate {
        ResponseTemplate::new(307)
            .insert_header("Location", location)
            .insert_header("Set-Cookie", "session=upstream; Path=/")
    }

    fn found() -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_bytes(CONTENT)
    }

    /// トークンが要る上流。認証情報つきの要求には `operator`、無ければ `anon` を返す。
    async fn upstream() -> MockServer {
        let server = MockServer::start().await;
        let challenge = format!(r#"Bearer realm="{}/token""#, server.uri());
        let unauthorized =
            ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str());
        mount(&server, "GET", "/v2/", unauthorized).await;
        let token = |name: &str| {
            ResponseTemplate::new(200).set_body_string(format!(r#"{{"token":"{name}"}}"#))
        };
        Mock::given(method("GET"))
            .and(path("/token"))
            .and(header_exists("authorization"))
            .respond_with(token("operator"))
            .mount(&server)
            .await;
        mount(&server, "GET", "/token", token("anon")).await;
        let tags = "/v2/library/app/tags/list";
        mount(&server, "GET", tags, ResponseTemplate::new(200)).await;
        mount(&server, "HEAD", &blob(), ResponseTemplate::new(200)).await;
        server
    }

    struct Answer {
        status: u16,
        body: Vec<u8>,
    }

    /// サーバ経由で blob を要求する。
    async fn requested(
        upstream: &MockServer,
        credentials: bool,
        range: Option<&str>,
    ) -> (Answer, tempfile::TempDir) {
        let mut configured = Upstream::new("docker.io", upstream.uri());
        if credentials {
            PLAINTEXT_CREDENTIALS_FOR_TEST.with(|flag| flag.set(true));
            configured.credentials = Some(UpstreamCredentials::new("user", "secret"));
        }
        let dir = tempfile::tempdir().unwrap();
        let config = RoutingConfig {
            upstreams: vec![configured],
            probe_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let app = build_router_shared(Arc::new(AppState::new(config, dir.path())));
        let mut request = axum::http::Request::builder().uri(blob());
        if let Some(range) = range {
            request = request.header("range", range);
        }
        let response = app
            .oneshot(request.body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status().as_u16();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (Answer { status, body }, dir)
    }

    /// 取得の `GET`（認証の確認とトークンの取得を除く）を、パスと `Authorization` の
    /// 値で返す。`Cookie` と `Referer` がどれにも無いことも確かめる。
    async fn fetches(server: &MockServer) -> Vec<(String, Option<String>)> {
        let requests = server.received_requests().await.unwrap();
        requests
            .iter()
            .filter(|request| request.method.as_str() == "GET")
            .filter(|request| {
                !["/v2/", "/token", "/v2/library/app/tags/list"].contains(&request.url.path())
            })
            .map(|request| {
                for name in ["cookie", "referer", "proxy-authorization"] {
                    assert!(!request.headers.contains_key(name), "{name}");
                }
                let value = request.headers.get("authorization");
                let value = value.map(|value| value.to_str().unwrap().to_string());
                (request.url.path().to_string(), value)
            })
            .collect()
    }

    fn expected(requests: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
        requests
            .iter()
            .map(|(path, value)| (path.to_string(), value.map(str::to_string)))
            .collect()
    }

    /// REQ-0109: blob の本体を取得する要求では、認証情報を取得元の宛先にだけ送る。
    /// 一度離れた後は、その取得のどの要求にも送らない。
    #[tokio::test]
    async fn authorization_goes_only_to_the_configured_upstream() {
        for (foreign_host, credentials) in [
            ("localhost", false),
            ("127.0.0.1", false),
            ("localhost", true),
            ("127.0.0.1", true),
        ] {
            let token = if credentials {
                "Bearer operator"
            } else {
                "Bearer anon"
            };
            let origin = upstream().await;
            let foreign = MockServer::start().await;
            let third = MockServer::start().await;
            let foreign_url = format!("http://{foreign_host}:{}", foreign.address().port());
            mount(
                &origin,
                "GET",
                &blob(),
                moved_to(&format!("{foreign_url}/1")),
            )
            .await;
            mount(&foreign, "GET", "/1", moved_to("/2")).await;
            mount(
                &foreign,
                "GET",
                "/2",
                moved_to(&format!("{}/3", third.uri())),
            )
            .await;
            mount(&third, "GET", "/3", moved_to("/4")).await;
            mount(
                &third,
                "GET",
                "/4",
                moved_to(&format!("{}/5", origin.uri())),
            )
            .await;
            mount(&origin, "GET", "/5", found()).await;

            let (answer, _dir) = requested(&origin, credentials, None).await;

            assert_eq!((answer.status, answer.body.as_slice()), (200, CONTENT));
            let context = format!("{foreign_host} {credentials}");
            assert_eq!(
                fetches(&origin).await,
                expected(&[(&blob(), Some(token)), ("/5", None)]),
                "{context}"
            );
            assert_eq!(
                fetches(&foreign).await,
                expected(&[("/1", None), ("/2", None)]),
                "{context}"
            );
            assert_eq!(
                fetches(&third).await,
                expected(&[("/3", None), ("/4", None)]),
                "{context}"
            );
        }
    }

    /// REQ-0109: 取得元にいる間は送る。一度離れた後は、どこへの要求にも送らない。
    #[tokio::test]
    async fn authorization_stays_off_once_it_has_left() {
        let origin = upstream().await;
        let foreign = MockServer::start().await;
        let foreign_url = format!("http://localhost:{}", foreign.address().port());
        mount(&origin, "GET", &blob(), moved_to("/a")).await;
        mount(&origin, "GET", "/a", moved_to(&format!("{foreign_url}/1"))).await;
        mount(&foreign, "GET", "/1", moved_to("/2")).await;
        mount(
            &foreign,
            "GET",
            "/2",
            moved_to(&format!("{}/5", origin.uri())),
        )
        .await;
        mount(&origin, "GET", "/5", moved_to("/6")).await;
        mount(&origin, "GET", "/6", found()).await;

        let (answer, _dir) = requested(&origin, false, None).await;

        assert_eq!(answer.status, 200);
        let token = Some("Bearer anon");
        assert_eq!(
            fetches(&origin).await,
            expected(&[(&blob(), token), ("/a", token), ("/5", None), ("/6", None)])
        );
        assert_eq!(
            fetches(&foreign).await,
            expected(&[("/1", None), ("/2", None)])
        );
    }

    /// REQ-0109: 転送先の URL の利用者名とパスワードは送らない。
    #[tokio::test]
    async fn userinfo_of_a_redirect_target_is_not_sent() {
        let origin = upstream().await;
        let foreign = MockServer::start().await;
        let location = format!("http://user:password@{}/1", foreign.address());
        mount(&origin, "GET", &blob(), moved_to(&location)).await;
        mount(&foreign, "GET", "/1", found()).await;

        let (answer, _dir) = requested(&origin, false, None).await;

        assert_eq!(answer.status, 200);
        assert_eq!(fetches(&foreign).await, expected(&[("/1", None)]));
    }

    /// REQ-0109: 転送先の問い合わせ文字列（署名）は変えない。
    #[tokio::test]
    async fn the_signed_query_is_forwarded_unchanged() {
        const QUERY: &str = "X-Signature=a%2Fb%2bc%3D%3d&list=a+b,c;d&space=%20&empty=";
        let origin = upstream().await;
        let foreign = MockServer::start().await;
        let location = format!("{}/object?{QUERY}", foreign.uri());
        mount(&origin, "GET", &blob(), moved_to(&location)).await;
        mount(&foreign, "GET", "/object", found()).await;

        let (answer, _dir) = requested(&origin, false, None).await;

        assert_eq!(answer.status, 200);
        let requests = foreign.received_requests().await.unwrap();
        assert_eq!(requests[0].url.query(), Some(QUERY));
    }

    /// REQ-0109: 追うのは上限の段数まで。
    #[tokio::test]
    async fn a_redirect_loop_stops_at_the_limit() {
        let origin = upstream().await;
        mount(&origin, "GET", &blob(), moved_to("/loop")).await;
        mount(&origin, "GET", "/loop", moved_to("/loop")).await;

        let (answer, _dir) = requested(&origin, false, None).await;

        assert_eq!(answer.status, 502);
        assert_eq!(
            fetches(&origin).await.len(),
            crate::registry_auth::MAX_REDIRECTS + 1
        );
    }

    /// REQ-0109: HTTP と HTTPS だけを追い、HTTPS から HTTP へは移らない。
    #[test]
    fn redirect_targets_never_step_down() {
        let secure = reqwest::Url::parse("https://registry.example/v2/a").unwrap();
        let plain = reqwest::Url::parse("http://registry.example/v2/a").unwrap();
        assert_eq!(next_url(&secure, "http://registry.example/b"), None);
        assert_eq!(next_url(&secure, "http://cdn.example/b"), None);
        assert_eq!(next_url(&plain, "ftp://cdn.example/b"), None);
        assert_eq!(next_url(&secure, "file:///etc/hosts"), None);
        for (from, location, to) in [
            (&plain, "https://cdn.example/b", "https://cdn.example/b"),
            (&plain, "/b?s=1", "http://registry.example/b?s=1"),
            (&secure, "//cdn.example/b", "https://cdn.example/b"),
            (
                &secure,
                "https://u:p@cdn.example/b",
                "https://cdn.example/b",
            ),
        ] {
            assert_eq!(next_url(from, location).unwrap().as_str(), to);
        }
    }

    /// 追えない転送先は失敗にする。
    #[tokio::test]
    async fn a_target_of_another_scheme_is_a_failure() {
        let origin = upstream().await;
        mount(&origin, "GET", &blob(), moved_to("ftp://cdn.example/b")).await;

        let (answer, _dir) = requested(&origin, false, None).await;

        assert_eq!(answer.status, 502);
    }

    /// 転送先の答えの意味は変えず、誤りに転送先の URL を含めない（REQ-0109）。
    #[tokio::test]
    async fn failures_after_a_redirect_keep_their_meaning_without_the_url() {
        for (status, served) in [(404, 404), (401, 403), (403, 403), (429, 429), (503, 503)] {
            let origin = upstream().await;
            let foreign = MockServer::start().await;
            let location = format!("{}/object?signature=hidden", foreign.uri());
            mount(&origin, "GET", &blob(), moved_to(&location)).await;
            mount(&foreign, "GET", "/object", ResponseTemplate::new(status)).await;

            let (answer, _dir) = requested(&origin, false, None).await;
            assert_eq!(answer.status, served, "{status}");

            let configured = Upstream::new("docker.io", origin.uri());
            let source = OciBlobSource::new();
            let opened = source.open(&configured, "library/app", &digest()).await;
            let error = opened.err().unwrap();
            assert!(!chain(&error).contains("hidden"), "{}", chain(&error));
        }
    }

    /// 誤りとその原因の表示。
    fn chain(error: &dyn std::error::Error) -> String {
        let mut text = format!("{error} {error:?}");
        let mut source = error.source();
        while let Some(cause) = source {
            text.push_str(&format!(" {cause} {cause:?}"));
            source = cause.source();
        }
        text
    }

    /// REQ-0109: つながらない転送先の誤りにも URL を含めない。
    #[tokio::test]
    async fn an_unreachable_target_is_not_named_with_its_url() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = closed.local_addr().unwrap();
        drop(closed);
        let origin = upstream().await;
        let location = format!("http://{address}/object?signature=hidden");
        mount(&origin, "GET", &blob(), moved_to(&location)).await;
        let configured = Upstream::new("docker.io", origin.uri());

        let opened = OciBlobSource::new()
            .open(&configured, "library/app", &digest())
            .await;

        let error = opened.err().unwrap();
        assert!(!chain(&error).contains("hidden"), "{}", chain(&error));
    }

    /// REQ-0076: 転送先の内容がダイジェストに合わなければ、保存も配信もしない。
    #[tokio::test]
    async fn content_from_a_redirect_target_is_verified() {
        let wrong_header = format!("sha256:{}", "0".repeat(64));
        for answered in [
            ResponseTemplate::new(200).set_body_bytes(b"other content".to_vec()),
            found().insert_header("Docker-Content-Digest", wrong_header.as_str()),
        ] {
            let origin = upstream().await;
            let foreign = MockServer::start().await;
            let location = format!("{}/object", foreign.uri());
            mount(&origin, "GET", &blob(), moved_to(&location)).await;
            mount(&foreign, "GET", "/object", answered).await;

            let (answer, dir) = requested(&origin, false, None).await;

            assert_eq!(answer.status, 502);
            let stored = dir.path().join("blobs").join(digest().replace(':', "/"));
            assert!(!stored.exists());
        }
    }

    /// REQ-0035: 範囲を指定した要求は、転送先が範囲を扱わなくても、その範囲を返す。
    /// 範囲の指定は取得元にも転送先にも送らず、全体を検証して保存する。
    #[tokio::test]
    async fn a_range_request_is_served_through_a_redirect() {
        let origin = upstream().await;
        let foreign = MockServer::start().await;
        let location = format!("{}/object", foreign.uri());
        mount(&origin, "GET", &blob(), moved_to(&location)).await;
        mount(&foreign, "GET", "/object", found()).await;

        let (answer, _dir) = requested(&origin, false, Some("bytes=6-12")).await;

        assert_eq!(
            (answer.status, answer.body.as_slice()),
            (206, &CONTENT[6..=12])
        );
        for server in [&origin, &foreign] {
            let requests = server.received_requests().await.unwrap();
            assert!(requests.iter().all(|r| !r.headers.contains_key("range")));
        }
    }

    /// 認証の要らない上流。blob は `/object` へ移し、本文は 100ms ごとに 1 バイトずつ
    /// 返す。
    async fn trickling_upstream() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buffer = [0; 4096];
                    let read = socket.read(&mut buffer).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
                    let path = request.split_whitespace().nth(1).unwrap_or_default();
                    let head = |status: &str, extra: String| {
                        format!("HTTP/1.1 {status}\r\nConnection: close\r\n{extra}\r\n")
                    };
                    if path != "/object" {
                        let answer = if path == "/v2/" {
                            head("200 OK", "Content-Length: 0\r\n".to_string())
                        } else {
                            let extra = "Location: /object\r\nContent-Length: 0\r\n";
                            head("302 Found", extra.to_string())
                        };
                        let _ = socket.write_all(answer.as_bytes()).await;
                        return;
                    }
                    let length = format!("Content-Length: {}\r\n", CONTENT.len());
                    let _ = socket.write_all(head("200 OK", length).as_bytes()).await;
                    for byte in CONTENT {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        let _ = socket.write_all(&[*byte]).await;
                    }
                });
            }
        });
        format!("http://{address}")
    }

    /// REQ-0109: 段の上限は、本文の受け取りには掛けない。
    #[tokio::test]
    async fn a_slow_body_is_not_cut_off_by_the_hop_limit() {
        let configured = Upstream::new("docker.io", trickling_upstream().await);
        let source = OciBlobSource {
            redirect_budget: Duration::from_millis(1000),
            ..OciBlobSource::new()
        };

        let mut body = Vec::new();
        let fetched = crate::cache::BlobSource::fetch_into(
            &source,
            &configured,
            "library/app",
            &digest(),
            &mut body,
        )
        .await;

        fetched.unwrap();
        assert_eq!(body, CONTENT);
    }

    /// REQ-0109: 最初の応答より後は、転送先の応答が始まるまで、合わせて上限で
    /// 打ち切る。
    #[tokio::test]
    async fn slow_hops_are_cut_off() {
        let origin = upstream().await;
        mount(&origin, "GET", &blob(), moved_to("/slow")).await;
        let slow = moved_to("/slow").set_delay(Duration::from_millis(300));
        mount(&origin, "GET", "/slow", slow).await;
        let configured = Upstream::new("docker.io", origin.uri());
        let source = OciBlobSource {
            redirect_budget: Duration::from_millis(450),
            ..OciBlobSource::new()
        };

        let opened = source.open(&configured, "library/app", &digest()).await;

        let error = opened.err().unwrap();
        assert!(chain(&error).contains("時間の上限"), "{}", chain(&error));
    }

    /// REQ-0109: どの種類の転送の応答も追う。
    #[tokio::test]
    async fn every_redirect_status_is_followed() {
        for status in [301, 302, 303, 307, 308] {
            let origin = upstream().await;
            let foreign = MockServer::start().await;
            let location = format!("{}/object", foreign.uri());
            let moved = ResponseTemplate::new(status).insert_header("Location", location.as_str());
            mount(&origin, "GET", &blob(), moved).await;
            mount(&foreign, "GET", "/object", found()).await;

            let (answer, _dir) = requested(&origin, false, None).await;

            assert_eq!(
                (answer.status, answer.body.as_slice()),
                (200, CONTENT),
                "{status}"
            );
        }
    }

    /// blob の取得は、どの段でもこのシステムの名前と版を名乗る。
    #[tokio::test]
    async fn every_fetch_names_this_system() {
        let origin = upstream().await;
        let foreign = MockServer::start().await;
        let location = format!("{}/object", foreign.uri());
        mount(&origin, "GET", &blob(), moved_to(&location)).await;
        mount(&foreign, "GET", "/object", found()).await;

        let (answer, _dir) = requested(&origin, false, None).await;

        assert_eq!(answer.status, 200);
        let agent = concat!("oci-cache/", env!("CARGO_PKG_VERSION"));
        for (server, at) in [(&origin, blob()), (&foreign, "/object".to_string())] {
            let requests = server.received_requests().await.unwrap();
            let fetch = requests
                .iter()
                .find(|r| r.method.as_str() == "GET" && r.url.path() == at)
                .unwrap();
            assert_eq!(fetch.headers["user-agent"], agent, "{at}");
        }
    }

    /// 認証の要らない上流。blob は `/object?signature=hidden` へ移し、`/object` の
    /// 要求には `object` を書いて閉じる。`None` なら何も返さず、接続を保つ。
    async fn raw_upstream(object: Option<&'static str>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buffer = [0; 4096];
                    let read = socket.read(&mut buffer).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
                    let path = request.split_whitespace().nth(1).unwrap_or_default();
                    let answer = if path == "/v2/" {
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                    } else if path.starts_with("/object") {
                        match object {
                            Some(object) => object,
                            None => std::future::pending().await,
                        }
                    } else {
                        "HTTP/1.1 302 Found\r\nConnection: close\r\n\
                         Location: /object?signature=hidden\r\nContent-Length: 0\r\n\r\n"
                    };
                    let _ = socket.write_all(answer.as_bytes()).await;
                });
            }
        });
        format!("http://{address}")
    }

    /// REQ-0109: 転送の後、本文の途中で失敗しても、誤りに URL を含めない。
    #[tokio::test]
    async fn a_failure_in_the_body_does_not_name_the_url() {
        let cut = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 100\r\n\r\nlayer";
        let configured = Upstream::new("docker.io", raw_upstream(Some(cut)).await);

        let opened = OciBlobSource::new()
            .open(&configured, "library/app", &digest())
            .await;
        let failure = opened
            .unwrap()
            .stream
            .filter_map(|chunk| std::future::ready(chunk.err()))
            .next()
            .await;

        let error = failure.expect("本文が途中で切れる");
        assert!(!chain(&error).contains("hidden"), "{}", chain(&error));
    }

    /// REQ-0109: 接続を受けて何も返さない転送先は、段の時間の上限で打ち切る。
    #[tokio::test]
    async fn a_silent_target_is_cut_off() {
        let configured = Upstream::new("docker.io", raw_upstream(None).await);
        let source = OciBlobSource {
            redirect_budget: Duration::from_millis(300),
            ..OciBlobSource::new()
        };

        let opened = tokio::time::timeout(
            Duration::from_secs(5),
            source.open(&configured, "library/app", &digest()),
        )
        .await
        .expect("段の時間の上限で終わる");

        let error = opened.err().unwrap();
        assert!(chain(&error).contains("時間の上限"), "{}", chain(&error));
    }

    /// 接続先の URL が `/` で終わっていても、blob のパスは重ならない。
    #[tokio::test]
    async fn a_trailing_slash_of_the_base_url_is_not_doubled() {
        let origin = MockServer::start().await;
        // 認証の確認と所在の確認は、設定した URL のまま問い合わせる。
        for at in ["//v2/", "//v2/library/app/tags/list"] {
            mount(&origin, "GET", at, ResponseTemplate::new(200)).await;
        }
        mount(&origin, "GET", &blob(), found()).await;
        let dir = tempfile::tempdir().unwrap();
        let base = format!("{}/", origin.uri());
        let config = RoutingConfig {
            upstreams: vec![Upstream::new("docker.io", base)],
            probe_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let app = build_router_shared(Arc::new(AppState::new(config, dir.path())));

        let request = axum::http::Request::builder().uri(blob());
        let response = app
            .oneshot(request.body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status().as_u16(), 200);
    }
}
