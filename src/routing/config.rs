use std::time::Duration;

/// 1つの上流レジストリ。
///
/// `id` はルーティングメモや名前空間ヒント（`?ns=`）との照合に使う識別子
/// （例: `docker.io`）で、`base_url` は実際に問い合わせる先
/// （例: `https://registry-1.docker.io`）。両者を分けているのは、
/// containerd が送る名前空間ヒントの値が実際の接続先ホスト名と
/// 一致するとは限らないため。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub id: String,
    pub base_url: String,
    /// Bearer トークン取得先（`realm`）として信頼するホスト名。
    ///
    /// 未設定なら `base_url` 自身のホストを信頼する。docker.io のように
    /// トークン発行元（`auth.docker.io`）が registry 本体
    /// （`registry-1.docker.io`）と異なるホストの場合に指定する。これが
    /// 無いと、応答に含まれる `realm` を無条件に信頼することになり、
    /// 設定した上流が悪意を持てば任意のホストへリクエストさせられてしまう
    /// （SSRF）。
    pub token_host: Option<String>,
    /// 上流レジストリへの問い合わせに使う認証情報（REQ-0016）。
    ///
    /// 目的は Docker Hub の要求回数制限の緩和に限る。非公開イメージの
    /// 保持を許すものではなく、認証情報なしでは取得できない内容は
    /// 認証情報の有無に関わらず保存しない（REQ-0013 / REQ-0019、
    /// `cache::blob::OciBlobSource::resolve_auth` 参照）。
    pub credentials: Option<UpstreamCredentials>,
}

impl Upstream {
    pub fn new(id: impl Into<String>, base_url: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            base_url: base_url.into(),
            token_host: None,
            credentials: None,
        }
    }

    pub fn with_token_host(mut self, token_host: impl Into<String>) -> Self {
        self.token_host = Some(token_host.into());
        self
    }

    pub fn with_credentials(mut self, credentials: UpstreamCredentials) -> Self {
        self.credentials = Some(credentials);
        self
    }
}

/// 上流レジストリへの問い合わせに使う認証情報（REQ-0016）。
///
/// `Debug` はログ等への漏洩を避けるため `password` を出力しない。
#[derive(Clone, PartialEq, Eq)]
pub struct UpstreamCredentials {
    pub username: String,
    pub password: String,
}

impl UpstreamCredentials {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }
}

impl std::fmt::Debug for UpstreamCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamCredentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// ルーティング解決に使う設定。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingConfig {
    /// 上流レジストリの一覧。問い合わせ順序を兼ねる（REQ-0009）。
    pub upstreams: Vec<Upstream>,
    /// 上流1つあたりの問い合わせを打ち切るまでの時間（REQ-0057 / REQ-0059）。
    pub probe_timeout: Duration,
    /// ネガティブキャッシュ（全上流が不存在を返した記録）の有効期間
    /// （REQ-0004 / REQ-0005）。
    pub negative_cache_ttl: Duration,
}

impl RoutingConfig {
    /// 設定の指紋（REQ-0058 / REQ-0079 / REQ-0080）。
    ///
    /// 上流の並び順に加えて、各上流の接続先を決める属性（`base_url`、
    /// 信頼するトークン発行元 `token_host`）を含める。id を変えずに接続先だけ
    /// 差し替えても、旧い接続先で確かめたメモやタグ→ダイジェストの対応が
    /// 有効期間の間使われ続けないようにするため。資格情報は接続先ではなく、
    /// 平文を永続側へ残したくないので含めない（認証が要る内容は保存もしない:
    /// REQ-0013）。先頭の版数は形式の識別で、旧形式（id の並びだけ）の値とは
    /// 必ず異なるため、旧形式を読んだ時は「変わった」扱いになり破棄される。
    pub fn fingerprint(&self) -> String {
        let mut out = String::from("v2");
        for upstream in &self.upstreams {
            out.push('\u{1e}');
            out.push_str(&upstream.id);
            out.push('\u{0}');
            out.push_str(&upstream.base_url);
            out.push('\u{0}');
            match &upstream.token_host {
                None => out.push('n'),
                Some(host) => {
                    out.push('s');
                    out.push_str(host);
                }
            }
        }
        out
    }

    /// `id` に一致する上流を探す。
    pub fn find(&self, id: &str) -> Option<&Upstream> {
        self.upstreams.iter().find(|upstream| upstream.id == id)
    }
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            // REQ-0008: 初期対応する上流レジストリ
            upstreams: vec![
                Upstream::new("docker.io", "https://registry-1.docker.io")
                    .with_token_host("auth.docker.io"),
                Upstream::new("ghcr.io", "https://ghcr.io"),
                Upstream::new("quay.io", "https://quay.io"),
            ],
            // REQ-0059: 上流問い合わせの既定待ち時間
            probe_timeout: Duration::from_secs(5),
            // REQ-0005: ネガティブキャッシュの既定の有効期間
            negative_cache_ttl: Duration::from_secs(30 * 60),
        }
    }
}
