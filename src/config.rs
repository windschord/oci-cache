//! 設定ファイル（TOML、figment 経由）の読み込み。
//!
//! キー名と既定値は `config.example.toml` に対応する要求 ID 付きで文書化
//! されている。ここでの実装はその雛形をそのまま反映するだけで、既定値を
//! 変える場合は要求レジストリ側を先に直すこと（CLAUDE.md の要求管理ルール）。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use figment::providers::{Env, Format, Toml};
use figment::Figment;
use serde::Deserialize;

use crate::registry_auth::UpstreamTimeouts;
use crate::routing::{RoutingConfig, UpstreamCredentials, DEFAULT_NEGATIVE_CACHE_MAX_ENTRIES};
use crate::server::admin_guard::{
    Cidr, InvalidCidr, DEFAULT_IPV6_PREFIX, MAX_IPV6_PREFIX, MIN_IPV6_PREFIX,
};
use crate::server::ListenerLimits;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("設定ファイル '{path}' を読み込めません{hint}")]
    Load {
        path: PathBuf,
        hint: &'static str,
        #[source]
        source: LoadCause,
    },
    #[error(
        "上流レジストリ '{0}' には対応していません（docker.io / ghcr.io / quay.io のいずれかを指定してください、REQ-0008）"
    )]
    UnknownUpstream(String),
    #[error("'{key}' の値 '{value}' を時間として解釈できません（例: \"5s\" / \"30m\" / \"1h\"）")]
    InvalidDuration { key: &'static str, value: String },
    #[error("'{key}' の値 '{value}' を容量として解釈できません（例: \"50GiB\" / \"500MiB\"。0 は指定できません）")]
    InvalidSize { key: &'static str, value: String },
    #[error("[server] tls_cert と tls_key は両方設定するか、両方省略してください（REQ-0054）")]
    IncompleteTls,
    #[error("設定ファイル '{0}' が見つかりません")]
    NotFound(PathBuf),
    #[error("[admin] token は {MIN_ADMIN_TOKEN_CHARS} 文字以上の、空白を含まない可視 ASCII 文字だけにしてください（REQ-0067）")]
    AdminTokenTooShort,
    #[error("[admin] allowed_sources の {0}（REQ-0086）")]
    InvalidAllowedSource(InvalidCidr),
    #[error("'{key}' は 1 以上 {MAX_CONNECTIONS_LIMIT} 以下の整数にしてください（指定: {value}。REQ-0089 / 0097）")]
    InvalidMaxConnections { key: &'static str, value: i64 },
    #[error("[routing] negative_cache_max_entries は 1 以上 {MAX_NEGATIVE_CACHE_ENTRIES} 以下の整数にしてください（指定: {0}。REQ-0095）")]
    InvalidNegativeCacheEntries(i64),
    #[error("[admin] ipv6_prefix は {MIN_IPV6_PREFIX} 以上 {MAX_IPV6_PREFIX} 以下の整数にしてください（指定: {0}。REQ-0083 / 0084）")]
    InvalidIpv6Prefix(i64),
}

/// 設定の読み込みの誤りの内容。`figment::Error` は、表示にも内部にも、該当する行や
/// 値（トークンやパスワードでありうる）を持つ。そのため保持せず、場所・項目・種類
/// だけを組み立てて持つ。
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct LoadCause(String);

impl From<figment::Error> for LoadCause {
    fn from(err: figment::Error) -> Self {
        let lines: Vec<String> = err.into_iter().map(describe_load_error).collect();
        Self(lines.join(" / "))
    }
}

/// 項目名を末尾に足す。`figment` の経路が既にその名前で終わる時は足さない。
fn push_key(keys: &mut Vec<String>, name: &str) {
    if keys.last().map(String::as_str) != Some(name) {
        keys.push(name.to_string());
    }
}

/// 1件の誤りを、値を含めずに説明する。
fn describe_load_error(err: figment::Error) -> String {
    use figment::error::Kind;

    let mut keys = err.path.clone();
    let kind = match &err.kind {
        // 書式の誤りの文は該当の行を引用するので、先頭の行の位置だけを使う
        Kind::Message(message) => match message
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("TOML parse error at "))
        {
            Some(position) => format!("TOML の書式の誤り（{position}）"),
            None => "値の誤り".to_string(),
        },
        Kind::InvalidType(_, expected) => format!("型の誤り（必要な型: {expected}）"),
        Kind::InvalidValue(_, expected) => format!("値の誤り（必要な値: {expected}）"),
        Kind::InvalidLength(_, expected) => format!("要素の数の誤り（必要な数: {expected}）"),
        Kind::UnknownVariant(_, expected) => {
            format!("選べない値（選べる値: {}）", expected.join(", "))
        }
        Kind::UnknownField(name, _) => {
            push_key(&mut keys, name);
            "知らない項目".to_string()
        }
        Kind::MissingField(name) => {
            push_key(&mut keys, name);
            "項目が無い".to_string()
        }
        Kind::DuplicateField(name) => {
            push_key(&mut keys, name);
            "項目の重複".to_string()
        }
        Kind::ISizeOutOfRange(_) | Kind::USizeOutOfRange(_) => "整数が範囲外".to_string(),
        Kind::Unsupported(_) | Kind::UnsupportedKey(..) => "扱えない型".to_string(),
    };
    let mut text = kind;
    if !keys.is_empty() {
        text = format!("項目 {}: {text}", keys.join("."));
    }
    if let Some(metadata) = &err.metadata {
        text = format!("{text}（指定元: {}）", metadata.name);
    }
    text
}

/// 読み込みの失敗が「文字列のはずの値が数値だった」なら、時間の単位を省いた
/// 指定（環境変数 `…_TIMEOUT=30` や `header_read_timeout = 30`）の可能性が高い。
/// 原因の文だけでは分かりにくいので、書き方を添える。
fn load_hint(source: &figment::Error) -> &'static str {
    if source.to_string().contains("expected a string") {
        "（時間の値は単位つきの文字列で指定してください。例: \"30s\" / \"5m\"。環境変数でも `30s` のように単位を付けます）"
    } else {
        ""
    }
}

/// REQ-0067: 管理用トークンの最小の文字数。
pub const MIN_ADMIN_TOKEN_CHARS: usize = 16;

/// REQ-0089: クライアント向けの待ち受けが同時に保持する接続数の既定の上限。
pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;

/// REQ-0089: 管理用待ち受けが同時に保持する接続数の既定の上限。
pub const DEFAULT_ADMIN_MAX_CONNECTIONS: usize = 64;

/// REQ-0097: クライアント向けの待ち受けで、同じ送信元から同時に保持する接続数の既定の上限。
pub const DEFAULT_MAX_CONNECTIONS_PER_SOURCE: usize = 64;

/// REQ-0097: 管理用待ち受けで、同じ送信元から同時に保持する接続数の既定の上限。
pub const DEFAULT_ADMIN_MAX_CONNECTIONS_PER_SOURCE: usize = 16;

/// REQ-0096: 書き込み・本文の読み取りが進まない接続を打ち切るまでの既定の時間。
pub const DEFAULT_IO_STALL_TIMEOUT_SECS: u64 = 60;

/// REQ-0089: 接続数の上限として指定できる最大値。`Semaphore` が扱える
/// 範囲に収めるのと、桁を間違えた設定（実質無制限）を弾くための上限。
pub const MAX_CONNECTIONS_LIMIT: i64 = 1_000_000;

/// REQ-0095: ネガティブキャッシュの件数の上限として指定できる最大値。
pub const MAX_NEGATIVE_CACHE_ENTRIES: i64 = 1_000_000;

/// REQ-0066: 管理用待ち受けの既定の宛先（ループバック）。
pub const DEFAULT_ADMIN_LISTEN: &str = "127.0.0.1:5001";

/// 管理用待ち受けの設定（REQ-0063 〜 0066）。`[admin] token` が設定されて
/// いる時だけ `Config::admin` に入る（REQ-0065）。
#[derive(Clone)]
pub struct AdminConfig {
    pub listen: String,
    pub token: String,
    /// REQ-0086: 許可する送信元アドレスの範囲。空なら送信元で制限しない。
    pub allowed_sources: Vec<Cidr>,
    /// REQ-0083 / 0084: IPv6 の送信元をまとめる接頭辞長（48〜128、既定 64）。
    pub ipv6_prefix: u8,
    /// REQ-0089: 同時に保持する接続数の上限。
    pub max_connections: usize,
    /// REQ-0097: 同じ送信元から同時に保持する接続数の上限。
    pub max_connections_per_source: usize,
}

/// 秘密の有無だけを `Debug` に出す。
fn redacted(secret: &Option<String>) -> Option<&'static str> {
    secret.as_ref().map(|_| "<redacted>")
}

impl std::fmt::Debug for AdminConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminConfig")
            .field("listen", &self.listen)
            .field("token", &"<redacted>")
            .field("allowed_sources", &self.allowed_sources)
            .field("ipv6_prefix", &self.ipv6_prefix)
            .field("max_connections", &self.max_connections)
            .field(
                "max_connections_per_source",
                &self.max_connections_per_source,
            )
            .finish()
    }
}

/// 起動に使う、読み込み済みの設定一式。
pub struct Config {
    pub listen: String,
    /// `Some((cert, key))` なら TLS で待ち受ける（REQ-0054）。
    pub tls: Option<(PathBuf, PathBuf)>,
    pub routing: RoutingConfig,
    /// REQ-0095: ネガティブキャッシュに保持する件数の上限（既定 10,000）。
    pub negative_cache_max_entries: usize,
    /// REQ-0018: タグ参照マニフェストの有効期間（既定は REQ-0015 の 30 分）。
    /// REQ-0112 / REQ-0113: 上流のエラーを記録する時間（0 なら記録しない）。
    pub upstream_error_ttl: Duration,
    pub tag_manifest_ttl: Duration,
    /// REQ-0087: 上流から受け取るマニフェストの大きさの上限（バイト。既定 4 MiB）。
    pub max_manifest_size: u64,
    /// REQ-0046: 強制再取得の抑止時間（既定 60 秒）。
    pub force_refresh_cooldown: Duration,
    /// REQ-0020: OCI Image Layout の保存先。
    pub storage_path: PathBuf,
    /// REQ-0027: 保存領域の上限（バイト）。`None` なら REQ-0026 の既定
    /// （保存先ファイルシステムの全容量の 50 パーセント）。
    pub storage_capacity: Option<u64>,
    /// REQ-0094: 参照されないタグの記録を保持する期間（既定 30 日）。
    pub tag_retention: Duration,
    /// REQ-0063 〜 0066: 管理用待ち受け。トークン未設定なら `None`
    /// （待ち受けを開始しない。REQ-0065）。
    pub admin: Option<AdminConfig>,
    /// REQ-0089: 待ち受けの期限と上限（クライアント向け・管理用で期限は共通）。
    pub listener: ListenerLimits,
    /// REQ-0090: 上流との通信の期限。
    pub upstream_timeouts: UpstreamTimeouts,
    /// 秘密を書いた設定ファイルを、所有者とグループ以外も読める（起動時に警告する）。
    pub secrets_exposed: bool,
    /// TLS の秘密鍵のファイルを、所有者とグループ以外も読める（同じく警告する）。
    pub tls_key_exposed: bool,
}

impl Config {
    /// `path` の TOML を読み、環境変数（`OCI_CACHE_<SECTION>__<KEY>`）で
    /// 上書きして構築する。
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        // `Toml::file` は指定したファイルが無くても空の辞書として扱い、
        // 既定値だけで抽出を成功させてしまう。`--config` のパスを打ち間違え
        // たり作業ディレクトリが想定と違ったりした場合、TLS 設定を含む
        // ファイルの指定ごと無視されて平文 HTTP で起動してしまう
        // （CodeRabbit レビュー指摘）。existence を明示的に確認する。
        if !path.is_file() {
            return Err(ConfigError::NotFound(path.to_path_buf()));
        }

        let raw: RawConfig = Figment::new()
            .merge(Toml::file(path))
            .merge(Env::prefixed("OCI_CACHE_").split("__"))
            .extract()
            .map_err(|source| ConfigError::Load {
                path: path.to_path_buf(),
                hint: load_hint(&source),
                source: source.into(),
            })?;

        let tls = match (&raw.server.tls_cert, &raw.server.tls_key) {
            (Some(cert), Some(key)) => Some((cert.clone(), key.clone())),
            (None, None) => None,
            _ => return Err(ConfigError::IncompleteTls),
        };

        // 不正な CIDR は、トークンの有無によらず起動を失敗させる（REQ-0086）。
        let allowed_sources = raw
            .admin
            .allowed_sources
            .iter()
            .map(|text| text.parse::<Cidr>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(ConfigError::InvalidAllowedSource)?;

        // 範囲外の接頭辞長も、トークンの有無によらず起動を失敗させる。
        let ipv6_prefix = u8::try_from(raw.admin.ipv6_prefix)
            .ok()
            .filter(|p| (MIN_IPV6_PREFIX..=MAX_IPV6_PREFIX).contains(p))
            .ok_or(ConfigError::InvalidIpv6Prefix(raw.admin.ipv6_prefix))?;

        // 範囲外の上限も、トークンの有無によらず起動を失敗させる（REQ-0089）。
        max_connections("admin.max_connections", raw.admin.max_connections)?;
        max_connections(
            "admin.max_connections_per_source",
            raw.admin.max_connections_per_source,
        )?;

        let admin = match raw.admin.token.as_deref() {
            None => None,
            Some(token) => {
                // `Authorization` ヘッダで送れるのは可視 ASCII だけ（`HeaderValue::to_str`
                // は非 ASCII を拒否する）。非 ASCII のトークンを設定で通すと、正しい値を
                // 送っても常に 401 になり、原因が分からない。空白や制御文字も、貼り付け
                // の際の改行の混入になりやすいため受け付けない。
                let valid = token.chars().count() >= MIN_ADMIN_TOKEN_CHARS
                    && token.chars().all(|c| c.is_ascii_graphic());
                if !valid {
                    return Err(ConfigError::AdminTokenTooShort);
                }
                Some(AdminConfig {
                    listen: raw.admin.listen.clone(),
                    token: token.to_string(),
                    allowed_sources,
                    ipv6_prefix,
                    max_connections: max_connections(
                        "admin.max_connections",
                        raw.admin.max_connections,
                    )?,
                    max_connections_per_source: max_connections(
                        "admin.max_connections_per_source",
                        raw.admin.max_connections_per_source,
                    )?,
                })
            }
        };

        Ok(Self {
            secrets_exposed: readable_by_others(path) && file_has_secrets(path),
            tls_key_exposed: tls.as_ref().is_some_and(|(_, key)| readable_by_others(key)),
            listen: raw.server.listen.clone(),
            tls,
            routing: raw.routing_config()?,
            negative_cache_max_entries: usize::try_from(raw.routing.negative_cache_max_entries)
                .ok()
                .filter(|n| (1..=MAX_NEGATIVE_CACHE_ENTRIES as usize).contains(n))
                .ok_or(ConfigError::InvalidNegativeCacheEntries(
                    raw.routing.negative_cache_max_entries,
                ))?,
            upstream_error_ttl: parse_duration(
                "cache.upstream_error_ttl",
                &raw.cache.upstream_error_ttl,
            )?,
            tag_manifest_ttl: parse_duration(
                "cache.tag_manifest_ttl",
                &raw.cache.tag_manifest_ttl,
            )?,
            max_manifest_size: parse_size("cache.max_manifest_size", &raw.cache.max_manifest_size)?,
            force_refresh_cooldown: parse_duration(
                "ui.force_refresh_cooldown",
                &raw.ui.force_refresh_cooldown,
            )?,
            storage_path: PathBuf::from(&raw.storage.path),
            storage_capacity: raw
                .storage
                .capacity
                .as_deref()
                .map(|value| parse_size("storage.capacity", value))
                .transpose()?,
            tag_retention: tag_retention("storage.tag_retention", &raw.storage.tag_retention)?,
            admin,
            listener: ListenerLimits {
                header_read_timeout: positive_duration(
                    "server.header_read_timeout",
                    &raw.server.header_read_timeout,
                )?,
                max_connections: max_connections(
                    "server.max_connections",
                    raw.server.max_connections,
                )?,
                io_stall_timeout: positive_duration(
                    "server.io_stall_timeout",
                    &raw.server.io_stall_timeout,
                )?,
                max_connections_per_source: max_connections(
                    "server.max_connections_per_source",
                    raw.server.max_connections_per_source,
                )?,
                ..ListenerLimits::default()
            },
            upstream_timeouts: UpstreamTimeouts {
                connect: positive_duration(
                    "upstream.connect_timeout",
                    &raw.upstream.connect_timeout,
                )?,
                read: positive_duration("upstream.read_timeout", &raw.upstream.read_timeout)?,
            },
        })
    }
}

/// `path` が、所有者とグループ以外にも読める権限か（Unix だけで判定する）。
fn readable_by_others(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o004 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// 設定ファイル自体（環境変数を除く）に、トークンや認証情報が書かれているか。項目が
/// あるかだけを見る。型が違う値や足りない項目は、環境変数が直したり補ったりするので、
/// ファイルだけで全体を解釈できることを条件にしない。
fn file_has_secrets(path: &Path) -> bool {
    let file = Figment::from(Toml::file(path));
    let has_token = file.find_value("admin.token").is_ok();
    let has_auth = file.find_value("upstreams").is_ok_and(|upstreams| {
        upstreams.as_dict().is_some_and(|entries| {
            entries
                .values()
                .any(|entry| entry.as_dict().is_some_and(|e| e.contains_key("auth")))
        })
    });
    has_token || has_auth
}

/// `figment` がそのまま deserialize する構造体。TOML の文字列をそのまま
/// 持ち、時間の解釈（`parse_duration`）と上流の解決（`routing_config`）は
/// 別途行う。figment は複数の provider を merge した結果にまとめて
/// deserialize するため、ここで `Duration` 等へ直接変換する
/// `#[serde(deserialize_with = ...)]` を書いても provider 間の上書き
/// （TOML → 環境変数）より前に失敗してしまい、個々の値を環境変数で
/// 上書きする余地がなくなる。
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawConfig {
    server: RawServer,
    routing: RawRouting,
    cache: RawCache,
    storage: RawStorage,
    ui: RawUi,
    admin: RawAdmin,
    /// `[upstream]`（REQ-0090）。複数形の `[upstreams."<id>".auth]` とは別。
    upstream: RawUpstreamTimeouts,
    /// `[upstreams."<id>".auth]`（REQ-0016）。
    upstreams: HashMap<String, RawUpstreamEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct RawServer {
    listen: String,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    /// REQ-0089。
    header_read_timeout: String,
    /// REQ-0089。
    max_connections: i64,
    /// REQ-0096。
    io_stall_timeout: String,
    /// REQ-0097。
    max_connections_per_source: i64,
}

impl Default for RawServer {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:5000".to_string(),
            tls_cert: None,
            tls_key: None,
            header_read_timeout: "30s".to_string(),
            max_connections: DEFAULT_MAX_CONNECTIONS as i64,
            io_stall_timeout: format!("{DEFAULT_IO_STALL_TIMEOUT_SECS}s"),
            max_connections_per_source: DEFAULT_MAX_CONNECTIONS_PER_SOURCE as i64,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct RawRouting {
    upstreams: Vec<String>,
    probe_timeout: String,
    negative_cache_ttl: String,
    /// REQ-0095。
    negative_cache_max_entries: i64,
}

impl Default for RawRouting {
    fn default() -> Self {
        Self {
            // REQ-0008: 初期対応する上流レジストリの既定順序
            upstreams: vec![
                "docker.io".to_string(),
                "ghcr.io".to_string(),
                "quay.io".to_string(),
            ],
            probe_timeout: "5s".to_string(),
            negative_cache_ttl: "30m".to_string(),
            negative_cache_max_entries: DEFAULT_NEGATIVE_CACHE_MAX_ENTRIES as i64,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct RawCache {
    tag_manifest_ttl: String,
    /// REQ-0087。
    max_manifest_size: String,
    /// REQ-0113。0 なら記録しない。
    upstream_error_ttl: String,
}

impl Default for RawCache {
    fn default() -> Self {
        Self {
            tag_manifest_ttl: "30m".to_string(),
            max_manifest_size: "4MiB".to_string(),
            upstream_error_ttl: "1m".to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawStorage {
    path: String,
    /// REQ-0027。省略すると REQ-0026 の既定。
    capacity: Option<String>,
    /// REQ-0094。
    tag_retention: String,
}

impl Default for RawStorage {
    fn default() -> Self {
        Self {
            path: "./data".to_string(),
            capacity: None,
            tag_retention: "30d".to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct RawUi {
    force_refresh_cooldown: String,
}

impl Default for RawUi {
    fn default() -> Self {
        Self {
            force_refresh_cooldown: "60s".to_string(),
        }
    }
}

/// `[admin]`（REQ-0063 〜 0067）。`token` が無ければ管理用待ち受けは無効。
/// 環境変数 `OCI_CACHE_ADMIN__TOKEN` でも与えられる（トークンを設定
/// ファイルに書かずに済む）。
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawAdmin {
    listen: String,
    token: Option<String>,
    /// REQ-0086。環境変数では `OCI_CACHE_ADMIN__ALLOWED_SOURCES='["10.0.0.0/8"]'`。
    allowed_sources: Vec<String>,
    /// REQ-0083 / 0084。環境変数では `OCI_CACHE_ADMIN__IPV6_PREFIX=64`。
    ipv6_prefix: i64,
    /// REQ-0089。環境変数では `OCI_CACHE_ADMIN__MAX_CONNECTIONS=64`。
    max_connections: i64,
    /// REQ-0097。環境変数では `OCI_CACHE_ADMIN__MAX_CONNECTIONS_PER_SOURCE=16`。
    max_connections_per_source: i64,
}

impl std::fmt::Debug for RawAdmin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawAdmin")
            .field("listen", &self.listen)
            .field("token", &redacted(&self.token))
            .field("allowed_sources", &self.allowed_sources)
            .finish_non_exhaustive()
    }
}

/// `[upstream]`（REQ-0090）。
#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawUpstreamTimeouts {
    connect_timeout: String,
    read_timeout: String,
}

impl Default for RawUpstreamTimeouts {
    fn default() -> Self {
        Self {
            connect_timeout: "10s".to_string(),
            read_timeout: "60s".to_string(),
        }
    }
}

impl Default for RawAdmin {
    fn default() -> Self {
        Self {
            listen: DEFAULT_ADMIN_LISTEN.to_string(),
            token: None,
            allowed_sources: Vec::new(),
            ipv6_prefix: i64::from(DEFAULT_IPV6_PREFIX),
            max_connections: DEFAULT_ADMIN_MAX_CONNECTIONS as i64,
            max_connections_per_source: DEFAULT_ADMIN_MAX_CONNECTIONS_PER_SOURCE as i64,
        }
    }
}

#[derive(Debug, Deserialize, Default)]
struct RawUpstreamEntry {
    auth: Option<RawUpstreamAuth>,
}

#[derive(Deserialize)]
struct RawUpstreamAuth {
    username: String,
    password: String,
}

impl std::fmt::Debug for RawUpstreamAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawUpstreamAuth")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// `id`（例: `"docker.io"`）に対応する認証情報を環境変数から直接読む。
///
/// `figment` の `Env` provider は `__` をキーの階層区切りとして使うが、
/// `.` も（TOML のドット付きキーと同じ扱いで）階層区切りとして解釈する
/// ため、`OCI_CACHE_UPSTREAMS__DOCKER.IO__AUTH__USERNAME` のような変数名
/// は `upstreams.docker.io.auth.username` ではなく
/// `upstreams.docker.io.auth.username` の経路の途中で `"docker"` と
/// `"io"` に分かれてしまい、`routing_config` が `upstreams.get("docker.io")`
/// で引いても見つからない（CodeRabbit レビュー指摘。実測で確認済み）。
/// `id` を含む変数名はここで `std::env::var` を直接呼んで組み立て、
/// `figment` の階層解釈を経由しない。
fn env_credentials(id: &str) -> Option<UpstreamCredentials> {
    let key = id.replace(['.', '-'], "_").to_uppercase();
    let username = std::env::var(format!("OCI_CACHE_AUTH_{key}_USERNAME")).ok();
    let password = std::env::var(format!("OCI_CACHE_AUTH_{key}_PASSWORD")).ok();
    match (username, password) {
        (Some(username), Some(password)) => Some(UpstreamCredentials::new(username, password)),
        _ => None,
    }
}

impl RawConfig {
    /// REQ-0009: 設定順序を上流への問い合わせ順序とする。REQ-0008 により
    /// 対応する上流は固定の3つなので、既定の `RoutingConfig` から
    /// `base_url` / `token_host` を引き、順序と認証情報だけを設定で
    /// 上書きする。
    fn routing_config(&self) -> Result<RoutingConfig, ConfigError> {
        let known = RoutingConfig::default();
        let mut upstreams = Vec::with_capacity(self.routing.upstreams.len());
        for id in &self.routing.upstreams {
            let mut upstream = known
                .find(id)
                .cloned()
                .ok_or_else(|| ConfigError::UnknownUpstream(id.clone()))?;
            if let Some(credentials) = env_credentials(id).or_else(|| {
                self.upstreams
                    .get(id)
                    .and_then(|entry| entry.auth.as_ref())
                    .map(|auth| {
                        UpstreamCredentials::new(auth.username.clone(), auth.password.clone())
                    })
            }) {
                upstream = upstream.with_credentials(credentials);
            }
            upstreams.push(upstream);
        }
        Ok(RoutingConfig {
            upstreams,
            probe_timeout: parse_duration("routing.probe_timeout", &self.routing.probe_timeout)?,
            negative_cache_ttl: parse_duration(
                "routing.negative_cache_ttl",
                &self.routing.negative_cache_ttl,
            )?,
        })
    }
}

/// 期限として 0 は意味を持たない（即座に切れる）ので、0 は設定の誤りとして拒否する。
fn positive_duration(key: &'static str, value: &str) -> Result<Duration, ConfigError> {
    let duration = parse_duration(key, value)?;
    if duration.is_zero() {
        return Err(ConfigError::InvalidDuration {
            key,
            value: value.to_string(),
        });
    }
    Ok(duration)
}

/// 接続数の上限を検査する（1 以上 `MAX_CONNECTIONS_LIMIT` 以下）。
fn max_connections(key: &'static str, value: i64) -> Result<usize, ConfigError> {
    if (1..=MAX_CONNECTIONS_LIMIT).contains(&value) {
        Ok(value as usize)
    } else {
        Err(ConfigError::InvalidMaxConnections { key, value })
    }
}

/// タグの記録の保持期間（REQ-0094）。日（`d`）でも指定できる。短すぎると使っている
/// タグまで外れ、長すぎるのは書き誤りとみなして、1 日以上 3650 日以下に限る。
fn tag_retention(key: &'static str, value: &str) -> Result<Duration, ConfigError> {
    const DAY: u64 = 24 * 60 * 60;
    let invalid = || ConfigError::InvalidDuration {
        key,
        value: value.to_string(),
    };
    let duration = match value.trim().strip_suffix('d') {
        Some(days) => {
            let days: u64 = days.parse().map_err(|_| invalid())?;
            Duration::from_secs(days.checked_mul(DAY).ok_or_else(invalid)?)
        }
        None => parse_duration(key, value)?,
    };
    if !(DAY..=3650 * DAY).contains(&duration.as_secs()) {
        return Err(invalid());
    }
    Ok(duration)
}

/// `"5s"` / `"30m"` / `"1h"` のような単位付きの時間表現を解釈する。単位を
/// 省略した場合は秒として扱う。`humantime` 等の追加の crate は依存に無い
/// （技術スタックの表に無い依存を増やさない方針）ため、設定ファイルの雛形
/// が使う範囲の単位だけをここで素朴に扱う。
fn parse_duration(key: &'static str, value: &str) -> Result<Duration, ConfigError> {
    let invalid = || ConfigError::InvalidDuration {
        key,
        value: value.to_string(),
    };
    let value = value.trim();
    let (digits, unit_secs) = if let Some(prefix) = value.strip_suffix('h') {
        (prefix, 3_600)
    } else if let Some(prefix) = value.strip_suffix('m') {
        (prefix, 60)
    } else if let Some(prefix) = value.strip_suffix('s') {
        (prefix, 1)
    } else {
        (value, 1)
    };
    let amount: u64 = digits.parse().map_err(|_| invalid())?;
    let secs = amount.checked_mul(unit_secs).ok_or_else(invalid)?;
    Ok(Duration::from_secs(secs))
}

/// `"50GiB"` 形式の容量をバイトに直す。単位は B / KiB / MiB / GiB / TiB
/// （1024 進。単位を省略するとバイト）。0 は上限として意味を成さない（何も保存
/// できない）ため受け付けない。
fn parse_size(key: &'static str, value: &str) -> Result<u64, ConfigError> {
    let invalid = || ConfigError::InvalidSize {
        key,
        value: value.to_string(),
    };
    let value = value.trim();
    let split = value
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(value.len());
    let (digits, unit) = value.split_at(split);
    let multiplier: u64 = match unit.trim() {
        "" | "B" => 1,
        "KiB" => 1 << 10,
        "MiB" => 1 << 20,
        "GiB" => 1 << 30,
        "TiB" => 1 << 40,
        _ => return Err(invalid()),
    };
    let amount: u64 = digits.parse().map_err(|_| invalid())?;
    match amount.checked_mul(multiplier) {
        Some(bytes) if bytes > 0 => Ok(bytes),
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 秘密（トークン・パスワード）は `Debug` の出力に含めない。
    #[test]
    fn debug_output_hides_secrets() {
        let raw: RawConfig = Figment::new()
            .merge(Toml::string(
                "[admin]\ntoken = \"sekret-token-0123456\"\n\
                 [upstreams.\"docker.io\".auth]\nusername = \"user\"\npassword = \"sekret-pass\"\n",
            ))
            .extract()
            .unwrap();
        let admin = AdminConfig {
            listen: String::new(),
            token: "sekret-token-0123456".to_string(),
            allowed_sources: Vec::new(),
            ipv6_prefix: 64,
            max_connections: 1,
            max_connections_per_source: 1,
        };
        let output = format!("{raw:?}{admin:?}");
        assert!(!output.contains("sekret"), "{output}");
        assert!(output.contains("user"), "{output}");
    }

    #[test]
    fn parses_seconds_minutes_and_hours() {
        assert_eq!(parse_duration("k", "5s").unwrap(), Duration::from_secs(5));
        assert_eq!(
            parse_duration("k", "30m").unwrap(),
            Duration::from_secs(30 * 60)
        );
        assert_eq!(
            parse_duration("k", "1h").unwrap(),
            Duration::from_secs(3_600)
        );
    }

    #[test]
    fn treats_bare_number_as_seconds() {
        assert_eq!(parse_duration("k", "42").unwrap(), Duration::from_secs(42));
    }

    #[test]
    fn rejects_unparseable_duration() {
        assert!(parse_duration("k", "soon").is_err());
    }

    #[test]
    fn routing_config_resolves_known_upstreams_in_configured_order() {
        let raw = RawConfig {
            routing: RawRouting {
                upstreams: vec!["quay.io".to_string(), "docker.io".to_string()],
                ..RawRouting::default()
            },
            ..RawConfig::default()
        };
        let config = raw.routing_config().unwrap();
        let ids: Vec<&str> = config.upstreams.iter().map(|u| u.id.as_str()).collect();
        assert_eq!(ids, vec!["quay.io", "docker.io"]);
    }

    #[test]
    fn routing_config_rejects_unknown_upstream() {
        let raw = RawConfig {
            routing: RawRouting {
                upstreams: vec!["example.com".to_string()],
                ..RawRouting::default()
            },
            ..RawConfig::default()
        };
        assert!(matches!(
            raw.routing_config(),
            Err(ConfigError::UnknownUpstream(id)) if id == "example.com"
        ));
    }

    #[test]
    fn routing_config_applies_configured_credentials() {
        let mut upstreams = HashMap::new();
        upstreams.insert(
            "docker.io".to_string(),
            RawUpstreamEntry {
                auth: Some(RawUpstreamAuth {
                    username: "alice".to_string(),
                    password: "secret".to_string(),
                }),
            },
        );
        let raw = RawConfig {
            routing: RawRouting {
                upstreams: vec!["docker.io".to_string()],
                ..RawRouting::default()
            },
            upstreams,
            ..RawConfig::default()
        };
        let config = raw.routing_config().unwrap();
        let credentials = config.upstreams[0].credentials.as_ref().unwrap();
        assert_eq!(credentials.username, "alice");
        assert_eq!(credentials.password, "secret");
    }

    /// CodeRabbit レビュー指摘: `Toml::file` は指定したファイルが無くても
    /// 空の辞書として扱い、既定値だけで抽出を成功させてしまう。
    /// `--config` のパスを打ち間違えると、TLS 設定を含むファイルの指定
    /// ごと無視されて平文 HTTP で起動してしまっていた。
    #[test]
    fn load_fails_when_config_file_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist.toml");
        assert!(matches!(
            Config::load(&missing),
            Err(ConfigError::NotFound(path)) if path == missing
        ));
    }

    /// CodeRabbit レビュー指摘: `RawStorage` が `capacity` を受け付けず
    /// 無視するだけでは、「書いても効かない」ことがエラーにならず伝わらない。
    /// `deny_unknown_fields` で明示的に拒否する。
    #[test]
    fn load_rejects_unknown_storage_key() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        std::fs::write(&config_path, "[storage]\ncapasity = \"50GiB\"\n").unwrap();
        assert!(matches!(
            Config::load(&config_path),
            Err(ConfigError::Load { .. })
        ));
    }

    /// REQ-0027: `[storage] capacity` を読み、省略すれば既定（`None`）になる。
    #[test]
    fn load_reads_storage_capacity() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        std::fs::write(&config_path, "[storage]\ncapacity = \"2GiB\"\n").unwrap();
        assert_eq!(
            Config::load(&config_path).unwrap().storage_capacity,
            Some(2 << 30)
        );
        std::fs::write(&config_path, "[storage]\npath = \"./data\"\n").unwrap();
        assert_eq!(Config::load(&config_path).unwrap().storage_capacity, None);
    }

    #[test]
    fn load_rejects_an_unusable_storage_capacity() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        for bad in ["0", "0GiB", "50GB", "abc", "-1GiB", "", "99999999999TiB"] {
            std::fs::write(&config_path, format!("[storage]\ncapacity = \"{bad}\"\n")).unwrap();
            assert!(
                matches!(
                    Config::load(&config_path),
                    Err(ConfigError::InvalidSize { .. })
                ),
                "{bad:?} を受け付けた"
            );
        }
    }

    #[test]
    fn parses_binary_size_units() {
        assert_eq!(parse_size("k", "512").unwrap(), 512);
        assert_eq!(parse_size("k", "512B").unwrap(), 512);
        assert_eq!(parse_size("k", "1KiB").unwrap(), 1024);
        assert_eq!(parse_size("k", "500MiB").unwrap(), 500 << 20);
        assert_eq!(parse_size("k", "50GiB").unwrap(), 50 << 30);
        assert_eq!(parse_size("k", " 1TiB ").unwrap(), 1 << 40);
    }

    /// `OCI_CACHE_UPSTREAMS__DOCKER.IO__AUTH__PASSWORD` のような環境変数は
    /// `.` が figment の階層区切りと衝突して適用されない
    /// （CodeRabbit レビュー指摘。実測で確認済み）。`id` を直接埋め込んだ
    /// 変数名で読む `env_credentials` が正しく拾えることを確かめる。
    #[test]
    fn env_credentials_reads_dotted_upstream_id() {
        // `cargo test` はテストを並行実行するため、同じ環境変数名を使う
        // `env_credentials_override_toml_auth_in_routing_config` と衝突
        // しないよう、ここだけ架空の ID を使う（docker.io 等の既知の ID は
        // そちらのテストに譲る）。
        const USERNAME_KEY: &str = "OCI_CACHE_AUTH_EXAMPLE_IO_USERNAME";
        const PASSWORD_KEY: &str = "OCI_CACHE_AUTH_EXAMPLE_IO_PASSWORD";
        std::env::set_var(USERNAME_KEY, "env-alice");
        std::env::set_var(PASSWORD_KEY, "env-secret");

        let credentials = env_credentials("example.io");

        std::env::remove_var(USERNAME_KEY);
        std::env::remove_var(PASSWORD_KEY);

        let credentials = credentials.expect("環境変数から認証情報を読めなかった");
        assert_eq!(credentials.username, "env-alice");
        assert_eq!(credentials.password, "env-secret");
    }

    /// 環境変数の認証情報は TOML の設定より優先される。
    #[test]
    fn env_credentials_override_toml_auth_in_routing_config() {
        const USERNAME_KEY: &str = "OCI_CACHE_AUTH_DOCKER_IO_USERNAME";
        const PASSWORD_KEY: &str = "OCI_CACHE_AUTH_DOCKER_IO_PASSWORD";
        std::env::set_var(USERNAME_KEY, "env-alice");
        std::env::set_var(PASSWORD_KEY, "env-secret");

        let mut upstreams = HashMap::new();
        upstreams.insert(
            "docker.io".to_string(),
            RawUpstreamEntry {
                auth: Some(RawUpstreamAuth {
                    username: "toml-alice".to_string(),
                    password: "toml-secret".to_string(),
                }),
            },
        );
        let raw = RawConfig {
            routing: RawRouting {
                upstreams: vec!["docker.io".to_string()],
                ..RawRouting::default()
            },
            upstreams,
            ..RawConfig::default()
        };
        let config = raw.routing_config();

        std::env::remove_var(USERNAME_KEY);
        std::env::remove_var(PASSWORD_KEY);

        let credentials = config.unwrap().upstreams[0].credentials.clone().unwrap();
        assert_eq!(credentials.username, "env-alice");
        assert_eq!(credentials.password, "env-secret");
    }
}
