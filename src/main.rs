//! oci-cache — 複数の上流レジストリに対応する、パス透過なプルスルーキャッシュ。
//!
//! 起動は `--config <path>` で指定した TOML 設定ファイルを読む
//! （雛形は `config.example.toml`、読み込みは `oci_cache::config::Config::load`）。
//!
//! 実装の進め方は `CLAUDE.md` と `docs/requirements/generated/traceability.md` を
//! 参照すること。クライアント向け HTTP サーバー（`oci_cache::server`）・
//! ルーティング（`oci_cache::routing`）・取得と保存（`oci_cache::cache`）・
//! Web UI と観測（`oci_cache::ui`）はいずれも実装済みで、ここではそれらを
//! 設定ファイルから組み立てて実際に起動するだけを担う。
//!
//! blob の取得・保存と参照の記録は `oci_cache::storage::Layout` を通り、
//! 容量による退避・回収・索引の最適化は、起動時に開始する定期メンテナンス
//! （`AppState::spawn_maintenance`）が行う。

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::ExitCode;

use oci_cache::config::Config;
use oci_cache::server::{
    build_admin_router_with_sources, build_router_shared, serve_with_limits, AppState,
    ListenerLimits,
};

#[tokio::main]
async fn main() -> ExitCode {
    // 配布物の版をタグと突き合わせるため（docs/release.md）、設定の読み込みや
    // ログの初期化より前に答えて終わる。引数が `--version` 単独のときだけ扱い、
    // 他の引数との組み合わせは従来どおり `parse_args` が拒否する
    let args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(args.as_slice(), [flag] if flag == "--version" || flag == "-V") {
        println!("oci-cache {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    // `RUST_LOG` が未設定なら info 以上を出す（未設定のままだと既定は ERROR だけで、
    // ファイル記述子の不足や accept の失敗などの警告が運用者に見えない）。
    // 値が不正なときも info にする。
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let config_path = match parse_args(args.into_iter()) {
        Ok(path) => path,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::FAILURE;
        }
    };

    let config = match Config::load(&config_path) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("oci-cache: 設定の読み込みに失敗しました: {err}");
            // `ConfigError::Load` が保持する `figment::Error`（構文エラーや
            // 型の不一致の詳細）は `source()` を辿らないと出力されない。
            // これを出さないと、設定ファイルのどこが悪いのか運用者に
            // 伝わらない（CodeRabbit レビュー指摘）。
            let mut cause = std::error::Error::source(&err);
            while let Some(source) = cause {
                eprintln!("  原因: {source}");
                cause = source.source();
            }
            return ExitCode::FAILURE;
        }
    };

    if config.secrets_exposed {
        tracing::warn!(
            path = %config_path.display(),
            "トークンや認証情報を含む設定ファイルを、他の利用者も読めます。権限を 0600 か 0640 にしてください"
        );
    }

    if config.tls_key_exposed {
        tracing::warn!(
            "TLS の秘密鍵のファイルを、他の利用者も読めます。権限を 0600 か 0640 にしてください"
        );
    }

    match run(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("oci-cache: {err}");
            ExitCode::FAILURE
        }
    }
}

/// `--config <path>` だけを受け付ける（`--version` は `main` が先に処理する）。待ち受け先やログの詳細といった他の
/// 項目に CLI オプションを設けていないのは、それらが設定ファイル
/// （figment 経由）の役割であり、CLI 引数と設定ファイルで同じ内容を
/// 二重に扱わないようにするため。
///
/// 不明な引数や `--config` の重複は拒否する。黙って無視すると、運用者が
/// 指定したつもりの内容（例: 誤って付けた `--listen`）が実際には何の
/// 効果も持たないまま起動してしまう（CodeRabbit レビュー指摘）。
fn parse_args(mut args: impl Iterator<Item = String>) -> Result<PathBuf, String> {
    let mut config_path = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                if config_path.is_some() {
                    return Err("--config は一度だけ指定してください".to_string());
                }
                let path = args
                    .next()
                    .ok_or_else(|| "--config には設定ファイルのパスが必要です".to_string())?;
                config_path = Some(PathBuf::from(path));
            }
            other => {
                return Err(format!(
                    "不明な引数です: {other}\n使い方: oci-cache --config <path> | --version"
                ));
            }
        }
    }
    config_path.ok_or_else(|| "使い方: oci-cache --config <path> | --version".to_string())
}

async fn run(config: Config) -> std::io::Result<()> {
    // REQ-0089: 接続数の上限が、ファイル記述子の上限（soft）より先に尽きるよう、
    // 起動時に soft を hard まで引き上げ、なお足りなければ警告する。
    oci_cache::server::fd_limit::prepare(
        config.listener.max_connections
            + config
                .admin
                .as_ref()
                .map_or(0, |admin| admin.max_connections),
    );
    let state = AppState::from_config(&config).map_err(std::io::Error::other)?;
    // 壊れた索引（`index.redb`）は、上の組み立てで作り直し済み（REQ-0105）。
    // REQ-0098 / REQ-0099: 壊れた保存内容を、配信を始める前に退け、捨てる。
    state.repair_storage().await;
    // REQ-0088: この版より前に保存された内容を、マニフェストとして記録する。
    // 配信を始める前に済ませる（記録が無いと、保存済みでも上流へ取り直しになる）。
    match state.backfill_manifest_records().await {
        Ok(0) => {}
        Ok(recorded) => tracing::info!(recorded, "保存済みのマニフェストを記録しました"),
        Err(err) => tracing::warn!(
            %err,
            "保存済みのマニフェストを記録できませんでした。該当する内容は上流から取り直します"
        ),
    }
    let state = std::sync::Arc::new(state);
    // REQ-0093 / REQ-0101: 登録済みのタグとリポジトリの拒否について、手元の内容から
    // 分かる分の拒否を、配信を始める前に揃える。
    state
        .derive_denials()
        .await
        .map_err(std::io::Error::other)?;
    // REQ-0074 / REQ-0081: 退避・回収・索引の最適化を、要求の処理とは別に定期実行する。
    let _maintenance = state.spawn_maintenance(oci_cache::storage::MaintenanceSchedule::default());
    // REQ-0099 / REQ-0102: 上流からの取り直しは待ち受けを遅らせず、裏で行う。
    let repair = state.spawn_repair(oci_cache::server::RepairSchedule::default(), None);
    let app = build_router_shared(state.clone());

    let listener = TcpListener::bind(&config.listen)?;
    tracing::info!(
        listen = %config.listen,
        tls = config.tls.is_some(),
        "oci-cache: 待ち受けを開始します"
    );

    // REQ-0063 / REQ-0065: 管理用待ち受けは、管理用トークンが設定されている
    // 時だけ開く。クライアント向けとは別のソケットで受け付ける。
    let admin = match config.admin {
        Some(admin_config) => {
            let admin_listener = TcpListener::bind(&admin_config.listen)?;
            let loopback = admin_listener
                .local_addr()
                .map(|addr| addr.ip().is_loopback())
                .unwrap_or(false);
            if !loopback && config.tls.is_none() {
                tracing::warn!(
                    listen = %admin_config.listen,
                    "管理用待ち受けがループバック以外で、TLS も無効です。管理用トークンが平文で流れます"
                );
            }
            tracing::info!(
                listen = %admin_config.listen,
                "oci-cache: 管理用待ち受けを開始します"
            );
            let admin_app = build_admin_router_with_sources(
                state.clone(),
                &admin_config.token,
                admin_config.allowed_sources.clone(),
                admin_config.ipv6_prefix,
            );
            // REQ-0089 / 0097: 管理用の接続数の上限は別。期限は共通。送信元の単位は
            // 締め出し（REQ-0083 / 0084）と同じ `ipv6_prefix`、許可範囲（REQ-0086）は
            // 受け入れた直後の判定にも使う。
            let admin_limits = ListenerLimits {
                max_connections: admin_config.max_connections,
                max_connections_per_source: admin_config.max_connections_per_source,
                source_ipv6_prefix: admin_config.ipv6_prefix,
                allowed_sources: admin_config.allowed_sources.clone(),
                ..config.listener.clone()
            };
            Some((admin_listener, admin_app, admin_limits))
        }
        None => {
            tracing::info!("oci-cache: 管理用トークンが未設定のため、管理用待ち受けは開始しません");
            None
        }
    };

    let serving = async {
        match admin {
            Some((admin_listener, admin_app, admin_limits)) => {
                tokio::try_join!(
                    serve_with_limits(listener, config.tls.clone(), app, config.listener.clone()),
                    serve_with_limits(admin_listener, config.tls, admin_app, admin_limits),
                )?;
                Ok(())
            }
            None => serve_with_limits(listener, config.tls, app, config.listener).await,
        }
    };

    // 停止の合図を受けたら待ち受け（クライアント向け・管理用のどちらも）を
    // 手放し、その後に保留中の変更を書き出す。書き出しは定期（30 秒ごと）なので、
    // 通常の停止でも直近の更新を失い、再起動後に取り直しになるため（REQ-0106 /
    // REQ-0107）。処理中の要求の完了は待たない（長い blob 転送で停止が
    // 止まらないようにする。クライアントは取得を再試行できる）。
    let result = tokio::select! {
        result = serving => result,
        () = shutdown_signal() => {
            tracing::info!("oci-cache: 停止の合図を受けました。保留中の変更を書き出します");
            Ok(())
        }
    };
    repair.abort();
    if let Err(err) = state.flush_pending().await {
        tracing::warn!(%err, "停止前の書き出しに失敗しました。直近の更新は再起動後に取り直します");
    }
    result
}

/// 通常の停止の合図（Ctrl-C、Unix では SIGTERM も）を待つ。
async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> impl Iterator<Item = String> {
        values
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn parses_config_path() {
        let path = parse_args(args(&["--config", "config.toml"])).unwrap();
        assert_eq!(path, PathBuf::from("config.toml"));
    }

    #[test]
    fn rejects_missing_path_value() {
        assert!(parse_args(args(&["--config"])).is_err());
    }

    #[test]
    fn rejects_no_arguments() {
        assert!(parse_args(args(&[])).is_err());
    }

    /// CodeRabbit レビュー指摘: 不明な引数（例: タイプミスした
    /// `--listen`）を黙って無視すると、運用者が指定したつもりの内容が
    /// 実際には何の効果も持たないまま起動してしまう。
    #[test]
    fn rejects_unknown_argument() {
        assert!(parse_args(args(&["--listen", "127.0.0.1:5000"])).is_err());
        assert!(parse_args(args(&[
            "--config",
            "config.toml",
            "--listen",
            "127.0.0.1:5000"
        ]))
        .is_err());
    }

    /// CodeRabbit レビュー指摘: `--config` が複数回指定された場合、最初の
    /// 1件だけを見て残りを黙って無視すると、運用者は最後に書いた方が
    /// 効くと誤解する。
    #[test]
    fn rejects_duplicate_config_argument() {
        assert!(parse_args(args(&["--config", "a.toml", "--config", "b.toml"])).is_err());
    }
}
