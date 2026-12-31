//! 上流への問い合わせの失敗の分け方（REQ-0110 〜 REQ-0112）。
//!
//! 配信する応答、保存済みの内容を返すかの判定、エラーの記録は、どれもこの型だけを見る。

use oci_client::errors::OciDistributionError;

use crate::cache::{upstream_status, BlobFetchError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamFailure {
    /// 応答を得られない（接続の失敗、待ち時間の超過、応答の途中での切断）。
    NoAnswer,
    /// 上流レジストリまたはトークン発行元のエラー（HTTP 4xx、5xx）。
    Status(u16),
    /// 応答はあったが使えない（ダイジェストの不一致、大きさの上限の超過、追わない
    /// リダイレクトなど）。保存済みの内容は返さず、記録もしない。
    Unusable,
}

impl UpstreamFailure {
    pub(crate) fn from_status(status: u16) -> Self {
        if (400..600).contains(&status) {
            Self::Status(status)
        } else {
            Self::Unusable
        }
    }

    /// クライアントへ返す状態コード（REQ-0111）。
    pub(crate) fn client_status(self) -> axum::http::StatusCode {
        use axum::http::StatusCode;
        match self {
            Self::Status(401) => StatusCode::FORBIDDEN,
            Self::Status(status) => StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
            Self::NoAnswer | Self::Unusable => StatusCode::BAD_GATEWAY,
        }
    }

    /// 保存済みの内容を、再検証していない印を付けて返してよいか（REQ-0110）。
    pub(crate) fn allows_stale(self) -> bool {
        matches!(self, Self::NoAnswer | Self::Status(429))
    }

    /// 取得の失敗を分ける。変種を足した時に判断が漏れないように、全て列挙する。
    pub(crate) fn of(err: &BlobFetchError) -> Self {
        match err {
            // 上流へ問い合わせる前に分かる誤り。対象が無いのと同じに答える。
            BlobFetchError::InvalidDigest(_) => Self::Status(404),
            BlobFetchError::InvalidUpstreamUrl(_)
            | BlobFetchError::UntrustedRealm { .. }
            | BlobFetchError::AnonymousAccessRedirected { .. }
            | BlobFetchError::ManifestTooLarge { .. }
            | BlobFetchError::Io(_) => Self::Unusable,
            BlobFetchError::AuthProbe { .. } => Self::NoAnswer,
            BlobFetchError::UnexpectedAuthProbeStatus { status, .. }
            | BlobFetchError::UpstreamStatus { status, .. }
            | BlobFetchError::SharedUpstreamStatus { status, .. } => Self::from_status(*status),
            BlobFetchError::AuthenticationRequired { .. } => Self::Status(403),
            BlobFetchError::TokenUnavailable { failure, .. } => *failure,
            BlobFetchError::AnonymousAccessNotFound { .. } => Self::Status(404),
            BlobFetchError::AnonymousAccessUnavailable { status, .. } => {
                status.map_or(Self::NoAnswer, Self::from_status)
            }
            BlobFetchError::Pull { source, .. } => match upstream_status(source) {
                Some(status) => Self::from_status(status),
                None => match source {
                    // `GenericError` は、この実装では時間切れにだけ使う。
                    OciDistributionError::RequestError(_)
                    | OciDistributionError::GenericError(_) => Self::NoAnswer,
                    _ => Self::Unusable,
                },
            },
        }
    }
}
