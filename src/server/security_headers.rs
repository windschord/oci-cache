//! 画面と API の応答に付けるセキュリティ関係のヘッダ（Issue 48 L2）。
//!
//! 同梱の画面（`ui/`・`ui-admin/`）は、同じ待ち受けから読み込むスクリプトと
//! スタイルだけを使い、インラインの記述も外部の資産も持たない。そのため
//! `default-src 'none'` を基本に、必要な種類だけを `'self'` で許す。画面に
//! 外部の資産やインラインの記述を足す時は、ここを緩めるのではなく、資産として
//! 同梱すること。

use axum::http::header::{CONTENT_SECURITY_POLICY, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS};
use axum::http::HeaderValue;
use axum::response::Response;

/// フォームはスクリプトが処理するので、ブラウザによる送信は許さない
/// （`form-action 'none'`）。他の画面への埋め込みも許さない。
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
    img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
    frame-ancestors 'none'";

pub(super) async fn add(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(POLICY));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}
