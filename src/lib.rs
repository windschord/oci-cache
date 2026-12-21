//! oci-cache のライブラリクレート。
//!
//! 実行ファイル（`src/main.rs`）とテスト（`tests/`）の双方から使う型をここに置く。
//! 実装の進め方は `CLAUDE.md` と `docs/requirements/generated/traceability.md` を参照すること。

pub mod cache;
pub mod config;
pub mod names;
mod registry_auth;
pub use registry_auth::UpstreamTimeouts;
pub mod routing;
pub mod server;
pub mod storage;
pub mod ui;
