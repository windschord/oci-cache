# 管理画面のブラウザテスト

管理用待ち受け（`ui-admin/`）を、本物の `oci-cache` 実行ファイルに対して Playwright で操作する（Issue 26）。
Node の依存はこの `e2e/` に閉じ込めてあり、Rust 側には持ち込まない。

上流は偽の OCI レジストリ。実行ファイルの上流の宛先は固定なので、`HTTPS_PROXY` で
テスト用の CONNECT プロキシを指させ、`registry-1.docker.io` への接続だけを偽のレジストリへ終端する
（`support/global-setup.js`。証明書は実行ごとに `openssl` で作る）。

## 手元での実行

```bash
cargo build                      # target/debug/oci-cache を作る（別の場所なら OCI_CACHE_BIN で指定）
cd e2e
npm ci
npx playwright install chromium  # 初回のみ（--with-deps は CI 用）
npm test                         # = npx playwright test --trace off
```

Playwright 管理外の Chromium を使う場合は `E2E_CHROMIUM_PATH=/path/to/chromium npm test`。
