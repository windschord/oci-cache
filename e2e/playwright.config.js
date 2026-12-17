// @ts-check
const { defineConfig } = require("@playwright/test");

// 手元の環境で Playwright が管理する Chromium を使えない時だけ、
// E2E_CHROMIUM_PATH で実行ファイルを差し替える（CI では使わない）。
const executablePath = process.env.E2E_CHROMIUM_PATH || undefined;

module.exports = defineConfig({
  testDir: "./tests",
  globalSetup: require.resolve("./support/global-setup.js"),
  // テストごとに別のリポジトリ名を使うので、並列でも衝突しない
  fullyParallel: true,
  workers: process.env.CI ? 2 : undefined,
  retries: 0,
  timeout: 30_000,
  reporter: [["list"]],
  use: {
    trace: "off",
    launchOptions: executablePath ? { executablePath } : {},
  },
});
