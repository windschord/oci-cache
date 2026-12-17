// 本物の oci-cache を起動し、上流には偽のレジストリを当てる。
//
// 上流の宛先（docker.io 等）は実行ファイルへ固定されていて設定では差し替え
// られない。そこで、実行ファイルには HTTPS_PROXY で小さな CONNECT プロキシを
// 指させ、registry-1.docker.io:443 への接続だけを、テスト用の CA で署名した
// 証明書を持つ偽のレジストリへ終端する。CA は SSL_CERT_FILE で信頼させる。
// 実行ファイルの経路（ルーティング・取得・保存・拒否）は本番のままになる。
const { spawn, execFileSync } = require("node:child_process");
const fs = require("node:fs");
const https = require("node:https");
const http = require("node:http");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const { createFakeRegistryHandler } = require("./fake-registry");

const REGISTRY_HOST = "registry-1.docker.io";
const ADMIN_TOKEN = "e2e-admin-token-0123456789";

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

function listen(server) {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
}

function makeCertificates(dir) {
  const run = (...args) => execFileSync("openssl", args, { cwd: dir, stdio: "pipe" });
  run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
    "-subj", "/CN=oci-cache-e2e-ca", "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign,cRLSign");
  run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", `/CN=${REGISTRY_HOST}`);
  fs.writeFileSync(path.join(dir, "leaf.ext"), `subjectAltName=DNS:${REGISTRY_HOST}\nbasicConstraints=CA:FALSE\n`);
  run("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "leaf.pem",
    "-days", "2", "-extfile", "leaf.ext");
}

async function waitFor(url, label, hasExited = () => false) {
  for (let i = 0; i < 100; i++) {
    if (hasExited()) break;
    try {
      // 応答を返さない相手（解放したポートを別プロセスが取った等）で待ち続けないよう、
      // 1 回の確認に期限を付ける。期限切れは下の catch で起動待ちとして扱う。
      const response = await fetch(url, { signal: AbortSignal.timeout(1000) });
      if (response.status < 500) return;
    } catch (_) {
      // 起動待ち
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`${label} が起動しませんでした: ${url}`);
}

async function stopChild(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  await new Promise((resolve) => {
    child.once("exit", resolve);
    setTimeout(resolve, 3000);
  });
  child.kill("SIGKILL");
}

// 実行ファイルは `:0` で待ち受けて実際のポートを知らせる仕組みを持たないため、
// 空きポートを先に調べて渡す。調べてから待ち受けるまでの間に他のプロセスに
// 取られることがあるので、起動に失敗したら別のポートで数回までやり直す。
const START_ATTEMPTS = 3;

module.exports = async function globalSetup() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "oci-cache-e2e-"));
  let child;
  let tlsServer;
  let proxy;
  // 起動に失敗した時も、正常終了時の片付けと同じ処理で後始末する
  const cleanup = async () => {
    await stopChild(child);
    tlsServer?.close();
    proxy?.close();
    proxy?.closeAllConnections?.();
    fs.rmSync(root, { recursive: true, force: true });
  };
  try {
    await startAll();
  } catch (err) {
    await cleanup();
    throw err;
  }
  return cleanup;

  async function startAll() {
  makeCertificates(root);

  // 偽の上流（TLS）と、そこへ CONNECT を終端するプロキシ
  const registry = createFakeRegistryHandler();
  tlsServer = https.createServer(
    { key: fs.readFileSync(path.join(root, "leaf.key")), cert: fs.readFileSync(path.join(root, "leaf.pem")) },
    registry.handler,
  );
  proxy = http.createServer((_, res) => res.writeHead(405).end());
  proxy.on("connect", (req, socket, head) => {
    if (req.url !== `${REGISTRY_HOST}:443`) {
      socket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
      return;
    }
    socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    if (head.length) socket.unshift(head);
    tlsServer.emit("connection", socket);
  });
  const proxyPort = await listen(proxy);

  const binary = process.env.OCI_CACHE_BIN || path.resolve(__dirname, "../../target/debug/oci-cache");
  if (!fs.existsSync(binary)) {
    throw new Error(`実行ファイルがありません: ${binary}（先に cargo build を実行するか OCI_CACHE_BIN を指定）`);
  }
  const proxyUrl = `http://127.0.0.1:${proxyPort}`;
  const dataDir = path.join(root, "data");
  const configPath = path.join(root, "config.toml");

  let lastError;
  for (let attempt = 1; attempt <= START_ATTEMPTS; attempt++) {
    const clientPort = await freePort();
    const adminPort = await freePort();
    fs.rmSync(dataDir, { recursive: true, force: true });
    fs.writeFileSync(
      configPath,
      [
        "[server]",
        `listen = "127.0.0.1:${clientPort}"`,
        "[routing]",
        'upstreams = ["docker.io"]',
        "[storage]",
        `path = "${dataDir}"`,
        "[admin]",
        `listen = "127.0.0.1:${adminPort}"`,
        `token = "${ADMIN_TOKEN}"`,
        "",
      ].join("\n"),
    );
    const log = [];
    child = spawn(binary, ["--config", configPath], {
      env: {
        PATH: process.env.PATH,
        HOME: root,
        HTTPS_PROXY: proxyUrl,
        https_proxy: proxyUrl,
        SSL_CERT_FILE: path.join(root, "ca.pem"),
        RUST_LOG: "warn",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    const started = child;
    // 実行できないファイル（EACCES 等）は spawn が非同期に error を出す。listener が
    // 無いと未処理例外になり後始末（cleanup）が走らないため、起動失敗として扱う。
    let spawnError = null;
    started.on("error", (err) => {
      spawnError = err;
    });
    started.stdout.on("data", (d) => log.push(String(d)));
    started.stderr.on("data", (d) => log.push(String(d)));
    const hasExited = () =>
      spawnError !== null || started.exitCode !== null || started.signalCode !== null;

    const clientUrl = `http://127.0.0.1:${clientPort}`;
    const adminUrl = `http://127.0.0.1:${adminPort}`;
    try {
      await waitFor(`${clientUrl}/v2/`, "oci-cache（クライアント向け）", hasExited);
      await waitFor(`${adminUrl}/`, "oci-cache（管理用）", hasExited);
      process.env.E2E_CLIENT_URL = clientUrl;
      process.env.E2E_ADMIN_URL = adminUrl;
      process.env.E2E_ADMIN_TOKEN = ADMIN_TOKEN;
      return;
    } catch (err) {
      if (spawnError !== null) {
        // 実行ファイル自体を起動できない場合は、別ポートで再試行しても直らない
        lastError = new Error(`oci-cache を起動できません: ${spawnError.message}`);
        break;
      }
      lastError = new Error(`${err.message}（${attempt}/${START_ATTEMPTS} 回目）\n${log.join("")}`);
      await stopChild(started);
    }
  }
  throw lastError;
  }
};
