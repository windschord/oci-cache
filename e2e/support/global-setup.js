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

async function waitFor(url, label) {
  for (let i = 0; i < 100; i++) {
    try {
      const response = await fetch(url);
      if (response.status < 500) return;
    } catch (_) {
      // 起動待ち
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`${label} が起動しませんでした: ${url}`);
}

module.exports = async function globalSetup() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "oci-cache-e2e-"));
  makeCertificates(root);

  // 偽の上流（TLS）と、そこへ CONNECT を終端するプロキシ
  const registry = createFakeRegistryHandler();
  const tlsServer = https.createServer(
    { key: fs.readFileSync(path.join(root, "leaf.key")), cert: fs.readFileSync(path.join(root, "leaf.pem")) },
    registry.handler,
  );
  const proxy = http.createServer((_, res) => res.writeHead(405).end());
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

  const clientPort = await freePort();
  const adminPort = await freePort();
  const dataDir = path.join(root, "data");
  const configPath = path.join(root, "config.toml");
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

  const binary = process.env.OCI_CACHE_BIN || path.resolve(__dirname, "../../target/debug/oci-cache");
  if (!fs.existsSync(binary)) {
    throw new Error(`実行ファイルがありません: ${binary}（先に cargo build を実行するか OCI_CACHE_BIN を指定）`);
  }
  const proxyUrl = `http://127.0.0.1:${proxyPort}`;
  const child = spawn(binary, ["--config", configPath], {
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
  const log = [];
  child.stdout.on("data", (d) => log.push(String(d)));
  child.stderr.on("data", (d) => log.push(String(d)));

  process.env.E2E_CLIENT_URL = `http://127.0.0.1:${clientPort}`;
  process.env.E2E_ADMIN_URL = `http://127.0.0.1:${adminPort}`;
  process.env.E2E_ADMIN_TOKEN = ADMIN_TOKEN;

  try {
    await waitFor(`${process.env.E2E_CLIENT_URL}/v2/`, "oci-cache（クライアント向け）");
    await waitFor(`${process.env.E2E_ADMIN_URL}/`, "oci-cache（管理用）");
  } catch (err) {
    child.kill();
    throw new Error(`${err.message}\n${log.join("")}`);
  }

  return async () => {
    child.kill("SIGTERM");
    await new Promise((resolve) => {
      child.once("exit", resolve);
      setTimeout(resolve, 3000);
    });
    child.kill("SIGKILL");
    tlsServer.close();
    proxy.close();
    proxy.closeAllConnections?.();
    fs.rmSync(root, { recursive: true, force: true });
  };
};
