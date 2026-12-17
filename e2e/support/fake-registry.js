// 偽の OCI レジストリ。`/v2/<repository>/manifests|blobs/<reference>` を、
// リポジトリ名とタグから決定的に作った内容で返す（image.js）。
// ダイジェスト指定の要求は、これまでにタグで作った内容から引く。
const { buildImage, sha256 } = require("./image");

const MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json";

function createFakeRegistryHandler() {
  const byDigest = new Map(); // ダイジェスト -> { body, type }
  const hits = [];

  function remember(image) {
    byDigest.set(image.manifestDigest, { body: image.manifest, type: MANIFEST_TYPE });
    byDigest.set(image.configDigest, { body: image.config, type: "application/octet-stream" });
    byDigest.set(image.layerDigest, { body: image.layer, type: "application/octet-stream" });
  }

  const handler = (req, res) => {
    const url = new URL(req.url, "http://upstream");
    hits.push(`${req.method} ${url.pathname}`);
    if (url.pathname === "/v2/" || url.pathname === "/v2") {
      res.writeHead(200).end("{}");
      return;
    }
    const m = url.pathname.match(/^\/v2\/(.+)\/(manifests|blobs)\/([^/]+)$/);
    if (!m) {
      res.writeHead(404).end();
      return;
    }
    const [, repository, kind, reference] = m;
    let found;
    if (reference.startsWith("sha256:")) {
      found = byDigest.get(reference);
    } else if (kind === "manifests") {
      const image = buildImage(repository, reference);
      remember(image);
      found = byDigest.get(image.manifestDigest);
    }
    if (!found) {
      res.writeHead(404, { "Content-Type": "application/json" }).end('{"errors":[{"code":"NAME_UNKNOWN"}]}');
      return;
    }
    const digest = reference.startsWith("sha256:") ? reference : sha256(found.body);
    res.writeHead(200, {
      "Content-Type": found.type,
      "Content-Length": found.body.length,
      "Docker-Content-Digest": digest,
    });
    res.end(req.method === "HEAD" ? undefined : found.body);
  };
  return { handler, hits };
}

module.exports = { createFakeRegistryHandler };
