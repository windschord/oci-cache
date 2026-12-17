// テスト用のイメージ。リポジトリとタグから内容を決定的に作るので、偽の上流
// （global-setup 側）と各テストが、同じダイジェストを独立に計算できる。
const crypto = require("node:crypto");

const sha256 = (buf) => `sha256:${crypto.createHash("sha256").update(buf).digest("hex")}`;

function buildImage(repository, tag) {
  const config = Buffer.from(JSON.stringify({ architecture: "amd64", os: "linux", repository, tag }));
  const layer = Buffer.from(`layer of ${repository}:${tag}`);
  const manifest = Buffer.from(
    JSON.stringify({
      schemaVersion: 2,
      mediaType: "application/vnd.oci.image.manifest.v1+json",
      config: { mediaType: "application/vnd.oci.image.config.v1+json", digest: sha256(config), size: config.length },
      layers: [
        { mediaType: "application/vnd.oci.image.layer.v1.tar", digest: sha256(layer), size: layer.length },
      ],
    }),
  );
  return {
    repository,
    tag,
    config,
    layer,
    manifest,
    configDigest: sha256(config),
    layerDigest: sha256(layer),
    manifestDigest: sha256(manifest),
  };
}

module.exports = { buildImage, sha256 };
