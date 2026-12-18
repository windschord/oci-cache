# リリース手順

設計書ではなく手順書である。ワークフローの実体は `.github/workflows/release.yml`
（REQ-0053）。

## 版の方針

[SemVer](https://semver.org/lang/ja/) に従う。`1.0.0` までは次のとおりとする。

| 変更 | 上げる桁 |
|---|---|
| 互換を壊す変更、機能の追加 | minor（`0.1.0` → `0.2.0`） |
| 不具合の修正、文書・内部の変更 | patch（`0.1.0` → `0.1.1`） |

タグは `vX.Y.Z`、`Cargo.toml` の `[package] version` は `X.Y.Z`。両者が
一致しなければワークフローが止まる。一度公開した版は再利用しない。

## タグを打つ前の確認

1. main の CI が緑であること。`ci.yml` / `conformance.yml` / `req-lint.yml` が
   リリース対象のコミットで成功している（ワークフローも同じことを検査する）。
2. `client-compat.yml` を workflow_dispatch で実行し、成功を確認する。
3. `docs/verification/review.md` の REQ-0050 / 0053 / 0055 の項目を確認する。
4. 手元で次を通す。

```bash
python3 scripts/reqctl.py validate --strict --check-tests
```

## 手順

1. 版を上げる PR を出す。`Cargo.toml` と `Cargo.lock` の `oci-cache` の版を
   更新し、`cargo build --locked` が通ることを確かめて merge する。
2. merge コミットに注釈付きタグを付けて push する。

```bash
git switch main && git pull --ff-only
git tag -a vX.Y.Z -m "vX.Y.Z"
git push origin vX.Y.Z
```

3. `release` ワークフローの完了を待ち、リリースの添付物とノートを確認する。
   ノートは `.github/release.yml` に従い PR のラベルで分類される。

## ワークフローが確認すること

- `verify` ジョブ: タグが `v` + `Cargo.toml` の版と一致すること、タグのコミットが
  main に含まれること、そのコミットの main への push で `ci.yml` /
  `conformance.yml` / `req-lint.yml` が成功していること。1つでも欠ければ
  ビルドへ進まない。workflow_dispatch の実行ではこの検査を行わず、両アーキ
  テクチャでビルドできることだけを確かめる。
- `build` ジョブ: 実行ファイルの `--version` がタグと一致すること、成果物を
  展開して `/v2/` が応答すること。
- `publish` ジョブ: `SHA256SUMS` の作成、ビルド来歴の証明
  （artifact attestation）、リリースへの添付。

## 利用者による検証

```bash
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify oci-cache-linux-amd64.tar.gz --repo windschord/oci-cache
```

## 取り消し

公開した版に問題が見つかったら、リリースとタグを削除し、修正してから
**新しい patch 版**で付け直す。公開済みの版番号は再利用しない。

```bash
gh release delete vX.Y.Z --cleanup-tag
```
