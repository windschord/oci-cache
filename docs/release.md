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
2. merge コミットで `ci.yml` / `conformance.yml` / `req-lint.yml` が成功する
   まで待つ。`release` ワークフローは main への push で成功した実行を検査する
   ので、早くタグを push すると `verify` が失敗する。その場合は CI の完了を
   待ってから、`release` ワークフローの失敗したジョブを再実行する
   （タグの付け直しは不要）。
3. merge コミットに注釈付きタグを付けて push する。

```bash
git switch main && git pull --ff-only
git tag -a vX.Y.Z -m "vX.Y.Z"
git push origin vX.Y.Z
```

4. `release` ワークフローの完了を待ち、リリースの添付物とノートを確認する。
   ノートは `.github/release.yml` に従い PR のラベルで分類される。

## ワークフローが確認すること

- `verify` ジョブ: タグが `v` + `Cargo.toml` の版と一致すること、タグのコミットが
  main に含まれること、そのコミットの main への push で `ci.yml` /
  `conformance.yml` / `req-lint.yml` が成功していること。1つでも欠ければ
  ビルドへ進まない。タグの push 以外（workflow_dispatch）ではこの検査を行わず、
  両アーキテクチャでビルドできることだけを確かめる。
- `build` ジョブ: 実行ファイルの `--version` が `Cargo.toml` の版と一致すること
  （タグの push では `verify` がタグとの一致を確認済み）、成果物を
  展開して `/v2/` が応答すること。
- `publish` ジョブ: `SHA256SUMS` の作成、ビルド来歴の証明
  （artifact attestation）、リリースへの添付。タグの push のときだけ動き、
  workflow_dispatch ではタグの ref を選んでも公開しない。公開の前に、リモートの
  タグが検査したコミットを指していることと、既存リリースの状態を確かめ、
  そのあとで来歴の証明を作る（タグの不一致や再利用できない版には証明を作らない）。
  同じタグの公開は `concurrency` で直列にする。リリースは下書きで作り、全ファイル（tar.gz、
  `.sha256`、`SHA256SUMS`）が `uploaded` 状態で揃ったことを確かめてから公開するので、欠けた添付物の
  リリースは利用者に見えない。添付物を上書きしないので、既に公開され添付物の
  あるリリースがあれば失敗する（一度公開した版は再利用せず、新しいパッチ版を
  切る）。前回の失敗で残った下書きは、失敗したジョブの
  再実行で添付し直せる。添付物の無い公開済みリリース（手動で作ったものなど）と、
  リリースの有無を確定できない API の失敗は、自動では添付せず失敗する。前者は
  そのリリースを削除してから再実行する。

## 利用者による検証

```bash
# 取得したい版のリリース（タグ）から、配布物と SHA256SUMS の両方を取得する
gh release download vX.Y.Z --repo windschord/oci-cache
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify oci-cache-linux-amd64.tar.gz \
  --repo windschord/oci-cache \
  --signer-workflow windschord/oci-cache/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z
```

`--source-ref` で選んだ版（タグ）から作られたことを確かめる。これを付けないと、
別の版の正規の配布物でも検証が通る。

## 取り消し

公開した版に問題が見つかったら、リリースとタグを削除し、修正してから
**新しい patch 版**で付け直す。公開済みの版番号は再利用しない。

```bash
gh release delete vX.Y.Z --cleanup-tag
```
