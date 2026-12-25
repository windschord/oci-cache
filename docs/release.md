# リリース手順

設計書ではなく手順書である。ワークフローの実体は `.github/workflows/release.yml`
（REQ-0053）。

## 版の方針

[SemVer](https://semver.org/lang/ja/) に従う。`1.0.0` までは次のとおりとする。

| 変更 | 上げる桁 |
|---|---|
| 互換を壊す変更、機能の追加 | minor（`0.1.0` → `0.2.0`） |
| 不具合の修正、文書・内部の変更 | patch（`0.1.0` → `0.1.1`） |

| 版 | タグ | `Cargo.toml` / `Cargo.lock` の版 | GitHub 上の扱い |
|---|---|---|---|
| 正式版 | `vX.Y.Z` | `X.Y.Z` | 通常のリリース |
| リリース候補（RC） | `vX.Y.Z-rc.N` | `X.Y.Z-rc.N` | プレリリース。latest にしない |

タグから `v` を除いた文字列と、`Cargo.toml` の `[package] version`、`Cargo.lock` の
`oci-cache` の版は同じにする。一致しなければ、またはタグが上の2つの形でなければ
（`-rc1`、`-beta.1`、`+build` など）ワークフローが止まる。実行ファイルの
`--version` も同じ文字列（RC なら `oci-cache X.Y.Z-rc.N`）を表示する。
一度公開した版は再利用しない。

## リリース候補（RC）

正式版として出す前に、タグ起点の公開と配布物を実際に確かめるための版。

- 番号は版 `X.Y.Z` ごとに `-rc.1` から始め、`-rc.2`、`-rc.3` と 1 ずつ増やす。
- RC は GitHub のプレリリースとして公開し、latest にしない。リリースのページの
  「Latest」や `releases/latest` は直前の正式版のままになる（正式版が 1 つも
  無い間は latest が無い）。利用者が取得するときはタグを指定する。
- RC の間に確かめること。
  - リリースがプレリリースになり、latest になっていないこと。
  - 「利用者による検証」が、RC のタグを指定して通ること。
  - 添付物を使って amd64 と arm64 の実機で起動すること、`--version` が RC の版を
    表示すること（`docs/verification/review.md` の REQ-0053 の手順 3）。
  - `client-compat.yml` を RC のタグを指定して実行し、成功すること
    （`gh workflow run client-compat.yml --ref vX.Y.Z-rc.N`）。
  - 想定する配備先の設定で、使うクライアントから取得できること。
- 直すものがあれば、修正を main へ merge し、版を次の番号へ上げて、手順を
  最初から行う。公開済みの RC のタグは付け替えない。問題のある RC を利用者に
  使わせたくない場合は「取り消し」に従って削除する（番号は再利用しない）。
- 直すものが無くなったら正式版へ進む。版を `X.Y.Z` へ上げる PR を merge したら、
  **タグを打つ前に**、最後の RC との差が版の変更だけであることを確かめる
  （ワークフローはこの差を検査しない）。ほかの変更が入っていて、それも出すなら、
  正式版のタグは打たず、先に次の RC を出す。

  ```bash
  git fetch --tags origin
  git diff vX.Y.Z-rc.N origin/main
  ```

- 差が版の変更だけなら、merge コミットに `vX.Y.Z` のタグを打つ。**正式版は自分の
  タグからビルドし直す**。RC の添付物を流用したり、RC のプレリリースの指定を
  外して正式版にしたりしない。

## タグを打つ前の確認

1. main の CI が緑であること。`ci.yml` / `conformance.yml` / `req-lint.yml` が
   リリース対象のコミットで成功している（ワークフローも同じことを検査する）。
2. `client-compat.yml` を workflow_dispatch で実行し、成功を確認する。
3. `docs/verification/review.md` の REQ-0050 / 0053 / 0055 の項目を確認する。
   RC のタグを打つ前は、REQ-0053 のうちリリースの添付物を使う手順を除く
   （添付物は公開して初めてできるので、RC の公開後、正式版のタグを打つ前に行う）。
4. 正式版なら、最後の RC との差が版の変更だけであること（「リリース候補（RC）」）。
5. 手元で次を通す。

```bash
python3 scripts/reqctl.py validate --strict --check-tests
```

## 手順

以下の `<版>` は、正式版なら `X.Y.Z`、RC なら `X.Y.Z-rc.N`。

1. 版を上げる PR を出す。`Cargo.toml` の版を書き換え、`cargo update --workspace`
   で `Cargo.lock` の `oci-cache` の版を合わせる（依存の版は変わらない）。
   `cargo build --locked` が通ることを確かめて merge する（`Cargo.lock` の合わせ
   忘れは `verify` では見つからず、`ci.yml` とリリースのビルドで止まる）。
2. merge コミットで `ci.yml` / `conformance.yml` / `req-lint.yml` が成功する
   まで待つ。`release` ワークフローは main への push で成功した実行を検査する
   ので、早くタグを push すると `verify` が失敗する。その場合は CI の完了を
   待ってから、`release` ワークフローの失敗したジョブを再実行する
   （タグの付け直しは不要）。
3. merge コミットに注釈付きタグを付けて push する。

```bash
git switch main && git pull --ff-only
git tag -a v<版> -m "v<版>"
git push origin v<版>
```

4. `release` ワークフローの完了を待ち、リリースの添付物とノートを確認する。
   ノートは `.github/release.yml` に従い PR のラベルで分類される。RC なら
   プレリリースになっていることも確かめる。

```bash
gh release view v<版> --repo windschord/oci-cache --json isPrerelease,assets
gh release list --repo windschord/oci-cache   # RC は Pre-release、Latest は付かない
```

   RC を経た正式版では、自動生成のノートの起点が直前の RC になり、RC より前の
   変更が載らないことがある。その場合は公開後にノートを編集し、RC の
   ノートの内容を足す。

## ワークフローが確認すること

- `verify` ジョブ: タグが `vX.Y.Z` か `vX.Y.Z-rc.N` の形で、`v` + `Cargo.toml` の版と
  一致すること（`scripts/release-version.sh`。プレリリースかどうかもここで決める）、タグのコミットが
  main に含まれること、そのコミットの main への push で `ci.yml` /
  `conformance.yml` / `req-lint.yml` が成功していること。1つでも欠ければ
  ビルドへ進まない。タグの push 以外（workflow_dispatch）ではこの検査を行わず、
  両アーキテクチャでビルドできることだけを確かめる。
- `build` ジョブ: 配布物は `.github/release-toolchain` に書いた版の Rust で組む
  （`ci.yml` のテストも同じ版で走る。上げる時はこのファイルを書き換える）。実行ファイルの `--version` が `Cargo.toml` の版と一致すること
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
  あるリリースがあれば失敗する（一度公開した版は再利用せず、次の版を
  切る）。RC は下書きの作成時と公開時の両方でプレリリースかつ latest にしない
  指定をする。前回の失敗で残った下書きは、失敗したジョブの
  再実行で添付し直せる。添付物の無い公開済みリリース（手動で作ったものなど）と、
  リリースの有無を確定できない API の失敗は、自動では添付せず失敗する。前者は
  そのリリースを削除してから再実行する。

## 利用者による検証

```bash
# 取得したい版のリリース（タグ）から、配布物と SHA256SUMS の両方を取得する。
# RC を確かめるときは vX.Y.Z を vX.Y.Z-rc.N に読み替える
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
**新しい版**（正式版なら patch 版、RC なら次の rc 番号）で付け直す。公開済みの
版番号は再利用しない。

```bash
gh release delete v<版> --cleanup-tag
```
