# oci-cache — Claude Code 向けプロジェクト規約

複数の上流レジストリに対応する、パスを変えないプルスルーキャッシュ。Rust 製の単一実行ファイル。

**現状: 要求定義・実装（想定順序1〜5）は完了。** `src/main.rs` は `--config <path>` で設定ファイル（`config.example.toml` 参照）を読み、実行ファイルとして起動できる。

## 最初に読むもの

1. `README.md` — 何を解こうとしているか、方式の全体像
2. `docs/requirements/generated/traceability.md` — ストーリー → 要求 → 検証手段の対応
3. `docs/requirements/generated/index.md` — 全要求一覧

## 要求管理のルール（重要）

要求は `docs/requirements/` の YAML レジストリが唯一の正。**設計ドキュメントは作らない。**

| すること | しないこと |
|---|---|
| 要求の追加・変更は YAML を編集して `validate` を通す | `generated/` を手で編集する（必ず `generate` で再生成） |
| 設計は PR 本文に書き、URL だけ `design_refs` に残す | `docs/design/` のような設計書を作る |
| 廃止は `status` を `deprecated` / `superseded` にして `retired_why` を書く | 要求の行を削除する |
| 実装したテスト名を要求の `verification` に登録する | 検証手段のない `active` 要求を残す |

```bash
python3 scripts/reqctl.py validate --strict   # 検査（エラーがあればコミットしない）
python3 scripts/reqctl.py generate            # generated/ を再生成
python3 scripts/reqctl.py impact REQ-0002     # 変更前に影響範囲を確認
python3 scripts/reqctl.py next-id req         # 採番
```

**要求文・数値の変更、廃止・置換、優先度の変更はユーザー承認が必須。** 追加と表現修正は差分提示で足りる。

要求の意味が変わる変更は「変更」ではなく「置換」。旧 ID を `superseded` にして新 ID に `supersedes` を書き、**新旧を同じコミットで**入れる。

## ナレッジグラフによる裏付け調査（Graphify）

設計・実装・テストなど SDD 系スキル（requirement-management / task-planning / sdd-documentation など）を実行する際は、記憶や推測で進めず [Graphify](https://github.com/Graphify-Labs/graphify) のナレッジグラフで既存コード・要求・依存関係を確認し、その結果を調査の裏付けとする。

```bash
uv tool install graphifyy         # 未導入なら最初に一度だけ
graphify .                        # リポジトリをグラフ化（graphify-out/ に graph.json / graph.html / GRAPH_REPORT.md を生成）
graphify query "<調べたいこと>"    # 既存実装・要求の関係を質問形式で確認
graphify path "<概念A>" "<概念B>"  # 2つの概念間の依存・参照経路を追跡
graphify explain "<概念>"          # 個別モジュール・要求の役割を確認
```

| すること | しないこと |
|---|---|
| 設計・実装・テストの着手前に `graphify query` / `graphify path` で既存の依存関係・関連要求を確認する | 記憶や推測だけでコードの構造・呼び出し関係を断定する |
| grep や Explore の結果と突き合わせ、根拠を PR 本文や調査メモに残す | `INFERRED`（推論）エッジを未検証のまま結論の根拠にする |
| コードやドキュメントを大きく変えたら `graphify .` でグラフを再生成してから参照する | 生成物（`graphify-out/`）をコミットする |

## 作業時チェック

コードか文書かを問わず、プルリクを作るときとレビューを頼む前に、次の問いへ答える。答えはプルリク本文の「作業時チェック」に、番号と見出しをそろえて1つずつ書く。空欄があると CI（`pr-checks`）が落ちる。

毎回（1と2は必ず確かめる。3と4は、文書だけの変更のように動きが変わらないときだけ「該当なし: 理由」）:

1. **同じ場所:** 入れた決まりや直した不具合と同じことが要る場所を、差分の外まで検索して当たったか（別の入口、別のプロトコル、起動時と再起動後、元に戻す側、ひな形）。
2. **書いてあること:** 変えた動き・やめた言葉・足した名前で全文検索し、要求文・README・コメント・画面の文言を今の動きに合わせたか。実装が守っていないことを「守る」と書いていないか。
3. **失敗したとき:** 途中の失敗・期限切れ・2回目の実行・再起動で何が残るか。「読めない」「つながらない」を「無い」「壊れた」「成功」として扱っていないか。待つ・見送る・印を残すなら、いつ終わるか。
4. **壊して落ちるか:** この変更で足した動きを1つわざと壊し、テストか検査が落ちるのを見たか。

当てはまるときだけ（当てはまらなければ「該当なし: 理由」）:

5. **外の部品:** 既定値・上限・動きを、使う版の公式資料か実物で確かめたか。選んだ版より後に、関わる修正が出ていないか。
6. **値の端:** 空・0・最大・型違い・制御文字・変換した後の値を試したか。
7. **待つ・ためる:** 段階ごとと合計の両方に期限と上限があり、1つの相手が全体を使い切れないか。遅いだけの正常な相手まで切らないか。
8. **認証・秘密・入力:** 足した機能を呼べる入口を全部挙げ、それぞれに認証があるか。漏れたとき、古い物に差し替えられたとき、相手が送信元を替えたときにも守れるか。
9. **同時に触るデータ:** 確かめてから使うまでの間にほかの処理が変えられる値を挙げ、守り方を書いたか。
10. **手順・規則・CI・要求文:** 書いた順に最初から最後まで実行したか（導入直後、旧版からの移行、再実行も）。取り消せない操作は検査の後か。今ある決まりと矛盾しないか。合否を決める数値があるか。

答え方:

- 「はい」「確認済み」ではなく、確かめたことを書く（検索した語と件数、壊した箇所と落ちたテスト名など）。答えの中で番号を使うときは、字下げするか「-」にする。依存の定義を変えたら5、ワークフロー・手順書・要求文を変えたら10は「該当なし」にできない。
- レビューの指摘を直したら、その差分でもう一度1〜4に答え、指摘への返信に書く（CI では確かめられない）。
- レビューを頼むときは、答えのうち1つを選んで実際に確かめてもらう。
- 直していない弱点は、公開リポジトリの本文に書かず、持ち主に直接伝える。
- API やコマンドでプルリクを作るとひな形が入らないので、本文に自分で「## 作業時チェック」の欄を入れる。

## 実装の進め方

### conformance テストを先に置く

[OCI distribution-spec の conformance スイート](https://github.com/opencontainers/distribution-spec/tree/main/conformance) を CI に組み込み、**Red の状態から始める**。フルスクラッチで実際に刺さるのは認証でも保存でもなく、以下の仕様の細部であるため。

- `Docker-Content-Digest` ヘッダの欠落・不一致（REQ-0032）
- Accept ヘッダによるメディアタイプのネゴシエーション（REQ-0033）
- マニフェストリストをそのまま返すこと（REQ-0034）
- Range による範囲指定取得（REQ-0035）

push 系のテストは REQ-0031 により意図的に未実装なので skip 設定で落とす。skip するのは上流の conformance スイートが持つ push 系テストだけで、書き込み系エンドポイントが返す応答（REQ-0036 の HTTP 405）は自前の `tests/conformance.rs::push_request_is_rejected_as_not_allowed` で検証する。

実行手順は `scripts/conformance.sh` にある。上流スイートは既定では push でテスト対象を用意するので、代わりに1つ取得してキャッシュを温め、その結果のダイジェストを `OCI_MANIFEST_DIGEST` / `OCI_BLOB_DIGEST` として渡している。対象は単一プラットフォームのマニフェストを持つ OCI アーティファクト（docker.io 上の Helm チャート）を既定にしてある。コンテナイメージの公開タグはほぼ例外なくマルチアーキ（Image Index）であり、タグ参照がマニフェスト1件の digest と一致することを求める上流スイートの検証には噛み合わないため（REQ-0034 により、要求されたマニフェストがマニフェストリストならシステムはプラットフォーム選択を行わずそのまま返す）。CI は `.github/workflows/conformance.yml`。取得系は Green になったため `continue-on-error` は外してある。

### CI の分担

| ワークフロー | 見るもの |
|---|---|
| `req-lint.yml` | 要求レジストリの矛盾と `generated/` の再生成漏れ |
| `audit.yml` | 依存の既知の脆弱性（`cargo audit --deny warnings`）。`Cargo.toml` / `Cargo.lock` / `.cargo/audit.toml` に関わる PR、main への push、週 1 回に実行。許容するものは `.cargo/audit.toml` に理由つきで置く。権限は読み取りのみ。Actions と依存の更新は `.github/dependabot.yml`（週 1 回）。外部の勧告や yank でも失敗するので、ブランチ保護の必須チェックにはしない |
| `ci.yml` | `fmt` / `clippy` / `test`、宣言した最小 Rust 版での `check`、amd64・arm64 双方のビルド（REQ-0050 / 0053）。テストは `.github/release-toolchain` の版で走る |
| `conformance.yml` | 取得系の仕様準拠（REQ-0030）。Green |
| `e2e.yml` | 管理画面のブラウザテスト（`e2e/`、Playwright）。管理画面・管理 API に関わる変更のときだけ実行。Node の依存は `e2e/` に閉じる |
| `client-compat.yml` | 実クライアントとの互換確認（Docker の containerd image store と containerd の hosts.toml 経由、amd64 / arm64 の起動確認）。手動と週 1 回だけ実行し、一般の PR では走らせない（この検査自身を変える PR を除く）（上流の実レジストリに依存するため） |
| `pr-checks.yml` | プルリク本文の「作業時チェック」に、10個の問いへの答えがそろっているか。下書きの間は警告だけ |
| `release.yml` | タグを起点に、タグと版の一致・main の CI 成功を検査したうえで両アーキテクチャの配布物を作り、来歴証明と `SHA256SUMS` を付けて公開する（REQ-0053、手順は `docs/release.md`） |

検証手段が `review` の要求（REQ-0050 / 0053 / 0055）の確認手順は `docs/verification/review.md` にある。設計書ではないので、この文書は作ってよい。

### 順序

1. **ルーティング解決** — REQ-0001 / 0002 / 0003 / 0007 / 0009 / 0056 〜 0059
2. **上流からの取得と中継** — REQ-0010 / 0051（`oci-client` の `pull_blob_stream` を使う）
3. **OCI Image Layout による保存** — REQ-0020 / 0021 / 0022
4. **仕様準拠** — REQ-0030 〜 0036
5. **UI と観測** — REQ-0040 〜 0047 / 0017

### TDD

Red-Green-Refactor で進める。要求の `verification.ref` が指すテスト名をそのまま実装する。

```text
tests/routing.rs      REQ-0001 〜 0009 / 0056 〜 0059
tests/cache.rs        REQ-0010 〜 0019
tests/storage.rs      REQ-0020 〜 0029
tests/conformance.rs  REQ-0030 〜 0036
tests/ui.rs           REQ-0040 〜 0047
tests/platform.rs     REQ-0050 〜 0055 / 0100
tests/access.rs       REQ-0061 〜 0073 / 0083 〜 0086 / 0093 / 0098 〜 0104
```

#### 検証手段の種別（部品の単体テストとサーバ経由のテストを区別する）

`traceability.md` の「検証手段が定義された有効要求」は、テスト名が登録されていることしか示さない。部品（`BlobCache` / `ManifestCache` / `Layout` など）を直接呼ぶテストだけが Green でも、配信経路（`build_router` / `build_router_shared`）に結線されていないことがある（#13 / #14 で US-004 / US-005 がこれで満たされていなかった）。

- 要求がクライアントから見える振る舞いなら、`verification` に **`kind: server-test`** でサーバ経由のテストを登録する。部品の単体テストは従来どおり `kind: test`
- `server-test` が指すテストは、関数本体（または同じファイルの補助関数経由）で `build_router` / `build_router_shared` / `build_admin_router` を呼んでいなければならない。`validate --check-tests` が `E-NOT-SERVER-ROUTED` で検査する
- **自動判定の限界**: 検査はコメントと文字列を除いた関数本体の文字列照合で、組み立てたルータへ実際に要求を送ることまでは見ない。`traceability.md` の「サーバ経由」列も `kind` の宣言で決まる。○ が付いても、その `ref` が**要求の振る舞いそのもの**（例: 期限切れ後の再問い合わせ）を対象ルータへの要求で確かめているかは、レビューで確認する
- 管理画面のように Playwright（`e2e/`）のブラウザテストで確かめる要求は **`kind: e2e`** で登録する。`ref` は `e2e/tests/<file>.js::<test() の第1引数と同じ題名>`。`validate --check-tests` がファイルと題名の存在を `E-E2E-NOT-FOUND` で検査する（数えるのは素の `test(` と `test.only(` だけ。`test.describe` の題名、`test.skip` / `test.fixme` / `test.step`、`${}` を含む題名や文字列連結の題名は指せない。`test.describe.skip` の中の子テストは正規表現では追えず数えてしまうので、使わない）。本物の実行ファイルの待ち受けへ実際に要求を送るため、`traceability.md` の「サーバ経由」列と上記の一覧では `server-test` と同じに数える。検査は題名の文字列照合で、そのテストが要求の振る舞いを確かめているかはレビューで確認する。`e2e.yml` は管理画面・管理 API に関わる変更のときだけ走る点に注意。e2e だけでサーバ経由とする要求は作らない（`e2e.yml` はパスフィルタ付きで、関係する変更でも走らないことがあるため）。作る場合は PR 本文に理由を書く
- `traceability.md` の「サーバ経由の検証がない有効な機能要求」で、結線が未確認の要求を一覧できる。新しい機能要求を足したら、この一覧に載せない。設定の既定値など、サーバを通す意味がない要求は一覧に残してよいが、理由を PR 本文に書く
- 判定ロジックの回帰テストは `scripts/test_reqctl.py`（`python3 scripts/test_reqctl.py`）

テストを実装したら `validate --check-tests` が通るようになる。全テストが揃った時点で `.github/workflows/req-lint.yml` の `--check-tests` を有効化する。

## 設計上の要点

### ルーティングは3段

```
① ?ns= あり     → containerd 経由。上流が確定するので探索しない  (REQ-0001)
② メモに記録あり → 過去に解決済み。記録された上流へ直接           (REQ-0003)
③ どちらも無い   → 順序フォールバック docker.io → ghcr.io → quay.io (REQ-0002)
```

③ で解決したら ①② のために必ず記録する。③ の途中で応答しない上流があれば待ち時間（既定 5 秒）で打ち切って次へ進む（REQ-0057 / 0059）。記録した上流が不存在を返したら記録を破棄して ③ からやり直し（REQ-0056）、設定順序を変えたときも記録を破棄する（REQ-0058）。名前衝突は設定順序で決定的に解決し（REQ-0007）、取得元は UI に表示する（REQ-0041）。

### 保存は blob 共有・タグ空間分離

```
data/
  blobs/sha256/<digest>            全上流で共有（重複排除, REQ-0021）
  upstreams/<registry>/index.json  タグ空間は上流ごと（provenance, REQ-0022）
  index.redb                       アクセス記録（退避順序の元）・ルーティングメモ・タグの再検証状態。負のキャッシュと統計は主記憶
```

### 越えてはいけない制約

- **書き込み系エンドポイントを実装しない**（REQ-0031）
  - 管理用待ち受けの `/admin/api/*`（拒否リストの操作）は OCI の書き込み系ではない。ただしクライアント向けの待ち受けには載せない（REQ-0063）
- **認証情報なしで取得できないイメージを保存しない**（REQ-0013）— 認証情報は Docker Hub の要求回数制限を緩和する目的に限る（REQ-0016）
- **blob 全体を主記憶に載せない**（REQ-0051）— `pull_blob_stream` / `pull_blob_stream_partial` を使う
- **メモリ上限を自前で持たない**（REQ-0055）— OS またはコンテナ実行環境に委ねる
- **イメージ参照に上流を識別するパス要素を要求しない**（REQ-0006）— これがプロジェクトの存在理由

## 技術スタック

依存解決と `cargo check --all-targets` は確認済み。

| 用途 | crate | 備考 |
|---|---|---|
| HTTP サーバ | axum 0.8 | |
| 上流通信 | oci-client 0.17 | oras-project 配下。`pull_blob_stream_partial` でレジューム可 |
| HTTP クライアント | reqwest 0.13 | **oci-client が 0.13 に依存**。0.12 に固定すると TLS スタックが二重になる。feature は `rustls`（0.12 の `rustls-tls` から改名） |
| 索引 | redb 5 | 単一ファイル。sled は 2024-10 以降停滞しているため不採用 |
| UI 同梱 | rust-embed 8 | `include_dir` は更新が止まっているため不採用 |
| 設定 | figment 0.10 | TOML パースは figment 経由。`toml` を直接依存に足すと版が二重になる |

## 規約

- ドキュメント・コミットメッセージ・コードコメントは日本語
- コミットメッセージは何を変えたかではなく**なぜ変えたか**を書く
- 要求に紐づく変更は本文に要求 ID を含める
- `cargo clippy -- -D warnings` と `cargo fmt --check` を通す
