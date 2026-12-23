# oci-cache

複数の上流レジストリに対応する、**パスを変えない**プルスルーキャッシュ。Web UI を同梱した単一実行ファイルとして動作する。

> **状態: 想定順序1〜5（ルーティング・取得・保存・仕様準拠・UI）は実装済み。`--config <path>` で設定ファイルを読み、実行ファイルとして起動できる。OCI distribution-spec の conformance スイート（取得系）も実際の docker.io に対して Green。容量による退避・GC・索引の最適化は、起動時に開始する定期メンテナンスが行う（`[storage] capacity` で上限を設定できる）。**

> **既知の未達**
>
> 現時点で、ストーリー単位の未達として把握しているものはありません。
>
> `docs/requirements/generated/traceability.md` の「検証手段が定義された有効要求 100%」は、要求ごとにテスト名が登録されていることしか示さない（[#20](https://github.com/windschord/oci-cache/issues/20)）。その他の確認事項は [#15](https://github.com/windschord/oci-cache/issues/15) 〜 [#21](https://github.com/windschord/oci-cache/issues/21)。

## 解こうとしている問題

ホームラボでコンテナレジストリのキャッシュを立てようとすると、既存の選択肢はいずれかの点で外れる。

| | 複数上流 | パス無変更 | UI | 構成要素 |
|---|---|---|---|---|
| distribution (registry:2) | ✗ 1上流のみ | ○ | ✗ | 1 |
| zot (sync 拡張) | ○ | ✗ destination プレフィックス | ○ | 1 |
| Harbor proxy cache | ○ | ✗ プロジェクト名が必要 | ○ | 多数 + PostgreSQL |
| Nexus OSS group repo | ○ | ○ | △ 汎用ブラウザ | JVM |
| rpardini/docker-registry-proxy | ○ | ◎ 完全透過 | ✗ | 1 |
| **oci-cache** | **○** | **○** | **○** | **1** |

「パスを変えない」と「UI がある」を同時に満たす既製品が見当たらなかったことが、このプロジェクトの出発点。

## 方式

パスにプレフィックスを付けずに複数の上流を捌くために、**取得元の判別をパスではなく別の2つの手掛かりで行う**。

```
GET /v2/library/nginx/manifests/latest
  │
  ├─ ① 名前空間ヒント (?ns=docker.io) がある
  │     → containerd 経由。上流が確定するので探索しない
  │
  ├─ ② ルーティングメモに記録がある
  │     → 過去に解決済み。記録された上流へ直接
  │
  └─ ③ どちらも無い
        → 順序フォールバック: docker.io → ghcr.io → quay.io
           最初に成功した上流を採用し、①②のために記録する
           応答しない上流は待ち時間（既定 5 秒）で打ち切って次へ進む（REQ-0057 / 0059）
           記録した上流が不存在を返したら記録を破棄して③をやり直す（REQ-0056）
           設定順序を変えたときも記録を破棄する（REQ-0058）
```

- **①** は containerd が `hosts.toml` 経由のミラー要求に付与する `ns` クエリパラメータを使う。Kubernetes からの取得はこれで決定的に解決する
- **③** は Nexus の group repository と同じ考え方。Docker Engine は名前空間ヒントを送らないため、ワークステーションからの取得はこの経路になる
- 名前衝突は設定順序で決定的に解決する（REQ-0007）。どの上流から取得したかは UI に表示する（REQ-0041）

上の探索は、**保存済みで有効な内容が無いときだけ**行う（US-004）。

- blob とダイジェスト参照のマニフェストは、保存済みなら上流へ一切問い合わせずに返す。上流が止まっていても返る
- タグ参照のマニフェストは、有効期間内（既定 30 分）なら同様に返す。探す上流は、`?ns=` があればそれ、無ければルーティングメモが記録した上流だけ（記録が無ければ通常の探索）。名前が衝突するリポジトリで、設定順序が後の上流の内容を返さないため（REQ-0007）。有効期間を過ぎたときは上流へ再検証し、上流に届かなければ保存済みの内容を返して `Warning: 110 - "Response is stale"` で再検証されていないことを示す（REQ-0014）。上流が認可を拒否した・不存在を返した・想定外の応答（401 / 403 / 他の 4xx）を返したときは返さない。stale にするのは、通信エラー・待ち時間超過・5xx・429 のときだけ
- タグの最終再検証時刻とルーティングメモは `index.redb` に保持するので、再起動の直後でも有効期間内のタグは上流へ問い合わせず（REQ-0080）、解決済みのリポジトリは探索しない（REQ-0079。設定順序を変えて起動したときは記録を破棄する）。書き出しは定期（30 秒ごと）に加え、通常の停止（SIGTERM / Ctrl-C）では終了前に保留中の変更を書き出す。強制終了（SIGKILL・電源断）では直近 30 秒以内の更新が失われうるが、その分は取り直すだけで安全側に倒れる。負のキャッシュ（REQ-0004）と統計は保持しない
- 保存済みの内容は、取得時と別のリポジトリ参照からも、ダイジェストを指定すれば返る（blob は全上流で共有しているため）。即時に止めたい内容は拒否リストで止める

### クライアント側の想定構成

本システムは、クライアントが取得先をミラーとして本システムへ向けることで経由する。上流ごとに向け先を分けられるかは、クライアントの種類で決まる（REQ-0078）。

- **Docker の classic image store**: `daemon.json` の `registry-mirrors` は **docker.io にしか効かない**。ghcr.io や quay.io のイメージは本システムを経由しない
- **containerd（kubeadm など）**: `/etc/containerd/certs.d/<host>/hosts.toml` で、docker.io / ghcr.io / quay.io のそれぞれに本システムをミラーとして指定できる。このとき containerd が `?ns=<元のレジストリ>` を付けるので、本システムは上流を確定でき、イメージ参照は書き換えない
- **Docker の containerd image store**: `/etc/docker/certs.d/<host>/hosts.toml` が読まれるとされる。**実機での確認は未了**

`hosts.toml` の例（ghcr.io 用。`/etc/containerd/certs.d/ghcr.io/hosts.toml`）。上流ごとにディレクトリ名と `server` が変わる。

| 上流 | ディレクトリ | `server` |
|---|---|---|
| docker.io | `certs.d/docker.io/` | `https://registry-1.docker.io`（docker.io 自体ではなく実体のホスト） |
| ghcr.io | `certs.d/ghcr.io/` | `https://ghcr.io` |
| quay.io | `certs.d/quay.io/` | `https://quay.io` |

```toml
server = "https://ghcr.io"

[host."https://cache.example:5000"]
  capabilities = ["pull", "resolve"]
```

- 本システムを TLS なしで待ち受けさせる場合は、`skip_verify` ではなく `http` スキームで書く（`[host."http://cache.example:5000"]`）。`skip_verify` は TLS の証明書検証を省くだけで、HTTP 接続にはならない
- containerd 1.x では、`/etc/containerd/config.toml` に `[plugins."io.containerd.grpc.v1.cri".registry]` の `config_path = "/etc/containerd/certs.d"` を設定しないと `certs.d` が読まれない。2.x では既定で読まれる版もあるが、バージョンにより必要なため、使う版の文書で確認すること

`capabilities` を pull と resolve に限るのは、本システムが書き込み系を実装しないため（REQ-0031）。

### 保存

OCI Image Layout 仕様に準拠する。blob は全上流で共有して重複排除し、タグの情報だけを上流ごとに分離する。

```
data/
  blobs/sha256/<digest>            全上流で共有（重複排除）
  upstreams/docker.io/index.json   タグ空間は上流ごと（取得元を追跡可能）
  upstreams/ghcr.io/index.json
  upstreams/quay.io/index.json
  index.redb                       アクセス記録（サイズ・最終参照の順序。退避に使う）・ルーティングメモ・タグの再検証状態（負のキャッシュと統計は主記憶）
```

標準仕様に従うので、保存内容は `skopeo` や `crane` で直接検査できる。

版を更新するときと前の版へ戻すときは、動いているプロセスを止めてから入れ替える。同じ保存領域を 2 つのプロセスで使うことはできず、通常は後から起動した側が止まるが、2026-12-21 より前のビルド（redb 4.2 以前）は新しい版が使っているファイルを開けてしまい、記録や拒否リストを壊すおそれがある。

## 範囲

- **やること**: 取得系エンドポイントのみ。公開イメージのキャッシュ。Web UI と Prometheus 形式のメトリクス
- **やらないこと**: 書き込み系エンドポイント（REQ-0031）。非公開イメージの保持（REQ-0013）

非公開イメージを保持しないのは意図的な判断で、認証を経て取得した内容を保存すると認証を持たない下流へ配信され、上流のアクセス制御を迂回する経路になるため。認証情報は Docker Hub の要求回数制限を緩和する目的に限って用い（REQ-0016）、保存するのは認証情報なしで取得できることを確認できたイメージに限る（REQ-0019）。

## 要求管理

要求は `docs/requirements/` の YAML レジストリで管理し、機械検証で整合性を保つ。設計は永続化せず PR 本文に書く。

```bash
python3 scripts/reqctl.py validate --strict   # 検査
python3 scripts/reqctl.py generate            # generated/ を再生成
python3 scripts/reqctl.py impact REQ-0002     # 変更前の影響範囲確認
python3 scripts/reqctl.py stats               # 件数サマリ
```

| ドキュメント | 内容 |
|---|---|
| [generated/index.md](docs/requirements/generated/index.md) | 全要求一覧 |
| [generated/traceability.md](docs/requirements/generated/traceability.md) | ストーリー → 要求 → 検証手段 |
| [generated/graph.md](docs/requirements/generated/graph.md) | 要求間の関係グラフ |

PR では `.github/workflows/req-lint.yml` が同じ検査（`validate --strict` と `generated/` の再生成漏れ）を実行する。

現状: 要求 54 件（active 53 / superseded 1）、ストーリー 8 件、用語 16 件。

### 配信の即時停止（拒否リスト）

保存済みの内容は、有効期間の間は上流の状態を確かめずに返す。保存後に非公開化された、セキュリティ上の理由で不適切になった、といった内容を即時に止めたい時は、拒否リストへ登録する（REQ-0093 / 0061 / 0062）。登録した対象は HTTP 403 を返し、再起動後も有効で、解除するまで続く。

操作はクライアント向けとは別の**管理用待ち受け**で、管理用トークンを付けて行う（REQ-0063 / 0064）。`[admin] token` を設定した時だけ開き（REQ-0065）、宛先の既定は `127.0.0.1:5001`。画面は `http://127.0.0.1:5001/`。認証に失敗した送信元には遅延を課し、続くと一定時間締め出す（REQ-0083 / 0084）。送信元は IPv4 ではアドレスごと、IPv6 では既定で上位 64 ビットが同じものをまとめて数える（`[admin] ipv6_prefix`、48〜128 で変更可。アドレスを替えて締め出しを避けられないようにするため）。失敗と締め出しは送信元アドレス付きで記録し（REQ-0085）、`allowed_sources` で送信元の範囲を絞れる（REQ-0086）。設定は `config.example.toml` の `[admin]` を参照。

管理用待ち受けの送信元は、接続の相手アドレスだけで判定する（`X-Forwarded-For` は要求の送り手が書き換えられるため、意図的に読まない）。そのため、リバースプロキシや NAT の背後に置く場合や、同じ計算機のローカルプロセス（ループバック）から使う場合は、すべての利用者が 1 つの送信元アドレスに見える。1 人の失敗で全員が締め出され、`allowed_sources` でも利用者を区別できない。

#### イメージとタグを選んで止める（推奨）

管理画面で、キャッシュ済みのイメージとタグを選んで拒否する（REQ-0069 / 0073）。ダイジェストを調べる必要はない。

- 選んだタグ名での取得が止まる。タグの指す先が後から変わっても、タグ名の拒否は続く（REQ-0069）。
- そのタグが今指しているマニフェスト（マニフェストリストなら子を含む）も止まる。タグが解決した内容が別の拒否で止まっていた場合や、登録と並行して解決した場合も含む。別のリポジトリ名＋ダイジェストで取得する経路も塞がる（REQ-0070 / [#22](https://github.com/windschord/oci-cache/issues/22)）。
- config と層（layer）は、既定では止めない。層は他のイメージと共有されていることが多く、止めると無関係なイメージも 403 になる。内容そのものを止めたい時だけ「config と層も止める」を選ぶ（REQ-0071）。
- 解除はタグを解除するだけでよい。そのタグだけに由来する拒否はまとめて外れ、他のタグや直接登録でも止めている分は残る（REQ-0072）。
- 選べるのはキャッシュ済みのタグだけ（導出に上流への問い合わせが要らないようにするため）。

#### リポジトリ参照・ダイジェストの直接登録

管理画面の「リポジトリ参照・ダイジェストを直接登録」から、リポジトリ参照やダイジェストを直接登録することもできる。

- リポジトリ参照の拒否は、そのパスでの要求に加え、そのリポジトリのキャッシュ済みのタグから辿れるマニフェストも止める（REQ-0093）。拒否している間に増えたタグの分も含む。ダイジェストは全リポジトリで共有するので、同じ内容を持つ別のリポジトリ（ミラーなど）の取得も止まる。
- config と層は、「config と層も止める」を選んだ時だけ止める。
  - 制限: マニフェストリストの子のうち、まだ保存していないもの（取得していない別アーキテクチャの分など）は、子のマニフェストは止まるが、その config と層は止まらない（[#64](https://github.com/windschord/oci-cache/issues/64)）。止めたい config や層が分かっている時は、ダイジェストを直接登録する。
- 内容を読めず導出し切れないタグがある時は、リポジトリ参照と読めた分を拒否したうえで、登録の操作は失敗と応答する。ある上流のタグの記録（`index.json`）が壊れている場合も、他の上流の分は拒否する。起動時は、エラーをログに残して配信を始める。
- タグに記録されていない内容（過去にタグが指していた内容や、ダイジェスト指定だけで取得した内容）は対象にならない。そのダイジェストを直接登録する。
- ダイジェストの直接登録は、指定した 1 件だけを止める。

主な既定値:

| 項目 | 既定 | 要求 |
|---|---|---|
| タグ参照マニフェストの有効期間 | 30分 | REQ-0015 |
| ネガティブキャッシュの有効期間 | 30分 | REQ-0005 |
| 保存領域の上限 | ファイルシステム全容量の 50% | REQ-0026 |
| 常駐メモリの上限 | 設けない（OS / コンテナに委ねる） | REQ-0055 |
| 上流問い合わせの待ち時間 | 5秒 | REQ-0059 |
| 強制再取得の抑止時間 | 60秒 | REQ-0046 |
| 管理用待ち受けの宛先 | `127.0.0.1:5001`（`[admin] token` を設定した時だけ開く） | REQ-0065 / 0066 |

有効期間は UI からの強制再取得で待たずに更新できる（REQ-0017）。連続した強制再取得は抑止時間の間だけ受け付けない（REQ-0045）。保存領域の上限は設定で上書きできる（REQ-0027）。

## 技術選定

| 領域 | 採用 | 理由 |
|---|---|---|
| 言語 | Rust | サーバ側は Go でも自作が必要（ggcr の `pkg/registry` はテスト用途と明記されている）ため、言語選択の決め手が「既存の Rust 製ツールとの収束」になった |
| HTTP | axum 0.8 | |
| 上流通信 | oci-client 0.17 | `pull_blob_stream_partial` によるレジューム可能なストリーム取得（REQ-0051 の前提） |
| 保存 | OCI Image Layout + redb 5 | 標準仕様 + 単一ファイルで完結する索引 |
| UI 同梱 | rust-embed 8 | 単一実行ファイル要件（REQ-0043 / REQ-0050） |

## 実装の進め方

[OCI distribution-spec の conformance テストスイート](https://github.com/opencontainers/distribution-spec/tree/main/conformance) を **最初に CI へ組み込み、Red の状態から始める**。フルスクラッチで実際に刺さるのは認証でも保存でもなく、`Docker-Content-Digest` ヘッダ、メディアタイプのネゴシエーション、マニフェストリストの扱い、範囲指定取得といった仕様の細部であるため。

想定順序:

1. ルーティング解決（REQ-0001 / 0002 / 0003 / 0007 / 0009 / 0056 〜 0059）
2. 上流からの取得と中継（REQ-0010 / 0051）
3. OCI Image Layout による保存（REQ-0020 / 0021 / 0022）
4. 仕様準拠（REQ-0030 〜 0036）
5. UI と観測（REQ-0040 〜 0047）

### 開発環境

| 置き場所 | 何のためか |
|---|---|
| `config.example.toml` | 設定できる項目の雛形。既定値は要求側で決まっているので、対応する要求 ID を併記してある |
| `ui/` | Web UI の静的資産。実行ファイルへ埋め込む（REQ-0043） |
| `scripts/conformance.sh` | conformance スイートの実行。CI と手元で同じ手順を踏む |
| `docs/verification/review.md` | 検証手段が `review` の要求（REQ-0050 / 0053 / 0055）の確認手順 |

ログの量は環境変数 `RUST_LOG` で決まる（`tracing` の書式。例: `RUST_LOG=oci_cache=debug`）。未設定のときは `info` 以上を出す。

CI は次のワークフローに分けてある。

| ワークフロー | 見るもの |
|---|---|
| `req-lint.yml` | 要求レジストリの矛盾と `generated/` の再生成漏れ |
| `audit.yml` | 依存の既知の脆弱性の検査（`cargo audit`）。依存に関わる PR・main への push・週 1 回。更新の取り込みは `.github/dependabot.yml` |
| `ci.yml` | `cargo fmt` / `cargo clippy` / `cargo test`、`Cargo.toml` が宣言する最小 Rust 版で組めるかの確認、amd64・arm64 双方のビルド（REQ-0050 / 0053） |
| `conformance.yml` | 取得系の仕様準拠（REQ-0030）。実際の docker.io に対して Green |
| `e2e.yml` | 管理画面のブラウザテスト（`e2e/`、Playwright）。管理画面・管理 API に関わる変更のときだけ実行 |
| `client-compat.yml` | 実クライアント（Docker の containerd image store・containerd）との互換と amd64 / arm64 の起動確認。手動と週 1 回 |
| `release.yml` | タグを起点に両アーキテクチャの配布物を作ってリリースへ添付する（REQ-0053）。手順は [docs/release.md](docs/release.md) |

conformance を手元で回す場合は Go・`curl`・`jq` が要る。

```bash
./scripts/conformance.sh
```

## ライセンス

Apache-2.0
