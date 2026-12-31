#!/usr/bin/env bash
# oci-cache と記録用中継を起動する（client-compat.yml / 手元の再現の共通部）。
#
#   クライアント → 中継 127.0.0.1:5000 → oci-cache 127.0.0.1:5002
#
# クライアントのミラー設定は中継（5000）を指す。中継の記録は $WORK/proxy.jsonl。
# 使い方: scripts/client-compat/start-stack.sh <実行ファイル> <作業ディレクトリ>
set -euo pipefail

bin="$(realpath "$1")"
work="$(mkdir -p "$2" && realpath "$2")"
here="$(cd "$(dirname "$0")" && pwd)"

mkdir -p "$work/data"
cat > "$work/config.toml" <<TOML
[server]
listen = "127.0.0.1:5002"

[storage]
path = "$work/data"

# ワークフローの取得の再試行が上流へ届くように、上流のエラーを記録しない（REQ-0112）
[cache]
upstream_error_ttl = "0s"
TOML

: > "$work/proxy.jsonl"
# 要求ヘッダは oci-cache 側では記録されないので、ログは info で足りる
RUST_LOG=info "$bin" --config "$work/config.toml" > "$work/oci-cache.log" 2>&1 &
echo $! > "$work/oci-cache.pid"
python3 -I "$here/recording_proxy.py" 5000 5002 "$work/proxy.jsonl" > "$work/proxy.log" 2>&1 &
echo $! > "$work/proxy.pid"

pids="$(cat "$work/oci-cache.pid") $(cat "$work/proxy.pid")"
stop_all() { kill $pids 2> /dev/null || true; }

for _ in $(seq 1 150); do
  if curl -fsS --max-time 2 -o /dev/null http://127.0.0.1:5000/v2/ 2>/dev/null; then
    echo "起動しました: 中継 5000 -> oci-cache 5002"
    exit 0
  fi
  # どちらかが先に落ちたら待たずに失敗にする
  for pid in $pids; do
    if ! kill -0 "$pid" 2> /dev/null; then
      echo "プロセス $pid が起動中に終了しました" >&2
      stop_all
      cat "$work/oci-cache.log" "$work/proxy.log" >&2 || true
      exit 1
    fi
  done
  sleep 0.2
done
echo "起動しませんでした" >&2
stop_all
cat "$work/oci-cache.log" "$work/proxy.log" >&2 || true
exit 1
