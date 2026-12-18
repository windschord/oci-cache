#!/usr/bin/env python3
"""中継の記録（JSON Lines）から、クライアントの挙動を読み取る。

  summarize.py count <記録> <ns>        その ns 付きで届いた要求数を標準出力へ
  summarize.py count-blobs <記録> <ns>  その ns 付きの /blobs/ 要求で 200 / 206 を返した数
  summarize.py report <記録> <見出し>   観測結果を Markdown で標準出力へ

report は観測のみで、失敗にしない（Issue 19 / REQ-0032 / REQ-0035）。
"""
import json
import sys
from collections import Counter


def load(path):
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def kind(path):
    if "/manifests/" in path:
        return "manifests"
    if "/blobs/" in path:
        return "blobs"
    return "other"


def main():
    mode, path = sys.argv[1], sys.argv[2]
    entries = load(path)
    if mode == "count":
        print(sum(1 for e in entries if e["ns"] == sys.argv[3] and e["status"] < 400
                  and kind(e["path"]) != "other"))
        return
    if mode == "count-blobs":
        print(sum(1 for e in entries if e["ns"] == sys.argv[3]
                  and kind(e["path"]) == "blobs" and e["status"] in (200, 206)))
        return
    title = sys.argv[3]
    api = [e for e in entries if kind(e["path"]) != "other"]
    per_ns = Counter((e["ns"] or "(なし)", kind(e["path"]), e["method"]) for e in api)
    ranged = [e for e in api if "range" in e["req"]]
    man_ok = [e for e in api if kind(e["path"]) == "manifests"
              and e["method"] in ("GET", "HEAD") and e["status"] < 400]
    with_dcd = [e for e in man_ok if "docker-content-digest" in e["res"]]
    # ダイジェスト指定の取得は、タグ解決で得た Docker-Content-Digest を
    # 使った可能性が高い（断定はしない）
    by_digest = [e for e in man_ok if "/manifests/sha256:" in e["path"]]
    print(f"### {title}\n")
    print("| 観測項目 | 結果 |\n|---|---|")
    print(f"| 要求の総数（マニフェスト・blob） | {len(api)} |")
    print(f"| `Range` 付きの要求 | {len(ranged)} |")
    print(f"| マニフェスト応答のうち `Docker-Content-Digest` あり | {len(with_dcd)} / {len(man_ok)} |")
    print(f"| ダイジェスト指定のマニフェスト要求 | {len(by_digest)} |")
    print(f"| 要求の `User-Agent` | {', '.join(sorted({e['req'].get('user-agent', '-') for e in api})) or '-'} |")
    print("\n| `?ns=` | 種別 | メソッド | 件数 |\n|---|---|---|---|")
    for (ns, k, m), n in sorted(per_ns.items()):
        print(f"| {ns} | {k} | {m} | {n} |")
    if ranged:
        print("\n`Range` の例: `" + ranged[0]["req"]["range"] + "` -> " + str(ranged[0]["status"]))
    print()


if __name__ == "__main__":
    main()
