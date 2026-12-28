#!/usr/bin/env bash
# タグと Cargo.toml の版を検査し、プレリリースかどうかを決める（release.yml の verify ジョブ）。
#
# 使い方: bash scripts/release-version.sh <タグ名> <Cargo.toml の版>
#
# 受け付けるタグは正式版の vX.Y.Z とリリース候補の vX.Y.Z-rc.N（N は 1 以上）だけ
# （docs/release.md）。SemVer として正しくても `rc1` や `beta` は受け付けない。
# `-rc10` は `-rc2` より前に並ぶなど、版の順序が意図とずれ、公開後は直せないため。
# 成功時は `prerelease=true` か `prerelease=false` だけを標準出力へ出す
# （そのまま GITHUB_OUTPUT へ書けるように）。テストは scripts/test_release_version.py。
set -euo pipefail
export LC_ALL=C

if [ "$#" -ne 2 ]; then
  echo "使い方: release-version.sh <タグ名> <Cargo.toml の版>" >&2
  exit 2
fi
tag="$1"
version="$2"

num='(0|[1-9][0-9]*)'
pattern="^v${num}\.${num}\.${num}(-rc\.[1-9][0-9]*)?\$"
if ! [[ "${tag}" =~ ${pattern} ]]; then
  echo "タグ ${tag} の形が不正です。vX.Y.Z か vX.Y.Z-rc.N（N は 1 以上）にしてください（docs/release.md）。" >&2
  exit 1
fi

if [ "${tag}" != "v${version}" ]; then
  echo "タグ ${tag} が Cargo.toml の版 v${version} と一致しません。" >&2
  echo "版を上げる PR を先に merge し、その merge コミットにタグを付け直してください（docs/release.md）。" >&2
  exit 1
fi

# 上の形の検査を通ったタグで `-` を含むのはリリース候補だけ
case "${tag}" in
  *-*) echo "prerelease=true" ;;
  *) echo "prerelease=false" ;;
esac
