#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

# Build locally and make each directory usable on a NAS with no source checkout.
out=dist
if [ "$#" -eq 0 ]; then
  set -- amd64 arm64
fi
for arch in "$@"; do
  case "$arch" in
    amd64|arm64) ;;
    *) echo "Choose amd64 or arm64" >&2; exit 2 ;;
  esac
  folder="$out/$arch"
  mkdir -p "$folder"
  tag="hainan-iptv:local-$arch"
  file="$folder/hainan-iptv-linux-$arch.tar.gz"
  docker buildx build --platform "linux/$arch" --tag "$tag" --load .
  docker image save "$tag" | gzip -1 > "$file.part"
  gzip -t "$file.part"
  mv "$file.part" "$file"
  sed -e "s|image: hainan-iptv:local$|image: $tag|" -e '/^    build: /d' compose.yaml > "$folder/compose.yaml"
  docker compose -f "$folder/compose.yaml" config -q
  cp docs/nas.md "$folder/README.md"
  if command -v zip >/dev/null; then
    (cd "$folder" && zip -0 -X -q "../hainan-iptv-$arch.zip" README.md compose.yaml "hainan-iptv-linux-$arch.tar.gz")
  fi
done
