#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:?absolute output path}
[[ $out == /* ]]
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for arch in arm64 x86_64; do
  args=(-c release --arch "$arch" --product MerlinMacOS -Xswiftc -DDEIXIC_DISCOVER)
  swift build "${args[@]}"
  bin=$(swift build "${args[@]}" --show-bin-path)
  cp "$bin/MerlinMacOS" "$work/$arch"
done
lipo -create "$work/arm64" "$work/x86_64" -output "$out"
chmod 755 "$out"
arches=$(/usr/bin/lipo -archs "$out")
echo "Universal slices: $arches"
for arch in arm64 x86_64; do
  [[ " $arches " == *" $arch "* ]] || exit 1
done
otool -L "$out" > "$work/deps"
if awk '/^[[:space:]]/ && $1 !~ /^\/(System\/Library|usr\/lib)\// {print; bad=1} END {exit !bad}' "$work/deps"; then
  echo 'Unexpected non-system dependency' >&2
  exit 1
fi
