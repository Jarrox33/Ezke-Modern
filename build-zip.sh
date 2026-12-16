#!/bin/sh
# Builds dist/questhide-<version>.zip for "Magisk -> Modules -> Install from storage".
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
VERSION=$(sed -n 's/^version=//p' "$HERE/module/module.prop")
OUT=$HERE/dist/questhide-$VERSION.zip

mkdir -p "$HERE/dist"
rm -f "$OUT"
chmod 0755 "$HERE/module/system/bin/qh" \
           "$HERE/module/customize.sh" \
           "$HERE/module/service.sh" \
           "$HERE/module/uninstall.sh" \
           "$HERE/module/action.sh"

(cd "$HERE/module" && zip -q -r -X "$OUT" module.prop customize.sh service.sh uninstall.sh action.sh system)

echo "$OUT"
