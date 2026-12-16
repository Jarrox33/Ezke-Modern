#!/bin/sh
# QuestHide installer.
#   Termux:  bash install.sh        (creates the qh wrapper, then asks su for root)
#   Root:    su -c "sh install.sh"  (copies the module and seeds targets)
# The module is copied straight into /data/adb/modules/questhide; no zip tool needed.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC=$HERE/module

# Termux convenience wrapper, written as the normal user before escalating.
if [ "${1:-}" != "--root" ] && [ -n "${PREFIX:-}" ] && [ -d "$PREFIX/bin" ] && [ -w "$PREFIX/bin" ] && [ -x "$PREFIX/bin/bash" ]; then
    cat > "$PREFIX/bin/qh" <<'EOF'
#!/data/data/com.termux/files/usr/bin/bash
# QuestHide launcher: runs the root-side qh controller through su.
QH=/data/adb/modules/questhide/system/bin/qh
[ -f "$QH" ] || QH=/system/bin/qh
cmd=""
for a in "$@"; do
    printf -v q '%q' "$a"
    cmd="$cmd $q"
done
exec su -c "sh '$QH'$cmd"
EOF
    chmod 0755 "$PREFIX/bin/qh"
    echo "Termux wrapper installed: qh"
fi

if [ "$(id -u)" != 0 ]; then
    exec su -c "sh '$HERE/install.sh' --root"
fi

[ -f "$SRC/module.prop" ] || { echo "module/ directory not found next to install.sh" >&2; exit 1; }
command -v magisk >/dev/null 2>&1 || { echo "magisk not found; root the headset first" >&2; exit 1; }

DST=/data/adb/modules/questhide
mkdir -p /data/adb/questhide
rm -rf "$DST"
mkdir -p "$DST"
cp -R "$SRC/." "$DST/"
chmod 0755 "$DST/system/bin/qh" "$DST/action.sh" "$DST/service.sh" "$DST/uninstall.sh" "$DST/customize.sh"
chmod 0644 "$DST/module.prop"
chown -R 0:0 "$DST" /data/adb/questhide 2>/dev/null || true
restorecon -R "$DST" /data/adb/questhide >/dev/null 2>&1 || true

# Same setup hook a Magisk flash runs, then seed targets now.
MODPATH="$DST" sh "$DST/customize.sh" || true
sh "$DST/system/bin/qh" init || true

echo ""
echo "QuestHide installed to $DST"
echo "Reboot the headset to activate the module, then run: qh doctor"
