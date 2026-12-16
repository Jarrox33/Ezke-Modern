#!/system/bin/sh
# QuestHide setup hook. Runs from a Magisk flash (MODPATH is the staging dir)
# and from install.sh (MODPATH is the final module dir). Do not exit: Magisk
# sources this file in its installer.

SKIPUNZIP=0
MODPATH=${MODPATH:-/data/adb/modules/questhide}

chmod 0755 "$MODPATH/system/bin/qh" 2>/dev/null || true
chmod 0755 "$MODPATH/action.sh" "$MODPATH/service.sh" "$MODPATH/uninstall.sh" 2>/dev/null || true
chmod 0644 "$MODPATH/module.prop" 2>/dev/null || true

mkdir -p /data/adb/questhide
chmod 0700 /data/adb/questhide
chown 0:0 /data/adb/questhide 2>/dev/null || true

# Seed the default target list while magiskd is up. If the package service is
# not reachable during a flash, service.sh does the seed on first boot.
if command -v magisk >/dev/null 2>&1 && [ -f "$MODPATH/system/bin/qh" ]; then
    sh "$MODPATH/system/bin/qh" init >/dev/null 2>&1 || true
fi
