#!/system/bin/sh
# Remove only the DenyList entries QuestHide added, then delete its state.
MODDIR=${0%/*}
if [ -f "$MODDIR/system/bin/qh" ]; then
    sh "$MODDIR/system/bin/qh" purge >/dev/null 2>&1 || true
fi
rm -rf /data/adb/questhide
