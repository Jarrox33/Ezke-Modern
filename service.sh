#!/system/bin/sh
# Late-start: re-apply the QuestHide target list and DenyList enforcement policy.
# Idempotent; keep it quiet so boot logs stay readable.

MODDIR=${0%/*}
[ -f "$MODDIR/system/bin/qh" ] || exit 0
sh "$MODDIR/system/bin/qh" boot >/dev/null 2>&1
