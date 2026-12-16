#!/system/bin/sh
# Magisk Action button: print the current root-hiding state.
MODDIR=${0%/*}
exec sh "$MODDIR/system/bin/qh" status
