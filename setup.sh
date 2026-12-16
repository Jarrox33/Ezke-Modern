#!/data/data/com.termux/files/usr/bin/bash
# QuestPatch setup for Termux. Run it once from the folder that holds
# questpatch.js and qp:   bash setup.sh
set -u

say() { printf '[qp-setup] %s\n' "$*"; }
fail() { printf '[qp-setup] ERROR: %s\n' "$*" >&2; exit 1; }

SRC="$(cd "$(dirname "$0")" && pwd)"
DEST="$HOME/questpatch"
PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
BIN_DIR="$PREFIX/bin"

command -v pkg >/dev/null 2>&1 || fail "run this inside Termux (pkg not found)"
[ -f "$SRC/questpatch.js" ] || fail "questpatch.js missing next to setup.sh"
[ -f "$SRC/qp" ] || fail "qp missing next to setup.sh"

if ! command -v frida >/dev/null 2>&1 || ! command -v frida-server >/dev/null 2>&1; then
    say "frida not installed; installing root-repo + frida (this can take a while)"
    pkg update -y >/dev/null 2>&1 || true
    pkg install -y root-repo >/dev/null 2>&1 || true
    pkg update -y >/dev/null 2>&1 || true
    pkg install -y frida || fail "pkg install frida failed; try: pkg install root-repo && pkg update && pkg install frida"
fi

command -v frida >/dev/null 2>&1 || fail "frida CLI still missing after install"
command -v frida-server >/dev/null 2>&1 || fail "frida-server still missing after install"

mkdir -p "$DEST" || fail "cannot create $DEST"
if [ "$SRC" != "$DEST" ]; then
    cp "$SRC/questpatch.js" "$DEST/questpatch.js" || fail "cannot copy questpatch.js"
    cp "$SRC/qp" "$DEST/qp" || fail "cannot copy qp"
fi
chmod 700 "$DEST/qp" "$DEST/questpatch.js" || true

mkdir -p "$BIN_DIR" || fail "cannot create $BIN_DIR"
ln -sf "$DEST/qp" "$BIN_DIR/qp" || fail "cannot link qp into $BIN_DIR"

say "installed to $DEST"
say "frida version: $(frida --version 2>/dev/null)"
say "next steps:"
say "  qp list                # find the package name of a game"
say "  qp <package>           # spawn the game with the patch"
say "  qp attach <package>    # or attach to a running game"
