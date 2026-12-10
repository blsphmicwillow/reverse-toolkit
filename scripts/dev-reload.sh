#!/bin/bash
# Build the debug app and swap it into the user's left-tiled window without leaving a blank gap.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
export DISPLAY=${DISPLAY:-:0}
unset WAYLAND_DISPLAY
DIR=/tmp/opencode/reverse-toolkit-demo
mkdir -p "$DIR"
TOOLCHAIN=/home/willow/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin

cd "$ROOT/app"
RUSTUP_TOOLCHAIN=stable \
  RUSTC="$TOOLCHAIN/rustc" \
  RUSTDOC="$TOOLCHAIN/rustdoc" \
  "$TOOLCHAIN/cargo" build "$@"

OLD_PID=$(cat "$DIR/app.pid" 2>/dev/null || true)
OLD_WID=""
if [ -n "${OLD_PID:-}" ]; then
  OLD_WID=$(wmctrl -lp 2>/dev/null | awk -v p="$OLD_PID" '$3==p {print $1; exit}')
fi
if [ -n "${OLD_WID:-}" ]; then
  eval "$(xdotool getwindowgeometry --shell "$OLD_WID" 2>/dev/null)" || true
fi
X=${X:-8}
Y=${Y:-68}
WIDTH=${WIDTH:-952}
HEIGHT=${HEIGHT:-1042}

"$ROOT/app/target/debug/reverse-toolkit" >"$DIR/app-live.log" 2>&1 &
NEW=$!
echo "$NEW" >"$DIR/app.pid"

NEW_WID=""
for _ in $(seq 1 80); do
  NEW_WID=$(wmctrl -lp 2>/dev/null | awk -v p="$NEW" '$3==p {print $1; exit}')
  [ -n "$NEW_WID" ] && break
  sleep 0.25
done
if [ -z "$NEW_WID" ]; then
  echo "reverse-toolkit window did not appear" >&2
  exit 1
fi

wmctrl -ia "$NEW_WID" 2>/dev/null || true
xdotool windowraise "$NEW_WID" 2>/dev/null || true
xdotool windowmove "$NEW_WID" "$X" "$Y" 2>/dev/null || true
xdotool windowsize "$NEW_WID" "$WIDTH" "$HEIGHT" 2>/dev/null || true
sleep 7

# KWin clamps the window to its 1000 px minimum when moved. Tile it left so the user keeps the
# exact half-screen layout with the chat on the right.
xdotool key --clearmodifiers super+Left 2>/dev/null || true
sleep 1

if [ -n "${OLD_PID:-}" ]; then
  kill "$OLD_PID" 2>/dev/null || true
fi

GEOM=$(wmctrl -lpG 2>/dev/null | awk -v p="$NEW" '$3==p {print $4" "$5" "$6"x"$7; exit}')
echo "reloaded pid=$NEW geometry=${GEOM:-unknown}"
