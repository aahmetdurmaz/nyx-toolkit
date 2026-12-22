#!/usr/bin/env bash
set -euo pipefail

SERVER="${NYX_SERVER:-https://c2.ahmetdurmaz.com}"
DL="${NYX_DL:-https://dl.ahmetdurmaz.com}"
ID="${NYX_ID:-$(hostname -s 2>/dev/null || hostname)}"
TRANSPORT="${NYX_TRANSPORT:-poll}"
DIR="${NYX_DIR:-/tmp/nyx}"
BIN="$DIR/nyx-agent"
LOG="$DIR/agent.log"
PIDFILE="$DIR/agent.pid"

if [[ "${1:-}" == "--uninstall" || "${1:-}" == "stop" ]]; then
  if [[ -f "$PIDFILE" ]]; then
    kill "$(cat "$PIDFILE")" 2>/dev/null || true
    rm -f "$PIDFILE"
  fi
  pkill -f "$BIN" 2>/dev/null || true
  rm -rf "$DIR"
  echo "nyx-agent stopped and removed"
  exit 0
fi

case "$(uname -m)" in
  x86_64|amd64) ASSET=lin ;;
  aarch64|arm64) ASSET=arm ;;
  *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;;
esac

mkdir -p "$DIR"
curl -fsSL "${DL%/}/${ASSET}" -o "$BIN"
chmod +x "$BIN"

args=(--server "$SERVER" --id "$ID" --transport "$TRANSPORT" --state "$DIR/agent.state" --key "$DIR/agent.key")
if [[ -n "${NYX_TOKEN:-}" ]]; then
  args+=(--token "$NYX_TOKEN")
else
  args+=(--auto-enroll)
fi

if [[ -f "$PIDFILE" ]]; then
  old="$(cat "$PIDFILE" 2>/dev/null || true)"
  [[ -n "$old" ]] && kill "$old" 2>/dev/null || true
fi

if [[ "${NYX_FOREGROUND:-0}" == "1" ]]; then
  exec "$BIN" "${args[@]}"
fi

nohup "$BIN" "${args[@]}" >"$LOG" 2>&1 &
echo $! > "$PIDFILE"
sleep 1
if kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  echo "nyx-agent started (tmp): id=$ID server=$SERVER pid=$(cat "$PIDFILE") log=$LOG"
else
  echo "nyx-agent failed to start; see $LOG" >&2
  tail -5 "$LOG" >&2 || true
  exit 1
fi
