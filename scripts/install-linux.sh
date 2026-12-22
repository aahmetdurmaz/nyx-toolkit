#!/usr/bin/env bash
set -euo pipefail

DL_BASE="${NYX_DL_BASE:-https://dl.ahmetdurmaz.com}"
SERVER=""
TOKEN=""
ID="$(hostname -s 2>/dev/null || hostname)"
TRANSPORT="poll"
UNINSTALL=0
NO_START=0
AUTO_ENROLL=0

usage() {
  cat >&2 <<'EOF'
nyx-agent linux installer

  install:   curl -fsSL https://dl.ahmetdurmaz.com/install.sh | sudo bash -s -- \
               --server https://c2.ahmetdurmaz.com --token <fleet-token> [--id <name>] [--transport poll]

  uninstall: curl -fsSL https://dl.ahmetdurmaz.com/install.sh | sudo bash -s -- --uninstall

options:
  --server URL        fleet server URL (http/https/ws/wss)
  --token TOKEN       fleet token ([server] token from nyx.toml)
  --auto-enroll       derive the token from machine-id + hostname + mac (sha256)
  --id NAME           agent id (default: hostname)
  --transport T       poll | ws | dns | tcp | mail-imap | mail-pop (default: poll)
  --dl URL            binary base URL (default: https://dl.ahmetdurmaz.com)
  --no-start          install the unit but do not start it
  --uninstall         stop and remove the agent and its service
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="${2:-}"; shift 2 ;;
    --token) TOKEN="${2:-}"; shift 2 ;;
    --id) ID="${2:-}"; shift 2 ;;
    --transport) TRANSPORT="${2:-}"; shift 2 ;;
    --dl) DL_BASE="${2:-}"; shift 2 ;;
    --auto-enroll) AUTO_ENROLL=1; shift ;;
    --no-start) NO_START=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

SERVICE="nyx-agent"
BIN=/usr/local/bin/nyx-agent
STATE_DIR=/var/lib/nyx-agent
UNIT=/etc/systemd/system/${SERVICE}.service

if [[ "$(id -u)" -ne 0 ]]; then
  echo "run as root (sudo)" >&2
  exit 1
fi

if [[ "$UNINSTALL" -eq 1 ]]; then
  systemctl stop "$SERVICE" 2>/dev/null || true
  systemctl disable "$SERVICE" 2>/dev/null || true
  rm -f "$UNIT"
  systemctl daemon-reload 2>/dev/null || true
  rm -f "$BIN"
  rm -rf "$STATE_DIR"
  echo "nyx-agent removed"
  exit 0
fi

if [[ -z "$SERVER" ]]; then
  usage
  exit 2
fi
if [[ -z "$TOKEN" && "$AUTO_ENROLL" -eq 0 ]]; then
  echo "need --token <fleet-token> or --auto-enroll" >&2
  usage
  exit 2
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;;
esac

command -v systemctl >/dev/null || { echo "systemd required" >&2; exit 1; }

ASSET=$([[ "$ARCH" == "x86_64" ]] && echo lin || echo arm)

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

echo "downloading nyx-agent ($ARCH)..."
curl -fsSL "${DL_BASE%/}/${ASSET}" -o "$TMP"
install -D -m 0755 "$TMP" "$BIN"
mkdir -p "$STATE_DIR"

args=(--server "$SERVER" --transport "$TRANSPORT" --id "$ID" --state "$STATE_DIR/agent.state" --key "$STATE_DIR/agent.key")
if [[ "$AUTO_ENROLL" -eq 1 ]]; then
  args+=(--auto-enroll)
else
  args+=(--token "$TOKEN")
fi

ARGS_QUOTED=""
for a in "${args[@]}"; do
  ARGS_QUOTED+="$(printf '%q ' "$a")"
done

cat > "$UNIT" <<EOF
[Unit]
Description=nyx agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$STATE_DIR
ExecStart=$BIN $ARGS_QUOTED
Restart=always
RestartSec=5
Environment=NYX_DEBUG=0

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "$SERVICE" >/dev/null
if [[ "$NO_START" -eq 0 ]]; then
  systemctl restart "$SERVICE"
  sleep 1
  systemctl --no-pager --lines=5 status "$SERVICE" || true
fi
echo "nyx-agent installed: id=$ID transport=$TRANSPORT server=$SERVER"
