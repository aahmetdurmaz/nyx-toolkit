#!/usr/bin/env bash
# nyx stack: imajı derler, eski container'ları kaldırır, sonra
# nyx-seaweedfs + nyx-server + cloudflared container'larını podman ile başlatır.
# Kullanım: scripts/stack.sh [--no-build]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PODMAN="${PODMAN:-podman}"
IMAGE="localhost/nyx-server:latest"
BUILD=1
[[ "${1:-}" == "--no-build" ]] && BUILD=0

command -v "$PODMAN" >/dev/null || { echo "podman bulunamadı" >&2; exit 1; }

# --- Cloudflare tunnel token: env > dosya > mevcut container -> .devtools/cloudflare.token
TOKEN_FILE="$ROOT/.devtools/cloudflare.token"
mkdir -p "$ROOT/.devtools"
if [[ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" ]]; then
    printf '%s' "$CLOUDFLARE_TUNNEL_TOKEN" > "$TOKEN_FILE"
elif [[ ! -s "$TOKEN_FILE" ]]; then
    "$PODMAN" inspect cloudflared --format '{{json .Config.Cmd}}' 2>/dev/null \
        | python -c 'import sys,json; c=json.load(sys.stdin); print(c[c.index("--token")+1])' > "$TOKEN_FILE" 2>/dev/null || true
fi
if [[ ! -s "$TOKEN_FILE" ]]; then
    echo "uyarı: cloudflared token bulunamadı (CLOUDFLARE_TUNNEL_TOKEN set et)" >&2
fi
TOKEN="$(cat "$TOKEN_FILE" 2>/dev/null || true)"

# --- 1) eski container'ları kaldır
for name in nyx-server cloudflared nyx-seaweedfs; do
    if "$PODMAN" container exists "$name" 2>/dev/null || "$PODMAN" ps -a --format '{{.Names}}' | grep -qx "$name"; then
        echo "kaldırılıyor: $name"
        "$PODMAN" rm -f "$name" >/dev/null
    fi
done

# --- 2) imajı derle
if [[ "$BUILD" == 1 ]]; then
    echo "imaj derleniyor: $IMAGE (rust:1-bookworm, birkaç dakika sürebilir)"
    "$PODMAN" build -f "$ROOT/scripts/Containerfile.nyx-server" -t "$IMAGE" "$ROOT"
fi

# --- 3) SeaweedFS (S3 transfer arka ucu, 127.0.0.1:8333)
"$PODMAN" network exists nyx-net 2>/dev/null || "$PODMAN" network create nyx-net >/dev/null
"$PODMAN" volume exists nyx-seaweedfs-data 2>/dev/null || "$PODMAN" volume create nyx-seaweedfs-data >/dev/null
"$PODMAN" run -d --name nyx-seaweedfs --network nyx-net --network-alias nyx-seaweedfs --restart unless-stopped \
    -p 8080:8080 -p 8333:8333 -p 9333:9333 \
    -v nyx-seaweedfs-data:/data \
    -v "$ROOT/.devtools/seaweedfs:/etc/seaweedfs:ro" \
    docker.io/chrislusf/seaweedfs:latest \
    server -dir=/data -s3 -s3.port=8333 -s3.config=/etc/seaweedfs/s3.json >/dev/null

# --- 4) nyx-server (repo kökü /work olarak bağlı; db, anahtarlar, logla host'ta kalır)
# Admin kanalı sadece host loopback'ine publish edilir (127.0.0.1:31340).
"$PODMAN" run -d --name nyx-server --network nyx-net --restart unless-stopped \
    -p 31337:31337 -p 31338:31338 -p 127.0.0.1:31339:31339 -p 31341:31341 \
    -p 127.0.0.1:31340:31340 \
    -v "$ROOT:/work:rw" \
    --entrypoint /usr/local/bin/nyx-server \
    "$IMAGE" --config /work/nyx.toml --admin-bind 0.0.0.0 --ui-bind 0.0.0.0 --s3-endpoint http://nyx-seaweedfs:8333 >/dev/null

# --- 5) cloudflared (host ağı: VM içindeki publish portlara 127.0.0.1'den erişir)
if [[ -n "$TOKEN" ]]; then
    "$PODMAN" run -d --name cloudflared --restart unless-stopped --network host \
        docker.io/cloudflare/cloudflared:latest \
        tunnel --no-autoupdate run --token "$TOKEN" >/dev/null
fi

sleep 3
echo
"$PODMAN" ps --filter name=nyx- --filter name=cloudflared --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
echo
echo "server logu:  $PODMAN logs -f nyx-server"
echo "TUI:          nyx-tui --server ws://127.0.0.1:31340"
