#!/usr/bin/env bash
set -euo pipefail

PODMAN="${PODMAN:-podman}"
MACHINE="${PODMAN_MACHINE:-podman-machine-default}"
STOP_MACHINE=0
[[ "${1:-}" == "--machine" ]] && STOP_MACHINE=1

if ! command -v "$PODMAN" >/dev/null 2>&1; then
  echo "hata: podman bulunamadi" >&2
  exit 1
fi

if "$PODMAN" info >/dev/null 2>&1; then
  for name in cloudflared nyx-server nyx-seaweedfs; do
    if "$PODMAN" container exists "$name" >/dev/null 2>&1; then
      echo "durduruluyor: $name"
      "$PODMAN" stop -t 10 "$name" >/dev/null 2>&1 || true
      "$PODMAN" rm -f "$name" >/dev/null 2>&1 || true
    fi
  done
  "$PODMAN" ps --filter name=nyx- --filter name=cloudflared --format 'table {{.Names}}\t{{.Status}}' || true
else
  echo "podman calismiyor"
fi

if [[ "$STOP_MACHINE" -eq 1 ]]; then
  echo "podman makinesi durduruluyor: $MACHINE"
  "$PODMAN" machine stop "$MACHINE" >/dev/null 2>&1 || true
fi
