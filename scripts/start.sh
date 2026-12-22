#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PODMAN="${PODMAN:-podman}"
MACHINE="${PODMAN_MACHINE:-podman-machine-default}"
BUILD=1
[[ "${1:-}" == "--no-build" ]] && BUILD=0

if ! command -v "$PODMAN" >/dev/null 2>&1; then
  echo "hata: podman bulunamadi" >&2
  exit 1
fi

if ! "$PODMAN" info >/dev/null 2>&1; then
  echo "podman makinesi baslatiliyor: $MACHINE"
  "$PODMAN" machine start "$MACHINE" >/dev/null 2>&1 || true
  for _ in $(seq 1 30); do
    "$PODMAN" info >/dev/null 2>&1 && break
    sleep 1
  done
  "$PODMAN" info >/dev/null 2>&1 || { echo "hata: podman makinesine baglanilamadi" >&2; exit 1; }
fi

args=()
[[ "$BUILD" == 0 ]] && args+=(--no-build)
MSYS_NO_PATHCONV=1 bash "$ROOT/scripts/stack.sh" "${args[@]}"
