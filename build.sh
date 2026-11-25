#!/usr/bin/env bash
# Tek komutla build: ./build.sh [--test]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANIFEST="$ROOT/rust/Cargo.toml"
OUT="$ROOT/rust/target/release"

if ! command -v cargo >/dev/null 2>&1; then
  echo "hata: cargo bulunamadı (rustup ile kurun)." >&2
  exit 1
fi

run_tests=0
for arg in "$@"; do
  case "$arg" in
    --test|-t) run_tests=1 ;;
    -h|--help)
      echo "kullanım: ./build.sh [--test]"
      exit 0
      ;;
    *)
      echo "hata: bilinmeyen argüman: $arg" >&2
      exit 2
      ;;
  esac
done

echo "==> cargo build --release"
cargo build --release --manifest-path "$MANIFEST"

if [ "$run_tests" -eq 1 ]; then
  echo "==> cargo test --workspace"
  cargo test --workspace --manifest-path "$MANIFEST"
fi

echo
echo "ikililer:"
echo "  $OUT/c2-server.exe"
echo "  $OUT/c2-agent.exe"
echo
echo "çalıştırma:"
echo "  $OUT/c2-server.exe --token <token>"
echo "  $OUT/c2-agent.exe --server ws://<server-ip>:8080 --token <token> --id <ad>"
