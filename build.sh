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
echo "  $OUT/c2-server.exe --config c2.toml   (ornek: c2.example.toml)"
echo "  $OUT/c2-server.exe --token <token> --admin-keys <authorized_keys> --ui-token <ui> --enroll-token <enroll>"
echo "    enrollment token: c2-admin> enroll   (veya --enroll-token ile acilista)"
echo "    web ui (sadece loopback): http://127.0.0.1:8082/api/ui"
echo "    uzaktan: ssh -L 8082:127.0.0.1:8082 <kullanici>@<sunucu>"
echo "  $OUT/c2-agent.exe --gateway <server-ip>:8081 --token <token> --enroll <enroll-token> --server-pubkey <server noise public key> [--id <ad>]"
echo "  $OUT/c2-admin.exe --server ws://<server-ip>:8080 --identity <id_ed25519>"
