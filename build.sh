#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANIFEST="$ROOT/rust/Cargo.toml"
OUT="$ROOT/rust/target/release"
UI="$ROOT/rust/crates/c2-server/ui"

if ! command -v cargo >/dev/null 2>&1; then
  echo "error: cargo not found (install it with rustup)." >&2
  exit 1
fi

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

fetch_ui() {
  name="$1"
  url="$2"
  want="$3"
  path="$UI/$name"
  if [ -f "$path" ] && [ "$(hash_file "$path")" = "$want" ]; then
    return 0
  fi
  echo "==> downloading $name (xterm 5.5.0)"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$path"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$path" "$url"
  else
    echo "error: curl or wget is required to fetch UI assets." >&2
    exit 1
  fi
  if [ "$(hash_file "$path")" != "$want" ]; then
    echo "error: $name checksum mismatch." >&2
    exit 1
  fi
}

fetch_ui xterm.js \
  "https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/lib/xterm.js" \
  "1f991ac3b4b283ebf96e60ae23a00a52765dd3a2e46fa6fdda9f1aab032f7495"
fetch_ui xterm.css \
  "https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.css" \
  "ba8e6985669488981ccf40c0cefe3aba80722cb6c92de7ad628b0bd717faf2b6"

run_tests=0
for arg in "$@"; do
  case "$arg" in
    --test|-t) run_tests=1 ;;
    -h|--help)
      echo "usage: ./build.sh [--test]"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $arg" >&2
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
echo "binaries:"
echo "  $OUT/c2-server.exe"
echo "  $OUT/c2-agent.exe"
echo
echo "running:"
echo "  $OUT/c2-server.exe --config c2.toml"
echo "  $OUT/c2-server.exe --token <token> --admin-keys <authorized_keys> --ui-token <ui> --enroll-token <enroll>"
echo "    enrollment token: c2-admin> enroll   (or --enroll-token at startup)"
echo "    web ui (loopback only): http://127.0.0.1:8082/api/ui"
echo "    remotely: ssh -L 8082:127.0.0.1:8082 <user>@<server>"
echo "  $OUT/c2-agent.exe --gateway <server-ip>:8081 --enroll <enroll-token> --server-pubkey <server noise public key> [--id <name>]"
echo "  $OUT/c2-admin.exe --server ws://<server-ip>:8080 --identity <id_ed25519>"