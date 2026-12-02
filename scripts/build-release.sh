#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="${1:-host}"

if [[ "$TARGET" != "host" && "$TARGET" != "aarch64-musl" ]]; then
  echo "Usage: $0 [host|aarch64-musl]" >&2
  exit 2
fi

echo "[1/3] Typechecking & building Material You frontend..."
pushd "$ROOT_DIR/frontend" >/dev/null
pnpm exec tsc --noEmit
pnpm run build
popd >/dev/null

# Touch routes.rs to guarantee rust-embed picks up fresh dist/ even if metadata matches
touch "$ROOT_DIR/backend/crates/shunt-web/src/routes.rs"

if [[ "$TARGET" == "aarch64-musl" ]]; then
  MUSL_TARGET_DIR="${MUSL_TARGET_DIR:-$ROOT_DIR/.musl-target}"
  mkdir -p "$MUSL_TARGET_DIR"
  echo "[2/3] Cross-compiling static aarch64-unknown-linux-musl shuntd (--features embed-ui)..."
  docker run --rm \
    -e RUSTUP_TOOLCHAIN=stable \
    -v "$ROOT_DIR:/work" \
    -v "$MUSL_TARGET_DIR:/musl_target" \
    -w /work/backend \
    messense/rust-musl-cross:aarch64-musl \
    cargo build --release --target aarch64-unknown-linux-musl --target-dir /musl_target --features embed-ui -p shuntd
  BIN_PATH="$MUSL_TARGET_DIR/aarch64-unknown-linux-musl/release/shuntd"
else
  echo "[2/3] Building native release shuntd (--features embed-ui)..."
  pushd "$ROOT_DIR/backend" >/dev/null
  cargo build --release --features embed-ui -p shuntd
  popd >/dev/null
  BIN_PATH="$ROOT_DIR/backend/target/release/shuntd"
fi

echo "[3/3] Built single-binary artifact:"
ls -lh "$BIN_PATH"
file "$BIN_PATH"
