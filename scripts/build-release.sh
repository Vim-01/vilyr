#!/usr/bin/env bash
# Reproducible release build script for Vilyr (host or static musl cross targets)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
MODE="${1:-host}"

build_ui() {
  if [ "${SKIP_UI:-0}" = "1" ]; then
    echo "==> Skipping frontend rebuild (SKIP_UI=1)"
  else
    echo "==> Building embedded Web UI..."
    (cd "$ROOT_DIR/frontend" && pnpm install --frozen-lockfile && pnpm run build)
  fi
  rm -rf "$ROOT_DIR/backend/ui-dist"
  cp -r "$ROOT_DIR/frontend/dist" "$ROOT_DIR/backend/ui-dist"
  touch "$ROOT_DIR/backend/crates/vilyr-web/src/routes.rs"
}

build_target() {
  local target="$1"
  local out_name="$2"
  local use_cross="${3:-1}"

  local builder="cargo"
  if [ "$use_cross" = "1" ] && command -v cross >/dev/null 2>&1; then
    builder="cross"
  fi

  echo "==> Building $out_name ($target) using $builder..."
  "$builder" build \
    --manifest-path "$ROOT_DIR/backend/Cargo.toml" \
    --release \
    --locked \
    --target "$target" \
    -p vilyrd \
    --features vilyr-web/embed-ui

  local src="$ROOT_DIR/backend/target/$target/release/vilyrd"
  local dst="$DIST_DIR/$out_name"
  mkdir -p "$DIST_DIR"
  cp "$src" "$dst"
  if command -v llvm-strip >/dev/null 2>&1; then
    llvm-strip "$dst" || true
  elif [ "$target" = "$(rustc -vV | awk '/host:/ { print $2 }')" ] && command -v strip >/dev/null 2>&1; then
    strip "$dst" || true
  fi
  chmod 0755 "$dst"
  (cd "$DIST_DIR" && sha256sum "$out_name")
  ls -lh "$dst"
}

build_ui

case "$MODE" in
  host)
    HOST_TRIPLE="$(rustc -vV | awk '/host:/ { print $2 }')"
    build_target "$HOST_TRIPLE" "vilyrd-$HOST_TRIPLE" 0
    ;;
  x86_64-musl)
    build_target "x86_64-unknown-linux-musl" "vilyrd-linux-x86_64-musl" 1
    ;;
  aarch64-musl)
    build_target "aarch64-unknown-linux-musl" "vilyrd-linux-aarch64-musl" 1
    ;;
  armv7-musl)
    build_target "armv7-unknown-linux-musleabihf" "vilyrd-linux-armv7-musleabihf" 1
    ;;
  all)
    build_target "x86_64-unknown-linux-musl" "vilyrd-linux-x86_64-musl" 1
    build_target "aarch64-unknown-linux-musl" "vilyrd-linux-aarch64-musl" 1
    build_target "armv7-unknown-linux-musleabihf" "vilyrd-linux-armv7-musleabihf" 1
    ;;
  *)
    echo "Usage: $0 [host|x86_64-musl|aarch64-musl|armv7-musl|all]" >&2
    exit 2
    ;;
esac
