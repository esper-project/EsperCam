#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if ! rustup target list --installed | grep -qx "wasm32-unknown-unknown"; then
  echo "Error: Rust target 'wasm32-unknown-unknown' is not installed." >&2
  echo "Run: rustup target add wasm32-unknown-unknown" >&2
  exit 1
fi

if ! command -v wasm-bindgen >/dev/null 2>&1; then
  echo "Error: 'wasm-bindgen' CLI is not installed." >&2
  echo "Install the exact version matching Cargo.lock via: cargo install --locked wasm-bindgen-cli --version <ver>" >&2
  exit 1
fi

echo "==> Building esper-wasm (wasm32-unknown-unknown, release)..."
RUSTFLAGS='--cfg getrandom_backend="wasm_js"' \
  cargo build -p esper-wasm --target wasm32-unknown-unknown --release --locked

WASM_IN="target/wasm32-unknown-unknown/release/esper_wasm.wasm"
OUT_DIR="web/pkg"
mkdir -p "$OUT_DIR"

echo "==> Running wasm-bindgen -> $OUT_DIR..."
wasm-bindgen "$WASM_IN" \
  --target web \
  --out-dir "$OUT_DIR" \
  --no-typescript

if command -v wasm-opt >/dev/null 2>&1; then
  echo "==> Optimizing WASM binary with wasm-opt -Os..."
  wasm-opt -Os -o "$OUT_DIR/esper_wasm_bg.wasm.opt" "$OUT_DIR/esper_wasm_bg.wasm"
  mv "$OUT_DIR/esper_wasm_bg.wasm.opt" "$OUT_DIR/esper_wasm_bg.wasm"
fi

ls -lh "$OUT_DIR/esper_wasm_bg.wasm" "$OUT_DIR/esper_wasm.js"
echo "==> Done: $OUT_DIR"
