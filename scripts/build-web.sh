#!/usr/bin/env bash
# Build the browser package (Rust compiled to WebAssembly) into worker/public/pkg,
# where the demo page loads it. Needs: rustup target add wasm32-unknown-unknown,
# and wasm-bindgen-cli at the same version as the wasm-bindgen crate in Cargo.lock.
# Pass --node to also build a Node package into target/pkg-node (for test/browser-in-node.mjs).
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target}"
RUSTFLAGS='--cfg getrandom_backend="wasm_js"' \
  cargo build --release -p hp2p --lib --target wasm32-unknown-unknown
WASM="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/hp2p.wasm"
wasm-bindgen --target web --out-dir worker/public/pkg --no-typescript "$WASM"
if command -v wasm-opt >/dev/null; then
  wasm-opt -Os worker/public/pkg/hp2p_bg.wasm -o worker/public/pkg/hp2p_bg.wasm
fi
if [[ "${1:-}" == "--node" ]]; then
  wasm-bindgen --target nodejs --out-dir "$CARGO_TARGET_DIR/pkg-node" --no-typescript "$WASM"
  # CommonJS, whatever the repository's own package.json says.
  echo '{"type": "commonjs"}' >"$CARGO_TARGET_DIR/pkg-node/package.json"
fi
ls -la worker/public/pkg
