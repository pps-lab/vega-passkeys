#!/usr/bin/env bash
# Builds the packages the proof-of-person Android demo uses and copies them into its tree:
#   <dest>/public/android-key-zk/pkg-mt   browser prover, threads + SIMD
#   <dest>/public/android-key-zk/pkg-st   browser prover, single thread (non-isolated pages)
#   <dest>/android-key/zk/node            Node verifier (single thread)
#   scripts/build-for-verena.sh ../../proof-of-person   (run from android-key/)
set -euo pipefail
cd "$(dirname "$0")/.."
DEST=${1:?proof-of-person checkout}
./scripts/build-wasm.sh mt
./scripts/build-wasm.sh st
RUSTUP_BIN=${RUSTUP_BIN:-/opt/homebrew/opt/rustup/bin}
export PATH="$RUSTUP_BIN:$HOME/.cargo/bin:$PATH"
WB_VERSION=$(awk '/^name = "wasm-bindgen"$/ { getline; gsub(/"/, "", $3); print $3 }' ../Cargo.lock)
WASM_BINDGEN=${WASM_BINDGEN:-$(ls -d "$HOME"/Library/Caches/.wasm-pack/wasm-bindgen-*/ | while read d; do "$d/wasm-bindgen" --version | grep -q " $WB_VERSION\$" && echo "$d/wasm-bindgen"; done | head -1 || true)}
WASM_OPT=${WASM_OPT:-$(ls "$HOME"/Library/Caches/.wasm-pack/wasm-opt-*/bin/wasm-opt | head -1 || true)}
# Node verifier: the st build's wasm, bound for Node.
rm -rf target/node-pkg && "$WASM_BINDGEN" --target nodejs --out-dir target/node-pkg --out-name android_key_zk target/wasm-st/wasm32-unknown-unknown/release/android_key_wasm.wasm
"$WASM_OPT" -O3 --enable-bulk-memory --enable-mutable-globals --enable-nontrapping-float-to-int --enable-sign-ext --enable-simd target/node-pkg/android_key_zk_bg.wasm -o target/node-pkg/android_key_zk_bg.wasm
mkdir -p "$DEST/public/android-key-zk" "$DEST/android-key/zk"
for v in mt st; do
  rm -rf "$DEST/public/android-key-zk/pkg-$v"
  cp -R "target/pkg-$v" "$DEST/public/android-key-zk/pkg-$v"
  rm -f "$DEST/public/android-key-zk/pkg-$v/.gitignore" "$DEST/public/android-key-zk/pkg-$v/package.json"
done
rm -rf "$DEST/android-key/zk/node" && cp -R target/node-pkg "$DEST/android-key/zk/node" && rm -f "$DEST/android-key/zk/node/.gitignore"
echo "source: pps-lab/vega-passkeys $(git rev-parse --short HEAD 2>/dev/null || echo uncommitted)$(git diff --quiet HEAD -- . ../Cargo.lock ../third_party/vega-prover.stamp 2>/dev/null || echo +dirty) $(date -u +%FT%TZ)" > "$DEST/android-key/zk/BUILD"
du -sh "$DEST/public/android-key-zk"/pkg-* "$DEST/android-key/zk/node"
