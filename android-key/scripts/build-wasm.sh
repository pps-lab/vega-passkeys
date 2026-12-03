#!/usr/bin/env bash
# Builds the browser prover into target/pkg-{mt,st}.
#   mt : threads (wasm-bindgen-rayon, shared memory) + SIMD128; nightly, build-std
#   st : single thread + SIMD128; stable
# Uses cargo + wasm-bindgen + wasm-opt directly (wasm-pack dropped RUSTFLAGS for the mt build).
set -euo pipefail
cd "$(dirname "$0")/.."
RUSTUP_BIN=${RUSTUP_BIN:-/opt/homebrew/opt/rustup/bin}
export PATH="$RUSTUP_BIN:$HOME/.cargo/bin:$PATH"
NIGHTLY=${NIGHTLY:-nightly-2026-10-20}
# The wasm-bindgen CLI must match the crate version in the workspace lockfile.
WB_VERSION=$(awk '/^name = "wasm-bindgen"$/ { getline; gsub(/"/, "", $3); print $3 }' ../Cargo.lock)
WASM_BINDGEN=${WASM_BINDGEN:-$(ls -d "$HOME"/Library/Caches/.wasm-pack/wasm-bindgen-*/ | while read d; do "$d/wasm-bindgen" --version | grep -q " $WB_VERSION\$" && echo "$d/wasm-bindgen"; done | head -1 || true)}
[[ -x $WASM_BINDGEN ]] || { echo "need wasm-bindgen $WB_VERSION (cargo install wasm-bindgen-cli --version $WB_VERSION, or set WASM_BINDGEN)"; exit 1; }
WASM_OPT=${WASM_OPT:-$(ls "$HOME"/Library/Caches/.wasm-pack/wasm-opt-*/bin/wasm-opt | head -1 || true)}
export CARGO_PROFILE_RELEASE_DEBUG=0
MEM="-C link-arg=--max-memory=4294967296"

one() {
  local name=$1 toolchain=$2 flags=$3; shift 3
  local tdir="target/wasm-$name"
  echo "== $name ($toolchain) RUSTFLAGS=$flags"
  RUSTFLAGS="$flags $MEM" CARGO_TARGET_DIR="$tdir" \
    rustup run "$toolchain" cargo build --release --target wasm32-unknown-unknown -p android-key-wasm "$@"
  local out="target/pkg-$name"
  rm -rf "$out"
  "$WASM_BINDGEN" --target web --out-dir "$out" --out-name prover "$tdir/wasm32-unknown-unknown/release/android_key_wasm.wasm"
  # wasm-bindgen-rayon's helper imports the package directory ('../../..'), which only a bundler
  # resolves; point it at the generated module for plain static serving.
  if [[ -d "$out/snippets" ]]; then
    find "$out/snippets" -name workerHelpers.js -exec sed -i '' "s#import('../../..')#import('../../../prover.js')#" {} +
  fi
  local feats="--enable-bulk-memory --enable-mutable-globals --enable-nontrapping-float-to-int --enable-sign-ext"
  [[ $flags == *simd128* ]] && feats="$feats --enable-simd"
  [[ $flags == *atomics* ]] && feats="$feats --enable-threads"
  "$WASM_OPT" -O3 $feats "$out/prover_bg.wasm" -o "$out/prover_bg.wasm"
}

variant=${1:-all}
case "$variant" in
  mt) one mt "$NIGHTLY" "-C target-feature=+atomics,+bulk-memory,+mutable-globals,+simd128 -C link-arg=--shared-memory -C link-arg=--import-memory -C link-arg=--export=__wasm_init_tls -C link-arg=--export=__tls_size -C link-arg=--export=__tls_align -C link-arg=--export=__tls_base" --features threads -Z build-std=panic_abort,std ;;
  st) one st stable "-C target-feature=+simd128" ;;
  all) "$0" st; "$0" mt ;;
esac
ls -la target/pkg-*/prover_bg.wasm
