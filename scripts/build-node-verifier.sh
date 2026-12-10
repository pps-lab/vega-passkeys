#!/usr/bin/env bash
# Builds the native verifier (node/, N-API) the relying-party server loads:
# pkg/native/pop_vega.node. Run from anywhere; needs only cargo.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --release -p pop-vega-node
case "$(uname -s)" in
  Darwin) lib=target/release/libpop_vega_node.dylib ;;
  *) lib=target/release/libpop_vega_node.so ;;
esac
mkdir -p pkg/native
cp "$lib" pkg/native/pop_vega.node
echo "pkg/native/pop_vega.node"
