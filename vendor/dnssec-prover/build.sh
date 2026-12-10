#!/usr/bin/env bash
# Builds dnssec-prover's WASM wrapper from a pinned release, for both the CLI and the site.
#
# Needs: git, a Rust toolchain with the wasm32-unknown-unknown target (rustup target add
# wasm32-unknown-unknown). wasm-bindgen-cli is installed at the pinned version into the
# cache directory if missing.
#
# Output: src/wasm/ (dnssec_prover_wasm.js, .d.ts and _bg.wasm), not committed.
set -euo pipefail

TAG=v0.6.11
COMMIT=375897c2dba2ca42858ce501ac33dddce3a8ebe1
REPO=https://git.bitcoin.ninja/dnssec-prover
# Must equal the wasm-bindgen version in Cargo.lock.
WASM_BINDGEN=0.2.130

here=$(cd "$(dirname "$0")" && pwd)
cache=${SATPROBE_CACHE:-$here/.cache}
src=$cache/dnssec-prover-$TAG
out=$(cd "$here/../.." && pwd)/src/wasm

mkdir -p "$cache"
if [ ! -d "$src/.git" ]; then
  git clone --quiet --depth 1 --branch "$TAG" "$REPO" "$src"
fi
actual=$(git -C "$src" rev-parse HEAD)
if [ "$actual" != "$COMMIT" ]; then
  echo "dnssec-prover $TAG is at $actual, expected $COMMIT. Refusing to build." >&2
  exit 1
fi

lock_wb=$(awk '/^name = "wasm-bindgen"$/{getline; gsub(/version = |"/, ""); print}' "$here/Cargo.lock")
if [ "$lock_wb" != "$WASM_BINDGEN" ]; then
  echo "Cargo.lock pins wasm-bindgen $lock_wb but this script expects $WASM_BINDGEN." >&2
  exit 1
fi

cp "$here/Cargo.lock" "$src/wasmpack/Cargo.lock"
(
  cd "$src/wasmpack"
  # Reproducible paths in the binary, whatever the checkout location.
  # rustc applies the last matching remap, so the most specific path goes last.
  RUSTFLAGS="--remap-path-prefix=$HOME=/home --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$src=/dnssec-prover" \
    cargo build --locked --release --target wasm32-unknown-unknown
)

bindgen=$cache/bin/wasm-bindgen
if [ ! -x "$bindgen" ] || [ "$("$bindgen" --version)" != "wasm-bindgen $WASM_BINDGEN" ]; then
  cargo install --locked --quiet --root "$cache" wasm-bindgen-cli --version "$WASM_BINDGEN"
fi

rm -rf "$out"
"$bindgen" --target web --out-dir "$out" \
  "$src/wasmpack/target/wasm32-unknown-unknown/release/dnssec_prover_wasm.wasm"

echo "Built $out:"
sha256sum "$out"/*.wasm
