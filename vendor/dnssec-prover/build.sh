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

# rustc hashes its flags into every symbol name, and the path remaps below are flags. So the
# build runs from one fixed path on every machine, with its own crate cache, which keeps the
# flags and therefore the output identical everywhere.
build=/tmp/satprobe-wasm-build
if [ -e "$build" ] && [ ! -O "$build" ]; then
  echo "$build exists and belongs to another user. Refusing to build." >&2
  exit 1
fi
mkdir -p -m 700 "$build"
rm -rf "$build/src"
cp -R "$src" "$build/src"
cp "$here/Cargo.lock" "$build/src/wasmpack/Cargo.lock"
(
  cd "$build/src/wasmpack"
  CARGO_HOME=$build/cargo \
    RUSTFLAGS="--remap-path-prefix=$build/cargo=/cargo --remap-path-prefix=$build/src=/dnssec-prover" \
    cargo build --locked --release --target wasm32-unknown-unknown
)

bindgen=$cache/bin/wasm-bindgen
if [ ! -x "$bindgen" ] || [ "$("$bindgen" --version)" != "wasm-bindgen $WASM_BINDGEN" ]; then
  cargo install --locked --quiet --root "$cache" wasm-bindgen-cli --version "$WASM_BINDGEN"
fi

rm -rf "$out"
# The name section holds symbol hashes that depend on the build machine's CPU (through
# proc macros), and the producers section holds tool versions. Neither is needed to run.
"$bindgen" --target web --remove-name-section --remove-producers-section --out-dir "$out" \
  "$build/src/wasmpack/target/wasm32-unknown-unknown/release/dnssec_prover_wasm.wasm"

echo "Built $out:"
sha256sum "$out"/*.wasm
