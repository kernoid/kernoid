#!/bin/sh
# SPDX-License-Identifier: MIT
# Builds the end-to-end library for the web app – kernoid-crypt with its feature `openpgp-wasm`: WebAssembly and its
# JavaScript bindings into web/e2e/dist (@kernoid/e2e). Needs the target wasm32-unknown-unknown (rust-toolchain.toml)
# and wasm-bindgen-cli of the same version as the crate wasm-bindgen in the kit's Cargo.lock:
#   cargo install wasm-bindgen-cli --version "$(scripts/wasm-bindgen-version.sh)" --locked
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
out="$here/../../web/e2e/dist"
# A cdylib only here, so that native builds of kernoid-crypt make no library they do not need. Without the default
# feature `spaces`: the web app's keyring takes OpenPGP alone, not the keys of spaces (HPKE, ML-KEM, ML-DSA).
cargo rustc --manifest-path "$here/Cargo.toml" --locked --release --target wasm32-unknown-unknown \
  --no-default-features --features openpgp-wasm --lib --crate-type cdylib
rm -rf "$out"
wasm-bindgen --target web --out-dir "$out" --out-name kernoid_e2e \
  "${CARGO_TARGET_DIR:-$here/../target}/wasm32-unknown-unknown/release/kernoid_crypt.wasm"
