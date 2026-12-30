#!/bin/sh
# SPDX-License-Identifier: MIT
# Builds what draws PDFs in the browser (the feature `wasm`) for @kernoid/pdf (../web), into web/wasm, twice from the same source:
# with vectors of 128 bits (`simd128`), with which scans are drawn much faster, and without – a browser that lacks them, such as
# Firefox on 32-bit ARM, refuses the whole file. The package takes the one that fits. Needs the target
# wasm32-unknown-unknown (rust-toolchain.toml). To another folder: build-wasm.sh <folder>.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$here/web/wasm}
mkdir -p "$out"
build() {
  # A bound to the memory: a file cannot take more. The address space is 4 GB, a phone's memory is not.
  RUSTFLAGS="$2 -C link-arg=--max-memory=1073741824" \
    cargo rustc --manifest-path "$here/Cargo.toml" --locked --profile fast --target wasm32-unknown-unknown \
    --features wasm --lib --crate-type cdylib
  # Packed here, as not every server packs what it sends: 1.9 MB instead of 4.7. `src/engine.ts` unpacks it.
  gzip -9nc "${CARGO_TARGET_DIR:-$here/../target}/wasm32-unknown-unknown/fast/kernoid_pdf.wasm" > "$out/$1.wasm.gz"
}
build kernoid_pdf_simd "-C target-feature=+simd128"
build kernoid_pdf ""
ls -l "$out"
