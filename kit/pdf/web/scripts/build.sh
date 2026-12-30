#!/bin/sh
# SPDX-License-Identifier: MIT
# Builds the package as it goes to npm: the TypeScript as JavaScript with its types into dist/, and the licences' texts. The
# WebAssembly (wasm/) comes from ../scripts/build-wasm.sh. None of it is tracked.
set -eu
cd "$(dirname "$0")/.."
for file in wasm/kernoid_pdf.wasm.gz wasm/kernoid_pdf_simd.wasm.gz; do
  [ -f "$file" ] || { echo "no $file: run ../scripts/build-wasm.sh first" >&2; exit 1; }
done
rm -rf dist
tsc -p tsconfig.build.json
# The worker is a classic script (src/worker.ts); TypeScript marks every file of the package as a module.
sed '/^export {};$/d' dist/worker.js > dist/worker.tmp && mv dist/worker.tmp dist/worker.js
cp ../../../LICENSES/MIT.txt LICENSE
