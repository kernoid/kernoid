#!/bin/sh
# SPDX-License-Identifier: MIT
# Builds the package as it goes to npm: the TypeScript as JavaScript with its types into dist/, and the licence's text
# as LICENSE. Neither is tracked. (A link to LICENSES/ would not do: npm leaves links out.)
set -eu
cd "$(dirname "$0")/.."
rm -rf dist
tsc -p tsconfig.build.json
cp ../../LICENSES/MIT.txt LICENSE
