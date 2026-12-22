#!/bin/sh
# SPDX-License-Identifier: MIT
# Builds the package as it goes to npm: the TypeScript as JavaScript with its types into dist/, and the licence's text
# with its copyright line as LICENSE. Neither is tracked. (A link to LICENSES/ would not do: npm leaves links out.)
set -eu
cd "$(dirname "$0")/.."
rm -rf dist
tsc -p tsconfig.build.json
sed 's/Copyright (c) <year> <copyright holders>/Copyright (c) 2026 falkOSS – Falcon Lake Open Source Software gUG (haftungsbeschränkt) i. G. and the kernoid contributors/' ../../LICENSES/MIT.txt > LICENSE
