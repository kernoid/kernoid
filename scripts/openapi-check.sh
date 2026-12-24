#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Checks that docs/_data/openapi.json is a valid OpenAPI document, with openapi-spec-validator in an environment of its
# own. What the description says of kernoid's operations is checked by kernoid-server's tests (src/openapi.rs).
set -eu
cd "$(dirname "$0")/.."
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
python3 -m venv "$dir"
"$dir/bin/pip" install --quiet --disable-pip-version-check --require-hashes -r scripts/openapi-check.txt
"$dir/bin/openapi-spec-validator" docs/_data/openapi.json
