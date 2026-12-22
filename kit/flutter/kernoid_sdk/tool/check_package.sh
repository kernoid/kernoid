#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# The package as pub.dev would get it: `flutter pub publish --dry-run` on a copy, with the version of the changelog's
# newest section – the repository's version is the last release's until the next one. Any warning is a failure.
# `--publish` publishes that copy: for .github/workflows/release.yml only.
set -euo pipefail

package=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(cd "$package" && git ls-files -co --exclude-standard .) | while read -r file; do
    # -L: the licence is a link in the repository.
    mkdir -p "$work/$(dirname "$file")" && cp -L "$package/$file" "$work/$file"
done
version=$(sed -n 's/^## \([0-9][^ ]*\).*/\1/p' "$package/CHANGELOG.md" | head -n 1)
sed "s/^version: .*/version: $version/" "$package/pubspec.yaml" >"$work/pubspec.yaml"
cd "$work"
if [ "${1:-}" = --publish ]; then
    flutter pub publish --force
else
    flutter pub publish --dry-run </dev/null
fi
