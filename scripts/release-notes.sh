#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# The text of a release on GitHub: the section of CHANGELOG.md of a version – `scripts/release-notes.sh X.Y.Z` –, each
# paragraph and point on one line, as GitHub may show the line breaks of a release's text.
set -eu
cd "$(dirname "$0")/.."
version=${1:?usage: scripts/release-notes.sh X.Y.Z}
notes=$(awk -v start="## [$version]" '
  function out() { if (text != "") print text; text = "" }
  index($0, "## [") == 1 { on = index($0, start) == 1; next }
  !on { next }
  /^```/ { out(); print; code = !code; next }
  code { print; next }
  /^$/ { out(); print ""; next }
  /^#/ { out(); print; next }
  /^ *([-*]|[0-9]+\.) / || /^\|/ { out(); text = $0; next }
  { line = $0; sub(/^ +/, "", line); text = text == "" ? $0 : text " " line }
  END { out() }' CHANGELOG.md)
[ -n "$notes" ] || { echo "CHANGELOG.md has no section [$version]" >&2; exit 1; }
printf '%s\n' "$notes" | sed '/./,$!d'
