#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Compares the public interfaces of the kit's crates with their last release on crates.io (cargo-semver-checks 0.51.0) and
# lists the breaks, on GitHub in the job's summary, too. Breaks do not fail it; a crate that cannot be checked does.
#
#   scripts/semver-check.sh [CRATE…]     # all of the kit's without a name
set -euo pipefail
cd "$(git rev-parse --show-toplevel)/kit"
[ $# -gt 0 ] || set -- $(scripts/publish-order.sh)
out=$(mktemp)
trap 'rm -f "$out"' EXIT
failed=0
say() { printf '%s\n' "$*"; if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then printf '%s\n' "$*" >>"$GITHUB_STEP_SUMMARY"; fi; }
for crate in "$@"; do
    # Without a list all features are on, and `wasm` builds for WebAssembly alone: then those its documentation shows.
    features=()
    if [ "$crate" = kernoid-spaces ]; then
        features=(--only-explicit-features --features "$(sed -n '/^\[package.metadata.docs.rs\]/,/^$/s/^features = \[\(.*\)\]/\1/p' spaces/Cargo.toml | tr -d '" ')")
    fi
    # `minor` is what the next version before 1.0 may not break without raising it: every break is listed.
    if cargo semver-checks -p "$crate" ${features[@]+"${features[@]}"} --release-type minor --color never >"$out" 2>&1; then
        say "- \`$crate\`: no breaks"
    elif grep -q '^ *Summary semver requires' "$out"; then
        say "- \`$crate\`: breaks"
        say '```text'
        say "$(grep -E '^--- failure|^  [^ ]' "$out" | grep -v '^  *\(Building\|Built\|Parsing\|Parsed\|Checking\|Checked\)' || true)"
        say '```'
    elif grep -q 'not found in registry' "$out"; then
        say "- \`$crate\`: not on crates.io yet"
    else
        say "- \`$crate\`: could not be checked"
        tail -20 "$out"
        failed=1
    fi
done
exit $failed
