#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Whether ci.yml has code to check: `true`, or `false` if nothing but documentation changed since the last commit of
# main whose CI passed. Not since the commit before: its run may have failed, or been cancelled by this one.
#
# Documentation is only what no build, test or package reads. The changelogs count as code – the commit of a release
# changes little else and needs its images –, and so do the pages whose programs a test compares (guide.rs), the READMEs
# of crates and packages, and docs/_data and docs/api, which the server writes. TOKEN reads the repository's runs. When
# in doubt – no token, no such run, any error – the answer is `true`.
set -euo pipefail

answer() {
  echo "code to check: $1 ($2)" >&2
  echo "$1"
  exit 0
}
documentation() {
  case "$1" in
    docs/_data/* | docs/api/*) return 1 ;;
    docs/*.md) ! grep -qF "<page ${1#docs/}>" crates/kernoid-server/tests/guide.rs ;;
    kpr/*.md | docs/assets/*) return 0 ;;
    README.md | CLAUDE.md | CODE_OF_CONDUCT.md | CONTRIBUTING.md | CREDITS.md | SECURITY.md) return 0 ;;
    *) return 1 ;;
  esac
}

[ -n "${TOKEN:-}" ] || answer true "everything is checked here"
runs=$(curl -fsS --max-time 20 --retry 2 -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json" \
  "${GITHUB_API_URL:-https://api.github.com}/repos/$GITHUB_REPOSITORY/actions/workflows/ci.yml/runs?branch=main&status=success&per_page=30") \
  || answer true "GitHub did not say which commit passed last"
# A fork's branch may be called main, too.
passed=$(jq -r --arg repository "$GITHUB_REPOSITORY" '[.workflow_runs[]
  | select(.event != "pull_request" and .head_repository.full_name == $repository)][0].head_sha // empty' <<< "$runs") \
  || answer true "GitHub did not say which commit passed last"
[ -n "$passed" ] || answer true "no commit of main passed yet"
git fetch --quiet --depth 1 origin "$passed" || answer true "$passed is gone"
changed=$(git diff --name-only --no-renames "$passed" HEAD) || answer true "no comparison with $passed"
while IFS= read -r file; do
  [ -z "$file" ] || documentation "$file" || answer true "$file changed since $passed"
done <<< "$changed"
answer false "only documentation changed since $passed"
