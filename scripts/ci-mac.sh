#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Which runner the macOS jobs of ci.yml take, as JSON for `runs-on`: the project's own Mac if one is online, else
# GitHub's `macos-latest`. GitHub has no such fallback itself: a job waits for the labels it names.
#
# Asks for the organisation's runners in the groups a public repository may use – a runner outside them would leave the job
# waiting. A busy one counts: it takes jobs one after another, and GitHub gives up on jobs it finds no Mac for. TOKEN: a
# fine-grained token that may only read the organisation's self-hosted runners; without it, or on any error, the answer
# is GitHub's. Names of runners and the API's answers stay out of the log, which is public.
set -euo pipefail

own='["self-hosted","macOS","ARM64","omaflake"]'
github='"macos-latest"'
api="${GITHUB_API_URL:-https://api.github.com}/orgs/$GITHUB_REPOSITORY_OWNER/actions/runner-groups"

# Nothing is an error too: some versions of curl say success for a refusal when they may retry.
get() {
  local body
  body=$(curl -fsS --max-time 20 --retry 2 -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json" \
    "$1" 2>/dev/null) && [ -n "$body" ] && printf '%s' "$body"
}
answer() {
  echo "macOS jobs run on $1: $2" >&2
  echo "$1"
  exit 0
}

[ -n "${TOKEN:-}" ] || answer "$github" "no token to ask for runners of our own"
groups=$(get "$api?visible_to_repository=${GITHUB_REPOSITORY#*/}&per_page=100" \
  | jq -r '.runner_groups[] | select(.allows_public_repositories) | .id') \
  || answer "$github" "GitHub did not say which runners there are"
for group in $groups; do
  online=$(get "$api/$group/runners?per_page=100" \
    | jq --argjson own "$own" '[.runners[] | select(.status == "online" and $own - [.labels[].name] == [])] | length') \
    || answer "$github" "GitHub did not say which runners there are"
  [ "$online" -eq 0 ] || answer "$own" "one of our own is online"
done
answer "$github" "none of our own is online"
