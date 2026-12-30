#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Whether the checkout can be released as a version: `scripts/release-check.sh 0.10.0`. Lists everything that is wrong
# and fails if anything is; changes nothing. The job `candidate` of .github/workflows/release.yml runs it for the tag's
# version, before anybody is asked to approve. What it looks at:
#   - both changelogs have a section for the version, with the date of the release;
#   - every manifest, the chart, the API's description and the images named in deploy/ and docs/ say the version;
#   - no README or licence of a package that is published has a gap: `OPEN:`, or a licence template's names.
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:-}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "usage: scripts/release-check.sh <version>, e.g. 0.10.0" >&2; exit 2; }

wrong=0
problem() { # file, what is wrong with it
    wrong=$((wrong + 1))
    echo "$1: $2"
    if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::error file=${1%%:*}::$2"; fi
}
# The version as a regular expression.
exact=${version//./\\.}

# --- the changelogs: "## [0.10.0] – 2026-12-24" in kernoid's, "## 0.10.0 – 2026-12-24" in the Flutter SDK's
changelog() { # file, the version as its headings write it, as a regular expression
    local heading section
    heading=$(grep -nE "^## $2( |\$)" "$1" | head -n 1 || true)
    if [ -z "$heading" ]; then
        problem "$1" "no section for $version"
        return
    fi
    if ! [[ $heading =~ \ –\ [0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
        problem "$1:${heading%%:*}" "the section of $version has no date: \"${heading#*:}\" – set the day of the release"
    fi
    section=$(awk -v from="${heading%%:*}" 'NR > from && /^## / { exit } NR > from && /(^|[^A-Za-z_])DATE([^A-Za-z_]|$)/ { print NR }' "$1")
    for line in $section; do problem "$1:$line" "the section of $version still says DATE"; done
}
changelog CHANGELOG.md "\\[$exact\\]"
changelog kit/flutter/kernoid_sdk/CHANGELOG.md "$exact"

# --- the versions
says() { # file, the version it says
    [ "$2" = "$version" ] || problem "$1" "says version ${2:-(none)}, not $version"
}
table() { sed -n "/^\\[$2\\]/,/^\\[/s/^version = \"\\(.*\\)\"/\\1/p" "$1"; } # manifest, table
for manifest in Cargo.toml kit/Cargo.toml; do says "$manifest" "$(table "$manifest" workspace.package)"; done
bridge=kit/flutter/kernoid_bridge/rust/Cargo.toml
for manifest in tui/Cargo.toml operator/Cargo.toml "$bridge"; do says "$manifest" "$(table "$manifest" package)"; done
for manifest in $(git ls-files 'kit/ts/*package.json' kit/pdf/web/package.json 'web/*/package.json'); do
    said=$(sed -n 's/^  "version": "\(.*\)",*$/\1/p' "$manifest")
    [ -z "$said" ] || says "$manifest" "$said"
done
for manifest in kit/flutter/kernoid_*/pubspec.yaml; do
    says "$manifest" "$(sed -n 's/^version: //p' "$manifest")"
done
# The bridge names the kit's crates by version; the plugins' platform parts have a version of their own.
while IFS=: read -r line crate; do
    says "$bridge:$line" "$(sed -E 's/^kernoid-[a-z]+ = (\{ version = )?"([^"]*)".*/\2/' <<<"$crate")"
done < <(grep -nE '^kernoid-[a-z]+ = ' "$bridge" | grep -v 'path = ')
for part in $(git ls-files 'kit/flutter/kernoid_*/*.podspec'); do
    says "$part" "$(sed -n "s/^ *s\.version *= '\(.*\)'/\1/p" "$part")"
done
for part in $(git ls-files 'kit/flutter/kernoid_*/android/build.gradle' 'kit/flutter/kernoid_*/android/build.gradle.kts' | grep -v /example/); do
    says "$part" "$(sed -nE "s/^version (= )?[\"'](.*)[\"']/\2/p" "$part")"
done
chart=deploy/helm/kernoid-operator/Chart.yaml
says "$chart" "$(sed -n 's/^version: //p' "$chart" | tr -d '"')"
says "$chart (appVersion)" "$(sed -n 's/^appVersion: //p' "$chart" | tr -d '"')"
says docs/_data/openapi.json "$(python3 -c 'import json; print(json.load(open("docs/_data/openapi.json"))["info"]["version"])')"
while IFS=: read -r file line image; do
    [ "${image##*:}" = "$version" ] || problem "$file:$line" "names the image $image, not $version"
done < <(git grep -noE 'ghcr\.io/kernoid/kernoid(-relay)?:[0-9][0-9A-Za-z.-]*[0-9A-Za-z]' -- deploy docs README.md)

# --- what the registries show of each package: README and licence (kit/ts and kit/pdf/web make their LICENSE as they are built)
packages=(tui operator kit/ts kit/pdf/web kit/flutter/kernoid_sdk)
for manifest in $(git ls-files 'crates/*/Cargo.toml' 'kit/*/Cargo.toml'); do
    grep -qE '^publish = (false|\[\])' "$manifest" || packages+=("$(dirname "$manifest")")
done
for package in "${packages[@]}"; do
    for file in "$package/README.md" "$package/LICENSE"; do
        [ -e "$file" ] || continue
        while IFS=: read -r line text; do
            problem "$file:$line" "has a gap: \"$(printf '%.90s' "$text")\""
        done < <(grep -nE 'OPEN:|<copyright holders>' "$file" || true)
    done
done

if [ "$wrong" -gt 0 ]; then
    echo "$wrong problem(s): $version cannot be released from here" >&2
    exit 1
fi
echo "$version can be released: changelogs, versions, READMEs and licences are in order"
