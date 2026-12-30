#!/bin/sh
# SPDX-License-Identifier: MIT
# Our changes to hayro (README.md), against the sources on crates.io, which cargo gets and checks.
#
#   ./update.sh diff                      shows them
#   ./update.sh to HAYRO FONT             puts them on hayro, hayro-interpret and hayro-syntax HAYRO and hayro-font FONT;
#                                         what does not fit is marked as in a merge, and the exit code is 1
#
# Only `src` and `assets` are touched. The manifests are ours: compare their dependencies with the new ones by hand.
set -eu
cd "$(dirname "$0")"
here=$PWD
crates="hayro hayro-interpret hayro-syntax hayro-font"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

version() { sed -n 's/^version = "\(.*\)"$/\1/p' "$1/Cargo.toml" | head -n 1; }

# The sources of hayro $2 and hayro-font $3 as on crates.io, into $1.
clean() {
    mkdir -p "$1.get/src"
    : > "$1.get/src/lib.rs"
    cat > "$1.get/Cargo.toml" <<END
[workspace]
[package]
name = "get"
version = "0.0.0"
edition = "2024"
[dependencies]
hayro = "=$2"
hayro-interpret = "=$2"
hayro-syntax = "=$2"
hayro-font = "=$3"
END
    (cd "$1.get" && cargo vendor --quiet > /dev/null)
    for crate in $crates; do take "$1.get/vendor/$crate" "$1/$crate"; done
}

take() {
    mkdir -p "$2"
    rm -rf "$2/src" "$2/assets"
    cp -R "$1/src" "$2/src"
    if [ -d "$1/assets" ]; then cp -R "$1/assets" "$2/assets"; fi
}

in_repo() { git -C "$work/repo" -c user.name=update -c user.email=update@localhost -c core.autocrlf=false -c commit.gpgsign=false "$@"; }

commit() {
    for crate in $crates; do take "$1/$crate" "$work/repo/$crate"; done
    in_repo add -A
    in_repo commit -q --allow-empty -m "$2"
}

clean "$work/old" "$(version hayro)" "$(version hayro-font)"
git init -q "$work/repo"
commit "$work/old" "as on crates.io"
in_repo branch new
commit "$here" "ours"

case "${1:-}" in
diff)
    in_repo --no-pager diff HEAD~1 HEAD
    ;;
to)
    clean "$work/new" "$2" "$3"
    ours=$(in_repo rev-parse HEAD)
    in_repo checkout -q new
    commit "$work/new" "the new version"
    result=0
    in_repo merge -q --no-commit --no-ff "$ours" || result=1
    for crate in $crates; do take "$work/repo/$crate" "$here/$crate"; done
    echo "Now: the versions and dependencies in the four Cargo.toml, README.md, dependencies.toml, and the tests." >&2
    exit $result
    ;;
*)
    sed -n '3,9s/^# \{0,1\}//p' "$here/update.sh" >&2
    exit 2
    ;;
esac
