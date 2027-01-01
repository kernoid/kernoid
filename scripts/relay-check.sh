#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Runs the suites of the spaces (kit/spaces: streams, collections) against the relay by itself (docs/relay.md) as it
# is run by its users: the program kernoid-relay in a new file of SQLite and in a fresh database in the PostgreSQL of
# DATABASE_URL (a role that may create databases), and – with kernoid's binary – `kernoid relay-alone` in SQLite. The
# suites found without a key; that keys are asked for, limits, backups and restarts are tests of the crate
# (crates/kernoid-relay/tests/program.rs).
#
#   scripts/relay-check.sh [KERNOID]
#
# KERNOID defaults to target/debug/kernoid; left out where it is not built. Needs curl, and psql – or PSQL, as
# scripts/client-check.sh. Serves on 127.0.0.1:$PORT (18496 unless set).
set -euo pipefail

root=$(git rev-parse --show-toplevel)
target=${CARGO_TARGET_DIR:-$root/target}
kernoid=${1:-$target/debug/kernoid}
admin=${DATABASE_URL:?"DATABASE_URL: a PostgreSQL role that may create databases"}
port=${PORT:-18496}
name="kernoid_relay_$$"
work=$(mktemp -d)
server=""

stop() {
    if [ -n "$server" ]; then
        kill "$server" 2>/dev/null || true
        wait "$server" 2>/dev/null || true
        server=""
    fi
}
cleanup() {
    stop
    sql "DROP DATABASE IF EXISTS $name" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
fail() { printf 'FAILED: %s\n' "$*" >&2; exit 1; }
sql() {
    if [ -n "${PSQL:-}" ]; then $PSQL -qc "$1"; else psql "$admin" -qc "$1"; fi
}

cargo build --locked --manifest-path "$root/Cargo.toml" -p kernoid-relay --no-default-features --features program \
    --bin kernoid-relay

# check NAME COMMAND…: the suites against the relay the command serves. They ask faster than one address may.
check() {
    local what=$1
    shift
    KERNOID_RELAY__FOUNDING=anyone KERNOID_RELAY__HTTP__LISTEN="127.0.0.1:$port" \
        KERNOID_RELAY__LIMITS__REQUESTS_PER_SECOND=0 \
        "$@" >"$work/relay.log" 2>&1 &
    server=$!
    for _ in $(seq 1 60); do
        curl -fsS "http://127.0.0.1:$port/readyz" >/dev/null 2>&1 && break
        kill -0 "$server" 2>/dev/null || break
        sleep 1
    done
    curl -fsS "http://127.0.0.1:$port/readyz" >/dev/null || { cat "$work/relay.log"; fail "$what did not get ready"; }
    local suite
    for suite in streams collections; do
        KERNOID_TEST_RELAY="http://127.0.0.1:$port/relay/kernoid" \
            cargo test --manifest-path "$root/kit/Cargo.toml" --locked -p kernoid-spaces --features collections \
            --test "$suite" -- --test-threads 4 \
            || { tail -n 30 "$work/relay.log"; fail "$suite through $what"; }
    done
    stop
    grep -E ' ERROR ' "$work/relay.log" && fail "$what logged errors"
    echo "$what: ok"
}

check "kernoid-relay in SQLite" "$target/debug/kernoid-relay" --data "$work/relay" serve
sql "CREATE DATABASE $name" >/dev/null
KERNOID_RELAY__DATABASE__URL="${admin%/*}/$name" \
    check "kernoid-relay in PostgreSQL" "$target/debug/kernoid-relay" --data "$work/none" serve
[ ! -e "$work/none" ] || fail "a relay in PostgreSQL made a file"
if [ -x "$kernoid" ]; then
    # No configuration of kernoid, no PostgreSQL: a file that is not there and a database nobody has.
    KERNOID_CONFIG="$work/missing.toml" KERNOID__DATABASE__URL=postgres://nobody@127.0.0.1:1/none \
        check "kernoid relay-alone" "$kernoid" relay-alone --data "$work/kernoid" serve
else
    echo "no $kernoid: kernoid relay-alone is not checked"
fi
echo "the spaces work through the relay by itself"
