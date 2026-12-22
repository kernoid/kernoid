#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# A folder kept in step without a server, by real processes of `kernoid-tui sync` over this machine's loopback, each with
# its own directories (docs/peer-sync.md): created, changed, renamed, deleted, changed on both sides, a large file that
# goes on after its receiver was killed, one side away for a while, a third device through the first one, a device
# removed, old versions cleared, keys in a file and under a passphrase.
#
#   scripts/peer-check.sh [path to kernoid-tui]
set -euo pipefail
cd "$(dirname "$0")/.."

program=${1:-}
if [ -z "$program" ]; then
    cargo build --locked --manifest-path tui/Cargo.toml
    program=${CARGO_TARGET_DIR:-tui/target}/debug/kernoid-tui
fi
program=$(cd "$(dirname "$program")" && pwd)/$(basename "$program")

work=$(mktemp -d)
declare -A process=()
cleanup() {
    status=$?
    for name in "${!process[@]}"; do kill -9 "${process[$name]}" 2>/dev/null || true; done
    wait 2>/dev/null || true
    if [ $status -ne 0 ]; then tail -n 20 "$work"/*.log || true; fi
    rm -rf "$work"
    exit $status
}
trap cleanup EXIT

free_port() {
    python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}
sync() { # <device> <command> [arguments]: the device's folder is $work/<device>
    local device=$1 command=$2
    shift 2
    "$program" sync "$command" "$work/$device" --state "$work/$device.state" "$@"
}
start() { # exec: a signal has to reach the program, not a shell around it
    (exec "$program" sync run "$work/$1" --state "$work/$1.state" --every 0.3) >>"$work/$1.log" 2>&1 &
    process[$1]=$!
}
halt() { # <device> <signal>
    kill "-$2" "${process[$1]}"
    wait "${process[$1]}" 2>/dev/null || true
    unset "process[$1]"
}
until_true() { # <seconds> <what> <command...>
    local end=$((SECONDS + $1)) what=$2
    shift 2
    until "$@" >/dev/null 2>&1; do
        if [ $SECONDS -ge $end ]; then
            echo "not in time: $what" >&2
            for name in "${!process[@]}"; do
                echo "$name: $(sync "$name" status 2>&1; sync "$name" usage 2>&1)" >&2
            done
            return 1
        fi
        sleep 0.2
    done
    echo "ok: $what"
}
same() { diff -r "$work/$1" "$work/$2" >/dev/null; }
has() { [ "$(cat "$work/$1" 2>/dev/null)" = "$2" ]; }
# Reads to the end: a program whose output is closed fails.
says() { grep -- "$1" >/dev/null; }
gone() { [ ! -e "$work/$1" ]; }
copies() { [ "$(find "$work/$1" -name '*conflict*' | wc -l)" -eq "$2" ]; }

port=$(free_port)
mkdir "$work/a"
echo first >"$work/a/first.txt"
# Not the key store of whoever runs this: a file, and for b a passphrase.
sync a found --name Shared --device a --listen "127.0.0.1:$port" --key file
start a
until_true 20 "a answers" sync a status
echo "correct horse battery staple" >"$work/passphrase"
export KERNOID_SYNC_PASSPHRASE_FILE=$work/passphrase
sync a invite --access full 2>/dev/null | sync b join --device b --key passphrase
if KERNOID_SYNC_PASSPHRASE_FILE=/dev/null sync b status 2>/dev/null; then exit 1; fi
start b
until_true 30 "b has what a had" has b/first.txt first

mkdir -p "$work/b/Projects/2026"
echo plan >"$work/b/Projects/2026/plan.txt"
: >"$work/b/empty"
until_true 30 "created on b" same a b
echo "another plan" >"$work/a/Projects/2026/plan.txt"
until_true 30 "changed on a" has b/Projects/2026/plan.txt "another plan"
mv "$work/a/Projects" "$work/a/Work"
until_true 30 "renamed on a" has b/Work/2026/plan.txt "another plan"
until_true 10 "and gone under its old name" gone b/Projects
rm "$work/b/empty"
until_true 30 "deleted on b" gone a/empty

# One side away: both change the same file, and each something of its own.
halt b TERM
echo "from a" >"$work/a/first.txt"
echo "only a" >"$work/a/only-a.txt"
sleep 1
echo "from b" >"$work/b/first.txt"
rm -r "$work/b/Work"
sleep 1
start b
until_true 40 "b has what a did meanwhile" has b/only-a.txt "only a"
until_true 40 "deleted on b while it was away" gone a/Work
until_true 40 "both changes kept" copies a 1
until_true 40 "the same on both" same a b
grep -q "from a" -r "$work/b" && grep -q "from b" -r "$work/a"

# A large file whose receiver is killed on the way.
dd if=/dev/urandom of="$work/a/large.bin" bs=1048576 count=300 2>/dev/null
arrived() { # <MiB>: how much of it is in b's directory
    [ "$(du -sm "$work/b.state" | cut -f1)" -ge "$1" ]
}
before=$(du -sm "$work/b.state" | cut -f1)
for more in 40 120 200; do
    until_true 300 "$more MiB arrived" arrived $((before + more))
    halt b KILL
    gone b/large.bin
    held=$(du -sm "$work/b.state" | cut -f1)
    # A part (16 MiB) that has just become whole lies there twice for a moment: `arrived` may have counted both.
    [ "$held" -ge $((before + more - 17)) ] || { echo "what had arrived is gone: $held MiB" >&2; exit 1; }
    start b
done
until_true 300 "the large file is whole" cmp "$work/a/large.bin" "$work/b/large.bin"

# A third device reaches only b; it gets what a writes.
to_c=$(free_port)
sync a invite --access read 2>/dev/null | sync c join --device c --key file --listen "127.0.0.1:$to_c"
start c
until_true 60 "c is let in and has all" same a c
sync c peer remove "127.0.0.1:$port"
halt c TERM
start c
until_true 20 "c answers" sync c status
sync b peer add "127.0.0.1:$to_c"
echo "through b" >"$work/a/news.txt"
until_true 60 "c gets a's news from b" has c/news.txt "through b"
echo "not allowed" >"$work/c/mine.txt"
until_true 30 "c may only read" grep -q "may only read" "$work/c.log"
gone a/mine.txt

# Removed by b.
sync b remove c
until_true 60 "c is told" grep -q "was removed" "$work/c.log"
echo "after c" >"$work/a/after.txt"
until_true 30 "a and b go on" has b/after.txt "after c"
gone c/after.txt
has c/news.txt "through b"
if sync c status | grep -q "connected"; then exit 1; fi

# Deleted, and back from the trash.
rm "$work/a/news.txt"
until_true 30 "deleted" gone b/news.txt
sync a trash | says news.txt
sync b restore news.txt
until_true 30 "back again" has a/news.txt "through b"

# Room: old versions and the trash go from a when told to, the files stay, and b still has all.
held() { du -sm "$work/$1.state" | cut -f1; }
rm "$work/a/large.bin"
until_true 30 "the large file is deleted" gone b/large.bin
sync a usage
before=$(held a)
sync a clean
[ $((before - $(held a))) -ge 299 ] || { echo "nothing was cleared" >&2; exit 1; }
[ "$(held b)" -ge 300 ]
sync a trash | says "large.bin.*cleared"
if sync a restore large.bin 2>/dev/null; then exit 1; fi
sync b restore large.bin
until_true 300 "back from the one that has it" cmp "$work/a/large.bin" "$work/b/large.bin"
sync a keep 7
sync a usage | says "for 7 days"

# The keys are sealed, and nothing is cleared while no other device is reached.
sync a status | says "key in a file"
sync b status | says "sealed with a passphrase"
halt a TERM
halt b TERM
if sync a clean 2>/dev/null; then echo "cleared without another device" >&2; exit 1; fi
start a
until_true 20 "a is there again" sync a status
start b
until_true 30 "the same at the end" same a b
echo "peer check: ok"
