#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Runs libFuzzer on kernoid's own parsers (fuzz/): `scripts/fuzz.sh [seconds] [target…]` – a minute each, all of them,
# without arguments, as many side by side as there are processors (`JOBS=2` for fewer; each takes one, and up to 1 GB).
# Stable Rust, no cargo-fuzz and no sanitizer: the parsers forbid unsafe code, so what there is to
# find are panics, hangs and memory. What is found lies in fuzz/artifacts/<target>/, and runs again with
# `fuzz/target/fuzz/<host>/release/<target> <file>`; it becomes a regression test of the parser's crate. The inputs that
# reach something new stay in fuzz/corpus/<target>/, where the next run begins; what others cover is dropped at the end.
set -eu
cd "$(dirname "$0")/.."
seconds=${1:-60}
[ $# -gt 0 ] && shift
[ $# -gt 0 ] || set -- $(ls fuzz/fuzz_targets | sed 's/\.rs$//')

host=$(rustc -vV | sed -n 's/^host: //p')
target=${CARGO_TARGET_DIR:-$PWD/fuzz/target}/fuzz
# What cargo-fuzz sets for `--sanitizer none`; with `--target` it leaves build scripts and macros alone.
export RUSTFLAGS="--cfg fuzzing -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
  -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
  -Cllvm-args=-sanitizer-coverage-trace-compares -Ccodegen-units=1"
bins=
for name; do bins="$bins --bin $name"; done
# shellcheck disable=SC2086
SQLX_OFFLINE=true cargo build --release --locked --manifest-path fuzz/Cargo.toml --target "$host" --target-dir "$target" $bins

# One target, in a shell of its own; says what came of it when it is done. A name in $failed is one that failed.
failed=$(mktemp -d)
trap 'rm -rf "$failed"' EXIT
export seconds failed
export programs="$target/$host/release" logs="$target"
# shellcheck disable=SC2016
printf '%s\n' "$@" | xargs -P "${JOBS:-$(getconf _NPROCESSORS_ONLN)}" -I '{}' sh -c '
  name=$1 log=$logs/$1.log corpus=fuzz/corpus/$1
  mkdir -p "$corpus" "fuzz/artifacts/$name"
  "$programs/$name" -max_total_time="$seconds" -timeout=10 -rss_limit_mb=1024 -max_len=65536 \
    -print_final_stats=1 -artifact_prefix="fuzz/artifacts/$name/" "$corpus" 2>"$log" || touch "$failed/$name"
  rm -rf "$corpus.new" && mkdir "$corpus.new"
  if "$programs/$name" -merge=1 -timeout=10 -rss_limit_mb=1024 -max_len=65536 -artifact_prefix="$corpus.new/" \
    "$corpus.new" "$corpus" 2>"$log.merge" && [ -n "$(ls "$corpus.new")" ]; then
    rm -rf "$corpus" && mv "$corpus.new" "$corpus"
  else
    rm -rf "$corpus.new"
  fi
  {
    echo "== $name: $(ls "$corpus" | wc -l | tr -d " ") inputs kept"
    if [ -e "$failed/$name" ]; then tail -n 60 "$log"; fi
    grep -E "^stat::(number_of_executed_units|peak_rss_mb)|^Done" "$log" || true
  } >"$log.said"
  cat "$log.said"
' fuzz '{}'
[ -z "$(ls "$failed")" ] || { echo "failed: $(ls "$failed" | tr '\n' ' ')" >&2; exit 1; }
