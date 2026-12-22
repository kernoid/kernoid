#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Runs libFuzzer on kernoid's own parsers (fuzz/): `scripts/fuzz.sh [seconds] [target…]` – a minute each, all of them,
# without arguments. Stable Rust, no cargo-fuzz and no sanitizer: the parsers forbid unsafe code, so what there is to
# find are panics, hangs and memory. What is found lies in fuzz/artifacts/<target>/, and runs again with
# `fuzz/target/fuzz/<host>/release/<target> <file>`; it becomes a regression test of the parser's crate.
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

failed=
for name; do
  mkdir -p "fuzz/corpus/$name" "fuzz/artifacts/$name"
  echo "== $name"
  "$target/$host/release/$name" -max_total_time="$seconds" -timeout=10 -rss_limit_mb=1024 -max_len=65536 \
    -print_final_stats=1 -artifact_prefix="fuzz/artifacts/$name/" "fuzz/corpus/$name" 2>"$target/$name.log" \
    || { failed="$failed $name"; tail -n 60 "$target/$name.log"; }
  grep -E "^stat::(number_of_executed_units|peak_rss_mb)|^Done" "$target/$name.log" || true
done
[ -z "$failed" ] || { echo "failed:$failed" >&2; exit 1; }
