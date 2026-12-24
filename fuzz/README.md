# Fuzzing

libFuzzer targets for the parsers kernoid writes itself: encodings, markup, mail, calendars and contacts, certificates
and stream records (`kit/`), and the sessions of Sieve, IMAP, SMTP, LDAP and DAV (`crates/`).

A target is one line: it hands the input to a function of the crate's `src/fuzz.rs`, which must come back without a
panic, in time and memory that grow with the input. The same functions run in plain `cargo test` for two seconds each on
seeded mutations of a few inputs (`kit/smoke.rs`; `KERNOID_SMOKE_SECONDS`, `KERNOID_SMOKE_SEED`). Here coverage leads
the way:

```sh
scripts/fuzz.sh                               # every target for a minute, one on each processor
JOBS=2 scripts/fuzz.sh 600 pim_ical dav_requests  # these for ten, two side by side
```

It needs nothing but the pinned Rust; `cargo fuzz` reads the same layout. `.github/workflows/fuzz.yml` runs all of them
weekly, and each run goes on from what the last one found (`fuzz/corpus/<target>/`). What fails lies in `fuzz/artifacts/<target>/`: fix it, and make the input – as small as it goes – a test of the
parser's crate. If it can be used against an installation, report it as `SECURITY.md` says instead of in an issue.

This is a workspace of its own with its own `Cargo.lock`, so that libfuzzer-sys is in no lock file kernoid ships with.
After a dependency of kernoid changes: `cargo metadata --manifest-path fuzz/Cargo.toml` takes it over.
