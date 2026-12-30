---
title: Contributing
nav_order: 10
permalink: /contributing/
---

# Contributing

Issues and pull requests are welcome at [kernoid/kernoid](https://github.com/kernoid/kernoid). Contributions are
accepted under the [Developer Certificate of Origin](https://developercertificate.org) – sign off every commit with
`git commit -s`; there is no contributor licence agreement. The rules of the repository are in its
[CLAUDE.md](https://github.com/kernoid/kernoid/blob/main/CLAUDE.md) – written for AI assistants and for anyone new.

## Build and test

Rust 1.99.1 (`rust-toolchain.toml`) and Docker – no OpenSSL. Building needs no
database: SQL is checked at build time against the query cache in `.sqlx/`. The tests need PostgreSQL and a role that
may create databases and roles; each test gets its own database:

```sh
docker run -d --name kernoid-pg -e POSTGRES_USER=kernoid -e POSTGRES_PASSWORD=kernoid -p 5432:5432 postgres:18.6-alpine3.24
export DATABASE_URL=postgres://kernoid:kernoid@localhost:5432/kernoid
export KERNOID_DATABASE_URL=$DATABASE_URL   # what sqlx's macros check queries against (sqlx.toml)
cargo test
```

After adding or changing a query, update the cache against a migrated database and commit `.sqlx/`:

```sh
cargo sqlx migrate run --source crates/kernoid-store/migrations
cargo sqlx prepare --workspace -- --all-targets
scripts/sqlx-crates.sh                                                   # each crate's own .sqlx, for crates.io
```

The web part (`web/`: login UI and web app, AGPL) needs Node 26 or later and pnpm (the version in `web/package.json`,
`packageManager`). pnpm installs only versions published at least two weeks ago (`minimumReleaseAge`) and runs no
install scripts of dependencies. kernoid embeds `web/login/dist` and `web/app/dist` as they are when
it is compiled, a debug build, too (the crate `kernoid-web`). To try changes without building kernoid again, point
`http.login_ui` at `web/login/dist` and `http.web_app` at `web/app/dist`, and open `/app/` on an instance's domain.

```sh
cd web
pnpm install
pnpm run check && pnpm test && pnpm run build    # web/login/dist and web/app/dist
pnpm --filter @kernoid/app run api               # after changing the API: the administration's types
```

The WebAssembly packages the web app loads – `@kernoid/e2e` and `@kernoid/vault` – are built from the kit
(`pnpm --filter @kernoid/e2e run wasm`, `pnpm --filter @kernoid/vault run wasm`, or `kit/crypt/scripts/build-wasm-e2e.sh`
and `kit/spaces/scripts/build-wasm-vault.sh`), and so is what draws PDFs (`kit/pdf/scripts/build-wasm.sh`, for
`@kernoid/pdf` in `kit/pdf/web`); the vault's build compiles SQLite and needs a clang that knows wasm32
and `llvm-ar`.

The TypeScript SDK (`kit/ts`, MIT) is a pnpm workspace of its own, with its example app:

```sh
cd kit/ts
pnpm install
pnpm run check && pnpm test && pnpm run check-package                      # types, tests, the package as npm gets it
ONLY=typescript ../../scripts/client-check.sh ../../target/debug/kernoid   # its tests against a real kernoid
```

The Flutter packages (`kit/flutter`, MIT) are checked one by one; the Flutter SDK, `kernoid_sdk`, also as pub.dev gets it:

```sh
cd kit/flutter/kernoid_sdk
flutter pub get && flutter analyze && flutter test && tool/check_package.sh
(cd example && flutter test)
ONLY=flutter ../../../scripts/client-check.sh ../../../target/debug/kernoid   # its tests against a real kernoid
```

The kit, the terminal app and the operator are Cargo workspaces of their own, each with its own lock file:

```sh
(cd kit && ../scripts/kit-check.sh && cargo fmt --check && cargo clippy --locked --all-targets && cargo test --locked)
(cd tui && cargo fmt --check && cargo clippy --locked --all-targets && cargo test --locked)
(cd operator && cargo fmt --check && cargo clippy --locked --all-targets && cargo test --locked)
scripts/client-check.sh    # the SDKs (Rust, TypeScript, Flutter) and the folder sync against this checkout's kernoid
scripts/profile-check.sh   # identity alone, a relay alone, a built-in identity moved to a kernoid of its own
scripts/restore-check.sh   # a backup from before an erasure restored: erased again, and brought back on purpose
scripts/fuzz.sh 60         # libFuzzer on kernoid's own parsers, a minute each (fuzz/README.md)
```

After changing dependencies, their features or the Rust version, collect the licences anew that each program brings along – for the
web app and the login pages after `pnpm run build` in `web/`:

```sh
python3 scripts/licenses.py            # all of licenses.toml, or the programs named: server, tui, …
python3 scripts/licenses.py --check    # whether they are current, as CI asks
```

After changing the API, regenerate the files this site serves:

```sh
cargo run -q -- openapi > docs/_data/openapi.json
cargo run -q -- graphql-schema > docs/api/schema.graphql
```

CI checks formatting, lints, that the query caches match queries and schema, the tests of every workspace, the SDK
against a real kernoid, identity alone, that the images start and work (`scripts/image-check.sh`), the S3 client against Garage (`scripts/s3-check.sh`), that the Nix
flake evaluates, that the API files on this site and the licences the programs bring along are current, [REUSE](https://reuse.software) compliance, that no code under the Stalwart Enterprise License
enters (`scripts/check-sel.sh`), and the dependencies: known vulnerabilities, licences and sources with
[cargo-deny](https://github.com/EmbarkStudios/cargo-deny) (`deny.toml`) and `pnpm audit`.

## Rules in short

- **Only PostgreSQL and S3** – no further service may become a requirement.
- **SQL only through sqlx's checked macros**; values only as bound parameters.
- **Identity and administration are events**; credentials never go into them.
- **Every API operation in REST and GraphQL**, with the same permission checks – they live in one place
  (`kernoid_accounts::admin`, the admin functions of `kernoid-passport`).
- **Exact versions everywhere** – container images, GitHub Actions (by commit), Rust, crates.
- **Licences:** own code AGPL-3.0-or-later (the kit MIT); code taken over from elsewhere, or derived from Zitadel,
  keeps its licence (AGPL-3.0-only) and says where it comes from – today there is none.
- **Facts need a source;** what is not settled is marked `OPEN`.

## Design changes

Changes to the protocol, the data model or the licence go through a public KPR in
[`kpr/`](https://github.com/kernoid/kernoid/tree/main/kpr) (CC BY 4.0). Change the KPR with the code.

## This site

The site is built by GitHub Pages from `docs/` with Jekyll and [Just the Docs](https://just-the-docs.com). To preview
it locally, with Ruby and Bundler:

```sh
cd docs
bundle init && bundle add github-pages --group jekyll_plugins
bundle exec jekyll serve
```
