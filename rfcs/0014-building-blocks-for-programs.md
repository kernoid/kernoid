<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# RFC 0014 – Building blocks for programs

- **Status:** proposed; accepted in discussion with the maintainer on 2026-12-19, not yet implemented. Drafted from
  a proposal in German (not published) and a survey of the programs that build on kernoid or plan to.
- **Scope:** the frame for seven building blocks that programs have so far each built for themselves – what they have
  in common, how they are cut, and the order in which they come. Each block has its own RFC:
  [0015](0015-evidence.md) evidence and timestamps, [0016](0016-access.md) access, [0017](0017-search.md) search on
  the device, [0018](0018-jobs.md) jobs and runners, [0019](0019-notifications.md) notifications,
  [0020](0020-privacy.md) privacy and retention, [0021](0021-limits.md) limits. Nothing that exists changes here.

## 1. Why

[0008](0008-suite-and-building-blocks.md) made kernoid the core of a suite: everything is a building block, and an
installation runs as small as it wants. The foundation ([0010](0010-foundation.md), [0012](0012-streams.md),
[0013](0013-signed-events.md)) gave programs end-to-end encrypted spaces, streams and signed events; kernoid-auth and
the embedded identity ([0009](0009-kernoid-in-other-servers.md)) gave them logins.

What the programs still build themselves was surveyed on 2026-12-19, reading their repositories. Paths are relative to
the working folder that holds the checkouts; *own* means a program has built it, *needs* that it plans or lacks it:

| Block | aktujo | plektaro | spezado / librotenado | notenwart |
|---|---|---|---|---|
| Evidence, timestamps | needs RFC 3161 (its RFC 0010) | own: signed approvals on 0013 | own: export for tax audits (`librotenado/src/gobd.rs`) | – |
| Access | own: rights, roles, audiences, guest links (`aktujo-sdk/src/access.rs`) | own: owner → team → repo (`plektaro-service/src/access.rs`) | own: read/write/manage (`librotenado`, spec 0006) | own: roles, ensembles, part grants, guest links (`migrations/0001`, `0005`, `0013`) |
| Search on the device | own: SQLite FTS5 (`aktujo-sdk/src/search.rs`) | – | – | – |
| Jobs | own: worker on the device | needs: a queue for actions | needs: deadlines, a backend | own: a loop every 60 s (`notenwart-app/src/notify.rs`) |
| Notifications | needs (its RFC 0011) | – | unclear | own: in the app and by mail (`notify.rs`, `mail.rs`) |
| Privacy, retention | own: purge, forgetting, retention, export | – | needs: erasure is open (librotenado spec 0010) | own: export, erasure, a record of erasures (`privacy.rs`) |
| Limits | – | needs: a public forge | – | – |

kernoid itself is a user of all of them: its vaults need search, its notices notifications, its worker jobs, its
identity erasure and its quotas limits.

Two findings shape every block:

1. **Only aktujo and plektaro build on kernoid today**; spezado, librotenado and notenwart do not. A block must
   therefore be usable without kernoid's server.
2. **Programs live in two worlds:** with a server and PostgreSQL (plektaro, notenwart), and on devices with
   end-to-end encryption (aktujo, librotenado). A block that both need has to work in both.

## 2. Principles

1. **Generalise where a program gains and kernoid loses nothing** – the condition the maintainer set for
   [0013](0013-signed-events.md), here for every block. A block exists because at least two programs need it
   (section 1); kernoid counts as one.
2. **Usable without kernoid's server.** Accounts, tenants and subjects are opaque identifiers; a block's tables go into
   the program's own database, in a schema of its own as [0009](0009-kernoid-in-other-servers.md), 4 has it. What
   connects a block to kernoid – its principals, its push, its service accounts – is a bridge the program may use,
   never a requirement.
3. **Logic in the kit, storage in the server.** What decides – an access check, a cron expression, a retention rule, a
   token bucket, the choice of a channel – is a pure function in a kit crate (MIT, synchronous, no I/O), tested on its
   own and usable on devices and in the browser. What stores and serves – PostgreSQL tables, HTTP, workers – is a
   server crate (AGPL). A kit crate never depends on `crates/` ([0008](0008-suite-and-building-blocks.md), 6).
4. **Own code before dependencies** (the maintainer, 2026-12-19): what kernoid can write itself in under 2000 lines
   is written, from the standards and with their test vectors – an ASN.1 reader, a schema language, cron, stemmers,
   ZIP. Established cryptography is the exception (aws-lc-rs), weighed even then.
5. **No foreign code in the process.** Programs give a block their own Rust code through traits; others integrate
   from outside through actions and hooks ([0001](0001-data-and-event-model.md), 8).
6. **What is a program's stays the program's:** documents with aktujo ([0008](0008-suite-and-building-blocks.md),
   1.5), accounting with spezado and librotenado, the forge and the meaning of a CI run with plektaro. A block gives
   them the means, not the subject.
7. **Neutral to any law.** No block names a law, a regulation or an article – not in code, not in its API, not in its
   terms. Blocks offer technical functions (retention, holds, export, erasure, evidence); what an operator must keep
   or erase follows from how they configure them.
8. **No telemetry.** What a block counts or records is seen by the operator and the user it concerns, by nobody else.
9. **Security-relevant blocks are part of the external audit before 1.0:** access ([0016](0016-access.md)), the
   timestamp and certificate checks of [0015](0015-evidence.md), crypto-shredding ([0020](0020-privacy.md)) and the
   runner's isolation ([0018](0018-jobs.md)).

## 3. The blocks

| RFC | Block | Kit (MIT) | Server (AGPL) |
|---|---|---|---|
| [0015](0015-evidence.md) | evidence packages and timestamps | `kernoid-proof` (with the program `kernoid-proof`) | – (kernoid's own use in `kernoid-server`) |
| [0016](0016-access.md) | access by relationships | `kernoid-access` | `kernoid-grants` |
| [0017](0017-search.md) | search on the device | `kernoid-search` | – |
| [0018](0018-jobs.md) | jobs, schedules, runners | `kernoid-jobs` | `kernoid-queue`, the program `kernoid-runner` |
| [0019](0019-notifications.md) | notifications | SDK module, `kernoid_shell` | `kernoid-notify` |
| [0020](0020-privacy.md) | privacy and retention | `kernoid-retention` | `kernoid-privacy` |
| [0021](0021-limits.md) | quotas and limits | – (pure functions in the server crate) | `kernoid-limits` |

Names follow the rule of `CLAUDE.md`: `kernoid-` and one word.

## 4. Conventions for server crates

- **Tables carry the block's prefix** – `access_` (kernoid-grants), `queue_`, `notify_`, `privacy_`, `limit_` – so
  that they live in a program's schema beside its own tables without clashing.
- **Migrations come with the crate:** each exposes its migrations and the grants its runtime role needs. In kernoid
  they join the one history of `kernoid-store`; a program runs them in its own schema. Decided with `kernoid-grants`
  (the first): a block's migrations keep a history of their own, as `kernoid-auth`'s sessions do – sqlx's migrator
  names its table in the crate's `sqlx.toml` (`_kernoid_grants_migrations`), so several blocks live in one schema
  beside the program's own history.
  they join the one history of `kernoid-store` (the file linked there); a program runs them in its own schema. sqlx's
  migrator keeps one history per block in one schema: each crate's `sqlx.toml` names its own history table
  (`[migrate] table-name`, `_kernoid_queue_migrations` for D – [0018](0018-jobs.md), 12), and its migrations are
  idempotent, so that the program's history and the block's never meet.
- **Queries only through sqlx's checked macros**, each crate with its own `.sqlx` – as every server crate already
  ([`CLAUDE.md`](../CLAUDE.md), SQL).
- **Least privilege:** each block names the grants of its tables; no `UPDATE` or `DELETE` it does not need.
- **Async on tokio**, given a `PgPool` (or a transaction, where a block takes part in the caller's – [0018](0018-jobs.md)).

## 5. Compatibility

Several programs will depend on these crates. Before 1.0 a minor version may break, as everywhere in kernoid, and the
changelog says how to move on. To see such breaks before a release, CI runs `cargo-semver-checks` on every published
crate against its last release (a tool of the CI, not a dependency of the code). A program pins the version it was
built with (`=`), as kernoid's apps do.

## 6. Order

As agreed with the maintainer: [0015](0015-evidence.md) → [0016](0016-access.md) → [0018](0018-jobs.md) →
[0019](0019-notifications.md) → [0017](0017-search.md) → [0020](0020-privacy.md) → [0021](0021-limits.md). Each
block is released when it is done; kernoid moves its own code onto a block in the same release where it can.

## 7. Not part of this

- **A helper for projections** over kernoid-log: every program folds its events differently, and librotenado keeps a
  log of its own.
- **Recovery by a threshold of persons** (shared secrets): no program needs it; plektaro's thresholds are of
  approvals, not of keys.
- **Documents, accounting, a forge, chat:** the programs' ([0008](0008-suite-and-building-blocks.md), 1.5); chat is
  falkOSS's Matrix, logged in with kernoid.
- **A plug-in sandbox:** no foreign code in the process (section 2).

## 8. Outlook: rules checked, not only configured

verkodo, falkOSS's language of formal rules, could one day prove properties of the rules these blocks run on: that no
guest can ever write under an access schema ([0016](0016-access.md) has assertions for this, checked at run time), that
no retention rule lets a held record go ([0020](0020-privacy.md)). Nothing is built for this now; the schemas are
kept declarative so that it stays possible.

## 9. Open

- **OPEN:** whether the programs that do not use kernoid yet (spezado, librotenado, notenwart) take these blocks, and
  when – theirs to decide; notenwart's move onto aktujo is planned there.
