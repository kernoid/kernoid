<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0014 – Building blocks for programs

- **Type:** Informational
- **Status:** Partly implemented

## Abstract

kernoid offers building blocks that programs need beside identity, mail, files and spaces: evidence and time stamps,
access by relationships, search on the device, jobs, notifications, privacy and retention, and limits. This document
is their frame: the principles they share, how each is cut into a kit part and a server part, and the conventions for
their server crates. Each block has its own KPR (0015–0021).

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

- **Program** – software that uses a block, kernoid included.
- **Kit part** – a crate of the kit (MIT, KPR 0008).
- **Server part** – a server crate or a feature of one (AGPL, KPR 0008).

## 1. Principles

1. **Usable without kernoid's server.** Accounts, tenants and subjects are opaque identifiers. A block's tables go into
   the program's own database, in a schema of its own (KPR 0009). What connects a block to kernoid – principals, push,
   service accounts – is a bridge a program MAY use, never a requirement.
2. **Two environments.** A block needed both by servers (with PostgreSQL) and by devices (with end-to-end encryption)
   MUST work in both.
3. **Logic in the kit, storage in the server.** What decides – an access check, a cron expression, a retention rule, a
   token bucket, the choice of a channel – is a pure function in a kit crate: MIT, synchronous, no I/O, usable on
   devices and in the browser. What stores and serves – PostgreSQL tables, HTTP, workers – is a server part. A kit
   crate never depends on a server crate (KPR 0008).
4. **Crates and features.** Independent building blocks, and the MIT/AGPL boundary, are separate crates. Optional parts
   of one block are features of its crate. The server parts of the blocks are features of one crate,
   `kernoid-platform`.
5. **Own code before dependencies.** What kernoid can write itself in under 2000 lines is written, from the standards
   and with their test vectors. Established cryptography is the exception.
6. **No foreign code in the process.** Programs give a block their own Rust code through traits; others integrate from
   outside through actions and hooks (KPR 0001).
7. **A block gives the means, not the subject.** A program's domain – its documents, its accounting, its forge – stays
   the program's.
8. **Neutral to any law.** No block names a law, a regulation or an article – not in code, its API or its terms.
   Blocks offer technical functions (retention, holds, export, erasure, evidence); what an operator must keep or erase
   follows from how they configure them.
9. **No telemetry.** What a block counts or records is seen by the operator and the user it concerns, by nobody else.
10. **Declarative rules.** Schemas and rules (access schemas, retention rules) are kept declarative, so that their
    properties can be checked – at run time today, formally later.
11. **Audit.** Security-relevant blocks are part of the external audit before 1.0: access (KPR 0016), the time stamp
    and certificate checks (KPR 0015), crypto-shredding (KPR 0020) and the runner's isolation (KPR 0018).

## 2. The blocks

| KPR | Block | Kit (MIT) | Server (AGPL) |
|---|---|---|---|
| 0015 | evidence packages and time stamps | `kernoid-proof` (with the program `kernoid-proof`) | – (used by `kernoid-server`) |
| 0016 | access by relationships | `kernoid-access` | `kernoid-platform`, feature `access` |
| 0017 | search on the device | `kernoid-search` | – |
| 0018 | jobs, schedules, runners | `kernoid-jobs` | `kernoid-platform`, feature `jobs`; the program `kernoid-runner` |
| 0019 | notifications | a module of `kernoid-client`, `kernoid_shell` | `kernoid-platform`, feature `notify` |
| 0020 | privacy and retention | `kernoid-privacy` | `kernoid-platform`, feature `privacy` |
| 0021 | quotas and limits | – (pure functions in the server part) | `kernoid-platform`, feature `limits` |

kernoid uses the blocks itself: its notices use notifications, its worker jobs, its identity erasure. No part of
kernoid uses search, access or evidence packages; limits are not built yet (**OPEN**).

## 3. Conventions for server parts

- **Table prefix.** Each block's tables carry its prefix – `access_` (grants), `queue_`, `notify_`, `privacy_`,
  `limit_` – so that they live in a program's schema beside its own tables without clashing.
- **Migrations come with the block.** Each block exposes its migrations and the grants its runtime role needs. A
  block's migrations keep a history of their own (its `sqlx.toml` names the history table, `[migrate] table-name`,
  e.g. `_kernoid_access_migrations`, `_kernoid_jobs_migrations`) and are idempotent, so that several blocks live in one
  schema beside the program's own history. In kernoid they are linked into the one history of `kernoid-store`.
- **Queries only through sqlx's checked macros**, each crate with its own `.sqlx`.
- **Least privilege.** Each block names the grants of its tables; no `UPDATE` or `DELETE` it does not need.
- **Async on tokio**, given a `PgPool`, or a transaction where a block takes part in the caller's (KPR 0018).

## 4. Compatibility

Before 1.0 a minor version MAY break; the changelog says how to move on. CI SHOULD run `cargo-semver-checks` on every
published crate against its last release, to see breaks before a release. A program SHOULD pin the version it was
built with (`=`).

## 5. Not part of this

- A helper for projections over `kernoid-base`'s `log`: programs fold their events differently.
- Recovery by a threshold of persons (shared secrets).
- Documents, accounting, a forge, chat.
- A plug-in sandbox (principle 6).

## Security considerations

Access, evidence, crypto-shredding and the runner's isolation are security-relevant and are specified with their own
security considerations in KPR 0015, 0016, 0018 and 0020. Because blocks are usable without kernoid's server, a program
that uses one is responsible for the bridge between the block's opaque identifiers and its own accounts.

## Open questions

- `cargo-semver-checks` is not yet part of CI.
- Limits (KPR 0021) are not yet implemented.

## References

- RFC 2119, RFC 8174 – key words
- KPR 0001, 0008, 0009, 0015, 0016, 0017, 0018, 0019, 0020, 0021
