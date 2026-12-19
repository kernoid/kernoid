<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR-0021 – Limits: meters, quotas and rate limits

- **Status:** proposed; accepted in discussion with the maintainer on 2026-12-19, not yet implemented. Building block
  G of the building blocks for programs ([0014](0014-building-blocks-for-programs.md)).
- **Scope:** one crate, `kernoid-limits` (AGPL), for what every program on kernoid – and kernoid itself – measures and
  bounds: meters per tenant, account, program and key, limits on them, rate limits shared by all processes, and blocks
  with cool-downs when something looks like abuse. The arithmetic is pure functions; storage is PostgreSQL in the
  program's database. It is usable without kernoid's server.

## 1. Why

kernoid bounds usage today in five places, each written on its own:

- **Mail quota** per account, with a tenant's default, as events (`account.mail_quota_set`,
  `tenant.default_mail_quota_set`; [0002](0002-mail-data-model.md), 8).
- **Files quota** the same way ([0005](0005-files.md), 13; `kernoid_identity::files_quota`).
- **Login throttling:** failed attempts per login name (5) and per client address (50) in windows of 15 minutes
  (`kernoid_identity::session`, `FAILURE_WINDOW`, `FAILURES_PER_NAME`, `FAILURES_PER_ADDRESS`; table
  `login_failures`, migration 0008). Registration, wrong device user codes ([0001](0001-data-and-event-model.md);
  `kernoid_oidc::device`, `USER_CODE_FAILURES`) and one-time codes use the same `refuse_if_throttled`.
- **Link passwords:** `file_link_failures` (migration 0038), a window per link.
- **Registration codes:** `registrations.attempts`, a fixed maximum per code.

Nothing counts across services: mails sent per day, jobs, API requests or runner minutes are not measured, and a tenant
cannot be given one bound over all of them. Programs repeat the same work: plektaro, a public forge, needs API limits
and runner minutes ([0018](0018-jobs.md)); a later non-profit cloud needs per-tenant bounds over everything before it
can admit strangers. This KPR makes one mechanism of it.

## 2. Model

- A **meter** is a named quantity a program declares: `mail.sent`, `files.bytes`, `api.requests`, `jobs.run`,
  `runner.seconds`. It has a **kind**:
  - **gauge** – a level that goes up and down (bytes stored, accounts);
  - **counter** – what happened in a window (mails sent per day, requests per minute);
  - **rate** – a token bucket (requests, with bursts).
- A **scope** is what a meter is counted for: `instance`, `tenant`, `account`, `program` (a project's application, as
  [0001](0001-data-and-event-model.md), 7.5 names them) or a **key** the program chooses (a client address, a login
  name, a link, a repository). Scopes are opaque strings with a type: `tenant:<id>`, `key:address:<ip>`. A program
  without kernoid's identity uses its own identifiers.
- A **limit** is a bound on a meter in a scope:
  - **hard** – the action is refused once it would cross the bound;
  - **soft** – the action goes through; crossing the bound sends a **warning** once per window through notifications
    ([0019](0019-notifications.md)), at thresholds the limit names (by default 80 % and 100 %).
- **Limits are resolved from the narrowest scope up:** a limit set on an account wins over its tenant's default for
  accounts, which wins over the instance's default, which wins over the program's built-in default. "No limit" is a
  value of its own, so a narrower scope can lift a wider one. This is how mail and files quotas work today
  ([0002](0002-mail-data-model.md), 8) – kept, generalised.
- An action can count against several scopes at once (a mail sent counts for the account and for its tenant): it is
  allowed only if every one of them allows it, and counted in all of them or none (section 3.4).
- A **block** stops a scope for a while: a key refused for a cool-down, an account stopped from sending. A block has a
  reason (a meter that crossed a hard abuse limit, or an administrator), an end (or none) and who set it.

What a limit, a default or a block decides is administration – in kernoid, an event ([0001](0001-data-and-event-model.md),
3), as the quotas are today. What is counted is data: rows changed in place, never events – a counter that moved with
every request would flood the event log, and anonymous callers may not write events at all (kernoid/CLAUDE.md, "No
events from unauthenticated requests").

## 3. Algorithms

All arithmetic is in `kernoid_limits::calc`: pure functions on numbers and instants, with tests for every case below.
Instants are `jiff::Timestamp`; the server takes them from the database (`now()` of the statement that updates), never
from the process – processes' clocks may differ, and the Linux and PostgreSQL resolutions differ too (the CI failure of
2026-10-29, `the_vacation_response_answers_while_it_is_on`, was that).

### 3.1 Token bucket (kind `rate`)

A bucket has a capacity `b` (the burst) and a refill rate `r` tokens per second. Its state is `(tokens, at)`. To take
`n` tokens at time `t`:

```
elapsed = max(0, t − at)                       # a clock that went back refills nothing
level   = min(b, tokens + r · elapsed)
allowed = level ≥ n
tokens' = allowed ? level − n : level
at'     = t
retry   = allowed ? 0 : ceil((n − level) / r)  # seconds until n tokens are there; ∞ if n > b
```

`tokens` is kept as a fixed-point integer (millitokens, `bigint`), so repeated small refills lose nothing to rounding
and PostgreSQL and Rust compute the same values. A request for more than `b` tokens is refused for good (`retry` =
none).

### 3.2 Fixed window (kind `counter`)

A window of length `w` starts at multiples of `w` from the Unix epoch, or at the scope's time zone's midnight for daily
windows ("mails per day" means the tenant's day). State `(count, window_start)`; at `t`:

```
start   = window_of(t)
count₀  = (window_start = start) ? count : 0
allowed = count₀ + n ≤ limit
```

This is how `login_failures` and `file_link_failures` count today.

### 3.3 Sliding window (kind `counter`, optional per meter)

Fixed windows allow twice the limit across a boundary. A meter that must not allow that is counted as two fixed windows
weighted by overlap: with the current window's count `c` and the previous window's `p`, at fraction `f` of the current
window elapsed,

```
estimate = c + p · (1 − f)
allowed  = estimate + n ≤ limit
```

It is an estimate, not an exact count: it assumes the previous window's events were spread evenly. Exact sliding
counts would need a row per event; they are not offered.

### 3.4 Atomic update

A check-and-count is **one SQL statement** per scope, through sqlx's checked macros: an `INSERT … ON CONFLICT DO
UPDATE … RETURNING` that computes the new state from the old one with the formulas above in SQL (`LEAST`, `GREATEST`,
`now()`), writes it only if the action is allowed (`WHERE` on the computed level) and returns what was decided. Two
processes taking from one bucket at once are ordered by the row lock; neither can take a token the other took.

Several scopes (account and tenant) are taken in one transaction, in a fixed order (by scope type, then key), so that
two actions never wait for each other's rows. If one scope refuses, the transaction is rolled back and nothing was
counted. The pure function and the SQL are tested against each other on the same inputs.

Gauges are not kept by `kernoid-limits`: the level lives where the data lives (`mail_accounts`, `file_accounts`), in
the transaction that changes it. `kernoid-limits` gives the bound and the check (`Limits::gauge_allows`), the service
updates its own level – as today. Counting stored bytes a second time would let the two drift apart.

### 3.5 Blocks and cool-downs

An **abuse limit** is a hard limit with a consequence: crossing it sets a block on the scope for a cool-down `d`. A
block that is set again while it lasts doubles its cool-down, up to a maximum the limit names (by default 24 hours),
and resets once the scope stayed clean for the maximum. Examples kernoid ships, as defaults the operator can change:

| Signal | Scope | Default |
|---|---|---|
| failed logins | login name | 5 per 15 min → refuse until the window ends (as today) |
| failed logins | client address | 50 per 15 min → same |
| wrong link passwords | link | as today |
| mail sent | account | soft 500, hard 2 000 per day → block sending for 1 h, doubling |
| distinct recipients refused by other servers | account | 50 per hour → block sending, tell the tenant's administrators |

The numbers for mail are a starting point, not a measurement – **OPEN**, to be set from what the test VM and the first
operators see.

## 4. APIs

```rust
pub struct Meter { pub name: &'static str, pub kind: Kind, pub unit: Unit }
pub enum Kind { Gauge, Counter { window: Window }, Rate }
pub enum Window { Fixed(SignedDuration), Daily, Sliding(SignedDuration) }
pub struct Scope { pub kind: ScopeKind, pub id: String }          // tenant, account, program, key, instance
pub enum Bound { None, Hard(u64), Soft { at: u64, warn: Vec<u8> /* percent */ },
                 Abuse { at: u64, cool_down: SignedDuration, max: SignedDuration } }
pub struct Decision { pub allowed: bool, pub remaining: Option<u64>, pub reset: Option<Timestamp>,
                      pub retry_after: Option<SignedDuration>, pub warnings: Vec<Warning>, pub blocked: Option<Block> }

impl Limits {
    pub fn new(pool: PgPool, meters: &[Meter]) -> Self;
    /// Counts `n` in every scope, or in none; the transaction is the caller's when given.
    pub async fn take(&self, tx: Option<&mut PgConnection>, meter: &str, scopes: &[Scope], n: u64) -> Result<Decision>;
    /// Whether a gauge may grow by `n` from `level` (the service keeps the level).
    pub async fn gauge_allows(&self, meter: &str, scopes: &[Scope], level: u64, n: u64) -> Result<Decision>;
    pub async fn usage(&self, scope: &Scope) -> Result<Vec<Usage>>;   // what the user and the operator see
    pub async fn set_bound(&self, meter: &str, scope: &Scope, bound: Option<Bound>, by: &str) -> Result<()>;
    pub async fn block(&self, scope: &Scope, until: Option<Timestamp>, reason: &str, by: &str) -> Result<()>;
    pub async fn unblock(&self, scope: &Scope, by: &str) -> Result<()>;
}
pub mod calc { /* bucket, fixed, sliding, cool_down – pure */ }
pub mod http { /* axum layer: a key from the request (client, account), 429 and headers */ }
```

Warnings are handed to the caller in `Decision::warnings`, not sent by the crate: a program with notifications passes
them on ([0019](0019-notifications.md)), one without logs them. `set_bound` and `block` are what an administration
calls; in kernoid they sit behind the `admin_*` permission checks and exist in REST and GraphQL
(kernoid/CLAUDE.md, HTTP), with the events of section 2.

## 5. Storage

In the program's database (its schema, as [0009](0009-kernoid-in-other-servers.md), 4), migrations shipped with the
crate:

- `limit_counters (meter, scope, window_start, count)` – counters, one row per meter and scope; the previous window's
  count kept in a column for sliding windows.
- `limit_buckets (meter, scope, millitokens, at)` – token buckets.
- `limit_bounds (meter, scope, bound jsonb, set_by, set_at)` – limits; in kernoid a projection of the events.
- `limit_blocks (scope, until, reason, strikes, set_by, set_at)` – blocks and the count that doubles cool-downs.

The runtime role gets `SELECT, INSERT, UPDATE` on counters, buckets and blocks and `DELETE` on counters and buckets
(clean-up of rows whose window or bucket is idle – a full bucket is the same as none); `SELECT` only on bounds, which
the owner writes in kernoid through events. A migration that adds these replaces `kernoid_grant_runtime` with the full
list (kernoid/CLAUDE.md, two database roles). Idle rows are removed by a job ([0018](0018-jobs.md)), so that a stream of
random keys cannot fill the table: rows of `key` scopes are kept at most for their window, and the number of rows per
meter is bounded (**OPEN**: by how much, and what is refused when it is full – an attacker filling it must not make
the limit fail open).

## 6. HTTP

A refused request gets `429 Too Many Requests` with `Retry-After` in seconds ([RFC 9110](https://www.rfc-editor.org/rfc/rfc9110),
10.2.3; 429 from [RFC 6585](https://www.rfc-editor.org/rfc/rfc6585), 4) and a problem body as every kernoid error. Allowed
and refused responses carry the limit's state in the headers of the IETF draft *RateLimit header fields for HTTP*
(draft-ietf-httpapi-ratelimit-headers) – **OPEN:** the draft is not an RFC yet; kernoid follows its newest version at
the time of building and changes with it. Over quota is not 429 but the protocol's own error (JMAP `overQuota`, SMTP
`452 4.2.2`/`552 5.2.2`, WebDAV `507`), as today. A blocked login stays indistinguishable from wrong credentials where it
is today (kernoid/CLAUDE.md, credentials).

The axum layer `kernoid_limits::http` takes a rate meter and a function from request to scopes (by default the client
address as `Client` gives it – behind trusted proxies only, kernoid/CLAUDE.md, HTTP – and the logged-in account).

## 7. Moving what exists

1. `login_failures`, `file_link_failures` and `refuse_if_throttled` become meters `login.failures.name`,
   `login.failures.address`, `link.password_failures`, `device.user_code_failures`, `registration.failures` on fixed
   windows with the same numbers. One migration copies nothing (windows of 15 minutes need no history) and drops the
   old tables after a release.
2. Mail and files quotas become gauges `mail.bytes` and `files.bytes` with their bounds; the events
   `account.mail_quota_set` and the others stay and feed `limit_bounds` (a projection), so nothing an administrator set
   is lost and nothing in the APIs changes.
3. New meters: `mail.sent` (submission and the queue), `mail.recipients_refused`, `api.requests` (REST, GraphQL, JMAP),
   `jobs.run` and `runner.seconds` ([0018](0018-jobs.md)), `notifications.sent` ([0019](0019-notifications.md)).
4. The account's and the tenant's usage appear in the account area and in the administration (web app, TUI), from
   `Limits::usage`.

## 8. Security and privacy

- **Fail closed where it protects, open where it only measures:** a meter that guards against abuse (logins, sending)
  refuses when its database is unreachable; a meter that only counts lets the action through and logs it. Each meter
  says which (`Meter::on_error`).
- **No telemetry.** Counts stay in the program's database. The operator sees them in the administration and in
  Prometheus metrics of the process (aggregated per meter, never per account); the user sees their own. Nothing is sent
  anywhere.
- Keys of anonymous callers (addresses, login names as typed) are stored only for their window, as `login_failures`
  does today; a login name is stored as typed so that the count reveals nothing about whether it exists.
- Rate limits are a defence, not the only one: they do not replace the checks of the protocols.

## 9. Tests

- `calc`: every formula of section 3 with edge cases – empty and full bucket, a request above capacity, a clock that
  went back, window boundaries, sliding estimate at `f` = 0 and 1, daily windows across a change of daylight saving
  time, cool-downs doubling and resetting.
- SQL against `calc`: the same inputs through both give the same decisions (a table-driven test against PostgreSQL).
- Concurrency: many tasks taking from one bucket at once take exactly its tokens; two scopes in reversed order do not
  deadlock.
- The moves of section 7 keep today's tests of login throttling, link passwords and quotas green unchanged.

## 10. Not part of it

- Billing, prices, plans – a managed service's business, not kernoid's (whitepaper: a separate company).
- Spam scoring of mail content (`kernoid_smtp::spam`) – limits count sending, they do not judge messages.
- Distributed limits across installations.
- Limits on the device (apps): devices are bounded by the relay and the server they talk to.

## 11. Implementation plan

1. `kernoid_limits::calc` with its tests.
2. Tables, grants, `Limits::take`/`gauge_allows`, SQL tested against `calc`.
3. The axum layer and the headers.
4. Moving login throttling and link passwords (section 7.1).
5. Quotas as gauges (7.2), administration in REST and GraphQL, usage in the web app and the TUI.
6. New meters (7.3), once [0018](0018-jobs.md) and [0019](0019-notifications.md) exist.

## 12. Open

- **OPEN:** the default numbers for sending and refused recipients (section 3.5).
- **OPEN:** the bound on rows per meter and what happens when it is reached (section 5).
- **OPEN:** the RateLimit header draft's final form (section 6).
- **OPEN:** whether a program's own meters are declared in code only, or also by an operator in the configuration.
