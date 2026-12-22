<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0021 – Limits: meters, quotas and rate limits

- **Type:** Standards
- **Status:** Proposed

## Abstract

This document defines one mechanism for what a program measures and bounds: meters per instance, tenant, account,
program or key; hard and soft limits on them resolved from the narrowest scope up; rate limits shared by all processes;
and blocks with cool-downs when usage looks like abuse. It defines the algorithms (token bucket, fixed and sliding
windows, cool-downs), their atomic update in PostgreSQL, the HTTP responses, and the meters kernoid declares. The
feature `limits` of `kernoid-platform` (AGPL, `kernoid_platform::limits`) is to implement it, usable without kernoid's
server.

## Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT", "MAY" and "OPTIONAL" are to be interpreted as
described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

## 1. Model

- A **meter** is a named quantity a program declares (`mail.sent`, `files.bytes`, `api.requests`). Its **kind** is:
  - **gauge** – a level that goes up and down (bytes stored, accounts);
  - **counter** – what happened in a window (mails per day, requests per minute);
  - **rate** – a token bucket (requests, with bursts).
- A **scope** is what a meter is counted for: `instance`, `tenant`, `account`, `program` (a project's application,
  KPR 0001) or a **key** the program chooses (a client address, a login name, a link). Scopes are typed opaque strings:
  `tenant:<id>`, `key:address:<ip>`. A program without kernoid's identity uses its own identifiers.
- A **limit** is a bound on a meter in a scope:
  - **hard** – the action is refused once it would cross the bound;
  - **soft** – the action goes through; crossing the bound yields a **warning** once per window, at thresholds the
    limit names (by default 80 % and 100 %).
- **Resolution:** a limit set on an account wins over its tenant's default for accounts, which wins over the instance's
  default, which wins over the program's built-in default. "No limit" is a value of its own, so a narrower scope can
  lift a wider one.
- An action MAY count against several scopes at once (a mail sent counts for the account and its tenant). It is allowed
  only if every scope allows it, and counted in all of them or in none (section 2.4).
- A **block** stops a scope for a while. It has a reason (an abuse limit crossed, or an administrator), an end or none,
  and who set it.

Limits, defaults and blocks are administration: in kernoid they are events (KPR 0001). What is counted is data – rows
changed in place, never events – since counters move with every request and anonymous callers MUST NOT write events.

## 2. Algorithms

All arithmetic is pure (`kernoid_platform::limits::calc`) on numbers and `jiff::Timestamp`s. On a server the instant is
the database's `now()` of the statement that updates, never a process's clock.

### 2.1 Token bucket (kind `rate`)

A bucket has a capacity `b` (the burst) and a refill rate `r` tokens per second; its state is `(tokens, at)`. Taking `n`
tokens at time `t`:

```
elapsed = max(0, t − at)                       # a clock that went back refills nothing
level   = min(b, tokens + r · elapsed)
allowed = level ≥ n
tokens' = allowed ? level − n : level
at'     = t
retry   = allowed ? 0 : ceil((n − level) / r)  # seconds until n tokens are there; none if n > b
```

`tokens` is kept as a fixed-point integer of millitokens (`bigint`), so that repeated small refills lose nothing to
rounding and PostgreSQL and Rust compute the same values. A request for more than `b` tokens is refused for good
(`retry` is none).

### 2.2 Fixed window (kind `counter`)

A window of length `w` starts at multiples of `w` from the Unix epoch; a daily window starts at midnight in the scope's
time zone. State `(count, window_start)`; at `t`:

```
start   = window_of(t)
count₀  = (window_start = start) ? count : 0
allowed = count₀ + n ≤ limit
```

### 2.3 Sliding window (kind `counter`, optional per meter)

A fixed window allows twice the limit across a boundary. A meter that must not allow that is counted as two fixed
windows weighted by overlap. With the current window's count `c`, the previous window's `p`, and fraction `f` of the
current window elapsed:

```
estimate = c + p · (1 − f)
allowed  = estimate + n ≤ limit
```

This is an estimate assuming the previous window's events were spread evenly. Exact sliding counts are not offered.

### 2.4 Atomic update

A check-and-count is one SQL statement per scope: an `INSERT … ON CONFLICT DO UPDATE … RETURNING` that computes the new
state from the old one with the formulas above (`LEAST`, `GREATEST`, `now()`), writes it only if the action is allowed
(`WHERE` on the computed level), and returns the decision. Concurrent takers of one bucket are ordered by the row lock;
none can take a token another took.

Several scopes are taken in one transaction in a fixed order (by scope type, then key), so that two actions never wait
for each other's rows. If one scope refuses, the transaction is rolled back and nothing is counted. The pure functions
and the SQL MUST give the same decisions on the same inputs.

Gauges are not stored by this mechanism: the level lives where the data lives, updated in the transaction that changes
the data. The mechanism gives the bound and the check (`gauge_allows`); counting a level twice would let the two drift
apart.

### 2.5 Blocks and cool-downs

An **abuse limit** is a hard limit with a consequence: crossing it sets a block on the scope for a cool-down `d`. A
block set again while it lasts doubles its cool-down, up to a maximum the limit names (by default 24 hours), and the
count resets once the scope stayed clean for that maximum.

## 3. Meters kernoid declares

| Meter | Kind | Scope | Default |
|---|---|---|---|
| `login.failures.name` | counter, fixed 15 min | login name | 5 → refused until the window ends |
| `login.failures.address` | counter, fixed 15 min | client address | 50 → refused until the window ends |
| `link.password_failures` | counter, fixed window | link | implementation default |
| `device.user_code_failures` | counter, fixed window | device request | implementation default |
| `registration.failures` | counter, fixed window | registration code | implementation default |
| `mail.bytes`, `files.bytes` | gauge | account, tenant | the quotas set by administrators |
| `mail.sent` | counter, daily | account | soft 500, hard 2 000 → block sending 1 h, doubling |
| `mail.recipients_refused` | counter, hourly | account | 50 distinct recipients → block sending, tell the tenant's administrators |
| `api.requests` | rate | account, client address | – |
| `jobs.run`, `runner.seconds` | counter | tenant, program | – (KPR 0018) |
| `notifications.sent` | counter | program × recipient | – (KPR 0019) |

The administrators' existing quota events stay and feed the bounds of `mail.bytes` and `files.bytes`, so nothing set
before is lost and the APIs do not change. All defaults are the operator's to change.

## 4. Interface

```rust
pub struct Meter { pub name: &'static str, pub kind: Kind, pub unit: Unit, pub on_error: OnError }
pub enum Kind { Gauge, Counter { window: Window }, Rate }
pub enum Window { Fixed(SignedDuration), Daily, Sliding(SignedDuration) }
pub struct Scope { pub kind: ScopeKind, pub id: String }          // instance, tenant, account, program, key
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
    pub async fn usage(&self, scope: &Scope) -> Result<Vec<Usage>>;
    pub async fn set_bound(&self, meter: &str, scope: &Scope, bound: Option<Bound>, by: &str) -> Result<()>;
    pub async fn block(&self, scope: &Scope, until: Option<Timestamp>, reason: &str, by: &str) -> Result<()>;
    pub async fn unblock(&self, scope: &Scope, by: &str) -> Result<()>;
}
pub mod calc { /* bucket, fixed, sliding, cool_down – pure */ }
pub mod http { /* axum layer: scopes from the request, 429 and headers */ }
```

Warnings are returned in `Decision::warnings`, not sent: a program with notifications (KPR 0019) passes them on, one
without logs them. In kernoid, `set_bound`, `block` and `unblock` sit behind the administration's permission checks and
exist in REST and GraphQL; `usage` is shown to the account and in the administration.

## 5. Storage

In the program's database and schema (KPR 0009), with migrations shipped with the feature:

| Table | Holds |
|---|---|
| `limit_counters` | meter, scope, window_start, count, and the previous window's count for sliding windows |
| `limit_buckets` | meter, scope, millitokens, at |
| `limit_bounds` | meter, scope, bound (jsonb), set_by, set_at – in kernoid a projection of events |
| `limit_blocks` | scope, until, reason, strikes, set_by, set_at |

The runtime role gets `SELECT`, `INSERT`, `UPDATE` on counters, buckets and blocks, `DELETE` on counters and buckets,
and only `SELECT` on bounds. Idle rows – a window that ended, a bucket that is full again – are removed by a job
(KPR 0018); rows of `key` scopes are kept at most for their window, and the number of rows per meter is bounded.

## 6. HTTP

- A refused request gets `429 Too Many Requests` (RFC 6585) with `Retry-After` in seconds (RFC 9110) and a problem body
  (RFC 9457).
- Allowed and refused responses carry the limit's state in the header fields of the Internet-Draft *RateLimit header
  fields for HTTP*, in its newest version at the time of building.
- Over quota is not 429 but the protocol's own error: JMAP `overQuota`, SMTP `452 4.2.2` / `552 5.2.2`, WebDAV `507`.
- A login over its limit is refused with `429` and `Retry-After` like any other request (KPR 0001, 7.1). The count is
  per login name as typed, whether it exists or not, so the answer says nothing about accounts.
- The axum layer takes a rate meter and a function from request to scopes – by default the client address (forwarded
  headers believed only from trusted proxies) and the logged-in account.

## 7. Out of scope

- Billing, prices and plans.
- Judging message content (spam scoring); limits count sending.
- Limits across installations.
- Limits on devices; devices are bounded by the servers and relays they talk to.

## Security considerations

- **Fail closed where it protects, open where it only measures:** a meter that guards against abuse (logins, sending)
  refuses when its database is unreachable; a meter that only counts lets the action through and logs it. Each meter
  says which (`Meter::on_error`).
- Counts stay in the program's database. Process metrics are aggregated per meter, never per account; nothing is sent
  anywhere.
- Keys of anonymous callers (addresses, login names as typed) are stored only for their window. A login name is counted
  as typed, so the count reveals nothing about whether it exists.
- Random keys MUST NOT be able to fill the tables until a limit fails open (section 5).
- Rate limits do not replace the checks of the protocols.

## Open questions

- The default numbers for sending and for refused recipients.
- The bound on rows per meter, and what is refused when it is reached.
- The final form of the RateLimit header fields.
- Whether a program's meters are declared only in code, or also by an operator in configuration.

## References

- RFC 2119, RFC 8174 – key words.
- RFC 6585 – Additional HTTP status codes (429).
- RFC 9110 – HTTP semantics (`Retry-After`).
- RFC 9457 – Problem details for HTTP APIs.
- draft-ietf-httpapi-ratelimit-headers – RateLimit header fields for HTTP.
- RFC 8620 – JMAP core; RFC 5321, RFC 3463 – SMTP and enhanced status codes; RFC 4918 – WebDAV.
- KPR 0001 – Data and event model; KPR 0009 – kernoid in other servers; KPR 0018 – Jobs; KPR 0019 – Notifications.
