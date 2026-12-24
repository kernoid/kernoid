<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0021 – Limits: meters, quotas and rate limits

- **Type:** Standards
- **Status:** Partly implemented

## Abstract

This document defines one mechanism for what a program measures and bounds: meters per instance, tenant, account,
program or key; hard and soft limits on them resolved from the narrowest scope up; rate limits shared by all processes;
and blocks with cool-downs when usage looks like abuse. It defines the algorithms (token bucket, fixed and sliding
windows, cool-downs), their atomic update in the database, the answers of the protocols, and the meters kernoid declares.
The feature `limits` of `kernoid-platform` (AGPL, `kernoid_platform::limits`) implements it, usable without kernoid's
server; what is not built yet is marked `OPEN`.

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
  - **soft** – the action goes through; crossing it yields a **warning** once per window, in the log and the metrics.
    Every hard limit has a soft one at four fifths of it. **OPEN:** thresholds of a limit's own.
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

All arithmetic is pure (`kernoid_platform::limits::calc`) on numbers and `jiff::Timestamp`s. The instant is the clock of
the database in PostgreSQL, never a process's own; in SQLite it is the machine's.

### 2.1 Token bucket (kind `rate`)

A bucket has a capacity `b` (the burst) and a refill rate `r` tokens per second; its state is `(tokens, at)`. Taking `n`
tokens at time `t`:

```
elapsed = max(0, t − at)                       # a clock that went back refills nothing
level   = min(b, tokens + r · elapsed)
allowed = level ≥ n
tokens' = allowed ? level − n : level
at'     = max(at, t)
retry   = allowed ? 0 : ceil((n − level) / r)  # seconds until n tokens are there; none if n > b
```

`tokens` is kept as an integer of microtokens and time in microseconds, so that a refill is exact and repeated small ones
lose nothing to rounding. A request for more than `b` tokens is refused for good
(`retry` is none).

### 2.2 Fixed window (kind `counter`)

A window of length `w` starts at multiples of `w` from the Unix epoch; a day starts at midnight UTC. State `(count, window_start)`; at `t`:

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
**OPEN:** not built; no meter needs it yet.

### 2.4 Atomic update

A check-and-count locks the row of its scope, computes the new state with the formulas above and writes it, in one
transaction. Concurrent takers of one bucket are ordered by the row's lock, whichever process they are in; none can take a
token another took. A row that is not there yet is inserted; if another process was faster, its row is locked instead.

Several scopes are taken in one transaction in a fixed order (by scope), so that two actions never wait for each other's
rows. If one scope refuses, the transaction is rolled back and nothing is counted.

What is counted is counted before the action. If the action fails afterwards, the count stays.

Gauges are not stored by this mechanism: the level lives where the data lives, updated in the transaction that changes
the data. The mechanism gives the bound and the check (`gauge_allows`); counting a level twice would let the two drift
apart.

### 2.5 Blocks and cool-downs

An **abuse limit** counts what already happened and has a consequence: crossing it blocks a meter – its own or another –
for the scope for a cool-down `d`, and the count starts again. A block set again doubles its cool-down, up to a maximum
the limit names (by default 24 hours), until the scope stayed clean for that maximum after the last one ended.

## 3. Meters kernoid declares

| Meter | Kind | Scope | Default |
|---|---|---|---|
| `mail.sent` | counter, daily | account, tenant | 2 000 recipients per account → refused until midnight UTC; none per tenant |
| `mail.recipients_refused` | counter, hourly | account | 50 → `mail.sent` of the account blocked for 1 h, doubling |
| `link.uploads` | counter, hourly | link (KPR 0005, 11.3) | 500 files → refused until the hour ends |
| `requests.anonymous` | rate | client address | bursts of 600, 10 per second |

- `mail.sent` counts **recipients**, of other servers and of this installation, of messages an account submits (SMTP
  submission, JMAP – one held for later when it is submitted) and of the invitations its calendar sends. What rules
  forward or answer by themselves is not counted.
- `mail.recipients_refused` counts recipients other servers refuse for good, and unknown local ones named at submission.
  It finds an account whose password was stolen before the installation's address is on block lists.
- `requests.anonymous` counts requests without credentials before they are served, and after it those whose credentials no
  check recognised as a login – whatever the answer was: not every route asks who it is, and a header alone is no login.
  What authenticated requests do is not counted. While an address is refused, it is served only requests with a session or
  token that holds, or with credentials the process recognised in the last ten minutes. An IPv6 client is its /64 network. The files of
  the web apps, health checks and CORS preflights are free.

**OPEN**, not built yet:

| Meter | Kind | Scope | Default |
|---|---|---|---|
| `login.failures.name`, `login.failures.address`, `link.password_failures`, `device.user_code_failures`, `registration.failures` | counter | login name, client address, link, request, code | counted as KPR 0003, 11 says, in a mechanism of their own |
| `mail.bytes`, `files.bytes` | gauge | account, tenant | the quotas set by administrators, kept by the stores |
| `api.requests` | rate | account | – |
| `jobs.run`, `runner.seconds` | counter | tenant, program | – (KPR 0018) |
| `notifications.sent` | counter | program × recipient | – (KPR 0019) |

The administrators' existing quota events stay and feed the bounds of `mail.bytes` and `files.bytes`, so nothing set
before is lost and the APIs do not change. All defaults are the operator's to change.

### 3.1 Who sets them

The **installation** sets its defaults in the configuration (`[limits]`; `0` for no limit). A **tenant** bounds
`mail.sent` for itself, for each of its accounts and for one account, and `mail.recipients_refused` for each and for one:

- Setting a bound at or below what the next wider scope allows requires `policies.manage`. Setting one above it, or none
  at all, is the installation's to allow: it requires the instance permission `tenants.manage`.
- Blocking an account's sending and lifting any block of it requires `accounts.manage` and every permission the account
  holds (KPR 0001, 7.4).
- Bounds, blocks set by hand and lifted blocks are events of the tenant – `tenant.limit_set` (with whether the
  installation set it: then only the installation changes it), `tenant.limit_removed`, `tenant.sending_blocked`,
  `tenant.sending_unblocked`. Blocks a limit set are data.
- `directory.read` sees the bounds, how the tenant and its accounts stand, and the blocks. A bound can be read whether it
  is set or the wider one holds; removing one that is not set, or lifting a block that is not there, answers that it does
  not exist (KPR 0024, 4).

## 4. Interface

A program declares its meters with name, window and what happens when the database is unreachable, and then:

- **take** – counts `n` in every scope or in none, and answers whether it was allowed and, if not, which scope refused,
  whether it is blocked and when to try again;
- **record** – counts what already happened, and blocks past the bound;
- **take_tokens** – takes from a bucket;
- **usage**, **bounds**, **blocks** – how scopes stand;
- **store_bound**, **store_block** and their removals – in the caller's transaction, so that a program records who did
  it as it likes; kernoid projects its events with them.

`gauge_allows` is **OPEN**. In kernoid all of it exists in REST (`/v1/limits`, `/v1/limits/blocks`), GraphQL and the
command `kernoid limits`. **OPEN:** showing an account its own usage; telling the tenant's administrators of a block by a
notice (KPR 0019) – today it is in the list, the log and the metrics.

## 5. Storage

In the program's database and schema (KPR 0008), declared through kernoid-db (KPR 0025, 3), so in PostgreSQL and SQLite:

| Table | Holds |
|---|---|
| `limit_counters` | meter, scope, count, when its window started and ends |
| `limit_buckets` | meter, scope, microtokens, at, when it is full again |
| `limit_bounds` | meter, scope, the scope that sees it, bound (none: no limit) – in kernoid a projection of events |
| `limit_blocks` | meter, scope, the scope that sees it, until, reason, strikes, when set, when forgotten |

A scope names an account, tenant or link by its id only. Rows that say nothing any more – a window that ended, a bucket
that is full again, a forgotten block – are removed every minute. The rows of a meter are thereby bounded: by the accounts,
tenants and links there are, and for client addresses by the requests of the time a bucket takes to fill and a minute.

## 6. Answers

- A refused request gets `429 Too Many Requests` (RFC 6585) with `Retry-After` in seconds (RFC 9110) and a problem body
  (RFC 9457).
- **OPEN:** the limit's state in the header fields of the Internet-Draft *RateLimit header fields for HTTP*, once it is
  final.
- A refused sender gets SMTP `451 4.7.1` – the message stays with the client – and, over JMAP, the SetError `rateLimit`
  (RFC 8620), or `forbiddenToSend` (RFC 8621) while blocked. An invitation that may not be sent does not undo the change
  of the calendar; it is logged.
- Over quota is not 429 but the protocol's own error: JMAP `overQuota`, SMTP `452 4.2.2` / `552 5.2.2`, WebDAV `507`.
- A login over its limit is refused with `429` and `Retry-After` like any other request (KPR 0003, 11). The count is
  per login name as typed, whether it exists or not, so the answer says nothing about accounts.
- Forwarded headers are believed only from trusted proxies. An installation behind a proxy it does not name in
  `http.trusted_proxies` sees every client at the proxy's address, and bounds them together.
- A process remembers an address it just refused until its tokens are there, so that a flood does not reach the database.

## 7. Out of scope

- Billing, prices and plans.
- Judging message content (spam scoring); limits count sending.
- Limits across installations.
- Limits on devices; devices are bounded by the servers and relays they talk to.

## Security considerations

- **Fail closed where it protects, open where it only measures:** a meter that guards against abuse (logins, sending)
  refuses when its database is unreachable; a meter that only counts lets the action through and logs it. Each meter
  says which.
- Counts stay in the program's database. Process metrics are aggregated per meter, never per account; nothing is sent
  anywhere.
- Keys of anonymous callers (addresses, login names as typed) are stored only for their window. A login name is counted
  as typed, so the count reveals nothing about whether it exists.
- Callers without a name MUST NOT be able to fill the tables (section 5).
- Rate limits do not replace the checks of the protocols.

## Open questions

- The default numbers for sending and for refused recipients.
- The final form of the RateLimit header fields.

## References

- RFC 2119, RFC 8174 – key words.
- RFC 6585 – Additional HTTP status codes (429).
- RFC 9110 – HTTP semantics (`Retry-After`).
- RFC 9457 – Problem details for HTTP APIs.
- draft-ietf-httpapi-ratelimit-headers – RateLimit header fields for HTTP.
- RFC 8620 – JMAP core; RFC 5321, RFC 3463 – SMTP and enhanced status codes; RFC 4918 – WebDAV.
- KPR 0001, KPR 0003, KPR 0008, KPR 0018, KPR 0019
