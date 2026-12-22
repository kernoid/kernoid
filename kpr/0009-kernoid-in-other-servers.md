<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0009 – Embedding kernoid's identity

- **Type:** Standards
- **Status:** Implemented

## Abstract

A program's server can take accounts, logins and administration from kernoid instead of building its own, in one of
two ways: **beside** a kernoid, as a relying party of OpenID Connect (`kernoid-auth`), or **built in**, with kernoid's
identity running in the program's process (`kernoid-server` without default features). This document defines both,
the database layout of a built-in identity and how a built-in identity becomes a kernoid of its own.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

- **Program** – the server of software that uses kernoid's identity.
- **Beside** – the program and a kernoid run as separate servers.
- **Built in** – kernoid's identity runs inside the program's process.

## 1. Two ways

| | **Beside** | **Built in** |
|---|---|---|
| What runs | the program and a kernoid (identity alone suffices, KPR 0008) | the program, with kernoid's identity in its process |
| Login | OpenID Connect against kernoid or any provider | kernoid's login UI and API, mounted in the program's router |
| Accounts | kernoid's; the program maps the subject to its own records | kernoid's, in the program's database, in a schema of their own |
| Crate | `kernoid-auth` | `kernoid-server` without default features |

A program MAY offer both and let its operator choose. Moving from built in to beside keeps the accounts (section 6).

## 2. Beside: `kernoid-auth`

`kernoid-auth` is the **relying party** of OpenID Connect for a program's server. It is written against the standard
and works with any provider; kernoid's claims are optional extras. It provides:

- discovery, the authorization code flow with PKCE, `state` and `nonce`, the callback, refresh;
- checking ID tokens and JWT access tokens against the provider's keys (JWKS, cached, fetched again for an unknown key
  id);
- `Principal { subject, tenant, roles, name, email, session }` from the claims: the tenant from
  `urn:kernoid:tenant` (present in every ID token, JWT access token and userinfo response kernoid issues), the roles
  from `urn:kernoid:project:roles` (KPR 0001), or from a claim the program names for another provider;
- the program's own **sessions** after login: an HttpOnly cookie for its web app, protected against cross-site requests
  as kernoid's are (header `kernoid-csrf` and the origin), and bearer tokens for its apps; stored behind the trait
  `Sessions` – in the process (`MemorySessions`), in PostgreSQL (`PgSessions`, feature `postgres`: table
  `kernoid_auth_sessions` in the program's database with a migration history of its own; session ids stored only as
  hashes), or in a store of the program's;
- **back-channel logout** (an endpoint ending the sessions of a `sid` or `sub`) and front-channel logout;
- an axum extractor that gives a handler the `Principal` or answers `401`.

Outbound requests MUST go only to HTTPS URLs at public addresses (KPR 0001), except to a provider the operator marks
as local (`allow_private`, for development). kernoid uses the same code for its tenants' external identity providers.

## 3. Built in: identity as a library

`kernoid-server` has one Cargo feature per service of KPR 0008 – `mail`, `calendars`, `files`, `relay` – all on by
default. Built without them it is identity alone: instances, tenants, accounts, logins, MFA, passkeys, sessions, groups,
roles, projects, OpenID Connect and SAML (as provider and as client of other providers), SCIM, the login UI, account
settings and administration. Nothing of mail, calendars, files or the relay is compiled in.

A program embeds it like this (sketch):

```rust
let kernoid = kernoid_server::embedded::Embedded::start(config, shutdown).await?;   // migrates, starts its jobs
let program = Router::new().nest("/music", music_routes()).with_state(kernoid.state().clone());
let app = kernoid.router(program);   // kernoid's routes and the program's, behind kernoid's layers
// in the program's handlers:
async fn list(session: kernoid_server::embedded::Session) { session.has_project_role(PROJECT, "librarian").await }
```

- The program's routes pass through kernoid's layers: the client address from trusted proxies (which selects the
  instance), request ids, tracing, limits.
- **Configuration** is kernoid's (`kernoid_config::Config` with its tables `[http]`, `[database]`, `[blob]`, `[oidc]`
  …), as part of the program's configuration or in a file of its own.
- **Permissions** of the program are kernoid's **project roles**: the program names a project (created once per tenant
  through the accounts API), its roles are the program's roles, and `Session` checks them. Tenant roles
  (`tenant_admin` …) keep their meaning.
- **Jobs** (session clean-up, key rotation, ACME, notifications) run in the program's process, as the role `worker`
  would run them; the program MAY add its own handlers and schedules to the same queue (KPR 0018).
- **Mail kernoid sends** (codes for registration): with the service `mail` off, kernoid submits it directly to an SMTP
  relay the operator names (`[mail.notification_relay]`, over TLS, with or without login) through
  `kernoid_smtp::client`. Identity alone takes `kernoid-smtp` without its feature `server`. There is no queue and no
  retry: a code that cannot be sent is an error shown to the person.
- kernoid's paths are fixed and the program MUST NOT use them: `/login`, `/app`, `/v1`, `/graphql`, `/oauth/v2`,
  `/oidc/v1`, `/idp`, `/scim/v2`, `/.well-known/…`. The program's routes and kernoid's share one origin.

## 4. The database

kernoid's tables live in a **schema of their own** in the program's PostgreSQL database (`[database] schema =
"kernoid"`; default `public` for kernoid itself). kernoid's migrations, its two database roles and its grants are
unchanged; the program's tables stay apart.

kernoid's migrations are **one history** for every service: a built-in identity has the (empty) tables of mail and
files too. This lets a kernoid take the schema over later (section 6).

PostgreSQL is required; kernoid's SQL is checked at build time against PostgreSQL.

Rules for the identity crates:

- `kernoid-accounts` knows **services by name only**: an account's services (KPR 0003) are a set of names. What a
  service adds to an account – quotas, grants on mailboxes or files, OpenPGP keys – is used only when the service is
  on.
- Nothing in identity MAY require object storage: account pictures go to `[blob] kind = "database"` where there is
  none (KPR 0008).
- `kernoid-server` keeps every route of a service behind its feature and behind the installation's switch.

## 5. Licences

`kernoid-auth`, `kernoid-server` and everything they depend on from `crates/` are AGPL. A program that builds them in
is distributed under the AGPL as a whole. A program under another licence uses kernoid **beside** it, over OpenID
Connect, with any client library.

## 6. Taking a built-in identity over

A built-in identity becomes a kernoid of its own with PostgreSQL's tools and kernoid's CLI; there is no export format:

1. dump kernoid's schema (`pg_dump --schema=kernoid`) and restore it into the new kernoid's database;
2. configure the new kernoid with the same schema name and main key;
3. run `kernoid migrate`;
4. give the instance its new host as primary domain;
5. point the program at it with `kernoid-auth`, as an application of its project.

Accounts keep their ids (the subject the program sees), passwords and second factors; passkeys are kept where the
WebAuthn RP ID stays the same. The steps are in `docs/building-on-kernoid.md`.

## Security considerations

- `kernoid-auth` checks every token against the provider's published keys and refuses unknown key ids until the JWKS
  is fetched again.
- Session ids are stored only as hashes; cookies are HttpOnly and protected against cross-site requests.
- Outbound requests are restricted to HTTPS and public addresses, so an operator-configured provider URL cannot reach
  internal services.
- A program embedding identity shares one origin with kernoid's login UI; it MUST NOT serve content under kernoid's
  paths.

## Open questions

- Identity on SQLite for very small servers: it would need a second backend for every query.
- Moving the pictures of a taken-over identity from `blob_objects` into object storage.
- Whether `kernoid-auth` becomes MIT once an app needs it (apps log in through `kernoid-client`).
- Moving what a service adds to an account (quotas, grants, keys) into the service's crate.

## References

- RFC 2119, RFC 8174 – key words
- RFC 6749 – OAuth 2.0; RFC 7636 – PKCE; RFC 7517 – JSON Web Key
- OpenID Connect Core 1.0, Discovery 1.0, Back-Channel Logout 1.0, Front-Channel Logout 1.0
- KPR 0001, KPR 0003, KPR 0008
