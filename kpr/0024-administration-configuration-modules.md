<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0024 – Administration, configuration and modules

- **Type:** Standards
- **Status:** Partly implemented

## Abstract

This document defines how an installation is reached and administered: transport and APIs, modules that connect
kernoid to one particular outside service, and webhooks for integrations.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

## 1. Transport and APIs

- **TLS:** kernoid serves HTTPS itself (`[http.tls]`, or certificates from an ACME CA) or runs behind a reverse proxy,
  whose forwarded headers it believes only from `trusted_proxies`. Mail protocols always use kernoid's own TLS.
- **ACME** (RFC 8555, account keys ES256): the worker orders certificates for every instance domain with the HTTP-01
  challenge. The account key, certificates and their keys (sealed with the main key), challenge answers and failed
  attempts live in PostgreSQL (`acme_accounts`, `tls_certificates`, `acme_challenges`, `acme_orders`), so every `api`
  process serves every certificate by SNI and answers every challenge; an advisory lock lets one worker order at a
  time. At most ten orders an hour; failures wait an hour, doubling up to a day; names for local use are not ordered.
  The operator agrees to the CA's terms explicitly (`terms_agreed`).
- **Several workers:** every worker job is safe in more than one process – projection cursors with
  `FOR UPDATE SKIP LOCKED`, logout notifications leased, clean-up idempotent, key rotation and ACME behind
  session-level advisory locks.
- **APIs:** REST described by OpenAPI (`/openapi.json`) and GraphQL (`/graphql`), with the same operations and the same
  permission checks. Errors are problem details (RFC 9457). GraphQL queries are limited in depth and complexity.
- **One version of each API at a time.** Experimental API parts are marked as such and removed or stabilised within
  one minor version.

## 2. Modules

A module connects kernoid to one particular outside service (e.g. `clamav`, `jitsi`). Modules are compiled in and off
by default.

- **The installation** switches a module on in its configuration: `[modules.<name>]` with `enabled = true` and the
  module's settings in the same table. A module that is off has no routes and runs no jobs.
- **A tenant** switches on modules the installation offers (`tenant.module_enabled`, `tenant.module_disabled`, read
  model `tenant_modules`). `GET /v1/tenant/modules` lists them and whether the tenant uses each (needs
  `directory.read`; GraphQL `tenantModules`); `PUT /v1/tenant/modules/{module}` switches one (needs `tenant.manage`).

## 3. Actions and hooks

Outside services integrate from outside the process; no foreign code is loaded into it. Not implemented yet.

- **Targets** (where to call: URL, timeout, how to treat errors) and **executions** (when: on a public event, before or
  after an API operation, or at a decision point such as "before a login completes" or "before a message is
  accepted").
- Event deliveries are queued in the transaction that wrote the event and delivered by the worker, in order, with
  retries.
- Hooks are synchronous, with a timeout per target and a cap for all targets of one request; on failure the hook's
  policy decides (allow or deny). A hook can refuse with a status and a message for the user.
- Requests are signed (`t=<unix time>,v1=<HMAC-SHA256>`, with a tolerance against replays). Targets are registered per
  tenant through a manifest and act with a service account limited to what the manifest declares.

## 9. Outbound requests

Every request kernoid sends to a URL that someone else gave – a provider's, an application's logout address, a push
subscription, a status list, a webhook – goes through one client:

- only over HTTPS, and only to public addresses; checked for the URL, for every address DNS gives and for every
  redirect;
- with a time limit and a bound on the answer's size;
- `outbound.allow_private_networks` lifts the rule for the whole installation, for development and closed networks.

Where a document says "outbound requests", it means this section.

## Security considerations

- Outbound requests (section 9) are bound against server-side request forgery.

## Open questions

- Wildcard certificates (need DNS-01); ACME Renewal Information (RFC 9773).
- Actions and hooks (section 3).

## References

- RFC 8555 – ACME
- RFC 9457 – Problem Details for HTTP APIs
- RFC 9773 – ACME Renewal Information (informative)
