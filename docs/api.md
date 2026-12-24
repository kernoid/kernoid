---
title: API
nav_order: 6
permalink: /api/
---

# API

Every operation exists twice, with the same permission checks: in **REST** (described by OpenAPI) and in
**GraphQL**. Both are served by every kernoid process with the `api` role, for the instance the request's host
belongs to.

| | Where | Description |
|---|---|---|
| REST | `/v1/…` | OpenAPI 3.1 at `/openapi.json` on every instance – also [here]({{ '/api/openapi.json' | relative_url }}) |
| GraphQL | `POST /graphql` | schema: [schema.graphql]({{ '/api/schema.graphql' | relative_url }}) |

Both files are generated from the code (`kernoid openapi`, `kernoid graphql-schema`); CI checks that this site has the
current ones.

## Requests

- **The instance** is chosen by the host: send requests to a domain of the instance (behind a reverse proxy, the
  forwarded host counts only from trusted proxies).
- **Authentication:** `Authorization: Bearer <session token>` – the token from `POST /v1/sessions`. The session's
  account acts; what it may do follows from its [roles]({{ '/administration/' | relative_url }}). A program uses the
  token of a [service account]({{ '/administration/' | relative_url }}#programs-that-administer) instead.
- **In a browser,** the session can live in an HttpOnly cookie instead (`"cookie": true` at login, see
  [Login]({{ '/login/' | relative_url }}#sessions)); a change made with the cookie needs the header `kernoid-csrf` and
  an `Origin` of the instance, otherwise `403` with `urn:kernoid:problem:csrf`.
- **The tenant administered** is the account's own; instance administrators name another one with the header
  `kernoid-tenant: <tenant id>`.
- **What is not known is refused.** A member of the body the description does not have – a typo, say – is a `422`, an unknown
  parameter in the query a `400`; the problem names it. Answers may get more members: ignore those you do not know.
- **Request bodies** are JSON (`content-type: application/json`), at most 2 MiB; a request may take 30 seconds. The files of an import – a calendar, an
  address book, a mailbox – may have 128 MiB and take as long as a transfer; over 2 MiB a tenant has one at a time
  (`429`), and none with an `idempotency-key`.
- **Lists** come in pages: `limit` (100 if left out, at most 500) and `cursor`; the answer is `{"items": […], "next":
  "…"}`, and `next` is the `cursor` of the page after it – null at the end. In GraphQL the same: `groups(limit: 100,
  cursor: "…") { items { id name } next }`.
- **Creating** answers `201` with the whole object. With the header `idempotency-key` (up to 128 visible ASCII
  characters, a fresh UUID for instance) a `POST` can be sent again after a lost answer: within 24 hours the same
  request with the same key gets the first answer again, marked `idempotent-replayed: true`, and creates nothing. A
  secret shown once is not in the repeated answer – where losing it matters, choose it yourself: an application, a
  service account and a webhook take a `secret` in the request. The key with another request, or while the first is still being
  worked on, is a `409`.
- **Changing** with `PATCH` sets only the members given, all of them or – if one is refused – none, and answers with
  the object.
- **Versions:** what can be read and changed carries an `ETag` – objects such as accounts, groups and identity providers,
  and also single roles, domains, grants, policies and other settings. A change with `If-Match: <etag>` is refused with
  `412` if somebody else changed the same thing since; a change of another part of the same tenant, account or project
  does not matter. A setting nobody has set yet is at `"0"`. (REST only.)
- Every response carries an `x-request-id`, which the server's log carries as well.

## Errors

REST errors are problem details (RFC 9457, `application/problem+json`): `type`, `title`, `status`, `detail`. Decide by
`type`, e.g. `urn:kernoid:problem:not-found` (the object is not there) or `urn:kernoid:problem:service-off` (the
installation does not run the service named in `service`); KPR 0024, 10.5 lists them all. `errors` names the parts of the
request that are at fault, each as a `pointer` into the body, a `parameter` or a `header`:

```json
{
  "type": "urn:kernoid:problem:not-found",
  "title": "Not Found",
  "status": 404,
  "detail": "the account does not exist",
  "errors": [{ "pointer": "#/members/3", "detail": "the account does not exist" }]
}
```

Internal details never appear in a response – they go to the log, findable by the request id.

| Status | Means |
|---|---|
| `400` | the request is not acceptable: no JSON, a malformed value, an unknown parameter in the query, or a rule refuses it (e.g. revoking the last `tenant_admin`) |
| `401` | no valid session, or wrong credentials; with type `urn:kernoid:problem:login-required` a fresh login is needed, with `urn:kernoid:problem:mfa-required` a second factor |
| `403` | the session is valid, but the permission named in `detail` is missing; or the account is deactivated |
| `404` | it does not exist – or it belongs to a tenant the caller cannot see |
| `405` | the path is there, but not with this method; `Allow` names those it has |
| `408` | the request took longer than 30 seconds |
| `409` | it exists already, or a domain or address is in use; or an idempotency key was used for another request |
| `412` | the object is no longer at the version named in `If-Match` |
| `413` | the request is too large |
| `415` | the body is not of the content type described, mostly `application/json` |
| `422` | the body is JSON, but not of the form described: a member is missing, unknown or of the wrong type; `errors` names it |
| `429` | too many failed attempts; see `Retry-After` |
| `503` | PostgreSQL or object storage is not reachable |

GraphQL errors carry the same `type` and `errors` in `extensions`, and a code in `extensions.code`: `UNAUTHENTICATED`, `LOGIN_REQUIRED`, `MFA_REQUIRED`,
`CONSENT_REQUIRED`, `FORBIDDEN`, `NOT_FOUND`, `SERVICE_OFF`, `CONFLICT`, `CHANGED`, `BAD_REQUEST`, `TOO_LARGE`,
`TOO_MANY_ATTEMPTS` (with `retryAfter`), `UNAVAILABLE`, `INTERNAL`. Queries are limited in depth (16) and complexity
(1000).

## GraphQL

Queries read, mutations change; names follow the REST operations in camelCase – `GET /v1/groups` is `groups`,
`POST /v1/groups` is `addGroup`, `PATCH /v1/accounts/{id}` is `updateAccount`, `PUT /v1/roles/{role}/{kind}/{id}`
is `grantRole`. Several mutations in one request run one after the other:

```graphql
mutation {
  addGroupMember(group: "…", account: "…")
  grantRole(role: "user_manager", principalKind: "group", principalId: "…")
}
```

## REST operations

{% for part in site.data.api_tags %}
### {{ part.title }}

{{ part.text }}

| Method | Path | What it does |
|---|---|---|
{%- for path in site.data.openapi.paths -%}
{%- for operation in path[1] -%}
{%- if operation[1].tags[0] == part.tag %}
| `{{ operation[0] | upcase }}` | `{{ path[0] }}` | {{ operation[1].summary | normalize_whitespace }} |
{%- endif -%}
{%- endfor -%}
{%- endfor %}
{% endfor %}

## OpenID Connect

The protocol endpoints (`/.well-known/openid-configuration`, `/oauth/v2/…`, `/oidc/v1/…`) are standard OpenID Connect
and OAuth 2.0 and not part of the OpenAPI description – see [Login and OpenID Connect]({{ '/login/' | relative_url }}).
The same holds for SCIM 2.0 at `/scim/v2` and the identity provider endpoints `/idp/callback`, `/idp/saml/acs` and
`/idp/saml/metadata` – see [Identity providers and SCIM]({{ '/federation/' | relative_url }}).
