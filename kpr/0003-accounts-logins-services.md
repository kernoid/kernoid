<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0003 – Accounts, logins and services

- **Type:** Standards
- **Status:** Implemented

## Abstract

This document separates **who someone is** (the account), **how they log in** (logins) and **what they use**
(services). An account is an id; it may be a mailbox, a login and a file owner, but need not be. The document
defines the kinds of accounts, the login names that find an account, linking external identities, the services
`mail` and `files`, registration, the read-only LDAP directory, and service accounts for software.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

- **Native account:** an account of a person with a primary address on a verified domain of its tenant that kernoid
  serves (MX).
- **External account:** an account of a person without such an address.

## 1. The account

- An account is its **id** (UUIDv7), never an address. Two accounts of one person stay apart unless linked.
- **Kinds:** `person`; `shared` (a shared mailbox, KPR 0002); `drive` (a file store of the tenant, KPR 0005); `service`
  (software acting on its own, section 9). Neither `shared` nor `drive` logs in; a service account only with its
  secrets.
- Only native accounts can have a mailbox. An external account exists for logins – and files, if granted – only.
- **Contact address:** a person's account may have one email address of any domain to reach it by
  (`account.email_set`, with whether it is verified). A verified contact address belongs to at most one account of an
  instance. A native account's primary address is its contact address unless another is set.
- **Language:** the emails kernoid writes itself – invitations sent for the account, notices to it – are in the
  account's language (`account.language_set`: `de`, `en`, or none), else its tenant's (`tenant.language_set`), else
  English. Apps follow the browser's language instead.

## 2. Logins

Each login finds exactly one account of the instance.

| Login | Unique in | Notes |
|---|---|---|
| a native address (primary or alias) | the installation | |
| a **username** (`account.username_set`) | the instance | letters, digits, `.`, `-`, `_`; 3–64 characters; no `@`; only if the tenant allows usernames |
| the **verified contact address** | the instance | only if the tenant allows logging in with it (default: yes) |
| a link to an external identity provider | the provider (`sub`) | KPR 0001, 7.7 |

- The login UI asks for "address or username". kernoid looks up a native address, then a username, then a verified
  contact address. "Not found" and "wrong password" are one answer (KPR 0001, 3.1).
- By default the address is the login name; usernames are off until the tenant allows them
  (`tenant.login_policy_set`: `usernames`, `email_login`).
- Credentials (password, TOTP, passkeys, app passwords) belong to the account, whichever login found it.

## 3. Linking

- One external identity is linked to one account; an account may have links to several providers and a password at
  the same time.
- **Linking is proved by logging in to both.** A logged-in user links another provider from the account page (the
  provider's login with the intent *link*).
- After a provider login that finds no linked account, kernoid checks whether the provider's verified email address is
  a native address or verified contact address of an account of the instance. If so, it **proposes linking** – the
  user logs in to that account (password, passkey) and the link is made – or, if the tenant allows registration,
  **creating a separate account** (without that address as contact address). Confirming needs a recent login – the one
  that proved the account. An account is never linked unasked.
- Providers that serve domains of a tenant keep `auto_link` and `auto_create` (KPR 0001, 7.7): there the tenant vouches for
  the addresses.
- **Account page:** `GET /v1/account/idp-links` lists the linked providers, `GET /v1/account/idp-providers` those that
  may be linked (the tenant's and the instance's); `POST /v1/account/idp-links` links one, `DELETE
  /v1/account/idp-links/{idp}/{subject}` unlinks one. Both need a **recent login**. The last way to log in – no
  password, no passkey, no other link – cannot be unlinked.

## 4. Services

What an account uses: `mail` (a mailbox, KPR 0002) and `files` (a file store, KPR 0005).

- Each service of an account is **off**, **requested** or **on** (`account.service_requested`,
  `account.service_granted`, `account.service_revoked`). `mail` needs a native account; `files` does not.
- **Tenant rules** (`tenant.service_policy_set`, per service): who gets it on creation – `none`, `native` or `all` –
  and whether that needs an administrator's approval (then it is *requested* until granted). Defaults: `mail` for
  `native` without approval; `files` for `none`.
- Administrators grant and revoke services (`accounts.manage`). Revoking `mail` stops delivery and the mail protocols;
  the mail store stays until the account is removed.
- Shared mailboxes always have `mail`. `account.added` of revision 1 is read as granting `mail`.
- **Mail without the service:** the MX refuses the account's addresses as unknown (`550 5.1.1`); IMAP, POP3, JMAP mail
  and submission refuse its logins; grants on its store have no effect.

## 5. Registration

- A tenant allows registration or not (`tenant.registration_set`: `allowed`, `domains` – the verified domains new
  native accounts may take an address on). An instance names the tenant where people without a native address
  register (`instance.registration_tenant_set`).
- **With a provider:** a login with a provider the tenant offers for registration creates an external account with the
  provider's verified address as contact address – unless it is taken; then linking is proposed (section 3).
- **With an address and a password:** kernoid sends a code to the address. Nothing is written as an event until the
  code is entered; the pending registration is a row in `registrations`, removed after a day. Codes go out through the
  queue from the installation's `mail.notification_from`; without it, registration works only with providers.
- **A native address:** in the same step the person picks an address on one of the tenant's registration domains; the
  account is native, and `mail` follows the tenant's rule.
- **Duplicates:** an address, username or verified contact address that is taken is refused before anything is sent;
  a verified contact address that is taken leads to the login of that account instead.
- Attempts are limited per client address like logins (KPR 0001, 7.1).

## 6. Logins and services elsewhere

- The login name of KPR 0001, 7.1 is any login of section 2; an account's primary address is its native address, if any.
- External identity providers (KPR 0001, 7.7) may serve logins without domains, with registration and the linking proposal
  of section 3.
- SCIM's `userName` (KPR 0001, 7.8) is a native address, or a username if the tenant allows usernames.
- A mail store (KPR 0002) exists only for accounts with `mail`.

## 7. Removing accounts

Administration and SCIM deactivate accounts. Removing a person's data is a request for erasure (KPR 0020, 4.3): it
erases what the account's events, logins and credentials hold and keeps the id. **OPEN:** mail, calendars, contacts,
files and spaces are not erased with it yet.

## 8. The directory over LDAP

kernoid serves each tenant's people and groups as a read-only directory over LDAPv3 (RFC 4511). The directory is
changed only through kernoid's API, SCIM and the web app.

- **Process role `ldap`**, listening when `[ldap]` is set: LDAP with StartTLS (389) and LDAPS (636), with the
  certificates of the mail protocols. Messages are BER as RFC 4511, 5.1 restricts it (definite lengths, one-byte
  tags).
- **The tree:** one per tenant, `o=<tenant id>`, with `ou=people` and `ou=groups`.
  - A person is an active account of the kind `person` at `uid=<login>,ou=people,o=<tenant>` (the login of
    section 2), an `inetOrgPerson` with `uid`, `cn` and `displayName` (the display name), `sn` and `givenName` (its
    last word and the rest), `mail` (every address, the primary first), `memberOf` and the operational `entryUUID` (the
    account's id).
  - A group is a `groupOfNames` at `cn=<name>,ou=groups,o=<tenant>` with `cn`, `mail`, `member` and `entryUUID`.
- **Binding:** simple binds only, over TLS only (`confidentialityRequired` otherwise), with the account's DN or login
  name and an app password – or its password if it needs no second factor. Failures count like failed logins.
  Anonymous binds see the root DSE and nothing else; a bind with a name and no password is refused (RFC 4513,
  5.1.2).
- **Searching:** a bound account reads its own tenant's tree; other tenants' trees do not exist for it. Scopes base,
  one level, subtree and children; filters with and, or, not, equality, presence, substrings and ordering (values
  compare without case); the attributes asked for, `*`, `+` and `1.1`; at most `ldap.max_entries` entries
  (`sizeLimitExceeded` beyond). Simple paged results (RFC 2696) are answered with every entry on the first page.
- **Extended operations:** StartTLS and Who am I? (RFC 4532).

## 9. Service accounts

Software acts on its own as a **service account**, with OAuth 2.0's client credentials grant (RFC 6749, 4.4) – for
example a program that hands notices to kernoid (KPR 0019) or a runner that claims a program's jobs (KPR 0018).

- **The account.** Kind `service` (`account.service_added`, with a display name), of a tenant: no address, password,
  mail, files, app passwords or sessions. It never logs in at the login UI, over IMAP, SMTP or LDAP. What it may do
  is project roles, given as to any account (KPR 0001, 7.5: an authorization of the project's tenant, or of a tenant the
  project was granted to, with `authorizations.manage`). Deactivated, it gets no tokens, and what it holds stops
  working at once: whoever takes its tokens asks about the account at each request, by introspection (KPR 0001, 7.2) or,
  within kernoid, directly. **OPEN:** runners of other programs do not ask yet (KPR 0018, 4.1).
- **Secrets.** A tenant administrator (`accounts.manage`) adds and removes secrets – at most five at a time, so that
  one can be replaced without a gap – each with an optional expiry. A secret (`kss1.` and 256 random bits) is shown
  once; kernoid keeps its SHA-256 in `service_secrets` with its last use. The events (`account.service_secret_added`
  with its id and expiry, `account.service_secret_removed`) never carry it.
- **Tokens.** `POST /oauth/v2/token` with `grant_type=client_credentials`: `client_id` is the service account's id,
  `client_secret` a secret (Basic header or form), and `scope` names one project, `urn:kernoid:project:id:<project>`.
  The project must be of the account's tenant or granted to it; a project with `role_check` requires a role. The
  answer is an access token only: a JWT (RFC 9068, `at+jwt`) signed with the instance's key, `sub` and `client_id` the
  account, `aud` the project and the client ids of its applications, with kernoid's tenant claim and the project's
  roles claim. There is no refresh token and no ID token; the account asks again. The token lives as long as an access
  token; kernoid's own uses look the account and its roles up again.
- **Uses.** Notices to kernoid's service `notifications`: a token of a service account holding the role `notify` of
  the program's project (KPR 0019). Runners of a program's queue: a token with the role `runner` of the program's
  project, checked by the program (`kernoid_platform::jobs::runner::ServiceAccounts`); `kernoid-runner` fetches and
  renews its token itself (KPR 0018).
- **Administration.** REST (`/v1/service-accounts`, secrets below it), GraphQL and the CLI (`kernoid account
  add-service`, `kernoid account service-secret`), with the same checks. Deactivating and roles are an account's.

## Security considerations

- Linking requires logging in to both sides; a provider's verified address alone never links accounts outside a
  tenant's own domains (`auto_link`).
- Linking, unlinking and confirming a proposed link need a recent login, so that a taken-over session cannot add a
  lasting way in.
- Registration writes no events before the code is confirmed; attempts are throttled.
- LDAP binds only over TLS; anonymous access sees only the root DSE.
- Service account secrets are shown once and stored only as hashes.

## Open questions

- Phone numbers as logins.
- Custom profile data per tenant.
- LDAP: which accounts may read the directory (today every account of the tenant reads all of it, as it can find its
  people with JMAP principals); a service account for software that searches before binding as the user;
  `posixAccount` attributes; a cache of the tree for large tenants.
- Service accounts: introspection and revocation of their tokens; keys instead of secrets (RFC 7523); personal access
  tokens.

## References

- RFC 2696 – LDAP Control Extension for Simple Paged Results
- RFC 4511 – LDAP: The Protocol; RFC 4513 – LDAP: Authentication Methods; RFC 4532 – LDAP "Who am I?"
- RFC 6749 – OAuth 2.0
- RFC 9068 – JWT Profile for OAuth 2.0 Access Tokens
- RFC 7523 – JWT Profile for OAuth 2.0 Client Authentication (informative)
- KPR 0001, KPR 0002, KPR 0005, KPR 0018, KPR 0019
