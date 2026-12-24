<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0003 – Accounts, logins and sessions

- **Type:** Standards
- **Status:** Implemented

## Abstract

This document separates **who someone is** (the account), **how they log in** (logins) and **what they use**
(services). An account is an id; it may be a mailbox, a login and a file owner, but need not be. The document defines
the kinds of accounts, the login names that find an account, linking external identities, the services `mail`,
`calendars` and `files`, registration, the session API every login runs on, second factors, the login UI with the account area, and
recovery. How other software and other providers take part – OpenID Connect, SAML, SCIM, LDAP, service accounts – is
KPR 0023.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

- **Native account:** an account of a person with a primary address on a verified domain of its tenant that kernoid
  serves (MX).
- **External account:** an account of a person without such an address.

## 1. The account

- An account is its **id** (UUIDv7), never an address. Two accounts of one person stay apart unless linked.
- **Kinds:** `person`; `shared` (a shared mailbox, KPR 0002); `drive` (a file store of the tenant, KPR 0005); `service`
  (software acting on its own, KPR 0023, 5). Neither `shared` nor `drive` logs in; a service account only with its
  secrets.
- Only native accounts can have a mailbox. An external account exists for logins – and files, if granted – only.
- **Contact address:** a person's account may have one email address of any domain to reach it by
  (`account.email_set`, with whether it is verified). A verified contact address belongs to at most one account of an
  instance. A native account's primary address is its contact address unless another is set.
  - The person confirms an unverified one with a code of eight digits that kernoid sends to it: `GET
    /v1/account/contact`, `POST /v1/account/contact/code`, then `…/confirm`. Until then it stays unverified. A code is
    for the one address it was sent to, kept as a hash (`contact_codes`), good for an hour, five tries and one use;
    another one, or a change of the address, ends it. This needs a session – neither an application's token nor an app
    password will do – and sets no other address: that is an administrator's.
  - That another account has the address already is refused only once the right code came back: before, asking for a
    code would tell anybody who has an account.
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
| a link to an external identity provider | the provider (`sub`) | KPR 0023, 2 |

- The login UI asks for "address or username". kernoid looks up a native address, then a username, then a verified
  contact address. "Not found" and "wrong password" are one answer (KPR 0001, 3.1).
- By default the address is the login name; usernames are off until the tenant allows them
  (`tenant.login_policy_set`: `usernames`, `email_login`).
- Credentials (password, TOTP, passkeys, app passwords) belong to the account, whichever login found it.

A phone number is not a login name: whoever takes over the number would take over the account.

## 3. Linking

- One external identity is linked to one account; an account may have links to several providers and a password at
  the same time.
- **Linking is proved by logging in to both.** A logged-in user links another provider from the account page (the
  provider's login with the intent *link*; back from there, the account's recent session confirms it).
- After a provider login that finds no linked account, kernoid checks whether the provider's verified email address is
  a native address or verified contact address of an account of the instance. If so, it **proposes linking** – the
  user logs in to that account (password, passkey) and the link is made – or, if the tenant allows registration,
  **creating a separate account** (without that address as contact address). Confirming needs a recent login – the one
  that proved the account, with a second factor if the account has one. An account is never linked unasked.
- Providers that serve domains of a tenant keep `auto_link` and `auto_create` (KPR 0023, 2): there the tenant vouches
  for the addresses.
- **Account page:** `GET /v1/account/idp-links` lists the linked providers, `GET /v1/account/idp-providers` those that
  may be linked (the tenant's and the instance's); `POST /v1/account/idp-links` links one, `DELETE
  /v1/account/idp-links/{idp}/{subject}` unlinks one. Both need a **recent login**, with a second factor if the account
  has one (section 12). The last way to log in – no
  password, no passkey, no other link – cannot be unlinked.

## 4. Services

What an account uses: `mail` (a mailbox, KPR 0002), `calendars` (calendars, tasks and contacts, KPR 0004) and `files`
(a file store, KPR 0005).

- Each service of an account is **off**, **requested** or **on** (`account.service_requested`,
  `account.service_granted`, `account.service_revoked`). `mail` needs a native account; `calendars` and `files` do
  not.
- **Tenant rules** (`tenant.service_policy_set`, per service): who gets it on creation – `none`, `native` or `all` –
  and whether that needs an administrator's approval (then it is *requested* until granted). Defaults: `mail` for
  `native` without approval; `calendars` `with_mail`; `files` for `none`. A rule holds for accounts created from then on.
- **Calendars with mail.** `with_mail`, which only `calendars` has and which takes no approval of its own, makes the two one:
  whoever gets, waits for or loses `mail` gets, waits for or loses `calendars` with it – on creation and by an
  administrator's hand. With any other rule for `calendars` the two are apart, and granting or revoking `mail` says nothing
  about them. `calendars` alone MAY always be granted and revoked.
- Administrators grant and revoke services (`accounts.manage`). Revoking `mail` stops delivery and the mail protocols;
  what a service kept stays until the account is removed, and is there again when it is granted again.
- Shared mailboxes always have `mail` and `calendars`. Drives and service accounts have neither.
- **In events** each service is named: what gives or takes both writes one event for each.
- **Mail without the service:** the MX refuses the account's addresses as unknown (`550 5.1.1`); IMAP, POP3, JMAP mail
  and submission refuse its logins; grants on its store have no effect.
- **Calendars without the service:** CalDAV and CardDAV refuse the account (403, `service-off`), its JMAP session has no
  calendars, contacts or tasks, others cannot share theirs with it nor reach its own, and invitations stay email.

## 5. Registration

- A tenant allows registration or not (`tenant.registration_set`: `allowed`, `domains` – the verified domains new
  native accounts may take an address on). An instance names the tenant where people without a native address
  register (`instance.registration_tenant_set`).
- **With a provider:** a login with a provider the tenant offers for registration creates an external account with the
  provider's verified address as contact address – unless it is taken; then linking is proposed (section 3). From a
  tenant's own provider, an address outside the tenant's verified domains stays unverified (KPR 0023, 2).
- **With an address and a password:** kernoid sends a code to the address. Nothing is written as an event until the
  code is entered; the pending registration is a row in `registrations`, removed after a day. Codes go out through the
  queue from the installation's `mail.notification_from`; without it, registration works only with providers.
- **A native address:** in the same step the person picks an address on one of the tenant's registration domains; the
  account is native; `mail` and the other services follow the tenant's rules.
- **Duplicates:** an address, username or verified contact address that is taken is refused before anything is sent;
  a verified contact address that is taken leads to the login of that account instead.
- Attempts are limited per client address like logins (section 11).

## 6. Logins and services elsewhere

- The login name of section 11 is any login of section 2; an account's primary address is its native address, if any.
- External identity providers (KPR 0023, 2) may serve logins without domains, with registration and the linking proposal
  of section 3.
- SCIM's `userName` (KPR 0023, 3) is a native address, or a username if the tenant allows usernames.
- A mail store (KPR 0002) exists for accounts with `mail`, `calendars` or both; it has mailboxes once the account has
  `mail`.

## 7. Removing accounts

Administration and SCIM deactivate accounts. Removing a person's data is a request for erasure (KPR 0020, 4.3): it
erases what the account's events, logins and credentials hold and what every service keeps for it – mail, calendars,
tasks, contacts, files and spaces (KPR 0020, 3.1) – and keeps the id.

*8 (the directory over LDAP) and 9 (service accounts) are now KPR 0023, 4 and 5.*

## 10. Login, sessions and the web app

- The login runs on a **session API**: an OIDC or SAML request is parked as an **auth request**; a login UI creates a
  session and adds checks to it (account, password, passkey, TOTP, recovery code, external provider); then it
  finishes the auth request with the session, and the browser goes to the callback. Any login UI may do this; kernoid
  ships its own (section 13).
- **Sessions always expire:** each has a lifetime – the one the login asks for, 8 hours by default, at most 30 days.

## 11. Sessions

- A session is created **only after a successful check** (`POST /v1/sessions` with a login name – section 2 – and
  password; GraphQL `createSession`), so requests without valid credentials never write events. The events
  `session.created` and `session.terminated` are owned by the account's tenant.
- The **token** `ks1.<session id>.<secret>` (256-bit secret) is shown once and sent as `Authorization: Bearer`. Only
  its SHA-256 is stored, in `sessions`, never in an event; the prefix lets secret scanners recognise leaked tokens.
- **Lifetime** 8 hours unless asked otherwise, at most 30 days. A session stops working when its account or tenant is
  deactivated. Ended and expired sessions are removed by the worker a day later.
- **Failed attempts** are counted in a table: per login name as typed (5 per 15 minutes) – whether it exists or not –
  and per client address (50 per 15 minutes; an IPv6 client is its /64 network, KPR 0021). Above a limit, attempts are
  refused with `429` and `Retry-After` before the password is checked; a success clears the count of the name.
  - An attempt is **booked before it is checked**, in one statement, and settled after: however many come at once, no
    more are checked than the limit leaves. One that finds only others under way in its place waits for them, up to ten
    seconds – the connections a mail program opens at once with the right password all get in. A booking whose process
    ended is forgotten after 30 seconds.
  - Mail programs, DAV clients, codes of a second factor and of a registration, links to set a password and user codes
    of the device flow are counted the same way.
- **Without an attempt to fail**, requests are counted themselves within the same window: passkey logins begun per client
  address (300), registrations per client address, and codes sent to one contact address (5) or asked for by one account to confirm its own (5). A registration does not
  end another one that is under way for the same address.
- **Ended with what they rest on:** a new password (except the session that set it), resetting the second factors,
  deactivating or removing the account end its sessions in the same transaction. A login under way with the old
  password gets no session.
- Every failure that could tell whether an account exists is `401` with the same text; `403` only after the right
  password (deactivated); an invalid or expired token is `401` with `WWW-Authenticate: Bearer`.
- **Known devices:** a successful password login answers with a device token (`kdt1.…`, stored as SHA-256 in
  `known_devices`, bound to the login name as typed, valid a year from its last use). Sent with the next login, it
  makes failures count against the device instead of the name, and the device is throttled after five failures. A
  token of another name, an unknown or an expired one counts as none. Passkey logins are not limited per name.

## 12. Second factors

- **Further checks of a session:** TOTP (`POST /v1/sessions/current/totp`) and a passkey
  (`/v1/sessions/current/passkey/start|finish`) add `totp` or `passkey` to the session's checks (`session.checked`). The
  ID token's `amr` follows RFC 8176: `pwd`, `otp`, `pop`, and `mfa` with more than one factor – a passkey with user
  verification counts as two. A login at an identity provider is a factor `amr` has no name for: it adds `mfa` if the
  provider says that it asked for a second one (KPR 0023) or kernoid asked for its own, else `amr` is empty.
- **Who has a second factor is asked for it.** An account with TOTP or a passkey logs in with it everywhere, whether or
  not anybody requires it: a session that passed one check alone, and not at an identity provider, reaches neither the
  account's data, nor its administration, nor an application (`401` with `urn:kernoid:problem:mfa-required`), nor what
  the account does with itself – its names, logins, consents, app passwords and sessions. It can say who it is, pass a
  second check, and log out. A passkey alone passes; app passwords stand for a login with the factor, which made them.
- **A login at an identity provider is not asked for the account's own factor besides:** the provider asks for what it
  holds necessary. Where the tenant, the application or a tenant administered requires a second factor, the login counts
  only with the provider's word that it asked for one, or with a factor given here. A login with a digital credential is
  one check of kernoid's own (KPR 0022) and asked like a password.
- One rule decides this for every entrance from the checks the session passed, the account and what is required
  (`MfaStatus::asks`); the login UI is told its answer (`needed` of `GET /v1/account/factors`).
- **Logging in with a passkey alone** (`/v1/sessions/passkey/start|finish`): a discoverable passkey, no name, no
  password; the answer tells nothing about which accounts exist. Failed attempts count against the client address.
- **Changing how an account logs in** needs a session from the last 15 minutes – otherwise `401` with
  `urn:kernoid:problem:login-required` – and, once the account has TOTP or a passkey, one that passed that second
  factor, also after a login at an identity provider, whatever that asked for (`MfaStatus::asks_own`; the login UI reads
  it from `can_add`) – otherwise `401` with `urn:kernoid:problem:mfa-required`, whatever the tenant requires. This holds
  for setting up and removing TOTP and passkeys (`/v1/account/totp`, `/v1/account/passkeys`), making recovery codes,
  linking and unlinking providers and digital credentials, adding an app password and changing the password; and for
  administrators who change their own account through the administration. Whoever knows the password alone would
  otherwise make a factor of their own and pass as the person. Removing an app password or ending a session only takes
  access away: it needs no recent login.
- **Setting up a factor passes it:** the first correct TOTP code, and a passkey that was registered – with user
  verification –, count as a check of the session they were set up in. Sessions from before have to pass it.
- **The first factor** is set up with the password alone, also where the tenant requires one; recovery codes by
  themselves are no factor an account has. Someone who lost every factor and code cannot get back in alone: an
  administrator (`DELETE /v1/accounts/{id}/second-factors`) or an operator (`kernoid account reset-second-factors`)
  resets them, and the password sets up the first again.
- **TOTP** (RFC 6238): HMAC-SHA1, six digits, 30-second steps, one step of tolerance; every code works once (the last
  accepted step is kept); failed codes are limited like passwords. The secret (160 bits) is sealed with the main key;
  `account.totp_enabled` carries none of it. Setup answers with a QR code (byte mode, error correction M) as an SVG
  `data:` URL.
- **Passkeys** (W3C WebAuthn Level 3): kernoid verifies client data, authenticator data and COSE keys (ES256, EdDSA
  with Ed25519, RS256 – RFC 9052/9053), CBOR with definite lengths only (RFC 8949). User verification is required.
  Registration asks for no attestation (`none`): any authenticator with user verification is accepted, no attestation
  statement is verified. Challenges are kept on the server for five minutes and used once; signature counters are kept,
  so a cloned key is refused.
- **Relying party:** the instance. Its **RP ID** is `passkey_rp_id` (`instance.passkey_rp_id_set`), which starts as
  the instance's first domain and does not follow the primary domain; it may be set to a domain of the instance or a
  parent domain of one, and a domain the RP ID needs cannot be removed. Its origins are every domain of the instance
  and its own login UI; kernoid answers `/.well-known/webauthn` with them (related origins).
- **Requiring a second factor** per tenant (`tenant.mfa_requirement_set`) or per application
  (`application.mfa_requirement_set`). A session passes with two different checks, or a passkey. Finishing an auth
  request is refused with `urn:kernoid:problem:mfa-required` – the login UI asks for a factor or has one set up – and so
  is refreshing, so a requirement switched on later – or a factor set up later – reaches existing logins of one check.
  Where the tenant requires a factor of an account that has none, managing one's own account stays possible with a
  password session.
- **Sessions and data:** a session reaches the account's data – JMAP, CalDAV, CardDAV, WebDAV, the routes of modules,
  one's own mail settings, pictures and shares – only with the second factor the account has, or its tenant requires
  (after the grace period); otherwise `401` with `urn:kernoid:problem:mfa-required`. So does adding an app password.
  Logins with a password over HTTP Basic and the mail protocols need an app password when the account needs a second
  factor (KPR 0002).
- **Recovery codes:** ten at a time (`xxxx-xxxx-xxxx-xxxx` from 31 unambiguous characters, about 79 bits), shown once,
  stored only as SHA-256 bound to the account; each works once as a further check (`recovery`, `amr` `otp`). New ones
  replace all earlier ones; guesses are limited. `GET /v1/account/factors` tells the login UI
  which factors an account has and how many codes are left.
- **Grace period** (`tenant.mfa_grace_set`, 0 to 365 days): an account without a second factor may log in without one
  until that many days after the requirement or the account began (`tenants.mfa_required_since`, `accounts.created_at`).
  `GET /v1/account/factors` says until when (`setup_due`). An account that has a factor uses it, in the grace period,
  too; an application's own requirement and a tenant administered by someone of another tenant know no grace period.

## 13. Login UI, account area and SDK

- **The login UI** is built into kernoid and served at `/login`. It answers auth requests (`/login?authRequest=…`):
  log in with a login name and password or a passkey, ask for a second factor or have one set up when it is required,
  honour `prompt` and `max_age`, offer another account, decline. `/login/account` is the account page: name, password,
  TOTP, passkeys, recovery codes, sessions; it asks for a second factor, or has one set up, when the tenant requires
  one.
- **The web app's account area** (`/app`, `#/account`), with the session cookie: name and picture, the language of
  kernoid's emails (section 1), password, TOTP, passkeys, recovery codes, linked providers (section 3), app passwords,
  consents, sessions, and the account's mail settings (KPR 0002). It changes nothing beyond the account itself.
- **Session cookie:** a login with `"cookie": true` sets `__Host-kernoid-session` (`kernoid-session` without HTTPS) –
  `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, as long as the session – and leaves the token out of the answer;
  logout removes it. Without it, a login answers with the token, for clients that send it as a bearer token. A request
  uses the bearer token if it has one, else the cookie. Over HTTPS only the prefixed name counts: another host of the
  domain, or an answer without HTTPS, could set the other one and slip somebody a session that is not theirs.
- **Cross-site request forgery:** a request that authenticates with the cookie and changes something (any method but
  `GET`, `HEAD`, `OPTIONS`; GraphQL counts as a change) MUST carry the header `kernoid-csrf` and an `Origin` of the
  instance – one of its domains (over HTTPS if the installation uses it) or its own login UI; otherwise `403` with
  `urn:kernoid:problem:csrf`. kernoid answers CORS preflights only for the instance's own login UI.
- **The TypeScript SDK** (`@kernoid/sdk`) has no runtime dependencies. `OidcClient` logs a web app in as a public
  client: authorization code with PKCE, the ID token verified against the instance's JWKS (signature, issuer,
  audience, expiry, nonce), refresh, userinfo, revocation, logout. `BrowserLogin` keeps such a login: since a refresh
  token works once and its second use ends the login, it renews under a lock shared by the origin's tabs. `JmapClient`
  reaches the account's data with it, from any origin. `LoginClient` wraps the session API for login UIs
  and account pages, with the WebAuthn translation for passkeys. The login UI, the web app and the SDK talk to the
  server only through the protocol; any OpenID Connect library can log in with kernoid.
- **The Flutter SDK** (`kernoid_sdk`) has the same parts for apps on phones, desktops and the web. `AppLogin` logs in as a
  public client in the system's browser and comes back to a scheme of the app's own or a loopback address (RFC 8252);
  the login is kept in the system's key store, and only one renewal runs at a time.
- **Consent screen:** on `consent-required` the UI shows what the application asks for and finishes with the consent;
  the account page lists the applications allowed and withdraws consents.
- **Languages:** English and German; the browser's first language of the two, overridden by `?lang=`.
- **Passkeys in autofill** (WebAuthn conditional mediation): the login field has `autocomplete="username webauthn"`;
  where supported, the page asks for a passkey with `mediation: "conditional"` and aborts that request before any
  other.

## 14. Recovery and other logins

- **Resetting a forgotten password** by oneself, through a verified contact address. Off until the tenant
  switches it on (`password_reset` in `tenant.login_policy_set`): from then on whoever reads that mailbox can set the
  password. Otherwise an administrator sets a new one.
  - `POST /v1/password-links` with a login name answers `202` whatever the name, before anything is looked up. An
    active person's account with a password and a verified contact address then receives a link; the token (`kpl1.` and
    256 random bits) is in the link's fragment, is kept as its SHA-256, and is good once and for 30 minutes. At most 10
    requests per client address and 3 links per account within the window of failed logins (section 11).
  - `POST /v1/password-links/redeem` sets the password, ends every session of the account and logs nobody in: a second
    factor is asked for at the next login as before. Any change of the password or the contact address and deactivating
    the account end its links. Asking again ends the link asked for before, never one an administrator or the operator
    issued (KPR 0001, 3.1).
  - An administrator has a link sent to the same address (`POST /v1/accounts/{id}/password-link`), whatever the
    tenant's rule; it is good for 24 hours and the administrator does not see it. This needs what setting the password
    needs: every permission the account holds (KPR 0001, 7.4).
  - The account is told, always at the contact address, as with every security notice (KPR 0019, 2).
- **Recovery** of an instance whose administrators have all lost access is the operator's CLI: it talks to the
  database directly, its changes are events naming `operator`, and kernoid refuses changes that would leave nobody
  active in charge. Whoever can run it holds the installation anyway (database and main key).
- SAML responses and OpenID Connect logins of other providers end in a session of the session API (KPR 0023, 2). LDAP
  binds do not: they log in as mail programs do (KPR 0023, 4).

## Security considerations

- Linking requires logging in to both sides; a provider's verified address alone never links accounts outside a
  tenant's own domains (`auto_link`).
- Every change of how an account logs in needs a recent login, so that a taken-over session cannot add a lasting way in,
  and the second factor of an account that has one, so that a stolen password cannot replace it (section 12).
- Registration writes no events before the code is confirmed; attempts are throttled.
- Login failures are indistinguishable and equally slow; throttling counts per name, per client address and per
  device; anonymous requests write no events.
- Session cookies are `__Host-`, `HttpOnly`, `SameSite=Lax`, and changes through them need a custom header and the
  instance's `Origin`.

## References

- RFC 6238 – TOTP
- RFC 8176 – Authentication Method Reference Values
- RFC 8949 – CBOR; RFC 9052, RFC 9053 – COSE
- OpenID Connect Core 1.0, Discovery 1.0, RP-Initiated Logout 1.0, Front-Channel Logout 1.0, Back-Channel Logout 1.0
- OASIS SAML 2.0 Core, Bindings, Metadata
- W3C XML Signature Syntax and Processing 1.1; Exclusive XML Canonicalization 1.0; XML Encryption 1.1
- W3C Web Authentication Level 3
- KPR 0001, KPR 0002, KPR 0005, KPR 0020, KPR 0023
