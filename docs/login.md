---
title: Login and OpenID Connect
nav_order: 5
permalink: /login/
---

# Login and OpenID Connect

## The login UI

kernoid brings its own login UI, served at `https://<instance domain>/login`:

- **Coming back:** `/login/account?next=<path>` returns to a path of the same origin once logged in – the web app
  (`/app/`) sends people there.
- **Logging in to an application:** an OpenID Connect auth request sends the browser to `/login?authRequest=<id>`.
  Someone already logged in at the instance continues without logging in again (single sign-on). Otherwise the page asks
  for the address or username – and sends addresses of domains routed to an [identity provider]({{ '/federation/' | relative_url }}) there – then for the password; or it offers "Continue with …" for the providers open to everyone; or
  it logs in with a passkey alone; then for a second factor if the account has one – or has one set up, a passkey or an
  authenticator app with recovery codes, if one is required and the account has none yet. It honours `prompt=none`,
  `login`, `consent`, `select_account` and `max_age`, and the person can choose another account or cancel. An
  application that needs consent shows what it asks for, once (see [Consent](#consent-and-offline-access)).
- **The account page** is a section of the [web app]({{ '/app/' | relative_url }}) (`/app/#/account`): display name,
  appearance (light, dark or as the system), password, authenticator app, passkeys, recovery codes, app passwords for
  mail programs and file managers with their settings, applications allowed (consents, to withdraw), sessions on
  other devices, and the services to log in with (linking and unlinking providers, after a recent login, with a second factor if the account has one; the last way
  to log in stays). `/login/account` logs in if needed and leads there.
- **Registering** at `/login/register`, where the instance allows it (see [Accounts and logins](#accounts-and-logins)).
- **Linking:** a login at a provider that finds an account with the same verified address proposes linking it – the
  person logs in to that account – or, where registration is open, creating a separate account.
- **A login UI of one's own:** an instance can send logins elsewhere – `PUT /v1/instance/login-ui` with an HTTPS URL
  (needs `instance.manage`). Authorization requests then go to `<that URL>?authRequest=<id>`, logins at an identity
  provider come back to `<that URL>/idp`, and that origin – no other – may call the `/v1` API from the browser (CORS,
  without cookies). Build it on the [SDK]({{ '/sdk/' | relative_url }}). A login at a provider belongs to the browser
  that opened the address `POST /v1/idp-logins` answers with; on one of the instance's own domains the page must send
  its cookies with the calls that follow (`/v1/idp-logins/…`, `fetch` with `credentials: "include"`), too. A login UI on another site gets none: it takes the
  `login` or `link` of the fragment only in a browser it sent to a provider itself – keep a mark in its
  `sessionStorage` –, or somebody could be logged in to an account that is not theirs.
  Coming back with `#link=…`, the page asks for the proposal: with `own: true` the link was started on the account's own
  page and is confirmed with the session that is there (`POST /v1/idp-logins/link`), without it the person logs in to the
  account first. Either way the answer may be `mfa-required`: ask for the second factor, then confirm again.

It is a small PWA in TypeScript (`web/login`, AGPL) on the [SDK]({{ '/sdk/' | relative_url }}). Its pages carry a
strict Content-Security-Policy and may not be framed. It speaks English and German – the browser's first language of
the two, or `?lang=de` / `?lang=en`. The address field offers the person's passkeys in the browser's autofill where
the browser can (conditional mediation); setting up an authenticator app shows a QR code.

## Accounts and logins

An account is its id – never an address ([KPR 0003](https://github.com/kernoid/kernoid/blob/main/kpr/0003-accounts-logins-services.md)).
What it uses are **services**: `mail` (a mailbox), `calendars` (calendars, tasks and contacts) and `files`. An account with an address on a verified domain of its
tenant is *native* and can have mail; an account without one has logins and, if granted, calendars and files, e.g.
someone who signs in with their Google account.

- **Logins:** the address (primary or alias), a **username** where the tenant uses them, the **verified contact
  address** (any domain; on by default), and links to identity providers. kernoid tries them in that order. Usernames
  and verified contact addresses are unique in the instance.
- <a id="contact-address"></a>**Confirming the contact address:** as long as it is not verified, kernoid neither lets it
  log in nor writes to it. The account page sends a code to it (`POST /v1/account/contact/code`, good for an hour) and
  takes it back (`POST /v1/account/contact/confirm`); `GET /v1/account/contact` says how things stand. Only a login
  session may, and kernoid must be able to send mail. Administrators set another address, and may mark it verified
  themselves.
- **Services** are on, requested or off. A tenant decides who gets them when an account is created – `none`,
  `native` or `all` – and whether that waits for an administrator (`PUT /v1/tenant/service-policies/{service}`).
  By default native accounts get mail and with it calendars at once, and nobody gets files
  ([who has what]({{ '/administration/' | relative_url }}#who-has-mail-calendars-and-files)). Administrators grant and revoke services by hand
  (`PUT`/`DELETE /v1/accounts/{id}/services/{service}`). Without `mail`, an account receives no mail and mail programs
  cannot log in.
- **Registering** (`PUT /v1/tenant/registration`): a tenant opens registration and names the domains on which new
  accounts may take an address. People without an address of their own register with the instance's registration
  tenant (`PUT /v1/instance/registration-tenant`). They enter a name, an email address and a password – and, where
  offered, their own address and a username; kernoid sends a code to the email address from `mail.notification_from`,
  and only the code creates the account. Taken addresses and usernames are refused before anything is sent.
- **Providers for everyone:** a provider with `register` is offered on the login page to everyone; a person it does not
  know gets an external account in its tenant (or the registration tenant) – where registration is open.
- **Separate accounts** of one person stay apart unless linked: a native account with a mailbox, and one that logs in
  with Microsoft only, are two accounts.

## Sessions

A login creates a session (`POST /v1/sessions` with address and password, or `/v1/sessions/passkey/start|finish` with
a passkey alone). Its token `ks1.…` is sent as `Authorization: Bearer <token>` and shown only once; kernoid keeps a
hash of it.

**In a browser – and in kernoid's login UI – the session lives in an HttpOnly cookie:** a login with `"cookie": true`
sets `__Host-kernoid-session` (`HttpOnly`, `Secure`, `SameSite=Lax`, for as long as the session) and answers without
the token, so no script can read it. Requests then carry the cookie; one that changes something must also carry the
header `kernoid-csrf` and come from the instance's own origin (or its own login UI) – otherwise kernoid refuses it as
a possible cross-site request forgery (`403`, `urn:kernoid:problem:csrf`). Logging out removes the cookie. A login UI
on another site uses bearer tokens instead.

- A session lasts 8 hours unless the login asks for another `lifetime_seconds`, at most 30 days – and no longer than the
  one at a SAML provider that says when it ends. It ends at logout
  (`DELETE /v1/sessions/current`), when its account or tenant is deactivated, when an administrator ends it, or when
  the account's password is set anew.
- Failed logins are limited: 5 per login name and 50 per client address within 15 minutes; then `429` with
  `Retry-After`. Wrong address and wrong password give the same answer.
- **Known devices:** so that nobody can lock an account out by failing on purpose, a password login answers with a
  `device_token`. Sent with the next login of that address from that device, failures count against the device
  instead of the address – the person still gets in from their own device while the address is throttled. The login
  UI keeps these tokens per address; a token lasts a year from its last use.
- Everyone can list and end their own sessions (`GET /v1/sessions`, `DELETE /v1/sessions/<id>`) and change their own
  password (`PUT /v1/account/password`, with the current one and a session from the last 15 minutes) – which ends
  every other session of the account.

### A forgotten password

Where a tenant allows it, people set a new password themselves: “Forgot your password?” on the login page sends a link to
the account's **verified contact address**; it is good once and for 30 minutes. The new password ends every session, a
second factor is asked for as before, and the account is told. The page says the same whether or not an account exists.

It is off by default, because whoever reads that mailbox can then set the password: `PUT /v1/tenant/login-policy` with
`password_reset`, GraphQL `setLoginPolicy(passwordReset: true)`, `kernoid tenant login-policy … --password-reset true`,
or Administration → Settings. It needs `mail.notification_from`. A login UI of one's own uses `GET /v1/password-links`
(is it offered?), `POST /v1/password-links` with `login`, and `POST /v1/password-links/redeem` with the `token` of the
link's fragment (`/login/password#kpl1.…`) and the `password`; the SDK has them as `passwordLinkOffered`,
`requestPasswordLink` and `redeemPasswordLink`.

An administrator has such a link sent to the same address with `POST /v1/accounts/<id>/password-link` (GraphQL
`sendPasswordLink`), whatever the tenant's rule: it needs `accounts.manage` and every permission the account holds, and
is good for 24 hours. The operator prints one with `kernoid account password-link`.

## Second factors

**An account that has a second factor is asked for it at every login**, whether or not its tenant requires one: a
session with the password alone reaches neither the account's data nor its settings nor an application – kernoid answers
`401` with the problem type `urn:kernoid:problem:mfa-required` until the session has a second check. A passkey alone is
enough, and mail programs use app passwords. Logins from before the factor was set up are asked for it, too;
applications logged in with the password alone have to log in again when they renew their tokens – within the hour. A
program that keeps a session of its own ends it by its own rules.

**A login at an identity provider** is not asked for the account's own factor besides: the provider asks for what it
holds necessary ([Identity providers]({{ '/federation/' | relative_url }})). Where the tenant or the application
requires a second factor, such a login counts only if the provider says that it asked for one, or if the account's own
is given here.

**What lets somebody in** – the password, second factors, recovery codes, app passwords and linked providers – changes
only in a login that gave the account's own second factor, if it has one: after a login at a provider, too, whatever the
provider asked for. The same goes for having the account erased. The account page asks for it when it is needed. Removing an app password and ending a login only
take access away and do not need it after a provider's login.

`GET /v1/account/factors` tells a login UI what to do with a session: `needed` – ask for a second factor, or have one
set up, before going on –, and `can_add` – a second factor would add something, as for the changes above.

A session passes **checks**: `password`, then `totp`, `passkey` or `recovery`. A session counts as multi-factor with
two different checks, or with a passkey (possession plus PIN or biometrics).

| Factor | Set up | Check |
|---|---|---|
| TOTP (RFC 6238, six digits, 30 s) | `POST /v1/account/totp`, then `/v1/account/totp/confirm` | `POST /v1/sessions/current/totp` |
| Passkey (WebAuthn, verified by kernoid) | `POST /v1/account/passkeys/start`, `/finish` | `POST /v1/sessions/current/passkey/start`, `/finish` |
| Recovery codes (ten, each once) | `POST /v1/account/recovery-codes` | `POST /v1/sessions/current/recovery` |

Setting up or removing a factor needs a session from the last 15 minutes – otherwise `401` with the problem type
`urn:kernoid:problem:login-required`. Administrators with `accounts.manage` reset the factors of someone who lost
their devices. A factor that was just set up counts for the session it was set up in.

**Passkeys** belong to the instance's RP ID – its first domain unless an administrator with `instance.manage` sets
another (`PUT /v1/instance/passkey-rp-id`: a domain of the instance or a parent domain of one). Changing the primary
domain leaves it alone; changing the RP ID makes earlier passkeys stop working. Passkeys work on every domain of the
instance and on its own login UI; kernoid lists these origins at `/.well-known/webauthn` for browsers that support
related origins. Any authenticator with user verification is accepted (no attestation).

**Requiring a second factor:** a tenant (`PUT /v1/tenant/policy`) or an application (`PUT /v1/applications/<id>/policy`)
can require one of accounts that have none. Finishing a login to an application then answers `401` with the problem type
`urn:kernoid:problem:mfa-required` until the session has a second check; refreshing tokens stops too. If the tenant
requires a second factor, its administration does as well.

**Grace period:** with `mfa_grace_days` in the tenant policy (0 to 365), an account without a second factor may still
log in without one for that many days after the requirement – or the account – began. `GET /v1/account/factors`
answers until when (`setup_due`); the login UI offers to set one up, and the person may do it later. Once the
account has a factor, it is asked for it, in that time, too. An application's own requirement allows no grace period.

## OpenID Connect

Every instance is an OpenID Connect provider. Its issuer is `https://<primary domain of the instance>`; the
discovery document is at `/.well-known/openid-configuration`.

| Endpoint | Path |
|---|---|
| Authorization | `/oauth/v2/authorize` |
| Token | `/oauth/v2/token` |
| Userinfo | `/oidc/v1/userinfo` |
| End session (RP-initiated logout) | `/oidc/v1/end_session` |
| Revocation (RFC 7009) | `/oauth/v2/revoke` |
| Introspection (RFC 7662) | `/oauth/v2/introspect` |
| Keys (JWKS) | `/oauth/v2/keys` |
| Device authorization (RFC 8628) | `/oauth/v2/device_authorization` |

- **Flow:** authorization code with PKCE (`S256`, required for every client). Redirect URIs match exactly.
- **Clients** are confidential (with a secret: `client_secret_basic` or `client_secret_post`) or public (`none`).
- **The login UI:** an authorization request sends the browser to `https://<primary domain>/login?authRequest=<id>`.
  The UI reads the request (`GET /v1/auth-requests/<id>`), logs the person in and finishes it with the session
  (`POST /v1/auth-requests/<id>`), or declines it (`POST /v1/auth-requests/<id>/decline`). `prompt` (`none`,
  `login`, `consent`, `select_account`) and `max_age` are honoured.
- **Devices** without a browser of their own (RFC 8628) – kernoid's terminal app – ask
  `/oauth/v2/device_authorization` for a device code and a user code of eight consonants (`BCDF-GHJK`, valid 15
  minutes), and show the person where to enter it: `https://<primary domain>/login/device` (`verification_uri`, or
  `verification_uri_complete` with the code filled in). There the person logs in, enters the code
  (`POST /v1/device-requests`, which needs the session and counts wrong codes per account – ten in the window, then
  the account waits) and answers the device's login like any auth request – always with consent, as someone may have
  been handed a code that is not theirs. The device polls the token endpoint with the grant type
  `urn:ietf:params:oauth:grant-type:device_code` every five seconds (`authorization_pending`, `slow_down`,
  `access_denied`, `expired_token`); the device code works once.
- **From the browser:** discovery, keys, token, revocation and userinfo answer requests from any origin (CORS,
  without cookies), so a web app can use them directly – see the [SDK]({{ '/sdk/' | relative_url }}).
- **Tokens:** codes live 60 seconds and work once (a second use revokes what was issued for it). Access tokens and ID
  tokens (RS256) live an hour. Refresh tokens (`krt1.…`) live as long as the session – with `offline_access`, 30 days
  from their last use – and are rotated at every use; a refresh token used twice revokes the whole login.
- **Access tokens** are opaque (`kat1.…`) unless the application asks for JWTs (`access_token_format: jwt`): then they
  follow RFC 9068 – type `at+jwt`, audience the application, with `scope`, `client_id`, `jti` and the project roles –
  so a resource server checks them itself against the JWKS. kernoid knows both kinds: userinfo, revocation and
  introspection work alike.
- **Introspection** (`POST /oauth/v2/introspect`, RFC 7662) is for resource servers: a confidential application –
  one without redirect URIs is fine, an API – learns whether an access or refresh token of its own project is active,
  for whom, with which scopes and roles. Tokens of other projects are reported inactive, like unknown ones.
- **Signing keys** are per instance and rotate in three states: *initial* (published, not signing), *active*
  (signing) and *inactive* (published, no longer signing). The worker rotates them on its own (see
  [Operations]({{ '/operations/' | relative_url }})).

### Service accounts

A service account ([KPR 0023](https://github.com/kernoid/kernoid/blob/main/kpr/0023-federation-and-provisioning.md), 5)
is an account of a tenant for software acting on its own – a program sending notices, a runner of a program's jobs.
It has no address, password or mail and never logs in at the login UI or over the mail protocols. What it may do is
roles of the tenant or the instance ([Programs that administer]({{ '/administration/' | relative_url
}}#programs-that-administer)) and project roles, given to it as to any account (`PUT /v1/projects/<id>/authorizations/<role>/account/<id>`, see
[Administration]({{ '/administration/' | relative_url }}#projects)).

A tenant administrator makes it and its secrets (`accounts.manage`; listing needs `directory.read`). A secret
(`kss1.…`) is shown once, kept only as its hash, and may carry an expiry; an account holds at most five at a time, so
that one can be replaced without a gap. While the account holds an instance role, directly or through a group, every
secret must end within a year; granting the role is refused otherwise. Removing a secret ends the tokens to administer
issued with it at once; a project's tokens stay valid until they expire.

| | REST | GraphQL | CLI |
|---|---|---|---|
| create | `POST /v1/service-accounts` | `addServiceAccount` | `kernoid account add-service <TENANT> --name <NAME>` |
| list, one | `GET /v1/service-accounts`, `…/<id>` | `serviceAccounts`, `serviceAccount` | `kernoid account service-accounts <TENANT>` |
| add a secret | `POST /v1/service-accounts/<id>/secrets` | `addServiceSecret` | `kernoid account service-secret add <ACCOUNT> [--expires <TIME>] [--stdin]` |
| list secrets | `GET /v1/service-accounts/<id>/secrets` | `serviceSecrets` | `kernoid account service-secret list <ACCOUNT>` |
| remove a secret | `DELETE /v1/service-accounts/<id>/secrets/<secret>` | `removeServiceSecret` | `kernoid account service-secret remove <ACCOUNT> <ID>` |

The account takes tokens with the **client credentials grant** at `/oauth/v2/token`: `grant_type=client_credentials`,
the account's id and a secret as client (`client_secret_basic` or `client_secret_post`) and
`scope=urn:kernoid:project:id:<project>` – one project of its tenant or granted to it:

```sh
curl -u "$SERVICE_ACCOUNT:$SECRET" https://login.example.org/oauth/v2/token \
  -d grant_type=client_credentials -d "scope=urn:kernoid:project:id:$PROJECT"
```

The answer is an access token alone – a JWT (`at+jwt`, an hour) with `sub` and `client_id` the account, the project
and its applications as audience, `urn:kernoid:project` and the project roles; no ID token, no refresh token. A
program checks it with `verify_service_token` of `kernoid-auth`, or asks at the introspection endpoint – as a confidential
application of the same project –, which answers with the roles as they are now. A deactivated service account gets no
tokens, and those it has count as inactive. kernoid itself takes such tokens for
[notifications]({{ '/notifications/' | relative_url }}#for-programs) (project role `notify`), and runners of a
program's jobs log in with them ([Runners]({{ '/runners/' | relative_url }})).

### Application options

`PUT /v1/applications/<id>/options` (GraphQL `setApplicationOptions`, needs `applications.manage`):

| Option | Meaning |
|---|---|
| `access_token_format` | `opaque` (default) or `jwt` (RFC 9068) |
| `offline_access` | the application may ask for the scope `offline_access`; otherwise the scope is ignored |
| `consent_required` | the person agrees before the first login, whatever the application asks for – for applications of others |
| `backchannel_logout_uri` | receives a logout token when a session it logged in to ends; HTTPS to a public address |
| `frontchannel_logout_uri` | loaded in a frame when the person logs out through kernoid's end-session endpoint |

### Consent and offline access

An application asks for **consent** if it requires it, if it asks for `offline_access` or for a scope that reaches the
person's data – `mail`, `urn:kernoid:data`, `urn:kernoid:data:tasks` –, or with `prompt=consent`. For those scopes no
setting of the application turns it off; only kernoid's own apps are exempt. With `prompt=none` the application gets
`consent_required`, and tokens are renewed only as long as the consent is there (`invalid_grant` otherwise).
Finishing the login then answers `403` with the problem type `urn:kernoid:problem:consent-required`; the login UI
shows what the application asks for and finishes again with `{"consent": true}`. The consent is stored for the
account (an event, `account.consent_granted`) and covers the scopes agreed to – asking for more asks again.

**Offline access** gives refresh tokens that outlive the session: logging out leaves them, they last 30 days from
their last use. They end when the account withdraws its consent (on the account page, `DELETE
/v1/account/consents/<application>`, or an administrator with `DELETE /v1/accounts/<id>/consents/<application>`), when
the application may no longer ask for offline access, or when the account or its tenant is deactivated. Withdrawing a
consent also withdraws every token the application holds for the account. A new password ends the account's sessions, not its
offline grants – withdraw those on the account page, too.

### Logout

- **RP-initiated:** `/oidc/v1/end_session` with `id_token_hint` ends the session, and the browser goes back to a
  registered `post_logout_redirect_uri`. Without one, a browser gets a page that says one is logged out
  (`/login/logged-out`), and a program – a request that does not accept `text/html` – the JSON `{"logged_out": true}`.
  Send the ID token: without it kernoid does not know whose logout is asked for. A browser that is still logged in then –
  or in another session than the token's – is asked on `/login/logout` whether to log out, and goes on to the
  `post_logout_redirect_uri` (with `client_id`) afterwards; a program gets `{"logged_out": false}`.
- **Front-channel** (OpenID Connect Front-Channel Logout 1.0): if applications the session logged in to have a
  `frontchannel_logout_uri`, the end-session endpoint answers with a page that loads each of them in a hidden frame
  (with `iss` and `sid`) and then goes on to the redirect URI.
- **Back-channel** (OpenID Connect Back-Channel Logout 1.0): whenever a session ends – logout, an administrator, a
  deactivated account – the worker posts a logout token (a JWT of type `logout+jwt` with `sub`, `sid` and the
  back-channel logout event) to every application the session logged in to that has a `backchannel_logout_uri`. A
  failed delivery is tried again with growing pauses, eight times in all.

### Scopes and claims

| Scope | Claims |
|---|---|
| `openid` (required) | `sub` (the account id), `iss`, `aud`, `azp`, `exp`, `iat`, `auth_time`, `sid`, `amr`, `nonce` |
| `profile` | `name`, `preferred_username` (the login name) |
| `email` | `email`, `email_verified` – the contact address if the account has one, else its primary address (verified) |
| `offline_access` | none; refresh tokens that outlive the session, for applications allowed to ask, with consent |
| `urn:kernoid:project:roles` | `urn:kernoid:project:roles` – also without the scope if the project asserts roles |
| `mail` | none; with consent, the access token logs a mail program in over IMAP and SMTP (`OAUTHBEARER`, `XOAUTH2`) – for an account with mail |
| `urn:kernoid:data` | none; with consent, the access token reaches the account's data over JMAP, CalDAV, CardDAV and WebDAV (`Authorization: Bearer`) and changes its name, picture, language and mail settings – never its password, factors, passkeys, app passwords or sessions – what kernoid's apps ask for |
| `urn:kernoid:data:tasks` | none; with consent, the access token reaches the account's tasks over JMAP and nothing else |
| `urn:kernoid:tenant:id:<tenant id>` | none; restricts the login to accounts of that tenant |

`amr` follows RFC 8176: `pwd`, `otp` (TOTP or a recovery code), `pop` (passkey), `vc` (a digital credential), and
`mfa` for more than one factor. After a login at an identity provider it says no more than kernoid knows:

| Login | `amr` |
|---|---|
| provider alone | `[]` |
| provider that says it asked for a second factor | `["mfa"]` |
| provider, then kernoid's own second factor | `["otp", "mfa"]` or `["pop", "mfa"]` |

The project roles claim has the shape of ZITADEL's `urn:zitadel:iam:org:project:roles` – role key, then tenant id
and tenant name:

```json
"urn:kernoid:project:roles": {
  "editor": { "0199a3c1-…": "Firma" }
}
```

### kernoid's own apps

Every instance has a client for kernoid's own apps built in: public, of no tenant, usable by every account of the
instance, without anyone registering it. The discovery document (`/.well-known/openid-configuration`) names it as
`kernoid_apps_client_id`. The apps open the login page in the system's browser – a passkey, a password, a second
factor, as the tenant has it – with PKCE, are sent back to `dev.kernoid.kernoid:/oauth` (Apple's systems, Android) or
`http://127.0.0.1:<port>/oauth` (desktops, any port), and ask for `openid profile email offline_access
urn:kernoid:data`. Neither that nor staying logged in asks for consent; ending the session ends the app's login. The terminal app
logs in with the same client as a device (`kernoid-tui --device`, above). Other apps register
an application of their own and may ask for `urn:kernoid:data` as well, with consent.

### Who may log in

An account may log in to applications of its own tenant, to those of projects granted to its tenant, and to the
client of kernoid's own apps, while it and its tenant are active. If the
application's project has `role_check` on, the account needs a role in the project. A second factor is needed if the
account has one and the login was not at an identity provider, or if the tenant or the application requires one.
