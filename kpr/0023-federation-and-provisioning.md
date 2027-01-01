<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0023 – Federation and provisioning

- **Type:** Standards
- **Status:** Implemented

## Abstract

This document defines how kernoid and other software trust each other about people: kernoid as an OpenID Connect
provider and SAML 2.0 identity provider for applications, external OpenID Connect and SAML 2.0 providers people log in
with, provisioning with SCIM 2.0 in both directions, the read-only LDAP directory, and service accounts for software that acts on its own. Accounts and sessions are
KPR 0003; tenants, projects and roles KPR 0001.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

## 1. OpenID Connect

- **Applications** are OpenID Connect clients of one tenant: *confidential* (a secret, shown once, stored as SHA-256)
  or *public* (no secret). Redirect URIs are matched exactly, except that a loopback redirect over `http` – to
  `127.0.0.1` or `[::1]`, written so – matches on any port (RFC 8252, 7.3): host, path and query must be the
  registered ones. Accepted are `https`, `http` only for loopback, and private-use schemes with a dot (RFC 8252). A
  redirect URI MUST NOT contain a userinfo, a fragment, a backslash, white space or control characters.
- **kernoid's own apps** sign in with a **built-in public client per instance**: of no tenant, usable by every account
  of the instance, made with the instance, changed by nobody, and therefore no aggregate. The discovery document names
  it (`kernoid_apps_client_id`); its redirect URIs are `dev.kernoid.kernoid:/oauth` and `http://127.0.0.1/oauth`,
  `http://[::1]/oauth` on any port. It alone needs no consent, for `offline_access` or for a person's data: what
  marks it is that it was made with the instance, not its name or anything else an application can be given.
- The scope **`urn:kernoid:data`** lets the access token reach the account's data – JMAP, CalDAV, CardDAV, WebDAV – in
  place of a session or an app password, with the same rights in each of these protocols. It also changes the
  account's everyday settings – name, picture, language, mail settings (`PATCH /v1/account`, `/v1/account/avatar`,
  `/v1/account/language`, `/v1/account/mail-settings`) – but never the password, second factors, passkeys, app
  passwords, linked services, applications or sessions, which need a session logged in with the password. App
  passwords reach none of the settings. The scope `mail` is the one for IMAP and SMTP, **`urn:kernoid:data:tasks`** the
  one for an account's tasks over JMAP and nothing else (KPR 0004, 13.6); elsewhere such a token gets `403` with
  `insufficient_scope`. Every application but kernoid's own gets these three scopes only with the person's consent.
- **Scopes** have the characters of RFC 6749, 3.3; other text MUST be refused (`invalid_scope`). For kernoid's own apps
  those kernoid does not know are left out. The scope is the client's own text: a login UI MUST NOT put one it has no words
  for among what it says itself, but may show it apart, shortened and in a limited number. The same goes for names: an application's MUST NOT
  contain characters that are invisible or turn the direction of writing.
- **PKCE with S256 is required for every client**; there is no implicit flow and no `plain`.
- **Authorize:** `/oauth/v2/authorize` checks client and redirect URI first – errors about them are shown, never
  redirected to – then parks an auth request (10 minutes) and sends the browser to the login UI
  (`<issuer>/login?authRequest=…`). The UI finishes it with its session (`POST /v1/auth-requests/{id}`, GraphQL
  `finishAuthRequest`) and gets the callback URL with a **one-time code** (60 seconds) and `iss` (RFC 9207).
- **Token:** `/oauth/v2/token` (client authentication by Basic header or form) checks code, client, redirect URI and
  PKCE verifier, and issues an **ID token** (RS256 JWT: `iss`, `sub` = account id, `aud`, `azp`, `exp`, `iat`,
  `auth_time`, `nonce`, `sid`, `amr`) and an **access token** (1 hour, stored as SHA-256). A code presented a second
  time revokes the tokens issued for it. Ending the session ends its access tokens, and deactivating the application
  stops them: they open neither userinfo nor the person's data.
- **Userinfo** (`/oidc/v1/userinfo`): claims follow the scopes (`profile`: `name`, `preferred_username`; `email`:
  `email`, `email_verified`).
- **Device authorization grant** (RFC 8628): `/oauth/v2/device_authorization` parks an auth request of its own kind
  (the hash of the device code, a user code of eight consonants, 15 minutes). The person logs in on the login UI of
  another device and enters the user code (`POST /v1/device-requests`, GraphQL `enterUserCode`: only with a session;
  wrong codes throttled per account), then answers the auth request as any other – log in, second factor – always with
  consent. Finishing records the session instead of a code. The device polls the token endpoint with its device code
  (`authorization_pending`, `slow_down` adding five seconds, `access_denied` once declined, `expired_token`) and gets
  tokens as from a code, once and before the device code expires; a device code that comes back revokes them.
- An application serves accounts of its own tenant and of tenants its project is granted to (KPR 0001, 7.5);
  `urn:kernoid:tenant:id:<id>` restricts a login further.
- The **issuer** is `<public_scheme>://<primary domain>` of the instance, never taken from a request.
- **Endpoints:** `/.well-known/openid-configuration`, `/oauth/v2/authorize`, `/oauth/v2/token`, `/oauth/v2/keys`,
  `/oauth/v2/revoke`, `/oauth/v2/introspect`, `/oauth/v2/device_authorization`, `/oidc/v1/userinfo`,
  `/oidc/v1/end_session`.
- **Signing keys** are one aggregate per instance. An instance without an active key gets one when its key set is
  first fetched or a token is first signed: a published key set always has the key that signs.
- **Refresh tokens** (`krt1.…`) come with every code exchange and live as long as the session they came from. Each
  refresh hands out the next one and uses up the old (rotation); a used refresh token that comes back was copied, and
  every token of that login is revoked (RFC 9700, 4.14.2). A refresh may ask for fewer scopes, not more; that is
  for its access token, and the next refresh token still stands for all that was granted (RFC 6749, 6). Clients revoke
  tokens at `/oauth/v2/revoke` (RFC 7009): a refresh token with its whole login, an access token alone.
- **`prompt` and `max_age`** reach the login UI with the auth request (`GET /v1/auth-requests/{id}`). The server
  enforces: `prompt=login` needs a session newer than the request, `max_age` one at most that old – otherwise finishing
  is refused with the problem type `urn:kernoid:problem:login-required`. The UI ends a request it cannot serve with
  `POST /v1/auth-requests/{id}/decline` and an OpenID Connect error code, which goes back to the application.
- **RP-initiated logout** at `/oidc/v1/end_session` (RP-Initiated Logout 1.0): the session named in `id_token_hint` –
  an ID token of this instance, its signature checked, expired accepted – ends, with its access and refresh tokens.
  The browser goes back only to a `post_logout_redirect_uri` registered for the client. Offline grants survive it.
  A browser whose own session still stands afterwards – there was no hint, or one of another session – MUST NOT be told
  that it is logged out: it is asked at `/login/logout`, and only the person's answer ends that session.
- **Application options** (`application.options_set`): access tokens as JWTs (RFC 9068: `typ` `at+jwt`, audience the
  application, `scope`, `client_id`, `jti`, project roles) instead of opaque – stored by hash either way, so that
  revocation, introspection and userinfo treat both alike; whether the application may ask for `offline_access`;
  whether it requires consent; its front- and back-channel logout URIs. A back-channel URI must pass the outbound check
  (KPR 0024, 9) when it is set and when it is called.
- **Consent** (`account.consent_granted`, `account.consent_revoked`, read model `consents`): needed when the
  application requires it, when it asks for `offline_access`, `mail`, `urn:kernoid:data` or `urn:kernoid:data:tasks`,
  or with `prompt=consent`. For those four scopes kernoid decides, not the application's settings, and only its own
  apps are exempt: no token – from a code, a device code or a refresh token – is issued with them unless the consent
  recorded names them, otherwise the answer is `invalid_grant`; with `prompt=none`, `consent_required`. Finishing answers with the
  problem type `urn:kernoid:problem:consent-required` until the login UI finishes with the person's consent. A consent
  covers the scopes agreed to; a request for more asks again. Withdrawing it – by the account, or an administrator who
  holds every permission the account holds – deletes the application's tokens for the account.
- **Confirmation of logins on a device** (RFC 8252, 8.6): where the redirect URI is a private scheme or leads to the device
  itself – `localhost`, a name below it or a loopback address, with `http` or `https` –, any program on the device may have sent the request in the application's name. Finishing such a
  request MUST NOT rest on the session or on a recorded consent, whichever application it is, kernoid's own apps
  included: it is refused with `urn:kernoid:problem:confirmation-required` until the login UI says that the person confirmed
  this login (`confirmed`). The confirmation belongs to the one auth request and is never recorded. The login UI names the
  application and what it gets access to, and says that nobody can check which program it is and when not to go on, before the person confirms or logs in; with `prompt=none` it ends the request with
  `interaction_required`. The device authorization grant asks for consent every time instead.
- **Offline access:** `offline_access` is dropped from requests of applications that may not ask for it (OpenID
  Connect Core, 11). Refresh tokens of an offline grant carry `offline`, `auth_time` and the checks themselves, outlive
  the session and last 30 days from their last use; their access tokens are not bound to the session. Refreshing still
  checks the account, the tenant, a second factor required or set up since, the project roles, the consent and the
  application's option.
- **Logins of applications** are what the tokens of one auth request make: a family. A person and their administrators see
  each by an id of its own (`auth_requests.login_id`) – the auth request's would finish a login – and end it with all its
  tokens, a code not redeemed yet included. A new password, resetting the second factors and deactivating the account end
  them in the same transaction. Who issues, renews or ends tokens of a login takes the auth request's row lock first, so
  none outlives the end; a device's request that is confirmed but not redeemed is denied before the logins are looked
  for. A service account's token and a wallet's are issued under the lock of the account's events, for the same reason.
  Ending is an event of the account, `account.app_logins_ended`, with the application and the number.
- **Introspection** (RFC 7662, `/oauth/v2/introspect`): a confidential client asks about access and refresh tokens of
  its own project; any other token is reported inactive. A confidential application may have no redirect URIs at all.
- **Logout notifications:** finishing records which applications a session logged in to (`session_applications`).
  Front-channel logout (Front-Channel Logout 1.0): end-session answers with a page of hidden frames for their
  `frontchannel_logout_uri` (with `iss` and `sid`; `frame-src` limited to their origins), then redirects. Back-channel
  logout (Back-Channel Logout 1.0): the worker turns ended sessions into `logout_notifications` and posts a logout
  token (`typ` `logout+jwt`; `iss`, `aud`, `iat`, `exp`, `jti`, `sub`, `sid`, `events`) through the outbound client. A
  notification is leased for a minute while being sent, retried after 30 seconds, doubling up to six hours, eight
  attempts in all, and removed after seven days.
- **Rotation of signing keys** by the worker, hourly: a key active for `oidc.key_rotation_days` gets a successor,
  published (initial) for `oidc.key_publish_hours` before it is activated; an inactive key is removed after
  `oidc.retired_key_days`, never before the ID tokens it signed have expired. Events name `system:key-rotation`.
- **A login UI of the instance's own** (`instance.login_ui_set`, `instances.login_ui_url`): an HTTPS URL without query
  or fragment. Authorize sends the browser there, external providers hand logins back to its `/idp`, and its origin –
  only that – gets CORS answers from the `/v1` API (without credentials: the UI sends the session token as a bearer
  token).
- **Cross-origin calls:** discovery, keys, token, revocation and userinfo answer requests from any origin (CORS,
  without cookies).

## 2. External identity providers

- **Providers** (`identity_provider`, owned by a tenant or the instance): a tenant connects another OpenID provider –
  issuer, client id, scopes, an optional client secret (sealed with the main key, never in an event) – and routes some
  of its verified mail domains there. `auto_create` creates an account at the first login, `auto_link` links an
  existing one; both only for an email address the provider marks verified (`email_verified`) on a verified domain of
  the tenant. Administered with `identity_providers.manage`. A provider with `register` is offered to everyone on the
  login page and creates external accounts where registration is open; an account with the provider's verified address
  is proposed for linking, never linked unasked (KPR 0003). The new account's contact address counts as verified only
  if the provider marks it so and it is on a verified domain of the tenant; any other is kept unverified, until the
  person confirms it with a code sent there (KPR 0003, 1) or an administrator marks it verified. A provider for the whole instance, which the instance's operator trusts,
  vouches for any address.
- **Links** (`account.link_added`, `account.link_removed`): the provider's `sub` logs in as the linked account. One
  external identity is linked to one account; a provider with linked accounts cannot be removed.
- **Flow:** the login UI asks where a name logs in (`GET /v1/login-options` – by domain, saying nothing about whether
  the account exists), starts the login (`POST /v1/idp-logins`: PKCE, `state`, `nonce`, `login_hint`), the provider
  sends the browser to `https://<instance>/idp/callback`, kernoid makes sure that the answer is this provider's (RFC 9207,
  2.4: `iss` MUST be its issuer if it is there, and MUST be there if the provider's metadata say
  `authorization_response_iss_parameter_supported`; also for an error, before anything of it is believed; an answer with
  a parameter twice is refused with `400`), exchanges the code, verifies the ID token against the
  provider's keys (RS256/384/512, PS256, ES256/384; issuer, audience, `azp`, expiry, nonce) and sends the browser to
  `/login/idp` with a one-time code in the fragment, which the UI exchanges for a session
  (`POST /v1/idp-logins/session`). No session token ever appears in a URL.
- **One browser:** a login belongs to the browser that started it. What starting it answers is an address of kernoid's,
  `/idp/start?login=<login id>.<code>`, which leaves a cookie (`__Host-kernoid-login`; HttpOnly, `SameSite=None` for
  SAML's posted answers, ten minutes) and goes on to the provider; it opens for one browser only. The provider's answer
  is taken only with that cookie, and so are the one-time codes that come of it on a page of the instance's domains. A
  login UI on another site gets no cookie: the codes are its to keep to the browser it sent.
- **A link** started on the account page is written once the account's own session confirms it
  (`POST /v1/idp-logins/link`), as with a proposal (KPR 0003, 3) – not by the provider's answer: whoever logged in there
  need not be who started it.
- **Factors:** the session's checks are `idp`, and `idp_mfa` when the provider's `amr` contains `mfa`; a tenant that
  requires a second factor accepts such logins. With `idp` alone, kernoid asks for a second factor only where the tenant
  or the application requires one, not because the account has one (KPR 0003, 12).
- **Outbound requests** to providers follow KPR 0024, 9.
- **Providers for the whole instance** (owner the instance; `instance.manage`): the verified domains of any tenant of
  the instance may be routed to them – one provider per domain – and accounts are found, linked or created in the
  tenant whose domain the address is on. Tenants see them and cannot change them. A linked account must belong to the
  provider's instance (and tenant, for a tenant's provider).
- **Profile sync** (`sync_profile`): at every login of a linked account, its display name becomes the provider's.
  Addresses are not changed by logins.

**SAML 2.0:**

- A provider with SAML settings – SSO URL, signing certificates, optionally the attributes for address and name – gets
  an AuthnRequest (HTTP-Redirect binding, `RelayState` as the state) and posts its Response to
  `https://<instance>/idp/saml/acs` (HTTP-POST binding). kernoid's entity ID is `https://<instance>/idp/saml`, its
  metadata at `/idp/saml/metadata`.
- **Signature profile:** exactly one enveloped `ds:Signature` as a child of the element it signs, with one reference to
  exactly that element's `ID`; the transforms enveloped-signature and Exclusive XML Canonicalization (with a
  PrefixList); digests SHA-256/384/512; signatures RSA-SHA256/384/512 or ECDSA-SHA256/384; no `ds:Object`; only the
  configured certificates, never a key from the message.
- **Parsing:** DTDs, entities other than the predefined ones, processing instructions and duplicate IDs are refused;
  size, depth, namespace declarations, the length of a namespace URI and the length of the canonical form are bounded;
  comments are dropped. The message is parsed once, and values are read from the very
  element that was verified.
- **Checks:** the one Assertion is taken only if a valid signature covers it or the Response around it (every
  signature present must verify); issuer, `InResponseTo` (of the Response and of the subject confirmation),
  destination, recipient and time windows are checked. `SessionNotOnOrAfter` ends the session (below). Every condition must hold (SAML
  Core 2.5.1): kernoid is an audience of each `AudienceRestriction`, of which there is at least one; a condition other
  than that, `OneTimeUse` and `ProxyRestriction` refuses the assertion. The NameID is the subject; with
  a transient one – another at each login – nobody is registered; an `AuthnContextClassRef` for more than one factor counts as `idp_mfa`. An
  address the tenant's own SAML provider asserts on a verified domain of the tenant counts as verified.
- **`SessionNotOnOrAfter`:** kernoid's session ends when the provider says its own does – the earliest of several
  `AuthnStatement`s –, or before, by its own lifetime (KPR 0003, 11); so do the refresh tokens that live as long as the
  session. One that is over makes no session, without leeway for clocks. A provider that sends none changes nothing.
  Offline access lasts longer, as after a logout.
- **kernoid's SAML key** (`saml_sp_keys`): RSA 2048, made at first use, sealed with the main key, with a self-signed
  certificate (ten years) that the metadata publishes for signing and encryption. With `sign_requests`, AuthnRequests
  are signed (redirect binding: RSA-SHA256 over the URL-encoded query, SAML Bindings 3.4.4.1).
- **Changing the key** (`instance.manage`): an instance may have several keys – `next` (in the metadata, decrypting,
  not signing), `active` (signing; one) and `retired` (not in the metadata, still decrypting). A new key waits until an
  administrator activates it; activating retires the previous key in the same transaction. Decrypting tries each key.
- **Encrypted assertions:** an `EncryptedAssertion` is decrypted with kernoid's key – key transport RSA-OAEP
  (`rsa-oaep-mgf1p`, or `xmlenc11#rsa-oaep` with SHA-1 or the same SHA-2 for digest and mask), data AES-128/256-GCM, or
  AES-128/256-CBC only when a verified signature over the Response covers the ciphertext; then the same checks apply. A
  signature over the Response counts when it verifies on the Response as received; otherwise the decrypted Assertion
  must carry a valid signature of its own, and every failure from unwrapping the key to that signature gives the same
  error. Exactly one assertion – plain or encrypted – is accepted. RSA PKCS #1 v1.5 key transport is not supported.
- **Single logout** (`/idp/saml/slo`, in the metadata): a session from a SAML login keeps its NameID and SessionIndex
  (`idp_sessions`). Logging out at kernoid (`POST /v1/sessions/current/logout`, GraphQL `logout`) ends the session and,
  if the provider has an `slo_url`, answers with the provider's address and kernoid's signed LogoutRequest; the
  provider's LogoutResponse sends the browser back to the login UI (matched by `InResponseTo`, kept ten minutes in
  `saml_logouts`). A provider's own LogoutRequest must carry a signature by one of its certificates (RSA or ECDSA with
  SHA-256 or more), is checked for destination and expiry, ends the sessions of that NameID (and SessionIndex), and is
  answered with kernoid's signed LogoutResponse. `/idp/saml/slo` takes requests and responses in the HTTP-Redirect
  binding and, posted, in the HTTP-POST binding (then with an XML signature over the root element); kernoid answers in
  the HTTP-Redirect binding.
- **Single logout at end-session:** when an application logs out a session that came from a SAML provider with single
  logout, the browser goes to the provider with kernoid's LogoutRequest first; the provider's answer sends it on to the
  application's `post_logout_redirect_uri` (kept with the request in `saml_logouts`).

## 3. Provisioning with SCIM 2.0

- A tenant's directory creates, changes and deactivates its accounts and groups at `https://<instance>/scim/v2`
  (RFC 7643, RFC 7644): `Users`, `Groups`, `ServiceProviderConfig`, `ResourceTypes`, `Schemas`. Filters, PATCH, reads and
  what `DELETE` means in full: section 10.
- **Tokens** (`tenant.scim_token_added`, `tenant.scim_token_removed`): the directory authenticates with a token of the
  tenant (`kscim1.…`, stored as SHA-256, shown once), created with `provisioning.manage`. Events it causes name it
  (`scim:<token id>`).
- **Users are the accounts of people** – not shared mailboxes, drives or service accounts, nor an erased account:
  `userName` is the login name – an address on a verified domain of the tenant, which makes the account native, or a
  username if the tenant allows them (KPR 0003), for an account without an address of its own; further `emails` on such
  domains become aliases of a native account, in POST, PUT and PATCH alike. An address that is somebody's already is
  left out, and one that is no longer named stays: only an administrator takes an alias away. `displayName` or `name`
  is the display name; `externalId` is kept (`account.external_id_set`). `DELETE` deactivates the account and ends its
  sessions; it does not delete it.
- **Creating** a user or a group is one command: a value that is refused leaves nothing behind.
- **Groups** are groups (`group.external_id_set` for `externalId`).
- **Lists** are paged with `startIndex` and `count`, at most 200 resources each. PATCH also accepts capitalised
  operations, booleans as strings, operations without a path and paths as the names in their value.
- **Versions:** `meta.version` is the sequence of the resource's last event, as a weak ETag; `meta.created` and
  `lastModified` come from its events. PUT, PATCH and DELETE with `If-Match` are refused with `412` if the resource
  changed since; a GET with `If-None-Match` is answered `304` if it has not.
- **Passwords** (`password`, write-only) set the account's password – only for accounts the token may manage – and end
  its sessions.
- **Bulk** (`/Bulk`, RFC 7644, 3.7): up to 100 operations and 1 MiB, run in order as the single requests they stand
  for; `bulkId:<id>` refers to a resource made by an earlier operation (one made later is a `409`); `failOnErrors`
  stops after that many errors.
- **Safeguards:** a SCIM token holds `directory.read`, `accounts.manage` and `groups.manage`. For an account holding
  more, it changes neither its login names nor its password and does not deactivate it; nor does it change the members
  of a group that holds roles, or add some to a group such an account shares its mail, calendars, address books or files
  with (KPR 0002, 12.3).

## 4. The directory over LDAP

kernoid serves each tenant's people and groups as a read-only directory over LDAPv3 (RFC 4511). The directory is
changed only through kernoid's API, SCIM and the web app.

- **Process role `ldap`**, listening when `[ldap]` is set: LDAP with StartTLS (389) and LDAPS (636), with the
  certificates of the mail protocols. Messages are BER as RFC 4511, 5.1 restricts it (definite lengths, one-byte
  tags).
- **The tree:** one per tenant, `o=<tenant id>`, with `ou=people` and `ou=groups`.
  - A person is an active account of the kind `person` at `uid=<login>,ou=people,o=<tenant>` (the login of
    KPR 0003, 2), an `inetOrgPerson` with `uid`, `cn` and `displayName` (the display name), `sn` and `givenName` (its
    last word and the rest), `mail` (every address, the primary first), `memberOf` and the operational `entryUUID` (the
    account's id).
  - A group is a `groupOfNames` at `cn=<name>,ou=groups,o=<tenant>` with `cn`, `mail`, `member` and `entryUUID`.
- **Binding:** simple binds only, over TLS only (`confidentialityRequired` otherwise), with the account's DN or login
  name and an app password – or its password if it needs no second factor. Failures count like failed logins.
  A bind stands as long as what it was made with: the account is looked at with every search, the login – the app
  password may have been removed – every five minutes; if it no longer holds, the search is answered
  `insufficientAccessRights` and the connection closed. Anonymous binds see the root DSE and nothing else; a bind with a name and no password is refused (RFC 4513,
  5.1.2).
- **Searching:** a bound account reads its own tenant's tree; other tenants' trees do not exist for it. Scopes base,
  one level, subtree and children; filters with and, or, not, equality, presence, substrings and ordering (values
  compare without case); the attributes asked for, `*`, `+` and `1.1`; at most `ldap.max_entries` entries
  (`sizeLimitExceeded` beyond). Simple paged results (RFC 2696) are answered with every entry on the first page.
  DNs are compared by what they name, whichever way they are escaped (RFC 4514).
- **Extended operations:** StartTLS and Who am I? (RFC 4532).
- **Controls:** a critical control kernoid does not know is answered `unavailableCriticalExtension` (RFC 4511, 4.1.11).

## 5. Service accounts

Software acts on its own as a **service account**, with OAuth 2.0's client credentials grant (RFC 6749, 4.4) – for
example a program that hands notices to kernoid (KPR 0019) or a runner that claims a program's jobs (KPR 0018).

- **The account.** Kind `service` (`account.service_added`, with a display name), of a tenant: no address, password,
  mail, files, app passwords or sessions. It never logs in at the login UI, over IMAP, SMTP or LDAP. What it may do
  is roles of the tenant or the instance (KPR 0001, 7.4) and project roles, given as to any account (KPR 0001, 7.5: an authorization of the project's tenant, or of a tenant the
  project was granted to, with `authorizations.manage`) – and, for software that administers, instance roles, which ask
  for secrets that end (KPR 0024, 6). Deactivated, it gets no tokens, and what it holds stops
  working at once: whoever takes its tokens asks about the account at each request, by introspection (section 1) or,
  within kernoid, directly. Introspection answers for a project's token to the confidential applications of that
  project and to the service account itself, with the roles it holds now.
- **Secrets.** A tenant administrator (`accounts.manage`) adds and removes secrets – at most five at a time, so that
  one can be replaced without a gap – each with an optional expiry. A secret is `kss1.` and 256 random bits
  in base64url. kernoid makes it and shows it once, or the administrator chooses it – so that a tool can store it before
  it is used: it must have the same form, not be easy to guess (spread like at least 128 random bits) and not be in use,
  and no answer shows it. The same rules hold for both, expiry included. kernoid keeps its SHA-256 in `service_secrets` with its last use. The events (`account.service_secret_added`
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
  A program reads who holds roles in its project with the role `kernoid.access.read` (KPR 0001, 7.9);
  `kernoid_auth::program` fetches the token and asks.
- **Administering.** With roles of the tenant or the instance a service account administers through the API, with
  tokens of their own kind (KPR 0024, 6).
- **Administration.** REST (`/v1/service-accounts`, secrets below it), GraphQL and the CLI (`kernoid account
  add-service`, `kernoid account service-secret`), with the same checks. Deactivating and roles are an account's.

## 6. Decisions

- There are no personal access tokens. Software that acts for a person logs in with OpenID Connect and gets a token with
  a scope; software that acts on its own has a service account; mail programs have app passwords.
- LDAP is read-only, and every account of a tenant may read the tenant's directory, as it can find its people with JMAP
  principals.

## 7. kernoid as a SAML 2.0 identity provider

Applications that speak SAML and not OpenID Connect log in with kernoid as their identity provider: the Web Browser SSO
profile (SAML Profiles, 4.1) and Single Logout (SAML Profiles, 4.4).

### 7.1 One identity provider per tenant

- **Every tenant is an identity provider of its own:** its entity ID is `https://<instance>/saml/<tenant id>`, its keys
  are its own. A service provider knows whom it trusts by entity ID and key alone. If an instance's tenants shared them,
  the administrator of one could register the service of another, with the same entity ID and address, and have kernoid
  assert anybody to it.
- **Endpoints** below the entity ID: the metadata at the entity ID itself (`IDPSSODescriptor`), `/sso` (AuthnRequest,
  HTTP-Redirect and HTTP-POST), `/slo` (logout messages, both bindings), `/start/<application>` (login that begins at
  kernoid). `<instance>` is the instance's primary domain; an endpoint answers on that domain only. The tenant must be
  active.
- **Keys** (`saml_keys`, with the tenant): as kernoid's keys as a service provider (section 2) – RSA 2048, made at first use, sealed
  with the main key, with a self-signed certificate; `next`, `active`, `retired` – but per tenant, and changed with
  `applications.manage`. The metadata names the active and the next one, so that services which read it take in the new
  key before it signs. A retired key signs nothing and is in no metadata.

### 7.2 Applications

- A SAML service is an **application** of kind `saml` (section 1): it has a project, a name, may be deactivated and may
  require a second factor. The project's `role_check` and grants decide who may log in. It has no secret, no redirect
  URIs and no scopes, and the OAuth 2.0 endpoints do not know it.
- **Its settings** (`application.saml_set`), given one by one or read from the service's metadata:

| Setting | What |
|---|---|
| `entity_id` | the service's; unique among the tenant's applications |
| `acs_urls` | where Responses may be posted, each with the index the service calls it by; the first is the default. Exact matches only |
| `slo_url`, `slo_binding` | the service's logout address for the browser, `redirect` or `post` |
| `slo_response_url` | where answers to its logout requests go, if elsewhere |
| `slo_soap_url` | its logout address for kernoid itself (SOAP) |
| `certificates` | what the service signs with |
| `encryption_certificate` | if there, the assertion is encrypted for it |
| `require_signed_requests` | refuse AuthnRequests without a valid signature |
| `idp_initiated`, `default_relay_state` | allow a login to begin at kernoid; off by default |
| `name_id` | the NameID format: `persistent` (default), `transient`, `email`, `unspecified` with a source of 7.4 (`name_id_source`) |
| `attributes` | what the assertion says of the person (7.4) |

- **Metadata** is pasted or uploaded; kernoid fetches none. It is read by the same strict parser, and only what the table
  names is taken from it. A signature on it is not checked: the administrator vouches for it.

### 7.3 Login

- **AuthnRequest:** at most 64 KiB, inflated 256 KiB; no parameter twice. The issuer names the application within the
  tenant of the address. `Destination`, if there, is the address it came to; a signed request MUST have one.
  `IssueInstant` is at most five minutes away. A signature present MUST verify with one of the application's
  certificates; with `require_signed_requests` there MUST be one.
- **Where the answer goes** is one of `acs_urls`, whether the request is signed or not: `AssertionConsumerServiceURL` is
  compared exactly, an index is looked up. Until application and address are known to belong together, an
  error is a page of kernoid's and never an answer sent anywhere.
- **It is an auth request** as in section 1, finished by the same login UI with the same rules: tenant, project roles,
  second factor, consent if the application asks for it. `ForceAuthn` is `prompt=login`, `IsPassive` is `prompt=none`.
  A requested authentication context for more than one factor asks for a second one; any other context kernoid cannot
  meet, and a NameID format other than the one set are answered with the status SAML has for it. A login at least as strong as the
  context asked for says so in that context. A `Subject` naming somebody else
  than who logs in is answered `UnknownPrincipal`; `Conditions` and other ways to name a subject are refused: kernoid does not
  do what they ask, and MUST NOT act as if it did.
- **The answer:** finishing gives the login UI an address of kernoid's with a one-time code (`ksr1.…`, one minute); there
  kernoid posts the Response from the browser to the service. The address opens only in the browser that brought the
  AuthnRequest – `/sso` and `/start` leave a cookie (`__Host-kernoid-saml`) –, so that nobody can have another person
  logged in under their own name. `RelayState` goes back as it came, at most 1024 bytes.
- **The Response** is signed, and so is the assertion in it, each with its own signature: exclusive canonicalization,
  RSA-SHA256. The assertion names the person, the audience (the service's entity ID), recipient and `InResponseTo` in
  its one bearer confirmation, when and how the person logged in (`AuthnInstant`, `PasswordProtectedTransport`, or the
  REFEDS multi-factor context after a second factor), a `SessionIndex` and `SessionNotOnOrAfter`. It is good for five
  minutes, and from one minute before.
- **Encryption:** signed first, then encrypted (AES-256-GCM, the key wrapped with RSA-OAEP), then the Response is signed
  around it.
- **Login that begins at kernoid** (`/start/<application>`, only with `idp_initiated`): an unsolicited Response without
  `InResponseTo`, to the default address, with the default `RelayState` – never one from the address.

### 7.4 What is said of the person

- **Sources**, the same for SAML attributes and for SCIM (section 9): `account_id`, `login`, `username`, `email`,
  `display_name`, `given_name`, `family_name`, `language`, `external_id`, `groups` (names), `roles` (of the
  application's project) and `fixed`, a text the administrator sets.
- `email` is the primary address or a **verified** contact address. SAML has no way to say that an address was never
  checked, and services recognise people by it: without a verified one the attribute is left out, and where the NameID
  is the address the login ends with an error.
- An attribute has a `name`, a `name_format` (`uri`, `basic`, `unspecified`), an optional `friendly_name` and a source.
  One without a value is left out.
- **NameID `persistent`:** random, one per account and application (`saml_name_ids`); the same at every login. It says
  nothing of the account, and two services cannot compare theirs. `transient`: random at each login.

### 7.5 Single logout

- **What is kept:** a session's logins at SAML applications with NameID and SessionIndex (`saml_app_sessions`). The
  SessionIndex is random, not the session's id.
- **A service logs out:** its LogoutRequest – signed, or refused – names the NameID, and with a SessionIndex the
  session. kernoid ends the sessions that began before the request was issued, so that a repeated one ends nothing new;
  tells the other applications; and answers with a signed LogoutResponse, `PartialLogout` if one of them did not confirm.
- **A session ends at kernoid:** applications with `slo_soap_url` hear of it from the worker, whoever ended the session
  and however. Those with only a browser address hear of it when the person logs out in the browser, in frames of the
  same page as front-channel logout (section 1). Where both are set, SOAP is used. The page waits for its frames for a few seconds, and then goes on.
- **LogoutResponses** MUST be signed by the application and belong to a request kernoid sent it.

## 8. SAML 2.0 as a service provider: logout without a browser, and POST

- **`slo_soap_url`** of a provider: when a session that came from it ends without the browser – an administrator ended
  it, the account was deactivated, the password changed –, the worker sends a signed LogoutRequest in a SOAP envelope
  (SAML Bindings, 3.2). The answer MUST carry the `InResponseTo` and a status; it is read by the strict parser, at most
  64 KiB. It need not be signed – TLS says who answers, and nothing follows from it but that the notice is delivered –, but a
  signature it carries MUST verify.
- **One queue** (`saml_logout_notices`) for both roles: leased for a minute, retried with the pauses of back-channel
  logout, eight attempts, removed once delivered, and after seven days in any case. What went through the browser is not sent again.
- **`sso_binding`, `slo_binding`** (`redirect`, the default, or `post`): with `post`, kernoid's AuthnRequest, LogoutRequest
  and LogoutResponse leave as a form that posts itself, with an XML signature over the message. The form's page is
  kernoid's: its content security policy allows its one script, by hash, and nothing else. It names no `form-action`: browsers
  apply that to the redirects after the form, too, which are the other side's to choose.
- A **LogoutResponse** is believed only if it is signed by the provider.

## 9. Provisioning connected services (SCIM 2.0 client)

kernoid creates, changes, deactivates and removes the tenant's accounts and groups in services that offer a SCIM 2.0
server. kernoid is the source: what the service changes on its own is put right at the next reconciliation.

### 9.1 Services

- A **connected service** (`scim_target`, owned by a tenant, `provisioning.manage`): name, base URL, how kernoid
  authenticates – a bearer token, a user name and password, or OAuth 2.0 client credentials (token URL, client id,
  secret, scope) –, who goes there, what is said of them, and what happens to those who no longer do. At most 20 per
  tenant.
- **Secrets** are sealed with the main key and never shown, never in an event, a log or an error. A new URL or token URL
  needs the secret again: otherwise whoever may change the address could have the secret sent to themselves.
- **Outbound requests** (KPR 0024, 9), without redirects, 30 seconds, answers of at most 1 MiB. The address is checked when
  it is set and at every request.
- **Who goes there** (`scim_target_assignments`): every person of the tenant, or accounts and members of groups named one
  by one. Only active accounts of the kind `person`. **Groups** go there only if named for it; of their members, those
  that are there themselves.
- **What is said of them:** `userName`, `active`, `externalId` (the account's id) always; the rest is a mapping from
  SCIM attributes to the sources of 7.4 – without roles, which belong to projects –, with a default of `displayName`, `name.givenName`, `name.familyName` and
  `emails`. Attributes of the enterprise extension and of a service's own can be named by their URN. A password is never sent.
- **Those who no longer go there** are deactivated (`active: false`, the default) or deleted, as the service is set. An erased
  account is deleted in either case. Groups are deleted. A restricted account (KPR 0020) counts as inactive.
- **A new URL** switches the service off and forgets the ids it gave: its accounts are found again by `externalId`.
- **Removing a service** leaves the accounts there as they are. A **deleted tenant's** accounts are deleted at the services
  that are on; one that is off, or that nothing was ever sent to, is forgotten at once, any other when it has nobody left, after seven days in any
  case. Deactivating a tenant changes nothing there.

### 9.2 State, not a log

- `scim_target_objects` holds one row per service and object: the service's id for it, the hash of what was sent last,
  whether it is to be there, and its next attempt. An event about an account, a group or an assignment marks the rows it
  concerns, in one transaction with the place up to which the projection has read; what is sent is worked out
  from the state then. So several changes become one request, nothing is lost in an outage, and nothing old is sent
  after something new.
- **One job per service** (KPR 0018), one worker at a time: accounts first, then groups. A new object is looked for before it
  is created – by `externalId`, then by `userName` –, so that an attempt whose answer was lost creates nobody twice. A service that
  does not keep `externalId` cannot tell such an account from somebody else's: it is a conflict, unless the service is set to `adopt`.
- **What a service says is not trusted:** its ids stay one segment of a path, an id it gives twice is a conflict, only what fits a
  filter is taken from the answer to it, and lists, pages, bodies and time are limited.
- **Taking over:** an account that is there already under the same `userName` is taken over only if the service is set to
  `adopt`, else shown as a conflict; one that carries another `externalId` never.
- **Changing:** `PATCH` if the service's `ServiceProviderConfig` says it can, else `PUT`; members of groups in steps of 100.
- **Failures:** `429` and `5xx` and no answer are tried again with the pauses of KPR 0024, 3; a longer `Retry-After` is
  honoured up to 12 hours. Another `4xx` is the object's: it is shown and tried again after a change or at the next
  reconciliation. `401` and `403` pause the whole service at the first one, with the same growing pauses. After five failures in a row the service waits as a whole,
  after three days it is `failing`, and its administrators get a notice (KPR 0019); it is still
  tried, and `on` again with the first success.
- **Reconciliation**, daily and on request: kernoid reads the service's accounts in pages, compares them with what
  should be there, and marks what differs; the groups it keeps there are read one by one, with their members. More than 200 000 accounts are not compared. Accounts there that kernoid did not put there are counted and left alone.

### 9.3 Preview and brakes

- A service begins as a **draft**: nothing is sent. A **preview** reads the service and says what the first run would
  create, take over, change and deactivate, and where it would conflict. It can be switched on only with a preview of its present
  settings no older than a day.
- **Held:** if a run would deactivate or delete more than the service's limit (default 10 accounts, and more than a tenth of
  those there), none of these is done – nor are groups deleted – until an administrator confirms: a removed group assignment must not empty a service.
  The administrators get a notice. A confirmation names the number that was shown; if by then more would go, it is refused. It is for once.
  The erased are not counted and do not wait. The brake looks at what is to go at one moment: many small removals over days pass.
- **State:** `draft`, `on`, `off`, `held`, `failing`; per object `waiting`, `synced`, `failed`, `conflict`, with the time and
  status of the last attempt and a word for the error – never what the service answered.

### 9.4 Events

`scim_target.added`, `.changed`, `.assigned`, `.unassigned`, `.secret_changed`, `.switched_on`, `.switched_off`,
`.removal_confirmed`, `.removed`. They name the host of the service, not its address or a secret. Single transfers are not
events; what kernoid found (`held`, `failing`) is not one either.

## 10. The SCIM server, completed

- **Filters** (RFC 7644, 3.4.2.2) with every operator, `and`, `or`, `not`, grouping, value paths and full attribute names, on
  every attribute of the schemas that is returned; at most 4 KiB, 50 comparisons and 10 levels. `userName`, `externalId`,
  `displayName` and `id` with `eq` are looked up by index; whatever else is asked for is decided over the tenant's resources.
  Text is compared as the schema's `caseExact` says.
- **PATCH** (RFC 7644, 3.5.2) with every path of the grammar, value paths with filters, `add`, `replace`, `remove`; all of a request or
  nothing. A path that is no attribute is `invalidPath`, a value filter that matches nothing `noTarget` with `replace`, a
  read-only attribute `mutability`; `remove` of what is not there succeeds (3.5.2.2). What is known and kernoid does not keep is accepted and left out of the answer, as RFC 7644, 3.3 allows.
- **Reads:** `attributes` and `excludedAttributes`; `POST /.search` at the root and at each type; `If-None-Match` (304);
  sorting by every single-valued attribute; `/ResourceTypes/{id}` and `/Schemas/{id}`; the schemas in full.
- **`/Me`** is answered `501` (RFC 7644, 3.11): a token stands for a directory, not for a person.
- **DELETE** deactivates, as before; the resource stays readable with `active: false`. This departs from RFC 7644, 3.6, on purpose: a
  directory's mistake must not destroy a mailbox.

## Security considerations

- PKCE is required; refresh tokens rotate, and a reused one revokes the whole login.
- The SAML profile is strict: one enveloped signature per signed element, keys only from configuration, values read
  from the element verified, no DTDs or entities, CBC only under a verifying signature, uniform errors on decryption
  failures. kernoid's SAML and WebAuthn code and its JOSE and COSE are part of an external audit before 1.0.
- SCIM `If-Match` is checked in the transaction that writes.
- A SCIM token acts with a fixed set of permissions (directory, accounts, groups); who makes one MUST hold them. It
  changes no account that holds any other permission, and no group that holds roles.
- Whoever controls an identity provider can log in as every account linked to it. Changing one therefore needs, besides
  `identity_providers.manage`, every permission the linked accounts hold; and an account that holds any permission is
  never linked by its address alone (`auto_link`): its owner confirms, logged in as before.
- LDAP binds only over TLS; anonymous access sees only the root DSE.
- Service account secrets are shown once and stored only as hashes.
- **kernoid as a SAML identity provider:** an assertion goes only to an address registered for the service, never one a
  request names beyond that. Entity ID and keys per tenant keep one tenant from asserting people to another's services.
  A message is believed only after its signature: values are read from the element verified, keys come only from the
  settings, SHA-1 is refused. The strict parser (section 2) reads every message from outside, metadata included.
- **A connected service's address** is chosen by a tenant's administrator: requests follow KPR 0024, 9, follow no
  redirects, and what a service answers is never shown, so that the address cannot be used to look into the network.
- **What a service sees** is what its mapping names. Whoever holds `provisioning.manage` can send the directory's data to an
  address of their choice – as they can already read it with a SCIM token; the permission is given with that in mind.
- **Groups and rights:** kernoid sends groups, it never takes any from a connected service. Being in a group that is assigned
  gives an account at the service; so whoever may change a group's members decides who gets one, as with roles.

## Open questions

- A service account for software that searches the directory before it binds as the user.
- SAML's HTTP-Artifact binding, the ECP profile, and NameID management: no service asked for them yet.
- Encrypting assertions with AES-CBC for services that know no GCM. CBC in XML Encryption is open to padding oracles at
  the service; kernoid offers GCM only.

## References

- RFC 2696 – LDAP Control Extension for Simple Paged Results
- RFC 4511 – LDAP: The Protocol; RFC 4513 – LDAP: Authentication Methods; RFC 4532 – LDAP "Who am I?"
- RFC 6749 – OAuth 2.0
- RFC 7009 – OAuth 2.0 Token Revocation
- RFC 7523 – JWT Profile for OAuth 2.0 Client Authentication (informative)
- RFC 7643, RFC 7644 – SCIM 2.0
- RFC 7662 – OAuth 2.0 Token Introspection
- RFC 8252 – OAuth 2.0 for Native Apps
- RFC 8628 – OAuth 2.0 Device Authorization Grant
- RFC 9068 – JWT Profile for OAuth 2.0 Access Tokens
- RFC 9207 – OAuth 2.0 Authorization Server Issuer Identification
- RFC 9700 – OAuth 2.0 Security Best Current Practice
- OpenID Connect Core 1.0, Discovery 1.0, RP-Initiated Logout 1.0, Front-Channel Logout 1.0, Back-Channel Logout 1.0
- OASIS SAML 2.0 Core, Bindings, Profiles, Metadata, with Approved Errata 05
- W3C XML Signature Syntax and Processing 1.1; Exclusive XML Canonicalization 1.0; XML Encryption 1.1
- W3C Web Authentication Level 3
- KPR 0001, KPR 0003, KPR 0018, KPR 0019
