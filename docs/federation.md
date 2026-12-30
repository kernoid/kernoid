---
title: Identity providers and SCIM
nav_order: 4.5
permalink: /federation/
---

# Identity providers and SCIM

A tenant that already has a directory – Entra ID, Google Workspace, Okta, Keycloak, ADFS … – connects it to
kernoid: its people **log in there** (OpenID Connect or SAML 2.0), and the directory **provisions** their accounts and
groups in kernoid (SCIM 2.0). kernoid can also be that directory for others: it keeps its people in
[connected services](#connected-services).

And the other way round, kernoid is the directory of other services: people **log in with kernoid** to
[services that speak SAML](#services-that-speak-saml) – those that speak OpenID Connect are in
[Connect your app]({{ '/connect-your-app/' | relative_url }}).

## Logging in with another provider

Administrators with `identity_providers.manage` connect a provider (`POST /v1/identity-providers`, or
`addIdentityProvider` in GraphQL) and route some of the tenant's verified mail domains to it. Someone who types an
address of such a domain in the login UI is sent to the provider instead of being asked for a password.

| Setting | Meaning |
|---|---|
| `name` | shown on the login page |
| `issuer` | OpenID Connect: the provider's issuer. SAML: its entity ID |
| `client_id`, `client_secret` | OpenID Connect: kernoid's client at the provider; the secret is stored sealed and never shown again |
| `scopes` | OpenID Connect: `openid` is always included; add `email` and `profile` to create and link accounts |
| `saml` | SAML: `sso_url`, `certificates` (base64 DER or PEM), optionally `email_attribute`, `name_attribute`, `sign_requests` (sign AuthnRequests with kernoid's key), `slo_url` (the provider's single logout service), `sso_binding` and `slo_binding` (how kernoid's messages go there: `redirect`, unless set, or `post`), `slo_soap_url` (its logout address without a browser) |
| `domains` | verified mail domains of the tenant whose logins go to this provider; one provider per domain |
| `auto_create` | create an account at the first login |
| `auto_link` | link an existing account with the same address at the first login |
| `sync_profile` | take the display name from the provider at every login |
| `instance_wide` | at creation: a provider for the whole instance (needs `instance.manage`) |

**A provider for the whole instance** – one company login for every tenant, say – is created with `instance_wide`
by an instance administrator. The verified domains of any tenant of the instance may be routed to it; accounts are
found, linked or created in the tenant whose domain the address is on. Tenants see such a provider in their list
(`instance_wide: true`) but cannot change it, and a domain goes to one provider only.

What to register at the provider is in the provider's view (`GET /v1/identity-providers/<id>`):

- **OpenID Connect:** the redirect URI `https://<instance domain>/idp/callback`. A provider that names itself in its
  answer (`iss`, RFC 9207) has to name the issuer of its discovery document; one that announces
  `authorization_response_iss_parameter_supported` there has to do so in every answer but an error, a proxy in between
  must not drop it. Providers that do neither need nothing.
  **Keycloak** (since 23) names itself and announces it, whatever the client's settings say: if *Exclude Issuer From
  Authentication Response* is on for kernoid's client (*Advanced* → *OpenID Connect Compatibility Modes*), logins are refused
  with a message that says so. Switch it off; kernoid does not need it.
- **SAML:** the Assertion Consumer Service `https://<instance domain>/idp/saml/acs`, the entity ID
  `https://<instance domain>/idp/saml` and the single logout service `https://<instance domain>/idp/saml/slo` – or
  simply the metadata at `https://<instance domain>/idp/saml/metadata`, which also carries kernoid's certificate (for
  signed requests and encrypted assertions).

`POST /v1/identity-providers/<id>/check` tells whether kernoid reaches an OpenID provider as configured (discovery and
keys) or can load a SAML provider's certificates.

### Which account

The first login of a person links their identity at the provider (its `sub`, or the SAML NameID) to an account; later
logins find it by that link alone – even if their address at the provider changes.

- With `auto_link`, an existing account with the same address is linked; with `auto_create`, a new one is created.
- Both need an address on a verified domain of the tenant that the provider vouches for: OpenID Connect with
  `email_verified`; for SAML, the tenant's own provider is trusted with the addresses of the tenant's domains.
- Otherwise, if an account of the instance has the provider's verified address (as its address or verified contact
  address), linking it is **proposed**: the person logs in to that account and confirms – kernoid never links on an
  address alone. Where registration is open they may create a separate account instead.
- A provider with `register` ("Sign in with …") creates an external account – without a mailbox – for a person it
  does not know, in its tenant or the instance's registration tenant, if that tenant allows registration.
  A provider for the whole instance vouches for the person's address; a tenant's own provider only for addresses on the
  tenant's verified domains – others are kept as unverified contact addresses (`email_verified` is `false` for
  applications, no login by that address and no messages to it) until the person confirms theirs with a code sent
  there, on the account page ([contact address]({{ '/login/' | relative_url }}#contact-address)), or an administrator
  marks it verified.
- Otherwise the login is refused – an administrator links the account, or switches one of the options on.
- Logged-in people link further providers from their account page (`POST /v1/account/idp-links`); back from the
  provider, the account's own session confirms the link (`POST /v1/idp-logins/link`).

A login at a provider counts as one factor; if the provider says it used more than one (`amr` contains `mfa`, or a
multi-factor SAML authentication context), it counts as two – and satisfies a tenant that requires a second factor.
If it does not say so, kernoid asks for a second factor of its own only where the tenant or the application requires one:
an account that has set one up here is not asked for it besides.

### Security

- **OpenID Connect:** authorization code with PKCE, `state` and `nonce`; the ID token is verified against the
  provider's published keys (RS256/384/512, PS256, ES256/384) – issuer, audience, expiry, nonce.
- **One browser:** a login is finished in the browser that started it, or not at all: kernoid sends it to the provider
  by way of `/idp/start`, which leaves a cookie for ten minutes, and takes the provider's answer only with it. "This
  login was not started in this browser, or it has expired": start again, with cookies allowed for kernoid.
- **SAML:** XML signatures are verified by kernoid's own code in a strict profile – one enveloped signature per
  signed element (the Response or the Assertion), referencing exactly that element; Exclusive XML Canonicalization;
  SHA-256 or more; RSA (2048 bits or more) or ECDSA; only the configured certificates count, never a key in the
  message. Duplicate IDs, DTDs, entities and processing instructions are refused, and kernoid reads the very element
  whose signature it verified (against XML signature wrapping). Every signature present must verify, and one must
  cover the Assertion. kernoid checks issuer, `InResponseTo`, destination, recipient, time windows and every
  condition (audience; one kernoid does not know refuses the login). The provider should send a **persistent** NameID,
  or one that stays the same such as the email address: with a transient one, `register` creates no accounts. An
  encrypted Assertion (RSA-OAEP with AES-GCM; AES-CBC only when the provider signs the whole Response – AD FS:
  `SamlResponseSignature` `MessageAndAssertion`) is decrypted with kernoid's key of the instance (made at first use,
  sealed with the main key), then checked the same way.
- **No session token in a URL:** after the provider's answer, the login UI receives a one-time code in the URL
  fragment and exchanges it for the session.
- **Outbound requests** go only to public addresses over HTTPS – checked for the URL, every address DNS gives and every
  redirect – unless the installation allows private networks (`outbound.allow_private_networks`) or leaves the check of
  the addresses to its proxy (`outbound.trust_proxy`, see [Configuration]({{ '/configuration/' | relative_url }})).

### When the session ends (SAML)

If the provider says when its own session ends (`SessionNotOnOrAfter` in the `AuthnStatement`), kernoid's ends then, too –
earlier than the 8 hours, or what the login asked for, if need be, never later. The person logs in again, which the
provider answers at once if it still knows them. A provider that sends a short time – some send the few minutes the
assertion is good for – logs people out that often: change it there. Without it nothing changes. Offline access of
applications outlives the session as ever.

### Single logout (SAML)

A session that came from a SAML provider with an `slo_url` logs out there, too: logging out with
`POST /v1/sessions/current/logout` (the login UI's "Log out") answers with the provider's address and kernoid's signed
LogoutRequest; the provider sends the browser back to `/idp/saml/slo`, and from there to the account page. The other
way round, a provider's LogoutRequest at `/idp/saml/slo` – signed by one of its certificates, or refused – ends the
sessions of that person at kernoid, and kernoid answers with its signed LogoutResponse. kernoid takes messages in
the HTTP-Redirect binding (signed in the query) and the HTTP-POST binding (signed in the XML); it sends its own in
the one set for the provider (`sso_binding`, `slo_binding`): HTTP-Redirect unless told otherwise. The provider's LogoutResponse
must be signed, too.

An application's logout through OpenID Connect (`end_session` with `id_token_hint`) logs out at the provider the
same way: the browser goes to the provider first and, once it answers, on to the application's
`post_logout_redirect_uri`. A session that ends without the browser – an administrator ended it, the account was
deactivated, the password changed – ends at a provider with a `slo_soap_url` as well: kernoid sends it a signed LogoutRequest by
SOAP, and again with growing pauses, eight times in all, if it does not answer. Without that address it ends at kernoid only.

### kernoid's SAML key

kernoid signs requests and decrypts assertions with a key of its own per instance, made at the first SAML login.
To change it – through the API (`/v1/instance/saml-keys`), GraphQL (`samlKeys`, `addSamlKey`, `activateSamlKey`),
the administration's "Signing keys" page or the CLI:

1. `kernoid saml-key add <instance>` – the new key is in the metadata beside the old one, and decrypts what
   providers encrypt for it, but does not sign yet;
2. once every provider has taken in the new metadata (or certificate), `kernoid saml-key activate <instance> <id>`;
3. the former key leaves the metadata; it still decrypts what a provider encrypts for it.

## Services that speak SAML

A service that speaks SAML 2.0 and not OpenID Connect is an application of the kind `saml`. Each **tenant is an identity
provider of its own**, with an entity ID and keys of its own.

1. In the administration, on the page "Applications", "New SAML application": paste the service's metadata, or fill in its entity
   ID and the address logins are answered to. Or with the CLI, `kernoid app add-saml <PROJECT> --name Wiki --metadata wiki.xml`;
   over the API, `POST /v1/saml-idp/read-metadata`, then `POST /v1/applications` with `kind: "saml"`.
2. Give the service kernoid's metadata: `https://<instance domain>/saml/<tenant id>` – the address is the entity ID, too. A
   service that takes no metadata needs the sign-on address (`…/sso`), the logout address (`…/slo`) and the certificate in it.

Who may log in is decided as for every application: the project's roles, a required second factor, consent if asked for.

| Setting | Meaning |
|---|---|
| `entity_id` | the service's; one application of a tenant has it |
| `acs_urls` | where logins are answered to, matched exactly; the first is the default |
| `name_id` | how the service knows a person: `persistent` (random, for this service only – unless set), `transient` (random at each login), `email`, or `unspecified` with a value of the account (`name_id_source`) |
| `attributes` | what it is told of the person: `name`, `name_format` (`uri`, `basic`, `unspecified`), `friendly_name` and `source` – `account_id`, `login`, `username`, `email`, `display_name`, `given_name`, `family_name`, `language`, `external_id`, `groups`, `roles` (of the application's project), or `fixed` with a text. Without a word on them: address, name, given name and surname by their usual names |
| `certificates` | what the service signs with. Logout requests are only taken signed |
| `require_signed_requests` | refuse login requests the service did not sign |
| `encryption_certificate` | an RSA certificate: only the service can read what a login says (AES-256-GCM, RSA-OAEP) |
| `slo_url`, `slo_response_url`, `slo_binding` | its logout address for the browser, where answers go if elsewhere, and how: `redirect` or `post` |
| `slo_soap_url` | its logout address for kernoid itself: with it, the service hears of every session that ends, also without a browser |
| `idp_initiated`, `default_relay_state` | logins may begin at kernoid, at `<entity ID>/start/<application>`. The service cannot tell whether the person wanted that, so leave it off unless the service needs it |

- **The address** a service is told (`email`, also as `name_id`) is the person's own or a **verified** contact address. An
  unverified one is never sent: services recognise people by it.
- **Signatures:** the answer and the assertion in it are each signed (RSA-SHA256). What a service signs needs SHA-256 or more as
  well: some sign with SHA-1 until told otherwise, pysaml2 among them (`signing_algorithm`, `digest_algorithm`). Whoever begins a login has to finish it in
  the same browser.
- **Logout:** the service's logout request ends the session at kernoid and at the other applications; logging out of kernoid
  tells the services, by SOAP or in the browser.
- **Changing the key**, on the page "Applications" or with `kernoid saml-key add <INSTANCE> --tenant <TENANT>`: the new key is
  in the metadata beside the old one; once every service has taken it in, `kernoid saml-key activate <INSTANCE> <ID> --tenant
  <TENANT>` signs with it.

`scripts/saml-check.sh` tries all of this, and kernoid as a service, against pysaml2. (A service built on pysaml2 should be
given no `slo_soap_url`: up to 7.5.4 it rewrites the message before it checks the signature, and so refuses every one but
its own.) **OPEN:** other products – nobody has
reported on them yet.

## Provisioning with SCIM 2.0

A directory creates, changes and deactivates accounts and groups at `https://<instance domain>/scim/v2` (RFC 7643,
RFC 7644). Give it a SCIM token: `POST /v1/scim-tokens` with a name (needs `provisioning.manage`) – the answer holds
the token, shown once, and the endpoint.

| SCIM | kernoid |
|---|---|
| User `userName` | the login name – an address on a verified domain of the tenant |
| User `emails` | further addresses on the tenant's domains become aliases; others are left out |
| User `displayName`, `name` | the display name |
| User `active` | deactivates or reactivates the account; deactivating ends its sessions |
| `DELETE /Users/<id>` | deactivates – an account is also a mailbox and owns files; kernoid does not delete it on a directory's word |
| Group `displayName`, `members` | a group and its members |
| `externalId` | kept for users and groups |
| User `password` | sets the password (never returned) – not for an account with further permissions; ends its sessions |

Attributes kernoid does not keep – `title`, `phoneNumbers`, the enterprise extension, … – are accepted and not returned;
`/Schemas` marks them (`"returned": "never"`).

- **Filters** (`filter=…`): every operator (`eq`, `ne`, `co`, `sw`, `ew`, `gt`, `ge`, `lt`, `le`, `pr`), `and`, `or`, `not`,
  parentheses, value paths (`emails[type eq "work" and value co "@firma.de"]`) and full attribute names (`urn:…:User:userName`),
  on every attribute that is returned; at most 4 KiB, 50 comparisons, 10 levels. `userName` is the login name alone: an alias
  is found with `emails.value eq "…"`. What is not returned – a password – cannot be filtered by (`invalidFilter`).
- **Large directories:** `eq` on `userName`, `externalId`, `displayName`, `id` and `members`, alone or joined with `and`, reads
  only what matches; every other filter reads all users or groups of the tenant.
- **Pages and order:** `startIndex` and `count` (100 unless asked for, at most 200); `sortBy` any returned attribute, `sortOrder`.
- **What is returned:** `attributes` or `excludedAttributes`, not both; `id` and `schemas` always are.
- **Search:** the same in a body, `POST /.search`, `/Users/.search`, `/Groups/.search`; `GET /scim/v2` lists users and groups.
- **PATCH** with every path of RFC 7644, 3.5.2, and in the forms Entra ID and Okta send; at most 1000 operations, all of them
  or none. Removing `emails` or `displayName` takes no alias away and leaves the login name as the display name; removing
  `name` leaves the display name as it is.
- **Names:** `name.formatted` and `displayName` are one value. `givenName`, `familyName` and the other parts are taken and never
  returned, as `/Schemas` says; the first two make the display name where a whole `name` comes without one.
- **Versions:** every resource has `meta.version` (a weak ETag, also in the `ETag` header), `meta.created` and
  `meta.lastModified`. PUT, PATCH and DELETE with `If-Match` are refused with `412` if the resource has changed; `GET` of one
  resource with `If-None-Match` is answered `304` if it has not.
- **Bulk:** `POST /Bulk` with up to 100 operations (1 MiB), run in order; `bulkId:<id>` refers to a resource made by
  an earlier operation of the same request, in its data and its path; `failOnErrors` stops after that many errors.
- **The service itself:** `/ServiceProviderConfig` (without a token), `/ResourceTypes` and `/Schemas`, also one by one. `/Me` is
  answered `501`: a token stands for a directory, not for a person.

A deactivated account – by `active` or by `DELETE` – can still be read and found, with `active: false`.

A SCIM token holds `directory.read`, `accounts.manage` and `groups.manage` – no more. It cannot deactivate an account
that holds further permissions (an administrator), nor change the members of a group that holds roles. Changes it
makes name it in the audit log (`scim:<token id>`).

## Connected services

The other direction: kernoid keeps the tenant's people and groups in services outside that have a SCIM 2.0 server – a
ticket system, a wiki, a chat. Whoever is added in kernoid is added there, whoever leaves loses access there. The app's
administration has them under "Connected services", the API under `/v1/scim-targets` and `scimTargets`, the program under
[`kernoid scim-target`]({{ '/cli/' | relative_url }}#kernoid-scim-target); all need `provisioning.manage`.

1. **Connect the service:** a name, the address of its SCIM service without `/Users` (HTTPS, public), and how kernoid
   logs in – a bearer token, a user name and password, or OAuth 2.0 client credentials. The secret is stored sealed and
   never shown again. A tenant has at most 20.
2. **Say who goes there:** every person of the tenant, or accounts and groups named one by one. A group brings its
   members; with "a group goes there itself, too" (`as_group`) the group is kept there as well. Only active accounts of
   people go – no shared mailboxes, no service accounts.
3. **Look first:** a preview reads the service and says how many accounts it would create, take over, change or
   deactivate, and where something is in the way. It changes nothing.
4. **Switch it on.** That needs a preview of the present settings no older than a day.

```sh
curl -X POST https://id.example.org/v1/scim-targets -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{ "name": "Tickets", "base_url": "https://tickets.example/scim/v2", "auth": { "type": "bearer" }, "secret": "…" }'
```

| Setting | Meaning |
|---|---|
| `auth` | `{"type": "bearer"}`, `{"type": "basic", "user": …}`, `{"type": "oauth", "user": <client id>, "token_url": …, "scope": …}` |
| `everyone` | every person of the tenant goes there |
| `removal` | what becomes of accounts there that no longer belong there: `deactivate` (default) or `delete` |
| `adopt` | takes over accounts and groups that are there already under the same name; otherwise they are left alone and shown as a conflict |
| `mapping` | what the service is told beside the login name (`userName`), `active` and the account's id (`externalId`) – see below |
| `removal_limit` | more removals at once than this (default 10), and than a tenth of the accounts there, wait for a confirmation |

**What it is told.** A mapping takes SCIM attributes from sources: `account_id`, `login`, `username`, `email`,
`display_name`, `given_name`, `family_name`, `language`, `external_id`, `groups`, and `fixed` with a text. Left out, it is
`displayName`, `name.givenName`, `name.familyName` and `emails`. Attributes of an extension are named by their URN, for
example `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber`; `groups` are several values and need an attribute that takes them,
such as `entitlements` or `roles`. A password is never sent. What
else the service knows of an account stays as it is.

**How it goes on.** A change here is there within seconds. kernoid sends what differs, not a list of events: after an outage
the service gets the state of now. Once a day, or on request (`…/reconcile`), kernoid reads the accounts there and puts
right what somebody changed; accounts it did not put there are counted and left alone. Above 200 000 accounts it does not
compare.

| State | Meaning |
|---|---|
| `draft` | connected, never switched on |
| `on` | changes are sent |
| `off` | nothing is sent, and nobody is removed there |
| `held` | more accounts are to be removed than `removal_limit`: they stay until an administrator confirms (`…/confirm-removals`, with the number that was shown). Everything else goes on |
| `failing` | nothing went through for three days; kernoid goes on trying, and is `on` again once something does |

Administrators get a notice when a service is `held` or `failing`. If the service refuses the login (`401`, `403`), kernoid
stops at once and tries again with growing pauses, at most 12 hours; a new secret is tried at once. Each account and
group has a state of its own (`…/objects`): `waiting`, `synced`, `failed` – the service refused it – or `conflict`.

**Who is removed when:**

- deactivated, restricted or no longer assigned: as `removal` says; groups are deleted;
- deleted for good ([Privacy]({{ '/privacy/' | relative_url }})): deleted there, whatever `removal` says, and without
  waiting for a confirmation;
- **the service is removed from kernoid: nobody.** To have the accounts removed there, take away who goes there first;
- the tenant is deleted: its accounts are deleted at the services that are on. What cannot be reached is tried for a
  week, then forgotten. Deactivating a tenant changes nothing there.

**What to know:**

- A new address needs the secret with it, and switches the service off: kernoid looks for its accounts there anew.
- A service that ignores `externalId` cannot be asked whether an account whose creation got no answer is there: it is shown
  as a conflict (`exists`). Set `adopt`, or remove it there.
- Tried against kernoid's own SCIM service and against scim2-server 0.11.0. **OPEN:** nobody has tried it with a
  commercial service yet.
