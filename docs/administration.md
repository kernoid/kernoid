---
title: Administration
nav_order: 4
permalink: /administration/
---

# Administration

Tenants administer themselves: their administrators are accounts of the tenant with roles. Instance administrators
look after the instance and may act in every tenant of it. Operators run the installation with the CLI and set up the
first administrators. The [API]({{ '/api/' | relative_url }}) lists every operation with the permission it needs.

## Permissions

A permission allows one kind of administration. **Tenant permissions** act within one tenant:

| Permission | Allows |
|---|---|
| `directory.read` | seeing the tenant, its accounts, groups, roles, projects and applications, and the audit log |
| `tenant.manage` | the tenant's name; switching modules on and off; the tenant's default mail quota |
| `domains.manage` | claiming, verifying and removing mail domains |
| `policies.manage` | the tenant's [rules](#rules): links, uploads, logins, passwords; removing links; requiring a second factor |
| `accounts.manage` | creating and changing accounts, aliases, passwords, resetting second factors, ending sessions and logins of apps, removing app passwords, withdrawing consents; shared mailboxes and an account's mail: quota, mailboxes, Sieve scripts, importing messages, who may use it ([Mail]({{ '/mail/' | relative_url }})) – with the safeguards below |
| `groups.manage` | creating, renaming and removing groups, changing their members and their addresses (a group with an address is a distribution list) |
| `roles.manage` | defining the tenant's own roles; granting and revoking tenant roles |
| `projects.manage` | projects, their settings and their roles |
| `applications.manage` | applications: create, change, new secret, second-factor policy, options (token format, offline access, consent, logout URIs) |
| `authorizations.manage` | giving accounts and groups project roles |
| `identity_providers.manage` | connecting identity providers accounts log in with ([Identity providers]({{ '/federation/' | relative_url }})) |
| `provisioning.manage` | SCIM tokens for the tenant's directory; [connected services]({{ '/federation/' | relative_url }}#connected-services) kernoid keeps accounts in |
| `tenant.notify.manage` | the tenant's defaults of notifications and which kinds are mandatory ([Notifications]({{ '/notifications/' | relative_url }}#for-tenants)) |
| `privacy.manage` | exporting, erasing and restricting what is kept about people; holds, retention, consents ([Privacy]({{ '/privacy/' | relative_url }})) |
| `webhooks.manage` | the tenant's [webhooks](#webhooks): seeing them with their addresses, setting, testing and removing them |

**Instance permissions** act on the instance:

| Permission | Allows |
|---|---|
| `instance.read` | seeing the instance, its domains, tenants, instance roles and signing keys, and the queue of outgoing mail |
| `instance.manage` | the instance's name, domains, signing keys and [webhooks](#webhooks) |
| `tenants.manage` | creating, renaming, deactivating tenants; marking their domains verified without DNS |
| `instance_roles.manage` | granting and revoking instance roles |

## Roles

A role is a named set of permissions, given to an account or a group. An account holds the roles given to it and to
every group it is a member of.

**Built-in tenant roles** exist in every tenant:

| Role | Permissions |
|---|---|
| `tenant_admin` | every tenant permission |
| `user_manager` | `directory.read`, `accounts.manage`, `groups.manage`, `authorizations.manage` |
| `application_manager` | `directory.read`, `projects.manage`, `applications.manage` |
| `auditor` | `directory.read` |

**Roles of a tenant's own:** a tenant defines further roles from tenant permissions – `PUT /v1/roles/<name>` with
the permissions, or `defineRole` in GraphQL. Names have lower-case letters, digits and `_`; the names of built-in roles
are taken. Changing a role's permissions changes what its holders may do at once; a role can be deleted once nobody
holds it.

**Built-in instance roles:**

| Role | At the instance | In every tenant of the instance |
|---|---|---|
| `instance_admin` | every instance permission | every tenant permission |
| `instance_auditor` | `instance.read` | `directory.read` |

Instance roles go to accounts or groups of any tenant of the instance.

**Instance roles of an instance's own:** `PUT /v1/instance/roles/<name>` with permissions (or `defineInstanceRole`,
needs `instance_roles.manage`) – instance permissions apply at the instance, tenant permissions in every tenant of it.
A help desk, for instance, with `instance.read`, `directory.read` and `accounts.manage`. Deleted with `DELETE` once
nobody holds it.

## Programs that administer

A program – an infrastructure tool, a directory's import – administers as a **service account** (KPR 0024, 6), never with
a person's session. Make one (web app: Administration → Service accounts, or as in [Login]({{ '/login/' | relative_url
}}#service-accounts)), give it roles like anyone else, and let the program ask for a token with the scope
`urn:kernoid:admin`:

```sh
curl -u "$SERVICE_ACCOUNT:$SECRET" https://login.example.org/oauth/v2/token \
  -d grant_type=client_credentials -d scope=urn:kernoid:admin
curl -H "Authorization: Bearer $TOKEN" https://login.example.org/v1/accounts
```

- The token (`ksa1.…`) is good for 15 minutes, for REST and GraphQL administration and for nothing else – no mail, no
  files, no login, no account's own settings. Ask for another when it ends; there is no refresh token.
- **What it may do** are the account's roles at the moment of each request. Taking a role away, deactivating the account
  or removing the secret stops it at once.
- **Ask for less** where less is enough: `urn:kernoid:admin:tenant:<tenant id>` confines a token to one tenant,
  `urn:kernoid:admin:permission:<permission>` (repeated) to some permissions – `scope="urn:kernoid:admin
  urn:kernoid:admin:permission:directory.read"` only reads.
- **Instance roles** go only to service accounts whose every secret expires within a year.
- It has no second factor and needs none, also where the tenant requires one of its people. It does not count as the
  last administrator, and it cannot add secrets to its own account.
- The audit log names it as `account:<id>`. If its secret leaks, remove the secret, then read there what was done with it:
  an account it created stays.

**With OpenTofu** an instance is described in files and set up from them: the provider
[`kernoid/kernoid`](https://github.com/kernoid/terraform-provider-kernoid) is in OpenTofu's registry and has resources for
tenants, accounts, roles, applications, policies and whatever else is set up rather than used. It logs in as such a service
account.

## Acting on another tenant

An administrator acts on the tenant of their own account. Instance administrators name another tenant of the
instance with the header **`kernoid-tenant: <tenant id>`** – in REST and in GraphQL alike, as ZITADEL's management API
does with `x-zitadel-orgid`. For anyone without an instance role, another tenant does not exist (`404`).

## Safeguards

- **No escalation through the back door.** Nobody gives, takes away or defines what they do not hold themselves.
  Granting tenant roles needs `roles.manage`. Changing the members of a
  group that holds roles needs the permission to grant what it holds as well (`roles.manage`,
  `instance_roles.manage`, `authorizations.manage`).
- **Nobody takes over a stronger account.** Setting another account's password, resetting its second factors, changing
  its addresses, username, contact address or linked providers, deactivating it, ending its sessions or logins of apps, removing its app passwords, withdrawing its
  consents or handling a service account's secrets needs every permission that account holds – a user manager cannot
  reset the password of a tenant administrator. The same holds for changing an identity provider such an account logs in
  with. An account that holds any permission is never linked to a provider by its address alone; its owner confirms the
  link.
- **Nobody reads along with a stronger account.** Giving someone access to an account's mail, calendars, contacts or
  files, its Sieve scripts, exporting and importing them, and its copy of the encryption key need every permission that
  account holds, too – and so does letting someone join a group such an account shares with. Shared mailboxes and drives
  belong to the tenant: `accounts.manage` is enough, as it is to take access away.
- **Better than setting a password:** `POST /v1/accounts/{id}/password-link` sends the person a link to choose one, to
  their confirmed contact address. The administrator never sees the link; it works once, for 24 hours.
- **Someone stays in charge.** The last `tenant_admin` assignment of a tenant and the last `instance_admin`
  assignment of an instance cannot be revoked. Only active people of active tenants count, not service accounts – directly or through a
  group –, so kernoid also refuses to deactivate an account, remove a group member or deactivate a tenant if that
  would leave nobody active in charge. An instance administrator cannot deactivate their own tenant.
- **Second factor.** Administration asks for a second factor as every login does ([Logging in]({{ '/login/' | relative_url }})): where the administrator has one, or the tenant requires one – for its own administrators and for
  instance administrators acting on it – and so do mail, calendars, contacts and files of its accounts: a session from a
  password alone opens only the account page, which asks for the factor (or has one set up). App passwords can only be
  added with the factor.
- **Checked when it counts.** Permissions, the last administrator and versions are checked in the transaction that makes
  the change, so that two changes at the same moment do not get around them.
- **Everything is recorded.** Every change is an event naming the administrator (`account:<id>`).

## Rules

What people may do is bounded by rules (*policies* in the API), each set at a level
([KPR 0027](https://github.com/kernoid/kernoid/blob/main/kpr/0027-policies.md)):

| Level | Set by | Where |
|---|---|---|
| the installation | `instance.manage` | the administration's *Instance › Rules*, `/v1/instance/policies`, `kernoid policies set <INSTANCE> …` |
| the tenant | `policies.manage` | *Security › Rules*, `/v1/tenant/policies`, `kernoid policies set <TENANT> …` |
| one team folder, the files of one account, one space | `policies.manage` | the same with *Rules for* or `place=store:<id>`, `place=space:<id>`; a space only over the API and the command line |

**A lower level can only be stricter.** Something looser is refused; where the level above becomes stricter later, it holds.
Each rule shows what is in force and who made it so. Only the installation may be looser than a default.

| Rule | Default | Levels |
|---|---|---|
| `links.allowed` – public links | allowed | all |
| `links.expiry_required` – links need an end | no | all |
| `links.max_days` – longest duration of links | no limit | all |
| `links.password_required` – links need a password | no | all |
| `links.download` – links let people save files | allowed | all |
| `links.drop_box` – links let people add files | allowed | all |
| `files.active_content` – HTML, SVG and other XML: `show` a cleaned copy, only `download`, `hide` from people with a link | `download` | all |
| `uploads.max_bytes` – largest file | no limit but `files.max_file_size` | all |
| `uploads.blocked_types` – endings and media types not taken | none | all |
| `login.methods` – password, passkey, another identity provider, digital credential | all | installation, tenant |
| `login.second_factor` – everybody needs a second factor | no | installation, tenant |
| `sessions.max_hours` – longest login | 720 | installation, tenant |
| `sessions.idle_minutes` – logout when idle | never | installation, tenant |
| `passwords.min_length` – shortest new password | 12 | installation, tenant |
| `passwords.refuse_guessable` – no names, repetitions, sequences | yes | installation, tenant |
| `app_passwords.allowed` – app passwords | allowed | installation, tenant |
| `mail.forwarding` – mail scripts pass mail on outside | allowed | installation, tenant |

- **Rules hold at once, for what is there as well.** A link that no longer fits is closed, not removed: when the rule is
  taken back, it opens again. Before it is saved, a change says how many links it closes, shortens or narrows
  (`POST …/policies/{name}/preview`). Files already stored stay, passwords hold until they are changed, and logins go on when a
  way to log in is no longer allowed.
- **Nobody locks themselves out.** Ways to log in that would leave no administrator one are refused.
- **What rules cannot do:** a link without saving keeps honest people from keeping copies – what a browser shows can be
  kept. A blocked type goes by name and media type, not by content; for that there is the
  [malware scan]({{ '/modules/' | relative_url }}). In end-to-end encrypted spaces kernoid sees no files: there the
  programs on the devices keep to the rules for uploads.
- Every change is in the audit log, and the other administrators get a notice.

**Security** in the administration (`directory.read`) also shows what could be stronger – administrators without a second
factor, a single administrator, links without an end or a password, app passwords, accounts nobody used for 180 days –, who
has which role, and **every public link of the tenant** with the way to remove it (`GET /v1/tenant/security`,
`GET /v1/tenant/links`). The names of people's own files are not shown there. It is computed when it is opened; nothing is
sent anywhere.

## Projects

A project holds applications and the roles they understand. Project roles have a key (e.g. `editor`, letters, digits,
`_ . : -`), a display name and an optional group for display. Two settings decide what they do at login:

| Setting | Effect |
|---|---|
| `role_assertion` | the account's project roles go into the ID token and userinfo, as the claim `urn:kernoid:project:roles` |
| `role_check` | only accounts with at least one role in the project may log in to its applications – also refreshing tokens stops once the last role is taken away |

Project roles are given to accounts and groups of the tenant (`PUT /v1/projects/<id>/authorizations/<role>/<kind>/<id>`);
an account holds the roles given to it and to its groups. A role can be removed once nobody holds it, a project once it
has no applications and no role is given.

## Programs that show who has access

A program can show who holds which role in it, without `directory.read` for the whole tenant: its
[service account]({{ '/login/' | relative_url }}#service-accounts) gets a role of the program's project.

| Project role | Lets the service account |
|---|---|
| `kernoid.access.read` | read who holds which role in this project |
| `kernoid.access.email` | see people's email addresses there, too; nothing by itself |

In the web app, *Administration → Projects*, a project has the section *Programs that may read this list*. Or on the command line:

```sh
kernoid account add-service "$TENANT" --name "Machines"        # prints the service account's id
kernoid account service-secret add "$SERVICE_ACCOUNT"          # prints its secret, once
kernoid project set-role "$PROJECT" kernoid.access.read --name "Reads who has access"
kernoid project authorize "$PROJECT" --account "$SERVICE_ACCOUNT" --role kernoid.access.read
```

Over the API these are the calls for every project role; giving one of these two needs `directory.read` besides
`authorizations.manage`. `kernoid project authorizations "$PROJECT"` lists who holds what, `kernoid project unauthorize` takes a
role back – at once, also for tokens already issued –, and the [audit log](#audit-log) says who gave it. The
role has to be given to the service account itself: through a group it does not count.

How the program asks is in [Connect your app]({{ '/connect-your-app/' | relative_url }}#show-who-has-access).

## Granting a project to another tenant

A tenant can share a project with another tenant of the instance: `PUT
/v1/projects/<id>/grants/<tenant>` with the roles it may use – the tenant named by its id or one of its verified mail
domains (needs `projects.manage`).

- The other tenant sees the project under `GET /v1/granted-projects` and gives the granted roles to its own accounts
  and groups (`authorizations.manage`) – no other roles, and it cannot change the project.
- Its accounts may then log in to the project's applications; the roles claim names their tenant.
- The project's tenant sees every tenant's authorizations, the other tenant only its own.
- A grant, or one of its roles, can be taken back once the other tenant no longer gives it to anyone.

## Audit log

Identity and administration are events, so the audit log is read from them: who did what, when, newest first –
`GET /v1/audit` (GraphQL `auditLog`), in the web app under Administration → Audit log, also for one object (an
account's history). The tenant's events need `directory.read` – the built-in `auditor` role has it –, the instance's
own (`scope=instance`) `instance.read`. Logins are events too (`session.created`). Events hold no passwords, tokens or
other secrets: those never enter them.

## Webhooks

A webhook tells a service outside that something happened in the administration – an account was added, a role granted,
a domain verified –, by signed requests with ids and nothing else. A tenant's webhooks hear of the tenant, the instance's
(`"scope": "instance"`, permission `instance.manage`) of all its tenants. They are set over `/v1/webhooks`, GraphQL
(`webhooks`, `addWebhook`, …) and with [`kernoid webhooks`]({{ '/cli/' | relative_url }}#webhooks), and in the web app
under Administration → Webhooks, the instance's below *Instance*, with the log of deliveries, a test and sending again. What a
receiver has to do is in
[Connect your app]({{ '/connect-your-app/' | relative_url }}#hear-of-administrative-events-webhooks), the types of events in
[KPR 0024](https://github.com/kernoid/kernoid/blob/main/kpr/0024-administration-configuration-modules.md), 10.6.

A webhook whose receiver takes nothing for days becomes `failing`: kernoid stops sending, keeps collecting for up to 30
days and tells those who may change it. Setting and changing one is in the audit log – with its host, not its whole address,
which may hold a secret. The secret is kernoid's, shown once, or one you give in `secret` (`whsec_` and base64 of 32 to 64
random bytes) – so that a lost answer loses nothing.

## Deleting accounts and tenants

Deleting takes two steps. `PATCH /v1/accounts/{id}` with `active: false` deactivates an account: nobody logs in with it any
more, and it keeps what it holds. `DELETE /v1/accounts/{id}` then deletes it for good – an account that is still active is
refused –, and **cannot be undone**; there is no further grace period. It needs `accounts.manage` and every permission the account
holds; nobody deletes themselves or the last administrator. The account is gone at once, and its addresses and names can be given to
others. What it kept in every part of kernoid is erased right after by the
[privacy flow]({{ '/privacy/' | relative_url }}), where the request can be watched
(`GET /v1/privacy/requests`) and a record of the erasure stays. While a hold covers the account or a kind of data in the
tenant, it cannot be deleted. To let a person's data go after a time to withdraw, ask for its erasure there instead.
People can ask for their own erasure, too, unless the tenant leaves that to its administrators
(`PUT /v1/privacy/own-requests` with `{ "erasure": false }`).

Service accounts are deleted the same way (`DELETE /v1/service-accounts/{id}`), and so are shared mailboxes, under
`/v1/accounts/{id}`. In GraphQL: `removeAccount`, `removeServiceAccount`; on the command line `kernoid account remove <ACCOUNT>`.
In the web app's administration the page of a deactivated account, and the list of tenants, have *Delete for good*, which
asks for the name first.

**A tenant** is deleted by the instance's administrators (`tenants.manage`): deactivate it, then
`DELETE /v1/instance/tenants/{id}`, GraphQL `removeTenant`, `kernoid tenant remove <TENANT>`. Everything it owns goes with it: accounts and
what they kept, drives, groups, projects with their applications, its domains, webhooks, settings and keys. While it still
holds active accounts, drives or projects this has to be said: `with_content=true` (`--with-content`). Any hold in the
tenant refuses it. The tenant the relay is open for
(`relay.open_for_tenant`) stays until the configuration names another. Its domains are free at once, also for a new tenant of the same name. The audit log keeps its events,
and with them the names of its groups, projects and domains.

A drive, which is nobody's, is removed with
`DELETE /v1/drives/{id}` – refused while it holds files, unless `with_content=true` says that they go too.

## Who has mail, calendars and files

An account uses **services**: `mail`, `calendars` (calendars, tasks and contacts) and `files`. Administration → Settings –
or `PUT /v1/tenant/service-policies/{service}`, GraphQL `setServicePolicy`, `kernoid tenant service-policy` – says who gets
which when an account is created: nobody (`none`), accounts with an address of the tenant (`native`) or everybody (`all`),
at once or after an administrator's approval. Existing accounts are given a service by hand (the account's page,
`PUT`/`DELETE /v1/accounts/{id}/services/{service}`, `kernoid account grant-service`).

| `calendars` is | what that means |
|---|---|
| `with_mail` (the default) | calendars go with mail: whoever gets mail has them, and granting or revoking `mail` does both |
| `none`, `native`, `all` | a service apart: granting or revoking `mail` changes nothing about calendars, and the other way round |

Only `mail` needs an address of the tenant. People who registered with an address from elsewhere, or came through a
provider, can have calendars, tasks, contacts and files. Without `mail` they send and receive no invitations.

## The language of kernoid's emails

What kernoid writes itself – invitations sent for an account, notices of files added through a link – is in German or
English: the account's own choice (on the account page, `GET`/`PUT /v1/account/language`,
`kernoid account language <ACCOUNT> de|en|none`), else the tenant's (Administration → Settings, `GET`/`PUT /v1/tenant/language` with
`tenant.manage` to set it, GraphQL `tenantLanguage`, `setTenantLanguage`, `kernoid tenant language <TENANT>
de|en|none`), else English. Invitations take the sender's language, notices the recipient's. The apps choose their own
language from the browser. Both choices are events (`account.language_set`, `tenant.language_set`).

## End-to-end encryption

What the tenant's accounts may encrypt so that only they can read it ([KPR 0006](https://github.com/kernoid/kernoid/blob/main/kpr/0006-end-to-end-encryption.md),
see [Mail]({{ '/mail/' | relative_url }})): mail, vaults (directories only their members read), calendars and address
books – each `allowed` (the default), `required` or `forbidden`. `forbidden` is for an organisation that must be able
to read its mail (archiving duties); it does not touch what is encrypted already. `GET`/`PUT /v1/tenant/e2e`
(`directory.read`, `tenant.manage` to set it), GraphQL `tenantEndToEndPolicy`, `setTenantEndToEndPolicy`,
`kernoid tenant e2e-policy <TENANT> --mail required …`.

**Recovery through the tenant** (`recovery`, off by default): every account's app then keeps one more protected copy
of its secret key, encrypted to the tenant's **recovery key** – an OpenPGP key an administrator made, whose secret key
never reaches kernoid. Set it first: `PUT /v1/tenant/e2e/recovery-key` with `public_key` (base64), GraphQL
`setTenantRecoveryKey`, or `kernoid tenant recovery-key <TENANT> < key.asc`. End-to-end then means "only you and your
organisation"; the apps tell each account so. Both are events (`tenant.e2e_policy_set`, `tenant.recovery_key_set`).

In the web app (Administration → Settings, End-to-end encryption) the recovery key is made in the administrator's
browser: its secret is saved there as a file, only its public key goes to kernoid. An account whose app had no copy for
it yet – a key older than the recovery – adds one the next time it is unlocked. To recover an account's key
(Administration → Accounts → the account, Recover the key), the administrator chooses the recovery key's file: the
account's copy (`GET /v1/accounts/{id}/e2e-recovery-copy`, GraphQL `accountRecoveryCopy`, `accounts.manage` and every
permission the account holds) is
decrypted in the browser and saved as the account's key file, which its owner sets in again on their account page –
and gets a new recovery code.

## Bootstrapping

The first administrators are set up by the operator:

```sh
kernoid tenant grant <tenant> --account <account> --role tenant_admin
kernoid instance grant <instance> --account <account> --role instance_admin
```

Both also work with `--group <group>`. `kernoid tenant roles <tenant>` and `kernoid instance roles <instance>` list who
holds what; `revoke` takes a role back.

## Not yet

What the KPRs specify and kernoid does not do yet is marked **OPEN** there; what is meant to come later is on the
[roadmap]({{ '/roadmap/' | relative_url }}). Rights on mailboxes, calendars and files are not roles but shares
(KPR 0002, 12.2; KPR 0004, 9; KPR 0005, 11).

## Limits

An account whose password was stolen sends spam until someone notices. kernoid counts, over all its processes
([KPR 0021](https://github.com/kernoid/kernoid/blob/main/kpr/0021-limits.md)):

| Meter | Counts | Default | At the limit |
|---|---|---|---|
| `mail.sent` | recipients an account sends to in a day (UTC), by any program, invitations included; what its rules forward is not counted | 2,000 per account, none per tenant | the message stays with the sender: SMTP `451 4.7.1`, JMAP `rateLimit` |
| `mail.recipients_refused` | recipients refused for good in an hour | 50 per account | the account's sending is blocked for an hour, each time twice as long, up to a day |

The defaults are the installation's ([Configuration]({{ '/configuration/' | relative_url }}), `limits.*`). A tenant sets its
own with `policies.manage` – for itself, for each of its accounts, for one account – up to what the next wider limit
allows; more than that, or no limit, takes the instance permission `tenants.manage`, and a limit set with it is changed only
with it.

```sh
curl -X PUT https://login.example.org/v1/limits/mail.sent/accounts -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -d '{ "most": 300 }'
curl https://login.example.org/v1/limits -H "authorization: Bearer $TOKEN"          # limits and counts
curl https://login.example.org/v1/limits/blocks -H "authorization: Bearer $TOKEN"   # who may not send now
```

`PUT /v1/limits/blocks/{account}` stops an account's sending, until a time (`until`) or until it is lifted with `DELETE` – as is
one a limit set. Both need `accounts.manage` and every permission the account holds. What waits in the queue already still
goes out. `GET` on the same path says until when an account is blocked and why, and answers `404` if it is not. GraphQL has
the same (`limits`, `setLimit`, `sendingBlocks`, `blockSending`, `unblockSending`), the operator `kernoid limits`.

Two more limits are the installation's alone: files added through one public link in an hour, and requests without a login
from one client address. Both answer `429` with `Retry-After`.
