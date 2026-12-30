---
title: Home
nav_order: 1
permalink: /
---

<img src="{{ '/assets/kernoid-lockup-on-dark.svg' | relative_url }}" alt="kernoid" width="320">

# kernoid documentation

kernoid is one core for mail, identity and files – and everything built on it: a single application in Rust, in which a
mailbox, a login and the owner of files are the same account. It runs as a self-hosted service on PostgreSQL and S3-compatible
object storage and is free software under the AGPL.
{: .fs-5 .fw-300 }

**Status:** pre-releases (0.x) – identity and single sign-on, mail with end-to-end encryption, calendars, tasks
and contacts, files with public links, LDAP, webhooks, the Kubernetes operator, the first modules, the web app and the terminal app
are there to try out and test; the app for desktop and mobile, with files in the system's file manager, as an unsigned
preview. What each release brings is in the [changelog](https://github.com/kernoid/kernoid/blob/main/CHANGELOG.md). Nothing here is ready for production yet: the first stable release comes
after an external security audit, with the app signed, once falkOSS is incorporated and holds the app stores'
developer accounts.
{: .warning }

| Page | What it covers |
|---|---|
| [Getting started]({{ '/getting-started/' | relative_url }}) | run kernoid with Docker Compose, create the first instance, tenant and administrator |
| [Concepts]({{ '/concepts/' | relative_url }}) | installation, instance, tenant; accounts, groups, projects, applications; events |
| [Design]({{ '/design/' | relative_url }}) | how kernoid is cut and why: one set of objects, one program, modules, encryption, licences |
| [Administration]({{ '/administration/' | relative_url }}) | permissions and roles, roles of a tenant's own, instance administrators, projects |
| [Identity providers and SCIM]({{ '/federation/' | relative_url }}) | logging in with Entra ID, Google, Okta, Keycloak, ADFS (OpenID Connect, SAML); provisioning with SCIM, in both directions |
| [Directory (LDAP)]({{ '/directory/' | relative_url }}) | each tenant's people and groups for software that reads a directory |
| [Login and OpenID Connect]({{ '/login/' | relative_url }}) | sessions, second factors and policies; connecting an application; service accounts |
| [Connect your app]({{ '/connect-your-app/' | relative_url }}) | an app of your own on kernoid: register it, scopes, login, data over JMAP, push, service accounts, webhooks |
| [TypeScript SDK]({{ '/sdk/' | relative_url }}) | login, JMAP, synchronisation and push for web apps; building a login UI |
| [Notifications]({{ '/notifications/' | relative_url }}) | one inbox per person, push and mail; notices from programs |
| [Mail]({{ '/mail/' | relative_url }}) | receiving and sending, JMAP, IMAP and POP3, sharing, quotas |
| [Calendars, tasks and contacts]({{ '/calendars/' | relative_url }}) | CalDAV, CardDAV, JMAP, sharing, invitations |
| [Files]({{ '/files/' | relative_url }}) | the file store, JMAP for files, quotas |
| [Web app]({{ '/app/' | relative_url }}) | mail, calendar, tasks, contacts and files in the browser |
| [Terminal app]({{ '/tui/' | relative_url }}) | mail, files, calendars, contacts and tasks in the terminal |
| [Digital credentials]({{ '/credentials/' | relative_url }}) | digital identity wallets: asking for credentials, issuing them |
| [Privacy]({{ '/privacy/' | relative_url }}) | exports, erasures, holds, retention and consents |
| [A relay by itself]({{ '/relay/' | relative_url }}) | a relay of end-to-end encrypted spaces without accounts, in one file |
| [Modules]({{ '/modules/' | relative_url }}) | virus scanning (ClamAV) and video meetings (Jitsi), switched on per tenant |
| [Building on kernoid]({{ '/building-on-kernoid/' | relative_url }}) | identity alone, logging other programs in, kernoid built in, end-to-end encrypted spaces, building blocks for programs |
| [Runners]({{ '/runners/' | relative_url }}) | jobs of a program on other machines: the program's side, setting a runner up, what a job says |
| [Flutter SDK]({{ '/flutter/' | relative_url }}) | login, data, synchronisation and push for Flutter apps |
| [App kit]({{ '/app-kit/' | relative_url }}) | an app of one's own from kernoid's Flutter packages |
| [Folders without a server]({{ '/peer-sync/' | relative_url }}) | a folder in step among your own machines, directly |
| [API]({{ '/api/' | relative_url }}) | REST and GraphQL: authentication, errors, every operation |
| [CLI reference]({{ '/cli/' | relative_url }}) | every `kernoid` command |
| [Configuration]({{ '/configuration/' | relative_url }}) | every setting, as TOML key and environment variable |
| [Operations]({{ '/operations/' | relative_url }}) | deployment, TLS and reverse proxies, migrations, keys |
| [NixOS and devenv]({{ '/nixos/' | relative_url }}) | the NixOS module and devenv |
| [Crates and KPRs]({{ '/map/' | relative_url }}) | what kernoid is built from, and which KPR specifies it |
| [Roadmap]({{ '/roadmap/' | relative_url }}) | what is meant to come later |
| [Contributing]({{ '/contributing/' | relative_url }}) | build, test and the rules of the repository |

kernoid's specifications are its KPRs, in the repository's
[`kpr/`](https://github.com/kernoid/kernoid/tree/main/kpr) – starting with [KPR 0001: tenancy, events and
rights](https://github.com/kernoid/kernoid/blob/main/kpr/0001-data-and-event-model.md). The reasons behind kernoid –
why one core, why free software – are in the [whitepaper](https://github.com/kernoid/whitepaper).

## The name

```
Kern    German      → core
kerno   Esperanto   → core
kerno + id          → kernoid
kern0id, 0 as o     → kerno.id
kern0id, without 0  → kern.id
kernoid, OIDC       → OpenID Connect
```

*Kern* is German for core, and *kerno* is Esperanto for core. Both are in the wordmark `kern0id`: read the 0 as
an o and it says **kerno.id**, leave it out and it says **kern.id** – the core, with identity; the dot in the 0 is
the dot of the domain. kernoid joins the two: *kerno* and *id*. The *oid* also winks at OpenID Connect (OIDC), the
protocol kernoid logs people in with, and, as an aside, at mathematics: the kernel of a map, and *-oid* as in monoid –
kernel and monoid make kernoid.

kernoid is a project of falkOSS – Falcon Lake Open Source Software gUG (haftungsbeschränkt) i. G. Source code:
[kernoid/kernoid](https://github.com/kernoid/kernoid) (AGPL-3.0-or-later).
