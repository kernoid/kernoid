---
title: Design
nav_order: 3.5
permalink: /design/
---

# Design

How kernoid is cut, and why it is cut this way. The words are explained in [Concepts]({{ '/concepts/' | relative_url }});
what each part does exactly is in the [KPRs](https://github.com/kernoid/kernoid/tree/main/kpr); what is not there yet is
in the [roadmap]({{ '/roadmap/' | relative_url }}). Why kernoid exists at all is in the
[whitepaper](https://github.com/kernoid/whitepaper).

## One set of objects

Every part of kernoid works with the same few objects, so nothing has to be synchronised inside it:

| Object | Is at the same time |
|---|---|
| account | login, mailbox, owner of calendars, contacts and files – whichever of them it needs to be |
| group | a collection of accounts, a mailing list, the one that is given rights to mailboxes, calendars and folders |
| shared mailbox | an address without a person (`info@`), worked with by those who have rights to it |
| drive | a store of files that belongs to the tenant and not to a person |
| service account | the login of a machine or a program, with a secret of its own and roles like anyone else |
| application | another service whose people log in through kernoid |

An account that is deactivated can no longer log in, read mail or open files, in one step.

## One program

Identity, mail, groupware, files and administration are parts of one program, not services that talk to each other. They
call the same code for rights and read the same tables. Configuration decides what a process does: one process for
everything, or groups of processes for the API, mail, IMAP, LDAP and background work, each scaled by itself
([Operations]({{ '/operations/' | relative_url }})). Processes keep no state of their own. An installation can also run only
some services, down to identity alone or a relay alone
([Building on kernoid]({{ '/building-on-kernoid/' | relative_url }})).

**Only PostgreSQL and a place for content** – S3-compatible object storage, or a folder on a single machine – are
required. Queues, coordination between processes and search run on PostgreSQL. Another service may be supported as an
option, but never become a requirement: each one is something an operator has to run, update and back up.

## The record of changes is the state

Identity and administration are stored as events, and the current state is derived from them. The audit log is therefore
not a separate feature that could miss something. Mail, calendars, contacts and files are data, kept in tables and object
storage: there are too many of them, and people have to be able to delete them.

## Modules and other services

What speaks an open standard needs no special support. kernoid's part in each case:

| Need | Standard | kernoid is |
|---|---|---|
| login to other services | OpenID Connect, SAML 2.0 | the provider that services log people in with, and itself a service of other identity providers – both protocols, both ways |
| accounts from a directory, and in other services | SCIM 2.0 | the server that a directory writes to, and the client that keeps people in connected services |
| a directory for older software | LDAP | a directory to read from |
| data in other programs | IMAP, JMAP, CalDAV, CardDAV, WebDAV | the server |

What connects kernoid to one particular outside service is a [module]({{ '/modules/' | relative_url }}). Modules are
maintained in this repository, compiled into the one program, tested and released with it, and off by default. No foreign
code is loaded at run time. Services that kernoid has no module for take part from outside, over the network, through
[webhooks]({{ '/administration/' | relative_url }}#webhooks) and the [API]({{ '/api/' | relative_url }}) with a service
account that may do only what it needs. The public events are named and versioned apart from the internal ones, so that the
data model can change without breaking anyone.

kernoid builds where being joined is the problem and connects where connecting works. So it is not an office suite:
documents, video and chat come from other free software. It is not a layer on top of separate servers either.

## Encryption

- **On the way:** TLS for every protocol, with a post-quantum key exchange preferred; MTA-STS and DANE between mail
  servers. Forwarded headers are believed only from proxies that are configured as trusted.
- **In storage:** content is encrypted with a key per tenant before it goes to object storage. The storage provider sees
  only ciphertext. The database itself is not encrypted by kernoid: that is the task of the storage below it.
- **End to end:** mail, folders, calendars and address books that not even the operator can read
  ([KPR 0006](https://github.com/kernoid/kernoid/blob/main/kpr/0006-end-to-end-encryption.md)). It is a setting,
  because other programs cannot read what is encrypted this way and the server cannot search it. Code that the browser loads
  from the server protects against everyone but the operator of that server; programs installed on the device do not have
  this gap.

## Why Rust

kernoid parses what strangers send it and keeps what an organisation must not lose. Rust rules out whole classes of memory
errors, the kind behind around 70 % of the serious security bugs in
[Chromium](https://www.chromium.org/Home/chromium-security/memory-safety/). One language also reaches from the server to
the core that the apps share.

## Licences

| Part | Licence | Why |
|---|---|---|
| server, web app, terminal app, operator | AGPL-3.0-or-later | whoever changes kernoid and offers it as a service shares the changes |
| the kit: SDKs, app packages, building blocks | MIT | any app and any program may use them, also in app stores |
| KPRs and documentation | CC BY 4.0 | anyone may implement the protocols; no client depends on kernoid's own apps |

The apps share no code with the server, only the protocol and the kit. Code from others keeps its licence and says where it
comes from; nothing under the Stalwart Enterprise License may enter, which `scripts/check-sel.sh` checks. What kernoid
took from Stalwart in the beginning and since replaced, and which concepts it follows from Zitadel, is in
[CREDITS.md](https://github.com/kernoid/kernoid/blob/main/CREDITS.md).
