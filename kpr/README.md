<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR – Kerna Protokola Regularo

kernoid's specifications – its protocols, its data model, its architecture – one document each. A KPR says what a
part is and what it does: its terms, its rules and its security considerations, without motivation or comparison
with other software. They are called **KPR**, *Kerna Protokola Regularo*: Esperanto for "the core's set of
protocol rules" (*regularo*, a set of rules, as the [Reta Vortaro](https://reta-vortaro.de) has it). A KPR is cited by
its number – KPR 0012 – and a part of it by its section: KPR 0012, 7. Documents of the IETF keep their own name: RFC
8628 is the IETF's, KPR 0003 is kernoid's.

Models and protocols have no names of their own: they are called by their document – "KPR 0016 Access", "KPR 0012
Streams" – and the crates that build them keep theirs. Identity is one of these parts, like mail or files; kernoid is
the whole.

Until 2026-12-20 these documents were called RFCs and lay in `rfcs/`; links to `rfcs/…` of older text are `kpr/…` now.
Text written before – the migrations, the changelog of released versions, the history – says "RFC 0012" for KPR 0012;
the numbers are the same.

| KPR | Title |
|---|---|
| [0001](0001-data-and-event-model.md) | Tenancy, events and rights |
| [0002](0002-mail-data-model.md) | Mail data model |
| [0003](0003-accounts-logins-services.md) | Accounts, logins and sessions |
| [0004](0004-calendars-and-contacts.md) | Calendars, contacts and tasks |
| [0005](0005-files.md) | Files |
| [0006](0006-end-to-end-encryption.md) | End-to-end and post-quantum encryption |
| [0008](0008-suite-and-building-blocks.md) | Architecture and embedding |
| [0012](0012-streams.md) | Spaces and streams |
| [0013](0013-signed-events.md) | Signed events, checkpoints and heads |
| [0015](0015-evidence.md) | Evidence packages and timestamps |
| [0016](0016-access.md) | Access: who may do what to which object |
| [0017](0017-search.md) | Search on the device |
| [0018](0018-jobs.md) | Jobs, schedules and runners |
| [0019](0019-notifications.md) | Notifications and push |
| [0020](0020-privacy.md) | Inventory, export, erasure, retention and holds |
| [0021](0021-limits.md) | Limits: meters, quotas and rate limits |
| [0022](0022-digital-credentials.md) | Digital credentials: verifying, issuing and holding |
| [0023](0023-federation-and-provisioning.md) | Federation and provisioning |
| [0024](0024-administration-configuration-modules.md) | Administration, configuration and modules |

Retired, their text now elsewhere – each file keeps a table of where its sections went, and its number is not given out
again: [0007](0007-push-notifications.md) (now in 0019), [0009](0009-kernoid-in-other-servers.md),
[0011](0011-app-kit.md) and [0014](0014-building-blocks-for-programs.md) (0008), [0010](0010-foundation.md) (0012, its
vaults 0006). Sections that moved out of a KPR that lives on leave a line there; the numbers of the sections that stay
do not change, so numbering may have gaps. `scripts/kpr_moves.py` is the table of all moves. File names stay when a
title changes, so that links from outside keep working.

A new KPR takes the next number and a file `nnnn-short-title.md` in this folder; changes to the protocol, the data
model or the licence go through one, publicly, and a KPR is changed with the code it describes (see
[CONTRIBUTING.md](../CONTRIBUTING.md)). The text is under CC BY 4.0.
