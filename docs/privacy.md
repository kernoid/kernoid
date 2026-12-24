---
title: Privacy
nav_order: 4.8
permalink: /privacy/
---

# Privacy

kernoid can tell what it keeps about a person, hand it over, stop using it and erase it – in every service at once: the
account with its logins, mail, calendars and contacts, files, notifications and encrypted spaces. Which rules you follow,
and which periods and holds that means, is yours to decide; kernoid gives the functions
([KPR 0020](https://github.com/kernoid/kernoid/blob/main/kpr/0020-privacy.md)).

## Requests

| Kind | What happens |
|---|---|
| `export` | everything kept about the account in one ZIP file: mail as mbox, calendars, tasks and contacts as iCalendar and vCard with their attachments, files as they are, the rest as JSON, with a manifest. It can be fetched for 7 days. |
| `erase` | the account goes out of use at once; after a grace period of 14 days everything of it is erased for good |
| `restrict` | the account and what it keeps are out of use until released |
| `release` | ends a restriction |

**People** ask for their own export or erasure (`POST /v1/account/privacy/requests`, `requestMyPrivacy`), with a login not
older than 15 minutes, and for an erasure one that gave the account's own second factor, if it has one – in the web app under Account → Your data, where the archive is fetched, too. **Administrators** with `privacy.manage` ask for an account of their tenant – as long as they hold
every permission that account holds –, see all requests and withdraw them; fetching a person's archive needs a login not
older than 15 minutes, too (a service account's token does)
– in the web app under Administration → Privacy, which has everything below as well –, or over the API:

```sh
curl -X POST https://login.example.org/v1/privacy/requests -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{ "account": "<account id>", "kind": "export" }'
curl -o export.zip https://login.example.org/v1/privacy/requests/<id>/export -H "Authorization: Bearer $TOKEN"
```

A tenant can leave erasing to its administrators: `PUT /v1/privacy/own-requests` with `{ "erasure": false }`
(`setPrivacyOwnRequests`, `kernoid privacy own-requests <TENANT> --erasure false`). People then cannot ask for their own
erasure and are told to ask an administrator; what they asked for before goes on, and their export they can always ask
for. `GET /v1/account/privacy` (`myPrivacy`) says whether an account may ask, so that an app need not offer it.

Operators do the same with `kernoid privacy`. The worker begins with a request at once – the person
is logged out within seconds – and looks every five minutes for grace periods and holds that have ended.

**Mail to an account that is restricted, or waits for its erasure, is refused** (`550 5.2.1`), so that whoever wrote
learns of it at once; kernoid keeps none of it for later, also when the restriction ends or the erasure is withdrawn.

**An erasure cannot be undone** once its grace period is over. Until then, administrators withdraw it with
`POST /v1/privacy/requests/<id>/withdraw`, and the account is as it was. A request says whether that is still possible
(`can_withdraw`). **Without a grace period (`grace_days` 0) an erasure begins at once and cannot be withdrawn**;
`GET /v1/account/privacy` tells people how many days there are (`grace_days`).

### What an erasure takes, and what it leaves

It takes the person's own stores with everything in them – also what they shared with others, who have the grace period to
copy it. It leaves what lies in the stores of others: files on a drive, mail in a shared mailbox, messages the person
sent, entries in other people's calendars, task lists and address books. An encrypted space the person founded stays as long as
anybody else is in it.

[Webhooks]({{ '/administration/' | relative_url }}#webhooks) hear of an erasure as `account.erased`, with the account's id and nothing
else: services outside that keep something about the person have to erase it themselves.

Refused are the last administrator of a tenant or of the instance, and accounts that are no person's: drives, shared
mailboxes and service accounts are [deleted]({{ '/administration/' | relative_url }}#deleting-accounts-and-tenants) as such. An account an
administrator deletes is erased the same way, but without a grace period, since it had to be deactivated before; its
request is in the list like the others and cannot be withdrawn.

What remains is a record without the person's name (`GET /v1/privacy/erasures`), and a list by which `kernoid migrate`
erases them again after an old backup was restored ([Operations]({{ '/operations/' | relative_url }})). Copies in the
backups themselves are gone when the backups are.

## Periods

`GET` and `PUT /v1/privacy/periods`: how long an erasure can be withdrawn (`grace_days`; with 0 it begins at once and cannot be), how
long an export can be fetched (`link_days`), and by when each kind of request is to be done (`erase_due_days` …) – requests
that near their date are listed as `due_soon`, those past it as `overdue`.

## Holds

A hold keeps an account, a kind of data in the whole tenant, or one object from being deleted for good until it ends or
is lifted: `POST /v1/privacy/holds` with `account`, `kind` or `object`, a `reason` and perhaps an `end`.
`GET /v1/privacy/kinds` lists the kinds, with where each lies: `server`, or `end_to_end` for what the server cannot read.
An `object` is an email, a thread, a mailbox, a file, a folder, a vault, a calendar, a task list, an address book, an
entry of one, or a space, by the id JMAP shows for it; a hold on one of those that contain others covers what is in it.
The list of holds shows such an object by its id and its kind (`object_kind`), not by its
name or whose it is. `DELETE /v1/privacy/holds/<id>` lifts a hold.

- **An erasure** takes what is not held; the rest stays, out of use, and is erased when the hold ends. The trash is not
  emptied by its retention meanwhile.
- **People and programs** can still move what is held to the trash, but not delete it: apps, mail programs and DAV
  clients are told that a hold is in force, and no more. In a mail program, deleted messages seem to come back.
- **Files** can be overwritten; every version there was stays, and counts towards the quota.
- **Events, tasks and contacts** can be changed, and what they were before is not kept: export them when you set the hold
  if you need their state.

## Retention

`PUT /v1/privacy/retention/<kind>` with `maximum_days` empties `mail.trash`, `mail.junk` and `files.trash` – the same
settings as under [Mail]({{ '/mail/' | relative_url }}) and [Files]({{ '/files/' | relative_url }}). Rules of other kinds
are for programs, which read and apply them themselves. `DELETE` removes a rule.

Requests, holds, rules, periods and what people may ask for answer with an `ETag`; sent back as `If-Match`, a change is refused if someone else was
faster ([Administration API]({{ '/api/' | relative_url }})).

## Consents

A tenant publishes the texts its programs ask people to agree to (`POST /v1/privacy/consent-texts`); a changed text is a
new version. People agree or withdraw themselves (`/v1/account/privacy/consents`; in the web app under Account → Your data), or someone with `privacy.manage`
records it, with the name of who decided for them. Every decision is kept with its time.
