---
title: Notifications
nav_order: 5.6
permalink: /notifications/
---

# Notifications

kernoid tells people things – files added through a link, and whatever programs built on kernoid have to say: "an
approval is waiting", "a ticket is yours". Every notice lands in the person's inbox; push and mail follow as the
person, the tenant and the kind of notice decide. The design is
[KPR 0019](https://github.com/kernoid/kernoid/blob/main/kpr/0019-notifications.md).

## For people

The inbox and the preferences are the account's: `GET /v1/account/notifications` (`unread`, `archived`, `position`,
`limit`), `PUT`/`DELETE /v1/account/notifications/{id}` (`isRead`, `isArchived`),
`GET`/`PUT /v1/account/notification-preferences` – with a session or an app token, the same in GraphQL
(`notifications`, `markNotification`, `setNotificationPreference` …) and over JMAP with the capability
`https://kernoid.dev/jmap/notifications` (`Notification/get`, `/changes`, `/query`, `/set`;
`NotificationPreference/get`, `/set`). The Rust SDK wraps them in `kernoid_client::notifications`.
kernoid's apps have the inbox behind a bell – on a phone behind the account.

A preference names a program and a kind – empty for every one – and says:

| Field | Meaning |
|---|---|
| `channels` | besides the inbox: `push`, `mail` |
| `delivery` | `{"every": "now"}`, `{"every": "hourly"}`, `{"every": "daily", "at": "08:00"}`, `{"every": "weekly", "day": "monday", "at": "08:00"}` – collections are for mail; push says at once that the inbox changed |
| `quiet` | `{"start": "22:00", "end": "07:00"}`: nothing but urgent notices in between |
| `timeZone` | an IANA name; UTC if unknown |

Mail and push are sent at least once: if a worker of kernoid stops at the wrong moment, a mail may come a second time,
with the same `Message-ID`.

Mail carries a one-click unsubscribe (RFC 8058) for its kind. Security notices always go by mail and cannot be
switched off. A preference for a kind the organisation made mandatory cannot leave out the channels it requires (`403`);
`kinds` names them as `required`. One for every kind can: it holds for the others.

## For tenants

A tenant's administrators set defaults with the same fields, and two of their own: `mandatory` (people cannot switch
the kind off) and `mailText` (`false`: mail names only the program and links to the inbox). `GET`/`PUT
/v1/tenant/notify/defaults` reads them with `directory.read` and sets them with `tenant.notify.manage`; each change is
an event of the tenant. Only kinds whose program allows it can be mandatory (`mayBeMandatory`): a default that would make
none is refused, one for a whole program holds for those of its kinds that can.

## For programs

A program is a project of a tenant. It sends as a [service account]({{ '/login/' | relative_url }}#service-accounts)
holding the project role `notify`: a tenant administrator adds the role to the project, makes the service account and
a secret, and gives it the role. The program takes a token with the client credentials grant and sends with it:

```sh
TOKEN=$(curl -s -u "$SERVICE_ACCOUNT:$SECRET" https://login.example.org/oauth/v2/token \
  -d grant_type=client_credentials -d "scope=urn:kernoid:project:id:$PROJECT" | jq -r .access_token)
curl -H "authorization: Bearer $TOKEN" https://login.example.org/v1/notify/kinds -H 'content-type: application/json' \
  -d '{"kinds": [{"name": "ticket.assigned", "title": {"en": "Tickets assigned to you", "de": "Ihnen zugewiesene Tickets"},
                  "channels": ["push"], "group": {"en": "{n} tickets", "de": "{n} Tickets"}}]}'
curl -H "authorization: Bearer $TOKEN" https://login.example.org/v1/notify/notices -H 'content-type: application/json' \
  -d '{"recipient": "<account id>", "kind": "ticket.assigned", "subject": "ticket:42",
       "texts": {"en": {"title": "Ticket 42 is yours"}}, "link": "https://tickets.example.org/t/42"}'
```

A kind says:

| Field | Meaning |
|---|---|
| `name` | its technical name: lowercase letters, digits, `.`, `_`, `-` |
| `title` | optional: what people choose it by in their preferences, by language, at least `en`; one line of up to 200 bytes. Without it they see the program's name and `name` |
| `channels`, `delivery`, `urgency` | what holds unless the tenant or the person says otherwise |
| `mayBeMandatory` | whether a tenant may make it mandatory |
| `group` | the text for several of them in one mail, by language, at least `en`; `{n}` is their number |

Recipients are accounts of the project's tenant or of tenants that granted the project; links are https on the hosts
of the project's applications. A notice with the same kind and subject as one not yet delivered replaces it. A device
may send content sealed to the person (`"sealed": {"form": "openpgp", "bytes": "<base64url>"}`); kernoid stores and
routes it without reading it. The same in GraphQL: `declareNotificationKinds`, `sendNotification`.
