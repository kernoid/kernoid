---
title: Connect your app
nav_order: 5.4
permalink: /connect-your-app/
---

# Connect your app

You have an app, a program or a service, and people who use kernoid. This page takes you from there to an app that logs
them in, works with their data and hears of changes. The examples use the [TypeScript SDK]({{ '/sdk/' | relative_url }}) for web
apps and the [Flutter SDK]({{ '/flutter/' | relative_url }}), which have the same parts under the same names; everything
underneath is a public standard – OpenID Connect and JMAP –, so any language and library will do.

What is marked **OPEN** is specified but not built yet.

| You build | Use |
|---|---|
| a web app that only needs to know who is there | [the login](#log-people-in) |
| a web app on people's mail, calendars, files, tasks | the login with a [scope for data](#scopes), then [JMAP](#work-with-the-persons-data) |
| an app for desktops or phones | the same, with the [Flutter SDK]({{ '/flutter/' | relative_url }}) |
| a variant of kernoid's own app | the [app kit]({{ '/app-kit/' | relative_url }}) |
| a program with a server of its own | `kernoid-auth` in Rust ([Building on kernoid]({{ '/building-on-kernoid/' | relative_url }})), any OpenID Connect library otherwise |
| something that runs without a person | a [service account](#without-a-person-service-accounts) |
| something that reacts to changes of accounts and groups | [webhooks](#hear-of-administrative-events-webhooks) (OPEN) |

A complete small example is the to-do app – login, tasks, live changes –, once
[in TypeScript](https://github.com/kernoid/kernoid/tree/main/kit/ts/examples/todo) without a framework and once
[in Flutter](https://github.com/kernoid/kernoid/tree/main/kit/flutter/kernoid_sdk/example).

## Register the application

An application belongs to a **project** of a tenant. Whoever administers the tenant registers it (permissions
`projects.manage` and `applications.manage`) – in the web app's administration, with the CLI, or over the API:

```sh
curl -H "authorization: Bearer $SESSION" -H 'content-type: application/json' \
  https://kernoid.example.org/v1/applications -d '{
    "project": "<project>", "name": "To do", "kind": "public",
    "redirect_uris": ["https://todo.example.org/", "http://localhost:5173/"],
    "post_logout_redirect_uris": ["https://todo.example.org/", "http://localhost:5173/"]
  }'
```

- **`public` or `confidential`?** An app that runs at the person's – in the browser, on a phone – cannot keep a secret:
  it is `public`. Only a program on a server of yours is `confidential` and gets a secret, shown once.
- **Redirect URIs** match exactly, to the last `/`. `https` only; `http` for `localhost` and loopback addresses. Of
  `127.0.0.1` and `[::1]` any port matches, for desktop apps; `localhost` needs the port registered. An app on a phone or
  a Mac takes a scheme of its own with a dot in it, its application id: `org.example.todo:/login`. The Flutter SDK's
  page lists [which system needs which]({{ '/flutter/' | relative_url }}#logging-in).
- **Not your own app?** Have the administrator switch on `consent_required`: people then see what it asks for before
  they agree ([Application options]({{ '/login/' | relative_url }}#application-options)).

The answer's `id` is the app's **client id**. It is no secret.

An app for people of many kernoids has a client id at each of them: ask for the address of their kernoid and the id.
There is no registry across installations.

## Scopes

Ask for as little as the app needs. The person, and whoever runs their kernoid, see what it asks for.

| Scope | Gives |
|---|---|
| `openid` | the account's id, `sub` – the SDK always asks for it |
| `profile`, `email` | name, login name, address – from userinfo, not in the ID token |
| `urn:kernoid:data` | all the account's data over JMAP, CalDAV, CardDAV and WebDAV, and its everyday settings |
| `urn:kernoid:data:tasks` | its tasks over JMAP, and nothing else – **OPEN** ([KPR 0004](https://github.com/kernoid/kernoid/blob/main/kpr/0004-calendars-and-contacts.md), 13.6) |
| `offline_access` | a login that outlives the person's session at kernoid; the application has to be allowed to |

Keep `sub` as the person's key, never their address: addresses change. What an access token was granted is in the token
answer's `scope` (`BrowserLogin.scopes`, `AppLogin.scopes`) – it may be less than the app asked for.

## Log people in

```ts
import { BrowserLogin } from "@kernoid/sdk";

const login = new BrowserLogin({
  issuer: "https://kernoid.example.org",
  clientId: "<client id>",
  redirectUri: `${location.origin}/`,
  postLogoutRedirectUri: `${location.origin}/`,
  scopes: ["urn:kernoid:data"],
});

await login.start();                                  // when the page loads
loginButton.onclick = () => login.login();            // to kernoid and back
logoutButton.onclick = () => login.logout();
```

```dart
import 'package:kernoid_sdk/kernoid_sdk.dart';

final login = AppLogin(
  issuer: Uri.parse('https://kernoid.example.org'),
  clientId: '<client id>',
  scheme: 'org.example.todo',
  scopes: ['urn:kernoid:data'],
);

await login.start();                                  // when the app starts
await login.login();                                  // on a button: kernoid's login in the system's browser
await login.logout();
```

The person logs in at their kernoid, with whatever it asks of them – password, passkey, second factor, another
provider. The app never sees any of it. [Where the tokens are kept]({{ '/sdk/' | relative_url }}#where-the-tokens-are-kept)
is worth a thought in a browser; on other systems the Flutter SDK takes the key store.

With another library: authorization code flow with PKCE (`S256`, required), discovery at
`/.well-known/openid-configuration`, no client secret. Two things to know:

- **Refresh tokens are replaced at every use, and one used twice ends the login.** Never renew in two tabs at the same
  time, and never retry with a token that was answered.
- Access tokens and ID tokens live an hour.

## Work with the person's data

JMAP ([RFC 8620](https://www.rfc-editor.org/rfc/rfc8620)) is one API for mail, calendars, contacts, files and tasks. It
answers requests from any origin (CORS) as long as they carry the token in `Authorization`; cookies are not used.

```ts
import { CALENDARS, JmapClient } from "@kernoid/sdk";

const client = new JmapClient({ server: "https://kernoid.example.org", auth: login });
const accountId = await client.account(CALENDARS);
const { id } = await client.create("CalendarEvent", accountId, {
  calendarIds: { [calendar]: true },
  title: "Planning",
  start: "2027-01-12T10:00:00",
  timeZone: "Europe/Berlin",
  duration: "PT1H",
});
```

```dart
final client = JmapClient(server: Uri.parse('https://kernoid.example.org'), auth: login);
final account = await client.account(calendarsCapability);
final event = await client.create(CalendarEvent.type, account, CalendarEvent.draft(
  calendarId: calendar,
  title: 'Planning',
  start: '2027-01-12T10:00:00',
  timeZone: 'Europe/Berlin',
  duration: 'PT1H',
));
```

By hand: `GET /.well-known/jmap` gives the session – addresses, accounts, limits –, and method calls go to its `apiUrl`:

```sh
curl -L -H "authorization: Bearer $TOKEN" https://kernoid.example.org/.well-known/jmap
curl -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' https://kernoid.example.org/jmap/api -d '{
  "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
  "methodCalls": [["Mailbox/get", {"accountId": "<account>", "ids": null}, "0"]]
}'
```

| Data | Described in |
|---|---|
| mail | RFC 8621, [Mail]({{ '/mail/' | relative_url }}) |
| calendars, contacts | JMAP for Calendars and RFC 9610, [Calendars and contacts]({{ '/calendars/' | relative_url }}) |
| files | JMAP FileNode, [Files]({{ '/files/' | relative_url }}) |
| tasks (**OPEN**) | [KPR 0004](https://github.com/kernoid/kernoid/blob/main/kpr/0004-calendars-and-contacts.md), 10 to 21 |

- **Several accounts.** What others share with the person, and the tenant's drives, are further accounts of the session.
  `primaryAccounts` names the person's own.
- **Limits** are in the session under `urn:ietf:params:jmap:core`. The SDK keeps to them.
- **Encrypted data.** Mail, calendars and files may be end-to-end encrypted. kernoid then has no more than ciphertext to
  give; these two SDKs do not decrypt it.
- **Older protocols:** the same token (`urn:kernoid:data`) works for CalDAV, CardDAV and WebDAV; for IMAP and SMTP there
  is the scope `mail`.

### Keep a task's state in your own program

A program that manages tasks elsewhere – tickets, projects – keeps its reference in the task itself, under its
project's id in `kernoid:external`: its own id, status, link and a few values. It can ask for its tasks with the filter
`external`. Everyone who may read the task reads the entry, so nothing confidential belongs in it. **OPEN** (KPR 0004, 20
and 21).

## Hear of changes

Do not poll. Open the event stream and fetch what changed when it says so:

```ts
const events = client.sync("CalendarEvent", accountId);
await events.pull();
client.listen({ types: ["CalendarEvent"], onChange: () => void events.pull() });
```

```dart
final events = client.sync(CalendarEvent.type, account);
await events.pull();
client.listen(types: [CalendarEvent.type], onChange: (_) => events.pull());
```

A browser's `EventSource` cannot send an `Authorization` header, and neither can `WebSocket`, so an app of another
origin reads the stream with `fetch`, as the SDK does. By hand: `GET /jmap/eventsource?types=*&closeafter=no&ping=60`
with the header; each `state` event names the types that changed and their new states, and the first one after
connecting names the current states – so after a break nothing is missed. Then ask `<Type>/changes` with the last state you
have; it may answer in pages (`hasMoreChanges`) or say `cannotCalculateChanges`, which means: fetch everything again.

The stream works while the page or the app is open. Web Push to a closed page (JMAP `PushSubscription`, RFC 8291) is
there on the server, but the SDKs do not wrap it. Push for phone apps goes through the operator's own set-up.

## Without a person: service accounts

Something that acts on its own – a job, an integration – uses a [service account]({{ '/login/' | relative_url }}#service-accounts):
no password, no mailbox, secrets that can be replaced, access tokens by the client credentials grant. It is for servers;
a service account's secret never belongs in an app.

- **Today** its tokens carry the roles of one project: for your own API, for sending
  [notifications]({{ '/notifications/' | relative_url }}#for-programs), for runners of jobs.
- **Administering kernoid** – creating accounts, groups, applications – with a service account and the scope
  `urn:kernoid:admin`: **OPEN** ([KPR 0024](https://github.com/kernoid/kernoid/blob/main/kpr/0024-administration-configuration-modules.md), 6).
  Until then the [API]({{ '/api/' | relative_url }}) takes an administrator's session.

To write to a person's data from a server, let the person log in to your app once with `offline_access` and
`urn:kernoid:data`. There is no access to everyone's data for a service account.

## Hear of administrative events: webhooks

**OPEN** – not built yet; this is what [KPR 0024](https://github.com/kernoid/kernoid/blob/main/kpr/0024-administration-configuration-modules.md),
3 specifies.

A tenant's administrator (permission `webhooks.manage`) enters your service's address and the events it wants – an
account added or deactivated, a group's members changed –, under `/v1/webhooks`, at most 20 per tenant. kernoid then posts:

```json
{
  "type": "account.deactivated",
  "timestamp": "2027-01-12T09:30:00Z",
  "data": {
    "instance": "…", "tenant": "…", "aggregate": { "type": "account", "id": "…" }, "sequence": 7, "actor": "…"
  }
}
```

Only ids, never names or addresses: ask the API for the rest, with your own rights. Changes of mail, events, files and
tasks do not come this way – those are [push](#hear-of-changes).

Deliveries follow [Standard Webhooks](https://www.standardwebhooks.com) 1.0.0, for which there are libraries in many
languages. In TypeScript, on your server, it is this much:

```ts
/** `body`: the bytes as they came, before any parsing. `secret`: `whsec_…`, shown once when the webhook was made. */
async function isGenuine(headers: Headers, body: string, secret: string): Promise<boolean> {
  const id = headers.get("webhook-id") ?? "";
  const time = headers.get("webhook-timestamp") ?? "";
  if (!(Math.abs(Date.now() / 1000 - Number(time)) < 300)) return false;
  const bytes = (text: string) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  const algorithm = { name: "HMAC", hash: "SHA-256" };
  const key = await crypto.subtle.importKey("raw", bytes(secret.replace("whsec_", "")), algorithm, false, ["verify"]);
  const signed = new TextEncoder().encode(`${id}.${time}.${body}`);
  // Two signatures while a secret is being replaced.
  for (const signature of (headers.get("webhook-signature") ?? "").split(" ")) {
    const [version, value = ""] = signature.split(",");
    if (version === "v1" && (await crypto.subtle.verify("HMAC", key, bytes(value), signed))) return true;
  }
  return false;
}
```

- **Answer `2xx` within 15 seconds** and do the work afterwards. Anything else is tried again, ten times over about three
  days; `410` switches the webhook off. Redirects are not followed.
- **The same event may come twice.** Remember the `webhook-id`.
- **Order** holds for events about the same thing, by `sequence`; not between different ones.
- The address has to be `https` and public.

## Before you go live

- Your real address is registered as redirect URI; those on `localhost` are gone from the production registration.
- The app asks for the smallest scope that does.
- It copes with a login that ends: a new password, an administrator, a long absence (`LoginRequiredError`, `LoginRequiredException`).
- It says what it could not save.
- A strict [Content-Security-Policy](https://developer.mozilla.org/docs/Web/HTTP/CSP) with kernoid in `connect-src`:
  a script that gets into your page can do whatever your token can. Never put text or HTML from mail or tasks into the
  page unescaped.
