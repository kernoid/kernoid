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
| something that reacts to changes of accounts and groups | [webhooks](#hear-of-administrative-events-webhooks) |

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
- **An answer to the person's device** – to a scheme of the app's own, to `localhost` or a loopback address, with
  `https` and in development, too – is confirmed by the person at every login, even if they are logged in at kernoid already
  ([why]({{ '/login/' | relative_url }}#logins-of-programs-on-a-device)). Renewing tokens asks nothing.
- **Not your own app?** Have the administrator switch on `consent_required`: people then agree before
  the first login even if it only wants to know who they are ([Application options]({{ '/login/' | relative_url }}#application-options)).

The answer's `id` is the app's **client id**. It is no secret.

An app for people of many kernoids has a client id at each of them: ask for the address of their kernoid and the id.
There is no registry across installations.

## Scopes

Ask for as little as the app needs. The person, and whoever runs their kernoid, see what it asks for: for
`urn:kernoid:data`, `urn:kernoid:data:tasks`, `mail` and `offline_access` the person agrees at the first login, always –
and again if the app asks for more. If they withdraw it, renewing the tokens fails with `invalid_grant`: log in again.

| Scope | Gives |
|---|---|
| `openid` | the account's id, `sub` – the SDK always asks for it |
| `profile`, `email` | name, login name, address – from userinfo, not in the ID token (`kernoid-auth` fetches them at the login) |
| `urn:kernoid:data` | all the account's data over JMAP, CalDAV, CardDAV and WebDAV, and its everyday settings |
| `urn:kernoid:data:tasks` | its tasks over JMAP, and nothing else ([KPR 0004](https://github.com/kernoid/kernoid/blob/main/kpr/0004-calendars-and-contacts.md), 13.6) |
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
| tasks | [Tasks]({{ '/calendars/#tasks' | relative_url }}), [KPR 0004](https://github.com/kernoid/kernoid/blob/main/kpr/0004-calendars-and-contacts.md), 10 to 21 |

- **Several accounts.** What others share with the person, and the tenant's drives, are further accounts of the session.
  `primaryAccounts` names the person's own.
- **Limits** are in the session under `urn:ietf:params:jmap:core`. The SDK keeps to them.
- **Encrypted data.** Mail, calendars and files may be end-to-end encrypted. kernoid then has no more than ciphertext to
  give; these two SDKs do not decrypt it.
- **Older protocols:** the same token (`urn:kernoid:data`) works for CalDAV, CardDAV and WebDAV; for IMAP and SMTP there
  is the scope `mail`.

### People with any address, and their tasks

An app for tasks whose people come from anywhere needs no mailboxes in kernoid. Once, the operator and the tenant's
administrator see to this:

1. **kernoid can send mail**: whoever registers gets a code by email. The operator sets `mail.notification_from`, and the
   way out – kernoid's own SMTP, or without the service `mail` a relay (`mail.notification_relay`,
   [Configuration]({{ '/configuration/' | relative_url }})). Without it people can only register through an identity
   provider.
2. **Registration** is open, and the instance names the tenant for people without an address of its own
   (`PUT /v1/tenant/registration`, `PUT /v1/instance/registration-tenant`), or a provider to sign in with allows
   registering ([Login]({{ '/login/' | relative_url }})).
3. **Everybody gets calendars** – tasks are part of them:
   `PUT /v1/tenant/service-policies/calendars` with `{"assign": "all", "approval": false}`. Accounts that exist already
   are given the service one by one.
4. Your app asks for the scopes `openid urn:kernoid:data:tasks`.

Whoever registers then has a task list at the first login. In a calendar program the same tasks show over CalDAV, with an
app password. Reminders by email go to the address the person confirmed.

### Keep a task's state in your own program

A program that manages tasks elsewhere – tickets, projects – keeps its reference in the task itself, under its
project's id in `kernoid:external`: its own id, status, link and a few values. It can ask for its tasks with the filter
`external`. Everyone who may read the task reads the entry, so nothing confidential belongs in it (KPR 0004, 20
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
connecting names all current states, the later ones only what moved – so after a break nothing is missed. That goes for
mail, calendars, contacts, files and notifications, your user's own and what others share with them. Then ask `<Type>/changes` with the last state you
have; it may answer in pages (`hasMoreChanges`) or say `cannotCalculateChanges`, which means: fetch everything again.

The stream ends with the login: when the access token it was opened with runs out or is revoked, when your user logs
out or withdraws the consent – and when the server restarts. Open it again with a fresh token; the SDKs do.

### Wake a closed app

The stream works while the page or the app is open. A closed one is woken with Web Push, for the same types; the SDKs do
not wrap it. In short – [KPR 0019](https://github.com/kernoid/kernoid/blob/main/kpr/0019-notifications.md), 10 is the
whole of it:

1. Your service worker subscribes at the browser's push service, with kernoid's public key: `applicationServerKey` of the
   session's capability `https://kernoid.dev/jmap/web-push`.
2. The app makes a `PushSubscription` of that at kernoid. It belongs to the login, so there is no `accountId`:

   ```ts
   const registration = await navigator.serviceWorker.ready;
   const { capabilities } = await client.session();
   const { applicationServerKey } = capabilities["https://kernoid.dev/jmap/web-push"] as { applicationServerKey: string };
   const pushed = await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey });
   const { keys } = pushed.toJSON();
   await client.call("PushSubscription/set", {
     create: { new: { deviceClientId, url: pushed.endpoint, keys, types: ["CalendarEvent"] } },
   });
   ```

3. kernoid pushes a `PushVerification` at once. The service worker hands its `verificationCode` back –
   `PushSubscription/set` with `update` –; before that nothing else is sent.
4. Then a `StateChange` arrives whenever something moved: ids and states, no content. Ask `/changes` for the rest.

A subscription is seen by the login of your app that made it, and ends with it; it lasts 7 days: renew it at each start. An Android app does the same with the endpoint it has from
UnifiedPush. Push through Apple or Google goes through the operator's own set-up.

## Without a person: service accounts

Something that acts on its own – a job, an integration – uses a [service account]({{ '/login/' | relative_url }}#service-accounts):
no password, no mailbox, secrets that can be replaced, access tokens by the client credentials grant. It is for servers;
a service account's secret never belongs in an app.

- **For a project:** its tokens carry the roles of one project: for your own API, for sending
  [notifications]({{ '/notifications/' | relative_url }}#for-programs), for runners of jobs, for reading
  [who has access](#show-who-has-access).
- **Administering kernoid** – creating accounts, groups, applications – with a service account that holds a role to
  administer, and the scope `urn:kernoid:admin` ([Administration]({{ '/administration/' | relative_url }}#programs-that-administer)).

To write to a person's data from a server, let the person log in to your app once with `offline_access` and
`urn:kernoid:data`. There is no access to everyone's data for a service account.

## Show who has access

A program's service account reads who holds which role in the program's own project once an administrator gave it the project role
`kernoid.access.read` ([Administration]({{ '/administration/' | relative_url }}#programs-that-show-who-has-access)). It
needs no permission in the tenant:

```sh
TOKEN=$(curl -s -u "$SERVICE_ACCOUNT:$SECRET" https://login.example.org/oauth/v2/token \
  -d grant_type=client_credentials -d "scope=urn:kernoid:project:id:$PROJECT" | jq -r .access_token)
curl -H "authorization: Bearer $TOKEN" 'https://login.example.org/v1/program/access?limit=100'
```

```json
{
  "items": [
    {
      "id": "0199a1c2-…", "kind": "person", "display_name": "Ada", "active": true, "email": null,
      "roles": [
        { "role": "admin", "direct": true, "groups": [] },
        { "role": "viewer", "direct": false, "groups": [{ "id": "0199a1c3-…", "name": "Operations" }] }
      ]
    }
  ],
  "next": null
}
```

- One entry per account, people and service accounts (`"kind": "service"`) – your own, too. `id` is the `sub` of its
  tokens. `active` is false while the account is deactivated; it keeps its roles.
- `groups` names the groups that give the role. That an account is in others is not said.
- `email` is null unless the service account also holds `kernoid.access.email`. Ask for that only if you show or use
  addresses.
- At most 500 at a time; ask again with `next` as `cursor` until it is null.
- `401`: no valid token. `403`: the role was not given, or taken back. Show that, rather than an empty list.
- Only accounts of the service account's own tenant are in it.

In Rust, `kernoid-auth` does all of it – the token, renewing it, the pages:

```rust
use kernoid_auth::program::{Program, ProgramError, Settings};

async fn who_has_access(program: &Program) -> Result<(), ProgramError> {
    for member in program.access(1000).await? {
        let roles: Vec<&str> = member.roles.iter().map(|held| held.role.as_str()).collect();
        println!("{}: {}", member.display_name, roles.join(", "));
    }
    Ok(())
}
```

`Settings` are `issuer`, `client_id` (the service account), `client_secret` and `project`. Make one `Program` and keep it: it
holds the token. Ask when somebody opens the page, and only for those who may see it in your program.

## Hear of administrative events: webhooks

A tenant's administrator (permission `webhooks.manage`) or a [program that administers]({{ '/administration/' | relative_url }}#programs-that-administer)
enters your service's address and the events it wants – an account added or deactivated, a group's members changed –, at
most 20 per tenant:

```sh
curl -H "authorization: Bearer $SESSION" -H 'content-type: application/json' \
  -d '{ "name": "Directory", "url": "https://app.example.org/kernoid", "events": ["account.added", "account.deactivated"] }' \
  https://login.example.org/v1/webhooks
```

The answer holds the webhook's `secret` (`whsec_…`), this once. Or give one in the request – `whsec_` and base64 of 32
to 64 random bytes –, and a lost answer loses nothing. `GET /v1/webhook-event-types` lists the types; `["*"]` takes
them all. The operator has the same as `kernoid webhooks add`, also for all tenants of an instance. kernoid then posts:

```json
{
  "type": "account.deactivated",
  "timestamp": "2027-01-12T09:30:00Z",
  "data": {
    "instance": "…", "tenant": "…", "aggregate": { "type": "account", "id": "…" }, "sequence": 7, "actor": "…",
    "related": []
  }
}
```

Only ids, never names or addresses: ask the API for the rest, with your own rights. Changes of mail, events, files and
tasks do not come this way – those are [push](#hear-of-changes).

Deliveries follow [Standard Webhooks](https://www.standardwebhooks.com) 1.0.0, for which there are libraries in many
languages; in Rust it is `kernoid_crypt::webhook`, in TypeScript `verifyWebhook`. A whole receiver
([`receiver.mjs`](https://github.com/kernoid/kernoid/tree/main/kit/ts/examples/webhooks), which the SDK's tests run):

```js
// A service that hears of kernoid's administration: WEBHOOK_SECRET=whsec_… node receiver.mjs
import { createServer } from "node:http";
import { verifyWebhook, WebhookError } from "@kernoid/sdk";

const seen = new Set(); // In a real service: a table, kept for a few days.

const server = createServer(async (request, response) => {
  const answer = (status) => response.writeHead(status).end();
  if (request.method !== "POST") return answer(405);
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 8192) return answer(413); // kernoid sends at most 4 KiB.
    chunks.push(chunk);
  }
  try {
    // The bytes as they came – JSON parsed and written again has another signature.
    const { id, event } = await verifyWebhook(request.headers, Buffer.concat(chunks), process.env.WEBHOOK_SECRET);
    if (!seen.has(id)) {
      seen.add(id);
      // Note it down, answer, and do the work afterwards.
      console.log(event.type, event.data.aggregate.type, event.data.aggregate.id);
    }
    answer(204);
  } catch (error) {
    if (!(error instanceof WebhookError)) console.error(error);
    answer(error instanceof WebhookError ? 401 : 500);
  }
});
server.listen(Number(process.env.PORT ?? 3000), "127.0.0.1", () => console.log("listening", server.address().port));
```

- **Answer `2xx` within 15 seconds** and do the work afterwards. Anything else is tried again, ten times over about two
  days; `410` switches the webhook off. Redirects are not followed.
- **The same event may come twice.** Remember the `webhook-id`.
- **Order** holds for events about the same thing, by `sequence`; not between different ones.
- **The address has to be `https` and public**, unless the operator allows private networks (`outbound.allow_private_networks`).
- **Try it:** `POST /v1/webhooks/{id}/test` sends a `webhook.test`; `GET /v1/webhooks/{id}/deliveries` shows what came of
  each delivery of the last 30 days, and `POST …/deliveries/{delivery}/redeliver` sends one again.
- **A new secret:** `POST /v1/webhooks/{id}/secret`. For 24 hours – or as many as you say, `{"overlap_hours": 72}` – the
  former one signs as well, so replace it in your service in the meantime.
- **If your service stays away**, kernoid stops sending (`"state": "failing"`) and tells the administrators. Events are
  still collected; `PATCH /v1/webhooks/{id}` with `{"on": true}` goes on where it stopped. What waits longer than 30 days
  is lost, so then compare with the API.

## Before you go live

- Your real address is registered as redirect URI; those on `localhost` are gone from the production registration.
- The app asks for the smallest scope that does.
- It copes with a login that ends: a new password, an administrator, a long absence (`LoginRequiredError`, `LoginRequiredException`).
- It says what it could not save.
- A strict [Content-Security-Policy](https://developer.mozilla.org/docs/Web/HTTP/CSP) with kernoid in `connect-src`:
  a script that gets into your page can do whatever your token can. Never put text or HTML from mail or tasks into the
  page unescaped.
