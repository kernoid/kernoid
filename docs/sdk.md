---
title: TypeScript SDK
nav_order: 5.5
permalink: /sdk/
---

# TypeScript SDK

`@kernoid/sdk` (in [`kit/ts`](https://github.com/kernoid/kernoid/tree/main/kit/ts), MIT) is for web apps on kernoid:
logging people in, reading and changing their data over JMAP, keeping a copy in step, hearing of changes – and building
a login UI of one's own. It has no runtime dependencies, comes as ES modules with strict types, and uses web standards
only: made for current browsers, tested in Node 24 or later.

New here? [Connect your app]({{ '/connect-your-app/' | relative_url }}) goes through it from the start, and the
[to-do app](https://github.com/kernoid/kernoid/tree/main/kit/ts/examples/todo) shows it at work. For apps on phones and desktops there is the
[Flutter SDK]({{ '/flutter/' | relative_url }}) with the same parts.

The package is on npm: `npm install --save-exact @kernoid/sdk`.

| Class | For |
|---|---|
| `BrowserLogin` | a web app's login: redirects, tokens kept and renewed |
| `JmapClient` | mail, calendars, contacts, files, tasks |
| `OidcClient` | the login's protocol alone, for those who keep tokens themselves |
| `LoginClient` | kernoid's session API, for login UIs and account pages |

## Logging in

Register the app as a **public** application with its redirect URI
([how]({{ '/connect-your-app/' | relative_url }}#register-the-application)).

```ts
import { BrowserLogin } from "@kernoid/sdk";

const login = new BrowserLogin({
  issuer: "https://login.example.org",
  clientId: "<the application's id>",
  redirectUri: `${location.origin}/`,
  postLogoutRedirectUri: `${location.origin}/`,
  scopes: ["urn:kernoid:data"],
});

// Once, when the page loads: completes a login if this is its callback, or finds the one kept.
const { loggedIn, appState } = await login.start();
if (!loggedIn) await login.login({ appState: location.pathname });
```

| Member | Does |
|---|---|
| `start()` | completes or restores the login; takes the code out of the address bar; throws an `OidcError` if it was declined (`access_denied`) |
| `login({ prompt, maxAge, tenant, appState })` | sends the person to kernoid; `tenant` limits the login to one tenant's accounts |
| `loggedIn`, `claims`, `scopes` | who is logged in (`claims.sub`), and what was granted |
| `accessToken()` | a token that is still good; throws a `LoginRequiredError` when the login has ended |
| `logout()`, `logout({ here: true })` | logs out at kernoid too, or only in this app |
| `onChange(listener)` | is told when someone logs in or out |
| `oidc` | the `OidcClient` underneath, e.g. for `userinfo` |

`claims` are those of the verified ID token. Name and address are not among them: ask for the scopes `profile` and
`email` and call `login.oidc.userinfo(await login.accessToken())`.

### Where the tokens are kept

Any script that runs in your page can use the login, wherever its tokens lie – so the first defence is a strict
Content-Security-Policy and no foreign scripts. `keep` decides how long they lie there and who shares them:

| `keep` | Where | Means |
|---|---|---|
| `"memory"` | in the page | nothing is stored; a reload goes through kernoid again, without asking while the person's session there lasts |
| `"tab"` (default) | `sessionStorage` | survives a reload, ends with the tab; every tab logs in by itself |
| `"browser"` | `localStorage` | all tabs share one login that outlives the browser; not for shared computers |
| an object with `getItem`, `setItem`, `removeItem` | yours | |

### Renewing

kernoid replaces the refresh token at every use and takes one that is used twice for stolen: it ends the login. So
`BrowserLogin` renews one at a time over all tabs of the origin (Web Locks), looks first whether another tab has done it
already, and notes used tokens (as hashes, in `localStorage`), so that a duplicated tab does not use its copy – that tab
has to log in once more. Web Locks need HTTPS or `localhost`. A network that fails does not end the login.

### Project roles

If the application's project asserts roles, or the app asks for the scope `urn:kernoid:project:roles`, the claims
carry them: role key, then tenant id and tenant name.

```ts
const roles = login.claims?.["urn:kernoid:project:roles"] ?? {};
const canEdit = "editor" in roles;
```

### The protocol alone

`OidcClient` does the authorization code flow with PKCE and leaves the tokens to you. It verifies the ID token –
RS256 signature against the instance's keys, issuer, audience, expiry, nonce – before it returns its claims.

| Method | Does |
|---|---|
| `authorizationUrl({ prompt, maxAge, tenant, appState })` | the URL to send the browser to |
| `handleCallback(url)` | checks `state` and issuer, exchanges the code; returns tokens and the `appState` |
| `refresh(refreshToken)` | new tokens; the refresh token is replaced – keep the new one, and never use one twice |
| `userinfo(accessToken)` | the claims userinfo gives |
| `revoke(token)` | revokes a token – a refresh token with every token of its login |
| `logoutUrl({ idToken, postLogoutRedirectUri })` | logs out at kernoid and sends the browser back |
| `verifyIdToken(idToken, nonce?)` | verifies an ID token from elsewhere |

Errors from the protocol's endpoints are thrown as `OidcError` with the OAuth `error` – or `http_<status>` where the
answer names none, such as a proxy's error page while kernoid is away: try again later. The flow keeps its state in
`sessionStorage` unless you pass a `storage`.

## Data over JMAP

```ts
import { JmapClient, MAIL } from "@kernoid/sdk";

const client = new JmapClient({ server: "https://login.example.org", auth: login });
const accountId = await client.account(MAIL);
```

`auth` is the `BrowserLogin`, `bearer(token)`, or – for programs of your own – `basic(address, appPassword)`. The client
sends it to `server` only, over HTTPS only (except to this machine), and tries once more with a renewed token when it is
refused.

### Calls

```ts
const { list } = await client.get("Mailbox", accountId);
const unread = await client.query("Email", accountId, { filter: { notKeyword: "$seen" }, limit: 20 });

// Several in one request; a later call may take its arguments from an earlier one's result.
const batch = client.batch();
const found = batch.query("Email", accountId, { filter: { text: "invoice" }, limit: 20 });
const emails = batch.get("Email", accountId, { ids: found.ref("/ids"), properties: ["subject", "receivedAt"] });
await batch.send();
emails.result.list[0]?.subject;       // typed: only what was asked for is there

// One object
const { id } = await client.create("Mailbox", accountId, { name: "Projects" });
await client.update("Email", accountId, emailId, { "keywords/$seen": true });
await client.destroy("Mailbox", accountId, id);

// Any method by its name
await client.call("Mailbox/set", { accountId, destroy: [id], onDestroyRemoveEmails: true });
```

Arguments, filters, sort properties and results are typed for `Mailbox`, `Email`, `Thread`, `Identity`,
`EmailSubmission`, `Principal`, `Calendar`, `CalendarEvent`, `CalendarEventNotification`, `ParticipantIdentity`,
`AddressBook`, `ContactCard`, `FileNode`, `TaskList`, `Task` and `TaskNotification`. The capabilities a request has to
name follow from its methods. `patchPath` writes a path into an object whose parts contain a `/`.

What a path goes through has to be there: a task without keywords gets its first one with
`{ keywords: { home: true } }`, the next with `{ "keywords/work": true }`. The server refuses the other with
`invalidPatch`.

#### Tasks

[KPR 0004](https://github.com/kernoid/kernoid/blob/main/kpr/0004-calendars-and-contacts.md), 10 to 21, is
the specification of tasks.

```ts
import { JmapClient, TASKS } from "@kernoid/sdk";

const account = await client.account(TASKS);
const lists = await client.get("TaskList", account);
const list = lists.list.find((one) => one.isDefault)!;
const taskListIds = { [list.id]: true as const };
// A subtask names the task above it by its uid – kernoid's, or one of your own as here.
const uid = crypto.randomUUID();
await client.create("Task", account, { taskListIds, uid, title: "Move house" });
await client.create("Task", account, {
  taskListIds,
  title: "Pack boxes",
  due: "2027-01-08T18:00:00",
  timeZone: "Europe/Berlin",
  relatedTo: { [uid]: { relation: { parent: true } } },
});
const parts = await client.query("Task", account, { filter: { relatedTo: { uid, relation: "parent" } } });
```

A task that repeats is one object. `Task/query` with `expandRecurrences: true`, `after`, `before` and `timeZone` gives
the ids of its instances; `Task/get` and `Task/set` take these like any other, so `{ progress: "completed" }` on one
ticks that day off and leaves the series alone.

A list is shared by giving a principal – a person or group, found with `Principal/query` – one of three sets of rights:

| Level | Rights |
|---|---|
| read | `mayReadItems`, `mayUpdatePrivate` (their own colour, keywords and alerts) |
| write | also `mayWrite` |
| administer | also `mayShare` |

```ts
const write = { mayReadItems: true, mayUpdatePrivate: true, mayWrite: true };
await client.update("TaskList", account, list.id, { [patchPath("shareWith", principalId)]: write });
```

Any other set is refused (`invalidProperties`); `null` ends the sharing. Whoever sets
`isSubscribed` on a list is told in a `TaskNotification` what others did in it.

When an alert of a task is due, `onAlert` of `listen` is called with ids – the task's, the alert's, and the instance of a
task that repeats (KPR 0004, 15). It is told only to who listens at that moment, or has a push subscription; it is for
lists one subscribes to (`isSubscribed`). An app that sets off alerts itself as well shows them twice.

### Errors

| Thrown | When |
|---|---|
| `SetError` | one object was refused by `create`, `update`, `destroy`: `type` (`invalidProperties`, `forbidden`, `overQuota`, `taskListHasTask` …), `properties`, `details` |
| `MethodError` | a call was refused: `type` (`invalidArguments`, `stateMismatch`, `unsupportedFilter` …). In a batch, reading that call's `result` throws; the others stand |
| `LimitError` | the request was not sent, as it is over a limit the server announces |
| `KernoidError` | the request failed as a whole: `status`, `kind` – `unavailable` when kernoid cannot be reached |
| `LoginRequiredError` | the login has ended |

A `/set` or `/import` called directly reports refused objects in its result (`notCreated` …), as JMAP does.

The client sends no more requests and uploads at a time than the server allows; what is more waits.

### A copy in step

```ts
const tasks = client.sync("Task", accountId);
tasks.onChange(({ changed, removed, reset }) => render(tasks.objects));
await tasks.pull();       // the first time everything, then what changed
```

`Synced` holds the objects by id. `pull` asks `/changes`, over as many pages as there are, fetches what is new and drops
what is gone; if the server can no longer say what changed (`cannotCalculateChanges`), it fetches everything anew and
says so (`reset`). A `pull` that fails leaves the copy as it was.

- `only: { filter, keeps }` holds a part: `filter` for the server at the first load, `keeps` – the same condition as a
  function – for what changes later.
- `properties` and `getArgs` say what to fetch of each object.
- `snapshot()` and `restore()` keep the copy over a restart, in IndexedDB for example. It is the person's data in plain:
  remove it when they log out.
- `client.changes(type, accountId, state)` gives the changes alone.

### Hearing of changes

```ts
const listener = client.listen({
  types: ["Task", "TaskList"],
  onChange: (changed) => void tasks.pull(),
  onStatus: (status) => showOffline(status === "waiting"),
});
listener.close();
```

This reads the server's event stream with `fetch`, since a browser's `EventSource` cannot send the login. It connects
again after a break – after a wait that grows from one second to a minute, at once when the browser is back online –, and
notices a connection that fell silent. The first event after connecting names the current states, and `onChange` hears of
those that differ from the last it was told: nothing is missed. If a `pull` failed meanwhile, pull again when the status
is `open`. An account of which something is shared with the person for the first time is heard of on the same connection,
within a minute; `client.session({ refresh: true })` then has it among its `accounts`.

This works while the page is open. How a closed one is woken with Web Push is in
[Connect your app]({{ '/connect-your-app/' | relative_url }}#wake-a-closed-app).

### Uploads and downloads

```ts
const { blobId } = await client.upload(accountId, file, { onProgress: (done, total) => bar(done, total), signal });
await client.create("FileNode", accountId, { "@type": "File", name: file.name, parentId: null, blobId });

const blob = await client.download(accountId, blobId, { type: "application/pdf", onProgress });
const part = await client.open(accountId, blobId, { range: "bytes=0-1023" });     // a Response, to read piece by piece
```

An event, a task or a contact names what is attached to it by a blob in the same way – up to 20 per object –, and
whoever may read the object may download it:

```ts
const minutes = await client.upload(accountId, file);
const link = { rel: "enclosure", blobId: minutes.blobId, title: file.name, contentType: file.type };
await client.update("Task", accountId, task.id, { links: { ...task.links, minutes: link } });

const attached = (await client.get("Task", accountId, { ids: [task.id] })).list[0]?.links?.minutes;
const again = await client.download(accountId, attached?.blobId ?? "");
await client.update("Task", accountId, task.id, { "links/minutes": null });
```

A contact's picture is in `media`: `{ p: { "@type": "Media", kind: "photo", blobId, mediaType: "image/png" } }`.

Data that came from others may be HTML with scripts: never open it in your app's own origin, for example through
`URL.createObjectURL` in a new tab.

### Types of your own

```ts
declare module "@kernoid/sdk" {
  interface DataTypes {
    Note: { object: Note; create: NoteCreate; methods: "get" | "changes" | "set" };
  }
}
await client.call("Note/get", { accountId }, { using: ["https://example.org/jmap/notes"] });
```

## Testing your app

`@kernoid/sdk/testing` has a kernoid in memory, for tests and demos. It speaks JMAP with changes and push, checks tasks
and task lists as KPR 0004 asks – other types it takes as they come –, and can lose its connection. It stands in for the
data only, not for the login.

```ts
import { FakeKernoid } from "@kernoid/sdk/testing";

const kernoid = new FakeKernoid();
const client = kernoid.connect();
kernoid.put("Task", { id: "x", title: "From the phone", taskListIds: { l1: true } });
kernoid.offline = true;
```

## Receiving webhooks

`verifyWebhook` checks and reads a delivery of kernoid's
[webhooks]({{ '/connect-your-app/' | relative_url }}#hear-of-administrative-events-webhooks) on your program's server – in Node or anything
else with Web Crypto. It throws `WebhookError` for what is not from kernoid.

```ts
const { id, event } = await verifyWebhook(request.headers, await request.text(), process.env.WEBHOOK_SECRET!);
```

## Building a login UI

`LoginClient` wraps kernoid's session API – what [kernoid's own login UI]({{ '/login/' | relative_url }}#the-login-ui)
uses. It runs on the instance's own origin, or at the instance's own login UI URL (`PUT /v1/instance/login-ui`),
whose origin may call the API.

```ts
import { KernoidError, LoginClient } from "@kernoid/sdk";

const login = new LoginClient({ cookies: true });     // the session in kernoid's HttpOnly cookie
const id = new URLSearchParams(location.search).get("authRequest")!;
const request = await login.authRequest(id);          // who is asking

await login.login(address, password);                // or login.loginWithPasskey()
try {
  location.assign(await login.finishAuthRequest(id));
} catch (error) {
  if (error instanceof KernoidError && error.kind === "mfa-required") {
    await login.checkTotp(code);                     // or checkPasskey(), checkRecoveryCode()
    location.assign(await login.finishAuthRequest(id));
  }
}
```

`KernoidError.kind` says what to do: `login-required` (log in again), `mfa-required` (ask for a second factor),
`consent-required` (show what the application asks for, then `finishAuthRequest(id, { consent: true })`),
`unauthenticated`, `forbidden`, `not-found`, `conflict`, `too-many-attempts` (with `retryAfter`), `bad-request`,
`unavailable`. The account methods – `secondFactors`, `startTotp`/`confirmTotp`, `registerPasskey`,
`generateRecoveryCodes`, `changePassword`, `consents`/`revokeConsent`, `sessions`, `endSession` – follow the
[API]({{ '/api/' | relative_url }}).

- **Cookies:** with `cookies: true`, logins ask for the session in kernoid's HttpOnly cookie, requests carry it and
  the `kernoid-csrf` header, and `token` stays empty – for a login UI on the instance's own origin (or a login UI of
  its own on the same site, as `baseUrl`). Without it, the SDK sends the session as a bearer token.
- **Known devices:** `login()` answers with a `device_token`; keep it per address and pass it to the next `login()`
  (fourth argument), so that others failing on purpose cannot lock the person out on this device.
- **TOTP:** `startTotp()` returns the secret, the `otpauth://` URI and `qr_code` – an SVG image as a `data:` URL for
  an `<img>`; the page needs no QR library and builds no markup.
- **Passkeys in the autofill:** give the address field `autocomplete="username webauthn"`; if
  `passkeyAutofillAvailable()`, call `loginWithPasskey(undefined, { conditional: true, signal })` when the page shows –
  the browser then offers the person's passkeys in the field's autofill. Abort it (`signal`) before any other passkey
  request, e.g. when the person presses a "log in with a passkey" button, which calls `loginWithPasskey()` for the
  dialog.
