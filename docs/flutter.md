---
title: Flutter SDK
nav_order: 5.55
permalink: /flutter/
---

# Flutter SDK

`kernoid_sdk` (in [`kit/flutter/kernoid_sdk`](https://github.com/kernoid/kernoid/tree/main/kit/flutter/kernoid_sdk), MIT)
is for Flutter apps on kernoid, on Android, iOS, Linux, macOS, Windows and the web: logging people in, reading and
changing their data over JMAP, keeping a copy in step, hearing of changes. It is Dart with a little platform code for
the login window and the system's key store – no Rust, no native library, nothing to build but your app.

New here? [Connect your app]({{ '/connect-your-app/' | relative_url }}) goes through it from the start, and the
[to-do app](https://github.com/kernoid/kernoid/tree/main/kit/flutter/kernoid_sdk/example) shows it at work.

The package is on pub.dev: `flutter pub add kernoid_sdk`.

It has the parts of the [TypeScript SDK]({{ '/sdk/' | relative_url }}) under the same names, as far as the languages allow:

| `kernoid_sdk` | `@kernoid/sdk` | For |
|---|---|---|
| `AppLogin` | `BrowserLogin` | an app's login: the browser window, tokens kept and renewed |
| `JmapClient` | `JmapClient` | mail, calendars, contacts, files, tasks |
| `Synced`, `PushListener` | `Synced`, `Listener` | a copy kept in step; hearing of changes |
| `OidcClient` | `OidcClient` | the login's protocol alone, for those who keep tokens themselves |
| `SetException`, `MethodException`, `KernoidException` … | `SetError`, `MethodError`, `KernoidError` … | errors with a type |
| – | `LoginClient` | login UIs of one's own are web pages |

kernoid's own app is made of other packages, the [app kit]({{ '/app-kit/' | relative_url }}): whole features – mail, calendar,
files – with their design, end-to-end encryption and a Rust core that has to be built. Take the kit to build a variant
of kernoid's app, the SDK for an app of your own that works with the data.

## Logging in

Register the app as a **public** application ([how]({{ '/connect-your-app/' | relative_url }}#register-the-application))
with the redirect URIs of the systems it is for:

| System | Redirect URI | Window |
|---|---|---|
| macOS, iOS | `<scheme>:/login` | the system's login window (`ASWebAuthenticationSession`) |
| Android | `<scheme>:/login` | a custom tab of the browser |
| Linux, Windows | `http://127.0.0.1/login` | the browser; it comes back to a port of this machine – any port matches |
| web | the page's address, `https://app.example.org/` | the page itself goes to kernoid and back |

```dart
import 'package:kernoid_sdk/kernoid_sdk.dart';

final login = AppLogin(
  issuer: Uri.parse('https://kernoid.example.org'),
  clientId: "<the application's id>",
  scheme: 'org.example.todo',               // your application id
  scopes: ['urn:kernoid:data'],
);

await login.start();                        // once, when the app starts: finds the login that was kept
if (!login.loggedIn) await login.login();   // on a button
```

| Member | Does |
|---|---|
| `start()` | restores the login; in a browser also completes one, and returns its `appState`; throws an `OidcException` if it was declined (`access_denied`) |
| `login({prompt, maxAge, tenant, appState})` | shows kernoid's login; `false` if the person closed the window. In a browser the page is left |
| `cancel()` | gives up a login that waits. On Linux and Windows the app cannot tell that the page was closed: offer a button |
| `loggedIn`, `claims`, `scopes` | who is logged in (`claims.sub`), and what was granted |
| `accessToken()` | a token that is still good; throws a `LoginRequiredException` when the login has ended |
| `logout()`, `logout(here: true)` | logs out at kernoid too, or only in this app |
| `onChange` | a stream: someone logged in, or the login ended |
| `oidc` | the `OidcClient` underneath, e.g. for `userinfo` |

The scheme needs a dot and small letters only. `redirectUri` names another address altogether.

### Setting up the systems

- **macOS:** a sandboxed app needs `com.apple.security.network.client` in both entitlement files.
- **iOS:** nothing. The system asks the person whether the app may use kernoid's address to log in; `private: true`
  avoids the question, and with it the session the browser may already have.
- **Linux:** the login is kept by the Secret Service, through `libsecret-1.so.0` (Debian: `libsecret-1-0`). Where no
  key ring runs, `start()` and `login()` throw a `KeyStoreException`: offer a login with `LoginStore.memory()` then.
- **Web:** kernoid answers apps of any origin; nothing to set up but the redirect URI.

### Android

`<scheme>` is the application id by default (`applicationId` in `android/app/build.gradle.kts`): then there is nothing
to declare. For another scheme, add this to the app's `AndroidManifest.xml`, within `<application>`:

```xml
<activity android:name="dev.kernoid.sdk.CallbackActivity" android:exported="true">
    <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="org.example.other" />
    </intent-filter>
</activity>
```

An application id with capital letters or underscores cannot be a scheme here; name one of your own.

### Where the login is kept

| `store` | Where |
|---|---|
| `LoginStore.device()` (default) | the Keychain (macOS, iOS), sealed by a key of the Keystore (Android), the Data Protection API (Windows), the Secret Service (Linux); on the web, the tab |
| `LoginStore.browser()` | the same; on the web `localStorage`: all tabs share one login. Not for shared computers |
| `LoginStore.memory()` | nowhere: gone with the app |
| a `LoginStore` of yours | |

kernoid replaces the refresh token at every use and takes one that is used twice for stolen: it ends the login. `AppLogin`
renews one at a time and keeps the new token before it does anything else. Never copy its token elsewhere, and do not
run two instances of `AppLogin` on one store – in two isolates, for example. A network that fails does not end the login.

## Data over JMAP

```dart
final client = JmapClient(server: Uri.parse('https://kernoid.example.org'), auth: login);
final account = await client.account(mailCapability);
```

`auth` is the `AppLogin`, `Authorization.bearer(() => token)`, or – for programs of your own –
`Authorization.basic(address, appPassword)`. The client sends it to `server` only, over HTTPS only (except to this machine),
and tries once more with a renewed token when it is refused. `close()` it when you are done.

### Calls

```dart
final mailboxes = await client.get(Mailbox.type, account);
for (final mailbox in mailboxes.list) print(mailbox.name);

// Several in one request; a later call may take its ids from an earlier one's result.
final batch = client.batch();
final found = batch.query(Email.type, account, filter: Filter({'text': 'invoice'}), limit: 20);
final emails = batch.get(Email.type, account, idsFrom: found.ref('/ids'), properties: ['subject', 'receivedAt']);
await batch.send();
print(emails.result.list.firstOrNull?.subject);

// One object
final created = await client.create(Mailbox.type, account, Mailbox.draft(name: 'Projects'));
await client.update(Email.type, account, emailId, {r'keywords/$seen': true});
await client.destroy(Mailbox.type, account, created.id);
```

The types – `Mailbox`, `Email`, `EmailThread`, `Identity`, `EmailSubmission`, `Principal`, `Calendar`, `CalendarEvent`,
`ParticipantIdentity`, `AddressBook`, `ContactCard`, `FileNode`, `TaskList`, `Task` – are views on the JSON the server
sent: what has no getter is in `json`, and what was not asked for is null or empty. A property the SDK does not know can
be set through `more` of a draft, or in a patch. Other types go through `client.call('<Type>/get', …)` or a `DataType` of
your own. `patchPath` writes a path into an object whose parts contain a `/`.

What a path goes through has to be there: a task without keywords gets its first one with `{'keywords': {'home': true}}`,
the next with `{'keywords/work': true}`. The server refuses the other with `invalidPatch`.

[KPR 0004](https://github.com/kernoid/kernoid/blob/main/kpr/0004-calendars-and-contacts.md), 10 to
21, is the specification of tasks, and [the TypeScript SDK's page]({{ '/sdk/' | relative_url }}#tasks) shows subtasks, tasks that repeat and sharing:
the properties are the same, given through `more` where a draft has no parameter for them.

When an alert of a task is due, `onAlert` of `listen` is called with ids – the task's, the alert's, and the instance of a
task that repeats (KPR 0004, 15). It is told only to who listens at that moment, or has a push subscription; it is for
lists one subscribes to (`isSubscribed`). An app that sets off alerts itself as well shows them twice.

### Errors

| Thrown | When |
|---|---|
| `SetException` | one object was refused by `create`, `update`, `destroy`: `type` (`invalidProperties`, `forbidden`, `overQuota`, `taskListHasTask` …), `properties`, `details` |
| `MethodException` | a call was refused: `type` (`invalidArguments`, `stateMismatch`, `unsupportedFilter` …). In a batch, reading that call's `result` throws it; the other calls stand |
| `KernoidException` | the request failed as a whole; `kind` says what to do: `ErrorKind.unavailable` (no connection), `tooManyAttempts`, `forbidden` … |
| `LimitException` | not sent: over a limit the server announces |
| `LoginRequiredException` | the login has ended |

### A copy kept in step

```dart
final events = client.sync(CalendarEvent.type, account);
await events.pull();                       // the first time everything, then what changed
events.objects.values;                     // by id, in no order

final listener = client.listen(types: [CalendarEvent.type], onChange: (_) => events.pull());
```

`pull` asks for what changed since the last one, fetches everything anew if the server cannot say, and changes nothing if
it fails. `onChange` is a stream for a `StreamBuilder`. `snapshot()` and `restore()` keep the copy over a restart – it
is the person's data in plain, so remove it at logout. With a `filter`, say the same condition as a function in
`keeps`.

`listen` connects again by itself and hears then of what it missed. Phones cut the connections of apps in the
background: call `listener.reconnect()` when the app comes back (`AppLifecycleState.resumed`). The SDK does not wrap
JMAP's `PushSubscription`, which wakes a closed app: [how to use it]({{ '/connect-your-app/' | relative_url }}#wake-a-closed-app).

### Uploads and downloads

```dart
final uploaded = await client.uploadStream(account, file.openRead, await file.length(), onProgress: show);
await client.create(FileNode.type, account, FileNode.file(name: 'plan.pdf', parentId: null, blobId: uploaded.blobId));

final bytes = await client.download(account, blobId, onProgress: show);
final part = await client.open(account, blobId, range: 'bytes=0-1023');    // a response, to read piece by piece
```

An event, a task or a contact names what is attached to it by a blob in the same way – up to 20 per object –, and
whoever may read the object may download it:

```dart
final link = CalendarLink.attachment(blobId: uploaded.blobId, title: 'Minutes.pdf', contentType: uploaded.type);
await client.update(Task.type, account, task.id, {
  'links': {...task.links, 'minutes': link},
});
final again = await client.download(account, task.links['minutes']!.blobId!);    // of the task, read anew
await client.update(Task.type, account, task.id, {'links/minutes': null});
```

A contact's picture is `card.photo`.

A future as `abort` ends a transfer when it completes.

## Testing your app

`package:kernoid_sdk/testing.dart` has a kernoid in memory. It speaks JMAP with changes and push, checks tasks
and task lists as KPR 0004 asks – other types it takes as they come –, and can lose its connection:

```dart
final kernoid = FakeKernoid();
final client = kernoid.connect();
kernoid.putObject('Task', {'id': 'x', 'title': 'From the phone', 'taskListIds': {'l1': true}});
kernoid.offline = true;
```

It answers without a real network, but not in the same turn, and the clock of a widget test stands still: an `await` on
the client directly in `testWidgets` waits for ever. Let the widgets ask, and move the clock on:

```dart
testWidgets('shows a task from the phone', (tester) async {
  final kernoid = FakeKernoid();
  kernoid.putObject('Task', {'id': 'x', 'title': 'Milk', 'taskListIds': {'l1': true}});
  await tester.pumpWidget(TasksPage(client: kernoid.connect()));      // asks kernoid when it is built
  await tester.pumpAndSettle();
  expect(find.text('Milk'), findsOneWidget);
});
```

A test that awaits the client itself does so in `tester.runAsync(() async { … })`, in real time – with a client of its
own: one that was used on one clock does not answer on the other.

It stands in for the data only, not for the login.

## What it leaves out

End-to-end encrypted mail, calendars and files come as kernoid has them: as ciphertext. IMAP, CalDAV and WebDAV need
no SDK. The administration's API and its webhooks are for servers and administrators.
