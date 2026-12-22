# kernoid_sdk

The Flutter SDK of [kernoid](https://kernoid.org), the free core for email, identity and storage. Build an app on
someone's kernoid: log people in, and read and change their mail, calendars, contacts, files and tasks – as far as they
let you.

- **Login** with OpenID Connect in the system's browser (PKCE); kept in the system's key store and renewed safely.
- **JMAP**, typed: several calls in one request, references between them, synchronisation, uploads and downloads with
  progress, errors with a type, the server's limits kept.
- **Push** while the app is open.
- **A kernoid in memory** for your tests, and to build without a server.

For Android, iOS, Linux, macOS, web and Windows. Dart, with a little platform code for the login window and the key
store: no Rust, no native library to build. MIT.

```sh
flutter pub add kernoid_sdk
```

Before version 1.0 a minor version may change the API. Use the SDK's version that goes with your kernoid.

```dart
import 'package:kernoid_sdk/kernoid_sdk.dart';

final server = Uri.parse('https://kernoid.example.org');
final login = AppLogin(
  issuer: server,
  clientId: "<the application's id>",
  scheme: 'org.example.app', // your application id
  scopes: ['urn:kernoid:data'],
);
await login.start(); // finds the login that was kept
if (!login.loggedIn) await login.login(); // on a button: shows kernoid's login

final client = JmapClient(server: server, auth: login);
final account = await client.account(mailCapability);

final batch = client.batch();
final newest = batch.query(Email.type, account, sort: [const Sort.descending('receivedAt')], limit: 20);
final emails = batch.get(Email.type, account, idsFrom: newest.ref('/ids'), properties: ['subject', 'from']);
await batch.send();
for (final email in emails.result.list) {
  print(email.subject);
}
```

## Setting up

Register the app at kernoid as a **public** application with the redirect URIs of the systems you build for
([how](https://kernoid.dev/connect-your-app/#register-the-application)):

| System | Redirect URI | In the app |
|---|---|---|
| macOS, iOS | `<scheme>:/login` | nothing for the login; on macOS the entitlement `com.apple.security.network.client` |
| Android | `<scheme>:/login` | the scheme is the application id, else [declare it](https://kernoid.dev/flutter/#android) |
| Linux, Windows | `http://127.0.0.1/login` | on Linux libsecret (`libsecret-1-0`) and a running key ring |
| web | the page's address, `https://app.example.org/` | – |

## More

- [The SDK's documentation](https://kernoid.dev/flutter/)
- [Connect your app to kernoid](https://kernoid.dev/connect-your-app/): registering it, scopes, push, service accounts
- [A to-do app](https://github.com/kernoid/kernoid/tree/main/kit/flutter/kernoid_sdk/example) as an example

The TypeScript SDK `@kernoid/sdk` has the same parts under the same names.

**OPEN:** tasks are part of the SDK, and of kernoid from 0.10.0; the SDK's tasks were tested against a kernoid in memory
so far. End-to-end encrypted mail, calendars and files are not decrypted.

Problems and questions: [kernoid/kernoid](https://github.com/kernoid/kernoid/issues). Security problems:
[SECURITY.md](https://github.com/kernoid/kernoid/blob/main/SECURITY.md).
