# A to-do app on kernoid

Lists and tasks, kept at the kernoid of whoever logs in: add, complete, rename, delete, filter; what changes on another
device shows at once; without a connection it shows what it had. It asks for the scope `urn:kernoid:data:tasks` only, so
it never sees the person's mail, calendars or files. The TypeScript SDK's example is the same app.

| File | Holds |
|---|---|
| `lib/main.dart` | logging in and out, finding the account |
| `lib/store.dart` | the lists and tasks: synchronised, changed, listened to; what is said when something fails |
| `lib/view.dart` | the page |

## Look at it without a server

```sh
flutter run --dart-define=DEMO=true
```

This runs the app on a kernoid in memory; a button cuts the connection.

## Run it on your kernoid

You need Flutter 3.50 or later, a kernoid with tasks – 0.10.0 or later. **OPEN:** its tasks and their scope are not
released yet; until then use the demo –, and someone who may register applications in your tenant.

1. **Copy this folder** to where you like, and in `pubspec.yaml` take the SDK from pub.dev: `kernoid_sdk: ^0.10.0` in
   place of its path.

2. **Register the app** at kernoid as a *public* application (it has no secret – an app cannot keep one), in a project
   of your tenant. On the server:

   ```sh
   kernoid project add <TENANT> --name "To do"          # prints the project's id
   kernoid app add <PROJECT> --name "To do" --public \
     --redirect-uri org.example.todo:/login \
     --redirect-uri http://127.0.0.1/login \
     --redirect-uri http://localhost:5173/ \
     --post-logout-redirect-uri org.example.todo:/login \
     --post-logout-redirect-uri http://localhost:5173/   # prints the client id
   ```

   The first is for macOS, iOS and Android, the second for Linux and Windows, the third for the web. Or over the
   [API](https://kernoid.dev/connect-your-app/#register-the-application).

3. **Say which kernoid**, in a file `kernoid.json` (neither is a secret):

   ```json
   { "KERNOID": "https://kernoid.example.org", "CLIENT_ID": "<the client id>" }
   ```

4. **Start it:**

   ```sh
   flutter run --dart-define-from-file=kernoid.json                              # macOS, a phone, Linux, Windows
   flutter run --dart-define-from-file=kernoid.json -d chrome --web-port 5173    # the web
   ```

For an app of your own, change `org.example.todo` everywhere: in `lib/main.dart`, `android/app/build.gradle.kts`,
`ios/Runner.xcodeproj`, `macos/Runner/Configs/AppInfo.xcconfig` and at kernoid.

| It says | Because |
|---|---|
| nothing but an error at kernoid | the redirect URI is not registered exactly so |
| “kernoid cannot be reached” | the address is wrong, or not `https://` (`http` goes for `localhost` only) |
| “this login has no account with urn:ietf:params:jmap:tasks” | this kernoid has no tasks yet, or its calendars are off |
| “log in (401)” after the login | this kernoid does not know the scope `urn:kernoid:data:tasks`: it is older than 0.10.0 |

## What it leaves out

Due dates, alerts, sharing, and completing one day of a task that repeats (it shows such a task, but does not tick it).
Changes made without a connection are not kept for later: the app says so and leaves the text where it is.
