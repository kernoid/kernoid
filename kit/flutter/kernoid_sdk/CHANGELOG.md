# Changelog

The version is kernoid's: use the one that goes with the kernoid your app talks to. What changes in kernoid itself is in
[its changelog](https://github.com/kernoid/kernoid/blob/main/CHANGELOG.md).

## 0.10.1 – 2026-12-26

Nothing changes in the SDK.

## 0.10.0 – 2026-12-24

The first release.

- `AppLogin`: login with OpenID Connect in the system's browser on macOS, iOS, Android, Linux, Windows and the web; kept
  in the system's key store and renewed.
- `JmapClient`: mail, calendars, contacts, files and tasks over JMAP, typed; batches with references, uploads and
  downloads, the server's limits.
- `JmapClient.sync` keeps a copy in step, `JmapClient.listen` hears of changes.
- `package:kernoid_sdk/testing.dart`: a kernoid in memory for an app's tests.
- A to-do app as the example.
