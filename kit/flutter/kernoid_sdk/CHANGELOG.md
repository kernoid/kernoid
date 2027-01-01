# Changelog

The version is kernoid's: use the one that goes with the kernoid your app talks to. What changes in kernoid itself is in
[its changelog](https://github.com/kernoid/kernoid/blob/main/CHANGELOG.md).

## 0.14.1 – 2027-01-02

There is no release 0.14.0.

- `Problem.policy`: the rule of the administration that does not allow something, such as `links.allowed`.

## 0.13.3 – 2026-12-31

Nothing changes in the SDK.

## 0.13.2 – 2026-12-30

Nothing changes in the SDK. There is no 0.13.1.

## 0.13.0 – 2026-12-30

Nothing changes in the SDK.

## 0.12.0 – 2026-12-27

- `package:kernoid_sdk/browser_login.dart`: `BrowserLogin`, the browser's part of a login alone, for apps whose login
  protocol runs elsewhere. Takes only the answer to its own login and ends after ten minutes.
- Linux and Windows: `AppLogin.login` ends when the browser came back, also if the program that opened it goes on.
- A callback has to name its issuer if the server announces that it does (RFC 9207), and may have no parameter twice.
- Android: the login comes back whichever task the browser uses. It opens in the person's own browser, in its Auth Tab where
  it has one, and never in an app that is no browser. A callback without the login's own `state` leaves the login waiting.
- An error of the browser, or of the app's own `openBrowser`, that quotes the address of a login or logout is said without
  it: as a `BrowserLoginException` by `BrowserLogin`, a `StateError` by `AppLogin`.
- macOS and iOS: a login that the app gives up ends at once.
- Linux and Windows: a request that cannot be read does not disturb the login, a browser that cannot be opened is said
  without the login's address, and Windows' own program for that is named with its full path.

## 0.11.0 – 2026-12-26

Nothing changes in the SDK.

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
