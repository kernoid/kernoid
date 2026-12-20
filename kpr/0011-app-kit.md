<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0011 – The app kit

- **Type:** Informational
- **Status:** Partly implemented

## Abstract

kernoid's apps, and the apps of other programs, are put together from Flutter packages in `kit/flutter/`. An app
hands the shell a list of **features**; it shows only those its server offers, or those that work on the device
alone. Every app has exactly one native Rust library, built on `kernoid_bridge`, through which a program reaches its
own Rust code.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

- **Feature** – a part of an app (mail, files, a program's own) that the shell shows in its side bar.
- **Program** – software built on kernoid that makes its own app from the kit.
- **Brand** – an app's name, design tokens and word mark.

## 1. The packages

Each package is a Dart package under MIT in `kit/flutter/`:

| Package | Holds |
|---|---|
| `kernoid_ui` | the design system: `KApp`, `KTheme`/`KTokens`, text input, dialogs, menus, pickers, controls; IBM Plex and Lucide |
| `kernoid_bridge` | the Rust crate `kernoid_bridge` (on the kit's crates) and the Dart code flutter_rust_bridge generates from it; a program's part (`program`); the core of the system file-manager integrations (`provider`). No native build (section 4) |
| `kernoid_native` | the FFI plugin that builds the bridge's crate into kernoid's app with cargokit, and its platform folders. No Dart |
| `kernoid_l10n` | the shared strings of the kit, English and German, as `KernoidLocalizations` |
| `kernoid_shell` | the frame of an app: login (OpenID Connect, app passwords, kept login), the home with its side bar built from features, the account page, appearance, the tray, what the server offers |
| `kernoid_mail` | mail: folders, list, reading (HTML, end to end), writing |
| `kernoid_calendar` | calendars and events |
| `kernoid_contacts` | address books and contacts |
| `kernoid_files` | file stores, drives, sharing, links, versions, vaults, the viewer, folders kept in step, the Dart side of the file-manager integrations |
| `kernoid_credentials` | digital credentials held on the device (KPR 0022, 11) |

kernoid's app repository keeps only what belongs to one app bundle: `lib/main.dart` (which features, which brand),
the platform folders with their native parts (Apple File Provider extension, Android DocumentsProvider, Windows Cloud
Files registration, icons, entitlements), the integration tests, the release workflow and the changelog.

**Strings.** `kernoid_l10n` holds strings shared by the shell, the design system and several features. Each feature
package has its own (`lib/l10n/<feature>_*.arb`, a class `<Feature>Localizations`), reached from the shared ones as
`l.mailText.…`, `l.filesText.…`, without a delegate. A program's feature with strings of its own gives the shell their
delegates (`KFeature.localizationsDelegates`).

## 2. Features

`kernoid_shell` knows no mail, calendar or file. An app hands it a list of features:

```dart
abstract class KFeature {
  String get id;                                   // "mail"
  IconData get icon;
  String label(BuildContext context);
  bool offeredBy(KServer server);                  // from the JMAP session and GET /v1/services
  Widget build(BuildContext context, KAccount account);
}

void main() => runKernoidApp(features: [MailFeature(), CalendarFeature(), ContactsFeature(), FilesFeature()]);
```

- **What an app contains** is fixed at build time; no code is loaded later.
- **What it shows** comes from its server: a feature appears when `offeredBy` returns true – mail when the session
  has `urn:ietf:params:jmap:mail`, files when it has the FileNode capability, and so on (KPR 0008: a service that is
  off is missing from the session and from `GET /v1/services`). Against a kernoid that is identity alone, the app shows
  the account and nothing else.
- **Account sections and session state.** A feature MAY add sections to the account page and keep state while an
  account is signed in (`KFeatureSession`).
- **Without an account.** A feature MAY work on the device alone and say so with `onDevice`; it then has a page and a
  session without an account (`pageOnDevice`, `startOnDevice`). An app with such a feature starts at its home before
  anyone signs in, shows only those features, and puts the login where the account would be (the foot of the side bar,
  the end of the bottom bar). When an account signs in, the home restarts with it: the on-device sessions end, `start`
  and `page` take over, and an on-device feature answers `offeredBy` with `true` whatever the server offers. Signing
  out returns to the home without an account; what a feature keeps on the device stays. A kept login that cannot be
  resumed (offline) leaves the app at that home, with the reason shown at the login. An app whose features all need an
  account starts at the login.
- A **program** writes its own features in its own packages and makes its own app from `kernoid_shell`, `kernoid_ui`
  and whichever of kernoid's features it wants, under its own name, bundle and brand.

## 3. Brand

`runKernoidApp(…, brand: KBrand(…))` names the app: its title per language, its tokens for light and dark (kernoid's
changed with `KTokens.copyWith`, fonts included) and its word mark (`KBrandMark` shows it; kernoid's `KWordmark` is
used without one). What a brand leaves out stays kernoid's.

## 4. One native library per app

An app MUST contain exactly **one** Rust library: two would each carry a standard library and an async runtime, and
clash when linked on iOS. Code generated by flutter_rust_bridge exports fixed global symbols and dispatches by the
function ids of one generation, so two generations cannot share a library either, and a second generation of kernoid's
API would give Dart types that kernoid's feature packages do not accept.

Therefore kernoid's generated API is the only one, and a program's Rust goes through it (`kernoid_bridge::program`):

- kernoid's app uses `kernoid_bridge` as it is. A program's crate depends on `kernoid_bridge` and is built as the app's
  library; kernoid's generated symbols come with it (in both `cdylib` and `staticlib`).
- The program's crate implements `Program` – `call` answers bytes, `watch` sends bytes to a `Sink` – and exports
  `kernoid_programs`, a C function without arguments that registers it (`program::register("<name>", …)`).
- Dart calls it with `programCall`/`programWatch` before anyone signs in, and with `Kernoid.programCall`/
  `programWatch` for an account; then the program's Rust is handed the `Kernoid` of that login. The format of the bytes
  is the program's.
- `runKernoidApp(features: …, library: '<library>')` loads that library (`loadKernoid`): kernoid's `RustLib` from it –
  flutter_rust_bridge's content hash refuses a library built on another version of the bridge – then
  `kernoid_programs`, if present. kernoid's own app names no library.
- **Versions.** `kernoid_bridge` names its dependencies as a library does – minimum versions, the exact ones pinned in
  its `Cargo.lock` – so that a program needing newer versions of shared crates still resolves; only
  `flutter_rust_bridge` is exact, as the generated Dart needs. It names the kit's crates by version, so that a program
  taking `kernoid_bridge` from git and kit crates from crates.io gets each kit crate once. kernoid builds the bridge
  against the kit's paths through `[patch.crates-io]` in the bridge's own `Cargo.toml`, which applies only when the
  bridge's workspace is the root. A program needs no patch of its own.
- A program's crate takes `kernoid_bridge` from git at the tag of the release whose Dart packages the app uses.

**Dart code apart from the native build.** An FFI plugin's crate is built into every app that depends on the plugin.
So `kernoid_bridge` holds the crate and the generated Dart code and is not a plugin; `kernoid_native` builds the crate
into kernoid's app. kernoid's app depends on both; a program's app depends on `kernoid_bridge` and on a plugin of its
own that builds its crate – never on `kernoid_native`. On iOS and macOS the static library is linked with
`-force_load`, so `kernoid_programs` stays in it, and the framework is named after the plugin package; `loadKernoid`
therefore finds the symbols in the process (`ExternalLibrary.process`), which is safe because an app has only one
library with flutter_rust_bridge's symbols. Elsewhere it opens the library by name.

## 5. System file integration

The Apple File Provider, the Android DocumentsProvider and Windows Cloud Files belong to an app bundle; two apps
registering the same account would show it twice. Only **kernoid's** app integrates file stores with the system; the
apps of other programs show files inside the app. The Rust core of these integrations is `kernoid_bridge::provider`;
the Swift and Kotlin around it are in kernoid's app repository.

## 6. Building from two repositories

- **Releases:** kernoid's app depends on the packages by git – this repository at a release tag, with `path:
  kit/flutter/<package>`. kernoid and its app are released together, in one version. The bridge depends on the kit's
  crates by path inside this repository.
- **Development:** a `pubspec_overrides.yaml` in the app repository (not tracked) points every package at a checkout
  of this repository.
- **CI:** this repository checks the packages (`dart format`, `flutter analyze`, `flutter test`, the bridge's Rust
  checks and its generated code); the app repository checks out this repository at `KERNOID_REF` and builds the apps.

## Security considerations

- An app contains no code loaded after it was built.
- A program's Rust runs in the app's process with the `Kernoid` of the signed-in account; it has that account's access.
- flutter_rust_bridge's content hash prevents loading a library built against another version of the bridge.

## Open questions

- A program's library on platforms other than macOS, and in release builds; a program's call with a signed-in account.
- Publishing the packages on pub.dev, or only by git reference.

## References

- RFC 2119, RFC 8174 – key words
- RFC 8620 – JMAP Core; RFC 8621 – JMAP for Mail
- draft-ietf-jmap-filenode – JMAP for files
- KPR 0005, KPR 0008
