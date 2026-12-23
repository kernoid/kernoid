<!-- SPDX-License-Identifier: MIT -->
# kernoid's app kit – Flutter

The Flutter packages kernoid's apps are made of ([KPR 0008](../../kpr/0008-suite-and-building-blocks.md)), MIT like the whole kit:

| Package | Holds |
|---|---|
| `kernoid_l10n` | the strings the packages share, English and German (`lib/l10n/*.arb`; `flutter gen-l10n` here) – each feature package has its own beside them (`lib/l10n/`, `l.mailText.…`) |
| `kernoid_ui` | the design system on Flutter's widgets layer – no Material, no Cupertino – with IBM Plex and Lucide's icons as its own font (`KIcons`, only those used: `tool/icons.py`) |
| `kernoid_bridge` | the Rust side: the crate in `rust/` on the kit's SDK (by path), the Dart code `flutter_rust_bridge_codegen generate` makes from it; a program's part in the same library (`program`, `programCall`, `loadKernoid(library:)`, KPR 0008, 21) |
| `kernoid_native` | the FFI plugin that builds the bridge's crate into kernoid's app with cargokit – no Dart; a program's app has one like it for its own crate |
| `kernoid_shell` | the frame: logging in, the home with the features the server offers – or, before anyone signs in, those that work on the device (`KFeature.onDevice`) –, the account or, with `offersLogin: false`, the settings of the device; the login kept in the system's key store (`KeyStore`: the bridge's `kernoid_client::keystore`, on Android kernoid_native's Java); the inbox of notices behind a bell (KPR 0019; `KFeature.pageFor` opens what one is about); `KFeature`, `runKernoidApp` |
| `kernoid_mail`, `kernoid_calendar`, `kernoid_tasks`, `kernoid_contacts`, `kernoid_files` | the features of kernoid's own app |
| `kernoid_credentials` | digital credentials on the device (KPR 0022, 11): received from an issuer's offer, kept sealed, shown to a verifier – works without an account; `CredentialsFeature(accessAnchors: …)` names the verifiers it answers |

`kernoid_sdk` is none of them: it is the [Flutter SDK](https://kernoid.dev/flutter/) for apps by others, on pub.dev – Dart
alone, without the bridge –, and the kit does not use it.

An app is a list of features:

```dart
Future<void> main() => runKernoidApp(
  features: const [MailFeature(), CalendarFeature(), TasksFeature(), ContactsFeature(), FilesFeature()],
);
```

The packages refer to each other by path; an app takes them from git at a release's tag and names every one of them in
`dependency_overrides` (kernoid/apps does). Each package: `flutter pub get && flutter analyze && flutter test`; the
bridge's Rust side: `(cd kernoid_bridge/rust && cargo fmt --check && cargo clippy --locked --all-targets && cargo test
--locked && cargo deny check)` – CI's job `flutter`. `kernoid_sdk/tool/check_package.sh` shows the SDK as pub.dev gets it.
