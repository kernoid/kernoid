<!-- SPDX-License-Identifier: MIT -->
# kernoid_native

kernoid's native library (KPR 0008, 21): a package whose build hook (`hook/build.dart`) builds the crate of
[`kernoid_bridge`](../kernoid_bridge/rust) – for Android, iOS, Linux, macOS and Windows – as the library
`kernoid_bridge`. Flutter runs it with every build of the app; it needs rustup and, for Android, the NDK. It holds no
Dart for the app: the generated API is `package:kernoid_bridge`, which needs no native build of its own, so that an app
has one Rust library.

The apps are made for arm64, on Linux for x64 as well and on Windows for x64 alone, and the hook stops at other processors. Flutter
asks for them unless the app leaves them out:

- **macOS:** `ARCHS = arm64` in `macos/Runner/Configs/*.xcconfig`.
- **iOS**, for a build for any simulator: `EXCLUDED_ARCHS[sdk=iphonesimulator*] = i386 x86_64` in
  `ios/Flutter/Debug.xcconfig` and `Release.xcconfig`, below the line that includes `Generated.xcconfig`.
- **Android:** `flutter build apk --target-platform android-arm64`.

For the App Store the iOS app needs a build phase that adds Apple's privacy manifest to the library:
[`kernoid_bridge`](../kernoid_bridge/README.md) has it.

On Android it also holds the system's key store that kernoid_shell's `KeyStore` talks to over the channel
`dev.kernoid.kernoid_native/key_store` (`android/src/main/java/…/KeyStorePlugin.java`): values sealed with AES-GCM
under a key of the Android Keystore, bound to their key's name, in a SharedPreferences file of their own. Elsewhere the
key store is the Rust side's (`kernoid_client::keystore`: Keychain, Credential Manager, Secret Service).

kernoid's app depends on this package. A program built on kernoid makes a package like it for its own crate on
`kernoid_bridge` – a copy of this one with its crate's path and library name, the key store's Java included – and names that library in
`runKernoidApp(library: …)`; it never depends on this one.
