<!-- SPDX-License-Identifier: MIT -->
# kernoid_native

kernoid's native library (KPR 0008, 21): an FFI plugin whose platform folders build the crate of
[`kernoid_bridge`](../kernoid_bridge/rust) with `cargokit/` – for Android, iOS, Linux, macOS and Windows – as the
library `kernoid_bridge`. It holds no Dart: the generated API is `package:kernoid_bridge`, which needs no native build of
its own, so that an app has one Rust library.

On Android it also holds the system's key store that kernoid_shell's `KeyStore` talks to over the channel
`dev.kernoid.kernoid_native/key_store` (`android/src/main/java/…/KeyStorePlugin.java`): values sealed with AES-GCM
under a key of the Android Keystore, bound to their key's name, in a SharedPreferences file of their own. Elsewhere the
key store is the Rust side's (`kernoid_client::keystore`: Keychain, Credential Manager, Secret Service).

kernoid's app depends on this package. A program built on kernoid makes a package like it for its own crate on
`kernoid_bridge` – a copy of this one with its crate's path and library name, the key store's Java included – and names that library in
`runKernoidApp(library: …)`; it never depends on this one.
