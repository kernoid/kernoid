// SPDX-License-Identifier: MIT
import 'dart:io' show Platform;

import 'package:flutter/services.dart' show MethodChannel;
import 'package:kernoid_bridge/kernoid_bridge.dart';

/// The system's key store, by key – kernoid's own code, no plugin: on macOS and iOS the Keychain, on Windows the
/// Credential Manager, on Linux the Secret Service, all through the Rust side (`kernoid_client::keystore`, the
/// bridge's `key_store`); on Android the Keystore, through Java in kernoid_native (`KeyStoreChannel`).
abstract class KeyStore {
  /// The key store the app uses; tests set [KeyStore.memory].
  static KeyStore instance = Platform.isAndroid ? _AndroidKeyStore() : _RustKeyStore();

  /// A key store that keeps nothing beyond the process – for tests.
  factory KeyStore.memory() = _MemoryKeyStore;

  Future<String?> read({required String key});

  Future<void> write({required String key, required String value});

  /// Forgets what is kept under `key`; nothing kept is no error.
  Future<void> delete({required String key});
}

class _RustKeyStore implements KeyStore {
  @override
  Future<String?> read({required String key}) => keyStoreRead(key: key);

  @override
  Future<void> write({required String key, required String value}) => keyStoreWrite(key: key, value: value);

  @override
  Future<void> delete({required String key}) => keyStoreDelete(key: key);
}

class _AndroidKeyStore implements KeyStore {
  static const _channel = MethodChannel('dev.kernoid.kernoid_native/key_store');

  @override
  Future<String?> read({required String key}) => _channel.invokeMethod<String>('read', {'key': key});

  @override
  Future<void> write({required String key, required String value}) =>
      _channel.invokeMethod<void>('write', {'key': key, 'value': value});

  @override
  Future<void> delete({required String key}) => _channel.invokeMethod<void>('delete', {'key': key});
}

class _MemoryKeyStore implements KeyStore {
  final _kept = <String, String>{};

  @override
  Future<String?> read({required String key}) async => _kept[key];

  @override
  Future<void> write({required String key, required String value}) async => _kept[key] = value;

  @override
  Future<void> delete({required String key}) async => _kept.remove(key);
}
