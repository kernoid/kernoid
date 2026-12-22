// SPDX-License-Identifier: MIT
import 'dart:async';

import 'platform/platform.dart';

/// Where a login is kept. Whoever reads it can use the login.
abstract class LoginStore {
  /// For subclasses.
  const LoginStore();

  /// The system's key store: the Keychain on macOS and iOS, a key of the Keystore on Android, the Data Protection API
  /// on Windows, the Secret Service on Linux (libsecret). In a browser, which has none, the tab: the login survives a
  /// reload and ends with the tab.
  factory LoginStore.device() => platform.deviceStore();

  /// As [LoginStore.device]; in a browser `localStorage`: all tabs share the login, and it outlives the browser. Not
  /// for shared computers.
  factory LoginStore.browser() => platform.browserStore();

  /// Nowhere: gone with the app or the page.
  factory LoginStore.memory() = _Memory;

  /// What is kept under [key].
  Future<String?> read(String key);

  /// Keeps [value] under [key].
  Future<void> write(String key, String value);

  /// Forgets what is kept under [key]; nothing kept is no error.
  Future<void> delete(String key);

  /// Runs [work] while no one else who shares the store does. For stores more than one process or tab uses.
  Future<T> alone<T>(String key, Future<T> Function() work) => work();

  /// Fires when someone else changed what is kept under [key].
  Stream<void> changes(String key) => const Stream.empty();

  /// Whether this refresh token was used before – by a copy of the store, as a duplicated browser tab has one.
  bool wasUsed(String key, String token) => false;

  /// Notes that a refresh token was used.
  void noteUsed(String key, String token) {}
}

class _Memory extends LoginStore {
  final _kept = <String, String>{};

  @override
  Future<String?> read(String key) async => _kept[key];

  @override
  Future<void> write(String key, String value) async => _kept[key] = value;

  @override
  Future<void> delete(String key) async => _kept.remove(key);
}

/// The system's key store did not do what it was asked.
class KeyStoreException implements Exception {
  /// Why.
  final String message;

  /// It failed.
  const KeyStoreException(this.message);

  @override
  String toString() => 'KeyStoreException: $message';
}
