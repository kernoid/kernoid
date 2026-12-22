// SPDX-License-Identifier: MIT
// The Secret Service – GNOME's keyring, KWallet, KeePassXC – through libsecret, which desktops have installed. Loaded
// when it is needed: an app builds without its headers. The calls wait for the person to unlock the keyring, so they
// run in an isolate of their own.
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import '../login_store.dart';

/// The Secret Service.
class LinuxKeyStore extends LoginStore {
  final String _glib;
  final String _secret;
  final String _app;

  /// Other names of the libraries are for tests.
  LinuxKeyStore({this._glib = 'libglib-2.0.so.0', this._secret = 'libsecret-1.so.0'})
    : _app = Platform.resolvedExecutable.split('/').last;

  Future<String?> _run(String key, String? Function(_LibSecret, Pointer<Void> attributes) work) {
    final (glib, secret, app) = (_glib, _secret, _app);
    return Isolate.run(() {
      final _LibSecret library;
      try {
        library = _LibSecret(glib, secret);
      } on ArgumentError catch (error) {
        throw KeyStoreException('libsecret is not installed (${error.message})');
      }
      return library.withAttributes({'app': app, 'key': key}, (attributes) => work(library, attributes));
    });
  }

  @override
  Future<String?> read(String key) => _run(key, (library, attributes) => library.lookup(attributes));

  @override
  Future<void> write(String key, String value) {
    final label = '$_app: login';
    return _run(key, (library, attributes) {
      library.store(attributes, label, value);
      return null;
    });
  }

  @override
  Future<void> delete(String key) => _run(key, (library, attributes) {
    library.clear(attributes);
    return null;
  });
}

typedef _Text = Pointer<Uint8>;
typedef _Error = Pointer<Pointer<_GError>>;

final class _GError extends Struct {
  @Uint32()
  external int domain;
  @Int32()
  external int code;
  external _Text message;
}

class _LibSecret {
  final DynamicLibrary _glib;
  final DynamicLibrary _secret;

  _LibSecret(String glib, String secret) : _glib = DynamicLibrary.open(glib), _secret = DynamicLibrary.open(secret);

  late final _alloc = _glib.lookupFunction<Pointer<Void> Function(Size), Pointer<Void> Function(int)>('g_malloc0');
  late final _free = _glib.lookupFunction<Void Function(Pointer<Void>), void Function(Pointer<Void>)>('g_free');
  late final _freeError = _glib.lookupFunction<Void Function(Pointer<_GError>), void Function(Pointer<_GError>)>(
    'g_error_free',
  );
  late final _tableNew = _glib
      .lookupFunction<
        Pointer<Void> Function(Pointer<Void>, Pointer<Void>),
        Pointer<Void> Function(Pointer<Void>, Pointer<Void>)
      >('g_hash_table_new');
  // Its result says whether the key was new; older versions of GLib give none. Not read.
  late final _tableInsert = _glib
      .lookupFunction<
        Void Function(Pointer<Void>, Pointer<Void>, Pointer<Void>),
        void Function(Pointer<Void>, Pointer<Void>, Pointer<Void>)
      >('g_hash_table_insert');
  late final _tableFree = _glib.lookupFunction<Void Function(Pointer<Void>), void Function(Pointer<Void>)>(
    'g_hash_table_unref',
  );
  late final _schemaNew = _secret
      .lookupFunction<
        Pointer<Void> Function(_Text, Int32, Pointer<Void>),
        Pointer<Void> Function(_Text, int, Pointer<Void>)
      >('secret_schema_newv');
  late final _schemaFree = _secret.lookupFunction<Void Function(Pointer<Void>), void Function(Pointer<Void>)>(
    'secret_schema_unref',
  );
  late final _lookup = _secret
      .lookupFunction<
        _Text Function(Pointer<Void>, Pointer<Void>, Pointer<Void>, _Error),
        _Text Function(Pointer<Void>, Pointer<Void>, Pointer<Void>, _Error)
      >('secret_password_lookupv_sync');
  late final _passwordFree = _secret.lookupFunction<Void Function(_Text), void Function(_Text)>('secret_password_free');
  late final _store = _secret
      .lookupFunction<
        Int32 Function(Pointer<Void>, Pointer<Void>, _Text, _Text, _Text, Pointer<Void>, _Error),
        int Function(Pointer<Void>, Pointer<Void>, _Text, _Text, _Text, Pointer<Void>, _Error)
      >('secret_password_storev_sync');
  late final _clear = _secret
      .lookupFunction<
        Int32 Function(Pointer<Void>, Pointer<Void>, Pointer<Void>, _Error),
        int Function(Pointer<Void>, Pointer<Void>, Pointer<Void>, _Error)
      >('secret_password_clearv_sync');

  late Pointer<Void> _schema;

  /// Runs [work] with a hash table of [attributes].
  T withAttributes<T>(Map<String, String> attributes, T Function(Pointer<Void>) work) {
    final texts = <_Text>[];
    _Text text(String value) {
      final made = _text(value);
      texts.add(made);
      return made;
    }

    Pointer<Void> table() => _tableNew(_glib.lookup('g_str_hash'), _glib.lookup('g_str_equal'));
    final types = table(), values = table();
    for (final MapEntry(:key, :value) in attributes.entries) {
      final name = text(key);
      // 0 is SECRET_SCHEMA_ATTRIBUTE_STRING.
      _tableInsert(types, name.cast(), nullptr);
      _tableInsert(values, name.cast(), text(value).cast());
    }
    _schema = _schemaNew(text('dev.kernoid.sdk.Login'), 0, types);
    try {
      return work(values);
    } finally {
      _schemaFree(_schema);
      _tableFree(types);
      _tableFree(values);
      for (final text in texts) {
        _free(text.cast());
      }
    }
  }

  String? lookup(Pointer<Void> attributes) => _checked((error) {
    final password = _lookup(_schema, attributes, nullptr, error);
    if (password == nullptr) return null;
    final value = _string(password);
    _passwordFree(password);
    return value;
  });

  void store(Pointer<Void> attributes, String label, String value) {
    final name = _text(label), password = _text(value);
    try {
      // No collection named: the default one.
      _checked((error) => _store(_schema, attributes, nullptr, name, password, nullptr, error));
    } finally {
      _free(name.cast());
      _free(password.cast());
    }
  }

  void clear(Pointer<Void> attributes) => _checked((error) => _clear(_schema, attributes, nullptr, error));

  T _checked<T>(T Function(_Error) call) {
    final error = _alloc(sizeOf<Pointer<Void>>()).cast<Pointer<_GError>>();
    try {
      final result = call(error);
      if (error.value == nullptr) return result;
      final message = _string(error.value.ref.message);
      _freeError(error.value);
      throw KeyStoreException('the Secret Service: $message');
    } finally {
      _free(error.cast());
    }
  }

  _Text _text(String value) {
    final bytes = utf8.encode(value);
    // One byte more, which is 0.
    final text = _alloc(bytes.length + 1).cast<Uint8>();
    text.asTypedList(bytes.length).setAll(0, bytes);
    return text;
  }

  String _string(_Text text) {
    var length = 0;
    while (text[length] != 0) {
      length++;
    }
    return utf8.decode(text.asTypedList(length), allowMalformed: true);
  }
}
