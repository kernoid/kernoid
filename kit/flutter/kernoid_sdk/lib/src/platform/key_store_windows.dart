// SPDX-License-Identifier: MIT
// Windows keeps no more than 2.5 KB in its Credential Manager, less than a login can take. So the login is a file of
// the person's profile, encrypted with the Data Protection API – by a key only this person's Windows login opens.
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import '../login_store.dart';

/// Files under the Data Protection API.
class WindowsKeyStore extends LoginStore {
  final Directory _directory;

  /// Another directory is for tests.
  WindowsKeyStore({Directory? directory}) : _directory = directory ?? _default();

  static Directory _default() {
    final profile = Platform.environment['LOCALAPPDATA'];
    if (profile == null) throw const KeyStoreException('LOCALAPPDATA is not set');
    final app = Platform.resolvedExecutable.split(r'\').last;
    return Directory('$profile\\kernoid_sdk\\$app');
  }

  File _file(String key) => File('${_directory.path}\\${sha256.convert(utf8.encode(key))}');

  @override
  Future<String?> read(String key) async {
    final file = _file(key);
    if (!await file.exists()) return null;
    final opened = _protection(await file.readAsBytes(), key, protect: false);
    // Of another person or machine, or broken: nothing kept.
    return opened == null ? null : utf8.decode(opened, allowMalformed: true);
  }

  @override
  Future<void> write(String key, String value) async {
    final sealed = _protection(utf8.encode(value), key, protect: true);
    if (sealed == null) throw const KeyStoreException('Windows could not encrypt the login');
    await _directory.create(recursive: true);
    // Whole or not at all: a renewed login replaces one that is used up.
    final part = File('${_file(key).path}.part');
    await part.writeAsBytes(sealed, flush: true);
    await part.rename(_file(key).path);
  }

  @override
  Future<void> delete(String key) async {
    final file = _file(key);
    if (await file.exists()) await file.delete();
  }
}

/// DATA_BLOB.
final class _Blob extends Struct {
  @Uint32()
  external int length;
  external Pointer<Uint8> data;
}

typedef _ProtectC = Int32 Function(
  Pointer<_Blob>,
  Pointer<Void>,
  Pointer<_Blob>,
  Pointer<Void>,
  Pointer<Void>,
  Uint32,
  Pointer<_Blob>,
);
typedef _Protect = int Function(
  Pointer<_Blob>,
  Pointer<Void>,
  Pointer<_Blob>,
  Pointer<Void>,
  Pointer<Void>,
  int,
  Pointer<_Blob>,
);

/// CryptProtectData or CryptUnprotectData, bound to [key]: what is kept under one cannot be moved to another. Null if
/// Windows refuses.
Uint8List? _protection(Uint8List data, String key, {required bool protect}) {
  final kernel = DynamicLibrary.open('kernel32.dll');
  final alloc = kernel.lookupFunction<Pointer<Void> Function(Uint32, Size), Pointer<Void> Function(int, int)>(
    'LocalAlloc',
  );
  final free = kernel.lookupFunction<Pointer<Void> Function(Pointer<Void>), Pointer<Void> Function(Pointer<Void>)>(
    'LocalFree',
  );
  final call = DynamicLibrary.open('crypt32.dll')
      .lookupFunction<_ProtectC, _Protect>(protect ? 'CryptProtectData' : 'CryptUnprotectData');

  // LPTR: fixed, and zeroed.
  Pointer<Void> make(int size) {
    final made = alloc(0x40, size);
    return made == nullptr ? throw const KeyStoreException('out of memory') : made;
  }

  final made = <Pointer<Void>>[];
  Pointer<_Blob> blob(List<int> bytes) {
    final content = make(bytes.length + 1).cast<Uint8>();
    made.add(content.cast());
    content.asTypedList(bytes.length).setAll(0, bytes);
    final blob = make(sizeOf<_Blob>()).cast<_Blob>();
    made.add(blob.cast());
    blob.ref
      ..length = bytes.length
      ..data = content;
    return blob;
  }

  try {
    final input = blob(data), entropy = blob(utf8.encode(key));
    final output = make(sizeOf<_Blob>()).cast<_Blob>();
    made.add(output.cast());
    // CRYPTPROTECT_UI_FORBIDDEN.
    if (call(input, nullptr, entropy, nullptr, nullptr, 1, output) == 0) return null;
    final result = Uint8List.fromList(output.ref.data.asTypedList(output.ref.length));
    free(output.ref.data.cast());
    return result;
  } finally {
    made.forEach(free);
  }
}
