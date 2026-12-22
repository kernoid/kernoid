// SPDX-License-Identifier: MIT
// The key stores that are reached without platform code, on the systems they are for. On Linux with libsecret's own file
// in place of a keyring: SECRET_BACKEND=file, SECRET_FILE_TEST_PATH and SECRET_FILE_TEST_PASSWORD have to be set.
@TestOn('linux || windows')
library;

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_sdk/kernoid_sdk.dart';

void main() {
  test('keeps, replaces and forgets', () async {
    final store = LoginStore.device();
    final key = 'kernoid:test:${DateTime.now().microsecondsSinceEpoch}';
    expect(await store.read(key), isNull);
    // Longer than what Windows' Credential Manager takes.
    final long = '{"login": "ä€\u{1f511}${'x' * 6000}"}';
    await store.write(key, long);
    expect(await store.read(key), long);
    expect(await store.read('$key:other'), isNull);
    await store.write(key, 'renewed');
    expect(await store.read(key), 'renewed');
    await store.delete(key);
    expect(await store.read(key), isNull);
    await store.delete(key);
  }, skip: Platform.isLinux && Platform.environment['SECRET_BACKEND'] != 'file');
}
