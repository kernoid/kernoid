// SPDX-License-Identifier: MIT
// What the login asks of the plugin's platform code, and what it makes of the answers.
@TestOn('mac-os')
library;

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_sdk/kernoid_sdk.dart';

import 'fake_login.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('dev.kernoid.sdk');
  final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final kernoid = FakeLogin();
  final kept = <String, String>{};

  setUp(() {
    messenger.setMockMethodCallHandler(channel, (call) async {
      final arguments = call.arguments as Map<Object?, Object?>;
      switch (call.method) {
        case 'authenticate':
          expect(arguments['scheme'], 'org.example.app');
          expect(arguments['private'], true);
          return '${kernoid.accept(Uri.parse(arguments['url']! as String))}';
        case 'read':
          return kept[arguments['key']];
        case 'write':
          kept[arguments['key']! as String] = arguments['value']! as String;
        case 'delete':
          kept.remove(arguments['key']);
      }
      return null;
    });
  });
  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  AppLogin app() => AppLogin(
    issuer: Uri.parse(issuer),
    clientId: 'app',
    scheme: 'org.example.app',
    private: true,
    httpClient: kernoid.client,
  );

  test('the login comes and is kept', () async {
    expect(await app().login(), isTrue);
    expect(kept, hasLength(1));
    final next = app();
    await next.start();
    expect(next.loggedIn, isTrue);
    await next.logout(here: true);
    expect(kept, isEmpty);
  });

  test('a closed window is no error, a failed one is', () async {
    messenger.setMockMethodCallHandler(channel, (_) async => null);
    expect(await app().login(), isFalse);
    messenger.setMockMethodCallHandler(
      channel,
      (_) async => throw PlatformException(code: 'login', message: 'no window'),
    );
    await expectLater(app().login(), throwsA(isA<PlatformException>()));
  });

  test('a key store that fails says why', () async {
    messenger.setMockMethodCallHandler(
      channel,
      (_) async => throw PlatformException(code: 'key_store', message: 'locked'),
    );
    await expectLater(
      LoginStore.device().read('k'),
      throwsA(isA<KeyStoreException>().having((e) => e.message, 'message', 'locked')),
    );
  });
}
