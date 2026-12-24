// SPDX-License-Identifier: MIT
// An app's login on a system made of stubs, against a kernoid that, like the real one, ends the login when a refresh
// token is used twice. The loopback server of Linux and Windows runs
// for real.
@TestOn('vm')
library;

import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_sdk/kernoid_sdk.dart';
import 'package:kernoid_sdk/src/platform/platform.dart';
import 'package:kernoid_sdk/src/platform/platform_io.dart';

import 'fake_login.dart';

/// A system whose browser does what the test says.
class FakePlatform implements LoginPlatform {
  FutureOr<Uri?> Function(Uri url) browser = (_) => null;
  final List<Uri> opened = [];
  final LoginStore store = LoginStore.memory();

  @override
  Uri redirectUri(String? scheme) => Uri.parse('$scheme:/login');
  @override
  LoginStore deviceStore() => store;
  @override
  LoginStore browserStore() => store;
  @override
  (Uri, AuthorizationRequest)? takeCallback(Uri redirectUri) => null;
  @override
  Future<LoginWindow> window(Uri redirectUri, LoginWindowOptions options) async => FakeWindow(this, redirectUri);
  @override
  Future<void> open(Uri url) async => opened.add(url);
}

class FakeWindow implements LoginWindow {
  final FakePlatform _platform;
  final _closed = Completer<Uri?>();
  @override
  final Uri redirectUri;

  FakeWindow(this._platform, this.redirectUri);

  @override
  Future<Uri?> open(Uri url, {AuthorizationRequest? request}) {
    _platform.opened.add(url);
    return Future.any([Future.sync(() => _platform.browser(url)), _closed.future]);
  }

  @override
  Future<void> close() async {
    if (!_closed.isCompleted) _closed.complete(null);
  }
}

/// A store several processes share, one at a time.
class SharedStore extends LoginStore {
  final Map<String, String> values = {};
  final _changes = StreamController<void>.broadcast();
  final Set<String> used = {};
  Future<void> _last = Future.value();
  bool full = false;
  bool stuck = false;

  @override
  Future<String?> read(String key) async => values[key];
  @override
  Future<void> write(String key, String value) async {
    if (full) throw const KeyStoreException('full');
    values[key] = value;
    _changes.add(null);
  }

  @override
  Future<void> delete(String key) async {
    if (stuck) throw const KeyStoreException('stuck');
    values.remove(key);
    _changes.add(null);
  }

  @override
  Stream<void> changes(String key) => _changes.stream;
  @override
  bool wasUsed(String key, String token) => used.contains(token);
  @override
  void noteUsed(String key, String token) => used.add(token);
  @override
  Future<T> alone<T>(String key, Future<T> Function() work) {
    final mine = _last.then((_) => work());
    _last = mine.then<void>((_) {}, onError: (Object _) {});
    return mine;
  }
}

void main() {
  late FakeLogin kernoid;
  late FakePlatform system;
  final real = platform;

  setUp(() {
    kernoid = FakeLogin();
    platform = system = FakePlatform()..browser = kernoid.accept;
  });
  tearDown(() => platform = real);

  AppLogin app({LoginStore? store, Uri? redirectUri, Future<void> Function(Uri)? openBrowser}) => AppLogin(
    issuer: Uri.parse(issuer),
    clientId: 'app',
    scheme: 'org.example.app',
    redirectUri: redirectUri,
    scopes: ['urn:kernoid:data'],
    store: store,
    openBrowser: openBrowser,
    httpClient: kernoid.client,
  );

  Future<AppLogin> loggedIn({LoginStore? store}) async {
    final login = app(store: store);
    expect(await login.login(), isTrue);
    return login;
  }

  group('the way in and out', () {
    test('logs in, and is found again by the next start', () async {
      final first = app();
      expect(await first.start(), isNull);
      expect(first.loggedIn, isFalse);
      await expectLater(first.header(), throwsA(isA<LoginRequiredException>()));
      final heard = <bool>[];
      first.onChange.listen(heard.add);
      expect(await first.login(), isTrue);
      expect(system.opened.single.queryParameters['redirect_uri'], 'org.example.app:/login');
      expect(first.claims?.sub, 'account-1');
      expect(first.scopes, contains('urn:kernoid:data'));
      expect(await first.header(), 'Bearer kat1.1');
      expect(heard, [true]);

      final next = app();
      await next.start();
      expect(next.loggedIn, isTrue);
      expect(await next.accessToken(), 'kat1.1');
    });

    test('says when the person closed the window, or declined', () async {
      final login = app();
      system.browser = (_) => null;
      expect(await login.login(), isFalse);
      system.browser = (url) =>
          Uri.parse('org.example.app:/login?error=access_denied&state=${url.queryParameters['state']}');
      await expectLater(login.login(), throwsA(isA<OidcException>().having((e) => e.error, 'error', 'access_denied')));
      expect(login.loggedIn, isFalse);
    });

    test('a second login takes the place of the first', () async {
      final login = app();
      final never = Completer<Uri?>();
      system.browser = (_) => never.future;
      final first = login.login();
      await pumpEventQueue();
      system.browser = kernoid.accept;
      expect(await login.login(), isTrue);
      expect(await first, isFalse);
      system.browser = (_) => never.future;
      final third = login.login();
      await pumpEventQueue();
      await login.cancel();
      expect(await third, isFalse);
      expect(login.loggedIn, isTrue);
    });

    test('logs out here, or at kernoid too', () async {
      final here = await loggedIn();
      system.opened.clear();
      await here.logout(here: true);
      expect(kernoid.revoked, ['krt1.1']);
      expect(system.opened, isEmpty);
      await expectLater(here.accessToken(), throwsA(isA<LoginRequiredException>()));
      expect(await system.store.read('kernoid:login:$issuer:app'), isNull);

      final everywhere = await loggedIn();
      system.opened.clear();
      system.browser = (_) => Uri.parse('org.example.app:/login');
      await everywhere.logout();
      expect(system.opened.single.path, '/end_session');
      expect(system.opened.single.queryParameters['post_logout_redirect_uri'], 'org.example.app:/login');
      expect(everywhere.loggedIn, isFalse);
    });

    test('takes only a scheme that is its own', () {
      for (final scheme in ['https', 'todo', 'Org.example', 'org.example/x', '']) {
        expect(
          () => AppLogin(issuer: Uri.parse(issuer), clientId: 'app', scheme: scheme),
          throwsArgumentError,
          reason: scheme,
        );
      }
    });

    test('gives the tokens back although the store does not forget them', () async {
      final store = SharedStore();
      final login = await loggedIn(store: store);
      store.stuck = true;
      final changes = <bool>[];
      login.onChange.listen(changes.add);
      await login.logout(here: true);
      await pumpEventQueue();
      expect(login.loggedIn, isFalse);
      expect(changes, [false]);
      expect(kernoid.revoked, ['krt1.1']);
    });

    test('fails to log in when the login cannot be kept', () async {
      final login = app(store: SharedStore()..full = true);
      await expectLater(login.login(), throwsA(isA<KeyStoreException>()));
      expect(login.loggedIn, isFalse);
    });
  });

  group('renewing', () {
    test('happens before the token expires, once for all who ask', () async {
      kernoid.expiresIn = 30;
      final login = await loggedIn();
      kernoid.expiresIn = 3600;
      expect(await Future.wait([login.header(), login.header(), login.accessToken()]), [
        'Bearer kat1.2',
        'Bearer kat1.2',
        'kat1.2',
      ]);
      expect(kernoid.refreshes, 1);
    });

    test('happens once among all that share the login', () async {
      final store = SharedStore();
      await loggedIn(store: store);
      final others = [for (var i = 0; i < 5; i++) app(store: store)];
      for (final other in others) {
        await other.start();
      }
      expect(await Future.wait([for (final other in others) other.refused('Bearer kat1.1')]), everyElement(isTrue));
      expect(kernoid.refreshes, 1);
      expect(await others.last.accessToken(), 'kat1.2');
      // One logs out: the others hear of it.
      final heard = <bool>[];
      others.last.onChange.listen(heard.add);
      await others.first.logout(here: true);
      await pumpEventQueue();
      expect(others.last.loggedIn, isFalse);
      expect(heard, [false]);
      expect(kernoid.ended, isFalse);
    });

    test('does not use a token that a copy of the store has used', () async {
      final store = SharedStore();
      final original = await loggedIn(store: store);
      final copy = SharedStore()..values.addAll(store.values);
      await original.refused('Bearer kat1.1');
      copy.used.addAll(store.used);
      final duplicate = app(store: copy);
      await duplicate.start();
      expect(duplicate.loggedIn, isTrue);
      await expectLater(duplicate.refused('Bearer kat1.1'), throwsA(isA<LoginRequiredException>()));
      expect(duplicate.loggedIn, isFalse);
      expect((kernoid.ended, kernoid.refreshes), (false, 1));
      expect(await original.accessToken(), 'kat1.2');
    });

    test('keeps the login through a broken network, and drops it when kernoid has ended it', () async {
      kernoid.expiresIn = 30;
      final login = await loggedIn();
      kernoid.offline = true;
      // Still good for some seconds.
      expect(await login.accessToken(), 'kat1.1');
      await expectLater(
        login.refused('Bearer kat1.1'),
        throwsA(isA<KernoidException>().having((e) => e.kind, 'kind', ErrorKind.unavailable)),
      );
      expect(login.loggedIn, isTrue);
      kernoid
        ..offline = false
        ..ended = true;
      final heard = <bool>[];
      login.onChange.listen(heard.add);
      await expectLater(
        login.accessToken(),
        throwsA(isA<LoginRequiredException>().having((e) => e.cause?.error, 'cause', 'invalid_grant')),
      );
      await pumpEventQueue();
      expect(heard, [false]);
    });

    test('ends with its application', () async {
      final login = await loggedIn();
      kernoid
        ..ended = true
        ..endsWith = 'invalid_client';
      await expectLater(login.refused('Bearer kat1.1'), throwsA(isA<LoginRequiredException>()));
      expect(login.loggedIn, isFalse);
    });

    test('goes on when the new tokens cannot be kept', () async {
      final store = SharedStore();
      final login = await loggedIn(store: store);
      store.full = true;
      await login.refused('Bearer kat1.1');
      expect(await login.accessToken(), 'kat1.2');
      // Not with the used token that is still in the store.
      await login.refused('Bearer kat1.2');
      expect(await login.accessToken(), 'kat1.3');
      expect(kernoid.ended, isFalse);
    });

    test('refuses tokens of someone else', () async {
      final login = await loggedIn();
      kernoid.sub = 'account-2';
      await expectLater(
        login.refused('Bearer kat1.1'),
        throwsA(isA<LoginRequiredException>().having((e) => e.message, 'message', contains('someone else'))),
      );
      expect(login.loggedIn, isFalse);
    });

    test('of a login that ended meanwhile gives its tokens back', () async {
      final login = await loggedIn();
      final renewing = login.refused('Bearer kat1.1');
      final failed = expectLater(renewing, throwsA(isA<LoginRequiredException>()));
      await login.logout(here: true);
      await failed;
      expect(login.loggedIn, isFalse);
      expect(await system.store.read('kernoid:login:$issuer:app'), isNull);
    });
  });

  group('over a port of this machine', () {
    setUp(() => platform = createPlatform());

    test('the browser comes back, and only the login is let in', () async {
      final seen = <String>[];
      final login = app(
        store: LoginStore.memory(),
        redirectUri: Uri.parse('http://127.0.0.1/login'),
        openBrowser: (url) async {
          final http = HttpClient();
          Future<int> visit(Uri uri) async {
            final response = await (await http.getUrl(uri)).close();
            seen.add(await response.transform(systemEncoding.decoder).join());
            return response.statusCode;
          }

          final back = kernoid.accept(url);
          expect(back.hasPort, isTrue);
          unawaited(
            Future(() async {
              expect(await visit(back.replace(path: '/favicon.ico')), 404);
              expect(await visit(back.replace(queryParameters: {'code': 'evil', 'state': 'x'})), 404);
              expect(await visit(back), 200);
              http.close();
            }),
          );
        },
      );
      expect(await login.login(), isTrue);
      expect(login.loggedIn, isTrue);
      await pumpEventQueue();
      expect(seen.last, contains('You are logged in.'));
      // Nobody listens any more.
      await expectLater(
        Socket.connect('127.0.0.1', Uri.parse(kernoid.asked!.queryParameters['redirect_uri']!).port),
        throwsA(isA<SocketException>()),
      );
    });

    test('waits until it is cancelled', () async {
      final login = app(
        store: LoginStore.memory(),
        redirectUri: Uri.parse('http://127.0.0.1/login'),
        openBrowser: (_) async {},
      );
      final waiting = login.login();
      await Future<void>.delayed(const Duration(milliseconds: 50));
      await login.cancel();
      expect(await waiting, isFalse);
    });

    test('and nowhere else', () async {
      final login = app(store: LoginStore.memory(), redirectUri: Uri.parse('https://app.example.org/login'));
      await expectLater(login.login(), throwsUnsupportedError);
    });
  });
}
