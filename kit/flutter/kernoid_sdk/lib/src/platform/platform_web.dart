// SPDX-License-Identifier: MIT
// Logging in in a browser: the page is left for kernoid and loaded again when the person comes back.
//
// Tabs that share a login take turns to renew it (Web Locks) and look first whether another has done so already. A
// duplicated tab has a copy of the first one's `sessionStorage` – and so of its refresh token; which tokens were used
// is noted, as hashes, for the whole origin.
import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';

import 'package:crypto/crypto.dart';
import 'package:web/web.dart' as web;

import '../jmap/types.dart';
import '../login_store.dart';
import '../oidc.dart';
import 'platform.dart';

/// The browser.
LoginPlatform createPlatform() => _Browser();

const _pending = 'kernoid:oidc:';

class _Browser implements LoginPlatform {
  @override
  Uri redirectUri(String? scheme) {
    // Where the app lies, whatever page of it is open.
    final base = Uri.parse(web.document.baseURI);
    return Uri(scheme: base.scheme, host: base.host, port: base.hasPort ? base.port : null, path: base.path);
  }

  @override
  LoginStore deviceStore() => _WebStore(web.window.sessionStorage, shared: false);

  @override
  LoginStore browserStore() => _WebStore(web.window.localStorage, shared: true);

  @override
  (Uri, AuthorizationRequest)? takeCallback(Uri redirectUri) {
    final page = Uri.parse(web.window.location.href);
    final params = page.queryParameters;
    final state = params['state'];
    if (state == null || !(params.containsKey('code') || params.containsKey('error'))) return null;
    if (page.origin != redirectUri.origin || page.path != redirectUri.path) return null;
    final storage = web.window.sessionStorage;
    final kept = storage.getItem('$_pending$state');
    // Another library's callback, or one that was dealt with already.
    if (kept == null) return null;
    storage.removeItem('$_pending$state');
    // The code out of the address bar and the history.
    final rest = {...page.queryParametersAll}
      ..removeWhere(
        (name, _) => const {'code', 'state', 'iss', 'error', 'error_description', 'session_state'}.contains(name),
      );
    final query = rest.isEmpty ? '' : '?${Uri(queryParameters: rest).query}';
    final fragment = page.hasFragment ? '#${page.fragment}' : '';
    web.window.history.replaceState(web.window.history.state, '', '${page.path}$query$fragment');
    return (page, AuthorizationRequest.fromJson(jsonDecode(kept) as Json));
  }

  @override
  Future<LoginWindow> window(Uri redirectUri, LoginWindowOptions options) async => _Redirect(redirectUri);

  @override
  Future<void> open(Uri url) async => web.window.location.assign('$url');
}

class _Redirect implements LoginWindow {
  @override
  final Uri redirectUri;
  final _never = Completer<Uri?>();

  _Redirect(this.redirectUri);

  @override
  Future<Uri?> open(Uri url, {AuthorizationRequest? request}) {
    if (request != null) web.window.sessionStorage.setItem('$_pending${request.state}', jsonEncode(request));
    web.window.location.assign('$url');
    return _never.future;
  }

  @override
  Future<void> close() async {
    if (!_never.isCompleted) _never.complete(null);
  }
}

class _WebStore extends LoginStore {
  final web.Storage _storage;
  final bool _shared;

  const _WebStore(this._storage, {required this._shared});

  @override
  Future<String?> read(String key) async => _storage.getItem(key);

  @override
  Future<void> write(String key, String value) async => _storage.setItem(key, value);

  @override
  Future<void> delete(String key) async => _storage.removeItem(key);

  @override
  Future<T> alone<T>(String key, Future<T> Function() work) async {
    // Not there on a page without HTTPS.
    if (!web.window.navigator.has('locks')) return work();
    final done = Completer<T>();
    await web.window.navigator.locks
        .request(
          key,
          ((web.Lock? _) {
            return work().then<void>(done.complete, onError: done.completeError).then<JSAny?>((_) => null).toJS;
          }).toJS,
        )
        .toDart;
    return done.future;
  }

  @override
  Stream<void> changes(String key) {
    if (!_shared) return const Stream.empty();
    late final StreamController<void> controller;
    final listener = ((web.StorageEvent event) {
      // No key: everything was cleared.
      if (event.key == null || event.key == key) controller.add(null);
    }).toJS;
    controller = StreamController(
      onListen: () => web.window.addEventListener('storage', listener),
      onCancel: () => web.window.removeEventListener('storage', listener),
    );
    return controller.stream;
  }

  List<String> _used(String key) {
    try {
      return strings(jsonDecode(web.window.localStorage.getItem('$key:used') ?? '[]'));
    } on FormatException {
      return const [];
    }
  }

  static String _hash(String token) => '${sha256.convert(utf8.encode(token))}';

  @override
  bool wasUsed(String key, String token) => _used(key).contains(_hash(token));

  @override
  void noteUsed(String key, String token) {
    final used = [..._used(key), _hash(token)];
    try {
      web.window.localStorage.setItem('$key:used', jsonEncode(used.sublist(used.length > 20 ? used.length - 20 : 0)));
    } catch (_) {
      // Storage is full or forbidden: a duplicated tab may then end the login, nothing worse.
    }
  }
}
