// SPDX-License-Identifier: MIT
// The login of an app: the browser window of `OidcClient`'s flow, and tokens that are kept, renewed and given to
// `JmapClient`.
//
// kernoid replaces a refresh token each time it is used, and takes one used twice for stolen: it ends the login. So
// there is one renewal at a time – over all tabs, in a browser –, and the new token is kept before anything else is
// done with it.
import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import 'auth.dart';
import 'errors.dart';
import 'jmap/types.dart';
import 'login_store.dart';
import 'oidc.dart';
import 'platform/platform.dart';

/// Renew an access token this long before it expires.
const _early = Duration(minutes: 1);

/// Logs people in to an app and keeps them logged in, on every system Flutter runs on.
///
/// ```dart
/// final login = AppLogin(
///   issuer: Uri.parse('https://kernoid.example.org'),
///   clientId: '<the application\'s id>',
///   scheme: 'org.example.todo',
///   scopes: ['urn:kernoid:data'],
/// );
/// await login.start();                           // finds the login kept, or completes one (in a browser)
/// if (!login.loggedIn) await login.login();      // on a button
/// ```
class AppLogin implements Authorization {
  /// The protocol underneath, e.g. for `oidc.userinfo(await login.accessToken())`.
  final OidcClient oidc;

  /// Where the browser comes back. Registered so at the application – of `http://127.0.0.1/login` any port goes.
  final Uri redirectUri;

  /// Where the browser comes back after a [logout].
  final Uri postLogoutRedirectUri;

  final LoginStore _store;
  final LoginWindowOptions _options;
  final String _key;
  final _changes = StreamController<bool>.broadcast();
  StreamSubscription<void>? _others;
  Tokens? _tokens;

  /// The store refused the tokens there are now: what it holds is older.
  bool _unkept = false;
  Future<Tokens>? _renewing;
  LoginWindow? _window;

  /// The login of the application [clientId] at the instance [issuer].
  ///
  /// [scheme] is the app's own, with a dot in it: its application id, usually. It makes the redirect URI, unless
  /// [redirectUri] names one: `<scheme>:/login` on macOS, iOS and Android, `http://127.0.0.1/login` on Linux and
  /// Windows, the page's address on the web. Register those of the systems the app is made for.
  ///
  /// [postLogoutRedirectUri]: where [logout] leads, the same address unless said otherwise.
  ///
  /// [scopes]: as few as the app needs; `openid` is added. [store]: where the login is kept, the system's key store
  /// unless said otherwise. [private]: a login window without the browser's cookies, on Apple's systems. [doneMessage]:
  /// what the page says that the browser is left with on Linux and Windows. [openBrowser]: how to open a page there.
  factory AppLogin({
    required Uri issuer,
    required String clientId,
    String? scheme,
    Uri? redirectUri,
    Uri? postLogoutRedirectUri,
    List<String> scopes = const [],
    LoginStore? store,
    bool private = false,
    String doneMessage = 'You are logged in. You can close this page and go back to the app.',
    Future<void> Function(Uri url)? openBrowser,
    http.Client? httpClient,
  }) {
    if (scheme != null && !RegExp(r'^[a-z][a-z0-9+-]*(\.[a-z0-9+-]+)+$').hasMatch(scheme)) {
      throw ArgumentError.value(scheme, 'scheme', 'lower case, with a dot: org.example.app');
    }
    final back = redirectUri ?? platform.redirectUri(scheme);
    return AppLogin._(
      OidcClient(issuer: issuer, clientId: clientId, scopes: scopes, httpClient: httpClient),
      back,
      postLogoutRedirectUri ?? back,
      store ?? LoginStore.device(),
      LoginWindowOptions(private: private, doneMessage: doneMessage, openBrowser: openBrowser),
    );
  }

  AppLogin._(this.oidc, this.redirectUri, this.postLogoutRedirectUri, this._store, this._options)
    : _key = 'kernoid:login:${oidc.issuer}:${oidc.clientId}';

  /// The verified claims of the person logged in: `sub` is the account's id.
  IdTokenClaims? get claims => _tokens?.claims;

  /// Whether someone is logged in. That kernoid ended the login shows with the next request.
  bool get loggedIn => _tokens != null;

  /// The scopes that were granted; an app may get fewer than it asked for.
  Set<String> get scopes => {...?_tokens?.scope.split(' ').where((scope) => scope.isNotEmpty)};

  /// Whether someone is logged in, whenever that changes – in another tab, too, with [LoginStore.browser].
  Stream<bool> get onChange => _changes.stream;

  /// To call once when the app starts, before anything else: finds the login kept. In a browser it also completes a
  /// login if the page is its callback, and gives back the `appState` of [login]; throws an [OidcException] if that
  /// login was declined.
  Future<String?> start() async {
    _others ??= _store.changes(_key).listen((_) => unawaited(_reload()));
    _tokens = await _read();
    if (_tokens != null) _changes.add(true);
    final came = platform.takeCallback(redirectUri);
    if (came == null) return null;
    final (callback, request) = came;
    await _begin(await oidc.handleCallback(callback, request));
    return request.appState;
  }

  /// Shows kernoid's login in the system's browser, and returns whether the person logged in: false if they closed the
  /// window, or [cancel] or another call did. Throws an [OidcException] if the login was declined.
  ///
  /// In a browser the page is left and this never returns; [start] goes on when they come back, with [appState].
  ///
  /// [prompt]: `login` asks for a fresh login although the browser knows the person. [maxAge]: the login may be at most
  /// this old. [tenant]: only accounts of this tenant.
  Future<bool> login({String? prompt, Duration? maxAge, String? tenant, String? appState}) async {
    await cancel();
    final window = _window = await platform.window(redirectUri, _options);
    try {
      final request = await oidc.authorizationRequest(
        redirectUri: window.redirectUri,
        prompt: prompt,
        maxAge: maxAge,
        tenant: tenant,
        appState: appState,
      );
      if (_window != window) return false;
      final callback = await window.open(request.url, request: request);
      if (callback == null) return false;
      await _begin(await oidc.handleCallback(callback, request));
      return true;
    } finally {
      if (_window == window) _window = null;
      await window.close();
    }
  }

  /// Gives up a [login] that waits for the browser. On Linux and Windows the app cannot tell when the person closed the
  /// page, so offer it there.
  Future<void> cancel() async {
    final window = _window;
    _window = null;
    await window?.close();
  }

  /// Logs out: gives the tokens back and opens kernoid, to end the session there, too – otherwise the browser lets the
  /// same person in again without asking. With [here], only this app forgets the login, and no page opens; ask with
  /// `prompt: 'login'` the next time.
  ///
  /// Register [postLogoutRedirectUri] at the application. On Linux and Windows the browser stays at kernoid.
  Future<void> logout({bool here = false}) async {
    final tokens = _tokens;
    await _end();
    if (tokens == null) return;
    // Best effort: they expire by themselves.
    await oidc.revoke(tokens.refreshToken ?? tokens.accessToken).catchError((Object _) {});
    if (here) return;
    await cancel();
    // A loopback address has another port each time, and post-logout redirect URIs match exactly.
    final loopback = const {'127.0.0.1', '::1'}.contains(postLogoutRedirectUri.host) && !postLogoutRedirectUri.hasPort;
    final back = loopback ? null : postLogoutRedirectUri;
    final url = await oidc.logoutUrl(idToken: tokens.idToken, postLogoutRedirectUri: back);
    if (back == null || back.isScheme('http') || back.isScheme('https')) {
      return _options.openBrowser == null ? platform.open(url) : _options.openBrowser!(url);
    }
    final window = _window = await platform.window(back, _options);
    try {
      await window.open(url);
    } finally {
      if (_window == window) _window = null;
      await window.close();
    }
  }

  /// An access token that is still good, renewed if need be. Throws a [LoginRequiredException] when the login has ended.
  Future<String> accessToken() async {
    final tokens = _tokens ?? (throw const LoginRequiredException());
    if (tokens.expiresAt.subtract(_early).isAfter(DateTime.now())) return tokens.accessToken;
    try {
      return (await _renew(tokens.accessToken)).accessToken;
    } on LoginRequiredException {
      rethrow;
    } on Exception {
      // Not reachable right now, but the token has a few seconds left.
      if (tokens.expiresAt.isAfter(DateTime.now())) return tokens.accessToken;
      rethrow;
    }
  }

  @override
  Future<String> header() async => 'Bearer ${await accessToken()}';

  @override
  Future<bool> refused(String header) async {
    await _renew(header.substring('Bearer '.length));
    return true;
  }

  /// Ends [onChange], for an app that has several logins. The login itself stays kept.
  Future<void> close() async {
    await cancel();
    await _others?.cancel();
    await _changes.close();
  }

  /// New tokens in place of those with this access token – by whoever comes first.
  Future<Tokens> _renew(String accessToken) => _renewing ??= _store
      .alone(_key, () async {
        final tokens = _unkept ? _tokens : await _read();
        if (tokens == null || _tokens == null) return _ended('nobody is logged in');
        if (tokens.accessToken != accessToken) return _tokens = tokens;
        final refreshToken = tokens.refreshToken;
        if (refreshToken == null) return _ended('the login has expired');
        if (_store.wasUsed(_key, refreshToken)) return _ended('the login went on in another tab');
        final Tokens renewed;
        try {
          renewed = await oidc.refresh(refreshToken);
        } on OidcException catch (error) {
          // The second: the application was switched off or removed.
          if (const {'invalid_grant', 'invalid_client'}.contains(error.error)) {
            return _ended('the login has ended', error);
          }
          rethrow;
        }
        _store.noteUsed(_key, refreshToken);
        if (renewed.claims.sub != tokens.claims.sub) return _ended("the login is someone else's now");
        final now = Tokens(
          accessToken: renewed.accessToken,
          idToken: renewed.idToken,
          refreshToken: renewed.refreshToken ?? refreshToken,
          expiresAt: renewed.expiresAt,
          scope: renewed.scope.isEmpty ? tokens.scope : renewed.scope,
          claims: renewed.claims,
        );
        // Logged out meanwhile: stay so.
        if (_tokens == null) {
          await oidc.revoke(now.refreshToken!).catchError((Object _) {});
          throw const LoginRequiredException();
        }
        _tokens = now;
        try {
          await _store.write(_key, jsonEncode(now));
          _unkept = false;
        } on Exception {
          // The app goes on with what it has in memory; the next start asks for a login.
          _unkept = true;
        }
        return now;
      })
      .whenComplete(() => _renewing = null);

  Future<Never> _ended(String message, [OidcException? cause]) async {
    await _end();
    throw LoginRequiredException(message, cause);
  }

  Future<void> _begin(Tokens tokens) async {
    await _store.write(_key, jsonEncode(tokens));
    _tokens = tokens;
    _unkept = false;
    if (!_changes.isClosed) _changes.add(true);
  }

  Future<void> _end() async {
    final was = loggedIn;
    _tokens = null;
    try {
      await _store.delete(_key);
    } on Exception {
      // What is still kept is of no use: the login has ended, or logout is about to give the tokens back.
    }
    if (was && !_changes.isClosed) _changes.add(false);
  }

  /// Another tab logged in, renewed or logged out.
  Future<void> _reload() async {
    final was = loggedIn;
    _tokens = await _read();
    if (was != loggedIn && !_changes.isClosed) _changes.add(loggedIn);
  }

  Future<Tokens?> _read() async {
    final text = await _store.read(_key);
    if (text == null) return null;
    try {
      return Tokens.fromJson(jsonDecode(text) as Json);
    } on FormatException {
      return null;
    } on TypeError {
      return null;
    }
  }
}
