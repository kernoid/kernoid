// SPDX-License-Identifier: MIT
// Logging in on macOS, iOS and Android – through the plugin's platform code (darwin/, android/) –, and on Linux and
// Windows, where the browser comes back to a port of this machine (RFC 8252, 7.3).
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';

import '../login_store.dart';
import '../oidc.dart';
import 'key_store_linux.dart';
import 'key_store_windows.dart';
import 'platform.dart';

/// The system the app runs on.
LoginPlatform createPlatform() => _Native();

const _channel = MethodChannel('dev.kernoid.sdk');

/// The systems that hand a scheme of the app's own back to it, by the plugin's platform code.
final bool _hasSessions = Platform.isMacOS || Platform.isIOS || Platform.isAndroid;

class _Native implements LoginPlatform {
  @override
  Uri redirectUri(String? scheme) {
    if (!_hasSessions) return Uri.parse('http://127.0.0.1/login');
    if (scheme == null) throw ArgumentError.notNull('scheme');
    return Uri.parse('$scheme:/login');
  }

  @override
  LoginStore deviceStore() {
    if (Platform.isWindows) return WindowsKeyStore();
    if (Platform.isLinux) return LinuxKeyStore();
    return const ChannelKeyStore();
  }

  @override
  LoginStore browserStore() => deviceStore();

  @override
  (Uri, AuthorizationRequest)? takeCallback(Uri redirectUri) => null;

  @override
  Future<LoginWindow> window(Uri redirectUri, LoginWindowOptions options) async {
    if (redirectUri.isScheme('http') && InternetAddress.tryParse(redirectUri.host)?.isLoopback == true) {
      return LoopbackWindow.bind(redirectUri, options, options.openBrowser ?? open);
    }
    if (redirectUri.isScheme('http') || redirectUri.isScheme('https') || !_hasSessions) {
      throw UnsupportedError('no login comes back to $redirectUri on this system');
    }
    return _SessionWindow(redirectUri, options);
  }

  @override
  Future<void> open(Uri url) async {
    if (_hasSessions) return _channel.invokeMethod<void>('open', {'url': '$url'});
    // Not through a shell: the URL is an argument, whatever is in it.
    final (program, arguments) = Platform.isWindows
        ? ('rundll32.exe', ['url.dll,FileProtocolHandler', '$url'])
        : ('xdg-open', ['$url']);
    final result = await Process.run(program, arguments);
    if (result.exitCode != 0) throw ProcessException(program, arguments, 'no browser was opened', result.exitCode);
  }
}

/// The system's login window: ASWebAuthenticationSession on Apple's systems, the browser's tab over the app on Android.
class _SessionWindow implements LoginWindow {
  @override
  final Uri redirectUri;
  final LoginWindowOptions _options;
  bool _open = false;

  _SessionWindow(this.redirectUri, this._options);

  @override
  Future<Uri?> open(Uri url, {AuthorizationRequest? request}) async {
    _open = true;
    try {
      final callback = await _channel.invokeMethod<String>('authenticate', {
        'url': '$url',
        'scheme': redirectUri.scheme,
        'private': _options.private,
      });
      return callback == null ? null : Uri.parse(callback);
    } finally {
      _open = false;
    }
  }

  @override
  Future<void> close() async {
    if (_open) await _channel.invokeMethod<void>('cancel');
  }
}

/// The browser comes back to a port of this machine, where the app listens for as long as the login takes.
class LoopbackWindow implements LoginWindow {
  @override
  final Uri redirectUri;
  final HttpServer _server;
  final LoginWindowOptions _options;
  final Future<void> Function(Uri url) _browser;
  final _callback = Completer<Uri?>();

  LoopbackWindow._(this.redirectUri, this._server, this._options, this._browser);

  /// Listens – on the port of [redirectUri], if it names one, otherwise on one that is free.
  static Future<LoopbackWindow> bind(
    Uri redirectUri,
    LoginWindowOptions options,
    Future<void> Function(Uri url) browser,
  ) async {
    final server = await HttpServer.bind(InternetAddress(redirectUri.host), redirectUri.hasPort ? redirectUri.port : 0);
    return LoopbackWindow._(redirectUri.replace(port: server.port), server, options, browser);
  }

  @override
  Future<Uri?> open(Uri url, {AuthorizationRequest? request}) async {
    _server.listen((asked) => unawaited(_answer(asked, request)), onError: (Object _) {});
    await _browser(url);
    return _callback.future;
  }

  Future<void> _answer(HttpRequest asked, AuthorizationRequest? request) async {
    // Whatever else runs on this machine may knock here, too: only the login's own state is let in.
    final expected =
        asked.method == 'GET' &&
        asked.uri.path == redirectUri.path &&
        (request == null || asked.uri.queryParameters['state'] == request.state);
    final response = asked.response;
    try {
      response.headers
        ..contentType = ContentType.html
        ..set('cache-control', 'no-store')
        ..set('referrer-policy', 'no-referrer')
        ..set('content-security-policy', "default-src 'none'; style-src 'unsafe-inline'");
      if (expected) {
        final declined = asked.uri.queryParameters.containsKey('error');
        final message = const HtmlEscape().convert(declined ? 'You can close this page.' : _options.doneMessage);
        response.write(
          '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
          '<meta name="color-scheme" content="light dark"><title>kernoid</title>'
          '<p style="font:1.1rem system-ui;margin:20vh auto;max-width:30rem;padding:1rem;text-align:center">$message</p>',
        );
      } else {
        response.statusCode = HttpStatus.notFound;
      }
      await response.close();
    } on Exception {
      // The browser hung up: it has said what it had to say.
    }
    if (expected && !_callback.isCompleted) _callback.complete(redirectUri.resolveUri(asked.uri));
  }

  @override
  Future<void> close() async {
    if (!_callback.isCompleted) _callback.complete(null);
    await _server.close();
  }
}

/// The Keychain on Apple's systems, the Keystore on Android.
class ChannelKeyStore extends LoginStore {
  /// Reached through the plugin's platform code.
  const ChannelKeyStore();

  Future<String?> _ask(String method, String key, [String? value]) async {
    try {
      return await _channel.invokeMethod<String>(method, {'key': key, 'value': ?value});
    } on PlatformException catch (error) {
      throw KeyStoreException(error.message ?? error.code);
    }
  }

  @override
  Future<String?> read(String key) => _ask('read', key);

  @override
  Future<void> write(String key, String value) => _ask('write', key, value);

  @override
  Future<void> delete(String key) => _ask('delete', key);
}
