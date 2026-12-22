// SPDX-License-Identifier: MIT
import '../login_store.dart';
import '../oidc.dart';
import 'platform_io.dart' if (dart.library.js_interop) 'platform_web.dart' as here;

/// What the systems do differently about a login.
abstract interface class LoginPlatform {
  /// Where the browser comes back when the app names no redirect URI: `<scheme>:/login` on Apple's systems and Android,
  /// `http://127.0.0.1/login` on Linux and Windows, the page's own address in a browser.
  Uri redirectUri(String? scheme);

  /// The system's key store; in a browser the tab's storage.
  LoginStore deviceStore();

  /// A browser's storage for all its tabs; elsewhere the key store.
  LoginStore browserStore();

  /// In a browser: the callback in the page's address, if there is one, taken out of it, and the login it belongs to.
  /// Elsewhere nothing.
  (Uri callback, AuthorizationRequest request)? takeCallback(Uri redirectUri);

  /// Gets ready for a login that comes back to [redirectUri].
  Future<LoginWindow> window(Uri redirectUri, LoginWindowOptions options);

  /// Opens a page in the browser and does not wait for it – in a browser: goes there.
  Future<void> open(Uri url);
}

/// How a login window behaves.
class LoginWindowOptions {
  /// A window without the cookies of the system's browser (Apple's systems).
  final bool private;

  /// What the page says that the browser is left with (Linux, Windows).
  final String doneMessage;

  /// Opens a URL in the browser, in place of the system's way (Linux, Windows, and macOS with a loopback address).
  final Future<void> Function(Uri url)? openBrowser;

  /// These options.
  const LoginWindowOptions({required this.private, required this.doneMessage, this.openBrowser});
}

/// The browser's part of one login.
abstract interface class LoginWindow {
  /// The redirect URI to name, with the port that was found.
  Uri get redirectUri;

  /// Shows the login and waits for its callback; null if the person closed the window, or [close] did. In a browser
  /// the page is left, and nothing comes back.
  Future<Uri?> open(Uri url, {AuthorizationRequest? request});

  /// Gives up.
  Future<void> close();
}

/// The system the app runs on. Tests set their own.
LoginPlatform platform = here.createPlatform();
