// SPDX-License-Identifier: MIT
/// The frame of an app on kernoid (KPR 0008): logging in, the home with the features the server offers, the account.
/// An app hands [runKernoidApp] its features; mail, calendars, contacts and files are kernoid's own packages, a
/// program built on kernoid brings its own.
library;

import 'package:flutter_localizations/flutter_localizations.dart' show GlobalWidgetsLocalizations;
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_ui/ui.dart';

import 'app/appearance.dart';
import 'app/kept_login.dart';
import 'feature.dart';
import 'pages/home.dart';
import 'pages/login.dart';

export 'app/events.dart';
export 'app/key_store.dart' show KeyStore;
export 'app/notice_inbox.dart';
export 'feature.dart';

/// Starts the app: the Rust side, the look kept on this device, then [KernoidApp] with `features`. A program's app names
/// its own native library – its crate on `kernoid_bridge`, the app's only one – and its own name and look, `brand`
/// (KPR 0008, 20 and 21). One that works without an account hides the login from its bars with `offersLogin: false`
/// ([KernoidApp.offersLogin]).
Future<void> runKernoidApp({
  required List<KFeature> features,
  String? library,
  KBrand brand = KBrand.kernoid,
  bool offersLogin = true,
}) async {
  WidgetsFlutterBinding.ensureInitialized();
  await loadKernoid(library: library);
  await Appearance.load();
  runApp(KernoidApp(features: features, brand: brand, offersLogin: offersLogin));
}

/// The app: the login until an account is signed in, then its home. A login kept from before is resumed at start. An
/// app with a feature that works on the device alone ([KFeature.onDevice]) starts at its home without an account and
/// offers the login in its side bar (KPR 0008, 19), unless it says otherwise ([offersLogin]).
class KernoidApp extends StatefulWidget {
  const KernoidApp({super.key, required this.features, this.brand = KBrand.kernoid, this.offersLogin = true});

  /// The app's features, in the order of the side bar.
  final List<KFeature> features;

  /// Whose app it is: its name, look and word mark; kernoid's unless a program names its own.
  final KBrand brand;

  /// Whether the home without an account shows the login where the account would be. Without it that place holds the
  /// settings of this device; the app may still offer the login elsewhere, with [signIn]. Whoever is signed in sees
  /// their account as in any app. An app whose features all need an account starts at the login either way.
  final bool offersLogin;

  /// Shows the login on top of the page of `context` – for an app that offers it in a place of its own.
  static Future<void> signIn(BuildContext context) async {
    final app = context.findAncestorStateOfType<_KernoidAppState>();
    if (app == null) throw StateError('KernoidApp.signIn needs a context below KernoidApp');
    await Navigator.of(context).push(
      KPageRoute<void>(
        builder: (context) => KScaffold(
          topBar: KTopBar(title: AppLocalizations.of(context).signIn),
          body: LoginPage(
            notice: app._resumeError,
            onSignedIn: (account) {
              Navigator.of(context).popUntil((route) => route.isFirst);
              app._signedIn(account);
            },
          ),
        ),
      ),
    );
  }

  /// Wraps the whole app, so that tests can take a picture of it.
  static const screen = ValueKey('kernoid-screen');

  @override
  State<KernoidApp> createState() => _KernoidAppState();
}

class _KernoidAppState extends State<KernoidApp> {
  Kernoid? _account;

  /// Resuming a kept login; the login page waits until it is done.
  bool _resuming = true;

  /// Why a kept login could not be resumed – shown on the login page.
  String? _resumeError;

  /// Whether the app works before anyone signs in.
  bool get _onDevice => widget.features.any((feature) => feature.onDevice);

  @override
  void initState() {
    super.initState();
    _resume();
  }

  Future<void> _resume() async {
    try {
      final account = await KeptLogin.resume();
      if (mounted) setState(() => _account = account);
    } on KernoidError catch (error) {
      // Ended at the server: sign in again. Anything else (offline): the kept login stays for the next start.
      if (mounted && !error.unauthorized) setState(() => _resumeError = error.message);
    } finally {
      if (mounted) setState(() => _resuming = false);
    }
  }

  Future<void> _signedIn(Kernoid account) async {
    setState(() {
      _account = account;
      _resumeError = null;
    });
    await KeptLogin.keep(account);
  }

  Future<void> _signOut() async {
    final account = _account;
    setState(() => _account = null);
    await KeptLogin.forget();
    if (account == null) return;
    // What the features registered with the system goes with the account.
    for (final feature in widget.features) {
      try {
        await feature.signingOutOf(account);
      } catch (_) {}
    }
    try {
      await account.signOut();
    } catch (_) {
      // Offline: the login ends at the server when its refresh token expires.
    }
  }

  @override
  Widget build(BuildContext context) {
    final account = _account;
    return RepaintBoundary(
      key: KernoidApp.screen,
      child: ValueListenableBuilder<KThemeMode>(
        valueListenable: Appearance.mode,
        builder: (context, mode, _) => KApp(
          onGenerateTitle: (context) => widget.brand.title?.call(context) ?? AppLocalizations.of(context).appTitle,
          mode: mode,
          brand: widget.brand,
          localizationsDelegates: [
            AppLocalizations.delegate,
            GlobalWidgetsLocalizations.delegate,
            for (final feature in widget.features) ...feature.localizationsDelegates,
          ],
          supportedLocales: AppLocalizations.supportedLocales,
          home: _resuming
              ? const KScaffold(body: KLoading())
              : account == null && !_onDevice
              ? LoginPage(onSignedIn: _signedIn, notice: _resumeError)
              // A new home for every account: the features' sessions start again with it.
              : HomePage(
                  key: ObjectKey(account),
                  account: account,
                  features: widget.features,
                  offersLogin: widget.offersLogin,
                  onSignIn: KernoidApp.signIn,
                  onSignOut: _signOut,
                  onSignedIn: _signedIn,
                  notice: _resumeError,
                ),
        ),
      ),
    );
  }
}
