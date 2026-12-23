// SPDX-License-Identifier: MIT
import 'package:flutter_localizations/flutter_localizations.dart' show GlobalWidgetsLocalizations;
import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_shell/app/appearance.dart';
import 'package:kernoid_shell/kernoid_shell.dart';
import 'package:kernoid_shell/pages/home.dart';
import 'package:kernoid_shell/pages/login.dart';
import 'package:kernoid_ui/ui.dart';

/// A feature that works on the device alone, as a program's personal archive does.
class _Notes extends KFeature {
  const _Notes();

  @override
  String get id => 'notes';

  @override
  IconData get icon => KIcons.notebook;

  @override
  String label(AppLocalizations l) => 'Notes';

  @override
  bool get onDevice => true;

  @override
  bool offeredBy(Kernoid account) => true;

  @override
  Widget page(Kernoid account) => const Text('notes of the account');

  @override
  Widget pageOnDevice() => const Text('notes on the device');
}

/// A feature on the device that offers the login on its own page.
class _Archive extends _Notes {
  const _Archive();

  @override
  Widget pageOnDevice() => Builder(
    builder: (context) =>
        KButton(key: const ValueKey('connect'), label: 'Connect', onPressed: () => KernoidApp.signIn(context)),
  );
}

/// An account that is signed in, at a server that offers nothing.
class _Account implements Kernoid {
  bool signedOut = false;

  @override
  String get username => 'alice@firma.example';
  @override
  String get server => 'https://login.firma.example';
  @override
  bool offers({required String capability}) => false;
  @override
  bool settingsAvailable() => false;
  @override
  String? keptLogin() => null;
  @override
  Future<void> signOut() async => signedOut = true;
  @override
  Future<E2eStatus> keyStatus() async => const E2eStatus(
    available: false,
    hasKey: false,
    unlocked: false,
    mailOnArrival: false,
    tenantRecovers: false,
    vaultsAllowed: false,
    collectionsAllowed: false,
  );

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

const _wide = Size(1200, 800);
const _narrow = Size(400, 800);

/// A feature that needs an account's server.
class _Mail extends KFeature {
  const _Mail();

  @override
  String get id => 'mail';

  @override
  IconData get icon => KIcons.mail;

  @override
  String label(AppLocalizations l) => 'Mail';

  @override
  bool offeredBy(Kernoid account) => true;

  @override
  Widget page(Kernoid account) => const Text('mail');
}

Future<void> _start(
  WidgetTester tester,
  List<KFeature> features,
  Size size, {
  KBrand brand = KBrand.kernoid,
  bool offersLogin = true,
}) async {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  // An empty key store: no login kept from before.
  KeyStore.instance = KeyStore.memory();
  await tester.pumpWidget(KernoidApp(features: features, brand: brand, offersLogin: offersLogin));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('an app with a feature on the device starts at its home, and offers the login in the side bar', (
    tester,
  ) async {
    await _start(tester, const [_Mail(), _Notes()], const Size(1200, 800));
    expect(find.text('notes on the device'), findsOneWidget);
    expect(find.byKey(const ValueKey('nav-notes')), findsOneWidget);
    // Mail needs a server: not shown before anyone signs in.
    expect(find.byKey(const ValueKey('nav-mail')), findsNothing);
    expect(find.text('Sign in'), findsOneWidget);
    expect(find.text('On this device only'), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('nav-account')));
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('sign-in-browser')), findsOneWidget);
    expect(find.text('notes on the device'), findsNothing);
  });

  testWidgets('narrow, the login is the last item of the bottom bar', (tester) async {
    await _start(tester, const [_Notes()], const Size(400, 800));
    expect(find.text('notes on the device'), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('nav-account')));
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('sign-in-browser')), findsOneWidget);
  });

  for (final (name, size) in [('wide', _wide), ('narrow', _narrow)]) {
    testWidgets('$name, an app that offers no login shows the settings of the device in its place', (tester) async {
      addTearDown(() => Appearance.mode.value = KThemeMode.system);
      await _start(tester, const [_Mail(), _Notes()], size, offersLogin: false);
      expect(find.text('notes on the device'), findsOneWidget);
      expect(find.byKey(const ValueKey('nav-account')), findsNothing);
      expect(find.text('Sign in'), findsNothing);

      await tester.tap(find.byKey(const ValueKey('nav-settings')));
      await tester.pumpAndSettle();
      expect(find.text('Appearance'), findsOneWidget);
      expect(find.byType(LoginPage), findsNothing);
      expect(find.text('Sign in'), findsNothing);
      await tester.tap(find.text('Dark'));
      await tester.pumpAndSettle();
      expect(Appearance.mode.value, KThemeMode.dark);

      await tester.tap(find.byKey(const ValueKey('nav-notes')));
      await tester.pumpAndSettle();
      expect(find.text('notes on the device'), findsOneWidget);
    });

    testWidgets('$name, it may offer the login elsewhere, and whoever signs in sees their account', (tester) async {
      await _start(tester, const [_Archive()], size, offersLogin: false);
      await tester.tap(find.byKey(const ValueKey('connect')));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('sign-in-browser')), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey('back')));
      await tester.pumpAndSettle();
      expect(find.byType(LoginPage), findsNothing);

      await tester.tap(find.byKey(const ValueKey('connect')));
      await tester.pumpAndSettle();
      final account = _Account();
      tester.widget<LoginPage>(find.byType(LoginPage)).onSignedIn(account);
      await tester.pumpAndSettle();
      expect(find.byType(LoginPage), findsNothing);
      expect(find.text('notes of the account'), findsOneWidget);
      expect(find.byKey(const ValueKey('nav-settings')), findsNothing);

      await tester.tap(find.byKey(const ValueKey('nav-account')));
      await tester.pumpAndSettle();
      expect(find.text('Appearance'), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey('sign-out')));
      await tester.pumpAndSettle();
      expect(account.signedOut, isTrue);
      expect(find.byKey(const ValueKey('nav-settings')), findsOneWidget);
      expect(find.byKey(const ValueKey('nav-account')), findsNothing);
    });
  }

  testWidgets('without a login in the bars, the settings say why a kept one could not be resumed', (tester) async {
    var asked = 0;
    await tester.pumpWidget(
      KApp(
        mode: KThemeMode.light,
        onGenerateTitle: (_) => 'Archive',
        localizationsDelegates: const [AppLocalizations.delegate, GlobalWidgetsLocalizations.delegate],
        supportedLocales: AppLocalizations.supportedLocales,
        home: HomePage(
          account: null,
          features: const [_Notes()],
          onSignOut: () {},
          offersLogin: false,
          notice: 'server not reached',
          onSignIn: (_) => asked++,
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('nav-settings')));
    await tester.pumpAndSettle();
    expect(find.text('server not reached'), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('sign-in-again')));
    expect(asked, 1);
  });

  testWidgets('an app whose features all need an account starts at the login, whether it offers it or not', (
    tester,
  ) async {
    for (final offers in [true, false]) {
      await _start(tester, const [_Mail()], _wide, offersLogin: offers);
      expect(find.byKey(const ValueKey('sign-in-browser')), findsOneWidget);
      expect(find.byKey(const ValueKey('nav-account')), findsNothing);
      expect(find.byKey(const ValueKey('nav-settings')), findsNothing);
    }
  });

  testWidgets("a program's app shows its own name, look and word mark; without a brand it is kernoid's", (
    tester,
  ) async {
    const red = Color(0xFFB3261E);
    final brand = KBrand(
      title: (context) => 'Archive',
      light: KTokens.lightTokens.copyWith(accent: red, mono: 'Space Mono'),
      dark: KTokens.darkTokens.copyWith(accent: red, mono: 'Space Mono'),
      wordmark: (context, size) => Text('archive', style: TextStyle(fontSize: size)),
    );
    await _start(tester, const [_Notes()], const Size(1200, 800), brand: brand);
    expect(find.text('archive'), findsOneWidget);
    expect(find.byType(KWordmark), findsNothing);
    final title = tester.widget<Title>(find.byType(Title));
    expect(title.title, 'Archive');
    final context = tester.element(find.text('notes on the device'));
    expect(context.k.accent, red);
    expect(context.k.mono, 'Space Mono');
    expect(KText.mono(context.k).fontFamily, 'Space Mono');
    expect(context.k.sans, KFont.sans);

    await _start(tester, const [_Notes()], const Size(1200, 800));
    expect(find.byType(KWordmark), findsOneWidget);
    expect(tester.widget<Title>(find.byType(Title)).title, 'kernoid');
  });
}
