// SPDX-License-Identifier: MIT
import 'package:flutter_localizations/flutter_localizations.dart' show GlobalWidgetsLocalizations;
import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_mail/compose.dart';
import 'package:kernoid_ui/ui.dart';

/// A server that says one thing beforehand and may do another when sending.
class _Fake implements Kernoid {
  _Fake({required this.promised, required this.can});

  final bool promised;
  final bool can;
  final asked = <bool>[];

  @override
  Future<SendPlan> sendPlan({required List<String> to}) async =>
      SendPlan(encrypted: promised, reason: promised ? null : 'no key');

  @override
  Future<Sending> sendDraft({required EmailDraft draft, required bool plain}) async {
    asked.add(plain);
    return can || plain
        ? Sending(sent: true, encrypted: can)
        : const Sending(sent: false, encrypted: false, reason: 'your key is locked');
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  /// The view to write in, opened from a page; what it popped is in the list.
  Future<List<Sent?>> open(WidgetTester tester, _Fake account) async {
    final popped = <Sent?>[];
    await tester.pumpWidget(
      KApp(
        mode: KThemeMode.dark,
        onGenerateTitle: (_) => 'kernoid',
        localizationsDelegates: const [AppLocalizations.delegate, GlobalWidgetsLocalizations.delegate],
        supportedLocales: AppLocalizations.supportedLocales,
        home: Builder(
          builder: (context) => KButton(
            label: 'open',
            onPressed: () async => popped.add(
              await Navigator.of(context).push<Sent>(KPageRoute(builder: (_) => ComposePage(account: account))),
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    return popped;
  }

  Future<void> write(WidgetTester tester) async {
    await tester.enterText(
      find.descendant(of: find.byKey(const ValueKey('to')), matching: find.byType(EditableText)),
      'bob@example.org',
    );
    // Asked once typing pauses.
    await tester.pump(const Duration(seconds: 1));
    await tester.pumpAndSettle();
  }

  testWidgets('what was shown as encrypted does not go out unencrypted unasked', (tester) async {
    final account = _Fake(promised: true, can: false);
    final popped = await open(tester, account);
    await write(tester);
    await tester.tap(find.byKey(const ValueKey('send')));
    await tester.pumpAndSettle();
    expect(account.asked, [false]);
    expect(popped, isEmpty);
    // Not sure: the message stays, and the view says now how it would go.
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(account.asked, [false]);
    expect(find.textContaining('your key is locked'), findsOneWidget);

    // Shown as it is, it goes.
    await tester.tap(find.byKey(const ValueKey('send')));
    await tester.pumpAndSettle();
    expect(account.asked, [false, true]);
    expect(popped, [Sent.plain]);
  });

  testWidgets('an encrypted message goes at once', (tester) async {
    final account = _Fake(promised: true, can: true);
    final popped = await open(tester, account);
    await write(tester);
    await tester.tap(find.byKey(const ValueKey('send')));
    await tester.pumpAndSettle();
    expect(account.asked, [false]);
    expect(popped, [Sent.encrypted]);
  });

  testWidgets('a message not sent is only lost when that is confirmed', (tester) async {
    final popped = await open(tester, _Fake(promised: false, can: false));
    await write(tester);
    final navigator = tester.state<NavigatorState>(find.byType(Navigator).first);
    navigator.maybePop();
    await tester.pumpAndSettle();
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(popped, isEmpty);
    expect(find.text('bob@example.org'), findsOneWidget);
    navigator.maybePop();
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('confirm-action')));
    await tester.pumpAndSettle();
    expect(popped, [null]);
  });

  testWidgets('an empty view is left without a question', (tester) async {
    final popped = await open(tester, _Fake(promised: false, can: false));
    tester.state<NavigatorState>(find.byType(Navigator).first).maybePop();
    await tester.pumpAndSettle();
    expect(popped, [null]);
  });
}
