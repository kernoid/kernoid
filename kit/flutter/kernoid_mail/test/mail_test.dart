// SPDX-License-Identifier: MIT
import 'dart:async';

import 'package:flutter_localizations/flutter_localizations.dart' show GlobalWidgetsLocalizations;
import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_mail/mail.dart';
import 'package:kernoid_ui/ui.dart';

EmailSummary _email(String subject) => EmailSummary(
  id: subject,
  from: const [],
  subject: subject,
  preview: '',
  receivedAt: '2027-01-08T12:00:00Z',
  seen: true,
  flagged: false,
  hasAttachment: false,
  encrypted: false,
  locked: false,
);

/// A server in memory: what it has, whether it refuses.
class _Fake implements Kernoid {
  List<EmailSummary> found = [_email('First'), _email('Second')];
  bool refuse = false;
  final pushes = StreamController<AccountEvent>.broadcast();

  @override
  Stream<AccountEvent> watch() => pushes.stream;
  @override
  List<MailAccount> mailAccounts() => const [MailAccount(id: 'A', name: 'alice', isPersonal: true, readOnly: false)];
  @override
  Future<List<Mailbox>> mailboxes({String? accountId}) async => [
    Mailbox(id: 'in', name: 'Inbox', role: 'inbox', total: found.length, unread: 0),
  ];
  @override
  Future<EmailPage> emails({
    String? accountId,
    String? mailboxId,
    required String search,
    required int position,
    required int limit,
  }) async {
    if (refuse) throw const KernoidError(unauthorized: false, message: 'no way');
    return EmailPage(emails: found, total: found.length);
  }

  List<Address> from = const [Address(name: 'Bob', email: 'bob@firma.test')];

  /// Whom the encrypted email names inside, besides the address it came from.
  List<Address> claimed = const [];

  @override
  Future<Email> email({String? accountId, required String id}) async => Email(
    id: id,
    from: from,
    claimedFrom: claimed,
    to: const [],
    cc: const [],
    subject: id,
    receivedAt: '2027-01-08T12:00:00Z',
    text: 'Pay this at once.',
    attachments: const [],
    encrypted: true,
    locked: false,
    signed: true,
    verified: claimed.isEmpty,
  );

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

Future<void> _show(WidgetTester tester, _Fake account, {double width = 1000}) async {
  tester.view
    ..physicalSize = Size(width, 700)
    ..devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  await tester.pumpWidget(
    KApp(
      mode: KThemeMode.dark,
      onGenerateTitle: (_) => 'kernoid',
      localizationsDelegates: const [AppLocalizations.delegate, GlobalWidgetsLocalizations.delegate],
      supportedLocales: AppLocalizations.supportedLocales,
      home: MailPage(account: account),
    ),
  );
  await tester.pumpAndSettle();
}

/// Tells the page that these types changed, and waits until it has asked again.
Future<void> _push(WidgetTester tester, _Fake account, List<String> types) async {
  account.pushes.add(AccountEvent(types: types, reconnected: false));
  await tester.pump(const Duration(seconds: 1));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('a sender only named inside an encrypted email is warned of, not shown as who it is from', (
    tester,
  ) async {
    final account = _Fake()..claimed = const [Address(name: 'The Boss', email: 'boss@firma.test')];
    await _show(tester, account, width: 1600);
    await tester.tap(find.text('First'));
    await tester.pumpAndSettle();
    final warning = find.byKey(const ValueKey('claimed-from'));
    expect(warning, findsOneWidget);
    expect(find.descendant(of: warning, matching: find.textContaining('The Boss <boss@firma.test>')), findsOneWidget);
    expect(find.textContaining('boss@firma.test'), findsOneWidget);
    expect(find.textContaining('bob@firma.test'), findsWidgets);

    // Without another one there is nothing to warn of.
    account.claimed = const [];
    await tester.tap(find.text('Second'));
    await tester.pumpAndSettle();
    expect(warning, findsNothing);
  });

  testWidgets('beside a signature by the sender stands the address of everyone it is from', (tester) async {
    final account = _Fake()..from = const [Address(name: 'The Boss', email: 'bob@firma.test')];
    await _show(tester, account, width: 1600);
    final address = find.byKey(const ValueKey('from-address'));
    await tester.tap(find.text('First'));
    await tester.pumpAndSettle();
    expect(find.text('signature checked'), findsOneWidget);
    expect(find.text('The Boss'), findsOneWidget);
    expect(tester.widget<Text>(address).data, 'bob@firma.test');

    account.from = const [
      Address(name: 'Bob', email: 'bob@firma.test'),
      Address(name: 'The Boss', email: 'eve@firma.test'),
    ];
    await tester.tap(find.text('Second'));
    await tester.pumpAndSettle();
    expect(tester.widget<Text>(address).data, 'bob@firma.test, eve@firma.test');
  });

  testWidgets('new mail shows by itself; what is chosen stays chosen, and all stays when asking fails', (tester) async {
    final account = _Fake();
    await _show(tester, account);
    await tester.longPress(find.text('Second'));
    await tester.pumpAndSettle();
    account.found = [_email('New'), ...account.found];
    await _push(tester, account, ['Task']);
    expect(find.text('New'), findsNothing);
    await _push(tester, account, ['Email', 'Mailbox']);
    expect(find.text('New'), findsOneWidget);
    expect(find.byKey(const ValueKey('chosen-bar')), findsOneWidget);
    account.refuse = true;
    await _push(tester, account, ['Email']);
    expect(find.text('New'), findsOneWidget);
    expect(find.textContaining('no way'), findsNothing);
  });
}
