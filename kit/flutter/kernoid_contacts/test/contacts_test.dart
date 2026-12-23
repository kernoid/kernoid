// SPDX-License-Identifier: MIT
import 'dart:async';

import 'package:flutter_localizations/flutter_localizations.dart' show GlobalWidgetsLocalizations;
import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_contacts/contacts.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_ui/ui.dart';

/// A server in memory: what it has, whether it refuses.
class _Fake implements Kernoid {
  List<Contact> found = [];
  bool refuse = false;
  final pushes = StreamController<AccountEvent>.broadcast();

  @override
  Stream<AccountEvent> watch() => pushes.stream;
  @override
  Future<List<Contact>> contacts({required String search}) async {
    if (refuse) throw const KernoidError(unauthorized: false, message: 'no way');
    return found;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

Future<void> _show(WidgetTester tester, _Fake account) async {
  tester.view
    ..physicalSize = const Size(1000, 700)
    ..devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  await tester.pumpWidget(
    KApp(
      mode: KThemeMode.dark,
      onGenerateTitle: (_) => 'kernoid',
      localizationsDelegates: const [AppLocalizations.delegate, GlobalWidgetsLocalizations.delegate],
      supportedLocales: AppLocalizations.supportedLocales,
      home: ContactsPage(account: account),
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
  testWidgets('changes made elsewhere show, and what is shown stays when asking again fails', (tester) async {
    final account = _Fake();
    await _show(tester, account);
    account.found = [const Contact(id: 'c', accountId: 'A', name: 'Dora', emails: [], phones: [], notes: [])];
    await _push(tester, account, ['Email']);
    expect(find.text('Dora'), findsNothing);
    await _push(tester, account, ['ContactCard']);
    expect(find.text('Dora'), findsOneWidget);
    account.refuse = true;
    await _push(tester, account, ['AddressBook']);
    expect(find.text('Dora'), findsOneWidget);
  });
}
