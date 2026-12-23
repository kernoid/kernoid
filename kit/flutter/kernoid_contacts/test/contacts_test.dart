// SPDX-License-Identifier: MIT
import 'dart:async';

import 'package:flutter_localizations/flutter_localizations.dart' show GlobalWidgetsLocalizations;
import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
// ignore: implementation_imports
import 'package:kernoid_bridge/src/rust/frb_generated.dart' show RustLib, RustLibApi;
import 'package:kernoid_contacts/contacts.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_ui/ui.dart';

/// What the form asks the Rust side without a server.
class _Api implements RustLibApi {
  @override
  List<String> crateApiKernoidKernoidEmailLabels() => const [];
  @override
  List<String> crateApiKernoidKernoidPhoneLabels() => const [];

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

AddressBook _book(String id, {bool isDefault = false, bool encrypted = false, Shut? shut}) => AddressBook(
  id: id,
  accountId: 'A',
  name: 'Book $id',
  isDefault: isDefault,
  writable: shut == null,
  encrypted: encrypted,
  shut: shut,
);

/// A server in memory: what it has, whether it refuses.
class _Fake implements Kernoid {
  List<Contact> found = [];
  List<AddressBook> books = [_book('home', isDefault: true)];
  bool refuse = false;
  bool mail = true;
  String? saved;
  final pushes = StreamController<AccountEvent>.broadcast();

  @override
  bool offers({required String capability}) => mail;
  @override
  Stream<AccountEvent> watch() => pushes.stream;
  @override
  Future<List<Contact>> contacts({required String search}) async {
    if (refuse) throw const KernoidError(unauthorized: false, message: 'no way');
    return found;
  }

  @override
  Future<List<AddressBook>> addressBooks() async => books;
  @override
  Future<E2eStatus> unlockKey({required String code}) async {
    books = [for (final book in books) _book(book.id, isDefault: book.isDefault, encrypted: book.encrypted)];
    found = [const Contact(id: 's', accountId: 'A', name: 'Hidden', emails: [], phones: [], notes: [])];
    return const E2eStatus(
      available: true,
      hasKey: true,
      unlocked: true,
      mailOnArrival: false,
      tenantRecovers: false,
      vaultsAllowed: true,
      collectionsAllowed: true,
    );
  }

  @override
  Future<void> saveContact({String? accountId, String? contactId, String? bookId, required ContactDraft draft}) async =>
      saved = '${draft.name} $accountId $contactId $bookId';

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

Finder _k(String key) => find.byKey(ValueKey(key));

void main() {
  setUpAll(() => RustLib.initMock(api: _Api()));

  testWidgets('an encrypted address book is told of until the key is unlocked, and takes new contacts then', (
    tester,
  ) async {
    final account = _Fake()
      ..books = [_book('home', isDefault: true), _book('sealed', encrypted: true, shut: Shut.locked)];
    await _show(tester, account);
    expect(find.textContaining('Book sealed: end-to-end encrypted'), findsOneWidget);
    await tester.tap(_k('new-contact'));
    await tester.pumpAndSettle();
    expect(_k('contact-book'), findsNothing);
    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();

    await tester.tap(_k('books-unlock'));
    await tester.pumpAndSettle();
    await tester.tap(_k('unlock'));
    await tester.pumpAndSettle();
    expect(_k('books-locked'), findsNothing);
    expect(find.text('Hidden'), findsOneWidget);
    await tester.tap(_k('new-contact'));
    await tester.pumpAndSettle();
    await tester.tap(_k('contact-book'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Book sealed').last);
    await tester.pumpAndSettle();
    await tester.enterText(find.descendant(of: _k('contact-name'), matching: find.byType(EditableText)), 'Emil');
    await tester.tap(_k('save-contact'));
    await tester.pumpAndSettle();
    expect(account.saved, 'Emil A null sealed');
  });

  testWidgets('an address book whose key was not given says so and offers no unlocking', (tester) async {
    await _show(tester, _Fake()..books = [_book('sealed', encrypted: true, shut: Shut.notGiven)]);
    expect(find.textContaining('you were not given the key yet'), findsOneWidget);
    expect(_k('books-unlock'), findsNothing);
  });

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

  testWidgets('a contact is written to where the account has mail, and only shown where it has none', (tester) async {
    for (final mail in [true, false]) {
      final account = _Fake()
        ..mail = mail
        ..found = [
          const Contact(
            id: 'c',
            accountId: 'A',
            name: 'Dora',
            emails: [LabelledValue(value: 'dora@example.org', labels: [])],
            phones: [],
            notes: [],
          ),
        ];
      await _show(tester, account);
      await tester.tap(find.text('Dora'));
      await tester.pumpAndSettle();
      expect(find.text('dora@example.org'), findsWidgets);
      expect(_k('write-to-dora@example.org').evaluate().length, mail ? 1 : 0);
      await tester.pumpWidget(const SizedBox());
    }
  });
}
