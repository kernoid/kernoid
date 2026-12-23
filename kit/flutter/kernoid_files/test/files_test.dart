// SPDX-License-Identifier: MIT
import 'dart:async';

import 'package:flutter_localizations/flutter_localizations.dart' show GlobalWidgetsLocalizations;
import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_files/files.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_ui/ui.dart';

FileNode _node(String name) => FileNode(
  id: name,
  name: name,
  isDirectory: true,
  size: 0,
  hasRights: false,
  mayRead: true,
  mayAddChildren: true,
  mayRename: true,
  mayDelete: true,
  mayModifyContent: true,
  mayShare: true,
  shares: const [],
  isVault: false,
  locked: false,
);

/// A server in memory: what it has, whether it refuses.
class _Fake implements Kernoid {
  List<FileNode> found = [];
  bool refuse = false;

  /// Bob's store instead of the own one: whether its server finds the trash that does not show.
  bool? shared;
  final gone = <String>[];
  final pushes = StreamController<AccountEvent>.broadcast();

  @override
  Stream<AccountEvent> watch() => pushes.stream;
  @override
  List<FileStore> fileStores() => [
    if (shared case final trashesUnseen?)
      FileStore(
        accountId: 'B',
        name: 'Bob',
        isPersonal: false,
        isDrive: false,
        mayCreateTopLevel: true,
        trashesUnseen: trashesUnseen,
      )
    else
      const FileStore(
        accountId: 'A',
        name: 'alice',
        isPersonal: true,
        isDrive: false,
        mayCreateTopLevel: true,
        trashesUnseen: true,
      ),
  ];
  @override
  bool linksAvailable() => true;
  @override
  Future<E2eStatus> keyStatus() async => const E2eStatus(
    available: true,
    hasKey: false,
    unlocked: false,
    mailOnArrival: false,
    tenantRecovers: false,
    vaultsAllowed: true,
    collectionsAllowed: true,
  );
  @override
  Future<FileNode?> fileTrash({required String accountId}) async => null;
  @override
  Future<List<FileNode>> files({required String accountId, String? parentId}) async {
    if (refuse) throw const KernoidError(unauthorized: false, message: 'no way');
    return found;
  }

  @override
  Future<void> trashFile({required String accountId, required String id}) async => gone.add('trashed $accountId/$id');
  @override
  Future<void> destroyFile({required String accountId, required String id}) async => gone.add('destroyed $id');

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
      home: FilesPage(account: account),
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
    account.found = [_node('Pushed')];
    await _push(tester, account, ['Email']);
    expect(find.text('Pushed'), findsNothing);
    await _push(tester, account, ['FileNode']);
    expect(find.text('Pushed'), findsOneWidget);
    account.refuse = true;
    await _push(tester, account, ['FileNode']);
    expect(find.text('Pushed'), findsOneWidget);
  });

  testWidgets('deleting in a store of somebody else goes into its trash, for good only when asked', (tester) async {
    Future<_Fake> delete(String label, {required bool trashesUnseen}) async {
      final account = _Fake()
        ..shared = trashesUnseen
        ..found = [_node('Plan')];
      await tester.pumpWidget(const SizedBox());
      await _show(tester, account);
      await tester.longPress(find.text('Plan'));
      await tester.pumpAndSettle();
      await tester.tap(find.text(label));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));
      return account;
    }

    final known = await delete('Delete', trashesUnseen: true);
    expect(known.gone, ['trashed B/Plan']);
    expect(find.text('Plan is in the trash of Bob.'), findsOneWidget);
    await tester.pumpAndSettle(const Duration(seconds: 10));

    // An older server: nothing before the answer.
    final older = await delete('Delete for good', trashesUnseen: false);
    expect(older.gone, isEmpty);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(older.gone, isEmpty);
  });
}
