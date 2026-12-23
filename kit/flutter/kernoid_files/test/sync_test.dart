// SPDX-License-Identifier: MIT
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_localizations/flutter_localizations.dart' show GlobalWidgetsLocalizations;
import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_files/account_sections.dart';
import 'package:kernoid_files/sync_folders.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_ui/ui.dart';

/// A server and its rounds: each answers with what the test says.
class _Fake implements Kernoid {
  final answers = <SyncAnswer?>[];
  Future<SyncReport> Function(SyncAnswer? answer) round = (_) async => _report();

  @override
  String get server => 'https://kernoid.example';
  @override
  String get username => 'alice@example.org';
  @override
  List<FileStore> fileStores() => const [
    FileStore(
      accountId: 'A',
      name: 'alice',
      isPersonal: true,
      isDrive: false,
      mayCreateTopLevel: true,
      trashesUnseen: true,
    ),
  ];
  @override
  Future<SyncReport> syncFolder({
    required String accountId,
    required String root,
    required String state,
    SyncAnswer? answer,
  }) {
    answers.add(answer);
    return round(answer);
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

SyncReport _report({SyncRefusal? refused}) => SyncReport(
  downloaded: 0,
  uploaded: 0,
  deletedHere: 0,
  deletedThere: 0,
  directories: 0,
  moved: 0,
  conflicts: const [],
  failed: const [],
  skipped: const [],
  locked: 0,
  refused: refused,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  late Directory support;

  setUp(() {
    support = Directory.systemTemp.createTempSync('kernoid-sync-test');
    messenger
      ..setMockMethodCallHandler(const MethodChannel('plugins.flutter.io/path_provider'), (call) async => support.path)
      ..setMockMethodCallHandler(const MethodChannel('dev.kernoid.kernoid/bookmarks'), (call) async => null);
  });
  tearDown(() => support.deleteSync(recursive: true));

  Future<SyncFolders> chosen(WidgetTester tester, _Fake account) async {
    final sync = SyncFolders(account);
    addTearDown(sync.dispose);
    await tester.runAsync(() => sync.add('A', '${support.path}/folder'));
    await tester.pumpWidget(
      KApp(
        mode: KThemeMode.dark,
        onGenerateTitle: (_) => 'kernoid',
        localizationsDelegates: const [AppLocalizations.delegate, GlobalWidgetsLocalizations.delegate],
        supportedLocales: AppLocalizations.supportedLocales,
        home: SyncSection(account: account, sync: sync),
      ),
    );
    await tester.pumpAndSettle();
    return sync;
  }

  testWidgets('a folder that is gone deletes only once that is confirmed', (tester) async {
    final account = _Fake()..round = (answer) async => _report(refused: answer == null ? SyncRefusal.missing : null);
    final sync = await chosen(tester, account);
    expect(find.textContaining('Nothing is deleted'), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('sync-deleted-A')));
    await tester.pumpAndSettle();
    expect(account.answers, [null]);
    await tester.tap(find.byKey(const ValueKey('confirm-action')));
    // The round reads and writes files, outside the test's own time.
    for (var i = 0; i < 100 && account.answers.length < 2; i++) {
      await tester.pump(const Duration(milliseconds: 10));
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 10)));
    }
    await tester.pumpAndSettle();
    expect(account.answers, [null, SyncAnswer.deleted]);
    expect(sync.statusOf('A').refused, isNull);
    expect(find.byKey(const ValueKey('sync-deleted-A')), findsNothing);
    // The word was for one round.
    await tester.runAsync(sync.syncAll);
    expect(account.answers.last, isNull);
  });

  testWidgets('a round that fails unexpectedly says so and the next one runs', (tester) async {
    final account = _Fake()..round = (_) async => throw StateError('the disk is gone');
    final sync = await chosen(tester, account);
    expect(sync.statusOf('A').running, isFalse);
    expect(sync.statusOf('A').error, contains('the disk is gone'));
    account.round = (_) async => _report();
    await tester.runAsync(sync.syncAll);
    expect(sync.statusOf('A').error, isNull);
    expect(sync.statusOf('A').last, isNotNull);
  });
}
