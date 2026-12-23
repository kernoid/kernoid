// SPDX-License-Identifier: MIT
import 'dart:async';

import 'package:flutter_localizations/flutter_localizations.dart' show GlobalWidgetsLocalizations;
import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_shell/kernoid_shell.dart';
import 'package:kernoid_shell/pages/home.dart';
import 'package:kernoid_shell/pages/notices.dart';
import 'package:kernoid_ui/ui.dart';

Notice _notice(String id, {String subject = 'ticket:1', bool read = false, String? link, String program = 'kernoid'}) =>
    Notice(
      id: id,
      program: program,
      kind: 'some.kind',
      subject: subject,
      title: 'Notice $id',
      text: 'About $id',
      link: link,
      actions: const [],
      created: '2026-12-22T09:00:00Z',
      read: read,
    );

/// A server in memory with an inbox.
class _Fake implements Kernoid {
  _Fake(this.all, {this.offered = true});

  List<Notice> all;
  final bool offered;
  bool refuse = false;
  final log = <String>[];
  final pushes = StreamController<AccountEvent>.broadcast();
  List<NoticeKind> kinds = const [];
  String? asked;

  void _told(String what) {
    if (refuse) throw const KernoidError(unauthorized: false, message: 'no way');
    log.add(what);
  }

  @override
  String get username => 'alice@firma.example';
  @override
  String get server => 'https://login.firma.example';
  @override
  bool offers({required String capability}) => capability == KCapability.notifications && offered;
  @override
  bool settingsAvailable() => false;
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
  Stream<AccountEvent> watch() => pushes.stream;
  @override
  Future<int> unreadNotices() async => all.where((notice) => !notice.read).length;
  @override
  Future<NoticePage> notices({required int limit}) async =>
      NoticePage(notices: all.take(limit).toList(), more: all.length > limit);
  @override
  Future<void> markNotices({required List<String> ids, required bool read}) async {
    _told('mark ${ids.join(' ')} $read');
    all = [
      for (final n in all)
        ids.contains(n.id) ? _notice(n.id, subject: n.subject, link: n.link, program: n.program, read: read) : n,
    ];
  }

  @override
  Future<void> markAllNoticesRead() async {
    _told('mark all');
    all = [for (final n in all) _notice(n.id, subject: n.subject, link: n.link, program: n.program, read: true)];
  }

  @override
  Future<void> deleteNotices({required List<String> ids}) async {
    _told('delete ${ids.join(' ')}');
    all = all.where((notice) => !ids.contains(notice.id)).toList();
  }

  @override
  Future<List<NoticeKind>> noticeKinds({required String language}) async {
    asked = language;
    return kinds;
  }

  @override
  Future<void> chooseNotices({required String program, required String kind, NoticeChoice? choice}) async {
    _told('$kind ${choice == null ? 'as set' : '${choice.push} ${choice.mail} ${choice.every}'}');
    kinds = [
      for (final k in kinds)
        k.name == kind
            ? NoticeKind(
                program: k.program,
                programName: k.programName,
                name: k.name,
                title: k.title,
                own: choice != null,
                choice: choice ?? k.choice,
                security: k.security,
              )
            : k,
    ];
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

/// A feature that knows tickets.
class _Tickets extends KFeature {
  const _Tickets();

  @override
  String get id => 'tickets';
  @override
  IconData get icon => KIcons.notebook;
  @override
  String label(AppLocalizations l) => 'Tickets';
  @override
  bool offeredBy(Kernoid account) => true;
  @override
  Widget page(Kernoid account) => const Text('all tickets');
  @override
  Widget? pageFor(Kernoid account, Notice notice) =>
      notice.subject.startsWith('ticket:') ? Text('the ${notice.subject}') : null;
}

Future<void> _pump(WidgetTester tester, Widget home, Size size) async {
  tester.view
    ..physicalSize = size
    ..devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  await tester.pumpWidget(
    KApp(
      mode: KThemeMode.light,
      onGenerateTitle: (_) => 'kernoid',
      localizationsDelegates: const [AppLocalizations.delegate, GlobalWidgetsLocalizations.delegate],
      supportedLocales: AppLocalizations.supportedLocales,
      home: home,
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _home(WidgetTester tester, _Fake account, {Size size = const Size(1200, 800)}) =>
    _pump(tester, HomePage(account: account, features: const [_Tickets()], onSignOut: () {}), size);

Future<void> _tap(WidgetTester tester, String key) async {
  await tester.tap(find.byKey(ValueKey(key)));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('the bell counts, the inbox marks read and unread, deletes, and follows what happens elsewhere', (
    tester,
  ) async {
    final account = _Fake([_notice('a'), _notice('b'), _notice('c', read: true)]);
    await _home(tester, account);
    final bell = find.byKey(const ValueKey('nav-notifications'));
    expect(find.descendant(of: bell, matching: find.text('2')), findsOneWidget);

    await _tap(tester, 'nav-notifications');
    expect(find.text('Notice c'), findsOneWidget);
    await _tap(tester, 'read-a');
    expect(find.descendant(of: bell, matching: find.text('1')), findsOneWidget);
    await _tap(tester, 'read-c');
    await _tap(tester, 'delete-b');
    expect(find.text('Notice b'), findsNothing);
    expect(account.log, ['mark a true', 'mark c false', 'delete b']);

    account.all = [_notice('d'), ...account.all];
    account.pushes.add(const AccountEvent(types: ['Notification'], reconnected: false));
    await tester.pumpAndSettle();
    expect(find.text('Notice d'), findsOneWidget);
    await _tap(tester, 'mark-all-read');
    expect(account.log.last, 'mark all');
    expect(find.descendant(of: bell, matching: find.byType(Text)), findsOneWidget);
  });

  testWidgets('a notice opens the page of the feature that knows it, and is read then', (tester) async {
    final account = _Fake([_notice('a', subject: 'ticket:42'), _notice('b', subject: 'ticket:7')]);
    await _home(tester, account);
    expect(find.text('all tickets'), findsOneWidget);
    await _tap(tester, 'nav-notifications');
    await _tap(tester, 'notice-a');
    expect(find.text('the ticket:42'), findsOneWidget);
    expect(account.log, ['mark a true']);
    // Its usual page again when chosen in the side bar.
    await _tap(tester, 'nav-tickets');
    expect(find.text('all tickets'), findsOneWidget);
  });

  testWidgets('on a phone the inbox is behind the account and closes when a notice opens', (tester) async {
    final account = _Fake([_notice('a')]);
    await _home(tester, account, size: const Size(390, 844));
    expect(find.byKey(const ValueKey('nav-notifications')), findsNothing);
    expect(find.byKey(const ValueKey('unread-badge')), findsOneWidget);
    await _tap(tester, 'nav-account');
    await tester.ensureVisible(find.byKey(const ValueKey('open-notices')));
    await _tap(tester, 'open-notices');
    await _tap(tester, 'notice-a');
    expect(find.byType(NoticesPage), findsNothing);
    expect(find.text('the ticket:1'), findsOneWidget);
    expect(find.byKey(const ValueKey('unread-badge')), findsNothing);
  });

  testWidgets('a link that is not of the web is not opened; what fails is said', (tester) async {
    final account = _Fake([_notice('a', subject: 'x:1', link: 'file:///etc/passwd')]);
    await _home(tester, account);
    await _tap(tester, 'nav-notifications');
    await _tap(tester, 'notice-a');
    expect(find.text('What this was about cannot be opened here.'), findsOneWidget);
    await tester.pump(const Duration(seconds: 10));
    await tester.pumpAndSettle();
    account.refuse = true;
    await _tap(tester, 'delete-a');
    expect(find.textContaining('no way'), findsOneWidget);
    expect(find.text('Notice a'), findsOneWidget);
    await tester.pump(const Duration(seconds: 10));
  });

  testWidgets('older notices are loaded on demand', (tester) async {
    final account = _Fake([for (var i = 0; i < 40; i++) _notice('$i', read: true)]);
    await _home(tester, account);
    await _tap(tester, 'nav-notifications');
    final older = find.byKey(const ValueKey('older-notices'));
    await tester.scrollUntilVisible(older, 400, scrollable: find.byType(Scrollable).last);
    await tester.tap(older);
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(find.text('Notice 39'), 400, scrollable: find.byType(Scrollable).last);
    expect(older, findsNothing);
  });

  testWidgets('no bell where the server keeps no notices', (tester) async {
    await _home(tester, _Fake(const [], offered: false));
    expect(find.byKey(const ValueKey('nav-notifications')), findsNothing);
  });

  testWidgets('each kind is as the organisation sets it, or as chosen; mail about security stays', (tester) async {
    NoticeKind kind(String name, {bool security = false, String? title}) => NoticeKind(
      program: 'kernoid',
      programName: 'kernoid',
      name: name,
      title: title,
      own: false,
      choice: const NoticeChoice(push: true, mail: true, every: 'now'),
      security: security,
    );
    final account = _Fake(const [])
      ..kinds = [
        // Without a title, as an older server tells it.
        kind('task.alert'),
        kind('account.password_set', security: true, title: 'Password changes'),
      ];
    await _pump(
      tester,
      KScaffold(
        body: SingleChildScrollView(child: NoticeSettings(account: account)),
      ),
      const Size(800, 1000),
    );
    expect(find.text('Reminders of tasks'), findsOneWidget);
    expect(find.text('Password changes'), findsOneWidget);
    expect(account.asked, startsWith('en'));
    expect(find.byKey(const ValueKey('mail-kernoid-task.alert')), findsNothing);
    for (final name in ['task.alert', 'account.password_set']) {
      await _tap(tester, 'own-kernoid-$name');
      await tester.tap(find.text('My own choice').last);
      await tester.pumpAndSettle();
    }
    KToggleRow row(String key) => tester.widget(find.byKey(ValueKey(key)));
    expect(row('mail-kernoid-account.password_set').onChanged, isNull);
    row('mail-kernoid-task.alert').onChanged!(false);
    await tester.pumpAndSettle();
    expect(account.log.last, 'task.alert true false now');
    // Nothing to choose about emails that do not come.
    expect(find.byKey(const ValueKey('every-kernoid-task.alert')), findsNothing);
  });
}
