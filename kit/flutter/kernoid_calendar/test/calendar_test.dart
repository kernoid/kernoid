// SPDX-License-Identifier: MIT
import 'dart:async';

import 'package:flutter_localizations/flutter_localizations.dart' show GlobalWidgetsLocalizations;
import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_calendar/calendar.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_ui/ui.dart';

Calendar _calendar(String id, {bool encrypted = false, Shut? shut}) =>
    Calendar(id: id, accountId: 'A', name: 'Calendar $id', writable: shut == null, encrypted: encrypted, shut: shut);

/// An event today, all day, in a calendar.
Event _event(String title, {String calendar = 'home', String? recurrenceId}) {
  String day(int ahead) {
    final day = DateTime.now().add(Duration(days: ahead));
    return DateTime(day.year, day.month, day.day).toIso8601String();
  }

  return Event(
    id: title,
    eventId: title,
    accountId: 'A',
    calendarIds: [calendar],
    title: title,
    start: day(0),
    end: day(1),
    allDay: true,
    cancelled: false,
    recurring: recurrenceId != null,
    recurrenceId: recurrenceId,
    participants: const [],
    editable: true,
  );
}

/// A server in memory: what it has, whether it refuses.
class _Fake implements Kernoid {
  List<Calendar> list = [_calendar('home')];
  List<Event> found = [];
  bool refuse = false;
  final pushes = StreamController<AccountEvent>.broadcast();
  EventDraft? saved;
  final instances = <String>[];

  /// How many single changes the series would lose.
  int loses = 0;

  @override
  Stream<AccountEvent> watch() => pushes.stream;
  @override
  Future<List<Calendar>> calendars() async {
    if (refuse) throw const KernoidError(unauthorized: false, message: 'no way');
    return list;
  }

  @override
  Future<List<Event>> events({required String from, required String to}) async => found;
  @override
  Future<E2eStatus> unlockKey({required String code}) async {
    list = [for (final calendar in list) _calendar(calendar.id, encrypted: calendar.encrypted)];
    found = [_event('Hidden', calendar: 'sealed')];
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
  Future<EventDraft> eventDraft({required String accountId, required String eventId}) async => EventDraft(
    calendarId: 'sealed',
    accountId: 'A',
    title: eventId,
    allDay: true,
    start: '2027-01-08T00:00:00',
    end: '2027-01-09T00:00:00',
    location: '',
    description: '',
    participants: const [],
  );
  @override
  Future<void> saveInstance({
    required String accountId,
    required String eventId,
    required String recurrenceId,
    required EventDraft draft,
  }) async => instances.add('saved $eventId $recurrenceId');
  @override
  Future<void> deleteInstance({
    required String accountId,
    required String eventId,
    required String recurrenceId,
  }) async => instances.add('deleted $eventId $recurrenceId');
  @override
  Future<int> eventLoses({required String eventId, required EventDraft draft}) async => loses;
  @override
  Future<void> saveEvent({String? eventId, required EventDraft draft}) async => saved = draft;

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
      home: CalendarPage(account: account),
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
  testWidgets('changes made elsewhere show, and what is shown stays when asking again fails', (tester) async {
    final account = _Fake();
    await _show(tester, account);
    account.found = [_event('Pushed')];
    await _push(tester, account, ['Email']);
    expect(find.text('Pushed'), findsNothing);
    await _push(tester, account, ['CalendarEvent']);
    expect(find.text('Pushed'), findsOneWidget);
    account.refuse = true;
    await _push(tester, account, ['Calendar']);
    expect(find.text('Pushed'), findsOneWidget);
    expect(find.textContaining('no way'), findsNothing);
  });

  testWidgets('an encrypted calendar is told of until the key is unlocked; nobody is invited from it', (tester) async {
    final account = _Fake()
      ..list = [_calendar('home'), _calendar('sealed', encrypted: true, shut: Shut.locked)]
      ..found = [_event('Plain')];
    await _show(tester, account);
    expect(find.text('Plain'), findsOneWidget);
    expect(find.textContaining('Calendar sealed: end-to-end encrypted'), findsOneWidget);
    await tester.tap(_k('calendars-unlock'));
    await tester.pumpAndSettle();
    await tester.tap(_k('unlock'));
    await tester.pumpAndSettle();
    expect(_k('calendars-locked'), findsNothing);

    await tester.tap(find.text('Hidden'));
    await tester.pumpAndSettle();
    await tester.tap(_k('delete-event'));
    await tester.pumpAndSettle();
    expect(find.text('Delete this event?'), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    await tester.tap(_k('edit-event'));
    await tester.pumpAndSettle();
    expect(_k('event-invite'), findsNothing);
    expect(find.text('No invitations from an encrypted calendar yet'), findsOneWidget);
    await tester.tap(_k('save-event'));
    await tester.pumpAndSettle();
    expect(account.saved!.calendarId, 'sealed');
    await tester.pump(const Duration(seconds: 31));
  });

  testWidgets('one event of a series in an encrypted calendar changes and goes alone', (tester) async {
    final account = _Fake()
      ..list = [_calendar('sealed', encrypted: true)]
      ..found = [_event('Weekly', calendar: 'sealed', recurrenceId: '2027-01-08T00:00:00')];
    await _show(tester, account);
    await tester.tap(find.text('Weekly'));
    await tester.pumpAndSettle();
    await tester.tap(_k('edit-event'));
    await tester.pumpAndSettle();
    await tester.tap(_k('this-event'));
    await tester.pumpAndSettle();
    expect(find.text('Only this event of the series changes.'), findsOneWidget);
    await tester.tap(_k('save-event'));
    await tester.pumpAndSettle();

    await tester.tap(find.text('Weekly'));
    await tester.pumpAndSettle();
    await tester.tap(_k('delete-event'));
    await tester.pumpAndSettle();
    expect(find.text('Delete only this event or the whole series?'), findsOneWidget);
    await tester.tap(_k('this-event'));
    await tester.pumpAndSettle();
    expect(account.instances, ['saved Weekly 2027-01-08T00:00:00', 'deleted Weekly 2027-01-08T00:00:00']);
    await tester.pump(const Duration(seconds: 31));
  });

  testWidgets('a series is saved at once, or once losing its single changes was agreed to', (tester) async {
    final account = _Fake()
      ..list = [_calendar('sealed', encrypted: true)]
      ..found = [_event('Weekly', calendar: 'sealed', recurrenceId: '2027-01-08T00:00:00')]
      ..loses = 2;
    await _show(tester, account);
    await tester.tap(find.text('Weekly'));
    await tester.pumpAndSettle();
    await tester.tap(_k('edit-event'));
    await tester.pumpAndSettle();
    await tester.tap(_k('whole-series'));
    await tester.pumpAndSettle();
    await tester.tap(_k('save-event'));
    await tester.pumpAndSettle();
    expect(find.textContaining('2 events of it were changed'), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    // Still in the form, nothing written.
    expect((account.saved, _k('save-event').evaluate().length), (null, 1));
    await tester.tap(_k('save-event'));
    await tester.pumpAndSettle();
    await tester.tap(_k('confirm-action'));
    await tester.pumpAndSettle();
    expect((account.saved?.title, _k('save-event').evaluate().length), ('Weekly', 0));

    account
      ..saved = null
      ..loses = 0;
    await tester.tap(find.text('Weekly'));
    await tester.pumpAndSettle();
    await tester.tap(_k('edit-event'));
    await tester.pumpAndSettle();
    await tester.tap(_k('whole-series'));
    await tester.pumpAndSettle();
    await tester.tap(_k('save-event'));
    await tester.pumpAndSettle();
    expect((account.saved?.title, _k('confirm-action').evaluate().length), ('Weekly', 0));
    await tester.pump(const Duration(seconds: 31));
  });

  testWidgets('a calendar whose key was not given says so and offers no unlocking', (tester) async {
    final account = _Fake()..list = [_calendar('sealed', encrypted: true, shut: Shut.notGiven)];
    await _show(tester, account);
    expect(find.textContaining('you were not given the key yet'), findsOneWidget);
    expect(_k('calendars-unlock'), findsNothing);
    expect(_k('new-event'), findsNothing);
  });
}
