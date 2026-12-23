// SPDX-License-Identifier: MIT
import 'dart:async';

import 'package:flutter_localizations/flutter_localizations.dart' show GlobalWidgetsLocalizations;
import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_tasks/l10n/tasks_text.dart';
import 'package:kernoid_tasks/model.dart';
import 'package:kernoid_tasks/reminders.dart';
import 'package:kernoid_tasks/tasks.dart';
import 'package:kernoid_ui/ui.dart';

TaskList _list(
  String id, {
  String? sharedBy,
  bool writable = true,
  bool encrypted = false,
  bool isDefault = false,
  Shut? shut,
  String? name,
}) => TaskList(
  id: id,
  accountId: sharedBy == null ? 'A' : 'S',
  name: name ?? 'List $id',
  isDefault: isDefault,
  writable: writable,
  deletable: sharedBy == null,
  sharedBy: sharedBy,
  encrypted: encrypted,
  shut: shut,
  subscribed: sharedBy == null,
);

Task _task(
  String id, {
  String? whole,
  String? parent,
  String? due,
  bool allDay = false,
  bool closed = false,
  bool private = false,
  int priority = 0,
}) => Task(
  id: id,
  wholeId: whole ?? id,
  accountId: 'A',
  listId: 'home',
  uid: 'uid-${whole ?? id}',
  parentUid: parent == null ? null : 'uid-$parent',
  title: 'Task $id',
  due: due,
  allDay: allDay,
  priority: priority,
  reminder: false,
  recurring: whole != null,
  closed: closed,
  private: private,
);

/// A server in memory: what it is asked to do, and whether it refuses.
class _Fake implements Kernoid {
  _Fake({List<TaskList>? lists, List<Task>? tasks})
    : lists = lists ?? [_list('home', isDefault: true), _list('work')],
      found = tasks ?? [];

  List<TaskList> lists;
  List<Task> found;
  bool refuse = false;
  final log = <String>[];
  bool unlocked = false;
  final pushes = StreamController<AccountEvent>.broadcast();

  /// What the series would lose, and of which tasks that was asked.
  TaskLosses loses = const TaskLosses(changes: 0, ticks: 0);
  final asked = <String>[];
  TaskDraft? saved;

  Future<T> _do<T>(String what, T result) async {
    if (refuse) throw const KernoidError(unauthorized: false, message: 'no way');
    log.add(what);
    return result;
  }

  @override
  Future<E2eStatus> keyStatus() async => E2eStatus(
    available: true,
    hasKey: true,
    unlocked: unlocked,
    mailOnArrival: false,
    tenantRecovers: false,
    vaultsAllowed: true,
    collectionsAllowed: true,
  );
  @override
  Future<E2eStatus> unlockKey({required String code}) async {
    if (code != 'the code') throw const KernoidError(unauthorized: false, message: 'wrong code');
    unlocked = true;
    lists = [
      for (final list in lists)
        list.encrypted ? _list(list.id, encrypted: true, shut: list.shut == Shut.locked ? null : list.shut) : list,
    ];
    return keyStatus();
  }

  @override
  Stream<AccountEvent> watch() => pushes.stream;
  @override
  Future<List<TaskList>> taskLists() async => lists;
  @override
  Future<List<Task>> tasks({required String accountId, required String listId}) async => found;
  @override
  Future<Task?> task({required String accountId, required String id}) async =>
      found.where((task) => task.id == id).firstOrNull;
  @override
  Future<int> countTasks({required String accountId, required String listId}) async => 3;
  @override
  Future<TaskDraft> taskDraft({required String accountId, required String id}) async => const TaskDraft(
    title: 'As it was',
    description: '',
    due: '2027-01-08T18:00:00',
    allDay: false,
    priority: 2,
    reminderOther: false,
  );
  @override
  Future<String> createTaskList({required String name, required bool encrypted}) {
    if (!refuse) lists = [...lists, _list('new', encrypted: encrypted)];
    return _do('new ${encrypted ? 'encrypted ' : ''}list $name', 'new');
  }

  @override
  Future<void> renameTaskList({required String accountId, required String listId, required String name}) =>
      _do('rename $listId $name', null);
  @override
  Future<void> deleteTaskList({required String accountId, required String listId, required bool withTasks}) =>
      _do('delete list $listId $withTasks', null);
  @override
  Future<String> createTask({
    required String accountId,
    required String listId,
    String? parentUid,
    required TaskDraft draft,
  }) => _do('create ${draft.title} in $listId below $parentUid', 'n');
  @override
  Future<TaskLosses> taskLoses({required String accountId, required String id, required TaskDraft draft}) async {
    asked.add(id);
    return loses;
  }

  @override
  Future<void> changeTask({required String accountId, required String id, required TaskDraft draft}) {
    saved = draft;
    return _do('change $id', null);
  }

  @override
  Future<void> completeTasks({required String accountId, required List<String> ids, required bool done}) =>
      _do('complete ${ids.join(' ')} $done', null);
  @override
  Future<void> deleteTasks({required String accountId, required List<String> ids}) =>
      _do('delete ${ids.join(' ')}', null);
  @override
  Future<void> moveTasks({
    required String accountId,
    required List<String> ids,
    required String toAccountId,
    required String toListId,
  }) => _do('move ${ids.join(' ')} to $toAccountId/$toListId', null);

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

Future<void> _show(WidgetTester tester, _Fake account, {Size size = const Size(1000, 700), String? show}) async {
  tester.view
    ..physicalSize = size
    ..devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  await tester.pumpWidget(
    KApp(
      mode: KThemeMode.dark,
      onGenerateTitle: (_) => 'kernoid',
      localizationsDelegates: const [AppLocalizations.delegate, GlobalWidgetsLocalizations.delegate],
      supportedLocales: AppLocalizations.supportedLocales,
      home: TasksPage(account: account, show: show),
    ),
  );
  await tester.pumpAndSettle();
}

Finder _k(String key) => find.byKey(ValueKey(key));

Future<void> _menu(WidgetTester tester, String key, String entry) async {
  await tester.tap(_k(key));
  await tester.pumpAndSettle();
  await tester.tap(find.text(entry));
  await tester.pumpAndSettle();
}

Future<void> _typeQuick(WidgetTester tester, String text) async {
  await tester.enterText(find.descendant(of: _k('add-task'), matching: find.byType(EditableText)), text);
  await tester.testTextInput.receiveAction(TextInputAction.done);
  await tester.pumpAndSettle();
}

/// Lets notes at the bottom go, whose timers would outlive the test.
Future<void> _settle(WidgetTester tester) async {
  await tester.pump(const Duration(seconds: 31));
  await tester.pumpAndSettle();
}

void main() {
  group('the order', () {
    test('what is due comes first, subtasks below their task, circles once', () {
      final shown = arranged([
        _task('later'),
        _task('important', priority: 1),
        _task('child', parent: 'due'),
        _task('due', due: '2027-01-08T18:00:00'),
        _task('orphan', parent: 'elsewhere'),
        _task('a', parent: 'b'),
        _task('b', parent: 'a'),
      ]);
      expect(
        [for (final (task, depth) in shown) '${task.id}$depth'],
        ['due0', 'child1', 'important0', 'later0', 'orphan0', 'a0', 'b1'],
      );
    });

    test('a day is overdue when it is over, a time when it has passed', () {
      final now = DateTime(2027, 1, 8, 12);
      expect(isOverdue(_task('t', due: '2027-01-08T00:00:00', allDay: true), now), isFalse);
      expect(isOverdue(_task('t', due: '2027-01-07T00:00:00', allDay: true), now), isTrue);
      expect(isOverdue(_task('t', due: '2027-01-08T11:59:00'), now), isTrue);
      expect(isOverdue(_task('t', due: '2027-01-08T11:59:00', closed: true), now), isFalse);
    });

    test('a task takes the open ones below it along, an instance does not', () {
      final all = [_task('p'), _task('c', parent: 'p'), _task('d', parent: 'c', closed: true), _task('e', parent: 'd')];
      expect(openBelow(all.first, all).map((task) => task.id), ['c', 'e']);
      expect(openBelow(_task('p_1', whole: 'p'), all), isEmpty);
    });
  });

  testWidgets('a task is added, also below another; what was typed stays when that fails', (tester) async {
    final account = _Fake(tasks: [_task('t1')]);
    await _show(tester, account);
    account.refuse = true;
    await _typeQuick(tester, 'Milk');
    expect(find.text('Milk'), findsOneWidget);
    expect(find.textContaining('no way'), findsOneWidget);
    account.refuse = false;
    await _typeQuick(tester, 'Milk');
    expect(account.log, ['create Milk in home below null']);
    expect(find.text('Milk'), findsNothing);

    await _menu(tester, 'task-menu-t1', 'Add a subtask');
    await _typeQuick(tester, 'Oat');
    expect(account.log.last, 'create Oat in home below uid-t1');
  });

  testWidgets('ticking off shows at once and is taken back when it fails; done tasks are folded', (tester) async {
    final account = _Fake(
      tasks: [
        _task('p'),
        _task('c', parent: 'p'),
        _task('old', closed: true),
        _task('over', whole: 'over', closed: true),
      ],
    );
    await _show(tester, account);
    expect(_k('task-old'), findsNothing);
    account.refuse = true;
    await tester.tap(_k('tick-p'));
    await tester.pumpAndSettle();
    expect(_k('task-p'), findsOneWidget);
    expect(find.textContaining('no way'), findsOneWidget);
    account.refuse = false;
    await tester.tap(_k('tick-p'));
    await tester.pumpAndSettle();
    expect(account.log, ['complete p c true']);
    expect(find.text('“Task p” and the one below it are done.'), findsOneWidget);
    await tester.tap(find.text('Undo'));
    await tester.pumpAndSettle();
    expect(account.log.last, 'complete p c false');
    expect(_k('toast'), findsNothing);

    await tester.tap(_k('done-tasks'));
    await tester.pumpAndSettle();
    await tester.tap(_k('tick-old'));
    await tester.pumpAndSettle();
    expect(account.log.last, 'complete old false');
    expect(tester.widget<KCheckbox>(_k('tick-over')).onChanged, isNull);
    await _settle(tester);
  });

  testWidgets('ticking off can be undone after the page is gone', (tester) async {
    final account = _Fake(tasks: [_task('t1')]);
    await _show(tester, account);
    await tester.tap(_k('tick-t1'));
    await tester.pumpAndSettle();
    expect(find.text('“Task t1” is done.'), findsOneWidget);
    tester
        .state<NavigatorState>(find.byType(Navigator).first)
        .pushReplacement(KPageRoute<void>(builder: (_) => const SizedBox()));
    await tester.pumpAndSettle();
    expect(find.byType(TasksPage), findsNothing);
    await tester.tap(_k('toast-action'));
    await tester.pumpAndSettle();
    expect(account.log, ['complete t1 true', 'complete t1 false']);
  });

  testWidgets("the default list bears its first name in the app's language", (tester) async {
    tester.platformDispatcher.localesTestValue = const [Locale('de')];
    addTearDown(tester.platformDispatcher.clearLocalesTestValue);
    final lists = [
      _list('home', isDefault: true, name: 'Tasks'),
      _list('work', name: 'Tasks'),
      _list('theirs', sharedBy: 'Bob', isDefault: true, name: 'Tasks'),
    ];
    await _show(tester, _Fake(lists: lists));
    String label(String id) => tester.widget<KSideItem>(_k('task-list-$id')).label;
    expect([for (final list in lists) label(list.id)], ['Aufgaben', 'Tasks', 'Tasks (geteilt von Bob)']);
    await tester.pumpWidget(const SizedBox());
    await _show(tester, _Fake(lists: [_list('home', isDefault: true, name: 'Garten')]));
    expect(label('home'), 'Garten');
  });

  testWidgets('a list is deleted after a question that says how many tasks go with it', (tester) async {
    final account = _Fake();
    await _show(tester, account);
    await _menu(tester, 'task-list-menu', 'Delete task list');
    expect(find.text('Delete the task list List home and the 3 tasks in it?'), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(account.log, isEmpty);
    await _menu(tester, 'task-list-menu', 'Delete task list');
    await tester.tap(find.text('Delete'));
    await tester.pumpAndSettle();
    expect(account.log, ['delete list home true']);
  });

  testWidgets("a new list is chosen; its name stays typed after a failure", (tester) async {
    final account = _Fake()..refuse = true;
    await _show(tester, account);
    await _menu(tester, 'task-list-menu', 'New task list');
    await tester.enterText(find.byType(EditableText).last, 'Garden');
    await tester.tap(find.text('Create'));
    await tester.pumpAndSettle();
    expect(find.text('Garden'), findsOneWidget);
    account.refuse = false;
    await tester.tap(find.text('Create'));
    await tester.pumpAndSettle();
    expect(account.log, ['new list Garden']);
    expect(tester.widget<KSideItem>(_k('task-list-new')).selected, isTrue);
    await _settle(tester);
  });

  testWidgets('an encrypted list shows once the key is unlocked; it reminds of nothing and keeps its tasks', (
    tester,
  ) async {
    final account = _Fake(
      lists: [
        _list('home', isDefault: true),
        _list('sealed', encrypted: true, shut: Shut.locked, writable: false),
      ],
      tasks: [_task('t1')],
    );
    await _show(tester, account);
    await tester.tap(_k('task-list-menu'));
    await tester.pumpAndSettle();
    expect(_k('new-encrypted-list'), findsNothing);
    await tester.tapAt(Offset.zero);
    await tester.pumpAndSettle();

    await tester.tap(_k('task-list-sealed'));
    await tester.pumpAndSettle();
    expect(find.textContaining('once your key is unlocked'), findsOneWidget);
    expect(_k('add-task'), findsNothing);
    await tester.tap(_k('unlock-tasks'));
    await tester.pumpAndSettle();
    await tester.enterText(find.descendant(of: _k('recovery-code'), matching: find.byType(EditableText)), 'the code');
    await tester.tap(_k('unlock'));
    await tester.pumpAndSettle();
    expect(_k('task-t1'), findsOneWidget);
    await _typeQuick(tester, 'Hidden');
    expect(account.log.last, 'create Hidden in sealed below null');

    await tester.tap(_k('task-menu-t1'));
    await tester.pumpAndSettle();
    expect(find.text('Move to another list'), findsNothing);
    await tester.tap(find.text('Change'));
    await tester.pumpAndSettle();
    expect(_k('task-reminder'), findsNothing);
    expect(find.textContaining('No reminders from an encrypted list'), findsOneWidget);
    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();

    await _menu(tester, 'task-list-menu', 'New encrypted list');
    expect(find.textContaining('Only you can read its tasks'), findsOneWidget);
    await tester.enterText(find.byType(EditableText).last, 'Secret');
    await tester.tap(find.text('Create'));
    await tester.pumpAndSettle();
    expect(account.log.last, 'new encrypted list Secret');
    await _settle(tester);
  });

  testWidgets('a list whose key was not given says so, a list to read offers no changes', (tester) async {
    final account = _Fake(
      lists: [
        _list('home', isDefault: true),
        _list('sealed', encrypted: true, shut: Shut.notGiven, writable: false),
        _list('theirs', sharedBy: 'Bob', writable: false),
      ],
      tasks: [_task('t1'), _task('hidden', private: true)],
    );
    await _show(tester, account);
    await tester.tap(_k('task-list-sealed'));
    await tester.pumpAndSettle();
    expect(find.textContaining('you were not given its key yet'), findsOneWidget);
    expect(_k('unlock-tasks'), findsNothing);
    expect(_k('add-task'), findsNothing);

    await tester.tap(_k('task-list-theirs'));
    await tester.pumpAndSettle();
    expect(find.text('List theirs (shared by Bob)'), findsOneWidget);
    expect(_k('add-task'), findsNothing);
    expect(_k('task-menu-t1'), findsNothing);
    expect(tester.widget<KCheckbox>(_k('tick-t1')).onChanged, isNull);
    await tester.tap(_k('task-hidden'));
    await tester.pumpAndSettle();
    expect(find.textContaining('keeps this task private'), findsOneWidget);
    await tester.tap(_k('note-close'));
    await tester.pumpAndSettle();

    // One's own reminder is all one may set.
    await tester.tap(_k('task-t1'));
    await tester.pumpAndSettle();
    expect(tester.widget<KSelect<Urgency>>(_k('task-priority')).onChanged, isNull);
    expect(tester.widget<KSelect<int?>>(_k('task-reminder')).onChanged, isNotNull);
  });

  testWidgets('one instance or the whole series is changed and deleted; a failed save keeps the form', (tester) async {
    final account = _Fake(
      tasks: [_task('s_1', whole: 's', due: '2027-01-08T18:00:00')],
    );
    await _show(tester, account);
    await tester.tap(_k('task-s_1'));
    await tester.pumpAndSettle();
    await tester.tap(_k('this-task'));
    await tester.pumpAndSettle();
    expect(_k('task-repeat'), findsNothing);
    await tester.enterText(find.descendant(of: _k('task-title'), matching: find.byType(EditableText)), 'Changed');
    account.refuse = true;
    await tester.tap(_k('save-task'));
    await tester.pumpAndSettle();
    expect(_k('task-error'), findsOneWidget);
    expect(find.text('Changed'), findsOneWidget);
    account.refuse = false;
    await tester.tap(_k('save-task'));
    await tester.pumpAndSettle();
    expect(account.log, ['change s_1']);
    // The number of another program stays while it says the same.
    expect((account.saved!.title, account.saved!.priority), ('Changed', 2));

    // Of the whole series, what single tasks of it would lose is asked before.
    expect(account.asked, isEmpty);
    account.loses = const TaskLosses(changes: 1, ticks: 2);
    await tester.tap(_k('task-s_1'));
    await tester.pumpAndSettle();
    await tester.tap(_k('whole-series'));
    await tester.pumpAndSettle();
    await tester.tap(_k('save-task'));
    await tester.pumpAndSettle();
    expect(find.textContaining('One task of it was changed'), findsOneWidget);
    expect(find.textContaining('2 tasks ticked off are to do again.'), findsOneWidget);
    await tester.tap(find.text('Cancel').last);
    await tester.pumpAndSettle();
    expect((account.log.last, account.asked.join(' ')), ('change s_1', 's'));
    await tester.tap(_k('save-task'));
    await tester.pumpAndSettle();
    await tester.tap(_k('confirm-action'));
    await tester.pumpAndSettle();
    expect(account.log.last, 'change s');
    // Ticks alone are no reason to ask.
    account.loses = const TaskLosses(changes: 0, ticks: 2);
    await tester.tap(_k('task-s_1'));
    await tester.pumpAndSettle();
    await tester.tap(_k('whole-series'));
    await tester.pumpAndSettle();
    await tester.tap(_k('save-task'));
    await tester.pumpAndSettle();
    expect((account.log.length, _k('save-task').evaluate().length), (3, 0));

    await _menu(tester, 'task-menu-s_1', 'Delete');
    await tester.tap(_k('whole-series'));
    await tester.pumpAndSettle();
    expect(account.log.last, 'delete s');
  });

  testWidgets('a task moves with what is below it', (tester) async {
    final account = _Fake(
      tasks: [
        _task('p'),
        _task('c', parent: 'p', closed: true),
      ],
    );
    await _show(tester, account);
    await _menu(tester, 'task-menu-p', 'Move to another list');
    await tester.tap(_k('move-to-work'));
    await tester.pumpAndSettle();
    expect(account.log, ['move p c to A/work']);
  });

  testWidgets('changes made elsewhere show; on a phone the list is chosen above', (tester) async {
    final account = _Fake();
    await _show(tester, account, size: const Size(390, 800));
    account.found = [_task('pushed')];
    account.pushes.add(const AccountEvent(types: ['Email'], reconnected: false));
    await tester.pump(const Duration(seconds: 1));
    expect(find.text('Task pushed'), findsNothing);
    account.pushes.add(const AccountEvent(types: ['Task'], reconnected: false));
    await tester.pump(const Duration(seconds: 1));
    await tester.pumpAndSettle();
    expect(find.text('Task pushed'), findsOneWidget);
    await _menu(tester, 'choose-task-list', 'List work');
    expect(find.text('List work'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('a reminder shows with the title and the time', (tester) async {
    final account = _Fake(tasks: [_task('t1', due: '2020-01-08T18:00:00')]);
    await _show(tester, account);
    final reminders = TaskReminders(tester.element(find.byType(TasksPage)), account);
    account.pushes.add(
      const AccountEvent(
        types: [],
        reconnected: false,
        taskAlert: TaskAlert(accountId: 'A', id: 't1'),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.textContaining('Reminder: Task t1 – '), findsOneWidget);
    reminders.dispose();
    await _settle(tester);
  });

  testWidgets('opened for a task, the page shows it where it is, done or not; one that is gone is said', (
    tester,
  ) async {
    KSideItem list(String id) => tester.widget(find.byKey(ValueKey('task-list-$id')));
    final account = _Fake(tasks: [_task('a'), _task('b', closed: true)]);
    await _show(tester, account, show: 'b');
    expect(list('home').selected, isTrue);
    expect(tester.widget<KListRow>(_k('task-b')).selected, isTrue);
    expect(tester.widget<KListRow>(_k('task-a')).selected, isFalse);

    await tester.pumpWidget(const SizedBox());
    await _show(tester, account, show: 'gone');
    expect(find.text(AppLocalizations.of(tester.element(_k('task-a'))).tasksText.taskGone), findsOneWidget);
    await _settle(tester);
  });
}
