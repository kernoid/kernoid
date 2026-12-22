// SPDX-License-Identifier: MIT
// The to-do list against a kernoid in memory, the SDK's own (package:kernoid_sdk/testing.dart).
import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_sdk/kernoid_sdk.dart';
import 'package:kernoid_sdk/testing.dart';
import 'package:material_ui/material_ui.dart';
import 'package:todo/store.dart';
import 'package:todo/view.dart';

void main() {
  late FakeKernoid kernoid;
  late TodoStore store;
  List<String> titles([Show show = Show.all]) => [for (final task in store.tasksOf('l1', show)) task.title];
  Task task(String title) => store.tasksOf('l1', Show.all).firstWhere((one) => one.title == title);

  /// Runs [body] with the network's timers of its own real time.
  void stored(String name, Future<void> Function() body) => testWidgets(name, (tester) async {
    await tester.runAsync(() async {
      kernoid = FakeKernoid();
      store = TodoStore(kernoid.connect(), kernoid.account);
      await store.open();
      try {
        await body();
      } finally {
        store.dispose();
      }
    });
  });
  Future<void> until(bool Function() met) async {
    for (var i = 0; i < 500 && !met(); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    expect(met(), isTrue);
  }

  stored('adds, completes, renames, filters and removes', () async {
    expect(await store.add('l1', 'Milk'), isTrue);
    expect(await store.add('l1', 'Bread'), isTrue);
    await store.complete(task('Milk'), true);
    expect(isDone(task('Milk')), isTrue);
    expect(titles(Show.active), ['Bread']);
    expect(titles(Show.completed), ['Milk']);
    await store.complete(task('Milk'), false);
    await store.rename(task('Bread'), 'Rye bread');
    expect(titles(Show.active).toSet(), {'Milk', 'Rye bread'});
    await store.remove([task('Milk'), task('Rye bread')]);
    expect(titles(), isEmpty);
  });

  stored('has lists, and removes one with what is in it', () async {
    await store.addList('Garden');
    final garden = store.sortedLists()[1];
    expect(garden.name, 'Garden');
    await store.add(garden.id, 'Water');
    await store.removeList(garden);
    expect(store.sortedLists().map((list) => list.name), ['Tasks']);
    expect(kernoid.all('Task'), isEmpty);
  });

  stored('shows what other devices do', () async {
    await until(() => kernoid.listening == 1);
    kernoid.putObject('Task', {
      'id': 'x',
      'title': 'From the phone',
      'taskListIds': {'l1': true},
    });
    await until(() => titles().length == 1);
    kernoid.removeObject('Task', 'x');
    await until(() => titles().isEmpty);
  });

  stored('keeps what it has without a connection, says so, and catches up', () async {
    await store.add('l1', 'Milk');
    final milk = task('Milk');
    kernoid.offline = true;
    expect(await store.add('l1', 'Bread'), isFalse);
    expect(store.message, contains('Nothing was changed'));
    await store.refresh();
    expect(store.offline, isTrue);
    expect(titles(), ['Milk']);
    kernoid
      ..removeObject('Task', milk.id)
      ..offline = false;
    // By itself: the listener connects again.
    await until(() => !store.offline);
    expect(titles(), isEmpty);
  });

  stored('says why kernoid refused a change', () async {
    await store.add('l1', 'Milk');
    final milk = task('Milk');
    expect(await store.add('no such list', 'Bread'), isFalse);
    expect(store.message, contains('taskListIds'));
    kernoid.removeObject('Task', milk.id);
    expect(await store.rename(milk, 'Oat milk'), isFalse);
    expect(store.message, contains('gone'));
    // Removing what is gone already is no mistake.
    expect(await store.remove([milk]), isTrue);
    expect(store.message, isNull);
  });

  testWidgets('the page adds a task, ticks it off and clears it away', (tester) async {
    kernoid = FakeKernoid();
    store = TodoStore(kernoid.connect(), kernoid.account);
    await tester.pumpWidget(MaterialApp(home: TodoPage(store: store)));
    expect(find.text('Loading …'), findsOneWidget);
    store.open();
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField), 'Milk');
    await tester.testTextInput.receiveAction(TextInputAction.done);
    await tester.pumpAndSettle();
    expect(find.text('1 task left'), findsOneWidget);
    expect(tester.widget<TextField>(find.byType(TextField)).controller!.text, isEmpty);
    await tester.tap(find.byType(Checkbox));
    await tester.pumpAndSettle();
    expect(find.text('0 tasks left'), findsOneWidget);
    await tester.tap(find.text('Clear completed'));
    await tester.pumpAndSettle();
    expect(find.text('Milk'), findsNothing);
    store.dispose();
    await tester.pump(const Duration(minutes: 5));
  });
}
