// SPDX-License-Identifier: MIT
// The lists and tasks, and what can be done to them. The app shows a copy of what is at kernoid: every change is sent
// there first, and comes back with the next pull – as do the changes made on other devices.
import 'package:flutter/widgets.dart';
import 'package:kernoid_sdk/kernoid_sdk.dart';

enum Show { all, active, completed }

/// Said to be done: also what was cancelled is no longer to do.
bool isDone(Task task) => {Progress.completed, Progress.cancelled}.contains(task.progress);

class TodoStore extends ChangeNotifier with WidgetsBindingObserver {
  final JmapClient _client;
  final Id _account;
  final Synced<TaskList> lists;
  final Synced<Task> tasks;
  PushListener? _listener;
  bool _disposed = false;

  /// Something went wrong; shown until the next thing that goes right.
  String? message;

  /// No connection: what is shown may be old.
  bool offline = false;
  bool loaded = false;

  TodoStore(this._client, this._account)
    : lists = _client.sync(TaskList.type, _account),
      tasks = _client.sync(
        Task.type,
        _account,
        // Only what this app shows.
        properties: ['title', 'progress', 'participants', 'taskListIds', 'sortOrder', 'created', 'recurrenceRule'],
      );

  /// Fetches everything and listens for changes from then on.
  Future<void> open() {
    WidgetsBinding.instance.addObserver(this);
    _listener = _client.listen(
      types: [TaskList.type, Task.type],
      onChange: (_) => refresh(),
      onStatus: (status, _) {
        // Back: a pull that failed meanwhile is made up for.
        if (status == PushStatus.open && offline) refresh();
      },
    );
    return refresh();
  }

  /// Phones cut the connections of apps in the background.
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) _listener?.reconnect();
  }

  @override
  void dispose() {
    _disposed = true;
    WidgetsBinding.instance.removeObserver(this);
    _listener?.close();
    lists.close();
    tasks.close();
    super.dispose();
  }

  /// Brings the copy up to date.
  Future<void> refresh() async {
    try {
      await Future.wait([lists.pull(), tasks.pull()]);
      offline = false;
      loaded = true;
    } on LoginRequiredException {
      // The app hears of it from its login.
    } catch (error) {
      _isUnreachable(error) ? offline = true : message = _say(error);
    }
    _changed();
  }

  void _changed() {
    if (!_disposed) notifyListeners();
  }

  List<TaskList> sortedLists() => [...lists.objects.values]
    ..sort((a, b) {
      if (a.isDefault != b.isDefault) return a.isDefault ? -1 : 1;
      return a.sortOrder != b.sortOrder ? a.sortOrder.compareTo(b.sortOrder) : a.name.compareTo(b.name);
    });

  List<Task> tasksOf(Id list, Show show) =>
      [
        for (final task in tasks.objects.values)
          if (task.taskListIds.contains(list) && (show == Show.all || isDone(task) == (show == Show.completed))) task,
      ]..sort((a, b) {
        final order = a.sortOrder.compareTo(b.sortOrder);
        return order != 0 ? order : (a.created ?? '').compareTo(b.created ?? '');
      });

  Future<bool> add(Id list, String title) =>
      _change(() => _client.create(Task.type, _account, Task.draft(taskListId: list, title: title)));

  Future<bool> rename(Task task, String title) => _update(task, {'title': title});

  Future<bool> complete(Task task, bool done) =>
      _update(task, {'progress': done ? Progress.completed : Progress.needsAction});

  Future<bool> remove(List<Task> tasks) => _change(() async {
    final result = await _client.set(Task.type, _account, destroy: [for (final task in tasks) task.id]);
    for (final MapEntry(key: id, value: why) in result.notDestroyed.entries) {
      // Gone already, on another device: as was wanted.
      if (why['type'] != 'notFound') throw SetException('Task/set', id, why);
    }
  });

  Future<bool> addList(String name) =>
      _change(() => _client.create(TaskList.type, _account, TaskList.draft(name: name)));

  /// Removes a list with everything in it.
  Future<bool> removeList(TaskList list) =>
      _change(() => _client.destroy(TaskList.type, _account, list.id, args: {'onDestroyRemoveTasks': true}));

  Future<bool> _update(Task task, Patch patch) => _change(() => _client.update(Task.type, _account, task.id, patch));

  /// Sends a change and fetches what became of it. False if it did not go through – [message] says why.
  Future<bool> _change(Future<void> Function() send) async {
    try {
      await send();
      message = null;
    } catch (error) {
      message = _isUnreachable(error) ? 'kernoid cannot be reached. Nothing was changed – try again.' : _say(error);
      _changed();
      return false;
    }
    await refresh();
    return true;
  }
}

bool _isUnreachable(Object error) => error is KernoidException && error.kind == ErrorKind.unavailable;

String _say(Object error) => switch (error) {
  SetException(type: 'notFound') => 'This task is gone – it was deleted elsewhere.',
  SetException(type: 'forbidden') => 'You may not change this list.',
  SetException(type: 'overQuota') => 'There is no more room for tasks.',
  SetException(type: 'invalidProperties', :final properties) =>
    'kernoid does not accept this: ${properties.join(', ')}.',
  _ => '$error',
};
