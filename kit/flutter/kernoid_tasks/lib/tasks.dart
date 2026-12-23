// SPDX-License-Identifier: MIT
import 'dart:async';

import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_shell/app/events.dart';
import 'package:kernoid_shell/app/format.dart';
import 'package:kernoid_shell/widgets/e2e.dart';
import 'package:kernoid_shell/widgets/states.dart';
import 'package:kernoid_ui/ui.dart';

import 'l10n/tasks_text.dart';
import 'model.dart';
import 'task_form.dart';

enum _ListAction { create, createEncrypted, rename, delete }

enum _TaskAction { edit, subtask, move, delete }

/// The task lists the account reaches, and the tasks of one of them: what is open first, what is done folded away.
/// Changes made elsewhere show by themselves.
class TasksPage extends StatefulWidget {
  const TasksPage({super.key, required this.account, this.show});

  final Kernoid account;

  /// The id of a task to show, wherever it is: its list is chosen and the task marked.
  final String? show;

  @override
  State<TasksPage> createState() => _TasksPageState();
}

class _TasksPageState extends State<TasksPage> {
  final _quick = TextEditingController();
  final _quickFocus = FocusNode();
  late final ChangeListener _changes;

  /// What is overdue and which day it is change without anybody doing something.
  late final Timer _minute;

  List<TaskList>? _lists;
  String? _selected;

  /// The id of the list just made: it is chosen once it is told.
  String? _made;
  List<Task>? _tasks;
  Object? _error;
  int _asked = 0;

  /// Encrypted lists can be made here: the server has them, the tenant allows them, and the key is unlocked.
  bool _encrypts = false;

  /// Tasks ticked off or opened again that the server has not confirmed yet, by id.
  final _ticked = <String, bool>{};
  bool _showDone = false;

  /// The task the page was opened for, until it is found.
  late String? _wanted = widget.show;

  /// The task the quick field adds a subtask to.
  Task? _parent;
  bool _adding = false;
  String? _addError;

  static String _key(TaskList list) => '${list.accountId}/${list.id}';

  TaskList? get _list => _lists?.where((list) => _key(list) == _selected).firstOrNull;

  @override
  void initState() {
    super.initState();
    _changes = ChangeListener(widget.account, const {'Task', 'TaskList'}, () => _load(silent: true));
    _minute = Timer.periodic(const Duration(minutes: 1), (_) => setState(() {}));
    _load();
  }

  @override
  void dispose() {
    _changes.dispose();
    _minute.cancel();
    _quick.dispose();
    _quickFocus.dispose();
    super.dispose();
  }

  /// The id of the whole task that is marked.
  String? _marked;

  /// Finds the task the page was opened for: which list it is in, whether it is done.
  Future<void> _find(List<TaskList> lists) async {
    final id = _wanted;
    if (id == null) return;
    for (final account in {for (final list in lists) list.accountId}) {
      final task = await widget.account.task(accountId: account, id: id);
      if (!mounted) return;
      if (task == null) continue;
      _wanted = null;
      _selected = '$account/${task.listId}';
      _marked = task.wholeId;
      _showDone = task.closed;
      return;
    }
    _wanted = null;
    KToast.show(context, AppLocalizations.of(context).tasksText.taskGone);
  }

  /// Loads the lists and the tasks of the chosen one; only the latest answer counts. With `silent` what is shown stays
  /// when it fails: the next change, or pulling, asks again.
  Future<void> _load({bool silent = false}) async {
    final ask = ++_asked;
    if (!silent) setState(() => _error = null);
    try {
      final lists = orderedLists(await widget.account.taskLists());
      final key = await widget.account.keyStatus();
      if (!mounted || ask != _asked) return;
      await _find(lists);
      if (!mounted || ask != _asked) return;
      final made = lists.where((list) => list.sharedBy == null && list.id == _made).firstOrNull;
      if (made != null) _made = null;
      final list = made ?? lists.where((list) => _key(list) == _selected).firstOrNull ?? lists.firstOrNull;
      if (list == null || _key(list) != _selected) {
        // The chosen list is gone, or none was chosen yet.
        _tasks = null;
        _parent = null;
      }
      setState(() {
        _lists = lists;
        _encrypts = key.unlocked && key.collectionsAllowed;
        _selected = list == null ? null : _key(list);
      });
      final tasks = list == null || list.shut != null
          ? const <Task>[]
          : await widget.account.tasks(accountId: list.accountId, listId: list.id);
      if (!mounted || ask != _asked) return;
      setState(() {
        _tasks = tasks;
        _error = null;
      });
    } catch (error) {
      if (mounted && ask == _asked && !(silent && _tasks != null)) setState(() => _error = error);
    }
  }

  void _choose(TaskList list) {
    if (_key(list) == _selected) return;
    setState(() {
      _selected = _key(list);
      _tasks = null;
      _parent = null;
      _addError = null;
    });
    _load();
  }

  Future<void> _unlock() async {
    if (await unlockKey(context, widget.account)) await _load();
  }

  /// Does something on the server and loads again; says so if it fails.
  Future<bool> _run(Future<void> Function() work) => _try(KToast.of(context), AppLocalizations.of(context), work);

  /// The same for what may be asked for after the page is gone.
  Future<bool> _try(KMessenger messenger, AppLocalizations l, Future<void> Function() work) async {
    try {
      await work();
    } catch (error) {
      messenger.show(l.error(errorText(error)));
      return false;
    }
    if (mounted) await _load(silent: true);
    return true;
  }

  // --------------------------------------------------------------------------------------------------------- lists

  /// Asks for a list's name until it is saved or given up: what was typed stays after a failure.
  Future<void> _nameList(
    String title,
    String confirm,
    String initial,
    Future<void> Function(String) save, {
    String? note,
  }) async {
    var name = initial;
    final label = AppLocalizations.of(context).name;
    while (true) {
      if (!mounted) return;
      final typed = await askText(context, title: title, confirm: confirm, initial: name, label: label, note: note);
      if (typed == null || !mounted) return;
      if (await _run(() => save(typed))) return;
      name = typed;
    }
  }

  Future<void> _listAction(_ListAction action, TaskList? list) async {
    final l = AppLocalizations.of(context);
    switch (action) {
      case _ListAction.create:
        await _nameList(l.tasksText.newTaskList, l.create, '', (name) async {
          _made = await widget.account.createTaskList(name: name, encrypted: false);
        });
      case _ListAction.createEncrypted:
        await _nameList(l.tasksText.newEncryptedList, l.create, '', (name) async {
          _made = await widget.account.createTaskList(name: name, encrypted: true);
        }, note: l.tasksText.newEncryptedListNote);
      case _ListAction.rename:
        await _nameList(
          l.tasksText.renameTaskList,
          l.rename,
          ownName(l, list!),
          (name) => widget.account.renameTaskList(accountId: list.accountId, listId: list.id, name: name),
        );
      case _ListAction.delete:
        await _deleteList(l, list!);
    }
  }

  Future<void> _deleteList(AppLocalizations l, TaskList list) async {
    final messenger = KToast.of(context);
    final String question;
    try {
      final count = await widget.account.countTasks(accountId: list.accountId, listId: list.id);
      question = l.tasksText.deleteTaskListConfirm(count, ownName(l, list));
    } catch (error) {
      messenger.show(l.error(errorText(error)));
      return;
    }
    if (!mounted || !await confirmAction(context, text: question, confirm: l.delete, danger: true)) return;
    await _run(() => widget.account.deleteTaskList(accountId: list.accountId, listId: list.id, withTasks: true));
  }

  List<KMenuItem<_ListAction>> _listItems(AppLocalizations l, TaskList? list) => [
    KMenuItem(
      key: const ValueKey('new-task-list'),
      value: _ListAction.create,
      icon: KIcons.plus,
      label: l.tasksText.newTaskList,
    ),
    if (_encrypts)
      KMenuItem(
        key: const ValueKey('new-encrypted-list'),
        value: _ListAction.createEncrypted,
        icon: KIcons.lock,
        label: l.tasksText.newEncryptedList,
      ),
    if (list != null)
      KMenuItem(
        key: const ValueKey('rename-task-list'),
        value: _ListAction.rename,
        icon: KIcons.pencil,
        label: l.tasksText.renameTaskList,
      ),
    if (list != null && list.deletable)
      KMenuItem(
        key: const ValueKey('delete-task-list'),
        value: _ListAction.delete,
        icon: KIcons.trash2,
        label: l.tasksText.deleteTaskList,
        danger: true,
      ),
  ];

  Future<void> _listMenu(Offset position, TaskList list) async {
    final action = await showKMenu<_ListAction>(
      context,
      anchor: position & Size.zero,
      items: _listItems(AppLocalizations.of(context), list),
    );
    if (action != null && mounted) await _listAction(action, list);
  }

  // --------------------------------------------------------------------------------------------------------- tasks

  Future<void> _add() async {
    final list = _list;
    final title = _quick.text.trim();
    if (list == null || title.isEmpty || _adding) return;
    setState(() {
      _adding = true;
      _addError = null;
    });
    try {
      await widget.account.createTask(
        accountId: list.accountId,
        listId: list.id,
        parentUid: _parent?.uid,
        draft: TaskFormPage.fresh(title),
      );
      if (!mounted) return;
      _quick.clear();
      _quickFocus.requestFocus();
      await _load(silent: true);
    } catch (error) {
      if (mounted) setState(() => _addError = errorText(error));
    } finally {
      if (mounted) setState(() => _adding = false);
    }
  }

  Future<bool> _openForm(TaskFormPage form) async {
    final saved = await Navigator.of(context).push<bool>(KPageRoute(fullscreenDialog: true, builder: (_) => form));
    if (!(saved ?? false) || !mounted) return false;
    await _load(silent: true);
    return true;
  }

  Future<void> _addWithDetails() async {
    final list = _list!;
    final typed = _quick.text;
    final saved = await _openForm(
      TaskFormPage(
        account: widget.account,
        lists: [..._lists!.where((list) => list.writable)],
        list: list,
        parentUid: _parent?.uid,
        draft: TaskFormPage.fresh(typed.trim()),
      ),
    );
    if (saved && mounted && _quick.text == typed) _quick.clear();
  }

  /// Ticks a task off with what is open below it – which a note offers to take back –, or opens it again; shown at once,
  /// taken back if it fails.
  Future<void> _tick(Task task, bool done) async {
    final ids = [task.id, if (done) ...openBelow(task, _tasks!).map((child) => child.id)];
    setState(() => _ticked.addAll({for (final id in ids) id: done}));
    final (account, messenger, l) = (widget.account, KToast.of(context), AppLocalizations.of(context));
    await _run(() async {
      await account.completeTasks(accountId: task.accountId, ids: ids, done: done);
      if (!done) return;
      messenger.show(
        l.tasksText.doneNote(ids.length - 1, titleOf(l, task)),
        duration: const Duration(seconds: 8),
        action: KToastAction(
          label: l.tasksText.undo,
          onPressed: () =>
              _try(messenger, l, () => account.completeTasks(accountId: task.accountId, ids: ids, done: false)),
        ),
      );
    });
    if (mounted) setState(() => ids.forEach(_ticked.remove));
  }

  bool _isDone(Task task) => _ticked[task.id] ?? task.closed;

  /// For an instance of a task that repeats: whether the user means only it (`true`), the whole series (`false`), or
  /// neither (`null`). Any other task is meant as a whole.
  Future<bool?> _which(Task task, String question) async {
    if (task.id == task.wholeId) return false;
    final l = AppLocalizations.of(context);
    return showKDialog<bool>(
      context,
      builder: (context) => KDialog(
        content: Text(question),
        actions: [
          KButton(tone: KTone.quiet, onPressed: () => Navigator.of(context).pop(), label: l.cancel),
          KButton(
            key: const ValueKey('whole-series'),
            tone: KTone.quiet,
            onPressed: () => Navigator.of(context).pop(false),
            label: l.tasksText.wholeSeries,
          ),
          KButton(
            key: const ValueKey('this-task'),
            tone: KTone.primary,
            onPressed: () => Navigator.of(context).pop(true),
            label: l.tasksText.thisTask,
          ),
        ],
      ),
    );
  }

  Future<void> _edit(Task task) async {
    final messenger = KToast.of(context);
    final l = AppLocalizations.of(context);
    final list = _list!;
    if (task.private) return showNote(context, text: l.tasksText.privateTaskBody, close: l.close);
    final one = await _which(task, l.tasksText.changeWhich);
    if (one == null) return;
    final id = one ? task.id : task.wholeId;
    final TaskDraft draft;
    try {
      draft = await widget.account.taskDraft(accountId: task.accountId, id: id);
    } catch (error) {
      messenger.show(l.error(errorText(error)));
      return;
    }
    if (!mounted) return;
    await _openForm(
      TaskFormPage(account: widget.account, lists: const [], list: list, draft: draft, taskId: id, one: one),
    );
  }

  Future<void> _delete(Task task) async {
    final l = AppLocalizations.of(context);
    var one = false;
    // Below an instance is what is below the series: it goes only with the whole.
    final under = [...below(task, _tasks!).map((child) => child.wholeId)];
    if (task.id != task.wholeId) {
      final which = await _which(task, l.tasksText.deleteWhich);
      if (which == null || !mounted) return;
      one = which;
    }
    if (!one && (task.id == task.wholeId || under.isNotEmpty)) {
      final question = l.tasksText.deleteTaskConfirm(under.length);
      if (!await confirmAction(context, text: question, confirm: l.delete, danger: true)) return;
    }
    final ids = one ? [task.id] : [...under, task.wholeId];
    await _run(() => widget.account.deleteTasks(accountId: task.accountId, ids: ids));
  }

  Future<void> _move(Task task) async {
    final l = AppLocalizations.of(context);
    final others = [..._lists!.where((list) => list.writable && !list.encrypted && _key(list) != _selected)];
    final to = await showKDialog<TaskList>(
      context,
      builder: (context) => KDialog(
        title: l.tasksText.moveTo(titleOf(l, task)),
        content: ConstrainedBox(
          constraints: const BoxConstraints(maxHeight: 320),
          child: ListView(
            shrinkWrap: true,
            children: [
              for (final list in others)
                KListRow(
                  key: ValueKey('move-to-${list.id}'),
                  leading: Icon(KIcons.listTodo, size: 18, color: parseColor(list.color)),
                  title: Text(listName(l, list)),
                  onTap: () => Navigator.of(context).pop(list),
                ),
            ],
          ),
        ),
        actions: [KButton(tone: KTone.quiet, onPressed: () => Navigator.of(context).pop(), label: l.cancel)],
      ),
    );
    if (to == null || !mounted) return;
    final ids = [task.wholeId, ...below(task, _tasks!).map((child) => child.wholeId)];
    await _run(
      () => widget.account.moveTasks(accountId: task.accountId, ids: ids, toAccountId: to.accountId, toListId: to.id),
    );
  }

  void _taskAction(_TaskAction action, Task task) {
    switch (action) {
      case _TaskAction.edit:
        _edit(task);
      case _TaskAction.subtask:
        setState(() => _parent = task);
        _quickFocus.requestFocus();
      case _TaskAction.move:
        _move(task);
      case _TaskAction.delete:
        _delete(task);
    }
  }

  // ---------------------------------------------------------------------------------------------------------- view

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return LayoutBuilder(
      builder: (context, box) {
        final wide = box.maxWidth >= 640;
        final lists = _lists;
        final list = _list;
        final chooser = KMenuButton<TaskList>(
          key: const ValueKey('choose-task-list'),
          tooltip: l.tasksText.taskLists,
          items: () => [
            for (final one in lists ?? const <TaskList>[])
              KMenuItem(
                value: one,
                label: listName(l, one),
                icon: one.encrypted ? KIcons.lock : null,
                checked: _key(one) == _selected,
              ),
          ],
          onSelected: _choose,
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Flexible(
                child: Text(
                  list == null ? l.tasksText.tasks : ownName(l, list),
                  overflow: TextOverflow.ellipsis,
                  style: KText.title(context.k),
                ),
              ),
              const Icon(KIcons.chevronDown, size: 18),
            ],
          ),
        );
        return KScaffold(
          topBar: KTopBar(
            title: !wide
                ? null
                : list == null
                ? l.tasksText.tasks
                : ownName(l, list),
            titleWidget: wide ? null : chooser,
            actions: [
              if (lists != null)
                KMenuButton<_ListAction>(
                  key: const ValueKey('task-list-menu'),
                  tooltip: l.tasksText.listMenu,
                  items: () => _listItems(l, _list),
                  onSelected: (action) => _listAction(action, _list),
                ),
            ],
          ),
          body: !wide || lists == null
              ? _body(l)
              : Row(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Container(
                      width: 232,
                      color: context.k.panel,
                      child: ListView(
                        padding: const EdgeInsets.all(8),
                        children: [
                          for (final one in lists)
                            KSideItem(
                              key: ValueKey('task-list-${one.id}'),
                              icon: one.encrypted ? KIcons.lock : KIcons.listTodo,
                              label: listName(l, one),
                              selected: _key(one) == _selected,
                              onTap: () => _choose(one),
                              onMenu: (position) => _listMenu(position, one),
                            ),
                        ],
                      ),
                    ),
                    Expanded(child: _body(l)),
                  ],
                ),
        );
      },
    );
  }

  Widget _body(AppLocalizations l) {
    if (_error != null) return ErrorView(error: _error!, onRetry: _load);
    final lists = _lists;
    final list = _list;
    if (lists == null) return const Center(child: KSpinner());
    if (list == null) return EmptyView(l.tasksText.noTaskLists, icon: KIcons.listTodo);
    switch (list.shut) {
      case Shut.locked:
        return EmptyView(
          l.tasksText.encryptedList,
          icon: KIcons.lock,
          action: KButton(key: const ValueKey('unlock-tasks'), onPressed: _unlock, label: l.unlock),
        );
      case Shut.notGiven:
        return EmptyView(l.tasksText.encryptedNotGiven, icon: KIcons.lock);
      case null:
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (list.writable)
          _quickAdd(l)
        else
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
            child: Text(l.tasksText.readOnlyList, style: KText.small(context.k)),
          ),
        Expanded(child: _taskList(l, list)),
      ],
    );
  }

  Widget _quickAdd(AppLocalizations l) {
    final parent = _parent;
    return Padding(
      padding: const EdgeInsets.fromLTRB(12, 12, 12, 4),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (parent != null)
            Row(
              children: [
                Expanded(
                  child: Text(
                    l.tasksText.subtaskOf(titleOf(l, parent)),
                    overflow: TextOverflow.ellipsis,
                    style: KText.small(context.k),
                  ),
                ),
                KIconButton(
                  key: const ValueKey('no-subtask'),
                  icon: KIcons.x,
                  tooltip: l.cancel,
                  onPressed: () => setState(() => _parent = null),
                ),
              ],
            ),
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Expanded(
                child: KTextField(
                  key: const ValueKey('add-task'),
                  controller: _quick,
                  focusNode: _quickFocus,
                  icon: KIcons.plus,
                  hint: parent == null ? l.tasksText.addTask : l.tasksText.addSubtask,
                  error: _addError == null ? null : l.error(_addError!),
                  textInputAction: TextInputAction.done,
                  textCapitalization: TextCapitalization.sentences,
                  onSubmitted: (_) => _add(),
                ),
              ),
              KIconButton(
                key: const ValueKey('add-task-details'),
                icon: KIcons.calendarDays,
                tooltip: l.tasksText.withDetails,
                onPressed: _addWithDetails,
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _taskList(AppLocalizations l, TaskList list) {
    final tasks = _tasks;
    if (tasks == null) return const Center(child: KSpinner());
    final now = DateTime.now();
    final open = arranged([...tasks.where((task) => !_isDone(task))]);
    final done = arranged([...tasks.where(_isDone)]);
    return KRefresh(
      onRefresh: _load,
      child: ListView(
        padding: const EdgeInsets.only(bottom: 24),
        children: [
          if (open.isEmpty)
            Padding(
              padding: const EdgeInsets.all(32),
              child: Center(
                child: Text(l.tasksText.nothingToDo, style: TextStyle(color: context.k.muted)),
              ),
            ),
          for (final (task, depth) in open) _row(l, list, task, depth, now),
          if (done.isNotEmpty)
            KListRow(
              key: const ValueKey('done-tasks'),
              dense: true,
              leading: Icon(_showDone ? KIcons.chevronDown : KIcons.chevronRight, size: 18),
              title: Text(l.tasksText.doneTasks(done.length)),
              onTap: () => setState(() => _showDone = !_showDone),
            ),
          if (_showDone)
            for (final (task, depth) in done) _row(l, list, task, depth, now),
        ],
      ),
    );
  }

  Widget _row(AppLocalizations l, TaskList list, Task task, int depth, DateTime now) {
    final k = context.k;
    final done = _isDone(task);
    final writable = list.writable && !task.private;
    // A series that is over has nothing left to open again.
    final over = task.closed && task.recurring && task.id == task.wholeId;
    final title = titleOf(l, task);
    final due = dueText(context, l, task, now);
    final late = !done && isOverdue(task, now);
    final urgency = Urgency.of(task.priority);
    return KListRow(
      key: ValueKey('task-${task.id}'),
      selected: task.wholeId == _marked,
      indent: 24.0 * (depth > 5 ? 5 : depth),
      leading: Semantics(
        label: done ? l.tasksText.reopen(title) : l.tasksText.complete(title),
        child: KCheckbox(
          key: ValueKey('tick-${task.id}'),
          value: done,
          onChanged: writable && !over && !_ticked.containsKey(task.id) ? (value) => _tick(task, value) : null,
        ),
      ),
      title: Text(
        title,
        style: done ? TextStyle(color: k.muted, decoration: TextDecoration.lineThrough) : null,
      ),
      subtitle: due == null && !task.recurring && !task.reminder
          ? null
          : Row(
              children: [
                if (due != null)
                  Flexible(
                    child: Text(
                      late ? '${l.tasksText.overdue}: $due' : due,
                      overflow: TextOverflow.ellipsis,
                      style: late ? TextStyle(color: k.error) : null,
                    ),
                  ),
                if (task.recurring) _mark(KIcons.repeat, l.tasksText.repeats),
                if (task.reminder) _mark(KIcons.bell, l.tasksText.reminder),
              ],
            ),
      trailing: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (urgency != Urgency.none && !done)
            KBadge(urgencyName(l, urgency), color: urgency == Urgency.high ? k.error : null),
          if (writable)
            KMenuButton<_TaskAction>(
              key: ValueKey('task-menu-${task.id}'),
              tooltip: l.tasksText.taskMenu(title),
              onSelected: (action) => _taskAction(action, task),
              items: () => [
                KMenuItem(value: _TaskAction.edit, icon: KIcons.pencil, label: l.edit),
                if (!done) KMenuItem(value: _TaskAction.subtask, icon: KIcons.plus, label: l.tasksText.addSubtask),
                // What is encrypted stays where only its members read it, and nothing moves in unnoticed.
                if (!list.encrypted &&
                    _lists!.any((other) => other.writable && !other.encrypted && _key(other) != _selected))
                  KMenuItem(value: _TaskAction.move, icon: KIcons.listTodo, label: l.tasksText.moveTask),
                KMenuItem(value: _TaskAction.delete, icon: KIcons.trash2, label: l.delete, danger: true),
              ],
            ),
        ],
      ),
      onTap: () => _edit(task),
    );
  }

  Widget _mark(IconData icon, String label) => Padding(
    padding: const EdgeInsets.only(left: 6),
    child: Icon(icon, size: 14, color: context.k.muted, semanticLabel: label),
  );
}
