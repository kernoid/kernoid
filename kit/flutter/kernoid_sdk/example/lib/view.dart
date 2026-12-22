// SPDX-License-Identifier: MIT
// What the app shows.
import 'package:kernoid_sdk/kernoid_sdk.dart';
import 'package:material_ui/material_ui.dart';

import 'store.dart';

class WelcomePage extends StatelessWidget {
  final String message;
  final VoidCallback? onLogin;
  final VoidCallback? onRetry;
  final VoidCallback? onLogout;
  final VoidCallback? onCancel;

  const WelcomePage({super.key, required this.message, this.onLogin, this.onRetry, this.onLogout, this.onCancel});

  @override
  Widget build(BuildContext context) => Scaffold(
    body: SafeArea(
      child: Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            spacing: 16,
            children: [
              Text('To do', style: Theme.of(context).textTheme.headlineMedium),
              Text(message, textAlign: TextAlign.center),
              if (onRetry != null)
                FilledButton(onPressed: onRetry, child: const Text('Try again'))
              else
                FilledButton(onPressed: onLogin, child: const Text('Log in')),
              if (onLogout != null) TextButton(onPressed: onLogout, child: const Text('Log out')),
              if (onCancel != null) TextButton(onPressed: onCancel, child: const Text('Cancel')),
            ],
          ),
        ),
      ),
    ),
  );
}

class TodoPage extends StatefulWidget {
  final TodoStore store;
  final VoidCallback? onLogout;

  /// Cuts the connection, and brings it back; only in the demo.
  final VoidCallback? onOffline;

  const TodoPage({super.key, required this.store, this.onLogout, this.onOffline});

  @override
  State<TodoPage> createState() => _TodoPageState();
}

class _TodoPageState extends State<TodoPage> {
  final _title = TextEditingController();
  final _titleFocus = FocusNode();
  Id? _list;
  Show _show = Show.all;

  TodoStore get store => widget.store;

  @override
  void dispose() {
    _title.dispose();
    _titleFocus.dispose();
    super.dispose();
  }

  Future<void> _add(Id list) async {
    final title = _title.text.trim();
    // The text stays until it is saved.
    if (title.isNotEmpty && await store.add(list, title) && _title.text.trim() == title) _title.clear();
    if (mounted) _titleFocus.requestFocus();
  }

  Future<void> _addList() async {
    final name = await _ask('New list', 'Name');
    if (name == null || name.isEmpty) return;
    final before = store.lists.objects.keys.toSet();
    if (!await store.addList(name) || !mounted) return;
    setState(() => _list = store.lists.objects.keys.where((id) => !before.contains(id)).firstOrNull ?? _list);
  }

  Future<void> _rename(Task task) async {
    final title = await _ask('Edit task', 'Title', task.title);
    // Emptied means deleted, as in every such list.
    if (title == null || title == task.title) return;
    await (title.isEmpty ? store.remove([task]) : store.rename(task, title));
  }

  Future<void> _removeList(TaskList list) async {
    final sure = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text('Delete “${list.name}” and its tasks?'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context), child: const Text('Keep')),
          FilledButton(onPressed: () => Navigator.pop(context, true), child: const Text('Delete')),
        ],
      ),
    );
    if (sure == true) await store.removeList(list);
  }

  Future<String?> _ask(String title, String label, [String text = '']) => showDialog<String>(
    context: context,
    builder: (_) => _TextDialog(title: title, label: label, text: text),
  );

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: store,
    builder: (context, _) {
      final lists = store.sortedLists();
      final list = lists.where((one) => one.id == _list).firstOrNull ?? lists.firstOrNull;
      final mayWrite = list?.myRights.mayWrite ?? false;
      final tasks = list == null ? const <Task>[] : store.tasksOf(list.id, _show);
      final left = list == null ? 0 : store.tasksOf(list.id, Show.active).length;
      final completed = list == null ? const <Task>[] : store.tasksOf(list.id, Show.completed);
      final message = store.message ?? (store.offline ? 'Offline – this may not be the latest.' : null);
      return Scaffold(
        appBar: AppBar(
          title: const Text('To do'),
          actions: [
            if (widget.onOffline != null)
              TextButton(onPressed: widget.onOffline, child: Text(store.offline ? 'Go online' : 'Go offline')),
            if (widget.onLogout != null) TextButton(onPressed: widget.onLogout, child: const Text('Log out')),
          ],
        ),
        body: SafeArea(
          child: Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 640),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  SingleChildScrollView(
                    scrollDirection: Axis.horizontal,
                    padding: const EdgeInsets.symmetric(horizontal: 16),
                    child: Row(
                      spacing: 8,
                      children: [
                        for (final one in lists)
                          ChoiceChip(
                            label: Text(one.name),
                            selected: one.id == list?.id,
                            onSelected: (_) => setState(() => _list = one.id),
                          ),
                        IconButton(tooltip: 'New list', onPressed: _addList, icon: const Icon(Icons.add)),
                      ],
                    ),
                  ),
                  if (message != null)
                    Padding(
                      padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
                      child: Semantics(liveRegion: true, child: Text(message)),
                    ),
                  if (list != null && mayWrite)
                    Padding(
                      padding: const EdgeInsets.all(16),
                      child: TextField(
                        controller: _title,
                        focusNode: _titleFocus,
                        decoration: const InputDecoration(labelText: 'What needs to be done?'),
                        onSubmitted: (_) => _add(list.id),
                      ),
                    ),
                  Expanded(
                    child: ListView(
                      children: [
                        for (final task in tasks)
                          _TaskRow(key: ValueKey(task.id), store: store, task: task, onEdit: mayWrite ? _rename : null),
                      ],
                    ),
                  ),
                  Padding(
                    padding: const EdgeInsets.all(8),
                    child: Wrap(
                      spacing: 8,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        Text(store.loaded ? '$left ${left == 1 ? 'task' : 'tasks'} left' : 'Loading …'),
                        for (final one in Show.values)
                          TextButton(
                            onPressed: one == _show ? null : () => setState(() => _show = one),
                            child: Text(one.name),
                          ),
                        if (mayWrite && completed.isNotEmpty)
                          TextButton(onPressed: () => store.remove(completed), child: const Text('Clear completed')),
                        if (list != null && list.myRights.mayDelete && !list.isDefault)
                          TextButton(onPressed: () => _removeList(list), child: const Text('Delete list')),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      );
    },
  );
}

class _TaskRow extends StatelessWidget {
  final TodoStore store;
  final Task task;
  final void Function(Task)? onEdit;

  const _TaskRow({super.key, required this.store, required this.task, this.onEdit});

  @override
  Widget build(BuildContext context) {
    final done = isDone(task);
    // Completing a task that repeats completes one day of it, which this example leaves to bigger ones.
    final mayComplete = onEdit != null && task.recurrenceRule == null;
    return CheckboxListTile(
      controlAffinity: ListTileControlAffinity.leading,
      value: done,
      onChanged: mayComplete ? (value) => store.complete(task, value!) : null,
      title: Text(
        task.title.isEmpty ? '(no title)' : task.title,
        style: done ? const TextStyle(decoration: TextDecoration.lineThrough) : null,
      ),
      secondary: onEdit == null
          ? null
          : Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                IconButton(tooltip: 'Edit', onPressed: () => onEdit!(task), icon: const Icon(Icons.edit_outlined)),
                IconButton(tooltip: 'Delete', onPressed: () => store.remove([task]), icon: const Icon(Icons.close)),
              ],
            ),
    );
  }
}

class _TextDialog extends StatefulWidget {
  final String title;
  final String label;
  final String text;

  const _TextDialog({required this.title, required this.label, required this.text});

  @override
  State<_TextDialog> createState() => _TextDialogState();
}

class _TextDialogState extends State<_TextDialog> {
  late final _text = TextEditingController(text: widget.text);

  @override
  void dispose() {
    _text.dispose();
    super.dispose();
  }

  void _done() => Navigator.pop(context, _text.text.trim());

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text(widget.title),
    content: TextField(
      controller: _text,
      autofocus: true,
      decoration: InputDecoration(labelText: widget.label),
      onSubmitted: (_) => _done(),
    ),
    actions: [
      TextButton(onPressed: () => Navigator.pop(context), child: const Text('Cancel')),
      FilledButton(onPressed: _done, child: const Text('Save')),
    ],
  );
}
