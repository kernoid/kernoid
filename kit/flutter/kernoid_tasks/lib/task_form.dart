// SPDX-License-Identifier: MIT
import 'package:intl/intl.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_shell/app/format.dart';
import 'package:kernoid_ui/ui.dart';

import 'l10n/tasks_text.dart';
import 'model.dart';

/// Making or changing a task: title, list, when it is due, how much it matters, a reminder, how it repeats, notes. A
/// task that repeats is changed as a whole, or – with `one` – one of its instances alone, in what an instance may
/// differ in. In a list one may only read, all but the reminder is fixed. Pops `true` once saved; what was typed stays
/// when saving fails.
class TaskFormPage extends StatefulWidget {
  const TaskFormPage({
    super.key,
    required this.account,
    required this.lists,
    required this.list,
    required this.draft,
    this.taskId,
    this.parentUid,
    this.one = false,
  });

  final Kernoid account;

  /// The lists a new task can go to.
  final List<TaskList> lists;

  /// Where the task is, or a new one goes unless another is chosen.
  final TaskList list;
  final TaskDraft draft;

  /// The task changed, or the instance; none for a new one.
  final String? taskId;

  /// The task a new one is a subtask of; it goes to the same list.
  final String? parentUid;

  /// One instance of a task that repeats.
  final bool one;

  static TaskDraft fresh(String title) =>
      TaskDraft(title: title, description: '', allDay: false, priority: 0, reminderOther: false);

  @override
  State<TaskFormPage> createState() => _TaskFormPageState();
}

/// Minutes before the due time that are on offer; for a whole day, before its midnight.
const _timed = [0, 10, 60, 24 * 60];
const _wholeDay = [-9 * 60, 15 * 60];

/// The choice that keeps what another program set.
const _other = 1 << 30;

class _TaskFormPageState extends State<TaskFormPage> {
  final _form = GlobalKey<FormState>();
  late final _title = TextEditingController(text: widget.draft.title);
  late final _notes = TextEditingController(text: widget.draft.description);
  late TaskList _list = widget.list;
  late DateTime? _due = widget.draft.due == null ? null : DateTime.parse(widget.draft.due!);
  late bool _allDay = widget.draft.allDay;
  late Urgency _urgency = Urgency.of(widget.draft.priority);
  late int? _reminder = widget.draft.reminderOther ? _other : widget.draft.reminderMinutes;
  late String? _repeat = widget.draft.repeat;
  bool _busy = false;
  String? _error;

  bool get _isNew => widget.taskId == null;
  bool get _readOnly => !_isNew && !widget.list.writable;

  @override
  void dispose() {
    _title.dispose();
    _notes.dispose();
    super.dispose();
  }

  Future<void> _pickDay() async {
    final now = DateTime.now();
    final day = await showKDatePicker(context, initial: _due ?? now, first: DateTime(2000), last: DateTime(2100));
    if (day == null || !mounted) return;
    setState(() {
      final due = _due;
      // A date alone means the whole day.
      if (due == null) _setAllDay(true);
      _due = DateTime(day.year, day.month, day.day, due?.hour ?? 0, due?.minute ?? 0);
    });
  }

  Future<void> _pickTime() async {
    final due = _due!;
    final time = await showKTimePicker(
      context,
      initial: _allDay ? KTime.fromDateTime(DateTime(2000, 1, 1, 9)) : KTime.fromDateTime(due),
    );
    if (time == null || !mounted) return;
    setState(() {
      _setAllDay(false);
      _due = DateTime(due.year, due.month, due.day, time.hour, time.minute);
    });
  }

  /// A reminder counts from another time when a task gets one, or loses it.
  void _setAllDay(bool allDay) {
    if (allDay == _allDay) return;
    _allDay = allDay;
    if (_reminder != null && _reminder != _other) _reminder = allDay ? _wholeDay.first : _timed.first;
  }

  void _removeDate() => setState(() {
    _due = null;
    _allDay = false;
    _reminder = null;
    _repeat = null;
  });

  Future<void> _save() async {
    final l = AppLocalizations.of(context);
    if (!_readOnly && !_form.currentState!.validate()) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    final due = _due;
    final draft = TaskDraft(
      title: _title.text.trim(),
      description: _notes.text,
      due: due == null ? null : localTime(_allDay ? DateTime(due.year, due.month, due.day) : due),
      allDay: due != null && _allDay,
      // The very number another program gave stays while it says the same.
      priority: _urgency == Urgency.of(widget.draft.priority) ? widget.draft.priority : _urgency.priority,
      reminderMinutes: _reminder == _other ? null : _reminder,
      reminderOther: _reminder == _other,
      repeat: _repeat,
    );
    try {
      if (widget.taskId case final id?) {
        if (!widget.one) {
          final lost = await widget.account.taskLoses(accountId: widget.list.accountId, id: id, draft: draft);
          if (!mounted) return;
          final question = [
            l.tasksText.seriesLoses(lost.changes),
            if (lost.ticks > 0) l.tasksText.seriesUnticks(lost.ticks),
          ].join('\n\n');
          if (lost.changes > 0 && !await confirmAction(context, text: question, confirm: l.save, danger: true)) return;
        }
        await widget.account.changeTask(accountId: widget.list.accountId, id: id, draft: draft);
      } else {
        await widget.account.createTask(
          accountId: _list.accountId,
          listId: _list.id,
          parentUid: widget.parentUid,
          draft: draft,
        );
      }
      if (mounted) Navigator.of(context).pop(true);
    } catch (error) {
      if (mounted) setState(() => _error = errorText(error));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Widget _dueRow(AppLocalizations l) {
    final locale = Localizations.localeOf(context).toLanguageTag();
    final due = _due;
    final fixed = _readOnly || widget.one;
    final when = Wrap(
      crossAxisAlignment: WrapCrossAlignment.center,
      spacing: 4,
      children: [
        KButton(
          key: const ValueKey('task-due-day'),
          tone: KTone.quiet,
          onPressed: _readOnly ? null : _pickDay,
          label: due == null ? l.tasksText.noDate : DateFormat.yMMMEd(locale).format(due),
        ),
        if (due != null && !fixed)
          KIconButton(
            key: const ValueKey('task-no-date'),
            icon: KIcons.x,
            tooltip: l.tasksText.removeDate,
            onPressed: _removeDate,
          ),
        // The time and what removes it stay together where the line breaks.
        if (due != null && !(fixed && _allDay))
          Row(
            mainAxisSize: MainAxisSize.min,
            spacing: 4,
            children: [
              KButton(
                key: const ValueKey('task-due-time'),
                tone: KTone.quiet,
                onPressed: _readOnly ? null : _pickTime,
                label: _allDay ? l.tasksText.addTime : DateFormat.Hm(locale).format(due),
              ),
              if (!_allDay && !fixed)
                KIconButton(
                  key: const ValueKey('task-no-time'),
                  icon: KIcons.x,
                  tooltip: l.tasksText.removeTime,
                  onPressed: () => setState(() => _setAllDay(true)),
                ),
            ],
          ),
      ],
    );
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        SizedBox(
          width: 76,
          height: KSize.control,
          child: Align(alignment: Alignment.centerLeft, child: Text(l.tasksText.due)),
        ),
        Expanded(child: when),
      ],
    );
  }

  String _reminderLabel(AppLocalizations l, int minutes) => switch (minutes) {
    0 => l.tasksText.reminderAtDue,
    10 => l.tasksText.reminder10Minutes,
    60 => l.tasksText.reminderHour,
    1440 => l.tasksText.reminderDay,
    -540 => l.tasksText.reminderSameDay,
    900 => l.tasksText.reminderDayBefore,
    _ => l.tasksText.reminderOther,
  };

  Widget _reminderSelect(AppLocalizations l) {
    final offered = [..._allDay ? _wholeDay : _timed];
    // What is set stays on offer, also if this app would not offer it.
    for (final set in [_reminder, if (widget.draft.reminderOther) _other]) {
      if (set != null && !offered.contains(set)) offered.add(set);
    }
    return KSelect<int?>(
      key: const ValueKey('task-reminder'),
      value: _reminder,
      label: l.tasksText.reminder,
      options: [(null, l.tasksText.reminderNone), for (final m in offered) (m, _reminderLabel(l, m))],
      onChanged: (v) => setState(() => _reminder = v),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final t = l.tasksText;
    final small = KText.small(context.k);
    final subscribes =
        _list.sharedBy != null &&
        !_list.subscribed &&
        !_list.encrypted &&
        _reminder != null &&
        _reminder != _other &&
        _reminder != widget.draft.reminderMinutes;
    return KScaffold(
      topBar: KTopBar(
        title: _isNew
            ? t.newTask
            : widget.one
            ? t.thisTask
            : t.editTask,
        actions: [
          Padding(
            padding: const EdgeInsets.only(right: 8),
            child: KButton(
              key: const ValueKey('save-task'),
              tone: KTone.primary,
              onPressed: _busy ? null : _save,
              label: l.save,
            ),
          ),
        ],
      ),
      body: Form(
        key: _form,
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            if (_readOnly) ...[Text(t.readOnlyList, style: small), const SizedBox(height: 12)],
            KTextFormField(
              key: const ValueKey('task-title'),
              controller: _title,
              autofocus: _isNew,
              enabled: !_readOnly,
              label: t.title,
              validator: (v) => (v ?? '').trim().isEmpty ? l.required : null,
            ),
            const SizedBox(height: 8),
            if (_isNew && widget.parentUid == null && widget.lists.length > 1) ...[
              KSelect<TaskList>(
                key: const ValueKey('task-list'),
                value: _list,
                label: t.list,
                options: [for (final list in widget.lists) (list, listName(l, list))],
                onChanged: (list) => setState(() => _list = list),
              ),
              const SizedBox(height: 8),
            ],
            _dueRow(l),
            if (_due != null) ...[
              const SizedBox(height: 8),
              if (_list.encrypted) Text(t.noEncryptedReminders, style: small) else _reminderSelect(l),
              if (subscribes)
                Padding(
                  padding: const EdgeInsets.only(top: 4),
                  child: Text(t.reminderSubscribes, style: small),
                ),
              if (!widget.one) ...[
                const SizedBox(height: 8),
                KSelect<String?>(
                  key: const ValueKey('task-repeat'),
                  value: _repeat,
                  label: t.repeat,
                  options: [
                    (null, t.repeatNone),
                    ('daily', t.repeatDaily),
                    ('weekly', t.repeatWeekly),
                    ('monthly', t.repeatMonthly),
                    ('yearly', t.repeatYearly),
                  ],
                  onChanged: _readOnly ? null : (v) => setState(() => _repeat = v),
                ),
              ],
            ],
            if (!_isNew && !widget.one && !_readOnly && widget.draft.repeat != null)
              Padding(
                padding: const EdgeInsets.only(top: 4),
                child: Text(t.seriesGoesAlong, style: small),
              ),
            const SizedBox(height: 8),
            KSelect<Urgency>(
              key: const ValueKey('task-priority'),
              value: _urgency,
              label: t.priority,
              options: [
                for (final u in [Urgency.none, Urgency.high, Urgency.medium, Urgency.low]) (u, urgencyName(l, u)),
              ],
              onChanged: _readOnly ? null : (v) => setState(() => _urgency = v),
            ),
            const SizedBox(height: 8),
            KTextFormField(
              key: const ValueKey('task-notes'),
              controller: _notes,
              enabled: !_readOnly,
              minLines: 3,
              maxLines: 10,
              label: t.notes,
            ),
            if (_error != null) ...[
              const SizedBox(height: 12),
              Text(
                _error!,
                key: const ValueKey('task-error'),
                style: TextStyle(color: context.k.error),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
