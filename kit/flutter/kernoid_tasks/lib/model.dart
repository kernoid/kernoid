// SPDX-License-Identifier: MIT
import 'package:flutter/widgets.dart';
import 'package:intl/intl.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';

import 'l10n/tasks_text.dart';

/// `YYYY-MM-DDTHH:MM:SS` – a time by this device's clock, as the Rust side takes it.
String localTime(DateTime time) => DateFormat("yyyy-MM-dd'T'HH:mm:ss").format(time);

DateTime? dueOf(Task task) => task.due == null ? null : DateTime.tryParse(task.due!);

DateTime _day(DateTime time) => DateTime(time.year, time.month, time.day);

/// Whether an open task should have been done: a day that is over, a time that has passed.
bool isOverdue(Task task, DateTime now) {
  final due = dueOf(task);
  if (due == null || task.closed) return false;
  return task.allDay ? _day(due).isBefore(_day(now)) : due.isBefore(now);
}

String titleOf(AppLocalizations l, Task task) => task.private
    ? l.tasksText.privateTask
    : task.title.trim().isEmpty
    ? l.tasksText.noTitle
    : task.title;

/// When a task is due, as people say it: `Today, 18:00`, `Tomorrow`, `Fri, 8 Jan`.
String? dueText(BuildContext context, AppLocalizations l, Task task, DateTime now) {
  final due = dueOf(task);
  if (due == null) return null;
  final locale = Localizations.localeOf(context).toLanguageTag();
  // In UTC every day has 24 hours.
  final days = DateTime.utc(due.year, due.month, due.day).difference(DateTime.utc(now.year, now.month, now.day)).inDays;
  final day = switch (days) {
    0 => l.today,
    1 => l.tasksText.tomorrow,
    -1 => l.tasksText.yesterday,
    _ when due.year == now.year => DateFormat.MMMEd(locale).format(due),
    _ => DateFormat.yMMMEd(locale).format(due),
  };
  return task.allDay ? day : '$day, ${DateFormat.Hm(locale).format(due)}';
}

/// What a priority says (RFC 5545, 3.8.1.9): 1 to 4 high, 5 medium, 6 to 9 low.
enum Urgency {
  none(0),
  low(9),
  medium(5),
  high(1);

  const Urgency(this.priority);

  /// The number written for it.
  final int priority;

  static Urgency of(int priority) => switch (priority) {
    0 => none,
    < 5 => high,
    5 => medium,
    _ => low,
  };
}

/// Tasks in the order they are shown, each with how deep it lies below others: what is due first, then what matters
/// more, then as the server has them; subtasks below their task, if it is among them.
List<(Task, int)> arranged(List<Task> tasks) {
  final order = {for (final (i, task) in tasks.indexed) task: i};
  final sorted = [...tasks]
    ..sort((a, b) {
      final (dueA, dueB) = (dueOf(a), dueOf(b));
      if (dueA != dueB) {
        if (dueA == null) return 1;
        if (dueB == null) return -1;
        return dueA.compareTo(dueB);
      }
      int rank(Task task) => task.priority == 0 ? 10 : task.priority;
      final byPriority = rank(a).compareTo(rank(b));
      return byPriority != 0 ? byPriority : order[a]!.compareTo(order[b]!);
    });
  final known = {for (final task in sorted) task.uid};
  final out = <(Task, int)>[];
  final placed = <Task>{};
  void place(Task task, int depth) {
    if (!placed.add(task)) return;
    out.add((task, depth));
    for (final child in sorted) {
      if (child.parentUid == task.uid) place(child, depth + 1);
    }
  }

  for (final task in sorted) {
    if (task.parentUid == null || !known.contains(task.parentUid)) place(task, 0);
  }
  // Tasks that name each other as parents are below none.
  for (final task in sorted) {
    place(task, 0);
  }
  return out;
}

/// The tasks below one, on every level, each once – also one that repeats and is shown twice.
List<Task> below(Task task, List<Task> all) {
  final found = <String, Task>{};
  void look(String uid) {
    for (final child in all) {
      if (child.parentUid == uid && child.wholeId != task.wholeId && !found.containsKey(child.wholeId)) {
        found[child.wholeId] = child;
        look(child.uid);
      }
    }
  }

  look(task.uid);
  return found.values.toList();
}

/// The tasks ticked off with one: what is open below it. One instance of a task that repeats is ticked off alone – what
/// is below belongs to the whole series –, and so are subtasks that repeat.
List<Task> openBelow(Task task, List<Task> all) =>
    task.recurring ? const [] : [...below(task, all).where((child) => !child.closed && !child.recurring)];

String urgencyName(AppLocalizations l, Urgency urgency) => switch (urgency) {
  Urgency.none => l.tasksText.priorityNone,
  Urgency.high => l.tasksText.priorityHigh,
  Urgency.medium => l.tasksText.priorityMedium,
  Urgency.low => l.tasksText.priorityLow,
};

/// A list's name as it is shown: the account's default one, as long as it bears the name the server gave it, in the
/// language of the app.
String ownName(AppLocalizations l, TaskList list) =>
    list.isDefault && list.sharedBy == null && list.name == 'Tasks' ? l.tasksText.tasks : list.name;

/// A list's name, and who shares it.
String listName(AppLocalizations l, TaskList list) =>
    list.sharedBy == null ? ownName(l, list) : '${list.name} (${l.tasksText.sharedBy(list.sharedBy!)})';

/// One's own lists first, the default one on top.
List<TaskList> orderedLists(List<TaskList> lists) => [...lists]
  ..sort((a, b) {
    int rank(TaskList list) => (list.sharedBy == null ? 0 : 2) + (list.isDefault ? 0 : 1);
    final byRank = rank(a).compareTo(rank(b));
    return byRank != 0 ? byRank : a.name.toLowerCase().compareTo(b.name.toLowerCase());
  });

/// A list's CSS colour, where it is one of six digits – as kernoid's apps write it.
Color? parseColor(String? css) {
  final hex = css?.trim();
  if (hex == null || !RegExp(r'^#[0-9a-fA-F]{6}$').hasMatch(hex)) return null;
  return Color(int.parse('ff${hex.substring(1)}', radix: 16));
}
