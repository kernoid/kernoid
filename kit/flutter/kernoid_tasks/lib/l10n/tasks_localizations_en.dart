// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'tasks_localizations.dart';

// ignore_for_file: type=lint

/// The translations for English (`en`).
class TasksLocalizationsEn extends TasksLocalizations {
  TasksLocalizationsEn([String locale = 'en']) : super(locale);

  @override
  String get tasks => 'Tasks';

  @override
  String get taskLists => 'Task lists';

  @override
  String get newTaskList => 'New task list';

  @override
  String get renameTaskList => 'Rename task list';

  @override
  String get deleteTaskList => 'Delete task list';

  @override
  String deleteTaskListConfirm(int count, String name) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Delete the task list $name and the $count tasks in it?',
      one: 'Delete the task list $name and the one task in it?',
      zero: 'Delete the task list $name?',
    );
    return '$_temp0';
  }

  @override
  String get listMenu => 'What to do with this list';

  @override
  String sharedBy(String name) {
    return 'shared by $name';
  }

  @override
  String get noTaskLists => 'No task lists';

  @override
  String get encryptedList => 'This list is end-to-end encrypted. Its tasks show once your key is unlocked.';

  @override
  String get readOnlyList => 'You may read this list, not change it. A reminder is your own.';

  @override
  String get addTask => 'Add a task';

  @override
  String get addSubtask => 'Add a subtask';

  @override
  String subtaskOf(String name) {
    return 'Subtask of “$name”';
  }

  @override
  String get withDetails => 'With date and details';

  @override
  String get nothingToDo => 'Nothing to do here.';

  @override
  String doneTasks(int count) {
    return 'Done ($count)';
  }

  @override
  String complete(String name) {
    return 'Complete $name';
  }

  @override
  String reopen(String name) {
    return 'Reopen $name';
  }

  @override
  String doneNote(int count, String name) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '“$name” and $count below it are done.',
      one: '“$name” and the one below it are done.',
      zero: '“$name” is done.',
    );
    return '$_temp0';
  }

  @override
  String get undo => 'Undo';

  @override
  String taskMenu(String name) {
    return 'What to do with $name';
  }

  @override
  String get moveTask => 'Move to another list';

  @override
  String moveTo(String name) {
    return 'Move “$name” to';
  }

  @override
  String get noTitle => '(no title)';

  @override
  String get privateTask => 'Private task';

  @override
  String get privateTaskBody =>
      'Whoever shares this list keeps this task private: you see when it is due, nothing else.';

  @override
  String get tomorrow => 'Tomorrow';

  @override
  String get yesterday => 'Yesterday';

  @override
  String get overdue => 'Overdue';

  @override
  String get repeats => 'Repeats';

  @override
  String get newTask => 'New task';

  @override
  String get editTask => 'Task';

  @override
  String get title => 'Title';

  @override
  String get notes => 'Notes';

  @override
  String get list => 'List';

  @override
  String get due => 'Due';

  @override
  String get noDate => 'No date';

  @override
  String get removeDate => 'Remove the date';

  @override
  String get addTime => 'Add a time';

  @override
  String get removeTime => 'Remove the time';

  @override
  String get priority => 'Priority';

  @override
  String get priorityNone => 'None';

  @override
  String get priorityHigh => 'High';

  @override
  String get priorityMedium => 'Medium';

  @override
  String get priorityLow => 'Low';

  @override
  String get reminder => 'Reminder';

  @override
  String get reminderNone => 'None';

  @override
  String get reminderAtDue => 'When it is due';

  @override
  String get reminder10Minutes => '10 minutes before';

  @override
  String get reminderHour => '1 hour before';

  @override
  String get reminderDay => '1 day before';

  @override
  String get reminderSameDay => 'On the day at 9:00';

  @override
  String get reminderDayBefore => 'The day before at 9:00';

  @override
  String get reminderOther => 'As set in another program';

  @override
  String get reminderSubscribes => 'Saving subscribes you to this list: only then its reminders come.';

  @override
  String reminderOf(String name) {
    return 'Reminder: $name';
  }

  @override
  String reminderOfDue(String name, String due) {
    return 'Reminder: $name – $due';
  }

  @override
  String get repeat => 'Repeat';

  @override
  String get repeatNone => 'Never';

  @override
  String get repeatDaily => 'Daily';

  @override
  String get repeatWeekly => 'Weekly';

  @override
  String get repeatMonthly => 'Monthly';

  @override
  String get repeatYearly => 'Yearly';

  @override
  String get seriesGoesAlong =>
      'What was changed, ticked off or removed one by one goes along to another date where it can. With another repetition it is lost.';

  @override
  String get thisTask => 'This task';

  @override
  String seriesLoses(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          'Save the series like this? $count tasks of it were changed, ticked off, removed or added on their own, and that is lost.',
      one: 'Save the series like this? One task of it was changed, ticked off, removed or added on its own, and that is lost.',
    );
    return '$_temp0';
  }

  @override
  String seriesUnticks(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count tasks ticked off are to do again.',
      one: 'One task ticked off is to do again.',
    );
    return '$_temp0';
  }

  @override
  String get wholeSeries => 'All tasks of the series';

  @override
  String get changeWhich => 'Change only this task or the whole series?';

  @override
  String get deleteWhich => 'Delete only this task or the whole series?';

  @override
  String deleteTaskConfirm(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Delete this task and the $count below it?',
      one: 'Delete this task and the one below it?',
      zero: 'Delete this task?',
    );
    return '$_temp0';
  }

  @override
  String get taskGone => 'This task is no longer there.';

  @override
  String get encryptedNotGiven => 'This list is end-to-end encrypted, and you were not given its key yet.';

  @override
  String get newEncryptedList => 'New encrypted list';

  @override
  String get newEncryptedListNote => 'Only you can read its tasks. No reminders, and calendar programs do not show it.';

  @override
  String get noEncryptedReminders =>
      'No reminders from an encrypted list: kernoid cannot read when something in it is due.';
}
