import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:intl/intl.dart' as intl;

import 'tasks_localizations_de.dart';
import 'tasks_localizations_en.dart';

// ignore_for_file: type=lint

/// Callers can lookup localized strings with an instance of TasksLocalizations
/// returned by `TasksLocalizations.of(context)`.
///
/// Applications need to include `TasksLocalizations.delegate()` in their app's
/// `localizationDelegates` list, and the locales they support in the app's
/// `supportedLocales` list. For example:
///
/// ```dart
/// import 'l10n/tasks_localizations.dart';
///
/// return MaterialApp(
///   localizationsDelegates: TasksLocalizations.localizationsDelegates,
///   supportedLocales: TasksLocalizations.supportedLocales,
///   home: MyApplicationHome(),
/// );
/// ```
///
/// ## Update pubspec.yaml
///
/// Please make sure to update your pubspec.yaml to include the following
/// packages:
///
/// ```yaml
/// dependencies:
///   # Internationalization support.
///   flutter_localizations:
///     sdk: flutter
///   intl: any # Use the pinned version from flutter_localizations
///
///   # Rest of dependencies
/// ```
///
/// ## iOS Applications
///
/// iOS applications define key application metadata, including supported
/// locales, in an Info.plist file that is built into the application bundle.
/// To configure the locales supported by your app, you’ll need to edit this
/// file.
///
/// First, open your project’s ios/Runner.xcworkspace Xcode workspace file.
/// Then, in the Project Navigator, open the Info.plist file under the Runner
/// project’s Runner folder.
///
/// Next, select the Information Property List item, select Add Item from the
/// Editor menu, then select Localizations from the pop-up menu.
///
/// Select and expand the newly-created Localizations item then, for each
/// locale your application supports, add a new item and select the locale
/// you wish to add from the pop-up menu in the Value field. This list should
/// be consistent with the languages listed in the TasksLocalizations.supportedLocales
/// property.
abstract class TasksLocalizations {
  TasksLocalizations(String locale) : localeName = intl.Intl.canonicalizedLocale(locale.toString());

  final String localeName;

  static TasksLocalizations of(BuildContext context) {
    return Localizations.of<TasksLocalizations>(context, TasksLocalizations)!;
  }

  static const LocalizationsDelegate<TasksLocalizations> delegate = _TasksLocalizationsDelegate();

  /// A list of this localizations delegate along with the default localizations
  /// delegates.
  ///
  /// Returns a list of localizations delegates containing this delegate along with
  /// GlobalMaterialLocalizations.delegate, GlobalCupertinoLocalizations.delegate,
  /// and GlobalWidgetsLocalizations.delegate.
  ///
  /// Additional delegates can be added by appending to this list in
  /// MaterialApp. This list does not have to be used at all if a custom list
  /// of delegates is preferred or required.
  static const List<LocalizationsDelegate<dynamic>> localizationsDelegates = <LocalizationsDelegate<dynamic>>[
    delegate,
    GlobalMaterialLocalizations.delegate,
    GlobalCupertinoLocalizations.delegate,
    GlobalWidgetsLocalizations.delegate,
  ];

  /// A list of this localizations delegate's supported locales.
  static const List<Locale> supportedLocales = <Locale>[Locale('de'), Locale('en')];

  /// No description provided for @tasks.
  ///
  /// In en, this message translates to:
  /// **'Tasks'**
  String get tasks;

  /// No description provided for @taskLists.
  ///
  /// In en, this message translates to:
  /// **'Task lists'**
  String get taskLists;

  /// No description provided for @newTaskList.
  ///
  /// In en, this message translates to:
  /// **'New task list'**
  String get newTaskList;

  /// No description provided for @renameTaskList.
  ///
  /// In en, this message translates to:
  /// **'Rename task list'**
  String get renameTaskList;

  /// No description provided for @deleteTaskList.
  ///
  /// In en, this message translates to:
  /// **'Delete task list'**
  String get deleteTaskList;

  /// No description provided for @deleteTaskListConfirm.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =0{Delete the task list {name}?} =1{Delete the task list {name} and the one task in it?} other{Delete the task list {name} and the {count} tasks in it?}}'**
  String deleteTaskListConfirm(int count, String name);

  /// No description provided for @listMenu.
  ///
  /// In en, this message translates to:
  /// **'What to do with this list'**
  String get listMenu;

  /// No description provided for @sharedBy.
  ///
  /// In en, this message translates to:
  /// **'shared by {name}'**
  String sharedBy(String name);

  /// No description provided for @noTaskLists.
  ///
  /// In en, this message translates to:
  /// **'No task lists'**
  String get noTaskLists;

  /// No description provided for @encryptedList.
  ///
  /// In en, this message translates to:
  /// **'This list is end-to-end encrypted. Its tasks show once your key is unlocked.'**
  String get encryptedList;

  /// No description provided for @readOnlyList.
  ///
  /// In en, this message translates to:
  /// **'You may read this list, not change it. A reminder is your own.'**
  String get readOnlyList;

  /// No description provided for @addTask.
  ///
  /// In en, this message translates to:
  /// **'Add a task'**
  String get addTask;

  /// No description provided for @addSubtask.
  ///
  /// In en, this message translates to:
  /// **'Add a subtask'**
  String get addSubtask;

  /// No description provided for @subtaskOf.
  ///
  /// In en, this message translates to:
  /// **'Subtask of “{name}”'**
  String subtaskOf(String name);

  /// No description provided for @withDetails.
  ///
  /// In en, this message translates to:
  /// **'With date and details'**
  String get withDetails;

  /// No description provided for @nothingToDo.
  ///
  /// In en, this message translates to:
  /// **'Nothing to do here.'**
  String get nothingToDo;

  /// No description provided for @doneTasks.
  ///
  /// In en, this message translates to:
  /// **'Done ({count})'**
  String doneTasks(int count);

  /// No description provided for @complete.
  ///
  /// In en, this message translates to:
  /// **'Complete {name}'**
  String complete(String name);

  /// No description provided for @reopen.
  ///
  /// In en, this message translates to:
  /// **'Reopen {name}'**
  String reopen(String name);

  /// No description provided for @doneNote.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =0{“{name}” is done.} =1{“{name}” and the one below it are done.} other{“{name}” and {count} below it are done.}}'**
  String doneNote(int count, String name);

  /// No description provided for @undo.
  ///
  /// In en, this message translates to:
  /// **'Undo'**
  String get undo;

  /// No description provided for @taskMenu.
  ///
  /// In en, this message translates to:
  /// **'What to do with {name}'**
  String taskMenu(String name);

  /// No description provided for @moveTask.
  ///
  /// In en, this message translates to:
  /// **'Move to another list'**
  String get moveTask;

  /// No description provided for @moveTo.
  ///
  /// In en, this message translates to:
  /// **'Move “{name}” to'**
  String moveTo(String name);

  /// No description provided for @noTitle.
  ///
  /// In en, this message translates to:
  /// **'(no title)'**
  String get noTitle;

  /// No description provided for @privateTask.
  ///
  /// In en, this message translates to:
  /// **'Private task'**
  String get privateTask;

  /// No description provided for @privateTaskBody.
  ///
  /// In en, this message translates to:
  /// **'Whoever shares this list keeps this task private: you see when it is due, nothing else.'**
  String get privateTaskBody;

  /// No description provided for @tomorrow.
  ///
  /// In en, this message translates to:
  /// **'Tomorrow'**
  String get tomorrow;

  /// No description provided for @yesterday.
  ///
  /// In en, this message translates to:
  /// **'Yesterday'**
  String get yesterday;

  /// No description provided for @overdue.
  ///
  /// In en, this message translates to:
  /// **'Overdue'**
  String get overdue;

  /// No description provided for @repeats.
  ///
  /// In en, this message translates to:
  /// **'Repeats'**
  String get repeats;

  /// No description provided for @newTask.
  ///
  /// In en, this message translates to:
  /// **'New task'**
  String get newTask;

  /// No description provided for @editTask.
  ///
  /// In en, this message translates to:
  /// **'Task'**
  String get editTask;

  /// No description provided for @title.
  ///
  /// In en, this message translates to:
  /// **'Title'**
  String get title;

  /// No description provided for @notes.
  ///
  /// In en, this message translates to:
  /// **'Notes'**
  String get notes;

  /// No description provided for @list.
  ///
  /// In en, this message translates to:
  /// **'List'**
  String get list;

  /// No description provided for @due.
  ///
  /// In en, this message translates to:
  /// **'Due'**
  String get due;

  /// No description provided for @noDate.
  ///
  /// In en, this message translates to:
  /// **'No date'**
  String get noDate;

  /// No description provided for @removeDate.
  ///
  /// In en, this message translates to:
  /// **'Remove the date'**
  String get removeDate;

  /// No description provided for @addTime.
  ///
  /// In en, this message translates to:
  /// **'Add a time'**
  String get addTime;

  /// No description provided for @removeTime.
  ///
  /// In en, this message translates to:
  /// **'Remove the time'**
  String get removeTime;

  /// No description provided for @priority.
  ///
  /// In en, this message translates to:
  /// **'Priority'**
  String get priority;

  /// No description provided for @priorityNone.
  ///
  /// In en, this message translates to:
  /// **'None'**
  String get priorityNone;

  /// No description provided for @priorityHigh.
  ///
  /// In en, this message translates to:
  /// **'High'**
  String get priorityHigh;

  /// No description provided for @priorityMedium.
  ///
  /// In en, this message translates to:
  /// **'Medium'**
  String get priorityMedium;

  /// No description provided for @priorityLow.
  ///
  /// In en, this message translates to:
  /// **'Low'**
  String get priorityLow;

  /// No description provided for @reminder.
  ///
  /// In en, this message translates to:
  /// **'Reminder'**
  String get reminder;

  /// No description provided for @reminderNone.
  ///
  /// In en, this message translates to:
  /// **'None'**
  String get reminderNone;

  /// No description provided for @reminderAtDue.
  ///
  /// In en, this message translates to:
  /// **'When it is due'**
  String get reminderAtDue;

  /// No description provided for @reminder10Minutes.
  ///
  /// In en, this message translates to:
  /// **'10 minutes before'**
  String get reminder10Minutes;

  /// No description provided for @reminderHour.
  ///
  /// In en, this message translates to:
  /// **'1 hour before'**
  String get reminderHour;

  /// No description provided for @reminderDay.
  ///
  /// In en, this message translates to:
  /// **'1 day before'**
  String get reminderDay;

  /// No description provided for @reminderSameDay.
  ///
  /// In en, this message translates to:
  /// **'On the day at 9:00'**
  String get reminderSameDay;

  /// No description provided for @reminderDayBefore.
  ///
  /// In en, this message translates to:
  /// **'The day before at 9:00'**
  String get reminderDayBefore;

  /// No description provided for @reminderOther.
  ///
  /// In en, this message translates to:
  /// **'As set in another program'**
  String get reminderOther;

  /// No description provided for @reminderSubscribes.
  ///
  /// In en, this message translates to:
  /// **'Saving subscribes you to this list: only then its reminders come.'**
  String get reminderSubscribes;

  /// No description provided for @reminderOf.
  ///
  /// In en, this message translates to:
  /// **'Reminder: {name}'**
  String reminderOf(String name);

  /// No description provided for @reminderOfDue.
  ///
  /// In en, this message translates to:
  /// **'Reminder: {name} – {due}'**
  String reminderOfDue(String name, String due);

  /// No description provided for @repeat.
  ///
  /// In en, this message translates to:
  /// **'Repeat'**
  String get repeat;

  /// No description provided for @repeatNone.
  ///
  /// In en, this message translates to:
  /// **'Never'**
  String get repeatNone;

  /// No description provided for @repeatDaily.
  ///
  /// In en, this message translates to:
  /// **'Daily'**
  String get repeatDaily;

  /// No description provided for @repeatWeekly.
  ///
  /// In en, this message translates to:
  /// **'Weekly'**
  String get repeatWeekly;

  /// No description provided for @repeatMonthly.
  ///
  /// In en, this message translates to:
  /// **'Monthly'**
  String get repeatMonthly;

  /// No description provided for @repeatYearly.
  ///
  /// In en, this message translates to:
  /// **'Yearly'**
  String get repeatYearly;

  /// No description provided for @seriesGoesAlong.
  ///
  /// In en, this message translates to:
  /// **'What was changed, ticked off or removed one by one goes along to another date where it can. With another repetition it is lost.'**
  String get seriesGoesAlong;

  /// No description provided for @thisTask.
  ///
  /// In en, this message translates to:
  /// **'This task'**
  String get thisTask;

  /// No description provided for @seriesLoses.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{Save the series like this? One task of it was changed, ticked off, removed or added on its own, and that is lost.} other{Save the series like this? {count} tasks of it were changed, ticked off, removed or added on their own, and that is lost.}}'**
  String seriesLoses(int count);

  /// No description provided for @seriesUnticks.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{One task ticked off is to do again.} other{{count} tasks ticked off are to do again.}}'**
  String seriesUnticks(int count);

  /// No description provided for @wholeSeries.
  ///
  /// In en, this message translates to:
  /// **'All tasks of the series'**
  String get wholeSeries;

  /// No description provided for @changeWhich.
  ///
  /// In en, this message translates to:
  /// **'Change only this task or the whole series?'**
  String get changeWhich;

  /// No description provided for @deleteWhich.
  ///
  /// In en, this message translates to:
  /// **'Delete only this task or the whole series?'**
  String get deleteWhich;

  /// No description provided for @deleteTaskConfirm.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =0{Delete this task?} =1{Delete this task and the one below it?} other{Delete this task and the {count} below it?}}'**
  String deleteTaskConfirm(int count);

  /// No description provided for @taskGone.
  ///
  /// In en, this message translates to:
  /// **'This task is no longer there.'**
  String get taskGone;

  /// No description provided for @encryptedNotGiven.
  ///
  /// In en, this message translates to:
  /// **'This list is end-to-end encrypted, and you were not given its key yet.'**
  String get encryptedNotGiven;

  /// No description provided for @newEncryptedList.
  ///
  /// In en, this message translates to:
  /// **'New encrypted list'**
  String get newEncryptedList;

  /// No description provided for @newEncryptedListNote.
  ///
  /// In en, this message translates to:
  /// **'Only you can read its tasks. No reminders, and calendar programs do not show it.'**
  String get newEncryptedListNote;

  /// No description provided for @noEncryptedReminders.
  ///
  /// In en, this message translates to:
  /// **'No reminders from an encrypted list: kernoid cannot read when something in it is due.'**
  String get noEncryptedReminders;
}

class _TasksLocalizationsDelegate extends LocalizationsDelegate<TasksLocalizations> {
  const _TasksLocalizationsDelegate();

  @override
  Future<TasksLocalizations> load(Locale locale) {
    return SynchronousFuture<TasksLocalizations>(lookupTasksLocalizations(locale));
  }

  @override
  bool isSupported(Locale locale) => <String>['de', 'en'].contains(locale.languageCode);

  @override
  bool shouldReload(_TasksLocalizationsDelegate old) => false;
}

TasksLocalizations lookupTasksLocalizations(Locale locale) {
  // Lookup logic when only language code is specified.
  switch (locale.languageCode) {
    case 'de':
      return TasksLocalizationsDe();
    case 'en':
      return TasksLocalizationsEn();
  }

  throw FlutterError(
    'TasksLocalizations.delegate failed to load unsupported locale "$locale". This is likely '
    'an issue with the localizations generation tool. Please file an issue '
    'on GitHub with a reproducible sample app and the gen-l10n configuration '
    'that was used.',
  );
}
