// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'tasks_localizations.dart';

// ignore_for_file: type=lint

/// The translations for German (`de`).
class TasksLocalizationsDe extends TasksLocalizations {
  TasksLocalizationsDe([String locale = 'de']) : super(locale);

  @override
  String get tasks => 'Aufgaben';

  @override
  String get taskLists => 'Aufgabenlisten';

  @override
  String get newTaskList => 'Neue Aufgabenliste';

  @override
  String get renameTaskList => 'Aufgabenliste umbenennen';

  @override
  String get deleteTaskList => 'Aufgabenliste löschen';

  @override
  String deleteTaskListConfirm(int count, String name) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Aufgabenliste $name und die $count Aufgaben darin löschen?',
      one: 'Aufgabenliste $name und die eine Aufgabe darin löschen?',
      zero: 'Aufgabenliste $name löschen?',
    );
    return '$_temp0';
  }

  @override
  String get listMenu => 'Was mit dieser Liste geschehen soll';

  @override
  String sharedBy(String name) {
    return 'geteilt von $name';
  }

  @override
  String get noTaskLists => 'Keine Aufgabenlisten';

  @override
  String get encryptedList =>
      'Diese Liste ist Ende-zu-Ende-verschlüsselt. Ihre Aufgaben erscheinen, sobald dein Schlüssel entsperrt ist.';

  @override
  String get readOnlyList => 'Du darfst diese Liste lesen, nicht ändern. Eine Erinnerung gilt nur für dich.';

  @override
  String get addTask => 'Aufgabe hinzufügen';

  @override
  String get addSubtask => 'Unteraufgabe hinzufügen';

  @override
  String subtaskOf(String name) {
    return 'Unteraufgabe von „$name“';
  }

  @override
  String get withDetails => 'Mit Datum und Einzelheiten';

  @override
  String get nothingToDo => 'Hier ist nichts zu tun.';

  @override
  String doneTasks(int count) {
    return 'Erledigt ($count)';
  }

  @override
  String complete(String name) {
    return '$name erledigen';
  }

  @override
  String reopen(String name) {
    return '$name wieder öffnen';
  }

  @override
  String doneNote(int count, String name) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '„$name“ und $count Unteraufgaben sind erledigt.',
      one: '„$name“ und die Unteraufgabe sind erledigt.',
      zero: '„$name“ ist erledigt.',
    );
    return '$_temp0';
  }

  @override
  String get undo => 'Rückgängig';

  @override
  String taskMenu(String name) {
    return 'Was mit $name geschehen soll';
  }

  @override
  String get moveTask => 'In eine andere Liste verschieben';

  @override
  String moveTo(String name) {
    return '„$name“ verschieben nach';
  }

  @override
  String get noTitle => '(kein Titel)';

  @override
  String get privateTask => 'Private Aufgabe';

  @override
  String get privateTaskBody =>
      'Diese Aufgabe ist in der geteilten Liste privat: Du siehst, wann sie fällig ist, sonst nichts.';

  @override
  String get tomorrow => 'Morgen';

  @override
  String get yesterday => 'Gestern';

  @override
  String get overdue => 'Überfällig';

  @override
  String get repeats => 'Wiederholt sich';

  @override
  String get newTask => 'Neue Aufgabe';

  @override
  String get editTask => 'Aufgabe';

  @override
  String get title => 'Titel';

  @override
  String get notes => 'Notizen';

  @override
  String get list => 'Liste';

  @override
  String get due => 'Fällig';

  @override
  String get noDate => 'Kein Datum';

  @override
  String get removeDate => 'Datum entfernen';

  @override
  String get addTime => 'Uhrzeit hinzufügen';

  @override
  String get removeTime => 'Uhrzeit entfernen';

  @override
  String get priority => 'Priorität';

  @override
  String get priorityNone => 'Keine';

  @override
  String get priorityHigh => 'Hoch';

  @override
  String get priorityMedium => 'Mittel';

  @override
  String get priorityLow => 'Niedrig';

  @override
  String get reminder => 'Erinnerung';

  @override
  String get reminderNone => 'Keine';

  @override
  String get reminderAtDue => 'Wenn sie fällig ist';

  @override
  String get reminder10Minutes => '10 Minuten vorher';

  @override
  String get reminderHour => '1 Stunde vorher';

  @override
  String get reminderDay => '1 Tag vorher';

  @override
  String get reminderSameDay => 'Am selben Tag um 9:00';

  @override
  String get reminderDayBefore => 'Am Vortag um 9:00';

  @override
  String get reminderOther => 'Wie in einem anderen Programm eingestellt';

  @override
  String get reminderSubscribes => 'Mit dem Speichern abonnierst du diese Liste: Nur dann kommen ihre Erinnerungen.';

  @override
  String reminderOf(String name) {
    return 'Erinnerung: $name';
  }

  @override
  String reminderOfDue(String name, String due) {
    return 'Erinnerung: $name – $due';
  }

  @override
  String get repeat => 'Wiederholung';

  @override
  String get repeatNone => 'Nie';

  @override
  String get repeatDaily => 'Täglich';

  @override
  String get repeatWeekly => 'Wöchentlich';

  @override
  String get repeatMonthly => 'Monatlich';

  @override
  String get repeatYearly => 'Jährlich';

  @override
  String get seriesGoesAlong =>
      'Was einzeln geändert, abgehakt oder entfernt wurde, geht an ein anderes Datum mit, wo es kann. Bei einer anderen Wiederholung geht es verloren.';

  @override
  String get thisTask => 'Diese Aufgabe';

  @override
  String seriesLoses(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          'Serie so speichern? $count Aufgaben wurden einzeln geändert, abgehakt, entfernt oder hinzugefügt, und das geht verloren.',
      one: 'Serie so speichern? Eine Aufgabe wurde einzeln geändert, abgehakt, entfernt oder hinzugefügt, und das geht verloren.',
    );
    return '$_temp0';
  }

  @override
  String seriesUnticks(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count abgehakte Aufgaben sind wieder zu erledigen.',
      one: 'Eine abgehakte Aufgabe ist wieder zu erledigen.',
    );
    return '$_temp0';
  }

  @override
  String get wholeSeries => 'Alle Aufgaben der Serie';

  @override
  String get changeWhich => 'Nur diese Aufgabe oder die ganze Serie ändern?';

  @override
  String get deleteWhich => 'Nur diese Aufgabe oder die ganze Serie löschen?';

  @override
  String deleteTaskConfirm(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Diese Aufgabe und $count Unteraufgaben löschen?',
      one: 'Diese Aufgabe und eine Unteraufgabe löschen?',
      zero: 'Diese Aufgabe löschen?',
    );
    return '$_temp0';
  }

  @override
  String get taskGone => 'Diese Aufgabe gibt es nicht mehr.';

  @override
  String get encryptedNotGiven =>
      'Diese Liste ist Ende-zu-Ende-verschlüsselt, und du hast ihren Schlüssel noch nicht bekommen.';

  @override
  String get newEncryptedList => 'Neue verschlüsselte Liste';

  @override
  String get newEncryptedListNote =>
      'Nur du kannst ihre Aufgaben lesen. Keine Erinnerungen, und Kalenderprogramme zeigen sie nicht.';

  @override
  String get noEncryptedReminders =>
      'Keine Erinnerungen aus einer verschlüsselten Liste: kernoid kann nicht lesen, wann darin etwas fällig ist.';
}
