// SPDX-License-Identifier: MIT
// The strings of kernoid_tasks alone, reached from the shared ones: `l.tasksText.…` (KPR 0008, 18).

import 'dart:ui';

import 'package:kernoid_l10n/l10n/app_localizations.dart';

import 'tasks_localizations.dart';

export 'tasks_localizations.dart';

extension TasksText on AppLocalizations {
  /// This package's strings in the language of the shared ones.
  TasksLocalizations get tasksText => lookupTasksLocalizations(Locale(localeName));
}
