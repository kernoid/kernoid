// SPDX-License-Identifier: MIT
/// Tasks in an app on kernoid (KPR 0004, 10 to 21; KPR 0008, 18): task lists, tasks and their reminders.
library;

import 'package:flutter/widgets.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_shell/kernoid_shell.dart';
import 'package:kernoid_ui/ui.dart' show KIcons;

import 'l10n/tasks_text.dart';
import 'reminders.dart';
import 'tasks.dart';

/// Tasks, where the server offers them.
class TasksFeature extends KFeature {
  const TasksFeature();

  @override
  String get id => 'tasks';

  @override
  IconData get icon => KIcons.listTodo;

  @override
  String label(AppLocalizations l) => l.tasksText.tasks;

  @override
  bool offeredBy(Kernoid account) => account.offers(capability: KCapability.tasks);

  @override
  Widget page(Kernoid account) => TasksPage(account: account);

  /// The task a reminder is about.
  @override
  Widget? pageFor(Kernoid account, Notice notice) => notice.program == 'kernoid' && notice.subject.startsWith('task:')
      ? TasksPage(account: account, show: notice.subject.substring('task:'.length))
      : null;

  /// Reminders show while the app is open, whatever page is.
  @override
  KFeatureSession start(BuildContext context, Kernoid account) => TaskReminders(context, account);
}
