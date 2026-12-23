// SPDX-License-Identifier: MIT
import 'dart:async';

import 'package:flutter/widgets.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_shell/kernoid_shell.dart';
import 'package:kernoid_ui/ui.dart' show KToast;

import 'l10n/tasks_text.dart';
import 'model.dart';

/// Reminders of tasks (KPR 0004, 15) while the app is open: kernoid says which task, the app looks up its title and
/// shows it.
class TaskReminders extends KFeatureSession {
  TaskReminders(this._context, this._account) {
    _events = AccountEvents.of(_account).listen((event) {
      if (event.taskAlert case final alert?) unawaited(_remind(alert));
    });
  }

  final BuildContext _context;
  final Kernoid _account;
  late final StreamSubscription<AccountEvent> _events;

  Future<void> _remind(TaskAlert alert) async {
    final Task? task;
    try {
      task = await _account.task(accountId: alert.accountId, id: alert.id);
    } catch (_) {
      // A reminder that cannot be looked up is not shown; the task still is.
      return;
    }
    if (task == null || task.closed || !_context.mounted) return;
    final l = AppLocalizations.of(_context);
    final due = dueText(_context, l, task, DateTime.now());
    final title = titleOf(l, task);
    KToast.of(_context).show(
      due == null ? l.tasksText.reminderOf(title) : l.tasksText.reminderOfDue(title, due),
      duration: const Duration(seconds: 30),
    );
  }

  @override
  void dispose() => unawaited(_events.cancel());
}
