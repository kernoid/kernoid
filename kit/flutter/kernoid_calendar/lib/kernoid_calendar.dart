// SPDX-License-Identifier: MIT
/// Calendars in an app on kernoid (KPR 0008, 18): months, weeks and days, events and their invitations.
library;

import 'package:flutter/widgets.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_shell/kernoid_shell.dart';
import 'package:kernoid_ui/ui.dart' show KIcons;

import 'calendar.dart';
import 'l10n/calendar_text.dart';

/// Calendars, where the server offers them.
class CalendarFeature extends KFeature {
  const CalendarFeature();

  @override
  String get id => 'calendar';

  @override
  IconData get icon => KIcons.calendar;

  @override
  String label(AppLocalizations l) => l.calendarText.calendar;

  @override
  bool offeredBy(Kernoid account) => account.offers(capability: KCapability.calendars);

  @override
  Widget page(Kernoid account) => CalendarPage(account: account);
}
