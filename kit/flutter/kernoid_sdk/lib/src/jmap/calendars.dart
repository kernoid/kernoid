// SPDX-License-Identifier: MIT
// Calendars and events: draft-ietf-jmap-calendars with JSCalendar 2.0, as KPR 0004, 8.2 takes them.
import 'jscalendar.dart';
import 'types.dart';

/// What the person may do with a calendar.
extension type CalendarRights(Json json) implements Json {
  /// See when something is on.
  bool get mayReadFreeBusy => json['mayReadFreeBusy'] == true;

  /// See the events.
  bool get mayReadItems => json['mayReadItems'] == true;

  /// Add, change and remove events.
  bool get mayWriteAll => json['mayWriteAll'] == true;

  /// The same for events of one's own.
  bool get mayWriteOwn => json['mayWriteOwn'] == true;

  /// Share the calendar.
  bool get mayAdmin => json['mayAdmin'] == true;

  /// Destroy the calendar.
  bool get mayDelete => json['mayDelete'] == true;
}

/// A calendar.
extension type Calendar(Json json) implements JmapObject {
  /// The data type.
  static const type = DataType<Calendar>('Calendar', calendarsCapability);

  /// A new calendar.
  Calendar.draft({required String name, String? description, String? color, String? timeZone, Json more = const {}})
    : this(given({'name': name, 'description': description, 'color': color, 'timeZone': timeZone}, more));

  /// The name.
  String get name => json['name'] as String? ?? '';

  /// More about it.
  String? get description => json['description'] as String?;

  /// A CSS colour.
  String? get color => json['color'] as String?;

  /// Its place among the calendars.
  int get sortOrder => (json['sortOrder'] as num? ?? 0).toInt();

  /// Where a new event goes when nothing else says so.
  bool get isDefault => json['isDefault'] == true;

  /// Whether to show its events.
  bool get isVisible => json['isVisible'] != false;

  /// The zone of events without one.
  String? get timeZone => json['timeZone'] as String?;

  /// What the person may do with it.
  CalendarRights get myRights => CalendarRights(json['myRights'] as Json? ?? const {});
}

/// An event.
extension type CalendarEvent(Json json) implements CalendarObject {
  /// The data type.
  static const type = DataType<CalendarEvent>('CalendarEvent', calendarsCapability, queried: true);

  /// A new event in the calendar [calendarId]. [start] is local, `localDateTime(when)`, in [timeZone]; [duration] is
  /// written `PT1H30M`. To invite the [participants], pass `sendSchedulingMessages: true` to `/set` – if the account
  /// has mail to invite with, [JmapSession.canInvite].
  CalendarEvent.draft({
    required Id calendarId,
    required String start,
    String? title,
    String? duration,
    String? timeZone,
    bool? showWithoutTime,
    String? description,
    Set<String>? keywords,
    String? freeBusyStatus,
    RecurrenceRule? recurrenceRule,
    Map<Id, CalendarAlert>? alerts,
    Map<Id, CalendarParticipant>? participants,
    Json more = const {},
  }) : this(
         given({
           'calendarIds': {calendarId: true},
           'start': start,
           'title': title,
           'duration': duration,
           'timeZone': timeZone,
           'showWithoutTime': showWithoutTime,
           'description': description,
           'keywords': asSet(keywords),
           'freeBusyStatus': freeBusyStatus,
           'recurrenceRule': recurrenceRule,
           'alerts': alerts,
           'participants': participants,
         }, more),
       );

  /// The calendar it is in – on kernoid one.
  Set<Id> get calendarIds => setOf(json['calendarIds']);

  /// Of an instance (`expandRecurrences`): the event it belongs to. Instances are read-only.
  Id? get baseEventId => json['baseEventId'] as Id?;

  /// `PT1H30M`.
  String get duration => json['duration'] as String? ?? 'PT0S';

  /// `confirmed`, `cancelled`, `tentative`.
  String get status => json['status'] as String? ?? 'confirmed';

  /// `free` or `busy`.
  String get freeBusyStatus => json['freeBusyStatus'] as String? ?? 'busy';

  /// The start as a moment, set by the server.
  DateTime? get utcStart => DateTime.tryParse(json['utcStart'] as String? ?? '');

  /// The end as a moment, set by the server.
  DateTime? get utcEnd => DateTime.tryParse(json['utcEnd'] as String? ?? '');
}

/// Which events a `CalendarEvent/query` finds.
extension type CalendarEventFilter._(Filter json) implements Filter {
  /// Events that meet all of these: ending after [after], starting before [before].
  CalendarEventFilter({
    Id? inCalendar,
    DateTime? after,
    DateTime? before,
    String? text,
    String? title,
    String? uid,
    Json more = const {},
  }) : this._(
         Filter(
           given({
             'inCalendar': inCalendar,
             // kernoid reads both dates in UTC for now.
             'after': after == null ? null : utcDate(after),
             'before': before == null ? null : utcDate(before),
             'text': text,
             'title': title,
             'uid': uid,
           }, more),
         ),
       );
}

/// An address the account takes part in events with.
extension type ParticipantIdentity(Json json) implements JmapObject {
  /// The data type.
  static const type = DataType<ParticipantIdentity>('ParticipantIdentity', calendarsCapability);

  /// The name.
  String get name => json['name'] as String? ?? '';

  /// `mailto:…`
  String get calendarAddress => json['calendarAddress']! as String;

  /// Whether it is the one to use.
  bool get isDefault => json['isDefault'] == true;
}
