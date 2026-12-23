// SPDX-License-Identifier: MIT
// JSCalendar 2.0 as kernoid speaks it (KPR 0004, 8.2 and 10): what events and tasks have in common.
import 'types.dart';

/// How far a task or a participant is.
extension type const Progress(String value) implements String {
  /// Not begun.
  static const needsAction = Progress('needs-action');

  /// Begun.
  static const inProcess = Progress('in-process');

  /// Done.
  static const completed = Progress('completed');

  /// It did not work out.
  static const failed = Progress('failed');

  /// No longer to do.
  static const cancelled = Progress('cancelled');
}

/// How something repeats.
extension type RecurrenceRule._(Json json) implements Json {
  /// Every [interval] of [frequency]: `yearly`, `monthly`, `weekly`, `daily`, `hourly` … – [count] times, or [until] a
  /// local date and time. [byDay] takes `mo` to `su`; what else a rule can say goes into [more].
  RecurrenceRule(
    String frequency, {
    int? interval,
    int? count,
    String? until,
    List<String>? byDay,
    Json more = const {},
  }) : this._(
         given({
           'frequency': frequency,
           'interval': interval,
           'count': count,
           'until': until,
           'byDay': byDay == null
               ? null
               : [
                   for (final day in byDay) {'day': day},
                 ],
         }, more),
       );

  /// `yearly`, `monthly`, `weekly`, `daily`, `hourly`, `minutely`, `secondly`.
  String get frequency => json['frequency']! as String;

  /// Every how many of them.
  int get interval => (json['interval'] as num? ?? 1).toInt();

  /// How often in all.
  int? get count => (json['count'] as num?)?.toInt();

  /// The last possible date and time, local.
  String? get until => json['until'] as String?;
}

/// A person, a group or a room that takes part.
extension type CalendarParticipant._(Json json) implements Json {
  /// Someone with the address [email]. [roles]: `owner`, `required`, `optional`, `chair`, `informational`.
  CalendarParticipant({
    required String email,
    String? name,
    Set<String>? roles,
    bool? expectReply,
    Json more = const {},
  }) : this._(
         given({
           '@type': 'Participant',
           'calendarAddress': 'mailto:$email',
           'name': name,
           'roles': asSet(roles),
           'expectReply': expectReply,
         }, more),
       );

  /// The name.
  String? get name => json['name'] as String?;

  /// `mailto:…`
  String? get calendarAddress => json['calendarAddress'] as String?;

  /// `owner`, `required`, `optional`, `chair`, `informational`.
  Set<String> get roles => setOf(json['roles']);

  /// `needs-action`, `accepted`, `declined`, `tentative`, `delegated`.
  String get participationStatus => json['participationStatus'] as String? ?? 'needs-action';

  /// Of a task: how far this participant is.
  Progress? get progress => switch (json['progress']) {
    final String value => Progress(value),
    _ => null,
  };
}

/// A reminder.
extension type CalendarAlert._(Json json) implements Json {
  /// Before – or, with a positive duration, after – the start: `-PT15M`. [relativeTo] `end` is a task's due date.
  CalendarAlert.offset(String offset, {String? relativeTo})
    : this._({
        '@type': 'Alert',
        'trigger': given({'@type': 'OffsetTrigger', 'offset': offset, 'relativeTo': relativeTo}),
      });

  /// At this moment.
  CalendarAlert.at(DateTime when)
    : this._({
        '@type': 'Alert',
        'trigger': {'@type': 'AbsoluteTrigger', 'when': utcDate(when)},
      });

  /// When it goes off, as JSCalendar says it.
  Json get trigger => json['trigger']! as Json;

  /// When the person saw it.
  String? get acknowledged => json['acknowledged'] as String?;
}

/// A link: to somewhere else, or to what is attached.
extension type CalendarLink._(Json json) implements Json {
  /// To [href].
  CalendarLink(String href, {String? title}) : this._(given({'@type': 'Link', 'href': href, 'title': title}));

  /// A file attached: [blobId] and [contentType] are the upload's, [title] is its name.
  CalendarLink.attachment({required Id blobId, required String title, String? contentType})
    : this._(
        given({'@type': 'Link', 'rel': 'enclosure', 'blobId': blobId, 'title': title, 'contentType': contentType}),
      );

  /// Where it leads; none for what is attached.
  String? get href => json['href'] as String?;

  /// What is attached, to download.
  Id? get blobId => json['blobId'] as Id?;

  /// Its name.
  String? get title => json['title'] as String?;

  /// Its media type.
  String? get contentType => json['contentType'] as String?;

  /// How many bytes it has.
  int? get size => (json['size'] as num?)?.toInt();
}

/// What tasks and events have in common. Dates and times are local (`2026-12-22T09:00:00`), in [timeZone].
extension type CalendarObject(Json json) implements JmapObject {
  /// The same everywhere the object is copied to.
  String? get uid => json['uid'] as String?;

  /// The title.
  String get title => json['title'] as String? ?? '';

  /// More about it, as text.
  String get description => json['description'] as String? ?? '';

  /// When it was made (UTC).
  String? get created => json['created'] as String?;

  /// When it was last changed (UTC).
  String? get updated => json['updated'] as String?;

  /// The local start.
  String? get start => json['start'] as String?;

  /// An IANA zone, `Europe/Berlin`. Without one, the times are wherever the person is.
  String? get timeZone => json['timeZone'] as String?;

  /// Shown as whole days.
  bool get showWithoutTime => json['showWithoutTime'] == true;

  /// 1 is the highest, 9 the lowest, 0 none.
  int get priority => (json['priority'] as num? ?? 0).toInt();

  /// Free words to find it by.
  Set<String> get keywords => setOf(json['keywords']);

  /// A CSS colour.
  String? get color => json['color'] as String?;

  /// `public`, `private` or `secret`.
  String get privacy => json['privacy'] as String? ?? 'public';

  /// How it repeats, if it does.
  RecurrenceRule? get recurrenceRule => json['recurrenceRule'] as RecurrenceRule?;

  /// By the instance's local start: what differs in it, or `{'excluded': true}`.
  Map<String, Json> get recurrenceOverrides => mapOf(json['recurrenceOverrides']);

  /// Of an instance: its local start as the rule has it.
  String? get recurrenceId => json['recurrenceId'] as String?;

  /// Who takes part.
  Map<Id, CalendarParticipant> get participants => mapOf(json['participants']);

  /// Its reminders.
  Map<Id, CalendarAlert> get alerts => mapOf(json['alerts']);

  /// Links and what is attached: `{'links/$id': null}` in an update takes one away.
  Map<Id, CalendarLink> get links => mapOf(json['links']);

  /// By the other object's [uid]: how the two belong together, `{'relation': {'parent': true}}`.
  Map<String, Json> get relatedTo => mapOf(json['relatedTo']);
}
