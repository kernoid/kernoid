// SPDX-License-Identifier: MIT
// Tasks and task lists: draft-ietf-jmap-tasks-07 as KPR 0004, 10 to 21 takes it.
import 'jscalendar.dart';
import 'types.dart';

/// What the person may do with a task list.
extension type const TaskListRights(Json json) implements Json {
  /// Only see the tasks.
  static const read = TaskListRights({'mayReadItems': true, 'mayUpdatePrivate': true});

  /// See, add, change and remove them.
  static const write = TaskListRights({'mayReadItems': true, 'mayUpdatePrivate': true, 'mayWrite': true});

  /// See its tasks.
  bool get mayReadItems => json['mayReadItems'] == true;

  /// Add, change and remove tasks.
  bool get mayWrite => json['mayWrite'] == true;

  /// Keep one's own keywords, colour and alerts with its tasks.
  bool get mayUpdatePrivate => json['mayUpdatePrivate'] == true;

  /// Share the list with others.
  bool get mayShare => json['mayShare'] == true;

  /// Destroy the list.
  bool get mayDelete => json['mayDelete'] == true;
}

/// A list of tasks.
extension type TaskList(Json json) implements JmapObject {
  /// The data type.
  static const type = DataType<TaskList>('TaskList', tasksCapability);

  /// A new list.
  TaskList.draft({required String name, String? description, String? color, int? sortOrder, Json more = const {}})
    : this(given({'name': name, 'description': description, 'color': color, 'sortOrder': sortOrder}, more));

  /// The name.
  String get name => json['name'] as String? ?? '';

  /// More about it.
  String? get description => json['description'] as String?;

  /// A CSS colour.
  String? get color => json['color'] as String?;

  /// Its place among the lists.
  int get sortOrder => (json['sortOrder'] as num? ?? 0).toInt();

  /// Where a new task goes when nothing else says so. Changed with the argument `onSuccessSetIsDefault` of `/set`.
  bool get isDefault => json['isDefault'] == true;

  /// Whether the person wants to hear of what others do in it.
  bool get isSubscribed => json['isSubscribed'] == true;

  /// Whether to show it.
  bool get isVisible => json['isVisible'] != false;

  /// Who else may use it, by principal; null for someone who may not share it. `{'shareWith/$id': TaskListRights.read}`
  /// in an update shares it, null ends that.
  Map<Id, TaskListRights>? get shareWith => json['shareWith'] == null ? null : mapOf(json['shareWith']);

  /// The zone of tasks without one.
  String? get timeZone => json['timeZone'] as String?;

  /// What the person may do with it.
  TaskListRights get myRights => TaskListRights(json['myRights'] as Json? ?? const {});
}

/// A task.
extension type Task(Json json) implements CalendarObject {
  /// The data type.
  static const type = DataType<Task>('Task', tasksCapability, queried: true);

  /// A new task in the list [taskListId]. [start] and [due] are local, `localDateTime(when)`, in [timeZone].
  Task.draft({
    required Id taskListId,
    required String title,
    String? description,
    String? start,
    String? due,
    String? timeZone,
    bool? showWithoutTime,
    Progress? progress,
    int? percentComplete,
    int? priority,
    int? sortOrder,
    Set<String>? keywords,
    RecurrenceRule? recurrenceRule,
    Map<Id, CalendarAlert>? alerts,
    Map<Id, CalendarParticipant>? participants,
    Json more = const {},
  }) : this(
         given({
           'taskListIds': {taskListId: true},
           'title': title,
           'description': description,
           'start': start,
           'due': due,
           'timeZone': timeZone,
           'showWithoutTime': showWithoutTime,
           'progress': progress,
           'percentComplete': percentComplete,
           'priority': priority,
           'sortOrder': sortOrder,
           'keywords': asSet(keywords),
           'recurrenceRule': recurrenceRule,
           'alerts': alerts,
           'participants': participants,
         }, more),
       );

  /// The list it is in – on kernoid one. `{'taskListIds': {other: true}}` moves the task.
  Set<Id> get taskListIds => setOf(json['taskListIds']);

  /// Of an instance (`expandRecurrences`): the task it belongs to.
  Id? get baseTaskId => json['baseTaskId'] as Id?;

  /// When it is due, local.
  String? get due => json['due'] as String?;

  /// How long it will take: `PT1H30M`.
  String? get estimatedDuration => json['estimatedDuration'] as String?;

  /// 0 to 100.
  int? get percentComplete => (json['percentComplete'] as num?)?.toInt();

  /// Its place in the list.
  int get sortOrder => (json['sortOrder'] as num? ?? 0).toInt();

  /// What programs that manage the task elsewhere keep with it, by their project (KPR 0004, 20). Everyone who may read
  /// the task reads it; treat a `url` in it like any link in content.
  Map<Id, Json> get external => mapOf(json['kernoid:external']);

  /// How far it is: what it says itself, or what its participants say (jscalendarbis-23, 4.2.5).
  Progress get progress {
    if (json['progress'] case final String own) return Progress(own);
    final all = [for (final one in participants.values) one.progress ?? Progress.needsAction];
    if (all.isNotEmpty && all.every((one) => one == Progress.completed)) return Progress.completed;
    if (all.contains(Progress.failed)) return Progress.failed;
    if (all.contains(Progress.inProcess)) return Progress.inProcess;
    return Progress.needsAction;
  }
}

/// Which tasks a `Task/query` finds.
extension type TaskFilter._(Filter json) implements Filter {
  /// Tasks that meet all of these. [after] and [before] are local dates and times; [progress]: one of these.
  TaskFilter({
    Id? inTaskList,
    String? after,
    String? before,
    Set<Progress>? progress,
    String? text,
    String? title,
    String? uid,
    Json more = const {},
  }) : this._(
         Filter(
           given({
             'inTaskList': inTaskList,
             'after': after,
             'before': before,
             'progress': progress?.toList(),
             'text': text,
             'title': title,
             'uid': uid,
           }, more),
         ),
       );
}

/// Someone else created, changed or destroyed a task in a list the person subscribes to.
extension type TaskNotification(Json json) implements JmapObject {
  /// The data type.
  static const type = DataType<TaskNotification>('TaskNotification', tasksCapability, queried: true);

  /// When.
  DateTime get created => DateTime.parse(json['created']! as String);

  /// `created`, `updated` or `destroyed`.
  String get change => json['type']! as String;

  /// The task.
  Id get taskId => json['taskId']! as Id;

  /// The task before the change; of a new one, as it is.
  Task get task => Task(json['task'] as Json? ?? const {});

  /// What changed, if it was changed.
  Json? get taskPatch => json['taskPatch'] as Json?;

  /// The name of who did it.
  String get changedBy => (json['changedBy'] as Json?)?['name'] as String? ?? '';
}
