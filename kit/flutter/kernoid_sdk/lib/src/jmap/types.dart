// SPDX-License-Identifier: MIT
// What every JMAP data type shares (RFC 8620): objects, the session, the results of the standard methods.
//
// An object is the JSON the server sent, seen through an extension type: its getters are typed and cost nothing, and
// what the SDK has no getter for is there all the same – `task['kernoid:refIds']`.

/// A JSON object.
typedef Json = Map<String, Object?>;

/// An id: 1 to 255 characters of `A-Za-z0-9-_`.
typedef Id = String;

/// A change to an object (RFC 8620, 5.3): properties with their new values – null for the default –, or paths into a
/// property: `{'title': 'New', r'keywords/$seen': true}`. [patchPath] writes a path whose parts may contain `/` or `~`.
/// What the path goes through has to be there, or the server refuses it with `invalidPatch`: the first keyword of a task
/// that has none is `{'keywords': {'home': true}}`.
typedef Patch = Map<String, Object?>;

/// A path into an object for a [Patch]: `patchPath(['recurrenceOverrides', '2026-12-22T09:00:00', 'title'])`.
String patchPath(List<String> parts) => parts.map((part) => part.replaceAll('~', '~0').replaceAll('/', '~1')).join('/');

/// A moment as JMAP writes it: `2026-12-22T09:00:00Z`.
String utcDate(DateTime time) => '${localDateTime(time.toUtc())}Z';

/// A date and time without its zone, as calendars and tasks have it: `2026-12-22T09:00:00`. The zone is said beside it.
String localDateTime(DateTime time) => time.toIso8601String().split('.').first.replaceFirst('Z', '');

/// An object of JMAP: the JSON itself, with an [id].
extension type JmapObject(Json json) implements Json {
  /// The object's id. Not in an object that is yet to be created.
  Id get id => json['id']! as Id;
}

/// A data type: its name, the capability it belongs to, and – as `T` – its objects. The SDK's are `Task.type`,
/// `Email.type` and so on; one for a server of your own is `DataType<Note>('Note', 'https://example.org/jmap/notes')`.
final class DataType<T extends JmapObject> {
  /// The name in methods: `Task` in `Task/get`.
  final String name;

  /// The capability a request with this type names.
  final String capability;

  /// Whether `/get` without ids stops at the server's limit, or refuses: the ids then come from a query.
  final bool queried;

  /// A data type.
  const DataType(this.name, this.capability, {this.queried = false});

  /// The objects of a JSON list.
  List<T> list(Object? json) => (json as List? ?? const []).cast<Json>().cast<T>();
}

/// The core capability (RFC 8620).
const coreCapability = 'urn:ietf:params:jmap:core';

/// Mail (RFC 8621).
const mailCapability = 'urn:ietf:params:jmap:mail';

/// Sending mail (RFC 8621).
const submissionCapability = 'urn:ietf:params:jmap:submission';

/// Calendars.
const calendarsCapability = 'urn:ietf:params:jmap:calendars';

/// Contacts (RFC 9610).
const contactsCapability = 'urn:ietf:params:jmap:contacts';

/// Tasks.
const tasksCapability = 'urn:ietf:params:jmap:tasks';

/// Files.
const filesCapability = 'urn:ietf:params:jmap:filenode';

/// People, groups and things to share with (RFC 9670).
const principalsCapability = 'urn:ietf:params:jmap:principals';

/// The JMAP session (RFC 8620, 2): what the server can do and which accounts the login reaches.
extension type JmapSession(Json json) implements Json {
  /// What the server can do, with its limits.
  Json get capabilities => json['capabilities']! as Json;

  /// The server's limits.
  Limits get limits => Limits(capabilities[coreCapability]! as Json);

  /// The accounts the login reaches: the person's own, what others share with them, drives.
  Map<Id, JmapAccount> get accounts => (json['accounts']! as Json).cast<Id, JmapAccount>();

  /// By capability: the person's own account.
  Map<String, Id> get primaryAccounts => (json['primaryAccounts']! as Json).cast<String, Id>();

  /// Whether the calendars of an account can invite people: the person's own may be without mail, which carries
  /// invitations; `/set` with `sendSchedulingMessages` is then refused with `noSupportedScheduleMethods`. Of an account
  /// that shares a calendar the session does not say it.
  bool canInvite(Id accountId) {
    final account = accounts[accountId];
    return account == null || !account.isPersonal || account.accountCapabilities.containsKey(mailCapability);
  }

  /// Who is logged in.
  String get username => json['username']! as String;

  /// Where method calls go.
  String get apiUrl => json['apiUrl']! as String;

  /// The template of downloads.
  String get downloadUrl => json['downloadUrl']! as String;

  /// The template of uploads.
  String get uploadUrl => json['uploadUrl']! as String;

  /// The template of the event stream.
  String get eventSourceUrl => json['eventSourceUrl']! as String;
}

/// An account of the session.
extension type JmapAccount(Json json) implements Json {
  /// Its name, usually an address.
  String get name => json['name']! as String;

  /// Whether it is the person's own.
  bool get isPersonal => json['isPersonal'] == true;

  /// Whether nothing in it can be changed.
  bool get isReadOnly => json['isReadOnly'] == true;

  /// What it offers, with the limits of each.
  Json get accountCapabilities => json['accountCapabilities']! as Json;
}

/// The server's limits (RFC 8620, 2). The client keeps to them.
extension type Limits(Json json) implements Json {
  int _of(String name) => (json[name]! as num).toInt();

  /// Bytes of an upload.
  int get maxSizeUpload => _of('maxSizeUpload');

  /// Uploads at the same time.
  int get maxConcurrentUpload => _of('maxConcurrentUpload');

  /// Bytes of a request.
  int get maxSizeRequest => _of('maxSizeRequest');

  /// Requests at the same time.
  int get maxConcurrentRequests => _of('maxConcurrentRequests');

  /// Method calls in a request.
  int get maxCallsInRequest => _of('maxCallsInRequest');

  /// Objects in a `/get`.
  int get maxObjectsInGet => _of('maxObjectsInGet');

  /// Objects in a `/set`.
  int get maxObjectsInSet => _of('maxObjectsInSet');
}

/// An argument taken from the result of an earlier call in the same batch (RFC 8620, 3.7); `Call.ref` makes one.
class ResultReference {
  /// The id of the earlier call.
  final String resultOf;

  /// Its method.
  final String name;

  /// A path into its result: `/ids`, `/list/*/threadId`.
  final String path;

  /// A reference.
  const ResultReference(this.resultOf, this.name, this.path);

  /// As it is sent.
  Json toJson() => {'resultOf': resultOf, 'name': name, 'path': path};
}

/// The result of a `/get`.
extension type GetResult<T extends JmapObject>(Json json) implements Json {
  /// The data's state, for `/changes`.
  String get state => json['state']! as String;

  /// The objects.
  List<T> get list => (json['list']! as List).cast<Json>().cast<T>();

  /// Ids there is nothing for.
  List<Id> get notFound => strings(json['notFound']);
}

/// The result of a `/changes`: one page of them.
extension type ChangesResult(Json json) implements Json {
  /// The state after these changes.
  String get newState => json['newState']! as String;

  /// Whether to ask again, from [newState].
  bool get hasMoreChanges => json['hasMoreChanges'] == true;

  /// New objects.
  List<Id> get created => strings(json['created']);

  /// Changed objects.
  List<Id> get updated => strings(json['updated']);

  /// Objects that are gone.
  List<Id> get destroyed => strings(json['destroyed']);
}

/// The result of a `/set` or `/copy`. What was refused is in [notCreated], [notUpdated] and [notDestroyed].
extension type SetResult<T extends JmapObject>(Json json) implements Json {
  /// The state after it.
  String get newState => json['newState']! as String;

  /// By creation id: what the server set, always with the id.
  Map<Id, T> get created => (json['created'] as Json? ?? const {}).cast<Id, Json>().cast<Id, T>();

  /// The objects changed.
  Set<Id> get updated => (json['updated'] as Json? ?? const {}).keys.toSet();

  /// The objects destroyed.
  Set<Id> get destroyed => strings(json['destroyed']).toSet();

  /// By creation id: why it was not created.
  Map<Id, Json> get notCreated => (json['notCreated'] as Json? ?? const {}).cast<Id, Json>();

  /// By id: why it was not changed.
  Map<Id, Json> get notUpdated => (json['notUpdated'] as Json? ?? const {}).cast<Id, Json>();

  /// By id: why it was not destroyed.
  Map<Id, Json> get notDestroyed => (json['notDestroyed'] as Json? ?? const {}).cast<Id, Json>();
}

/// The result of a `/query`.
extension type QueryResult(Json json) implements Json {
  /// The state of the query, for `/queryChanges`.
  String get queryState => json['queryState']! as String;

  /// Where in all that was found [ids] begins.
  int get position => (json['position']! as num).toInt();

  /// The ids found, in order.
  List<Id> get ids => strings(json['ids']);

  /// How many there are in all, if it was asked for.
  int? get total => (json['total'] as num?)?.toInt();

  /// Set when the server gave fewer than were asked for: there may be more after them.
  int? get limit => (json['limit'] as num?)?.toInt();
}

/// By what to sort a `/query`.
class Sort {
  /// The property: `receivedAt`, `due`.
  final String property;

  /// Smallest first.
  final bool isAscending;

  /// More of it: `{'keyword': r'$flagged'}`.
  final Json more;

  /// By [property], smallest first.
  const Sort(this.property, {this.more = const {}}) : isAscending = true;

  /// By [property], largest first.
  const Sort.descending(this.property, {this.more = const {}}) : isAscending = false;

  /// As it is sent.
  Json toJson() => {'property': property, 'isAscending': isAscending, ...more};
}

/// A condition of a `/query`. The types have their own – `TaskFilter`, `EmailFilter` … – with what kernoid knows; any
/// other is `Filter({'name': value})`.
extension type const Filter(Json json) implements Json {
  /// All of these.
  Filter.and(List<Filter> conditions) : this({'operator': 'AND', 'conditions': conditions});

  /// At least one of these.
  Filter.or(List<Filter> conditions) : this({'operator': 'OR', 'conditions': conditions});

  /// None of these.
  Filter.not(List<Filter> conditions) : this({'operator': 'NOT', 'conditions': conditions});
}

/// A JSON list of strings; empty if there is none.
List<String> strings(Object? json) => (json as List? ?? const []).cast<String>();

/// JMAP's way to write a set – every value is true – as a set.
Set<String> setOf(Object? json) => {
  for (final MapEntry(:key, :value) in (json as Json? ?? const {}).entries)
    if (value == true) key,
};

/// A set in JMAP's way.
Map<String, Object?>? asSet(Iterable<String>? names) => names == null ? null : {for (final name in names) name: true};

/// A JSON object of objects; empty if there is none.
Map<String, T> mapOf<T extends Json>(Object? json) =>
    (json as Json? ?? const {}).cast<String, Json>().cast<String, T>();

/// The properties that were given.
Json given(Json properties, [Json more = const {}]) => {
  for (final MapEntry(:key, :value) in properties.entries) key: ?value,
  ...more,
};
