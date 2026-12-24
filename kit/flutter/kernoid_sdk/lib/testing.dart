// SPDX-License-Identifier: MIT
/// kernoid in memory, for the tests and demos of apps: [FakeKernoid] is an HTTP client that answers as the server would.
///
/// ```dart
/// final kernoid = FakeKernoid();
/// final client = kernoid.connect();
/// ```
library;

import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import 'kernoid_sdk.dart';

const _rights = {
  'mayReadItems': true, 'mayUpdatePrivate': true, 'mayWrite': true, 'mayShare': true, 'mayDelete': true, //
};

/// kernoid's sorts and filters of a task query (KPR 0004, 15).
const _taskSorts = {
  'id', 'uid', 'due', 'start', 'sortOrder', 'priority', 'progress', 'percentComplete', 'created', 'updated', //
};
const _taskFilters = {
  'inTaskList', 'after', 'before', 'progress', 'text', 'title', 'description', 'uid', 'relatedTo', 'external', //
};

/// Whether these rights are one of the levels a task list is shared at: to read, to write, to share (KPR 0004).
bool _isLevel(Map<Object?, Object?> rights) {
  final given = {
    for (final right in rights.entries)
      if (right.value != false) right.key,
  };
  const levels = ['', 'mayReadItems mayUpdatePrivate', 'mayReadItems mayUpdatePrivate mayWrite', _sharer];
  return rights.values.every((may) => may is bool) &&
      levels.contains((given.toList()..sort((a, b) => '$a'.compareTo('$b'))).join(' '));
}

const _sharer = 'mayReadItems mayShare mayUpdatePrivate mayWrite';

const _progress = ['needs-action', 'in-process', 'completed', 'failed', 'cancelled'];

/// A date as it is written, without its zone: enough to compare those of a test.
String? _written(Object? date) => date is String ? date.replaceFirst(RegExp(r'Z$'), '') : null;

String _progressOf(Json task) => task['progress'] as String? ?? 'needs-action';

Comparable<Object?>? _sortKey(Json task, String property) {
  final value = task[property];
  final key = switch (property) {
    'progress' => _progress.indexOf(_progressOf(task)),
    'start' || 'due' => _written(value),
    'sortOrder' => value ?? 0,
    // 0 is no priority.
    'priority' => value == 0 ? null : value,
    _ => value,
  };
  return key as Comparable<Object?>?;
}

/// A task filter as kernoid reads it (KPR 0004, 13.3 and 21).
bool Function(Json task) _taskFilter(Json filter) {
  if (filter['operator'] case final String operator) {
    final all = [for (final condition in filter['conditions'] as List? ?? const []) _taskFilter(condition as Json)];
    return switch (operator) {
      'AND' => (task) => all.every((meets) => meets(task)),
      'OR' => (task) => all.any((meets) => meets(task)),
      _ => (task) => !all.any((meets) => meets(task)),
    };
  }
  if (filter.keys.any((name) => !_taskFilters.contains(name))) throw const _Refused('unsupportedFilter');
  return (task) => filter.entries.every((condition) => _meets(task, condition.key, condition.value));
}

bool _meets(Json task, String name, Object? wanted) {
  bool contains(Iterable<Object?> texts) {
    final text = texts.map((text) => '${text ?? ''}').join('\n').toLowerCase();
    return '$wanted'.toLowerCase().split(RegExp(r'\s+')).every(text.contains);
  }

  Json? entry(String property, Object? key) => (task[property] as Map?)?[key] as Json?;
  final start = _written(task['start']), due = _written(task['due']);
  switch (name) {
    case 'inTaskList':
      return (task['taskListIds']! as Map).containsKey(wanted);
    case 'after':
      return (due ?? start ?? '').compareTo(_written(wanted)!) >= 0;
    case 'before':
      final at = start ?? due;
      return at != null && at.compareTo(_written(wanted)!) < 0;
    case 'progress':
      return (wanted! as List).contains(_progressOf(task));
    case 'text':
      return contains([task['title'], task['description'], ...?(task['keywords'] as Map?)?.keys]);
    case 'title' || 'description':
      return contains([task[name]]);
    case 'uid':
      return task['uid'] == wanted;
    case 'relatedTo':
      final related = entry('relatedTo', (wanted! as Map)['uid']);
      if (related == null) return false;
      final relation = (wanted as Map)['relation'] as String?;
      final kinds = (related['relation'] as Map?)?.cast<String, Object?>() ?? const <String, Object?>{};
      return relation == null ||
          kinds.entries.any((kind) => kind.value == true && kind.key.toLowerCase() == relation.toLowerCase());
    case 'external':
      final found = entry('kernoid:external', (wanted! as Map)['program']);
      final id = (wanted as Map)['id'];
      return found != null && (id == null || found['id'] == id);
    default:
      throw const _Refused('unsupportedFilter');
  }
}

/// kernoid as far as an app's tests look at it: it answers the JMAP session, `/get`, `/set`, `/changes` and `/query` on
/// objects of any type, result references, uploads, downloads and the event stream. Task lists and tasks follow KPR
/// 0004, 11 to 15; what kernoid checks in other types is not checked. A query filters and sorts tasks only;
/// it compares dates as they are written, whatever their zone, and looks at a series as one task.
class FakeKernoid extends http.BaseClient {
  /// The address to give to the client.
  final Uri server = Uri.parse('https://kernoid.test');

  /// The account there is.
  final Id account = 'a1';

  /// What requests have to say in `Authorization`.
  String authorization = 'Bearer good';

  /// Changes per answer of `/changes`.
  int changesPerPage = 1000;

  /// Ids per answer of `/query`.
  int idsPerPage = 1000;

  /// The limits the session announces.
  final Json limits = {
    'maxSizeUpload': 100000000,
    'maxConcurrentUpload': 4,
    'maxSizeRequest': 10000000,
    'maxConcurrentRequests': 4,
    'maxCallsInRequest': 32,
    'maxObjectsInGet': 500,
    'maxObjectsInSet': 500,
    'collationAlgorithms': const <String>[],
  };

  /// Every request so far: `POST /jmap/api`.
  final List<String> requests = [];

  /// The method calls so far, with their arguments.
  final List<(String method, Json args)> calls = [];

  /// The most requests that ever ran at the same time.
  int most = 0;

  /// Asked before each request; a response is taken for the answer.
  FutureOr<http.StreamedResponse?> Function(http.BaseRequest request)? intercept;

  final Map<String, Map<Id, Json>> _types = {};
  final List<({int seq, String type, Id id, String kind})> _log = [];
  final Map<Id, (String type, Uint8List data)> _blobs = {};
  final Set<StreamController<List<int>>> _streams = {};
  int _running = 0;
  int _seq = 1;
  int _horizon = 0;
  bool _offline = false;

  /// A kernoid with one task list, `l1`.
  FakeKernoid() {
    putObject('TaskList', {'id': 'l1', 'name': 'Tasks', 'isDefault': true});
  }

  /// A client of this kernoid, logged in unless [auth] says otherwise.
  JmapClient connect({Authorization? auth}) =>
      JmapClient(server: server, auth: auth ?? Authorization.bearer(() => 'good'), httpClient: this);

  /// Whether the network is gone: every request fails, and the open event streams break.
  bool get offline => _offline;

  set offline(bool offline) {
    _offline = offline;
    if (offline) hangUp();
  }

  /// How many listeners are connected.
  int get listening => _streams.length;

  /// Ends the open event streams.
  void hangUp() {
    for (final stream in [..._streams]) {
      _streams.remove(stream);
      unawaited(stream.close());
    }
  }

  /// Sends a piece of text to the open event streams.
  void sendEvent(String text) {
    for (final stream in _streams) {
      stream.add(utf8.encode(text));
    }
  }

  /// Puts an object there, as if by another program.
  void putObject(String type, Json object) {
    final id = object['id']! as Id;
    _note(type, id, _of(type).containsKey(id) ? 'updated' : 'created');
    _of(type)[id] = _whole(type, object);
    _push();
  }

  /// Removes an object, as if by another program.
  void removeObject(String type, Id id) {
    if (_of(type).remove(id) == null) return;
    _note(type, id, 'destroyed');
    _push();
  }

  /// All objects of a type.
  List<Json> all(String type) => [..._of(type).values];

  /// The server no longer knows what changed before now.
  void forgetChanges() => _horizon = _seq;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    requests.add('${request.method} ${request.url.path}');
    most = max(most, ++_running);
    var aborted = false;
    final abort = request is http.Abortable ? request.abortTrigger : null;
    unawaited(abort?.then((_) => aborted = true));
    try {
      final body = await request.finalize().toBytes();
      // As the network does: not at once.
      await Future<void>.delayed(Duration.zero);
      if (aborted) throw http.RequestAbortedException(request.url);
      if (_offline) throw http.ClientException('the network is gone', request.url);
      if (await intercept?.call(request) case final own?) return own;
      return _answer(request, body, abort);
    } finally {
      _running--;
    }
  }

  http.StreamedResponse _answer(http.BaseRequest request, Uint8List body, Future<void>? abort) {
    final path = request.url.path;
    if (request.headers['authorization'] != authorization) return _problem(401, 'Unauthorized');
    if (path == '/.well-known/jmap') return json(_session());
    if (path == '/jmap/api') return _api(jsonDecode(utf8.decode(body)) as Json);
    if (path == '/jmap/upload/$account/') {
      final type = request.headers['content-type'] ?? '';
      final blobId = 'b${_blobs.length + 1}';
      _blobs[blobId] = (type, body);
      return json({'accountId': account, 'blobId': blobId, 'type': type, 'size': body.length}, status: 201);
    }
    if (path.startsWith('/jmap/download/$account/')) {
      final blob = _blobs[path.split('/')[4]];
      if (blob == null) return _problem(404, 'Not Found');
      final type = request.url.queryParameters['accept'] ?? blob.$1;
      final range = RegExp(r'^bytes=(\d+)-(\d*)$').firstMatch(request.headers['range'] ?? '');
      final from = min(int.parse(range?[1] ?? '0'), blob.$2.length);
      final to = min((int.tryParse(range?[2] ?? '') ?? blob.$2.length - 1) + 1, blob.$2.length);
      return _bytes(Uint8List.sublistView(blob.$2, from, max(from, to)), type, range == null ? 200 : 206);
    }
    if (path == '/jmap/eventsource') return _eventSource(request.url, abort);
    return _problem(404, 'Not Found');
  }

  /// An answer of JSON, for [intercept].
  static http.StreamedResponse json(Object? json, {int status = 200}) =>
      _bytes(utf8.encode(jsonEncode(json)), 'application/json', status);

  static http.StreamedResponse _bytes(List<int> bytes, String type, int status) =>
      http.StreamedResponse(Stream.value(bytes), status, contentLength: bytes.length, headers: {'content-type': type});

  static http.StreamedResponse _problem(int status, String title, [Json more = const {}]) =>
      json({'type': 'about:blank', 'title': title, 'status': status, ...more}, status: status);

  Json _session() {
    final capabilities = {
      for (final name in [
        mailCapability,
        calendarsCapability,
        contactsCapability,
        filesCapability,
        tasksCapability,
        principalsCapability,
      ])
        name: const <String, Object?>{},
    };
    return {
      'capabilities': {coreCapability: limits, ...capabilities},
      'accounts': {
        account: {
          'name': 'ada@example.org',
          'isPersonal': true,
          'isReadOnly': false,
          'accountCapabilities': {
            ...capabilities,
            tasksCapability: {
              'maxTaskListsPerTask': 1,
              'minDateTime': '0001-01-01T00:00:00Z',
              'maxDateTime': '9999-12-31T23:59:59Z',
              'maxExpandedQueryDuration': 'P2Y',
              'mayCreateTaskList': true,
            },
          },
        },
      },
      'primaryAccounts': {for (final name in capabilities.keys) name: account},
      'username': 'ada@example.org',
      'apiUrl': '$server/jmap/api',
      'downloadUrl': '$server/jmap/download/{accountId}/{blobId}/{name}?accept={type}',
      'uploadUrl': '$server/jmap/upload/{accountId}/',
      'eventSourceUrl': '$server/jmap/eventsource?types={types}&closeafter={closeafter}&ping={ping}',
      'state': 's1',
    };
  }

  http.StreamedResponse _api(Json request) {
    final known = (_session()['capabilities']! as Json).keys;
    if ((request['using']! as List).any((name) => !known.contains(name))) {
      return _problem(400, 'Bad Request', {'type': 'urn:ietf:params:jmap:error:unknownCapability'});
    }
    final responses = <List<Object?>>[];
    final before = _seq;
    final created = <String, Id>{};
    for (final call in (request['methodCalls']! as List).cast<List<Object?>>()) {
      final method = call[0]! as String;
      try {
        final args = _resolved(call[1]! as Json, responses);
        calls.add((method, args));
        responses.add([method, _run(method, args, created), call[2]]);
      } on _Refused catch (refused) {
        responses.add([
          'error',
          {'type': refused.type},
          call[2],
        ]);
      }
    }
    if (_seq != before) _push();
    return json({'methodResponses': responses, 'sessionState': 's1'});
  }

  Json _run(String method, Json args, Map<String, Id> created) {
    if (method == 'Core/echo') return args;
    final [type, verb] = method.split('/');
    if (args['accountId'] != account) throw const _Refused('accountNotFound');
    return switch (verb) {
      'get' => _get(type, args),
      'changes' => _changes(type, int.tryParse('${args['sinceState']}')),
      'set' => _set(type, args, created),
      'query' => _query(type, args),
      _ => throw const _Refused('unknownMethod'),
    };
  }

  String get _state => '$_seq';

  Json _get(String type, Json args) {
    final all = _of(type);
    final most = limits['maxObjectsInGet']! as int;
    final ids = (args['ids'] as List?)?.cast<Id>() ?? all.keys.take(most).toList();
    if (ids.length > most) throw const _Refused('requestTooLarge');
    final properties = args['properties'] as List?;
    return {
      'accountId': account,
      'state': _state,
      'list': [
        for (final id in ids)
          if (all[id] case final object?)
            {
              for (final MapEntry(:key, :value) in object.entries)
                if (properties == null || key == 'id' || properties.contains(key)) key: value,
            },
      ],
      'notFound': [
        for (final id in ids)
          if (!all.containsKey(id)) id,
      ],
    };
  }

  Json _changes(String type, int? since) {
    if (since == null || since < _horizon) throw const _Refused('cannotCalculateChanges');
    final later = _log.where((entry) => entry.seq > since && entry.type == type).toList();
    final page = later.take(changesPerPage).toList();
    final more = later.length > page.length;
    final created = <Id>{}, updated = <Id>{}, destroyed = <Id>{};
    for (final (seq: _, type: _, :id, :kind) in page) {
      switch (kind) {
        case 'created':
          created.add(id);
        case 'updated':
          if (!created.contains(id)) updated.add(id);
        default:
          updated.remove(id);
          if (!created.remove(id)) destroyed.add(id);
      }
    }
    return {
      'accountId': account,
      'oldState': '$since',
      'newState': more ? '${page.last.seq}' : _state,
      'hasMoreChanges': more,
      'created': created.toList(),
      'updated': updated.toList(),
      'destroyed': destroyed.toList(),
    };
  }

  Json _set(String type, Json args, Map<String, Id> creations) {
    if (args['ifInState'] != null && args['ifInState'] != _state) throw const _Refused('stateMismatch');
    final all = _of(type);
    final oldState = _state;
    final created = <String, Object?>{}, updated = <String, Object?>{}, destroyed = <Id>[];
    final notCreated = <String, Object?>{}, notUpdated = <String, Object?>{}, notDestroyed = <String, Object?>{};
    for (final MapEntry(key: creation, :value) in (args['create'] as Json? ?? const {}).entries) {
      final object = value! as Json;
      final wrong = _wrong(type, object);
      if (wrong != null) {
        notCreated[creation] = wrong;
        continue;
      }
      final id = creations[creation] = 'n$_seq';
      final whole = all[id] = _whole(type, {...object, 'id': id});
      _note(type, id, 'created');
      created[creation] = {...whole}..removeWhere((name, _) => object.containsKey(name));
    }
    for (final MapEntry(key: name, value: patch) in (args['update'] as Json? ?? const {}).entries) {
      final id = name.startsWith('#') ? creations[name.substring(1)] ?? name : name;
      final object = all[id];
      if (object == null) {
        notUpdated[name] = {'type': 'notFound'};
        continue;
      }
      final changed = _patched(object, patch! as Json);
      if (changed == null) {
        notUpdated[name] = {'type': 'invalidPatch'};
        continue;
      }
      if (_wrong(type, changed) case final wrong?) {
        notUpdated[name] = wrong;
        continue;
      }
      all[id] = _whole(type, changed);
      _note(type, id, 'updated');
      updated[name] = null;
    }
    for (final id in (args['destroy'] as List? ?? const []).cast<Id>()) {
      final tasks = type == 'TaskList' ? _tasksOf(id) : const <Id>[];
      if (!all.containsKey(id)) {
        notDestroyed[id] = {'type': 'notFound'};
      } else if (tasks.isNotEmpty && args['onDestroyRemoveTasks'] != true) {
        notDestroyed[id] = {'type': 'taskListHasTask'};
      } else {
        for (final task in tasks) {
          _of('Task').remove(task);
          _note('Task', task, 'destroyed');
        }
        all.remove(id);
        _note(type, id, 'destroyed');
        destroyed.add(id);
      }
    }
    return {
      'accountId': account,
      'oldState': oldState,
      'newState': _state,
      'created': created,
      'updated': updated,
      'destroyed': destroyed,
      'notCreated': notCreated,
      'notUpdated': notUpdated,
      'notDestroyed': notDestroyed,
    };
  }

  Json _query(String type, Json args) {
    final found = all(type);
    if (type == 'Task') {
      final meets = _taskFilter(args['filter'] as Json? ?? const {});
      final sort = (args['sort'] as List? ?? const []).cast<Json>();
      if (sort.any((by) => !_taskSorts.contains(by['property']))) throw const _Refused('unsupportedSort');
      found
        ..removeWhere((task) => !meets(task))
        ..sort((a, b) {
          for (final by in sort) {
            final x = _sortKey(a, by['property']! as String), y = _sortKey(b, by['property']! as String);
            // What has none comes last either way.
            if (x == null || y == null) {
              if (x != y) return x == null ? 1 : -1;
              continue;
            }
            final order = x.compareTo(y);
            if (order != 0) return by['isAscending'] == false ? -order : order;
          }
          return 0;
        });
    }
    final position = args['position'] as int? ?? 0;
    final limit = min(args['limit'] as int? ?? idsPerPage, idsPerPage);
    final ids = found.skip(position).take(limit).map((object) => object['id']).toList();
    return {
      'accountId': account,
      'queryState': _state,
      'canCalculateChanges': false,
      'position': position,
      'ids': ids,
      'total': found.length,
      if (limit == idsPerPage && position + ids.length < found.length) 'limit': limit,
    };
  }

  Map<Id, Json> _of(String type) => _types[type] ??= {};

  void _note(String type, Id id, String kind) => _log.add((seq: ++_seq, type: type, id: id, kind: kind));

  /// What the server adds to an object.
  Json _whole(String type, Json object) => switch (type) {
    'TaskList' => {
      'description': null,
      'color': null,
      'sortOrder': 0,
      'isSubscribed': true,
      'isVisible': true,
      'isDefault': false,
      'timeZone': null,
      'shareWith': null,
      'myRights': _rights,
      ...object,
    },
    'Task' => {
      '@type': 'Task',
      'uid': 'uid-${object['id']}',
      'created': utcDate(DateTime.now()),
      ...object,
      'updated': utcDate(DateTime.now()),
    },
    _ => object,
  };

  List<Id> _tasksOf(Id list) => [
    for (final task in _of('Task').values)
      if ((task['taskListIds']! as Json).containsKey(list)) task['id']! as Id,
  ];

  /// What kernoid refuses in a list or task (KPR 0004, 11 to 14).
  Json? _wrong(String type, Json object) {
    Json invalid(String property) => {
      'type': 'invalidProperties',
      'properties': [property],
    };
    if (type == 'TaskList') {
      if (object['name'] is! String || object['name'] == '') return invalid('name');
      final shares = (object['shareWith'] as Map? ?? const {}).values;
      return shares.every((rights) => _isLevel(rights as Map)) ? null : invalid('shareWith');
    }
    if (type != 'Task') return null;
    for (final name in ['title', 'description']) {
      if (object[name] != null && object[name] is! String) return invalid(name);
    }
    final lists = (object['taskListIds'] as Json? ?? const {}).keys;
    if (lists.length != 1 || !_of('TaskList').containsKey(lists.single)) return invalid('taskListIds');
    if (object['timeZone'] != null && object['start'] == null && object['due'] == null) return invalid('timeZone');
    final percent = object['percentComplete'];
    if (percent != null && (percent is! int || percent < 0 || percent > 100)) return invalid('percentComplete');
    return null;
  }

  http.StreamedResponse _eventSource(Uri url, Future<void>? abort) {
    late final StreamController<List<int>> stream;
    stream = StreamController(onCancel: () => _streams.remove(stream));
    _streams.add(stream);
    stream.add(utf8.encode(_change()));
    unawaited(
      abort?.then((_) {
        if (!_streams.remove(stream)) return;
        stream.addError(http.RequestAbortedException(url));
        unawaited(stream.close());
      }),
    );
    return http.StreamedResponse(stream.stream, 200, headers: {'content-type': 'text/event-stream'});
  }

  String _change() {
    final states = {
      for (final type in _types.keys) type: '${_log.where((entry) => entry.type == type).lastOrNull?.seq ?? 1}',
    };
    final data = jsonEncode({
      '@type': 'StateChange',
      'changed': {account: states},
    });
    return 'event: state\ndata: $data\n\n';
  }

  void _push() => sendEvent(_change());
}

class _Refused implements Exception {
  final String type;

  const _Refused(this.type);
}

/// The arguments with their result references resolved (RFC 8620, 3.7).
Json _resolved(Json args, List<List<Object?>> responses) => {
  for (final MapEntry(:key, :value) in args.entries)
    if (!key.startsWith('#')) key: value else key.substring(1): _referred(value! as Json, responses),
};

Object? _referred(Json reference, List<List<Object?>> responses) {
  for (final [method, answer, id] in responses) {
    if (method == reference['name'] && id == reference['resultOf']) {
      return _pointed(answer, '${reference['path']}'.split('/').skip(1).toList());
    }
  }
  throw const _Refused('invalidResultReference');
}

Object? _pointed(Object? value, List<String> path) {
  if (path.isEmpty) return value;
  final rest = path.sublist(1);
  if (value is List && path.first == '*') {
    return [
      for (final one in value)
        ...switch (_pointed(one, rest)) {
          final List<Object?> many => many,
          final one => [one],
        },
    ];
  }
  if (value is! Json || !value.containsKey(path.first)) throw const _Refused('invalidResultReference');
  return _pointed(value[path.first], rest);
}

/// The object with the patch applied; null if a path goes through something that is not there (RFC 8620, 5.3).
Json? _patched(Json object, Json patch) {
  final out = jsonDecode(jsonEncode(object)) as Json;
  for (final MapEntry(key: path, :value) in patch.entries) {
    final parts = path.split('/').map((part) => part.replaceAll('~1', '/').replaceAll('~0', '~')).toList();
    var at = out;
    for (final part in parts.take(parts.length - 1)) {
      if (at[part] case final Json inner) {
        at = inner;
      } else {
        return null;
      }
    }
    value == null ? at.remove(parts.last) : at[parts.last] = value;
  }
  return out;
}
