// SPDX-License-Identifier: MIT
import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import '../auth.dart';
import '../errors.dart';
import '../transport.dart';
import 'push.dart';
import 'sync.dart';
import 'types.dart';

/// Told as bytes go: how many, and of how many if that is known.
typedef OnProgress = void Function(int done, int? total);

/// Data at kernoid.
class Uploaded {
  /// Names the data in calls; kernoid keeps unused uploads for a day.
  final Id blobId;

  /// Its media type.
  final String type;

  /// Its bytes.
  final int size;

  /// What the server answered.
  const Uploaded({required this.blobId, required this.type, required this.size});
}

/// One method call of a [Batch].
class Call<R> {
  /// The method: `Task/get`.
  final String method;

  /// Its id in the request.
  final String id;

  final R Function(Json) _read;
  Json? _answer;
  Exception? _error;

  Call._(this.method, this.id, this._read);

  /// The result, once [Batch.send] has returned. Throws a [MethodException] if the server refused the call.
  R get result {
    if (_error case final error?) throw error;
    final answer = _answer;
    if (answer == null) throw StateError('$method was not sent yet');
    return _read(answer);
  }

  /// Why the call failed, if it did.
  Exception? get error => _error;

  /// A part of this call's result as an argument of a later one in the same batch: `query.ref('/ids')`.
  ResultReference ref(String path) => ResultReference(id, method, path);
}

/// Method calls sent in one request and run one after the other. Add the calls, [send], then read their results.
class Batch {
  final JmapClient _client;
  final Set<String> _using;
  final List<(Call<Object?>, Json)> _calls = [];
  bool _sent = false;

  Batch._(this._client, Iterable<String> using) : _using = {coreCapability, ...using};

  /// Adds a call of any method. The [args] may hold a [ResultReference] in place of a value. Its result is the JSON.
  Call<Json> call(String method, Json args, {Iterable<String> using = const []}) =>
      _add(method, args, using, (json) => json);

  /// Adds a `/get`: the objects with these [ids] – or [idsFrom] an earlier call; without either, all, where the type
  /// allows it. [properties]: only these (and the id). [args]: more of them, `{'fetchTextBodyValues': true}`.
  Call<GetResult<T>> get<T extends JmapObject>(
    DataType<T> type,
    Id accountId, {
    List<Id>? ids,
    ResultReference? idsFrom,
    List<String>? properties,
    Json args = const {},
  }) => _add(
    '${type.name}/get',
    {'accountId': accountId, 'ids': idsFrom ?? ids, 'properties': ?properties, ...args},
    [type.capability],
    (json) => json as GetResult<T>,
  );

  /// Adds a `/query`: the ids of the objects that meet the [filter], in the order of [sort].
  Call<QueryResult> query<T extends JmapObject>(
    DataType<T> type,
    Id accountId, {
    Filter? filter,
    List<Sort>? sort,
    int? position,
    int? limit,
    bool? calculateTotal,
    Json args = const {},
  }) => _add(
    '${type.name}/query',
    given({
      'accountId': accountId,
      'filter': filter,
      'sort': sort,
      'position': position,
      'limit': limit,
      'calculateTotal': calculateTotal,
    }, args),
    [type.capability],
    (json) => json as QueryResult,
  );

  /// Adds a `/set`. New objects go by a creation id of one's own; others in the batch may name it as `'#<it>'`.
  /// [ifInState]: refuse everything (`stateMismatch`) if the data changed since.
  Call<SetResult<T>> set<T extends JmapObject>(
    DataType<T> type,
    Id accountId, {
    Map<Id, T>? create,
    Map<Id, Patch>? update,
    List<Id>? destroy,
    String? ifInState,
    Json args = const {},
  }) => _add(
    '${type.name}/set',
    given({
      'accountId': accountId,
      'ifInState': ifInState,
      'create': create,
      'update': update,
      'destroy': destroy,
    }, args),
    [type.capability],
    (json) => json as SetResult<T>,
  );

  /// Adds a `/changes`: one page of what changed since a state. `JmapClient.changes` gives all pages.
  Call<ChangesResult> changes<T extends JmapObject>(DataType<T> type, Id accountId, String sinceState) => _add(
    '${type.name}/changes',
    {'accountId': accountId, 'sinceState': sinceState},
    [type.capability],
    (json) => json as ChangesResult,
  );

  Call<R> _add<R>(String method, Json args, Iterable<String> using, R Function(Json) read) {
    if (_sent) throw StateError('this batch was sent already');
    _using.addAll(using);
    final call = Call<R>._(method, 'c${_calls.length}', read);
    _calls.add((call, args));
    return call;
  }

  /// Sends the calls. Fails if the request as a whole does – with a [KernoidException], or a [LimitException] before
  /// it is sent; a call the server refused throws when its `result` is read.
  Future<void> send({Future<void>? abort}) async {
    if (_sent) throw StateError('this batch was sent already');
    _sent = true;
    if (_calls.isEmpty) return;
    final answers = await _client._post({
      'using': [..._using],
      'methodCalls': [
        for (final (call, args) in _calls) [call.method, _written(args), call.id],
      ],
    }, abort);
    for (final (call, _) in _calls) {
      final own = answers.where((answer) => answer[2] == call.id);
      final answer =
          own.where((answer) => answer[0] == call.method).firstOrNull ??
          own.where((answer) => answer[0] == 'error').firstOrNull ??
          [
            'error',
            <String, Object?>{'type': 'serverFail', 'description': 'no answer'},
          ];
      final json = answer[1]! as Json;
      if (answer[0] == 'error') {
        call._error = MethodException(call.method, json);
      } else {
        call._answer = json;
      }
    }
  }
}

/// Arguments as they are sent: a reference `ids` becomes `#ids` (RFC 8620, 3.7).
Json _written(Json args) => {
  for (final MapEntry(:key, :value) in args.entries) value is ResultReference ? '#$key' : key: value,
};

/// Lets at most `max` run at the same time; the others wait their turn.
class _Gate {
  int _running = 0;
  final _waiting = Queue<Completer<void>>();

  Future<T> run<T>(int max, Future<T> Function() work) async {
    while (_running >= (max < 1 ? 1 : max)) {
      final turn = Completer<void>();
      _waiting.add(turn);
      await turn.future;
    }
    _running++;
    try {
      return await work();
    } finally {
      _running--;
      if (_waiting.isNotEmpty) _waiting.removeFirst().complete();
    }
  }
}

/// The JMAP client (RFC 8620): the session, requests of one or more method calls, single objects, uploads and
/// downloads, a copy kept in step, changes as they happen. It keeps to the limits the session announces, and sends the
/// login only to the server it was made for.
class JmapClient {
  /// Where kernoid is reached: the instance's origin, `https://kernoid.example.org`.
  final Uri server;

  final Authorization _auth;
  final http.Client _http;
  final bool _ownHttp;
  final _requests = _Gate();
  final _uploads = _Gate();
  Future<JmapSession>? _session;

  /// A client for [server], which has to be `https` or this machine. [_auth] is an `AppLogin`, usually; [httpClient] an
  /// HTTP client of the app's own, which it closes itself.
  JmapClient({required this.server, required this._auth, http.Client? httpClient})
    : _http = httpClient ?? http.Client(),
      _ownHttp = httpClient == null {
    if (!isSafe(server)) {
      throw ArgumentError.value(server, 'server', 'not HTTPS: the login would be readable on the way');
    }
  }

  /// Closes the connections. The client cannot be used afterwards.
  void close() {
    if (_ownHttp) _http.close();
  }

  /// The session, fetched once. [refresh] fetches it again – after something was shared, for example.
  Future<JmapSession> session({bool refresh = false}) {
    if (_session case final known? when !refresh) return known;
    final asked = _json('GET', server.resolve('/.well-known/jmap')).then((json) => json as JmapSession);
    _session = asked;
    // A failure is not kept: the next call asks again.
    asked.then<void>(
      (_) {},
      onError: (Object _) {
        if (identical(_session, asked)) _session = null;
      },
    );
    return asked;
  }

  /// The person's own account with a capability: `account(tasksCapability)`. Throws a [StateError] if there is none.
  Future<Id> account(String capability) async =>
      (await session()).primaryAccounts[capability] ?? (throw StateError('this login has no account with $capability'));

  /// Several calls in one request. [using]: capabilities beyond those of its methods.
  Batch batch({Iterable<String> using = const []}) => Batch._(this, using);

  /// One call of any method, in a request of its own.
  Future<Json> call(String method, Json args, {Iterable<String> using = const [], Future<void>? abort}) =>
      _one((batch) => batch.call(method, args, using: using), abort);

  /// The objects with these [ids]; without them all, where the type allows it.
  Future<GetResult<T>> get<T extends JmapObject>(
    DataType<T> type,
    Id accountId, {
    List<Id>? ids,
    List<String>? properties,
    Json args = const {},
    Future<void>? abort,
  }) => _one((batch) => batch.get(type, accountId, ids: ids, properties: properties, args: args), abort);

  /// The ids of the objects that meet the [filter], in the order of [sort].
  Future<QueryResult> query<T extends JmapObject>(
    DataType<T> type,
    Id accountId, {
    Filter? filter,
    List<Sort>? sort,
    int? position,
    int? limit,
    bool? calculateTotal,
    Json args = const {},
    Future<void>? abort,
  }) => _one(
    (batch) => batch.query(
      type,
      accountId,
      filter: filter,
      sort: sort,
      position: position,
      limit: limit,
      calculateTotal: calculateTotal,
      args: args,
    ),
    abort,
  );

  /// Creates, changes and destroys objects. What was refused is in the result; [create], [update] and [destroy] do it
  /// for one object and throw.
  Future<SetResult<T>> set<T extends JmapObject>(
    DataType<T> type,
    Id accountId, {
    Map<Id, T>? create,
    Map<Id, Patch>? update,
    List<Id>? destroy,
    String? ifInState,
    Json args = const {},
    Future<void>? abort,
  }) => _one(
    (batch) =>
        batch.set(type, accountId, create: create, update: update, destroy: destroy, ifInState: ifInState, args: args),
    abort,
  );

  Future<R> _one<R>(Call<R> Function(Batch) add, Future<void>? abort) async {
    final batch = this.batch();
    final call = add(batch);
    await batch.send(abort: abort);
    return call.result;
  }

  /// Creates one object and returns what the server set, always with the `id`. Throws a [SetException] if it is
  /// refused.
  Future<T> create<T extends JmapObject>(DataType<T> type, Id accountId, T object, {Json args = const {}}) async {
    final result = await set(type, accountId, create: {'new': object}, args: args);
    return result.created['new'] ?? (throw _refused(type, 'new', result.notCreated['new']));
  }

  /// Changes one object. Throws a [SetException] if it is refused.
  Future<void> update<T extends JmapObject>(
    DataType<T> type,
    Id accountId,
    Id id,
    Patch patch, {
    Json args = const {},
  }) async {
    final result = await set(type, accountId, update: {id: patch}, args: args);
    if (!result.updated.contains(id)) throw _refused(type, id, result.notUpdated[id]);
  }

  /// Destroys one object. Throws a [SetException] if it is refused – `notFound` if it is gone already.
  Future<void> destroy<T extends JmapObject>(DataType<T> type, Id accountId, Id id, {Json args = const {}}) async {
    final result = await set(type, accountId, destroy: [id], args: args);
    if (!result.destroyed.contains(id)) throw _refused(type, id, result.notDestroyed[id]);
  }

  SetException _refused(DataType<JmapObject> type, Id id, Json? details) => SetException(
    '${type.name}/set',
    id,
    details ?? const {'type': 'serverFail', 'description': 'the server did not say why'},
  );

  /// What changed in a type since a state, all pages of it as one – or null if the server cannot say
  /// (`cannotCalculateChanges`): then fetch anew. [sync] does both.
  Future<Changes?> changes<T extends JmapObject>(DataType<T> type, Id accountId, String since) =>
      changesSince(this, type, accountId, since);

  /// The objects of a type, kept here and brought up to date by [Synced.pull].
  ///
  /// [properties] and [args] say what to fetch of each object. [filter] keeps only some of them: it is the server's
  /// for the first load, and [keeps] the same condition as a function, for every object that changes later – `/changes`
  /// speaks of all of a type.
  Synced<T> sync<T extends JmapObject>(
    DataType<T> type,
    Id accountId, {
    List<String>? properties,
    Json args = const {},
    Filter? filter,
    bool Function(T object)? keeps,
  }) {
    if ((filter == null) != (keeps == null)) throw ArgumentError('filter and keeps go together');
    return Synced(this, type, accountId, properties: properties, args: args, filter: filter, keeps: keeps);
  }

  /// Hears of changes as they happen, until closed: [onChange] is told per account the types that changed, with their
  /// new states – also after a break, for what changed meanwhile. The first connection reports every state. [types]:
  /// only these; absent, all. [onAlert]: an alert of a task is due (KPR 0004, 15), in a list one subscribes to; with
  /// [types], too.
  PushListener listen({
    List<DataType<JmapObject>>? types,
    required void Function(StateChange changed) onChange,
    void Function(Json alert)? onAlert,
    void Function(PushStatus status, Object? error)? onStatus,
  }) => PushListener(
    this,
    types: types?.map((type) => type.name).toList(),
    onChange: onChange,
    onAlert: onAlert,
    onStatus: onStatus,
  );

  /// Uploads [data]; the `blobId` then names it in calls. For something large, use [uploadStream].
  Future<Uploaded> upload(
    Id accountId,
    List<int> data, {
    String type = 'application/octet-stream',
    OnProgress? onProgress,
    Future<void>? abort,
  }) => uploadStream(
    accountId,
    () => Stream.fromIterable(_pieces(data)),
    data.length,
    type: type,
    onProgress: onProgress,
    abort: abort,
  );

  /// Uploads [length] bytes from a stream, a file's: `() => file.openRead()`. It is opened a second time if the login
  /// has to be renewed. In a browser the data are held in memory all the same, and [onProgress] tells how much was
  /// read, not how much was sent.
  Future<Uploaded> uploadStream(
    Id accountId,
    Stream<List<int>> Function() open,
    int length, {
    String type = 'application/octet-stream',
    OnProgress? onProgress,
    Future<void>? abort,
  }) async {
    final session = await this.session();
    final limits = session.limits;
    if (length > limits.maxSizeUpload) throw LimitException('maxSizeUpload', limits.maxSizeUpload, length);
    final url = _own(_expand(session.uploadUrl, {'accountId': accountId}));
    Stream<List<int>> body() {
      if (onProgress == null) return open();
      var done = 0;
      onProgress(0, length);
      return open().map((piece) {
        onProgress(done += piece.length, length);
        return piece;
      });
    }

    return _uploads.run(limits.maxConcurrentUpload, () async {
      final headers = {'content-type': type, 'accept': 'application/json'};
      final json = await _json('POST', url, headers: headers, body: body, length: length, abort: abort);
      return Uploaded(
        blobId: json['blobId']! as Id,
        type: json['type'] as String? ?? type,
        size: (json['size'] as num? ?? length).toInt(),
      );
    });
  }

  /// Downloads data. For something large, [open] gives the response to read piece by piece.
  Future<Uint8List> download(Id accountId, Id blobId, {OnProgress? onProgress, Future<void>? abort}) async {
    final response = await open(accountId, blobId, abort: abort);
    final total = response.contentLength;
    final bytes = BytesBuilder(copy: false);
    onProgress?.call(0, total);
    await for (final piece in response.stream) {
      bytes.add(piece);
      onProgress?.call(bytes.length, total);
    }
    return bytes.takeBytes();
  }

  /// The response of a download, its body not read yet; with [range], only those bytes: `'bytes=0-1023'`. Read its
  /// stream, or cancel it.
  Future<http.StreamedResponse> open(
    Id accountId,
    Id blobId, {
    String name = 'download',
    String type = 'application/octet-stream',
    String? range,
    Future<void>? abort,
  }) async {
    final values = {'accountId': accountId, 'blobId': blobId, 'name': name, 'type': type};
    final url = _own(_expand((await session()).downloadUrl, values));
    return _send('GET', url, headers: {'range': ?range}, abort: abort);
  }

  Future<List<List<Object?>>> _post(Json request, Future<void>? abort) async {
    final session = await this.session();
    final limits = session.limits;
    final calls = (request['methodCalls']! as List).length;
    if (calls > limits.maxCallsInRequest) throw LimitException('maxCallsInRequest', limits.maxCallsInRequest, calls);
    final body = utf8.encode(jsonEncode(request));
    if (body.length > limits.maxSizeRequest) {
      throw LimitException('maxSizeRequest', limits.maxSizeRequest, body.length);
    }
    return _requests.run(limits.maxConcurrentRequests, () async {
      final answer = await _json(
        'POST',
        _own(session.apiUrl),
        headers: const {'content-type': 'application/json', 'accept': 'application/json'},
        body: () => Stream.value(body),
        length: body.length,
        abort: abort,
      );
      return (answer['methodResponses']! as List).cast<List<Object?>>();
    });
  }

  Future<Json> _json(
    String method,
    Uri url, {
    Map<String, String> headers = const {'accept': 'application/json'},
    Stream<List<int>> Function()? body,
    int? length,
    Future<void>? abort,
  }) async {
    final response = await _send(method, url, headers: headers, body: body, length: length, abort: abort);
    final Object? json;
    try {
      json = jsonDecode(await response.stream.bytesToString());
    } on FormatException catch (error) {
      throw KernoidException.unreachable('it did not answer with JSON (${error.message})');
    } on http.RequestAbortedException {
      rethrow;
    } on http.ClientException catch (error) {
      throw KernoidException.unreachable(error);
    }
    return json is Json ? json : throw KernoidException.unreachable('it did not answer with a JSON object');
  }

  /// A URL the session gave: only the server the login is for gets it.
  Uri _own(String url) {
    final absolute = server.resolve(url);
    if (absolute.origin != server.origin) {
      throw StateError('the session names ${absolute.origin}, not ${server.origin}: the login is not sent there');
    }
    return absolute;
  }

  /// Sends a request with the login; once more if that was refused and could be renewed.
  Future<http.StreamedResponse> _send(
    String method,
    Uri url, {
    Map<String, String> headers = const {},
    Stream<List<int>> Function()? body,
    int? length,
    Future<void>? abort,
  }) async {
    Future<http.StreamedResponse> once(String authorization) async {
      final request = CuttableRequest(method, url, body: body?.call(), length: length, abortTrigger: abort)
        ..headers.addAll(headers)
        ..headers['authorization'] = authorization;
      try {
        final response = await _http.send(request);
        if (response.statusCode >= 200 && response.statusCode < 300) return response;
        final text = await response.stream.bytesToString();
        throw problemOf(response.statusCode, response.reasonPhrase, text, response.headers['retry-after']);
      } on KernoidException {
        rethrow;
      } on http.RequestAbortedException {
        rethrow;
      } on Exception catch (cause) {
        throw KernoidException.unreachable(cause);
      }
    }

    final authorization = await _auth.header();
    try {
      return await once(authorization);
    } on KernoidException catch (error) {
      if (error.status != 401 || !await _auth.refused(authorization)) rethrow;
      return once(await _auth.header());
    }
  }
}

/// The push stream's response (RFC 8620, 7.3).
Future<http.StreamedResponse> eventSource(
  JmapClient client, {
  required String types,
  required int ping,
  required String lastEventId,
  required Future<void> abort,
}) async {
  final template = (await client.session()).eventSourceUrl;
  final url = client._own(_expand(template, {'types': types, 'closeafter': 'no', 'ping': '$ping'}));
  final headers = {'accept': 'text/event-stream', if (lastEventId.isNotEmpty) 'last-event-id': lastEventId};
  return client._send('GET', url, headers: headers, abort: abort);
}

/// Pieces of 64 KiB, so that progress can be told.
Iterable<List<int>> _pieces(List<int> data) sync* {
  final bytes = data is Uint8List ? data : Uint8List.fromList(data);
  for (var from = 0; from < bytes.length; from += 65536) {
    yield Uint8List.sublistView(bytes, from, from + 65536 < bytes.length ? from + 65536 : bytes.length);
  }
}

/// A URI template of the session (RFC 6570, level 1).
String _expand(String template, Map<String, String> values) =>
    template.replaceAllMapped(RegExp(r'\{(\w+)\}'), (match) => Uri.encodeComponent(values[match[1]] ?? ''));
