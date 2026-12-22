// SPDX-License-Identifier: MIT
// Hearing of changes (RFC 8620, 7.3): the server's event stream. Broken connections are made again, each time after a
// longer wait; the server then says the current states first, so that nothing is missed.
import 'dart:async';
import 'dart:convert';
import 'dart:math';

import '../errors.dart';
import 'client.dart';
import 'types.dart';

/// By account the types that changed – `Task` – with their new states.
typedef StateChange = Map<Id, Map<String, String>>;

/// What a [PushListener] is doing.
enum PushStatus {
  /// Making a connection.
  connecting,

  /// Listening.
  open,

  /// Waiting to connect again after an error.
  waiting,

  /// Closed for good: by `close`, or because the login is gone.
  closed,
}

/// The server is asked for a ping this often (seconds). One that stays away means the connection is dead.
const _ping = 60;
const _firstWait = Duration(seconds: 1);
const _longestWait = Duration(minutes: 1);

/// An event of an event stream.
typedef StreamEvent = ({String event, String data});

/// Reads the event stream format (WHATWG HTML, 9.2.6), piece by piece as it arrives.
class EventStreamParser {
  String _rest = '';
  String _event = '';
  final List<String> _data = [];
  bool _started = false;

  /// The last id the server gave.
  String lastEventId = '';

  /// How long the server wants to be left alone after a break.
  Duration? retry;

  /// The events that [text] completes.
  List<StreamEvent> push(String text) {
    final events = <StreamEvent>[];
    var buffer = _rest + text;
    if (!_started && buffer.isNotEmpty) {
      _started = true;
      if (buffer.startsWith('\ufeff')) buffer = buffer.substring(1);
    }
    var at = 0;
    while (true) {
      final end = buffer.indexOf(RegExp(r'[\r\n]'), at);
      // A CR at the very end may be half of a CRLF.
      if (end < 0 || (buffer[end] == '\r' && end == buffer.length - 1)) break;
      final line = buffer.substring(at, end);
      at = end + (buffer.startsWith('\r\n', end) ? 2 : 1);
      if (line.isNotEmpty) {
        _field(line);
      } else {
        if (_data.isNotEmpty) events.add((event: _event.isEmpty ? 'message' : _event, data: _data.join('\n')));
        _event = '';
        _data.clear();
      }
    }
    _rest = buffer.substring(at);
    return events;
  }

  void _field(String line) {
    final colon = line.indexOf(':');
    if (colon == 0) return;
    final name = colon < 0 ? line : line.substring(0, colon);
    var value = colon < 0 ? '' : line.substring(colon + 1);
    if (value.startsWith(' ')) value = value.substring(1);
    switch (name) {
      case 'event':
        _event = value;
      case 'data':
        _data.add(value);
      case 'id' when !value.contains('\u0000'):
        lastEventId = value;
      case 'retry' when RegExp(r'^\d{1,9}$').hasMatch(value):
        retry = Duration(milliseconds: int.parse(value));
    }
  }
}

/// Hears of changes until [close], or until the login is gone; made by `JmapClient.listen`.
class PushListener {
  final JmapClient _client;
  final List<String>? _types;
  final void Function(StateChange) _onChange;
  final void Function(Json)? _onAlert;
  final void Function(PushStatus, Object?)? _onStatus;
  final Map<(Id, String), String> _known = {};
  final _random = Random();
  String _lastEventId = '';
  Duration? _retry;
  int _failures = 0;
  bool _closed = false;
  void Function()? _wake;
  void Function()? _hangUp;

  /// Made by `JmapClient.listen`.
  PushListener(this._client, {this._types, required this._onChange, this._onAlert, this._onStatus}) {
    unawaited(_run());
  }

  /// Stops listening.
  void close() {
    _closed = true;
    _wake?.call();
    _hangUp?.call();
  }

  /// Connects anew at once. To call when the app comes back to the front: phones cut the connections of apps in the
  /// background without telling them.
  void reconnect() {
    _failures = 0;
    _wake?.call();
    _hangUp?.call();
  }

  Future<void> _run() async {
    // Not before the caller has the listener in hand.
    await null;
    Object? reason;
    while (!_closed) {
      _onStatus?.call(PushStatus.connecting, null);
      Object? error;
      var again = false;
      try {
        again = await _connect();
      } on Exception catch (caught) {
        error = caught;
      }
      if (_closed) break;
      if (error is LoginRequiredException || error is KernoidException && error.status == 401) {
        reason = error;
        break;
      }
      if (again) continue;
      _onStatus?.call(PushStatus.waiting, error);
      await _wait(error);
    }
    _closed = true;
    _onStatus?.call(PushStatus.closed, reason);
  }

  /// One connection, from the request to its end. True if it was ended here, by [reconnect].
  Future<bool> _connect() async {
    final abort = Completer<void>();
    // The end of the connection: true if it was cut here, false if the server ended it.
    final end = Completer<bool>();
    void finish(bool cut) {
      if (!end.isCompleted) end.complete(cut);
    }

    void fail(Object error) {
      if (!end.isCompleted) end.completeError(error);
    }

    _hangUp = () => finish(true);
    Timer? watch;
    var interval = _ping;
    void heard() {
      watch?.cancel();
      watch = Timer(
        Duration(milliseconds: interval * 2500),
        () => fail(KernoidException.unreachable('the server fell silent')),
      );
    }

    StreamSubscription<String>? subscription;
    heard();
    // An error nobody waits for yet is no stray one.
    end.future.ignore();
    // Alerts of tasks are a type of their own, asked for by whoever has something to do with them.
    final types = _types == null || _types.isEmpty ? '*' : {..._types, if (_onAlert != null) 'TaskAlert'}.join(',');
    final opening = eventSource(_client, types: types, ping: _ping, lastEventId: _lastEventId, abort: abort.future);
    try {
      final response = await Future.any([opening, end.future.then((_) => null)]);
      if (response == null) {
        // Cut before it was open: nobody reads what comes.
        opening.then((late) => late.stream.listen(null).cancel()).ignore();
        return true;
      }
      _onStatus?.call(PushStatus.open, null);
      final parser = EventStreamParser();
      subscription = response.stream
          .transform(const Utf8Decoder(allowMalformed: true))
          .listen(
            (text) {
              if (end.isCompleted) return;
              for (final event in parser.push(text)) {
                // Not on connecting: a server that accepts and hangs up at once is to be left alone for longer, too.
                _failures = 0;
                if (event.event == 'ping') {
                  final asked = _parsed(event.data)?['interval'];
                  if (asked is num && asked > 0) interval = asked.ceil();
                } else {
                  _deliver(event);
                }
              }
              if (parser.lastEventId.isNotEmpty) _lastEventId = parser.lastEventId;
              _retry = parser.retry ?? _retry;
              heard();
            },
            onError: (Object error) => fail(error is Exception ? error : KernoidException.unreachable(error)),
            onDone: () => finish(false),
            cancelOnError: true,
          );
      return await end.future;
    } finally {
      watch?.cancel();
      _hangUp = null;
      if (!abort.isCompleted) abort.complete();
      unawaited(subscription?.cancel());
    }
  }

  void _deliver(StreamEvent event) {
    final data = _parsed(event.data);
    if (data == null) return;
    if (event.event == 'taskAlert') return _onAlert?.call(data);
    final states = data['changed'];
    if (event.event != 'state' || states is! Json) return;
    final changed = <Id, Map<String, String>>{};
    for (final MapEntry(key: account, value: types) in states.entries) {
      if (types is! Json) continue;
      for (final MapEntry(key: type, value: state) in types.entries) {
        if (state is! String || !(_types?.contains(type) ?? true) || _known[(account, type)] == state) continue;
        _known[(account, type)] = state;
        (changed[account] ??= {})[type] = state;
      }
    }
    if (changed.isNotEmpty) _onChange(changed);
  }

  Future<void> _wait(Object? error) async {
    final asked = error is KernoidException ? error.retryAfter ?? Duration.zero : Duration.zero;
    final base = (_retry ?? _firstWait) * pow(2, min(_failures, 16));
    _failures++;
    // Spread out, so that a restarted server is not met by everyone at once.
    final spread = (base < _longestWait ? base : _longestWait) * (0.5 + _random.nextDouble() / 2);
    final woken = Completer<void>();
    _wake = () {
      if (!woken.isCompleted) woken.complete();
    };
    final timer = Timer(asked > spread ? asked : spread, _wake!);
    await woken.future;
    timer.cancel();
    _wake = null;
  }
}

Json? _parsed(String text) {
  try {
    final value = jsonDecode(text);
    return value is Json ? value : null;
  } on FormatException {
    return null;
  }
}
