// SPDX-License-Identifier: MIT
// Keeping a copy up to date (RFC 8620, 5.2): what changed since a state – over as many pages as the server makes of it –
// and, where the server cannot say, everything anew.
import 'dart:async';
import 'dart:collection';

import '../errors.dart';
import 'client.dart';
import 'types.dart';

/// What changed in a type between two states. An id is in one of the lists only.
class Changes {
  /// New objects.
  final Set<Id> created;

  /// Changed objects.
  final Set<Id> updated;

  /// Objects that are gone.
  final Set<Id> destroyed;

  /// The state after it.
  final String newState;

  /// These changes.
  const Changes({required this.created, required this.updated, required this.destroyed, required this.newState});
}

/// All pages of the changes since [since], or null if the server cannot say.
Future<Changes?> changesSince<T extends JmapObject>(
  JmapClient client,
  DataType<T> type,
  Id accountId,
  String since,
) async {
  final created = <Id>{}, updated = <Id>{}, destroyed = <Id>{};
  var state = since;
  while (true) {
    final batch = client.batch();
    final call = batch.changes(type, accountId, state);
    await batch.send();
    final ChangesResult page;
    try {
      page = call.result;
    } on MethodException catch (error) {
      if (error.type == 'cannotCalculateChanges') return null;
      rethrow;
    }
    for (final id in page.created) {
      destroyed.remove(id);
      created.add(id);
    }
    updated.addAll(page.updated.where((id) => !created.contains(id)));
    for (final id in page.destroyed) {
      updated.remove(id);
      // Created and destroyed since: nobody here has heard of it. Said all the same – it does no harm.
      created.remove(id);
      destroyed.add(id);
    }
    if (!page.hasMoreChanges) {
      return Changes(created: created, updated: updated, destroyed: destroyed, newState: page.newState);
    }
    // A server that has more but does not move on would keep us here forever.
    if (page.newState == state) return null;
    state = page.newState;
  }
}

/// What a [Synced.pull] did to the copy.
class Pulled {
  /// New or changed objects.
  final Set<Id> changed;

  /// Objects no longer here.
  final Set<Id> removed;

  /// Everything was fetched anew: the first time, or because the server could not say what changed.
  final bool reset;

  /// This was done.
  const Pulled({required this.changed, required this.removed, required this.reset});

  @override
  String toString() => 'Pulled(changed: $changed, removed: $removed, reset: $reset)';
}

/// How often a first load asks again for the ids because objects came or went between two pages of them.
const _restarts = 5;

/// The objects of one type in one account, as they were at [state]. [pull] brings them up to date; call it on a push
/// (`JmapClient.listen`) and after changes of one's own. Calls that overlap are run one after the other.
class Synced<T extends JmapObject> {
  final JmapClient _client;

  /// The type.
  final DataType<T> type;

  /// The account.
  final Id accountId;

  final List<String>? _properties;
  final Json _args;
  final Filter? _filter;
  final bool Function(T)? _keeps;
  final Map<Id, T> _objects = {};
  final _pulls = StreamController<Pulled>.broadcast();
  String? _state;
  Future<void> _running = Future.value();
  Future<Pulled>? _queued;

  /// Made by `JmapClient.sync`.
  Synced(this._client, this.type, this.accountId, {this._properties, this._args = const {}, this._filter, this._keeps});

  /// The objects by id, in no order.
  late final Map<Id, T> objects = UnmodifiableMapView(_objects);

  /// What the copy is at; null before the first [pull] or [restore].
  String? get state => _state;

  /// Every [pull] that changed something. A `StreamBuilder` on it redraws a widget.
  Stream<Pulled> get onChange => _pulls.stream;

  /// Ends [onChange]. The copy stays as it is.
  void close() => unawaited(_pulls.close());

  /// Brings the copy up to date; the first time, fetches it. Fails without having changed anything.
  Future<Pulled> pull() {
    // One that waits has not asked yet: it will see what this call is about, too.
    if (_queued case final queued?) return queued;
    final next = _running.then((_) {
      _queued = null;
      return _run();
    });
    _running = next.then<void>((_) {}, onError: (Object _) {});
    return _queued = next;
  }

  /// The copy as data, to keep over a restart; null before there is one. It is the person's data in plain: remove it
  /// when they log out.
  Json? snapshot() => _state == null
      ? null
      : {
          'state': _state,
          'objects': [..._objects.values],
        };

  /// Starts from a copy kept before; the next [pull] fetches only what changed since.
  void restore(Json snapshot) {
    _objects
      ..clear()
      ..addEntries(type.list(snapshot['objects']).map((object) => MapEntry(object.id, object)));
    _state = snapshot['state']! as String;
  }

  Future<Pulled> _run() async {
    final state = _state;
    final changes = state == null ? null : await _client.changes(type, accountId, state);
    final pulled = changes == null ? await _fetchAll() : await _apply(changes);
    if (!_pulls.isClosed && (pulled.reset || pulled.changed.isNotEmpty || pulled.removed.isNotEmpty)) {
      _pulls.add(pulled);
    }
    return pulled;
  }

  Future<Pulled> _apply(Changes changes) async {
    final wanted = [...changes.created, ...changes.updated];
    final found = {for (final object in await _get(wanted)) object.id: object};
    final changed = <Id>{}, removed = <Id>{};
    for (final id in [...wanted, ...changes.destroyed]) {
      final object = found[id];
      if (object != null && _isKept(object)) {
        _objects[id] = object;
        changed.add(id);
      } else if (_objects.remove(id) != null) {
        removed.add(id);
      }
    }
    _state = changes.newState;
    return Pulled(changed: changed, removed: removed, reset: false);
  }

  Future<Pulled> _fetchAll() async {
    // The state first: what changes while the objects are fetched comes with the changes since it.
    final first = await _client.get(
      type,
      accountId,
      ids: type.queried ? const [] : null,
      properties: _properties,
      args: _args,
    );
    final list = type.queried ? await _get(await _allIds()) : first.list;
    final before = _objects.keys.toSet();
    _objects
      ..clear()
      ..addEntries(list.where(_isKept).map((object) => MapEntry(object.id, object)));
    _state = first.state;
    final now = _objects.keys.toSet();
    return Pulled(changed: now, removed: before.difference(now), reset: true);
  }

  Future<List<Id>> _allIds() async {
    final ids = <Id>{};
    for (var attempt = 0; ; attempt++) {
      String? queryState;
      var position = 0;
      var moved = false;
      while (true) {
        final page = await _client.query(type, accountId, filter: _filter, position: position);
        ids.addAll(page.ids);
        // Something came or went between two pages: ids may have slipped from the next page to the last.
        moved |= queryState != null && page.queryState != queryState;
        queryState = page.queryState;
        position += page.ids.length;
        // Without a `limit` in the answer the server gave all there is (RFC 8620, 5.5).
        if (page.ids.isEmpty || page.limit == null) break;
      }
      if (!moved || attempt >= _restarts) return ids.toList();
    }
  }

  Future<List<T>> _get(List<Id> ids) async {
    final max = (await _client.session()).limits.maxObjectsInGet;
    return [
      for (var from = 0; from < ids.length; from += max)
        ...(await _client.get(
          type,
          accountId,
          ids: ids.sublist(from, from + max < ids.length ? from + max : ids.length),
          properties: _properties,
          args: _args,
        )).list,
    ];
  }

  bool _isKept(T object) => _keeps?.call(object) ?? true;
}
