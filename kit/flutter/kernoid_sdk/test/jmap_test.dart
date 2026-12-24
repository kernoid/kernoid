// SPDX-License-Identifier: MIT
// The JMAP client against kernoid in memory.
import 'dart:async';
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:kernoid_sdk/kernoid_sdk.dart';
import 'package:kernoid_sdk/testing.dart';

class Login implements Authorization {
  String token;
  final String? renewed;
  final List<String> refusals = [];

  Login(this.token, [this.renewed]);

  @override
  Future<String> header() async => 'Bearer $token';

  @override
  Future<bool> refused(String header) async {
    refusals.add(header);
    token = renewed ?? token;
    return true;
  }
}

Matcher kernoidError(ErrorKind kind) => throwsA(isA<KernoidException>().having((e) => e.kind, 'kind', kind));
Matcher setError(String type) => throwsA(isA<SetException>().having((e) => e.type, 'type', type));

void main() {
  late FakeKernoid kernoid;
  late JmapClient client;
  const account = 'a1';

  void put(Id id, [Json more = const {}]) => kernoid.putObject('Task', {
    'id': id,
    'title': id,
    'taskListIds': {'l1': true},
    ...more,
  });

  setUp(() {
    kernoid = FakeKernoid();
    client = kernoid.connect();
  });

  group('requests', () {
    test('fetch the session once and find the account', () async {
      expect(await client.account(tasksCapability), account);
      final session = await client.session();
      expect(session.accounts[account]!.name, 'ada@example.org');
      expect(kernoid.requests, ['GET /.well-known/jmap']);
      await expectLater(client.account('urn:nothing'), throwsStateError);
    });

    test('ask for the session again after a failure', () async {
      kernoid.offline = true;
      await expectLater(client.session(), kernoidError(ErrorKind.unavailable));
      kernoid.offline = false;
      expect((await client.session()).username, 'ada@example.org');
    });

    test('are refused by the fake as by kernoid', () async {
      Matcher wrong(String property) =>
          throwsA(isA<SetException>().having((e) => e.properties, 'properties', [property]));
      final tasks = {
        'taskListIds': {'l1': true},
        'title': 5,
      };
      await expectLater(client.create(Task.type, account, Task(tasks)), wrong('title'));
      TaskList shared(Json rights) => TaskList({
        'name': 'x',
        'shareWith': {'p1': rights},
      });
      await expectLater(client.create(TaskList.type, account, shared({'mayReadItems': true})), wrong('shareWith'));
      await client.create(TaskList.type, account, shared({'mayReadItems': true, 'mayUpdatePrivate': true}));
    });

    test('for tasks are filtered and sorted as kernoid does', () async {
      put('t1', {'uid': 'u1', 'description': 'Buy oat milk', 'due': '2026-12-24T18:00:00', 'priority': 10});
      put('t2', {
        'uid': 'u2',
        'start': '2026-12-26T09:00:00',
        'priority': 9,
        'relatedTo': {
          'u1': {
            'relation': {'parent': true},
          },
        },
      });
      put('t3', {
        'uid': 'u3',
        'kernoid:external': {
          'p1': {'id': '42'},
        },
        'relatedTo': {'u1': <String, Object?>{}},
      });
      Future<Object?> ids(Json filter, {String by = 'id', bool ascending = true}) async {
        final answer = await client.call('Task/query', {
          'accountId': account,
          'filter': filter,
          'sort': [
            {'property': by, 'isAscending': ascending},
          ],
        });
        return answer['ids'];
      }

      Json related(String uid, [String? relation]) => {
        'relatedTo': {'uid': uid, 'relation': ?relation},
      };
      expect(await ids(related('u1')), ['t2', 't3']);
      expect(await ids(related('u1', 'parent')), ['t2']);
      expect(await ids(related('u1', 'depends-on')), isEmpty);
      expect(await ids(related('u2')), isEmpty);
      expect(await ids({'uid': 'u1'}), ['t1']);
      expect(await ids({'description': 'milk oat'}), ['t1']);
      expect(
        await ids({
          'external': {'program': 'p1', 'id': '42'},
        }),
        ['t3'],
      );
      expect(await ids({'after': '2026-12-25T00:00:00'}), ['t2']);
      expect(await ids({'before': '2026-12-25T00:00:00Z'}), ['t1']);
      // Numbers as numbers, and what has none last either way.
      expect(await ids({}, by: 'priority'), ['t2', 't1', 't3']);
      expect(await ids({}, by: 'priority', ascending: false), ['t1', 't2', 't3']);
    });

    test('carry several calls with references, each result with its type', () async {
      put('t1', {'due': '2026-12-24T18:00:00'});
      put('t2', {'progress': 'completed'});
      final batch = client.batch();
      final query = batch.query(Task.type, account, filter: TaskFilter(progress: {Progress.needsAction}));
      final got = batch.get(Task.type, account, idsFrom: query.ref('/ids'), properties: ['title', 'due']);
      expect(() => got.result, throwsStateError);
      await batch.send();
      final Task task = got.result.list.single;
      expect((task.id, task.title, task.due), ('t1', 't1', '2026-12-24T18:00:00'));
      expect(task, {'id': 't1', 'title': 't1', 'due': '2026-12-24T18:00:00'});
      expect(kernoid.requests.where((request) => request.endsWith('/api')), hasLength(1));
      await expectLater(batch.send(), throwsStateError);
    });

    test('name the capabilities their methods need, and those asked for', () async {
      Object? using;
      kernoid.intercept = (request) {
        if (request.url.path == '/jmap/api') using = request.headers['content-type'];
        return null;
      };
      await client.query(Task.type, account, sort: const [Sort('due')]);
      expect(using, 'application/json');
      await expectLater(
        client.call('Core/echo', {}, using: ['urn:unknown']),
        throwsA(
          isA<KernoidException>().having((e) => e.problem.type, 'type', 'urn:ietf:params:jmap:error:unknownCapability'),
        ),
      );
    });

    test("throw a refused call's error only when its result is read", () async {
      final batch = client.batch();
      final wrong = batch.query(Task.type, account, sort: const [Sort('colour')]);
      final right = batch.get(TaskList.type, account);
      await batch.send();
      expect(wrong.error, isA<MethodException>());
      expect(() => wrong.result, throwsA(isA<MethodException>().having((e) => e.type, 'type', 'unsupportedSort')));
      expect(right.result.list.map((list) => list.name), ['Tasks']);
      expect(right.result.list.single.myRights.mayWrite, isTrue);
    });

    test('create, change and destroy one object, or say why not', () async {
      final made = await client.create(
        Task.type,
        account,
        Task.draft(
          taskListId: 'l1',
          title: 'Milk',
          due: localDateTime(DateTime(2026, 12, 24, 18)),
          timeZone: 'Europe/Berlin',
          recurrenceRule: RecurrenceRule('weekly', byDay: ['th']),
          alerts: {'a': CalendarAlert.offset('-PT15M', relativeTo: 'end')},
          participants: {
            'p': CalendarParticipant(email: 'bob@example.org', roles: {'required'}),
          },
        ),
      );
      expect(made.uid, isNotEmpty);
      final path = patchPath(['keywords', 'a/b']);
      await expectLater(client.update(Task.type, account, made.id, {path: true}), setError('invalidPatch'));
      await client.update(Task.type, account, made.id, {
        'progress': Progress.completed,
        'keywords': {'home': true},
      });
      await client.update(Task.type, account, made.id, {path: true, 'keywords/home': null});
      final task = (await client.get(Task.type, account, ids: [made.id])).list.single;
      expect(
        [task.progress, task.keywords, task.due],
        [
          Progress.completed,
          {'a/b'},
          '2026-12-24T18:00:00',
        ],
      );
      expect(task.recurrenceRule!.frequency, 'weekly');
      expect(task.alerts['a']!.trigger['offset'], '-PT15M');
      expect(task.participants['p']!.roles, {'required'});
      await expectLater(
        client.update(Task.type, account, made.id, {'taskListIds': <String, Object?>{}}),
        throwsA(isA<SetException>().having((e) => e.properties, 'properties', ['taskListIds'])),
      );
      await expectLater(client.destroy(TaskList.type, account, 'l1'), setError('taskListHasTask'));
      await client.destroy(Task.type, account, made.id);
      await expectLater(client.destroy(Task.type, account, made.id), setError('notFound'));
      await expectLater(client.create(TaskList.type, account, TaskList.draft(name: '')), setError('invalidProperties'));
    });

    test("keep to the server's limits", () async {
      Matcher over(String limit) => throwsA(isA<LimitException>().having((e) => e.limit, 'limit', limit));
      kernoid.limits['maxCallsInRequest'] = 2;
      final batch = client.batch();
      for (var i = 0; i < 3; i++) {
        batch.call('Core/echo', {'i': i});
      }
      await expectLater(batch.send(), over('maxCallsInRequest'));
      kernoid.limits['maxSizeRequest'] = 100;
      await expectLater(kernoid.connect().call('Core/echo', {'text': 'x' * 100}), over('maxSizeRequest'));
      kernoid.limits['maxSizeUpload'] = 3;
      await expectLater(kernoid.connect().upload(account, utf8.encode('four')), over('maxSizeUpload'));
      expect(kernoid.requests.toSet(), {'GET /.well-known/jmap'});
    });

    test('run no more at a time than the server allows', () async {
      kernoid.limits['maxConcurrentRequests'] = 2;
      await client.session();
      await Future.wait([
        for (var i = 0; i < 9; i++) client.call('Core/echo', {'i': i}),
      ]);
      expect(kernoid.most, 2);
      // One that fails makes room, too.
      kernoid.offline = true;
      final failed = [
        for (var i = 0; i < 5; i++) client.call('Core/echo', {'i': i}),
      ];
      for (final one in failed) {
        await expectLater(one, kernoidError(ErrorKind.unavailable));
      }
      kernoid.offline = false;
      expect(await client.call('Core/echo', {'i': 1}), {'i': 1});
    });
  });

  group('the login', () {
    test('is renewed once when refused', () async {
      final login = Login('old', 'good');
      await kernoid.connect(auth: login).session();
      expect(login.refusals, ['Bearer old']);
    });

    test('is not tried again for ever', () async {
      await expectLater(kernoid.connect(auth: Login('bad')).session(), kernoidError(ErrorKind.unauthenticated));
      expect(kernoid.requests, hasLength(2));
    });

    test('goes to its own server only, and not over plain HTTP', () async {
      kernoid.intercept = (request) async {
        if (request.url.path != '/.well-known/jmap') return null;
        kernoid.intercept = null;
        final own = await kernoid.get(request.url, headers: request.headers);
        return FakeKernoid.json({...jsonDecode(own.body) as Json, 'apiUrl': 'https://elsewhere.test/jmap'});
      };
      await expectLater(client.call('Core/echo', {}), throwsStateError);
      expect(kernoid.requests, isNot(contains('POST /jmap')));
      JmapClient at(String url) => JmapClient(server: Uri.parse(url), auth: Login('good'));
      expect(() => at('http://kernoid.test'), throwsArgumentError);
      at('http://localhost:8080').close();
      at('http://kernoid.localhost').close();
    });

    test('is what the two simple ones say', () async {
      expect(await Authorization.basic('ada@example.org', 'ä:b').header(), 'Basic YWRhQGV4YW1wbGUub3JnOsOkOmI=');
      expect(await Authorization.bearer(() => 't').header(), 'Bearer t');
      expect(await Authorization.bearer(() => 't').refused('Bearer t'), isFalse);
    });
  });

  group('data', () {
    test('go up and come down with progress', () async {
      final seen = <(int, int?)>[];
      void onProgress(int done, int? total) => seen.add((done, total));
      final data = List.generate(100000, (i) => i % 256);
      final up = await client.upload(account, data, type: 'text/plain', onProgress: onProgress);
      expect((up.type, up.size), ('text/plain', 100000));
      expect(seen, [(0, 100000), (65536, 100000), (100000, 100000)]);
      seen.clear();
      expect(await client.download(account, up.blobId, onProgress: onProgress), data);
      expect((seen.first, seen.last), ((0, 100000), (100000, 100000)));
      final part = await client.open(account, up.blobId, range: 'bytes=1-3');
      expect(await part.stream.toBytes(), [1, 2, 3]);
      await expectLater(client.download(account, 'none'), kernoidError(ErrorKind.notFound));
    });

    test('are read anew when the login had to be renewed', () async {
      var opened = 0;
      final login = Login('good', 'new');
      final client = kernoid.connect(auth: login);
      await client.session();
      kernoid.authorization = 'Bearer new';
      final up = await client.uploadStream(account, () {
        opened++;
        return Stream.value(utf8.encode('hello'));
      }, 5);
      expect((up.size, opened), (5, 2));
    });

    test('stop when told to', () async {
      final stop = Completer<void>();
      await client.session();
      final upload = client.upload(account, [1, 2, 3], abort: stop.future);
      stop.complete();
      await expectLater(upload, throwsA(isA<http.RequestAbortedException>()));
    });
  });

  group('a synchronised copy', () {
    test('fetches everything, in as many pages as it takes', () async {
      kernoid
        ..limits['maxObjectsInGet'] = 3
        ..idsPerPage = 4;
      for (var i = 0; i < 10; i++) {
        put('t$i');
      }
      final tasks = client.sync(Task.type, account);
      expect((await tasks.pull()).reset, isTrue);
      expect(tasks.objects, hasLength(10));
    });

    test('then only what changed, over every page of changes', () async {
      ['t1', 't2', 't3'].forEach(put);
      final tasks = client.sync(Task.type, account);
      await tasks.pull();
      final heard = <Pulled>[];
      tasks.onChange.listen(heard.add);
      kernoid.changesPerPage = 1;
      put('t1', {'title': 'new'});
      put('t4');
      put('t4', {'title': 'newer'});
      kernoid.removeObject('Task', 't2');
      put('t5');
      kernoid.removeObject('Task', 't5');
      kernoid.calls.clear();
      final pulled = await tasks.pull();
      expect(
        [pulled.changed, pulled.removed, pulled.reset],
        [
          {'t4', 't1'},
          {'t2'},
          false,
        ],
      );
      expect(tasks.objects.keys.toSet(), {'t1', 't3', 't4'});
      expect(tasks.objects['t4']!.title, 'newer');
      expect(kernoid.calls.where((call) => call.$1 == 'Task/changes'), hasLength(6));
      expect(kernoid.calls.where((call) => call.$1 == 'Task/get'), hasLength(1));
      final nothing = await tasks.pull();
      expect([nothing.changed, nothing.removed, nothing.reset], [<Id>{}, <Id>{}, false]);
      expect(heard, [pulled]);
      expect(() => tasks.objects.clear(), throwsUnsupportedError);
    });

    test('starts over when the server cannot say what changed', () async {
      put('t1');
      final tasks = client.sync(Task.type, account);
      await tasks.pull();
      kernoid.removeObject('Task', 't1');
      put('t2');
      kernoid.forgetChanges();
      expect(await client.changes(Task.type, account, tasks.state!), isNull);
      final pulled = await tasks.pull();
      expect(
        [pulled.changed, pulled.removed, pulled.reset],
        [
          {'t2'},
          {'t1'},
          true,
        ],
      );
    });

    test('holds only the objects asked for', () async {
      put('open');
      put('done', {'progress': 'completed'});
      final open = client.sync(
        Task.type,
        account,
        filter: TaskFilter(progress: {Progress.needsAction}),
        keeps: (task) => task.progress == Progress.needsAction,
      );
      await open.pull();
      expect(open.objects.keys, ['open']);
      put('open', {'progress': 'completed'});
      put('done', {'progress': 'needs-action'});
      final pulled = await open.pull();
      expect(
        [pulled.changed, pulled.removed],
        [
          {'done'},
          {'open'},
        ],
      );
      expect(() => client.sync(Task.type, account, filter: TaskFilter(text: 'x')), throwsArgumentError);
    });

    test('goes on from a snapshot, and is as it was after a failure', () async {
      put('t1');
      final first = client.sync(Task.type, account);
      expect(first.snapshot(), isNull);
      await first.pull();
      final kept = jsonEncode(first.snapshot());
      put('t2');
      final second = client.sync(Task.type, account)..restore(jsonDecode(kept) as Json);
      kernoid.offline = true;
      await expectLater(second.pull(), kernoidError(ErrorKind.unavailable));
      expect(second.objects.keys, ['t1']);
      kernoid.offline = false;
      final pulled = await second.pull();
      expect(
        [pulled.changed, pulled.reset],
        [
          {'t2'},
          false,
        ],
      );
    });

    test('runs pulls that overlap one after the other, and no more than needed', () async {
      final lists = client.sync(TaskList.type, account);
      await Future.wait([lists.pull(), lists.pull(), lists.pull()]);
      expect(kernoid.calls, hasLength(1));
      final asked = Completer<void>();
      kernoid.intercept = (_) {
        if (!asked.isCompleted) asked.complete();
        return null;
      };
      final running = lists.pull();
      await asked.future;
      await Future.wait([running, lists.pull(), lists.pull()]);
      expect(kernoid.calls, hasLength(3));
    });
  });

  test("a task's progress is its own, or what its participants say", () {
    Progress of(List<String> all) => Task({
      'participants': {
        for (final (i, progress) in all.indexed) 'p$i': {if (progress.isNotEmpty) 'progress': progress},
      },
    }).progress;
    expect(Task({}).progress, Progress.needsAction);
    expect(Task({'progress': 'cancelled'}).progress, Progress.cancelled);
    expect(of(['completed', 'completed']), Progress.completed);
    expect(of(['completed', 'failed']), Progress.failed);
    expect(of(['in-process', 'completed']), Progress.inProcess);
    expect(of(['', 'completed']), Progress.needsAction);
  });

  test('invitations need an account with mail', () {
    const own = {'name': 'a', 'isPersonal': true, 'accountCapabilities': <String, Object?>{}};
    final session = JmapSession({
      'accounts': {
        'none': own,
        'mail': {
          ...own,
          'accountCapabilities': {mailCapability: <String, Object?>{}},
        },
        'shared': {...own, 'isPersonal': false},
      },
    });
    expect(['none', 'mail', 'shared'].map(session.canInvite), [false, true, true]);
  });
}
