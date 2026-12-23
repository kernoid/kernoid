// SPDX-License-Identifier: MIT
// The SDK against a real kernoid: `ONLY=flutter scripts/client-check.sh` starts one and names it in the environment;
// without it these tests are skipped. The same as the TypeScript SDK's (kit/ts/test/server.test.ts).
@TestOn('vm')
// A debug build takes its time over passwords, and Basic sends one with every request.
@Timeout.factor(3)
library;

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:kernoid_sdk/kernoid_sdk.dart';

Matcher setError(String type) => throwsA(isA<SetException>().having((e) => e.type, 'type', type));
Matcher kernoidError(ErrorKind kind) => throwsA(isA<KernoidException>().having((e) => e.kind, 'kind', kind));

/// Not every system finds `<name>.localhost` by itself; a browser does.
http.Client localClient() => IOClient(
  HttpClient()
    ..connectionFactory = (url, proxyHost, proxyPort) =>
        Socket.startConnect(url.host.endsWith('.localhost') ? '127.0.0.1' : url.host, url.port),
);

Future<void> until(bool Function() met) async {
  final end = DateTime.now().add(const Duration(seconds: 10));
  while (!met()) {
    if (DateTime.now().isAfter(end)) fail('it did not happen in time');
    await Future<void>.delayed(const Duration(milliseconds: 20));
  }
}

void main() {
  final environment = Platform.environment;
  final address = environment['KERNOID_TEST_ADDRESS'] ?? '';
  final password = environment['KERNOID_TEST_PASSWORD'] ?? '';
  final carol = environment['KERNOID_TEST_SPACE_ADDRESS'] ?? '';
  final server = Uri.parse(environment['KERNOID_TEST_SERVER'] ?? 'http://localhost');
  final stamp = DateTime.now().millisecondsSinceEpoch.toRadixString(36);

  group('against kernoid', skip: !environment.containsKey('KERNOID_TEST_SERVER'), () {
    final web = localClient();
    final client = JmapClient(server: server, auth: Authorization.basic(address, password), httpClient: web);
    tearDownAll(web.close);

    test('reads the session and its limits', () async {
      final session = await client.session();
      expect(session.username, address);
      expect(session.limits.maxCallsInRequest, greaterThan(0));
      expect(await client.call('Core/echo', {'hello': 'world'}), {'hello': 'world'});
      await expectLater(client.account('urn:nothing'), throwsStateError);
    });

    test('refuses a wrong password', () async {
      // Not Alice's address: guesses at it would lock her out.
      final auth = Authorization.basic('nobody-$stamp@firma.test', 'wrong');
      final wrong = JmapClient(server: server, auth: auth, httpClient: web);
      await expectLater(wrong.session(), kernoidError(ErrorKind.unauthenticated));
    });

    test('keeps mail in step', () async {
      final account = await client.account(mailCapability);
      final box = await client.create(Mailbox.type, account, Mailbox.draft(name: 'SDK $stamp'));
      final emails = client.sync(
        Email.type,
        account,
        properties: ['subject', 'keywords', 'mailboxIds'],
        filter: EmailFilter(inMailbox: box.id),
        keeps: (email) => email.mailboxIds.contains(box.id),
      );
      final first = await emails.pull();
      expect([first.changed, first.removed, first.reset], [<Id>{}, <Id>{}, true]);

      final message =
          'From: a@x.example\r\nTo: $address\r\nSubject: Hello $stamp\r\nMessage-ID: <$stamp@x.example>\r\n\r\nHi!\r\n';
      final progress = <int>[];
      final upload = await client.upload(
        account,
        utf8.encode(message),
        type: 'message/rfc822',
        onProgress: (done, _) => progress.add(done),
      );
      expect(progress.last, message.length);
      final imported = await client.call(
        'Email/import',
        {
          'accountId': account,
          'emails': {
            'new': {
              'blobId': upload.blobId,
              'mailboxIds': {box.id: true},
            },
          },
        },
        using: [mailCapability],
      );
      final id = SetResult<Email>(imported).created['new']!.id;
      final second = await emails.pull();
      expect(
        [second.changed, second.removed, second.reset],
        [
          {id},
          <Id>{},
          false,
        ],
      );
      expect(emails.objects[id]!.subject, 'Hello $stamp');
      expect(emails.objects[id]!.keywords, isEmpty);

      final batch = client.batch();
      final query = batch.query(Email.type, account, filter: EmailFilter(inMailbox: box.id));
      final got = batch.get(
        Email.type,
        account,
        idsFrom: query.ref('/ids'),
        properties: ['textBody', 'bodyValues', 'blobId', 'header:Subject:asText'],
        args: {'fetchTextBodyValues': true},
      );
      await batch.send();
      final email = got.result.list.single;
      expect(email.text.trim(), 'Hi!');
      expect(email['header:Subject:asText'], 'Hello $stamp');
      expect(utf8.decode(await client.download(account, email.blobId!)), message);

      await client.update(Email.type, account, id, {r'keywords/$seen': true});
      await emails.pull();
      expect(emails.objects[id]!.keywords, {r'$seen'});

      await expectLater(client.destroy(Mailbox.type, account, box.id), setError('mailboxHasEmail'));
      await client.destroy(Email.type, account, id);
      final last = await emails.pull();
      expect(
        [last.changed, last.removed, last.reset],
        [
          <Id>{},
          {id},
          false,
        ],
      );
      await client.destroy(Mailbox.type, account, box.id);
      // A state the server never gave out.
      expect(await client.changes(Email.type, account, 'not-a-state'), isNull);
    });

    test('keeps calendars in step, and expands what recurs', () async {
      final account = await client.account(calendarsCapability);
      final calendar = await client.create(
        Calendar.type,
        account,
        Calendar.draft(name: 'SDK $stamp', color: '#0f7f52'),
      );
      final events = client.sync(CalendarEvent.type, account);
      await events.pull();
      final event = await client.create(
        CalendarEvent.type,
        account,
        CalendarEvent.draft(
          calendarId: calendar.id,
          title: 'Stand-up',
          start: '2027-01-04T09:00:00',
          timeZone: 'Europe/Berlin',
          duration: 'PT15M',
          recurrenceRule: RecurrenceRule('daily', count: 5),
        ),
      );
      final pulled = await events.pull();
      expect(
        [pulled.changed, pulled.reset],
        [
          {event.id},
          false,
        ],
      );
      final kept = events.objects[event.id]!;
      expect([kept.title, kept.utcStart, kept.recurrenceRule!.count], ['Stand-up', DateTime.utc(2027, 1, 4, 8), 5]);
      final days = await client.query(
        CalendarEvent.type,
        account,
        filter: CalendarEventFilter(
          inCalendar: calendar.id,
          after: DateTime.utc(2027, 1, 5),
          before: DateTime.utc(2027, 1, 8),
        ),
        args: {'expandRecurrences': true},
      );
      expect(days.ids, hasLength(3));
      final instance = (await client.get(CalendarEvent.type, account, ids: [days.ids.first])).list.single;
      expect([instance.baseEventId, instance.start], [event.id, '2027-01-05T09:00:00']);
      await expectLater(client.destroy(Calendar.type, account, calendar.id), setError('calendarHasEvent'));
      await client.destroy(Calendar.type, account, calendar.id, args: {'onDestroyRemoveEvents': true});
      expect((await events.pull()).removed, {event.id});
    });

    test('keeps contacts and files', () async {
      final contacts = await client.account(contactsCapability);
      final book = (await client.get(AddressBook.type, contacts)).list.first;
      final card = await client.create(
        ContactCard.type,
        contacts,
        ContactCard.draft(addressBookId: book.id, fullName: 'Ada $stamp', emails: ['$stamp@x.example']),
      );
      final found = await client.query(ContactCard.type, contacts, filter: ContactCardFilter(email: '$stamp@x'));
      expect(found.ids, [card.id]);
      final got = (await client.get(ContactCard.type, contacts, ids: found.ids)).list.single;
      expect(
        [got.fullName, got.emails],
        [
          'Ada $stamp',
          ['$stamp@x.example'],
        ],
      );
      await client.destroy(ContactCard.type, contacts, card.id);

      final files = await client.account(filesCapability);
      final folder = await client.create(FileNode.type, files, FileNode.directory(name: stamp));
      final upload = await client.upload(files, utf8.encode('content'), type: 'text/plain');
      final file = FileNode.file(name: 'a.txt', parentId: folder.id, blobId: upload.blobId);
      final node = await client.create(FileNode.type, files, file);
      await expectLater(
        client.create(FileNode.type, files, file),
        throwsA(isA<SetException>().having((e) => (e.type, e.existingId), 'why', ('alreadyExists', node.id))),
      );
      final part = await client.open(files, upload.blobId, range: 'bytes=0-2');
      expect(await part.stream.bytesToString(), 'con');
      await client.destroy(FileNode.type, files, folder.id, args: {'onDestroyRemoveChildren': true});
    });

    test('hears of changes', () async {
      final account = await client.account(mailCapability);
      final heard = <StateChange>[];
      final listener = client.listen(types: [Mailbox.type], onChange: heard.add);
      addTearDown(listener.close);
      // The current states come first.
      await until(() => heard.length == 1);
      final box = await client.create(Mailbox.type, account, Mailbox.draft(name: 'Push $stamp'));
      await until(() => heard.length == 2);
      expect(heard.last[account]!.keys, ['Mailbox']);
      await client.destroy(Mailbox.type, account, box.id);
    });

    /// kernoid's login for this machine's apps, with the person at the login UI played by the test.
    Future<AppLogin> appLogin(List<String> scopes, List<Uri> opened) async {
      // The application every instance has for kernoid's own apps, whose redirect URI is this machine, any port.
      final discovery =
          jsonDecode(await web.read(server.resolve('/.well-known/openid-configuration'))) as Map<String, Object?>;
      return AppLogin(
        issuer: server,
        clientId: discovery['kernoid_apps_client_id']! as String,
        redirectUri: Uri.parse('http://127.0.0.1/oauth'),
        scopes: scopes,
        store: LoginStore.memory(),
        httpClient: web,
        openBrowser: (url) async {
          opened.add(url);
          if (opened.length > 1) return;
          // The person at kernoid's login UI.
          final session = await web.post(
            server.resolve('/v1/sessions'),
            headers: {'content-type': 'application/json'},
            body: jsonEncode({'address': address, 'password': password}),
          );
          final token = (jsonDecode(session.body) as Map<String, Object?>)['token'];
          final toLogin = await web.send(http.Request('GET', url)..followRedirects = false);
          await toLogin.stream.drain<void>();
          final request = toLogin.headers['location']!.split('authRequest=')[1];
          final done = await web.post(
            server.resolve('/v1/auth-requests/$request'),
            headers: {'authorization': 'Bearer $token'},
          );
          final callback = (jsonDecode(done.body) as Map<String, Object?>)['callback_url']! as String;
          expect(await web.read(Uri.parse(callback)), contains('You are logged in.'));
        },
      );
    }

    test('logs an app in, renews its tokens and logs it out', () async {
      final opened = <Uri>[];
      final login = await appLogin(['profile', 'email', 'urn:kernoid:data'], opened);
      expect(await login.login(), isTrue);
      final info = await login.oidc.userinfo(await login.accessToken());
      expect([info['sub'], info['email']], [login.claims!.sub, address]);
      final app = JmapClient(server: server, auth: login, httpClient: web);
      expect((await app.session()).username, address);

      final first = await login.header();
      expect(await login.refused(first), isTrue);
      expect(await login.header(), isNot(first));
      expect((await app.session(refresh: true)).username, address);

      final last = await login.accessToken();
      await login.logout();
      expect(opened.last.path, endsWith('/end_session'));
      await expectLater(app.session(refresh: true), throwsA(isA<LoginRequiredException>()));
      final old = JmapClient(server: server, auth: Authorization.bearer(() => last), httpClient: web);
      await expectLater(old.session(), kernoidError(ErrorKind.unauthenticated));
    });

    test('keeps tasks in step, ticks one of a series off and finds them', () async {
      final account = await client.account(tasksCapability);
      final list = await client.create(TaskList.type, account, TaskList.draft(name: 'SDK $stamp', color: '#0f7f52'));
      final tasks = client.sync(
        Task.type,
        account,
        filter: TaskFilter(inTaskList: list.id),
        keeps: (task) => task.taskListIds.contains(list.id),
      );
      expect((await tasks.pull()).reset, isTrue);

      final parent = await client.create(Task.type, account, Task.draft(taskListId: list.id, title: 'Move house'));
      final child = await client.create(
        Task.type,
        account,
        Task.draft(
          taskListId: list.id,
          title: 'Pack boxes',
          due: '2027-01-08T18:00:00',
          timeZone: 'Europe/Berlin',
          alerts: {'a': CalendarAlert.offset('-PT15M', relativeTo: 'end')},
          more: {
            'relatedTo': {
              parent.uid: {
                'relation': {'parent': true},
              },
            },
          },
        ),
      );
      expect((await tasks.pull()).changed, {parent.id, child.id});
      final kept = tasks.objects[child.id]!;
      expect([kept.title, kept.due, kept.progress], ['Pack boxes', '2027-01-08T18:00:00', Progress.needsAction]);
      expect(kept.relatedTo.keys, [parent.uid]);
      expect(kept.alerts['a']!.trigger['offset'], '-PT15M');
      Future<List<Id>> find(Filter filter) async => (await client.query(Task.type, account, filter: filter)).ids;
      final below = {
        'relatedTo': {'uid': parent.uid, 'relation': 'parent'},
      };
      expect(await find(TaskFilter(inTaskList: list.id, more: below)), [child.id]);
      expect(await find(TaskFilter(uid: child.uid)), [child.id]);

      await client.update(Task.type, account, child.id, {'progress': Progress.completed});
      await tasks.pull();
      expect(tasks.objects[child.id]!.progress, Progress.completed);
      expect(await find(TaskFilter(inTaskList: list.id, progress: {Progress.needsAction})), [parent.id]);

      final water = await client.create(
        Task.type,
        account,
        Task.draft(
          taskListId: list.id,
          title: 'Water the plants',
          start: '2027-01-04T09:00:00',
          due: '2027-01-04T18:00:00',
          timeZone: 'Europe/Berlin',
          recurrenceRule: RecurrenceRule('daily'),
        ),
      );
      expect((await tasks.pull()).changed, {water.id});
      final days = await client.query(
        Task.type,
        account,
        filter: TaskFilter(
          inTaskList: list.id,
          title: 'water',
          after: '2027-01-05T00:00:00',
          before: '2027-01-08T00:00:00',
        ),
        args: {'expandRecurrences': true, 'timeZone': 'Europe/Berlin'},
      );
      expect(days.ids.toSet(), {
        for (final day in ['05', '06', '07']) '${water.id}_202701${day}T090000',
      });
      final second = '${water.id}_20270106T090000';
      await client.update(Task.type, account, second, {'progress': Progress.completed});
      final instance = (await client.get(Task.type, account, ids: [second])).list.single;
      expect(
        [instance.baseTaskId, instance.progress, instance.due],
        [water.id, Progress.completed, '2027-01-06T18:00:00'],
      );
      final series = (await client.get(Task.type, account, ids: [water.id])).list.single;
      expect(series.progress, Progress.needsAction);

      // Attached: uploaded, named, read by who may read the task, and taken away again.
      final minutes = utf8.encode('What we agreed on');
      final uploaded = await client.upload(account, minutes, type: 'text/plain');
      final link = CalendarLink.attachment(blobId: uploaded.blobId, title: 'Minutes.txt', contentType: uploaded.type);
      await client.update(Task.type, account, child.id, {
        'links': {'a': link},
      });
      Future<CalendarLink?> attached() async =>
          (await client.get(Task.type, account, ids: [child.id])).list.single.links['a'];
      final file = (await attached())!;
      expect((file.title, file.contentType, file.size), ('Minutes.txt', 'text/plain', minutes.length));
      expect(await client.download(account, file.blobId!), minutes);
      await client.update(Task.type, account, child.id, {'links/a': null});
      expect(await attached(), isNull);

      await expectLater(
        client.update(Task.type, account, child.id, {'percentComplete': 101}),
        throwsA(isA<SetException>().having((e) => e.properties, 'properties', ['percentComplete'])),
      );
      await expectLater(client.destroy(TaskList.type, account, list.id), setError('taskListHasTask'));
      await client.destroy(TaskList.type, account, list.id, args: {'onDestroyRemoveTasks': true});
      expect((await tasks.pull()).removed, {parent.id, child.id, water.id});
    });

    test('tells who shares a list what others did in it', () async {
      final account = await client.account(tasksCapability);
      final other = JmapClient(server: server, auth: Authorization.basic(carol, password), httpClient: web);
      final theirs = await other.account(tasksCapability);
      final draft = TaskList.draft(name: 'Shared $stamp', more: {'isSubscribed': true});
      final list = await client.create(TaskList.type, account, draft);
      await client.update(TaskList.type, account, list.id, {'shareWith/$theirs': TaskListRights.write});
      final shown = (await client.get(TaskList.type, account, ids: [list.id])).list.single;
      expect([shown.isSubscribed, shown.shareWith![theirs]!.mayWrite], [true, true]);
      final seen = (await other.get(TaskList.type, account, ids: [list.id])).list.single;
      expect([seen.myRights.mayWrite, seen.myRights.mayShare, seen.shareWith], [true, false, null]);
      final task = await other.create(Task.type, account, Task.draft(taskListId: list.id, title: 'From Carol'));
      final notes = (await client.get(TaskNotification.type, account)).list.where((one) => one.taskId == task.id);
      expect(
        [notes.single.change, notes.single.task.title, notes.single.changedBy],
        ['created', 'From Carol', 'Carol'],
      );
      await client.destroy(TaskNotification.type, account, notes.single.id);
      await client.destroy(TaskList.type, account, list.id, args: {'onDestroyRemoveTasks': true});
    });

    test('reaches only the tasks with their scope', () async {
      final login = await appLogin(['urn:kernoid:data:tasks'], []);
      expect(await login.login(), isTrue);
      expect(login.scopes, contains('urn:kernoid:data:tasks'));
      final app = JmapClient(server: server, auth: login, httpClient: web);
      final account = await app.account(tasksCapability);
      await expectLater(app.account(mailCapability), throwsStateError);
      final list = (await app.get(TaskList.type, account)).list.firstWhere((one) => one.isDefault);
      final task = await app.create(Task.type, account, Task.draft(taskListId: list.id, title: 'Scope $stamp'));
      await app.destroy(Task.type, account, task.id);
      await login.logout();
    });
  });
}
