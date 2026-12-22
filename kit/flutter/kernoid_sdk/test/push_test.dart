// SPDX-License-Identifier: MIT
// Push over a streamed response, against kernoid in memory and with a clock of the test's own.
import 'package:fake_async/fake_async.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_sdk/kernoid_sdk.dart';
import 'package:kernoid_sdk/src/jmap/push.dart' show EventStreamParser, StreamEvent;
import 'package:kernoid_sdk/testing.dart';

class NoLogin implements Authorization {
  @override
  Future<String> header() async => throw const LoginRequiredException();
  @override
  Future<bool> refused(String header) async => false;
}

void main() {
  test("the event stream's format is read however it is cut", () {
    const text =
        '\ufeff: hello\r\nid: 7\r\nevent: state\r\ndata: {"a":\r\ndata:1}\r\n\r\nretry: 500\n\ndata\n\nevent: x\n\n';
    for (final size in [1, 2, 3, 1000]) {
      final parser = EventStreamParser();
      final events = <StreamEvent>[
        for (var at = 0; at < text.length; at += size)
          ...parser.push(text.substring(at, at + size < text.length ? at + size : text.length)),
      ];
      expect(events, [(event: 'state', data: '{"a":\n1}'), (event: 'message', data: '')]);
      expect(parser.lastEventId, '7');
      expect(parser.retry, const Duration(milliseconds: 500));
    }
  });

  group('a listener', () {
    late FakeKernoid kernoid;
    late List<StateChange> heard;
    late List<PushStatus> statuses;

    void timed(void Function(FakeAsync time) body) => FakeAsync().run((time) {
      kernoid = FakeKernoid();
      heard = [];
      statuses = [];
      body(time);
    });
    PushListener listen({List<DataType<JmapObject>>? types, Authorization? auth}) => kernoid
        .connect(auth: auth)
        .listen(types: types, onChange: heard.add, onStatus: (status, _) => statuses.add(status));
    void put(Id id) => kernoid.putObject('Task', {
      'id': id,
      'title': id,
      'taskListIds': {'l1': true},
    });
    const soon = Duration(milliseconds: 100);

    test('hears the current states, then each change of its types', () {
      timed((time) {
        final listener = listen(types: [Task.type]);
        time.elapse(soon);
        expect(kernoid.listening, 1);
        kernoid.putObject('TaskList', {'id': 'l2', 'name': 'Other'});
        put('t1');
        time.elapse(soon);
        expect(heard, hasLength(1));
        put('t2');
        time.elapse(soon);
        expect(heard, hasLength(2));
        expect(heard[1]['a1']!.keys, ['Task']);
        listener.close();
        time.elapse(soon);
      });
    });

    test('is told of the alerts of tasks when it wants them', () {
      timed((time) {
        final asked = <String?>[];
        kernoid.intercept = (request) {
          if (request.url.path == '/jmap/eventsource') asked.add(request.url.queryParameters['types']);
          return null;
        };
        final without = listen(types: [Task.type]);
        time.elapse(soon);
        without.close();
        time.elapse(soon);
        final alerts = <Json>[];
        final listener = kernoid.connect().listen(types: [Task.type], onChange: heard.add, onAlert: alerts.add);
        time.elapse(soon);
        expect(asked, ['Task', 'Task,TaskAlert']);
        kernoid.sendEvent('event: taskAlert\ndata: {"@type":"TaskAlert","taskId":"t1","alertId":"x"}\n\n');
        time.elapse(soon);
        expect(alerts.single['taskId'], 't1');
        listener.close();
        time.elapse(soon);
      });
    });

    test('connects again after a break and hears what it missed', () {
      timed((time) {
        final listener = listen();
        time.elapse(soon);
        expect(heard, hasLength(1));
        kernoid.offline = true;
        put('t1');
        time.elapse(const Duration(seconds: 10));
        expect(statuses.last, PushStatus.waiting);
        expect(heard, hasLength(1));
        kernoid.offline = false;
        time.elapse(const Duration(minutes: 1));
        expect(heard, hasLength(2));
        expect(heard[1]['a1']!.keys, ['Task']);
        listener.close();
        time.elapse(soon);
      });
    });

    test('waits longer each time, and not at all when the app comes back', () {
      timed((time) {
        kernoid.offline = true;
        final listener = listen();
        time.elapse(const Duration(minutes: 5));
        final tries = kernoid.requests.length;
        expect(tries, inExclusiveRange(8, 20));
        kernoid.offline = false;
        listener.reconnect();
        time.elapse(soon);
        expect(kernoid.listening, 1);
        // A connection that is there is made anew.
        listener.reconnect();
        time.elapse(soon);
        expect(kernoid.listening, 1);
        expect(statuses.skip(statuses.length - 3), [PushStatus.open, PushStatus.connecting, PushStatus.open]);
        listener.close();
        time.elapse(soon);
      });
    });

    test('gives up a connection that fell silent', () {
      timed((time) {
        final listener = listen();
        time.elapse(soon);
        kernoid.sendEvent('event: ping\ndata: {"@type":"Ping","interval":30}\n\n');
        time.elapse(const Duration(seconds: 70));
        expect(kernoid.listening, 1);
        expect(statuses, [PushStatus.connecting, PushStatus.open]);
        time.elapse(const Duration(seconds: 10));
        expect(statuses.skip(2), [PushStatus.waiting, PushStatus.connecting, PushStatus.open]);
        expect(kernoid.listening, 1);
        listener.close();
        time.elapse(soon);
      });
    });

    test('closes when told to, and when the login is gone', () {
      timed((time) {
        final listener = listen();
        time.elapse(soon);
        listener.close();
        time.elapse(soon);
        expect(statuses.last, PushStatus.closed);
        expect(kernoid.listening, 0);

        statuses.clear();
        listen(auth: NoLogin());
        time.elapse(const Duration(hours: 1));
        expect(statuses, [PushStatus.connecting, PushStatus.closed]);

        // Closed before it was connected.
        statuses.clear();
        listen().close();
        time.elapse(const Duration(hours: 1));
        expect(statuses.last, PushStatus.closed);
        expect(kernoid.listening, 0);
        expect(time.pendingTimers, isEmpty);
      });
    });
  });
}
