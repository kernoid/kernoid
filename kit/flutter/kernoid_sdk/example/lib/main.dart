// SPDX-License-Identifier: MIT
// The start of the app: who is it, and where are their tasks.
import 'package:kernoid_sdk/kernoid_sdk.dart';
import 'package:kernoid_sdk/testing.dart';
import 'package:material_ui/material_ui.dart';

import 'store.dart';
import 'view.dart';

// Given with `--dart-define` or, all at once, `--dart-define-from-file=kernoid.json`. Neither is a secret.
const server = String.fromEnvironment('KERNOID');
const clientId = String.fromEnvironment('CLIENT_ID');
const demo = bool.fromEnvironment('DEMO');

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(
    MaterialApp(
      title: 'To do',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(colorSchemeSeed: const Color(0xFF0F7F52)),
      darkTheme: ThemeData(colorSchemeSeed: const Color(0xFF3DDC97), brightness: Brightness.dark),
      home: demo ? const Demo() : const Start(),
    ),
  );
}

/// Finds the login and shows the tasks of whoever it is.
class Start extends StatefulWidget {
  const Start({super.key});

  @override
  State<Start> createState() => _StartState();
}

class _StartState extends State<Start> {
  AppLogin? _login;
  JmapClient? _client;
  TodoStore? _store;
  String? _message;
  bool _busy = true;
  bool _waiting = false;

  @override
  void initState() {
    super.initState();
    _start();
  }

  Future<void> _start() async {
    if (server.isEmpty || clientId.isEmpty) {
      return setState(() => _message = 'Say which kernoid to use: --dart-define=KERNOID=… --dart-define=CLIENT_ID=…');
    }
    final login = _login = AppLogin(
      issuer: Uri.parse(server),
      clientId: clientId,
      // On Android it has to be the application id; android/app/build.gradle.kts and ios/ and macos/ name the same.
      scheme: 'org.example.todo',
      // Tasks, and nothing else of what the person has at kernoid.
      scopes: ['urn:kernoid:data:tasks'],
    );
    // The login may end while the app is open: a new password, a logout elsewhere, a long absence.
    login.onChange.listen((loggedIn) {
      if (!loggedIn) _close('Your login has ended.');
    });
    await _try(login.start);
  }

  /// Logs in one way or the other, then opens the tasks.
  Future<void> _try(Future<Object?> Function() login) async {
    setState(() => _busy = true);
    try {
      await login();
      if (_login!.loggedIn) await _open();
    } on OidcException catch (error) {
      // "No" at kernoid is an answer, too.
      _message = error.error == 'access_denied' ? 'You did not log in.' : '$error';
    } catch (error) {
      _message = 'Your tasks cannot be opened: $error';
    }
    if (mounted) setState(() => _busy = false);
  }

  Future<void> _open() async {
    final client = JmapClient(server: Uri.parse(server), auth: _login!);
    try {
      _store = TodoStore(client, await client.account(tasksCapability))..open();
      _client = client;
      _message = null;
    } catch (_) {
      client.close();
      rethrow;
    }
  }

  void _close(String message) {
    _store?.dispose();
    _client?.close();
    if (!mounted) return;
    setState(() {
      _store = null;
      _client = null;
      _message = message;
    });
  }

  Future<void> _logIn() async {
    // The browser is in front now. On Linux and Windows nobody can tell when it is closed: the person says so.
    setState(() => _waiting = true);
    await _try(_login!.login);
    if (mounted) setState(() => _waiting = false);
  }

  Future<void> _logOut() async {
    try {
      await _login!.logout();
    } catch (error) {
      // Logged out here all the same.
    }
    if (mounted) setState(() => _message = 'You are logged out.');
  }

  @override
  void dispose() {
    _store?.dispose();
    _client?.close();
    _login?.close();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (_store case final store?) return TodoPage(store: store, onLogout: _logOut);
    // Logged in, but the tasks did not open.
    final stuck = _login?.loggedIn == true && !_busy;
    return WelcomePage(
      message: _message ?? 'Your tasks are kept at kernoid.',
      onLogin: _login == null || _busy ? null : _logIn,
      onRetry: stuck ? () => _try(() async => null) : null,
      onLogout: stuck ? _logOut : null,
      onCancel: _waiting ? () => _login!.cancel() : null,
    );
  }
}

/// The app on a kernoid in memory, to look at it without a server.
class Demo extends StatefulWidget {
  const Demo({super.key});

  @override
  State<Demo> createState() => _DemoState();
}

class _DemoState extends State<Demo> {
  final kernoid = FakeKernoid();
  late final store = TodoStore(kernoid.connect(), kernoid.account)..open();

  @override
  void initState() {
    super.initState();
    for (final (index, title) in ['Buy milk', 'Read the documentation', 'Build an app'].indexed) {
      kernoid.putObject('Task', {
        'id': 'demo$index',
        'title': title,
        'taskListIds': {'l1': true},
        'sortOrder': index,
        if (index == 0) 'progress': 'completed',
      });
    }
  }

  @override
  void dispose() {
    store.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) =>
      TodoPage(store: store, onOffline: () => setState(() => kernoid.offline = !kernoid.offline));
}
