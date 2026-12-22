// SPDX-License-Identifier: MIT
/// Build apps on [kernoid](https://kernoid.org): `AppLogin` logs people in, `JmapClient` reads and changes their mail,
/// calendars, contacts, files and tasks, keeps a copy in step and hears of changes. `OidcClient` is the login's
/// protocol alone.
library;

export 'src/app_login.dart';
export 'src/auth.dart';
export 'src/errors.dart' hide problemOf;
export 'src/jmap/calendars.dart';
export 'src/jmap/client.dart' hide eventSource;
export 'src/jmap/contacts.dart';
export 'src/jmap/files.dart';
export 'src/jmap/jscalendar.dart';
export 'src/jmap/mail.dart';
export 'src/jmap/push.dart' hide EventStreamParser, StreamEvent;
export 'src/jmap/sync.dart' hide changesSince;
export 'src/jmap/tasks.dart';
export 'src/jmap/types.dart' hide asSet, given, mapOf, setOf, strings;
export 'src/login_store.dart';
export 'src/oidc.dart' hide verifyRs256;
