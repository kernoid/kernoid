// SPDX-License-Identifier: MIT
import 'dart:convert';

import 'jmap/types.dart';

/// An error as kernoid describes it (RFC 9457).
class Problem {
  /// A URI that names the kind of problem, or `about:blank`.
  final String type;

  /// The kind of problem in words.
  final String title;

  /// The HTTP status.
  final int status;

  /// What went wrong this time.
  final String? detail;

  /// Of a JMAP request over a limit (RFC 8620, 3.6.1): which one.
  final String? limit;

  /// With `urn:kernoid:problem:policy`: the rule of the administration that does not allow it, such as `links.allowed`.
  final String? policy;

  /// A problem of this kind.
  const Problem({
    this.type = 'about:blank',
    required this.title,
    required this.status,
    this.detail,
    this.limit,
    this.policy,
  });
}

/// What to do about a [KernoidException].
enum ErrorKind {
  /// A fresh login is needed: this one is too old for what was asked.
  loginRequired,

  /// A second factor is needed.
  mfaRequired,

  /// The application needs the person's consent.
  consentRequired,

  /// No valid login, or wrong credentials.
  unauthenticated,

  /// The login may not do this.
  forbidden,

  /// It is not there.
  notFound,

  /// It collides with something that is there.
  conflict,

  /// Wait for [KernoidException.retryAfter], then try again.
  tooManyAttempts,

  /// The request was wrong.
  badRequest,

  /// kernoid cannot be reached, or cannot answer now.
  unavailable,
}

/// A request to kernoid failed as a whole.
class KernoidException implements Exception {
  /// What the server said.
  final Problem problem;

  /// How long to wait, if the server said so.
  final Duration? retryAfter;

  /// A request failed with this problem.
  const KernoidException(this.problem, {this.retryAfter});

  /// No answer: the network, the server, or a browser's refusal to let the page read it.
  KernoidException.unreachable(Object cause)
    : this(Problem(title: 'Service Unavailable', status: 503, detail: 'kernoid cannot be reached: $cause'));

  /// The HTTP status; 503 if there was no answer.
  int get status => problem.status;

  /// What to do about it.
  ErrorKind get kind => switch ((problem.type, status)) {
    ('urn:kernoid:problem:login-required', _) => ErrorKind.loginRequired,
    ('urn:kernoid:problem:mfa-required', _) => ErrorKind.mfaRequired,
    ('urn:kernoid:problem:consent-required', _) => ErrorKind.consentRequired,
    (_, 401) => ErrorKind.unauthenticated,
    (_, 403) => ErrorKind.forbidden,
    (_, 404) => ErrorKind.notFound,
    (_, 409) => ErrorKind.conflict,
    (_, 429) => ErrorKind.tooManyAttempts,
    (_, >= 500) => ErrorKind.unavailable,
    _ => ErrorKind.badRequest,
  };

  @override
  String toString() => 'KernoidException: ${problem.detail ?? problem.title} ($status)';
}

/// The exception an HTTP answer describes: its problem details, or what its status says.
KernoidException problemOf(int status, String? reason, String body, String? retryAfter) {
  Object? json;
  try {
    json = jsonDecode(body);
  } on FormatException {
    // Not kernoid's words – a proxy's page, or nothing.
  }
  String? text(Object? value) => value is String ? value : null;
  final problem = json is Json && json['status'] is int
      ? Problem(
          type: text(json['type']) ?? 'about:blank',
          title: text(json['title']) ?? reason ?? 'Error',
          status: json['status']! as int,
          detail: text(json['detail']),
          limit: text(json['limit']),
          policy: text(json['policy']),
        )
      : Problem(title: reason == null || reason.isEmpty ? 'Error' : reason, status: status);
  final seconds = int.tryParse(retryAfter ?? '') ?? 0;
  return KernoidException(problem, retryAfter: seconds > 0 ? Duration(seconds: seconds) : null);
}

/// Nobody is logged in, or the login has ended: ask the person to log in.
class LoginRequiredException implements Exception {
  /// Why.
  final String message;

  /// What kernoid said when it ended the login, if it did.
  final OidcException? cause;

  /// A login is needed.
  const LoginRequiredException([this.message = 'nobody is logged in', this.cause]);

  @override
  String toString() => 'LoginRequiredException: $message';
}

/// An error of the login's protocol (OAuth), e.g. `access_denied` when the person said no.
class OidcException implements Exception {
  /// The error's code: `access_denied`, `invalid_grant`, `invalid_scope` …
  final String error;

  /// More about it.
  final String? description;

  /// The authorization server answered with this error.
  const OidcException(this.error, [this.description]);

  @override
  String toString() => 'OidcException: $error${description == null ? '' : ' – $description'}';
}

/// The server refused one method call (RFC 8620, 3.6.2). The other calls of its batch stand.
class MethodException implements Exception {
  /// The method: `Task/set`.
  final String method;

  /// Everything the server said about it.
  final Json details;

  /// [method] was refused.
  const MethodException(this.method, this.details);

  /// Why: `invalidArguments`, `stateMismatch`, `forbidden`, `unsupportedFilter`, `cannotCalculateChanges` …
  String get type => details['type'] is String ? details['type']! as String : 'serverFail';

  @override
  String toString() => 'MethodException: $method: $type${_description(details)}';
}

/// The server did not create, update or destroy one object (RFC 8620, 5.3).
class SetException implements Exception {
  /// The method: `Task/set`.
  final String method;

  /// The object's id, or the creation id.
  final Id id;

  /// Everything the server said about it.
  final Json details;

  /// The object [id] was refused.
  const SetException(this.method, this.id, this.details);

  /// Why: `invalidProperties`, `forbidden`, `notFound`, `overQuota`, `taskListHasTask` …
  String get type => details['type'] is String ? details['type']! as String : 'serverFail';

  /// The properties the server found invalid.
  List<String> get properties => strings(details['properties']);

  /// With `alreadyExists`: the object that is there.
  Id? get existingId => details['existingId'] as Id?;

  @override
  String toString() => 'SetException: $method: $type${_description(details)}';
}

String _description(Json details) => details['description'] is String ? ' – ${details['description']}' : '';

/// Not sent: it is over a limit the server announces in its session.
class LimitException implements Exception {
  /// The limit's name: `maxSizeUpload`, `maxCallsInRequest` …
  final String limit;

  /// The most the server takes.
  final int max;

  /// What it would have been.
  final int actual;

  /// [actual] is over [max].
  const LimitException(this.limit, this.max, this.actual);

  @override
  String toString() => "LimitException: $actual is over the server's $limit of $max";
}
