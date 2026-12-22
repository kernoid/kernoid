// SPDX-License-Identifier: MIT
import 'dart:async';
import 'dart:convert';

/// How requests to kernoid's data say who asks. An app others log in to passes its `AppLogin`; a program with a fixed
/// credential uses [Authorization.basic] or [Authorization.bearer].
abstract interface class Authorization {
  /// HTTP Basic with an address and an app password – for programs of one's own, not for apps others log in to.
  factory Authorization.basic(String address, String password) = _Basic;

  /// An access token, asked for anew before each request.
  factory Authorization.bearer(FutureOr<String> Function() token) = _Bearer;

  /// The `Authorization` header's value for the next request.
  Future<String> header();

  /// The server answered 401 to this value: true if there is a new one, and the request is worth repeating.
  Future<bool> refused(String header);
}

class _Basic implements Authorization {
  final String _value;

  _Basic(String address, String password) : _value = 'Basic ${base64Encode(utf8.encode('$address:$password'))}';

  @override
  Future<String> header() async => _value;

  @override
  Future<bool> refused(String header) async => false;
}

class _Bearer implements Authorization {
  final FutureOr<String> Function() _token;

  _Bearer(this._token);

  @override
  Future<String> header() async => 'Bearer ${await _token()}';

  @override
  Future<bool> refused(String header) async => await this.header() != header;
}
