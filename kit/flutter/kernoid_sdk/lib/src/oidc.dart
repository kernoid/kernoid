// SPDX-License-Identifier: MIT
// The login's protocol: OpenID Connect's authorization code flow with PKCE, as a public client (the app has no
// secret). The ID token is verified – signature against the instance's keys, issuer, audience, expiry, nonce – before
// its claims are trusted.
import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;

import 'errors.dart';
import 'jmap/types.dart';
import 'transport.dart';

/// The verified claims of an ID token.
extension type IdTokenClaims(Json json) implements Json {
  /// The account's id – the key to know the person by; addresses change.
  String get sub => json['sub']! as String;

  /// The instance.
  String get iss => json['iss']! as String;

  /// When the person logged in.
  DateTime? get authTime => switch (json['auth_time']) {
    final num seconds => DateTime.fromMillisecondsSinceEpoch(seconds.toInt() * 1000, isUtc: true),
    _ => null,
  };

  /// Project roles, if the application asserts them: role key → tenant id → tenant name.
  Map<String, Json> get projectRoles => mapOf(json['urn:kernoid:project:roles']);
}

/// What a login gives.
class Tokens {
  /// For requests to kernoid; lives an hour.
  final String accessToken;

  /// Says who logged in; already verified.
  final String idToken;

  /// For new tokens. It is replaced every time it is used, and one used twice ends the login.
  final String? refreshToken;

  /// When the access token expires.
  final DateTime expiresAt;

  /// The scopes that were granted, with spaces between.
  final String scope;

  /// The verified claims of the ID token.
  final IdTokenClaims claims;

  /// These tokens.
  const Tokens({
    required this.accessToken,
    required this.idToken,
    required this.refreshToken,
    required this.expiresAt,
    required this.scope,
    required this.claims,
  });

  /// Tokens kept with [toJson].
  factory Tokens.fromJson(Json json) => Tokens(
    accessToken: json['accessToken']! as String,
    idToken: json['idToken']! as String,
    refreshToken: json['refreshToken'] as String?,
    expiresAt: DateTime.fromMillisecondsSinceEpoch((json['expiresAt']! as num).toInt(), isUtc: true),
    scope: json['scope']! as String,
    claims: IdTokenClaims(json['claims']! as Json),
  );

  /// As JSON, to keep them. They are the login: keep them where a password would be kept.
  Json toJson() => {
    'accessToken': accessToken,
    'idToken': idToken,
    'refreshToken': refreshToken,
    'expiresAt': expiresAt.millisecondsSinceEpoch,
    'scope': scope,
    'claims': claims,
  };
}

/// A login on its way: the [url] to open in the browser, and what the callback is checked against.
class AuthorizationRequest {
  /// Where the person logs in.
  final Uri url;

  /// Where they come back.
  final Uri redirectUri;

  /// Comes back with the callback.
  final String state;

  /// Comes back in the ID token.
  final String nonce;

  /// Proves that who redeems the code began the login (PKCE).
  final String verifier;

  /// Kept for the app over the login.
  final String? appState;

  const AuthorizationRequest._(this.url, this.redirectUri, this.state, this.nonce, this.verifier, this.appState);

  /// A request kept with [toJson].
  factory AuthorizationRequest.fromJson(Json json) => AuthorizationRequest._(
    Uri.parse(json['url']! as String),
    Uri.parse(json['redirectUri']! as String),
    json['state']! as String,
    json['nonce']! as String,
    json['verifier']! as String,
    json['appState'] as String?,
  );

  /// As JSON, to keep it while the person is away.
  Json toJson() => {
    'url': '$url',
    'redirectUri': '$redirectUri',
    'state': state,
    'nonce': nonce,
    'verifier': verifier,
    'appState': appState,
  };
}

/// The PKCE challenge of a verifier: base64url(SHA-256(verifier)) (RFC 7636, S256).
String pkceChallenge(String verifier) => _encode(sha256.convert(ascii.encode(verifier)).bytes);

/// The login's protocol alone, for those who keep tokens themselves. An app takes `AppLogin`.
class OidcClient {
  /// The instance, `https://login.example.org`.
  final Uri issuer;

  /// The application's client id.
  final String clientId;

  /// What to ask for besides `openid`.
  final List<String> scopes;

  /// The clock difference to accept.
  final Duration leeway;

  final http.Client _http;
  final Random _random = Random.secure();
  Future<Json>? _discovery;
  Future<List<Json>>? _keys;

  /// A client of the instance at [issuer], which has to be `https` or this machine.
  OidcClient({
    required Uri issuer,
    required this.clientId,
    this.scopes = const [],
    this.leeway = const Duration(minutes: 1),
    http.Client? httpClient,
  }) : issuer = Uri.parse('$issuer'.replaceFirst(RegExp(r'/+$'), '')),
       _http = httpClient ?? http.Client() {
    if (!isSafe(issuer)) {
      throw ArgumentError.value(issuer, 'issuer', 'not HTTPS: the login would be readable on the way');
    }
  }

  /// The discovery document, fetched once.
  Future<Json> discover() => _discovery ??= _once(() async {
    final document = await _json(Uri.parse('$issuer/.well-known/openid-configuration'));
    if (document['issuer'] != '$issuer') {
      throw OidcException('invalid_issuer', 'it is ${document['issuer']}, not $issuer');
    }
    return document;
  }, () => _discovery = null);

  /// Forgets a failure: the next call asks again.
  Future<T> _once<T>(Future<T> Function() ask, void Function() forget) {
    final asked = ask();
    asked.then<void>((_) {}, onError: (Object _) => forget());
    return asked;
  }

  Future<Uri> _endpoint(String name) async {
    final url = Uri.parse((await discover())[name]! as String);
    return isSafe(url) ? url : throw OidcException('invalid_issuer', '$name is not HTTPS');
  }

  /// Begins a login: open its `url` in the system's browser, then give what comes back to [handleCallback].
  ///
  /// [prompt]: `login` forces a fresh login, `none` fails instead of showing one. [maxAge]: the login may be at most
  /// this old. [tenant]: only accounts of this tenant.
  Future<AuthorizationRequest> authorizationRequest({
    required Uri redirectUri,
    String? prompt,
    Duration? maxAge,
    String? tenant,
    String? appState,
  }) async {
    final endpoint = await _endpoint('authorization_endpoint');
    final state = _secret(), nonce = _secret(), verifier = _secret();
    final url = endpoint.replace(
      queryParameters: {
        ...endpoint.queryParameters,
        'response_type': 'code',
        'client_id': clientId,
        'redirect_uri': '$redirectUri',
        'scope': {'openid', ...scopes, if (tenant != null) 'urn:kernoid:tenant:id:$tenant'}.join(' '),
        'state': state,
        'nonce': nonce,
        'code_challenge': pkceChallenge(verifier),
        'code_challenge_method': 'S256',
        'prompt': ?prompt,
        'max_age': ?maxAge?.inSeconds.toString(),
      },
    );
    return AuthorizationRequest._(url, redirectUri, state, nonce, verifier, appState);
  }

  /// Completes a login: checks state and issuer, exchanges the code, verifies the ID token. Throws an [OidcException]
  /// if the login was declined.
  Future<Tokens> handleCallback(Uri callback, AuthorizationRequest request) async {
    final params = callback.queryParameters;
    if (params['state'] != request.state) {
      throw const OidcException('invalid_state', 'this callback was not expected');
    }
    if (params['iss'] case final from? when from != '$issuer') {
      throw const OidcException('invalid_issuer', 'the callback comes from another issuer');
    }
    if (params['error'] case final error?) throw OidcException(error, params['error_description']);
    final code = params['code'] ?? (throw const OidcException('invalid_request', 'the callback has no code'));
    return _tokens({
      'grant_type': 'authorization_code',
      'code': code,
      'redirect_uri': '${request.redirectUri}',
      'code_verifier': request.verifier,
    }, request.nonce);
  }

  /// New tokens for a refresh token; the refresh token is replaced – keep the new one.
  Future<Tokens> refresh(String refreshToken) =>
      _tokens({'grant_type': 'refresh_token', 'refresh_token': refreshToken}, null);

  /// What kernoid says about the person: with the scopes `profile` and `email` their `name` and `email`.
  Future<Json> userinfo(String accessToken) async =>
      _json(await _endpoint('userinfo_endpoint'), {'authorization': 'Bearer $accessToken'});

  /// Revokes a token – a refresh token together with every token of its login.
  Future<void> revoke(String token) async =>
      _form(await _endpoint('revocation_endpoint'), {'token': token, 'client_id': clientId});

  /// The URL that logs the person out at kernoid. With [postLogoutRedirectUri], registered at the application, they
  /// are sent back.
  Future<Uri> logoutUrl({required String idToken, Uri? postLogoutRedirectUri}) async {
    final endpoint = await _endpoint('end_session_endpoint');
    return endpoint.replace(
      queryParameters: {
        ...endpoint.queryParameters,
        'id_token_hint': idToken,
        'client_id': clientId,
        'post_logout_redirect_uri': ?postLogoutRedirectUri?.toString(),
      },
    );
  }

  /// Verifies an ID token's signature (RS256, against the instance's keys) and its claims.
  Future<IdTokenClaims> verifyIdToken(String idToken, {String? nonce}) async {
    Never refuse(String why) => throw OidcException('invalid_id_token', why);
    final parts = idToken.split('.');
    if (parts.length != 3) refuse('not a JWT');
    final Json header, claims;
    final Uint8List signature;
    try {
      header = jsonDecode(utf8.decode(_decode(parts[0]))) as Json;
      claims = jsonDecode(utf8.decode(_decode(parts[1]))) as Json;
      signature = _decode(parts[2]);
    } on FormatException {
      refuse('not a JWT');
    } on TypeError {
      refuse('not a JWT');
    }
    if (header['alg'] != 'RS256') refuse('unexpected algorithm ${header['alg']}');
    Future<Json?> key() async =>
        (await _jwks()).where((key) => key['kid'] == header['kid'] && key['kty'] == 'RSA').firstOrNull;
    var jwk = await key();
    if (jwk == null) {
      // A key published after the keys were fetched: fetch again once.
      _keys = null;
      jwk = await key();
    }
    if (jwk == null) refuse('signed with an unknown key');
    final modulus = _decode(jwk['n']! as String), exponent = _decode(jwk['e']! as String);
    if (!verifyRs256(modulus, exponent, ascii.encode('${parts[0]}.${parts[1]}'), signature)) {
      refuse('the signature is not valid');
    }
    final audience = claims['aud'];
    if (claims['iss'] != '$issuer') refuse('from another issuer');
    if (audience is List ? !audience.contains(clientId) : audience != clientId) refuse('for another application');
    final expiry = claims['exp'];
    final now = DateTime.now().millisecondsSinceEpoch / 1000;
    if (expiry is! num || expiry + leeway.inSeconds < now) refuse('expired');
    if (claims['sub'] is! String) refuse('it names nobody');
    if (nonce != null && claims['nonce'] != nonce) refuse('the nonce does not match');
    return IdTokenClaims(claims);
  }

  Future<List<Json>> _jwks() => _keys ??= _once(() async {
    final keys = (await _json(await _endpoint('jwks_uri')))['keys'];
    return keys is List ? keys.whereType<Json>().toList() : const [];
  }, () => _keys = null);

  Future<Tokens> _tokens(Map<String, String> fields, String? nonce) async {
    final answer = await _form(await _endpoint('token_endpoint'), {...fields, 'client_id': clientId});
    if (answer case {
      'access_token': final String accessToken,
      'id_token': final String idToken,
      'expires_in': final num seconds,
    }) {
      return Tokens(
        accessToken: accessToken,
        idToken: idToken,
        refreshToken: answer['refresh_token'] as String?,
        expiresAt: DateTime.now().toUtc().add(Duration(seconds: seconds.toInt())),
        scope: answer['scope'] as String? ?? '',
        claims: await verifyIdToken(idToken, nonce: nonce),
      );
    }
    throw const OidcException('invalid_response', 'the token answer is not complete');
  }

  Future<Json> _json(Uri url, [Map<String, String>? headers]) async =>
      _read(await _ask(() => _http.get(url, headers: headers)));

  Future<Json> _form(Uri url, Map<String, String> fields) async =>
      _read(await _ask(() => _http.post(url, body: fields)));

  Future<http.Response> _ask(Future<http.Response> Function() send) async {
    try {
      return await send();
    } on Exception catch (cause) {
      throw KernoidException.unreachable(cause);
    }
  }

  Json _read(http.Response response) {
    final text = utf8.decode(response.bodyBytes, allowMalformed: true);
    final ok = response.statusCode >= 200 && response.statusCode < 300;
    if (ok && text.isEmpty) return const {};
    Object? json;
    try {
      json = jsonDecode(text);
    } on FormatException {
      // Said below.
    }
    if (ok && json is Json) return json;
    if (!ok && response.statusCode < 500 && json is Json && json['error'] is String) {
      throw OidcException(json['error']! as String, json['error_description'] as String?);
    }
    if (ok) throw KernoidException.unreachable('it did not answer with JSON');
    throw problemOf(response.statusCode, response.reasonPhrase, text, response.headers['retry-after']);
  }

  String _secret() => _encode(List.generate(32, (_) => _random.nextInt(256)));
}

String _encode(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

Uint8List _decode(String text) => base64Url.decode(base64Url.normalize(text));

/// Whether [signature] is one of [message] by an RSA key: RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017, 8.2.2). A public
/// computation, on what everyone may know. The padding is not parsed but made anew and compared, as the RFC has it.
bool verifyRs256(Uint8List modulus, Uint8List exponent, List<int> message, Uint8List signature) {
  final n = _integer(modulus), e = _integer(exponent), s = _integer(signature);
  final length = (n.bitLength + 7) ~/ 8;
  if (n.bitLength < 2048 || n.bitLength > 8192 || n.isEven) return false;
  if (e < BigInt.from(3) || e.isEven || e.bitLength > 32) return false;
  if (signature.length != length || s >= n) return false;
  // The DigestInfo of SHA-256 in DER, without the hash.
  const digestInfo = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20, //
  ];
  final end = [...digestInfo, ...sha256.convert(message).bytes];
  final expected = [0, 1, for (var i = 0; i < length - end.length - 3; i++) 0xff, 0, ...end];
  return s.modPow(e, n) == _integer(expected);
}

BigInt _integer(List<int> bytes) => bytes.isEmpty
    ? BigInt.zero
    : BigInt.parse([for (final byte in bytes) byte.toRadixString(16).padLeft(2, '0')].join(), radix: 16);
