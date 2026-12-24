// SPDX-License-Identifier: MIT
// kernoid's login in memory: discovery, keys, and a token endpoint that – like the real one – checks PKCE, replaces a
// refresh token at every use, and ends the login when one is used twice.
import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kernoid_sdk/kernoid_sdk.dart';

const issuer = 'https://login.example.org';

// An RSA key made for these tests and used nowhere else.
final _n = BigInt.parse(
  'c47de2c3cb1b6f092de7fe11e54a00d48055001c22cfa95d4a92a1298871491b449ebdc470a467724e6b34b59bfa49cc1540'
  '68f71ef7307c93c7c90915249ceeee33c45f4c2b4f4c0b5ad95d7c6d4284b53a15a98a394c9b154e407b8c62ec131285c150'
  'd75182f6cddd2304605bdbee514467254f907e98a8e4d39f281961af0b3523fc3f39c1429159ceef43bef78874688bd15dfd'
  '78346ae5eb2dd78c4ca2524992a01149981e4206b8d1b4a2a1d3c60a1cedb2b8b58083c73875081d208ff9ed9a79aacbacf3'
  'e9c7b5ab8bdd6f2fd7cf1503259284da9af19b74cdfbac61b73830033f0086a96850146dff7bb2fbc2499c1fcbf63599df25'
  'dc93d86b224f',
  radix: 16,
);
final _d = BigInt.parse(
  '23a4722df1f9d7fa624962dcfc2aa05bebab7f899b06f041ebf50d26eb892129c118ca7387bb4ac88151110ea06c96565ec4'
  '8045d3682373759b17ec7dd9565e40f742f7c66954c906864447a0fa70c681d93774b98e0b4756660b6c5ddad3d7e1d4416c'
  'd8a2008fa46828a1f298b71c53c184b44fea760c5b16a70c87c992de4c5c0f26cac67dfba605a941055c19de1de896cae93e'
  '97ed78b626ec28a787c516fb128cf856e466b30331828b4dbb82ceccd384d846ff7ad27159a86562ca449eb9dddaa3f7ec3b'
  'ee1e2ea79404eb2b3ff589b4dfaa105d47b0bdd766f3ee487bcabf84ad384c9355b640f4e5c712696ff9ac077afedd5b9fcc'
  '83549c69a801',
  radix: 16,
);

String encoded(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

List<int> _bytes(BigInt value) {
  final hex = value.toRadixString(16).padLeft(512, '0');
  return [for (var at = 0; at < 512; at += 2) int.parse(hex.substring(at, at + 2), radix: 16)];
}

/// RSASSA-PKCS1-v1_5 with SHA-256, for tests.
List<int> signed(List<int> message) {
  final info = '003031300d060960864801650304020105000420${sha256.convert(message)}';
  final block = '0001${info.padLeft(508, 'f')}';
  return _bytes(BigInt.parse(block, radix: 16).modPow(_d, _n));
}

final Map<String, Object?> jwk = {'kty': 'RSA', 'kid': 'k1', 'n': encoded(_bytes(_n)), 'e': 'AQAB'};

String idToken(Map<String, Object?> claims, {Map<String, Object?> header = const {'alg': 'RS256', 'kid': 'k1'}}) {
  final input = '${encoded(utf8.encode(jsonEncode(header)))}.${encoded(utf8.encode(jsonEncode(claims)))}';
  return '$input.${encoded(signed(ascii.encode(input)))}';
}

class FakeLogin {
  /// The authorization request the browser was sent to.
  Uri? asked;
  String sub = 'account-1';
  Map<String, Object?> claims = {};
  List<Map<String, Object?>> keys = [jwk];
  bool ended = false;
  String endsWith = 'invalid_grant';
  bool offline = false;
  int refreshes = 0;
  int expiresIn = 3600;
  final List<String> revoked = [];
  int _counter = 0;
  String _current = '';

  late final http.Client client = MockClient(_answer);

  /// Where the browser is sent back to when the person has logged in at [url].
  Uri accept(Uri url) {
    asked = url;
    final back = Uri.parse(url.queryParameters['redirect_uri']!);
    return back.replace(
      queryParameters: {...back.queryParameters, 'code': 'c', 'state': url.queryParameters['state'], 'iss': issuer},
    );
  }

  Future<http.Response> _answer(http.Request request) async {
    if (offline) throw http.ClientException('the network is gone');
    http.Response json(Object? body, [int status = 200]) => http.Response(jsonEncode(body), status);
    switch (request.url.path) {
      case '/.well-known/openid-configuration':
        return json({
          'issuer': issuer,
          'authorization_endpoint': '$issuer/authorize',
          'token_endpoint': '$issuer/token',
          'userinfo_endpoint': '$issuer/userinfo',
          'end_session_endpoint': '$issuer/end_session',
          'revocation_endpoint': '$issuer/revoke',
          'jwks_uri': '$issuer/keys',
        });
      case '/keys':
        return json({'keys': keys});
      case '/revoke':
        revoked.add(request.bodyFields['token']!);
        return http.Response('', 200);
      case '/token':
        final form = request.bodyFields;
        if (form['grant_type'] == 'refresh_token') {
          refreshes++;
          if (ended || form['refresh_token'] != _current) {
            ended = true;
            return json({'error': endsWith}, 400);
          }
        } else if (pkceChallenge(form['code_verifier']!) != asked!.queryParameters['code_challenge']) {
          return json({'error': 'invalid_grant', 'error_description': 'the code is not valid'}, 400);
        }
        _current = 'krt1.${++_counter}';
        final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
        return json({
          'access_token': 'kat1.$_counter',
          'refresh_token': _current,
          'expires_in': expiresIn,
          'scope': 'openid urn:kernoid:data',
          'id_token': idToken({
            'iss': issuer,
            'sub': sub,
            'aud': 'app',
            'iat': now,
            'exp': now + 3600,
            'nonce': asked!.queryParameters['nonce'],
            ...claims,
          }),
        });
    }
    return http.Response('', 404);
  }
}
