// SPDX-License-Identifier: MIT
// The authorization code flow against a login in memory that signs ID tokens with a real RSA key.
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_sdk/kernoid_sdk.dart';
import 'package:kernoid_sdk/src/oidc.dart' show verifyRs256;

import 'fake_login.dart';

Matcher oidcError(String error, [String? about]) => throwsA(
  isA<OidcException>()
      .having((e) => e.error, 'error', error)
      .having((e) => e.description ?? '', 'description', contains(about ?? '')),
);

void main() {
  late FakeLogin kernoid;
  late OidcClient client;
  final redirect = Uri.parse('org.example.app:/login');

  setUp(() {
    kernoid = FakeLogin();
    client = OidcClient(
      issuer: Uri.parse('$issuer/'),
      clientId: 'app',
      scopes: ['profile'],
      httpClient: kernoid.client,
    );
  });

  test('PKCE matches RFC 7636, appendix B', () {
    expect(pkceChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'), 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
  });

  test('logs in with PKCE and verifies the ID token', () async {
    kernoid.claims = {'name': 'Alice'};
    final made = await client.authorizationRequest(
      redirectUri: redirect,
      prompt: 'login',
      maxAge: const Duration(minutes: 5),
      tenant: 't1',
      appState: '/inbox',
    );
    final query = made.url.queryParameters;
    expect(made.url.replace(query: '').toString(), '$issuer/authorize?');
    expect(query['scope'], 'openid profile urn:kernoid:tenant:id:t1');
    expect(query['code_challenge_method'], 'S256');
    expect(query['prompt'], 'login');
    expect(query['max_age'], '300');
    // Kept and read again, as over a page that was left.
    final request = AuthorizationRequest.fromJson(jsonDecode(jsonEncode(made)) as Json);
    final tokens = await client.handleCallback(kernoid.accept(made.url), request);
    expect(request.appState, '/inbox');
    expect(tokens.claims['name'], 'Alice');
    expect(tokens.claims.sub, 'account-1');
    expect(tokens.refreshToken, 'krt1.1');
    expect(Tokens.fromJson(jsonDecode(jsonEncode(tokens)) as Json).toJson(), tokens.toJson());
  });

  for (final (claims, about) in [
    ({'aud': 'other'}, 'another application'),
    ({'iss': 'https://evil.example'}, 'another issuer'),
    ({'exp': 1}, 'expired'),
    ({'nonce': 'wrong'}, 'nonce'),
    ({'sub': null}, 'nobody'),
  ]) {
    test('refuses an ID token: $about', () async {
      kernoid.claims = claims;
      final request = await client.authorizationRequest(redirectUri: redirect);
      await expectLater(
        client.handleCallback(kernoid.accept(request.url), request),
        oidcError('invalid_id_token', about),
      );
    });
  }

  test('refuses a callback that is not the answer to its request', () async {
    final request = await client.authorizationRequest(redirectUri: redirect);
    final callback = kernoid.accept(request.url);
    Uri but(Map<String, String> query) => callback.replace(queryParameters: {...callback.queryParameters, ...query});
    await expectLater(client.handleCallback(but({'state': 'x'}), request), oidcError('invalid_state'));
    await expectLater(client.handleCallback(but({'iss': 'https://evil'}), request), oidcError('invalid_issuer'));
    await expectLater(client.handleCallback(but({'error': 'access_denied'}), request), oidcError('access_denied'));
    final other = await client.authorizationRequest(redirectUri: redirect);
    await expectLater(
      client.handleCallback(callback.replace(queryParameters: {'code': 'c', 'state': other.state}), other),
      oidcError('invalid_grant', 'not valid'),
    );
  });

  test('refuses signatures that do not verify', () async {
    final claims = {'iss': issuer, 'aud': 'app', 'sub': 'a', 'exp': DateTime.now().millisecondsSinceEpoch ~/ 1000 + 60};
    final good = idToken(claims);
    expect((await client.verifyIdToken(good)).sub, 'a');
    final [header, payload, signature] = good.split('.');
    final forged = encoded(utf8.encode(jsonEncode({...claims, 'sub': 'b'})));
    await expectLater(client.verifyIdToken('$header.$forged.$signature'), oidcError('invalid_id_token', 'signature'));
    await expectLater(
      client.verifyIdToken('$header.$payload.${encoded(List.filled(256, 0))}'),
      oidcError('invalid_id_token', 'signature'),
    );
    await expectLater(client.verifyIdToken('$header.$payload.'), oidcError('invalid_id_token', 'signature'));
    for (final alg in ['none', 'HS256']) {
      final other = idToken(claims, header: {'alg': alg, 'kid': 'k1'});
      await expectLater(client.verifyIdToken(other), oidcError('invalid_id_token', 'algorithm'));
    }
    await expectLater(client.verifyIdToken('nonsense'), oidcError('invalid_id_token', 'not a JWT'));
  });

  test('the signature check takes no other key, length or number', () {
    final message = ascii.encode('hello');
    final n = base64Url.decode(base64Url.normalize(jwk['n']! as String)), e = base64Url.decode('AQAB');
    final good = base64Url.decode(base64.encode(signed(message)).replaceAll('+', '-').replaceAll('/', '_'));
    expect(verifyRs256(n, e, message, good), isTrue);
    expect(verifyRs256(n, e, ascii.encode('hellp'), good), isFalse);
    expect(verifyRs256(n, e, message, good.sublist(1)), isFalse);
    // The signature itself with an exponent of 1.
    expect(verifyRs256(n, base64Url.decode('AQ=='), message, good), isFalse);
    // The number plus the modulus is the same to the mathematics, not to RFC 8017.
    expect(verifyRs256(n, e, message, n), isFalse);
    expect(verifyRs256(n.sublist(0, 128), e, message, good.sublist(0, 128)), isFalse);
  });

  test('finds a key that was published later', () async {
    kernoid.keys = [];
    final token = idToken({
      'iss': issuer,
      'aud': ['app', 'other'],
      'sub': 'a',
      'exp': 9999999999,
    });
    await expectLater(client.verifyIdToken(token), oidcError('invalid_id_token', 'unknown key'));
    kernoid.keys = [jwk];
    expect((await client.verifyIdToken(token)).sub, 'a');
  });

  test('asks again after a failure, and only over HTTPS', () async {
    kernoid.offline = true;
    await expectLater(
      client.discover(),
      throwsA(isA<KernoidException>().having((e) => e.kind, 'kind', ErrorKind.unavailable)),
    );
    kernoid.offline = false;
    expect((await client.discover())['issuer'], issuer);
    expect(() => OidcClient(issuer: Uri.parse('http://login.example.org'), clientId: 'app'), throwsArgumentError);
    final other = OidcClient(
      issuer: Uri.parse('https://else.example.org'),
      clientId: 'app',
      httpClient: kernoid.client,
    );
    await expectLater(other.discover(), oidcError('invalid_issuer'));
  });

  test('builds the logout URL', () async {
    final url = await client.logoutUrl(idToken: 't', postLogoutRedirectUri: redirect);
    expect(url.path, '/end_session');
    expect(url.queryParameters, {
      'id_token_hint': 't',
      'client_id': 'app',
      'post_logout_redirect_uri': 'org.example.app:/login',
    });
  });
}
