// SPDX-License-Identifier: AGPL-3.0-or-later
//! The authorization code flow against PostgreSQL; set `DATABASE_URL` as for the other crates' tests.

use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use kernoid_accounts::{
    Address, DomainName, Identity, IdentityError, InstanceInfo, role::Principal, session::ClientMeta,
};
use kernoid_codec::base64::URL_SAFE_NO_PAD;
use kernoid_passport::{
    Answer, AuthorizeRequest, Authorized, EndSessionRequest, Oidc, OidcError, ROLES_CLAIM, ROLES_SCOPE, TokenRequest,
    application::{AppOptions, ApplicationUpdate, ClientSecret, Kind, NewApplication, TokenFormat},
    keys::KeyState,
};
use kernoid_store::events::{AggregateId, EventStore, Expected, NewEvent};
use kernoid_store::{MainKeys, crypto::Key};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CALLBACK: &str = "https://app.firma.de/callback";
const LOGGED_OUT: &str = "https://app.firma.de/logged-out";

struct Setup {
    oidc: Oidc,
    identity: Identity,
    instance: InstanceInfo,
    tenant: Uuid,
    project: Uuid,
    /// A confidential application and its secret.
    app: Uuid,
    secret: String,
    /// A session of alice@firma.de.
    session: String,
}

fn domain(name: &str) -> DomainName {
    DomainName::parse(name).unwrap()
}

async fn setup(pool: &PgPool, main: Key) -> Setup {
    let events = EventStore::new(pool.clone());
    let identity = Identity::new(events.clone());
    let oidc = Oidc::new(events, MainKeys::new(main, Vec::new()), "https");
    let id = identity.add_instance("Firma", &domain("login.firma.de"), "test").await.unwrap();
    let tenant = identity.add_tenant(id, "Firma", "test").await.unwrap();
    identity.add_tenant_domain(id, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.trust_tenant_domain(id, tenant, &domain("firma.de"), "test").await.unwrap();
    let alice =
        identity.add_account(tenant, &Address::parse("alice@firma.de").unwrap(), "Alice", "test").await.unwrap();
    identity.set_password(alice, PASSWORD, "test").await.unwrap();
    let session = identity.create_session(id, "alice@firma.de", PASSWORD, None, &ClientMeta::default()).await.unwrap();
    let project = identity.add_project(tenant, "Project", "test").await.unwrap();
    let (app, secret) = oidc
        .add_application(
            tenant,
            project,
            "App",
            Kind::Confidential,
            &[CALLBACK.to_owned()],
            &[LOGGED_OUT.to_owned()],
            "test",
        )
        .await
        .unwrap();
    let instance = identity.instance_by_host("login.firma.de").await.unwrap().unwrap();
    Setup { oidc, identity, instance, tenant, project, app, secret: secret.unwrap(), session: session.token }
}

fn challenge() -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()))
}

fn authorize_request(client: Uuid, scope: &str) -> AuthorizeRequest {
    AuthorizeRequest {
        response_type: Some("code".into()),
        client_id: Some(client.to_string()),
        redirect_uri: Some(CALLBACK.into()),
        scope: Some(scope.into()),
        state: Some("xyz".into()),
        nonce: Some("n-0S6_WzA2Mj".into()),
        code_challenge: Some(challenge()),
        code_challenge_method: Some("S256".into()),
        prompt: None,
        max_age: None,
    }
}

fn query(url: &str) -> std::collections::HashMap<String, String> {
    url::Url::parse(url).unwrap().query_pairs().into_owned().collect()
}

/// The person agreed to what the application asks for.
const CONSENT: Answer = Answer { consent: true, confirmed: false };
/// The person confirmed a login whose answer goes to a program on their device.
const CONFIRMED: Answer = Answer { consent: false, confirmed: true };

/// Runs authorize and finish; returns the code.
async fn code(setup: &Setup, scope: &str) -> String {
    let Authorized::Login { auth_request, url } =
        setup.oidc.authorize(&setup.instance, &authorize_request(setup.app, scope)).await.unwrap()
    else {
        panic!("expected a login")
    };
    assert_eq!(url, format!("https://login.firma.de/login?authRequest={auth_request}"));
    let callback = setup.oidc.finish(&setup.instance, &auth_request, &setup.session, Answer::default()).await.unwrap();
    assert!(callback.starts_with(CALLBACK));
    let params = query(&callback);
    assert_eq!(params["state"], "xyz");
    assert_eq!(params["iss"], "https://login.firma.de");
    params["code"].clone()
}

fn token_request(setup: &Setup, code: &str) -> TokenRequest {
    TokenRequest {
        grant_type: Some("authorization_code".into()),
        code: Some(code.into()),
        redirect_uri: Some(CALLBACK.into()),
        code_verifier: Some(VERIFIER.into()),
        client_id: Some(setup.app.to_string()),
        client_secret: Some(setup.secret.clone()),
        ..TokenRequest::default()
    }
}

/// Checks the ID token's signature against the JWKS, as a client would; returns header and claims.
async fn verify(setup: &Setup, id_token: &str) -> (Value, Value) {
    let parts: Vec<&str> = id_token.split('.').collect();
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    let jwks = setup.oidc.jwks(setup.instance.id).await.unwrap();
    let jwk = jwks["keys"].as_array().unwrap().iter().find(|key| key["kid"] == header["kid"]).expect("kid in the JWKS");
    let decode = |field: &str| URL_SAFE_NO_PAD.decode(jwk[field].as_str().unwrap()).unwrap();
    let public = RsaPublicKeyComponents { n: decode("n"), e: decode("e") };
    let message = format!("{}.{}", parts[0], parts[1]);
    public.verify(&RSA_PKCS1_2048_8192_SHA256, message.as_bytes(), &URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).unwrap();
    (header, claims)
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn code_flow_from_authorize_to_userinfo(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let code = code(&setup, "openid profile email").await;
    let tokens = setup.oidc.token(&setup.instance, &token_request(&setup, &code)).await.unwrap();
    assert_eq!((tokens.token_type, tokens.expires_in, tokens.scope.as_str()), ("Bearer", 3600, "openid profile email"));

    let (header, claims) = verify(&setup, tokens.id_token.as_deref().unwrap()).await;
    assert_eq!(header["alg"], "RS256");
    let alice = setup.identity.account_by_address(&Address::parse("alice@firma.de").unwrap()).await.unwrap().unwrap();
    assert_eq!(claims["iss"], "https://login.firma.de");
    assert_eq!(claims["sub"], alice.id.to_string());
    assert_eq!(claims["aud"], setup.app.to_string());
    assert_eq!(claims["nonce"], "n-0S6_WzA2Mj");
    assert_eq!(claims["amr"], json!(["pwd"]));
    assert!(claims["exp"].as_i64().unwrap() > claims["iat"].as_i64().unwrap());
    // The tenant, for programs that log in with kernoid (KPR 0008, 8).
    assert_eq!(claims["urn:kernoid:tenant"], alice.tenant.to_string());

    let info = setup.oidc.userinfo(&setup.instance, &tokens.access_token).await.unwrap();
    assert_eq!(
        Value::Object(info),
        json!({ "sub": alice.id.to_string(), "urn:kernoid:tenant": alice.tenant.to_string(), "name": "Alice",
                "preferred_username": "alice@firma.de", "email": "alice@firma.de", "email_verified": true })
    );

    // Logging out ends what the session handed out.
    setup.identity.terminate_session(setup.instance.id, &setup.session).await.unwrap();
    assert!(matches!(setup.oidc.userinfo(&setup.instance, &tokens.access_token).await, Err(OidcError::InvalidToken)));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn scopes_limit_the_claims(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let code = code(&setup, "openid unknown-scope").await;
    let tokens = setup.oidc.token(&setup.instance, &token_request(&setup, &code)).await.unwrap();
    let info = setup.oidc.userinfo(&setup.instance, &tokens.access_token).await.unwrap();
    assert_eq!(info.keys().collect::<Vec<_>>(), ["sub", "urn:kernoid:tenant"]);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn authorize_checks_the_client_before_redirecting(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let mut unknown = authorize_request(Uuid::now_v7(), "openid");
    assert!(matches!(setup.oidc.authorize(&setup.instance, &unknown).await, Err(OidcError::InvalidClient)));
    unknown.client_id = Some("not a uuid".into());
    assert!(matches!(setup.oidc.authorize(&setup.instance, &unknown).await, Err(OidcError::InvalidClient)));
    for wrong in
        ["https://evil.example/callback", "https://app.firma.de/callback/", "https://app.firma.de/callback?x=1"]
    {
        let request = AuthorizeRequest { redirect_uri: Some(wrong.into()), ..authorize_request(setup.app, "openid") };
        assert!(
            matches!(setup.oidc.authorize(&setup.instance, &request).await, Err(OidcError::InvalidRedirectUri)),
            "{wrong}"
        );
    }

    // Once client and redirect URI are known good, errors go back to the client.
    let cases = [
        (AuthorizeRequest { code_challenge: None, ..authorize_request(setup.app, "openid") }, "invalid_request"),
        (
            AuthorizeRequest { code_challenge_method: Some("plain".into()), ..authorize_request(setup.app, "openid") },
            "invalid_request",
        ),
        (authorize_request(setup.app, "profile"), "invalid_scope"),
        (
            AuthorizeRequest { response_type: Some("token".into()), ..authorize_request(setup.app, "openid") },
            "unsupported_response_type",
        ),
    ];
    for (request, expected) in cases {
        let Authorized::Error { url } = setup.oidc.authorize(&setup.instance, &request).await.unwrap() else {
            panic!("expected an error redirect")
        };
        let params = query(&url);
        assert!(url.starts_with(CALLBACK));
        assert_eq!(
            (params["error"].as_str(), params["state"].as_str(), params["iss"].as_str()),
            (expected, "xyz", "https://login.firma.de")
        );
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_code_works_once_and_a_second_try_revokes(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let code = code(&setup, "openid").await;
    let tokens = setup.oidc.token(&setup.instance, &token_request(&setup, &code)).await.unwrap();
    setup.oidc.userinfo(&setup.instance, &tokens.access_token).await.unwrap();
    assert!(matches!(
        setup.oidc.token(&setup.instance, &token_request(&setup, &code)).await,
        Err(OidcError::InvalidGrant(_))
    ));
    assert!(matches!(setup.oidc.userinfo(&setup.instance, &tokens.access_token).await, Err(OidcError::InvalidToken)));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn token_requests_are_checked(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let code = code(&setup, "openid").await;
    let good = token_request(&setup, &code);
    let wrong_verifier = TokenRequest { code_verifier: Some("a".repeat(43)), ..good.clone() };
    let wrong_redirect = TokenRequest { redirect_uri: Some("https://app.firma.de/other".into()), ..good.clone() };
    let no_verifier = TokenRequest { code_verifier: None, ..good.clone() };
    let wrong_secret = TokenRequest { client_secret: Some("kcs1.wrong".into()), ..good.clone() };
    let no_secret = TokenRequest { client_secret: None, ..good.clone() };
    let wrong_grant = TokenRequest { grant_type: Some("password".into()), ..good.clone() };
    assert!(matches!(setup.oidc.token(&setup.instance, &wrong_verifier).await, Err(OidcError::InvalidGrant(_))));
    assert!(matches!(setup.oidc.token(&setup.instance, &wrong_redirect).await, Err(OidcError::InvalidGrant(_))));
    assert!(matches!(setup.oidc.token(&setup.instance, &no_verifier).await, Err(OidcError::InvalidRequest(_))));
    assert!(matches!(setup.oidc.token(&setup.instance, &wrong_secret).await, Err(OidcError::InvalidClient)));
    assert!(matches!(setup.oidc.token(&setup.instance, &no_secret).await, Err(OidcError::InvalidClient)));
    assert!(matches!(setup.oidc.token(&setup.instance, &wrong_grant).await, Err(OidcError::UnsupportedGrantType)));
    // The failed attempts did not use the code up – but a code is not an open door: the right request still works once.
    setup.oidc.token(&setup.instance, &good).await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn public_clients_use_pkce_alone(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let (public, secret) = setup
        .oidc
        .add_application(
            setup.tenant,
            setup.project,
            "SPA",
            Kind::Public,
            &["http://localhost:5173/callback".into()],
            &[],
            "test",
        )
        .await
        .unwrap();
    assert_eq!(secret, None);
    let request = AuthorizeRequest {
        redirect_uri: Some("http://localhost:5173/callback".into()),
        ..authorize_request(public, "openid")
    };
    let Authorized::Login { auth_request, .. } = setup.oidc.authorize(&setup.instance, &request).await.unwrap() else {
        panic!()
    };
    let code =
        query(&setup.oidc.finish(&setup.instance, &auth_request, &setup.session, CONFIRMED).await.unwrap())["code"]
            .clone();
    let token = TokenRequest {
        redirect_uri: Some("http://localhost:5173/callback".into()),
        client_id: Some(public.to_string()),
        client_secret: Some("anything".into()),
        ..token_request(&setup, &code)
    };
    assert!(matches!(setup.oidc.token(&setup.instance, &token).await, Err(OidcError::InvalidClient)));
    setup.oidc.token(&setup.instance, &TokenRequest { client_secret: None, ..token }).await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn applications_serve_their_own_tenant(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    // An account of another tenant in the same instance.
    let other = setup.identity.add_tenant(setup.instance.id, "Other", "test").await.unwrap();
    setup.identity.add_tenant_domain(setup.instance.id, other, &domain("other.de"), "test").await.unwrap();
    setup.identity.trust_tenant_domain(setup.instance.id, other, &domain("other.de"), "test").await.unwrap();
    let bob = setup.identity.add_account(other, &Address::parse("bob@other.de").unwrap(), "Bob", "test").await.unwrap();
    setup.identity.set_password(bob, PASSWORD, "test").await.unwrap();
    let bobs = setup
        .identity
        .create_session(setup.instance.id, "bob@other.de", PASSWORD, None, &ClientMeta::default())
        .await
        .unwrap();

    let Authorized::Login { auth_request, .. } =
        setup.oidc.authorize(&setup.instance, &authorize_request(setup.app, "openid")).await.unwrap()
    else {
        panic!()
    };
    assert!(matches!(
        setup.oidc.finish(&setup.instance, &auth_request, &bobs.token, Answer::default()).await,
        Err(OidcError::AccessDenied(_))
    ));

    let scope = format!("openid urn:kernoid:tenant:id:{other}");
    let Authorized::Login { auth_request, .. } =
        setup.oidc.authorize(&setup.instance, &authorize_request(setup.app, &scope)).await.unwrap()
    else {
        panic!()
    };
    assert!(matches!(
        setup.oidc.finish(&setup.instance, &auth_request, &setup.session, Answer::default()).await,
        Err(OidcError::AccessDenied(_))
    ));
    // The same by a domain: another tenant's, nobody's, and one that is no domain are refused, never overlooked.
    let long = format!("{}.de", ["a"; 120].join("."));
    for (domain, allowed) in
        [("firma.de", true), ("FIRMA.de", true), ("other.de", false), ("nobody.de", false), ("", false), (&long, false)]
    {
        let scope = format!("openid urn:kernoid:tenant:domain:{domain}");
        let Authorized::Login { auth_request, .. } =
            setup.oidc.authorize(&setup.instance, &authorize_request(setup.app, &scope)).await.unwrap()
        else {
            panic!()
        };
        let finished = setup.oidc.finish(&setup.instance, &auth_request, &setup.session, Answer::default()).await;
        assert_eq!(finished.is_ok(), allowed, "{domain}: {finished:?}");
    }
    // An auth request is used up once finished; a second finish fails.
    let Authorized::Login { auth_request, .. } =
        setup.oidc.authorize(&setup.instance, &authorize_request(setup.app, "openid")).await.unwrap()
    else {
        panic!()
    };
    setup.oidc.finish(&setup.instance, &auth_request, &setup.session, Answer::default()).await.unwrap();
    assert!(matches!(
        setup.oidc.finish(&setup.instance, &auth_request, &setup.session, Answer::default()).await,
        Err(OidcError::AuthRequestNotFound)
    ));
}

/// Whoever fetches the keys before anyone has logged in finds the one the first token is signed with – with many
/// asking at once, in two processes, too: programs keep what they fetched.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_published_keys_have_the_one_that_signs_from_the_start(pool: PgPool) {
    let main = Key::random().unwrap();
    let setup = setup(&pool, main.clone()).await;
    let other = Oidc::new(EventStore::new(pool.clone()), MainKeys::new(main, Vec::new()), "https");
    let asked = (0..12).map(|n| {
        let (oidc, instance) = (if n % 2 == 0 { setup.oidc.clone() } else { other.clone() }, setup.instance.id);
        tokio::spawn(async move { oidc.jwks(instance).await.unwrap() })
    });
    let mut answers = Vec::new();
    for answer in asked.collect::<Vec<_>>() {
        answers.push(answer.await.unwrap());
    }
    let tokens = setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid").await)).await;
    let (header, _) = verify(&setup, tokens.unwrap().id_token.as_deref().unwrap()).await;
    for keys in answers {
        assert!(keys["keys"].as_array().unwrap().iter().any(|key| key["kid"] == header["kid"]), "{keys}");
    }
    // One of each process at most, and one that signs.
    let keys = setup.oidc.signing_keys(setup.instance.id).await.unwrap();
    assert!(keys.len() <= 2, "{keys:?}");
    assert_eq!(keys.iter().filter(|key| key.state == KeyState::Active).count(), 1);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn signing_keys_rotate(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let first = setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid").await)).await.unwrap();
    let (first_header, _) = verify(&setup, first.id_token.as_deref().unwrap()).await;
    let keys = setup.oidc.signing_keys(setup.instance.id).await.unwrap();
    assert_eq!(keys.len(), 1, "created at the first login");
    assert_eq!(keys[0].state, KeyState::Active);

    let next = setup.oidc.add_signing_key(setup.instance.id, "test").await.unwrap();
    assert_eq!(
        setup.oidc.jwks(setup.instance.id).await.unwrap()["keys"].as_array().unwrap().len(),
        2,
        "published before it signs"
    );
    let still = setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid").await)).await.unwrap();
    assert_eq!(verify(&setup, still.id_token.as_deref().unwrap()).await.0["kid"], first_header["kid"]);

    setup.oidc.activate_signing_key(setup.instance.id, &next, "test").await.unwrap();
    let rotated =
        setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid").await)).await.unwrap();
    assert_eq!(verify(&setup, rotated.id_token.as_deref().unwrap()).await.0["kid"], next.as_str());
    // The old key stays published, so the first token still verifies.
    verify(&setup, first.id_token.as_deref().unwrap()).await;

    let old = first_header["kid"].as_str().unwrap();
    assert!(matches!(
        setup.oidc.remove_signing_key(setup.instance.id, &next, "test").await,
        Err(OidcError::InvalidRequest(_))
    ));
    assert!(matches!(
        setup.oidc.remove_signing_key(setup.instance.id, old, "test").await,
        Err(OidcError::InvalidRequest(_))
    ));
    sqlx::query!("UPDATE signing_keys SET state_since = now() - interval '2 hours' WHERE kid = $1", old)
        .execute(&pool)
        .await
        .unwrap();
    setup.oidc.remove_signing_key(setup.instance.id, old, "test").await.unwrap();
    assert_eq!(setup.oidc.jwks(setup.instance.id).await.unwrap()["keys"].as_array().unwrap().len(), 1);
}

/// An application goes with all that hangs on it; and one whose secret was chosen elsewhere works with that one.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_application_is_removed_and_one_brings_its_secret(pool: PgPool) {
    let mut setup = setup(&pool, Key::random().unwrap()).await;
    let chosen = "f3b1c9d07e6a4852b0d4e1f7a29c6b38";
    let secret = ClientSecret::new(chosen).unwrap();
    assert_eq!(setup.oidc.new_client_secret(setup.app, Some(&secret), "test").await.unwrap(), None);
    setup.secret = chosen.to_owned();
    let authorization = code(&setup, "openid").await;
    let tokens = setup.oidc.token(&setup.instance, &token_request(&setup, &authorization)).await.unwrap();
    let info = setup.oidc.application(setup.app).await.unwrap();
    let mut new = NewApplication {
        project: info.project.unwrap(),
        name: "Phone".into(),
        kind: Kind::Public,
        redirect_uris: info.redirect_uris.clone(),
        post_logout_redirect_uris: Vec::new(),
        secret: Some(secret),
        saml: None,
    };
    let tenant = info.tenant.unwrap();
    // A public application has none, and an unacceptable change changes nothing.
    assert!(setup.oidc.register_application(tenant, &new, "test").await.is_err());
    let bad = ApplicationUpdate {
        name: Some("Renamed".into()),
        redirect_uris: Some(vec!["http://example.org/x".into()]),
        ..Default::default()
    };
    assert!(setup.oidc.update_application(setup.app, &bad, "test").await.is_err());
    assert_eq!(setup.oidc.application(setup.app).await.unwrap().name, info.name);
    new.kind = Kind::Confidential;
    let (_, generated) = setup.oidc.register_application(tenant, &new, "test").await.unwrap();
    assert_eq!(generated, None, "nothing to show");

    setup.oidc.remove_application(setup.app, "test").await.unwrap();
    assert!(matches!(setup.oidc.application(setup.app).await, Err(OidcError::InvalidClient)));
    assert!(setup.oidc.userinfo(&setup.instance, &tokens.access_token).await.is_err());
    assert!(matches!(setup.oidc.remove_application(setup.app, "test").await, Err(OidcError::InvalidClient)));
    assert_eq!(setup.oidc.applications(tenant).await.unwrap().len(), 1);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn no_secret_ever_enters_an_event(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let code = code(&setup, "openid").await;
    let tokens = setup.oidc.token(&setup.instance, &token_request(&setup, &code)).await.unwrap();
    let new_secret = setup.oidc.new_client_secret(setup.app, None, "test").await.unwrap().unwrap();
    let payloads: Vec<String> =
        sqlx::query_scalar!("SELECT payload::text AS \"p!\" FROM events").fetch_all(&pool).await.unwrap();
    for secret in [&setup.secret, &new_secret, &code, &tokens.access_token, &setup.session] {
        assert!(payloads.iter().all(|payload| !payload.contains(secret.as_str())), "{secret}");
    }
    assert!(payloads.iter().all(|payload| !payload.contains("PRIVATE") && !payload.contains("\"d\"")));
    // The old secret no longer works, the new one does.
    let code = self::code(&setup, "openid").await;
    assert!(matches!(
        setup.oidc.token(&setup.instance, &token_request(&setup, &code)).await,
        Err(OidcError::InvalidClient)
    ));
    setup
        .oidc
        .token(&setup.instance, &TokenRequest { client_secret: Some(new_secret), ..token_request(&setup, &code) })
        .await
        .unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn signing_keys_follow_a_new_main_key(pool: PgPool) {
    let old = Key::random().unwrap();
    let setup = setup(&pool, old.clone()).await;
    let first = setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid").await)).await.unwrap();

    let events = EventStore::new(pool.clone());
    let new = Key::random().unwrap();
    let both = MainKeys::new(new.clone(), vec![old]);
    assert_eq!(kernoid_passport::keys::under_main_key(&pool).seal_again(&both).await.unwrap().again, 1);
    let only_new = Oidc::new(events, MainKeys::new(new, Vec::new()), "https");
    let code = code(&setup, "openid").await;
    let again = only_new.token(&setup.instance, &token_request(&setup, &code)).await.unwrap();
    assert_eq!(
        verify(&setup, again.id_token.as_deref().unwrap()).await.0["kid"],
        verify(&setup, first.id_token.as_deref().unwrap()).await.0["kid"]
    );
}

fn refresh_request(setup: &Setup, refresh_token: &str) -> TokenRequest {
    TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: Some(refresh_token.into()),
        client_id: Some(setup.app.to_string()),
        client_secret: Some(setup.secret.clone()),
        ..TokenRequest::default()
    }
}

/// Issuing tokens takes one connection at a time: a request that waited for a second while holding one could, with
/// others like it, wait forever. So a pool of one is enough.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_token_endpoint_needs_one_connection(pool: PgPool) {
    let main = Key::random().unwrap();
    let main_again = Key::from_bytes(*main.as_bytes());
    let setup = setup(&pool, main).await;
    let options = AppOptions { access_token_format: TokenFormat::Jwt, offline_access: true, ..AppOptions::default() };
    let update = ApplicationUpdate { options: Some(options), ..Default::default() };
    setup.oidc.update_application(setup.app, &update, "test").await.unwrap();
    let single = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(3))
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap();
    let oidc = Oidc::new(EventStore::new(single), MainKeys::new(main_again, Vec::new()), "https");

    let scope = format!("openid offline_access mail {ROLES_SCOPE}");
    let code = query(&finish_with(&setup, &scope, None, true).await.unwrap())["code"].clone();
    let tokens = oidc.token(&setup.instance, &token_request(&setup, &code)).await.unwrap();
    let refresh = refresh_request(&setup, tokens.refresh_token.as_ref().unwrap());
    oidc.token(&setup.instance, &refresh).await.unwrap();
    assert!(matches!(oidc.token(&setup.instance, &refresh).await, Err(OidcError::InvalidGrant(_))), "used");

    let (app, secret) = (setup.app.to_string(), Some(setup.secret.as_str()));
    let device = oidc.device_authorization(&setup.instance, Some(&app), secret, Some(&scope), None).await.unwrap();
    let id = setup.oidc.device_request(&setup.instance, &setup.session, &device.user_code).await.unwrap();
    setup.oidc.finish(&setup.instance, &id, &setup.session, CONSENT).await.unwrap();
    oidc.token(&setup.instance, &device_token_request(&setup, &device.device_code)).await.unwrap();
}

/// Of the same refresh token presented many times at once, one gets tokens – and as it was copied, they end, too.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_refresh_token_is_used_once_at_the_same_time_too(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let code = code(&setup, "openid").await;
    let tokens = setup.oidc.token(&setup.instance, &token_request(&setup, &code)).await.unwrap();
    let refresh = refresh_request(&setup, tokens.refresh_token.as_ref().unwrap());
    let one = || setup.oidc.token(&setup.instance, &refresh);
    let (a, b, c, d) = tokio::join!(one(), one(), one(), one());
    let given: Vec<_> = [a, b, c, d].into_iter().filter_map(Result::ok).collect();
    assert_eq!(given.len(), 1);
    let next = refresh_request(&setup, given[0].refresh_token.as_ref().unwrap());
    assert!(matches!(setup.oidc.token(&setup.instance, &next).await, Err(OidcError::InvalidGrant(_))));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn refresh_tokens_rotate(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let first =
        setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid email").await)).await.unwrap();
    let refresh = first.refresh_token.clone().expect("a refresh token");
    assert!(refresh.starts_with("krt1."));

    let second = setup.oidc.token(&setup.instance, &refresh_request(&setup, &refresh)).await.unwrap();
    let next = second.refresh_token.clone().unwrap();
    assert_ne!(next, refresh, "every refresh hands out the next token");
    let (_, claims) = verify(&setup, second.id_token.as_deref().unwrap()).await;
    assert!(claims.get("nonce").is_none(), "no nonce on refresh");
    setup.oidc.userinfo(&setup.instance, &second.access_token).await.unwrap();

    // Fewer scopes are fine, more are not.
    let narrower = TokenRequest { scope: Some("openid".into()), ..refresh_request(&setup, &next) };
    let third = setup.oidc.token(&setup.instance, &narrower).await.unwrap();
    assert_eq!(third.scope, "openid");
    let wider = TokenRequest {
        scope: Some("openid email profile".into()),
        ..refresh_request(&setup, third.refresh_token.as_ref().unwrap())
    };
    assert!(matches!(setup.oidc.token(&setup.instance, &wider).await, Err(OidcError::InvalidScope)));
}

/// An app that goes on with a session uses it, and its next token lasts as the session may, not as it would unused
/// (KPR 0027, 5.3).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn refreshing_keeps_an_idle_session(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let code = code(&setup, "openid").await;
    let first = setup.oidc.token(&setup.instance, &token_request(&setup, &code)).await.unwrap();
    sqlx::query!(
        "INSERT INTO policies (instance_id, policy, value, set_at) VALUES ($1, 'sessions.idle_minutes', '30', now())",
        setup.instance.id,
    )
    .execute(&pool)
    .await
    .unwrap();
    let unused = async |minutes: i32| {
        sqlx::query!("UPDATE sessions SET last_used_at = now() - make_interval(mins => $1)", minutes)
            .execute(&pool)
            .await
            .unwrap();
    };
    unused(25).await;
    let request = refresh_request(&setup, first.refresh_token.as_ref().unwrap());
    let second = setup.oidc.token(&setup.instance, &request).await.unwrap();
    let kept = sqlx::query!(
        r#"SELECT (SELECT min(last_used_at) > now() - interval '1 minute' FROM sessions) AS "used!",
                  (SELECT max(expires_at) > now() + interval '40 minutes' FROM refresh_tokens) AS "lasts!""#,
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(kept.used && kept.lasts);
    // Unused for longer, it has ended for the app, too.
    unused(31).await;
    let request = refresh_request(&setup, second.refresh_token.as_ref().unwrap());
    assert!(matches!(setup.oidc.token(&setup.instance, &request).await, Err(OidcError::InvalidGrant(_))));
}

/// RFC 6749, 6: an access token may ask for less than was granted; the next refresh token still stands for all of it.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_access_token_with_fewer_scopes_leaves_the_grant_as_it_was(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let code = code(&setup, "openid email profile").await;
    let first = setup.oidc.token(&setup.instance, &token_request(&setup, &code)).await.unwrap();
    let refresh = refresh_request(&setup, first.refresh_token.as_ref().unwrap());
    let narrow = TokenRequest { scope: Some("openid".into()), ..refresh };
    let second = setup.oidc.token(&setup.instance, &narrow).await.unwrap();
    assert_eq!(second.scope, "openid");
    let third = setup
        .oidc
        .token(&setup.instance, &refresh_request(&setup, second.refresh_token.as_ref().unwrap()))
        .await
        .unwrap();
    assert_eq!(third.scope, "openid email profile");
}

/// Who switches an application off stops what it holds at once – not when its access tokens end.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_deactivated_applications_tokens_open_nothing(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let scope = "openid email mail urn:kernoid:data";
    let code = query(&finish_with(&setup, scope, None, true).await.unwrap())["code"].clone();
    let token = setup.oidc.token(&setup.instance, &token_request(&setup, &code)).await.unwrap().access_token;
    let alice = setup.identity.session(setup.instance.id, &setup.session).await.unwrap().account.id;
    assert_eq!(setup.identity.data_token_login(&token).await.unwrap().id, alice);
    assert_eq!(setup.identity.token_login(&token, None).await.unwrap().id, alice);
    setup.oidc.userinfo(&setup.instance, &token).await.unwrap();

    let off = ApplicationUpdate { active: Some(false), ..Default::default() };
    setup.oidc.update_application(setup.app, &off, "test").await.unwrap();
    assert!(setup.identity.data_token_login(&token).await.is_err(), "JMAP and DAV");
    assert!(setup.identity.token_login(&token, None).await.is_err(), "IMAP and SMTP");
    assert!(matches!(setup.oidc.userinfo(&setup.instance, &token).await, Err(OidcError::InvalidToken)));
}

/// A device code ends when it said it would, also if the person confirmed it and the device did not come back in time.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_confirmed_device_code_expires(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let (app, secret) = (setup.app.to_string(), Some(setup.secret.as_str()));
    let device =
        setup.oidc.device_authorization(&setup.instance, Some(&app), secret, Some("openid"), None).await.unwrap();
    let id = setup.oidc.device_request(&setup.instance, &setup.session, &device.user_code).await.unwrap();
    setup.oidc.finish(&setup.instance, &id, &setup.session, CONSENT).await.unwrap();
    sqlx::query!("UPDATE auth_requests SET expires_at = now() - interval '1 second'").execute(&pool).await.unwrap();
    let late = setup.oidc.token(&setup.instance, &device_token_request(&setup, &device.device_code)).await;
    assert!(matches!(late, Err(OidcError::ExpiredToken)), "{late:?}");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_reused_refresh_token_revokes_the_login(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let first = setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid").await)).await.unwrap();
    let stolen = first.refresh_token.clone().unwrap();
    let legitimate = setup.oidc.token(&setup.instance, &refresh_request(&setup, &stolen)).await.unwrap();

    // The copy comes back: everything of this login is revoked – the attacker's and the legitimate client's tokens.
    assert!(matches!(
        setup.oidc.token(&setup.instance, &refresh_request(&setup, &stolen)).await,
        Err(OidcError::InvalidGrant(_))
    ));
    assert!(matches!(
        setup.oidc.token(&setup.instance, &refresh_request(&setup, legitimate.refresh_token.as_ref().unwrap())).await,
        Err(OidcError::InvalidGrant(_))
    ));
    for access in [&first.access_token, &legitimate.access_token] {
        assert!(matches!(setup.oidc.userinfo(&setup.instance, access).await, Err(OidcError::InvalidToken)));
    }
    // Another login of the same session is not affected.
    let other = setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid").await)).await.unwrap();
    setup.oidc.token(&setup.instance, &refresh_request(&setup, other.refresh_token.as_ref().unwrap())).await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn refresh_tokens_end_with_the_session_and_belong_to_their_client(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let tokens =
        setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid").await)).await.unwrap();
    let refresh = tokens.refresh_token.unwrap();
    let (other, other_secret) = setup
        .oidc
        .add_application(setup.tenant, setup.project, "Other", Kind::Confidential, &[CALLBACK.into()], &[], "test")
        .await
        .unwrap();
    let foreign = TokenRequest {
        client_id: Some(other.to_string()),
        client_secret: other_secret,
        ..refresh_request(&setup, &refresh)
    };
    assert!(matches!(setup.oidc.token(&setup.instance, &foreign).await, Err(OidcError::InvalidGrant(_))));

    let expires: jiff::Timestamp =
        (sqlx::query_scalar!("SELECT expires_at FROM refresh_tokens LIMIT 1").fetch_one(&pool).await.unwrap())
            .to_jiff();
    let session_expires: jiff::Timestamp =
        (sqlx::query_scalar!("SELECT expires_at FROM sessions LIMIT 1").fetch_one(&pool).await.unwrap()).to_jiff();
    assert_eq!(expires, session_expires, "a refresh token lives as long as its session");

    setup.identity.terminate_session(setup.instance.id, &setup.session).await.unwrap();
    assert!(matches!(
        setup.oidc.token(&setup.instance, &refresh_request(&setup, &refresh)).await,
        Err(OidcError::InvalidGrant(_))
    ));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn revocation(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let tokens =
        setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid").await)).await.unwrap();
    let client = setup.app.to_string();
    // Unknown tokens and wrong credentials.
    setup.oidc.revoke(&setup.instance, &client, Some(&setup.secret), "krt1.unknown").await.unwrap();
    assert!(matches!(
        setup.oidc.revoke(&setup.instance, &client, Some("kcs1.wrong"), tokens.refresh_token.as_ref().unwrap()).await,
        Err(OidcError::InvalidClient)
    ));
    // Revoking the refresh token ends the whole login.
    setup
        .oidc
        .revoke(&setup.instance, &client, Some(&setup.secret), tokens.refresh_token.as_ref().unwrap())
        .await
        .unwrap();
    assert!(matches!(setup.oidc.userinfo(&setup.instance, &tokens.access_token).await, Err(OidcError::InvalidToken)));
    assert!(matches!(
        setup.oidc.token(&setup.instance, &refresh_request(&setup, tokens.refresh_token.as_ref().unwrap())).await,
        Err(OidcError::InvalidGrant(_))
    ));
    // An access token alone.
    let again = setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid").await)).await.unwrap();
    setup.oidc.revoke(&setup.instance, &client, Some(&setup.secret), &again.access_token).await.unwrap();
    assert!(matches!(setup.oidc.userinfo(&setup.instance, &again.access_token).await, Err(OidcError::InvalidToken)));
    setup.oidc.token(&setup.instance, &refresh_request(&setup, again.refresh_token.as_ref().unwrap())).await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn prompt_and_max_age(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let started = |prompt: Option<&str>, max_age: Option<&str>| AuthorizeRequest {
        prompt: prompt.map(str::to_owned),
        max_age: max_age.map(str::to_owned),
        ..authorize_request(setup.app, "openid")
    };
    for (prompt, max_age, error) in [
        (Some("none login"), None, "prompt=none cannot be combined"),
        (Some("bogus"), None, "unknown prompt value"),
        (None, Some("-1"), "max_age is a number of seconds"),
        (None, Some("soon"), "max_age is a number of seconds"),
    ] {
        let Authorized::Error { url } = setup.oidc.authorize(&setup.instance, &started(prompt, max_age)).await.unwrap()
        else {
            panic!("expected an error for {prompt:?} {max_age:?}")
        };
        assert_eq!(query(&url)["error_description"], error);
    }

    // The session was created before this request: prompt=login asks for a fresh one.
    let Authorized::Login { auth_request, .. } =
        setup.oidc.authorize(&setup.instance, &started(Some("login"), None)).await.unwrap()
    else {
        panic!()
    };
    let info = setup.oidc.auth_request(&setup.instance, &auth_request).await.unwrap();
    assert_eq!(info.prompt, ["login"]);
    assert!(matches!(
        setup.oidc.finish(&setup.instance, &auth_request, &setup.session, Answer::default()).await,
        Err(OidcError::LoginRequired)
    ));
    let fresh = setup
        .identity
        .create_session(
            setup.instance.id,
            "alice@firma.de",
            PASSWORD,
            None,
            &kernoid_accounts::session::ClientMeta::default(),
        )
        .await
        .unwrap();
    setup.oidc.finish(&setup.instance, &auth_request, &fresh.token, Answer::default()).await.unwrap();

    // max_age=0 cannot be met by any session older than the request; a generous one can.
    let Authorized::Login { auth_request, .. } =
        setup.oidc.authorize(&setup.instance, &started(None, Some("0"))).await.unwrap()
    else {
        panic!()
    };
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(setup.oidc.auth_request(&setup.instance, &auth_request).await.unwrap().max_age, Some(0));
    assert!(matches!(
        setup.oidc.finish(&setup.instance, &auth_request, &fresh.token, Answer::default()).await,
        Err(OidcError::LoginRequired)
    ));
    let Authorized::Login { auth_request, .. } =
        setup.oidc.authorize(&setup.instance, &started(None, Some("3600"))).await.unwrap()
    else {
        panic!()
    };
    setup.oidc.finish(&setup.instance, &auth_request, &fresh.token, Answer::default()).await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_login_ui_can_decline(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let request = AuthorizeRequest { prompt: Some("none".into()), ..authorize_request(setup.app, "openid") };
    let Authorized::Login { auth_request, .. } = setup.oidc.authorize(&setup.instance, &request).await.unwrap() else {
        panic!()
    };
    assert!(matches!(
        setup.oidc.fail(&setup.instance, &auth_request, "made_up").await,
        Err(OidcError::InvalidRequest(_))
    ));
    let url = setup.oidc.fail(&setup.instance, &auth_request, "login_required").await.unwrap();
    let params = query(&url);
    assert!(url.starts_with(CALLBACK));
    assert_eq!((params["error"].as_str(), params["state"].as_str()), ("login_required", "xyz"));
    // Ended: neither finishing nor failing again works.
    assert!(matches!(
        setup.oidc.finish(&setup.instance, &auth_request, &setup.session, Answer::default()).await,
        Err(OidcError::AuthRequestNotFound)
    ));
    assert!(matches!(
        setup.oidc.fail(&setup.instance, &auth_request, "access_denied").await,
        Err(OidcError::AuthRequestNotFound)
    ));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn logout_at_the_request_of_the_application(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let tokens =
        setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid").await)).await.unwrap();
    let logout = |hint: Option<&str>, uri: Option<&str>| EndSessionRequest {
        id_token_hint: hint.map(str::to_owned),
        post_logout_redirect_uri: uri.map(str::to_owned),
        state: Some("bye".into()),
        ..EndSessionRequest::default()
    };

    // Unregistered redirect: refused, and the session lives on.
    assert!(matches!(
        setup
            .oidc
            .end_session(
                &setup.instance,
                &logout(Some(tokens.id_token.as_deref().unwrap()), Some("https://evil.example/"))
            )
            .await,
        Err(OidcError::InvalidRequest(_))
    ));
    setup.identity.session(setup.instance.id, &setup.session).await.unwrap();
    // A forged hint is refused.
    let forged = format!("{}x", tokens.id_token.as_deref().unwrap());
    assert!(matches!(
        setup.oidc.end_session(&setup.instance, &logout(Some(&forged), None)).await,
        Err(OidcError::InvalidRequest(_))
    ));
    // A redirect without knowing the client is refused.
    assert!(matches!(
        setup.oidc.end_session(&setup.instance, &logout(None, Some(LOGGED_OUT))).await,
        Err(OidcError::InvalidRequest(_))
    ));

    let back = setup
        .oidc
        .end_session(&setup.instance, &logout(Some(tokens.id_token.as_deref().unwrap()), Some(LOGGED_OUT)))
        .await
        .unwrap();
    assert_eq!(back.redirect.as_deref(), Some("https://app.firma.de/logged-out?state=bye"));
    assert!(setup.identity.session(setup.instance.id, &setup.session).await.is_err(), "the session has ended");
    assert!(matches!(setup.oidc.userinfo(&setup.instance, &tokens.access_token).await, Err(OidcError::InvalidToken)));
    assert!(matches!(
        setup.oidc.token(&setup.instance, &refresh_request(&setup, tokens.refresh_token.as_ref().unwrap())).await,
        Err(OidcError::InvalidGrant(_))
    ));
    // Logging out again – the token is old now – is harmless.
    let again = setup
        .oidc
        .end_session(&setup.instance, &logout(Some(tokens.id_token.as_deref().unwrap()), None))
        .await
        .unwrap();
    assert_eq!(again, kernoid_passport::EndSession { client: Some(setup.app), ..Default::default() });
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_second_factor_can_be_required(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let started = || async {
        let Authorized::Login { auth_request, .. } =
            setup.oidc.authorize(&setup.instance, &authorize_request(setup.app, "openid")).await.unwrap()
        else {
            panic!()
        };
        auth_request
    };

    // The application requires it: a password alone is not enough.
    setup
        .oidc
        .update_application(setup.app, &ApplicationUpdate { mfa_required: Some(true), ..Default::default() }, "test")
        .await
        .unwrap();
    let request = started().await;
    assert!(matches!(
        setup.oidc.finish(&setup.instance, &request, &setup.session, Answer::default()).await,
        Err(OidcError::MfaRequired)
    ));
    // A recovery code – a one-time password – is a second factor; the same request finishes now.
    let codes = setup.identity.generate_recovery_codes(setup.instance.id, &setup.session).await.unwrap();
    setup.identity.check_recovery_code(setup.instance.id, &setup.session, &codes[0]).await.unwrap();
    let callback = setup.oidc.finish(&setup.instance, &request, &setup.session, Answer::default()).await.unwrap();
    let tokens = setup.oidc.token(&setup.instance, &token_request(&setup, &query(&callback)["code"])).await.unwrap();
    let (_, claims) = verify(&setup, tokens.id_token.as_deref().unwrap()).await;
    assert_eq!(claims["amr"], json!(["pwd", "otp", "mfa"]));

    // The tenant requires it: another password-only session is refused, also for other applications.
    setup
        .oidc
        .update_application(setup.app, &ApplicationUpdate { mfa_required: Some(false), ..Default::default() }, "test")
        .await
        .unwrap();
    setup.identity.set_tenant_mfa_required(setup.instance.id, setup.tenant, true, "test").await.unwrap();
    let weak = setup
        .identity
        .create_session(
            setup.instance.id,
            "alice@firma.de",
            PASSWORD,
            None,
            &kernoid_accounts::session::ClientMeta::default(),
        )
        .await
        .unwrap();
    let request = started().await;
    assert!(matches!(
        setup.oidc.finish(&setup.instance, &request, &weak.token, Answer::default()).await,
        Err(OidcError::MfaRequired)
    ));
}

/// The code an authenticator app shows now.
fn totp(secret: &str) -> String {
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits: String = secret.chars().map(|c| format!("{:05b}", ALPHABET.find(c).unwrap())).collect();
    let key: Vec<u8> = bits
        .as_bytes()
        .as_chunks::<8>()
        .0
        .iter()
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 2).unwrap())
        .collect();
    let now = u64::try_from(jiff::Timestamp::now().as_second()).unwrap();
    let totp = kernoid_crypt::otp::Totp::DEFAULT;
    totp.code(&key, totp.step_at(now))
}

/// An account with a second factor of its own accord is asked for it by every application, though nobody requires one.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_second_factor_the_account_has_is_asked_for(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let main = kernoid_store::MainKeys::new(Key::random().unwrap(), Vec::new());
    let identity = Identity::with_secrets(setup.identity.events().clone(), main);
    let instance = setup.instance.id;
    let started = || async {
        let request = authorize_request(setup.app, "openid");
        let Authorized::Login { auth_request, .. } = setup.oidc.authorize(&setup.instance, &request).await.unwrap()
        else {
            panic!()
        };
        auth_request
    };
    // A login from before it had one cannot be refreshed after.
    let tokens =
        setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid").await)).await.unwrap();
    let client = kernoid_accounts::session::ClientMeta::default();
    let strong = identity.create_session(instance, "alice@firma.de", PASSWORD, None, &client).await.unwrap();
    let proposal = identity.start_totp(instance, &strong.token, "kernoid").await.unwrap();
    identity.confirm_totp(instance, &strong.token, &totp(&proposal.secret)).await.unwrap();

    let request = started().await;
    let weak = setup.oidc.finish(&setup.instance, &request, &setup.session, Answer::default()).await;
    assert!(matches!(weak, Err(OidcError::MfaRequired)), "{weak:?}");
    setup.oidc.finish(&setup.instance, &request, &strong.token, Answer::default()).await.unwrap();
    let refreshed = refresh_request(&setup, tokens.refresh_token.as_ref().unwrap());
    let refreshed = setup.oidc.token(&setup.instance, &refreshed).await;
    assert!(matches!(refreshed, Err(OidcError::InvalidGrant(_))));
}

/// A login at an identity provider goes on without the account's own second factor, until the tenant or the application
/// requires one.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_provider_login_is_asked_only_where_a_factor_is_required(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let main = kernoid_store::MainKeys::new(Key::random().unwrap(), Vec::new());
    let identity = Identity::with_secrets(setup.identity.events().clone(), main);
    let instance = setup.instance.id;
    let client = kernoid_accounts::session::ClientMeta::default();
    let own = identity.create_session(instance, "alice@firma.de", PASSWORD, None, &client).await.unwrap();
    let account = identity.session(instance, &own.token).await.unwrap().account.id;
    let proposal = identity.start_totp(instance, &own.token, "kernoid").await.unwrap();
    identity.confirm_totp(instance, &own.token, &totp(&proposal.secret)).await.unwrap();

    let provider = async |multi_factor| {
        identity.create_external_session(instance, account, multi_factor, None, None, &client).await.unwrap().token
    };
    let (alone, strong) = (provider(false).await, provider(true).await);
    let finish = async |session: &str| {
        let request = authorize_request(setup.app, "openid");
        let Authorized::Login { auth_request, .. } = setup.oidc.authorize(&setup.instance, &request).await.unwrap()
        else {
            panic!()
        };
        setup.oidc.finish(&setup.instance, &auth_request, session, Answer::default()).await
    };
    let tokens = async |session: &str| {
        let location = finish(session).await.unwrap();
        let code = query(&location)["code"].clone();
        setup.oidc.token(&setup.instance, &token_request(&setup, &code)).await.unwrap()
    };
    let refresh = async |token: &Option<String>| {
        setup.oidc.token(&setup.instance, &refresh_request(&setup, token.as_ref().unwrap())).await
    };

    let weak = tokens(&alone).await;
    assert_eq!(verify(&setup, weak.id_token.as_deref().unwrap()).await.1["amr"], json!([]));
    let weak = refresh(&weak.refresh_token).await.unwrap();
    let asked = tokens(&strong).await;
    assert_eq!(verify(&setup, asked.id_token.as_deref().unwrap()).await.1["amr"], json!(["mfa"]));

    let mut latest = asked.refresh_token;
    for (tenant, application) in [(true, false), (false, true)] {
        setup.identity.set_tenant_mfa_required(instance, setup.tenant, tenant, "test").await.unwrap();
        let policy = ApplicationUpdate { mfa_required: Some(application), ..Default::default() };
        setup.oidc.update_application(setup.app, &policy, "test").await.unwrap();
        let refused = finish(&alone).await;
        assert!(matches!(refused, Err(OidcError::MfaRequired)), "{refused:?}");
        assert!(matches!(refresh(&weak.refresh_token).await, Err(OidcError::InvalidGrant(_))));
        finish(&strong).await.unwrap();
        latest = refresh(&latest).await.unwrap().refresh_token;
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_requirement_switched_on_later_stops_refreshing(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let tokens =
        setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid").await)).await.unwrap();
    let refreshed = setup
        .oidc
        .token(&setup.instance, &refresh_request(&setup, tokens.refresh_token.as_ref().unwrap()))
        .await
        .unwrap();
    setup.identity.set_tenant_mfa_required(setup.instance.id, setup.tenant, true, "test").await.unwrap();
    assert!(matches!(
        setup.oidc.token(&setup.instance, &refresh_request(&setup, refreshed.refresh_token.as_ref().unwrap())).await,
        Err(OidcError::InvalidGrant(_))
    ));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn project_roles_decide_and_go_into_tokens(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let alice = setup.identity.account_by_address(&Address::parse("alice@firma.de").unwrap()).await.unwrap().unwrap();
    let (tenant, project) = (setup.tenant, setup.project);
    setup.identity.set_project_role(tenant, project, "editor", "Editor", None, "test").await.unwrap();

    // Without settings, roles stay out of tokens – unless the scope asks for them.
    let first = code(&setup, "openid").await;
    let tokens = setup.oidc.token(&setup.instance, &token_request(&setup, &first)).await.unwrap();
    assert_eq!(verify(&setup, tokens.id_token.as_deref().unwrap()).await.1[ROLES_CLAIM], Value::Null);
    let second = code(&setup, &format!("openid {ROLES_SCOPE}")).await;
    let tokens = setup.oidc.token(&setup.instance, &token_request(&setup, &second)).await.unwrap();
    assert_eq!(verify(&setup, tokens.id_token.as_deref().unwrap()).await.1[ROLES_CLAIM], json!({}));

    // With role_check, an account without a role in the project may not log in, nor refresh.
    let refresh = tokens.refresh_token.unwrap();
    setup.identity.set_project_settings(tenant, project, true, true, "test").await.unwrap();
    let Authorized::Login { auth_request, .. } =
        setup.oidc.authorize(&setup.instance, &authorize_request(setup.app, "openid")).await.unwrap()
    else {
        panic!("expected a login")
    };
    let refused = setup.oidc.finish(&setup.instance, &auth_request, &setup.session, Answer::default()).await;
    assert!(matches!(refused, Err(OidcError::AccessDenied(_))), "{refused:?}");
    let refused = setup.oidc.token(&setup.instance, &refresh_request(&setup, &refresh)).await;
    assert!(matches!(refused, Err(OidcError::InvalidGrant(_))), "{refused:?}");

    // A role through a group lets the account in; role_assertion puts it into the ID token and userinfo.
    let group = setup.identity.add_group(tenant, "Editors", "test").await.unwrap();
    setup.identity.add_group_member(tenant, group, alice.id, "test").await.unwrap();
    setup.identity.grant_project_role(tenant, project, Principal::Group(group), "editor", "test").await.unwrap();
    let first = code(&setup, "openid").await;
    let tokens = setup.oidc.token(&setup.instance, &token_request(&setup, &first)).await.unwrap();
    let expected = json!({ "editor": { tenant.to_string(): "Firma" } });
    assert_eq!(verify(&setup, tokens.id_token.as_deref().unwrap()).await.1[ROLES_CLAIM], expected);
    let info = setup.oidc.userinfo(&setup.instance, &tokens.access_token).await.unwrap();
    assert_eq!(info[ROLES_CLAIM], expected);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn granted_projects_let_other_tenants_in(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let (instance, owner, project) = (setup.instance.id, setup.tenant, setup.project);
    let other = setup.identity.add_tenant(instance, "Other", "test").await.unwrap();
    setup.identity.add_tenant_domain(instance, other, &domain("other.de"), "test").await.unwrap();
    setup.identity.trust_tenant_domain(instance, other, &domain("other.de"), "test").await.unwrap();
    let bob = setup.identity.add_account(other, &Address::parse("bob@other.de").unwrap(), "Bob", "test").await.unwrap();
    setup.identity.set_password(bob, PASSWORD, "test").await.unwrap();
    let bobs = setup.identity.create_session(instance, "bob@other.de", PASSWORD, None, &ClientMeta::default()).await;
    let bobs = bobs.unwrap().token;
    let login = |session: String| {
        let setup = &setup;
        async move {
            let Authorized::Login { auth_request, .. } =
                setup.oidc.authorize(&setup.instance, &authorize_request(setup.app, "openid")).await.unwrap()
            else {
                panic!("expected a login")
            };
            setup.oidc.finish(&setup.instance, &auth_request, &session, Answer::default()).await
        }
    };
    for (key, name) in [("editor", "Editor"), ("admin", "Admin")] {
        setup.identity.set_project_role(owner, project, key, name, None, "test").await.unwrap();
    }
    setup.identity.set_project_settings(owner, project, true, true, "test").await.unwrap();

    // Not granted: Bob's tenant may neither use the project nor give its roles.
    assert!(matches!(login(bobs.clone()).await, Err(OidcError::AccessDenied(_))));
    let refused = setup.identity.grant_project_role(other, project, Principal::Account(bob), "editor", "test").await;
    assert!(matches!(refused.map_err(IdentityError::into_cause), Err(IdentityError::NotFound(_))));

    // Granted with editor only: the other tenant gives that role, not more.
    let editor = std::collections::BTreeSet::from(["editor".to_owned()]);
    setup.identity.grant_project(owner, project, other, &editor, "test").await.unwrap();
    assert!(matches!(login(bobs.clone()).await, Err(OidcError::AccessDenied(_))), "role_check: no role yet");
    let refused = setup.identity.grant_project_role(other, project, Principal::Account(bob), "admin", "test").await;
    assert!(matches!(refused.map_err(IdentityError::into_cause), Err(IdentityError::NotFound(_))));
    setup.identity.grant_project_role(other, project, Principal::Account(bob), "editor", "test").await.unwrap();
    let callback = login(bobs.clone()).await.unwrap();
    let code = query(&callback)["code"].clone();
    let tokens = setup.oidc.token(&setup.instance, &token_request(&setup, &code)).await.unwrap();
    let expected = json!({ "editor": { other.to_string(): "Other" } });
    assert_eq!(verify(&setup, tokens.id_token.as_deref().unwrap()).await.1[ROLES_CLAIM], expected);

    // The owner sees every tenant's authorizations, the other tenant its own.
    assert_eq!(setup.identity.project_authorizations(project, None).await.unwrap().len(), 1);
    assert_eq!(setup.identity.project_authorizations(project, Some(owner)).await.unwrap().len(), 0);
    // A grant goes only once its roles are no longer held there; the same for taking a role out of it.
    let none: std::collections::BTreeSet<String> = ["admin".to_owned()].into();
    assert!(setup.identity.grant_project(owner, project, other, &none, "test").await.is_err());
    assert!(setup.identity.revoke_project_grant(owner, project, other, "test").await.is_err());
    assert!(setup.identity.remove_project_role(owner, project, "editor", "test").await.is_err());
    setup.identity.revoke_project_role(other, project, Principal::Account(bob), "editor", "test").await.unwrap();
    setup.identity.revoke_project_grant(owner, project, other, "test").await.unwrap();
    assert!(matches!(login(bobs).await, Err(OidcError::AccessDenied(_))));
}

/// Runs authorize for `scope` (and `prompt`), then finish with or without consent.
async fn finish_with(setup: &Setup, scope: &str, prompt: Option<&str>, consent: bool) -> Result<String, OidcError> {
    let mut request = authorize_request(setup.app, scope);
    request.prompt = prompt.map(str::to_owned);
    let Authorized::Login { auth_request, .. } = setup.oidc.authorize(&setup.instance, &request).await.unwrap() else {
        panic!("expected a login")
    };
    setup.oidc.finish(&setup.instance, &auth_request, &setup.session, Answer { consent, confirmed: false }).await
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn offline_access_needs_consent_and_outlives_the_session(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let alice = setup.identity.session(setup.instance.id, &setup.session).await.unwrap().account.id;

    // An application that may not ask for it: the scope is dropped, no consent asked.
    let code = query(&finish_with(&setup, "openid offline_access", None, false).await.unwrap())["code"].clone();
    let tokens = setup.oidc.token(&setup.instance, &token_request(&setup, &code)).await.unwrap();
    assert_eq!(tokens.scope, "openid");

    let allowed = AppOptions { offline_access: true, ..AppOptions::default() };
    setup
        .oidc
        .update_application(
            setup.app,
            &ApplicationUpdate { options: Some(allowed.clone()), ..Default::default() },
            "test",
        )
        .await
        .unwrap();
    assert!(matches!(finish_with(&setup, "openid offline_access", None, false).await, Err(OidcError::ConsentRequired)));
    let code = query(&finish_with(&setup, "openid offline_access", None, true).await.unwrap())["code"].clone();
    let consents = setup.identity.consents(alice).await.unwrap();
    assert_eq!((consents.len(), consents[0].scopes.clone()), (1, vec!["openid".into(), "offline_access".into()]));
    // Agreed once, asked no more – unless the application asks with prompt=consent.
    finish_with(&setup, "openid offline_access", None, false).await.unwrap();
    assert!(matches!(finish_with(&setup, "openid", Some("consent"), false).await, Err(OidcError::ConsentRequired)));

    let tokens = setup.oidc.token(&setup.instance, &token_request(&setup, &code)).await.unwrap();
    assert_eq!(tokens.scope, "openid offline_access");
    let session = setup.identity.session(setup.instance.id, &setup.session).await.unwrap().id;
    setup.identity.terminate_session_by_id(setup.instance.id, session, "test").await.unwrap();
    // The session is gone; the offline grant is not.
    let refreshed = setup
        .oidc
        .token(&setup.instance, &refresh_request(&setup, tokens.refresh_token.as_ref().unwrap()))
        .await
        .unwrap();
    setup.oidc.userinfo(&setup.instance, &refreshed.access_token).await.unwrap();
    let (_, claims) = verify(&setup, refreshed.id_token.as_deref().unwrap()).await;
    assert_eq!(claims["sub"], alice.to_string());

    // Withdrawing the consent ends it, and the tokens.
    setup.oidc.revoke_consent(alice, setup.app, "test").await.unwrap();
    assert!(setup.identity.consents(alice).await.unwrap().is_empty());
    assert!(matches!(
        setup.oidc.userinfo(&setup.instance, &refreshed.access_token).await,
        Err(OidcError::InvalidToken)
    ));
    assert!(matches!(
        setup.oidc.token(&setup.instance, &refresh_request(&setup, refreshed.refresh_token.as_ref().unwrap())).await,
        Err(OidcError::InvalidGrant(_))
    ));
    assert!(matches!(setup.oidc.revoke_consent(alice, setup.app, "test").await, Err(OidcError::Identity(_))));
}

/// The scopes that reach a person's data: never without their consent, whatever the application's settings say.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn data_scopes_need_consent_in_every_flow(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let alice = setup.identity.session(setup.instance.id, &setup.session).await.unwrap().account.id;
    assert!(!setup.oidc.application(setup.app).await.unwrap().options.consent_required);
    let invalid_grant = |result: Result<_, OidcError>| matches!(result, Err(OidcError::InvalidGrant(_)));

    // A consent without them does not count for them.
    finish_with(&setup, "openid email", Some("consent"), true).await.unwrap();
    for scope in ["mail", "urn:kernoid:data", "urn:kernoid:data:tasks"] {
        let asked = format!("openid {scope}");
        for prompt in [None, Some("none"), Some("login consent")] {
            let refused = finish_with(&setup, &asked, prompt, false).await;
            let relogin = prompt == Some("login consent");
            assert!(
                matches!(refused, Err(OidcError::ConsentRequired))
                    || relogin && matches!(refused, Err(OidcError::LoginRequired)),
                "{scope} {prompt:?}: {refused:?}"
            );
        }
        // Nobody is asked with prompt=none, so nobody can have agreed.
        let silent = finish_with(&setup, &asked, Some("none"), true).await;
        assert!(matches!(silent, Err(OidcError::ConsentRequired)), "{scope}: {silent:?}");
    }
    assert_eq!(setup.identity.consent(alice, setup.app).await.unwrap().unwrap(), ["openid", "email"]);

    // Agreed to one of them: that one, silently too, and no other.
    let code = query(&finish_with(&setup, "openid mail", None, true).await.unwrap())["code"].clone();
    finish_with(&setup, "openid mail", Some("none"), false).await.unwrap();
    let more = finish_with(&setup, "openid mail urn:kernoid:data", None, false).await;
    assert!(matches!(more, Err(OidcError::ConsentRequired)), "{more:?}");
    let tokens = setup.oidc.token(&setup.instance, &token_request(&setup, &code)).await.unwrap();
    let refresh = refresh_request(&setup, tokens.refresh_token.as_ref().unwrap());
    let tokens = setup.oidc.token(&setup.instance, &refresh).await.unwrap();
    assert_eq!(tokens.scope, "openid mail");

    // A refresh token from before consent was asked for, or with more than was agreed to, renews only the rest.
    let forget = |scopes: &'static [&'static str]| {
        let scopes: Vec<String> = scopes.iter().map(|scope| (*scope).to_owned()).collect();
        let (pool, app) = (pool.clone(), setup.app);
        async move {
            sqlx::query!(
                "UPDATE consents SET scopes = $3 WHERE account_id = $1 AND application_id = $2",
                alice,
                app,
                &scopes
            )
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let refresh = refresh_request(&setup, tokens.refresh_token.as_ref().unwrap());
    forget(&["openid", "email"]).await;
    assert!(invalid_grant(setup.oidc.token(&setup.instance, &refresh).await));
    sqlx::query!("DELETE FROM consents").execute(&pool).await.unwrap();
    assert!(invalid_grant(setup.oidc.token(&setup.instance, &refresh).await));
    let rest = TokenRequest { scope: Some("openid".into()), ..refresh };
    let rest = setup.oidc.token(&setup.instance, &rest).await.unwrap();
    assert_eq!(rest.scope, "openid");
    assert!(setup.identity.token_login(&rest.access_token, None).await.is_err());

    // A code whose consent is gone before it is exchanged.
    let code = query(&finish_with(&setup, "openid urn:kernoid:data", None, true).await.unwrap())["code"].clone();
    forget(&["openid"]).await;
    assert!(invalid_grant(setup.oidc.token(&setup.instance, &token_request(&setup, &code)).await));

    // A device: asked every time, and the consent counts when it takes its tokens.
    for kept in [true, false] {
        setup.identity.revoke_consent(alice, setup.app, "test").await.unwrap();
        let (app, secret) = (setup.app.to_string(), Some(setup.secret.as_str()));
        let scope = Some("openid urn:kernoid:data");
        let device = setup.oidc.device_authorization(&setup.instance, Some(&app), secret, scope, None).await.unwrap();
        let id = setup.oidc.device_request(&setup.instance, &setup.session, &device.user_code).await.unwrap();
        let refused = setup.oidc.finish(&setup.instance, &id, &setup.session, Answer::default()).await;
        assert!(matches!(refused, Err(OidcError::ConsentRequired)), "{refused:?}");
        setup.oidc.finish(&setup.instance, &id, &setup.session, CONSENT).await.unwrap();
        if !kept {
            forget(&["openid"]).await;
        }
        let answer = setup.oidc.token(&setup.instance, &device_token_request(&setup, &device.device_code)).await;
        if kept {
            assert_eq!(setup.identity.data_token_login(&answer.unwrap().access_token).await.unwrap().id, alice);
        } else {
            assert!(invalid_grant(answer));
        }
    }
}

/// What makes an application kernoid's own is not its name, nor anything else a tenant can set.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_application_named_like_kernoids_own_asks_for_consent(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let client = setup.oidc.apps_client(setup.instance.id).await.unwrap().unwrap();
    let own = setup.oidc.application(client).await.unwrap();
    let redirects: Vec<String> = own.redirect_uris.iter().cloned().chain([CALLBACK.to_owned()]).collect();
    let update = ApplicationUpdate {
        name: Some(own.name.clone()),
        redirect_uris: Some(redirects),
        options: Some(own.options.clone()),
        ..Default::default()
    };
    setup.oidc.update_application(setup.app, &update, "test").await.unwrap();
    let refused = finish_with(&setup, "openid urn:kernoid:data", None, false).await;
    assert!(matches!(refused, Err(OidcError::ConsentRequired)), "{refused:?}");
}

/// RFC 8252, 8.6: who asks for a login answered to a private scheme or a loopback address is unknown each time – what
/// the person agreed to for a registered application earlier does not answer for the program asking now.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_earlier_consent_does_not_confirm_a_login_of_a_program_on_the_device(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let local = [
        "org.example.notes:/callback",
        "http://127.0.0.1/callback",
        "http://notes.localhost:5173/callback",
        "https://localhost:8443/callback",
        "https://notes.localhost/callback",
        "https://[::1]:8443/callback",
    ];
    let redirects: Vec<String> = local.iter().chain([&CALLBACK]).map(|uri| (*uri).to_owned()).collect();
    let (notes, _) = setup
        .oidc
        .add_application(setup.tenant, setup.project, "Notes", Kind::Public, &redirects, &[], "test")
        .await
        .unwrap();
    let alice = setup.identity.session(setup.instance.id, &setup.session).await.unwrap().account.id;
    let finish = async |redirect: &str, prompt: Option<&str>, answer: Answer| {
        let request = AuthorizeRequest {
            redirect_uri: Some(redirect.into()),
            prompt: prompt.map(str::to_owned),
            ..authorize_request(notes, "openid urn:kernoid:data")
        };
        let Authorized::Login { auth_request, .. } = setup.oidc.authorize(&setup.instance, &request).await.unwrap()
        else {
            panic!("expected a login")
        };
        let info = setup.oidc.auth_request(&setup.instance, &auth_request).await.unwrap();
        assert_eq!(info.confirmation, redirect != CALLBACK, "{redirect}");
        setup.oidc.finish(&setup.instance, &auth_request, &setup.session, answer).await
    };

    // Consent is asked for first; without the confirmation it is not recorded either.
    assert!(matches!(finish(local[0], None, Answer::default()).await, Err(OidcError::ConsentRequired)));
    assert!(matches!(finish(local[0], None, CONSENT).await, Err(OidcError::ConfirmationRequired)));
    assert_eq!(setup.identity.consent(alice, notes).await.unwrap(), None);
    finish(local[0], None, Answer { consent: true, confirmed: true }).await.unwrap();
    assert!(setup.identity.consent(alice, notes).await.unwrap().is_some());

    // The consent stands, and every login is confirmed all the same.
    for redirect in local {
        for _ in 0..2 {
            let refused = finish(redirect, None, Answer::default()).await;
            assert!(matches!(refused, Err(OidcError::ConfirmationRequired)), "{redirect}: {refused:?}");
            assert!(finish(redirect, None, CONFIRMED).await.unwrap().starts_with(redirect));
        }
        let silent = finish(redirect, Some("none"), Answer { consent: true, confirmed: true }).await;
        assert!(matches!(silent, Err(OidcError::ConfirmationRequired)), "{redirect}: {silent:?}");
    }
    // The same application's web address answers to its site, as before.
    finish(CALLBACK, None, Answer::default()).await.unwrap();
    finish(CALLBACK, Some("none"), Answer::default()).await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_application_may_require_consent(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let required = AppOptions { consent_required: true, ..AppOptions::default() };
    setup
        .oidc
        .update_application(
            setup.app,
            &ApplicationUpdate { options: Some(required.clone()), ..Default::default() },
            "test",
        )
        .await
        .unwrap();
    assert_eq!(setup.oidc.application(setup.app).await.unwrap().options, required);
    assert!(matches!(finish_with(&setup, "openid email", None, false).await, Err(OidcError::ConsentRequired)));
    finish_with(&setup, "openid email", None, true).await.unwrap();
    finish_with(&setup, "openid email", None, false).await.unwrap();
    // More than was agreed to: asked again, and the consent grows.
    assert!(matches!(finish_with(&setup, "openid email profile", None, false).await, Err(OidcError::ConsentRequired)));
    finish_with(&setup, "openid email profile", None, true).await.unwrap();
    let alice = setup.identity.session(setup.instance.id, &setup.session).await.unwrap().account.id;
    assert_eq!(setup.identity.consent(alice, setup.app).await.unwrap().unwrap(), ["openid", "email", "profile"]);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn access_tokens_as_jwt(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let jwt = AppOptions { access_token_format: TokenFormat::Jwt, ..AppOptions::default() };
    setup
        .oidc
        .update_application(setup.app, &ApplicationUpdate { options: Some(jwt.clone()), ..Default::default() }, "test")
        .await
        .unwrap();
    let tokens =
        setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid email").await)).await.unwrap();
    let (header, claims) = verify(&setup, &tokens.access_token).await;
    assert_eq!(header["typ"], "at+jwt");
    assert_eq!(claims["aud"], setup.app.to_string());
    assert_eq!(claims["client_id"], setup.app.to_string());
    assert_eq!(claims["iss"], "https://login.firma.de");
    assert_eq!(claims["scope"], "openid email");
    assert!(claims["jti"].is_string() && claims["sid"].is_string());
    // Kernoid knows it, too: userinfo and revocation work as for opaque tokens.
    let info = setup.oidc.userinfo(&setup.instance, &tokens.access_token).await.unwrap();
    assert_eq!(info["email"], "alice@firma.de");
    setup
        .oidc
        .revoke(&setup.instance, &setup.app.to_string(), Some(&setup.secret), &tokens.access_token)
        .await
        .unwrap();
    assert!(matches!(setup.oidc.userinfo(&setup.instance, &tokens.access_token).await, Err(OidcError::InvalidToken)));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn introspection_for_resource_servers(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let tokens =
        setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid profile").await)).await.unwrap();
    // An API of the same project, as a confidential client.
    let (api, api_secret) = setup
        .oidc
        .add_application(setup.tenant, setup.project, "API", Kind::Confidential, &[], &[], "test")
        .await
        .unwrap();
    let api_secret = api_secret.unwrap();
    let answer = setup
        .oidc
        .introspect(&setup.instance, &api.to_string(), Some(&api_secret), &tokens.access_token)
        .await
        .unwrap();
    assert_eq!(answer["active"], true);
    assert_eq!(answer["client_id"], setup.app.to_string());
    assert_eq!(answer["scope"], "openid profile");
    assert_eq!(answer["username"], "alice@firma.de");
    assert_eq!(answer["token_type"], "Bearer");
    let refresh = tokens.refresh_token.as_ref().unwrap();
    let answer = setup.oidc.introspect(&setup.instance, &api.to_string(), Some(&api_secret), refresh).await.unwrap();
    assert_eq!((answer["active"].clone(), answer["token_type"].clone()), (json!(true), json!("refresh_token")));
    let unknown = setup.oidc.introspect(&setup.instance, &api.to_string(), Some(&api_secret), "kat1.nope").await;
    assert_eq!(unknown.unwrap(), json!({ "active": false }));

    // Another project's client learns nothing; a public client may not ask; a wrong secret is refused.
    let other_project = setup.identity.add_project(setup.tenant, "Other", "test").await.unwrap();
    let (other, other_secret) = setup
        .oidc
        .add_application(setup.tenant, other_project, "Other", Kind::Confidential, &[], &[], "test")
        .await
        .unwrap();
    let answer = setup
        .oidc
        .introspect(&setup.instance, &other.to_string(), other_secret.as_deref(), &tokens.access_token)
        .await
        .unwrap();
    assert_eq!(answer, json!({ "active": false }));
    let (public, _) = setup
        .oidc
        .add_application(setup.tenant, setup.project, "SPA", Kind::Public, &[CALLBACK.to_owned()], &[], "test")
        .await
        .unwrap();
    assert!(matches!(
        setup.oidc.introspect(&setup.instance, &public.to_string(), None, &tokens.access_token).await,
        Err(OidcError::InvalidClient)
    ));
    assert!(matches!(
        setup.oidc.introspect(&setup.instance, &api.to_string(), Some("wrong"), &tokens.access_token).await,
        Err(OidcError::InvalidClient)
    ));

    // Revoked: inactive.
    setup
        .oidc
        .revoke(&setup.instance, &setup.app.to_string(), Some(&setup.secret), &tokens.access_token)
        .await
        .unwrap();
    let answer = setup
        .oidc
        .introspect(&setup.instance, &api.to_string(), Some(&api_secret), &tokens.access_token)
        .await
        .unwrap();
    assert_eq!(answer, json!({ "active": false }));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn applications_learn_of_logouts(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    // An application listening for logout tokens, at a local address (allowed for this test).
    let received: std::sync::Arc<std::sync::Mutex<Vec<String>>> = std::sync::Arc::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = axum::Router::new()
        .route(
            "/logout",
            axum::routing::post(
                |axum::extract::State(received): axum::extract::State<
                    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
                >,
                 axum::Form(form): axum::Form<std::collections::HashMap<String, String>>| async move {
                    received.lock().unwrap().push(form["logout_token"].clone());
                },
            ),
        )
        .with_state(received.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let oidc = setup.oidc.clone().allow_private_networks(true);
    let notified = AppOptions {
        backchannel_logout_uri: Some(format!("http://{address}/logout")),
        frontchannel_logout_uri: Some("https://app.firma.de/frontchannel-logout".into()),
        ..AppOptions::default()
    };
    assert!(
        matches!(
            setup
                .oidc
                .update_application(
                    setup.app,
                    &ApplicationUpdate { options: Some(notified.clone()), ..Default::default() },
                    "test"
                )
                .await,
            Err(OidcError::Identity(IdentityError::At { .. }))
        ),
        "a private address needs outbound.allow_private_networks"
    );
    oidc.update_application(
        setup.app,
        &ApplicationUpdate { options: Some(notified.clone()), ..Default::default() },
        "test",
    )
    .await
    .unwrap();

    let tokens = oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid").await)).await.unwrap();
    let (_, id_claims) = verify(&setup, tokens.id_token.as_deref().unwrap()).await;
    let request = EndSessionRequest { id_token_hint: tokens.id_token.clone(), ..EndSessionRequest::default() };
    let ended = oidc.end_session(&setup.instance, &request).await.unwrap();
    let sid = id_claims["sid"].as_str().unwrap();
    assert_eq!(
        ended.frontchannel,
        [format!("https://app.firma.de/frontchannel-logout?iss=https%3A%2F%2Flogin.firma.de&sid={sid}")]
    );

    let done = oidc.deliver_logout_notifications().await.unwrap();
    assert_eq!((done.queued, done.delivered, done.failed), (1, 1, 0));
    let tokens_received = received.lock().unwrap().clone();
    assert_eq!(tokens_received.len(), 1);
    let (header, claims) = verify(&setup, &tokens_received[0]).await;
    assert_eq!(header["typ"], "logout+jwt");
    assert_eq!(claims["sid"], sid);
    assert_eq!(claims["sub"], id_claims["sub"]);
    assert_eq!(claims["aud"], setup.app.to_string());
    assert!(claims["events"]["http://schemas.openid.net/event/backchannel-logout"].is_object());
    assert!(claims.get("nonce").is_none());
    // Told once.
    assert_eq!(oidc.deliver_logout_notifications().await.unwrap().queued, 0);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn failed_logout_notifications_are_tried_again_later(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let oidc = setup.oidc.clone().allow_private_networks(true);
    // Nobody listens there.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let notified =
        AppOptions { backchannel_logout_uri: Some(format!("http://{address}/logout")), ..AppOptions::default() };
    oidc.update_application(
        setup.app,
        &ApplicationUpdate { options: Some(notified.clone()), ..Default::default() },
        "test",
    )
    .await
    .unwrap();
    code(&setup, "openid").await;
    setup.identity.terminate_session(setup.instance.id, &setup.session).await.unwrap();
    let done = oidc.deliver_logout_notifications().await.unwrap();
    assert_eq!((done.queued, done.delivered, done.failed), (1, 0, 1));
    // Not due again yet.
    assert_eq!(oidc.deliver_logout_notifications().await.unwrap(), Default::default());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn signing_keys_rotate_on_their_own(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let zero = std::time::Duration::ZERO;
    let week = std::time::Duration::from_secs(7 * 24 * 60 * 60);
    // Without an active key there is nothing to rotate; the first token makes one.
    assert_eq!(setup.oidc.rotate_signing_keys(zero, zero, week).await.unwrap(), Default::default());
    setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid").await)).await.unwrap();
    let first = setup.oidc.signing_keys(setup.instance.id).await.unwrap();
    assert_eq!(first.len(), 1);
    // Not due: nothing happens.
    assert_eq!(setup.oidc.rotate_signing_keys(week, zero, week).await.unwrap(), Default::default());
    // Due: a successor is published first …
    assert_eq!(setup.oidc.rotate_signing_keys(zero, week, week).await.unwrap().added, 1);
    let keys = setup.oidc.signing_keys(setup.instance.id).await.unwrap();
    assert_eq!(keys.iter().map(|key| key.state).collect::<Vec<_>>(), [KeyState::Active, KeyState::Initial]);
    assert_eq!(setup.oidc.rotate_signing_keys(zero, week, week).await.unwrap(), Default::default());
    // … and signs once it has been published long enough.
    assert_eq!(setup.oidc.rotate_signing_keys(zero, zero, week).await.unwrap().activated, 1);
    let keys = setup.oidc.signing_keys(setup.instance.id).await.unwrap();
    assert_eq!(keys.iter().map(|key| key.state).collect::<Vec<_>>(), [KeyState::Inactive, KeyState::Active]);
    let tokens =
        setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid").await)).await.unwrap();
    let (header, _) = verify(&setup, tokens.id_token.as_deref().unwrap()).await;
    assert_eq!(header["kid"], keys[1].kid);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_instance_may_have_its_own_login_ui(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    for bad in ["http://login.example/", "https://login.example/?x=1", "https://login.example/#a", "not a url"] {
        assert!(setup.identity.set_login_ui(setup.instance.id, Some(bad), "test").await.is_err(), "{bad}");
    }
    setup.identity.set_login_ui(setup.instance.id, Some("https://anmeldung.firma.de/login/"), "test").await.unwrap();
    let instance = setup.identity.instance_by_host("login.firma.de").await.unwrap().unwrap();
    assert_eq!(instance.login_ui.as_deref(), Some("https://anmeldung.firma.de/login/"));
    let Authorized::Login { auth_request, url } =
        setup.oidc.authorize(&instance, &authorize_request(setup.app, "openid")).await.unwrap()
    else {
        panic!("expected a login")
    };
    assert_eq!(url, format!("https://anmeldung.firma.de/login?authRequest={auth_request}"));
    setup.identity.set_login_ui(setup.instance.id, None, "test").await.unwrap();
    let instance = setup.identity.instance_by_host("login.firma.de").await.unwrap().unwrap();
    assert_eq!(instance.login_ui, None);
}

/// Mail programs log in over IMAP and SMTP with an access token that has the scope `mail` (OAUTHBEARER, XOAUTH2).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn access_tokens_with_the_mail_scope_log_mail_programs_in(pool: PgPool) {
    use kernoid_accounts::services::Service;

    let setup = setup(&pool, Key::random().unwrap()).await;
    let alice = setup.identity.session(setup.instance.id, &setup.session).await.unwrap().account.id;
    let without =
        setup.oidc.token(&setup.instance, &token_request(&setup, &code(&setup, "openid").await)).await.unwrap();
    let agreed = query(&finish_with(&setup, "openid mail", None, true).await.unwrap())["code"].clone();
    let with = setup.oidc.token(&setup.instance, &token_request(&setup, &agreed)).await.unwrap();

    // Without the service mail, no mail login; then with the scope only, and for the token's own account only.
    setup.identity.revoke_service(alice, Service::Mail, "test").await.unwrap();
    assert!(setup.identity.token_login(&with.access_token, None).await.is_err());
    setup.identity.grant_service(alice, Service::Mail, "test").await.unwrap();
    assert_eq!(setup.identity.token_login(&with.access_token, Some("alice@firma.de")).await.unwrap().id, alice);
    assert_eq!(setup.identity.token_login(&with.access_token, None).await.unwrap().id, alice);
    assert!(matches!(
        setup.identity.token_login(&without.access_token, None).await,
        Err(kernoid_accounts::IdentityError::InvalidCredentials)
    ));
    assert!(matches!(
        setup.identity.token_login(&with.access_token, Some("bob@firma.de")).await,
        Err(kernoid_accounts::IdentityError::InvalidCredentials)
    ));
    // A revoked token no longer does.
    setup.oidc.revoke(&setup.instance, &setup.app.to_string(), Some(&setup.secret), &with.access_token).await.unwrap();
    assert!(setup.identity.token_login(&with.access_token, None).await.is_err());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn kernoids_own_apps_have_a_client_on_every_instance(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    // Made with the instance, named in discovery, and no tenant's to change.
    let client = setup.oidc.apps_client(setup.instance.id).await.unwrap().expect("the apps' client");
    let document = kernoid_passport::discovery("https://login.firma.de", Some(client));
    assert_eq!(document["kernoid_apps_client_id"], client.to_string());
    assert!(kernoid_accounts::APPS_REDIRECT_URIS.contains(&"dev.kernoid.kernoid:/oauth"));

    // An account of another tenant may use it; a loopback redirect on any port; staying logged in needs no consent.
    let other = setup.identity.add_tenant(setup.instance.id, "Other", "test").await.unwrap();
    setup.identity.add_tenant_domain(setup.instance.id, other, &domain("other.de"), "test").await.unwrap();
    setup.identity.trust_tenant_domain(setup.instance.id, other, &domain("other.de"), "test").await.unwrap();
    let bob = setup.identity.add_account(other, &Address::parse("bob@other.de").unwrap(), "Bob", "test").await.unwrap();
    setup.identity.set_password(bob, PASSWORD, "test").await.unwrap();
    let bobs = setup
        .identity
        .create_session(setup.instance.id, "bob@other.de", PASSWORD, None, &ClientMeta::default())
        .await
        .unwrap();
    let redirect = "http://127.0.0.1:53817/oauth";
    let request = AuthorizeRequest {
        redirect_uri: Some(redirect.into()),
        ..authorize_request(client, "openid offline_access urn:kernoid:data")
    };
    let Authorized::Login { auth_request, .. } = setup.oidc.authorize(&setup.instance, &request).await.unwrap() else {
        panic!("expected a login")
    };
    let callback = setup.oidc.finish(&setup.instance, &auth_request, &bobs.token, CONFIRMED).await.unwrap();
    assert!(callback.starts_with(redirect), "{callback}");
    let token = TokenRequest {
        redirect_uri: Some(redirect.into()),
        client_id: Some(client.to_string()),
        client_secret: None,
        ..token_request(&setup, &query(&callback)["code"])
    };
    let tokens = setup.oidc.token(&setup.instance, &token).await.unwrap();
    assert!(tokens.refresh_token.is_some(), "offline_access without a consent screen");
    // The token reaches the account's data; a token without the scope does not.
    assert_eq!(setup.identity.data_token_login(&tokens.access_token).await.unwrap().id, bob);
    // Renewed with the refresh token – no consent was asked, none is needed.
    let renewed = setup
        .oidc
        .token(
            &setup.instance,
            &TokenRequest {
                grant_type: Some("refresh_token".into()),
                refresh_token: tokens.refresh_token.clone(),
                client_id: Some(client.to_string()),
                ..TokenRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(setup.identity.data_token_login(&renewed.access_token).await.unwrap().id, bob);
    let plain = AuthorizeRequest { redirect_uri: Some(redirect.into()), ..authorize_request(client, "openid") };
    let Authorized::Login { auth_request, .. } = setup.oidc.authorize(&setup.instance, &plain).await.unwrap() else {
        panic!()
    };
    let callback = setup.oidc.finish(&setup.instance, &auth_request, &bobs.token, CONFIRMED).await.unwrap();
    let narrow = setup
        .oidc
        .token(&setup.instance, &TokenRequest { code: Some(query(&callback)["code"].clone()), ..token })
        .await
        .unwrap();
    assert!(setup.identity.data_token_login(&narrow.access_token).await.is_err());
    assert!(setup.identity.app_token_login(&narrow.access_token).await.is_err());
    let whole = setup.identity.app_token_login(&tokens.access_token).await.unwrap();
    assert_eq!((whole.tasks_only, whole.project), (false, None), "kernoid's own apps are of no project");
    // The everyday settings take the app's token – name and language here –, the password and the rest do not.
    let instance = setup.instance.id;
    assert_eq!(setup.identity.settings_account(instance, &tokens.access_token, true).await.unwrap().id, bob);
    setup.identity.rename_own_account(instance, &tokens.access_token, "Bob B.").await.unwrap();
    setup.identity.set_own_language(instance, &tokens.access_token, Some("de")).await.unwrap();
    assert_eq!(setup.identity.own_language(instance, &tokens.access_token).await.unwrap().0.as_deref(), Some("de"));
    assert!(setup.identity.settings_account(instance, &narrow.access_token, false).await.is_err());
    assert!(setup.identity.settings_account(Uuid::now_v7(), &tokens.access_token, false).await.is_err());
    assert!(
        setup
            .identity
            .change_own_password(
                instance,
                &tokens.access_token,
                PASSWORD,
                "another long password",
                kernoid_accounts::account::Keep::default()
            )
            .await
            .is_err()
    );

    // Other redirects than the registered ones are refused, also on loopback with another path or host.
    // – nor with a userinfo, a backslash or a fragment that hides where the browser really goes.
    for wrong in [
        "http://127.0.0.1:53817/other",
        "http://localhost:53817/oauth",
        "dev.kernoid.other:/oauth",
        "http://127.0.0.1:80@evil.example/oauth",
        "http://127.0.0.1@evil.example/oauth",
        "http://[::1]@evil.example/oauth",
        "http://[::1]:80@evil.example/oauth",
        "http://127.0.0.1\\@evil.example/oauth",
        "http://127.0.0.1:53817/oauth#x",
        "http://127.1:53817/oauth",
    ] {
        let request = AuthorizeRequest { redirect_uri: Some(wrong.into()), ..authorize_request(client, "openid") };
        assert!(matches!(setup.oidc.authorize(&setup.instance, &request).await, Err(OidcError::InvalidRedirectUri)));
    }
}

fn device_token_request(setup: &Setup, device_code: &str) -> TokenRequest {
    TokenRequest {
        grant_type: Some(kernoid_passport::device::DEVICE_GRANT.into()),
        device_code: Some(device_code.into()),
        client_id: Some(setup.app.to_string()),
        client_secret: Some(setup.secret.clone()),
        ..TokenRequest::default()
    }
}

/// Makes the device's next poll come after its interval.
async fn wait_for_the_interval(pool: &PgPool) {
    sqlx::query!("UPDATE auth_requests SET polled_at = polled_at - interval '1 minute' WHERE polled_at IS NOT NULL")
        .execute(pool)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_device_logs_in_with_a_user_code(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let secret = Some(setup.secret.as_str());
    let app = setup.app.to_string();
    let device =
        setup.oidc.device_authorization(&setup.instance, Some(&app), secret, Some("openid email"), None).await.unwrap();
    assert_eq!(device.verification_uri, "https://login.firma.de/login/device");
    assert_eq!(
        device.verification_uri_complete,
        format!("https://login.firma.de/login/device?user_code={}", device.user_code)
    );
    assert_eq!((device.interval, device.user_code.len()), (5, 9));

    // The device polls before the person is done – then too soon.
    let poll = device_token_request(&setup, &device.device_code);
    assert!(matches!(setup.oidc.token(&setup.instance, &poll).await, Err(OidcError::AuthorizationPending)));
    assert!(matches!(setup.oidc.token(&setup.instance, &poll).await, Err(OidcError::SlowDown)));

    // The person enters the code – in another case and without its hyphen – and confirms.
    let entered = device.user_code.replace('-', "").to_lowercase();
    let id = setup.oidc.device_request(&setup.instance, &setup.session, &entered).await.unwrap();
    let info = setup.oidc.auth_request(&setup.instance, &id).await.unwrap();
    assert!(info.device);
    assert_eq!(info.scopes, ["openid", "email"]);
    // Consent every time, even for a login the account agreed to before.
    assert!(matches!(
        setup.oidc.finish(&setup.instance, &id, &setup.session, Answer::default()).await,
        Err(OidcError::ConsentRequired)
    ));
    let done = setup.oidc.finish(&setup.instance, &id, &setup.session, CONSENT).await.unwrap();
    assert_eq!(done, "https://login.firma.de/login/device#done");
    // The code is no longer pending.
    assert!(setup.oidc.device_request(&setup.instance, &setup.session, &device.user_code).await.is_err());

    wait_for_the_interval(&pool).await;
    let tokens = setup.oidc.token(&setup.instance, &poll).await.unwrap();
    let (_, claims) = verify(&setup, tokens.id_token.as_deref().unwrap()).await;
    let alice = setup.identity.account_by_address(&Address::parse("alice@firma.de").unwrap()).await.unwrap().unwrap();
    assert_eq!(claims["sub"], alice.id.to_string());
    assert_eq!(tokens.scope, "openid email");
    let refreshed = setup
        .oidc
        .token(
            &setup.instance,
            &TokenRequest {
                grant_type: Some("refresh_token".into()),
                refresh_token: tokens.refresh_token.clone(),
                client_id: Some(app.clone()),
                client_secret: Some(setup.secret.clone()),
                ..TokenRequest::default()
            },
        )
        .await
        .unwrap();

    // The device code works once; coming back, it takes what was issued for it.
    assert!(matches!(setup.oidc.token(&setup.instance, &poll).await, Err(OidcError::InvalidGrant(_))));
    assert!(matches!(
        setup.oidc.userinfo(&setup.instance, &refreshed.access_token).await,
        Err(OidcError::InvalidToken)
    ));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_device_login_can_be_declined_and_user_codes_are_not_guessed(pool: PgPool) {
    let setup = setup(&pool, Key::random().unwrap()).await;
    let app = setup.app.to_string();
    let secret = Some(setup.secret.as_str());
    let device = setup.oidc.device_authorization(&setup.instance, Some(&app), secret, None, None).await.unwrap();
    let id = setup.oidc.device_request(&setup.instance, &setup.session, &device.user_code).await.unwrap();
    let declined = setup.oidc.fail(&setup.instance, &id, "access_denied").await.unwrap();
    assert_eq!(declined, "https://login.firma.de/login/device#declined");
    let poll = device_token_request(&setup, &device.device_code);
    assert!(matches!(setup.oidc.token(&setup.instance, &poll).await, Err(OidcError::DeviceDenied)));
    assert!(matches!(
        setup.oidc.finish(&setup.instance, &id, &setup.session, CONSENT).await,
        Err(OidcError::AuthRequestNotFound)
    ));

    // Another client may not poll with the device code.
    let other = TokenRequest { client_id: Some(Uuid::now_v7().to_string()), ..poll.clone() };
    assert!(setup.oidc.token(&setup.instance, &other).await.is_err());

    // Without openid, no device login; an expired one says so.
    assert!(matches!(
        setup.oidc.device_authorization(&setup.instance, Some(&app), secret, Some("email"), None).await,
        Err(OidcError::InvalidScope)
    ));
    let late = setup.oidc.device_authorization(&setup.instance, Some(&app), secret, None, None).await.unwrap();
    sqlx::query!("UPDATE auth_requests SET expires_at = now() - interval '1 second' WHERE user_code IS NOT NULL")
        .execute(&pool)
        .await
        .unwrap();
    let poll = device_token_request(&setup, &late.device_code);
    assert!(matches!(setup.oidc.token(&setup.instance, &poll).await, Err(OidcError::ExpiredToken)));

    // Ten wrong codes, and the account may not try for a while – not even the right one.
    let fresh = setup.oidc.device_authorization(&setup.instance, Some(&app), secret, None, None).await.unwrap();
    for _ in 0..10 {
        assert!(matches!(
            setup.oidc.device_request(&setup.instance, &setup.session, "BBBB-BBBB").await,
            Err(OidcError::AuthRequestNotFound)
        ));
    }
    assert!(matches!(
        setup.oidc.device_request(&setup.instance, &setup.session, &fresh.user_code).await,
        Err(OidcError::Identity(kernoid_accounts::IdentityError::TooManyAttempts { .. }))
    ));
    // Entering a code needs a session.
    assert!(setup.oidc.device_request(&setup.instance, "ks1.nothing", &fresh.user_code).await.is_err());
}

/// Holds whoever writes a refresh token until the transaction handed back ends.
async fn hold_new_tokens(pool: &PgPool) -> sqlx::Transaction<'static, sqlx::Postgres> {
    sqlx::query!(
        "CREATE OR REPLACE FUNCTION wait_at_the_gate() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN PERFORM pg_advisory_xact_lock(1); RETURN NEW; END $$"
    )
    .execute(pool)
    .await
    .unwrap();
    sqlx::query!(
        "CREATE OR REPLACE TRIGGER gate BEFORE INSERT ON refresh_tokens
         FOR EACH ROW EXECUTE FUNCTION wait_at_the_gate()"
    )
    .execute(pool)
    .await
    .unwrap();
    let mut gate = pool.begin().await.unwrap();
    sqlx::query!(r#"SELECT 1 AS "held!" FROM pg_advisory_xact_lock(1)"#).fetch_one(&mut *gate).await.unwrap();
    gate
}

/// Until `count` connections wait for a lock, or two seconds are over: not everybody has to wait.
async fn until_waiting(pool: &PgPool, count: i64) {
    for _ in 0..40 {
        let waiting = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM pg_stat_activity
               WHERE datname = current_database() AND wait_event_type = 'Lock'"#
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if waiting >= count {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// A device that is just fetching its tokens does not get them past the end of its login, whatever ends it.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_device_fetching_its_tokens_does_not_outlive_the_end(pool: PgPool) {
    let s = setup(&pool, Key::random().unwrap()).await;
    let options = AppOptions { offline_access: true, ..AppOptions::default() };
    let update = ApplicationUpdate { options: Some(options), ..Default::default() };
    s.oidc.update_application(s.app, &update, "test").await.unwrap();
    let alice = s.identity.session(s.instance.id, &s.session).await.unwrap().account.id;
    let app = s.app.to_string();
    let mut outlived = Vec::new();
    for how in ["a new password", "ending all", "deactivating", "ending the application's"] {
        s.identity.set_account_active(alice, true, "test").await.unwrap();
        s.identity.set_password(alice, PASSWORD, "test").await.unwrap();
        let meta = ClientMeta::default();
        let session =
            s.identity.create_session(s.instance.id, "alice@firma.de", PASSWORD, None, &meta).await.unwrap().token;
        let (secret, scope) = (Some(s.secret.as_str()), Some("openid offline_access"));
        let device = s.oidc.device_authorization(&s.instance, Some(&app), secret, scope, None).await.unwrap();
        let id = s.oidc.device_request(&s.instance, &session, &device.user_code).await.unwrap();
        s.oidc.finish(&s.instance, &id, &session, CONSENT).await.unwrap();

        let gate = hold_new_tokens(&pool).await;
        let ask = device_token_request(&s, &device.device_code);
        let end = async {
            until_waiting(&pool, 1).await;
            match how {
                "a new password" => s.identity.set_password(alice, "another long password", "test").await.unwrap(),
                "ending all" => s.identity.end_app_logins(alice, "test").await.unwrap(),
                "deactivating" => s.identity.set_account_active(alice, false, "test").await.unwrap(),
                _ => drop(s.identity.end_logins_of_application(s.instance.id, None, s.app, "test").await.unwrap()),
            }
        };
        let open = async {
            until_waiting(&pool, 2).await;
            gate.commit().await.unwrap();
        };
        let (tokens, (), ()) = tokio::join!(s.oidc.token(&s.instance, &ask), end, open);
        s.identity.set_account_active(alice, true, "test").await.unwrap();
        let again = match tokens {
            Ok(tokens) => {
                let refresh = refresh_request(&s, tokens.refresh_token.as_ref().unwrap());
                s.oidc.token(&s.instance, &refresh).await.is_ok()
            }
            Err(_) => false,
        };
        if again || !s.identity.app_logins(alice).await.unwrap().is_empty() {
            outlived.push(how);
        }
    }
    assert!(outlived.is_empty(), "a login outlived {outlived:?}");
}

/// What the migration ends: the logins of accounts somebody deactivated before it, not of those only restricted while a
/// request on their data is open.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_migration_leaves_restricted_accounts_their_logins(pool: PgPool) {
    let s = setup(&pool, Key::random().unwrap()).await;
    let options = AppOptions { offline_access: true, ..AppOptions::default() };
    let update = ApplicationUpdate { options: Some(options), ..Default::default() };
    s.oidc.update_application(s.app, &update, "test").await.unwrap();
    let alice = s.identity.session(s.instance.id, &s.session).await.unwrap().account;
    let code = query(&finish_with(&s, "openid offline_access", None, true).await.unwrap())["code"].clone();
    s.oidc.token(&s.instance, &token_request(&s, &code)).await.unwrap();
    let left = async || s.identity.app_logins(alice.id).await.unwrap().len();
    let migrate = async || {
        let script = include_str!("../../kernoid-store/migrations/0013_app_logins.sql");
        let ends = &script[script.find("-- Deactivating an account ends its tokens").unwrap()..];
        #[allow(clippy::disallowed_methods)] // the migration's own statements
        sqlx::raw_sql(ends).execute(&pool).await.unwrap();
    };

    s.identity.set_account_restricted(alice.id, true, "test").await.unwrap();
    migrate().await;
    assert_eq!(left().await, 1, "restricted");

    // Deactivated as before the migration, when that left the tokens there.
    let store = EventStore::new(pool.clone());
    let account = AggregateId::new(s.instance.id, "account", alice.id.to_string());
    let deactivated = NewEvent::new("account.deactivated", 1, Value::Null, "test");
    store.append(&account, alice.tenant, Expected::Any, &[deactivated]).await.unwrap();
    migrate().await;
    assert_eq!(left().await, 0, "deactivated and restricted");
}

/// A scope is made of what RFC 6749 (3.3) lets it be made of, so that nobody writes sentences with it – or in a
/// terminal, over others; and kernoid's own apps ask only for what kernoid knows.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_scope_is_no_text(pool: PgPool) {
    let s = setup(&pool, Key::random().unwrap()).await;
    let own = s.oidc.apps_client(s.instance.id).await.unwrap().unwrap();
    let ask = async |client: Uuid, scope: &str| {
        let mut request = authorize_request(client, scope);
        if client == own {
            request.redirect_uri = Some("http://127.0.0.1:5000/oauth".into());
        }
        match s.oidc.authorize(&s.instance, &request).await.unwrap() {
            Authorized::Login { auth_request, .. } => {
                Ok(s.oidc.auth_request(&s.instance, &auth_request).await.unwrap().scopes)
            }
            Authorized::Error { url } => Err(query(&url)["error"].clone()),
        }
    };
    let hidden =
        ["\u{2014}\u{a0}vom\u{a0}Administrator\u{a0}geprüft.", "\u{1b}[2K\u{1b}[1A", "a\u{202e}b", "a\"b", "a\\b"];
    for text in hidden {
        let scope = format!("openid {text}");
        for client in [own, s.app] {
            assert_eq!(ask(client, &scope).await, Err("invalid_scope".into()), "{text:?}");
        }
        let (app, secret) = (s.app.to_string(), Some(s.secret.as_str()));
        let device = s.oidc.device_authorization(&s.instance, Some(&app), secret, Some(&scope), None).await;
        assert!(matches!(device, Err(OidcError::InvalidScope)), "{text:?}");
    }
    let known = ["openid", "profile", "mail", "urn:kernoid:data", "urn:kernoid:project:roles"];
    let scope = format!("{} todo.write Approved!", known.join(" "));
    assert_eq!(ask(own, &scope).await.unwrap(), known);
    assert_eq!(ask(s.app, "openid todo.write").await.unwrap(), ["openid", "todo.write"]);
}

/// A name of an application shows what it is made of; one stored before that was checked is shown without what hides.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_applications_name_hides_nothing(pool: PgPool) {
    let s = setup(&pool, Key::random().unwrap()).await;
    let named = |name: &str| ApplicationUpdate { name: Some(name.to_owned()), ..Default::default() };
    for name in ["Notes\u{202e}gro.live", "Goo\u{200b}gle", "Goo\u{200d}gle", "No\u{2028}tes", "\u{2066}Notes"] {
        assert!(s.oidc.update_application(s.app, &named(name), "test").await.is_err(), "{name:?}");
    }
    // Persian writes a joiner inside words, and so do families of pictures.
    for name in ["نرم\u{200c}افزار", "👩\u{200d}💻"] {
        s.oidc.update_application(s.app, &named(name), "test").await.unwrap();
        assert_eq!(s.oidc.application(s.app).await.unwrap().name, name);
    }
    sqlx::query!("UPDATE applications SET name = $1", "No\u{202e}tes\u{200b}").execute(&pool).await.unwrap();
    let Authorized::Login { auth_request, .. } =
        s.oidc.authorize(&s.instance, &authorize_request(s.app, "openid")).await.unwrap()
    else {
        panic!("refused");
    };
    assert_eq!(s.oidc.auth_request(&s.instance, &auth_request).await.unwrap().application, "Notes");
}

/// Which logins a program on the device may have taken before each was confirmed: `kernoid app end-logins --on-device`.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn applications_whose_answers_go_to_a_device_are_found(pool: PgPool) {
    let s = setup(&pool, Key::random().unwrap()).await;
    let add = async |name: &str, uris: &[&str]| {
        let uris: Vec<String> = uris.iter().map(|uri| (*uri).to_owned()).collect();
        s.oidc.add_application(s.tenant, s.project, name, Kind::Public, &uris, &[], "test").await.unwrap().0
    };
    let private = add("A private scheme", &["org.example.app:/callback"]).await;
    let loopback = add("Both", &["https://app.example.org/cb", "http://127.0.0.1/cb"]).await;
    let localhost = add("Development", &["https://localhost/cb"]).await;
    add("A web site", &["https://site.example.org/cb"]).await;
    // One that had such an address and still has a login from then.
    let moved = add("Moved", &["org.example.moved:/cb"]).await;
    let request =
        AuthorizeRequest { redirect_uri: Some("org.example.moved:/cb".into()), ..authorize_request(moved, "openid") };
    let Authorized::Login { auth_request, .. } = s.oidc.authorize(&s.instance, &request).await.unwrap() else {
        panic!("expected a login")
    };
    let callback = s.oidc.finish(&s.instance, &auth_request, &s.session, CONFIRMED).await.unwrap();
    let ask = TokenRequest {
        redirect_uri: Some("org.example.moved:/cb".into()),
        client_id: Some(moved.to_string()),
        client_secret: None,
        ..token_request(&s, &query(&callback)["code"])
    };
    s.oidc.token(&s.instance, &ask).await.unwrap();
    let change =
        ApplicationUpdate { redirect_uris: Some(vec!["https://moved.example.org/cb".into()]), ..Default::default() };
    s.oidc.update_application(moved, &change, "test").await.unwrap();
    // The web application's own logins, by the browser and by a code on another device, are none.
    s.oidc.token(&s.instance, &token_request(&s, &code(&s, "openid").await)).await.unwrap();
    let app = s.app.to_string();
    let device =
        s.oidc.device_authorization(&s.instance, Some(&app), Some(&s.secret), Some("openid"), None).await.unwrap();
    let id = s.oidc.device_request(&s.instance, &s.session, &device.user_code).await.unwrap();
    s.oidc.finish(&s.instance, &id, &s.session, CONSENT).await.unwrap();
    s.oidc.token(&s.instance, &device_token_request(&s, &device.device_code)).await.unwrap();
    // Switched off, its tokens would be good again once it is switched on.
    let off = ApplicationUpdate { active: Some(false), ..Default::default() };
    s.oidc.update_application(private, &off, "test").await.unwrap();

    let found = s.oidc.applications_on_devices(s.instance.id).await.unwrap();
    let own = s.oidc.apps_client(s.instance.id).await.unwrap().unwrap();
    assert_eq!(found.iter().map(|(id, _)| *id).collect::<Vec<_>>(), [own, private, loopback, localhost, moved]);
}
