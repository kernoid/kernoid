// SPDX-License-Identifier: AGPL-3.0-or-later
//! ACME certificates as the `api` processes use them: served by SNI from PostgreSQL, the CA's HTTP-01 challenges
//! answered from PostgreSQL, everything else on the HTTP port sent to HTTPS. Ordering against a CA is tested by hand
//! with Pebble (see `docs/operations.md`).

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use http_body_util::BodyExt;
use kernoid_accounts::{DomainName, Identity};
use kernoid_config::Http;
use kernoid_server::acme::{Certificates, http_router, issued, prepare_next_key, status, use_next_key};
use kernoid_store::events::EventStore;
use kernoid_store::{MainKeys, Purpose, crypto::Key};
use sqlx::PgPool;
use tower::ServiceExt;

fn free_port() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn stored_certificates_are_served_by_name(pool: PgPool) {
    let identity = Identity::new(EventStore::new(pool.clone()));
    identity.add_instance("Firma", &DomainName::parse("login.firma.de").unwrap(), "test").await.unwrap();
    let main = MainKeys::new(Key::random().unwrap(), Vec::new());

    // What the worker stores after an order: the chain, the key sealed with the main key.
    use kernoid_crypt::pki::issue::{Algorithm, KeyPair, Params};
    let key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
    let issued = Params::new(["login.firma.de"]).self_signed(&key).unwrap();
    let sealed = main.seal_secret(Purpose::TlsKey, b"kernoid/tls-key/v1/login.firma.de", key.pkcs8_der()).unwrap();
    sqlx::query!(
        "INSERT INTO tls_certificates (domain, chain_pem, key_sealed, not_after)
         VALUES ('login.firma.de', $1, $2, now() + interval '60 days')",
        issued.pem(),
        sealed,
    )
    .execute(&pool)
    .await
    .unwrap();
    let certificates = Arc::new(Certificates::new(pool.clone(), main, None));
    assert_eq!(certificates.refresh().await.unwrap(), 1);
    assert_eq!(certificates.refresh().await.unwrap(), 0, "only what changed is loaded again");
    let states = status(&pool).await.unwrap();
    assert_eq!((states[0].domain.as_str(), states[0].not_after.is_some()), ("login.firma.de", true));

    let http = Http { listen: free_port(), ..Http::default() };
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn({
        let http = http.clone();
        let app = axum::Router::new().route("/hello", axum::routing::get(|| async { "hello" }));
        async move {
            kernoid_server::serve_with(
                &http,
                app,
                async {
                    let _ = stopped.await;
                },
                Some(certificates),
            )
            .await
        }
    });
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates({
            let mut roots = rustls::RootCertStore::empty();
            roots.add(rustls::pki_types::CertificateDer::from(issued.der().to_vec())).unwrap();
            roots
        })
        .with_no_client_auth();
    let client = kernoid_http::Client::builder()
        .tls(tls)
        .resolve("login.firma.de", http.listen.ip())
        .resolve("other.firma.de", http.listen.ip())
        .build()
        .unwrap();
    let mut answer = None;
    for _ in 0..50 {
        match client.get(format!("https://login.firma.de:{}/hello", http.listen.port())).send().await {
            Ok(response) => {
                answer = Some(response);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    assert_eq!(answer.expect("served over TLS").text(1024).await.unwrap(), "hello");
    // A name without a certificate gets none.
    assert!(client.get(format!("https://other.firma.de:{}/hello", http.listen.port())).send().await.is_err());
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), server).await.unwrap().unwrap().unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn challenges_are_answered_and_the_rest_goes_to_https(pool: PgPool) {
    let identity = Identity::new(EventStore::new(pool.clone()));
    identity.add_instance("Firma", &DomainName::parse("login.firma.de").unwrap(), "test").await.unwrap();
    sqlx::query!(
        "INSERT INTO acme_challenges (token, key_authorization, expires_at)
         VALUES ('tok-1', 'tok-1.thumbprint', now() + interval '1 hour')"
    )
    .execute(&pool)
    .await
    .unwrap();
    let app = http_router(pool.clone(), identity);
    let get = |path: &str, host: &str| Request::get(path).header(header::HOST, host).body(Body::empty()).unwrap();

    let answer = app.clone().oneshot(get("/.well-known/acme-challenge/tok-1", "login.firma.de")).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    assert_eq!(answer.into_body().collect().await.unwrap().to_bytes(), "tok-1.thumbprint");
    let unknown = app.clone().oneshot(get("/.well-known/acme-challenge/nope", "login.firma.de")).await.unwrap();
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

    let moved = app.clone().oneshot(get("/login/account?x=1", "login.firma.de:80")).await.unwrap();
    assert_eq!(moved.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(moved.headers()[header::LOCATION], "https://login.firma.de/login/account?x=1");
    // No redirects for names that are not an instance's.
    let elsewhere = app.oneshot(get("/", "evil.example")).await.unwrap();
    assert_eq!(elsewhere.status(), StatusCode::NOT_FOUND);
}

/// Domains no CA issues for do not keep those behind them from their turn.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn local_domains_take_nobodys_place(pool: PgPool) {
    let identity = Identity::new(EventStore::new(pool.clone()));
    let instance = identity.add_instance("Dev", &DomainName::parse("a.localhost").unwrap(), "test").await.unwrap();
    for n in 0..kernoid_server::acme::ORDERS_PER_ROUND {
        let domain = DomainName::parse(&format!("a{n}.localhost")).unwrap();
        identity.add_instance_domain(instance, &domain, "test").await.unwrap();
    }
    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let config = kernoid_config::Acme {
        // Nothing listens there: whether a round has something to order shows in that it asks.
        directory: format!("https://{}/dir", free_port()),
        contact: vec!["mailto:ops@firma.de".into()],
        terms_agreed: true,
        http_listen: free_port(),
        renew_days: 30,
        ca_root: None,
    };
    let orderer = kernoid_server::acme::Orderer::new(pool, main, config).unwrap();
    assert!(orderer.renew().await.is_ok(), "nothing to order");
    identity.add_instance("Firma", &DomainName::parse("login.firma.de").unwrap(), "test").await.unwrap();
    assert!(orderer.renew().await.is_err(), "the CA is asked for login.firma.de");
}

/// Ordering against a test CA: Pebble, with its HTTP-01 requests reaching `http_router` on this host – run with
/// `KERNOID_TEST_ACME_DIRECTORY` (e.g. `https://localhost:14000/dir`), `KERNOID_TEST_ACME_ROOT` (the CA's root for its
/// own HTTPS, PEM) and `KERNOID_TEST_ACME_HTTP` (where the CA's requests arrive, e.g. `0.0.0.0:5002`); Pebble's DNS
/// must resolve `login.firma.de` to this host (`docs/operations.md`).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
#[ignore = "needs a test CA (Pebble)"]
async fn orders_from_a_test_ca(pool: PgPool) {
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let identity = Identity::new(EventStore::new(pool.clone()));
    identity.add_instance("Firma", &DomainName::parse("login.firma.de").unwrap(), "test").await.unwrap();
    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let config = kernoid_config::Acme {
        directory: var("KERNOID_TEST_ACME_DIRECTORY"),
        contact: vec!["mailto:ops@firma.de".into()],
        terms_agreed: true,
        http_listen: var("KERNOID_TEST_ACME_HTTP").parse().unwrap(),
        renew_days: 30,
        ca_root: Some(var("KERNOID_TEST_ACME_ROOT").into()),
    };
    let listener = tokio::net::TcpListener::bind(config.http_listen).await.unwrap();
    let server = tokio::spawn(axum::serve(listener, http_router(pool.clone(), identity)).into_future());

    let orderer = kernoid_server::acme::Orderer::new(pool.clone(), main.clone(), config).unwrap();
    let renewed = orderer.renew().await.unwrap();
    let states = status(&pool).await.unwrap();
    assert_eq!(renewed.issued, 1, "{states:?}");
    let certificates = Certificates::new(pool.clone(), main.clone(), None);
    assert_eq!(certificates.refresh().await.unwrap(), 1);

    // A renewal keeps the key, until the next one is made and wanted.
    let first = issued(&pool, "login.firma.de").await.unwrap().unwrap();
    let next = prepare_next_key(&pool, &main, "login.firma.de").await.unwrap().next.unwrap();
    assert_eq!(orderer.renew().await.unwrap().issued, 0, "a key that waits is no reason to order");
    sqlx::query!("UPDATE tls_certificates SET not_after = now()").execute(&pool).await.unwrap();
    assert_eq!(orderer.renew().await.unwrap().issued, 1);
    let renewed = issued(&pool, "login.firma.de").await.unwrap().unwrap();
    assert_ne!(renewed.chain[0], first.chain[0]);
    assert_eq!((renewed.public_key, renewed.next.as_ref()), (first.public_key, Some(&next)));
    assert!(use_next_key(&pool, "login.firma.de").await.unwrap());
    assert_eq!(orderer.renew().await.unwrap().issued, 1, "due at once");
    let changed = issued(&pool, "login.firma.de").await.unwrap().unwrap();
    assert_eq!((changed.public_key, changed.next), (next.public_key, None));
    assert_eq!(orderer.renew().await.unwrap().issued, 0);

    // The account is kept: another order uses it.
    sqlx::query!("DELETE FROM tls_certificates").execute(&pool).await.unwrap();
    assert_eq!(orderer.renew().await.unwrap().issued, 1);
    assert_eq!(sqlx::query_scalar!("SELECT count(*) FROM acme_accounts").fetch_one(&pool).await.unwrap(), Some(1));
    if std::env::var("KERNOID_TEST_ACME_SHOW").is_ok() {
        let sealed =
            sqlx::query_scalar!("SELECT credentials_sealed FROM acme_accounts").fetch_one(&pool).await.unwrap();
        let directory = std::env::var("KERNOID_TEST_ACME_DIRECTORY").unwrap();
        let (json, _) = main.open_secret(format!("kernoid/acme-account/v1/{directory}").as_bytes(), &sealed).unwrap();
        println!("credentials: {}", String::from_utf8_lossy(&json));
    }
    server.abort();
}
