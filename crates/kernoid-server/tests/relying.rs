// SPDX-License-Identifier: AGPL-3.0-or-later
//! A program logging people in with kernoid-auth against a kernoid that was just set up – the two together, over real
//! sockets, as neither side's own tests have them; set `DATABASE_URL` as for the other tests.

use std::sync::Arc;

use axum::Router;
use kernoid_accounts::{Address, DomainName, Identity, session::ClientMeta};
use kernoid_auth::relying::{RelyingParty, Settings};
use kernoid_config::{Blob, Http};
use kernoid_passport::{Oidc, application::Kind};
use kernoid_server::{AppState, router};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use serde_json::json;
use sqlx::PgPool;

const HOST: &str = "login.localhost";
const PASSWORD: &str = "correct horse battery staple";
const CALLBACK: &str = "http://music.localhost/auth/callback";

fn query(url: &str, name: &str) -> String {
    url::Url::parse(url).unwrap().query_pairs().find(|(key, _)| key == name).unwrap().1.into_owned()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_first_login_of_a_new_kernoid_says_who_it_is(pool: PgPool) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let events = EventStore::new(pool.clone());
    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let identity = Identity::with_secrets(events.clone(), main.clone());
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain(HOST), "test").await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", "test").await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    let alice =
        identity.add_account(tenant, &Address::parse("alice@firma.de").unwrap(), "Alice", "test").await.unwrap();
    identity.set_password(alice, PASSWORD, "test").await.unwrap();
    let project = identity.add_project(tenant, "Music", "test").await.unwrap();
    let oidc = Oidc::new(events, main.clone(), "http").public_port(Some(port));
    let (app, secret) = oidc
        .add_application(tenant, project, "Music", Kind::Confidential, &[CALLBACK.into()], &[], "test")
        .await
        .unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main));
    let blobs = BlobStore::from_config(&Blob::Memory, keys).unwrap();
    let state = AppState::new(pool.clone(), blobs, identity.clone(), oidc);
    let service =
        router(state, Router::new(), &Http::default()).into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });

    // With the scopes a program gets if it names none.
    let settings = json!({ "issuer": format!("http://{HOST}:{port}"), "client_id": app.to_string(),
        "client_secret": secret, "redirect_uri": CALLBACK, "allow_private": true });
    let music = RelyingParty::new(serde_json::from_value::<Settings>(settings).unwrap()).unwrap();
    let session =
        identity.create_session(instance, "alice@firma.de", PASSWORD, None, &ClientMeta::default()).await.unwrap();
    let http =
        kernoid_http::Client::builder().resolve(HOST, "127.0.0.1".parse().unwrap()).redirects(0).build().unwrap();

    // The first login, and one right after it.
    for _ in 0..2 {
        let start = music.start("/").await.unwrap();
        let login = http.get(&start.url).send().await.unwrap();
        let request = query(login.headers().get("location").unwrap(), "authRequest");
        let finished = http
            .post(format!("http://{HOST}:{port}/v1/auth-requests/{request}"))
            .bearer_auth(&session.token)
            .send()
            .await
            .unwrap();
        let finished: serde_json::Value = finished.json(65536).await.unwrap();
        let callback = finished["callback_url"].as_str().unwrap();
        let login = music.finish(&start.pending, &query(callback, "code"), &query(callback, "state")).await.unwrap();
        assert_eq!(login.principal.subject, alice.to_string());
        assert_eq!(login.principal.tenant, Some(tenant.to_string()));
        assert_eq!(login.principal.name.as_deref(), Some("Alice"));
        assert_eq!(login.principal.email.as_deref(), Some("alice@firma.de"));
    }
}
