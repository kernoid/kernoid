// SPDX-License-Identifier: AGPL-3.0-or-later
//! A runner logging in as a service account (KPR 0018, 4.1; KPR 0023, 5): kernoid issues its tokens with the client
//! credentials grant, the program checks them with kernoid-auth (`kernoid_platform::jobs::runner::ServiceAccounts`) and runs
//! jobs only for an account holding the role `runner`. Everything over real sockets; set `DATABASE_URL` as for the
//! other tests.

use std::{sync::Arc, time::Duration};

use axum::Router;
use kernoid_accounts::{DomainName, Identity, role::Principal};
use kernoid_auth::relying::{RelyingParty, Settings};
use kernoid_config::{Blob, Http};
use kernoid_passport::{Oidc, application::Kind};
use kernoid_platform::jobs::{
    Queue,
    kernoid_jobs::{NewJob, State},
    runner::{self, MemoryResults, RunnerOptions, Runners, ServiceAccounts},
};
use kernoid_runner::{Client, Config, Credentials};
use kernoid_server::{AppState, router};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use serde_json::json;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

const HOST: &str = "runner.localhost";

async fn listen(app: Router) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let service = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
    port
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_runner_logs_in_as_a_service_account(pool: PgPool) {
    // kernoid, on a port of its own.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let events = EventStore::new(pool.clone());
    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let identity = Identity::with_secrets(events.clone(), main.clone());
    let instance = identity.add_instance("Firma", &DomainName::parse(HOST).unwrap(), "test").await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", "test").await.unwrap();
    let project = identity.add_project(tenant, "CI", "test").await.unwrap();
    identity.set_project_role(tenant, project, "runner", "Runs jobs", None, "test").await.unwrap();
    let oidc = Oidc::new(events, main.clone(), "http").public_port(Some(port));
    let callback = format!("http://{HOST}/callback");
    let (app, app_secret) = oidc
        .add_application(tenant, project, "CI", Kind::Confidential, std::slice::from_ref(&callback), &[], "test")
        .await
        .unwrap();
    let robot = identity.add_service(tenant, "Runner", "test").await.unwrap();
    let (_, secret) = identity.add_service_secret(robot, None, "test").await.unwrap();
    let idle = identity.add_service(tenant, "Without role", "test").await.unwrap();
    let (_, idle_secret) = identity.add_service_secret(idle, None, "test").await.unwrap();
    identity.grant_project_role(tenant, project, Principal::Account(robot), "runner", "test").await.unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main));
    let state =
        AppState::new(pool.clone(), BlobStore::from_config(&Blob::Memory, keys).unwrap(), identity.clone(), oidc);
    let service =
        router(state, Router::new(), &Http::default()).into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
    let issuer = format!("http://{HOST}:{port}");

    // The program: its runner routes, tokens checked with kernoid-auth as its application.
    let relying = RelyingParty::new(Settings {
        issuer: issuer.clone(),
        client_id: app.to_string(),
        client_secret: app_secret,
        redirect_uri: callback,
        scopes: Vec::new(),
        roles_claim: None,
        allow_private: true,
        trust_proxy: false,
    })
    .unwrap();
    let queue = Queue::new(pool.clone());
    let routes = runner::router(
        queue.clone(),
        Arc::new(ServiceAccounts::new(relying.clone())),
        Arc::new(MemoryResults::default()),
        RunnerOptions { long_poll: Duration::from_millis(300), ..RunnerOptions::default() },
    );
    let program = format!("http://127.0.0.1:{}", listen(routes).await);

    let work = std::env::temp_dir().join(format!("kernoid-runner-service-{}", uuid::Uuid::now_v7()));
    let config = Config {
        name: "test".into(),
        capabilities: vec!["unix".into()],
        kinds: vec!["process".into()],
        work_dir: work.clone(),
        container_tool: None,
        concurrency: 1,
        max_log: 1024 * 1024,
    };
    let credentials = |client_id: uuid::Uuid, secret: &str| Credentials::ServiceAccount {
        issuer: issuer.clone(),
        client_id: client_id.to_string(),
        secret: secret.to_owned(),
        project: project.to_string(),
    };

    // The program asks kernoid at every request: the role taken away counts at once, with the token still good.
    let service_accounts = ServiceAccounts::new(relying.clone());
    let http = kernoid_http::Client::builder().resolve(HOST, "127.0.0.1".parse().unwrap()).build().unwrap();
    let answer = http
        .post(format!("http://{HOST}:{port}/oauth/v2/token"))
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", &robot.to_string()),
            ("client_secret", &secret),
            ("scope", &format!("urn:kernoid:project:id:{project}")),
        ])
        .send()
        .await
        .unwrap();
    let token: serde_json::Value = serde_json::from_slice(&answer.bytes(65536).await.unwrap()).unwrap();
    let mut headers = axum::http::HeaderMap::new();
    let bearer = format!("Bearer {}", token["access_token"].as_str().unwrap());
    headers.insert("authorization", bearer.parse().unwrap());
    assert_eq!(service_accounts.account(&headers).await, Ok(Some(robot.to_string())));
    identity.revoke_project_role(tenant, project, Principal::Account(robot), "runner", "test").await.unwrap();
    assert_eq!(service_accounts.account(&headers).await, Ok(None));
    identity.grant_project_role(tenant, project, Principal::Account(robot), "runner", "test").await.unwrap();

    // A program that cannot ask kernoid does not blame the token.
    let lost = Settings { issuer: "http://127.0.0.1:1".into(), ..relying.settings().clone() };
    let lost = ServiceAccounts::new(RelyingParty::new(lost).unwrap());
    assert_eq!(lost.account(&headers).await, Err(runner::Unavailable));

    // Without the role, the program does not take the account: registering fails.
    let refused = Client::new(&program, credentials(idle, &idle_secret)).unwrap();
    let result = kernoid_runner::run(refused, config.clone(), CancellationToken::new()).await;
    assert!(result.unwrap_err().to_string().contains("401"));

    // With it, the runner fetches its token and runs a job.
    let job = queue
        .add_now(NewJob::new("process", json!({ "command": ["true"] })).requires(["unix"]).max_attempts(1))
        .await
        .unwrap();
    let shutdown = CancellationToken::new();
    let client = Client::new(&program, credentials(robot, &secret)).unwrap();
    let running = tokio::spawn(kernoid_runner::run(client, config, shutdown.clone()));
    let mut state = State::Ready;
    for _ in 0..200 {
        state = queue.job(job.id).await.unwrap().unwrap().state;
        if !matches!(state, State::Ready | State::Running) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(state, State::Done);
    shutdown.cancel();
    running.await.unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&work);
}
