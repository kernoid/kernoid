// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid's identity built into another program's server (KPR 0008, 9): the program starts kernoid with its
//! configuration, merges kernoid's router into its own, and asks [`Session`] who is logged in. Built without the
//! features `mail`, `calendars` and `files`, nothing of those is compiled in.
//!
//! ```no_run
//! # async fn example(config: kernoid_config::Config) -> Result<(), Box<dyn std::error::Error>> {
//! use axum::{Router, routing::get};
//! use kernoid_server::embedded::{Embedded, Session};
//!
//! let shutdown = tokio_util::sync::CancellationToken::new();
//! // The program's own jobs run in kernoid's worker beside identity's (KPR 0018, 3.4).
//! let jobs = kernoid_platform::jobs::worker::Handlers::new().on("music.digest", |_job: kernoid_platform::jobs::worker::JobContext, _payload: serde_json::Value| async {
//!     kernoid_platform::jobs::kernoid_jobs::Outcome::Done
//! });
//! let kernoid = Embedded::start_with_jobs(config, jobs, shutdown.clone()).await?;
//! let program = Router::new()
//!     .route("/music/me", get(|session: Session| async move { session.account.display_name }))
//!     .with_state(kernoid.state().clone());
//! let app = kernoid.router(program);
//! # let _ = app; Ok(()) }
//! ```

use std::sync::Arc;

use axum::{
    Router,
    extract::{FromRef, FromRequestParts},
    http::request::Parts,
    response::{IntoResponse, Response},
};
use kernoid_accounts::{Identity, InstanceInfo, account::AccountInfo};
use kernoid_config::Config;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    AppState,
    instance::CurrentInstance,
    jobs,
    sessions::SessionToken,
    stores::{StartError, Stores, main_keys, migrate_parts},
};

/// Why kernoid did not start in the program.
pub type EmbedError = StartError;

/// kernoid's identity, running in a program's process.
#[derive(Debug, Clone)]
pub struct Embedded {
    state: AppState,
    config: Arc<Config>,
    queue: kernoid_platform::jobs::Queue,
    notify: Option<kernoid_platform::notify::Notify>,
}

impl Embedded {
    /// Migrates kernoid's schema, connects, and starts the background work of identity, notifications and webhooks (as the
    /// role `worker` would) until `shutdown`. The services of `config` that this build does not have stay off.
    pub async fn start(config: Config, shutdown: CancellationToken) -> Result<Self, EmbedError> {
        Self::start_with_jobs(config, kernoid_platform::jobs::worker::Handlers::new(), shutdown).await
    }

    /// As `start`, with the program's own handlers of jobs in the same worker – the jobs the program adds through
    /// [`Embedded::queue`], in its transactions on kernoid's database.
    pub async fn start_with_jobs(
        mut config: Config,
        jobs: kernoid_platform::jobs::worker::Handlers,
        shutdown: CancellationToken,
    ) -> Result<Self, EmbedError> {
        config.services = crate::compiled_services(config.services);
        main_keys(&config)?;
        let separated = kernoid_store::migrate(&config.database).await?;
        let stores = Stores::open(Arc::new(config)).await?;
        // Account events written before their personal data was erasable are sealed (KPR 0020, 2.3).
        let owner = kernoid_store::connect_owner(&stores.config.database).await?;
        migrate_parts(&owner, &stores.config, separated).await?;
        let erasure = kernoid_platform::privacy::erasure(stores.db.clone(), stores.main_keys.clone());
        kernoid_accounts::erasable::migrate(&owner, erasure.as_ref()).await?;
        owner.close().await;
        let oidc = stores.oidc();
        let config = &stores.config;
        let mut state = AppState::new(stores.db.clone(), stores.blobs.clone(), stores.identity(), oidc.clone())
            .with_limits(stores.limits())
            .with_services(config.services);
        let notify = if config.services.notifications { Some(stores.notify().await?) } else { None };
        if let Some(notify) = &notify {
            state = state.with_notify(notify.clone());
        }
        if let Some(from) = &config.mail.notification_from {
            state = state.with_notifications(from.clone());
        }
        if let Some(relay) = &config.mail.notification_relay {
            state = state.with_notification_relay(relay);
        }
        if let Ok(dns) = crate::DnsResolver::from_system() {
            state = state.with_dns(dns);
        }
        let identity = jobs::IdentityWork {
            identity: Identity::new(stores.events.clone()),
            oidc,
            db: stores.db.clone(),
            config: config.oidc.clone(),
            orderer: None,
        };
        // Privacy requests are not worked on: the holders of the program's own data would be missing (KPR 0020).
        let mut work =
            identity.work().and(jobs::stores::garbage(&stores)).and(jobs::stores::limits(&stores)).handling(jobs);
        if let Some(notify) = &notify {
            work = work.and(jobs::stores::notifications(notify));
        }
        // Services outside hear of the administration here, too (KPR 0024, 3).
        work = work.and(crate::webhooks::work(&stores, notify.as_ref())?);
        let queue = jobs::stores::queue(&stores);
        tokio::spawn(work.start(queue.clone(), shutdown).await?);
        Ok(Self { state, config: stores.config, queue, notify })
    }

    /// The queue in kernoid's database: the program adds its jobs here (`Queue::add` in its own transaction).
    pub fn queue(&self) -> &kernoid_platform::jobs::Queue {
        &self.queue
    }

    /// Notifications (KPR 0019), with the service `notifications`: the program declares its kinds under a name of its own
    /// (`Notify::declare`) and sends in the transaction of what they are about (`Notify::send`), to accounts by their
    /// ids. The accounts read them and choose how they hear of them in kernoid's web app or over its API; mail goes
    /// through `mail.notification_relay`.
    pub fn notify(&self) -> Option<&kernoid_platform::notify::Notify> {
        self.notify.as_ref()
    }

    /// What kernoid's handlers share – give it to the program's router as its state, so that [`Session`] works there.
    pub fn state(&self) -> &AppState {
        &self.state
    }

    /// kernoid's routes – the login UI, the web app's account and administration, the REST and GraphQL API,
    /// OpenID Connect, SAML and SCIM – together with the `program`'s own: all behind kernoid's layers (the client
    /// through trusted proxies, which [`Session`] needs to find the instance; request ids, tracing, limits). kernoid's
    /// paths are its own (KPR 0008, 9); the program's must be others.
    pub fn router(&self, program: Router) -> Router {
        crate::router(self.state.clone(), program, &self.config.http)
    }
}

/// Who is logged in, for a handler of the program: the account of a valid session of the request's instance – the
/// cookie of kernoid's login UI (with its protection against cross-site requests) or a bearer token. Anyone else gets
/// `401`.
#[derive(Debug, Clone)]
pub struct Session {
    pub id: Uuid,
    pub account: AccountInfo,
    pub instance: InstanceInfo,
    identity: Identity,
}

impl Session {
    /// The account's roles in the program's `project` (KPR 0001: projects and their roles, per tenant).
    #[allow(clippy::result_large_err, reason = "the error is the finished answer, built once on the error path")]
    pub async fn project_roles(&self, project: Uuid) -> Result<std::collections::BTreeSet<String>, Response> {
        self.identity.account_project_roles(project, self.account.id).await.map_err(crate::sessions::problem)
    }

    /// Whether the account holds `role` in `project`.
    #[allow(clippy::result_large_err, reason = "the error is the finished answer, built once on the error path")]
    pub async fn has_project_role(&self, project: Uuid, role: &str) -> Result<bool, Response> {
        Ok(self.project_roles(project).await?.contains(role))
    }
}

impl<S> FromRequestParts<S> for Session
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Response> {
        let app = AppState::from_ref(state);
        let CurrentInstance(instance) =
            CurrentInstance::from_request_parts(parts, state).await.map_err(IntoResponse::into_response)?;
        let SessionToken(token) =
            SessionToken::from_request_parts(parts, state).await.map_err(IntoResponse::into_response)?;
        let session = app.identity.session(instance.id, &token).await.map_err(crate::sessions::problem)?;
        Ok(Self { id: session.id, account: session.account, instance, identity: app.identity.clone() })
    }
}
