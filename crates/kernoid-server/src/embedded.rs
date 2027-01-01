// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid's identity built into another program's server (KPR 0008, 9): the program starts kernoid with its
//! configuration, merges kernoid's router into its own, and asks [`Session`] who is logged in. Built without the
//! features `mail`, `calendars` and `files`, nothing of those is compiled in.
//!
//! ```no_run
//! # async fn example(config: kernoid_config::Config) -> Result<(), Box<dyn std::error::Error>> {
//! use axum::{Router, routing::get};
//! use kernoid_server::embedded::{Embedded, Program, Session};
//!
//! let shutdown = tokio_util::sync::CancellationToken::new();
//! // The program's own jobs run in kernoid's worker beside identity's (KPR 0018, 3.4). It keeps nothing about people
//! // here; one that does gives its holders, so that exports and erasures reach it (KPR 0020, 3).
//! let jobs = kernoid_platform::jobs::worker::Handlers::new().on("music.digest", |_job: kernoid_platform::jobs::worker::JobContext, _payload: serde_json::Value| async {
//!     kernoid_platform::jobs::kernoid_jobs::Outcome::Done
//! });
//! let program = Program::new().jobs(jobs).without_personal_data();
//! let kernoid = Embedded::start_with(config, program, shutdown.clone()).await?;
//! let routes = Router::new()
//!     .route("/music/me", get(|session: Session| async move { session.account.display_name }))
//!     .with_state(kernoid.state().clone());
//! let app = kernoid.router(routes);
//! # let _ = app; Ok(()) }
//! ```

use std::sync::Arc;

use axum::{
    Router,
    extract::{FromRef, FromRequestParts},
    http::request::Parts,
    response::{IntoResponse, Response},
};
pub use kernoid_accounts::policies::{Place, Policies as Rules};
use kernoid_accounts::{Identity, IdentityError, InstanceInfo, account::AccountInfo, policies::PolicyScope};
use kernoid_config::Config;
use kernoid_core::policy::Declaration;
use kernoid_platform::{jobs::worker::Handlers, privacy::kernoid_privacy::holder::Holder};
use kernoid_store::feed::Feed;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    AppState, acme,
    instance::CurrentInstance,
    jobs,
    sessions::SessionToken,
    stores::{StartError, Stores, main_keys, migrate_parts},
};

pub use crate::brand::{Brand, BrandError};

/// Why kernoid did not start in the program.
pub type EmbedError = StartError;

/// What a program gives kernoid to run with.
#[derive(Default)]
#[must_use]
pub struct Program {
    jobs: Handlers,
    /// None: the program has not said whether it keeps any.
    holders: Option<Vec<Arc<dyn Holder>>>,
    brand: Option<Brand>,
    /// Its name and its policies.
    policies: Option<(String, Vec<Declaration>)>,
}

impl std::fmt::Debug for Program {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let holders = self.holders.iter().flatten().map(|holder| holder.name()).collect::<Vec<_>>();
        f.debug_struct("Program")
            .field("jobs", &self.jobs)
            .field("holders", &holders)
            .field("brand", &self.brand)
            .field("policies", &self.policies.as_ref().map(|(name, policies)| (name, policies.len())))
            .finish()
    }
}

impl Program {
    pub fn new() -> Self {
        Self::default()
    }

    /// The program's name, logo and accent colour, in place of kernoid's: on the login page and wherever else people
    /// without administration rights look, and in the mail they get. Without it, all of it is kernoid's.
    pub fn brand(mut self, brand: Brand) -> Self {
        self.brand = Some(brand);
        self
    }

    /// The program's own policies (KPR 0027, 7), all of them, under its `name` – the first part of each of their names.
    /// Administrators find and set them beside kernoid's, in every tenant; [`Embedded::policies`] says what holds.
    pub fn policies(mut self, name: impl Into<String>, policies: Vec<Declaration>) -> Self {
        self.policies = Some((name.into(), policies));
        self
    }

    /// Handlers of the program's own jobs, for kernoid's worker: those it adds through [`Embedded::queue`], in its
    /// transactions on kernoid's database.
    pub fn jobs(mut self, jobs: Handlers) -> Self {
        self.jobs = self.jobs.merge(jobs);
        self
    }

    /// A holder of what the program keeps about people (KPR 0020, 3); a program has one for each of its stores. The
    /// subjects are accounts: `Subject::owner` is the tenant's id, `Subject::id` the account's. With it, kernoid runs
    /// privacy – requests, holds, retention, and the deletion of accounts and tenants – over its own data and the
    /// program's. A holder left out is data that exports lack and erasures leave behind: kernoid cannot know of it.
    pub fn holder(mut self, holder: Arc<dyn Holder>) -> Self {
        self.holders.get_or_insert_default().push(holder);
        self
    }

    /// States that the program keeps nothing about people beside kernoid: privacy runs over kernoid's data alone.
    pub fn without_personal_data(mut self) -> Self {
        self.holders.get_or_insert_default();
        self
    }
}

/// kernoid's identity, running in a program's process.
#[derive(Debug, Clone)]
pub struct Embedded {
    state: AppState,
    config: Arc<Config>,
    queue: kernoid_platform::jobs::Queue,
    notify: Option<kernoid_platform::notify::Notify>,
    certificates: Option<Arc<acme::Certificates>>,
    policies: Policies,
}

impl Embedded {
    /// Migrates kernoid's schema, connects, and starts the background work of identity, notifications, webhooks and connected services (as the
    /// role `worker` would) until `shutdown`. The services of `config` that this build does not have stay off. Without
    /// privacy, since the program does not say what it keeps: see [`start_with`](Self::start_with).
    pub async fn start(config: Config, shutdown: CancellationToken) -> Result<Self, EmbedError> {
        Self::start_with(config, Program::new(), shutdown).await
    }

    /// As `start`, with the program's own handlers of jobs in the same worker ([`Program::jobs`]).
    pub async fn start_with_jobs(
        config: Config,
        jobs: Handlers,
        shutdown: CancellationToken,
    ) -> Result<Self, EmbedError> {
        Self::start_with(config, Program::new().jobs(jobs), shutdown).await
    }

    /// As `start`, with what the `program` gives. Privacy (KPR 0020) – its API, its work, the deletion of accounts and
    /// tenants – runs only where the program gave its holders or stated that it needs none: an export or an erasure
    /// that silently leaves out the program's data would be worse than none.
    pub async fn start_with(
        mut config: Config,
        program: Program,
        shutdown: CancellationToken,
    ) -> Result<Self, EmbedError> {
        config.services = crate::compiled_services(config.services);
        crate::trust_ca_roots(&config).map_err(StartError::CaRoots)?;
        main_keys(&config)?;
        crate::refuse_leaked_passwords(&config).map_err(StartError::LeakedPasswords)?;
        let separated = kernoid_store::migrate(&config.database).await?;
        let stores = Stores::open(Arc::new(config)).await?;
        let owner = kernoid_store::connect_owner(&stores.config.database).await?;
        migrate_parts(&owner, &stores.config, separated).await?;
        owner.close().await;
        let oidc = stores.oidc();
        let config = &stores.config;
        let mut state = AppState::new(stores.db.clone(), stores.blobs.clone(), stores.identity(), oidc.clone())
            .with_limits(stores.limits())
            .with_services(config.services);
        if let Some((name, policies)) = &program.policies {
            state.identity.declare_policies(name, None, policies).await.map_err(StartError::Policies)?;
        }
        let feed = Feed::default();
        tokio::spawn(feed.clone().listen(stores.db.clone(), shutdown.clone()));
        let policies = Policies { identity: state.identity.clone(), feed };
        let notify = match config.services.notifications {
            true => Some(stores.notify_as(program.brand.as_ref()).await?),
            false => None,
        };
        if let Some(brand) = program.brand {
            state = state.with_brand(brand);
        }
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
            config: config.oidc.clone(),
            orderer: acme::serving::orderer(&stores)?,
        };
        let mut work = identity
            .work()
            .and(jobs::stores::garbage(&stores))
            .and(jobs::stores::limits(&stores))
            .handling(program.jobs);
        match program.holders {
            Some(holders) => {
                let privacy = stores.privacy_with(holders)?;
                // Whoever was erased since the backup that was restored is erased again before anything is served.
                let again = crate::removal::after_restore(&stores, &privacy).await?;
                if again > 0 {
                    tracing::warn!(subjects = again, "subjects erased after the backup was taken were erased again");
                }
                state = state.with_privacy(privacy.clone());
                work = work.and(jobs::stores::privacy(&stores, privacy));
            }
            None => tracing::warn!(
                "privacy is off: the program does not say what it keeps about people (Program::holder, \
                 Program::without_personal_data)"
            ),
        }
        if let Some(notify) = &notify {
            work = work.and(jobs::stores::notifications(notify));
        }
        // Services outside hear of the administration here, too (KPR 0024, 3).
        work = work.and(crate::webhooks::work(&stores, notify.as_ref())?);
        // And get its people, where an administrator connected them (KPR 0023, 9).
        work = work.and(crate::scim_targets::work(&stores, notify.as_ref()));
        let queue = jobs::stores::queue(&stores);
        // The CA asks on a port of its own, the certificates are the program's listener's.
        let certificates = acme::serving::certificates(&stores).await?;
        let challenges = acme::serving::challenges(&stores, shutdown.clone().cancelled_owned()).await?;
        tokio::spawn(work.start(queue.clone(), shutdown.clone()).await?);
        if let Some(challenges) = challenges {
            tokio::spawn(async move {
                if let Err(error) = challenges.await {
                    tracing::error!(%error, "the listener for ACME's challenges stopped");
                }
            });
        }
        if let Some(certificates) = &certificates {
            tokio::spawn(certificates.clone().keep_fresh(shutdown.cancelled_owned()));
        }
        Ok(Self { state, config: stores.config, queue, notify, certificates, policies })
    }

    /// The certificates of the instances' domains, with `[http.acme]`: kernoid orders and renews them, and answers the
    /// CA on `http.acme.http_listen`. For a listener of the program's own –
    /// `kernoid_runtime::serve::https(|builder| Ok(builder.with_cert_resolver(certificates)))`; [`serve`](Self::serve)
    /// has them already. A certificate for a new domain is there within minutes, without a restart.
    pub fn certificates(&self) -> Option<Arc<acme::Certificates>> {
        self.certificates.clone()
    }

    /// Serves `app` – what [`router`](Self::router) returned – as kernoid serves itself: on `http.listen`, over TLS with
    /// the certificates of ACME or of `http.tls`, until `shutdown`; what runs then has half a minute to finish.
    pub async fn serve(&self, app: Router, shutdown: CancellationToken) -> Result<(), crate::ServeError> {
        crate::serve_with(&self.config.http, app, shutdown.cancelled_owned(), self.certificates()).await
    }

    /// The queue in kernoid's database: the program adds its jobs here (`Queue::add` in its own transaction).
    pub fn queue(&self) -> &kernoid_platform::jobs::Queue {
        &self.queue
    }

    /// What administrators allow (KPR 0027, 7), for the program to keep to.
    pub fn policies(&self) -> &Policies {
        &self.policies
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
    /// paths are its own (KPR 0008, 9); the program's must be others. `/` is the program's if it has a route for it, and
    /// else leads to kernoid's web app.
    pub fn router(&self, program: Router) -> Router {
        self.router_with(program, Router::new())
    }

    /// As [`router`](Self::router), with the routes of the program that take large bodies or take long apart: `transfers`
    /// have the same layers, but neither the bound of 2 MiB nor that of 30 seconds. The program sets its own –
    /// `tower_http::limit::RequestBodyLimitLayer`, `tower_http::timeout::TimeoutLayer`, and
    /// `axum::extract::DefaultBodyLimit` where an extractor reads the body –, or streams it. Requests without credentials
    /// keep kernoid's bounds. Credentials may be wrong: take [`Session`], or whatever says who is asking, before the
    /// body, as an extractor does by its place.
    pub fn router_with(&self, program: Router, transfers: Router) -> Router {
        crate::router_with(self.state.clone(), program, transfers, &self.config.http)
    }
}

/// What holds in a tenant, or in one file store or space of it, by kernoid's policies and the program's own.
#[derive(Debug, Clone)]
pub struct Policies {
    identity: Identity,
    feed: Feed,
}

impl Policies {
    /// The rules as they are now: `get` and `links` for kernoid's, `of` for a declaration of the program's. A program
    /// asks when it needs them, or keeps them until [`changes`](Self::changes) names the tenant.
    pub async fn at(&self, tenant: Uuid, place: Option<Place>) -> Result<Rules, IdentityError> {
        self.identity.policies_at(PolicyScope::Tenant(tenant, place)).await
    }

    /// Ids of tenants whose rules may have changed from now on: of a tenant for its own, of an instance for all its
    /// tenants, and `kernoid_store::feed::EVERY_ACCOUNT` – or that the receiver lagged – for all there are. Other ids
    /// are heard as well, of accounts that saw some change: they are to be passed over.
    pub fn changes(&self) -> tokio::sync::broadcast::Receiver<Uuid> {
        self.feed.subscribe()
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
        let session = app.identity.data_session(instance.id, &token).await.map_err(crate::sessions::problem)?;
        Ok(Self { id: session.id, account: session.account, instance, identity: app.identity.clone() })
    }
}
