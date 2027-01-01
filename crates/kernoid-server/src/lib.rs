// SPDX-License-Identifier: AGPL-3.0-or-later
//! The HTTP server of the `api` role: health checks, the REST API (described by `/openapi.json`) and the GraphQL
//! API (`/graphql`), and the routes of the modules that are on. Every response carries an `x-request-id`; errors are
//! problem details. kernoid serves HTTPS itself (`[http.tls]`) or plain HTTP behind a reverse proxy that it trusts
//! for forwarded headers only if configured (`trusted_proxies`).

pub mod acme;
pub mod admin;
mod app_logins;
mod app_passwords;
#[cfg(feature = "data")]
mod autoconfig;
mod avatars;
pub mod brand;
mod consents;
mod contact;
mod cookie;
mod cors;
#[cfg(feature = "eudi")]
mod credentials;
#[cfg(feature = "data")]
mod dav;
pub mod embedded;
mod errors;
mod etag;
mod faults;
mod federation;
#[cfg(feature = "data")]
pub mod file_links;
#[cfg(feature = "data")]
mod files_admin;
#[cfg(any(test, fuzzing))]
pub mod fuzz;
mod graphql;
#[cfg(feature = "data")]
mod groupware_admin;
mod idempotency;
#[cfg(feature = "data")]
mod imports;
mod instance;
#[cfg(feature = "data")]
mod jmap;
#[cfg(feature = "data")]
mod jmap_watch;
#[cfg(feature = "data")]
mod jmap_ws;
pub mod jobs;
pub mod limits;
mod login_ui;
#[cfg(feature = "data")]
mod mail_admin;
pub mod mail_dns;
#[cfg(feature = "data")]
mod mail_settings;
pub mod metrics;
mod mfa;
mod module_sessions;
pub mod notify;
mod oidc;
mod openapi;
mod password_link;
mod policies;
pub mod privacy;
mod problem;
mod program;
mod registration;
#[cfg(feature = "relay")]
pub mod relay;
pub mod removal;
mod request_log;
pub mod rewrap;
#[cfg(feature = "saml")]
mod saml;
mod scim;
pub mod scim_targets;
mod services;
mod sessions;
pub mod stores;
#[cfg(feature = "data")]
pub mod task_alerts;
#[cfg(feature = "data")]
pub mod web_push;
#[cfg(feature = "data")]
mod webdav;
pub mod webhooks;
#[cfg(feature = "data")]
pub mod wkd;

pub use forwarded::Client;
pub use instance::CurrentInstance;
#[cfg(feature = "data")]
pub use jmap::Callers;
pub use kernoid_runtime::serve::certificates as certificate_files;
pub use module_sessions::ModuleSessions;
pub use problem::Problem;
/// What [`mail_tls`] takes certificates from.
pub use rustls::server::ResolvesServerCert;

use std::{future::Future, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::State,
    http::{Method, StatusCode, Uri, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use kernoid_accounts::{DnsResolver, Identity};
use kernoid_config::{Http, Services};
use kernoid_runtime::serve::{forwarded, https, listener};
use kernoid_store::{BlobStore, PgPool};
use serde::Serialize;
use tower_http::{
    catch_panic::CatchPanicLayer,
    cors::{Any, CorsLayer},
    limit::RequestBodyLimitLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    timeout::TimeoutLayer,
    trace::TraceLayer,
};
use utoipa::OpenApi;
use utoipa_axum::{router::OpenApiRouter, routes};

/// Largest request body; uploads of files will get their own, streaming routes.
const BODY_LIMIT: usize = 2 * 1024 * 1024;
/// Largest JMAP request or upload: a message of the default `mail.max_message_size` and its encoding – or more, where
/// files (`files.max_file_size`) or messages may be larger.
#[cfg(feature = "data")]
const MAIL_BODY_LIMIT: usize = 72 * 1024 * 1024;
/// Longest time for one request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest time for an upload or a write of a file – until the server answers; downloads stream after it.
#[cfg(any(feature = "data", feature = "relay"))]
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(6 * 60 * 60);
/// How long running requests may take to finish after shutdown began.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

/// Has the process trust the root certificates of `outbound.ca_roots` besides the system's. To be called before anything
/// goes out: clients keep what was trusted when they were made.
pub fn trust_ca_roots(config: &kernoid_config::Config) -> Result<(), kernoid_http::Error> {
    match &config.outbound.ca_roots {
        Some(file) => kernoid_http::tls::trust(kernoid_http::tls::roots(file)?),
        None => Ok(()),
    }
}

/// Has the process refuse new passwords that are in the list of `login.leaked_passwords`.
pub fn refuse_leaked_passwords(config: &kernoid_config::Config) -> std::io::Result<()> {
    config.login.leaked_passwords.as_deref().map_or(Ok(()), kernoid_accounts::refuse_leaked)
}

/// What `services` asks for, as far as this build has it: kernoid-server's Cargo features `mail`, `calendars` and
/// `files` (all on by default) decide what is compiled in (KPR 0008, 9).
pub fn compiled_services(services: Services) -> Services {
    Services {
        mail: services.mail && cfg!(feature = "mail"),
        calendars: services.calendars && cfg!(feature = "calendars"),
        files: services.files && cfg!(feature = "files"),
        relay: services.relay && cfg!(feature = "relay"),
        notifications: services.notifications,
    }
}

/// What request handlers share.
#[derive(Debug, Clone)]
pub struct AppState {
    pub db: PgPool,
    pub blobs: BlobStore,
    pub identity: Identity,
    pub oidc: kernoid_passport::Oidc,
    /// The modules the installation has switched on, which tenants may switch on for themselves.
    pub modules: Arc<[&'static str]>,
    /// For verifying tenants' domains; without it, only instance administrators can mark domains verified.
    pub dns: Option<DnsResolver>,
    /// The DNS check of mail domains; without `[smtp]`, there is none.
    pub mail_dns: Option<Arc<dyn mail_dns::MailDns>>,
    /// JMAP, and the changes it pushes; without them, no mail over HTTP.
    #[cfg(feature = "data")]
    pub jmap: Option<kernoid_jmap::Jmap>,
    /// CalDAV and CardDAV; absent where kernoid handles no mail.
    #[cfg(feature = "data")]
    pub dav: Option<kernoid_dav::Dav>,
    #[cfg(feature = "data")]
    pub mail_events: Option<kernoid_store::feed::Feed>,
    /// Large imports under way.
    #[cfg(feature = "data")]
    pub(crate) imports: imports::Imports,
    /// The sender of kernoid's own messages (`mail.notification_from`).
    pub notification_from: Option<String>,
    /// The operator's relay for them where kernoid keeps no mail (`mail.notification_relay`).
    pub notification_relay: Option<Arc<kernoid_smtp::client::Relay>>,
    /// Where mail programs connect (`smtp.hostname`), for their autoconfiguration; None without `[smtp]`.
    pub mail_host: Option<String>,
    /// Whether kernoid serves IMAP too.
    pub imap: bool,
    /// The services of the installation (KPR 0008, 4): a service that is off serves no routes.
    pub services: Services,
    /// The relay (KPR 0012, 14), with the service `relay`.
    #[cfg(feature = "relay")]
    pub relay: Option<kernoid_relay::Relay>,
    /// Notifications (KPR 0019), with the service `notifications`.
    pub notify: Option<kernoid_platform::notify::Notify>,
    /// Privacy (KPR 0020): requests, holds, retention and consents, with every store of the installation.
    pub privacy: Option<kernoid_platform::privacy::Privacy>,
    /// Limits (KPR 0021); without them nothing is counted.
    pub limits: Option<limits::InstallationLimits>,
    /// The brand of the program kernoid is built into, in place of kernoid's.
    pub brand: Option<Arc<brand::Brand>>,
}

impl AppState {
    pub fn new(db: PgPool, blobs: BlobStore, identity: Identity, oidc: kernoid_passport::Oidc) -> Self {
        Self {
            db,
            blobs,
            identity,
            oidc,
            modules: Arc::from([]),
            dns: None,
            mail_dns: None,
            #[cfg(feature = "data")]
            jmap: None,
            #[cfg(feature = "data")]
            dav: None,
            #[cfg(feature = "data")]
            mail_events: None,
            #[cfg(feature = "data")]
            imports: imports::Imports::default(),
            notification_from: None,
            notification_relay: None,
            mail_host: None,
            imap: false,
            services: Services::default(),
            #[cfg(feature = "relay")]
            relay: None,
            notify: None,
            privacy: None,
            limits: None,
            brand: None,
        }
    }

    /// Serves notifications (with the service `notifications`).
    pub fn with_notify(mut self, notify: kernoid_platform::notify::Notify) -> Self {
        self.notify = Some(notify);
        self
    }

    /// Shows people the brand of the program kernoid is built into ([`embedded::Program::brand`]).
    pub fn with_brand(mut self, brand: brand::Brand) -> Self {
        self.brand = Some(Arc::new(brand));
        self
    }

    /// One of kernoid's own messages: plain text, or a letter of the brand with the same text.
    pub(crate) fn letter(&self, from: &str, to: &str, subject: &str, text: &str) -> Vec<u8> {
        match &self.brand {
            Some(brand) => brand.letterhead().letter(from, to, subject, text),
            None => password_link::message(from, to, subject, text),
        }
    }

    /// Where an account is, as a message says it: the instance's domain, after the name of the brand.
    pub(crate) fn place(&self, domain: &str) -> String {
        match &self.brand {
            Some(brand) => format!("{} ({domain})", brand.name()),
            None => domain.to_owned(),
        }
    }

    /// Counts what callers without a login ask for and add, and serves the tenants' limits.
    pub fn with_limits(mut self, limits: limits::InstallationLimits) -> Self {
        self.limits = Some(limits);
        self
    }

    /// Serves requests, holds and consents about what the installation keeps.
    pub fn with_privacy(mut self, privacy: kernoid_platform::privacy::Privacy) -> Self {
        self.privacy = Some(privacy);
        self
    }

    /// Serves the relay (with the service `relay`).
    #[cfg(feature = "relay")]
    pub fn with_relay(mut self, relay: kernoid_relay::Relay) -> Self {
        self.relay = Some(relay);
        self
    }

    /// Serves only `services` (KPR 0008, 4).
    pub fn with_services(mut self, services: Services) -> Self {
        self.services = services;
        self
    }

    pub fn with_modules(mut self, modules: &[&'static str]) -> Self {
        self.modules = Arc::from(modules);
        self
    }

    pub fn with_dns(mut self, dns: DnsResolver) -> Self {
        self.dns = Some(dns);
        self
    }

    #[cfg(feature = "data")]
    pub fn with_dav(mut self, dav: kernoid_dav::Dav) -> Self {
        self.dav = Some(dav);
        self
    }

    #[cfg(feature = "data")]
    pub fn with_jmap(mut self, jmap: kernoid_jmap::Jmap, events: kernoid_store::feed::Feed) -> Self {
        self.jmap = Some(jmap);
        self.mail_events = Some(events);
        self
    }

    /// Sends kernoid's own messages (registration codes) from `from`, through the queue of the mail store.
    pub fn with_notifications(mut self, from: String) -> Self {
        self.notification_from = Some(from);
        self
    }

    /// Sends them through the operator's relay instead, where kernoid keeps no mail (`mail.notification_relay`).
    pub fn with_notification_relay(mut self, relay: &kernoid_config::SmtpRelay) -> Self {
        self.notification_relay = Some(Arc::new(stores::notification_relay(relay)));
        self
    }

    /// Whether kernoid can send its own messages (registration codes): a sender, and the queue of the mail store or a
    /// relay.
    pub fn sends_mail(&self) -> bool {
        self.notification_from.is_some() && self.mailer().sends()
    }

    /// How kernoid sends its own messages: through the queue of the mail store where it keeps mail, else through the
    /// operator's relay.
    pub(crate) fn mailer(&self) -> notify::KernoidMailer {
        let mailer = notify::KernoidMailer::default();
        #[cfg(feature = "data")]
        let mailer = match &self.jmap {
            // JMAP is served for calendars and files, too: then nobody works through the queue.
            Some(jmap) if self.services.mail => mailer.with_queue(jmap.mail().clone()),
            _ => mailer,
        };
        match &self.notification_relay {
            Some(relay) => mailer.with_relay(relay.clone()),
            None => mailer,
        }
    }

    /// Tells mail programs to connect to `host` (autoconfiguration), for IMAP too if `imap`.
    pub fn with_mail_host(mut self, host: String, imap: bool) -> Self {
        self.mail_host = Some(host);
        self.imap = imap;
        self
    }

    pub fn with_mail_dns(mut self, checker: impl mail_dns::MailDns + 'static) -> Self {
        self.mail_dns = Some(Arc::new(checker));
        self
    }
}

#[derive(OpenApi)]
// The description is MIT – unlike the server –, so that other clients may be generated from it.
#[openapi(info(
    title = "kernoid",
    description = "Administration API of kernoid.",
    license(name = "MIT", identifier = "MIT")
))]
struct ApiDoc;

/// kernoid's own routes, together with `modules` (the routes of the modules that are on), with the layers every
/// request passes: request id, tracing, metrics, limits, the client as seen through trusted proxies.
/// Every REST route with its OpenAPI description.
/// The REST routes of identity – always there – with their OpenAPI description.
fn rest() -> OpenApiRouter<AppState> {
    let router = OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(live))
        .routes(routes!(ready))
        .routes(routes!(version))
        .routes(routes!(instance::current, admin::instance::rename))
        .routes(routes!(sessions::create, sessions::list))
        .routes(routes!(sessions::current, sessions::terminate))
        .routes(routes!(federation::logout))
        .routes(routes!(oidc::auth_request, oidc::finish))
        .routes(routes!(oidc::decline))
        .routes(routes!(oidc::device_request))
        .routes(routes!(mfa::start_login))
        .routes(routes!(mfa::finish_login))
        .routes(routes!(mfa::check_totp))
        .routes(routes!(mfa::start_check))
        .routes(routes!(mfa::finish_check))
        .routes(routes!(mfa::start_totp, mfa::remove_totp))
        .routes(routes!(mfa::confirm_totp))
        .routes(routes!(mfa::passkeys))
        .routes(routes!(mfa::start_registration))
        .routes(routes!(mfa::finish_registration))
        .routes(routes!(mfa::remove_passkey))
        .routes(routes!(mfa::factors))
        .routes(routes!(app_passwords::list, app_passwords::add))
        .routes(routes!(app_passwords::remove))
        .routes(routes!(mfa::generate_recovery_codes))
        .routes(routes!(mfa::check_recovery_code))
        .routes(routes!(sessions::terminate_other))
        .routes(routes!(sessions::change_password))
        .routes(routes!(sessions::change_profile))
        .routes(routes!(sessions::language, sessions::set_language))
        .routes(routes!(contact::own))
        .routes(routes!(contact::send_code))
        .routes(routes!(contact::confirm))
        .routes(routes!(avatars::set, avatars::remove))
        .routes(routes!(avatars::list))
        .routes(routes!(avatars::get))
        .routes(routes!(consents::own))
        .routes(routes!(consents::revoke_own))
        .routes(routes!(app_logins::own, app_logins::end_all_own))
        .routes(routes!(app_logins::end_own))
        .routes(routes!(admin::tenant::get, admin::tenant::change))
        .routes(routes!(admin::tenant::set_policy))
        .routes(routes!(admin::tenant::modules))
        .routes(routes!(admin::tenant::set_module))
        .routes(routes!(admin::tenant::services))
        .routes(routes!(admin::tenant::set_service))
        .routes(routes!(admin::tenant::permissions))
        .routes(routes!(admin::tenant::domains, admin::tenant::add_domain))
        .routes(routes!(admin::tenant::verify_domain))
        .routes(routes!(admin::tenant::get_domain, admin::tenant::remove_domain))
        .routes(routes!(admin::accounts::list, admin::accounts::add))
        .routes(routes!(admin::service_accounts::list, admin::service_accounts::add))
        .routes(routes!(admin::service_accounts::get, admin::service_accounts::remove))
        .routes(routes!(admin::service_accounts::secrets, admin::service_accounts::add_secret))
        .routes(routes!(admin::service_accounts::remove_secret))
        .routes(routes!(admin::scim_targets::list, admin::scim_targets::add))
        .routes(routes!(admin::scim_targets::get, admin::scim_targets::change, admin::scim_targets::remove))
        .routes(routes!(admin::scim_targets::activate))
        .routes(routes!(admin::scim_targets::deactivate))
        .routes(routes!(admin::scim_targets::assignments))
        .routes(routes!(admin::scim_targets::assign, admin::scim_targets::unassign))
        .routes(routes!(admin::scim_targets::objects))
        .routes(routes!(admin::scim_targets::preview, admin::scim_targets::start_preview))
        .routes(routes!(admin::scim_targets::reconcile))
        .routes(routes!(admin::scim_targets::confirm_removals))
        .routes(routes!(admin::webhooks::types))
        .routes(routes!(admin::webhooks::list, admin::webhooks::add))
        .routes(routes!(admin::webhooks::get, admin::webhooks::change, admin::webhooks::remove))
        .routes(routes!(admin::webhooks::change_secret))
        .routes(routes!(admin::webhooks::test))
        .routes(routes!(admin::webhooks::deliveries))
        .routes(routes!(admin::webhooks::delivery))
        .routes(routes!(admin::webhooks::redeliver))
        .routes(routes!(admin::accounts::get, admin::accounts::change, admin::accounts::remove))
        .routes(routes!(admin::accounts::addresses))
        .routes(routes!(admin::accounts::recovery_copy))
        .routes(routes!(admin::accounts::add_alias, admin::accounts::remove_alias))
        .routes(routes!(admin::accounts::set_password))
        .routes(routes!(admin::accounts::send_password_link))
        .routes(routes!(admin::accounts::reset_second_factors))
        .routes(routes!(admin::accounts::sessions))
        .routes(routes!(admin::accounts::terminate_session))
        .routes(routes!(admin::logins::add_external))
        .routes(routes!(admin::logins::list_services))
        .routes(routes!(admin::logins::grant_service, admin::logins::revoke_service))
        .routes(routes!(admin::logins::username, admin::logins::set_username))
        .routes(routes!(admin::logins::contact, admin::logins::set_contact))
        .routes(routes!(admin::logins::login_policy, admin::logins::set_login_policy))
        .routes(routes!(admin::logins::registration, admin::logins::set_registration))
        .routes(routes!(admin::logins::service_policies))
        .routes(routes!(admin::logins::service_policy, admin::logins::set_service_policy))
        .routes(routes!(admin::logins::registration_tenant, admin::logins::set_registration_tenant))
        .routes(routes!(consents::list))
        .routes(routes!(consents::revoke))
        .routes(routes!(app_logins::list, app_logins::end_all))
        .routes(routes!(app_logins::end))
        .routes(routes!(app_passwords::of_account, app_passwords::remove_all_of_account))
        .routes(routes!(app_passwords::remove_of_account))
        .routes(routes!(admin::directory::groups, admin::directory::add_group))
        .routes(routes!(admin::directory::group, admin::directory::change_group, admin::directory::remove_group))
        .routes(routes!(admin::directory::add_member, admin::directory::remove_member))
        .routes(routes!(admin::directory::add_address, admin::directory::remove_address))
        .routes(routes!(admin::tenant::language, admin::tenant::set_language))
        .routes(routes!(admin::tenant::e2e_policy, admin::tenant::set_e2e_policy))
        .routes(routes!(admin::tenant::set_recovery_key))
        .routes(routes!(admin::audit::log))
        .routes(routes!(admin::directory::roles))
        .routes(routes!(admin::directory::assignments))
        .routes(routes!(admin::directory::role, admin::directory::define_role, admin::directory::delete_role))
        .routes(routes!(admin::directory::assignment, admin::directory::grant_role, admin::directory::revoke_role))
        .routes(routes!(admin::projects::list, admin::projects::add))
        .routes(routes!(admin::projects::get, admin::projects::change, admin::projects::remove))
        .routes(routes!(admin::projects::role, admin::projects::set_role, admin::projects::remove_role))
        .routes(routes!(admin::projects::authorizations))
        .routes(routes!(admin::projects::authorization, admin::projects::grant, admin::projects::revoke))
        .routes(routes!(admin::projects::grants))
        .routes(routes!(
            admin::projects::project_grant,
            admin::projects::grant_project,
            admin::projects::revoke_project_grant
        ))
        .routes(routes!(admin::projects::granted))
        .routes(routes!(admin::identity_providers::list, admin::identity_providers::add))
        .routes(routes!(
            admin::identity_providers::get,
            admin::identity_providers::change,
            admin::identity_providers::remove
        ))
        .routes(routes!(admin::identity_providers::set_secret, admin::identity_providers::remove_secret))
        .routes(routes!(admin::identity_providers::check))
        .routes(routes!(admin::identity_providers::links))
        .routes(routes!(admin::identity_providers::unlink))
        .routes(routes!(admin::provisioning::list, admin::provisioning::add))
        .routes(routes!(admin::provisioning::remove))
        .routes(routes!(federation::login_options))
        .routes(routes!(federation::open_providers))
        .routes(routes!(federation::proposal))
        .routes(routes!(federation::confirm_link))
        .routes(routes!(federation::register_instead))
        .routes(routes!(federation::start_link, federation::own_links))
        .routes(routes!(federation::unlink_own))
        .routes(routes!(federation::linkable_providers))
        .routes(routes!(registration::options))
        .routes(routes!(registration::start))
        .routes(routes!(registration::confirm))
        .routes(routes!(password_link::offered, password_link::request))
        .routes(routes!(password_link::redeem))
        .routes(routes!(federation::start))
        .routes(routes!(federation::exchange))
        .routes(routes!(admin::applications::list, admin::applications::add))
        .routes(routes!(admin::applications::get, admin::applications::change, admin::applications::remove))
        .routes(routes!(admin::applications::set_policy))
        .routes(routes!(admin::applications::set_options))
        .routes(routes!(admin::applications::new_secret))
        .routes(routes!(admin::instance::details))
        .routes(routes!(admin::instance::add_domain, admin::instance::remove_domain))
        .routes(routes!(admin::instance::set_primary_domain))
        .routes(routes!(admin::instance::set_login_ui))
        .routes(routes!(admin::instance::set_passkey_rp_id))
        .routes(routes!(admin::instance::role, admin::instance::define_role, admin::instance::delete_role))
        .routes(routes!(admin::instance::tenants, admin::instance::add_tenant))
        .routes(routes!(admin::instance::tenant, admin::instance::change_tenant, admin::instance::remove_tenant))
        .routes(routes!(admin::instance::roles))
        .routes(routes!(admin::instance::assignments))
        .routes(routes!(admin::instance::assignment, admin::instance::grant_role, admin::instance::revoke_role))
        .routes(routes!(admin::instance::signing_keys, admin::instance::add_signing_key))
        .routes(routes!(admin::instance::activate_signing_key))
        .routes(routes!(admin::instance::remove_signing_key))
        .routes(routes!(services::list));
    // kernoid's SAML keys, for SAML providers.
    #[cfg(feature = "saml")]
    let router = router
        .routes(routes!(admin::instance::saml_keys, admin::instance::add_saml_key))
        .routes(routes!(admin::instance::activate_saml_key))
        // The tenant as the identity provider of its SAML applications.
        .routes(routes!(admin::saml_applications::saml_idp))
        .routes(routes!(admin::saml_applications::read_saml_metadata))
        .routes(routes!(admin::saml_applications::saml_idp_keys, admin::saml_applications::add_saml_idp_key))
        .routes(routes!(admin::saml_applications::activate_saml_idp_key));
    router
}

/// The REST routes of the service `mail` (KPR 0008, 4).
#[cfg(feature = "data")]
fn rest_mail() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(mail_settings::get, mail_settings::set))
        .routes(routes!(mail_settings::name_mailbox))
        .routes(routes!(admin::directory::set_send_as))
        .routes(routes!(admin::tenant::mail_dns))
        .routes(routes!(admin::tenant::rotate_dkim))
        .routes(routes!(admin::mail::add_shared_mailbox))
        .routes(routes!(admin::mail::overview))
        .routes(routes!(admin::mail::set_quota))
        .routes(routes!(admin::mail::default_quota, admin::mail::set_default_quota))
        .routes(routes!(admin::mail::access, admin::mail::set_access, admin::mail::remove_access))
        .routes(routes!(admin::mail::sieve_scripts))
        .routes(routes!(admin::mail::put_sieve_script, admin::mail::remove_sieve_script))
        .routes(routes!(admin::mail::activate_sieve_script))
        .routes(routes!(admin::mail::import))
        .routes(routes!(admin::mail::retention, admin::mail::set_retention))
        .routes(routes!(admin::mail::export))
        .routes(routes!(admin::mail::queue))
        .routes(routes!(admin::mail::own_shared))
        .routes(routes!(admin::mail::own_access, admin::mail::share_own, admin::mail::unshare_own))
}

/// The REST routes of the service `calendars`.
#[cfg(feature = "data")]
fn rest_calendars() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(admin::collections::list))
        .routes(routes!(admin::collections::access))
        .routes(routes!(admin::collections::set_access, admin::collections::remove_access))
        .routes(routes!(admin::collections::export))
        .routes(routes!(admin::collections::own_list))
        .routes(routes!(admin::collections::own_access, admin::collections::share, admin::collections::unshare))
}

/// The REST routes of the service `files`.
#[cfg(feature = "data")]
fn rest_files() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(admin::files::overview))
        .routes(routes!(admin::files::set_quota))
        .routes(routes!(admin::files::default_quota, admin::files::set_default_quota))
        .routes(routes!(admin::files::retention, admin::files::set_retention))
        .routes(routes!(admin::files::drives, admin::files::add_drive))
        .routes(routes!(admin::files::drive, admin::files::change_drive, admin::files::remove_drive))
        .routes(routes!(admin::files::directories, admin::files::add_directory))
        .routes(routes!(admin::files::directory))
        .routes(routes!(admin::files::one_access))
        .routes(routes!(admin::files::access, admin::files::set_access, admin::files::remove_access))
        .routes(routes!(file_links::link))
        .routes(routes!(file_links::unlock))
        .routes(routes!(file_links::nodes))
        .routes(routes!(file_links::download))
}

/// The REST routes of `services`.
fn rest_of(services: Services) -> OpenApiRouter<AppState> {
    let rest = rest().merge(privacy::rest()).merge(limits::rest()).merge(policies::rest()).merge(program::rest());
    #[cfg(feature = "data")]
    let rest = {
        let mut rest = rest;
        if services.mail {
            rest = rest.merge(rest_mail());
        }
        if services.calendars {
            rest = rest.merge(rest_calendars());
        }
        if services.files {
            rest = rest.merge(rest_files());
        }
        rest
    };
    #[cfg(feature = "relay")]
    let rest = if services.relay { rest.merge(relay::rest()) } else { rest };
    #[cfg(feature = "eudi")]
    let rest = rest.merge(credentials::rest());
    if services.notifications { rest.merge(notify::rest()) } else { rest }
}

/// The paths of the services that are off, with an answer that says so (KPR 0024, 4): that they are known here, and
/// what is missing. They are not in the description this installation gives.
fn off(services: Services) -> Router {
    let mut routes: Vec<(&'static str, OpenApiRouter<AppState>)> = Vec::new();
    #[cfg(feature = "data")]
    {
        if !services.mail {
            routes.push(("mail", rest_mail()));
        }
        if !services.calendars {
            routes.push((
                "calendars",
                rest_calendars().merge(rest_imports(Services { mail: false, ..Services::default() })),
            ));
        }
        if !services.files {
            routes.push(("files", rest_files().merge(rest_transfers())));
        }
    }
    #[cfg(feature = "relay")]
    if !services.relay {
        routes.push(("relay", relay::rest()));
    }
    if !services.notifications {
        routes.push(("notifications", notify::rest()));
    }
    let known = rest_of(services).split_for_parts().1.paths.paths;
    let mut router = Router::new();
    let mut taken: std::collections::BTreeSet<String> = known.into_keys().collect();
    for (service, routes) in routes {
        for path in routes.split_for_parts().1.paths.paths.into_keys() {
            if taken.insert(path.clone()) {
                router = router.route(&path, axum::routing::any(move || async move { faults::service_off(service) }));
            }
        }
    }
    router
}

/// The OpenAPI description of the REST API, as `/openapi.json` serves it.
/// Every service's, whatever an installation runs – the description of kernoid's API.
pub fn openapi() -> utoipa::openapi::OpenApi {
    let mut openapi = handlers_openapi();
    openapi::complete(&mut openapi);
    openapi
}

/// What the handlers say of themselves, without what all operations have in common.
fn handlers_openapi() -> utoipa::openapi::OpenApi {
    rest_of(Services { relay: true, notifications: true, ..Services::default() })
        .merge(rest_transfers())
        .merge(rest_imports(Services::default()))
        .split_for_parts()
        .1
}

/// REST routes that take files of any size: their own limits, with the other transfers – all of the service `files`.
fn rest_transfers() -> OpenApiRouter<AppState> {
    #[cfg(feature = "data")]
    return OpenApiRouter::new().routes(routes!(file_links::add));
    #[cfg(not(feature = "data"))]
    OpenApiRouter::new()
}

/// REST routes that take a whole file back in: as large as an export, and with the time of a transfer.
#[cfg_attr(not(feature = "data"), allow(unused_variables))]
fn rest_imports(services: Services) -> OpenApiRouter<AppState> {
    let routes = OpenApiRouter::new();
    #[cfg(feature = "data")]
    let routes = match services.mail {
        true => routes.routes(routes!(admin::mail::import_mbox)),
        false => routes,
    };
    #[cfg(feature = "data")]
    let routes = match services.calendars {
        true => routes.routes(routes!(admin::collections::import)),
        false => routes,
    };
    routes
}

/// The GraphQL schema in SDL.
pub fn graphql_schema() -> String {
    graphql::schema().sdl()
}

pub fn router(state: AppState, modules: Router, http: &Http) -> Router {
    router_with(state, modules, Router::new(), http)
}

/// Where `/` leads, unless the program has a route for it: kernoid's web app.
async fn root(method: Method) -> Response {
    match method {
        Method::GET | Method::HEAD => Redirect::to("/app/").into_response(),
        _ => (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "GET,HEAD")]).into_response(),
    }
}

/// As [`router`], with a second input: routes for `transfers`, which take large bodies or long. They have every layer
/// of the others but the bound of a body and of the time – those the program sets –; requests without credentials
/// keep both bounds, so that nobody unknown sends more than elsewhere (`limits::unknown_transfers`).
pub fn router_with(state: AppState, modules: Router, transfers: Router, http: &Http) -> Router {
    let program_transfers = transfers.layer(axum::middleware::from_fn(limits::unknown_transfers));
    let services = state.services;
    let state_brand = state.brand.clone();
    #[cfg(feature = "relay")]
    let state_relay = state.relay.clone();
    let (rest, mut openapi) = rest_of(services).with_state(state.clone()).split_for_parts();
    let (rest_transfers, transfers_openapi) = rest_transfers().split_for_parts();
    if services.files {
        openapi.merge(transfers_openapi);
    }
    let (imports, imports_openapi) = rest_imports(services).with_state(state.clone()).split_for_parts();
    openapi.merge(imports_openapi);
    openapi::complete(&mut openapi);
    let known = Arc::new(openapi::QueryParameters::of(&mut openapi));
    let faults = axum::middleware::from_fn_with_state(known, faults::layer);
    let idempotent = axum::middleware::from_fn_with_state(state.clone(), idempotency::layer);
    let rest = rest.layer(faults.clone()).merge(off(services));
    let rest = rest.layer(idempotent.clone());
    // A login UI of the instance's own, on another origin, calls the API from the browser (cors.rs).
    let login_ui_calls = axum::middleware::from_fn_with_state(state.clone(), cors::login_ui);
    let rest = rest.layer(login_ui_calls.clone());
    // The same for imports, but for their size and their time.
    let imports = imports.layer(faults.clone()).layer(idempotent.clone()).layer(login_ui_calls);
    let rest_transfers = rest_transfers.layer(faults);
    #[cfg(feature = "data")]
    let imports = imports
        .layer(RequestBodyLimitLayer::new(imports::IMPORT_LIMIT))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, TRANSFER_TIMEOUT));
    let openapi = Arc::new(openapi);
    let listener = forwarded::Listener {
        trusted_proxies: http.trusted_proxies.clone(),
        headers: http.forwarded_headers,
        tls: http.tls.is_some() || http.acme.is_some(),
    };
    // What a web app calls from the browser – discovery, keys, tokens, userinfo – may be called from any origin: no
    // cookies are involved, the requests carry their own credentials. Authorize and end_session are navigations.
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]);
    let browser_called = Router::new()
        .route("/.well-known/openid-configuration", get(oidc::configuration))
        .route("/.well-known/webauthn", get(mfa::related_origins))
        .route("/oauth/v2/keys", get(oidc::keys))
        .route("/oauth/v2/token", post(oidc::token))
        .route("/oauth/v2/device_authorization", post(oidc::device_authorization))
        .route("/oauth/v2/revoke", post(oidc::revoke))
        .route("/oidc/v1/userinfo", get(oidc::userinfo).post(oidc::userinfo))
        .layer(cors);
    let protocol = Router::new()
        .route("/oauth/v2/authorize", get(oidc::authorize).post(oidc::authorize_posted))
        .route("/idp/start", get(federation::start_in_browser))
        .route("/idp/callback", get(federation::callback))
        .route("/oidc/v1/end_session", get(oidc::end_session_get).post(oidc::end_session_post))
        .route("/oauth/v2/introspect", post(oidc::introspect))
        .merge(browser_called)
        // SCIM 2.0 for the tenants' directories: its own standard, outside the OpenAPI description.
        .merge(scim::routes());
    #[cfg(feature = "saml")]
    let protocol = protocol
        .route("/idp/saml/acs", post(federation::saml_acs))
        .route("/idp/saml/metadata", get(federation::saml_metadata))
        .route("/idp/saml/slo", get(federation::saml_slo).post(federation::saml_slo_post))
        // kernoid as the identity provider of a tenant (KPR 0023, 7).
        .route("/saml/logout/{logout}", get(saml::logout))
        .route("/saml/logout/{logout}/{step}", get(saml::logout_step))
        .route("/saml/{tenant}", get(saml::metadata))
        .route("/saml/{tenant}/sso", get(saml::sso).post(saml::sso_posted))
        .route("/saml/{tenant}/slo", get(saml::slo).post(saml::slo_posted))
        .route("/saml/{tenant}/respond", get(saml::respond))
        .route("/saml/{tenant}/start/{application}", get(saml::start));
    // Wallets and verifiers anywhere call these – without cookies, with their own credentials (KPR 0022).
    #[cfg(feature = "eudi")]
    let protocol = protocol.merge(credentials::protocol().layer(
        CorsLayer::new().allow_origin(Any).allow_methods([Method::GET, Method::POST]).allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::HeaderName::from_static("dpop"),
        ]),
    ));
    // One-click unsubscribe from mail of notifications (RFC 8058): what a mail client posts, outside the API.
    let protocol = if services.notifications {
        protocol.route("/notify/unsubscribe/{token}", get(notify::unsubscribe_page).post(notify::unsubscribe))
    } else {
        protocol
    };
    let protocol = protocol.with_state(state.clone());
    let anonymous = state.clone();
    #[cfg(feature = "data")]
    let (mail, dav, transfers) = data_routes(&state, services, rest_transfers);
    #[cfg(not(feature = "data"))]
    let (mail, dav, transfers) = {
        let _ = rest_transfers;
        (Router::new(), Router::new(), Router::new())
    };
    let app = rest
        .merge(protocol)
        .route("/openapi.json", axum::routing::get(move || std::future::ready(Json(openapi.as_ref().clone()))))
        .route("/graphql", post(graphql::handler).with_state((state, graphql::schema())).layer(idempotent))
        .nest_service("/login", login_ui::routes(http.login_ui.as_deref(), state_brand.as_ref()))
        .nest_service("/app", login_ui::app_routes(http.web_app.as_deref(), state_brand.as_ref()))
        .merge(modules)
        .layer(RequestBodyLimitLayer::new(BODY_LIMIT))
        .merge(mail)
        .merge(dav)
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, REQUEST_TIMEOUT))
        .merge(imports)
        .merge(transfers)
        .merge(program_transfers)
        .layer(axum::middleware::from_fn(faults::bounds));
    // The relay takes envelopes of up to 64 MiB and may take long, like other transfers.
    #[cfg(feature = "relay")]
    let app = match (&state_relay, services.relay) {
        (Some(relay), true) => app.merge(
            kernoid_relay::router(relay.clone())
                .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, TRANSFER_TIMEOUT)),
        ),
        _ => app,
    };
    // Not a route: one of the program's for `/` would be a second, which axum refuses.
    let unknown = async |uri: Uri, method: Method| match uri.path() {
        "/" => root(method).await,
        _ => problem::not_found().await.into_response(),
    };
    app.fallback(unknown)
        .layer(axum::middleware::from_fn_with_state(anonymous, limits::anonymous))
        .layer(axum::middleware::from_fn(metrics::layer))
        .layer(axum::middleware::from_fn_with_state(listener, forwarded::layer))
        .layer(CatchPanicLayer::custom(problem::panicked))
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(TraceLayer::new_for_http().make_span_with(request_log::span).on_failure(request_log::failed))
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
}

/// The routes of mail, calendars and files: JMAP and what goes with it, transfers, CalDAV and CardDAV – each only for
/// the services that are on.
#[cfg(feature = "data")]
fn data_routes(state: &AppState, services: Services, rest_transfers: Router<AppState>) -> (Router, Router, Router) {
    // JMAP (jmap.rs): mail programs in the browser call it from any origin with their own credentials; requests are
    // larger than the rest of the API takes.
    let mail_cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::PUT])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE, header::ACCEPT, header::RANGE])
        .expose_headers([header::CONTENT_RANGE, header::CONTENT_LENGTH]);
    // Mail programs' autoconfiguration and the Web Key Directory only with the service `mail`; JMAP with any of mail,
    // calendars and files (KPR 0008, 4).
    let mut mail = Router::new();
    if services.mail {
        mail = mail
            .route("/.well-known/autoconfig/mail/config-v1.1.xml", get(autoconfig::config))
            .route("/.well-known/openpgpkey/hu/{hash}", get(wkd::direct))
            .route("/.well-known/openpgpkey/policy", get(wkd::policy))
            .route("/.well-known/openpgpkey/{domain}/hu/{hash}", get(wkd::advanced))
            .route("/.well-known/openpgpkey/{domain}/policy", get(wkd::policy))
            .route("/mail/config-v1.1.xml", get(autoconfig::config));
    }
    if services.jmap() {
        mail = mail
            .route("/.well-known/jmap", get(jmap::well_known))
            .route("/jmap/session", get(jmap::session))
            .route("/jmap/download/{account}/{blob}/{name}", get(jmap::download))
            .route("/jmap/view/{account}/{blob}", get(jmap::view))
            .route("/jmap/eventsource", get(jmap::event_source))
            .route("/jmap/ws", get(jmap_ws::upgrade));
    }
    let mail = mail
        .layer(axum::extract::DefaultBodyLimit::max(MAIL_BODY_LIMIT))
        .layer(RequestBodyLimitLayer::new(MAIL_BODY_LIMIT))
        .layer(mail_cors.clone())
        .with_state(state.clone());
    // Transfers: uploads and direct writes stream files of up to `files.max_file_size` and may take long – they have
    // their own limits, not the 30 seconds of everything else (KPR 0005, 5).
    let transfer_limit = state.jmap.as_ref().map_or(MAIL_BODY_LIMIT, |jmap| {
        MAIL_BODY_LIMIT.max(usize::try_from(jmap.max_size()).unwrap_or(usize::MAX).saturating_add(64 * 1024))
    });
    let mut uploads = Router::new();
    if services.jmap() {
        // Calls keep the time and the size of other requests, unless they move contents: `jmap::api` sees to it.
        let api = post(jmap::api).layer(RequestBodyLimitLayer::new(MAIL_BODY_LIMIT));
        uploads = uploads.route("/jmap/upload/{account}/", post(jmap::upload)).route("/jmap/api", api);
        uploads = uploads.route("/jmap/upload/{account}/{session}/{part}", axum::routing::put(jmap::upload_part));
    }
    if services.files {
        uploads = uploads.route("/jmap/files/{account}/{node}", axum::routing::put(jmap::write_file));
    }
    let limited = |routes: Router<AppState>| {
        routes
            .layer(axum::extract::DefaultBodyLimit::max(transfer_limit))
            .layer(RequestBodyLimitLayer::new(transfer_limit))
    };
    // CORS outside the limits, so that a page may read that something is too large.
    let mut transfers = limited(uploads).layer(mail_cors);
    if services.files {
        transfers = transfers.merge(limited(webdav::routes().merge(rest_transfers)));
    }
    let transfers = transfers
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, TRANSFER_TIMEOUT))
        .with_state(state.clone());
    // CalDAV and CardDAV (dav.rs): WebDAV's own methods, any of them; not called from browsers.
    let mut dav = Router::new();
    if services.calendars {
        dav = dav
            .route("/.well-known/caldav", axum::routing::any(dav::well_known))
            .route("/.well-known/carddav", axum::routing::any(dav::well_known))
            .route("/dav", axum::routing::any(dav::handle))
            .route("/dav/", axum::routing::any(dav::handle))
            .route("/dav/{*path}", axum::routing::any(dav::handle));
    }
    let dav = dav
        .layer(axum::extract::DefaultBodyLimit::max(dav::DAV_BODY_LIMIT))
        .layer(RequestBodyLimitLayer::new(dav::DAV_BODY_LIMIT))
        .with_state(state.clone());
    (mail, dav, transfers)
}

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("cannot read the TLS certificate or key: {0}")]
    Tls(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Serves `router` on `http.listen` – over TLS if `http.tls` is set – until `shutdown` completes, then lets running
/// requests finish.
pub async fn serve(
    http: &Http,
    router: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), ServeError> {
    serve_with(http, router, shutdown, None).await
}

/// Like [`serve`]; with `certificates` (ACME), HTTPS with the certificate of each instance domain, by SNI. The files of
/// `http.tls` are read again when they change.
pub async fn serve_with(
    http: &Http,
    router: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
    certificates: Option<Arc<acme::Certificates>>,
) -> Result<(), ServeError> {
    let failed = |error: &dyn std::fmt::Display| ServeError::Tls(error.to_string());
    // Ends the look at the files with the listener.
    let served = tokio_util::sync::CancellationToken::new();
    let _served = served.clone().drop_guard();
    let tls = match (certificates, &http.tls) {
        (Some(certificates), _) => {
            let config = https(|builder| Ok(builder.with_cert_resolver(certificates))).map_err(|e| failed(&e))?;
            Some((config, "https listening (ACME certificates)"))
        }
        (None, Some(tls)) => {
            let files =
                certificate_files::FileCertificates::load(&tls.certificate, &tls.key).map_err(|e| failed(&e))?;
            let files = Arc::new(files);
            let config = https(|builder| Ok(builder.with_cert_resolver(files.clone()))).map_err(|e| failed(&e))?;
            tokio::spawn(files.keep_fresh(served.cancelled_owned()));
            Some((config, "https listening"))
        }
        (None, None) => None,
    };
    let listener = tokio::net::TcpListener::bind(http.listen).await?;
    let acceptor = match tls {
        Some((config, message)) => {
            tracing::info!(address = %http.listen, "{message}");
            Some(tokio_rustls::TlsAcceptor::from(config))
        }
        None => {
            tracing::info!(address = %http.listen, "http listening");
            None
        }
    };
    listener::serve(listener, acceptor, router, shutdown, SHUTDOWN_GRACE).await?;
    Ok(())
}

/// The TLS configuration of a listener, as [`mail_tls`] makes it.
pub type TlsConfig = Arc<rustls::ServerConfig>;

/// The TLS configuration for mail protocols and LDAP (`STARTTLS`, implicit TLS) with `certificates` – from ACME, or from
/// files (`mail.tls`, else those of `http.tls`). Without HTTP's ALPN.
pub fn mail_tls(certificates: Arc<dyn ResolvesServerCert>) -> Result<TlsConfig, ServeError> {
    let builder = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|error| ServeError::Tls(error.to_string()))?;
    Ok(Arc::new(builder.with_no_client_auth().with_cert_resolver(certificates)))
}

/// Liveness: the process runs. Says nothing about its dependencies, so an orchestrator does not restart every
/// process when the database is away.
#[utoipa::path(get, path = "/healthz", tag = "health", responses((status = 200, description = "the process runs", body = String)))]
async fn live() -> &'static str {
    "ok"
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
struct Readiness {
    database: Check,
    blob: Check,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
enum Check {
    Ok,
    Failed,
}

/// Readiness: PostgreSQL and object storage answer. Details of failures go to the log, not to the caller.
#[utoipa::path(get, path = "/readyz", tag = "health", responses(
    (status = 200, description = "ready", body = Readiness),
    (status = 503, description = "a dependency does not answer", body = Readiness),
))]
async fn ready(State(state): State<AppState>) -> (StatusCode, Json<Readiness>) {
    let (database, blob) = tokio::join!(kernoid_store::ping(&state.db), state.blobs.ping());
    let readiness = Readiness { database: check("database", database), blob: check("blob", blob) };
    let status = match readiness {
        Readiness { database: Check::Ok, blob: Check::Ok } => StatusCode::OK,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    };
    (status, Json(readiness))
}

fn check<E: std::fmt::Display>(name: &str, result: Result<(), E>) -> Check {
    match result {
        Ok(()) => Check::Ok,
        Err(error) => {
            tracing::warn!(check = name, %error, "not ready");
            Check::Failed
        }
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
struct Version {
    name: &'static str,
    version: &'static str,
}

/// The name and version of this kernoid.
#[utoipa::path(get, path = "/version", tag = "meta", responses((status = 200, body = Version)))]
async fn version() -> Json<Version> {
    Json(Version { name: "kernoid", version: env!("CARGO_PKG_VERSION") })
}

#[cfg(test)]
mod tests;
