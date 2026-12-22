// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid serve`: the roles of this process – `api`, `smtp`, `imap`, `ldap`, `worker` – on one set of stores, each as
//! tasks that stop together, on SIGINT or SIGTERM or as soon as one fails.

use std::{net::SocketAddr, sync::Arc};

use kernoid_accounts::{DnsResolver, Identity};
use kernoid_config::error::{self, Context};
use kernoid_config::{Config, Http, Role, format_err};
use kernoid_mail::proxy::Proxies;
use kernoid_modules::{Context as ModuleContext, Registry};
use kernoid_passport::Oidc;
use kernoid_platform::notify::Notify;
use kernoid_server::{AppState, acme, certificate_files::FileCertificates, stores::Stores};
use kernoid_store::feed::Feed;
use tokio::{net::TcpListener, task::JoinSet};
use tokio_util::sync::CancellationToken;

use crate::{MODULES, cli::mail_dns_checker, worker};

/// What the roles of a process share.
pub(crate) struct Process {
    pub(crate) stores: Stores,
    pub(crate) oidc: Oidc,
    pub(crate) modules: Registry,
    /// Notifications (KPR 0019), when the service is on.
    pub(crate) notify: Option<Notify>,
    /// Orders certificates, with `[http.acme]`.
    pub(crate) orderer: Option<acme::Orderer>,
    sessions: Arc<dyn kernoid_modules::Sessions>,
    pub(crate) shutdown: CancellationToken,
    pub(crate) tasks: JoinSet<error::Result<()>>,
}

/// What TLS is served with: ACME's certificates, and those of the mail protocols from files (`mail.tls`).
struct Certificates {
    acme: Option<Arc<acme::Certificates>>,
    mail: Option<Arc<FileCertificates>>,
}

impl Process {
    pub(crate) fn config(&self) -> &Config {
        &self.stores.config
    }

    /// A task that works until the shutdown and does not fail.
    pub(crate) fn spawn(&mut self, work: impl Future<Output = ()> + Send + 'static) {
        self.tasks.spawn(async move {
            work.await;
            Ok(())
        });
    }

    /// What a module is given, with its settings.
    pub(crate) fn module_context(&self) -> impl Fn(kernoid_modules::Table) -> ModuleContext + use<> {
        let (stores, sessions) = (self.stores.clone(), self.sessions.clone());
        move |config| ModuleContext {
            db: stores.db.clone(),
            events: stores.events.clone(),
            blobs: stores.blobs.clone(),
            sessions: Some(sessions.clone()),
            config,
        }
    }

    /// Runs until every task has stopped; the first failure stops the others and is the result.
    async fn finish(mut self) -> error::Result<()> {
        let mut failure = None;
        while let Some(result) = self.tasks.join_next().await {
            let result = result.context("task panicked").and_then(|result| result);
            if let Err(error) = result {
                tracing::error!(error = format!("{error:#}"), "stopping");
                self.shutdown.cancel();
                failure.get_or_insert(error);
            }
        }
        self.stores.db.close().await;
        tracing::info!("stopped");
        failure.map_or(Ok(()), Err)
    }
}

pub(crate) async fn run(config: Arc<Config>) -> error::Result<()> {
    let modules = Registry::new(MODULES, &config.modules).context("modules")?;
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        roles = ?config.roles,
        services = ?config.services,
        modules = ?modules.names().collect::<Vec<_>>(),
        "starting"
    );
    let mut stores = Stores::open(config.clone()).await?;
    // Content of tenants that switched the module on is scanned as it is stored, mail before it is accepted.
    if let Some(table) = modules.config(kernoid_modules::clamav::NAME) {
        let scanner = kernoid_modules::clamav::ClamAvModule::scanner(table).map_err(error::Error::msg)?;
        stores.blobs = stores.blobs.with_scanner(scanner);
    }
    // Checked at the start, so that a wrong ACME configuration stops the process instead of failing later.
    let orderer = match &config.http.acme {
        Some(settings) => Some(acme::Orderer::new(stores.db.clone(), stores.main_keys.clone(), settings.clone())?),
        None => None,
    };
    let notify = if config.services.notifications { Some(stores.notify().await?) } else { None };
    // Changes of mail stores, from PostgreSQL – for JMAP's push and IMAP's IDLE.
    let mail_events = Feed::default();
    let oidc = stores.oidc();
    let state = state(&stores, &oidc, &modules, notify.as_ref(), &mail_events).await?;
    let mut process = Process {
        oidc,
        modules,
        notify,
        orderer,
        sessions: Arc::new(kernoid_server::ModuleSessions::new(state.clone())),
        shutdown: CancellationToken::new(),
        tasks: JoinSet::new(),
        stores,
    };
    tokio::spawn({
        let shutdown = process.shutdown.clone();
        async move {
            shutdown_signal().await;
            shutdown.cancel();
        }
    });

    let certificates = certificates(&mut process).await?;
    let serves_clients = config.has_role(Role::Imap) && config.imap.is_some();
    if (config.has_role(Role::Api) && config.services.jmap()) || serves_clients {
        // JMAP's push stream and IMAP's IDLE hear of changes through one connection per process.
        let (events, db, stop) = (mail_events.clone(), process.stores.db.clone(), process.shutdown.clone());
        process.spawn(async move { events.listen(db, stop).await });
    }
    if config.has_role(Role::Api) {
        api(&mut process, state, &certificates);
    }
    if config.has_role(Role::Smtp) {
        smtp(&mut process, &certificates).await?;
    }
    if config.has_role(Role::Imap) {
        imap(&mut process, &certificates, &mail_events).await?;
    }
    if config.has_role(Role::Ldap) {
        ldap(&mut process, &certificates).await?;
    }
    if let Some(listen) = config.http.metrics_listen {
        let handle = kernoid_server::metrics::install().context("metrics")?;
        let metrics = Http { listen, ..Http::default() };
        let stop = process.shutdown.clone().cancelled_owned();
        process.tasks.spawn(async move {
            kernoid_server::serve(&metrics, kernoid_server::metrics::router(handle), stop).await.context("metrics")
        });
    }
    if config.has_role(Role::Worker) {
        worker::start(&mut process).await?;
    }
    process.finish().await
}

/// What the handlers of the API share: the services this installation has.
async fn state(
    stores: &Stores,
    oidc: &Oidc,
    modules: &Registry,
    notify: Option<&Notify>,
    mail_events: &Feed,
) -> error::Result<AppState> {
    let config = &stores.config;
    let services = config.services;
    // Tenants switch on for themselves what the installation switched on.
    let known: Vec<&'static str> = modules.names().collect();
    let mut state = AppState::new(stores.db.clone(), stores.blobs.clone(), stores.identity(), oidc.clone())
        .with_modules(&known)
        .with_services(services);
    if services.relay {
        state = state.with_relay(stores.relay()?);
    }
    match DnsResolver::from_system() {
        Ok(dns) => state = state.with_dns(dns),
        Err(error) => tracing::warn!(%error, "no DNS resolver; tenants cannot verify domains themselves"),
    }
    if let Some(checker) = mail_dns_checker(config).await? {
        state = state.with_mail_dns(checker);
    }
    if services.jmap() {
        let mut jmap = kernoid_jmap::Jmap::new(
            stores.mail(),
            config.mail.max_message_size.max(config.files.max_file_size),
            stores.queue_lifetime(),
        )
        .with_identity(Identity::new(stores.events.clone()))
        .with_key_directory(Arc::new(kernoid_server::wkd::Lookup::new(config.outbound.trust_proxy)));
        if services.mail {
            // Push subscriptions (KPR 0019, 10): made and verified here, woken by the worker.
            jmap = jmap.with_pusher(Arc::new(stores.web_push()), config.outbound.allow_private_networks);
        }
        if services.calendars {
            jmap = jmap.with_groupware(stores.groupware());
        }
        if services.files {
            jmap = jmap.with_files(stores.files());
        }
        if let Some(notify) = notify {
            // The apps' inbox (KPR 0019, 5).
            jmap = jmap.with_notify(notify.clone());
        }
        state = state.with_jmap(jmap, mail_events.clone());
    }
    // Calendars and contacts (KPR 0004) over CalDAV and CardDAV.
    if services.calendars {
        state = state.with_dav(kernoid_dav::Dav::new(stores.groupware()));
    }
    if let Some(from) = &config.mail.notification_from {
        state = state.with_notifications(from.clone());
    }
    // Without the service mail, kernoid's own messages go through the operator's relay.
    if let (false, Some(relay)) = (services.mail, &config.mail.notification_relay) {
        state = state.with_notification_relay(relay);
    }
    if let Some(smtp) = &config.smtp {
        state = state.with_mail_host(smtp.hostname.clone(), config.imap.is_some());
    }
    if let Some(notify) = notify {
        state = state.with_notify(notify.clone());
    }
    Ok(state)
}

async fn certificates(process: &mut Process) -> error::Result<Certificates> {
    let config = process.stores.config.clone();
    let mail_protocols = (config.has_role(Role::Smtp) && config.smtp.is_some())
        || (config.has_role(Role::Imap) && config.imap.is_some())
        || (config.has_role(Role::Ldap) && config.ldap.is_some());
    let mut certificates = Certificates { acme: None, mail: None };
    // Certificates from ACME serve HTTPS and STARTTLS alike.
    if config.http.acme.is_some() && (config.has_role(Role::Api) || mail_protocols) {
        let fallback = match &config.http.tls {
            Some(tls) => Some(Arc::new(acme::static_certificate(&tls.certificate, &tls.key)?)),
            None => None,
        };
        let (db, main_keys) = (process.stores.db.clone(), process.stores.main_keys.clone());
        let served = Arc::new(acme::Certificates::new(db, main_keys, fallback));
        served.refresh().await.context("loading certificates")?;
        let (fresh, stop) = (served.clone(), process.shutdown.clone().cancelled_owned());
        process.spawn(async move { fresh.keep_fresh(stop).await });
        certificates.acme = Some(served);
    }
    // Certificates of the mail protocols from files (`mail.tls`, e.g. Caddy's), read again when they change.
    if let (Some(tls), true) = (&config.mail.tls, mail_protocols) {
        let files = Arc::new(FileCertificates::load(&tls.certificate, &tls.key).context("reading mail.tls")?);
        let (fresh, stop) = (files.clone(), process.shutdown.clone().cancelled_owned());
        process.spawn(async move { fresh.keep_fresh(stop).await });
        certificates.mail = Some(files);
    }
    Ok(certificates)
}

impl Certificates {
    /// The TLS configuration of a mail protocol; none without certificates.
    fn mail_tls(&self, config: &Config, protocol: &str) -> error::Result<Option<kernoid_server::TlsConfig>> {
        kernoid_server::mail_tls(&config.http, self.acme.clone(), self.mail.clone())
            .with_context(|| format!("TLS for {protocol}"))
    }
}

async fn bind(listen: SocketAddr, what: &str) -> error::Result<TcpListener> {
    TcpListener::bind(listen).await.with_context(|| format!("listening for {what} on {listen}"))
}

fn dns() -> error::Result<kernoid_smtp::Dns> {
    kernoid_smtp::Dns::from_system().map_err(|error| format_err!("DNS for SMTP: {error}"))
}

/// The role `api`: HTTP, and with ACME the port the CA asks.
fn api(process: &mut Process, state: AppState, certificates: &Certificates) {
    let http = process.config().http.clone();
    let router = kernoid_server::router(state, process.modules.routes(process.module_context()), &http);
    if let Some(acme) = &http.acme {
        // The CA's HTTP-01 requests, and HTTP to HTTPS for everyone else.
        let identity = Identity::new(process.stores.events.clone());
        let challenges = acme::http_router(process.stores.db.clone(), identity);
        let plain = Http { listen: acme.http_listen, tls: None, acme: None, ..Http::default() };
        let stop = process.shutdown.clone().cancelled_owned();
        process.tasks.spawn(async move { kernoid_server::serve(&plain, challenges, stop).await.context("acme http") });
    }
    let (certificates, stop) = (certificates.acme.clone(), process.shutdown.clone().cancelled_owned());
    process.tasks.spawn(async move {
        kernoid_server::serve_with(&http, router, stop, certificates).await.context("http server")
    });
}

/// The role `smtp`: mail from other servers, and – with certificates – submission from the accounts' programs.
async fn smtp(process: &mut Process, certificates: &Certificates) -> error::Result<()> {
    let config = process.stores.config.clone();
    let Some(smtp) = &config.smtp else {
        tracing::info!("no [smtp] in the configuration: not receiving mail");
        return Ok(());
    };
    let settings = || kernoid_smtp::Settings::from_config(smtp, &config.mail);
    let max_connections = smtp.max_connections;
    let proxies = Proxies::new(config.mail.trusted_proxies.clone());
    let tls = certificates.mail_tls(&config, "SMTP")?;
    if tls.is_none() {
        tracing::warn!("no certificates (http.tls or http.acme): SMTP without STARTTLS");
    }
    let server = kernoid_smtp::Server::new(settings(), process.stores.mail(), dns()?, tls.clone())
        .with_groupware(process.stores.groupware())
        .with_proxies(proxies.clone());
    let listener = bind(smtp.listen, "SMTP").await?;
    tracing::info!(address = %smtp.listen, hostname = %smtp.hostname, "smtp listening");
    let stop = process.shutdown.clone();
    process.spawn(async move { server.serve(listener, max_connections, stop).await });
    // Submission: only over TLS, so only with certificates (KPR 0002, 10.1).
    let Some(tls) = tls else { return Ok(()) };
    for (listen, implicit_tls) in [(smtp.submission_listen, false), (smtp.submissions_listen, true)] {
        let submission = kernoid_smtp::Submission {
            identity: process.stores.identity(),
            implicit_tls,
            queue_lifetime: process.stores.queue_lifetime(),
        };
        let server =
            kernoid_smtp::Server::submission(settings(), process.stores.mail(), dns()?, tls.clone(), submission)
                .with_groupware(process.stores.groupware())
                .with_proxies(proxies.clone());
        let listener = bind(listen, "submission").await?;
        tracing::info!(address = %listen, implicit_tls, "submission listening");
        let stop = process.shutdown.clone();
        process.spawn(async move { server.serve(listener, max_connections, stop).await });
    }
    Ok(())
}

/// The role `imap`: the accounts' mail programs over IMAP and POP3.
async fn imap(process: &mut Process, certificates: &Certificates, events: &Feed) -> error::Result<()> {
    let config = process.stores.config.clone();
    let Some(imap) = &config.imap else {
        tracing::info!("no [imap] in the configuration: not serving mail clients");
        return Ok(());
    };
    let Some(tls) = certificates.mail_tls(&config, "IMAP")? else {
        tracing::warn!("no certificates (http.tls or http.acme): no IMAP, since logging in needs TLS");
        return Ok(());
    };
    let listeners = [
        (Some(imap.listen), kernoid_imap::Protocol::Imap, false),
        (Some(imap.tls_listen), kernoid_imap::Protocol::Imap, true),
        (imap.pop3_listen, kernoid_imap::Protocol::Pop3, false),
        (imap.pop3_tls_listen, kernoid_imap::Protocol::Pop3, true),
    ];
    for (listen, protocol, implicit_tls) in listeners {
        let Some(listen) = listen else { continue };
        let server = kernoid_imap::Server::new(
            kernoid_imap::Settings::from_config(imap, &config.mail),
            process.stores.mail(),
            process.stores.identity(),
            events.clone(),
            tls.clone(),
            implicit_tls,
        )
        .with_proxies(Proxies::new(config.mail.trusted_proxies.clone()));
        let listener = bind(listen, &format!("{protocol:?}")).await?;
        tracing::info!(address = %listen, ?protocol, implicit_tls, "mail clients listening");
        let (max_connections, stop) = (imap.max_connections, process.shutdown.clone());
        process.spawn(async move { server.serve(protocol, listener, max_connections, stop).await });
    }
    Ok(())
}

/// The role `ldap`: the directory for older software.
async fn ldap(process: &mut Process, certificates: &Certificates) -> error::Result<()> {
    let config = process.stores.config.clone();
    let Some(ldap) = &config.ldap else {
        tracing::info!("no [ldap] in the configuration: not serving the directory");
        return Ok(());
    };
    let Some(tls) = certificates.mail_tls(&config, "LDAP")? else {
        tracing::warn!("no certificates (http.tls or http.acme): no LDAP, since binding needs TLS");
        return Ok(());
    };
    for (listen, implicit_tls) in [(ldap.listen, false), (ldap.tls_listen, true)] {
        let server = kernoid_passport::ldap::Server::new(
            kernoid_passport::ldap::Settings::from_config(ldap),
            process.stores.identity(),
            tls.clone(),
            implicit_tls,
        );
        let listener = bind(listen, "LDAP").await?;
        tracing::info!(address = %listen, implicit_tls, "directory listening");
        let (max_connections, stop) = (ldap.max_connections, process.shutdown.clone());
        process.spawn(async move { server.serve(listener, max_connections, stop).await });
    }
    Ok(())
}

async fn shutdown_signal() {
    let interrupt = async {
        tokio::signal::ctrl_c().await.expect("listening for SIGINT");
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("listening for SIGTERM")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
    tracing::info!("shutting down");
}
