// SPDX-License-Identifier: AGPL-3.0-or-later
//! Configuration of a kernoid process.
//!
//! The configuration is read from a TOML file and can be overridden by environment variables: `KERNOID__A__B=value`
//! sets the key `a.b` (two underscores separate the levels). Values from the environment are parsed as TOML values
//! where possible (`true`, `10`, `["api"]`) and taken as strings otherwise; a setting that is text gets the text of the
//! variable either way, so that a password may consist of digits.

mod env;
pub mod error;
#[cfg(feature = "log")]
pub mod log;
#[cfg(feature = "serve")]
pub mod serve;

use std::{
    collections::BTreeMap,
    fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use serde::Deserialize;

/// Prefix of environment variables that override configuration keys.
pub const ENV_PREFIX: &str = "KERNOID__";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Roles this process takes on; `all` takes on every role.
    #[serde(default = "default_roles")]
    pub roles: Vec<Role>,
    #[serde(default)]
    pub http: Http,
    /// The parts of kernoid this installation runs (KPR 0008, 4); identity is always there.
    #[serde(default)]
    pub services: Services,
    /// The relay's settings (KPR 0012, 14), used with `services.relay`.
    #[serde(default)]
    pub relay: Relay,
    pub database: Database,
    pub blob: Blob,
    pub encryption: Encryption,
    /// One table per module, `[modules.<name>]`; a module is on only with `enabled = true` (see kernoid-modules).
    #[serde(default)]
    pub modules: Modules,
    #[serde(default)]
    pub log: Log,
    #[serde(default)]
    pub outbound: Outbound,
    #[serde(default)]
    pub oidc: Oidc,
    #[serde(default)]
    pub mail: Mail,
    #[serde(default)]
    pub files: Files,
    /// How much may be sent, uploaded and asked for (KPR 0021).
    #[serde(default)]
    pub limits: Limits,
    /// Receiving mail from other servers (KPR 0002, 9); without this table, no process listens for it.
    pub smtp: Option<Smtp>,
    /// Mail clients over IMAP and POP3 (KPR 0002, 11.2, 11.3); without this table, no process listens for them.
    pub imap: Option<Imap>,
    /// The directory over LDAP for software that reads one (KPR 0023, 4); without this table, no process listens.
    pub ldap: Option<Ldap>,
}

/// The tables of the modules, by their names. What is a secret in them only the module knows, so `Debug` prints which
/// settings there are, and no values but `enabled`.
#[derive(Clone, Default, Deserialize)]
pub struct Modules(BTreeMap<String, toml::Table>);

impl std::ops::Deref for Modules {
    type Target = BTreeMap<String, toml::Table>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Debug for Modules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Settings<'a>(&'a toml::Table);
        impl fmt::Debug for Settings<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let shown = |(key, value): (&'_ String, &'_ toml::Value)| match value {
                    toml::Value::Boolean(on) if key == "enabled" => (key.clone(), on.to_string()),
                    _ => (key.clone(), "***".to_owned()),
                };
                f.debug_map().entries(self.0.iter().map(shown).map(|(key, value)| (Plain(key), Plain(value)))).finish()
            }
        }
        struct Plain(String);
        impl fmt::Debug for Plain {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
        f.debug_map().entries(self.0.iter().map(|(name, table)| (name, Settings(table)))).finish()
    }
}

/// LDAP: a directory of each tenant's people and groups, to read – only with certificates, since binding needs TLS.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ldap {
    /// LDAP with `StartTLS`.
    #[serde(default = "default_ldap_listen")]
    pub listen: SocketAddr,
    /// LDAP with TLS from the start (LDAPS).
    #[serde(default = "default_ldaps_listen")]
    pub tls_listen: SocketAddr,
    /// Sessions at once per listener; more connections wait.
    #[serde(default = "default_max_connections_ldap")]
    pub max_connections: usize,
    /// How long a session may say nothing, in seconds.
    #[serde(default = "default_ldap_timeout")]
    pub timeout_seconds: u64,
    /// The most entries one search returns.
    #[serde(default = "default_ldap_max_entries")]
    pub max_entries: usize,
}

fn default_ldap_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 389))
}

fn default_ldaps_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 636))
}

fn default_max_connections_ldap() -> usize {
    1000
}

fn default_ldap_timeout() -> u64 {
    300
}

fn default_ldap_max_entries() -> usize {
    5000
}

/// IMAP for mail clients, and POP3 if asked for; both only with certificates, since logging in needs TLS.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Imap {
    /// IMAP with `STARTTLS`.
    #[serde(default = "default_imap_listen")]
    pub listen: SocketAddr,
    /// IMAP with TLS from the start (RFC 8314).
    #[serde(default = "default_imaps_listen")]
    pub tls_listen: SocketAddr,
    /// POP3 with `STLS` – off unless set, e.g. to `0.0.0.0:110`.
    pub pop3_listen: Option<SocketAddr>,
    /// POP3 with TLS from the start – off unless set, e.g. to `0.0.0.0:995`.
    pub pop3_tls_listen: Option<SocketAddr>,
    /// Sessions at once per listener; more connections wait.
    #[serde(default = "default_max_connections_imap")]
    pub max_connections: usize,
    /// How long a session may say nothing, `IDLE` included, in seconds (RFC 9051: at least 30 minutes).
    #[serde(default = "default_imap_timeout")]
    pub timeout_seconds: u64,
}

fn default_imap_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 143))
}

fn default_imaps_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 993))
}

fn default_max_connections_imap() -> usize {
    5000
}

fn default_imap_timeout() -> u64 {
    1800
}

/// The SMTP server that receives mail for the tenants' domains (the MX).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Smtp {
    /// The name the server greets with and puts into `Received` and `Authentication-Results`; the name the tenants'
    /// MX records point to.
    pub hostname: String,
    #[serde(default = "default_smtp_listen")]
    pub listen: SocketAddr,
    /// Submission with `STARTTLS` (RFC 6409); only with certificates.
    #[serde(default = "default_submission_listen")]
    pub submission_listen: SocketAddr,
    /// Submission with TLS from the start (RFC 8314); only with certificates.
    #[serde(default = "default_submissions_listen")]
    pub submissions_listen: SocketAddr,
    #[serde(default = "default_max_recipients")]
    pub max_recipients: usize,
    /// Sessions at once; more connections wait.
    #[serde(default = "default_max_connections_smtp")]
    pub max_connections: usize,
    /// More `Received` headers than this means a loop.
    #[serde(default = "default_max_received")]
    pub max_received: usize,
    /// Mail with at least this spam score goes to Junk.
    #[serde(default = "default_junk_score")]
    pub junk_score: f32,
    /// How long the server waits for a command or data, in seconds.
    #[serde(default = "default_smtp_timeout")]
    pub timeout_seconds: u64,
    /// How long outgoing mail is tried before it bounces, in days.
    #[serde(default = "default_queue_days")]
    pub queue_days: u32,
    /// The SPF record the DNS check suggests; by default `v=spf1 mx -all`. Set it when mail leaves through a relay.
    pub spf: Option<String>,
    /// Hand all mail for other servers to this relay instead of delivering it directly.
    pub relay: Option<SmtpRelay>,
}

/// A relay (smarthost) for outgoing mail, reached over TLS.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpRelay {
    pub host: String,
    #[serde(default = "default_relay_port")]
    pub port: u16,
    /// TLS from the start (usually port 465) instead of `STARTTLS`.
    #[serde(default)]
    pub implicit_tls: bool,
    pub username: Option<String>,
    pub password: Option<Secret>,
}

fn default_queue_days() -> u32 {
    5
}

fn default_relay_port() -> u16 {
    587
}

fn default_smtp_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 25))
}

fn default_submission_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 587))
}

fn default_submissions_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 465))
}

fn default_max_recipients() -> usize {
    100
}

fn default_max_connections_smtp() -> usize {
    1000
}

fn default_max_received() -> usize {
    50
}

fn default_junk_score() -> f32 {
    5.0
}

fn default_smtp_timeout() -> u64 {
    300
}

/// The mail store (KPR 0002).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mail {
    /// Largest message accepted, in bytes.
    #[serde(default = "default_max_message_size")]
    pub max_message_size: u64,
    /// The journal of changes behind JMAP's `*/changes` keeps this many days; clients away longer start over.
    #[serde(default = "default_changes_kept_days")]
    pub changes_kept_days: u32,
    /// Load balancers (addresses or networks) in front of the ports of SMTP, submission, IMAP and POP3 that pass the
    /// client's address on by the PROXY protocol, version 1 or 2. From them the header is required; from anyone else it
    /// is not understood.
    #[serde(default)]
    pub trusted_proxies: Vec<ipnet::IpNet>,
    /// Certificates for SMTP, IMAP and POP3 from files – when a reverse proxy holds them (e.g. Caddy's); read again
    /// when they change. Without it, the mail protocols use ACME's or `http.tls`.
    pub tls: Option<Tls>,
    /// The sender of kernoid's own messages – registration codes (KPR 0003, 5) – on a domain kernoid sends for;
    /// without it, people register only with identity providers.
    pub notification_from: Option<String>,
    /// Where kernoid's own messages go out when it keeps no mail itself (`services.mail` off, e.g. identity alone): a
    /// relay of the operator's, reached over TLS (KPR 0008, 9). With the service `mail`, they go through its queue.
    pub notification_relay: Option<SmtpRelay>,
}

impl Default for Mail {
    fn default() -> Self {
        Self {
            max_message_size: default_max_message_size(),
            changes_kept_days: default_changes_kept_days(),
            trusted_proxies: Vec::new(),
            tls: None,
            notification_from: None,
            notification_relay: None,
        }
    }
}

fn default_max_message_size() -> u64 {
    50 * 1024 * 1024
}

fn default_changes_kept_days() -> u32 {
    30
}

/// The file store (KPR 0005).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Files {
    /// Largest file accepted, in bytes; content streams to object storage in parts.
    #[serde(default = "default_max_file_size")]
    pub max_file_size: u64,
    /// Earlier contents kept per file.
    #[serde(default = "default_versions_kept")]
    pub versions_kept: u32,
}

impl Default for Files {
    fn default() -> Self {
        Self { max_file_size: default_max_file_size(), versions_kept: default_versions_kept() }
    }
}

fn default_max_file_size() -> u64 {
    10 * 1024 * 1024 * 1024
}

fn default_versions_kept() -> u32 {
    10
}

/// The installation's limits (KPR 0021, 3); `0` is no limit. Tenants bound the first three themselves, up to these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Recipients an account may send mail to in a day (UTC).
    pub mail_per_account: u64,
    /// The same for all accounts of a tenant together.
    pub mail_per_tenant: u64,
    /// Recipients refused for good in an hour, after which the account's sending is blocked for a while.
    pub refused_recipients: u64,
    /// Files added through one public link in an hour.
    pub link_uploads: u64,
    /// Requests without a login from one client address: at once, and per second in the long run.
    pub anonymous_burst: u32,
    pub anonymous_per_second: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            mail_per_account: 2000,
            mail_per_tenant: 0,
            refused_recipients: 50,
            link_uploads: 500,
            anonymous_burst: 600,
            anonymous_per_second: 10,
        }
    }
}

/// kernoid as an OpenID provider: how the worker rotates the instances' signing keys.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Oidc {
    /// A signing key signs this many days, then a successor takes over; `0` turns rotation off.
    #[serde(default = "default_key_rotation_days")]
    pub key_rotation_days: u32,
    /// The successor is published this many hours before it signs, for clients that cache the JWKS.
    #[serde(default = "default_key_publish_hours")]
    pub key_publish_hours: u32,
    /// A key that no longer signs stays published this many days (ID tokens may come back as `id_token_hint`), then
    /// it is removed.
    #[serde(default = "default_retired_key_days")]
    pub retired_key_days: u32,
}

impl Default for Oidc {
    fn default() -> Self {
        Self {
            key_rotation_days: default_key_rotation_days(),
            key_publish_hours: default_key_publish_hours(),
            retired_key_days: default_retired_key_days(),
        }
    }
}

fn default_key_rotation_days() -> u32 {
    90
}

fn default_key_publish_hours() -> u32 {
    24
}

fn default_retired_key_days() -> u32 {
    30
}

/// Requests kernoid makes itself – to identity providers that tenants connect. Their addresses come from tenant
/// administrators, so by default only HTTPS to public addresses is allowed: nobody may point kernoid at a service
/// inside the installation's network.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outbound {
    /// Allow private, loopback and link-local addresses and plain HTTP – for identity providers inside the network
    /// (e.g. an own Keycloak). Only for installations whose tenants are trusted with that.
    #[serde(default)]
    pub allow_private_networks: bool,
    /// Send these requests through the proxy the environment names (`HTTPS_PROXY`, `NO_PROXY`) and leave it to the
    /// proxy to refuse names that lead inside – for an installation without another way out. Everything else stays:
    /// HTTPS only, no URL that names a private address itself.
    #[serde(default)]
    pub trust_proxy: bool,
    /// Further root certificates (PEM, one or more) to trust besides the system's – of a private CA: for every HTTPS
    /// request kernoid makes (identity providers, webhooks, object storage, traces …) and for the SMTP relays of the
    /// operator. Not for other domains' mail servers. Read once, at the start.
    pub ca_roots: Option<std::path::PathBuf>,
}

/// A part of kernoid that a process can run. Roles are added here as the components are built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// Every role.
    All,
    /// Web interface and administration API.
    Api,
    /// Background work: projections and the jobs of modules.
    Worker,
    /// The MX: receives mail from other servers, when `[smtp]` is configured.
    Smtp,
    /// Mail clients: IMAP and POP3, when `[imap]` is configured.
    Imap,
    /// The directory over LDAP, when `[ldap]` is configured.
    Ldap,
}

impl Role {
    /// Every role except `All`.
    pub const EACH: &[Role] = &[Role::Api, Role::Worker, Role::Smtp, Role::Imap, Role::Ldap];
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Http {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Serve HTTPS directly with this certificate; leave out behind a reverse proxy that terminates TLS.
    pub tls: Option<Tls>,
    /// Serve HTTPS directly with certificates from an ACME CA (Let's Encrypt …) for every instance domain.
    pub acme: Option<Acme>,
    /// Reverse proxies (addresses or networks, e.g. `10.0.0.0/8`) whose forwarded headers are believed. From anyone else
    /// they are ignored – a client must not choose the host or address kernoid sees.
    #[serde(default)]
    pub trusted_proxies: Vec<ipnet::IpNet>,
    /// Which headers those proxies set. The others are not read: a proxy passes them on as the client sent them.
    #[serde(default)]
    pub forwarded_headers: ForwardedHeaders,
    /// Serve Prometheus metrics at `/metrics` on this address – an internal one, it is not protected.
    pub metrics_listen: Option<SocketAddr>,
    /// How instances are reached from outside: `https`, or `http` only for trying kernoid out without TLS. Issuer
    /// and links are built from it and the instance's primary domain – never from a request.
    #[serde(default = "default_public_scheme")]
    pub public_scheme: PublicScheme,
    /// The port instances are reached on from outside, if not the scheme's own (443, 80) – for trying kernoid out on
    /// a port such as 8080. Issuer and links name it.
    pub public_port: Option<u16>,
    /// The login UI (`web/login`) is built into the binary and served at `/login`; for development, a directory with
    /// a build of it (`web/login/dist`) to serve instead.
    pub login_ui: Option<std::path::PathBuf>,
    /// The same for the web app (`web/app`) at `/app`.
    pub web_app: Option<std::path::PathBuf>,
}

/// The headers in which a reverse proxy names the client, the host it asked for and the scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ForwardedHeaders {
    /// `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto`, as Caddy, nginx, Traefik and HAProxy set them.
    XForwarded,
    /// `Forwarded` (RFC 7239).
    Forwarded,
}

impl ForwardedHeaders {
    /// What is read unless the configuration says otherwise.
    pub const DEFAULT: Self = Self::XForwarded;
}

impl Default for ForwardedHeaders {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PublicScheme {
    #[default]
    Https,
    Http,
}

impl PublicScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            PublicScheme::Https => "https",
            PublicScheme::Http => "http",
        }
    }
}

fn default_public_scheme() -> PublicScheme {
    PublicScheme::Https
}

impl Default for Http {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            tls: None,
            acme: None,
            trusted_proxies: Vec::new(),
            forwarded_headers: ForwardedHeaders::default(),
            metrics_listen: None,
            public_scheme: PublicScheme::Https,
            public_port: None,
            login_ui: None,
            web_app: None,
        }
    }
}

/// Certificates from an ACME CA (RFC 8555): the worker orders them for every domain of every instance and renews them;
/// every `api` process serves them and answers the CA's HTTP-01 challenges on `http_listen`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acme {
    /// The CA's ACME directory.
    #[serde(default = "default_acme_directory")]
    pub directory: String,
    /// Contact URIs for the CA, e.g. `mailto:ops@example.org`.
    #[serde(default)]
    pub contact: Vec<String>,
    /// That the operator agrees to the CA's terms of service – required, kernoid does not agree on their behalf.
    #[serde(default)]
    pub terms_agreed: bool,
    /// Where the CA's HTTP-01 requests arrive (port 80 from outside); other requests there are redirected to HTTPS.
    #[serde(default = "default_acme_listen")]
    pub http_listen: SocketAddr,
    /// Renew this many days before a certificate ends.
    #[serde(default = "default_renew_days")]
    pub renew_days: u32,
    /// A further root certificate (PEM) to trust for the CA – for a test CA such as Pebble.
    pub ca_root: Option<std::path::PathBuf>,
}

fn default_acme_directory() -> String {
    "https://acme-v02.api.letsencrypt.org/directory".into()
}

fn default_acme_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 80))
}

fn default_renew_days() -> u32 {
    30
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    /// PEM file with the certificate chain, leaf first.
    pub certificate: std::path::PathBuf,
    /// PEM file with the private key.
    pub key: std::path::PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    /// Connection URL of the runtime role, e.g. `postgres://kernoid_app:secret@db/kernoid?sslmode=verify-full`. The
    /// role needs no rights of its own: `kernoid migrate` grants it what it needs.
    pub url: Secret,
    /// Connection URL of the role that owns the schema and runs `kernoid migrate`. Leave out only if the runtime role
    /// owns the schema – then it can change and remove events, which the separation is there to prevent.
    pub migrate_url: Option<Secret>,
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
    /// Longest time one statement may run, in milliseconds; 0 for no limit.
    #[serde(default = "default_statement_timeout_ms")]
    pub statement_timeout_ms: u32,
    /// Longest time a transaction may stay open without a statement, in milliseconds; 0 for no limit. Open
    /// transactions hold back readers of all events.
    #[serde(default = "default_idle_in_transaction_timeout_ms")]
    pub idle_in_transaction_timeout_ms: u32,
    /// The schema kernoid's tables live in – for a program that builds kernoid in and keeps its own tables in the
    /// same database (KPR 0008, 10). It must exist, owned by the role of `migrate_url`; `public` if left out.
    #[serde(default)]
    pub schema: Option<String>,
}

/// The services of an installation (KPR 0008, 4). A service that is off serves no routes, runs no jobs and is not
/// offered; its tables stay, so that switching it on later needs no migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(from = "RawServices")]
pub struct Services {
    /// Mail: the mail store, SMTP, IMAP and POP3, JMAP Mail, Sieve.
    #[serde(default = "yes")]
    pub mail: bool,
    /// Calendars and contacts: JMAP, CalDAV, CardDAV and scheduling – in the accounts' mail stores (KPR 0004), with or
    /// without the service `mail`.
    #[serde(default = "yes")]
    pub calendars: bool,
    /// Files: file stores, drives, WebDAV, JMAP FileNode, links.
    #[serde(default = "yes")]
    pub files: bool,
    /// The relay: hosting end-to-end encrypted spaces of kernoid's foundation (KPR 0012, 14) – where vaults live
    /// (KPR 0006, 10), so on wherever files are unless set.
    pub relay: bool,
    /// Notifications (KPR 0019): one inbox and one place for settings per account, for kernoid's own notices and those
    /// programs send through it.
    pub notifications: bool,
}

/// `[services]` as written: the relay follows files unless set.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServices {
    #[serde(default = "yes")]
    mail: bool,
    #[serde(default = "yes")]
    calendars: bool,
    #[serde(default = "yes")]
    files: bool,
    #[serde(default)]
    relay: Option<bool>,
    #[serde(default = "yes")]
    notifications: bool,
}

impl From<RawServices> for Services {
    fn from(raw: RawServices) -> Self {
        Self {
            mail: raw.mail,
            calendars: raw.calendars,
            files: raw.files,
            relay: raw.relay.unwrap_or(raw.files),
            notifications: raw.notifications,
        }
    }
}

impl Default for Services {
    fn default() -> Self {
        Self { mail: true, calendars: true, files: true, relay: true, notifications: true }
    }
}

impl Services {
    /// Identity alone.
    pub const NONE: Self = Self { mail: false, calendars: false, files: false, relay: false, notifications: false };

    /// Whether accounts have mail stores: for mail, or for calendars and contacts.
    pub fn mail_store(&self) -> bool {
        self.mail || self.calendars
    }

    /// Whether any service keeps content in object storage.
    pub fn keeps_content(&self) -> bool {
        self.mail || self.files || self.relay
    }

    /// Whether a service needs object storage: mail and files do; the relay of a small installation keeps its large
    /// originals in PostgreSQL too (`[blob] kind = "database"`, KPR 0012).
    pub fn needs_object_storage(&self) -> bool {
        self.mail || self.files
    }

    /// Whether JMAP is served: for mail, calendars or files.
    pub fn jmap(&self) -> bool {
        self.mail || self.calendars || self.files
    }
}

fn yes() -> bool {
    true
}

/// The relay (KPR 0012, 14): spaces of kernoid's foundation, end to end encrypted – it sees no content.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Relay {
    /// Anyone may found a space – for a relay that is all an installation does: the id of the tenant whose storage
    /// keeps them. Without it (the default), only accounts of the installation, logged in, found spaces – for their
    /// tenants.
    #[serde(default)]
    pub open_for_tenant: Option<String>,
    /// The programs whose spaces the relay keeps, by the scheme of their signed requests: `kernoid`, and e.g. `example`.
    /// A program's spaces are reached at `/relay/<scheme>/v2/…`.
    #[serde(default = "default_relay_domains")]
    pub domains: Vec<String>,
}

impl Default for Relay {
    fn default() -> Self {
        Self { open_for_tenant: None, domains: default_relay_domains() }
    }
}

fn default_relay_domains() -> Vec<String> {
    vec!["kernoid".into()]
}

/// Where kernoid keeps content: message bodies, attachments, files. A setting of a kind is text or a boolean: a number
/// from an environment variable arrives here as its text (`env.rs`).
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Blob {
    /// S3-compatible object storage.
    S3(S3),
    /// Files below one directory – for an installation on a single machine.
    Folder(Folder),
    /// In PostgreSQL, up to 64 MiB an object – for an installation of identity alone, which keeps only pictures of
    /// accounts (KPR 0008, 5); refused while a service that keeps content is on.
    Database,
    /// Kept in memory and lost on exit – for tests and trying kernoid out only.
    Memory,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Encryption {
    /// Main key, 64 hex characters (256 bit), e.g. from `openssl rand -hex 32`. It wraps the tenant keys that content
    /// in object storage is encrypted with: without it, that content cannot be read again – keep a copy apart from
    /// the database and the object storage. To change it, set the new key here, move the old one to
    /// `previous_main_keys` and run `kernoid keys rewrap`.
    pub main_key: Secret,
    /// Earlier main keys, only for reading tenant keys not yet rewrapped; remove them once `kernoid keys status`
    /// shows none left.
    #[serde(default)]
    pub previous_main_keys: Vec<Secret>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Folder {
    /// The directory, made if it is not there; for this user alone. On a disk of this machine, not a network's.
    pub path: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3 {
    /// Endpoint URL; leave out for AWS.
    pub endpoint: Option<String>,
    #[serde(default = "default_region")]
    pub region: String,
    pub bucket: String,
    pub access_key_id: Secret,
    pub secret_access_key: Secret,
    /// Allow an endpoint over plain HTTP, e.g. object storage on the same host.
    #[serde(default)]
    pub allow_http: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Log {
    /// Filter of targets and levels (`log::Filter`), e.g. `info,kernoid=debug`; `RUST_LOG` without it.
    pub filter: Option<String>,
    #[serde(default)]
    pub format: LogFormat,
    /// Send traces to an OpenTelemetry collector over OTLP/HTTP, e.g. `http://otel-collector:4318/v1/traces`.
    pub otlp_endpoint: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

/// A value that must not appear in logs; `Debug` prints `***`.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl From<&str> for Secret {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot read {path}: {source}")]
    Read { path: String, source: std::io::Error },
    #[error("invalid configuration: {0}")]
    Invalid(#[from] toml::de::Error),
    #[error("environment variable {0} does not name a key")]
    EnvKey(String),
    #[error("environment variable {0} overrides a key that is not a table")]
    EnvConflict(String),
    #[error("invalid configuration: {0}")]
    Conflict(&'static str),
}

impl Config {
    /// Reads `path` (if given) and applies overrides from the process environment.
    pub fn load(path: Option<&Path>) -> Result<Self, Error> {
        Self::from_sources(&text_of(path)?, std::env::vars())
    }

    /// Parses `toml` and applies overrides from `env` (pairs of name and value).
    pub fn from_sources(toml: &str, env: impl IntoIterator<Item = (String, String)>) -> Result<Self, Error> {
        let mut config: Config = read(toml, env, ENV_PREFIX)?;
        if config.roles.contains(&Role::All) {
            config.roles = Role::EACH.to_vec();
        }
        config.roles.dedup();
        config.check()?;
        Ok(config)
    }

    /// What the services allow (KPR 0008, 4, 5): no tables of a service that is off, no objects in PostgreSQL while
    /// a service keeps content.
    fn check(&self) -> Result<(), Error> {
        if !self.services.mail && self.smtp.is_some() {
            return Err(Error::Conflict("[smtp] needs the service mail ([services] mail = true)"));
        }
        if !self.services.mail && self.imap.is_some() {
            return Err(Error::Conflict("[imap] needs the service mail ([services] mail = true)"));
        }
        if self.relay.domains.is_empty()
            || !self.relay.domains.iter().all(|scheme| {
                scheme.len() <= 32 && scheme.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            })
        {
            return Err(Error::Conflict("relay.domains: names of a-z, 0-9 and -, at most 32, at least one"));
        }
        if let Some(schema) = &self.database.schema {
            let first = schema.chars().next();
            if !first.is_some_and(|c| c.is_ascii_lowercase() || c == '_')
                || !schema.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                || schema.len() > 63
            {
                return Err(Error::Conflict("database.schema: lower-case letters, digits and _, at most 63"));
            }
        }
        if matches!(self.blob, Blob::Database) && self.services.needs_object_storage() {
            return Err(Error::Conflict(
                "[blob] kind = \"database\" is only for installations without mail and files: use object storage",
            ));
        }
        if matches!(&self.blob, Blob::Folder(folder) if !folder.path.is_absolute()) {
            return Err(Error::Conflict("blob.path: an absolute path, so that every command finds the same directory"));
        }
        Ok(())
    }

    pub fn has_role(&self, role: Role) -> bool {
        self.roles.contains(&role)
    }
}

/// The text of a configuration file; empty without one.
pub fn text_of(path: Option<&Path>) -> Result<String, Error> {
    let Some(path) = path else { return Ok(String::new()) };
    std::fs::read_to_string(path).map_err(|source| Error::Read { path: path.display().to_string(), source })
}

/// Reads a program's settings from `toml`, overridden by the variables of `env` that begin with `prefix`.
pub fn read<T: serde::de::DeserializeOwned>(
    toml: &str,
    env: impl IntoIterator<Item = (String, String)>,
    prefix: &str,
) -> Result<T, Error> {
    let mut table: toml::Table = toml.parse()?;
    let mut texts = env::Texts::new();
    for (name, value) in env {
        let Some(key) = name.strip_prefix(prefix) else { continue };
        let path: Vec<String> = key.split("__").map(str::to_lowercase).collect();
        if path.iter().any(String::is_empty) {
            return Err(Error::EnvKey(name));
        }
        let parsed = parse_env_value(&value);
        let text = (!parsed.is_str()).then_some(value);
        set(&mut table, &path, parsed).map_err(|()| Error::EnvConflict(name))?;
        texts.remove(&path);
        texts.extend(text.map(|text| (path, text)));
    }
    Ok(T::deserialize(env::Setting::root(table, &texts))?)
}

fn parse_env_value(value: &str) -> toml::Value {
    toml::from_str::<toml::Table>(&format!("v = {value}"))
        .ok()
        .and_then(|mut table| table.remove("v"))
        .unwrap_or_else(|| toml::Value::String(value.to_owned()))
}

fn set(table: &mut toml::Table, path: &[String], value: toml::Value) -> Result<(), ()> {
    let (last, parents) = path.split_last().ok_or(())?;
    let mut current = table;
    for key in parents {
        let entry = current.entry(key.clone()).or_insert_with(|| toml::Value::Table(toml::Table::new()));
        current = entry.as_table_mut().ok_or(())?;
    }
    current.insert(last.clone(), value);
    Ok(())
}

fn default_roles() -> Vec<Role> {
    vec![Role::All]
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8080))
}

fn default_max_connections() -> u32 {
    10
}

fn default_statement_timeout_ms() -> u32 {
    30_000
}

fn default_idle_in_transaction_timeout_ms() -> u32 {
    10_000
}

fn default_region() -> String {
    "us-east-1".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
        [database]
        url = "postgres://kernoid:secret@localhost/kernoid"

        [blob]
        kind = "memory"

        [encryption]
        main_key = "0000000000000000000000000000000000000000000000000000000000000000"
    "#;

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
    }

    #[test]
    fn services() {
        let config = Config::from_sources(MINIMAL, []).unwrap();
        assert_eq!(config.services, Services::default());
        let identity = MINIMAL.replace("kind = \"memory\"", "kind = \"database\"")
            + "\n[services]\nmail = false\ncalendars = false\nfiles = false\n";
        let config = Config::from_sources(&identity, []).unwrap();
        // Notifications go with identity: they keep nothing in object storage.
        assert_eq!(config.services, Services { notifications: true, ..Services::NONE });
        assert!(matches!(config.blob, Blob::Database));
        // Objects in PostgreSQL only without mail and files.
        let mail = MINIMAL.replace("kind = \"memory\"", "kind = \"database\"");
        assert!(matches!(Config::from_sources(&mail, []), Err(Error::Conflict(_))));
        // No SMTP without mail.
        let smtp = format!("{MINIMAL}\n[services]\nmail = false\n[smtp]\nhostname = \"mx.example.org\"\n");
        assert!(matches!(Config::from_sources(&smtp, []), Err(Error::Conflict(_))));
        let config = Config::from_sources(MINIMAL, env(&[("KERNOID__SERVICES__FILES", "false")])).unwrap();
        assert!(!config.services.files && config.services.mail);
        // The relay follows files unless set: vaults live there (KPR 0006, 10).
        assert!(!config.services.relay);
        let relay = format!("{MINIMAL}\n[services]\nfiles = false\nrelay = true\n");
        assert!(Config::from_sources(&relay, []).unwrap().services.relay);
        // A relay alone may keep its large originals in PostgreSQL.
        let small = MINIMAL.replace("kind = \"memory\"", "kind = \"database\"")
            + "\n[services]\nmail = false\ncalendars = false\nfiles = false\nrelay = true\n";
        assert!(matches!(Config::from_sources(&small, []).unwrap().blob, Blob::Database));
    }

    #[test]
    fn a_folder_keeps_mail_and_files_and_is_named_from_the_root() {
        let config = |path: &str| {
            let toml = format!(
                "[database]\nurl = \"postgres://unused\"\n[blob]\nkind = \"folder\"\npath = \"{path}\"\n\
                 [encryption]\nmain_key = \"{}\"\n",
                "00".repeat(32)
            );
            Config::from_sources(&toml, [])
        };
        assert!(
            matches!(config("/srv/kernoid").unwrap().blob, Blob::Folder(folder) if folder.path == Path::new("/srv/kernoid"))
        );
        assert!(matches!(config("objects"), Err(Error::Conflict(_))));
        assert!(config("").is_err());
    }

    #[test]
    fn defaults() {
        let config = Config::from_sources(MINIMAL, []).unwrap();
        assert_eq!(config.roles, Role::EACH);
        assert_eq!(config.http.listen, default_listen());
        assert_eq!(config.database.max_connections, 10);
        assert!(config.database.migrate_url.is_none());
        assert_eq!(config.database.statement_timeout_ms, 30_000);
        assert_eq!(config.database.idle_in_transaction_timeout_ms, 10_000);
        assert!(matches!(config.blob, Blob::Memory));
        assert_eq!(config.log.format, LogFormat::Text);
    }

    #[test]
    fn environment_overrides_file() {
        let config = Config::from_sources(
            MINIMAL,
            env(&[
                ("KERNOID__DATABASE__MAX_CONNECTIONS", "3"),
                ("KERNOID__HTTP__LISTEN", "127.0.0.1:9000"),
                ("KERNOID__ROLES", r#"["api"]"#),
                ("OTHER__DATABASE__URL", "ignored"),
            ]),
        )
        .unwrap();
        assert_eq!(config.database.max_connections, 3);
        assert_eq!(config.http.listen, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(config.roles, [Role::Api]);
        assert!(config.modules.is_empty());
        assert_eq!(config.database.url.expose(), "postgres://kernoid:secret@localhost/kernoid");
    }

    #[test]
    fn environment_alone_is_enough() {
        let config = Config::from_sources(
            "",
            env(&[
                ("KERNOID__DATABASE__URL", "postgres://db/kernoid"),
                ("KERNOID__BLOB__KIND", "s3"),
                ("KERNOID__BLOB__BUCKET", "kernoid"),
                ("KERNOID__BLOB__ACCESS_KEY_ID", "id"),
                ("KERNOID__BLOB__SECRET_ACCESS_KEY", "key"),
                ("KERNOID__ENCRYPTION__MAIN_KEY", "00"),
            ]),
        )
        .unwrap();
        let Blob::S3(s3) = config.blob else { panic!("expected S3") };
        assert_eq!(s3.bucket, "kernoid");
        assert_eq!(s3.region, "us-east-1");
    }

    #[test]
    fn text_from_the_environment_stays_what_it_is() {
        // Passwords that are a number, a truth value, a date or a list to TOML.
        for secret in ["123456", "0123", "1e5", "0x1f", "true", "2026-12-23", "[1]", "\"quoted\""] {
            let s3 = MINIMAL.replace("\"memory\"", "\"s3\"\nbucket = \"kernoid\"\naccess_key_id = \"id\"");
            let config = Config::from_sources(
                &s3,
                env(&[
                    ("KERNOID__MAIL__NOTIFICATION_RELAY__HOST", "relay.example.org"),
                    ("KERNOID__MAIL__NOTIFICATION_RELAY__USERNAME", secret),
                    ("KERNOID__MAIL__NOTIFICATION_RELAY__PASSWORD", secret),
                    ("KERNOID__MAIL__NOTIFICATION_RELAY__PORT", "465"),
                    ("KERNOID__ENCRYPTION__MAIN_KEY", secret),
                    ("KERNOID__BLOB__SECRET_ACCESS_KEY", if secret.starts_with(['t', '[']) { "77" } else { secret }),
                    ("KERNOID__BLOB__ALLOW_HTTP", "true"),
                    ("KERNOID__MODULES__CLAMAV__MAX_SIZE", "1000"),
                    ("KERNOID__MODULES__CLAMAV__ENABLED", "true"),
                ]),
            )
            .unwrap();
            // Quotes say that it is text.
            let expected = secret.trim_matches('"');
            let relay = config.mail.notification_relay.unwrap();
            assert_eq!(relay.username.as_deref(), Some(expected));
            assert_eq!(relay.password.unwrap().expose(), expected);
            assert_eq!(relay.port, 465);
            assert_eq!(config.encryption.main_key.expose(), expected);
            let Blob::S3(s3) = config.blob else { panic!("{:?}", config.blob) };
            assert_eq!(s3.secret_access_key.expose(), if secret.starts_with(['t', '[']) { "77" } else { expected });
            assert!(s3.allow_http);
            assert_eq!(config.modules["clamav"]["max_size"].as_integer(), Some(1000));
            assert_eq!(config.modules["clamav"]["enabled"].as_bool(), Some(true));
        }
    }

    #[test]
    fn settings_of_modules_stay_out_of_debug_output() {
        let modules = "\n[modules.jitsi]\nenabled = true\nurl = \"https://meet.example.org\"\nsecret = \"hunter2\"\npin = 4711\n\
                       [modules.jitsi.more]\ntoken = \"swordfish\"\n";
        let config = Config::from_sources(&format!("{MINIMAL}{modules}"), []).unwrap();
        for debug in [format!("{config:?}"), format!("{config:#?}")] {
            for hidden in ["hunter2", "4711", "swordfish"] {
                assert!(!debug.contains(hidden), "{debug}");
            }
            assert!(debug.contains("enabled: true") && debug.contains("secret: ***"), "{debug}");
        }
    }

    #[test]
    fn secrets_stay_out_of_debug_output() {
        let config = Config::from_sources(MINIMAL, []).unwrap();
        assert!(!format!("{config:?}").contains("secret"));
    }

    #[test]
    fn a_proxy_is_trusted_only_when_it_says_so() {
        let outbound = Config::from_sources(MINIMAL, []).unwrap().outbound;
        assert!(!outbound.trust_proxy && !outbound.allow_private_networks);
        let set = env(&[("KERNOID__OUTBOUND__TRUST_PROXY", "true")]);
        let outbound = Config::from_sources(MINIMAL, set).unwrap().outbound;
        assert!(outbound.trust_proxy && !outbound.allow_private_networks, "one does not switch the other on");
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let toml = format!("{MINIMAL}\n[http]\nlisten = \"0.0.0.0:80\"\nport = 80\n");
        assert!(Config::from_sources(&toml, []).is_err());
    }

    #[test]
    fn bad_environment_keys_are_rejected() {
        assert!(matches!(
            Config::from_sources(MINIMAL, env(&[("KERNOID__DATABASE____URL", "x")])),
            Err(Error::EnvKey(_))
        ));
        assert!(matches!(
            Config::from_sources(MINIMAL, env(&[("KERNOID__DATABASE__URL__X", "x")])),
            Err(Error::EnvConflict(_))
        ));
    }
}
