// SPDX-License-Identifier: AGPL-3.0-or-later
//! The kernoid program: one binary, one container image; the configuration decides which roles a process takes on.

mod credentials;
mod no_echo;
mod otlp;

use std::{io::IsTerminal, path::PathBuf, sync::Arc};

use clap::{Parser, Subcommand};
use kernoid_accounts::{
    Address, CHALLENGE_LABEL, DnsResolver, DomainName, Identity,
    account::AccountUpdate,
    role::{Principal, Role as AccessRole},
};
use kernoid_config::error::{self, Context};
use kernoid_config::{Config, Http, Role};
use kernoid_config::{bail, ensure, format_err};
use kernoid_modules::{Context as ModuleContext, Module, Registry};
use kernoid_passport::{
    Oidc,
    application::{ApplicationUpdate, ClientSecret, Kind as AppKind, NewApplication},
};
use kernoid_platform::jobs::kernoid_jobs::Outcome;
use kernoid_platform::jobs::worker::JobContext;
use kernoid_server::{AppState, jobs};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(version, about = "One core for email, identity and storage.")]
struct Cli {
    /// Configuration file (TOML); `KERNOID__…` environment variables override it.
    #[arg(short, long, env = "KERNOID_CONFIG", global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the roles of this process until SIGINT or SIGTERM.
    Serve,
    /// Bring the database schema up to date, then exit.
    Migrate,
    /// Read the configuration, print it with secrets hidden, then exit.
    CheckConfig,
    /// Print the OpenAPI description of the REST API (JSON); needs no configuration.
    Openapi,
    /// Print the GraphQL schema (SDL); needs no configuration.
    GraphqlSchema,
    /// Tenant keys and the main key.
    #[command(subcommand)]
    Keys(KeysCommand),
    /// Instances: identity providers with their own domains.
    #[command(subcommand)]
    Instance(InstanceCommand),
    /// Tenants: organisations within an instance, with their mail domains.
    #[command(subcommand)]
    Tenant(TenantCommand),
    /// Accounts: login, mailbox and owner of files at once.
    #[command(subcommand)]
    Account(AccountCommand),
    /// Applications: the OpenID Connect clients of a tenant.
    #[command(subcommand)]
    App(AppCommand),
    /// The keys an instance signs ID tokens with.
    #[command(subcommand)]
    SigningKey(SigningKeyCommand),
    /// kernoid's SAML keys of an instance (for SAML identity providers).
    #[command(subcommand)]
    SamlKey(SamlKeyCommand),
    /// Digital credentials: keys, trust, purposes, credential types, offers and what was issued (KPR 0022).
    #[command(subcommand)]
    Credentials(credentials::CredentialsCommand),
    /// Projects: a tenant's applications and the roles they know.
    #[command(subcommand)]
    Project(ProjectCommand),
    /// Certificates from the ACME CA (`http.acme`).
    #[command(subcommand)]
    Acme(AcmeCommand),
    /// The mail store of accounts: mailboxes and emails.
    #[command(subcommand)]
    Mail(MailCommand),
    /// Calendars and address books of accounts (KPR 0004).
    #[command(subcommand)]
    Collections(CollectionCommand),
    /// Files: drives of a tenant and who may use whose files (KPR 0005).
    #[command(subcommand)]
    Files(FilesCommand),
    /// The relay: a tenant's end-to-end encrypted spaces (KPR 0010).
    #[command(subcommand)]
    Relay(RelayCommand),
    /// The queue of jobs and its schedules (KPR 0018): what the worker does, and what failed.
    #[command(subcommand)]
    Jobs(JobsCommand),
}

#[derive(Debug, Subcommand)]
enum JobsCommand {
    /// Jobs, newest first.
    List {
        /// Only jobs in this state: ready, running, done, failed, cancelled.
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// One job with its payload and last error.
    Show {
        job: Uuid,
    },
    /// A failed or cancelled job ready again, its attempts from the start.
    Retry {
        job: Uuid,
    },
    /// Cancel a job: a waiting one at once, a running one at its worker's next heartbeat.
    Cancel {
        job: Uuid,
    },
    /// The schedules with their last and next runs.
    Schedules,
    /// Pause a schedule: it makes no jobs until resumed.
    Pause {
        name: String,
    },
    Resume {
        name: String,
    },
}

#[derive(Debug, Subcommand)]
enum RelayCommand {
    /// The tenant's spaces on this relay, newest first.
    Spaces { tenant: Uuid },
    /// Remove a space of the tenant with everything it holds.
    Remove { tenant: Uuid, space: String },
    /// What the tenant's spaces may take together: shown, or set (`--bytes`; `--unlimited` for no limit).
    Quota {
        tenant: Uuid,
        #[arg(long)]
        bytes: Option<u64>,
        #[arg(long, conflicts_with = "bytes")]
        unlimited: bool,
    },
}

#[derive(Debug, Subcommand)]
enum FilesCommand {
    /// The drives of a tenant: file stores that belong to the tenant, not to a person.
    Drives { tenant: Uuid },
    /// Create a drive of a tenant; prints its id. People reach it through grants (`kernoid files grant`).
    AddDrive {
        tenant: Uuid,
        #[arg(long)]
        name: String,
    },
    /// One drive: its name, whether it is active, its quota.
    Drive { drive: Uuid },
    /// Change a drive; what is not given stays.
    UpdateDrive {
        drive: Uuid,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, action = clap::ArgAction::Set)]
        active: Option<bool>,
    },
    /// Remove an empty drive with the grants on it.
    RemoveDrive {
        drive: Uuid,
        /// Also one that is not empty; what it holds is destroyed.
        #[arg(long)]
        with_content: bool,
    },
    /// Who may use an account's files or a drive.
    Access { account: Uuid },
    /// Grant rights on an account's files or a drive – a directory, or the whole store – replacing an earlier grant.
    Grant {
        account: Uuid,
        /// An address of an account of the tenant, or `$` and a group's name.
        grantee: String,
        /// Letters of `randws`: read, add, rename, delete, write content, share.
        rights: String,
        /// A directory; leave out for the whole store.
        #[arg(long)]
        node: Option<Uuid>,
    },
    /// Remove a grant.
    Revoke {
        account: Uuid,
        grantee: String,
        #[arg(long)]
        node: Option<Uuid>,
    },
}

#[derive(Debug, Subcommand)]
enum CollectionCommand {
    /// An account's calendars and address books.
    List { account: Uuid },
    /// Who may use an account's calendars and address books (KPR 0004, 9).
    Access { account: Uuid },
    /// Grant a level on a calendar or address book, replacing an earlier grant to the same grantee.
    Share {
        account: Uuid,
        collection: Uuid,
        /// An address of an account of the tenant, or `$` and a group's name.
        grantee: String,
        /// `freebusy`, `read`, `rsvp`, `write` or `admin`; address books: `read`, `write` or `admin`.
        level: String,
    },
    /// Remove a grant.
    Unshare { account: Uuid, collection: Uuid, grantee: String },
    /// Write a calendar as iCalendar or an address book as vCard to standard output.
    Export { account: Uuid, collection: Uuid },
    /// Store the events of an iCalendar file, or the contacts of a vCard file (`-` for standard input); one with a UID
    /// that is there already is replaced.
    Import { account: Uuid, collection: Uuid, file: std::path::PathBuf },
}

#[derive(Debug, Subcommand)]
enum MailCommand {
    /// An account's mailboxes with their counts.
    Mailboxes { account: Uuid },
    /// Store a message (RFC 5322, as a file, or `-` for standard input) in an account's mailbox – its inbox unless
    /// `--mailbox` names another.
    Import {
        account: Uuid,
        file: std::path::PathBuf,
        /// A mailbox id or a role (`inbox`, `archive`, …).
        #[arg(long)]
        mailbox: Option<String>,
    },
    /// Write every mailbox of an account into DIRECTORY as mbox, one file per mailbox, with the keywords.
    Export { account: Uuid, directory: std::path::PathBuf },
    /// Store the messages of an mbox file (`-` for standard input) in an account's mailbox – its inbox unless
    /// `--mailbox` names another – with their keywords.
    ImportMbox {
        account: Uuid,
        file: std::path::PathBuf,
        /// A mailbox id or a role (`inbox`, `archive`, …).
        #[arg(long)]
        mailbox: Option<String>,
    },
    /// Sieve scripts that file incoming mail.
    #[command(subcommand)]
    Sieve(SieveCommand),
    /// Who may use an account's mail (KPR 0002, 12.2).
    Access { account: Uuid },
    /// Grant access to an account's mail – the whole store, or one mailbox – replacing an earlier grant there.
    Grant {
        account: Uuid,
        /// An address of an account of the tenant, or `$` and a group's name.
        grantee: String,
        /// IMAP ACL rights (RFC 4314), letters of `lrswipkxtea`, e.g. `lrs` to read, `lrswite` to work in it.
        #[arg(long)]
        rights: String,
        /// One mailbox (its id or role) instead of the whole store.
        #[arg(long)]
        mailbox: Option<String>,
        /// The grantee may send from the account's addresses (whole store only).
        #[arg(long)]
        send_as: bool,
    },
    /// Remove a grant.
    Revoke {
        account: Uuid,
        grantee: String,
        #[arg(long)]
        mailbox: Option<String>,
    },
    /// The queue of outgoing mail: each recipient's state, newest first.
    Queue {
        #[arg(long, default_value_t = 100)]
        limit: i64,
    },
}

#[derive(Debug, Subcommand)]
enum SieveCommand {
    /// An account's scripts; `*` marks the active one.
    List {
        account: Uuid,
    },
    /// Save a script from FILE (`-` for standard input), checked first; `--activate` makes it the one that runs.
    Put {
        account: Uuid,
        name: String,
        file: std::path::PathBuf,
        #[arg(long)]
        activate: bool,
    },
    /// Make NAME the script that runs.
    Activate {
        account: Uuid,
        name: String,
    },
    /// Run no script: mail goes to the inbox.
    Deactivate {
        account: Uuid,
    },
    Remove {
        account: Uuid,
        name: String,
    },
}

#[derive(Debug, Subcommand)]
enum AcmeCommand {
    /// Every instance domain with its certificate's end, or why ordering one failed.
    Status,
}

#[derive(Debug, Subcommand)]
enum ProjectCommand {
    /// Create a project in TENANT; prints its id.
    Add {
        tenant: Uuid,
        #[arg(long)]
        name: String,
    },
    List {
        tenant: Uuid,
    },
}

#[derive(Debug, Subcommand)]
enum AppCommand {
    /// Register an application in PROJECT; prints its client id and, for a confidential one, its secret – shown once.
    Add {
        project: Uuid,
        #[arg(long)]
        name: String,
        /// A browser or mobile app without a secret (PKCE only).
        #[arg(long)]
        public: bool,
        /// Exact redirect URI; repeat for several. A confidential application may have none (an API).
        #[arg(long = "redirect-uri")]
        redirect_uris: Vec<String>,
        /// Where a logout may send the browser back to; repeat for several.
        #[arg(long = "post-logout-redirect-uri")]
        post_logout_redirect_uris: Vec<String>,
        /// Take the client secret from standard input instead of generating one: 32 to 256 random characters.
        #[arg(long)]
        secret_stdin: bool,
    },
    /// Remove an application with its secret, its tokens and the consents to it.
    Remove {
        application: Uuid,
    },
    List {
        tenant: Uuid,
    },
    SetPostLogoutRedirectUris {
        application: Uuid,
        #[arg(long = "post-logout-redirect-uri")]
        post_logout_redirect_uris: Vec<String>,
    },
    SetRedirectUris {
        application: Uuid,
        #[arg(long = "redirect-uri", required = true)]
        redirect_uris: Vec<String>,
    },
    /// Replace the secret of a confidential application; prints the new one.
    NewSecret {
        application: Uuid,
        /// Take it from standard input instead of generating one: 32 to 256 random characters.
        #[arg(long)]
        secret_stdin: bool,
    },
    Deactivate {
        application: Uuid,
    },
    Reactivate {
        application: Uuid,
    },
    /// Require (or stop requiring) a second factor for logins to the application.
    RequireMfa {
        application: Uuid,
        #[arg(long, action = clap::ArgAction::Set)]
        required: bool,
    },
    /// Set the application's options; what is not given is off.
    SetOptions {
        application: Uuid,
        /// Access tokens as JWTs (RFC 9068) instead of opaque ones.
        #[arg(long)]
        jwt: bool,
        /// May ask for `offline_access` (with the person's consent).
        #[arg(long)]
        offline_access: bool,
        /// Ask the person to agree before the first login.
        #[arg(long)]
        consent_required: bool,
        #[arg(long)]
        backchannel_logout_uri: Option<String>,
        #[arg(long)]
        frontchannel_logout_uri: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum SamlKeyCommand {
    List {
        instance: Uuid,
    },
    /// Start a change: a new key, in the metadata at once, signing only once activated.
    Add {
        instance: Uuid,
    },
    /// Sign with the waiting key from now on; the key active so far leaves the metadata.
    Activate {
        instance: Uuid,
        id: Uuid,
    },
}

#[derive(Debug, Subcommand)]
enum SigningKeyCommand {
    List {
        instance: Uuid,
    },
    /// Create a key: published at once, signing only once activated.
    Add {
        instance: Uuid,
    },
    /// Sign with this key from now on; the key active so far stays published, inactive.
    Activate {
        instance: Uuid,
        kid: String,
    },
    /// Remove an inactive key whose tokens have expired.
    Remove {
        instance: Uuid,
        kid: String,
    },
}

#[derive(Debug, Subcommand)]
enum AccountCommand {
    /// Create an account; ADDRESS is its login name and must be on a verified domain of the tenant.
    Add {
        tenant: Uuid,
        address: String,
        #[arg(long)]
        name: String,
    },
    /// Create an account without an address of the tenant (KPR 0003): for logins only – and files, if granted.
    AddExternal {
        tenant: Uuid,
        #[arg(long)]
        name: String,
        /// A contact address of any domain.
        #[arg(long)]
        email: Option<String>,
        /// Mark the contact address verified – it then logs in, and is unique in the instance.
        #[arg(long)]
        verified: bool,
        #[arg(long)]
        username: Option<String>,
    },
    /// Give the account a username to log in with (`none` removes it); the tenant must use usernames.
    Username {
        account: Uuid,
        username: String,
    },
    /// Set the contact address (`none` removes it).
    Contact {
        account: Uuid,
        email: String,
        #[arg(long)]
        verified: bool,
    },
    /// The account's services (`mail`, `files`) and their states.
    Services {
        account: Uuid,
    },
    /// Grant a service – also one the account requested.
    GrantService {
        account: Uuid,
        service: String,
    },
    RevokeService {
        account: Uuid,
        service: String,
    },
    /// Create a shared mailbox (`info@`, `support@`): an account nobody logs in as, used through granted access.
    AddShared {
        tenant: Uuid,
        address: String,
        #[arg(long)]
        name: String,
    },
    List {
        tenant: Uuid,
    },
    Rename {
        account: Uuid,
        name: String,
    },
    /// The language of the emails kernoid writes to the account: en, de; `none` for its tenant's.
    Language {
        account: Uuid,
        language: String,
    },
    /// Set the password, read from standard input (without echo on a terminal) – never from the command line.
    Password {
        account: Uuid,
    },
    AddAlias {
        account: Uuid,
        address: String,
    },
    RemoveAlias {
        account: Uuid,
        address: String,
    },
    /// Make an alias the login name; the former one stays as an alias.
    SetPrimary {
        account: Uuid,
        address: String,
    },
    Deactivate {
        account: Uuid,
    },
    Reactivate {
        account: Uuid,
    },
    /// Check an address and a password (read from standard input) at INSTANCE.
    CheckLogin {
        instance: Uuid,
        address: String,
    },
    /// Remove all TOTP, passkeys, recovery codes and app passwords of an account – when someone has lost their devices.
    ResetSecondFactors {
        account: Uuid,
    },
    /// App passwords for mail programs.
    #[command(subcommand)]
    AppPassword(AppPasswordCommand),
    /// Create a service account (KPR 0003, 9): software acting on its own, with project roles and secrets.
    AddService {
        tenant: Uuid,
        #[arg(long)]
        name: String,
    },
    /// The tenant's service accounts.
    ServiceAccounts {
        tenant: Uuid,
    },
    /// Secrets of a service account, for the client credentials grant.
    #[command(subcommand)]
    ServiceSecret(ServiceSecretCommand),
    /// How many bytes the account's emails may take; `none` for the tenant's default.
    MailQuota {
        account: Uuid,
        #[arg(value_parser = parse_quota)]
        bytes: Quota,
    },
    /// How many bytes the account's files may take; `none` for the tenant's default.
    FilesQuota {
        account: Uuid,
        #[arg(value_parser = parse_quota)]
        bytes: Quota,
    },
}

#[derive(Debug, Subcommand)]
enum ServiceSecretCommand {
    /// Add a secret, at most five at a time; it is printed this once.
    Add {
        account: Uuid,
        /// When it stops working (RFC 3339); without, it works until it is removed.
        #[arg(long)]
        expires: Option<jiff::Timestamp>,
    },
    List {
        account: Uuid,
    },
    Remove {
        account: Uuid,
        id: Uuid,
    },
}

#[derive(Debug, Subcommand)]
enum AppPasswordCommand {
    /// Make an app password named NAME; it is printed this once.
    Add {
        account: Uuid,
        name: String,
    },
    List {
        account: Uuid,
    },
    Remove {
        account: Uuid,
        id: Uuid,
    },
}

#[derive(Debug, Clone, Copy)]
struct Quota(Option<u64>);

/// Days, or `none`.
#[derive(Debug, Clone, Copy)]
struct Days(Option<u32>);

fn parse_days(value: &str) -> Result<Days, String> {
    if value.eq_ignore_ascii_case("none") {
        return Ok(Days(None));
    }
    value.parse().map(|days| Days(Some(days))).map_err(|_| "a number of days or `none`".to_owned())
}

fn parse_quota(value: &str) -> Result<Quota, String> {
    if value.eq_ignore_ascii_case("none") {
        return Ok(Quota(None));
    }
    value.parse().map(|bytes| Quota(Some(bytes))).map_err(|_| "a number of bytes or `none`".to_owned())
}

#[derive(Debug, Subcommand)]
enum InstanceCommand {
    /// Create an instance reached under DOMAIN.
    Add {
        #[arg(long)]
        name: String,
        #[arg(long)]
        domain: String,
    },
    List,
    Rename {
        instance: Uuid,
        name: String,
    },
    /// The tenant where people without an address of a tenant register (KPR 0003); `none`: nowhere. Without TENANT,
    /// shows it.
    RegistrationTenant {
        instance: Uuid,
        tenant: Option<String>,
    },
    /// Reach the instance under another domain as well.
    AddDomain {
        instance: Uuid,
        domain: String,
    },
    RemoveDomain {
        instance: Uuid,
        domain: String,
    },
    /// The domain links and the issuer use.
    SetPrimary {
        instance: Uuid,
        domain: String,
    },
    /// Send logins to a login UI of the instance's own (an HTTPS URL); without URL, back to kernoid's.
    SetLoginUi {
        instance: Uuid,
        url: Option<String>,
    },
    /// Bind passkeys to another RP ID (a domain of the instance or a parent of one); passkeys under the former stop
    /// working.
    SetPasskeyRpId {
        instance: Uuid,
        rp_id: String,
    },
    /// Define an instance role of the instance's own: instance permissions apply at the instance, tenant permissions
    /// in every tenant.
    DefineRole {
        instance: Uuid,
        role: String,
        #[arg(long = "permission", required = true)]
        permissions: Vec<String>,
    },
    DeleteRole {
        instance: Uuid,
        role: String,
    },
    /// Assign an instance role to an account or group of a tenant of INSTANCE – e.g. the first `instance_admin`.
    Grant {
        instance: Uuid,
        #[command(flatten)]
        principal: PrincipalArgs,
        /// instance_admin, instance_auditor or one of the instance's own.
        #[arg(long)]
        role: String,
    },
    /// Take an instance role back; the last `instance_admin` assignment stays.
    Revoke {
        instance: Uuid,
        #[command(flatten)]
        principal: PrincipalArgs,
        #[arg(long)]
        role: String,
    },
    /// List who holds which instance role.
    Roles {
        instance: Uuid,
    },
}

#[derive(Debug, Subcommand)]
enum TenantCommand {
    /// Create a tenant in INSTANCE.
    Add {
        instance: Uuid,
        #[arg(long)]
        name: String,
    },
    List {
        instance: Uuid,
    },
    Rename {
        tenant: Uuid,
        name: String,
    },
    Deactivate {
        tenant: Uuid,
    },
    Reactivate {
        tenant: Uuid,
    },
    /// The tenant's mail domains, whether they are verified, and the DNS record of each.
    Domains {
        tenant: Uuid,
    },
    /// Claim a mail domain; prints the DNS record that proves it.
    AddDomain {
        tenant: Uuid,
        domain: String,
    },
    /// Look up the DNS record and mark the domain verified.
    VerifyDomain {
        tenant: Uuid,
        domain: String,
        /// Mark it verified without asking DNS – for internal domains or domains checked otherwise.
        #[arg(long)]
        trust: bool,
    },
    RemoveDomain {
        tenant: Uuid,
        domain: String,
    },
    /// The mail quota of every account without its own, in bytes; `none` for no limit.
    MailQuota {
        tenant: Uuid,
        #[arg(value_parser = parse_quota)]
        bytes: Quota,
    },
    /// The files quota of every account without its own, in bytes; `none` for no limit.
    FilesQuota {
        tenant: Uuid,
        #[arg(value_parser = parse_quota)]
        bytes: Quota,
    },
    /// How the tenant's accounts log in: with usernames, with their verified contact address.
    LoginPolicy {
        tenant: Uuid,
        #[arg(long, action = clap::ArgAction::Set)]
        usernames: bool,
        #[arg(long, action = clap::ArgAction::Set)]
        email_login: bool,
        /// Whether accounts may set a new password through their confirmed contact address; off if not given.
        #[arg(long, action = clap::ArgAction::Set, default_value_t = false)]
        password_reset: bool,
    },
    /// Whether people may register with the tenant, and on which of its domains they may take an address.
    Registration {
        tenant: Uuid,
        #[arg(long, action = clap::ArgAction::Set)]
        allowed: bool,
        #[arg(long = "domain")]
        domains: Vec<String>,
    },
    /// Who gets a service (`mail`, `files`) when an account is created – `none`, `native` or `all` – and whether it
    /// waits for approval.
    ServicePolicy {
        tenant: Uuid,
        service: String,
        #[arg(long)]
        assign: String,
        #[arg(long)]
        approval: bool,
    },
    /// How many days emails stay in the accounts' Trash and Junk; `none` keeps them.
    MailRetention {
        tenant: Uuid,
        #[arg(long, value_parser = parse_days)]
        trash_days: Days,
        #[arg(long, value_parser = parse_days)]
        junk_days: Days,
    },
    /// How many days what is in the accounts' file trash stays; `none` keeps it.
    FilesRetention {
        tenant: Uuid,
        #[arg(long, value_parser = parse_days)]
        trash_days: Days,
    },
    /// The language of the emails kernoid writes to accounts that chose none: en, de; `none` for English.
    Language {
        tenant: Uuid,
        language: String,
    },
    /// What the tenant's accounts may encrypt end to end (KPR 0006, 8): each allowed, required or forbidden.
    E2ePolicy {
        tenant: Uuid,
        #[arg(long, default_value = "allowed")]
        mail: String,
        #[arg(long, default_value = "allowed")]
        vaults: String,
        #[arg(long, default_value = "allowed")]
        collections: String,
        /// Every account's secret key recoverable with the tenant's recovery key (set it first).
        #[arg(long, action = clap::ArgAction::Set, default_value_t = false)]
        recovery: bool,
    },
    /// Set the tenant's recovery key: an OpenPGP public key (armored or binary) on standard input; its secret key
    /// stays with the administrators.
    RecoveryKey {
        tenant: Uuid,
    },
    /// Switch a module on or off for the tenant.
    Module {
        tenant: Uuid,
        module: String,
        #[arg(long, action = clap::ArgAction::Set)]
        enabled: bool,
    },
    /// The installation's services the tenant gets; with SERVICE and --enabled, switch one on or off (KPR 0008, 4).
    Service {
        tenant: Uuid,
        /// `mail`, `calendars`, `files` or `relay`.
        service: Option<String>,
        #[arg(long, action = clap::ArgAction::Set, requires = "service")]
        enabled: Option<bool>,
    },
    /// Require (or stop requiring) a second factor for logins to applications by the tenant's accounts.
    RequireMfa {
        tenant: Uuid,
        #[arg(long, action = clap::ArgAction::Set)]
        required: bool,
    },
    /// Let accounts without a second factor log in without one for DAYS after the requirement (or the account)
    /// began.
    MfaGrace {
        tenant: Uuid,
        days: u32,
    },
    /// Assign a role to an account or group of the tenant – e.g. the first `tenant_admin`.
    Grant {
        tenant: Uuid,
        #[command(flatten)]
        principal: PrincipalArgs,
        /// tenant_admin, user_manager, application_manager or auditor.
        #[arg(long)]
        role: String,
    },
    /// Take a role back; the last `tenant_admin` assignment stays.
    Revoke {
        tenant: Uuid,
        #[command(flatten)]
        principal: PrincipalArgs,
        #[arg(long)]
        role: String,
    },
    /// List who holds which role.
    Roles {
        tenant: Uuid,
    },
    /// The DNS records the tenant's mail domains need (MX, SPF, DKIM, DMARC) and whether they are published.
    MailDns {
        tenant: Uuid,
    },
    /// Starts a change of a mail domain's DKIM key: a new key, signing once DNS shows its record.
    DkimRotate {
        tenant: Uuid,
        #[arg(long)]
        domain: String,
        /// `rsa` or `ed25519`.
        #[arg(long, default_value = "rsa")]
        algorithm: String,
    },
}

/// Who holds a role: exactly one of `--account` and `--group`.
#[derive(Debug, clap::Args)]
#[group(required = true, multiple = false)]
struct PrincipalArgs {
    #[arg(long)]
    account: Option<Uuid>,
    #[arg(long)]
    group: Option<Uuid>,
}

impl PrincipalArgs {
    fn principal(&self) -> Principal {
        match (self.account, self.group) {
            (Some(account), _) => Principal::Account(account),
            (None, Some(group)) => Principal::Group(group),
            (None, None) => unreachable!("clap requires one"),
        }
    }
}

#[derive(Debug, Subcommand)]
enum KeysCommand {
    /// Count the tenant keys by the main key that wraps them.
    Status,
    /// Add a tenant's next key; new content is encrypted with it, older content stays readable.
    Rotate {
        /// The tenant's id.
        tenant: uuid::Uuid,
    },
    /// Wrap every tenant key with the current main key (after changing it); runs as the owner (database.migrate_url).
    Rewrap,
}

#[tokio::main]
async fn main() -> error::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Openapi => {
            println!("{}", kernoid_server::openapi().to_pretty_json()?);
            return Ok(());
        }
        Command::GraphqlSchema => {
            print!("{}", kernoid_server::graphql_schema());
            return Ok(());
        }
        _ => {}
    }
    let config = Config::load(cli.config.as_deref()).context("loading the configuration")?;
    let traces = init_logging(&config)?;
    let result = match cli.command {
        Command::Serve => serve(config).await,
        Command::Migrate => {
            let separated = kernoid_store::migrate(&config.database).await.context("migrating the database")?;
            if !separated {
                tracing::warn!("database.url and database.migrate_url use the same role: kernoid can change events");
            }
            tracing::info!("database schema is up to date");
            migrate_data(&config).await
        }
        Command::CheckConfig => {
            println!("{config:#?}");
            Ok(())
        }
        Command::Keys(command) => keys(&config, command).await,
        Command::Instance(command) => instance(&config, command).await,
        Command::Tenant(command) => tenant(&config, command).await,
        Command::Account(command) => account(&config, command).await,
        Command::App(command) => app(&config, command).await,
        Command::SigningKey(command) => signing_key(&config, command).await,
        Command::SamlKey(command) => saml_key(&config, command).await,
        Command::Credentials(command) => credentials::run(&config, command).await,
        Command::Project(command) => project(&config, command).await,
        Command::Acme(AcmeCommand::Status) => acme_status(&config).await,
        Command::Mail(command) => mail(&config, command).await,
        Command::Collections(command) => collections(&config, command).await,
        Command::Files(command) => files(&config, command).await,
        Command::Relay(command) => relay(&config, command).await,
        Command::Jobs(command) => jobs_command(&config, command).await,
        Command::Openapi | Command::GraphqlSchema => unreachable!("handled before the configuration"),
    };
    if let Some(traces) = traces {
        traces.shutdown();
    }
    result
}

/// The modules compiled into kernoid; each is off unless `[modules.<name>] enabled = true`.
const MODULES: &[&dyn Module] = &[&kernoid_modules::clamav::ClamAvModule, &kernoid_modules::jitsi::JitsiModule];

async fn serve(config: Config) -> error::Result<()> {
    let modules = Registry::new(MODULES, &config.modules).context("modules")?;
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        roles = ?config.roles,
        services = ?config.services,
        modules = ?modules.names().collect::<Vec<_>>(),
        "starting"
    );
    let main_keys = main_keys(&config)?;
    let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    // Checked at the start, so that a wrong ACME configuration stops the process instead of failing later.
    let orderer = match &config.http.acme {
        Some(acme) => Some(kernoid_server::acme::Orderer::new(db.clone(), main_keys.clone(), acme.clone())?),
        None => None,
    };
    let keys = Arc::new(TenantKeys::with_main_keys(db.clone(), main_keys.clone()));
    let mut blobs = BlobStore::open(&config.blob, keys.clone(), db.clone()).context("setting up object storage")?;
    // Content of tenants that switched the module on is scanned as it is stored, mail before it is accepted.
    if let Some(table) = modules.config(kernoid_modules::clamav::NAME) {
        blobs = blobs.with_scanner(kernoid_modules::clamav::ClamAvModule::scanner(table).map_err(error::Error::msg)?);
    }
    let events =
        EventStore::new(db.clone()).with_erasure(kernoid_platform::privacy::erasure(db.clone(), main_keys.clone()));
    let oidc = Oidc::new(events.clone(), main_keys.clone(), config.http.public_scheme.as_str())
        .public_port(config.http.public_port)
        .allow_private_networks(config.outbound.allow_private_networks);
    // Tenants switch on for themselves what the installation switched on.
    let known: Vec<&'static str> = modules.names().collect();
    let mut state = AppState::new(
        db.clone(),
        blobs.clone(),
        Identity::with_secrets(events.clone(), main_keys.clone()),
        oidc.clone(),
    )
    .with_modules(&known)
    .with_services(config.services);
    // The relay of the foundation (KPR 0010, 4).
    if config.services.relay {
        state = state.with_relay(relay_of(&config, db.clone(), blobs.clone(), Identity::new(events.clone()))?);
    }
    match DnsResolver::from_system() {
        Ok(dns) => state = state.with_dns(dns),
        Err(error) => tracing::warn!(%error, "no DNS resolver; tenants cannot verify domains themselves"),
    }
    if let Some(checker) = mail_dns_checker(&config).await? {
        state = state.with_mail_dns(checker);
    }
    // Changes of mail stores, from PostgreSQL – for JMAP's push and IMAP's IDLE.
    let mail_events = kernoid_mail::MailEvents::default();
    let queue_days = config.smtp.as_ref().map_or(5, |smtp| smtp.queue_days);
    let services = config.services;
    if services.jmap() {
        let mut jmap = kernoid_jmap::Jmap::new(
            mail_store(db.clone(), blobs.clone(), &config),
            config.mail.max_message_size.max(config.files.max_file_size),
            jiff::SignedDuration::from_hours(24 * i64::from(queue_days)),
        )
        .with_identity(Identity::new(events.clone()))
        .with_key_directory(std::sync::Arc::new(kernoid_server::wkd::Lookup::new()));
        if services.mail {
            // Push subscriptions (KPR 0007, 3): made and verified here, woken by the worker.
            jmap = jmap.with_pusher(
                std::sync::Arc::new(kernoid_server::web_push::WebPush::new(
                    db.clone(),
                    main_keys.clone(),
                    config.outbound.allow_private_networks,
                )),
                config.outbound.allow_private_networks,
            );
        }
        if services.calendars {
            jmap = jmap.with_groupware(kernoid_groupware::Groupware::new(
                mail_store(db.clone(), blobs.clone(), &config),
                keys.clone(),
            ));
        }
        if services.files {
            jmap = jmap.with_files(file_store(db.clone(), blobs.clone(), &config));
        }
        state = state.with_jmap(jmap, mail_events.clone());
    }
    // Calendars and contacts (KPR 0004) over CalDAV and CardDAV.
    if services.calendars {
        state = state.with_dav(kernoid_dav::Dav::new(kernoid_groupware::Groupware::new(
            mail_store(db.clone(), blobs.clone(), &config),
            keys.clone(),
        )));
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
    // Notifications (KPR 0019): the inbox, push through JMAP's subscriptions, mail through the queue or the relay.
    let notify = if services.notifications {
        let notify = notify_of(&config, db.clone(), blobs.clone(), keys.clone(), main_keys.clone(), &state).await?;
        state = state.with_notify(notify.clone());
        // The apps' inbox over JMAP (KPR 0019, 5).
        if let Some(jmap) = state.jmap.take() {
            state.jmap = Some(jmap.with_notify(notify.clone()));
        }
        Some(notify)
    } else {
        None
    };
    let sessions: Arc<dyn kernoid_modules::Sessions> = Arc::new(kernoid_server::ModuleSessions::new(state.clone()));
    let context = |config| ModuleContext {
        db: db.clone(),
        events: events.clone(),
        blobs: blobs.clone(),
        sessions: Some(sessions.clone()),
        config,
    };

    // One shutdown for every task: on SIGINT/SIGTERM, or as soon as one task fails.
    let shutdown = CancellationToken::new();
    tokio::spawn({
        let shutdown = shutdown.clone();
        async move {
            shutdown_signal().await;
            shutdown.cancel();
        }
    });
    let mut tasks = tokio::task::JoinSet::new();
    let receives_mail = config.has_role(Role::Smtp) && config.smtp.is_some();
    let serves_clients = config.has_role(Role::Imap) && config.imap.is_some();
    let serves_directory = config.has_role(Role::Ldap) && config.ldap.is_some();
    // Certificates from ACME serve HTTPS and STARTTLS alike.
    let certificates = match &config.http.acme {
        Some(_) if config.has_role(Role::Api) || receives_mail || serves_clients || serves_directory => {
            let fallback = match &config.http.tls {
                Some(tls) => Some(Arc::new(kernoid_server::acme::static_certificate(&tls.certificate, &tls.key)?)),
                None => None,
            };
            let certificates =
                Arc::new(kernoid_server::acme::Certificates::new(db.clone(), main_keys.clone(), fallback));
            certificates.refresh().await.context("loading certificates")?;
            tasks.spawn({
                let certificates = certificates.clone();
                let stop = shutdown.clone().cancelled_owned();
                async move {
                    certificates.keep_fresh(stop).await;
                    Ok(())
                }
            });
            Some(certificates)
        }
        _ => None,
    };
    // JMAP's push stream and IMAP's IDLE hear of changes through one connection per process.
    // Certificates of the mail protocols from files (`mail.tls`, e.g. Caddy's), read again when they change.
    let mail_certificates = match &config.mail.tls {
        Some(tls) if receives_mail || serves_clients || serves_directory => {
            let files = Arc::new(
                kernoid_server::certificate_files::FileCertificates::load(&tls.certificate, &tls.key)
                    .context("reading mail.tls")?,
            );
            tasks.spawn({
                let (files, stop) = (files.clone(), shutdown.clone().cancelled_owned());
                async move {
                    files.keep_fresh(stop).await;
                    Ok(())
                }
            });
            Some(files)
        }
        _ => None,
    };
    if (config.has_role(Role::Api) && services.jmap()) || serves_clients {
        tasks.spawn({
            let (events, db, stop) = (mail_events.clone(), db.clone(), shutdown.clone());
            async move {
                events.listen(db, stop).await;
                Ok(())
            }
        });
    }
    if config.has_role(Role::Api) {
        let router = kernoid_server::router(state, modules.routes(context), &config.http);
        let stop = shutdown.clone().cancelled_owned();
        let http = config.http.clone();
        if let Some(acme) = &config.http.acme {
            // The CA's HTTP-01 requests, and HTTP to HTTPS for everyone else.
            let challenges = kernoid_server::acme::http_router(db.clone(), Identity::new(events.clone()));
            let plain = Http { listen: acme.http_listen, tls: None, acme: None, ..Http::default() };
            let stop = shutdown.clone().cancelled_owned();
            tasks.spawn(async move { kernoid_server::serve(&plain, challenges, stop).await.context("acme http") });
        }
        let certificates = certificates.clone();
        tasks.spawn(async move {
            kernoid_server::serve_with(&http, router, stop, certificates).await.context("http server")
        });
    }
    if config.has_role(Role::Smtp) {
        match &config.smtp {
            Some(smtp) => {
                let tls = kernoid_server::mail_tls(&config.http, certificates.clone(), mail_certificates.clone())
                    .context("TLS for SMTP")?;
                if tls.is_none() {
                    tracing::warn!("no certificates (http.tls or http.acme): SMTP without STARTTLS");
                }
                let dns = kernoid_smtp::Dns::from_system().map_err(|error| format_err!("DNS for SMTP: {error}"))?;
                let server = kernoid_smtp::Server::new(
                    kernoid_smtp::Settings::from_config(smtp, &config.mail),
                    mail_store(db.clone(), blobs.clone(), &config),
                    dns,
                    tls.clone(),
                )
                .with_groupware(kernoid_groupware::Groupware::new(
                    mail_store(db.clone(), blobs.clone(), &config),
                    keys.clone(),
                ));
                let listener = tokio::net::TcpListener::bind(smtp.listen)
                    .await
                    .with_context(|| format!("listening for SMTP on {}", smtp.listen))?;
                tracing::info!(address = %smtp.listen, hostname = %smtp.hostname, "smtp listening");
                let max_connections = smtp.max_connections;
                let stop = shutdown.clone();
                tasks.spawn(async move {
                    server.serve(listener, max_connections, stop).await;
                    Ok(())
                });
                // Submission: only over TLS, so only with certificates (KPR 0002, 10.1).
                if let Some(tls) = &tls {
                    for (listen, implicit_tls) in [(smtp.submission_listen, false), (smtp.submissions_listen, true)] {
                        let dns =
                            kernoid_smtp::Dns::from_system().map_err(|error| format_err!("DNS for SMTP: {error}"))?;
                        let submission = kernoid_smtp::Submission {
                            identity: Identity::with_secrets(events.clone(), main_keys.clone()),
                            implicit_tls,
                            queue_lifetime: jiff::SignedDuration::from_hours(24 * i64::from(smtp.queue_days)),
                        };
                        let server = kernoid_smtp::Server::submission(
                            kernoid_smtp::Settings::from_config(smtp, &config.mail),
                            mail_store(db.clone(), blobs.clone(), &config),
                            dns,
                            tls.clone(),
                            submission,
                        )
                        .with_groupware(kernoid_groupware::Groupware::new(
                            mail_store(db.clone(), blobs.clone(), &config),
                            keys.clone(),
                        ));
                        let listener = tokio::net::TcpListener::bind(listen)
                            .await
                            .with_context(|| format!("listening for submission on {listen}"))?;
                        tracing::info!(address = %listen, implicit_tls, "submission listening");
                        let stop = shutdown.clone();
                        tasks.spawn(async move {
                            server.serve(listener, max_connections, stop).await;
                            Ok(())
                        });
                    }
                }
            }
            None => tracing::info!("no [smtp] in the configuration: not receiving mail"),
        }
    }
    if config.has_role(Role::Imap) {
        match &config.imap {
            Some(imap) => match kernoid_server::mail_tls(&config.http, certificates.clone(), mail_certificates.clone())
                .context("TLS for IMAP")?
            {
                Some(tls) => {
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
                            mail_store(db.clone(), blobs.clone(), &config),
                            Identity::with_secrets(events.clone(), main_keys.clone()),
                            mail_events.clone(),
                            tls.clone(),
                            implicit_tls,
                        );
                        let listener = tokio::net::TcpListener::bind(listen)
                            .await
                            .with_context(|| format!("listening for {protocol:?} on {listen}"))?;
                        tracing::info!(address = %listen, ?protocol, implicit_tls, "mail clients listening");
                        let (max_connections, stop) = (imap.max_connections, shutdown.clone());
                        tasks.spawn(async move {
                            server.serve(protocol, listener, max_connections, stop).await;
                            Ok(())
                        });
                    }
                }
                None => tracing::warn!("no certificates (http.tls or http.acme): no IMAP, since logging in needs TLS"),
            },
            None => tracing::info!("no [imap] in the configuration: not serving mail clients"),
        }
    }
    if config.has_role(Role::Ldap) {
        match &config.ldap {
            Some(ldap) => match kernoid_server::mail_tls(&config.http, certificates.clone(), mail_certificates.clone())
                .context("TLS for LDAP")?
            {
                Some(tls) => {
                    for (listen, implicit_tls) in [(ldap.listen, false), (ldap.tls_listen, true)] {
                        let server = kernoid_passport::ldap::Server::new(
                            kernoid_passport::ldap::Settings::from_config(ldap),
                            Identity::with_secrets(events.clone(), main_keys.clone()),
                            tls.clone(),
                            implicit_tls,
                        );
                        let listener = tokio::net::TcpListener::bind(listen)
                            .await
                            .with_context(|| format!("listening for LDAP on {listen}"))?;
                        tracing::info!(address = %listen, implicit_tls, "directory listening");
                        let (max_connections, stop) = (ldap.max_connections, shutdown.clone());
                        tasks.spawn(async move {
                            server.serve(listener, max_connections, stop).await;
                            Ok(())
                        });
                    }
                }
                None => tracing::warn!("no certificates (http.tls or http.acme): no LDAP, since binding needs TLS"),
            },
            None => tracing::info!("no [ldap] in the configuration: not serving the directory"),
        }
    }
    if let Some(listen) = config.http.metrics_listen {
        let handle = kernoid_server::metrics::install().context("metrics")?;
        let metrics = Http { listen, ..Http::default() };
        let stop = shutdown.clone().cancelled_owned();
        tasks.spawn(async move {
            kernoid_server::serve(&metrics, kernoid_server::metrics::router(handle), stop).await.context("metrics")
        });
    }
    if config.has_role(Role::Worker) {
        // kernoid's background work as jobs of the queue (KPR 0018, 3.4): schedules and their handlers.
        let identity_work = jobs::IdentityWork {
            identity: Identity::new(events.clone()),
            oidc: oidc.clone(),
            db: db.clone(),
            config: config.oidc.clone(),
            orderer,
        };
        let mut schedules = identity_work.schedules();
        let mut handlers = identity_work.handlers();
        // Privacy requests (KPR 0020): their due steps, through every holder.
        let privacy = privacy_of(db.clone(), main_keys.clone(), blobs.clone());
        schedules.push(jobs::every(PRIVACY_REQUESTS, "*/5 * * * *"));
        handlers = handlers.on(PRIVACY_REQUESTS, move |_: JobContext, _| {
            let privacy = privacy.clone();
            async move { privacy_requests(&privacy).await }
        });
        match &config.smtp {
            Some(smtp) => {
                let lookups =
                    Arc::new(kernoid_smtp::Dns::from_system().map_err(|error| format_err!("DNS for DKIM: {error}"))?);
                let (dkim_db, dkim_keys_main) = (db.clone(), main_keys.clone());
                schedules.push(jobs::every(DKIM_KEYS, "*/5 * * * *"));
                handlers = handlers.on(DKIM_KEYS, move |_: JobContext, _| {
                    let (db, main_keys, lookups) = (dkim_db.clone(), dkim_keys_main.clone(), lookups.clone());
                    async move { dkim_keys(&db, &main_keys, &lookups).await }
                });
                let dns = kernoid_smtp::Dns::from_system().map_err(|error| format_err!("DNS for sending: {error}"))?;
                let outbound = kernoid_smtp::outbound::Outbound::new(
                    kernoid_smtp::outbound::OutboundSettings::from_config(smtp, &config.outbound),
                    mail_store(db.clone(), blobs.clone(), &config),
                    dns,
                    Some(main_keys.clone()),
                );
                let stop = shutdown.clone();
                tasks.spawn(async move {
                    outbound.run(stop).await;
                    Ok(())
                });
            }
            None => tracing::info!("no [smtp] in the configuration: not sending mail"),
        }
        if services.files && blobs.scanner().is_some() {
            let files = file_store(db.clone(), blobs.clone(), &config);
            schedules.push(jobs::every(STORED_FILE_SCANS, "*/5 * * * *"));
            handlers = handlers.on(STORED_FILE_SCANS, move |job: JobContext, _| {
                let files = files.clone();
                async move { stored_file_scans(&job, &files).await }
            });
        }
        if services.mail && services.jmap() {
            // Web Push: the worker listens to changes of mail itself – it may run without the role api.
            let push_events = kernoid_mail::MailEvents::default();
            let pusher = kernoid_server::web_push::WebPush::new(
                db.clone(),
                main_keys.clone(),
                config.outbound.allow_private_networks,
            );
            let mail = mail_store(db.clone(), blobs.clone(), &config);
            tasks.spawn({
                let (events, db, stop) = (push_events.clone(), db.clone(), shutdown.clone());
                async move {
                    events.listen(db, stop).await;
                    Ok(())
                }
            });
            let stop = shutdown.clone();
            tasks.spawn(async move {
                pusher.run(push_events, mail, stop).await;
                Ok(())
            });
        }
        if let Some(notify) = &notify {
            let (notify, stop) = (notify.clone(), shutdown.clone());
            tasks.spawn(async move {
                kernoid_server::notify::run(notify, stop).await;
                Ok(())
            });
        }
        if services.mail {
            tasks.spawn(held_submissions(mail_store(db.clone(), blobs.clone(), &config), shutdown.clone()));
        }
        // Notices of what came in through links: notifications (KPR 0019), or – without them – mail.
        if services.files && (services.mail || notify.is_some()) {
            let identity = Identity::new(events.clone());
            let mail = services.mail.then(|| mail_store(db.clone(), blobs.clone(), &config));
            let notify = notify.clone();
            let hostname = config.smtp.as_ref().map(|smtp| smtp.hostname.clone());
            schedules.push(jobs::every(LINK_NOTICES, "* * * * *"));
            handlers = handlers.on(LINK_NOTICES, move |_: JobContext, _| {
                let (identity, mail, notify, hostname) =
                    (identity.clone(), mail.clone(), notify.clone(), hostname.clone());
                async move { link_notices(&identity, mail.as_ref(), notify.as_ref(), hostname.as_deref()).await }
            });
        }
        let relay = if config.services.relay {
            Some(relay_of(&config, db.clone(), blobs.clone(), Identity::new(events.clone()))?)
        } else {
            None
        };
        {
            let mail = mail_store(db.clone(), blobs.clone(), &config);
            let files = file_store(db.clone(), blobs.clone(), &config);
            let (blobs, days) = (blobs.clone(), config.mail.changes_kept_days);
            schedules.push(jobs::every(MAIL_HOUSEKEEPING, "*/10 * * * *"));
            handlers = handlers.on(MAIL_HOUSEKEEPING, move |job: JobContext, _| {
                let (mail, files, relay, blobs) = (mail.clone(), files.clone(), relay.clone(), blobs.clone());
                async move { mail_housekeeping(&job, &mail, &files, relay.as_ref(), &blobs, days).await }
            });
        }
        let queue = kernoid_platform::jobs::Queue::new(db.clone());
        jobs::put_schedules(&queue, schedules).await.context("the schedules of kernoid's work")?;
        let worker = kernoid_platform::jobs::worker::Worker::new(
            queue,
            handlers,
            kernoid_platform::jobs::worker::WorkerOptions::default(),
        );
        tasks.spawn(done(worker.run(shutdown.clone())));
        for (module, job) in modules.jobs(context) {
            let stop = shutdown.child_token();
            tasks.spawn(async move { job(stop).await.map_err(|error| format_err!("module {module}: {error}")) });
        }
    }
    let mut failure = None;
    while let Some(result) = tasks.join_next().await {
        let result = result.context("task panicked").and_then(|result| result);
        if let Err(error) = result {
            tracing::error!(error = format!("{error:#}"), "stopping");
            shutdown.cancel();
            failure.get_or_insert(error);
        }
    }
    db.close().await;
    tracing::info!("stopped");
    failure.map_or(Ok(()), Err)
}

/// The kinds – and names of the schedules – of the worker's work beside identity's (`kernoid_server::jobs`).
const DKIM_KEYS: &str = "kernoid.smtp.dkim_keys";
const STORED_FILE_SCANS: &str = "kernoid.files.scan_stored";
const PRIVACY_REQUESTS: &str = "kernoid.privacy.requests";
const LINK_NOTICES: &str = "kernoid.files.link_notices";
const MAIL_HOUSEKEEPING: &str = "kernoid.mail.housekeeping";

/// A job that does not fail, among those that can.
async fn done(job: impl std::future::Future<Output = ()>) -> error::Result<()> {
    job.await;
    Ok(())
}

fn main_keys(config: &Config) -> error::Result<MainKeys> {
    let current = Key::from_hex(config.encryption.main_key.expose()).context("encryption.main_key")?;
    let previous = config
        .encryption
        .previous_main_keys
        .iter()
        .enumerate()
        .map(|(i, key)| Key::from_hex(key.expose()).with_context(|| format!("encryption.previous_main_keys[{i}]")));
    Ok(MainKeys::new(current, previous.collect::<error::Result<_>>()?))
}

async fn keys(config: &Config, command: KeysCommand) -> error::Result<()> {
    let main_keys = main_keys(config)?;
    match command {
        KeysCommand::Status => {
            let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
            let status = kernoid_store::wrap_status(&db, &main_keys).await?;
            println!("tenant keys wrapped with the current main key: {}", status.current);
            println!("                      with a previous main key: {}", status.previous);
            println!("                          with an unknown key: {}", status.unknown);
        }
        KeysCommand::Rotate { tenant } => {
            let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
            let number = TenantKeys::with_main_keys(db, main_keys).rotate(tenant).await?;
            println!("tenant {tenant}: key {number} is current");
        }
        KeysCommand::Rewrap => {
            let owner = kernoid_store::connect_owner(&config.database).await.context("connecting as the owner")?;
            let count = kernoid_store::rewrap(&owner, &main_keys).await?;
            println!("rewrapped {count} tenant keys with the current main key");
            let oidc = Oidc::new(EventStore::new(owner), main_keys, config.http.public_scheme.as_str())
                .public_port(config.http.public_port);
            println!("sealed {} signing keys again with the current main key", oidc.rewrap_signing_keys().await?);
        }
    }
    Ok(())
}

async fn dkim_keys(db: &kernoid_store::PgPool, main_keys: &MainKeys, dns: &kernoid_smtp::Dns) -> Outcome {
    let mut errors = Vec::new();
    // Several workers may make a key for the same domain at once; the first one stays (ON CONFLICT).
    match kernoid_smtp::dkim::ensure_keys(db, main_keys).await {
        Ok(0) => {}
        Ok(made) => tracing::info!(made, "DKIM keys"),
        Err(error) => errors.push(format!("making DKIM keys: {error}")),
    }
    match kernoid_smtp::dkim::activate_published(db, dns).await {
        Ok(0) => {}
        Ok(activated) => tracing::info!(activated, "DKIM keys signing now"),
        Err(error) => errors.push(format!("activating DKIM keys: {error}")),
    }
    if errors.is_empty() { Outcome::Done } else { Outcome::error(errors.join("; ")) }
}

/// Rows handled per round trip; a round repeats while there is more.
const HOUSEKEEPING_BATCH: i64 = 1000;

fn mail_store(db: kernoid_store::PgPool, blobs: BlobStore, config: &Config) -> kernoid_mail::Mail {
    let queue_days = config.smtp.as_ref().map_or(5, |smtp| smtp.queue_days);
    let limits = kernoid_mail::Limits {
        max_message_size: config.mail.max_message_size,
        queue_lifetime: jiff::SignedDuration::from_hours(24 * i64::from(queue_days)),
    };
    kernoid_mail::Mail::new(db, blobs, limits)
}

fn file_store(db: kernoid_store::PgPool, blobs: BlobStore, config: &Config) -> kernoid_files::Files {
    let limits =
        kernoid_files::Limits { max_file_size: config.files.max_file_size, versions_kept: config.files.versions_kept };
    kernoid_files::Files::new(db, blobs, limits)
}

/// Sends what was held to be taken back (RFC 8621, 7; `kernoid_mail::Mail::release_held`) once its time has come –
/// checked every two seconds, so an email goes out at most that late. With several workers, each takes what the others
/// have not.
async fn held_submissions(mail: kernoid_mail::Mail, shutdown: CancellationToken) -> error::Result<()> {
    loop {
        match mail.release_held(50).await {
            Ok(0) => {}
            Ok(sent) => tracing::info!(sent, "held emails sent"),
            Err(error) => tracing::warn!(%error, "sending held emails failed; trying again shortly"),
        }
        tokio::select! {
            () = shutdown.cancelled() => return Ok(()),
            () = tokio::time::sleep(std::time::Duration::from_secs(2)) => {}
        }
    }
}

/// Tells the makers of links what came in through them (`kernoid_server::file_links`), a run of its schedule every
/// minute.
async fn link_notices(
    identity: &Identity,
    mail: Option<&kernoid_mail::Mail>,
    notify: Option<&kernoid_platform::notify::Notify>,
    hostname: Option<&str>,
) -> Outcome {
    let quiet = kernoid_server::file_links::NOTICE_AFTER_QUIET;
    let sent = match (notify, mail) {
        (Some(notify), _) => kernoid_server::file_links::notice_arrivals(identity, notify, quiet).await,
        (None, Some(mail)) => kernoid_server::file_links::notify_arrivals(identity, mail, hostname, quiet).await,
        (None, None) => return Outcome::Done,
    };
    match sent {
        Ok(sent) => {
            if sent > 0 {
                tracing::info!(sent, "notices of files added through links");
            }
            Outcome::Done
        }
        Err(error) => Outcome::error(format!("notices of files added through links: {error}")),
    }
}

/// Notifications (KPR 0019) of this process: kernoid's own kinds declared, mail through the queue of the mail store
/// (with the service `mail`) or the operator's relay, push through JMAP's push subscriptions.
async fn notify_of(
    config: &Config,
    db: kernoid_store::PgPool,
    blobs: BlobStore,
    keys: Arc<TenantKeys>,
    main_keys: MainKeys,
    state: &AppState,
) -> error::Result<kernoid_platform::notify::Notify> {
    let recipients = kernoid_server::notify::AccountRecipients::new(
        db.clone(),
        config.http.public_scheme.as_str(),
        config.http.public_port,
    );
    let sealer = kernoid_server::notify::TenantSealer::new(keys, main_keys.clone());
    let mut notify =
        kernoid_platform::notify::Notify::new(db.clone(), Arc::new(recipients), Arc::new(sealer)).with_mail_events();
    let mut mailer = kernoid_server::notify::KernoidMailer::default();
    if config.services.mail {
        mailer = mailer.with_queue(mail_store(db.clone(), blobs, config));
    } else if let Some(relay) = &state.notification_relay {
        mailer = mailer.with_relay(relay.clone());
    }
    if let (Some(from), true) = (&config.mail.notification_from, mailer.sends()) {
        notify = notify.with_mail(Arc::new(mailer), from.clone());
    }
    if config.services.jmap() {
        notify = notify.with_push(Arc::new(kernoid_server::web_push::WebPush::new(
            db,
            main_keys,
            config.outbound.allow_private_networks,
        )));
    }
    notify
        .declare(kernoid_platform::notify::KERNOID, "kernoid", &kernoid_server::notify::kernoid_kinds(), true)
        .await
        .context("declaring kernoid's kinds of notifications")?;
    Ok(notify)
}

/// What `kernoid migrate` does after the schema (KPR 0020, 2.3 and 4.4): account events written before their members
/// were erasable are sealed, and subjects erased since the database's backup was taken are erased again.
async fn migrate_data(config: &Config) -> error::Result<()> {
    let main = main_keys(config)?;
    let owner = kernoid_store::connect_owner(&config.database).await.context("connecting as the owner")?;
    let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    let erasure = kernoid_platform::privacy::erasure(db.clone(), main.clone());
    let rewritten =
        kernoid_accounts::erasable::migrate(&owner, erasure.as_ref()).await.context("sealing account events")?;
    if rewritten.rewritten > 0 {
        tracing::info!(read = rewritten.read, sealed = rewritten.rewritten, "account events sealed");
    }
    let keys = Arc::new(TenantKeys::with_main_keys(db.clone(), main.clone()));
    let blobs = BlobStore::open(&config.blob, keys, db.clone()).context("setting up object storage")?;
    let privacy = privacy_of(db, main, blobs);
    let again = privacy.apply_erased_list(jiff::Timestamp::now()).await.context("the list of erased subjects")?;
    if again > 0 {
        tracing::warn!(subjects = again, "subjects erased after the backup was taken were erased again");
    }
    Ok(())
}

/// The installation's privacy (KPR 0020) with identity as its holder.
fn privacy_of(db: kernoid_store::PgPool, main: MainKeys, blobs: BlobStore) -> kernoid_platform::privacy::Privacy {
    let identity = Identity::with_secrets(EventStore::new(db.clone()), main.clone());
    kernoid_platform::privacy::Privacy::new(identity.events().clone(), main)
        .with_blobs(blobs)
        .with_holder(Arc::new(kernoid_accounts::erasable::AccountHolder::new(identity)))
}

/// Carries the privacy requests that are due one step further (KPR 0020, 4.1): a run of its schedule every five
/// minutes.
async fn privacy_requests(privacy: &kernoid_platform::privacy::Privacy) -> Outcome {
    match privacy.run_due(jiff::Timestamp::now()).await {
        Ok(progress) => {
            if progress.moved + progress.failed > 0 {
                tracing::info!(?progress, "privacy requests");
            }
            Outcome::Done
        }
        Err(error) => Outcome::error(format!("privacy requests: {error}")),
    }
}

/// Scans stored files of tenants with the scanning module (`kernoid_files::scan`), a run of its schedule every five
/// minutes: rounds while there is work, for four minutes at most; several workers share the contents.
async fn stored_file_scans(job: &JobContext, files: &kernoid_files::Files) -> Outcome {
    const BATCH: i64 = 20;
    let until = std::time::Instant::now() + std::time::Duration::from_secs(240);
    loop {
        match files.scan_stored(BATCH).await {
            Ok(round) => {
                if round.infected > 0 || round.unscanned > 0 {
                    tracing::info!(?round, "scanned stored files");
                }
                // Nothing more, or the scanner not answering: the next run.
                let more = round.claimed as i64 == BATCH && round.unscanned == 0;
                if !more || job.is_cancelled() || std::time::Instant::now() > until {
                    return Outcome::Done;
                }
            }
            Err(error) => return Outcome::error(format!("scanning stored files: {error}")),
        }
    }
}

/// Mail housekeeping, one run of its schedule (`kernoid.mail.housekeeping`): objects due for removal, the journals,
/// retention, encryption of stored mail, the search indexes, file trashes and the spaces of destroyed vaults. The
/// advisory lock stays besides the schedule's key: a worker of an earlier version may run its loop during an upgrade.
async fn mail_housekeeping(
    job: &JobContext,
    mail: &kernoid_mail::Mail,
    files: &kernoid_files::Files,
    relay: Option<&kernoid_relay::Relay>,
    blobs: &BlobStore,
    changes_kept_days: u32,
) -> Outcome {
    let lock = match kernoid_store::lock::Lock::try_take(mail.pool(), "mail housekeeping").await {
        Ok(Some(lock)) => lock,
        Ok(None) => return Outcome::Done,
        Err(error) => return Outcome::error(format!("the mail housekeeping lock: {error}")),
    };
    let mut errors: Vec<String> = Vec::new();
    let mut collected = 0;
    loop {
        match kernoid_store::garbage::collect(mail.pool(), blobs, HOUSEKEEPING_BATCH).await {
            Ok(done) => {
                collected += done;
                if (done as i64) < HOUSEKEEPING_BATCH || job.is_cancelled() {
                    break;
                }
            }
            Err(error) => {
                errors.push(format!("removing objects failed: {error}"));
                break;
            }
        }
    }
    let before = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(24 * i64::from(changes_kept_days));
    let mut pruned = 0;
    loop {
        match mail.prune_changes(before, HOUSEKEEPING_BATCH).await {
            Ok(done) => {
                pruned += done;
                if (done as i64) < HOUSEKEEPING_BATCH || job.is_cancelled() {
                    break;
                }
            }
            Err(error) => {
                errors.push(format!("pruning the mail journal failed: {error}"));
                break;
            }
        }
    }
    // The journal of calendars and contacts (KPR 0004, 2) ages out with the mail journal.
    loop {
        match kernoid_groupware::prune_changes(mail.pool(), before, HOUSEKEEPING_BATCH).await {
            Ok(done) => {
                pruned += done;
                if (done as i64) < HOUSEKEEPING_BATCH || job.is_cancelled() {
                    break;
                }
            }
            Err(error) => {
                errors.push(format!("pruning the calendar and contacts journal failed: {error}"));
                break;
            }
        }
    }
    // The journal of files (KPR 0005, 7) as well.
    loop {
        match kernoid_files::prune_changes(mail.pool(), before, HOUSEKEEPING_BATCH).await {
            Ok(done) => {
                pruned += done;
                if (done as i64) < HOUSEKEEPING_BATCH || job.is_cancelled() {
                    break;
                }
            }
            Err(error) => {
                errors.push(format!("pruning the files journal failed: {error}"));
                break;
            }
        }
    }
    // Notifications of scheduling go after 30 days (KPR 0004, 6).
    if let Err(error) = kernoid_groupware::prune_notifications(mail.pool(), HOUSEKEEPING_BATCH).await {
        errors.push(format!("removing old calendar notifications failed: {error}"));
    }
    if let Err(error) = mail.prune_uploads().await {
        errors.push(format!("removing expired uploads failed: {error}"));
    }
    // Retention (KPR 0002, 13.2): Trash and Junk emptied after the tenants' days.
    let mut expired = 0;
    loop {
        match mail.apply_retention(HOUSEKEEPING_BATCH).await {
            Ok(done) => {
                expired += done;
                if (done as i64) < HOUSEKEEPING_BATCH || job.is_cancelled() {
                    break;
                }
            }
            Err(error) => {
                errors.push(format!("applying mail retention failed: {error}"));
                break;
            }
        }
    }
    // Mail stored before its account switched encryption on (KPR 0006, 5.2), a few minutes per round.
    let encrypting_until = std::time::Instant::now() + std::time::Duration::from_secs(300);
    let mut encrypted = 0;
    loop {
        match mail.encrypt_stored(HOUSEKEEPING_BATCH).await {
            Ok(done) => {
                encrypted += done;
                let more = done as i64 == HOUSEKEEPING_BATCH;
                if !more || job.is_cancelled() || std::time::Instant::now() > encrypting_until {
                    break;
                }
            }
            Err(error) => {
                errors.push(format!("encrypting stored mail failed: {error}"));
                break;
            }
        }
    }
    if encrypted > 0 {
        tracing::info!(encrypted, "stored mail encrypted to its accounts' keys");
    }
    // The search index of emails stored before it (KPR 0002, 13.1), a few minutes per round at most.
    // What removed drives held.
    loop {
        match files.clear_removed(HOUSEKEEPING_BATCH).await {
            Ok(done) if done as i64 >= HOUSEKEEPING_BATCH && !job.is_cancelled() => {}
            Ok(_) => break,
            Err(error) => {
                errors.push(format!("clearing removed drives failed: {error}"));
                break;
            }
        }
    }
    let indexing_until = std::time::Instant::now() + std::time::Duration::from_secs(300);
    let mut indexed = 0;
    loop {
        match mail.index_pending(HOUSEKEEPING_BATCH).await {
            Ok(done) => {
                indexed += done;
                let more = done as i64 == HOUSEKEEPING_BATCH;
                if !more || job.is_cancelled() || std::time::Instant::now() > indexing_until {
                    break;
                }
            }
            Err(error) => {
                errors.push(format!("indexing mail for search failed: {error}"));
                break;
            }
        }
    }
    if expired + indexed > 0 {
        tracing::info!(expired, indexed, "mail retention and search index");
    }
    // Files (KPR 0005, 4 and 8): trashes emptied after the tenants' days, and the text of contents indexed.
    let (mut emptied, mut files_indexed) = (0, 0);
    loop {
        match files.apply_trash_retention(HOUSEKEEPING_BATCH).await {
            Ok(done) => {
                emptied += done;
                if (done as i64) < HOUSEKEEPING_BATCH || job.is_cancelled() {
                    break;
                }
            }
            Err(error) => {
                errors.push(format!("emptying file trashes failed: {error}"));
                break;
            }
        }
    }
    let indexing_until = std::time::Instant::now() + std::time::Duration::from_secs(300);
    loop {
        match files.index_pending(HOUSEKEEPING_BATCH).await {
            Ok(done) => {
                files_indexed += done;
                let more = done as i64 == HOUSEKEEPING_BATCH;
                if !more || job.is_cancelled() || std::time::Instant::now() > indexing_until {
                    break;
                }
            }
            Err(error) => {
                errors.push(format!("indexing files for search failed: {error}"));
                break;
            }
        }
    }
    // Spaces of vaults destroyed in the file store (KPR 0010, 6).
    if let Some(relay) = &relay {
        loop {
            match relay.remove_destroyed_vaults(HOUSEKEEPING_BATCH).await {
                Ok(done) if (done as i64) < HOUSEKEEPING_BATCH || job.is_cancelled() => break,
                Ok(_) => {}
                Err(error) => {
                    errors.push(format!("removing the spaces of destroyed vaults failed: {error}"));
                    break;
                }
            }
        }
    }
    if emptied + files_indexed > 0 {
        tracing::info!(emptied, indexed = files_indexed, "file trashes and search index");
    }
    if collected + pruned as usize > 0 {
        tracing::info!(objects = collected, journal_rows = pruned, "mail housekeeping");
    }
    if let Err(error) = lock.release().await {
        tracing::warn!(%error, "releasing the mail housekeeping lock");
    }
    if errors.is_empty() { Outcome::Done } else { Outcome::error(errors.join("; ")) }
}

async fn jobs_command(config: &Config, command: JobsCommand) -> error::Result<()> {
    use kernoid_platform::jobs::kernoid_jobs::State;
    let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    let queue = kernoid_platform::jobs::Queue::new(db);
    let time = |at: Option<jiff::Timestamp>| at.map_or_else(|| "-".to_owned(), |at| at.to_string());
    match command {
        JobsCommand::List { state, kind, limit } => {
            let state = match state {
                Some(state) => {
                    Some(State::from_text(&state).context("a state is ready, running, done, failed or cancelled")?)
                }
                None => None,
            };
            let filter = kernoid_platform::jobs::JobFilter { state, kind, limit, before: None };
            for job in queue.list(&filter).await? {
                println!(
                    "{}  {:<9}  {}/{}  {}  {}",
                    job.id,
                    job.state.as_str(),
                    job.attempts,
                    job.max_attempts,
                    job.run_at,
                    job.kind
                );
            }
        }
        JobsCommand::Show { job } => {
            let job = queue.job(job).await?.context("no such job")?;
            println!("{job:#?}");
        }
        JobsCommand::Retry { job } => {
            ensure!(queue.retry(job).await?, "the job is neither failed nor cancelled (or one of its key waits)");
        }
        JobsCommand::Cancel { job } => ensure!(queue.cancel(job).await?, "the job has ended already"),
        JobsCommand::Schedules => {
            for schedule in queue.schedules().await? {
                let when = match (&schedule.cron, &schedule.at) {
                    (Some(cron), _) => format!("{cron} ({})", schedule.zone.as_deref().unwrap_or("UTC")),
                    (None, Some(at)) => at.to_string(),
                    (None, None) => "-".to_owned(),
                };
                let paused = if schedule.paused { "  (paused)" } else { "" };
                println!(
                    "{}  {}  last {}  next {}{paused}",
                    schedule.name,
                    when,
                    time(schedule.last_run),
                    time(schedule.next_run)
                );
            }
        }
        JobsCommand::Pause { name } => ensure!(queue.pause_schedule(&name, true).await?, "no such schedule"),
        JobsCommand::Resume { name } => ensure!(queue.pause_schedule(&name, false).await?, "no such schedule"),
    }
    Ok(())
}

async fn files(config: &Config, command: FilesCommand) -> error::Result<()> {
    let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    let keys = Arc::new(TenantKeys::with_main_keys(db.clone(), main_keys(config)?));
    let blobs = BlobStore::open(&config.blob, keys, db.clone()).context("setting up object storage")?;
    let identity = Identity::with_secrets(EventStore::new(db.clone()), main_keys(config)?);
    let files = file_store(db, blobs, config);
    match command {
        FilesCommand::Drives { tenant } => {
            for drive in identity.drives(tenant).await? {
                let state = if drive.active { "" } else { "  (deactivated)" };
                println!("{}  {}{state}", drive.id, drive.name);
            }
        }
        FilesCommand::AddDrive { tenant, name } => println!("{}", identity.add_drive(tenant, &name, OPERATOR).await?),
        FilesCommand::Drive { drive } => {
            let drive = identity.drive(identity.account(drive).await?.tenant, drive).await?;
            let quota = drive.quota.map_or_else(|| "the tenant's quota".to_owned(), |bytes| format!("{bytes} bytes"));
            let state = if drive.active { "active" } else { "deactivated" };
            println!("{}  {}  {state}  {quota}", drive.id, drive.name);
        }
        FilesCommand::UpdateDrive { drive, name, active } => {
            identity.drive(identity.account(drive).await?.tenant, drive).await?;
            let change = AccountUpdate { display_name: name, active, ..AccountUpdate::default() };
            identity.update_account(drive, &change, OPERATOR).await?;
        }
        FilesCommand::RemoveDrive { drive, with_content } => {
            identity.remove_drive(identity.account(drive).await?.tenant, drive, with_content, OPERATOR).await?;
            // The rest, if it is much, is the worker's.
            files.clear_removed(HOUSEKEEPING_BATCH).await?;
        }
        FilesCommand::Access { account } => {
            for grant in identity.file_access(account, None).await? {
                let node = grant.object().map_or_else(|| "(all)".to_owned(), |node| node.to_string());
                println!("{node}  {}  {:<6}  {}", grant.grantee_name, grant.rights, grant.grantee.kind());
            }
        }
        FilesCommand::Grant { account, grantee, rights, node } => {
            let tenant = identity.account(account).await?.tenant;
            let grantee = identity.mail_grantee(tenant, &grantee).await?;
            identity.set_file_access(account, node, grantee, &rights, OPERATOR).await?;
            files.touch(account, node).await?;
        }
        FilesCommand::Revoke { account, grantee, node } => {
            let tenant = identity.account(account).await?.tenant;
            let grantee = identity.mail_grantee(tenant, &grantee).await?;
            identity.remove_file_access(account, node, grantee, OPERATOR).await?;
            files.touch(account, node).await?;
        }
    }
    Ok(())
}

/// The relay of this installation, as `[relay]` and the services describe it (KPR 0010, 4).
fn relay_of(
    config: &Config,
    db: kernoid_store::PgPool,
    blobs: BlobStore,
    identity: Identity,
) -> error::Result<kernoid_relay::Relay> {
    let open_for = match &config.relay.open_for_tenant {
        Some(tenant) => Some(Uuid::parse_str(tenant).context("relay.open_for_tenant is not a tenant's id")?),
        None => None,
    };
    let secure = matches!(config.http.public_scheme, kernoid_config::PublicScheme::Https);
    let founders = Arc::new(kernoid_server::relay::AccountFounders::new(identity, secure));
    Ok(kernoid_relay::Relay::new(db, blobs, &config.relay.domains, open_for, founders))
}

async fn relay(config: &Config, command: RelayCommand) -> error::Result<()> {
    let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    let keys = Arc::new(TenantKeys::with_main_keys(db.clone(), main_keys(config)?));
    let blobs = BlobStore::open(&config.blob, keys, db.clone()).context("setting up object storage")?;
    let relay =
        relay_of(config, db.clone(), blobs, Identity::with_secrets(EventStore::new(db.clone()), main_keys(config)?))?;
    match command {
        RelayCommand::Spaces { tenant } => {
            for space in relay.spaces(tenant).await? {
                let founder = space.founder.map_or_else(|| "-".to_owned(), |id| id.to_string());
                println!("{}\t{}\t{}\t{} bytes\t{}", space.space, space.domain, founder, space.bytes, space.written_at);
            }
        }
        RelayCommand::Remove { tenant, space } => {
            if !relay.remove_space(tenant, &space).await? {
                bail!("tenant {tenant} has no space {space}");
            }
            println!("removed {space}");
        }
        RelayCommand::Quota { tenant, bytes, unlimited } => {
            let identity = Identity::with_secrets(EventStore::new(db), main_keys(config)?);
            if bytes.is_some() || unlimited {
                identity.set_relay_quota(tenant, bytes, OPERATOR).await?;
            }
            let quota = identity.relay_quota(tenant).await?;
            let used = relay.used(tenant).await?;
            match quota {
                Some(quota) => println!("{used} of {quota} bytes"),
                None => println!("{used} bytes, no limit"),
            }
        }
    }
    Ok(())
}

async fn collections(config: &Config, command: CollectionCommand) -> error::Result<()> {
    let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    let keys = Arc::new(TenantKeys::with_main_keys(db.clone(), main_keys(config)?));
    let blobs = BlobStore::open(&config.blob, keys.clone(), db.clone()).context("setting up object storage")?;
    let identity = Identity::with_secrets(EventStore::new(db.clone()), main_keys(config)?);
    let groupware = kernoid_groupware::Groupware::new(mail_store(db, blobs, config), keys);
    match command {
        CollectionCommand::List { account } => {
            for calendar in groupware.calendars(account).await? {
                let default = if calendar.is_default { "  default" } else { "" };
                println!("{}  calendar     {}{default}", calendar.id, calendar.name);
            }
            for book in groupware.addressbooks(account).await? {
                let default = if book.is_default { "  default" } else { "" };
                println!("{}  addressbook  {}{default}", book.id, book.name);
            }
        }
        CollectionCommand::Access { account } => {
            for grant in identity.collection_access(account, None).await? {
                let collection = grant.object().unwrap_or_default();
                println!("{collection}  {}  {:<8}  {}", grant.grantee_name, grant.rights, grant.grantee.kind());
            }
        }
        CollectionCommand::Share { account, collection, grantee, level } => {
            let tenant = identity.account(account).await?.tenant;
            let grantee = identity.mail_grantee(tenant, &grantee).await?;
            identity.set_collection_access(account, collection, grantee, &level, OPERATOR).await?;
        }
        CollectionCommand::Unshare { account, collection, grantee } => {
            let tenant = identity.account(account).await?.tenant;
            let grantee = identity.mail_grantee(tenant, &grantee).await?;
            identity.remove_collection_access(account, collection, grantee, OPERATOR).await?;
        }
        CollectionCommand::Export { account, collection } => {
            let text = if groupware.calendar(account, collection).await.is_ok() {
                groupware.export_calendar(account, collection).await?
            } else {
                groupware.export_addressbook(account, collection).await?
            };
            print!("{text}");
        }
        CollectionCommand::Import { account, collection, file } => {
            let text = if file.as_os_str() == "-" {
                std::io::read_to_string(std::io::stdin()).context("reading standard input")?
            } else {
                std::fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?
            };
            let imported = if groupware.calendar(account, collection).await.is_ok() {
                groupware.import_calendar(account, collection, &text).await?
            } else {
                groupware.import_addressbook(account, collection, &text).await?
            };
            println!("{} stored", imported.stored);
            for (uid, reason) in imported.refused {
                eprintln!("{uid}: {reason}");
            }
        }
    }
    Ok(())
}

async fn mail(config: &Config, command: MailCommand) -> error::Result<()> {
    let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    let keys = Arc::new(TenantKeys::with_main_keys(db.clone(), main_keys(config)?));
    let blobs = BlobStore::open(&config.blob, keys, db.clone()).context("setting up object storage")?;
    let identity = Identity::with_secrets(EventStore::new(db.clone()), main_keys(config)?);
    let mail = mail_store(db, blobs, config);
    // A mailbox by id or role.
    let mailbox_of = async |account: Uuid, value: Option<String>| -> error::Result<Option<Uuid>> {
        Ok(match value {
            None => None,
            Some(value) => Some(match kernoid_mail::Role::parse(&value) {
                Some(role) => mail.mailbox_with_role(account, role).await?,
                None => value.parse().context("a mailbox id or a role")?,
            }),
        })
    };
    match command {
        MailCommand::Access { account } => {
            for grant in identity.mail_access(account).await? {
                let scope = grant.object().map_or_else(|| "whole store".to_owned(), |mailbox| mailbox.to_string());
                let send_as = if grant.send_as { "  send as" } else { "" };
                println!("{}  {:<11}  {}  {scope}{send_as}", grant.grantee_name, grant.rights, grant.grantee.kind());
            }
        }
        MailCommand::Grant { account, grantee, rights, mailbox, send_as } => {
            let tenant = identity.account(account).await?.tenant;
            let grantee = identity.mail_grantee(tenant, &grantee).await?;
            let mailbox = mailbox_of(account, mailbox).await?;
            identity.set_mail_access(account, grantee, mailbox, &rights, send_as, OPERATOR).await?;
        }
        MailCommand::Revoke { account, grantee, mailbox } => {
            let tenant = identity.account(account).await?.tenant;
            let grantee = identity.mail_grantee(tenant, &grantee).await?;
            let mailbox = mailbox_of(account, mailbox).await?;
            identity.remove_mail_access(account, grantee, mailbox, OPERATOR).await?;
        }
        MailCommand::Export { account, directory } => {
            std::fs::create_dir_all(&directory).with_context(|| format!("creating {}", directory.display()))?;
            let mailboxes = mail.mailboxes(account).await?;
            for mailbox in &mailboxes {
                // The path in the tree, `.`-separated, as the file name.
                let mut path = vec![mailbox.name.clone()];
                let mut parent = mailbox.parent_id;
                while let Some(id) = parent {
                    let Some(up) = mailboxes.iter().find(|m| m.id == id) else { break };
                    path.push(up.name.clone());
                    parent = up.parent_id;
                }
                path.reverse();
                let name: String =
                    path.join(".").chars().map(|c| if c == '/' || c.is_control() { '_' } else { c }).collect();
                let file = directory.join(format!("{name}.mbox"));
                let mut out = std::io::BufWriter::new(
                    std::fs::File::create(&file).with_context(|| format!("creating {}", file.display()))?,
                );
                let entries = mail.mailbox_entries(account, mailbox.id).await?;
                for entry in &entries {
                    std::io::Write::write_all(&mut out, &mail.mbox_entry(account, entry).await?)?;
                }
                std::io::Write::flush(&mut out)?;
                println!("{}  {} emails", file.display(), entries.len());
            }
        }
        MailCommand::ImportMbox { account, file, mailbox } => {
            let target = match mailbox_of(account, mailbox).await? {
                Some(mailbox) => mailbox,
                None => mail.mailbox_with_role(account, kernoid_mail::Role::Inbox).await?,
            };
            let data = read_input(&file)?;
            let done = mail.import_mbox(account, target, &data).await?;
            println!("{} imported, {} refused", done.imported, done.failed);
        }
        MailCommand::Mailboxes { account } => {
            for mailbox in mail.mailboxes(account).await? {
                let role = mailbox.role.map_or("", kernoid_mail::Role::as_str);
                println!(
                    "{}  {role:<8}  {:>6} emails  {:>6} unread  {}",
                    mailbox.id, mailbox.total_emails, mailbox.unread_emails, mailbox.name
                );
            }
        }
        MailCommand::Import { account, file, mailbox } => {
            let target = match mailbox {
                None => mail.mailbox_with_role(account, kernoid_mail::Role::Inbox).await?,
                Some(value) => match kernoid_mail::Role::parse(&value) {
                    Some(role) => mail.mailbox_with_role(account, role).await?,
                    None => value.parse().context("a mailbox id or a role")?,
                },
            };
            let raw = read_input(&file)?;
            let email = kernoid_mail::NewEmail { mailbox_ids: vec![target], ..kernoid_mail::NewEmail::default() };
            let imported = mail.import_email(account, bytes::Bytes::from(raw), email).await?;
            println!("{} (thread {})", imported.id, imported.thread_id);
        }
        MailCommand::Queue { limit } => {
            for recipient in mail.queue(limit).await? {
                println!(
                    "{}  {:<9} {:>2} tries  next {}  {}{}",
                    recipient.message,
                    recipient.status,
                    recipient.attempts,
                    recipient.next_attempt_at.strftime("%Y-%m-%d %H:%M"),
                    recipient.address,
                    recipient.last_error.map(|error| format!("  – {error}")).unwrap_or_default(),
                );
            }
        }
        MailCommand::Sieve(command) => match command {
            SieveCommand::List { account } => {
                for script in mail.sieve_scripts(account).await? {
                    println!("{} {}", if script.active { "*" } else { " " }, script.name);
                }
            }
            SieveCommand::Put { account, name, file, activate } => {
                let content = String::from_utf8(read_input(&file)?).context("a script is UTF-8")?;
                mail.put_sieve_script(account, &name, &content, activate).await?;
            }
            SieveCommand::Activate { account, name } => mail.activate_sieve_script(account, Some(&name)).await?,
            SieveCommand::Deactivate { account } => mail.activate_sieve_script(account, None).await?,
            SieveCommand::Remove { account, name } => mail.remove_sieve_script(account, &name).await?,
        },
    }
    Ok(())
}

/// The content of FILE, or of standard input for `-`.
fn read_input(file: &std::path::Path) -> error::Result<Vec<u8>> {
    if file.as_os_str() == "-" {
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut raw)?;
        return Ok(raw);
    }
    std::fs::read(file).with_context(|| format!("reading {}", file.display()))
}

/// How often the worker looks for certificates to order or renew.
async fn acme_status(config: &Config) -> error::Result<()> {
    let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    for state in kernoid_server::acme::status(&db).await? {
        let certificate = state.not_after.map_or_else(|| "no certificate".to_owned(), |end| format!("until {end}"));
        print!("{:<40} {certificate}", state.domain);
        if let Some(error) = state.last_error {
            print!(
                "  – {} failed attempt(s), next {}: {error}",
                state.attempts,
                state.next_attempt_at.map(|t| t.to_string()).unwrap_or_default()
            );
        }
        println!();
    }
    Ok(())
}

/// Who changes identity data from the command line.
const OPERATOR: &str = "operator";

async fn identity(config: &Config) -> error::Result<Identity> {
    let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    Ok(Identity::with_secrets(EventStore::new(db), main_keys(config)?))
}

fn domain(name: &str) -> error::Result<DomainName> {
    Ok(DomainName::parse(name)?)
}

async fn instance(config: &Config, command: InstanceCommand) -> error::Result<()> {
    let identity = identity(config).await?;
    match command {
        InstanceCommand::Add { name, domain: name_of_domain } => {
            let id = identity.add_instance(&name, &domain(&name_of_domain)?, OPERATOR).await?;
            println!("{id}");
        }
        InstanceCommand::List => {
            for instance in identity.instances().await? {
                println!("{}  {}  {}", instance.id, instance.primary_domain, instance.name);
            }
        }
        InstanceCommand::Rename { instance, name } => identity.rename_instance(instance, &name, OPERATOR).await?,
        InstanceCommand::RegistrationTenant { instance, tenant: None } => {
            let tenant = identity.instance_registration_tenant(instance).await?;
            println!("{}", tenant.map_or_else(|| "none".to_owned(), |tenant| tenant.to_string()));
        }
        InstanceCommand::RegistrationTenant { instance, tenant: Some(tenant) } => {
            let tenant = if tenant == "none" { None } else { Some(tenant.parse().context("a tenant id or `none`")?) };
            identity.set_registration_tenant(instance, tenant, OPERATOR).await?;
        }
        InstanceCommand::AddDomain { instance, domain: name } => {
            identity.add_instance_domain(instance, &domain(&name)?, OPERATOR).await?;
        }
        InstanceCommand::RemoveDomain { instance, domain: name } => {
            identity.remove_instance_domain(instance, &domain(&name)?, OPERATOR).await?;
        }
        InstanceCommand::SetPrimary { instance, domain: name } => {
            identity.set_primary_domain(instance, &domain(&name)?, OPERATOR).await?;
        }
        InstanceCommand::SetLoginUi { instance, url } => {
            identity.set_login_ui(instance, url.as_deref(), OPERATOR).await?;
        }
        InstanceCommand::SetPasskeyRpId { instance, rp_id } => {
            identity.set_passkey_rp_id(instance, &domain(&rp_id)?, OPERATOR).await?;
        }
        InstanceCommand::DefineRole { instance, role, permissions } => {
            let permissions = permissions.iter().map(|name| name.parse()).collect::<Result<_, _>>()?;
            identity.define_instance_role(instance, &AccessRole::parse(&role)?, &permissions, OPERATOR).await?;
        }
        InstanceCommand::DeleteRole { instance, role } => {
            identity.delete_instance_role(instance, &AccessRole::parse(&role)?, OPERATOR).await?;
        }
        InstanceCommand::Grant { instance, principal, role } => {
            identity.grant_instance_role(instance, principal.principal(), &AccessRole::parse(&role)?, OPERATOR).await?;
        }
        InstanceCommand::Revoke { instance, principal, role } => {
            identity
                .revoke_instance_role(instance, principal.principal(), &AccessRole::parse(&role)?, OPERATOR)
                .await?;
        }
        InstanceCommand::Roles { instance } => {
            for assignment in identity.instance_role_assignments(instance).await? {
                let principal = assignment.principal;
                println!("{:<20} {:<8} {}", assignment.role, principal.kind(), principal.id());
            }
        }
    }
    Ok(())
}

async fn tenant(config: &Config, command: TenantCommand) -> error::Result<()> {
    let identity = identity(config).await?;
    let instance_of = async |tenant| identity.tenant_instance(tenant).await;
    match command {
        TenantCommand::Add { instance, name } => println!("{}", identity.add_tenant(instance, &name, OPERATOR).await?),
        TenantCommand::List { instance } => {
            for tenant in identity.tenants(instance).await? {
                println!("{}  {}  {}", tenant.id, if tenant.active { "active  " } else { "inactive" }, tenant.name);
            }
        }
        TenantCommand::Rename { tenant, name } => {
            identity.rename_tenant(instance_of(tenant).await?, tenant, &name, OPERATOR).await?;
        }
        TenantCommand::RequireMfa { tenant, required } => {
            identity.set_tenant_mfa_required(instance_of(tenant).await?, tenant, required, OPERATOR).await?;
        }
        TenantCommand::MfaGrace { tenant, days } => {
            identity.set_tenant_mfa_grace(instance_of(tenant).await?, tenant, days, OPERATOR).await?;
        }
        TenantCommand::Deactivate { tenant } => {
            identity.set_tenant_active(instance_of(tenant).await?, tenant, false, OPERATOR).await?;
        }
        TenantCommand::Reactivate { tenant } => {
            identity.set_tenant_active(instance_of(tenant).await?, tenant, true, OPERATOR).await?;
        }
        TenantCommand::Domains { tenant } => {
            for claim in identity.tenant_domains(tenant).await? {
                let state = if claim.verified { "verified" } else { "claimed" };
                let record =
                    format!("{CHALLENGE_LABEL}.{}. TXT \"kernoid-verification={}\"", claim.domain, claim.token);
                println!("{}  {state}  {record}", claim.domain);
            }
        }
        TenantCommand::AddDomain { tenant, domain: name } => {
            let domain = domain(&name)?;
            let token = identity.add_tenant_domain(instance_of(tenant).await?, tenant, &domain, OPERATOR).await?;
            println!("Publish this DNS record, then run `kernoid tenant verify-domain {tenant} {domain}`:");
            println!("{CHALLENGE_LABEL}.{domain}. TXT \"kernoid-verification={token}\"");
        }
        TenantCommand::VerifyDomain { tenant, domain: name, trust } => {
            let domain = domain(&name)?;
            let instance = instance_of(tenant).await?;
            if trust {
                identity.trust_tenant_domain(instance, tenant, &domain, OPERATOR).await?;
            } else {
                let dns = DnsResolver::from_system().map_err(error::Error::msg)?;
                identity.verify_tenant_domain(instance, tenant, &domain, &dns, OPERATOR).await?;
            }
            println!("{domain} is verified");
        }
        TenantCommand::RemoveDomain { tenant, domain: name } => {
            identity.remove_tenant_domain(instance_of(tenant).await?, tenant, &domain(&name)?, OPERATOR).await?;
        }
        TenantCommand::MailQuota { tenant, bytes } => {
            identity.set_default_mail_quota(tenant, bytes.0, OPERATOR).await?
        }
        TenantCommand::FilesQuota { tenant, bytes } => {
            identity.set_default_files_quota(tenant, bytes.0, OPERATOR).await?
        }
        TenantCommand::LoginPolicy { tenant, usernames, email_login, password_reset } => {
            let policy = kernoid_accounts::tenant::LoginPolicy { usernames, email_login, password_reset };
            identity.set_login_policy(tenant, policy, OPERATOR).await?;
        }
        TenantCommand::Registration { tenant, allowed, domains } => {
            let domains = domains.iter().map(|name| domain(name)).collect::<error::Result<Vec<_>>>()?;
            identity.set_registration(tenant, allowed, &domains, OPERATOR).await?;
        }
        TenantCommand::ServicePolicy { tenant, service, assign, approval } => {
            use kernoid_accounts::services::{Assign, Service, ServicePolicy};
            let rule = ServicePolicy { assign: Assign::parse(&assign)?, approval };
            identity.set_service_policy(tenant, Service::parse(&service)?, rule, OPERATOR).await?;
        }
        TenantCommand::MailRetention { tenant, trash_days, junk_days } => {
            identity.set_mail_retention(tenant, trash_days.0, junk_days.0, OPERATOR).await?;
        }
        TenantCommand::FilesRetention { tenant, trash_days } => {
            identity.set_files_retention(tenant, trash_days.0, OPERATOR).await?;
        }
        TenantCommand::Language { tenant, language } => {
            identity
                .set_tenant_language(tenant, Some(language.as_str()).filter(|code| *code != "none"), OPERATOR)
                .await?;
        }
        TenantCommand::E2ePolicy { tenant, mail, vaults, collections, recovery } => {
            let rule = |value: &str| {
                kernoid_accounts::tenant::E2eRule::parse(value)
                    .ok_or_else(|| format_err!("{value}: a rule is allowed, required or forbidden"))
            };
            let policy = kernoid_accounts::tenant::E2ePolicy {
                mail: rule(&mail)?,
                vaults: rule(&vaults)?,
                collections: rule(&collections)?,
                recovery,
            };
            identity.set_e2e_policy(tenant, policy, OPERATOR).await?;
        }
        TenantCommand::RecoveryKey { tenant } => {
            let mut key = Vec::new();
            std::io::Read::read_to_end(&mut std::io::stdin(), &mut key).context("reading standard input")?;
            println!("{}", identity.set_recovery_key(tenant, &key, OPERATOR).await?);
        }
        TenantCommand::Module { tenant, module, enabled } => {
            let known: Vec<&str> = MODULES.iter().map(|module| module.name()).collect();
            identity.set_tenant_module(instance_of(tenant).await?, tenant, &module, enabled, &known, OPERATOR).await?;
        }
        TenantCommand::Service { tenant, service, enabled } => {
            if let (Some(service), Some(enabled)) = (&service, enabled) {
                identity.switch_tenant_service(tenant, service, enabled, OPERATOR).await?;
            }
            let off = identity.tenant_services_off(tenant).await?;
            for name in kernoid_accounts::services::TENANT_SERVICES {
                if service.as_deref().is_none_or(|service| service == name) {
                    let state = if off.iter().any(|service| service == name) { "off" } else { "on" };
                    println!("{name}\t{state}");
                }
            }
        }
        TenantCommand::Grant { tenant, principal, role } => {
            identity.grant_role(tenant, principal.principal(), &AccessRole::parse(&role)?, OPERATOR).await?;
        }
        TenantCommand::Revoke { tenant, principal, role } => {
            identity.revoke_role(tenant, principal.principal(), &AccessRole::parse(&role)?, OPERATOR).await?;
        }
        TenantCommand::Roles { tenant } => {
            for assignment in identity.role_assignments(tenant).await? {
                let principal = assignment.principal;
                println!("{:<20} {:<8} {}", assignment.role, principal.kind(), principal.id());
            }
        }
        TenantCommand::DkimRotate { tenant, domain, algorithm } => {
            let checker =
                mail_dns_checker(config).await?.context("no [smtp] in the configuration: kernoid handles no mail")?;
            let algorithm =
                kernoid_smtp::dkim::Algorithm::parse(&algorithm).context("the algorithm is rsa or ed25519")?;
            let domain = self::domain(&domain)?;
            let instance = identity.tenant_instance(tenant).await?;
            let state = identity.tenant(instance, tenant).await?.state;
            if !state.domains.get(&domain).is_some_and(|claim| claim.verified) {
                bail!("{domain} is not a verified domain of the tenant");
            }
            let selector = checker.rotate_dkim(domain.as_str(), algorithm).await?;
            println!("publish {selector}._domainkey.{domain}; `kernoid tenant mail-dns` shows the record");
        }
        TenantCommand::MailDns { tenant } => {
            let checker =
                mail_dns_checker(config).await?.context("no [smtp] in the configuration: kernoid handles no mail")?;
            let instance = identity.tenant_instance(tenant).await?;
            for (domain, claim) in identity.tenant(instance, tenant).await?.state.domains {
                if !claim.verified {
                    continue;
                }
                println!("{domain}");
                for check in checker.check(domain.as_str()).await {
                    println!("  {:<6} {:<9} {:<40} {}", check.kind, check.status.as_str(), check.name, check.expected);
                    for found in &check.found {
                        println!("  {:<6} {:<9} {:<40} found: {found}", "", "", "");
                    }
                }
            }
        }
    }
    Ok(())
}

/// The DNS check of mail domains, when `[smtp]` is configured.
async fn mail_dns_checker(config: &Config) -> error::Result<Option<kernoid_smtp::dns_check::Checker>> {
    let Some(smtp) = &config.smtp else { return Ok(None) };
    let pool = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    let dns = kernoid_smtp::Dns::from_system().map_err(|error| format_err!("DNS: {error}"))?;
    Ok(Some(kernoid_smtp::dns_check::Checker {
        dns,
        pool,
        hostname: smtp.hostname.trim_end_matches('.').to_lowercase(),
        spf: smtp.spf.clone(),
        main: main_keys(config)?,
    }))
}

fn address(value: &str) -> error::Result<Address> {
    Ok(Address::parse(value)?)
}

/// One line from standard input; on a terminal, asked for without echo.
fn read_password(prompt: &str) -> error::Result<String> {
    let mut line = zeroize::Zeroizing::new(String::new());
    if std::io::stdin().is_terminal() {
        use std::io::Write as _;
        let mut stderr = std::io::stderr();
        write!(stderr, "{prompt}")?;
        stderr.flush()?;
        let read = {
            let _quiet = no_echo::NoEcho::on_stdin()?;
            std::io::stdin().read_line(&mut line)
        };
        writeln!(stderr)?;
        read?;
    } else {
        std::io::stdin().read_line(&mut line)?;
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

async fn account(config: &Config, command: AccountCommand) -> error::Result<()> {
    let identity = identity(config).await?;
    match command {
        AccountCommand::Add { tenant, address: value, name } => {
            println!("{}", identity.add_account(tenant, &address(&value)?, &name, OPERATOR).await?);
        }
        AccountCommand::AddExternal { tenant, name, email, verified, username } => {
            let account =
                identity.add_external_account(tenant, &name, email.as_deref().map(|e| (e, verified)), OPERATOR).await?;
            if let Some(username) = username {
                identity.set_username(account, Some(&username), OPERATOR).await?;
            }
            println!("{account}");
        }
        AccountCommand::Username { account, username } => {
            let username = (username != "none").then_some(username);
            identity.set_username(account, username.as_deref(), OPERATOR).await?;
        }
        AccountCommand::Contact { account, email, verified } => {
            let email = (email != "none").then_some(email);
            identity.set_contact_email(account, email.as_deref(), verified, OPERATOR).await?;
        }
        AccountCommand::Services { account } => {
            for (service, state) in identity.services(account).await? {
                println!("{}  {}", service.as_str(), state.as_str());
            }
        }
        AccountCommand::GrantService { account, service } => {
            identity.grant_service(account, kernoid_accounts::services::Service::parse(&service)?, OPERATOR).await?;
        }
        AccountCommand::RevokeService { account, service } => {
            identity.revoke_service(account, kernoid_accounts::services::Service::parse(&service)?, OPERATOR).await?;
        }
        AccountCommand::AddShared { tenant, address: value, name } => {
            println!("{}", identity.add_shared_mailbox(tenant, &address(&value)?, &name, OPERATOR).await?);
        }
        AccountCommand::List { tenant } => {
            for account in identity.accounts(tenant).await? {
                let state = if account.active { "active  " } else { "inactive" };
                let kind = if account.drive {
                    "drive "
                } else if account.shared {
                    "shared"
                } else {
                    "person"
                };
                println!("{}  {state}  {kind}  {}  {}", account.id, account.address, account.display_name);
            }
        }
        AccountCommand::Rename { account, name } => identity.rename_account(account, &name, OPERATOR).await?,
        AccountCommand::Language { account, language } => {
            let language = Some(language.as_str()).filter(|code| *code != "none");
            identity.set_account_language(account, language, OPERATOR).await?;
        }
        AccountCommand::Password { account } => {
            let password = read_password("New password: ")?;
            identity.set_password(account, &password, OPERATOR).await?;
        }
        AccountCommand::AddAlias { account, address: value } => {
            identity.add_alias(account, &address(&value)?, OPERATOR).await?;
        }
        AccountCommand::RemoveAlias { account, address: value } => {
            identity.remove_alias(account, &address(&value)?, OPERATOR).await?;
        }
        AccountCommand::SetPrimary { account, address: value } => {
            identity.set_primary_address(account, &address(&value)?, OPERATOR).await?;
        }
        AccountCommand::ResetSecondFactors { account } => identity.reset_second_factors(account, OPERATOR).await?,
        AccountCommand::Deactivate { account } => identity.set_account_active(account, false, OPERATOR).await?,
        AccountCommand::Reactivate { account } => identity.set_account_active(account, true, OPERATOR).await?,
        AccountCommand::MailQuota { account, bytes } => identity.set_mail_quota(account, bytes.0, OPERATOR).await?,
        AccountCommand::FilesQuota { account, bytes } => identity.set_files_quota(account, bytes.0, OPERATOR).await?,
        AccountCommand::AddService { tenant, name } => {
            println!("{}", identity.add_service(tenant, &name, OPERATOR).await?)
        }
        AccountCommand::ServiceAccounts { tenant } => {
            for account in identity.service_accounts(tenant).await? {
                let state = if account.active { "active" } else { "inactive" };
                println!("{}  {}  {state}", account.id, account.display_name);
            }
        }
        AccountCommand::ServiceSecret(ServiceSecretCommand::Add { account, expires }) => {
            let (id, secret) = identity.add_service_secret(account, expires, OPERATOR).await?;
            println!("{id}  {secret}");
        }
        AccountCommand::ServiceSecret(ServiceSecretCommand::List { account }) => {
            for info in identity.service_secrets(account).await? {
                let expires = info.expires_at.map_or_else(|| "no expiry".to_owned(), |at| format!("expires {at}"));
                let used = info.last_used_at.map_or_else(|| "never used".to_owned(), |at| format!("used {at}"));
                println!("{}  {expires}  {used}", info.id);
            }
        }
        AccountCommand::ServiceSecret(ServiceSecretCommand::Remove { account, id }) => {
            identity.remove_service_secret(account, id, OPERATOR).await?;
        }
        AccountCommand::AppPassword(AppPasswordCommand::Add { account, name }) => {
            let (id, password) = identity.add_app_password(account, &name, OPERATOR).await?;
            println!("{id}  {password}");
        }
        AccountCommand::AppPassword(AppPasswordCommand::List { account }) => {
            for info in identity.app_passwords(account).await? {
                let used = info.last_used_at.map_or_else(|| "never used".to_owned(), |at| format!("used {at}"));
                println!("{}  {}  {used}", info.id, info.name);
            }
        }
        AccountCommand::AppPassword(AppPasswordCommand::Remove { account, id }) => {
            identity.remove_app_password(account, id, OPERATOR).await?;
        }
        AccountCommand::CheckLogin { instance, address } => {
            let password = read_password("Password: ")?;
            let account = identity.authenticate(instance, &address, &password).await?;
            println!("ok: {} ({})", account.address, account.id);
        }
    }
    Ok(())
}

async fn oidc(config: &Config) -> error::Result<Oidc> {
    let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    let main = main_keys(config)?;
    let events = EventStore::new(db.clone()).with_erasure(kernoid_platform::privacy::erasure(db, main.clone()));
    Ok(Oidc::new(events, main, config.http.public_scheme.as_str())
        .public_port(config.http.public_port)
        .allow_private_networks(config.outbound.allow_private_networks))
}

fn chosen_secret(from_stdin: bool) -> error::Result<Option<ClientSecret>> {
    Ok(if from_stdin { Some(ClientSecret::new(&read_password("Client secret: ")?)?) } else { None })
}

async fn app(config: &Config, command: AppCommand) -> error::Result<()> {
    let oidc = oidc(config).await?;
    match command {
        AppCommand::Add { project, name, public, redirect_uris, post_logout_redirect_uris, secret_stdin } => {
            let kind = if public { AppKind::Public } else { AppKind::Confidential };
            let tenant = identity(config).await?.project(project).await?.tenant;
            let secret = chosen_secret(secret_stdin)?;
            let new = NewApplication { project, name, kind, redirect_uris, post_logout_redirect_uris, secret };
            let (id, secret) = oidc.register_application(tenant, &new, OPERATOR).await?;
            println!("client_id:     {id}");
            if let Some(secret) = secret {
                println!("client_secret: {secret}   (shown once)");
            }
        }
        AppCommand::List { tenant } => {
            for app in oidc.applications(tenant).await? {
                let state = if app.active { "active  " } else { "inactive" };
                println!(
                    "{}  {state}  {:<12}  {}  {}",
                    app.id,
                    app.kind.as_str(),
                    app.name,
                    app.redirect_uris.join(" ")
                );
            }
        }
        AppCommand::SetRedirectUris { application, redirect_uris } => {
            let change = ApplicationUpdate { redirect_uris: Some(redirect_uris), ..ApplicationUpdate::default() };
            oidc.update_application(application, &change, OPERATOR).await?;
        }
        AppCommand::SetPostLogoutRedirectUris { application, post_logout_redirect_uris } => {
            let change = ApplicationUpdate {
                post_logout_redirect_uris: Some(post_logout_redirect_uris),
                ..ApplicationUpdate::default()
            };
            oidc.update_application(application, &change, OPERATOR).await?;
        }
        AppCommand::NewSecret { application, secret_stdin } => {
            let chosen = chosen_secret(secret_stdin)?;
            if let Some(secret) = oidc.new_client_secret(application, chosen.as_ref(), OPERATOR).await? {
                println!("client_secret: {secret}   (shown once)");
            }
        }
        AppCommand::Remove { application } => oidc.remove_application(application, OPERATOR).await?,
        AppCommand::RequireMfa { application, required } => {
            let change = ApplicationUpdate { mfa_required: Some(required), ..ApplicationUpdate::default() };
            oidc.update_application(application, &change, OPERATOR).await?;
        }
        AppCommand::SetOptions {
            application,
            jwt,
            offline_access,
            consent_required,
            backchannel_logout_uri,
            frontchannel_logout_uri,
        } => {
            let options = kernoid_passport::application::AppOptions {
                access_token_format: if jwt {
                    kernoid_passport::application::TokenFormat::Jwt
                } else {
                    kernoid_passport::application::TokenFormat::Opaque
                },
                offline_access,
                consent_required,
                backchannel_logout_uri,
                frontchannel_logout_uri,
            };
            let change = ApplicationUpdate { options: Some(options), ..ApplicationUpdate::default() };
            oidc.update_application(application, &change, OPERATOR).await?;
        }
        AppCommand::Deactivate { application } => {
            let change = ApplicationUpdate { active: Some(false), ..ApplicationUpdate::default() };
            oidc.update_application(application, &change, OPERATOR).await?;
        }
        AppCommand::Reactivate { application } => {
            let change = ApplicationUpdate { active: Some(true), ..ApplicationUpdate::default() };
            oidc.update_application(application, &change, OPERATOR).await?;
        }
    }
    Ok(())
}

async fn project(config: &Config, command: ProjectCommand) -> error::Result<()> {
    let identity = identity(config).await?;
    match command {
        ProjectCommand::Add { tenant, name } => println!("{}", identity.add_project(tenant, &name, OPERATOR).await?),
        ProjectCommand::List { tenant } => {
            for project in identity.projects(tenant).await? {
                let roles: Vec<_> = project.roles.iter().map(|role| role.key.as_str()).collect();
                println!("{}  {}  roles: {}", project.id, project.name, roles.join(" "));
            }
        }
    }
    Ok(())
}

async fn signing_key(config: &Config, command: SigningKeyCommand) -> error::Result<()> {
    let oidc = oidc(config).await?;
    match command {
        SigningKeyCommand::List { instance } => {
            for key in oidc.signing_keys(instance).await? {
                println!("{}  {:<8}  {}  since {}", key.kid, key.state.as_str(), key.algorithm, key.state_since);
            }
        }
        SigningKeyCommand::Add { instance } => println!("{}", oidc.add_signing_key(instance, OPERATOR).await?),
        SigningKeyCommand::Activate { instance, kid } => oidc.activate_signing_key(instance, &kid, OPERATOR).await?,
        SigningKeyCommand::Remove { instance, kid } => oidc.remove_signing_key(instance, &kid, OPERATOR).await?,
    }
    Ok(())
}

async fn saml_key(config: &Config, command: SamlKeyCommand) -> error::Result<()> {
    let oidc = oidc(config).await?;
    match command {
        SamlKeyCommand::List { instance } => {
            for key in oidc.saml_keys(instance).await? {
                println!("{}  {:<7}  since {}  {}", key.id, key.state, key.state_since, key.fingerprint);
            }
        }
        SamlKeyCommand::Add { instance } => {
            let db = kernoid_store::connect(&config.database).await?;
            let info = Identity::with_secrets(EventStore::new(db), main_keys(config)?)
                .instances()
                .await?
                .into_iter()
                .find(|info| info.id == instance)
                .context("no such instance")?;
            println!("{}", oidc.add_saml_key(&info).await?);
        }
        SamlKeyCommand::Activate { instance, id } => oidc.activate_saml_key(instance, id).await?,
    }
    Ok(())
}

/// Logs to stdout as text or JSON; with `log.otlp_endpoint`, traces also go to an OpenTelemetry collector. The
/// returned exporter must be shut down at exit, so that the last traces are sent.
fn init_logging(config: &Config) -> error::Result<Option<otlp::Exporter>> {
    use kernoid_config::log::Filter;
    let filter = Filter::from_setting_or_env(config.log.filter.as_deref()).context("log.filter")?;
    let (hook, exporter) = match &config.log.otlp_endpoint {
        Some(endpoint) => {
            let (hook, exporter) = otlp::exporter(endpoint).map_err(error::Error::msg).context("log.otlp_endpoint")?;
            (Some(hook), Some(exporter))
        }
        None => (None, None),
    };
    kernoid_config::log::init(filter, config.log.format, hook)?;
    Ok(exporter)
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
