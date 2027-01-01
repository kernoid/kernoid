// SPDX-License-Identifier: AGPL-3.0-or-later
//! The commands of the program, one file per area: an enum that describes the arguments (`kernoid_runtime::cli`) and the
//! function that does what they ask. A new command is a variant with its documentation, and its arm.

#[macro_use]
pub(crate) mod out;
mod policies;

mod account;
mod app;
mod bootstrap;
mod collections;
mod credentials;
mod files;
mod instance;
mod jobs;
mod keys;
mod limits;
mod mail;
mod migrate;
mod privacy;
mod relay;
mod scim_target;
mod tenant;
#[cfg(test)]
mod tests;
mod webhooks;

use std::{io::IsTerminal, path::PathBuf, str::FromStr, sync::Arc};

use kernoid_accounts::{Address, DomainName, Identity, role::Principal};
use kernoid_config::Config;
use kernoid_passport::Oidc;
use kernoid_runtime::error::{self, Context};
use kernoid_store::{MainKeys, events::EventStore};
use uuid::Uuid;
use zeroize::Zeroizing;

pub(crate) use tenant::mail_dns_checker;

kernoid_runtime::commands! {
    /// One core for mail, identity and files – and everything built on it.
    pub(crate) struct Cli {
        /// Configuration file (TOML); `KERNOID__…` environment variables override it.
        #[arg(long, short = 'c', env = "KERNOID_CONFIG", global)]
        pub(crate) config: Option<PathBuf>,
        #[arg(command)]
        pub(crate) command: Command,
    }
}

kernoid_runtime::commands! {
    pub(crate) enum Command {
        /// Run the roles of this process until SIGINT or SIGTERM.
        Serve,
        /// Bring the database schema up to date, then exit.
        Migrate,
        /// Set up an empty installation in one step: instance, tenant, first administrator and, if asked, a service account.
        /// Run again it changes nothing.
        Bootstrap {
            #[arg(flatten)]
            args: bootstrap::BootstrapArgs,
        },
        /// Read the configuration, print it with secrets hidden, then exit.
        CheckConfig,
        /// Print the OpenAPI description of the REST API (JSON); needs no configuration.
        Openapi,
        /// Print the GraphQL schema (SDL); needs no configuration.
        GraphqlSchema,
        /// Print the licences of what others made and is in this program; needs no configuration.
        Licenses,
        /// Tenant keys and the main key.
        Keys(keys::KeysCommand),
        /// Instances: identity providers with their own domains.
        Instance(instance::InstanceCommand),
        /// Tenants: organisations within an instance, with their mail domains.
        Tenant(tenant::TenantCommand),
        /// Accounts: login, mailbox and owner of files at once.
        Account(account::AccountCommand),
        /// Applications: the OpenID Connect clients of a tenant.
        App(app::AppCommand),
        /// The keys an instance signs ID tokens with.
        SigningKey(keys::SigningKeyCommand),
        /// kernoid's SAML keys of an instance (for SAML identity providers).
        SamlKey(keys::SamlKeyCommand),
        /// Digital credentials: keys, trust, purposes, credential types, offers and what was issued (KPR 0022).
        Credentials(credentials::CredentialsCommand),
        /// Projects: a tenant's applications and the roles they know.
        Project(app::ProjectCommand),
        /// Certificates from the ACME CA (`http.acme`).
        Acme(keys::AcmeCommand),
        /// The mail store of accounts: mailboxes and emails.
        Mail(mail::MailCommand),
        /// Calendars and address books of accounts (KPR 0004).
        Collections(collections::CollectionCommand),
        /// Files: drives of a tenant and who may use whose files (KPR 0005).
        Files(files::FilesCommand),
        /// The relay: a tenant's end-to-end encrypted spaces (KPR 0012).
        Relay(relay::RelayCommand),
        /// A relay by itself, as the program `kernoid-relay`: in a file of SQLite, without this configuration, without
        /// PostgreSQL. Its options: `kernoid relay-alone --help`.
        RelayAlone(kernoid_relay::program::Command),
        /// Requests to export, erase or restrict what is kept about an account, holds, retention and consents (KPR 0020).
        Privacy(privacy::PrivacyCommand),
        /// How much a tenant and its accounts may send, and accounts whose sending is stopped (KPR 0021).
        Limits(limits::LimitsCommand),
        /// What an administration allows: links, files, uploads, logins (KPR 0027).
        Policies(policies::PoliciesCommand),
        /// The queue of jobs and its schedules (KPR 0018): what the worker does, and what failed.
        Jobs(jobs::JobsCommand),
        /// Webhooks: services outside that hear of the administration (KPR 0024, 3).
        Webhooks(webhooks::WebhooksCommand),
        /// Connected services: where a tenant's people and groups are put over SCIM 2.0 (KPR 0023, 9).
        ScimTarget(scim_target::ScimTargetCommand),
    }
}

kernoid_runtime::commands! {
    /// Who holds a role: exactly one of `--account` and `--group`.
    #[one_of(account, group)]
    pub(crate) struct PrincipalArgs {
        #[arg(long)]
        account: Option<Uuid>,
        #[arg(long)]
        group: Option<Uuid>,
    }
}

impl PrincipalArgs {
    pub(crate) fn principal(&self) -> Principal {
        match (self.account, self.group) {
            (Some(account), _) => Principal::Account(account),
            (None, Some(group)) => Principal::Group(group),
            (None, None) => unreachable!("one of them is required"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Quota(pub(crate) Option<u64>);

/// Days, or `none`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Days(pub(crate) Option<u32>);

impl FromStr for Quota {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.eq_ignore_ascii_case("none") {
            return Ok(Self(None));
        }
        value.parse().map(|bytes| Self(Some(bytes))).map_err(|_| "a number of bytes or `none`")
    }
}

impl FromStr for Days {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.eq_ignore_ascii_case("none") {
            return Ok(Self(None));
        }
        value.parse().map(|days| Self(Some(days))).map_err(|_| "a number of days or `none`")
    }
}

/// Does what `command` asks, with the configuration loaded.
pub(crate) async fn run(config: &Arc<Config>, command: Command) -> error::Result<()> {
    match command {
        Command::Serve => crate::serve::run(config.clone()).await,
        Command::Migrate => migrate::run(config).await,
        Command::Bootstrap { args } => bootstrap::run(config, args).await,
        Command::CheckConfig => {
            std::println!("{}", out::lines(&format!("{config:#?}")));
            Ok(())
        }
        Command::Keys(command) => keys::run(config, command).await,
        Command::Instance(command) => instance::run(config, command).await,
        Command::Tenant(command) => tenant::run(config, command).await,
        Command::Account(command) => account::run(config, command).await,
        Command::App(command) => app::run(config, command).await,
        Command::SigningKey(command) => keys::signing_key(config, command).await,
        Command::SamlKey(command) => keys::saml_key(config, command).await,
        Command::Credentials(command) => credentials::run(config, command).await,
        Command::Project(command) => app::project(config, command).await,
        Command::Mail(command) => mail::run(config, command).await,
        Command::Collections(command) => collections::run(config, command).await,
        Command::Files(command) => files::run(config, command).await,
        Command::Relay(command) => relay::run(config, command).await,
        Command::Privacy(command) => privacy::run(config, command).await,
        Command::Limits(command) => limits::run(config, command).await,
        Command::Policies(command) => policies::run(config, command).await,
        Command::Jobs(command) => jobs::run(config, command).await,
        Command::Webhooks(command) => webhooks::run(config, command).await,
        Command::ScimTarget(command) => scim_target::run(config, command).await,
        Command::Acme(command) => keys::acme(config, command).await,
        Command::Openapi | Command::GraphqlSchema | Command::Licenses | Command::RelayAlone(_) => {
            unreachable!("handled before the configuration")
        }
    }
}

pub(crate) fn main_keys(config: &Config) -> error::Result<MainKeys> {
    Ok(kernoid_server::stores::main_keys(config)?)
}

/// Identity, for commands that need nothing but the database.
pub(crate) async fn identity(config: &Config) -> error::Result<Identity> {
    let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    Ok(Identity::with_secrets(EventStore::new(db), main_keys(config)?))
}

pub(crate) async fn oidc(config: &Config) -> error::Result<Oidc> {
    let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    let main = main_keys(config)?;
    let events = EventStore::new(db.clone()).with_erasure(kernoid_platform::privacy::erasure(db, main.clone()));
    Ok(kernoid_server::stores::oidc(config, events, main))
}

pub(crate) fn domain(name: &str) -> error::Result<DomainName> {
    Ok(DomainName::parse(name)?)
}

pub(crate) fn address(value: &str) -> error::Result<Address> {
    Ok(Address::parse(value)?)
}

/// One line from standard input; on a terminal, asked for without echo. kernoid's server runs on Unix only; elsewhere the
/// secret is read as typed.
pub(crate) fn read_password(prompt: &str) -> error::Result<Zeroizing<String>> {
    if std::io::stdin().is_terminal() {
        #[cfg(unix)]
        return kernoid_runtime::terminal::read_hidden(prompt)
            .context("asking on the terminal (without one, pass the secret through a pipe on standard input)");
        #[cfg(not(unix))]
        eprint!("{prompt}");
    }
    let mut line = Zeroizing::new(String::new());
    std::io::stdin().read_line(&mut line)?;
    Ok(Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_owned()))
}

/// The content of FILE, or of standard input for `-`.
pub(crate) fn read_input(file: &std::path::Path) -> error::Result<Vec<u8>> {
    if file.as_os_str() == "-" {
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut raw)?;
        return Ok(raw);
    }
    std::fs::read(file).with_context(|| format!("reading {}", file.display()))
}

/// Who changes identity data from the command line.
pub(crate) const OPERATOR: &str = "operator";
