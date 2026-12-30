// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid account`: people, shared mailboxes and service accounts (KPR 0001, 0003).

use kernoid_accounts::{service::SECRET_PREFIX, token::Token};
use kernoid_config::Config;
use kernoid_runtime::{error, format_err};
use kernoid_server::{removal, stores::Stores};
use std::sync::Arc;
use uuid::Uuid;

use super::{OPERATOR, Quota, address, identity, read_password};

kernoid_runtime::commands! {
    pub(crate) enum AccountCommand {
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
        /// The account: its name, its address and what else it logs in with.
        Show {
            account: Uuid,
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
        /// The account's services (`mail`, `calendars`, `files`) and their states.
        Services {
            account: Uuid,
        },
        /// Grant a service – also one the account requested. `mail` brings `calendars`, unless the tenant has a rule of its
        /// own for them.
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
        /// The language of the emails kernoid writes to the account: en, de, pl; `none` for its tenant's.
        Language {
            account: Uuid,
            language: String,
        },
        /// Set the password, read from standard input (without echo on a terminal) – never from the command line.
        Password {
            account: Uuid,
        },
        /// Make a link with which the person sets the password, once, within 24 hours; an earlier link stops working.
        PasswordLink {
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
        /// Delete a deactivated account for good – of a person, a shared mailbox or a service. Its addresses and names
        /// are free at once; the worker erases what it kept.
        Remove {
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
        /// The account's logins of apps that are still good: id, app, when it logged in and was last used, with what, and
        /// what it may reach.
        AppLogins {
            account: Uuid,
        },
        /// End a login of an app, or with `all` every one of the account; their tokens are gone at once.
        EndAppLogin {
            account: Uuid,
            login: String,
        },
        /// App passwords for mail programs.
        AppPassword(AppPasswordCommand),
        /// Create a service account (KPR 0023, 5): software acting on its own, with project roles and secrets.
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
        ServiceSecret(ServiceSecretCommand),
        /// How many bytes the account's emails may take; `none` for the tenant's default.
        MailQuota {
            account: Uuid,
            bytes: Quota,
        },
        /// How many bytes the account's files may take; `none` for the tenant's default.
        FilesQuota {
            account: Uuid,
            bytes: Quota,
        },
    }
}

kernoid_runtime::commands! {
    pub(crate) enum ServiceSecretCommand {
        /// Add a secret, at most five at a time: kernoid makes it and prints it this once.
        Add {
            account: Uuid,
            /// When it stops working (RFC 3339); without, it works until it is removed.
            #[arg(long)]
            expires: Option<jiff::Timestamp>,
            /// Read the secret from standard input instead – `kss1.` and 32 random bytes in base64url – and print its id.
            #[arg(long)]
            stdin: bool,
        },
        List {
            account: Uuid,
        },
        Remove {
            account: Uuid,
            id: Uuid,
        },
    }
}

kernoid_runtime::commands! {
    pub(crate) enum AppPasswordCommand {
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
}

pub(crate) async fn run(config: &Config, command: AccountCommand) -> error::Result<()> {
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
        AccountCommand::Show { account } => {
            let info = identity.account(account).await?;
            let names = identity.login_names(account).await?;
            let or_none = |value: Option<String>| value.unwrap_or_else(|| "none".to_owned());
            println!("name      {}", info.display_name);
            println!("address   {}", or_none(info.native.then_some(info.address)));
            println!("username  {}", or_none(names.username));
            let verified = if names.email_verified { "  (verified)" } else { "" };
            println!("contact   {}{verified}", or_none(names.email));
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
                    "drive  "
                } else if account.shared {
                    "shared "
                } else if account.service {
                    "service"
                } else {
                    "person "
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
        AccountCommand::PasswordLink { account } => {
            let link = identity.make_password_link(account, OPERATOR).await?;
            let instance = identity.account(account).await?.instance;
            let instance = identity.instances().await?.into_iter().find(|known| known.id == instance);
            let instance = instance.ok_or_else(|| format_err!("the account's instance does not exist"))?;
            let login = format!("{}/login", super::oidc(config).await?.issuer(&instance.primary_domain));
            println!("{}", link.url(&login));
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
        AccountCommand::Reactivate { account } => {
            identity.set_account_active(account, true, OPERATOR).await?;
            if !identity.account(account).await?.active {
                println!("The account stays inactive while it is restricted.");
            }
        }
        AccountCommand::Remove { account } => {
            let stores = Stores::open(Arc::new(config.clone())).await?;
            removal::remove_account(&stores.identity(), &stores.privacy()?, account, OPERATOR).await?;
        }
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
        AccountCommand::ServiceSecret(ServiceSecretCommand::Add { account, expires, stdin: true }) => {
            let secret = Token::chosen(SECRET_PREFIX, &read_password("Secret: ")?)?;
            println!("{}", identity.add_chosen_service_secret(account, &secret, expires, OPERATOR).await?);
        }
        AccountCommand::ServiceSecret(ServiceSecretCommand::Add { account, expires, stdin: false }) => {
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
        AccountCommand::AppLogins { account } => {
            for login in identity.app_logins(account).await? {
                // The device's own word.
                let with = login.user_agent.map_or("unknown device".into(), |name| format!("calls itself {name:?}"));
                println!(
                    "{}  {}  since {}  used {}  {with}  {}",
                    login.id,
                    login.application_name,
                    login.created_at,
                    login.last_used_at,
                    login.scopes.join(" ")
                );
            }
        }
        AccountCommand::EndAppLogin { account, login } if login == "all" => {
            identity.end_app_logins(account, OPERATOR).await?;
        }
        AccountCommand::EndAppLogin { account, login } => {
            let login = login.parse().map_err(|_| format_err!("the login is an id, or `all`"))?;
            identity.end_app_login(account, login, OPERATOR).await?;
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
