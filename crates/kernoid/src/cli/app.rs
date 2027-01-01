// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid app`, `kernoid project`: OpenID Connect clients, SAML services and the projects they belong to (KPR 0001).

use std::collections::BTreeSet;

use kernoid_accounts::app_login::AppLogins;
use kernoid_config::Config;
use kernoid_passport::application::{ApplicationUpdate, ClientSecret, Kind as AppKind, NewApplication};
use kernoid_runtime::{error, error::Context as _, format_err};
use uuid::Uuid;

use super::{OPERATOR, PrincipalArgs, identity, oidc, read_password};

kernoid_runtime::commands! {
    pub(crate) enum AppCommand {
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
        /// Register a service that speaks SAML 2.0 in PROJECT, from its metadata; prints its id and what the service needs
        /// to know of the tenant.
        AddSaml {
            project: Uuid,
            #[arg(long)]
            name: String,
            /// A file with the service's metadata (XML); `-` reads standard input.
            #[arg(long)]
            metadata: std::path::PathBuf,
        },
        /// Print the SAML settings of an application as JSON.
        ShowSaml {
            application: Uuid,
        },
        /// Replace the SAML settings of an application by JSON as `show-saml` prints it.
        SetSaml {
            application: Uuid,
            /// `-` reads standard input.
            #[arg(long)]
            settings: std::path::PathBuf,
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
            #[arg(long = "redirect-uri", required)]
            redirect_uris: Vec<String>,
        },
        /// Replace the secret of a confidential application; prints the new one.
        NewSecret {
            application: Uuid,
            /// Take it from standard input instead of generating one: 32 to 256 random characters.
            #[arg(long)]
            secret_stdin: bool,
        },
        /// End every login of kernoid's own apps, or of another application, in INSTANCE: their tokens are gone at once and
        /// people log in again. Asks before it does. App passwords, with which mail programs log in, are not affected: see
        /// `kernoid account app-password`.
        EndLogins {
            instance: Uuid,
            /// Only of this tenant's accounts.
            #[arg(long)]
            tenant: Option<Uuid>,
            /// Another application than kernoid's own apps.
            #[arg(long)]
            application: Option<Uuid>,
            /// Of every application that is answered on the person's device (a private scheme, `localhost`, a loopback
            /// address), kernoid's own apps included.
            #[arg(long, conflicts = "application")]
            on_device: bool,
            /// Only count them.
            #[arg(long)]
            dry_run: bool,
            /// Do not ask.
            #[arg(long)]
            yes: bool,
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
            #[arg(long, set)]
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
}

kernoid_runtime::commands! {
    pub(crate) enum ProjectCommand {
        /// Create a project in TENANT; prints its id.
        Add {
            tenant: Uuid,
            #[arg(long)]
            name: String,
        },
        List {
            tenant: Uuid,
        },
        /// Add the role KEY to PROJECT, or change its name.
        SetRole {
            project: Uuid,
            key: String,
            #[arg(long)]
            name: String,
        },
        /// Who holds which role of PROJECT: accounts and groups, as they were given them.
        Authorizations {
            project: Uuid,
        },
        /// Give an account or group a role of PROJECT – for the tenant it belongs to.
        Authorize {
            project: Uuid,
            #[arg(flatten)]
            principal: PrincipalArgs,
            #[arg(long)]
            role: String,
        },
        /// Take a role of PROJECT back.
        Unauthorize {
            project: Uuid,
            #[arg(flatten)]
            principal: PrincipalArgs,
            #[arg(long)]
            role: String,
        },
    }
}

/// A file, or standard input for `-`.
fn text(path: &std::path::Path) -> error::Result<String> {
    if path.as_os_str() == "-" {
        return std::io::read_to_string(std::io::stdin()).context("reading standard input");
    }
    std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}

pub(super) async fn instance_of(config: &Config, id: Uuid) -> error::Result<kernoid_accounts::InstanceInfo> {
    let instances = identity(config).await?.instances().await?;
    instances.into_iter().find(|info| info.id == id).ok_or_else(|| format_err!("no such instance"))
}

fn chosen_secret(from_stdin: bool) -> error::Result<Option<ClientSecret>> {
    Ok(if from_stdin { Some(ClientSecret::new(&read_password("Client secret: ")?)?) } else { None })
}

pub(crate) async fn run(config: &Config, command: AppCommand) -> error::Result<()> {
    let oidc = oidc(config).await?;
    match command {
        AppCommand::Add { project, name, public, redirect_uris, post_logout_redirect_uris, secret_stdin } => {
            let kind = if public { AppKind::Public } else { AppKind::Confidential };
            let tenant = identity(config).await?.project(project).await?.tenant;
            let secret = chosen_secret(secret_stdin)?;
            let new =
                NewApplication { project, name, kind, redirect_uris, post_logout_redirect_uris, secret, saml: None };
            let (id, secret) = oidc.register_application(tenant, &new, OPERATOR).await?;
            println!("client_id:     {id}");
            if let Some(secret) = secret {
                println!("secret:        {secret}   (shown once)");
            }
        }
        AppCommand::AddSaml { project, name, metadata } => {
            let tenant = identity(config).await?.project(project).await?.tenant;
            let saml = oidc.read_saml_metadata(text(&metadata)?).await?;
            let new = NewApplication {
                project,
                name,
                kind: AppKind::Saml,
                redirect_uris: Vec::new(),
                post_logout_redirect_uris: Vec::new(),
                secret: None,
                saml: Some(saml),
            };
            let (id, _) = oidc.register_application(tenant, &new, OPERATOR).await?;
            let instance = instance_of(config, oidc.application(id).await?.instance).await?;
            let idp = oidc.saml_idp(&instance, tenant);
            println!("application:   {id}");
            println!("entity ID:     {}   (also the address of the metadata)", idp.entity_id);
            println!("sign-on:       {}", idp.sso_url);
            println!("logout:        {}", idp.slo_url);
        }
        AppCommand::ShowSaml { application } => {
            let saml = oidc.application(application).await?.saml;
            let saml = saml.ok_or_else(|| format_err!("this application does not speak SAML"))?;
            println!("{}", serde_json::to_string_pretty(&saml)?);
        }
        AppCommand::SetSaml { application, settings } => {
            let saml = serde_json::from_str(&text(&settings)?).context("reading the settings")?;
            let change = ApplicationUpdate { saml: Some(saml), ..ApplicationUpdate::default() };
            oidc.update_application(application, &change, OPERATOR).await?;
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
                println!("secret:        {secret}   (shown once)");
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
        AppCommand::EndLogins { instance, tenant, application, on_device, dry_run, yes } => {
            let applications = match application {
                Some(application) => vec![(application, oidc.application(application).await?.name)],
                None if on_device => oidc.applications_on_devices(instance).await?,
                None => {
                    let own = oidc.apps_client(instance).await?;
                    let own = own.ok_or_else(|| format_err!("the instance has no client of kernoid's own apps"))?;
                    vec![(own, oidc.application(own).await?.name)]
                }
            };
            end_logins(config, (instance, tenant), &applications, dry_run, yes).await?;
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

async fn end_logins(
    config: &Config,
    (instance, tenant): (Uuid, Option<Uuid>),
    applications: &[(Uuid, String)],
    dry_run: bool,
    yes: bool,
) -> error::Result<()> {
    let identity = identity(config).await?;
    let of = identity.instances().await?.into_iter().find(|known| known.id == instance);
    let of = of.ok_or_else(|| format_err!("no such instance"))?;
    if let Some(tenant) = tenant {
        // Refused if it is not one of the instance.
        identity.tenant(instance, tenant).await?;
    }
    let place = if tenant.is_some() { "the tenant" } else { of.name.as_str() };
    for (application, name) in applications {
        let which =
            AppLogins { instance: Some(instance), tenant, application: Some(*application), ..AppLogins::default() };
        let logins = identity.find_app_logins(which).await?;
        let accounts = logins.iter().map(|login| login.account).collect::<BTreeSet<_>>().len();
        println!("{name}: {} logins of {accounts} accounts in {place}", logins.len());
    }
    if dry_run {
        return Ok(());
    }
    if !yes && !agreed("End them? They log in again. [y/N] ")? {
        println!("Nothing was ended.");
        return Ok(());
    }
    for (application, name) in applications {
        let ended = identity.end_logins_of_application(instance, tenant, *application, OPERATOR).await?;
        println!("{name}: ended {} logins of {} accounts.", ended.logins, ended.accounts);
    }
    Ok(())
}

/// Asks on the terminal; a script says `--yes` instead.
fn agreed(question: &str) -> error::Result<bool> {
    use std::io::{IsTerminal as _, Write as _};
    if !std::io::stdin().is_terminal() {
        return Err(format_err!("not a terminal to ask on: say --yes, or --dry-run to count"));
    }
    print!("{question}");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes"))
}

pub(crate) async fn project(config: &Config, command: ProjectCommand) -> error::Result<()> {
    let identity = identity(config).await?;
    match command {
        ProjectCommand::Add { tenant, name } => println!("{}", identity.add_project(tenant, &name, OPERATOR).await?),
        ProjectCommand::List { tenant } => {
            for project in identity.projects(tenant).await? {
                let roles: Vec<_> = project.roles.iter().map(|role| role.key.as_str()).collect();
                println!("{}  {}  roles: {}", project.id, project.name, roles.join(" "));
            }
        }
        ProjectCommand::SetRole { project, key, name } => {
            let info = identity.project(project).await?;
            let group = info.roles.into_iter().find(|role| role.key == key).and_then(|role| role.group);
            identity.set_project_role(info.tenant, project, &key, &name, group.as_deref(), OPERATOR).await?;
        }
        ProjectCommand::Authorizations { project } => {
            identity.project(project).await?;
            for held in identity.project_authorizations(project, None).await? {
                let (kind, id) = (held.principal.kind(), held.principal.id());
                println!("{:<24}  {kind:<7}  {id}  tenant: {}", held.role, held.tenant);
            }
        }
        ProjectCommand::Authorize { project, principal, role } => {
            let holder = principal.principal();
            let tenant = identity.principal_tenant(holder).await?;
            identity.grant_project_role(tenant, project, holder, &role, OPERATOR).await?;
        }
        ProjectCommand::Unauthorize { project, principal, role } => {
            let holder = principal.principal();
            let tenant = identity.principal_tenant(holder).await?;
            identity.revoke_project_role(tenant, project, holder, &role, OPERATOR).await?;
        }
    }
    Ok(())
}
