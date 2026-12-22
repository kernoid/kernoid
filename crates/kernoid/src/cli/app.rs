// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid app`, `kernoid project`: OpenID Connect clients and the projects they belong to (KPR 0001).

use kernoid_config::{Config, error};
use kernoid_passport::application::{ApplicationUpdate, ClientSecret, Kind as AppKind, NewApplication};
use uuid::Uuid;

use super::{OPERATOR, identity, oidc, read_password};

kernoid_base::commands! {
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

kernoid_base::commands! {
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
    }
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
    }
    Ok(())
}
