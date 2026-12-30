// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid scim-target`: the services a tenant's people and groups are put into over SCIM 2.0 (KPR 0023, 9).

use kernoid_accounts::{attributes::Source, page::Page};
use kernoid_config::Config;
use kernoid_passport::{
    Oidc,
    provisioning::{
        Mapping, Provisioning, default_mapping,
        preview::Changes,
        settings::{Removal, TargetInfo, TargetLogin, TargetSettings, TargetUpdate},
    },
};
use kernoid_runtime::error::{self, Context};
use uuid::Uuid;

use super::{OPERATOR, PrincipalArgs, oidc, read_password};

kernoid_runtime::commands! {
    pub(crate) enum ScimTargetCommand {
        /// The connected services of a tenant.
        List {
            tenant: Uuid,
        },
        /// One connected service: its settings, and how it fares.
        Show {
            target: Uuid,
        },
        /// Connect a service, as a draft; prints its id. The token, password or client secret is read from standard input.
        Add {
            tenant: Uuid,
            name: String,
            /// Where the service has its SCIM resources, without /Users; HTTPS, to a public address.
            url: String,
            /// Log in with a password (HTTP Basic) as this user.
            #[arg(long)]
            user: Option<String>,
            /// Log in with OAuth 2.0 client credentials as this client; needs --token-url.
            #[arg(long)]
            client_id: Option<String>,
            /// Where access tokens are given.
            #[arg(long)]
            token_url: Option<String>,
            /// The scopes to ask for, with spaces between them.
            #[arg(long)]
            scope: Option<String>,
            /// Every person of the tenant goes there, not only the accounts and groups named for it.
            #[arg(long)]
            everyone: bool,
            /// Delete accounts there that no longer belong there, instead of deactivating them.
            #[arg(long)]
            delete: bool,
            /// Take over accounts and groups that are there already under the same name.
            #[arg(long)]
            adopt: bool,
            /// More removals at once than this, and than a tenth of the accounts there, wait for a confirmation.
            #[arg(long, default = "10")]
            removal_limit: u32,
            /// What the service is told: attribute=source, or attribute=fixed:text; repeat for several. Left out: the
            /// display name, the given and family name, and the e-mail address.
            #[arg(long = "map")]
            mapping: Vec<String>,
        },
        /// Change a connected service; what is left out stays. Another address needs the secret with it (--secret).
        Set {
            target: Uuid,
            #[arg(long)]
            name: Option<String>,
            /// Also switches the service off until the next preview.
            #[arg(long)]
            url: Option<String>,
            /// Read a new token, password or client secret from standard input.
            #[arg(long)]
            secret: bool,
            /// true or false.
            #[arg(long)]
            everyone: Option<bool>,
            /// true or false.
            #[arg(long)]
            delete: Option<bool>,
            /// true or false.
            #[arg(long)]
            adopt: Option<bool>,
            #[arg(long)]
            removal_limit: Option<u32>,
            /// attribute=source, or attribute=fixed:text; repeat for several. They replace the earlier ones.
            #[arg(long = "map")]
            mapping: Vec<String>,
        },
        /// Who is named for a connected service.
        Assignments {
            target: Uuid,
        },
        /// Name an account, or the members of a group, for a connected service.
        Assign {
            target: Uuid,
            #[arg(flatten)]
            principal: PrincipalArgs,
            /// The group itself goes there, too.
            #[arg(long)]
            as_group: bool,
        },
        /// Take an account or a group from a connected service.
        Unassign {
            target: Uuid,
            #[arg(flatten)]
            principal: PrincipalArgs,
        },
        /// Have the worker find out what switching the service on would do; without --start, print what it found.
        Preview {
            target: Uuid,
            #[arg(long)]
            start: bool,
        },
        /// Switch a connected service on; needs a preview of its present settings, no older than a day.
        Activate {
            target: Uuid,
        },
        /// Switch a connected service off: nothing is sent any more, and nobody is removed there.
        Deactivate {
            target: Uuid,
        },
        /// Compare the service with what should be there, and try again what failed; the worker does it.
        Reconcile {
            target: Uuid,
        },
        /// Let a service that is held remove the accounts that no longer belong there.
        ConfirmRemovals {
            target: Uuid,
            /// How many accounts may be removed, at most; `show` says how many wait.
            accounts: u32,
        },
        /// The accounts and groups kept at a connected service, and how each fares.
        Objects {
            target: Uuid,
            /// Only the ones in this state: waiting, synced, failed, conflict.
            #[arg(long)]
            state: Option<String>,
            #[arg(long, default = "50")]
            limit: u32,
        },
        /// Forget a connected service; the accounts there stay as they are.
        Remove {
            target: Uuid,
        },
    }
}

pub(crate) async fn run(config: &Config, command: ScimTargetCommand) -> error::Result<()> {
    let oidc = &oidc(config).await?;
    match command {
        ScimTargetCommand::List { tenant } => {
            for service in oidc.scim_targets(tenant).await? {
                println!(
                    "{}  {:<7}  {}  {}",
                    service.id,
                    service.state.as_str(),
                    service.settings.name,
                    service.settings.base_url
                );
            }
        }
        ScimTargetCommand::Show { target } => show(&known(oidc, target).await?),
        ScimTargetCommand::Add {
            tenant,
            name,
            url,
            user,
            client_id,
            token_url,
            scope,
            everyone,
            delete,
            adopt,
            removal_limit,
            mapping,
        } => {
            let settings = TargetSettings {
                name,
                base_url: url,
                login: login(user, client_id, token_url, scope)?,
                everyone,
                removal: removal(delete),
                adopt,
                mapping: if mapping.is_empty() { default_mapping() } else { maps(&mapping)? },
                removal_limit,
            };
            let secret = read_password("Secret: ")?;
            println!("{}", oidc.add_scim_target(tenant, &settings, &secret, OPERATOR).await?);
        }
        ScimTargetCommand::Set { target, name, url, secret, everyone, delete, adopt, removal_limit, mapping } => {
            let tenant = known(oidc, target).await?.tenant;
            let update = TargetUpdate {
                name,
                base_url: url,
                login: None,
                secret: if secret { Some(read_password("Secret: ")?) } else { None },
                everyone,
                removal: delete.map(removal),
                adopt,
                mapping: if mapping.is_empty() { None } else { Some(maps(&mapping)?) },
                removal_limit,
            };
            oidc.change_scim_target(tenant, target, &update, OPERATOR).await?;
        }
        ScimTargetCommand::Assignments { target } => {
            known(oidc, target).await?;
            for one in oidc.scim_target_assignments(target).await? {
                let group = if one.as_group { "  with the group itself" } else { "" };
                println!("{:<7}  {}  {}{group}", one.principal.kind(), one.principal.id(), one.name);
            }
        }
        ScimTargetCommand::Assign { target, principal, as_group } => {
            let tenant = known(oidc, target).await?.tenant;
            oidc.assign_scim_target(tenant, target, principal.principal(), as_group, OPERATOR).await?;
        }
        ScimTargetCommand::Unassign { target, principal } => {
            let tenant = known(oidc, target).await?.tenant;
            oidc.unassign_scim_target(tenant, target, principal.principal(), OPERATOR).await?;
        }
        ScimTargetCommand::Preview { target, start } => {
            known(oidc, target).await?;
            if start {
                return Ok(Provisioning::new(oidc.clone()).ask_preview(target).await?);
            }
            let preview = oidc.scim_target_preview(target).await?.context("there is no preview yet: --start")?;
            let current = if preview.current { "" } else { "  (outdated)" };
            println!("{}  {}{current}", preview.state, preview.started_at);
            if let Some(error) = preview.error {
                println!("failed: {error}");
            }
            if let Some(found) = preview.result {
                changes("accounts", &found.accounts);
                changes("groups", &found.groups);
                println!("accounts there that are not kernoid's: {}", found.foreign_accounts);
            }
        }
        ScimTargetCommand::Activate { target } => switch(oidc, target, true).await?,
        ScimTargetCommand::Deactivate { target } => switch(oidc, target, false).await?,
        ScimTargetCommand::Reconcile { target } => {
            known(oidc, target).await?;
            let asked = Provisioning::new(oidc.clone()).ask_reconciliation(target).await?;
            kernoid_runtime::ensure!(asked, "the service is not switched on");
        }
        ScimTargetCommand::ConfirmRemovals { target, accounts } => {
            let tenant = known(oidc, target).await?.tenant;
            oidc.confirm_scim_removals(tenant, target, accounts, OPERATOR).await?;
        }
        ScimTargetCommand::Objects { target, state, limit } => {
            known(oidc, target).await?;
            let page = Page::new(Some(limit), None)?;
            for one in oidc.scim_target_objects(target, state.as_deref(), &page).await?.items {
                let why = match (one.status, one.error) {
                    (Some(status), Some(error)) => format!("  {status} {error}"),
                    (Some(status), None) => format!("  {status}"),
                    (None, Some(error)) => format!("  {error}"),
                    (None, None) => String::new(),
                };
                println!("{:<7}  {}  {:<8}  {}{why}", one.object.kind(), one.object.id(), one.state, one.name);
            }
        }
        ScimTargetCommand::Remove { target } => {
            let tenant = known(oidc, target).await?.tenant;
            oidc.remove_scim_target(tenant, target, OPERATOR).await?;
        }
    }
    Ok(())
}

async fn known(oidc: &Oidc, target: Uuid) -> error::Result<TargetInfo> {
    oidc.known_scim_target(target).await?.context("no such connected service")
}

async fn switch(oidc: &Oidc, target: Uuid, on: bool) -> error::Result<()> {
    let tenant = known(oidc, target).await?.tenant;
    Ok(oidc.switch_scim_target(tenant, target, on, OPERATOR).await?)
}

fn removal(delete: bool) -> Removal {
    if delete { Removal::Delete } else { Removal::Deactivate }
}

fn login(
    user: Option<String>,
    client_id: Option<String>,
    token_url: Option<String>,
    scope: Option<String>,
) -> error::Result<TargetLogin> {
    match (user, client_id, token_url) {
        (None, Some(client_id), Some(token_url)) => Ok(TargetLogin::OAuth { client_id, token_url, scope }),
        (user, None, None) if scope.is_none() => {
            Ok(user.map_or(TargetLogin::Bearer, |user| TargetLogin::Basic { user }))
        }
        _ => kernoid_runtime::bail!("either --user, or --client-id with --token-url, or neither for a bearer token"),
    }
}

/// `attribute=source`; an attribute's URN has colons, but no equals sign.
fn maps(given: &[String]) -> error::Result<Vec<Mapping>> {
    let one = |text: &String| {
        let (attribute, source) = text.split_once('=').context("a mapping is attribute=source")?;
        let (source, fixed) = source.split_once(':').map_or((source, None), |(source, text)| (source, Some(text)));
        Ok(Mapping { attribute: attribute.to_owned(), source: Source::parse(source, fixed)? })
    };
    given.iter().map(one).collect()
}

fn show(service: &TargetInfo) {
    let settings = &service.settings;
    println!("{}  {}", service.id, settings.name);
    println!("address: {}", settings.base_url);
    println!("login: {}", settings.login.as_str());
    println!("state: {}", service.state.as_str());
    println!("everyone: {}  adopt: {}  removal: {}", settings.everyone, settings.adopt, settings.removal.as_str());
    println!("removal limit: {}", settings.removal_limit);
    for Mapping { attribute, source } in &settings.mapping {
        let fixed = source.fixed().map(|text| format!(":{text}")).unwrap_or_default();
        println!("map: {attribute}={}{fixed}", source.as_str());
    }
    let counts = &service.counts;
    println!(
        "objects: {} synced, {} waiting, {} failed, {} in conflict",
        counts.synced, counts.waiting, counts.failed, counts.conflict
    );
    println!("accounts there: {}, to remove: {}", counts.present, counts.to_remove);
    if let Some(at) = service.last_success {
        println!("last success: {at}");
    }
    if let Some(at) = service.failing_since {
        let status = service.last_status.map(|status| format!(" {status}")).unwrap_or_default();
        println!("failing since: {at}{status} {}", service.last_error.as_deref().unwrap_or_default());
    }
}

fn changes(what: &str, found: &Changes) {
    println!(
        "{what}: {} to create, {} to take over, {} to change, {} unchanged, {} to deactivate, {} to delete, {} in \
         conflict, {} without a usable name",
        found.create.count,
        found.adopt.count,
        found.change.count,
        found.unchanged.count,
        found.deactivate.count,
        found.delete.count,
        found.conflict.count,
        found.unusable.count
    );
}
