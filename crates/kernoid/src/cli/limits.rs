// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid limits`: how much a tenant and its accounts may send, and accounts whose sending is stopped (KPR 0021).

use std::sync::Arc;

use jiff::Timestamp;
use kernoid_accounts::limits::LimitScope;
use kernoid_config::{Config, bail, error};
use kernoid_server::{limits::standing, stores::Stores};
use uuid::Uuid;

use super::OPERATOR;

/// Blocks read at once.
const PAGE: u32 = 500;

kernoid_base::commands! {
    pub(crate) enum LimitsCommand {
        /// A tenant's limits and how they stand.
        List { tenant: Uuid },
        /// Set a limit as the installation: the tenant's administrators cannot change it.
        Set {
            tenant: Uuid,
            /// `mail.sent` or `mail.recipients_refused`.
            meter: String,
            /// `tenant`, `accounts` or an account's id.
            scope: String,
            /// At most this much, or `none` for no limit.
            most: String,
        },
        /// Remove a limit: the next wider one holds again.
        Remove { tenant: Uuid, meter: String, scope: String },
        /// The accounts of a tenant that may not send for now.
        Blocks { tenant: Uuid },
        /// Stop an account's sending.
        Block {
            account: Uuid,
            /// When it ends by itself (RFC 3339); without it, when it is lifted.
            #[arg(long)]
            until: Option<Timestamp>,
        },
        /// Let an account send again.
        Unblock { account: Uuid },
    }
}

fn shown(most: Option<u64>) -> String {
    most.map_or_else(|| "no limit".to_owned(), |most| most.to_string())
}

pub(crate) async fn run(config: &Arc<Config>, command: LimitsCommand) -> error::Result<()> {
    let stores = Stores::open(config.clone()).await?;
    let (limits, identity) = (stores.limits(), stores.identity());
    match command {
        LimitsCommand::List { tenant } => {
            for limit in standing(&identity, &limits, tenant).await? {
                let count = limit.usage.map_or_else(|| "-".to_owned(), |usage| usage.count.to_string());
                println!("{}\t{}\t{}\t{count}\t{}", limit.meter, limit.scope, shown(limit.most), limit.set_by);
            }
        }
        LimitsCommand::Set { tenant, meter, scope, most } => {
            let most = match most.as_str() {
                "none" => None,
                number => match number.parse() {
                    Ok(most) => Some(most),
                    Err(_) => bail!("{number} is neither a number nor `none`"),
                },
            };
            set(&identity, &limits, tenant, &meter, &scope, Some(most)).await?;
        }
        LimitsCommand::Remove { tenant, meter, scope } => {
            set(&identity, &limits, tenant, &meter, &scope, None).await?;
        }
        LimitsCommand::Blocks { tenant } => {
            let within = LimitScope::Tenant.key(tenant);
            let mut last: Option<(String, String)> = None;
            loop {
                let after = last.as_ref().map(|(meter, scope)| (meter.as_str(), scope.as_str()));
                let blocks = limits.limits.blocks(&within, after, PAGE).await?;
                for block in &blocks {
                    let until = block.until.map_or_else(|| "lifted".to_owned(), |until| until.to_string());
                    let account = block.scope.trim_start_matches("account:");
                    println!("{account}\t{}\tsince {}\tuntil {until}\t{}", block.meter, block.set_at, block.reason);
                }
                match blocks.last() {
                    Some(block) if blocks.len() == PAGE as usize => {
                        last = Some((block.meter.clone(), block.scope.clone()));
                    }
                    _ => break,
                }
            }
        }
        LimitsCommand::Block { account, until } => identity.block_sending(account, until, OPERATOR).await?,
        LimitsCommand::Unblock { account } => identity.unblock_sending(account, OPERATOR).await?,
    }
    Ok(())
}

async fn set(
    identity: &kernoid_accounts::Identity,
    limits: &kernoid_server::limits::InstallationLimits,
    tenant: Uuid,
    meter: &str,
    scope: &str,
    most: Option<Option<u64>>,
) -> error::Result<()> {
    let scope: LimitScope = scope.parse()?;
    if let LimitScope::Account(account) = scope
        && identity.account(account).await?.tenant != tenant
    {
        bail!("{account} is not an account of this tenant");
    }
    Ok(identity.set_limit(tenant, (meter, scope), most, limits.defaults, true, OPERATOR).await?)
}
