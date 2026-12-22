// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid relay`: the end-to-end encrypted spaces of tenants (KPR 0010).

use std::sync::Arc;

use kernoid_config::{Config, bail, error};
use kernoid_server::stores::Stores;
use uuid::Uuid;

use super::OPERATOR;

kernoid_base::commands! {
    pub(crate) enum RelayCommand {
        /// The tenant's spaces on this relay, newest first.
        Spaces { tenant: Uuid },
        /// Remove a space of the tenant with everything it holds.
        Remove { tenant: Uuid, space: String },
        /// What the tenant's spaces may take together: shown, or set (`--bytes`; `--unlimited` for no limit).
        Quota {
            tenant: Uuid,
            #[arg(long)]
            bytes: Option<u64>,
            #[arg(long, conflicts = "bytes")]
            unlimited: bool,
        },
    }
}

pub(crate) async fn run(config: &Arc<Config>, command: RelayCommand) -> error::Result<()> {
    let stores = Stores::open(config.clone()).await?;
    let relay = stores.relay()?;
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
            let identity = stores.identity();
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
