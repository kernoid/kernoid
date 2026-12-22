// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid files`: drives and grants (KPR 0005).

use std::sync::Arc;

use kernoid_config::{Config, error};
use kernoid_server::stores::Stores;
use uuid::Uuid;

use super::OPERATOR;

kernoid_base::commands! {
    pub(crate) enum FilesCommand {
        /// The drives of a tenant: file stores that belong to the tenant, not to a person.
        Drives { tenant: Uuid },
        /// Create a drive of a tenant; prints its id. People reach it through grants (`kernoid files grant`).
        AddDrive {
            tenant: Uuid,
            #[arg(long)]
            name: String,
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
}

pub(crate) async fn run(config: &Arc<Config>, command: FilesCommand) -> error::Result<()> {
    let stores = Stores::open(config.clone()).await?;
    let (identity, files) = (stores.identity(), stores.files());
    match command {
        FilesCommand::Drives { tenant } => {
            for drive in identity.drives(tenant).await? {
                let state = if drive.active { "" } else { "  (deactivated)" };
                println!("{}  {}{state}", drive.id, drive.name);
            }
        }
        FilesCommand::AddDrive { tenant, name } => println!("{}", identity.add_drive(tenant, &name, OPERATOR).await?),
        FilesCommand::Access { account } => {
            for grant in identity.file_access(account, None).await? {
                let node = grant.node.map_or_else(|| "(all)".to_owned(), |node| node.to_string());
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
