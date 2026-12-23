// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid files`: drives and grants (KPR 0005).

use std::sync::Arc;

use kernoid_accounts::account::AccountUpdate;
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
        /// One drive: its name, whether it is active, its quota.
        Drive { drive: Uuid },
        /// Change a drive; what is not given stays.
        UpdateDrive {
            drive: Uuid,
            #[arg(long)]
            name: Option<String>,
            #[arg(long, set)]
            active: Option<bool>,
        },
        /// Remove an empty drive with the grants on it.
        RemoveDrive {
            drive: Uuid,
            /// Also one that is not empty; what it holds is destroyed.
            #[arg(long)]
            with_content: bool,
        },
        /// The directories of a drive, to share them: no vaults, nothing in the trash.
        Directories { drive: Uuid },
        /// Make a directory in a drive; prints its id.
        AddDirectory {
            drive: Uuid,
            name: String,
            /// The directory to make it in; without, at the top.
            #[arg(long)]
            parent: Option<Uuid>,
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
            files.clear_removed(1000).await?;
        }
        FilesCommand::Directories { drive } => {
            // Of a drive alone: people's own stores are nobody else's.
            identity.drive(identity.account(drive).await?.tenant, drive).await?;
            for directory in files.directories(drive, None, i64::MAX).await? {
                let parent = directory.parent.map_or_else(|| "(top)".to_owned(), |parent| parent.to_string());
                println!("{}  {parent}  {}", directory.id, directory.name);
            }
        }
        FilesCommand::AddDirectory { drive, name, parent } => {
            let (tenant, id) = (identity.account(drive).await?.tenant, Uuid::now_v7());
            identity.add_directory(tenant, drive, id, OPERATOR, files.making(drive, id, parent, &name)).await?;
            println!("{id}");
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
            let tell = files.touching(account, node);
            identity.set_file_access_telling(account, node, grantee, &rights, OPERATOR, tell).await?;
        }
        FilesCommand::Revoke { account, grantee, node } => {
            let tenant = identity.account(account).await?.tenant;
            let grantee = identity.mail_grantee(tenant, &grantee).await?;
            let tell = files.touching(account, node);
            identity.remove_file_access_telling(account, node, grantee, OPERATOR, tell).await?;
        }
    }
    Ok(())
}
