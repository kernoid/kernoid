// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid collections`: calendars, task lists and address books (KPR 0004).

use std::{path::PathBuf, sync::Arc};

use kernoid_config::{
    Config,
    error::{self, Context},
};
use kernoid_groupware::Side;
use kernoid_server::stores::Stores;
use uuid::Uuid;

use super::OPERATOR;

kernoid_base::commands! {
    pub(crate) enum CollectionCommand {
        /// An account's calendars, task lists and address books.
        List { account: Uuid },
        /// Who may use an account's calendars, task lists and address books (KPR 0004, 9 and 14).
        Access { account: Uuid },
        /// Grant a level on a calendar, task list or address book, replacing an earlier grant to the same grantee.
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
        /// Write a calendar or task list as iCalendar or an address book as vCard to standard output.
        Export { account: Uuid, collection: Uuid },
        /// Store the events and tasks of an iCalendar file, or the contacts of a vCard file (`-` for standard input); one with a UID
        /// that is there already is replaced.
        Import { account: Uuid, collection: Uuid, file: PathBuf },
    }
}

pub(crate) async fn run(config: &Arc<Config>, command: CollectionCommand) -> error::Result<()> {
    let stores = Stores::open(config.clone()).await?;
    let (identity, groupware) = (stores.identity(), stores.groupware());
    match command {
        CollectionCommand::List { account } => {
            for calendar in groupware.calendars(account).await? {
                let kind = match (calendar.takes(Side::Events), calendar.takes(Side::Tasks)) {
                    (true, true) => "calendar and task list",
                    (false, true) => "task list",
                    _ => "calendar",
                };
                let default = if calendar.is_default || calendar.is_default_tasks { "  default" } else { "" };
                println!("{}  {kind:<11}  {}{default}", calendar.id, calendar.name);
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
            let contents = kernoid_groupware::Contents::Within(u64::MAX);
            let text = if groupware.calendar(account, collection).await.is_ok() {
                groupware.export_calendar(kernoid_groupware::Viewer::owner(account), collection, contents).await?
            } else {
                groupware.export_addressbook(account, collection, contents).await?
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
                groupware.import_calendar(kernoid_groupware::Viewer::owner(account), collection, &text).await?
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
