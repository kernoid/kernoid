// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid mail`: mailboxes, import and export, Sieve scripts, grants, the queue (KPR 0002).

use std::{path::PathBuf, sync::Arc};

use kernoid_config::{
    Config,
    error::{self, Context},
};
use kernoid_server::stores::Stores;
use uuid::Uuid;

use super::{OPERATOR, read_input};

kernoid_base::commands! {
    pub(crate) enum MailCommand {
        /// An account's mailboxes with their counts.
        Mailboxes { account: Uuid },
        /// Store a message (RFC 5322, as a file, or `-` for standard input) in an account's mailbox – its inbox unless
        /// `--mailbox` names another.
        Import {
            account: Uuid,
            file: PathBuf,
            /// A mailbox id or a role (`inbox`, `archive`, …).
            #[arg(long)]
            mailbox: Option<String>,
        },
        /// Write every mailbox of an account into DIRECTORY as mbox, one file per mailbox, with the keywords.
        Export { account: Uuid, directory: PathBuf },
        /// Store the messages of an mbox file (`-` for standard input) in an account's mailbox – its inbox unless
        /// `--mailbox` names another – with their keywords.
        ImportMbox {
            account: Uuid,
            file: PathBuf,
            /// A mailbox id or a role (`inbox`, `archive`, …).
            #[arg(long)]
            mailbox: Option<String>,
        },
        /// Sieve scripts that file incoming mail.
        Sieve(SieveCommand),
        /// Who may use an account's mail (KPR 0002, 12.2).
        Access { account: Uuid },
        /// Grant access to an account's mail – the whole store, or one mailbox – replacing an earlier grant there.
        Grant {
            account: Uuid,
            /// An address of an account of the tenant, or `$` and a group's name.
            grantee: String,
            /// IMAP ACL rights (RFC 4314), letters of `lrswipkxtea`, e.g. `lrs` to read, `lrswite` to work in it.
            #[arg(long)]
            rights: String,
            /// One mailbox (its id or role) instead of the whole store.
            #[arg(long)]
            mailbox: Option<String>,
            /// The grantee may send from the account's addresses (whole store only).
            #[arg(long)]
            send_as: bool,
        },
        /// Remove a grant.
        Revoke {
            account: Uuid,
            grantee: String,
            #[arg(long)]
            mailbox: Option<String>,
        },
        /// The queue of outgoing mail: each recipient's state, newest first.
        Queue {
            #[arg(long, default = "100")]
            limit: i64,
        },
    }
}

kernoid_base::commands! {
    pub(crate) enum SieveCommand {
        /// An account's scripts; `*` marks the active one.
        List {
            account: Uuid,
        },
        /// Save a script from FILE (`-` for standard input), checked first; `--activate` makes it the one that runs.
        Put {
            account: Uuid,
            name: String,
            file: PathBuf,
            #[arg(long)]
            activate: bool,
        },
        /// Make NAME the script that runs.
        Activate {
            account: Uuid,
            name: String,
        },
        /// Run no script: mail goes to the inbox.
        Deactivate {
            account: Uuid,
        },
        Remove {
            account: Uuid,
            name: String,
        },
    }
}

pub(crate) async fn run(config: &Arc<Config>, command: MailCommand) -> error::Result<()> {
    let stores = Stores::open(config.clone()).await?;
    let (identity, mail) = (stores.identity(), stores.mail());
    // A mailbox by id or role.
    let mailbox_of = async |account: Uuid, value: Option<String>| -> error::Result<Option<Uuid>> {
        Ok(match value {
            None => None,
            Some(value) => Some(match kernoid_mail::Role::parse(&value) {
                Some(role) => mail.mailbox_with_role(account, role).await?,
                None => value.parse().context("a mailbox id or a role")?,
            }),
        })
    };
    match command {
        MailCommand::Access { account } => {
            for grant in identity.mail_access(account).await? {
                let scope = grant.object().map_or_else(|| "whole store".to_owned(), |mailbox| mailbox.to_string());
                let send_as = if grant.send_as { "  send as" } else { "" };
                println!("{}  {:<11}  {}  {scope}{send_as}", grant.grantee_name, grant.rights, grant.grantee.kind());
            }
        }
        MailCommand::Grant { account, grantee, rights, mailbox, send_as } => {
            let tenant = identity.account(account).await?.tenant;
            let grantee = identity.mail_grantee(tenant, &grantee).await?;
            let mailbox = mailbox_of(account, mailbox).await?;
            identity.set_mail_access(account, grantee, mailbox, &rights, send_as, OPERATOR).await?;
        }
        MailCommand::Revoke { account, grantee, mailbox } => {
            let tenant = identity.account(account).await?.tenant;
            let grantee = identity.mail_grantee(tenant, &grantee).await?;
            let mailbox = mailbox_of(account, mailbox).await?;
            identity.remove_mail_access(account, grantee, mailbox, OPERATOR).await?;
        }
        MailCommand::Export { account, directory } => {
            // Only for whoever exports: it is somebody's mail.
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder.create(&directory).with_context(|| format!("creating {}", directory.display()))?;
            let mailboxes = mail.mailboxes(account).await?;
            for mailbox in &mailboxes {
                // The path in the tree, `.`-separated, as the file name.
                let mut path = vec![mailbox.name.clone()];
                let mut parent = mailbox.parent_id;
                while let Some(id) = parent {
                    let Some(up) = mailboxes.iter().find(|m| m.id == id) else { break };
                    path.push(up.name.clone());
                    parent = up.parent_id;
                }
                path.reverse();
                let name: String =
                    path.join(".").chars().map(|c| if c == '/' || c.is_control() { '_' } else { c }).collect();
                let file = directory.join(format!("{name}.mbox"));
                let mut out = std::io::BufWriter::new(
                    create_private(&file).with_context(|| format!("creating {}", file.display()))?,
                );
                let entries = mail.mailbox_entries(account, mailbox.id).await?;
                for entry in &entries {
                    std::io::Write::write_all(&mut out, &mail.mbox_entry(account, entry).await?)?;
                }
                std::io::Write::flush(&mut out)?;
                println!("{}  {} emails", file.display(), entries.len());
            }
        }
        MailCommand::ImportMbox { account, file, mailbox } => {
            let target = match mailbox_of(account, mailbox).await? {
                Some(mailbox) => mailbox,
                None => mail.mailbox_with_role(account, kernoid_mail::Role::Inbox).await?,
            };
            let data = read_input(&file)?;
            let done = mail.import_mbox(account, target, &data).await?;
            println!("{} imported, {} refused", done.imported, done.failed);
        }
        MailCommand::Mailboxes { account } => {
            for mailbox in mail.mailboxes(account).await? {
                let role = mailbox.role.map_or("", kernoid_mail::Role::as_str);
                println!(
                    "{}  {role:<8}  {:>6} emails  {:>6} unread  {}",
                    mailbox.id, mailbox.total_emails, mailbox.unread_emails, mailbox.name
                );
            }
        }
        MailCommand::Import { account, file, mailbox } => {
            let target = match mailbox {
                None => mail.mailbox_with_role(account, kernoid_mail::Role::Inbox).await?,
                Some(value) => match kernoid_mail::Role::parse(&value) {
                    Some(role) => mail.mailbox_with_role(account, role).await?,
                    None => value.parse().context("a mailbox id or a role")?,
                },
            };
            let raw = read_input(&file)?;
            let email = kernoid_mail::NewEmail { mailbox_ids: vec![target], ..kernoid_mail::NewEmail::default() };
            let imported = mail.import_email(account, bytes::Bytes::from(raw), email).await?;
            println!("{} (thread {})", imported.id, imported.thread_id);
        }
        MailCommand::Queue { limit } => {
            for recipient in mail.queue(limit).await? {
                println!(
                    "{}  {:<9} {:>2} tries  next {}  {}{}",
                    recipient.message,
                    recipient.status,
                    recipient.attempts,
                    recipient.next_attempt_at.strftime("%Y-%m-%d %H:%M"),
                    recipient.address,
                    recipient.last_error.map(|error| format!("  – {error}")).unwrap_or_default(),
                );
            }
        }
        MailCommand::Sieve(command) => match command {
            SieveCommand::List { account } => {
                for script in mail.sieve_scripts(account).await? {
                    println!("{} {}", if script.active { "*" } else { " " }, script.name);
                }
            }
            SieveCommand::Put { account, name, file, activate } => {
                let content = String::from_utf8(read_input(&file)?).context("a script is UTF-8")?;
                mail.put_sieve_script(account, &name, &content, activate).await?;
            }
            SieveCommand::Activate { account, name } => mail.activate_sieve_script(account, Some(&name)).await?,
            SieveCommand::Deactivate { account } => mail.activate_sieve_script(account, None).await?,
            SieveCommand::Remove { account, name } => mail.remove_sieve_script(account, &name).await?,
        },
    }
    Ok(())
}

/// A file only its owner reads, also where one was before.
fn create_private(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(path)?;
    #[cfg(unix)]
    file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    Ok(file)
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn exports_are_for_their_owner_only() {
        let path = std::env::temp_dir().join(format!("kernoid-export-{}", uuid::Uuid::now_v7()));
        std::fs::write(&path, "before").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        super::create_private(&path).unwrap();
        let found = std::fs::metadata(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!((found.permissions().mode() & 0o777, found.len()), (0o600, 0));
    }
}
