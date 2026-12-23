// SPDX-License-Identifier: AGPL-3.0-or-later
//! Calendars and contacts as a holder of personal data (KPR 0020, 3): the person's own collections with everything in
//! them, whoever they were shared with, and the notices about them; and what the person keeps for themselves about the
//! task lists and tasks of others (KPR 0004, 14). What the person wrote into the calendars and task lists of others, and
//! invitations and address-book entries that name them there, are those others'.
//!
//! Everything goes by collection, not by what a collection holds, so that a kind of collection added later goes with
//! its table: task lists are calendars, tasks their events, and what others keep about them goes with the rows.

use futures_util::StreamExt as _;
use kernoid_codec::percent::{self, NOT_UNRESERVED};
use kernoid_pim::Property;
use kernoid_privacy::{
    archive::Paths,
    holder::{ArchiveWriter, BoxFuture, DataKind, Erased, Holder, HolderError, Location, Scope, Subject},
};
use kernoid_store::{
    garbage,
    subject::{person, uuids},
};
use serde_json::json;
use uuid::Uuid;

use crate::{
    Groupware, Viewer,
    attachments::{self, Attachment},
};

/// The kinds of data of this store.
pub const CALENDARS: &str = "calendars";
pub const CONTACTS: &str = "contacts";

/// Calendars and contacts as a [`Holder`].
#[derive(Debug, Clone)]
pub struct GroupwareHolder {
    groupware: Groupware,
}

fn failed(error: impl std::fmt::Display) -> HolderError {
    HolderError::new(error)
}

/// How many bytes of pictures an address book's file has in it: programs read those, and few read files beside it.
const PICTURES_WITHIN: u64 = 16 * 1024 * 1024;

/// The attachments of an archive with their paths.
type Files = std::collections::BTreeMap<Uuid, (Attachment, String)>;

impl GroupwareHolder {
    pub fn new(groupware: Groupware) -> Self {
        Self { groupware }
    }

    async fn erase_collections(&self, account: Uuid, calendars: bool, contacts: bool) -> crate::Result<()> {
        let mut tx = self.groupware.pool().begin().await?;
        if calendars {
            // About the lists and tasks of others, which stay as they are – also without a store of one's own.
            sqlx::query!("DELETE FROM task_notifications WHERE recipient = $1", account).execute(&mut *tx).await?;
            sqlx::query!("DELETE FROM task_personal WHERE account_id = $1", account).execute(&mut *tx).await?;
            sqlx::query!("DELETE FROM tasklist_personal WHERE account_id = $1", account).execute(&mut *tx).await?;
            // Changes nobody else is told of.
            sqlx::query!("DELETE FROM groupware_changes WHERE only_for = $1", account).execute(&mut *tx).await?;
        }
        // The row every change of the store takes first; none: there is no store.
        let locked = sqlx::query!("SELECT tenant_id FROM mail_accounts WHERE account_id = $1 FOR UPDATE", account)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(locked) = locked else { return Ok(tx.commit().await?) };
        if calendars {
            sqlx::query!("DELETE FROM task_notifications WHERE account_id = $1", account).execute(&mut *tx).await?;
            sqlx::query!("DELETE FROM calendar_notifications WHERE account_id = $1", account).execute(&mut *tx).await?;
            sqlx::query!("DELETE FROM calendar_events WHERE account_id = $1", account).execute(&mut *tx).await?;
            sqlx::query!(
                "DELETE FROM collection_keys WHERE collection_id IN (SELECT id FROM calendars WHERE account_id = $1)",
                account
            )
            .execute(&mut *tx)
            .await?;
            sqlx::query!(
                "DELETE FROM sealed_items WHERE account_id = $1
                   AND collection_id IN (SELECT id FROM calendars WHERE account_id = $1)",
                account
            )
            .execute(&mut *tx)
            .await?;
            sqlx::query!(
                "DELETE FROM groupware_changes WHERE account_id = $1 AND object_type NOT IN ('addressbook', 'contact')",
                account
            )
            .execute(&mut *tx)
            .await?;
            sqlx::query!("DELETE FROM calendars WHERE account_id = $1", account).execute(&mut *tx).await?;
        }
        if contacts {
            sqlx::query!("DELETE FROM contacts WHERE account_id = $1", account).execute(&mut *tx).await?;
            sqlx::query!(
                "DELETE FROM collection_keys
                 WHERE collection_id IN (SELECT id FROM addressbooks WHERE account_id = $1)",
                account
            )
            .execute(&mut *tx)
            .await?;
            sqlx::query!(
                "DELETE FROM sealed_items WHERE account_id = $1
                   AND collection_id IN (SELECT id FROM addressbooks WHERE account_id = $1)",
                account
            )
            .execute(&mut *tx)
            .await?;
            sqlx::query!(
                "DELETE FROM groupware_changes WHERE account_id = $1 AND object_type IN ('addressbook', 'contact')",
                account
            )
            .execute(&mut *tx)
            .await?;
            sqlx::query!("DELETE FROM addressbooks WHERE account_id = $1", account).execute(&mut *tx).await?;
        }
        // What was attached goes with the last object that named it, whoever shares it keeps it, and what was stored
        // for an object that never came goes too.
        let tenant = locked.tenant_id;
        let freed = attachments::release(&mut tx, tenant, account, None).await?;
        sqlx::query!("DELETE FROM groupware_blobs WHERE account_id = $1 AND staged_by IS NOT NULL", account)
            .execute(&mut *tx)
            .await?;
        garbage::sooner(&mut tx, tenant, &format!("groupware/{account}/")).await?;
        sqlx::query!(
            "UPDATE mail_accounts SET used_bytes = greatest(used_bytes - $2, 0) WHERE account_id = $1",
            account,
            freed,
        )
        .execute(&mut *tx)
        .await?;
        // With the last collection the store ends; the mail store's row stays until its holder is done.
        sqlx::query!(
            "DELETE FROM groupware_accounts WHERE account_id = $1
               AND NOT EXISTS (SELECT 1 FROM calendars WHERE account_id = $1)
               AND NOT EXISTS (SELECT 1 FROM addressbooks WHERE account_id = $1)",
            account
        )
        .execute(&mut *tx)
        .await?;
        Ok(tx.commit().await?)
    }

    /// What the person keeps for themselves about the lists and tasks of others.
    async fn export_personal(&self, account: Uuid, out: &mut dyn ArchiveWriter) -> Result<(), HolderError> {
        let lists: Vec<_> = self
            .groupware
            .personal_lists(account)
            .await
            .map_err(failed)?
            .into_iter()
            .map(|(list, subscribed, own)| json!({ "list": list, "subscribed": subscribed, "own": own }))
            .collect();
        if !lists.is_empty() {
            let bytes = serde_json::to_vec_pretty(&lists).map_err(failed)?;
            out.entry("shared_task_lists.json", &bytes).map_err(failed)?;
        }
        for (task, text) in self.groupware.personal_tasks(account).await.map_err(failed)? {
            out.entry(&format!("shared_tasks/{task}.ics"), text.as_bytes()).map_err(failed)?;
        }
        out.ready().await;
        Ok(())
    }

    async fn export_collections(&self, account: Uuid, out: &mut dyn ArchiveWriter) -> Result<(), HolderError> {
        self.export_personal(account, out).await?;
        // Asked first: reading a store makes it.
        let there = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM groupware_accounts WHERE account_id = $1) AS "there!""#,
            account
        )
        .fetch_one(self.groupware.pool())
        .await
        .map_err(failed)?;
        if !there {
            return Ok(());
        }
        let mut paths = Paths::default();
        let mut listed = Vec::new();
        let mut files = Files::new();
        for calendar in self.groupware.calendars(account).await.map_err(failed)? {
            let path = if calendar.collection_key.is_some() {
                self.export_sealed(account, calendar.id, &mut paths, &calendar.name, out).await?
            } else {
                let path = paths.take("calendars", &calendar.name, ".ics");
                let text = self.groupware.calendar_text(Viewer::owner(account), calendar.id).await.map_err(failed)?;
                let text = self.with_files(account, text, 0, &mut paths, &mut files).await?;
                out.entry(&path, text.as_bytes()).map_err(failed)?;
                path
            };
            out.ready().await;
            listed.push(json!({
                "path": path,
                "type": "calendar",
                "name": calendar.name,
                "description": calendar.description,
                "color": calendar.color,
                "time_zone": calendar.timezone,
                "components": calendar.components,
                "encrypted": calendar.collection_key.is_some(),
            }));
        }
        for book in self.groupware.addressbooks(account).await.map_err(failed)? {
            let path = if book.collection_key.is_some() {
                self.export_sealed(account, book.id, &mut paths, &book.name, out).await?
            } else {
                let path = paths.take("contacts", &book.name, ".vcf");
                let text = self.groupware.addressbook_text(account, book.id).await.map_err(failed)?;
                let text = self.with_files(account, text, PICTURES_WITHIN, &mut paths, &mut files).await?;
                out.entry(&path, text.as_bytes()).map_err(failed)?;
                path
            };
            out.ready().await;
            listed.push(json!({
                "path": path,
                "type": "addressbook",
                "name": book.name,
                "description": book.description,
                "encrypted": book.collection_key.is_some(),
            }));
        }
        for (attachment, path) in files.values() {
            let error = self.export_attachment(attachment, path, out).await?;
            listed.push(json!({
                "path": path,
                "type": "attachment",
                "media_type": attachment.media_type,
                "size": attachment.size,
                "error": error,
            }));
        }
        let bytes = serde_json::to_vec_pretty(&listed).map_err(failed)?;
        out.entry("collections.json", &bytes).map_err(failed)
    }

    /// A collection's file with its attachments as files beside it, named by their paths from there; contents up to
    /// `within` bytes in all are in it.
    async fn with_files(
        &self,
        account: Uuid,
        text: String,
        mut within: u64,
        paths: &mut Paths,
        files: &mut Files,
    ) -> Result<String, HolderError> {
        let named = |property: &mut Property, attachment: &Attachment| {
            let (_, path) = files.entry(attachment.id).or_insert_with(|| {
                let title = property.param("FILENAME").unwrap_or("attachment");
                let (name, extension) = match title.rfind('.') {
                    Some(dot) if dot > 0 && title.len() - dot <= 12 => title.split_at(dot),
                    _ => (title, ""),
                };
                let extension: String = extension.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '.').collect();
                (attachment.clone(), paths.take("attachments", name, &extension))
            });
            let segments: Vec<String> = path.split('/').map(|part| percent::encode(part, &NOT_UNRESERVED)).collect();
            property.value = format!("../{}", segments.join("/"));
        };
        self.groupware.given_out(account, text, &mut within, named).await.map_err(failed)
    }

    /// The content of an attachment, piece by piece; why it could not be read, if it could not.
    async fn export_attachment(
        &self,
        attachment: &Attachment,
        path: &str,
        out: &mut dyn ArchiveWriter,
    ) -> Result<Option<String>, HolderError> {
        let mut parts = std::pin::pin!(self.groupware.read_attachment(attachment, 0, attachment.size));
        let mut error = None;
        out.start(path).map_err(failed)?;
        while let Some(part) = parts.next().await {
            match part {
                Ok(part) => {
                    out.push(&part).map_err(failed)?;
                    out.ready().await;
                }
                Err(cause) => {
                    error = Some(format!("incomplete: {cause}"));
                    break;
                }
            }
        }
        out.end().map_err(failed)?;
        out.ready().await;
        Ok(error)
    }

    /// The entries of an end-to-end encrypted collection, each as it is stored: ciphertext only the members can open.
    async fn export_sealed(
        &self,
        account: Uuid,
        collection: Uuid,
        paths: &mut Paths,
        name: &str,
        out: &mut dyn ArchiveWriter,
    ) -> Result<String, HolderError> {
        let directory = paths.take("encrypted", name, "");
        for item in self.groupware.sealed_items(account, collection).await.map_err(failed)? {
            out.entry(&format!("{directory}/{}", item.id), &item.data).map_err(failed)?;
            out.ready().await;
        }
        Ok(directory)
    }
}

impl Holder for GroupwareHolder {
    fn name(&self) -> &str {
        "groupware"
    }

    fn inventory(&self) -> Vec<DataKind> {
        let kind = |kind: &str, purpose: &str| DataKind {
            kind: kind.into(),
            purpose: purpose.into(),
            basis: "the use of the service".into(),
            location: Location::Server,
            retention: "until the person deletes them".into(),
        };
        vec![
            kind(CALENDARS, "keeping the person's calendars, events and tasks, and inviting to them"),
            kind(CONTACTS, "keeping the person's address books"),
        ]
    }

    /// Calendars, task lists and address books with their entries.
    fn objects<'a>(
        &'a self,
        subject: &'a Subject,
        ids: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<(String, String)>, HolderError>> {
        Box::pin(async move {
            let person = person(self.groupware.pool(), subject).await?;
            let theirs = sqlx::query!(
                r#"SELECT id AS "id!", true AS "calendars!" FROM calendars WHERE account_id = $1 AND id = ANY($2)
                   UNION SELECT id, true FROM calendar_events WHERE account_id = $1 AND id = ANY($2)
                   UNION SELECT id, false FROM addressbooks WHERE account_id = $1 AND id = ANY($2)
                   UNION SELECT id, false FROM contacts WHERE account_id = $1 AND id = ANY($2)
                   UNION SELECT s.id, EXISTS (SELECT 1 FROM calendars c WHERE c.id = s.collection_id)
                         FROM sealed_items s WHERE s.account_id = $1 AND s.id = ANY($2)"#,
                person.account,
                &uuids(ids),
            )
            .fetch_all(self.groupware.pool())
            .await
            .map_err(failed)?;
            let kind = |calendars| if calendars { CALENDARS } else { CONTACTS }.to_owned();
            Ok(theirs.into_iter().map(|object| (object.id.to_string(), kind(object.calendars))).collect())
        })
    }

    /// Calendars, task lists and address books, and their entries, sealed ones too.
    fn kind_of<'a>(&'a self, tenant: &'a str, id: &'a str) -> BoxFuture<'a, Result<Option<String>, HolderError>> {
        Box::pin(async move {
            let (Ok(tenant), Ok(id)) = (Uuid::parse_str(tenant), Uuid::parse_str(id)) else { return Ok(None) };
            let calendars = sqlx::query_scalar!(
                r#"SELECT o.calendars AS "calendars!" FROM (
                       SELECT account_id, true AS calendars FROM calendars WHERE id = $1
                       UNION ALL SELECT account_id, true FROM calendar_events WHERE id = $1
                       UNION ALL SELECT account_id, false FROM addressbooks WHERE id = $1
                       UNION ALL SELECT account_id, false FROM contacts WHERE id = $1
                       UNION ALL SELECT s.account_id, EXISTS (SELECT 1 FROM calendars c WHERE c.id = s.collection_id)
                                 FROM sealed_items s WHERE s.id = $1) o
                   JOIN accounts a ON a.id = o.account_id WHERE a.tenant_id = $2 LIMIT 1"#,
                id,
                tenant,
            )
            .fetch_optional(self.groupware.pool())
            .await
            .map_err(failed)?;
            Ok(calendars.map(|calendars| if calendars { CALENDARS } else { CONTACTS }.to_owned()))
        })
    }

    fn export<'a>(
        &'a self,
        subject: &'a Subject,
        out: &'a mut dyn ArchiveWriter,
    ) -> BoxFuture<'a, Result<(), HolderError>> {
        Box::pin(async move {
            let person = person(self.groupware.pool(), subject).await?;
            self.export_collections(person.account, out).await
        })
    }

    fn erase<'a>(&'a self, subject: &'a Subject, scope: &'a Scope) -> BoxFuture<'a, Result<Erased, HolderError>> {
        Box::pin(async move {
            let (calendars, contacts) = (scope.includes(CALENDARS), scope.includes(CONTACTS));
            let person = person(self.groupware.pool(), subject).await?;
            self.erase_collections(person.account, calendars, contacts).await.map_err(failed)?;
            let erased = [(calendars, CALENDARS), (contacts, CONTACTS)]
                .into_iter()
                .filter(|(erased, _)| *erased)
                .map(|(_, kind)| kind.to_owned())
                .collect();
            Ok(Erased { erased, held: Vec::new() })
        })
    }

    /// Nothing to do: a restricted account is not active, so nobody logs in to it, and what it shares is not shown.
    fn restrict<'a>(&'a self, _subject: &'a Subject, _on: bool) -> BoxFuture<'a, Result<(), HolderError>> {
        Box::pin(std::future::ready(Ok(())))
    }
}
