// SPDX-License-Identifier: AGPL-3.0-or-later
//! The mail store as a holder of personal data (KPR 0020, 3): a person's own mailbox – every email in it, its folders,
//! scripts, vacation response, settings, uploads and what it still had to send. Emails the person wrote that lie in the
//! mailboxes of others are those others'; so is what waits to go out in the name of a shared mailbox.

use std::collections::HashMap;

use kernoid_privacy::{
    archive::Paths,
    holder::{ArchiveWriter, BoxFuture, DataKind, Erased, Holder, HolderError, Location, Scope, Subject},
};
use kernoid_store::{
    garbage,
    subject::{Person, person, uuids},
};
use serde_json::json;
use uuid::Uuid;

use crate::{Mail, MailError, outbox, submission};

/// The kind of data of the mail store.
pub const KIND: &str = "mail";

/// Emails removed in one transaction.
const BATCH: i64 = 500;

/// The mail store as a [`Holder`].
#[derive(Debug, Clone)]
pub struct MailHolder {
    mail: Mail,
}

fn failed(error: impl std::fmt::Display) -> HolderError {
    HolderError::new(error)
}

impl MailHolder {
    pub fn new(mail: Mail) -> Self {
        Self { mail }
    }

    async fn erase_store(&self, Person { tenant, account }: Person) -> Result<(), MailError> {
        let pool = &self.mail.pool;
        loop {
            let mut tx = pool.begin().await?;
            // The row first, like every change: nothing is delivered meanwhile. None: there is no mail store.
            let locked =
                sqlx::query_scalar!("SELECT account_id FROM mail_accounts WHERE account_id = $1 FOR UPDATE", account)
                    .fetch_optional(&mut *tx)
                    .await?;
            if locked.is_none() {
                break;
            }
            let gone = sqlx::query_scalar!(
                "DELETE FROM emails WHERE id IN (SELECT id FROM emails WHERE account_id = $1 LIMIT $2) RETURNING id",
                account,
                BATCH,
            )
            .fetch_all(&mut *tx)
            .await?;
            for id in &gone {
                garbage::mark_now(&mut tx, tenant, &crate::blob_key(account, *id)).await?;
            }
            tx.commit().await?;
            if gone.is_empty() {
                break;
            }
        }
        let mut tx = pool.begin().await?;
        let held = sqlx::query_scalar!("DELETE FROM email_submissions WHERE account_id = $1 RETURNING id", account)
            .fetch_all(&mut *tx)
            .await?;
        for submission in held {
            // Where one waits to be sent; for the others there is nothing to collect.
            garbage::mark_now(&mut tx, tenant, &submission::held_key(submission)).await?;
        }
        // What it still had to send, but for what goes out in the name of somebody else: a shared mailbox, a group. Not
        // in the name of whoever took its own address after it was deleted.
        let unsent = sqlx::query_scalar!(
            "DELETE FROM outbound_messages m
             WHERE m.account_id = $1
               AND NOT EXISTS (SELECT 1 FROM addresses a
                               LEFT JOIN accounts other ON other.id = a.account_id
                               LEFT JOIN groups g ON g.id = a.group_id
                               WHERE a.address = lower(m.envelope_from) AND a.account_id IS DISTINCT FROM $1
                                 AND coalesce(other.created_at, g.created_at)
                                     < (SELECT coalesce(removed_at, now()) FROM accounts WHERE id = $1))
             RETURNING m.id",
            account,
        )
        .fetch_all(&mut *tx)
        .await?;
        for message in unsent {
            garbage::mark_now(&mut tx, tenant, &outbox::blob_key(message)).await?;
        }
        sqlx::query!("DELETE FROM threads WHERE account_id = $1", account).execute(&mut *tx).await?;
        sqlx::query!("DELETE FROM mail_changes WHERE account_id = $1", account).execute(&mut *tx).await?;
        sqlx::query!("DELETE FROM mailboxes WHERE account_id = $1", account).execute(&mut *tx).await?;
        sqlx::query!("DELETE FROM sieve_scripts WHERE account_id = $1", account).execute(&mut *tx).await?;
        sqlx::query!("DELETE FROM sieve_vacation_sent WHERE account_id = $1", account).execute(&mut *tx).await?;
        sqlx::query!("DELETE FROM mail_deliveries WHERE account_id = $1", account).execute(&mut *tx).await?;
        sqlx::query!("DELETE FROM vacation_responses WHERE account_id = $1", account).execute(&mut *tx).await?;
        // An upload that a file took over lost its mark then: only what nobody took goes.
        sqlx::query!("DELETE FROM jmap_uploads WHERE account_id = $1", account).execute(&mut *tx).await?;
        for prefix in ["upload", "mail"] {
            garbage::sooner(&mut tx, tenant, &format!("{prefix}/{account}/")).await?;
        }
        // What they uploaded elsewhere and nothing took, and their upload sessions everywhere; a part of one may be on its
        // way still.
        let elsewhere =
            sqlx::query!("DELETE FROM jmap_uploads WHERE uploader_id = $1 RETURNING id, account_id", account)
                .fetch_all(&mut *tx)
                .await?;
        for upload in elsewhere {
            garbage::sooner(&mut tx, tenant, &format!("upload/{}/{}/", upload.account_id, upload.id)).await?;
        }
        crate::upload_sessions::forget(&mut tx, account).await?;
        // The row is the one calendars and contacts hang on, too: it stays while a hold keeps those.
        let row = sqlx::query!(
            "DELETE FROM mail_accounts WHERE account_id = $1
               AND NOT EXISTS (SELECT 1 FROM groupware_accounts WHERE account_id = $1)",
            account,
        )
        .execute(&mut *tx)
        .await?;
        if row.rows_affected() == 0 {
            sqlx::query!(
                "UPDATE mail_accounts SET default_from = NULL, mailbox_names = '{}' WHERE account_id = $1",
                account
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn export_store(&self, account: Uuid, out: &mut dyn ArchiveWriter) -> Result<(), HolderError> {
        let pool = &self.mail.pool;
        // Asked first: reading a store makes it.
        let there = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM mail_accounts WHERE account_id = $1) AS "there!""#,
            account
        )
        .fetch_one(pool)
        .await
        .map_err(failed)?;
        if !there {
            return Ok(());
        }
        let mailboxes = self.mail.mailboxes(account).await.map_err(failed)?;
        let names: HashMap<Uuid, (&str, Option<Uuid>)> =
            mailboxes.iter().map(|mailbox| (mailbox.id, (mailbox.name.as_str(), mailbox.parent_id))).collect();
        let mut paths = Paths::default();
        let mut listed = Vec::new();
        let mut unread = Vec::new();
        for mailbox in &mailboxes {
            let mut name = mailbox.name.clone();
            let mut parent = mailbox.parent_id;
            // Bounded: a loop among the parents cannot be, but would not end here.
            for _ in 0..names.len() {
                let Some((above, next)) = parent.and_then(|id| names.get(&id)) else { break };
                name = format!("{above} - {name}");
                parent = *next;
            }
            let path = paths.take("mailboxes", &name, ".mbox");
            out.start(&path).map_err(failed)?;
            for entry in self.mail.mailbox_entries(account, mailbox.id).await.map_err(failed)? {
                // One that cannot be read does not keep the rest from their owner.
                match self.mail.mbox_entry(account, &entry).await {
                    Ok(bytes) => out.push(&bytes).map_err(failed)?,
                    Err(error) => unread.push(json!({ "email": entry.email, "error": error.to_string() })),
                }
                out.ready().await;
            }
            out.end().map_err(failed)?;
            listed.push(json!({
                "path": path,
                "name": mailbox.name,
                "role": mailbox.role.map(|role| role.as_str()),
                "emails": mailbox.total_emails,
            }));
        }
        for script in self.mail.sieve_scripts(account).await.map_err(failed)? {
            let path = paths.take("scripts", &script.name, ".sieve");
            out.entry(&path, script.content.as_bytes()).map_err(failed)?;
        }
        let settings = self.mail.settings(account).await.map_err(failed)?;
        let vacation = self.mail.vacation_response(account).await.map_err(failed)?;
        let submissions = sqlx::query!(
            "SELECT email_id, envelope_from, recipients, send_at, undo_status FROM email_submissions
             WHERE account_id = $1 ORDER BY send_at",
            account,
        )
        .fetch_all(pool)
        .await
        .map_err(failed)?;
        let summary = json!({
            "mailboxes": listed,
            "unreadable": unread,
            "settings": {
                "trash_retention_days": settings.trash_retention_days,
                "default_from": settings.default_from,
                "undo_send_seconds": settings.undo_send_seconds,
                "mailbox_names": settings.mailbox_names,
            },
            "vacation_response": {
                "enabled": vacation.enabled,
                "from": vacation.from_date,
                "to": vacation.to_date,
                "subject": vacation.subject,
                "text": vacation.text_body,
                "html": vacation.html_body,
            },
            "submissions": submissions.into_iter().map(|row| json!({
                "email": row.email_id,
                "from": row.envelope_from,
                "to": row.recipients,
                "at": row.send_at.to_jiff(),
                "state": row.undo_status,
            })).collect::<Vec<_>>(),
        });
        let bytes = serde_json::to_vec_pretty(&summary).map_err(failed)?;
        out.entry("mail.json", &bytes).map_err(failed)
    }
}

impl Holder for MailHolder {
    fn name(&self) -> &str {
        "mail"
    }

    fn inventory(&self) -> Vec<DataKind> {
        vec![DataKind {
            kind: KIND.into(),
            purpose: "receiving, keeping, sorting and sending the person's mail".into(),
            basis: "the use of the service".into(),
            location: Location::Server,
            retention: "until the person deletes it; trash and junk as long as the tenant keeps them".into(),
        }]
    }

    /// Messages, their threads and submissions, mailboxes and scripts.
    fn objects<'a>(
        &'a self,
        subject: &'a Subject,
        ids: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<(String, String)>, HolderError>> {
        Box::pin(async move {
            let person = person(&self.mail.pool, subject).await?;
            let theirs = sqlx::query_scalar!(
                r#"SELECT id AS "id!" FROM emails WHERE account_id = $1 AND id = ANY($2)
                   UNION SELECT id FROM threads WHERE account_id = $1 AND id = ANY($2)
                   UNION SELECT id FROM email_submissions WHERE account_id = $1 AND id = ANY($2)
                   UNION SELECT id FROM mailboxes WHERE account_id = $1 AND id = ANY($2)
                   UNION SELECT id FROM sieve_scripts WHERE account_id = $1 AND id = ANY($2)"#,
                person.account,
                &uuids(ids),
            )
            .fetch_all(&self.mail.pool)
            .await
            .map_err(failed)?;
            Ok(theirs.into_iter().map(|id| (id.to_string(), KIND.to_owned())).collect())
        })
    }

    /// Messages, threads and mailboxes.
    fn kind_of<'a>(&'a self, tenant: &'a str, id: &'a str) -> BoxFuture<'a, Result<Option<String>, HolderError>> {
        Box::pin(async move {
            let (Ok(tenant), Ok(id)) = (Uuid::parse_str(tenant), Uuid::parse_str(id)) else { return Ok(None) };
            let found = sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT 1 FROM emails o JOIN accounts a ON a.id = o.account_id
                                  WHERE o.id = $1 AND a.tenant_id = $2)
                       OR EXISTS (SELECT 1 FROM threads o JOIN accounts a ON a.id = o.account_id
                                  WHERE o.id = $1 AND a.tenant_id = $2)
                       OR EXISTS (SELECT 1 FROM mailboxes o JOIN accounts a ON a.id = o.account_id
                                  WHERE o.id = $1 AND a.tenant_id = $2) AS "found!""#,
                id,
                tenant,
            )
            .fetch_one(&self.mail.pool)
            .await
            .map_err(failed)?;
            Ok(found.then(|| KIND.to_owned()))
        })
    }

    fn export<'a>(
        &'a self,
        subject: &'a Subject,
        out: &'a mut dyn ArchiveWriter,
    ) -> BoxFuture<'a, Result<(), HolderError>> {
        Box::pin(async move {
            let person = person(&self.mail.pool, subject).await?;
            self.export_store(person.account, out).await
        })
    }

    fn erase<'a>(&'a self, subject: &'a Subject, scope: &'a Scope) -> BoxFuture<'a, Result<Erased, HolderError>> {
        Box::pin(async move {
            if !scope.includes(KIND) {
                return Ok(Erased::default());
            }
            let person = person(&self.mail.pool, subject).await?;
            self.erase_store(person).await.map_err(failed)?;
            Ok(Erased { erased: vec![KIND.into()], held: Vec::new() })
        })
    }

    /// Nothing to do: a restricted account is not active, so nobody logs in to it, nothing is delivered to it, and
    /// what it shares is not shown.
    fn restrict<'a>(&'a self, _subject: &'a Subject, _on: bool) -> BoxFuture<'a, Result<(), HolderError>> {
        Box::pin(std::future::ready(Ok(())))
    }
}
