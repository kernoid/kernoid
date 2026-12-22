// SPDX-License-Identifier: AGPL-3.0-or-later
//! Notifications as a holder of personal data (KPR 0020, 3): what a person was told – their inbox –, how they want to
//! be told, and the links in mails to stop it. The subject's id is the recipient. Notices to others that speak of the
//! person are those others'.

use kernoid_privacy::holder::{
    ArchiveWriter, BoxFuture, DataKind, Erased, Holder, HolderError, Location, Scope, Subject,
};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{Content, Notify, NotifyError};

/// The kind of data of an inbox.
pub const KIND: &str = "notifications";

/// Notices written to an archive at once.
const PAGE: i64 = 200;

/// The notifications as a [`Holder`].
#[derive(Debug, Clone)]
pub struct NotifyHolder {
    notify: Notify,
}

fn failed(error: impl std::fmt::Display) -> HolderError {
    HolderError::new(error)
}

impl NotifyHolder {
    pub fn new(notify: Notify) -> Self {
        Self { notify }
    }

    /// The recipient a subject is – refused if notices were sent to it in another tenant.
    async fn recipient<'a>(&self, subject: &'a Subject) -> Result<&'a str, HolderError> {
        let elsewhere = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM notify_notices
                              WHERE recipient = $1 AND tenant_id IS NOT NULL AND tenant_id::text <> $2) AS "elsewhere!""#,
            subject.id,
            subject.owner,
        )
        .fetch_one(&self.notify.inner.pool)
        .await
        .map_err(failed)?;
        if elsewhere { Err(HolderError::new("the recipient is another tenant's")) } else { Ok(&subject.id) }
    }

    async fn erase_inbox(&self, recipient: &str) -> Result<(), NotifyError> {
        let mut tx = self.notify.inner.pool.begin().await?;
        // Sending a notice takes this row, too: none is added meanwhile.
        sqlx::query!("SELECT recipient FROM notify_recipients WHERE recipient = $1 FOR UPDATE", recipient)
            .fetch_optional(&mut *tx)
            .await?;
        sqlx::query!("DELETE FROM notify_notices WHERE recipient = $1", recipient).execute(&mut *tx).await?;
        sqlx::query!("DELETE FROM notify_destroyed WHERE recipient = $1", recipient).execute(&mut *tx).await?;
        sqlx::query!("DELETE FROM notify_unsubscribe WHERE recipient = $1", recipient).execute(&mut *tx).await?;
        sqlx::query!("DELETE FROM notify_preferences WHERE scope = 'recipient' AND scope_id = $1", recipient)
            .execute(&mut *tx)
            .await?;
        sqlx::query!("DELETE FROM notify_recipients WHERE recipient = $1", recipient).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn export_inbox(&self, recipient: &str, out: &mut dyn ArchiveWriter) -> Result<(), HolderError> {
        let mut before = Uuid::max();
        out.start("notifications.jsonl").map_err(failed)?;
        loop {
            let ids = sqlx::query_scalar!(
                "SELECT id FROM notify_notices WHERE recipient = $1 AND id < $2 ORDER BY id DESC LIMIT $3",
                recipient,
                before,
                PAGE,
            )
            .fetch_all(&self.notify.inner.pool)
            .await
            .map_err(failed)?;
            let Some(last) = ids.last() else { break };
            before = *last;
            for notice in self.notify.get(recipient, Some(&ids)).await.map_err(failed)? {
                let content = match &notice.content {
                    Content::Plain { title, text, link, .. } => json!({ "title": title, "text": text, "link": link }),
                    // End-to-end encrypted: ciphertext that only the person can open.
                    Content::Sealed { bytes, .. } => {
                        json!({ "encrypted": kernoid_codec::base64::STANDARD.encode(bytes) })
                    }
                };
                let line = json!({
                    "id": notice.id,
                    "program": notice.program,
                    "kind": notice.kind,
                    "created": notice.created,
                    "read": notice.is_read,
                    "archived": notice.is_archived,
                    "content": content,
                });
                out.push(format!("{line}\n").as_bytes()).map_err(failed)?;
            }
            out.ready().await;
        }
        out.end().map_err(failed)?;
        let preferences = sqlx::query!(
            "SELECT program, kind, setting FROM notify_preferences WHERE scope = 'recipient' AND scope_id = $1
             ORDER BY program, kind",
            recipient,
        )
        .fetch_all(&self.notify.inner.pool)
        .await
        .map_err(failed)?;
        let preferences: Vec<Value> = preferences
            .into_iter()
            .map(|row| json!({ "program": row.program, "kind": row.kind, "setting": row.setting }))
            .collect();
        let bytes = serde_json::to_vec_pretty(&preferences).map_err(failed)?;
        out.entry("notification-preferences.json", &bytes).map_err(failed)
    }
}

impl Holder for NotifyHolder {
    fn name(&self) -> &str {
        "notifications"
    }

    fn inventory(&self) -> Vec<DataKind> {
        vec![DataKind {
            kind: KIND.into(),
            purpose: "telling the person what happened, in the way they chose".into(),
            basis: "the use of the service".into(),
            location: Location::Server,
            retention: format!("{} days after the person archived a notice", super::KEEP_ARCHIVED.as_hours() / 24),
        }]
    }

    fn export<'a>(
        &'a self,
        subject: &'a Subject,
        out: &'a mut dyn ArchiveWriter,
    ) -> BoxFuture<'a, Result<(), HolderError>> {
        Box::pin(async move { self.export_inbox(self.recipient(subject).await?, out).await })
    }

    fn erase<'a>(&'a self, subject: &'a Subject, scope: &'a Scope) -> BoxFuture<'a, Result<Erased, HolderError>> {
        Box::pin(async move {
            if !scope.includes(KIND) {
                return Ok(Erased::default());
            }
            self.erase_inbox(self.recipient(subject).await?).await.map_err(failed)?;
            Ok(Erased { erased: vec![KIND.into()], held: Vec::new() })
        })
    }

    /// Nothing to do: whoever sends asks who the recipient is, and a restricted person is nobody then.
    fn restrict<'a>(&'a self, _subject: &'a Subject, _on: bool) -> BoxFuture<'a, Result<(), HolderError>> {
        Box::pin(std::future::ready(Ok(())))
    }
}
