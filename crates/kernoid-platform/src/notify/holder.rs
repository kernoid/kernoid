// SPDX-License-Identifier: AGPL-3.0-or-later
//! Notifications as a holder of personal data (KPR 0020, 3): what a person was told – their inbox –, how they want to
//! be told, and the links in mails to stop it. The subject's id is the recipient. Notices to others that speak of the
//! person are those others'.

use kernoid_db::{
    Isolation, Value,
    op::{is, is_not, one_of, present},
};
use kernoid_privacy::holder::{
    ArchiveWriter, BoxFuture, DataKind, Erased, Holder, HolderError, Location, Scope, Subject,
};
use kernoid_store::subject::uuids;
use serde_json::json;
use uuid::Uuid;

use super::{
    Content, Notify, NotifyError, newest, preferences_of,
    tables::{destroyed, notices, recipients, unsubscribes},
};

/// The kind of data of an inbox.
pub const KIND: &str = "notifications";

/// Notices written to an archive at once.
const PAGE: u32 = 200;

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
        let mut others = newest(&subject.id).when(present("tenant_id"));
        if let Ok(owner) = Uuid::parse_str(&subject.owner) {
            others = others.when(is_not("tenant_id", owner));
        }
        let elsewhere = self.notify.db().first(others.read(&["id"])).await.map_err(failed)?.is_some();
        if elsewhere { Err(HolderError::new("the recipient is another tenant's")) } else { Ok(&subject.id) }
    }

    async fn erase_inbox(&self, recipient: &str) -> Result<(), NotifyError> {
        kernoid_db::transaction!(self.notify.db(), Isolation::Locked, |tx| {
            // Sending a notice takes this object, too: none is added meanwhile. Nor is it recorded what became of a
            // delivery that is on its way.
            tx.lock(recipients().at([recipient])).await?;
            tx.remove_all(notices().by("newest").when(is("recipient", recipient))).await?;
            tx.remove_all(destroyed().all().when(is("recipient", recipient))).await?;
            tx.remove_all(unsubscribes().by("created").when(is("recipient", recipient))).await?;
            tx.remove_all(preferences_of("recipient", recipient)).await?;
            tx.remove(recipients().at([recipient])).await?;
            Ok(())
        })
    }

    async fn export_inbox(&self, recipient: &str, out: &mut dyn ArchiveWriter) -> Result<(), HolderError> {
        let mut before: Option<[Value; 2]> = None;
        out.start("notifications.jsonl").map_err(failed)?;
        loop {
            let mut page = newest(recipient).read(&["created", "id"]).limit(PAGE);
            if let Some(before) = before {
                page = page.after(before);
            }
            let rows = self.notify.db().find(page).await.map_err(failed)?;
            let Some(last) = rows.last() else { break };
            before = Some([last.value("created").map_err(failed)?.clone(), last.value("id").map_err(failed)?.clone()]);
            let ids = rows.iter().map(|row| row.get("id")).collect::<Result<Vec<Uuid>, _>>().map_err(failed)?;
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
        let rows = self.notify.db().find(preferences_of("recipient", recipient)).await.map_err(failed)?;
        let mut preferences = Vec::with_capacity(rows.len());
        for row in rows {
            let text = |name: &str| row.get::<String>(name).map_err(failed);
            let setting: serde_json::Value = row.get("setting").map_err(failed)?;
            preferences.push(json!({ "program": text("program")?, "kind": text("kind")?, "setting": setting }));
        }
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

    /// Notices.
    fn objects<'a>(
        &'a self,
        subject: &'a Subject,
        ids: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<(String, String)>, HolderError>> {
        Box::pin(async move {
            let recipient = self.recipient(subject).await?;
            let mut theirs = Vec::new();
            for some in uuids(ids).chunks(1000) {
                let named = notices().all().when(one_of("id", some.iter().copied())).when(is("recipient", recipient));
                for row in self.notify.db().find(named.read(&["id"])).await.map_err(HolderError::new)? {
                    let id: Uuid = row.get("id").map_err(HolderError::new)?;
                    theirs.push((id.to_string(), KIND.to_owned()));
                }
            }
            Ok(theirs)
        })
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
