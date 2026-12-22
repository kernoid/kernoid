// SPDX-License-Identifier: AGPL-3.0-or-later
//! The relay's spaces as a holder of personal data (KPR 0020, 3). Everything in them is ciphertext; what is a person's
//! are the spaces they founded and are alone in. A space with somebody else in it stays, and forgets who founded it:
//! what lies there is the others', too. The relay reads who is in a space from its roster, and leaves alone what it
//! cannot decide.

use kernoid_base::{SpaceId, from_root};
use kernoid_crypt::stream::Roster;
use kernoid_privacy::holder::{
    ArchiveWriter, BoxFuture, DataKind, Erased, Holder, HolderError, Location, Scope, Subject,
};
use kernoid_store::{
    garbage,
    subject::{Person, person},
};
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::Relay;

/// The kind of data of the relay's spaces.
pub const KIND: &str = "spaces";

/// Records read for an archive at once.
const PAGE: i64 = 200;

/// The relay as a [`Holder`].
#[derive(Debug, Clone)]
pub struct RelayHolder {
    relay: Relay,
}

fn failed(error: impl std::fmt::Display) -> HolderError {
    HolderError::new(error)
}

/// What becomes of a space whose founder is erased.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// Nobody else is in it: it goes.
    Remove,
    /// Others are in it, wait to be, or keep it in a store of theirs: it stays without its founder.
    Release,
    /// A vault in the founder's own file store, which that store's holder removes – or a hold keeps.
    Leave,
}

impl RelayHolder {
    pub fn new(relay: Relay) -> Self {
        Self { relay }
    }

    async fn founded(&self, account: Uuid) -> sqlx::Result<Vec<String>> {
        sqlx::query_scalar!("SELECT space FROM relay_spaces WHERE account_id = $1 ORDER BY space", account)
            .fetch_all(&self.relay.db)
            .await
    }

    async fn erase_spaces(&self, Person { tenant, account }: Person) -> sqlx::Result<()> {
        // The vaults the file store destroyed just now.
        while self.relay.remove_destroyed_vaults(100).await? > 0 {}
        for space in self.founded(account).await? {
            let mut tx = self.relay.db.begin().await?;
            // Joining a space and writing to its roster take this row, too: nobody joins between looking and removing.
            let row = sqlx::query!(
                "SELECT domain FROM relay_spaces WHERE space = $1 AND account_id = $2 AND tenant_id = $3 FOR UPDATE",
                space,
                account,
                tenant,
            )
            .fetch_optional(&mut *tx)
            .await?;
            let Some(row) = row else { continue };
            match self.fate(&mut tx, account, &space, &row.domain).await? {
                Fate::Leave => {}
                Fate::Release => {
                    sqlx::query!("UPDATE relay_spaces SET account_id = NULL WHERE space = $1", space)
                        .execute(&mut *tx)
                        .await?;
                }
                Fate::Remove => {
                    let objects = sqlx::query_scalar!(
                        r#"SELECT blob AS "blob!" FROM relay_stream_originals WHERE space = $1 AND blob IS NOT NULL"#,
                        space
                    )
                    .fetch_all(&mut *tx)
                    .await?;
                    for key in &objects {
                        garbage::mark_now(&mut tx, tenant, key).await?;
                    }
                    sqlx::query!("DELETE FROM relay_spaces WHERE space = $1", space).execute(&mut *tx).await?;
                    self.relay.rosters.lock().expect("no panic while held").remove(&space);
                }
            }
            tx.commit().await?;
        }
        Ok(())
    }

    async fn fate(&self, tx: &mut PgConnection, account: Uuid, space: &str, domain: &str) -> sqlx::Result<Fate> {
        let vault = sqlx::query_scalar!("SELECT account_id FROM file_nodes WHERE space_id = $1 LIMIT 1", space)
            .fetch_optional(&mut *tx)
            .await?;
        match vault {
            Some(owner) if owner == account => return Ok(Fate::Leave),
            Some(_) => return Ok(Fate::Release),
            None => {}
        }
        let waiting = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM relay_requests WHERE space = $1) AS "waiting!""#,
            space
        )
        .fetch_one(&mut *tx)
        .await?;
        if waiting {
            return Ok(Fate::Release);
        }
        let records = sqlx::query_scalar!("SELECT canonical FROM relay_roster WHERE space = $1 ORDER BY seq", space)
            .fetch_all(&mut *tx)
            .await?;
        let alone = self.relay.domains.get(domain).zip(space.parse::<SpaceId>().ok()).and_then(|(domain, id)| {
            let mut roster = Roster::new(*domain, id);
            for canonical in &records {
                roster.apply(from_root(canonical).ok()?).ok()?;
            }
            Some(alone(&roster, account))
        });
        // A roster this server cannot read says nothing of who is in the space: it is kept.
        Ok(if alone == Some(true) { Fate::Remove } else { Fate::Release })
    }

    async fn export_spaces(&self, account: Uuid, out: &mut dyn ArchiveWriter) -> Result<(), HolderError> {
        let db = &self.relay.db;
        for space in self.founded(account).await.map_err(failed)? {
            let roster = sqlx::query_scalar!("SELECT canonical FROM relay_roster WHERE space = $1 ORDER BY seq", space)
                .fetch_all(db)
                .await
                .map_err(failed)?;
            out.start(&format!("spaces/{space}/roster.jsonl")).map_err(failed)?;
            for record in roster {
                out.push(&record).map_err(failed)?;
                out.push(b"\n").map_err(failed)?;
            }
            out.end().map_err(failed)?;
            let streams = sqlx::query!(
                "SELECT stream, created_at, bytes FROM relay_streams WHERE space = $1 ORDER BY stream",
                space
            )
            .fetch_all(db)
            .await
            .map_err(failed)?;
            for stream in &streams {
                let directory = format!("spaces/{space}/{}", stream.stream);
                let mut after = -1;
                out.start(&format!("{directory}/records.jsonl")).map_err(failed)?;
                loop {
                    let records = sqlx::query!(
                        "SELECT position, canonical FROM relay_stream_records
                         WHERE space = $1 AND stream = $2 AND position > $3 ORDER BY position LIMIT $4",
                        space,
                        stream.stream,
                        after,
                        PAGE,
                    )
                    .fetch_all(db)
                    .await
                    .map_err(failed)?;
                    let Some(last) = records.last() else { break };
                    after = last.position;
                    for record in &records {
                        out.push(&record.canonical).map_err(failed)?;
                        out.push(b"\n").map_err(failed)?;
                    }
                    out.ready().await;
                }
                out.end().map_err(failed)?;
                let originals = sqlx::query!(
                    "SELECT hash, content, blob FROM relay_stream_originals WHERE space = $1 AND stream = $2
                     ORDER BY hash",
                    space,
                    stream.stream,
                )
                .fetch_all(db)
                .await
                .map_err(failed)?;
                let tenant = sqlx::query_scalar!("SELECT tenant_id FROM relay_spaces WHERE space = $1", space)
                    .fetch_optional(db)
                    .await
                    .map_err(failed)?;
                for original in originals {
                    let content = match (original.content, original.blob, tenant) {
                        (Some(content), ..) => content.into(),
                        (None, Some(key), Some(tenant)) => self.relay.blobs.get(tenant, &key).await.map_err(failed)?,
                        _ => continue,
                    };
                    out.entry(&format!("{directory}/originals/{}", original.hash), &content).map_err(failed)?;
                    out.ready().await;
                }
            }
            let summary = json!({
                "space": space,
                "encrypted": "end to end: only the devices in the roster can open the records and originals",
                "streams": streams.iter().map(|stream| json!({
                    "stream": stream.stream,
                    "created": stream.created_at.to_jiff(),
                    "bytes": stream.bytes,
                })).collect::<Vec<_>>(),
            });
            let bytes = serde_json::to_vec_pretty(&summary).map_err(failed)?;
            out.entry(&format!("spaces/{space}/space.json"), &bytes).map_err(failed)?;
        }
        Ok(())
    }
}

/// Whether nobody but the account is in the space: no person, or one that is not named as another account.
fn alone(roster: &Roster, account: Uuid) -> bool {
    let mut persons = roster.persons();
    let first = persons.next();
    if persons.next().is_some() {
        return false;
    }
    let other = first
        .and_then(|person| person.name.as_deref())
        .and_then(|name| Uuid::parse_str(name).ok())
        .is_some_and(|named| named != account);
    !other
}

impl Holder for RelayHolder {
    fn name(&self) -> &str {
        "relay"
    }

    fn inventory(&self) -> Vec<DataKind> {
        vec![DataKind {
            kind: KIND.into(),
            purpose: "passing the person's end-to-end encrypted spaces on between devices".into(),
            basis: "the use of the service".into(),
            location: Location::EndToEnd,
            retention: "until the space is removed".into(),
        }]
    }

    fn export<'a>(
        &'a self,
        subject: &'a Subject,
        out: &'a mut dyn ArchiveWriter,
    ) -> BoxFuture<'a, Result<(), HolderError>> {
        Box::pin(async move {
            let person = person(&self.relay.db, subject).await?;
            self.export_spaces(person.account, out).await
        })
    }

    fn erase<'a>(&'a self, subject: &'a Subject, scope: &'a Scope) -> BoxFuture<'a, Result<Erased, HolderError>> {
        Box::pin(async move {
            if !scope.includes(KIND) {
                return Ok(Erased::default());
            }
            let person = person(&self.relay.db, subject).await?;
            self.erase_spaces(person).await.map_err(failed)?;
            Ok(Erased { erased: vec![KIND.into()], held: Vec::new() })
        })
    }

    /// Nothing to do: a space belongs to its devices, and a restricted account founds none.
    fn restrict<'a>(&'a self, _subject: &'a Subject, _on: bool) -> BoxFuture<'a, Result<(), HolderError>> {
        Box::pin(std::future::ready(Ok(())))
    }
}
