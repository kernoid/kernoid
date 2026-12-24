// SPDX-License-Identifier: AGPL-3.0-or-later
//! The relay's spaces as a holder of personal data (KPR 0020, 3). Everything in them is ciphertext; what is a person's
//! are the spaces they founded and are alone in. A space with somebody else in it stays, and forgets who founded it:
//! what lies there is the others', too. The relay reads who is in a space from its roster, and leaves alone what it
//! cannot decide: a vault in the founder's own file store, too, is that store's to remove – or a hold keeps it.

use kernoid_base::{SpaceId, from_root};
use kernoid_crypt::stream::Roster;
use kernoid_db::{
    Changes, Isolation, Tx,
    op::{above, is},
    transaction,
};
use kernoid_privacy::holder::{
    ArchiveWriter, BoxFuture, DataKind, Erased, Holder, HolderError, Location, Scope, Subject,
};
use kernoid_store::subject::Person;
use serde_json::json;
use uuid::Uuid;

use crate::{Relay, of_tenant, tables, tables::of_space, tables::of_stream, v2};

/// The kind of data of the relay's spaces.
pub const KIND: &str = "spaces";

/// Records read for an archive at once.
const PAGE: u32 = 200;

/// The relay as a [`Holder`].
#[derive(Debug, Clone)]
pub struct RelayHolder {
    relay: Relay,
}

fn failed(error: impl std::fmt::Display) -> HolderError {
    HolderError::new(error)
}

impl RelayHolder {
    pub fn new(relay: Relay) -> Self {
        Self { relay }
    }

    async fn founded(&self, Person { tenant, account }: Person) -> Result<Vec<String>, HolderError> {
        let founded = of_tenant(tenant).when(is("account_id", account)).read(&["space"]);
        let rows = self.relay.db.find(founded).await.map_err(failed)?;
        let mut spaces = rows.iter().map(|row| row.get("space")).collect::<Result<Vec<_>, _>>().map_err(failed)?;
        spaces.sort_unstable();
        Ok(spaces)
    }

    async fn erase_spaces(&self, person: Person) -> Result<(), HolderError> {
        // The vaults the file store destroyed just now.
        while self.relay.remove_destroyed_vaults(100).await.map_err(failed)? > 0 {}
        for space in self.founded(person).await? {
            // Asked before the transaction, which asks for no second connection. The person makes no new vault of the
            // space meanwhile: their account is erased.
            let vault = self.relay.around.vault_of(&space).await?;
            if vault == Some(person.account) {
                continue;
            }
            self.erase_space(person, &space, vault.is_some()).await.map_err(failed)?;
        }
        Ok(())
    }

    /// Removes a space, or releases it from its founder; `others` says that it is known to be somebody else's, too.
    async fn erase_space(
        &self,
        Person { tenant, account }: Person,
        space: &str,
        others: bool,
    ) -> Result<(), kernoid_db::Error> {
        let removed = transaction!(self.relay.db, Isolation::Locked, |tx| {
            // Asking to join and writing to its roster take this row, too: nobody joins between looking and removing.
            let one = tables::space(space);
            let own = one.clone().when(is("account_id", account)).when(is("tenant_id", tenant)).read(&["domain"]);
            let Some(row) = tx.lock(own).await? else { return Ok::<_, kernoid_db::Error>(false) };
            if others || !self.is_alone(tx, account, space, &row.get::<String>("domain")?).await? {
                tx.change(one, Changes::new().clear("account_id")).await?;
                return Ok(false);
            }
            let objects = v2::objects(tx, of_space("relay_stream_originals", space)).await?;
            self.relay.around.discard(tx, tenant, &objects).await?;
            tables::note_removed(tx, space).await?;
            tx.remove(one).await
        })?;
        if removed {
            self.relay.forget(space);
        }
        Ok(())
    }

    /// Whether nobody else is in a space or waits to be.
    async fn is_alone(
        &self,
        tx: &mut Tx<'_>,
        account: Uuid,
        space: &str,
        domain: &str,
    ) -> Result<bool, kernoid_db::Error> {
        if tx.count(of_space("relay_requests", space), 1).await? > 0 {
            return Ok(false);
        }
        let records = tx.find(of_space("relay_roster", space).read(&["canonical"])).await?;
        let records = records.iter().map(|row| row.get("canonical")).collect::<Result<Vec<Vec<u8>>, _>>()?;
        let alone = self.relay.domains.get(domain).zip(space.parse::<SpaceId>().ok()).and_then(|(domain, id)| {
            let mut roster = Roster::new(*domain, id);
            for canonical in &records {
                roster.apply(from_root(canonical).ok()?).ok()?;
            }
            Some(alone(&roster, account))
        });
        // A roster this server cannot read says nothing of who is in the space: it is kept.
        Ok(alone == Some(true))
    }

    async fn export_spaces(&self, person: Person, out: &mut dyn ArchiveWriter) -> Result<(), HolderError> {
        for space in self.founded(person).await? {
            self.export_space(person.tenant, &space, out).await?;
        }
        Ok(())
    }

    async fn export_space(&self, tenant: Uuid, space: &str, out: &mut dyn ArchiveWriter) -> Result<(), HolderError> {
        let db = &self.relay.db;
        let roster = db.find(of_space("relay_roster", space).read(&["canonical"])).await.map_err(failed)?;
        out.start(&format!("spaces/{space}/roster.jsonl")).map_err(failed)?;
        for record in roster {
            out.push(&record.get::<Vec<u8>>("canonical").map_err(failed)?).map_err(failed)?;
            out.push(b"\n").map_err(failed)?;
        }
        out.end().map_err(failed)?;
        let mut streams = Vec::new();
        for row in db.find(of_space("relay_streams", space)).await.map_err(failed)? {
            let stream: String = row.get("stream").map_err(failed)?;
            self.export_stream(tenant, space, &stream, out).await?;
            streams.push(json!({
                "stream": stream,
                "created": row.get::<jiff::Timestamp>("created_at").map_err(failed)?,
                "bytes": row.get::<i64>("bytes").map_err(failed)?,
            }));
        }
        let summary = json!({
            "space": space,
            "encrypted": "end to end: only the devices in the roster can open the records and originals",
            "streams": streams,
        });
        let bytes = serde_json::to_vec_pretty(&summary).map_err(failed)?;
        out.entry(&format!("spaces/{space}/space.json"), &bytes).map_err(failed)
    }

    async fn export_stream(
        &self,
        tenant: Uuid,
        space: &str,
        stream: &str,
        out: &mut dyn ArchiveWriter,
    ) -> Result<(), HolderError> {
        let db = &self.relay.db;
        let directory = format!("spaces/{space}/{stream}");
        out.start(&format!("{directory}/records.jsonl")).map_err(failed)?;
        let mut after = 0;
        loop {
            let page = of_stream("relay_stream_records", space, stream).when(above("position", after)).limit(PAGE);
            let records = db.find(page.read(&["position", "canonical"])).await.map_err(failed)?;
            let Some(last) = records.last() else { break };
            after = last.get("position").map_err(failed)?;
            for record in &records {
                out.push(&record.get::<Vec<u8>>("canonical").map_err(failed)?).map_err(failed)?;
                out.push(b"\n").map_err(failed)?;
            }
            out.ready().await;
        }
        out.end().map_err(failed)?;
        // One at a time: on a relay alone every original may be in its row, however large.
        let originals = of_stream("relay_stream_originals", space, stream).read(&["hash"]);
        for row in db.find(originals).await.map_err(failed)? {
            let hash: String = row.get("hash").map_err(failed)?;
            let one = tables::of("relay_stream_originals").at([space, stream, &hash]).read(&["content", "blob"]);
            let Some(mut row) = db.get(one).await.map_err(failed)? else { continue };
            let content = match (row.take("content").map_err(failed)?, row.take("blob").map_err(failed)?) {
                (Some(content), _) => content,
                (None, Some(key)) => {
                    let key: String = key;
                    let object = self.relay.around.object(tenant, &key).await;
                    object.map_err(|error| HolderError::new(error.message))?.to_vec()
                }
                (None::<Vec<u8>>, None) => continue,
            };
            out.entry(&format!("{directory}/originals/{hash}"), &content).map_err(failed)?;
            out.ready().await;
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

    /// Spaces the person founded.
    fn objects<'a>(
        &'a self,
        subject: &'a Subject,
        ids: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<(String, String)>, HolderError>> {
        Box::pin(async move {
            let person = self.relay.around.person(subject).await?;
            let founded = self.founded(person).await?;
            Ok(founded.into_iter().filter(|space| ids.contains(space)).map(|id| (id, KIND.to_owned())).collect())
        })
    }

    /// Spaces.
    fn kind_of<'a>(&'a self, tenant: &'a str, id: &'a str) -> BoxFuture<'a, Result<Option<String>, HolderError>> {
        Box::pin(async move {
            let Ok(tenant) = Uuid::parse_str(tenant) else { return Ok(None) };
            let found = self.relay.db.first(of_tenant(tenant).when(is("space", id)).read(&["space"])).await;
            Ok(found.map_err(failed)?.map(|_| KIND.to_owned()))
        })
    }

    fn export<'a>(
        &'a self,
        subject: &'a Subject,
        out: &'a mut dyn ArchiveWriter,
    ) -> BoxFuture<'a, Result<(), HolderError>> {
        Box::pin(async move {
            let person = self.relay.around.person(subject).await?;
            self.export_spaces(person, out).await
        })
    }

    fn erase<'a>(&'a self, subject: &'a Subject, scope: &'a Scope) -> BoxFuture<'a, Result<Erased, HolderError>> {
        Box::pin(async move {
            if !scope.includes(KIND) {
                return Ok(Erased::default());
            }
            let person = self.relay.around.person(subject).await?;
            self.erase_spaces(person).await?;
            Ok(Erased { erased: vec![KIND.into()], held: Vec::new() })
        })
    }

    /// Nothing to do: a space belongs to its devices, and a restricted account founds none.
    fn restrict<'a>(&'a self, _subject: &'a Subject, _on: bool) -> BoxFuture<'a, Result<(), HolderError>> {
        Box::pin(std::future::ready(Ok(())))
    }
}
