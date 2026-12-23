// SPDX-License-Identifier: MIT
//! Calendars, task lists and address books in end-to-end encrypted spaces (KPR 0004, 23) – over a relay, among peers, on
//! this device alone –, with the types and names of the calls to a server: [`calendars`], [`tasks`] and [`contacts`] here do
//! what [`crate::calendars`], [`crate::tasks`] and [`crate::contacts`] do there, on [`Collections`] in place of a
//! [`crate::Client`]. An `account` is a space, by its id.
//!
//! What is different: changes are made at once, also offline, and go out with [`Collections::sync`]. Nobody is
//! invited – participants are data –, and there are no private events: who sees a collection sees all of it. Two devices
//! may change one thing without knowing of each other; what does not show is in [`Opened::conflicts`]. A form is best
//! saved against what it was [`open`]ed with, by `update_opened`: what arrived meanwhile then stays.
//!
//! kernoid's apps do not show these collections yet.

pub mod calendars;
pub mod contacts;
pub mod tasks;

use std::sync::{Arc, Mutex, mpsc};

use kernoid_base::SpaceId;
use kernoid_crypt::stream::StreamId;
use kernoid_spaces::{SyncError, collections as kept, streams::Streams, vault::sealed::Sealed};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

pub use kernoid_spaces::collections::{Collection, Conflict, Kind, Properties, from_ics, from_vcf, ics_of, vcf_of};

use crate::{Error, Result};

type Work = Box<dyn FnOnce(&mut Streams) + Send>;

/// The spaces whose collections these are: a program's own, those of its vaults ([`crate::e2e::Vaults::collections`]),
/// or a node's among peers.
#[derive(Clone)]
pub struct Collections {
    run: Arc<dyn Fn(Work) -> Result<()> + Send + Sync>,
}

impl std::fmt::Debug for Collections {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Collections").finish_non_exhaustive()
    }
}

fn failed(error: SyncError) -> Error {
    match error {
        SyncError::Unreachable(error) => Error::Transport(error),
        error => Error::E2e(format!("space: {error}")),
    }
}

fn space_of(account: &str) -> Result<SpaceId> {
    account.parse().map_err(|_| Error::E2e(format!("not a space: {account}")))
}

fn stream_of(id: &str) -> Result<StreamId> {
    id.parse().map_err(|_| Error::E2e(format!("not a collection: {id}")))
}

impl Collections {
    /// Of spaces the program keeps itself.
    pub fn of(streams: Arc<Mutex<Streams>>) -> Self {
        Self::kept(streams, None)
    }

    pub(crate) fn kept(streams: Arc<Mutex<Streams>>, sealed: Option<Arc<Mutex<Sealed>>>) -> Self {
        let run = move |work: Work| {
            let poisoned = |_| Error::E2e("the spaces' store is poisoned".into());
            let mut streams = streams.lock().map_err(|_| poisoned(()))?;
            work(&mut streams);
            // What changed goes to the sealed file, also when the work failed halfway.
            if let Some(sealed) = &sealed {
                sealed.lock().map_err(|_| poisoned(()))?.save(&mut streams).map_err(failed)?;
            }
            Ok(())
        };
        Self { run: Arc::new(run) }
    }

    /// Of a node among peers: what is written goes to the devices connected at once.
    #[cfg(feature = "peer")]
    pub fn of_node(node: Arc<kernoid_spaces::peer::PeerNode>) -> Self {
        let run = move |work: Work| {
            node.with(work);
            Ok(())
        };
        Self { run: Arc::new(run) }
    }

    /// Runs `work` on the spaces, off the async runtime – to found a space, invite, join, see who is in it, or for what is
    /// in [`kernoid_spaces::collections`] and not here.
    pub async fn with<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Streams) -> std::result::Result<T, SyncError> + Send + 'static,
    ) -> Result<T> {
        let run = self.run.clone();
        tokio::task::spawn_blocking(move || {
            let (sender, done) = mpsc::channel();
            // The receiver is here until the work is done.
            run(Box::new(move |streams| drop(sender.send(work(streams)))))?;
            done.recv().map_err(|error| Error::E2e(error.to_string()))?.map_err(failed)
        })
        .await
        .map_err(|error| Error::E2e(error.to_string()))?
    }

    /// Sends what waits and takes what is new, over the space's relay. Among peers the node does that by itself.
    pub async fn sync(&self, account: &str) -> Result<()> {
        let space = space_of(account)?;
        self.with(move |streams| streams.sync(&space).map(drop)).await
    }

    /// The spaces of this device, as accounts.
    pub async fn accounts(&self) -> Result<Vec<String>> {
        self.with(|streams| Ok(streams.spaces()?.iter().map(ToString::to_string).collect())).await
    }

    /// The collections of every space that take `kind`, each with its space.
    async fn list(&self, kind: Kind) -> Result<Vec<(String, Collection)>> {
        self.with(move |streams| {
            let mut out = Vec::new();
            for space in streams.spaces()? {
                let found = kept::list(streams, &space)?.into_iter();
                let found = found.filter(|collection| collection.properties.takes.contains(&kind));
                out.extend(found.map(|collection| (space.to_string(), collection)));
            }
            Ok(out)
        })
        .await
    }

    /// Makes a collection in a space, for everyone in it or – `private` – for this device's person alone; its id.
    pub async fn make(&self, account: &str, properties: &Properties, private: bool) -> Result<String> {
        let (space, properties) = (space_of(account)?, properties.clone());
        self.with(move |streams| {
            let me = if private { Some(streams.person(&space)?) } else { None };
            Ok(kept::make(streams, &space, me.as_ref(), &properties)?.to_string())
        })
        .await
    }

    /// Changes the name, colour, description and time zone of a collection; what it takes stays.
    pub async fn set_properties(&self, account: &str, id: &str, properties: &Properties) -> Result<()> {
        let (space, stream, properties) = (space_of(account)?, stream_of(id)?, properties.clone());
        self.with(move |streams| kept::set_properties(streams, &space, &stream, &properties)).await
    }

    /// Removes a collection with everything in it, for everyone ([`kept::remove_collection`]). Needs the permission `purge`.
    pub async fn remove(&self, account: &str, id: &str) -> Result<()> {
        let (space, stream) = (space_of(account)?, stream_of(id)?);
        self.with(move |streams| kept::remove_collection(streams, &space, &stream)).await
    }

    /// Opens an object to show and change it; `None` if it is gone. The id of an instance opens its series.
    pub async fn open(&self, account: &str, id: &str) -> Result<Option<Opened>> {
        let (space, id, account) = (space_of(account)?, id.to_owned(), account.to_owned());
        self.with(move |streams| {
            for collection in kept::list(streams, &space)? {
                let contents = kept::read(streams, &space, &collection.stream)?;
                if let Some(item) = contents.item(&id) {
                    return Ok(Some(Opened { account, collection: collection.stream, item: item.clone() }));
                }
            }
            Ok(None)
        })
        .await
    }

    /// Decides the conflicts of an object for what it shows.
    pub async fn settle(&self, opened: &Opened) -> Result<()> {
        let (space, opened) = (space_of(&opened.account)?, opened.clone());
        self.with(move |streams| kept::settle(streams, &space, &opened.collection, &opened.item)).await
    }

    /// Changes what was opened by a patch (RFC 8620, 5.3) against how it was then.
    async fn change(&self, opened: &Opened, patch: Map<String, Value>) -> Result<()> {
        let (space, opened) = (space_of(&opened.account)?, opened.clone());
        let mut wanted = opened.item.object.clone();
        kernoid_pim::jmap::patch(&mut wanted, &patch).map_err(|error| Error::E2e(error.to_string()))?;
        self.with(move |streams| kept::change(streams, &space, &opened.collection, &opened.item, wanted)).await
    }

    /// Changes an object as it is now, and moves it into another collection of its space if `into` is one.
    async fn patch(&self, account: &str, id: &str, patch: Map<String, Value>, into: Option<&str>) -> Result<()> {
        let (space, id, into) = (space_of(account)?, id.to_owned(), into.map(stream_of).transpose()?);
        self.with(move |streams| {
            let (stream, _) = kept::find(streams, &space, &id)?;
            match into.filter(|into| *into != stream) {
                Some(into) => kept::move_to(streams, &space, &stream, &id, &into, &patch).map(drop),
                None => kept::patch(streams, &space, &stream, &id, &patch),
            }
        })
        .await
    }

    async fn create(&self, account: &str, collection: &str, object: Map<String, Value>) -> Result<String> {
        let (space, stream) = (space_of(account)?, stream_of(collection)?);
        self.with(move |streams| kept::create(streams, &space, &stream, object)).await
    }

    async fn import(
        &self,
        account: &str,
        collection: &str,
        objects: Vec<Map<String, Value>>,
    ) -> Result<(usize, Vec<String>)> {
        let (space, stream) = (space_of(account)?, stream_of(collection)?);
        let done = self.with(move |streams| kept::import(streams, &space, &stream, objects)).await?;
        Ok((done.made, done.refused))
    }

    async fn destroy(&self, account: &str, id: &str) -> Result<()> {
        let (space, id) = (space_of(account)?, id.to_owned());
        self.with(move |streams| {
            let (stream, _) = kept::find(streams, &space, &id)?;
            kept::remove(streams, &space, &stream, &id)
        })
        .await
    }

    /// The contents of a collection.
    async fn contents(&self, account: &str, collection: &str) -> Result<kept::Contents> {
        let (space, stream) = (space_of(account)?, stream_of(collection)?);
        self.with(move |streams| kept::read(streams, &space, &stream)).await
    }
}

/// An object as it was opened: what a form is saved against.
#[derive(Debug, Clone)]
pub struct Opened {
    account: String,
    collection: StreamId,
    item: kept::Item,
}

impl Opened {
    /// The collection it is in, by its id.
    pub fn collection(&self) -> String {
        self.collection.to_string()
    }

    /// What other devices wrote at the same time and does not show.
    pub fn conflicts(&self) -> &[Conflict] {
        &self.item.conflicts
    }

    /// The object, every property: to write it to a file, or to make it on a server.
    pub fn raw(&self) -> Map<String, Value> {
        self.item.plain()
    }

    pub fn event(&self) -> Option<crate::calendars::Event> {
        calendars::event_of(self.item.object.clone(), &self.account, &self.collection())
    }

    pub fn task(&self) -> Option<crate::tasks::Task> {
        tasks::task_of(self.item.object.clone(), &self.account, &self.collection())
    }

    pub fn card(&self) -> Option<crate::contacts::Card> {
        contacts::card_of(self.item.object.clone(), &self.account, &self.collection())
    }
}

/// An object as one of the types of the calls to a server – `None` if somebody wrote there what is not one: it must not
/// hide the others.
fn typed<T: DeserializeOwned>(mut object: Map<String, Value>, kind: Kind, collections: &str, id: &str) -> Option<T> {
    if Kind::of(&object) != Some(kind) {
        return None;
    }
    object.insert(collections.to_owned(), json!({ id: true }));
    serde_json::from_value(Value::Object(object)).ok()
}

/// What a form changes: its properties that are not as the form of the object before had them. So what the form does not
/// show – the rest of a location, a second note – stays unless the user changed it.
fn changed(before: Option<Value>, form: Value) -> Map<String, Value> {
    let Value::Object(mut form) = form else { return Map::new() };
    if let Some(before) = before {
        form.retain(|key, value| before.get(key) != Some(value));
    }
    form.remove("@type");
    form
}

fn without_nulls(form: Value) -> Map<String, Value> {
    let Value::Object(mut form) = form else { return Map::new() };
    form.retain(|_, value| !value.is_null());
    form
}
