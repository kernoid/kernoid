// SPDX-License-Identifier: MIT
//! Calendars, task lists and address books in a space (KPR 0004, 23): the objects of a server's collections –
//! JSCalendar `Event` and `Task`, JSContact `Card` –, end to end encrypted, over a relay, among peers and offline.
//!
//! A collection is a stream that says so ([`make`], [`list`]). Its [`Contents`] follow from the changes in it alone:
//! two devices that have the same events show the same, in whatever order they came. Changes to different places of one
//! object both hold; of two to the same one the last holds and the other is a [`Conflict`], until somebody decides
//! ([`settle`]). A change beats a deletion made without knowing of it.
//!
//! ```
//! use kernoid_spaces::{collections, store::Store, streams::Streams};
//! # use serde_json::json;
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut streams = Streams::open(kernoid_crypt::Domain::KERNOID, "laptop-1".parse()?, Store::in_memory()?);
//! let (space, _code) = streams.found_local(Some("Laptop"), Some("Ada"))?;
//! let work = collections::Properties { name: "Work".into(), takes: [collections::Kind::Event].into(), ..Default::default() };
//! let work = collections::make(&mut streams, &space, None, &work)?;
//! let event = json!({ "@type": "Event", "title": "Plans", "start": "2026-11-05T10:00:00", "duration": "PT1H" });
//! let id = collections::create(&mut streams, &space, &work, event.as_object().unwrap().clone())?;
//! // What the user was shown, and what they made of it: only the difference is written.
//! let shown = collections::read(&streams, &space, &work)?.item(&id).unwrap().clone();
//! let mut wanted = shown.object.clone();
//! wanted.insert("title".into(), "Better plans".into());
//! collections::change(&mut streams, &space, &work, &shown, wanted)?;
//! assert_eq!(collections::read(&streams, &space, &work)?.item(&id).unwrap().object["title"], "Better plans");
//! # Ok(())
//! # }
//! ```
//!
//! Everything here is synchronous: the store and the relay's requests block. Who is in the space and what they may is the
//! space's ([`Streams`]); there are no objects hidden from a member who sees the collection.

mod instances;
mod merge;
mod object;
#[cfg(all(test, feature = "sqlite"))]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use jiff::{Timestamp, tz::TimeZone};
use kernoid_core::{Sha256Hash, SpaceId, log::Event as Record};
use kernoid_crypt::stream::{Permission, PersonId, StreamId};
use kernoid_pim::{ical, jmap, jscalendar, jscontact, task, time, tz, vcard};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub use instances::MAX_INSTANCES;
pub use merge::{Conflict, Object};

use crate::{
    SyncError, now_ms, state_error,
    store::streams::{Parent, StreamBackend},
    streams::Streams,
};
use instances::parts;
use merge::{Change, MAX_UID, Merged, Written, merge};
use object::{Writes, check, own, size, writes};

/// Why something failed.
pub type Result<T> = std::result::Result<T, SyncError>;

const COLLECTION: &str = "collection";
const CHANGE: &str = "collection_change";
/// In the space stream: a collection was removed. A relay only forgets a purged stream and tells nobody.
const REMOVED: &str = "collection_removed";
/// Who writes the files ([`Contents::to_ics`]).
const PRODUCT: &str = "-//kernoid//kernoid-spaces//EN";
/// How much one event of several changes holds, about.
const MAX_BATCH: usize = 1024 * 1024;

/// What a collection can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Kind {
    Event,
    Task,
    Card,
}

impl Kind {
    /// Its `@type`.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Event => "Event",
            Kind::Task => "Task",
            Kind::Card => "Card",
        }
    }

    /// The kind of an object.
    pub fn of(object: &Object) -> Option<Self> {
        let kind = object.get("@type")?.as_str()?;
        [Kind::Event, Kind::Task, Kind::Card].into_iter().find(|known| known.name() == kind)
    }
}

/// What a collection is called and holds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Properties {
    pub name: String,
    /// What it holds. Events and tasks may be together; cards are alone.
    pub takes: BTreeSet<Kind>,
    /// A CSS colour.
    pub color: Option<String>,
    pub description: Option<String>,
    /// The IANA name of the zone in which times without one are read.
    pub time_zone: Option<String>,
}

impl Properties {
    fn to_object(&self) -> Object {
        let takes: Object = self.takes.iter().map(|kind| (kind.name().to_owned(), json!(true))).collect();
        let text = |value: &Option<String>| value.as_ref().map_or(Value::Null, |text| json!(text));
        Object::from_iter([
            ("name".to_owned(), json!(self.name)),
            ("takes".to_owned(), Value::Object(takes)),
            ("color".to_owned(), text(&self.color)),
            ("description".to_owned(), text(&self.description)),
            ("timeZone".to_owned(), text(&self.time_zone)),
        ])
    }

    /// Whatever somebody wrote there: what cannot be read is absent.
    fn read(object: &Object) -> Self {
        let text = |key: &str| object.get(key).and_then(Value::as_str).map(str::to_owned);
        let takes = object.get("takes").and_then(Value::as_object);
        let takes = [Kind::Event, Kind::Task, Kind::Card]
            .into_iter()
            .filter(|kind| takes.is_some_and(|takes| takes.get(kind.name()) == Some(&json!(true))))
            .collect();
        Self {
            name: text("name").unwrap_or_default(),
            takes,
            color: text("color"),
            description: text("description"),
            time_zone: text("timeZone"),
        }
    }
}

/// A collection of a space.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Collection {
    #[serde(skip)]
    pub stream: StreamId,
    #[serde(flatten)]
    pub properties: Properties,
    /// Whether this device may change it and what is in it.
    pub writable: bool,
    /// Whether this device may remove it ([`remove_collection`]).
    pub removable: bool,
    /// Other names and colours given at the same time ([`set_properties`] with any of them decides).
    pub conflicts: Vec<Conflict>,
}

/// An object of a collection, as it was read.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    /// Its id towards programs: of the collection and the uid, the same on every device.
    pub id: String,
    pub uid: String,
    /// The JSCalendar or JSContact object, with `id`, `updated` and `created`.
    pub object: Object,
    /// What others wrote at the same time and does not show.
    pub conflicts: Vec<Conflict>,
    seen: Vec<Sha256Hash>,
}

/// What is in a collection.
#[derive(Debug, Clone, Default)]
pub struct Contents {
    pub properties: Properties,
    /// How many changes are passed over, since they do not keep to the rules.
    pub refused: usize,
    /// How many events of the collection are not shown yet, as they are dated too far ahead ([`crate::streams::StreamLog`]): changes
    /// that seem to be missing. A program says so.
    pub held_back: usize,
    items: BTreeMap<String, Item>,
    /// By uid what a new object of this uid had seen: the deletion of the one before.
    gone: HashMap<String, Vec<Sha256Hash>>,
}

fn id_of(stream: &StreamId, uid: &str) -> String {
    Sha256Hash::of(format!("{stream}\n{uid}").as_bytes()).0[..16].iter().map(|byte| format!("{byte:02x}")).collect()
}

fn utc(ms: u64) -> String {
    let at = i64::try_from(ms).ok().and_then(|ms| Timestamp::from_millisecond(ms).ok()).unwrap_or(Timestamp::MAX);
    time::format_utc(at)
}

/// The changes in a stream: of the collection itself, and by uid.
#[derive(Default)]
struct Changes {
    itself: Vec<Change>,
    objects: BTreeMap<String, Vec<Change>>,
    refused: usize,
    held_back: usize,
    /// What only those who see the collection know, and whoever removes it names: nobody else can hide it.
    keys: BTreeSet<String>,
}

impl Changes {
    fn take(&mut self, hash: Sha256Hash, event: &Record) {
        let read = |written| Change::read(hash, event.device().clone(), event.time.wall_ms, written);
        if event.kind == COLLECTION {
            self.keys.extend(event.members.get("key").and_then(Value::as_str).map(str::to_owned));
            let written: Option<Written> = serde_json::from_value(Value::Object(event.members.clone())).ok();
            match written.filter(|written| !written.gone).and_then(read) {
                Some(change) => self.itself.push(change),
                None => self.refused += 1,
            }
        }
        if event.kind != CHANGE {
            return;
        }
        let Some(objects) = event.members.get("objects").and_then(Value::as_array) else {
            self.refused += 1;
            return;
        };
        let mut had: HashSet<&str> = HashSet::new();
        for object in objects {
            let uid = object.get("uid").and_then(Value::as_str).filter(|uid| (1..=MAX_UID).contains(&uid.len()));
            let change = uid.filter(|uid| had.insert(uid)).and_then(|uid| {
                let written: Written = serde_json::from_value(object.clone()).ok()?;
                Some((uid, read(written)?))
            });
            match change {
                Some((uid, change)) => self.objects.entry(uid.to_owned()).or_default().push(change),
                None => self.refused += 1,
            }
        }
    }
}

/// The changes in a stream; none of a collection that was removed.
fn changes<B: StreamBackend>(streams: &Streams<B>, space: &SpaceId, stream: &StreamId) -> Result<Changes> {
    changes_but(streams, space, stream, &removed(streams, space)?)
}

fn changes_but<B: StreamBackend>(
    streams: &Streams<B>,
    space: &SpaceId,
    stream: &StreamId,
    removed: &HashSet<(String, String)>,
) -> Result<Changes> {
    let log = streams.log(space, stream)?;
    let mut changes = Changes { held_back: log.held_back.len(), ..Changes::default() };
    log.shown.ordered().into_iter().for_each(|(hash, event)| changes.take(hash, event));
    let name = stream.to_string();
    let gone = changes.keys.iter().any(|key| removed.contains(&(name.clone(), key.clone())));
    Ok(if gone { Changes::default() } else { changes })
}

/// The streams the space stream calls removed, each with the key it was named by.
fn removed<B: StreamBackend>(streams: &Streams<B>, space: &SpaceId) -> Result<HashSet<(String, String)>> {
    let log = streams.log(space, &streams.space_stream(space)?)?.shown;
    let events = log.ordered().into_iter().map(|(_, event)| event).filter(|event| event.kind == REMOVED);
    let text = |event: &Record, key: &str| event.members.get(key).and_then(Value::as_str).map(str::to_owned);
    Ok(events.filter_map(|event| Some((text(event, "stream")?, text(event, "key")?))).collect())
}

/// Whether the space's roster gives this device a permission.
fn may<B: StreamBackend>(streams: &Streams<B>, space: &SpaceId, permission: Permission) -> bool {
    let me = streams.device_id(space).ok();
    let roster = streams.roster(space).ok();
    me.zip(roster).is_some_and(|(me, roster)| roster.device(&me).is_some_and(|device| device.may(permission)))
}

fn no_collection(stream: &StreamId) -> SyncError {
    state_error(format!("not a collection: {stream}"))
}

/// The collections this device sees in a space, by name. Other streams – a vault's, another program's – are passed over.
pub fn list<B: StreamBackend>(streams: &Streams<B>, space: &SpaceId) -> Result<Vec<Collection>> {
    let writable = may(streams, space, Permission::Write);
    let removable = may(streams, space, Permission::Purge);
    let removed = removed(streams, space)?;
    let mut out = Vec::new();
    for state in streams.streams(space)? {
        if state.inbox {
            continue;
        }
        let found = merge(&changes_but(streams, space, &state.stream, &removed)?.itself);
        let Some(object) = found.object.filter(|_| !found.seen.is_empty()) else { continue };
        let (properties, conflicts) = (Properties::read(&object), found.conflicts);
        out.push(Collection { stream: state.stream, properties, writable, removable, conflicts });
    }
    out.sort_by_cached_key(|found| (found.properties.name.to_lowercase(), found.stream.to_string()));
    Ok(out)
}

/// Makes a collection: for everybody in the space, or for one person – this device's ([`Streams::person`]) or another –,
/// who can be joined by others later ([`Streams::share`]). Needs `write`.
pub fn make<B: StreamBackend>(
    streams: &mut Streams<B>,
    space: &SpaceId,
    only_for: Option<&PersonId>,
    properties: &Properties,
) -> Result<StreamId> {
    let cards = properties.takes.contains(&Kind::Card);
    if properties.takes.is_empty() || (cards && properties.takes.len() > 1) {
        return Err(state_error("a collection holds events, tasks or both, or cards"));
    }
    known_zone(properties)?;
    let parent = match only_for {
        Some(person) => Parent::Person(person.clone()),
        None => Parent::Stream(streams.space_stream(space)?),
    };
    let stream = streams.new_stream(space, &parent)?;
    let key = StreamId::generate().to_string();
    let event = json!({ "kind": COLLECTION, "new": true, "set": properties.to_object(), "key": key });
    streams.write(space, &stream, &event)?;
    Ok(stream)
}

fn known_zone(properties: &Properties) -> Result<()> {
    match &properties.time_zone {
        Some(name) if tz::iana(name).is_none() => Err(state_error(format!("no such time zone: {name}"))),
        _ => Ok(()),
    }
}

/// Gives a collection the name, colour, description and time zone of `properties`; what it takes stays. Only what
/// differs is written; conflicts are over.
pub fn set_properties<B: StreamBackend>(
    streams: &mut Streams<B>,
    space: &SpaceId,
    stream: &StreamId,
    properties: &Properties,
) -> Result<()> {
    let found = merge(&changes(streams, space, stream)?.itself);
    let before = found.object.filter(|_| !found.seen.is_empty()).ok_or_else(|| no_collection(stream))?;
    known_zone(properties)?;
    let mut set = properties.to_object();
    set.remove("takes");
    let argued = |key: &str| found.conflicts.iter().any(|conflict| conflict.place.as_deref() == Some(key));
    set.retain(|key, value| before.get(key).unwrap_or(&Value::Null) != value || argued(key));
    if !set.is_empty() {
        streams.write(space, stream, &json!({ "kind": COLLECTION, "seen": found.seen, "set": set }))?;
    }
    Ok(())
}

/// Removes a collection with everything in it, for everyone: what others change meanwhile goes too. Needs `purge`. The
/// relay forgets it, and so do peers; a device that followed it over a relay no longer shows it, but still has it stored.
pub fn remove_collection<B: StreamBackend>(streams: &mut Streams<B>, space: &SpaceId, stream: &StreamId) -> Result<()> {
    let changes = changes(streams, space, stream)?;
    if changes.itself.is_empty() {
        return Err(no_collection(stream));
    }
    if !may(streams, space, Permission::Purge) {
        return Err(state_error("this device may not remove collections"));
    }
    if let Some(key) = changes.keys.first() {
        let root = streams.space_stream(space)?;
        streams.write(space, &root, &json!({ "kind": REMOVED, "stream": stream.to_string(), "key": key }))?;
    }
    streams.purge(space, stream)
}

/// What is in a collection now. It is read from the whole log: a program that shows it keeps it until something is new.
pub fn read<B: StreamBackend>(streams: &Streams<B>, space: &SpaceId, stream: &StreamId) -> Result<Contents> {
    let changes = changes(streams, space, stream)?;
    let itself = merge(&changes.itself).object.filter(|_| !changes.itself.is_empty());
    let properties = Properties::read(&itself.ok_or_else(|| no_collection(stream))?);
    let mut contents =
        Contents { properties, refused: changes.refused, held_back: changes.held_back, ..Contents::default() };
    for (uid, changes) in changes.objects {
        let Merged { object, seen, conflicts, first, last } = merge(&changes);
        let id = id_of(stream, &uid);
        let kept =
            object.filter(|object| Kind::of(object).is_some_and(|kind| contents.properties.takes.contains(&kind)));
        let Some(mut object) = kept else {
            contents.gone.insert(uid, seen);
            continue;
        };
        object.insert("id".into(), json!(id));
        object.insert("uid".into(), json!(uid));
        object.insert("updated".into(), json!(utc(last)));
        object.entry("created").or_insert_with(|| json!(utc(first)));
        contents.items.insert(id.clone(), Item { id, uid, object, conflicts, seen });
    }
    Ok(contents)
}

impl Item {
    /// The object without what is derived – `id`, `updated` –: to make it elsewhere, as on a server.
    pub fn plain(&self) -> Object {
        own(self.object.clone())
    }
}

impl Contents {
    /// Every object, what repeats once.
    pub fn items(&self) -> impl Iterator<Item = &Item> {
        self.items.values()
    }

    /// An object by its id; for the id of an instance its series.
    pub fn item(&self, id: &str) -> Option<&Item> {
        self.items.get(id.split_once('_').map_or(id, |(id, _)| id))
    }

    /// The object an id names; an instance as JMAP shows it, if its series has it.
    pub fn object(&self, id: &str) -> Option<Object> {
        let (_, instance) = parts(id).ok()?;
        let item = self.item(id)?;
        match instance {
            None => Some(item.object.clone()),
            Some(key) => instances::find(item, &key, &self.zone()),
        }
    }

    /// The zone in which times without one are read.
    pub fn zone(&self) -> TimeZone {
        self.properties.time_zone.as_deref().and_then(tz::iana).unwrap_or(TimeZone::UTC)
    }

    /// The events and tasks as an iCalendar file.
    pub fn to_ics(&self) -> Result<String> {
        ics_of(self.items().map(|item| item.object.clone()))
    }

    /// The contacts as a vCard file, version 4.0.
    pub fn to_vcf(&self) -> Result<String> {
        vcf_of(self.items().map(|item| item.object.clone()))
    }

    fn wanted(&self, id: &str) -> Result<&Item> {
        self.item(id).ok_or_else(|| state_error(format!("no such object: {id}")))
    }
}

/// Events and tasks as an iCalendar file; other objects are left out.
pub fn ics_of(objects: impl IntoIterator<Item = Object>) -> Result<String> {
    let objects: Vec<Object> = objects
        .into_iter()
        .filter(|object| matches!(Kind::of(object), Some(Kind::Event | Kind::Task)))
        .map(|object| {
            let updated = object.get("updated").cloned().unwrap_or_else(|| json!(utc(now_ms())));
            let mut object = own(object);
            object.insert("updated".into(), updated);
            object
        })
        .collect();
    jscalendar::to_icalendar(&objects, PRODUCT)
        .map(|calendar| calendar.to_string())
        .map_err(|error| state_error(error.to_string()))
}

/// Contacts as a vCard file; other objects are left out.
pub fn vcf_of(objects: impl IntoIterator<Item = Object>) -> Result<String> {
    let mut out = String::new();
    for card in objects.into_iter().filter(|object| Kind::of(object) == Some(Kind::Card)) {
        let card = jscontact::to_vcard(&own(card)).map_err(|error| state_error(error.to_string()))?;
        out.push_str(&card.write(vcard::Version::V4_0));
    }
    Ok(out)
}

/// The events and tasks of an iCalendar file, a series with its exceptions as one; for [`import`], which refuses a series
/// in a time zone of the file's own that is none of the IANA database.
pub fn from_ics(text: &str) -> Result<Vec<Object>> {
    let calendars = ical::parse_all(text).map_err(|_| state_error("not an iCalendar file"))?;
    let objects = calendars.iter().flat_map(jscalendar::from_file);
    Ok(objects.filter(|object| Kind::of(object).is_some()).collect())
}

/// The contacts of a vCard file; for [`import`].
pub fn from_vcf(text: &str) -> Result<Vec<Object>> {
    let cards = vcard::parse_all(text).map_err(|_| state_error("not a vCard file"))?;
    Ok(cards.iter().map(jscontact::from_vcard).collect())
}

/// One change in an event.
fn change_of(uid: &str, seen: &[Sha256Hash], (set, text): Writes, new: bool) -> Value {
    let written = Written { seen: seen.to_vec(), set: Some(set), text, new, gone: false };
    with_uid(uid, &written)
}

fn with_uid(uid: &str, written: &Written) -> Value {
    let mut change = serde_json::to_value(written).expect("strings and JSON");
    change["uid"] = json!(uid);
    change
}

fn write<B: StreamBackend>(
    streams: &mut Streams<B>,
    space: &SpaceId,
    stream: &StreamId,
    objects: Vec<Value>,
) -> Result<()> {
    streams.write(space, stream, &json!({ "kind": CHANGE, "objects": objects })).map(drop)
}

/// A uid nobody else has: a UUID of version 4.
fn new_uid() -> String {
    let mut bytes = kernoid_core::random::<16>();
    bytes[6] = bytes[6] & 0x0f | 0x40;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}

/// An object as it is made: with a uid, a type and what a task has when it is completed.
fn prepared(object: Object, takes: &BTreeSet<Kind>) -> Result<(String, Object)> {
    let mut object = own(object);
    if !object.contains_key("@type")
        && let (Some(kind), 1) = (takes.first(), takes.len())
    {
        object.insert("@type".into(), json!(kind.name()));
    }
    let uid = match object.get("uid") {
        None => new_uid(),
        Some(uid) => uid.as_str().unwrap_or_default().to_owned(),
    };
    if !(1..=MAX_UID).contains(&uid.len()) {
        return Err(state_error(format!("a uid has 1 to {MAX_UID} bytes")));
    }
    object.insert("uid".into(), json!(uid));
    match Kind::of(&object) {
        Some(Kind::Task) => {
            object.entry("version").or_insert(json!(task::VERSION));
            object = touched(object, None);
        }
        Some(Kind::Card) => drop(object.entry("version").or_insert(json!("1.0"))),
        _ => {}
    }
    check(&object, takes, 0)?;
    Ok((uid, object))
}

/// A task with the time it was completed, or without.
fn touched(mut object: Object, before: Option<&Object>) -> Object {
    let now =
        i64::try_from(now_ms()).ok().and_then(|ms| Timestamp::from_millisecond(ms).ok()).unwrap_or(Timestamp::MAX);
    task::touch(&mut object, before, now);
    own(object)
}

/// Makes an object – complete, but for a `uid`, which it is given –; its id. An object of the same `uid` must not be
/// there; one that was deleted does not matter.
pub fn create<B: StreamBackend>(
    streams: &mut Streams<B>,
    space: &SpaceId,
    stream: &StreamId,
    object: Object,
) -> Result<String> {
    let contents = read(streams, space, stream)?;
    let (uid, change) = creation(&contents, stream, object)?;
    write(streams, space, stream, vec![change])?;
    Ok(id_of(stream, &uid))
}

fn creation(contents: &Contents, stream: &StreamId, object: Object) -> Result<(String, Value)> {
    let (uid, object) = prepared(object, &contents.properties.takes)?;
    if contents.items.contains_key(&id_of(stream, &uid)) {
        return Err(state_error(format!("there already: {uid}")));
    }
    let seen = contents.gone.get(&uid).map(Vec::as_slice).unwrap_or_default();
    let change = change_of(&uid, seen, writes(None, &object), true);
    Ok((uid, change))
}

/// What [`import`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Imported {
    pub made: usize,
    /// Why the others were not made, each with its title or uid.
    pub refused: Vec<String>,
}

/// Makes the objects of a file or of a server's collection – several in one event. What cannot be taken, or is there
/// already, is named and does not stop the rest.
pub fn import<B: StreamBackend>(
    streams: &mut Streams<B>,
    space: &SpaceId,
    stream: &StreamId,
    objects: Vec<Object>,
) -> Result<Imported> {
    let contents = read(streams, space, stream)?;
    let mut done = Imported::default();
    let mut had: HashSet<String> = HashSet::new();
    let mut batch = Vec::new();
    for object in objects {
        let name = object.get("title").or_else(|| object.get("uid")).and_then(Value::as_str).unwrap_or("?").to_owned();
        let made = creation(&contents, stream, object).and_then(|(uid, change)| {
            if had.insert(uid.clone()) { Ok(change) } else { Err(state_error(format!("twice: {uid}"))) }
        });
        match made {
            Err(error) => done.refused.push(format!("{name}: {error}")),
            Ok(change) => batch.push(change),
        }
    }
    done.made = batch.len();
    write_all(streams, space, stream, batch)?;
    Ok(done)
}

/// Writes changes, several in one event as far as they fit.
fn write_all<B: StreamBackend>(
    streams: &mut Streams<B>,
    space: &SpaceId,
    stream: &StreamId,
    changes: Vec<Value>,
) -> Result<()> {
    let (mut batch, mut full) = (Vec::new(), 0);
    for change in changes {
        let size = change.to_string().len();
        if !batch.is_empty() && full + size > MAX_BATCH {
            write(streams, space, stream, std::mem::take(&mut batch))?;
            full = 0;
        }
        full += size;
        batch.push(change);
    }
    if batch.is_empty() { Ok(()) } else { write(streams, space, stream, batch) }
}

/// What makes `wanted` of `shown`; none if that is nothing.
fn difference(takes: &BTreeSet<Kind>, shown: &Item, wanted: Object) -> Result<Option<Value>> {
    let (before, mut wanted) = (own(shown.object.clone()), own(wanted));
    if wanted.get("uid") != before.get("uid") || wanted.get("@type") != before.get("@type") {
        return Err(state_error("uid and @type stay as they are"));
    }
    if Kind::of(&wanted) == Some(Kind::Task) {
        wanted = touched(wanted, Some(&before));
    }
    let difference = writes(Some(&before), &wanted);
    if difference == Writes::default() {
        return Ok(None);
    }
    check(&wanted, takes, size(&before))?;
    Ok(Some(change_of(&shown.uid, &shown.seen, difference, false)))
}

/// Changes an object from how it was shown to how it is wanted, both whole. What arrived meanwhile stays: only the
/// difference is written, and where another device wrote the same place without knowing, there is a [`Conflict`].
pub fn change<B: StreamBackend>(
    streams: &mut Streams<B>,
    space: &SpaceId,
    stream: &StreamId,
    shown: &Item,
    wanted: Object,
) -> Result<()> {
    let takes = read(streams, space, stream)?.properties.takes;
    write_all(streams, space, stream, difference(&takes, shown, wanted)?.into_iter().collect())
}

/// Changes an object as it is now by a patch (RFC 8620, 5.3) – with the id of an instance only that one.
pub fn patch<B: StreamBackend>(
    streams: &mut Streams<B>,
    space: &SpaceId,
    stream: &StreamId,
    id: &str,
    patch: &Object,
) -> Result<()> {
    let contents = read(streams, space, stream)?;
    let item = contents.wanted(id)?;
    let wanted = patched(&contents, item, id, patch)?;
    write_all(streams, space, stream, difference(&contents.properties.takes, item, wanted)?.into_iter().collect())
}

/// Changes objects of any collections of a space by one patch, like [`patch`]; those of one collection in one event. What
/// cannot be changed does not stop the rest: the first reason comes back once the others are done.
pub fn patch_all<B: StreamBackend>(
    streams: &mut Streams<B>,
    space: &SpaceId,
    ids: &[String],
    patch: &Object,
) -> Result<()> {
    on_all(streams, space, ids, Some(patch))
}

/// Deletes objects of any collections of a space, like [`remove`]; as [`patch_all`] changes them.
pub fn remove_all<B: StreamBackend>(streams: &mut Streams<B>, space: &SpaceId, ids: &[String]) -> Result<()> {
    on_all(streams, space, ids, None)
}

/// Patches objects, or removes them. Several instances of one series are one change of it.
fn on_all<B: StreamBackend>(
    streams: &mut Streams<B>,
    space: &SpaceId,
    ids: &[String],
    patch: Option<&Object>,
) -> Result<()> {
    let left_out = Object::from_iter([("excluded".to_owned(), json!(true))]);
    let mut wanted: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for id in ids {
        wanted.entry(id.split_once('_').map_or(id.as_str(), |(id, _)| id)).or_default().push(id);
    }
    let mut failed = None;
    for collection in list(streams, space)? {
        if wanted.is_empty() {
            break;
        }
        let contents = read(streams, space, &collection.stream)?;
        let mut changes = Vec::new();
        wanted.retain(|whole, ids| {
            let Some(item) = contents.item(whole) else { return true };
            if patch.is_none() && ids.contains(whole) {
                let gone = Written { seen: item.seen.clone(), gone: true, ..Written::default() };
                changes.push(with_uid(&item.uid, &gone));
                return false;
            }
            let mut changed = item.clone();
            for id in ids {
                match patched(&contents, &changed, id, patch.unwrap_or(&left_out)) {
                    Ok(object) => changed.object = object,
                    Err(error) => drop(failed.get_or_insert(error)),
                }
            }
            match difference(&contents.properties.takes, item, changed.object) {
                Ok(change) => changes.extend(change),
                Err(error) => drop(failed.get_or_insert(error)),
            }
            false
        });
        write_all(streams, space, &collection.stream, changes)?;
    }
    if let Some(id) = wanted.into_values().flatten().next() {
        failed.get_or_insert_with(|| state_error(format!("no such object: {id}")));
    }
    failed.map_or(Ok(()), Err)
}

/// The object `id` is of, as `patch` makes it: for an instance its series with another override.
fn patched(contents: &Contents, item: &Item, id: &str, patch: &Object) -> Result<Object> {
    let mut wanted = item.object.clone();
    let Some(key) = parts(id)?.1 else {
        jmap::patch(&mut wanted, patch).map_err(|error| state_error(error.to_string()))?;
        return Ok(wanted);
    };
    if instances::find(item, &key, &contents.zone()).is_none() {
        return Err(state_error(format!("no such instance: {id}")));
    }
    let excluded = patch.get("excluded") == Some(&json!(true));
    let mut own = match jscalendar::override_at(&wanted, &key) {
        Some(before) if !excluded => before,
        _ => Object::new(),
    };
    for (place, value) in patch {
        let first = jmap::pointer_parts(place).into_iter().next().unwrap_or_default();
        if task::is_of_the_series(&first) {
            return Err(state_error(format!("{first} belongs to the series")));
        }
        // What the override says of this place or below it is over; what it says above it is changed there.
        own.retain(|known, _| known != place && !known.starts_with(&format!("{place}/")));
        let above = own.iter_mut().find_map(|(known, value)| Some((place.strip_prefix(&format!("{known}/"))?, value)));
        match above {
            Some((rest, Value::Object(within))) => {
                let within_patch = Object::from_iter([(rest.to_owned(), value.clone())]);
                jmap::patch(within, &within_patch).map_err(|error| state_error(error.to_string()))?;
            }
            Some(_) => return Err(state_error(format!("nothing at {place}"))),
            None => drop(own.insert(place.clone(), value.clone())),
        }
    }
    let overrides = wanted.entry("recurrenceOverrides").or_insert_with(|| json!({}));
    let overrides = overrides.as_object_mut().ok_or_else(|| state_error("recurrenceOverrides: not an object"))?;
    overrides.insert(key, Value::Object(own));
    Ok(wanted)
}

/// Decides the conflicts of an object for what it shows: it stays as it is, and they are over.
pub fn settle<B: StreamBackend>(
    streams: &mut Streams<B>,
    space: &SpaceId,
    stream: &StreamId,
    shown: &Item,
) -> Result<()> {
    if shown.conflicts.is_empty() {
        return Ok(());
    }
    let places = shown.conflicts.iter().filter_map(|conflict| conflict.place.as_deref());
    let writes = object::again(&shown.object, places);
    write(streams, space, stream, vec![change_of(&shown.uid, &shown.seen, writes, false)])
}

/// Deletes an object, or leaves one instance out of its series. Somebody who changes it without knowing keeps it.
pub fn remove<B: StreamBackend>(streams: &mut Streams<B>, space: &SpaceId, stream: &StreamId, id: &str) -> Result<()> {
    if parts(id)?.1.is_some() {
        return patch(streams, space, stream, id, &Object::from_iter([("excluded".to_owned(), json!(true))]));
    }
    let contents = read(streams, space, stream)?;
    let item = contents.wanted(id)?;
    let gone = Written { seen: item.seen.clone(), gone: true, ..Written::default() };
    write(streams, space, stream, vec![with_uid(&item.uid, &gone)])
}

/// Moves an object into another collection of the space, first made there and then deleted here; its new id. With `patch`
/// it is changed on the way. One that is there already as it would be made is only deleted here: a move that stopped
/// halfway can be made again.
pub fn move_to<B: StreamBackend>(
    streams: &mut Streams<B>,
    space: &SpaceId,
    from: &StreamId,
    id: &str,
    to: &StreamId,
    patch: &Object,
) -> Result<String> {
    if parts(id)?.1.is_some() {
        return Err(state_error("an instance moves with its series"));
    }
    let contents = read(streams, space, from)?;
    let item = contents.wanted(id)?;
    let object = patched(&contents, item, id, patch)?;
    let made = match read(streams, space, to)?.item(&id_of(to, &item.uid)) {
        Some(there) if there.plain() == own(object.clone()) => there.id.clone(),
        _ => create(streams, space, to, object)?,
    };
    remove(streams, space, from, id)?;
    Ok(made)
}

/// Moves objects – what repeats as a whole, also by the id of an instance – into a collection of this space or another
/// one, as they show: all are first made there and only then deleted here. What is not here any more is passed over, and
/// what is there already as it is here is only deleted here: a move that stopped halfway can be made again. An object
/// there with the same uid and other contents is left, and so is the one here; the reason comes back once the others are
/// done.
pub fn move_all<B: StreamBackend>(
    streams: &mut Streams<B>,
    from: &SpaceId,
    ids: &[String],
    to: (&SpaceId, &StreamId),
) -> Result<()> {
    let (space, stream) = to;
    if !may(streams, from, Permission::Write) {
        return Err(state_error("this device may not move anything out of the space"));
    }
    let there = read(streams, space, stream)?;
    let wanted: BTreeSet<&str> = ids.iter().map(|id| id.split_once('_').map_or(id.as_str(), |(id, _)| id)).collect();
    let (mut made, mut gone, mut failed) = (Vec::new(), Vec::new(), None);
    let mut had: HashSet<String> = HashSet::new();
    for collection in list(streams, from)? {
        if (from, &collection.stream) == to {
            continue;
        }
        let contents = read(streams, from, &collection.stream)?;
        let mut leaves = Vec::new();
        for item in wanted.iter().filter_map(|id| contents.item(id)) {
            let known = there.item(&id_of(stream, &item.uid));
            let new = match known {
                Some(known) if known.plain() == item.plain() => Ok(None),
                _ if !had.insert(item.uid.clone()) => Err(state_error(format!("twice: {}", item.uid))),
                _ => creation(&there, stream, item.plain()).map(|(_, change)| Some(change)),
            };
            match new {
                Ok(change) => {
                    made.extend(change);
                    let left = Written { seen: item.seen.clone(), gone: true, ..Written::default() };
                    leaves.push(with_uid(&item.uid, &left));
                }
                Err(error) => drop(failed.get_or_insert(error)),
            }
        }
        gone.push((collection.stream, leaves));
    }
    write_all(streams, space, stream, made)?;
    for (stream, leaves) in gone {
        write_all(streams, from, &stream, leaves)?;
    }
    failed.map_or(Ok(()), Err)
}

/// The collection an object is in, by its id or an instance's.
pub fn find<B: StreamBackend>(streams: &Streams<B>, space: &SpaceId, id: &str) -> Result<(StreamId, Contents)> {
    for collection in list(streams, space)? {
        let contents = read(streams, space, &collection.stream)?;
        if contents.item(id).is_some() {
            return Ok((collection.stream, contents));
        }
    }
    Err(state_error(format!("no such object: {id}")))
}
