// SPDX-License-Identifier: MIT
//! Calendars in spaces: [`crate::calendars`], on [`Collections`].

use jiff::Timestamp;
use kernoid_spaces::collections as kept;
use serde_json::{Map, Value, json};

use super::{Collections, Kind, Opened, changed, space_of, stream_of, typed, without_nulls};
use crate::calendars::{Calendar, CalendarRights, Event, EventForm, OVERRIDDEN};
use crate::{Error, Result};

pub(super) fn event_of(object: Map<String, Value>, account: &str, calendar: &str) -> Option<Event> {
    let mut event: Event = typed(object, Kind::Event, "calendarIds", calendar)?;
    account.clone_into(&mut event.account);
    Some(event)
}

/// The collections of every space that take events.
pub async fn calendars(collections: &Collections) -> Result<Vec<Calendar>> {
    let found = collections.list(Kind::Event).await?.into_iter();
    Ok(found
        .map(|(account, collection)| Calendar {
            id: collection.stream.to_string(),
            name: collection.properties.name,
            color: collection.properties.color,
            is_visible: None,
            collection_key: None,
            my_rights: Some(CalendarRights { may_write_all: collection.writable, may_rsvp: collection.writable }),
            account,
            shared: None,
        })
        .collect())
}

/// One event – for an instance, the recurring event it is of.
pub async fn event(collections: &Collections, account: &str, id: &str) -> Result<Option<Event>> {
    Ok(collections.open(account, id).await?.and_then(|opened| opened.event()))
}

/// The instances of the events of `calendars` between `after` and `before`, by start.
pub async fn instances(
    collections: &Collections,
    calendars: &[Calendar],
    after: Timestamp,
    before: Timestamp,
) -> Result<Vec<Event>> {
    let mut out = Vec::new();
    for calendar in calendars.iter().filter(|calendar| calendar.is_visible.unwrap_or(true)) {
        let (space, stream) = (space_of(&calendar.account)?, stream_of(&calendar.id)?);
        let found = collections
            .with(move |streams| {
                let contents = kept::read(streams, &space, &stream)?;
                Ok(contents.between(after, before, &contents.zone()))
            })
            .await?;
        out.extend(found.into_iter().filter_map(|object| event_of(object, &calendar.account, &calendar.id)));
    }
    out.sort_by_key(Event::starts);
    Ok(out)
}

/// Makes an event in a calendar; its id. Nobody is invited: participants are data.
pub async fn create(collections: &Collections, calendar: &Calendar, form: &EventForm, own: &str) -> Result<String> {
    collections.create(&calendar.account, &calendar.id, without_nulls(form.object(own))).await
}

/// What `form` changes in `event`.
fn difference(event: Option<&Event>, form: &EventForm, own: &str) -> Map<String, Value> {
    let before = event.and_then(|event| EventForm::of(event, &[own.to_owned()])).map(|form| form.object(own));
    changed(before, form.object(own))
}

/// Changes an event as it is now (all instances of a recurring one), and moves it to `calendar`, where it has another id.
pub async fn update(
    collections: &Collections,
    calendar: &Calendar,
    id: &str,
    form: &EventForm,
    own: &str,
) -> Result<()> {
    let now = event(collections, &calendar.account, id).await?;
    let id = now.as_ref().map_or(id, |event| event.id.as_str());
    collections.patch(&calendar.account, id, difference(now.as_ref(), form, own), Some(&calendar.id)).await
}

/// Changes an event from how it was opened: what others changed since stays.
pub async fn update_opened(collections: &Collections, opened: &Opened, form: &EventForm, own: &str) -> Result<()> {
    collections.change(opened, difference(opened.event().as_ref(), form, own)).await
}

/// An event – every property –, for writing it to a file or making it on a server.
pub async fn raw_event(collections: &Collections, account: &str, id: &str) -> Result<Map<String, Value>> {
    let opened = collections.open(account, id).await?;
    opened.map(|opened| opened.raw()).ok_or_else(|| Error::Protocol("the event is gone".into()))
}

/// Makes the events read from a file or a server in `calendar`; how many were made, and why the others were not.
pub async fn import(
    collections: &Collections,
    calendar: &Calendar,
    events: Vec<Map<String, Value>>,
) -> Result<(usize, Vec<String>)> {
    collections.import(&calendar.account, &calendar.id, events).await
}

fn instance_id(series: &Event, recurrence_id: &str) -> String {
    let time: String = recurrence_id.chars().filter(char::is_ascii_alphanumeric).collect();
    format!("{}_{time}", series.event_id())
}

/// Changes one instance of `series`.
pub async fn update_instance(
    collections: &Collections,
    series: &Event,
    recurrence_id: &str,
    form: &EventForm,
    own: &str,
) -> Result<()> {
    let whole = form.object(own);
    let mut patch: Map<String, Value> = OVERRIDDEN.iter().map(|key| ((*key).to_owned(), whole[*key].clone())).collect();
    if whole["timeZone"] != json!(series.time_zone) {
        patch.insert("timeZone".into(), whole["timeZone"].clone());
    }
    collections.patch(&series.account, &instance_id(series, recurrence_id), patch, None).await
}

/// Leaves one instance of `series` out.
pub async fn destroy_instance(collections: &Collections, series: &Event, recurrence_id: &str) -> Result<()> {
    collections.destroy(&series.account, &[instance_id(series, recurrence_id)]).await
}

/// Removes an event (all instances of a recurring one).
pub async fn destroy(collections: &Collections, account: &str, id: &str) -> Result<()> {
    collections.destroy(account, &[id.to_owned()]).await
}

/// Notes the answer of the participant `key`: `accepted`, `tentative` or `declined`. Only the space hears of it.
pub async fn answer(collections: &Collections, account: &str, id: &str, key: &str, status: &str) -> Result<()> {
    let path = format!("participants/{}/participationStatus", kernoid_pim::jmap::escape_part(key));
    collections.patch(account, id, Map::from_iter([(path, json!(status))]), None).await
}
