// SPDX-License-Identifier: MIT
//! The events of encrypted calendars (KPR 0006, 7): entries only the members read, each with its key unlocked. Their
//! instances are found here; nobody is invited from them, because the server cannot read whom. The web app writes the
//! same (`web/app/src/calendar/model.ts`): a JSCalendar `Event` without `id` and `calendarIds`.

use jiff::{Timestamp, tz::TimeZone};
use serde_json::{Value, json};

use super::{Calendar, Event, EventForm};
use crate::{
    CALENDARS, Client, Error, Result,
    e2e::{Collection, E2e, Object, Shut},
    instances,
};

fn of(calendar: &Calendar) -> Collection<'_> {
    Collection { capability: CALENDARS, account: &calendar.account, id: &calendar.id }
}

/// Why an encrypted calendar cannot be read here; none if it can.
pub async fn shut(client: &Client, e2e: &mut E2e, calendar: &Calendar) -> Result<Option<Shut>> {
    e2e.shut(client, of(calendar)).await
}

fn read(calendar: &Calendar, object: Object) -> Result<Event> {
    let mut event: Event =
        serde_json::from_value(Value::Object(object)).map_err(|error| Error::Protocol(error.to_string()))?;
    event.calendar_ids = [(calendar.id.clone(), true)].into();
    calendar.account.clone_into(&mut event.account);
    Ok(event)
}

/// The instances of an encrypted calendar's events between `after` and `before`, by start, or why they cannot be read
/// here. Times without a zone are those of the place one is at.
pub async fn instances(
    client: &Client,
    e2e: &mut E2e,
    calendar: &Calendar,
    after: Timestamp,
    before: Timestamp,
) -> Result<std::result::Result<Vec<Event>, Shut>> {
    let entries = match e2e.sealed_entries(client, of(calendar)).await? {
        Ok(entries) => entries,
        Err(shut) => return Ok(Err(shut)),
    };
    let zone = TimeZone::try_system().unwrap_or(TimeZone::UTC);
    let mut out = Vec::new();
    for entry in entries {
        let object = instances::object(&entry.id, entry.value);
        let found = instances::between(&object, after, before, &zone).unwrap_or_default();
        out.extend(found.into_iter().filter_map(|one| read(calendar, one).ok()));
    }
    out.sort_by_key(Event::starts);
    Ok(Ok(out))
}

/// One event of an encrypted calendar as a whole; none if it is gone.
pub async fn event(client: &Client, e2e: &mut E2e, calendar: &Calendar, id: &str) -> Result<Option<Event>> {
    let id = instances::parts(id).0;
    let Some(value) = e2e.sealed_entry(client, of(calendar), id).await? else { return Ok(None) };
    read(calendar, instances::object(id, value)).map(Some)
}

/// The properties a form writes; the people it names are not among them.
fn properties(form: &EventForm) -> Object {
    let Value::Object(mut object) = form.object("") else { return Object::new() };
    object.remove("participants");
    object.remove("organizerCalendarAddress");
    object
}

/// Makes an event in an encrypted calendar; its id. The participants of the form are not invited and not kept.
pub async fn create(client: &Client, e2e: &mut E2e, calendar: &Calendar, form: &EventForm) -> Result<String> {
    let mut object = properties(form);
    object.retain(|_, value| !value.is_null());
    e2e.add_sealed(client, of(calendar), &object).await
}

/// Changes an event as a whole; what the form does not know of it stays.
pub async fn update(client: &Client, e2e: &mut E2e, calendar: &Calendar, id: &str, form: &EventForm) -> Result<()> {
    let change = |event: &mut Object| {
        write(event, form);
        Ok(())
    };
    e2e.change_sealed(client, of(calendar), instances::parts(id).0, change).await
}

fn write(event: &mut Object, form: &EventForm) {
    let repeats = |event: &Object| event.get("recurrenceRule").and_then(|rule| rule.get("frequency")).cloned();
    let (rule, at) = (event.get("recurrenceRule").cloned(), event.get("start").cloned());
    let before = repeats(event);
    event.extend(properties(form));
    if repeats(event) == before {
        // A rule of another program that says more than how often.
        event.insert("recurrenceRule".into(), rule.unwrap_or(Value::Null));
    }
    if repeats(event) != before || event.get("start") != at.as_ref() {
        // What single instances had belonged to the old times.
        event.insert("recurrenceOverrides".into(), Value::Null);
    }
    event.retain(|_, value| !value.is_null());
}

/// Removes an event as a whole.
pub async fn destroy(client: &Client, calendar: &Calendar, id: &str) -> Result<()> {
    E2e::remove_sealed(client, of(calendar), &[instances::parts(id).0.to_owned()]).await
}

/// Makes an encrypted calendar among the user's own, for which the account's key has to be unlocked; its id.
pub async fn create_calendar(client: &Client, e2e: &mut E2e, name: &str) -> Result<String> {
    let properties = [("name".to_owned(), json!(name))].into_iter().collect();
    e2e.create_sealed(client, CALENDARS, "Calendar", properties).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_keeps_what_the_form_does_not_know() {
        let read = |value: Value| value.as_object().unwrap().clone();
        let mut event = read(json!({
            "@type": "Event", "title": "Lunch", "start": "2026-11-02T12:00:00", "duration": "PT1H",
            "timeZone": "Europe/Berlin", "showWithoutTime": false, "description": null,
            "virtualLocations": { "v1": { "uri": "https://meet.example" } },
            "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "weekly", "interval": 2 },
        }));
        let told: Event = serde_json::from_value(Value::Object(instances::object("e", event.clone()))).unwrap();
        let mut form = EventForm::of(&told, &[]).unwrap();
        form.title = "Late lunch".into();
        form.participants = vec!["b@example.org".into()];
        write(&mut event, &form);
        assert_eq!((&event["title"], &event["recurrenceRule"]["interval"]), (&json!("Late lunch"), &json!(2)));
        assert!(event.contains_key("virtualLocations"));
        assert!(!event.contains_key("participants") && !event.contains_key("description"));
        form.repeat = None;
        write(&mut event, &form);
        assert!(!event.contains_key("recurrenceRule"));
    }
}
