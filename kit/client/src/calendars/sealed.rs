// SPDX-License-Identifier: MIT
//! The events of encrypted calendars (KPR 0006, 7): entries only the members read, each with its key unlocked. Their
//! instances are found here; nobody is invited from them, because the server cannot read whom. The web app writes the
//! same (`web/app/src/calendar/model.ts`): a JSCalendar `Event` without `id` and `calendarIds`.

use jiff::{SignedDuration, Timestamp, tz::TimeZone};
use serde_json::{Value, json};

use super::{Calendar, Event, EventForm, instance_patch};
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
    if event.show_without_time {
        // Days, wherever one is – as the server tells those of other calendars.
        event.utc_start = event.start.as_ref().map(|start| format!("{start}Z"));
        let days = event.duration.as_deref().and_then(super::parse_duration).unwrap_or(86_400);
        let end = event.starts().and_then(|start| start.checked_add(SignedDuration::from_secs(days)).ok());
        event.utc_end = end.map(super::utc);
    }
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

/// An event of an encrypted calendar as stored – every property –, for writing it to a file.
pub async fn raw_event(client: &Client, e2e: &mut E2e, calendar: &Calendar, id: &str) -> Result<Object> {
    let id = instances::parts(id).0;
    let value = e2e.sealed_entry(client, of(calendar), id).await?;
    let value = value.ok_or_else(|| Error::Protocol("the event is gone".into()))?;
    Ok(instances::object(id, value))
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

/// Changes an event as a whole; what the form does not know of it stays, and what single instances of a series have of
/// their own goes along as in [`calendars::update`](super::update).
pub async fn update(client: &Client, e2e: &mut E2e, calendar: &Calendar, id: &str, form: &EventForm) -> Result<()> {
    let change = |event: &mut Object| {
        write(event, form);
        Ok(())
    };
    e2e.change_sealed(client, of(calendar), instances::parts(id).0, change).await
}

fn write(event: &mut Object, form: &EventForm) {
    let before = event.clone();
    event.extend(properties(form));
    if instances::frequency(event) == instances::frequency(&before) {
        // A rule of another program that says more than how often.
        event.insert("recurrenceRule".into(), before.get("recurrenceRule").cloned().unwrap_or_default());
    }
    if let Some(overrides) = instances::following(&before, event) {
        event.insert("recurrenceOverrides".into(), overrides);
    }
    event.retain(|_, value| !value.is_null());
}

/// Changes one instance of a series: its override in `recurrenceOverrides`, as in other calendars. The web app reads
/// and writes the same.
pub async fn update_instance(
    client: &Client,
    e2e: &mut E2e,
    calendar: &Calendar,
    series: &Event,
    recurrence_id: &str,
    form: &EventForm,
) -> Result<()> {
    let patch = instance_patch(form, "", &series.time_zone);
    let change = |event: &mut Object| {
        // The zone is in the patch only where it differs from the series'.
        let own = event.get_mut("recurrenceOverrides").and_then(|all| all.get_mut(recurrence_id));
        if let Some(own) = own.and_then(Value::as_object_mut) {
            own.remove("timeZone");
        }
        instances::set_override(event, recurrence_id, Some(&patch))
    };
    e2e.change_sealed(client, of(calendar), series.event_id(), change).await
}

/// Leaves one instance of a series out: `excluded` in its override.
pub async fn destroy_instance(
    client: &Client,
    e2e: &mut E2e,
    calendar: &Calendar,
    id: &str,
    recurrence_id: &str,
) -> Result<()> {
    let change = |event: &mut Object| instances::set_override(event, recurrence_id, None);
    e2e.change_sealed(client, of(calendar), instances::parts(id).0, change).await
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
    fn an_all_day_event_is_on_its_day_everywhere() {
        let calendar = Calendar { id: "c".into(), account: "a".into(), ..Calendar::default() };
        let Value::Object(stored) = json!({
            "@type": "Event", "title": "Fair", "start": "2026-11-02T00:00:00", "duration": "P2D",
            "showWithoutTime": true, "timeZone": null,
        }) else {
            panic!()
        };
        let berlin = TimeZone::get("Europe/Berlin").unwrap();
        let (after, before) = ("2026-11-01T00:00:00Z".parse().unwrap(), "2026-11-08T00:00:00Z".parse().unwrap());
        let found = instances::between(&instances::object("e", stored), after, before, &berlin).unwrap();
        let event = read(&calendar, found.into_iter().next().unwrap()).unwrap();
        let told = [event.starts(), event.ends()].map(|time| time.unwrap().to_string());
        assert_eq!(told, ["2026-11-02T00:00:00Z", "2026-11-04T00:00:00Z"]);
    }

    #[test]
    fn a_change_keeps_what_the_form_does_not_know() {
        let read = |value: Value| value.as_object().unwrap().clone();
        let mut event = read(json!({
            "@type": "Event", "title": "Lunch", "start": "2026-11-02T12:00:00", "duration": "PT1H",
            "timeZone": "Europe/Berlin", "showWithoutTime": false, "description": null,
            "virtualLocations": { "v1": { "uri": "https://meet.example" } },
            "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "weekly", "interval": 2 },
            "recurrenceOverrides": { "2026-11-16T12:00:00": { "excluded": true } },
        }));
        let told: Event = serde_json::from_value(Value::Object(instances::object("e", event.clone()))).unwrap();
        let mut form = EventForm::of(&told, &[]).unwrap();
        form.title = "Late lunch".into();
        form.participants = vec!["b@example.org".into()];
        write(&mut event, &form);
        assert_eq!((&event["title"], &event["recurrenceRule"]["interval"]), (&json!("Late lunch"), &json!(2)));
        assert!(event.contains_key("virtualLocations"));
        assert!(!event.contains_key("participants") && !event.contains_key("description"));
        assert_eq!(event["recurrenceOverrides"], json!({ "2026-11-16T12:00:00": { "excluded": true } }));
        form.start = "2026-11-03T13:00".parse().unwrap();
        form.end = "2026-11-03T14:00".parse().unwrap();
        assert_eq!(form.loses(&told), 0);
        write(&mut event, &form);
        assert_eq!(event["recurrenceOverrides"], json!({ "2026-11-17T13:00:00": { "excluded": true } }));
        form.repeat = None;
        assert_eq!(form.loses(&told), 1);
        write(&mut event, &form);
        assert!(!event.contains_key("recurrenceRule") && !event.contains_key("recurrenceOverrides"));
    }
}
