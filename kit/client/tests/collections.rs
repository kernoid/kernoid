// SPDX-License-Identifier: MIT
//! Calendars, tasks and contacts in a space, with the calls an app makes: on a device alone, and among peers over the
//! loopback interface.

use jiff::civil::DateTime;
use kernoid_client::calendars::EventForm;
use kernoid_client::collections::{Collections, Kind, Properties, calendars, contacts, from_ics, tasks};
use kernoid_client::contacts::{CardForm, Labelled};
use kernoid_client::e2e::Vaults;
use kernoid_client::tasks::{Reminder, Task, TaskForm};
use serde_json::json;

const OWN: &str = "ann@x.example";

fn at(text: &str) -> DateTime {
    text.parse().unwrap()
}

fn form(title: &str) -> EventForm {
    EventForm {
        title: title.into(),
        all_day: false,
        start: at("2026-11-05T10:00"),
        end: at("2026-11-05T11:00"),
        time_zone: Some("Europe/Berlin".into()),
        location: "Hall".into(),
        description: String::new(),
        participants: vec!["bob@x.example".into()],
        repeat: None,
        answers: vec![],
        was: None,
    }
}

fn named(name: &str, takes: &[Kind]) -> Properties {
    Properties { name: name.into(), takes: takes.iter().copied().collect(), ..Properties::default() }
}

async fn alone() -> (Collections, String) {
    let collections = Vaults::in_memory("laptop").unwrap().collections();
    let space = collections.with(|streams| Ok(streams.found_local(None, Some("Ann"))?.0.to_string())).await.unwrap();
    (collections, space)
}

#[tokio::test]
async fn events_as_on_a_server() {
    let (all, space) = alone().await;
    all.make(&space, &named("Work", &[Kind::Event]), false).await.unwrap();
    all.make(&space, &named("Home", &[Kind::Event, Kind::Task]), true).await.unwrap();
    let found = calendars::calendars(&all).await.unwrap();
    let [home, work] = &found[..] else { panic!("{found:?}") };
    assert!(work.writable() && work.name == "Work" && work.account == space);
    let id = calendars::create(&all, work, &form("Plans"), OWN).await.unwrap();
    let opened = all.open(&space, &id).await.unwrap().unwrap();
    calendars::answer(&all, &space, &id, "p1", "accepted").await.unwrap();

    // The form was open while Bob's answer came: it stays, and so does what the form does not show.
    let event = opened.event().unwrap();
    assert_eq!((event.location().as_deref(), event.time_zone.as_deref()), (Some("Hall"), Some("Europe/Berlin")));
    let mut edited = EventForm::of(&event, &[OWN.into()]).unwrap();
    edited.title = "Better plans".into();
    edited.repeat = Some("daily".into());
    calendars::update_opened(&all, &opened, &edited, OWN).await.unwrap();
    let series = calendars::event(&all, &space, &id).await.unwrap().unwrap();
    assert_eq!(series.title.as_deref(), Some("Better plans"));
    assert_eq!(series.participants.as_ref().unwrap()["p1"].participation_status.as_deref(), Some("accepted"));

    let window = |calendars: Vec<_>| {
        let all = all.clone();
        async move {
            let (after, before) = ("2026-11-05T00:00:00Z".parse().unwrap(), "2026-11-08T00:00:00Z".parse().unwrap());
            calendars::instances(&all, &calendars, after, before).await.unwrap()
        }
    };
    let three = window(found.clone()).await;
    assert_eq!(three.len(), 3);
    assert_eq!(three[1].event_id(), id);
    assert_eq!(three[1].starts(), Some("2026-11-06T09:00:00Z".parse().unwrap()));
    let key = |n: usize| three[n].recurrence_id.clone().unwrap();
    let mut one = EventForm::of(&three[1], &[OWN.into()]).unwrap();
    one.title = "This once".into();
    calendars::update_instance(&all, &series, &key(1), &one, OWN).await.unwrap();
    calendars::destroy_instance(&all, &series, &key(2)).await.unwrap();
    let titles: Vec<_> = window(found.clone()).await.into_iter().map(|event| event.title.unwrap()).collect();
    assert_eq!(titles, ["Better plans", "This once"]);

    // Into the other calendar.
    calendars::update(&all, home, &id, &EventForm::of(&series, &[OWN.into()]).unwrap(), OWN).await.unwrap();
    assert!(calendars::event(&all, &space, &id).await.unwrap().is_none());
    let moved = window(vec![home.clone()]).await;
    assert_eq!(moved.len(), 2);
    let raw = calendars::raw_event(&all, &space, moved[0].event_id()).await.unwrap();
    assert!(!raw.contains_key("id"));
    assert_eq!(calendars::import(&all, work, vec![raw]).await.unwrap().0, 1);
    calendars::destroy(&all, &space, moved[0].event_id()).await.unwrap();
    assert!(window(vec![home.clone()]).await.is_empty());
    assert!(calendars::calendars(&all).await.unwrap().len() == 2);
    all.remove(&space, &home.id).await.unwrap();
    assert_eq!(calendars::calendars(&all).await.unwrap().len(), 1);
}

#[tokio::test]
async fn contacts_and_tasks_as_on_a_server() {
    let (all, space) = alone().await;
    all.make(&space, &named("People", &[Kind::Card]), false).await.unwrap();
    all.make(&space, &named("Things", &[Kind::Task]), false).await.unwrap();
    let book = contacts::address_books(&all).await.unwrap().remove(0);
    let mut dora = CardForm {
        name: "Dora".into(),
        emails: vec![Labelled { value: "dora@x.example".into(), labels: vec!["work".into()] }],
        ..CardForm::default()
    };
    contacts::create(&all, &book, &dora).await.unwrap();
    contacts::create(&all, &book, &CardForm { name: "Emil".into(), ..CardForm::default() }).await.unwrap();
    let found = contacts::cards(&all, "DORA@").await.unwrap();
    assert_eq!((found.len(), found[0].full_name().as_str()), (1, "Dora"));
    dora.note = "Met in Bern".into();
    contacts::update(&all, &book, &found[0].id, &dora).await.unwrap();
    assert_eq!(contacts::cards(&all, "bern").await.unwrap()[0].emails(), ["dora@x.example"]);
    let raw = contacts::raw_cards(&all, &space, &[found[0].id.clone()]).await.unwrap();
    assert!(kernoid_client::transfer::vcf_from_cards(&raw).unwrap().contains("Met in Bern"));
    contacts::destroy(&all, &space, &found[0].id).await.unwrap();
    assert_eq!(contacts::cards(&all, "").await.unwrap().len(), 1);

    let list = tasks::lists(&all).await.unwrap().remove(0);
    let water = json!({
        "title": "Water", "start": "2027-01-04T09:00:00", "due": "2027-01-04T18:00:00", "timeZone": "Europe/Berlin",
        "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "daily" },
    });
    let water = tasks::create(&all, &list, water.as_object().unwrap().clone()).await.unwrap();
    let days = || tasks::between(&all, &list, at("2027-01-07T00:00"), at("2027-01-09T00:00"), "Europe/Berlin");
    let two = days().await.unwrap();
    assert_eq!((two.len(), two[0].due.as_deref()), (2, Some("2027-01-07T18:00:00")));
    assert_eq!(two[0].base_task_id.as_deref(), Some(water.as_str()));
    tasks::complete(&all, &space, &two[0].id, true).await.unwrap();
    let closed: Vec<bool> = days().await.unwrap().iter().map(kernoid_client::tasks::Task::is_closed).collect();
    assert_eq!(closed, [true, false]);
    assert!(!tasks::tasks(&all, &list).await.unwrap()[0].is_closed());
    assert!(tasks::update(&all, &space, &water, json!({ "percentComplete": 101 })).await.is_err());
    let ics =
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nUID:t\r\nSUMMARY:Pack\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
    assert_eq!(tasks::import(&all, &list, from_ics(ics).unwrap()).await.unwrap(), (1, vec![]));
    tasks::destroy(&all, &space, &water).await.unwrap();
    assert_eq!(tasks::tasks(&all, &list).await.unwrap()[0].title.as_deref(), Some("Pack"));
}

/// What `a_task_list_with_what_a_person_writes` asks of a server (tests/server.rs), word for word but for ids: they are
/// of a task in a list.
#[tokio::test]
async fn a_task_list_with_what_a_person_writes() {
    let (all, space) = alone().await;
    let zone = || jiff::tz::TimeZone::get("Europe/Berlin").unwrap();
    let id = tasks::create_list(&all, &space, "Garden", Some("#3ddc97")).await.unwrap();
    let list = async |id: &str| tasks::lists(&all).await.unwrap().into_iter().find(|list| list.id == id);
    tasks::update_list(&all, &list(&id).await.unwrap(), json!({ "name": "Home" })).await.unwrap();
    let home = list(&id).await.unwrap();
    assert_eq!((home.name.as_str(), home.color.as_deref()), ("Home", Some("#3ddc97")));
    assert!(home.my_rights.may_delete);
    for bad in [json!({ "name": null }), json!({ "color": 1 }), json!({ "sortOrder": 1 }), json!({ "timeZone": "x" })] {
        assert!(tasks::update_list(&all, &home, bad).await.is_err());
    }

    let mut form = TaskForm::new("Water the plants", zone());
    form.due = Some(at("2027-01-04T18:00"));
    form.repeat = Some("daily".into());
    form.reminder = Reminder::Before(jiff::SignedDuration::from_mins(15));
    form.priority = 5;
    let water = tasks::create(&all, &home, form.properties()).await.unwrap();
    let get = async |id: &str| tasks::task(&all, &space, id).await.unwrap();
    assert_eq!(TaskForm::of(&get(&water).await.unwrap(), zone()), form);
    let now: jiff::ZonedDateTime = "2027-01-07T12:00[Europe/Berlin]".parse().unwrap();
    let current = async || {
        let mut found = tasks::current(&all, &home, &now).await.unwrap();
        found.retain(|task| !task.is_closed());
        assert_eq!(found.len(), 1, "{found:?}");
        found.remove(0)
    };
    let today = current().await;
    assert_eq!((today.due.as_deref(), today.whole_id()), (Some("2027-01-07T18:00:00"), water.as_str()));
    assert_eq!(get(&today.id).await.unwrap().due, today.due);
    tasks::complete(&all, &space, &today.id, true).await.unwrap();
    assert_eq!(current().await.due.as_deref(), Some("2027-01-08T18:00:00"));
    let done = tasks::current(&all, &home, &now).await.unwrap().into_iter().find(Task::is_closed);
    assert_eq!(done.unwrap().id, today.id);
    tasks::complete(&all, &space, &today.id, false).await.unwrap();
    assert_eq!(current().await.id, today.id);

    let mut one = TaskForm::of(&today, zone());
    one.due = Some(at("2027-01-07T20:00"));
    one.description = "Also the roses".into();
    tasks::update(&all, &space, &today.id, one.patch(&today)).await.unwrap();
    let today = current().await;
    assert_eq!(
        (today.due.as_deref(), today.description.as_deref()),
        (Some("2027-01-07T20:00:00"), Some("Also the roses"))
    );
    assert_eq!(get(&water).await.unwrap().description, None);

    let whole = get(&water).await.unwrap();
    let mut form = TaskForm::of(&whole, zone());
    (form.repeat, form.all_day, form.reminder, form.priority) = (None, true, Reminder::None, 0);
    tasks::update(&all, &space, &water, form.patch(&whole)).await.unwrap();
    let whole = get(&water).await.unwrap();
    assert!(whole.show_without_time && whole.time_zone.is_none() && !whole.is_recurring());
    assert!(whole.start.is_none() && whole.recurrence_overrides.is_none());
    let mut form = TaskForm::of(&whole, zone());
    form.due = None;
    tasks::update(&all, &space, &water, form.patch(&whole)).await.unwrap();
    assert_eq!(get(&water).await.unwrap().due, None);

    let main = tasks::create_list(&all, &space, "Main", None).await.unwrap();
    let main = list(&main).await.unwrap();
    tasks::move_to(&all, &space, std::slice::from_ref(&water), &main).await.unwrap();
    assert!(get(&water).await.is_none(), "an id is of a task in a list");
    let there = tasks::tasks(&all, &main).await.unwrap().remove(0);
    assert_eq!(there.uid, whole.uid);
    tasks::move_to(&all, &space, &[there.id], &home).await.unwrap();
    assert!(get(&water).await.is_some(), "back, it is the same");
    let refused = tasks::destroy_list(&all, &home, false).await;
    assert!(matches!(refused, Err(kernoid_client::Error::Set { ref kind, .. }) if kind == "taskListHasTask"));
    tasks::destroy_list(&all, &home, true).await.unwrap();
    assert!(list(&id).await.is_none() && get(&water).await.is_none());
}

#[tokio::test]
async fn tasks_at_once_and_into_another_space() {
    let (all, space) = alone().await;
    let other = all.with(|streams| Ok(streams.found_local(None, Some("Ann"))?.0.to_string())).await.unwrap();
    for (space, name) in [(&space, "A"), (&other, "B")] {
        tasks::create_list(&all, space, name, None).await.unwrap();
    }
    let both = tasks::lists(&all).await.unwrap();
    let (a, b) = (both.iter().find(|l| l.name == "A").unwrap(), both.iter().find(|l| l.name == "B").unwrap());
    let make = async |task: serde_json::Value| tasks::create(&all, a, task.as_object().unwrap().clone()).await.unwrap();
    let pack = make(json!({ "title": "Pack", "uid": "pack" })).await;
    let socks = make(json!({ "title": "Socks", "relatedTo": { "pack": { "relation": { "parent": true } } } })).await;
    let daily = json!({
        "title": "Water", "due": "2027-01-04T18:00:00", "start": "2027-01-04T18:00:00",
        "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "daily", "count": 5 },
    });
    let water = make(daily).await;
    let day = |day: u8| format!("{water}_2027010{day}T180000");

    // What is gone is told, and does not stop the others; two instances of one series are both ticked off.
    let some = [pack.clone(), socks.clone(), "gone".into(), day(4), day(6)];
    assert!(tasks::complete_all(&all, &space, &some, true).await.is_err());
    let closed = async |id: &str| tasks::task(&all, &space, id).await.unwrap().is_some_and(|task| task.is_closed());
    assert!(closed(&pack).await && closed(&socks).await && closed(&day(4)).await && closed(&day(6)).await);
    assert!(!closed(&day(5)).await && !closed(&water).await);
    tasks::destroy_all(&all, &space, &[day(7), day(8)]).await.unwrap();
    assert!(tasks::task(&all, &space, &day(7)).await.unwrap().is_none());

    // Into the other space, by an instance as a whole; again, after it stopped before anything was deleted here.
    let copy = tasks::raw_tasks(&all, &space, std::slice::from_ref(&pack)).await.unwrap();
    tasks::import(&all, b, copy).await.unwrap();
    let ids = [pack.clone(), socks.clone(), day(5), "gone".into()];
    tasks::move_to(&all, &space, &ids, b).await.unwrap();
    assert!(tasks::tasks(&all, a).await.unwrap().is_empty());
    tasks::move_to(&all, &space, &ids, b).await.unwrap();
    let mut there = tasks::tasks(&all, b).await.unwrap();
    there.sort_by(|a, b| a.title.cmp(&b.title));
    let titles: Vec<_> = there.iter().map(|task| task.title.as_deref().unwrap()).collect();
    assert_eq!(titles, ["Pack", "Socks", "Water"]);
    assert_eq!(there[1].parent(), Some("pack"));
    assert_eq!(there[2].recurrence_overrides.as_ref().unwrap().len(), 4);

    // One that is there with other contents stays where it is, and nothing is overwritten.
    let pack = make(json!({ "title": "Another", "uid": "pack" })).await;
    let shoes = make(json!({ "title": "Shoes" })).await;
    assert!(tasks::move_to(&all, &space, &[pack.clone(), shoes], b).await.is_err());
    let left = tasks::tasks(&all, a).await.unwrap();
    assert_eq!((left.len(), &left[0].id), (1, &pack));
    assert_eq!(tasks::tasks(&all, b).await.unwrap().len(), 4);

    // A list that holds events too is not only the tasks'.
    all.make(&space, &named("Mixed", &[Kind::Event, Kind::Task]), false).await.unwrap();
    let mixed = calendars::calendars(&all).await.unwrap().remove(0);
    calendars::create(&all, &mixed, &form("Plans"), OWN).await.unwrap();
    let mixed = tasks::lists(&all).await.unwrap().into_iter().find(|list| list.id == mixed.id).unwrap();
    assert!(tasks::destroy_list(&all, &mixed, true).await.is_err());
}

#[cfg(feature = "peer")]
#[tokio::test(flavor = "multi_thread")]
async fn a_calendar_among_peers() {
    use std::{sync::Arc, time::Duration};

    use kernoid_blob::MemoryBlobs;
    use kernoid_crypt::{Domain, stream::Permission};
    use kernoid_spaces::peer::{Limits, PeerNode, join};
    use kernoid_spaces::{store::Store, streams::Streams};

    let limits = || Limits { retry: (Duration::from_millis(20), Duration::from_millis(200)), ..Limits::default() };
    let streams = |name: &str| {
        Streams::open(Domain::KERNOID, name.parse().unwrap(), Store::in_memory().unwrap())
            .with_blobs(Arc::new(MemoryBlobs::default()))
    };
    let mut first = streams("ann");
    let space = first.found_among_peers(None, Some("Ann")).unwrap();
    let ann = Arc::new(PeerNode::new(first, limits()).unwrap());
    let address = ann.listen("127.0.0.1:0".parse().unwrap()).unwrap().to_string();
    let write = [Permission::Write];
    let invitation = ann.with(|s| s.invite_among_peers(&space, std::slice::from_ref(&address), true, &write)).unwrap();
    let bob = tokio::task::spawn_blocking(move || {
        let mut second = streams("bob");
        let space = second.accept_among_peers(&invitation, None, Some("Bob")).unwrap();
        join(&mut second, &space, &limits()).unwrap();
        second
    });
    let bob = Arc::new(PeerNode::new(bob.await.unwrap(), limits()).unwrap());
    bob.connect(&space, &address).unwrap();

    let account = space.to_string();
    let (ann, bob) = (Collections::of_node(ann), Collections::of_node(bob));
    ann.make(&account, &named("Work", &[Kind::Event]), false).await.unwrap();
    let there = |all: Collections, title: &'static str| async move {
        for _ in 0..600 {
            let found = calendars::calendars(&all).await.unwrap();
            let (after, before) = ("2026-11-01T00:00:00Z".parse().unwrap(), "2026-12-01T00:00:00Z".parse().unwrap());
            let events = calendars::instances(&all, &found, after, before).await.unwrap();
            if events.iter().any(|event| event.title.as_deref() == Some(title)) {
                return events;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{title} did not arrive");
    };
    let work = calendars::calendars(&ann).await.unwrap().remove(0);
    let id = calendars::create(&ann, &work, &form("Plans"), OWN).await.unwrap();
    assert_eq!(there(bob.clone(), "Plans").await[0].id, id, "the same id everywhere");
    calendars::update(&bob, &work, &id, &form("Bob's plans"), OWN).await.unwrap();
    there(ann, "Bob's plans").await;
}
