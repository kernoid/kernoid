// SPDX-License-Identifier: MIT
//! Calendars, tasks and contacts in a space, with the calls an app makes: on a device alone, and among peers over the
//! loopback interface.

use jiff::civil::DateTime;
use kernoid_client::calendars::EventForm;
use kernoid_client::collections::{Collections, Kind, Properties, calendars, contacts, from_ics, tasks};
use kernoid_client::contacts::{CardForm, Labelled};
use kernoid_client::e2e::Vaults;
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
