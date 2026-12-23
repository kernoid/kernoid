// SPDX-License-Identifier: MIT
//! What the task pages of the apps ask of the bridge, against a real kernoid, as `tests/server.rs`: the same variables,
//! and `KERNOID_TEST_SPACE_ADDRESS`, another account with the same password whom a list is shared with. Without them the
//! tests do nothing.

use std::sync::mpsc;
use std::time::Duration;

use kernoid_bridge::api::kernoid::{
    AddressBook, Calendar, ContactDraft, Event, EventDraft, Kernoid, LabelledValue, Shut,
};
use kernoid_bridge::api::tasks::{Task, TaskDraft, TaskList, TaskLosses};
use kernoid_client::push::{Heard, listen_with_alerts};
use kernoid_client::{Client, Options, TASKS, calendars, contacts, e2e::E2e, files};
use serde_json::json;

fn setup() -> Option<(String, String, String, String)> {
    let var = |name: &str| std::env::var(name).ok();
    Some((
        var("KERNOID_TEST_SERVER")?,
        var("KERNOID_TEST_ADDRESS")?,
        var("KERNOID_TEST_SPACE_ADDRESS")?,
        var("KERNOID_TEST_PASSWORD")?,
    ))
}

async fn client(server: &str, address: &str, password: &str) -> Client {
    let url = kernoid_client::session_url(Some(server), address).unwrap();
    Client::connect(&url, address, password, &Options::default()).await.unwrap()
}

fn draft(title: &str) -> TaskDraft {
    TaskDraft {
        title: title.into(),
        description: String::new(),
        due: None,
        all_day: false,
        priority: 0,
        reminder_minutes: None,
        reminder_other: false,
        repeat: None,
    }
}

fn titled<'a>(tasks: &'a [Task], title: &str) -> &'a Task {
    tasks.iter().find(|task| task.title == title && !task.closed).unwrap_or_else(|| panic!("{title} in {tasks:?}"))
}

/// Alice shares a list with Carol, who works in it and takes a task with its subtask to a list of her own.
#[tokio::test]
async fn a_shared_list_from_both_sides() {
    let Some((server, address, other, password)) = setup() else { return };
    let alice = Kernoid::login(server.clone(), address.clone(), password.clone()).await.unwrap();
    let carol = Kernoid::login(server.clone(), other, password.clone()).await.unwrap();
    let name = format!("Shared {}", std::process::id());
    let id = alice.create_task_list(name.clone(), false).await.unwrap();
    let list = alice.task_lists().await.unwrap().into_iter().find(|list| list.id == id).unwrap();
    assert!(list.writable && list.deletable && !list.encrypted && list.shared_by.is_none());
    let account = list.account_id.clone();

    alice.create_task(account.clone(), id.clone(), None, draft("Move house")).await.unwrap();
    let house = titled(&alice.tasks(account.clone(), id.clone()).await.unwrap(), "Move house").clone();
    let mut pack = draft("Pack");
    (pack.due, pack.all_day, pack.reminder_minutes) = (Some("2027-01-08T00:00:00".into()), true, Some(-540));
    alice.create_task(account.clone(), id.clone(), Some(house.uid.clone()), pack).await.unwrap();
    let mut water = draft("Water");
    (water.due, water.repeat) = (Some("2026-12-01T18:00:00".into()), Some("daily".into()));
    alice.create_task(account.clone(), id.clone(), None, water).await.unwrap();
    assert_eq!(alice.count_tasks(account.clone(), id.clone()).await.unwrap(), 3);

    let sharing = client(&server, &address, &password).await;
    let principal =
        files::find_principals(&sharing, "carol").await.unwrap().into_iter().find(|p| p.kind == "individual").unwrap();
    let rights = json!({ "mayReadItems": true, "mayWrite": true, "mayUpdatePrivate": true, "mayShare": false, "mayDelete": false });
    let share = json!({ "update": { id.as_str(): { format!("shareWith/{}", principal.id): rights } } });
    sharing.set(&[TASKS], "TaskList", &account, share, json!({})).await.unwrap();

    // Carol logged in before it was shared: the session is read anew by the next login.
    drop(carol);
    let other = std::env::var("KERNOID_TEST_SPACE_ADDRESS").unwrap();
    let carol = Kernoid::login(server, other, password).await.unwrap();
    let theirs = carol.task_lists().await.unwrap().into_iter().find(|list| list.id == id).expect("the shared list");
    assert_eq!((theirs.account_id.as_str(), theirs.writable, theirs.deletable), (account.as_str(), true, false));
    assert!(theirs.shared_by.is_some() && !theirs.subscribed);
    let seen = carol.tasks(account.clone(), id.clone()).await.unwrap();
    let packing = titled(&seen, "Pack").clone();
    assert_eq!(packing.parent_uid.as_deref(), Some(house.uid.as_str()));
    // Alerts are everyone's own.
    assert!(!packing.reminder && packing.all_day);

    // Her first reminder subscribes her to the list.
    let mut change = carol.task_draft(account.clone(), packing.id.clone()).await.unwrap();
    change.reminder_minutes = Some(900);
    carol.change_task(account.clone(), packing.id.clone(), change).await.unwrap();
    assert!(carol.task(account.clone(), packing.id.clone()).await.unwrap().unwrap().reminder);
    assert!(carol.task_lists().await.unwrap().into_iter().any(|list| list.id == id && list.subscribed));

    // One instance is ticked off: the next is to do, the last is done.
    let instance = titled(&seen, "Water").clone();
    assert!(instance.recurring && instance.id != instance.whole_id);
    carol.complete_tasks(account.clone(), vec![instance.id.clone()], true).await.unwrap();
    let after = carol.tasks(account.clone(), id.clone()).await.unwrap();
    assert!(titled(&after, "Water").due > instance.due);
    assert!(after.iter().any(|task| task.id == instance.id && task.closed));

    // To a list of her own account, the subtask still below its task.
    let own = carol.task_lists().await.unwrap().into_iter().find(|list| list.is_default).unwrap();
    assert_ne!(own.account_id, account);
    let ids = vec![house.whole_id.clone(), packing.whole_id.clone()];
    let mv = |ids: Vec<String>| carol.move_tasks(account.clone(), ids, own.account_id.clone(), own.id.clone());
    mv(ids.clone()).await.unwrap();
    mv(ids).await.expect("moved already: nothing is left to do");
    let mine = carol.tasks(own.account_id.clone(), own.id.clone()).await.unwrap();
    let (house, packing) = (titled(&mine, "Move house"), titled(&mine, "Pack"));
    assert_eq!(packing.parent_uid.as_deref(), Some(house.uid.as_str()));
    let left = alice.tasks(account.clone(), id.clone()).await.unwrap();
    assert!(left.iter().all(|task| task.title == "Water"), "{left:?}");

    carol.delete_tasks(own.account_id.clone(), vec![house.id.clone(), packing.id.clone()]).await.unwrap();
    assert!(alice.delete_task_list(account.clone(), id.clone(), false).await.is_err());
    alice.delete_task_list(account, id, true).await.unwrap();
}

/// What `Kernoid::watch` passes on: a change, and the reminder of a task that is due.
#[tokio::test]
async fn a_reminder_is_heard() {
    let Some((server, address, _, password)) = setup() else { return };
    let alice = Kernoid::login(server.clone(), address.clone(), password.clone()).await.unwrap();
    let (heard, events) = mpsc::channel();
    let listening =
        listen_with_alerts(client(&server, &address, &password).await, move |event| heard.send(event).is_ok());
    let list = alice.task_lists().await.unwrap().into_iter().find(|list| list.is_default).unwrap();
    let mut soon = draft("Soon");
    let due = jiff::ZonedDateTime::now().checked_add(jiff::SignedDuration::from_secs(5)).unwrap();
    soon.due = Some(due.strftime("%Y-%m-%dT%H:%M:%S").to_string());
    soon.reminder_minutes = Some(0);
    alice.create_task(list.account_id.clone(), list.id.clone(), None, soon).await.unwrap();
    let alert = tokio::task::spawn_blocking(move || {
        loop {
            if let Heard::TaskAlert(alert) = events.recv_timeout(Duration::from_secs(120)).expect("a reminder") {
                break alert;
            }
        }
    });
    let alert = alert.await.unwrap();
    listening.abort();
    let task = alice.task(alert.account_id.clone(), alert.id()).await.unwrap().unwrap();
    assert_eq!(task.title, "Soon");
    alice.delete_tasks(alert.account_id, vec![task.id]).await.unwrap();
}

/// An encrypted list and an encrypted calendar: read and written with the key unlocked, on another device too, and
/// shut without it. The server does not see what is in them.
#[tokio::test]
async fn encrypted_collections_are_read_with_the_key_alone() {
    let Some((server, address, _, password)) = setup() else { return };
    let login = || Kernoid::login(server.clone(), address.clone(), password.clone());
    let alice = login().await.unwrap();
    if alice.key_status().await.has_key {
        eprintln!("not tested: {address} has a key already, whose recovery code nobody knows");
        return;
    }
    assert!(alice.create_task_list("Too early".into(), true).await.is_err());
    let code = alice.make_key().await.unwrap();
    let id = alice.create_task_list("Secret".into(), true).await.unwrap();
    let find = |lists: Vec<TaskList>| lists.into_iter().find(|list| list.id == id).unwrap();
    let list = find(alice.task_lists().await.unwrap());
    assert!(list.encrypted && list.writable && list.shut.is_none());
    let account = list.account_id.clone();

    // Made, with a subtask and one that repeats; a reminder is not kept.
    let mut house = draft("Umzug – geheim");
    (house.due, house.reminder_minutes) = (Some("2027-01-08T18:00:00".into()), Some(10));
    alice.create_task(account.clone(), id.clone(), None, house).await.unwrap();
    let read = || async { alice.tasks(account.clone(), id.clone()).await.unwrap() };
    let house = titled(&read().await, "Umzug – geheim").clone();
    assert!(!house.reminder && !house.private && house.list_id == id);
    alice.create_task(account.clone(), id.clone(), Some(house.uid.clone()), draft("Pack")).await.unwrap();
    let mut water = draft("Water");
    (water.due, water.repeat) = (Some("2026-12-01T18:00:00".into()), Some("daily".into()));
    alice.create_task(account.clone(), id.clone(), None, water).await.unwrap();
    assert_eq!(alice.count_tasks(account.clone(), id.clone()).await.unwrap(), 3);

    // Another device: shut until the key is unlocked, then the same tasks.
    let other = login().await.unwrap();
    let locked = find(other.task_lists().await.unwrap());
    assert_eq!((locked.shut, locked.writable), (Some(Shut::Locked), false));
    let error = other.tasks(account.clone(), id.clone()).await.unwrap_err();
    assert!(error.message.contains("unlock"), "{}", error.message);
    assert_eq!(other.count_tasks(account.clone(), id.clone()).await.unwrap(), 3);
    other.unlock_key(code.clone()).await.unwrap();
    assert!(find(other.task_lists().await.unwrap()).shut.is_none());
    let seen = other.tasks(account.clone(), id.clone()).await.unwrap();
    assert_eq!(titled(&seen, "Pack").parent_uid.as_deref(), Some(house.uid.as_str()));

    // One instance is ticked off there; it is changed and left out here.
    let instance = titled(&seen, "Water").clone();
    assert!(instance.recurring && instance.id != instance.whole_id);
    other.complete_tasks(account.clone(), vec![instance.id.clone()], true).await.unwrap();
    let after = read().await;
    let next = titled(&after, "Water").clone();
    assert!(next.due > instance.due && after.iter().any(|task| task.id == instance.id && task.closed));
    let mut change = alice.task_draft(account.clone(), next.id.clone()).await.unwrap();
    change.title = "Water twice".into();
    alice.change_task(account.clone(), next.id.clone(), change).await.unwrap();
    assert_eq!(alice.task(account.clone(), next.id.clone()).await.unwrap().unwrap().title, "Water twice");
    alice.delete_tasks(account.clone(), vec![next.id.clone()]).await.unwrap();
    assert!(alice.task(account.clone(), next.id).await.unwrap().is_none());
    let mut change = alice.task_draft(account.clone(), house.id.clone()).await.unwrap();
    (change.due, change.priority) = (None, 1);
    alice.change_task(account.clone(), house.id.clone(), change).await.unwrap();
    let house = titled(&read().await, "Umzug – geheim").clone();
    assert_eq!((house.due, house.priority), (None, 1));

    // Its tasks stay in it, and the server reads none of it.
    let plain = alice.task_lists().await.unwrap().into_iter().find(|list| list.is_default).unwrap();
    let to = (plain.account_id, plain.id);
    assert!(alice.move_tasks(account.clone(), vec![house.id.clone()], to.0, to.1).await.is_err());
    let raw = client(&server, &address, &password).await;
    let using = [TASKS, kernoid_client::e2e::OPENPGP];
    let stored = json!({ "accountId": account, "collectionId": id });
    let stored = raw.call(&using, "SealedItem/get", stored).await.unwrap().to_string();
    assert!(stored.len() > 1000 && !stored.contains("geheim"));
    alice.delete_tasks(account.clone(), vec![house.id]).await.unwrap();
    assert_eq!(alice.count_tasks(account.clone(), id.clone()).await.unwrap(), 2);

    // A calendar, made through the SDK.
    let mut e2e = E2e::load(&raw).await.unwrap();
    assert!(calendars::sealed::create_calendar(&raw, &mut e2e, "Too early").await.is_err());
    alice.delete_task_list(account.clone(), id.clone(), true).await.unwrap();
    e2e.unlock(&code).unwrap();
    let calendar = calendars::sealed::create_calendar(&raw, &mut e2e, "Secret").await.unwrap();
    encrypted_calendar(&alice, &other, &login().await.unwrap(), calendar).await;
    let book = contacts::sealed::create_book(&raw, &mut e2e, "Private").await.unwrap();
    encrypted_address_book(&alice, &other, &login().await.unwrap(), book).await;
}

fn event(calendar: &Calendar, title: &str) -> EventDraft {
    EventDraft {
        calendar_id: calendar.id.clone(),
        account_id: calendar.account_id.clone(),
        title: title.into(),
        all_day: false,
        start: "2027-01-08T12:00:00".into(),
        end: "2027-01-08T13:00:00".into(),
        location: "Café".into(),
        description: String::new(),
        participants: Vec::new(),
        repeat: Some("weekly".into()),
    }
}

async fn events(app: &Kernoid) -> Vec<Event> {
    app.events("2027-01-01T00:00:00Z".into(), "2027-01-20T00:00:00Z".into()).await.unwrap()
}

fn titled_event<'a>(events: &'a [Event], title: &str) -> &'a Event {
    events.iter().find(|event| event.title == title).unwrap()
}

/// Contacts of an encrypted address book are found, changed and deleted beside the others, where the key is unlocked.
async fn encrypted_address_book(alice: &Kernoid, other: &Kernoid, locked: &Kernoid, id: String) {
    let find = |books: Vec<AddressBook>| books.into_iter().find(|book| book.id == id).unwrap();
    let books = alice.address_books().await.unwrap();
    assert!(books.iter().any(|book| book.is_default && !book.encrypted));
    let book = find(books);
    assert!(book.encrypted && book.writable && !book.is_default && book.shut.is_none());
    let mut draft = ContactDraft {
        name: "Dora Geheim".into(),
        organization: "Chess club".into(),
        emails: vec![LabelledValue { value: "dora@x.example".into(), labels: vec!["work".into()] }],
        phones: Vec::new(),
        note: String::new(),
    };
    alice.save_contact(Some(book.account_id.clone()), None, Some(id.clone()), draft.clone()).await.unwrap();
    let dora = other.contacts("chess".into()).await.unwrap().remove(0);
    assert_eq!((dora.name.as_str(), &dora.emails[0].labels), ("Dora Geheim", &vec!["work".to_owned()]));
    draft.note = "Plays white".into();
    other.save_contact(Some(dora.account_id.clone()), Some(dora.id.clone()), None, draft).await.unwrap();
    assert_eq!(alice.contacts("dora".into()).await.unwrap()[0].notes, ["Plays white"]);
    let shut = find(locked.address_books().await.unwrap());
    assert_eq!((shut.shut, shut.writable), (Some(Shut::Locked), false));
    assert!(locked.contacts("dora geheim".into()).await.unwrap().is_empty());
    other.delete_contact(dora.account_id, dora.id).await.unwrap();
    assert!(alice.contacts("dora geheim".into()).await.unwrap().is_empty());
}

async fn encrypted_calendar(alice: &Kernoid, other: &Kernoid, locked: &Kernoid, id: String) {
    let find = |list: Vec<Calendar>| list.into_iter().find(|calendar| calendar.id == id).unwrap();
    let calendar = find(alice.calendars().await.unwrap());
    assert!(calendar.encrypted && calendar.writable && calendar.shut.is_none());
    let mut invited = event(&calendar, "Lunch");
    invited.participants = vec!["bob@firma.test".into()];
    assert!(alice.save_event(None, invited).await.is_err());
    alice.save_event(None, event(&calendar, "Lunch")).await.unwrap();

    let seen: Vec<_> = events(other).await.into_iter().filter(|e| e.title == "Lunch").collect();
    assert_eq!(seen.len(), 2);
    let one = seen[0].clone();
    assert!(one.recurring && one.editable && one.location.as_deref() == Some("Café"));

    // One of the series alone: changed twice, then left out.
    let (account, series) = (one.account_id.clone(), one.event_id.clone());
    let at = seen[1].recurrence_id.clone().unwrap();
    let mut alone = event(&calendar, "Dinner");
    (alone.start, alone.end) = ("2027-01-15T19:00:00".into(), "2027-01-15T20:00:00".into());
    other.save_instance(account.clone(), series.clone(), at.clone(), alone.clone()).await.unwrap();
    alone.location = "Bistro".into();
    assert_eq!(titled_event(&events(alice).await, "Dinner").event_id, series);
    alice.save_instance(account.clone(), series.clone(), at.clone(), alone).await.unwrap();
    let after = events(other).await;
    let dinner = titled_event(&after, "Dinner");
    assert_eq!((dinner.location.as_deref(), dinner.recurrence_id.as_ref()), (Some("Bistro"), Some(&at)));
    assert_ne!(dinner.start, seen[1].start);
    assert_eq!(after.iter().filter(|e| e.title == "Lunch").count(), 1);
    alice.delete_instance(account, series.clone(), at).await.unwrap();
    let left: Vec<_> = events(other).await.into_iter().filter(|e| e.event_id == series).collect();
    assert_eq!(left.iter().map(|e| e.title.as_str()).collect::<Vec<_>>(), ["Lunch"]);

    let mut change = other.event_draft(one.account_id.clone(), one.event_id.clone()).await.unwrap();
    assert_eq!((change.calendar_id.as_str(), change.repeat.as_deref()), (id.as_str(), Some("weekly")));
    (change.title, change.repeat) = ("Late lunch".into(), None);
    other.save_event(Some(one.event_id.clone()), change.clone()).await.unwrap();
    let plain = other.calendars().await.unwrap().into_iter().find(|c| !c.encrypted && c.writable).unwrap();
    change.calendar_id = plain.id;
    assert!(other.save_event(Some(one.event_id.clone()), change).await.is_err());
    let seen: Vec<_> = events(alice).await.into_iter().filter(|e| e.title == "Late lunch").collect();
    assert_eq!(seen.len(), 1);

    let shut = find(locked.calendars().await.unwrap());
    assert_eq!((shut.shut, shut.writable), (Some(Shut::Locked), false));
    assert!(events(locked).await.iter().all(|event| event.title != "Late lunch"));
    alice.delete_event(one.account_id.clone(), one.event_id).await.unwrap();
    assert!(events(alice).await.iter().all(|event| event.title != "Late lunch"));
}

/// What single instances of a series would lose is told before it is saved, and an event keeps its time zone.
#[tokio::test]
async fn a_series_tells_what_it_would_lose() {
    let Some((server, address, _, password)) = setup() else { return };
    let alice = Kernoid::login(server.clone(), address.clone(), password.clone()).await.unwrap();
    let list = alice.create_task_list(format!("Losing {}", std::process::id()), false).await.unwrap();
    let account = alice.task_lists().await.unwrap().into_iter().find(|one| one.id == list).unwrap().account_id;
    let mut bins = draft("Bins");
    (bins.due, bins.repeat) = (Some("2026-12-01T18:00:00".into()), Some("weekly".into()));
    let id = alice.create_task(account.clone(), list.clone(), None, bins).await.unwrap();
    let one = titled(&alice.tasks(account.clone(), list.clone()).await.unwrap(), "Bins").id.clone();
    alice.complete_tasks(account.clone(), vec![one], true).await.unwrap();
    let draft = alice.task_draft(account.clone(), id.clone()).await.unwrap();
    let loses = |draft: &TaskDraft| alice.task_loses(account.clone(), id.clone(), draft.clone());
    assert_eq!(loses(&draft).await.unwrap().changes, 0);
    let daily = TaskDraft { repeat: Some("daily".into()), ..draft.clone() };
    assert_eq!(loses(&daily).await.unwrap(), TaskLosses { changes: 1, ticks: 0 });
    alice.delete_task_list(account, list, true).await.unwrap();

    let sdk = client(&server, &address, &password).await;
    let calendar = calendars::calendars(&sdk).await.unwrap().into_iter().find(|one| !one.is_encrypted()).unwrap();
    let form = calendars::EventForm {
        title: "Call".into(),
        all_day: false,
        start: "2027-01-11T09:00:00".parse().unwrap(),
        end: "2027-01-11T10:00:00".parse().unwrap(),
        time_zone: Some("America/New_York".into()),
        location: String::new(),
        description: String::new(),
        participants: vec![],
        repeat: Some("weekly".into()),
        answers: vec![],
        was: None,
    };
    let id = calendars::create(&sdk, &calendar, &form, &address).await.unwrap();
    let account = calendar.account.clone();
    alice.delete_instance(account.clone(), id.clone(), "2027-01-18T09:00:00".into()).await.unwrap();
    let mut draft = alice.event_draft(account.clone(), id.clone()).await.unwrap();
    draft.title = "Call home".into();
    assert_eq!(alice.event_loses(id.clone(), draft.clone()).await.unwrap(), 0);
    alice.save_event(Some(id.clone()), draft.clone()).await.unwrap();
    let saved = calendars::event(&sdk, &account, &id).await.unwrap().unwrap();
    assert_eq!(
        (saved.start.as_deref(), saved.time_zone.as_deref()),
        (Some("2027-01-11T09:00:00"), Some("America/New_York"))
    );
    assert!(saved.recurrence_overrides.unwrap().contains_key("2027-01-18T09:00:00"));
    draft.repeat = Some("daily".into());
    assert_eq!(alice.event_loses(id.clone(), draft).await.unwrap(), 1);
    calendars::destroy(&sdk, &account, &id).await.unwrap();
}
