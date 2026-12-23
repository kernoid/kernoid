// SPDX-License-Identifier: MIT
//! What is attached elsewhere – the app shows none of it – stays when the app saves an event, one of a series, a task or
//! a contact (KPR 0004, 20): against the kernoid of the environment (scripts/client-check.sh); without one nothing runs.

use std::io::Cursor;

use kernoid_bridge::api::kernoid::{ContactDraft, EventDraft, Kernoid};
use kernoid_bridge::api::tasks::TaskDraft;
use kernoid_client::attachments::{self, Of};
use kernoid_client::{CALENDARS, CONTACTS, Client, Options, TASKS, Upload};
use serde_json::{Value, json};

/// The app and, for what the app does not do, the SDK.
async fn setup() -> Option<(Kernoid, Client)> {
    let var = |name: &str| std::env::var(name).ok();
    let (server, address) = (var("KERNOID_TEST_SERVER")?, var("KERNOID_TEST_ADDRESS")?);
    let password = var("KERNOID_TEST_PASSWORD")?;
    let url = kernoid_client::session_url(Some(&server), &address).unwrap();
    let client = Client::connect(&url, &address, &password, &Options::default()).await.unwrap();
    Some((Kernoid::login(server, address, password).await.unwrap(), client))
}

async fn upload(client: &Client, account: &str, kind: &str, content: &[u8]) -> Upload {
    let size = content.len() as u64;
    client.upload(account, kind, Cursor::new(content.to_vec()), size, |_, _| {}).await.unwrap()
}

async fn get(client: &Client, capability: &str, kind: &str, account: &str, id: &str) -> Value {
    let arguments = json!({ "accountId": account, "ids": [id] });
    client.call(&[capability], &format!("{kind}/get"), arguments).await.unwrap()["list"][0].take()
}

/// The contents `links` or `media` name, by title, read from the server.
async fn contents(client: &Client, account: &str, entries: &Value) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for entry in entries.as_object().into_iter().flat_map(|entries| entries.values()) {
        let mut content = Vec::new();
        let blob = entry["blobId"].as_str().unwrap();
        client.download(account, blob, "f", "text/plain", &mut content, &mut |_, _| {}).await.unwrap();
        out.push((entry["title"].as_str().unwrap_or_default().to_owned(), content));
    }
    out.sort();
    out
}

fn named(title: &str, content: &[u8]) -> (String, Vec<u8>) {
    (title.to_owned(), content.to_vec())
}

#[tokio::test]
async fn an_event_and_one_of_a_series_keep_what_is_attached() {
    let Some((app, client)) = setup().await else { return };
    let calendar = app.calendars().await.unwrap().into_iter().find(|c| c.writable && !c.encrypted).unwrap();
    let account = calendar.account_id.clone();
    let title = format!("Attached {}", std::process::id());
    let draft = EventDraft {
        calendar_id: calendar.id,
        account_id: account.clone(),
        title: title.clone(),
        all_day: false,
        start: "2027-02-01T12:00:00".into(),
        end: "2027-02-01T13:00:00".into(),
        location: String::new(),
        description: String::new(),
        participants: Vec::new(),
        repeat: Some("weekly".into()),
    };
    app.save_event(None, draft).await.unwrap();
    let find = || async {
        let mut found = app.events("2027-02-01T00:00:00Z".into(), "2027-02-20T00:00:00Z".into()).await.unwrap();
        found.retain(|event| event.title.starts_with(&title));
        found
    };
    let found = find().await;
    let (series, at) = (found[0].event_id.clone(), found[1].recurrence_id.clone().unwrap());
    let agenda = upload(&client, &account, "text/plain", b"agenda").await;
    attachments::attach(&client, &account, Of::Event, &series, &agenda, "Agenda").await.unwrap();
    // One of the series gets one more and leaves the time free, as the web app writes it: through the series.
    let minutes = upload(&client, &account, "text/plain", b"minutes").await;
    let mut links = get(&client, CALENDARS, "CalendarEvent", &account, &series).await["links"].take();
    links["m"] = json!({ "@type": "Link", "rel": "enclosure", "blobId": minutes.blob_id, "title": "Minutes" });
    let own = json!({ at.as_str(): { "links": links, "freeBusyStatus": "free" } });
    let update = json!({ "update": { series.as_str(): { "recurrenceOverrides": own } } });
    client.set(&[CALENDARS], "CalendarEvent", &account, update, json!({})).await.unwrap();

    let mut alone = app.event_draft(account.clone(), series.clone()).await.unwrap();
    (alone.title, alone.start, alone.end) =
        (format!("{title} alone"), "2027-02-08T15:00:00".into(), "2027-02-08T16:00:00".into());
    app.save_instance(account.clone(), series.clone(), at, alone).await.unwrap();
    let mut whole = app.event_draft(account.clone(), series.clone()).await.unwrap();
    whole.description = "Changed in the app".into();
    app.save_event(Some(series.clone()), whole).await.unwrap();

    let both = [named("Agenda", b"agenda"), named("Minutes", b"minutes")];
    let event = get(&client, CALENDARS, "CalendarEvent", &account, &series).await;
    assert_eq!(event["description"], "Changed in the app");
    assert_eq!(contents(&client, &account, &event["links"]).await, both[..1]);
    let one = find().await.into_iter().find(|event| event.title.ends_with("alone")).unwrap();
    let one = get(&client, CALENDARS, "CalendarEvent", &account, &one.id).await;
    assert_eq!(contents(&client, &account, &one["links"]).await, both);
    assert_eq!(one["freeBusyStatus"], "free");
    app.delete_event(account, series).await.unwrap();
}

#[tokio::test]
async fn a_task_and_one_of_a_series_keep_what_is_attached() {
    let Some((app, client)) = setup().await else { return };
    let list = app.create_task_list(format!("Attached {}", std::process::id()), false).await.unwrap();
    let other = app.create_task_list(format!("Moved {}", std::process::id()), false).await.unwrap();
    let account = app.task_lists().await.unwrap().into_iter().find(|l| l.id == list).unwrap().account_id;
    let draft = TaskDraft {
        title: "Water".into(),
        description: String::new(),
        due: Some("2027-02-01T18:00:00".into()),
        all_day: false,
        priority: 0,
        reminder_minutes: None,
        reminder_other: false,
        repeat: Some("daily".into()),
    };
    app.create_task(account.clone(), list.clone(), None, draft).await.unwrap();
    let task = app.tasks(account.clone(), list.clone()).await.unwrap().remove(0);
    assert_ne!(task.id, task.whole_id);
    let plan = upload(&client, &account, "text/plain", b"plan").await;
    attachments::attach(&client, &account, Of::Task, &task.whole_id, &plan, "Plan").await.unwrap();
    let photo = upload(&client, &account, "text/plain", b"photo").await;
    attachments::attach(&client, &account, Of::Task, &task.id, &photo, "Photo").await.unwrap();

    // One of the series changed and ticked off, the series changed, and moved to another list.
    for id in [&task.id, &task.whole_id] {
        let mut change = app.task_draft(account.clone(), id.clone()).await.unwrap();
        change.description = "Changed in the app".into();
        app.change_task(account.clone(), id.clone(), change).await.unwrap();
    }
    app.complete_tasks(account.clone(), vec![task.id.clone()], true).await.unwrap();
    app.move_tasks(account.clone(), vec![task.whole_id.clone()], account.clone(), other.clone()).await.unwrap();

    let both = [named("Photo", b"photo"), named("Plan", b"plan")];
    let one = get(&client, TASKS, "Task", &account, &task.id).await;
    assert_eq!((&one["description"], &one["progress"]), (&json!("Changed in the app"), &json!("completed")));
    assert_eq!(contents(&client, &account, &one["links"]).await, both);
    let whole = get(&client, TASKS, "Task", &account, &task.whole_id).await;
    assert_eq!(contents(&client, &account, &whole["links"]).await, both[1..]);
    for id in [list, other] {
        app.delete_task_list(account.clone(), id, true).await.unwrap();
    }
}

#[tokio::test]
async fn a_contact_keeps_its_picture() {
    let Some((app, client)) = setup().await else { return };
    let book = app.address_books().await.unwrap().into_iter().find(|b| b.writable && !b.encrypted).unwrap();
    let account = book.account_id;
    let mut draft = ContactDraft {
        name: format!("Pictured {}", std::process::id()),
        organization: String::new(),
        emails: Vec::new(),
        phones: Vec::new(),
        note: String::new(),
    };
    app.save_contact(Some(account.clone()), None, Some(book.id), draft.clone()).await.unwrap();
    let id = app.contacts(draft.name.clone()).await.unwrap().remove(0).id;
    let picture = b"\x89PNG\r\n\x1a\n and so on";
    let photo = upload(&client, &account, "image/png", picture).await;
    attachments::set_photo(&client, &account, &id, Some(&photo)).await.unwrap();
    draft.note = "Changed in the app".into();
    app.save_contact(Some(account.clone()), Some(id.clone()), None, draft).await.unwrap();
    let card = get(&client, CONTACTS, "ContactCard", &account, &id).await;
    assert!(card["notes"].to_string().contains("Changed in the app"));
    assert_eq!(contents(&client, &account, &card["media"]).await, [named("", picture)]);
    app.delete_contact(account, id).await.unwrap();
}
