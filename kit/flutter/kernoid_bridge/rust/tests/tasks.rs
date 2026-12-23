// SPDX-License-Identifier: MIT
//! What the task pages of the apps ask of the bridge, against a real kernoid, as `tests/server.rs`: the same variables,
//! and `KERNOID_TEST_SPACE_ADDRESS`, another account with the same password whom a list is shared with. Without them the
//! tests do nothing.

use std::sync::mpsc;
use std::time::Duration;

use kernoid_bridge::api::kernoid::Kernoid;
use kernoid_bridge::api::tasks::{Task, TaskDraft};
use kernoid_client::push::{Heard, listen_with_alerts};
use kernoid_client::{Client, Options, TASKS, files};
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
    let id = alice.create_task_list(name.clone()).await.unwrap();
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
