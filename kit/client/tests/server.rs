// SPDX-License-Identifier: MIT
//! The SDK against a real kernoid (`scripts/client-check.sh` starts one and names it): logging in, mail, files with
//! an upload, a download, versions and the changes of the store, push. Without `KERNOID_TEST_SERVER` the tests do
//! nothing.

use std::time::Duration;

use kernoid_client::attachments::{self, Of};
use kernoid_client::{Client, FILENODE, MAIL, Options, account, contacts, files, mail, notifications, push, tasks};

#[path = "support/old_vault.rs"]
mod old_vault;

async fn client() -> Option<Client> {
    let server = std::env::var("KERNOID_TEST_SERVER").ok()?;
    let address = std::env::var("KERNOID_TEST_ADDRESS").expect("KERNOID_TEST_ADDRESS");
    let password = std::env::var("KERNOID_TEST_PASSWORD").expect("KERNOID_TEST_PASSWORD");
    let url = kernoid_client::session_url(Some(&server), &address).unwrap();
    Some(Client::connect(&url, &address, &password, &Options::default()).await.unwrap())
}

#[tokio::test]
async fn an_app_password_changes_no_settings() {
    let Some(client) = client().await else { return };
    assert!(matches!(account::language(&client).await, Err(kernoid_client::Error::Unauthorized)));
    assert!(matches!(account::set_name(&client, "Mallory").await, Err(kernoid_client::Error::Unauthorized)));
}

#[tokio::test]
async fn mail_of_the_account() {
    let Some(client) = client().await else { return };
    let account = client.primary(MAIL).unwrap();
    let boxes = mail::mailboxes(&client, &account).await.unwrap();
    for role in ["inbox", "drafts", "sent", "trash"] {
        assert!(boxes.iter().any(|b| b.role.as_deref() == Some(role)), "no {role} in {boxes:?}");
    }
}

/// Who deletes and what they may see decides what they hear of it; nobody but the owner's trash gets anything, and
/// nothing goes for good.
#[tokio::test]
async fn into_the_trash_of_somebody_elses_store() {
    let Some(alice) = client().await else { return };
    let store = alice.primary(FILENODE).unwrap();
    let dir = std::env::temp_dir().join(format!("kernoid-client-trash-{}", std::process::id()));
    tokio::fs::create_dir_all(&dir).await.unwrap();
    let make = async |parent: &str, name: &str| {
        let path = dir.join(name);
        tokio::fs::write(&path, name).await.unwrap();
        files::upload_file(&alice, &store, Some(parent), &path, None, |_, _| {}).await.unwrap();
        named(&alice, &store, Some(parent), name).await
    };
    files::create_directory(&alice, &store, None, "Trash test").await.unwrap();
    let top = named(&alice, &store, None, "Trash test").await;
    files::create_directory(&alice, &store, Some(&top), "Folder").await.unwrap();
    let folder = named(&alice, &store, Some(&top), "Folder").await;
    let inside = make(&folder, "inside.txt").await;
    let (seen, unseen, own) =
        (make(&top, "seen.txt").await, make(&top, "unseen.txt").await, make(&top, "own.txt").await);
    let kept = make(&top, "kept.txt").await;

    // Carol reads and deletes, Dave deletes what he cannot read, Bob only reads.
    let mut with = serde_json::Map::new();
    let whom = [
        ("KERNOID_TEST_SPACE_ADDRESS", serde_json::json!({ "mayRead": true, "mayDelete": true })),
        ("KERNOID_TEST_GROUP_ADDRESS", serde_json::json!({ "mayDelete": true })),
        ("KERNOID_TEST_VAULT_ADDRESS", serde_json::json!({ "mayRead": true })),
    ];
    for (address, rights) in whom {
        let address = std::env::var(address).unwrap();
        with.insert(files::find_principals(&alice, &address).await.unwrap().remove(0).id, rights);
    }
    let update = serde_json::json!({ "update": { &top: { "shareWith": with } } });
    alice.set(&[FILENODE], "FileNode", &store, update, serde_json::json!({})).await.unwrap();
    let [carol, dave, bob] = [
        by_token(&std::env::var("KERNOID_TEST_SPACE_ADDRESS").unwrap()).await,
        by_token(&std::env::var("KERNOID_TEST_GROUP_ADDRESS").unwrap()).await,
        by_token(&std::env::var("KERNOID_TEST_VAULT_ADDRESS").unwrap()).await,
    ];

    let moved = |trashed: files::Trashed| match trashed {
        files::Trashed::Moved { parent, name } => (parent.unwrap(), name),
        other => panic!("not moved: {other:?}"),
    };
    // The owner, on any server.
    let (trash, _) = moved(files::to_trash(&alice, &store, &own).await.unwrap());
    assert_eq!(files::trash(&alice, &store).await.unwrap().unwrap().id, trash);
    let mut gone = vec![&own];
    if files::trashes_unseen(&carol, &store) {
        let (parent, name) = moved(files::to_trash(&carol, &store, &seen).await.unwrap());
        assert_eq!(parent, trash);
        assert!(name.as_ref().is_some_and(|name| name.starts_with("seen (20")), "{name:?}");
        assert_eq!(moved(files::to_trash(&carol, &store, &seen).await.unwrap()), (parent, name), "sent again");
        // A directory with what it holds.
        assert_eq!(moved(files::to_trash(&carol, &store, &folder).await.unwrap()).0, trash);
        for _ in 0..2 {
            assert_eq!(files::to_trash(&dave, &store, &unseen).await.unwrap(), files::Trashed::OutOfSight);
        }
        assert_eq!(files::to_trash(&bob, &store, &kept).await.unwrap(), files::Trashed::NotAllowed);
        gone.extend([&seen, &folder, &unseen]);
    } else {
        for (client, id) in [(&carol, &seen), (&carol, &folder), (&dave, &unseen), (&bob, &kept)] {
            assert_eq!(files::to_trash(client, &store, id).await.unwrap(), files::Trashed::NoTrash);
        }
    }
    let nodes = files::snapshot(&alice, &store).await.unwrap().nodes;
    let parent = |id: &str| nodes.iter().find(|node| node.id == id).unwrap().parent_id.clone().unwrap();
    for id in [&own, &seen, &folder, &unseen, &kept] {
        assert_eq!(parent(id), if gone.contains(&id) { trash.clone() } else { top.clone() });
    }
    assert_eq!(parent(&inside), folder);

    for id in gone.into_iter().chain([&top]) {
        files::destroy(&alice, &store, id).await.unwrap();
    }
    tokio::fs::remove_dir_all(&dir).await.unwrap();
}

/// The id of a node by its name in a directory.
async fn named(client: &Client, store: &str, parent: Option<&str>, name: &str) -> String {
    let nodes = files::children(client, store, parent).await.unwrap();
    nodes.into_iter().find(|node| node.name == name).unwrap().id
}

/// A large file goes up in a session, which leaves nothing open.
#[tokio::test]
async fn a_large_file_in_an_upload_session() {
    use kernoid_client::{UPLOAD_SESSIONS, uploads::LARGE};
    let Some(client) = client().await else { return };
    let account = client.primary(FILENODE).unwrap();
    assert!(client.has_upload_sessions(&account));
    let dir = std::env::temp_dir().join(format!("kernoid-client-large-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("large film.mp4");
    let content: Vec<u8> = (0..LARGE as usize + 12_345).map(|n| (n / 1000 % 251) as u8).collect();
    std::fs::write(&path, &content).unwrap();
    let last = std::sync::Arc::new(std::sync::Mutex::new((0, 0)));
    let heard = last.clone();
    let tell = move |done, total| *heard.lock().unwrap() = (done, total);
    files::upload_file(&client, &account, None, &path, None, tell).await.unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(*last.lock().unwrap(), (content.len() as u64, content.len() as u64));
    let nodes = files::children(&client, &account, None).await.unwrap();
    let node = nodes.into_iter().find(|node| node.name == "large film.mp4").unwrap();
    let (blob, mut read) = (node.blob_id.clone().unwrap(), Vec::new());
    client.download(&account, &blob, "f", "video/mp4", &mut read, &mut |_, _| {}).await.unwrap();
    assert!(read == content);
    let args = serde_json::json!({ "accountId": account, "ids": null });
    let open = client.call(&[UPLOAD_SESSIONS], "UploadSession/get", args).await.unwrap();
    assert_eq!(open["list"], serde_json::json!([]));
    // What is larger than the server takes is refused before a byte is read.
    let refused = client.open_upload(&account, "video/mp4", 1 << 50).await.unwrap_err();
    assert!(matches!(refused, kernoid_client::Error::Set { kind, .. } if kind == "tooLarge"));
    files::destroy(&client, &account, &node.id).await.unwrap();
}

#[tokio::test]
async fn a_file_up_down_changed_and_seen_by_push() {
    let Some(client) = client().await else { return };
    let account = client.primary(FILENODE).unwrap();
    let before = files::snapshot(&client, &account).await.unwrap();

    let (sender, mut heard) = tokio::sync::mpsc::unbounded_channel();
    let listening = push::listen(client.clone(), move |event| sender.send(event).is_ok());

    let dir = std::env::temp_dir().join(format!("kernoid-client-server-{}", std::process::id()));
    tokio::fs::create_dir_all(&dir).await.unwrap();
    let path = dir.join("hello.txt");
    tokio::fs::write(&path, "hello, kernoid").await.unwrap();
    files::upload_file(&client, &account, None, &path, None, |_, _| {}).await.unwrap();
    let node =
        files::children(&client, &account, None).await.unwrap().into_iter().find(|n| n.name == "hello.txt").unwrap();
    let mut out = Vec::new();
    let size = client
        .download(&account, node.blob_id.as_deref().unwrap(), "hello.txt", "text/plain", &mut out, &mut |_, _| {})
        .await
        .unwrap();
    assert_eq!((size, out.as_slice()), (14, &b"hello, kernoid"[..]));

    // New content: the old one stays as a version.
    tokio::fs::write(&path, "hello again").await.unwrap();
    files::upload_file(&client, &account, None, &path, Some(&node), |_, _| {}).await.unwrap();
    assert_eq!(files::versions(&client, &account, &node.id).await.unwrap().len(), 2);

    let changes = files::changes(&client, &account, &before.state, 100).await.unwrap();
    assert!(changes.changed.iter().any(|n| n.id == node.id), "{changes:?}");

    // Push told that files changed.
    let told = tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(event) = heard.recv().await {
            if let push::Push::Changed(types) = event
                && types.contains("FileNode")
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    listening.abort();
    files::destroy(&client, &account, &node.id).await.unwrap();
    tokio::fs::remove_dir_all(&dir).await.unwrap();
    assert!(told, "push told nothing of FileNode");
}

/// Tasks in an encrypted list (KPR 0004, 17): the server counts them and knows nothing else.
async fn encrypted_tasks(client: &Client, e2e: &mut kernoid_client::e2e::E2e, code: &str) {
    use kernoid_client::{e2e::Shut, tasks::sealed};
    let zone = jiff::tz::TimeZone::get("Europe/Berlin").unwrap();
    assert!(e2e.collections_allowed());
    let id = sealed::create_list(client, e2e, "Geheimes", Some("#3ddc97")).await.unwrap();
    let list = tasks::lists(client).await.unwrap().into_iter().find(|list| list.id == id).unwrap();
    assert!(list.is_encrypted());

    let mut form = tasks::TaskForm::new("Überraschung planen", zone.clone());
    form.due = Some("2027-01-04T18:00".parse().unwrap());
    form.repeat = Some("daily".into());
    let plan = sealed::create(client, e2e, &list, form.properties()).await.unwrap();
    let whole = sealed::task(client, e2e, &list, &plan).await.unwrap().unwrap();
    assert_eq!(tasks::TaskForm::of(&whole, zone), form);
    let mut part = tasks::TaskForm::new("Torte", tasks::here()).properties();
    part.insert("relatedTo".into(), serde_json::json!({ whole.uid.clone(): { "relation": { "parent": true } } }));
    let cake = sealed::create(client, e2e, &list, part).await.unwrap();
    // The server tells how many there are, not what they say.
    assert_eq!(sealed::count(client, &list).await.unwrap(), 2);
    assert!(tasks::tasks(client, &list).await.unwrap().is_empty());

    // Of the series the instance to do; ticked off, the next.
    let now: jiff::ZonedDateTime = "2027-01-07T12:00[Europe/Berlin]".parse().unwrap();
    let open = sealed::current(client, e2e, &list, &now).await.unwrap().unwrap();
    let today = open.iter().find(|task| task.whole_id() == plan).unwrap();
    assert_eq!(today.due.as_deref(), Some("2027-01-07T18:00:00"));
    sealed::complete_all(client, e2e, &list, &[today.id.clone(), cake.clone()], true).await.unwrap();
    let after = sealed::current(client, e2e, &list, &now).await.unwrap().unwrap();
    let due =
        |closed: bool| after.iter().find(|t| t.whole_id() == plan && t.is_closed() == closed).unwrap().due.clone();
    assert_eq!(
        (due(false).as_deref(), due(true).as_deref()),
        (Some("2027-01-08T18:00:00"), Some("2027-01-07T18:00:00"))
    );
    let cake_now = after.iter().find(|task| task.id == cake).unwrap();
    assert_eq!((cake_now.is_closed(), cake_now.parent()), (true, Some(whole.uid.as_str())));

    // Locked, nothing is read or written; with the recovery code again.
    e2e.lock();
    assert_eq!(sealed::tasks(client, e2e, &list).await.unwrap().err(), Some(Shut::Locked));
    assert!(sealed::create(client, e2e, &list, form.properties()).await.is_err());
    e2e.unlock(code).unwrap();
    sealed::destroy_all(client, e2e, &list, std::slice::from_ref(&cake)).await.unwrap();
    assert_eq!(sealed::tasks(client, e2e, &list).await.unwrap().unwrap().len(), 1);
    assert!(tasks::destroy_list(client, &list, false).await.is_err());
    tasks::destroy_list(client, &list, true).await.unwrap();
}

/// Events and contacts of encrypted collections (KPR 0006, 7): read, made, changed – one of a series too –, removed.
async fn encrypted_events_and_contacts(client: &Client, e2e: &mut kernoid_client::e2e::E2e, code: &str) {
    use kernoid_client::{calendars, e2e::Shut};
    let id = calendars::sealed::create_calendar(client, e2e, "Vertraulich").await.unwrap();
    let calendar = calendars::calendars(client).await.unwrap().into_iter().find(|c| c.id == id).unwrap();
    assert!(calendar.is_encrypted() && calendar.writable());
    let mut form = calendars::EventForm {
        title: "Arzt".into(),
        all_day: false,
        start: "2027-02-01T09:00".parse().unwrap(),
        end: "2027-02-01T10:00".parse().unwrap(),
        time_zone: Some("Europe/Berlin".into()),
        location: String::new(),
        description: String::new(),
        participants: Vec::new(),
        repeat: Some("weekly".into()),
        answers: Vec::new(),
        was: None,
    };
    let event = calendars::sealed::create(client, e2e, &calendar, &form).await.unwrap();
    let (after, before) = ("2027-02-01T00:00:00Z".parse().unwrap(), "2027-02-22T00:00:00Z".parse().unwrap());
    let open = calendars::instances(client, std::slice::from_ref(&calendar), after, before).await.unwrap();
    assert!(open.is_empty(), "the server knows of no event");
    let found = calendars::sealed::instances(client, e2e, &calendar, after, before).await.unwrap().unwrap();
    assert_eq!(found.len(), 3);

    // The second one later and called something else, the third not at all.
    let series = calendars::sealed::event(client, e2e, &calendar, &event).await.unwrap().unwrap();
    let [_, second, third] = [0, 1, 2].map(|n| found[n].recurrence_id.clone().unwrap());
    form.repeat = None;
    form.title = "Zahnarzt".into();
    (form.start, form.end) = ("2027-02-08T11:00".parse().unwrap(), "2027-02-08T12:00".parse().unwrap());
    calendars::sealed::update_instance(client, e2e, &calendar, &series, &second, &form).await.unwrap();
    calendars::sealed::destroy_instance(client, e2e, &calendar, &event, &third).await.unwrap();
    let found = calendars::sealed::instances(client, e2e, &calendar, after, before).await.unwrap().unwrap();
    let told: Vec<_> = found.iter().map(|e| (e.title.as_deref().unwrap(), e.starts().unwrap().to_string())).collect();
    assert_eq!(told, [("Arzt", "2027-02-01T08:00:00Z".into()), ("Zahnarzt", "2027-02-08T10:00:00Z".into())]);
    // The whole series a day later: both go along, the changed one at its own time.
    let mut moved = calendars::EventForm::of(&series, &[]).unwrap();
    (moved.start, moved.end) = ("2027-02-02T09:00".parse().unwrap(), "2027-02-02T10:00".parse().unwrap());
    calendars::sealed::update(client, e2e, &calendar, &event, &moved).await.unwrap();
    let found = calendars::sealed::instances(client, e2e, &calendar, after, before).await.unwrap().unwrap();
    let told: Vec<_> = found.iter().map(|e| (e.title.as_deref().unwrap(), e.starts().unwrap().to_string())).collect();
    assert_eq!(told, [("Arzt", "2027-02-02T08:00:00Z".into()), ("Zahnarzt", "2027-02-08T10:00:00Z".into())]);
    assert_eq!(found[1].recurrence_id.as_deref(), Some("2027-02-09T09:00:00"));
    let raw = calendars::sealed::raw_event(client, e2e, &calendar, &event).await.unwrap();
    assert!(kernoid_client::transfer::ics_from_events(&[raw]).unwrap().contains("SUMMARY:Zahnarzt"));

    let id = contacts::sealed::create_book(client, e2e, "Vertrauliche").await.unwrap();
    let book = contacts::address_books(client).await.unwrap().into_iter().find(|b| b.id == id).unwrap();
    assert!(book.is_encrypted() && book.writable());
    let mut form = contacts::CardForm { name: "Quelle".into(), note: "Nur am Telefon".into(), ..Default::default() };
    let card = contacts::sealed::create(client, e2e, &book, &form).await.unwrap();
    form.phones.push(contacts::Labelled { value: "+49 30 1".into(), labels: Vec::new() });
    contacts::sealed::update(client, e2e, &book, &card, &form).await.unwrap();
    assert!(contacts::cards(client, "").await.unwrap().iter().all(|other| other.id != card));
    let found = contacts::sealed::cards(client, e2e, &book, "telefon").await.unwrap().unwrap();
    assert_eq!((found.len(), found[0].phones(), contacts::CardForm::of(&found[0])), (1, vec!["+49 30 1".into()], form));
    let raw = contacts::sealed::raw_cards(client, e2e, &book, std::slice::from_ref(&card)).await.unwrap();
    assert!(kernoid_client::transfer::vcf_from_cards(&raw).unwrap().contains("Quelle"));

    e2e.lock();
    let shut = calendars::sealed::instances(client, e2e, &calendar, after, before).await.unwrap().err();
    assert_eq!(shut, Some(Shut::Locked));
    assert_eq!(contacts::sealed::cards(client, e2e, &book, "").await.unwrap().err(), Some(Shut::Locked));
    e2e.unlock(code).unwrap();
    contacts::sealed::destroy(client, &book, &card).await.unwrap();
    assert!(contacts::sealed::cards(client, e2e, &book, "").await.unwrap().unwrap().is_empty());
    calendars::sealed::destroy(client, &calendar, &event).await.unwrap();
    assert!(calendars::sealed::event(client, e2e, &calendar, &event).await.unwrap().is_none());
}

/// The same in a calendar the server reads: it leaves what single instances have where it was, the SDK takes it along.
#[tokio::test]
async fn a_series_moved_takes_its_single_events_along() {
    use kernoid_client::calendars::{self, EventForm};
    let Some(client) = client().await else { return };
    let calendar = calendars::calendars(&client).await.unwrap().into_iter().find(|c| !c.is_encrypted()).unwrap();
    let mut form = EventForm {
        title: "Chor".into(),
        all_day: false,
        start: "2027-03-01T19:00".parse().unwrap(),
        end: "2027-03-01T21:00".parse().unwrap(),
        time_zone: Some("Europe/Berlin".into()),
        location: String::new(),
        description: String::new(),
        participants: Vec::new(),
        repeat: Some("weekly".into()),
        answers: Vec::new(),
        was: None,
    };
    let id = calendars::create(&client, &calendar, &form, "").await.unwrap();
    let series = async || calendars::event(&client, &calendar.account, &id).await.unwrap().unwrap();
    let one = EventForm {
        title: "Generalprobe".into(),
        start: "2027-03-08T17:00".parse().unwrap(),
        end: "2027-03-08T21:00".parse().unwrap(),
        repeat: None,
        ..form.clone()
    };
    calendars::update_instance(&client, &series().await, "2027-03-08T19:00:00", &one, "").await.unwrap();
    calendars::destroy_instance(&client, &series().await, "2027-03-15T19:00:00").await.unwrap();

    form.start = "2027-03-02T18:00".parse().unwrap();
    form.end = "2027-03-02T20:00".parse().unwrap();
    assert_eq!(form.loses(&series().await), 0);
    calendars::update(&client, &calendar, &id, &form, "").await.unwrap();
    // Until after summer time began on 28 March.
    let (after, before) = ("2027-03-01T00:00:00Z".parse().unwrap(), "2027-03-31T00:00:00Z".parse().unwrap());
    let mut found = calendars::instances(&client, std::slice::from_ref(&calendar), after, before).await.unwrap();
    found.retain(|event| event.event_id() == id);
    let told: Vec<_> = found.iter().map(|e| (e.title.as_deref().unwrap(), e.starts().unwrap().to_string())).collect();
    assert_eq!(
        told,
        [
            ("Chor", "2027-03-02T17:00:00Z".into()),
            ("Generalprobe", "2027-03-08T16:00:00Z".into()),
            ("Chor", "2027-03-23T17:00:00Z".into()),
            ("Chor", "2027-03-30T16:00:00Z".into()),
        ]
    );

    form.repeat = Some("monthly".into());
    assert_eq!(form.loses(&series().await), 2);
    calendars::update(&client, &calendar, &id, &form, "").await.unwrap();
    assert!(series().await.recurrence_overrides.is_none_or(|all| all.is_empty()));
    calendars::destroy(&client, &calendar.account, &id).await.unwrap();
}

/// What the browser does in a login: kernoid's login page logs in (here: `/v1/sessions` with the password) and
/// finishes the auth request `authorize` parked; the callback URL comes back.
async fn browser(login_url: &str, server: &str, address: &str, password: &str) -> String {
    let http = kernoid_http::Client::builder()
        .resolve(url::Url::parse(server).unwrap().host_str().unwrap(), std::net::Ipv4Addr::LOCALHOST.into())
        .build()
        .unwrap();
    let session: serde_json::Value = http
        .post(format!("{server}/v1/sessions"))
        .json(&serde_json::json!({ "address": address, "password": password }))
        .send()
        .await
        .unwrap()
        .json(1 << 20)
        .await
        .unwrap();
    let token = session["token"].as_str().expect("a session").to_owned();
    let to_login = http.get(login_url).send().await.unwrap();
    let location = to_login.headers().get("location").unwrap().to_owned();
    let request = location.split("authRequest=").nth(1).expect("an auth request").to_owned();
    let finished: serde_json::Value = http
        .post(format!("{server}/v1/auth-requests/{request}"))
        .bearer_auth(&token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json(1 << 20)
        .await
        .unwrap();
    finished["callback_url"].as_str().unwrap_or_else(|| panic!("{finished}")).to_owned()
}

#[tokio::test]
async fn an_app_logs_in_with_openid_connect() {
    let Ok(server) = std::env::var("KERNOID_TEST_SERVER") else { return };
    let address = std::env::var("KERNOID_TEST_ADDRESS").unwrap();
    let password = std::env::var("KERNOID_TEST_PASSWORD").unwrap();
    let options = Options::default();
    // A loopback redirect on a port of the app's choosing, as a desktop app listens.
    let login =
        kernoid_client::oidc::begin(&server, "http://127.0.0.1:47613/oauth", Some(&address), &options).await.unwrap();
    assert!(login.url.contains("code_challenge_method=S256") && login.url.contains("urn%3Akernoid%3Adata"));
    let callback = browser(&login.url, &server, &address, &password).await;
    assert!(callback.starts_with("http://127.0.0.1:47613/oauth?"), "{callback}");
    let tokens = kernoid_client::oidc::finish(&login, &callback, &options).await.unwrap();
    assert!(tokens.refresh_token.is_some());

    // The access token reaches JMAP; renewed, the client keeps working with the new one.
    let url = kernoid_client::session_url(Some(&server), &address).unwrap();
    let client = Client::connect_with_token(&url, &tokens.access_token, &options).await.unwrap();
    assert_eq!(client.session.username, address);
    let account = client.primary(MAIL).unwrap();
    mail::mailboxes(&client, &account).await.unwrap();
    // The everyday settings take the app's token: name, language, mail settings, picture.
    account::set_name(&client, "Alice A.").await.unwrap();
    account::set_language(&client, Some("de")).await.unwrap();
    let language = account::language(&client).await.unwrap();
    assert_eq!((language.language.as_deref(), language.used.as_str()), (Some("de"), "de"));
    account::set_language(&client, None).await.unwrap();
    let mut settings = account::mail_settings(&client).await.unwrap();
    settings.undo_send_seconds = 10;
    settings.trash_retention_days = Some(14);
    account::set_mail_settings(&client, &settings).await.unwrap();
    assert_eq!(account::mail_settings(&client).await.unwrap(), settings);
    account::set_mail_settings(&client, &account::MailSettings::default()).await.unwrap();
    const PNG: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d, 0x49, 0x48, 0x44, 0x52, 0, 0, 0, 1, 0, 0, 0, 1,
        8, 6, 0, 0, 0, 0x1f, 0x15, 0xc4, 0x89, 0, 0, 0, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0, 1, 0, 0, 5,
        0, 1, 0x0d, 0x0a, 0x2d, 0xb4, 0, 0, 0, 0, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ];
    account::set_avatar(&client, PNG.to_vec(), "image/png").await.unwrap();
    assert_eq!(account::avatar(&client, &account).await.unwrap().as_deref(), Some(PNG));
    account::remove_avatar(&client).await.unwrap();
    assert_eq!(account::avatar(&client, &account).await.unwrap(), None);
    let renewed = kernoid_client::oidc::refresh(&tokens, &options).await.unwrap();
    assert_ne!(renewed.access_token, tokens.access_token);
    client.set_access_token(&renewed.access_token);
    mail::mailboxes(&client, &account).await.unwrap();
    // Kept and resumed, as after a restart; revoked, the login is over.
    let saved = renewed.saved().unwrap();
    let text = serde_json::to_string(&saved).unwrap();
    assert!(!text.contains(&renewed.access_token), "the access token is never kept");
    let resumed = kernoid_client::oidc::refresh(
        &serde_json::from_str::<kernoid_client::oidc::Saved>(&text).unwrap().tokens(),
        &options,
    )
    .await
    .unwrap();
    client.set_access_token(&resumed.access_token);
    mail::mailboxes(&client, &account).await.unwrap();
    kernoid_client::oidc::revoke(&resumed, &options).await.unwrap();
    assert!(matches!(
        kernoid_client::oidc::refresh(&resumed, &options).await,
        Err(kernoid_client::Error::Unauthorized)
    ));
    assert!(mail::mailboxes(&client, &account).await.is_err(), "its access token ends with it");
    // A refresh token used before is used up (and presenting it again would end the login, were it still on).
    assert!(matches!(kernoid_client::oidc::refresh(&tokens, &options).await, Err(kernoid_client::Error::Unauthorized)));
    // A callback for another request is refused.
    let other = kernoid_client::oidc::begin(&server, "http://127.0.0.1:47613/oauth", None, &options).await.unwrap();
    assert!(kernoid_client::oidc::finish(&other, &callback, &options).await.is_err());
}

#[tokio::test]
async fn folders_made_renamed_moved_emptied_and_removed() {
    let Some(client) = client().await else { return };
    let account = client.primary(MAIL).unwrap();
    let stamp = std::process::id();
    let parent = mail::create_mailbox(&client, &account, &format!("SDK {stamp}"), None).await.unwrap();
    let child = mail::create_mailbox(&client, &account, "Kind", Some(&parent)).await.unwrap();
    let find = async |id: &str| mail::mailboxes(&client, &account).await.unwrap().into_iter().find(|b| b.id == id);
    assert_eq!(find(&child).await.unwrap().parent_id.as_deref(), Some(parent.as_str()));

    mail::rename_mailbox(&client, &account, &child, "Umbenannt").await.unwrap();
    mail::move_mailbox(&client, &account, &child, None).await.unwrap();
    let moved = find(&child).await.unwrap();
    assert_eq!((moved.name.as_str(), moved.parent_id), ("Umbenannt", None));

    // A message in it: emptied, then the folder goes; one with a message is refused unless its emails go too.
    let message =
        format!("From: a@x.example\r\nSubject: Ordner {stamp}\r\nMessage-ID: <o{stamp}@x.example>\r\n\r\nHallo\r\n");
    let upload = client
        .upload(
            &account,
            "message/rfc822",
            std::io::Cursor::new(message.clone().into_bytes()),
            message.len() as u64,
            |_, _| {},
        )
        .await
        .unwrap();
    client
        .call(
            &[MAIL],
            "Email/import",
            serde_json::json!({ "accountId": account, "emails": { "e": {
            "blobId": upload.blob_id, "mailboxIds": { child.as_str(): true } } } }),
        )
        .await
        .unwrap();
    assert!(mail::destroy_mailbox(&client, &account, &child, false).await.is_err(), "it holds an email");
    // Put into another mailbox too, it stays there when the folder is emptied, and moves on from there alone.
    let (found, _) = mail::emails(&client, &account, Some(&child), "", 0, 1).await.unwrap();
    let email = vec![found[0].id.clone()];
    let patch = serde_json::json!({ "update": { email[0].as_str(): { format!("mailboxIds/{parent}"): true } } });
    client.set(&[MAIL], "Email", &account, patch, serde_json::json!({})).await.unwrap();
    assert_eq!(mail::empty_mailbox(&client, &account, &child).await.unwrap(), 1);
    let count = async |mailbox: &str| mail::emails(&client, &account, Some(mailbox), "", 0, 1).await.unwrap().1;
    assert_eq!((count(&child).await, count(&parent).await), (0, 1));
    mail::move_from(&client, &account, &email, Some(&parent), &child).await.unwrap();
    assert_eq!((count(&child).await, count(&parent).await), (1, 0));
    assert_eq!(mail::empty_mailbox(&client, &account, &child).await.unwrap(), 1);
    assert!(mail::full(&client, &account, &[email[0].as_str()]).await.unwrap().is_empty(), "in no other: gone");
    mail::destroy_mailbox(&client, &account, &child, false).await.unwrap();
    mail::destroy_mailbox(&client, &account, &parent, true).await.unwrap();
    assert!(find(&child).await.is_none() && find(&parent).await.is_none());
}

#[tokio::test]
async fn a_vault_keeps_names_and_contents_from_the_server() {
    use kernoid_client::e2e::E2e;
    let Some(client) = client().await else { return };
    let mut e2e = E2e::load(&client).await.unwrap();
    // The account's own key is made here once; with one from before, its recovery code is not known.
    if !e2e.vaults_allowed() || e2e.has_key() {
        return;
    }
    let code = e2e.setup(&client, kernoid_crypt::openpgp::Kind::Pqc).await.unwrap();
    let account = client.primary(FILENODE).unwrap();

    let address = std::env::var("KERNOID_TEST_ADDRESS").unwrap();
    let Some(vault) = old_vault::openpgp_vault(&client, &mut e2e, &address, "Geheim").await else { return };
    e2e.create_directory_in(&client, &account, &vault, &vault, "Verträge").await.unwrap();
    let dir = std::env::temp_dir().join(format!("kernoid-client-vault-{}", std::process::id()));
    tokio::fs::create_dir_all(&dir).await.unwrap();
    let path = dir.join("Brief.txt");
    tokio::fs::write(&path, "nur für Mitglieder").await.unwrap();
    e2e.upload_into(&client, &account, &vault, &vault, &path, None, |_, _| {}).await.unwrap();

    // The server sees ids and ciphertext only.
    let mut top = files::children(&client, &account, None).await.unwrap();
    let mut inside = files::children(&client, &account, Some(&vault)).await.unwrap();
    assert!(top.iter().chain(&inside).all(|n| n.name != "Geheim" && n.name != "Verträge" && n.name != "Brief.txt"));
    let file = inside.iter().find(|n| !n.is_directory()).unwrap().clone();
    let mut raw = Vec::new();
    let blob = file.blob_id.as_deref().unwrap();
    client.download(&account, blob, "x", "application/octet-stream", &mut raw, &mut |_, _| {}).await.unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains("Mitglieder"));

    // With the key: the real names and the content.
    e2e.open_names(&client, &account, &mut top).await;
    e2e.open_names(&client, &account, &mut inside).await;
    assert!(top.iter().any(|n| n.name == "Geheim" && n.vault.as_deref() == Some(vault.as_str()) && !n.locked));
    let mut names: Vec<_> = inside.iter().map(|n| n.name.as_str()).collect();
    names.sort();
    assert_eq!(names, ["Brief.txt", "Verträge"]);
    let file = inside.iter().find(|n| n.name == "Brief.txt").unwrap();
    assert_eq!(e2e.download_from(&client, &account, file).await.unwrap(), "nur für Mitglieder".as_bytes());

    // Renamed; locked, the names are ids again – and come back with the recovery code.
    e2e.rename_in(&client, &account, file, "Antwort.txt").await.unwrap();
    e2e.lock();
    let mut again = files::children(&client, &account, Some(&vault)).await.unwrap();
    e2e.open_names(&client, &account, &mut again).await;
    assert!(again.iter().all(|n| n.locked));
    e2e.unlock(&code).unwrap();
    e2e.open_names(&client, &account, &mut again).await;
    assert!(again.iter().any(|n| n.name == "Antwort.txt" && !n.locked));

    // No new one is made: the server takes a vault on a space alone (KPR 0006, 10).
    let create = serde_json::json!({ "create": { "v": { "@type": "Directory", "parentId": null, "name": "k-new",
        "kernoid:encryptedName": "YQ==", "kernoid:newVault": { "publicKey": "YQ==", "sealed": "YQ==" } } } });
    let made =
        client.set(&[FILENODE, kernoid_client::e2e::OPENPGP], "FileNode", &account, create, serde_json::json!({}));
    assert!(made.await.is_err());

    encrypted_tasks(&client, &mut e2e, &code).await;
    encrypted_events_and_contacts(&client, &mut e2e, &code).await;

    // Nothing moves out of a vault.
    let moved = files::move_to(&client, &account, &file.id, None).await;
    assert!(moved.is_err(), "{moved:?}");
    tokio::fs::remove_dir_all(&dir).await.unwrap();

    let old = top.into_iter().find(|n| n.id == vault).unwrap();
    vaults_on_spaces(&mut e2e, &account, &old).await;
}

/// A client logged in by a session token – what the relay takes to found a space.
async fn by_token(address: &str) -> Client {
    session(address).await.0
}

/// The same, with the token – for kernoid's own REST API.
async fn session(address: &str) -> (Client, String) {
    let server = std::env::var("KERNOID_TEST_SERVER").unwrap();
    let password = std::env::var("KERNOID_TEST_PASSWORD").unwrap();
    let http = kernoid_http::Client::builder()
        .resolve(url::Url::parse(&server).unwrap().host_str().unwrap(), std::net::Ipv4Addr::LOCALHOST.into())
        .build()
        .unwrap();
    let session: serde_json::Value = http
        .post(format!("{server}/v1/sessions"))
        .json(&serde_json::json!({ "address": address, "password": password }))
        .send()
        .await
        .unwrap()
        .json(1 << 20)
        .await
        .unwrap();
    let token = session["token"].as_str().unwrap_or_else(|| panic!("no session: {session}")).to_owned();
    let url = kernoid_client::session_url(Some(&server), address).unwrap();
    (Client::connect_with_token(&url, &token, &Options::default()).await.unwrap(), token)
}

/// A request to kernoid's REST API with a session token.
async fn rest(
    token: &str,
    method: kernoid_http::Method,
    path: &str,
    body: Option<serde_json::Value>,
) -> serde_json::Value {
    let server = std::env::var("KERNOID_TEST_SERVER").unwrap();
    let host = url::Url::parse(&server).unwrap();
    let http = kernoid_http::Client::builder()
        .resolve(host.host_str().unwrap(), std::net::Ipv4Addr::LOCALHOST.into())
        .build()
        .unwrap();
    let mut request = http.request(method, format!("{server}{path}")).bearer_auth(token);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.unwrap();
    assert!(response.status().is_success(), "{path}: {}", response.status());
    response.json(1 << 20).await.unwrap_or(serde_json::Value::Null)
}

/// Vaults on spaces (KPR 0006, 10): the OpenPGP vault moves onto a space, Alice's second device comes in with her
/// code, Carol is made a member and removed again.
async fn vaults_on_spaces(e2e: &mut kernoid_client::e2e::E2e, account: &str, old: &files::FileNode) {
    use kernoid_client::e2e::{E2e, Vaults, relay_url};
    let address = std::env::var("KERNOID_TEST_ADDRESS").unwrap();
    let Ok(carol_address) = std::env::var("KERNOID_TEST_SPACE_ADDRESS") else { return };
    let alice = by_token(&address).await;
    assert!(relay_url(&alice).is_some(), "the server names the relay of vaults");
    let laptop = Vaults::in_memory("Alice's laptop").unwrap();

    // The OpenPGP vault, copied onto a space beside it: names, directories, contents.
    let moved = laptop.move_vault(&alice, e2e, account, old).await.unwrap();
    let node = files::children(&alice, account, None).await.unwrap().into_iter().find(|n| n.id == moved).unwrap();
    assert!(node.space.is_some() && node.name.starts_with("k-") && node.encrypted_name.is_none(), "{node:?}");
    assert_eq!(laptop.name(&node).await.unwrap().as_deref(), Some("Geheim"));
    let top = laptop.list(&node, None).await.unwrap();
    let names: Vec<(&str, bool)> = top.iter().map(|e| (e.name.as_str(), e.directory)).collect();
    assert_eq!(names, [("Verträge", true), ("Antwort.txt", false)]);
    let letter = top.iter().find(|e| !e.directory).unwrap().clone();
    assert_eq!(laptop.read_file(&node, &letter.id).await.unwrap(), "nur für Mitglieder".as_bytes());
    assert!(files::children(&alice, account, Some(&node.id)).await.unwrap().is_empty(), "the store sees nothing in it");

    // Directories, a move, a rename, a new version, the trash.
    let archive = laptop.make_directory(&node, None, "Archiv").await.unwrap();
    laptop.move_to(&node, None, &letter.id, Some(&archive)).await.unwrap();
    laptop.rename(&node, Some(&archive), &letter.id, "Brief 2026.txt").await.unwrap();
    laptop
        .put_file(&node, Some(&archive), "", b"neu".to_vec(), Some("text/plain"), None, Some(&letter.id))
        .await
        .unwrap();
    let note = laptop.put_file(&node, None, "Notiz.md", b"# Notiz".to_vec(), None, None, None).await.unwrap();
    laptop.set_trashed(&node, None, &note, true).await.unwrap();

    // Alice's phone: in with her code, sealed to her key; its vaults kept sealed in a file.
    let sealed = std::env::temp_dir().join(format!("kernoid-vaults-{}.sealed", std::process::id()));
    let phone = Vaults::open_sealed(&sealed, [9u8; 32], "Alice's phone").unwrap();
    assert!(phone.enter(&alice, e2e, account, &node).await.unwrap());
    let in_archive = phone.list(&node, Some(&archive)).await.unwrap();
    assert_eq!((in_archive[0].name.as_str(), in_archive[0].size), ("Brief 2026.txt", 3));
    assert_eq!(phone.read_file(&node, &letter.id).await.unwrap(), b"neu");
    assert!(phone.list(&node, None).await.unwrap().iter().any(|e| e.name == "Notiz.md" && e.trashed));
    // Opened again from its file – with the key only.
    assert!(Vaults::open_sealed(&sealed, [8u8; 32], "x").is_err());
    let again = Vaults::open_sealed(&sealed, [9u8; 32], "x").unwrap();
    assert_eq!(again.name(&node).await.unwrap().as_deref(), Some("Geheim"));
    drop(again);

    // Carol: shared with in the store, then made a member with a code sealed to her new key.
    let carol = by_token(&carol_address).await;
    let mut carol_e2e = E2e::load(&carol).await.unwrap();
    if !carol_e2e.has_key() {
        carol_e2e.setup(&carol, kernoid_crypt::openpgp::Kind::Pqc).await.unwrap();
    }
    let principal =
        files::find_principals(&alice, "carol").await.unwrap().into_iter().find(|p| p.kind == "individual").unwrap();
    files::share(&alice, account, &node.id, &[(principal.id.clone(), files::Level::Edit)]).await.unwrap();
    let people = [(principal.clone(), kernoid_client::e2e::Level::Edit)];
    let waiting = laptop.share(&alice, e2e, account, &node, &people).await.unwrap();
    assert!(waiting.is_empty());
    assert!(laptop.members(&node).await.unwrap().contains(&principal.id));
    let carols = Vaults::in_memory("Carol's laptop").unwrap();
    let seen = files::children(&carol, account, None).await.unwrap();
    let shared = seen.into_iter().find(|n| n.id == node.id).expect("the vault, shared");
    assert!(carols.enter(&carol, &mut carol_e2e, account, &shared).await.unwrap());
    assert_eq!(carols.read_file(&shared, &letter.id).await.unwrap(), b"neu");
    carols.make_directory(&shared, None, "Von Carol").await.unwrap();
    laptop.sync(&node).await.unwrap();
    assert!(laptop.list(&node, None).await.unwrap().iter().any(|e| e.name == "Von Carol"));

    // Carol's level goes down to reading: she comes in again with a new code, and may no longer write.
    let read = [(principal.clone(), kernoid_client::e2e::Level::Read)];
    assert!(laptop.share(&alice, e2e, account, &node, &read).await.unwrap().is_empty());
    assert!(carols.enter(&carol, &mut carol_e2e, account, &shared).await.unwrap());
    assert_eq!(carols.read_file(&shared, &letter.id).await.unwrap(), b"neu");
    assert!(carols.make_directory(&shared, None, "Nicht mehr").await.is_err(), "reading only");

    // The vault renamed: the phone reads the new name.
    laptop.rename_vault(&node, "Geheim 2").await.unwrap();
    phone.sync(&node).await.unwrap();
    assert_eq!(phone.name(&node).await.unwrap().as_deref(), Some("Geheim 2"));

    // A grant changed elsewhere – in the store, the vault untouched –: reconciling brings Carol back to editing.
    files::share(&alice, account, &node.id, &[(principal.id.clone(), files::Level::Edit)]).await.unwrap();
    laptop.reconcile(&alice, e2e, account, &node).await.unwrap();
    assert!(carols.enter(&carol, &mut carol_e2e, account, &shared).await.unwrap());
    carols.make_directory(&shared, None, "Wieder da").await.unwrap();

    // A group: Dave, in the group "Team", becomes a member through it at its level.
    if let Ok(dave_address) = std::env::var("KERNOID_TEST_GROUP_ADDRESS") {
        let (_, token) = session(&address).await;
        let dave = by_token(&dave_address).await;
        let mut dave_e2e = E2e::load(&dave).await.unwrap();
        if !dave_e2e.has_key() {
            dave_e2e.setup(&dave, kernoid_crypt::openpgp::Kind::Pqc).await.unwrap();
        }
        let dave_id = dave.primary(FILENODE).unwrap();
        let group =
            rest(&token, kernoid_http::Method::POST, "/v1/groups", Some(serde_json::json!({ "name": "Team" }))).await;
        let group = group["id"].as_str().unwrap().to_owned();
        rest(&token, kernoid_http::Method::PUT, &format!("/v1/groups/{group}/members/{dave_id}"), None).await;
        // The OpenPGP vault: Dave gets its key through the group.
        files::share(&alice, account, &old.id, &[(group.clone(), files::Level::Read)]).await.unwrap();
        let team = files::principals(&alice, &[group.as_str()]).await.unwrap();
        assert!(e2e.give_vault_keys(&alice, account, &old.id, &team).await.unwrap().is_empty(), "nobody waits");
        let mut seen = files::children(&dave, account, Some(&old.id)).await.unwrap();
        dave_e2e.open_names(&dave, account, &mut seen).await;
        assert!(seen.iter().any(|n| n.name == "Antwort.txt" && !n.locked), "{seen:?}");
        let shares = [(principal.id.clone(), files::Level::Edit), (group.clone(), files::Level::Read)];
        files::share(&alice, account, &node.id, &shares).await.unwrap();
        assert!(laptop.reconcile(&alice, e2e, account, &node).await.unwrap().is_empty(), "nobody waits");
        assert!(laptop.members(&node).await.unwrap().contains(&dave_id));
        let daves = Vaults::in_memory("Dave's laptop").unwrap();
        let seen = files::children(&dave, account, None).await.unwrap().into_iter().find(|n| n.id == node.id);
        let seen = seen.expect("the vault, shared with the group");
        assert!(daves.enter(&dave, &mut dave_e2e, account, &seen).await.unwrap());
        assert_eq!(daves.level(&seen).await.unwrap(), kernoid_client::e2e::Level::Read);
        assert_eq!(daves.read_file(&seen, &letter.id).await.unwrap(), b"neu");
    }

    // Carol leaves: the relay serves her nothing more.
    laptop.remove_member(&alice, account, &node, &principal.id).await.unwrap();
    assert!(carols.sync(&shared).await.is_err());
    laptop.put_file(&node, None, "Danach.txt", b"ohne Carol".to_vec(), None, None, None).await.unwrap();
    phone.sync(&node).await.unwrap();
    assert!(phone.list(&node, None).await.unwrap().iter().any(|e| e.name == "Danach.txt"));

    // Removed for good: the store's directory goes, its space with it (by the worker).
    files::destroy(&alice, account, &node.id).await.unwrap();
}

/// What a client falls back to when the changes since its state cannot be calculated: a store of more nodes than one
/// `FileNode/get` by ids takes, whole.
#[tokio::test]
async fn a_large_store_read_whole() {
    let Some(client) = client().await else { return };
    let account = client.primary(FILENODE).unwrap();
    let start = files::snapshot(&client, &account).await.unwrap();
    let set = |change| client.set(&[FILENODE], "FileNode", &account, change, serde_json::json!({}));
    let made =
        set(serde_json::json!({ "create": { "top": { "@type": "Directory", "parentId": null, "name": "many" } } }));
    let top = made.await.unwrap()["created"]["top"]["id"].as_str().unwrap().to_owned();
    for part in 0..2 {
        let create: serde_json::Map<String, serde_json::Value> = (0..300)
            .map(|n| {
                let name = format!("{part}-{n}");
                (name.clone(), serde_json::json!({ "@type": "Directory", "parentId": top, "name": name }))
            })
            .collect();
        set(serde_json::json!({ "create": create })).await.unwrap();
    }
    let whole = files::snapshot(&client, &account).await.unwrap();
    assert_eq!(whole.nodes.len(), start.nodes.len() + 601);
    // Destroyed at once: more than one answer takes, so the client is told to read the store again – and can.
    set(serde_json::json!({ "destroy": [top], "onDestroyRemoveChildren": true })).await.unwrap();
    let error = files::changes(&client, &account, &whole.state, 500).await.unwrap_err();
    assert!(
        matches!(error, kernoid_client::Error::Method { ref kind, .. } if kind == "cannotCalculateChanges"),
        "{error}"
    );
    assert_eq!(files::snapshot(&client, &account).await.unwrap().nodes.len(), start.nodes.len());
}

/// An address book with more cards than one `ContactCard/set` takes.
#[tokio::test]
async fn many_contacts_imported() {
    let Some(client) = client().await else { return };
    let books = contacts::address_books(&client).await.unwrap();
    let cards = |count: usize| {
        (0..count)
            .map(|n| {
                let card =
                    serde_json::json!({ "@type": "Card", "version": "1.0", "name": { "full": format!("N {n}") } });
                card.as_object().unwrap().clone()
            })
            .collect::<Vec<_>>()
    };
    let (made, refused) = contacts::import(&client, &books[0], cards(501)).await.unwrap();
    assert_eq!((made, refused), (501, Vec::new()));
    // Read in pages, as one answer holds no more than 500.
    let read = contacts::cards(&client, "").await.unwrap();
    let named = |n: usize| read.iter().filter(|card| card.full_name() == format!("N {n}")).count();
    assert!(read.len() >= 501);
    assert!((0..501).all(|n| named(n) > 0));
}

/// The photo of a contact, set, exported with the card, brought back in – sent ahead, as it is large – and removed.
#[tokio::test]
async fn photos_of_contacts() {
    let Some(client) = client().await else { return };
    let book = contacts::address_books(&client).await.unwrap().into_iter().find(|book| book.shared.is_none()).unwrap();
    let card = serde_json::json!({ "@type": "Card", "version": "1.0", "name": { "full": "Pia Portrait" } });
    contacts::import(&client, &book, vec![card.as_object().unwrap().clone()]).await.unwrap();
    let find = async || {
        let found = contacts::cards(&client, "Portrait").await.unwrap();
        found.into_iter().filter(|card| card.account == book.account).collect::<Vec<_>>()
    };
    let id = find().await[0].id.clone();
    let mut picture = b"\x89PNG\r\n\x1a\n".to_vec();
    picture.resize(200_000, 7);
    let size = picture.len() as u64;
    let uploaded = client
        .upload(&book.account, "image/png", std::io::Cursor::new(picture.clone()), size, |_, _| {})
        .await
        .unwrap();
    for _ in 0..2 {
        attachments::set_photo(&client, &book.account, &id, Some(&uploaded)).await.unwrap();
        assert_eq!(find().await[0].media.as_ref().unwrap().len(), 1);
    }
    let raw = contacts::raw_cards(&client, &book.account, std::slice::from_ref(&id)).await.unwrap();
    let file = kernoid_client::transfer::vcf_from_cards(&raw).unwrap();
    assert!(file.len() > picture.len(), "{}", file.len());
    attachments::set_photo(&client, &book.account, &id, None).await.unwrap();
    assert!(find().await[0].photo().is_none());
    contacts::destroy(&client, &book.account, &id).await.unwrap();

    let cards = kernoid_client::transfer::cards_from_vcf(&file).unwrap();
    assert_eq!(contacts::import(&client, &book, cards).await.unwrap(), (1, Vec::new()));
    let found = find().await;
    let blob = found[0].photo().unwrap().blob_id.clone().unwrap();
    let mut content = Vec::new();
    client.download(&book.account, &blob, "p", "image/png", &mut content, &mut |_, _| {}).await.unwrap();
    assert_eq!(content, picture);
    contacts::destroy(&client, &book.account, &found[0].id).await.unwrap();
}

/// Tasks made below one another, found by day, ticked off – one of a series alone – and removed.
#[tokio::test]
async fn tasks_of_the_account() {
    let Some(client) = client().await else { return };
    let lists = tasks::lists(&client).await.unwrap();
    let list = lists.iter().find(|list| list.is_default && list.shared.is_none()).expect("a default list");
    assert!(list.my_rights.may_write && list.my_rights.may_delete);
    let make = |task: serde_json::Value| tasks::create(&client, list, task.as_object().unwrap().clone());
    let move_house = make(serde_json::json!({ "title": "Move house" })).await.unwrap();
    let find = |all: Vec<tasks::Task>, id: &str| all.into_iter().find(|task| task.id == id).unwrap();
    let uid = find(tasks::tasks(&client, list).await.unwrap(), &move_house).uid;
    let pack = make(serde_json::json!({
        "title": "Pack", "due": "2027-01-08T18:00:00", "timeZone": "Europe/Berlin",
        "relatedTo": { uid.as_str(): { "relation": { "parent": true } } },
    }));
    let pack = pack.await.unwrap();
    let water = make(serde_json::json!({
        "title": "Water the plants", "start": "2027-01-04T09:00:00", "due": "2027-01-04T18:00:00",
        "timeZone": "Europe/Berlin", "recurrenceRule": { "frequency": "daily" },
    }));
    let water = water.await.unwrap();

    let days = || {
        let (after, before) = ("2027-01-07T00:00".parse().unwrap(), "2027-01-09T00:00".parse().unwrap());
        tasks::between(&client, list, after, before, "Europe/Berlin")
    };
    let found = days().await.unwrap();
    assert_eq!(found.len(), 3, "{found:?}");
    assert_eq!(find(found.clone(), &pack).parent(), Some(uid.as_str()));
    let first = found.iter().find(|task| task.base_task_id.as_deref() == Some(water.as_str())).unwrap();
    assert_eq!(first.due.as_deref(), Some("2027-01-07T18:00:00"));
    tasks::complete(&client, &list.account, &first.id, true).await.unwrap();
    let closed: Vec<_> = days().await.unwrap().into_iter().filter(tasks::Task::is_closed).map(|t| t.id).collect();
    assert_eq!(closed, [first.id.as_str()]);
    assert!(!find(tasks::tasks(&client, list).await.unwrap(), &water).is_closed());

    // What is attached goes where the task goes: into a file, and from there into another list.
    let minutes = b"What we agreed on".as_slice();
    let size = minutes.len() as u64;
    let uploaded = client.upload(&list.account, "text/plain", minutes, size, |_, _| {}).await.unwrap();
    let mut links = Vec::new();
    for title in ["Minutes.txt", "Again.txt"] {
        links.push(attachments::attach(&client, &list.account, Of::Task, &pack, &uploaded, title).await.unwrap());
    }
    let attached = find(tasks::tasks(&client, list).await.unwrap(), &pack).links.unwrap();
    assert_eq!(attached.len(), 2);
    let link = &attached[&links[0]];
    assert_eq!((link.title.as_deref(), link.size), (Some("Minutes.txt"), Some(size)));
    let mut content = Vec::new();
    let blob = link.blob_id.as_deref().unwrap();
    client.download(&list.account, blob, "m", "text/plain", &mut content, &mut |_, _| {}).await.unwrap();
    assert_eq!(content, minutes);
    let copied = client.copy_blobs(&list.account, &list.account, &[blob.to_owned()]).await.unwrap();
    assert!(copied[blob] != blob && copied.len() == 1);
    let refused = client.copy_blobs(&list.account, &list.account, &["a-nothing".to_owned()]).await;
    assert!(matches!(refused, Err(kernoid_client::Error::Set { ref kind, .. }) if kind == "notFound"));
    let raw = tasks::raw_tasks(&client, &list.account, std::slice::from_ref(&pack)).await.unwrap();
    let href = raw[0]["links"][&links[0]]["href"].as_str().unwrap();
    assert!(href.starts_with("data:text/plain;base64,"), "{href}");
    for id in &links {
        attachments::detach(&client, &list.account, Of::Task, &pack, id).await.unwrap();
    }
    assert!(find(tasks::tasks(&client, list).await.unwrap(), &pack).links.unwrap_or_default().is_empty());

    let wrong = tasks::update(&client, &list.account, &pack, serde_json::json!({ "percentComplete": 101 })).await;
    assert!(matches!(wrong, Err(kernoid_client::Error::Set { ref kind, .. }) if kind == "invalidProperties"));
    for id in [&move_house, &pack, &water] {
        tasks::destroy(&client, &list.account, id).await.unwrap();
    }
    let left = tasks::tasks(&client, list).await.unwrap();
    assert!(!left.iter().any(|task| [&move_house, &pack, &water].contains(&&task.id)));
}

/// A server's calendar and address book into a space and back (KPR 0004, 23.5).
#[cfg(feature = "collections")]
#[tokio::test]
async fn collections_go_into_a_space_and_back() {
    use kernoid_client::{calendars, collections, e2e::Vaults};
    use serde_json::{Map, Value, json};
    let Some(client) = client().await else { return };
    let object = |value: Value| -> Map<String, Value> { value.as_object().unwrap().clone() };
    let spaces = Vaults::in_memory("laptop").unwrap().collections();
    let space = spaces.with(|streams| Ok(streams.found_local(None, Some("Alice"))?.0.to_string())).await.unwrap();
    for (name, kind) in [("Work", collections::Kind::Event), ("People", collections::Kind::Card)] {
        let takes = [kind].into();
        let properties = collections::Properties { name: name.into(), takes, ..Default::default() };
        spaces.make(&space, &properties, false).await.unwrap();
    }
    let there = calendars::calendars(&client).await.unwrap().into_iter().find(|c| c.shared.is_none()).unwrap();
    let here = collections::calendars::calendars(&spaces).await.unwrap().remove(0);

    let series = object(json!({
        "@type": "Event", "uid": "into-a-space@test", "title": "Stand-up", "start": "2026-11-02T09:00:00",
        "timeZone": "Europe/Berlin", "duration": "PT15M", "keywords": { "team": true },
        "locations": { "l": { "@type": "Location", "name": "Hall" } },
        "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "daily", "count": 5 },
        "recurrenceOverrides": { "2026-11-04T09:00:00": { "title": "Review" } },
    }));
    assert_eq!(calendars::import(&client, &there, vec![series]).await.unwrap(), (1, vec![]));
    let (after, before) = ("2026-11-01T00:00:00Z".parse().unwrap(), "2026-11-30T00:00:00Z".parse().unwrap());
    let titles = |events: Vec<calendars::Event>| -> Vec<(Option<String>, Option<String>)> {
        let ours = events.into_iter().filter(|event| ["Stand-up", "Review"].contains(&event.title.as_deref().unwrap()));
        ours.map(|event| (event.title, event.utc_start)).collect()
    };
    let list = std::slice::from_ref(&there);
    let found = calendars::instances(&client, list, after, before).await.unwrap();
    let id = found.iter().find(|event| event.title.as_deref() == Some("Review")).unwrap().event_id().to_owned();
    let on_server = titles(found);
    assert_eq!(on_server.len(), 5);

    // Into the space: the same instances.
    let raw = calendars::raw_event(&client, &there.account, &id).await.unwrap();
    assert_eq!(collections::calendars::import(&spaces, &here, vec![raw]).await.unwrap(), (1, vec![]));
    calendars::destroy(&client, &there.account, &id).await.unwrap();
    let list = std::slice::from_ref(&here);
    let found = collections::calendars::instances(&spaces, list, after, before).await.unwrap();
    let id = found[0].event_id().to_owned();
    assert_eq!(titles(found), on_server);

    // And back.
    let raw = collections::calendars::raw_event(&spaces, &space, &id).await.unwrap();
    assert_eq!(calendars::import(&client, &there, vec![raw]).await.unwrap(), (1, vec![]));
    let found = calendars::instances(&client, std::slice::from_ref(&there), after, before).await.unwrap();
    let id = found.iter().find(|event| event.title.as_deref() == Some("Review")).unwrap().event_id().to_owned();
    assert_eq!(titles(found), on_server);
    calendars::destroy(&client, &there.account, &id).await.unwrap();

    let book = collections::contacts::address_books(&spaces).await.unwrap().remove(0);
    let form = contacts::CardForm { name: "Nora Space".into(), note: "x".into(), ..Default::default() };
    collections::contacts::create(&spaces, &book, &form).await.unwrap();
    let ids: Vec<String> =
        collections::contacts::cards(&spaces, "").await.unwrap().into_iter().map(|card| card.id).collect();
    let raw = collections::contacts::raw_cards(&spaces, &space, &ids).await.unwrap();
    let there = contacts::address_books(&client).await.unwrap().remove(0);
    assert_eq!(contacts::import(&client, &there, raw).await.unwrap(), (1, vec![]));
    let made = contacts::cards(&client, "Nora Space").await.unwrap();
    assert_eq!(made[0].notes(), ["x"]);
    contacts::destroy(&client, &there.account, &made[0].id).await.unwrap();
}

/// A server's tasks into a space and back (KPR 0004, 23.5): a series with an instance ticked off, a task with parts, and
/// reminders, which nobody sets off in a space.
#[cfg(feature = "collections")]
#[tokio::test]
async fn tasks_go_into_a_space_and_back() {
    use kernoid_client::{collections, e2e::Vaults};
    use serde_json::{Map, Value, json};
    let Some(client) = client().await else { return };
    let spaces = Vaults::in_memory("laptop").unwrap().collections();
    let space = spaces.with(|streams| Ok(streams.found_local(None, Some("Alice"))?.0.to_string())).await.unwrap();
    let here = collections::tasks::create_list(&spaces, &space, "Trip", None).await.unwrap();
    let here = collections::tasks::lists(&spaces).await.unwrap().into_iter().find(|list| list.id == here).unwrap();
    let there = tasks::create_list(&client, "Trip", None).await.unwrap();
    let there = tasks::lists(&client).await.unwrap().into_iter().find(|list| list.id == there).unwrap();

    let zone = jiff::tz::TimeZone::get("Europe/Berlin").unwrap();
    let mut water = tasks::TaskForm::new("Water", zone.clone());
    water.due = Some("2027-01-04T18:00".parse().unwrap());
    water.repeat = Some("daily".into());
    water.reminder = tasks::Reminder::Before(jiff::SignedDuration::from_mins(15));
    let id = tasks::create(&client, &there, water.properties()).await.unwrap();
    let ticked = format!("{id}_20270105T180000");
    tasks::complete(&client, &there.account, &ticked, true).await.unwrap();
    let pack = tasks::TaskForm::new("Pack", zone.clone());
    let pack = tasks::create(&client, &there, pack.properties()).await.unwrap();
    let pack = tasks::task(&client, &there.account, &pack).await.unwrap().unwrap().uid;
    let mut socks = tasks::TaskForm::new("Socks", zone.clone()).properties();
    socks.insert("relatedTo".into(), json!({ pack.as_str(): { "relation": { "parent": true } } }));
    let socks = tasks::create(&client, &there, socks).await.unwrap();
    tasks::complete(&client, &there.account, &socks, true).await.unwrap();

    // What a person sees of each: title, uid, parent, progress, and when it was so.
    let now: jiff::ZonedDateTime = "2027-01-06T12:00[Europe/Berlin]".parse().unwrap();
    let seen = |tasks: Vec<tasks::Task>| {
        let mut seen: Vec<_> = tasks
            .into_iter()
            .map(|task| {
                let alerts = task.alerts.clone().map(Value::Object).unwrap_or_default();
                let offset = alerts.pointer("/1/trigger/offset").cloned();
                let parent = task.parent().map(str::to_owned);
                (task.title.clone(), task.uid.clone(), parent, task.due.clone(), task.is_closed(), offset)
            })
            .collect();
        seen.sort_by_key(|(title, _, _, due, ..)| (title.clone(), due.clone()));
        seen
    };
    let on_server = seen(tasks::current(&client, &there, &now).await.unwrap());
    assert_eq!(on_server.len(), 4);
    assert_eq!(on_server[1].2.as_deref(), Some(pack.as_str()));
    assert_eq!((on_server[2].3.as_deref(), on_server[2].4), (Some("2027-01-05T18:00:00"), true));
    assert_eq!((on_server[3].3.as_deref(), on_server[3].4), (Some("2027-01-06T18:00:00"), false));
    assert_eq!(on_server[3].5, Some(json!("-PT15M")));
    // Nothing a task has is lost: all but what a server or a list gives it.
    let bare = |tasks: Vec<Map<String, Value>>| {
        let mut tasks: Vec<_> = tasks
            .into_iter()
            .map(|mut task| {
                for own in ["id", "updated", "taskListIds", "sequence"] {
                    task.remove(own);
                }
                task.retain(|_, value| !value.is_null() && *value != json!(false));
                task
            })
            .collect();
        tasks.sort_by_key(|task| task["title"].to_string());
        tasks
    };
    let ids: Vec<String> = tasks::tasks(&client, &there).await.unwrap().into_iter().map(|task| task.id).collect();
    let raw = tasks::raw_tasks(&client, &there.account, &ids).await.unwrap();
    let before = bare(raw.clone());

    assert_eq!(collections::tasks::import(&spaces, &here, raw).await.unwrap(), (3, vec![]));
    tasks::destroy_all(&client, &there.account, &ids).await.unwrap();
    assert_eq!(seen(collections::tasks::current(&spaces, &here, &now).await.unwrap()), on_server);
    let ids: Vec<String> =
        collections::tasks::tasks(&spaces, &here).await.unwrap().into_iter().map(|task| task.id).collect();
    let raw = collections::tasks::raw_tasks(&spaces, &space, &ids).await.unwrap();
    assert_eq!(bare(raw.clone()), before);

    assert_eq!(tasks::import(&client, &there, raw).await.unwrap(), (3, vec![]));
    assert_eq!(seen(tasks::current(&client, &there, &now).await.unwrap()), on_server);
    let ids: Vec<String> = tasks::tasks(&client, &there).await.unwrap().into_iter().map(|task| task.id).collect();
    assert_eq!(bare(tasks::raw_tasks(&client, &there.account, &ids).await.unwrap()), before);
    tasks::destroy_list(&client, &there, true).await.unwrap();
}

#[tokio::test]
async fn a_task_list_with_what_a_person_writes() {
    let Some(client) = client().await else { return };
    let zone = || jiff::tz::TimeZone::get("Europe/Berlin").unwrap();
    let id = tasks::create_list(&client, "Garden", Some("#3ddc97")).await.unwrap();
    let list = |id: &str| {
        let (client, id) = (client.clone(), id.to_owned());
        async move { tasks::lists(&client).await.unwrap().into_iter().find(|list| list.id == id) }
    };
    tasks::update_list(&client, &list(&id).await.unwrap(), serde_json::json!({ "name": "Home" })).await.unwrap();
    let home = list(&id).await.unwrap();
    assert_eq!((home.name.as_str(), home.is_encrypted()), ("Home", false));

    // Watered every day since the fourth; ticked off until the sixth.
    let mut form = tasks::TaskForm::new("Water the plants", zone());
    form.due = Some("2027-01-04T18:00".parse().unwrap());
    form.repeat = Some("daily".into());
    form.reminder = tasks::Reminder::Before(jiff::SignedDuration::from_mins(15));
    form.priority = 5;
    let water = tasks::create(&client, &home, form.properties()).await.unwrap();
    let get = |id: &str| {
        let (client, account, id) = (client.clone(), home.account.clone(), id.to_owned());
        async move { tasks::task(&client, &account, &id).await.unwrap() }
    };
    assert_eq!(tasks::TaskForm::of(&get(&water).await.unwrap(), zone()), form);
    let now: jiff::ZonedDateTime = "2027-01-07T12:00[Europe/Berlin]".parse().unwrap();
    let current = || async {
        let mut found = tasks::current(&client, &home, &now).await.unwrap();
        found.retain(|task| !task.is_closed());
        assert_eq!(found.len(), 1, "{found:?}");
        found.remove(0)
    };
    let today = current().await;
    assert_eq!((today.due.as_deref(), today.whole_id()), (Some("2027-01-07T18:00:00"), water.as_str()));
    tasks::complete(&client, &home.account, &today.id, true).await.unwrap();
    assert_eq!(current().await.due.as_deref(), Some("2027-01-08T18:00:00"));
    let done = tasks::current(&client, &home, &now).await.unwrap().into_iter().find(tasks::Task::is_closed);
    assert_eq!(done.unwrap().id, today.id);
    tasks::complete(&client, &home.account, &today.id, false).await.unwrap();
    assert_eq!(current().await.id, today.id);
    // A later one done ahead: today's was skipped – until that is taken back.
    let ahead = format!("{water}_20270109T180000");
    tasks::complete(&client, &home.account, &ahead, true).await.unwrap();
    assert_eq!(current().await.due.as_deref(), Some("2027-01-08T18:00:00"));
    tasks::complete(&client, &home.account, &ahead, false).await.unwrap();
    assert_eq!(current().await.id, today.id);

    // One instance alone is due later and says more; the others stay.
    let mut one = tasks::TaskForm::of(&today, zone());
    one.due = Some("2027-01-07T20:00".parse().unwrap());
    one.description = "Also the roses".into();
    tasks::update(&client, &home.account, &today.id, one.patch(&today)).await.unwrap();
    let today = current().await;
    assert_eq!(
        (today.due.as_deref(), today.description.as_deref()),
        (Some("2027-01-07T20:00:00"), Some("Also the roses"))
    );
    assert_eq!(get(&water).await.unwrap().description, None);

    // The series an hour later: that one goes along, and keeps the time of its own.
    let whole = get(&water).await.unwrap();
    let mut form = tasks::TaskForm::of(&whole, zone());
    form.due = Some("2027-01-04T19:00".parse().unwrap());
    assert_eq!(form.loses(&whole), 0);
    tasks::update(&client, &home.account, &water, form.patch(&whole)).await.unwrap();
    let today = current().await;
    assert_eq!(
        (today.recurrence_id.as_deref(), today.due.as_deref(), today.description.as_deref()),
        (Some("2027-01-07T19:00:00"), Some("2027-01-07T20:00:00"), Some("Also the roses"))
    );
    assert!(get(&format!("{water}_20270105T180000")).await.is_none(), "none is left at the old time");

    // As a whole: no longer repeated, on a day, without a reminder – and then without any date.
    let whole = get(&water).await.unwrap();
    let mut form = tasks::TaskForm::of(&whole, zone());
    (form.repeat, form.all_day, form.reminder, form.priority) = (None, true, tasks::Reminder::None, 0);
    tasks::update(&client, &home.account, &water, form.patch(&whole)).await.unwrap();
    let whole = get(&water).await.unwrap();
    assert!(whole.show_without_time && whole.time_zone.is_none() && !whole.is_recurring());
    assert!(whole.start.is_none() && whole.recurrence_overrides.is_none());
    let mut form = tasks::TaskForm::of(&whole, zone());
    form.due = None;
    tasks::update(&client, &home.account, &water, form.patch(&whole)).await.unwrap();
    assert_eq!(get(&water).await.unwrap().due, None);

    let main = tasks::lists(&client).await.unwrap().into_iter().find(|list| list.is_default).unwrap();
    tasks::move_to(&client, &home.account, std::slice::from_ref(&water), &main).await.unwrap();
    assert!(get(&water).await.unwrap().task_list_ids.contains_key(&main.id));
    tasks::move_to(&client, &home.account, std::slice::from_ref(&water), &home).await.unwrap();
    let refused = tasks::destroy_list(&client, &home, false).await;
    assert!(matches!(refused, Err(kernoid_client::Error::Set { ref kind, .. }) if kind == "taskListHasTask"));
    tasks::destroy_list(&client, &home, true).await.unwrap();
    assert!(list(&id).await.is_none() && get(&water).await.is_none());
}

/// The kinds of notices are told to a login of kernoid's apps, not to an app password's or a password's.
#[tokio::test]
async fn the_kinds_of_notices() {
    let Some(client) = client().await else { return };
    assert!(matches!(notifications::kinds(&client).await, Err(kernoid_client::Error::Unauthorized)));
    let client = by_token(&std::env::var("KERNOID_TEST_ADDRESS").unwrap()).await;
    let kinds = notifications::kinds(&client).await.unwrap();
    let alert = kinds.iter().find(|kind| kind.program == "kernoid" && kind.name == "task.alert").expect("task.alert");
    assert!(!alert.security && !alert.every.is_empty() && !alert.program_name.is_empty());
    assert!(kinds.iter().any(|kind| kind.security));

    let setting = serde_json::json!({ "channels": ["push"], "delivery": { "every": "daily", "at": "08:00:00" } });
    notifications::set_preference(&client, "kernoid", "task.alert", Some(setting)).await.unwrap();
    let own = |all: Vec<notifications::Preference>| all.into_iter().find(|p| p.kind == "task.alert");
    let set = own(notifications::preferences(&client).await.unwrap()).unwrap().setting;
    assert_eq!(
        (&set["channels"], &set["delivery"]["every"]),
        (&serde_json::json!(["push"]), &serde_json::json!("daily"))
    );
    notifications::set_preference(&client, "kernoid", "task.alert", None).await.unwrap();
    assert!(own(notifications::preferences(&client).await.unwrap()).is_none());
}
