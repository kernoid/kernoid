// SPDX-License-Identifier: AGPL-3.0-or-later
//! `ifInState` (RFC 8620, 5.3) when others change the same account at the same moment, for every store: whoever is second
//! changes nothing. Against PostgreSQL; set `DATABASE_URL` as for the other crates' tests.

use std::{collections::HashMap, sync::Arc, sync::Mutex, time::Duration};

use kernoid_accounts::{Address, CHALLENGE_LABEL, DomainName, Identity, TxtLookup, services::Service};
use kernoid_files::Files;
use kernoid_groupware::Groupware;
use kernoid_jmap::{Caller, FILENODE, Jmap, PRINCIPALS, TASKS, states::States};
use kernoid_mail::{Limits, Mail};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

const WHO: &str = "operator";

#[derive(Default)]
struct FakeDns(Mutex<HashMap<String, Vec<String>>>);

impl TxtLookup for FakeDns {
    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        self.0.lock().unwrap().get(name).cloned().ok_or_else(|| format!("{name}: no records"))
    }
}

/// Mail, calendars, tasks and contacts have one state, files another.
#[derive(Clone, Copy)]
enum Store {
    Mail,
    Files,
}

struct Setup {
    pool: PgPool,
    identity: Identity,
    jmap: Jmap,
    tenant: Uuid,
}

async fn setup(pool: PgPool) -> Setup {
    let identity = Identity::new(EventStore::new(pool.clone()));
    let instance =
        identity.add_instance("Instance", &DomainName::parse("login.firma.example").unwrap(), WHO).await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", WHO).await.unwrap();
    let domain = DomainName::parse("firma.example").unwrap();
    let token = identity.add_tenant_domain(instance, tenant, &domain, WHO).await.unwrap();
    let dns = FakeDns::default();
    let answer = vec![format!("kernoid-verification={token}")];
    dns.0.lock().unwrap().insert(format!("{CHALLENGE_LABEL}.firma.example"), answer);
    identity.verify_tenant_domain(instance, tenant, &domain, &dns, WHO).await.unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), MainKeys::new(Key::random().unwrap(), Vec::new())));
    let blobs = BlobStore::in_memory(keys.clone());
    let mail = Mail::new(pool.clone(), blobs.clone(), Limits::default());
    let jmap = Jmap::new(mail.clone(), 1_000_000, jiff::SignedDuration::from_hours(24 * 5))
        .with_groupware(Groupware::new(mail, keys))
        .with_files(Files::new(pool.clone(), blobs, kernoid_files::Limits::default()))
        .with_identity(Identity::new(EventStore::new(pool.clone())));
    Setup { pool, identity, jmap, tenant }
}

impl Setup {
    async fn caller(&self, local: &str) -> Caller {
        let address = format!("{local}@firma.example");
        let account =
            self.identity.add_account(self.tenant, &Address::parse(&address).unwrap(), local, WHO).await.unwrap();
        self.identity.grant_service(account, Service::Files, WHO).await.unwrap();
        Caller {
            account,
            tenant: self.tenant,
            username: address,
            mail: true,
            calendars: true,
            files: true,
            shared_files: true,
            relay: false,
            tasks_only: false,
            program: None,
            login: None,
        }
    }

    /// The answers of one call on the caller's account.
    async fn all(&self, caller: &Caller, name: &str, mut args: Value) -> Vec<(String, Value)> {
        if args.get("accountId").is_none() {
            args["accountId"] = json!(caller.account.to_string());
        }
        let using = [
            "urn:ietf:params:jmap:core",
            "urn:ietf:params:jmap:mail",
            "urn:ietf:params:jmap:calendars",
            "urn:ietf:params:jmap:contacts",
            TASKS,
            FILENODE,
            PRINCIPALS,
        ];
        let request = json!({ "using": using, "methodCalls": [[name, args, "c"]] });
        let response = self.jmap.api(caller, request.to_string().as_bytes()).await.unwrap();
        let answers = response["methodResponses"].as_array().unwrap();
        answers.iter().map(|answer| (answer[0].as_str().unwrap().to_owned(), answer[1].clone())).collect()
    }

    async fn one(&self, caller: &Caller, name: &str, args: Value) -> (String, Value) {
        self.all(caller, name, args).await.remove(0)
    }

    async fn get(&self, caller: &Caller, kind: &str) -> Value {
        let (name, answer) = self.one(caller, &format!("{kind}/get"), json!({ "ids": null })).await;
        assert_eq!(name, format!("{kind}/get"), "{answer}");
        answer
    }

    async fn id(&self, caller: &Caller, kind: &str, object: Value) -> String {
        let (_, set) = self.one(caller, &format!("{kind}/set"), json!({ "create": { "o": object } })).await;
        set["created"]["o"]["id"].as_str().unwrap_or_else(|| panic!("{set}")).to_owned()
    }

    /// Runs a call while another change of the same store is under way: the call has looked at the state and waits for
    /// the row when that change is committed.
    async fn overtaken(&self, caller: &Caller, store: Store, name: &str, args: Value) -> (String, Value) {
        let mut other = self.pool.begin().await.unwrap();
        match store {
            Store::Mail => {
                sqlx::query!("UPDATE mail_accounts SET modseq = modseq + 1 WHERE account_id = $1", caller.account)
            }
            Store::Files => {
                sqlx::query!("UPDATE file_accounts SET modseq = modseq + 1 WHERE account_id = $1", caller.account)
            }
        }
        .execute(&mut *other)
        .await
        .unwrap();
        let call = self.one(caller, name, args);
        let commit = async {
            let waits = async || {
                sqlx::query_scalar!(
                    r#"SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                                      WHERE datname = current_database() AND wait_event_type = 'Lock') AS "waits!""#
                )
                .fetch_one(&self.pool)
                .await
                .unwrap()
            };
            while !waits().await {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            other.commit().await.unwrap();
        };
        let both = async { tokio::join!(call, commit).0 };
        tokio::time::timeout(Duration::from_secs(30), both).await.expect("the call waits for the other change")
    }
}

fn mismatch(answer: &(String, Value)) -> bool {
    answer.0 == "error" && answer.1["type"] == "stateMismatch"
}

/// What of `kind` there is, to compare.
async fn there(setup: &Setup, caller: &Caller, kind: &str) -> Value {
    setup.get(caller, kind).await["list"].clone()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_change_between_the_look_and_the_first_change_stops_the_call(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let bob = setup.caller("bob").await;
    let share = |rights: Value| json!({ bob.account.to_string(): rights });
    let raw = "From: a@example.org\r\nSubject: One\r\n\r\nText\r\n";
    let account = alice.account.to_string();
    let upload = setup.jmap.upload_bytes(&alice, &account, "message/rfc822", raw.into()).await.unwrap();
    let blob = upload["blobId"].as_str().unwrap().to_owned();
    let inbox = setup.get(&alice, "Mailbox").await["list"][0]["id"].as_str().unwrap().to_owned();
    let email = json!({ "o": { "blobId": blob, "mailboxIds": { &inbox: true } } });
    let (_, imported) = setup.one(&alice, "Email/import", json!({ "emails": email })).await;
    let email_id = imported["created"]["o"]["id"].as_str().unwrap().to_owned();
    let mail = json!({ "mailboxIds": { &inbox: true }, "subject": "New" });
    let folder = json!({ "name": "Folder" });
    let named = json!({ "name": "Named" });
    let titled = json!({ "title": "Titled", "start": "2026-11-05T12:00:00", "duration": "PT1H" });
    let task = json!({ "title": "Task" });
    let card = json!({ "name": { "full": "Carol" } });
    let node = json!({ "@type": "Directory", "parentId": null, "name": "Folder" });

    let (mails, files) = (Store::Mail, Store::Files);
    let kinds = [
        ("Mailbox", mails, folder, json!({ "name": "Other" }), Some(json!({ "mayReadItems": true }))),
        ("Calendar", mails, named.clone(), json!({ "name": "Other" }), None),
        ("CalendarEvent", mails, titled, json!({ "title": "Other" }), None),
        ("TaskList", mails, named.clone(), json!({ "name": "Other" }), None),
        ("Task", mails, task, json!({ "title": "Other" }), None),
        ("AddressBook", mails, named, json!({ "name": "Other" }), Some(json!({ "mayRead": true }))),
        ("ContactCard", mails, card, json!({ "name/full": "Other" }), None),
        ("FileNode", files, node, json!({ "name": "Other" }), Some(json!({ "mayRead": true }))),
    ];
    for (kind, store, object, patch, rights) in kinds {
        let id = setup.id(&alice, kind, object.clone()).await;
        let mut another = object;
        for key in ["name", "title"] {
            if another[key].is_string() {
                another[key] = json!("Another");
            }
        }
        let mut changes = vec![
            json!({ "create": { "n": another } }),
            json!({ "update": { &id: patch } }),
            json!({ "destroy": [id] }),
            // All of it, and nothing of it: not only the first object is refused.
            json!({ "create": { "n": another, "m": another }, "update": { &id: patch }, "destroy": [id] }),
        ];
        // Grants are kept elsewhere: they are not given either.
        changes.extend(rights.map(|rights| json!({ "update": { &id: { "shareWith": share(rights) } } })));
        for mut change in changes {
            let before = setup.get(&alice, kind).await;
            change["ifInState"] = before["state"].clone();
            let answer = setup.overtaken(&alice, store, &format!("{kind}/set"), change.clone()).await;
            assert!(mismatch(&answer), "{kind} {change}: {answer:?}");
            assert_eq!(there(&setup, &alice, kind).await, before["list"], "{kind} {change}");
            // Without the wish, both are kept.
            if change["destroy"].is_null() && change["update"].is_null() {
                change["ifInState"] = Value::Null;
                let (_, set) = setup.overtaken(&alice, store, &format!("{kind}/set"), change).await;
                assert!(set["created"]["n"]["id"].is_string(), "{kind}: {set}");
            }
        }
    }
    let seen = json!({ "update": { &email_id: { "keywords/$seen": true } } });
    let both = json!({ "create": { "n": mail }, "destroy": [email_id] });
    let again = json!({ "emails": { "o": { "blobId": blob, "mailboxIds": { &inbox: true } } } });
    for (name, mut change) in [("Email/set", seen), ("Email/set", both), ("Email/import", again)] {
        let (_, before) = setup.one(&alice, "Email/get", json!({ "ids": [email_id] })).await;
        change["ifInState"] = before["state"].clone();
        let answer = setup.overtaken(&alice, mails, name, change).await;
        assert!(mismatch(&answer), "{name}: {answer:?}");
        let (_, after) = setup.one(&alice, "Email/get", json!({ "ids": [email_id] })).await;
        assert_eq!(after["list"], before["list"]);
        let (_, all) = setup.one(&alice, "Email/query", json!({})).await;
        assert_eq!(all["ids"], json!([email_id]), "{name}");
    }
}

/// The first change alone is held to the state: what fails before it does not count as one, and what others do after
/// it does not stop the rest.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_state_is_that_of_the_first_change_that_is_kept(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let directory = |name: &str| json!({ "@type": "Directory", "parentId": null, "name": name });
    let state = setup.get(&alice, "FileNode").await["state"].clone();
    // The destroy takes the next state and is rolled back.
    let change = json!({ "ifInState": state, "destroy": [Uuid::now_v7().to_string()],
                         "create": { "a": directory("A"), "b": directory("B"), "c": directory("A") } });
    let (name, set) = setup.one(&alice, "FileNode/set", change.clone()).await;
    assert_eq!(name, "FileNode/set", "{set}");
    assert_eq!(set["created"].as_object().unwrap().len(), 2, "{set}");
    assert_eq!(set["notDestroyed"].as_object().unwrap().len(), 1, "{set}");
    assert!(mismatch(&setup.one(&alice, "FileNode/set", change.clone()).await));
    // The same number taken by somebody else after the rollback is not this call's.
    let mut change = change;
    change["ifInState"] = setup.get(&alice, "FileNode").await["state"].clone();
    change["create"] = json!({ "d": directory("D") });
    assert!(mismatch(&setup.overtaken(&alice, Store::Files, "FileNode/set", change).await));
}

/// Two calls that want the same state, again and again: one of them gets it.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn of_two_calls_one_wins(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    for round in 0..15 {
        for (kind, other) in [("Task", "ContactCard"), ("FileNode", "FileNode"), ("Mailbox", "CalendarEvent")] {
            // Mail, calendars and contacts have one state.
            let state = setup.get(&alice, kind).await["state"].clone();
            let object = |kind: &str, who: &str| match kind {
                "FileNode" => json!({ "@type": "Directory", "parentId": null, "name": format!("{who} {round}") }),
                "Mailbox" => json!({ "name": format!("{who} {round}") }),
                "ContactCard" => json!({ "name": { "full": who } }),
                _ => json!({ "title": who, "start": "2026-11-05T12:00:00" }),
            };
            let call = |kind: &'static str, who: &'static str| {
                let change = json!({ "ifInState": state, "create": { "1": object(kind, who), "2": object(kind, &format!("{who}2")) } });
                let (setup, alice) = (&setup, &alice);
                async move { setup.one(alice, &format!("{kind}/set"), change).await }
            };
            let both = async { tokio::join!(call(kind, "one"), call(other, "two")) };
            let (one, two) = tokio::time::timeout(Duration::from_secs(30), both).await.expect("no deadlock");
            assert!(mismatch(&one) != mismatch(&two), "{one:?} {two:?}");
            let won = if mismatch(&one) { two } else { one };
            assert_eq!(won.1["created"].as_object().map(serde_json::Map::len), Some(2), "{won:?}");
        }
    }
}

/// Copies between two accounts in both directions at once, each held to the states of both.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn copies_against_each_other_do_not_block(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, bob) = (setup.caller("alice").await, setup.caller("bob").await);
    let mut nodes = Vec::new();
    for (one, other) in [(&alice, &bob), (&bob, &alice)] {
        let all = json!({ "mayRead": true, "mayAddChildren": true, "mayRename": true, "mayDelete": true, "mayModifyContent": true });
        let shared = json!({ "@type": "Directory", "parentId": null, "name": "Shared",
                             "shareWith": { other.account.to_string(): all } });
        nodes.push(setup.id(one, "FileNode", shared).await);
    }
    for _ in 0..10 {
        let mut made = Vec::new();
        for (one, node) in [&alice, &bob].into_iter().zip(&nodes) {
            let child = json!({ "@type": "Directory", "parentId": node, "name": "It" });
            made.push((setup.id(one, "FileNode", child).await, setup.get(one, "FileNode").await["state"].clone()));
        }
        let copy = |to: &Caller, from: &Caller, original: usize, own: usize| {
            json!({ "accountId": to.account.to_string(), "fromAccountId": from.account.to_string(),
                    "ifInState": made[own].1, "ifFromInState": made[original].1, "destroyFromIfInState": made[original].1,
                    "onSuccessDestroyOriginal": true, "onExists": "rename",
                    "create": { "c": { "id": made[original].0, "parentId": null } } })
        };
        let calls = async {
            tokio::join!(
                setup.all(&alice, "FileNode/copy", copy(&alice, &bob, 1, 0)),
                setup.all(&bob, "FileNode/copy", copy(&bob, &alice, 0, 1)),
            )
        };
        let (one, two) = tokio::time::timeout(Duration::from_secs(30), calls).await.expect("no deadlock");
        // Each change of one account is a mismatch for whoever wanted its state after; one gets through at least.
        assert!(!mismatch(&one[0]) || !mismatch(&two[0]), "{one:?} {two:?}");
        for (answers, (from, original)) in [(&one, (&bob, &made[1].0)), (&two, (&alice, &made[0].0))] {
            let (_, left) = setup.one(from, "FileNode/get", json!({ "ids": [original] })).await;
            let gone = !left["notFound"].as_array().is_none_or(Vec::is_empty);
            let moved = answers.get(1).is_some_and(|answer| answer.1["destroyed"].is_array());
            assert_eq!(gone, moved, "an original goes only with a copy: {answers:?}");
            if !gone {
                setup.one(from, "FileNode/set", json!({ "destroy": [original] })).await;
            }
        }
    }
}

/// What `caller` is told has moved in `account` since `before`: the names of the types.
async fn told(setup: &Setup, caller: &Caller, account: Uuid, before: &States) -> (States, Vec<String>) {
    let reach = setup.jmap.heard(caller).await.unwrap();
    let now = setup.jmap.states(&reach, None).await.unwrap();
    let change = setup.jmap.moved(caller.account, &now, before).await.unwrap().change();
    let types = change["changed"][account.to_string()].as_object();
    (now, types.into_iter().flatten().map(|(kind, _)| kind.clone()).collect())
}

/// RFC 8620, 7.1: a change of one type says nothing of the others, though the mail store has one state for all.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn only_the_types_that_changed_are_told(pool: PgPool) {
    let setup = setup(pool.clone()).await;
    let alice = setup.caller("alice").await;
    let bob = setup.caller("bob").await;
    let account = alice.account;
    let mailbox = setup.id(&alice, "Mailbox", json!({ "name": "Work" })).await;
    let mailbox = json!({ mailbox: true });
    let email = setup.id(&alice, "Email", json!({ "mailboxIds": mailbox, "subject": "a" })).await;
    let id = |list: Value| list["list"][0]["id"].as_str().unwrap().to_owned();
    let calendar = id(setup.get(&alice, "Calendar").await);
    let list = id(setup.get(&alice, "TaskList").await);
    let book = id(setup.get(&alice, "AddressBook").await);
    let share = json!({ "update": { &calendar: { "shareWith": { bob.account.to_string(): { "mayReadFreeBusy": true, "mayReadItems": true } } } } });
    let (_, set) = setup.one(&alice, "Calendar/set", share).await;
    assert!(set["notUpdated"].is_null(), "{set}");

    let (mut sent, first) = told(&setup, &alice, account, &States::default()).await;
    assert!(first.len() > 8, "at first all: {first:?}");
    let (mut bobs, _) = told(&setup, &bob, account, &States::default()).await;
    let state = setup.get(&alice, "CalendarEvent").await["state"].clone();
    let event = json!({ "@type": "Event", "calendarIds": { &calendar: true }, "title": "x",
                        "start": "2027-03-01T10:00:00", "duration": "PT1H", "timeZone": "Europe/Berlin" });
    let mut secret = event.clone();
    secret["privacy"] = json!("secret");
    let card = json!({ "@type": "Card", "version": "1.0", "addressBookIds": { book: true }, "name": { "full": "C" } });
    let email_types = ["Email", "EmailSubmission"];
    for (name, args, types, guest) in [
        ("Email/set", json!({ "update": { &email: { "keywords/$flagged": true } } }), &email_types[..], &[][..]),
        ("CalendarEvent/set", json!({ "create": { "o": event } }), &["CalendarEvent"], &["CalendarEvent"]),
        ("CalendarEvent/set", json!({ "create": { "o": secret } }), &["CalendarEvent"], &[]),
        ("Task/set", json!({ "create": { "o": { "taskListIds": { list: true }, "title": "x" } } }), &["Task"], &[]),
        ("ContactCard/set", json!({ "create": { "o": card } }), &["ContactCard"], &[]),
    ] {
        let (_, set) = setup.one(&alice, name, args).await;
        assert!(set["notCreated"].is_null() && set["notUpdated"].is_null() && set["type"].is_null(), "{set}");
        let (now, moved) = told(&setup, &alice, account, &sent).await;
        // Whether a flag moves the mailbox too is the journal's to say.
        let moved: Vec<&String> = moved.iter().filter(|kind| *kind != "Mailbox").collect();
        assert_eq!(moved, types, "{name}");
        sent = now;
        let (now, moved) = told(&setup, &bob, account, &bobs).await;
        assert_eq!(moved, guest, "{name}, to a guest");
        bobs = now;
    }
    // The state told of a type is one its `/changes` answers from, however much else happened.
    let (_, changes) = setup.one(&alice, "CalendarEvent/changes", json!({ "sinceState": state })).await;
    assert_eq!(changes["created"].as_array().unwrap().len(), 2, "{changes}");

    // Where the journal does not reach back, everything may have changed.
    setup.one(&alice, "Email/set", json!({ "update": { &email: { "keywords/$flagged": null } } })).await;
    sqlx::query!("UPDATE mail_accounts SET changes_floor = modseq WHERE account_id = $1", account)
        .execute(&pool)
        .await
        .unwrap();
    let (_, moved) = told(&setup, &alice, account, &sent).await;
    assert!(moved.iter().any(|kind| kind == "CalendarEvent"), "{moved:?}");
}
