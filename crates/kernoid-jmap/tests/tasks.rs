// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP for Task Lists (KPR 0004, 10 to 21) against PostgreSQL; set `DATABASE_URL` as for the other crates' tests.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use futures_util::future::join_all;
use kernoid_accounts::{Address, CHALLENGE_LABEL, DomainName, Identity, TxtLookup};
use kernoid_groupware::Groupware;
use kernoid_jmap::{Caller, Jmap};
use kernoid_mail::{Limits, Mail};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

const WHO: &str = "operator";
const USING: [&str; 6] = [
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:tasks",
    "urn:ietf:params:jmap:calendars",
    "urn:ietf:params:jmap:principals",
    "urn:ietf:params:jmap:blob",
    "https://kernoid.dev/jmap/openpgp",
];

#[derive(Default)]
struct FakeDns(Mutex<HashMap<String, Vec<String>>>);

impl TxtLookup for FakeDns {
    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        self.0.lock().unwrap().get(name).cloned().ok_or_else(|| format!("{name}: no records"))
    }
}

struct Setup {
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
    dns.0
        .lock()
        .unwrap()
        .insert(format!("{CHALLENGE_LABEL}.firma.example"), vec![format!("kernoid-verification={token}")]);
    identity.verify_tenant_domain(instance, tenant, &domain, &dns, WHO).await.unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), MainKeys::new(Key::random().unwrap(), Vec::new())));
    let blobs = BlobStore::in_memory(keys.clone());
    let mail = Mail::new(pool, blobs, Limits::default());
    let jmap = Jmap::new(mail.clone(), 1_000_000, jiff::SignedDuration::from_hours(24 * 5))
        .with_groupware(Groupware::new(mail, keys))
        .with_identity(identity.clone());
    Setup { identity, jmap, tenant }
}

impl Setup {
    /// What `caller` is told at the start of listening: the states of all it hears of.
    async fn states(&self, caller: &Caller) -> Value {
        let reach = self.jmap.heard(caller).await.unwrap();
        self.jmap.states(&reach, None).await.unwrap().change()
    }

    async fn caller(&self, local: &str) -> Caller {
        let address = format!("{local}@firma.example");
        let account =
            self.identity.add_account(self.tenant, &Address::parse(&address).unwrap(), local, WHO).await.unwrap();
        Caller {
            account,
            tenant: self.tenant,
            username: address,
            mail: true,
            calendars: true,
            files: false,
            shared_files: true,
            relay: false,
            tasks_only: false,
            program: None,
            login: None,
        }
    }

    async fn one(&self, caller: &Caller, name: &str, args: Value) -> Value {
        let request = json!({ "using": USING, "methodCalls": [[name, args, "0"]] });
        let response = self.jmap.api(caller, request.to_string().as_bytes()).await.unwrap();
        let entry = &response["methodResponses"][0];
        assert_eq!(entry[0], name, "{entry}");
        entry[1].clone()
    }

    /// The type of the error a method answers with.
    async fn refused(&self, caller: &Caller, name: &str, args: Value) -> String {
        let request = json!({ "using": USING, "methodCalls": [[name, args, "0"]] });
        let response = self.jmap.api(caller, request.to_string().as_bytes()).await.unwrap();
        let entry = &response["methodResponses"][0];
        assert_eq!(entry[0], "error", "{name}: {entry}");
        entry[1]["type"].as_str().unwrap().to_owned()
    }

    /// Creates one task; its id.
    async fn task(&self, caller: &Caller, task: Value) -> String {
        let args = json!({ "accountId": caller.account.to_string(), "create": { "t": task } });
        let set = self.one(caller, "Task/set", args).await;
        set["created"]["t"]["id"].as_str().unwrap_or_else(|| panic!("{set}")).to_owned()
    }

    async fn get(&self, caller: &Caller, account: &Caller, id: &str) -> Value {
        let args = json!({ "accountId": account.account.to_string(), "ids": [id] });
        self.one(caller, "Task/get", args).await["list"][0].clone()
    }

    async fn update(&self, caller: &Caller, account: &Caller, id: &str, patch: Value) -> Result<Value, Value> {
        let args = json!({ "accountId": account.account.to_string(), "update": { id: patch } });
        let set = self.one(caller, "Task/set", args).await;
        match set["notUpdated"].get(id) {
            Some(error) => Err(error.clone()),
            None => Ok(set["updated"][id].clone()),
        }
    }

    async fn query(&self, caller: &Caller, account: &Caller, args: Value) -> Vec<String> {
        let mut args = args;
        args["accountId"] = json!(account.account.to_string());
        let found = self.one(caller, "Task/query", args).await;
        found["ids"].as_array().unwrap().iter().map(|id| id.as_str().unwrap().to_owned()).collect()
    }

    /// The default task list.
    async fn list(&self, caller: &Caller) -> String {
        let lists = self.one(caller, "TaskList/get", json!({ "accountId": caller.account.to_string() })).await;
        let lists = lists["list"].as_array().unwrap();
        lists.iter().find(|list| list["isDefault"] == true).unwrap()["id"].as_str().unwrap().to_owned()
    }

    /// Shares a list of `owner` with `with`; what became of it.
    async fn share(&self, owner: &Caller, list: &str, with: &Caller, rights: Value) -> Value {
        let update = json!({ list: { format!("shareWith/{}", with.account): rights } });
        self.one(owner, "TaskList/set", json!({ "accountId": owner.account.to_string(), "update": update })).await
    }
}

fn read() -> Value {
    json!({ "mayReadItems": true, "mayUpdatePrivate": true })
}

fn write() -> Value {
    json!({ "mayReadItems": true, "mayUpdatePrivate": true, "mayWrite": true })
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn lists_and_tasks_are_apart_from_calendars(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();

    let session = setup.jmap.session(&alice, "https://login.firma.example").await.unwrap();
    let capability = &session["accounts"][&account]["accountCapabilities"]["urn:ietf:params:jmap:tasks"];
    assert_eq!(capability["maxTaskListsPerTask"], 1);
    assert_eq!(capability["mayCreateTaskList"], true);
    assert_eq!(session["primaryAccounts"]["urn:ietf:params:jmap:tasks:parse"], account);

    let lists = setup.one(&alice, "TaskList/get", json!({ "accountId": account })).await;
    assert_eq!(lists["list"].as_array().unwrap().len(), 1, "{lists}");
    assert_eq!(lists["list"][0]["name"], "Tasks");
    assert_eq!(lists["list"][0]["myRights"]["mayDelete"], true);
    let state = lists["state"].as_str().unwrap().to_owned();
    let tasks = lists["list"][0]["id"].as_str().unwrap().to_owned();
    let calendars = setup.one(&alice, "Calendar/get", json!({ "accountId": account })).await;
    assert_eq!(calendars["list"].as_array().unwrap().len(), 1, "{calendars}");
    let calendar = calendars["list"][0]["id"].as_str().unwrap().to_owned();
    assert_ne!(calendar, tasks);
    let got = setup.one(&alice, "Calendar/get", json!({ "accountId": account, "ids": [tasks] })).await;
    assert_eq!(got["notFound"], json!([tasks]));

    // A second list, made the default, with a task in it.
    let set = setup
        .one(
            &alice,
            "TaskList/set",
            json!({ "accountId": account, "create": { "l": { "name": "Work", "color": "teal", "isSubscribed": null } },
                    "onSuccessSetIsDefault": "#l" }),
        )
        .await;
    let work = set["created"]["l"]["id"].as_str().unwrap_or_else(|| panic!("{set}")).to_owned();
    assert_eq!(set["created"]["l"]["isDefault"], true, "{set}");
    assert_eq!(set["updated"][&tasks]["isDefault"], false, "{set}");
    let id = setup.task(&alice, json!({ "title": "Paint the wall", "due": "2026-11-05T17:00:00" })).await;
    let task = setup.get(&alice, &alice, &id).await;
    assert_eq!(task["taskListIds"], json!({ &work: true }));
    assert_eq!((&task["@type"], &task["version"]), (&json!("Task"), &json!("2.0")));
    assert!(task["uid"].is_string() && task["created"].is_string() && task["updated"].is_string());
    assert_eq!((&task["sortOrder"], &task["useDefaultAlerts"]), (&json!(0), &json!(false)));

    // It is no event.
    let events = setup.one(&alice, "CalendarEvent/get", json!({ "accountId": account, "ids": [id] })).await;
    assert_eq!(events["notFound"], json!([id]));
    let events = setup.one(&alice, "CalendarEvent/query", json!({ "accountId": account })).await;
    assert_eq!(events["ids"], json!([]));
    let set = setup
        .one(
            &alice,
            "CalendarEvent/set",
            json!({ "accountId": account, "update": { &id: { "title": "x" } }, "destroy": [id],
                    "create": { "e": { "@type": "Task", "title": "x", "calendarIds": { &calendar: true } } } }),
        )
        .await;
    assert_eq!(set["notUpdated"][&id]["type"], "notFound");
    assert_eq!(set["notDestroyed"][&id]["type"], "notFound");
    assert_eq!(set["notCreated"]["e"]["type"], "invalidProperties");
    // Nor is an event a task, and no calendar takes one.
    let event = setup
        .one(
            &alice,
            "CalendarEvent/set",
            json!({ "accountId": account, "create": { "e": { "title": "Standup", "start": "2026-11-05T09:00:00" } } }),
        )
        .await["created"]["e"]["id"]
        .clone();
    let got = setup.one(&alice, "Task/get", json!({ "accountId": account, "ids": [event] })).await;
    assert_eq!(got["notFound"], json!([event]));
    let set = setup
        .one(
            &alice,
            "Task/set",
            json!({ "accountId": account, "create": {
                "event": { "@type": "Event", "title": "x" },
                "calendar": { "title": "x", "taskListIds": { &calendar: true } },
                "none": { "title": "x", "taskListIds": {} },
                "two": { "title": "x", "taskListIds": { &tasks: true, &work: true } },
            } }),
        )
        .await;
    for creation in ["event", "calendar", "none", "two"] {
        assert_eq!(set["notCreated"][creation]["type"], "invalidProperties", "{creation}: {set}");
    }

    // Moving it, and what the journals say.
    setup.update(&alice, &alice, &id, json!({ "taskListIds": { &tasks: true } })).await.unwrap();
    assert_eq!(setup.get(&alice, &alice, &id).await["taskListIds"], json!({ &tasks: true }));
    let changes = setup.one(&alice, "Task/changes", json!({ "accountId": account, "sinceState": state })).await;
    assert_eq!(changes["created"], json!([id]));
    let changes = setup.one(&alice, "TaskList/changes", json!({ "accountId": account, "sinceState": state })).await;
    assert_eq!(changes["created"], json!([work]));
    let changes =
        setup.one(&alice, "CalendarEvent/changes", json!({ "accountId": account, "sinceState": state })).await;
    assert_eq!(changes["created"], json!([event]));

    // A list with tasks only goes when they may go too.
    let destroy = |remove: bool| json!({ "accountId": account, "destroy": [tasks], "onDestroyRemoveTasks": remove });
    let set = setup.one(&alice, "TaskList/set", destroy(false)).await;
    assert_eq!(set["notDestroyed"][&tasks]["type"], "taskListHasTask", "{set}");
    let set = setup.one(&alice, "TaskList/set", destroy(true)).await;
    assert_eq!(set["destroyed"], json!([tasks]), "{set}");
    let got = setup.one(&alice, "Task/get", json!({ "accountId": account, "ids": [id] })).await;
    assert_eq!(got["notFound"], json!([id]));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn lists_refuse_what_they_cannot_be(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();
    let list = setup.list(&alice).await;
    let alert = |offset: &str| json!({ "@type": "Alert", "trigger": { "@type": "OffsetTrigger", "offset": offset } });
    let update = |patch: Value| {
        let args = json!({ "accountId": account, "update": { &list: patch } });
        async { setup.one(&alice, "TaskList/set", args).await["notUpdated"][&list].clone() }
    };
    for (property, value) in [
        ("name", json!("")),
        ("name", json!(null)),
        ("color", json!(5)),
        ("sortOrder", json!(-1)),
        ("isVisible", json!("yes")),
        ("timeZone", json!("Mars/Olympus")),
        ("myRights", json!({})),
        ("isDefault", json!(false)),
        ("unknown", json!(1)),
        (
            "defaultAlertsWithTime",
            json!({ "a": { "trigger": { "@type": "AbsoluteTrigger", "when": "2026-11-05T09:00:00Z" } } }),
        ),
    ] {
        let error = update(json!({ property: value })).await;
        assert_eq!(error["type"], "invalidProperties", "{property}: {error}");
        assert_eq!(error["properties"], json!([property]), "{error}");
    }
    assert!(
        update(json!({ "defaultAlertsWithTime": { "a": alert("-PT15M") }, "timeZone": "Europe/Berlin" }))
            .await
            .is_null()
    );
    // The same id for another default alert.
    let error = update(json!({ "defaultAlertsWithoutTime": { "a": alert("PT9H") } })).await;
    assert_eq!(error["type"], "invalidProperties");
    let got = setup.one(&alice, "TaskList/get", json!({ "accountId": account, "ids": [list] })).await;
    assert_eq!(got["list"][0]["defaultAlertsWithTime"]["a"]["trigger"]["offset"], "-PT15M");
    assert_eq!(got["list"][0]["defaultAlertsWithoutTime"], Value::Null);
    assert_eq!(got["list"][0]["timeZone"], "Europe/Berlin");
    assert!(update(json!({ "defaultAlertsWithTime": null, "timeZone": null, "name": "Mine" })).await.is_null());
    let got = setup.one(&alice, "TaskList/get", json!({ "accountId": account, "ids": [list] })).await;
    assert_eq!(got["list"][0]["defaultAlertsWithTime"], Value::Null);
    assert_eq!((&got["list"][0]["timeZone"], &got["list"][0]["name"]), (&Value::Null, &json!("Mine")));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn tasks_change_as_the_document_says(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();
    let id = setup
        .task(
            &alice,
            json!({ "uid": "one", "title": "Paint", "start": "2026-11-05T09:00:00", "due": "2026-11-06T09:00:00",
                    "timeZone": "Europe/Berlin", "priority": 3, "description": null,
                    "relatedTo": { "two": { "relation": { "finishtostart": true }, "gap": "P1D" } } }),
        )
        .await;
    let task = setup.get(&alice, &alice, &id).await;
    assert_eq!(task["relatedTo"]["two"]["gap"], "P1D", "{task}");
    // Done, and not done after all: a whole number of changes, each with the time of the server.
    let changed = setup.update(&alice, &alice, &id, json!({ "progress": "completed", "percentComplete": 100 })).await;
    assert!(changed.unwrap()["updated"].is_string());
    let task = setup.get(&alice, &alice, &id).await;
    assert_eq!((&task["progress"], &task["percentComplete"]), (&json!("completed"), &json!(100)));
    setup.update(&alice, &alice, &id, json!({ "progress": null, "percentComplete": null })).await.unwrap();
    let task = setup.get(&alice, &alice, &id).await;
    assert!(task.get("progress").is_none_or(|progress| progress == "needs-action"), "{task}");
    // Nothing changed: nothing is written, whatever the patch repeats.
    let state = setup.one(&alice, "Task/get", json!({ "accountId": account, "ids": [] })).await["state"].clone();
    let same = setup.update(&alice, &alice, &id, json!({ "id": id, "title": "Paint", "uid": "one" })).await;
    assert_eq!(same, Ok(Value::Null));
    let after = setup.one(&alice, "Task/get", json!({ "accountId": account, "ids": [] })).await["state"].clone();
    assert_eq!(state, after);

    for (property, value) in [
        ("uid", json!("other")),
        ("@type", json!("Event")),
        ("version", json!("1.0")),
        ("method", json!("publish")),
        ("progress", json!("half")),
        ("percentComplete", json!(101)),
        ("priority", json!(10)),
        ("due", json!("2026-11-06")),
        ("due", json!("0000-11-06T09:00:00")),
        ("timeZone", json!("Mars/Olympus")),
        ("baseTaskId", json!(id)),
        ("recurrenceId", json!("2026-11-05T09:00:00")),
        ("categories", json!({ "no uri": true })),
    ] {
        let error = setup.update(&alice, &alice, &id, json!({ property: value })).await.unwrap_err();
        assert_eq!(error["type"], "invalidProperties", "{property}: {error}");
        assert_eq!(error["properties"], json!([property]), "{error}");
    }
    let gap = json!({ "relatedTo/two": { "relation": { "parent": true }, "gap": "P1D" } });
    assert_eq!(setup.update(&alice, &alice, &id, gap).await.unwrap_err()["type"], "invalidProperties");
    let error = setup.update(&alice, &alice, &id, json!({ "nothing/there": 1 })).await.unwrap_err();
    assert_eq!(error["type"], "invalidPatch");
    // An alert needs what it is relative to.
    let alert = json!({ "alerts": { "a": { "trigger": { "offset": "-PT1H", "relativeTo": "end" } } } });
    setup.update(&alice, &alice, &id, alert.clone()).await.unwrap();
    let error = setup.update(&alice, &alice, &id, json!({ "due": null })).await.unwrap_err();
    assert_eq!(error["type"], "invalidProperties", "{error}");
    // Every uid once.
    let set = setup
        .one(&alice, "Task/set", json!({ "accountId": account, "create": { "t": { "uid": "one", "title": "again" } } }))
        .await;
    assert_eq!(set["notCreated"]["t"]["properties"], json!(["uid"]), "{set}");
    assert_eq!(setup.update(&alice, &alice, "nothing", json!({})).await.unwrap_err()["type"], "notFound");

    let set = setup.one(&alice, "Task/set", json!({ "accountId": account, "destroy": [id, "nothing"] })).await;
    assert_eq!(set["destroyed"], json!([id]));
    assert_eq!(set["notDestroyed"]["nothing"]["type"], "notFound");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn one_of_a_recurring_task_is_ticked_off(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();
    let id = setup
        .task(
            &alice,
            json!({ "title": "Water the plants", "start": "2026-11-02T09:00:00", "due": "2026-11-02T18:00:00",
                    "timeZone": "Europe/Berlin", "recurrenceRule": { "frequency": "daily" } }),
        )
        .await;
    let window = json!({ "after": "2026-11-03T00:00:00", "before": "2026-11-06T00:00:00" });
    let days = json!({ "filter": window, "expandRecurrences": true, "timeZone": "Europe/Berlin", "sort": [{ "property": "start" }] });
    let of = |day: u32| format!("{id}_202611{day:02}T090000");
    assert_eq!(setup.query(&alice, &alice, days.clone()).await, [of(3), of(4), of(5)]);
    let one = setup.get(&alice, &alice, &of(4)).await;
    assert_eq!((&one["start"], &one["due"]), (&json!("2026-11-04T09:00:00"), &json!("2026-11-04T18:00:00")), "{one}");
    assert_eq!((&one["baseTaskId"], &one["recurrenceId"]), (&json!(id), &json!("2026-11-04T09:00:00")));
    assert!(one.get("recurrenceRule").is_none());

    setup.update(&alice, &alice, &of(4), json!({ "progress": "completed" })).await.unwrap();
    assert_eq!(setup.get(&alice, &alice, &of(4)).await["progress"], "completed");
    let series = setup.get(&alice, &alice, &id).await;
    assert_ne!(series["progress"], "completed", "{series}");
    assert_eq!(series["recurrenceOverrides"]["2026-11-04T09:00:00"]["progress"], "completed");
    let mut open = days.clone();
    open["filter"]["progress"] = json!(["needs-action", "in-process"]);
    assert_eq!(setup.query(&alice, &alice, open).await, [of(3), of(5)]);
    // Moved away, it keeps its id.
    setup
        .update(&alice, &alice, &of(4), json!({ "start": "2026-11-20T09:00:00", "due": "2026-11-20T18:00:00" }))
        .await
        .unwrap();
    assert_eq!(setup.query(&alice, &alice, days.clone()).await, [of(3), of(5)]);
    assert_eq!(setup.get(&alice, &alice, &of(4)).await["start"], "2026-11-20T09:00:00");
    // One left out.
    let set = setup.one(&alice, "Task/set", json!({ "accountId": account, "destroy": [of(3)] })).await;
    assert_eq!(set["destroyed"], json!([of(3)]), "{set}");
    assert_eq!(setup.query(&alice, &alice, days.clone()).await, [of(5)]);
    let got = setup
        .one(&alice, "Task/get", json!({ "accountId": account, "ids": [of(3), format!("{id}_20261105T100000")] }))
        .await;
    assert_eq!(got["notFound"].as_array().unwrap().len(), 2, "{got}");

    // What belongs to the series.
    let list = setup.list(&alice).await;
    for (property, value) in [
        ("uid", json!("x")),
        ("privacy", json!("private")),
        ("taskListIds", json!({ list: true })),
        ("recurrenceRule", json!({ "frequency": "weekly" })),
        ("excluded", json!(true)),
    ] {
        let error = setup.update(&alice, &alice, &of(5), json!({ property: value })).await.unwrap_err();
        assert_eq!(error["type"], "invalidProperties", "{property}: {error}");
    }
    // The task and one of it in the same call.
    let set = setup
        .one(
            &alice,
            "Task/set",
            json!({ "accountId": account, "update": { &id: { "title": "Water" }, of(5): { "title": "Not this one" } } }),
        )
        .await;
    assert_eq!(set["notUpdated"][of(5)]["type"], "invalidProperties", "{set}");
    assert!(set["updated"].get(&id).is_some());

    // Windows that cannot be expanded.
    let expand = |filter: Value| json!({ "accountId": account, "expandRecurrences": true, "filter": filter });
    let long = json!({ "after": "2026-01-01T00:00:00", "before": "2027-06-01T00:00:00" });
    assert_eq!(setup.refused(&alice, "Task/query", expand(long)).await, "expandDurationTooLarge");
    assert_eq!(
        setup.refused(&alice, "Task/query", expand(json!({ "after": "2026-01-01T00:00:00" }))).await,
        "invalidArguments"
    );
    let both = json!({ "operator": "AND", "conditions": [window] });
    assert_eq!(setup.refused(&alice, "Task/query", expand(both)).await, "invalidArguments");
    // Not expanded, the task itself is found wherever it reaches.
    let ids = setup.query(&alice, &alice, json!({ "filter": { "after": "2027-11-03T00:00:00" } })).await;
    assert_eq!(ids, [id.as_str()]);
    assert!(setup.query(&alice, &alice, json!({ "filter": { "before": "2026-11-01T00:00:00" } })).await.is_empty());
    let done = setup.query(&alice, &alice, json!({ "filter": { "progress": ["completed"] } })).await;
    assert_eq!(done, [id.as_str()], "one of it is");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn tasks_are_found_and_sorted(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();
    let wall = setup
        .task(
            &alice,
            json!({ "uid": "wall", "title": "Paint the wall", "description": "Blue paint", "due": "2026-11-05T12:00:00",
                    "timeZone": "Europe/Berlin", "priority": 5, "relatedTo": { "house": { "relation": { "parent": true } } } }),
        )
        .await;
    let floor = setup
        .task(&alice, json!({ "uid": "floor", "title": "Sand the floor", "due": "2026-11-05T11:30:00", "timeZone": "Etc/UTC",
                              "relatedTo": { "wall": { "relation": { "depends-on": true } } }, "progress": "completed" }))
        .await;
    let some = setup
        .task(&alice, json!({ "uid": "some", "title": "Some day", "priority": 1, "keywords": { "Garden": true } }))
        .await;
    let all = [&wall, &floor, &some];
    let find = |filter: Value| {
        let (setup, alice) = (&setup, &alice);
        async move {
            let mut ids = setup.query(alice, alice, json!({ "filter": filter })).await;
            ids.sort_unstable();
            ids
        }
    };
    let ids = |of: &[&String]| {
        let mut ids: Vec<String> = of.iter().map(|id| (*id).clone()).collect();
        ids.sort_unstable();
        ids
    };
    assert_eq!(find(Value::Null).await, ids(&all));
    assert_eq!(find(json!({ "uid": "wall" })).await, ids(&[&wall]));
    assert_eq!(find(json!({ "title": "PAINT wall" })).await, ids(&[&wall]));
    assert_eq!(find(json!({ "title": "\"paint wall\"" })).await, ids(&[]));
    assert_eq!(find(json!({ "text": "blue" })).await, ids(&[&wall]));
    assert_eq!(find(json!({ "text": "garden" })).await, ids(&[&some]));
    assert_eq!(find(json!({ "description": "wall" })).await, ids(&[]));
    assert_eq!(find(json!({ "progress": ["needs-action"] })).await, ids(&[&wall, &some]));
    assert_eq!(find(json!({ "progress": ["completed"] })).await, ids(&[&floor]));
    assert_eq!(find(json!({ "relatedTo": { "uid": "house" } })).await, ids(&[&wall]));
    assert_eq!(find(json!({ "relatedTo": { "uid": "wall", "relation": "depends-on" } })).await, ids(&[&floor]));
    assert_eq!(find(json!({ "relatedTo": { "uid": "wall", "relation": "parent" } })).await, ids(&[]));
    // The instants count, not the local times: 12:00 in Berlin is before 11:30 UTC.
    assert_eq!(find(json!({ "after": "2026-11-05T11:15:00" })).await, ids(&[&floor]));
    assert_eq!(find(json!({ "before": "2026-11-05T11:15:00" })).await, ids(&[&wall]));
    // In UTC it is that instant, whatever `timeZone` says.
    assert_eq!(find(json!({ "after": "2026-11-05T11:15:00Z" })).await, ids(&[&floor]));
    let either = json!({ "operator": "OR", "conditions": [{ "uid": "wall" }, { "text": "some" }] });
    assert_eq!(find(either).await, ids(&[&wall, &some]));
    let not = json!({ "operator": "NOT", "conditions": [{ "progress": ["completed"] }, { "uid": "some" }] });
    assert_eq!(find(not).await, ids(&[&wall]));
    assert_eq!(find(json!({ "inTaskList": "nothing" })).await, ids(&[]));

    let sorted = |property: &str, ascending: bool| {
        let (setup, alice) = (&setup, &alice);
        let args = json!({ "sort": [{ "property": property, "isAscending": ascending }, { "property": "uid" }] });
        async move { setup.query(alice, alice, args).await }
    };
    let own = |of: &[&String]| of.iter().map(|id| (*id).clone()).collect::<Vec<_>>();
    assert_eq!(sorted("due", true).await, own(&[&wall, &floor, &some]));
    assert_eq!(sorted("due", false).await, own(&[&floor, &wall, &some]), "without a due comes last either way");
    assert_eq!(sorted("priority", true).await, own(&[&some, &wall, &floor]));
    assert_eq!(sorted("progress", false).await, own(&[&floor, &some, &wall]));
    let page = json!({ "accountId": account, "sort": [{ "property": "uid" }], "position": 1, "limit": 1, "calculateTotal": true });
    let page = setup.one(&alice, "Task/query", page).await;
    assert_eq!((&page["ids"], &page["total"]), (&json!([some]), &json!(3)));

    for (args, error) in [
        (json!({ "filter": { "colour": "red" } }), "unsupportedFilter"),
        (json!({ "filter": { "after": "yesterday" } }), "invalidArguments"),
        (json!({ "filter": { "relatedTo": { "relation": "parent" } } }), "invalidArguments"),
        (json!({ "filter": { "external": { "program": "p", "status": "x" } } }), "invalidArguments"),
        (json!({ "filter": { "progress": "completed" } }), "invalidArguments"),
        (json!({ "sort": [{ "property": "title" }] }), "unsupportedSort"),
        (json!({ "timeZone": "Mars/Olympus" }), "invalidArguments"),
    ] {
        let mut args = args;
        args["accountId"] = json!(account);
        assert_eq!(setup.refused(&alice, "Task/query", args.clone()).await, error, "{args}");
    }
    let args = json!({ "accountId": account, "sinceQueryState": "1" });
    assert_eq!(setup.refused(&alice, "Task/queryChanges", args).await, "cannotCalculateChanges");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_shared_list_has_rights_and_everybodys_own_things(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, bob) = (setup.caller("alice").await, setup.caller("bob").await);
    let account = alice.account.to_string();
    let list = setup.list(&alice).await;
    let get = json!({ "accountId": account });
    assert_eq!(setup.refused(&bob, "TaskList/get", get.clone()).await, "accountNotFound");
    let id = setup.task(&alice, json!({ "title": "Paint", "keywords": { "mine": true }, "color": "red" })).await;

    // What is no level is refused.
    let set = setup.share(&alice, &list, &bob, json!({ "mayWrite": true })).await;
    assert_eq!(set["notUpdated"][&list]["type"], "invalidProperties", "{set}");
    let set = setup.share(&alice, &list, &bob, read()).await;
    assert!(set["notUpdated"].is_null(), "{set}");
    let lists = setup.one(&alice, "TaskList/get", get.clone()).await;
    assert_eq!(lists["list"][0]["shareWith"][bob.account.to_string()]["mayReadItems"], true, "{lists}");
    assert_eq!(lists["list"][0]["shareWith"][bob.account.to_string()]["mayWrite"], false);

    let session = setup.jmap.session(&bob, "https://login.firma.example").await.unwrap();
    let shared = &session["accounts"][&account];
    assert_eq!(shared["accountCapabilities"]["urn:ietf:params:jmap:tasks"]["mayCreateTaskList"], false, "{session}");
    assert!(shared["accountCapabilities"].get("urn:ietf:params:jmap:calendars").is_none());
    assert_eq!(shared["isReadOnly"], true);
    let change = setup.states(&bob).await;
    let types: Vec<&String> = change["changed"][&account].as_object().unwrap().keys().collect();
    assert_eq!(types.len(), 3, "{change}");

    let lists = setup.one(&bob, "TaskList/get", get.clone()).await;
    assert_eq!(lists["list"][0]["shareWith"], Value::Null);
    assert_eq!((&lists["list"][0]["isDefault"], &lists["list"][0]["isSubscribed"]), (&json!(false), &json!(false)));
    assert_eq!(lists["list"][0]["myRights"]["mayUpdatePrivate"], true);
    // Bob's own name, colour and keywords; Alice's stay hers.
    let args = json!({ "accountId": account, "update": { &list: { "name": "Alice's", "color": "blue", "isSubscribed": true } } });
    let set = setup.one(&bob, "TaskList/set", args).await;
    assert!(set["notUpdated"].is_null(), "{set}");
    assert_eq!(setup.one(&bob, "TaskList/get", get.clone()).await["list"][0]["name"], "Alice's");
    assert_eq!(setup.one(&alice, "TaskList/get", get.clone()).await["list"][0]["name"], "Tasks");
    let task = setup.get(&bob, &alice, &id).await;
    assert!(task.get("keywords").is_none() && task.get("color").is_none(), "{task}");
    setup.update(&bob, &alice, &id, json!({ "keywords": { "bobs": true } })).await.unwrap();
    assert_eq!(setup.get(&bob, &alice, &id).await["keywords"], json!({ "bobs": true }));
    assert_eq!(setup.get(&alice, &alice, &id).await["keywords"], json!({ "mine": true }));

    // Everything else needs the right to write.
    for patch in [json!({ "title": "x" }), json!({ "keywords": {}, "progress": "completed" })] {
        assert_eq!(setup.update(&bob, &alice, &id, patch).await.unwrap_err()["type"], "forbidden");
    }
    let set = setup
        .one(
            &bob,
            "Task/set",
            json!({ "accountId": account, "destroy": [id], "create": { "t": { "title": "x", "taskListIds": { &list: true } } } }),
        )
        .await;
    assert_eq!(set["notDestroyed"][&id]["type"], "forbidden");
    assert_eq!(set["notCreated"]["t"]["type"], "forbidden");
    let set = setup.share(&bob, &list, &bob, write()).await;
    assert!(set.get("notUpdated").is_some());
    let others = json!({ "accountId": account, "destroy": [list], "create": { "l": { "name": "x" } }, "update": { &list: { "description": "x" } } });
    let set = setup.one(&bob, "TaskList/set", others).await;
    assert_eq!(set["notDestroyed"][&list]["type"], "forbidden");
    assert_eq!(set["notCreated"]["l"]["type"], "forbidden");
    assert_eq!(set["notUpdated"][&list]["type"], "forbidden");

    // Writing, Bob ticks it off; what others keep for themselves stays.
    setup.share(&alice, &list, &bob, write()).await;
    setup.update(&bob, &alice, &id, json!({ "progress": "completed" })).await.unwrap();
    let task = setup.get(&alice, &alice, &id).await;
    assert_eq!((&task["progress"], &task["keywords"]), (&json!("completed"), &json!({ "mine": true })), "{task}");
    assert_eq!(setup.get(&bob, &alice, &id).await["keywords"], json!({ "bobs": true }));

    // Alice is told, and takes the notice away.
    let notes = setup.one(&alice, "TaskNotification/get", get.clone()).await;
    let note = &notes["list"][0];
    assert_eq!(notes["list"].as_array().unwrap().len(), 1, "{notes}");
    assert_eq!((&note["type"], &note["taskId"]), (&json!("updated"), &json!(id)));
    assert_eq!(
        note["changedBy"],
        json!({ "name": "bob", "email": "bob@firma.example", "principalId": bob.account.to_string() })
    );
    assert_eq!(note["taskPatch"]["progress"], "completed");
    assert!(note["task"].get("keywords").is_none() && note["taskPatch"].get("keywords").is_none(), "{note}");
    let query = json!({ "accountId": account, "filter": { "type": "updated", "taskIds": [id], "after": "2020-01-01T00:00:00Z" } });
    let found = setup.one(&alice, "TaskNotification/query", query).await;
    assert_eq!(found["ids"], json!([note["id"]]));
    let none = json!({ "accountId": account, "filter": { "before": "2020-01-01T00:00:00Z" } });
    assert_eq!(setup.one(&alice, "TaskNotification/query", none).await["ids"], json!([]));
    let set = setup
        .one(
            &alice,
            "TaskNotification/set",
            json!({ "accountId": account, "destroy": [note["id"]], "create": { "n": {} } }),
        )
        .await;
    assert_eq!(set["destroyed"], json!([note["id"]]));
    assert_eq!(set["notCreated"]["n"]["type"], "forbidden");

    // The grant ends.
    setup.share(&alice, &list, &bob, Value::Null).await;
    assert_eq!(setup.refused(&bob, "Task/get", get).await, "accountNotFound");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn private_tasks_of_a_shared_list_stay_so(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, bob) = (setup.caller("alice").await, setup.caller("bob").await);
    let account = alice.account.to_string();
    let list = setup.list(&alice).await;
    let private = setup
        .task(&alice, json!({ "uid": "p", "title": "Gift for Bob", "privacy": "private", "due": "2026-11-05T12:00:00", "progress": "completed" }))
        .await;
    let secret = setup.task(&alice, json!({ "uid": "s", "title": "Secret", "privacy": "secret" })).await;
    setup.share(&alice, &list, &bob, write()).await;
    let task = setup.get(&bob, &alice, &private).await;
    assert_eq!((&task["privacy"], &task["due"]), (&json!("private"), &json!("2026-11-05T12:00:00")), "{task}");
    assert!(task.get("title").is_none() && task.get("progress").is_none(), "{task}");
    let got = setup.one(&bob, "Task/get", json!({ "accountId": account, "ids": [secret] })).await;
    assert_eq!(got["notFound"], json!([secret]));
    // Nor does a query tell: not by its words, nor by what is left to do.
    assert!(setup.query(&bob, &alice, json!({ "filter": { "text": "gift" } })).await.is_empty());
    assert!(setup.query(&bob, &alice, json!({ "filter": { "uid": "s" } })).await.is_empty());
    let open = setup.query(&bob, &alice, json!({ "filter": { "progress": ["needs-action"] } })).await;
    let every = setup.query(&bob, &alice, json!({ "filter": { "progress": ["needs-action", "completed"] } })).await;
    assert_eq!(open, every);
    for patch in [json!({ "title": "x" }), json!({ "keywords": { "x": true } })] {
        assert_eq!(setup.update(&bob, &alice, &private, patch).await.unwrap_err()["type"], "forbidden");
    }
    let set = setup.one(&bob, "Task/set", json!({ "accountId": account, "destroy": [private, secret] })).await;
    assert_eq!(set["notDestroyed"][&private]["type"], "forbidden", "{set}");
    assert_eq!(set["notDestroyed"][&secret]["type"], "notFound", "{set}");
    // Nor may a guest hide one from the owner of the list.
    let hidden = json!({ "accountId": account, "create": { "t": { "title": "x", "privacy": "private", "taskListIds": { &list: true } } } });
    let set = setup.one(&bob, "Task/set", hidden).await;
    assert_eq!(set["notCreated"]["t"]["properties"], json!(["privacy"]), "{set}");
    let copy = |id: &str| json!({ "accountId": bob.account.to_string(), "fromAccountId": account, "create": { "c": { "id": id } } });
    assert_eq!(setup.one(&bob, "Task/copy", copy(&private)).await["notCreated"]["c"]["type"], "forbidden");
    assert_eq!(setup.one(&bob, "Task/copy", copy(&secret)).await["notCreated"]["c"]["type"], "notFound");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn programs_keep_their_own_entry(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();
    let (mine, other) = (Uuid::now_v7(), Uuid::now_v7());
    let program = Caller { program: Some(mine), tasks_only: true, ..alice.clone() };
    let entry = |program: Uuid| json!({ "kernoid:external": { program.to_string(): { "id": "42", "values": { "points": 3 } } } });
    let set = setup.one(&alice, "Task/set", json!({ "accountId": account, "create": { "t": entry(mine) } })).await;
    assert_eq!(set["notCreated"]["t"]["type"], "forbidden", "a session is no program: {set}");
    let mut task = entry(mine);
    task["title"] = json!("Paint");
    let id = setup.task(&program, task).await;
    assert_eq!(setup.update(&program, &alice, &id, entry(other)).await.unwrap_err()["type"], "forbidden");
    let found =
        |program: Uuid, id: Value| json!({ "filter": { "external": { "program": program.to_string(), "id": id } } });
    assert_eq!(setup.query(&program, &alice, found(mine, json!("42"))).await, [id.as_str()]);
    assert_eq!(setup.query(&program, &alice, found(mine, Value::Null)).await, [id.as_str()]);
    assert!(setup.query(&program, &alice, found(mine, json!("43"))).await.is_empty());
    assert!(setup.query(&program, &alice, found(other, Value::Null)).await.is_empty());
    // Anybody who may write changes the rest, and may take it away.
    setup.update(&alice, &alice, &id, json!({ "title": "Paint it" })).await.unwrap();
    let task = setup.get(&alice, &alice, &id).await;
    assert_eq!(task["kernoid:external"][mine.to_string()]["values"]["points"], 3, "{task}");
    let error = setup.update(&alice, &alice, &id, json!({ format!("kernoid:external/{mine}/id"): "43" })).await;
    assert_eq!(error.unwrap_err()["type"], "forbidden");
    setup.update(&alice, &alice, &id, json!({ format!("kernoid:external/{mine}"): null })).await.unwrap();
    assert!(setup.query(&program, &alice, found(mine, Value::Null)).await.is_empty());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn tasks_are_copied_and_parsed(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, bob) = (setup.caller("alice").await, setup.caller("bob").await);
    let (from, to) = (alice.account.to_string(), bob.account.to_string());
    let list = setup.list(&alice).await;
    let id = setup.task(&alice, json!({ "uid": "one", "title": "Paint", "due": "2026-11-05T12:00:00" })).await;
    let args = json!({ "accountId": to, "fromAccountId": from, "create": { "c": { "id": id, "title": "Paint, too" } },
                       "onSuccessDestroyOriginal": true });
    assert_eq!(setup.refused(&bob, "Task/copy", args.clone()).await, "fromAccountNotFound");
    setup.share(&alice, &list, &bob, write()).await;
    let request = json!({ "using": USING, "methodCalls": [["Task/copy", args, "0"]] });
    let response = setup.jmap.api(&bob, request.to_string().as_bytes()).await.unwrap();
    let answers = &response["methodResponses"];
    let copy = answers[0][1]["created"]["c"]["id"].as_str().unwrap_or_else(|| panic!("{answers}")).to_owned();
    assert_eq!((&answers[1][0], &answers[1][1]["destroyed"]), (&json!("Task/set"), &json!([id])));
    let task = setup.get(&bob, &bob, &copy).await;
    assert_eq!(
        (&task["title"], &task["due"], &task["uid"]),
        (&json!("Paint, too"), &json!("2026-11-05T12:00:00"), &json!("one"))
    );
    // The same uid again.
    let again = setup.task(&alice, json!({ "uid": "one", "title": "Paint" })).await;
    let args = json!({ "accountId": to, "fromAccountId": from, "create": { "c": { "id": again } } });
    let set = setup.one(&bob, "Task/copy", args).await;
    assert_eq!(
        (&set["notCreated"]["c"]["type"], &set["notCreated"]["c"]["existingId"]),
        (&json!("alreadyExists"), &json!(copy))
    );
    let same = json!({ "accountId": to, "fromAccountId": to, "create": {} });
    assert_eq!(setup.refused(&bob, "Task/copy", same).await, "invalidArguments");

    let both = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VEVENT\r\nUID:e\r\nDTSTAMP:20261101T080000Z\r\n\
        DTSTART:20261105T080000Z\r\nSUMMARY:Event\r\nEND:VEVENT\r\nBEGIN:VTODO\r\nUID:t\r\nDTSTAMP:20261101T080000Z\r\n\
        SUMMARY:Task\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
    let upload = async |text: &str| {
        let bytes = bytes::Bytes::copy_from_slice(text.as_bytes());
        setup.jmap.upload_bytes(&bob, &to, "text/calendar", bytes).await.unwrap()["blobId"].as_str().unwrap().to_owned()
    };
    let (blob, wrong) = (upload(both).await, upload("no calendar").await);
    let args = json!({ "accountId": to, "blobIds": [blob, wrong, "u-none"], "properties": ["title", "baseTaskId"] });
    let parsed = setup.one(&bob, "Task/parse", args.clone()).await;
    assert_eq!(parsed["parsed"], json!({ &blob: [{ "title": "Task", "baseTaskId": null }] }), "{parsed}");
    assert_eq!((&parsed["notParsable"], &parsed["notFound"]), (&json!([wrong]), &json!(["u-none"])));
    let parsed = setup.one(&bob, "CalendarEvent/parse", json!({ "accountId": to, "blobIds": [blob] })).await;
    assert_eq!(parsed["parsed"][&blob].as_array().unwrap().len(), 1, "{parsed}");
    assert_eq!(parsed["parsed"][&blob][0]["title"], "Event");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_login_for_tasks_reaches_nothing_else(pool: PgPool) {
    let setup = setup(pool).await;
    let (whole, bob) = (setup.caller("alice").await, setup.caller("bob").await);
    let account = whole.account.to_string();
    let alice = Caller { tasks_only: true, mail: false, files: false, shared_files: false, ..whole.clone() };
    // Bob shares a calendar, which it does not hear of.
    let calendars = setup.one(&bob, "Calendar/get", json!({ "accountId": bob.account.to_string() })).await;
    let calendar = calendars["list"][0]["id"].as_str().unwrap().to_owned();
    let rights = json!({ "mayReadFreeBusy": true, "mayReadItems": true });
    let share = json!({ "accountId": bob.account.to_string(), "update": { &calendar: { format!("shareWith/{account}"): rights } } });
    let set = setup.one(&bob, "Calendar/set", share).await;
    assert!(set["notUpdated"].is_null(), "{set}");

    let session = setup.jmap.session(&alice, "https://login.firma.example").await.unwrap();
    let mut capabilities: Vec<&str> = session["capabilities"].as_object().unwrap().keys().map(String::as_str).collect();
    capabilities.sort_unstable();
    let allowed = [
        kernoid_jmap::UPLOAD_SESSIONS,
        "urn:ietf:params:jmap:blob",
        "urn:ietf:params:jmap:core",
        "urn:ietf:params:jmap:principals",
        "urn:ietf:params:jmap:tasks",
        "urn:ietf:params:jmap:tasks:parse",
        "urn:ietf:params:jmap:websocket",
    ];
    assert_eq!(capabilities, allowed);
    let accounts = session["accounts"].as_object().unwrap();
    assert_eq!(accounts.keys().collect::<Vec<_>>(), [&account], "{session}");
    assert!(
        accounts[&account]["accountCapabilities"]
            .as_object()
            .unwrap()
            .keys()
            .all(|one| allowed.contains(&one.as_str()))
    );

    setup.task(&alice, json!({ "title": "Paint" })).await;
    // Every method there is but those of the list.
    let source = include_str!("../src/request.rs");
    let methods: Vec<&str> = source
        .split('"')
        .filter(|name| {
            name.split_once('/').is_some_and(|(kind, verb)| {
                kind.starts_with(|c: char| c.is_ascii_uppercase())
                    && [kind, verb]
                        .iter()
                        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()))
            })
        })
        .collect();
    assert!(methods.len() > 80, "{methods:?}");
    let (mut open, mut closed) = (0, 0);
    for method in methods {
        let kind = method.split('/').next().unwrap();
        if ["Task", "TaskList", "TaskNotification", "Principal", "PushSubscription", "Blob", "UploadSession", "Core"]
            .contains(&kind)
        {
            open += 1;
            continue;
        }
        closed += 1;
        let refused = setup.refused(&alice, method, json!({ "accountId": account, "ids": [] })).await;
        assert_eq!(refused, "accountNotSupportedByMethod", "{method}");
    }
    assert!(open > 15 && closed > 50, "{open} {closed}");
    let shared = json!({ "accountId": bob.account.to_string() });
    assert_eq!(setup.refused(&alice, "TaskList/get", shared.clone()).await, "accountNotFound");
    assert_eq!(setup.refused(&whole, "TaskList/get", shared).await, "accountNotSupportedByMethod");
    let change = setup.states(&alice).await;
    assert_eq!(change["changed"].as_object().unwrap().len(), 1, "{change}");
    let types: Vec<&String> = change["changed"][&account].as_object().unwrap().keys().collect();
    assert_eq!(types, ["Task", "TaskList", "TaskNotification"]);

    let upload = setup.jmap.upload_bytes(&alice, &account, "text/plain", "x".into()).await.unwrap();
    let blob = upload["blobId"].as_str().unwrap();
    assert!(setup.jmap.download(&alice, &account, blob, None).await.is_ok());
    for blob in [format!("m-{}", Uuid::now_v7()), format!("f-{}", Uuid::now_v7())] {
        assert!(setup.jmap.download(&alice, &account, &blob, None).await.is_err());
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_encrypted_list_keeps_what_the_apps_encrypted(pool: PgPool) {
    use kernoid_codec::base64::STANDARD;
    use kernoid_crypt::openpgp::{Kind, SecretKey, message};

    let setup = setup(pool).await;
    let (alice, bob) = (setup.caller("alice").await, setup.caller("bob").await);
    let id = alice.account.to_string();
    let own = SecretKey::generate(Kind::Pqc, &["alice@firma.example"]).unwrap();
    let key = SecretKey::generate(Kind::Pqc, &["tasks@vault.invalid"]).unwrap();
    let wrapped = message::encrypt(key.export().unwrap().as_bytes(), &[&own.public()], None, false).unwrap();
    let public = STANDARD.encode(key.public().to_bytes().unwrap());
    let encrypted = json!({ "publicKey": public, "sealed": STANDARD.encode(&wrapped) });
    // Keys that cannot be read, or something beside them: nothing is made, of any kind.
    let lists = async |kind: &str| {
        let got = setup.one(&alice, &format!("{kind}/get"), json!({ "accountId": id })).await;
        got["list"].as_array().unwrap().len()
    };
    for kind in ["TaskList", "Calendar"] {
        let before = lists(kind).await;
        for keys in [
            json!({ "publicKey": public, "sealed": STANDARD.encode(&wrapped), "colour": "red" }),
            json!({ "publicKey": public, "sealed": 1 }),
            json!({ "publicKey": public }),
            json!("yes"),
        ] {
            let create = json!({ "l": { "name": "Private", "kernoid:newEncrypted": keys } });
            let set = setup.one(&alice, &format!("{kind}/set"), json!({ "accountId": id, "create": create })).await;
            let refused = &set["notCreated"]["l"];
            assert_eq!(refused["type"], "invalidProperties", "{kind}: {set}");
            assert_eq!(refused["properties"], json!(["kernoid:newEncrypted"]), "{kind}: {set}");
        }
        assert_eq!(lists(kind).await, before);
    }
    let create = json!({ "l": { "name": "Private", "kernoid:newEncrypted": encrypted } });
    let made = setup.one(&alice, "TaskList/set", json!({ "accountId": id, "create": create })).await;
    let list = made["created"]["l"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_owned();
    let got = setup.one(&alice, "TaskList/get", json!({ "accountId": id, "ids": [list] })).await;
    assert_eq!(got["list"][0]["kernoid:collectionKey"], public);

    // The server takes no plain task for it, and shows none of what is in it.
    let create = json!({ "t": { "title": "Leak", "taskListIds": { &list: true } } });
    let plain = setup.one(&alice, "Task/set", json!({ "accountId": id, "create": create })).await;
    assert!(plain["notCreated"]["t"].is_object(), "{plain}");
    let task = br#"{"@type":"Task","title":"See the doctor"}"#;
    let sealed = STANDARD.encode(message::encrypt(task, &[&key.public()], Some(&own), false).unwrap());
    let args = json!({ "accountId": id, "collectionId": list, "create": { "i": { "data": sealed } } });
    let set = setup.one(&alice, "SealedItem/set", args).await;
    assert!(set["created"]["i"]["id"].is_string(), "{set}");
    let items = setup.one(&alice, "SealedItem/get", json!({ "accountId": id, "collectionId": list })).await;
    assert_eq!(items["list"][0]["data"], sealed);
    assert_eq!(setup.query(&alice, &alice, json!({ "filter": { "inTaskList": list } })).await, Vec::<String>::new());
    let all = setup.one(&alice, "Task/get", json!({ "accountId": id })).await;
    assert_eq!(all["list"], json!([]));

    // Shared, others find it by its key, too.
    assert!(setup.share(&alice, &list, &bob, read()).await["notUpdated"].get(&list).is_none());
    let theirs = setup.one(&bob, "TaskList/get", json!({ "accountId": id, "ids": [list] })).await;
    assert_eq!(theirs["list"][0]["kernoid:collectionKey"], public);
    let args = json!({ "accountId": id, "destroy": [list], "onDestroyRemoveTasks": true });
    assert_eq!(setup.one(&alice, "TaskList/set", args).await["destroyed"], json!([list]));
}

/// Two devices change one task at the same moment, again and again (KPR 0004, 8.2): nothing of either is lost.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn changes_at_the_same_moment_are_all_kept(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, bob) = (setup.caller("alice").await, setup.caller("bob").await);
    let list = setup.list(&alice).await;
    let shared = setup.share(&alice, &list, &bob, write()).await;
    assert_eq!(shared["notUpdated"], Value::Null, "{shared}");

    // Different properties, by the owner and by a guest, who also has something of their own.
    for round in 0..4 {
        let id = setup.task(&alice, json!({ "title": "a" })).await;
        let patches = [
            (&alice, json!({ "title": format!("round {round}") })),
            (&bob, json!({ "description": "by bob" })),
            (&alice, json!({ "priority": 3 })),
            (&bob, json!({ "keywords": { "bobs": true } })),
            (&alice, json!({ "keywords": { "alices": true } })),
            (&bob, json!({ "percentComplete": 40 })),
            (&alice, json!({ "due": "2027-05-01T09:00:00", "timeZone": "Etc/UTC" })),
            (&bob, json!({ "color": "red" })),
        ];
        let changes = patches.iter().map(|(who, patch)| setup.update(who, &alice, &id, patch.clone()));
        for change in join_all(changes).await {
            change.unwrap();
        }
        let (hers, his) = (setup.get(&alice, &alice, &id).await, setup.get(&bob, &alice, &id).await);
        assert_eq!(hers["title"], format!("round {round}"), "{hers}");
        assert_eq!(hers["description"], "by bob", "{hers}");
        assert_eq!(hers["priority"], 3, "{hers}");
        assert_eq!(hers["percentComplete"], 40, "{hers}");
        assert_eq!(hers["due"], "2027-05-01T09:00:00", "{hers}");
        assert_eq!(hers["keywords"], json!({ "alices": true }), "{hers}");
        assert_eq!(his["keywords"], json!({ "bobs": true }), "{his}");
        assert_eq!(his["color"], "red", "{his}");
    }

    // The same property: one of the two, and every change was a success.
    let id = setup.task(&alice, json!({ "title": "a" })).await;
    let titles = ["one", "two", "three", "four"];
    let changes = titles.iter().map(|title| setup.update(&alice, &alice, &id, json!({ "title": title })));
    assert!(join_all(changes).await.iter().all(Result::is_ok));
    let title = setup.get(&alice, &alice, &id).await["title"].clone();
    assert!(titles.iter().any(|known| title == *known), "{title}");

    // Different instances of one series, which all lie in its one object.
    let daily = json!({
        "title": "a", "start": "2027-01-01T09:00:00", "timeZone": "Etc/UTC",
        "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "daily", "count": 6 },
    });
    let id = setup.task(&alice, daily).await;
    let query = json!({
        "filter": { "after": "2026-12-31T00:00:00", "before": "2027-02-01T00:00:00" }, "expandRecurrences": true,
    });
    let instances = setup.query(&alice, &alice, query.clone()).await;
    assert_eq!(instances.len(), 6);
    let changes = instances[..5].iter().map(|id| setup.update(&alice, &alice, id, json!({ "progress": "completed" })));
    let destroy = json!({ "accountId": alice.account.to_string(), "destroy": [instances[5]] });
    let (changed, gone, whole) = tokio::join!(
        join_all(changes),
        setup.one(&alice, "Task/set", destroy),
        setup.update(&alice, &alice, &id, json!({ "description": "all" })),
    );
    assert!(changed.iter().all(Result::is_ok), "{changed:?}");
    assert_eq!(gone["destroyed"], json!([instances[5]]), "{gone}");
    whole.unwrap();
    assert_eq!(setup.query(&alice, &alice, query).await.len(), 5);
    for id in &instances[..5] {
        let instance = setup.get(&alice, &alice, id).await;
        assert_eq!((&instance["progress"], &instance["description"]), (&json!("completed"), &json!("all")));
    }
}

/// A task that goes while it is changed (KPR 0004, 8.2): it is gone, and the change says so or came before.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_task_destroyed_while_it_is_changed_is_gone(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    for _ in 0..6 {
        let id = setup.task(&alice, json!({ "title": "a" })).await;
        let destroy = json!({ "accountId": alice.account.to_string(), "destroy": [id] });
        let changes = ["b", "c", "d"].map(|title| setup.update(&alice, &alice, &id, json!({ "title": title })));
        let (changed, gone) = tokio::join!(join_all(changes), setup.one(&alice, "Task/set", destroy));
        assert_eq!(gone["destroyed"], json!([id]), "{gone}");
        for error in changed.into_iter().filter_map(Result::err) {
            assert_eq!(error["type"], "notFound", "{error}");
        }
        assert_eq!(setup.get(&alice, &alice, &id).await, Value::Null);
    }
}

/// A change and a move to another list in one patch: both, or neither.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_change_with_a_move_is_one(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();
    let made =
        setup.one(&alice, "TaskList/set", json!({ "accountId": account, "create": { "l": { "name": "l" } } })).await;
    let other = made["created"]["l"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_owned();
    let id = setup.task(&alice, json!({ "title": "a" })).await;
    let changes = [
        json!({ "title": "b", "taskListIds": { &other: true } }),
        json!({ "description": "d" }),
        json!({ "priority": 1 }),
    ];
    let changes = changes.map(|patch| setup.update(&alice, &alice, &id, patch));
    for change in join_all(changes).await {
        change.unwrap();
    }
    let task = setup.get(&alice, &alice, &id).await;
    assert_eq!(task["taskListIds"], json!({ &other: true }), "{task}");
    assert_eq!((&task["title"], &task["description"], &task["priority"]), (&json!("b"), &json!("d"), &json!(1)));
}

/// A hold in the tenant of `account`, as an administrator sets it (KPR 0020, 5.3).
async fn hold(pool: &PgPool, account: Uuid, covers: &str, id: &str) {
    let set = sqlx::query!(
        "INSERT INTO privacy_holds (id, instance_id, owner, covers_type, covers_id, reason, set_by, set_at)
         SELECT gen_random_uuid(), t.instance_id, t.id, $2, $3, 'a dispute', 'test', now()
         FROM accounts a JOIN tenants t ON t.id = a.tenant_id WHERE a.id = $1",
        account,
        covers,
        id,
    );
    assert_eq!(set.execute(pool).await.unwrap().rows_affected(), 1);
}

async fn lift(pool: &PgPool) {
    sqlx::query!("UPDATE privacy_holds SET lifted_at = now()").execute(pool).await.unwrap();
}

/// The refusal of the one thing a `/set` was to destroy: its kind, and no more said than that a hold is in force.
fn held(answer: &Value, id: &str) {
    let refusal = &answer["notDestroyed"][id];
    assert_eq!(refusal["type"], "forbidden", "{answer}");
    let text = refusal["description"].as_str().unwrap();
    assert!(text.contains("a hold is in force") && !text.contains("dispute"), "{text}");
}

/// Tasks and their lists, events, and contacts (KPR 0020, 5.3).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_hold_keeps_entries(pool: PgPool) {
    let setup = setup(pool.clone()).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();
    let created = setup
        .one(&alice, "TaskList/set", json!({ "accountId": account, "create": { "l": { "name": "Cases" } } }))
        .await;
    let list = created["created"]["l"]["id"].as_str().unwrap_or_else(|| panic!("{created}")).to_owned();
    let task = setup.task(&alice, json!({ "taskListIds": { &list: true }, "title": "Case" })).await;
    let books = setup.one(&alice, "AddressBook/get", json!({ "accountId": account })).await;
    let book = books["list"][0]["id"].as_str().unwrap_or_else(|| panic!("{books}")).to_owned();
    let card =
        json!({ "@type": "Card", "version": "1.0", "name": { "full": "Dora" }, "addressBookIds": { book: true } });
    let made = setup.one(&alice, "ContactCard/set", json!({ "accountId": account, "create": { "c": card } })).await;
    let card = made["created"]["c"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_owned();
    let destroy_card = json!({ "accountId": account, "destroy": [card] });
    hold(&pool, alice.account, "object", &card).await;
    held(&setup.one(&alice, "ContactCard/set", destroy_card.clone()).await, &card);
    lift(&pool).await;
    assert_eq!(setup.one(&alice, "ContactCard/set", destroy_card).await["destroyed"], json!([card]));
    hold(&pool, alice.account, "kind", "calendars").await;
    let destroy = |id: &str| json!({ "accountId": account, "destroy": [id], "onDestroyRemoveTasks": true });
    held(&setup.one(&alice, "Task/set", destroy(&task)).await, &task);
    held(&setup.one(&alice, "TaskList/set", destroy(&list)).await, &list);
    lift(&pool).await;
    assert_eq!(setup.one(&alice, "Task/set", destroy(&task)).await["destroyed"], json!([task]));
}
