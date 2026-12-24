// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP for Contacts and Calendars against PostgreSQL; set `DATABASE_URL` as for the other crates' tests.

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
const USING: [&str; 3] =
    ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:calendars", "urn:ietf:params:jmap:contacts"];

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
    groupware: Groupware,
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
    let groupware = Groupware::new(mail.clone(), keys);
    let jmap = Jmap::new(mail, 1_000_000, jiff::SignedDuration::from_hours(24 * 5)).with_groupware(groupware.clone());
    Setup { identity, jmap, groupware, tenant }
}

impl Setup {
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
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn contacts_through_jmap(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();

    let session = setup.jmap.session(&alice, "https://login.firma.example").await.unwrap();
    assert!(session["accounts"][&account]["accountCapabilities"]["urn:ietf:params:jmap:contacts"].is_object());
    assert_eq!(session["primaryAccounts"]["urn:ietf:params:jmap:calendars"], account);

    let books = setup.one(&alice, "AddressBook/get", json!({ "accountId": account })).await;
    assert_eq!(books["list"][0]["isDefault"], true);
    let state = books["state"].as_str().unwrap().to_owned();

    let created = setup
        .one(
            &alice,
            "ContactCard/set",
            json!({ "accountId": account, "create": { "c1": {
                "@type": "Card", "version": "1.0",
                "name": { "full": "Carol Example" },
                "emails": { "e1": { "address": "carol@example.org" } }
            } } }),
        )
        .await;
    let id = created["created"]["c1"]["id"].as_str().unwrap().to_owned();

    let found =
        setup.one(&alice, "ContactCard/query", json!({ "accountId": account, "filter": { "email": "carol@" } })).await;
    assert_eq!(found["ids"], json!([id]));

    setup
        .one(&alice, "ContactCard/set", json!({ "accountId": account, "update": { &id: { "name/full": "Carol E." } } }))
        .await;
    let got = setup.one(&alice, "ContactCard/get", json!({ "accountId": account, "ids": [id] })).await;
    assert_eq!(got["list"][0]["name"]["full"], "Carol E.", "{got}");
    assert!(got["list"][0]["addressBookIds"].is_object());

    let changes = setup.one(&alice, "ContactCard/changes", json!({ "accountId": account, "sinceState": state })).await;
    assert_eq!(changes["created"], json!([id]));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn calendars_through_jmap(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();

    let calendars = setup.one(&alice, "Calendar/get", json!({ "accountId": account })).await;
    let calendar = calendars["list"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(calendars["list"][0]["myRights"]["mayAdmin"], true);

    let created = setup
        .one(
            &alice,
            "CalendarEvent/set",
            json!({ "accountId": account, "create": { "e1": {
                "@type": "Event", "title": "Standup",
                "calendarIds": { &calendar: true },
                "start": "2026-11-02T09:00:00", "timeZone": "Europe/Berlin", "duration": "PT15M",
                "recurrenceRule": { "frequency": "daily", "count": 5 }
            } } }),
        )
        .await;
    let id = created["created"]["e1"]["id"].as_str().unwrap_or_else(|| panic!("{created}")).to_owned();

    // Expanded: three instances in the window, in order; the second as an object of its own.
    let found = setup
        .one(
            &alice,
            "CalendarEvent/query",
            json!({ "accountId": account, "expandRecurrences": true,
                    "filter": { "after": "2026-11-03T00:00:00Z", "before": "2026-11-06T00:00:00Z" } }),
        )
        .await;
    let ids = found["ids"].as_array().unwrap().clone();
    assert_eq!(ids.len(), 3, "{found}");
    let instance = setup.one(&alice, "CalendarEvent/get", json!({ "accountId": account, "ids": [ids[1]] })).await;
    let object = &instance["list"][0];
    assert_eq!(object["baseEventId"], id);
    assert_eq!(object["recurrenceId"], "2026-11-04T09:00:00");
    assert_eq!(object["utcStart"], "2026-11-04T08:00:00Z", "{object}");
    assert!(object.get("recurrenceRule").is_none());

    // Not expanded: the event once; text search.
    let found = setup
        .one(&alice, "CalendarEvent/query", json!({ "accountId": account, "filter": { "text": "standup" } }))
        .await;
    assert_eq!(found["ids"], json!([id]));

    setup
        .one(&alice, "CalendarEvent/set", json!({ "accountId": account, "update": { &id: { "title": "Daily" } } }))
        .await;
    let got = setup.one(&alice, "CalendarEvent/get", json!({ "accountId": account, "ids": [id] })).await;
    assert_eq!(got["list"][0]["title"], "Daily", "{got}");
    assert_eq!(got["list"][0]["utcStart"], "2026-11-02T08:00:00Z");

    let identities = setup.one(&alice, "ParticipantIdentity/get", json!({ "accountId": account })).await;
    assert_eq!(identities["list"][0]["calendarAddress"], "mailto:alice@firma.example");

    // A single event stays itself when expanded; a start that is not a LocalDateTime is refused, not dropped.
    let calendar = setup.one(&alice, "Calendar/get", json!({ "accountId": account })).await["list"][0]["id"].clone();
    let made = setup
        .one(
            &alice,
            "CalendarEvent/set",
            json!({ "accountId": account, "create": {
                "once": { "@type": "Event", "title": "Once", "calendarIds": { calendar.as_str().unwrap(): true },
                          "start": "2026-11-05T15:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H" },
                "bad": { "@type": "Event", "title": "Holiday", "calendarIds": { calendar.as_str().unwrap(): true },
                         "start": "2026-11-05", "showWithoutTime": true, "duration": "P1D" },
            } }),
        )
        .await;
    let once = made["created"]["once"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_owned();
    assert_eq!(made["notCreated"]["bad"]["type"], "invalidProperties", "{made}");
    let found = setup
        .one(
            &alice,
            "CalendarEvent/query",
            json!({ "accountId": account, "expandRecurrences": true,
                    "filter": { "after": "2026-11-05T00:00:00Z", "before": "2026-11-06T00:00:00Z" } }),
        )
        .await;
    assert!(found["ids"].as_array().unwrap().contains(&json!(once)), "{found}");

    let gone = setup.one(&alice, "CalendarEvent/set", json!({ "accountId": account, "destroy": [id] })).await;
    assert_eq!(gone["destroyed"], json!([id]));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn single_instances_of_a_series_change_through_overrides(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();
    let calendars = setup.one(&alice, "Calendar/get", json!({ "accountId": account })).await;
    let calendar = calendars["list"][0]["id"].as_str().unwrap().to_owned();
    let created = setup
        .one(
            &alice,
            "CalendarEvent/set",
            json!({ "accountId": account, "create": { "s": {
                "@type": "Event", "title": "Weekly",
                "calendarIds": { &calendar: true },
                "start": "2026-11-02T10:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H",
                "recurrenceRule": { "frequency": "weekly", "count": 4 }
            } } }),
        )
        .await;
    let id = created["created"]["s"]["id"].as_str().unwrap().to_owned();

    // One instance moved and renamed, one left out (RFC 8984, 4.3.5).
    let overrides = json!({
        "2026-11-09T10:00:00": { "title": "Moved", "start": "2026-11-10T11:00:00" },
        "2026-11-16T10:00:00": { "excluded": true },
    });
    let updated = setup
        .one(
            &alice,
            "CalendarEvent/set",
            json!({ "accountId": account, "update": { &id: { "recurrenceOverrides": overrides } } }),
        )
        .await;
    assert_eq!(updated["notUpdated"], Value::Null, "{updated}");
    let found = setup
        .one(
            &alice,
            "CalendarEvent/query",
            json!({ "accountId": account, "expandRecurrences": true,
                    "filter": { "after": "2026-11-01T00:00:00Z", "before": "2026-12-01T00:00:00Z" } }),
        )
        .await;
    let got = setup
        .one(
            &alice,
            "CalendarEvent/get",
            json!({ "accountId": account, "ids": found["ids"],
                    "properties": ["title", "start", "recurrenceId", "utcStart", "utcEnd"] }),
        )
        .await;
    // A moved instance lasts as long as the others.
    assert_eq!(got["list"][1]["utcStart"], "2026-11-10T10:00:00Z", "{got}");
    assert_eq!(got["list"][1]["utcEnd"], "2026-11-10T11:00:00Z", "{got}");
    let instances: Vec<(String, String, String)> = got["list"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| {
            let text = |key: &str| event[key].as_str().unwrap_or_default().to_owned();
            (text("title"), text("start"), text("recurrenceId"))
        })
        .collect();
    let expected = [
        ("Weekly", "2026-11-02T10:00:00", "2026-11-02T10:00:00"),
        ("Moved", "2026-11-10T11:00:00", "2026-11-09T10:00:00"),
        ("Weekly", "2026-11-23T10:00:00", "2026-11-23T10:00:00"),
    ];
    let expected: Vec<(String, String, String)> =
        expected.iter().map(|(a, b, c)| ((*a).into(), (*b).into(), (*c).into())).collect();
    assert_eq!(instances, expected);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_first_instance_of_an_endless_series_changes_and_goes_alone(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();
    let calendars = setup.one(&alice, "Calendar/get", json!({ "accountId": account })).await;
    let calendar = calendars["list"][0]["id"].as_str().unwrap().to_owned();
    let created = setup
        .one(
            &alice,
            "CalendarEvent/set",
            json!({ "accountId": account, "create": { "s": {
                "@type": "Event", "title": "Serie X", "calendarIds": { &calendar: true },
                "start": "2026-11-21T09:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H",
                "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "weekly" }
            } } }),
        )
        .await;
    let id = created["created"]["s"]["id"].as_str().unwrap().to_owned();
    let titles = |overrides: Value| {
        let setup = &setup;
        let alice = &alice;
        let account = account.clone();
        let id = id.clone();
        async move {
            let updated = setup
                .one(
                    alice,
                    "CalendarEvent/set",
                    json!({ "accountId": account, "update": { &id: { "recurrenceOverrides": overrides } } }),
                )
                .await;
            assert_eq!(updated["notUpdated"], Value::Null, "{updated}");
            let found = setup
                .one(
                    alice,
                    "CalendarEvent/query",
                    json!({ "accountId": account, "expandRecurrences": true,
                            "filter": { "after": "2026-11-21T00:00:00Z", "before": "2026-12-06T00:00:00Z" } }),
                )
                .await;
            let got = setup
                .one(
                    alice,
                    "CalendarEvent/get",
                    json!({ "accountId": account, "ids": found["ids"], "properties": ["title", "start"] }),
                )
                .await;
            got["list"]
                .as_array()
                .unwrap()
                .iter()
                .map(|event| (event["title"].as_str().unwrap().to_owned(), event["start"].as_str().unwrap().to_owned()))
                .collect::<Vec<_>>()
        }
    };
    // The first instance changed – as the apps send it, with the start it keeps.
    let changed = titles(json!({ "2026-11-21T09:00:00": {
        "title": "Serie X einmal", "start": "2026-11-21T09:00:00", "duration": "PT1H", "showWithoutTime": false,
        "description": "", "locations": null } }))
    .await;
    let expected = |first: &str| {
        vec![
            (first.to_owned(), "2026-11-21T09:00:00".to_owned()),
            ("Serie X".to_owned(), "2026-11-28T09:00:00".to_owned()),
            ("Serie X".to_owned(), "2026-12-05T09:00:00".to_owned()),
        ]
    };
    assert_eq!(changed, expected("Serie X einmal"));
    // The first instance deleted alone.
    let left = titles(json!({ "2026-11-21T09:00:00": { "excluded": true } })).await;
    assert_eq!(left, expected("")[1..].to_vec());
    // The whole series.
    let gone = setup.one(&alice, "CalendarEvent/set", json!({ "accountId": account, "destroy": [id] })).await;
    assert_eq!(gone["destroyed"], json!([id]));
    let found = setup
        .one(
            &alice,
            "CalendarEvent/query",
            json!({ "accountId": account, "expandRecurrences": true,
                    "filter": { "after": "2026-11-21T00:00:00Z", "before": "2026-12-06T00:00:00Z" } }),
        )
        .await;
    assert_eq!(found["ids"], json!([]));
}

/// KPR 0004, 9.1 over JMAP: `private` and `secret` events of a shared calendar.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn private_and_secret_events_stay_the_owners(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let bob = setup.caller("bob").await;
    let account = alice.account.to_string();
    let calendars = setup.one(&alice, "Calendar/get", json!({ "accountId": account })).await;
    let calendar = calendars["list"][0]["id"].as_str().unwrap().to_owned();
    let hidden = |privacy: &str, start: &str| {
        json!({
            "@type": "Event", "calendarIds": { &calendar: true }, "privacy": privacy, "start": start,
            "timeZone": "Europe/Berlin", "duration": "PT1H", "title": "Surgery", "description": "Bring the papers",
            "keywords": { "health": true }, "priority": 1, "color": "red",
            "locations": { "1": { "@type": "Location", "name": "Clinic" } },
            "alerts": { "1": { "@type": "Alert", "trigger": { "@type": "OffsetTrigger", "offset": "-PT5M" } } },
        })
    };
    let made = setup
        .one(
            &alice,
            "CalendarEvent/set",
            json!({ "accountId": account, "create": {
                "private": hidden("private", "2026-11-10T10:00:00"),
                "secret": hidden("secret", "2026-11-10T14:00:00"),
                // A value kernoid does not know counts as private (RFC 8984, 4.4.3).
                "odd": hidden("example.com:friends", "2026-11-10T16:00:00"),
            } }),
        )
        .await;
    let id = |name: &str| made["created"][name]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_owned();
    let (private, secret, odd) = (id("private"), id("secret"), id("odd"));
    let calendar_id = calendar.parse::<Uuid>().unwrap();
    for level in ["read", "admin"] {
        setup
            .identity
            .share_collection(
                alice.account,
                alice.account,
                calendar_id,
                kernoid_accounts::role::Principal::Account(bob.account),
                level,
            )
            .await
            .unwrap();
        let got =
            setup.one(&bob, "CalendarEvent/get", json!({ "accountId": account, "ids": [private, secret, odd] })).await;
        assert_eq!(got["notFound"], json!([secret]), "{got}");
        assert_eq!(got["list"].as_array().unwrap().len(), 2);
        for event in got["list"].as_array().unwrap() {
            let allowed = [
                "@type",
                "uid",
                "privacy",
                "start",
                "duration",
                "timeZone",
                "created",
                "updated",
                "sequence",
                "freeBusyStatus",
                "showWithoutTime",
                "id",
                "calendarIds",
                "isDraft",
                "isOrigin",
                "utcStart",
                "utcEnd",
            ];
            for key in event.as_object().unwrap().keys() {
                assert!(allowed.contains(&key.as_str()), "{key} in {event}");
            }
            assert_eq!(event["privacy"], "private", "{event}");
        }
        let all = setup.one(&bob, "CalendarEvent/get", json!({ "accountId": account })).await;
        assert!(!all.to_string().contains(&secret) && !all.to_string().contains("Surgery"), "{all}");
        // Searches find neither the words nor the event.
        for filter in [json!({ "text": "surgery" }), json!({ "text": "clinic" }), json!({ "title": "surgery" })] {
            let found = setup.one(&bob, "CalendarEvent/query", json!({ "accountId": account, "filter": filter })).await;
            assert_eq!(found["total"], 0, "{found}");
        }
        let found = setup.one(&bob, "CalendarEvent/query", json!({ "accountId": account })).await;
        assert_eq!(found["total"], 2, "{found}");

        let copied = got["list"][0]["uid"].clone();
        let changed = setup
            .one(
                &bob,
                "CalendarEvent/set",
                json!({ "accountId": account, "sendSchedulingMessages": level == "admin",
                        "update": { &private: { "title": "Mine" }, &secret: { "title": "Mine" } } }),
            )
            .await;
        assert_eq!(changed["notUpdated"][&private]["type"], "forbidden", "{changed}");
        assert_eq!(changed["notUpdated"][&secret]["type"], "notFound", "{changed}");
        let gone =
            setup.one(&bob, "CalendarEvent/set", json!({ "accountId": account, "destroy": [private, secret] })).await;
        assert_eq!(gone["notDestroyed"][&private]["type"], "forbidden", "{gone}");
        assert_eq!(gone["notDestroyed"][&secret]["type"], "notFound", "{gone}");
        if level == "admin" {
            let refused = setup
                .one(
                    &bob,
                    "CalendarEvent/set",
                    json!({ "accountId": account, "create": { "x": hidden("private", "2026-11-11T10:00:00") } }),
                )
                .await;
            assert_eq!(refused["notCreated"]["x"]["type"], "invalidProperties", "{refused}");
        }
        assert!(copied.is_string());
    }
    // The owner's are whole.
    let got = setup.one(&alice, "CalendarEvent/get", json!({ "accountId": account, "ids": [private, secret] })).await;
    for event in got["list"].as_array().unwrap() {
        assert_eq!(event["title"], "Surgery");
        assert_eq!(event["description"], "Bring the papers");
        assert!(event["locations"].to_string().contains("Clinic"), "{event}");
    }
    // Changes: a secret event is never told of; one made secret is gone; one shown again is new.
    let state = got["state"].clone();
    let set = async |id: &str, patch: Value| {
        let done =
            setup.one(&alice, "CalendarEvent/set", json!({ "accountId": account, "update": { id: patch } })).await;
        assert_eq!(done["notUpdated"], Value::Null, "{done}");
    };
    let changes = async |since: &Value| {
        setup.one(&bob, "CalendarEvent/changes", json!({ "accountId": account, "sinceState": since })).await
    };
    set(&secret, json!({ "title": "Other" })).await;
    let told = changes(&state).await;
    assert!(!told.to_string().contains(&secret), "{told}");
    set(&private, json!({ "privacy": "secret" })).await;
    let told = changes(&state).await;
    assert_eq!(told["destroyed"], json!([private]), "{told}");
    let state = told["newState"].clone();
    set(&private, json!({ "privacy": "public" })).await;
    let told = changes(&state).await;
    assert_eq!(told["created"], json!([private]), "{told}");
}

/// `maxObjectsInSet` holds for every method that writes (RFC 8620, 5.3), before anything is written.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_set_takes_only_so_many_objects(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();
    let session = setup.jmap.session(&alice, "https://login.firma.example").await.unwrap();
    let most = session["capabilities"]["urn:ietf:params:jmap:core"]["maxObjectsInSet"].as_u64().unwrap() as usize;
    let ids: Vec<String> = (0..=most).map(|_| Uuid::now_v7().to_string()).collect();
    let call = async |name: &str, args: Value| {
        let request = json!({ "using": USING, "methodCalls": [[name, args, "0"]] });
        let response = setup.jmap.api(&alice, request.to_string().as_bytes()).await.unwrap();
        response["methodResponses"][0].clone()
    };
    for kind in [
        "Mailbox",
        "Email",
        "EmailSubmission",
        "Calendar",
        "CalendarEvent",
        "CalendarEventNotification",
        "AddressBook",
        "ContactCard",
        "OpenPgpKey",
        "SealedItem",
        "CollectionKey",
        "VacationResponse",
        "PushSubscription",
    ] {
        let name = format!("{kind}/set");
        let refused = call(&name, json!({ "accountId": account, "destroy": ids })).await;
        assert_eq!(
            (&refused[0], &refused[1]["type"]),
            (&json!("error"), &json!("requestTooLarge")),
            "{name}: {refused}"
        );
    }
    // Together: what is created, changed and destroyed.
    let mixed = json!({
        "accountId": account,
        "create": { "c": { "name": { "full": "One too many" } } },
        "destroy": ids[..most],
    });
    assert_eq!(call("ContactCard/set", mixed).await[1]["type"], "requestTooLarge");
    let cards = setup.one(&alice, "ContactCard/get", json!({ "accountId": account })).await;
    assert_eq!(cards["list"], json!([]));
    // What a submission does to emails afterwards.
    let after = call("EmailSubmission/set", json!({ "accountId": account, "onSuccessDestroyEmail": ids })).await;
    assert_eq!(after[1]["type"], "requestTooLarge");
    // As many as the server says are taken.
    let taken = call("ContactCard/set", json!({ "accountId": account, "destroy": ids[..most] })).await;
    assert_eq!(taken[1]["notDestroyed"].as_object().unwrap().len(), most);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn calendars_and_address_books_are_shared_with_share_with(pool: PgPool) {
    let mut setup = setup(pool).await;
    setup.jmap = setup.jmap.clone().with_identity(setup.identity.clone());
    let (alice, bob, carol) = (setup.caller("alice").await, setup.caller("bob").await, setup.caller("carol").await);
    let account = alice.account.to_string();
    let (bob_id, carol_id) = (bob.account.to_string(), carol.account.to_string());

    for (kind, level) in [
        ("Calendar", json!({ "mayReadFreeBusy": true, "mayReadItems": true })),
        ("AddressBook", json!({ "mayRead": true })),
    ] {
        let (get, set) = (format!("{kind}/get"), format!("{kind}/set"));
        let admin = match kind {
            "Calendar" => json!({
                "mayReadFreeBusy": true, "mayReadItems": true, "mayWriteAll": true, "mayWriteOwn": true,
                "mayUpdatePrivate": true, "mayRSVP": true, "mayAdmin": true,
            }),
            _ => json!({ "mayRead": true, "mayWrite": true, "mayShare": true }),
        };
        let own = setup.one(&alice, &get, json!({ "accountId": account })).await;
        assert_eq!(own["list"][0]["shareWith"], Value::Null);

        // Shared when it is made, and seen by whom it is shared with – who does not see with whom.
        let made = setup
            .one(
                &alice,
                &set,
                json!({ "accountId": account, "create": { "c": { "name": "Team", "shareWith": { &bob_id: level } } } }),
            )
            .await;
        let id = made["created"]["c"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_owned();
        let state = made["newState"].clone();
        let seen = setup.one(&bob, &get, json!({ "accountId": account })).await;
        assert_eq!(seen["list"].as_array().unwrap().len(), 1, "{seen}");
        assert_eq!(seen["list"][0]["id"], id);
        assert_eq!(seen["list"][0]["shareWith"], Value::Null);
        let seen = setup.one(&alice, &get, json!({ "accountId": account, "ids": [id] })).await;
        for (right, may) in level.as_object().unwrap() {
            assert_eq!(&seen["list"][0]["shareWith"][&bob_id][right], may);
        }

        // Bob may read, not share.
        let patch = |key: String, value: Value| json!({ "accountId": account, "update": { &id: { key: value } } });
        let refused = setup.one(&bob, &set, patch(format!("shareWith/{carol_id}"), level.clone())).await;
        assert_eq!(refused["notUpdated"][&id]["type"], "forbidden", "{refused}");

        // One principal at a time; the change is one of the collection.
        let shared = setup.one(&alice, &set, patch(format!("shareWith/{carol_id}"), admin)).await;
        assert!(shared["updated"].get(&id).is_some(), "{shared}");
        let changes =
            setup.one(&alice, &format!("{kind}/changes"), json!({ "accountId": account, "sinceState": state })).await;
        assert_eq!(changes["updated"], json!([id]));

        // Who administers it shares it on, and sees with whom it is shared.
        let ended = setup.one(&carol, &set, patch(format!("shareWith/{bob_id}"), Value::Null)).await;
        assert!(ended["updated"].get(&id).is_some(), "{ended}");
        let seen = setup.one(&carol, &get, json!({ "accountId": account, "ids": [id] })).await;
        assert!(seen["list"][0]["shareWith"].get(&bob_id).is_none(), "{seen}");
        assert!(seen["list"][0]["shareWith"].get(&carol_id).is_some(), "{seen}");

        // Refused as a whole, and nothing is written.
        for wrong in [
            json!({ &account: level }),
            json!({ "not-an-id": level }),
            json!({ Uuid::nil().to_string(): level }),
            json!({ &bob_id: { "mayFly": true } }),
            json!({ &bob_id: level, &carol_id: { "mayDelete": true } }),
            json!("everybody"),
        ] {
            let refused = setup.one(&alice, &set, patch("shareWith".into(), wrong.clone())).await;
            assert_eq!(refused["notUpdated"][&id]["type"], "invalidProperties", "{wrong}: {refused}");
        }
        let seen = setup.one(&alice, &get, json!({ "accountId": account, "ids": [id] })).await;
        assert_eq!(seen["list"][0]["shareWith"].as_object().unwrap().len(), 1, "{seen}");

        // `null` ends all of it.
        setup.one(&alice, &set, patch("shareWith".into(), Value::Null)).await;
        let seen = setup.one(&alice, &get, json!({ "accountId": account, "ids": [id] })).await;
        assert_eq!(seen["list"][0]["shareWith"], Value::Null);
        assert!(
            setup.jmap.session(&carol, "https://login.firma.example").await.unwrap()["accounts"]
                .get(&account)
                .is_none()
        );
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn instances_are_named_by_what_a_jmap_id_may_hold(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();
    let made = setup
        .one(
            &alice,
            "CalendarEvent/set",
            json!({ "accountId": account, "create": { "e": {
                "@type": "Event", "title": "Standup", "start": "2026-11-02T09:00:00", "timeZone": "Europe/Berlin",
                "duration": "PT15M", "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "daily", "count": 5 },
            } } }),
        )
        .await;
    let base = made["created"]["e"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_owned();
    let query = json!({
        "accountId": account, "expandRecurrences": true,
        "filter": { "after": "2026-11-02T00:00:00Z", "before": "2026-11-09T00:00:00Z" },
    });
    let ids = setup.one(&alice, "CalendarEvent/query", query.clone()).await["ids"].clone();
    let ids: Vec<String> = serde_json::from_value(ids).unwrap();
    assert_eq!(ids.len(), 5);
    assert_eq!(ids[1], format!("{base}_20261103T090000"));
    assert!(ids.iter().flat_map(|id| id.bytes()).all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));

    // Moved, the instance keeps its id.
    let patch = json!({ "recurrenceOverrides": { "2026-11-03T09:00:00": { "start": "2026-11-03T14:00:00" } } });
    let moved =
        setup.one(&alice, "CalendarEvent/set", json!({ "accountId": account, "update": { &base: patch } })).await;
    assert!(moved["updated"].get(&base).is_some(), "{moved}");
    let again: Vec<String> =
        serde_json::from_value(setup.one(&alice, "CalendarEvent/query", query).await["ids"].clone()).unwrap();
    assert!(again.contains(&ids[1]), "{again:?}");
    let got = setup.one(&alice, "CalendarEvent/get", json!({ "accountId": account, "ids": [ids[1]] })).await;
    assert_eq!(got["list"][0]["start"], "2026-11-03T14:00:00", "{got}");
    assert_eq!(got["list"][0]["recurrenceId"], "2026-11-03T09:00:00");

    // What the series does not have is not found; an instance is changed through its event.
    let (third, never) = (format!("{base}_20261104T090000"), format!("{base}_20261120T090000"));
    let got = json!({ "accountId": account, "ids": [third, never] });
    let got = setup.one(&alice, "CalendarEvent/get", got).await;
    assert_eq!(got["list"][0]["id"], third, "{got}");
    assert_eq!(got["list"][0]["start"], "2026-11-04T09:00:00");
    assert_eq!(got["notFound"], json!([never]));
    let gone = json!({ "accountId": account, "destroy": [&ids[2]], "update": { &ids[2]: { "title": "x" } } });
    let gone = setup.one(&alice, "CalendarEvent/set", gone).await;
    assert_eq!(gone["notDestroyed"][&ids[2]]["type"], "forbidden", "{gone}");
    assert_eq!(gone["notUpdated"][&ids[2]]["type"], "forbidden");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn queries_refuse_what_they_cannot_do_and_sets_answer_alike(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();
    let error = async |name: &str, args: Value| {
        let mut args = args;
        args["accountId"] = json!(account);
        let request = json!({ "using": USING, "methodCalls": [[name, args, "0"]] });
        let response = setup.jmap.api(&alice, request.to_string().as_bytes()).await.unwrap();
        let entry = &response["methodResponses"][0];
        assert_eq!(entry[0], "error", "{name}: {entry}");
        entry[1]["type"].as_str().unwrap().to_owned()
    };
    for kind in ["ContactCard", "CalendarEvent"] {
        let (query, set, get) = (format!("{kind}/query"), format!("{kind}/set"), format!("{kind}/get"));
        assert_eq!(error(&query, json!({ "filter": { "colour": "red" } })).await, "unsupportedFilter");
        assert_eq!(error(&query, json!({ "filter": [] })).await, "invalidArguments");
        assert_eq!(error(&query, json!({ "sort": [{ "property": "colour" }] })).await, "unsupportedSort");
        assert_eq!(error(&query, json!({ "anchor": "nothing" })).await, "anchorNotFound");
        assert_eq!(error(&set, json!({ "create": [] })).await, "invalidArguments");
        assert_eq!(error(&set, json!({ "ifInState": "0", "destroy": [] })).await, "stateMismatch");
        assert_eq!(error(&get, json!({ "ids": "all" })).await, "invalidArguments");
        // What did not happen is null, not empty.
        let done =
            setup.one(&alice, &set, json!({ "accountId": account, "update": { "x": 1 }, "destroy": ["y"] })).await;
        assert_eq!(done["notUpdated"]["x"]["type"], "invalidPatch", "{done}");
        assert_eq!(done["notDestroyed"]["y"]["type"], "notFound");
        for member in ["created", "updated", "destroyed", "notCreated"] {
            assert_eq!(done[member], Value::Null, "{member}");
        }
    }

    // Conditions together, a page from the end, and a creation id in a later call.
    let card = |name: &str| json!({ "@type": "Card", "version": "1.0", "name": { "full": name } });
    let request = json!({ "using": USING, "methodCalls": [
        ["ContactCard/set", { "accountId": account, "create": { "a": card("Ada"), "b": card("Bea"), "c": card("Cleo") } }, "0"],
        ["ContactCard/get", { "accountId": account, "ids": ["#a", "#a", "#nobody"], "properties": ["name"] }, "1"],
        ["ContactCard/query", { "accountId": account, "calculateTotal": true, "position": -1, "filter": {
            "operator": "NOT", "conditions": [{ "text": "ada" }] } }, "2"],
    ] });
    let response = setup.jmap.api(&alice, request.to_string().as_bytes()).await.unwrap();
    let (made, got, found) =
        (&response["methodResponses"][0][1], &response["methodResponses"][1][1], &response["methodResponses"][2][1]);
    assert_eq!(got["list"].as_array().unwrap().len(), 1, "{got}");
    assert_eq!(got["list"][0]["id"], made["created"]["a"]["id"]);
    assert_eq!(got["notFound"], json!(["#nobody"]));
    assert_eq!((&found["total"], &found["position"]), (&json!(2), &json!(1)), "{found}");
    assert_eq!(found["ids"].as_array().unwrap().len(), 1);
}

/// Changes to one event and one contact at the same moment (KPR 0004, 8.2): nothing of either is lost.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn changes_at_the_same_moment_are_all_kept(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();
    for schedule in [false, true] {
        let event = json!({
            "@type": "Event", "title": "a", "start": "2027-01-01T09:00:00", "timeZone": "Etc/UTC", "duration": "PT1H",
        });
        let made = json!({ "accountId": account, "create": { "e": event } });
        let made = setup.one(&alice, "CalendarEvent/set", made).await;
        let id = made["created"]["e"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_owned();
        let patches = [
            json!({ "title": "b" }),
            json!({ "description": "d" }),
            json!({ "priority": 3 }),
            json!({ "duration": "PT2H" }),
            json!({ "keywords": { "k": true } }),
        ];
        let sets = patches
            .map(|patch| json!({ "accountId": account, "update": { &id: patch }, "sendSchedulingMessages": schedule }));
        for set in join_all(sets.map(|set| setup.one(&alice, "CalendarEvent/set", set))).await {
            assert_eq!(set["notUpdated"], Value::Null, "{set}");
        }
        let got = setup.one(&alice, "CalendarEvent/get", json!({ "accountId": account, "ids": [id] })).await;
        let event = &got["list"][0];
        assert_eq!((&event["title"], &event["description"]), (&json!("b"), &json!("d")), "{event}");
        assert_eq!((&event["priority"], &event["duration"]), (&json!(3), &json!("PT2H")), "{event}");
        assert_eq!(event["keywords"], json!({ "k": true }), "{event}");
    }

    let card = json!({ "@type": "Card", "version": "1.0", "name": { "full": "a" } });
    let made = setup.one(&alice, "ContactCard/set", json!({ "accountId": account, "create": { "c": card } })).await;
    let id = made["created"]["c"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_owned();
    let patches = [
        json!({ "name": { "full": "b" } }),
        json!({ "emails": { "e": { "address": "b@example.org" } } }),
        json!({ "notes": { "n": { "note": "n" } } }),
        json!({ "keywords": { "k": true } }),
    ];
    let sets = patches.map(|patch| json!({ "accountId": account, "update": { &id: patch } }));
    for set in join_all(sets.map(|set| setup.one(&alice, "ContactCard/set", set))).await {
        assert_eq!(set["notUpdated"], Value::Null, "{set}");
    }
    let got = setup.one(&alice, "ContactCard/get", json!({ "accountId": account, "ids": [id] })).await;
    let card = got["list"][0].to_string();
    for part in ["\"full\":\"b\"", "b@example.org", "\"note\":\"n\"", "\"k\":true"] {
        assert!(card.contains(part), "{part}: {card}");
    }
}

/// Without mail nothing is sent (KPR 0004, 7): asked for, it is an error and nothing is kept; other changes go through.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn without_mail_scheduling_is_refused(pool: PgPool) {
    use kernoid_accounts::services::Service;
    let setup = setup(pool).await;
    let mut alice = setup.caller("alice").await;
    setup.identity.revoke_service(alice.account, Service::Mail, WHO).await.unwrap();
    setup.identity.grant_service(alice.account, Service::Calendars, WHO).await.unwrap();
    alice.mail = false;
    let account = alice.account.to_string();
    let session = setup.jmap.session(&alice, "https://login.firma.example").await.unwrap();
    let capabilities = &session["accounts"][&account]["accountCapabilities"];
    assert!(capabilities["urn:ietf:params:jmap:mail"].is_null(), "{capabilities}");
    let set = async |args: Value| {
        let mut args = args;
        args["accountId"] = json!(account);
        setup.one(&alice, "CalendarEvent/set", args).await
    };
    let plain = json!({ "@type": "Event", "title": "Dentist", "start": "2026-11-10T10:00:00",
        "timeZone": "Europe/Berlin", "duration": "PT1H" });
    let made = set(json!({ "create": { "e": plain }, "sendSchedulingMessages": true })).await;
    let id = made["created"]["e"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_owned();
    let guests = json!({ "b": { "@type": "Participant", "calendarAddress": "mailto:bob@firma.example",
        "roles": { "attendee": true } } });
    let mut meeting = plain.clone();
    meeting["participants"] = guests.clone();
    let refused = set(json!({ "create": { "e": meeting }, "sendSchedulingMessages": true })).await;
    let error = &refused["notCreated"]["e"];
    assert_eq!(error["type"], "noSupportedScheduleMethods", "{refused}");
    assert!(error["description"].as_str().unwrap().contains("no mail"), "{refused}");
    let invite = json!({ &id: { "participants": guests } });
    let refused = set(json!({ "update": invite, "sendSchedulingMessages": true })).await;
    assert_eq!(refused["notUpdated"][&id]["type"], "noSupportedScheduleMethods", "{refused}");
    // Kept without a message, changed and destroyed as one's own.
    let kept = set(json!({ "update": invite })).await;
    assert!(kept["updated"].as_object().is_some_and(|updated| updated.contains_key(&id)), "{kept}");
    let renamed = set(json!({ "update": { &id: { "title": "Meeting" } }, "sendSchedulingMessages": true })).await;
    assert!(renamed["updated"].as_object().is_some_and(|updated| updated.contains_key(&id)), "{renamed}");
    let gone = set(json!({ "destroy": [id], "sendSchedulingMessages": true })).await;
    assert_eq!(gone["destroyed"], json!([id]), "{gone}");
}

/// KPR 0004, 7: the event of an email that names somebody else is not in the calendar. A client shows it with
/// `CalendarEvent/parse` and adds it with `CalendarEvent/set` – and nothing that is done with it then is sent.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_event_of_an_email_is_added_and_tells_nobody(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, bob) = (setup.caller("alice").await, setup.caller("bob").await);
    let account = alice.account.to_string();
    let mail = setup.jmap.mail();
    let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:brought\r\n\
        DTSTAMP:20261001T080000Z\r\nDTSTART:20261110T100000Z\r\nDURATION:PT1H\r\nSUMMARY:Planning\r\n\
        ORGANIZER:mailto:eve@elsewhere.example\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@firma.example\r\n\
        END:VEVENT\r\nEND:VCALENDAR\r\n";
    let raw = format!(
        "From: Eve <eve@elsewhere.example>\r\nTo: list@elsewhere.example\r\nMessage-ID: <1@elsewhere.example>\r\n\
         MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n\
         --b\r\nContent-Type: text/plain\r\n\r\nCome\r\n\
         --b\r\nContent-Type: text/calendar; method=REQUEST; charset=utf-8\r\n\r\n{ics}\r\n--b--\r\n"
    );
    let delivery = kernoid_mail::Delivery { from: "eve@elsewhere.example", to: "alice@firma.example", junk: false };
    mail.deliver(alice.account, raw.into(), delivery).await.unwrap();

    let using = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:calendars"];
    let request = json!({ "using": using, "methodCalls": [
        ["Email/query", { "accountId": account }, "q"],
        ["Email/get", { "accountId": account, "#ids": { "resultOf": "q", "name": "Email/query", "path": "/ids" },
            "properties": ["attachments"] }, "g"],
    ] });
    let response = setup.jmap.api(&alice, request.to_string().as_bytes()).await.unwrap();
    let part = &response["methodResponses"][1][1]["list"][0]["attachments"][0];
    assert_eq!(part["type"], "text/calendar", "{response}");
    let blob = part["blobId"].as_str().unwrap();
    let parsed = setup.one(&alice, "CalendarEvent/parse", json!({ "accountId": account, "blobIds": [blob] })).await;
    let event = &parsed["parsed"][blob][0];
    assert_eq!((&event["uid"], &event["method"]), (&json!("brought"), &json!("request")), "{parsed}");
    let known = json!({ "accountId": account, "filter": { "uid": "brought" } });
    assert_eq!(setup.one(&alice, "CalendarEvent/query", known.clone()).await["ids"], json!([]));

    let set = async |mut args: Value| {
        args["accountId"] = json!(account);
        args["sendSchedulingMessages"] = json!(true);
        setup.one(&alice, "CalendarEvent/set", args).await
    };
    let silent = async || {
        assert!(mail.queue(10).await.unwrap().is_empty());
        assert_eq!(mail.mailboxes(bob.account).await.unwrap()[0].total_emails, 0);
    };
    let mut copy = event.clone();
    copy.as_object_mut().unwrap().remove("method");
    let made = set(json!({ "create": { "e": copy } })).await;
    let id = made["created"]["e"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_owned();
    assert_eq!(setup.one(&alice, "CalendarEvent/query", known).await["ids"], json!([id]));
    let alert = json!({ "a": { "@type": "Alert", "trigger": { "@type": "OffsetTrigger", "offset": "-PT5M" } } });
    for patch in [json!({ "alerts": alert }), json!({ "title": "Mine" }), json!({ "start": "2026-11-11T10:00:00" })] {
        let changed = set(json!({ "update": { &id: patch } })).await;
        assert_eq!(changed["notUpdated"], Value::Null, "{changed}");
    }
    // It does not become a meeting of Alice's, whose guests she writes to.
    let taken = set(json!({ "update": { &id: { "organizerCalendarAddress": "mailto:alice@firma.example" } } })).await;
    assert_eq!(taken["notUpdated"][&id]["type"], "forbidden", "{taken}");
    silent().await;
    assert_eq!(set(json!({ "destroy": [id] })).await["destroyed"], json!([id]));
    silent().await;

    // One that says Alice organizes it is added without organizer and participants, and is an event of her own.
    copy.as_object_mut().unwrap().retain(|key, _| key != "organizerCalendarAddress" && key != "participants");
    let made = set(json!({ "create": { "e": copy } })).await;
    let id = made["created"]["e"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_owned();
    let changed = set(json!({ "update": { &id: { "start": "2026-11-12T10:00:00" } } })).await;
    assert_eq!(changed["notUpdated"], Value::Null, "{changed}");
    assert_eq!(set(json!({ "destroy": [id] })).await["destroyed"], json!([id]));
    silent().await;
}

/// RFC 8620, 5.3: what a calendar or an address book cannot have is refused, what it can have is kept at once; an event
/// or a contact keeps what kernoid does not know.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn nothing_given_is_left_out_silently(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();
    for (kind, given) in [
        (
            "Calendar",
            json!({ "name": "Team", "description": "x", "color": "#ff0000", "sortOrder": 3, "isSubscribed": false,
                    "isVisible": false, "timeZone": "Europe/Berlin" }),
        ),
        ("AddressBook", json!({ "name": "Team", "description": "x", "sortOrder": 3, "isSubscribed": false })),
    ] {
        let create = |object: Value| json!({ "accountId": account, "create": { "c": object } });
        let made = setup.one(&alice, &format!("{kind}/set"), create(given.clone())).await;
        let id = made["created"]["c"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_owned();
        let got = setup.one(&alice, &format!("{kind}/get"), json!({ "accountId": account, "ids": [id] })).await;
        for (property, value) in given.as_object().unwrap() {
            assert_eq!(&got["list"][0][property], value, "{kind} {property}");
        }
        for (property, value) in
            [("colour", json!("red")), ("sortOrder", json!("1")), ("myRights", json!({})), ("isSubscribed", json!(1))]
        {
            let mut wrong = json!({ "name": "Other" });
            wrong[property] = value.clone();
            let made = setup.one(&alice, &format!("{kind}/set"), create(wrong)).await;
            assert_eq!(made["notCreated"]["c"]["properties"], json!([property]), "{made}");
            let update = json!({ "accountId": account, "update": { &id: { property: value } } });
            let made = setup.one(&alice, &format!("{kind}/set"), update).await;
            assert_eq!(made["notUpdated"][&id]["properties"], json!([property]), "{made}");
        }
    }
    let book = setup.one(&alice, "AddressBook/get", json!({ "accountId": account })).await["list"][0]["id"].clone();
    let calendar = setup.one(&alice, "Calendar/get", json!({ "accountId": account })).await["list"][0]["id"].clone();
    for (kind, object) in [
        (
            "CalendarEvent",
            json!({ "@type": "Event", "calendarIds": { calendar.as_str().unwrap(): true }, "title": "x",
                    "start": "2026-11-05T15:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H",
                    "example.com:mood": { "a": [1, true] }, "mood": "good" }),
        ),
        (
            "ContactCard",
            json!({ "@type": "Card", "version": "1.0", "addressBookIds": { book.as_str().unwrap(): true },
                    "name": { "full": "X" }, "example.com:mood": { "a": [1, true] }, "mood": "good" }),
        ),
    ] {
        let create = json!({ "accountId": account, "create": { "c": object } });
        let made = setup.one(&alice, &format!("{kind}/set"), create).await;
        let id = made["created"]["c"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_owned();
        let got = setup.one(&alice, &format!("{kind}/get"), json!({ "accountId": account, "ids": [id] })).await;
        for property in ["example.com:mood", "mood"] {
            assert_eq!(got["list"][0][property], object[property], "{kind}: {got}");
        }
    }
}

/// A calendar program's own `VTIMEZONE`: a change of the title moves no instance, or is refused; dates of a filter are
/// local times in `timeZone`, or instants.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_series_in_a_zone_of_its_own_is_not_moved(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();
    let calendar = setup.one(&alice, "Calendar/get", json!({ "accountId": account })).await["list"][0]["id"].clone();
    let calendar = Uuid::parse_str(calendar.as_str().unwrap()).unwrap();
    let groupware = &setup.groupware;
    // Daily at nine over the end of summer time; one left out, one moved.
    let text = |uid: &str, summer: &str| {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VTIMEZONE\r\nTZID:Home\r\nBEGIN:DAYLIGHT\r\n\
             DTSTART:19810329T020000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\nRRULE:FREQ=YEARLY;{summer}\r\n\
             END:DAYLIGHT\r\nBEGIN:STANDARD\r\nDTSTART:19961027T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\n\
             RRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:{uid}\r\n\
             DTSTAMP:20261001T000000Z\r\nDTSTART;TZID=Home:20261023T090000\r\nDTEND;TZID=Home:20261023T100000\r\n\
             RRULE:FREQ=DAILY;COUNT=6\r\nEXDATE;TZID=Home:20261026T090000\r\nSUMMARY:Series\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20261001T000000Z\r\nRECURRENCE-ID;TZID=Home:20261027T090000\r\n\
             DTSTART;TZID=Home:20261027T140000\r\nDTEND;TZID=Home:20261027T150000\r\nSUMMARY:Moved\r\nEND:VEVENT\r\n\
             END:VCALENDAR\r\n"
        )
    };
    let viewer = kernoid_groupware::Viewer::owner(alice.account);
    let known = groupware.create_event(viewer, calendar, &text("known", "BYDAY=-1SU;BYMONTH=3")).await.unwrap().id;
    let own = groupware.create_event(viewer, calendar, &text("own", "BYDAY=1MO;BYMONTH=2")).await.unwrap().id;
    let starts = async |uid: &str| {
        let filter = json!({ "uid": uid, "after": "2026-10-01T00:00:00Z", "before": "2026-11-10T00:00:00Z" });
        let query = json!({ "accountId": account, "expandRecurrences": true, "filter": filter });
        let ids = setup.one(&alice, "CalendarEvent/query", query).await["ids"].clone();
        let got = setup.one(&alice, "CalendarEvent/get", json!({ "accountId": account, "ids": ids })).await;
        let list = got["list"].as_array().unwrap();
        list.iter().map(|event| event["utcStart"].as_str().unwrap().to_owned()).collect::<Vec<_>>()
    };
    let expected = [
        "2026-10-23T07:00:00Z",
        "2026-10-24T07:00:00Z",
        "2026-10-25T08:00:00Z",
        "2026-10-27T13:00:00Z",
        "2026-10-28T08:00:00Z",
    ];
    assert_eq!(starts("known").await, expected);
    assert_eq!(starts("own").await, expected);
    let rename = |id: Uuid| json!({ "accountId": account, "update": { id.to_string(): { "title": "Renamed" } } });
    let set = setup.one(&alice, "CalendarEvent/set", rename(known)).await;
    assert!(set["updated"].get(known.to_string()).is_some(), "{set}");
    assert_eq!(starts("known").await, expected);
    let set = setup.one(&alice, "CalendarEvent/set", rename(own)).await;
    assert_eq!(set["notUpdated"][own.to_string()]["type"], "forbidden", "{set}");
    assert_eq!(starts("own").await, expected);

    // 24 October in Berlin starts at 22:00 UTC the day before.
    let count = async |zone: Value, after: &str, before: &str| {
        let filter = json!({ "uid": "known", "after": after, "before": before });
        let query = json!({ "accountId": account, "expandRecurrences": true, "timeZone": zone, "filter": filter });
        setup.one(&alice, "CalendarEvent/query", query).await["ids"].as_array().unwrap().len()
    };
    let (nine, ten) = ("2026-10-24T09:00:00", "2026-10-24T10:00:00");
    assert_eq!(count(json!("Europe/Berlin"), nine, ten).await, 1);
    assert_eq!(count(json!(null), nine, ten).await, 0);
    assert_eq!(count(json!("Europe/Berlin"), "2026-10-24T07:00:00Z", "2026-10-24T08:00:00Z").await, 1);
}
