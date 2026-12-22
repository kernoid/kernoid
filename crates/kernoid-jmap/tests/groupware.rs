// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP for Contacts and Calendars against PostgreSQL; set `DATABASE_URL` as for the other crates' tests.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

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
        .with_groupware(Groupware::new(mail, keys));
    Setup { identity, jmap, tenant }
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
    assert_eq!(updated["notUpdated"], json!({}), "{updated}");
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
            assert_eq!(updated["notUpdated"], json!({}), "{updated}");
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
        assert_eq!(done["notUpdated"], json!({}), "{done}");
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
