// SPDX-License-Identifier: AGPL-3.0-or-later
//! Attachments of events and tasks and pictures of contacts through JMAP (KPR 0004, 20); set `DATABASE_URL` as for the
//! other crates' tests.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use kernoid_accounts::{Address, CHALLENGE_LABEL, DomainName, Identity, TxtLookup, role::Principal};
use kernoid_groupware::Groupware;
use kernoid_jmap::{Caller, Jmap, blob::BlobError};
use kernoid_mail::{Limits, Mail};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

const WHO: &str = "operator";
const USING: [&str; 5] = [
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:blob",
    "urn:ietf:params:jmap:calendars",
    "urn:ietf:params:jmap:contacts",
    "urn:ietf:params:jmap:tasks",
];
/// As much of a PNG as anybody looks at.
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n and the rest of it";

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
    groupware: Groupware,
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
    let jmap = Jmap::new(mail, 20_000_000, jiff::SignedDuration::from_hours(24 * 5)).with_groupware(groupware.clone());
    Setup { identity, jmap, tenant, groupware }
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

    /// Uploads into `account` as `caller`; the blob's id.
    async fn upload(&self, caller: &Caller, account: &Caller, kind: &str, content: &[u8]) -> String {
        let content = Bytes::copy_from_slice(content);
        let made = self.jmap.upload_bytes(caller, &account.account.to_string(), kind, content).await.unwrap();
        made["blobId"].as_str().unwrap().to_owned()
    }

    async fn download(
        &self,
        caller: &Caller,
        account: &Caller,
        blob: &str,
    ) -> Result<(Option<String>, Bytes), BlobError> {
        let found = self.jmap.download(caller, &account.account.to_string(), blob, None).await?;
        Ok((found.kind.clone(), found.collect().await.unwrap()))
    }

    /// Creates one object in `account`; it as `Foo/get` shows it.
    async fn create(&self, caller: &Caller, account: &Caller, kind: &str, object: Value) -> Result<Value, Value> {
        let args = json!({ "accountId": account.account.to_string(), "create": { "o": object } });
        let set = self.one(caller, &format!("{kind}/set"), args).await;
        match set["created"]["o"]["id"].as_str() {
            Some(id) => Ok(self.get(caller, account, kind, id).await),
            None => Err(set["notCreated"]["o"].clone()),
        }
    }

    async fn get(&self, caller: &Caller, account: &Caller, kind: &str, id: &str) -> Value {
        let args = json!({ "accountId": account.account.to_string(), "ids": [id] });
        self.one(caller, &format!("{kind}/get"), args).await["list"][0].clone()
    }

    async fn update(&self, caller: &Caller, account: &Caller, kind: &str, id: &str, patch: Value) -> Result<(), Value> {
        let args = json!({ "accountId": account.account.to_string(), "update": { id: patch } });
        let set = self.one(caller, &format!("{kind}/set"), args).await;
        if set["updated"].get(id).is_some() { Ok(()) } else { Err(set["notUpdated"][id].clone()) }
    }

    async fn share(&self, owner: &Caller, collection: Uuid, to: &Caller, level: &str) {
        let to = Principal::Account(to.account);
        self.identity.share_collection(owner.account, owner.account, collection, to, level).await.unwrap();
    }

    fn groupware(&self) -> &Groupware {
        &self.groupware
    }
}

fn meeting(links: Value) -> Value {
    json!({ "title": "Planning", "start": "2026-11-10T10:00:00", "duration": "PT1H", "timeZone": "Europe/Berlin", "links": links })
}

fn enclosure(blob: &str) -> Value {
    json!({ "@type": "Link", "rel": "enclosure", "blobId": blob })
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_event_keeps_what_was_uploaded(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let blob = setup.upload(&alice, &alice, "text/plain", b"the agenda").await;
    let mut link = enclosure(&blob);
    link["title"] = json!("Agenda.txt");
    // What a client says of the size counts for nothing.
    link["size"] = json!(4711);
    let event = setup.create(&alice, &alice, "CalendarEvent", meeting(json!({ "a": link }))).await.unwrap();
    let kept = &event["links"]["a"];
    let own = kept["blobId"].as_str().unwrap_or_else(|| panic!("{event}")).to_owned();
    assert!(own.starts_with("a-"), "{kept}");
    assert_eq!((&kept["size"], &kept["contentType"]), (&json!(10), &json!("text/plain")), "{kept}");
    assert_eq!((&kept["title"], &kept["rel"]), (&json!("Agenda.txt"), &json!("enclosure")), "{kept}");
    assert!(kept.get("href").is_none(), "{kept}");
    let (kind, content) = setup.download(&alice, &alice, &own).await.unwrap();
    assert_eq!((kind.as_deref(), &content[..]), (Some("text/plain"), &b"the agenda"[..]));

    // Another title, another event with the same blob, one without it: the content is there as long as one names it.
    let id = event["id"].as_str().unwrap();
    setup.update(&alice, &alice, "CalendarEvent", id, json!({ "links/a/title": "Agenda" })).await.unwrap();
    let again = setup.get(&alice, &alice, "CalendarEvent", id).await;
    assert_eq!((&again["links"]["a"]["title"], &again["links"]["a"]["blobId"]), (&json!("Agenda"), &json!(own)));
    let second = setup.create(&alice, &alice, "CalendarEvent", meeting(json!({ "x": enclosure(&own) }))).await.unwrap();
    assert_eq!(second["links"]["x"]["blobId"], json!(own));
    let looked =
        json!({ "accountId": alice.account.to_string(), "typeNames": ["CalendarEvent", "Task"], "ids": [own] });
    let found = setup.one(&alice, "Blob/lookup", looked).await;
    let events = found["list"][0]["matchedIds"]["CalendarEvent"].as_array().unwrap();
    assert_eq!(events.len(), 2, "{found}");
    assert_eq!(found["list"][0]["matchedIds"]["Task"], json!([]));
    setup.update(&alice, &alice, "CalendarEvent", id, json!({ "links/a": null })).await.unwrap();
    assert!(setup.download(&alice, &alice, &own).await.is_ok());
    let args = json!({ "accountId": alice.account.to_string(), "destroy": [second["id"]] });
    setup.one(&alice, "CalendarEvent/set", args).await;
    assert!(matches!(setup.download(&alice, &alice, &own).await, Err(BlobError::NotFound)));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn one_occurrence_has_its_own(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let (first, other) = (
        setup.upload(&alice, &alice, "text/plain", b"1").await,
        setup.upload(&alice, &alice, "text/plain", b"2").await,
    );
    let mut event = meeting(json!({ "a": enclosure(&first) }));
    event["recurrenceRule"] = json!({ "@type": "RecurrenceRule", "frequency": "weekly", "count": 3 });
    event["recurrenceOverrides"] = json!({ "2026-11-17T10:00:00": { "links": { "b": enclosure(&other) } } });
    let event = setup.create(&alice, &alice, "CalendarEvent", event).await.unwrap();
    let base = event["links"].as_object().unwrap().values().next().unwrap();
    let patch = event["recurrenceOverrides"]["2026-11-17T10:00:00"].as_object().unwrap();
    let patch = Value::Object(patch.clone()).to_string();
    let named = patch.split("\"blobId\":\"").nth(1).unwrap_or_else(|| panic!("{event}"));
    let named = named.split('"').next().unwrap();
    assert_ne!(base["blobId"], json!(named));
    assert_eq!(&setup.download(&alice, &alice, named).await.unwrap().1[..], b"2");
    assert_eq!(&setup.download(&alice, &alice, base["blobId"].as_str().unwrap()).await.unwrap().1[..], b"1");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_is_no_blob_is_refused(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, bob) = (setup.caller("alice").await, setup.caller("bob").await);
    let bobs = setup.upload(&bob, &bob, "text/plain", b"bob's").await;
    for blob in ["u-1", "nothing", &format!("u-{}", Uuid::now_v7()), &format!("a-{}", Uuid::now_v7()), &bobs] {
        let links = json!({ "a": enclosure(blob) });
        let refused = setup.create(&alice, &alice, "CalendarEvent", meeting(links)).await.unwrap_err();
        assert_eq!((&refused["type"], &refused["notFound"]), (&json!("blobNotFound"), &json!([blob])), "{refused}");
    }
    let blob = setup.upload(&alice, &alice, "text/plain", b"x").await;
    let mut both = enclosure(&blob);
    both["href"] = json!("https://example.org/a");
    // The URIs kernoid keeps are nobody else's to write.
    let raw = json!({ "@type": "Link", "href": format!("kernoid-blob:{}", Uuid::now_v7()) });
    let many: serde_json::Map<String, Value> = {
        let mut many = serde_json::Map::new();
        for n in 0..21 {
            let blob = setup.upload(&alice, &alice, "text/plain", n.to_string().as_bytes()).await;
            many.insert(n.to_string(), enclosure(&blob));
        }
        many
    };
    let wrong = json!({ "@type": "Link", "blobId": 7 });
    for links in [json!({ "a": both }), json!({ "a": raw }), json!({ "a": wrong }), many.into()] {
        for kind in ["CalendarEvent", "Task"] {
            let refused = setup.create(&alice, &alice, kind, meeting(links.clone())).await.unwrap_err();
            let shown = refused.to_string();
            assert_eq!(refused["type"], "invalidProperties", "{kind}: {shown}");
            assert!(shown.contains("links"), "{shown}");
        }
    }
    let count = json!({ "accountId": alice.account.to_string() });
    assert_eq!(setup.one(&alice, "CalendarEvent/query", count).await["ids"], json!([]));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_contact_has_a_picture(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let card = |media: Value| json!({ "@type": "Card", "version": "1.0", "name": { "full": "Carol" }, "media": media });
    let photo = |blob: &str, kind: &str| json!({ "p": { "@type": "Media", "kind": "photo", "blobId": blob, "mediaType": kind } });
    let blob = setup.upload(&alice, &alice, "application/octet-stream", PNG).await;
    // What it is counts, not what is said of it.
    let carol = setup.create(&alice, &alice, "ContactCard", card(photo(&blob, "text/html"))).await.unwrap();
    let kept = &carol["media"].as_object().unwrap().values().next().unwrap().clone();
    assert_eq!(kept["mediaType"], "image/png", "{carol}");
    assert!(kept.get("uri").is_none(), "{carol}");
    let found = setup.download(&alice, &alice, kept["blobId"].as_str().unwrap()).await.unwrap();
    assert_eq!((found.0.as_deref(), &found.1[..]), (Some("image/png"), PNG));

    let page = setup.upload(&alice, &alice, "image/png", b"<html>").await;
    let refused = setup.create(&alice, &alice, "ContactCard", card(photo(&page, "image/png"))).await.unwrap_err();
    assert_eq!((&refused["type"], &refused["properties"]), (&json!("invalidProperties"), &json!(["media"])));
    let mut large = PNG.to_vec();
    large.resize(5 * 1024 * 1024 + 1, 0);
    let large = setup.upload(&alice, &alice, "image/png", &large).await;
    let refused = setup.create(&alice, &alice, "ContactCard", card(photo(&large, "image/png"))).await.unwrap_err();
    assert_eq!(refused["type"], "tooLarge", "{refused}");

    // One that is in the card itself, as other programs write it, is a blob, too, and stays where it is.
    let data = format!("data:image/png;base64,{}", kernoid_codec::base64::STANDARD.encode(PNG));
    let inline = json!({ "p": { "@type": "Media", "kind": "photo", "uri": data } });
    let dora = setup.create(&alice, &alice, "ContactCard", card(inline)).await.unwrap();
    let kept = dora["media"].as_object().unwrap().values().next().unwrap().clone();
    let blob = kept["blobId"].as_str().unwrap_or_else(|| panic!("{dora}")).to_owned();
    assert!(blob.starts_with("i-") && kept.get("uri").is_none(), "{kept}");
    assert_eq!(kept["mediaType"], "image/png");
    assert_eq!(&setup.download(&alice, &alice, &blob).await.unwrap().1[..], PNG);
    let id = dora["id"].as_str().unwrap();
    setup
        .update(&alice, &alice, "ContactCard", id, json!({ "name/full": "Dora", "media": dora["media"] }))
        .await
        .unwrap();
    let again = setup.get(&alice, &alice, "ContactCard", id).await;
    assert_eq!((&again["name"]["full"], &again["media"]), (&json!("Dora"), &dora["media"]));
    // It names that picture: with another one in its place it is gone.
    let next = setup.upload(&alice, &alice, "image/png", &[PNG, b"2"].concat()).await;
    setup.update(&alice, &alice, "ContactCard", id, json!({ "media": photo(&next, "image/png") })).await.unwrap();
    assert!(matches!(setup.download(&alice, &alice, &blob).await, Err(BlobError::NotFound)));
}

/// An attachment is as closed as what it is attached to (KPR 0004, 9.1 and 20).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn guests_read_what_they_are_shown(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, bob, carol) = (setup.caller("alice").await, setup.caller("bob").await, setup.caller("carol").await);
    let calendar = setup.groupware().default_calendar(alice.account).await.unwrap().id;
    let mut made = Vec::new();
    for privacy in ["public", "private", "secret"] {
        let blob = setup.upload(&alice, &alice, "text/plain", privacy.as_bytes()).await;
        let mut event = meeting(json!({ "a": enclosure(&blob) }));
        event["privacy"] = json!(privacy);
        made.push(setup.create(&alice, &alice, "CalendarEvent", event).await.unwrap());
    }
    let blob_of = |event: &Value| event["links"]["a"]["blobId"].as_str().unwrap().to_owned();
    assert!(matches!(setup.download(&bob, &alice, &blob_of(&made[0])).await, Err(BlobError::Forbidden)));
    // Who sees when somebody is busy sees no attachment.
    setup.share(&alice, calendar, &bob, "freebusy").await;
    assert!(setup.download(&bob, &alice, &blob_of(&made[0])).await.is_err());
    for level in ["read", "write", "admin"] {
        setup.share(&alice, calendar, &bob, level).await;
        assert_eq!(&setup.download(&bob, &alice, &blob_of(&made[0])).await.unwrap().1[..], b"public");
        for closed in &made[1..] {
            let refused = setup.download(&bob, &alice, &blob_of(closed)).await;
            assert!(matches!(refused, Err(BlobError::NotFound)), "{level}");
            // Nor by naming it in an event of one's own, or in one there.
            for account in [&bob, &alice] {
                let links = json!({ "a": enclosure(&blob_of(closed)) });
                let refused = setup.create(&bob, account, "CalendarEvent", meeting(links)).await.unwrap_err();
                let kind = refused["type"].as_str().unwrap();
                assert!(kind == "blobNotFound" || kind == "forbidden", "{refused}");
            }
        }
    }

    // A guest who may write attaches.
    let blob = setup.upload(&bob, &alice, "text/plain", b"from bob").await;
    let event = setup.create(&bob, &alice, "CalendarEvent", meeting(json!({ "a": enclosure(&blob) }))).await.unwrap();
    assert_eq!(&setup.download(&alice, &alice, &blob_of(&event)).await.unwrap().1[..], b"from bob");

    // Uploading takes the right to write somewhere.
    let refused = setup.jmap.upload_bytes(&carol, &alice.account.to_string(), "text/plain", Bytes::from("x")).await;
    assert!(matches!(refused, Err(BlobError::Forbidden)));
    setup.share(&alice, calendar, &carol, "read").await;
    let refused = setup.jmap.upload_bytes(&carol, &alice.account.to_string(), "text/plain", Bytes::from("x")).await;
    assert!(matches!(refused, Err(BlobError::Forbidden)));
}

/// A copy of a task has a content of its own, which stays when the first is gone.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_copy_has_its_own(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, bob) = (setup.caller("alice").await, setup.caller("bob").await);
    let blob = setup.upload(&alice, &alice, "text/plain", b"notes").await;
    let task = json!({ "title": "Read it", "links": { "a": enclosure(&blob) } });
    let task = setup.create(&alice, &alice, "Task", task).await.unwrap();
    let list = task["taskListIds"].as_object().unwrap().keys().next().unwrap().parse().unwrap();
    setup.share(&alice, list, &bob, "read").await;
    let copy = json!({ "accountId": bob.account.to_string(), "fromAccountId": alice.account.to_string(),
        "create": { "c": { "id": task["id"] } } });
    let copied = setup.one(&bob, "Task/copy", copy).await;
    let id = copied["created"]["c"]["id"].as_str().unwrap_or_else(|| panic!("{copied}"));
    let copied = setup.get(&bob, &bob, "Task", id).await;
    let blob_of = |task: &Value| task["links"]["a"]["blobId"].as_str().unwrap().to_owned();
    assert_ne!(blob_of(&copied), blob_of(&task));
    let args = json!({ "accountId": alice.account.to_string(), "destroy": [task["id"]] });
    setup.one(&alice, "Task/set", args).await;
    assert_eq!(&setup.download(&bob, &bob, &blob_of(&copied)).await.unwrap().1[..], b"notes");
    assert!(setup.download(&alice, &alice, &blob_of(&task)).await.is_err());
}

/// `Blob/copy` (RFC 8620, 6.3).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn blobs_are_copied_between_accounts(pool: PgPool) {
    let setup = setup(pool.clone()).await;
    let (alice, bob, carol) = (setup.caller("alice").await, setup.caller("bob").await, setup.caller("carol").await);
    let calendar = setup.groupware().default_calendar(alice.account).await.unwrap().id;
    let mut made = Vec::new();
    for privacy in ["public", "private"] {
        let blob = setup.upload(&alice, &alice, "application/pdf", privacy.as_bytes()).await;
        let mut event = meeting(json!({ "a": enclosure(&blob) }));
        event["privacy"] = json!(privacy);
        let event = setup.create(&alice, &alice, "CalendarEvent", event).await.unwrap();
        made.push(event["links"]["a"]["blobId"].as_str().unwrap().to_owned());
    }
    let (open, closed) = (&made[0], &made[1]);
    let copy = async |who: &Caller, from: &str, to: &str, blobs: Value| {
        let args = json!({ "fromAccountId": from, "accountId": to, "blobIds": blobs });
        let request = json!({ "using": USING, "methodCalls": [["Blob/copy", args, "0"]] });
        let response = setup.jmap.api(who, request.to_string().as_bytes()).await.unwrap();
        response["methodResponses"][0].clone()
    };
    let (of_alice, of_bob) = (alice.account.to_string(), bob.account.to_string());

    // An account one does not reach is no account, to copy from or to; one that is only read takes nothing.
    let refused = copy(&bob, &of_alice, &of_bob, json!([open])).await;
    assert_eq!((&refused[0], &refused[1]["type"]), (&json!("error"), &json!("fromAccountNotFound")));
    let refused = copy(&bob, "nobody", &of_bob, json!([open])).await;
    assert_eq!(refused[1]["type"], "fromAccountNotFound");
    let refused = copy(&alice, &of_alice, &of_bob, json!([open])).await;
    assert_eq!(refused[1]["type"], "accountNotFound");
    setup.share(&alice, calendar, &bob, "read").await;
    let refused = copy(&bob, &of_bob, &of_alice, json!([])).await;
    assert_eq!(refused[1]["type"], "accountReadOnly");

    // What may be read is copied, once. What may not is answered exactly as what is not there.
    let missing = format!("a-{}", Uuid::now_v7());
    let answer = copy(&bob, &of_alice, &of_bob, json!([open, open, closed, missing, "nonsense"])).await;
    assert_eq!((&answer[1]["fromAccountId"], &answer[1]["accountId"]), (&json!(of_alice), &json!(of_bob)));
    let copied = answer[1]["copied"].as_object().unwrap();
    assert_eq!(copied.len(), 1, "{answer}");
    let not_found = json!({ "type": "notFound" });
    let none = json!({ closed: not_found, &missing: not_found, "nonsense": not_found });
    assert_eq!(answer[1]["notCopied"], none);
    let new = copied[open].as_str().unwrap();
    let (kind, content) = setup.download(&bob, &bob, new).await.unwrap();
    assert_eq!((kind.as_deref(), &content[..]), (Some("application/pdf"), &b"public"[..]));
    // It is bob's own, whatever becomes of the first.
    let event = setup.create(&bob, &bob, "CalendarEvent", meeting(json!({ "a": enclosure(new) }))).await.unwrap();
    assert!(event["links"]["a"]["blobId"].is_string());
    assert!(setup.download(&alice, &bob, new).await.is_err());

    // Nor does the quota of the other account take what it has no room for; nothing is stored for it.
    sqlx::query!("UPDATE accounts SET mail_quota = 1 WHERE id = $1", bob.account).execute(&pool).await.unwrap();
    let uploads = || async {
        let count = sqlx::query_scalar!("SELECT count(*) FROM jmap_uploads WHERE account_id = $1", bob.account);
        count.fetch_one(&pool).await.unwrap()
    };
    let before = uploads().await;
    let answer = copy(&bob, &of_alice, &of_bob, json!([open])).await;
    assert_eq!(answer[1]["notCopied"][open]["type"], "overQuota", "{answer}");
    assert_eq!(answer[1]["copied"], Value::Null);
    assert_eq!(uploads().await, before);

    // A guest who may write brings something along; somebody without a share does not.
    setup.share(&alice, calendar, &bob, "write").await;
    let own = setup.upload(&bob, &bob, "text/plain", b"from bob").await;
    let answer = copy(&bob, &of_bob, &of_alice, json!([own])).await;
    let brought = answer[1]["copied"][&own].as_str().unwrap_or_else(|| panic!("{answer}"));
    assert_eq!(&setup.download(&bob, &alice, brought).await.unwrap().1[..], b"from bob");
    // Until something uses it, it is the guest's alone.
    assert!(matches!(setup.download(&alice, &alice, brought).await, Err(BlobError::NotFound)));
    let refused = copy(&carol, &carol.account.to_string(), &of_alice, json!([own])).await;
    assert_eq!(refused[1]["type"], "accountNotFound");

    let many: Vec<String> = (0..=500).map(|n| format!("u-{n}")).collect();
    assert_eq!(copy(&bob, &of_bob, &of_bob, json!(many)).await[1]["type"], "requestTooLarge");
    assert_eq!(copy(&bob, &of_bob, &of_bob, json!("u-1")).await[1]["type"], "invalidArguments");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_login_for_tasks_reaches_those_of_tasks(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let blob = setup.upload(&alice, &alice, "text/plain", b"event").await;
    let event = setup.create(&alice, &alice, "CalendarEvent", meeting(json!({ "a": enclosure(&blob) }))).await.unwrap();
    let ticks = Caller { mail: false, tasks_only: true, ..alice.clone() };
    let blob = setup.upload(&ticks, &alice, "text/plain", b"task").await;
    let task = json!({ "title": "Read it", "links": { "a": enclosure(&blob) } });
    let task = setup.create(&ticks, &alice, "Task", task).await.unwrap();
    let blob = task["links"]["a"]["blobId"].as_str().unwrap_or_else(|| panic!("{task}"));
    assert_eq!(&setup.download(&ticks, &alice, blob).await.unwrap().1[..], b"task");
    let events = event["links"]["a"]["blobId"].as_str().unwrap();
    assert!(setup.download(&alice, &alice, events).await.is_ok());
    assert!(matches!(setup.download(&ticks, &alice, events).await, Err(BlobError::NotFound)));
    let stolen = json!({ "title": "x", "links": { "a": enclosure(events) } });
    assert_eq!(setup.create(&ticks, &alice, "Task", stolen).await.unwrap_err()["type"], "blobNotFound");
}

/// Invitations (KPR 0004, 20): people here get a content of their own, others get it in the message.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn invitations_take_attachments_along(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, bob) = (setup.caller("alice").await, setup.caller("bob").await);
    let invited = |links: Value, guest: &str| {
        let mut event = meeting(links);
        event["organizerCalendarAddress"] = json!("mailto:alice@firma.example");
        event["participants"] = json!({
            "a": { "@type": "Participant", "calendarAddress": "mailto:alice@firma.example", "roles": { "owner": true } },
            "g": { "@type": "Participant", "calendarAddress": format!("mailto:{guest}"), "roles": { "attendee": true },
                   "participationStatus": "needs-action", "expectReply": true },
        });
        json!({ "accountId": alice.account.to_string(), "sendSchedulingMessages": true, "create": { "o": event } })
    };
    let blob = setup.upload(&alice, &alice, "text/plain", b"the agenda").await;
    let sent = invited(json!({ "a": enclosure(&blob) }), "bob@firma.example");
    let set = setup.one(&alice, "CalendarEvent/set", sent).await;
    let own = setup.get(&alice, &alice, "CalendarEvent", set["created"]["o"]["id"].as_str().unwrap()).await;
    let query = json!({ "accountId": bob.account.to_string() });
    let theirs = setup.one(&bob, "CalendarEvent/query", query).await["ids"][0].as_str().unwrap().to_owned();
    let theirs = setup.get(&bob, &bob, "CalendarEvent", &theirs).await;
    let blob = theirs["links"].as_object().unwrap().values().next().unwrap()["blobId"].as_str().unwrap().to_owned();
    assert_ne!(json!(blob), own["links"]["a"]["blobId"]);
    assert_eq!(&setup.download(&bob, &bob, &blob).await.unwrap().1[..], b"the agenda");
    // The message has it in it, and names nothing of kernoid's own.
    let mail = setup.groupware().mail();
    let ids = mail.email_ids(bob.account).await.unwrap();
    let raw = String::from_utf8_lossy(&mail.raw_email(bob.account, ids[0]).await.unwrap()).into_owned();
    assert!(!raw.contains("kernoid-blob"), "{raw}");

    // Elsewhere: in the message, and refused if that is too much – before anything is kept or sent.
    let blob = setup.upload(&alice, &alice, "text/plain", b"the agenda").await;
    let sent = invited(json!({ "a": enclosure(&blob) }), "carol@remote.example");
    let set = setup.one(&alice, "CalendarEvent/set", sent).await;
    assert!(set["created"]["o"]["id"].is_string(), "{set}");
    assert_eq!(mail.queue(10).await.unwrap().len(), 1);
    let large = setup.upload(&alice, &alice, "text/plain", &vec![b'x'; 5 * 1024 * 1024 + 1]).await;
    let sent = invited(json!({ "a": enclosure(&large) }), "carol@remote.example");
    let set = setup.one(&alice, "CalendarEvent/set", sent).await;
    let refused = &set["notCreated"]["o"];
    assert_eq!((&refused["type"], &refused["properties"]), (&json!("invalidProperties"), &json!(["links"])), "{set}");
    assert!(refused["description"].as_str().unwrap().contains("invitation"), "{refused}");
    assert_eq!(mail.queue(10).await.unwrap().len(), 1);
    // People here get it whatever its size.
    let sent = invited(json!({ "a": enclosure(&large) }), "bob@firma.example");
    let set = setup.one(&alice, "CalendarEvent/set", sent).await;
    assert!(set["created"]["o"]["id"].is_string(), "{set}");
}
