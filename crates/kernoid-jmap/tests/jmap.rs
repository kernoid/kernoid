// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP requests against PostgreSQL, with object storage in memory; set `DATABASE_URL` as for the other crates' tests.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use kernoid_accounts::{Address, CHALLENGE_LABEL, DomainName, Identity, TxtLookup};
use kernoid_jmap::{Caller, Jmap, RequestError};
use kernoid_mail::{Limits, Mail, NewEmail, Role};
use kernoid_platform::notify;
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

const WHO: &str = "operator";
const USING: [&str; 3] = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"];

#[derive(Default)]
struct FakeDns(Mutex<HashMap<String, Vec<String>>>);

impl TxtLookup for FakeDns {
    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        self.0.lock().unwrap().get(name).cloned().ok_or_else(|| format!("{name}: no records"))
    }
}

struct Setup {
    pool: PgPool,
    identity: Identity,
    jmap: Jmap,
    tenant: Uuid,
}

async fn setup(pool: PgPool) -> Setup {
    setup_with(pool, Limits::default()).await
}

async fn setup_with(pool: PgPool, limits: Limits) -> Setup {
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
    let blobs = BlobStore::in_memory(keys);
    let mail = Mail::new(pool.clone(), blobs, limits);
    Setup { pool, identity, jmap: Jmap::new(mail, 1_000_000, jiff::SignedDuration::from_hours(24 * 5)), tenant }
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
        }
    }

    /// Runs one request; the method responses by call id.
    async fn call(&self, caller: &Caller, calls: Value) -> HashMap<String, Vec<(String, Value)>> {
        let request = json!({ "using": USING, "methodCalls": calls });
        let response = self.jmap.api(caller, request.to_string().as_bytes()).await.unwrap();
        let mut out: HashMap<String, Vec<(String, Value)>> = HashMap::new();
        for entry in response["methodResponses"].as_array().unwrap() {
            out.entry(entry[2].as_str().unwrap().to_owned())
                .or_default()
                .push((entry[0].as_str().unwrap().to_owned(), entry[1].clone()));
        }
        out
    }

    async fn one(&self, caller: &Caller, name: &str, args: Value) -> (String, Value) {
        self.call(caller, json!([[name, args, "0"]])).await.remove("0").unwrap().remove(0)
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn session_mailboxes_and_errors(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let id = alice.account.to_string();

    let session = setup.jmap.session(&alice, "https://login.firma.example").await.unwrap();
    assert_eq!(session["primaryAccounts"]["urn:ietf:params:jmap:mail"], json!(id));
    assert_eq!(session["apiUrl"], "https://login.firma.example/jmap/api");
    assert_eq!(session["accounts"][&id]["isPersonal"], true);

    // A mailbox and its child in one request: the child refers to its parent by creation id.
    let responses = setup
        .call(
            &alice,
            json!([
                ["Mailbox/set", { "accountId": id, "create": {
                    "p": { "name": "Projects" },
                    "c": { "name": "kernoid", "parentId": "#p" },
                    "bad": { "name": "a/b" },
                } }, "s"],
                ["Mailbox/query", { "accountId": id, "filter": { "role": "inbox" } }, "q"],
                ["Mailbox/get", { "accountId": id, "#ids": { "resultOf": "q", "name": "Mailbox/query", "path": "/ids" }, "properties": ["name", "role", "totalEmails"] }, "g"],
            ]),
        )
        .await;
    let set = &responses["s"][0].1;
    assert!(set["created"]["p"]["id"].is_string() && set["created"]["c"]["id"].is_string());
    assert_eq!(set["notCreated"]["bad"]["type"], "invalidProperties");
    let inbox = &responses["g"][0].1["list"][0];
    assert_eq!(
        (inbox["name"].as_str(), inbox["role"].as_str(), inbox["totalEmails"].as_u64()),
        (Some("Inbox"), Some("inbox"), Some(0))
    );
    let state = set["oldState"].as_str().unwrap().to_owned();

    let (_, changes) = setup.one(&alice, "Mailbox/changes", json!({ "accountId": id, "sinceState": state })).await;
    assert_eq!(changes["created"].as_array().unwrap().len(), 2);
    assert_eq!(changes["newState"], set["newState"]);

    // Errors of single calls, and of whole requests.
    assert_eq!(setup.one(&alice, "Mailbox/frobnicate", json!({ "accountId": id })).await.1["type"], "unknownMethod");
    assert_eq!(
        setup.one(&alice, "Mailbox/get", json!({ "accountId": Uuid::now_v7().to_string() })).await.1["type"],
        "accountNotFound"
    );
    let (_, error) = setup
        .one(
            &alice,
            "Mailbox/get",
            json!({ "accountId": id, "#ids": { "resultOf": "nope", "name": "Mailbox/query", "path": "/ids" } }),
        )
        .await;
    assert_eq!(error["type"], "invalidResultReference");
    assert_eq!(setup.jmap.api(&alice, b"{").await.unwrap_err(), RequestError::NotJson);
    let unknown = json!({ "using": ["urn:example:nothing"], "methodCalls": [] }).to_string();
    assert!(matches!(setup.jmap.api(&alice, unknown.as_bytes()).await, Err(RequestError::UnknownCapability(_))));
    let (_, echo) = setup.one(&alice, "Core/echo", json!({ "hello": true })).await;
    assert_eq!(echo, json!({ "hello": true }));
}

/// Everything an installation may be built with, for the session.
struct Whole;

impl kernoid_jmap::push::Pusher for Whole {
    fn verify(&self, _: kernoid_jmap::push::Target, _: Value) {}
    fn server_key(&self, _: Uuid) -> BoxFuture<'_, Option<String>> {
        Box::pin(async { Some("key".into()) })
    }
}

impl notify::Recipients for Whole {
    fn lookup<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Option<notify::RecipientInfo>, String>> {
        Box::pin(async { Ok(None) })
    }
}

/// RFC 8620, 3.3: a client may name every capability the session has, all at once.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn every_capability_of_the_session_may_be_used(pool: PgPool) {
    let setup = setup(pool.clone()).await;
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), MainKeys::new(Key::random().unwrap(), Vec::new())));
    let blobs = BlobStore::in_memory(keys.clone());
    let files = kernoid_files::Files::new(pool.clone(), blobs, kernoid_files::Limits::default());
    let jmap = setup
        .jmap
        .clone()
        .with_identity(setup.identity.clone())
        .with_groupware(kernoid_groupware::Groupware::new(setup.jmap.mail().clone(), keys))
        .with_files(files)
        .with_notify(notify::Notify::new(pool, Arc::new(Whole), Arc::new(notify::Unsealed)))
        .with_pusher(Arc::new(Whole), false);
    let alice = Caller { files: true, relay: true, ..setup.caller("alice").await };
    let session = jmap.session(&alice, "https://login.firma.example").await.unwrap();
    let using: Vec<&String> = session["capabilities"].as_object().unwrap().keys().collect();
    assert_eq!(using.len(), 19, "every capability there is: {using:?}");
    let request = json!({ "using": using, "methodCalls": [["Core/echo", {}, "0"]] }).to_string();
    let answer = jmap.api(&alice, request.as_bytes()).await.unwrap();
    assert_eq!(answer["methodResponses"], json!([["Core/echo", {}, "0"]]));
    // What accounts and `primaryAccounts` name is among them.
    let accounts = session["accounts"].as_object().unwrap().values();
    let named = accounts.flat_map(|account| account["accountCapabilities"].as_object().unwrap().keys());
    for capability in named.chain(session["primaryAccounts"].as_object().unwrap().keys()) {
        assert!(using.contains(&capability), "{capability}");
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn emails_are_written_read_queried_and_changed(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let id = alice.account.to_string();
    let mail = setup.jmap.mail();
    let drafts = mail.mailbox_with_role(alice.account, Role::Drafts).await.unwrap().to_string();
    let inbox = mail.mailbox_with_role(alice.account, Role::Inbox).await.unwrap().to_string();

    let (_, set) = setup
        .one(
            &alice,
            "Email/set",
            json!({ "accountId": id, "create": { "d": {
                "mailboxIds": { &drafts: true },
                "keywords": { "$draft": true },
                "from": [{ "name": "Alice", "email": "alice@firma.example" }],
                "to": [{ "email": "bob@firma.example" }],
                "subject": "Lunch?",
                "bodyValues": { "1": { "value": "Shall we meet at noon?" } },
                "textBody": [{ "partId": "1", "type": "text/plain" }],
            } } }),
        )
        .await;
    let draft = set["created"]["d"]["id"].as_str().unwrap().to_owned();

    // Query and get in one request, by reference.
    let responses = setup
        .call(
            &alice,
            json!([
                ["Email/query", { "accountId": id, "filter": { "inMailbox": &drafts, "hasKeyword": "$draft" }, "calculateTotal": true }, "q"],
                ["Email/get", {
                    "accountId": id,
                    "#ids": { "resultOf": "q", "name": "Email/query", "path": "/ids" },
                    "properties": ["subject", "from", "keywords", "mailboxIds", "textBody", "bodyValues", "header:Subject:asText", "blobId"],
                    "fetchTextBodyValues": true,
                }, "g"],
            ]),
        )
        .await;
    assert_eq!(responses["q"][0].1["ids"], json!([draft]));
    assert_eq!(responses["q"][0].1["total"], 1);
    let email = &responses["g"][0].1["list"][0];
    assert_eq!(email["subject"], "Lunch?");
    assert_eq!(email["header:Subject:asText"], "Lunch?");
    assert_eq!(email["from"][0]["email"], "alice@firma.example");
    let part = email["textBody"][0]["partId"].as_str().unwrap();
    assert_eq!(email["bodyValues"][part]["value"].as_str().unwrap().trim(), "Shall we meet at noon?");
    let part_blob = email["textBody"][0]["blobId"].as_str().unwrap();
    let content = setup.jmap.download(&alice, &id, part_blob, None).await.unwrap().collect().await.unwrap();
    assert_eq!(String::from_utf8_lossy(&content).trim(), "Shall we meet at noon?");

    // Keywords and mailboxes by patch.
    let (_, set) = setup
        .one(
            &alice,
            "Email/set",
            json!({ "accountId": id, "update": { &draft: { format!("mailboxIds/{drafts}"): null } } }),
        )
        .await;
    assert_eq!(set["notUpdated"][&draft]["type"], "invalidProperties", "an email is in at least one mailbox");
    let (_, set) = setup
        .one(&alice, "Email/set", json!({ "accountId": id, "update": { &draft: {
            "keywords/$draft": null, "keywords/$seen": true, format!("mailboxIds/{drafts}"): null, format!("mailboxIds/{inbox}"): true,
        } } }))
        .await;
    assert!(set["updated"].as_object().unwrap().contains_key(&draft), "{set}");
    let (_, got) = setup
        .one(
            &alice,
            "Email/get",
            json!({ "accountId": id, "ids": [&draft], "properties": ["keywords", "mailboxIds", "threadId"] }),
        )
        .await;
    assert_eq!(got["list"][0]["keywords"], json!({ "$seen": true }));
    assert_eq!(got["list"][0]["mailboxIds"], json!({ &inbox: true }));
    let thread = got["list"][0]["threadId"].as_str().unwrap().to_owned();
    let (_, threads) = setup.one(&alice, "Thread/get", json!({ "accountId": id, "ids": [&thread] })).await;
    assert_eq!(threads["list"][0]["emailIds"], json!([draft]));

    // Uploaded, parsed, imported.
    let raw = "From: carol@other.example\r\nTo: alice@firma.example\r\nSubject: Report\r\nMessage-ID: <r1@other.example>\r\n\
               Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nSee attached.\r\n\
               --b\r\nContent-Type: text/csv; name=\"report.csv\"\r\nContent-Disposition: attachment; filename=\"report.csv\"\r\n\r\na,b\r\n1,2\r\n--b--\r\n";
    let upload = setup.jmap.upload_bytes(&alice, &id, "message/rfc822", Bytes::from(raw)).await.unwrap();
    let blob = upload["blobId"].as_str().unwrap().to_owned();
    let (_, parsed) = setup
        .one(
            &alice,
            "Email/parse",
            json!({ "accountId": id, "blobIds": [&blob], "properties": ["subject", "attachments"] }),
        )
        .await;
    assert_eq!(parsed["parsed"][&blob]["subject"], "Report");
    assert_eq!(parsed["parsed"][&blob]["attachments"][0]["name"], "report.csv");
    let (_, imported) = setup
        .one(&alice, "Email/import", json!({ "accountId": id, "emails": { "i": { "blobId": &blob, "mailboxIds": { &inbox: true }, "keywords": {} } } }))
        .await;
    let report = imported["created"]["i"]["id"].as_str().unwrap().to_owned();
    let (_, got) = setup
        .one(
            &alice,
            "Email/get",
            json!({ "accountId": id, "ids": [&report], "properties": ["hasAttachment", "attachments"] }),
        )
        .await;
    assert_eq!(got["list"][0]["hasAttachment"], true);
    let attachment = got["list"][0]["attachments"][0]["blobId"].as_str().unwrap();
    let content = setup.jmap.download(&alice, &id, attachment, None).await.unwrap().collect().await.unwrap();
    assert_eq!(String::from_utf8_lossy(&content).replace("\r\n", "\n").trim(), "a,b\n1,2");

    // Sorted and filtered by address; changes since a state.
    let (_, query) = setup.one(&alice, "Email/query", json!({ "accountId": id, "filter": { "from": "carol" } })).await;
    assert_eq!(query["ids"], json!([report]));
    let (_, query) = setup
        .one(&alice, "Email/query", json!({ "accountId": id, "filter": { "operator": "NOT", "conditions": [{ "from": "carol" }] }, "sort": [{ "property": "subject" }] }))
        .await;
    assert_eq!(query["ids"], json!([draft]));
    // Text through the full-text index: words and word beginnings, attachment names included.
    let (_, query) = setup.one(&alice, "Email/query", json!({ "accountId": id, "filter": { "body": "repo" } })).await;
    assert_eq!(query["ids"], json!([report]), "{query}");
    let (_, query) = setup.one(&alice, "Email/query", json!({ "accountId": id, "filter": { "body": "port" } })).await;
    assert_eq!(query["ids"], json!([]));
    let (_, query) =
        setup.one(&alice, "Email/query", json!({ "accountId": id, "filter": { "header": ["X-Spam"] } })).await;
    assert_eq!(query["ids"], json!([]));
    let state = got["state"].as_str().unwrap().to_owned();
    let (_, set) = setup.one(&alice, "Email/set", json!({ "accountId": id, "destroy": [&report] })).await;
    assert_eq!(set["destroyed"], json!([report]));
    let (_, changes) = setup.one(&alice, "Email/changes", json!({ "accountId": id, "sinceState": state })).await;
    assert_eq!(changes["destroyed"], json!([report]));
    let _ = setup.pool;
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn submissions_send_stored_emails(pool: PgPool) {
    let setup = setup(pool.clone()).await;
    let alice = setup.caller("alice").await;
    let bob = setup.caller("bob").await;
    let id = alice.account.to_string();
    let mail = setup.jmap.mail();
    let drafts = mail.mailbox_with_role(alice.account, Role::Drafts).await.unwrap().to_string();
    let sent = mail.mailbox_with_role(alice.account, Role::Sent).await.unwrap().to_string();

    let (_, identities) = setup.one(&alice, "Identity/get", json!({ "accountId": id })).await;
    let identity = identities["list"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(identities["list"][0]["email"], "alice@firma.example");

    let responses = setup
        .call(
            &alice,
            json!([
                ["Email/set", { "accountId": id, "create": { "e": {
                    "mailboxIds": { &drafts: true }, "keywords": { "$draft": true },
                    "from": [{ "email": "alice@firma.example" }],
                    "to": [{ "email": "bob@firma.example" }, { "email": "carol@remote.example" }],
                    "bcc": [{ "email": "dave@remote.example" }],
                    "subject": "Hello",
                    "bodyValues": { "1": { "value": "Hi" } }, "textBody": [{ "partId": "1" }],
                } } }, "c"],
                ["EmailSubmission/set", { "accountId": id,
                    "create": { "s": { "identityId": &identity, "emailId": "#e" } },
                    "onSuccessUpdateEmail": { "#s": { format!("mailboxIds/{drafts}"): null, format!("mailboxIds/{sent}"): true, "keywords/$draft": null } },
                }, "s"],
            ]),
        )
        .await;
    let submission = &responses["s"][0].1;
    assert!(submission["created"]["s"]["id"].is_string(), "{submission}");
    // The implicit Email/set moved the email to Sent.
    let (name, moved) = &responses["s"][1];
    assert_eq!(name, "Email/set");
    assert_eq!(moved["updated"].as_object().unwrap().len(), 1, "{moved}");

    // Bob has it at once, without the Bcc; the others wait in the queue.
    let bob_inbox = mail.mailbox_with_role(bob.account, Role::Inbox).await.unwrap();
    let query = kernoid_mail::EmailQuery { in_mailbox: Some(bob_inbox), ..Default::default() };
    let (ids, _) = mail.query(bob.account, &query, 0, 10).await.unwrap();
    let raw = String::from_utf8(mail.raw_email(bob.account, ids[0]).await.unwrap().to_vec()).unwrap();
    assert!(!raw.contains("dave@remote.example"), "{raw}");
    let queued =
        sqlx::query_scalar!("SELECT address FROM outbound_recipients ORDER BY address").fetch_all(&pool).await.unwrap();
    assert_eq!(queued, ["carol@remote.example", "dave@remote.example"]);

    // Sending as someone else is refused.
    let (_, set) = setup
        .one(&alice, "Email/set", json!({ "accountId": id, "create": { "f": {
            "mailboxIds": { &drafts: true }, "from": [{ "email": "bob@firma.example" }], "to": [{ "email": "x@remote.example" }], "subject": "Forged",
        } } }))
        .await;
    let forged = set["created"]["f"]["id"].as_str().unwrap();
    let (_, refused) = setup
        .one(
            &alice,
            "EmailSubmission/set",
            json!({ "accountId": id, "create": { "s": { "identityId": &identity, "emailId": forged } } }),
        )
        .await;
    assert_eq!(refused["notCreated"]["s"]["type"], "forbiddenFrom");
    let (_, listed) = setup.one(&alice, "EmailSubmission/get", json!({ "accountId": id })).await;
    assert_eq!(listed["list"].as_array().unwrap().len(), 1);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn held_submissions_wait_and_may_be_taken_back(pool: PgPool) {
    let setup = setup(pool.clone()).await;
    let alice = setup.caller("alice").await;
    let bob = setup.caller("bob").await;
    let id = alice.account.to_string();
    let mail = setup.jmap.mail();
    let drafts = mail.mailbox_with_role(alice.account, Role::Drafts).await.unwrap().to_string();
    let bob_inbox = mail.mailbox_with_role(bob.account, Role::Inbox).await.unwrap();
    let in_bobs_inbox = || async {
        let query = kernoid_mail::EmailQuery { in_mailbox: Some(bob_inbox), ..Default::default() };
        mail.query(bob.account, &query, 0, 10).await.unwrap().0.len()
    };
    let (_, identities) = setup.one(&alice, "Identity/get", json!({ "accountId": id })).await;
    let identity = identities["list"][0]["id"].as_str().unwrap().to_owned();
    let send = |subject: &'static str| {
        let (drafts, identity, id) = (drafts.clone(), identity.clone(), id.clone());
        let alice = &alice;
        let setup = &setup;
        async move {
            let responses = setup
                .call(
                    alice,
                    json!([
                        ["Email/set", { "accountId": id, "create": { "e": {
                            "mailboxIds": { &drafts: true }, "from": [{ "email": "alice@firma.example" }],
                            "to": [{ "email": "bob@firma.example" }, { "email": "carol@remote.example" }], "subject": subject,
                        } } }, "c"],
                        ["EmailSubmission/set", { "accountId": id, "create": { "s": {
                            "identityId": identity, "emailId": "#e",
                            "envelope": {
                                "mailFrom": { "email": "alice@firma.example", "parameters": { "HOLDFOR": "10" } },
                                "rcptTo": [{ "email": "bob@firma.example" }, { "email": "carol@remote.example" }],
                            },
                        } } }, "s"],
                    ]),
                )
                .await;
            responses["s"][0].1["created"]["s"].clone()
        }
    };

    // Held: pending, and nothing has gone anywhere yet.
    let first = send("Taken back").await;
    assert_eq!(first["undoStatus"], "pending", "{first}");
    assert_eq!(in_bobs_inbox().await, 0);
    assert!(sqlx::query_scalar!("SELECT address FROM outbound_recipients").fetch_all(&pool).await.unwrap().is_empty());
    // The held message belongs to its submission: nothing marks it as left behind.
    let marks = || async {
        sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM blob_garbage WHERE key LIKE 'submissions/%'"#)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert_eq!(marks().await, 0);

    // Taken back: canceled, and never sent – once due either.
    let (_, canceled) = setup
        .one(
            &alice,
            "EmailSubmission/set",
            json!({ "accountId": id, "update": { first["id"].as_str().unwrap(): { "undoStatus": "canceled" } } }),
        )
        .await;
    assert!(canceled["updated"].as_object().unwrap().contains_key(first["id"].as_str().unwrap()), "{canceled}");
    let second = send("Sent later").await;
    // Each has a job for its time, added with it (KPR 0018, 3.4); before that time it sends nothing.
    let queue = kernoid_platform::jobs::Queue::new(pool.clone());
    let jobs = queue.list(&Default::default()).await.unwrap();
    assert_eq!(jobs.len(), 2, "{jobs:?}");
    assert!(jobs.iter().all(|job| job.kind == kernoid_mail::HELD_SUBMISSION && job.run_at > jiff::Timestamp::now()));
    let held: Uuid = sqlx::query_scalar!("SELECT id FROM email_submissions WHERE undo_status = 'pending'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!mail.release(held).await.unwrap());
    sqlx::query!("UPDATE email_submissions SET send_at = now() - interval '1 second'").execute(&pool).await.unwrap();
    assert!(mail.release(held).await.unwrap());
    // Once: neither the job again nor the look for those left behind sends it twice.
    assert!(!mail.release(held).await.unwrap());
    assert_eq!(mail.release_held(10).await.unwrap(), 0);
    assert_eq!(in_bobs_inbox().await, 1);
    let queued = sqlx::query_scalar!("SELECT address FROM outbound_recipients").fetch_all(&pool).await.unwrap();
    assert_eq!(queued, ["carol@remote.example"]);
    // What was taken back and what was sent are garbage now.
    assert_eq!(marks().await, 2);

    // Once sent, it cannot be taken back.
    let (_, late) = setup
        .one(
            &alice,
            "EmailSubmission/set",
            json!({ "accountId": id, "update": { second["id"].as_str().unwrap(): { "undoStatus": "canceled" } } }),
        )
        .await;
    assert_eq!(late["notUpdated"][second["id"].as_str().unwrap()]["type"], "cannotUnsend");
    let (_, listed) = setup.one(&alice, "EmailSubmission/get", json!({ "accountId": id })).await;
    let statuses: Vec<&str> =
        listed["list"].as_array().unwrap().iter().map(|entry| entry["undoStatus"].as_str().unwrap()).collect();
    assert_eq!(statuses.len(), 2);
    assert!(statuses.contains(&"canceled") && statuses.contains(&"final"), "{statuses:?}");
    assert_eq!(mail.release_held(10).await.unwrap(), 0);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn shared_accounts_follow_the_grants(pool: PgPool) {
    use kernoid_accounts::role::Principal;
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let bob = setup.caller("bob").await;
    let info = setup
        .identity
        .add_shared_mailbox(setup.tenant, &Address::parse("info@firma.example").unwrap(), "Info", WHO)
        .await
        .unwrap();
    let mail = setup.jmap.mail();
    mail.ensure_account(info).await.unwrap();
    let inbox = mail.mailbox_with_role(info, Role::Inbox).await.unwrap();
    let archive = mail.mailbox_with_role(info, Role::Archive).await.unwrap();
    let new = |mailbox| kernoid_mail::NewEmail { mailbox_ids: vec![mailbox], ..Default::default() };
    let question = mail
        .import_email(
            info,
            Bytes::from_static(b"From: x@remote.example\r\nSubject: Question\r\n\r\nHi\r\n"),
            new(inbox),
        )
        .await
        .unwrap()
        .id;
    mail.import_email(info, Bytes::from_static(b"From: y@remote.example\r\nSubject: Old\r\n\r\nOld\r\n"), new(archive))
        .await
        .unwrap();
    // Alice reads and flags the inbox and may send as info@; Bob has nothing.
    setup
        .identity
        .set_mail_access(info, Principal::Account(alice.account), Some(inbox), "lrsw", false, WHO)
        .await
        .unwrap();
    setup.identity.set_mail_access(info, Principal::Account(alice.account), None, "l", true, WHO).await.unwrap();
    let id = info.to_string();

    let session = setup.jmap.session(&alice, "https://login.firma.example").await.unwrap();
    let shared = &session["accounts"][&id];
    assert_eq!(
        (shared["name"].as_str(), shared["isPersonal"].as_bool(), shared["isReadOnly"].as_bool()),
        (Some("info@firma.example"), Some(false), Some(false))
    );
    assert!(shared["accountCapabilities"]["urn:ietf:params:jmap:submission"].is_object());
    let bob_session = setup.jmap.session(&bob, "https://login.firma.example").await.unwrap();
    assert!(bob_session["accounts"].get(&id).is_none());
    let (name, error) = setup.one(&bob, "Mailbox/get", json!({ "accountId": id })).await;
    assert_eq!((name.as_str(), error["type"].as_str()), ("error", Some("accountNotFound")));

    // Alice sees every mailbox (`l` on the store) but reads only the inbox.
    let (_, mailboxes) = setup.one(&alice, "Mailbox/get", json!({ "accountId": id })).await;
    assert_eq!(mailboxes["list"].as_array().unwrap().len(), 6);
    let rights =
        mailboxes["list"].as_array().unwrap().iter().find(|m| m["role"] == "inbox").unwrap()["myRights"].clone();
    assert_eq!(
        (rights["mayReadItems"].as_bool(), rights["mayRemoveItems"].as_bool(), rights["maySubmit"].as_bool()),
        (Some(true), Some(false), Some(true))
    );
    let (_, query) = setup.one(&alice, "Email/query", json!({ "accountId": id })).await;
    assert_eq!(query["ids"], json!([question.to_string()]), "the archive is not readable");
    let (_, set) = setup
        .one(&alice, "Email/set", json!({ "accountId": id, "update": { question.to_string(): { "keywords/$seen": true } }, "destroy": [question.to_string()] }))
        .await;
    assert!(set["updated"].as_object().unwrap().contains_key(&question.to_string()), "{set}");
    assert_eq!(set["notDestroyed"][question.to_string()]["type"], "forbidden", "{set}");
    let (_, set) =
        setup.one(&alice, "Mailbox/set", json!({ "accountId": id, "create": { "m": { "name": "Mine" } } })).await;
    assert_eq!(set["notCreated"]["m"]["type"], "forbidden", "{set}");
    let (_, identities) = setup.one(&alice, "Identity/get", json!({ "accountId": id })).await;
    assert_eq!(identities["list"][0]["email"], "info@firma.example");
}

/// RFC 8620, 3.7: references to a large result copy it, and what is copied can be referred to again.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn references_do_not_multiply_without_end(pool: PgPool) {
    let setup = setup_with(pool, Limits { max_message_size: 1_000_000, ..Limits::default() }).await;
    let alice = setup.caller("alice").await;
    let id = alice.account.to_string();
    let refer = |of: &str, path: &str| json!({ "resultOf": of, "name": "Core/echo", "path": path });
    let many = |of: &str| Value::Object((0..8).map(|n| (format!("#r{n}"), refer(of, ""))).collect());
    let answers = setup
        .call(
            &alice,
            json!([
                ["Core/echo", { "text": "x".repeat(1024 * 1024) }, "0"],
                ["Core/echo", many("0"), "1"],
                ["Core/echo", many("1"), "2"],
                ["Core/echo", many("2"), "3"],
                ["Core/echo", { "#text": refer("0", "/text") }, "4"],
                ["Mailbox/query", { "accountId": id }, "5"],
            ]),
        )
        .await;
    let kind = |call: &str| (answers[call][0].0.as_str(), answers[call][0].1["type"].as_str());
    assert_eq!(kind("1").0, "Core/echo");
    assert_eq!(answers["1"][0].1["r7"]["text"].as_str().unwrap().len(), 1024 * 1024);
    assert_eq!(kind("2"), ("error", Some("requestTooLarge")));
    // There is no result to refer to.
    assert_eq!(kind("3"), ("error", Some("invalidResultReference")));
    // What is small goes on working.
    assert_eq!(kind("4").0, "Core/echo");
    assert_eq!(kind("5").0, "Mailbox/query");
}

/// What a client names many times, or many of, is counted before it is loaded.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn contents_are_loaded_within_limits(pool: PgPool) {
    let mut setup = setup_with(pool, Limits { max_message_size: 1_000_000, ..Limits::default() }).await;
    // Uploads may be larger than messages, so that there is room for many.
    setup.jmap = Jmap::new(setup.jmap.mail().clone(), 10_000_000, jiff::SignedDuration::from_hours(24 * 5));
    let alice = setup.caller("alice").await;
    let id = alice.account.to_string();
    let session = setup.jmap.session(&alice, "https://login.firma.example").await.unwrap();
    let mail = &session["accounts"][&id]["accountCapabilities"]["urn:ietf:params:jmap:mail"];
    assert_eq!(mail["maxSizeAttachmentsPerEmail"], 1_000_000);
    let upload = async |size: usize| {
        let content = Bytes::from(vec![0xff; size]);
        let kind = "application/octet-stream";
        let made = setup.jmap.upload_bytes(&alice, &id, kind, content).await.unwrap();
        made["blobId"].as_str().unwrap().to_owned()
    };
    let drafts = setup.jmap.mail().mailbox_with_role(alice.account, Role::Drafts).await.unwrap().to_string();
    let blob = upload(300_000).await;
    let email = |times: usize| {
        let attachments = vec![json!({ "blobId": blob, "type": "application/octet-stream", "name": "a" }); times];
        json!({ "mailboxIds": { &drafts: true }, "subject": "Large", "attachments": attachments })
    };
    let create = json!({ "accountId": id, "create": { "two": email(2), "many": email(1000) } });
    let (_, set) = setup.one(&alice, "Email/set", create).await;
    assert!(set["created"]["two"].is_object(), "{set}");
    assert_eq!(set["notCreated"]["many"]["type"], "tooLarge", "{set}");

    // Blobs with their data: some at once, not all of them.
    let mut blobs = Vec::new();
    for _ in 0..30 {
        blobs.push(upload(1_000_000).await);
    }
    let get = |ids: &[String], properties: Value| json!({ "accountId": id, "ids": ids, "properties": properties });
    let (_, some) = setup.one(&alice, "Blob/get", get(&blobs[..10], json!(["data"]))).await;
    assert_eq!(some["list"].as_array().unwrap().len(), 10, "{}", some["type"]);
    let (name, all) = setup.one(&alice, "Blob/get", get(&blobs, json!(["data"]))).await;
    assert_eq!((name.as_str(), &all["type"]), ("error", &json!("requestTooLarge")));
    // Without the data, any number.
    let (_, sizes) = setup.one(&alice, "Blob/get", get(&blobs, json!(["size", "digest:sha-256"]))).await;
    assert_eq!(sizes["list"].as_array().unwrap().len(), 30);

    // One long header in every spelling there is of its name.
    let raw = format!("From: a@x.example\r\nX-Long-Header-Name: {}\r\n\r\nHi\r\n", "y".repeat(400_000));
    let new = NewEmail { mailbox_ids: vec![drafts.parse().unwrap()], ..Default::default() };
    let long = setup.jmap.mail().import_email(alice.account, Bytes::from(raw), new).await.unwrap().id.to_string();
    let spelled = |count: usize| -> Vec<String> {
        let spell =
            |n: usize, (at, c): (usize, char)| if at < 8 && n >> at & 1 == 1 { c.to_ascii_uppercase() } else { c };
        let name = |n: usize| "xlonghea".char_indices().map(|c| spell(n, c)).collect::<String>();
        let header = |name: String| format!("header:{}-{}-{}der-name", &name[..1], &name[1..5], &name[5..]);
        (0..count).map(|n| header(name(n))).collect()
    };
    let headers = |count: usize| json!({ "accountId": id, "ids": [long], "properties": spelled(count) });
    let (_, few) = setup.one(&alice, "Email/get", headers(3)).await;
    assert_eq!(few["list"][0].as_object().unwrap().len(), 4, "{}", few["type"]);
    assert!(few["list"][0]["header:x-long-header-name"].as_str().is_some_and(|value| value.len() >= 400_000));
    let (name, error) = setup.one(&alice, "Email/get", headers(256)).await;
    assert_eq!((name.as_str(), &error["type"]), ("error", &json!("requestTooLarge")));
    let named = vec!["header:a"; 501];
    let (_, error) = setup.one(&alice, "Email/get", json!({ "accountId": id, "ids": [], "properties": named })).await;
    assert_eq!(error["type"], "requestTooLarge");
    for (method, key) in [("Email/parse", "blobIds"), ("SearchSnippet/get", "emailIds")] {
        let (_, error) = setup.one(&alice, method, json!({ "accountId": id, key: vec!["m-x"; 501] })).await;
        assert_eq!(error["type"], "requestTooLarge", "{method}");
    }

    // A range that no number holds is outside, not a crash.
    let piece = json!({ "blobId": blob, "offset": u64::MAX, "length": 2 });
    let (_, joined) =
        setup.one(&alice, "Blob/upload", json!({ "accountId": id, "create": { "j": { "data": [piece] } } })).await;
    assert_eq!(joined["notCreated"]["j"]["type"], "invalidProperties", "{joined}");
}

/// RFC 8621, 7.5: `onSuccess…` names submissions, and only those that this call created or took back.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_follows_a_submission_is_about_its_email(pool: PgPool) {
    use kernoid_accounts::role::Principal;
    let setup = setup(pool).await;
    let (alice, bob) = (setup.caller("alice").await, setup.caller("bob").await);
    let id = alice.account.to_string();
    let mail = setup.jmap.mail();
    let drafts = mail.mailbox_with_role(alice.account, Role::Drafts).await.unwrap();
    let raw = b"From: alice@firma.example\r\nTo: bob@firma.example\r\nSubject: Later\r\n\r\nHi\r\n";
    let new = NewEmail { mailbox_ids: vec![drafts], ..Default::default() };
    let email = mail.import_email(alice.account, Bytes::from_static(raw), new).await.unwrap().id.to_string();
    let (_, identities) = setup.one(&alice, "Identity/get", json!({ "accountId": id })).await;
    let held = json!({
        "identityId": identities["list"][0]["id"],
        "emailId": email,
        "envelope": {
            "mailFrom": { "email": "alice@firma.example", "parameters": { "HOLDFOR": "60" } },
            "rcptTo": [{ "email": "bob@firma.example" }],
        },
    });
    let (_, set) = setup.one(&alice, "EmailSubmission/set", json!({ "accountId": id, "create": { "s": held } })).await;
    let submission = set["created"]["s"]["id"].as_str().unwrap_or_else(|| panic!("{set}")).to_owned();
    let flagged = async || mail.email(alice.account, email.parse().unwrap()).await.unwrap().keywords;
    let cancel = |follows: &str| {
        json!({
            "accountId": id,
            "update": { &submission: { "undoStatus": "canceled" } },
            "onSuccessUpdateEmail": { follows: { "keywords/$flagged": true } },
        })
    };

    // Bob reads Alice's mail, but may not send as her: what she sent is not his to take back.
    let identity = &setup.identity;
    identity
        .set_mail_access(alice.account, Principal::Account(bob.account), None, "lrswite", false, WHO)
        .await
        .unwrap();
    let answers = setup.call(&bob, json!([["EmailSubmission/set", cancel(&submission), "0"]])).await;
    assert_eq!(answers["0"][0].1["notUpdated"][&submission]["type"], "notFound", "{answers:?}");
    assert_eq!(answers["0"].len(), 1);

    // The id of an email is no submission; nothing follows.
    let nothing = json!({ "accountId": id, "onSuccessUpdateEmail": { &email: { "keywords/$flagged": true } } });
    let answers = setup.call(&alice, json!([["EmailSubmission/set", nothing, "0"]])).await;
    assert_eq!(answers["0"].len(), 1, "{answers:?}");
    assert!(flagged().await.is_empty());

    // Taken back: its email follows. A second time it fails, and nothing does.
    let answers = setup.call(&alice, json!([["EmailSubmission/set", cancel(&submission), "0"]])).await;
    assert!(answers["0"][0].1["updated"].as_object().unwrap().contains_key(&submission), "{answers:?}");
    assert_eq!(answers["0"][1].0, "Email/set");
    assert_eq!(flagged().await, ["$flagged"]);
    let answers = setup.call(&alice, json!([["EmailSubmission/set", cancel(&submission), "0"]])).await;
    assert_eq!(answers["0"][0].1["notUpdated"][&submission]["type"], "cannotUnsend");
    assert_eq!(answers["0"].len(), 1);
}

/// What the web app sends: the email moved to Sent with `mailboxIds` as a whole, `$draft` removed by a patch.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn submissions_move_the_email_to_sent(pool: PgPool) {
    let setup = setup(pool.clone()).await;
    let alice = setup.caller("alice").await;
    let id = alice.account.to_string();
    let mail = setup.jmap.mail();
    let drafts = mail.mailbox_with_role(alice.account, Role::Drafts).await.unwrap().to_string();
    let sent = mail.mailbox_with_role(alice.account, Role::Sent).await.unwrap().to_string();
    let (_, identities) = setup.one(&alice, "Identity/get", json!({ "accountId": id })).await;
    let identity = identities["list"][0]["id"].as_str().unwrap().to_owned();

    let responses = setup
        .call(
            &alice,
            json!([
                ["Email/set", { "accountId": id, "create": { "draft": {
                    "mailboxIds": { &drafts: true }, "keywords": { "$draft": true, "$seen": true },
                    "from": [{ "name": null, "email": "alice@firma.example" }],
                    "to": [{ "email": "carol@remote.example" }],
                    "subject": "Hello",
                    "bodyValues": { "body": { "value": "Hi" } }, "textBody": [{ "partId": "body", "type": "text/plain" }],
                } } }, "e"],
                ["EmailSubmission/set", { "accountId": id,
                    "create": { "send": { "identityId": &identity, "emailId": "#draft" } },
                    "onSuccessUpdateEmail": { "#send": { "keywords/$draft": null, "mailboxIds": { &sent: true } } },
                }, "s"],
            ]),
        )
        .await;
    let (name, moved) = &responses["s"][1];
    assert_eq!(name, "Email/set");
    assert_eq!(moved["updated"].as_object().map(|updated| updated.len()), Some(1), "{moved}");
    let email = responses["e"][0].1["created"]["draft"]["id"].as_str().unwrap().to_owned();
    let (_, got) = setup
        .one(&alice, "Email/get", json!({ "accountId": id, "ids": [&email], "properties": ["mailboxIds", "keywords"] }))
        .await;
    assert_eq!(got["list"][0]["mailboxIds"], json!({ &sent: true }), "{got}");
    assert_eq!(got["list"][0]["keywords"], json!({ "$seen": true }), "{got}");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_vacation_response_is_a_singleton_of_the_own_account(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let session = setup.jmap.session(&alice, "https://login.firma.example").await.unwrap();
    assert_eq!(session["primaryAccounts"][kernoid_jmap::VACATION], json!(alice.account.to_string()));
    let request =
        |calls: Value| json!({ "using": ["urn:ietf:params:jmap:core", kernoid_jmap::VACATION], "methodCalls": calls });
    let account = alice.account.to_string();
    let (jmap, caller) = (&setup.jmap, &alice);
    let run = |calls: Value| {
        let body = request(calls).to_string();
        async move { jmap.api(caller, body.as_bytes()).await }
    };

    let got = run(json!([["VacationResponse/get", { "accountId": account, "ids": null }, "g"]])).await.unwrap();
    let off = &got["methodResponses"][0][1];
    assert_eq!(
        off["list"][0],
        json!({ "id": "singleton", "isEnabled": false, "fromDate": null, "toDate": null,
        "subject": null, "textBody": null, "htmlBody": null })
    );
    let set = run(json!([["VacationResponse/set", { "accountId": account, "update": { "singleton": {
        "isEnabled": true, "toDate": "2026-11-09T00:00:00Z", "subject": "Away", "textBody": "Back on Monday." } },
        "create": { "x": {} }, "destroy": ["singleton"] }, "s"]]))
    .await
    .unwrap();
    let set = &set["methodResponses"][0][1];
    assert!(set["updated"].get("singleton").is_some(), "{set}");
    assert_eq!(
        (set["notCreated"]["x"]["type"].as_str(), set["notDestroyed"]["singleton"]["type"].as_str()),
        (Some("singleton"), Some("singleton"))
    );
    assert_ne!(set["oldState"], set["newState"]);
    let got = run(json!([["VacationResponse/get", { "accountId": account, "ids": ["singleton", "other"] }, "g"]]))
        .await
        .unwrap();
    let on = &got["methodResponses"][0][1];
    assert_eq!(
        (on["list"][0]["isEnabled"].as_bool(), on["list"][0]["toDate"].as_str()),
        (Some(true), Some("2026-11-09T00:00:00Z"))
    );
    assert_eq!(on["notFound"], json!(["other"]));
    let wrong = run(json!([["VacationResponse/set", { "accountId": account, "update": { "singleton": { "toDate": "monday" } } }, "s"]])).await.unwrap();
    assert_eq!(wrong["methodResponses"][0][1]["notUpdated"]["singleton"]["type"], "invalidProperties");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn emails_are_found_by_any_header(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice").await;
    let id = alice.account.to_string();
    let mail = setup.jmap.mail();
    let inbox = mail.mailbox_with_role(alice.account, Role::Inbox).await.unwrap();
    let mut ids = Vec::new();
    for (subject, header) in [
        ("Digest", "List-Id: Gardening <garden.lists.example>\r\n"),
        ("News", "List-Id: =?utf-8?q?K=C3=BCche?= <kitchen.lists.example>\r\nX-Empty:\r\n"),
        ("Hello", ""),
    ] {
        let raw = format!("From: a@x.example\r\nTo: alice@firma.example\r\nSubject: {subject}\r\n{header}\r\nText\r\n");
        let new = NewEmail { mailbox_ids: vec![inbox], keywords: Vec::new(), received_at: None };
        ids.push(mail.import_email(alice.account, raw.into(), new).await.unwrap().id.to_string());
    }
    let find = async |filter: Value| {
        let args = json!({ "accountId": id, "filter": filter, "sort": [{ "property": "receivedAt" }] });
        let (name, answer) = setup.one(&alice, "Email/query", args).await;
        if name == "error" {
            return vec![answer["type"].as_str().unwrap().to_owned()];
        }
        let mut found: Vec<String> = serde_json::from_value(answer["ids"].clone()).unwrap();
        found.sort_by_key(|id| ids.iter().position(|known| known == id));
        found
    };
    assert_eq!(find(json!({ "header": ["list-id"] })).await, ids[..2]);
    assert_eq!(find(json!({ "header": ["List-Id", "GARDEN"] })).await, ids[..1]);
    // Encoded words are read as the text they are.
    assert_eq!(find(json!({ "header": ["List-Id", "küche"] })).await, ids[1..2]);
    assert_eq!(find(json!({ "header": ["X-Empty"] })).await, ids[1..2]);
    assert_eq!(find(json!({ "header": ["Received"] })).await, Vec::<String>::new());
    assert_eq!(find(json!({ "subject": "news", "header": ["List-Id"] })).await, ids[1..2]);
    let not = json!({ "operator": "NOT", "conditions": [{ "header": ["List-Id"] }] });
    assert_eq!(find(not).await, ids[2..]);
    let any = json!({ "operator": "OR", "conditions": [{ "subject": "hello" }, { "header": ["List-Id", "garden"] }] });
    assert_eq!(find(any).await, [ids[0].clone(), ids[2].clone()]);
    for wrong in [json!([]), json!("List-Id"), json!(["a", "b", "c"])] {
        assert_eq!(find(json!({ "header": wrong })).await, ["invalidArguments"]);
    }
    assert_eq!(find(json!({ "headers": ["List-Id"] })).await, ["unsupportedFilter"]);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn submissions_stop_at_the_limit_of_sending(pool: PgPool) {
    use kernoid_mail::sending::{SENT, Sending, account_scope, limits, tenant_scope};
    let mut setup = setup(pool.clone()).await;
    limits::migrate(&pool.clone().into()).await.unwrap();
    let mail = setup.jmap.mail().clone().with_sending(Sending {
        limits: limits::Limits::new(pool.clone()),
        per_account: Some(2),
        per_tenant: Some(3),
        refused: Some(50),
    });
    setup.jmap = Jmap::new(mail.clone(), 1_000_000, jiff::SignedDuration::from_hours(24 * 5));
    let (alice, bob) = (setup.caller("alice").await, setup.caller("bob").await);
    let submit = async |caller: &Caller, to: &[&str], hold: bool| {
        let id = caller.account.to_string();
        let drafts = mail.mailbox_with_role(caller.account, Role::Drafts).await.unwrap().to_string();
        let (_, identities) = setup.one(caller, "Identity/get", json!({ "accountId": id })).await;
        let to: Vec<Value> = to.iter().map(|to| json!({ "email": to })).collect();
        let (_, set) = setup
            .one(
                caller,
                "Email/set",
                json!({ "accountId": id, "create": { "e": {
                    "mailboxIds": { &drafts: true }, "from": [{ "email": &caller.username }], "to": to, "subject": "Hi",
                } } }),
            )
            .await;
        let mut submission = json!({ "identityId": identities["list"][0]["id"], "emailId": set["created"]["e"]["id"] });
        if hold {
            let rcpt: Vec<Value> = to.iter().map(|to| json!({ "email": to["email"], "parameters": null })).collect();
            submission["envelope"] = json!({
                "mailFrom": { "email": &caller.username, "parameters": { "HOLDFOR": "60" } }, "rcptTo": rcpt,
            });
        }
        let (_, set) =
            setup.one(caller, "EmailSubmission/set", json!({ "accountId": id, "create": { "s": submission } })).await;
        set
    };

    // A message held for later counts when it is submitted.
    let set = submit(&alice, &["carol@remote.example"], true).await;
    assert!(set["created"]["s"]["id"].is_string(), "{set}");
    let set = submit(&alice, &["bob@firma.example", "carol@remote.example"], false).await;
    assert_eq!(set["notCreated"]["s"]["type"], "rateLimit", "{set}");
    let set = submit(&alice, &["bob@firma.example"], false).await;
    assert!(set["created"]["s"]["id"].is_string(), "{set}");
    // Bob is below his own limit, but the tenant's has only one left.
    let set = submit(&bob, &["alice@firma.example", "carol@remote.example"], false).await;
    assert_eq!(set["notCreated"]["s"]["type"], "rateLimit", "{set}");
    let set = submit(&bob, &["alice@firma.example"], false).await;
    assert!(set["created"]["s"]["id"].is_string(), "{set}");

    // Stopped by an administrator: another answer, since waiting is not what helps.
    let mut connection = pool.acquire().await.unwrap();
    let (scope, within) = (account_scope(bob.account), tenant_scope(setup.tenant));
    limits::store_block(&mut *connection, SENT.name, &scope, &within, None, "administrator").await.unwrap();
    drop(connection);
    let set = submit(&bob, &["alice@firma.example"], false).await;
    assert_eq!(set["notCreated"]["s"]["type"], "forbiddenToSend", "{set}");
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

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_hold_keeps_emails(pool: PgPool) {
    let setup = setup(pool.clone()).await;
    let alice = setup.caller("alice").await;
    let account = alice.account.to_string();
    let (_, made) =
        setup.one(&alice, "Mailbox/set", json!({ "accountId": account, "create": { "m": { "name": "Case" } } })).await;
    let mailbox = made["created"]["m"]["id"].as_str().unwrap().to_owned();
    let email = json!({ "mailboxIds": { &mailbox: true }, "subject": "Case",
        "bodyValues": { "t": { "value": "x" } }, "textBody": [{ "partId": "t", "type": "text/plain" }] });
    let create = json!({ "accountId": account, "create": { "a": email, "b": email } });
    let (_, made) = setup.one(&alice, "Email/set", create).await;
    let of = |key: &str| made["created"][key]["id"].as_str().unwrap().to_owned();
    let (a, b) = (of("a"), of("b"));
    hold(&pool, alice.account, "object", &a).await;

    // Of several only the held one stays.
    let (_, gone) = setup.one(&alice, "Email/set", json!({ "accountId": account, "destroy": [a, b] })).await;
    held(&gone, &a);
    assert_eq!(gone["destroyed"], json!([b]));
    let destroy = json!({ "accountId": account, "destroy": [mailbox], "onDestroyRemoveEmails": true });
    let (_, gone) = setup.one(&alice, "Mailbox/set", destroy.clone()).await;
    held(&gone, &mailbox);
    lift(&pool).await;
    let (_, gone) = setup.one(&alice, "Mailbox/set", destroy).await;
    assert_eq!(gone["destroyed"], json!([mailbox]));
}
