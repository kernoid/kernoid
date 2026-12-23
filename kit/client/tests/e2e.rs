// SPDX-License-Identifier: MIT
//! End-to-end encrypted mail against a server that records what it is sent (KPR 0006, 4–5): unlocking the key with
//! the recovery code, the summaries of the list, reading an encrypted email, sending one encrypted, and forwarding the
//! attachments of one, decrypted in memory. The keys are made here with kernoid-crypt's OpenPGP, as the web app makes them.

mod support;

use std::sync::{Arc, OnceLock};

use kernoid_client::{
    Client, Options,
    e2e::{E2e, OPENPGP, Outgoing, Plan},
    mail::{self, Draft, Identity, parse_addresses},
};
use kernoid_codec::base64::STANDARD;
use kernoid_crypt::openpgp::{
    Kind, PublicKey, SecretKey, compose,
    keys::{normalize_recovery_code, recovery_code},
    mime,
};
use serde_json::{Value, json};
use support::{Answer, Request, Server};

/// Alice's key in use, a retired one of hers, Bob's – made once, as Argon2 and the keys take a while.
struct Keys {
    alice: SecretKey,
    retired: SecretKey,
    bob: SecretKey,
    code: String,
}

fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| Keys {
        alice: SecretKey::generate(Kind::Pqc, &["alice@firma.example"]).unwrap(),
        retired: SecretKey::generate(Kind::Compatible, &["alice@firma.example"]).unwrap(),
        bob: SecretKey::generate(Kind::Compatible, &["bob@x.example"]).unwrap(),
        code: recovery_code(),
    })
}

fn b64(data: &[u8]) -> String {
    STANDARD.encode(data)
}

fn session() -> Value {
    let all = json!({ "urn:ietf:params:jmap:mail": {}, "urn:ietf:params:jmap:submission": {}, OPENPGP: {} });
    json!({
        "capabilities": { "urn:ietf:params:jmap:core": {}, "urn:ietf:params:jmap:mail": {},
                          "urn:ietf:params:jmap:submission": {}, OPENPGP: {} },
        "accounts": { "A": { "name": "alice@firma.example", "isPersonal": true, "accountCapabilities": all } },
        "primaryAccounts": { "urn:ietf:params:jmap:mail": "A", "urn:ietf:params:jmap:submission": "A", OPENPGP: "A" },
        "username": "alice@firma.example",
        "apiUrl": "/jmap/api",
        "downloadUrl": "/jmap/download/{accountId}/{blobId}/{name}?accept={type}",
        "uploadUrl": "/jmap/upload/{accountId}/",
        "eventSourceUrl": "/jmap/eventsource",
        "state": "s1",
    })
}

/// Bob's message to Alice, encrypted to her key and signed by his – as kernoid stores it after encrypting it on
/// arrival, or as Bob's app sends it.
fn message() -> Vec<u8> {
    message_from("Bob", "bob@x.example")
}

/// The same with another `From` inside – still signed by Bob.
fn message_from(name: &str, email: &str) -> Vec<u8> {
    let draft = compose::Draft {
        from: Some(compose::Mailbox { name: Some(name.into()), email: email.into() }),
        to: vec![compose::Mailbox { name: None, email: "alice@firma.example".into() }],
        subject: "The secret plan".into(),
        message_id: "m1@x.example".into(),
        date: "Fri, 30 Oct 2026 10:00:00 +0100".into(),
        text: "Meet at noon.".into(),
        attachments: vec![compose::Attachment {
            name: "plan.txt".into(),
            media_type: "text/plain".into(),
            data: b64(b"step one"),
        }],
        ..compose::Draft::default()
    };
    let raw = compose::build(&draft).unwrap();
    let keys = keys();
    mime::encrypt_message(&raw, &[&keys.alice.public()], Some(&keys.bob)).unwrap()
}

/// The summary of `message`, encrypted to `key`.
fn summary(key: &PublicKey) -> String {
    let raw = compose::build(&compose::Draft {
        from: Some(compose::Mailbox { name: None, email: "bob@x.example".into() }),
        subject: "The secret plan".into(),
        message_id: "m1@x.example".into(),
        date: "Fri, 30 Oct 2026 10:00:00 +0100".into(),
        text: "Meet at noon.".into(),
        ..compose::Draft::default()
    })
    .unwrap();
    b64(&mime::encrypted_summary(&raw, &[key]).unwrap())
}

fn method(name: &str, arguments: &Value, stored: &Stored) -> Value {
    let account = arguments["accountId"].clone();
    let keys = keys();
    match name {
        "OpenPgpKey/get" => json!({ "accountId": account, "list": [
            { "id": keys.alice.fingerprint(), "kind": "pqc", "publicKey": b64(&keys.alice.public().to_bytes().unwrap()),
              "created": "2026-10-30T09:00:00Z", "retired": null, "copies": { "recovery": stored.alice_copy } },
            { "id": keys.retired.fingerprint(), "kind": "compatible", "publicKey": b64(&keys.retired.public().to_bytes().unwrap()),
              "created": "2026-10-01T09:00:00Z", "retired": "2026-10-30T09:00:00Z", "copies": { "recovery": stored.retired_copy } },
        ] }),
        "E2eSettings/get" => json!({ "accountId": account, "list": [
            { "id": "singleton", "mail": false, "policy": { "mail": "allowed", "recovery": false }, "recoveryKey": null },
        ] }),
        "OpenPgpKey/lookup" => {
            let list: Vec<Value> = arguments["emails"]
                .as_array()
                .unwrap()
                .iter()
                .map(|email| {
                    let found = match email.as_str().unwrap() {
                        "bob@x.example" => vec![json!({ "id": keys.bob.fingerprint(), "kind": "compatible",
                            "publicKey": b64(&keys.bob.public().to_bytes().unwrap()), "source": "wkd" })],
                        "alice@firma.example" => vec![json!({ "id": keys.alice.fingerprint(), "kind": "pqc",
                            "publicKey": b64(&keys.alice.public().to_bytes().unwrap()), "source": "directory" })],
                        _ => Vec::new(),
                    };
                    json!({ "email": email, "keys": found })
                })
                .collect();
            json!({ "accountId": account, "list": list })
        }
        "Mailbox/get" => json!({ "accountId": account, "list": [
            { "id": "m1", "name": "Inbox", "role": "inbox" },
            { "id": "m2", "name": "Drafts", "role": "drafts" },
            { "id": "m3", "name": "Sent", "role": "sent" },
        ] }),
        "Email/query" => json!({ "accountId": account, "ids": ["e1", "e2", "e3"], "total": 3 }),
        // e1 encrypted to the key in use, e2 to the retired key, e3 plain. The server knows only `[...]`.
        "Email/get" => json!({ "accountId": account, "list": [
            { "id": "e1", "threadId": "t1", "mailboxIds": { "m1": true }, "keywords": {}, "subject": "[...]",
              "from": [{ "name": "Bob", "email": "bob@x.example" }], "receivedAt": "2026-10-30T09:00:00Z",
              "preview": "This is an OpenPGP/MIME encrypted message", "hasAttachment": true, "blobId": "R1",
              "kernoid:encrypted": true, "kernoid:encryptedSummary": stored.summary_current,
              "textBody": [{ "partId": "1", "type": "text/plain" }], "bodyValues": { "1": { "value": "This is an OpenPGP/MIME encrypted message" } },
              "attachments": [{ "partId": "3", "blobId": "B3", "type": "application/octet-stream", "name": "encrypted.asc" }] },
            { "id": "e2", "threadId": "t2", "mailboxIds": { "m1": true }, "keywords": {}, "subject": "[...]",
              "receivedAt": "2026-10-01T09:00:00Z", "kernoid:encrypted": true,
              "kernoid:encryptedSummary": stored.summary_retired },
            { "id": "e3", "threadId": "t3", "mailboxIds": { "m1": true }, "keywords": {}, "subject": "Plain",
              "receivedAt": "2026-09-01T09:00:00Z", "bcc": [{ "email": "dave@x.example" }], "inReplyTo": ["m0@x.example"],
              "kernoid:encrypted": false, "kernoid:encryptedSummary": null },
        ] }),
        "Email/import" => json!({ "accountId": account, "created": { "draft": { "id": "e9" } } }),
        "EmailSubmission/set" => json!({ "accountId": account, "created": { "send": { "id": "s1" } } }),
        _ => json!({ "type": "unknownMethod" }),
    }
}

/// What the server answers with, made once per test: copies and summaries cost an Argon2 or an encryption each.
struct Stored {
    alice_copy: Value,
    retired_copy: Value,
    summary_current: String,
    summary_retired: String,
    message: Vec<u8>,
}

fn server() -> Server {
    server_with(message())
}

fn server_with(message: Vec<u8>) -> Server {
    let keys = keys();
    let copy = |key: &SecretKey| json!({ "protected": b64(&key.protect(&normalize_recovery_code(&keys.code)).unwrap()), "salt": null });
    let stored = Arc::new(Stored {
        alice_copy: copy(&keys.alice),
        retired_copy: copy(&keys.retired),
        summary_current: summary(&keys.alice.public()),
        summary_retired: summary(&keys.retired.public()),
        message,
    });
    Server::start(move |request: &Request| match (request.method.as_str(), request.path.split('?').next().unwrap()) {
        ("GET", "/.well-known/jmap") => Answer::redirect("/jmap/session"),
        ("GET", "/jmap/session") => Answer::json(200, session()),
        ("POST", "/jmap/api") => {
            let responses: Vec<Value> = request
                .calls()
                .iter()
                .zip(request.json()["methodCalls"].as_array().unwrap())
                .map(|((name, arguments), call)| {
                    let mut answer = method(name, arguments, &stored);
                    if let (Some(ids), Some(list)) = (arguments["ids"].as_array(), answer["list"].as_array().cloned()) {
                        answer["list"] = json!(list.into_iter().filter(|o| ids.contains(&o["id"])).collect::<Vec<_>>());
                    }
                    let name = if answer.get("type").is_some() { "error" } else { name.as_str() };
                    json!([name, answer, call[2]])
                })
                .collect();
            Answer::json(200, json!({ "methodResponses": responses, "sessionState": "s1" }))
        }
        ("GET", "/jmap/download/A/R1/message.eml") => Answer::bytes(&stored.message),
        ("POST", "/jmap/upload/A/") => Answer::json(
            201,
            json!({ "accountId": "A", "blobId": "U1", "type": request.header("content-type"), "size": request.body.len() }),
        ),
        _ => Answer::json(404, json!({ "type": "about:blank", "status": 404 })),
    })
}

async fn connect(server: &Server) -> Client {
    let url = kernoid_client::session_url(Some(&server.origin), "alice@firma.example").unwrap();
    Client::connect(&url, "alice@firma.example", "app-password", &Options::default()).await.unwrap()
}

fn identity() -> Identity {
    Identity { id: "i1".into(), name: "Alice".into(), email: "alice@firma.example".into() }
}

#[tokio::test(flavor = "multi_thread")]
async fn unlocking_with_the_recovery_code() {
    let server = server();
    let client = connect(&server).await;
    let mut e2e = E2e::load(&client).await.unwrap();
    assert!(e2e.available && e2e.has_key() && !e2e.is_unlocked());
    assert_eq!(e2e.current_key().unwrap().id, keys().alice.fingerprint());
    assert_eq!((e2e.settings.policy.mail.as_str(), e2e.settings.policy.recovery), ("allowed", false));
    // An account with a key gets no second one here.
    let error = e2e.setup(&client, kernoid_crypt::openpgp::Kind::Pqc).await.unwrap_err();
    assert!(error.to_string().contains("has a key already"), "{error}");
    let error = e2e.unlock("0000-0000-0000-0000-0000-0000-0000-0000").unwrap_err();
    assert!(error.to_string().contains("wrong passphrase"), "{error}");
    assert!(!e2e.is_unlocked());
    // As people type it: lower case, without the dashes.
    e2e.unlock(&keys().code.to_lowercase().replace('-', " ")).unwrap();
    assert!(e2e.is_unlocked());
    assert!(!format!("{e2e:?}").contains("BEGIN"), "no key in Debug");
    e2e.lock();
    assert!(!e2e.is_unlocked());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_list_shows_decrypted_summaries() {
    let server = server();
    let client = connect(&server).await;
    let (mut list, _) = mail::emails(&client, "A", Some("m1"), "", 0, 50).await.unwrap();
    let request = server.api_requests().pop().unwrap();
    assert_eq!(request.json()["using"], json!(["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", OPENPGP]));
    let properties = &request.calls()[1].1["properties"];
    assert!(properties.as_array().unwrap().contains(&json!("kernoid:encryptedSummary")), "{properties}");
    let mut e2e = E2e::load(&client).await.unwrap();
    // Locked: as the server has them.
    for email in &mut list {
        e2e.open_summary(email);
    }
    assert!(list[0].encrypted && !list[0].opened);
    assert_eq!(list[0].subject.as_deref(), Some("[...]"));
    e2e.unlock(&keys().code).unwrap();
    for email in &mut list {
        e2e.open_summary(email);
    }
    assert!(list[0].opened);
    assert_eq!(list[0].subject.as_deref(), Some("The secret plan"));
    assert_eq!(list[0].preview, "Meet at noon.");
    // Encrypted to the retired key, which the same code opened.
    assert!(list[1].opened, "the retired key decrypts its mail");
    assert!(!list[2].encrypted && !list[2].opened);
    assert_eq!(list[2].subject.as_deref(), Some("Plain"));
}

#[tokio::test(flavor = "multi_thread")]
async fn reading_an_encrypted_email() {
    let server = server();
    let client = connect(&server).await;
    let mut e2e = E2e::load(&client).await.unwrap();
    let email = mail::email(&client, "A", "e1").await.unwrap().unwrap();
    // Locked: nothing of the outer message is shown, nothing downloaded.
    let locked = e2e.open(&client, "A", email.clone()).await.unwrap();
    assert!(locked.sealed.unwrap().locked);
    assert!(locked.attachments.is_empty() && locked.text(80).is_empty());
    assert!(!server.requests().iter().any(|r| r.path.starts_with("/jmap/download/")));

    e2e.unlock(&keys().code).unwrap();
    let read = e2e.open(&client, "A", email).await.unwrap();
    let sealed = read.sealed.unwrap();
    assert!(!sealed.locked && sealed.signed && sealed.verified, "{sealed:?}");
    assert_eq!(read.summary.subject.as_deref(), Some("The secret plan"));
    assert!(read.claimed_from.is_none());
    assert_eq!(read.text(80), "Meet at noon.");
    assert_eq!(read.message_id.as_deref(), Some(&["m1@x.example".to_owned()][..]));
    assert_eq!(read.attachments.len(), 1);
    let part = &read.attachments[0];
    assert_eq!(part.name.as_deref(), Some("plan.txt"));
    assert!(part.blob_id.is_none());
    assert_eq!(read.part(part).unwrap().unwrap(), b"step one");
    // The raw message was downloaded; nothing went to Email/parse.
    assert!(server.requests().iter().any(|r| r.path.starts_with("/jmap/download/A/R1/")));
    assert!(!server.api_requests().iter().flat_map(|r| r.calls()).any(|(name, _)| name == "Email/parse"));
}

#[tokio::test(flavor = "multi_thread")]
async fn another_sender_named_inside_is_only_claimed() {
    use kernoid_client::reply::{Kind, Phrases, start};
    // Bob writes in the name of Alice's boss, encrypted and signed – with his own key, from his own address.
    let server = server_with(message_from("The boss", "boss@firma.example"));
    let client = connect(&server).await;
    let mut e2e = E2e::load(&client).await.unwrap();
    e2e.unlock(&keys().code).unwrap();
    let mut email = mail::email(&client, "A", "e1").await.unwrap().unwrap();
    let outer = parse_addresses("answers@x.example");
    email.reply_to = Some(outer.clone());
    let read = e2e.open(&client, "A", email.clone()).await.unwrap();
    assert_eq!(read.summary.from.as_deref().unwrap()[0].email, "bob@x.example");
    assert_eq!(read.claimed_from.as_deref().unwrap()[0].email, "boss@firma.example");
    assert!(read.sealed.unwrap().verified, "signed by Bob, who is shown");
    // An answer goes where the message as delivered says, and quotes who is shown.
    let reply = start(Kind::Reply, Some((&read, "Hi")), &[identity()], &Phrases::default());
    assert_eq!(reply.to, outer);
    assert!(reply.body.contains("bob@x.example") && !reply.body.contains("boss@firma.example"), "{}", reply.body);

    // Delivered from somebody else: his signature speaks for nobody shown.
    email.summary.from = Some(parse_addresses("mallory@evil.example"));
    let read = e2e.open(&client, "A", email.clone()).await.unwrap();
    assert_eq!(read.summary.from.as_deref().unwrap()[0].email, "mallory@evil.example");
    assert!(read.claimed_from.is_some() && !read.sealed.unwrap().verified);

    // Without a sender outside nobody is shown.
    email.summary.from = None;
    let read = e2e.open(&client, "A", email).await.unwrap();
    assert!(read.summary.from.unwrap_or_default().is_empty() && read.claimed_from.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn sending_encrypted_to_recipients_with_keys() {
    let server = server();
    let client = connect(&server).await;
    let boxes = mail::mailboxes(&client, "A").await.unwrap();
    let mut e2e = E2e::load(&client).await.unwrap();
    let draft = Draft {
        to: parse_addresses("Bob <bob@x.example>"),
        subject: "Re: The secret plan".into(),
        body: "Noon it is.".into(),
        in_reply_to: vec!["m1@x.example".into()],
        ..Draft::default()
    };
    let identity = identity();
    // Locked: plain, and why.
    let Plan::Plain(reason) = e2e.plan(&client, "A", &identity, &draft).await else { panic!("sealed while locked") };
    assert!(reason.contains("locked"), "{reason}");
    e2e.unlock(&keys().code).unwrap();
    // A recipient without a key, or Bcc: plain.
    let carol = Draft { cc: parse_addresses("carol@y.example"), ..draft.clone() };
    let Plan::Plain(reason) = e2e.plan(&client, "A", &identity, &carol).await else {
        panic!("sealed without Carol's key")
    };
    assert!(reason.contains("carol@y.example has no key"), "{reason}");
    let hidden = Draft { bcc: parse_addresses("dave@x.example"), ..draft.clone() };
    assert!(matches!(e2e.plan(&client, "A", &identity, &hidden).await, Plan::Plain(_)));
    let Plan::Sealed(recipients) = e2e.plan(&client, "A", &identity, &draft).await else { panic!("not sealed") };
    assert_eq!(recipients.len(), 2, "Bob's key and Alice's own");

    let directory = std::env::temp_dir().join(format!("kernoid-client-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("notes.txt");
    std::fs::write(&file, "bring cake").unwrap();
    let files = [file];
    let outgoing = Outgoing { account: "A", identity: &identity, draft: &draft, files: &files, boxes: &boxes };
    e2e.send(&client, outgoing, &recipients).await.unwrap();
    std::fs::remove_dir_all(&directory).unwrap();

    // The upload is the PGP/MIME message; Bob reads it, signed by Alice; the file is inside.
    let upload = server.requests().into_iter().find(|r| r.path == "/jmap/upload/A/").unwrap();
    assert_eq!(upload.header("content-type"), Some("message/rfc822"));
    assert!(mime::is_encrypted(&upload.body));
    let text = String::from_utf8_lossy(&upload.body);
    assert!(!text.contains("Noon it is") && !text.contains("bring cake") && text.contains("Subject: [...]"));
    let keys = keys();
    let opened = mime::decrypt_message(&upload.body, &[&keys.bob], &[&keys.alice.public()]).unwrap();
    assert!(opened.verified_by.is_some());
    let parsed = compose::parse(&opened.data).unwrap();
    assert_eq!(parsed.subject.as_deref(), Some("Re: The secret plan"));
    assert_eq!(parsed.in_reply_to, ["m1@x.example"]);
    assert_eq!(parsed.text.as_deref().map(str::trim), Some("Noon it is."));
    assert_eq!(compose::part(&opened.data, parsed.attachments[0].index).unwrap(), b"bring cake");
    // Alice can read her copy in Sent.
    assert!(mime::decrypt_message(&upload.body, &[&keys.alice], &[]).is_ok());

    let calls = server.api_requests().pop().unwrap().calls();
    let imported = &calls[0].1["emails"]["draft"];
    assert_eq!(calls[0].0, "Email/import");
    assert_eq!(imported["blobId"], "U1");
    assert_eq!(imported["mailboxIds"], json!({ "m2": true }));
    assert_eq!(imported["keywords"], json!({ "$draft": true, "$seen": true }));
    let summary = STANDARD.decode(imported["kernoid:encryptedSummary"].as_str().unwrap()).unwrap();
    assert_eq!(
        mime::decrypt_summary(&summary, &[&keys.alice]).unwrap().subject.as_deref(),
        Some("Re: The secret plan")
    );
    assert!(mime::decrypt_summary(&summary, &[&keys.bob]).is_err(), "the summary is for the sender only");
    assert_eq!(calls[1].0, "EmailSubmission/set");
    assert_eq!(
        calls[1].1["create"]["send"],
        json!({ "identityId": "i1", "emailId": "#draft", "envelope": {
            "mailFrom": { "email": "alice@firma.example", "parameters": null },
            "rcptTo": [{ "email": "bob@x.example", "parameters": null }],
        } })
    );
    assert_eq!(
        calls[1].1["onSuccessUpdateEmail"]["#send"],
        json!({ "keywords/$draft": null, "mailboxIds": { "m3": true } })
    );
    // No Email/set: the server never saw the text.
    assert!(!server.api_requests().iter().flat_map(|r| r.calls()).any(|(name, _)| name == "Email/set"));
}

#[tokio::test(flavor = "multi_thread")]
async fn drafts_kept_encrypted_to_the_own_key() {
    let server = server();
    let client = connect(&server).await;
    let boxes = mail::mailboxes(&client, "A").await.unwrap();
    let mut e2e = E2e::load(&client).await.unwrap();
    e2e.unlock(&keys().code).unwrap();
    let draft = Draft { to: parse_addresses("carol@y.example"), subject: "Later".into(), ..Draft::default() };
    let Plan::Sealed(own) = e2e.draft_plan(&client, "A", &identity(), &draft) else { panic!("not sealed") };
    let outgoing = Outgoing { account: "A", identity: &identity(), draft: &draft, files: &[], boxes: &boxes };
    e2e.keep(&client, outgoing, &own).await.unwrap();
    let calls = server.api_requests().pop().unwrap().calls();
    assert_eq!(calls.len(), 1, "kept, not submitted");
    let upload = server.requests().into_iter().find(|r| r.path == "/jmap/upload/A/").unwrap();
    assert!(mime::decrypt_message(&upload.body, &[&keys().alice], &[]).is_ok());
    // Not from the own account: plain.
    assert!(matches!(e2e.draft_plan(&client, "S", &identity(), &draft), Plan::Plain(_)));
}

#[tokio::test(flavor = "multi_thread")]
async fn forwarding_the_attachments_of_an_encrypted_email() {
    let server = server();
    let client = connect(&server).await;
    let boxes = mail::mailboxes(&client, "A").await.unwrap();
    let mut e2e = E2e::load(&client).await.unwrap();
    e2e.unlock(&keys().code).unwrap();
    let email = mail::email(&client, "A", "e1").await.unwrap().unwrap();
    let read = e2e.open(&client, "A", email).await.unwrap();
    // The attachment is on the server only inside the encrypted message: decrypted here, held in memory.
    let inline = read.decrypted_attachments().unwrap();
    assert_eq!(inline.len(), 1);
    assert_eq!((inline[0].name.as_str(), inline[0].data.as_slice()), ("plan.txt", &b"step one"[..]));
    assert!(!format!("{:?}", inline[0]).contains("step one"), "the content is not in Debug");

    let draft = Draft {
        to: parse_addresses("Bob <bob@x.example>"),
        subject: "Fwd: The secret plan".into(),
        body: "See the plan.".into(),
        ..Draft::default()
    };
    let Plan::Sealed(recipients) = e2e.plan(&client, "A", &identity(), &draft).await else { panic!("not sealed") };
    let outgoing = Outgoing { account: "A", identity: &identity(), draft: &draft, files: &[], boxes: &boxes };
    e2e.send_with(&client, outgoing, &inline, &recipients).await.unwrap();

    // Bob finds the file inside the forward; nothing of it reached the server in the clear.
    let upload = server.requests().into_iter().find(|r| r.path == "/jmap/upload/A/").unwrap();
    assert!(!String::from_utf8_lossy(&upload.body).contains("step one"));
    let opened = mime::decrypt_message(&upload.body, &[&keys().bob], &[&keys().alice.public()]).unwrap();
    let parsed = compose::parse(&opened.data).unwrap();
    assert_eq!(parsed.attachments.len(), 1);
    assert_eq!(parsed.attachments[0].name.as_deref(), Some("plan.txt"));
    assert_eq!(compose::part(&opened.data, parsed.attachments[0].index).unwrap(), b"step one");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_to_go_on_with() {
    let server = server();
    let client = connect(&server).await;
    let mut e2e = E2e::load(&client).await.unwrap();
    let email = mail::email(&client, "A", "e1").await.unwrap().unwrap();
    let locked = e2e.open(&client, "A", email.clone()).await.unwrap();
    assert!(mail::draft(&client, "A", &locked).await.is_err());
    e2e.unlock(&keys().code).unwrap();
    let open = e2e.open(&client, "A", email).await.unwrap();
    let draft = mail::draft(&client, "A", &open).await.unwrap();
    assert_eq!((draft.subject.as_str(), draft.body.as_str()), ("The secret plan", "Meet at noon."));
    assert_eq!(draft.to[0].email, "alice@firma.example");
    // What it has attached is in memory, not on the server.
    assert!(draft.attachments.is_empty());
    assert_eq!(open.decrypted_attachments().unwrap().len(), 1);
    // Of another one the server is asked for what reading it does not tell.
    let plain = mail::email(&client, "A", "e3").await.unwrap().unwrap();
    let draft = mail::draft(&client, "A", &plain).await.unwrap();
    assert_eq!((draft.subject.as_str(), draft.bcc[0].email.as_str()), ("Plain", "dave@x.example"));
    assert_eq!(draft.in_reply_to, ["m0@x.example"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_in_memory_uploaded_for_a_plain_message() {
    let server = server();
    let client = connect(&server).await;
    let file =
        mail::InlineFile { name: "plan.txt".into(), media_type: "text/plain".into(), data: b"step one".to_vec() };
    let attachment = mail::attach_bytes(&client, "A", &file).await.unwrap();
    assert_eq!((attachment.blob_id.as_str(), attachment.name.as_str(), attachment.size), ("U1", "plan.txt", 8));
    let upload = server.requests().into_iter().find(|r| r.path == "/jmap/upload/A/").unwrap();
    assert_eq!((upload.header("content-type"), upload.body.as_slice()), (Some("text/plain"), &b"step one"[..]));
}

/// The entries of an encrypted list as the server has them: ids and ciphertexts.
type Entries = Arc<std::sync::Mutex<Vec<(String, String)>>>;

/// A server that keeps one encrypted task list, blind: entries by id, a state that counts up. Before the first change of
/// an entry another device is faster.
fn list_server() -> (Server, Entries) {
    use kernoid_crypt::openpgp::message;
    let keys = keys();
    let copy =
        json!({ "protected": b64(&keys.alice.protect(&normalize_recovery_code(&keys.code)).unwrap()), "salt": null });
    // As the web app makes and writes them.
    let list = SecretKey::generate(Kind::Pqc, &["collection-1@vault.invalid"]).unwrap();
    let wrapped = message::encrypt(list.export().unwrap().as_bytes(), &[&keys.alice.public()], None, false).unwrap();
    let write = |value: Value| {
        b64(&message::encrypt(value.to_string().as_bytes(), &[&list.public()], Some(&keys.alice), false).unwrap())
    };
    let series = |title: &str| {
        write(json!({ "@type": "Task", "uid": "u1", "title": title, "created": "2026-12-01T00:00:00Z",
            "updated": "2026-12-01T00:00:00Z", "start": "2026-12-01T08:00:00", "due": "2026-12-01T08:30:00",
            "timeZone": "Europe/Berlin",
            "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "daily", "interval": 2 },
            "recurrenceOverrides": { "2026-12-21T08:00:00": { "progress": "completed" },
                                     "2026-12-23T08:00:00": { "excluded": true } } }))
    };
    let (first, second) = (series("Water"), series("Water the roses"));
    let kept = Arc::new(std::sync::Mutex::new(vec![("i1".to_owned(), first), ("bad".to_owned(), b64(b"no message"))]));
    let (entries, state) = (kept.clone(), std::sync::Mutex::new(1));
    let secret = b64(list.export().unwrap().as_bytes());
    let wrapped = b64(&wrapped);
    // For the test to read with.
    kept.lock().unwrap().push(("key".into(), secret));
    let mut session = session();
    for part in ["/capabilities", "/accounts/A/accountCapabilities"] {
        session.pointer_mut(part).unwrap()["urn:ietf:params:jmap:tasks"] = json!({});
    }
    let server = Server::start(move |request: &Request| match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/.well-known/jmap") => Answer::redirect("/jmap/session"),
        ("GET", "/jmap/session") => Answer::json(200, session.clone()),
        _ => {
            let (name, arguments) = request.calls().remove(0);
            let mut entries = entries.lock().unwrap();
            let mut state = state.lock().unwrap();
            let answer = match name.as_str() {
                "OpenPgpKey/get" => json!({ "list": [{ "id": keys.alice.fingerprint(), "kind": "pqc", "publicKey": "",
                    "retired": null, "copies": { "recovery": copy } }] }),
                "CollectionKey/get" => json!({ "list": [{ "id": "l", "sealed": wrapped }] }),
                "SealedItem/get" => {
                    let wanted = |id: &str| arguments["ids"].as_array().is_none_or(|ids| ids.contains(&json!(id)));
                    let list: Vec<Value> = entries
                        .iter()
                        .filter(|(id, _)| id != "key" && wanted(id))
                        .map(|(id, data)| json!({ "id": id, "data": data }))
                        .collect();
                    json!({ "state": state.to_string(), "list": list })
                }
                "SealedItem/set" if *state == 1 && arguments["update"].is_object() => {
                    *state = 2;
                    entries[0].1 = second.clone();
                    json!({ "type": "stateMismatch" })
                }
                "SealedItem/set" => {
                    assert_eq!(arguments["collectionId"], "l");
                    *state += 1;
                    for (id, change) in arguments["update"].as_object().into_iter().flatten() {
                        entries.iter_mut().find(|(kept, _)| kept == id).unwrap().1 =
                            change["data"].as_str().unwrap().into();
                    }
                    if let Some(data) = arguments["create"]["e"]["data"].as_str() {
                        entries.push(("i2".into(), data.into()));
                    }
                    json!({ "created": { "e": { "id": "i2" } } })
                }
                _ => json!({ "list": [] }),
            };
            let name = if answer["type"].is_string() { "error" } else { name.as_str() };
            let mut responses = vec![json!([name, answer, request.json()["methodCalls"][0][2]])];
            if let Some(more) = request.json()["methodCalls"].get(1) {
                responses.push(json!([more[0], { "list": [] }, more[2]]));
            }
            Answer::json(200, json!({ "methodResponses": responses, "sessionState": "s1" }))
        }
    });
    (server, kept)
}

#[tokio::test(flavor = "multi_thread")]
async fn tasks_of_an_encrypted_list() {
    use kernoid_client::{
        e2e::Shut,
        tasks::{TaskList, sealed},
    };
    let (server, kept) = list_server();
    let entry = |id: &str| -> (Value, bool) {
        let kept = kept.lock().unwrap();
        let find = |id: &str| STANDARD.decode(&kept.iter().find(|(kept, _)| kept == id).unwrap().1).unwrap();
        let key = SecretKey::import(&find("key")).unwrap();
        let opened = kernoid_crypt::openpgp::message::decrypt(&find(id), &[&key], &[&keys().alice.public()]).unwrap();
        (serde_json::from_slice(&opened.data).unwrap(), opened.verified_by.is_some())
    };
    let client = connect(&server).await;
    let mut e2e = E2e::load(&client).await.unwrap();
    let list = TaskList { id: "l".into(), account: "A".into(), ..TaskList::default() };
    assert_eq!(sealed::tasks(&client, &mut e2e, &list).await.unwrap().err(), Some(Shut::Locked));
    e2e.unlock(&keys().code).unwrap();

    // What the web app wrote is read – and what is no entry left out.
    let now: jiff::ZonedDateTime = "2026-12-23T12:00[Europe/Berlin]".parse().unwrap();
    let mut found = sealed::current(&client, &mut e2e, &list, &now).await.unwrap().unwrap();
    // Every other day: the 21st is done, the 23rd left out.
    assert_eq!(found.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(), ["i1_20261225T080000", "i1_20261221T080000"]);
    let next = found.remove(0);
    assert_eq!((next.due.as_deref(), next.is_closed()), (Some("2026-12-25T08:30:00"), false));
    assert!(found[0].is_closed());

    // One instance changed – on what another device made of the task meanwhile.
    let patch = json!({ "description": "Two cans", "priority": null });
    sealed::update(&client, &mut e2e, &list, &next.id, patch.as_object().unwrap()).await.unwrap();
    let (value, signed) = entry("i1");
    assert!(signed);
    assert_eq!(value["title"], "Water the roses");
    assert_eq!(value["recurrenceOverrides"]["2026-12-25T08:00:00"], patch);
    assert_ne!(value["updated"], "2026-12-01T00:00:00Z");
    assert!(value.get("id").is_none() && value.get("taskListIds").is_none());
    let one = sealed::task(&client, &mut e2e, &list, &next.id).await.unwrap().unwrap();
    assert_eq!((one.description.as_deref(), one.whole_id()), (Some("Two cans"), "i1"));

    // The whole: null takes a property away. Another instance left out.
    let whole = json!({ "due": null, "priority": 1 });
    sealed::update(&client, &mut e2e, &list, "i1", whole.as_object().unwrap()).await.unwrap();
    sealed::destroy_all(&client, &mut e2e, &list, &["i1_20261227T080000".into()]).await.unwrap();
    let (value, _) = entry("i1");
    assert!(value.get("due").is_none() && value["priority"] == 1);
    assert_eq!(value["recurrenceOverrides"]["2026-12-27T08:00:00"], json!({ "excluded": true }));

    // A new one says what the web app's say.
    let new = json!({ "title": "Buy seeds" }).as_object().unwrap().clone();
    assert_eq!(sealed::create(&client, &mut e2e, &list, new).await.unwrap(), "i2");
    let (value, signed) = entry("i2");
    let mut names: Vec<&str> = value.as_object().unwrap().keys().map(String::as_str).collect();
    names.sort_unstable();
    assert!(signed);
    assert_eq!(names, ["@type", "created", "title", "uid", "updated"]);
    // Nothing of it went over the wire in the clear.
    let sent = server.api_requests().iter().any(|r| String::from_utf8_lossy(&r.body).contains("Buy seeds"));
    assert!(!sent);
    let gone = sealed::update(&client, &mut e2e, &list, "gone", &serde_json::Map::new()).await;
    assert!(matches!(gone, Err(kernoid_client::Error::Set { ref kind, .. }) if kind == "notFound"), "{gone:?}");
}
