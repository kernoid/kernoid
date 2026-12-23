// SPDX-License-Identifier: AGPL-3.0-or-later
//! The app against a server that records what it is sent: what happens to an unlocked key, and what leaves unencrypted.

use std::sync::{OnceLock, mpsc};

use kernoid_crypt::openpgp::{
    Kind, SecretKey,
    keys::{normalize_recovery_code, recovery_code},
};
use kernoid_tui::{
    block,
    compose::Message,
    jmap::{
        self, Client, Options,
        e2e::Shut,
        mail::{Identity, InlineFile, parse_addresses},
    },
};
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use serde_json::{Value, json};

use super::{App, Popup, Tab};

// The SDK's own test server; its tests use more of it.
#[allow(dead_code)]
#[path = "../../../kit/client/tests/support/mod.rs"]
mod support;

use support::{Answer, Request, Server};

const PGP: &str = "https://kernoid.dev/jmap/openpgp";
const MAIL: &str = "urn:ietf:params:jmap:mail";
const SUBMISSION: &str = "urn:ietf:params:jmap:submission";

/// Alice's key and its recovery code – made once, as Argon2 takes a while.
fn key() -> &'static (SecretKey, String, Value) {
    static KEY: OnceLock<(SecretKey, String, Value)> = OnceLock::new();
    KEY.get_or_init(|| {
        let (key, code) = (SecretKey::generate(Kind::Compatible, &["alice@firma.example"]).unwrap(), recovery_code());
        let copy = b64(&key.protect(&normalize_recovery_code(&code)).unwrap());
        (key, code, json!({ "recovery": { "protected": copy, "salt": null } }))
    })
}

fn b64(data: &[u8]) -> String {
    kernoid_codec::base64::STANDARD.encode(data)
}

fn session() -> Value {
    let all = json!({ MAIL: {}, SUBMISSION: {}, PGP: {}, jmap::CALENDARS: {}, jmap::CONTACTS: {} });
    json!({
        "capabilities": { "urn:ietf:params:jmap:core": {}, MAIL: {}, SUBMISSION: {}, PGP: {}, jmap::CALENDARS: {},
                          jmap::CONTACTS: {} },
        "accounts": { "A": { "name": "alice@firma.example", "isPersonal": true, "accountCapabilities": all } },
        "primaryAccounts": { MAIL: "A", SUBMISSION: "A", PGP: "A", jmap::CALENDARS: "A", jmap::CONTACTS: "A" },
        "username": "alice@firma.example", "apiUrl": "/jmap/api", "state": "s1",
        "downloadUrl": "/jmap/download/{accountId}/{blobId}/{name}?accept={type}",
        "uploadUrl": "/jmap/upload/{accountId}/", "eventSourceUrl": "/jmap/eventsource",
    })
}

fn method(name: &str) -> Value {
    let (key, _, copies) = key();
    match name {
        "OpenPgpKey/get" => json!({ "list": [{ "id": key.fingerprint(), "kind": "compatible",
            "publicKey": b64(&key.public().to_bytes().unwrap()), "created": "2026-10-30T09:00:00Z", "retired": null,
            "copies": copies }] }),
        "E2eSettings/get" => json!({ "list": [{ "id": "singleton", "mail": false,
            "policy": { "mail": "allowed", "recovery": false }, "recoveryKey": null }] }),
        // Nobody else has a key.
        "OpenPgpKey/lookup" => json!({ "list": [{ "email": "bob@x.example", "keys": [] }] }),
        "Mailbox/get" => json!({ "list": [{ "id": "m2", "name": "Drafts", "role": "drafts" },
                                          { "id": "m3", "name": "Sent", "role": "sent" }] }),
        "Identity/get" => json!({ "list": [{ "id": "i1", "name": "Alice", "email": "alice@firma.example" }] }),
        "Calendar/get" => json!({ "list": [
            { "id": "c1", "name": "Calendar", "isDefault": true },
            { "id": "c2", "name": "Private", "kernoid:collectionKey": "a key" },
        ] }),
        "Email/set" => json!({ "created": { "draft": { "id": "e9" } } }),
        "EmailSubmission/set" => json!({ "created": { "send": { "id": "s1" } } }),
        name if name.ends_with("/query") => json!({ "ids": [], "total": 0 }),
        name if name.ends_with("/get") => json!({ "list": [] }),
        _ => json!({ "type": "unknownMethod" }),
    }
}

fn server() -> Server {
    Server::start(|request: &Request| match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/.well-known/jmap") => Answer::redirect("/jmap/session"),
        ("GET", "/jmap/session") => Answer::json(200, session()),
        ("POST", "/jmap/api") => {
            let json = request.json();
            let answers = json["methodCalls"].as_array().unwrap().iter().map(|call| {
                let answer = method(call[0].as_str().unwrap());
                let name = if answer.get("type").is_some() { json!("error") } else { call[0].clone() };
                json!([name, answer, call[2]])
            });
            let answers: Vec<Value> = answers.collect();
            Answer::json(200, json!({ "methodResponses": answers, "sessionState": "s1" }))
        }
        ("POST", "/jmap/upload/A/") => {
            Answer::json(201, json!({ "accountId": "A", "blobId": "U1", "type": "text/plain", "size": 8 }))
        }
        _ => Answer::json(404, json!({ "status": 404 })),
    })
}

fn app(server: &Server) -> App {
    let url = jmap::session_url(Some(&server.origin), "alice@firma.example").unwrap();
    let client = block(Client::connect(&url, "alice@firma.example", "app-password", &Options::default())).unwrap();
    let (background, _) = mpsc::channel();
    App::new(client, std::env::temp_dir(), background, None)
}

fn press(app: &mut App, key: KeyCode) {
    app.key(KeyEvent::from(key));
}

#[test]
fn an_unlocked_key_stays_so_until_it_is_locked() {
    let server = server();
    let mut app = app(&server);
    app.load_keys();
    assert!(app.e2e.has_key() && !app.e2e.is_unlocked());
    press(&mut app, KeyCode::Char('3'));
    assert!(app.tab == Tab::Calendar && app.calendar.shut == Some(Shut::Locked));
    app.unlocked(&key().1, false);
    assert!(app.e2e.is_unlocked(), "{}", app.status);
    // Whatever loads its area anew asks for the keys: those unlocked stay.
    app.load_keys();
    app.load_calendar();
    app.load_contacts();
    app.load_mail();
    assert!(app.e2e.is_unlocked());
    assert_eq!(app.calendar.shut, Some(Shut::NotGiven), "unlocked, and not a member");
    press(&mut app, KeyCode::Char('K'));
    assert!(!app.e2e.is_unlocked());
    app.load_keys();
    assert!(!app.e2e.is_unlocked());
}

/// A message to someone without a key, written from an encrypted one: with an attachment decrypted here, or its text.
fn forwarded(app: &mut App, file: bool) {
    app.load_mail();
    let mut message = Message { from: "Alice <alice@firma.example>".into(), ..Message::default() };
    message.draft.to = parse_addresses("bob@x.example");
    let plan = InlineFile { name: "plan.txt".into(), media_type: "text/plain".into(), data: b"step one".to_vec() };
    (message.from_sealed, message.inline) = (!file, file.then_some(plan).into_iter().collect());
    app.mail.identities = vec![Identity { id: "i1".into(), name: "Alice".into(), email: "alice@firma.example".into() }];
    app.popup = Some(app.written(message, None));
}

fn uploads(server: &Server) -> usize {
    server.requests().iter().filter(|request| request.path.starts_with("/jmap/upload/")).count()
}

fn called(server: &Server, name: &str) -> bool {
    server.api_requests().iter().flat_map(Request::calls).any(|(called, _)| called == name)
}

#[test]
fn what_was_encrypted_leaves_unencrypted_only_when_asked() {
    let server = server();
    let mut app = app(&server);
    // Locked, and unlocked with a recipient who has no key: neither can be encrypted.
    for unlock in [false, true] {
        if unlock {
            app.load_keys();
            app.unlocked(&key().1, false);
        }
        for send in ['s', 'y', 'd'] {
            if unlock && send == 'd' {
                continue; // Encrypted to oneself, as every draft then is.
            }
            forwarded(&mut app, send != 'y');
            press(&mut app, KeyCode::Enter);
            assert!(matches!(app.popup, Some(Popup::Written { .. })), "Enter sends nothing");
            press(&mut app, KeyCode::Char(send));
            let Some(Popup::Unencrypted { keep, .. }) = &app.popup else { panic!("not asked") };
            assert_eq!(*keep, send == 'd');
            for other in [KeyCode::Enter, KeyCode::Esc, KeyCode::Char(send), KeyCode::Char(' ')] {
                press(&mut app, other);
                assert!(matches!(app.popup, Some(Popup::Written { .. })), "{other:?} is no yes");
                press(&mut app, KeyCode::Char(send));
            }
            assert!(uploads(&server) == 0 && !called(&server, "Email/set"));
        }
    }
    forwarded(&mut app, true);
    press(&mut app, KeyCode::Char('u'));
    assert!(matches!(app.popup, Some(Popup::Written { .. })), "the answer to a question that was not asked");
    press(&mut app, KeyCode::Char('s'));
    press(&mut app, KeyCode::Char('u'));
    assert!(app.popup.is_none(), "{}", app.status);
    assert!(uploads(&server) == 1 && called(&server, "EmailSubmission/set"));

    // What has nothing of an encrypted message is not asked about.
    forwarded(&mut app, true);
    if let Some(Popup::Written { message, .. }) = &mut app.popup {
        message.inline.clear();
    }
    press(&mut app, KeyCode::Char('s'));
    assert!(app.popup.is_none(), "{}", app.status);
}
