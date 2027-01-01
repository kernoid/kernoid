// SPDX-License-Identifier: MIT
//! The JMAP layer against a server that records what it is sent: logging in, method calls and their errors, mail,
//! files with downloads, uploads and versions, calendars, contacts.

mod support;

use std::{collections::BTreeSet, io::Cursor};

use kernoid_client::{
    Client, Error, Options, calendars, contacts, files,
    mail::{self, Draft, Identity, parse_addresses},
    push::{Events, changed_types},
    tasks,
};
use serde_json::{Value, json};
use support::{Answer, Request, Server};

const PASSWORD: &str = "app-password";

fn session() -> Value {
    let all = json!({
        "urn:ietf:params:jmap:mail": {}, "urn:ietf:params:jmap:submission": {},
        "urn:ietf:params:jmap:filenode": {}, "urn:ietf:params:jmap:calendars": {},
        "urn:ietf:params:jmap:contacts": {}, "urn:ietf:params:jmap:principals": {},
        "urn:ietf:params:jmap:vacationresponse": {}, "https://kernoid.dev/jmap/notifications": {},
        "urn:ietf:params:jmap:tasks": {},
    });
    // The URLs name the instance's public host, as kernoid builds them; the client keeps to the origin it used.
    json!({
        "capabilities": { "urn:ietf:params:jmap:core": {},
            "https://kernoid.dev/jmap/file-links": { "urlTemplate": "https://login.firma.example/app/link.html#{token}" } },
        "accounts": {
            "A": { "name": "alice@firma.example", "isPersonal": true, "isReadOnly": false, "accountCapabilities": all },
            "D": { "name": "Team", "isPersonal": false, "isReadOnly": false, "kernoid:drive": true,
                   "accountCapabilities": { "urn:ietf:params:jmap:filenode": {} } },
            "S": { "name": "bob@firma.example", "isPersonal": false, "isReadOnly": false,
                   "accountCapabilities": { "urn:ietf:params:jmap:filenode": { "kernoid:trash": true },
                                            "urn:ietf:params:jmap:calendars": {} } },
        },
        "primaryAccounts": {
            "urn:ietf:params:jmap:mail": "A", "urn:ietf:params:jmap:submission": "A",
            "urn:ietf:params:jmap:filenode": "A", "urn:ietf:params:jmap:calendars": "A",
            "urn:ietf:params:jmap:contacts": "A", "urn:ietf:params:jmap:principals": "A",
            "urn:ietf:params:jmap:vacationresponse": "A", "https://kernoid.dev/jmap/notifications": "A",
            "urn:ietf:params:jmap:tasks": "A",
        },
        "username": "alice@firma.example",
        "apiUrl": "http://login.firma.example/jmap/api",
        "downloadUrl": "http://login.firma.example/jmap/download/{accountId}/{blobId}/{name}?accept={type}",
        "uploadUrl": "http://login.firma.example/jmap/upload/{accountId}/",
        "eventSourceUrl": "http://login.firma.example/jmap/eventsource?types={types}&closeafter={closeafter}&ping={ping}",
        "state": "s1",
    })
}

fn authorized(request: &Request) -> bool {
    let expected = kernoid_codec::base64::STANDARD.encode(format!("alice@firma.example:{PASSWORD}"));
    request.header("authorization") == Some(&format!("Basic {expected}"))
}

/// The answer of a method call, as the tests' server gives it.
fn method(name: &str, arguments: &Value) -> Value {
    let account = arguments["accountId"].clone();
    match name {
        "Notification/query" => json!({ "accountId": account, "ids": ["n2", "n1"], "position": 0, "total": 2,
            "queryState": "7", "canCalculateChanges": false }),
        "Notification/get" => json!({ "accountId": account, "state": "7", "notFound": [], "list": [
            { "id": "n1", "program": "kernoid", "kind": "link.arrivals", "subject": "link:1", "urgency": "normal",
              "title": "Files added", "text": "2 files", "link": null, "actions": [], "sealed": null,
              "sealedForm": null, "language": "en", "created": "2026-12-19T09:00:00Z", "expires": null,
              "isRead": true, "isArchived": false, "delivery": { "mail": "sent" } },
            { "id": "n2", "program": "0193", "kind": "ticket.assigned", "subject": "ticket:42", "urgency": "high",
              "title": null, "text": null, "link": null, "actions": [], "sealed": "AAEC",
              "sealedForm": { "form": "openpgp" }, "language": "en", "created": "2026-12-19T10:00:00Z",
              "expires": null, "isRead": false, "isArchived": false, "delivery": {} },
        ] }),
        "Notification/set" => json!({ "accountId": account, "oldState": "7", "newState": "8",
            "updated": arguments.get("update").map(|u| u.as_object().unwrap().keys().map(|k| (k.clone(), Value::Null)).collect::<serde_json::Map<_, _>>()),
            "destroyed": arguments.get("destroy") }),
        "NotificationPreference/get" => json!({ "accountId": account, "state": "p1", "notFound": [], "list": [
            { "id": "kernoid/link.arrivals", "program": "kernoid", "kind": "link.arrivals",
              "setting": { "channels": ["push"] } },
        ] }),
        "NotificationPreference/set" => json!({ "accountId": account, "oldState": "p1", "newState": "p2",
            "created": arguments.get("create").map(|_| json!({ "p": { "id": "kernoid/link.arrivals" } })),
            "destroyed": arguments.get("destroy") }),
        "Mailbox/get" => json!({ "accountId": account, "state": "1", "notFound": [], "list": [
            { "id": "m9", "name": "Archive", "role": null, "sortOrder": 0, "totalEmails": 0, "unreadEmails": 0 },
            { "id": "m2", "name": "Drafts", "role": "drafts", "sortOrder": 0, "totalEmails": 0, "unreadEmails": 0 },
            { "id": "m1", "name": "Inbox", "role": "inbox", "sortOrder": 0, "totalEmails": 2, "unreadEmails": 1 },
            { "id": "m3", "name": "Sent", "role": "sent", "sortOrder": 0, "totalEmails": 0, "unreadEmails": 0 },
        ] }),
        "Email/query" => {
            json!({ "accountId": account, "ids": ["e1", "e2"], "position": 0, "total": 2, "queryState": "q" })
        }
        "Email/get" => json!({ "accountId": account, "state": "1", "notFound": [], "list": [
            { "id": "e1", "threadId": "t1", "mailboxIds": { "m1": true }, "keywords": { "$seen": true },
              "from": [{ "name": "Bob", "email": "bob@firma.example" }], "subject": "Hello",
              "receivedAt": "2026-10-28T09:00:00Z", "preview": "Hi", "hasAttachment": false,
              "messageId": ["m1@firma.example"], "textBody": [{ "partId": "1", "type": "text/plain" }],
              "htmlBody": [{ "partId": "1", "type": "text/plain" }], "attachments": [],
              "bodyValues": { "1": { "value": "Hi Alice" } } },
            { "id": "e2", "threadId": "t2", "mailboxIds": { "m1": true, "m2": true }, "keywords": {}, "subject": null,
              "receivedAt": "2026-10-27T09:00:00Z", "preview": "", "hasAttachment": true },
            // The reply in Sent: a member of thread t1, asked for through Thread/get only.
            { "id": "e3", "threadId": "t1", "mailboxIds": { "m3": true }, "keywords": { "$seen": true },
              "from": [{ "name": "Alice", "email": "alice@firma.example" }], "subject": "Re: Hello",
              "receivedAt": "2026-10-28T10:00:00Z", "preview": "Thanks", "hasAttachment": false },
        ] }),
        "Thread/get" => json!({ "accountId": account, "list": [
            { "id": "t1", "emailIds": ["e1", "e3"] }, { "id": "t2", "emailIds": ["e2"] },
        ] }),
        "Email/set" if arguments.get("create").is_some() => {
            json!({ "accountId": account, "newState": "2", "created": { "draft": { "id": "e9" } } })
        }
        "Email/set" if arguments["update"].get("forbidden").is_some() => json!({ "accountId": account, "newState": "2",
            "notUpdated": { "forbidden": { "type": "forbidden", "description": "not yours" } } }),
        "Email/set" => json!({ "accountId": account, "newState": "2", "updated": {}, "destroyed": [] }),
        "EmailSubmission/set" => {
            json!({ "accountId": account, "newState": "2", "created": { "send": { "id": "s1" } } })
        }
        "Identity/get" => {
            json!({ "accountId": account, "list": [{ "id": "i1", "name": "Alice", "email": "alice@firma.example" }] })
        }
        "FileNode/query" if arguments["filter"].get("text").is_some() => {
            json!({ "accountId": account, "ids": ["n5", "n2"] })
        }
        // The own store has a trash, the drive none that shows.
        "FileNode/query" if arguments["filter"].get("role").is_some() => {
            json!({ "accountId": account, "ids": if account == "A" { json!(["n1"]) } else { json!([]) } })
        }
        "FileNode/query" => json!({ "accountId": account, "ids": ["n1", "n2", "n3"] }),
        "FileNode/changes" if arguments["sinceState"] == "0" => json!({ "type": "cannotCalculateChanges" }),
        "FileNode/changes" => json!({ "accountId": account, "oldState": "4", "newState": "6", "hasMoreChanges": false,
            "created": ["n1"], "updated": ["n3"], "destroyed": ["n9"] }),
        // A search's hits with their parents (fetchParents): n5 lies in Projects / 2026.
        "FileNode/get" if arguments["fetchParents"] == true => json!({ "accountId": account, "list": [
            { "@type": "File", "id": "n5", "parentId": "n6", "name": "plan.txt", "blobId": "F5", "size": 4 },
            { "@type": "Directory", "id": "n2", "parentId": null, "name": "Projects" },
            { "@type": "Directory", "id": "n6", "parentId": "n2", "name": "2026" },
        ] }),
        "FileNode/get" => json!({ "accountId": account, "state": "6", "list": [
            { "@type": "File", "id": "n1", "parentId": null, "name": "b.txt", "blobId": "F1", "size": 5,
              "mediaType": "text/plain", "myRights": { "mayRead": true } },
            { "@type": "Directory", "id": "n2", "parentId": null, "name": "Projects", "shareWith": { "p2": { "mayRead": true } } },
            { "@type": "File", "id": "n3", "parentId": null, "name": "a.pdf", "blobId": "F3", "size": 9 },
        ] }),
        "FileNode/set" if arguments["update"].get("seen").is_some() => json!({ "accountId": account, "newState": "2",
            "updated": { "seen": { "parentId": "t", "name": "plan (2).txt" } } }),
        "FileNode/set" if arguments["update"].get("unseen").is_some() => json!({ "accountId": account, "newState": "2",
            "updated": { "unseen": null }, "destroyed": ["unseen"] }),
        "FileNode/set" if arguments["update"].get("gone").is_some() => json!({ "accountId": account, "newState": "2",
            "notUpdated": { "gone": { "type": "notFound" } } }),
        "FileNode/set" if arguments["update"].get("kept").is_some() => json!({ "accountId": account, "newState": "2",
            "notUpdated": { "kept": { "type": "forbidden" } } }),
        "FileNode/set" if arguments["update"].get("locked").is_some() => json!({ "accountId": account, "newState": "2",
            "notUpdated": { "locked": { "type": "invalidProperties", "description": "locked" } } }),
        "FileNode/set" => {
            json!({ "accountId": account, "newState": "2", "created": { "f": { "id": "n4" } }, "updated": {} })
        }
        "FileNode/copy" if arguments["create"]["c"]["id"] == "locked" => json!({ "accountId": account,
            "notCreated": { "c": { "type": "forbidden", "description": "moving needs the right to delete" } } }),
        "FileNode/copy" => json!({ "accountId": account, "created": { "c": { "id": "n7" } } }),
        "FileVersion/get" => json!({ "accountId": account, "list": [
            { "id": "v2", "blobId": "V2", "size": 5, "modified": "2026-10-28T10:00:00Z", "created": "2026-10-28T10:00:00Z", "isCurrent": true },
            { "id": "v1", "blobId": "V1", "size": 3, "modified": "2026-10-27T10:00:00Z", "created": "2026-10-27T10:00:00Z", "isCurrent": false },
        ] }),
        "Calendar/get" => {
            json!({ "accountId": account, "list": [{ "id": format!("c-{}", account.as_str().unwrap()), "name": "Calendar" }] })
        }
        "CalendarEvent/query" => json!({ "accountId": account, "ids": ["x"] }),
        "CalendarEvent/get" if arguments["ids"] == json!(["ev7"]) => json!({ "accountId": account, "list": [
            { "id": "ev7", "calendarIds": { "c-A": true }, "title": "Weekly", "start": "2026-11-02T10:00:00",
              "timeZone": "Europe/Berlin", "duration": "PT1H",
              "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "weekly", "interval": 2 },
              "recurrenceOverrides": { "2026-11-16T10:00:00": { "excluded": true } } },
        ] }),
        "CalendarEvent/get" if account == "A" => json!({ "accountId": account, "list": [
            { "id": "ev2.1", "calendarIds": { "c-A": true }, "title": "Later", "start": "2026-11-02T10:00:00",
              "utcStart": "2026-11-02T09:00:00Z", "utcEnd": "2026-11-02T10:00:00Z", "locations": { "l": { "name": "Room 1" } } },
        ] }),
        "CalendarEvent/get" => json!({ "accountId": account, "list": [
            { "id": "ev1", "calendarIds": { "c-S": true }, "title": "Sooner", "start": "2026-11-01T00:00:00",
              "showWithoutTime": true, "duration": "P1D" },
        ] }),
        "ContactCard/query" => json!({ "accountId": account, "ids": ["k1", "k2"] }),
        "ContactCard/get" => json!({ "accountId": account, "list": [
            { "id": "k1", "name": { "components": [{ "kind": "given", "value": "Zoe" }, { "kind": "surname", "value": "Z" }] } },
            { "id": "k2", "name": { "full": "Anna A" }, "emails": { "e": { "address": "anna@x.example" } },
              "phones": { "p": { "number": "+49 1" } } },
        ] }),
        "AddressBook/get" => json!({ "accountId": account, "list": [
            { "id": "b2", "name": "Work", "isDefault": false, "myRights": { "mayWrite": false } },
            { "id": "b1", "name": "Contacts", "isDefault": true, "myRights": { "mayWrite": true } },
        ] }),
        "ContactCard/set" | "CalendarEvent/set" if arguments.get("create").is_some() => {
            json!({ "accountId": account, "newState": "2", "created": { "c": { "id": "k9" }, "e": { "id": "ev9" } } })
        }
        "ContactCard/set" | "CalendarEvent/set" => {
            json!({ "accountId": account, "newState": "2", "updated": {}, "destroyed": [] })
        }
        "TaskList/get" => json!({ "accountId": account, "list": [
            { "id": "tl1", "name": "Tasks", "isDefault": true, "kernoid:collectionKey": null,
              "myRights": { "mayReadItems": true, "mayWrite": true, "mayShare": true, "mayDelete": true } },
            { "id": "tl2", "name": "Secret", "kernoid:collectionKey": "AAEC",
              "myRights": { "mayReadItems": true, "mayWrite": true, "mayShare": true, "mayDelete": true } },
        ] }),
        "TaskList/set" if arguments.get("create").is_some() => {
            json!({ "accountId": account, "newState": "2", "created": { "l": { "id": "tl9" } } })
        }
        "TaskList/set" if arguments.get("destroy").is_some() && arguments["onDestroyRemoveTasks"] != true => {
            json!({ "accountId": account, "newState": "1", "notDestroyed": { "tl1": { "type": "taskListHasTask" } } })
        }
        "TaskList/set" => json!({ "accountId": account, "newState": "2" }),
        "Task/query" => json!({ "accountId": account, "ids": ["t1"], "limit": arguments["limit"], "position": 0 }),
        "Task/get" => {
            let instance = |day: &str, progress: &str| json!({ "id": format!("t1_{day}"), "baseTaskId": "t1", "uid": "u1", "title": "Water", "progress": progress });
            let list = match arguments["#ids"]["resultOf"].as_str().map(|call| call.trim_end_matches(char::is_numeric))
            {
                Some("came") => json!([instance("20270107T090000", "completed")]),
                Some("next") => json!([instance("20270108T090000", "needs-action")]),
                None if arguments["ids"] == json!(["t1_20270107T090000"]) => {
                    json!([instance("20270107T090000", "completed")])
                }
                _ => json!([{ "id": "t1", "uid": "u1", "title": "Water", "start": "2027-01-04T09:00:00",
                              "recurrenceRule": { "frequency": "daily" },
                              "recurrenceOverrides": { "2027-01-07T09:00:00": { "progress": "completed" } } }]),
            };
            json!({ "accountId": account, "state": "1", "notFound": [], "list": list })
        }
        "Task/copy" => json!({ "accountId": account, "newState": "2", "created": { "t": { "id": "t9" } } }),
        "Task/set" => json!({ "accountId": account, "newState": "2" }),
        "VacationResponse/get" => json!({ "accountId": account, "list": [
            { "id": "singleton", "isEnabled": true, "fromDate": "2026-11-02T07:00:00Z", "toDate": null,
              "subject": "Away", "textBody": "Back on Monday.", "htmlBody": null },
        ] }),
        "VacationResponse/set" => json!({ "accountId": account, "updated": { "singleton": null } }),
        "FileLink/get" => json!({ "accountId": account, "list": [
            { "id": "l1", "nodeId": "n2", "expires": null, "hasPassword": false, "mayRead": false, "mayAdd": true,
              "created": "2026-10-29T10:00:00Z" },
            { "id": "l2", "nodeId": "n2", "expires": "2099-01-01T00:00:00Z", "hasPassword": true,
              "mayRead": true, "mayAdd": false },
        ] }),
        "FileLink/set" if arguments.get("create").is_some() => json!({ "accountId": account,
            "created": { "l": { "id": "l3", "token": "T0K3N" } } }),
        "FileLink/set" => json!({ "accountId": account, "destroyed": arguments["destroy"].clone() }),
        "Principal/query" => json!({ "accountId": account, "ids": ["p2"] }),
        "Principal/get" => {
            json!({ "accountId": account, "list": [{ "id": "p2", "type": "individual", "name": "Bob", "email": "bob@firma.example" }] })
        }
        "Fail/now" => json!({ "type": "invalidArguments", "description": "no" }),
        _ => json!({ "type": "unknownMethod" }),
    }
}

fn server() -> Server {
    Server::start(|request| {
        if !authorized(request) {
            return Answer {
                status: 401,
                headers: vec![("www-authenticate".into(), "Basic".into())],
                body: Vec::new(),
            };
        }
        match (request.method.as_str(), request.path.split('?').next().unwrap_or_default()) {
            ("GET", "/.well-known/jmap") => Answer::redirect("/jmap/session"),
            ("GET", "/jmap/session") => Answer::json(200, session()),
            ("POST", "/jmap/api") => {
                let mut nothing_found = false;
                let responses: Vec<Value> = request
                    .calls()
                    .iter()
                    .zip(request.json()["methodCalls"].as_array().unwrap())
                    .map(|((name, arguments), call)| {
                        let mut answer = method(name, arguments);
                        if name.ends_with("/query") {
                            nothing_found = answer["ids"] == json!([]);
                        } else if nothing_found && arguments.get("#ids").is_some() {
                            answer["list"] = json!([]);
                        }
                        // A get with ids gives only those; one with a result reference gives all.
                        if let (Some(ids), Some(list)) =
                            (arguments["ids"].as_array(), answer["list"].as_array().cloned())
                        {
                            let wanted: Vec<_> = list.into_iter().filter(|o| ids.contains(&o["id"])).collect();
                            answer["list"] = json!(wanted);
                        } else if name == "Email/get" && arguments["#ids"]["resultOf"] != "t" {
                            let list: Vec<Value> = answer["list"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .filter(|o| o["id"] != "e3")
                                .cloned()
                                .collect();
                            answer["list"] = json!(list);
                        }
                        let name = if answer.get("type").is_some() { "error" } else { name.as_str() };
                        json!([name, answer, call[2]])
                    })
                    .collect();
                Answer::json(200, json!({ "methodResponses": responses, "sessionState": "s1" }))
            }
            ("GET", path) if path.starts_with("/jmap/download/") => Answer::bytes(b"hello"),
            ("GET", "/v1/account/notification-preferences") => Answer::json(
                200,
                json!({ "preferences": [], "kinds": [{ "program": "kernoid", "program_name": "kernoid", "spec": {
                    "name": "link.arrivals", "title": { "en": "Files added", "de": "Dateien" }, "channels": ["mail", "push"], "delivery": { "every": "hourly" },
                    "urgency": "normal", "mayBeMandatory": true, "security": false, "group": { "en": "{n}" } } }] }),
            ),
            ("POST", "/jmap/upload/A/") | ("POST", "/jmap/upload/D/") => Answer::json(
                201,
                json!({ "accountId": "A", "blobId": "U1", "type": request.header("content-type"), "size": request.body.len() }),
            ),
            _ => Answer::json(404, json!({ "type": "about:blank", "status": 404, "detail": "no such thing" })),
        }
    })
}

async fn connect(server: &Server) -> Client {
    let url = kernoid_client::session_url(Some(&server.origin), "alice@firma.example").unwrap();
    Client::connect(&url, "alice@firma.example", PASSWORD, &Options::default()).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn logs_in_through_the_well_known_redirect() {
    let server = server();
    let client = connect(&server).await;
    assert_eq!(client.session.username, "alice@firma.example");
    assert_eq!(client.primary(kernoid_client::MAIL).unwrap(), "A");
    // The redirect kept the credentials (same host), and both requests were made.
    let paths: Vec<_> = server.requests().iter().map(|r| r.path.clone()).collect();
    assert_eq!(paths, ["/.well-known/jmap", "/jmap/session"]);
    // The session's URLs name another host; the client stays on the one it logged in to.
    assert!(client.download_url("A", "B", "x y.txt", "text/plain").starts_with(&server.origin));
    assert!(
        client
            .download_url("A", "B", "x y.txt", "text/plain")
            .ends_with("/jmap/download/A/B/x%20y.txt?accept=text%2Fplain")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_password_is_unauthorized() {
    let server = server();
    let url = format!("{}/.well-known/jmap", server.origin);
    let error = Client::connect(&url, "alice@firma.example", "wrong", &Options::default()).await.unwrap_err();
    assert!(matches!(error, Error::Unauthorized), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_http_only_to_this_machine() {
    let error =
        Client::connect("http://example.org/.well-known/jmap", "a", "b", &Options::default()).await.unwrap_err();
    assert!(error.to_string().contains("not HTTPS"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn method_errors_and_set_errors() {
    let server = server();
    let client = connect(&server).await;
    let error = client.call(&[], "Fail/now", json!({})).await.unwrap_err();
    assert!(matches!(&error, Error::Method { kind, .. } if kind == "invalidArguments"), "{error}");
    let error = mail::move_to(&client, "A", "forbidden", "m1").await.unwrap_err();
    assert!(matches!(&error, Error::Set { kind, .. } if kind == "forbidden"), "{error}");
    assert_eq!(error.to_string(), "forbidden: not yours");
    // Every request says which capabilities it uses, core first.
    let request = server.api_requests().pop().unwrap();
    assert_eq!(request.json()["using"], json!(["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn mailboxes_emails_and_one_email() {
    let server = server();
    let client = connect(&server).await;
    let boxes = mail::mailboxes(&client, "A").await.unwrap();
    let names: Vec<_> = boxes.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["Inbox", "Drafts", "Sent", "Archive"]);
    let (emails, total) = mail::emails(&client, "A", Some("m1"), " plans ", 0, 50).await.unwrap();
    assert_eq!(total, 2);
    assert_eq!(emails.len(), 2);
    assert!(emails[0].is_seen() && !emails[1].is_seen());
    let calls = server.api_requests().pop().unwrap().calls();
    assert_eq!(calls[0].0, "Email/query");
    assert_eq!(calls[0].1["filter"], json!({ "inMailbox": "m1", "text": "plans" }));
    assert_eq!(calls[0].1["limit"], 50);
    assert_eq!(calls[1].1["#ids"], json!({ "resultOf": "q", "name": "Email/query", "path": "/ids" }));
    let email = mail::email(&client, "A", "e1").await.unwrap().unwrap();
    assert_eq!(email.text(80), "Hi Alice");
    assert_eq!(email.message_id.as_deref(), Some(&["m1@firma.example".to_owned()][..]));
    mail::set_keyword(&client, "A", "e2", "$seen", true).await.unwrap();
    let calls = server.api_requests().pop().unwrap().calls();
    assert_eq!(calls[0].1["update"], json!({ "e2": { "keywords/$seen": true } }));
    mail::destroy(&client, "A", "e2").await.unwrap();
    assert_eq!(server.api_requests().pop().unwrap().calls()[0].1["destroy"], json!(["e2"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn sending_goes_through_drafts_to_sent() {
    let server = server();
    let client = connect(&server).await;
    let boxes = mail::mailboxes(&client, "A").await.unwrap();
    let identity = Identity { id: "i1".into(), name: "Alice".into(), email: "alice@firma.example".into() };
    let draft = Draft {
        to: parse_addresses("Bob <bob@firma.example>"),
        subject: "Re: Hello".into(),
        body: "Hi Bob".into(),
        in_reply_to: vec!["m1@firma.example".into()],
        references: vec!["m1@firma.example".into()],
        ..Draft::default()
    };
    mail::send(&client, "A", &identity, &draft, &boxes).await.unwrap();
    let calls = server.api_requests().pop().unwrap().calls();
    let email = &calls[0].1["create"]["draft"];
    assert_eq!(email["mailboxIds"], json!({ "m2": true }));
    assert_eq!(email["from"], json!([{ "name": "Alice", "email": "alice@firma.example" }]));
    assert_eq!(email["to"], json!([{ "name": "Bob", "email": "bob@firma.example" }]));
    assert_eq!(email["inReplyTo"], json!(["m1@firma.example"]));
    assert_eq!(calls[1].0, "EmailSubmission/set");
    assert_eq!(calls[1].1["create"]["send"], json!({ "identityId": "i1", "emailId": "#draft" }));
    assert_eq!(
        calls[1].1["onSuccessUpdateEmail"]["#send"],
        json!({ "keywords/$draft": null, "mailboxIds": { "m3": true } })
    );
    assert_eq!(mail::save_draft(&client, "A", &draft, &boxes).await.unwrap(), "e9");
}

#[tokio::test(flavor = "multi_thread")]
async fn stores_directories_and_downloads() {
    let server = server();
    let client = connect(&server).await;
    let stores = files::stores(&client);
    let kinds: Vec<_> = stores.iter().map(|s| (s.id.as_str(), s.kind)).collect();
    assert_eq!(kinds, [("A", files::StoreKind::Own), ("D", files::StoreKind::Drive), ("S", files::StoreKind::Shared)]);
    let nodes = files::children(&client, "D", None).await.unwrap();
    let names: Vec<_> = nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["Projects", "a.pdf", "b.txt"]);
    assert!(nodes[0].is_directory() && nodes[2].rights().may_read);
    let calls = server.api_requests().pop().unwrap().calls();
    assert_eq!(calls[0].1["filter"], json!({ "isTopLevel": true }));
    assert_eq!(calls[0].1["accountId"], "D");
    files::children(&client, "D", Some("n2")).await.unwrap();
    assert_eq!(server.api_requests().pop().unwrap().calls()[0].1["filter"], json!({ "parentId": "n2" }));

    let mut out = Vec::new();
    let mut seen = Vec::new();
    let size = client
        .download("D", "F1", "b.txt", "text/plain", &mut out, &mut |done, total| seen.push((done, total)))
        .await
        .unwrap();
    assert_eq!((size, out.as_slice()), (5, &b"hello"[..]));
    assert_eq!(seen.last(), Some(&(5, Some(5))));
    let download = server.requests().into_iter().find(|r| r.path.starts_with("/jmap/download/")).unwrap();
    assert_eq!(download.path, "/jmap/download/D/F1/b.txt?accept=text%2Fplain");
    assert!(authorized(&download));

    let people = files::principals(&client, &["p2"]).await.unwrap();
    assert_eq!(people[0].email.as_deref(), Some("bob@firma.example"));
}

#[tokio::test(flavor = "multi_thread")]
async fn into_the_trash_seen_or_not_and_never_for_good() {
    let server = server();
    let client = connect(&server).await;
    let sets = |server: &Server| -> Vec<Value> {
        let calls = server.api_requests().into_iter().flat_map(|request| request.calls());
        calls.filter(|(name, _)| name == "FileNode/set").map(|(_, arguments)| arguments).collect()
    };
    let moved =
        |parent: &str, name: &str| files::Trashed::Moved { parent: Some(parent.into()), name: Some(name.into()) };

    // A server that puts it there unseen: asked for nothing else, and the name is the one it gave.
    assert!(files::trashes_unseen(&client, "S") && !files::trashes_unseen(&client, "A"));
    assert_eq!(files::to_trash(&client, "S", "seen").await.unwrap(), moved("t", "plan (2).txt"));
    assert_eq!(sets(&server), [json!({ "accountId": "S", "update": { "seen": { "kernoid:trash": true } } })]);
    assert_eq!(files::to_trash(&client, "S", "unseen").await.unwrap(), files::Trashed::OutOfSight);
    // Sent again after a lost answer.
    assert_eq!(files::to_trash(&client, "S", "gone").await.unwrap(), files::Trashed::OutOfSight);
    assert_eq!(files::to_trash(&client, "S", "kept").await.unwrap(), files::Trashed::NotAllowed);
    assert!(matches!(files::to_trash(&client, "S", "locked").await, Err(Error::Set { .. })));

    // An older one: into the trash that shows, and where none does, nothing is sent.
    assert_eq!(files::to_trash(&client, "A", "seen").await.unwrap(), moved("t", "plan (2).txt"));
    let last = sets(&server).pop().unwrap();
    assert_eq!((&last["update"], &last["onExists"]), (&json!({ "seen": { "parentId": "n1" } }), &json!("rename")));
    let before = sets(&server).len();
    assert_eq!(files::to_trash(&client, "D", "seen").await.unwrap(), files::Trashed::NoTrash);
    assert_eq!(sets(&server).len(), before);
    assert!(sets(&server).iter().all(|arguments| arguments.get("destroy").is_none()));
}

#[tokio::test(flavor = "multi_thread")]
async fn uploads_new_files_and_new_versions() {
    let server = server();
    let client = connect(&server).await;
    let dir = std::env::temp_dir().join(format!("kernoid-client-upload-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("notes.txt");
    std::fs::write(&path, "some notes").unwrap();

    let progress = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let heard = progress.clone();
    files::upload_file(&client, "D", Some("n2"), &path, None, move |done, total| {
        heard.lock().unwrap().push((done, total))
    })
    .await
    .unwrap();
    let upload = server.requests().into_iter().find(|r| r.path == "/jmap/upload/D/").unwrap();
    assert_eq!(upload.body, b"some notes");
    assert_eq!(upload.header("content-type"), Some("text/plain"));
    assert_eq!(upload.header("content-length"), Some("10"));
    assert_eq!(progress.lock().unwrap().last(), Some(&(10, 10)));
    let calls = server.api_requests().pop().unwrap().calls();
    let created = &calls[0].1["create"]["f"];
    assert_eq!(created["@type"], "File");
    assert_eq!(
        (created["parentId"].as_str(), created["name"].as_str(), created["blobId"].as_str()),
        (Some("n2"), Some("notes.txt"), Some("U1"))
    );
    assert_eq!(calls[0].1["onExists"], "rename");

    // A file of that name gets the upload as its new content.
    let existing = files::children(&client, "D", None).await.unwrap().into_iter().find(|n| n.name == "b.txt").unwrap();
    files::upload_file(&client, "D", None, &path, Some(&existing), |_, _| {}).await.unwrap();
    let calls = server.api_requests().pop().unwrap().calls();
    assert_eq!(calls[0].1["update"]["n1"]["blobId"], "U1");
    std::fs::remove_dir_all(&dir).unwrap();

    let versions = files::versions(&client, "D", "n1").await.unwrap();
    assert_eq!(versions.len(), 2);
    assert!(versions[0].is_current);
    let using = server.api_requests().pop().unwrap().json()["using"].clone();
    assert!(using.as_array().unwrap().contains(&json!("https://kernoid.dev/jmap/file-versions")));
    files::restore(&client, "D", "n1", &versions[1]).await.unwrap();
    assert_eq!(server.api_requests().pop().unwrap().calls()[0].1["update"], json!({ "n1": { "blobId": "V1" } }));
    files::destroy(&client, "D", "n2").await.unwrap();
    let calls = server.api_requests().pop().unwrap().calls();
    assert_eq!(
        (calls[0].1["destroy"].clone(), calls[0].1["onDestroyRemoveChildren"].clone()),
        (json!(["n2"]), json!(true))
    );
    files::create_directory(&client, "D", None, "New").await.unwrap();
    assert_eq!(
        server.api_requests().pop().unwrap().calls()[0].1["create"]["d"],
        json!({ "@type": "Directory", "parentId": null, "name": "New" })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn calendars_and_contacts_of_all_accounts() {
    let server = server();
    let client = connect(&server).await;
    let list = calendars::calendars(&client).await.unwrap();
    assert_eq!(list.len(), 2);
    let shared = list.iter().find(|c| c.account == "S").unwrap();
    assert_eq!(shared.shared.as_deref(), Some("bob@firma.example"));
    let after: jiff::Timestamp = "2026-11-01T00:00:00Z".parse().unwrap();
    let events =
        calendars::instances(&client, &list, after, after + jiff::SignedDuration::from_hours(24 * 14)).await.unwrap();
    let titles: Vec<_> = events.iter().map(|e| e.title.as_deref().unwrap_or_default()).collect();
    assert_eq!(titles, ["Sooner", "Later"]);
    assert_eq!(events[1].location().as_deref(), Some("Room 1"));
    let query =
        server.api_requests().into_iter().flat_map(|r| r.calls()).find(|(n, _)| n == "CalendarEvent/query").unwrap();
    assert_eq!(query.1["filter"], json!({ "after": "2026-11-01T00:00:00Z", "before": "2026-11-15T00:00:00Z" }));
    assert_eq!(query.1["expandRecurrences"], true);

    let cards = contacts::cards(&client, "ann").await.unwrap();
    let names: Vec<_> = cards.iter().map(|c| c.full_name()).collect();
    assert_eq!(names, ["Anna A", "Zoe Z"]);
    assert_eq!(cards[0].phones(), ["+49 1"]);
    assert_eq!(server.api_requests().pop().unwrap().calls()[0].1["filter"], json!({ "text": "ann" }));
}

#[tokio::test(flavor = "multi_thread")]
async fn task_lists_and_the_instance_that_counts() {
    let server = server();
    let client = connect(&server).await;
    let last = || server.api_requests().pop().unwrap().calls().remove(0);
    let lists = tasks::lists(&client).await.unwrap();
    assert_eq!(lists.iter().map(tasks::TaskList::is_encrypted).collect::<Vec<_>>(), [false, true]);

    let now = "2027-01-07T12:00[Europe/Berlin]".parse().unwrap();
    let found = tasks::current(&client, &lists[0], &now).await.unwrap();
    // Today's is done: the next one counts, and today's is shown as done.
    let ids: Vec<_> = found.iter().map(|task| task.id.as_str()).collect();
    assert_eq!(ids, ["t1_20270108T090000", "t1_20270107T090000"]);
    assert_eq!((found[0].whole_id(), found[0].account.as_str()), ("t1", "A"));
    let calls = server.api_requests().pop().unwrap().calls();
    assert_eq!(calls.len(), 5);
    assert_eq!((&calls[0].1["filter"]["before"], &calls[0].1["limit"]), (&json!("2027-01-08T00:00:00"), &json!(1)));
    assert_eq!(calls[2].1["filter"]["after"], "2027-01-08T00:00:00");
    assert_eq!(calls[2].1["timeZone"], "Europe/Berlin");

    assert_eq!(tasks::create_list(&client, "Garden", Some("#3ddc97")).await.unwrap(), "tl9");
    assert_eq!(last().1["create"]["l"], json!({ "name": "Garden", "color": "#3ddc97" }));
    tasks::update_list(&client, &lists[0], json!({ "name": "Home" })).await.unwrap();
    assert_eq!(last().1["update"]["tl1"], json!({ "name": "Home" }));
    let refused = tasks::destroy_list(&client, &lists[0], false).await;
    assert!(matches!(refused, Err(Error::Set { ref kind, .. }) if kind == "taskListHasTask"));
    tasks::destroy_list(&client, &lists[0], true).await.unwrap();

    tasks::move_to(&client, "A", &["t1".into()], &lists[1]).await.unwrap();
    assert_eq!(last().1["update"]["t1"], json!({ "taskListIds": { "tl2": true } }));
    // To another account a copy, and the original goes.
    tasks::move_to(&client, "S", &["t1".into()], &lists[1]).await.unwrap();
    let (name, arguments) = last();
    assert_eq!((name.as_str(), &arguments["fromAccountId"]), ("Task/copy", &json!("S")));
    assert_eq!(arguments["onSuccessDestroyOriginal"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn push_events() {
    let stream = "event: state\ndata: {\"@type\":\"StateChange\",\"changed\":{\"A\":{\"FileNode\":\"7\"}}}\n\n";
    let (name, data) = Events::new(Cursor::new(stream)).next().await.unwrap().unwrap();
    assert_eq!(name, "state");
    assert_eq!(changed_types(&data), BTreeSet::from(["FileNode".to_owned()]));
}

#[tokio::test(flavor = "multi_thread")]
async fn conversations_through_threads() {
    let server = server();
    let client = connect(&server).await;
    let (rows, total) = mail::conversations(&client, "A", Some("m1"), "", 0, 50).await.unwrap();
    assert_eq!((rows.len(), total), (2, 2));
    let first = &rows[0];
    let ids: Vec<_> = first.emails.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(ids, ["e1", "e3"]);
    // Moving or deleting the conversation in the Inbox leaves the reply in Sent alone.
    assert_eq!(first.ids_in("m1"), ["e1"]);
    assert!(!first.unread() && rows[1].unread());
    let calls = server.api_requests().pop().unwrap().calls();
    let names: Vec<_> = calls.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["Email/query", "Email/get", "Thread/get", "Email/get"]);
    assert_eq!(calls[0].1["collapseThreads"], true);
    assert_eq!(calls[2].1["#ids"]["path"], "/list/*/threadId");
    assert_eq!(calls[3].1["#ids"]["path"], "/list/*/emailIds");
    let emails = mail::full(&client, "A", &["e3", "e1"]).await.unwrap();
    let order: Vec<_> = emails.iter().map(|e| e.summary.id.as_str()).collect();
    assert_eq!(order, ["e1", "e3"]);
    mail::set_keywords(&client, "A", &["e1".into(), "e3".into()], "$flagged", true).await.unwrap();
    let update = &server.api_requests().pop().unwrap().calls()[0].1["update"];
    assert_eq!(update, &json!({ "e1": { "keywords/$flagged": true }, "e3": { "keywords/$flagged": true } }));
    mail::move_all(&client, "A", &["e1".into()], "m9").await.unwrap();
    assert_eq!(
        server.api_requests().pop().unwrap().calls()[0].1["update"],
        json!({ "e1": { "mailboxIds": { "m9": true } } })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_email_in_several_mailboxes_stays_in_the_others() {
    let server = server();
    let client = connect(&server).await;
    // e1 is in m1 alone, e2 in m1 and m2.
    let changes = |server: &Server| -> Vec<Value> {
        let calls = server.api_requests().into_iter().flat_map(|request| request.calls());
        calls.filter(|(name, _)| name == "Email/set").map(|(_, arguments)| arguments).collect()
    };
    let ids = ["e1".to_owned(), "e2".to_owned()];
    mail::move_from(&client, "A", &ids, Some("m1"), "m9").await.unwrap();
    let out = json!({ "mailboxIds/m1": null, "mailboxIds/m9": true });
    assert_eq!(changes(&server).pop().unwrap()["update"], json!({ "e1": out, "e2": out }));
    // Found by a search from another mailbox, or from none: as a whole.
    mail::move_from(&client, "A", &ids, Some("m2"), "m9").await.unwrap();
    assert_eq!(
        changes(&server).pop().unwrap()["update"],
        json!({ "e1": { "mailboxIds": { "m9": true } }, "e2": { "mailboxIds/m2": null, "mailboxIds/m9": true } })
    );
    mail::move_from(&client, "A", &ids[1..], None, "m9").await.unwrap();
    assert_eq!(changes(&server).pop().unwrap()["update"], json!({ "e2": { "mailboxIds": { "m9": true } } }));
    let before = changes(&server).len();
    mail::move_from(&client, "A", &ids, Some("m1"), "m1").await.unwrap();
    assert_eq!(changes(&server).len(), before, "nowhere to go");

    // For good only where it is in no other; one not in the mailbox stays as it is.
    mail::remove_from(&client, "A", &ids, "m1").await.unwrap();
    let last = changes(&server).split_off(before);
    assert_eq!(last[0]["update"], json!({ "e2": { "mailboxIds/m1": null } }));
    assert_eq!((last.len(), &last[1]["destroy"]), (2, &json!(["e1"])));
    let before = changes(&server).len();
    mail::remove_from(&client, "A", &ids[..1], "m2").await.unwrap();
    assert_eq!(changes(&server).len(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn sharing_a_directory() {
    let server = server();
    let client = connect(&server).await;
    let found = files::find_principals(&client, " bo ").await.unwrap();
    assert_eq!(found[0].name, "Bob");
    let calls = server.api_requests().pop().unwrap().calls();
    assert_eq!((calls[0].0.as_str(), calls[0].1["filter"].clone()), ("Principal/query", json!({ "text": "bo" })));
    let with = vec![("p2".to_owned(), files::Level::Edit), ("g1".to_owned(), files::Level::Full)];
    files::share(&client, "A", "n2", &with).await.unwrap();
    let update = &server.api_requests().pop().unwrap().calls()[0].1["update"]["n2"]["shareWith"];
    assert_eq!(update["p2"]["mayModifyContent"], true);
    assert_eq!(update["p2"]["mayShare"], false);
    assert_eq!(update["g1"]["mayShare"], true);
    files::share(&client, "A", "n2", &[]).await.unwrap();
    assert_eq!(server.api_requests().pop().unwrap().calls()[0].1["update"]["n2"]["shareWith"], json!({}));
    assert_eq!(files::Level::of(&files::Level::Edit.rights()), files::Level::Edit);
}

#[tokio::test(flavor = "multi_thread")]
async fn notifications_read_marked_and_their_preferences() {
    use kernoid_client::notifications;
    let server = server();
    let client = connect(&server).await;
    assert!(notifications::available(&client));
    let page = notifications::inbox(&client, false, false, 0, 50).await.unwrap();
    assert_eq!(page.total, 2);
    assert_eq!(page.state, "7");
    // In the order of the query: the newest first.
    assert_eq!(page.notifications[0].id, "n2");
    assert_eq!(page.notifications[0].sealed.as_deref(), Some("AAEC"));
    assert_eq!(page.notifications[1].title.as_deref(), Some("Files added"));
    assert_eq!(page.notifications[1].delivery["mail"], "sent");
    let calls = &server.api_requests().pop().unwrap().calls();
    assert_eq!(calls[1].1["#ids"]["resultOf"], "q");

    notifications::mark(&client, &["n2"], Some(true), None).await.unwrap();
    let update = &server.api_requests().pop().unwrap().calls()[0].1["update"]["n2"];
    assert_eq!(update, &json!({ "isRead": true }));
    notifications::remove(&client, &["n1"]).await.unwrap();
    assert_eq!(server.api_requests().pop().unwrap().calls()[0].1["destroy"], json!(["n1"]));

    let preferences = notifications::preferences(&client).await.unwrap();
    assert_eq!(preferences[0].setting["channels"], json!(["push"]));
    let kinds = notifications::kinds(&client).await.unwrap();
    assert_eq!((kinds[0].program.as_str(), kinds[0].name.as_str()), ("kernoid", "link.arrivals"));
    assert_eq!((kinds[0].title("de-AT"), kinds[0].title("fr")), ("Dateien".into(), "Files added".into()));
    let plain = notifications::Kind { titles: Default::default(), ..kinds[0].clone() };
    assert_eq!(plain.title("de"), "kernoid: link.arrivals");
    assert_eq!(
        (kinds[0].channels.join(" "), kinds[0].every.as_str(), kinds[0].security),
        ("mail push".into(), "hourly", false)
    );
    notifications::set_preference(&client, "kernoid", "link.arrivals", Some(json!({ "channels": [] }))).await.unwrap();
    let created = &server.api_requests().pop().unwrap().calls()[0].1["create"]["p"];
    assert_eq!(created["kind"], "link.arrivals");
    notifications::set_preference(&client, "kernoid", "link.arrivals", None).await.unwrap();
    assert_eq!(server.api_requests().pop().unwrap().calls()[0].1["destroy"], json!(["kernoid/link.arrivals"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_vacation_response_read_and_set() {
    let server = server();
    let client = connect(&server).await;
    let mut vacation = mail::vacation(&client).await.unwrap().unwrap();
    assert_eq!((vacation.on, vacation.subject.as_str(), vacation.until), (true, "Away", None));
    // 07:00 UTC, in the local time of whoever runs the test – and back.
    vacation.on = false;
    vacation.subject.clear();
    mail::set_vacation(&client, &vacation).await.unwrap();
    let update = &server.api_requests().pop().unwrap().calls()[0].1["update"]["singleton"];
    assert_eq!(update["isEnabled"], false);
    assert_eq!(update["fromDate"], "2026-11-02T07:00:00Z");
    assert_eq!((update["toDate"].clone(), update["subject"].clone()), (json!(null), json!(null)));
    assert_eq!(update["textBody"], "Back on Monday.");
}

#[tokio::test(flavor = "multi_thread")]
async fn files_searched_and_copied_between_stores() {
    let server = server();
    let client = connect(&server).await;
    let found = files::search(&client, "A", "plan").await.unwrap();
    let calls = server.api_requests().pop().unwrap().calls();
    assert_eq!(calls[0].1["filter"], json!({ "text": "plan" }));
    assert_eq!(calls[1].1["fetchParents"], true);
    let places: Vec<(String, Vec<String>)> = found
        .iter()
        .map(|hit| (hit.node.name.clone(), hit.path.iter().map(|folder| folder.name.clone()).collect()))
        .collect();
    assert_eq!(places, [("plan.txt".into(), vec!["Projects".into(), "2026".into()]), ("Projects".into(), vec![])]);

    files::copy_to(&client, "A", "D", "n1", Some("d9"), false).await.unwrap();
    let copy = &server.api_requests().pop().unwrap().calls()[0];
    assert_eq!(copy.0, "FileNode/copy");
    assert_eq!((copy.1["fromAccountId"].clone(), copy.1["accountId"].clone()), (json!("A"), json!("D")));
    assert_eq!(copy.1["create"]["c"], json!({ "id": "n1", "parentId": "d9" }));
    assert_eq!(
        (copy.1["onSuccessDestroyOriginal"].clone(), copy.1["onExists"].clone()),
        (json!(false), json!("rename"))
    );
    let refused = files::copy_to(&client, "A", "D", "locked", None, true).await.unwrap_err();
    assert!(matches!(refused, Error::Set { ref kind, .. } if kind == "forbidden"), "{refused:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn links_listed_made_and_removed() {
    let server = server();
    let client = connect(&server).await;
    assert!(files::links_available(&client));
    let list = files::links(&client, "A", "n2").await.unwrap();
    assert_eq!(
        list.iter().map(files::LinkMode::of).collect::<Vec<_>>(),
        [files::LinkMode::Drop, files::LinkMode::View]
    );
    assert!(list[1].has_password);
    // A server that says nothing of rules has none.
    assert!(list[1].may_download && list[1].open);
    assert_eq!(files::link_rules(&client, "A").await.unwrap(), files::LinkRules::default());
    files::links(&client, "A", "n2").await.unwrap();
    let calls = server.api_requests().pop().unwrap().calls();
    assert_eq!((calls[0].0.as_str(), calls[0].1["nodeId"].clone()), ("FileLink/get", json!("n2")));

    // A drop box with an expiry and a password; its address from the session's template, as the server names it.
    let url = files::create_link(
        &client,
        "A",
        "n2",
        files::NewLink {
            mode: files::LinkMode::Drop,
            may_download: None,
            expires: Some("2099-12-31T22:59:59Z"),
            password: Some("pw"),
        },
    )
    .await
    .unwrap();
    assert_eq!(url, "https://login.firma.example/app/link.html#T0K3N");
    let created = &server.api_requests().pop().unwrap().calls()[0].1["create"]["l"];
    assert_eq!(
        (created["mayRead"].clone(), created["mayAdd"].clone(), created["password"].clone()),
        (json!(false), json!(true), json!("pw"))
    );
    assert_eq!(created["expires"], "2099-12-31T22:59:59Z");

    files::remove_link(&client, "A", "l1").await.unwrap();
    assert_eq!(server.api_requests().pop().unwrap().calls()[0].1["destroy"], json!(["l1"]));
    assert_eq!(files::LinkMode::Drop.next(false), files::LinkMode::View, "a file has only the one");
}

#[tokio::test(flavor = "multi_thread")]
async fn events_made_changed_answered_and_removed() {
    let server = server();
    let client = connect(&server).await;
    let list = calendars::calendars(&client).await.unwrap();
    let calendar = list.iter().find(|c| c.account == "A").unwrap();
    let at = |s: &str| jiff::civil::DateTime::strptime("%Y-%m-%d %H:%M", s).unwrap();
    let form = calendars::EventForm {
        title: "Plans".into(),
        all_day: false,
        start: at("2026-11-03 10:00"),
        end: at("2026-11-03 11:00"),
        time_zone: Some("Europe/Berlin".into()),
        location: String::new(),
        description: String::new(),
        participants: vec!["bob@firma.example".into()],
        repeat: None,
        answers: Vec::new(),
        was: None,
    };
    assert_eq!(calendars::create(&client, calendar, &form, "alice@firma.example").await.unwrap(), "ev9");
    let calls = server.api_requests().pop().unwrap().calls();
    assert_eq!(calls[0].1["sendSchedulingMessages"], true);
    let created = &calls[0].1["create"]["e"];
    assert_eq!(created["calendarIds"], json!({ "c-A": true }));
    assert_eq!(created["participants"]["p1"]["calendarAddress"], "mailto:bob@firma.example");
    calendars::update(&client, calendar, "ev2.1", &form, "alice@firma.example").await.unwrap();
    assert_eq!(server.api_requests().pop().unwrap().calls()[0].1["update"]["ev2.1"]["title"], "Plans");
    calendars::answer(&client, "A", "ev2", "p3", "accepted").await.unwrap();
    let calls = server.api_requests().pop().unwrap().calls();
    assert_eq!(calls[0].1["update"], json!({ "ev2": { "participants/p3/participationStatus": "accepted" } }));
    assert_eq!(calls[0].1["sendSchedulingMessages"], true);
    calendars::destroy(&client, "A", "ev2").await.unwrap();
    assert_eq!(server.api_requests().pop().unwrap().calls()[0].1["destroy"], json!(["ev2"]));
    let event = calendars::event(&client, "A", "ev2.1").await.unwrap().unwrap();
    assert_eq!(event.title.as_deref(), Some("Later"));
}

/// Invitations are email: from an own account without mail none are asked for, and nobody new is named in silence.
#[tokio::test(flavor = "multi_thread")]
async fn without_mail_nobody_is_invited() {
    let server = server();
    let mut client = connect(&server).await;
    client.session.accounts.get_mut("A").unwrap().account_capabilities.remove(kernoid_client::MAIL);
    assert!(!calendars::can_invite(&client, "A"));
    assert!(calendars::can_invite(&client, "S"), "of others the server knows");
    let list = calendars::calendars(&client).await.unwrap();
    let calendar = list.iter().find(|c| c.account == "A").unwrap();
    let event = calendars::event(&client, "A", "ev2.1").await.unwrap().unwrap();
    let mut form = calendars::EventForm::of(&event, &[]).unwrap();
    calendars::create(&client, calendar, &form, "alice@firma.example").await.unwrap();
    assert_eq!(server.api_requests().pop().unwrap().calls()[0].1["sendSchedulingMessages"], false);
    calendars::answer(&client, "A", "ev2", "p3", "accepted").await.unwrap();
    assert_eq!(server.api_requests().pop().unwrap().calls()[0].1["sendSchedulingMessages"], false);

    form.participants = vec!["bob@firma.example".into()];
    let refused = |error: Error| {
        assert!(matches!(&error, Error::Set { kind, .. } if kind == "noSupportedScheduleMethods"), "{error:?}");
        assert!(error.to_string().contains("nobody can be invited"), "{error}");
    };
    refused(calendars::create(&client, calendar, &form, "alice@firma.example").await.unwrap_err());
    refused(calendars::update(&client, calendar, "ev2.1", &form, "alice@firma.example").await.unwrap_err());
    let last = server.api_requests().pop().unwrap().calls();
    assert_eq!(last[0].0, "CalendarEvent/get", "nothing was changed");
}

#[tokio::test(flavor = "multi_thread")]
async fn one_instance_of_a_series_changed_and_left_out() {
    let server = server();
    let client = connect(&server).await;
    let mut series: calendars::Event = serde_json::from_value(json!({
        "id": "ev7", "title": "Weekly", "start": "2026-11-02T10:00:00", "timeZone": "Europe/Berlin",
        "duration": "PT1H", "recurrenceRule": { "frequency": "weekly" },
        "recurrenceOverrides": { "2026-11-16T10:00:00": { "excluded": true } },
    }))
    .unwrap();
    series.account = "A".into();
    let at = |s: &str| jiff::civil::DateTime::strptime("%Y-%m-%d %H:%M", s).unwrap();
    let form = calendars::EventForm {
        title: "Moved".into(),
        all_day: false,
        start: at("2026-11-10 11:00"),
        end: at("2026-11-10 12:00"),
        time_zone: Some("Europe/Berlin".into()),
        location: String::new(),
        description: String::new(),
        participants: Vec::new(),
        repeat: None,
        answers: Vec::new(),
        was: None,
    };
    calendars::update_instance(&client, &series, "2026-11-09T10:00:00", &form, "alice@firma.example").await.unwrap();
    let calls = server.api_requests().pop().unwrap().calls();
    let overrides = &calls[0].1["update"]["ev7"]["recurrenceOverrides"];
    assert_eq!(overrides["2026-11-16T10:00:00"], json!({ "excluded": true }), "earlier overrides stay");
    let moved = &overrides["2026-11-09T10:00:00"];
    assert_eq!((moved["title"].as_str(), moved["start"].as_str()), (Some("Moved"), Some("2026-11-10T11:00:00")));
    assert!(moved.get("recurrenceRule").is_none() && moved.get("timeZone").is_none(), "{moved}");
    calendars::destroy_instance(&client, &series, "2026-11-23T10:00:00").await.unwrap();
    let calls = server.api_requests().pop().unwrap().calls();
    assert_eq!(calls[0].1["update"]["ev7"]["recurrenceOverrides"]["2026-11-23T10:00:00"], json!({ "excluded": true }));
}

/// The server leaves overrides where they are: the SDK takes them along.
#[tokio::test(flavor = "multi_thread")]
async fn a_series_changed_as_a_whole_keeps_its_single_changes() {
    let server = server();
    let client = connect(&server).await;
    let list = calendars::calendars(&client).await.unwrap();
    let calendar = list.iter().find(|c| c.account == "A").unwrap();
    let series = calendars::event(&client, "A", "ev7").await.unwrap().unwrap();
    let form = calendars::EventForm::of(&series, &[]).unwrap();
    let save = async |form: &calendars::EventForm| {
        calendars::update(&client, calendar, "ev7", form, "alice@firma.example").await.unwrap();
        server.api_requests().pop().unwrap().calls()[0].1["update"]["ev7"].clone()
    };
    let sent = save(&calendars::EventForm { title: "Fortnightly".into(), ..form.clone() }).await;
    assert_eq!(sent["recurrenceRule"]["interval"], 2, "the form knows only how often");
    assert!(sent.get("recurrenceOverrides").is_none(), "they stay: {sent}");
    let at = |s: &str| jiff::civil::DateTime::strptime("%Y-%m-%d %H:%M", s).unwrap();
    let moved = calendars::EventForm { start: at("2026-11-03 09:00"), end: at("2026-11-03 10:00"), ..form.clone() };
    let sent = save(&moved).await;
    assert_eq!(sent["recurrenceOverrides"], json!({ "2026-11-17T09:00:00": { "excluded": true } }));
    assert_eq!(moved.loses(&series), 0);
    let daily = calendars::EventForm { repeat: Some("daily".into()), ..form };
    assert_eq!(daily.loses(&series), 1);
    let sent = save(&daily).await;
    assert_eq!(sent.get("recurrenceOverrides"), Some(&serde_json::Value::Null));
    assert!(sent["recurrenceRule"].get("interval").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn files_imported_into_a_calendar_and_an_address_book() {
    use kernoid_client::transfer;
    let server = server();
    let client = connect(&server).await;
    let list = calendars::calendars(&client).await.unwrap();
    let calendar = list.iter().find(|c| c.account == "A").unwrap();
    let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VEVENT\r\nUID:a@x\r\nDTSTART:20261103T100000Z\r\nSUMMARY:Plans\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    calendars::import(&client, calendar, transfer::events_from_ics(ics).unwrap()).await.unwrap();
    let calls = server.api_requests().pop().unwrap().calls();
    assert_eq!(calls[0].1["sendSchedulingMessages"], false, "importing is not inviting");
    let created = &calls[0].1["create"]["i0"];
    assert_eq!((created["title"].as_str(), created["calendarIds"].clone()), (Some("Plans"), json!({ "c-A": true })));

    let books = contacts::address_books(&client).await.unwrap();
    let vcf = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Dora\r\nEND:VCARD\r\n";
    contacts::import(&client, &books[0], transfer::cards_from_vcf(vcf).unwrap()).await.unwrap();
    let created = &server.api_requests().pop().unwrap().calls()[0].1["create"]["i0"];
    assert_eq!(created["name"]["full"], "Dora");
    assert_eq!(created["addressBookIds"], json!({ "b1": true }));
}

#[tokio::test(flavor = "multi_thread")]
async fn contacts_made_changed_and_removed() {
    let server = server();
    let client = connect(&server).await;
    let books = contacts::address_books(&client).await.unwrap();
    let names: Vec<_> = books.iter().map(|b| (b.name.as_str(), b.writable())).collect();
    assert_eq!(names, [("Contacts", true), ("Work", false)]);
    let form = contacts::CardForm {
        name: "Dora".into(),
        emails: vec![
            contacts::Labelled { value: "dora@x.example".into(), labels: vec!["work".into()] },
            contacts::Labelled { value: "dora@home.example".into(), labels: Vec::new() },
        ],
        phones: vec![contacts::Labelled { value: "+49 170 1".into(), labels: vec!["mobile".into()] }],
        ..Default::default()
    };
    contacts::create(&client, &books[0], &form).await.unwrap();
    let created = &server.api_requests().pop().unwrap().calls()[0].1["create"]["c"];
    assert_eq!(created["@type"], "Card");
    assert_eq!(created["addressBookIds"], json!({ "b1": true }));
    assert_eq!(created["emails"]["e1"]["address"], "dora@x.example");
    assert_eq!(created["emails"]["e1"]["contexts"], json!({ "work": true }));
    assert_eq!(created["emails"]["e2"]["contexts"], Value::Null);
    assert_eq!(created["phones"]["p1"]["features"], json!({ "mobile": true }));
    assert_eq!(created["phones"]["p1"]["contexts"], Value::Null);
    assert_eq!(created["organizations"], Value::Null);
    contacts::update(&client, &books[0], "k2", &form).await.unwrap();
    assert_eq!(server.api_requests().pop().unwrap().calls()[0].1["update"]["k2"]["name"], json!({ "full": "Dora" }));
    contacts::destroy(&client, "A", "k2").await.unwrap();
    assert_eq!(server.api_requests().pop().unwrap().calls()[0].1["destroy"], json!(["k2"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_store_whole_and_its_changes() {
    let server = server();
    let client = connect(&server).await;
    let snapshot = files::snapshot(&client, "D").await.unwrap();
    assert_eq!((snapshot.state.as_str(), snapshot.nodes.len()), ("6", 3));
    let calls = server.api_requests().pop().unwrap().calls();
    assert_eq!((calls.len(), calls[0].0.as_str(), &calls[0].1["ids"]), (1, "FileNode/get", &Value::Null), "all nodes");

    let changes = files::changes(&client, "D", "4", 500).await.unwrap();
    assert_eq!((changes.old_state.as_str(), changes.new_state.as_str()), ("4", "6"));
    assert_eq!(changes.destroyed, ["n9"]);
    let calls = server.api_requests().pop().unwrap().calls();
    assert_eq!(calls[0].1["maxChanges"], 500);
    assert_eq!(calls[1].1["#ids"]["path"], "/created");
    assert_eq!(calls[2].1["#ids"]["path"], "/updated");
    // Too old a state: the caller takes a snapshot.
    let error = files::changes(&client, "D", "0", 500).await.unwrap_err();
    assert!(matches!(error, Error::Method { ref kind, .. } if kind == "cannotCalculateChanges"), "{error}");
}

/// Large content goes up in a session: what broke is sent again alone, and without room for a session it goes at once.
#[tokio::test(flavor = "multi_thread")]
async fn large_content_goes_up_in_a_session() {
    use kernoid_client::{UPLOAD_SESSIONS, uploads::LARGE};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };
    const PART: usize = 10 << 20;
    let room = Arc::new(AtomicBool::new(true));
    let (has_room, broken) = (room.clone(), AtomicBool::new(false));
    let server = Server::start(move |request| {
        if request.method == "GET" {
            let mut session = session();
            let url = "http://login.firma.example/jmap/upload/{accountId}/{sessionId}/{part}";
            session["capabilities"][UPLOAD_SESSIONS] = json!({ "uploadUrl": url });
            session["accounts"]["A"]["accountCapabilities"][UPLOAD_SESSIONS] = json!({});
            return Answer::json(200, session);
        }
        if request.method == "PUT" {
            // The second part is refused once.
            let busy = request.path.ends_with("/1") && !broken.swap(true, Ordering::SeqCst);
            return if busy { Answer::json(503, json!({})) } else { Answer { status: 204, ..Answer::bytes(b"") } };
        }
        if request.path.starts_with("/jmap/upload/") {
            let upload =
                json!({ "accountId": "A", "blobId": "plain", "type": "video/mp4", "size": request.body.len() });
            return Answer::json(201, upload);
        }
        let (name, arguments) = request.calls().remove(0);
        let result = match name.as_str() {
            "UploadSession/set" if !has_room.load(Ordering::SeqCst) => {
                json!({ "notCreated": { "u": { "type": "noUploadRoom" } } })
            }
            "UploadSession/set" => {
                let size = &arguments["create"]["u"]["size"];
                json!({ "created": { "u": { "id": "s1", "size": size, "partSize": PART, "received": [] } } })
            }
            _ => json!({ "finished": { "s1": { "blobId": "whole", "type": "video/mp4", "size": 7 } } }),
        };
        Answer::json(200, json!({ "methodResponses": [[name, result, "0"]], "sessionState": "s1" }))
    });
    let client = connect(&server).await;
    let content: Vec<u8> = (0..LARGE as usize + 3).map(|n| (n / 1000 % 251) as u8).collect();
    let size = content.len() as u64;
    let heard = Arc::new(Mutex::new(Vec::new()));
    let send = async |account: &str, content: Vec<u8>| {
        let (heard, size) = (heard.clone(), content.len() as u64);
        let tell = move |done, total| heard.lock().unwrap().push((done, total));
        client.upload_large(account, "video/mp4", Cursor::new(content), size, tell).await.unwrap().blob_id
    };
    assert_eq!(send("A", content.clone()).await, "whole");
    let parts: Vec<_> = server.requests().into_iter().filter(|request| request.method == "PUT").collect();
    let paths: Vec<_> = parts.iter().map(|part| part.path.as_str()).collect();
    assert_eq!(paths, ["/jmap/upload/A/s1/0", "/jmap/upload/A/s1/1", "/jmap/upload/A/s1/1"]);
    assert!(parts[0].body == content[..PART] && parts[2].body == content[PART..]);
    assert_eq!(heard.lock().unwrap().last(), Some(&(size, size)));

    room.store(false, Ordering::SeqCst);
    assert_eq!(send("A", content.clone()).await, "plain", "no room for a session");
    room.store(true, Ordering::SeqCst);
    assert_eq!(send("A", b"small".to_vec()).await, "plain");
    assert_eq!(send("D", content).await, "plain", "not offered there");
}
