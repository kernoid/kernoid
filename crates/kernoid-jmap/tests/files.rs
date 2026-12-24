// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP for files (KPR 0005, 8) against PostgreSQL, with object storage in memory; set `DATABASE_URL` as for the
//! other crates' tests.

use std::{collections::HashMap, sync::Arc, sync::Mutex};

use bytes::Bytes;
use kernoid_accounts::{Address, CHALLENGE_LABEL, DomainName, Identity, TxtLookup, role::Principal, services::Service};
use kernoid_files::{FileAccess, Files};
use kernoid_jmap::{Caller, FILE_VERSIONS, FILENODE, Jmap, PRINCIPALS};
use kernoid_mail::{Limits, Mail};
use kernoid_store::events::EventStore;
use kernoid_store::{
    BlobStore, MainKeys, TenantKeys,
    crypto::Key,
    scan::{Refused, Scanner, Verdict},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

const WHO: &str = "operator";
const USING: [&str; 4] = ["urn:ietf:params:jmap:core", FILENODE, FILE_VERSIONS, PRINCIPALS];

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
    instance: Uuid,
    tenant: Uuid,
}

async fn setup(pool: PgPool) -> Setup {
    setup_with(pool, None).await
}

/// With a malware scanner on the blob store (`kernoid_store::scan`).
async fn setup_with(pool: PgPool, scanner: Option<Arc<dyn Scanner>>) -> Setup {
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
    let mut blobs = BlobStore::in_memory(keys);
    if let Some(scanner) = scanner {
        blobs = blobs.with_scanner(scanner);
    }
    let mail = Mail::new(pool.clone(), blobs.clone(), Limits::default());
    let files = Files::new(pool.clone(), blobs, kernoid_files::Limits::default());
    let jmap = Jmap::new(mail, 20_000_000, jiff::SignedDuration::from_hours(24 * 5))
        .with_files(files)
        .with_identity(Identity::new(EventStore::new(pool.clone())));
    Setup { pool, identity, jmap, instance, tenant }
}

impl Setup {
    /// An account with files and – if `mail` – mail.
    async fn caller(&self, local: &str, mail: bool) -> Caller {
        let address = format!("{local}@firma.example");
        let account =
            self.identity.add_account(self.tenant, &Address::parse(&address).unwrap(), local, WHO).await.unwrap();
        self.identity.grant_service(account, Service::Files, WHO).await.unwrap();
        if !mail {
            self.identity.revoke_service(account, Service::Mail, WHO).await.unwrap();
        }
        Caller {
            account,
            tenant: self.tenant,
            username: address,
            mail,
            calendars: mail,
            files: true,
            shared_files: true,
            relay: false,
            tasks_only: false,
            program: None,
            login: None,
        }
    }

    async fn one(&self, caller: &Caller, name: &str, args: Value) -> (String, Value) {
        self.in_account(caller, caller.account, name, args).await
    }

    /// One call on the store of `account`.
    async fn in_account(&self, caller: &Caller, account: Uuid, name: &str, mut args: Value) -> (String, Value) {
        args["accountId"] = json!(account.to_string());
        let request = json!({ "using": USING, "methodCalls": [[name, args, "c"]] });
        let response = self.jmap.api(caller, request.to_string().as_bytes()).await.unwrap();
        let entry = &response["methodResponses"][0];
        (entry[0].as_str().unwrap().to_owned(), entry[1].clone())
    }

    async fn upload(&self, caller: &Caller, content: &'static [u8]) -> String {
        self.upload_to(caller, caller.account, content).await
    }

    async fn upload_to(&self, caller: &Caller, account: Uuid, content: &'static [u8]) -> String {
        let answer = self
            .jmap
            .upload_bytes(caller, &account.to_string(), "text/plain", Bytes::from_static(content))
            .await
            .unwrap();
        answer["blobId"].as_str().unwrap().to_owned()
    }

    async fn download(&self, caller: &Caller, account: Uuid, blob: &str) -> Vec<u8> {
        let download = self.jmap.download(caller, &account.to_string(), blob, None).await.unwrap();
        download.collect().await.unwrap().to_vec()
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_account_without_mail_has_files_only(pool: PgPool) {
    let setup = setup(pool).await;
    let carol = setup.caller("carol", false).await;

    let session = setup.jmap.session(&carol, "https://login.firma.example").await.unwrap();
    let own = carol.account.to_string();
    assert_eq!(session["primaryAccounts"][FILENODE], json!(own));
    assert!(session["primaryAccounts"].get("urn:ietf:params:jmap:mail").is_none());
    let capabilities = &session["accounts"][&own]["accountCapabilities"];
    assert_eq!(capabilities[FILENODE]["maxFileNodeDepth"], 64);
    assert_eq!(capabilities[FILENODE]["mayCreateTopLevelFileNode"], true);
    assert!(session["capabilities"].get("urn:ietf:params:jmap:mail").is_none());

    // Mail methods are not for this account, and no mail store was made for it.
    let (name, error) = setup.one(&carol, "Mailbox/get", json!({})).await;
    assert_eq!((name.as_str(), error["type"].as_str()), ("error", Some("accountNotSupportedByMethod")));
    let stores = sqlx::query_scalar!("SELECT count(*) FROM mail_accounts WHERE account_id = $1", carol.account)
        .fetch_one(&setup.pool)
        .await
        .unwrap();
    assert_eq!(stores, Some(0));

    // Uploads work all the same, and a file takes one.
    let blob = setup.upload(&carol, b"notes").await;
    let (_, set) = setup
        .one(
            &carol,
            "FileNode/set",
            json!({ "create": { "f": { "@type": "File", "parentId": null, "name": "notes.txt", "blobId": blob } } }),
        )
        .await;
    let file = &set["created"]["f"];
    assert_eq!((file["size"].as_u64(), file["mediaType"].as_str()), (Some(5), Some("application/octet-stream")));
    let content = file["blobId"].as_str().unwrap();
    assert_eq!(setup.download(&carol, carol.account, content).await, b"notes");
    // A range of it.
    let part = setup.jmap.download(&carol, &own, content, Some((1, Some(2)))).await.unwrap();
    assert_eq!((part.start, part.end, part.size), (1, 3, 5));
    assert_eq!(&part.collect().await.unwrap()[..], b"ot");

    // Another account does not reach them.
    let dave = setup.caller("dave", true).await;
    assert!(setup.jmap.download(&dave, &own, content, None).await.is_err());
    let (_, error) = setup.in_account(&dave, carol.account, "FileNode/get", json!({})).await;
    assert_eq!(error["type"], "accountNotFound");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn file_nodes_are_created_queried_changed_and_destroyed(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice", true).await;

    let (_, get) = setup.one(&alice, "FileNode/get", json!({ "ids": null })).await;
    let start = get["state"].as_str().unwrap().to_owned();
    let trash = &get["list"][0];
    assert_eq!((trash["@type"].as_str(), trash["role"].as_str()), (Some("Directory"), Some("trash")));
    assert_eq!(trash["myRights"]["mayShare"], true);

    let blob = setup.upload(&alice, b"hello").await;
    let (_, set) = setup
        .one(
            &alice,
            "FileNode/set",
            json!({ "create": {
                "f": { "@type": "File", "parentId": "#d", "name": "a.txt", "blobId": blob, "mediaType": "text/plain",
                       "modified": "2026-01-02T03:04:05.123Z" },
                "d": { "@type": "Directory", "parentId": null, "name": "Docs" },
            } }),
        )
        .await;
    let docs = set["created"]["d"]["id"].as_str().unwrap().to_owned();
    let file = set["created"]["f"]["id"].as_str().unwrap().to_owned();
    assert_eq!(set["created"]["f"]["modified"], "2026-01-02T03:04:05.123Z");

    let create = json!({ "x": { "@type": "File", "parentId": docs, "name": "a.txt", "blobId": blob } });
    let (_, set) = setup.one(&alice, "FileNode/set", json!({ "create": create })).await;
    assert_eq!(set["notCreated"]["x"]["existingId"], json!(file));
    let (_, set) = setup.one(&alice, "FileNode/set", json!({ "create": create, "onExists": "rename" })).await;
    assert_eq!(set["created"]["x"]["name"], "a (2).txt");

    let (_, query) = setup
        .one(&alice, "FileNode/query", json!({ "filter": { "parentId": docs }, "sort": [{ "property": "name" }] }))
        .await;
    // By code point: "a (2).txt" before "a.txt".
    assert_eq!(query["ids"][1], json!(file));
    let (_, error) = setup.one(&alice, "FileNode/query", json!({ "filter": { "colour": "x" } })).await;
    assert_eq!(error["type"], "unsupportedFilter");

    // New content keeps the old as a version, which restores by its blob.
    let second = setup.upload(&alice, b"hello, world").await;
    let (_, set) = setup.one(&alice, "FileNode/set", json!({ "update": { file.clone(): { "blobId": second } } })).await;
    assert_eq!(set["updated"][&file]["size"], 12);
    let (_, versions) = setup.one(&alice, "FileVersion/get", json!({ "nodeId": file })).await;
    let list = versions["list"].as_array().unwrap();
    assert_eq!((list.len(), list[0]["isCurrent"].as_bool(), list[1]["size"].as_u64()), (2, Some(true), Some(5)));
    let old = list[1]["blobId"].as_str().unwrap().to_owned();
    assert_eq!(setup.download(&alice, alice.account, &old).await, b"hello");
    let (_, set) = setup.one(&alice, "FileNode/set", json!({ "update": { file.clone(): { "blobId": old } } })).await;
    assert_eq!(set["updated"][&file]["size"], 5);

    let trash_id = trash["id"].as_str().unwrap();
    let (_, set) = setup
        .one(&alice, "FileNode/set", json!({ "update": { trash_id: { "name": "Bin" } }, "destroy": [trash_id] }))
        .await;
    assert_eq!(set["notUpdated"][trash_id]["type"], "forbidden");
    let (_, set) =
        setup.one(&alice, "FileNode/set", json!({ "destroy": [docs], "onDestroyRemoveChildren": true })).await;
    assert_eq!(set["destroyed"].as_array().unwrap().len(), 3);
    let (_, changes) = setup.one(&alice, "FileNode/changes", json!({ "sinceState": start })).await;
    assert!(changes["created"].as_array().unwrap().is_empty());

    // A vault names its space (KPR 0006, 6).
    let create = json!({ "v": { "@type": "Directory", "parentId": null, "name": "k-1",
        "kernoid:newVault": { "sealed": "c2VhbGVk" } } });
    let (_, set) = setup.one(&alice, "FileNode/set", json!({ "create": create })).await;
    assert_eq!(set["notCreated"]["v"]["type"], "invalidProperties", "{set}");
    assert!(set["notCreated"]["v"]["description"].as_str().unwrap().contains("space"), "{set}");

    let fresh = setup.upload(&alice, b"first one").await;
    // What is of the wrong type, or not known, is named – and nothing is changed, no version restored either.
    let file_with = |key: &str, value: Value| {
        let mut object = json!({ "@type": "File", "parentId": null, "name": "odd", "blobId": fresh });
        object[key] = value;
        object
    };
    let vault = |more: Value| {
        let mut new = json!({ "space": "s", "sealed": "c2VhbGVk" });
        new.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        json!({ "@type": "Directory", "parentId": null, "name": "k-1", "kernoid:newVault": new })
    };
    for (property, object) in [
        ("mediaType", file_with("mediaType", json!(5))),
        ("executable", file_with("executable", json!("yes"))),
        ("isSubscribed", json!({ "@type": "Directory", "parentId": null, "name": "odd", "isSubscribed": 1 })),
        ("kernoid:newVault", vault(json!({ "colour": "red" }))),
        ("kernoid:newVault", vault(json!({ "sealed": 1 }))),
        ("kernoid:newVault", json!({ "@type": "Directory", "parentId": null, "name": "k-1", "kernoid:newVault": "s" })),
    ] {
        let (_, set) = setup.one(&alice, "FileNode/set", json!({ "create": { "o": object } })).await;
        let refused = &set["notCreated"]["o"];
        assert_eq!(
            (&refused["type"], &refused["properties"]),
            (&json!("invalidProperties"), &json!([property])),
            "{set}"
        );
    }
    let made = json!({ "o": file_with("mediaType", Value::Null) });
    let (_, set) = setup.one(&alice, "FileNode/set", json!({ "create": made })).await;
    let odd = set["created"]["o"]["id"].as_str().unwrap_or_else(|| panic!("{set}")).to_owned();
    let third = setup.upload(&alice, b"third").await;
    setup.one(&alice, "FileNode/set", json!({ "update": { &odd: { "blobId": third } } })).await;
    let (_, versions) = setup.one(&alice, "FileVersion/get", json!({ "nodeId": odd })).await;
    let old = versions["list"][1]["blobId"].clone();
    for (property, value) in [("mediaType", json!(5)), ("executable", json!("yes")), ("isSubscribed", json!(1))] {
        let update = json!({ "update": { &odd: { "blobId": old, property: value } } });
        let (_, set) = setup.one(&alice, "FileNode/set", update).await;
        assert_eq!(set["notUpdated"][&odd]["properties"], json!([property]), "{set}");
    }
    let (_, got) = setup.one(&alice, "FileNode/get", json!({ "ids": [odd] })).await;
    assert_eq!(got["list"][0]["size"], 5, "{got}");

    // Large content streams in and comes back in ranges.
    let piece = Bytes::from(vec![1u8; 1024 * 1024]);
    let pieces = futures_util::stream::iter((0..9).map(move |_| Ok::<_, std::io::Error>(piece.clone())));
    let answer = setup.jmap.upload(&alice, &alice.account.to_string(), "application/zip", pieces).await.unwrap();
    assert_eq!(answer["size"], 9 * 1024 * 1024);
    let create = json!({ "z": { "@type": "File", "parentId": null, "name": "big.zip", "blobId": answer["blobId"] } });
    let (_, set) = setup.one(&alice, "FileNode/set", json!({ "create": create })).await;
    let big = set["created"]["z"]["blobId"].as_str().unwrap().to_owned();
    let tail = setup.jmap.download(&alice, &alice.account.to_string(), &big, Some((9 * 1024 * 1024 - 2, None))).await;
    assert_eq!(&tail.unwrap().collect().await.unwrap()[..], &[1, 1]);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn directories_are_shared_with_share_with(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice", true).await;
    let bob = setup.caller("bob", true).await;

    // Bob is found among the principals.
    let (_, found) = setup.one(&alice, "Principal/query", json!({ "filter": { "email": "bob@" } })).await;
    assert_eq!(found["ids"], json!([bob.account.to_string()]));

    let blob = setup.upload(&alice, b"plan").await;
    let (_, set) = setup
        .one(
            &alice,
            "FileNode/set",
            json!({ "create": {
                "p": { "@type": "Directory", "parentId": null, "name": "Project",
                       "shareWith": { bob.account.to_string(): { "mayRead": true } } },
                "f": { "@type": "File", "parentId": "#p", "name": "plan.txt", "blobId": blob },
                "x": { "@type": "Directory", "parentId": null, "name": "Private" },
            } }),
        )
        .await;
    let project = set["created"]["p"]["id"].as_str().unwrap().to_owned();
    let plan = set["created"]["f"]["id"].as_str().unwrap().to_owned();
    assert_eq!(set["created"]["p"]["shareWith"][bob.account.to_string()]["mayRead"], true);

    // Bob's session has Alice's store; Bob sees Project and what it holds, not Private.
    let session = setup.jmap.session(&bob, "https://login.firma.example").await.unwrap();
    let shared = &session["accounts"][alice.account.to_string()];
    assert_eq!((shared["isPersonal"].as_bool(), shared["isReadOnly"].as_bool()), (Some(false), Some(true)));
    assert_eq!(shared["accountCapabilities"][FILENODE]["mayCreateTopLevelFileNode"], false);
    let (_, get) = setup.in_account(&bob, alice.account, "FileNode/get", json!({ "ids": null })).await;
    let names: Vec<&str> = get["list"].as_array().unwrap().iter().map(|node| node["name"].as_str().unwrap()).collect();
    assert_eq!(names.len(), 2);
    assert!(names.contains(&"Project") && names.contains(&"plan.txt"));
    let (_, get) = setup.in_account(&bob, alice.account, "FileNode/get", json!({ "ids": [project] })).await;
    assert_eq!(get["list"][0]["myRights"]["mayAddChildren"], false);
    assert_eq!(get["list"][0]["shareWith"], Value::Null);

    // Bob may not change or share what he only reads.
    let (_, set) = setup
        .in_account(&bob, alice.account, "FileNode/set", json!({ "update": { plan.clone(): { "name": "mine.txt" } } }))
        .await;
    assert_eq!(set["notUpdated"][&plan]["type"], "forbidden");
    let share = json!({ "update": { project.clone(): { format!("shareWith/{}", bob.account): { "mayRead": true, "mayShare": true } } } });
    let (_, set) = setup.in_account(&bob, alice.account, "FileNode/set", share).await;
    assert_eq!(set["notUpdated"][&project]["type"], "forbidden");

    // Alice gives Bob more; he writes – into Alice's quota – and may upload to her store.
    let more = json!({ "update": { project.clone(): { format!("shareWith/{}", bob.account): {
        "mayRead": true, "mayAddChildren": true, "mayModifyContent": true } } } });
    let (_, before) = setup.in_account(&bob, alice.account, "FileNode/get", json!({ "ids": [] })).await;
    let (_, set) = setup.one(&alice, "FileNode/set", more).await;
    assert!(set["updated"].get(&project).is_some());
    let since = before["state"].as_str().unwrap();
    let (_, changes) = setup.in_account(&bob, alice.account, "FileNode/changes", json!({ "sinceState": since })).await;
    assert_eq!(changes["updated"].as_array().unwrap().len(), 2);
    let blob = setup.upload_to(&bob, alice.account, b"notes").await;
    let create = json!({ "n": { "@type": "File", "parentId": project, "name": "notes.txt", "blobId": blob } });
    let (_, set) = setup.in_account(&bob, alice.account, "FileNode/set", json!({ "create": create })).await;
    assert!(set["created"]["n"]["id"].is_string());

    // Taking the grant away: everything is gone for Bob.
    let (_, before) = setup.in_account(&bob, alice.account, "FileNode/get", json!({ "ids": [] })).await;
    let (_, set) =
        setup.one(&alice, "FileNode/set", json!({ "update": { project.clone(): { "shareWith": null } } })).await;
    assert!(set["updated"].get(&project).is_some());
    let session = setup.jmap.session(&bob, "https://login.firma.example").await.unwrap();
    assert!(session["accounts"].get(alice.account.to_string()).is_none());
    let _ = before;
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_node_goes_into_a_trash_that_does_not_show(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice", true).await;
    let (bob, carol) = (setup.caller("bob", true).await, setup.caller("carol", true).await);
    let blob = setup.upload(&alice, b"plan").await;
    let rights = |rights: &[&str]| Value::Object(rights.iter().map(|right| ((*right).into(), json!(true))).collect());
    let create = json!({
        "p": { "@type": "Directory", "parentId": null, "name": "Project", "shareWith": {
            bob.account.to_string(): rights(&["mayRead", "mayDelete"]),
            carol.account.to_string(): rights(&["mayDelete"]),
        } },
        "a": { "@type": "File", "parentId": "#p", "name": "a.txt", "blobId": blob },
        "b": { "@type": "File", "parentId": "#p", "name": "b.txt", "blobId": blob },
        "x": { "@type": "File", "parentId": null, "name": "b.txt", "blobId": blob },
    });
    let (_, set) = setup.one(&alice, "FileNode/set", json!({ "create": create })).await;
    let id = |key: &str| set["created"][key]["id"].as_str().unwrap().to_owned();
    let (a, b, own) = (id("a"), id("b"), id("x"));
    let into_trash = |id: &str| json!({ "update": { id: { "kernoid:trash": true } } });
    let (_, answer) = setup.one(&alice, "FileNode/set", into_trash(&own)).await;
    let trash = answer["updated"][&own]["parentId"].as_str().unwrap().to_owned();
    assert_eq!(answer["updated"][&own]["name"], "b.txt");

    // The session says that the server knows it.
    let session = setup.jmap.session(&bob, "https://login.firma.example").await.unwrap();
    let store = &session["accounts"][alice.account.to_string()]["accountCapabilities"][FILENODE];
    assert_eq!(store["kernoid:trash"], true);

    // Bob can read there: he still sees the file, now in the trash.
    let (_, before) = setup.in_account(&bob, alice.account, "FileNode/get", json!({ "ids": [trash] })).await;
    assert_eq!(before["notFound"], json!([trash]));
    let (_, answer) = setup.in_account(&bob, alice.account, "FileNode/set", into_trash(&a)).await;
    assert_eq!(answer["updated"][&a]["parentId"], json!(trash));
    let (_, changes) =
        setup.in_account(&bob, alice.account, "FileNode/changes", json!({ "sinceState": before["state"] })).await;
    assert_eq!((&changes["updated"], &changes["destroyed"]), (&json!([a]), &json!([])));

    // Carol cannot: for her it is gone, and nothing tells where to or that there is another `b.txt`.
    let (_, before) = setup.in_account(&carol, alice.account, "FileNode/get", json!({ "ids": [] })).await;
    let (_, answer) = setup.in_account(&carol, alice.account, "FileNode/set", into_trash(&b)).await;
    assert_eq!((&answer["updated"], &answer["destroyed"]), (&json!({ b.clone(): null }), &json!([b])));
    assert!(!answer.to_string().contains(&trash));
    let (_, changes) =
        setup.in_account(&carol, alice.account, "FileNode/changes", json!({ "sinceState": before["state"] })).await;
    assert_eq!((&changes["updated"], &changes["destroyed"]), (&json!([]), &json!([b])));
    let (_, get) = setup.in_account(&carol, alice.account, "FileNode/get", json!({ "ids": null })).await;
    assert!(!get.to_string().contains("rash"), "{get}");

    // Alice finds both; nothing else goes with it in one patch.
    let (_, get) = setup.one(&alice, "FileNode/get", json!({ "ids": [a, b] })).await;
    assert!(get["list"].as_array().unwrap().iter().all(|node| node["parentId"] == json!(trash)));
    for patch in [json!({ "kernoid:trash": false }), json!({ "kernoid:trash": true, "name": "x" })] {
        let (_, answer) = setup.one(&alice, "FileNode/set", json!({ "update": { a.clone(): patch } })).await;
        assert_eq!(answer["notUpdated"][&a]["type"], "invalidProperties");
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_trash_is_known_as_such_to_whoever_sees_something_in_it(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, bob) = (setup.caller("alice", true).await, setup.caller("bob", true).await);
    let blob = setup.upload(&alice, b"plan").await;
    let create = json!({
        "p": { "@type": "Directory", "parentId": null, "name": "Project",
               "shareWith": { bob.account.to_string(): { "mayRead": true } } },
        "a": { "@type": "File", "parentId": "#p", "name": "a.txt", "blobId": blob },
    });
    let (_, set) = setup.one(&alice, "FileNode/set", json!({ "create": create })).await;
    let file = set["created"]["a"]["id"].as_str().unwrap().to_owned();
    let (_, found) = setup.one(&alice, "FileNode/query", json!({ "filter": { "role": "trash" } })).await;
    let trash = found["ids"][0].as_str().unwrap().to_owned();
    let into = json!({ "update": { file.clone(): { "parentId": trash } } });
    let (_, set) = setup.one(&alice, "FileNode/set", into).await;
    assert!(set["updated"].get(&file).is_some(), "{set}");

    let (_, get) = setup.in_account(&bob, alice.account, "FileNode/get", json!({ "ids": [trash, file] })).await;
    let node = |id: &str| get["list"].as_array().unwrap().iter().find(|node| node["id"] == json!(id)).unwrap();
    assert_eq!((&node(&file)["name"], &node(&file)["parentId"]), (&json!("a.txt"), &json!(trash)));
    let bin = node(&trash);
    assert_eq!((&bin["role"], &bin["name"], &bin["modified"]), (&json!("trash"), &json!("Trash"), &Value::Null));
    assert_eq!(bin["myRights"]["mayRead"], false);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_drive_is_shared_by_its_members(pool: PgPool) {
    let setup = setup(pool).await;
    let one = setup.caller("one", true).await;
    let two = setup.caller("two", false).await;
    let drive = setup.identity.add_drive(setup.tenant, "Acme", WHO).await.unwrap();
    for member in [&one, &two] {
        setup.identity.set_file_access(drive, None, Principal::Account(member.account), "randws", WHO).await.unwrap();
    }

    for member in [&one, &two] {
        let session = setup.jmap.session(member, "https://login.firma.example").await.unwrap();
        let account = &session["accounts"][drive.to_string()];
        assert_eq!((account["name"].as_str(), account["kernoid:drive"].as_bool()), (Some("Acme"), Some(true)));
        assert_eq!(account["accountCapabilities"][FILENODE]["mayCreateTopLevelFileNode"], true);
    }
    let blob = setup.upload_to(&one, drive, b"minutes").await;
    let create = json!({
        "d": { "@type": "Directory", "parentId": null, "name": "Board" },
        "f": { "@type": "File", "parentId": "#d", "name": "minutes.txt", "blobId": blob },
    });
    let (_, set) = setup.in_account(&one, drive, "FileNode/set", json!({ "create": create })).await;
    let minutes = set["created"]["f"]["blobId"].as_str().unwrap().to_owned();
    // The other member reads and changes it just as well.
    assert_eq!(setup.download(&two, drive, &minutes).await, b"minutes");
    let file = set["created"]["f"]["id"].as_str().unwrap().to_owned();
    let (_, set) = setup
        .in_account(&two, drive, "FileNode/set", json!({ "update": { file.clone(): { "name": "minutes-2026.txt" } } }))
        .await;
    assert!(set["updated"].get(&file).is_some());
}

/// Mailboxes are shared the same way (RFC 9670, 4): `shareWith` on Mailbox, by the owner.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn mailboxes_are_shared_with_share_with(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice", true).await;
    let bob = setup.caller("bob", true).await;
    let using = json!(["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"]);
    let call = |caller: &Caller, account: Uuid, name: &str, mut args: Value| {
        args["accountId"] = json!(account.to_string());
        let request = json!({ "using": using, "methodCalls": [[name, args, "c"]] });
        let jmap = setup.jmap.clone();
        let caller = caller.clone();
        async move { jmap.api(&caller, request.to_string().as_bytes()).await.unwrap()["methodResponses"][0][1].clone() }
    };
    let created =
        call(&alice, alice.account, "Mailbox/set", json!({ "create": { "p": { "name": "Projects" } } })).await;
    let projects = created["created"]["p"]["id"].as_str().unwrap().to_owned();
    let bob_id = bob.account.to_string();

    // Bob may not share Alice's mailbox; Alice may.
    let refused = call(
        &bob,
        alice.account,
        "Mailbox/set",
        json!({ "update": { &projects: { format!("shareWith/{bob_id}"): { "mayReadItems": true } } } }),
    )
    .await;
    assert!(refused["notUpdated"][&projects].is_object() || refused["type"].is_string(), "{refused}");
    let shared = call(&alice, alice.account, "Mailbox/set",
        json!({ "update": { &projects: { format!("shareWith/{bob_id}"): { "mayReadItems": true, "maySetSeen": true } } } })).await;
    assert!(
        shared["updated"][&projects].is_null() && shared["notUpdated"].as_object().is_none_or(|map| map.is_empty()),
        "{shared}"
    );
    let got = call(
        &alice,
        alice.account,
        "Mailbox/get",
        json!({ "ids": [&projects], "properties": ["shareWith", "myRights"] }),
    )
    .await;
    let rights = &got["list"][0]["shareWith"][&bob_id];
    assert_eq!(
        (rights["mayReadItems"].as_bool(), rights["maySetSeen"].as_bool(), rights["mayAddItems"].as_bool()),
        (Some(true), Some(true), Some(false))
    );
    assert_eq!(got["list"][0]["myRights"]["mayShare"], true);

    // Bob sees the mailbox in Alice's store, without whom else it is shared with.
    let seen = call(&bob, alice.account, "Mailbox/get", json!({ "properties": ["name", "shareWith"] })).await;
    let list = seen["list"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{seen}");
    assert_eq!((list[0]["name"].as_str(), &list[0]["shareWith"]), (Some("Projects"), &Value::Null));

    // shareWith null takes everything back.
    call(&alice, alice.account, "Mailbox/set", json!({ "update": { &projects: { "shareWith": null } } })).await;
    let gone = call(&bob, alice.account, "Mailbox/get", json!({})).await;
    assert!(gone["type"].is_string() || gone["list"].as_array().is_some_and(Vec::is_empty), "{gone}");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn large_files_are_uploaded_in_pieces_and_joined(pool: PgPool) {
    let setup = setup(pool).await;
    let dana = setup.caller("dana", false).await;
    // Three pieces, as a client sends them; the second broke off once and came again.
    let first = setup.upload(&dana, b"Hello, ").await;
    let _broken = setup.upload(&dana, b"wor").await;
    let second = setup.upload(&dana, b"world").await;
    let third = setup.upload(&dana, b"!! and more").await;

    let (name, joined) = setup
        .one(
            &dana,
            "Blob/upload",
            json!({ "create": { "j": { "type": "text/plain", "data": [
                { "blobId": first },
                { "blobId": second },
                { "blobId": third, "length": 1 },
                { "data:asText": " – " },
                { "data:asBase64": "QnllLg==" },
            ] } } }),
        )
        .await;
    assert_eq!(name, "Blob/upload", "{joined}");
    let blob = joined["created"]["j"]["id"].as_str().unwrap().to_owned();
    assert_eq!(joined["created"]["j"]["size"], 22);
    assert_eq!(setup.download(&dana, dana.account, &blob).await, "Hello, world! – Bye.".as_bytes());

    // A piece that is not there, or a range outside one, makes nothing.
    let (_, refused) = setup
        .one(
            &dana,
            "Blob/upload",
            json!({ "create": {
                "a": { "data": [{ "blobId": "u-0190a3d6-0000-7000-8000-000000000000" }] },
                "b": { "data": [{ "blobId": first, "offset": 3, "length": 10 }] },
            } }),
        )
        .await;
    assert_eq!(refused["notCreated"]["a"]["type"], "blobNotFound", "{refused}");
    assert_eq!(refused["notCreated"]["b"]["type"], "invalidProperties", "{refused}");

    // Blob/get: size, digest and data of a range.
    let (_, got) = setup
        .one(
            &dana,
            "Blob/get",
            json!({ "ids": [blob], "properties": ["size", "data:asText", "digest:sha-256"], "offset": 7, "length": 5 }),
        )
        .await;
    assert_eq!(got["list"][0]["size"], 22);
    assert_eq!(got["list"][0]["data:asText"], "world");
    use sha2::Digest;
    let digest = kernoid_codec::base64::STANDARD.encode(sha2::Sha256::digest(b"world"));
    assert_eq!(got["list"][0]["digest:sha-256"], digest);

    // The joined blob becomes a file; Blob/lookup finds it.
    let (_, created) = setup
        .one(
            &dana,
            "FileNode/set",
            json!({ "create": { "f": { "@type": "File", "parentId": null, "name": "big.txt", "blobId": blob } } }),
        )
        .await;
    let node = created["created"]["f"]["id"].as_str().unwrap().to_owned();
    let file_blob = created["created"]["f"]["blobId"].as_str().unwrap_or_default().to_owned();
    let (_, found) =
        setup.one(&dana, "Blob/lookup", json!({ "typeNames": ["FileNode", "Email"], "ids": [file_blob, blob] })).await;
    assert_eq!(found["list"][0]["matchedIds"]["FileNode"], json!([node]), "{found}");
    assert_eq!(found["list"][1]["matchedIds"]["FileNode"], json!([]));
    let (name, _) = setup.one(&dana, "Blob/lookup", json!({ "typeNames": ["Calendar"], "ids": [blob] })).await;
    assert_eq!(name, "error");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn contents_are_searched_and_trashes_emptied(pool: PgPool) {
    let setup = setup(pool).await;
    let erik = setup.caller("erik", false).await;
    let files = setup.jmap.files().unwrap().clone();
    let letter = setup.upload(&erik, "Der Antrag für das Gartenfest liegt bei.".as_bytes()).await;
    let other = setup.upload(&erik, b"Nothing about parties here.").await;
    let (_, created) = setup
        .one(
            &erik,
            "FileNode/set",
            json!({ "create": {
                "a": { "@type": "File", "parentId": null, "name": "antrag.txt", "blobId": letter, "mediaType": "text/plain" },
                "b": { "@type": "File", "parentId": null, "name": "other.txt", "blobId": other, "mediaType": "text/plain" },
                "c": { "@type": "File", "parentId": null, "name": "gartenfest.bin", "blobId": other, "mediaType": "application/octet-stream" },
            } }),
        )
        .await;
    let id = |key: &str| created["created"][key]["id"].as_str().unwrap().to_owned();

    // Before the worker indexed them, contents are not found; afterwards they are, by `body` and by `text`.
    let query = |filter: Value| {
        setup.one(&erik, "FileNode/query", json!({ "filter": filter, "sort": [{ "property": "name" }] }))
    };
    let (_, found) = query(json!({ "body": "gartenfest" })).await;
    assert_eq!(found["ids"], json!([]));
    assert!(files.index_pending(100).await.unwrap() >= 3);
    let (_, found) = query(json!({ "body": "gartenfest" })).await;
    assert_eq!(found["ids"], json!([id("a")]));
    let (_, found) = query(json!({ "text": "gartenfest" })).await;
    assert_eq!(found["ids"], json!([id("a"), id("c")]), "the name of one, the content of the other");
    let (_, found) = query(json!({ "operator": "NOT", "conditions": [{ "body": "Antrag Gartenfest" }] })).await;
    assert!(!found["ids"].as_array().unwrap().contains(&json!(id("a"))));

    // The tenant keeps the trash 30 days: what went there 31 days ago goes, what went there today stays.
    let (_, trash) = query(json!({ "role": "trash" })).await;
    let trash = trash["ids"][0].clone();
    setup
        .one(
            &erik,
            "FileNode/set",
            json!({ "update": { id("a"): { "parentId": trash }, id("b"): { "parentId": trash } } }),
        )
        .await;
    let old = Uuid::parse_str(&id("a")).unwrap();
    sqlx::query!("UPDATE file_nodes SET changed = now() - interval '31 days' WHERE id = $1", old)
        .execute(&setup.pool)
        .await
        .unwrap();
    assert_eq!(files.apply_trash_retention(100).await.unwrap(), 0, "no retention set: kept");
    setup.identity.set_files_retention(setup.tenant, Some(30), WHO).await.unwrap();
    assert_eq!(setup.identity.files_retention(setup.tenant).await.unwrap(), Some(30));
    assert!(setup.identity.set_files_retention(setup.tenant, Some(0), WHO).await.is_err());
    assert_eq!(files.apply_trash_retention(100).await.unwrap(), 1);
    let (_, left) = query(json!({ "parentId": trash })).await;
    assert_eq!(left["ids"], json!([id("b")]));
}

const EICAR: &[u8] = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// A scanner that knows the EICAR test file, and can be away.
#[derive(Debug, Default)]
struct FakeScanner {
    away: std::sync::atomic::AtomicBool,
}

impl Scanner for FakeScanner {
    fn module(&self) -> &'static str {
        "clamav"
    }

    fn max_size(&self) -> u64 {
        1024
    }

    fn refuse_unchecked(&self) -> bool {
        true
    }

    fn scan(
        &self,
        content: futures_util::stream::BoxStream<'static, Bytes>,
    ) -> futures_util::future::BoxFuture<'static, Result<Verdict, String>> {
        use futures_util::StreamExt;
        let away = self.away.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            let all: Vec<u8> = content.collect::<Vec<Bytes>>().await.concat();
            if away {
                return Err("not answering".into());
            }
            Ok(if all.windows(EICAR.len()).any(|window| window == EICAR) {
                Verdict::Infected("Eicar-Signature".into())
            } else {
                Verdict::Clean
            })
        })
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn malware_is_refused_where_the_tenant_scans(pool: PgPool) {
    let scanner = Arc::new(FakeScanner::default());
    let setup = setup_with(pool, Some(scanner.clone())).await;
    let carol = setup.caller("carol", true).await;
    let own = carol.account.to_string();
    let upload =
        |content: &'static [u8]| setup.jmap.upload_bytes(&carol, &own, "text/plain", Bytes::from_static(content));

    // Not switched on for the tenant: nothing is scanned.
    upload(EICAR).await.unwrap();
    setup.identity.set_tenant_module(setup.instance, setup.tenant, "clamav", true, &["clamav"], WHO).await.unwrap();

    // Uploads, also of pieces that are clean on their own but not together.
    let refused = upload(EICAR).await.unwrap_err();
    assert!(
        matches!(refused, kernoid_jmap::blob::BlobError::Refused(Refused::Infected(ref name)) if name == "Eicar-Signature")
    );
    let (first, second) = EICAR.split_at(20);
    let first = setup.upload(&carol, first).await;
    let second = setup.upload(&carol, second).await;
    let request = json!({
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:blob"],
        "methodCalls": [["Blob/upload", { "accountId": own, "create": {
            "whole": { "data": [{ "blobId": first }, { "blobId": second }] },
            "clean": { "data": [{ "blobId": first }, { "data:asText": "!" }] },
        } }, "c"]],
    });
    let response = setup.jmap.api(&carol, request.to_string().as_bytes()).await.unwrap();
    let answer = &response["methodResponses"][0][1];
    assert_eq!(answer["notCreated"]["whole"]["type"], "forbidden");
    assert!(answer["created"]["clean"]["id"].is_string());

    // A copy is an upload.
    setup.identity.set_tenant_module(setup.instance, setup.tenant, "clamav", false, &["clamav"], WHO).await.unwrap();
    let infected = setup.upload(&carol, EICAR).await;
    setup.identity.set_tenant_module(setup.instance, setup.tenant, "clamav", true, &["clamav"], WHO).await.unwrap();
    let args = json!({ "fromAccountId": own, "blobIds": [infected, first] });
    let (_, answer) = setup.one(&carol, "Blob/copy", args).await;
    assert_eq!(answer["notCopied"][&infected]["type"], "forbidden", "{answer}");
    assert!(answer["copied"][&first].is_string());

    // Writing a file directly.
    let blob = setup.upload(&carol, b"notes").await;
    let (_, created) = setup
        .one(
            &carol,
            "FileNode/set",
            json!({ "create": { "n": { "@type": "File", "parentId": null, "name": "notes.txt", "blobId": blob } } }),
        )
        .await;
    let node = created["created"]["n"]["id"].as_str().unwrap().to_owned();
    let written = setup
        .jmap
        .write_file(
            &carol,
            &own,
            &node,
            Some("text/plain"),
            futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(EICAR))]),
        )
        .await
        .unwrap_err();
    assert!(matches!(written, kernoid_files::FilesError::Refused(Refused::Infected(_))));

    // Mail before it is accepted.
    let message = Bytes::from([&b"Subject: hi\r\n\r\n"[..], EICAR].concat());
    let scanned = setup.jmap.mail().scan_message(&[carol.account], &[], &message).await.unwrap_err();
    assert!(matches!(scanned, kernoid_mail::MailError::Refused(Refused::Infected(_))));
    setup
        .jmap
        .mail()
        .scan_message(&[carol.account], &[], &Bytes::from_static(b"Subject: hi\r\n\r\nhello"))
        .await
        .unwrap();

    // Content larger than the scanner takes is kept unscanned.
    upload(&[b'x'; 2048]).await.unwrap();

    // A scanner that does not answer refuses for now, and what was stored is garbage at once (within a minute: the
    // clocks of the database and of the test may differ a little).
    scanner.away.store(true, std::sync::atomic::Ordering::SeqCst);
    let refused = upload(b"anything").await.unwrap_err();
    assert!(matches!(refused, kernoid_jmap::blob::BlobError::Refused(Refused::Unavailable)));
    let due = sqlx::query_scalar!(
        "SELECT count(*) FROM blob_garbage WHERE tenant_id = $1 AND key LIKE $2 AND due_at < now() + interval '1 minute'",
        setup.tenant,
        format!("upload/{}/%", carol.account),
    )
    .fetch_one(&setup.pool)
    .await
    .unwrap();
    assert_eq!(due, Some(4), "the two refused uploads, the joined one and the copy");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn stored_files_are_scanned_by_the_worker(pool: PgPool) {
    let scanner = Arc::new(FakeScanner::default());
    let setup = setup_with(pool, Some(scanner.clone())).await;
    let files = setup.jmap.files().unwrap().clone();
    let dora = setup.caller("dora", true).await;
    // Stored before the tenant scans: kept as it is.
    for (name, content) in [("eicar.txt", EICAR), ("clean.txt", &b"hello"[..]), ("large.bin", &[b'x'; 2048][..])] {
        let blob = setup.upload(&dora, content).await;
        let (_, created) = setup
            .one(
                &dora,
                "FileNode/set",
                json!({ "create": { "n": { "@type": "File", "parentId": null, "name": name, "blobId": blob } } }),
            )
            .await;
        assert!(created["created"]["n"]["id"].is_string(), "{created}");
    }
    let content = |name: &'static str| {
        let pool = setup.pool.clone();
        async move {
            sqlx::query_scalar!("SELECT content_id FROM file_nodes WHERE name = $1", name)
                .fetch_one(&pool)
                .await
                .unwrap()
                .unwrap()
        }
    };
    let (eicar, clean) = (content("eicar.txt").await, content("clean.txt").await);
    let own = FileAccess::own(dora.account);
    assert!(files.readable(&own, eicar).await.is_ok());
    assert_eq!(files.scan_stored(10).await.unwrap().claimed, 0, "the tenant does not scan");

    setup.identity.set_tenant_module(setup.instance, setup.tenant, "clamav", true, &["clamav"], WHO).await.unwrap();
    // The scanner away: nothing is marked scanned, the round stops.
    scanner.away.store(true, std::sync::atomic::Ordering::SeqCst);
    let round = files.scan_stored(10).await.unwrap();
    assert_eq!((round.claimed, round.unscanned, round.clean), (3, 3, 0), "{round:?}");
    let unscanned = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM file_contents WHERE scanned_at IS NULL"#)
        .fetch_one(&setup.pool)
        .await
        .unwrap();
    assert_eq!(unscanned, 3, "all wait for the next round");

    scanner.away.store(false, std::sync::atomic::Ordering::SeqCst);
    let round = files.scan_stored(10).await.unwrap();
    assert_eq!((round.claimed, round.clean, round.infected, round.too_large), (3, 1, 1, 1), "{round:?}");
    assert_eq!(files.scan_stored(10).await.unwrap().claimed, 0, "scanned again only after rescan_days");
    // Malware is not handed out, nor copied; the clean file is.
    assert!(matches!(
        files.readable(&own, eicar).await,
        Err(kernoid_files::FilesError::Refused(Refused::Infected(ref name))) if name == "Eicar-Signature"
    ));
    assert!(files.readable(&own, clean).await.is_ok());
    assert!(matches!(files.existing(eicar).await, Err(kernoid_files::FilesError::Refused(_))));

    // A later scan that finds it clean (signatures change) hands it out again.
    sqlx::query!("UPDATE file_contents SET scanned_at = now() - interval '31 days' WHERE id = $1", eicar)
        .execute(&setup.pool)
        .await
        .unwrap();
    sqlx::query!(
        "UPDATE file_contents SET malware = 'Old-Signature', scanned_at = now() - interval '31 days' WHERE id = $1",
        clean
    )
    .execute(&setup.pool)
    .await
    .unwrap();
    let round = files.scan_stored(10).await.unwrap();
    assert_eq!((round.claimed, round.clean, round.infected), (2, 1, 1), "{round:?}");
    assert!(files.readable(&own, clean).await.is_ok());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn nodes_are_copied_and_moved_between_stores(pool: PgPool) {
    let setup = setup(pool).await;
    let one = setup.caller("one", false).await;
    let two = setup.caller("two", false).await;
    let drive = setup.identity.add_drive(setup.tenant, "Acme", WHO).await.unwrap();
    setup.identity.set_file_access(drive, None, Principal::Account(one.account), "randws", WHO).await.unwrap();
    let blob = setup.upload(&one, b"minutes").await;
    let other = setup.upload(&one, b"draft").await;
    let (_, set) = setup
        .one(
            &one,
            "FileNode/set",
            json!({ "create": {
                "d": { "@type": "Directory", "parentId": null, "name": "Board" },
                "f": { "@type": "File", "parentId": "#d", "name": "minutes.txt", "blobId": blob },
                "g": { "@type": "File", "parentId": null, "name": "draft.txt", "blobId": other },
            } }),
        )
        .await;
    let board = set["created"]["d"]["id"].as_str().unwrap().to_owned();
    let draft = set["created"]["g"]["id"].as_str().unwrap().to_owned();

    // A directory with what it holds copied into the drive; a file moved there under another name.
    let copy = json!({
        "fromAccountId": one.account.to_string(),
        "create": { "b": { "id": board, "parentId": null } },
    });
    let (name, copied) = setup.in_account(&one, drive, "FileNode/copy", copy).await;
    assert_eq!(name, "FileNode/copy", "{copied}");
    assert_eq!(copied["created"]["b"]["name"], "Board");
    let request = json!({
        "using": USING,
        "methodCalls": [["FileNode/copy", {
            "fromAccountId": one.account.to_string(), "accountId": drive.to_string(),
            "create": { "m": { "id": draft, "parentId": "#b", "name": "draft-final.txt" } },
            "onSuccessDestroyOriginal": true,
        }, "c"]],
    });
    let response = setup.jmap.api(&one, request.to_string().as_bytes()).await.unwrap();
    // `#b` is not known in this request: the copy goes nowhere, and nothing is destroyed.
    assert_eq!(response["methodResponses"][0][1]["notCreated"]["m"]["type"], "invalidProperties");
    assert!(response["methodResponses"].as_array().unwrap()[1][1]["destroyed"].is_null());
    let into = copied["created"]["b"]["id"].as_str().unwrap().to_owned();
    let request = json!({
        "using": USING,
        "methodCalls": [["FileNode/copy", {
            "fromAccountId": one.account.to_string(), "accountId": drive.to_string(),
            "create": { "m": { "id": draft, "parentId": into, "name": "draft-final.txt" } },
            "onSuccessDestroyOriginal": true,
        }, "c"]],
    });
    let response = setup.jmap.api(&one, request.to_string().as_bytes()).await.unwrap();
    let calls = response["methodResponses"].as_array().unwrap();
    assert_eq!(calls[0][0], "FileNode/copy");
    assert_eq!(calls[1][0], "FileNode/set");
    assert_eq!(calls[1][1]["accountId"], one.account.to_string());
    assert_eq!(calls[1][1]["destroyed"], json!([draft]));
    let (_, get) = setup.in_account(&one, drive, "FileNode/get", json!({ "ids": null })).await;
    let mut names: Vec<&str> =
        get["list"].as_array().unwrap().iter().map(|node| node["name"].as_str().unwrap()).collect();
    names.sort_unstable();
    // The drive's trash besides (KPR 0005, 4).
    assert_eq!(names, ["Board", "Trash", "draft-final.txt", "minutes.txt"]);
    let (_, mine) = setup.one(&one, "FileNode/get", json!({ "ids": [draft] })).await;
    assert_eq!(mine["notFound"], json!([draft]));

    // Two may read a folder of One's, not delete in it: copying out works, moving out does not.
    let share = json!({ "update": { board.clone(): { format!("shareWith/{}", two.account): { "mayRead": true } } } });
    setup.one(&one, "FileNode/set", share).await;
    let from =
        json!({ "fromAccountId": one.account.to_string(), "create": { "x": { "id": board, "parentId": null } } });
    let (_, copied) = setup.one(&two, "FileNode/copy", from.clone()).await;
    assert!(copied["created"]["x"]["id"].is_string(), "{copied}");
    let mut moving = from;
    moving["onSuccessDestroyOriginal"] = json!(true);
    moving["onExists"] = json!("rename");
    let (_, moved) = setup.one(&two, "FileNode/copy", moving).await;
    assert_eq!(moved["notCreated"]["x"]["type"], "forbidden", "{moved}");

    // What a copy replaces is named (draft, FileNode/copy).
    assert!(copied["destroyed"].is_null(), "{copied}");
    let onto = json!({
        "fromAccountId": one.account.to_string(), "onExists": "replace", "onDestroyRemoveChildren": true,
        "create": { "x": { "id": board, "parentId": null } },
    });
    let (_, replaced) = setup.one(&two, "FileNode/copy", onto).await;
    let gone = replaced["destroyed"].as_array().unwrap();
    assert!(gone.contains(&copied["created"]["x"]["id"]) && gone.len() == 2, "with the file in it: {replaced}");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn creation_ids_name_blobs_and_links_and_a_failed_share_leaves_nothing(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.caller("alice", false).await;
    let account = alice.account.to_string();
    let mut using = USING.to_vec();
    using.extend(["urn:ietf:params:jmap:blob", "https://kernoid.dev/jmap/file-links"]);
    let request = json!({ "using": using, "methodCalls": [
        ["Blob/upload", { "accountId": account, "create": { "b": { "data": [{ "data:asText": "minutes" }] } } }, "0"],
        ["FileNode/set", { "accountId": account, "create": {
            "f": { "@type": "File", "parentId": "#d", "name": "minutes.txt", "blobId": "#b" },
            "d": { "@type": "Directory", "parentId": null, "name": "Board" },
        } }, "1"],
        ["Blob/get", { "accountId": account, "ids": ["#b"], "properties": ["data:asText"] }, "2"],
        ["FileLink/set", { "accountId": account, "create": { "l": { "nodeId": "#f" } } }, "3"],
        ["FileLink/get", { "accountId": account, "ids": ["#l"] }, "4"],
        ["FileLink/set", { "accountId": account, "update": { "#l": { "mayAdd": true } }, "destroy": ["#l"] }, "5"],
        ["FileLink/get", { "accountId": account }, "6"],
    ] });
    let response = setup.jmap.api(&alice, request.to_string().as_bytes()).await.unwrap();
    let answer = |call: usize| response["methodResponses"][call][1].clone();
    assert!(answer(1)["created"]["f"]["id"].is_string(), "{response}");
    assert_eq!(answer(1)["created"]["f"]["parentId"], answer(1)["created"]["d"]["id"]);
    assert_eq!(answer(2)["list"][0]["data:asText"], "minutes");
    assert_eq!(answer(4)["list"][0]["nodeId"], answer(1)["created"]["f"]["id"], "{response}");
    assert_eq!(answer(5)["notUpdated"]["#l"]["type"], "forbidden");
    assert_eq!(answer(5)["destroyed"], json!(["#l"]));
    assert_eq!(answer(6)["list"], json!([]));

    // Shared with somebody who does not exist: the directory is not there either.
    let wrong = json!({ "create": { "s": {
        "@type": "Directory", "parentId": null, "name": "Shared",
        "shareWith": { Uuid::nil().to_string(): { "mayRead": true } },
    } } });
    let (_, set) = setup.one(&alice, "FileNode/set", wrong).await;
    assert_eq!(set["notCreated"]["s"]["type"], "invalidProperties", "{set}");
    let (_, found) = setup.one(&alice, "FileNode/query", json!({ "filter": { "name": "Shared" } })).await;
    assert_eq!(found["ids"], json!([]));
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
async fn a_hold_keeps_files(pool: PgPool) {
    let setup = setup(pool.clone()).await;
    let alice = setup.caller("alice", false).await;
    let blob = setup.upload(&alice, b"minutes").await;
    let create = json!({ "create": {
        "d": { "@type": "Directory", "parentId": null, "name": "Case" },
        "f": { "@type": "File", "name": "minutes", "parentId": "#d", "blobId": blob },
    } });
    let (_, made) = setup.one(&alice, "FileNode/set", create).await;
    let of = |key: &str| made["created"][key]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_owned();
    let (directory, file) = (of("d"), of("f"));
    hold(&pool, alice.account, "subject", &alice.account.to_string()).await;
    for id in [&file, &directory] {
        let destroy = json!({ "destroy": [id], "onDestroyRemoveChildren": true });
        held(&setup.one(&alice, "FileNode/set", destroy).await.1, id);
    }
    lift(&pool).await;
    let destroy = json!({ "destroy": [directory], "onDestroyRemoveChildren": true });
    assert_eq!(setup.one(&alice, "FileNode/set", destroy).await.1["notDestroyed"][&directory], Value::Null);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_link_gives_nothing_its_maker_does_not_have(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, bob) = (setup.caller("alice", true).await, setup.caller("bob", true).await);
    let create = json!({ "d": { "@type": "Directory", "parentId": null, "name": "Inbox", "shareWith": {
        bob.account.to_string(): { "mayShare": true, "mayAddChildren": true },
    } } });
    let (_, set) = setup.one(&alice, "FileNode/set", json!({ "create": create })).await;
    let node = set["created"]["d"]["id"].clone();
    let mut answers = Vec::new();
    for link in [json!({ "nodeId": node }), json!({ "nodeId": node, "mayRead": false, "mayAdd": true })] {
        let request = json!({ "using": [USING[0], USING[1], "https://kernoid.dev/jmap/file-links"], "methodCalls": [
            ["FileLink/set", { "accountId": alice.account.to_string(), "create": { "l": link } }, "0"],
        ] });
        let answer = setup.jmap.api(&bob, request.to_string().as_bytes()).await.unwrap();
        answers.push(answer["methodResponses"][0][1].clone());
    }
    assert_eq!(answers[0]["notCreated"]["l"]["type"], "forbidden", "{}", answers[0]);
    assert!(answers[1]["created"]["l"]["token"].is_string(), "{}", answers[1]);
}

/// An upload in a store shared with others is its uploader's until something uses it (RFC 8620, 6.1).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_upload_is_its_uploaders(pool: PgPool) {
    let setup = setup(pool).await;
    let one = setup.caller("one", false).await;
    let two = setup.caller("two", false).await;
    let drive = setup.identity.add_drive(setup.tenant, "Acme", WHO).await.unwrap();
    for caller in [&one, &two] {
        setup.identity.set_file_access(drive, None, Principal::Account(caller.account), "randws", WHO).await.unwrap();
    }
    let blob = setup.upload_to(&one, drive, b"draft").await;
    assert_eq!(setup.download(&one, drive, &blob).await, b"draft");
    let refused = setup.jmap.download(&two, &drive.to_string(), &blob, None).await;
    assert!(matches!(refused, Err(kernoid_jmap::blob::BlobError::NotFound)));
    let (_, got) = setup.in_account(&two, drive, "Blob/get", json!({ "ids": [blob] })).await;
    assert_eq!(got["notFound"], json!([blob]), "{got}");
    let join = json!({ "create": { "j": { "data": [{ "blobId": blob }] } } });
    let (_, joined) = setup.in_account(&two, drive, "Blob/upload", join).await;
    assert_eq!(joined["notCreated"]["j"]["type"], "blobNotFound", "{joined}");
    let create =
        json!({ "create": { "f": { "@type": "File", "parentId": null, "name": "draft.txt", "blobId": blob } } });
    let (_, set) = setup.in_account(&two, drive, "FileNode/set", create.clone()).await;
    assert_eq!(set["notCreated"]["f"]["type"], "blobNotFound", "{set}");
    // Used by who made it, the content is there for all who may read the file.
    let (_, set) = setup.in_account(&one, drive, "FileNode/set", create).await;
    let content = set["created"]["f"]["blobId"].as_str().unwrap();
    assert_eq!(setup.download(&two, drive, content).await, b"draft");
}

const SESSIONS: &str = kernoid_jmap::UPLOAD_SESSIONS;

impl Setup {
    /// One call of the upload sessions on the store of `account`.
    async fn sessions(&self, caller: &Caller, account: Uuid, name: &str, mut args: Value) -> Value {
        args["accountId"] = json!(account.to_string());
        let request = json!({ "using": ["urn:ietf:params:jmap:core", SESSIONS], "methodCalls": [[name, args, "c"]] });
        let response = self.jmap.api(caller, request.to_string().as_bytes()).await.unwrap();
        response["methodResponses"][0][1].clone()
    }

    async fn open_session(&self, caller: &Caller, account: Uuid, wanted: Value) -> Value {
        self.sessions(caller, account, "UploadSession/set", json!({ "create": { "u": wanted } })).await
    }

    async fn send(&self, caller: &Caller, account: Uuid, session: &str, n: u32, content: &[u8]) -> Result<(), String> {
        let (account, session) = (account.to_string(), Uuid::parse_str(session).unwrap());
        self.jmap
            .upload_part(caller, &account, session, n, Bytes::copy_from_slice(content))
            .await
            .map_err(|error| error.to_string())
    }
}

/// A large file in a session (KPR 0005, 5.1), in a store shared with others.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_large_file_is_uploaded_in_a_session(pool: PgPool) {
    use sha2::Digest;
    let setup = setup(pool).await;
    let one = setup.caller("one", false).await;
    let two = setup.caller("two", false).await;
    let guest = setup.caller("guest", false).await;
    let drive = setup.identity.add_drive(setup.tenant, "Acme", WHO).await.unwrap();
    for (caller, rights) in [(&one, "randws"), (&two, "randws"), (&guest, "r")] {
        setup.identity.set_file_access(drive, None, Principal::Account(caller.account), rights, WHO).await.unwrap();
    }
    let session = setup.jmap.session(&one, "https://login.firma.example").await.unwrap();
    let capability = &session["capabilities"][SESSIONS];
    assert_eq!(capability["uploadUrl"], "https://login.firma.example/jmap/upload/{accountId}/{sessionId}/{part}");
    assert_eq!(session["accounts"][drive.to_string()]["accountCapabilities"][SESSIONS], json!({}));
    let part_size = capability["partSize"].as_u64().unwrap() as usize;

    let whole: Vec<u8> = (0..part_size + 7).map(|n| (n / 999 % 250) as u8).collect();
    let (first, rest) = whole.split_at(part_size);
    let opened = setup.open_session(&one, drive, json!({ "type": "video/mp4", "size": whole.len() })).await;
    let made = &opened["created"]["u"];
    let id = made["id"].as_str().unwrap_or_else(|| panic!("{opened}"));
    assert_eq!((&made["received"], &made["partSize"]), (&json!([]), &json!(part_size)));
    setup.send(&one, drive, id, 1, rest).await.unwrap();
    let got =
        setup.sessions(&one, drive, "UploadSession/get", json!({ "ids": null, "properties": ["received"] })).await;
    assert_eq!(got["list"], json!([{ "id": id, "received": [1] }]));
    let early = setup.sessions(&one, drive, "UploadSession/finish", json!({ "ids": [id] })).await;
    assert_eq!((&early["finished"], &early["notFinished"][id]["type"]), (&Value::Null, &json!("incomplete")));

    // Nobody else's: they neither see it, nor add to it, finish or end it.
    let args = json!({ "ids": [id] });
    assert_eq!(setup.sessions(&two, drive, "UploadSession/get", args.clone()).await["notFound"], json!([id]));
    assert_eq!(
        setup.sessions(&two, drive, "UploadSession/finish", args.clone()).await["notFinished"][id]["type"],
        "notFound"
    );
    let ended = setup.sessions(&two, drive, "UploadSession/set", json!({ "destroy": [id] })).await;
    assert_eq!(ended["notDestroyed"][id]["type"], "notFound");
    assert_eq!(setup.send(&two, drive, id, 0, first).await.unwrap_err(), "no such upload session");
    // Who may only read uploads nothing; who has no share has no account.
    assert_eq!(setup.open_session(&guest, drive, json!({ "size": 1 })).await["type"], "accountReadOnly");
    let stranger = setup.caller("stranger", false).await;
    assert_eq!(setup.open_session(&stranger, drive, json!({ "size": 1 })).await["type"], "accountNotFound");

    setup.send(&one, drive, id, 0, first).await.unwrap();
    // Who may write no longer cannot go on.
    setup.identity.set_file_access(drive, None, Principal::Account(one.account), "r", WHO).await.unwrap();
    assert_eq!(setup.send(&one, drive, id, 0, first).await.unwrap_err(), "no such upload session");
    assert_eq!(setup.sessions(&one, drive, "UploadSession/finish", args.clone()).await["type"], "accountReadOnly");
    setup.identity.set_file_access(drive, None, Principal::Account(one.account), "randws", WHO).await.unwrap();
    let done = setup.sessions(&one, drive, "UploadSession/finish", args.clone()).await;
    let blob = done["finished"][id]["blobId"].as_str().unwrap_or_else(|| panic!("{done}")).to_owned();
    assert_eq!(done["finished"][id], json!({ "blobId": blob, "type": "video/mp4", "size": whole.len() }));
    assert_eq!(setup.sessions(&one, drive, "UploadSession/finish", args).await["finished"], done["finished"]);
    let create =
        json!({ "create": { "f": { "@type": "File", "parentId": null, "name": "film.mp4", "blobId": blob } } });
    let (_, set) = setup.in_account(&one, drive, "FileNode/set", create).await;
    let content = set["created"]["f"]["blobId"].as_str().unwrap_or_else(|| panic!("{set}"));
    assert!(setup.download(&two, drive, content).await == whole);
    let stored = sqlx::query!("SELECT prefix, sha256, parts FROM file_contents").fetch_one(&setup.pool).await.unwrap();
    assert_eq!((stored.prefix, stored.parts), (format!("upload/{drive}/{id}"), 2), "not copied");
    assert_eq!(stored.sha256, sha2::Sha256::digest(&whole)[..]);

    // What has no room is refused before anything is sent.
    let refused = async |wanted| {
        let answer = setup.open_session(&two, two.account, wanted).await;
        answer["notCreated"]["u"]["type"].as_str().unwrap_or_else(|| panic!("{answer}")).to_owned()
    };
    assert_eq!(refused(json!({ "size": 20_000_001 })).await, "tooLarge");
    assert_eq!(refused(json!({ "size": "7" })).await, "invalidProperties");
    assert_eq!(refused(json!({ "size": 7, "type": "text/plain\r\nx: y" })).await, "invalidProperties");
    assert_eq!(refused(json!({ "size": 7, "received": [0] })).await, "invalidProperties");
    sqlx::query!("UPDATE accounts SET files_quota = 5, mail_quota = 5 WHERE id = $1", two.account)
        .execute(&setup.pool)
        .await
        .unwrap();
    assert_eq!(refused(json!({ "size": 6 })).await, "overQuota");
    let opened = setup.open_session(&two, two.account, json!({ "size": 5 })).await;
    let id = opened["created"]["u"]["id"].as_str().unwrap();
    let ended = json!({ "destroy": [id], "update": { "x": {} } });
    let ended = setup.sessions(&two, two.account, "UploadSession/set", ended).await;
    assert_eq!((&ended["destroyed"], &ended["notUpdated"]["x"]["type"]), (&json!([id]), &json!("forbidden")));
}

/// The scanner sees a session as a whole, at its end: malware ends it, a scanner that is away does not.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_upload_session_is_scanned(pool: PgPool) {
    let scanner = Arc::new(FakeScanner::default());
    let setup = setup_with(pool, Some(scanner.clone())).await;
    let carol = setup.caller("carol", true).await;
    setup.identity.set_tenant_module(setup.instance, setup.tenant, "clamav", true, &["clamav"], WHO).await.unwrap();
    let session = async |content: &[u8]| {
        let opened = setup.open_session(&carol, carol.account, json!({ "size": content.len() })).await;
        let id = opened["created"]["u"]["id"].as_str().unwrap().to_owned();
        setup.send(&carol, carol.account, &id, 0, content).await.unwrap();
        id
    };
    let finish =
        async |id: &str| setup.sessions(&carol, carol.account, "UploadSession/finish", json!({ "ids": [id] })).await;
    let infected = session(EICAR).await;
    let refused = finish(&infected).await["notFinished"][&infected].clone();
    assert_eq!(refused["type"], "forbidden");
    assert!(refused["description"].as_str().unwrap().contains("Eicar-Signature"), "{refused}");
    assert_eq!(finish(&infected).await["notFinished"][&infected]["type"], "notFound");
    let clean = session(b"hello").await;
    scanner.away.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(finish(&clean).await["notFinished"][&clean]["type"], "serverFail");
    scanner.away.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(finish(&clean).await["finished"][&clean]["blobId"].is_string());
}
