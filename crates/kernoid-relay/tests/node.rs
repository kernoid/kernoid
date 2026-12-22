// SPDX-License-Identifier: AGPL-3.0-or-later
//! A server as a node of a space against kernoid's relay, both on PostgreSQL (set `DATABASE_URL` as for the other
//! crates): it founds a space, a second node joins as a person of its own, each reads what the other wrote; the node
//! comes back from the database alone, nothing opens under another key, and no event is stored readable. A node founds a
//! space on its own first and writes offline: its outbox holds nothing readable, and publishing sends it all.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use axum::http::{Extensions, HeaderMap};
use kernoid_base::SpaceId;
use kernoid_crypt::{Domain, stream::StreamId};
use kernoid_relay::node::Node;
use kernoid_relay::{BoxFuture, Founder, Founders, Relay, router};
use kernoid_spaces::store::streams::StreamBackend as _;
use kernoid_spaces::streams::Streams;
use kernoid_spaces::transport::{Transport, default_transport};
use kernoid_store::{BlobStore, TenantKeys, crypto::Key};
use serde_json::json;
use sqlx::PgPool;
use tokio::runtime::Handle;
use uuid::Uuid;

const D: Domain = Domain::KERNOID;
const TOKEN: &str = "a-valid-session";
const SERVER_KEY: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const OTHER_KEY: &str = "2222222222222222222222222222222222222222222222222222222222222222";

#[derive(Debug)]
struct Accounts(Founder);

impl Founders for Accounts {
    fn founder<'a>(&'a self, _: &'a Extensions, headers: &'a HeaderMap) -> BoxFuture<'a, Option<Founder>> {
        let valid = headers.get(kernoid_relay::FOUNDER_HEADER).is_some_and(|value| value == TOKEN);
        Box::pin(async move { valid.then_some(self.0) })
    }
}

/// kernoid's relay on a port of its own, with an account that may found spaces; its URL.
async fn relay(pool: &PgPool) -> String {
    served(pool).await.0
}

/// The same, with the relay itself and who founds spaces there.
async fn served(pool: &PgPool) -> (String, Relay, Founder) {
    let (instance, tenant, account) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    sqlx::query!("INSERT INTO instances (id, name) VALUES ($1, 'Test')", instance).execute(pool).await.unwrap();
    sqlx::query!("INSERT INTO tenants (id, instance_id, name) VALUES ($1, $2, 'Firma')", tenant, instance)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query!(
        "INSERT INTO accounts (id, tenant_id, display_name, primary_address) VALUES ($1, $2, 'Ada', 'ada@firma.test')",
        account,
        tenant
    )
    .execute(pool)
    .await
    .unwrap();
    let blobs = BlobStore::in_memory(Arc::new(TenantKeys::new(pool.clone(), Key::random().unwrap())));
    let relay =
        Relay::new(pool.clone(), blobs, &["kernoid".to_owned()], None, Arc::new(Accounts(Founder { tenant, account })));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/relay/kernoid", listener.local_addr().unwrap());
    let router = router(relay.clone());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (url, relay, Founder { tenant, account })
}

fn node(pool: &PgPool, runtime: &Handle, name: &str, key: &str) -> Streams<Node> {
    let node = Node::new(pool.clone(), name, Key::from_hex(key).unwrap(), runtime.clone()).unwrap();
    Streams::open(D, name.parse().unwrap(), node).as_server()
}

fn titles(streams: &Streams<Node>, space: &SpaceId, stream: &StreamId) -> Vec<String> {
    let log = streams.log(space, stream).unwrap();
    log.ordered().iter().filter_map(|(_, e)| e.members.get("title")?.as_str().map(str::to_owned)).collect()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_server_is_one_more_node_of_a_space(pool: PgPool) {
    let url = relay(&pool).await;
    let runtime = Handle::current();
    let nodes = pool.clone();
    let (space, stream) = tokio::task::spawn_blocking(move || {
        let mut server = node(&nodes, &runtime, "server", SERVER_KEY);
        let (space, _code) = server.found(&url, Some(TOKEN), Some("Server"), Some("Acme")).unwrap();
        let stream = server.space_stream(&space).unwrap();
        server.write(&space, &stream, &json!({"kind": "note", "title": "Welcome"})).unwrap();

        // A second node – a device, here kept in PostgreSQL too: the server's build has no SQLite.
        let mut laptop = node(&nodes, &runtime, "laptop", OTHER_KEY);
        let invitation = server.invite(&space, true).unwrap();
        laptop.join(&invitation, Some("Laptop"), Some("Ada")).unwrap();
        assert_eq!(server.sync(&space).unwrap().added.len(), 1);
        laptop.sync(&space).unwrap();
        assert_eq!(titles(&laptop, &space, &stream), ["Welcome"]);
        laptop.write(&space, &stream, &json!({"kind": "note", "title": "From Ada"})).unwrap();
        server.sync(&space).unwrap();
        assert_eq!(titles(&server, &space, &stream), ["Welcome", "From Ada"]);
        drop(server);

        // The server again, from the database alone: its seed, keys and events are there.
        let mut again = node(&nodes, &runtime, "server", SERVER_KEY);
        assert_eq!(again.spaces().unwrap(), std::slice::from_ref(&space));
        assert_eq!(titles(&again, &space, &stream), ["Welcome", "From Ada"]);
        again.write(&space, &stream, &json!({"kind": "note", "title": "Later"})).unwrap();
        laptop.sync(&space).unwrap();
        assert_eq!(titles(&laptop, &space, &stream), ["Welcome", "From Ada", "Later"]);

        // Under another key, the node's secrets do not open.
        let wrong = node(&nodes, &runtime, "server", OTHER_KEY);
        assert!(wrong.log(&space, &stream).is_err());
        assert!(wrong.person(&space).is_err());
        (space, stream)
    })
    .await
    .unwrap();

    // Nothing of the events, the keys or the state is stored readable.
    for table in ["node_stream_events", "node_spaces", "node_stream_keys"] {
        let rows: Vec<Vec<u8>> = match table {
            "node_stream_events" => {
                sqlx::query_scalar!("SELECT canonical FROM node_stream_events").fetch_all(&pool).await.unwrap()
            }
            "node_spaces" => sqlx::query_scalar!("SELECT state FROM node_spaces").fetch_all(&pool).await.unwrap(),
            _ => sqlx::query_scalar!("SELECT key FROM node_stream_keys").fetch_all(&pool).await.unwrap(),
        };
        assert!(!rows.is_empty(), "{table}");
        for row in rows {
            for plain in [&b"Welcome"[..], b"From Ada", b"seed", space.as_str().as_bytes(), stream.as_str().as_bytes()]
            {
                assert!(
                    !row.windows(plain.len()).any(|w| w == plain),
                    "{table} holds {:?}",
                    String::from_utf8_lossy(plain)
                );
            }
        }
    }
}

/// The network of a node that can go offline.
struct Network {
    inner: Arc<dyn Transport>,
    online: AtomicBool,
}

impl Transport for Network {
    fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
    ) -> Result<(u16, Vec<u8>), String> {
        if !self.online.load(Ordering::SeqCst) {
            return Err("offline".into());
        }
        self.inner.send(method, url, headers, body)
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_node_founds_on_its_own_and_writes_offline(pool: PgPool) {
    let url = relay(&pool).await;
    let runtime = Handle::current();
    let nodes = pool.clone();
    tokio::task::spawn_blocking(move || {
        let network = Arc::new(Network { inner: default_transport(), online: AtomicBool::new(false) });
        let store = Node::new(nodes.clone(), "server", Key::from_hex(SERVER_KEY).unwrap(), runtime.clone()).unwrap();
        let mut server = Streams::with_transport(D, "server".parse().unwrap(), store, network.clone()).as_server();
        let (space, _code) = server.found_local(Some("Server"), Some("Acme")).unwrap();
        let stream = server.space_stream(&space).unwrap();
        server.write(&space, &stream, &json!({"kind": "note", "title": "Offline secret"})).unwrap();
        let folder =
            server.new_stream(&space, &kernoid_spaces::store::streams::Parent::Stream(stream.clone())).unwrap();
        server.write(&space, &folder, &json!({"kind": "note", "title": "In the folder"})).unwrap();
        assert_eq!(server.queued(&space).unwrap(), 4);
        assert_eq!(titles(&server, &space, &folder), ["In the folder"]);

        // What waits holds nothing readable.
        let waiting: Vec<Vec<u8>> =
            runtime.block_on(sqlx::query_scalar!("SELECT payload FROM node_outbox").fetch_all(&nodes)).unwrap();
        assert_eq!(waiting.len(), 4);
        for row in waiting {
            for plain in [&b"Offline secret"[..], b"In the folder", b"event"] {
                assert!(!row.windows(plain.len()).any(|w| w == plain));
            }
        }

        // Published: everything goes; a second node reads it.
        network.online.store(true, Ordering::SeqCst);
        let report = server.publish(&space, &url, Some(TOKEN)).unwrap();
        assert_eq!((report.sent, report.queued), (4, 0), "{report:?}");
        let mut laptop = node(&nodes, &runtime, "laptop", OTHER_KEY);
        laptop.join(&server.invite(&space, true).unwrap(), Some("Laptop"), Some("Ada")).unwrap();
        server.sync(&space).unwrap();
        laptop.sync(&space).unwrap();
        assert_eq!(titles(&laptop, &space, &stream), ["Offline secret"]);
        assert_eq!(titles(&laptop, &space, &folder), ["In the folder"]);

        // Offline again: written here, sent with the next synchronisation.
        network.online.store(false, Ordering::SeqCst);
        server.write(&space, &folder, &json!({"kind": "note", "title": "Later"})).unwrap();
        assert_eq!(server.queued(&space).unwrap(), 1);
        network.online.store(true, Ordering::SeqCst);
        assert_eq!(server.sync(&space).unwrap().sent, 1);
        laptop.sync(&space).unwrap();
        assert_eq!(titles(&laptop, &space, &folder), ["In the folder", "Later"]);

        // Purged offline: hidden here at once, its keys kept until the relay removed it.
        network.online.store(false, Ordering::SeqCst);
        server.purge(&space, &folder).unwrap();
        assert!(titles(&server, &space, &folder).is_empty());
        assert!(!server.streams(&space).unwrap().iter().any(|s| s.stream == folder));
        assert!(!server.store().stream_keys(&space, &folder).unwrap().is_empty());
        network.online.store(true, Ordering::SeqCst);
        assert_eq!(server.sync(&space).unwrap().sent, 1);
        assert!(server.store().stream_keys(&space, &folder).unwrap().is_empty());
        let left: i64 = runtime
            .block_on(sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM node_outbox"#).fetch_one(&nodes))
            .unwrap();
        assert_eq!(left, 0);
    })
    .await
    .unwrap();
}

/// The founder of spaces is erased (KPR 0020): the space nobody else is in goes with its objects; those with somebody
/// else in them, with somebody waiting to join, or whose roster cannot be read, and a vault in a drive's store stay,
/// without a founder.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_space_with_others_outlives_its_founder(pool: PgPool) {
    use kernoid_privacy::holder::{Holder, Scope, Subject};
    let (url, relay, founder) = served(&pool).await;
    let runtime = Handle::current();
    let nodes = pool.clone();
    let (alone, shared, waiting, broken, drives) = tokio::task::spawn_blocking(move || {
        let mut server = node(&nodes, &runtime, "server", SERVER_KEY);
        let mut laptop = node(&nodes, &runtime, "laptop", OTHER_KEY);
        let mut found = || {
            let (space, _) = server.found(&url, Some(TOKEN), Some("Server"), Some("Ada")).unwrap();
            let stream = server.space_stream(&space).unwrap();
            server.write(&space, &stream, &json!({"kind": "note", "title": "Welcome"})).unwrap();
            space
        };
        let (alone, shared, waiting, broken, drives) = (found(), found(), found(), found(), found());
        let invitation = server.invite(&shared, true).unwrap();
        laptop.join(&invitation, Some("Laptop"), Some("Bob")).unwrap();
        server.sync(&shared).unwrap();
        laptop.sync(&shared).unwrap();
        // Asked to join, not yet let in.
        let invitation = server.invite(&waiting, true).unwrap();
        laptop.join(&invitation, Some("Laptop"), Some("Bob")).unwrap();
        (alone, shared, waiting, broken, drives)
    })
    .await
    .unwrap();
    sqlx::query!("UPDATE relay_roster SET canonical = '{}' WHERE space = $1", broken.as_str())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query!(
        "INSERT INTO relay_stream_originals (space, stream, hash, blob, size)
         SELECT space, stream, 'sha256:' || repeat('ab', 32), 'relay/' || space || '/h', 3 FROM relay_streams WHERE space = ANY($1)",
        &[alone.as_str().to_owned(), shared.as_str().to_owned()][..],
    )
    .execute(&pool)
    .await
    .unwrap();

    // A vault in the store of a drive, though so far only the founder opened it: it is the drive's.
    let (drive, vault) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query!(
        "INSERT INTO accounts (id, tenant_id, display_name, kind) VALUES ($1, $2, 'Team', 'drive')",
        drive,
        founder.tenant
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query!("INSERT INTO file_accounts (account_id, tenant_id) VALUES ($1, $2)", drive, founder.tenant)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query!(
        "INSERT INTO file_nodes (id, account_id, node_type, name, created, modified, accessed, vault_id, space_id)
         VALUES ($1, $2, 'directory', 'k-vault', now(), now(), now(), $1, $3)",
        vault,
        drive,
        drives.as_str(),
    )
    .execute(&pool)
    .await
    .unwrap();

    let subject = Subject { owner: founder.tenant.to_string(), id: founder.account.to_string() };
    let holder = kernoid_relay::holder::RelayHolder::new(relay);
    // Another tenant's word for the same account does nothing.
    let elsewhere = Subject { owner: Uuid::now_v7().to_string(), ..subject.clone() };
    assert!(holder.erase(&elsewhere, &Scope::default()).await.is_err());
    holder.erase(&subject, &Scope::default()).await.unwrap();

    let left =
        sqlx::query!("SELECT space, account_id FROM relay_spaces ORDER BY space").fetch_all(&pool).await.unwrap();
    let mut expected = [shared.as_str(), waiting.as_str(), broken.as_str(), drives.as_str()];
    expected.sort_unstable();
    assert_eq!(left.iter().map(|row| row.space.as_str()).collect::<Vec<_>>(), expected);
    assert!(left.iter().all(|row| row.account_id.is_none()));
    let garbage = sqlx::query_scalar!("SELECT key FROM blob_garbage").fetch_all(&pool).await.unwrap();
    assert!(!garbage.is_empty() && garbage.iter().all(|key| key.contains(alone.as_str())), "{garbage:?}");
    let records =
        sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM relay_stream_records WHERE space = $1"#, shared.as_str())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(records > 0);
}
