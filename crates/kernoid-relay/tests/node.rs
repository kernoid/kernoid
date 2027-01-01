// SPDX-License-Identifier: AGPL-3.0-or-later
//! A server as a node of a space against kernoid's relay on PostgreSQL (set `DATABASE_URL` as for the other crates), the
//! node in PostgreSQL – in the tables kernoid's migrations made – and, with the feature `sqlite`, in SQLite: it founds a space, a second node joins as a person of its own, each reads what the other wrote; the node
//! comes back from the database alone, nothing opens under another key, and no event is stored readable. A node founds a
//! space on its own first and writes offline: its outbox holds nothing readable, and publishing sends it all.

use std::collections::BTreeMap;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use axum::http::{Extensions, HeaderMap};
use kernoid_core::SpaceId;
use kernoid_core::log::{Clock, Event, Log};
use kernoid_crypt::{
    Domain,
    pq::HybridKeys,
    stream::{RosterRecord, StreamId, found},
};
use kernoid_relay::node::kernoid_db::{Db, Object};
use kernoid_relay::node::{InProcess, Node, OnlyInProcess, migrate, part};
use kernoid_relay::{BoxFuture, Founder, Founders, Relay, router};
use kernoid_spaces::store::streams::{Parent, StreamBackend as _};
use kernoid_spaces::streams::{PART, Streams, invitation_id};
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
    let keys = Arc::new(TenantKeys::new(pool.clone(), Key::random().unwrap()));
    served_with(pool, BlobStore::in_memory(keys)).await
}

async fn served_with(pool: &PgPool, blobs: BlobStore) -> (String, Relay, Founder) {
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
    let relay =
        Relay::new(pool.clone(), blobs, &["kernoid".to_owned()], None, Arc::new(Accounts(Founder { tenant, account })));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/relay/kernoid", listener.local_addr().unwrap());
    let router = router(relay.clone());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (url, relay, Founder { tenant, account })
}

/// `on_both!(name)` runs `name(pool, nodes)` – the relay's pool, the nodes' database – with nodes in PostgreSQL and in
/// SQLite.
macro_rules! on_both {
    ($name:ident) => {
        mod $name {
            #[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
            async fn postgres(pool: sqlx::PgPool) {
                super::$name(pool.clone(), pool.into()).await;
            }

            #[cfg(feature = "sqlite")]
            #[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
            async fn sqlite(pool: sqlx::PgPool) {
                super::$name(pool, super::file().await).await;
            }
        }
    };
}

/// A new file of SQLite with the nodes' tables.
#[cfg(feature = "sqlite")]
async fn file() -> Db {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("node-{}.db", Uuid::now_v7()));
    let db = Db::from(kernoid_relay::node::kernoid_db::sqlite::SqliteDb::open(path).await.unwrap());
    migrate(&db).await.unwrap();
    db
}

fn store(nodes: &Db, runtime: &Handle, name: &str, key: &str) -> Node {
    Node::new(nodes.clone(), name, Key::from_hex(key).unwrap(), runtime.clone()).unwrap()
}

/// All values of a field of a collection.
async fn values(nodes: &Db, collection: &str, field: &str) -> Vec<Vec<u8>> {
    let rows = nodes.find(part().of(collection).all()).await.unwrap();
    rows.iter().map(|row| row.get(field).unwrap()).collect()
}

fn node(nodes: &Db, runtime: &Handle, name: &str, key: &str) -> Streams<Node> {
    Streams::open(D, name.parse().unwrap(), store(nodes, runtime, name, key)).as_server()
}

fn titles(streams: &Streams<Node>, space: &SpaceId, stream: &StreamId) -> Vec<String> {
    let log = streams.log(space, stream).unwrap().shown;
    log.ordered().iter().filter_map(|(_, e)| e.members.get("title")?.as_str().map(str::to_owned)).collect()
}

on_both!(a_server_is_one_more_node_of_a_space);
async fn a_server_is_one_more_node_of_a_space(pool: PgPool, db: Db) {
    let url = relay(&pool).await;
    let runtime = Handle::current();
    let nodes = db.clone();
    let (space, stream) = tokio::task::spawn_blocking(move || {
        let mut server = node(&nodes, &runtime, "server", SERVER_KEY);
        let (space, _code) = server.found(&url, Some(TOKEN), Some("Server"), Some("Acme")).unwrap();
        let stream = server.space_stream(&space).unwrap();
        server.write(&space, &stream, &json!({"kind": "note", "title": "Welcome"})).unwrap();

        // A second node – a device, here kept like the server's.
        let mut laptop = node(&nodes, &runtime, "laptop", OTHER_KEY);
        let invitation = server.invite(&space, true).unwrap();
        laptop.join(&invitation, Some("Laptop"), Some("Ada")).unwrap();
        let report = server.sync(&space).unwrap();
        assert_eq!(report.added, [laptop.device_id(&space).unwrap()]);
        assert_eq!(server.came_with(&space, &report.added[0]).unwrap(), invitation_id(&invitation));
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
    for (table, field) in [("node_stream_events", "canonical"), ("node_spaces", "state"), ("node_stream_keys", "key")] {
        let rows = values(&db, table, field).await;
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

/// An installation that keeps its objects in PostgreSQL takes originals of any size: parts as large as devices make them
/// arrive at another device.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn originals_in_postgresql_reach_another_device(pool: PgPool) {
    let keys = Arc::new(TenantKeys::new(pool.clone(), Key::random().unwrap()));
    let (url, ..) = served_with(&pool, BlobStore::in_database(pool.clone(), keys)).await;
    let (runtime, nodes) = (Handle::current(), Db::from(pool.clone()));
    tokio::task::spawn_blocking(move || {
        let mut laptop = node(&nodes, &runtime, "laptop", SERVER_KEY);
        let (space, _code) = laptop.found(&url, Some(TOKEN), None, None).unwrap();
        let mut phone = node(&nodes, &runtime, "phone", OTHER_KEY);
        phone.join(&laptop.invite(&space, false).unwrap(), None, None).unwrap();
        laptop.sync(&space).unwrap();
        phone.sync(&space).unwrap();
        let stream = laptop.space_stream(&space).unwrap();
        let recording: Vec<u8> = (0..PART + PART / 2).map(|at| (at / 7) as u8).collect();
        let parts = laptop.put_original(&space, &stream, &recording).unwrap();
        assert_eq!(parts.len(), 2);
        assert!(phone.original(&space, &stream, &parts).unwrap() == recording);
    })
    .await
    .unwrap();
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

on_both!(a_node_founds_on_its_own_and_writes_offline);
async fn a_node_founds_on_its_own_and_writes_offline(pool: PgPool, db: Db) {
    let url = relay(&pool).await;
    let runtime = Handle::current();
    let nodes = db.clone();
    tokio::task::spawn_blocking(move || {
        let network = Arc::new(Network { inner: default_transport(), online: AtomicBool::new(false) });
        let store = store(&nodes, &runtime, "server", SERVER_KEY);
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
        let waiting = runtime.block_on(values(&nodes, "node_outbox", "payload"));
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
        assert!(runtime.block_on(values(&nodes, "node_outbox", "payload")).is_empty());
    })
    .await
    .unwrap();
}

on_both!(a_node_writes_several_events_at_once);
async fn a_node_writes_several_events_at_once(pool: PgPool, db: Db) {
    let url = relay(&pool).await;
    let runtime = Handle::current();
    tokio::task::spawn_blocking(move || {
        let mut server = node(&db, &runtime, "server", SERVER_KEY);
        let (one, _) = server.found_local(None, None).unwrap();
        let (two, _) = server.found_local(None, None).unwrap();
        let (a, b) = (server.space_stream(&one).unwrap(), server.space_stream(&two).unwrap());
        let batch = batch(&[(&one, &a, "From one"), (&two, &b, "To two"), (&one, &a, "Fee")]);
        server.write_events(&batch).unwrap();
        assert_eq!(titles(&server, &one, &a), ["From one", "Fee"]);
        assert_eq!(titles(&server, &two, &b), ["To two"]);
        // Each is sent, in order.
        assert_eq!(server.publish(&one, &url, Some(TOKEN)).unwrap().sent, 2);
        assert_eq!(server.publish(&two, &url, Some(TOKEN)).unwrap().sent, 1);
        let mut laptop = node(&db, &runtime, "laptop", OTHER_KEY);
        laptop.join(&server.invite(&one, true).unwrap(), None, None).unwrap();
        server.sync(&one).unwrap();
        laptop.sync(&one).unwrap();
        assert_eq!(titles(&laptop, &one, &a), ["From one", "Fee"]);
    })
    .await
    .unwrap();
}

/// Events of the device `server`, each the next in its stream.
fn batch(events: &[(&SpaceId, &StreamId, &str)]) -> Vec<(SpaceId, StreamId, Event)> {
    let mut clock = Clock::new("server".parse().unwrap());
    let mut logs: BTreeMap<&StreamId, Log> = BTreeMap::new();
    let mut batch = Vec::new();
    for (space, stream, title) in events {
        let log = logs.entry(stream).or_default();
        let (seq, prev) = log.chain_head(clock.device());
        let event = Event::new(clock.now(1), seq, prev, &json!({"kind": "note", "title": title})).unwrap();
        log.insert(event.clone()).unwrap();
        batch.push(((*space).clone(), (*stream).clone(), event));
    }
    batch
}

/// When the database refuses one of several events, none is there.
#[allow(clippy::disallowed_methods, reason = "a constraint of the test, naming its space")]
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn several_events_are_kept_all_or_none(pool: PgPool) {
    let (runtime, nodes) = (Handle::current(), Db::from(pool.clone()));
    tokio::task::spawn_blocking(move || {
        let mut server = node(&nodes, &runtime, "server", SERVER_KEY);
        let (one, _) = server.found_local(None, None).unwrap();
        let (two, _) = server.found_local(None, None).unwrap();
        let (a, b) = (server.space_stream(&one).unwrap(), server.space_stream(&two).unwrap());
        // The outbox takes nothing more of the second space.
        let refuse = format!("ALTER TABLE node_outbox ADD CONSTRAINT refuse CHECK (space <> '{two}') NOT VALID");
        runtime.block_on(sqlx::query(sqlx::AssertSqlSafe(refuse)).execute(&pool)).unwrap();
        let queued = server.queued(&one).unwrap();
        assert!(server.write_events(&batch(&[(&one, &a, "From one"), (&two, &b, "To two")])).is_err());
        assert!(titles(&server, &one, &a).is_empty() && titles(&server, &two, &b).is_empty());
        assert_eq!(server.queued(&one).unwrap(), queued);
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
    let nodes = Db::from(pool.clone());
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
        "INSERT INTO file_nodes (id, account_id, node_type, name, created, modified, accessed, space_id)
         VALUES ($1, $2, 'directory', 'k-vault', now(), now(), now(), $3)",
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

on_both!(what_a_node_keeps);
async fn what_a_node_keeps(_: PgPool, db: Db) {
    let runtime = Handle::current();
    tokio::task::spawn_blocking(move || {
        let mut node = store(&db, &runtime, "one", SERVER_KEY);
        let other = store(&db, &runtime, "two", SERVER_KEY);
        let new_stream = || StreamId::generate();
        let mut spaces: Vec<SpaceId> = (1..=3).map(SpaceId::generate).collect();
        spaces.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        for space in spaces.iter().rev() {
            for seq in 0..3 {
                let record = Object::new().set("node", "one").set("space", space.as_str()).set("seq", seq);
                let record = record.set("canonical", b"{}".to_vec());
                runtime.block_on(db.insert(part().of("node_roster"), record)).unwrap();
            }
        }
        assert_eq!(node.stream_spaces().unwrap(), spaces);
        assert!(other.stream_spaces().unwrap().is_empty());

        let (space, stream, below) = (&spaces[0], new_stream(), new_stream());
        assert!(node.add_stream(space, &stream, true).unwrap() && !node.add_stream(space, &stream, false).unwrap());
        assert!(node.add_stream(space, &below, false).unwrap());
        assert!(node.has_stream(space, &stream).unwrap() && !other.has_stream(space, &stream).unwrap());
        // Forward only.
        node.set_position(space, &stream, 7).unwrap();
        node.set_position(space, &stream, 3).unwrap();
        node.set_due(space, &stream, true).unwrap();
        node.set_purging(space, &stream, true).unwrap();
        let state = node.stream(space, &stream).unwrap().unwrap();
        assert_eq!((state.position, state.due, state.inbox, state.purging), (7, true, true, true));

        // What is there already stays as it is.
        node.put_stream_record(space, &stream, 2, b"two").unwrap();
        node.put_stream_record(space, &stream, 1, b"one").unwrap();
        node.put_stream_record(space, &stream, 1, b"another").unwrap();
        assert_eq!(node.stream_records(space, &stream).unwrap(), [(1, b"one".to_vec()), (2, b"two".to_vec())]);
        assert!(node.add_stream_event(space, &stream, "h", b"event").unwrap());
        assert!(!node.add_stream_event(space, &stream, "h", b"another").unwrap());
        assert_eq!(node.stream_events(space, &stream).unwrap(), [b"event".to_vec()]);
        node.set_space_state(space, "first").unwrap();
        node.set_space_state(space, "second").unwrap();
        assert_eq!(node.space_state(space).unwrap().as_deref(), Some("second"));
        assert_eq!(node.spaces_with_state().unwrap(), std::slice::from_ref(space));
        assert!(other.spaces_with_state().unwrap().is_empty());

        let parent = Parent::Stream(stream.clone());
        node.add_parent(space, &below, &parent).unwrap();
        node.add_parent(space, &below, &parent).unwrap();
        assert_eq!(node.parents(space, &below).unwrap(), std::slice::from_ref(&parent));
        assert_eq!(node.children(space, &parent).unwrap(), std::slice::from_ref(&below));
        node.remove_parent(space, &below, &parent).unwrap();
        assert!(node.children(space, &parent).unwrap().is_empty());

        node.remove_stream(space, &stream).unwrap();
        assert!(!node.has_stream(space, &stream).unwrap() && node.has_stream(space, &below).unwrap());
        assert!(node.stream_records(space, &stream).unwrap().is_empty());
        node.enqueue(space, &below, "event", b"x").unwrap();
        node.remove_stream_space(space).unwrap();
        assert_eq!(node.stream_spaces().unwrap(), spaces[1..]);
        assert!(node.space_state(space).unwrap().is_none() && node.outbox(space).unwrap().is_empty());

        // Records of a roster and what follows from them for the streams, in one: all of it or nothing.
        let (space, keys) = (SpaceId::generate(9), HybridKeys::generate(D));
        let founding = found(D, &space, &keys, "one".parse().unwrap(), None, None).unwrap();
        node.add_roster_records(D, &space, std::slice::from_ref(&founding.record), false).unwrap();
        let next = node.roster(D, &space).unwrap().next(RosterRecord::blank(&space)).sign(&keys);
        node.add_stream(&space, &below, false).unwrap();
        node.add_stream(&space, &stream, true).unwrap();
        let due = |stream: &StreamId| node.stream(&space, stream).unwrap().unwrap().due;
        assert!(node.clone().add_roster_records(D, &space, &[next.clone(), next.clone()], true).is_err());
        assert_eq!((node.roster(D, &space).unwrap().records().len(), due(&below)), (1, false));
        node.clone().add_roster_records(D, &space, &[next], true).unwrap();
        assert_eq!(node.roster(D, &space).unwrap().records().len(), 2);
        assert!(due(&below) && !due(&stream), "a person's stream is the roster's");
    })
    .await
    .unwrap();
}

on_both!(an_outbox_with_many_writers);
async fn an_outbox_with_many_writers(_: PgPool, db: Db) {
    let runtime = Handle::current();
    let (space, stream) = (SpaceId::generate(1), StreamId::generate());
    let node = store(&db, &runtime, "one", SERVER_KEY);
    let mut writers = tokio::task::JoinSet::new();
    for writer in 0..8 {
        let (node, space, stream) = (node.clone(), space.clone(), stream.clone());
        writers.spawn_blocking(move || {
            (0..10)
                .map(|n| node.enqueue(&space, &stream, "event", format!("{writer}/{n}").as_bytes()).unwrap())
                .collect::<Vec<_>>()
        });
    }
    let mut places = Vec::new();
    while let Some(own) = writers.join_next().await {
        let own = own.unwrap();
        assert!(own.is_sorted_by(|a, b| a < b), "each writer's in order");
        places.extend(own);
    }
    places.sort_unstable();
    tokio::task::spawn_blocking(move || {
        let waiting = node.outbox(&space).unwrap();
        assert_eq!(waiting.iter().map(|entry| entry.seq).collect::<Vec<_>>(), places);
        let mut payloads: Vec<_> = waiting.into_iter().map(|entry| entry.payload).collect();
        payloads.sort();
        payloads.dedup();
        assert_eq!(payloads.len(), 80, "none lost, each opens at its place");
        let last = *places.last().unwrap();
        node.set_outgoing_record(&space, last, Some(b"record")).unwrap();
        assert_eq!(node.outbox(&space).unwrap().last().unwrap().record.as_deref(), Some(&b"record"[..]));
        node.set_outgoing_record(&space, last, None).unwrap();
        assert!(node.outbox(&space).unwrap().last().unwrap().record.is_none());
        // Sent: its place is not given again.
        for place in &places {
            node.dequeue(&space, *place).unwrap();
        }
        assert!(node.enqueue(&space, &stream, "event", b"later").unwrap() > last);
    })
    .await
    .unwrap();
}

/// The tables of kernoid's migrations are the ones declared: taken as they are, without a second index.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_tables_of_the_migrations_are_those_declared(pool: PgPool) {
    let indexes = async || {
        sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM pg_indexes WHERE tablename LIKE 'node\_%'"#)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let before = indexes().await;
    let db = Db::from(pool.clone());
    db.ready(part()).await.unwrap();
    assert_eq!(migrate(&db).await.unwrap().versions, [1]);
    assert_eq!(indexes().await, before);
}

/// The role kernoid's migrations grant what a server needs is enough for a node.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
#[allow(clippy::disallowed_methods, reason = "a role of the test and its grants")]
async fn the_runtime_role_is_enough(pool: PgPool) {
    sqlx::query("DROP ROLE IF EXISTS kernoid_node_test_runtime").execute(&pool).await.ok();
    sqlx::query("CREATE ROLE kernoid_node_test_runtime").execute(&pool).await.unwrap();
    sqlx::query("SELECT kernoid_grant_runtime('kernoid_node_test_runtime')").execute(&pool).await.unwrap();
    let as_role = sqlx::postgres::PgPoolOptions::new()
        .after_connect(|conn, _| {
            Box::pin(async move { sqlx::query("SET ROLE kernoid_node_test_runtime").execute(conn).await.map(|_| ()) })
        })
        .connect_with((*pool.connect_options()).clone())
        .await
        .unwrap();
    what_a_node_keeps(pool.clone(), as_role.clone().into()).await;
    as_role.close().await;
    sqlx::query("DROP OWNED BY kernoid_node_test_runtime").execute(&pool).await.unwrap();
    sqlx::query("DROP ROLE kernoid_node_test_runtime").execute(&pool).await.unwrap();
}

/// A program without kernoid's tables has the same from the declaration alone.
#[sqlx::test(migrations = false)]
async fn the_declaration_makes_the_tables(pool: PgPool) {
    let db = Db::from(pool);
    migrate(&db).await.unwrap();
    db.ready(part()).await.unwrap();
}

/// A node beside its relay in one process, without a port: it founds the space, a device joins over the network by the
/// same URL, and nobody founds a space from there.
#[sqlx::test(migrations = false)]
async fn a_relay_in_the_same_process_needs_no_port(pool: PgPool) {
    kernoid_relay::migrate(&Db::from(pool.clone())).await.unwrap();
    migrate(&Db::from(pool.clone())).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let url = format!("{origin}/relay/kernoid");
    let founder = Founder { tenant: Uuid::now_v7(), account: Uuid::now_v7() };
    let relay = Relay::alone(pool.clone(), &["kernoid".to_owned()], None, Arc::new(OnlyInProcess(founder)));
    let runtime = Handle::current();
    let here = Arc::new(InProcess::new(relay.clone(), &origin, runtime.clone()));

    // Nothing listens yet: the node does not need it.
    let nodes = Db::from(pool.clone());
    let (invitation, space, stream, server) = {
        let (nodes, runtime, url, here) = (nodes.clone(), runtime.clone(), url.clone(), here.clone());
        tokio::task::spawn_blocking(move || {
            let store = store(&nodes, &runtime, "server", SERVER_KEY);
            let mut server = Streams::with_transport(D, "server".parse().unwrap(), store, here).as_server();
            let (space, _code) = server.found(&url, None, Some("Server"), Some("Acme")).unwrap();
            let stream = server.space_stream(&space).unwrap();
            server.write(&space, &stream, &json!({"kind": "note", "title": "Welcome"})).unwrap();
            (server.invite(&space, true).unwrap(), space, stream, server)
        })
        .await
        .unwrap()
    };
    assert_eq!(relay.spaces(founder.tenant).await.unwrap().len(), 1);

    let served = router(relay.clone());
    tokio::spawn(async move { axum::serve(listener, served).await.unwrap() });
    tokio::task::spawn_blocking(move || {
        let mut server = server;
        let mut laptop = node(&nodes, &runtime, "laptop", OTHER_KEY);
        laptop.join(&invitation, Some("Laptop"), Some("Ada")).unwrap();
        assert_eq!(server.sync(&space).unwrap().added.len(), 1);
        laptop.sync(&space).unwrap();
        assert_eq!(titles(&laptop, &space, &stream), ["Welcome"]);

        // From outside no space is founded, with any token.
        for token in [None, Some(TOKEN)] {
            let refused = laptop.found(&url, token, None, None).unwrap_err().to_string();
            assert!(refused.contains("founded by its own server"), "{refused}");
        }
        // Another relay is not this one, also where its name begins alike.
        for other in ["https://relay.example.org/v2".to_owned(), format!("{origin}0/relay")] {
            assert!(here.send("GET", &other, &[], None).unwrap_err().contains("not the relay of this process"));
        }
        let asked = Arc::new(Network { inner: default_transport(), online: AtomicBool::new(false) });
        let both = InProcess::new(relay, &origin, runtime).with_others(asked);
        assert!(
            both.send("GET", "https://relay.example.org/v2", &[], None).is_err_and(|e| !e.contains("this process"))
        );
    })
    .await
    .unwrap();
}
