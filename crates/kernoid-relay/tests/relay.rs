// SPDX-License-Identifier: AGPL-3.0-or-later
//! The relay's spaces – in kernoid's PostgreSQL (set `DATABASE_URL` as for the other crates), alone in PostgreSQL and, with the
//! feature `sqlite`, alone in SQLite –: founded only by accounts – or by anyone on an open relay –, each program's spaces apart, large originals in object storage or PostgreSQL, a quota,
//! spaces removed by their tenant, and vaults closed to deactivated accounts.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Extensions, HeaderMap, Request, StatusCode},
};
use http_body_util::BodyExt;
use kernoid_core::{Bytes, Sha256Hash, SpaceId, to_root};
use kernoid_crypt::{
    Domain,
    pq::HybridKeys,
    stream::{
        Device, Founding, Joining, READ_HEADER, Request as Signed, Roster, RosterRecord, StreamId, StreamKey, Token,
        WRITE_HEADER, found, person_key, request_signature, token_hash,
    },
};
use kernoid_privacy::holder::{Holder, Scope, Subject};
use kernoid_relay::kernoid_db::Db;
use kernoid_relay::{BoxFuture, Founder, Founders, Relay, router};
use kernoid_store::{BlobStore, TenantKeys, crypto::Key};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

mod common;

const D: Domain = Domain::KERNOID;
/// The token the test's accounts found spaces with.
const TOKEN: &str = "a-valid-session";

/// Accounts: the token `TOKEN` is the account given.
#[derive(Debug)]
struct Accounts(Founder);

impl Founders for Accounts {
    fn founder<'a>(&'a self, _: &'a Extensions, headers: &'a HeaderMap) -> BoxFuture<'a, Option<Founder>> {
        let valid = headers.get(kernoid_relay::FOUNDER_HEADER).is_some_and(|value| value == TOKEN);
        Box::pin(async move { valid.then_some(self.0) })
    }
}

struct Setup {
    app: Router,
    relay: Relay,
    /// The same relay, where anyone founds spaces, kept for the founder's tenant.
    open: Relay,
    founder: Founder,
}

/// A tenant with an account, and the relay for kernoid's and another program's spaces.
async fn setup(pool: &PgPool) -> Setup {
    setup_with(pool, false).await
}

/// A relay alone, with a founder it has never heard of.
fn alone(db: Db) -> Setup {
    let founder = Founder { tenant: Uuid::now_v7(), account: Uuid::now_v7() };
    let relay = |open_for| Relay::alone(db.clone(), &domains(), open_for, Arc::new(Accounts(founder)));
    Setup::new(relay(None), relay(Some(founder.tenant)), founder)
}

/// The same, with large originals in PostgreSQL instead of object storage when `database` (`[blob] kind = "database"`).
async fn setup_with(pool: &PgPool, database: bool) -> Setup {
    setup_as(pool, pool.clone(), database).await
}

/// The same, with accounts the owner of the database made and all else done through `pool`.
async fn setup_as(owner: &PgPool, pool: PgPool, database: bool) -> Setup {
    let (instance, tenant, account) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    sqlx::query!("INSERT INTO instances (id, name) VALUES ($1, 'Test')", instance).execute(owner).await.unwrap();
    sqlx::query!("INSERT INTO tenants (id, instance_id, name) VALUES ($1, $2, 'Firma')", tenant, instance)
        .execute(owner)
        .await
        .unwrap();
    sqlx::query!(
        "INSERT INTO accounts (id, tenant_id, display_name, primary_address) VALUES ($1, $2, 'Ada', 'ada@firma.test')",
        account,
        tenant
    )
    .execute(owner)
    .await
    .unwrap();
    let founder = Founder { tenant, account };
    let keys = Arc::new(TenantKeys::new(pool.clone(), Key::random().unwrap()));
    let blobs = if database { BlobStore::in_database(pool.clone(), keys) } else { BlobStore::in_memory(keys) };
    let relay = |open_for| Relay::new(pool.clone(), blobs.clone(), &domains(), open_for, Arc::new(Accounts(founder)));
    Setup::new(relay(None), relay(Some(tenant)), founder)
}

fn domains() -> [String; 2] {
    ["kernoid".to_owned(), "example".to_owned()]
}

#[derive(Default)]
struct Call<'a> {
    keys: Option<&'a HybridKeys>,
    founder: bool,
    read: Option<String>,
    write: Option<String>,
}

impl Setup {
    fn new(relay: Relay, open: Relay, founder: Founder) -> Setup {
        Setup { app: router(relay.clone()), relay, open, founder }
    }

    fn open(mut self) -> Setup {
        self.relay = self.open.clone();
        self.app = router(self.relay.clone());
        self
    }

    async fn send(&self, method: &str, path: &str, call: Call<'_>, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(keys) = call.keys {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            let signed = Signed { method, path, body: &body, read: call.read.as_deref(), write: call.write.as_deref() };
            request = request.header("authorization", request_signature(D, keys, &signed, now));
        }
        if call.founder {
            request = request.header(kernoid_relay::FOUNDER_HEADER, TOKEN);
        }
        for (header, token) in [(READ_HEADER, call.read), (WRITE_HEADER, call.write)] {
            if let Some(token) = token {
                request = request.header(header, token);
            }
        }
        let response = self.app.clone().oneshot(request.body(Body::from(body)).unwrap()).await.unwrap();
        let status = response.status();
        (status, response.into_body().collect().await.unwrap().to_bytes().to_vec())
    }

    /// A space founded by the test's account, whose person is called `name`.
    async fn found(&self, keys: &HybridKeys, name: Option<String>) -> Founding {
        let founding = found(D, &space(), keys, "laptop".parse().unwrap(), None, name).unwrap();
        let call = Call { founder: true, ..Call::default() };
        let (status, _) = self.send("POST", &path("kernoid", "roster"), call, to_root(&founding.record).unwrap()).await;
        assert_eq!(status, StatusCode::CREATED);
        founding
    }

    /// Makes a stream and keeps an original of `length` bytes in it; the answer, the original's path, its sealed bytes
    /// and the stream's read token.
    async fn keep(&self, keys: &HybridKeys, length: usize) -> (StatusCode, String, Vec<u8>, String) {
        let (stream, key) = (StreamId::generate(), StreamKey::generate());
        let call = Call { keys: Some(keys), ..Call::default() };
        let made = self.send("PUT", &path("kernoid", &format!("streams/{stream}")), call, tokens(&key, &stream)).await;
        assert_eq!(made.0, StatusCode::CREATED);
        let sealed = key.seal_original(D, &stream, &vec![7u8; length]);
        let original = path("kernoid", &format!("streams/{stream}/originals/{}", Sha256Hash::of(&sealed)));
        let call =
            Call { keys: Some(keys), write: Some(key.token_text(D, Token::Write, &stream, 0)), ..Call::default() };
        let (status, _) = self.send("PUT", &original, call, sealed.clone()).await;
        (status, original, sealed, key.token_text(D, Token::Read, &stream, 0))
    }
}

fn space() -> SpaceId {
    "0192f1e4-0000-7000-8000-0000000000c1".parse().unwrap()
}

fn path(scheme: &str, what: &str) -> String {
    format!("/relay/{scheme}/v2/spaces/{}/{what}", space())
}

fn tokens(key: &StreamKey, stream: &StreamId) -> Vec<u8> {
    let hash = |which| Bytes(token_hash(&key.token(D, which, stream, 0)).0.to_vec());
    serde_json::to_vec(&json!({ "generation": 0, "read": hash(Token::Read), "write": hash(Token::Write) })).unwrap()
}

on_each!(accounts_found_spaces_and_each_program_sees_its_own);
async fn accounts_found_spaces_and_each_program_sees_its_own(relay: Setup) {
    let laptop = HybridKeys::generate(D);
    let roster = path("kernoid", "roster");
    let read = format!("{roster}?after=-1");

    // A space not founded yet has no records; founding it needs an account here.
    let (status, records) = relay.send("GET", &read, Call::default(), vec![]).await;
    assert_eq!((status, records), (StatusCode::OK, b"[]".to_vec()));
    let founding = found(D, &space(), &laptop, "laptop".parse().unwrap(), None, None).unwrap();
    let body = to_root(&founding.record).unwrap();
    assert_eq!(relay.send("POST", &roster, Call::default(), body.clone()).await.0, StatusCode::UNAUTHORIZED);
    relay.found(&laptop, None).await;

    // Strangers get nothing, another program's paths do not know the space, and a program not allowed is not there.
    let stranger = HybridKeys::generate(D);
    let call = |keys| Call { keys: Some(keys), ..Call::default() };
    assert_eq!(relay.send("GET", &read, call(&stranger), vec![]).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(relay.send("GET", &read, call(&laptop), vec![]).await.0, StatusCode::OK);
    let other = format!("{}?after=0", path("example", "streams/st_x/records"));
    assert!(relay.send("GET", &other, call(&laptop), vec![]).await.0.is_client_error());
    let unknown = format!("{}?after=-1", path("unknown", "roster"));
    assert_eq!(relay.send("GET", &unknown, call(&laptop), vec![]).await.0, StatusCode::NOT_FOUND);

    let listed = relay.relay.spaces(relay.founder.tenant).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].domain.as_str(), listed[0].founder), ("kernoid", Some(relay.founder.account)));
}

on_each!(an_open_relay_lets_anyone_found_and_devices_ask_to_join);
async fn an_open_relay_lets_anyone_found_and_devices_ask_to_join(relay: Setup) {
    let relay = relay.open();
    let (laptop, phone) = (HybridKeys::generate(D), HybridKeys::generate(D));
    let founding = found(D, &space(), &laptop, "laptop".parse().unwrap(), None, None).unwrap();
    let roster = path("kernoid", "roster");
    assert_eq!(
        relay.send("POST", &roster, Call::default(), to_root(&founding.record).unwrap()).await.0,
        StatusCode::CREATED
    );
    assert_eq!(relay.relay.spaces(relay.founder.tenant).await.unwrap()[0].founder, None);

    // A device that asked to join learns that it waits, and nothing else.
    let device = Device::new(&phone, founding.person.clone(), "phone".parse().unwrap(), None);
    let joining = Joining::new(&[1; 16], device, None);
    let requests = path("kernoid", "requests");
    let read = format!("{roster}?after=-1");
    let call = |keys| Call { keys: Some(keys), ..Call::default() };
    assert_eq!(relay.send("GET", &read, call(&phone), vec![]).await.0, StatusCode::UNAUTHORIZED);
    let (status, answer) = relay.send("POST", &requests, call(&phone), to_root(&joining).unwrap()).await;
    assert!(status.is_success(), "{status} {}", String::from_utf8_lossy(&answer));
    assert_eq!(relay.send("GET", &read, call(&phone), vec![]).await, (StatusCode::OK, b"[]".to_vec()));
    assert_eq!(relay.send("GET", &requests, call(&phone), vec![]).await.0, StatusCode::UNAUTHORIZED);
    let (status, waiting) = relay.send("GET", &requests, call(&laptop), vec![]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&waiting).unwrap().as_array().map(Vec::len), Some(1));
}

on_each!(a_device_that_waits_reads_nothing_of_a_space);
async fn a_device_that_waits_reads_nothing_of_a_space(relay: Setup) {
    let (laptop, phone) = (HybridKeys::generate(D), HybridKeys::generate(D));
    let founding = relay.found(&laptop, Some("Ada".into())).await;
    let call = |keys| Call { keys: Some(keys), ..Call::default() };
    let roster = path("kernoid", "roster");
    let read = async |keys, after: i64| {
        let (status, answer) = relay.send("GET", &format!("{roster}?after={after}"), call(keys), vec![]).await;
        (status, serde_json::from_slice::<Value>(&answer).unwrap())
    };

    // Anyone may ask who knows the space's identity: an invented request shows nothing, wherever it begins to read.
    let device = Device::new(&phone, founding.person.clone(), "phone".parse().unwrap(), None);
    let asks = to_root(&Joining::new(&[9; 16], device.clone(), None)).unwrap();
    assert_eq!(relay.send("POST", &path("kernoid", "requests"), call(&phone), asks).await.0, StatusCode::CREATED);
    for after in [-5, -1, 0, 1, 100] {
        assert_eq!(read(&phone, after).await, (StatusCode::OK, json!([])), "{after}");
    }
    let (stream, key) = (StreamId::generate(), StreamKey::generate());
    let space_read = || Some(founding.space_key.token_text(D, Token::Read, &founding.space_stream, 0));
    let records = format!("streams/{}/records?after=0", founding.space_stream);
    let follow = json!([{ "stream": founding.space_stream, "after": 0, "read": space_read() }]).to_string();
    let original = format!("streams/{}/originals/{}", founding.space_stream, Sha256Hash::of(b"x"));
    for (method, what, body) in [
        ("GET", "requests", vec![]),
        ("GET", &records, vec![]),
        ("GET", &original, vec![]),
        ("POST", "follow", follow.into_bytes()),
        ("PUT", &format!("streams/{stream}"), tokens(&key, &stream)),
        ("DELETE", &format!("streams/{}", founding.space_stream), vec![]),
    ] {
        let call = Call { keys: Some(&phone), read: space_read(), ..Call::default() };
        let (status, answer) = relay.send(method, &path("kernoid", what), call, body).await;
        let answer = String::from_utf8(answer).unwrap();
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {what}: {answer}");
        assert!(!answer.contains("Ada") && !answer.contains("laptop"), "{answer}");
    }

    // Let in, it reads all of it, from wherever it asks.
    let mut known = Roster::new(D, space());
    known.apply(founding.record.clone()).unwrap();
    let seals = person_key(D, &space(), &founding.person, 0, &founding.person_seed, None, &[&device]).unwrap();
    let record = RosterRecord { add_devices: vec![device], person_keys: vec![seals], ..RosterRecord::blank(&space()) };
    let record = known.next(record).sign(&laptop);
    let (status, answer) = relay.send("POST", &roster, call(&laptop), to_root(&record).unwrap()).await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&answer));
    for (after, records) in [(-1, 2), (0, 1), (1, 0)] {
        let (status, answer) = read(&phone, after).await;
        assert_eq!((status, answer.as_array().unwrap().len()), (StatusCode::OK, records), "{after}");
    }
}

on_each!(a_device_that_waits_keeps_its_place);
async fn a_device_that_waits_keeps_its_place(relay: Setup) {
    let laptop = HybridKeys::generate(D);
    let founding = relay.found(&laptop, None).await;
    let requests = path("kernoid", "requests");
    let ask = async |keys: &HybridKeys, name: &str| {
        let device = Device::new(keys, founding.person.clone(), "phone".parse().unwrap(), Some(name.into()));
        let body = to_root(&Joining::new(&[1; 16], device, None)).unwrap();
        relay.send("POST", &requests, Call { keys: Some(keys), ..Call::default() }, body).await.0
    };
    let waiting: Vec<HybridKeys> = (0..20).map(|_| HybridKeys::generate(D)).collect();
    for keys in &waiting {
        assert_eq!(ask(keys, "Phone").await, StatusCode::CREATED);
    }
    let late = HybridKeys::generate(D);
    assert_eq!(ask(&late, "Late").await, StatusCode::TOO_MANY_REQUESTS);
    for keys in [&waiting[0], &waiting[19]] {
        assert_eq!(ask(keys, "Renamed").await, StatusCode::CREATED);
    }
    assert_eq!(ask(&late, "Late").await, StatusCode::TOO_MANY_REQUESTS);
    let call = Call { keys: Some(&laptop), ..Call::default() };
    let (_, answer) = relay.send("GET", &requests, call, vec![]).await;
    let answer: Vec<Value> = serde_json::from_slice(&answer).unwrap();
    let renamed = answer.iter().filter(|request| request["device"]["name"] == "Renamed").count();
    assert_eq!((answer.len(), renamed), (20, 2));
}

/// A request that is over is not one that waits: the device is refused.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_request_that_is_gone_is_told_from_one_that_waits(pool: PgPool) {
    let relay = setup(&pool).await;
    let (laptop, phone) = (HybridKeys::generate(D), HybridKeys::generate(D));
    let founding = relay.found(&laptop, None).await;
    let call = || Call { keys: Some(&phone), ..Call::default() };
    let device = Device::new(&phone, founding.person.clone(), "phone".parse().unwrap(), None);
    let asks = to_root(&Joining::new(&[1; 16], device, None)).unwrap();
    let (requests, read) = (path("kernoid", "requests"), format!("{}?after=-1", path("kernoid", "roster")));
    for removed in [false, true] {
        assert_eq!(relay.send("POST", &requests, call(), asks.clone()).await.0, StatusCode::CREATED);
        assert_eq!(relay.send("GET", &read, call(), vec![]).await, (StatusCode::OK, b"[]".to_vec()));
        if removed {
            sqlx::query!("DELETE FROM relay_requests").execute(&pool).await.unwrap();
        } else {
            sqlx::query!("UPDATE relay_requests SET received_at = now() - interval '25 hours'")
                .execute(&pool)
                .await
                .unwrap();
        }
        let (status, answer) = relay.send("GET", &read, call(), vec![]).await;
        let answer: Value = serde_json::from_slice(&answer).unwrap();
        assert_eq!((status, &answer["code"]), (StatusCode::UNAUTHORIZED, &json!("removed")), "{removed}");
    }
}

on_each!(a_device_asks_to_join_for_itself);
async fn a_device_asks_to_join_for_itself(relay: Setup) {
    let (laptop, phone, other) = (HybridKeys::generate(D), HybridKeys::generate(D), HybridKeys::generate(D));
    let founding = relay.found(&laptop, None).await;
    let requests = path("kernoid", "requests");
    let call = |keys| Call { keys: Some(keys), ..Call::default() };
    let of_phone = Device::new(&phone, founding.person.clone(), "phone".parse().unwrap(), None);
    let asks = |device: &Device| to_root(&Joining::new(&[1; 16], device.clone(), None)).unwrap();
    let waiting = async || {
        let (status, waiting) = relay.send("GET", &requests, call(&laptop), vec![]).await;
        assert_eq!(status, StatusCode::OK);
        serde_json::from_slice::<Vec<Value>>(&waiting).unwrap()
    };
    let value = |body: &[u8]| serde_json::from_slice::<Value>(body).unwrap();

    // Without a signature, or with another device's – be it one of the space –, nothing is taken.
    let first = asks(&of_phone);
    for keys in [None, Some(&other), Some(&laptop)] {
        let answer = relay.send("POST", &requests, Call { keys, ..Call::default() }, first.clone()).await;
        assert_eq!(answer.0, StatusCode::UNAUTHORIZED);
    }
    assert!(waiting().await.is_empty());
    assert_eq!(relay.send("POST", &requests, call(&phone), first.clone()).await.0, StatusCode::CREATED);

    // Nor does anyone else replace what waits.
    let changed = Device { receiving: Bytes(other.receiving().0.clone()), ..of_phone.clone() };
    let renamed =
        Device { id: of_phone.id, ..Device::new(&other, founding.person.clone(), of_phone.device.clone(), None) };
    for body in [asks(&changed), asks(&renamed)] {
        for keys in [None, Some(&other), Some(&laptop)] {
            let answer = relay.send("POST", &requests, Call { keys, ..Call::default() }, body.clone()).await;
            assert_eq!(answer.0, StatusCode::UNAUTHORIZED);
        }
    }
    // A signature is over the body, and of the relay's time.
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let body = asks(&changed);
    for (signed, time, clock) in [(&first, now, false), (&body, now - 3600, true)] {
        let signed = Signed { method: "POST", path: &requests, body: signed, read: None, write: None };
        let request = Request::builder().method("POST").uri(&requests);
        let request = request.header("authorization", request_signature(D, &phone, &signed, time));
        let answer = relay.app.clone().oneshot(request.body(Body::from(body.clone())).unwrap()).await.unwrap();
        assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
        let answer = value(&answer.into_body().collect().await.unwrap().to_bytes());
        assert_eq!(answer["code"] == "clock", clock, "{answer}");
    }
    assert_eq!(waiting().await, [value(&first)]);

    // The device itself asks anew.
    let again = asks(&Device { name: Some("Phone".into()), ..of_phone });
    assert_eq!(relay.send("POST", &requests, call(&phone), again.clone()).await.0, StatusCode::CREATED);
    assert_eq!(waiting().await, [value(&again)]);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn large_originals_go_to_object_storage_and_leave_with_their_space(pool: PgPool) {
    let relay = setup(&pool).await;
    let laptop = HybridKeys::generate(D);
    relay.found(&laptop, None).await;
    let (status, original, sealed, read) = relay.keep(&laptop, 200 * 1024).await;
    assert_eq!(status, StatusCode::CREATED);
    let stored = sqlx::query!("SELECT blob, content IS NULL AS outside FROM relay_stream_originals")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored.outside, Some(true));
    let pending = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM blob_garbage"#).fetch_one(&pool).await.unwrap();
    assert_eq!(pending, 0, "the object is kept once its row committed");
    let call = || Call { keys: Some(&laptop), read: Some(read.clone()), ..Call::default() };
    let (status, bytes) = relay.send("GET", &original, call(), vec![]).await;
    assert_eq!((status, bytes == sealed), (StatusCode::OK, true));
    assert!(relay.relay.spaces(relay.founder.tenant).await.unwrap()[0].bytes > 200 * 1024);

    // The tenant's quota ends what its spaces may take; what is there stays readable.
    sqlx::query!("UPDATE tenants SET relay_quota = 230000 WHERE id = $1", relay.founder.tenant)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(relay.keep(&laptop, 200 * 1024).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(relay.send("GET", &original, call(), vec![]).await.0, StatusCode::OK);

    // Another tenant does not remove the space, its own does – with everything it holds.
    assert!(!relay.relay.remove_space(Uuid::now_v7(), space().as_str()).await.unwrap());
    assert!(relay.relay.remove_space(relay.founder.tenant, space().as_str()).await.unwrap());
    let garbage = sqlx::query_scalar!("SELECT key FROM blob_garbage").fetch_all(&pool).await.unwrap();
    assert_eq!(garbage, [stored.blob.unwrap()]);
    // Whoever asks is told that it was removed; one that never was here is not.
    let (status, answer) = relay.send("GET", &original, call(), vec![]).await;
    let answer: serde_json::Value = serde_json::from_slice(&answer).unwrap();
    assert_eq!((status, answer["code"].as_str()), (StatusCode::GONE, Some("space_removed")));
    let never = original.replace(space().as_str(), SpaceId::generate(9).as_str());
    assert_eq!(relay.send("GET", &never, call(), vec![]).await.0, StatusCode::NOT_FOUND);
}

/// An object is garbage until the row that needs it is there. Sent several times at once, it is no garbage once one of
/// them is through; sent again while its removal is due, it is refused instead of kept without its object.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_original_is_not_lost_to_the_garbage(pool: PgPool) {
    let relay = setup(&pool).await;
    let laptop = HybridKeys::generate(D);
    relay.found(&laptop, None).await;
    let (stream, key) = (StreamId::generate(), StreamKey::generate());
    let stream_path = path("kernoid", &format!("streams/{stream}"));
    let sealed = key.seal_original(D, &stream, &vec![7u8; 200 * 1024]);
    let original = format!("{stream_path}/originals/{}", Sha256Hash::of(&sealed));
    let write =
        || Call { keys: Some(&laptop), write: Some(key.token_text(D, Token::Write, &stream, 0)), ..Call::default() };
    let make = async || {
        let call = Call { keys: Some(&laptop), ..Call::default() };
        assert_eq!(relay.send("PUT", &stream_path, call, tokens(&key, &stream)).await.0, StatusCode::CREATED);
    };
    let put = async || relay.send("PUT", &original, write(), sealed.clone()).await.0;
    let marks =
        async || sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM blob_garbage"#).fetch_one(&pool).await.unwrap();
    make().await;
    let (a, b, c, d) = tokio::join!(put(), put(), put(), put());
    let mut answers = [a, b, c, d];
    answers.sort_unstable();
    assert_eq!(answers, [StatusCode::OK, StatusCode::OK, StatusCode::OK, StatusCode::CREATED]);
    assert_eq!(marks().await, 0);

    assert_eq!(relay.send("DELETE", &stream_path, write(), vec![]).await.0, StatusCode::NO_CONTENT);
    assert_eq!(marks().await, 1);
    make().await;
    assert_eq!(put().await, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(marks().await, 1);
    // The worker removed it.
    sqlx::query!("DELETE FROM blob_garbage").execute(&pool).await.unwrap();
    assert_eq!(put().await, StatusCode::CREATED);
    assert_eq!(marks().await, 0);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn without_object_storage_large_originals_are_in_postgresql(pool: PgPool) {
    let relay = setup_with(&pool, true).await;
    let laptop = HybridKeys::generate(D);
    relay.found(&laptop, None).await;
    let (status, original, sealed, read) = relay.keep(&laptop, 200 * 1024).await;
    assert_eq!(status, StatusCode::CREATED);
    // Outside the row, as with object storage – in `blob_objects`.
    let key = sqlx::query_scalar!("SELECT blob FROM relay_stream_originals").fetch_one(&pool).await.unwrap().unwrap();
    let content = sqlx::query_scalar!("SELECT content FROM blob_objects").fetch_one(&pool).await.unwrap();
    assert!(content.len() > 200 * 1024);
    let call = Call { keys: Some(&laptop), read: Some(read), ..Call::default() };
    let (status, bytes) = relay.send("GET", &original, call, vec![]).await;
    assert_eq!((status, bytes == sealed), (StatusCode::OK, true));
    assert!(relay.relay.remove_space(relay.founder.tenant, space().as_str()).await.unwrap());
    let garbage = sqlx::query_scalar!("SELECT key FROM blob_garbage").fetch_all(&pool).await.unwrap();
    assert_eq!(garbage, [key]);
}

/// The same in the relay's own tables, with a quota for all tenants alike, and what an account is asked for: its spaces
/// exported and erased.
async fn alone_everything_is_in_one_database(db: Db) {
    let mut relay = alone(db.clone());
    // The roster and the streams count, too.
    relay.relay = relay.relay.with_quota(230_000);
    relay.app = router(relay.relay.clone());
    let laptop = HybridKeys::generate(D);
    relay.found(&laptop, None).await;
    let (status, original, sealed, read) = relay.keep(&laptop, 200 * 1024).await;
    assert_eq!(status, StatusCode::CREATED);
    let kept = db.find(kernoid_relay::part().of("relay_stream_originals").all()).await.unwrap();
    assert_eq!(kept[0].get::<Vec<u8>>("content").unwrap(), sealed);
    let call = || Call { keys: Some(&laptop), read: Some(read.clone()), ..Call::default() };
    let (status, bytes) = relay.send("GET", &original, call(), vec![]).await;
    assert_eq!((status, bytes == sealed), (StatusCode::OK, true));
    assert_eq!(relay.keep(&laptop, 200 * 1024).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(relay.relay.used(relay.founder.tenant).await.unwrap() > 200 * 1024);

    let holder = kernoid_relay::holder::RelayHolder::new(relay.relay.clone());
    let subject = Subject { owner: relay.founder.tenant.to_string(), id: relay.founder.account.to_string() };
    let mut out = Entries::default();
    holder.export(&subject, &mut out).await.unwrap();
    assert!(out.0.iter().any(|(path, bytes)| path.contains("/originals/") && *bytes == sealed));
    assert!(out.0.iter().any(|(path, bytes)| path.ends_with("/roster.jsonl") && !bytes.is_empty()));
    let elsewhere = Subject { owner: Uuid::now_v7().to_string(), ..subject.clone() };
    holder.erase(&elsewhere, &Scope::default()).await.unwrap();
    assert_eq!(relay.relay.spaces(relay.founder.tenant).await.unwrap().len(), 1, "another tenant's word");
    holder.erase(&subject, &Scope::default()).await.unwrap();
    assert!(relay.relay.spaces(relay.founder.tenant).await.unwrap().is_empty());
    for name in ["relay_roster", "relay_streams", "relay_stream_originals"] {
        assert_eq!(db.count(kernoid_relay::part().of(name).all(), 9).await.unwrap(), 0, "{name}");
    }
    assert_eq!(relay.relay.remove_destroyed_vaults(10).await.unwrap(), 0);
}

/// With a place for them, large originals go there and leave with their space; what was in the database stays readable.
async fn alone_large_originals_are_where_it_is_told(db: Db) {
    use kernoid_relay::kernoid_blob::objects::{MemoryObjects, Objects as _};
    let mut relay = alone(db.clone());
    let laptop = HybridKeys::generate(D);
    relay.found(&laptop, None).await;
    let (_, before, sealed_before, read_before) = relay.keep(&laptop, 200 * 1024).await;

    let objects = MemoryObjects::new();
    relay.relay = relay.relay.with_blobs(Arc::new(objects.clone()));
    relay.app = router(relay.relay.clone());
    let (status, original, sealed, read) = relay.keep(&laptop, 200 * 1024).await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, small, sealed_small, read_small) = relay.keep(&laptop, 1024).await;
    let keys = objects.list("").await.unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(objects.read(&keys[0]).await.unwrap(), sealed);
    let of = kernoid_relay::part().of("relay_stream_originals");
    let rows = db.find(of.all()).await.unwrap();
    assert_eq!(rows.iter().filter(|row| row.get::<Option<Vec<u8>>>("content").unwrap().is_none()).count(), 1);
    for (path, bytes, read) in
        [(&before, &sealed_before, &read_before), (&original, &sealed, &read), (&small, &sealed_small, &read_small)]
    {
        let call = Call { keys: Some(&laptop), read: Some(read.clone()), ..Call::default() };
        let (status, answer) = relay.send("GET", path, call, vec![]).await;
        assert_eq!((status, answer == *bytes), (StatusCode::OK, true));
    }
    // What is needed stays.
    assert_eq!(relay.relay.remove_unneeded_objects().await.unwrap(), 0);
    assert_eq!(objects.list("").await.unwrap(), keys);

    let holder = kernoid_relay::holder::RelayHolder::new(relay.relay.clone());
    let subject = Subject { owner: relay.founder.tenant.to_string(), id: relay.founder.account.to_string() };
    let mut out = Entries::default();
    holder.export(&subject, &mut out).await.unwrap();
    assert!(out.0.iter().any(|(path, bytes)| path.contains("/originals/") && *bytes == sealed));

    assert!(relay.relay.remove_space(relay.founder.tenant, space().as_str()).await.unwrap());
    assert_eq!(relay.relay.remove_unneeded_objects().await.unwrap(), 1);
    assert_eq!(relay.relay.remove_unneeded_objects().await.unwrap(), 0);
    assert!(objects.list("").await.unwrap().is_empty());
}

#[sqlx::test(migrations = false)]
async fn alone_in_postgresql_large_originals_are_where_it_is_told(pool: PgPool) {
    alone_large_originals_are_where_it_is_told(common::made(pool.into()).await).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn alone_in_sqlite_large_originals_are_where_it_is_told() {
    alone_large_originals_are_where_it_is_told(common::file().await).await;
}

/// An export in memory.
#[derive(Default)]
struct Entries(Vec<(String, Vec<u8>)>);

impl kernoid_privacy::holder::ArchiveWriter for Entries {
    fn entry(&mut self, path: &str, bytes: &[u8]) -> std::io::Result<()> {
        self.0.push((path.to_owned(), bytes.to_vec()));
        Ok(())
    }

    fn entry_from(&mut self, path: &str, reader: &mut dyn std::io::Read) -> std::io::Result<()> {
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        self.entry(path, &bytes)
    }

    fn start(&mut self, path: &str) -> std::io::Result<()> {
        self.entry(path, &[])
    }

    fn push(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.0.last_mut().expect("started").1.extend_from_slice(bytes);
        Ok(())
    }

    fn end(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Founding, asking to join, being taken in and being erased, with no more than `kernoid_grant_runtime` gives (what
/// streams need: `the_runtime_role_is_enough` in `streams.rs`).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
#[allow(clippy::disallowed_methods, reason = "a role of the test and its grants")]
async fn the_runtime_role_joins_and_erases(pool: PgPool) {
    const ROLE: &str = "kernoid_relay_test_joining";
    let run = async |sql: String| sqlx::query(sqlx::AssertSqlSafe(sql)).execute(&pool).await.map(drop);
    run(format!("DROP ROLE IF EXISTS {ROLE}")).await.ok();
    run(format!("CREATE ROLE {ROLE}")).await.unwrap();
    run(format!("SELECT kernoid_grant_runtime('{ROLE}')")).await.unwrap();
    let as_role = sqlx::postgres::PgPoolOptions::new()
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(format!("SET ROLE {ROLE}"))).execute(conn).await.map(drop)
            })
        })
        .connect_with((*pool.connect_options()).clone())
        .await
        .unwrap();
    an_open_relay_lets_anyone_found_and_devices_ask_to_join(setup_as(&pool, as_role.clone(), true).await).await;
    run("DELETE FROM relay_spaces".into()).await.unwrap();

    let relay = setup_as(&pool, as_role.clone(), true).await;
    let laptop = HybridKeys::generate(D);
    relay.found(&laptop, None).await;
    assert_eq!(relay.keep(&laptop, 200 * 1024).await.0, StatusCode::CREATED);
    let holder = kernoid_relay::holder::RelayHolder::new(relay.relay.clone());
    let subject = Subject { owner: relay.founder.tenant.to_string(), id: relay.founder.account.to_string() };
    holder.erase(&subject, &Scope::default()).await.unwrap();
    assert!(relay.relay.spaces(relay.founder.tenant).await.unwrap().is_empty());

    as_role.close().await;
    run(format!("DROP OWNED BY {ROLE}")).await.unwrap();
    run(format!("DROP ROLE {ROLE}")).await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn alone_in_postgresql_everything_is_in_one_database(pool: PgPool) {
    alone_everything_is_in_one_database(common::made(pool.into()).await).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn alone_in_sqlite_everything_is_in_one_database() {
    alone_everything_is_in_one_database(common::file().await).await;
}

/// A vault's persons are accounts: a deactivated one gets nothing from the relay any more, and does again once it is
/// active. In a space that is no vault, a person's name says nothing.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_deactivated_account_gets_nothing_from_a_vault(pool: PgPool) {
    let relay = setup(&pool).await;
    let laptop = HybridKeys::generate(D);
    let account = relay.founder.account;
    relay.found(&laptop, Some(account.to_string())).await;
    let read = format!("{}?after=-1", path("kernoid", "roster"));
    let status = async || {
        let call = Call { keys: Some(&laptop), ..Call::default() };
        relay.send("GET", &read, call, vec![]).await.0
    };
    let active = async |active: bool| {
        sqlx::query!("UPDATE accounts SET active = $2 WHERE id = $1", account, active).execute(&pool).await.unwrap();
    };
    active(false).await;
    assert_eq!(status().await, StatusCode::OK, "a space that is no vault");
    let (vault, space) = (Uuid::now_v7(), space());
    sqlx::query!("INSERT INTO file_accounts (account_id, tenant_id) VALUES ($1, $2)", account, relay.founder.tenant)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query!(
        "INSERT INTO file_nodes (id, account_id, node_type, name, created, modified, accessed, space_id)
         VALUES ($1, $2, 'directory', 'k-vault', now(), now(), now(), $3)",
        vault,
        account,
        space.as_str(),
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(status().await, StatusCode::UNAUTHORIZED);
    active(true).await;
    assert_eq!(status().await, StatusCode::OK);
    sqlx::query!("UPDATE tenants SET active = false WHERE id = $1", relay.founder.tenant).execute(&pool).await.unwrap();
    assert_eq!(status().await, StatusCode::UNAUTHORIZED);
}
