// SPDX-License-Identifier: AGPL-3.0-or-later
//! Protocol 2 of the relay – in kernoid's PostgreSQL (set `DATABASE_URL` as for the other crates), alone in PostgreSQL and,
//! with the feature `sqlite`, alone in SQLite: a roster, streams read and written only with their tokens, links sealed into
//! a person's stream, generations, originals, removal at once, many writers. And all of it as the runtime role.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Extensions, HeaderMap, Request, StatusCode},
};
use http_body_util::BodyExt;
use kernoid_base::log::{Clock, Event};
use kernoid_base::{Bytes, Sha256Hash, SpaceId, to_root};
use kernoid_crypt::{
    Domain,
    pq::HybridKeys,
    stream::{
        Device, LinkBody, Permission, Request as Signed, RosterRecord, StreamId, StreamKey, StreamRecord, Token,
        Writer, found, person_key, request_signature, token_hash,
    },
};
use kernoid_relay::kernoid_db::Db;
use kernoid_relay::{BoxFuture, Founder, Founders, READ_HEADER, Relay, WRITE_HEADER, router};
use kernoid_store::{BlobStore, TenantKeys, crypto::Key};
use serde_json::{Value, json};
use sqlx::{Connection as _, PgConnection, PgPool};
use tower::ServiceExt;
use uuid::Uuid;

mod common;

const D: Domain = Domain::KERNOID;
const TOKEN: &str = "a-valid-session";

#[derive(Debug)]
struct Accounts(Founder);

impl Founders for Accounts {
    fn founder<'a>(&'a self, _: &'a Extensions, headers: &'a HeaderMap) -> BoxFuture<'a, Option<Founder>> {
        let valid = headers.get(kernoid_relay::FOUNDER_HEADER).is_some_and(|value| value == TOKEN);
        Box::pin(async move { valid.then_some(self.0) })
    }
}

async fn setup(pool: &PgPool) -> Router {
    relay(pool, pool).await.0
}

/// The relay on `pool`, for an account made as `owner`.
async fn relay(owner: &PgPool, pool: &PgPool) -> (Router, Relay, Founder) {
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
    let blobs = BlobStore::in_memory(Arc::new(TenantKeys::new(pool.clone(), Key::random().unwrap())));
    let founder = Founder { tenant, account };
    let relay = Relay::new(pool.clone(), blobs, &["kernoid".to_owned()], None, Arc::new(Accounts(founder)));
    (router(relay.clone()), relay, founder)
}

/// A relay alone, with a founder it has never heard of.
fn alone(db: Db) -> Router {
    let founder = Founder { tenant: Uuid::now_v7(), account: Uuid::now_v7() };
    router(Relay::alone(db, &["kernoid".to_owned()], None, Arc::new(Accounts(founder))))
}

#[derive(Default)]
struct Call<'a> {
    keys: Option<&'a HybridKeys>,
    founder: bool,
    read: Option<String>,
    write: Option<String>,
    /// What the signature is made over instead of the body sent: a request changed on its way.
    signed: Option<Vec<u8>>,
    /// How far the device's clock is off, in seconds.
    off: i64,
}

async fn send(app: &Router, method: &str, path: &str, call: Call<'_>, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder().method(method).uri(path).header("content-type", "application/json");
    if let Some(keys) = call.keys {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .saturating_add_signed(call.off);
        let signed = Signed {
            method,
            path,
            body: call.signed.as_deref().unwrap_or(&body),
            read: call.read.as_deref(),
            write: call.write.as_deref(),
        };
        request = request.header("authorization", request_signature(D, keys, &signed, now));
    }
    if call.founder {
        request = request.header(kernoid_relay::FOUNDER_HEADER, TOKEN);
    }
    if let Some(token) = call.read {
        request = request.header(READ_HEADER, token);
    }
    if let Some(token) = call.write {
        request = request.header(WRITE_HEADER, token);
    }
    let response = app.clone().oneshot(request.body(Body::from(body)).unwrap()).await.unwrap();
    let status = response.status();
    (status, response.into_body().collect().await.unwrap().to_bytes().to_vec())
}

fn json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or(Value::Null)
}

fn space() -> SpaceId {
    "0192f1e4-0000-7000-8000-0000000000d2".parse().unwrap()
}

fn path(what: &str) -> String {
    format!("/relay/kernoid/v2/spaces/{}/{what}", space())
}

fn tokens(key: &StreamKey, stream: &StreamId, generation: u32) -> Vec<u8> {
    let hash = |which| Bytes(token_hash(&key.token(D, which, stream, generation)).0.to_vec());
    serde_json::to_vec(&json!({ "generation": generation, "read": hash(Token::Read), "write": hash(Token::Write) }))
        .unwrap()
}

on_each!(streams_are_read_and_written_with_their_tokens);
async fn streams_are_read_and_written_with_their_tokens(app: Router) {
    let phone = HybridKeys::generate(D);
    let founding = found(D, &space(), &phone, "alice-phone".parse().unwrap(), None, None).unwrap();
    let roster_path = path("roster");
    let body = to_root(&founding.record).unwrap();
    assert_eq!(send(&app, "POST", &roster_path, Call::default(), body.clone()).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        send(&app, "POST", &roster_path, Call { founder: true, ..Call::default() }, body.clone()).await.0,
        StatusCode::CREATED
    );
    assert_eq!(
        send(&app, "POST", &roster_path, Call { founder: true, ..Call::default() }, body).await.0,
        StatusCode::CONFLICT
    );

    // A stream: made with its token hashes, written with the write token, read with the read token.
    let (stream, key) = (&StreamId::generate(), &StreamKey::generate());
    let stream_path = path(&format!("streams/{stream}"));
    let me = || Call { keys: Some(&phone), ..Call::default() };
    assert_eq!(
        send(&app, "PUT", &stream_path, Call::default(), tokens(key, stream, 0)).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(send(&app, "PUT", &stream_path, me(), tokens(key, stream, 0)).await.0, StatusCode::CREATED);
    assert_eq!(send(&app, "PUT", &stream_path, me(), tokens(key, stream, 0)).await.0, StatusCode::CONFLICT);

    let writer = Writer { domain: D, space: &space(), keys: &phone, at: 0, previous: None };
    let mut clock = Clock::new("alice-phone".parse().unwrap());
    let event = Event::new(clock.now(1_800_000_000_000), 1, None, &json!({"kind": "hello"})).unwrap();
    let record = StreamRecord::event(&writer, stream, 0, key, &event);
    let records_path = path(&format!("streams/{stream}/records"));
    let write = key.token_text(D, Token::Write, stream, 0);
    let read = key.token_text(D, Token::Read, stream, 0);
    let with = |read: Option<&str>, write: Option<&str>| Call {
        keys: Some(&phone),
        read: read.map(str::to_owned),
        write: write.map(str::to_owned),
        ..Call::default()
    };
    let body = to_root(&record).unwrap();
    assert_eq!(send(&app, "POST", &records_path, me(), body.clone()).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, "POST", &records_path, with(None, Some(&read)), body.clone()).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, "POST", &records_path, with(None, Some(&write)), body.clone()).await.0, StatusCode::CREATED);
    assert_eq!(send(&app, "POST", &records_path, with(None, Some(&write)), body).await.0, StatusCode::OK);
    let list = format!("{records_path}?after=0");
    assert_eq!(send(&app, "GET", &list, me(), vec![]).await.0, StatusCode::FORBIDDEN);
    let (status, answer) = send(&app, "GET", &list, with(Some(&read), None), vec![]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&answer)["records"][0]["record"]["id"], json!(record.id));

    // A new generation needs the write token of the last one; a reader of generation 0 sees that it came, no more.
    let next = StreamKey::generate();
    let generations = path(&format!("streams/{stream}/generations"));
    assert_eq!(
        send(&app, "POST", &generations, with(None, Some(&read)), tokens(&next, stream, 1)).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(&app, "POST", &generations, with(None, Some(&write)), tokens(&next, stream, 1)).await.0,
        StatusCode::CREATED
    );
    let new_write = next.token_text(D, Token::Write, stream, 1);
    let new_read = next.token_text(D, Token::Read, stream, 1);
    let generation = StreamRecord::generation(&writer, stream, 1, &next, key);
    let event = Event::new(clock.now(1_800_000_000_001), 2, None, &json!({"kind": "later"})).unwrap();
    let later = StreamRecord::event(&writer, stream, 1, &next, &event);
    for record in [&generation, &later] {
        assert_eq!(
            send(&app, "POST", &records_path, with(None, Some(&new_write)), to_root(record).unwrap()).await.0,
            StatusCode::CREATED
        );
    }
    // What generation 0's key still writes: nothing – not a record of its own generation, not one that says it is of
    // the new one, not an original. Whoever was to lose the stream holds that key.
    let event = Event::new(clock.now(1_800_000_000_002), 3, None, &json!({"kind": "too_late"})).unwrap();
    for (generation, token) in [(0, &write), (1, &write), (0, &new_write)] {
        let key = if generation == 0 { key } else { &next };
        let record = StreamRecord::event(&writer, stream, generation, key, &event);
        assert_eq!(
            send(&app, "POST", &records_path, with(None, Some(token)), to_root(&record).unwrap()).await.0,
            StatusCode::FORBIDDEN,
            "generation {generation}"
        );
    }
    let sealed = key.seal_original(D, stream, b"too late");
    let original = path(&format!("streams/{stream}/originals/{}", Sha256Hash::of(&sealed)));
    assert_eq!(send(&app, "PUT", &original, with(None, Some(&write)), sealed).await.0, StatusCode::FORBIDDEN);
    // A request's signature is of its body and its tokens: neither serves with another.
    let record = StreamRecord::event(&writer, stream, 1, &next, &event);
    let changed = Call { signed: Some(b"{}".to_vec()), ..with(None, Some(&new_write)) };
    assert_eq!(send(&app, "POST", &records_path, changed, to_root(&record).unwrap()).await.0, StatusCode::UNAUTHORIZED);

    // The space stream is the roster's: a generation of it is registered by who made it there, not with a token.
    let space_generations = path(&format!("streams/{}/generations", founding.space_stream));
    let space_path = path(&format!("streams/{}", founding.space_stream));
    let space_key = &founding.space_key;
    assert_eq!(
        send(&app, "PUT", &space_path, me(), tokens(space_key, &founding.space_stream, 0)).await.0,
        StatusCode::CREATED
    );
    let space_write = space_key.token_text(D, Token::Write, &founding.space_stream, 0);
    assert_eq!(
        send(
            &app,
            "POST",
            &space_generations,
            with(None, Some(&space_write)),
            tokens(&next, &founding.space_stream, 1)
        )
        .await
        .0,
        StatusCode::FORBIDDEN,
        "no generation 1 in the roster"
    );

    let old = json(&send(&app, "GET", &list, with(Some(&read), None), vec![]).await.1);
    assert_eq!(old["records"].as_array().unwrap().len(), 2, "{old}");
    let new = json(&send(&app, "GET", &list, with(Some(&new_read), None), vec![]).await.1);
    assert_eq!(new["records"].as_array().unwrap().len(), 3);

    // Following several streams at once.
    let follow = serde_json::to_vec(&json!([{ "stream": stream, "after": 1, "read": new_read },
        { "stream": StreamId::generate(), "after": 0, "read": new_read }]))
    .unwrap();
    let answer = json(&send(&app, "POST", &path("follow"), me(), follow).await.1);
    assert_eq!(answer["streams"][stream.as_str()]["records"].as_array().unwrap().len(), 2, "{answer}");

    // Originals by their hash, read with a read token.
    let sealed = next.seal_original(D, stream, &vec![7u8; 100_000]);
    let hash = Sha256Hash::of(&sealed);
    let original = path(&format!("streams/{stream}/originals/{hash}"));
    assert_eq!(
        send(&app, "PUT", &original, with(None, Some(&new_write)), b"other".to_vec()).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(send(&app, "PUT", &original, with(None, Some(&new_write)), sealed.clone()).await.0, StatusCode::CREATED);
    let (status, bytes) = send(&app, "GET", &original, with(Some(&read), None), vec![]).await;
    assert_eq!((status, bytes == sealed), (StatusCode::OK, true));
}

on_each!(a_refusal_says_why_in_a_code);
async fn a_refusal_says_why_in_a_code(app: Router) {
    let phone = HybridKeys::generate(D);
    let founding = found(D, &space(), &phone, "alice-phone".parse().unwrap(), None, None).unwrap();
    let founder = Call { founder: true, ..Call::default() };
    send(&app, "POST", &path("roster"), founder, to_root(&founding.record).unwrap()).await;
    let (stream, key, next) = (StreamId::generate(), StreamKey::generate(), StreamKey::generate());
    let me = || Call { keys: Some(&phone), ..Call::default() };
    let with = |write: String| Call { write: Some(write), ..me() };
    let write = key.token_text(D, Token::Write, &stream, 0);
    let made = path(&format!("streams/{stream}"));
    assert_eq!(send(&app, "PUT", &made, me(), tokens(&key, &stream, 0)).await.0, 201);
    let generations = format!("{made}/generations");
    assert_eq!(send(&app, "POST", &generations, with(write.clone()), tokens(&next, &stream, 1)).await.0, 201);

    let refused = async |method: &str, path: &str, call: Call<'_>, body: Vec<u8>, status: u16| {
        let (answered, body) = send(&app, method, path, call, body).await;
        let answer = json(&body);
        assert_eq!(answered, status, "{answer}");
        assert!(answer["error"].is_string(), "{answer}");
        answer
    };
    // Whose key the space does not know, whose clock is wrong – with either –, and what was changed on its way.
    let (roster, stranger) = (path("roster?after=-1"), HybridKeys::generate(D));
    let call = Call { keys: Some(&stranger), ..Call::default() };
    assert_eq!(refused("GET", &roster, call, vec![], 401).await["code"], "removed");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    for (keys, off) in [(&phone, 3600), (&phone, -3600), (&stranger, 3600)] {
        let answer = refused("GET", &roster, Call { keys: Some(keys), off, ..Call::default() }, vec![], 401).await;
        assert_eq!(answer["code"], "clock", "{answer}");
        assert!(answer["now"].as_u64().unwrap().abs_diff(now) < 60, "{answer}");
    }
    let changed = Call { signed: Some(b"other".to_vec()), ..me() };
    assert!(refused("GET", &roster, changed, vec![], 401).await["code"].is_null());

    // The key of the generation before, one of no generation, and none.
    let sealed = next.seal_original(D, &stream, b"late");
    let original = format!("{made}/originals/{}", Sha256Hash::of(&sealed));
    let answer = refused("PUT", &original, with(write), sealed.clone(), 403).await;
    assert_eq!((&answer["code"], &answer["latest"]), (&json!("generation"), &json!(1)), "{answer}");
    let foreign = StreamKey::generate().token_text(D, Token::Write, &stream, 0);
    for call in [with(foreign), me()] {
        let answer = refused("PUT", &original, call, sealed.clone(), 403).await;
        assert_eq!((&answer["code"], &answer["latest"]), (&json!("generation"), &Value::Null), "{answer}");
    }
    let follow = json!([{ "stream": stream, "after": 0, "read": "AAAA" }]);
    let answer = json(&send(&app, "POST", &path("follow"), me(), serde_json::to_vec(&follow).unwrap()).await.1);
    assert_eq!(answer["streams"][stream.as_str()]["code"], "generation", "{answer}");

    // What nobody may, and what is too large for any relay.
    let person = path(&format!("streams/{}", StreamId::of_person(D, &space(), &founding.person)));
    let answer = refused("PUT", &person, me(), tokens(&key, &stream, 0), 403).await;
    assert_eq!(answer["code"], "not_allowed");
    let answer = refused("PUT", &original, me(), vec![0; kernoid_relay::MAX_BODY + 1], 413).await;
    assert_eq!(answer["code"], "too_large");
    assert!(answer["error"].as_str().unwrap().contains("length limit"), "{answer}");
    // A record its table never takes: refused as such, not as a relay that fails.
    let writer = Writer { domain: D, space: &space(), keys: &phone, at: 0, previous: None };
    let text = "x".repeat(2 * 1024 * 1024);
    let mut clock = Clock::new("alice-phone".parse().unwrap());
    let event = Event::new(clock.now(1_800_000_000_000), 1, None, &json!({"kind": "note", "text": text})).unwrap();
    let record = to_root(&StreamRecord::event(&writer, &stream, 1, &next, &event)).unwrap();
    let write = next.token_text(D, Token::Write, &stream, 1);
    let answer = refused("POST", &format!("{made}/records"), with(write), record, 413).await;
    assert_eq!(answer["code"], "too_large", "{answer}");
}

on_each!(a_removed_device_gets_nothing_and_sealed_links_need_no_token);
async fn a_removed_device_gets_nothing_and_sealed_links_need_no_token(app: Router) {
    let phone = HybridKeys::generate(D);
    let founding = found(D, &space(), &phone, "alice-phone".parse().unwrap(), None, None).unwrap();
    let mut roster = kernoid_crypt::stream::Roster::new(D, space());
    roster.apply(founding.record.clone()).unwrap();
    let roster_path = path("roster");
    send(&app, "POST", &roster_path, Call { founder: true, ..Call::default() }, to_root(&founding.record).unwrap())
        .await;

    // Alice's laptop joins her person.
    let laptop = HybridKeys::generate(D);
    let laptop_device =
        Device::new(&laptop, founding.person.clone(), "alice-laptop".parse().unwrap(), None).with(&[Permission::Write]);
    let seals = person_key(D, &space(), &founding.person, 0, &founding.person_seed, None, &[&laptop_device]).unwrap();
    let record = roster
        .next(RosterRecord {
            add_devices: vec![laptop_device.clone()],
            person_keys: vec![seals],
            ..RosterRecord::blank(&space())
        })
        .sign(&laptop);
    // The laptop is no device yet: it cannot sign the request.
    let call = |keys| Call { keys: Some(keys), ..Call::default() };
    assert_eq!(
        send(&app, "POST", &roster_path, call(&laptop), to_root(&record).unwrap()).await.0,
        StatusCode::UNAUTHORIZED
    );
    let record = roster
        .next(RosterRecord {
            add_devices: vec![laptop_device.clone()],
            person_keys: record.person_keys.clone(),
            ..RosterRecord::blank(&space())
        })
        .sign(&phone);
    assert_eq!(send(&app, "POST", &roster_path, call(&phone), to_root(&record).unwrap()).await.0, StatusCode::CREATED);
    roster.apply(record).unwrap();

    // Alice's person stream is an inbox: the laptop seals a link to her into it without the stream's write token.
    let person_stream = StreamId::of_person(D, &space(), &founding.person);
    let stream_key = StreamKey::of_person(D, &founding.person, &founding.person_seed);
    let stream_path = path(&format!("streams/{person_stream}"));
    // The roster made it, from the hashes Alice's key names there: nobody makes a person's stream by hand.
    assert_eq!(
        send(&app, "PUT", &stream_path, call(&phone), tokens(&stream_key, &person_stream, 0)).await.0,
        StatusCode::FORBIDDEN
    );
    let writer = Writer { domain: D, space: &space(), keys: &laptop, at: 1, previous: None };
    let body = LinkBody { stream: StreamId::generate(), generation: 0, key: Bytes(vec![1; 32]) };
    let alice = roster.person_key(&founding.person).unwrap().clone();
    let sealed = StreamRecord::sealed_link(&writer, &person_stream, &alice, &body).unwrap();
    let records_path = path(&format!("streams/{person_stream}/records"));
    assert_eq!(
        send(&app, "POST", &records_path, call(&laptop), to_root(&sealed).unwrap()).await.0,
        StatusCode::CREATED
    );
    // An event needs the token there too.
    let event = StreamRecord::link(&writer, &person_stream, 0, &stream_key, &body);
    assert_eq!(
        send(&app, "POST", &records_path, call(&laptop), to_root(&event).unwrap()).await.0,
        StatusCode::FORBIDDEN
    );

    // The laptop is removed: at once it reads nothing, with any token.
    let new_seed = kernoid_base::random::<32>();
    let phone_device = roster.device(&phone.verifying().id()).unwrap().clone();
    let rotated =
        person_key(D, &space(), &founding.person, 1, &new_seed, Some(&founding.person_seed), &[&phone_device]).unwrap();
    let removal = roster
        .next(RosterRecord {
            remove_devices: vec![laptop_device.id],
            person_keys: vec![rotated],
            ..RosterRecord::blank(&space())
        })
        .sign(&phone);
    assert_eq!(send(&app, "POST", &roster_path, call(&phone), to_root(&removal).unwrap()).await.0, StatusCode::CREATED);
    let read = stream_key.token_text(D, Token::Read, &person_stream, 0);
    let list = format!("{records_path}?after=0");
    let laptop_call = Call { keys: Some(&laptop), read: Some(read.clone()), ..Call::default() };
    assert_eq!(send(&app, "GET", &list, laptop_call, vec![]).await.0, StatusCode::UNAUTHORIZED);
    let phone_call = Call { keys: Some(&phone), read: Some(read), ..Call::default() };
    assert_eq!(send(&app, "GET", &list, phone_call, vec![]).await.0, StatusCode::OK);

    // A person's stream is the roster's: nobody purges it, with whatever token.
    let write = StreamKey::of_person(D, &founding.person, &new_seed).token_text(D, Token::Write, &person_stream, 1);
    let purge = Call { keys: Some(&phone), write: Some(write), ..Call::default() };
    assert_eq!(send(&app, "DELETE", &stream_path, purge, vec![]).await.0, StatusCode::FORBIDDEN);
}

on_each!(another_persons_inbox_is_not_taken);
async fn another_persons_inbox_is_not_taken(app: Router) {
    let phone = HybridKeys::generate(D);
    let founding = found(D, &space(), &phone, "alice-phone".parse().unwrap(), None, None).unwrap();
    let mut roster = kernoid_crypt::stream::Roster::new(D, space());
    roster.apply(founding.record.clone()).unwrap();
    let roster_path = path("roster");
    send(&app, "POST", &roster_path, Call { founder: true, ..Call::default() }, to_root(&founding.record).unwrap())
        .await;

    // Bob comes in as a person of his own.
    let laptop = HybridKeys::generate(D);
    let bob = kernoid_crypt::stream::PersonId::generate();
    let laptop_device =
        Device::new(&laptop, bob.clone(), "bob-laptop".parse().unwrap(), None).with(&[Permission::Write]);
    let bob_seed = kernoid_base::random::<32>();
    let bob_key = person_key(D, &space(), &bob, 0, &bob_seed, None, &[&laptop_device]).unwrap();
    let link =
        kernoid_crypt::stream::link_to_person(D, &space(), &founding.space_stream, 0, &founding.space_key, &bob_key)
            .unwrap();
    let record = roster
        .next(RosterRecord {
            add_persons: vec![kernoid_crypt::stream::Person { id: bob.clone(), name: None }],
            add_devices: vec![laptop_device],
            person_keys: vec![bob_key],
            space_links: Some(kernoid_crypt::stream::SpaceLinks {
                generation: 0,
                read: None,
                links: vec![link],
                previous: None,
                previous_generation: None,
            }),
            ..RosterRecord::blank(&space())
        })
        .sign(&phone);
    let call = |keys| Call { keys: Some(keys), ..Call::default() };
    assert_eq!(send(&app, "POST", &roster_path, call(&phone), to_root(&record).unwrap()).await.0, StatusCode::CREATED);

    // Alice's phone may write, but not make Bob's stream – nor may Bob's own device: the roster made it when it
    // took Bob in, under the tokens of the key he brought.
    let bobs = StreamId::of_person(D, &space(), &bob);
    let mine = StreamKey::generate();
    let bobs_path = path(&format!("streams/{bobs}"));
    for keys in [&phone, &laptop] {
        assert_eq!(send(&app, "PUT", &bobs_path, call(keys), tokens(&mine, &bobs, 0)).await.0, StatusCode::FORBIDDEN);
    }
    let key = StreamKey::of_person(D, &bob, &bob_seed);
    let list = format!("{bobs_path}/records?after=0");
    let read = |key: &StreamKey| Call {
        keys: Some(&laptop),
        read: Some(key.token_text(D, Token::Read, &bobs, 0)),
        ..Call::default()
    };
    assert_eq!(send(&app, "GET", &list, read(&mine), vec![]).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, "GET", &list, read(&key), vec![]).await.0, StatusCode::OK);
    // The roster is for the space's devices.
    assert_eq!(send(&app, "GET", &roster_path, Call::default(), vec![]).await.0, StatusCode::UNAUTHORIZED);
    let stranger = HybridKeys::generate(D);
    assert_eq!(send(&app, "GET", &roster_path, call(&stranger), vec![]).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, "GET", &roster_path, call(&laptop), vec![]).await.0, StatusCode::OK);
}

/// Many writers at once against a pool of two connections: nothing may wait for a second connection while it holds
/// a transaction (all would wait for each other until the pool gives up), and the locks of a space and its streams
/// are taken in one order (else PostgreSQL ends one writer as a deadlock). `scripts/client-check.sh` met both under
/// load: requests failing after the pool's 30 seconds, transactions ended by `idle_in_transaction_session_timeout`.
mod many_writers_share_a_small_pool {
    #[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
    async fn in_kernoid(pool: sqlx::PgPool) {
        super::many_writers(super::setup(&super::small(&pool).await).await).await;
    }

    #[sqlx::test(migrations = false)]
    async fn alone_in_postgresql(pool: sqlx::PgPool) {
        super::common::made(pool.clone().into()).await;
        super::many_writers(super::alone(super::small(&pool).await.into())).await;
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test(flavor = "multi_thread")]
    async fn alone_in_sqlite() {
        super::many_writers(super::alone(super::common::file().await)).await;
    }

    /// One connection for everything: who asks for a second within a transaction waits for ever.
    #[cfg(feature = "sqlite")]
    #[tokio::test(flavor = "multi_thread")]
    async fn alone_in_memory() {
        let db = kernoid_relay::kernoid_db::sqlite::SqliteDb::in_memory().await.unwrap();
        super::many_writers(super::alone(super::common::made(db.into()).await)).await;
    }
}

async fn small(pool: &PgPool) -> PgPool {
    use std::time::Duration;

    let options = (*pool.connect_options()).clone().options([("idle_in_transaction_session_timeout", "2000")]);
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        // Long enough for a slow machine to serve everyone in turn; who waits for each other gets an error.
        .acquire_timeout(Duration::from_secs(30))
        .connect_with(options)
        .await
        .unwrap()
}

async fn many_writers(app: Router) {
    use std::time::{Duration, Instant};
    use tokio::task::JoinSet;

    let phone = Arc::new(HybridKeys::generate(D));
    let founding = found(D, &space(), &phone, "alice-phone".parse().unwrap(), None, None).unwrap();
    let mut roster = kernoid_crypt::stream::Roster::new(D, space());
    roster.apply(founding.record.clone()).unwrap();
    let roster_path = path("roster");
    let call = |keys| Call { keys: Some(keys), ..Call::default() };
    assert_eq!(
        send(&app, "POST", &roster_path, Call { founder: true, ..Call::default() }, to_root(&founding.record).unwrap())
            .await
            .0,
        StatusCode::CREATED
    );
    let (stream, key) = (StreamId::generate(), StreamKey::generate());
    assert_eq!(
        send(&app, "PUT", &path(&format!("streams/{stream}")), call(&phone), tokens(&key, &stream, 0)).await.0,
        StatusCode::CREATED
    );

    // The roster record everyone sends at once: Alice's person key rotated – new tokens for her inbox, written while
    // others seal into it.
    let phone_device = roster.device(&phone.verifying().id()).unwrap().clone();
    let new_seed = kernoid_base::random::<32>();
    let rotated =
        person_key(D, &space(), &founding.person, 1, &new_seed, Some(&founding.person_seed), &[&phone_device]).unwrap();
    let rotation = to_root(
        &roster.next(RosterRecord { person_keys: vec![rotated], ..RosterRecord::blank(&space()) }).sign(&phone),
    )
    .unwrap();
    let alice = roster.person_key(&founding.person).unwrap().clone();
    let inbox = StreamId::of_person(D, &space(), &founding.person);
    let writer = Writer { domain: D, space: &space(), keys: &phone, at: 0, previous: None };
    let mut clock = Clock::new("alice-phone".parse().unwrap());
    let write = key.token_text(D, Token::Write, &stream, 0);

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum What {
        Roster,
        Record,
        Sealed,
        Stream,
    }
    let mut calls = Vec::new();
    for round in 0..6u64 {
        calls.push((What::Roster, "POST", roster_path.clone(), None, rotation.clone()));
        for n in 0..2u64 {
            let event = Event::new(
                clock.now(1_800_000_000_000 + round * 2 + n),
                round * 2 + n + 1,
                None,
                &json!({"kind": "n"}),
            )
            .unwrap();
            let record = StreamRecord::event(&writer, &stream, 0, &key, &event);
            let records = path(&format!("streams/{stream}/records"));
            calls.push((What::Record, "POST", records, Some(write.clone()), to_root(&record).unwrap()));
        }
        let body = LinkBody { stream: StreamId::generate(), generation: 0, key: Bytes(vec![round as u8; 32]) };
        let sealed = StreamRecord::sealed_link(&writer, &inbox, &alice, &body).unwrap();
        calls.push((What::Sealed, "POST", path(&format!("streams/{inbox}/records")), None, to_root(&sealed).unwrap()));
        let (other, other_key) = (StreamId::generate(), StreamKey::generate());
        calls.push((What::Stream, "PUT", path(&format!("streams/{other}")), None, tokens(&other_key, &other, 0)));
    }

    let started = Instant::now();
    let mut tasks = JoinSet::new();
    for (what, method, path, write, body) in calls {
        let (app, phone) = (app.clone(), phone.clone());
        tasks.spawn(async move {
            let call = Call { keys: Some(&phone), write, ..Call::default() };
            (what, send(&app, method, &path, call, body).await)
        });
    }
    let mut answers = Vec::new();
    while let Some(answer) = tasks.join_next().await {
        let (what, (status, body)) = answer.unwrap();
        answers.push((what, status, String::from_utf8_lossy(&body).into_owned()));
    }
    let elapsed = started.elapsed();
    for (what, status, body) in &answers {
        let expected: &[StatusCode] = match what {
            What::Roster => &[StatusCode::CREATED, StatusCode::CONFLICT],
            _ => &[StatusCode::CREATED],
        };
        assert!(expected.contains(status), "{what:?}: {status} {body}");
    }
    let created = |w| answers.iter().filter(|(what, status, _)| *what == w && *status == StatusCode::CREATED).count();
    assert_eq!(created(What::Roster), 1, "one roster record is the next");
    assert_eq!((created(What::Record), created(What::Sealed), created(What::Stream)), (12, 6, 6));
    assert!(elapsed < Duration::from_secs(30), "the writers waited {elapsed:?}");

    // The records got the positions 1 to 12, each once.
    let read = key.token_text(D, Token::Read, &stream, 0);
    let list = path(&format!("streams/{stream}/records?after=0"));
    let call = Call { keys: Some(&phone), read: Some(read), ..Call::default() };
    let answer = json(&send(&app, "GET", &list, call, vec![]).await.1);
    let positions: Vec<i64> =
        answer["records"].as_array().unwrap().iter().map(|r| r["position"].as_i64().unwrap()).collect();
    assert_eq!(positions, (1..=12).collect::<Vec<_>>());
}

/// The deadlock the old lock order allowed, made to happen: a rotation of Alice's person key (a roster record – the
/// space's row, then new token hashes for her inbox, which refer to the inbox's row) against a link sealed into that
/// inbox (a record – the inbox's row, then the space's). Before every writer took the space's row first
/// (`lock_space`), the record locked the inbox and then updated the space, the roster the other way round: PostgreSQL
/// found the cycle and ended one of them (500). A transaction of the test's own holds both at the right moment – an
/// uncommitted token row of the next generation: the roster waits for it with the space locked, the record waits
/// behind it for the inbox – and lets go once both wait.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_rotation_and_a_sealed_link_do_not_deadlock(pool: PgPool) {
    use std::time::{Duration, Instant};

    let app = setup(&pool).await;
    let space_id = space();
    let phone = Arc::new(HybridKeys::generate(D));
    let founding = found(D, &space(), &phone, "alice-phone".parse().unwrap(), None, None).unwrap();
    let mut roster = kernoid_crypt::stream::Roster::new(D, space());
    roster.apply(founding.record.clone()).unwrap();
    let roster_path = path("roster");
    assert_eq!(
        send(&app, "POST", &roster_path, Call { founder: true, ..Call::default() }, to_root(&founding.record).unwrap())
            .await
            .0,
        StatusCode::CREATED
    );
    let phone_device = roster.device(&phone.verifying().id()).unwrap().clone();
    let new_seed = kernoid_base::random::<32>();
    let rotated =
        person_key(D, &space(), &founding.person, 1, &new_seed, Some(&founding.person_seed), &[&phone_device]).unwrap();
    let rotation = to_root(
        &roster.next(RosterRecord { person_keys: vec![rotated], ..RosterRecord::blank(&space()) }).sign(&phone),
    )
    .unwrap();
    let alice = roster.person_key(&founding.person).unwrap().clone();
    let inbox = StreamId::of_person(D, &space(), &founding.person);
    let writer = Writer { domain: D, space: &space(), keys: &phone, at: 0, previous: None };
    let body = LinkBody { stream: StreamId::generate(), generation: 0, key: Bytes(vec![3; 32]) };
    let sealed = to_root(&StreamRecord::sealed_link(&writer, &inbox, &alice, &body).unwrap()).unwrap();

    // How many of this test's connections wait for a lock (each test has a database of its own).
    let waiting = || async {
        sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM pg_stat_activity
               WHERE datname = current_database() AND wait_event_type = 'Lock'"#
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let until_waiting = |count: i64| async move {
        let started = Instant::now();
        while waiting().await < count {
            assert!(started.elapsed() < Duration::from_secs(10), "{count} writers never waited");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };

    // The barrier: generation 1 of the inbox's tokens, not committed.
    let mut barrier = pool.begin().await.unwrap();
    sqlx::query!(
        "INSERT INTO relay_stream_tokens (space, stream, generation, read_hash, write_hash) VALUES ($1, $2, 1, $3, $3)",
        space_id.as_str(),
        inbox.as_str(),
        &[0u8; 32][..],
    )
    .execute(&mut *barrier)
    .await
    .unwrap();

    let send_with = |path: String, body: Vec<u8>| {
        let (app, phone) = (app.clone(), phone.clone());
        tokio::spawn(async move {
            let call = Call { keys: Some(&phone), ..Call::default() };
            send(&app, "POST", &path, call, body).await
        })
    };
    // The rotation holds the space and waits for the barrier's token row.
    let rotating = send_with(roster_path.clone(), rotation);
    until_waiting(1).await;
    // The sealed link waits too – for the space now; for the inbox's row before.
    let sealing = send_with(path(&format!("streams/{inbox}/records")), sealed);
    until_waiting(2).await;
    barrier.rollback().await.unwrap();

    let in_time = Duration::from_secs(30);
    let (rotated, sealed) = (
        tokio::time::timeout(in_time, rotating).await.unwrap().unwrap(),
        tokio::time::timeout(in_time, sealing).await.unwrap().unwrap(),
    );
    let text = |answer: &(StatusCode, Vec<u8>)| format!("{} {}", answer.0, String::from_utf8_lossy(&answer.1));
    assert_eq!(rotated.0, StatusCode::CREATED, "the rotation: {}", text(&rotated));
    assert_eq!(sealed.0, StatusCode::CREATED, "the sealed link: {}", text(&sealed));
    // Both are there: the inbox has the link, and its tokens are the new generation's.
    let generations = sqlx::query_scalar!(
        "SELECT generation FROM relay_stream_tokens WHERE space = $1 AND stream = $2 ORDER BY generation",
        space_id.as_str(),
        inbox.as_str(),
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(generations, [0, 1]);
    let records = sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!" FROM relay_stream_records WHERE space = $1 AND stream = $2"#,
        space_id.as_str(),
        inbox.as_str(),
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(records, 1);
}

/// A space founded with one stream in it, and what writes into it.
struct Written {
    app: Router,
    phone: Arc<HybridKeys>,
    person_seed: [u8; 32],
    roster: kernoid_crypt::stream::Roster,
    stream: StreamId,
    key: StreamKey,
}

impl Written {
    async fn new(app: Router) -> Self {
        let phone = Arc::new(HybridKeys::generate(D));
        let founding = found(D, &space(), &phone, "alice-phone".parse().unwrap(), None, None).unwrap();
        let mut roster = kernoid_crypt::stream::Roster::new(D, space());
        roster.apply(founding.record.clone()).unwrap();
        let founder = Call { founder: true, ..Call::default() };
        let founded = send(&app, "POST", &path("roster"), founder, to_root(&founding.record).unwrap()).await;
        assert_eq!(founded.0, StatusCode::CREATED);
        let (stream, key) = (StreamId::generate(), StreamKey::generate());
        let written = Written { app, phone, person_seed: founding.person_seed, roster, stream, key };
        let made = written.make(&written.stream).await;
        assert_eq!(made.0, StatusCode::CREATED);
        written
    }

    async fn make(&self, stream: &StreamId) -> (StatusCode, Vec<u8>) {
        let call = Call { keys: Some(&self.phone), ..Call::default() };
        send(&self.app, "PUT", &path(&format!("streams/{stream}")), call, tokens(&self.key, stream, 0)).await
    }

    /// Writes into the stream with the write token of its first generation.
    async fn write(&self, method: &str, what: &str, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
        let write = Some(self.key.token_text(D, Token::Write, &self.stream, 0));
        let call = Call { keys: Some(&self.phone), write, ..Call::default() };
        send(&self.app, method, &path(&format!("streams/{}{what}", self.stream)), call, body).await
    }

    fn record(&self, text: &str) -> Vec<u8> {
        let writer = Writer { domain: D, space: &space(), keys: &self.phone, at: 0, previous: None };
        let mut clock = Clock::new("alice-phone".parse().unwrap());
        let event = Event::new(clock.now(1_800_000_000_000), 1, None, &json!({"kind": "note", "text": text})).unwrap();
        to_root(&StreamRecord::event(&writer, &self.stream, 0, &self.key, &event)).unwrap()
    }
}

on_each!(an_answer_holds_no_more_than_its_share);
async fn an_answer_holds_no_more_than_its_share(app: Router) {
    let written = Written::new(app).await;
    let text = "x".repeat(1_400_000);
    for number in 0..40 {
        let added = written.write("POST", "/records", written.record(&format!("{number}{text}"))).await;
        assert_eq!(added.0, StatusCode::CREATED, "{number}");
    }
    // Two streams, the first of them named twice: about 75 MiB of records, and a little more.
    let other = StreamId::generate();
    assert_eq!(written.make(&other).await.0, StatusCode::CREATED);
    let mut after = 0;
    let mut found = Vec::new();
    let mut answers = 0;
    loop {
        let asked = |stream: &StreamId, after: i64| {
            json!({ "stream": stream, "after": after,
                "read": written.key.token_text(D, Token::Read, stream, 0) })
        };
        let body = json!([asked(&written.stream, 0), asked(&written.stream, after), asked(&other, 0)]);
        let call = Call { keys: Some(&written.phone), ..Call::default() };
        let answer = send(&written.app, "POST", &path("follow"), call, serde_json::to_vec(&body).unwrap()).await;
        assert_eq!(answer.0, StatusCode::OK);
        assert!(answer.1.len() < 70 * 1024 * 1024, "{}", answer.1.len());
        let answer = json(&answer.1);
        assert!(answer["streams"][other.as_str()]["error"].is_null());
        let part = &answer["streams"][written.stream.as_str()];
        for item in part["records"].as_array().unwrap() {
            after = item["position"].as_i64().unwrap();
            found.push(after);
        }
        answers += 1;
        if part["more"] == false {
            break;
        }
    }
    assert_eq!(found, (1..=40).collect::<Vec<i64>>());
    assert_eq!(answers, 2);
    // The same for one stream.
    let call = Call {
        keys: Some(&written.phone),
        read: Some(written.key.token_text(D, Token::Read, &written.stream, 0)),
        ..Call::default()
    };
    let list = path(&format!("streams/{}/records?after=0", written.stream));
    let answer = send(&written.app, "GET", &list, call, vec![]).await.1;
    assert!(answer.len() < 70 * 1024 * 1024, "{}", answer.len());
    assert_eq!(json(&answer)["more"], true);
}

/// What a tenant's spaces take counts whatever is kept, and is limited in the transaction that adds it.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_tenant_s_quota_is_for_all_that_is_kept(pool: PgPool) {
    let (app, relay, founder) = relay(&pool, &pool).await;
    let written = Written::new(app).await;
    let used = async || relay.used(founder.tenant).await.unwrap();
    let before = used().await;
    assert!(before > 1000, "the roster and a stream: {before}");
    assert_eq!(written.write("POST", "/generations", tokens(&written.key, &written.stream, 1)).await.0, 201);
    assert!(used().await > before);
    sqlx::query!("UPDATE tenants SET relay_quota = 230000 WHERE id = $1", founder.tenant).execute(&pool).await.unwrap();
    let mut streams = 0;
    let refused = loop {
        let made = written.make(&StreamId::generate()).await;
        if made.0 != StatusCode::CREATED {
            break made;
        }
        streams += 1;
        assert!(streams < 1000);
    };
    assert_eq!(refused.0, StatusCode::PAYLOAD_TOO_LARGE);
    let answer = json(&refused.1);
    assert!(answer["error"].as_str().unwrap().contains("quota") && answer["code"] == "full", "{answer}");
    assert!(used().await <= 230_000);
    // The roster still goes on: somebody can be removed.
    let record = written.roster.next(RosterRecord::blank(&space())).sign(&written.phone);
    let call = Call { keys: Some(&written.phone), ..Call::default() };
    let went_on = send(&written.app, "POST", &path("roster"), call, to_root(&record).unwrap()).await;
    assert_eq!(went_on.0, StatusCode::CREATED, "{}", String::from_utf8_lossy(&went_on.1));
}

/// A writer waits for the space while another one moves the stream on: it is not taken for what it was when it asked.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_writer_is_checked_once_it_has_the_space(pool: PgPool) {
    use std::time::{Duration, Instant};
    let written = Arc::new(Written::new(setup(&pool).await).await);
    let sealed = written.key.seal_original(D, &written.stream, b"an original");
    let original = format!("/originals/{}", Sha256Hash::of(&sealed));

    // Someone holds the space, and makes a new generation meanwhile.
    let space = space();
    let mut other = pool.begin().await.unwrap();
    sqlx::query!("SELECT space FROM relay_spaces FOR UPDATE").fetch_all(&mut *other).await.unwrap();
    // On a connection of its own: the writers take the pool's.
    let mut watch = PgConnection::connect_with(&pool.connect_options()).await.unwrap();
    let writers: Vec<_> = [
        ("POST", "/records".to_owned(), written.record("too late")),
        ("PUT", original, sealed),
        ("POST", "/generations".to_owned(), tokens(&written.key, &written.stream, 1)),
        ("DELETE", String::new(), vec![]),
    ]
    .into_iter()
    .map(|(method, what, body)| {
        let written = written.clone();
        tokio::spawn(async move { written.write(method, &what, body).await })
    })
    .collect();
    let started = Instant::now();
    while sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!" FROM pg_stat_activity
               WHERE datname = current_database() AND wait_event_type = 'Lock'"#
    )
    .fetch_one(&mut watch)
    .await
    .unwrap()
        < 4
    {
        assert!(started.elapsed() < Duration::from_secs(20), "the writers never waited");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    sqlx::query!(
        "INSERT INTO relay_stream_tokens (space, stream, generation, read_hash, write_hash) VALUES ($1, $2, 1, $3, $3)",
        space.as_str(),
        written.stream.as_str(),
        &[0u8; 32][..],
    )
    .execute(&mut *other)
    .await
    .unwrap();
    other.commit().await.unwrap();
    let mut answers = Vec::new();
    for writer in writers {
        answers.push(tokio::time::timeout(Duration::from_secs(30), writer).await.unwrap().unwrap().0);
    }
    assert_eq!(answers, [403, 403, 409, 403]);
}

/// Whoever is removed while a request of theirs waits for the space writes nothing any more.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn who_was_removed_meanwhile_writes_nothing(pool: PgPool) {
    use std::time::{Duration, Instant};
    let written = Written::new(setup(&pool).await).await;
    // Alice's tablet, of her person.
    let tablet = Arc::new(HybridKeys::generate(D));
    let person = written.roster.persons().next().unwrap().id.clone();
    let device = Device::new(&tablet, person.clone(), "alice-tablet".parse().unwrap(), None).with(&[Permission::Write]);
    let seals = person_key(D, &space(), &person, 0, &written.person_seed, None, &[&device]).unwrap();
    let mut roster = written.roster.clone();
    let added = roster
        .next(RosterRecord {
            add_devices: vec![device.clone()],
            person_keys: vec![seals],
            ..RosterRecord::blank(&space())
        })
        .sign(&written.phone);
    roster.apply(added.clone()).unwrap();
    let post = |record: RosterRecord| {
        let call = Call { keys: Some(&written.phone), ..Call::default() };
        let (app, body) = (written.app.clone(), to_root(&record).unwrap());
        async move { send(&app, "POST", &path("roster"), call, body).await }
    };
    assert_eq!(post(added).await.0, StatusCode::CREATED);
    let phone = roster.device(&written.phone.verifying().id()).unwrap();
    let new_seed = kernoid_base::random::<32>();
    let rotated = person_key(D, &space(), &person, 1, &new_seed, Some(&written.person_seed), &[phone]).unwrap();
    let removed = roster
        .next(RosterRecord {
            remove_devices: vec![device.id],
            person_keys: vec![rotated],
            ..RosterRecord::blank(&space())
        })
        .sign(&written.phone);

    let mut other = pool.begin().await.unwrap();
    sqlx::query!("SELECT space FROM relay_spaces FOR UPDATE").fetch_all(&mut *other).await.unwrap();
    let waiting = async |count: i64| {
        let started = Instant::now();
        while sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM pg_stat_activity
               WHERE datname = current_database() AND wait_event_type = 'Lock'"#
        )
        .fetch_one(&pool)
        .await
        .unwrap()
            < count
        {
            assert!(started.elapsed() < Duration::from_secs(20), "{count} never waited");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    // The removal first, then the tablet's new stream: both were allowed when they asked, and wait in this order.
    let stream = StreamId::generate();
    let removing = post(removed);
    let writing = async {
        waiting(1).await;
        let (app, tablet, body) = (written.app.clone(), tablet.clone(), tokens(&written.key, &stream, 0));
        let target = path(&format!("streams/{stream}"));
        let writing = tokio::spawn(async move {
            send(&app, "PUT", &target, Call { keys: Some(&tablet), ..Call::default() }, body).await
        });
        waiting(2).await;
        other.commit().await.unwrap();
        writing.await.unwrap()
    };
    let (removed, wrote) = tokio::join!(removing, writing);
    assert_eq!(removed.0, StatusCode::CREATED, "{}", String::from_utf8_lossy(&removed.1));
    assert_eq!(wrote.0, StatusCode::UNAUTHORIZED, "{}", String::from_utf8_lossy(&wrote.1));
}

on_each!(a_purged_stream_is_gone_with_what_it_took);
async fn a_purged_stream_is_gone_with_what_it_took(app: Router) {
    let phone = HybridKeys::generate(D);
    let founding = found(D, &space(), &phone, "alice-phone".parse().unwrap(), None, None).unwrap();
    let founder = Call { founder: true, ..Call::default() };
    assert_eq!(
        send(&app, "POST", &path("roster"), founder, to_root(&founding.record).unwrap()).await.0,
        StatusCode::CREATED
    );
    let (stream, key) = (StreamId::generate(), StreamKey::generate());
    let stream_path = path(&format!("streams/{stream}"));
    let me = || Call { keys: Some(&phone), ..Call::default() };
    let made = send(&app, "PUT", &stream_path, me(), tokens(&key, &stream, 0)).await;
    assert_eq!(made.0, StatusCode::CREATED);
    let write = || Call { write: Some(key.token_text(D, Token::Write, &stream, 0)), ..me() };
    let read = || Call { read: Some(key.token_text(D, Token::Read, &stream, 0)), ..me() };
    // A small one and a large one, each sent twice.
    for length in [10, 100_000] {
        let sealed = key.seal_original(D, &stream, &vec![7u8; length]);
        let original = format!("{stream_path}/originals/{}", Sha256Hash::of(&sealed));
        for expected in [StatusCode::CREATED, StatusCode::OK] {
            assert_eq!(send(&app, "PUT", &original, write(), sealed.clone()).await.0, expected);
        }
        let (status, bytes) = send(&app, "GET", &original, read(), vec![]).await;
        assert_eq!((status, bytes == sealed), (StatusCode::OK, true));
    }
    let list = format!("{stream_path}/records?after=0");
    assert_eq!(send(&app, "GET", &list, read(), vec![]).await.0, StatusCode::OK);
    assert_eq!(send(&app, "DELETE", &stream_path, read(), vec![]).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, "DELETE", &stream_path, write(), vec![]).await.0, StatusCode::NO_CONTENT);
    assert_eq!(send(&app, "GET", &list, read(), vec![]).await.0, StatusCode::FORBIDDEN);
}

/// The role kernoid's migrations grant what a server needs is enough for all the relay does, and it has no more of a
/// stream than that: its tokens, records and originals are added and removed, never changed.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
#[allow(clippy::disallowed_methods, reason = "a role of the test and its grants")]
async fn the_runtime_role_is_enough(pool: PgPool) {
    const ROLE: &str = "kernoid_relay_test_runtime";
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
    // Its accounts are made by the owner of the database, all else by the role.
    let (app, relay, founder) = relay(&pool, &as_role).await;
    // The next part founds the space of the same identity: what notes that it was removed goes, which the role may not do.
    let remove = async || {
        assert!(relay.remove_space(founder.tenant, space().as_str()).await.unwrap());
        run("DELETE FROM relay_removed_spaces".into()).await.unwrap();
    };
    streams_are_read_and_written_with_their_tokens(app.clone()).await;
    remove().await;
    a_removed_device_gets_nothing_and_sealed_links_need_no_token(app.clone()).await;
    remove().await;
    a_purged_stream_is_gone_with_what_it_took(app.clone()).await;
    let roster = "SELECT sum(octet_length(canonical)) FROM relay_roster";
    let roster: i64 = sqlx::query_scalar(roster).fetch_one(&pool).await.unwrap();
    assert_eq!(relay.spaces(founder.tenant).await.unwrap()[0].bytes, roster, "nothing but the roster is left");
    remove().await;
    many_writers(app).await;
    run("INSERT INTO relay_space_removals (space) SELECT space FROM relay_spaces".into()).await.unwrap();
    // A hold on spaces keeps it as long as it is in force (KPR 0020, 5.3).
    run(format!(
        "INSERT INTO privacy_holds (id, instance_id, owner, covers_type, covers_id, reason, set_by, set_at)
         SELECT gen_random_uuid(), instance_id, id, 'kind', 'spaces', 'a dispute', 'test', now()
         FROM tenants WHERE id = '{}'",
        founder.tenant
    ))
    .await
    .unwrap();
    assert_eq!(relay.remove_destroyed_vaults(10).await.unwrap(), 0);
    assert_eq!(relay.spaces(founder.tenant).await.unwrap().len(), 1);
    run("UPDATE privacy_holds SET ends_at = now()".into()).await.unwrap();
    assert_eq!(relay.remove_destroyed_vaults(10).await.unwrap(), 1);
    assert!(relay.spaces(founder.tenant).await.unwrap().is_empty());

    for (table, field) in [
        ("relay_roster", "canonical"),
        ("relay_streams", "inbox"),
        ("relay_stream_tokens", "read_hash"),
        ("relay_stream_records", "canonical"),
        ("relay_stream_originals", "content"),
    ] {
        let may = "SELECT has_column_privilege($1, $2, $3, 'UPDATE')";
        let may: bool = sqlx::query_scalar(may).bind(ROLE).bind(table).bind(field).fetch_one(&pool).await.unwrap();
        assert!(!may, "{table}.{field}");
    }
    as_role.close().await;
    run(format!("DROP OWNED BY {ROLE}")).await.unwrap();
    run(format!("DROP ROLE {ROLE}")).await.unwrap();
}
