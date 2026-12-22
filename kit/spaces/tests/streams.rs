// SPDX-License-Identifier: MIT
//! Spaces of streams through kernoid's relay, end to end (KPR 0012; `scripts/client-check.sh` names the relay in
//! `KERNOID_TEST_RELAY`). Alice founds a space and adds her phone; Bob joins as a new person; a folder for everyone, a
//! document for Alice alone, an original in parts; Carol added with a recovery code; Bob is removed and what is written after is out of his reach;
//! Alice's devices are lost and the recovery code brings her back. A space on a device first, published later; devices
//! writing offline while someone is removed; a break while sending (KPR 0012, 11). Without `KERNOID_TEST_RELAY` it does
//! nothing.

use kernoid_base::{Bytes, SpaceId, base64url, from_base64url, to_root};
use kernoid_crypt::{
    Domain,
    pq::HybridKeys,
    stream::{
        Device, Joining, LinkBody, Permission, Person, PersonId, PersonLink, Request, RosterRecord, SpaceLinks,
        StreamId, StreamKey, StreamRecord, Token, Writer, person_key, request_signature, token_hash,
    },
};
use kernoid_spaces::store::{Store, streams::Parent};
use kernoid_spaces::streams::Streams;
use kernoid_spaces::transport::{Transport, default_transport};
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicI64, Ordering},
};

use kernoid_blob::MemoryBlobs;

const D: Domain = Domain::KERNOID;

fn relay() -> Option<String> {
    std::env::var("KERNOID_TEST_RELAY").ok()
}

fn device(name: &str) -> Streams {
    Streams::open(D, name.parse().unwrap(), Store::in_memory().unwrap())
}

fn titles(streams: &Streams, space: &kernoid_base::SpaceId, stream: &StreamId) -> Vec<String> {
    let log = streams.log(space, stream).unwrap();
    log.ordered().iter().filter_map(|(_, e)| e.members.get("title")?.as_str().map(str::to_owned)).collect()
}

#[test]
fn persons_devices_streams_and_a_removal() {
    let Some(url) = relay() else { return };
    let mut laptop = device("alice-laptop");
    let (space, code) = laptop.found(&url, None, Some("Laptop"), Some("Alice")).unwrap();
    let alice = laptop.person(&space).unwrap();
    let space_stream = laptop.space_stream(&space).unwrap();
    laptop.write(&space, &space_stream, &json!({"kind": "note", "title": "Welcome"})).unwrap();

    // Alice's phone: a device of her person.
    let mut phone = device("alice-phone");
    let invitation = laptop.invite(&space, false).unwrap();
    assert_eq!(phone.join(&invitation, Some("Phone"), None).unwrap(), space);
    assert!(phone.sync(&space).unwrap().waiting);
    assert_eq!(laptop.sync(&space).unwrap().added.len(), 1);
    phone.sync(&space).unwrap();
    assert_eq!(phone.person(&space).unwrap(), alice);
    assert_eq!(titles(&phone, &space, &space_stream), ["Welcome"]);

    // Bob joins as a person of his own.
    let mut bob = device("bob-tablet");
    let invitation = laptop.invite(&space, true).unwrap();
    bob.join(&invitation, Some("Tablet"), Some("Bob")).unwrap();
    assert_eq!(laptop.sync(&space).unwrap().added.len(), 1);
    bob.sync(&space).unwrap();
    let bob_person = bob.person(&space).unwrap();
    assert_ne!(bob_person, alice);
    assert_eq!(titles(&bob, &space, &space_stream), ["Welcome"]);

    // A folder below the space stream: everyone reads it. A document for Alice alone: Bob never learns of it.
    let folder = laptop.new_stream(&space, &Parent::Stream(space_stream.clone())).unwrap();
    laptop.write(&space, &folder, &json!({"kind": "note", "title": "Minutes"})).unwrap();
    let private = laptop.new_stream(&space, &Parent::Person(alice.clone())).unwrap();
    laptop.write(&space, &private, &json!({"kind": "note", "title": "Diary"})).unwrap();
    let parts = laptop.put_original(&space, &folder, &vec![42u8; 20 * 1024 * 1024]).unwrap();
    assert_eq!(parts.len(), 2, "20 MiB in parts of 16");
    for streams in [&mut phone, &mut bob] {
        streams.sync(&space).unwrap();
    }
    assert_eq!(titles(&bob, &space, &folder), ["Minutes"]);
    assert_eq!(bob.original(&space, &folder, &parts).unwrap().len(), 20 * 1024 * 1024);
    assert!(!bob.streams(&space).unwrap().iter().any(|s| s.stream == private));
    assert_eq!(titles(&phone, &space, &private), ["Diary"]);

    // Carol is added without asking: her recovery code reaches her another way (kernoid's vaults: sealed to her
    // account's key), and her first device comes in with it – a moved document is reached through its new folder.
    let (carol_person, carol_code) = laptop.add_person(&space, Some("Carol"), &[]).unwrap();
    let mut carol = device("carol-laptop");
    carol.recover(&url, &space, &carol_code, Some("Laptop")).unwrap();
    assert_eq!(carol.person(&space).unwrap(), carol_person);
    assert_eq!(titles(&carol, &space, &folder), ["Minutes"]);
    assert!(carol.remove_person(&space, &bob_person).is_err(), "Carol may only write");
    let archive = laptop.new_stream(&space, &Parent::Stream(space_stream.clone())).unwrap();
    let moved = laptop.new_stream(&space, &Parent::Stream(folder.clone())).unwrap();
    laptop.write(&space, &moved, &json!({"kind": "note", "title": "Moved"})).unwrap();
    laptop.link_below(&space, &moved, &archive).unwrap();
    carol.sync(&space).unwrap();
    assert_eq!(titles(&carol, &space, &moved), ["Moved"]);

    // Sharing the document with Bob, then removing Bob: what is written after is out of his reach.
    laptop.share(&space, &private, &bob_person).unwrap();
    bob.sync(&space).unwrap();
    assert_eq!(titles(&bob, &space, &private), ["Diary"]);
    laptop.remove_person(&space, &bob_person).unwrap();
    assert!(bob.sync(&space).is_err(), "removed at once");
    laptop.write(&space, &folder, &json!({"kind": "note", "title": "After Bob"})).unwrap();
    let renewed = laptop.streams(&space).unwrap().into_iter().find(|s| s.stream == folder).unwrap();
    assert!(!renewed.due, "the folder got a new generation before the write");
    phone.sync(&space).unwrap();
    assert_eq!(titles(&phone, &space, &folder), ["Minutes", "After Bob"]);

    // Every device of Alice is lost: the recovery code brings her back with everything.
    let mut tablet = device("alice-tablet");
    tablet.recover(&url, &space, &code, Some("New tablet")).unwrap();
    assert_eq!(tablet.person(&space).unwrap(), alice);
    assert_eq!(titles(&tablet, &space, &space_stream), ["Welcome"]);
    assert_eq!(titles(&tablet, &space, &folder), ["Minutes", "After Bob"]);
    assert_eq!(titles(&tablet, &space, &private), ["Diary"]);

    // The tablet removes the old laptop; the laptop learns it, and Alice's key moves on for the others.
    let laptop_id = laptop.device_id(&space).unwrap();
    assert!(phone.remove_device(&space, &laptop_id).is_err(), "the phone may only write");
    tablet.remove_device(&space, &laptop_id).unwrap();
    assert!(laptop.sync(&space).is_err());
    tablet.sync(&space).unwrap();
    tablet.write(&space, &private, &json!({"kind": "note", "title": "Later"})).unwrap();
    phone.sync(&space).unwrap();
    assert_eq!(titles(&phone, &space, &private), ["Diary", "Later"]);

    // Purging the folder removes it at the relay.
    tablet.purge(&space, &folder).unwrap();
    assert!(!tablet.streams(&space).unwrap().iter().any(|s| s.stream == folder));
}

#[test]
fn groups_take_persons_in_and_out() {
    let Some(url) = relay() else { return };
    let mut laptop = device("alice-laptop2");
    let (space, _code) = laptop.found(&url, None, Some("Laptop"), Some("Alice")).unwrap();
    let alice = laptop.person(&space).unwrap();
    let mut join = |name: &str, person: &str| {
        let mut streams = device(name);
        let invitation = laptop.invite(&space, true).unwrap();
        streams.join(&invitation, Some(name), Some(person)).unwrap();
        assert_eq!(laptop.sync(&space).unwrap().added.len(), 1);
        streams.sync(&space).unwrap();
        let id = streams.person(&space).unwrap();
        (streams, id)
    };
    let (mut bob, bob_person) = join("bob-tablet2", "Bob");
    let (mut carol, carol_person) = join("carol-phone2", "Carol");

    // A group of the three, and a document shown to it.
    let group = laptop.new_group(&space, &[alice.clone(), bob_person.clone(), carol_person.clone()]).unwrap();
    let document = laptop.new_stream(&space, &Parent::Stream(group.clone())).unwrap();
    laptop.write(&space, &document, &json!({"kind": "note", "title": "Plan"})).unwrap();
    for streams in [&mut bob, &mut carol] {
        streams.sync(&space).unwrap();
        assert_eq!(titles(streams, &space, &document), ["Plan"]);
    }
    let members = bob.audience(&space, &group).unwrap().unwrap();
    assert_eq!(members, [alice.clone(), bob_person.clone(), carol_person.clone()].into_iter().collect());

    // Alice takes Carol out. Bob – another device than the one that did – writes to the document afterwards: it gets a
    // new key first, linked below the group's new generation, which Carol cannot open.
    laptop.remove_from_group(&space, &group, &carol_person).unwrap();
    bob.sync(&space).unwrap();
    bob.write(&space, &document, &json!({"kind": "note", "title": "Without Carol"})).unwrap();
    carol.sync(&space).unwrap();
    assert_eq!(titles(&carol, &space, &document), ["Plan"]);
    laptop.sync(&space).unwrap();
    assert_eq!(titles(&laptop, &space, &document), ["Plan", "Without Carol"]);

    // Out of the group, Carol does not write herself back in: the key she holds writes nothing more, and who names a
    // group's members is one of them.
    assert!(carol.add_to_group(&space, &group, &carol_person).is_err());
    bob.sync(&space).unwrap();
    assert_eq!(
        bob.audience(&space, &group).unwrap().unwrap(),
        [alice.clone(), bob_person.clone()].into_iter().collect()
    );

    // Taken in again, Carol reads on.
    laptop.add_to_group(&space, &group, &carol_person).unwrap();
    carol.sync(&space).unwrap();
    assert_eq!(titles(&carol, &space, &document), ["Plan", "Without Carol"]);
}

/// A device that does not go through [`Streams`]: it holds its keys and says to the relay what it likes.
struct Raw {
    keys: HybridKeys,
    relay: String,
    transport: std::sync::Arc<dyn Transport>,
}

impl Raw {
    fn send(&self, method: &str, path: &str, write: Option<&str>, body: Option<Vec<u8>>) -> u16 {
        let prefix = self.relay.split("://").nth(1).and_then(|rest| rest.find('/').map(|i| &rest[i..])).unwrap_or("");
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let signed = Request {
            method,
            path: &format!("{prefix}{path}"),
            body: body.as_deref().unwrap_or_default(),
            read: None,
            write,
        };
        let signature = request_signature(D, &self.keys, &signed, now);
        let mut headers = vec![("Authorization", signature.as_str()), ("Content-Type", "application/json")];
        if let Some(write) = write {
            headers.push((kernoid_crypt::stream::WRITE_HEADER, write));
        }
        self.transport.send(method, &format!("{}{path}", self.relay), &headers, body).unwrap().0
    }
}

/// The parts of an invitation: the secret and the hash of the roster's first record.
/// What an invited device may is what the invitation was made with (`invite_with`): a reader, a person who manages
/// members; never more than the inviting device has.
#[test]
fn invitations_give_what_the_inviter_chose() {
    let Some(url) = relay() else { return };
    let mut laptop = device("alice-laptop5");
    let (space, _code) = laptop.found(&url, None, Some("Laptop"), Some("Alice")).unwrap();
    let space_stream = laptop.space_stream(&space).unwrap();
    laptop.write(&space, &space_stream, &json!({"kind": "note", "title": "Welcome"})).unwrap();

    // Dora reads, and that is all.
    let mut dora = device("dora-tablet5");
    dora.join(&laptop.invite_with(&space, true, &[]).unwrap(), Some("Tablet"), Some("Dora")).unwrap();
    assert_eq!(laptop.sync(&space).unwrap().added.len(), 1);
    dora.sync(&space).unwrap();
    assert_eq!(titles(&dora, &space, &space_stream), ["Welcome"]);
    let me = |s: &Streams| {
        let roster = s.roster(&space).unwrap();
        let person = s.person(&space).unwrap();
        roster.devices_of(&person).next().unwrap().permissions.clone()
    };
    assert!(me(&dora).is_empty());
    assert!(dora.write(&space, &space_stream, &json!({"kind": "note", "title": "Mine"})).is_err());
    // She cannot give what she lacks – but her second device comes in as a reader.
    assert!(dora.invite_with(&space, false, &[Permission::Write]).is_err());
    let mut dora_phone = device("dora-phone5");
    dora_phone.join(&dora.invite(&space, false).unwrap(), Some("Phone"), None).unwrap();
    assert_eq!(dora.sync(&space).unwrap().added.len(), 1);
    dora_phone.sync(&space).unwrap();
    assert_eq!(titles(&dora_phone, &space, &space_stream), ["Welcome"]);

    // Erin writes and manages members: she invites a person herself.
    let mut erin = device("erin-laptop5");
    let both = [Permission::Members, Permission::Write];
    erin.join(&laptop.invite_with(&space, true, &both).unwrap(), Some("Laptop"), Some("Erin")).unwrap();
    assert_eq!(laptop.sync(&space).unwrap().added.len(), 1);
    erin.sync(&space).unwrap();
    assert_eq!(me(&erin), both.into());
    erin.write(&space, &space_stream, &json!({"kind": "note", "title": "From Erin"})).unwrap();
    assert!(erin.invite_with(&space, true, &[Permission::Purge]).is_err(), "Erin has no `purge` to give");
    let mut fay = device("fay-phone5");
    fay.join(&erin.invite(&space, true).unwrap(), Some("Phone"), Some("Fay")).unwrap();
    assert_eq!(erin.sync(&space).unwrap().added.len(), 1);
    fay.sync(&space).unwrap();
    assert_eq!(me(&fay), [Permission::Write].into());
    assert_eq!(titles(&fay, &space, &space_stream), ["Welcome", "From Erin"]);
}

fn invited(invitation: &str) -> ([u8; 16], String) {
    let parts: Vec<&str> = invitation.split_once("#streams=").unwrap().1.split('.').collect();
    (from_base64url(parts[1]).unwrap().try_into().unwrap(), parts[3].to_owned())
}

/// A request to join as a new person, made by hand: the device asks for whatever it likes.
fn asks(
    space: &SpaceId,
    secret: &[u8; 16],
    keys: &HybridKeys,
    name: &str,
    person: PersonId,
    more: &[Permission],
) -> Vec<u8> {
    let seed = kernoid_base::random::<32>();
    let mut device = Device::new(keys, person.clone(), name.parse().unwrap(), None).with(more).as_server();
    device.proof = Some(Bytes(vec![1; 32]));
    let key = person_key(D, space, &person, 0, &seed, None, &[&device]).unwrap();
    to_root(&Joining::new(secret, device, Some((Person { id: person, name: Some("Mallory".into()) }, key)))).unwrap()
}

#[test]
fn a_device_that_means_harm() {
    let Some(url) = relay() else { return };
    let mut laptop = device("alice-laptop3");
    let (space, _code) = laptop.found(&url, None, Some("Laptop"), Some("Alice")).unwrap();
    let alice = laptop.person(&space).unwrap();
    let space_stream = laptop.space_stream(&space).unwrap();
    laptop.write(&space, &space_stream, &json!({"kind": "note", "title": "Welcome"})).unwrap();
    let folder = laptop.new_stream(&space, &Parent::Stream(space_stream.clone())).unwrap();
    laptop.write(&space, &folder, &json!({"kind": "note", "title": "Minutes"})).unwrap();

    // An invitation names the roster it is for: one that names none, or another, brings nobody in.
    let invitation = laptop.invite(&space, true).unwrap();
    let (_, founding) = invited(&invitation);
    let short = invitation.rsplit_once('.').unwrap().0;
    assert!(device("nobody3").join(short, None, None).is_err());
    let mut fooled = device("fooled3");
    let other = base64url(&[7; 32]);
    fooled.join(&invitation.replace(&founding, &other), Some("Fooled"), Some("Fooled")).unwrap();
    assert_eq!(laptop.sync(&space).unwrap().added.len(), 1);
    assert!(fooled.sync(&space).is_err(), "the roster is not the one the invitation named");

    // Bob joins as he should, with a tablet and a phone.
    let mut bob = device("bob-tablet3");
    bob.join(&laptop.invite(&space, true).unwrap(), Some("Tablet"), Some("Bob")).unwrap();
    assert_eq!(laptop.sync(&space).unwrap().added.len(), 1);
    bob.sync(&space).unwrap();
    let bob_person = bob.person(&space).unwrap();
    let mut bob_phone = device("bob-phone3");
    bob_phone.join(&bob.invite(&space, false).unwrap(), Some("Phone"), None).unwrap();
    assert_eq!(bob.sync(&space).unwrap().added.len(), 1);
    bob_phone.sync(&space).unwrap();
    assert_eq!(titles(&bob, &space, &folder), ["Minutes"]);

    // Mallory is invited as a person – and asks for more than that: every permission, and Alice's person besides.
    let mallory = Raw { keys: HybridKeys::generate(D), relay: url.clone(), transport: default_transport() };
    let (secret_taken, _) = invited(&laptop.invite(&space, true).unwrap());
    let stranger = Raw { keys: HybridKeys::generate(D), relay: url.clone(), transport: default_transport() };
    let requests = format!("/v2/spaces/{space}/requests");
    let taken = asks(&space, &secret_taken, &stranger.keys, "stranger3", alice.clone(), &[]);
    assert_eq!(stranger.send("POST", &requests, None, Some(taken)), 201);
    let (secret, _) = invited(&laptop.invite(&space, true).unwrap());
    let mallory_person = PersonId::generate();
    let all = [Permission::Write, Permission::Members, Permission::Purge];
    let asked = asks(&space, &secret, &mallory.keys, "mallory3", mallory_person.clone(), &all);
    assert_eq!(mallory.send("POST", &requests, None, Some(asked)), 201);
    // The request the roster cannot take is passed over; Mallory comes in with `write`, and nothing else.
    assert_eq!(laptop.sync(&space).unwrap().added, [mallory.keys.verifying().id()]);
    let roster = laptop.roster(&space).unwrap();
    let admitted = roster.device(&mallory.keys.verifying().id()).unwrap();
    assert_eq!(admitted.permissions, [Permission::Write].into());
    // That it is a server it may say of itself: that asks for less trust, not more.
    assert!(admitted.server && admitted.proof.is_none());
    let at = roster.records().len() as u64 - 1;
    let writer = Writer { domain: D, space: &space, keys: &mallory.keys, at, previous: None };
    let space_key = roster.space_keys(&mallory.keys).unwrap().remove(&0).unwrap();
    let space_write = space_key.token_text(D, Token::Write, &space_stream, 0);

    // Records nobody opens, in the space stream; links that name keys of Mallory's making, into Bob's stream: for the
    // space stream, for a newer generation of the folder, of a length no key has.
    let records = |stream: &StreamId| format!("/v2/spaces/{space}/streams/{stream}/records");
    let mut clock = kernoid_base::log::Clock::new("mallory3".parse().unwrap());
    let event = kernoid_base::log::Event::new(clock.now(1_800_000_000_000), 1, None, &json!({"kind": "note"})).unwrap();
    let unreadable = StreamRecord::event(&writer, &space_stream, 0, &StreamKey::generate(), &event);
    assert_eq!(
        mallory.send("POST", &records(&space_stream), Some(&space_write), Some(to_root(&unreadable).unwrap())),
        201
    );
    let bobs = StreamId::of_person(D, &space, &bob_person);
    let bob_key = roster.person_key(&bob_person).unwrap().clone();
    let own = StreamKey::generate();
    for (stream, generation, key) in [
        (space_stream.clone(), 1, own.0.to_vec()),
        (folder.clone(), 5, own.0.to_vec()),
        (StreamId::generate(), 0, own.0.to_vec()),
        (StreamId::generate(), 0, vec![1; 7]),
    ] {
        let link = LinkBody { stream, generation, key: Bytes(key) };
        let sealed = StreamRecord::sealed_link(&writer, &bobs, &bob_key, &link).unwrap();
        assert_eq!(mallory.send("POST", &records(&bobs), None, Some(to_root(&sealed).unwrap())), 201);
    }
    // Bob passes them over, and reads and writes as before.
    let report = bob.sync(&space).unwrap();
    assert_eq!(report.refused, 5, "{report:?}");
    // Each of Mallory's links says it is her first record there: Bob sees that they are not a chain.
    assert_eq!(report.missing, 3, "{report:?}");
    assert_eq!(bob.streams(&space).unwrap().len(), bob_phone.streams(&space).unwrap().len(), "no stream of Mallory's");
    bob.write(&space, &folder, &json!({"kind": "note", "title": "Bob still writes"})).unwrap();
    bob.write(&space, &space_stream, &json!({"kind": "note", "title": "Here too"})).unwrap();
    let report = laptop.sync(&space).unwrap();
    assert_eq!((report.refused, report.missing), (1, 0), "{report:?}");
    assert_eq!(titles(&laptop, &space, &folder), ["Minutes", "Bob still writes"]);

    // A generation of the space stream that opens for nobody, registered at the relay as the roster's.
    let broken =
        |person: &PersonId| PersonLink { person: person.clone(), person_generation: 0, sealed: Bytes(vec![7; 1300]) };
    let links = roster.persons().map(|person| broken(&person.id)).collect();
    let record = roster.next(RosterRecord {
        space_links: Some(SpaceLinks {
            generation: 1,
            read: Some(own.read_hash(D, &space_stream, 1)),
            links,
            previous: Some(Bytes(vec![9; 72])),
            previous_generation: None,
        }),
        ..RosterRecord::blank(&space)
    });
    let roster_path = format!("/v2/spaces/{space}/roster");
    assert_eq!(mallory.send("POST", &roster_path, None, Some(to_root(&record.sign(&mallory.keys)).unwrap())), 201);
    let hash = |which| Bytes(token_hash(&own.token(D, which, &space_stream, 1)).0.to_vec());
    let tokens =
        serde_json::to_vec(&json!({"generation": 1, "read": hash(Token::Read), "write": hash(Token::Write)})).unwrap();
    let generations = format!("/v2/spaces/{space}/streams/{space_stream}/generations");
    assert_eq!(mallory.send("POST", &generations, None, Some(tokens)), 201);
    // Everyone keeps what they had; whoever writes next makes a generation that opens, past the broken one.
    bob.sync(&space).unwrap();
    assert_eq!(titles(&bob, &space, &space_stream), ["Welcome", "Here too"]);
    laptop.sync(&space).unwrap();
    laptop.write(&space, &space_stream, &json!({"kind": "note", "title": "Past it"})).unwrap();
    assert_eq!(laptop.roster(&space).unwrap().space_generation(), Some(2));
    for streams in [&mut bob, &mut bob_phone] {
        streams.sync(&space).unwrap();
        assert_eq!(titles(streams, &space, &space_stream), ["Welcome", "Here too", "Past it"]);
    }
    bob.write(&space, &space_stream, &json!({"kind": "note", "title": "And on"})).unwrap();

    // Alice removes Bob's phone and so makes Bob's next key; his tablet moves on to one of its own, and what is shown
    // to Bob after that goes to it.
    laptop.remove_person(&space, &mallory_person).unwrap();
    let phone_id = bob_phone.device_id(&space).unwrap();
    assert!(laptop.roster(&space).unwrap().added_by(&bob.device_id(&space).unwrap()).contains(&phone_id));
    laptop.remove_device(&space, &phone_id).unwrap();
    assert!(bob_phone.sync(&space).is_err());
    bob.sync(&space).unwrap();
    let roster = bob.roster(&space).unwrap();
    let key = roster.person_key(&bob_person).unwrap();
    assert_eq!(key.generation, 2);
    assert_eq!(roster.person_key_author(&bob_person, 1).unwrap().person, alice);
    assert_eq!(roster.person_key_author(&bob_person, 2).unwrap().person, bob_person);
    let private = laptop.new_stream(&space, &Parent::Person(alice.clone())).unwrap();
    laptop.write(&space, &private, &json!({"kind": "note", "title": "For Bob"})).unwrap();
    laptop.sync(&space).unwrap();
    laptop.share(&space, &private, &bob_person).unwrap();
    bob.sync(&space).unwrap();
    assert_eq!(titles(&bob, &space, &private), ["For Bob"]);
    assert_eq!(titles(&bob, &space, &space_stream), ["Welcome", "Here too", "Past it", "And on"]);
}

/// A transport that can go offline, and lose the answer of a record the relay took: the network as a device has it.
struct Network {
    inner: Arc<dyn Transport>,
    online: AtomicBool,
    /// Records still sent before the answer of the next one is lost (and the device is offline after); below zero: none
    /// lost.
    lose_after: AtomicI64,
}

impl Network {
    fn new() -> Arc<Self> {
        Arc::new(Network { inner: default_transport(), online: AtomicBool::new(true), lose_after: AtomicI64::new(-1) })
    }

    fn set_online(&self, online: bool) {
        self.online.store(online, Ordering::SeqCst);
    }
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
        let record = method == "POST" && url.ends_with("/records");
        let lost = record && self.lose_after.fetch_sub(1, Ordering::SeqCst) == 0;
        let answer = self.inner.send(method, url, headers, body);
        if lost {
            self.set_online(false);
            return Err("the answer was lost".into());
        }
        answer
    }
}

fn device_on(name: &str, network: &Arc<Network>) -> Streams {
    Streams::with_transport(D, name.parse().unwrap(), Store::in_memory().unwrap(), network.clone())
        .with_blobs(Arc::new(MemoryBlobs::new()))
}

/// The records of a stream a device received, by kind and author.
fn records(streams: &Streams, space: &SpaceId, stream: &StreamId) -> Vec<StreamRecord> {
    streams
        .store()
        .stream_records(space, stream)
        .unwrap()
        .into_iter()
        .map(|(_, canonical)| kernoid_base::from_root::<StreamRecord>(&canonical).unwrap())
        .collect()
}

#[test]
fn a_space_on_this_device_first() {
    let Some(url) = relay() else { return };
    let network = Network::new();
    // Founded without a relay: nothing is sent, however long it stays so.
    network.set_online(false);
    let mut laptop = device_on("alice-laptop", &network);
    let (space, _code) = laptop.found_local(Some("Laptop"), Some("Alice")).unwrap();
    assert!(!laptop.is_published(&space).unwrap());
    assert_eq!(laptop.relay(&space).unwrap(), None);
    let alice = laptop.person(&space).unwrap();
    let space_stream = laptop.space_stream(&space).unwrap();
    laptop.write(&space, &space_stream, &json!({"kind": "note", "title": "Welcome"})).unwrap();
    let folder = laptop.new_stream(&space, &Parent::Stream(space_stream.clone())).unwrap();
    laptop.write(&space, &folder, &json!({"kind": "note", "title": "Lease", "scan": "parts"})).unwrap();
    let parts = laptop.put_original(&space, &folder, b"%PDF-1.7 lease").unwrap();
    let group = laptop.new_group(&space, std::slice::from_ref(&alice)).unwrap();
    let shown = laptop.new_stream(&space, &Parent::Stream(group.clone())).unwrap();
    laptop.write(&space, &shown, &json!({"kind": "note", "title": "For the group"})).unwrap();
    let gone = laptop.new_stream(&space, &Parent::Stream(space_stream.clone())).unwrap();
    laptop.write(&space, &gone, &json!({"kind": "note", "title": "Draft"})).unwrap();
    laptop.purge(&space, &gone).unwrap();

    // Read here, from the store alone.
    assert_eq!(titles(&laptop, &space, &space_stream), ["Welcome"]);
    assert_eq!(titles(&laptop, &space, &folder), ["Lease"]);
    assert_eq!(titles(&laptop, &space, &shown), ["For the group"]);
    assert_eq!(laptop.original(&space, &folder, &parts).unwrap(), b"%PDF-1.7 lease");
    assert_eq!(laptop.audience(&space, &group).unwrap(), Some([alice.clone()].into()));
    let report = laptop.sync(&space).unwrap();
    assert!(report.local);
    let waiting = report.queued;
    assert!(waiting > 0);
    // A stream that never reached the relay is forgotten with what waited for it.
    assert!(!laptop.streams(&space).unwrap().iter().any(|s| s.stream == gone));
    assert!(laptop.invite(&space, false).is_err(), "invitations need the relay");

    // Published: the roster, the space stream, then the outbox.
    network.set_online(true);
    let report = laptop.publish(&space, &url, None).unwrap();
    assert_eq!(report.sent, waiting, "{report:?}");
    assert!(report.rejected.is_empty(), "{report:?}");
    assert_eq!((report.queued, report.local), (0, false));
    assert!(laptop.is_published(&space).unwrap());
    // Again: nothing more.
    assert_eq!(laptop.publish(&space, &url, None).unwrap().sent, 0);

    // Alice's phone and Bob come as to any space.
    let mut phone = device("alice-phone");
    phone.join(&laptop.invite(&space, false).unwrap(), Some("Phone"), None).unwrap();
    let mut bob = device("bob-tablet");
    bob.join(&laptop.invite(&space, true).unwrap(), Some("Tablet"), Some("Bob")).unwrap();
    assert_eq!(laptop.sync(&space).unwrap().added.len(), 2);
    for streams in [&mut phone, &mut bob] {
        let report = streams.sync(&space).unwrap();
        assert_eq!((report.refused, report.missing), (0, 0), "{report:?}");
    }
    assert_eq!(titles(&phone, &space, &space_stream), ["Welcome"]);
    assert_eq!(titles(&phone, &space, &folder), ["Lease"]);
    assert_eq!(titles(&phone, &space, &shown), ["For the group"]);
    assert_eq!(phone.original(&space, &folder, &parts).unwrap(), b"%PDF-1.7 lease");
    assert_eq!(titles(&bob, &space, &folder), ["Lease"]);
    assert_eq!(bob.original(&space, &folder, &parts).unwrap(), b"%PDF-1.7 lease");
    assert!(!bob.streams(&space).unwrap().iter().any(|s| s.stream == shown), "Bob is not in the group");
}

#[test]
fn offline_writes_are_sealed_with_the_newest_generation() {
    let Some(url) = relay() else { return };
    let (laptop_net, bob_net) = (Network::new(), Network::new());
    let mut laptop = device_on("alice-laptop", &laptop_net);
    let (space, code) = laptop.found(&url, None, Some("Laptop"), Some("Alice")).unwrap();
    let space_stream = laptop.space_stream(&space).unwrap();
    let folder = laptop.new_stream(&space, &Parent::Stream(space_stream.clone())).unwrap();
    laptop.write(&space, &folder, &json!({"kind": "note", "title": "Before"})).unwrap();
    let mut bob = device_on("bob-tablet", &bob_net);
    bob.join(&laptop.invite(&space, true).unwrap(), Some("Tablet"), Some("Bob")).unwrap();
    let mut carol = device("carol-phone");
    carol.join(&laptop.invite(&space, true).unwrap(), Some("Phone"), Some("Carol")).unwrap();
    laptop.sync(&space).unwrap();
    bob.sync(&space).unwrap();
    carol.sync(&space).unwrap();
    let carol_person = carol.person(&space).unwrap();
    assert_eq!(titles(&carol, &space, &folder), ["Before"]);
    let before: Vec<_> = records(&laptop, &space, &folder).into_iter().map(|r| r.nonce).collect();

    // Alice's laptop and Bob write offline.
    laptop_net.set_online(false);
    bob_net.set_online(false);
    laptop.write(&space, &folder, &json!({"kind": "note", "title": "Laptop 1"})).unwrap();
    bob.write(&space, &folder, &json!({"kind": "note", "title": "Bob 1"})).unwrap();
    laptop.write(&space, &folder, &json!({"kind": "note", "title": "Laptop 2"})).unwrap();
    bob.write(&space, &folder, &json!({"kind": "note", "title": "Bob 2"})).unwrap();
    assert_eq!(laptop.queued(&space).unwrap(), 2);
    assert!(laptop.sync(&space).is_err(), "the relay cannot be reached");
    assert!(titles(&laptop, &space, &folder).contains(&"Laptop 2".to_owned()), "read here at once");

    // Meanwhile a desktop of Alice's, brought in with the recovery code, removes Carol and writes: the folder gets a
    // new generation Carol does not hold.
    let mut desktop = device("alice-desktop");
    desktop.recover(&url, &space, &code, Some("Desktop")).unwrap();
    desktop.remove_person(&space, &carol_person).unwrap();
    desktop.write(&space, &folder, &json!({"kind": "note", "title": "Desktop"})).unwrap();
    let renewed = desktop.store().stream_keys(&space, &folder).unwrap().keys().max().copied().unwrap();
    assert!(renewed >= 1);

    // Online again: what waited goes, sealed anew.
    laptop_net.set_online(true);
    bob_net.set_online(true);
    for streams in [&mut laptop, &mut bob] {
        let report = streams.sync(&space).unwrap();
        assert_eq!(report.sent, 2, "{report:?}");
        assert!(report.rejected.is_empty(), "{report:?}");
        assert_eq!(report.queued, 0);
    }
    let all = ["Before", "Bob 1", "Bob 2", "Desktop", "Laptop 1", "Laptop 2"];
    for streams in [&mut laptop, &mut bob, &mut desktop] {
        streams.sync(&space).unwrap();
        let mut seen = titles(streams, &space, &folder);
        seen.sort();
        assert_eq!(seen, all);
    }
    // What was written offline is of a generation after Carol's removal: she does not read it.
    let writers = [laptop.device_id(&space).unwrap(), bob.device_id(&space).unwrap()];
    let offline: Vec<_> = records(&desktop, &space, &folder)
        .into_iter()
        .filter(|r| r.kind == kernoid_crypt::stream::RecordKind::Event && writers.contains(&r.author))
        .filter(|r| !before.contains(&r.nonce))
        .collect();
    assert_eq!(offline.len(), 4, "each event once");
    assert!(offline.iter().all(|r| r.generation >= renewed), "sealed with the newest generation");
    assert!(carol.sync(&space).is_err(), "removed");
    assert_eq!(titles(&carol, &space, &folder), ["Before"]);
}

/// A purge that waited goes through although the stream was renewed meanwhile: its keys are kept, and newer ones taken,
/// until the relay removed it.
#[test]
fn a_purge_that_waited_goes_with_the_newest_key() {
    let Some(url) = relay() else { return };
    let network = Network::new();
    let mut laptop = device_on("alice-laptop", &network);
    let (space, code) = laptop.found(&url, None, Some("Laptop"), Some("Alice")).unwrap();
    let space_stream = laptop.space_stream(&space).unwrap();
    let folder = laptop.new_stream(&space, &Parent::Stream(space_stream.clone())).unwrap();
    let below = laptop.new_stream(&space, &Parent::Stream(folder.clone())).unwrap();
    laptop.write(&space, &folder, &json!({"kind": "note", "title": "Draft"})).unwrap();
    laptop.write(&space, &below, &json!({"kind": "note", "title": "Below"})).unwrap();
    let mut carol = device("carol-phone");
    carol.join(&laptop.invite(&space, true).unwrap(), Some("Phone"), Some("Carol")).unwrap();
    laptop.sync(&space).unwrap();
    carol.sync(&space).unwrap();
    let carol_person = carol.person(&space).unwrap();

    // Purged offline: gone here at once, and asked for once.
    network.set_online(false);
    for stream in [&below, &folder] {
        laptop.purge(&space, stream).unwrap();
        laptop.purge(&space, stream).unwrap();
        assert!(!laptop.streams(&space).unwrap().iter().any(|s| s.stream == *stream), "hidden");
        assert!(titles(&laptop, &space, stream).is_empty());
        assert!(laptop.write(&space, stream, &json!({"kind": "note", "title": "Late"})).is_err());
        assert!(laptop.new_stream(&space, &Parent::Stream(stream.clone())).is_err());
    }
    assert_eq!(laptop.queued(&space).unwrap(), 2);

    // Meanwhile another device removes Carol and writes: both streams get a new generation.
    let mut desktop = device("alice-desktop");
    desktop.recover(&url, &space, &code, Some("Desktop")).unwrap();
    desktop.remove_person(&space, &carol_person).unwrap();
    for stream in [&folder, &below] {
        desktop.write(&space, stream, &json!({"kind": "note", "title": "Desktop"})).unwrap();
        assert!(desktop.store().stream_keys(&space, stream).unwrap().len() > 1, "renewed");
    }

    network.set_online(true);
    let report = laptop.sync(&space).unwrap();
    assert!(report.rejected.is_empty(), "{report:?}");
    assert_eq!((report.sent, report.queued), (2, 0), "{report:?}");
    for stream in [&folder, &below] {
        assert!(laptop.store().stream_keys(&space, stream).unwrap().is_empty(), "forgotten once it is done");
        assert!(
            desktop.write(&space, stream, &json!({"kind": "note", "title": "After"})).is_err(),
            "gone at the relay"
        );
    }
    // The links to them are still in the space stream: they do not come back.
    assert_eq!(laptop.sync(&space).unwrap().rejected.len(), 0);
    assert!(!laptop.streams(&space).unwrap().iter().any(|s| s.stream == folder || s.stream == below));
}

#[test]
fn a_break_while_sending_sends_nothing_twice() {
    let Some(url) = relay() else { return };
    let network = Network::new();
    let mut laptop = device_on("alice-laptop", &network);
    let (space, _code) = laptop.found(&url, None, Some("Laptop"), Some("Alice")).unwrap();
    let space_stream = laptop.space_stream(&space).unwrap();
    let folder = laptop.new_stream(&space, &Parent::Stream(space_stream.clone())).unwrap();
    network.set_online(false);
    for n in 1..=5 {
        laptop.write(&space, &folder, &json!({"kind": "note", "title": format!("Note {n}")})).unwrap();
    }
    assert_eq!(laptop.queued(&space).unwrap(), 5);

    // Online, but the answer of the third record is lost after the relay took it – then offline again.
    network.lose_after.store(2, Ordering::SeqCst);
    network.set_online(true);
    assert!(laptop.sync(&space).is_err(), "offline again before it could follow");
    assert_eq!(laptop.queued(&space).unwrap(), 3, "two sent, the third's answer lost");
    network.set_online(true);
    let report = laptop.sync(&space).unwrap();
    assert_eq!((report.sent, report.queued), (3, 0), "{report:?}");
    assert!(report.rejected.is_empty());

    let mut phone = device("alice-phone");
    phone.join(&laptop.invite(&space, false).unwrap(), Some("Phone"), None).unwrap();
    laptop.sync(&space).unwrap();
    let report = phone.sync(&space).unwrap();
    assert_eq!((report.refused, report.missing), (0, 0), "{report:?}");
    let events = records(&phone, &space, &folder)
        .into_iter()
        .filter(|r| r.kind == kernoid_crypt::stream::RecordKind::Event)
        .count();
    assert_eq!(events, 5, "the record the relay took first is not taken again");
    assert_eq!(titles(&phone, &space, &folder), ["Note 1", "Note 2", "Note 3", "Note 4", "Note 5"]);
}

/// Signed events in a stream (KPR 0013, 1): Alice writes one beside a plain one; Bob reads both and can show anyone
/// what Alice signed, in plain text, with her device's key from the roster. Mallory, a device with `write`, replays
/// Alice's signed event in a record of her own and claims one of hers is Alice's: both are passed over. What she signs
/// as herself is taken.
#[test]
fn signed_events_name_their_author() {
    use kernoid_crypt::{
        pq::HybridVerifyingKey,
        signed::{Signed, device_of},
    };
    let Some(url) = relay() else { return };
    let mut laptop = device("alice-laptop6");
    let (space, _code) = laptop.found(&url, None, Some("Laptop"), Some("Alice")).unwrap();
    let space_stream = laptop.space_stream(&space).unwrap();
    laptop.write(&space, &space_stream, &json!({"kind": "note", "title": "Plain"})).unwrap();
    let signed = laptop.write_signed(&space, &space_stream, &json!({"kind": "note", "title": "Signed"})).unwrap();
    assert_eq!(titles(&laptop, &space, &space_stream), ["Plain", "Signed"]);
    assert_eq!(laptop.signed_events(&space, &space_stream).unwrap(), std::slice::from_ref(&signed));

    let mut bob = device("bob-tablet6");
    bob.join(&laptop.invite(&space, true).unwrap(), Some("Tablet"), Some("Bob")).unwrap();
    assert_eq!(laptop.sync(&space).unwrap().added.len(), 1);
    bob.sync(&space).unwrap();
    assert_eq!(titles(&bob, &space, &space_stream), ["Plain", "Signed"]);
    let received = bob.signed_events(&space, &space_stream).unwrap();
    assert_eq!(received, std::slice::from_ref(&signed));
    let roster = bob.roster(&space).unwrap();
    let author = roster.device(&laptop.device_id(&space).unwrap()).unwrap();
    let alice_key = HybridVerifyingKey(author.verifying.0.clone());
    // Outside the space, without its keys: the signed form alone and Alice's verifying key.
    let shown = Signed::read(&received[0].to_canonical()).unwrap();
    assert_eq!(shown.verify(D, &alice_key).unwrap().members["title"], "Signed");
    assert_eq!(shown.id(), signed.id());

    // Mallory comes in with `write`.
    let mallory = Raw { keys: HybridKeys::generate(D), relay: url.clone(), transport: default_transport() };
    let (secret, _) = invited(&laptop.invite(&space, true).unwrap());
    let asked = asks(&space, &secret, &mallory.keys, "mallory6", PersonId::generate(), &[]);
    assert_eq!(mallory.send("POST", &format!("/v2/spaces/{space}/requests"), None, Some(asked)), 201);
    assert_eq!(laptop.sync(&space).unwrap().added, [mallory.keys.verifying().id()]);
    let roster = laptop.roster(&space).unwrap();
    let at = roster.records().len() as u64 - 1;
    let (generation, key) = roster.space_keys(&mallory.keys).unwrap().pop_last().unwrap();
    let write = key.token_text(D, Token::Write, &space_stream, generation);
    let path = format!("/v2/spaces/{space}/streams/{space_stream}/records");
    let mut previous = None;
    let mut post = |signed: &Signed| {
        let writer = Writer { domain: D, space: &space, keys: &mallory.keys, at, previous };
        let record = StreamRecord::signed_event(&writer, &space_stream, generation, &key, signed);
        previous = Some(record.id);
        assert_eq!(mallory.send("POST", &path, Some(&write), Some(to_root(&record).unwrap())), 201);
    };
    // Alice's signed event, replayed in Mallory's record: the signer is not the author.
    post(&signed);
    // Mallory's own, its key named as Alice's.
    let mut clock = kernoid_base::log::Clock::new(device_of(mallory.keys.verifying()));
    let event = |clock: &mut kernoid_base::log::Clock, title: &str| {
        kernoid_base::log::Event::new(clock.now(1_800_000_000_000), 1, None, &json!({"kind": "note", "title": title}))
            .unwrap()
    };
    let hers = Signed::sign(event(&mut clock, "Claimed"), &mallory.keys).unwrap();
    let mut claimed: serde_json::Value = serde_json::from_slice(&hers.to_canonical()).unwrap();
    claimed["key"] = signed.key().to_string().into();
    post(&Signed::read(&serde_json::to_vec(&claimed).unwrap()).unwrap());
    // And one she signs as herself.
    post(&Signed::sign(event(&mut clock, "Mallory"), &mallory.keys).unwrap());

    let report = bob.sync(&space).unwrap();
    assert_eq!((report.received, report.refused), (1, 2), "{report:?}");
    assert_eq!(titles(&bob, &space, &space_stream), ["Plain", "Signed", "Mallory"]);
    let signers: Vec<_> = bob.signed_events(&space, &space_stream).unwrap().iter().map(|s| *s.key()).collect();
    assert!(signers.contains(&mallory.keys.verifying().id()) && signers.len() == 2);
}

/// Heads (KPR 0013, 3): each device states what it holds of a stream; the newest head of each is found, and a device
/// that holds less than another's head names is told which chains it is behind on.
#[test]
fn heads_show_what_a_device_is_behind_on() {
    let Some(url) = relay() else { return };
    let mut laptop = device("alice-laptop7");
    let (space, _code) = laptop.found(&url, None, Some("Laptop"), Some("Alice")).unwrap();
    let stream = laptop.space_stream(&space).unwrap();
    laptop.write(&space, &stream, &json!({"kind": "note", "title": "One"})).unwrap();
    let (_, first) = laptop.write_head(&space, &stream).unwrap();
    laptop.write(&space, &stream, &json!({"kind": "note", "title": "Two"})).unwrap();
    let (head, second) = laptop.write_head(&space, &stream).unwrap();
    assert_eq!(second.count, first.count + 2, "the first head and the second note");
    let laptop_device = head.event().device().clone();
    assert_eq!(laptop.heads(&space, &stream).unwrap()[&laptop_device], second);
    assert!(laptop.behind(&space, &stream).unwrap().is_empty());

    let mut bob = device("bob-tablet7");
    bob.join(&laptop.invite(&space, true).unwrap(), Some("Tablet"), Some("Bob")).unwrap();
    laptop.sync(&space).unwrap();
    bob.sync(&space).unwrap();
    assert_eq!(bob.heads(&space, &stream).unwrap()[&laptop_device], second);
    assert!(bob.behind(&space, &stream).unwrap().is_empty());
    let (_, bobs) = bob.write_head(&space, &stream).unwrap();
    assert_eq!(bobs.count, second.count + 1);
    laptop.sync(&space).unwrap();
    assert_eq!(laptop.heads(&space, &stream).unwrap().len(), 2);
    assert!(laptop.behind(&space, &stream).unwrap().is_empty());
}

/// Permissions change (KPR 0012, 6): Alice takes `write` from Bob's person and gives it back. The relay refuses what
/// his device sends before it has read the change; what he wrote before stays his.
#[test]
fn permissions_of_a_person_change() {
    let Some(url) = relay() else { return };
    let mut laptop = device("alice-laptop8");
    let (space, _code) = laptop.found(&url, None, Some("Laptop"), Some("Alice")).unwrap();
    let stream = laptop.space_stream(&space).unwrap();
    let mut bob = device("bob-tablet8");
    bob.join(&laptop.invite(&space, true).unwrap(), Some("Tablet"), Some("Bob")).unwrap();
    laptop.sync(&space).unwrap();
    bob.sync(&space).unwrap();
    bob.write(&space, &stream, &json!({"kind": "note", "title": "Before"})).unwrap();
    let bob_person = bob.person(&space).unwrap();

    // Bob may not change permissions; Alice takes `write` from him.
    assert!(bob.set_permissions(&space, &bob_person, &[Permission::Write, Permission::Members]).is_err());
    laptop.set_permissions(&space, &bob_person, &[]).unwrap();
    assert!(laptop.roster(&space).unwrap().devices_of(&bob_person).all(|d| d.permissions.is_empty()));
    // His device has not read it yet: the relay refuses what it sends.
    assert!(bob.write(&space, &stream, &json!({"kind": "note", "title": "Refused"})).is_err());
    bob.sync(&space).unwrap();
    assert!(bob.write(&space, &stream, &json!({"kind": "note", "title": "Not even tried"})).is_err());
    laptop.sync(&space).unwrap();
    assert_eq!(titles(&laptop, &space, &stream), ["Before"], "what he wrote before is still his");

    // Alice gives it back.
    laptop.set_permissions(&space, &bob_person, &[Permission::Write]).unwrap();
    bob.sync(&space).unwrap();
    bob.write(&space, &stream, &json!({"kind": "note", "title": "Again"})).unwrap();
    laptop.sync(&space).unwrap();
    assert_eq!(titles(&laptop, &space, &stream), ["Before", "Again"]);
}
