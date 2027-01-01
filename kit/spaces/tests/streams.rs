// SPDX-License-Identifier: MIT
//! Spaces of streams through kernoid's relay, end to end (KPR 0012; `scripts/client-check.sh` names the relay in
//! `KERNOID_TEST_RELAY`). Alice founds a space and adds her phone; Bob joins as a new person; a folder for everyone, a
//! document for Alice alone, an original in parts; Carol added with a recovery code; Bob is removed and what is written after is out of his reach;
//! Alice's devices are lost and the recovery code brings her back. A space on a device first, published later; devices
//! writing offline while someone is removed; a break while sending (KPR 0012, 11). Without `KERNOID_TEST_RELAY` it does
//! nothing.

use kernoid_core::{Bytes, SpaceId, base64url, from_base64url, from_root, to_root};
use kernoid_crypt::{
    Domain,
    pq::HybridKeys,
    stream::{
        Device, Joining, LinkBody, Permission, Person, PersonId, PersonLink, Request, RosterRecord, SpaceLinks,
        StreamId, StreamKey, StreamRecord, Token, Writer, person_key, request_signature, token_hash,
    },
};
use kernoid_spaces::store::{
    Store,
    streams::{NewEvent, Parent, StreamBackend},
};
use kernoid_spaces::streams::{Inviting, Streams, invitation_id};
use kernoid_spaces::transport::{Transport, default_transport};
use kernoid_spaces::{RefusalCode, SyncError, now_ms};
use serde_json::json;
use std::sync::{
    Arc, Mutex,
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

fn titles(streams: &Streams, space: &kernoid_core::SpaceId, stream: &StreamId) -> Vec<String> {
    let log = streams.log(space, stream).unwrap().shown;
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

/// A request to join stays the one the device made.
#[test]
fn a_request_to_join_is_the_devices_own() {
    let Some(url) = relay() else { return };
    let mut laptop = device("alice-laptop9");
    let (space, _code) = laptop.found(&url, None, Some("Laptop"), Some("Alice")).unwrap();
    let space_stream = laptop.space_stream(&space).unwrap();
    laptop.write(&space, &space_stream, &json!({"kind": "note", "title": "Welcome"})).unwrap();

    let requests = format!("/v2/spaces/{space}/requests");
    let invitation = laptop.invite(&space, false).unwrap();
    let wire = Wire::new();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let (seen, to) = (asked.clone(), requests.clone());
    wire.does(move |_, url, body| {
        if url.ends_with(&to) {
            *seen.lock().unwrap() = body.to_vec();
        }
        Do::Pass
    });
    let mut phone =
        Streams::with_transport(D, "alice-phone9".parse().unwrap(), Store::in_memory().unwrap(), wire.clone());
    phone.join(&invitation, Some("Phone"), None).unwrap();

    let other = Raw { keys: HybridKeys::generate(D), relay: url.clone(), transport: default_transport() };
    let made: Joining = from_root(&asked.lock().unwrap()).unwrap();
    let receiving = Bytes(other.keys.receiving().0.clone());
    let changed = Joining::new(&invited(&invitation).0, Device { receiving, ..made.device.clone() }, None);
    assert_eq!(other.send("POST", &requests, None, Some(to_root(&changed).unwrap())), 401);

    assert_eq!(laptop.sync(&space).unwrap().added, [made.device.id]);
    let roster = laptop.roster(&space).unwrap();
    assert_eq!(roster.device(&made.device.id).unwrap().receiving, made.device.receiving);
    phone.sync(&space).unwrap();
    assert_eq!(titles(&phone, &space, &space_stream), ["Welcome"]);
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
    let seed = kernoid_core::random::<32>();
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
    let mut clock = kernoid_core::log::Clock::new("mallory3".parse().unwrap());
    let event = kernoid_core::log::Event::new(clock.now(1_800_000_000_000), 1, None, &json!({"kind": "note"})).unwrap();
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
        .map(|(_, canonical)| kernoid_core::from_root::<StreamRecord>(&canonical).unwrap())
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
    assert_eq!((report.sent, report.queued), (5, 0), "with the two sent before the break: {report:?}");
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
    let mut clock = kernoid_core::log::Clock::new(device_of(mallory.keys.verifying()));
    let event = |clock: &mut kernoid_core::log::Clock, title: &str| {
        kernoid_core::log::Event::new(clock.now(now_ms()), 1, None, &json!({"kind": "note", "title": title})).unwrap()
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

/// A member's program writes an event with a time of its choice.
fn dated(streams: &mut Streams, space: &SpaceId, stream: &StreamId, (wall_ms, counter): (u64, u32), title: &str) {
    let (seq, prev) = streams.chain_head(space, stream).unwrap();
    let time = kernoid_core::log::Hlc { wall_ms, counter, device: streams.device_name().clone() };
    let event = kernoid_core::log::Event::new(time, seq, prev, &json!({"kind": "note", "title": title})).unwrap();
    let canonical = event.to_canonical().unwrap();
    let hash = kernoid_core::Sha256Hash::of(&canonical).to_string();
    let payload = json!({"kind": "event", "event": Bytes(canonical.clone())}).to_string().into_bytes();
    let (space, stream) = (space.clone(), stream.clone());
    let new = NewEvent { space, stream, hash, canonical, kind: "event", payload };
    streams.store_mut().add_new_events(&[new]).unwrap();
}

/// Events dated more than a day ahead are held back on every device until their time has come, and draw no clock along
/// (KPR 0012, 12).
#[test]
fn events_dated_far_ahead_wait_for_their_time() {
    const DAY: u64 = 24 * 60 * 60 * 1000;
    let Some(url) = relay() else { return };
    let mut laptop = device("alice-laptop8");
    let (space, _code) = laptop.found(&url, None, Some("Laptop"), Some("Alice")).unwrap();
    let stream = laptop.space_stream(&space).unwrap();
    let mut bob = device("bob-tablet8");
    bob.join(&laptop.invite(&space, true).unwrap(), Some("Tablet"), Some("Bob")).unwrap();
    laptop.sync(&space).unwrap();
    bob.sync(&space).unwrap();

    dated(&mut bob, &space, &stream, ((1 << 53) - 1, u32::MAX), "last");
    let soon = now_ms() + DAY + 5_000;
    dated(&mut bob, &space, &stream, (soon, 0), "soon");
    assert_eq!(bob.sync(&space).unwrap().sent, 2);
    let report = laptop.sync(&space).unwrap();
    assert_eq!((report.received, report.refused, report.missing), (0, 0, 0), "{report:?}");
    assert_eq!((report.ahead.len(), report.ahead[0].events), (1, 2), "{report:?}");
    laptop.write(&space, &stream, &json!({"kind": "note", "title": "one"})).unwrap();
    laptop.write_signed(&space, &stream, &json!({"kind": "note", "title": "two"})).unwrap();
    // Bob's program goes on as well: his chain with it.
    bob.sync(&space).unwrap();
    bob.write(&space, &stream, &json!({"kind": "note", "title": "three"})).unwrap();
    assert_eq!(laptop.sync(&space).unwrap().received, 1);
    // A device that comes later gets everything at once and says the same.
    let mut phone = device("alice-phone8");
    phone.join(&laptop.invite(&space, false).unwrap(), Some("Phone"), None).unwrap();
    laptop.sync(&space).unwrap();
    phone.sync(&space).unwrap();
    let states = |devices: [&Streams; 3]| devices.map(|device| device.log(&space, &stream).unwrap().shown.state());
    for device in [&laptop, &bob, &phone] {
        assert_eq!(titles(device, &space, &stream), ["one", "two", "three"]);
        let ahead = device.ahead(&space).unwrap();
        assert_eq!((ahead.len(), ahead[0].events, ahead[0].held), (1, 2, true));
        assert_eq!(ahead[0].person, Some(bob.person(&space).unwrap()));
    }
    let [a, b, c] = states([&laptop, &bob, &phone]);
    assert!(a == b && b == c);

    std::thread::sleep(std::time::Duration::from_millis((soon + 100).saturating_sub(now_ms() + DAY)));
    assert_eq!(laptop.sync(&space).unwrap().received, 1, "what has become due");
    assert_eq!(laptop.sync(&space).unwrap().received, 0);
    for device in [&laptop, &bob, &phone] {
        assert_eq!(titles(device, &space, &stream), ["one", "two", "three", "soon"]);
    }
    let [a, b, c] = states([&laptop, &bob, &phone]);
    assert!(a == b && b == c);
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

/// What a [`Wire`] does with a request.
enum Do {
    Pass,
    /// The relay gets it, this device never learns.
    LoseAnswer,
    /// The relay cannot be reached.
    Fail,
    /// A refusal.
    Say(u16, serde_json::Value),
    /// The relay gets it, and something on the way answers this.
    Replace(u16),
    /// The relay's answer to `follow`, with at most so many records of a stream; it has `more` then.
    Shorten(usize),
}

type Rule = Box<dyn FnMut(&str, &str, &[u8]) -> Do + Send>;

/// A transport that does with every request what a test says.
struct Wire {
    inner: Arc<dyn Transport>,
    rule: Mutex<Option<Rule>>,
}

impl Wire {
    fn new() -> Arc<Self> {
        Arc::new(Wire { inner: default_transport(), rule: Mutex::new(None) })
    }

    fn does(&self, rule: impl FnMut(&str, &str, &[u8]) -> Do + Send + 'static) {
        *self.rule.lock().unwrap() = Some(Box::new(rule));
    }

    fn passes(&self) {
        *self.rule.lock().unwrap() = None;
    }
}

impl Transport for Wire {
    fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
    ) -> Result<(u16, Vec<u8>), String> {
        let rule = self
            .rule
            .lock()
            .unwrap()
            .as_mut()
            .map_or(Do::Pass, |rule| rule(method, url, body.as_deref().unwrap_or_default()));
        match rule {
            Do::Pass => self.inner.send(method, url, headers, body),
            Do::LoseAnswer => {
                self.inner.send(method, url, headers, body)?;
                Err("the answer was lost".into())
            }
            Do::Fail => Err("offline".into()),
            Do::Replace(status) => {
                self.inner.send(method, url, headers, body)?;
                Ok((status, vec![]))
            }
            Do::Shorten(most) => {
                let (status, bytes) = self.inner.send(method, url, headers, body)?;
                let mut answer: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                for stream in answer["streams"].as_object_mut().unwrap().values_mut() {
                    let Some(records) = stream["records"].as_array_mut().filter(|r| r.len() > most) else { continue };
                    records.truncate(most);
                    stream["more"] = json!(true);
                }
                Ok((status, serde_json::to_vec(&answer).unwrap()))
            }
            Do::Say(status, answer) => Ok((status, answer.to_string().into_bytes())),
        }
    }
}

/// Alice's laptop and phone, Bob's tablet, and a folder for everyone with a note in it.
struct House {
    laptop: Streams,
    laptop_wire: Arc<Wire>,
    phone: Streams,
    phone_wire: Arc<Wire>,
    bob: Streams,
    bob_wire: Arc<Wire>,
    space: SpaceId,
    folder: StreamId,
}

impl House {
    fn new(url: &str) -> Self {
        let on = |name: &str| {
            let wire = Wire::new();
            (Streams::with_transport(D, name.parse().unwrap(), Store::in_memory().unwrap(), wire.clone()), wire)
        };
        let (mut laptop, laptop_wire) = on("alice-laptop");
        let (mut phone, phone_wire) = on("alice-phone");
        let (mut bob, bob_wire) = on("bob-tablet");
        let (space, _) = laptop.found(url, None, Some("Laptop"), Some("Alice")).unwrap();
        let root = laptop.space_stream(&space).unwrap();
        let folder = laptop.new_stream(&space, &Parent::Stream(root)).unwrap();
        laptop.write(&space, &folder, &note("one")).unwrap();
        for (streams, person) in [(&mut phone, None), (&mut bob, Some("Bob"))] {
            let invitation = laptop.invite(&space, person.is_some()).unwrap();
            streams.join(&invitation, None, person).unwrap();
            laptop.sync(&space).unwrap();
            streams.sync(&space).unwrap();
        }
        House { laptop, laptop_wire, phone, phone_wire, bob, bob_wire, space, folder }
    }

    fn remove_bob(&mut self) {
        let bob = self.bob.person(&self.space).unwrap();
        self.laptop.remove_person(&self.space, &bob).unwrap();
    }

    fn is_due(&self, streams: &Streams) -> bool {
        streams.streams(&self.space).unwrap().into_iter().find(|s| s.stream == self.folder).unwrap().due
    }
}

fn note(title: &str) -> serde_json::Value {
    json!({"kind": "note", "title": title})
}

/// Changes what a device keeps of a space besides its records.
fn change_state(streams: &Streams, space: &SpaceId, change: impl FnOnce(&mut serde_json::Value)) {
    let mut state = serde_json::from_str(&streams.store().space_state(space).unwrap().unwrap()).unwrap();
    change(&mut state);
    streams.store().set_space_state(space, &state.to_string()).unwrap();
}

#[test]
fn a_new_generation_that_breaks_off_goes_on() {
    let Some(url) = relay() else { return };
    // Wherever it breaks: before the generation is registered, before its record, before each link, before the write.
    for lose in [false, true] {
        for step in 0.. {
            let mut house = House::new(&url);
            house.remove_bob();
            let (space, folder) = (house.space.clone(), house.folder.clone());
            let mut posts = 0;
            let done = Arc::new(AtomicBool::new(true));
            let broke = done.clone();
            house.laptop_wire.does(move |method, _, _| {
                if !broke.load(Ordering::SeqCst) {
                    return Do::Fail;
                }
                posts += usize::from(method == "POST");
                if method == "POST" && posts > step {
                    broke.store(false, Ordering::SeqCst);
                    return if lose { Do::LoseAnswer } else { Do::Fail };
                }
                Do::Pass
            });
            house.laptop.write(&space, &folder, &note("two")).unwrap();
            let done = done.load(Ordering::SeqCst);
            assert_eq!(house.laptop.queued(&space).unwrap(), usize::from(!done));
            house.laptop_wire.passes();

            let report = house.laptop.sync(&space).unwrap();
            assert_eq!((report.queued, report.rejected.len()), (0, 0), "{lose} {step}: {report:?}");
            assert!(!house.is_due(&house.laptop), "{lose} {step}");
            house.laptop.write(&space, &folder, &note("three")).unwrap();
            house.phone.sync(&space).unwrap();
            assert_eq!(titles(&house.phone, &space, &folder), ["one", "two", "three"], "{lose} {step}");
            house.phone.write(&space, &folder, &note("four")).unwrap();
            house.laptop.sync(&space).unwrap();
            assert_eq!(titles(&house.laptop, &space, &folder), ["one", "two", "three", "four"], "{lose} {step}");
            if done {
                assert!(step > 3, "the write went after a renewal of several steps: {step}");
                break;
            }
        }
    }
}

#[test]
fn what_was_sealed_again_leaves_no_gap() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let (space, folder) = (house.space.clone(), house.folder.clone());
    // The relay takes the phone's second record, but the phone never learns; then the stream gets a new generation.
    house.phone.write(&space, &folder, &note("two")).unwrap();
    house.phone_wire.does(|_, target, _| if target.ends_with("/records") { Do::LoseAnswer } else { Do::Pass });
    let _ = house.phone.write(&space, &folder, &note("three"));
    house.phone_wire.passes();
    house.laptop.renew(&space, &folder).unwrap();
    house.phone.sync(&space).unwrap();
    house.phone.write(&space, &folder, &note("four")).unwrap();
    for streams in [&mut house.laptop, &mut house.bob] {
        let report = streams.sync(&space).unwrap();
        assert_eq!((report.refused, report.missing), (0, 0), "{report:?}");
        assert_eq!(titles(streams, &space, &folder), ["one", "two", "three", "four"]);
    }
}

#[test]
fn what_was_written_before_a_generation_of_ones_own_is_read() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let (space, folder) = (house.space.clone(), house.folder.clone());
    // The laptop makes a generation without having read what the phone wrote before it.
    house.phone.write(&space, &folder, &note("two")).unwrap();
    house.laptop.renew(&space, &folder).unwrap();
    let report = house.laptop.sync(&space).unwrap();
    assert_eq!((report.received, report.refused, report.missing), (1, 0, 0), "{report:?}");
    assert_eq!(titles(&house.laptop, &space, &folder), ["one", "two"]);
}

#[test]
fn an_explicit_renewal_goes_on_too() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let (space, folder) = (house.space.clone(), house.folder.clone());
    let of_folder = format!("{folder}/generations");
    let mut lost = false;
    house.laptop_wire.does(move |_, target, _| match () {
        () if lost => Do::Fail,
        () if target.ends_with(&of_folder) => {
            lost = true;
            Do::LoseAnswer
        }
        () => Do::Pass,
    });
    assert!(house.laptop.renew(&space, &folder).is_err());
    assert!(house.is_due(&house.laptop));
    house.laptop_wire.passes();
    house.laptop.sync(&space).unwrap();
    assert!(!house.is_due(&house.laptop));
    house.phone.sync(&space).unwrap();
    house.phone.write(&space, &folder, &note("two")).unwrap();
    house.laptop.sync(&space).unwrap();
    assert_eq!(titles(&house.laptop, &space, &folder), ["one", "two"]);
    let streams = house.laptop.store().stream_keys(&space, &folder).unwrap();
    assert_eq!(streams.keys().copied().collect::<Vec<_>>(), [0, 1], "one new generation, not two");
}

#[test]
fn someone_who_left_during_a_renewal_gets_nothing_of_the_next() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let (space, folder) = (house.space.clone(), house.folder.clone());
    // A renewal breaks before its links; then Bob is removed: the key made before is not good enough.
    let of_folder = format!("{folder}/generations");
    let mut after = None;
    house.laptop_wire.does(move |_, target, _| {
        if let Some(left) = &mut after {
            if *left == 0 {
                return Do::Fail;
            }
            *left -= 1;
        } else if target.ends_with(&of_folder) {
            after = Some(1);
        }
        Do::Pass
    });
    assert!(house.laptop.renew(&space, &folder).is_err());
    house.laptop_wire.passes();
    house.remove_bob();
    house.laptop.write(&space, &folder, &note("two")).unwrap();
    let generations = house.laptop.store().stream_keys(&space, &folder).unwrap();
    assert_eq!(generations.keys().copied().collect::<Vec<_>>(), [0, 1, 2]);
    assert!(!house.is_due(&house.laptop));
    house.phone.sync(&space).unwrap();
    assert_eq!(titles(&house.phone, &space, &folder), ["one", "two"]);
}

#[test]
fn what_is_written_while_another_device_renews_is_sent_later() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    house.remove_bob();
    let (space, folder) = (house.space.clone(), house.folder.clone());
    // The laptop is off right after it registered a new generation of the folder.
    let of_folder = format!("{folder}/generations");
    let mut off = false;
    house.laptop_wire.does(move |_, target, _| {
        if off {
            return Do::Fail;
        }
        off = target.ends_with(&of_folder);
        Do::Pass
    });
    house.laptop.write(&space, &folder, &note("laptop")).unwrap();

    house.phone.write(&space, &folder, &note("phone")).unwrap();
    house.phone.write(&space, &folder, &note("phone again")).unwrap();
    // Another stream is not held up.
    let root = house.phone.space_stream(&space).unwrap();
    house.phone.write(&space, &root, &note("elsewhere")).unwrap();
    let report = house.phone.sync(&space).unwrap();
    assert_eq!((report.queued, report.rejected.len()), (2, 0), "{report:?}");
    let delayed = house.phone.delayed(&space).unwrap();
    assert_eq!(delayed.len(), 1, "{delayed:?}");
    assert_eq!((&delayed[0].stream, delayed[0].kind.as_str()), (&folder, "event"));
    assert!(delayed[0].reason.contains("latest generation"), "{delayed:?}");

    house.laptop_wire.passes();
    house.laptop.sync(&space).unwrap();
    assert_eq!(titles(&house.laptop, &space, &root), ["elsewhere"]);
    let report = house.phone.sync(&space).unwrap();
    assert_eq!((report.sent, report.queued, report.rejected.len()), (2, 0, 0), "{report:?}");
    assert!(house.phone.delayed(&space).unwrap().is_empty());
    house.laptop.sync(&space).unwrap();
    let mut all = titles(&house.laptop, &space, &folder);
    all.sort();
    assert_eq!(all, ["laptop", "one", "phone", "phone again"]);
}

#[test]
fn what_waits_for_another_device_does_not_wait_for_ever() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let (space, folder) = (house.space.clone(), house.folder.clone());
    house.phone_wire.does(|method, target, _| match method {
        "POST" if target.ends_with("/records") => {
            Do::Say(403, json!({ "code": "generation", "error": "not the newest" }))
        }
        _ => Do::Pass,
    });
    house.phone.write(&space, &folder, &note("two")).unwrap();
    for _ in 0..8 {
        assert_eq!(house.phone.sync(&space).unwrap().queued, 1);
    }
    // More than a week later.
    change_state(&house.phone, &space, |state| {
        for held in state["held"].as_object_mut().unwrap().values_mut() {
            held["since"] = json!(held["since"].as_u64().unwrap() - 8 * 86_400);
        }
    });
    let report = house.phone.sync(&space).unwrap();
    assert_eq!((report.queued, report.rejected.len()), (0, 1), "{report:?}");
    assert!(house.phone.delayed(&space).unwrap().is_empty());
}

#[test]
fn a_refusal_that_may_pass_is_not_final() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let (space, folder) = (house.space.clone(), house.folder.clone());
    for (n, (status, text, stays)) in [
        (503, "busy", true),
        (408, "too slow", true),
        (429, "slow down", true),
        (413, "request entity too large", true),
        (403, "not allowed", false),
        (400, "not a record", false),
    ]
    .into_iter()
    .enumerate()
    {
        house.phone_wire.does(move |method, target, _| match method {
            "POST" if target.ends_with("/records") => Do::Say(status, json!({ "error": text })),
            _ => Do::Pass,
        });
        let title = format!("note {n}");
        assert_eq!(house.phone.write(&space, &folder, &note(&title)).is_ok(), stays, "{status} {text}");
        assert_eq!(house.phone.queued(&space).unwrap(), usize::from(stays), "{status} {text}");
        house.phone_wire.passes();
        let report = house.phone.sync(&space).unwrap();
        assert_eq!((report.sent, report.queued), (usize::from(stays), 0), "{status} {text}: {report:?}");
        house.laptop.sync(&space).unwrap();
        assert_eq!(titles(&house.laptop, &space, &folder).contains(&title), stays, "{status} {text}");
    }
}

/// A relay that fails at one entry, for good, says so, and holds up nothing but what needs that entry.
#[test]
fn what_the_relay_fails_at_is_named_and_the_rest_goes_on() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let (space, folder) = (house.space.clone(), house.folder.clone());
    let root = house.phone.space_stream(&space).unwrap();
    house.phone = house.phone.with_blobs(Arc::new(MemoryBlobs::new()));
    let puts = Arc::new(Mutex::new(0));
    let fails = |wire: &Wire| {
        let puts = puts.clone();
        wire.does(move |method, target, _| match method {
            "PUT" if target.contains("/originals/") => {
                *puts.lock().unwrap() += 1;
                Do::Say(500, json!({ "error": "the database says no" }))
            }
            _ => Do::Pass,
        });
    };
    fails(&house.phone_wire);
    let parts = house.phone.put_original(&space, &folder, b"a picture").unwrap();
    house.phone.write(&space, &folder, &note("of the picture")).unwrap();
    house.phone.write(&space, &root, &note("elsewhere")).unwrap();
    let delayed = house.phone.delayed(&space).unwrap();
    assert_eq!(delayed.len(), 1, "{delayed:?}");
    assert_eq!((&delayed[0].stream, delayed[0].kind.as_str(), &delayed[0].hashes), (&folder, "original", &parts));
    assert!(delayed[0].reason.contains("500") && delayed[0].reason.contains("says no"), "{delayed:?}");
    house.laptop.sync(&space).unwrap();
    assert_eq!(titles(&house.laptop, &space, &root), ["elsewhere"]);
    assert_eq!(titles(&house.laptop, &space, &folder), ["one"], "nothing before what it needs");
    // Never given up.
    for _ in 0..8 {
        assert_eq!(house.phone.sync(&space).unwrap().queued, 2);
    }
    change_state(&house.phone, &space, |state| {
        for held in state["held"].as_object_mut().unwrap().values_mut() {
            held["since"] = json!(held["since"].as_u64().unwrap() - 30 * 86_400);
        }
    });
    let report = house.phone.sync(&space).unwrap();
    assert_eq!((report.queued, report.rejected.len()), (2, 0), "{report:?}");

    // A relay that fails at everything is not asked about every entry.
    let mut others = Vec::new();
    for _ in 0..5 {
        let other = house.phone.new_stream(&space, &Parent::Stream(root.clone())).unwrap();
        house.phone.put_original(&space, &other, b"another picture").unwrap();
        others.push(other);
    }
    *puts.lock().unwrap() = 0;
    house.phone.sync(&space).unwrap();
    assert_eq!(*puts.lock().unwrap(), 3);

    house.phone_wire.passes();
    let report = house.phone.sync(&space).unwrap();
    assert_eq!((report.queued, report.rejected.len()), (0, 0), "{report:?}");
    assert!(house.phone.delayed(&space).unwrap().is_empty());
    house.laptop.sync(&space).unwrap();
    assert_eq!(titles(&house.laptop, &space, &folder), ["one", "of the picture"]);
    assert_eq!(house.laptop.original(&space, &folder, &parts).unwrap(), b"a picture");

    // What is refused for good is named by its hash, too; also a signed event.
    house.phone_wire.does(|_, _, _| Do::Fail);
    let plain = house.phone.write(&space, &folder, &note("plain")).unwrap();
    let signed = house.phone.write_signed(&space, &folder, &note("signed")).unwrap();
    house.phone_wire.does(|method, target, _| match method {
        "POST" if target.ends_with("/records") => Do::Say(400, json!({ "error": "not a record" })),
        _ => Do::Pass,
    });
    let rejected = house.phone.sync(&space).unwrap().rejected;
    let named: Vec<_> = rejected.iter().map(|rejected| rejected.hashes.clone()).collect();
    assert_eq!(named, [vec![plain], vec![signed.id()]]);
}

/// What the relay means is in its code, whatever its words are.
#[test]
fn a_refusal_is_told_by_its_code() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let (space, folder) = (house.space.clone(), house.folder.clone());
    for (n, (status, answer, stays)) in [
        (413, json!({ "code": "full", "error": "kein Platz" }), true),
        (409, json!({ "code": "again", "error": "noch einmal" }), true),
        (403, json!({ "code": "generation", "latest": 1, "error": "zu alt" }), true),
        (413, json!({ "code": "too_large", "error": "the storage" }), false),
        (403, json!({ "code": "not_allowed", "error": "not with this token" }), false),
        // A code this version does not know is as none.
        (413, json!({ "code": "unheard_of", "error": "zu viel" }), true),
    ]
    .into_iter()
    .enumerate()
    {
        let said = answer.clone();
        house.phone_wire.does(move |method, target, _| match method {
            "POST" if target.ends_with("/records") => Do::Say(status, said.clone()),
            _ => Do::Pass,
        });
        let title = format!("note {n}");
        assert_eq!(house.phone.write(&space, &folder, &note(&title)).is_ok(), stays, "{status} {answer}");
        assert_eq!(house.phone.queued(&space).unwrap(), usize::from(stays), "{status} {answer}");
        house.phone_wire.passes();
        let report = house.phone.sync(&space).unwrap();
        assert_eq!((report.sent, report.queued), (usize::from(stays), 0), "{status} {answer}: {report:?}");
    }
}

#[test]
fn only_the_relay_s_word_removes_a_device() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let space = house.space.clone();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    for (answer, removed) in [
        (json!({ "code": "clock", "now": now + 3600, "error": "die Uhr" }), false),
        (json!({ "code": "deactivated", "error": "gesperrt" }), false),
        (json!({ "error": "log in at the proxy first" }), false),
        (json!({ "code": "removed", "error": "unbekannt" }), true),
    ] {
        let said = answer.clone();
        house.phone_wire.does(move |_, _, _| Do::Say(401, said.clone()));
        let error = house.phone.sync(&space).unwrap_err();
        assert_eq!(kernoid_spaces::streams::is_removed(&error), removed, "{answer}: {error}");
        assert_eq!(error.to_string().contains("clock is wrong by 3"), answer["code"] == "clock", "{error}");
    }
    house.phone_wire.passes();
    house.phone.sync(&space).unwrap();
}

#[test]
fn a_device_that_may_no_longer_write_is_told_so() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let (space, folder) = (house.space.clone(), house.folder.clone());
    let bob = house.bob.person(&space).unwrap();
    house.bob_wire.does(|_, _, _| Do::Fail);
    house.bob.write(&space, &folder, &note("too late")).unwrap();
    house.laptop.set_permissions(&space, &bob, &[]).unwrap();
    house.bob_wire.passes();
    let report = house.bob.sync(&space).unwrap();
    assert_eq!((report.queued, report.rejected.len()), (0, 1), "{report:?}");
}

#[test]
fn streams_are_due_when_someone_left_whatever_breaks_off_then() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let space = house.space.clone();
    // Bob's phone is removed by Alice: his tablet learns it, and makes a new key for him first – which breaks off.
    let mut second = device("bob-phone");
    let invitation = house.bob.invite(&space, false).unwrap();
    second.join(&invitation, None, None).unwrap();
    house.bob.sync(&space).unwrap();
    second.sync(&space).unwrap();
    house.laptop.sync(&space).unwrap();
    house.laptop.remove_device(&space, &second.device_id(&space).unwrap()).unwrap();
    assert!(house.is_due(&house.laptop));
    house.bob_wire.does(|method, target, _| match method {
        "POST" if target.ends_with("/roster") => Do::Fail,
        _ => Do::Pass,
    });
    let _ = house.bob.sync(&space);
    assert!(house.is_due(&house.bob));
    house.bob_wire.passes();
    house.bob.sync(&space).unwrap();
    assert!(house.is_due(&house.bob), "until it is written to");
    house.bob.write(&space, &house.folder, &note("two")).unwrap();
    assert!(!house.is_due(&house.bob));
}

#[test]
fn more_streams_than_a_relay_follows_at_once() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let (space, folder) = (house.space.clone(), house.folder.clone());
    // Most of them the relay does not know: it says so for each, and answers for the others.
    for _ in 0..2100 {
        let stream = StreamId::generate();
        house.phone.store().add_stream(&space, &stream, false).unwrap();
        house.phone.store().put_stream_key(&space, &stream, 0, &StreamKey::generate()).unwrap();
    }
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    house.phone_wire.does(move |_, target, body| {
        if target.ends_with("/follow") {
            seen.lock().unwrap().push(serde_json::from_slice::<Vec<serde_json::Value>>(body).unwrap().len());
        }
        Do::Pass
    });
    house.laptop.write(&space, &folder, &note("two")).unwrap();
    house.phone.sync(&space).unwrap();
    let asked = asked.lock().unwrap();
    assert!(asked.iter().all(|asked| *asked <= 1000) && asked.iter().sum::<usize>() > 2100, "{asked:?}");
    assert_eq!(titles(&house.phone, &space, &folder), ["one", "two"]);
}

#[test]
fn a_long_log_is_read_to_its_end() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let (space, folder) = (house.space.clone(), house.folder.clone());
    for number in 0..7 {
        house.laptop.write(&space, &folder, &note(&number.to_string())).unwrap();
    }
    // A relay with little to say at once.
    house.phone_wire.does(|_, url, _| if url.ends_with("/follow") { Do::Shorten(2) } else { Do::Pass });
    let report = house.phone.sync(&space).unwrap();
    assert_eq!(report.missing, 0, "{report:?}");
    assert_eq!(titles(&house.phone, &space, &folder).len(), 8);
}

#[test]
fn a_roster_that_grows_while_a_log_is_read_refuses_nobody() {
    let Some(url) = relay() else { return };
    let House { mut laptop, mut phone, phone_wire, space, folder, .. } = House::new(&url);
    // Before each part the phone asks for, somebody joins, and the laptop writes having seen that.
    let (at, to, mut parts) = (space.clone(), folder.clone(), 0);
    phone_wire.does(move |_, url, _| {
        if !url.ends_with("/follow") {
            return Do::Pass;
        }
        if parts < 4 {
            laptop.add_person(&at, Some("Someone"), &[]).unwrap();
            laptop.write(&at, &to, &note(&parts.to_string())).unwrap();
            parts += 1;
        }
        Do::Shorten(1)
    });
    let report = phone.sync(&space).unwrap();
    assert_eq!((report.refused, report.missing), (0, 0), "{report:?}");
    assert_eq!(titles(&phone, &space, &folder), ["one", "0", "1", "2", "3"]);
}

#[test]
fn an_invitation_is_good_for_a_day() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let space = house.space.clone();
    let mut carol = device("carol-phone");
    let invitation = house.laptop.invite(&space, true).unwrap();
    change_state(&house.laptop, &space, |state| {
        for invited in state["invited"].as_array_mut().unwrap() {
            invited["made"] = json!(invited["made"].as_u64().unwrap() - 2 * 86_400);
        }
    });
    carol.join(&invitation, None, Some("Carol")).unwrap();
    assert!(house.laptop.sync(&space).unwrap().added.is_empty());
    assert!(carol.sync(&space).unwrap().waiting);
}

/// An invitation for a new person that lets nobody in by itself; its text and what it is known by.
fn invited_to_be_asked(house: &House) -> (String, kernoid_core::Sha256Hash) {
    let inviting =
        Inviting { new_person: true, permissions: vec![Permission::Write], asks: true, ..Inviting::default() };
    let invitation = house.laptop.invite_as(&house.space, &inviting).unwrap();
    let id = invitation_id(&invitation).unwrap();
    (invitation, id)
}

#[test]
fn nobody_comes_in_unasked_with_an_invitation_that_asks() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let space = house.space.clone();
    let (invitation, id) = invited_to_be_asked(&house);
    // Someone who found the invitation is first, and calls themselves Carol, too.
    let (mut thief, mut carol) = (device("carol-laptop"), device("carol-phone"));
    for guest in [&mut thief, &mut carol] {
        guest.join(&invitation, Some("Phone"), Some("Carol")).unwrap();
    }
    for _ in 0..2 {
        let report = house.laptop.sync(&space).unwrap();
        assert!(report.added.is_empty());
        let asked: Vec<_> = report.asking.iter().map(|asking| Some(asking.request)).collect();
        assert_eq!(asked, [thief.asked_with(&space).unwrap(), carol.asked_with(&space).unwrap()]);
        for (asking, guest) in report.asking.iter().zip([&thief, &carol]) {
            assert_eq!((asking.invitation, asking.device), (id, guest.device_id(&space).unwrap()));
            assert_eq!(asking.device_name.as_deref().zip(asking.person_name.as_deref()), Some(("Phone", "Carol")));
        }
    }
    for guest in [&mut thief, &mut carol] {
        assert!(guest.sync(&space).unwrap().waiting);
        assert!(guest.roster(&space).unwrap().records().is_empty());
        assert!(guest.streams(&space).unwrap().is_empty());
    }

    // The choice outlasts a relay that cannot be reached, and one that refuses for now.
    let chosen = carol.asked_with(&space).unwrap().unwrap();
    house.laptop.let_in(&space, &id, &chosen).unwrap();
    for answer in [Do::Fail, Do::Say(409, json!({ "error": "not the next record" }))] {
        let mut answer = Some(answer);
        house.laptop_wire.does(move |method, url, _| match method {
            "POST" if url.ends_with("/roster") => answer.take().unwrap_or(Do::Fail),
            _ => Do::Pass,
        });
        assert!(house.laptop.sync(&space).map_or(true, |report| report.added.is_empty()));
    }
    house.laptop_wire.passes();
    let report = house.laptop.sync(&space).unwrap();
    assert_eq!(report.added, [carol.device_id(&space).unwrap()]);
    assert!(report.asking.is_empty(), "the invitation is used: {report:?}");
    assert!(!carol.sync(&space).unwrap().waiting);
    assert_eq!(titles(&carol, &space, &house.folder), ["one"]);
    assert_eq!(carol.asked_with(&space).unwrap(), None);
    assert!(house.laptop.sync(&space).unwrap().added.is_empty());
    assert!(thief.sync(&space).unwrap().waiting);
    assert!(house.laptop.let_in(&space, &id, &thief.asked_with(&space).unwrap().unwrap()).is_err());
}

/// The relay adds a device, and its answer is lost: the next synchronisation says who came in, and nobody follows.
#[test]
fn an_invitation_is_good_once_whatever_becomes_of_the_relays_answer() {
    let Some(url) = relay() else { return };
    for asks in [false, true] {
        let mut house = House::new(&url);
        let space = house.space.clone();
        let inviting = Inviting { new_person: true, asks, ..Inviting::default() };
        // The phone removes one, too.
        let alice = house.laptop.person(&space).unwrap();
        house.laptop.set_permissions(&space, &alice, &[Permission::Write, Permission::Members]).unwrap();
        // The next synchronisation, the invitation taken back before it, or the device removed by another one before it.
        for (round, between) in ["nothing", "withdrawn", "invited", "removed"].into_iter().enumerate() {
            let invitation = house.laptop.invite_as(&space, &inviting).unwrap();
            let id = invitation_id(&invitation).unwrap();
            let (mut carol, mut late) = (device(&format!("carol-{round}")), device(&format!("late-{round}")));
            carol.join(&invitation, None, Some("Carol")).unwrap();
            let request = carol.asked_with(&space).unwrap().unwrap();
            if asks {
                house.laptop.let_in(&space, &id, &request).unwrap();
            }
            house.laptop_wire.does(|method, url, _| match method {
                "POST" if url.ends_with("/roster") => Do::LoseAnswer,
                _ => Do::Pass,
            });
            assert!(house.laptop.sync(&space).is_err());
            house.laptop_wire.passes();
            let came = carol.device_id(&space).unwrap();
            assert!(!carol.sync(&space).unwrap().waiting, "the relay has it");
            match between {
                "withdrawn" => assert!(house.laptop.withdraw(&space, &id).unwrap(), "not known here yet"),
                "invited" => drop(house.laptop.invite(&space, false).unwrap()),
                "removed" => {
                    house.phone.sync(&space).unwrap();
                    house.phone.remove_device(&space, &came).unwrap();
                }
                _ => {}
            }
            late.join(&invitation, None, Some("Late")).unwrap();
            if between == "nothing" {
                house.laptop.invite(&space, false).unwrap();
                house.laptop_wire.does(|_, url, _| if url.ends_with("/requests") { Do::Fail } else { Do::Pass });
                assert!(house.laptop.sync(&space).is_err(), "said again after a break");
                house.laptop_wire.passes();
            }
            let report = house.laptop.sync(&space).unwrap();
            let added = if between == "removed" { vec![] } else { vec![came] };
            assert_eq!(report.added, added, "{between}, asks: {asks}");
            assert!(report.asking.is_empty(), "{report:?}");
            if between != "removed" {
                assert_eq!(house.laptop.came_with(&space, &came).unwrap(), Some(id));
            }
            let report = house.laptop.sync(&space).unwrap();
            assert!(report.added.is_empty() && report.asking.is_empty(), "said once: {report:?}");
            assert!(late.sync(&space).unwrap().waiting);
            assert!(!house.laptop.withdraw(&space, &id).unwrap());
            assert!(house.laptop.let_in(&space, &id, &late.asked_with(&space).unwrap().unwrap()).is_err());
        }
    }
}

/// Who came in is named by the first synchronisation that returns a report: what broke off before, or a change that let
/// them in, keeps nobody back.
#[test]
fn who_came_in_is_named_whatever_breaks_off_afterwards() {
    let Some(url) = relay() else { return };
    for how in ["broken off after", "the second answer lost", "behind", "a change", "a change, then removed"] {
        let mut house = House::new(&url);
        let space = house.space.clone();
        let mut guests = ["carol", "dave"].map(device);
        let mut with = vec![];
        for guest in &mut guests {
            let invitation = house.laptop.invite(&space, true).unwrap();
            guest.join(&invitation, None, Some("Guest")).unwrap();
            with.push(invitation_id(&invitation).unwrap());
        }
        let mut came = guests.each_ref().map(|guest| guest.device_id(&space).unwrap()).to_vec();
        let mut posts = 0;
        house.laptop_wire.does(move |method, url, body| {
            let roster = method == "POST" && url.ends_with("/roster");
            posts += usize::from(roster);
            match how {
                "broken off after" if posts == 2 && !roster => Do::Fail,
                "the second answer lost" if posts == 2 && roster => Do::LoseAnswer,
                // A relay that lost every record.
                "behind" if url.ends_with("/follow") => {
                    let asked: Vec<serde_json::Value> = serde_json::from_slice(body).unwrap();
                    let none = asked.iter().map(|ask| (ask["stream"].as_str().unwrap().into(), json!({"records": []})));
                    Do::Say(200, json!({"streams": none.collect::<serde_json::Map<_, _>>()}))
                }
                _ => Do::Pass,
            }
        });
        match how {
            "a change" | "a change, then removed" => {
                let alice = house.laptop.person(&space).unwrap();
                house.laptop.set_permissions(&space, &alice, &[Permission::Write, Permission::Members]).unwrap();
            }
            "behind" => assert!(matches!(house.laptop.sync(&space), Err(SyncError::RelayBehind(_)))),
            _ => assert!(house.laptop.sync(&space).is_err(), "{how}"),
        }
        house.laptop_wire.passes();
        if how == "a change, then removed" {
            house.laptop.remove_device(&space, &came.remove(0)).unwrap();
            with.remove(0);
        }
        let mut added = house.laptop.sync(&space).unwrap().added;
        for (device, with) in came.iter().zip(&with) {
            assert_eq!(house.laptop.came_with(&space, device).unwrap(), Some(*with), "{how}");
        }
        added.sort();
        came.sort();
        assert_eq!(added, came, "{how}");
        assert!(house.laptop.sync(&space).unwrap().added.is_empty(), "named once: {how}");
    }
}

/// What the relay refused for good is named by the first synchronisation that returns a report – but not what the
/// program was told of as an error.
#[test]
fn what_was_refused_for_good_is_named_whatever_breaks_off_afterwards() {
    let Some(url) = relay() else { return };
    let mut wrong = vec![];
    for how in ["broken off after", "a change", "another write", "a new generation"] {
        let mut house = House::new(&url);
        let (space, folder) = (house.space.clone(), house.folder.clone());
        house.laptop_wire.does(|_, _, _| Do::Fail);
        let first = house.laptop.write(&space, &folder, &note("first")).unwrap();
        let mut records = 0;
        house.laptop_wire.does(move |method, url, _| {
            if method == "POST" && url.ends_with("/records") {
                records += 1;
                if records == 1 || how == "another write" {
                    return Do::Say(400, json!({"error": "not a record"}));
                }
            }
            if how == "broken off after" && url.ends_with("/follow") { Do::Fail } else { Do::Pass }
        });
        match how {
            "a change" => {
                let alice = house.laptop.person(&space).unwrap();
                house.laptop.set_permissions(&space, &alice, &[Permission::Write, Permission::Members]).unwrap();
            }
            "another write" => {
                let error = house.laptop.write(&space, &folder, &note("second")).unwrap_err();
                assert!(error.to_string().contains("not a record"), "{error}");
            }
            "a new generation" => {
                house.laptop.renew(&space, &folder).unwrap();
            }
            _ => assert!(house.laptop.sync(&space).is_err()),
        }
        house.laptop_wire.passes();
        assert_eq!(house.laptop.queued(&space).unwrap(), 0, "{how}");
        let rejected = house.laptop.sync(&space).unwrap().rejected;
        let named: Vec<_> = rejected.iter().flat_map(|rejected| rejected.hashes.clone()).collect();
        if named != [first] {
            wrong.push(format!("{how}: {} named", named.len()));
        }
        assert!(house.laptop.sync(&space).unwrap().rejected.is_empty(), "named once: {how}");
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// What was read, sent and passed over is in the first report that is returned, too.
#[test]
fn what_was_read_is_told_whatever_breaks_off_afterwards() {
    let Some(url) = relay() else { return };
    let mut wrong = vec![];
    for how in ["nothing", "broken off after", "a change"] {
        let mut house = House::new(&url);
        let (space, folder) = (house.space.clone(), house.folder.clone());
        house.laptop.sync(&space).unwrap();
        let below = house.bob.new_stream(&space, &Parent::Stream(folder.clone())).unwrap();
        house.bob.write(&space, &folder, &note("for the folder")).unwrap();
        house.bob.write(&space, &below, &note("below it")).unwrap();
        house.laptop_wire.does(|_, _, _| Do::Fail);
        house.laptop.write(&space, &folder, &note("of the laptop")).unwrap();
        let mut follows = 0;
        house.laptop_wire.does(move |_, url, _| {
            follows += usize::from(url.ends_with("/follow"));
            // The first brings the folder's news, the second what is below.
            if how == "broken off after" && follows == 2 { Do::Fail } else { Do::Pass }
        });
        match how {
            "a change" => {
                let alice = house.laptop.person(&space).unwrap();
                house.laptop.set_permissions(&space, &alice, &[Permission::Write, Permission::Members]).unwrap();
            }
            "broken off after" => assert!(house.laptop.sync(&space).is_err()),
            _ => {}
        }
        house.laptop_wire.passes();
        let report = house.laptop.sync(&space).unwrap();
        if (report.received, &report.new_streams[..], report.sent) != (2, &[below][..], 1) {
            wrong.push(format!("{how}: {report:?}"));
        }
        let report = house.laptop.sync(&space).unwrap();
        assert_eq!((report.received, report.new_streams.len(), report.sent), (0, 0, 0), "told once: {how}");
    }

    // Nothing stays to be told for a program that takes no report.
    let mut house = House::new(&url);
    let (space, folder) = (house.space.clone(), house.folder.clone());
    house.laptop.sync(&space).unwrap();
    for title in ["read on", "caught up"] {
        house.bob.write(&space, &folder, &note(title)).unwrap();
        if title == "read on" { house.laptop.read_on(&space) } else { house.laptop.catch_up(&space) }.unwrap();
    }
    assert_eq!(house.laptop.sync(&space).unwrap(), Default::default());

    // A relay that hands out something that is no record, and not what was read before.
    let folder = house.folder.to_string();
    house.laptop_wire.does(move |_, url, body| {
        if !url.ends_with("/follow") {
            return Do::Pass;
        }
        let asked: Vec<serde_json::Value> = serde_json::from_slice(body).unwrap();
        let of_folder = asked.iter().find(|ask| ask["stream"] == json!(folder)).unwrap();
        let position = of_folder["after"].as_i64().unwrap() + 2;
        let mut streams = serde_json::Map::new();
        streams.insert(folder.clone(), json!({"records": [{"position": position, "record": "none"}]}));
        Do::Say(200, json!({ "streams": streams }))
    });
    assert!(matches!(house.laptop.sync(&space), Err(SyncError::RelayBehind(_))));
    house.laptop_wire.passes();
    let refused = [house.laptop.sync(&space).unwrap().refused, house.laptop.sync(&space).unwrap().refused];
    if refused != [1, 0] {
        wrong.push(format!("passed over: {refused:?}"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Another request with the same invitation, tried before it is known that the first one came in, changes nothing.
#[test]
fn a_second_try_does_not_forget_who_came_first() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let space = house.space.clone();
    let invitation = house.laptop.invite(&space, true).unwrap();
    let (mut carol, mut late) = (device("carol-phone"), device("late-phone"));
    for guest in [&mut carol, &mut late] {
        guest.join(&invitation, None, Some("Guest")).unwrap();
    }
    // The relay adds the first and something on the way answers for it; the second it refuses, as the roster has moved on.
    let mut first = true;
    house.laptop_wire.does(move |method, url, _| {
        if method == "POST" && url.ends_with("/roster") && std::mem::take(&mut first) {
            Do::Replace(502)
        } else {
            Do::Pass
        }
    });
    let _ = house.laptop.sync(&space);
    house.laptop_wire.passes();
    assert_eq!(house.laptop.sync(&space).unwrap().added, [carol.device_id(&space).unwrap()]);
    assert!(house.laptop.sync(&space).unwrap().added.is_empty());
    assert!(!carol.sync(&space).unwrap().waiting);
    assert!(late.sync(&space).unwrap().waiting);
}

/// The identity of a device does not cover the key that the space's keys are sealed to; what is chosen does.
#[test]
fn who_is_let_in_is_the_whole_request() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let space = house.space.clone();
    let inviting = Inviting { asks: true, ..Inviting::default() };
    let invitation = house.laptop.invite_as(&space, &inviting).unwrap();
    let id = invitation_id(&invitation).unwrap();
    let secret = invitation.split_once("#streams=").unwrap().1.split('.').nth(1).unwrap();
    let secret: [u8; 16] = from_base64url(secret).unwrap().try_into().unwrap();
    let raw = Raw { keys: HybridKeys::generate(D), relay: url, transport: default_transport() };
    let first = Device::new(&raw.keys, PersonId::generate(), "phone".parse().unwrap(), None);
    let other = Device { receiving: Bytes(HybridKeys::generate(D).receiving().0.clone()), ..first.clone() };
    let mut ask = |device: &Device| {
        let body = to_root(&Joining::new(&secret, device.clone(), None)).unwrap();
        assert_eq!(raw.send("POST", &format!("/v2/spaces/{space}/requests"), None, Some(body)), 201);
        let report = house.laptop.sync(&space).unwrap();
        assert!(report.added.is_empty(), "{report:?}");
        let [asking] = &report.asking[..] else { panic!("{report:?}") };
        assert_eq!(asking.device, first.id);
        house.laptop.let_in(&space, &id, &asking.request).unwrap();
        asking.request
    };
    let (one, another) = (ask(&first), ask(&other));
    assert_ne!(one, another);
    assert_eq!(house.laptop.sync(&space).unwrap().added, [first.id], "the one chosen last");
}

#[test]
fn an_invitation_is_taken_back_and_lasts_as_long_as_it_says() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let space = house.space.clone();
    let lasting = |lasts| Inviting { new_person: true, lasts: Some(lasts), ..Inviting::default() };
    for lasts in [0, 86_401] {
        assert!(house.laptop.invite_as(&space, &lasting(lasts)).is_err());
    }
    // Taken back before and after someone asked, with and without a choice.
    for (asked, chosen) in [(false, false), (true, false), (true, true)] {
        let (invitation, id) = invited_to_be_asked(&house);
        let mut carol = device("carol-phone");
        if asked {
            carol.join(&invitation, None, Some("Carol")).unwrap();
            assert_eq!(house.laptop.sync(&space).unwrap().asking.len(), 1);
        }
        if chosen {
            house.laptop.let_in(&space, &id, &carol.asked_with(&space).unwrap().unwrap()).unwrap();
        }
        assert!(house.laptop.withdraw(&space, &id).unwrap());
        assert!(!house.laptop.withdraw(&space, &id).unwrap());
        assert!(house.laptop.let_in(&space, &id, &id).is_err());
        if !asked {
            carol.join(&invitation, None, Some("Carol")).unwrap();
        }
        let report = house.laptop.sync(&space).unwrap();
        assert!(report.added.is_empty() && report.asking.is_empty(), "{report:?}");
        assert!(carol.sync(&space).unwrap().waiting);
    }
    // One that does not ask is taken back, too, and nobody is chosen for it.
    let plain = house.laptop.invite(&space, true).unwrap();
    let id = invitation_id(&plain).unwrap();
    assert!(house.laptop.let_in(&space, &id, &id).is_err());
    assert!(house.laptop.withdraw(&space, &id).unwrap());

    for (older, added) in [(3_500, 1), (3_700, 0)] {
        let invitation = house.laptop.invite_as(&space, &lasting(3_600)).unwrap();
        change_state(&house.laptop, &space, |state| {
            let invited = state["invited"].as_array_mut().unwrap().last_mut().unwrap();
            invited["made"] = json!(invited["made"].as_u64().unwrap() - older);
        });
        let mut dora = device("dora-phone");
        dora.join(&invitation, None, Some("Dora")).unwrap();
        assert_eq!(house.laptop.sync(&space).unwrap().added.len(), added, "{older}");
    }
}

/// A program of 0.14.0 or earlier on the same store does not know that an invitation asks: it must not let anyone in with
/// it. It takes what is kept for a secret in hexadecimal, and passes over what is none.
#[test]
fn earlier_versions_let_nobody_in_with_an_invitation_that_asks() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let space = house.space.clone();
    let (invitation, _) = invited_to_be_asked(&house);
    let mut carol = device("carol-phone");
    carol.join(&invitation, None, Some("Carol")).unwrap();
    change_state(&house.laptop, &space, |state| {
        let invited = state["invited"].as_array_mut().unwrap().last_mut().unwrap();
        assert!(kernoid_codec::hex::decode(invited["secret"].as_str().unwrap()).is_err());
        // What an earlier version writes back.
        invited.as_object_mut().unwrap().retain(|name, _| name != "chosen");
    });
    let report = house.laptop.sync(&space).unwrap();
    assert_eq!((report.added.len(), report.asking.len()), (0, 1), "it asks after going forward again, too");
}

/// Relays of 0.14.0 and earlier handed the roster to a device that waits, later ones hand it nothing: with what it has of it
/// from before, it goes on waiting when its relay is updated, and comes in.
#[test]
fn a_device_that_waits_goes_on_when_its_relay_is_updated() {
    let Some(url) = relay() else { return };
    for new_person in [false, true] {
        let mut house = House::new(&url);
        let space = house.space.clone();
        let wire = Wire::new();
        let mut carol =
            Streams::with_transport(D, "carol-phone".parse().unwrap(), Store::in_memory().unwrap(), wire.clone());
        let invitation = house.laptop.invite(&space, new_person).unwrap();
        carol.join(&invitation, None, new_person.then_some("Carol")).unwrap();
        assert!(carol.sync(&space).unwrap().waiting);
        assert!(carol.roster(&space).unwrap().records().is_empty());

        let records = house.laptop.roster(&space).unwrap().records().to_vec();
        let root = |record| serde_json::from_slice::<serde_json::Value>(&to_root(record).unwrap()).unwrap();
        let all = json!(records.iter().map(root).collect::<Vec<_>>());
        wire.does(move |method, _, _| if method == "GET" { Do::Say(200, all.clone()) } else { Do::Pass });
        assert!(carol.sync(&space).unwrap().waiting);
        let known = carol.roster(&space).unwrap().records().len();
        assert!(known > 1);

        wire.passes();
        for _ in 0..2 {
            assert!(carol.sync(&space).unwrap().waiting);
            assert_eq!(carol.waiting().unwrap(), std::slice::from_ref(&space));
            assert_eq!(carol.roster(&space).unwrap().records().len(), known);
        }
        assert_eq!(house.laptop.sync(&space).unwrap().added.len(), 1);
        assert!(!carol.sync(&space).unwrap().waiting);
        assert_eq!(titles(&carol, &space, &house.folder), ["one"]);

        // In the space, a relay that has nothing of the roster is behind, as before.
        wire.does(move |method, _, _| if method == "GET" { Do::Say(200, json!([])) } else { Do::Pass });
        let error = carol.sync(&space).unwrap_err();
        assert!(matches!(&error, SyncError::RelayBehind(streams) if streams.is_empty()), "{error}");
    }
}

/// A roster that does not begin as the invitation says is refused when the device is let in.
#[test]
fn a_roster_of_another_space_is_refused_on_coming_in() {
    let Some(url) = relay() else { return };
    let (mut house, other) = (House::new(&url), House::new(&url));
    let space = house.space.clone();
    let invitation = house.laptop.invite(&space, true).unwrap();
    let founding = base64url(&other.laptop.roster(&other.space).unwrap().founding().unwrap().0);
    let (rest, _) = invitation.rsplit_once('.').unwrap();
    let mut carol = device("carol-phone");
    carol.join(&format!("{rest}.{founding}"), None, Some("Carol")).unwrap();
    assert!(carol.sync(&space).unwrap().waiting);
    assert_eq!(house.laptop.sync(&space).unwrap().added.len(), 1);
    let error = carol.sync(&space).unwrap_err();
    assert!(error.to_string().contains("not the one of the space"), "{error}");
    assert!(carol.roster(&space).unwrap().records().is_empty());
}

#[test]
fn asking_to_join_goes_on_after_a_break() {
    let Some(url) = relay() else { return };
    for lose in [false, true] {
        let mut house = House::new(&url);
        let space = house.space.clone();
        let invitation = house.laptop.invite(&space, true).unwrap();
        let wire = Wire::new();
        let mut carol =
            Streams::with_transport(D, "carol-phone".parse().unwrap(), Store::in_memory().unwrap(), wire.clone());
        wire.does(move |method, _, _| match method {
            "POST" if lose => Do::LoseAnswer,
            _ => Do::Fail,
        });
        assert!(carol.join(&invitation, None, Some("Carol")).is_err());
        wire.passes();
        if lose {
            // The first request was taken: the same device again, not another one.
            assert_eq!(house.laptop.sync(&space).unwrap().added.len(), 1);
            carol.sync(&space).unwrap();
        } else {
            assert_eq!(carol.join(&invitation, None, Some("Carol")).unwrap(), space);
            assert_eq!(house.laptop.sync(&space).unwrap().added.len(), 1);
        }
        assert!(!carol.sync(&space).unwrap().waiting, "{lose}");
        assert_eq!(titles(&carol, &space, &house.folder), ["one"]);
        assert!(carol.join(&invitation, None, Some("Carol")).is_err(), "here already");
    }
}

#[test]
fn a_recovery_that_breaks_off_goes_on_with_the_same_device() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let space = house.space.clone();
    let (person, code) = house.laptop.add_person(&space, Some("Carol"), &[Permission::Write]).unwrap();
    let wire = Wire::new();
    let mut carol =
        Streams::with_transport(D, "carol-phone".parse().unwrap(), Store::in_memory().unwrap(), wire.clone());
    wire.does(|method, target, _| match method {
        "POST" if target.ends_with("/roster") => Do::LoseAnswer,
        _ => Do::Pass,
    });
    assert!(carol.recover(&url, &space, &code, None).is_err());
    wire.passes();
    carol.recover(&url, &space, &code, None).unwrap();
    assert_eq!(titles(&carol, &space, &house.folder), ["one"]);
    house.laptop.sync(&space).unwrap();
    let roster = house.laptop.roster(&space).unwrap();
    assert_eq!(roster.devices_of(&person).count(), 2, "the code's and hers");
}

#[test]
fn a_device_that_comes_in_again_sends_what_waited() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let (space, folder) = (house.space.clone(), house.folder.clone());
    let (person, code) = house.laptop.add_person(&space, Some("Carol"), &[Permission::Write]).unwrap();
    let wire = Wire::new();
    let mut carol =
        Streams::with_transport(D, "carol-phone".parse().unwrap(), Store::in_memory().unwrap(), wire.clone());
    carol.recover(&url, &space, &code, None).unwrap();
    // One the relay refuses for good, which no report has told yet.
    wire.does(|_, _, _| Do::Fail);
    let refused = carol.write(&space, &folder, &note("too long")).unwrap();
    wire.does(|_, url, _| match url {
        url if url.ends_with("/records") => Do::Say(400, json!({"error": "not a record"})),
        url if url.ends_with("/follow") => Do::Fail,
        _ => Do::Pass,
    });
    assert!(carol.sync(&space).is_err());
    wire.does(|_, _, _| Do::Fail);
    carol.write(&space, &folder, &note("on the train")).unwrap();
    // Meanwhile Carol is taken out and in again.
    house.laptop.remove_person(&space, &person).unwrap();
    let (_, code) = house.laptop.add_person(&space, Some("Carol"), &[Permission::Write]).unwrap();
    house.laptop.write(&space, &folder, &note("two")).unwrap();
    wire.passes();
    assert!(kernoid_spaces::streams::is_removed(&carol.sync(&space).unwrap_err()));
    #[cfg(feature = "vault")]
    assert!(!kernoid_spaces::vault::sync(&mut carol, &space).unwrap());
    assert_eq!(carol.queued(&space).unwrap(), 1, "kept");
    let report = carol.recover(&url, &space, &code, None).unwrap();
    assert_eq!((report.queued, report.rejected.len()), (0, 1), "{report:?}");
    assert_eq!(report.rejected[0].hashes, [refused]);
    house.laptop.sync(&space).unwrap();
    assert_eq!(titles(&house.laptop, &space, &folder), ["one", "on the train", "two"]);
    assert_eq!(titles(&carol, &space, &folder), ["one", "too long", "on the train", "two"]);
}

#[test]
fn a_code_is_kept_until_someone_came_in_with_it() {
    let Some(url) = relay() else { return };
    let mut house = House::new(&url);
    let space = house.space.clone();
    // The relay adds Carol, and the answer never arrives: her code is not lost with it.
    house.laptop_wire.does(|method, target, _| match method {
        "POST" if target.ends_with("/roster") => Do::LoseAnswer,
        _ => Do::Pass,
    });
    assert!(house.laptop.add_person(&space, Some("Carol"), &[]).is_err());
    house.laptop_wire.passes();
    house.laptop.sync(&space).unwrap();
    let codes = house.laptop.recovery_codes(&space).unwrap();
    assert_eq!(codes.len(), 1);
    let mut carol = device("carol-phone");
    carol.recover(&url, &space, &codes[0].1, None).unwrap();
    assert_eq!(carol.person(&space).unwrap(), codes[0].0);
    house.laptop.sync(&space).unwrap();
    assert!(house.laptop.recovery_codes(&space).unwrap().is_empty());
    let state = house.laptop.store().space_state(&space).unwrap().unwrap();
    assert!(!state.contains("codes"), "not kept any longer than needed");
    // One the relay refused was never of use.
    house.laptop_wire.does(|method, _, _| match method {
        "POST" => Do::Say(403, json!({ "code": "not_allowed", "error": "not allowed" })),
        _ => Do::Pass,
    });
    assert!(house.laptop.add_person(&space, Some("Dora"), &[]).is_err());
    assert!(!house.laptop.store().space_state(&space).unwrap().unwrap().contains("codes"));
}

/// With [`Streams::sending_at_sync`], writing asks the network for nothing.
#[test]
fn what_is_written_goes_with_the_next_synchronisation() {
    let Some(url) = relay() else { return };
    let network = Network::new();
    let mut laptop = device_on("alice-laptop", &network).sending_at_sync();
    let (space, _code) = laptop.found(&url, None, Some("Laptop"), Some("Alice")).unwrap();
    let stream = laptop.space_stream(&space).unwrap();
    let mut phone = device("alice-phone");
    let invitation = laptop.invite(&space, false).unwrap();
    phone.join(&invitation, Some("Phone"), None).unwrap();
    let added = laptop.sync(&space).unwrap().added;
    assert_eq!(laptop.came_with(&space, &added[0]).unwrap(), invitation_id(&invitation));
    assert_eq!(laptop.came_with(&space, &laptop.device_id(&space).unwrap()).unwrap(), None);

    laptop.write(&space, &stream, &json!({"kind": "note", "title": "Waits"})).unwrap();
    let folder = laptop.new_stream(&space, &Parent::Stream(stream.clone())).unwrap();
    let parts = laptop.put_original(&space, &folder, b"a scan").unwrap();
    let waiting = laptop.queued(&space).unwrap();
    assert_eq!(waiting, 4, "the event, the stream, its link and the original");
    phone.sync(&space).unwrap();
    assert!(titles(&phone, &space, &stream).is_empty());

    assert_eq!(laptop.sync(&space).unwrap().sent, waiting);
    phone.sync(&space).unwrap();
    assert_eq!(titles(&phone, &space, &stream), ["Waits"]);
    assert_eq!(phone.original(&space, &folder, &parts).unwrap(), b"a scan");

    // Whoever left has no invitation.
    laptop.remove_device(&space, &added[0]).unwrap();
    assert_eq!(laptop.came_with(&space, &added[0]).unwrap(), None);
}

/// Access for a time ends at the relay, and whoever has it cannot make it longer.
#[test]
fn access_ends_when_it_was_said_to() {
    let Some(url) = relay() else { return };
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let mut laptop = device("alice-laptop");
    let (space, _code) = laptop.found(&url, None, Some("Laptop"), Some("Alice")).unwrap();
    let stream = laptop.space_stream(&space).unwrap();
    assert!(laptop.invite_until(&space, true, &[], now()).is_err());
    let until = now() + 8;
    let mut auditor = device("bob-laptop");
    let invitation = laptop.invite_until(&space, true, &[Permission::Write], until).unwrap();
    auditor.join(&invitation, None, Some("Bob")).unwrap();
    let first = laptop.sync(&space).unwrap().added;
    auditor.sync(&space).unwrap();
    auditor.write(&space, &stream, &json!({"kind": "note", "title": "Checked"})).unwrap();
    // Another device of his ends with the first, whatever he invites it with.
    let mut second = device("bob-phone");
    second.join(&auditor.invite(&space, false).unwrap(), None, None).unwrap();
    let added = auditor.sync(&space).unwrap().added;
    second.sync(&space).unwrap();
    assert_eq!(second.roster(&space).unwrap().device(&added[0]).unwrap().until, Some(until));
    assert!(laptop.remove_ended(&space).unwrap().is_empty());

    while now() <= until {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    laptop.write(&space, &stream, &json!({"kind": "note", "title": "Not for Bob"})).unwrap();
    for late in [&mut auditor, &mut second] {
        let refused = late.sync(&space).unwrap_err();
        assert!(matches!(refused, SyncError::Refused { code: Some(RefusalCode::Ended), .. }), "{refused:?}");
        assert!(late.write(&space, &stream, &json!({"kind": "note", "title": "Late"})).is_err());
        assert_eq!(titles(late, &space, &stream), ["Checked"], "what was read stays");
    }
    let mut removed = laptop.remove_ended(&space).unwrap();
    removed.sort();
    let mut ended = [first, added].concat();
    ended.sort();
    assert_eq!(removed, ended);
    assert_eq!(laptop.roster(&space).unwrap().persons().count(), 1);
    assert_eq!(titles(&laptop, &space, &stream), ["Checked", "Not for Bob"]);
}

/// Alice's laptop on a wire, and Bob's, which asked with an invitation for ten minutes.
fn invited_for_a_time(url: &str) -> (Arc<Wire>, Streams, Streams, SpaceId, String, u64) {
    let wire = Wire::new();
    let mut laptop =
        Streams::with_transport(D, "alice-laptop".parse().unwrap(), Store::in_memory().unwrap(), wire.clone());
    let (space, _code) = laptop.found(url, None, Some("Laptop"), Some("Alice")).unwrap();
    let until = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 600;
    let invitation = laptop.invite_until(&space, true, &[], until).unwrap();
    let mut bob = device("bob-laptop");
    bob.join(&invitation, None, Some("Bob")).unwrap();
    (wire, laptop, bob, space, invitation, until)
}

/// Refuses every roster record that holds `having`, with the sentence `saying`.
fn refuse_records(wire: &Wire, having: &'static str, saying: &'static str) {
    wire.does(move |method, url, body| {
        if method == "POST" && url.ends_with("/roster") && String::from_utf8_lossy(body).contains(having) {
            return Do::Say(403, json!({"error": saying, "code": "not_allowed"}));
        }
        Do::Pass
    });
}

/// A relay of an earlier version refuses a device whose access ends; the one that invited it says so, each time.
#[test]
fn a_relay_that_does_not_know_ends_is_told_of() {
    let Some(url) = relay() else { return };
    let (wire, mut laptop, mut bob, space, invitation, until) = invited_for_a_time(&url);
    // As relays of 0.10.1 answer it.
    refuse_records(&wire, "\"until\":", "the record's signature is not its author's");
    for _ in 0..2 {
        let report = laptop.sync(&space).unwrap();
        assert!(report.added.is_empty());
        let [refused] = &report.not_let_in[..] else { panic!("{report:?}") };
        assert_eq!(Some(refused.invitation), invitation_id(&invitation));
        assert_eq!((refused.until, refused.ends_unknown), (Some(until), true));
        assert!(bob.sync(&space).unwrap().waiting);
    }
    // The space works on, and once the relay is updated the device comes in with the same invitation.
    let mut phone = device("alice-phone");
    phone.join(&laptop.invite(&space, false).unwrap(), None, None).unwrap();
    let report = laptop.sync(&space).unwrap();
    assert_eq!((report.added.len(), report.not_let_in.len()), (1, 1));
    wire.passes();
    let report = laptop.sync(&space).unwrap();
    assert_eq!((report.added.len(), report.not_let_in.len()), (1, 0));
    assert!(!bob.sync(&space).unwrap().waiting);
}

/// Another refusal is told as well, but not as that of an earlier relay.
#[test]
fn another_refusal_is_not_taken_for_an_earlier_relay() {
    let Some(url) = relay() else { return };
    let (wire, mut laptop, _bob, space, _, until) = invited_for_a_time(&url);
    refuse_records(&wire, "\"until\":", "the author may not do this: add devices");
    let report = laptop.sync(&space).unwrap();
    let [refused] = &report.not_let_in[..] else { panic!("{report:?}") };
    assert_eq!((refused.until, refused.ends_unknown), (Some(until), false));
    assert_eq!(refused.reason, "the author may not do this: add devices");

    // Nor is that of a device whose access does not end, whatever the relay says.
    wire.passes();
    assert_eq!(laptop.sync(&space).unwrap().added.len(), 1);
    let mut phone = device("alice-phone");
    phone.join(&laptop.invite(&space, false).unwrap(), None, None).unwrap();
    refuse_records(&wire, "add_devices", "the record's signature is not its author's");
    let report = laptop.sync(&space).unwrap();
    let [refused] = &report.not_let_in[..] else { panic!("{report:?}") };
    assert_eq!((refused.until, refused.ends_unknown), (None, false));
}

/// A relay that knows ends lets the device in, and nothing is told.
#[test]
fn a_relay_that_knows_ends_has_nothing_told() {
    let Some(url) = relay() else { return };
    let (_wire, mut laptop, mut bob, space, _, _) = invited_for_a_time(&url);
    let report = laptop.sync(&space).unwrap();
    assert_eq!((report.added.len(), &report.not_let_in[..]), (1, &[][..]));
    assert!(!bob.sync(&space).unwrap().waiting);
    assert!(laptop.sync(&space).unwrap().not_let_in.is_empty());
}
