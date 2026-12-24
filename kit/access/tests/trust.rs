// SPDX-License-Identifier: MIT
//! What others are to believe (KPR 0016, 8, 9, 11, 12): proofs signed by a server or resting on signed events, forged
//! ones refused; capabilities only narrowed, revoked through their tuple; tuples replayed from a log, late events
//! reordering it; the contextual tuples of a login; the sans-IO driver.

use kernoid_access::capability::{self, CapabilityError, Caveat, Token, Verifier};
use kernoid_access::log::{LogChange, Replay};
use kernoid_access::principal::{Principal, contextual};
use kernoid_access::sansio::{Answer, Next, Question, Request};
use kernoid_access::{
    Access, Actor, At, Change, GrantError, Keys, Memory, Object, Op, Position, Proof, ProofError, Schema, Stored,
    Subject, Timestamp, Tuple, Tuples, WithContext, verify,
};
use kernoid_base::Sha256Hash;
use kernoid_base::log::{Event, Hlc};
use kernoid_crypt::Domain;
use kernoid_crypt::pq::{HybridKeys, HybridVerifyingKey};
use kernoid_crypt::signed::{Signed, device_of};

mod examples;

const DOMAIN: Domain = Domain { label: "test/crypt", scheme: "test" };

fn t(ms: i64) -> Timestamp {
    Timestamp::from_millis(ms).unwrap()
}

fn s(text: &str) -> Subject {
    text.parse().unwrap()
}

fn o(text: &str) -> Object {
    text.parse().unwrap()
}

fn tuple(text: &str) -> Tuple {
    Tuple::parse(text).unwrap()
}

struct Trusted(Vec<HybridVerifyingKey>);

impl Keys for Trusted {
    fn domain(&self) -> Domain {
        DOMAIN
    }

    fn key(&self, id: &Sha256Hash) -> Option<HybridVerifyingKey> {
        self.0.iter().find(|k| k.id() == *id).cloned()
    }
}

fn code_hosting() -> Schema {
    Schema::parse(examples::CODE_HOSTING).unwrap()
}

fn repository() -> Memory {
    Memory::of_tuples([
        tuple("org:o#owner@user:ada"),
        tuple("repo:o/r#org@org:o"),
        tuple("team:core#member@user:bob"),
        tuple("repo:o/r#writer@team:core#member"),
        tuple("branch:o/r/main#repo@repo:o/r"),
    ])
}

#[test]
fn a_server_signed_proof() {
    let schema = code_hosting();
    let access = Access::new(&schema);
    let memory = repository();
    let at = At::time(t(0));
    let server = HybridKeys::generate(DOMAIN);
    let trusted = Trusted(vec![server.verifying().clone()]);
    let mut proof = access.explain(&memory, &s("user:bob"), "write", &o("repo:o/r"), &at).unwrap().unwrap();
    proof.sign(&server);
    // Its canonical form reads back the same, in any formatting.
    let pretty =
        serde_json::to_vec_pretty(&serde_json::from_slice::<serde_json::Value>(&proof.to_canonical()).unwrap())
            .unwrap();
    assert_eq!(Proof::read(&pretty).unwrap(), proof);
    let verdict = verify(&schema, &proof, &trusted).unwrap();
    assert_eq!(verdict.signed_by, Some(server.verifying().id()));
    assert_eq!((verdict.signed, verdict.unsigned), (0, 2));
    assert!(verdict.exclusions.is_empty());
    // Not trusted, altered after signing, of another schema.
    assert!(matches!(verify(&schema, &proof, &Trusted(vec![])), Err(ProofError::Signature(_))));
    let mut altered = proof.clone();
    altered.subject = s("user:eve");
    assert!(matches!(verify(&schema, &altered, &trusted), Err(ProofError::Signature(_))));
    let mut moved = proof.clone();
    moved.at = At::time(t(1));
    assert!(matches!(verify(&schema, &moved, &trusted), Err(ProofError::Signature(_))));
    let other = Schema::parse(&format!("{}\ntype extra {{}}", examples::CODE_HOSTING)).unwrap();
    assert_eq!(verify(&other, &proof, &trusted), Err(ProofError::Schema));
    // Unsigned and rewritten for another subject: the steps no longer hold.
    let mut forged = proof.clone();
    forged.signature = None;
    forged.subject = s("user:eve");
    assert!(matches!(verify(&schema, &forged, &trusted), Err(ProofError::Step(_))));
    // A proof of a permission the subject does not have does not exist.
    assert!(access.explain(&memory, &s("user:eve"), "write", &o("repo:o/r"), &at).unwrap().is_none());
    // Not of this type or version.
    let mut json: serde_json::Value = serde_json::from_slice(&proof.to_canonical()).unwrap();
    json["v"] = 2.into();
    assert!(matches!(Proof::read(&serde_json::to_vec(&json).unwrap()), Err(ProofError::Form(_))));
}

#[test]
fn exclusions_are_asked_again() {
    let schema = code_hosting();
    let access = Access::new(&schema);
    let memory = repository();
    let at = At::time(t(0));
    let proof = access.explain(&memory, &s("user:bob"), "push", &o("branch:o/r/main"), &at).unwrap().unwrap();
    let verdict = verify(&schema, &proof, &Trusted(vec![])).unwrap();
    assert_eq!(verdict.exclusions.len(), 1);
    verdict.confirm(&access, &memory).unwrap();
    // Frozen in the log the verifier reads: the proof does not hold.
    let mut frozen = repository();
    frozen.insert(Stored::system(tuple("branch:o/r/main#frozen@user:*")));
    assert!(matches!(verdict.confirm(&access, &frozen), Err(ProofError::Excluded(_))));
}

/// A device writing tuple changes as signed events.
struct Device {
    keys: HybridKeys,
    seq: u64,
}

impl Device {
    fn new() -> Self {
        Device { keys: HybridKeys::generate(DOMAIN), seq: 0 }
    }

    fn write(&mut self, wall_ms: u64, op: Op, actor: Actor, text: &str) -> Signed {
        self.seq += 1;
        let time = Hlc { wall_ms, counter: 0, device: device_of(self.keys.verifying()) };
        let change = LogChange { op, tuple: tuple(text), actor };
        let event = Event::new(time, self.seq, None, &change.payload()).unwrap();
        Signed::sign(event, &self.keys).unwrap()
    }
}

#[test]
fn proofs_on_signed_events() {
    let schema = code_hosting();
    let access = Access::new(&schema);
    let mut device = Device::new();
    let key = device.keys.verifying().clone();
    let mut replay = Replay::new(access);
    let ada = Actor::Subject(s("user:ada"));
    for (ms, actor, text) in [
        (1, Actor::System, "org:o#owner@user:ada"),
        (2, Actor::System, "repo:o/r#org@org:o"),
        (3, ada.clone(), "repo:o/r#writer@user:bob"),
    ] {
        let signed = device.write(ms, Op::Add, actor, text);
        replay.receive_signed(&signed, DOMAIN, &key).unwrap().unwrap().unwrap();
    }
    let at = At::time(t(10));
    let proof = access.explain(replay.tuples(), &s("user:bob"), "write", &o("repo:o/r"), &at).unwrap().unwrap();
    let verdict = verify(&schema, &proof, &Trusted(vec![key.clone()])).unwrap();
    assert_eq!((verdict.signed, verdict.unsigned, verdict.signed_by), (1, 0, None));
    // The device's key is not trusted.
    assert!(matches!(verify(&schema, &proof, &Trusted(vec![])), Err(ProofError::Signature(_))));
    // A tuple whose signed event says something else.
    let other = device.write(4, Op::Add, ada.clone(), "repo:o/r#writer@user:eve");
    let mut json: serde_json::Value = serde_json::from_slice(&proof.to_canonical()).unwrap();
    let text = String::from_utf8(other.to_canonical()).unwrap();
    let mut replaced = false;
    for step in json["steps"].as_array_mut().unwrap() {
        if let Some(stored) = step.get_mut("tuple")
            && stored.get("signed").is_some()
        {
            stored["signed"] = text.clone().into();
            replaced = true;
        }
    }
    assert!(replaced);
    let forged = Proof::read(&serde_json::to_vec(&json).unwrap()).unwrap();
    assert!(verify(&schema, &forged, &Trusted(vec![key.clone()])).is_err());
    // A signed event from another domain does not even get in.
    let mut stranger = Device { keys: HybridKeys::generate(Domain::KERNOID), seq: 0 };
    let foreign = stranger.write(5, Op::Add, Actor::System, "org:o#owner@user:eve");
    assert!(replay.receive_signed(&foreign, DOMAIN, stranger.keys.verifying()).is_err());
}

#[test]
fn a_late_revocation_reorders_the_log() {
    let schema = code_hosting();
    let access = Access::new(&schema);
    let mut a = Device::new();
    let mut b = Device::new();
    let mut replay = Replay::new(access);
    let ada = Actor::Subject(s("user:ada"));
    let bob = Actor::Subject(s("user:bob"));
    replay_take(&mut replay, &a.write(1, Op::Add, Actor::System, "org:o#owner@user:ada"), a.keys.verifying()).unwrap();
    replay_take(&mut replay, &a.write(2, Op::Add, Actor::System, "repo:o/r#org@org:o"), a.keys.verifying()).unwrap();
    replay_take(&mut replay, &a.write(3, Op::Add, ada.clone(), "repo:o/r#maintainer@user:bob"), a.keys.verifying())
        .unwrap();
    // Bob, offline, grants Cy at 5; Ada had taken Bob's right at 4, which arrives last.
    let grant = b.write(5, Op::Add, bob.clone(), "repo:o/r#writer@user:cy");
    let revoke = a.write(4, Op::Remove, ada.clone(), "repo:o/r#maintainer@user:bob");
    replay_take(&mut replay, &grant.clone(), b.keys.verifying()).unwrap();
    let cy_writes = |replay: &Replay<'_>| {
        access.check(replay.tuples(), &s("user:cy"), "write", &o("repo:o/r"), &At::time(t(10))).unwrap()
    };
    assert!(cy_writes(&replay));
    replay_take(&mut replay, &revoke, a.keys.verifying()).unwrap();
    assert!(!cy_writes(&replay));
    let conflicts = replay.conflicts();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].change.tuple, tuple("repo:o/r#writer@user:cy"));
    assert!(matches!(conflicts[0].error, GrantError::NotGranted { .. }));
    // The same event again changes nothing, and says it was refused.
    assert!(matches!(replay_take(&mut replay, &grant, b.keys.verifying()), Err(GrantError::NotGranted { .. })));
    assert_eq!(replay.conflicts().len(), 1);

    fn replay_take(replay: &mut Replay<'_>, signed: &Signed, key: &HybridVerifyingKey) -> Result<(), GrantError> {
        replay.receive_signed(signed, DOMAIN, key).unwrap().unwrap()
    }
}

#[test]
fn positions_of_a_relay() {
    let schema = code_hosting();
    let access = Access::new(&schema);
    let mut replay = Replay::new(access);
    let change = |op, actor, text: &str| LogChange { op, tuple: tuple(text), actor };
    let ada = Actor::Subject(s("user:ada"));
    replay
        .receive_at(Position::Revision(1), t(1), change(Op::Add, Actor::System, "org:o#owner@user:ada"), None)
        .unwrap();
    replay.receive_at(Position::Revision(2), t(2), change(Op::Add, Actor::System, "repo:o/r#org@org:o"), None).unwrap();
    replay
        .receive_at(Position::Revision(4), t(4), change(Op::Add, ada.clone(), "repo:o/r#reader@user:bob"), None)
        .unwrap();
    // At the relay's place 3, before Bob's grant: Ada leaves the organisation, so her grant at 4 does not count.
    replay
        .receive_at(Position::Revision(3), t(3), change(Op::Remove, ada.clone(), "org:o#owner@user:ada"), None)
        .unwrap();
    assert_eq!(replay.conflicts().len(), 1);
    assert_eq!(replay.last(), Some(&Position::Revision(4)));
    let read = |rev| {
        access
            .check(replay.tuples(), &s("user:ada"), "admin", &o("org:o"), &At::as_of(t(10), Position::Revision(rev)))
            .unwrap()
    };
    assert!(read(2));
    assert!(!read(3));
}

fn link_schema() -> Schema {
    Schema::parse(
        "type user {}
         type link {}
         type folder {
           relation viewer: user | link
           relation editor: user | link
           permission edit = editor
           permission read = viewer | edit
         }
         type doc {
           relation folder: folder
           permission read = folder->read
           permission edit = folder->edit
         }",
    )
    .unwrap()
}

#[test]
fn capabilities_narrow_and_are_revoked() {
    let schema = link_schema();
    let access = Access::new(&schema);
    let issuer = HybridKeys::generate(DOMAIN);
    let trusted = [issuer.verifying().clone()];
    let verifier = Verifier { domain: DOMAIN, access, trusted: &trusted };
    let link = capability::new_link("link").unwrap();
    let Subject::Object(subject) = capability::link_subject(&link) else { unreachable!() };
    assert_ne!(subject.id, link.id, "tuples name a hash of the id, never the id");
    let mut memory = Memory::of_tuples([
        Tuple::new(o("folder:f"), "editor".parse().unwrap(), Subject::Object(subject.clone())),
        tuple("doc:d#folder@folder:f"),
        tuple("doc:e#folder@folder:g"),
    ]);
    let at = At::time(t(100));
    let token =
        Token::issue(DOMAIN, &issuer, link.clone(), schema.hash(), vec![Caveat::Object(o("folder:f"))]).unwrap();
    let token = Token::decode(&token.encode()).unwrap();
    let shown = format!("{token:?}");
    assert!(shown.contains(&token.issuer) && !shown.contains(&token.secret), "{shown}");
    token.check(&verifier, &memory, "edit", &o("doc:d"), &at).unwrap();
    token.check(&verifier, &memory, "read", &o("folder:f"), &at).unwrap();
    assert!(matches!(token.check(&verifier, &memory, "read", &o("doc:e"), &at), Err(CapabilityError::Caveat(_))));
    // Narrowed: only reading, only until 200.
    let narrow = token.attenuate(DOMAIN, vec![Caveat::Permissions(vec!["read".parse().unwrap()])]).unwrap();
    let narrow = narrow.attenuate(DOMAIN, vec![Caveat::Until(t(200))]).unwrap();
    narrow.check(&verifier, &memory, "read", &o("doc:d"), &at).unwrap();
    assert!(matches!(narrow.check(&verifier, &memory, "edit", &o("doc:d"), &at), Err(CapabilityError::Caveat(_))));
    let later = At::time(t(200));
    assert!(matches!(narrow.check(&verifier, &memory, "read", &o("doc:d"), &later), Err(CapabilityError::Caveat(_))));
    // From a time on.
    let soon = token.attenuate(DOMAIN, vec![Caveat::From(t(150))]).unwrap();
    assert!(matches!(soon.check(&verifier, &memory, "read", &o("doc:d"), &at), Err(CapabilityError::Caveat(_))));
    soon.check(&verifier, &memory, "read", &o("doc:d"), &later).unwrap();
    // Widening: a block taken away, blocks reordered, a caveat taken out, a block of another token.
    let mut dropped = narrow.clone();
    dropped.blocks.pop();
    assert_eq!(dropped.check(&verifier, &memory, "read", &o("doc:d"), &later), Err(CapabilityError::Chain));
    let mut swapped = narrow.clone();
    swapped.blocks.swap(1, 2);
    assert_eq!(swapped.check(&verifier, &memory, "edit", &o("doc:d"), &at), Err(CapabilityError::Chain));
    let mut emptied = narrow.clone();
    emptied.blocks[1].caveats.clear();
    assert_eq!(emptied.check(&verifier, &memory, "edit", &o("doc:d"), &at), Err(CapabilityError::Chain));
    let mut other = narrow.clone();
    other.link = capability::new_link("link").unwrap();
    assert_eq!(other.check(&verifier, &memory, "read", &o("doc:d"), &at), Err(CapabilityError::Chain));
    // A holder re-signing the first block with a key of their own is no trusted issuer.
    let own = HybridKeys::generate(DOMAIN);
    let mut reissued = Token::issue(DOMAIN, &own, link.clone(), schema.hash(), vec![]).unwrap();
    assert_eq!(reissued.check(&verifier, &memory, "edit", &o("doc:d"), &at), Err(CapabilityError::Issuer));
    reissued.issuer = token.issuer.clone();
    assert_eq!(reissued.check(&verifier, &memory, "edit", &o("doc:d"), &at), Err(CapabilityError::Chain));
    // Of another schema.
    let mut renamed = token.clone();
    renamed.schema = Sha256Hash::of(b"other");
    assert_eq!(renamed.check(&verifier, &memory, "read", &o("doc:d"), &at), Err(CapabilityError::Schema));
    // Revoked: the tuple is removed, and every token of the link stops at once.
    memory
        .remove(&Tuple::new(o("folder:f"), "editor".parse().unwrap(), Subject::Object(subject)), Position::Revision(1));
    assert_eq!(token.check(&verifier, &memory, "read", &o("doc:d"), &at), Err(CapabilityError::Denied));
    assert_eq!(narrow.check(&verifier, &memory, "read", &o("doc:d"), &at), Err(CapabilityError::Denied));
    // Too many blocks.
    let mut long = token.clone();
    let mut refused = false;
    for _ in 0..capability::MAX_BLOCKS {
        match long.attenuate(DOMAIN, vec![]) {
            Ok(next) => long = next,
            Err(CapabilityError::Form(_)) => refused = true,
            Err(e) => panic!("{e}"),
        }
    }
    assert!(refused);
    assert!(Token::decode("not a token").is_err());
}

#[test]
fn a_logins_contextual_tuples() {
    let schema = Schema::parse(
        "type user {}
         type kernoid_role { relation holder: user }
         type kernoid_tenant { relation member: user }
         type doc {
           relation reader: user | kernoid_role#holder | kernoid_tenant#member
           permission read = reader
         }",
    )
    .unwrap();
    let access = Access::new(&schema);
    let memory = Memory::of_tuples([
        tuple("doc:d#reader@kernoid_role:p1/admin#holder"),
        tuple("doc:e#reader@kernoid_tenant:acme#member"),
    ]);
    let principal = Principal {
        user_type: "user",
        subject: "ada",
        tenant: Some("acme"),
        project: "p1",
        roles: &["admin", "viewer"],
        issuer: "https://id.example",
        issued: t(5),
    };
    let context = contextual(&principal).unwrap();
    assert_eq!(context.len(), 3);
    assert!(context.iter().all(|c| c.context.as_ref().is_some_and(|c| c.issuer == "https://id.example")));
    let with = WithContext::new(&memory, context);
    let at = At::time(t(10));
    for doc in ["doc:d", "doc:e"] {
        assert!(access.check(&with, &s("user:ada"), "read", &o(doc), &at).unwrap());
        assert!(!access.check(&memory, &s("user:ada"), "read", &o(doc), &at).unwrap());
    }
    // A proof names the login's tuple with its source.
    let proof = access.explain(&with, &s("user:ada"), "read", &o("doc:d"), &at).unwrap().unwrap();
    let verdict = verify(&schema, &proof, &Trusted(vec![])).unwrap();
    assert_eq!(verdict.contextual.len(), 1);
    assert_eq!(verdict.contextual[0].tuple, tuple("kernoid_role:p1/admin#holder@user:ada"));
}

#[test]
fn sans_io_asks_in_rounds() {
    let schema = code_hosting();
    let access = Access::new(&schema);
    let memory = repository();
    let at = At::time(t(0));
    let questions = [
        (Question::Check { subject: s("user:bob"), permission: "push".into(), object: o("branch:o/r/main") }, true),
        (Question::Admit(Change::add(Actor::Subject(s("user:ada")), tuple("repo:o/r#reader@user:cy"))), true),
        (Question::Admit(Change::add(Actor::Subject(s("user:bob")), tuple("repo:o/r#reader@user:cy"))), false),
    ];
    for (question, yes) in questions {
        let mut evaluation = access.start(question, at.clone());
        let mut rounds = 0;
        let answer = loop {
            match evaluation.resume() {
                Next::Need(requests) => {
                    assert!(!requests.is_empty());
                    rounds += 1;
                    for request in requests {
                        let mut out = Vec::new();
                        match &request {
                            Request::Of(object, relation) => memory.of(object, relation, evaluation.at(), &mut out),
                            Request::Naming(subject) => memory.naming(subject, evaluation.at(), &mut out),
                        }
                        .unwrap();
                        evaluation.feed(request, out);
                    }
                }
                Next::Done(answer) => break answer,
            }
        };
        assert!(rounds > 0);
        match answer {
            Ok(Answer::Check(found)) => assert_eq!(found, yes),
            Ok(Answer::Admitted) => assert!(yes),
            Err(GrantError::NotGranted { .. }) => assert!(!yes),
            other => panic!("{other:?}"),
        }
    }
}
