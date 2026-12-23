// SPDX-License-Identifier: MIT
//! Who may give a right, validity, assertions at write, limits and the attacks of KPR 0016, Security considerations.

use kernoid_access::{
    Access, AccessError, Actor, At, Change, GrantError, Limits, Memory, Object, PageRequest, Position, Schema, Stored,
    Subject, Timestamp, Tuple, Tuples, Unlawful,
};

mod examples;
use examples as schema;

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

fn actor(text: &str) -> Actor {
    Actor::Subject(s(text))
}

/// Writes a change after admitting it, at the next revision; panics if refused.
fn write(access: &Access<'_>, memory: &mut Memory, change: Change, time: Timestamp) {
    let revision = memory.all().len() as u64 + 1;
    let at = At::as_of(time, Position::Revision(revision));
    access.admit(memory, &change, &at).unwrap_or_else(|e| panic!("{}: {e}", change.tuple));
    match change.op {
        kernoid_access::Op::Add => {
            memory.add(change.tuple, change.actor, Some(Position::Revision(revision)), None);
        }
        kernoid_access::Op::Remove => {
            memory.remove(&change.tuple, Position::Revision(revision));
        }
    }
}

#[test]
fn granted_by_decides_who_writes() {
    let schema = Schema::parse(schema::CODE_HOSTING).unwrap();
    let access = Access::new(&schema);
    let mut memory = Memory::new();
    let now = t(1_000);
    let at = At::time(now);
    // The first owner is the program's; a relation without `granted by` is only the program's.
    let first = Change::add(actor("user:ada"), tuple("org:acme#owner@user:ada"));
    assert!(matches!(access.admit(&memory, &first, &at), Err(GrantError::NotGranted { .. })));
    write(&access, &mut memory, Change::add(Actor::System, tuple("org:acme#owner@user:ada")), now);
    let repo_org = Change::add(actor("user:ada"), tuple("repo:acme/web#org@org:acme"));
    assert!(matches!(access.admit(&memory, &repo_org, &at), Err(GrantError::OnlySystem(_))));
    write(&access, &mut memory, Change::add(Actor::System, tuple("repo:acme/web#org@org:acme")), now);
    // The owner administers the repository through the organisation.
    write(&access, &mut memory, Change::add(actor("user:ada"), tuple("repo:acme/web#writer@user:bob")), now);
    // A writer is no admin: may not grant, not even themselves.
    let grant = Change::add(actor("user:bob"), tuple("repo:acme/web#maintainer@user:bob"));
    assert!(matches!(access.admit(&memory, &grant, &at), Err(GrantError::NotGranted { .. })));
    // But may leave.
    write(&access, &mut memory, Change::remove(actor("user:bob"), tuple("repo:acme/web#writer@user:bob")), now);
    assert!(!access.check(&memory, &s("user:bob"), "write", &o("repo:acme/web"), &At::time(now)).unwrap());
    // A team's maintainer adds members, the organisation's admin too; a member does not.
    write(&access, &mut memory, Change::add(Actor::System, tuple("team:core#org@org:acme")), now);
    write(&access, &mut memory, Change::add(actor("user:ada"), tuple("team:core#maintainer@user:cy")), now);
    write(&access, &mut memory, Change::add(actor("user:cy"), tuple("team:core#member@user:dee")), now);
    let by_member = Change::add(actor("user:dee"), tuple("team:core#member@user:eve"));
    assert!(access.admit(&memory, &by_member, &at).is_err());
    // A tuple the schema does not allow is refused whoever writes it.
    let unfit = Change::add(Actor::System, tuple("repo:acme/web#writer@org:acme"));
    assert!(matches!(access.admit(&memory, &unfit, &at), Err(GrantError::Unfit(_))));
    let permission = Change::add(Actor::System, tuple("repo:acme/web#write@user:eve"));
    assert!(matches!(access.admit(&memory, &permission, &at), Err(GrantError::Unfit(_))));
}

#[test]
fn validity_options() {
    let schema = Schema::parse(schema::ARCHIVE).unwrap();
    let access = Access::new(&schema);
    let mut memory = Memory::new();
    let now = t(10 * 86_400_000);
    write(&access, &mut memory, Change::add(Actor::System, tuple("space:s#admin@person:ada")), now);
    write(&access, &mut memory, Change::add(Actor::System, tuple("folder:f#space@space:s")), now);
    let at = At::time(now);
    let day = 86_400_000;
    let link = |from: Option<i64>, until: Option<i64>| {
        Change::add(actor("person:ada"), tuple("folder:f#viewer@link:l1").valid(from.map(t), until.map(t)))
    };
    // A guest link without `until`, or longer than 30 days, cannot be given.
    assert!(matches!(access.admit(&memory, &link(None, None), &at), Err(GrantError::Validity(_))));
    assert!(access.admit(&memory, &link(None, Some(10 * day + 31 * day)), &at).is_err());
    access.admit(&memory, &link(None, Some(10 * day + 30 * day)), &at).unwrap();
    // From a later start, 30 days from there.
    access.admit(&memory, &link(Some(20 * day), Some(50 * day)), &at).unwrap();
    assert!(access.admit(&memory, &link(Some(20 * day), Some(51 * day)), &at).is_err());
    // Ending before it begins.
    assert!(access.admit(&memory, &link(Some(20 * day), Some(20 * day)), &at).is_err());

    let backwards = Schema::parse("type u {} type a { relation r: u valid from now }").unwrap();
    let access = Access::new(&backwards);
    let at = At::time(t(1_000));
    let change = |from| Change::add(Actor::System, tuple("a:x#r@u:y").valid(Some(t(from)), None));
    assert!(matches!(access.admit(&Memory::new(), &change(999), &at), Err(GrantError::Validity(_))));
    access.admit(&Memory::new(), &change(1_000), &at).unwrap();
    access.admit(&Memory::new(), &Change::add(Actor::System, tuple("a:x#r@u:y")), &at).unwrap();
}

#[test]
fn rights_over_time() {
    let schema = Schema::parse(schema::SHEET_MUSIC).unwrap();
    let access = Access::new(&schema);
    let mut memory = Memory::new();
    let mut holder = Stored::system(tuple("part:p#holder@member:m").valid(Some(t(100)), Some(t(200))));
    holder.added = Some(Position::Revision(10));
    holder.removed = Some(Position::Revision(20));
    memory.insert(holder);
    let m = s("member:m");
    let part = o("part:p");
    let at = |ms, rev| At::as_of(t(ms), Position::Revision(rev));
    assert!(!access.check(&memory, &m, "read", &part, &at(150, 9)).unwrap(), "not written yet");
    assert!(access.check(&memory, &m, "read", &part, &at(150, 10)).unwrap());
    assert!(!access.check(&memory, &m, "read", &part, &at(99, 10)).unwrap(), "not valid yet");
    assert!(!access.check(&memory, &m, "read", &part, &at(200, 10)).unwrap(), "no longer valid");
    assert!(!access.check(&memory, &m, "read", &part, &at(150, 20)).unwrap(), "taken away");
    assert!(!access.check(&memory, &m, "read", &part, &At::time(t(150))).unwrap(), "taken away, of all known");
}

#[test]
fn assertions_at_write() {
    let schema = Schema::parse(schema::BOOKKEEPING).unwrap();
    let access = Access::new(&schema);
    let mut memory = Memory::new();
    let now = t(0);
    let at = At::time(now);
    write(&access, &mut memory, Change::add(Actor::System, tuple("company:c#owner@user:ada")), now);
    write(&access, &mut memory, Change::add(actor("user:ada"), tuple("company:c#clerk@user:bob")), now);
    write(&access, &mut memory, Change::add(actor("user:ada"), tuple("company:c#advisor@user:tax")), now);
    // The adviser may not become a clerk, nor the clerk an adviser, nor the owner – the program neither.
    for change in [
        Change::add(actor("user:ada"), tuple("company:c#clerk@user:tax")),
        Change::add(actor("user:ada"), tuple("company:c#advisor@user:bob")),
        Change::add(Actor::System, tuple("company:c#advisor@user:ada")),
    ] {
        assert_eq!(
            access.admit(&memory, &change, &at),
            Err(GrantError::Assertion("advisor_reads".into())),
            "{}",
            change.tuple
        );
    }
    // `within`: a viewer of a document is always a reader of its folder – removing the folder's grant breaks it.
    let schema = Schema::parse(
        "type user {}
         type team { relation member: user }
         type folder { relation reader: user | team#member }
         type doc {
           relation folder: folder
           relation viewer: user
           permission view = viewer
           assert viewers_read: view within folder->reader
         }",
    )
    .unwrap();
    let access = Access::new(&schema);
    let mut memory = Memory::new();
    write(&access, &mut memory, Change::add(Actor::System, tuple("doc:d#folder@folder:f")), now);
    let viewer = Change::add(Actor::System, tuple("doc:d#viewer@user:ada"));
    assert_eq!(access.admit(&memory, &viewer, &at), Err(GrantError::Assertion("viewers_read".into())));
    write(&access, &mut memory, Change::add(Actor::System, tuple("team:t#member@user:ada")), now);
    write(&access, &mut memory, Change::add(Actor::System, tuple("folder:f#reader@team:t#member")), now);
    write(&access, &mut memory, viewer, now);
    // Reached through the subject set: taking ada out of the team breaks the document's assertion.
    let leave = Change::remove(Actor::System, tuple("team:t#member@user:ada"));
    assert_eq!(access.admit(&memory, &leave, &at), Err(GrantError::Assertion("viewers_read".into())));
    // Reached through a followed relation: taking the team's grant on the folder away too.
    let ungrant = Change::remove(Actor::System, tuple("folder:f#reader@team:t#member"));
    assert_eq!(access.admit(&memory, &ungrant, &at), Err(GrantError::Assertion("viewers_read".into())));
}

#[test]
fn a_reach_beyond_the_limits_is_unchecked_unless_accepted() {
    let schema = Schema::parse(
        "type user {}
         type team { relation member: user }
         type doc { relation reader: team#member relation banned: user permission read = reader
                    assert x: read apart banned }",
    )
    .unwrap();
    let access = Access::new(&schema).with_limits(Limits { confirmations: 10, ..Limits::default() });
    let mut memory = Memory::new();
    for i in 0..20 {
        memory.insert(Stored::system(tuple(&format!("doc:{i}#reader@team:t#member"))));
    }
    let change = Change::add(Actor::System, tuple("team:t#member@user:ada"));
    assert_eq!(access.admit(&memory, &change, &At::time(t(0))), Err(GrantError::AssertionUnchecked));
    let accepted = Change { accept_unchecked: true, ..change };
    access.admit(&memory, &accepted, &At::time(t(0))).unwrap();
}

#[test]
fn audit_reports_what_a_new_schema_takes_away() {
    let old = Schema::parse("type user {} type doc { relation viewer: user | user:* relation editor: user }").unwrap();
    let new = Schema::parse(
        "type user {}
         type doc { relation viewer: user relation editor: user assert a: editor apart viewer }",
    )
    .unwrap();
    let memory = Memory::of_tuples([
        tuple("doc:1#viewer@user:*"),
        tuple("doc:1#viewer@user:ada"),
        tuple("doc:1#editor@user:ada"),
        tuple("doc:1#editor@user:bob"),
    ]);
    let at = At::time(t(0));
    assert!(Access::new(&old).check(&memory, &s("user:cy"), "viewer", &o("doc:1"), &at).unwrap());
    // The new schema does not count `user:*`.
    assert!(!Access::new(&new).check(&memory, &s("user:cy"), "viewer", &o("doc:1"), &at).unwrap());
    let report = Access::new(&new).audit(&memory, memory.all(), &at).unwrap();
    let found: Vec<(String, bool)> = report
        .unlawful
        .iter()
        .map(|(stored, why)| (stored.tuple.to_string(), matches!(why, Unlawful::Unfit(_))))
        .collect();
    assert_eq!(
        found,
        [
            ("doc:1#viewer@user:*".to_owned(), true),
            ("doc:1#viewer@user:ada".to_owned(), false),
            ("doc:1#editor@user:ada".to_owned(), false),
        ]
    );
}

#[test]
fn cycles_of_groups_cost_only_the_visit() {
    let schema = Schema::parse(
        "type user {}
         type group { relation member: user | group#member }
         type doc { relation reader: group#member }",
    )
    .unwrap();
    let mut tuples = vec![tuple("doc:d#reader@group:a#member")];
    for (x, y) in [("a", "b"), ("b", "c"), ("c", "a"), ("c", "b")] {
        tuples.push(tuple(&format!("group:{x}#member@group:{y}#member")));
    }
    tuples.push(tuple("group:c#member@user:ada"));
    let memory = Memory::of_tuples(tuples);
    let access = Access::new(&schema);
    let at = At::time(t(0));
    assert!(access.check(&memory, &s("user:ada"), "reader", &o("doc:d"), &at).unwrap());
    assert!(!access.check(&memory, &s("user:bob"), "reader", &o("doc:d"), &at).unwrap());
    let subjects = access.list_subjects(&memory, &o("doc:d"), "reader", &at, &PageRequest::first(10)).unwrap();
    assert_eq!(subjects.items, [s("user:ada")]);
    let objects =
        access.list_objects(&memory, &s("user:ada"), "member", "group", &at, &PageRequest::first(10)).unwrap();
    assert_eq!(objects.items, [o("group:a"), o("group:b"), o("group:c")]);
}

/// A store that counts what it is asked.
struct Counting<'a>(&'a Memory, std::cell::Cell<usize>);

impl Tuples for Counting<'_> {
    fn of(
        &self,
        object: &Object,
        relation: &kernoid_access::RelationName,
        at: &At,
        out: &mut Vec<Stored>,
    ) -> Result<(), kernoid_access::StoreError> {
        self.1.set(self.1.get() + 1);
        self.0.of(object, relation, at, out)
    }

    fn naming(&self, subject: &Subject, at: &At, out: &mut Vec<Stored>) -> Result<(), kernoid_access::StoreError> {
        self.1.set(self.1.get() + 1);
        self.0.naming(subject, at, out)
    }
}

#[test]
fn bombs_under_exclusion_fail_and_never_allow() {
    // The right side of the exclusion is a chain deeper than the limit: the question fails – a right side that gave
    // up must not count as "not excluded".
    let schema = Schema::parse(
        "type user {}
         type group { relation member: user | group#member }
         type doc { relation reader: user relation banned: group#member permission read = reader - banned }",
    )
    .unwrap();
    let mut tuples = vec![tuple("doc:d#reader@user:ada"), tuple("doc:d#banned@group:g0#member")];
    for i in 0..40 {
        tuples.push(tuple(&format!("group:g{i}#member@group:g{}#member", i + 1)));
    }
    tuples.push(tuple("group:g40#member@user:ada"));
    let memory = Memory::of_tuples(tuples);
    let access = Access::new(&schema);
    let at = At::time(t(0));
    assert_eq!(access.check(&memory, &s("user:ada"), "read", &o("doc:d"), &at), Err(AccessError::TooComplex));
    // Fan-out: more tuples than allowed.
    let mut tuples = vec![tuple("doc:d#reader@user:ada")];
    for i in 0..100 {
        tuples.push(tuple(&format!("doc:d#banned@group:g{i}#member")));
        tuples.push(tuple(&format!("group:g{i}#member@user:x{i}")));
    }
    let memory = Memory::of_tuples(tuples);
    let access = access.with_limits(Limits { tuples: 50, ..Limits::default() });
    assert_eq!(access.check(&memory, &s("user:ada"), "read", &o("doc:d"), &at), Err(AccessError::TooComplex));
    // Within the default limits, it is answered – and the store is asked each thing once.
    let counting = Counting(&memory, std::cell::Cell::new(0));
    assert!(Access::new(&schema).check(&counting, &s("user:ada"), "read", &o("doc:d"), &at).unwrap());
    assert!(counting.1.get() <= 102, "{}", counting.1.get());
}

#[test]
fn subject_sets_and_names_at_their_limits() {
    let schema = Schema::parse(
        "type user {} type team { relation member: user }
         type doc { relation reader: user | team#member }",
    )
    .unwrap();
    let access = Access::new(&schema);
    let memory = Memory::of_tuples([tuple("doc:d#reader@team:t#member"), tuple("team:t#member@user:ada")]);
    let at = At::time(t(0));
    // A subject set is a subject in its own right: it has what names it, never what its members have.
    assert!(access.check(&memory, &s("team:t#member"), "reader", &o("doc:d"), &at).unwrap());
    let memory = Memory::of_tuples([tuple("doc:d#reader@user:ada")]);
    assert!(!access.check(&memory, &s("team:t#member"), "reader", &o("doc:d"), &at).unwrap());
    // Where an object is expected, a set does not count: the schema refuses it.
    let unfit = Change::add(Actor::System, tuple("team:t#member@team:u#member"));
    assert!(matches!(access.admit(&memory, &unfit, &at), Err(GrantError::Unfit(_))));
    // Ids at their limit and beyond, unknown names.
    let long = "x".repeat(256);
    let memory = Memory::of_tuples([tuple(&format!("doc:{long}#reader@user:{long}"))]);
    assert!(access.check(&memory, &s(&format!("user:{long}")), "reader", &o(&format!("doc:{long}")), &at).unwrap());
    assert!(Tuple::parse(&format!("doc:{long}x#reader@user:a")).is_err());
    assert!(matches!(access.check(&memory, &s("user:a"), "nothing", &o("doc:d"), &at), Err(AccessError::Unknown(_))));
    assert!(matches!(access.check(&memory, &s("user:a"), "reader", &o("nope:d"), &at), Err(AccessError::Unknown(_))));
}

#[test]
fn pages_are_complete_or_fail() {
    let schema = Schema::parse(
        "type user {}
         type doc { relation reader: user relation banned: user permission read = reader - banned }",
    )
    .unwrap();
    let mut tuples = Vec::new();
    for i in 0..30 {
        tuples.push(tuple(&format!("doc:{i:02}#reader@user:ada")));
    }
    tuples.push(tuple("doc:05#banned@user:ada"));
    let memory = Memory::of_tuples(tuples);
    let at = At::time(t(0));
    let access = Access::new(&schema);
    let mut page = PageRequest::first(10);
    let mut all = Vec::new();
    loop {
        let found = access.list_objects(&memory, &s("user:ada"), "read", "doc", &at, &page).unwrap();
        assert!(found.items.len() == 10 || found.next.is_none());
        all.extend(found.items);
        match found.next {
            Some(next) => page.after = Some(next),
            None => break,
        }
    }
    assert_eq!(all.len(), 29);
    assert!(!all.contains(&o("doc:05")));
    // Every candidate came through `-`: more to confirm than allowed fails the page.
    let few = access.with_limits(Limits { confirmations: 5, ..Limits::default() });
    assert_eq!(
        few.list_objects(&memory, &s("user:ada"), "read", "doc", &at, &PageRequest::first(10)),
        Err(AccessError::TooComplex)
    );
    assert_eq!(
        access.list_objects(
            &memory,
            &s("user:ada"),
            "read",
            "doc",
            &at,
            &PageRequest { after: Some("not a cursor".into()), limit: 10 }
        ),
        Err(AccessError::Cursor)
    );
}

/// `editor apart viewer`, directly, through a team, and through a folder.
const APART: &str = "type user {}
     type team { relation member: user | user:* }
     type folder { relation reader: user | team#member }
     type doc {
       relation folder: folder
       relation viewer: user | user:* | team#member
       relation editor: user
       permission view = viewer | folder->reader
       assert a: editor apart view
     }";

#[test]
fn assertions_are_kept_for_the_time_ahead() {
    let schema = Schema::parse(APART).unwrap();
    let access = Access::new(&schema);
    let refused = Err(GrantError::Assertion("a".into()));
    let add = |tuple| Change::add(Actor::System, tuple);
    let at = At::time(t(100));

    // One that counts later, against one that counts now, or later as well.
    let viewer = tuple("doc:d#viewer@user:ada");
    for viewer in [viewer.clone(), viewer.clone().valid(Some(t(500)), None), viewer.clone().valid(None, Some(t(500)))] {
        let memory = Memory::of_tuples([viewer]);
        let editor = |from, until| add(tuple("doc:d#editor@user:ada").valid(from, until));
        assert_eq!(access.admit(&memory, &editor(Some(t(400)), None), &at), refused);
        assert_eq!(access.admit(&memory, &editor(None, None), &at), refused);
    }
    // One after the other is allowed.
    let memory = Memory::of_tuples([viewer.clone().valid(None, Some(t(500)))]);
    let editor = tuple("doc:d#editor@user:ada");
    access.admit(&memory, &add(editor.clone().valid(Some(t(500)), None)), &at).unwrap();
    let memory = Memory::of_tuples([viewer.clone().valid(Some(t(500)), None)]);
    access.admit(&memory, &add(editor.clone().valid(None, Some(t(500)))), &at).unwrap();
    // What is over does not count.
    let memory = Memory::of_tuples([viewer.valid(None, Some(t(100)))]);
    access.admit(&memory, &add(editor.clone()), &at).unwrap();

    // A membership that begins later.
    let memory =
        Memory::of_tuples([tuple("team:t#member@user:ada").valid(Some(t(500)), None), tuple("doc:d#editor@user:ada")]);
    assert_eq!(access.admit(&memory, &add(tuple("doc:d#viewer@team:t#member")), &at), refused);
    let memory = Memory::of_tuples([
        tuple("doc:d#viewer@team:t#member").valid(Some(t(500)), Some(t(600))),
        tuple("doc:d#editor@user:ada"),
    ]);
    let member = tuple("team:t#member@user:ada");
    assert_eq!(access.admit(&memory, &add(member.clone()), &at), refused);
    access.admit(&memory, &add(member.clone().valid(None, Some(t(500)))), &at).unwrap();
    access.admit(&memory, &add(member.valid(Some(t(600)), None)), &at).unwrap();

    // The same, asked for tuple by tuple.
    let memory = Memory::of_tuples([tuple("doc:d#viewer@user:ada")]);
    let later = add(editor.valid(Some(t(400)), None));
    let asked = access.start(kernoid_access::sansio::Question::Admit(later), at).run(&memory);
    assert_eq!(asked.map(|_| ()), refused);
}

#[test]
fn a_right_of_everyone_is_one_of_those_named_already() {
    let schema = Schema::parse(APART).unwrap();
    let access = Access::new(&schema);
    let refused = Err(GrantError::Assertion("a".into()));
    let at = At::time(t(0));
    let add = |text: &str| Change::add(Actor::System, tuple(text));
    let memory = Memory::of_tuples([tuple("doc:d#editor@user:ada"), tuple("doc:e#viewer@user:bob")]);
    assert_eq!(access.admit(&memory, &add("doc:d#viewer@user:*"), &at), refused);
    access.admit(&memory, &add("doc:e#viewer@user:*"), &at).unwrap();
    // Everyone, as a member of a set – whichever of the two comes last.
    let memory = Memory::of_tuples([tuple("doc:d#editor@user:ada"), tuple("team:t#member@user:*")]);
    assert_eq!(access.admit(&memory, &add("doc:d#viewer@team:t#member"), &at), refused);
    let memory = Memory::of_tuples([tuple("doc:d#editor@user:ada"), tuple("doc:d#viewer@team:t#member")]);
    assert_eq!(access.admit(&memory, &add("team:t#member@user:*"), &at), refused);

    // More are named than the limits let check.
    let access = access.with_limits(Limits { confirmations: 10, ..Limits::default() });
    let memory = Memory::of_tuples((0..20).map(|i| tuple(&format!("doc:d#editor@user:{i}"))));
    let change = add("doc:d#viewer@user:*");
    assert_eq!(access.admit(&memory, &change, &at), Err(GrantError::AssertionUnchecked));
    access.admit(&memory, &Change { accept_unchecked: true, ..change }, &at).unwrap();
}

#[test]
fn a_followed_relation_brings_the_rights_of_what_it_leads_to() {
    let schema = Schema::parse(APART).unwrap();
    let access = Access::new(&schema);
    let at = At::time(t(0));
    let add = |text: &str| Change::add(Actor::System, tuple(text));
    let memory = Memory::of_tuples([tuple("folder:f#reader@user:ada"), tuple("doc:d#editor@user:ada")]);
    assert_eq!(access.admit(&memory, &add("doc:d#folder@folder:f"), &at), Err(GrantError::Assertion("a".into())));
    access.admit(&memory, &add("doc:e#folder@folder:f"), &at).unwrap();
}

#[test]
fn many_that_end_one_by_one_are_checked_within_the_limits() {
    let schema = Schema::parse(APART).unwrap();
    let access = Access::new(&schema);
    let ending = |i: i64| tuple(&format!("team:t#member@user:{i}")).valid(None, Some(t(1_000 + i)));
    let memory = Memory::of_tuples((0..500).map(ending));
    let change = Change::add(Actor::System, tuple("doc:d#viewer@team:t#member"));
    access.admit(&memory, &change, &At::time(t(0))).unwrap();
}
