// SPDX-License-Identifier: MIT
//! The schema language (RFC 0016, 3): the RFC's examples are accepted, what 3.2 refuses is refused with its place, the
//! canonical text and its hash, and the assertions the schema alone proves (11).

use kernoid_access::{Kept, Schema};

pub const PLEKTARO: &str = r#"
type user {}

type org {
  relation owner: user granted by owner
  relation member: user | team#member granted by admin
  permission admin = owner
  permission read = member | admin
}

type team {
  relation org: org granted by org->admin
  relation maintainer: user granted by org->admin
  relation member: user | team#member granted by maintainer | org->admin
}

type repo {
  relation org: org
  relation everyone: user:* granted by admin              // public repositories
  relation reader: user | team#member granted by admin
  relation writer: user | team#member granted by admin
  relation maintainer: user | team#member granted by admin
  permission admin = maintainer | org->admin
  permission write = writer | admin
  permission read = reader | write | everyone | org->read

  assert public_is_read_only: never user:* write
}

type branch {
  relation repo: repo
  relation frozen: user:* granted by repo->admin          // a frozen branch takes no pushes
  permission push = repo->write - frozen
}
"#;

pub const AKTUJO: &str = r#"
type person {}

type group {
  relation manager: person granted by manager
  relation member: person | group#member granted by manager
}

type space {
  relation admin: person granted by admin
  relation member: person | group#member granted by admin
}

type link {}                                               // a guest link (section 10)

type folder {
  relation space: space
  relation parent: folder
  relation editor: person | group#member granted by manage
  relation viewer: person | group#member | link granted by manage valid at most 30d
  permission manage = space->admin | parent->manage
  permission edit = editor | manage | parent->edit
  permission view = viewer | edit | parent->view
}

type document {
  relation folder: folder
  relation owner: person granted by folder->edit
  relation private: person:* granted by owner               // only the owner sees it
  permission edit = owner | (folder->edit - private)
  permission view = owner | (folder->view - private)

  assert links_only_read: never link edit
}
"#;

pub const NOTENWART: &str = r#"
type member {}
type link {}

type org {
  relation admin: member granted by admin
  relation librarian: member granted by admin
  relation member: member granted by admin
  permission library = librarian | admin
}

type ensemble {
  relation org: org
  relation leader: member granted by org->admin
  relation player: member granted by leader | org->admin
  permission manage = leader | org->admin
  permission library = org->library
}

type part {
  relation ensemble: ensemble
  relation holder: member | link granted by ensemble->manage | ensemble->library valid at most 30d
  permission read = holder | ensemble->manage
}
"#;

pub const SPEZADO: &str = r#"
type user {}

type company {
  relation owner: user granted by owner
  relation clerk: user granted by owner
  relation advisor: user granted by owner                  // the tax adviser
  permission book = owner | clerk
  permission read = book | advisor

  assert advisor_reads: advisor apart book
}

type ledger {
  relation company: company
  permission book = company->book
  permission read = company->read
}

type voucher {
  relation ledger: ledger
  permission book = ledger->book
  permission read = ledger->read
}
"#;

fn kept(schema: &Schema, name: &str) -> Kept {
    schema.assertions().iter().find(|a| a.name.as_str() == name).unwrap().kept
}

#[test]
fn the_rfcs_examples_are_accepted() {
    for text in [PLEKTARO, AKTUJO, NOTENWART, SPEZADO] {
        Schema::parse(text).unwrap();
    }
    assert_eq!(kept(&Schema::parse(PLEKTARO).unwrap(), "public_is_read_only"), Kept::Proven);
    assert_eq!(kept(&Schema::parse(AKTUJO).unwrap(), "links_only_read"), Kept::Proven);
    assert_eq!(kept(&Schema::parse(SPEZADO).unwrap(), "advisor_reads"), Kept::AtRunTime);
}

#[test]
fn a_never_the_graph_reaches_is_kept_at_run_time() {
    let schema = Schema::parse(
        "type user {}
         type doc {
           relation viewer: user | user:*
           relation editor: user
           permission edit = editor | viewer
           assert a: never user:* edit
           assert b: never user edit
         }",
    )
    .unwrap();
    assert_eq!(kept(&schema, "a"), Kept::AtRunTime);
    assert_eq!(kept(&schema, "b"), Kept::AtRunTime);
    // Through a subject set and a follow, an intersection needs both sides, an exclusion its left one.
    let schema = Schema::parse(
        "type user {}
         type team { relation member: user | team#member }
         type folder { relation viewer: team#member }
         type doc {
           relation folder: folder
           relation banned: user:*
           relation guest: user:*
           permission view = folder->viewer
           permission both = guest & folder->viewer
           permission rest = view - guest
           assert reached: never user view
           assert wildcard_through_and: never user:* both
           assert wildcard_through_minus: never user:* rest
         }",
    )
    .unwrap();
    assert_eq!(kept(&schema, "reached"), Kept::AtRunTime);
    assert_eq!(kept(&schema, "wildcard_through_and"), Kept::Proven);
    assert_eq!(kept(&schema, "wildcard_through_minus"), Kept::Proven);
}

#[test]
fn layout_comments_and_order_do_not_change_the_hash() {
    let a = Schema::parse("type user {} type doc { relation b: user relation a: user permission p = a | b }").unwrap();
    let b = Schema::parse(
        "// a comment
         type doc {
           permission p = a | b   // and another
           relation a: user
           relation b: user
         }
         type user {}",
    )
    .unwrap();
    assert_eq!(a.hash(), b.hash());
    let c = Schema::parse("type user {} type doc { relation b: user relation a: user permission p = b | a }").unwrap();
    assert_ne!(a.hash(), c.hash());
    // The canonical text reads back to the same schema.
    for text in [PLEKTARO, AKTUJO, NOTENWART, SPEZADO] {
        let schema = Schema::parse(text).unwrap();
        let again = Schema::parse(&schema.to_string()).unwrap();
        assert_eq!(schema, again);
        assert_eq!(schema.hash(), again.hash());
    }
}

/// Refused, with the place of the error.
fn refused(text: &str, line: u32, column: u32, says: &str) {
    let error = Schema::parse(text).expect_err(text);
    assert_eq!((error.pos.line, error.pos.column), (line, column), "{text}: {error}");
    assert!(error.message.contains(says), "{text}: {error}");
}

#[test]
fn what_section_3_2_refuses() {
    refused("type a {}\ntype a {}", 2, 1, "defined twice");
    refused("type u {}\ntype a {\n  relation r: u\n  permission r = r\n}", 4, 14, "defined twice");
    refused("type a { relation r: b }", 1, 22, "no type b");
    refused("type u {} type a { relation r: u#x }", 1, 32, "u has no x");
    refused("type u {} type a { permission p = q }", 1, 35, "a has no q");
    refused("type u {} type a { relation r: u permission p = r->x }", 1, 49, "u has no x");
    refused("type u {} type a { relation r: u permission q = r permission p = q->r }", 1, 66, "is a permission");
    // A follow needs every allowed type to define the name.
    refused("type u { relation x: u } type v {} type a { relation r: u | v permission p = r->x }", 1, 78, "v has no x");
    refused("type u {} type a { relation r: u | u }", 1, 32, "twice");
    refused("type u {} type a { assert x: never u q }", 1, 38, "a has no q");
    refused("type u {} type a { relation r: u assert x: never u r assert x: never u r }", 1, 61, "twice");
}

#[test]
fn exclusion_must_be_stratified() {
    // Directly, through a permission, through a follow and through a subject set.
    refused("type u {} type a { relation r: u permission p = r - p }", 1, 51, "not stratified");
    refused("type u {} type a { relation r: u permission p = r - q permission q = p }", 1, 51, "not stratified");
    refused(
        "type u {} type a { relation parent: a relation r: u permission p = r - parent->p }",
        1,
        70,
        "not stratified",
    );
    refused(
        "type u {} type a { relation m: u | a#p permission p = m | (m - x) permission x = m }",
        1,
        62,
        "not stratified",
    );
    // Recursion through union, intersection, follow and sets is allowed, and exclusion of what does not depend on it.
    Schema::parse(
        "type u {}
         type team { relation member: u | team#member }
         type a {
           relation parent: a
           relation banned: u
           relation r: u | team#member
           permission p = r | parent->p
           permission q = (r & parent->q) | r
           permission s = p - banned
         }",
    )
    .unwrap();
}

#[test]
fn granted_by_may_not_exclude_what_depends_on_its_relation() {
    refused(
        "type u {} type a { relation owner: u relation r: u granted by owner - r }",
        1,
        69,
        "excludes something that depends on r",
    );
    refused(
        "type u {} type a { relation owner: u relation r: u granted by owner - q permission q = r }",
        1,
        69,
        "excludes something that depends on r",
    );
    // Leading back to the relation it guards is allowed: the first owner is the program's.
    Schema::parse("type u {} type a { relation owner: u granted by owner }").unwrap();
    Schema::parse("type u {} type a { relation owner: u relation ban: u relation r: u granted by owner - ban }")
        .unwrap();
}

#[test]
fn syntax_errors_and_limits() {
    refused("type u {} type a { relation r: u permission p = r | r - r }", 1, 55, "not ranked");
    refused("type u {} type a { relation r: u permission p = r & r | r }", 1, 55, "not ranked");
    refused("type u {} type a { relation r: u permission p = r - r - r }", 1, 55, "one right side");
    refused("type u {} type a { relation r: u permission p = (r | r) - r - r }", 1, 61, "one right side");
    refused("type type {}", 1, 6, "keyword");
    refused("type a { relation within: a }", 1, 19, "keyword");
    refused("type A {}", 1, 6, "unexpected character");
    refused(&format!("type {} {{}}", "a".repeat(65)), 1, 6, "at most 64 bytes");
    Schema::parse(&format!("type {} {{}}", "a".repeat(64))).unwrap();
    refused("type u {} type a { relation r: u granted by }", 1, 45, "expected a name");
    refused("type u {} type a { relation r: u valid at most 30y }", 1, 48, "m, h or d");
    refused("type u {} type a { relation r: u valid at most 0d }", 1, 48, "from 1 minute");
    refused("type u {} type a { relation r: u valid at most 3651d }", 1, 48, "from 1 minute");
    refused("type u {} type a { relation r: u valid from now valid from now }", 1, 49, "twice");
    refused("type u {} type a { relation r: u granted by r granted by r }", 1, 47, "twice");
    refused("type u {} type a { relation r: u permission p = a->b->c }", 1, 53, "expected");
    refused("type u {} type a { relation r: u permission p = r", 1, 50, "expected");
    refused("type u {} type a { relation r: u assert x: r }", 1, 46, "within");
    refused("type u {} type a { relation r: u assert x: never u:* }", 1, 54, "expected a name");
    // Nesting is bounded.
    let deep = format!("type u {{}} type a {{ relation r: u permission p = {}r{} }}", "(".repeat(70), ")".repeat(70));
    assert!(Schema::parse(&deep).unwrap_err().message.contains("64 deep"));
    // Comments run to the end of the line; a lone slash is no comment.
    Schema::parse("type u {} // type ignored {\ntype a { relation r: u }").unwrap();
    refused("type u {} / type a {}", 1, 11, "unexpected character");
}

#[test]
fn assertions_with_expressions() {
    let schema = Schema::parse(
        "type u {}
         type a {
           relation x: u
           relation y: u
           relation z: u
           assert w: x | y within z
           assert v: (x & y) apart z
         }",
    )
    .unwrap();
    assert_eq!(schema.assertions().len(), 2);
    assert!(schema.assertions().iter().all(|a| a.kept == Kept::AtRunTime));
}
