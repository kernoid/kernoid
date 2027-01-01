// SPDX-License-Identifier: AGPL-3.0-or-later
//! The relay for other programs' tests (`testing`), used as their tests use it: with a device's spaces, without an async
//! runtime.

use kernoid_crypt::Domain;
use kernoid_relay::testing;
use kernoid_spaces::{store::Store, streams::Streams};
use serde_json::json;

const NOTES: Domain = Domain { label: "notes/crypt", scheme: "notes" };

fn device(name: &str) -> Streams {
    Streams::open(NOTES, name.parse().unwrap(), Store::in_memory().unwrap())
}

#[test]
fn anyone_founds_a_space_and_takes_others_in() {
    let relay = testing::start(NOTES.scheme);
    let mut laptop = device("alice-laptop");
    let (space, _) = laptop.found(&relay, None, Some("Laptop"), Some("Alice")).unwrap();
    let stream = laptop.space_stream(&space).unwrap();
    laptop.write(&space, &stream, &json!({"kind": "note", "title": "Milk"})).unwrap();
    let mut phone = device("alice-phone");
    phone.join(&laptop.invite(&space, false).unwrap(), Some("Phone"), None).unwrap();
    laptop.sync(&space).unwrap();
    phone.sync(&space).unwrap();
    assert_eq!(phone.log(&space, &stream).unwrap().shown.ordered().len(), 1);
    // Each relay is one of its own.
    assert_ne!(testing::start(NOTES.scheme), relay);
}

#[test]
fn with_a_key_only_its_holder_founds() {
    let relay = testing::start_with_key(NOTES.scheme, "a key");
    for wrong in [None, Some("another key")] {
        assert!(device("alice-laptop").found(&relay, wrong, None, None).is_err(), "{wrong:?}");
    }
    device("alice-laptop").found(&relay, Some("a key"), None, None).unwrap();
}
