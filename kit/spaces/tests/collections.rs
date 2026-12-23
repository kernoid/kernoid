// SPDX-License-Identifier: MIT
//! Calendars in a space through kernoid's relay (KPR 0004, 23; `scripts/client-check.sh` names the relay in
//! `KERNOID_TEST_RELAY`): a calendar made offline and published later, changes made offline on both sides, a reader, a
//! member who is removed. Without `KERNOID_TEST_RELAY` it does nothing.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use kernoid_base::SpaceId;
use kernoid_crypt::{
    Domain,
    stream::{Permission, StreamId},
};
use kernoid_spaces::collections::{self, Item, Kind, Object, Properties};
use kernoid_spaces::store::Store;
use kernoid_spaces::streams::Streams;
use kernoid_spaces::transport::{Transport, default_transport};
use serde_json::{Value, json};

/// The way to the relay, which can be cut.
struct Network {
    way: Arc<dyn Transport>,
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
        self.way.send(method, url, headers, body)
    }
}

fn device(name: &str) -> (Streams, Arc<Network>) {
    let network = Arc::new(Network { way: default_transport(), online: AtomicBool::new(true) });
    let store = Store::in_memory().unwrap();
    (Streams::with_transport(Domain::KERNOID, name.parse().unwrap(), store, network.clone()), network)
}

fn object(value: Value) -> Object {
    value.as_object().unwrap().clone()
}

fn items(streams: &Streams, space: &SpaceId, stream: &StreamId) -> Vec<Item> {
    collections::read(streams, space, stream).unwrap().items().cloned().collect()
}

fn join(keeper: &mut Streams, new: &mut Streams, space: &SpaceId, name: &str, may: &[Permission]) {
    let invitation = keeper.invite_with(space, true, may).unwrap();
    new.join(&invitation, Some(name), Some(name)).unwrap();
    assert_eq!(keeper.sync(space).unwrap().added.len(), 1);
    new.sync(space).unwrap();
}

#[test]
fn a_calendar_over_the_relay() {
    let Ok(url) = std::env::var("KERNOID_TEST_RELAY") else { return };
    let (mut ann, ann_net) = device("ann-laptop");
    // On this device alone at first.
    let (space, _) = ann.found_local(Some("Laptop"), Some("Ann")).unwrap();
    let takes = [Kind::Event, Kind::Task].into();
    let work = Properties { name: "Work".into(), takes, ..Properties::default() };
    let work = collections::make(&mut ann, &space, None, &work).unwrap();
    let plans = json!({
        "@type": "Event", "uid": "plans", "title": "Plans", "start": "2026-11-05T10:00:00", "duration": "PT1H",
    });
    let plans = collections::create(&mut ann, &space, &work, object(plans)).unwrap();
    ann.publish(&space, &url, None).unwrap();

    let ((mut bob, bob_net), (mut eve, _)) = (device("bob-tablet"), device("eve-phone"));
    join(&mut ann, &mut bob, &space, "Bob", &[Permission::Write]);
    join(&mut ann, &mut eve, &space, "Eve", &[]);
    assert_eq!(items(&bob, &space, &work), items(&ann, &space, &work));
    let seen = collections::list(&eve, &space).unwrap();
    assert_eq!((seen.len(), seen[0].properties.name.as_str(), seen[0].writable), (1, "Work", false));
    assert!(collections::remove(&mut eve, &space, &work, &plans).is_err(), "a reader changes nothing");

    // Both offline: different places both hold, of one place both values are there.
    for net in [&ann_net, &bob_net] {
        net.online.store(false, Ordering::SeqCst);
    }
    let change = |device: &mut Streams, what: Value| {
        collections::patch(device, &space, &work, &plans, &object(what)).unwrap();
    };
    change(&mut ann, json!({ "title": "Ann's", "color": "red" }));
    change(&mut bob, json!({ "title": "Bob's", "locations": { "l": { "@type": "Location", "name": "Hall" } } }));
    let pack =
        collections::create(&mut bob, &space, &work, object(json!({ "@type": "Task", "title": "Pack" }))).unwrap();
    assert!(ann.queued(&space).unwrap() > 0 && bob.queued(&space).unwrap() > 0);
    for net in [&ann_net, &bob_net] {
        net.online.store(true, Ordering::SeqCst);
    }
    for _ in 0..2 {
        for device in [&mut ann, &mut bob, &mut eve] {
            device.sync(&space).unwrap();
        }
    }
    let now = items(&ann, &space, &work);
    assert_eq!(items(&bob, &space, &work), now);
    assert_eq!(items(&eve, &space, &work), now);
    let event = now.iter().find(|item| item.id == plans).unwrap();
    assert_eq!((&event.object["color"], &event.object["locations"]["l"]["name"]), (&json!("red"), &json!("Hall")));
    let titles = [&event.object["title"], &event.conflicts[0].value];
    assert!(titles.contains(&&json!("Ann's")) && titles.contains(&&json!("Bob's")), "{titles:?}");
    collections::settle(&mut ann, &space, &work, event).unwrap();
    collections::patch(&mut ann, &space, &work, &pack, &object(json!({ "progress": "completed" }))).unwrap();

    // Bob leaves: what is written then does not reach him.
    let person = bob.person(&space).unwrap();
    ann.remove_person(&space, &person).unwrap();
    change(&mut ann, json!({ "title": "Without Bob" }));
    assert!(bob.sync(&space).is_err());
    let left = items(&bob, &space, &work);
    assert!(left.iter().all(|item| item.object["title"] != "Without Bob"));
    eve.sync(&space).unwrap();
    let now = items(&eve, &space, &work);
    assert_eq!(now, items(&ann, &space, &work));
    assert!(now.iter().any(|item| item.object["title"] == "Without Bob"));
    assert!(now.iter().all(|item| item.conflicts.is_empty()));

    collections::remove_collection(&mut ann, &space, &work).unwrap();
    assert!(collections::list(&ann, &space).unwrap().is_empty());
    eve.sync(&space).unwrap();
    assert!(collections::list(&eve, &space).unwrap().is_empty());
    assert!(collections::read(&eve, &space, &work).is_err());
}
