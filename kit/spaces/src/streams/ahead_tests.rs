// SPDX-License-Identifier: MIT
//! Events dated ahead of the device's clock (KPR 0012, 12), without a relay: what is there is put into the store.

use kernoid_core::log::{DeviceId, Event, Hlc};
use kernoid_core::{Sha256Hash, SpaceId};
use kernoid_crypt::Domain;
use kernoid_crypt::stream::StreamId;
use serde_json::{Value, json};

use super::{AUDIENCE, Streams};
use crate::now_ms;
use crate::store::Store;
use crate::store::streams::log_of;

const DAY: u64 = 24 * 60 * 60 * 1000;
const YEAR: u64 = 365 * DAY;
/// The last millisecond an event can carry.
const LAST: u64 = (1 << 53) - 1;

/// A device of a space at a relay, which it does not reach: what it writes waits.
fn at_a_relay() -> (Streams, SpaceId, StreamId) {
    let (streams, space, stream) = alone();
    let mut state = streams.state(&space).unwrap();
    state.relay = Some("http://127.0.0.1:9/relay/kernoid".into());
    streams.save_state(&space, &state).unwrap();
    (streams.sending_at_sync(), space, stream)
}

fn alone() -> (Streams, SpaceId, StreamId) {
    let mut streams = Streams::open(Domain::KERNOID, "laptop".parse().unwrap(), Store::in_memory().unwrap());
    let (space, _) = streams.found_local(None, None).unwrap();
    let stream = streams.space_stream(&space).unwrap();
    (streams, space, stream)
}

fn event(device: &str, seq: u64, prev: Option<Sha256Hash>, (wall_ms, counter): (u64, u32), payload: &Value) -> Event {
    let device: DeviceId = device.parse().unwrap();
    Event::new(Hlc { wall_ms, counter, device }, seq, prev, payload).unwrap()
}

fn note(title: &str) -> Value {
    json!({ "kind": "note", "title": title })
}

/// The event is there, as if it had arrived.
fn arrived(streams: &Streams, space: &SpaceId, stream: &StreamId, event: &Event) -> Sha256Hash {
    let canonical = event.to_canonical().unwrap();
    let hash = Sha256Hash::of(&canonical);
    streams.store().add_stream_event(space, stream, &hash.to_string(), &canonical).unwrap();
    hash
}

fn titles(streams: &Streams, space: &SpaceId, stream: &StreamId) -> Vec<String> {
    let log = streams.log(space, stream).unwrap().shown;
    log.ordered().iter().filter_map(|(_, e)| e.members.get("title")?.as_str().map(str::to_owned)).collect()
}

#[test]
fn a_time_far_ahead_neither_stops_nor_draws_along_who_writes() {
    for time in [(LAST, u32::MAX), (LAST, 0), (now_ms() + YEAR, 0)] {
        let (mut streams, space, stream) = at_a_relay();
        arrived(&streams, &space, &stream, &event("bob", 1, None, time, &note("ahead")));
        streams.write(&space, &stream, &note("one")).unwrap();
        streams.write_signed(&space, &stream, &note("two")).unwrap();
        let log = streams.log(&space, &stream).unwrap().shown;
        let (seq, prev) = log.chain_head(streams.device_name());
        let after = (log.latest().unwrap().wall_ms + 1, 0);
        let own = event("laptop", seq, prev, after, &note("three"));
        streams.write_events(&[(space.clone(), stream.clone(), own)]).unwrap();
        assert_eq!(titles(&streams, &space, &stream), ["one", "two", "three"], "{time:?}");
        let log = streams.log(&space, &stream).unwrap().shown;
        assert!(log.latest().unwrap().wall_ms <= now_ms() + 1000);
    }
}

#[test]
fn a_day_ahead_is_taken_and_more_is_not() {
    let (streams, space, stream) = at_a_relay();
    let now = now_ms();
    arrived(&streams, &space, &stream, &event("bob", 1, None, (now + DAY - 60_000, 0), &note("below")));
    arrived(&streams, &space, &stream, &event("carol", 1, None, (now + DAY + 60_000, 0), &note("above")));
    assert_eq!(titles(&streams, &space, &stream), ["below"]);
}

#[test]
fn what_was_held_back_comes_in_when_its_time_has_come() {
    let (streams, space, stream) = at_a_relay();
    arrived(&streams, &space, &stream, &event("bob", 1, None, (now_ms() + DAY + 1500, 0), &note("soon")));
    assert!(titles(&streams, &space, &stream).is_empty());
    std::thread::sleep(std::time::Duration::from_millis(1600));
    assert_eq!(titles(&streams, &space, &stream), ["soon"]);
}

/// A store of an earlier version: this device's clock had gone along with the false one.
#[test]
fn a_stream_that_was_drawn_along_heals() {
    for wall_ms in [LAST, now_ms() + YEAR] {
        let (mut streams, space, stream) = at_a_relay();
        let first = arrived(&streams, &space, &stream, &event("laptop", 1, None, (now_ms() - 5, 0), &note("before")));
        arrived(&streams, &space, &stream, &event("bob", 1, None, (wall_ms, 0), &note("ahead")));
        arrived(&streams, &space, &stream, &event("laptop", 2, Some(first), (wall_ms, 1), &note("along")));
        assert_eq!(titles(&streams, &space, &stream), ["before"]);
        streams.write(&space, &stream, &note("after")).unwrap();
        assert_eq!(titles(&streams, &space, &stream), ["before", "after"]);
        // The chain goes on from its true end, nothing is lost.
        let all = log_of(&space, &streams.store().stream_events(&space, &stream).unwrap()).unwrap();
        assert!(all.len() == 4 && all.verify().is_empty());
    }
}

/// A device a year ahead drew honest ones along before the update, for months maybe. What they wrote since is not shown
/// after it, but told of, there to be read, and back when its time has come – beside what was written once more.
#[test]
fn honest_events_drawn_along_are_told_of_and_come_back() {
    let (mut streams, space, stream) = at_a_relay();
    let ahead = now_ms() + YEAR;
    let mut prev = arrived(&streams, &space, &stream, &event("laptop", 1, None, (now_ms() - 5, 0), &note("before")));
    arrived(&streams, &space, &stream, &event("bob", 1, None, (ahead, 0), &note("ahead")));
    let along: Vec<String> = (0..50).map(|number| format!("along {number:02}")).collect();
    for (seq, title) in (2..).zip(&along) {
        let counter = u32::try_from(seq).unwrap();
        prev = arrived(&streams, &space, &stream, &event("laptop", seq, Some(prev), (ahead, counter), &note(title)));
    }
    assert_eq!(titles(&streams, &space, &stream), ["before"]);
    let told = streams.ahead(&space).unwrap();
    let told: Vec<_> = told.iter().map(|a| (a.device.as_str(), a.events, a.held)).collect();
    assert_eq!(told, [("bob", 1, true), ("laptop", 50, true)]);

    // Shown and held back are together all there is, each once and without a gap.
    let log = streams.log(&space, &stream).unwrap();
    assert_eq!(log.held_back.len(), 51);
    let all = log.all();
    assert!(all.len() == 52 && all.verify().is_empty());

    // One is written once more: shown now, and twice when the first one's time has come.
    streams.write(&space, &stream, &note(&along[0])).unwrap();
    assert_eq!(titles(&streams, &space, &stream), ["before", "along 00"]);
    let mut state = streams.state(&space).unwrap();
    state.clock = ahead;
    streams.save_state(&space, &state).unwrap();
    let mut expected = vec!["before", "along 00", "ahead"];
    expected.extend(along.iter().map(String::as_str));
    assert_eq!(titles(&streams, &space, &stream), expected);
    assert!(streams.log(&space, &stream).unwrap().held_back.is_empty());
}

#[test]
fn what_is_held_back_in_a_vault_is_named() {
    let (streams, space, top) = at_a_relay();
    let file = StreamId::generate();
    let part = Sha256Hash::of(b"part");
    let entry = json!({ "kind": "entry", "stream": file.to_string(), "name": "a.txt" });
    let version = json!({ "kind": "version", "parts": [part.to_string()], "size": 4 });
    assert_eq!(crate::vault::held_back(&streams, &space).unwrap(), crate::vault::HeldBack::default());
    let first = arrived(&streams, &space, &top, &event("bob", 1, None, (now_ms() + YEAR, 0), &entry));
    arrived(&streams, &space, &top, &event("bob", 2, Some(first), (now_ms() + YEAR, 1), &version));
    let held = crate::vault::held_back(&streams, &space).unwrap();
    assert_eq!(held.entries.into_iter().collect::<Vec<_>>(), [file.to_string()]);
    assert_eq!(held.versions.into_iter().collect::<Vec<_>>(), [part.to_string()]);
    assert!(crate::vault::list(&streams, &space, None).unwrap().is_empty());
}

#[test]
fn every_order_ends_in_the_same_state() {
    let now = now_ms();
    let first = event("bob", 1, None, (now - 30, 0), &note("one"));
    let second = event("bob", 2, Some(Sha256Hash::of(&first.to_canonical().unwrap())), (now + YEAR, 0), &note("two"));
    // His clock was put right.
    let third = event("bob", 3, Some(Sha256Hash::of(&second.to_canonical().unwrap())), (now - 10, 0), &note("three"));
    let carols = event("carol", 1, None, (now - 20, 0), &note("carol"));
    let events = [first, second, third, carols];
    let mut states = std::collections::BTreeSet::new();
    for order in [[0, 1, 2, 3], [3, 2, 1, 0], [1, 3, 0, 2], [2, 0, 3, 1]] {
        let (streams, space, stream) = at_a_relay();
        for at in order {
            arrived(&streams, &space, &stream, &events[at]);
            arrived(&streams, &space, &stream, &events[at]);
        }
        assert_eq!(titles(&streams, &space, &stream), ["one", "carol", "three"]);
        states.insert(streams.log(&space, &stream).unwrap().shown.state());
    }
    assert_eq!(states.len(), 1);
}

/// A device whose clock was wrong is heard again as soon as it is right; what it wrote before waits.
#[test]
fn an_honest_device_with_a_wrong_clock_goes_on() {
    let (mut streams, space, stream) = at_a_relay();
    arrived(&streams, &space, &stream, &event("laptop", 1, None, (now_ms() + 3 * DAY, 0), &note("wrong")));
    assert!(titles(&streams, &space, &stream).is_empty());
    streams.write(&space, &stream, &note("right")).unwrap();
    assert_eq!(titles(&streams, &space, &stream), ["right"]);
    assert_eq!(streams.store().stream_events(&space, &stream).unwrap().len(), 2);
}

#[test]
fn nobody_names_a_group_for_good() {
    let (streams, space, stream) = at_a_relay();
    let me = streams.person(&space).unwrap().to_string();
    let members = json!({ "kind": AUDIENCE, "persons": [me] });
    arrived(&streams, &space, &stream, &event("laptop", 1, None, (now_ms(), 0), &members));
    let nobody = json!({ "kind": AUDIENCE, "persons": [] });
    arrived(&streams, &space, &stream, &event("bob", 1, None, (LAST, u32::MAX), &nobody));
    assert_eq!(streams.audience(&space, &stream).unwrap().unwrap().len(), 1);
}

/// A false time in one space draws nothing along in another.
#[test]
fn a_space_alone_draws_no_other_along() {
    let (mut streams, space, stream) = at_a_relay();
    let (other, _) = streams.found_local(None, None).unwrap();
    let there = streams.space_stream(&other).unwrap();
    arrived(&streams, &other, &there, &event("bob", 1, None, (now_ms() + YEAR, 0), &note("ahead")));
    streams.write(&other, &there, &note("there")).unwrap();
    streams.write(&space, &stream, &note("here")).unwrap();
    assert_eq!(titles(&streams, &space, &stream), ["here"]);
    assert!(streams.log(&space, &stream).unwrap().shown.latest().unwrap().wall_ms <= now_ms() + 1000);
}

#[test]
fn who_dated_events_ahead_is_told() {
    let (streams, space, stream) = at_a_relay();
    assert!(streams.ahead(&space).unwrap().is_empty());
    let first = arrived(&streams, &space, &stream, &event("bob", 1, None, (now_ms() + YEAR, 0), &note("one")));
    arrived(&streams, &space, &stream, &event("bob", 2, Some(first), (LAST, 0), &note("two")));
    arrived(&streams, &space, &stream, &event("laptop", 1, None, (now_ms() + YEAR, 0), &note("own")));
    let ahead = streams.ahead(&space).unwrap();
    let said: Vec<_> = ahead.iter().map(|a| (a.device.as_str(), a.events, a.held, a.person.is_some())).collect();
    assert_eq!(said, [("bob", 2, true, false), ("laptop", 1, true, true)]);
    assert_eq!((ahead[0].time, &ahead[0].stream), (LAST, &stream));
    assert_eq!(ahead[1].person, Some(streams.person(&space).unwrap()));
}

/// Without a relay nobody vouches for this device's clock: everything is shown, and told of.
#[test]
fn without_a_relay_nothing_is_held_back() {
    let (mut streams, space, stream) = alone();
    arrived(&streams, &space, &stream, &event("bob", 1, None, (now_ms() + YEAR, 0), &note("ahead")));
    streams.write(&space, &stream, &note("after")).unwrap();
    assert_eq!(titles(&streams, &space, &stream), ["ahead", "after"]);
    assert!(streams.ahead(&space).unwrap().iter().all(|ahead| !ahead.held));
    // After the last time of all nothing comes, and that is said.
    arrived(&streams, &space, &stream, &event("bob", 2, None, (LAST, u32::MAX), &note("last")));
    let before = streams.store().stream_events(&space, &stream).unwrap().len();
    let (seq, prev) = streams.chain_head(&space, &stream).unwrap();
    let own = event("laptop", seq, prev, (now_ms(), 0), &note("own"));
    for refused in [
        streams.write(&space, &stream, &note("no")).unwrap_err(),
        streams.write_signed(&space, &stream, &note("no")).unwrap_err(),
        streams.write_events(&[(space.clone(), stream.clone(), own)]).unwrap_err(),
    ] {
        assert!(matches!(refused, crate::SyncError::ClockExhausted), "{refused}");
    }
    assert_eq!(streams.store().stream_events(&space, &stream).unwrap().len(), before);
}

/// A program that keeps a clock of its own learns that nobody would see what it writes, and where its chain goes on.
#[test]
fn a_program_with_its_own_clock_is_told() {
    let (mut streams, space, stream) = at_a_relay();
    arrived(&streams, &space, &stream, &event("laptop", 1, None, (now_ms() + YEAR, 0), &note("wrong")));
    let (seq, prev) = streams.chain_head(&space, &stream).unwrap();
    assert_eq!(seq, 2);
    let mut write = |time| {
        let own = event("laptop", seq, prev, (time, 0), &note("own"));
        streams.write_events(&[(space.clone(), stream.clone(), own)])
    };
    assert!(write(now_ms() + YEAR + 1).unwrap_err().to_string().contains("more than a day ahead"));
    write(now_ms()).unwrap();
}

/// What was shown stays shown when this device's clock falls back.
#[test]
fn a_clock_that_falls_back_hides_nothing() {
    let (streams, space, stream) = at_a_relay();
    arrived(&streams, &space, &stream, &event("bob", 1, None, (now_ms() + 3 * DAY, 0), &note("today")));
    assert!(titles(&streams, &space, &stream).is_empty());
    // As if this device's clock had been three days further when it was last at the relay.
    let mut state = streams.state(&space).unwrap();
    state.clock = now_ms() + 3 * DAY;
    streams.save_state(&space, &state).unwrap();
    assert_eq!(titles(&streams, &space, &stream), ["today"]);
}

/// At a synchronisation what has become due counts as received, and a backend hears of it once.
#[test]
fn what_has_become_due_counts_as_received() {
    let (mut streams, space, stream) = at_a_relay();
    let due = |streams: &mut Streams| {
        let mut report = super::StreamsReport::default();
        streams.take_due(&space, &mut report).unwrap();
        report.received
    };
    assert_eq!(due(&mut streams), 0);
    let time = event("bob", 1, None, (now_ms() + DAY + 800, 0), &note("soon"));
    assert!(streams.holds_back(&space, &stream, &time.time).unwrap());
    arrived(&streams, &space, &stream, &time);
    assert_eq!(due(&mut streams), 0);
    std::thread::sleep(std::time::Duration::from_millis(900));
    assert_eq!((due(&mut streams), due(&mut streams)), (1, 0));
    assert!(streams.state(&space).unwrap().ahead.is_empty());
}
