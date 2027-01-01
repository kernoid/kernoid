// SPDX-License-Identifier: MIT
use kernoid_crypt::Domain;
use serde_json::json;

use super::*;
use crate::store::Store;

fn object(value: Value) -> Object {
    let Value::Object(object) = value else { panic!("{value}") };
    object
}

fn alone(takes: &[Kind]) -> (Streams, SpaceId, StreamId) {
    let mut streams = Streams::open(Domain::KERNOID, "a".parse().unwrap(), Store::in_memory().unwrap());
    let (space, _) = streams.found_local(Some("A"), Some("Ann")).unwrap();
    let stream = make(&mut streams, &space, None, &named("Work", takes)).unwrap();
    (streams, space, stream)
}

fn named(name: &str, takes: &[Kind]) -> Properties {
    Properties { name: name.into(), takes: takes.iter().copied().collect(), ..Properties::default() }
}

fn event(uid: &str, title: &str) -> Object {
    object(json!({
        "@type": "Event", "uid": uid, "title": title, "start": "2026-11-05T10:00:00", "timeZone": "Europe/Berlin",
        "duration": "PT1H",
    }))
}

fn at(time: &str) -> Timestamp {
    time.parse().unwrap()
}

#[test]
fn a_collection_says_what_it_is() {
    let (mut streams, space, stream) = alone(&[Kind::Event, Kind::Task]);
    // Another program's stream beside it is none.
    let root = streams.space_stream(&space).unwrap();
    streams.write(&space, &root, &json!({ "kind": "note", "title": "x" })).unwrap();
    let me = streams.person(&space).unwrap();
    make(&mut streams, &space, Some(&me), &named("contacts", &[Kind::Card])).unwrap();
    let names = |streams: &Streams| -> Vec<String> {
        list(streams, &space).unwrap().into_iter().map(|found| found.properties.name).collect()
    };
    assert_eq!(names(&streams), ["contacts", "Work"]);
    let new = Properties { color: Some("red".into()), time_zone: Some("Europe/Berlin".into()), ..named("Jobs", &[]) };
    set_properties(&mut streams, &space, &stream, &new).unwrap();
    let found = read(&streams, &space, &stream).unwrap().properties;
    assert_eq!(found, Properties { takes: [Kind::Event, Kind::Task].into(), ..new.clone() }, "what it takes stays");
    let events = streams.log(&space, &stream).unwrap().shown.ordered().len();
    set_properties(&mut streams, &space, &stream, &new).unwrap();
    assert_eq!(streams.log(&space, &stream).unwrap().shown.ordered().len(), events, "nothing to write");
    let bad = Properties { time_zone: Some("Mars/Base".into()), ..new };
    assert!(set_properties(&mut streams, &space, &stream, &bad).is_err());
    assert!(make(&mut streams, &space, None, &named("x", &[Kind::Event, Kind::Card])).is_err());
    assert!(make(&mut streams, &space, None, &named("x", &[])).is_err());
    assert!(read(&streams, &space, &root).is_err() && remove_collection(&mut streams, &space, &root).is_err());
    // Only whoever sees a collection can say it is removed.
    for key in [json!("guessed"), json!(null)] {
        let event = json!({ "kind": REMOVED, "stream": stream.to_string(), "key": key });
        streams.write(&space, &root, &event).unwrap();
    }
    assert_eq!(names(&streams).len(), 2);
    remove_collection(&mut streams, &space, &stream).unwrap();
    assert_eq!(names(&streams), ["contacts"]);
}

#[test]
fn objects_are_made_changed_and_deleted() {
    let (mut streams, space, stream) = alone(&[Kind::Event]);
    let mut without = event("", "Plans");
    without.remove("uid");
    without.remove("@type");
    let id = create(&mut streams, &space, &stream, without).unwrap();
    let shown = read(&streams, &space, &stream).unwrap().item(&id).unwrap().clone();
    assert_eq!((shown.object["@type"].as_str(), shown.uid.len()), (Some("Event"), 36));
    assert_eq!(shown.object["created"], shown.object["updated"]);
    patch(&mut streams, &space, &stream, &id, &object(json!({ "participants": { "p": { "name": "x" } } }))).unwrap();
    patch(&mut streams, &space, &stream, &id, &object(json!({ "participants/p/participationStatus": "accepted" })))
        .unwrap();
    // A form opened before: only the title is written.
    let mut wanted = shown.object.clone();
    wanted.insert("title".into(), json!("Better plans"));
    change(&mut streams, &space, &stream, &shown, wanted).unwrap();
    let now = read(&streams, &space, &stream).unwrap();
    let item = now.item(&id).unwrap();
    assert_eq!(item.object["title"], "Better plans");
    assert_eq!(item.object["participants"], json!({ "p": { "name": "x", "participationStatus": "accepted" } }));
    assert!(item.conflicts.is_empty());
    let mut other = item.object.clone();
    other.insert("uid".into(), json!("other"));
    assert!(change(&mut streams, &space, &stream, item, other).is_err());
    assert!(patch(&mut streams, &space, &stream, &id, &object(json!({ "start": "soon" }))).is_err());
    let again = object(json!({ "uid": item.uid, "@type": "Event", "start": "2026-11-05T10:00:00" }));
    assert!(create(&mut streams, &space, &stream, again.clone()).is_err(), "it is there");
    remove(&mut streams, &space, &stream, &id).unwrap();
    assert!(read(&streams, &space, &stream).unwrap().item(&id).is_none());
    assert!(remove(&mut streams, &space, &stream, &id).is_err());
    // Made again, it has nothing of the one before – and the same id.
    assert_eq!(create(&mut streams, &space, &stream, again).unwrap(), id);
    assert!(!read(&streams, &space, &stream).unwrap().item(&id).unwrap().object.contains_key("title"));
}

#[test]
fn a_series_and_its_instances() {
    let (mut streams, space, stream) = alone(&[Kind::Event, Kind::Task]);
    let mut series = event("s", "Daily");
    series.insert("recurrenceRule".into(), json!({ "@type": "RecurrenceRule", "frequency": "daily", "count": 5 }));
    let id = create(&mut streams, &space, &stream, series).unwrap();
    let window = |streams: &Streams| {
        let contents = read(streams, &space, &stream).unwrap();
        contents.between(at("2026-11-01T00:00:00Z"), at("2026-12-01T00:00:00Z"), &TimeZone::UTC)
    };
    let all = window(&streams);
    assert_eq!(all.len(), 5);
    assert_eq!(all[1]["id"], format!("{id}_20261106T100000"));
    assert_eq!((&all[1]["utcStart"], &all[1]["baseEventId"]), (&json!("2026-11-06T09:00:00Z"), &json!(id)));
    let second = format!("{id}_20261106T100000");
    let moved = json!({ "title": "Moved", "start": "2026-11-20T12:00:00", "locations": { "l": { "name": "Room" } } });
    patch(&mut streams, &space, &stream, &second, &object(moved)).unwrap();
    patch(&mut streams, &space, &stream, &second, &object(json!({ "locations/l/name": "Hall" }))).unwrap();
    remove(&mut streams, &space, &stream, &format!("{id}_20261107T100000")).unwrap();
    let all = window(&streams);
    let titles: Vec<_> = all.iter().map(|one| one["title"].as_str().unwrap()).collect();
    assert_eq!(titles, ["Daily", "Daily", "Daily", "Moved"]);
    assert_eq!((&all[3]["id"], &all[3]["recurrenceId"]), (&json!(second), &json!("2026-11-06T10:00:00")));
    let contents = read(&streams, &space, &stream).unwrap();
    assert_eq!(contents.object(&second).unwrap()["locations"]["l"]["name"], "Hall");
    assert!(contents.object(&format!("{id}_20261107T100000")).is_none(), "left out");
    assert!(patch(&mut streams, &space, &stream, &format!("{id}_20270101T100000"), &Object::new()).is_err());
    assert!(patch(&mut streams, &space, &stream, &second, &object(json!({ "uid": "x" }))).is_err());

    // A task, due three hours after its start; ticked off this time, the series goes on.
    let task = json!({
        "@type": "Task", "uid": "t", "title": "Water", "start": "2026-11-05T15:00:00", "due": "2026-11-05T18:00:00",
        "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "daily", "count": 2 },
    });
    let task = create(&mut streams, &space, &stream, object(task)).unwrap();
    patch(
        &mut streams,
        &space,
        &stream,
        &format!("{task}_20261106T150000"),
        &object(json!({ "progress": "completed" })),
    )
    .unwrap();
    let contents = read(&streams, &space, &stream).unwrap();
    let due = contents.between(at("2026-11-05T17:00:00Z"), at("2026-11-07T00:00:00Z"), &TimeZone::UTC);
    let due: Vec<_> =
        due.iter().filter(|one| one["@type"] == "Task").map(|one| (&one["due"], one.get("progress"))).collect();
    assert_eq!(
        due,
        [(&json!("2026-11-05T18:00:00"), None), (&json!("2026-11-06T18:00:00"), Some(&json!("completed")))]
    );
}

#[test]
fn a_task_ticked_off_says_when() {
    let (mut streams, space, stream) = alone(&[Kind::Task]);
    let id = create(&mut streams, &space, &stream, object(json!({ "title": "Pack" }))).unwrap();
    let tick = |streams: &mut Streams, progress: &str| {
        patch(streams, &space, &stream, &id, &object(json!({ "progress": progress }))).unwrap();
        read(streams, &space, &stream).unwrap().item(&id).unwrap().object.clone()
    };
    assert_eq!(tick(&mut streams, "completed")["iCalProps"][0][0], "completed");
    assert!(!tick(&mut streams, "needs-action").contains_key("iCalProps"));
    assert!(patch(&mut streams, &space, &stream, &id, &object(json!({ "percentComplete": 200 }))).is_err());
}

#[test]
fn files_go_in_and_out() {
    let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:a@x\r\n\
               DTSTART;TZID=Europe/Berlin:20261103T100000\r\nDURATION:PT1H\r\nSUMMARY:Plans\r\nRRULE:FREQ=WEEKLY\r\n\
               GEO:52.52;13.405\r\nEND:VEVENT\r\nBEGIN:VTODO\r\nUID:t@x\r\nDUE:20261104T100000Z\r\nSUMMARY:Pack\r\n\
               END:VTODO\r\nEND:VCALENDAR\r\n";
    let (mut streams, space, stream) = alone(&[Kind::Event, Kind::Task]);
    let mut objects = from_ics(ics).unwrap();
    objects.push(object(json!({ "@type": "Event", "uid": "bad", "title": "Bad" })));
    objects.push(event("a@x", "Twice"));
    let done = import(&mut streams, &space, &stream, objects.clone()).unwrap();
    assert_eq!((done.made, done.refused.len()), (2, 2), "{done:?}");
    assert_eq!(import(&mut streams, &space, &stream, objects).unwrap().made, 0, "all there already");
    let contents = read(&streams, &space, &stream).unwrap();
    let written = contents.to_ics().unwrap();
    for line in
        ["SUMMARY:Plans", "SUMMARY:Pack", "DTSTART;TZID=Europe/Berlin:20261103T100000", "RRULE:FREQ=WEEKLY", "UID:a@x"]
    {
        assert!(written.contains(line), "{line}: {written}");
    }
    assert!(from_vcf(&written).is_err());

    // Back into another collection, it is the same.
    let other = make(&mut streams, &space, None, &named("Copy", &[Kind::Event, Kind::Task])).unwrap();
    assert_eq!(import(&mut streams, &space, &other, from_ics(&written).unwrap()).unwrap().made, 2);
    let plain = |contents: &Contents| -> Vec<Object> {
        let mut all: Vec<Object> = contents.items().map(|item| own(item.object.clone())).collect();
        // The file says when, and who wrote it.
        all.iter_mut().for_each(|object| object.retain(|key, _| !["created", "prodId"].contains(&key.as_str())));
        all.sort_by_key(|object| object["uid"].to_string());
        all
    };
    assert_eq!(plain(&contents), plain(&read(&streams, &space, &other).unwrap()));

    let vcf = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:d\r\nFN:Dora\r\nEMAIL;TYPE=work:dora@x.example\r\nEND:VCARD\r\n";
    let book = make(&mut streams, &space, None, &named("People", &[Kind::Card])).unwrap();
    assert_eq!(import(&mut streams, &space, &book, from_vcf(vcf).unwrap()).unwrap().made, 1);
    let written = read(&streams, &space, &book).unwrap().to_vcf().unwrap();
    assert!(written.contains("FN:Dora") && written.contains("dora@x.example"), "{written}");
    assert!(import(&mut streams, &space, &book, from_ics(ics).unwrap()).unwrap().made == 0);
}

/// In UTC it would be another series once the clocks change: it is named, and the rest is taken.
#[test]
fn a_series_in_a_zone_without_a_name_is_refused() {
    let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VTIMEZONE\r\nTZID:Home\r\nBEGIN:DAYLIGHT\r\n\
               DTSTART:20200203T020000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\nRRULE:FREQ=YEARLY;BYDAY=1MO;BYMONTH=2\r\n\
               END:DAYLIGHT\r\nBEGIN:STANDARD\r\nDTSTART:20201005T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\n\
               RRULE:FREQ=YEARLY;BYDAY=1MO;BYMONTH=10\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n\
               BEGIN:VEVENT\r\nUID:s@x\r\nDTSTART;TZID=Home:20260923T090000\r\nRRULE:FREQ=WEEKLY\r\nSUMMARY:Series\r\n\
               END:VEVENT\r\nBEGIN:VEVENT\r\nUID:o@x\r\nDTSTART;TZID=Home:20260923T090000\r\nSUMMARY:Once\r\nEND:VEVENT\r\n\
               END:VCALENDAR\r\n";
    let (mut streams, space, stream) = alone(&[Kind::Event]);
    let done = import(&mut streams, &space, &stream, from_ics(ics).unwrap()).unwrap();
    assert_eq!((done.made, done.refused.len()), (1, 1), "{done:?}");
    assert!(done.refused[0].starts_with("Series: ") && done.refused[0].contains("/Home"), "{done:?}");
    let contents = read(&streams, &space, &stream).unwrap();
    let once = contents.items().next().unwrap();
    assert_eq!((&once.object["start"], &once.object["timeZone"]), (&json!("2026-09-23T07:00:00"), &json!("Etc/UTC")));
}

#[test]
fn moving_makes_it_there_and_deletes_it_here() {
    let (mut streams, space, stream) = alone(&[Kind::Event]);
    let other = make(&mut streams, &space, None, &named("Home", &[Kind::Event])).unwrap();
    let id = create(&mut streams, &space, &stream, event("m", "Plans")).unwrap();
    let new = move_to(&mut streams, &space, &stream, &id, &other, &object(json!({ "title": "Party" }))).unwrap();
    assert_ne!(new, id);
    assert!(find(&streams, &space, &id).is_err());
    let (there, contents) = find(&streams, &space, &new).unwrap();
    assert_eq!((there, contents.item(&new).unwrap().object["title"].as_str()), (other, Some("Party")));
}

#[test]
fn what_is_malformed_stops_nothing() {
    let (mut streams, space, stream) = alone(&[Kind::Event]);
    create(&mut streams, &space, &stream, event("good", "Good")).unwrap();
    let start = json!("2026-11-05T10:00:00");
    let objects = json!([
        { "uid": "x", "set": { "a/b/c": 1 } },
        { "set": { "title": "no uid" } },
        { "uid": "good", "set": { "uid": "other" } },
        { "uid": "good", "set": { "title": "twice in one event" } },
        { "uid": "y".repeat(2000), "set": {} },
        "text",
        { "uid": "z", "seen": ["nonsense"], "set": {} },
        { "uid": "fine", "new": true, "set": { "@type": "Event", "title": "Fine", "start": start } },
        { "uid": "card", "new": true, "set": { "@type": "Card" } },
        { "uid": "odd", "new": true, "set": { "@type": "Event", "start": "never", "recurrenceRule": 7, "participants": "all" } },
    ]);
    streams.write(&space, &stream, &json!({ "kind": CHANGE, "objects": objects })).unwrap();
    streams.write(&space, &stream, &json!({ "kind": CHANGE, "objects": "none" })).unwrap();
    streams.write(&space, &stream, &json!({ "kind": COLLECTION, "gone": true })).unwrap();
    let contents = read(&streams, &space, &stream).unwrap();
    assert_eq!(contents.refused, 9);
    let mut uids: Vec<&str> = contents.items().map(|item| item.uid.as_str()).collect();
    uids.sort_unstable();
    assert_eq!(uids, ["fine", "good", "odd"]);
    // What makes no sense as an event is not in the calendar, and what does is.
    let shown = contents.between(at("2026-11-01T00:00:00Z"), at("2026-12-01T00:00:00Z"), &TimeZone::UTC);
    assert_eq!(shown.len(), 2);
    let odd = contents.items().find(|item| item.uid == "odd").unwrap();
    let mut repaired = event("odd", "Repaired");
    repaired.insert("@type".into(), json!("Event"));
    change(&mut streams, &space, &stream, odd, repaired).unwrap();
}

#[cfg(feature = "peer")]
mod among_peers {
    use kernoid_crypt::stream::Permission;

    use super::*;
    use crate::streams::peers_tests::{ALL, Dice, FULL, ask, converge, device, join, pair, two};

    fn shown(device: &Streams, space: &SpaceId, stream: &StreamId) -> Vec<Item> {
        read(device, space, stream).unwrap().items().cloned().collect()
    }

    #[test]
    fn changes_apart_come_together() {
        let (space, mut devices) = two();
        let stream = make(&mut devices[0], &space, None, &named("Work", &[Kind::Event])).unwrap();
        let ids: Vec<String> = ["one", "two", "three"]
            .map(|uid| create(&mut devices[0], &space, &stream, event(uid, uid)).unwrap())
            .into();
        converge(&mut devices, &space);
        let change =
            |device: &mut Streams, id: &str, what: Value| patch(device, &space, &stream, id, &object(what)).unwrap();
        change(&mut devices[0], &ids[0], json!({ "title": "A", "color": "red" }));
        change(&mut devices[1], &ids[0], json!({ "title": "B", "start": "2026-11-09T09:00:00" }));
        remove(&mut devices[0], &space, &stream, &ids[1]).unwrap();
        change(&mut devices[1], &ids[1], json!({ "title": "Kept" }));
        remove(&mut devices[0], &space, &stream, &ids[2]).unwrap();
        // The same file read on both.
        for device in &mut devices {
            import(device, &space, &stream, vec![event("file", "From a file")]).unwrap();
        }
        converge(&mut devices, &space);
        assert_eq!(shown(&devices[0], &space, &stream), shown(&devices[1], &space, &stream));
        let contents = read(&devices[0], &space, &stream).unwrap();
        assert_eq!(contents.items().count(), 3);
        let first = contents.item(&ids[0]).unwrap();
        assert_eq!((&first.object["color"], &first.object["start"]), (&json!("red"), &json!("2026-11-09T09:00:00")));
        assert_eq!(first.conflicts.len(), 1);
        let titles = [&first.object["title"], &first.conflicts[0].value];
        assert!(titles.contains(&&json!("A")) && titles.contains(&&json!("B")), "both are there: {titles:?}");
        let kept = contents.item(&ids[1]).unwrap();
        assert_eq!((kept.object["title"].as_str(), kept.conflicts[0].place.as_deref()), (Some("Kept"), None));
        assert!(contents.items().find(|item| item.uid == "file").unwrap().conflicts.is_empty());
        for item in [first, kept] {
            settle(&mut devices[1], &space, &stream, item).unwrap();
        }
        converge(&mut devices, &space);
        for (item, before) in shown(&devices[0], &space, &stream).iter().zip(contents.items()) {
            assert!(item.conflicts.is_empty());
            assert_eq!(item.object["title"], before.object["title"]);
        }
    }

    #[test]
    fn a_time_is_never_put_together_from_two() {
        let (space, mut devices) = two();
        let mut third = device("c");
        join(&mut devices[0], &mut third, &space, true, ALL);
        devices.push(third);
        let stream = make(&mut devices[0], &space, None, &named("Work", &[Kind::Event])).unwrap();
        let id = create(&mut devices[0], &space, &stream, event("e", "Plans")).unwrap();
        converge(&mut devices, &space);
        let moved = |device: &mut Streams, day: u8, duration: &str| {
            let what = json!({ "start": format!("2026-11-{day:02}T10:00:00"), "duration": duration });
            patch(device, &space, &stream, &id, &object(what)).unwrap();
        };
        moved(&mut devices[0], 1, "PT1H");
        moved(&mut devices[1], 2, "PT2H");
        converge(&mut devices[..2], &space);
        // The first decides, while the third, which saw neither, moves it too.
        let item = shown(&devices[0], &space, &stream).remove(0);
        settle(&mut devices[0], &space, &stream, &item).unwrap();
        moved(&mut devices[2], 3, "PT3H");
        converge(&mut devices, &space);
        let now = shown(&devices[1], &space, &stream).remove(0).object;
        let day = now["start"].as_str().unwrap()[9..10].to_owned();
        assert_eq!(now["duration"], format!("PT{day}H"));
    }

    #[test]
    fn a_reader_reads_and_one_who_left_reads_nothing_new() {
        let (space, mut devices) = two();
        let mut reader = device("reader");
        join(&mut devices[0], &mut reader, &space, true, &[]);
        devices.push(reader);
        let stream = make(&mut devices[0], &space, None, &named("Work", &[Kind::Event])).unwrap();
        let me = devices[0].person(&space).unwrap();
        let own = make(&mut devices[0], &space, Some(&me), &named("Mine", &[Kind::Event])).unwrap();
        let id = create(&mut devices[0], &space, &stream, event("e", "Plans")).unwrap();
        converge(&mut devices, &space);
        assert_eq!(list(&devices[1], &space).unwrap().len(), 1, "what is for one person only that one sees");
        let person = devices[1].person(&space).unwrap();
        devices[0].share(&space, &own, &person).unwrap();
        converge(&mut devices, &space);
        assert_eq!(list(&devices[1], &space).unwrap().len(), 2);
        assert!(!list(&devices[2], &space).unwrap()[0].writable);
        assert_eq!(shown(&devices[2], &space, &stream).len(), 1);
        assert!(patch(&mut devices[2], &space, &stream, &id, &object(json!({ "title": "x" }))).is_err());
        assert!(create(&mut devices[2], &space, &stream, event("r", "x")).is_err());
        assert!(remove_collection(&mut devices[2], &space, &stream).is_err());

        // The second device's person leaves; what it wrote stays, what is written then does not reach it.
        patch(&mut devices[1], &space, &stream, &id, &object(json!({ "color": "red" }))).unwrap();
        converge(&mut devices, &space);
        devices[0].remove_person(&space, &person).unwrap();
        patch(&mut devices[0], &space, &stream, &id, &object(json!({ "title": "Secret" }))).unwrap();
        converge(&mut devices, &space);
        for index in [0, 2] {
            let item = &shown(&devices[index], &space, &stream)[0];
            assert_eq!((&item.object["title"], &item.object["color"]), (&json!("Secret"), &json!("red")));
        }
        let left = read(&devices[1], &space, &stream).map(|contents| contents.to_ics().unwrap()).unwrap_or_default();
        assert!(!left.contains("Secret"));
        remove_collection(&mut devices[0], &space, &stream).unwrap();
        converge(&mut devices, &space);
        assert!(list(&devices[2], &space).unwrap().is_empty());
    }

    /// Two to four devices that make, change and delete the same few objects, some from what they were shown long
    /// before, and meet now and then for a part: in the end all show the same, and nothing honest is refused.
    fn run(seed: u64) {
        let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let count = 2 + dice.below(3);
        let mut devices = vec![device("d0")];
        let space = devices[0].found_among_peers(None, None).unwrap();
        for index in 1..count {
            let mut new = device(&format!("d{index}"));
            join(&mut devices[0], &mut new, &space, dice.below(2) == 0, ALL);
            devices.push(new);
        }
        let stream = make(&mut devices[0], &space, None, &named("Work", &[Kind::Event])).unwrap();
        converge(&mut devices, &space);
        let mut opened: Vec<Option<Item>> = vec![None; count];
        for step in 0..60 {
            let one = dice.below(count);
            let items = shown(&devices[one], &space, &stream);
            let item = (!items.is_empty()).then(|| items[dice.below(items.len())].clone());
            let what = match dice.below(6) {
                0 => json!({ "title": format!("t{step}") }),
                1 => json!({ "start": format!("2026-11-{:02}T10:00:00", 1 + dice.below(28)) }),
                2 => json!({ format!("participants/p{}", dice.below(3)): { "name": format!("n{step}") } }),
                3 => json!({ "participants": null, "color": "red" }),
                4 => json!({ "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "daily" } }),
                _ => json!({ "recurrenceOverrides": { "2026-11-05T10:00:00": { "title": format!("i{step}") } } }),
            };
            match (dice.below(12), item) {
                (0 | 1, _) => {
                    let _ = create(&mut devices[one], &space, &stream, event(&format!("u{}", dice.below(4)), "new"));
                }
                (2..=4, Some(item)) => {
                    // Some of these do not fit the object any more: refused by the one who writes.
                    let _ = patch(&mut devices[one], &space, &stream, &item.id, &object(what));
                }
                (5, Some(item)) => remove(&mut devices[one], &space, &stream, &item.id).unwrap(),
                (6, Some(item)) => opened[one] = Some(item),
                (7, _) => {
                    if let Some(item) = opened[one].take() {
                        let mut wanted = item.object.clone();
                        if jmap::patch(&mut wanted, &object(what)).is_ok() {
                            let _ = change(&mut devices[one], &space, &stream, &item, wanted);
                        }
                    }
                }
                (8, Some(item)) => {
                    settle(&mut devices[one], &space, &stream, &item).unwrap();
                    let now = shown(&devices[one], &space, &stream).into_iter().find(|now| now.id == item.id).unwrap();
                    assert!(now.conflicts.is_empty(), "seed {seed}: {now:?}");
                    let same = |item: &Item| own(item.object.clone());
                    assert_eq!(same(&now), same(&item), "seed {seed}: settling changes nothing");
                }
                _ => {
                    let other = (one + 1 + dice.below(count - 1)) % count;
                    let portion = crate::streams::exchange::Portion { records: 1 + dice.below(5), ..FULL };
                    let steps = 1 + dice.below(6);
                    let (asker, from) = pair(&mut devices, one, other);
                    ask(asker, from, &space, portion, steps);
                }
            }
        }
        converge(&mut devices, &space);
        let first = shown(&devices[0], &space, &stream);
        for device in &devices {
            assert_eq!(read(device, &space, &stream).unwrap().refused, 0, "seed {seed}");
            assert_eq!(shown(device, &space, &stream), first, "seed {seed}");
        }
    }

    #[test]
    fn devices_show_the_same_whatever_happened() {
        let seeds: u64 = std::env::var("KERNOID_TEST_SEEDS").ok().and_then(|text| text.parse().ok()).unwrap_or(12);
        let from: u64 = std::env::var("KERNOID_TEST_SEED").ok().and_then(|text| text.parse().ok()).unwrap_or(1);
        (from..from + seeds).for_each(run);
    }

    #[test]
    fn a_member_who_may_only_write_cannot_remove_the_collection() {
        let (space, mut devices) = two();
        let mut writer = device("writer");
        join(&mut devices[0], &mut writer, &space, true, &[Permission::Write]);
        devices.push(writer);
        let stream = make(&mut devices[0], &space, None, &named("Work", &[Kind::Event])).unwrap();
        converge(&mut devices, &space);
        create(&mut devices[2], &space, &stream, event("w", "Mine")).unwrap();
        assert!(remove_collection(&mut devices[2], &space, &stream).is_err());
    }
}
