// SPDX-License-Identifier: MIT
//! The examples of "Spaces, end to end" and "Calendars, contacts and tasks in a space" in docs/building-on-kernoid.md:
//! they compile, do what the page says, and are what the page shows. The first needs a relay that keeps the spaces of the
//! scheme `notes`: `scripts/client-check.sh` names one in `KERNOID_TEST_RELAY`, without it nothing is founded.

use std::path::Path;

use kernoid_core::SpaceId;
use kernoid_spaces::store::Store;
use kernoid_spaces::streams::Streams;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn at(time: &str) -> jiff::Timestamp {
    time.parse().unwrap()
}

fn founded_and_shared(relay: &str, token: Option<&str>, dir: &Path) -> Result<Vec<String>> {
    // <page>
    use kernoid_crypt::Domain;
    use kernoid_spaces::{store::Store, streams::Streams};
    use serde_json::json;

    // The program's own: its keys open nothing of another program's, and the relay knows it by its scheme.
    const NOTES: Domain = Domain { label: "notes/crypt", scheme: "notes" };

    // Ann's laptop founds a space at `relay`, https://id.example.org/relay/notes, with her account's `token`.
    let mut ann = Streams::open(NOTES, "laptop".parse()?, Store::open(&dir.join("ann.db"))?);
    let (space, code) = ann.found(relay, token, Some("Laptop"), Some("Ann"))?;
    println!("Write this down, it brings you back when every device is lost: {code}");
    let notes = ann.space_stream(&space)?; // the stream every member reads
    ann.write(&space, &notes, &json!({ "kind": "note", "title": "Buy milk" }))?;
    let invitation = ann.invite(&space, true)?; // a link for one new person; how it gets there is the program's matter

    // Ben's phone asks to come in, and waits until a device that may let him in is there. Keep the space's id.
    let mut ben = Streams::open(NOTES, "phone".parse()?, Store::open(&dir.join("ben.db"))?);
    let joined = ben.join(&invitation, Some("Phone"), Some("Ben"))?;
    ann.sync(&space)?; // lets him in
    let report = ben.sync(&joined)?; // brings what is there
    assert!(!report.waiting);
    ben.write(&joined, &notes, &json!({ "kind": "note", "title": "Bought" }))?;

    // Both read the same, in the same order.
    ann.sync(&space)?;
    let log = ann.log(&space, &notes)?.shown;
    let titles: Vec<String> = log.ordered().iter().map(|(_, event)| event.members["title"].to_string()).collect();
    // </page>
    Ok(titles)
}

#[test]
fn a_space_is_founded_and_shared() {
    let Ok(relay) = std::env::var("KERNOID_TEST_RELAY") else { return };
    let dir = std::env::temp_dir().join(format!("kernoid-spaces-guide-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let titles = founded_and_shared(&relay.replace("/relay/kernoid", "/relay/notes"), None, &dir);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(titles.unwrap(), ["\"Buy milk\"", "\"Bought\""]);
}

#[rustfmt::skip]
fn on_the_page(streams: &mut Streams, space: &SpaceId, text: &str) -> Result<Vec<kernoid_spaces::collections::Object>> {
    let (monday, next_monday) = (at("2026-11-02T00:00:00Z"), at("2026-11-09T00:00:00Z"));
    // <page>
    use kernoid_spaces::collections::{self, Kind, Properties};

    let work = Properties { name: "Work".into(), takes: [Kind::Event, Kind::Task].into(), ..Default::default() };
    let work = collections::make(streams, space, None, &work)?;             // for everyone in the space
    let done = collections::import(streams, space, &work, collections::from_ics(text)?)?;
    assert!(done.refused.is_empty());

    let contents = collections::read(streams, space, &work)?;
    let week = contents.between(monday, next_monday, &contents.zone());     // what repeats by its instances
    let shown = contents.items().next().ok_or("nothing in it")?;
    let mut wanted = shown.object.clone();
    wanted.insert("title".into(), "Better plans".into());
    collections::change(streams, space, &work, shown, wanted)?;             // writes the title, nothing else
    // </page>
    assert_eq!(collections::read(streams, space, &work)?.items().next().unwrap().object["title"], "Better plans");
    Ok(week)
}

const DAILY: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:plans\r\nSUMMARY:Plans\r\n\
                     DTSTART:20261105T100000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=DAILY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

#[test]
fn the_example_does_what_it_says() {
    let mut streams =
        Streams::open(kernoid_crypt::Domain::KERNOID, "laptop".parse().unwrap(), Store::in_memory().unwrap());
    let (space, _) = streams.found_local(None, Some("Ann")).unwrap();
    assert_eq!(on_the_page(&mut streams, &space, DAILY).unwrap().len(), 4, "Thursday to Sunday");
}

#[test]
fn a_domain_is_named_as_relays_name_it() {
    let odd = kernoid_crypt::Domain { label: "notes/v1", scheme: "notes" };
    let mut streams = Streams::open(odd, "laptop".parse().unwrap(), Store::in_memory().unwrap());
    let error = streams.found_local(None, Some("Ann")).unwrap_err().to_string();
    assert!(error.contains("notes/crypt"), "{error}");
}

#[test]
fn the_page_shows_the_example() {
    // Only in the repository: a published crate has no page.
    let page = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/building-on-kernoid.md");
    let Ok(page) = std::fs::read_to_string(page) else { return };
    let here = include_str!("guide.rs");
    let examples = here.split("    // <page>\n").skip(1).filter_map(|rest| rest.split_once("    // </page>\n"));
    let examples: Vec<_> = examples.map(|(example, _)| example).collect();
    assert_eq!(examples.len(), 2);
    for example in examples {
        let example: String =
            example.lines().map(|line| format!("{}\n", line.strip_prefix("    ").unwrap_or(line))).collect();
        assert!(page.contains(&format!("```rust\n{example}```")), "docs/building-on-kernoid.md is to show:\n{example}");
    }
}
