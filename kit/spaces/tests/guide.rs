// SPDX-License-Identifier: MIT
//! The example of "Calendars, contacts and tasks in a space" in docs/building-on-kernoid.md: it compiles, does what the
//! page says, and is what the page shows.

use kernoid_base::SpaceId;
use kernoid_spaces::store::Store;
use kernoid_spaces::streams::Streams;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn at(time: &str) -> jiff::Timestamp {
    time.parse().unwrap()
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
fn the_page_shows_the_example() {
    // Only in the repository: a published crate has no page.
    let page = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/building-on-kernoid.md");
    let Ok(page) = std::fs::read_to_string(page) else { return };
    let here = include_str!("guide.rs");
    let example = here.split("    // <page>\n").nth(1).and_then(|rest| rest.split("    // </page>").next()).unwrap();
    let example: String =
        example.lines().map(|line| format!("{}\n", line.strip_prefix("    ").unwrap_or(line))).collect();
    assert!(page.contains(&format!("```rust\n{example}```")), "docs/building-on-kernoid.md is to show:\n{example}");
}
