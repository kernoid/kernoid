// SPDX-License-Identifier: MIT
//! Tasks between iCalendar and JSCalendar (KPR 0004, 10, 19 and 20).

use kernoid_pim::{Component, expand, ical, jscalendar, task};
use serde_json::{Map, Value, json};

type Object = Map<String, Value>;

fn object(value: Value) -> Object {
    value.as_object().unwrap().clone()
}

fn vtodo(lines: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VTODO\r\nUID:t\r\nDTSTAMP:20261001T080000Z\r\n\
         {}\r\nEND:VTODO\r\nEND:VCALENDAR\r\n",
        lines.replace('\n', "\r\n")
    )
}

fn read(text: &str) -> Object {
    jscalendar::from_icalendar(&ical::parse(text).unwrap()).remove(0)
}

fn write(task: &Object) -> String {
    jscalendar::to_icalendar(std::slice::from_ref(task), "-//test//EN").unwrap().to_string().replace("\r\n ", "")
}

/// Written and read back; `prodId` is the writer's.
fn again(task: &Object) -> Object {
    let mut back = read(&write(task));
    back.remove("prodId");
    back
}

fn lines<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
    text.lines().filter(|line| line.starts_with(name)).collect()
}

#[test]
fn a_task_comes_back_as_it_went() {
    let task = object(json!({
        "@type": "Task", "version": "2.0", "uid": "t", "updated": "2026-10-01T08:00:00Z", "created": "2026-09-30T08:00:00Z",
        "title": "Paint; the, wall", "description": "Two\ncoats", "start": "2026-11-05T09:00:00", "due": "2026-11-06T17:00:00",
        "timeZone": "Europe/Berlin", "estimatedDuration": "PT2H", "progress": "in-process", "percentComplete": 40,
        "priority": 3, "sortOrder": 7, "privacy": "private", "color": "teal", "locale": "en",
        "keywords": { "home": true, "a,b": true },
        "categories": { "https://example.com/kinds/chore": true },
        "locations": { "here": { "@type": "Location", "name": "Cellar", "description": "Third door" } },
        "links": {
            "plan": { "@type": "Link", "href": "https://example.com/plan.pdf", "rel": "enclosure", "contentType": "application/pdf",
                "title": "Plan", "size": 4096 },
            "about": { "@type": "Link", "href": "https://example.com/wall", "rel": "describedby" },
            "issue": { "@type": "Link", "href": "https://example.com/issues/4", "rel": "related", "title": "Issue 4" },
            "bare": { "@type": "Link", "href": "https://example.com/bare" }
        },
        "relatedTo": {
            "floor": { "@type": "Relation", "relation": { "parent": true } },
            "varnish": { "@type": "Relation", "relation": { "finishtostart": true }, "gap": "P1D" },
            "loose": { "@type": "Relation" }
        },
        "participants": {
            "me": { "@type": "Participant", "calendarAddress": "mailto:me@example.com", "name": "Me", "roles": { "attendee": true },
                "participationStatus": "accepted", "progress": "in-process", "percentComplete": 60 },
            "noone": { "@type": "Participant", "name": "Somebody", "roles": { "attendee": true } }
        },
        "useDefaultAlerts": true,
        "alerts": { "first": { "@type": "Alert", "trigger": { "@type": "OffsetTrigger", "offset": "-PT1H", "relativeTo": "end" } },
            "again": { "@type": "Alert", "trigger": { "@type": "AbsoluteTrigger", "when": "2026-11-06T08:00:00Z" },
                "relatedTo": { "first": { "@type": "Relation", "relation": { "snooze": true } } } } },
        "kernoid:refIds": { "sprint 4": true },
        "kernoid:external": { "p-1": { "id": "K-12", "status": "review", "url": "https://tracker.example/K-12",
            "values": { "points": 2.5, "team": "a;b", "blocked": false, "big": 1e21 } } },
        "example.com:theme": { "paint": ["white", "grey"] }
    }));
    task::check(&task).unwrap();
    let mut back = again(&task);
    // iCalendar wants an alarm to have a description.
    for alert in ["first", "again"] {
        back["alerts"][alert].as_object_mut().unwrap().remove("iCalProps");
    }
    assert_eq!(Value::Object(back.clone()), Value::Object(task.clone()));
    assert_eq!(write(&back), write(&again(&back)), "and stays");
    let text = write(&task);
    assert!(text.contains("ESTIMATED-DURATION:PT2H") && lines(&text, "DURATION").is_empty(), "{text}");
    assert!(text.contains("DUE;TZID=Europe/Berlin:20261106T170000"), "{text}");
    assert!(text.contains("X-APPLE-SORT-ORDER:7"), "{text}");
    assert!(text.contains("RELATED-TO;RELTYPE=PARENT:floor"), "{text}");
    assert!(text.contains("RELATED-TO;RELTYPE=FINISHTOSTART;GAP=P1D:varnish"), "{text}");
    assert!(text.contains("CONCEPT:https://example.com/kinds/chore") && text.contains("REFID:sprint 4"), "{text}");
    assert!(text.contains("URL;JSID=about:https://example.com/wall"), "{text}");
    assert!(
        text.contains("LINK;LINKREL=related;LABEL=Issue 4;VALUE=URI;JSID=issue:https://example.com/issues/4"),
        "{text}"
    );
    let external = r#"X-KERNOID-EXTERNAL;X-PROGRAM=p-1:{"id":"K-12"\,"status":"review"\,"url":"https://tracker.example/K-12"\,"values":{"big":1e+21\,"blocked":false\,"points":2.5\,"team":"a\;b"}}"#;
    assert!(text.contains(external), "{text}");
    assert!(
        text.contains(r#"JSPROP;JSPTR=example.com:theme:"#) || text.contains(r#"JSPROP;JSPTR="example.com:theme":"#),
        "{text}"
    );
}

#[test]
fn a_window_stays_a_duration_until_it_changes() {
    let mut task = read(&vtodo("DTSTART;TZID=Europe/Berlin:20261105T090000\nDURATION:P1DT2H\nSUMMARY:Window"));
    assert_eq!(task["due"], "2026-11-06T11:00:00");
    assert!(!task.contains_key("estimatedDuration"));
    let same = write(&task);
    assert!(lines(&same, "DURATION") == ["DURATION:P1DT2H"] && lines(&same, "DUE").is_empty(), "{same}");
    task.insert("due".into(), json!("2026-11-07T11:00:00"));
    let moved = write(&task);
    assert!(lines(&moved, "DURATION").is_empty(), "never both: {moved}");
    assert_eq!(lines(&moved, "DUE"), ["DUE;TZID=Europe/Berlin:20261107T110000"]);
    task.remove("due");
    let open = write(&task);
    assert!(lines(&open, "DURATION").is_empty() && lines(&open, "DUE").is_empty(), "{open}");
}

#[test]
fn a_due_in_another_zone_is_given_in_that_of_the_start() {
    let task = read(&vtodo("DTSTART;TZID=Europe/Berlin:20261105T090000\nDUE;TZID=America/New_York:20261105T090000"));
    assert_eq!((&task["timeZone"], &task["due"]), (&json!("Europe/Berlin"), &json!("2026-11-05T15:00:00")));
    let task = read(&vtodo("DTSTART:20261105T090000Z\nDUE;TZID=Europe/Berlin:20261105T110000"));
    assert_eq!((&task["timeZone"], &task["due"]), (&json!("Etc/UTC"), &json!("2026-11-05T10:00:00")));
    let task = read(&vtodo("DUE;TZID=Europe/Berlin:20261105T110000"));
    assert_eq!((&task["timeZone"], &task["due"]), (&json!("Europe/Berlin"), &json!("2026-11-05T11:00:00")));
}

#[test]
fn days_and_times_without_time() {
    let day = object(
        json!({ "@type": "Task", "version": "2.0", "uid": "t", "updated": "2026-10-01T08:00:00Z", "due": "2026-12-24T00:00:00",
        "showWithoutTime": true, "timeZone": "Europe/Berlin" }),
    );
    let text = write(&day);
    assert_eq!(lines(&text, "DUE"), ["DUE;VALUE=DATE:20261224"]);
    assert_eq!(again(&day), day);
    let mut noon = day.clone();
    noon.insert("due".into(), json!("2026-12-24T12:00:00"));
    let text = write(&noon);
    assert_eq!(lines(&text, "DUE"), ["DUE;TZID=Europe/Berlin:20261224T120000"]);
    assert!(text.contains("BEGIN:VTIMEZONE"), "{text}");
    assert_eq!(again(&noon), noon);
}

#[test]
fn sort_orders_out_of_range_are_kept_and_not_shown() {
    let mut task = read(&vtodo("X-APPLE-SORT-ORDER:4294967296"));
    assert!(!task.contains_key("sortOrder"));
    assert!(write(&task).contains("X-APPLE-SORT-ORDER:4294967296"));
    task.insert("sortOrder".into(), json!(0));
    assert_eq!(lines(&write(&task), "X-APPLE-SORT-ORDER"), ["X-APPLE-SORT-ORDER:0"]);
}

#[test]
fn relations_keep_what_they_do_not_show() {
    let given = "RELATED-TO;RELTYPE=FINISHTOSTART;GAP=P1D:b\nRELATED-TO;RELTYPE=STARTTOSTART;GAP=PT2H:b\n\
                 RELATED-TO;VALUE=URI;RELTYPE=CONCEPT:https://example.com/c\nRELATED-TO:a";
    let mut task = read(&vtodo(given));
    assert_eq!(
        task["relatedTo"]["b"],
        json!({ "@type": "Relation", "relation": { "finishtostart": true, "starttostart": true } })
    );
    assert_eq!(task["relatedTo"]["a"]["relation"], json!({ "parent": true }));
    let mut kept = lines(&write(&task), "RELATED-TO").join("\n");
    assert_eq!(kept.matches("GAP").count(), 2, "{kept}");
    assert!(kept.contains("VALUE=URI"), "{kept}");
    // The client changes one relation: its lines are written anew, the others stay.
    task["relatedTo"]["b"]["relation"].as_object_mut().unwrap().remove("starttostart");
    task["relatedTo"]["b"]["gap"] = json!("-PT1H");
    kept = lines(&write(&task), "RELATED-TO").join("\n");
    assert!(kept.contains("RELATED-TO;RELTYPE=FINISHTOSTART;GAP=-PT1H:b") && !kept.contains("STARTTOSTART"), "{kept}");
    assert!(kept.contains("VALUE=URI"), "{kept}");
    // One removed is gone.
    task.remove("relatedTo");
    assert!(lines(&write(&task), "RELATED-TO").is_empty());
}

#[test]
fn links_to_something_else_and_foreign_lines_are_kept() {
    let task =
        read(&vtodo("LINK;LINKREL=SOURCE;VALUE=UID:other\nX-KERNOID-EXTERNAL;X-PROGRAM=p:not json\nX-MINE;X-P=1:v"));
    assert!(!task.contains_key("links") && !task.contains_key("kernoid:external"));
    let text = write(&task);
    for line in ["LINK;LINKREL=SOURCE;VALUE=UID:other", "X-KERNOID-EXTERNAL;X-PROGRAM=p:not json", "X-MINE;X-P=1:v"] {
        assert!(text.contains(line), "{line} in {text}");
    }
}

#[test]
fn what_jsprop_says_does_not_replace_what_the_object_says() {
    let task = read(&vtodo(
        "SUMMARY:True\nCLASS:PUBLIC\nJSPROP;JSPTR=\"title\":\"False\"\nJSPROP;JSPTR=\"privacy\":\"secret\"\n\
         JSPROP;JSPTR=\"uid\":\"x\"\nJSPROP;JSPTR=\"start\":\"2026-01-01T00:00:00\"\nJSPROP;JSPTR=\"no/where\":1\nJSPROP;JSPTR=\"locale\":\"de\"\nJSPROP;JSPTR=\"color\":nonsense",
    ));
    assert_eq!((&task["title"], &task["privacy"], &task["uid"]), (&json!("True"), &json!("public"), &json!("t")));
    assert_eq!(task["locale"], "de");
    for absent in ["start", "no", "color"] {
        assert!(!task.contains_key(absent), "{absent}");
    }
}

#[test]
fn one_occurrence_is_ticked() {
    let mut task = object(
        json!({ "@type": "Task", "version": "2.0", "uid": "t", "updated": "2026-10-01T08:00:00Z", "title": "Water",
        "start": "2026-11-02T09:00:00", "due": "2026-11-02T18:00:00", "timeZone": "Europe/Berlin",
        "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "weekly", "count": 3 },
        "recurrenceOverrides": { "2026-11-09T09:00:00": { "progress": "completed" }, "2026-11-16T09:00:00": { "due": null } } }),
    );
    task::check(&task).unwrap();
    let text = write(&task);
    assert!(
        text.contains("DUE;TZID=Europe/Berlin:20261109T180000"),
        "due as long after its start as the series: {text}"
    );
    assert_eq!(again(&task), task);
    let calendar = ical::parse(&text).unwrap();
    assert!(task::is_open(&calendar), "a series is open");
    let ends: Vec<i64> = expand::expand(&calendar, &jiff::tz::TimeZone::UTC, None, 10)
        .instances
        .iter()
        .map(|instance| instance.end.as_second() - instance.start.as_second())
        .collect();
    assert_eq!(ends, [9 * 3600, 9 * 3600, 0]);
    // What a series cannot say of one instance.
    for (key, value) in
        [("privacy", json!("secret")), ("uid", json!("x")), ("recurrenceRule", json!(null)), ("taskListIds", json!({}))]
    {
        let mut wrong = task.clone();
        wrong["recurrenceOverrides"]["2026-11-09T09:00:00"][key] = value;
        assert_eq!(task::check(&wrong).unwrap_err().property, "recurrenceOverrides/2026-11-09T09:00:00", "{key}");
    }
    task.remove("start");
    assert_eq!(task::check(&task).unwrap_err().property, "start");
}

#[test]
fn a_series_of_due_dates_gets_a_start() {
    let text = vtodo("DUE;TZID=Europe/Berlin:20261102T180000\nRRULE:FREQ=DAILY;COUNT=2");
    let task = read(&text);
    assert_eq!((&task["start"], &task["due"]), (&json!("2026-11-02T18:00:00"), &json!("2026-11-02T18:00:00")));
    task::check(&task).unwrap();
}

#[test]
fn progress_and_completion() {
    let now: jiff::Timestamp = "2026-11-05T10:00:00Z".parse().unwrap();
    let open = object(json!({ "@type": "Task", "uid": "t", "progress": "needs-action" }));
    let mut done = open.clone();
    done.insert("progress".into(), json!("completed"));
    task::touch(&mut done, Some(&open), now);
    assert_eq!(done["updated"], "2026-11-05T10:00:00Z");
    let text = write(&done);
    assert!(text.contains("COMPLETED:20261105T100000Z") && text.contains("STATUS:COMPLETED"), "{text}");
    assert!(!task::is_open(&ical::parse(&text).unwrap()));
    assert!(!text.contains("PERCENT-COMPLETE"), "not implied");
    // A later change keeps the time.
    let mut renamed = done.clone();
    renamed.insert("title".into(), json!("x"));
    task::touch(&mut renamed, Some(&done), "2026-11-06T10:00:00Z".parse().unwrap());
    assert!(write(&renamed).contains("COMPLETED:20261105T100000Z"));
    // Open again: gone.
    let mut again = renamed.clone();
    again.insert("progress".into(), json!("in-process"));
    task::touch(&mut again, Some(&renamed), now);
    assert!(!again.contains_key("iCalProps") && !write(&again).contains("COMPLETED"));
    // The client's own time stands.
    let mut own = open.clone();
    own.insert("progress".into(), json!("completed"));
    own.insert("iCalProps".into(), json!([["completed", {}, "unknown", "20261101T000000Z"], ["last-modified"]]));
    task::touch(&mut own, Some(&open), now);
    assert!(write(&own).contains("COMPLETED:20261101T000000Z"));

    let of = |participants: Value| task::progress(&object(json!({ "participants": participants })));
    assert_eq!(of(json!({})), "needs-action");
    assert_eq!(of(json!({ "a": { "progress": "completed" }, "b": {} })), "completed");
    assert_eq!(of(json!({ "a": { "progress": "completed" }, "b": { "progress": "failed" } })), "failed");
    assert_eq!(of(json!({ "a": { "progress": "completed" }, "b": { "progress": "in-process" } })), "in-process");
    for (status, open) in [("NEEDS-ACTION", true), ("IN-PROCESS", true), ("CANCELLED", false), ("FAILED", false)] {
        let calendar: Component = ical::parse(&vtodo(&format!("STATUS:{status}"))).unwrap();
        assert_eq!(task::is_open(&calendar), open, "{status}");
    }
}

#[test]
fn what_a_task_may_not_say() {
    let long = "x".repeat(300);
    let many: Object = (0..33).map(|n| (format!("n{n}"), json!(true))).collect();
    let programs: Object = (0..9).map(|n| (format!("p{n}"), json!({ "id": "1" }))).collect();
    let values: Object = (0..32).map(|n| (format!("v{n}"), json!("x".repeat(1000)))).collect();
    let cases = [
        ("@type", json!({ "@type": "Event" })),
        ("version", json!({ "version": "1.0" })),
        ("method", json!({ "method": "publish" })),
        ("title", json!({ "title": 4 })),
        ("start", json!({ "start": "2026-11-05" })),
        ("due", json!({ "due": "2026-11-05T09:00:00Z" })),
        ("timeZone", json!({ "timeZone": "Europe/Berlin" })),
        ("timeZone", json!({ "timeZone": "Mars/Base", "due": "2026-11-05T09:00:00" })),
        ("showWithoutTime", json!({ "showWithoutTime": true })),
        ("estimatedDuration", json!({ "estimatedDuration": "PT0S" })),
        ("estimatedDuration", json!({ "estimatedDuration": "2h" })),
        ("percentComplete", json!({ "percentComplete": 101 })),
        ("priority", json!({ "priority": -1 })),
        ("sortOrder", json!({ "sortOrder": 1i64 << 31 })),
        ("progress", json!({ "progress": "done" })),
        ("keywords", json!({ "keywords": ["a"] })),
        ("categories", json!({ "categories": { "no uri": true } })),
        ("kernoid:refIds", json!({ "kernoid:refIds": many })),
        ("kernoid:refIds", json!({ "kernoid:refIds": { long: true } })),
        ("recurrenceOverrides", json!({ "recurrenceOverrides": [] })),
        ("start", json!({ "recurrenceRule": { "frequency": "daily" }, "due": "2026-11-05T09:00:00" })),
        ("links/a", json!({ "links": { "a": { "href": "nowhere" } } })),
        ("links/a", json!({ "links": { "a": { "blobId": "b", "href": "https://example.com" } } })),
        ("links/a", json!({ "links": { "a": { "blobId": 7 } } })),
        ("relatedTo/u", json!({ "relatedTo": { "u": { "relation": { "parent": true }, "gap": "P1D" } } })),
        ("relatedTo/u", json!({ "relatedTo": { "u": { "relation": { "depends-on": true }, "gap": "P1D" } } })),
        ("relatedTo/u", json!({ "relatedTo": { "u": { "relation": { "finishtostart": true }, "gap": "soon" } } })),
        ("alerts/a", json!({ "alerts": { "a": { "trigger": { "offset": "PT1H" } } }, "due": "2026-11-05T09:00:00" })),
        ("alerts/a", json!({ "alerts": { "a": { "trigger": { "offset": "PT1H", "relativeTo": "end" } } } })),
        ("alerts/a", json!({ "alerts": { "a": { "trigger": { "when": "tomorrow" } } } })),
        ("alerts/a", json!({ "alerts": { "a": {} } })),
        ("kernoid:external", json!({ "kernoid:external": programs })),
        ("kernoid:external/p", json!({ "kernoid:external": { "p": {} } })),
        ("kernoid:external/p", json!({ "kernoid:external": { "p": { "id": "1", "more": 1 } } })),
        ("kernoid:external/p", json!({ "kernoid:external": { "p": { "id": "1", "url": "http://example.com" } } })),
        ("kernoid:external/p", json!({ "kernoid:external": { "p": { "id": "1", "status": "s".repeat(65) } } })),
        ("kernoid:external/p", json!({ "kernoid:external": { "p": { "id": "1", "values": { "Name": 1 } } } })),
        ("kernoid:external/p", json!({ "kernoid:external": { "p": { "id": "1", "values": { "a": [1] } } } })),
        ("kernoid:external/p", json!({ "kernoid:external": { "p": { "id": "1", "values": values } } })),
    ];
    for (property, task) in cases {
        let error = task::check(&object(task.clone())).expect_err(&task.to_string());
        assert_eq!(error.property, property, "{task}: {error}");
    }
    // `null` is absent.
    task::check(&object(json!({ "title": null, "due": null, "links": null, "alerts": null, "progress": null })))
        .unwrap();
    let empty = json!({ "alerts": { "a": { "trigger": { "@type": "OffsetTrigger", "offset": "-PT1H" } } }, "start": "2026-11-05T09:00:00" });
    task::check(&object(empty)).unwrap();
}

#[test]
fn an_instance_of_a_series() {
    let series = object(json!({
        "@type": "Task", "uid": "t", "title": "Water", "start": "2026-11-02T18:00:00", "due": "2026-11-02T19:00:00",
        "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "weekly" },
        "recurrenceOverrides": { "2026-11-09T18:00:00": { "title": "Twice" },
                                 "2026-11-16T18:00:00": { "title": "Lost", "no/such/place": 1 } },
    }));
    let at = |key: &str| Value::Object(jscalendar::instance_at(&series, "s", key));
    let told = json!({
        "@type": "Task", "uid": "t", "title": "Twice", "start": "2026-11-09T18:00:00", "due": "2026-11-09T19:00:00",
        "id": "s_20261109T180000", "baseTaskId": "s", "recurrenceId": "2026-11-09T18:00:00",
    });
    assert_eq!(at("2026-11-09T18:00:00"), told);
    // An override that does not fit.
    assert_eq!(at("2026-11-16T18:00:00")["title"], "Water");
    let event = object(json!({ "@type": "Event", "start": "2026-11-02T18:00:00" }));
    let one = jscalendar::instance_at(&event, "e", "2026-11-09T18:00:00");
    assert_eq!((&one["start"], &one["baseEventId"]), (&json!("2026-11-09T18:00:00"), &json!("e")));

    assert_eq!(jscalendar::instance_parts("s_20261109T180000"), Some(("s", "2026-11-09T18:00:00".to_owned())));
    assert_eq!((jscalendar::instance_parts("s"), jscalendar::instance_parts("s_x")), (None, None));
}

/// What is attached (RFC 5545, 3.8.1.1; RFC 8607, 4.3): its size is kept, and a content in the object is a `data:` URI.
#[test]
fn attachments_there_and_back() {
    let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VTODO\r\nUID:a\r\nDTSTAMP:20261101T080000Z\r\n\
        SUMMARY:Read\r\nATTACH;FMTTYPE=text/plain;SIZE=10;FILENAME=a.txt:https://example.org/a\r\n\
        ATTACH;FMTTYPE=text/plain;ENCODING=BASE64;VALUE=BINARY:aGVs\r\n bG8=\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
    for text in
        [text.to_owned(), text.replace("VTODO", "VEVENT").replace("SUMMARY", "DTSTART:20261110T100000Z\r\nSUMMARY")]
    {
        let object = read(&text);
        let links: Vec<&Value> = object["links"].as_object().unwrap().values().collect();
        let linked = links.iter().find(|link| link["href"] == "https://example.org/a").unwrap();
        assert_eq!(linked["size"], 10, "{object:?}");
        assert!(links.iter().any(|link| link["href"] == "data:text/plain;base64,aGVsbG8="), "{object:?}");
        let back = write(&object);
        assert!(back.contains("SIZE=10"), "{back}");
        let inline = back.lines().find(|line| line.ends_with(":aGVsbG8=")).unwrap_or_else(|| panic!("{back}"));
        for param in ["ENCODING=BASE64", "VALUE=BINARY", "FMTTYPE=text/plain"] {
            assert!(inline.contains(param), "{inline}");
        }
        // One is changed by its id: the others keep theirs when it is gone.
        let mut less = object.clone();
        let (gone, stays) = ("k1", object["links"]["k2"].clone());
        less["links"].as_object_mut().unwrap().remove(gone);
        assert_eq!(read(&write(&less))["links"], json!({ "k2": stays }));
    }
}
