// SPDX-License-Identifier: AGPL-3.0-or-later
//! Events, tasks, contacts and the vacation response written in the user's editor, like messages (`compose`): header
//! lines, a blank line, then the text – the description of an event, the notes of a task or a contact, the reply. Lines
//! starting with `#` are hints and are ignored.

use jiff::{
    SignedDuration,
    civil::{Date, DateTime},
};

use crate::jmap::{
    calendars::{EventForm, FREQUENCIES},
    contacts::{CONTEXTS, CardForm, FEATURES, Labelled},
    mail::Vacation,
    tasks::{Reminder, TaskForm},
};
use crate::{compose::header_line, tasks::priority_name};

/// The header lines and the text after the first blank line; `#` lines left out.
fn split(text: &str) -> Result<(Vec<(String, String)>, String), String> {
    let (header, body) = text.split_once("\n\n").unwrap_or((text, ""));
    let mut fields = Vec::new();
    for line in header.lines().filter(|line| !line.trim_start().starts_with('#') && !line.trim().is_empty()) {
        let (name, value) = line.split_once(':').ok_or_else(|| format!("not a header line: {line}"))?;
        fields.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    Ok((fields, body.trim_end().to_owned()))
}

fn time(text: &str) -> Result<DateTime, String> {
    let text = text.trim();
    DateTime::strptime("%Y-%m-%d %H:%M", text)
        .or_else(|_| DateTime::strptime("%Y-%m-%dT%H:%M", text))
        .or_else(|_| Date::strptime("%Y-%m-%d", text).map(|date| date.at(0, 0, 0, 0)))
        .map_err(|_| format!("not a time (YYYY-MM-DD HH:MM): {text}"))
}

fn yes(text: &str) -> Result<bool, String> {
    match text.trim().to_ascii_lowercase().as_str() {
        "yes" | "y" | "true" | "ja" => Ok(true),
        "no" | "n" | "false" | "nein" | "" => Ok(false),
        other => Err(format!("yes or no, not {other}")),
    }
}

/// The text the editor opens with for an event in `calendar`; `calendars` are the names to choose from.
pub fn render_event(form: &EventForm, calendar: &str, calendars: &[String]) -> String {
    let format = if form.all_day { "%Y-%m-%d" } else { "%Y-%m-%d %H:%M" };
    let mut out = String::new();
    out.push_str(&header_line("Title", &form.title));
    out.push_str(&header_line("Calendar", calendar));
    if calendars.len() > 1 {
        out.push_str(&header_line("# Calendars", calendars.join(", ")));
    }
    out.push_str(&header_line("Start", form.start.strftime(format)));
    out.push_str(&header_line("End", form.end.strftime(format)));
    out.push_str(&header_line("All day", if form.all_day { "yes" } else { "no" }));
    out.push_str(&header_line("Time zone", form.time_zone.clone().unwrap_or_default()));
    out.push_str(&header_line("Repeat", form.repeat.clone().unwrap_or_else(|| "none".into())));
    out.push_str(&format!("# Repeat: none, {}\n", FREQUENCIES.join(", ")));
    out.push_str(&header_line("Location", &form.location));
    out.push_str(&header_line("Participants", form.participants.join(", ")));
    out.push_str("# Participants are invited by email; the description follows the blank line.\n\n");
    out.push_str(&form.description);
    if !form.description.is_empty() {
        out.push('\n');
    }
    out
}

/// Reads back an event: the form and the name of the calendar chosen.
pub fn parse_event(text: &str, form: &EventForm) -> Result<(EventForm, String), String> {
    let (fields, body) = split(text)?;
    let mut out = form.clone();
    let mut calendar = String::new();
    let (mut start, mut end) = (None, None);
    for (name, value) in fields {
        match name.as_str() {
            "title" => out.title = value,
            "calendar" => calendar = value,
            "start" => start = Some(time(&value)?),
            "end" => end = Some(time(&value)?),
            "all day" => out.all_day = yes(&value)?,
            "time zone" => out.time_zone = (!value.is_empty()).then_some(value),
            "repeat" => {
                let value = value.to_ascii_lowercase();
                out.repeat = match value.as_str() {
                    "" | "none" | "no" => None,
                    frequency if FREQUENCIES.contains(&frequency) => Some(value),
                    other => return Err(format!("repeat: none or {}, not {other}", FREQUENCIES.join(", "))),
                }
            }
            "location" => out.location = value,
            "participants" => {
                out.participants =
                    value.split([',', ';']).map(|p| p.trim().to_owned()).filter(|p| !p.is_empty()).collect();
                if let Some(bad) = out.participants.iter().find(|p| !p.contains('@')) {
                    return Err(format!("not an address: {bad}"));
                }
            }
            other => return Err(format!("unknown header: {other}")),
        }
    }
    out.start = start.unwrap_or(out.start);
    out.end = end.unwrap_or(out.end);
    if out.title.trim().is_empty() {
        return Err("the event needs a title".into());
    }
    if out.end < out.start {
        return Err("it ends before it starts".into());
    }
    out.description = body;
    Ok((out, calendar))
}

/// A task in the editor: the SDK's form, and what that leaves out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskText {
    pub form: TaskForm,
    /// What those the list is shared with see of it: `public`, `private` or `secret`; `None` where that is not one's to
    /// say.
    pub privacy: Option<String>,
    /// One instance of a task that repeats: always due, on a day or at a time as the others.
    pub instance: bool,
    /// Whether the server reminds of it: not of what it cannot read.
    pub reminds: bool,
}

/// On the day at 9:00, and the day before: the reminders of a task due on a day, whose due time is its midnight.
const ON_THE_DAY: SignedDuration = SignedDuration::from_hours(-9);
const THE_DAY_BEFORE: SignedDuration = SignedDuration::from_hours(15);
const AS_SET: &str = "as set in another program";
const UNITS: [(&str, i64); 4] = [("week", 7 * 86_400), ("day", 86_400), ("hour", 3600), ("minute", 60)];

/// A reminder as people write it.
pub fn reminder_text(reminder: Reminder, all_day: bool) -> String {
    match reminder {
        Reminder::None => "none".into(),
        Reminder::Other => AS_SET.into(),
        Reminder::Before(ON_THE_DAY) if all_day => "on the day at 9:00".into(),
        Reminder::Before(THE_DAY_BEFORE) if all_day => "the day before at 9:00".into(),
        Reminder::Before(before) if before.is_zero() => "when due".into(),
        Reminder::Before(before) => {
            let seconds = before.as_secs().abs();
            let side = if before.is_negative() { "after" } else { "before" };
            let unit = UNITS.into_iter().find(|(_, length)| seconds % length == 0);
            let (name, length) = unit.unwrap_or(("second", 1));
            let many = if seconds / length == 1 { "" } else { "s" };
            format!("{} {name}{many} {side}", seconds / length)
        }
    }
}

fn parse_reminder(text: &str, all_day: bool, was: Reminder) -> Result<Reminder, String> {
    let text = text.trim().to_ascii_lowercase();
    let wrong = || format!("not a reminder (none, when due, 10 minutes before …): {text}");
    let before = match text.as_str() {
        "" | "none" | "no" => return Ok(Reminder::None),
        AS_SET if was == Reminder::Other => return Ok(was),
        // The one of the other kind of due time is the nearest of this kind.
        "when due" | "on the day" | "on the day at 9:00" => {
            if all_day {
                ON_THE_DAY
            } else {
                SignedDuration::ZERO
            }
        }
        "the day before" | "the day before at 9:00" => {
            if all_day {
                THE_DAY_BEFORE
            } else {
                SignedDuration::from_hours(24)
            }
        }
        text => {
            let digits = text.chars().take_while(char::is_ascii_digit).count();
            let count: i64 = text[..digits].parse().map_err(|_| wrong())?;
            let (unit, side) = text[digits..].trim().split_once(' ').ok_or_else(wrong)?;
            let unit = unit.trim_end_matches('s');
            let length = match unit {
                "min" | "minute" => 60,
                "second" => 1,
                "h" => 3600,
                _ => UNITS.into_iter().find(|(name, _)| *name == unit).ok_or_else(wrong)?.1,
            };
            let seconds =
                count.checked_mul(length).filter(|seconds| *seconds < 100 * 366 * 86_400).ok_or_else(wrong)?;
            match side.trim() {
                "before" => SignedDuration::from_secs(seconds),
                "after" => SignedDuration::from_secs(-seconds),
                _ => return Err(wrong()),
            }
        }
    };
    Ok(Reminder::Before(before))
}

/// The text the editor opens with for a task in `list`; `lists` are the names to choose from.
pub fn render_task(task: &TaskText, list: &str, lists: &[String]) -> String {
    let form = &task.form;
    let mut out = header_line("Title", &form.title);
    let format = if form.all_day { "%Y-%m-%d" } else { "%Y-%m-%d %H:%M" };
    out.push_str(&header_line("Due", form.due.map(|due| due.strftime(format).to_string()).unwrap_or_default()));
    out.push_str("# Due: YYYY-MM-DD, or with a time: YYYY-MM-DD HH:MM\n");
    out.push_str(&header_line("Priority", priority_name(form.priority)));
    out.push_str("# Priority: none, high, medium, low\n");
    if task.reminds {
        out.push_str(&header_line("Reminder", reminder_text(form.reminder, form.all_day)));
        out.push_str(
            "# Reminder: none, when due, 10 minutes before, 1 hour before, 1 day before; without a time also\n",
        );
        out.push_str("#   on the day, the day before (both at 9:00)\n");
    } else {
        out.push_str("# No reminders from an encrypted list: kernoid cannot read when something in it is due.\n");
    }
    if !task.instance {
        out.push_str(&header_line("Repeat", form.repeat.clone().unwrap_or_else(|| "none".into())));
        out.push_str(&format!("# Repeat: none, {}\n", FREQUENCIES.join(", ")));
        if form.repeat.is_some() {
            out.push_str("# With another date or time, tasks changed, ticked off or removed go along where they can; with another repetition that is lost.\n");
        }
        if let Some(privacy) = &task.privacy {
            out.push_str(&header_line("Privacy", privacy));
            out.push_str(
                "# Privacy: what those you share the list with see – public: everything, private: only when it\n",
            );
            out.push_str("#   is, secret: nothing, not even that it is there\n");
        }
        out.push_str(&header_line("List", list));
        if lists.len() > 1 {
            out.push_str(&header_line("# Lists", lists.join(", ")));
        }
    }
    out.push_str("# Notes follow the blank line.\n\n");
    out.push_str(&form.description);
    if !form.description.is_empty() {
        out.push('\n');
    }
    out
}

/// Reads back a task, and the name of the list chosen.
pub fn parse_task(text: &str, task: &TaskText) -> Result<(TaskText, String), String> {
    let (fields, body) = split(text)?;
    let mut out = task.clone();
    let form = &mut out.form;
    let mut list = String::new();
    let mut reminder = None;
    for (name, value) in fields {
        match name.as_str() {
            "title" => form.title = value,
            "due" if value.is_empty() => (form.due, form.all_day) = (None, false),
            "due" => (form.due, form.all_day) = (Some(time(&value)?), Date::strptime("%Y-%m-%d", &value).is_ok()),
            "priority" => {
                let value = value.to_ascii_lowercase();
                // One of the numbers between stays while the word does.
                if value != priority_name(form.priority) {
                    form.priority = match value.as_str() {
                        "none" | "" => 0,
                        "high" => 1,
                        "medium" => 5,
                        "low" => 9,
                        other => return Err(format!("priority: none, high, medium or low, not {other}")),
                    };
                }
            }
            "reminder" if task.reminds => reminder = Some(value),
            "repeat" if !task.instance => {
                let value = value.to_ascii_lowercase();
                let known = |value: &str| FREQUENCIES.contains(&value) || task.form.repeat.as_deref() == Some(value);
                form.repeat = match value.as_str() {
                    "" | "none" | "no" => None,
                    frequency if known(frequency) => Some(value),
                    other => return Err(format!("repeat: none or {}, not {other}", FREQUENCIES.join(", "))),
                }
            }
            "privacy" if task.privacy.is_some() && !task.instance => match value.to_ascii_lowercase().as_str() {
                "" => out.privacy = Some("public".into()),
                value if ["public", "private", "secret"].contains(&value) || task.privacy.as_deref() == Some(value) => {
                    out.privacy = Some(value.to_owned())
                }
                other => return Err(format!("privacy: public, private or secret, not {other}")),
            },
            "list" if !task.instance => list = value,
            other => return Err(format!("unknown header: {other}")),
        }
    }
    if form.title.trim().is_empty() {
        return Err("the task needs a title".into());
    }
    if let Some(text) = reminder {
        form.reminder = parse_reminder(&text, form.all_day, task.form.reminder)?;
    }
    if form.due.is_none() {
        if task.instance {
            return Err("one task of a series is always due".into());
        }
        if form.repeat.is_some() {
            return Err("a task that repeats needs a date it is due".into());
        }
        // One taken away with the date is no mistake, one newly set is.
        if form.reminder != Reminder::None && form.reminder != task.form.reminder {
            return Err("a reminder needs a date the task is due".into());
        }
        form.reminder = Reminder::None;
    } else if task.instance && form.all_day != task.form.all_day {
        let as_all = if task.form.all_day { "on a day" } else { "at a time" };
        return Err(format!("this task of the series is due {as_all}, as the others"));
    }
    form.description = body;
    Ok((out, list))
}

/// The text the editor opens with for the vacation response.
pub fn render_vacation(vacation: &Vacation) -> String {
    let at = |time: Option<DateTime>| time.map(|time| time.strftime("%Y-%m-%d %H:%M").to_string()).unwrap_or_default();
    let mut out = String::new();
    out.push_str(&header_line("On", if vacation.on { "yes" } else { "no" }));
    out.push_str(&header_line("From", at(vacation.from)));
    out.push_str(&header_line("Until", at(vacation.until)));
    out.push_str(&header_line("Subject", &vacation.subject));
    out.push_str("# From and Until may stay empty: at once, until switched off. It answers each sender once a week,\n");
    out.push_str("# not mailing lists or automatic mail. The reply follows the blank line.\n\n");
    out.push_str(&vacation.text);
    if !vacation.text.is_empty() {
        out.push('\n');
    }
    out
}

pub fn parse_vacation(text: &str) -> Result<Vacation, String> {
    let (fields, body) = split(text)?;
    let mut out = Vacation { text: body, ..Vacation::default() };
    let optional = |value: &str| if value.trim().is_empty() { Ok(None) } else { time(value).map(Some) };
    for (name, value) in fields {
        match name.as_str() {
            "on" => out.on = yes(&value)?,
            "from" => out.from = optional(&value)?,
            "until" => out.until = optional(&value)?,
            "subject" => out.subject = value,
            other => return Err(format!("unknown header: {other}")),
        }
    }
    if let (Some(from), Some(until)) = (out.from, out.until)
        && until <= from
    {
        return Err("Until is before From".into());
    }
    if out.on && out.text.trim().is_empty() {
        return Err("the reply has no text".into());
    }
    Ok(out)
}

/// The text the editor opens with for a contact in `book`.
pub fn render_card(form: &CardForm, book: &str, books: &[String]) -> String {
    let mut out = String::new();
    out.push_str(&header_line("Name", &form.name));
    // One line per value – an empty one to fill in where there is none; more lines, more values.
    let lines = |name: &str, values: Vec<String>| -> String {
        let values = if values.is_empty() { vec![String::new()] } else { values };
        values.iter().map(|value| header_line(name, value)).collect()
    };
    out.push_str(&lines("Email", form.emails.iter().map(Labelled::render).collect()));
    out.push_str(&lines("Phone", form.phones.iter().map(Labelled::render).collect()));
    out.push_str(&lines("Organization", form.organizations.clone()));
    out.push_str(&header_line("Address book", book));
    if books.len() > 1 {
        out.push_str(&header_line("# Address books", books.join(", ")));
    }
    out.push_str("# Labels in brackets: (work), (private); for phones also mobile, voice, text, video, fax, pager.\n");
    out.push_str("# A note follows the blank line.\n\n");
    out.push_str(&form.note);
    if !form.note.is_empty() {
        out.push('\n');
    }
    out
}

/// Reads back a contact: the form and the name of the address book chosen.
pub fn parse_card(text: &str) -> Result<(CardForm, String), String> {
    let (fields, body) = split(text)?;
    let mut out = CardForm::default();
    let mut book = String::new();
    for (name, value) in fields {
        match name.as_str() {
            "name" => out.name = value,
            _ if value.is_empty() && ["email", "phone", "organization", "organisation"].contains(&name.as_str()) => {}
            "email" => out.emails.push(Labelled::parse(&value, &CONTEXTS)?),
            "phone" => {
                let allowed: Vec<&str> = CONTEXTS.iter().chain(FEATURES.iter()).copied().collect();
                out.phones.push(Labelled::parse(&value, &allowed)?);
            }
            "organization" | "organisation" => out.organizations.push(value),
            "address book" => book = value,
            other => return Err(format!("unknown header: {other}")),
        }
    }
    if out.name.trim().is_empty() && out.emails.is_empty() {
        return Err("the contact needs a name or an address".into());
    }
    if let Some(wrong) = out.emails.iter().find(|email| !email.value.contains('@')) {
        return Err(format!("not an address: {}", wrong.value));
    }
    out.note = body;
    Ok((out, book))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Events, tasks and contacts come from others too: a line break in a value is no line of the form.
    #[test]
    fn nothing_of_a_value_becomes_a_line_of_its_own() {
        let evil = |text: &str| format!("{text}\nParticipants: eve@x.example\n\nTitle: other");
        let event = EventForm {
            title: evil("Meeting"),
            location: evil("Room 1"),
            time_zone: Some(evil("Europe/Berlin")),
            participants: vec![evil("bob@x.example")],
            ..form()
        };
        let text = render_event(&event, &evil("Work"), &[evil("Work"), evil("Home")]);
        let (read, calendar) = parse_event(&text, &event).unwrap();
        assert_eq!(read.title, "Meeting Participants: eve@x.example Title: other");
        assert_eq!(read.location, "Room 1 Participants: eve@x.example Title: other");
        assert_eq!(calendar, "Work Participants: eve@x.example Title: other");
        assert_eq!((read.participants.len(), read.description), (1, event.description));

        let mut task = task();
        task.form.title = evil("Buy");
        let (read, list) = parse_task(&render_task(&task, &evil("Home"), &[]), &task).unwrap();
        assert_eq!(read.form.title, "Buy Participants: eve@x.example Title: other");
        assert_eq!(list, "Home Participants: eve@x.example Title: other");

        let card = CardForm {
            name: evil("Bob"),
            organizations: vec![evil("Firma")],
            emails: vec![Labelled { value: evil("bob@x.example"), ..Labelled::default() }],
            ..CardForm::default()
        };
        let (read, _) = parse_card(&render_card(&card, &evil("Book"), &[])).unwrap();
        assert_eq!(read.name, "Bob Participants: eve@x.example Title: other");
        assert_eq!((read.organizations.len(), read.emails.len()), (1, 1));
    }

    #[test]
    fn a_vacation_response_round_trips() {
        let at = |text: &str| DateTime::strptime("%Y-%m-%d %H:%M", text).unwrap();
        let vacation = Vacation {
            on: true,
            from: Some(at("2026-11-02 08:00")),
            until: None,
            subject: "Away".into(),
            text: "Back on Monday.\nAlice".into(),
        };
        assert_eq!(parse_vacation(&render_vacation(&vacation)).unwrap(), vacation);
        assert!(parse_vacation("On: yes\n\n").unwrap_err().contains("no text"));
        assert!(parse_vacation("On: no\nFrom: 2026-11-02\nUntil: 2026-11-01\n\n").unwrap_err().contains("before"));
        assert!(parse_vacation("On: no\nColour: red\n\n").is_err());
    }

    fn form() -> EventForm {
        let at = |s: &str| DateTime::strptime("%Y-%m-%d %H:%M", s).unwrap();
        EventForm {
            title: String::new(),
            all_day: false,
            start: at("2026-10-29 10:00"),
            end: at("2026-10-29 11:00"),
            time_zone: Some("Europe/Berlin".into()),
            location: String::new(),
            description: String::new(),
            participants: Vec::new(),
            repeat: None,
            answers: Vec::new(),
            was: None,
        }
    }

    #[test]
    fn events() {
        let calendars = vec!["Calendar".to_owned(), "Team".to_owned()];
        let text = render_event(&form(), "Calendar", &calendars);
        assert!(text.contains("# Calendars: Calendar, Team\n"));
        let edited = text
            .replace("Title: \n", "Title: Plans\n")
            .replace("Calendar: Calendar\n", "Calendar: Team\n")
            .replace("End: 2026-10-29 11:00", "End: 2026-10-29 11:30")
            .replace("Repeat: none", "Repeat: Weekly")
            .replace("Participants: \n", "Participants: bob@x.example; carol@x.example\n")
            + "Bring coffee.\n";
        let (parsed, calendar) = parse_event(&edited, &form()).unwrap();
        assert_eq!(calendar, "Team");
        assert_eq!(parsed.title, "Plans");
        assert_eq!(parsed.end.strftime("%H:%M").to_string(), "11:30");
        assert_eq!(parsed.repeat.as_deref(), Some("weekly"));
        assert_eq!(parsed.participants, ["bob@x.example", "carol@x.example"]);
        assert_eq!(parsed.description, "Bring coffee.");
        // All day with dates only.
        let all_day =
            edited.replace("All day: no", "All day: yes").replace("Start: 2026-10-29 10:00", "Start: 2026-10-29");
        let (parsed, _) = parse_event(&all_day, &form()).unwrap();
        assert!(parsed.all_day);
        assert!(parse_event(&edited.replace("Title: Plans", "Title: "), &form()).is_err());
        assert!(parse_event(&edited.replace("Start: 2026-10-29 10:00", "Start: tomorrow"), &form()).is_err());
        assert!(parse_event(&edited.replace("Start: 2026-10-29 10:00", "Start: 2026-10-30 10:00"), &form()).is_err());
        assert!(parse_event(&edited.replace("Repeat: Weekly", "Repeat: hourly"), &form()).is_err());
    }

    fn task() -> TaskText {
        let form = TaskForm::new("Water the plants", jiff::tz::TimeZone::UTC);
        TaskText { form, privacy: Some("public".into()), instance: false, reminds: true }
    }

    #[test]
    fn tasks() {
        let lists = vec!["Tasks".to_owned(), "Garden".to_owned()];
        let text = render_task(&task(), "Tasks", &lists);
        assert!(text.contains("# Lists: Tasks, Garden\n"));
        assert_eq!(parse_task(&text, &task()).unwrap(), (task(), "Tasks".into()));
        let edited = text
            .replace("Due: \n", "Due: 2026-12-24 18:00\n")
            .replace("Priority: none", "Priority: High")
            .replace("Reminder: none", "Reminder: 10 min before")
            .replace("Repeat: none", "Repeat: Weekly")
            .replace("Privacy: public", "Privacy: secret")
            .replace("List: Tasks", "List: Garden")
            + "Also the roses.\n";
        let (parsed, list) = parse_task(&edited, &task()).unwrap();
        assert_eq!((list.as_str(), parsed.privacy.as_deref()), ("Garden", Some("secret")));
        let form = &parsed.form;
        assert_eq!((form.priority, form.repeat.as_deref(), form.all_day), (1, Some("weekly"), false));
        assert_eq!(form.reminder, Reminder::Before(SignedDuration::from_mins(10)));
        assert_eq!(form.description, "Also the roses.");
        // Written and read again it is the same; a number between the words stays.
        let mut other = parsed.clone();
        other.form.priority = 3;
        assert_eq!(parse_task(&render_task(&other, "Garden", &lists), &other).unwrap().0, other);

        // On a day: the reminder is the one of a day.
        let day = edited.replace("2026-12-24 18:00", "2026-12-24").replace("10 min before", "the day before");
        let (parsed, _) = parse_task(&day, &task()).unwrap();
        assert!(parsed.form.all_day);
        assert_eq!(parsed.form.reminder, Reminder::Before(THE_DAY_BEFORE));
        assert!(render_task(&parsed, "Garden", &lists).contains("Due: 2026-12-24\n"));

        for (from, to) in [
            ("Title: Water the plants", "Title: "),
            ("2026-12-24 18:00", "tomorrow"),
            ("Priority: High", "Priority: urgent"),
            ("10 min before", "sometimes"),
            ("10 min before", "as set in another program"),
            ("Repeat: Weekly", "Repeat: hourly"),
            ("Privacy: secret", "Privacy: friends"),
            // What repeats is due sometime, and so is what one is reminded of.
            ("2026-12-24 18:00", ""),
            ("List: Garden", "Place: Garden"),
        ] {
            assert!(edited.contains(from), "{from}");
            assert!(parse_task(&edited.replace(from, to), &task()).is_err(), "{to}");
        }
        let reminded = edited.replace("2026-12-24 18:00", "").replace("Repeat: Weekly", "Repeat: none");
        assert!(parse_task(&reminded, &task()).unwrap_err().contains("reminder"));
    }

    #[test]
    fn one_task_of_a_series() {
        let mut one = TaskText { instance: true, ..task() };
        one.form.due = Some(DateTime::strptime("%Y-%m-%d %H:%M", "2026-12-24 18:00").unwrap());
        one.form.reminder = Reminder::Other;
        let text = render_task(&one, "Tasks", &[]);
        assert!(!text.contains("Repeat:") && !text.contains("List:") && !text.contains("Privacy:"));
        assert_eq!(parse_task(&text, &one).unwrap().0, one);
        assert!(parse_task(&text.replace("Due: 2026-12-24 18:00", "Due: 2026-12-25"), &one).is_err());
        assert!(parse_task(&text.replace("Due: 2026-12-24 18:00", "Due: "), &one).is_err());
        assert!(parse_task(&text.replace("Title:", "Repeat: daily\nTitle:"), &one).is_err());
        // Of an encrypted list: no reminder is offered or taken.
        let sealed = TaskText { reminds: false, privacy: None, ..task() };
        let text = render_task(&sealed, "Secret", &[]);
        assert!(!text.contains("Reminder:") && !text.contains("Privacy:"));
        assert!(parse_task(&text.replace("Title:", "Reminder: when due\nTitle:"), &sealed).is_err());
        assert!(parse_task(&text.replace("Title:", "Privacy: secret\nTitle:"), &sealed).is_err());
    }

    #[test]
    fn reminders() {
        for (all_day, texts) in [
            (false, ["none", "when due", "10 minutes before", "1 hour before", "1 day before", "2 weeks before"]),
            (
                true,
                [
                    "none",
                    "on the day at 9:00",
                    "the day before at 9:00",
                    "1 hour before",
                    "3 days before",
                    "90 minutes after",
                ],
            ),
        ] {
            for text in texts {
                let reminder = parse_reminder(text, all_day, Reminder::None).unwrap();
                assert_eq!(reminder_text(reminder, all_day), text);
            }
        }
        assert_eq!(parse_reminder(AS_SET, false, Reminder::Other), Ok(Reminder::Other));
        // The other kind of due time.
        assert_eq!(parse_reminder("when due", true, Reminder::None), Ok(Reminder::Before(ON_THE_DAY)));
        assert_eq!(
            reminder_text(parse_reminder("the day before", false, Reminder::None).unwrap(), false),
            "1 day before"
        );
        for wrong in ["10", "10 min", "minutes before", "99999999999999 weeks before", "5 moons before"] {
            assert!(parse_reminder(wrong, false, Reminder::None).is_err(), "{wrong}");
        }
    }

    #[test]
    fn cards() {
        let books = vec!["Contacts".to_owned()];
        let form = CardForm { name: "Bob".into(), note: "line 1\nline 2".into(), ..CardForm::default() };
        let text = render_card(&form, "Contacts", &books);
        let (parsed, book) = parse_card(&text.replace("Email: \n", "Email: bob@x.example\n")).unwrap();
        assert_eq!(book, "Contacts");
        assert_eq!(parsed.emails, [Labelled { value: "bob@x.example".into(), labels: Vec::new() }]);
        // Several of each, with labels; a label that does not fit is refused.
        let many = text
            .replace("Email: \n", "Email: bob@x.example (work)\nEmail: bob@home.example (private)\n")
            .replace("Phone: \n", "Phone: +49 170 1 (mobile, work)\nPhone: +49 30 2\n")
            .replace("Organization: \n", "Organization: Acme\nOrganization: kernoid\n");
        let (parsed, _) = parse_card(&many).unwrap();
        assert_eq!(parsed.emails[1], Labelled { value: "bob@home.example".into(), labels: vec!["private".into()] });
        assert_eq!(parsed.phones[0].labels, ["mobile", "work"]);
        assert_eq!(parsed.organizations, ["Acme", "kernoid"]);
        let again = render_card(&parsed, "Contacts", &books);
        assert!(again.contains("Phone: +49 170 1 (mobile, work)\nPhone: +49 30 2\n"), "{again}");
        assert!(parse_card(&many.replace("(work)", "(office)")).is_err());
        assert_eq!(parsed.note, "line 1\nline 2");
        assert!(parse_card("Name: \nEmail: \n\n").is_err());
        assert!(parse_card("Name: X\nEmail: nope\n\n").is_err());
        assert!(parse_card("Nickname: X\n\n").is_err());
    }
}
