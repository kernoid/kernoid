// SPDX-License-Identifier: AGPL-3.0-or-later
//! The calendar: the events of the days shown, writing, answering, import and export – state and keys.

use std::path::PathBuf;

use jiff::{SignedDuration, Span, Timestamp, ZonedDateTime, civil};
use ratatui::{
    crossterm::event::{KeyCode, KeyEvent},
    widgets::ListState,
};

use kernoid_tui::{
    block,
    jmap::{
        self, MAIL,
        calendars::{self, Calendar, Event, EventForm},
        mail, transfer,
    },
};

use super::{
    App, Edit,
    dialogs::{Destroy, Popup, Prompt},
    disk::{file_name, write_new},
    select, step,
    text::{instant, local, today, utc_date},
};

#[derive(Debug, Default)]
pub struct CalendarState {
    pub calendars: Vec<Calendar>,
    /// The first day shown.
    pub from: Option<civil::Date>,
    pub events: Vec<Event>,
    pub list: ListState,
    pub loaded: bool,
}

/// Days the calendar shows at once.
pub const DAYS: i64 = 14;

/// A calendar as the editor names it: its name, and whose it is when shared.
pub fn calendar_name(calendar: &Calendar) -> String {
    match &calendar.shared {
        Some(owner) => format!("{} ({owner})", calendar.name),
        None => calendar.name.clone(),
    }
}

/// When an event is, in local time.
pub fn event_when(event: &Event) -> String {
    let Some(start) = event.starts() else { return String::new() };
    if event.show_without_time {
        return format!("{} (all day)", utc_date(start).strftime("%a %d %b %Y"));
    }
    let start = local(start);
    match event.ends().map(local) {
        Some(end) if end.date() == start.date() => {
            format!("{} {}–{}", start.strftime("%a %d %b %Y"), start.strftime("%H:%M"), end.strftime("%H:%M"))
        }
        Some(end) => format!("{} – {}", start.strftime("%a %d %b %Y %H:%M"), end.strftime("%a %d %b %Y %H:%M")),
        None => start.strftime("%a %d %b %Y %H:%M").to_string(),
    }
}

impl App {
    pub(super) fn load_calendar(&mut self) {
        self.calendar.loaded = true;
        if let Some(list) = self.attempt(|app| block(calendars::calendars(&app.client))) {
            self.calendar.calendars = list;
        }
        if self.calendar.from.is_none() {
            self.calendar.from = Some(today());
        }
        self.load_events();
    }

    pub fn calendar_window(&self) -> (Timestamp, Timestamp) {
        let from = self.calendar.from.unwrap_or_else(today);
        let start = instant(from.at(0, 0, 0, 0)).unwrap_or_else(Timestamp::now);
        (start, start + SignedDuration::from_hours(24 * DAYS))
    }

    pub(super) fn load_events(&mut self) {
        let (after, before) = self.calendar_window();
        let calendars = self.calendar.calendars.clone();
        let selected = self.selected_event().map(|e| e.id.clone());
        if let Some(events) = self.attempt(|app| block(calendars::instances(&app.client, &calendars, after, before))) {
            self.calendar.events = events;
            let index = selected.and_then(|id| self.calendar.events.iter().position(|e| e.id == id)).unwrap_or(0);
            select(&mut self.calendar.list, self.calendar.events.len(), index);
        }
    }

    fn shift_calendar(&mut self, days: i64) {
        let from = self.calendar.from.unwrap_or_else(today);
        self.calendar.from = Some(from.checked_add(Span::new().days(days)).unwrap_or(from));
        self.load_events();
    }

    fn event_info(&mut self) {
        let Some(event) = self.calendar.list.selected().and_then(|i| self.calendar.events.get(i)).cloned() else {
            return;
        };
        let mut text = String::new();
        text.push_str(&format!("When: {}\n", event_when(&event)));
        if event.is_cancelled() {
            text.push_str("Cancelled by the organizer\n");
        }
        if let Some(location) = event.location() {
            text.push_str(&format!("Where: {location}\n"));
        }
        let calendar = self
            .calendar
            .calendars
            .iter()
            .find(|c| c.account == event.account && event.calendar_ids.contains_key(&c.id));
        if let Some(calendar) = calendar {
            match &calendar.shared {
                Some(owner) => text.push_str(&format!("Calendar: {} ({owner})\n", calendar.name)),
                None => text.push_str(&format!("Calendar: {}\n", calendar.name)),
            }
        }
        if event.recurrence_rule.is_some() {
            text.push_str("Repeats\n");
        }
        if let Some(participants) = event.participants.as_ref().filter(|p| !p.is_empty()) {
            text.push_str("Participants:\n");
            for participant in participants.values() {
                let who = participant
                    .name
                    .clone()
                    .or_else(|| {
                        participant.calendar_address.as_ref().map(|a| a.trim_start_matches("mailto:").to_owned())
                    })
                    .unwrap_or_default();
                let status = participant.participation_status.as_deref().unwrap_or("needs-action");
                text.push_str(&format!("  {who} ({status})\n"));
            }
        }
        if let Some(description) = event.description.as_ref().filter(|d| !d.is_empty()) {
            text.push_str(&format!("\n{description}\n"));
        }
        let own = self.own_addresses();
        let mut keys = Vec::new();
        if let Some((_, me)) = event.me(&own).filter(|_| !event.organized_by(&own)) {
            let status = me.participation_status.clone().unwrap_or_else(|| "needs-action".into());
            text.push_str(&format!("\nYou are invited ({status})."));
            keys.push("a accept  m maybe  x decline");
        } else {
            keys.push("e edit");
        }
        keys.push("D delete");
        text.push_str(&format!("\n{}\n", keys.join("  ")));
        self.popup = Some(Popup::Info { title: event.title.clone().unwrap_or_else(|| "(no title)".into()), text });
    }

    /// The user's addresses: those they may send as, and the login.
    fn own_addresses(&mut self) -> Vec<String> {
        if self.mail.identities.is_empty()
            && let Some(account) = self.client.session.primary(MAIL).map(str::to_owned)
        {
            self.mail.identities = block(mail::identities(&self.client, &account)).unwrap_or_default();
        }
        let mut out: Vec<String> = self.mail.identities.iter().map(|i| i.email.clone()).collect();
        out.push(self.client.session.username.clone());
        out
    }

    pub fn selected_event(&self) -> Option<&Event> {
        self.calendar.list.selected().and_then(|i| self.calendar.events.get(i))
    }

    pub fn writable_calendars(&self) -> Vec<&Calendar> {
        self.calendar.calendars.iter().filter(|c| c.writable()).collect()
    }

    /// The calendar a name in the editor means (as `calendar_name` writes them); empty: the one it was.
    pub(super) fn calendar_named(&self, name: &str, current: usize) -> Result<usize, String> {
        if name.trim().is_empty() {
            return Ok(current);
        }
        self.calendar
            .calendars
            .iter()
            .position(|c| {
                c.writable()
                    && (calendar_name(c).eq_ignore_ascii_case(name.trim()) || c.name.eq_ignore_ascii_case(name.trim()))
            })
            .ok_or_else(|| format!("no calendar {name} that you may write"))
    }

    fn new_event(&mut self) {
        let Some(index) = self.calendar.calendars.iter().position(Calendar::writable) else {
            self.fail("no calendar you may write");
            return;
        };
        // The selected day, at the next full hour – or tomorrow at nine.
        let now = ZonedDateTime::now().datetime();
        let day = self.selected_event().and_then(|e| e.starts()).map(|s| local(s).date()).unwrap_or(now.date());
        let hour = if day == now.date() { (now.hour() + 1).min(23) } else { 9 };
        let start = day.at(hour, 0, 0, 0);
        let form = EventForm {
            title: String::new(),
            all_day: false,
            start,
            end: start.saturating_add(SignedDuration::from_hours(1)),
            time_zone: calendars::local_time_zone(),
            location: String::new(),
            description: String::new(),
            participants: Vec::new(),
            repeat: None,
            answers: Vec::new(),
            was: None,
        };
        self.edit = Some(Edit::Event { form, calendar: index, id: None, instance: None });
    }

    /// The event an instance is of, as stored, with the index of its calendar.
    fn stored_event(&mut self) -> Option<(Event, usize)> {
        let instance = self.selected_event()?.clone();
        let stored =
            self.attempt(|app| block(calendars::event(&app.client, &instance.account, instance.event_id())))??;
        let index = self
            .calendar
            .calendars
            .iter()
            .position(|c| c.account == stored.account && stored.calendar_ids.contains_key(&c.id))?;
        Some((stored, index))
    }

    fn edit_event(&mut self) {
        let own = self.own_addresses();
        let Some((event, index)) = self.stored_event() else { return };
        if !self.calendar.calendars[index].writable() {
            self.fail("this calendar may not be written");
            return;
        }
        if !event.organized_by(&own) {
            self.fail("only the organizer changes it – answer with a, t or x");
            return;
        }
        let Some(form) = EventForm::of(&event, &own) else {
            self.fail("this event cannot be edited here");
            return;
        };
        let id = Some((event.account.clone(), event.id.clone()));
        self.edit = Some(Edit::Event { form, calendar: index, id, instance: None });
    }

    /// Changes the selected instance of a series alone.
    fn edit_instance(&mut self) {
        let own = self.own_addresses();
        let Some(instance) = self.selected_event().cloned() else { return };
        let (Some(_), Some(recurrence_id)) = (&instance.base_event_id, instance.recurrence_id.clone()) else {
            self.fail("not part of a series – change it with e");
            return;
        };
        let Some((series, index)) = self.stored_event() else { return };
        if !self.calendar.calendars[index].writable() || !series.organized_by(&own) {
            self.fail("only the organizer changes it, in a calendar that may be written");
            return;
        }
        let Some(mut form) = EventForm::of(&instance, &own) else {
            self.fail("this event cannot be edited here");
            return;
        };
        // An instance does not repeat; the series does.
        form.repeat = None;
        let id = Some((series.account.clone(), series.id.clone()));
        self.edit = Some(Edit::Event { form, calendar: index, id, instance: Some(recurrence_id) });
    }

    pub(super) fn save_event(
        &mut self,
        form: EventForm,
        index: usize,
        id: Option<(String, String)>,
        instance: Option<String>,
    ) {
        let own = self.own_addresses().into_iter().next().unwrap_or_default();
        let Some(calendar) = self.calendar.calendars.get(index).cloned() else { return };
        let result = match (&id, &instance) {
            (Some((account, event)), Some(recurrence_id)) => block(calendars::event(&self.client, account, event))
                .and_then(|series| series.ok_or_else(|| jmap::Error::Protocol("the series is gone".into())))
                .and_then(|series| block(calendars::update_instance(&self.client, &series, recurrence_id, &form, &own)))
                .map(|()| "this event of the series changed"),
            _ => self.save_whole_event(&calendar, &form, &id, &own),
        };

        match result {
            Ok(done) => {
                let invited = if form.participants.is_empty() {
                    String::new()
                } else {
                    format!(", {} invited", form.participants.len())
                };
                self.info(format!("{done}{invited}"));
                self.load_events();
            }
            Err(error) => {
                self.popup = Some(Popup::Unsaved {
                    edit: Edit::Event { form, calendar: index, id, instance },
                    error: error.to_string(),
                })
            }
        }
    }

    /// Makes an event, or changes one – all instances of a series.
    fn save_whole_event(
        &self,
        calendar: &Calendar,
        form: &EventForm,
        id: &Option<(String, String)>,
        own: &str,
    ) -> jmap::Result<&'static str> {
        match id {
            Some((account, event)) if *account == calendar.account => {
                block(calendars::update(&self.client, calendar, event, form, own)).map(|()| "event changed")
            }
            Some(_) => Err(jmap::Error::Protocol("an event moves only between calendars of one account".into())),
            None => block(calendars::create(&self.client, calendar, form, own)).map(|_| "event made"),
        }
    }

    fn delete_event(&mut self) {
        let own = self.own_addresses();
        let Some(instance) = self.selected_event().cloned() else { return };
        let title = instance.title.clone().unwrap_or_else(|| "(no title)".into());
        let repeats = self.stored_event().is_some_and(|(event, _)| event.recurrence_rule.is_some());
        let one = instance.recurrence_id.clone().filter(|_| repeats && instance.base_event_id.is_some());
        let text = if one.is_some() {
            format!("Delete {title}: this one (o), all of the series (y), or not (n)?")
        } else if repeats {
            format!("Delete {title} – all its instances – for good? (y/n)")
        } else {
            format!("Delete {title} for good? (y/n)")
        };
        let text = if instance.organized_by(&own) {
            text
        } else {
            format!("{text}\nYou are invited: the organizer is not told; decline with x for that.")
        };
        self.popup = Some(Popup::Confirm {
            what: Destroy::Event {
                account: instance.account.clone(),
                id: instance.event_id().to_owned(),
                title,
                instance: one,
            },
            text,
        });
    }

    fn answer_event(&mut self, status: &str) {
        let own = self.own_addresses();
        let Some(instance) = self.selected_event().cloned() else { return };
        let Some((key, _)) = instance.me(&own) else {
            self.fail("you are not invited to this event");
            return;
        };
        if instance.organized_by(&own) {
            self.fail("you organize this event");
            return;
        }
        let key = key.to_owned();
        if self
            .attempt(|app| block(calendars::answer(&app.client, &instance.account, instance.event_id(), &key, status)))
            .is_some()
        {
            self.info(format!("answered: {status}"));
            self.load_events();
        }
    }

    pub(super) fn export_event(&mut self, account: &str, id: &str, path: PathBuf) {
        let Some(event) = self.attempt(|app| block(calendars::raw_event(&app.client, account, id))) else { return };
        match transfer::ics_from_events(&[event]).and_then(|text| write_new(&path, &text)) {
            Ok(()) => self.info(format!("saved as {}", path.display())),
            Err(error) => self.fail(error),
        }
    }

    pub(super) fn import_events(&mut self, path: PathBuf) {
        let Some(calendar) = self.calendar.calendars.iter().find(|c| c.writable()).cloned() else {
            self.fail("no calendar you may write");
            return;
        };
        let events = match std::fs::read_to_string(&path)
            .map_err(|error| error.to_string())
            .and_then(|text| transfer::events_from_ics(&text))
        {
            Ok(events) => events,
            Err(error) => return self.fail(format!("{}: {error}", path.display())),
        };
        if let Some((made, refused)) = self.attempt(|app| block(calendars::import(&app.client, &calendar, events))) {
            self.report_import(made, &refused, &calendar_name(&calendar));
            self.load_events();
        }
    }

    pub(super) fn calendar_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => step(&mut self.calendar.list, self.calendar.events.len(), -1),
            KeyCode::Down | KeyCode::Char('j') => step(&mut self.calendar.list, self.calendar.events.len(), 1),
            KeyCode::Right | KeyCode::Char('l') | KeyCode::Char(']') => self.shift_calendar(7),
            KeyCode::Left | KeyCode::Char('h') | KeyCode::Char('[') => self.shift_calendar(-7),
            KeyCode::Char('t') => {
                self.calendar.from = Some(today());
                self.load_events();
            }
            KeyCode::Enter => self.event_info(),
            KeyCode::Char('n') => self.new_event(),
            KeyCode::Char('e') => self.edit_event(),
            KeyCode::Char('E') => self.edit_instance(),
            KeyCode::Char('D') | KeyCode::Delete => self.delete_event(),
            KeyCode::Char('a') => self.answer_event("accepted"),
            KeyCode::Char('m') => self.answer_event("tentative"),
            KeyCode::Char('x') => self.answer_event("declined"),
            KeyCode::Char('X') => {
                let Some(event) = self.selected_event().cloned() else { return };
                let name = file_name(event.title.as_deref().unwrap_or("event"), "ics");
                let prompt = Prompt::ExportEvent { account: event.account.clone(), id: event.event_id().to_owned() };
                self.prompt(prompt, "Save the event as", format!("~/{name}"));
            }
            KeyCode::Char('I') => self.prompt(Prompt::ImportEvents, "Import the events of", "~/".into()),
            _ => {}
        }
    }
}
