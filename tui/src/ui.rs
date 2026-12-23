// SPDX-License-Identifier: AGPL-3.0-or-later
//! Drawing the app: tabs on top, the tab's panes, a status line, and a popup or input line over them.

use jiff::{SignedDuration, civil::Date};
use ratatui::{
    Frame,
    layout::{Constraint, Flex, Layout, Rect},
    style::{Color, Modifier, Style, Stylize},
    text::{Line, Span, Text},
    widgets::{Block, BorderType, Clear, List, ListItem, ListState, Paragraph, Tabs, Wrap},
};

use kernoid_tui::{
    jmap::{
        e2e::Shut,
        files::{LinkMode, StoreKind},
        mail::{Conversation, EmailAddress, Sealed, format_addresses},
    },
    tasks::{Row, due_text, is_overdue, is_withheld, list_name, title},
};

use crate::app::{self, App, FilesFocus, MailFocus, Pane, Popup, PopupRegion, Tab, TasksFocus, local, utc_date};

/// Mint of the brand, for what is selected and focused.
const ACCENT: Color = Color::Rgb(0x3D, 0xDC, 0x97);
const DIM: Color = Color::DarkGray;

fn pane(title: &str, focused: bool) -> Block<'_> {
    let block = Block::bordered().border_type(BorderType::Rounded).title(format!(" {title} "));
    if focused { block.border_style(Style::new().fg(ACCENT)) } else { block.border_style(Style::new().fg(DIM)) }
}

fn highlight() -> Style {
    Style::new().bg(Color::Rgb(0x1E, 0x3A, 0x30)).add_modifier(Modifier::BOLD)
}

pub fn draw(frame: &mut Frame, app: &mut App) {
    app.regions = app::Regions::default();
    let [top, main, status] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(3), Constraint::Length(1)]).areas(frame.area());
    draw_tabs(frame, app, top);
    match app.tab {
        Tab::Mail => draw_mail(frame, app, main),
        Tab::Files => draw_files(frame, app, main),
        Tab::Calendar => draw_calendar(frame, app, main),
        Tab::Contacts => draw_contacts(frame, app, main),
        Tab::Tasks => draw_tasks(frame, app, main),
    }
    draw_status(frame, app, status);
    if let Some(popup) = app.popup.clone() {
        let mut region = None;
        draw_popup(frame, app, &popup, &mut region);
        app.regions.popup = region;
    }
}

/// Notes where a list was drawn and its first visible row, for clicks.
fn reachable(app: &mut App, area: Rect, pane: Pane, offset: usize) {
    app.regions.lists.push((area, pane, offset));
}

fn draw_tabs(frame: &mut Frame, app: &mut App, area: Rect) {
    // Where each title lands, as Tabs draws them: a space, the title, a space, the divider.
    let mut x = area.x;
    let all = app.tabs();
    for (i, tab) in all.iter().enumerate() {
        let width = format!("{} {}", i + 1, tab.title()).chars().count() as u16 + 2;
        app.regions.tabs.push((Rect::new(x, area.y, width, 1), *tab));
        x += width + 1;
    }
    let titles = all.iter().enumerate().map(|(i, tab)| format!("{} {}", i + 1, tab.title()));
    let index = all.iter().position(|t| *t == app.tab).unwrap_or(0);
    let notices = match app.unread_notices {
        0 => String::new(),
        1 => "1 notice (!)  ".to_owned(),
        many => format!("{many} notices (!)  "),
    };
    let user = format!("{notices}{} {} ", if app.online { "●" } else { "○" }, app.client.session.username);
    let [left, right] =
        Layout::horizontal([Constraint::Min(10), Constraint::Length(user.chars().count() as u16)]).areas(area);
    let tabs = Tabs::new(titles).select(index).highlight_style(Style::new().fg(ACCENT).bold()).divider("│");
    frame.render_widget(tabs, left);
    let color = if app.online { ACCENT } else { DIM };
    frame.render_widget(Paragraph::new(Line::from(user).fg(color)), right);
}

fn draw_status(frame: &mut Frame, app: &App, area: Rect) {
    if let Some(input) = &app.input {
        let line = Line::from(vec![
            Span::from(format!("{}: ", input.label)).fg(ACCENT),
            Span::from(if input.secret { "•".repeat(input.text.chars().count()) } else { input.text.clone() }),
            "█".into(),
        ]);
        frame.render_widget(Paragraph::new(line), area);
        return;
    }
    let mut spans = Vec::new();
    for transfer in &app.transfers {
        let progress = match transfer.total {
            Some(total) if total > 0 => format!("{}%", transfer.done * 100 / total),
            _ => app::size_text(transfer.done),
        };
        spans.push(Span::from(format!("{} {progress}  ", transfer.label)).fg(ACCENT));
    }
    if !app.status.is_empty() {
        let style = if app.error { Style::new().fg(Color::Red) } else { Style::new() };
        spans.push(Span::styled(app.status.clone(), style));
    } else if spans.is_empty() {
        spans.push(Span::from(hint(app)).fg(DIM));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn hint(app: &App) -> &'static str {
    match app.tab {
        Tab::Mail => match app.mail_focus {
            MailFocus::Reader => {
                "r reply  R all  f forward  A attachments  m move  d delete  n/p next/prev  Esc back  ? help"
            }
            _ if app.mailbox().is_some_and(|m| m.role.as_deref() == Some("drafts")) => {
                "Enter open  e go on writing  c write  / search  m move  d delete  t threads  ? help"
            }
            _ => "Enter open  c write  / search  r reply  m move  d delete  u read  s flag  t threads  ? help",
        },
        Tab::Files => {
            "Enter open  ← up  / search  d download  u upload  v versions  i info  S share  L links  m copy/move  n folder  R rename  D delete"
        }
        Tab::Calendar => {
            "Enter details  n new  e edit  E edit this one  D delete  a/m/x answer  N encrypted calendar  [ ] week  t today  ? help"
        }
        Tab::Contacts => {
            "/ search  n new  e edit  D delete  c write to  N encrypted book  X save .vcf  I import  ? help"
        }
        Tab::Tasks => match app.tasks_focus {
            TasksFocus::Lists => "Enter to the tasks  a add  n new list  N encrypted list  R rename  D delete  ? help",
            TasksFocus::Tasks => {
                "Space done/open  a add  s subtask  n new  e edit  E edit this one  m move  D delete  z completed  ← lists  ? help"
            }
        },
    }
}

fn draw_mail(frame: &mut Frame, app: &mut App, area: Rect) {
    let [boxes, rest] = Layout::horizontal([Constraint::Length(24), Constraint::Min(20)]).areas(area);
    let account = app.mail.accounts.get(app.mail.account).map(|(_, name)| name.clone()).unwrap_or_default();
    let items: Vec<ListItem> = app
        .mail
        .mailboxes
        .iter()
        .map(|mailbox| {
            let depth = if mailbox.parent_id.is_some() { "  " } else { "" };
            let mut line = Line::from(format!("{depth}{}", mailbox.name));
            if mailbox.unread_emails > 0 {
                line.push_span(Span::from(format!(" {}", mailbox.unread_emails)).fg(ACCENT).bold());
            }
            ListItem::new(line)
        })
        .collect();
    let title = if app.mail.accounts.len() > 1 { format!("{account} (a)") } else { account };
    let list =
        List::new(items).block(pane(&title, app.mail_focus == MailFocus::Mailboxes)).highlight_style(highlight());
    frame.render_stateful_widget(list, boxes, &mut app.mail.boxes);
    let offset = app.mail.boxes.offset();
    reachable(app, boxes, Pane::Mailboxes, offset);

    let reading = !app.mail.open.is_empty() && app.mail_focus == MailFocus::Reader;
    let (list_area, reader_area) = if reading {
        let [list, reader] = Layout::vertical([Constraint::Percentage(35), Constraint::Percentage(65)]).areas(rest);
        (list, Some(reader))
    } else {
        (rest, None)
    };
    let width = list_area.width.saturating_sub(2) as usize;
    // In Sent and Drafts the recipients matter, elsewhere the sender.
    let to = app.mailbox().and_then(|m| m.role.as_deref()).is_some_and(|role| role == "sent" || role == "drafts");
    let items: Vec<ListItem> = app.mail.emails.iter().map(|row| email_line(row, width, to)).collect();
    let mailbox = app.mailbox().map(|m| m.name.clone()).unwrap_or_default();
    let mut title = format!("{mailbox} – {}", app.mail.total);
    if app.mail.threads {
        title.push_str(" conversations");
    }
    if !app.mail.search.is_empty() {
        title.push_str(&format!(" – “{}”", app.mail.search));
    }
    let list = List::new(items).block(pane(&title, app.mail_focus == MailFocus::List)).highlight_style(highlight());
    frame.render_stateful_widget(list, list_area, &mut app.mail.list);
    let offset = app.mail.list.offset();
    reachable(app, list_area, Pane::Emails, offset);

    if let Some(area) = reader_area {
        app.reader_width = area.width as usize;
        app.regions.reader = Some(area);
        let field =
            |name: &str, value: String| Line::from(vec![Span::from(format!("{name:<8}")).fg(DIM), Span::from(value)]);
        let mut text = Text::default();
        let many = app.mail.open.len() > 1;
        for (index, email) in app.mail.open.iter().enumerate() {
            if index > 0 {
                text.push_line(Line::default());
                text.push_line(Line::from("─".repeat(area.width.saturating_sub(2) as usize)).fg(DIM));
            }
            let mut lines = vec![
                field("From", format_addresses(email.summary.from.as_deref().unwrap_or_default())).bold(),
                field("To", format_addresses(email.summary.to.as_deref().unwrap_or_default())),
            ];
            if let Some(cc) = email.cc.as_ref().filter(|cc| !cc.is_empty()) {
                lines.push(field("Cc", format_addresses(cc)));
            }
            lines.push(field("Date", app::time_text(email.sent_at.as_deref().unwrap_or(&email.summary.received_at))));
            if index == 0 || !many {
                lines.push(field("Subject", email.summary.subject.clone().unwrap_or_default()).bold());
            }
            if let Some(sealed) = email.sealed {
                let state = match sealed {
                    Sealed { locked: true, .. } if app.e2e.is_unlocked() => {
                        "end-to-end encrypted – not to your key".to_owned()
                    }
                    Sealed { locked: true, .. } => "end-to-end encrypted – locked; K unlocks your key".to_owned(),
                    Sealed { verified: true, .. } => "end-to-end encrypted, signed by the sender".to_owned(),
                    Sealed { signed: true, .. } => {
                        "end-to-end encrypted, signed – not by a key of the sender".to_owned()
                    }
                    Sealed { .. } => "end-to-end encrypted, not signed".to_owned(),
                };
                let line = field("E2E", state);
                lines.push(if sealed.locked || !sealed.verified { line.fg(Color::Yellow) } else { line.fg(ACCENT) });
            }
            if let Some(claimed) = &email.claimed_from {
                lines.push(field("Warning", claimed_text(claimed)).fg(Color::Yellow));
            }
            if !email.attachments.is_empty() {
                let names: Vec<String> = email
                    .attachments
                    .iter()
                    .map(|a| format!("{} ({})", a.name.as_deref().unwrap_or("attachment"), app::size_text(a.size)))
                    .collect();
                lines.push(field("Files", names.join(", ")).fg(ACCENT));
            }
            lines.push(Line::default());
            for line in lines {
                text.push_line(line);
            }
            text.extend(Text::raw(app.mail.texts.get(index).cloned().unwrap_or_default()));
        }
        let title =
            if many { format!("Conversation – {} messages", app.mail.open.len()) } else { "Message".to_owned() };
        let reader =
            Paragraph::new(text).block(pane(&title, true)).wrap(Wrap { trim: false }).scroll((app.mail.scroll, 0));
        frame.render_widget(reader, area);
    }
}

/// What the reader says about a sender named only inside the encryption.
fn claimed_text(claimed: &[EmailAddress]) -> String {
    format!("inside, the message names another sender: {} – do not trust it", format_addresses(claimed))
}

fn email_line(row: &Conversation, width: usize, to: bool) -> ListItem<'static> {
    let email = &row.latest;
    // The people of a conversation: its senders (or recipients), newest first, each once.
    let mut people: Vec<String> = Vec::new();
    for message in row.emails.iter().rev() {
        let list = if to { &message.to } else { &message.from };
        for address in list.iter().flatten() {
            let name = address.name.clone().filter(|n| !n.is_empty()).unwrap_or_else(|| address.email.clone());
            let first = name.split_whitespace().next().unwrap_or(&name).to_owned();
            let name = if row.emails.len() > 1 { first } else { name };
            if !people.contains(&name) {
                people.push(name);
            }
        }
    }
    let unread = row.unread();
    let marks = format!(
        "{}{}{}",
        if unread { "●" } else { " " },
        if row.flagged() { "★" } else { " " },
        if row.emails.iter().any(|e| e.has_attachment) || email.has_attachment { "📎" } else { "  " }
    );
    let date = app::time_text(&email.received_at);
    let from: String = people.join(", ").chars().take(22).collect();
    let count = if row.emails.len() > 1 { format!("({}) ", row.emails.len()) } else { String::new() };
    let used = 4 + 1 + 22 + 1 + date.chars().count() + 1 + count.chars().count();
    let room = width.saturating_sub(used);
    // An encrypted email whose summary is not decrypted here: its subject outside is only `[...]`.
    let subject = match (email.encrypted, email.opened) {
        (true, false) => "🔒 encrypted".to_owned(),
        (true, true) => format!("🔒 {}", email.subject.clone().unwrap_or_default()),
        _ => email.subject.clone().unwrap_or_default(),
    };
    // The lock is two columns wide.
    let room = room.saturating_sub(usize::from(email.encrypted));
    let subject: String = subject.chars().take(room).collect();
    let subject = format!("{subject:<room$}");
    let style = if unread { Style::new().bold() } else { Style::new() };
    ListItem::new(Line::from(vec![
        Span::from(marks).fg(ACCENT),
        Span::from(format!(" {from:<22} ")),
        Span::from(count).fg(ACCENT),
        Span::from(subject),
        Span::from(format!(" {date}")).fg(DIM),
    ]))
    .style(style)
}

fn draw_files(frame: &mut Frame, app: &mut App, area: Rect) {
    let [stores, rest] = Layout::horizontal([Constraint::Length(28), Constraint::Min(20)]).areas(area);
    let items: Vec<ListItem> = app
        .files
        .stores
        .iter()
        .map(|store| match store.kind {
            StoreKind::Own => ListItem::new("My files"),
            StoreKind::Drive => ListItem::new(format!("▣ {}", store.name)),
            StoreKind::Shared => ListItem::new(format!("⇆ {}", store.name)),
        })
        .collect();
    let list =
        List::new(items).block(pane("Stores", app.files_focus == FilesFocus::Stores)).highlight_style(highlight());
    frame.render_stateful_widget(list, stores, &mut app.files.store_list);
    let offset = app.files.store_list.offset();
    reachable(app, stores, Pane::Stores, offset);

    let mut path = app.store().map(app::store_title).unwrap_or_default();
    if app.files.search.is_empty() {
        for node in &app.files.path {
            path.push_str(" / ");
            path.push_str(&node.name);
        }
    } else {
        path = format!("{path}: “{}” (Esc or ← ends the search)", app.files.search);
    }
    let searching = !app.files.search.is_empty();
    let width = rest.width.saturating_sub(2) as usize;
    let items: Vec<ListItem> = app
        .files
        .nodes
        .iter()
        .enumerate()
        .map(|(index, node)| {
            let size =
                if node.is_directory() { String::new() } else { node.size.map(app::size_text).unwrap_or_default() };
            // A hit of a search shows where it is instead of when it changed.
            let modified = match app.files.found.get(index).filter(|_| searching) {
                Some(hit) if hit.path.is_empty() => "/".to_owned(),
                Some(hit) => hit.path.iter().map(|folder| folder.name.as_str()).collect::<Vec<_>>().join("/"),
                None => node.modified.as_deref().map(app::time_text).unwrap_or_default(),
            };
            // A long place keeps its end: the folder it is in.
            let skip = modified.chars().count().saturating_sub(24);
            let modified =
                if skip > 0 { format!("…{}", modified.chars().skip(skip + 1).collect::<String>()) } else { modified };
            let shared = if node.share_with.as_ref().is_some_and(|s| !s.is_empty()) { " ⇆" } else { "" };
            let icon = if node.role.as_deref() == Some("trash") {
                "🗑 "
            } else if node.is_directory() {
                "▸ "
            } else {
                "  "
            };
            let right = format!("{size:>9}  {modified:>12}");
            let name: String = format!("{icon}{}{shared}", node.name);
            let room = width.saturating_sub(right.chars().count() + 1);
            let name: String = name.chars().take(room).collect();
            let pad = room.saturating_sub(name.chars().count());
            let line = Line::from(vec![Span::from(name), Span::from(" ".repeat(pad + 1)), Span::from(right).fg(DIM)]);
            if node.is_directory() { ListItem::new(line).bold() } else { ListItem::new(line) }
        })
        .collect();
    let list = List::new(items).block(pane(&path, app.files_focus == FilesFocus::Nodes)).highlight_style(highlight());
    frame.render_stateful_widget(list, rest, &mut app.files.list);
    let offset = app.files.list.offset();
    reachable(app, rest, Pane::Nodes, offset);
}

/// A pane that says below why something encrypted is not in it, and what helps.
fn shut_pane<'a>(app: &App, block: Block<'a>, shut: Option<Shut>, what: &str) -> Block<'a> {
    let why = match shut {
        None => return block,
        Some(Shut::NotGiven) => "you were not given its key yet",
        Some(Shut::Locked) if app.e2e.has_key() => "K unlocks your key",
        Some(Shut::Locked) => "your account has no key",
    };
    block.title_bottom(Line::from(format!(" {what}: {why} ")).fg(Color::Yellow))
}

fn draw_calendar(frame: &mut Frame, app: &mut App, area: Rect) {
    let (start, end) = app.calendar_window();
    let title = format!(
        "{} – {}",
        local(start).strftime("%a %d %b %Y"),
        local(end - SignedDuration::from_hours(24)).strftime("%a %d %b %Y")
    );
    let mut items = Vec::new();
    let mut day: Option<Date> = None;
    // One row per event; the day is written on the first event of each day.
    for event in &app.calendar.events {
        let starts = event.starts().map(|s| if event.show_without_time { utc_date(s) } else { local(s).date() });
        let label = match starts {
            Some(date) if day != Some(date) => {
                day = Some(date);
                date.strftime("%a %d %b").to_string()
            }
            _ => String::new(),
        };
        let time = match (event.show_without_time, event.starts(), event.ends()) {
            (true, _, _) => "all day".to_owned(),
            (false, Some(start), Some(end)) => {
                format!("{}–{}", local(start).strftime("%H:%M"), local(end).strftime("%H:%M"))
            }
            (false, Some(start), None) => local(start).strftime("%H:%M").to_string(),
            _ => String::new(),
        };
        let mut line = Line::from(vec![
            Span::from(format!("{label:<11}")).fg(ACCENT),
            Span::from(format!("{time:<12}")).fg(DIM),
            if event.is_cancelled() {
                Span::from(event.title.clone().unwrap_or_else(|| "(no title)".into())).crossed_out().fg(DIM)
            } else {
                Span::from(event.title.clone().unwrap_or_else(|| "(no title)".into()))
            },
        ]);
        if event.is_cancelled() {
            line.push_span(Span::from("  cancelled").fg(Color::Red));
        }
        if app.calendar_of(event).is_some_and(|calendar| calendar.is_encrypted()) {
            line.push_span(Span::from(" 🔒"));
        }
        if let Some(location) = event.location() {
            line.push_span(Span::from(format!("  @ {location}")).fg(DIM));
        }
        items.push(ListItem::new(line));
    }
    if items.is_empty() {
        items.push(ListItem::new(Line::from("no events in these two weeks").fg(DIM)));
    }
    let block = shut_pane(app, pane(&title, true), app.calendar.shut, "an encrypted calendar is left out");
    let list = List::new(items).block(block).highlight_style(highlight());
    frame.render_stateful_widget(list, area, &mut app.calendar.list);
    let offset = app.calendar.list.offset();
    reachable(app, area, Pane::Events, offset);
}

fn draw_contacts(frame: &mut Frame, app: &mut App, area: Rect) {
    let [left, right] = Layout::horizontal([Constraint::Percentage(40), Constraint::Percentage(60)]).areas(area);
    let items = app.contacts.cards.iter().map(|card| {
        let lock = if app.book_of(card).is_some_and(|book| book.is_encrypted()) { " 🔒" } else { "" };
        ListItem::new(format!("{}{lock}", card.full_name()))
    });
    let items: Vec<ListItem> = items.collect();
    let mut title = format!("Contacts – {}", app.contacts.cards.len());
    if !app.contacts.search.is_empty() {
        title.push_str(&format!(" – “{}”", app.contacts.search));
    }
    let block = shut_pane(app, pane(&title, true), app.contacts.shut, "encrypted ones left out");
    let list = List::new(items).block(block).highlight_style(highlight());
    frame.render_stateful_widget(list, left, &mut app.contacts.list);
    let offset = app.contacts.list.offset();
    reachable(app, left, Pane::Cards, offset);
    let mut lines = Vec::new();
    if let Some(card) = app.contacts.list.selected().and_then(|i| app.contacts.cards.get(i)) {
        lines.push(Line::from(card.full_name()).bold());
        if let Some(organization) = card.organization() {
            lines.push(Line::from(organization).fg(DIM));
        }
        lines.push(Line::default());
        for email in card.emails() {
            lines.push(Line::from(vec![Span::from("Mail   ").fg(DIM), Span::from(email)]));
        }
        for phone in card.phones() {
            lines.push(Line::from(vec![Span::from("Phone  ").fg(DIM), Span::from(phone)]));
        }
        for note in card.notes() {
            lines.push(Line::default());
            lines.extend(note.lines().map(|l| Line::from(l.to_owned())));
        }
    }
    frame.render_widget(Paragraph::new(lines).block(pane("Card", false)).wrap(Wrap { trim: false }), right);
}

fn draw_tasks(frame: &mut Frame, app: &mut App, area: Rect) {
    let [left, right] = Layout::horizontal([Constraint::Length(28), Constraint::Min(20)]).areas(area);
    let mut items = vec![ListItem::new("Today").bold()];
    items.extend(app.tasks.lists.iter().map(|list| {
        let shared = if list.shared.is_some() { "⇆ " } else { "" };
        let lock = if list.is_encrypted() { " 🔒" } else { "" };
        ListItem::new(format!("{shared}{}{lock}", list_name(list)))
    }));
    let lists =
        List::new(items).block(pane("Tasks", app.tasks_focus == TasksFocus::Lists)).highlight_style(highlight());
    frame.render_stateful_widget(lists, left, &mut app.tasks.chosen);
    let offset = app.tasks.chosen.offset();
    reachable(app, left, Pane::TaskLists, offset);

    let now = jiff::ZonedDateTime::now().datetime();
    let width = right.width.saturating_sub(2) as usize;
    let today = app.task_list().is_none();
    let rows = app.tasks.rows.iter().map(|row| task_line(app, *row, now, width, today));
    let mut items: Vec<ListItem> = rows.collect();
    if items.is_empty() {
        let empty = if today { "nothing is due today" } else { "nothing to do here" };
        // What could not be read is not nothing.
        let text = match (app.tasks.shut.is_some(), today) {
            (true, false) => "",
            _ => empty,
        };
        items.push(ListItem::new(Line::from(text).fg(DIM)));
    }
    let name = app.task_list().map_or_else(|| now.strftime("Today, %a %d %b").to_string(), list_name);
    let what = if today { "an encrypted list is left out" } else { "this list is end-to-end encrypted" };
    let block = shut_pane(app, pane(&name, app.tasks_focus == TasksFocus::Tasks), app.tasks.shut, what);
    let list = List::new(items).block(block).highlight_style(highlight());
    frame.render_stateful_widget(list, right, &mut app.tasks.list);
    let offset = app.tasks.list.offset();
    reachable(app, right, Pane::Tasks, offset);
}

fn task_line(app: &App, row: Row, now: jiff::civil::DateTime, width: usize, today: bool) -> ListItem<'static> {
    let (index, depth) = match row {
        Row::Task { index, depth } => (index, depth),
        Row::Completed(count) => {
            let mark = if app.tasks.unfolded { "▾" } else { "▸" };
            return ListItem::new(Line::from(format!("{mark} Completed ({count})")).fg(DIM));
        }
    };
    let Some(task) = app.tasks.tasks.get(index) else { return ListItem::new("") };
    let list = app.list_of(task);
    let mark = if task.is_closed() { "[x] " } else { "[ ] " };
    let priority = match task.priority {
        Some(1..=4) => Span::from("! ").fg(Color::Red).bold(),
        Some(5) => Span::from("! ").fg(Color::Yellow),
        _ => Span::from("  "),
    };
    let mut after = String::new();
    if task.is_recurring() {
        after.push_str(" ↻");
    }
    if task.is_private() && !is_withheld(task, list) {
        after.push_str(" (private)");
    }
    if task.description.as_deref().is_some_and(|notes| !notes.trim().is_empty()) {
        after.push_str(" ≡");
    }
    // Among today's: which list it is in.
    let place = list.filter(|_| today).map(|list| format!("  {}", list_name(list))).unwrap_or_default();
    let due = due_text(task, now.date()).unwrap_or_default();
    let indent = "  ".repeat(depth);
    let used = indent.len() + 6 + [&after, &place, &due].map(|part| part.chars().count()).iter().sum::<usize>() + 2;
    let room = width.saturating_sub(used);
    let whole = title(task, list);
    let mut name: String = whole.chars().take(room).collect();
    if whole.chars().count() > room && room > 0 {
        name.pop();
        name.push('…');
    }
    let pad = room.saturating_sub(name.chars().count()) + 2;
    let name = if task.is_closed() {
        Span::from(name).crossed_out().fg(DIM)
    } else if is_withheld(task, list) {
        Span::from(name).italic().fg(DIM)
    } else {
        Span::from(name)
    };
    let overdue = is_overdue(task, now);
    ListItem::new(Line::from(vec![
        Span::from(format!("{indent}{mark}")).fg(if task.is_closed() { DIM } else { ACCENT }),
        priority,
        name,
        Span::from(after).fg(DIM),
        Span::from(place).fg(DIM),
        Span::from(" ".repeat(pad)),
        if overdue { Span::from(due).fg(Color::Red).bold() } else { Span::from(due).fg(DIM) },
    ]))
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let [area] = Layout::horizontal([Constraint::Length(width.min(area.width))]).flex(Flex::Center).areas(area);
    let [area] = Layout::vertical([Constraint::Length(height.min(area.height))]).flex(Flex::Center).areas(area);
    area
}

fn list_popup(
    frame: &mut Frame,
    region: &mut Option<PopupRegion>,
    title: &str,
    items: Vec<ListItem>,
    selected: usize,
    footer: &str,
) {
    let heights: Vec<usize> = items.iter().map(ListItem::height).collect();
    let height = heights.iter().sum::<usize>() as u16 + 3;
    let area = centered(frame.area(), 70, height.max(5));
    frame.render_widget(Clear, area);
    let mut state = ListState::default().with_selected(Some(selected));
    let block = pane(title, true).title_bottom(Line::from(format!(" {footer} ")).fg(DIM));
    frame.render_stateful_widget(List::new(items).block(block).highlight_style(highlight()), area, &mut state);
    *region = Some(PopupRegion { area, list: true, offset: state.offset(), heights, first: 0 });
}

/// How many rows a line takes when it is wrapped between words.
fn wrapped(line: &Line, width: usize) -> usize {
    if line.width() <= width {
        return 1;
    }
    let (mut rows, mut used) = (1, 0);
    for word in line.to_string().split_inclusive(' ') {
        let (whole, bare) = (Span::from(word).width(), Span::from(word.trim_end()).width());
        if used > 0 && used + bare > width {
            (rows, used) = (rows + 1, 0);
        }
        rows += bare.saturating_sub(1) / width;
        used = if bare > width { bare % width } else { used + whole };
    }
    rows
}

fn text_popup(frame: &mut Frame, region: &mut Option<PopupRegion>, title: &str, text: Text, footer: &str) {
    let width = frame.area().width.min(76);
    let rows: usize = text.lines.iter().map(|line| wrapped(line, width.saturating_sub(2).max(1) as usize)).sum();
    let area = centered(frame.area(), width, (rows + 2).clamp(5, 45) as u16);
    *region = Some(PopupRegion { area, ..PopupRegion::default() });
    frame.render_widget(Clear, area);
    let block = pane(title, true).title_bottom(Line::from(format!(" {footer} ")).fg(DIM));
    frame.render_widget(Paragraph::new(text).block(block).wrap(Wrap { trim: false }), area);
}

fn draw_popup(frame: &mut Frame, app: &App, popup: &Popup, region: &mut Option<PopupRegion>) {
    match popup {
        Popup::Help => text_popup(frame, region, "Keys", Text::raw(help(app.tab)), "any key closes"),
        Popup::Info { title, text } => text_popup(frame, region, title, Text::raw(text.clone()), "any key closes"),
        Popup::Move { selected, .. } => {
            let items = app.mail.mailboxes.iter().map(|m| ListItem::new(m.name.clone())).collect();
            list_popup(frame, region, "Move to", items, *selected, "Enter move  Esc cancel");
        }
        Popup::MoveTask { lists, selected, .. } => {
            let items = lists.iter().map(|list| ListItem::new(list_name(list))).collect();
            list_popup(frame, region, "Move to", items, *selected, "Enter move  Esc cancel");
        }
        Popup::Notices { list, selected } => {
            let mut items: Vec<ListItem> = list
                .iter()
                .map(|notice| {
                    let mark = if notice.is_read { "  " } else { "● " };
                    let title = Line::from(vec![
                        Span::from(mark).fg(ACCENT),
                        Span::from(app::notice_title(notice)),
                        Span::from(format!("  {}", app::time_text(&notice.created))).fg(DIM),
                    ]);
                    let mut lines = vec![if notice.is_read { title } else { title.bold() }];
                    let more = notice.text.iter().chain(&notice.link).flat_map(|text| text.lines());
                    lines.extend(more.take(4).map(|text| Line::from(format!("  {text}")).fg(DIM)));
                    ListItem::new(lines)
                })
                .collect();
            if items.is_empty() {
                items.push(ListItem::new(Line::from("no notices").fg(DIM)));
            }
            list_popup(frame, region, "Notices", items, *selected, "Enter read/unread  a archive  x remove  Esc close");
        }
        Popup::Attachments { selected } => {
            let items = app
                .mail
                .open
                .iter()
                .flat_map(|e| e.attachments.iter())
                .map(|a| {
                    ListItem::new(format!(
                        "{}  {}  {}",
                        a.name.as_deref().unwrap_or("attachment"),
                        app::size_text(a.size),
                        a.kind
                    ))
                })
                .collect();
            list_popup(frame, region, "Attachments", items, *selected, "Enter save  Esc close");
        }
        Popup::Versions { node, list, selected } => {
            let items = list
                .iter()
                .map(|v| {
                    let when =
                        v.modified.as_deref().or(v.created.as_deref()).map(app::exact_time_text).unwrap_or_default();
                    let current = if v.is_current { "  (current)" } else { "" };
                    ListItem::new(format!("{when:<20} {:>9}{current}", app::size_text(v.size)))
                })
                .collect();
            list_popup(
                frame,
                region,
                &format!("Versions of {}", node.name),
                items,
                *selected,
                "Enter save  r restore  Esc close",
            );
        }
        Popup::Written { message, error, encryption } => {
            let mut lines = vec![
                Line::from(format!("From:    {}", message.from)),
                Line::from(format!("To:      {}", format_addresses(&message.draft.to))),
            ];
            if !message.draft.cc.is_empty() {
                lines.push(Line::from(format!("Cc:      {}", format_addresses(&message.draft.cc))));
            }
            if !message.draft.bcc.is_empty() {
                lines.push(Line::from(format!("Bcc:     {}", format_addresses(&message.draft.bcc))));
            }
            lines.push(Line::from(format!("Subject: {}", message.draft.subject)));
            let files = message.draft.attachments.len() + message.inline.len() + message.files.len();
            if files > 0 {
                lines.push(Line::from(format!("Files:   {files}")));
            }
            if let Some(encryption) = encryption {
                let sealed = encryption.starts_with("end-to-end");
                let line = Line::from(format!("{}  {encryption}", if sealed { "🔒" } else { "  " }));
                lines.push(if sealed { line.fg(ACCENT) } else { line.fg(DIM) });
            }
            if message.was_sealed() && !encryption.as_ref().is_some_and(|text| text.starts_with("end-to-end")) {
                let text = "    It has text or files of an end-to-end encrypted message, readable if sent like this.";
                lines.push(Line::from(text).fg(Color::Red));
            }
            if let Some(error) = error {
                lines.push(Line::default());
                lines.push(Line::from(error.clone()).fg(Color::Red));
            }
            text_popup(
                frame,
                region,
                "Send this message?",
                Text::from(lines),
                "s send  d keep as draft  e edit  c drop",
            );
        }
        Popup::Unencrypted { message, keep, reason } => {
            let what = if *keep { "This draft" } else { "This message" };
            let mut lines = vec![
                Line::from(format!("{what} would not be encrypted: {reason}.")).fg(Color::Red),
                Line::from("The server and everyone it passes could read what was end-to-end encrypted:"),
            ];
            if message.from_sealed {
                lines.push(Line::from("  the text and the subject taken from the encrypted message").bold());
            }
            let files: Vec<&str> = message.inline.iter().map(|file| file.name.as_str()).collect();
            if !files.is_empty() {
                lines.push(Line::from(format!("  the files attached to it: {}", files.join(", "))).bold());
            }
            let keys =
                if *keep { "Enter not like this  u keep unencrypted" } else { "Enter do not send  u send unencrypted" };
            text_popup(frame, region, "Unencrypted?", Text::from(lines), keys);
        }
        Popup::Confirm { text, .. } => text_popup(frame, region, "Sure?", Text::raw(text.clone()), "y yes  n no"),
        Popup::Unsaved { edit, error } => {
            let what = match edit {
                app::Edit::Message(_) => "message",
                app::Edit::Event { .. } => "event",
                app::Edit::Card { .. } => "contact",
                app::Edit::Task(_) => "task",
                app::Edit::Vacation(_) => "vacation response",
            };
            let text = Text::from(vec![Line::from(error.clone()).fg(Color::Red)]);
            text_popup(frame, region, &format!("The {what} was not saved"), text, "e edit again  c drop");
        }
        Popup::Loses { saving, changes, ticks } => {
            let task = matches!(saving, app::Saving::Task { .. });
            let what = match (changes, task) {
                (1, false) => "One event of this series was".to_owned(),
                (1, true) => "One task of this series was".to_owned(),
                (n, false) => format!("{n} events of this series were"),
                (n, true) => format!("{n} tasks of this series were"),
            };
            let how = if task { "changed, ticked off, removed" } else { "changed, removed" };
            let mut lines = vec![
                Line::from(format!(
                    "{what} {how} or added on {}.",
                    if *changes == 1 { "its own" } else { "their own" }
                )),
                Line::from("Saved like this, that is lost.").fg(Color::Red),
            ];
            match ticks {
                0 => {}
                1 => lines.push(Line::from("One task ticked off is to do again.")),
                n => lines.push(Line::from(format!("{n} tasks ticked off are to do again."))),
            }
            text_popup(
                frame,
                region,
                "Lose single changes?",
                Text::from(lines),
                "e edit again  s save, and lose them  c drop",
            );
        }
        Popup::Share(sharing) => {
            let mut items: Vec<ListItem> = sharing
                .entries
                .iter()
                .map(|(principal, level)| {
                    let who = match &principal.email {
                        Some(email) if !principal.name.is_empty() => format!("{} <{email}>", principal.name),
                        Some(email) => email.clone(),
                        None => principal.name.clone(),
                    };
                    ListItem::new(Line::from(vec![
                        Span::from(format!("{who:<50} ")),
                        Span::from(level.name()).fg(ACCENT),
                    ]))
                })
                .collect();
            if items.is_empty() {
                items.push(ListItem::new(Line::from("shared with nobody – a adds someone").fg(DIM)));
            }
            let title = format!("Share {}", sharing.node.name);
            list_popup(
                frame,
                region,
                &title,
                items,
                sharing.selected,
                "a add  Enter level  x remove  s save  Esc cancel",
            );
        }
        Popup::Links(linking) => {
            // The address of a link just made comes first – it is not shown again.
            // Wrapped to the popup's width, so that the whole address can be copied.
            let mut items: Vec<ListItem> = linking
                .made
                .iter()
                .map(|url| {
                    let chars: Vec<char> = url.chars().collect();
                    let mut lines = vec![Line::from("new link:").fg(DIM)];
                    lines.extend(chars.chunks(66).map(|part| Line::from(part.iter().collect::<String>()).fg(ACCENT)));
                    ListItem::new(lines)
                })
                .collect();
            for link in &linking.list {
                let until = match &link.expires {
                    Some(date) => format!("until {}", date.get(..10).unwrap_or(date)),
                    None => "no expiry".into(),
                };
                let password = if link.has_password { " · password" } else { "" };
                items.push(ListItem::new(Line::from(vec![
                    Span::from(format!("{:<30} ", LinkMode::of(link).name())).fg(ACCENT),
                    Span::from(format!("{until}{password}")),
                ])));
            }
            if linking.list.is_empty() {
                items.push(ListItem::new(Line::from("no links yet – n makes one").fg(DIM)));
            }
            let offset = usize::from(linking.made.is_some());
            let title = format!("Links to {}", linking.node.name);
            let footer = format!("n new ({})  m mode  x remove  Esc close", linking.mode.name());
            list_popup(frame, region, &title, items, linking.selected + offset, &footer);
            if let Some(region) = region.as_mut() {
                region.first = offset;
            }
        }
        Popup::Destination(destination) => {
            let mut place = app.files.stores.get(destination.store).map(app::store_title).unwrap_or_default();
            for folder in &destination.path {
                place.push_str(" / ");
                place.push_str(&folder.name);
            }
            let mut items: Vec<ListItem> =
                destination.folders.iter().map(|folder| ListItem::new(format!("▸ {}", folder.name)).bold()).collect();
            if items.is_empty() {
                items.push(ListItem::new(Line::from("no folders here").fg(DIM)));
            }
            let same = app.files.stores.get(destination.store).is_some_and(|store| store.id == destination.from);
            let keys = if same {
                "Enter open  ← up  Tab store  m move here  Esc cancel"
            } else {
                "Enter open  ← up  Tab store  c copy here  m move here  Esc cancel"
            };
            let title = format!("{} → {place}", destination.node.name);
            list_popup(frame, region, &title, items, destination.selected, keys);
        }
        Popup::Pick { found, selected, .. } => {
            let items = found
                .iter()
                .map(|p| {
                    let kind = if p.kind == "group" { " (group)" } else { "" };
                    ListItem::new(format!("{}{kind}  {}", p.name, p.email.as_deref().unwrap_or_default()))
                })
                .collect();
            list_popup(frame, region, "Share with whom?", items, *selected, "Enter choose  Esc back");
        }
    }
}

/// The help, what is said of the area shown first: a small terminal does not show all of it.
fn help(tab: Tab) -> String {
    let mut parts: Vec<&str> = HELP.split("\n\n").collect();
    if let Some(index) = parts.iter().position(|part| part.starts_with(tab.title())) {
        let part = parts.remove(index);
        parts.insert(1, part);
    }
    parts.join("\n\n")
}

const HELP: &str = "\
Everywhere   1–5 or Tab: Mail, Files, Calendar, Contacts, Tasks    g or F5: load again
             !: notices (Enter read/unread, a archive, x remove)    ?: this help    q or Ctrl-C: quit    Esc: back
Lists        j/k or ↑/↓ move, Enter or l open, h or ← back, PgUp/PgDn
Mouse        a click chooses (a second one opens), the wheel moves; Shift+drag selects text

Mail         c write   / search (Esc clears)   r reply   R reply to all
             f forward   m move   d delete (to the trash; there: for good)
             u read/unread   s flag   t conversations or single emails
             e go on writing a draft
             a next account (in the mailboxes)   V vacation response
             K unlock your key with the recovery code (end-to-end
               encrypted mail; again: lock it)
Reading      Space/PgDn scroll   n/p next/previous   A attachments
Writing      in $VISUAL or $EDITOR; header lines, a blank line, the text.
             Attach: <path> adds a file; remove an Attached: line to drop one.

Files        Enter open folder / versions of a file   ← or Backspace up
             d download   u upload (a file of that name gets a new version)
             v versions (Enter save, r restore)   i details and sharing
             n new folder   R rename   D delete (to the trash)
             / search names and contents (Enter goes to a hit)
             m copy or move (Tab another store, Enter a folder, c copy, m move)
             S share a folder (a add, Enter level, x remove, s save)
             L links for people without an account (n new, m view /
               view and add / only add – a drop box –, x remove)

Calendar     [ ] or ←/→ a week back/on   t today   Enter details
             n new   e edit   E edit one of a series   D delete   a accept   m maybe   x decline
             N new calendar, encrypted   K unlock your key (encrypted calendars)
             X save as .ics   I import an .ics file

Contacts     / search   n new   e or Enter edit   D delete   c write to
             N new address book, encrypted   K unlock your key (encrypted ones)
             X save as .vcf   I import a .vcf file

Tasks        Space or x done/open (with what is open below)   Enter details
             a add in one line   s add a subtask   n new, in the editor
             e edit   E edit one of a series   m move   D delete
             z show or fold the completed   K unlock your key (encrypted lists)
Task lists   ← or h to them   n new   N new, encrypted   R rename   D delete

Events, contacts and tasks are written in the editor like messages.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_has_a_row_for_each_wrapped_line() {
        let rows = |text: &str| wrapped(&Line::from(text.to_owned()), 10);
        assert_eq!((rows(""), rows("ten chars."), rows("eleven char")), (1, 1, 2));
        assert_eq!(rows("one two three four"), 2);
        assert_eq!(rows("a-very-long-word-of-29-chars-"), 3);
        assert_eq!(rows("so a-very-long-word-of-29-chars-"), 4);
    }
}
