// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tasks as people look at them: in which order, what is overdue, what lies below what, when something is due – the same
//! as in the web app and the apps. Nothing here asks the server.

use std::collections::HashSet;

use jiff::civil::{Date, DateTime};

use crate::jmap::tasks::{Task, TaskList, here};

/// A row of the tasks shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row {
    /// The task of that index, so deep below others.
    Task { index: usize, depth: usize },
    /// Where the completed ones are folded away, and how many they are.
    Completed(usize),
}

/// One's own lists first, the default one on top; then by name.
pub fn order_lists(lists: &mut [TaskList]) {
    lists.sort_by_key(|list| (list.shared.is_some(), !list.is_default, list.name.to_lowercase()));
}

/// A list as the editor and the screen name it: its name, and whose it is when shared.
pub fn list_name(list: &TaskList) -> String {
    let name = match &list.shared {
        Some(owner) => format!("{} ({owner})", list.name),
        None => list.name.clone(),
    };
    crate::compose::one_line(&name)
}

/// When a task is due, by the clock here.
pub fn due(task: &Task) -> Option<DateTime> {
    task.due_in(&here())
}

/// Whether an open task should have been done: a day that is over, a time that has passed.
pub fn is_overdue(task: &Task, now: DateTime) -> bool {
    let late = |due: DateTime| if task.show_without_time { due.date() < now.date() } else { due < now };
    !task.is_closed() && due(task).is_some_and(late)
}

/// Whether a task belongs to today: open, and due until its end.
pub fn is_for_today(task: &Task, today: Date) -> bool {
    !task.is_closed() && due(task).is_some_and(|due| due.date() <= today)
}

/// When a task is due, as people say it: `Today 18:00`, `Tomorrow`, `Fri 08 Jan`.
pub fn due_text(task: &Task, today: Date) -> Option<String> {
    let due = due(task)?;
    let date = due.date();
    let day = if date == today {
        "Today".to_owned()
    } else if today.tomorrow().is_ok_and(|day| day == date) {
        "Tomorrow".to_owned()
    } else if today.yesterday().is_ok_and(|day| day == date) {
        "Yesterday".to_owned()
    } else if date.year() == today.year() {
        date.strftime("%a %d %b").to_string()
    } else {
        date.strftime("%a %d %b %Y").to_string()
    };
    Some(if task.show_without_time { day } else { format!("{day} {}", due.strftime("%H:%M")) })
}

/// Whether a task is somebody else's private one: one is told when it is, and nothing else.
pub fn is_withheld(task: &Task, list: Option<&TaskList>) -> bool {
    task.is_private() && list.is_none_or(|list| list.shared.is_some())
}

/// The title, or what stands for it.
pub fn title(task: &Task, list: Option<&TaskList>) -> String {
    if is_withheld(task, list) {
        return "Private task".into();
    }
    let title = task.title.as_deref().unwrap_or_default().trim();
    if title.is_empty() { "(no title)".into() } else { title.to_owned() }
}

/// What a priority says (RFC 5545, 3.8.1.9): 1 to 4 high, 5 medium, 6 to 9 low.
pub fn priority_name(priority: u8) -> &'static str {
    match priority {
        0 => "none",
        1..=4 => "high",
        5 => "medium",
        _ => "low",
    }
}

/// The rows of tasks: open ones by what is due first, then what matters more, then as the server has them, each below the
/// one it is a part of; completed ones behind their fold, if there are any.
pub fn rows(tasks: &[Task], show: impl Fn(&Task) -> bool, unfolded: Option<bool>) -> Vec<Row> {
    let of = |closed: bool| -> Vec<usize> {
        (0..tasks.len()).filter(|&i| show(&tasks[i]) && tasks[i].is_closed() == closed).collect()
    };
    let mut open = of(false);
    let rank = |task: &Task| (due(task).is_none(), due(task), task.priority.filter(|p| *p > 0).unwrap_or(10));
    open.sort_by_key(|&i| rank(&tasks[i]));
    let mut out = below_each_other(tasks, &open);
    if let Some(unfolded) = unfolded {
        let mut done = of(true);
        // The one due last on top; what was never due keeps its place below.
        done.sort_by_key(|&i| std::cmp::Reverse(due(&tasks[i])));
        if !done.is_empty() {
            out.push(Row::Completed(done.len()));
        }
        if unfolded {
            out.extend(done.into_iter().map(|index| Row::Task { index, depth: 0 }));
        }
    }
    out
}

fn below_each_other(tasks: &[Task], shown: &[usize]) -> Vec<Row> {
    fn place(
        tasks: &[Task],
        shown: &[usize],
        index: usize,
        depth: usize,
        seen: &mut HashSet<usize>,
        out: &mut Vec<Row>,
    ) {
        if !seen.insert(index) {
            return;
        }
        out.push(Row::Task { index, depth });
        for &child in shown.iter().filter(|&&child| is_part(&tasks[child], &tasks[index])) {
            place(tasks, shown, child, depth + 1, seen, out);
        }
    }
    let (mut seen, mut out) = (HashSet::new(), Vec::new());
    for &index in shown {
        if !shown.iter().any(|&other| is_part(&tasks[index], &tasks[other])) {
            place(tasks, shown, index, 0, &mut seen, &mut out);
        }
    }
    // Tasks that name each other as parents are below none.
    for &index in shown {
        place(tasks, shown, index, 0, &mut seen, &mut out);
    }
    out
}

/// Whether a task lies right below another.
fn is_part(task: &Task, of: &Task) -> bool {
    task.parent().is_some_and(|parent| parent == of.uid)
        && task.account == of.account
        && task.whole_id() != of.whole_id()
}

/// The tasks below one, on every level, each once.
pub fn below<'a>(task: &'a Task, all: &'a [Task]) -> Vec<&'a Task> {
    let mut found: Vec<&Task> = Vec::new();
    let mut next = vec![task];
    while let Some(parent) = next.pop() {
        for child in all.iter().filter(|child| is_part(child, parent)) {
            if child.whole_id() != task.whole_id() && !found.iter().any(|known| known.whole_id() == child.whole_id()) {
                found.push(child);
                next.push(child);
            }
        }
    }
    found
}

/// What is ticked off with a task: what is open below it. An instance of one that repeats is ticked off alone – what is
/// below belongs to the whole –, and what repeats below another stays.
pub fn open_below<'a>(task: &'a Task, all: &'a [Task]) -> Vec<&'a Task> {
    if task.is_recurring() {
        return Vec::new();
    }
    below(task, all).into_iter().filter(|child| !child.is_closed() && !child.is_recurring()).collect()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn read(tasks: Value) -> Vec<Task> {
        serde_json::from_value(tasks).unwrap()
    }

    fn at(text: &str) -> DateTime {
        text.parse().unwrap()
    }

    fn part_of(uid: &str) -> Value {
        json!({ uid: { "relation": { "parent": true } } })
    }

    #[test]
    fn rows_in_order() {
        let tasks = read(json!([
            { "id": "0", "uid": "later", "due": "2026-12-30T10:00:00" },
            { "id": "1", "uid": "pack", "relatedTo": part_of("move") },
            { "id": "2", "uid": "whenever" },
            { "id": "3", "uid": "urgent", "priority": 1 },
            { "id": "4", "uid": "move", "due": "2026-12-24T00:00:00", "showWithoutTime": true },
            { "id": "5", "uid": "done", "progress": "completed" },
            { "id": "6", "uid": "tape", "relatedTo": part_of("pack") },
            // Each part of the other.
            { "id": "7", "uid": "hen", "relatedTo": part_of("egg") },
            { "id": "8", "uid": "egg", "relatedTo": part_of("hen") },
        ]));
        let shown = |rows: Vec<Row>| -> Vec<String> {
            let text = |row: &Row| match row {
                Row::Task { index, depth } => format!("{}{}", "-".repeat(*depth), tasks[*index].uid),
                Row::Completed(count) => format!("completed {count}"),
            };
            rows.iter().map(text).collect()
        };
        let folded = ["move", "-pack", "--tape", "later", "urgent", "whenever", "hen", "-egg", "completed 1"];
        assert_eq!(shown(rows(&tasks, |_| true, Some(false))), folded);
        assert_eq!(shown(rows(&tasks, |_| true, Some(true))).last().unwrap(), "done");
        // Without a fold nothing is said of them; what is part of one not shown stands alone.
        assert_eq!(shown(rows(&tasks, |task| ["pack", "done"].contains(&task.uid.as_str()), None)), ["pack"]);
        let uids = |found: Vec<&Task>| found.iter().map(|task| task.uid.clone()).collect::<Vec<_>>();
        assert_eq!(uids(open_below(&tasks[4], &tasks)), ["pack", "tape"]);
        assert_eq!(uids(below(&tasks[7], &tasks)), ["egg"]);
    }

    #[test]
    fn an_instance_is_ticked_off_alone() {
        let tasks = read(json!([
            { "id": "a_20261223T180000", "uid": "a", "baseTaskId": "a" },
            { "id": "b", "uid": "b", "relatedTo": part_of("a") },
        ]));
        assert!(open_below(&tasks[0], &tasks).is_empty());
        assert_eq!(below(&tasks[0], &tasks).len(), 1);
    }

    #[test]
    fn when_it_is_due() {
        let tasks = read(json!([
            { "id": "0", "due": "2026-12-23T18:00:00" },
            { "id": "1", "due": "2026-12-23T00:00:00", "showWithoutTime": true },
            { "id": "2", "due": "2026-12-22T00:00:00", "showWithoutTime": true },
            { "id": "3", "due": "2026-12-22T09:00:00", "progress": "completed" },
            { "id": "4", "due": "2026-12-24T09:00:00" },
            { "id": "5", "due": "2027-01-08T09:00:00" },
            { "id": "6" },
        ]));
        let now = at("2026-12-23T19:00");
        let overdue: Vec<bool> = tasks.iter().map(|task| is_overdue(task, now)).collect();
        assert_eq!(overdue, [true, false, true, false, false, false, false]);
        assert!(!is_overdue(&tasks[0], at("2026-12-23T17:00")));
        let today: Vec<bool> = tasks.iter().map(|task| is_for_today(task, now.date())).collect();
        assert_eq!(today, [true, true, true, false, false, false, false]);
        let text: Vec<Option<String>> = tasks.iter().map(|task| due_text(task, now.date())).collect();
        let text: Vec<&str> = text.iter().map(|text| text.as_deref().unwrap_or("–")).collect();
        let expected =
            ["Today 18:00", "Today", "Yesterday", "Yesterday 09:00", "Tomorrow 09:00", "Fri 08 Jan 2027 09:00", "–"];
        assert_eq!(text, expected);
    }

    #[test]
    fn lists_and_what_is_withheld() {
        let list = |name: &str, default: bool, shared: Option<&str>| TaskList {
            name: name.into(),
            is_default: default,
            shared: shared.map(str::to_owned),
            ..TaskList::default()
        };
        let mut lists = [
            list("Alpha", true, Some("Bob")),
            list("garden", false, None),
            list("Books", false, None),
            list("Tasks", true, None),
        ];
        order_lists(&mut lists);
        assert_eq!(lists.each_ref().map(list_name), ["Tasks", "Books", "garden", "Alpha (Bob)"]);
        let tasks = read(
            json!([{ "id": "0", "privacy": "private", "due": "2026-12-23T18:00:00" }, { "id": "1", "title": " " }]),
        );
        assert_eq!(title(&tasks[0], Some(&lists[3])), "Private task");
        assert_eq!(title(&tasks[0], Some(&lists[0])), "(no title)");
        assert!(!is_withheld(&tasks[1], Some(&lists[3])));
        assert_eq!([0, 2, 5, 7].map(priority_name), ["none", "high", "medium", "low"]);
    }
}
