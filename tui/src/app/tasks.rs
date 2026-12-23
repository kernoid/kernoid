// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tasks: what is due today over all lists, each list, adding, ticking off, changing – state and keys. Those of
//! encrypted lists are read and written with the account's key, once it is unlocked.

use jiff::{ZonedDateTime, civil::Date};
use ratatui::{
    crossterm::event::{KeyCode, KeyEvent},
    widgets::ListState,
};
use serde_json::{Map, Value, json};

use kernoid_tui::{
    block,
    forms::TaskText,
    jmap::{
        self,
        e2e::Shut,
        push::TaskAlert,
        tasks::{self, Reminder, Task, TaskForm, TaskList, here, sealed},
    },
    tasks::{
        Row, below, due_text, is_for_today, is_withheld, list_name, open_below, order_lists, priority_name, rows, title,
    },
};

use super::{
    App, Edit, Tab, also_shut,
    dialogs::{Destroy, Popup, Prompt, Saving},
    select, step,
    text::today,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TasksFocus {
    Lists,
    #[default]
    Tasks,
}

#[derive(Debug, Default)]
pub struct TasksState {
    pub lists: Vec<TaskList>,
    /// The row chosen of the lists: the first is today's tasks over all of them.
    pub chosen: ListState,
    /// The tasks read: of the list chosen, or of all.
    pub tasks: Vec<Task>,
    pub rows: Vec<Row>,
    pub list: ListState,
    /// Whether the completed ones are shown.
    pub unfolded: bool,
    /// Why an encrypted list among those shown could not be read.
    pub shut: Option<Shut>,
    /// The day the rows were made for.
    day: Option<Date>,
    pub loaded: bool,
}

/// A task written in the editor.
#[derive(Debug, Clone)]
pub struct TaskEdit {
    pub text: TaskText,
    pub list: TaskList,
    /// The task that is changed – a whole one, or one instance; none: a new one.
    pub task: Option<Task>,
}

fn same(a: &TaskList, b: &TaskList) -> bool {
    a.id == b.id && a.account == b.account
}

/// `1 task`, `3 tasks`.
fn count(tasks: usize) -> String {
    if tasks == 1 { "1 task".into() } else { format!("{tasks} tasks") }
}

impl App {
    pub(super) fn load_tasks(&mut self) {
        self.tasks.loaded = true;
        let chosen = self.task_list().cloned();
        let Some(mut lists) = self.attempt(|app| block(tasks::lists(&app.client))) else { return };
        order_lists(&mut lists);
        if lists.iter().any(TaskList::is_encrypted) {
            self.load_keys();
        }
        let index = chosen.and_then(|chosen| lists.iter().position(|list| same(list, &chosen))).map_or(0, |i| i + 1);
        self.tasks.lists = lists;
        select(&mut self.tasks.chosen, self.tasks.lists.len() + 1, index);
        self.read_tasks();
    }

    /// The list shown; none: today's tasks.
    pub fn task_list(&self) -> Option<&TaskList> {
        self.tasks.chosen.selected()?.checked_sub(1).and_then(|index| self.tasks.lists.get(index))
    }

    /// Reads the tasks shown; the one selected stays so.
    pub(super) fn read_tasks(&mut self) {
        let shown = match self.task_list() {
            Some(list) => vec![list.clone()],
            None => self.tasks.lists.clone(),
        };
        let now = ZonedDateTime::now();
        let (mut found, mut shut) = (Vec::new(), None);
        for list in shown {
            if list.is_encrypted() {
                match self.attempt(|app| block(sealed::current(&app.client, &mut app.e2e, &list, &now))) {
                    Some(Ok(tasks)) => found.extend(tasks),
                    Some(Err(why)) => shut = also_shut(shut, why),
                    None => {}
                }
            } else if let Some(tasks) = self.attempt(|app| block(tasks::current(&app.client, &list, &now))) {
                found.extend(tasks);
            }
        }
        let selected = self.selected_task().map(|task| task.id.clone());
        self.tasks.tasks = found;
        self.tasks.shut = shut;
        self.arrange_tasks(selected);
    }

    fn arrange_tasks(&mut self, selected: Option<String>) {
        let day = today();
        self.tasks.day = Some(day);
        self.tasks.rows = match self.task_list() {
            Some(_) => rows(&self.tasks.tasks, |_| true, Some(self.tasks.unfolded)),
            None => rows(&self.tasks.tasks, |task| is_for_today(task, day), None),
        };
        let is_it = |row: &Row| match row {
            Row::Task { index, .. } => Some(&self.tasks.tasks[*index].id) == selected.as_ref(),
            Row::Completed(_) => false,
        };
        let index = self.tasks.rows.iter().position(is_it).or(self.tasks.list.selected()).unwrap_or(0);
        select(&mut self.tasks.list, self.tasks.rows.len(), index);
    }

    /// Another day began: what is due today is something else.
    pub fn check_day(&mut self) {
        if self.tasks.loaded && self.tasks.day.is_some_and(|day| day != today()) {
            if self.tab == Tab::Tasks { self.read_tasks() } else { self.tasks.loaded = false }
        }
    }

    pub fn selected_task(&self) -> Option<&Task> {
        match self.tasks.rows.get(self.tasks.list.selected()?)? {
            Row::Task { index, .. } => self.tasks.tasks.get(*index),
            Row::Completed(_) => None,
        }
    }

    pub fn list_of(&self, task: &Task) -> Option<&TaskList> {
        self.tasks.lists.iter().find(|list| list.account == task.account && task.task_list_ids.contains_key(&list.id))
    }

    /// The selected task with its list, if it may be changed; else says why not.
    fn task_to_change(&mut self) -> Option<(Task, TaskList)> {
        let task = self.selected_task()?.clone();
        let list = self.list_of(&task)?.clone();
        if !list.my_rights.may_write {
            self.fail("you may read this list, not change it");
            return None;
        }
        if is_withheld(&task, Some(&list)) {
            self.fail("whoever shares this list keeps this task private: you see when it is due, nothing else");
            return None;
        }
        Some((task, list))
    }

    /// Of these tasks those that can be changed together with others of `list`: what is encrypted lies apart.
    fn beside<'a>(&self, list: &TaskList, tasks: Vec<&'a Task>) -> Vec<&'a Task> {
        let beside = |task: &&Task| match self.list_of(task) {
            Some(own) if list.is_encrypted() => same(own, list),
            Some(own) => !own.is_encrypted() && !is_withheld(task, Some(own)),
            None => false,
        };
        tasks.into_iter().filter(beside).collect()
    }

    /// The list a new task goes to: the one shown, or the default one.
    fn list_for_new(&mut self) -> Option<TaskList> {
        let list = match self.task_list() {
            Some(list) => Some(list.clone()),
            None => self.tasks.lists.iter().find(|list| list.my_rights.may_write && !list.is_encrypted()).cloned(),
        };
        let writable = list.filter(|list| list.my_rights.may_write);
        if writable.is_none() {
            self.fail("you may read this list, not change it");
        }
        writable
    }

    /// A new task: among today's one is due today.
    fn blank_task(&self, title: &str) -> TaskForm {
        let mut form = TaskForm::new(title, here());
        if self.task_list().is_none() {
            form.due = Some(today().at(0, 0, 0, 0));
            form.all_day = true;
        }
        form
    }

    fn create_task(&mut self, list: &TaskList, properties: Map<String, Value>) -> jmap::Result<String> {
        if list.is_encrypted() {
            block(sealed::create(&self.client, &mut self.e2e, list, properties))
        } else {
            block(tasks::create(&self.client, list, properties))
        }
    }

    /// Adds a task of one line – below another one, given its uid.
    pub(super) fn add_task(&mut self, list: &TaskList, parent: Option<String>, title: &str) {
        let form = if parent.is_some() { TaskForm::new(title, here()) } else { self.blank_task(title) };
        let mut properties = form.properties();
        if let Some(parent) = parent {
            let relation = json!({ parent: { "@type": "Relation", "relation": { "parent": true } } });
            properties.insert("relatedTo".into(), relation);
        }
        if let Some(id) = self.attempt(|app| app.create_task(list, properties)) {
            self.info(format!("{title} added to {}", list_name(list)));
            self.read_tasks();
            self.arrange_tasks(Some(id));
        }
    }

    /// Ticks the selected task off, with what is open below it – or takes that back.
    fn tick_task(&mut self) {
        let Some((task, list)) = self.task_to_change() else { return };
        let done = !task.is_closed();
        let mut ids = vec![task.id.clone()];
        if done {
            let more = self.beside(&list, open_below(&task, &self.tasks.tasks));
            ids.extend(more.into_iter().map(|child| child.id.clone()));
        }
        let changed = self.attempt(|app| {
            if list.is_encrypted() {
                block(sealed::complete_all(&app.client, &mut app.e2e, &list, &ids, done))
            } else {
                block(tasks::complete_all(&app.client, &task.account, &ids, done))
            }
        });
        if changed.is_some() {
            let title = title(&task, Some(&list));
            self.info(match (done, ids.len()) {
                (false, _) => format!("{title} is open again"),
                (true, 1) => format!("{title} done"),
                (true, more) => format!("{title} done, and {} below it", count(more - 1)),
            });
            self.read_tasks();
        }
    }

    fn task_info(&mut self) {
        let Some(task) = self.selected_task().cloned() else { return };
        let list = self.list_of(&task).cloned();
        let withheld = is_withheld(&task, list.as_ref());
        let mut text = String::new();
        if let Some(due) = due_text(&task, today()) {
            text.push_str(&format!("Due: {due}\n"));
        }
        if let Some(list) = &list {
            let encrypted = if list.is_encrypted() { ", end-to-end encrypted" } else { "" };
            text.push_str(&format!("List: {}{encrypted}\n", list_name(list)));
        }
        if withheld {
            text.push_str(
                "\nWhoever shares this list keeps this task private: you see when it is due, nothing else.\n",
            );
        } else {
            if let Some(priority) = task.priority.filter(|priority| *priority > 0) {
                text.push_str(&format!("Priority: {}\n", priority_name(priority)));
            }
            let form = TaskForm::of(&task, here());
            if form.reminder != Reminder::None {
                text.push_str(&format!(
                    "Reminder: {}\n",
                    kernoid_tui::forms::reminder_text(form.reminder, form.all_day)
                ));
            }
            if task.is_recurring() {
                text.push_str("Repeats\n");
            }
            if task.is_private() {
                text.push_str(&format!("Privacy: {}\n", task.privacy.as_deref().unwrap_or_default()));
            }
            if task.is_closed() {
                text.push_str("Completed\n");
            }
            if !form.description.is_empty() {
                text.push_str(&format!("\n{}\n", form.description));
            }
            if list.is_some_and(|list| list.my_rights.may_write) {
                let one = if task.base_task_id.is_some() { "  E edit this one" } else { "" };
                text.push_str(&format!("\nSpace done/open  e edit{one}  s subtask  m move  D delete\n"));
            }
        }
        self.popup = Some(Popup::Info { title: title(&task, self.list_of(&task)), text });
    }

    fn new_task(&mut self) {
        let Some(list) = self.list_for_new() else { return };
        let text = TaskText {
            form: self.blank_task(""),
            privacy: keeps_privacy(&list).then(|| "public".into()),
            instance: false,
            reminds: !list.is_encrypted(),
        };
        self.edit = Some(Edit::Task(Box::new(TaskEdit { text, list, task: None })));
    }

    /// Opens the selected task in the editor: the whole of it, or – `instance` – one of a series alone.
    fn edit_task(&mut self, instance: bool) {
        let Some((task, list)) = self.task_to_change() else { return };
        if instance && task.base_task_id.is_none() {
            self.fail("not part of a series – change it with e");
            return;
        }
        let id = if instance { task.id.as_str() } else { task.whole_id() };
        let stored = self.attempt(|app| {
            if list.is_encrypted() {
                block(sealed::task(&app.client, &mut app.e2e, &list, id))
            } else {
                block(tasks::task(&app.client, &task.account, id))
            }
        });
        let Some(stored) = stored else { return };
        let Some(stored) = stored else { return self.fail("this task is gone") };
        let privacy = stored.privacy.clone().unwrap_or_else(|| "public".into());
        let text = TaskText {
            form: TaskForm::of(&stored, here()),
            privacy: keeps_privacy(&list).then_some(privacy),
            instance,
            reminds: !list.is_encrypted(),
        };
        self.edit = Some(Edit::Task(Box::new(TaskEdit { text, list, task: Some(stored) })));
    }

    /// The lists a task can be in, being in `list` now – a new one in any that may be written.
    fn lists_for(&self, list: &TaskList, new: bool) -> Vec<&TaskList> {
        let moves = |other: &&TaskList| {
            same(other, list) || other.my_rights.may_write && (new || !other.is_encrypted() && !list.is_encrypted())
        };
        self.tasks.lists.iter().filter(moves).collect()
    }

    pub(super) fn task_edit_text(&self, edit: &TaskEdit) -> String {
        let names: Vec<String> = self.lists_for(&edit.list, edit.task.is_none()).into_iter().map(list_name).collect();
        kernoid_tui::forms::render_task(&edit.text, &list_name(&edit.list), &names)
    }

    pub(super) fn task_edited(&mut self, edit: Box<TaskEdit>, text: Result<String, String>) {
        let parsed = text.and_then(|text| kernoid_tui::forms::parse_task(&text, &edit.text)).and_then(|(new, name)| {
            let name = name.trim();
            if name.is_empty() {
                return Ok((new, edit.list.clone()));
            }
            let named =
                |list: &&TaskList| list_name(list).eq_ignore_ascii_case(name) || list.name.eq_ignore_ascii_case(name);
            // Of two lists of one name the one it is in.
            if named(&&edit.list) {
                return Ok((new, edit.list.clone()));
            }
            let found = self.lists_for(&edit.list, edit.task.is_none()).into_iter().find(named).cloned();
            found.map(|list| (new, list)).ok_or_else(|| format!("no list {name} it could be in"))
        });
        let (new, list) = match parsed {
            Ok(parsed) => parsed,
            Err(error) => {
                self.popup = Some(Popup::Unsaved { edit: Edit::Task(edit), error });
                return;
            }
        };
        let changes = edit.task.as_ref().map_or(0, |task| new.form.loses(task));
        if changes > 0 {
            let ticks = edit.task.as_ref().map_or(0, |task| new.form.unticks(task));
            let saving = Saving::Task { edit, new: Box::new(new), list: Box::new(list) };
            self.popup = Some(Popup::Loses { saving, changes, ticks });
            return;
        }
        self.store_task(edit, new, &list);
    }

    /// Saves it, whatever single tasks of a series lose by that.
    pub(super) fn store_task(&mut self, edit: Box<TaskEdit>, new: TaskText, list: &TaskList) {
        match self.save_task(&edit, &new, list) {
            Ok((done, made)) => {
                self.info(done);
                self.read_tasks();
                if made.is_some() {
                    self.arrange_tasks(made);
                }
            }
            Err(error) => {
                // What was written stays, on top of the task as it was.
                let edit = Edit::Task(Box::new(TaskEdit { text: new, ..*edit }));
                self.popup = Some(Popup::Unsaved { edit, error });
            }
        }
    }

    /// What was done, and the id of a new task.
    fn save_task(
        &mut self,
        edit: &TaskEdit,
        new: &TaskText,
        list: &TaskList,
    ) -> Result<(String, Option<String>), String> {
        let form = &new.form;
        let private = new.privacy.as_deref().filter(|privacy| *privacy != "public");
        if private.is_some() && !keeps_privacy(list) {
            return Err(format!("only in a list of your own is a task kept private, and {} is none", list_name(list)));
        }
        if list.is_encrypted() && form.reminder != Reminder::None && edit.task.is_none() {
            return Err("no reminders from an encrypted list: kernoid cannot read when something in it is due".into());
        }
        let mut made = None;
        let mut done = match &edit.task {
            None => {
                let mut properties = form.properties();
                if let Some(privacy) = private {
                    properties.insert("privacy".into(), json!(privacy));
                }
                made = Some(self.create_task(list, properties).map_err(|error| error.to_string())?);
                format!("{} added to {}", form.title, list_name(list))
            }
            Some(task) => {
                let mut patch = form.patch(task);
                let was = task.privacy.as_deref().filter(|privacy| *privacy != "public");
                if new.privacy.is_some() && private != was {
                    patch["privacy"] = json!(private);
                }
                if let Some(changes) = patch.as_object().filter(|patch| !patch.is_empty()) {
                    if edit.list.is_encrypted() {
                        block(sealed::update(&self.client, &mut self.e2e, &edit.list, &task.id, changes))
                    } else {
                        block(tasks::update(&self.client, &task.account, &task.id, patch))
                    }
                    .map_err(|error| error.to_string())?;
                }
                if !same(list, &edit.list) {
                    self.put_into(task, list)
                        .map_err(|error| format!("changed, but not moved to {}: {error}", list_name(list)))?;
                }
                if new.instance { "this task of the series changed".into() } else { "task changed".into() }
            }
        };
        // Its reminders come only from lists subscribed to.
        let reminds = form.reminder != Reminder::None && form.reminder != edit.text.form.reminder;
        if reminds && list.shared.is_some() && !list.is_subscribed {
            block(tasks::update_list(&self.client, list, json!({ "isSubscribed": true })))
                .map_err(|error| format!("saved, but its reminder will not come: {error}"))?;
            if let Some(own) = self.tasks.lists.iter_mut().find(|own| same(own, list)) {
                own.is_subscribed = true;
            }
            done = format!("{done}; you now get the reminders of this list");
        }
        Ok((done, made))
    }

    /// Moves a task to another list, and all below it along.
    fn put_into(&mut self, task: &Task, list: &TaskList) -> jmap::Result<()> {
        let mut ids = vec![task.whole_id().to_owned()];
        let from = self.list_of(task).cloned();
        let along = below(task, &self.tasks.tasks);
        // Those already elsewhere stay there.
        let beside = |child: &&Task| from.as_ref().is_some_and(|from| child.task_list_ids.contains_key(&from.id));
        ids.extend(along.into_iter().filter(beside).map(|child| child.whole_id().to_owned()));
        block(tasks::move_to(&self.client, &task.account, &ids, list))
    }

    fn ask_task_list(&mut self) {
        let Some((task, list)) = self.task_to_change() else { return };
        if list.is_encrypted() {
            self.fail("the tasks of an encrypted list stay in it: they are encrypted to its key");
            return;
        }
        let lists: Vec<TaskList> =
            self.lists_for(&list, false).into_iter().filter(|other| !same(other, &list)).cloned().collect();
        if lists.is_empty() {
            self.fail("no other list you may write");
            return;
        }
        self.popup = Some(Popup::MoveTask { task: Box::new(task), lists, selected: 0 });
    }

    pub(super) fn move_task(&mut self, task: &Task, list: &TaskList) {
        if self.attempt(|app| app.put_into(task, list)).is_some() {
            self.info(format!("moved to {}", list_name(list)));
            self.read_tasks();
        }
    }

    fn ask_delete_task(&mut self) {
        let Some((task, list)) = self.task_to_change() else { return };
        let children = below(&task, &self.tasks.tasks);
        let mut ids = vec![task.whole_id().to_owned()];
        ids.extend(self.beside(&list, children).into_iter().map(|child| child.whole_id().to_owned()));
        let title = title(&task, Some(&list));
        let more = match ids.len() - 1 {
            0 => String::new(),
            more => format!(" and the {} below it", count(more)),
        };
        let instance = task.base_task_id.is_some().then(|| task.id.clone());
        let text = match &instance {
            Some(_) => format!("Delete “{title}”: only this task (o), the whole series{more} (y), or not (n)?"),
            None => format!("Delete “{title}”{more}? (y/n)"),
        };
        self.popup = Some(Popup::Confirm { what: Destroy::Tasks { list: Box::new(list), ids, title, instance }, text });
    }

    pub(super) fn delete_tasks(&mut self, list: &TaskList, ids: &[String], done: String) {
        let gone = self.attempt(|app| {
            if list.is_encrypted() {
                block(sealed::destroy_all(&app.client, &mut app.e2e, list, ids))
            } else {
                block(tasks::destroy_all(&app.client, &list.account, ids))
            }
        });
        if gone.is_some() {
            self.info(done);
            self.read_tasks();
        }
    }

    /// Makes a list, and shows it.
    pub(super) fn add_task_list(&mut self, name: &str, encrypted: bool) {
        let made = self.attempt(|app| {
            if encrypted {
                block(sealed::create_list(&app.client, &mut app.e2e, name, None))
            } else {
                block(tasks::create_list(&app.client, name, None))
            }
        });
        if let Some(id) = made {
            self.info(format!("{name} made"));
            self.load_tasks();
            if let Some(index) = self.tasks.lists.iter().position(|list| list.id == id) {
                self.choose_task_list(index + 1);
            }
        }
    }

    pub(super) fn rename_task_list(&mut self, list: &TaskList, name: &str) {
        let patch = json!({ "name": name });
        if self.attempt(|app| block(tasks::update_list(&app.client, list, patch))).is_some() {
            self.info(format!("{} is {name} now", list.name));
            self.load_tasks();
        }
    }

    fn ask_delete_task_list(&mut self) {
        let Some(list) = self.task_list().cloned() else { return };
        if !list.my_rights.may_delete {
            self.fail("this list is not yours to delete");
            return;
        }
        let counted = self.attempt(|app| {
            if list.is_encrypted() {
                block(sealed::count(&app.client, &list))
            } else {
                block(tasks::tasks(&app.client, &list)).map(|tasks| tasks.len())
            }
        });
        let Some(tasks) = counted else { return };
        let more = match tasks {
            0 => String::new(),
            1 => " and the one task in it".to_owned(),
            more => format!(" and the {more} tasks in it"),
        };
        let text = format!("Delete the task list “{}”{more}? (y/n)", list.name);
        self.popup = Some(Popup::Confirm { what: Destroy::TaskList { list: Box::new(list), tasks }, text });
    }

    pub(super) fn delete_task_list(&mut self, list: &TaskList, tasks: usize) {
        // Without the tasks if none were there when asked: one added meanwhile is not lost.
        if self.attempt(|app| block(tasks::destroy_list(&app.client, list, tasks > 0))).is_some() {
            self.info(format!("{} deleted", list.name));
            select(&mut self.tasks.chosen, self.tasks.lists.len() + 1, 0);
            self.load_tasks();
        }
    }

    /// Shows a row of the lists: today's tasks, or a list's.
    pub(super) fn choose_task_list(&mut self, index: usize) {
        select(&mut self.tasks.chosen, self.tasks.lists.len() + 1, index);
        self.tasks.unfolded = false;
        self.tasks.list.select(None);
        self.read_tasks();
    }

    /// A reminder is due now: says so in the status line.
    pub(super) fn remind(&mut self, alert: &TaskAlert) {
        // One that is gone or ticked off meanwhile reminds of nothing.
        let Ok(Some(task)) = block(tasks::task(&self.client, &alert.account_id, &alert.id())) else { return };
        if task.is_closed() {
            return;
        }
        let when = due_text(&task, today()).map(|due| format!(" – {due}")).unwrap_or_default();
        self.info(format!("Reminder: {}{when}", task.title.as_deref().unwrap_or("(no title)")));
    }

    fn toggle_completed(&mut self) {
        if self.task_list().is_none() {
            self.info("only what is still to do is here – a list shows what is completed too");
            return;
        }
        self.tasks.unfolded = !self.tasks.unfolded;
        let selected = self.selected_task().map(|task| task.id.clone());
        self.arrange_tasks(selected);
    }

    pub(super) fn tasks_key(&mut self, key: KeyEvent) {
        let delta = match key.code {
            KeyCode::Up | KeyCode::Char('k') => -1,
            KeyCode::Down | KeyCode::Char('j') => 1,
            KeyCode::PageUp => -20,
            KeyCode::PageDown => 20,
            _ => 0,
        };
        match (self.tasks_focus, key.code) {
            (_, KeyCode::Char('K')) => self.toggle_lock(),
            (_, KeyCode::Char('a')) => {
                let Some(list) = self.list_for_new() else { return };
                let label = format!("Add a task to {}", list_name(&list));
                self.prompt(Prompt::AddTask { list: Box::new(list), parent: None }, &label, String::new());
            }
            (TasksFocus::Lists, _) if delta != 0 => {
                let was = self.tasks.chosen.selected();
                step(&mut self.tasks.chosen, self.tasks.lists.len() + 1, delta);
                if let Some(index) = self.tasks.chosen.selected().filter(|index| Some(*index) != was) {
                    self.choose_task_list(index);
                }
            }
            (TasksFocus::Lists, KeyCode::Enter | KeyCode::Right | KeyCode::Char('l')) => {
                self.tasks_focus = TasksFocus::Tasks
            }
            (TasksFocus::Lists, KeyCode::Char('n')) => {
                self.prompt(Prompt::NewTaskList { encrypted: false }, "New task list", String::new())
            }
            (TasksFocus::Lists, KeyCode::Char('N')) => {
                if self.may_encrypt("lists") {
                    let label = "New end-to-end encrypted task list (its name is not encrypted)";
                    self.prompt(Prompt::NewTaskList { encrypted: true }, label, String::new());
                }
            }
            (TasksFocus::Lists, KeyCode::Char('R')) => {
                let Some(list) = self.task_list().cloned() else { return };
                let name = list.name.clone();
                self.prompt(Prompt::RenameTaskList(Box::new(list)), "Name of the task list", name);
            }
            (TasksFocus::Lists, KeyCode::Char('D') | KeyCode::Delete) => self.ask_delete_task_list(),
            (TasksFocus::Tasks, _) if delta != 0 => step(&mut self.tasks.list, self.tasks.rows.len(), delta),
            (TasksFocus::Tasks, KeyCode::Left | KeyCode::Char('h') | KeyCode::Esc) => {
                self.tasks_focus = TasksFocus::Lists
            }
            (_, KeyCode::Char('z')) => self.toggle_completed(),
            (TasksFocus::Tasks, KeyCode::Enter | KeyCode::Right | KeyCode::Char('l')) => {
                let row = self.tasks.list.selected().and_then(|index| self.tasks.rows.get(index));
                if matches!(row, Some(Row::Completed(_))) { self.toggle_completed() } else { self.task_info() }
            }
            (TasksFocus::Tasks, KeyCode::Char(' ' | 'x')) => self.tick_task(),
            (TasksFocus::Tasks, KeyCode::Char('n')) => self.new_task(),
            (TasksFocus::Tasks, KeyCode::Char('e')) => self.edit_task(false),
            (TasksFocus::Tasks, KeyCode::Char('E')) => self.edit_task(true),
            (TasksFocus::Tasks, KeyCode::Char('s')) => {
                let Some((task, list)) = self.task_to_change() else { return };
                let label = format!("Add a subtask to {}", title(&task, Some(&list)));
                self.prompt(Prompt::AddTask { list: Box::new(list), parent: Some(task.uid) }, &label, String::new());
            }
            (TasksFocus::Tasks, KeyCode::Char('m')) => self.ask_task_list(),
            (TasksFocus::Tasks, KeyCode::Char('D') | KeyCode::Delete) => self.ask_delete_task(),
            _ => {}
        }
    }
}

/// Whether its owner says here what others see of a task: in a list of one's own that the server can read.
fn keeps_privacy(list: &TaskList) -> bool {
    list.shared.is_none() && !list.is_encrypted()
}
