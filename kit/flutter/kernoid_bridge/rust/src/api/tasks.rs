// SPDX-License-Identifier: MIT
//! Tasks for Dart (KPR 0004, 10 to 21): the task lists an account reaches and their tasks as a person at this device
//! sees them – times by the device's clock, a task that repeats as the one instance that counts. The rules are the
//! SDK's (`kernoid_client::tasks`). Tasks of encrypted lists (KPR 0006, 7) are read and written here, with the account's
//! key unlocked; the calls are the same.

use jiff::{SignedDuration, ZonedDateTime, civil::DateTime};
use kernoid_client::{
    self as client, Client, TASKS,
    tasks::{self, Reminder, TaskForm, sealed},
};

use super::kernoid::{Kernoid, KernoidError, Shut, run};
use crate::sealed::list_of;

/// A task list the account reaches: its own or one shared with it.
#[derive(Debug, Clone)]
pub struct TaskList {
    pub id: String,
    pub account_id: String,
    pub name: String,
    /// CSS colour, if the list has one.
    pub color: Option<String>,
    /// Where a new task goes when nothing else says so: one of the account's own.
    pub is_default: bool,
    /// Tasks can be made and changed in it.
    pub writable: bool,
    /// The list itself can be deleted – by its owner alone.
    pub deletable: bool,
    /// The owner's name, for a list shared with the account.
    pub shared_by: Option<String>,
    /// End-to-end encrypted: kernoid reminds of nothing in it, and its tasks stay in it.
    pub encrypted: bool,
    /// Why its tasks cannot be read here, for an encrypted list; none if they can.
    pub shut: Option<Shut>,
    /// Reminders set in it come; of a list shared with the account only once it subscribes – [`Kernoid::create_task`]
    /// and [`Kernoid::change_task`] do that with the first reminder.
    pub subscribed: bool,
}

/// A task as it is shown. Of a task that repeats, the instance that counts now.
#[derive(Debug, Clone)]
pub struct Task {
    /// What ticking off and changes for this one alone go to.
    pub id: String,
    /// The task as a whole; differs from `id` for an instance of one that repeats.
    pub whole_id: String,
    pub account_id: String,
    pub list_id: String,
    pub uid: String,
    /// The uid of the task this one is a subtask of.
    pub parent_uid: Option<String>,
    pub title: String,
    pub description: Option<String>,
    /// `YYYY-MM-DDTHH:MM:SS` by the clock of this device; with `all_day` the day, at midnight.
    pub due: Option<String>,
    pub all_day: bool,
    /// 1 to 4 high, 5 medium, 6 to 9 low, 0 not said.
    pub priority: u8,
    /// The account is reminded of it.
    pub reminder: bool,
    pub recurring: bool,
    /// Nothing is left to do: completed, failed or cancelled.
    pub closed: bool,
    /// Somebody else's private task: one is told when it is, no more, and cannot change it.
    pub private: bool,
}

/// A task as the user writes it.
#[derive(Debug, Clone)]
pub struct TaskDraft {
    pub title: String,
    pub description: String,
    /// `YYYY-MM-DDTHH:MM:SS` by the clock of this device.
    pub due: Option<String>,
    pub all_day: bool,
    pub priority: u8,
    /// So many minutes before the due time – of an all-day task before its day begins, after it below zero.
    pub reminder_minutes: Option<i32>,
    /// Another reminder, set by another program: it stays while this is true.
    pub reminder_other: bool,
    /// `daily`, `weekly`, `monthly`, `yearly` or none.
    pub repeat: Option<String>,
}

/// What single tasks of a series lose when it is saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskLosses {
    /// How many were changed, ticked off, removed or added one by one for nothing.
    pub changes: u32,
    /// How many ticked off are to do again: they move to a time to come.
    pub ticks: u32,
}

/// Whether an account is another person's, who shares lists.
fn is_shared(client: &Client, account_id: &str) -> bool {
    client.session.accounts_with(TASKS).iter().any(|(id, account)| *id == account_id && !account.is_personal)
}

fn shown(task: tasks::Task, shared: bool) -> Task {
    Task {
        private: shared && task.is_private(),
        whole_id: task.whole_id().to_owned(),
        parent_uid: task.parent().map(str::to_owned),
        due: task.due_in(&tasks::here()).map(tasks::local),
        reminder: task.use_default_alerts == Some(true)
            || task.alerts.as_ref().is_some_and(|alerts| !alerts.is_empty()),
        recurring: task.is_recurring(),
        closed: task.is_closed(),
        list_id: task.task_list_ids.keys().next().cloned().unwrap_or_default(),
        account_id: task.account,
        id: task.id,
        uid: task.uid,
        title: task.title.unwrap_or_default(),
        description: task.description.filter(|text| !text.trim().is_empty()),
        all_day: task.show_without_time,
        priority: task.priority.unwrap_or_default(),
    }
}

fn draft(form: TaskForm) -> TaskDraft {
    TaskDraft {
        title: form.title,
        description: form.description,
        due: form.due.map(tasks::local),
        all_day: form.all_day,
        priority: form.priority,
        reminder_minutes: match form.reminder {
            Reminder::Before(before) => i32::try_from(before.as_mins()).ok(),
            _ => None,
        },
        reminder_other: form.reminder == Reminder::Other,
        repeat: form.repeat,
    }
}

fn form(draft: TaskDraft) -> client::Result<TaskForm> {
    let due = match draft.due.as_deref() {
        Some(text) => Some(
            DateTime::strptime("%Y-%m-%dT%H:%M:%S", text)
                .map_err(|_| client::Error::Protocol(format!("not a time: {text}")))?,
        ),
        None => None,
    };
    let repeat = draft.repeat.filter(|repeat| !repeat.is_empty());
    Ok(TaskForm {
        title: draft.title.trim().to_owned(),
        description: draft.description,
        due,
        all_day: draft.all_day && due.is_some(),
        time_zone: tasks::here(),
        priority: draft.priority,
        reminder: match draft.reminder_minutes {
            Some(minutes) => Reminder::Before(SignedDuration::from_mins(minutes.into())),
            None if draft.reminder_other => Reminder::Other,
            None => Reminder::None,
        },
        repeat,
    })
}

/// Subscribes to a list of somebody else, without which a reminder set in it does not come.
async fn subscribe(client: &Client, account_id: &str, list_id: &str) -> client::Result<()> {
    if !is_shared(client, account_id) {
        return Ok(());
    }
    let list = tasks::lists(client).await?.into_iter().find(|list| list.account == account_id && list.id == list_id);
    match list {
        Some(list) if !list.is_subscribed => {
            tasks::update_list(client, &list, serde_json::json!({ "isSubscribed": true })).await
        }
        _ => Ok(()),
    }
}

fn gone() -> client::Error {
    client::Error::Protocol("the task is gone".into())
}

impl Kernoid {
    /// The task lists of every account with tasks – the own ones first, the default list foremost.
    pub async fn task_lists(&self) -> Result<Vec<TaskList>, KernoidError> {
        let this = self.here();
        let mut lists = run(async move {
            let mut out = Vec::new();
            for list in tasks::lists(&this.client).await? {
                this.sealed.lock().unwrap().collection(&list.account, &list.id, list.is_encrypted());
                let shut = if list.is_encrypted() {
                    sealed::shut(&this.client, &mut *this.e2e.lock().await, &list).await?.map(Shut::from)
                } else {
                    None
                };
                out.push((list, shut));
            }
            Ok(out)
        })
        .await?;
        lists.sort_by_key(|(list, _)| (list.shared.clone(), !list.is_default));
        Ok(lists
            .into_iter()
            .map(|(list, shut)| TaskList {
                encrypted: list.is_encrypted(),
                subscribed: list.is_subscribed,
                writable: list.my_rights.may_write && shut.is_none(),
                shut,
                deletable: list.my_rights.may_delete,
                id: list.id,
                account_id: list.account,
                name: list.name,
                color: list.color,
                is_default: list.is_default,
                shared_by: list.shared,
            })
            .collect())
    }

    /// Makes a task list among the account's own; its id. An `encrypted` one needs the account's key unlocked.
    pub async fn create_task_list(&self, name: String, encrypted: bool) -> Result<String, KernoidError> {
        let this = self.here();
        run(async move {
            if encrypted {
                sealed::create_list(&this.client, &mut *this.e2e.lock().await, name.trim(), None).await
            } else {
                tasks::create_list(&this.client, name.trim(), None).await
            }
        })
        .await
    }

    /// Renames a list; of one shared with the account, how the account sees it – its owner's name stays.
    pub async fn rename_task_list(
        &self,
        account_id: String,
        list_id: String,
        name: String,
    ) -> Result<(), KernoidError> {
        let client = self.client.clone();
        let patch = serde_json::json!({ "name": name.trim() });
        run(async move { tasks::update_list(&client, &list_of(account_id, list_id), patch).await }).await
    }

    /// How many tasks a list holds, done ones included, one that repeats once – to say before it is deleted.
    pub async fn count_tasks(&self, account_id: String, list_id: String) -> Result<u32, KernoidError> {
        let this = self.here();
        let found = run(async move {
            if this.is_sealed_list(&account_id, &list_id).await? {
                return sealed::count(&this.client, &list_of(account_id, list_id)).await;
            }
            Ok(tasks::tasks(&this.client, &list_of(account_id, list_id)).await?.len())
        });
        Ok(u32::try_from(found.await?).unwrap_or(u32::MAX))
    }

    /// Deletes a list – with the tasks in it if `with_tasks`, else only an empty one.
    pub async fn delete_task_list(
        &self,
        account_id: String,
        list_id: String,
        with_tasks: bool,
    ) -> Result<(), KernoidError> {
        let client = self.client.clone();
        run(async move { tasks::destroy_list(&client, &list_of(account_id, list_id), with_tasks).await }).await
    }

    /// The tasks of a list, open and done; of one that repeats the instance to do – the last that has come if it is
    /// open, else the next open one – and the one done last.
    pub async fn tasks(&self, account_id: String, list_id: String) -> Result<Vec<Task>, KernoidError> {
        let this = self.here();
        run(async move {
            let now = ZonedDateTime::now().with_time_zone(tasks::here());
            if this.is_sealed_list(&account_id, &list_id).await? {
                let list = list_of(account_id, list_id);
                let found = sealed::current(&this.client, &mut *this.e2e.lock().await, &list, &now).await??;
                let mut known = this.sealed.lock().unwrap();
                for task in &found {
                    known.entry(&list.account, &task.id, &list.id);
                }
                // Whoever has the list's key reads all of it: nothing in it is private to its members.
                return Ok(found.into_iter().map(|task| shown(task, false)).collect());
            }
            let shared = is_shared(&this.client, &account_id);
            let found = tasks::current(&this.client, &list_of(account_id, list_id), &now).await?;
            Ok(found.into_iter().map(|task| shown(task, shared)).collect())
        })
        .await
    }

    /// One task, or one instance of a task that repeats; none if it is gone.
    pub async fn task(&self, account_id: String, id: String) -> Result<Option<Task>, KernoidError> {
        let this = self.here();
        run(async move {
            let shared = is_shared(&this.client, &account_id) && this.sealed_list_of(&account_id, &id).is_none();
            Ok(this.one_task(&account_id, &id).await?.map(|task| shown(task, shared)))
        })
        .await
    }

    /// Ticks tasks of one account off at once – one with its subtasks –, or takes that back; with the id of an instance
    /// only this one.
    pub async fn complete_tasks(&self, account_id: String, ids: Vec<String>, done: bool) -> Result<(), KernoidError> {
        let this = self.here();
        run(async move {
            for (list, ids) in this.by_list(&account_id, ids) {
                match list {
                    Some(list) => {
                        sealed::complete_all(&this.client, &mut *this.e2e.lock().await, &list, &ids, done).await?;
                    }
                    None => tasks::complete_all(&this.client, &account_id, &ids, done).await?,
                }
            }
            Ok(())
        })
        .await
    }

    /// A task as a draft, to change it – with the id of an instance this one, without how it repeats.
    pub async fn task_draft(&self, account_id: String, id: String) -> Result<TaskDraft, KernoidError> {
        let this = self.here();
        run(async move {
            let task = this.one_task(&account_id, &id).await?.ok_or_else(gone)?;
            Ok(draft(TaskForm::of(&task, tasks::here())))
        })
        .await
    }

    /// Makes a task in a list, as a subtask of the one with the uid `parent_uid` if given; its id. In an encrypted list a
    /// reminder is not kept: it would never come.
    pub async fn create_task(
        &self,
        account_id: String,
        list_id: String,
        parent_uid: Option<String>,
        draft: TaskDraft,
    ) -> Result<String, KernoidError> {
        let this = self.here();
        run(async move {
            let client = &this.client;
            let encrypted = this.is_sealed_list(&account_id, &list_id).await?;
            if draft.reminder_minutes.is_some() && !encrypted {
                subscribe(client, &account_id, &list_id).await?;
            }
            let mut task = form(draft)?.properties();
            if let Some(parent) = parent_uid {
                task.insert("relatedTo".into(), serde_json::json!({ parent: { "relation": { "parent": true } } }));
            }
            let list = list_of(account_id, list_id);
            if encrypted {
                task.remove("alerts");
                let id = sealed::create(client, &mut *this.e2e.lock().await, &list, task).await?;
                this.sealed.lock().unwrap().entry(&list.account, &id, &list.id);
                return Ok(id);
            }
            tasks::create(client, &list, task).await
        })
        .await
    }

    /// What single tasks of a series lose when [`Self::change_task`] saves it like this; to ask before.
    pub async fn task_loses(
        &self,
        account_id: String,
        id: String,
        draft: TaskDraft,
    ) -> Result<TaskLosses, KernoidError> {
        let this = self.here();
        run(async move {
            let task = this.one_task(&account_id, &id).await?.ok_or_else(gone)?;
            let form = form(draft)?;
            let count = |count: usize| u32::try_from(count).unwrap_or(u32::MAX);
            Ok(TaskLosses { changes: count(form.loses(&task)), ticks: count(form.unticks(&task)) })
        })
        .await
    }

    /// Changes a task, or with the id of an instance this one alone. Only what differs from the task as it is now is
    /// written.
    pub async fn change_task(&self, account_id: String, id: String, draft: TaskDraft) -> Result<(), KernoidError> {
        let this = self.here();
        run(async move {
            let client = &this.client;
            let task = this.one_task(&account_id, &id).await?.ok_or_else(gone)?;
            let encrypted = this.sealed_list_of(&account_id, &id);
            if let (Some(_), Some(list), None) = (draft.reminder_minutes, task.task_list_ids.keys().next(), &encrypted)
            {
                subscribe(client, &account_id, list).await?;
            }
            let mut patch = form(draft)?.patch(&task);
            if let (Some(patch), Some(_)) = (patch.as_object_mut(), &encrypted) {
                // As in `create_task`; one that goes with the due time still goes.
                patch.retain(|name, value| name != "alerts" || value.is_null());
            }
            match (patch.as_object(), encrypted) {
                (Some(patch), _) if patch.is_empty() => Ok(()),
                (Some(patch), Some(list)) => {
                    sealed::update(client, &mut *this.e2e.lock().await, &list, &id, patch).await
                }
                _ => tasks::update(client, &account_id, &id, patch).await,
            }
        })
        .await
    }

    /// Moves tasks – as wholes, not instances – to another list, also one of another account; not from or to an encrypted
    /// list.
    pub async fn move_tasks(
        &self,
        account_id: String,
        ids: Vec<String>,
        to_account_id: String,
        to_list_id: String,
    ) -> Result<(), KernoidError> {
        let this = self.here();
        run(async move {
            if this.is_sealed_list(&to_account_id, &to_list_id).await?
                || ids.iter().any(|id| this.sealed_list_of(&account_id, id).is_some())
            {
                return Err(client::Error::E2e("tasks do not move from or to an encrypted list".into()));
            }
            tasks::move_to(&this.client, &account_id, &ids, &list_of(to_account_id, to_list_id)).await
        })
        .await
    }

    /// Deletes tasks; with the id of an instance it alone is left out.
    pub async fn delete_tasks(&self, account_id: String, ids: Vec<String>) -> Result<(), KernoidError> {
        let this = self.here();
        run(async move {
            for (list, ids) in this.by_list(&account_id, ids) {
                match list {
                    Some(list) => sealed::destroy_all(&this.client, &mut *this.e2e.lock().await, &list, &ids).await?,
                    None => tasks::destroy_all(&this.client, &account_id, &ids).await?,
                }
            }
            Ok(())
        })
        .await
    }
}
