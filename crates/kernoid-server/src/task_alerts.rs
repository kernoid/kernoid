// SPDX-License-Identifier: AGPL-3.0-or-later
//! Setting off the alerts of tasks (KPR 0004, 15). Each minute the worker takes what is due
//! (`kernoid_groupware::alerts`) and hands it on in the same transaction: a `TaskAlert` to the event streams and
//! WebSockets of the person, a job that sends it to their push subscriptions, and for the action `email` a notice, which
//! is a message to their own address (KPR 0019).

use std::collections::{BTreeMap, HashMap};

use kernoid_groupware::{AlertText, Groupware, TaskAlert};
use kernoid_jmap::TASK_ALERT;
use kernoid_platform::{
    jobs::{Queue, kernoid_jobs::NewJob},
    notify::{KERNOID, MAX_TITLE, NewContent, NewNotice, Notify, Texts},
};
use kernoid_store::feed;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{jmap::Callers, notify, web_push::WebPush};

/// The kind of the job that pushes one alert.
pub const PUSH_ALERT: &str = "kernoid.tasks.push_alert";

#[derive(Debug, thiserror::Error)]
pub enum AlertError {
    #[error(transparent)]
    Groupware(#[from] kernoid_groupware::GroupwareError),
    #[error("the account: {0}")]
    Account(#[from] kernoid_accounts::IdentityError),
    #[error("the database: {0}")]
    Database(#[from] sqlx::Error),
    #[error("the queue: {0}")]
    Queue(#[from] kernoid_platform::jobs::QueueError),
    #[error("the notice: {0}")]
    Notify(#[from] kernoid_platform::notify::NotifyError),
}

/// Sets off what is due.
#[derive(Clone, Debug)]
pub struct TaskAlerts {
    groupware: Groupware,
    queue: Queue,
    callers: Callers,
    /// Messages for the action `email`; without them there are none.
    notify: Option<Notify>,
    /// There are push subscriptions.
    push: bool,
}

impl TaskAlerts {
    pub fn new(groupware: Groupware, queue: Queue, callers: Callers, notify: Option<Notify>, push: bool) -> Self {
        Self { groupware, queue, callers, notify, push }
    }

    /// Looks at up to `limit` tasks whose alerts are due until `now`; how many it looked at.
    pub async fn set_off(&self, now: jiff::Timestamp, limit: i64) -> Result<usize, AlertError> {
        let mut due = self.groupware.due_alerts(now, limit).await?;
        // Whose account is without the service, or not active, is told nothing.
        let mut told: HashMap<Uuid, bool> = HashMap::new();
        for alert in std::mem::take(&mut due.alerts) {
            let is_told = match told.get(&alert.person) {
                Some(known) => *known,
                None => {
                    let has = self.callers.by_id(alert.person).await?.is_some_and(|caller| caller.calendars);
                    told.insert(alert.person, has);
                    has
                }
            };
            if !is_told {
                continue;
            }
            let message = alert.to_json();
            if !feed::tell(due.connection(), alert.person, &message).await? {
                tracing::warn!(task = %alert.task, "the alert of a task is too long for the event stream");
            }
            if self.push {
                let job = NewJob::new(PUSH_ALERT, json!({ "account": alert.person, "alert": message })).max_attempts(3);
                self.queue.add(due.connection(), job).await?;
            }
            if let (Some(notify), Some(text)) = (&self.notify, &alert.email) {
                match notify.send(due.connection(), notice(&alert, text)).await {
                    Ok(_) => {}
                    Err(error) if error.is_database() => return Err(error.into()),
                    // Too many today, say: the others are still told.
                    Err(error) => tracing::warn!(%error, task = %alert.task, "the message about a task"),
                }
            }
        }
        let tasks = due.tasks;
        due.commit().await?;
        Ok(tasks)
    }
}

/// Sends an alert to the push subscriptions of its person that want it: the job [`PUSH_ALERT`].
pub async fn push(web_push: &WebPush, payload: &Value) -> Result<(), AlertError> {
    let Some(account) = payload["account"].as_str().and_then(|id| id.parse().ok()) else { return Ok(()) };
    Ok(web_push.tell(account, TASK_ALERT, &payload["alert"], "high").await?)
}

fn notice(alert: &TaskAlert, text: &AlertText) -> NewNotice {
    let texts = ["en", "de", "pl"].map(|language| (language.to_owned(), texts(text, language)));
    NewNotice {
        recipient: alert.person.to_string(),
        program: KERNOID.to_owned(),
        kind: notify::TASK_ALERT.to_owned(),
        subject: format!("task:{}", alert.task),
        urgency: None,
        content: NewContent::Texts { texts: BTreeMap::from(texts), link: None },
        expires: None,
    }
}

fn texts(text: &AlertText, language: &str) -> Texts {
    let title = match (text.title.as_str(), language) {
        ("", "de") => "Erinnerung an eine Aufgabe".to_owned(),
        ("", "pl") => "Przypomnienie o zadaniu".to_owned(),
        ("", _) => "Reminder of a task".to_owned(),
        (title, "de") => format!("Erinnerung: {title}"),
        (title, "pl") => format!("Przypomnienie: {title}"),
        (title, _) => format!("Reminder: {title}"),
    };
    let when = text.when.as_ref().map(|(when, zone)| match (language, text.without_time) {
        ("de", false) => format!("{} Uhr ({zone})", when.strftime("%d.%m.%Y, %H:%M")),
        ("de", true) => when.strftime("%d.%m.%Y").to_string(),
        ("pl", false) => format!("{} ({zone})", when.strftime("%d.%m.%Y, %H:%M")),
        ("pl", true) => when.strftime("%d.%m.%Y").to_string(),
        (_, false) => format!("{} ({zone})", when.strftime("%-d %B %Y, %H:%M")),
        (_, true) => when.strftime("%-d %B %Y").to_string(),
    });
    let body = match (when, language) {
        (Some(when), "de") => format!("Die Aufgabe ist für {when}."),
        (Some(when), "pl") => format!("Zadanie na {when}."),
        (Some(when), _) => format!("The task is for {when}."),
        (None, "de") => "Du wolltest an diese Aufgabe erinnert werden.".to_owned(),
        (None, "pl") => "Poproszono o przypomnienie o tym zadaniu.".to_owned(),
        (None, _) => "You asked to be reminded of this task.".to_owned(),
    };
    Texts { title: notify::cut(title, MAX_TITLE), text: body, actions: Vec::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_says_which_task_and_when() {
        let when = Some((jiff::civil::date(2026, 10, 5).at(9, 0, 0, 0), "Europe/Berlin".to_owned()));
        let mut text = AlertText { title: "Paint".into(), when, without_time: false };
        let en = texts(&text, "en");
        assert_eq!(
            (en.title.as_str(), en.text.as_str()),
            ("Reminder: Paint", "The task is for 5 October 2026, 09:00 (Europe/Berlin).")
        );
        text.without_time = true;
        assert_eq!(texts(&text, "de").text, "Die Aufgabe ist für 05.10.2026.");
        assert_eq!(texts(&text, "pl").text, "Zadanie na 05.10.2026.");
        let bare = AlertText { title: "x".repeat(900), when: None, without_time: false };
        assert!(texts(&bare, "de").title.len() <= MAX_TITLE);
    }
}
