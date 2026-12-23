// SPDX-License-Identifier: MIT
//! The inbox of notices from kernoid and from programs built on it (KPR 0019), and how one hears of each kind besides.
//! Sealed notices are for the program that opens them: they are left out here, and not counted.

use std::collections::BTreeSet;

use kernoid_client::{Client, Error, notifications as inbox};
use serde_json::{Value, json};

use super::kernoid::{Kernoid, KernoidError, run};

/// More unread notices than this are not counted.
const COUNTED: u64 = 100;

/// A notice in the inbox.
#[derive(Debug, Clone)]
pub struct Notice {
    pub id: String,
    /// `kernoid`, or the id of a program's project.
    pub program: String,
    pub kind: String,
    /// What it is about, `type:id` – `task:…`, `link:…`.
    pub subject: String,
    pub title: String,
    pub text: Option<String>,
    pub link: Option<String>,
    pub actions: Vec<NoticeAction>,
    /// RFC 3339.
    pub created: String,
    pub read: bool,
}

/// Something a notice offers to do, at a link.
#[derive(Debug, Clone)]
pub struct NoticeAction {
    pub label: String,
    pub link: String,
}

/// The newest notices.
#[derive(Debug, Clone)]
pub struct NoticePage {
    pub notices: Vec<Notice>,
    /// There are older ones.
    pub more: bool,
}

/// A kind of notice, and how the account hears of it besides the inbox.
#[derive(Debug, Clone)]
pub struct NoticeKind {
    pub program: String,
    /// The program's name as people read it.
    pub program_name: String,
    pub name: String,
    /// What people choose it by, in the language asked for or another; none from a server older than 0.10.
    pub title: Option<String>,
    /// The account chose for itself; otherwise the kind's default shows, which the tenant may have set differently.
    pub own: bool,
    pub choice: NoticeChoice,
    /// About the account's security: the email always comes.
    pub security: bool,
}

/// How one hears of a kind of notice besides the inbox.
#[derive(Debug, Clone)]
pub struct NoticeChoice {
    /// On the devices that asked for it.
    pub push: bool,
    pub mail: bool,
    /// When emails come: `now`, or collected `hourly`, `daily` or `weekly`.
    pub every: String,
}

/// A setting with a choice made in it: quiet hours, the time zone and the time of day of a collection stay.
fn chosen(setting: Option<Value>, choice: &NoticeChoice, zone: Option<&str>) -> Value {
    let mut setting = setting.filter(Value::is_object).unwrap_or_else(|| json!({}));
    let channels: Vec<&str> =
        [("push", choice.push), ("mail", choice.mail)].into_iter().filter_map(|(c, on)| on.then_some(c)).collect();
    setting["channels"] = json!(channels);
    let every = setting.get("delivery").and_then(|delivery| delivery["every"].as_str());
    if every != Some(choice.every.as_str()) {
        setting["delivery"] = match choice.every.as_str() {
            "daily" => json!({ "every": "daily", "at": "08:00:00" }),
            "weekly" => json!({ "every": "weekly", "day": "monday", "at": "08:00:00" }),
            every => json!({ "every": every }),
        };
        if let (Some(zone), true) = (zone, setting.get("timeZone").is_none_or(Value::is_null)) {
            setting["timeZone"] = json!(zone);
        }
    }
    setting
}

async fn own_setting(client: &Client, program: &str, kind: &str) -> Result<Option<Value>, Error> {
    let own = inbox::preferences(client).await?;
    Ok(own.into_iter().find(|p| p.program == program && p.kind == kind).map(|p| p.setting))
}

impl Kernoid {
    /// The newest notices, up to `limit`.
    pub async fn notices(&self, limit: u32) -> Result<NoticePage, KernoidError> {
        let client = self.client.clone();
        run(async move {
            let page = inbox::inbox(&client, false, false, 0, limit.into()).await?;
            let more = page.total > u64::from(limit);
            let open = page.notifications.into_iter().filter(|notice| notice.sealed.is_none());
            let notices = open.map(|notice| Notice {
                id: notice.id,
                program: notice.program,
                kind: notice.kind,
                subject: notice.subject,
                title: notice.title.unwrap_or_default(),
                text: notice.text.filter(|text| !text.trim().is_empty()),
                link: notice.link,
                actions: notice.actions.into_iter().map(|a| NoticeAction { label: a.label, link: a.link }).collect(),
                created: notice.created,
                read: notice.is_read,
            });
            Ok(NoticePage { notices: notices.collect(), more })
        })
        .await
    }

    /// How many notices are unread; 100 stands for that many or more.
    pub async fn unread_notices(&self) -> Result<u32, KernoidError> {
        let client = self.client.clone();
        run(async move {
            let page = inbox::inbox(&client, true, false, 0, COUNTED).await?;
            // Of more than a hundred some may be sealed; that there are many stays true.
            if page.total > COUNTED {
                return Ok(COUNTED as u32);
            }
            Ok(page.notifications.iter().filter(|notice| notice.sealed.is_none()).count() as u32)
        })
        .await
    }

    /// Marks notices read or unread.
    pub async fn mark_notices(&self, ids: Vec<String>, read: bool) -> Result<(), KernoidError> {
        let client = self.client.clone();
        run(async move {
            let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
            inbox::mark(&client, &ids, Some(read), None).await
        })
        .await
    }

    /// Marks every notice read that can be read here.
    pub async fn mark_all_notices_read(&self) -> Result<(), KernoidError> {
        let client = self.client.clone();
        run(async move {
            // The sealed ones stay unread, and before those that follow.
            let mut sealed = 0;
            loop {
                let page = inbox::inbox(&client, true, false, sealed, COUNTED).await?;
                let open: Vec<&str> =
                    page.notifications.iter().filter(|n| n.sealed.is_none()).map(|n| n.id.as_str()).collect();
                if page.notifications.is_empty() {
                    return Ok(());
                }
                sealed += (page.notifications.len() - open.len()) as u64;
                if !open.is_empty() {
                    inbox::mark(&client, &open, Some(true), None).await?;
                }
            }
        })
        .await
    }

    /// Deletes notices from the inbox.
    pub async fn delete_notices(&self, ids: Vec<String>) -> Result<(), KernoidError> {
        let client = self.client.clone();
        run(async move {
            let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
            inbox::remove(&client, &ids).await
        })
        .await
    }

    /// The kinds of notices, titled in `language` (`de`, `de-AT`), and what the account chose for each. Only with a login of OpenID Connect
    /// ([`Kernoid::settings_available`]).
    pub async fn notice_kinds(&self, language: String) -> Result<Vec<NoticeKind>, KernoidError> {
        let client = self.client.clone();
        run(async move {
            let (kinds, own) = (inbox::kinds(&client).await?, inbox::preferences(&client).await?);
            Ok(kinds
                .into_iter()
                .map(|kind| {
                    let setting = own.iter().find(|p| p.program == kind.program && p.kind == kind.name);
                    let said = |name: &str| setting.map(|p| &p.setting[name]).filter(|value| !value.is_null());
                    let channels: BTreeSet<&str> = match said("channels").and_then(Value::as_array) {
                        Some(own) => own.iter().filter_map(Value::as_str).collect(),
                        None => kind.channels.iter().map(String::as_str).collect(),
                    };
                    let every = said("delivery").and_then(|delivery| delivery["every"].as_str());
                    let choice = NoticeChoice {
                        push: channels.contains("push"),
                        mail: kind.security || channels.contains("mail"),
                        every: every.unwrap_or(&kind.every).to_owned(),
                    };
                    NoticeKind {
                        own: setting.is_some(),
                        choice,
                        security: kind.security,
                        title: (!kind.titles.is_empty()).then(|| kind.title(&language)),
                        program: kind.program,
                        program_name: kind.program_name,
                        name: kind.name,
                    }
                })
                .collect())
        })
        .await
    }

    /// Chooses how the account hears of a kind of notice; without a choice it is as the tenant sets it.
    pub async fn choose_notices(
        &self,
        program: String,
        kind: String,
        choice: Option<NoticeChoice>,
    ) -> Result<(), KernoidError> {
        let client = self.client.clone();
        run(async move {
            let setting = match choice {
                Some(choice) => {
                    let zone = jiff::tz::TimeZone::system();
                    Some(chosen(own_setting(&client, &program, &kind).await?, &choice, zone.iana_name()))
                }
                None => None,
            };
            inbox::set_preference(&client, &program, &kind, setting).await
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_choice_leaves_the_rest_of_a_setting_as_it_is() {
        let choice = |push, mail, every: &str| NoticeChoice { push, mail, every: every.into() };
        let own = json!({ "channels": ["mail"], "delivery": { "every": "daily", "at": "19:00:00" },
                          "quiet": { "start": "22:00:00", "end": "07:00:00" } });
        let kept = chosen(Some(own.clone()), &choice(true, true, "daily"), Some("Europe/Berlin"));
        assert_eq!(kept["channels"], json!(["push", "mail"]));
        assert_eq!((&kept["delivery"], &kept["quiet"]), (&own["delivery"], &own["quiet"]));
        assert!(kept.get("timeZone").is_none());
        let weekly = chosen(Some(own), &choice(false, true, "weekly"), Some("Europe/Berlin"));
        assert_eq!(weekly["delivery"], json!({ "every": "weekly", "day": "monday", "at": "08:00:00" }));
        assert_eq!(weekly["timeZone"], "Europe/Berlin");
        let first = chosen(None, &choice(false, false, "now"), None);
        assert_eq!(first, json!({ "channels": [], "delivery": { "every": "now" } }));
    }
}
