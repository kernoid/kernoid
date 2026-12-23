// SPDX-License-Identifier: MIT
//! Notifications (kernoid's KPR 0019, 5) over JMAP, the capability `https://kernoid.dev/jmap/notifications`: the
//! user's inbox of notices from kernoid and other programs – read, marked, archived, removed – and the user's own
//! preferences. Programs send notices; an app only reads them. A sealed notice comes as its bytes, for the app to
//! open with the user's keys.

use std::collections::BTreeMap;

use kernoid_http::Method;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Client, Error, Result};

/// The capability of notifications.
pub const NOTIFICATIONS: &str = "https://kernoid.dev/jmap/notifications";

/// An action of a notice.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Action {
    pub label: String,
    pub link: String,
}

/// A notice in the inbox.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Notification {
    pub id: String,
    /// The program that sent it (`kernoid`, or the id of a program's project).
    pub program: String,
    pub kind: String,
    /// The object it is about, `type:id`.
    pub subject: String,
    /// `low`, `normal`, `high` or `urgent`.
    pub urgency: String,
    /// Null when sealed.
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub link: Option<String>,
    #[serde(default)]
    pub actions: Vec<Action>,
    /// The sealed content, base64url; the app opens it.
    #[serde(default)]
    pub sealed: Option<String>,
    /// How it was sealed: `{ "form": "stream", "space", "person" }` or `{ "form": "openpgp" }`.
    #[serde(default)]
    pub sealed_form: Option<Value>,
    pub created: String,
    #[serde(default)]
    pub expires: Option<String>,
    pub is_read: bool,
    pub is_archived: bool,
    /// What became of each channel: `sent`, `waiting`, `collected`, `undelivered`.
    #[serde(default)]
    pub delivery: BTreeMap<String, String>,
}

/// A page of the inbox, newest first.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Page {
    pub notifications: Vec<Notification>,
    pub total: u64,
    /// The inbox's state, for [`changes`].
    pub state: String,
}

/// What changed since a state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Changes {
    pub new_state: String,
    pub has_more: bool,
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub destroyed: Vec<String>,
}

/// One of the user's preferences: a program and kind (empty: every one) and what it says – `channels` (`push`,
/// `mail`), `delivery` (`{"every": "now"}`, `hourly`, `daily` with `at`, `weekly` with `day` and `at`), `quiet`
/// (`start`, `end`) and `timeZone`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Preference {
    pub id: String,
    pub program: String,
    pub kind: String,
    pub setting: Value,
}

/// A kind of notice a program declared, and what it does unless the tenant or the user says otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kind {
    /// `kernoid`, or the id of a program's project.
    pub program: String,
    /// The program's name as people read it.
    pub program_name: String,
    /// The technical name, such as `ticket.assigned`: what [`set_preference`] takes.
    pub name: String,
    /// What people choose it by, by language; empty if the program gave none ([`Kind::title`]).
    pub titles: BTreeMap<String, String>,
    /// The channels besides the inbox: `push`, `mail`.
    pub channels: Vec<String>,
    /// When mail goes: `now`, `hourly`, `daily` or `weekly`.
    pub every: String,
    /// About the account's security: always sent by mail.
    pub security: bool,
}

impl Kind {
    /// What people choose it by, in `language` (`de`, `de-AT`), else in English; without a title the program's name with
    /// the kind's own.
    pub fn title(&self, language: &str) -> String {
        let main = language.split(['-', '_']).next().unwrap_or(language);
        [language, main, "en"]
            .iter()
            .find_map(|language| self.titles.get(*language))
            .cloned()
            .unwrap_or_else(|| format!("{}: {}", self.program_name, self.name))
    }
}

/// Whether the server keeps notifications for the user.
pub fn available(client: &Client) -> bool {
    client.primary(NOTIFICATIONS).is_ok()
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().map(|list| list.iter().filter_map(Value::as_str).map(str::to_owned).collect()).unwrap_or_default()
}

/// A page of the inbox: unread ones only, or archived ones too.
pub async fn inbox(client: &Client, unread_only: bool, with_archived: bool, position: u64, limit: u64) -> Result<Page> {
    let account = client.primary(NOTIFICATIONS)?;
    let mut filter = serde_json::Map::new();
    if unread_only {
        filter.insert("isRead".into(), json!(false));
    }
    if with_archived {
        filter.insert("isArchived".into(), json!(true));
    }
    let responses = client
        .request(
            &[NOTIFICATIONS],
            vec![
                (
                    "Notification/query",
                    json!({ "accountId": account, "filter": filter, "position": position, "limit": limit }),
                    "q",
                ),
                (
                    "Notification/get",
                    json!({ "accountId": account,
                            "#ids": { "resultOf": "q", "name": "Notification/query", "path": "/ids" } }),
                    "g",
                ),
            ],
        )
        .await?;
    let query = responses.get("q").cloned().unwrap_or_default();
    let got = responses.get("g").cloned().unwrap_or_default();
    let order = strings(&query["ids"]);
    let mut found: Vec<Notification> = serde_json::from_value(got["list"].clone()).unwrap_or_default();
    found.sort_by_key(|notice| order.iter().position(|id| *id == notice.id));
    Ok(Page {
        notifications: found,
        total: query["total"].as_u64().unwrap_or_default(),
        state: got["state"].as_str().unwrap_or_default().to_owned(),
    })
}

/// What changed in the inbox since `state`.
pub async fn changes(client: &Client, state: &str) -> Result<Changes> {
    let account = client.primary(NOTIFICATIONS)?;
    let result = client
        .call(&[NOTIFICATIONS], "Notification/changes", json!({ "accountId": account, "sinceState": state }))
        .await?;
    Ok(Changes {
        new_state: result["newState"].as_str().unwrap_or_default().to_owned(),
        has_more: result["hasMoreChanges"].as_bool().unwrap_or(false),
        created: strings(&result["created"]),
        updated: strings(&result["updated"]),
        destroyed: strings(&result["destroyed"]),
    })
}

/// Marks notices read or unread, archived or not; `None` leaves that as it is.
pub async fn mark(client: &Client, ids: &[&str], read: Option<bool>, archived: Option<bool>) -> Result<()> {
    let account = client.primary(NOTIFICATIONS)?;
    let mut patch = serde_json::Map::new();
    if let Some(read) = read {
        patch.insert("isRead".into(), json!(read));
    }
    if let Some(archived) = archived {
        patch.insert("isArchived".into(), json!(archived));
    }
    for ids in ids.chunks(client.objects_in_set()) {
        let update: serde_json::Map<String, Value> =
            ids.iter().map(|id| ((*id).to_owned(), Value::Object(patch.clone()))).collect();
        client.set(&[NOTIFICATIONS], "Notification", &account, json!({ "update": update }), json!({})).await?;
    }
    Ok(())
}

/// Removes notices from the inbox.
pub async fn remove(client: &Client, ids: &[&str]) -> Result<()> {
    let account = client.primary(NOTIFICATIONS)?;
    for ids in ids.chunks(client.objects_in_set()) {
        client.set(&[NOTIFICATIONS], "Notification", &account, json!({ "destroy": ids }), json!({})).await?;
    }
    Ok(())
}

/// The user's own preferences.
pub async fn preferences(client: &Client) -> Result<Vec<Preference>> {
    let account = client.primary(NOTIFICATIONS)?;
    let result = client.call(&[NOTIFICATIONS], "NotificationPreference/get", json!({ "accountId": account })).await?;
    Ok(serde_json::from_value(result["list"].clone()).unwrap_or_default())
}

/// Sets a preference of the user's for a program and kind (empty: every one); `None` removes it.
pub async fn set_preference(client: &Client, program: &str, kind: &str, setting: Option<Value>) -> Result<()> {
    let account = client.primary(NOTIFICATIONS)?;
    let change = match setting {
        Some(setting) => json!({ "create": { "p": { "program": program, "kind": kind, "setting": setting } } }),
        None => json!({ "destroy": [format!("{program}/{kind}")] }),
    };
    client.set(&[NOTIFICATIONS], "NotificationPreference", &account, change, json!({})).await?;
    Ok(())
}

/// The kinds of notices there are, to set preferences for. From kernoid's own API: it takes a session or an access
/// token of kernoid's apps, not an app password, which gets [`Error::Unauthorized`].
pub async fn kinds(client: &Client) -> Result<Vec<Kind>> {
    let text = client.rest(Method::GET, "/v1/account/notification-preferences", None).await?;
    let answer: Value = serde_json::from_str(&text).map_err(|error| Error::Protocol(error.to_string()))?;
    let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    let kind = |kind: &Value| Kind {
        program: text(&kind["program"]),
        program_name: text(&kind["program_name"]),
        name: text(&kind["spec"]["name"]),
        titles: serde_json::from_value(kind["spec"]["title"].clone()).unwrap_or_default(),
        channels: strings(&kind["spec"]["channels"]),
        every: text(&kind["spec"]["delivery"]["every"]),
        security: kind["spec"]["security"].as_bool().unwrap_or(false),
    };
    Ok(answer["kinds"].as_array().into_iter().flatten().map(kind).collect())
}
