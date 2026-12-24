// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP for notifications (KPR 0019, 5), the capability `https://kernoid.dev/jmap/notifications`: the caller's own
//! inbox – `Notification/get`, `/changes`, `/query` and `/set` (only `isRead`, `isArchived` and destroying) – and its
//! preferences, `NotificationPreference/get` and `/set` (ids `<program>/<kind>`, empty parts for every one).

use kernoid_platform::notify::{InboxQuery, Mark, Notice, Notify, NotifyError, policy::Setting};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    method::{self, Get, Object, Set, SetError, Since, bad, comparators, filter, unsupported_filter},
    request::{Context, MethodError, MethodResult},
};

/// The capability of notifications.
pub const NOTIFICATIONS: &str = "https://kernoid.dev/jmap/notifications";

impl From<NotifyError> for MethodError {
    fn from(error: NotifyError) -> Self {
        match error {
            NotifyError::Invalid(text) if text == "cannotCalculateChanges" => {
                MethodError::new("cannotCalculateChanges", "get the notifications again")
            }
            NotifyError::Invalid(text) => MethodError::invalid(text),
            NotifyError::NotFound => MethodError::new("notFound", "no such notification"),
            NotifyError::TooMany => MethodError::new("rateLimit", "too many notifications"),
            other => MethodError::new("serverFail", other.to_string()),
        }
    }
}

fn preference_id(program: &str, kind: &str) -> String {
    format!("{program}/{kind}")
}

impl Context<'_> {
    /// Notifications of the caller's own account, where the installation has them.
    fn notify(&self, args: &Object) -> Result<(&Notify, String), MethodError> {
        let notify = self
            .jmap
            .notify
            .as_ref()
            .ok_or_else(|| MethodError::new("accountNotSupportedByMethod", "no notifications here"))?;
        let own = self.caller.account.to_string();
        match args.get("accountId").and_then(Value::as_str) {
            Some(id) if id == own => Ok((notify, own)),
            _ => Err(MethodError::new("accountNotFound", "notifications are the own account's")),
        }
    }

    pub async fn notice_get(&self, args: Object) -> MethodResult {
        let (notify, account) = self.notify(&args)?;
        let get = self.get(&args)?;
        let ids: Option<Vec<Uuid>> =
            get.ids.as_ref().map(|ids| ids.iter().filter_map(|id| Uuid::parse_str(id).ok()).collect());
        let state = notify.state(&account).await?;
        let notices = notify.get(&account, ids.as_deref()).await?;
        get.choose(notices, |notice| notice.id.to_string(), Notice::to_json).answer("Notification/get", account, state)
    }

    pub async fn notice_changes(&self, args: Object) -> MethodResult {
        let (notify, account) = self.notify(&args)?;
        let since = Since::new(&args)?;
        let changes = notify.changes(&account, since.state as i64, since.max).await?;
        method::changes("Notification/changes", account, changes)
    }

    /// Newest first; the filter takes `isRead: false` (unread only) and `isArchived: true` (archived too).
    pub async fn notice_query(&self, args: Object) -> MethodResult {
        let (notify, account) = self.notify(&args)?;
        let filter = filter(&args, &["isRead", "isArchived"])?;
        if filter.get("operator").is_some() {
            return Err(unsupported_filter("operator"));
        }
        comparators(&args, &[])?;
        let flag = |name: &str| filter.get(name).and_then(Value::as_bool);
        let (unread_only, with_archived) = (flag("isRead") == Some(false), flag("isArchived") == Some(true));
        // The store pages: an inbox is long.
        let position = args.get("position").and_then(Value::as_i64).unwrap_or(0).max(0);
        let limit = args.get("limit").and_then(Value::as_i64).unwrap_or(100).clamp(1, 500);
        let page = notify.inbox(&account, InboxQuery { unread_only, with_archived, position, limit }).await?;
        let state = notify.state(&account).await?;
        method::respond(
            "Notification/query",
            json!({
                "accountId": account,
                "queryState": state.to_string(),
                "canCalculateChanges": false,
                "position": page.position,
                "total": page.total,
                "ids": page.ids.iter().map(|id| id.to_string()).collect::<Vec<_>>(),
            }),
        )
    }

    /// Only `isRead` and `isArchived` change, and notices are destroyed; programs create them.
    pub async fn notice_set(&self, args: Object) -> MethodResult {
        let (notify, account) = self.notify(&args)?;
        let mut set = Set::new(&args, &account, notify.state(&account).await?)?;
        set.refuse_creates(&SetError::forbidden("programs create notifications"));
        for (id, patch) in set.updates() {
            let mut mark = Mark::default();
            let mut wrong = None;
            for (property, value) in &patch {
                match (property.as_str(), value.as_bool()) {
                    ("isRead", Some(read)) => mark.read = Some(read),
                    ("isArchived", Some(archived)) => mark.archived = Some(archived),
                    _ => wrong = Some(property),
                }
            }
            let result = match (wrong, Uuid::parse_str(&id)) {
                (Some(property), _) => Err(SetError::of("invalidProperties").with("properties", json!([property]))),
                (None, Ok(notice)) if !notify.mark(&account, &[notice], mark).await?.is_empty() => Ok(()),
                _ => Err(SetError::not_found()),
            };
            set.updated(id, result);
        }
        for id in set.destroys() {
            let result = match Uuid::parse_str(&id) {
                Ok(notice) => match notify.destroy(&account, &[notice]).await {
                    Ok(gone) if gone.is_empty() => Err(SetError::not_found()),
                    Ok(_) => Ok(()),
                    Err(error @ NotifyError::Held) => Err(SetError::forbidden(error.to_string())),
                    Err(error) => return Err(error.into()),
                },
                Err(_) => Err(SetError::not_found()),
            };
            set.destroyed(id, result);
        }
        set.finish("Notification/set", notify.state(&account).await?)
    }

    /// The preferences and their state, which is what they are.
    async fn preference_objects(&self, notify: &Notify, account: &str) -> Result<(Vec<Value>, String), MethodError> {
        let list: Vec<Value> = notify
            .preferences(account)
            .await?
            .into_iter()
            .map(|p| {
                json!({
                    "id": preference_id(&p.program, &p.kind),
                    "program": p.program,
                    "kind": p.kind,
                    "setting": serde_json::to_value(&p.setting).unwrap_or(Value::Null),
                })
            })
            .collect();
        let state = format!("{:016x}", fnv(Value::Array(list.clone()).to_string().as_bytes()));
        Ok((list, state))
    }

    pub async fn preference_get(&self, args: Object) -> MethodResult {
        let (notify, account) = self.notify(&args)?;
        let (list, state) = self.preference_objects(notify, &account).await?;
        // Not `Context::get`: these ids are names, not what a creation id stands for.
        Get::new(&args)?
            .choose(list, |object| object["id"].as_str().unwrap_or_default().to_owned(), Value::clone)
            .answer("NotificationPreference/get", account, state)
    }

    /// Creating and updating set a preference (`program`, `kind`, `setting`); destroying removes it.
    pub async fn preference_set(&mut self, args: Object) -> MethodResult {
        let (notify, account) = self.notify(&args)?;
        let notify = notify.clone();
        let (_, state) = self.preference_objects(&notify, &account).await?;
        let mut set = Set::new(&args, &account, state)?;
        let setting_of = |object: &Object, known: &[&str]| {
            SetError::only(object, known)?;
            let setting = object.get("setting").cloned().unwrap_or_else(|| json!({}));
            serde_json::from_value::<Setting>(setting).map_err(|error| bad("setting", format!("is wrong: {error}")))
        };
        let refusal = |error: NotifyError| SetError::invalid(error.to_string());
        for (creation, object) in set.creates() {
            let name = |key: &str| object.get(key).and_then(Value::as_str).unwrap_or_default();
            let (program, kind) = (name("program"), name("kind"));
            let result = match setting_of(&object, &["program", "kind", "setting"]) {
                Ok(setting) => notify.set_preference(&account, program, kind, Some(setting)).await.map_err(refusal),
                Err(error) => Err(error),
            };
            set.created(&mut self.created, creation, result.map(|()| json!({ "id": preference_id(program, kind) })));
        }
        for (id, patch) in set.updates() {
            let result = match (id.split_once('/'), setting_of(&patch, &["setting"])) {
                (None, _) => Err(SetError::not_found()),
                (_, Err(error)) => Err(error),
                (Some((program, kind)), Ok(setting)) => {
                    notify.set_preference(&account, program, kind, Some(setting)).await.map_err(refusal)
                }
            };
            set.updated(id, result);
        }
        for id in set.destroys() {
            let result = match id.split_once('/') {
                Some((program, kind)) => {
                    notify.set_preference(&account, program, kind, None).await?;
                    Ok(())
                }
                None => Err(SetError::not_found()),
            };
            set.destroyed(id, result);
        }
        let (_, state) = self.preference_objects(&notify, &account).await?;
        set.finish("NotificationPreference/set", state)
    }
}

/// FNV-1a: a state of the preferences that changes when they do (not a protection of anything).
fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3))
}
