// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP for notifications (KPR 0019, 5), the capability `https://kernoid.dev/jmap/notifications`: the caller's own
//! inbox – `Notification/get`, `/changes`, `/query` and `/set` (only `isRead`, `isArchived` and destroying) – and its
//! preferences, `NotificationPreference/get` and `/set` (ids `<program>/<kind>`, empty parts for every one).

use kernoid_platform::notify::{InboxQuery, Mark, NotifyError, policy::Setting};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::{
    mailbox::ids,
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

fn or_null(map: Map<String, Value>) -> Value {
    if map.is_empty() { Value::Null } else { Value::Object(map) }
}

fn preference_id(program: &str, kind: &str) -> String {
    format!("{program}/{kind}")
}

impl Context<'_> {
    /// Notifications of the caller's own account, where the installation has them.
    fn notify(&self, args: &Map<String, Value>) -> Result<(&kernoid_platform::notify::Notify, String), MethodError> {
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

    pub async fn notice_get(&self, args: Map<String, Value>) -> MethodResult {
        let (notify, account) = self.notify(&args)?;
        let wanted = ids(&args)?;
        let parsed: Option<Vec<Uuid>> =
            wanted.as_ref().map(|ids| ids.iter().filter_map(|id| Uuid::parse_str(id).ok()).collect());
        let state = notify.state(&account).await?;
        let notices = notify.get(&account, parsed.as_deref()).await?;
        let not_found: Vec<Value> = match &wanted {
            Some(wanted) => wanted
                .iter()
                .filter(|id| !notices.iter().any(|notice| notice.id.to_string() == **id))
                .map(|id| json!(id))
                .collect(),
            None => Vec::new(),
        };
        let list: Vec<Value> = notices.iter().map(kernoid_platform::notify::Notice::to_json).collect();
        Ok(vec![(
            "Notification/get".into(),
            json!({ "accountId": account, "state": state.to_string(), "list": list, "notFound": not_found }),
        )])
    }

    pub async fn notice_changes(&self, args: Map<String, Value>) -> MethodResult {
        let (notify, account) = self.notify(&args)?;
        let since = args
            .get("sinceState")
            .and_then(Value::as_str)
            .and_then(|state| state.parse::<i64>().ok())
            .ok_or_else(|| MethodError::new("cannotCalculateChanges", "not a state of notifications"))?;
        let max = args.get("maxChanges").and_then(Value::as_u64).map(|max| max as usize);
        if max == Some(0) {
            return Err(MethodError::invalid("maxChanges must be positive"));
        }
        let changes = notify.changes(&account, since, max).await?;
        let list = |ids: Vec<Uuid>| ids.into_iter().map(|id| json!(id.to_string())).collect::<Vec<_>>();
        Ok(vec![(
            "Notification/changes".into(),
            json!({
                "accountId": account,
                "oldState": changes.old_state.to_string(),
                "newState": changes.new_state.to_string(),
                "hasMoreChanges": changes.has_more_changes,
                "created": list(changes.created),
                "updated": list(changes.updated),
                "destroyed": list(changes.destroyed),
            }),
        )])
    }

    /// Newest first; the filter takes `isRead: false` (unread only) and `isArchived: true` (archived too).
    pub async fn notice_query(&self, args: Map<String, Value>) -> MethodResult {
        let (notify, account) = self.notify(&args)?;
        let filter = args.get("filter").and_then(Value::as_object);
        let unread_only = filter.and_then(|f| f.get("isRead")).and_then(Value::as_bool) == Some(false);
        let with_archived = filter.and_then(|f| f.get("isArchived")).and_then(Value::as_bool) == Some(true);
        let position = args.get("position").and_then(Value::as_i64).unwrap_or(0).max(0);
        let limit = args.get("limit").and_then(Value::as_i64).unwrap_or(100).clamp(1, 500);
        let page = notify.inbox(&account, InboxQuery { unread_only, with_archived, position, limit }).await?;
        let state = notify.state(&account).await?;
        Ok(vec![(
            "Notification/query".into(),
            json!({
                "accountId": account,
                "queryState": state.to_string(),
                "canCalculateChanges": false,
                "position": page.position,
                "total": page.total,
                "ids": page.ids.iter().map(|id| id.to_string()).collect::<Vec<_>>(),
            }),
        )])
    }

    /// Only `isRead` and `isArchived` change, and notices are destroyed; programs create them.
    pub async fn notice_set(&self, args: Map<String, Value>) -> MethodResult {
        let (notify, account) = self.notify(&args)?;
        let old_state = notify.state(&account).await?.to_string();
        if let Some(Value::String(expected)) = args.get("ifInState")
            && *expected != old_state
        {
            return Err(MethodError::new("stateMismatch", "the notifications have changed"));
        }
        let mut not_created = Map::new();
        if let Some(Value::Object(create)) = args.get("create") {
            for key in create.keys() {
                not_created.insert(
                    key.clone(),
                    json!({ "type": "forbidden", "description": "programs create notifications" }),
                );
            }
        }
        let (mut updated, mut not_updated) = (Map::new(), Map::new());
        if let Some(Value::Object(update)) = args.get("update") {
            for (id, patch) in update {
                let Some(patch) = patch.as_object() else {
                    not_updated.insert(id.clone(), json!({ "type": "invalidPatch" }));
                    continue;
                };
                let mut mark = Mark::default();
                let mut wrong = None;
                for (property, value) in patch {
                    match (property.as_str(), value.as_bool()) {
                        ("isRead", Some(read)) => mark.read = Some(read),
                        ("isArchived", Some(archived)) => mark.archived = Some(archived),
                        _ => wrong = Some(property.clone()),
                    }
                }
                if let Some(property) = wrong {
                    not_updated.insert(id.clone(), json!({ "type": "invalidProperties", "properties": [property] }));
                    continue;
                }
                let changed = match Uuid::parse_str(id) {
                    Ok(uuid) => !notify.mark(&account, &[uuid], mark).await?.is_empty(),
                    Err(_) => false,
                };
                if changed {
                    updated.insert(id.clone(), Value::Null);
                } else {
                    not_updated.insert(id.clone(), json!({ "type": "notFound" }));
                }
            }
        }
        let (mut destroyed, mut not_destroyed) = (Vec::new(), Map::new());
        if let Some(Value::Array(destroy)) = args.get("destroy") {
            for id in destroy.iter().filter_map(Value::as_str) {
                let gone = match Uuid::parse_str(id) {
                    Ok(uuid) => !notify.destroy(&account, &[uuid]).await?.is_empty(),
                    Err(_) => false,
                };
                if gone {
                    destroyed.push(json!(id));
                } else {
                    not_destroyed.insert(id.to_owned(), json!({ "type": "notFound" }));
                }
            }
        }
        let new_state = notify.state(&account).await?.to_string();
        Ok(vec![(
            "Notification/set".into(),
            json!({
                "accountId": account,
                "oldState": old_state,
                "newState": new_state,
                "created": null,
                "updated": or_null(updated),
                "destroyed": if destroyed.is_empty() { Value::Null } else { Value::Array(destroyed) },
                "notCreated": or_null(not_created),
                "notUpdated": or_null(not_updated),
                "notDestroyed": or_null(not_destroyed),
            }),
        )])
    }

    async fn preference_objects(
        &self,
        notify: &kernoid_platform::notify::Notify,
        account: &str,
    ) -> Result<(Vec<Value>, String), MethodError> {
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

    pub async fn preference_get(&self, args: Map<String, Value>) -> MethodResult {
        let (notify, account) = self.notify(&args)?;
        let (list, state) = self.preference_objects(notify, &account).await?;
        let (list, not_found) = match ids(&args)? {
            None => (list, Vec::new()),
            Some(wanted) => {
                let found: Vec<Value> =
                    list.iter().filter(|p| wanted.iter().any(|id| p["id"] == json!(id))).cloned().collect();
                let missing = wanted
                    .into_iter()
                    .filter(|id| !found.iter().any(|p| p["id"] == json!(id)))
                    .map(Value::String)
                    .collect();
                (found, missing)
            }
        };
        Ok(vec![(
            "NotificationPreference/get".into(),
            json!({ "accountId": account, "state": state, "list": list, "notFound": not_found }),
        )])
    }

    /// Creating and updating set a preference (`program`, `kind`, `setting`); destroying removes it.
    pub async fn preference_set(&self, args: Map<String, Value>) -> MethodResult {
        let (notify, account) = self.notify(&args)?;
        let (_, old_state) = self.preference_objects(notify, &account).await?;
        if let Some(Value::String(expected)) = args.get("ifInState")
            && *expected != old_state
        {
            return Err(MethodError::new("stateMismatch", "the preferences have changed"));
        }
        let setting_of = |value: Option<&Value>| -> Result<Setting, Value> {
            serde_json::from_value(value.cloned().unwrap_or_else(|| json!({})))
                .map_err(|error| json!({ "type": "invalidProperties", "description": error.to_string() }))
        };
        let refusal = |error: NotifyError| json!({ "type": "invalidProperties", "description": error.to_string() });
        let (mut created, mut not_created) = (Map::new(), Map::new());
        if let Some(Value::Object(create)) = args.get("create") {
            for (key, object) in create {
                let program = object.get("program").and_then(Value::as_str).unwrap_or_default();
                let kind = object.get("kind").and_then(Value::as_str).unwrap_or_default();
                let result = match setting_of(object.get("setting")) {
                    Ok(setting) => notify.set_preference(&account, program, kind, Some(setting)).await.map_err(refusal),
                    Err(error) => Err(error),
                };
                match result {
                    Ok(()) => {
                        created.insert(key.clone(), json!({ "id": preference_id(program, kind) }));
                    }
                    Err(error) => {
                        not_created.insert(key.clone(), error);
                    }
                }
            }
        }
        let (mut updated, mut not_updated) = (Map::new(), Map::new());
        if let Some(Value::Object(update)) = args.get("update") {
            for (id, patch) in update {
                let Some((program, kind)) = id.split_once('/') else {
                    not_updated.insert(id.clone(), json!({ "type": "notFound" }));
                    continue;
                };
                let result = match setting_of(patch.get("setting")) {
                    Ok(setting) => notify.set_preference(&account, program, kind, Some(setting)).await.map_err(refusal),
                    Err(error) => Err(error),
                };
                match result {
                    Ok(()) => {
                        updated.insert(id.clone(), Value::Null);
                    }
                    Err(error) => {
                        not_updated.insert(id.clone(), error);
                    }
                }
            }
        }
        let mut destroyed = Vec::new();
        if let Some(Value::Array(destroy)) = args.get("destroy") {
            for id in destroy.iter().filter_map(Value::as_str) {
                if let Some((program, kind)) = id.split_once('/') {
                    notify.set_preference(&account, program, kind, None).await?;
                    destroyed.push(json!(id));
                }
            }
        }
        let (_, new_state) = self.preference_objects(notify, &account).await?;
        Ok(vec![(
            "NotificationPreference/set".into(),
            json!({
                "accountId": account,
                "oldState": old_state,
                "newState": new_state,
                "created": or_null(created),
                "updated": or_null(updated),
                "destroyed": if destroyed.is_empty() { Value::Null } else { Value::Array(destroyed) },
                "notCreated": or_null(not_created),
                "notUpdated": or_null(not_updated),
                "notDestroyed": null,
            }),
        )])
    }
}

/// FNV-1a: a state of the preferences that changes when they do (not a protection of anything).
fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3))
}
