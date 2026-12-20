// SPDX-License-Identifier: AGPL-3.0-or-later
//! Push subscriptions (RFC 8620, 7.2; KPR 0007, 3.1): a device asks to be woken through a push service – the browser's
//! for the web app's service worker, a UnifiedPush distributor on Android – while it holds no connection. A
//! subscription belongs to the account that made it and is not in any JMAP account. kernoid first sends a
//! `PushVerification` to its URL; only once the device set the code it received does kernoid send it state changes
//! (the server's worker: [`due`], [`claim`]). The URL and the keys are never given back.
//!
//! What is sent is the server's ([`Pusher`]): encrypted for the device (RFC 8291) and signed with the instance's VAPID
//! key (RFC 8292). Only mail's types are pushed for now – `EmailDelivery` when new mail came into the inbox, the other
//! mail types when the mail store changed. **OPEN:** calendars, contacts, files and stores shared with the account.

use std::sync::Arc;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use serde_json::{Map, Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::request::{Context, MethodError, MethodResult};

/// Subscriptions an account may have at once.
pub const MAX_SUBSCRIPTIONS: i64 = 50;
/// The longest a subscription lives before its device renews it (`expires`); also what one gets without asking.
pub const MAX_LIFETIME: SignedDuration = SignedDuration::from_hours(7 * 24);
/// The mail types a subscription may be woken for.
pub const MAIL_TYPES: &[&str] = &["Mailbox", "Email", "Thread", "EmailDelivery", "EmailSubmission"];

/// Where a push goes: the URL, and the device's keys to encrypt for (none: the payload goes as it is).
#[derive(Debug, Clone)]
pub struct Target {
    pub id: Uuid,
    pub account: Uuid,
    pub url: String,
    /// The device's P-256 public key (65 bytes) and its authentication secret (16 bytes), RFC 8291.
    pub keys: Option<(Vec<u8>, Vec<u8>)>,
}

/// Sends what JMAP asks to send: the server's, with its keys and its outbound client.
pub trait Pusher: Send + Sync {
    /// Sends the `PushVerification` of a new subscription, in the background.
    fn verify(&self, target: Target, verification: Value);
    /// The VAPID public key of the tenant's instance (RFC 8292, base64url), made the first time it is asked for.
    fn server_key(&self, tenant: Uuid) -> futures_util::future::BoxFuture<'_, Option<String>>;
}

/// A [`Pusher`] the server sets.
#[derive(Clone)]
pub(crate) struct PusherHandle(pub Arc<dyn Pusher>);

impl std::fmt::Debug for PusherHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pusher")
    }
}

/// A verified subscription of an account, with what was sent to it last.
#[derive(Debug, Clone)]
pub struct Due {
    pub target: Target,
    /// The types wanted; `None`: all.
    pub types: Option<Vec<String>>,
    pub sent_state: Option<String>,
    pub sent_inbox_uid: Option<i64>,
}

/// The verified subscriptions of `account` that have not expired.
pub async fn due(pool: &PgPool, account: Uuid) -> sqlx::Result<Vec<Due>> {
    let rows = sqlx::query!(
        "SELECT id, url, p256dh, auth, types, sent_state, sent_inbox_uid FROM push_subscriptions
         WHERE account_id = $1 AND verified AND expires > now()",
        account,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| Due {
            target: Target { id: row.id, account, url: row.url, keys: row.p256dh.zip(row.auth) },
            types: row.types,
            sent_state: row.sent_state,
            sent_inbox_uid: row.sent_inbox_uid,
        })
        .collect())
}

/// Notes that `state` and `inbox_uid` go to a subscription – unless another process noted something else since `due`
/// was read: then it sends, and this one does not (false).
pub async fn claim(pool: &PgPool, due: &Due, state: &str, inbox_uid: Option<i64>) -> sqlx::Result<bool> {
    let claimed = sqlx::query!(
        "UPDATE push_subscriptions SET sent_state = $2, sent_inbox_uid = $3, sent_at = now()
         WHERE id = $1 AND sent_state IS NOT DISTINCT FROM $4 AND sent_inbox_uid IS NOT DISTINCT FROM $5",
        due.target.id,
        state,
        inbox_uid,
        due.sent_state,
        due.sent_inbox_uid,
    )
    .execute(pool)
    .await?;
    Ok(claimed.rows_affected() == 1)
}

/// Removes a subscription the push service no longer knows (404, 410).
pub async fn remove(pool: &PgPool, id: Uuid) -> sqlx::Result<()> {
    sqlx::query!("DELETE FROM push_subscriptions WHERE id = $1", id).execute(pool).await?;
    Ok(())
}

/// Removes expired subscriptions; how many.
pub async fn clean_up(pool: &PgPool) -> sqlx::Result<u64> {
    Ok(sqlx::query!("DELETE FROM push_subscriptions WHERE expires < now()").execute(pool).await?.rows_affected())
}

/// The next UID of the account's inbox: it grows exactly when mail comes into the inbox.
pub async fn inbox_uid(pool: &PgPool, account: Uuid) -> sqlx::Result<Option<i64>> {
    sqlx::query_scalar!("SELECT uid_next FROM mailboxes WHERE account_id = $1 AND role = 'inbox'", account)
        .fetch_optional(pool)
        .await
}

/// The `StateChange` (RFC 8620, 7.1) to send to `due` for the mail store at `state` and the inbox at `inbox_uid`; none
/// when nothing it wants changed since the last.
pub fn change_for(due: &Due, account: Uuid, state: &str, inbox_uid: Option<i64>) -> Option<Value> {
    let wanted = |kind: &str| due.types.as_ref().is_none_or(|types| types.iter().any(|t| t == kind));
    let mut types = Map::new();
    if due.sent_state.as_deref() != Some(state) {
        for kind in MAIL_TYPES.iter().filter(|kind| **kind != "EmailDelivery" && wanted(kind)) {
            types.insert((*kind).into(), json!(state));
        }
    }
    // The state and the inbox are noted when the subscription is verified: from then on a larger next UID is new mail.
    let delivered = match (inbox_uid, due.sent_inbox_uid) {
        (Some(now), Some(before)) => now > before,
        (Some(_), None) => due.sent_state.is_some(),
        _ => false,
    };
    if delivered && wanted("EmailDelivery") {
        types.insert("EmailDelivery".into(), json!(state));
    }
    if types.is_empty() {
        return None;
    }
    Some(json!({ "@type": "StateChange", "changed": { account.to_string(): types } }))
}

fn not_found() -> Value {
    json!({ "type": "notFound" })
}

fn invalid(description: impl Into<String>) -> Value {
    json!({ "type": "invalidProperties", "description": description.into() })
}

fn key(value: Option<&Value>, length: usize) -> Result<Vec<u8>, Value> {
    let text = value.and_then(Value::as_str).ok_or_else(|| invalid("keys needs p256dh and auth"))?;
    let bytes = URL_SAFE_NO_PAD.decode(text.trim_end_matches('=')).map_err(|_| invalid("keys are base64url"))?;
    if bytes.len() != length {
        return Err(invalid(format!("a key of {length} bytes was expected")));
    }
    Ok(bytes)
}

/// `expires` as asked, within [`MAX_LIFETIME`] from now.
fn expires(value: Option<&Value>) -> Result<Timestamp, Value> {
    let longest = Timestamp::now() + MAX_LIFETIME;
    match value {
        None | Some(Value::Null) => Ok(longest),
        Some(Value::String(text)) => {
            let asked: Timestamp = text.parse().map_err(|_| invalid("expires is a UTCDate"))?;
            Ok(asked.min(longest))
        }
        Some(_) => Err(invalid("expires is a UTCDate")),
    }
}

fn types(value: Option<&Value>) -> Result<Option<Vec<String>>, Value> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(list)) => list
            .iter()
            .map(|kind| kind.as_str().map(str::to_owned).ok_or_else(|| invalid("types are strings")))
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(_) => Err(invalid("types is a list or null")),
    }
}

fn date(value: Timestamp) -> String {
    format!("{value:.0}")
}

impl Context<'_> {
    fn pool(&self) -> &PgPool {
        self.jmap.mail.pool()
    }

    fn pusher(&self) -> Result<&PusherHandle, MethodError> {
        self.jmap.pusher.as_ref().ok_or_else(|| MethodError::new("unknownMethod", "this server sends no pushes"))
    }

    pub async fn push_get(&self, args: Map<String, Value>) -> MethodResult {
        self.pusher()?;
        let rows = sqlx::query!(
            "SELECT id, device_client_id, verification_code, verified, expires, types FROM push_subscriptions
             WHERE account_id = $1 ORDER BY created_at",
            self.caller.account,
        )
        .fetch_all(self.pool())
        .await
        .map_err(|error| MethodError::new("serverFail", error.to_string()))?;
        let wanted = crate::mailbox::ids(&args)?;
        let mut list = Vec::new();
        for row in &rows {
            let id = row.id.to_string();
            if wanted.as_ref().is_some_and(|wanted| !wanted.contains(&id)) {
                continue;
            }
            list.push(json!({
                "id": id,
                "deviceClientId": row.device_client_id,
                "verificationCode": if row.verified { json!(row.verification_code) } else { Value::Null },
                "expires": date(row.expires.to_jiff()),
                "types": row.types,
            }));
        }
        let not_found: Vec<Value> = wanted
            .unwrap_or_default()
            .into_iter()
            .filter(|id| !rows.iter().any(|row| row.id.to_string() == *id))
            .map(Value::String)
            .collect();
        Ok(vec![("PushSubscription/get".into(), json!({ "list": list, "notFound": not_found }))])
    }

    pub async fn push_set(&mut self, args: Map<String, Value>) -> MethodResult {
        let pusher = self.pusher()?.clone();
        let fail = |error: sqlx::Error| MethodError::new("serverFail", error.to_string());
        let account = self.caller.account;
        let (mut created, mut not_created) = (Map::new(), Map::new());
        if let Some(Value::Object(create)) = args.get("create") {
            for (creation, object) in create {
                let count: i64 = sqlx::query_scalar!(
                    r#"SELECT count(*) AS "count!" FROM push_subscriptions WHERE account_id = $1"#,
                    account,
                )
                .fetch_one(self.pool())
                .await
                .map_err(fail)?;
                if count >= MAX_SUBSCRIPTIONS {
                    not_created.insert(creation.clone(), json!({ "type": "overQuota" }));
                    continue;
                }
                let parsed = (|| -> Result<_, Value> {
                    let object = object.as_object().ok_or_else(|| invalid("an object"))?;
                    let device = object
                        .get("deviceClientId")
                        .and_then(Value::as_str)
                        .filter(|device| (1..=255).contains(&device.len()))
                        .ok_or_else(|| invalid("deviceClientId is required"))?;
                    let url = object.get("url").and_then(Value::as_str).ok_or_else(|| invalid("url is required"))?;
                    let https = url.starts_with("https://") || (self.jmap.push_http && url.starts_with("http://"));
                    if !https || url.len() > 2048 {
                        return Err(invalid("url is an HTTPS URL"));
                    }
                    let keys = match object.get("keys") {
                        None | Some(Value::Null) => None,
                        Some(Value::Object(keys)) => {
                            let public = key(keys.get("p256dh"), 65)?;
                            if public[0] != 4 {
                                return Err(invalid("p256dh is an uncompressed P-256 point"));
                            }
                            Some((public, key(keys.get("auth"), 16)?))
                        }
                        Some(_) => return Err(invalid("keys is an object")),
                    };
                    if object.get("verificationCode").is_some_and(|code| !code.is_null()) {
                        return Err(invalid("verificationCode is set after the verification arrived"));
                    }
                    Ok((
                        device.to_owned(),
                        url.to_owned(),
                        keys,
                        expires(object.get("expires"))?,
                        types(object.get("types"))?,
                    ))
                })();
                let (device, url, keys, expires, types) = match parsed {
                    Ok(parsed) => parsed,
                    Err(error) => {
                        not_created.insert(creation.clone(), error);
                        continue;
                    }
                };
                let id = Uuid::now_v7();
                let code = URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes());
                let (p256dh, auth) = keys.clone().unzip();
                sqlx::query!(
                    "INSERT INTO push_subscriptions
                         (id, account_id, device_client_id, url, p256dh, auth, verification_code, expires, types)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                    id,
                    account,
                    device,
                    url,
                    p256dh,
                    auth,
                    code,
                    expires.to_sqlx(),
                    types.as_deref(),
                )
                .execute(self.pool())
                .await
                .map_err(fail)?;
                self.created.insert(format!("#{creation}"), id.to_string());
                created
                    .insert(creation.clone(), json!({ "id": id.to_string(), "keys": null, "expires": date(expires) }));
                pusher.0.verify(
                    Target { id, account, url, keys },
                    json!({ "@type": "PushVerification", "pushSubscriptionId": id.to_string(), "verificationCode": code }),
                );
            }
        }
        let (mut updated, mut not_updated) = (Map::new(), Map::new());
        if let Some(Value::Object(update)) = args.get("update") {
            for (id, patch) in update {
                let found = match self.resolve(id).and_then(|id| Uuid::parse_str(&id).ok()) {
                    Some(found) => sqlx::query!(
                        "SELECT id, verification_code FROM push_subscriptions WHERE id = $1 AND account_id = $2",
                        found,
                        account,
                    )
                    .fetch_optional(self.pool())
                    .await
                    .map_err(fail)?,
                    None => None,
                };
                let Some(found) = found else {
                    not_updated.insert(id.clone(), not_found());
                    continue;
                };
                let Some(patch) = patch.as_object() else {
                    not_updated.insert(id.clone(), invalid("a patch object"));
                    continue;
                };
                let mut verified = None;
                let mut new_expires = None;
                let mut new_types = None;
                let mut refused = None;
                for (property, value) in patch {
                    match property.as_str() {
                        "verificationCode" => match value.as_str() {
                            Some(code) if code == found.verification_code => verified = Some(true),
                            _ => refused = Some(invalid("the verification code does not match")),
                        },
                        "expires" => match expires(Some(value)) {
                            Ok(expires) => new_expires = Some(expires),
                            Err(error) => refused = Some(error),
                        },
                        "types" => match types(Some(value)) {
                            Ok(types) => new_types = Some(types),
                            Err(error) => refused = Some(error),
                        },
                        other => refused = Some(invalid(format!("{other} cannot be changed"))),
                    }
                }
                if let Some(error) = refused {
                    not_updated.insert(id.clone(), error);
                    continue;
                }
                let types_changed = new_types.is_some();
                let new_types = new_types.flatten();
                // Verified: what the device knows now is the start, so that the next change – and only that – is sent.
                if verified == Some(true) {
                    let state = self.jmap.mail.state(account).await?.to_string();
                    let inbox = inbox_uid(self.pool(), account).await.map_err(fail)?;
                    sqlx::query!(
                        "UPDATE push_subscriptions SET sent_state = $2, sent_inbox_uid = $3
                         WHERE id = $1 AND NOT verified",
                        found.id,
                        state,
                        inbox,
                    )
                    .execute(self.pool())
                    .await
                    .map_err(fail)?;
                }
                sqlx::query!(
                    "UPDATE push_subscriptions SET verified = verified OR $2,
                         expires = coalesce($3, expires), types = CASE WHEN $4 THEN $5 ELSE types END
                     WHERE id = $1",
                    found.id,
                    verified.unwrap_or(false),
                    new_expires.map(|expires| expires.to_sqlx()),
                    types_changed,
                    new_types.as_deref(),
                )
                .execute(self.pool())
                .await
                .map_err(fail)?;
                // A later expiry than asked for is told (RFC 8620, 7.2.2).
                let answer = match new_expires {
                    Some(expires) => json!({ "expires": date(expires) }),
                    None => Value::Null,
                };
                updated.insert(id.clone(), answer);
            }
        }
        let (mut destroyed, mut not_destroyed) = (Vec::new(), Map::new());
        if let Some(Value::Array(destroy)) = args.get("destroy") {
            for id in destroy.iter().filter_map(Value::as_str) {
                let removed = match self.resolve(id).and_then(|id| Uuid::parse_str(&id).ok()) {
                    Some(found) => sqlx::query!(
                        "DELETE FROM push_subscriptions WHERE id = $1 AND account_id = $2",
                        found,
                        account,
                    )
                    .execute(self.pool())
                    .await
                    .map_err(fail)?
                    .rows_affected(),
                    None => 0,
                };
                if removed == 1 {
                    destroyed.push(json!(id));
                } else {
                    not_destroyed.insert(id.to_owned(), not_found());
                }
            }
        }
        let some = |map: Map<String, Value>| if map.is_empty() { Value::Null } else { Value::Object(map) };
        Ok(vec![(
            "PushSubscription/set".into(),
            json!({
                "created": some(created), "notCreated": some(not_created),
                "updated": some(updated), "notUpdated": some(not_updated),
                "destroyed": destroyed, "notDestroyed": some(not_destroyed),
            }),
        )])
    }

    /// An id, or a creation id of this request (`#c1`).
    fn resolve(&self, id: &str) -> Option<String> {
        match id.strip_prefix('#') {
            Some(_) => self.created.get(id).cloned(),
            None => Some(id.to_owned()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn due(types: Option<&[&str]>, state: Option<&str>, inbox: Option<i64>) -> Due {
        Due {
            target: Target { id: Uuid::nil(), account: Uuid::nil(), url: String::new(), keys: None },
            types: types.map(|types| types.iter().map(|t| (*t).to_owned()).collect()),
            sent_state: state.map(str::to_owned),
            sent_inbox_uid: inbox,
        }
    }

    #[test]
    fn deliveries_are_new_mail_in_the_inbox() {
        let account = Uuid::nil();
        let deliveries = Some(&["EmailDelivery"][..]);
        // Not verified yet: nothing to compare with.
        assert!(change_for(&due(deliveries, None, None), account, "5", Some(3)).is_none());
        // The first mail of an inbox that did not exist when the subscription was verified.
        assert!(change_for(&due(deliveries, Some("4"), None), account, "5", Some(2)).is_some());
        // New mail in the inbox.
        let change = change_for(&due(deliveries, Some("5"), Some(3)), account, "6", Some(4)).unwrap();
        assert_eq!(change["changed"][account.to_string()], json!({ "EmailDelivery": "6" }));
        // Read on another device: the state moves, the inbox does not.
        assert!(change_for(&due(deliveries, Some("6"), Some(4)), account, "7", Some(4)).is_none());
        // All types: the state's change wakes the others.
        let all = change_for(&due(None, Some("6"), Some(4)), account, "7", Some(4)).unwrap();
        let changed = &all["changed"][account.to_string()];
        assert_eq!(changed["Email"], "7");
        assert!(changed.get("EmailDelivery").is_none());
        assert!(change_for(&due(None, Some("7"), Some(4)), account, "7", Some(4)).is_none());
    }
}
