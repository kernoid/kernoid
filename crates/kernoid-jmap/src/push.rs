// SPDX-License-Identifier: AGPL-3.0-or-later
//! Push subscriptions (RFC 8620, 7.2; KPR 0019, 10.1): a device asks to be woken through a push service – the browser's
//! for the web app's service worker, a UnifiedPush distributor on Android – while it holds no connection. A
//! subscription belongs to the account that made it and is not in any JMAP account. kernoid first sends a
//! `PushVerification` to its URL; only once the device set the code it received does kernoid send it state changes
//! (the server's worker: [`due`], [`claim`]). The URL and the keys are never given back.
//!
//! What is sent is the server's ([`Pusher`]): encrypted for the device (RFC 8291) and signed with the instance's VAPID
//! key (RFC 8292). Only mail's types are pushed for now – `EmailDelivery` when new mail came into the inbox, the other
//! mail types when the mail store changed. **OPEN:** calendars, contacts, files and stores shared with the account.

use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use kernoid_codec::base64::URL_SAFE_NO_PAD;
use serde_json::{Map, Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    method::{Object, Set, SetError},
    request::{Context, MethodError, MethodResult},
};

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

fn key(value: Option<&Value>, length: usize) -> Result<Vec<u8>, SetError> {
    let text = value.and_then(Value::as_str).ok_or_else(|| SetError::invalid("keys needs p256dh and auth"))?;
    let bytes =
        URL_SAFE_NO_PAD.decode(text.trim_end_matches('=')).map_err(|_| SetError::invalid("keys are base64url"))?;
    if bytes.len() != length {
        return Err(SetError::invalid(format!("a key of {length} bytes was expected")));
    }
    Ok(bytes)
}

/// `expires` as asked, within [`MAX_LIFETIME`] from now.
fn expires(value: Option<&Value>) -> Result<Timestamp, SetError> {
    let longest = Timestamp::now() + MAX_LIFETIME;
    match value {
        None | Some(Value::Null) => Ok(longest),
        Some(Value::String(text)) => {
            let asked: Timestamp = text.parse().map_err(|_| SetError::invalid("expires is a UTCDate"))?;
            Ok(asked.min(longest))
        }
        Some(_) => Err(SetError::invalid("expires is a UTCDate")),
    }
}

fn types(value: Option<&Value>) -> Result<Option<Vec<String>>, SetError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(list)) => list
            .iter()
            .map(|kind| kind.as_str().map(str::to_owned).ok_or_else(|| SetError::invalid("types are strings")))
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(_) => Err(SetError::invalid("types is a list or null")),
    }
}

fn date(value: Timestamp) -> String {
    format!("{value:.0}")
}

/// Whether only tasks are asked for.
fn is_for_tasks(types: Option<&[String]>) -> bool {
    types.is_some_and(|types| types.iter().all(|kind| crate::TASK_TYPES.contains(&kind.as_str())))
}

impl Context<'_> {
    /// What a subscription is woken for. With a login for tasks alone (KPR 0004, 13.6), all is the types of tasks, and
    /// any other is refused.
    fn push_types(&self, value: Option<&Value>) -> Result<Option<Vec<String>>, SetError> {
        let types = types(value)?;
        if !self.caller.tasks_only {
            return Ok(types);
        }
        let types = types.unwrap_or_else(|| crate::TASK_TYPES.map(str::to_owned).to_vec());
        if is_for_tasks(Some(&types)) {
            Ok(Some(types))
        } else {
            Err(SetError::forbidden("this login is for tasks alone"))
        }
    }

    fn pool(&self) -> &PgPool {
        self.jmap.mail.pool()
    }

    fn pusher(&self) -> Result<&PusherHandle, MethodError> {
        self.jmap.pusher.as_ref().ok_or_else(|| MethodError::new("unknownMethod", "this server sends no pushes"))
    }

    pub async fn push_get(&self, args: Object) -> MethodResult {
        self.pusher()?;
        let get = self.get(&args)?;
        let rows = sqlx::query!(
            "SELECT id, device_client_id, verification_code, verified, expires, types FROM push_subscriptions
             WHERE account_id = $1 ORDER BY created_at",
            self.caller.account,
        )
        .fetch_all(self.pool())
        .await
        .map_err(MethodError::server_fail)?;
        // A login for tasks alone sees and changes the subscriptions for tasks.
        let rows = rows.iter().filter(|row| !self.caller.tasks_only || is_for_tasks(row.types.as_deref()));
        let found = get.choose(
            rows,
            |row| row.id.to_string(),
            |row| {
                json!({
                    "id": row.id.to_string(),
                    "deviceClientId": row.device_client_id,
                    "verificationCode": if row.verified { json!(row.verification_code) } else { Value::Null },
                    "expires": date(row.expires.to_jiff()),
                    "types": row.types,
                })
            },
        );
        of_no_account(found.stateless("PushSubscription/get", ""))
    }

    pub async fn push_set(&mut self, args: Object) -> MethodResult {
        self.pusher()?;
        let mut set = Set::stateless(&args, "")?;
        for (creation, object) in set.creates() {
            let result = self.subscribe(&object).await;
            set.created(&mut self.created, creation, result);
        }
        for (id, patch) in set.updates() {
            let result = self.update_subscription(&id, &patch).await;
            set.updated_with(id, result);
        }
        for id in set.destroys() {
            let result = self.unsubscribe(&id).await;
            set.destroyed(id, result);
        }
        of_no_account(set.finish_stateless("PushSubscription/set"))
    }

    async fn subscribe(&self, object: &Object) -> Result<Value, SetError> {
        let pusher = self.pusher().map_err(|_| SetError::forbidden("this server sends no pushes"))?;
        let account = self.caller.account;
        let count: i64 = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM push_subscriptions WHERE account_id = $1"#,
            account,
        )
        .fetch_one(self.pool())
        .await?;
        if count >= MAX_SUBSCRIPTIONS {
            return Err(SetError::of("overQuota"));
        }
        let device = object
            .get("deviceClientId")
            .and_then(Value::as_str)
            .filter(|device| (1..=255).contains(&device.len()))
            .ok_or_else(|| SetError::invalid("deviceClientId is required"))?;
        let url = object.get("url").and_then(Value::as_str).ok_or_else(|| SetError::invalid("url is required"))?;
        let https = url.starts_with("https://") || (self.jmap.push_http && url.starts_with("http://"));
        if !https || url.len() > 2048 {
            return Err(SetError::invalid("url is an HTTPS URL"));
        }
        let keys = match object.get("keys") {
            None | Some(Value::Null) => None,
            Some(Value::Object(keys)) => {
                let public = key(keys.get("p256dh"), 65)?;
                if public[0] != 4 {
                    return Err(SetError::invalid("p256dh is an uncompressed P-256 point"));
                }
                Some((public, key(keys.get("auth"), 16)?))
            }
            Some(_) => return Err(SetError::invalid("keys is an object")),
        };
        if object.get("verificationCode").is_some_and(|code| !code.is_null()) {
            return Err(SetError::invalid("verificationCode is set after the verification arrived"));
        }
        let (expires, types) = (expires(object.get("expires"))?, self.push_types(object.get("types"))?);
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
        .await?;
        pusher.0.verify(
            Target { id, account, url: url.to_owned(), keys },
            json!({ "@type": "PushVerification", "pushSubscriptionId": id.to_string(), "verificationCode": code }),
        );
        Ok(json!({ "id": id.to_string(), "keys": null, "expires": date(expires) }))
    }

    /// The properties the server set otherwise than asked: a later expiry than it allows (RFC 8620, 7.2.2).
    async fn update_subscription(&self, id: &str, patch: &Object) -> Result<Value, SetError> {
        let account = self.caller.account;
        let found = sqlx::query!(
            "SELECT id, verification_code, types FROM push_subscriptions WHERE id = $1 AND account_id = $2",
            self.id(id).ok_or_else(SetError::not_found)?,
            account,
        )
        .fetch_optional(self.pool())
        .await?
        .filter(|found| !self.caller.tasks_only || is_for_tasks(found.types.as_deref()))
        .ok_or_else(SetError::not_found)?;
        let mut verified = false;
        let mut new_expires = None;
        let mut new_types = None;
        for (property, value) in patch {
            match property.as_str() {
                "verificationCode" if value.as_str() == Some(&found.verification_code) => verified = true,
                "verificationCode" => return Err(SetError::invalid("the verification code does not match")),
                "expires" => new_expires = Some(expires(Some(value))?),
                "types" => new_types = Some(self.push_types(Some(value))?),
                other => return Err(SetError::invalid(format!("{other} cannot be changed"))),
            }
        }
        let types_changed = new_types.is_some();
        let new_types = new_types.flatten();
        // Verified: what the device knows now is the start, so that the next change – and only that – is sent.
        if verified {
            let state = self.jmap.mail.state(account).await?.to_string();
            let inbox = inbox_uid(self.pool(), account).await?;
            sqlx::query!(
                "UPDATE push_subscriptions SET sent_state = $2, sent_inbox_uid = $3
                 WHERE id = $1 AND NOT verified",
                found.id,
                state,
                inbox,
            )
            .execute(self.pool())
            .await?;
        }
        sqlx::query!(
            "UPDATE push_subscriptions SET verified = verified OR $2,
                 expires = coalesce($3, expires), types = CASE WHEN $4 THEN $5 ELSE types END
             WHERE id = $1",
            found.id,
            verified,
            new_expires.map(|expires| expires.to_sqlx()),
            types_changed,
            new_types.as_deref(),
        )
        .execute(self.pool())
        .await?;
        Ok(new_expires.map_or(Value::Null, |expires| json!({ "expires": date(expires) })))
    }

    async fn unsubscribe(&self, id: &str) -> Result<(), SetError> {
        let removed = sqlx::query!(
            "DELETE FROM push_subscriptions WHERE id = $1 AND account_id = $2 AND (NOT $3 OR types <@ $4)",
            self.id(id).ok_or_else(SetError::not_found)?,
            self.caller.account,
            self.caller.tasks_only,
            &crate::TASK_TYPES.map(str::to_owned)[..],
        )
        .execute(self.pool())
        .await?;
        if removed.rows_affected() == 1 { Ok(()) } else { Err(SetError::not_found()) }
    }
}

/// An answer without `accountId`: subscriptions belong to who is logged in (RFC 8620, 7.2).
fn of_no_account(answer: MethodResult) -> MethodResult {
    let mut responses = answer?;
    if let Some(response) = responses[0].1.as_object_mut() {
        response.remove("accountId");
    }
    Ok(responses)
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
