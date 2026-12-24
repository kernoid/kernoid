// SPDX-License-Identifier: AGPL-3.0-or-later
//! Push subscriptions (RFC 8620, 7.2; KPR 0019, 10.1): a device asks to be woken through a push service – the browser's
//! for the web app's service worker, a UnifiedPush distributor on Android – while it holds no connection. A
//! subscription belongs to the account that made it and is not in any JMAP account. kernoid first sends a
//! `PushVerification` to its URL; only once the device set the code it received does kernoid send it state changes
//! (the server's worker: [`due`], [`claim`]). It ends with the login it was made with – session, application, app
//! password –, and only that login sees and changes it. The URL and the keys are never given back.
//!
//! What is sent is the server's ([`Pusher`]): encrypted for the device (RFC 8291) and signed with the instance's VAPID
//! key (RFC 8292): the states (`states`) of every type, of the own stores and those shared with the account, that moved
//! since what the subscription was told last ([`Due::sent`]).

use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use kernoid_accounts::logged_in::LoggedIn;
use kernoid_codec::base64::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    method::{Object, Set, SetError, bad},
    request::{Context, MethodError, MethodResult},
    states::States,
};

/// Subscriptions an account may have at once.
pub const MAX_SUBSCRIPTIONS: i64 = 50;
/// The longest a subscription lives before its device renews it (`expires`); also what one gets without asking.
pub const MAX_LIFETIME: SignedDuration = SignedDuration::from_hours(7 * 24);

/// Where a push goes: the URL, and the device's keys to encrypt for (none: the payload goes as it is).
#[derive(Clone)]
pub struct Target {
    pub id: Uuid,
    pub account: Uuid,
    pub url: String,
    /// The device's P-256 public key (65 bytes) and its authentication secret (16 bytes), RFC 8291.
    pub keys: Option<(Vec<u8>, Vec<u8>)>,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target").field("id", &self.id).field("account", &self.account).finish_non_exhaustive()
    }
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

/// A verified subscription of an account, with what it was told last.
#[derive(Debug, Clone)]
pub struct Due {
    pub target: Target,
    /// The types wanted; `None`: all.
    pub types: Option<Vec<String>>,
    pub sent: States,
}

/// The columns of what a subscription was made with ([`LoggedIn::lasting`]).
#[derive(Debug, Default, PartialEq)]
struct Made {
    session: Option<Uuid>,
    family: Option<String>,
    app_password: Option<Uuid>,
    password_set: Option<Timestamp>,
}

impl Made {
    fn with(login: Option<&LoggedIn>) -> Self {
        match login.map(LoggedIn::lasting) {
            Some(LoggedIn::Session(id)) => Self { session: Some(id), ..Self::default() },
            Some(LoggedIn::Family(family)) => Self { family: Some(family), ..Self::default() },
            Some(LoggedIn::AppPassword(id)) => Self { app_password: Some(id), ..Self::default() },
            Some(LoggedIn::Password(set)) => Self { password_set: Some(set), ..Self::default() },
            // A token of no login that lasts is refused before ([`Context::subscribe`]).
            Some(LoggedIn::Token { .. }) | None => Self::default(),
        }
    }

    fn login(self) -> Option<LoggedIn> {
        (self.session.map(LoggedIn::Session))
            .or(self.family.map(LoggedIn::Family))
            .or(self.app_password.map(LoggedIn::AppPassword))
            .or(self.password_set.map(LoggedIn::Password))
    }
}

/// Removes the subscriptions of `account` whose login ended.
async fn remove_ended(pool: &PgPool, account: Uuid) -> sqlx::Result<()> {
    let rows = sqlx::query!(
        "SELECT DISTINCT session_id, token_family, app_password_id, password_set FROM push_subscriptions
         WHERE account_id = $1",
        account,
    )
    .fetch_all(pool)
    .await?;
    for row in rows {
        let made = || Made {
            session: row.session_id,
            family: row.token_family.clone(),
            app_password: row.app_password_id,
            password_set: row.password_set.map(|set| set.to_jiff()),
        };
        let Some(login) = made().login() else { continue };
        if !login.stands(pool, account).await? {
            let made = made();
            sqlx::query!(
                "DELETE FROM push_subscriptions
                 WHERE account_id = $1 AND session_id IS NOT DISTINCT FROM $2 AND token_family IS NOT DISTINCT FROM $3
                   AND app_password_id IS NOT DISTINCT FROM $4 AND password_set IS NOT DISTINCT FROM $5",
                account,
                made.session,
                made.family,
                made.app_password,
                made.password_set.map(|set| set.to_sqlx()),
            )
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

/// The verified subscriptions of `account` that have not expired and whose login stands; those of one that ended are
/// removed.
pub async fn due(pool: &PgPool, account: Uuid) -> sqlx::Result<Vec<Due>> {
    remove_ended(pool, account).await?;
    let rows = sqlx::query!(
        r#"SELECT id, url, p256dh, auth, types, sent AS "sent: sqlx::types::Json<States>" FROM push_subscriptions
         WHERE account_id = $1 AND verified AND expires > now()"#,
        account,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| Due {
            target: Target { id: row.id, account, url: row.url, keys: row.p256dh.zip(row.auth) },
            types: row.types,
            sent: row.sent.0,
        })
        .collect())
}

/// Who may have to be woken for a change of `account`: it and those something of it is shared with, directly or
/// through a group, as far as they have a verified subscription.
pub async fn recipients(pool: &PgPool, account: Uuid) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar!(
        r#"WITH grants AS (
               SELECT grantee_account, grantee_group FROM mail_access WHERE owner_id = $1
               UNION SELECT grantee_account, grantee_group FROM collection_access WHERE owner_id = $1
               UNION SELECT grantee_account, grantee_group FROM file_access WHERE owner_id = $1
           ), hears AS (
               SELECT $1 AS id
               UNION SELECT grantee_account FROM grants
               UNION SELECT m.account_id FROM grants g JOIN group_members m ON m.group_id = g.grantee_group
           )
           SELECT DISTINCT s.account_id FROM push_subscriptions s JOIN hears h ON h.id = s.account_id
           WHERE s.verified AND s.expires > now()"#,
        account,
    )
    .fetch_all(pool)
    .await
}

/// Every account with a verified subscription.
pub async fn everybody(pool: &PgPool) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar!("SELECT DISTINCT account_id FROM push_subscriptions WHERE verified AND expires > now()")
        .fetch_all(pool)
        .await
}

/// Notes that a subscription is told `sent` – unless another process noted something else since `due` was read: then
/// this one reads it again before it sends (false).
pub async fn claim(pool: &PgPool, due: &Due, sent: &States) -> sqlx::Result<bool> {
    use sqlx::types::Json;
    let claimed = sqlx::query!(
        "UPDATE push_subscriptions SET sent = $2, sent_at = now() WHERE id = $1 AND sent = $3",
        due.target.id,
        Json(sent) as _,
        Json(&due.sent) as _,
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

/// What a login for tasks alone may be woken for: the types of tasks, and their alerts (KPR 0004, 13.6 and 15).
fn task_types() -> Vec<String> {
    crate::TASK_TYPES.iter().chain([&crate::TASK_ALERT]).map(|kind| (*kind).to_owned()).collect()
}

/// Whether only tasks are asked for.
fn is_for_tasks(types: Option<&[String]>) -> bool {
    types.is_some_and(|types| types.iter().all(|kind| task_types().contains(kind)))
}

impl Context<'_> {
    /// What a subscription is woken for. With a login for tasks alone (KPR 0004, 13.6), all is the types of tasks, and
    /// any other is refused.
    fn push_types(&self, value: Option<&Value>) -> Result<Option<Vec<String>>, SetError> {
        let types = types(value)?;
        if !self.caller.tasks_only {
            return Ok(types);
        }
        let types = types.unwrap_or_else(task_types);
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
        // Those made with the same login, no others (RFC 8620, 7.2.1).
        let made = Made::with(self.caller.login.as_ref());
        let rows = sqlx::query!(
            "SELECT id, device_client_id, verification_code, verified, expires, types FROM push_subscriptions
             WHERE account_id = $1 AND session_id IS NOT DISTINCT FROM $2 AND token_family IS NOT DISTINCT FROM $3
               AND app_password_id IS NOT DISTINCT FROM $4 AND password_set IS NOT DISTINCT FROM $5
             ORDER BY created_at",
            self.caller.account,
            made.session,
            made.family,
            made.app_password,
            made.password_set.map(|set| set.to_sqlx()),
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
        SetError::only(object, &["deviceClientId", "url", "keys", "verificationCode", "expires", "types"])?;
        let account = self.caller.account;
        if let Some(LoggedIn::Token { .. }) = self.caller.login.as_ref().map(LoggedIn::lasting) {
            return Err(SetError::forbidden("this access token ends too soon to be woken for"));
        }
        let made = Made::with(self.caller.login.as_ref());
        remove_ended(self.pool(), account).await?;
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
                if keys.keys().any(|key| key != "p256dh" && key != "auth") {
                    return Err(bad("keys", "has p256dh and auth"));
                }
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
        let mut tx = self.pool().begin().await?;
        // The device logged in anew: it is woken once for a change, not once for every login.
        sqlx::query!(
            "DELETE FROM push_subscriptions WHERE account_id = $1 AND device_client_id = $2 AND url = $3",
            account,
            device,
            url,
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!(
            "INSERT INTO push_subscriptions
                 (id, account_id, device_client_id, url, p256dh, auth, verification_code, expires, types,
                  session_id, token_family, app_password_id, password_set)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
            id,
            account,
            device,
            url,
            p256dh,
            auth,
            code,
            expires.to_sqlx(),
            types.as_deref(),
            made.session,
            made.family,
            made.app_password,
            made.password_set.map(|set| set.to_sqlx()),
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        pusher.0.verify(
            Target { id, account, url: url.to_owned(), keys },
            json!({ "@type": "PushVerification", "pushSubscriptionId": id.to_string(), "verificationCode": code }),
        );
        Ok(json!({ "id": id.to_string(), "keys": null, "expires": date(expires) }))
    }

    /// The properties the server set otherwise than asked: a later expiry than it allows (RFC 8620, 7.2.2).
    async fn update_subscription(&self, id: &str, patch: &Object) -> Result<Value, SetError> {
        let account = self.caller.account;
        let made = Made::with(self.caller.login.as_ref());
        let found = sqlx::query!(
            "SELECT id, verification_code, types FROM push_subscriptions
             WHERE id = $1 AND account_id = $2 AND session_id IS NOT DISTINCT FROM $3
               AND token_family IS NOT DISTINCT FROM $4 AND app_password_id IS NOT DISTINCT FROM $5
               AND password_set IS NOT DISTINCT FROM $6",
            self.id(id).ok_or_else(SetError::not_found)?,
            account,
            made.session,
            made.family,
            made.app_password,
            made.password_set.map(|set| set.to_sqlx()),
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
            let reach = self.jmap.heard(self.caller).await.map_err(|error| SetError::internal(&error))?;
            let now = self.jmap.states(&reach, None).await.map_err(|error| SetError::internal(&error))?;
            sqlx::query!(
                "UPDATE push_subscriptions SET sent = $2 WHERE id = $1 AND NOT verified",
                found.id,
                sqlx::types::Json(&now) as _,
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
        let made = Made::with(self.caller.login.as_ref());
        let removed = sqlx::query!(
            "DELETE FROM push_subscriptions
             WHERE id = $1 AND account_id = $2 AND (NOT $3 OR types <@ $4) AND session_id IS NOT DISTINCT FROM $5
               AND token_family IS NOT DISTINCT FROM $6 AND app_password_id IS NOT DISTINCT FROM $7
               AND password_set IS NOT DISTINCT FROM $8",
            self.id(id).ok_or_else(SetError::not_found)?,
            self.caller.account,
            self.caller.tasks_only,
            &task_types(),
            made.session,
            made.family,
            made.app_password,
            made.password_set.map(|set| set.to_sqlx()),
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
