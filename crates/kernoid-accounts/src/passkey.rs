// SPDX-License-Identifier: AGPL-3.0-or-later
//! Passkeys (WebAuthn), verified by kernoid itself (`webauthn`, with kernoid-codec's CBOR; signatures through
//! aws-lc-rs).
//!
//! - **Registering** needs a recent session – with a second factor, if the account has one already
//!   ([`Identity::factor_session`]). The challenge and its state stay on the server (`webauthn_challenges`,
//!   five minutes); the passkey's public key and counter go to `account_passkeys`, the event `account.passkey_added`
//!   only names it.
//! - **A further check** of a session: the account's passkeys are offered, user verification is required.
//! - **Logging in without a password**: a discoverable passkey; the browser offers the person's passkeys, no address is
//!   typed, so the answer tells nothing about which accounts exist. Failed attempts count against the client address.
//! - The **relying party** is the instance: its primary domain as RP ID, `<public scheme>://<primary domain>` as origin
//!   – a passkey works only there.

#[cfg(any(test, feature = "soft-passkey"))]
pub mod soft;
pub mod webauthn;

use std::time::Duration;

use jiff::Timestamp;
use kernoid_store::events::{InlineFuture, aggregate::CommandError, inline};
use serde_json::{Value, json};
use uuid::Uuid;
use webauthn::{Assertion, Credential};

use crate::{
    Identity, IdentityError, Result,
    account::{Account, AccountEvent, AccountInfo, project},
    session::{CHECK_PASSKEY, ClientMeta, NewSession, SessionInfo},
    throttle::{FAILURES_PER_ADDRESS, Outcome, address_key},
};

const CHALLENGE_LIFETIME: Duration = Duration::from_secs(5 * 60);
/// Logins begun per client address in a window: the login page begins one each time it opens, and an office may share
/// one address.
const STARTS_PER_ADDRESS: i32 = 300;

/// Who the passkeys are for: the instance.
#[derive(Debug, Clone)]
pub struct RelyingParty {
    /// The RP ID: the instance's `passkey_rp_id` – its first domain unless set otherwise.
    pub id: String,
    /// Where passkeys may be used: the instance's domains, and its own login UI. Origins the RP ID does not cover
    /// need the RP ID's `/.well-known/webauthn` to list them (WebAuthn Level 3, related origins).
    pub origins: Vec<url::Url>,
    pub name: String,
}

/// A WebAuthn challenge for the browser: `options` go to `navigator.credentials.create()` or `.get()`, the answer
/// comes back with `id`.
#[derive(Debug, Clone)]
pub struct Challenge {
    pub id: String,
    pub options: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyInfo {
    pub id: Uuid,
    pub name: String,
    pub created_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
}

/// The relying party, if passkeys can work for it.
fn usable(rp: &RelyingParty) -> Result<()> {
    webauthn::usable(rp).map_err(|error| IdentityError::Refused(format!("passkeys are not available here: {error}")))
}

fn new_challenge() -> Result<Vec<u8>> {
    webauthn::challenge().ok_or_else(|| IdentityError::Refused("no randomness available".into()))
}

/// The challenge of a ceremony's stored state.
fn challenge_of(state: &Value) -> Result<Vec<u8>> {
    state
        .get("challenge")
        .and_then(Value::as_str)
        .and_then(|text| webauthn::decode(text).ok())
        .ok_or(IdentityError::PasskeyRejected)
}

/// Every failure of a ceremony is the same answer.
fn invalid<E>(_: E) -> IdentityError {
    IdentityError::PasskeyRejected
}

impl Identity {
    async fn store_challenge(
        &self,
        instance: Uuid,
        purpose: &str,
        account: Option<Uuid>,
        session: Option<Uuid>,
        state: Value,
        options: Value,
    ) -> Result<Challenge> {
        let id = format!("wac1.{}", kernoid_codec::base64::hex::encode(kernoid_crypt::secret::random::<24>()?));
        sqlx::query!(
            "INSERT INTO webauthn_challenges (id, instance_id, purpose, account_id, session_id, state, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(secs => $7))",
            id,
            instance,
            purpose,
            account,
            session,
            state,
            CHALLENGE_LIFETIME.as_secs() as f64,
        )
        .execute(self.pool())
        .await?;
        Ok(Challenge { id, options })
    }

    /// Takes a challenge for one use: whatever happens next, it is gone.
    async fn take_challenge(&self, instance: Uuid, id: &str, purpose: &str, session: Option<Uuid>) -> Result<Value> {
        sqlx::query_scalar!(
            "DELETE FROM webauthn_challenges
             WHERE id = $1 AND instance_id = $2 AND purpose = $3 AND session_id IS NOT DISTINCT FROM $4
               AND expires_at > now()
             RETURNING state",
            id,
            instance,
            purpose,
            session,
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or(IdentityError::PasskeyRejected)
    }

    async fn stored_passkeys(&self, account: Uuid) -> Result<Vec<(Uuid, Credential)>> {
        let rows = sqlx::query!("SELECT id, credential FROM account_passkeys WHERE account_id = $1", account)
            .fetch_all(self.pool())
            .await?;
        rows.into_iter()
            .map(|row| {
                let credential = Credential::from_stored(&row.credential)
                    .map_err(|webauthn::Rejected(why)| IdentityError::Refused(why.into()))?;
                Ok((row.id, credential))
            })
            .collect()
    }

    /// Keeps the counter and backup state current after a use (a counter going backwards was refused as a sign of a
    /// cloned key).
    async fn note_use(&self, id: Uuid, credential: &Credential, changed: bool) -> Result<()> {
        if changed {
            sqlx::query!("UPDATE account_passkeys SET credential = $2 WHERE id = $1", id, credential.to_stored())
                .execute(self.pool())
                .await?;
        }
        sqlx::query!("UPDATE account_passkeys SET last_used_at = now() WHERE id = $1", id).execute(self.pool()).await?;
        Ok(())
    }

    /// Starts registering a passkey for the session's account.
    pub async fn start_passkey_registration(
        &self,
        rp: &RelyingParty,
        instance: Uuid,
        token: &str,
    ) -> Result<Challenge> {
        usable(rp)?;
        let session = self.factor_session(instance, token).await?;
        let account = &session.account;
        let existing: Vec<Vec<u8>> =
            self.stored_passkeys(account.id).await?.into_iter().map(|(_, credential)| credential.id).collect();
        let challenge = new_challenge()?;
        let options = webauthn::creation_options(
            rp,
            &challenge,
            account.id.as_bytes(),
            &account.address,
            &account.display_name,
            &existing,
        );
        let state = json!({ "challenge": webauthn::encode(&challenge), "account": account.id });
        self.store_challenge(instance, "registration", Some(account.id), Some(session.id), state, options).await
    }

    /// Finishes registering: checks the browser's answer and stores the passkey under `name`; returns its id.
    pub async fn finish_passkey_registration(
        &self,
        rp: &RelyingParty,
        instance: Uuid,
        token: &str,
        challenge: &str,
        name: &str,
        credential: &Value,
    ) -> Result<Uuid> {
        usable(rp)?;
        let session = self.factor_session(instance, token).await?;
        let name = crate::valid_name(name)?;
        let state = self.take_challenge(instance, challenge, "registration", Some(session.id)).await?;
        if state.get("account").and_then(Value::as_str) != Some(session.account.id.to_string().as_str()) {
            return Err(IdentityError::PasskeyRejected);
        }
        let passkey = webauthn::finish_registration(rp, &challenge_of(&state)?, credential).map_err(invalid)?;
        let (id, account) = (Uuid::now_v7(), session.account.id);
        let (credential_id, stored, stored_name) = (passkey.id.clone(), passkey.to_stored(), name.clone());
        let store = inline(move |connection, events| {
            let (credential_id, stored, name) = (credential_id.clone(), stored.clone(), stored_name.clone());
            Box::pin(async move {
                project(connection, events).await?;
                sqlx::query!(
                    "INSERT INTO account_passkeys (id, account_id, name, credential_id, credential)
                     VALUES ($1, $2, $3, $4, $5)",
                    id,
                    account,
                    name,
                    credential_id,
                    stored,
                )
                .execute(&mut *connection)
                .await?;
                Ok(())
            }) as InlineFuture<'_>
        });
        self.events
            .execute_with(
                instance,
                session.account.tenant,
                &account.to_string(),
                &format!("account:{account}"),
                |_: &Account| Ok(vec![AccountEvent::PasskeyAdded { id, name: name.clone() }]),
                store,
            )
            .await
            .map_err(|error| match error {
                CommandError::Store(kernoid_store::events::Error::Database(sqlx::Error::Database(database)))
                    if database.is_unique_violation() =>
                {
                    IdentityError::Exists("the passkey")
                }
                other => IdentityError::from(other),
            })?;
        // As for a first TOTP code: whoever just made it, with user verification, has it.
        self.add_session_check(instance, &session, CHECK_PASSKEY).await?;
        Ok(id)
    }

    /// The passkeys of the session's account.
    pub async fn passkeys(&self, instance: Uuid, token: &str) -> Result<Vec<PasskeyInfo>> {
        let session = self.own_session(instance, token).await?;
        let rows = sqlx::query!(
            "SELECT id, name, created_at, last_used_at FROM account_passkeys WHERE account_id = $1 ORDER BY created_at",
            session.account.id,
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| PasskeyInfo {
                id: row.id,
                name: row.name,
                created_at: row.created_at.to_jiff(),
                last_used_at: row.last_used_at.map(|t| t.to_jiff()),
            })
            .collect())
    }

    /// Removes one of the session's account's passkeys.
    pub async fn remove_passkey(&self, instance: Uuid, token: &str, passkey: Uuid) -> Result<()> {
        let session = self.factor_session(instance, token).await?;
        self.keeping_ways(instance, session.account.tenant)
            .events
            .execute_with(
                instance,
                session.account.tenant,
                &session.account.id.to_string(),
                &format!("account:{}", session.account.id),
                |state: &Account| {
                    if !state.passkeys.contains(&passkey) {
                        return Err(IdentityError::NotFound("the passkey"));
                    }
                    Ok(vec![AccountEvent::PasskeyRemoved { id: passkey }])
                },
                |c, e| Box::pin(project(c, e)),
            )
            .await
            .map(drop)
            .map_err(IdentityError::from)
    }

    /// Starts a passkey check of an existing session.
    pub async fn start_passkey_check(&self, rp: &RelyingParty, instance: Uuid, token: &str) -> Result<Challenge> {
        usable(rp)?;
        let session = self.session(instance, token).await?;
        let allowed: Vec<Vec<u8>> =
            self.stored_passkeys(session.account.id).await?.into_iter().map(|(_, credential)| credential.id).collect();
        if allowed.is_empty() {
            return Err(IdentityError::Refused("the account has no passkey".into()));
        }
        let challenge = new_challenge()?;
        let options = webauthn::request_options(rp, &challenge, &allowed, false);
        let state = json!({ "challenge": webauthn::encode(&challenge) });
        self.store_challenge(instance, "authentication", Some(session.account.id), Some(session.id), state, options)
            .await
    }

    /// Finishes a passkey check: the session has passed `passkey`.
    pub async fn finish_passkey_check(
        &self,
        rp: &RelyingParty,
        instance: Uuid,
        token: &str,
        challenge: &str,
        credential: &Value,
    ) -> Result<SessionInfo> {
        usable(rp)?;
        let session = self.session(instance, token).await?;
        let state = self.take_challenge(instance, challenge, "authentication", Some(session.id)).await?;
        let assertion = Assertion::from_json(credential).map_err(invalid)?;
        // A passkey that names a user names this account.
        if assertion.user_handle.as_deref().is_some_and(|handle| handle != session.account.id.as_bytes()) {
            return Err(IdentityError::PasskeyRejected);
        }
        let (id, mut passkey) = self
            .stored_passkeys(session.account.id)
            .await?
            .into_iter()
            .find(|(_, passkey)| passkey.id == assertion.credential_id)
            .ok_or(IdentityError::PasskeyRejected)?;
        let changed =
            webauthn::verify_assertion(rp, &challenge_of(&state)?, &assertion, &mut passkey).map_err(invalid)?;
        self.note_use(id, &passkey, changed).await?;
        self.add_session_check(instance, &session, CHECK_PASSKEY).await?;
        self.session(instance, token).await
    }

    /// Starts a login with a discoverable passkey: no address, no session yet.
    pub async fn start_passkey_login(
        &self,
        rp: &RelyingParty,
        instance: Uuid,
        client: &ClientMeta,
    ) -> Result<Challenge> {
        usable(rp)?;
        if let Some(address) = client.address {
            // Each keeps a challenge for five minutes, though nobody logged in.
            let key = format!("passkey-start:{}", address_key(address));
            self.count_request(instance, &key, STARTS_PER_ADDRESS).await?;
        }
        let challenge = new_challenge()?;
        let options = webauthn::request_options(rp, &challenge, &[], true);
        let state = json!({ "challenge": webauthn::encode(&challenge) });
        self.store_challenge(instance, "login", None, None, state, options).await
    }

    /// Finishes a passkey login and creates a session with the check `passkey`.
    pub async fn finish_passkey_login(
        &self,
        rp: &RelyingParty,
        instance: Uuid,
        challenge: &str,
        credential: &Value,
        lifetime: Option<Duration>,
        client: &ClientMeta,
    ) -> Result<NewSession> {
        let keys: Vec<_> =
            client.address.map(|address| (address_key(address), FAILURES_PER_ADDRESS)).into_iter().collect();
        let attempt = self.begin_attempt(instance, &keys).await?;
        let found = self.passkey_login(rp, instance, challenge, credential).await;
        // One right passkey does not make up for the failures of the same address.
        let failed = matches!(&found, Err(error) if !matches!(error.cause(), IdentityError::Store(_)));
        self.settle(attempt, if failed { Outcome::Failed } else { Outcome::Undecided }).await?;
        let (id, passkey, changed, account) = found?;
        self.note_use(id, &passkey, changed).await?;
        if !account.active {
            return Err(IdentityError::AccountDeactivated);
        }
        let lifetime = lifetime.unwrap_or(crate::session::DEFAULT_LIFETIME);
        if lifetime.is_zero() || lifetime > crate::session::MAX_LIFETIME {
            return Err(IdentityError::Refused("a session lives at most 30 days".into()));
        }
        self.open_session(instance, account, vec![CHECK_PASSKEY.to_owned()], lifetime, client).await
    }

    async fn passkey_login(
        &self,
        rp: &RelyingParty,
        instance: Uuid,
        challenge: &str,
        credential: &Value,
    ) -> Result<(Uuid, Credential, bool, AccountInfo)> {
        usable(rp)?;
        let state = self.take_challenge(instance, challenge, "login", None).await?;
        let assertion = Assertion::from_json(credential).map_err(invalid)?;
        // A discoverable passkey names its account by the handle given at registration: the account's id.
        let user = assertion
            .user_handle
            .as_deref()
            .and_then(|handle| Uuid::from_slice(handle).ok())
            .ok_or(IdentityError::PasskeyRejected)?;
        let credential_id = assertion.credential_id.clone();
        let row = sqlx::query!(
            r#"SELECT p.id, p.credential, t.instance_id, a.tenant_id, a.display_name, coalesce(a.primary_address, a.username, a.email, '') AS "primary_address!", a.primary_address IS NOT NULL AS "native!",
                      (a.active AND t.active) AS "active!"
               FROM account_passkeys p JOIN accounts a ON a.id = p.account_id JOIN tenants t ON t.id = a.tenant_id
               WHERE p.credential_id = $1 AND p.account_id = $2"#,
            credential_id,
            user,
        )
        .fetch_optional(self.pool())
        .await?
        .filter(|row| row.instance_id == instance)
        .ok_or(IdentityError::PasskeyRejected)?;
        let mut passkey = Credential::from_stored(&row.credential).map_err(invalid)?;
        let changed =
            webauthn::verify_assertion(rp, &challenge_of(&state)?, &assertion, &mut passkey).map_err(invalid)?;
        let account = AccountInfo {
            instance,
            tenant: row.tenant_id,
            id: user,
            display_name: row.display_name,
            address: row.primary_address,
            native: row.native,
            active: row.active,
            shared: false,
            drive: false,
            service: false,
            removed: false,
        };
        Ok((row.id, passkey, changed, account))
    }

    /// Removes every TOTP secret, passkey, recovery code and app password of an account and ends its sessions and
    /// the logins of its apps, in one command – when someone has lost their devices.
    pub async fn reset_second_factors(&self, account: Uuid, creator: &str) -> Result<()> {
        let (instance, tenant) = self.account_owner(account).await?;
        // A proposed, unconfirmed secret is no factor yet, and no event says it is there.
        sqlx::query!("DELETE FROM account_totp WHERE account_id = $1 AND confirmed_at IS NULL", account)
            .execute(self.pool())
            .await?;
        let (store, by) = (self.events.clone(), creator.to_owned());
        let reset = inline(move |connection, events| {
            let (store, by) = (store.clone(), by.clone());
            Box::pin(async move {
                project(connection, events).await?;
                // What is logged in on the lost devices, apps included.
                let which = crate::app_login::AppLogins::of(account);
                crate::app_login::end(&store, connection, (instance, tenant), which, account, &by).await?;
                crate::session::end_sessions(&store, connection, (instance, tenant), account, None, &by).await
            }) as InlineFuture<'_>
        });
        self.events
            .execute_with(
                instance,
                tenant,
                &account.to_string(),
                creator,
                |state: &Account| {
                    let mut events = Vec::new();
                    events.extend(state.totp.then_some(AccountEvent::TotpRemoved));
                    events.extend(state.recovery_codes.then_some(AccountEvent::RecoveryCodesRemoved));
                    events.extend(state.passkeys.iter().map(|id| AccountEvent::PasskeyRemoved { id: *id }));
                    // The devices are lost: their app passwords go with the passkeys.
                    events.extend(state.no_app_passwords());
                    Ok::<_, IdentityError>(events)
                },
                reset,
            )
            .await
            .map(drop)
            .map_err(IdentityError::from)
    }
}
