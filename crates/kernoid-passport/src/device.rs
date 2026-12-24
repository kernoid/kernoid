// SPDX-License-Identifier: AGPL-3.0-or-later
//! The device authorization grant (RFC 8628): a device without a browser of its own – kernoid's terminal app – asks
//! for a login and shows a short **user code** and where to enter it. The person enters it on the login UI of any
//! other device, logs in there and confirms; meanwhile the device polls the token endpoint with its **device code**
//! and gets its tokens once the login is finished.
//!
//! The request is an auth request of its own kind (migration 0063): entering the user code hands its id to the login
//! UI, which answers it as any other – log in, second factor, consent –, and finishing it records the session
//! instead of issuing a code. Finishing asks for consent every time (RFC 8628, 5.4: someone may have been given a
//! user code that is not theirs). Entering user codes needs a session and is throttled per account, so that they
//! cannot be guessed (5.1); device codes are stored only as hashes.

use kernoid_accounts::{InstanceInfo, throttle::Outcome};
use serde::Serialize;

use crate::{
    Oidc, OidcError, Result, TokenRequest, TokenResponse,
    flow::{Grant, OFFLINE_SCOPE, issue, require_consent, revoke_family, scopes, session_lives, store},
    internal, lifetime, lookup_hash, random_secret,
};

/// The grant type of the token request (RFC 8628, 3.4).
pub const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// Letters of user codes: consonants only, so that no word is spelled and none is mistaken for another (RFC 8628,
/// 6.1) – 20 letters, eight of them: about 2.6 × 10¹⁰ codes.
const USER_CODE_LETTERS: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
const USER_CODE_LENGTH: usize = 8;
/// Wrong user codes an account may enter in the throttling window.
const USER_CODE_FAILURES: i32 = 10;
/// The interval grows by this much on each `slow_down` (RFC 8628, 3.5), up to a minute.
const SLOW_DOWN: i32 = 5;
const MAX_INTERVAL: i32 = 60;

/// The answer to a device authorization request (RFC 8628, 3.2).
#[derive(Clone, Serialize)]
pub struct DeviceAuthorization {
    pub device_code: String,
    /// As the person reads and types it: `BCDF-GHJK`.
    pub user_code: String,
    pub verification_uri: String,
    /// The same page with the user code filled in – for a QR code or a link.
    pub verification_uri_complete: String,
    pub expires_in: u64,
    pub interval: i32,
}

impl std::fmt::Debug for DeviceAuthorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceAuthorization")
            .field("verification_uri", &self.verification_uri)
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

/// A user code as stored: its letters, upper case, without the hyphen or spaces the person may have typed.
pub fn normal_user_code(entered: &str) -> Option<String> {
    let code: String = entered.chars().filter(|c| !matches!(c, '-' | ' ')).map(|c| c.to_ascii_uppercase()).collect();
    (code.len() == USER_CODE_LENGTH && code.bytes().all(|b| USER_CODE_LETTERS.contains(&b))).then_some(code)
}

fn new_user_code() -> Result<String> {
    Ok(kernoid_crypt::secret::code(USER_CODE_LETTERS, USER_CODE_LENGTH)?)
}

fn shown(code: &str) -> String {
    format!("{}-{}", &code[..4], &code[4..])
}

impl Oidc {
    /// Starts a device's login (RFC 8628, 3.1): checks the client and parks an auth request for the user code.
    pub async fn device_authorization(
        &self,
        instance: &InstanceInfo,
        client_id: Option<&str>,
        client_secret: Option<&str>,
        scope: Option<&str>,
    ) -> Result<DeviceAuthorization> {
        let client_id = client_id.ok_or(OidcError::InvalidClient)?;
        let client = self.authenticate_client(instance.id, client_id, client_secret).await?;
        let mut scopes = scopes(scope.unwrap_or("openid"));
        if !client.options.offline_access && !client.builtin {
            scopes.retain(|scope| scope != OFFLINE_SCOPE);
        }
        if !scopes.iter().any(|scope| scope == "openid") {
            return Err(OidcError::InvalidScope);
        }
        let device_code = random_secret("kdc1.")?;
        // A user code already pending is drawn again; with 2.6 × 10¹⁰ codes a second clash does not happen.
        for attempt in 0..3 {
            let user_code = new_user_code()?;
            let id = random_secret("ar1.")?;
            let inserted = sqlx::query!(
                "INSERT INTO auth_requests
                     (id, instance_id, application_id, redirect_uri, scopes, code_challenge, expires_at,
                      device_code_hash, user_code, poll_interval)
                 VALUES ($1, $2, $3, '', $4, '', now() + make_interval(secs => $5), $6, $7, $8)
                 ON CONFLICT (user_code) DO NOTHING",
                id,
                instance.id,
                client.id,
                &scopes,
                lifetime::DEVICE_REQUEST.as_secs() as f64,
                &lookup_hash(&device_code)[..],
                user_code,
                lifetime::DEVICE_INTERVAL,
            )
            .execute(self.pool())
            .await
            .map_err(store)?
            .rows_affected();
            if inserted == 1 {
                let verification_uri = format!("{}/device", self.login_url(instance));
                let mut complete = url::Url::parse(&verification_uri).map_err(internal)?;
                complete.query_pairs_mut().append_pair("user_code", &shown(&user_code));
                return Ok(DeviceAuthorization {
                    device_code,
                    user_code: shown(&user_code),
                    verification_uri,
                    verification_uri_complete: complete.into(),
                    expires_in: lifetime::DEVICE_REQUEST.as_secs(),
                    interval: lifetime::DEVICE_INTERVAL,
                });
            }
            tracing::debug!(attempt, "user code drawn twice");
        }
        Err(internal("no free user code"))
    }

    /// The auth request of a user code the person entered on the login UI, logged in with `session_token` – which
    /// the login UI then answers as any other. Wrong codes count against the account, and too many are refused
    /// for a while.
    pub async fn device_request(&self, instance: &InstanceInfo, session_token: &str, entered: &str) -> Result<String> {
        let session = self.identity.session(instance.id, session_token).await?;
        let keys = [(format!("user-code:{}", session.account.id), USER_CODE_FAILURES)];
        let attempt = self.identity.begin_attempt(instance.id, &keys).await?;
        let found = match normal_user_code(entered) {
            None => None,
            Some(code) => sqlx::query_scalar!(
                "SELECT id FROM auth_requests
                 WHERE user_code = $1 AND instance_id = $2 AND session_id IS NULL AND denied_at IS NULL
                   AND expires_at > now()",
                code,
                instance.id,
            )
            .fetch_optional(self.pool())
            .await
            .map_err(store)?,
        };
        // A right code does not start the count anew: it may be the person's own.
        let outcome = if found.is_none() { Outcome::Failed } else { Outcome::Undecided };
        self.identity.settle(attempt, outcome).await?;
        found.ok_or(OidcError::AuthRequestNotFound)
    }

    /// The token request of a device (RFC 8628, 3.4 and 3.5): its tokens once the person finished the login,
    /// otherwise `authorization_pending`, `slow_down`, `access_denied` or `expired_token`. A device code that comes
    /// back after it was used has been copied, and what was issued for it is withdrawn.
    pub(crate) async fn device_token(&self, instance: &InstanceInfo, request: &TokenRequest) -> Result<TokenResponse> {
        let client_id = request.client_id.as_deref().ok_or(OidcError::InvalidClient)?;
        let client = self.authenticate_client(instance.id, client_id, request.client_secret.as_deref()).await?;
        let device_code =
            request.device_code.as_deref().ok_or_else(|| OidcError::InvalidRequest("device_code is missing".into()))?;
        // Once the person finished the login: what it takes to issue tokens, before the transaction (as for a code).
        let finished = sqlx::query!(
            "SELECT r.id, r.scopes, s.id AS session, s.account_id, s.created_at, s.checks, s.expires_at
             FROM auth_requests r JOIN sessions s ON s.id = r.session_id
             WHERE r.device_code_hash = $1 AND r.instance_id = $2 AND r.application_id = $3 AND r.device_used_at IS NULL",
            &lookup_hash(device_code)[..],
            instance.id,
            client.id,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(store)?;
        let ready = match finished {
            None => None,
            Some(login) => {
                let grant = Grant {
                    account: login.account_id,
                    session: Some(login.session),
                    offline: login.scopes.iter().any(|scope| scope == OFFLINE_SCOPE),
                    family: login.id,
                    granted: login.scopes.clone(),
                    scopes: login.scopes,
                    nonce: None,
                    auth_time: login.created_at.to_jiff(),
                    checks: login.checks,
                    session_expires: login.expires_at.to_jiff(),
                };
                let access_token = self.access_token(instance, &client, &grant).await?;
                Some((login.session, grant, access_token))
            }
        };
        let mut tx = self.pool().begin().await.map_err(store)?;
        let found = sqlx::query!(
            r#"SELECT id, instance_id, application_id, denied_at, device_used_at,
                      expires_at > now() AS "fresh!",
                      COALESCE(polled_at + make_interval(secs => poll_interval) > now(), false) AS "early!",
                      poll_interval AS "poll_interval!"
               FROM auth_requests WHERE device_code_hash = $1
               FOR UPDATE"#,
            &lookup_hash(device_code)[..],
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(store)?
        .ok_or_else(|| OidcError::InvalidGrant("the device code is not valid".into()))?;
        if found.instance_id != instance.id || found.application_id != client.id {
            return Err(OidcError::InvalidGrant("the device code is not valid".into()));
        }
        if found.device_used_at.is_some() {
            revoke_family(&mut tx, &found.id).await?;
            tx.commit().await.map_err(store)?;
            tracing::warn!(application = %client.id, "device code presented after it was used; tokens revoked");
            return Err(OidcError::InvalidGrant("the device code is not valid".into()));
        }
        if found.denied_at.is_some() {
            return Err(OidcError::DeviceDenied);
        }
        if !found.fresh {
            return Err(OidcError::ExpiredToken);
        }
        // One finished between the two looks is told to ask again.
        let Some((session, grant, access_token)) = ready else {
            let (interval, error) = if found.early {
                ((found.poll_interval + SLOW_DOWN).min(MAX_INTERVAL), OidcError::SlowDown)
            } else {
                (found.poll_interval, OidcError::AuthorizationPending)
            };
            sqlx::query!(
                "UPDATE auth_requests SET polled_at = now(), poll_interval = $2 WHERE id = $1",
                found.id,
                interval,
            )
            .execute(&mut *tx)
            .await
            .map_err(store)?;
            tx.commit().await.map_err(store)?;
            return Err(error);
        };
        sqlx::query!("UPDATE auth_requests SET device_used_at = now(), user_code = NULL WHERE id = $1", found.id)
            .execute(&mut *tx)
            .await
            .map_err(store)?;
        session_lives(&mut tx, session).await?;
        require_consent(&mut tx, &client, grant.account, &grant.scopes).await?;
        let refresh_token = issue(&mut tx, instance, &client, &grant, &access_token).await?;
        tx.commit().await.map_err(store)?;
        self.respond(instance, client.id, &grant, access_token, refresh_token).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_codes() {
        let code = new_user_code().unwrap();
        assert_eq!(code.len(), 8);
        assert_eq!(normal_user_code(&shown(&code)).as_deref(), Some(code.as_str()));
        assert_eq!(normal_user_code("bcdf ghjk").as_deref(), Some("BCDFGHJK"));
        assert_eq!(normal_user_code("BCDF-GHJ"), None);
        // Vowels and digits are no letters of user codes.
        assert_eq!(normal_user_code("ABCD-EFGH"), None);
        assert_eq!(normal_user_code("BCDF-GHJ1"), None);
    }
}
