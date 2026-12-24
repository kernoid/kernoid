// SPDX-License-Identifier: AGPL-3.0-or-later
//! TOTP (RFC 6238): a further check of a session with a six-digit code from an app.
//!
//! - **Setting up** needs a recent session – with a second factor, if the account has one already (see
//!   [`Identity::factor_session`]): kernoid proposes a secret (160 bits,
//!   sealed with the main key, never in an event), the app shows it as a QR code from the `otpauth://` URI, and the
//!   first correct code confirms it (`account.totp_enabled`).
//! - **Checking:** HMAC-SHA1, six digits, 30-second steps (`kernoid_crypt::otp::Totp::DEFAULT`), one step of
//!   tolerance either way. Every code works once – the last accepted step is kept. Failed codes are limited like
//!   failed passwords (5 per 15 minutes per account).

use std::time::{SystemTime, UNIX_EPOCH};

use kernoid_crypt::{otp::Totp, secret};
use kernoid_store::{
    PgPool, Purpose,
    events::{InlineFuture, inline},
    rewrap::{Again, Place, Sealed},
};
use uuid::Uuid;

use crate::{
    Identity, IdentityError, Result,
    account::{Account, AccountEvent, project},
    session::{CHECK_TOTP, FAILURES_PER_NAME, SessionInfo},
};

/// What authenticator apps take without being told: HMAC-SHA1, six digits, 30-second steps.
const TOTP: Totp = Totp::DEFAULT;
/// Steps accepted before and after the current one.
const WINDOW: u64 = 1;
const SECRET_BYTES: usize = 20;

/// What the app needs to set TOTP up.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpSetup {
    /// The secret in base32, for typing it in.
    pub secret: String,
    /// `otpauth://totp/…`, for a QR code.
    pub uri: String,
    /// That URI as a QR code: an SVG image as a `data:` URL, for an `<img>`.
    pub qr_code: String,
}

impl std::fmt::Debug for TotpSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpSetup").finish_non_exhaustive()
    }
}

/// `uri` as a QR code (error correction M), drawn as SVG, in a `data:` URL – drawn by the server, so that a login UI
/// needs no QR library and builds no markup.
fn qr_code(uri: &str) -> Result<String> {
    use kernoid_codec::base64::STANDARD;
    let code = kernoid_codec::qr::QrCode::encode(uri.as_bytes())
        .map_err(|_| IdentityError::Refused("no QR code: the URI is too long".into()))?;
    Ok(format!("data:image/svg+xml;base64,{}", STANDARD.encode(code.svg(200))))
}

fn context(account: Uuid) -> Vec<u8> {
    format!("kernoid/totp/v1/{account}").into_bytes()
}

/// RFC 4648 base32, without padding – as `otpauth:` URIs carry secrets.
fn base32(bytes: &[u8]) -> String {
    kernoid_codec::base32::STANDARD_NO_PAD.encode(bytes)
}

fn now_step() -> u64 {
    TOTP.step_at(SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_secs())
}

impl Identity {
    fn secrets(&self) -> Result<&kernoid_store::MainKeys> {
        self.secrets.as_ref().ok_or_else(|| IdentityError::Refused("TOTP is not available here".into()))
    }

    /// Proposes a TOTP secret for the session's account; `issuer` names kernoid in the app.
    pub async fn start_totp(&self, instance: Uuid, token: &str, issuer: &str) -> Result<TotpSetup> {
        let session = self.factor_session(instance, token).await?;
        let account = session.account.id;
        let mut secret = zeroize::Zeroizing::new([0u8; SECRET_BYTES]);
        kernoid_crypt::secret::fill(secret.as_mut())?;
        let sealed = self
            .secrets()?
            .seal_secret(Purpose::Totp, &context(account), secret.as_ref())
            .map_err(|error| IdentityError::Refused(format!("cannot seal the secret: {error}")))?;
        let replaced = sqlx::query!(
            "INSERT INTO account_totp (account_id, secret_sealed) VALUES ($1, $2)
             ON CONFLICT (account_id) DO UPDATE SET secret_sealed = excluded.secret_sealed, last_step = NULL
             WHERE account_totp.confirmed_at IS NULL",
            account,
            sealed,
        )
        .execute(self.pool())
        .await?
        .rows_affected();
        if replaced == 0 {
            return Err(IdentityError::Exists("TOTP"));
        }
        let encoded = base32(secret.as_ref());
        let label = format!("{issuer}:{}", session.account.address);
        let uri = url::Url::parse_with_params(
            &format!("otpauth://totp/{}", kernoid_codec::percent::form::encode_component(&label)),
            &[
                ("secret", encoded.as_str()),
                ("issuer", issuer),
                ("algorithm", TOTP.algorithm.name()),
                ("digits", &TOTP.digits.to_string()),
                ("period", &TOTP.step.to_string()),
            ],
        )
        .map_err(|error| IdentityError::Refused(error.to_string()))?;
        let uri = String::from(uri);
        Ok(TotpSetup { secret: encoded, qr_code: qr_code(&uri)?, uri })
    }

    /// Confirms the proposed secret with a first code; TOTP is then on, and the session has passed it.
    pub async fn confirm_totp(&self, instance: Uuid, token: &str, code: &str) -> Result<()> {
        let session = self.factor_session(instance, token).await?;
        self.consume_code(instance, &session, code, false).await?;
        let account = session.account.id;
        let confirm = inline(move |connection, events| {
            Box::pin(async move {
                project(connection, events).await?;
                sqlx::query!("UPDATE account_totp SET confirmed_at = now() WHERE account_id = $1", account)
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
                |state: &Account| Ok(if state.totp { Vec::new() } else { vec![AccountEvent::TotpEnabled] }),
                confirm,
            )
            .await?;
        self.add_session_check(instance, &session, CHECK_TOTP).await
    }

    /// Removes TOTP from the session's account.
    pub async fn remove_totp(&self, instance: Uuid, token: &str) -> Result<()> {
        let session = self.factor_session(instance, token).await?;
        self.remove_totp_of(
            instance,
            session.account.tenant,
            session.account.id,
            &format!("account:{}", session.account.id),
        )
        .await
    }

    pub(crate) async fn remove_totp_of(
        &self,
        instance: Uuid,
        tenant: Uuid,
        account: Uuid,
        creator: &str,
    ) -> Result<()> {
        // Also removes a proposed, unconfirmed secret.
        sqlx::query!("DELETE FROM account_totp WHERE account_id = $1 AND confirmed_at IS NULL", account)
            .execute(self.pool())
            .await?;
        self.events
            .execute_with(
                instance,
                tenant,
                &account.to_string(),
                creator,
                |state: &Account| Ok(if state.totp { vec![AccountEvent::TotpRemoved] } else { Vec::new() }),
                |c, e| Box::pin(project(c, e)),
            )
            .await
            .map(drop)
            .map_err(IdentityError::from)
    }

    /// Checks a TOTP code as a further check of the session.
    pub async fn check_totp(&self, instance: Uuid, token: &str, code: &str) -> Result<SessionInfo> {
        let session = self.session(instance, token).await?;
        self.consume_code(instance, &session, code, true).await?;
        self.add_session_check(instance, &session, CHECK_TOTP).await?;
        self.session(instance, token).await
    }

    /// Accepts `code` once, for a confirmed secret (`confirmed`) or the proposed one; counts failures.
    async fn consume_code(&self, instance: Uuid, session: &SessionInfo, code: &str, confirmed: bool) -> Result<()> {
        let account = session.account.id;
        let keys = [(format!("totp:{account}"), FAILURES_PER_NAME)];
        let wrong = |error: &IdentityError| matches!(error, IdentityError::InvalidCode);
        self.attempt(instance, &keys, wrong, self.accept_code(account, code, confirmed)).await
    }

    async fn accept_code(&self, account: Uuid, code: &str, confirmed: bool) -> Result<()> {
        let sealed = sqlx::query_scalar!(
            "SELECT secret_sealed FROM account_totp WHERE account_id = $1 AND (confirmed_at IS NOT NULL) = $2",
            account,
            confirmed,
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or_else(|| IdentityError::Refused("TOTP is not set up".into()))?;
        let (secret, _) = self
            .secrets()?
            .open_secret(&context(account), &sealed)
            .map_err(|error| IdentityError::Refused(format!("cannot open the secret: {error}")))?;
        let accepted = match TOTP.matching_step(&secret, code, now_step(), WINDOW) {
            // Taken only if no later or equal step was used: a code works once.
            Some(step) => {
                sqlx::query!(
                    "UPDATE account_totp SET last_step = $2
                 WHERE account_id = $1 AND (last_step IS NULL OR last_step < $2)",
                    account,
                    step as i64,
                )
                .execute(self.pool())
                .await?
                .rows_affected()
                    == 1
            }
            None => false,
        };
        if accepted { Ok(()) } else { Err(IdentityError::InvalidCode) }
    }
}

/// How many recovery codes are generated at a time.
pub const RECOVERY_CODES: u32 = 10;
/// Characters of recovery codes: no 0/o, 1/i/l, so that a code read aloud or written down survives.
const RECOVERY_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
const RECOVERY_LENGTH: usize = 16;

/// The second factors an account has – for the login UI to know whether to ask for one or to set one up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecondFactors {
    pub totp: bool,
    pub passkeys: i64,
    pub recovery_codes_left: i64,
    /// The tenant requires a second factor.
    pub required: bool,
    /// Without one yet: the end of the tenant's grace period – set one up before.
    pub setup_due: Option<jiff::Timestamp>,
    /// This login has to pass a second factor before it reaches anything.
    pub needed: bool,
    /// A second factor would add something to this login: it did not pass the account's own, which changes to how one
    /// logs in need, or there is none and it passed one check alone.
    pub can_add: bool,
}

/// A code as typed: lower case, without dashes and spaces.
fn normalise_recovery(code: &str) -> String {
    code.chars().filter(|c| !matches!(c, '-' | ' ')).flat_map(char::to_lowercase).collect()
}

/// Bound to the account, so that the same code of two accounts has different hashes.
fn recovery_hash(account: Uuid, code: &str) -> [u8; 32] {
    secret::lookup_hash(
        [&b"kernoid/recovery-code/v1/"[..], account.as_bytes(), normalise_recovery(code).as_bytes()].concat(),
    )
}

/// `xxxx-xxxx-xxxx-xxxx` from 31 characters: about 79 bits, beyond guessing even offline.
fn new_recovery_code() -> Result<String> {
    let code = secret::code(RECOVERY_ALPHABET, RECOVERY_LENGTH)?;
    Ok(code.as_bytes().chunks(4).map(|part| std::str::from_utf8(part).expect("ascii")).collect::<Vec<_>>().join("-"))
}

impl Identity {
    /// Generates new recovery codes for the session's account (needs a [`factor_session`](Self::factor_session)); all earlier ones stop
    /// working. The codes are shown this once.
    pub async fn generate_recovery_codes(&self, instance: Uuid, token: &str) -> Result<Vec<String>> {
        let session = self.factor_session(instance, token).await?;
        let account = session.account.id;
        let codes = (0..RECOVERY_CODES).map(|_| new_recovery_code()).collect::<Result<Vec<_>>>()?;
        let hashes: Vec<Vec<u8>> = codes.iter().map(|code| recovery_hash(account, code).to_vec()).collect();
        let store = inline(move |connection, events| {
            let hashes = hashes.clone();
            Box::pin(async move {
                project(connection, events).await?;
                sqlx::query!("DELETE FROM account_recovery_codes WHERE account_id = $1", account)
                    .execute(&mut *connection)
                    .await?;
                sqlx::query!(
                    "INSERT INTO account_recovery_codes (code_hash, account_id) SELECT unnest($1::bytea[]), $2",
                    &hashes,
                    account,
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
                |_: &Account| Ok(vec![AccountEvent::RecoveryCodesGenerated { count: RECOVERY_CODES }]),
                store,
            )
            .await?;
        Ok(codes)
    }

    /// Uses a recovery code as a further check of the session: the code is used up.
    pub async fn check_recovery_code(&self, instance: Uuid, token: &str, code: &str) -> Result<SessionInfo> {
        let session = self.session(instance, token).await?;
        let account = session.account.id;
        let keys = [(format!("recovery:{account}"), FAILURES_PER_NAME)];
        let wrong = |error: &IdentityError| matches!(error, IdentityError::InvalidCode);
        self.attempt(instance, &keys, wrong, async {
            let used = sqlx::query!(
                "UPDATE account_recovery_codes SET used_at = now()
                 WHERE code_hash = $1 AND account_id = $2 AND used_at IS NULL",
                &recovery_hash(account, code)[..],
                account,
            )
            .execute(self.pool())
            .await?
            .rows_affected();
            if used == 1 { Ok(()) } else { Err(IdentityError::InvalidCode) }
        })
        .await?;
        self.add_session_check(instance, &session, crate::session::CHECK_RECOVERY).await?;
        self.session(instance, token).await
    }

    /// The second factors of the session's account.
    pub async fn second_factors(&self, instance: Uuid, token: &str) -> Result<SecondFactors> {
        let session = self.session(instance, token).await?;
        let row = sqlx::query!(
            r#"SELECT EXISTS (SELECT 1 FROM account_totp WHERE account_id = $1 AND confirmed_at IS NOT NULL) AS "totp!",
                      (SELECT count(*) FROM account_passkeys WHERE account_id = $1) AS "passkeys!",
                      (SELECT count(*) FROM account_recovery_codes WHERE account_id = $1 AND used_at IS NULL)
                          AS "recovery!""#,
            session.account.id,
        )
        .fetch_one(self.pool())
        .await?;
        let status = self.mfa_status(session.account.id).await?;
        Ok(SecondFactors {
            totp: row.totp,
            passkeys: row.passkeys,
            recovery_codes_left: row.recovery,
            required: status.required,
            setup_due: status.grace_until,
            needed: status.asks(&session.checks, false),
            can_add: status.can_add(&session.checks),
        })
    }
}

/// The secrets of authenticator apps, as something the main key seals.
pub fn under_main_key(pool: &PgPool) -> Place {
    Place::rows(
        pool,
        Purpose::Totp,
        |pool| async move {
            let rows = sqlx::query!("SELECT account_id, secret_sealed FROM account_totp").fetch_all(&pool).await?;
            Ok(rows
                .into_iter()
                .map(|row| Sealed { key: row.account_id, context: context(row.account_id), sealed: row.secret_sealed })
                .collect())
        },
        |pool, again: Again<Uuid>| async move {
            Ok(sqlx::query!(
                "UPDATE account_totp SET secret_sealed = $2 WHERE account_id = $1 AND secret_sealed = $3",
                again.key,
                again.new,
                again.old
            )
            .execute(&pool)
            .await?
            .rows_affected())
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_no_secrets() {
        let setup = TotpSetup { secret: "secret".into(), uri: "secret".into(), qr_code: "secret".into() };
        assert!(!format!("{setup:?}").contains("secret"));
        let token =
            crate::admin_token::NewAdminToken { token: "secret".into(), expires_in: std::time::Duration::from_secs(1) };
        assert!(!format!("{token:?}").contains("secret"));
    }

    #[test]
    fn recovery_codes() {
        let code = new_recovery_code().unwrap();
        assert_eq!(code.len(), 19);
        assert!(code.chars().all(|c| c == '-' || RECOVERY_ALPHABET.contains(&(c as u8))), "{code}");
        assert_ne!(code, new_recovery_code().unwrap());
        let account = Uuid::now_v7();
        assert_eq!(recovery_hash(account, &code), recovery_hash(account, &code.to_uppercase().replace('-', " ")));
        assert_ne!(recovery_hash(account, &code), recovery_hash(Uuid::now_v7(), &code));
    }

    /// Recovery codes generated before keep working: SHA-256 over a label, the account's id and the code as typed.
    #[test]
    fn recovery_hashes_stay_as_they_were() {
        let account = Uuid::parse_str("0193a2b4-0000-7000-8000-000000000001").unwrap();
        assert_eq!(
            kernoid_codec::base64::hex::encode(recovery_hash(account, "ABCD-2345 efgh-6789")),
            "3ed4dc300be8cb3365c8dd26d447ca8619228e4b7e74e083d28eabb529f41181"
        );
    }

    #[test]
    fn base32_round_trip() {
        assert_eq!(base32(b"12345678901234567890"), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(kernoid_codec::base32::STANDARD_NO_PAD.decode(base32(&[0xff; 20])).unwrap(), [0xff; 20]);
    }
}
