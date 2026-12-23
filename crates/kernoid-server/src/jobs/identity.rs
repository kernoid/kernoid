// SPDX-License-Identifier: AGPL-3.0-or-later
//! The background work of identity: sessions, logouts, signing keys, certificates, digital credentials.

use std::time::Duration;

use kernoid_accounts::Identity;
use kernoid_passport::Oidc;
use kernoid_platform::jobs::kernoid_jobs::Outcome;

use super::{Round, Work};

/// The kinds – and names of the schedules – of identity's work.
pub const CLEAN_UP: &str = "kernoid.identity.clean_up";
pub const LOGOUT_NOTIFICATIONS: &str = "kernoid.oidc.logout_notifications";
pub const ROTATE_KEYS: &str = "kernoid.oidc.rotate_keys";
pub const ORDER_CERTIFICATES: &str = "kernoid.acme.order_certificates";
/// Digital credentials' trusted lists (KPR 0022, 9.2), read when due.
pub const TRUSTED_LISTS: &str = "kernoid.credentials.trusted_lists";
/// Digital credentials of deactivated or erased accounts revoked (KPR 0022, 10.4).
pub const REVOKE_INACTIVE: &str = "kernoid.credentials.revoke_inactive";

/// What identity's work needs.
#[derive(Debug, Clone)]
pub struct IdentityWork {
    pub identity: Identity,
    pub oidc: Oidc,
    pub db: kernoid_store::PgPool,
    pub config: kernoid_config::Oidc,
    /// Certificates from an ACME CA, when `[acme]` is configured.
    pub orderer: Option<crate::acme::Orderer>,
}

impl IdentityWork {
    /// Clean-up every ten minutes, logout notifications every five seconds, key rotation and certificates every hour,
    /// trusted lists of digital credentials looked at every five minutes (each is read when it is due), credentials of
    /// inactive accounts revoked every minute.
    pub fn work(&self) -> Work {
        let (identity, oidc) = (self.identity.clone(), self.oidc.clone());
        let mut work = Work::new().every(CLEAN_UP, "*/10 * * * *", move |job| {
            let (identity, oidc) = (identity.clone(), oidc.clone());
            async move { clean_up(Round::new(&job), &identity, &oidc).await }
        });
        let oidc = self.oidc.clone();
        work = work.every(LOGOUT_NOTIFICATIONS, "*/5 * * * * *", move |_| {
            let oidc = oidc.clone();
            async move { logout_notifications(&oidc).await }
        });
        #[cfg(feature = "eudi")]
        {
            let oidc = self.oidc.clone();
            work = work.every(TRUSTED_LISTS, "*/5 * * * *", move |_| {
                let oidc = oidc.clone();
                async move {
                    match oidc.refresh_trusted_lists().await {
                        Ok(read) => {
                            if read > 0 {
                                tracing::info!(lists = read, "trusted lists read");
                            }
                            Outcome::Done
                        }
                        Err(error) => Outcome::error(format!("trusted lists: {error}")),
                    }
                }
            });
            let oidc = self.oidc.clone();
            work = work.every(REVOKE_INACTIVE, "* * * * *", move |_| {
                let oidc = oidc.clone();
                async move {
                    match oidc.revoke_inactive_credentials().await {
                        Ok(revoked) => {
                            if revoked > 0 {
                                tracing::info!(revoked, "credentials of inactive accounts revoked");
                            }
                            Outcome::Done
                        }
                        Err(error) => Outcome::error(format!("revoking credentials: {error}")),
                    }
                }
            });
        }
        if self.config.key_rotation_days > 0 {
            let this = self.clone();
            work = work.every(ROTATE_KEYS, "@hourly", move |_| {
                let this = this.clone();
                async move { rotate_keys(&this.oidc, &this.db, &this.config).await }
            });
        }
        if let Some(orderer) = self.orderer.clone() {
            work = work.every(ORDER_CERTIFICATES, "@hourly", move |_| {
                let orderer = orderer.clone();
                async move { order_certificates(&orderer).await }
            });
        }
        work
    }
}

/// Removes ended and expired sessions, registrations, codes, link access and failure counts, and what OpenID Connect keeps.
async fn clean_up(mut round: Round<'_>, identity: &Identity, oidc: &Oidc) -> Outcome {
    round.note("expired registrations", identity.prune_registrations().await);
    round.note("expired password links", identity.prune_password_links().await);
    round.note("expired codes for contact addresses", identity.prune_contact_codes().await);
    round.note("expired link access", identity.clean_up_file_link_access().await);
    if let Some(cleaned) = round.note("sessions", identity.clean_up().await)
        && cleaned.sessions + cleaned.failure_counts > 0
    {
        tracing::info!(sessions = cleaned.sessions, failure_counts = cleaned.failure_counts, "cleaned up");
    }
    if let Some(cleaned) = round.note("OpenID Connect", oidc.clean_up().await)
        && cleaned != Default::default()
    {
        tracing::info!(
            auth_requests = cleaned.auth_requests,
            idp_logins = cleaned.idp_logins,
            codes = cleaned.codes,
            access_tokens = cleaned.access_tokens,
            refresh_tokens = cleaned.refresh_tokens,
            logout_notifications = cleaned.logout_notifications,
            "cleaned up"
        );
    }
    round.end()
}

/// Back-channel logout: queues and delivers logout tokens.
pub async fn logout_notifications(oidc: &Oidc) -> Outcome {
    match oidc.deliver_logout_notifications().await {
        Ok(done) => {
            if done.delivered + done.failed > 0 {
                tracing::info!(delivered = done.delivered, failed = done.failed, "back-channel logout");
            }
            Outcome::Done
        }
        Err(error) => Outcome::error(format!("back-channel logout: {error}")),
    }
}

/// Rotates signing keys that are due. The advisory lock stays besides the schedule's key: a worker of an earlier
/// version, which rotates in a loop of its own, may run at the same time during an upgrade.
pub async fn rotate_keys(oidc: &Oidc, db: &kernoid_store::PgPool, config: &kernoid_config::Oidc) -> Outcome {
    let day = Duration::from_secs(24 * 60 * 60);
    let rotation = day * config.key_rotation_days;
    let publish = Duration::from_secs(60 * 60) * config.key_publish_hours;
    let keep = day * config.retired_key_days;
    let lock = match kernoid_store::lock::Lock::try_take(db, "signing key rotation").await {
        Ok(Some(lock)) => lock,
        Ok(None) => return Outcome::Done,
        Err(error) => return Outcome::error(format!("the key rotation lock: {error}")),
    };
    let outcome = match oidc.rotate_signing_keys(rotation, publish, keep).await {
        Ok(done) => {
            if done.added + done.activated + done.removed > 0 {
                tracing::info!(added = done.added, activated = done.activated, removed = done.removed, "signing keys");
            }
            Outcome::Done
        }
        Err(error) => Outcome::error(format!("key rotation: {error}")),
    };
    if let Err(error) = lock.release().await {
        tracing::warn!(%error, "releasing the key rotation lock");
    }
    outcome
}

pub async fn order_certificates(orderer: &crate::acme::Orderer) -> Outcome {
    match orderer.renew().await {
        Ok(done) => {
            if done.issued + done.failed > 0 {
                tracing::info!(issued = done.issued, failed = done.failed, "certificates");
            }
            Outcome::Done
        }
        Err(error) => Outcome::error(format!("ordering certificates: {error}")),
    }
}
