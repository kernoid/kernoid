// SPDX-License-Identifier: AGPL-3.0-or-later
//! The background work of identity as jobs of the queue (KPR 0018, 3.4): schedules and their handlers – what the role
//! `worker` runs, and what a program that builds kernoid in runs in its own process (KPR 0009, 3). Each run is one job
//! of a schedule, whatever the number of workers; one of a schedule never runs beside another (its exclusive key).

use std::time::Duration;

use jiff::tz::TimeZone;
use kernoid_accounts::Identity;
use kernoid_passport::Oidc;
use kernoid_platform::jobs::kernoid_jobs::{Cron, NewSchedule, Outcome, Schedule};
use kernoid_platform::jobs::worker::{Handlers, JobContext};
use kernoid_platform::jobs::{Queue, QueueError};

/// The kinds – and names of the schedules – of identity's work.
pub const CLEAN_UP: &str = "kernoid.identity.clean_up";
pub const LOGOUT_NOTIFICATIONS: &str = "kernoid.oidc.logout_notifications";
pub const ROTATE_KEYS: &str = "kernoid.oidc.rotate_keys";
pub const ORDER_CERTIFICATES: &str = "kernoid.acme.order_certificates";
/// Digital credentials' trusted lists (KPR 0022, 9.2), read when due.
pub const TRUSTED_LISTS: &str = "kernoid.credentials.trusted_lists";
/// Digital credentials of deactivated or erased accounts revoked (KPR 0022, 10.4).
pub const REVOKE_INACTIVE: &str = "kernoid.credentials.revoke_inactive";

/// The prefix of kernoid's own schedules: those a worker no longer runs are removed when it starts (`put_schedules`).
pub const PREFIX: &str = "kernoid.";

/// A schedule of kernoid's: a cron expression in UTC, each run tried once – the next run does the work anyway.
pub fn every(name: &str, cron: &str) -> NewSchedule {
    let cron = Cron::parse(cron).expect("kernoid's own cron expressions parse");
    NewSchedule::new(name, name, Schedule::cron(cron, TimeZone::UTC)).max_attempts(1)
}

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
    /// The schedules: clean-up every ten minutes, logout notifications every five seconds, key rotation and
    /// certificates every hour, trusted lists of digital credentials looked at every five minutes (each is read when
    /// it is due), credentials of inactive accounts revoked every minute.
    pub fn schedules(&self) -> Vec<NewSchedule> {
        let mut schedules = vec![every(CLEAN_UP, "*/10 * * * *"), every(LOGOUT_NOTIFICATIONS, "*/5 * * * * *")];
        #[cfg(feature = "eudi")]
        schedules.push(every(TRUSTED_LISTS, "*/5 * * * *"));
        #[cfg(feature = "eudi")]
        schedules.push(every(REVOKE_INACTIVE, "* * * * *"));
        if self.config.key_rotation_days > 0 {
            schedules.push(every(ROTATE_KEYS, "@hourly"));
        }
        if self.orderer.is_some() {
            schedules.push(every(ORDER_CERTIFICATES, "@hourly"));
        }
        schedules
    }

    pub fn handlers(&self) -> Handlers {
        let work = self.clone();
        let mut handlers = Handlers::new()
            .on(CLEAN_UP, {
                let work = work.clone();
                move |_: JobContext, _| {
                    let work = work.clone();
                    async move { clean_up(&work.identity, &work.oidc).await }
                }
            })
            .on(LOGOUT_NOTIFICATIONS, {
                let oidc = work.oidc.clone();
                move |_: JobContext, _| {
                    let oidc = oidc.clone();
                    async move { logout_notifications(&oidc).await }
                }
            });
        #[cfg(feature = "eudi")]
        {
            let oidc = work.oidc.clone();
            handlers = handlers.on(TRUSTED_LISTS, move |_: JobContext, _| {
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
            let oidc = work.oidc.clone();
            handlers = handlers.on(REVOKE_INACTIVE, move |_: JobContext, _| {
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
            let work = work.clone();
            handlers = handlers.on(ROTATE_KEYS, move |_: JobContext, _| {
                let work = work.clone();
                async move { rotate_keys(&work.oidc, &work.db, &work.config).await }
            });
        }
        if let Some(orderer) = work.orderer.clone() {
            handlers = handlers.on(ORDER_CERTIFICATES, move |_: JobContext, _| {
                let orderer = orderer.clone();
                async move { order_certificates(&orderer).await }
            });
        }
        handlers
    }
}

/// Puts `schedules` and removes kernoid's own schedules (those named with `PREFIX`) that are not among them – a service
/// switched off takes its work with it.
pub async fn put_schedules(queue: &Queue, schedules: Vec<NewSchedule>) -> Result<(), QueueError> {
    let names: std::collections::HashSet<String> = schedules.iter().map(|schedule| schedule.name.clone()).collect();
    for schedule in schedules {
        queue.schedule_now(schedule).await?;
    }
    for existing in queue.schedules().await? {
        if existing.name.starts_with(PREFIX) && !names.contains(&existing.name) {
            queue.remove_schedule(&existing.name).await?;
        }
    }
    Ok(())
}

/// Removes ended and expired sessions, registrations, link access and failure counts, and what OpenID Connect keeps.
pub async fn clean_up(identity: &Identity, oidc: &Oidc) -> Outcome {
    let mut errors = Vec::new();
    if let Err(error) = identity.prune_registrations().await {
        errors.push(format!("expired registrations: {error}"));
    }
    if let Err(error) = identity.clean_up_file_link_access().await {
        errors.push(format!("expired link access: {error}"));
    }
    match identity.clean_up().await {
        Ok(cleaned) if cleaned.sessions > 0 || cleaned.failure_counts > 0 => {
            tracing::info!(sessions = cleaned.sessions, failure_counts = cleaned.failure_counts, "cleaned up");
        }
        Ok(_) => {}
        Err(error) => errors.push(format!("sessions: {error}")),
    }
    match oidc.clean_up().await {
        Ok(cleaned)
            if cleaned.auth_requests
                + cleaned.codes
                + cleaned.access_tokens
                + cleaned.refresh_tokens
                + cleaned.idp_logins
                + cleaned.logout_notifications
                > 0 =>
        {
            tracing::info!(
                auth_requests = cleaned.auth_requests,
                idp_logins = cleaned.idp_logins,
                codes = cleaned.codes,
                access_tokens = cleaned.access_tokens,
                refresh_tokens = cleaned.refresh_tokens,
                logout_notifications = cleaned.logout_notifications,
                "cleaned up"
            )
        }
        Ok(_) => {}
        Err(error) => errors.push(format!("OpenID Connect: {error}")),
    }
    if errors.is_empty() { Outcome::Done } else { Outcome::error(errors.join("; ")) }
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
