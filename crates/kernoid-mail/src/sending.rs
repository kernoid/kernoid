// SPDX-License-Identifier: AGPL-3.0-or-later
//! How much an account may send (KPR 0021, 3): recipients per day, for it and its tenant, and recipients refused per hour
//! – past that, its sending is blocked for a while, since that is how a stolen password shows first.

use jiff::SignedDuration;
pub use kernoid_platform::limits::{self, LimitError};
use kernoid_platform::limits::{Consequence, Count, Fails, Limits, Meter};
use uuid::Uuid;

use crate::{Mail, Result, srs};

/// Recipients of what accounts send, per day.
pub const SENT: Meter = Meter { name: "mail.sent", window: 86_400, fails: Fails::Closed };
/// Recipients refused for good, per hour.
pub const REFUSED: Meter = Meter { name: "mail.recipients_refused", window: 3600, fails: Fails::Open };
/// What too many refused recipients do.
pub const BLOCKED: Consequence =
    Consequence { meter: SENT.name, first: SignedDuration::from_hours(1), most: SignedDuration::from_hours(24) };

/// The limits of sending: the installation's defaults (`None`: no limit), and where tenants' bounds and counts are.
#[derive(Debug, Clone)]
pub struct Sending {
    pub limits: Limits,
    pub per_account: Option<u64>,
    pub per_tenant: Option<u64>,
    pub refused: Option<u64>,
}

/// The scope of a tenant as a whole.
pub fn tenant_scope(tenant: Uuid) -> String {
    format!("tenant:{tenant}")
}

/// Where a tenant's bound for each of its accounts is kept.
pub fn accounts_scope(tenant: Uuid) -> String {
    format!("accounts-of:{tenant}")
}

pub fn account_scope(account: Uuid) -> String {
    format!("account:{account}")
}

impl Sending {
    /// What an account's sending counts against.
    pub fn of_account(&self, account: Uuid, tenant: Uuid) -> Count {
        Count::new(account_scope(account), self.per_account).or_bound_of(accounts_scope(tenant))
    }

    pub fn of_tenant(&self, tenant: Uuid) -> Count {
        Count::new(tenant_scope(tenant), self.per_tenant)
    }

    pub fn refused_of(&self, account: Uuid, tenant: Uuid) -> Count {
        Count::new(account_scope(account), self.refused).or_bound_of(accounts_scope(tenant))
    }
}

impl Mail {
    /// With limits on sending; without them, nothing is counted.
    #[must_use]
    pub fn with_sending(mut self, sending: Sending) -> Self {
        self.sending = Some(sending);
        self
    }

    /// Counts a message of `account` to `recipients` recipients before it is sent, or refuses it.
    pub async fn count_sent(&self, account: Uuid, recipients: usize) -> Result<()> {
        let Some(sending) = &self.sending else { return Ok(()) };
        let tenant = self.account_tenant(account).await?;
        let counts = [sending.of_account(account, tenant), sending.of_tenant(tenant)];
        Ok(sending.limits.take(&SENT, recipients as u64, &counts).await?)
    }

    /// Counts recipients of `account` that were refused for good; too many block its sending. A failure is logged: what
    /// it counts happened already.
    pub async fn count_refused(&self, account: Uuid, recipients: usize) {
        let Some(sending) = &self.sending else { return };
        let counted = async {
            let tenant = self.account_tenant(account).await?;
            let count = sending.refused_of(account, tenant);
            sending.limits.record(&REFUSED, recipients as u64, &count, BLOCKED, &tenant_scope(tenant)).await?;
            Ok::<_, crate::MailError>(())
        };
        if let Err(error) = counted.await {
            tracing::warn!(%error, "counting refused recipients");
        }
    }

    /// The same for a message of the queue: only what its account sent itself counts – not what its rules forwarded or
    /// answered, which others cause.
    pub async fn count_refused_of(&self, message: Uuid, envelope_from: &str, recipients: usize) {
        if self.sending.is_none() || envelope_from.is_empty() || srs::is_srs(envelope_from) {
            return;
        }
        let account = sqlx::query_scalar!("SELECT account_id FROM outbound_messages WHERE id = $1", message)
            .fetch_optional(&self.pool)
            .await;
        match account {
            Ok(Some(Some(account))) => self.count_refused(account, recipients).await,
            Ok(_) => {}
            Err(error) => tracing::warn!(%error, "counting refused recipients"),
        }
    }
}
