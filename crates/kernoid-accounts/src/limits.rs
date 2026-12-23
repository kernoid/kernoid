// SPDX-License-Identifier: AGPL-3.0-or-later
//! A tenant's limits (KPR 0021, 3.1): what it bounds for itself, for each of its accounts and for one of them – up to what
//! the installation allows –, and accounts whose sending is stopped. The counts are `kernoid_platform::limits`'.

use std::{collections::BTreeMap, fmt, str::FromStr};

use jiff::Timestamp;
use uuid::Uuid;

use crate::{
    Identity, IdentityError, Result,
    role::{Admin, Permission},
    tenant::{Tenant, TenantEvent},
};

/// Recipients an account or a tenant sends mail to per day.
pub const MAIL_SENT: &str = "mail.sent";
/// Recipients refused for good per hour, after which an account's sending is blocked.
pub const MAIL_REFUSED: &str = "mail.recipients_refused";

/// Whom a limit of a tenant is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LimitScope {
    /// All of the tenant together.
    Tenant,
    /// Each account that has no limit of its own.
    Accounts,
    Account(Uuid),
}

impl LimitScope {
    /// The scope of `kernoid_platform::limits` in `tenant`.
    pub fn key(self, tenant: Uuid) -> String {
        match self {
            Self::Tenant => format!("tenant:{tenant}"),
            Self::Accounts => format!("accounts-of:{tenant}"),
            Self::Account(account) => format!("account:{account}"),
        }
    }
}

impl fmt::Display for LimitScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tenant => f.write_str("tenant"),
            Self::Accounts => f.write_str("accounts"),
            Self::Account(account) => account.fmt(f),
        }
    }
}

impl FromStr for LimitScope {
    type Err = IdentityError;

    fn from_str(scope: &str) -> Result<Self> {
        match scope {
            "tenant" => Ok(Self::Tenant),
            "accounts" => Ok(Self::Accounts),
            account => Uuid::parse_str(account)
                .map(Self::Account)
                .map_err(|_| IdentityError::Refused("a limit is for `tenant`, `accounts` or an account's id".into())),
        }
    }
}

impl serde::Serialize for LimitScope {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for LimitScope {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
    }
}

/// What the installation allows where no limit is set; `None` for no limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LimitDefaults {
    pub mail_per_account: Option<u64>,
    pub mail_per_tenant: Option<u64>,
    pub refused_recipients: Option<u64>,
}

impl LimitDefaults {
    /// The default for a meter in a scope; an error for a meter that is not bounded there.
    pub fn of(&self, meter: &str, scope: LimitScope) -> Result<Option<u64>> {
        match (meter, scope) {
            (MAIL_SENT, LimitScope::Tenant) => Ok(self.mail_per_tenant),
            (MAIL_SENT, _) => Ok(self.mail_per_account),
            (MAIL_REFUSED, LimitScope::Accounts | LimitScope::Account(_)) => Ok(self.refused_recipients),
            (MAIL_REFUSED, LimitScope::Tenant) => {
                Err(IdentityError::Refused("refused recipients are counted per account".into()))
            }
            _ => Err(IdentityError::NotFound("the meter")),
        }
    }
}

/// Limits set in a tenant, by meter and scope: how much – `None` for no limit –, and whether the installation set them.
pub type SetLimits = BTreeMap<(String, LimitScope), (Option<u64>, bool)>;

/// Whether `most` allows more than `than`.
fn above(most: Option<u64>, than: Option<u64>) -> bool {
    match (most, than) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(most), Some(than)) => most > than,
    }
}

impl Identity {
    /// The limits set in a tenant.
    pub async fn limits_set(&self, tenant: Uuid) -> Result<SetLimits> {
        let instance = self.tenant_instance(tenant).await?;
        Ok(self.events.load::<Tenant>(instance, &tenant.to_string()).await?.state.limits)
    }

    /// Sets a limit of a tenant – or, with `None`, removes it, so that the wider one holds. Only the installation
    /// (`installation`) goes beyond what the wider one allows, and changes what it set itself.
    pub async fn set_limit(
        &self,
        tenant: Uuid,
        (meter, scope): (&str, LimitScope),
        most: Option<Option<u64>>,
        defaults: LimitDefaults,
        installation: bool,
        creator: &str,
    ) -> Result<()> {
        let default = defaults.of(meter, scope)?;
        let instance = self.tenant_instance(tenant).await?;
        self.tenant_command(instance, tenant, creator, None, |state| {
            if !state.exists {
                return Err(IdentityError::NotFound("the tenant"));
            }
            let set = state.limits.get(&(meter.to_owned(), scope)).copied();
            if set.is_some_and(|(_, by_installation)| by_installation) && !installation {
                return Err(IdentityError::Forbidden(Permission::TenantsManage));
            }
            let Some(most) = most else {
                let removed = TenantEvent::LimitRemoved { meter: meter.to_owned(), scope };
                return Ok(set.map(|_| removed).into_iter().collect());
            };
            let wider = match scope {
                LimitScope::Account(_) => state.limits.get(&(meter.to_owned(), LimitScope::Accounts)),
                _ => None,
            };
            if !installation && above(most, wider.map_or(default, |(most, _)| *most)) {
                return Err(IdentityError::Forbidden(Permission::TenantsManage));
            }
            if set == Some((most, installation)) {
                return Ok(Vec::new());
            }
            Ok(vec![TenantEvent::LimitSet { meter: meter.to_owned(), scope, most, installation }])
        })
        .await
    }

    /// The same for an administrator: with `policies.manage`, and as the installation with `tenants.manage`. A limit of
    /// one account needs every permission the account holds, too.
    pub async fn admin_set_limit(
        &self,
        admin: &Admin,
        meter: &str,
        scope: LimitScope,
        most: Option<Option<u64>>,
        defaults: LimitDefaults,
    ) -> Result<()> {
        admin.require(Permission::PoliciesManage)?;
        let mut acting = self.acting(admin, Permission::PoliciesManage);
        if let LimitScope::Account(account) = scope {
            self.admin_account(admin, account).await?;
            self.require_over(admin, account).await?;
            acting = acting.under(|conditions| conditions.over.push(account));
        }
        let installation = admin.rights().holds(Permission::TenantsManage);
        if installation {
            acting = acting.acting(admin, Permission::TenantsManage);
        }
        acting.set_limit(admin.tenant(), (meter, scope), most, defaults, installation, &admin.creator()).await
    }

    /// Stops an account's sending until `until`, or until it is lifted; replaces a block that is there.
    pub async fn block_sending(&self, account: Uuid, until: Option<Timestamp>, creator: &str) -> Result<()> {
        if until.is_some_and(|until| until <= Timestamp::now()) {
            return Err(IdentityError::Refused("the end of the block is over".into()).at("until"));
        }
        self.sending_event(account, TenantEvent::SendingBlocked { account, until }, creator).await
    }

    /// Lifts the block of an account's sending, whoever or whatever set it.
    pub async fn unblock_sending(&self, account: Uuid, creator: &str) -> Result<()> {
        self.sending_event(account, TenantEvent::SendingUnblocked { account }, creator).await
    }

    async fn sending_event(&self, account: Uuid, event: TenantEvent, creator: &str) -> Result<()> {
        let info = self.account(account).await?;
        self.tenant_command(info.instance, info.tenant, creator, None, |_| Ok(vec![event.clone()])).await
    }

    /// Stops an account's sending, for an administrator who holds `accounts.manage` and all the account holds.
    pub async fn admin_block_sending(&self, admin: &Admin, account: Uuid, until: Option<Timestamp>) -> Result<()> {
        self.over_account(admin, account).await?.block_sending(account, until, &admin.creator()).await
    }

    pub async fn admin_unblock_sending(&self, admin: &Admin, account: Uuid) -> Result<()> {
        self.over_account(admin, account).await?.unblock_sending(account, &admin.creator()).await
    }
}
