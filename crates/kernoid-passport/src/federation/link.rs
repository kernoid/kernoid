// SPDX-License-Identifier: AGPL-3.0-or-later
//! Which account a login at a provider belongs to: one linked before, one with the same address – at once or proposed to
//! its owner –, or a new one.

use std::time::Duration;

use jiff::Timestamp;
use kernoid_accounts::{Address, IdentityError, link::LinkInfo, session::ClientMeta};
use uuid::Uuid;

use super::{
    IdpInfo, IdpSummary,
    login::{Browser, IdpLoginResult, Resolved},
    refused,
};
use crate::{Oidc, OidcError, Result, internal, lookup_hash};

/// A pending proposal, as stored.
struct ProposalRow {
    id: Uuid,
    existing: Uuid,
    subject: String,
    email: String,
    display_name: Option<String>,
    checks: Vec<String>,
    auth_request: Option<String>,
    session_ends: Option<Timestamp>,
    /// Started from the account's own page.
    own: bool,
}

/// A proposal to link a provider login to an existing account, as the login UI shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkProposal {
    /// The provider's verified address, which the existing account has.
    pub email: String,
    pub provider: String,
    /// A separate account may be created instead.
    pub may_register: bool,
    /// The person started it on the account's own page (`email` is what that account logs in with): confirmed with that
    /// session, there is nothing to choose.
    pub own: bool,
}

impl Oidc {
    /// The account of an external identity: the linked one. For a login from an account's page, a proposal to link
    /// that account – whoever sent the browser to the provider is not necessarily who logged in there. Else, if the
    /// provider allows it and `email` is on a verified domain it serves (the tenant's, or any tenant's of the instance
    /// for an instance-wide provider), an existing one linked now, or a new one in that tenant. Otherwise an account
    /// with the provider's verified address is proposed for linking, and a provider open for registration creates an
    /// external account (KPR 0003, 3 and 5). With `sync_profile`, the display name follows the provider's at every
    /// login.
    pub(super) async fn resolve_account(
        &self,
        info: &IdpInfo,
        subject: &str,
        email: Option<&str>,
        name: Option<&str>,
        multi_factor: bool,
        link_account: Option<Uuid>,
    ) -> Result<Resolved> {
        let mut checks = vec![kernoid_accounts::session::CHECK_IDP.to_owned()];
        if multi_factor {
            checks.push(kernoid_accounts::session::CHECK_IDP_MFA.to_owned());
        }
        let creator = format!("identity_provider:{}", info.id);
        let name = name.map(str::trim).filter(|name| !name.is_empty());
        let linked = self.identity.account_by_link(info.id, subject).await?;
        if let Some(target) = link_account {
            return match linked {
                Some(account) if account.id != target => {
                    Err(refused("This login is linked to another account already."))
                }
                Some(_) => Ok(Resolved::Account(target, checks)),
                None => Ok(Resolved::Proposal {
                    existing: target,
                    subject: subject.to_owned(),
                    email: self.identity.account(target).await?.address,
                    name: name.map(str::to_owned),
                    checks,
                }),
            };
        }
        if let Some(account) = linked {
            if account.instance != info.instance || info.tenant.is_some_and(|tenant| tenant != account.tenant) {
                return Err(refused("The login could not be completed."));
            }
            if info.settings.sync_profile
                && let Some(name) = name
                && name != account.display_name
                && self.identity.rename_account(account.id, name, &creator).await.is_err()
            {
                tracing::warn!(idp = %info.id, account = %account.id, "the display name from the provider is not usable");
            }
            return Ok(Resolved::Account(account.id, checks));
        }
        let address = email.and_then(|email| Address::parse(email).ok());
        let target = match &address {
            Some(address) => self.identity.tenant_by_domain(&address.domain()).await?.filter(|holder| {
                holder.instance == info.instance && info.tenant.is_none_or(|tenant| tenant == holder.id)
            }),
            None => None,
        };
        let on_own_domain = target.is_some();
        if let (Some(address), Some(target)) = (&address, target) {
            if info.settings.auto_link
                && let Some(account) = self.identity.account_by_address(address).await?
                && account.tenant == target.id
            {
                // Whoever connects a provider decides which addresses it confirms: linking by address alone would give
                // them an administrator's account. One that holds any permission is proposed instead, below, and
                // linked once its owner has logged in as before.
                let identity = self.identity.over_powerless(info.instance, account.id);
                match identity.link_account(account.id, info.id, subject, &creator).await {
                    Ok(()) => return Ok(Resolved::Account(account.id, checks)),
                    Err(IdentityError::Forbidden(_)) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            if info.settings.auto_create && self.identity.account_by_address(address).await?.is_none() {
                let name = name.unwrap_or(address.as_str());
                let account = self.identity.add_account(target.id, address, name, &creator).await?;
                self.identity.link_account(account, info.id, subject, &creator).await?;
                return Ok(Resolved::Account(account, checks));
            }
        }
        // An account of the instance with this verified address: proposed, never linked unasked.
        if let Some(address) = &address
            && let Some(existing) = self.identity.contact_holder(info.instance, address.as_str()).await?
        {
            return Ok(Resolved::Proposal {
                existing,
                subject: subject.to_owned(),
                email: address.as_str().to_owned(),
                name: name.map(str::to_owned),
                checks,
            });
        }
        if let Some(tenant) = self.registration_tenant(info).await? {
            let name = name.or(address.as_ref().map(Address::as_str)).unwrap_or("New account");
            // A tenant decides what its own provider says: that confirms addresses on the tenant's verified domains, as
            // for linking and creating, and no others – they would be taken for the whole instance. The instance's
            // operator trusts the providers of the instance.
            let vouched = info.tenant.is_none() || on_own_domain;
            let email = address.as_ref().map(|address| (address.as_str(), vouched));
            let account = self.identity.add_external_account(tenant, name, email, &creator).await?;
            self.identity.link_account(account, info.id, subject, &creator).await?;
            return Ok(Resolved::Account(account, checks));
        }
        Err(refused("There is no kernoid account for this login. Ask your administrator."))
    }

    /// Where a provider open for registration creates accounts: its tenant, or – for a provider of the whole instance
    /// – the instance's registration tenant; only if that tenant allows registration.
    async fn registration_tenant(&self, info: &IdpInfo) -> Result<Option<Uuid>> {
        if !info.settings.register {
            return Ok(None);
        }
        let tenant = match info.tenant {
            Some(tenant) => Some(tenant),
            None => self.identity.instance(info.instance).await?.state.registration_tenant,
        };
        let Some(tenant) = tenant else { return Ok(None) };
        let state = self.identity.tenant(info.instance, tenant).await?.state;
        Ok((state.active && state.registration.allowed).then_some(tenant))
    }

    /// The proposal behind a one-time code from `/idp#link=…` – without using the code up.
    pub async fn link_proposal(&self, instance: Uuid, handoff: &str, browser: &Browser) -> Result<LinkProposal> {
        let (row, info) = self.proposal(instance, handoff, browser).await?;
        Ok(LinkProposal {
            email: row.email,
            provider: info.settings.name.clone(),
            may_register: !row.own && self.registration_tenant(&info).await?.is_some(),
            own: row.own,
        })
    }

    /// Links the provider login of a proposal to the account the person proved to be theirs by logging in to it
    /// (the session of `token`, which must be that account's and recent – the login that proved it, with the second
    /// factor if the account has one).
    pub async fn confirm_link(&self, instance: Uuid, handoff: &str, browser: &Browser, token: &str) -> Result<()> {
        let (row, info) = self.proposal(instance, handoff, browser).await?;
        let session = self.identity.factor_session(instance, token).await?;
        if session.account.id != row.existing {
            return Err(refused("Log in to the account with this address to link it."));
        }
        self.use_proposal(row.id).await?;
        self.identity.link_account(row.existing, info.id, &row.subject, &format!("account:{}", row.existing)).await?;
        Ok(())
    }

    /// Creates a separate account for the provider login of a proposal instead of linking it – where registration is
    /// open – and logs it in. Its contact address stays the other account's.
    pub async fn register_instead(
        &self,
        instance: Uuid,
        handoff: &str,
        browser: &Browser,
        lifetime: Option<Duration>,
        client: &ClientMeta,
    ) -> Result<IdpLoginResult> {
        let (row, info) = self.proposal(instance, handoff, browser).await?;
        if row.own {
            return Err(refused("This login was started to link it to an account."));
        }
        let tenant =
            self.registration_tenant(&info).await?.ok_or_else(|| refused("Registering is not possible here."))?;
        self.use_proposal(row.id).await?;
        let creator = format!("identity_provider:{}", info.id);
        let name = row.display_name.as_deref().unwrap_or(&row.email);
        let account = self.identity.add_external_account(tenant, name, None, &creator).await?;
        self.identity.link_account(account, info.id, &row.subject, &creator).await?;
        let multi_factor = row.checks.iter().any(|check| check == kernoid_accounts::session::CHECK_IDP_MFA);
        let session = self
            .identity
            .create_external_session(instance, account, multi_factor, lifetime, row.session_ends, client)
            .await?;
        Ok(IdpLoginResult { session, auth_request: row.auth_request })
    }

    async fn proposal(&self, instance: Uuid, handoff: &str, browser: &Browser) -> Result<(ProposalRow, IdpInfo)> {
        let invalid = || OidcError::Identity(IdentityError::InvalidSession);
        let (id, code) = handoff.split_once('.').ok_or_else(invalid)?;
        let id = Uuid::parse_str(id).map_err(|_| invalid())?;
        let row = sqlx::query!(
            r#"SELECT idp_id, proposal_account AS "existing!", subject AS "subject!", email AS "email!", display_name,
                      checks, auth_request_id, session_ends_at, link_account IS NOT NULL AS "own!"
               FROM idp_logins
               WHERE id = $1 AND instance_id = $2 AND handoff_hash = $3 AND used_at IS NULL AND expires_at > now()
                 AND proposal_account IS NOT NULL AND (browser_hash = $4 OR ($4::bytea IS NULL AND NOT $5))"#,
            id,
            instance,
            &lookup_hash(code)[..],
            browser.hash(),
            browser.own_page,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(invalid)?;
        let info = self.identity_provider(row.idp_id).await?;
        Ok((
            ProposalRow {
                id,
                existing: row.existing,
                subject: row.subject,
                email: row.email,
                display_name: row.display_name,
                checks: row.checks.unwrap_or_default(),
                auth_request: row.auth_request_id,
                session_ends: row.session_ends_at.map(|end| end.to_jiff()),
                own: row.own,
            },
            info,
        ))
    }

    async fn use_proposal(&self, id: Uuid) -> Result<()> {
        let used = sqlx::query!("UPDATE idp_logins SET used_at = now() WHERE id = $1 AND used_at IS NULL", id)
            .execute(self.pool())
            .await
            .map_err(internal)?;
        if used.rows_affected() == 1 { Ok(()) } else { Err(OidcError::Identity(IdentityError::InvalidSession)) }
    }

    /// The providers the token's account may link (KPR 0003, 3): the active ones of its tenant and of the whole
    /// instance.
    pub async fn linkable_providers(&self, instance: Uuid, token: &str) -> Result<Vec<IdpSummary>> {
        let session = self.identity.own_session(instance, token).await?;
        Ok(sqlx::query!(
            "SELECT id, name FROM identity_providers
             WHERE instance_id = $1 AND active AND (tenant_id IS NULL OR tenant_id = $2) ORDER BY name",
            instance,
            session.account.tenant,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?
        .into_iter()
        .map(|row| IdpSummary { id: row.id, name: row.name })
        .collect())
    }

    /// The external identities linked to the token's account, with their providers' names.
    pub async fn own_links(&self, instance: Uuid, token: &str) -> Result<Vec<(LinkInfo, String)>> {
        let session = self.identity.own_session(instance, token).await?;
        Ok(sqlx::query!(
            "SELECT l.idp_id, l.subject, l.created_at, p.name FROM account_links l
             JOIN identity_providers p ON p.id = l.idp_id
             WHERE l.account_id = $1 ORDER BY l.created_at",
            session.account.id,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?
        .into_iter()
        .map(|row| (LinkInfo { idp: row.idp_id, subject: row.subject, created_at: row.created_at.to_jiff() }, row.name))
        .collect())
    }
}
