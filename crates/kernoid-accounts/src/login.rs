// SPDX-License-Identifier: AGPL-3.0-or-later
//! Logins (KPR 0003, 2): an account is found by a native address, a username or its verified contact address – each
//! unique in the instance – in that order. Usernames and logging in with the contact address are the tenant's
//! choice (`tenant.login_policy_set`).

use uuid::Uuid;

use crate::{
    Address, AtMember, Identity, IdentityError, Result,
    account::{Account, AccountEvent, NewAccount},
    role::{Admin, Permission},
    tenant::{LoginPolicy, LoginPolicyUpdate, TenantEvent},
};

/// What an account may log in with besides its native addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginNames {
    pub username: Option<String>,
    /// The contact address.
    pub email: Option<String>,
    /// Proven by the person, or vouched for by an administrator: only then does it log in.
    pub email_verified: bool,
}

/// A username: 3–64 letters, digits, `.`, `-` and `_`, kept lower case; never an address.
pub fn valid_username(username: &str) -> Result<String> {
    let username = username.trim().to_lowercase();
    let length = username.chars().count();
    let allowed = |c: char| c.is_alphanumeric() || matches!(c, '.' | '-' | '_');
    if !(3..=64).contains(&length) || !username.chars().all(allowed) {
        return Err(IdentityError::Refused(
            "a username has 3 to 64 letters, digits, '.', '-' and '_' – and no '@'".into(),
        ));
    }
    Ok(username)
}

impl Identity {
    /// The account a login name finds at `instance` (KPR 0003, 2): a native address, a username, a verified contact
    /// address – in that order, each as the tenant allows.
    pub async fn find_login(&self, instance: Uuid, login: &str) -> Result<Option<Uuid>> {
        let login = login.trim();
        if let Ok(address) = Address::parse(login) {
            let native = sqlx::query_scalar!(
                "SELECT a.id FROM addresses ad JOIN accounts a ON a.id = ad.account_id
                 JOIN tenants t ON t.id = a.tenant_id WHERE ad.address = $1 AND t.instance_id = $2",
                address.as_str(),
                instance,
            )
            .fetch_optional(self.pool())
            .await?;
            if native.is_some() {
                return Ok(native);
            }
            return sqlx::query_scalar!(
                "SELECT e.account_id FROM account_emails e JOIN accounts a ON a.id = e.account_id
                 JOIN tenants t ON t.id = a.tenant_id
                 WHERE e.instance_id = $1 AND e.email = $2 AND t.email_login",
                instance,
                address.as_str(),
            )
            .fetch_optional(self.pool())
            .await
            .map_err(IdentityError::from);
        }
        sqlx::query_scalar!(
            "SELECT u.account_id FROM account_usernames u JOIN accounts a ON a.id = u.account_id
             JOIN tenants t ON t.id = a.tenant_id
             WHERE u.instance_id = $1 AND u.username = $2 AND t.usernames",
            instance,
            login.to_lowercase(),
        )
        .fetch_optional(self.pool())
        .await
        .map_err(IdentityError::from)
    }

    /// Whether a login name is taken at `instance`, whatever the tenants allow – for registering.
    pub async fn login_taken(&self, instance: Uuid, login: &str) -> Result<bool> {
        let login = login.trim().to_lowercase();
        sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM addresses ad JOIN tenants t ON t.id = ad.tenant_id
                              WHERE ad.address = $2)
                   OR EXISTS (SELECT 1 FROM account_emails WHERE instance_id = $1 AND email = $2)
                   OR EXISTS (SELECT 1 FROM account_usernames WHERE instance_id = $1 AND username = $2) AS "taken!""#,
            instance,
            login,
        )
        .fetch_one(self.pool())
        .await
        .map_err(IdentityError::from)
    }

    /// Gives an account a username (the tenant must allow usernames), or takes it away.
    pub async fn set_username(&self, account: Uuid, username: Option<&str>, creator: &str) -> Result<()> {
        let username = username.map(valid_username).transpose().at("username")?;
        let (instance, tenant) = self.account_owner(account).await?;
        if let Some(username) = &username {
            if !self.tenant(instance, tenant).await?.state.login_policy.usernames {
                return Err(IdentityError::Refused("the tenant does not use usernames".into()).at("username"));
            }
            let holder = sqlx::query_scalar!(
                "SELECT account_id FROM account_usernames WHERE instance_id = $1 AND username = $2",
                instance,
                username,
            )
            .fetch_optional(self.pool())
            .await?;
            if holder.is_some_and(|holder| holder != account) || self.login_taken_by_address(username).await? {
                return Err(IdentityError::Exists("the username").at("username"));
            }
        }
        self.account_command(instance, tenant, account, creator, None, |state: &Account| {
            crate::account::existing(state)?;
            crate::account::with_login(state)?;
            if state.username == username {
                return Ok(Vec::new());
            }
            Ok(vec![AccountEvent::UsernameSet { username: username.clone() }])
        })
        .await
    }

    async fn login_taken_by_address(&self, login: &str) -> Result<bool> {
        sqlx::query_scalar!(r#"SELECT EXISTS (SELECT 1 FROM addresses WHERE address = $1) AS "taken!""#, login)
            .fetch_one(self.pool())
            .await
            .map_err(IdentityError::from)
    }

    /// Sets the contact address – any domain. A verified one is a login and must not be another account's contact
    /// address or native address in the instance.
    pub async fn set_contact_email(
        &self,
        account: Uuid,
        email: Option<&str>,
        verified: bool,
        creator: &str,
    ) -> Result<()> {
        let email = email
            .map(|email| Address::parse(email).map_err(|error| IdentityError::Refused(error.to_string()).at("email")))
            .transpose()?
            .map(|email| email.as_str().to_owned());
        let (instance, tenant) = self.account_owner(account).await?;
        if let Some(email) = email.as_deref().filter(|_| verified)
            && let Some(holder) = self.contact_holder(instance, email).await?
            && holder != account
        {
            return Err(IdentityError::Exists("an account with this address").at("email"));
        }
        self.account_command(instance, tenant, account, creator, None, |state: &Account| {
            crate::account::existing(state)?;
            if state.email == email.clone().map(|email| (email, verified)) {
                return Ok(Vec::new());
            }
            Ok(vec![AccountEvent::EmailSet { email: email.clone(), verified }])
        })
        .await
    }

    /// The account's confirmed contact address.
    pub async fn contact_email(&self, account: Uuid) -> Result<Option<String>> {
        Ok(sqlx::query_scalar!(
            r#"SELECT email AS "email!" FROM accounts WHERE id = $1 AND email_verified AND email IS NOT NULL"#,
            account,
        )
        .fetch_optional(self.pool())
        .await?)
    }

    /// The account an address belongs to in the instance: as a native address or a verified contact address.
    pub async fn contact_holder(&self, instance: Uuid, email: &str) -> Result<Option<Uuid>> {
        let email = email.trim().to_lowercase();
        sqlx::query_scalar!(
            r#"SELECT ad.account_id AS "id!" FROM addresses ad JOIN tenants t ON t.id = ad.tenant_id
               WHERE ad.address = $2 AND t.instance_id = $1
               UNION ALL
               SELECT account_id FROM account_emails WHERE instance_id = $1 AND email = $2
               LIMIT 1"#,
            instance,
            email,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(IdentityError::from)
    }

    /// Sets how a tenant's accounts log in.
    pub async fn set_login_policy(&self, tenant: Uuid, new: LoginPolicy, creator: &str) -> Result<()> {
        self.change_login_policy(tenant, new.into(), creator).await
    }

    /// Changes a part of it, in one command: a change of another part made at the same time stays.
    pub async fn change_login_policy(&self, tenant: Uuid, change: LoginPolicyUpdate, creator: &str) -> Result<()> {
        let instance = self.tenant_instance(tenant).await?;
        self.tenant_command(instance, tenant, creator, None, |state| {
            if !state.exists {
                return Err(IdentityError::NotFound("the tenant"));
            }
            let old = state.login_policy;
            let new = LoginPolicy {
                usernames: change.usernames.unwrap_or(old.usernames),
                email_login: change.email_login.unwrap_or(old.email_login),
                password_reset: change.password_reset.unwrap_or(old.password_reset),
            };
            if new == old {
                return Ok(Vec::new());
            }
            let LoginPolicy { usernames, email_login, password_reset } = new;
            Ok(vec![TenantEvent::LoginPolicySet { usernames, email_login, password_reset }])
        })
        .await
    }

    /// Creates an account without a native address (KPR 0003, 1) in `tenant`: for logins with a provider, a username
    /// or a verified contact address – and files, if the tenant's rules give them. Returns its id.
    pub async fn add_external_account(
        &self,
        tenant: Uuid,
        display_name: &str,
        email: Option<(&str, bool)>,
        creator: &str,
    ) -> Result<Uuid> {
        let display_name = crate::valid_name(display_name).at("display_name")?;
        let instance = self.tenant_instance(tenant).await?;
        let tenant_state = self.tenant(instance, tenant).await?.state;
        if !tenant_state.active {
            return Err(IdentityError::Refused("the tenant is deactivated".into()));
        }
        let email = email
            .map(|(email, verified)| {
                Address::parse(email)
                    .map(|email| (email.as_str().to_owned(), verified))
                    .map_err(|error| IdentityError::Refused(error.to_string()).at("email"))
            })
            .transpose()?;
        if let Some((email, true)) = &email
            && self.contact_holder(instance, email).await?.is_some()
        {
            return Err(IdentityError::Exists("an account with this address").at("email"));
        }
        let start = crate::services::initial(&tenant_state.service_policies, false);
        let id = Uuid::now_v7();
        self.account_command(instance, tenant, id, creator, None, |state: &Account| {
            if state.exists {
                return Err(IdentityError::Exists("the account"));
            }
            let mut events =
                vec![AccountEvent::ExternalAdded { display_name: display_name.clone(), services: start.on.clone() }];
            events.extend(start.requests());
            if let Some((email, verified)) = &email {
                events.push(AccountEvent::EmailSet { email: Some(email.clone()), verified: *verified });
            }
            Ok(events)
        })
        .await?;
        Ok(id)
    }

    /// What an account logs in with besides its address.
    pub async fn login_names(&self, account: Uuid) -> Result<LoginNames> {
        sqlx::query_as!(
            LoginNames,
            r#"SELECT username, email, (email IS NOT NULL AND email_verified) AS "email_verified!"
               FROM accounts WHERE id = $1"#,
            account
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or(IdentityError::NotFound("the account"))
    }

    // Administration

    pub async fn admin_add_external_account(
        &self,
        admin: &Admin,
        display_name: &str,
        email: Option<&str>,
        username: Option<&str>,
    ) -> Result<Uuid> {
        admin.require(Permission::AccountsManage)?;
        // An administrator's word does not verify an address of another domain; the person confirms it later.
        let identity = self.acting(admin, Permission::AccountsManage);
        let email = email
            .map(|email| Address::parse(email).map_err(|error| IdentityError::Refused(error.to_string()).at("email")))
            .transpose()?;
        let new = NewAccount {
            display_name,
            email: email.as_ref().map(|email| (email, false)),
            username,
            ..NewAccount::default()
        };
        identity.create_account(admin.tenant(), &new, &admin.creator()).await
    }

    /// What an account logs in with besides its address (needs `accounts.manage`, as setting it does).
    pub async fn admin_login_names(&self, admin: &Admin, account: Uuid) -> Result<LoginNames> {
        self.managed_account(admin, account).await?;
        self.login_names(account).await
    }

    pub async fn admin_set_username(&self, admin: &Admin, account: Uuid, username: Option<&str>) -> Result<()> {
        let identity = self.over_account(admin, account).await?;
        identity.set_username(account, username, &admin.creator()).await
    }

    pub async fn admin_set_contact_email(
        &self,
        admin: &Admin,
        account: Uuid,
        email: Option<&str>,
        verified: bool,
    ) -> Result<()> {
        let identity = self.over_account(admin, account).await?;
        identity.set_contact_email(account, email, verified, &admin.creator()).await
    }

    pub async fn admin_login_policy(&self, admin: &Admin) -> Result<LoginPolicy> {
        admin.require(Permission::DirectoryRead)?;
        Ok(self.tenant(admin.instance(), admin.tenant()).await?.state.login_policy)
    }

    pub async fn admin_change_login_policy(&self, admin: &Admin, change: LoginPolicyUpdate) -> Result<()> {
        admin.require(Permission::PoliciesManage)?;
        let identity = self.acting(admin, Permission::PoliciesManage);
        identity.change_login_policy(admin.tenant(), change, &admin.creator()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames() {
        assert_eq!(valid_username(" Max.Muster_67 ").unwrap(), "max.muster_67");
        assert!(valid_username("ma").is_err());
        assert!(valid_username("max@firma.de").is_err());
        assert!(valid_username("max muster").is_err());
    }
}
