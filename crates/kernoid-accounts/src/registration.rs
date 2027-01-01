// SPDX-License-Identifier: AGPL-3.0-or-later
//! Registration (KPR 0003, 5): a person registers with an email address and a password – and, where a tenant offers
//! it, an address of their own on one of its domains, or a username. Nothing becomes an event before the person
//! enters the code sent to the email address: until then the registration is a row in `registrations`, removed
//! after a day.

use std::net::IpAddr;

use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use kernoid_crypt::secret;
use uuid::Uuid;

use crate::{
    Address, AtMember, DomainName, Identity, IdentityError, InstanceUpdate, Result,
    account::NewAccount,
    role::{Admin, Permission},
    tenant::TenantEvent,
    throttle::address_key,
};

/// How long a code is good for.
const LIFETIME: SignedDuration = SignedDuration::from_hours(24);
/// Wrong codes before a registration is dropped.
const MAX_ATTEMPTS: i32 = 5;
/// Registrations started from one client address within the failure window (KPR 0003, 11).
const PER_ADDRESS: i32 = 10;
/// Codes sent to one email address within the window, whoever asks for them.
const PER_EMAIL: i32 = 5;
/// Who registrations' events name.
pub const CREATOR: &str = "registration";

fn code_hash(code: &str) -> Vec<u8> {
    secret::lookup_hash(code.trim()).to_vec()
}

/// What a person registers with.
#[derive(Clone)]
pub struct NewRegistration<'a> {
    /// Where the code goes; becomes the verified contact address.
    pub email: &'a str,
    pub password: &'a str,
    pub display_name: &'a str,
    /// An address of their own on a registration domain of a tenant: a native account.
    pub native_address: Option<&'a str>,
    /// A username, where the tenant uses them.
    pub username: Option<&'a str>,
}

impl std::fmt::Debug for NewRegistration<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewRegistration")
            .field("email", &self.email)
            .field("display_name", &self.display_name)
            .field("native_address", &self.native_address)
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

/// A registration waiting for its code; the code goes to `email` and is never stored.
#[derive(Clone, PartialEq, Eq)]
pub struct Started {
    pub id: Uuid,
    pub tenant: Uuid,
    pub email: String,
    pub code: String,
}

impl std::fmt::Debug for Started {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Started")
            .field("id", &self.id)
            .field("tenant", &self.tenant)
            .field("email", &self.email)
            .finish_non_exhaustive()
    }
}

/// What the login UI offers for registering at an instance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegistrationOptions {
    /// People without an address of their own may register (with the instance's registration tenant).
    pub open: bool,
    /// Domains new accounts may take an address on.
    pub domains: Vec<String>,
    /// Usernames may be chosen.
    pub usernames: bool,
}

impl Identity {
    /// What registering offers at `instance`.
    pub async fn registration_options(&self, instance: Uuid) -> Result<RegistrationOptions> {
        let rows = sqlx::query!(
            r#"SELECT t.id, t.registration_domains, t.usernames,
                      (i.registration_tenant = t.id) AS "is_default!"
               FROM tenants t JOIN instances i ON i.id = t.instance_id
               WHERE t.instance_id = $1 AND t.active AND t.registration_allowed"#,
            instance,
        )
        .fetch_all(self.pool())
        .await?;
        let mut options = RegistrationOptions::default();
        for row in rows {
            options.open |= row.is_default;
            options.usernames |= row.usernames && row.is_default;
            options.domains.extend(row.registration_domains);
        }
        options.domains.sort();
        Ok(options)
    }

    /// The tenant a registration goes to: the one whose registration domain the native address is on, or the
    /// instance's registration tenant.
    async fn registration_tenant(&self, instance: Uuid, native: Option<&Address>) -> Result<Uuid> {
        let refused = || IdentityError::Refused("registering is not possible here".into());
        let tenant = match native {
            Some(address) => {
                let holder = self.tenant_by_domain(&address.domain()).await?.ok_or_else(refused)?;
                if holder.instance != instance {
                    return Err(refused());
                }
                let state = self.tenant(instance, holder.id).await?.state;
                if !state.registration.domains.contains(&address.domain()) {
                    return Err(refused());
                }
                holder.id
            }
            None => self.instance(instance).await?.state.registration_tenant.ok_or_else(refused)?,
        };
        let state = self.tenant(instance, tenant).await?.state;
        if !state.active || !state.registration.allowed {
            return Err(refused());
        }
        Ok(tenant)
    }

    /// Begins a registration: checks it, refuses what is taken, and keeps it with a new code – which the caller sends
    /// to the email address.
    pub async fn start_registration(
        &self,
        instance: Uuid,
        new: NewRegistration<'_>,
        client: Option<IpAddr>,
    ) -> Result<Started> {
        if let Some(address) = client {
            let key = format!("register:{}", address_key(address));
            self.count_request(instance, &key, PER_ADDRESS).await?;
        }
        let display_name = crate::valid_name(new.display_name).at("display_name")?;
        let refused = |error: crate::InvalidAddress, member: &str| IdentityError::Refused(error.to_string()).at(member);
        let email = Address::parse(new.email).map_err(|error| refused(error, "email"))?;
        let native = new
            .native_address
            .map(|address| Address::parse(address).map_err(|error| refused(error, "native_address")))
            .transpose()?;
        let username = new.username.map(crate::login::valid_username).transpose().at("username")?;
        let tenant = self.registration_tenant(instance, native.as_ref()).await?;
        let names = [Some(new.display_name), Some(new.email), new.native_address, new.username];
        let rules = self.password_rules(tenant, names.into_iter().flatten().map(str::to_owned).collect()).await?;
        rules.check(new.password).at("password")?;
        if username.is_some() && !self.tenant(instance, tenant).await?.state.login_policy.usernames {
            return Err(IdentityError::Refused("this tenant does not use usernames".into()).at("username"));
        }
        // Duplicates: a taken address leads to logging in to that account instead.
        if self.contact_taken(instance, email.as_str(), None).await? {
            return Err(IdentityError::Exists("an account with this address").at("email"));
        }
        if let Some(native) = &native
            && self.login_taken(instance, native.as_str()).await?
        {
            return Err(IdentityError::AddressTaken(native.clone()).at("native_address"));
        }
        if let Some(username) = &username
            && self.login_taken(instance, username).await?
        {
            return Err(IdentityError::Exists("the username").at("username"));
        }
        self.count_request(instance, &format!("register-to:{email}"), PER_EMAIL).await?;
        let password = new.password.to_owned();
        let hash = tokio::task::spawn_blocking(move || rules.hash(&password))
            .await
            .map_err(|_| IdentityError::Refused("cannot hash the password".into()))??;
        // Eight digits, each without bias.
        let code = secret::code(b"0123456789", 8)?;
        let id = Uuid::now_v7();
        // Beside an earlier one for the same address, which anyone could otherwise take away from its person: the first
        // whose code is entered gets the address.
        sqlx::query!(
            "INSERT INTO registrations
                 (id, instance_id, tenant_id, email, native_address, username, display_name, password_hash, code_hash,
                  expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            id,
            instance,
            tenant,
            email.as_str(),
            native.as_ref().map(Address::as_str),
            username,
            display_name,
            hash,
            code_hash(&code),
            (Timestamp::now() + LIFETIME).to_sqlx(),
        )
        .execute(self.pool())
        .await?;
        Ok(Started { id, tenant, email: email.as_str().to_owned(), code })
    }

    /// Finishes a registration with its code: the account is created – native with the chosen address, else
    /// external – with the email address as verified contact address, the password and the username. Returns it.
    pub async fn finish_registration(&self, instance: Uuid, id: Uuid, code: &str) -> Result<Uuid> {
        // The attempt counts before the code is compared: many at once get no more tries than one after another.
        let row = sqlx::query!(
            "UPDATE registrations SET attempts = attempts + 1
             WHERE id = $1 AND instance_id = $2 AND expires_at > now() AND attempts < $3
             RETURNING tenant_id, email, native_address, username, display_name, password_hash, code_hash, attempts",
            id,
            instance,
            MAX_ATTEMPTS,
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or(IdentityError::InvalidCode)?;
        let right = secret::eq(&row.code_hash, &code_hash(code));
        if !right && row.attempts < MAX_ATTEMPTS {
            return Err(IdentityError::InvalidCode);
        }
        // Once only, even if what follows fails, and however often the code comes at the same moment.
        let removed =
            sqlx::query!("DELETE FROM registrations WHERE id = $1", id).execute(self.pool()).await?.rows_affected();
        if !right || removed != 1 {
            return Err(IdentityError::InvalidCode);
        }
        let parse = |address: &str| Address::parse(address).map_err(|error| IdentityError::Refused(error.to_string()));
        let native = row.native_address.as_deref().map(parse).transpose()?;
        let email = parse(&row.email)?;
        // The rules of today, not those of when it began.
        if self.registration_tenant(instance, native.as_ref()).await? != row.tenant_id {
            return Err(IdentityError::Refused("registering is not possible here".into()));
        }
        let new = NewAccount {
            display_name: &row.display_name,
            address: native.as_ref(),
            email: (native.as_ref() != Some(&email)).then_some((&email, true)),
            username: row.username.as_deref(),
            ..NewAccount::default()
        };
        self.create_account_hashed(row.tenant_id, &new, Some(row.password_hash), CREATOR).await
    }

    /// Removes registrations whose code ran out.
    pub async fn prune_registrations(&self) -> Result<u64> {
        Ok(sqlx::query!("DELETE FROM registrations WHERE expires_at <= now()")
            .execute(self.pool())
            .await?
            .rows_affected())
    }

    /// Whether people may register with a tenant, and on which of its verified domains new accounts may take an
    /// address.
    pub async fn set_registration(
        &self,
        tenant: Uuid,
        allowed: bool,
        domains: &[DomainName],
        creator: &str,
    ) -> Result<()> {
        let instance = self.tenant_instance(tenant).await?;
        let domains = domains.to_vec();
        self.tenant_command(instance, tenant, creator, None, |state| {
            if !state.exists {
                return Err(IdentityError::NotFound("the tenant"));
            }
            if let Some(domain) = domains.iter().find(|domain| !state.domains.get(*domain).is_some_and(|d| d.verified))
            {
                let refused = format!("{domain} is not a verified domain of the tenant");
                return Err(IdentityError::Refused(refused).at_item("domains", domain));
            }
            if state.registration.allowed == allowed && state.registration.domains == domains {
                return Ok(Vec::new());
            }
            Ok(vec![TenantEvent::RegistrationSet { allowed, domains: domains.clone() }])
        })
        .await
    }

    /// The tenant where people without an address of a tenant register; `None`: nowhere.
    pub async fn set_registration_tenant(&self, instance: Uuid, tenant: Option<Uuid>, creator: &str) -> Result<()> {
        let change = InstanceUpdate { registration_tenant: Some(tenant), ..InstanceUpdate::default() };
        self.update_instance(instance, &change, creator).await
    }

    // Administration

    pub async fn admin_registration(&self, admin: &Admin) -> Result<(bool, Vec<String>)> {
        admin.require(Permission::DirectoryRead)?;
        let state = self.tenant(admin.instance(), admin.tenant()).await?.state;
        Ok((state.registration.allowed, state.registration.domains.iter().map(|d| d.as_str().to_owned()).collect()))
    }

    pub async fn admin_set_registration(&self, admin: &Admin, allowed: bool, domains: &[DomainName]) -> Result<()> {
        admin.require(Permission::PoliciesManage)?;
        self.acting(admin, Permission::PoliciesManage)
            .set_registration(admin.tenant(), allowed, domains, &admin.creator())
            .await
    }

    /// Where people without an address of a tenant register.
    pub async fn instance_registration_tenant(&self, instance: Uuid) -> Result<Option<Uuid>> {
        Ok(self.instance(instance).await?.state.registration_tenant)
    }

    pub async fn admin_registration_tenant(&self, admin: &Admin) -> Result<Option<Uuid>> {
        admin.require(Permission::InstanceRead)?;
        self.instance_registration_tenant(admin.instance()).await
    }

    pub async fn admin_set_registration_tenant(&self, admin: &Admin, tenant: Option<Uuid>) -> Result<()> {
        admin.require(Permission::InstanceManage)?;
        self.acting(admin, Permission::InstanceManage)
            .set_registration_tenant(admin.instance(), tenant, &admin.creator())
            .await
    }
}
