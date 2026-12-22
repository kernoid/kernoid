// SPDX-License-Identifier: AGPL-3.0-or-later
//! Setting up an empty installation in one step (KPR 0024, 7): an instance with its host, a tenant with its domain, a
//! first administrator with a one-time link to set a password and, if asked, a service account for software that
//! administers – all in one transaction. Run again it changes nothing and says what is there.

use jiff::{SignedDuration, Timestamp};
use kernoid_store::events::{Error, Expected, aggregate::Unit};
use uuid::Uuid;

use crate::{
    Address, DomainName, Identity, IdentityError, Result,
    account::{self, Account, AccountEvent},
    instance::{self, Instance, InstanceEvent},
    password_link::{self, PasswordLink},
    random_token,
    role::{INSTANCE_ADMIN, Principal, Role, TENANT_ADMIN},
    service, services,
    tenant::{self, Tenant, TenantEvent},
    token::Token,
    valid_name,
};

/// How long the service account's secret lives unless said otherwise.
pub const SECRET_LIFETIME: SignedDuration = SignedDuration::from_hours(24 * 365);

/// What to set up.
#[derive(Debug, Clone)]
pub struct Bootstrap {
    /// The host the instance is reached under.
    pub host: DomainName,
    pub instance_name: String,
    /// The tenant's mail domain; it counts as proven by the operator's word.
    pub domain: DomainName,
    pub tenant_name: String,
    /// The first administrator's address, on `domain`; holds `tenant_admin` and `instance_admin`.
    pub administrator: Address,
    pub administrator_name: String,
    /// The token of the administrator's link, if it was made beforehand.
    pub link: Option<Token>,
    pub service: Option<NewService>,
}

/// A service account that holds `instance_admin`, with one secret.
#[derive(Debug, Clone)]
pub struct NewService {
    pub name: String,
    /// Its id, if it must be known beforehand.
    pub id: Option<Uuid>,
    /// The secret, if it was made beforehand.
    pub secret: Option<Token>,
    /// When the secret ends, within a year; [`SECRET_LIFETIME`] from now if not given.
    pub expires_at: Option<Timestamp>,
}

/// What is there after [`Identity::bootstrap`].
#[derive(Debug, Clone)]
pub struct Bootstrapped {
    /// This run made it; otherwise nothing was changed.
    pub created: bool,
    pub instance: Uuid,
    pub tenant: Uuid,
    /// The account of the administrator's address; `None` if there is none (any more).
    pub administrator: Option<Uuid>,
    /// The service account of the given name; `None` if none was asked for or there is none.
    pub service: Option<Uuid>,
    /// Shown once, by the run that made it.
    pub link: Option<PasswordLink>,
    /// Shown once, by the run that made it.
    pub secret: Option<ServiceSecret>,
}

#[derive(Debug, Clone)]
pub struct ServiceSecret {
    pub id: Uuid,
    pub secret: Token,
    pub expires_at: Timestamp,
}

fn database(error: sqlx::Error) -> IdentityError {
    IdentityError::Store(error.into())
}

impl Identity {
    /// Sets up what `wanted` describes, or – if its host and its domain are there already – changes nothing. Only one
    /// of the two being there is refused: this makes something new, it does not change what others set up.
    pub async fn bootstrap(&self, wanted: Bootstrap, creator: &str) -> Result<Bootstrapped> {
        let instance_name = valid_name(&wanted.instance_name)?;
        let tenant_name = valid_name(&wanted.tenant_name)?;
        let administrator_name = valid_name(&wanted.administrator_name)?;
        let service_name = wanted.service.as_ref().map(|service| valid_name(&service.name)).transpose()?;
        if wanted.administrator.domain() != wanted.domain {
            return Err(IdentityError::Refused(format!("the administrator's address is not on {}", wanted.domain)));
        }
        let mut unit = self.events.begin().await.map_err(IdentityError::Store)?;
        // One at a time: the second of two deployments started together finds what the first one made.
        sqlx::query!(r#"SELECT 1 AS "locked!" FROM pg_advisory_xact_lock(hashtextextended('kernoid.bootstrap', 0))"#)
            .fetch_one(unit.connection())
            .await
            .map_err(database)?;
        if let Some(there) = there(&mut unit, &wanted, service_name.as_deref()).await? {
            self.known(&mut unit, &wanted, &there).await?;
            return Ok(there);
        }

        let (instance, tenant, administrator) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let write = async {
            let added = [InstanceEvent::Added { name: instance_name, domain: wanted.host.clone() }];
            change_instance(&mut unit, instance, creator, Expected::New, &added).await?;

            let tenant_events = [
                TenantEvent::Added { instance, name: tenant_name },
                TenantEvent::DomainAdded { domain: wanted.domain.clone(), token: random_token()? },
                TenantEvent::DomainVerified { domain: wanted.domain.clone() },
                TenantEvent::RoleGranted {
                    principal: Principal::Account(administrator),
                    role: Role::parse(TENANT_ADMIN)?,
                },
            ];
            let stored = unit
                .append::<Tenant>((instance, tenant), &tenant.to_string(), creator, Expected::New, &tenant_events)
                .await?;
            tenant::project(unit.connection(), &stored).await?;

            // A new tenant has no rules of its own yet: the services every native account starts with.
            let (on, requested) = services::initial(&Default::default(), true);
            let link = PasswordLink::new(wanted.link)?;
            let mut events = vec![AccountEvent::Added {
                address: wanted.administrator.clone(),
                display_name: administrator_name,
                services: on,
            }];
            events.extend(requested.into_iter().map(|service| AccountEvent::ServiceRequested { service }));
            events.push(link.event());
            add_account(&mut unit, (instance, tenant), administrator, creator, &events).await?;
            password_link::store(unit.connection(), administrator, &link.token.hash(), link.expires_at).await?;

            let instance_admin = Role::parse(INSTANCE_ADMIN)?;
            let mut roles = vec![InstanceEvent::RoleGranted {
                principal: Principal::Account(administrator),
                role: instance_admin.clone(),
            }];
            let mut made = None;
            if let (Some(new), Some(name)) = (wanted.service, service_name) {
                let id = new.id.unwrap_or_else(Uuid::now_v7);
                let expires_at = new.expires_at.unwrap_or_else(|| Timestamp::now() + SECRET_LIFETIME);
                if expires_at <= Timestamp::now() {
                    return Err(IdentityError::Refused("a secret cannot expire in the past".into()).into());
                }
                let secret = ServiceSecret {
                    id: Uuid::now_v7(),
                    secret: new.secret.map_or_else(|| Token::generate(service::SECRET_PREFIX), Ok)?,
                    expires_at,
                };
                let events = [
                    AccountEvent::ServiceAdded { display_name: name },
                    AccountEvent::ServiceSecretAdded { id: secret.id, expires_at: Some(expires_at) },
                ];
                add_account(&mut unit, (instance, tenant), id, creator, &events).await?;
                service::store(unit.connection(), id, secret.id, &secret.secret.hash(), Some(expires_at)).await?;
                roles.push(InstanceEvent::RoleGranted { principal: Principal::Account(id), role: instance_admin });
                made = Some((id, secret));
            }
            change_instance(&mut unit, instance, creator, Expected::Any, &roles).await?;
            if let Some((id, _)) = &made {
                service::bounded_secrets(unit.connection(), Principal::Account(*id)).await?;
            }
            Ok::<_, Failure>((link, made))
        };
        let (link, made) = write.await.map_err(|failure| match failure {
            Failure::Identity(error) => error,
            Failure::Store(Error::Refused(why)) => IdentityError::Refused(why),
            // The host and the domain were free a moment ago, in this transaction; the address may belong to a
            // tenant that had the domain before.
            Failure::Store(Error::Database(sqlx::Error::Database(error))) if error.is_unique_violation() => {
                IdentityError::Refused(format!(
                    "{}, {} or {} is in use elsewhere",
                    wanted.host, wanted.domain, wanted.administrator
                ))
            }
            Failure::Store(error) => IdentityError::Store(error),
        })?;
        unit.commit().await.map_err(IdentityError::Store)?;
        let (service, secret) = made.unzip();
        Ok(Bootstrapped {
            created: true,
            instance,
            tenant,
            administrator: Some(administrator),
            service,
            link: Some(link),
            secret,
        })
    }

    /// Refuses a secret or an id made beforehand that is not the service account's: what stored it could not log in.
    async fn known(&self, unit: &mut Unit<'_>, wanted: &Bootstrap, there: &Bootstrapped) -> Result<()> {
        let Some(new) = &wanted.service else { return Ok(()) };
        if new.secret.is_none() && new.id.is_none() {
            return Ok(());
        }
        let account = there.service;
        let mut good = account.is_some() && new.id.is_none_or(|id| account == Some(id));
        if let (true, Some(account), Some(secret)) = (good, account, &new.secret) {
            good = sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT 1 FROM service_secrets
                   WHERE account_id = $1 AND secret_hash = $2 AND (expires_at IS NULL OR expires_at > now())) AS "is!""#,
                account,
                secret.hash(),
            )
            .fetch_one(unit.connection())
            .await
            .map_err(database)?;
        }
        if good {
            return Ok(());
        }
        Err(IdentityError::Refused(format!(
            "{} and {} are there already, but the id or the secret given is not a valid one of a service account {}",
            wanted.host, wanted.domain, new.name
        )))
    }
}

/// Why writing failed: a rule of kernoid's, or the store.
enum Failure {
    Identity(IdentityError),
    Store(Error),
}

impl From<IdentityError> for Failure {
    fn from(error: IdentityError) -> Self {
        Self::Identity(error)
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Store(error)
    }
}

/// What an earlier run left, if host and domain are there; an error if only one of them is, or they do not belong
/// together.
async fn there(unit: &mut Unit<'_>, wanted: &Bootstrap, service: Option<&str>) -> Result<Option<Bootstrapped>> {
    let instance =
        sqlx::query_scalar!("SELECT instance_id FROM instance_domains WHERE domain = $1", wanted.host.as_str())
            .fetch_optional(unit.connection())
            .await
            .map_err(database)?;
    let tenant = sqlx::query!(
        "SELECT t.id, t.instance_id FROM tenant_domains d JOIN tenants t ON t.id = d.tenant_id
         WHERE d.domain = $1 AND d.verified",
        wanted.domain.as_str(),
    )
    .fetch_optional(unit.connection())
    .await
    .map_err(database)?;
    let (host, domain) = (&wanted.host, &wanted.domain);
    let refused = |why: String| {
        Err(IdentityError::Refused(format!("{why}; a bootstrap makes both new – use the single commands instead")))
    };
    let (instance, tenant) = match (instance, tenant) {
        (None, None) => return Ok(None),
        (Some(_), None) => {
            return refused(format!("there is an instance at {host}, but {domain} is not a verified domain in it"));
        }
        (None, Some(_)) => {
            return refused(format!("{domain} belongs to a tenant already, but there is no instance at {host}"));
        }
        (Some(instance), Some(tenant)) if tenant.instance_id != instance => {
            return refused(format!("{domain} belongs to a tenant of another instance than {host}"));
        }
        (Some(instance), Some(tenant)) => (instance, tenant.id),
    };
    let administrator = sqlx::query_scalar!(
        "SELECT account_id AS \"account!\" FROM addresses
         WHERE address = $1 AND tenant_id = $2 AND account_id IS NOT NULL",
        wanted.administrator.as_str(),
        tenant,
    )
    .fetch_optional(unit.connection())
    .await
    .map_err(database)?;
    let service = match service {
        None => None,
        Some(name) => sqlx::query_scalar!(
            "SELECT id FROM accounts WHERE tenant_id = $1 AND kind = 'service' AND active AND display_name = $2
             ORDER BY id LIMIT 1",
            tenant,
            name,
        )
        .fetch_optional(unit.connection())
        .await
        .map_err(database)?,
    };
    Ok(Some(Bootstrapped { created: false, instance, tenant, administrator, service, link: None, secret: None }))
}

async fn change_instance(
    unit: &mut Unit<'_>,
    instance: Uuid,
    creator: &str,
    expected: Expected,
    events: &[InstanceEvent],
) -> std::result::Result<(), Error> {
    let id = instance.to_string();
    let stored = unit.append::<Instance>((instance, instance), &id, creator, expected, events).await?;
    instance::project(unit.connection(), &stored).await
}

async fn add_account(
    unit: &mut Unit<'_>,
    place: (Uuid, Uuid),
    account: Uuid,
    creator: &str,
    events: &[AccountEvent],
) -> std::result::Result<(), Error> {
    let stored = unit.append::<Account>(place, &account.to_string(), creator, Expected::New, events).await?;
    account::project(unit.connection(), &stored).await
}
