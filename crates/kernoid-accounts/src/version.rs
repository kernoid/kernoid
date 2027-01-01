// SPDX-License-Identifier: AGPL-3.0-or-later
//! Versions of what the administration API reads and changes (KPR 0024, 4). A version is the sequence of the last
//! event, in the aggregate the thing belongs to, that is about it. So two administrators – or two resources of a tool
//! that sets up many at once – refuse each other only where they change the same thing: a role given in a tenant leaves
//! the version of the tenant as it is, an alias that of its account.
//!
//! Objects name the events that are *not* about them, so that a new kind of event counts until someone says otherwise:
//! a version that is raised for nothing costs a client another look, one that is not raised loses a change.

use kernoid_store::events::{AggregateId, Error};
use serde_json::{Value, json};
use sqlx::PgExecutor;
use uuid::Uuid;

use crate::{
    Identity, Result, guard::Versions, limits::LimitScope, policies::PolicyScope, role::Principal, services::Service,
    webhooks::WebhookOwner,
};

/// Something with a version of its own: an object, or a part of one that has a path of its own.
#[derive(Debug, Clone, PartialEq)]
pub struct Versioned {
    aggregate: &'static str,
    id: String,
    kind: Kind,
}

#[derive(Debug, Clone, PartialEq)]
enum Kind {
    /// All events of the aggregate but these.
    Object { but: &'static [&'static str] },
    /// The events that make or change it, those after which it is no longer there, and the members they have if they
    /// are about this one and not about another of its kind.
    Part { set: &'static [&'static str], ended: &'static [&'static str], about: Value },
    /// The same for what is always there; before anyone set it, it is at version 0.
    Setting { set: &'static [&'static str], about: Value },
}

/// What happens in a tenant that reading the tenant does not show.
const NOT_THE_TENANT: &[&str] = &[
    "tenant.role_defined",
    "tenant.role_deleted",
    "tenant.role_granted",
    "tenant.role_revoked",
    "tenant.login_policy_set",
    "tenant.registration_set",
    "tenant.service_policy_set",
    "tenant.service_switched",
    "tenant.e2e_policy_set",
    "tenant.recovery_key_set",
    "tenant.language_set",
    "tenant.default_mail_quota_set",
    "tenant.default_files_quota_set",
    "tenant.relay_quota_set",
    "tenant.mail_retention_set",
    "tenant.files_retention_set",
    "tenant.notify_default_set",
    "tenant.scim_token_added",
    "tenant.scim_token_removed",
    "tenant.webhook_set",
    "tenant.webhook_removed",
    "tenant.webhook_secret_changed",
    "tenant.limit_set",
    "tenant.limit_removed",
    "tenant.sending_blocked",
    "tenant.sending_unblocked",
    "tenant.policy_set",
    "tenant.policy_removed",
];

const NOT_THE_INSTANCE: &[&str] = &[
    "instance.role_defined",
    "instance.role_deleted",
    "instance.role_granted",
    "instance.role_revoked",
    "instance.registration_tenant_set",
    "instance.webhook_set",
    "instance.webhook_removed",
    "instance.webhook_secret_changed",
    "instance.policy_set",
    "instance.policy_removed",
];

/// What happens to an account that reading the account does not show: what it holds and shares, and what the person
/// does with it.
const NOT_THE_ACCOUNT: &[&str] = &[
    "account.alias_added",
    "account.alias_removed",
    "account.app_logins_ended",
    "account.app_password_added",
    "account.app_password_removed",
    "account.collection_access_removed",
    "account.collection_access_set",
    "account.consent_granted",
    "account.consent_revoked",
    "account.directory_added",
    "account.file_access_removed",
    "account.file_access_set",
    "account.file_link_added",
    "account.file_link_removed",
    "account.language_set",
    "account.link_added",
    "account.link_removed",
    "account.mail_access_removed",
    "account.mail_access_set",
    "account.mail_e2e_set",
    "account.mail_quota_set",
    "account.openpgp_key_added",
    "account.openpgp_key_copy_removed",
    "account.openpgp_key_copy_set",
    "account.openpgp_key_retired",
    "account.passkey_added",
    "account.passkey_removed",
    "account.password_changed",
    "account.password_link_made",
    "account.recovery_codes_generated",
    "account.recovery_codes_removed",
    "account.service_granted",
    "account.service_requested",
    "account.service_revoked",
    "account.service_secret_added",
    "account.service_secret_removed",
    "account.totp_enabled",
    "account.totp_removed",
];

impl Versioned {
    fn object(aggregate: &'static str, id: Uuid, but: &'static [&'static str]) -> Self {
        Self { aggregate, id: id.to_string(), kind: Kind::Object { but } }
    }

    pub fn instance(id: Uuid) -> Self {
        Self::object("instance", id, NOT_THE_INSTANCE)
    }

    pub fn tenant(id: Uuid) -> Self {
        Self::object("tenant", id, NOT_THE_TENANT)
    }

    /// An account of any kind, drives and service accounts among them.
    pub fn account(id: Uuid) -> Self {
        Self::object("account", id, NOT_THE_ACCOUNT)
    }

    /// An account with everything about it, as SCIM shows it.
    pub fn whole_account(id: Uuid) -> Self {
        Self::object("account", id, &[])
    }

    /// A group with its members and addresses.
    pub fn group(id: Uuid) -> Self {
        Self::object("group", id, &[])
    }

    /// A project with its roles.
    pub fn project(id: Uuid) -> Self {
        Self::object("project", id, &["project.granted", "project.grant_revoked"])
    }

    pub fn application(id: Uuid) -> Self {
        Self::object("application", id, &[])
    }

    pub fn identity_provider(id: Uuid) -> Self {
        Self::object("identity_provider", id, &[])
    }

    /// A connected service (KPR 0023, 9).
    pub fn scim_target(id: Uuid) -> Self {
        Self::object("scim_target", id, &[])
    }

    /// A request about what is kept of an account (KPR 0020, 4). That its archive was fetched is no change of it.
    pub fn privacy_request(id: Uuid) -> Self {
        Self::object("privacy_request", id, &["privacy.export_collected"])
    }

    fn part(
        (aggregate, id): (&'static str, Uuid),
        set: &'static [&'static str],
        ended: &'static [&'static str],
        about: Value,
    ) -> Self {
        Self { aggregate, id: id.to_string(), kind: Kind::Part { set, ended, about } }
    }

    /// The definition of a role of the tenant's own. A built-in role has no version: nothing changes it.
    pub fn tenant_role(tenant: Uuid, role: &str) -> Self {
        let about = json!({ "role": role });
        Self::part(("tenant", tenant), &["tenant.role_defined"], &["tenant.role_deleted"], about)
    }

    /// The definition of a role of the instance's own.
    pub fn instance_role(instance: Uuid, role: &str) -> Self {
        let about = json!({ "role": role });
        Self::part(("instance", instance), &["instance.role_defined"], &["instance.role_deleted"], about)
    }

    /// A mail domain a tenant claims.
    pub fn domain(tenant: Uuid, domain: &str) -> Self {
        let set = &["tenant.domain_added", "tenant.domain_verified"];
        Self::part(("tenant", tenant), set, &["tenant.domain_removed"], json!({ "domain": domain }))
    }

    pub fn project_role(project: Uuid, key: &str) -> Self {
        let set = &["project.role_added", "project.role_changed"];
        Self::part(("project", project), set, &["project.role_removed"], json!({ "key": key }))
    }

    /// The grant of a project to another tenant.
    pub fn project_grant(project: Uuid, tenant: Uuid) -> Self {
        let about = json!({ "tenant": tenant });
        Self::part(("project", project), &["project.granted"], &["project.grant_revoked"], about)
    }

    /// The grant on a directory of an account's files or a drive, or on the whole store.
    pub fn file_access(owner: Uuid, node: Option<Uuid>, grantee: Principal) -> Self {
        let about = json!({ "grantee": grantee, "node": node });
        Self::part(("account", owner), &["account.file_access_set"], &["account.file_access_removed"], about)
    }

    /// A webhook as an administrator set it. That kernoid gave its receiver up is no change of theirs.
    pub fn webhook(owner: WebhookOwner, webhook: Uuid) -> Self {
        let about = json!({ "id": webhook });
        match owner {
            WebhookOwner::Tenant(id) => {
                let set = &["tenant.webhook_set", "tenant.webhook_secret_changed"];
                Self::part(("tenant", id), set, &["tenant.webhook_removed"], about)
            }
            WebhookOwner::Instance(id) => {
                let set = &["instance.webhook_set", "instance.webhook_secret_changed"];
                Self::part(("instance", id), set, &["instance.webhook_removed"], about)
            }
        }
    }

    pub fn privacy_hold(id: Uuid) -> Self {
        Self::part(("privacy_hold", id), &["privacy.hold_set"], &["privacy.hold_lifted"], json!({}))
    }

    /// How long a kind of data is kept; those kernoid applies itself are the tenant's settings below.
    pub fn retention_rule(tenant: Uuid, kind: &str) -> Self {
        let about = json!({ "kind": kind });
        Self::part(("privacy_policy", tenant), &["privacy.retention_set"], &["privacy.retention_removed"], about)
    }

    /// That an account may not send, as an administrator said; a block a limit set has no version.
    pub fn sending_block(tenant: Uuid, account: Uuid) -> Self {
        let about = json!({ "account": account });
        Self::part(("tenant", tenant), &["tenant.sending_blocked"], &["tenant.sending_unblocked"], about)
    }

    fn setting((aggregate, id): (&'static str, Uuid), set: &'static [&'static str], about: Value) -> Self {
        Self { aggregate, id: id.to_string(), kind: Kind::Setting { set, about } }
    }

    pub fn username(account: Uuid) -> Self {
        Self::setting(("account", account), &["account.username_set"], json!({}))
    }

    pub fn contact(account: Uuid) -> Self {
        Self::setting(("account", account), &["account.email_set"], json!({}))
    }

    /// Who gets a service when an account is created.
    pub fn service_policy(tenant: Uuid, service: Service) -> Self {
        Self::setting(("tenant", tenant), &["tenant.service_policy_set"], json!({ "service": service }))
    }

    pub fn login_policy(tenant: Uuid) -> Self {
        Self::setting(("tenant", tenant), &["tenant.login_policy_set"], json!({}))
    }

    pub fn registration(tenant: Uuid) -> Self {
        Self::setting(("tenant", tenant), &["tenant.registration_set"], json!({}))
    }

    /// What may be encrypted end to end, and the recovery key shown with it.
    pub fn e2e_policy(tenant: Uuid) -> Self {
        Self::setting(("tenant", tenant), &["tenant.e2e_policy_set", "tenant.recovery_key_set"], json!({}))
    }

    pub fn language(tenant: Uuid) -> Self {
        Self::setting(("tenant", tenant), &["tenant.language_set"], json!({}))
    }

    pub fn mail_quota(tenant: Uuid) -> Self {
        Self::setting(("tenant", tenant), &["tenant.default_mail_quota_set"], json!({}))
    }

    /// What the tenant's spaces on the relay may take together.
    pub fn relay_quota(tenant: Uuid) -> Self {
        Self::setting(("tenant", tenant), &["tenant.relay_quota_set"], json!({}))
    }

    pub fn mail_retention(tenant: Uuid) -> Self {
        Self::setting(("tenant", tenant), &["tenant.mail_retention_set"], json!({}))
    }

    pub fn files_quota(tenant: Uuid) -> Self {
        Self::setting(("tenant", tenant), &["tenant.default_files_quota_set"], json!({}))
    }

    pub fn files_retention(tenant: Uuid) -> Self {
        Self::setting(("tenant", tenant), &["tenant.files_retention_set"], json!({}))
    }

    /// The periods of requests about what is kept of accounts.
    pub fn privacy_periods(tenant: Uuid) -> Self {
        Self::setting(("privacy_policy", tenant), &["privacy.periods_set"], json!({}))
    }

    /// Whether accounts may ask for their own erasure.
    pub fn privacy_own_requests(tenant: Uuid) -> Self {
        Self::setting(("privacy_policy", tenant), &["privacy.own_erasure_set"], json!({}))
    }

    /// A limit, whether it is set or the wider one holds. How much was counted is no change of it.
    pub fn limit(tenant: Uuid, meter: &str, scope: LimitScope) -> Self {
        let about = json!({ "meter": meter, "scope": scope });
        Self::setting(("tenant", tenant), &["tenant.limit_set", "tenant.limit_removed"], about)
    }

    /// A policy as a level set it (KPR 0027); what holds above is no change of it.
    pub fn policy(scope: PolicyScope, policy: &str) -> Self {
        match scope {
            PolicyScope::Instance(instance) => Self::setting(
                ("instance", instance),
                &["instance.policy_set", "instance.policy_removed"],
                json!({ "policy": policy }),
            ),
            PolicyScope::Tenant(tenant, place) => Self::setting(
                ("tenant", tenant),
                &["tenant.policy_set", "tenant.policy_removed"],
                json!({ "policy": policy, "place": place }),
            ),
        }
    }

    /// The tenant where people without an address of a tenant register.
    pub fn registration_tenant(instance: Uuid) -> Self {
        Self::setting(("instance", instance), &["instance.registration_tenant_set"], json!({}))
    }

    /// Whether something at `version` is there: a setting always is, anything else has at least one event.
    pub fn exists(&self, version: i64) -> bool {
        version > 0 || matches!(self.kind, Kind::Setting { .. })
    }

    /// Whether a client that knows `versions` may change it at `version`.
    pub fn allows(&self, versions: &Versions, version: i64) -> bool {
        self.exists(version)
            && match versions {
                Versions::Existing => true,
                Versions::These(known) => known.contains(&version),
            }
    }

    pub(crate) fn aggregate(&self, instance: Uuid) -> AggregateId {
        AggregateId::new(instance, self.aggregate, self.id.clone())
    }

    /// The version now; 0 if it is not there, or a setting nobody set.
    pub(crate) async fn read<'c>(
        &self,
        executor: impl PgExecutor<'c>,
        instance: Uuid,
    ) -> std::result::Result<i64, Error> {
        // Not every event has something to say beside its type (`account.deactivated`): only what is about a part of the
        // aggregate is looked for in there.
        let nothing = json!({});
        let (only, ended, but, about) = match &self.kind {
            Kind::Object { but } => (vec![], &[][..], *but, &nothing),
            Kind::Part { set, ended, about } => ([*set, *ended].concat(), *ended, &[][..], about),
            Kind::Setting { set, about } => (set.to_vec(), &[][..], &[][..], about),
        };
        let owned = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect::<Vec<String>>();
        let last = sqlx::query!(
            "SELECT sequence, event_type FROM events
             WHERE instance_id = $1 AND aggregate_type = $2 AND aggregate_id = $3
               AND (cardinality($4::text[]) = 0 OR event_type = ANY($4)) AND event_type <> ALL($5::text[])
               AND ($6 = '{}'::jsonb OR payload @> $6)
             ORDER BY sequence DESC LIMIT 1",
            instance,
            self.aggregate,
            self.id,
            &owned(&only),
            &owned(but),
            about,
        )
        .fetch_optional(executor)
        .await?;
        Ok(last.filter(|last| !ended.contains(&last.event_type.as_str())).map_or(0, |last| last.sequence))
    }
}

impl Identity {
    /// The version of something in `instance`, for its `ETag`; 0 if there is none.
    pub async fn version(&self, instance: Uuid, thing: &Versioned) -> Result<i64> {
        Ok(thing.read(self.pool(), instance).await?)
    }

    /// Commands that take effect only while `thing` is at one of `versions` (`If-Match`); otherwise they fail with
    /// [`IdentityError::Changed`](crate::IdentityError::Changed).
    pub fn at_version(&self, instance: Uuid, thing: Versioned, versions: Versions) -> Self {
        self.under(|conditions| {
            conditions.instance = Some(instance);
            conditions.version = Some((thing, versions));
        })
    }
}
