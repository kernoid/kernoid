// SPDX-License-Identifier: AGPL-3.0-or-later
//! Webhooks (KPR 0024, 3): which services outside hear of a tenant's or the instance's administration, and what they
//! hear. Who may set them and the events that say so are here; keeping, signing and sending is
//! `kernoid_platform::webhooks`, and the requests go through the server's rules for them (KPR 0024, 9).
//!
//! What is sent is a list of **public** types of its own ([`TYPES`]): `public` says which internal event is which of
//! them, and an event it does not name is never sent. The body holds ids only.

use std::{sync::Arc, time::Duration};

use kernoid_crypt::{secret, webhook::Secret};
use kernoid_platform::webhooks::{
    Delivery, DeliveryState, Endpoint, MAX_ENDPOINTS, MAX_OVERLAP, MAX_URL, Message, SealedSecret, Sealer, Settings,
    WebhookError, Webhooks,
};
use kernoid_store::{
    MainKeys, PgPool, Purpose,
    events::{Event, InlineFuture, projection::Projection},
    rewrap::{Again, Place, RewrapError, Sealed},
};
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    AtMember, Identity, IdentityError, Result,
    guard::refuse,
    instance::{Instance, InstanceEvent},
    page::{Page, Paged},
    role::{Admin, Permission},
    tenant::{Tenant, TenantEvent},
    version::Versioned,
};

/// The public event types (KPR 0024, 10.6), in the order of the document.
pub const TYPES: [&str; 36] = [
    "account.added",
    "account.changed",
    "account.deactivated",
    "account.reactivated",
    "account.erased",
    "account.removed",
    "service_account.added",
    "service_account.secret_added",
    "service_account.secret_removed",
    "group.added",
    "group.changed",
    "group.removed",
    "group.member_added",
    "group.member_removed",
    "domain.added",
    "domain.verified",
    "domain.removed",
    "role.granted",
    "role.revoked",
    "project.added",
    "project.changed",
    "project.removed",
    "authorization.granted",
    "authorization.revoked",
    "application.added",
    "application.changed",
    "application.deactivated",
    "application.reactivated",
    "application.removed",
    "tenant.added",
    "tenant.changed",
    "tenant.deactivated",
    "tenant.reactivated",
    "tenant.removed",
    "instance.changed",
    TEST,
];

/// The type of a test, sent to the one webhook it is for, whatever that wants.
pub const TEST: &str = "webhook.test";

/// What a member of an event's payload names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Related {
    /// `"account": "<id>"`
    Account,
    /// `"project": "<id>"`
    Project,
    /// `"principal": {"kind": "account" | "group", "id": "<id>"}`
    Principal,
}

impl Related {
    fn of(self, payload: &Value) -> Option<Value> {
        let id = |value: &Value| value.as_str().and_then(|id| Uuid::parse_str(id).ok());
        match self {
            Self::Account => Some(json!({ "type": "account", "id": id(&payload["account"])? })),
            Self::Project => Some(json!({ "type": "project", "id": id(&payload["project"])? })),
            Self::Principal => {
                let principal = &payload["principal"];
                let kind = ["account", "group"].into_iter().find(|kind| principal["kind"] == *kind)?;
                Some(json!({ "type": kind, "id": id(&principal["id"])? }))
            }
        }
    }
}

/// The public type of an internal event, and what else it is about; `None`: it is not public. A new internal event is
/// not public until it is named here – the test `every_event_is_public_or_not_on_purpose` asks for the decision.
fn public(event_type: &str) -> Option<(&'static str, &'static [Related])> {
    use Related::{Account, Principal, Project};
    let plain = |name| Some((name, [].as_slice()));
    match event_type {
        "account.added" | "account.external_added" | "account.shared_added" | "account.drive_added" => {
            plain("account.added")
        }
        "account.service_added" => plain("service_account.added"),
        "account.service_secret_added" => plain("service_account.secret_added"),
        "account.service_secret_removed" => plain("service_account.secret_removed"),
        "account.deactivated" => plain("account.deactivated"),
        "account.reactivated" => plain("account.reactivated"),
        "account.erased" => plain("account.erased"),
        "account.removed" => plain("account.removed"),
        "account.renamed"
        | "account.username_set"
        | "account.email_set"
        | "account.primary_address_changed"
        | "account.alias_added"
        | "account.alias_removed"
        | "account.external_id_set"
        | "account.language_set"
        | "account.mail_quota_set"
        | "account.files_quota_set"
        | "account.service_granted"
        | "account.service_requested"
        | "account.service_revoked"
        | "account.restricted"
        | "account.restriction_lifted" => plain("account.changed"),
        "group.added" => plain("group.added"),
        "group.removed" => plain("group.removed"),
        "group.renamed"
        | "group.address_added"
        | "group.address_removed"
        | "group.external_id_set"
        | "group.send_as_set" => plain("group.changed"),
        "group.member_added" => Some(("group.member_added", &[Account])),
        "group.member_removed" => Some(("group.member_removed", &[Account])),
        "tenant.domain_added" => plain("domain.added"),
        "tenant.domain_verified" => plain("domain.verified"),
        "tenant.domain_removed" => plain("domain.removed"),
        "tenant.role_granted" | "instance.role_granted" => Some(("role.granted", &[Principal])),
        "tenant.role_revoked" | "instance.role_revoked" => Some(("role.revoked", &[Principal])),
        "project.added" => plain("project.added"),
        "project.removed" => plain("project.removed"),
        "project.renamed"
        | "project.settings_set"
        | "project.role_added"
        | "project.role_changed"
        | "project.role_removed"
        | "project.granted"
        | "project.grant_revoked" => plain("project.changed"),
        "authorization.granted" => Some(("authorization.granted", &[Project, Principal])),
        "authorization.revoked" => Some(("authorization.revoked", &[Project, Principal])),
        "application.added" => plain("application.added"),
        "application.deactivated" => plain("application.deactivated"),
        "application.reactivated" => plain("application.reactivated"),
        "application.removed" => plain("application.removed"),
        "application.renamed"
        | "application.secret_changed"
        | "application.redirect_uris_set"
        | "application.post_logout_redirect_uris_set"
        | "application.options_set"
        | "application.saml_set"
        | "application.project_set"
        | "application.mfa_requirement_set" => plain("application.changed"),
        "tenant.added" => plain("tenant.added"),
        "tenant.deactivated" => plain("tenant.deactivated"),
        "tenant.reactivated" => plain("tenant.reactivated"),
        "tenant.removed" => plain("tenant.removed"),
        "tenant.renamed"
        | "tenant.module_enabled"
        | "tenant.module_disabled"
        | "tenant.mfa_requirement_set"
        | "tenant.mfa_grace_set"
        | "tenant.role_defined"
        | "tenant.role_deleted"
        | "tenant.scim_token_added"
        | "tenant.scim_token_removed"
        | "tenant.default_mail_quota_set"
        | "tenant.default_files_quota_set"
        | "tenant.relay_quota_set"
        | "tenant.notify_default_set"
        | "tenant.service_switched"
        | "tenant.mail_retention_set"
        | "tenant.files_retention_set"
        | "tenant.language_set"
        | "tenant.login_policy_set"
        | "tenant.registration_set"
        | "tenant.service_policy_set"
        | "tenant.e2e_policy_set"
        | "tenant.recovery_key_set"
        | "tenant.limit_set"
        | "tenant.limit_removed"
        | "tenant.policy_set"
        | "tenant.policy_removed"
        | "tenant.sending_blocked"
        | "tenant.sending_unblocked"
        | "tenant.webhook_set"
        | "tenant.webhook_removed"
        | "tenant.webhook_secret_changed" => plain("tenant.changed"),
        "instance.renamed"
        | "instance.domain_added"
        | "instance.domain_removed"
        | "instance.primary_domain_set"
        | "instance.login_ui_set"
        | "instance.passkey_rp_id_set"
        | "instance.role_defined"
        | "instance.role_deleted"
        | "instance.registration_tenant_set"
        | "instance.webhook_set"
        | "instance.webhook_removed"
        | "instance.webhook_secret_changed"
        | "instance.policy_set"
        | "instance.policy_removed" => plain("instance.changed"),
        _ => None,
    }
}

/// The message of an event, if it is public.
fn message(event: &Event) -> Option<Message> {
    let (name, related) = public(&event.event_type)?;
    let aggregate = &event.aggregate;
    // The same however often the projection reads the event, and nothing to guess from: a hash of its place.
    let place = [
        event.aggregate.instance_id.to_string(),
        aggregate.aggregate_type.clone(),
        aggregate.aggregate_id.clone(),
        event.sequence.to_string(),
    ];
    let hash = secret::lookup_hash(place.join("/"));
    let actor = event.creator.strip_prefix("account:").and_then(|id| Uuid::parse_str(id).ok());
    let body = body(
        name,
        event.created_at,
        json!({
            "instance": aggregate.instance_id,
            "tenant": (event.owner != aggregate.instance_id).then_some(event.owner),
            "aggregate": { "type": aggregate.aggregate_type, "id": aggregate.aggregate_id },
            "sequence": event.sequence,
            "actor": actor,
            "related": related.iter().filter_map(|related| related.of(&event.payload)).collect::<Vec<_>>(),
        }),
    );
    Some(Message {
        id: format!("evt_{}", kernoid_codec::base64::hex::encode(&hash[..20])),
        event: name.to_owned(),
        lane: format!("{}/{}", aggregate.aggregate_type, aggregate.aggregate_id),
        sequence: event.sequence,
        body,
        at: event.created_at,
    })
}

fn body(event: &str, at: jiff::Timestamp, data: Value) -> String {
    json!({ "type": event, "timestamp": at.to_string(), "data": data }).to_string()
}

/// Queues the public events for the webhooks of their tenant and instance: with [`Runner`] in the role `worker`, exactly
/// once and in order.
///
/// [`Runner`]: kernoid_store::events::projection::Runner
#[derive(Debug, Clone)]
pub struct WebhookProjection {
    webhooks: Webhooks,
}

impl WebhookProjection {
    pub fn new(webhooks: Webhooks) -> Self {
        Self { webhooks }
    }
}

impl Projection for WebhookProjection {
    fn name(&self) -> &'static str {
        "webhooks"
    }

    async fn apply(
        &self,
        connection: &mut PgConnection,
        event: &Event,
    ) -> std::result::Result<(), kernoid_store::events::Error> {
        let Some(message) = message(event) else { return Ok(()) };
        let owners = [event.owner, event.aggregate.instance_id];
        let owners = if owners[0] == owners[1] { &owners[..1] } else { &owners[..] };
        self.webhooks.enqueue(connection, owners, &message).await.map_err(|error| refuse(failed(error)))?;
        Ok(())
    }
}

/// Seals the webhooks' secrets with the installation's main keys (KPR 0001, 6).
#[derive(Debug)]
struct MainKeySealer(MainKeys);

fn context(endpoint: Uuid) -> String {
    format!("webhook:{endpoint}")
}

impl Sealer for MainKeySealer {
    fn seal(&self, endpoint: Uuid, secret: &[u8]) -> std::result::Result<Vec<u8>, String> {
        self.0.seal_secret(Purpose::Webhook, context(endpoint).as_bytes(), secret).map_err(|error| error.to_string())
    }

    fn open(&self, endpoint: Uuid, sealed: &[u8]) -> std::result::Result<Vec<u8>, String> {
        let (secret, _) =
            self.0.open_secret(context(endpoint).as_bytes(), sealed).map_err(|error| error.to_string())?;
        Ok(secret.to_vec())
    }
}

fn failed(error: WebhookError) -> IdentityError {
    match error {
        WebhookError::Invalid(reason) => IdentityError::Refused(reason),
        WebhookError::NotFound("delivery") => IdentityError::NotFound("the delivery"),
        WebhookError::NotFound(_) => IdentityError::NotFound("the webhook"),
        error => IdentityError::Store(kernoid_store::events::Error::Refused(Box::new(error))),
    }
}

/// Whose a webhook is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookOwner {
    Tenant(Uuid),
    Instance(Uuid),
}

impl WebhookOwner {
    pub fn id(self) -> Uuid {
        match self {
            Self::Tenant(id) | Self::Instance(id) => id,
        }
    }

    /// What it takes to see or change its webhooks.
    pub fn permission(self) -> Permission {
        match self {
            Self::Tenant(_) => Permission::WebhooksManage,
            Self::Instance(_) => Permission::InstanceManage,
        }
    }

    /// The administrator's tenant or instance, if they may.
    pub fn of(admin: &Admin, instance: bool) -> Result<Self> {
        let owner = if instance { Self::Instance(admin.instance()) } else { Self::Tenant(admin.tenant()) };
        admin.require(owner.permission())?;
        Ok(owner)
    }
}

/// What a webhook is set to. The URL is the caller's to check with the rules for requests to the outside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookSettings {
    pub name: String,
    pub url: String,
    /// Some of [`TYPES`], or `*`.
    pub events: Vec<String>,
}

impl WebhookSettings {
    fn valid(self) -> Result<(Self, String)> {
        let name = crate::valid_name(&self.name).at("name")?;
        let bad_url = |reason: String| IdentityError::Refused(reason).at("url");
        let parsed = (self.url.len() <= MAX_URL).then(|| url::Url::parse(&self.url).ok()).flatten();
        let host = parsed.as_ref().and_then(|url| url.host_str()).map(str::to_owned);
        let (Some(url), Some(host)) = (parsed, host) else {
            return Err(bad_url(format!("a webhook has a URL of at most {MAX_URL} characters")));
        };
        if !matches!(url.scheme(), "https" | "http") || url.fragment().is_some() || !url.username().is_empty() {
            return Err(bad_url("a webhook's URL is https, without a user name or a fragment".into()));
        }
        let mut events = self.events;
        if events.is_empty() {
            let refusal = "a webhook wants at least one type of event, or * for all";
            return Err(IdentityError::Refused(refusal.into()).at("events"));
        }
        let known = |event: &str| event == "*" || TYPES.contains(&event);
        if let Some((place, unknown)) = events.iter().enumerate().find(|(_, event)| !known(event)) {
            return Err(IdentityError::Refused(format!("there is no event type {unknown:?}")).at_item("events", place));
        }
        events.sort();
        events.dedup();
        Ok((Self { name, url: url.into(), events }, host))
    }
}

/// What an administrator changes of a webhook; what is `None` stays.
#[derive(Debug, Clone, Default)]
pub struct WebhookUpdate {
    pub name: Option<String>,
    /// The caller's to check, as [`WebhookSettings`] says.
    pub url: Option<String>,
    pub events: Option<Vec<String>>,
    /// True also takes a `failing` one up again.
    pub on: Option<bool>,
}

/// The least a chosen secret must be spread like; 32 random bytes are far above it.
const MIN_CHOSEN_BITS: f64 = 128.0;

/// A secret an administrator chose: `whsec_` and base64 of 32 to 64 random bytes.
pub fn chosen_secret(text: &str) -> Result<Secret> {
    let refused = |reason: &str| IdentityError::Refused(reason.into()).at("secret");
    let secret = Secret::parse(text).ok().filter(|secret| secret.as_bytes().len() >= 32);
    let secret = secret.ok_or_else(|| refused("a webhook's secret is whsec_ and base64 of 32 to 64 bytes"))?;
    if secret::spread(secret.to_text().strip_prefix("whsec_").unwrap_or_default()) < MIN_CHOSEN_BITS {
        return Err(refused("the secret is too easy to guess; use 32 random bytes"));
    }
    Ok(secret)
}

/// What a command changes of a webhook beside its event.
#[derive(Debug, Clone)]
enum Write {
    Add(Settings, bool, Secret),
    Change(Settings, Option<bool>),
    Secret(Uuid, Secret, Duration),
    Remove(Uuid),
}

impl Write {
    async fn run(
        self,
        webhooks: &Webhooks,
        connection: &mut PgConnection,
    ) -> std::result::Result<(), kernoid_store::events::Error> {
        let done = match self {
            Self::Add(settings, on, secret) => webhooks.add(connection, &settings, on, &secret).await,
            Self::Change(settings, on) => webhooks.change(connection, &settings, on).await,
            Self::Secret(id, secret, overlap) => webhooks.replace_secret(connection, id, &secret, overlap).await,
            Self::Remove(id) => webhooks.remove(connection, id).await,
        };
        done.map_err(|error| refuse(failed(error)))
    }
}

impl Identity {
    /// The webhooks in this identity's database. Needs the main keys.
    pub fn webhooks(&self) -> Result<Webhooks> {
        let keys = self.secrets.clone().ok_or_else(|| IdentityError::Refused("webhooks need a main key".into()))?;
        Ok(Webhooks::new(self.pool().clone(), Arc::new(MainKeySealer(keys))))
    }

    /// Runs a command on the tenant or the instance a webhook belongs to, and writes in its transaction what is kept of it.
    async fn webhook_command(
        &self,
        owner: WebhookOwner,
        creator: &str,
        on_tenant: impl Fn(&Tenant) -> Result<Vec<TenantEvent>>,
        on_instance: impl Fn(&Instance) -> Result<Vec<InstanceEvent>>,
        write: Write,
    ) -> Result<()> {
        let id = owner.id();
        let webhooks = self.webhooks()?;
        match owner {
            WebhookOwner::Tenant(tenant) => {
                let instance = self.tenant_instance(tenant).await?;
                let project = inline(move |connection, events| {
                    let (webhooks, write) = (webhooks.clone(), write.clone());
                    Box::pin(async move {
                        crate::tenant::project(connection, events).await?;
                        write.run(&webhooks, connection).await
                    })
                });
                self.events.execute_with(instance, id, &id.to_string(), creator, on_tenant, project).await?;
            }
            WebhookOwner::Instance(instance) => {
                let project = inline(move |connection, events| {
                    let (webhooks, write) = (webhooks.clone(), write.clone());
                    Box::pin(async move {
                        crate::instance::project(connection, events).await?;
                        write.run(&webhooks, connection).await
                    })
                });
                self.events.execute_with(instance, id, &id.to_string(), creator, on_instance, project).await?;
            }
        }
        Ok(())
    }

    /// Adds a webhook. Returns its id and its secret, which is shown this once.
    pub async fn add_webhook(
        &self,
        owner: WebhookOwner,
        settings: WebhookSettings,
        on: bool,
        creator: &str,
    ) -> Result<(Uuid, Zeroizing<String>)> {
        let secret = Secret::generate()?;
        Ok((self.add_webhook_with(owner, settings, on, &secret, creator).await?, secret.to_text()))
    }

    /// The same with a secret the caller has already.
    pub async fn add_webhook_with(
        &self,
        owner: WebhookOwner,
        settings: WebhookSettings,
        on: bool,
        secret: &Secret,
        creator: &str,
    ) -> Result<Uuid> {
        let (settings, host) = settings.valid()?;
        let id = Uuid::now_v7();
        let row = kept(id, owner, &settings);
        let WebhookSettings { name, events, .. } = settings;
        let room = |count: usize| {
            if count >= MAX_ENDPOINTS {
                return Err(IdentityError::Refused(format!("there are at most {MAX_ENDPOINTS} webhooks")));
            }
            Ok(())
        };
        self.webhook_command(
            owner,
            creator,
            |tenant| {
                crate::existing_tenant(tenant)?;
                room(tenant.webhooks.len())?;
                let (name, host, events) = (name.clone(), host.clone(), events.clone());
                Ok(vec![TenantEvent::WebhookSet { id, name, host, events, on }])
            },
            |instance| {
                existing(instance)?;
                room(instance.webhooks.len())?;
                let (name, host, events) = (name.clone(), host.clone(), events.clone());
                Ok(vec![InstanceEvent::WebhookSet { id, name, host, events, on }])
            },
            Write::Add(row, on, secret.clone()),
        )
        .await?;
        Ok(id)
    }

    /// Changes only what `update` names. What stays is read before the transaction, so the change holds only for the
    /// version it was read at; where the caller named none, it is read anew if somebody else was faster.
    pub async fn update_webhook(
        &self,
        owner: WebhookOwner,
        id: Uuid,
        update: &WebhookUpdate,
        creator: &str,
    ) -> Result<()> {
        let instance = match owner {
            WebhookOwner::Tenant(tenant) => self.tenant_instance(tenant).await?,
            WebhookOwner::Instance(instance) => instance,
        };
        let named = self.conditions.as_ref().is_some_and(|conditions| conditions.version.is_some());
        let thing = Versioned::webhook(owner, id);
        let mut attempts = 0;
        loop {
            attempts += 1;
            let version = self.version(instance, &thing).await?;
            let kept = self.webhook(owner, id).await?;
            let settings = WebhookSettings {
                name: update.name.clone().unwrap_or(kept.name),
                url: update.url.clone().unwrap_or(kept.url),
                events: update.events.clone().unwrap_or(kept.events),
            };
            let identity =
                if named { self.clone() } else { self.at_version(instance, thing.clone(), vec![version].into()) };
            match identity.set_webhook(owner, id, settings, update.on, creator).await {
                Err(IdentityError::Changed) if !named && attempts < 5 => {}
                done => return done,
            }
        }
    }

    /// Changes a webhook. `on`: `Some(true)` also takes a `failing` one up again, `None` leaves its state.
    pub async fn set_webhook(
        &self,
        owner: WebhookOwner,
        id: Uuid,
        settings: WebhookSettings,
        on: Option<bool>,
        creator: &str,
    ) -> Result<()> {
        let (settings, host) = settings.valid()?;
        let row = kept(id, owner, &settings);
        let WebhookSettings { name, events, .. } = settings;
        let state = self.webhook(owner, id).await?.state;
        let on_after = on.unwrap_or(state != kernoid_platform::webhooks::State::Off);
        self.webhook_command(
            owner,
            creator,
            |tenant| {
                known(tenant.webhooks.contains(&id))?;
                let (name, host, events) = (name.clone(), host.clone(), events.clone());
                Ok(vec![TenantEvent::WebhookSet { id, name, host, events, on: on_after }])
            },
            |instance| {
                known(instance.webhooks.contains(&id))?;
                let (name, host, events) = (name.clone(), host.clone(), events.clone());
                Ok(vec![InstanceEvent::WebhookSet { id, name, host, events, on: on_after }])
            },
            Write::Change(row, on),
        )
        .await
    }

    /// Replaces a webhook's secret; the former one signs beside it for `overlap`. Returns the new one, shown this once.
    pub async fn change_webhook_secret(
        &self,
        owner: WebhookOwner,
        id: Uuid,
        overlap: Duration,
        creator: &str,
    ) -> Result<Zeroizing<String>> {
        let secret = Secret::generate()?;
        self.change_webhook_secret_to(owner, id, &secret, overlap, creator).await?;
        Ok(secret.to_text())
    }

    /// The same with a secret the caller has already.
    pub async fn change_webhook_secret_to(
        &self,
        owner: WebhookOwner,
        id: Uuid,
        secret: &Secret,
        overlap: Duration,
        creator: &str,
    ) -> Result<()> {
        if overlap > MAX_OVERLAP {
            let refusal = "the former secret goes on signing for 30 days at most";
            return Err(IdentityError::Refused(refusal.into()).at("overlap_hours"));
        }
        self.webhook_command(
            owner,
            creator,
            |tenant| {
                known(tenant.webhooks.contains(&id))?;
                Ok(vec![TenantEvent::WebhookSecretChanged { id }])
            },
            |instance| {
                known(instance.webhooks.contains(&id))?;
                Ok(vec![InstanceEvent::WebhookSecretChanged { id }])
            },
            Write::Secret(id, secret.clone(), overlap),
        )
        .await
    }

    /// Removes a webhook with its deliveries.
    pub async fn remove_webhook(&self, owner: WebhookOwner, id: Uuid, creator: &str) -> Result<()> {
        self.webhook_command(
            owner,
            creator,
            |tenant| {
                known(tenant.webhooks.contains(&id))?;
                Ok(vec![TenantEvent::WebhookRemoved { id }])
            },
            |instance| {
                known(instance.webhooks.contains(&id))?;
                Ok(vec![InstanceEvent::WebhookRemoved { id }])
            },
            Write::Remove(id),
        )
        .await
    }

    /// A tenant's or the instance's own webhooks, oldest first – there are few.
    pub async fn webhooks_of(&self, owner: WebhookOwner) -> Result<Vec<Endpoint>> {
        self.webhooks()?.endpoints(owner.id()).await.map_err(failed)
    }

    pub async fn webhook(&self, owner: WebhookOwner, id: Uuid) -> Result<Endpoint> {
        let found = self.webhooks()?.endpoint(id).await.map_err(failed)?;
        found.filter(|endpoint| endpoint.owner == owner.id()).ok_or(IdentityError::NotFound("the webhook"))
    }

    /// A webhook, and whose it is; `None` once it is removed.
    pub async fn webhook_with_owner(&self, id: Uuid) -> Result<Option<(WebhookOwner, Endpoint)>> {
        let Some(found) = self.webhooks()?.endpoint(id).await.map_err(failed)? else { return Ok(None) };
        let owner = match self.tenant_instance(found.owner).await {
            Ok(_) => WebhookOwner::Tenant(found.owner),
            Err(IdentityError::NotFound(_)) => WebhookOwner::Instance(found.owner),
            Err(error) => return Err(error),
        };
        Ok(Some((owner, found)))
    }

    /// Sends a test to a webhook. Returns the delivery.
    pub async fn test_webhook(&self, owner: WebhookOwner, id: Uuid, actor: Option<Uuid>) -> Result<Uuid> {
        if self.webhook(owner, id).await?.state != kernoid_platform::webhooks::State::On {
            return Err(IdentityError::Refused("the webhook is not on".into()));
        }
        let (instance, tenant) = match owner {
            WebhookOwner::Tenant(tenant) => (self.tenant_instance(tenant).await?, Some(tenant)),
            WebhookOwner::Instance(instance) => (instance, None),
        };
        let test = Uuid::now_v7().simple().to_string();
        let at = jiff::Timestamp::now();
        let data = json!({
            "instance": instance,
            "tenant": tenant,
            "aggregate": { "type": "webhook", "id": id },
            "sequence": 0,
            "actor": actor,
            "related": [],
        });
        let message = Message {
            id: format!("evt_{test}"),
            event: TEST.to_owned(),
            // A lane of its own: a test does not wait for others.
            lane: format!("webhook/{test}"),
            sequence: 0,
            body: body(TEST, at, data),
            at,
        };
        let mut transaction = self.pool().begin().await?;
        let delivery = self.webhooks()?.enqueue_for(&mut *transaction, id, &message).await.map_err(failed)?;
        transaction.commit().await?;
        Ok(delivery)
    }

    /// The log of a webhook, newest first.
    pub async fn webhook_deliveries(
        &self,
        owner: WebhookOwner,
        id: Uuid,
        state: Option<DeliveryState>,
        page: &Page,
    ) -> Result<Paged<Delivery>> {
        self.webhook(owner, id).await?;
        let rows = u32::try_from(page.rows()).unwrap_or(u32::MAX);
        let found = self.webhooks()?.deliveries(id, state, page.after_id()?, rows).await.map_err(failed)?;
        Ok(page.of(found, |delivery| delivery.id.to_string()))
    }

    pub async fn webhook_delivery(&self, owner: WebhookOwner, id: Uuid, delivery: Uuid) -> Result<Delivery> {
        self.webhook(owner, id).await?;
        let found = self.webhooks()?.delivery(id, delivery).await.map_err(failed)?;
        found.ok_or(IdentityError::NotFound("the delivery"))
    }

    /// Sends a delivery that ended once more.
    pub async fn redeliver_webhook(&self, owner: WebhookOwner, id: Uuid, delivery: Uuid) -> Result<()> {
        self.webhook(owner, id).await?;
        self.webhooks()?.redeliver(id, delivery).await.map_err(failed)
    }

    /// The owner of a webhook the administrator names: their tenant or their instance, whichever's they may administer.
    /// Whoever may do neither is refused before anything is looked up, and one of the other's is as if it were not there.
    pub async fn admin_webhook_owner(&self, admin: &Admin, id: Uuid) -> Result<WebhookOwner> {
        let (tenants, instances) = (WebhookOwner::of(admin, false), WebhookOwner::of(admin, true));
        if instances.is_err() {
            tenants.as_ref().map_err(|_| IdentityError::Forbidden(Permission::WebhooksManage))?;
        }
        let found = self.webhooks()?.endpoint(id).await.map_err(failed)?;
        let owner = [tenants, instances]
            .into_iter()
            .flatten()
            .find(|owner| found.as_ref().is_some_and(|endpoint| endpoint.owner == owner.id()));
        owner.ok_or(IdentityError::NotFound("the webhook"))
    }

    pub async fn admin_add_webhook(
        &self,
        admin: &Admin,
        instance: bool,
        settings: WebhookSettings,
        on: bool,
    ) -> Result<(Uuid, Zeroizing<String>)> {
        let secret = Secret::generate()?;
        Ok((self.admin_add_webhook_with(admin, instance, settings, on, &secret).await?, secret.to_text()))
    }

    /// The same with a secret made or chosen ([`chosen_secret`]) before.
    pub async fn admin_add_webhook_with(
        &self,
        admin: &Admin,
        instance: bool,
        settings: WebhookSettings,
        on: bool,
        secret: &Secret,
    ) -> Result<Uuid> {
        let owner = WebhookOwner::of(admin, instance)?;
        let identity = self.acting(admin, owner.permission());
        identity.add_webhook_with(owner, settings, on, secret, &admin.creator()).await
    }

    pub async fn admin_update_webhook(&self, admin: &Admin, id: Uuid, update: &WebhookUpdate) -> Result<()> {
        let owner = self.admin_webhook_owner(admin, id).await?;
        self.acting(admin, owner.permission()).update_webhook(owner, id, update, &admin.creator()).await
    }

    pub async fn admin_change_webhook_secret(
        &self,
        admin: &Admin,
        id: Uuid,
        overlap: Duration,
    ) -> Result<Zeroizing<String>> {
        let secret = Secret::generate()?;
        self.admin_change_webhook_secret_to(admin, id, &secret, overlap).await?;
        Ok(secret.to_text())
    }

    /// The same with a secret made or chosen ([`chosen_secret`]) before.
    pub async fn admin_change_webhook_secret_to(
        &self,
        admin: &Admin,
        id: Uuid,
        secret: &Secret,
        overlap: Duration,
    ) -> Result<()> {
        let owner = self.admin_webhook_owner(admin, id).await?;
        let identity = self.acting(admin, owner.permission());
        identity.change_webhook_secret_to(owner, id, secret, overlap, &admin.creator()).await
    }

    pub async fn admin_remove_webhook(&self, admin: &Admin, id: Uuid) -> Result<()> {
        let owner = self.admin_webhook_owner(admin, id).await?;
        self.acting(admin, owner.permission()).remove_webhook(owner, id, &admin.creator()).await
    }

    /// The accounts that may change the webhooks of `owner` and can log in: who hears that one is no longer sent to.
    pub async fn webhook_administrators(&self, owner: WebhookOwner) -> Result<Vec<Uuid>> {
        self.people_with(owner, owner.permission()).await
    }

    /// The people who hold a permission in a tenant or an instance, themselves or through a group.
    pub async fn people_with(&self, owner: WebhookOwner, permission: Permission) -> Result<Vec<Uuid>> {
        let builtin: Vec<String> = match owner {
            WebhookOwner::Tenant(_) => crate::role::TENANT_ROLES
                .iter()
                .filter(|(_, permissions)| permissions.contains(&permission))
                .map(|(name, _)| (*name).to_owned())
                .collect(),
            WebhookOwner::Instance(_) => crate::role::INSTANCE_ROLES
                .iter()
                .filter(|(_, permissions, _)| permissions.contains(&permission))
                .map(|(name, ..)| (*name).to_owned())
                .collect(),
        };
        let accounts = match owner {
            WebhookOwner::Tenant(tenant) => {
                sqlx::query_scalar!(
                    r#"SELECT DISTINCT a.id AS "id!"
                       FROM role_assignments r
                       LEFT JOIN tenant_roles own ON own.tenant_id = r.tenant_id AND own.name = r.role
                       LEFT JOIN group_members m ON r.principal_kind = 'group' AND m.group_id = r.principal_id
                       JOIN accounts a ON a.id = CASE r.principal_kind WHEN 'account' THEN r.principal_id ELSE m.account_id END
                       WHERE r.tenant_id = $1 AND a.active AND a.kind = 'person'
                         AND (r.role = ANY($2) OR $3 = ANY(own.permissions))"#,
                    tenant,
                    &builtin,
                    permission.as_str(),
                )
                .fetch_all(self.pool())
                .await?
            }
            WebhookOwner::Instance(instance) => {
                sqlx::query_scalar!(
                    r#"SELECT DISTINCT a.id AS "id!"
                       FROM instance_role_assignments r
                       LEFT JOIN instance_roles own ON own.instance_id = r.instance_id AND own.name = r.role
                       LEFT JOIN group_members m ON r.principal_kind = 'group' AND m.group_id = r.principal_id
                       JOIN accounts a ON a.id = CASE r.principal_kind WHEN 'account' THEN r.principal_id ELSE m.account_id END
                       WHERE r.instance_id = $1 AND a.active AND a.kind = 'person'
                         AND (r.role = ANY($2) OR $3 = ANY(own.permissions))"#,
                    instance,
                    &builtin,
                    permission.as_str(),
                )
                .fetch_all(self.pool())
                .await?
            }
        };
        Ok(accounts)
    }
}

/// Gives a closure the signature an inline projection needs.
fn inline<F>(project: F) -> F
where
    F: for<'c> Fn(&'c mut PgConnection, &'c [Event]) -> InlineFuture<'c>,
{
    project
}

fn kept(id: Uuid, owner: WebhookOwner, settings: &WebhookSettings) -> Settings {
    Settings {
        id,
        owner: owner.id(),
        name: settings.name.clone(),
        url: settings.url.clone(),
        events: settings.events.clone(),
    }
}

fn known(there: bool) -> Result<()> {
    if there { Ok(()) } else { Err(IdentityError::NotFound("the webhook")) }
}

fn existing(instance: &Instance) -> Result<()> {
    if instance.exists { Ok(()) } else { Err(IdentityError::NotFound("the instance")) }
}

/// The secrets of webhooks, as something the main key seals.
pub fn under_main_key(pool: &PgPool, main: &MainKeys) -> Place {
    let webhooks = Webhooks::new(pool.clone(), Arc::new(MainKeySealer(main.clone())));
    Place::rows(
        &webhooks,
        Purpose::Webhook,
        |webhooks| async move {
            let secrets = webhooks.sealed_secrets().await.map_err(RewrapError::other)?;
            let sealed = |secret: SealedSecret| Sealed {
                context: context(secret.endpoint).into_bytes(),
                sealed: secret.sealed.clone(),
                key: secret,
            };
            Ok(secrets.into_iter().map(sealed).collect())
        },
        |webhooks, again: Again<SealedSecret>| async move {
            Ok(u64::from(webhooks.replace_sealed(&again.key, again.new).await.map_err(RewrapError::other)?))
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every type of event the crates write is either public or here, on purpose: somebody decided.
    #[test]
    fn every_event_is_public_or_not_on_purpose() {
        const KEPT: [&str; 6] = [
            // Keys, providers and sessions; what credentials and privacy requests are about.
            "credential_",
            "identity_provider.",
            "privacy.",
            // Where a tenant's people go is its own affair.
            "scim_target.",
            "session.",
            "signing_key.",
        ];
        const KEPT_OF_ACCOUNTS: [&str; 27] = [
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
            "account.link_added",
            "account.link_removed",
            "account.mail_access_removed",
            "account.mail_access_set",
            "account.mail_e2e_set",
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
        ];
        // The last: before an instance is there, nobody listens to it.
        const KEPT_ELSE: [&str; 4] =
            ["account.totp_enabled", "account.totp_removed", "issued_credential.status_set", "instance.added"];
        let mut found = 0;
        let mut undecided = Vec::new();
        let mut sent = std::collections::BTreeSet::new();
        for file in sources() {
            // An event's name stands above a variant; other renames – permissions – are not in events.
            let text = std::fs::read_to_string(&file).unwrap();
            for name in text.split("#[serde(rename = \"").skip(1).filter_map(|rest| rest.split('"').next()) {
                let permission = name.parse::<Permission>().is_ok();
                if !name.contains('.') || permission || name == "account.disabled" {
                    continue;
                }
                found += 1;
                let kept = KEPT.iter().any(|prefix| name.starts_with(prefix))
                    || KEPT_OF_ACCOUNTS.contains(&name)
                    || KEPT_ELSE.contains(&name);
                match public(name) {
                    Some((public, _)) => {
                        assert!(!kept && TYPES.contains(&public), "{name}: {public}");
                        sent.insert(public);
                    }
                    None if kept => {}
                    None => undecided.push(format!("{name} ({})", file.display())),
                }
            }
        }
        assert!(found > 100, "{found} events found");
        assert!(undecided.is_empty(), "public or not? {undecided:#?}");
        let never: Vec<_> = TYPES.iter().filter(|name| **name != TEST && !sent.contains(**name)).collect();
        assert!(never.is_empty(), "no event becomes {never:?}");
    }

    fn sources() -> Vec<std::path::PathBuf> {
        let mut dirs = vec![std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))];
        let mut files = Vec::new();
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().path()) {
                if entry.is_dir() && entry.file_name().is_some_and(|name| name != "tests" && name != "target") {
                    dirs.push(entry);
                } else if entry.extension().is_some_and(|extension| extension == "rs") {
                    files.push(entry);
                }
            }
        }
        files
    }

    #[test]
    fn a_body_has_ids_and_nothing_else() {
        let [instance, tenant, group, account] = [(); 4].map(|()| Uuid::now_v7());
        let event = Event {
            aggregate: kernoid_store::events::AggregateId::new(instance, "group", group.to_string()),
            owner: tenant,
            sequence: 7,
            event_type: "group.member_added".into(),
            revision: 1,
            payload: json!({ "account": account, "name": "Erika Mustermann" }),
            creator: format!("account:{account}"),
            created_at: "2026-12-22T12:00:00Z".parse().unwrap(),
            cursor: kernoid_store::events::Cursor::default(),
        };
        let sent = message(&event).unwrap();
        assert_eq!((sent.event.as_str(), sent.sequence), ("group.member_added", 7));
        assert_eq!(sent.id, message(&event).unwrap().id);
        assert_ne!(sent.id, message(&Event { sequence: 8, ..event.clone() }).unwrap().id);
        assert_eq!(
            serde_json::from_str::<Value>(&sent.body).unwrap(),
            json!({
                "type": "group.member_added",
                "timestamp": "2026-12-22T12:00:00Z",
                "data": {
                    "instance": instance,
                    "tenant": tenant,
                    "aggregate": { "type": "group", "id": group },
                    "sequence": 7,
                    "actor": account,
                    "related": [{ "type": "account", "id": account }],
                },
            })
        );
        assert!(message(&Event { event_type: "account.password_changed".into(), ..event }).is_none());
    }
}
