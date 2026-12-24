// SPDX-License-Identifier: AGPL-3.0-or-later
//! Webhooks of the tenant administered (with `webhooks.manage`) or of the instance (with `instance.manage`) – KPR 0024, 3.
//! A secret is shown once, when it is made.

use std::time::Duration;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use kernoid_accounts::{
    AtMember, IdentityError,
    role::Admin,
    version::Versioned,
    webhooks::{TYPES, WebhookOwner, WebhookSettings, WebhookUpdate, chosen_secret},
};
use kernoid_config::Secret;
use kernoid_crypt::webhook;
use kernoid_platform::webhooks::{Delivery, DeliveryState, Endpoint};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{AdminSession, IfMatch, IfMatchHeader, List, PageParams, PageQuery, id, part, show, tenant::TenantHeader};
use crate::{
    AppState, Problem,
    errors::{Answer, Failure},
    graphql::DateTime,
    idempotency::once,
};

/// How long a former secret goes on signing if the caller does not say.
const OVERLAP_HOURS: u32 = 24;

/// Whose a webhook is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema, async_graphql::Enum)]
#[serde(rename_all = "lowercase")]
pub(crate) enum WebhookScope {
    /// It hears of the tenant and of what the tenant owns.
    #[default]
    Tenant,
    /// It hears of the instance and of all its tenants.
    Instance,
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "Webhook")]
pub(crate) struct WebhookView {
    pub(crate) id: String,
    scope: WebhookScope,
    name: String,
    url: String,
    /// The types it is sent; `*` for all.
    events: Vec<String>,
    /// `on`, `off`, or `failing`: its receiver took nothing for too long, so nothing is sent until it is switched on.
    state: String,
    created_at: DateTime,
    last_success_at: Option<DateTime>,
    /// Since when every attempt failed.
    failing_since: Option<DateTime>,
    /// Until when the former secret signs beside the current one.
    former_secret_until: Option<DateTime>,
}

impl From<(WebhookOwner, Endpoint)> for WebhookView {
    fn from((owner, webhook): (WebhookOwner, Endpoint)) -> Self {
        Self {
            id: webhook.id.to_string(),
            scope: match owner {
                WebhookOwner::Tenant(_) => WebhookScope::Tenant,
                WebhookOwner::Instance(_) => WebhookScope::Instance,
            },
            name: webhook.name,
            url: webhook.url,
            events: webhook.events,
            state: webhook.state.as_str().to_owned(),
            created_at: webhook.created_at.into(),
            last_success_at: webhook.last_success.map(Into::into),
            failing_since: webhook.failing_since.map(Into::into),
            former_secret_until: webhook
                .older_secret_until
                .filter(|until| *until > jiff::Timestamp::now())
                .map(Into::into),
        }
    }
}

#[derive(Deserialize, utoipa::ToSchema, async_graphql::InputObject)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewWebhook {
    #[serde(default)]
    #[graphql(default)]
    scope: WebhookScope,
    name: String,
    /// HTTPS, to a public address.
    url: String,
    /// Some of the types of `/v1/webhook-event-types`, or `*` for all.
    events: Vec<String>,
    /// Left out: yes.
    on: Option<bool>,
    /// The secret, chosen by the caller instead of made by kernoid: `whsec_` and base64 of 32 to 64 random bytes. The
    /// answer does not show it.
    secret: Option<String>,
}

/// What is left out stays.
#[derive(Debug, Default, Deserialize, utoipa::ToSchema, async_graphql::InputObject)]
#[serde(deny_unknown_fields)]
pub(crate) struct WebhookChange {
    name: Option<String>,
    url: Option<String>,
    events: Option<Vec<String>>,
    /// True also takes a failing webhook up again: it goes on where it stopped.
    on: Option<bool>,
}

#[derive(Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "WebhookCreated")]
pub(crate) struct WebhookCreated {
    #[serde(flatten)]
    #[graphql(flatten)]
    webhook: WebhookView,
    /// What its messages are signed with (`whsec_…`, Standard Webhooks) – shown this once. Null if the caller chose it;
    /// left out where the answer to a repeated request is told again.
    secret: Option<String>,
}

#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct WebhookSecretChange {
    /// How many hours the former secret goes on signing beside the new one: 24 if left out, at most 720, 0 for none.
    overlap_hours: Option<u32>,
    /// The new secret, chosen by the caller instead of made by kernoid, as for a new webhook.
    #[schema(value_type = Option<String>)]
    secret: Option<Secret>,
}

/// The secret to use, and the one to show: none if the caller chose it.
fn secret_of(chosen: Option<&str>) -> Result<(webhook::Secret, Option<String>), IdentityError> {
    if let Some(chosen) = chosen {
        return Ok((chosen_secret(chosen)?, None));
    }
    let made = webhook::Secret::generate()?;
    let shown = once(made.to_text().to_string());
    Ok((made, Some(shown)))
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "WebhookDelivery")]
pub(crate) struct WebhookDeliveryView {
    pub(crate) id: String,
    /// The header `webhook-id`: the same in every attempt.
    message_id: String,
    /// The event's public type.
    event: String,
    /// `waiting`, `delivered` or `failed`.
    state: String,
    attempts: u32,
    created_at: DateTime,
    last_attempt_at: Option<DateTime>,
    /// The HTTP status of the last attempt.
    status: Option<u16>,
    /// Why the last attempt got no answer: `refused` (an address webhooks may not go to), `connect`, `tls`, `timeout`,
    /// `redirect`, `protocol`, `request` or `io`.
    error: Option<String>,
    /// None while an earlier event of the same object goes first, or when the delivery ended.
    next_attempt_at: Option<DateTime>,
    /// The body, as it is sent and signed.
    body: String,
}

impl From<Delivery> for WebhookDeliveryView {
    fn from(delivery: Delivery) -> Self {
        Self {
            id: delivery.id.to_string(),
            message_id: delivery.message,
            event: delivery.event,
            state: delivery.state.as_str().to_owned(),
            attempts: delivery.attempts,
            created_at: delivery.created_at.into(),
            last_attempt_at: delivery.tried_at.map(Into::into),
            status: delivery.status,
            error: delivery.error,
            next_attempt_at: delivery.next_at.map(Into::into),
            body: delivery.body,
        }
    }
}

/// A webhook an administrator names, and whose it is.
pub(crate) async fn one(state: &AppState, admin: &Admin, webhook: Uuid) -> Answer<WebhookView> {
    let owner = state.identity.admin_webhook_owner(admin, webhook).await?;
    Ok((owner, state.identity.webhook(owner, webhook).await?).into())
}

pub(crate) async fn all(state: &AppState, admin: &Admin, scope: WebhookScope) -> Answer<Vec<WebhookView>> {
    let owner = WebhookOwner::of(admin, scope == WebhookScope::Instance)?;
    let list = state.identity.webhooks_of(owner).await?;
    Ok(list.into_iter().map(|webhook| (owner, webhook).into()).collect())
}

pub(crate) async fn make(state: &AppState, admin: &Admin, new: NewWebhook) -> Answer<WebhookCreated> {
    let instance = new.scope == WebhookScope::Instance;
    let owner = WebhookOwner::of(admin, instance)?;
    state.oidc.check_outbound(&new.url).at("url")?;
    let (secret, shown) = secret_of(new.secret.as_deref())?;
    let settings = WebhookSettings { name: new.name, url: new.url, events: new.events };
    let on = new.on.unwrap_or(true);
    let id = state.identity.admin_add_webhook_with(admin, instance, settings, on, &secret).await?;
    let webhook = (owner, state.identity.webhook(owner, id).await?).into();
    Ok(WebhookCreated { webhook, secret: shown })
}

pub(crate) async fn set(state: &AppState, admin: &Admin, webhook: Uuid, change: WebhookChange) -> Answer<WebhookView> {
    // Without the permission nothing else is said.
    state.identity.admin_webhook_owner(admin, webhook).await?;
    if let Some(url) = &change.url {
        state.oidc.check_outbound(url).at("url")?;
    }
    let WebhookChange { name, url, events, on } = change;
    state.identity.admin_update_webhook(admin, webhook, &WebhookUpdate { name, url, events, on }).await?;
    one(state, admin, webhook).await
}

pub(crate) async fn new_secret(
    state: &AppState,
    admin: &Admin,
    webhook: Uuid,
    overlap_hours: Option<u32>,
    chosen: Option<&str>,
) -> Answer<WebhookCreated> {
    state.identity.admin_webhook_owner(admin, webhook).await?;
    let (secret, shown) = secret_of(chosen)?;
    let overlap = Duration::from_secs(60 * 60 * u64::from(overlap_hours.unwrap_or(OVERLAP_HOURS)));
    state.identity.admin_change_webhook_secret_to(admin, webhook, &secret, overlap).await?;
    Ok(WebhookCreated { webhook: one(state, admin, webhook).await?, secret: shown })
}

pub(crate) async fn send_test(state: &AppState, admin: &Admin, webhook: Uuid) -> Answer<WebhookDeliveryView> {
    let owner = state.identity.admin_webhook_owner(admin, webhook).await?;
    let delivery = state.identity.test_webhook(owner, webhook, Some(admin.account())).await?;
    delivery_of(state, owner, webhook, delivery).await
}

pub(crate) async fn send_again(
    state: &AppState,
    admin: &Admin,
    webhook: Uuid,
    delivery: Uuid,
) -> Answer<WebhookDeliveryView> {
    let owner = state.identity.admin_webhook_owner(admin, webhook).await?;
    state.identity.redeliver_webhook(owner, webhook, delivery).await?;
    delivery_of(state, owner, webhook, delivery).await
}

/// One delivery of a webhook an administrator names.
pub(crate) async fn one_delivery(
    state: &AppState,
    admin: &Admin,
    webhook: Uuid,
    delivery: Uuid,
) -> Answer<WebhookDeliveryView> {
    let owner = state.identity.admin_webhook_owner(admin, webhook).await?;
    delivery_of(state, owner, webhook, delivery).await
}

/// The webhook as something with a version, for who may change it.
async fn versioned(state: &AppState, admin: &Admin, webhook: Uuid) -> Answer<Versioned> {
    Ok(Versioned::webhook(state.identity.admin_webhook_owner(admin, webhook).await?, webhook))
}

async fn delivery_of(
    state: &AppState,
    owner: WebhookOwner,
    webhook: Uuid,
    delivery: Uuid,
) -> Answer<WebhookDeliveryView> {
    let found = state.identity.webhook_delivery(owner, webhook, delivery).await?;
    Ok(found.into())
}

pub(crate) async fn log(
    state: &AppState,
    admin: &Admin,
    webhook: Uuid,
    wanted: Option<&str>,
    page: &kernoid_accounts::page::Page,
) -> Answer<List<WebhookDeliveryView>> {
    let owner = state.identity.admin_webhook_owner(admin, webhook).await?;
    let wanted = wanted.map(delivery_state).transpose().at("state")?;
    Ok(List::of(state.identity.webhook_deliveries(owner, webhook, wanted, page).await?))
}

fn delivery_state(name: &str) -> Result<DeliveryState, IdentityError> {
    DeliveryState::parse(name)
        .ok_or_else(|| IdentityError::Refused(format!("a delivery is waiting, delivered or failed, not {name:?}")))
}

/// The types of events webhooks are sent, and `webhook.test`.
#[utoipa::path(get, path = "/v1/webhook-event-types", tag = "webhooks", params(TenantHeader),
    responses((status = 200, body = Vec<String>)))]
pub(crate) async fn types(_admin: AdminSession) -> Json<Vec<&'static str>> {
    Json(TYPES.to_vec())
}

#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct WebhooksParams {
    /// `tenant` (the default) or `instance`.
    #[serde(default)]
    #[param(inline)]
    scope: WebhookScope,
}

/// The tenant's webhooks (needs `webhooks.manage`) or the instance's (needs `instance.manage`).
#[utoipa::path(get, path = "/v1/webhooks", tag = "webhooks", params(TenantHeader, WebhooksParams, PageParams),
    responses((status = 200, body = List<WebhookView>), (status = 403, body = Problem)))]
pub(crate) async fn list(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
    Query(params): Query<WebhooksParams>,
) -> Response {
    part::<WebhookView, _>(&page, all(&state, &admin, params.scope).await, |view| view.id.clone())
}

/// Makes a webhook: a service that hears of administration events by signed requests, at most 20 for a tenant or the
/// instance (needs `webhooks.manage`, for the instance's `instance.manage`). The answer holds its secret, this once.
#[utoipa::path(post, path = "/v1/webhooks", tag = "webhooks", params(TenantHeader), request_body = NewWebhook,
    responses((status = 201, body = WebhookCreated), (status = 400, body = Problem), (status = 403, body = Problem)))]
pub(crate) async fn add(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<NewWebhook>,
) -> Answer<Response> {
    let made = make(&state, &admin, body).await?;
    let thing = versioned(&state, &admin, id(&made.webhook.id, "the webhook")?).await?;
    show::<WebhookCreated, _, Failure>(&state, &admin, thing, StatusCode::CREATED, async { Ok(made) }).await
}

/// One webhook (needs the permission of its scope).
#[utoipa::path(get, path = "/v1/webhooks/{id}", tag = "webhooks", params(TenantHeader),
    responses((status = 200, body = WebhookView), (status = 404, body = Problem)))]
pub(crate) async fn get(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(webhook): Path<String>,
) -> Answer<Response> {
    let webhook = id(&webhook, "the webhook")?;
    let thing = versioned(&state, &admin, webhook).await?;
    show::<WebhookView, _, _>(&state, &admin, thing, StatusCode::OK, one(&state, &admin, webhook)).await
}

/// Changes a webhook, switches it off or – also after it was failing – on (needs the permission of its scope).
#[utoipa::path(patch, path = "/v1/webhooks/{id}", tag = "webhooks", params(TenantHeader, IfMatchHeader),
    request_body = WebhookChange,
    responses((status = 200, body = WebhookView), (status = 400, body = Problem), (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn change(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(webhook): Path<String>,
    Json(body): Json<WebhookChange>,
) -> Answer<Response> {
    let webhook = id(&webhook, "the webhook")?;
    let thing = versioned(&state, &admin, webhook).await?;
    let view = set(&known.on(&state, &admin, thing.clone()), &admin, webhook, body).await?;
    show::<WebhookView, _, Failure>(&state, &admin, thing, StatusCode::OK, async { Ok(view) }).await
}

/// Removes a webhook with the log of its deliveries (needs the permission of its scope).
#[utoipa::path(delete, path = "/v1/webhooks/{id}", tag = "webhooks", params(TenantHeader, IfMatchHeader),
    responses((status = 204), (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn remove(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(webhook): Path<String>,
) -> Answer<StatusCode> {
    let webhook = id(&webhook, "the webhook")?;
    let state = known.on(&state, &admin, versioned(&state, &admin, webhook).await?);
    state.identity.admin_remove_webhook(&admin, webhook).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Gives a webhook a new secret, shown this once unless the caller chose it (needs the permission of its scope). The former one goes on signing
/// beside it for a while, so that the receiver can change without missing anything.
#[utoipa::path(post, path = "/v1/webhooks/{id}/secret", tag = "webhooks", params(TenantHeader, IfMatchHeader),
    request_body = WebhookSecretChange,
    responses((status = 201, body = WebhookCreated), (status = 400, body = Problem), (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn change_secret(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(webhook): Path<String>,
    Json(body): Json<WebhookSecretChange>,
) -> Answer<Response> {
    let webhook = id(&webhook, "the webhook")?;
    let thing = versioned(&state, &admin, webhook).await?;
    let state = known.on(&state, &admin, thing.clone());
    let chosen = body.secret.as_ref().map(Secret::expose);
    let made = new_secret(&state, &admin, webhook, body.overlap_hours, chosen).await?;
    show::<WebhookCreated, _, Failure>(&state, &admin, thing, StatusCode::CREATED, async { Ok(made) }).await
}

/// Sends a `webhook.test` to a webhook that is on (needs the permission of its scope); what came of it is in the
/// deliveries.
#[utoipa::path(post, path = "/v1/webhooks/{id}/test", tag = "webhooks", params(TenantHeader),
    responses((status = 202, body = WebhookDeliveryView), (status = 400, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn test(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(webhook): Path<String>,
) -> Answer<Response> {
    let sent = send_test(&state, &admin, id(&webhook, "the webhook")?).await?;
    Ok((StatusCode::ACCEPTED, Json(sent)).into_response())
}

#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct DeliveriesParams {
    /// Only `waiting`, `delivered` or `failed` ones.
    state: Option<String>,
}

/// The deliveries of a webhook of the last 30 days, newest first (needs the permission of its scope).
#[utoipa::path(get, path = "/v1/webhooks/{id}/deliveries", tag = "webhooks",
    params(TenantHeader, DeliveriesParams, PageParams),
    responses((status = 200, body = List<WebhookDeliveryView>), (status = 400, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn deliveries(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
    Path(webhook): Path<String>,
    Query(params): Query<DeliveriesParams>,
) -> Answer<Json<List<WebhookDeliveryView>>> {
    Ok(Json(log(&state, &admin, id(&webhook, "the webhook")?, params.state.as_deref(), &page).await?))
}

/// One delivery of a webhook (needs the permission of its scope).
#[utoipa::path(get, path = "/v1/webhooks/{id}/deliveries/{delivery}", tag = "webhooks", params(TenantHeader),
    responses((status = 200, body = WebhookDeliveryView), (status = 404, body = Problem)))]
pub(crate) async fn delivery(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((webhook, delivery)): Path<(String, String)>,
) -> Answer<Json<WebhookDeliveryView>> {
    let (webhook, delivery) = (id(&webhook, "the webhook")?, id(&delivery, "the delivery")?);
    Ok(Json(one_delivery(&state, &admin, webhook, delivery).await?))
}

/// Sends a delivery that ended once more – the same message, with the same `webhook-id` (needs the permission of its
/// scope).
#[utoipa::path(post, path = "/v1/webhooks/{id}/deliveries/{delivery}/redeliver", tag = "webhooks",
    params(TenantHeader),
    responses((status = 202, body = WebhookDeliveryView), (status = 400, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn redeliver(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((webhook, delivery)): Path<(String, String)>,
) -> Answer<Response> {
    let (webhook, delivery) = (id(&webhook, "the webhook")?, id(&delivery, "the delivery")?);
    Ok((StatusCode::ACCEPTED, Json(send_again(&state, &admin, webhook, delivery).await?)).into_response())
}
