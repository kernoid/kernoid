// SPDX-License-Identifier: AGPL-3.0-or-later
//! Webhooks of the tenant and of the instance (KPR 0024, 3), as the REST routes in `crate::admin::webhooks` have them.

use async_graphql::{Context, Object};
use kernoid_accounts::webhooks::TYPES;

use super::{admin, uuid};
use crate::{
    AppState,
    admin::{
        List,
        webhooks::{self, NewWebhook, WebhookChange, WebhookCreated, WebhookDeliveryView, WebhookScope, WebhookView},
    },
    graphql::paged,
};

#[derive(Debug, Default)]
pub struct WebhooksQuery;

#[Object]
impl WebhooksQuery {
    /// The types of events webhooks are sent, and `webhook.test`.
    async fn webhook_event_types(&self, context: &Context<'_>) -> async_graphql::Result<Vec<&'static str>> {
        admin(context).await?;
        Ok(TYPES.to_vec())
    }

    /// The tenant's webhooks (needs `webhooks.manage`) or the instance's (needs `instance.manage`).
    async fn webhooks(
        &self,
        context: &Context<'_>,
        #[graphql(default)] scope: WebhookScope,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<WebhookView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = webhooks::all(context.data()?, &admin, scope).await?;
        Ok(List::part(&page, list, |view: &WebhookView| view.id.clone()))
    }

    /// One webhook (needs the permission of its scope).
    async fn webhook(&self, context: &Context<'_>, id: String) -> async_graphql::Result<WebhookView> {
        let (_, admin) = admin(context).await?;
        Ok(webhooks::one(context.data()?, &admin, uuid(&id, "the webhook")?).await?)
    }

    /// The deliveries of a webhook of the last 30 days, newest first; `state`: only `waiting`, `delivered` or `failed`
    /// ones (needs the permission of its scope).
    async fn webhook_deliveries(
        &self,
        context: &Context<'_>,
        id: String,
        state: Option<String>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<WebhookDeliveryView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let webhook = uuid(&id, "the webhook")?;
        Ok(webhooks::log(context.data()?, &admin, webhook, state.as_deref(), &page).await?)
    }

    /// One delivery of a webhook (needs the permission of its scope).
    async fn webhook_delivery(
        &self,
        context: &Context<'_>,
        id: String,
        delivery: String,
    ) -> async_graphql::Result<WebhookDeliveryView> {
        let (_, admin) = admin(context).await?;
        let (webhook, delivery) = (uuid(&id, "the webhook")?, uuid(&delivery, "the delivery")?);
        Ok(webhooks::one_delivery(context.data()?, &admin, webhook, delivery).await?)
    }
}

#[derive(Debug, Default)]
pub struct WebhooksMutation;

#[Object]
impl WebhooksMutation {
    /// Makes a webhook; the answer holds its secret, this once, unless the caller chose it (needs `webhooks.manage`, for the instance's
    /// `instance.manage`).
    async fn add_webhook(&self, context: &Context<'_>, webhook: NewWebhook) -> async_graphql::Result<WebhookCreated> {
        let (_, admin) = admin(context).await?;
        Ok(webhooks::make(context.data()?, &admin, webhook).await.map_err(|failure| failure.within("webhook"))?)
    }

    /// Changes a webhook, switches it off or – also after it was failing – on (needs the permission of its scope).
    async fn update_webhook(
        &self,
        context: &Context<'_>,
        id: String,
        change: WebhookChange,
    ) -> async_graphql::Result<WebhookView> {
        let (_, admin) = admin(context).await?;
        let set = webhooks::set(context.data()?, &admin, uuid(&id, "the webhook")?, change).await;
        Ok(set.map_err(|failure| failure.within("change"))?)
    }

    /// Removes a webhook with the log of its deliveries (needs the permission of its scope).
    async fn remove_webhook(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let state = context.data::<AppState>()?;
        state.identity.admin_remove_webhook(&admin, uuid(&id, "the webhook")?).await.map_err(super::error)?;
        Ok(true)
    }

    /// Gives a webhook a new secret, shown this once; the former one goes on signing beside it for `overlapHours` – 24 if
    /// left out, at most 720, 0 for none (needs the permission of its scope). `secret`: one the caller chose, `whsec_` and
    /// base64 of 32 to 64 random bytes, which the answer does not show.
    async fn change_webhook_secret(
        &self,
        context: &Context<'_>,
        id: String,
        overlap_hours: Option<u32>,
        secret: Option<String>,
    ) -> async_graphql::Result<WebhookCreated> {
        let (_, admin) = admin(context).await?;
        let webhook = uuid(&id, "the webhook")?;
        Ok(webhooks::new_secret(context.data()?, &admin, webhook, overlap_hours, secret.as_deref()).await?)
    }

    /// Sends a `webhook.test` to a webhook that is on (needs the permission of its scope).
    async fn test_webhook(&self, context: &Context<'_>, id: String) -> async_graphql::Result<WebhookDeliveryView> {
        let (_, admin) = admin(context).await?;
        Ok(webhooks::send_test(context.data()?, &admin, uuid(&id, "the webhook")?).await?)
    }

    /// Sends a delivery that ended once more, with the same `webhook-id` (needs the permission of its scope).
    async fn redeliver_webhook(
        &self,
        context: &Context<'_>,
        id: String,
        delivery: String,
    ) -> async_graphql::Result<WebhookDeliveryView> {
        let (_, admin) = admin(context).await?;
        let (webhook, delivery) = (uuid(&id, "the webhook")?, uuid(&delivery, "the delivery")?);
        Ok(webhooks::send_again(context.data()?, &admin, webhook, delivery).await?)
    }
}
