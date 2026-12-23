// SPDX-License-Identifier: AGPL-3.0-or-later
//! Limits in GraphQL (KPR 0021) – the operations of `crate::limits`, with the same checks as the REST routes.

use async_graphql::{Context, Object};

use super::{admin::admin, paged, state};
use crate::{
    admin::List,
    errors::Failure,
    limits::{self, LimitView, NewLimit, SendingBlockView},
};

#[derive(Default)]
pub struct LimitsQuery;

#[Object]
impl LimitsQuery {
    /// The tenant's limits and how they stand (needs `directory.read`).
    async fn limits(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<LimitView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::part(&page, limits::list(state(context)?, &admin).await?, LimitView::key))
    }

    /// One limit and how it stands, for `tenant`, `accounts` or any account's id (needs `directory.read`).
    async fn limit(&self, context: &Context<'_>, meter: String, scope: String) -> async_graphql::Result<LimitView> {
        let (_, admin) = admin(context).await?;
        Ok(limits::one(state(context)?, &admin, &meter, &scope).await?)
    }

    /// The accounts that may not send for now (needs `directory.read`).
    async fn sending_blocks(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<SendingBlockView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::part(&page, limits::blocks(state(context)?, &admin).await?, SendingBlockView::key))
    }

    /// That an account may not send for now, and why (needs `directory.read`).
    async fn sending_block(&self, context: &Context<'_>, account: String) -> async_graphql::Result<SendingBlockView> {
        let (_, admin) = admin(context).await?;
        Ok(limits::sending_block(state(context)?, &admin, &account).await?)
    }
}

#[derive(Default)]
pub struct LimitsMutation;

/// The limit itself is an argument of its own; which one it is about, another.
fn within_new(failure: Failure) -> Failure {
    if failure.member.as_deref() == Some("scope") { failure } else { failure.within("new") }
}

#[Object]
impl LimitsMutation {
    /// Sets a limit – or removes it, without `new` (needs `policies.manage`; `tenants.manage` to allow more than the
    /// next wider limit does, or to change one the installation set).
    async fn set_limit(
        &self,
        context: &Context<'_>,
        meter: String,
        scope: String,
        new: Option<NewLimit>,
    ) -> async_graphql::Result<LimitView> {
        let (_, admin) = admin(context).await?;
        let state = state(context)?;
        let set = match new {
            Some(new) => limits::set(state, &admin, &meter, &scope, &new).await,
            None => limits::remove(state, &admin, &meter, &scope).await,
        };
        Ok(set.map_err(within_new)?)
    }

    /// Stops an account's sending, until `until` (RFC 3339) or until it is lifted (needs `accounts.manage` and every
    /// permission the account holds).
    async fn block_sending(
        &self,
        context: &Context<'_>,
        account: String,
        until: Option<String>,
    ) -> async_graphql::Result<SendingBlockView> {
        let (_, admin) = admin(context).await?;
        Ok(limits::block(state(context)?, &admin, &account, until.as_deref()).await?)
    }

    /// Lets an account send again, whoever or whatever stopped it (needs what stopping it needs).
    async fn unblock_sending(&self, context: &Context<'_>, account: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        limits::unblock(state(context)?, &admin, &account).await?;
        Ok(true)
    }
}
