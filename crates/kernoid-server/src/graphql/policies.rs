// SPDX-License-Identifier: AGPL-3.0-or-later
//! Policies in GraphQL (KPR 0027) – the operations of `crate::policies`, with the same checks as the REST routes.

use async_graphql::{Context, Json, Object};
use kernoid_accounts::IdentityError;
use serde_json::Value;

use super::{admin::admin, instance, paged, state};
use crate::{
    admin::List,
    errors::Failure,
    policies::{self, HoldsView, PolicyView, PreviewView, SecurityView, TenantLinkView, Where},
};

/// What holds for a program, with the policy's name.
#[derive(async_graphql::SimpleObject)]
#[graphql(name = "EffectivePolicy")]
struct EffectivePolicy {
    name: String,
    effective: HoldsView,
}

fn at(whole_instance: bool, place: Option<&str>) -> async_graphql::Result<Where> {
    match (whole_instance, place) {
        (true, None) => Ok(Where::INSTANCE),
        (true, Some(_)) => {
            let wrong = IdentityError::Refused("a place is a tenant's, not the instance's".into());
            Err(Failure::from(wrong).at("place").graphql())
        }
        (false, place) => Ok(Where::tenant(place).map_err(Failure::from)?),
    }
}

#[derive(Default)]
pub struct PoliciesQuery;

#[Object]
impl PoliciesQuery {
    /// What the tenant allows – or a place of it, `store:<id>` or `space:<id>` (needs `directory.read`); with
    /// `wholeInstance` what the operator allows in every tenant (needs `instance.read`).
    async fn policies(
        &self,
        context: &Context<'_>,
        #[graphql(default)] whole_instance: bool,
        place: Option<String>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<PolicyView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = policies::list(state(context)?, &admin, at(whole_instance, place.as_deref())?).await?;
        Ok(List::part(&page, list, PolicyView::key))
    }

    /// One policy, as it stands there.
    async fn policy(
        &self,
        context: &Context<'_>,
        name: String,
        #[graphql(default)] whole_instance: bool,
        place: Option<String>,
    ) -> async_graphql::Result<PolicyView> {
        let (_, admin) = admin(context).await?;
        Ok(policies::one(state(context)?, &admin, at(whole_instance, place.as_deref())?, &name).await?.into())
    }

    /// What a setting would mean, without making it: what would hold, and how many links it would touch. With
    /// `takeBack`, what taking the setting back would mean.
    async fn policy_preview(
        &self,
        context: &Context<'_>,
        name: String,
        value: Option<Json<Value>>,
        #[graphql(default)] take_back: bool,
        #[graphql(default)] whole_instance: bool,
        place: Option<String>,
    ) -> async_graphql::Result<PreviewView> {
        let (_, admin) = admin(context).await?;
        let value = value.map_or(Value::Null, |Json(value)| value);
        let value = (!take_back).then_some(&value);
        let at = at(whole_instance, place.as_deref())?;
        Ok(policies::preview(state(context)?, &admin, at, &name, value).await?.into())
    }

    /// Every link into the files of the tenant's people and drives, and whether it opens (needs `directory.read`).
    async fn tenant_links(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<TenantLinkView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::of(policies::links(state(context)?, &admin, &page).await?))
    }

    /// What could be stronger in the tenant, and who has a role there (needs `directory.read`).
    async fn tenant_security(&self, context: &Context<'_>) -> async_graphql::Result<SecurityView> {
        let (_, admin) = admin(context).await?;
        Ok(policies::security(state(context)?, &admin).await?.into())
    }

    /// What holds in a tenant or a place of it, for a program (a service account's token with the project role
    /// `policies`).
    async fn effective_policies(
        &self,
        context: &Context<'_>,
        tenant: String,
        place: Option<String>,
    ) -> async_graphql::Result<Vec<EffectivePolicy>> {
        let token = context.data_opt::<super::BearerToken>().map(|token| token.0.as_str());
        let instance = instance(context)?;
        let (_, held) = policies::effective(state(context)?, &instance, token, &tenant, place.as_deref()).await?;
        Ok(held.into_iter().map(|(name, effective)| EffectivePolicy { name, effective }).collect())
    }
}

#[derive(Default)]
pub struct PoliciesMutation;

#[Object]
impl PoliciesMutation {
    /// Sets a policy for the tenant or a place of it (needs `policies.manage`), with `wholeInstance` for every tenant
    /// (needs `instance.manage`); `value` null is a value, no bound.
    async fn set_policy(
        &self,
        context: &Context<'_>,
        name: String,
        value: Option<Json<Value>>,
        #[graphql(default)] whole_instance: bool,
        place: Option<String>,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let value = value.map_or(Value::Null, |Json(value)| value);
        let at = at(whole_instance, place.as_deref())?;
        policies::set(state(context)?, &admin, at, &name, Some(&value)).await?;
        Ok(true)
    }

    /// Takes a setting back: what holds above holds (needs what setting it needs).
    async fn remove_policy(
        &self,
        context: &Context<'_>,
        name: String,
        #[graphql(default)] whole_instance: bool,
        place: Option<String>,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        policies::set(state(context)?, &admin, at(whole_instance, place.as_deref())?, &name, None).await?;
        Ok(true)
    }

    /// Removes a link for good, whoever made it (needs `policies.manage`).
    async fn remove_tenant_link(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        policies::close_link(state(context)?, &admin, &id).await?;
        Ok(true)
    }

    /// Declares the policies of a program, in place of those it declared before (a service account's token with the
    /// project role `policies`), as `PUT /v1/policies/declarations` takes them.
    async fn declare_policies(
        &self,
        context: &Context<'_>,
        program: String,
        policies: Vec<Json<Value>>,
    ) -> async_graphql::Result<bool> {
        let token = context.data_opt::<super::BearerToken>().map(|token| token.0.as_str());
        let declared = policies.into_iter().map(|Json(policy)| policy).collect();
        policies::declare(state(context)?, &instance(context)?, token, &program, declared).await?;
        Ok(true)
    }
}
