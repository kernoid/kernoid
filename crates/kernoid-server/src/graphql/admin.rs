// SPDX-License-Identifier: AGPL-3.0-or-later
//! The administration API in GraphQL – the same operations, permission checks and views as the REST routes in
//! `crate::admin`, a file for each concern. The `kernoid-tenant` header names the tenant an instance administrator acts
//! on.

mod accounts;
mod applications;
mod directory;
mod identity_providers;
mod instance;
mod projects;
mod tenant;
mod webhooks;

use async_graphql::{Context, MergedObject};
use kernoid_accounts::{
    Address, DomainName, Identity, IdentityError,
    role::{Admin, Principal, Role},
};
use uuid::Uuid;

use super::{error, token};

#[derive(Default, MergedObject)]
pub struct AdminQuery(
    accounts::AccountsQuery,
    directory::DirectoryQuery,
    projects::ProjectsQuery,
    applications::ApplicationsQuery,
    identity_providers::IdentityProvidersQuery,
    tenant::TenantQuery,
    instance::InstanceQuery,
    webhooks::WebhooksQuery,
);

#[derive(Default, MergedObject)]
pub struct AdminMutation(
    accounts::AccountsMutation,
    directory::DirectoryMutation,
    projects::ProjectsMutation,
    applications::ApplicationsMutation,
    identity_providers::IdentityProvidersMutation,
    tenant::TenantMutation,
    instance::InstanceMutation,
    webhooks::WebhooksMutation,
);

/// The tenant a request names in the `kernoid-tenant` header, if any.
pub(super) struct TargetTenant(pub Result<Option<Uuid>, IdentityError>);

/// The administrator behind the bearer token, for the tenant the request names.
pub(super) async fn admin<'a>(context: &'a Context<'_>) -> async_graphql::Result<(&'a Identity, Admin)> {
    crate::idempotency::administrative();
    let identity = context.data::<Identity>()?;
    let tenant = match context.data_opt::<TargetTenant>() {
        Some(TargetTenant(Ok(tenant))) => *tenant,
        Some(TargetTenant(Err(_))) => return Err(error(IdentityError::NotFound("the tenant"))),
        None => None,
    };
    let instance = super::instance(context)?.id;
    let admin = identity.admin(instance, token(context)?, tenant).await.map_err(error)?;
    Ok((identity, admin))
}

pub(super) fn uuid(value: &str, what: &'static str) -> async_graphql::Result<Uuid> {
    crate::admin::id(value, what).map_err(error)
}

pub(super) fn principal(kind: &str, id: &str) -> async_graphql::Result<Principal> {
    crate::admin::principal(kind, id).map_err(error)
}

fn role(name: &str) -> async_graphql::Result<Role> {
    Role::parse(name).map_err(error)
}

fn domain(value: &str) -> async_graphql::Result<DomainName> {
    crate::admin::tenant::domain(value).map_err(error)
}

pub(super) fn address(value: &str) -> async_graphql::Result<Address> {
    crate::admin::accounts::address(value).map_err(error)
}
