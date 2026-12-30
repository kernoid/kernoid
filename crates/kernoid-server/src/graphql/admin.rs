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
mod scim_targets;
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
    scim_targets::ScimTargetsQuery,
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
    scim_targets::ScimTargetsMutation,
);

/// The tenant a request names in the `kernoid-tenant` header, if any.
pub(super) struct TargetTenant(pub Result<Option<Uuid>, IdentityError>);

/// The administrator behind the bearer token, for the tenant the request names.
pub(super) async fn admin<'a>(context: &'a Context<'_>) -> async_graphql::Result<(&'a Identity, Admin)> {
    crate::idempotency::administrative();
    let identity = context.data::<Identity>()?;
    let tenant = match context.data_opt::<TargetTenant>() {
        Some(TargetTenant(Ok(tenant))) => *tenant,
        Some(TargetTenant(Err(_))) => return Err(error(IdentityError::NotFound("the tenant").at("kernoid-tenant"))),
        None => None,
    };
    let instance = super::instance(context)?.id;
    let admin = identity.admin(instance, token(context)?, tenant).await.map_err(error)?;
    Ok((identity, admin))
}

pub(super) fn uuid(value: &str, what: &'static str) -> async_graphql::Result<Uuid> {
    crate::admin::id(value, what).map_err(error)
}

/// The holder of a role: the arguments `principalKind` and `principalId`.
fn principal(kind: &str, id: &str) -> async_graphql::Result<Principal> {
    crate::admin::principal(kind, id, ["principal_kind", "principal_id"]).map_err(error)
}

/// An error of a role assignment, whose holder REST names in the path.
fn holder_error(failure: IdentityError) -> async_graphql::Error {
    error(failure.renamed(&[("id", "principal_id"), ("principal", "principal_id"), ("kind", "principal_kind")]))
}

/// The account or group of a grant: the arguments `granteeKind` and `granteeId`.
#[cfg(feature = "data")]
pub(super) fn grantee(kind: &str, id: &str) -> async_graphql::Result<Principal> {
    crate::admin::grantee(kind, id).map_err(error)
}

/// [`uuid`] of an argument besides the object addressed.
pub(super) fn uuid_at(value: &str, what: &'static str, member: &str) -> async_graphql::Result<Uuid> {
    crate::admin::id(value, what).map_err(|failure| error(failure.at(member)))
}

fn role(name: &str) -> async_graphql::Result<Role> {
    Role::parse(name).map_err(error)
}

/// [`role`] for the operations on a role itself, which call it `name`.
fn role_named(name: &str) -> async_graphql::Result<Role> {
    Role::parse(name).map_err(role_error)
}

fn role_error(failure: IdentityError) -> async_graphql::Error {
    error(failure.renamed(&[("role", "name")]))
}

fn domain(value: &str) -> async_graphql::Result<DomainName> {
    crate::admin::tenant::domain(value).map_err(error)
}

pub(super) fn address(value: &str) -> async_graphql::Result<Address> {
    crate::admin::accounts::address(value).map_err(error)
}
