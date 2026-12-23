// SPDX-License-Identifier: AGPL-3.0-or-later
//! Calendars and address books in GraphQL (KPR 0004, 9) – the same operations and checks as the REST routes in
//! `crate::admin::collections`, both through `crate::groupware_admin`.

use async_graphql::{Context, Object};
use kernoid_accounts::Identity;
use uuid::Uuid;

use super::{
    admin::{admin, grantee, uuid, uuid_at},
    error, instance, paged, token,
};
use crate::{
    AppState,
    admin::{
        List,
        collections::{CollectionGrantView, CollectionView, ImportedView},
    },
    groupware_admin::{self, GroupwareAdminError},
};

fn groupware_error(failure: GroupwareAdminError) -> async_graphql::Error {
    crate::errors::Failure::from(failure).graphql()
}

/// The state – only where the installation has the service `calendars` (KPR 0008, 4).
fn state<'a>(context: &'a Context<'_>) -> async_graphql::Result<&'a AppState> {
    let state = context.data::<AppState>()?;
    if !state.services.calendars {
        return Err(crate::graphql::service_off("calendars"));
    }
    Ok(state)
}

/// The account and tenant of the session.
async fn own(context: &Context<'_>) -> async_graphql::Result<(Uuid, Uuid)> {
    state(context)?;
    let identity = context.data::<Identity>()?;
    let session = identity.data_session(instance(context)?.id, token(context)?).await.map_err(error)?;
    Ok((session.account.id, session.account.tenant))
}

#[derive(Debug, Default)]
pub struct CollectionsQuery;

#[Object]
impl CollectionsQuery {
    /// An account's calendars and address books (needs `accounts.manage`).
    async fn collections(
        &self,
        context: &Context<'_>,
        account: String,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<CollectionView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = groupware_admin::collections(state(context)?, &admin, uuid(&account, "the account")?)
            .await
            .map_err(groupware_error)?;
        Ok(List::part(&page, list, CollectionView::key))
    }

    /// Who may use an account's calendars and address books (needs `accounts.manage`).
    async fn collection_access(
        &self,
        context: &Context<'_>,
        account: String,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<CollectionGrantView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let grants = groupware_admin::access(state(context)?, &admin, uuid(&account, "the account")?)
            .await
            .map_err(groupware_error)?;
        Ok(List::part(&page, grants, CollectionGrantView::key))
    }

    /// A calendar as iCalendar or an address book as vCard, with its attachments up to 64 MiB, or without them (needs
    /// `accounts.manage` and every permission the account holds).
    async fn export_collection(
        &self,
        context: &Context<'_>,
        account: String,
        collection: String,
        #[graphql(default = true)] attachments: bool,
    ) -> async_graphql::Result<String> {
        let (_, admin) = admin(context).await?;
        let owner = uuid(&account, "the account")?;
        let collection = uuid_at(&collection, "the calendar or address book", "collection")?;
        let (_, text) = groupware_admin::export(state(context)?, &admin, owner, collection, attachments)
            .await
            .map_err(groupware_error)?;
        Ok(text)
    }

    /// The session's calendars and address books, and those shared with it.
    async fn my_collections(&self, context: &Context<'_>) -> async_graphql::Result<Vec<CollectionView>> {
        let (account, _) = own(context).await?;
        let list = groupware_admin::own_collections(state(context)?, account).await.map_err(groupware_error)?;
        Ok(list.into_iter().map(Into::into).collect())
    }

    /// Who may use a calendar or address book the session owns or administers.
    async fn my_collection_access(
        &self,
        context: &Context<'_>,
        owner: String,
        collection: String,
    ) -> async_graphql::Result<Vec<CollectionGrantView>> {
        let (account, _) = own(context).await?;
        let owner = uuid(&owner, "the account")?;
        let collection = uuid_at(&collection, "the calendar or address book", "collection")?;
        let grants =
            groupware_admin::own_access(state(context)?, account, owner, collection).await.map_err(groupware_error)?;
        Ok(grants.into_iter().map(Into::into).collect())
    }
}

#[derive(Debug, Default)]
pub struct CollectionsMutation;

#[Object]
impl CollectionsMutation {
    /// Grants an account or a group a level on a calendar or address book (needs `accounts.manage` and every permission
    /// the account holds).
    async fn set_collection_access(
        &self,
        context: &Context<'_>,
        account: String,
        collection: String,
        grantee_kind: String,
        grantee_id: String,
        level: String,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let owner = uuid(&account, "the account")?;
        let collection = uuid_at(&collection, "the calendar or address book", "collection")?;
        let grantee = grantee(&grantee_kind, &grantee_id)?;
        groupware_admin::set_access(state(context)?, &admin, owner, collection, grantee, &level)
            .await
            .map_err(groupware_error)?;
        Ok(true)
    }

    /// Removes a grant on a calendar or address book (needs `accounts.manage`).
    async fn remove_collection_access(
        &self,
        context: &Context<'_>,
        account: String,
        collection: String,
        grantee_kind: String,
        grantee_id: String,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let owner = uuid(&account, "the account")?;
        let collection = uuid_at(&collection, "the calendar or address book", "collection")?;
        let grantee = grantee(&grantee_kind, &grantee_id)?;
        groupware_admin::remove_access(state(context)?, &admin, owner, collection, grantee)
            .await
            .map_err(groupware_error)?;
        Ok(true)
    }

    /// Stores the events of an iCalendar file or the contacts of a vCard file (needs `accounts.manage` and every
    /// permission the account holds).
    async fn import_collection(
        &self,
        context: &Context<'_>,
        account: String,
        collection: String,
        content: String,
    ) -> async_graphql::Result<ImportedView> {
        let (_, admin) = admin(context).await?;
        let owner = uuid(&account, "the account")?;
        let collection = uuid_at(&collection, "the calendar or address book", "collection")?;
        let imported = groupware_admin::import(state(context)?, &admin, owner, collection, content)
            .await
            .map_err(groupware_error)?;
        Ok(imported.into())
    }

    /// Shares a calendar or address book the session owns or administers with an address or `$group`.
    async fn share_collection(
        &self,
        context: &Context<'_>,
        owner: String,
        collection: String,
        grantee: String,
        level: String,
    ) -> async_graphql::Result<bool> {
        let (account, tenant) = own(context).await?;
        let owner = uuid(&owner, "the account")?;
        let collection = uuid_at(&collection, "the calendar or address book", "collection")?;
        groupware_admin::share(state(context)?, account, tenant, owner, collection, &grantee, &level)
            .await
            .map_err(groupware_error)?;
        Ok(true)
    }

    /// Stops sharing a calendar or address book with someone.
    async fn unshare_collection(
        &self,
        context: &Context<'_>,
        owner: String,
        collection: String,
        grantee: String,
    ) -> async_graphql::Result<bool> {
        let (account, tenant) = own(context).await?;
        let owner = uuid(&owner, "the account")?;
        let collection = uuid_at(&collection, "the calendar or address book", "collection")?;
        groupware_admin::unshare(state(context)?, account, tenant, owner, collection, &grantee)
            .await
            .map_err(groupware_error)?;
        Ok(true)
    }
}
