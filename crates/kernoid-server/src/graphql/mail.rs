// SPDX-License-Identifier: AGPL-3.0-or-later
//! Mail in GraphQL (KPR 0002, 12.3) – the same operations and checks as the REST routes in `crate::admin::mail`,
//! both through `crate::mail_admin`.

use async_graphql::{Context, Object};
use axum::body::Bytes;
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
        accounts::AccountDetails,
        mail::{GrantView, MailOverviewView, MboxImportView, QueuedView, Retention, SharedStoreView, SieveScriptView},
    },
    mail_admin::{self, MailAdminError},
};

/// A mail administration error as a GraphQL error with a code.
fn mail_error(failure: MailAdminError) -> async_graphql::Error {
    crate::errors::Failure::from(failure).graphql()
}

/// The state – only where the installation has the service `mail` (KPR 0008, 4).
fn state<'a>(context: &'a Context<'_>) -> async_graphql::Result<&'a AppState> {
    let state = context.data::<AppState>()?;
    if !state.services.mail {
        return Err(crate::graphql::service_off("mail"));
    }
    Ok(state)
}

fn mailbox(value: Option<&str>) -> async_graphql::Result<Option<Uuid>> {
    value.map(|value| uuid_at(value, "the mailbox", "mailbox")).transpose()
}

/// The account and tenant of the session.
async fn own(context: &Context<'_>) -> async_graphql::Result<(Uuid, Uuid)> {
    state(context)?;
    let identity = context.data::<Identity>()?;
    let session = identity.data_session(instance(context)?.id, token(context)?).await.map_err(error)?;
    Ok((session.account.id, session.account.tenant))
}

#[derive(Debug, Default)]
pub struct MailQuery;

#[Object]
impl MailQuery {
    /// An account's mail: usage, quota and mailboxes (needs `accounts.manage`).
    async fn account_mail(&self, context: &Context<'_>, account: String) -> async_graphql::Result<MailOverviewView> {
        let (_, admin) = admin(context).await?;
        let overview =
            mail_admin::overview(state(context)?, &admin, uuid(&account, "the account")?).await.map_err(mail_error)?;
        Ok(overview.into())
    }

    /// The tenant's default mail quota (needs `directory.read`).
    async fn tenant_mail_quota(&self, context: &Context<'_>) -> async_graphql::Result<Option<u64>> {
        let (_, admin) = admin(context).await?;
        mail_admin::default_quota(state(context)?, &admin).await.map_err(mail_error)
    }

    /// The tenant's mail retention (needs `directory.read`).
    async fn mail_retention(&self, context: &Context<'_>) -> async_graphql::Result<Retention> {
        let (_, admin) = admin(context).await?;
        let (trash_days, junk_days) = mail_admin::retention(state(context)?, &admin).await.map_err(mail_error)?;
        Ok(Retention { trash_days, junk_days })
    }

    /// A mailbox of an account (by id or role) as mbox (needs `accounts.manage` and every permission the account
    /// holds); for large mailboxes use the REST route, which streams.
    async fn export_mailbox(
        &self,
        context: &Context<'_>,
        account: String,
        mailbox: String,
    ) -> async_graphql::Result<String> {
        let (_, admin) = admin(context).await?;
        let account = uuid(&account, "the account")?;
        let mbox = mail_admin::export_text(state(context)?, &admin, account, &mailbox).await.map_err(mail_error)?;
        Ok(String::from_utf8_lossy(&mbox).into_owned())
    }

    /// Who may use an account's mail (needs `accounts.manage`).
    async fn mail_access(
        &self,
        context: &Context<'_>,
        account: String,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<GrantView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let grants =
            mail_admin::access(state(context)?, &admin, uuid(&account, "the account")?).await.map_err(mail_error)?;
        Ok(List::part(&page, grants, GrantView::key))
    }

    /// An account's Sieve scripts (needs `accounts.manage` and every permission the account holds).
    async fn sieve_scripts(
        &self,
        context: &Context<'_>,
        account: String,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<SieveScriptView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let scripts = mail_admin::sieve_scripts(state(context)?, &admin, uuid(&account, "the account")?)
            .await
            .map_err(mail_error)?;
        Ok(List::part(&page, scripts, |view: &SieveScriptView| view.name.clone()))
    }

    /// The queue of outgoing mail of the instance's tenants (needs `instance.read`).
    async fn mail_queue(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<QueuedView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::of(mail_admin::queue(state(context)?, &admin, &page).await.map_err(mail_error)?))
    }

    /// The mail shared with the session's account.
    async fn shared_mail(&self, context: &Context<'_>) -> async_graphql::Result<Vec<SharedStoreView>> {
        let (account, _) = own(context).await?;
        let stores = mail_admin::shared_with(state(context)?, account).await.map_err(mail_error)?;
        Ok(stores.into_iter().map(Into::into).collect())
    }

    /// Who may use the session's account's mail.
    async fn my_mail_access(&self, context: &Context<'_>) -> async_graphql::Result<Vec<GrantView>> {
        let (account, _) = own(context).await?;
        let grants = mail_admin::own_access(state(context)?, account).await.map_err(mail_error)?;
        Ok(grants.into_iter().map(Into::into).collect())
    }
}

#[derive(Debug, Default)]
pub struct MailMutation;

#[Object]
impl MailMutation {
    /// Creates a shared mailbox (needs `accounts.manage`).
    async fn add_shared_mailbox(
        &self,
        context: &Context<'_>,
        address: String,
        display_name: String,
    ) -> async_graphql::Result<AccountDetails> {
        let (identity, admin) = admin(context).await?;
        let address = super::admin::address(&address)?;
        let id = mail_admin::add_shared_mailbox(state(context)?, &admin, &address, &display_name)
            .await
            .map_err(mail_error)?;
        Ok(identity.admin_account(&admin.reading(), id).await.map_err(error)?.into())
    }

    /// Sets an account's mail quota; null for the tenant's default (needs `accounts.manage`).
    async fn set_mail_quota(
        &self,
        context: &Context<'_>,
        account: String,
        bytes: Option<u64>,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        mail_admin::set_quota(state(context)?, &admin, uuid(&account, "the account")?, bytes)
            .await
            .map_err(mail_error)?;
        Ok(true)
    }

    /// Sets the tenant's default mail quota; null for no limit (needs `tenant.manage`).
    async fn set_tenant_mail_quota(&self, context: &Context<'_>, bytes: Option<u64>) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        mail_admin::set_default_quota(state(context)?, &admin, bytes).await.map_err(mail_error)?;
        Ok(true)
    }

    /// Sets how many days emails stay in the accounts' Trash and Junk; null keeps them (needs `tenant.manage`).
    async fn set_mail_retention(
        &self,
        context: &Context<'_>,
        trash_days: Option<u32>,
        junk_days: Option<u32>,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        mail_admin::set_retention(state(context)?, &admin, trash_days, junk_days).await.map_err(mail_error)?;
        Ok(true)
    }

    /// Stores the messages of an mbox in a mailbox of an account (by id or role), with their keywords (needs
    /// `accounts.manage` and every permission the account holds).
    async fn import_mbox(
        &self,
        context: &Context<'_>,
        account: String,
        mailbox: String,
        mbox: String,
    ) -> async_graphql::Result<MboxImportView> {
        let (_, admin) = admin(context).await?;
        let account = uuid(&account, "the account")?;
        let done = mail_admin::import_mbox(state(context)?, &admin, account, &mailbox, mbox.as_bytes())
            .await
            .map_err(mail_error)?;
        Ok(done.into())
    }

    /// Grants an account or a group access to an account's mail (needs `accounts.manage` and every permission the
    /// account holds).
    #[allow(clippy::too_many_arguments, reason = "the arguments of the GraphQL field")]
    async fn set_mail_access(
        &self,
        context: &Context<'_>,
        account: String,
        grantee_kind: String,
        grantee_id: String,
        mailbox: Option<String>,
        rights: String,
        #[graphql(default)] send_as: bool,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let owner = uuid(&account, "the account")?;
        let grantee = grantee(&grantee_kind, &grantee_id)?;
        let mailbox = self::mailbox(mailbox.as_deref())?;
        mail_admin::set_access(state(context)?, &admin, owner, grantee, mailbox, &rights, send_as)
            .await
            .map_err(mail_error)?;
        Ok(true)
    }

    /// Removes a grant on an account's mail (needs `accounts.manage`).
    async fn remove_mail_access(
        &self,
        context: &Context<'_>,
        account: String,
        grantee_kind: String,
        grantee_id: String,
        mailbox: Option<String>,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let owner = uuid(&account, "the account")?;
        let grantee = grantee(&grantee_kind, &grantee_id)?;
        let mailbox = self::mailbox(mailbox.as_deref())?;
        mail_admin::remove_access(state(context)?, &admin, owner, grantee, mailbox).await.map_err(mail_error)?;
        Ok(true)
    }

    /// Saves a Sieve script, checked first (needs `accounts.manage` and every permission the account holds).
    async fn put_sieve_script(
        &self,
        context: &Context<'_>,
        account: String,
        name: String,
        content: String,
        #[graphql(default)] activate: bool,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let account = uuid(&account, "the account")?;
        mail_admin::put_sieve_script(state(context)?, &admin, account, &name, &content, activate)
            .await
            .map_err(mail_error)?;
        Ok(true)
    }

    /// Removes a Sieve script (needs `accounts.manage`).
    async fn remove_sieve_script(
        &self,
        context: &Context<'_>,
        account: String,
        name: String,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let account = uuid(&account, "the account")?;
        mail_admin::remove_sieve_script(state(context)?, &admin, account, &name).await.map_err(mail_error)?;
        Ok(true)
    }

    /// Chooses the Sieve script that runs; null for none (needs `accounts.manage`, and to choose one every permission
    /// the account holds).
    async fn activate_sieve_script(
        &self,
        context: &Context<'_>,
        account: String,
        name: Option<String>,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let account = uuid(&account, "the account")?;
        mail_admin::activate_sieve_script(state(context)?, &admin, account, name.as_deref())
            .await
            .map_err(mail_error)?;
        Ok(true)
    }

    /// Stores a message (RFC 5322 as text) in a mailbox of an account – by id or role, the inbox if none (needs
    /// `accounts.manage` and every permission the account holds); returns the email's id.
    async fn import_mail(
        &self,
        context: &Context<'_>,
        account: String,
        message: String,
        mailbox: Option<String>,
    ) -> async_graphql::Result<String> {
        let (_, admin) = admin(context).await?;
        let account = uuid(&account, "the account")?;
        let id = mail_admin::import(state(context)?, &admin, account, mailbox.as_deref(), Bytes::from(message))
            .await
            .map_err(mail_error)?;
        Ok(id.to_string())
    }

    /// Shares the session's account's mail with an account (by address) or a group (`$name`) of its tenant.
    async fn share_my_mail(
        &self,
        context: &Context<'_>,
        grantee: String,
        mailbox: Option<String>,
        rights: String,
    ) -> async_graphql::Result<bool> {
        let (account, tenant) = own(context).await?;
        let mailbox = self::mailbox(mailbox.as_deref())?;
        mail_admin::share_own(state(context)?, account, tenant, &grantee, mailbox, &rights)
            .await
            .map_err(mail_error)?;
        Ok(true)
    }

    /// Stops sharing the session's account's mail with someone.
    async fn unshare_my_mail(
        &self,
        context: &Context<'_>,
        grantee: String,
        mailbox: Option<String>,
    ) -> async_graphql::Result<bool> {
        let (account, tenant) = own(context).await?;
        let mailbox = self::mailbox(mailbox.as_deref())?;
        mail_admin::unshare_own(state(context)?, account, tenant, &grantee, mailbox).await.map_err(mail_error)?;
        Ok(true)
    }
}
