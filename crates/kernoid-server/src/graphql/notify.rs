// SPDX-License-Identifier: AGPL-3.0-or-later
//! Notifications in GraphQL (KPR 0019, 4) – the same checks as the REST routes in `crate::notify`: one's own inbox
//! and preferences with a session or an app token, a tenant's defaults with `tenant.notify.manage`, programs with
//! the bearer token of a service account holding their project's role `notify` (KPR 0003, 9).

use async_graphql::{Context, ErrorExtensions, Json, Object, SimpleObject};
use kernoid_platform::notify::{InboxQuery, Mark, Notify, NotifyError};
use serde_json::Value;
use uuid::Uuid;

use super::{admin::admin, error, instance, token};
use crate::{AppState, notify::Refusal};

/// The bearer token of the request, for programs: a service account's token.
pub(crate) struct ProgramToken(pub Option<String>);

fn notify<'a>(context: &'a Context<'_>) -> async_graphql::Result<&'a Notify> {
    let state = context.data::<AppState>()?;
    match (&state.notify, state.services.notifications) {
        (Some(notify), true) => Ok(notify),
        _ => Err(crate::graphql::service_off("notifications")),
    }
}

fn failure(failure: NotifyError) -> async_graphql::Error {
    let code = match &failure {
        NotifyError::TooMany => "TOO_MANY_ATTEMPTS",
        NotifyError::NotFound => "NOT_FOUND",
        store @ (NotifyError::Database(_) | NotifyError::Queue(_)) => {
            tracing::error!(error = %store, "notifications");
            return async_graphql::Error::new("unavailable").extend_with(|_, e| e.set("code", "UNAVAILABLE"));
        }
        _ => "BAD_REQUEST",
    };
    async_graphql::Error::new(failure.to_string()).extend_with(|_, extensions| extensions.set("code", code))
}

fn refused(refusal: Refusal) -> async_graphql::Error {
    match refusal {
        Refusal::Unauthorized => async_graphql::Error::new("a program's client id and secret")
            .extend_with(|_, e| e.set("code", "UNAUTHENTICATED")),
        Refusal::Forbidden => async_graphql::Error::new("the program may not notify this account")
            .extend_with(|_, e| e.set("code", "FORBIDDEN")),
        Refusal::Notify(notify) => failure(notify),
    }
}

async fn recipient(context: &Context<'_>) -> async_graphql::Result<String> {
    let state = context.data::<AppState>()?;
    crate::notify::account_recipient(state, instance(context)?.id, token(context)?).await.map_err(error)
}

fn setting_of(value: Option<Json<Value>>) -> async_graphql::Result<Option<kernoid_platform::notify::policy::Setting>> {
    value
        .map(|Json(value)| serde_json::from_value(value))
        .transpose()
        .map_err(|e| failure(NotifyError::Invalid(format!("not a setting: {e}"))))
}

/// A page of one's inbox.
#[derive(SimpleObject)]
pub struct NotificationPage {
    /// The notices, newest first, as JMAP's `Notification` objects.
    notices: Vec<Json<Value>>,
    total: i64,
    position: i64,
    state: String,
}

/// A preference or a tenant's default: a program and kind (empty: every one) and what it says.
#[derive(SimpleObject)]
pub struct NotificationPreference {
    program: String,
    kind: String,
    setting: Json<Value>,
}

/// A kind a program declared.
#[derive(SimpleObject)]
pub struct NotificationKind {
    program: String,
    program_name: String,
    spec: Json<Value>,
}

#[derive(Default)]
pub struct NotifyQuery;

#[Object]
impl NotifyQuery {
    /// One's own notices (a session or an app token).
    async fn notifications(
        &self,
        context: &Context<'_>,
        #[graphql(default)] unread: bool,
        #[graphql(default)] archived: bool,
        #[graphql(default)] position: i64,
        #[graphql(default = 50)] limit: i64,
    ) -> async_graphql::Result<NotificationPage> {
        let notify = notify(context)?;
        let recipient = recipient(context).await?;
        let query = InboxQuery {
            unread_only: unread,
            with_archived: archived,
            position: position.max(0),
            limit: limit.clamp(1, 200),
        };
        let page = notify.inbox(&recipient, query).await.map_err(failure)?;
        let notices = notify.get(&recipient, Some(&page.ids)).await.map_err(failure)?;
        let state = notify.state(&recipient).await.map_err(failure)?;
        let ordered = page
            .ids
            .iter()
            .filter_map(|id| notices.iter().find(|notice| notice.id == *id).map(|notice| Json(notice.to_json())))
            .collect();
        Ok(NotificationPage { notices: ordered, total: page.total, position: page.position, state: state.to_string() })
    }

    /// One's own preferences.
    async fn notification_preferences(
        &self,
        context: &Context<'_>,
    ) -> async_graphql::Result<Vec<NotificationPreference>> {
        let notify = notify(context)?;
        let recipient = recipient(context).await?;
        Ok(notify
            .preferences(&recipient)
            .await
            .map_err(failure)?
            .into_iter()
            .map(|p| NotificationPreference {
                program: p.program,
                kind: p.kind,
                setting: Json(serde_json::to_value(p.setting).unwrap_or(Value::Null)),
            })
            .collect())
    }

    /// The kinds programs declared (a session or an app token).
    async fn notification_kinds(&self, context: &Context<'_>) -> async_graphql::Result<Vec<NotificationKind>> {
        let notify = notify(context)?;
        recipient(context).await?;
        Ok(notify
            .kinds(None)
            .await
            .map_err(failure)?
            .into_iter()
            .map(|kind| NotificationKind {
                program: kind.program,
                program_name: kind.program_name,
                spec: Json(serde_json::to_value(kind.spec).unwrap_or(Value::Null)),
            })
            .collect())
    }

    /// The tenant's defaults of notifications (needs `directory.read`).
    async fn tenant_notify_defaults(
        &self,
        context: &Context<'_>,
    ) -> async_graphql::Result<Vec<NotificationPreference>> {
        notify(context)?;
        let (identity, admin) = admin(context).await?;
        Ok(identity
            .admin_notify_defaults(&admin)
            .await
            .map_err(error)?
            .into_iter()
            .map(|d| NotificationPreference { program: d.program, kind: d.kind, setting: Json(d.setting) })
            .collect())
    }
}

#[derive(Default)]
pub struct NotifyMutation;

#[Object]
impl NotifyMutation {
    /// Marks one's notice read or archived; false if there is none.
    async fn mark_notification(
        &self,
        context: &Context<'_>,
        id: String,
        is_read: Option<bool>,
        is_archived: Option<bool>,
    ) -> async_graphql::Result<bool> {
        let notify = notify(context)?;
        let recipient = recipient(context).await?;
        let Ok(id) = Uuid::parse_str(&id) else { return Ok(false) };
        let changed =
            notify.mark(&recipient, &[id], Mark { read: is_read, archived: is_archived }).await.map_err(failure)?;
        Ok(!changed.is_empty())
    }

    /// Removes one's notice; false if there is none.
    async fn destroy_notification(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let notify = notify(context)?;
        let recipient = recipient(context).await?;
        let Ok(id) = Uuid::parse_str(&id) else { return Ok(false) };
        Ok(!notify.destroy(&recipient, &[id]).await.map_err(failure)?.is_empty())
    }

    /// Sets one of one's own preferences; without a setting, removes it.
    async fn set_notification_preference(
        &self,
        context: &Context<'_>,
        program: String,
        kind: String,
        setting: Option<Json<Value>>,
    ) -> async_graphql::Result<bool> {
        let notify = notify(context)?;
        let recipient = recipient(context).await?;
        notify.set_preference(&recipient, &program, &kind, setting_of(setting)?).await.map_err(failure)?;
        Ok(true)
    }

    /// Sets one of the tenant's defaults (needs `tenant.notify.manage`); without a setting, removes it.
    async fn set_tenant_notify_default(
        &self,
        context: &Context<'_>,
        program: String,
        kind: String,
        setting: Option<Json<Value>>,
    ) -> async_graphql::Result<bool> {
        notify(context)?;
        let (identity, admin) = admin(context).await?;
        let setting =
            crate::notify::checked_default(&program, &kind, setting.map(|Json(value)| value)).map_err(error)?;
        identity.admin_set_notify_default(&admin, &program, &kind, setting).await.map_err(error)?;
        Ok(true)
    }

    /// Declares a program's kinds (a service account's token with the program's project role `notify`).
    async fn declare_notification_kinds(
        &self,
        context: &Context<'_>,
        name: Option<String>,
        kinds: Vec<Json<Value>>,
    ) -> async_graphql::Result<bool> {
        notify(context)?;
        let state = context.data::<AppState>()?;
        let token = context.data_opt::<ProgramToken>().and_then(|t| t.0.clone());
        let kinds = kinds.into_iter().map(|Json(kind)| kind).collect();
        crate::notify::program_declare(state, &instance(context)?, token, name, kinds).await.map_err(refused)?;
        Ok(true)
    }

    /// Sends a program's notice (a service account's token, as above); the notice as `POST /v1/notify/notices` takes it. Returns its
    /// id.
    async fn send_notification(&self, context: &Context<'_>, notice: Json<Value>) -> async_graphql::Result<String> {
        notify(context)?;
        let state = context.data::<AppState>()?;
        let token = context.data_opt::<ProgramToken>().and_then(|t| t.0.clone());
        let sent: kernoid_platform::notify::Sent = serde_json::from_value(notice.0)
            .map_err(|e| failure(NotifyError::Invalid(format!("not a notice: {e}"))))?;
        crate::notify::program_send(state, &instance(context)?, token, sent)
            .await
            .map(|id| id.to_string())
            .map_err(refused)
    }
}
