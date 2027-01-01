// SPDX-License-Identifier: AGPL-3.0-or-later
//! Notifications in kernoid (KPR 0019): what `kernoid_platform::notify` asks of the program – who an account is
//! ([`AccountRecipients`]), sealing with the tenant's key ([`TenantSealer`]), mail through the queue of the mail store
//! or the operator's relay ([`KernoidMailer`]) – kernoid's own kinds, and the HTTP API: an account's inbox
//! and preferences (`/v1/account/notifications…`, a session or an app token), programs declaring kinds and sending
//! (`/v1/notify/…`, the bearer token of a service account holding the program's project role `notify`, KPR 0023, 5),
//! a tenant's defaults
//! (`/v1/tenant/notify/defaults`, `tenant.notify.manage`) and one-click unsubscribe (`/notify/unsubscribe/{token}`,
//! RFC 8058).

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use futures_util::future::BoxFuture;
use kernoid_accounts::{
    IdentityError, InstanceInfo,
    notify::NotifyDefault,
    role::{Admin, Permission},
};
use kernoid_platform::notify::{
    MailFailure, Mark, Notify, NotifyError, RecipientInfo,
    policy::{Cadence, Channel, KindSpec, Setting, Urgency},
};
use kernoid_store::{
    MainKeys, PgPool, Purpose, TenantKeys, crypto,
    rewrap::{Again, Place, Sealed},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::{
    AppState, CurrentInstance, Problem,
    admin::{AdminSession, List, PageParams, PageQuery, part, tenant::TenantHeader},
    errors::{Code, Failure},
    sessions::SessionToken,
};

/// kernoid's kind for files added through a link (KPR 0019).
pub const LINK_ARRIVALS: &str = "link.arrivals";
/// kernoid's kind for a password set through a link to the contact address (KPR 0003, 14).
pub const PASSWORD_SET: &str = "account.password_set";
/// kernoid's kind for a webhook whose receiver takes nothing any more (KPR 0024, 3).
pub const WEBHOOK_PAUSED: &str = "webhook.paused";
/// Somebody else changed what the administration allows (KPR 0027, 3).
pub const POLICY_CHANGED: &str = "policy.changed";
/// kernoid's kind for a connected service that needs its administrators (KPR 0023, 9).
pub const SERVICE_STOPPED: &str = "scim_target.stopped";
/// kernoid's kind for an alert of a task with the action `email` (KPR 0004, 15).
pub const TASK_ALERT: &str = "task.alert";

/// What people choose a kind of kernoid's by.
fn title(en: &str, de: &str) -> std::collections::BTreeMap<String, String> {
    [("en".to_owned(), en.to_owned()), ("de".to_owned(), de.to_owned())].into()
}

/// kernoid's own kinds, declared at the start of the process (KPR 0019, Open questions). **OPEN:** shares, invitations
/// to spaces, other security notices and quotas move onto the building block too; so far only the notices of link
/// uploads, of a password set anew, of webhooks, of connected services and of the alerts of tasks have.
pub fn kernoid_kinds() -> Vec<KindSpec> {
    let password_set = KindSpec {
        name: PASSWORD_SET.into(),
        title: title("Your password was set anew", "Ihr Passwort wurde neu gesetzt"),
        channels: [Channel::Push, Channel::Mail].into(),
        delivery: Cadence::Now,
        urgency: Urgency::High,
        may_be_mandatory: false,
        security: true,
        group: [
            ("en".to_owned(), "{n} notices of new passwords".to_owned()),
            ("de".to_owned(), "{n} Hinweise auf neue Passwörter".to_owned()),
        ]
        .into(),
    };
    let link_arrivals = KindSpec {
        name: LINK_ARRIVALS.into(),
        title: title("Files added through a link of yours", "Dateien, die über einen Ihrer Links hinzukamen"),
        channels: [Channel::Push, Channel::Mail].into(),
        delivery: Cadence::Now,
        urgency: Urgency::Normal,
        may_be_mandatory: false,
        security: false,
        group: [
            ("en".to_owned(), "{n} notices of files added through links".to_owned()),
            ("de".to_owned(), "{n} Hinweise auf Dateien, die über Links hinzukamen".to_owned()),
        ]
        .into(),
    };
    let webhook_paused = KindSpec {
        name: WEBHOOK_PAUSED.into(),
        title: title("A webhook gets nothing any more", "Ein Webhook erhält nichts mehr"),
        channels: [Channel::Push, Channel::Mail].into(),
        delivery: Cadence::Now,
        urgency: Urgency::High,
        may_be_mandatory: false,
        security: false,
        group: [
            ("en".to_owned(), "{n} notices of webhooks no longer sent to".to_owned()),
            ("de".to_owned(), "{n} Hinweise auf Webhooks, an die nichts mehr gesendet wird".to_owned()),
        ]
        .into(),
    };
    let policy_changed = KindSpec {
        name: POLICY_CHANGED.into(),
        title: title("Somebody changed a policy you administer", "Jemand hat eine Regel geändert, die Sie verwalten"),
        channels: [Channel::Push, Channel::Mail].into(),
        delivery: Cadence::Now,
        urgency: Urgency::Normal,
        may_be_mandatory: false,
        security: false,
        group: [
            ("en".to_owned(), "{n} notices of changed policies".to_owned()),
            ("de".to_owned(), "{n} Hinweise auf geänderte Regeln".to_owned()),
        ]
        .into(),
    };
    let service_stopped = KindSpec {
        name: SERVICE_STOPPED.into(),
        title: title("A connected service needs you", "Ein angebundener Dienst braucht Sie"),
        channels: [Channel::Push, Channel::Mail].into(),
        delivery: Cadence::Now,
        urgency: Urgency::High,
        may_be_mandatory: false,
        security: false,
        group: [
            ("en".to_owned(), "{n} notices of connected services".to_owned()),
            ("de".to_owned(), "{n} Hinweise auf angebundene Dienste".to_owned()),
        ]
        .into(),
    };
    let task_alert = KindSpec {
        name: TASK_ALERT.into(),
        title: title("Reminders of tasks", "Erinnerungen an Aufgaben"),
        // The alert itself is pushed as such: here is the message that was asked for.
        channels: [Channel::Mail].into(),
        delivery: Cadence::Now,
        urgency: Urgency::High,
        may_be_mandatory: false,
        security: false,
        group: [
            ("en".to_owned(), "{n} reminders of tasks".to_owned()),
            ("de".to_owned(), "{n} Erinnerungen an Aufgaben".to_owned()),
        ]
        .into(),
    };
    vec![link_arrivals, password_set, webhook_paused, policy_changed, service_stopped, task_alert]
}

/// Accounts of kernoid as recipients: the recipient is the account's id.
#[derive(Debug, Clone)]
pub struct AccountRecipients {
    pool: PgPool,
    scheme: &'static str,
    port: Option<u16>,
    /// The installation runs mail: accounts with the service have their mailbox here.
    mail: bool,
}

impl AccountRecipients {
    /// `scheme` and `port` as the installation is reached (`http.public_scheme`, `http.public_port`).
    pub fn new(pool: PgPool, scheme: &'static str, port: Option<u16>) -> Self {
        Self { pool, scheme, port, mail: true }
    }

    /// Of an installation that does not run mail (KPR 0008, 4): nobody has a mailbox here, so emails go to the address
    /// a person confirmed.
    pub fn without_mail(mut self) -> Self {
        self.mail = false;
        self
    }
}

impl kernoid_platform::notify::Recipients for AccountRecipients {
    fn held<'a>(&'a self, recipient: &'a str, notices: &'a [Uuid]) -> BoxFuture<'a, Result<Vec<Uuid>, String>> {
        Box::pin(async move {
            let Ok(account) = Uuid::parse_str(recipient) else { return Ok(Vec::new()) };
            let held = kernoid_store::holds::Held::of(&self.pool, account).await.map_err(|error| error.to_string())?;
            let all = held.all_of(kernoid_platform::notify::holder::KIND);
            Ok(notices.iter().filter(|id| all || held.one_of(&[**id])).copied().collect())
        })
    }

    fn lookup<'a>(&'a self, recipient: &'a str) -> BoxFuture<'a, Result<Option<RecipientInfo>, String>> {
        Box::pin(async move {
            let Ok(account) = Uuid::parse_str(recipient) else { return Ok(None) };
            let row = sqlx::query!(
                r#"SELECT a.tenant_id, a.language AS "own?", t.language AS "tenant_language?",
                          (SELECT domain FROM instance_domains d WHERE d.instance_id = t.instance_id AND d.is_primary)
                            AS "domain?",
                          -- Its mailbox here, if it has mail; else the address it confirmed; else what it is called by.
                          CASE WHEN a.email_verified AND NOT ($2 AND NOT 'mail' = ANY(t.services_off) AND EXISTS (
                                        SELECT 1 FROM account_services s
                                        WHERE s.account_id = a.id AND s.service = 'mail' AND s.state = 'on'))
                               THEN coalesce(a.email, a.primary_address) ELSE a.primary_address END AS "address?"
                   FROM accounts a JOIN tenants t ON t.id = a.tenant_id
                   WHERE a.id = $1 AND a.active AND a.kind = 'person'"#,
                account,
                self.mail,
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|error| error.to_string())?;
            let Some(row) = row else { return Ok(None) };
            let origin = row.domain.map(|domain| match self.port {
                Some(port) => format!("{}://{domain}:{port}", self.scheme),
                None => format!("{}://{domain}", self.scheme),
            });
            let languages = [row.own, row.tenant_language].into_iter().flatten().collect();
            let address = row.address.filter(|address| address.contains('@'));
            Ok(Some(RecipientInfo {
                tenant: Some(row.tenant_id),
                address,
                languages,
                inbox: origin.as_ref().map(|origin| format!("{origin}/app/#/notifications")),
                origin,
            }))
        })
    }
}

/// Seals content with the tenant's key (`kernoid_store::crypto`), bound to the notice; without a tenant, with the main
/// key.
#[derive(Clone)]
pub struct TenantSealer {
    keys: Arc<TenantKeys>,
    main: MainKeys,
}

impl std::fmt::Debug for TenantSealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantSealer").finish_non_exhaustive()
    }
}

impl TenantSealer {
    pub fn new(keys: Arc<TenantKeys>, main: MainKeys) -> Self {
        Self { keys, main }
    }
}

fn sealed_path(notice: Uuid) -> String {
    format!("notify/{notice}")
}

impl kernoid_platform::notify::Sealer for TenantSealer {
    fn seal<'a>(
        &'a self,
        tenant: Option<Uuid>,
        notice: Uuid,
        plain: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            match tenant {
                Some(tenant) => {
                    let (number, key) = self.keys.current(tenant).await.map_err(|error| error.to_string())?;
                    crypto::seal(&key, number, &sealed_path(notice), plain).map_err(|error| error.to_string())
                }
                None => self
                    .main
                    .seal_secret(Purpose::Notice, sealed_path(notice).as_bytes(), plain)
                    .map_err(|error| error.to_string()),
            }
        })
    }

    fn open<'a>(
        &'a self,
        tenant: Option<Uuid>,
        notice: Uuid,
        sealed: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            match tenant {
                Some(tenant) => {
                    let number = crypto::key_number(sealed).map_err(|error| error.to_string())?;
                    let key = self.keys.get(tenant, number).await.map_err(|error| error.to_string())?;
                    crypto::open(&key, &sealed_path(notice), sealed).map_err(|error| error.to_string())
                }
                None => self
                    .main
                    .open_secret(sealed_path(notice).as_bytes(), sealed)
                    .map(|(plain, _)| plain.to_vec())
                    .map_err(|error| error.to_string()),
            }
        })
    }
}

/// kernoid's mail of notices: through the queue of the mail store where kernoid keeps mail, otherwise through the
/// operator's relay (`mail.notification_relay`).
#[derive(Clone, Default)]
pub struct KernoidMailer {
    #[cfg(feature = "data")]
    mail: Option<kernoid_mail::Mail>,
    relay: Option<Arc<kernoid_smtp::client::Relay>>,
}

impl std::fmt::Debug for KernoidMailer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernoidMailer").field("sends", &self.sends()).finish_non_exhaustive()
    }
}

impl KernoidMailer {
    #[cfg(feature = "data")]
    pub fn with_queue(mut self, mail: kernoid_mail::Mail) -> Self {
        self.mail = Some(mail);
        self
    }

    pub fn with_relay(mut self, relay: Arc<kernoid_smtp::client::Relay>) -> Self {
        self.relay = Some(relay);
        self
    }

    /// Whether it can send at all.
    pub fn sends(&self) -> bool {
        #[cfg(feature = "data")]
        let queue = self.mail.is_some();
        #[cfg(not(feature = "data"))]
        let queue = false;
        queue || self.relay.is_some()
    }
}

impl kernoid_platform::notify::Mailer for KernoidMailer {
    fn send<'a>(
        &'a self,
        tenant: Option<Uuid>,
        from: &'a str,
        to: &'a str,
        raw: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), MailFailure>> {
        Box::pin(async move {
            let recipients = [to.to_ascii_lowercase()];
            #[cfg(feature = "data")]
            if let (Some(mail), Some(tenant)) = (&self.mail, tenant) {
                let outgoing = kernoid_mail::Outgoing {
                    tenant,
                    account: None,
                    from,
                    recipients: &recipients,
                    failed: &[],
                    raw: raw.into(),
                    lifetime: jiff::SignedDuration::from_hours(24),
                };
                return mail
                    .enqueue(outgoing)
                    .await
                    .map(|_| ())
                    .map_err(|error| MailFailure { text: error.to_string(), permanent: false });
            }
            #[cfg(not(feature = "data"))]
            let _ = tenant;
            let Some(relay) = &self.relay else {
                return Err(MailFailure { text: "kernoid sends no mail here".into(), permanent: true });
            };
            let hostname = from.rsplit_once('@').map_or("kernoid", |(_, domain)| domain);
            kernoid_smtp::client::submit(relay, hostname, from, &recipients, &raw, Duration::from_secs(30))
                .await
                .map_err(|error| MailFailure { text: error.to_string(), permanent: false })
        })
    }
}

/// `text` cut to at most `max` bytes, at a character's boundary.
pub(crate) fn cut(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max.saturating_sub(3);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push('…');
    }
    text
}

// HTTP

/// The REST routes of the service `notifications`.
pub(crate) fn rest() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(inbox))
        .routes(routes!(mark, destroy))
        .routes(routes!(preferences, set_preference))
        .routes(routes!(declare))
        .routes(routes!(send))
        .routes(routes!(defaults, set_default))
}

pub(crate) fn problem(error: NotifyError) -> Response {
    Failure::from(error).into_response()
}

impl From<NotifyError> for Failure {
    fn from(error: NotifyError) -> Self {
        let code = match &error {
            NotifyError::UnknownKind(_)
            | NotifyError::UnknownRecipient
            | NotifyError::Invalid(_)
            | NotifyError::Held
            | NotifyError::Seal(_) => Code::BadRequest,
            NotifyError::TooMany => Code::TooManyAttempts,
            NotifyError::NotFound => Code::NotFound,
            NotifyError::Mandatory => Code::Forbidden,
            error @ (NotifyError::Database(_) | NotifyError::Queue(_) | NotifyError::Holds(_)) => {
                return Self::internal("notifications", error);
            }
        };
        Self::new(code, error.to_string())
    }
}

#[allow(clippy::result_large_err, reason = "the error is the finished answer, built once on the error path")]
fn notify(state: &AppState) -> Result<&Notify, Response> {
    state
        .notify
        .as_ref()
        .ok_or_else(|| Problem::new(StatusCode::NOT_FOUND).detail("no notifications here").into_response())
}

/// The kinds an account may get notices of: kernoid's and other programs of the installation itself, and those of the
/// projects that are its tenant's or granted to it (KPR 0019, 4) – which programs others run is not its to know.
pub(crate) async fn kinds_for(
    state: &AppState,
    notify: &Notify,
    instance: Uuid,
    token: &str,
) -> Result<Vec<(kernoid_platform::notify::DeclaredKind, BTreeSet<Channel>)>, Failure> {
    let account = state.identity.settings_account(instance, token, true).await?;
    let tenant = account.tenant;
    let mut projects: BTreeSet<Uuid> =
        state.identity.projects(tenant).await?.into_iter().map(|project| project.id).collect();
    projects.extend(state.identity.granted_projects(tenant).await?.into_iter().map(|grant| grant.project));
    let mut kinds = notify.kinds(None).await?;
    // A program that logs in is its project; other names are the installation's own.
    kinds.retain(|kind| Uuid::parse_str(&kind.program).map_or(true, |project| projects.contains(&project)));
    let recipient = account.id.to_string();
    let mut found = Vec::with_capacity(kinds.len());
    for kind in kinds {
        let required = notify.effective(&recipient, &kind.program, &kind.spec.name).await?.required;
        found.push((kind, required));
    }
    Ok(found)
}

/// The account of a session or app token, as a recipient.
pub(crate) async fn account_recipient(state: &AppState, instance: Uuid, token: &str) -> Result<String, IdentityError> {
    state.identity.settings_account(instance, token, true).await.map(|account| account.id.to_string())
}

#[allow(clippy::result_large_err, reason = "the error is the finished answer, built once on the error path")]
async fn recipient(state: &AppState, instance: Uuid, token: &str) -> Result<String, Response> {
    account_recipient(state, instance, token).await.map_err(crate::sessions::problem)
}

/// Why a program's request was refused.
#[derive(Debug)]
pub(crate) enum Refusal {
    /// No client id and secret of a confidential application with a project.
    Unauthorized,
    /// The program may not notify the account.
    Forbidden,
    Notify(NotifyError),
}

impl From<NotifyError> for Refusal {
    fn from(error: NotifyError) -> Self {
        Self::Notify(error)
    }
}

impl Refusal {
    fn response(self) -> Response {
        match self {
            Self::Unauthorized => {
                let mut response = Problem::new(StatusCode::UNAUTHORIZED)
                    .detail("a token of a program's service account")
                    .into_response();
                response
                    .headers_mut()
                    .insert(header::WWW_AUTHENTICATE, "Bearer realm=\"kernoid\"".parse().expect("a header"));
                response
            }
            Self::Forbidden => {
                Problem::new(StatusCode::FORBIDDEN).detail("the program may not notify this account").into_response()
            }
            Self::Notify(error) => problem(error),
        }
    }
}

/// The bearer token of a program's request, asked for before its body is read.
pub(crate) struct ProgramToken(pub(crate) String);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for ProgramToken {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut axum::http::request::Parts, _: &S) -> Result<Self, Response> {
        crate::sessions::bearer(&parts.headers).map(Self).ok_or_else(|| Refusal::Unauthorized.response())
    }
}

/// The program of a request: the project of a service account's token, the account holding its role `notify`
/// (KPR 0023, 5).
async fn program(
    state: &AppState,
    instance: &InstanceInfo,
    token: Option<String>,
) -> Result<kernoid_passport::notify::Sender, Refusal> {
    let token = token.ok_or(Refusal::Unauthorized)?;
    state.oidc.notify_sender(instance, &token).await.map_err(|_| Refusal::Unauthorized)
}

/// Declares a program's kinds – REST and GraphQL alike.
pub(crate) async fn program_declare(
    state: &AppState,
    instance: &InstanceInfo,
    token: Option<String>,
    name: Option<String>,
    kinds: Vec<Value>,
) -> Result<(), Refusal> {
    let notify = state.notify.as_ref().ok_or(Refusal::Notify(NotifyError::NotFound))?;
    let sender = program(state, instance, token).await?;
    let kinds = kinds
        .into_iter()
        .map(serde_json::from_value)
        .collect::<Result<Vec<KindSpec>, _>>()
        .map_err(|error| NotifyError::Invalid(format!("not a kind: {error}")))?;
    let name = name.unwrap_or_else(|| sender.name.clone());
    Ok(notify.declare(&sender.program(), &name, &kinds, false).await?)
}

/// Sends a program's notice – REST and GraphQL alike: links only https on the program's hosts, recipients only
/// accounts of tenants that may use the program.
pub(crate) async fn program_send(
    state: &AppState,
    instance: &InstanceInfo,
    token: Option<String>,
    sent: kernoid_platform::notify::Sent,
) -> Result<Uuid, Refusal> {
    let notify = state.notify.as_ref().ok_or(Refusal::Notify(NotifyError::NotFound))?;
    let sender = program(state, instance, token).await?;
    let notice = sent.into_notice(&sender.program())?;
    if let Some(link) = kernoid_platform::notify::links(&notice.content).into_iter().find(|link| !sender.may_link(link))
    {
        return Err(NotifyError::Invalid(format!("{link} is not https on a host of the program")).into());
    }
    let may = match Uuid::parse_str(&notice.recipient) {
        Ok(account) => state.oidc.may_notify(&sender, account).await.unwrap_or(false),
        Err(_) => false,
    };
    if !may {
        return Err(Refusal::Forbidden);
    }
    Ok(notify.send_now(notice).await?)
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct InboxParams {
    /// Only unread notices.
    #[serde(default)]
    unread: bool,
    /// Archived notices too.
    #[serde(default)]
    archived: bool,
    #[serde(default)]
    position: i64,
    /// At most 200; 50 when left out.
    limit: Option<i64>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct InboxView {
    /// The notices, newest first, as JMAP's `Notification` objects (KPR 0019, 5).
    #[schema(value_type = Vec<Object>)]
    notices: Vec<Value>,
    total: i64,
    position: i64,
    /// The inbox's state, as `Notification/changes` takes it.
    state: String,
}

/// One's own notices (a session or an app token).
#[utoipa::path(get, path = "/v1/account/notifications", tag = "account", params(InboxParams), responses(
    (status = 200, body = InboxView),
    (status = 401, description = "no valid session or app token", body = Problem),
    (status = 403, description = "the app token lacks the scope", body = Problem),
))]
pub(crate) async fn inbox(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
    Query(params): Query<InboxParams>,
) -> Response {
    let notify = match notify(&state) {
        Ok(notify) => notify,
        Err(response) => return response,
    };
    let recipient = match recipient(&state, instance.id, &token).await {
        Ok(recipient) => recipient,
        Err(response) => return response,
    };
    let query = kernoid_platform::notify::InboxQuery {
        unread_only: params.unread,
        with_archived: params.archived,
        position: params.position.max(0),
        limit: params.limit.unwrap_or(50).clamp(1, 200),
    };
    let result = async {
        let page = notify.inbox(&recipient, query).await?;
        let notices = notify.get(&recipient, Some(&page.ids)).await?;
        let by_id: BTreeMap<Uuid, Value> = notices.iter().map(|notice| (notice.id, notice.to_json())).collect();
        let state = notify.state(&recipient).await?;
        Ok::<_, NotifyError>(InboxView {
            notices: page.ids.iter().filter_map(|id| by_id.get(id).cloned()).collect(),
            total: page.total,
            position: page.position,
            state: state.to_string(),
        })
    }
    .await;
    match result {
        Ok(view) => Json(view).into_response(),
        Err(error) => problem(error),
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub(crate) struct MarkChange {
    is_read: Option<bool>,
    is_archived: Option<bool>,
}

/// Marks one's notice read or archived.
#[utoipa::path(put, path = "/v1/account/notifications/{id}", tag = "account",
    params(("id" = String, Path, description = "the notice")), request_body = MarkChange, responses(
    (status = 204),
    (status = 401, description = "no valid session or app token", body = Problem),
    (status = 403, description = "the app token lacks the scope", body = Problem),
    (status = 404, body = Problem),
))]
pub(crate) async fn mark(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
    Path(id): Path<Uuid>,
    Json(change): Json<MarkChange>,
) -> Response {
    let notify = match notify(&state) {
        Ok(notify) => notify,
        Err(response) => return response,
    };
    let recipient = match recipient(&state, instance.id, &token).await {
        Ok(recipient) => recipient,
        Err(response) => return response,
    };
    match notify.mark(&recipient, &[id], Mark { read: change.is_read, archived: change.is_archived }).await {
        Ok(changed) if changed.is_empty() => problem(NotifyError::NotFound),
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => problem(error),
    }
}

/// Removes one's notice.
#[utoipa::path(delete, path = "/v1/account/notifications/{id}", tag = "account",
    params(("id" = String, Path, description = "the notice")), responses(
    (status = 204),
    (status = 401, description = "no valid session or app token", body = Problem),
    (status = 403, description = "the app token lacks the scope", body = Problem),
    (status = 404, body = Problem),
))]
pub(crate) async fn destroy(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
    Path(id): Path<Uuid>,
) -> Response {
    let notify = match notify(&state) {
        Ok(notify) => notify,
        Err(response) => return response,
    };
    let recipient = match recipient(&state, instance.id, &token).await {
        Ok(recipient) => recipient,
        Err(response) => return response,
    };
    match notify.destroy(&recipient, &[id]).await {
        Ok(gone) if gone.is_empty() => problem(NotifyError::NotFound),
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => problem(error),
    }
}

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "NotificationPreference")]
#[serde(deny_unknown_fields)]
pub(crate) struct PreferenceView {
    /// The program (empty: every program).
    program: String,
    /// The kind (empty: every kind of the program).
    kind: String,
    /// What it says (KPR 0019, 1.3): `channels`, `delivery`, `quiet`, `timeZone`; in a tenant's defaults also
    /// `mandatory` and `mailText`. Null removes it.
    #[schema(value_type = Option<Object>)]
    setting: Option<Value>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct KindView {
    program: String,
    program_name: String,
    /// The kind as the program declared it.
    #[schema(value_type = Object)]
    spec: Value,
    /// The channels the tenant requires for it, as it made it mandatory: they stay on.
    required: Vec<String>,
}

/// The channels as settings name them.
pub(crate) fn channel_names(channels: &BTreeSet<Channel>) -> Vec<String> {
    let name = |channel| serde_json::to_value(channel).ok()?.as_str().map(str::to_owned);
    channels.iter().filter_map(name).collect()
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct PreferencesView {
    /// One's own preferences.
    preferences: Vec<PreferenceView>,
    /// The kinds the programs declared that may send to the account, to set them for.
    kinds: Vec<KindView>,
}

pub(crate) fn preference_views(preferences: Vec<kernoid_platform::notify::Preference>) -> Vec<PreferenceView> {
    preferences
        .into_iter()
        .map(|p| PreferenceView { program: p.program, kind: p.kind, setting: serde_json::to_value(p.setting).ok() })
        .collect()
}

fn setting_of(value: Option<Value>) -> Result<Option<Setting>, NotifyError> {
    value
        .map(serde_json::from_value::<Setting>)
        .transpose()
        .map_err(|error| NotifyError::Invalid(format!("not a setting: {error}")))
}

/// One's own preferences, and the kinds there are.
#[utoipa::path(get, path = "/v1/account/notification-preferences", tag = "account", responses(
    (status = 200, body = PreferencesView),
    (status = 401, description = "no valid session or app token", body = Problem),
    (status = 403, description = "the app token lacks the scope", body = Problem),
))]
pub(crate) async fn preferences(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
) -> Response {
    let notify = match notify(&state) {
        Ok(notify) => notify,
        Err(response) => return response,
    };
    let recipient = match recipient(&state, instance.id, &token).await {
        Ok(recipient) => recipient,
        Err(response) => return response,
    };
    let result = async {
        let preferences = preference_views(notify.preferences(&recipient).await?);
        let kinds = kinds_for(&state, notify, instance.id, &token)
            .await?
            .into_iter()
            .map(|(kind, required)| KindView {
                program: kind.program,
                program_name: kind.program_name,
                spec: serde_json::to_value(kind.spec).unwrap_or(Value::Null),
                required: channel_names(&required),
            })
            .collect();
        Ok::<_, Failure>(PreferencesView { preferences, kinds })
    }
    .await;
    match result {
        Ok(view) => Json(view).into_response(),
        Err(failure) => failure.into_response(),
    }
}

/// Sets one of one's own preferences; a null setting removes it. One that leaves out a channel the tenant requires for
/// the kind is refused (`403`).
#[utoipa::path(put, path = "/v1/account/notification-preferences", tag = "account", request_body = PreferenceView,
    responses(
        (status = 204),
        (status = 400, body = Problem),
        (status = 401, description = "no valid session or app token", body = Problem),
        (status = 403, description = "the tenant made the kind mandatory, or the app token lacks the scope", body = Problem),
))]
pub(crate) async fn set_preference(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
    Json(body): Json<PreferenceView>,
) -> Response {
    let notify = match notify(&state) {
        Ok(notify) => notify,
        Err(response) => return response,
    };
    let recipient = match recipient(&state, instance.id, &token).await {
        Ok(recipient) => recipient,
        Err(response) => return response,
    };
    let result = async {
        let setting = setting_of(body.setting)?;
        notify.set_preference(&recipient, &body.program, &body.kind, setting).await
    }
    .await;
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => problem(error),
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeclareBody {
    /// The program's name, as mail and the settings show it; the project's when left out.
    name: Option<String>,
    /// The kinds (KPR 0019, 1.1): `name`, `title`, `channels`, `delivery`, `urgency`,
    /// `mayBeMandatory`, `group`; `title` and `group` are texts by language, at least `en`.
    #[schema(value_type = Vec<Object>)]
    kinds: Vec<Value>,
}

/// Declares the kinds of a program's notices (a service account's token with the project role `notify`). Declaring again
/// replaces what changed; a program's kinds are never security kinds.
#[utoipa::path(post, path = "/v1/notify/kinds", tag = "notify", security(("bearer" = [])), request_body = DeclareBody, responses(
    (status = 204),
    (status = 400, body = Problem),
    (status = 401, body = Problem),
))]
pub(crate) async fn declare(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    ProgramToken(token): ProgramToken,
    Json(body): Json<DeclareBody>,
) -> Response {
    match program_declare(&state, &instance, Some(token), body.name, body.kinds).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(refusal) => refusal.response(),
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct SentView {
    id: String,
}

/// Sends a notice to an account of a tenant that may use the program (its own, or one that granted the project). Its
/// links must be https on the hosts of the project's applications.
#[utoipa::path(post, path = "/v1/notify/notices", tag = "notify", security(("bearer" = [])),
    request_body(content = Object, description = "`recipient` (the account's id), `kind`, `subject` (`type:id`), \
        `urgency`, `texts` by language with `title`, `text`, `actions` – or `sealed` with `form` and base64url \
        `bytes` –, `link`, `expires`"),
    responses(
        (status = 201, body = SentView),
        (status = 400, body = Problem),
        (status = 401, body = Problem),
        (status = 403, body = Problem),
        (status = 429, body = Problem),
))]
pub(crate) async fn send(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    ProgramToken(token): ProgramToken,
    Json(body): Json<kernoid_platform::notify::Sent>,
) -> Response {
    match program_send(&state, &instance, Some(token), body).await {
        Ok(id) => (StatusCode::CREATED, Json(SentView { id: id.to_string() })).into_response(),
        Err(refusal) => refusal.response(),
    }
}

/// The tenant's defaults of notifications (needs `directory.read`).
#[utoipa::path(get, path = "/v1/tenant/notify/defaults", tag = "tenant", params(TenantHeader, PageParams),
    responses((status = 200, body = List<PreferenceView>), (status = 403, body = Problem)))]
pub(crate) async fn defaults(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part::<PreferenceView, _>(&page, state.identity.admin_notify_defaults(&admin).await, PreferenceView::key)
}

impl PreferenceView {
    pub(crate) fn key(&self) -> String {
        format!("{}/{}", self.program, self.kind)
    }
}

impl From<NotifyDefault> for PreferenceView {
    fn from(default: NotifyDefault) -> Self {
        Self { program: default.program, kind: default.kind, setting: Some(default.setting) }
    }
}

/// Checks a tenant's default before it becomes an event: what `kernoid_platform::notify` reads back, and can hold.
pub(crate) async fn checked_default(
    notify: &Notify,
    admin: &Admin,
    program: &str,
    kind: &str,
    setting: Option<Value>,
) -> Result<Option<Value>, Failure> {
    admin.require(Permission::NotifyManage)?;
    let parsed = setting_of(setting)?;
    notify.check_tenant_default(program, kind, parsed.as_ref()).await?;
    Ok(parsed.map(|setting| serde_json::to_value(setting).unwrap_or(Value::Null)))
}

/// Sets one of the tenant's defaults – mandatory kinds and whether mail shows texts too (needs
/// `tenant.notify.manage`); a null setting removes it. `mandatory` is refused where no kind it is for allows it.
#[utoipa::path(put, path = "/v1/tenant/notify/defaults", tag = "tenant", params(TenantHeader),
    request_body = PreferenceView,
    responses((status = 204), (status = 400, body = Problem), (status = 403, body = Problem)))]
pub(crate) async fn set_default(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<PreferenceView>,
) -> Response {
    let notify = match notify(&state) {
        Ok(notify) => notify,
        Err(response) => return response,
    };
    let result = async {
        let setting = checked_default(notify, &admin, &body.program, &body.kind, body.setting).await?;
        state.identity.admin_set_notify_default(&admin, &body.program, &body.kind, setting).await?;
        Ok::<_, Failure>(())
    }
    .await;
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(failure) => failure.into_response(),
    }
}

/// A page of one sentence, under the name of whose mail it was.
fn small_page(state: &AppState, body: &str) -> Html<String> {
    let name = state.brand.as_ref().map_or("kernoid".to_owned(), |brand| crate::brand::escape(brand.name()));
    Html(format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{name}</title></head><body>{body}</body></html>"
    ))
}

/// The page a mail's unsubscribe link opens: a button, so that a link checker that follows links changes nothing.
pub(crate) async fn unsubscribe_page(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    let token = html_escape(&token);
    small_page(
        &state,
        &format!(
            "<form method=\"post\" action=\"/notify/unsubscribe/{token}\">\
         <p>No more mail of this kind? / Keine Mails dieser Art mehr?</p>\
         <button type=\"submit\">Unsubscribe / Abbestellen</button></form>"
        ),
    )
    .into_response()
}

/// One-click unsubscribe (RFC 8058): the mail client's POST, or the page's button.
pub(crate) async fn unsubscribe(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    let notify = match notify(&state) {
        Ok(notify) => notify,
        Err(response) => return response,
    };
    match notify.unsubscribe(&token).await {
        Ok(true) => {
            small_page(&state, "<p>Done: no more mail of this kind. / Erledigt: keine Mails dieser Art mehr.</p>")
                .into_response()
        }
        Ok(false) => problem(NotifyError::NotFound),
        // Made mandatory since the mail was sent.
        Err(NotifyError::Mandatory) => (
            StatusCode::FORBIDDEN,
            small_page(
                &state,
                "<p>Nothing changed: your organisation requires mail of this kind. / Nichts geändert: Deine \
                 Organisation schreibt Mails dieser Art vor.</p>",
            ),
        )
            .into_response(),
        Err(error) => problem(error),
    }
}

fn html_escape(text: &str) -> String {
    text.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')).collect()
}

/// Notices to somebody without a tenant – those of tenants are under their keys, and what a device sealed is as it came, as something the main key seals.
pub fn under_main_key(pool: &PgPool) -> Place {
    Place::rows(
        pool,
        Purpose::Notice,
        |pool| async move {
            let rows =
                sqlx::query!("SELECT id, content FROM notify_notices WHERE tenant_id IS NULL AND sealed IS NULL")
                    .fetch_all(&pool)
                    .await?;
            Ok(rows
                .into_iter()
                .map(|row| Sealed { key: row.id, context: sealed_path(row.id).into_bytes(), sealed: row.content })
                .collect())
        },
        |pool, again: Again<Uuid>| async move {
            Ok(sqlx::query!(
                "UPDATE notify_notices SET content = $2 WHERE id = $1 AND content = $3",
                again.key,
                again.new,
                again.old
            )
            .execute(&pool)
            .await?
            .rows_affected())
        },
    )
}
