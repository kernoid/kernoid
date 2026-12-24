// SPDX-License-Identifier: AGPL-3.0-or-later
//! Limits in kernoid's server (KPR 0021): what callers without a login ask for, per client address, and add through a
//! link – and the tenants' own limits of sending, for administrators. The operations are here once; the routes below
//! and `crate::graphql::limits` only translate.

use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Json,
    body::{Body, HttpBody as _},
    extract::{Path, Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use http_body_util::Limited;
use jiff::Timestamp;
use kernoid_accounts::{
    AtMember, Identity, IdentityError,
    limits::{LimitDefaults, LimitScope, MAIL_REFUSED, MAIL_SENT},
    page::{Page, Paged},
    role::{Admin, Permission},
    version::Versioned,
};
use kernoid_crypt::secret;
use kernoid_platform::limits::{Block, Count, Fails, LimitError, Limits, Meter, address_scope, calc::Rate};
use serde::{Deserialize, Serialize};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::{
    AppState, Problem,
    admin::{
        AdminSession, IfMatch, IfMatchHeader, List, PageParams, PageQuery, id, listed, no_content, part, show,
        tenant::TenantHeader,
    },
    cookie,
    errors::{Answer, Code, Failure},
    forwarded::Client,
    graphql::DateTime,
    instance,
};

const SENT: Meter = Meter { name: MAIL_SENT, window: 86_400, fails: Fails::Closed };
const REFUSED: Meter = Meter { name: MAIL_REFUSED, window: 3600, fails: Fails::Open };
/// Files added through one link, per hour.
#[cfg(feature = "data")]
const LINK_UPLOADS: Meter = Meter { name: "link.uploads", window: 3600, fails: Fails::Closed };
/// Requests without a login, per client address.
const ANONYMOUS: &str = "requests.anonymous";
/// Addresses a process remembers as refused.
const REMEMBERED: usize = 10_000;
/// How long credentials count as a login on routes that do not ask, and at an address that is refused.
const RECOGNISED: Duration = Duration::from_secs(10 * 60);

/// The limits of an installation: its defaults, and where they are counted. Cheap to clone.
#[derive(Debug, Clone)]
pub struct InstallationLimits {
    pub limits: Limits,
    pub defaults: LimitDefaults,
    #[cfg(feature = "data")]
    link_uploads: Option<u64>,
    anonymous: Option<Rate>,
    /// Addresses refused a moment ago, and when their next token is there: a flood is not worth a question each.
    refused: Arc<Mutex<HashMap<String, Instant>>>,
    /// Hashes of credentials that were a login a moment ago, and until when that is believed.
    recognised: Arc<Mutex<HashMap<[u8; 32], Instant>>>,
}

impl InstallationLimits {
    pub fn new(db: sqlx::PgPool, config: &kernoid_config::Limits) -> Self {
        let bound = |most: u64| (most > 0).then_some(most);
        let rate = Rate { burst: config.anonymous_burst, per_second: config.anonymous_per_second };
        Self {
            limits: Limits::new(db),
            defaults: LimitDefaults {
                mail_per_account: bound(config.mail_per_account),
                mail_per_tenant: bound(config.mail_per_tenant),
                refused_recipients: bound(config.refused_recipients),
            },
            #[cfg(feature = "data")]
            link_uploads: bound(config.link_uploads),
            anonymous: (rate.burst > 0 && rate.per_second > 0).then_some(rate),
            refused: Arc::default(),
            recognised: Arc::default(),
        }
    }

    /// The limits of sending, for the mail store.
    #[cfg(feature = "data")]
    pub fn sending(&self) -> kernoid_mail::sending::Sending {
        kernoid_mail::sending::Sending {
            limits: self.limits.clone(),
            per_account: self.defaults.mail_per_account,
            per_tenant: self.defaults.mail_per_tenant,
            refused: self.defaults.refused_recipients,
        }
    }

    /// Counts a file added through a link, before it is.
    #[cfg(feature = "data")]
    pub(crate) async fn link_upload(&self, link: Uuid) -> Answer<()> {
        let count = Count::new(format!("link:{link}"), self.link_uploads);
        Ok(self.limits.take(&LINK_UPLOADS, 1, &[count]).await?)
    }

    /// The refusal of an address that was refused a moment ago.
    fn refused(&self, address: IpAddr) -> Option<Failure> {
        let until = self.refused.lock().expect("no panic while locked").get(&address_scope(address)).copied()?;
        let wait = until.checked_duration_since(Instant::now())?;
        let mut failure = Failure::new(Code::TooManyAttempts, "too many requests, try again later");
        failure.retry_after = Some(wait.as_secs() + 1);
        Some(failure)
    }

    fn recognised(&self, credentials: &[u8; 32]) -> bool {
        let recognised = self.recognised.lock().expect("no panic while locked");
        recognised.get(credentials).is_some_and(|until| *until > Instant::now())
    }

    fn recognise(&self, credentials: [u8; 32]) {
        let now = Instant::now();
        let mut recognised = self.recognised.lock().expect("no panic while locked");
        if recognised.len() >= REMEMBERED && !recognised.contains_key(&credentials) {
            recognised.retain(|_, until| *until > now);
        }
        if recognised.len() < REMEMBERED || recognised.contains_key(&credentials) {
            recognised.insert(credentials, now + RECOGNISED);
        }
    }

    /// Takes a token of a client address.
    async fn anonymous(&self, address: IpAddr) -> Answer<()> {
        // Without a known peer (a program's own listener) everyone would be the same.
        let Some(rate) = self.anonymous.filter(|_| !address.is_unspecified()) else { return Ok(()) };
        let scope = address_scope(address);
        let now = Instant::now();
        if let Some(refused) = self.refused(address) {
            return Err(refused);
        }
        match self.limits.take_tokens(ANONYMOUS, Fails::Open, 1, &scope, rate).await {
            Err(LimitError::Refused(refusal)) => {
                let wait = refusal.retry_after.and_then(|wait| Duration::try_from(wait).ok()).unwrap_or_default();
                let mut refused = self.refused.lock().expect("no panic while locked");
                if refused.len() >= REMEMBERED {
                    refused.retain(|_, until| *until > now);
                }
                if refused.len() < REMEMBERED {
                    refused.insert(scope, now + wait);
                }
                Err(LimitError::Refused(refusal).into())
            }
            other => Ok(other?),
        }
    }
}

/// What costs nothing to serve, or must always answer.
fn free(method: &Method, path: &str) -> bool {
    let under = |prefix: &str| path.strip_prefix(prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    *method == Method::OPTIONS
        || matches!(path, "/" | "/healthz" | "/readyz" | "/version" | "/openapi.json")
        || under("/login")
        || under("/app")
}

/// What a request logs in with: its `Authorization`, else the session cookie.
enum Credentials {
    Bearer(String),
    Other(Vec<u8>),
}

impl Credentials {
    fn of(headers: &HeaderMap, secure: bool) -> Option<Self> {
        let Some(given) = headers.get(header::AUTHORIZATION) else {
            return cookie::from_cookie(headers, secure).map(Self::Bearer);
        };
        let bearer = given
            .to_str()
            .ok()
            .and_then(|given| given.split_once(' '))
            .filter(|(scheme, token)| scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty());
        Some(match bearer {
            Some((_, token)) => Self::Bearer(token.trim().to_owned()),
            None => Self::Other(given.as_bytes().to_vec()),
        })
    }

    fn hash(&self) -> [u8; 32] {
        match self {
            Self::Bearer(token) => secret::lookup_hash(token),
            Self::Other(given) => secret::lookup_hash(given),
        }
    }

    /// Whether they are a session or a token that holds at the instance of the request: for routes that do not ask. What
    /// takes a password's check is not tried here.
    async fn hold(&self, state: &AppState, client: &Client) -> bool {
        let Self::Bearer(token) = self else { return false };
        let Ok(Some(instance)) = instance::of_request(&state.identity, Some(client)).await else { return false };
        if token.starts_with("ks1.") {
            return state.identity.session(instance.id, token).await.is_ok();
        }
        state.identity.app_token_login(token).await.is_ok_and(|login| login.account.instance == instance.id)
            || state.identity.admin_token(instance.id, token).await.is_ok_and(|token| token.is_some())
            || state.oidc.verify_service_token(&instance, token).await.is_ok()
    }
}

/// The relay's requests are signed, each anew, and it checks them itself (KPR 0012, 4): what it took was a login. Two
/// routes take records from those who are not in the space yet, whatever they say of themselves.
fn relay_took(method: &Method, path: &str, status: StatusCode) -> Option<bool> {
    path.strip_prefix("/relay/")?;
    let open = *method == Method::POST && (path.ends_with("/requests") || path.ends_with("/roster"));
    let refused = matches!(status.as_u16(), 400 | 401 | 403 | 404);
    Some(!open && !refused)
}

/// Bounds the requests of a client address that come without a login: those without credentials before they are served,
/// and those whose credentials were not recognised as a login after – whatever they were answered, since not every route
/// asks who it is. What people who are logged in ask for is not counted, whoever shares their address.
pub(crate) async fn anonymous(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let client = request.extensions().get::<Client>().cloned();
    let (Some(limits), Some(client)) = (state.limits.as_ref(), client) else { return next.run(request).await };
    let (method, path) = (request.method().clone(), request.uri().path().to_owned());
    if free(&method, &path) {
        return next.run(request).await;
    }
    let address = client.address;
    let Some(credentials) = Credentials::of(request.headers(), cookie::secure(&state)) else {
        return match limits.anonymous(address).await {
            Ok(()) => next.run(request).await,
            Err(refused) => refused.into_response(),
        };
    };
    let hash = credentials.hash();
    // An address that is refused is served what comes with a login only. The relay's are each new: it has to look.
    if let Some(refused) = limits.refused(address)
        && relay_took(&method, &path, StatusCode::OK) != Some(true)
        && !limits.recognised(&hash)
        && !credentials.hold(&state, &client).await
    {
        return refused.into_response();
    }
    let (response, recognised) = kernoid_accounts::recognised::watched(next.run(request)).await;
    let status = response.status();
    if recognised {
        limits.recognise(hash);
        return response;
    }
    let login = match relay_took(&method, &path, status) {
        Some(took) => took,
        None => {
            status != StatusCode::UNAUTHORIZED && (limits.recognised(&hash) || credentials.hold(&state, &client).await)
        }
    };
    if login {
        return response;
    }
    match limits.anonymous(address).await {
        // What was done is answered: only an answer that says nothing gives way.
        Err(refused) if status == StatusCode::UNAUTHORIZED => refused.into_response(),
        _ => response,
    }
}

/// The bounds of every other request, for a transfer to a program's own route ([`crate::router_with`]) that comes
/// without credentials. With some – valid or not – the route's handler sees to it that they are before it reads.
pub(crate) async fn unknown_transfers(request: Request, next: Next) -> Response {
    if request.headers().contains_key(header::AUTHORIZATION) || cookie::any(request.headers()) {
        return next.run(request).await;
    }
    let bounded = |request: Request| request.map(|body| Body::new(Limited::new(body, crate::BODY_LIMIT)));
    if request.body().size_hint().lower() > crate::BODY_LIMIT as u64 {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    match tokio::time::timeout(crate::REQUEST_TIMEOUT, next.run(bounded(request))).await {
        Ok(response) => response,
        Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
    }
}

// --- the tenants' limits --------------------------------------------------------------------------------------------

/// A limit of the tenant, and how it stands.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "Limit")]
pub(crate) struct LimitView {
    /// `mail.sent` – recipients per day – or `mail.recipients_refused` – recipients refused for good per hour, after
    /// which the account's sending is blocked for a while.
    meter: String,
    /// `tenant` as a whole, `accounts` – each account without a limit of its own –, or an account's id.
    scope: String,
    /// null: no limit.
    most: Option<u64>,
    /// `default` – of the installation or, for an account, of the tenant's accounts –, `tenant` or `installation`: who
    /// set it.
    set_by: String,
    /// How much was counted in the running day or hour; null for `accounts`.
    count: Option<u64>,
    /// When the count starts again.
    resets: Option<DateTime>,
}

impl LimitView {
    pub(crate) fn key(&self) -> String {
        // The tenant first, then its accounts.
        let order = match self.scope.as_str() {
            "tenant" => 0,
            "accounts" => 1,
            _ => 2,
        };
        format!("{order} {} {}", self.scope, self.meter)
    }
}

/// What a limit is set to: one of the two.
#[derive(Debug, Deserialize, utoipa::ToSchema, async_graphql::InputObject)]
#[graphql(name = "NewLimit")]
#[serde(deny_unknown_fields)]
pub(crate) struct NewLimit {
    /// At most this much.
    most: Option<u64>,
    /// No limit.
    #[serde(default)]
    #[graphql(default)]
    unlimited: bool,
}

impl NewLimit {
    fn most(&self) -> Result<Option<u64>, IdentityError> {
        match (self.most, self.unlimited) {
            (Some(most), false) => Ok(Some(most)),
            (None, true) => Ok(None),
            (_, unlimited) => {
                let member = if unlimited { "unlimited" } else { "most" };
                Err(IdentityError::Refused("a limit is either `most` or `unlimited`".into()).at(member))
            }
        }
    }
}

/// An account that may not send.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "SendingBlock")]
pub(crate) struct SendingBlockView {
    account: String,
    /// null: until it is lifted.
    until: Option<DateTime>,
    /// `administrator`, or the meter of the limit it crossed.
    reason: String,
    since: DateTime,
}

impl From<Block> for SendingBlockView {
    fn from(block: Block) -> Self {
        Self {
            account: block.scope.trim_start_matches("account:").to_owned(),
            until: block.until.map(Into::into),
            reason: block.reason,
            since: block.set_at.into(),
        }
    }
}

impl SendingBlockView {
    pub(crate) fn key(&self) -> String {
        self.account.clone()
    }
}

#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewSendingBlock {
    /// When it ends by itself (RFC 3339); without it, when it is lifted.
    until: Option<String>,
}

fn of(state: &AppState) -> Answer<&InstallationLimits> {
    state.limits.as_ref().ok_or_else(|| Failure::new(Code::ServiceOff, "this installation has no limits"))
}

fn meter(name: &str) -> Answer<Meter> {
    match name {
        MAIL_SENT => Ok(SENT),
        MAIL_REFUSED => Ok(REFUSED),
        _ => Err(IdentityError::NotFound("the meter").into()),
    }
}

/// How a tenant's limits stand: its own, and those of the accounts that have one.
pub async fn standing(
    identity: &Identity,
    limits: &InstallationLimits,
    tenant: Uuid,
) -> Result<Vec<Standing>, StandingError> {
    let set = identity.limits_set(tenant).await?;
    let mut scopes = vec![
        (MAIL_SENT.to_owned(), LimitScope::Tenant),
        (MAIL_SENT.to_owned(), LimitScope::Accounts),
        (MAIL_REFUSED.to_owned(), LimitScope::Accounts),
    ];
    scopes.extend(set.keys().filter(|(_, scope)| matches!(scope, LimitScope::Account(_))).cloned());
    let mut standing = Vec::with_capacity(scopes.len());
    for (name, scope) in scopes {
        standing.push(stands(limits, &set, tenant, &name, scope).await?);
    }
    Ok(standing)
}

/// How one limit stands.
#[derive(Debug)]
pub struct Standing {
    pub meter: String,
    pub scope: LimitScope,
    pub most: Option<u64>,
    pub set_by: &'static str,
    pub usage: Option<kernoid_platform::limits::Usage>,
}

#[derive(Debug, thiserror::Error)]
pub enum StandingError {
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Limits(#[from] LimitError),
}

impl From<StandingError> for Failure {
    fn from(error: StandingError) -> Self {
        match error {
            StandingError::Identity(error) => error.into(),
            StandingError::Limits(error) => error.into(),
        }
    }
}

async fn stands(
    limits: &InstallationLimits,
    set: &BTreeMap<(String, LimitScope), (Option<u64>, bool)>,
    tenant: Uuid,
    name: &str,
    scope: LimitScope,
) -> Result<Standing, StandingError> {
    let default = limits.defaults.of(name, scope)?;
    let own = set.get(&(name.to_owned(), scope)).copied();
    let wider = match scope {
        LimitScope::Account(_) => set.get(&(name.to_owned(), LimitScope::Accounts)).map(|(most, _)| *most),
        _ => None,
    };
    let set_by = match own {
        Some((_, true)) => "installation",
        Some((_, false)) => "tenant",
        None => "default",
    };
    let usage = match scope {
        LimitScope::Accounts => None,
        _ => {
            let meter = if name == MAIL_SENT { SENT } else { REFUSED };
            Some(limits.limits.usage(&meter, &Count::new(scope.key(tenant), default)).await?)
        }
    };
    let most = own.map(|(most, _)| most).or(wider).unwrap_or(default);
    Ok(Standing { meter: name.to_owned(), scope, most, set_by, usage })
}

impl From<Standing> for LimitView {
    fn from(standing: Standing) -> Self {
        Self {
            meter: standing.meter,
            scope: standing.scope.to_string(),
            most: standing.most,
            set_by: standing.set_by.into(),
            count: standing.usage.as_ref().map(|usage| usage.count),
            resets: standing.usage.map(|usage| usage.resets.into()),
        }
    }
}

pub(crate) async fn list(state: &AppState, admin: &Admin) -> Answer<Vec<LimitView>> {
    admin.require(Permission::DirectoryRead)?;
    let standing = standing(&state.identity, of(state)?, admin.tenant()).await?;
    let mut list: Vec<LimitView> = standing.into_iter().map(Into::into).collect();
    list.sort_by_key(LimitView::key);
    Ok(list)
}

/// A limit as a request names it; `needs` comes before the name.
fn named(state: &AppState, admin: &Admin, needs: Permission, name: &str, scope: &str) -> Answer<LimitScope> {
    admin.require(needs)?;
    meter(name)?;
    let scope: LimitScope = scope.parse::<LimitScope>().at("scope")?;
    of(state)?.defaults.of(name, scope).at("scope")?;
    Ok(scope)
}

async fn stands_now(state: &AppState, admin: &Admin, name: &str, scope: LimitScope) -> Answer<LimitView> {
    let set = state.identity.limits_set(admin.tenant()).await?;
    Ok(stands(of(state)?, &set, admin.tenant(), name, scope).await?.into())
}

pub(crate) async fn one(state: &AppState, admin: &Admin, name: &str, scope: &str) -> Answer<LimitView> {
    let scope = named(state, admin, Permission::DirectoryRead, name, scope)?;
    if let LimitScope::Account(account) = scope {
        state.identity.admin_account(admin, account).await?;
    }
    stands_now(state, admin, name, scope).await
}

pub(crate) async fn set(state: &AppState, admin: &Admin, name: &str, scope: &str, new: &NewLimit) -> Answer<LimitView> {
    let scope = named(state, admin, Permission::PoliciesManage, name, scope)?;
    let most = new.most()?;
    state.identity.admin_set_limit(admin, name, scope, Some(most), of(state)?.defaults).await?;
    // Whoever may set it may see it.
    stands_now(state, admin, name, scope).await
}

/// Removes a limit; what then holds.
pub(crate) async fn remove(state: &AppState, admin: &Admin, name: &str, scope: &str) -> Answer<LimitView> {
    let scope = named(state, admin, Permission::PoliciesManage, name, scope)?;
    if !state.identity.limits_set(admin.tenant()).await?.contains_key(&(name.to_owned(), scope)) {
        return Err(IdentityError::NotFound("the limit").into());
    }
    state.identity.admin_set_limit(admin, name, scope, None, of(state)?.defaults).await?;
    stands_now(state, admin, name, scope).await
}

pub(crate) async fn blocks(state: &AppState, admin: &Admin, page: &Page) -> Answer<Paged<SendingBlockView>> {
    admin.require(Permission::DirectoryRead)?;
    // Accounts' scopes lie together, in the order of the accounts' ids.
    const ACCOUNT: &str = "account:";
    let after = page.after_id()?.map_or_else(|| ACCOUNT.to_owned(), |account| format!("{ACCOUNT}{account}"));
    let within = LimitScope::Tenant.key(admin.tenant());
    let rows = u32::try_from(page.rows()).unwrap_or(u32::MAX);
    let mut found = of(state)?.limits.blocks(&within, Some((MAIL_SENT, &after)), rows).await?;
    found.retain(|block| block.meter == MAIL_SENT && block.scope.starts_with(ACCOUNT));
    Ok(page.of(found.into_iter().map(Into::into).collect(), SendingBlockView::key))
}

/// The block of an account of the tenant administered, if there is one.
async fn block_of(state: &AppState, admin: &Admin, account: Uuid) -> Answer<SendingBlockView> {
    let scope = LimitScope::Account(account).key(admin.tenant());
    let block = of(state)?.limits.block(MAIL_SENT, &scope).await?;
    Ok(block.ok_or(IdentityError::NotFound("the block"))?.into())
}

pub(crate) async fn sending_block(state: &AppState, admin: &Admin, account: &str) -> Answer<SendingBlockView> {
    admin.require(Permission::DirectoryRead)?;
    let account = id(account, "the account")?;
    state.identity.admin_account(admin, account).await?;
    block_of(state, admin, account).await
}

pub(crate) async fn block(
    state: &AppState,
    admin: &Admin,
    account: &str,
    until: Option<&str>,
) -> Answer<SendingBlockView> {
    admin.require(Permission::AccountsManage)?;
    of(state)?;
    let account = id(account, "the account")?;
    let until = until.map(str::parse::<Timestamp>).transpose();
    let until = until.map_err(|_| IdentityError::Refused("the end is a time in RFC 3339".into()).at("until"))?;
    state.identity.admin_block_sending(admin, account, until).await?;
    block_of(state, admin, account).await
}

pub(crate) async fn unblock(state: &AppState, admin: &Admin, account: &str) -> Answer<()> {
    admin.require(Permission::AccountsManage)?;
    of(state)?;
    let account = id(account, "the account")?;
    state.identity.weaker_account(admin, account).await?;
    block_of(state, admin, account).await?;
    Ok(state.identity.admin_unblock_sending(admin, account).await?)
}

// --- REST -----------------------------------------------------------------------------------------------------------

pub(crate) fn rest() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_limits))
        .routes(routes!(get_limit, put_limit, remove_limit))
        .routes(routes!(list_blocks))
        .routes(routes!(get_block, put_block, remove_block))
}

/// The tenant's limits and how they stand: of the tenant, of each account, and of accounts with one of their own
/// (needs `directory.read`).
#[utoipa::path(get, path = "/v1/limits", tag = "limits", params(TenantHeader, PageParams),
    responses((status = 200, body = List<LimitView>), (status = 403, body = Problem)))]
pub(crate) async fn list_limits(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part(&page, list(&state, &admin).await, LimitView::key)
}

/// One limit and how it stands, for `tenant`, `accounts` or any account's id (needs `directory.read`).
#[utoipa::path(get, path = "/v1/limits/{meter}/{scope}", tag = "limits", params(TenantHeader),
    responses((status = 200, body = LimitView), (status = 400, body = Problem), (status = 403, body = Problem),
        (status = 404, body = Problem)))]
pub(crate) async fn get_limit(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((meter, scope)): Path<(String, String)>,
) -> Answer<Response> {
    let thing =
        Versioned::limit(admin.tenant(), &meter, named(&state, &admin, Permission::DirectoryRead, &meter, &scope)?);
    show::<LimitView, _, _>(&state, &admin, thing, StatusCode::OK, one(&state, &admin, &meter, &scope)).await
}

/// Sets a limit (needs `policies.manage`; `tenants.manage` to allow more than the next wider limit does, or to change
/// one the installation set).
#[utoipa::path(put, path = "/v1/limits/{meter}/{scope}", tag = "limits", params(TenantHeader, IfMatchHeader),
    request_body = NewLimit,
    responses((status = 200, body = LimitView), (status = 400, body = Problem), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn put_limit(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path((meter, scope)): Path<(String, String)>,
    Json(body): Json<NewLimit>,
) -> Answer<Response> {
    let named = named(&state, &admin, Permission::PoliciesManage, &meter, &scope)?;
    let thing = Versioned::limit(admin.tenant(), &meter, named);
    set(&known.on(&state, &admin, thing.clone()), &admin, &meter, &scope, &body).await?;
    let now = stands_now(&state, &admin, &meter, named);
    show::<LimitView, _, _>(&state, &admin, thing, StatusCode::OK, now).await
}

/// Removes a limit: the next wider one holds again (needs what setting it needs).
#[utoipa::path(delete, path = "/v1/limits/{meter}/{scope}", tag = "limits", params(TenantHeader, IfMatchHeader),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn remove_limit(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path((meter, scope)): Path<(String, String)>,
) -> Answer<Response> {
    let named = named(&state, &admin, Permission::PoliciesManage, &meter, &scope)?;
    let state = known.on(&state, &admin, Versioned::limit(admin.tenant(), &meter, named));
    remove(&state, &admin, &meter, &scope).await?;
    Ok(no_content(()))
}

/// The accounts that may not send for now: stopped by an administrator, or because too many recipients were refused
/// (needs `directory.read`).
#[utoipa::path(get, path = "/v1/limits/blocks", tag = "limits", params(TenantHeader, PageParams),
    responses((status = 200, body = List<SendingBlockView>), (status = 403, body = Problem)))]
pub(crate) async fn list_blocks(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    listed::<SendingBlockView, _>(blocks(&state, &admin, &page).await)
}

/// That an account may not send for now, and why (needs `directory.read`); `404` if it may.
#[utoipa::path(get, path = "/v1/limits/blocks/{account}", tag = "limits", params(TenantHeader),
    responses((status = 200, body = SendingBlockView), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn get_block(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(account): Path<String>,
) -> Answer<Response> {
    let thing = block_version(&admin, Permission::DirectoryRead, &account)?;
    let load = sending_block(&state, &admin, &account);
    show::<SendingBlockView, _, _>(&state, &admin, thing, StatusCode::OK, load).await
}

/// The version of a block as a request names it; `needs` comes before the name.
fn block_version(admin: &Admin, needs: Permission, account: &str) -> Answer<Versioned> {
    admin.require(needs)?;
    Ok(Versioned::sending_block(admin.tenant(), id(account, "the account")?))
}

/// Stops an account's sending (needs `accounts.manage` and every permission the account holds). Mail that waits in the
/// queue still goes out.
#[utoipa::path(put, path = "/v1/limits/blocks/{account}", tag = "limits", params(TenantHeader, IfMatchHeader),
    request_body = NewSendingBlock,
    responses((status = 200, body = SendingBlockView), (status = 400, body = Problem), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn put_block(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(account): Path<String>,
    Json(body): Json<NewSendingBlock>,
) -> Answer<Response> {
    let thing = block_version(&admin, Permission::AccountsManage, &account)?;
    block(&known.on(&state, &admin, thing.clone()), &admin, &account, body.until.as_deref()).await?;
    let now = async { block_of(&state, &admin, id(&account, "the account")?).await };
    show::<SendingBlockView, _, _>(&state, &admin, thing, StatusCode::OK, now).await
}

/// Lets an account send again, whoever or whatever stopped it (needs what stopping it needs).
#[utoipa::path(delete, path = "/v1/limits/blocks/{account}", tag = "limits", params(TenantHeader, IfMatchHeader),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn remove_block(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(account): Path<String>,
) -> Answer<Response> {
    let thing = block_version(&admin, Permission::AccountsManage, &account)?;
    Ok(no_content(unblock(&known.on(&state, &admin, thing), &admin, &account).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_static_files_and_checks_are_free() {
        for path in ["/", "/healthz", "/login", "/login/assets/a.js", "/app/", "/app/link.html"] {
            assert!(free(&Method::GET, path), "{path}");
        }
        for path in ["/v1/sessions", "/loginx", "/apps", "/graphql", "/webdav/", "/v1/links/a/files", "/healthz/x"] {
            assert!(!free(&Method::GET, path), "{path}");
        }
        assert!(free(&Method::OPTIONS, "/v1/sessions"));
    }

    #[cfg(feature = "data")]
    #[test]
    fn the_mail_store_counts_with_the_same_meters_and_scopes() {
        use kernoid_accounts::limits::LimitScope;
        use kernoid_mail::sending;
        assert_eq!((super::SENT, super::REFUSED), (sending::SENT, sending::REFUSED));
        let (tenant, account) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
        assert_eq!(LimitScope::Tenant.key(tenant), sending::tenant_scope(tenant));
        assert_eq!(LimitScope::Accounts.key(tenant), sending::accounts_scope(tenant));
        assert_eq!(LimitScope::Account(account).key(tenant), sending::account_scope(account));
    }

    #[test]
    fn what_the_relay_took_was_a_login_except_where_anyone_may_write() {
        let space = "/relay/acme/v2/spaces/1";
        let took = |method: Method, path: &str, status: u16| {
            relay_took(&method, &format!("{space}{path}"), StatusCode::from_u16(status).unwrap())
        };
        assert_eq!(took(Method::GET, "/roster", 200), Some(true));
        assert_eq!(took(Method::POST, "/streams/2/records", 409), Some(true));
        assert_eq!(took(Method::GET, "/roster", 401), Some(false));
        assert_eq!(took(Method::GET, "/streams/2/records", 404), Some(false));
        assert_eq!(took(Method::POST, "/requests", 201), Some(false));
        assert_eq!(took(Method::POST, "/roster", 201), Some(false));
        assert_eq!(relay_took(&Method::GET, "/v1/account", StatusCode::OK), None);
    }

    #[test]
    fn credentials_are_the_header_and_only_without_one_the_cookie() {
        let of = |headers: &[(header::HeaderName, &'static str)]| {
            let headers: HeaderMap =
                headers.iter().map(|(name, value)| (name.clone(), header::HeaderValue::from_static(value))).collect();
            Credentials::of(&headers, false).map(|credentials| credentials.hash())
        };
        let (cookie, bearer) =
            ((header::COOKIE, "kernoid-session=ks1.a.b"), (header::AUTHORIZATION, "bearer  ks1.a.b"));
        assert_eq!(of(&[]), None);
        assert_eq!(of(std::slice::from_ref(&cookie)), of(&[bearer]));
        assert_ne!(of(&[cookie.clone(), (header::AUTHORIZATION, "x")]), of(&[cookie]));
        // Over HTTPS the cookie without `__Host-` is none.
        let headers =
            HeaderMap::from_iter([(header::COOKIE, header::HeaderValue::from_static("kernoid-session=ks1.a.b"))]);
        assert!(Credentials::of(&headers, true).is_none());
        // A scheme without anything is something nobody recognises, not nothing.
        assert!(of(&[(header::AUTHORIZATION, "Bearer")]).is_some());
    }
}
