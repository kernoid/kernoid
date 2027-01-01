// SPDX-License-Identifier: AGPL-3.0-or-later
//! Policies over HTTP (KPR 0027): what an administration allows, for the instance, a tenant and a place of it; the
//! tenant's links and how safe its settings are; and the rules for programs built on kernoid. The operations are here
//! once; the routes below and `crate::graphql::policies` only translate.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use async_graphql::Json as Any;
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use kernoid_accounts::{
    AtMember, IdentityError, InstanceInfo,
    overview::{SecurityOverview, TenantLink},
    page::{Page, Paged},
    policies::{Place, PolicyPreview, PolicyScope, PolicyState},
    role::{Admin, Permission},
    version::Versioned,
    webhooks::WebhookOwner,
};
use kernoid_core::policy::{Declaration, Effective, links::Closed};
use kernoid_crypt::secret;
use kernoid_passport::notify::Sender;
use kernoid_platform::notify::{NewContent, NewNotice, Texts};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::{
    AppState, CurrentInstance, Problem,
    admin::{
        AdminSession, IfMatch, IfMatchHeader, List, PageParams, PageQuery, id, listed, no_content, part, show,
        tenant::TenantHeader,
    },
    errors::{Answer, Code, Failure},
    graphql::DateTime,
    notify::{POLICY_CHANGED, ProgramToken},
};

/// The project role whose holder declares a program's policies and asks for what holds.
pub(crate) const POLICIES_ROLE: &str = "policies";
/// The longest a program waits for a change, in seconds: less than any request may take.
const MAX_WAIT: u64 = 25;
/// How often what holds is looked at while a program waits.
const LOOK: Duration = Duration::from_secs(1);

/// A value that holds, and who made it so.
#[derive(Debug, Clone, PartialEq, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "PolicyValue")]
pub(crate) struct HoldsView {
    #[schema(value_type = Value)]
    value: Any<Value>,
    /// `operator`, `tenant` or `place`: the level that made it as strict as it is; null: the default.
    origin: Option<String>,
}

impl From<Effective> for HoldsView {
    fn from(effective: Effective) -> Self {
        Self { value: Any(effective.value.to_json()), origin: effective.origin.map(|level| level.as_str().to_owned()) }
    }
}

/// A policy, and how it stands at one level.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "Policy")]
pub(crate) struct PolicyView {
    /// `links.max_days`.
    name: String,
    /// The program that declared it; null: kernoid.
    program: Option<String>,
    /// What its values are: `type` – `allowed`, `required`, `at_most`, `at_least`, `one_of`, `blocked`, `only` – with
    /// `unit`, `least` and `most`, or `words`.
    #[schema(value_type = Object)]
    kind: Any<Value>,
    #[schema(value_type = Value)]
    default: Any<Value>,
    /// Where it can be set: `operator`, `tenant`, `place`.
    levels: Vec<String>,
    /// What it is called, by language; `en` is always there.
    #[schema(value_type = BTreeMap<String, String>)]
    title: Any<BTreeMap<String, String>>,
    /// What it does and what it does not, by language.
    #[schema(value_type = BTreeMap<String, String>)]
    about: Any<BTreeMap<String, String>>,
    /// Whether this level set it.
    set: bool,
    /// What this level set; null also where that is no bound.
    #[schema(value_type = Value)]
    value: Any<Value>,
    /// What holds above this level, and bounds it.
    above: HoldsView,
    /// What holds here.
    effective: HoldsView,
}

impl PolicyView {
    pub(crate) fn key(&self) -> String {
        // kernoid's first.
        format!("{} {}", u8::from(self.program.is_some()), self.name)
    }
}

impl From<PolicyState> for PolicyView {
    fn from(state: PolicyState) -> Self {
        let Declaration { name, kind, default, levels, title, about } = state.declaration;
        Self {
            name,
            program: state.program,
            kind: Any(serde_json::to_value(kind).unwrap_or_default()),
            default: Any(default),
            levels: levels.into_iter().map(|level| level.as_str().to_owned()).collect(),
            title: Any(title),
            about: Any(about),
            set: state.set.is_some(),
            value: Any(state.set.unwrap_or_default()),
            above: state.above.into(),
            effective: state.effective.into(),
        }
    }
}

/// What a change would mean.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "PolicyPreview")]
pub(crate) struct PreviewView {
    before: HoldsView,
    after: HoldsView,
    /// What becomes of the links there are; null where the policy is not about links.
    links: Option<TouchedView>,
}

/// How many links a change touches.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "TouchedLinks")]
pub(crate) struct TouchedView {
    /// Open now, and closed then.
    closed: u64,
    /// End earlier.
    shortened: u64,
    /// Let people do less.
    narrowed: u64,
    /// Closed now, and open then.
    opened: u64,
}

impl From<PolicyPreview> for PreviewView {
    fn from(preview: PolicyPreview) -> Self {
        let links = preview.links.map(|links| TouchedView {
            closed: links.closed as u64,
            shortened: links.shortened as u64,
            narrowed: links.narrowed as u64,
            opened: links.opened as u64,
        });
        Self { before: preview.before.into(), after: preview.after.into(), links }
    }
}

/// A link into the files of the tenant.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "TenantLink")]
pub(crate) struct TenantLinkView {
    id: String,
    /// The account or drive whose files it leads into.
    owner: String,
    owner_name: String,
    drive: bool,
    /// It opens a directory, not a file.
    directory: bool,
    /// The name of what it opens – only in a drive; what people call their own files is not told.
    name: Option<String>,
    may_read: bool,
    may_download: bool,
    may_add: bool,
    password: bool,
    /// As it was made.
    expires_at: Option<DateTime>,
    created_by: String,
    created_at: DateTime,
    /// Whether it opens by the policies in force.
    open: bool,
    /// Until when it does.
    ends_at: Option<DateTime>,
    /// The policy that closes it; null also where it ended as it was made to.
    closed_by: Option<String>,
}

impl From<TenantLink> for TenantLinkView {
    fn from(link: TenantLink) -> Self {
        let ends = link.now.ok().and_then(|now| now.expires);
        Self {
            id: link.id.to_string(),
            owner: link.owner.to_string(),
            owner_name: link.owner_name,
            drive: link.drive,
            directory: link.directory,
            name: link.name,
            may_read: link.rights.read,
            may_download: link.rights.download,
            may_add: link.rights.add,
            password: link.password,
            expires_at: link.expires_at.map(Into::into),
            created_by: link.created_by,
            created_at: link.created_at.into(),
            open: link.now.is_ok(),
            ends_at: ends.and_then(|ends| jiff::Timestamp::from_second(ends).ok()).map(Into::into),
            closed_by: link.now.err().and_then(Closed::policy).map(str::to_owned),
        }
    }
}

/// How safe the tenant's settings are.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "SecurityOverview")]
pub(crate) struct SecurityView {
    hints: Vec<HintView>,
    /// Who has a role in the tenant, and so may do more than others.
    administrators: Vec<AdministratorView>,
}

/// Something that could be stronger.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "SecurityHint")]
pub(crate) struct HintView {
    /// `admins_without_factor`, `one_administrator`, `factor_not_required`, `links_without_end`,
    /// `links_without_password`, `app_passwords`, `unused_accounts` or `forwarding_allowed`.
    kind: String,
    /// How many people, links or passwords it is about.
    count: u64,
    /// The policy that changes it, where there is one.
    policy: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "AdministratorSummary")]
pub(crate) struct AdministratorView {
    account: String,
    display_name: String,
    /// Those through a group, too.
    roles: Vec<String>,
    second_factor: bool,
}

impl From<SecurityOverview> for SecurityView {
    fn from(overview: SecurityOverview) -> Self {
        Self {
            hints: overview
                .hints
                .into_iter()
                .map(|hint| HintView {
                    kind: hint.kind.as_str().to_owned(),
                    count: hint.count,
                    policy: hint.kind.policy().map(str::to_owned),
                })
                .collect(),
            administrators: overview
                .administrators
                .into_iter()
                .map(|admin| AdministratorView {
                    account: admin.account.to_string(),
                    display_name: admin.display_name,
                    roles: admin.roles,
                    second_factor: admin.second_factor,
                })
                .collect(),
        }
    }
}

// --- the operations -------------------------------------------------------------------------------------------------

/// Where a request looks: the whole instance, the tenant, or a place of it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Where {
    pub instance: bool,
    pub place: Option<Place>,
}

impl Where {
    pub(crate) const INSTANCE: Self = Self { instance: true, place: None };

    pub(crate) fn tenant(place: Option<&str>) -> Result<Self, IdentityError> {
        let place = place.map(str::parse::<Place>).transpose();
        let place = place.map_err(|_| IdentityError::Refused("a place is store:<id> or space:<id>".into()));
        Ok(Self { instance: false, place: place.at("place")? })
    }

    fn scope(self, admin: &Admin) -> PolicyScope {
        if self.instance {
            PolicyScope::Instance(admin.instance())
        } else {
            PolicyScope::Tenant(admin.tenant(), self.place)
        }
    }
}

pub(crate) async fn list(state: &AppState, admin: &Admin, at: Where) -> Answer<Vec<PolicyState>> {
    Ok(state.identity.admin_policies(admin, at.instance, at.place).await?)
}

pub(crate) async fn one(state: &AppState, admin: &Admin, at: Where, name: &str) -> Answer<PolicyState> {
    let found = list(state, admin, at).await?.into_iter().find(|policy| policy.declaration.name == name);
    Ok(found.ok_or(IdentityError::NotFound("the policy"))?)
}

pub(crate) async fn preview(
    state: &AppState,
    admin: &Admin,
    at: Where,
    name: &str,
    value: Option<&Value>,
) -> Answer<PolicyPreview> {
    Ok(state.identity.admin_preview_policy(admin, at.instance, at.place, name, value).await?)
}

/// Sets a policy – or takes the setting back, without `value` –, tells the others who administer it, and answers
/// how it stands now. Whoever may set it without being able to read it is told nothing.
pub(crate) async fn set(state: &AppState, admin: &Admin, at: Where, name: &str, value: Option<&Value>) -> Answer<()> {
    let scope = at.scope(admin);
    let before = state.identity.policies_at(scope).await?.at(name, scope.level()).cloned();
    state.identity.admin_set_policy(admin, at.instance, at.place, name, value).await?;
    if before.as_ref() != value {
        tell(state, admin, scope, name).await;
    }
    Ok(())
}

/// Tells the others who may change a policy that somebody did. The change stands whether or not they can be told.
async fn tell(state: &AppState, admin: &Admin, scope: PolicyScope, name: &str) {
    let Some(notify) = &state.notify else { return };
    let (owner, permission, whose) = match scope {
        PolicyScope::Instance(instance) => {
            (WebhookOwner::Instance(instance), Permission::InstanceManage, ("the installation", "der Installation"))
        }
        PolicyScope::Tenant(tenant, _) => {
            (WebhookOwner::Tenant(tenant), Permission::PoliciesManage, ("your organisation", "Ihrer Organisation"))
        }
    };
    let found = async {
        let people = state.identity.people_with(owner, permission).await?;
        let states = state.identity.policy_states(scope).await?;
        Ok::<_, IdentityError>((people, states.into_iter().find(|policy| policy.declaration.name == name)))
    };
    let (people, policy) = match found.await {
        Ok((people, Some(policy))) => (people, policy),
        Ok((_, None)) => return,
        Err(error) => return tracing::warn!(%error, name, "who hears of a changed policy"),
    };
    let called = |language: &str| {
        let titles = &policy.declaration.title;
        titles.get(language).or_else(|| titles.get("en")).cloned().unwrap_or_else(|| name.to_owned())
    };
    let text = |title: String, text: String| Texts {
        title: crate::notify::cut(title, kernoid_platform::notify::MAX_TITLE),
        text,
        actions: Vec::new(),
    };
    let texts = BTreeMap::from([
        (
            "en".to_owned(),
            text(
                format!("“{}” was changed", called("en")),
                format!(
                    "Another administrator changed this policy of {}. The audit log says who and to what.",
                    whose.0
                ),
            ),
        ),
        (
            "de".to_owned(),
            text(
                format!("„{}“ wurde geändert", called("de")),
                format!(
                    "Jemand aus der Verwaltung hat diese Regel {} geändert. Das Protokoll zeigt, wer und worauf.",
                    whose.1
                ),
            ),
        ),
    ]);
    for account in people.into_iter().filter(|account| *account != admin.account()) {
        let notice = NewNotice {
            recipient: account.to_string(),
            program: kernoid_platform::notify::KERNOID.to_owned(),
            kind: POLICY_CHANGED.to_owned(),
            subject: format!("policy:{name}"),
            urgency: None,
            content: NewContent::Texts { texts: texts.clone(), link: None },
            expires: None,
        };
        if let Err(error) = notify.send_now(notice).await {
            tracing::warn!(%error, %account, "a notice of a changed policy");
        }
    }
}

pub(crate) async fn links(state: &AppState, admin: &Admin, page: &Page) -> Answer<Paged<TenantLink>> {
    Ok(state.identity.admin_links(admin, page).await?)
}

pub(crate) async fn close_link(state: &AppState, admin: &Admin, link: &str) -> Answer<()> {
    Ok(state.identity.admin_close_link(admin, id(link, "the link")?).await?)
}

pub(crate) async fn security(state: &AppState, admin: &Admin) -> Answer<SecurityOverview> {
    Ok(state.identity.admin_security(admin).await?)
}

// --- programs -------------------------------------------------------------------------------------------------------

/// What a program declares.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Declarations {
    /// The first part of the names of all its policies: lower-case letters, digits and `_`.
    program: String,
    /// All of them (KPR 0027, 1): `name`, `kind`, `default`, `levels`, `title` and `about` by language, at least `en`.
    #[schema(value_type = Vec<Object>)]
    policies: Vec<Value>,
}

/// What holds for a tenant or a place of it, for a program.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct EffectiveView {
    /// kernoid's policies and the program's own, by name.
    policies: BTreeMap<String, HoldsView>,
}

/// The program of a service account's token that holds the project role `policies` (KPR 0023, 5).
async fn program(state: &AppState, instance: &InstanceInfo, token: Option<&str>) -> Answer<Sender> {
    let refused = || Failure {
        bearer: true,
        ..Failure::new(Code::Unauthenticated, "a token of a program's service account with the project role policies")
    };
    let token = token.ok_or_else(refused)?;
    state.oidc.program(instance, token, POLICIES_ROLE).await.map_err(|_| refused())
}

pub(crate) async fn declare(
    state: &AppState,
    instance: &InstanceInfo,
    token: Option<&str>,
    name: &str,
    policies: Vec<Value>,
) -> Answer<()> {
    let program = program(state, instance, token).await?;
    let mut declarations = Vec::with_capacity(policies.len());
    for (n, policy) in policies.into_iter().enumerate() {
        let declaration: Declaration = serde_json::from_value(policy)
            .map_err(|error| IdentityError::Refused(format!("not a policy: {error}")).at_item("policies", n))?;
        declarations.push(declaration);
    }
    Ok(state.identity.declare_policies(name, Some((program.instance, program.project)), &declarations).await?)
}

/// What holds at a tenant's `place` for the program of `token`.
pub(crate) async fn effective(
    state: &AppState,
    instance: &InstanceInfo,
    token: Option<&str>,
    tenant: &str,
    place: Option<&str>,
) -> Answer<(Sender, BTreeMap<String, HoldsView>)> {
    let program = program(state, instance, token).await?;
    let tenant = id(tenant, "the tenant")?;
    if !state.oidc.may_serve(&program, tenant).await? {
        return Err(IdentityError::NotFound("the tenant").into());
    }
    let place = Where::tenant(place)?.place;
    Ok((program.clone(), holds(state, &program, tenant, place).await?))
}

async fn holds(
    state: &AppState,
    program: &Sender,
    tenant: Uuid,
    place: Option<Place>,
) -> Answer<BTreeMap<String, HoldsView>> {
    let declared = state.identity.policy_declarations(program.instance, Some(tenant)).await?;
    let policies = state.identity.policies_at(PolicyScope::Tenant(tenant, place)).await?;
    Ok(declared
        .into_iter()
        .filter(|declared| declared.program.is_none() || declared.project == Some(program.project))
        .map(|declared| (declared.declaration.name.clone(), policies.of(&declared.declaration).into()))
        .collect())
}

// --- REST -----------------------------------------------------------------------------------------------------------

pub(crate) fn rest() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(tenant_policies))
        .routes(routes!(tenant_policy, put_tenant_policy, remove_tenant_policy))
        .routes(routes!(preview_tenant_policy))
        .routes(routes!(instance_policies))
        .routes(routes!(instance_policy, put_instance_policy, remove_instance_policy))
        .routes(routes!(preview_instance_policy))
        .routes(routes!(tenant_links))
        .routes(routes!(remove_tenant_link))
        .routes(routes!(tenant_security))
        .routes(routes!(declare_policies))
        .routes(routes!(effective_policies))
}

#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct PlaceQuery {
    /// One file store or space of the tenant instead of all of it: `store:<id of the account or drive>` or `space:<id>`.
    place: Option<String>,
}

/// What a policy is set to.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewPolicy {
    /// As the policy's kind takes it; null for no bound.
    #[schema(value_type = Value)]
    value: Value,
}

/// What a policy might be set to.
#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct TriedPolicy {
    /// As for setting it; left out: what taking the setting back would mean.
    #[schema(value_type = Option<Value>)]
    #[serde(default, deserialize_with = "there")]
    value: Option<Value>,
}

/// A member that is there, `null` too.
fn there<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

async fn shown(state: &AppState, admin: &Admin, at: Where, name: &str) -> Answer<Response> {
    let thing = Versioned::policy(at.scope(admin), name);
    show::<PolicyView, _, _>(state, admin, thing, StatusCode::OK, one(state, admin, at, name)).await
}

async fn put(
    state: &AppState,
    admin: &Admin,
    known: IfMatch,
    at: Where,
    name: &str,
    value: &Value,
) -> Answer<Response> {
    let thing = Versioned::policy(at.scope(admin), name);
    set(&known.on(state, admin, thing.clone()), admin, at, name, Some(value)).await?;
    // Whoever may set it may see it.
    let reading = async {
        let states = state.identity.policy_states(at.scope(admin)).await?;
        let found = states.into_iter().find(|policy| policy.declaration.name == name);
        found.ok_or(IdentityError::NotFound("the policy"))
    };
    show::<PolicyView, _, _>(state, admin, thing, StatusCode::OK, reading).await
}

async fn take(state: &AppState, admin: &Admin, known: IfMatch, at: Where, name: &str) -> Answer<Response> {
    let state = known.on(state, admin, Versioned::policy(at.scope(admin), name));
    Ok(no_content(set(&state, admin, at, name, None).await?))
}

/// What the tenant allows – all of it, or one file store or space –, with what holds and who made it so (needs
/// `directory.read`).
#[utoipa::path(get, path = "/v1/tenant/policies", tag = "policies", params(TenantHeader, PlaceQuery, PageParams),
    responses((status = 200, body = List<PolicyView>), (status = 400, body = Problem), (status = 403, body = Problem),
        (status = 404, body = Problem)))]
pub(crate) async fn tenant_policies(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Query(query): Query<PlaceQuery>,
    PageQuery(page): PageQuery,
) -> Answer<Response> {
    let at = Where::tenant(query.place.as_deref())?;
    Ok(part(&page, list(&state, &admin, at).await, PolicyView::key))
}

/// One policy of the tenant, as it stands (needs `directory.read`).
#[utoipa::path(get, path = "/v1/tenant/policies/{name}", tag = "policies", params(TenantHeader, PlaceQuery),
    responses((status = 200, body = PolicyView), (status = 400, body = Problem), (status = 403, body = Problem),
        (status = 404, body = Problem)))]
pub(crate) async fn tenant_policy(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(name): Path<String>,
    Query(query): Query<PlaceQuery>,
) -> Answer<Response> {
    shown(&state, &admin, Where::tenant(query.place.as_deref())?, &name).await
}

/// Sets a policy for the tenant or a place of it (needs `policies.manage`). It can only be stricter than what holds
/// above.
#[utoipa::path(put, path = "/v1/tenant/policies/{name}", tag = "policies",
    params(TenantHeader, PlaceQuery, IfMatchHeader), request_body = NewPolicy,
    responses((status = 200, body = PolicyView), (status = 400, body = Problem), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn put_tenant_policy(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(name): Path<String>,
    Query(query): Query<PlaceQuery>,
    Json(body): Json<NewPolicy>,
) -> Answer<Response> {
    put(&state, &admin, known, Where::tenant(query.place.as_deref())?, &name, &body.value).await
}

/// Takes the tenant's setting of a policy back: what holds above holds (needs `policies.manage`).
#[utoipa::path(delete, path = "/v1/tenant/policies/{name}", tag = "policies",
    params(TenantHeader, PlaceQuery, IfMatchHeader),
    responses((status = 204), (status = 400, body = Problem), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn remove_tenant_policy(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(name): Path<String>,
    Query(query): Query<PlaceQuery>,
) -> Answer<Response> {
    take(&state, &admin, known, Where::tenant(query.place.as_deref())?, &name).await
}

/// What a setting would mean, without making it: what would hold, and how many links it would touch (needs
/// `directory.read`).
#[utoipa::path(post, path = "/v1/tenant/policies/{name}/preview", tag = "policies", params(TenantHeader, PlaceQuery),
    request_body = TriedPolicy,
    responses((status = 200, body = PreviewView), (status = 400, body = Problem), (status = 403, body = Problem),
        (status = 404, body = Problem)))]
pub(crate) async fn preview_tenant_policy(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(name): Path<String>,
    Query(query): Query<PlaceQuery>,
    Json(body): Json<TriedPolicy>,
) -> Answer<Response> {
    let at = Where::tenant(query.place.as_deref())?;
    let preview = preview(&state, &admin, at, &name, body.value.as_ref()).await?;
    Ok(Json(PreviewView::from(preview)).into_response())
}

/// What the operator allows in every tenant of the instance (needs `instance.read`).
#[utoipa::path(get, path = "/v1/instance/policies", tag = "policies", params(PageParams),
    responses((status = 200, body = List<PolicyView>), (status = 403, body = Problem)))]
pub(crate) async fn instance_policies(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part(&page, list(&state, &admin, Where::INSTANCE).await, PolicyView::key)
}

/// One policy of the instance, as it stands (needs `instance.read`).
#[utoipa::path(get, path = "/v1/instance/policies/{name}", tag = "policies",
    responses((status = 200, body = PolicyView), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn instance_policy(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(name): Path<String>,
) -> Answer<Response> {
    shown(&state, &admin, Where::INSTANCE, &name).await
}

/// Sets a policy for every tenant of the instance (needs `instance.manage`): it takes the place of the default, and
/// tenants can only be stricter.
#[utoipa::path(put, path = "/v1/instance/policies/{name}", tag = "policies", params(IfMatchHeader),
    request_body = NewPolicy,
    responses((status = 200, body = PolicyView), (status = 400, body = Problem), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn put_instance_policy(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(name): Path<String>,
    Json(body): Json<NewPolicy>,
) -> Answer<Response> {
    put(&state, &admin, known, Where::INSTANCE, &name, &body.value).await
}

/// Takes the operator's setting of a policy back: the default holds again (needs `instance.manage`).
#[utoipa::path(delete, path = "/v1/instance/policies/{name}", tag = "policies", params(IfMatchHeader),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn remove_instance_policy(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(name): Path<String>,
) -> Answer<Response> {
    take(&state, &admin, known, Where::INSTANCE, &name).await
}

/// What a setting would mean for every tenant, without making it (needs `instance.read`).
#[utoipa::path(post, path = "/v1/instance/policies/{name}/preview", tag = "policies", request_body = TriedPolicy,
    responses((status = 200, body = PreviewView), (status = 400, body = Problem), (status = 403, body = Problem),
        (status = 404, body = Problem)))]
pub(crate) async fn preview_instance_policy(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(name): Path<String>,
    Json(body): Json<TriedPolicy>,
) -> Answer<Response> {
    let preview = preview(&state, &admin, Where::INSTANCE, &name, body.value.as_ref()).await?;
    Ok(Json(PreviewView::from(preview)).into_response())
}

/// Every link into the files of the tenant's people and drives, and whether it opens (needs `directory.read`).
#[utoipa::path(get, path = "/v1/tenant/links", tag = "policies", params(TenantHeader, PageParams),
    responses((status = 200, body = List<TenantLinkView>), (status = 403, body = Problem)))]
pub(crate) async fn tenant_links(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    listed::<TenantLinkView, _>(links(&state, &admin, &page).await)
}

/// Removes a link for good, whoever made it (needs `policies.manage`).
#[utoipa::path(delete, path = "/v1/tenant/links/{id}", tag = "policies", params(TenantHeader),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn remove_tenant_link(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(link): Path<String>,
) -> Answer<Response> {
    Ok(no_content(close_link(&state, &admin, &link).await?))
}

/// What could be stronger in the tenant, and who has a role there – computed now, sent nowhere (needs
/// `directory.read`).
#[utoipa::path(get, path = "/v1/tenant/security", tag = "policies", params(TenantHeader),
    responses((status = 200, body = SecurityView), (status = 403, body = Problem)))]
pub(crate) async fn tenant_security(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
) -> Answer<Response> {
    Ok(Json(SecurityView::from(security(&state, &admin).await?)).into_response())
}

/// Declares the policies of a program built on kernoid, in place of those it declared before (a service account's token
/// with the project role `policies`). They are set, shown and logged like kernoid's.
#[utoipa::path(put, path = "/v1/policies/declarations", tag = "policies", security(("bearer" = [])),
    request_body = Declarations,
    responses((status = 204), (status = 400, body = Problem), (status = 401, body = Problem),
        (status = 409, description = "another program has the name", body = Problem)))]
pub(crate) async fn declare_policies(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    ProgramToken(token): ProgramToken,
    Json(body): Json<Declarations>,
) -> Answer<Response> {
    Ok(no_content(declare(&state, &instance, Some(&token), &body.program, body.policies).await?))
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct EffectiveQuery {
    /// The tenant: the project's own, or one that was granted it.
    tenant: String,
    /// One file store or space of it: `store:<id>` or `space:<id>`.
    place: Option<String>,
    /// With `If-None-Match`: waits so many seconds, at most 25, for a change before it answers `304`.
    wait: Option<u64>,
}

/// What holds in a tenant or a place of it: kernoid's policies and the program's own (a service account's token with the
/// project role `policies`). The answer has an `ETag`; with `If-None-Match` and `wait` it comes as soon as something
/// changed.
#[utoipa::path(get, path = "/v1/policies/effective", tag = "policies", security(("bearer" = [])), params(EffectiveQuery,
        ("If-None-Match" = Option<String>, Header, description = "the `ETag` of the answer the program has")),
    responses((status = 200, body = EffectiveView), (status = 304, description = "nothing changed"),
        (status = 400, body = Problem), (status = 401, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn effective_policies(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    ProgramToken(token): ProgramToken,
    Query(query): Query<EffectiveQuery>,
    headers: HeaderMap,
) -> Answer<Response> {
    let known: BTreeSet<String> = headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|tag| tag.trim().trim_start_matches("W/").to_owned())
        .collect();
    let until = tokio::time::Instant::now() + Duration::from_secs(query.wait.unwrap_or_default().min(MAX_WAIT));
    loop {
        // Everything is asked anew, whether the program may still know it, too.
        let (_, policies) = effective(&state, &instance, Some(&token), &query.tenant, query.place.as_deref()).await?;
        let body = EffectiveView { policies };
        let bytes = serde_json::to_vec(&body).unwrap_or_default();
        let tag = format!("\"{}\"", kernoid_codec::base64::URL_SAFE_NO_PAD.encode(secret::lookup_hash(&bytes)));
        let changed = !known.contains(&tag);
        if changed || tokio::time::Instant::now() >= until {
            let mut response =
                if changed { Json(body).into_response() } else { StatusCode::NOT_MODIFIED.into_response() };
            if let Ok(tag) = HeaderValue::from_str(&tag) {
                response.headers_mut().insert(header::ETAG, tag);
            }
            response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-cache"));
            return Ok(response);
        }
        tokio::time::sleep(LOOK.min(until - tokio::time::Instant::now())).await;
    }
}
