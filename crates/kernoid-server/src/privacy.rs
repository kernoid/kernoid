// SPDX-License-Identifier: AGPL-3.0-or-later
//! Privacy over the API (KPR 0020, 4 to 6): requests to export, erase, restrict and release what is kept about an
//! account, holds, retention, the periods of requests, and consents – with `privacy.manage`, and the few an account may
//! ask for itself. The operations are here once; the routes below and `crate::graphql::privacy` only translate.
//!
//! Every command runs under the guard of `kernoid_accounts::guard`: whoever asks still holds the permission when it
//! takes effect, and nobody asks anything about an account that holds more than they do.

use std::collections::BTreeMap;

use axum::{
    Json,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use jiff::Timestamp;
use kernoid_accounts::{
    Identity, IdentityError,
    account::AccountInfo,
    role::{Admin, Permission},
};
use kernoid_platform::privacy::{
    ErasureRecord, HoldView as Held, Privacy, PrivacyError, RequestView as Request,
    kernoid_privacy::{
        consent,
        request::{Kind, Periods, Standing},
        retention::{Covers, Hold, Rule},
    },
};
use serde::{Deserialize, Serialize};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::{
    AppState, CurrentInstance, Problem,
    admin::{AdminSession, List, PageParams, PageQuery, id, no_content, part, tenant::TenantHeader},
    errors::{Answer, Code, Failure},
    graphql::DateTime,
    sessions::SessionToken,
};

/// The longest period that can be set, in days: ten years.
const MAX_DAYS: u32 = 3650;
/// The longest a download link of an export may work, in days.
const MAX_LINK_DAYS: u32 = 90;

impl From<PrivacyError> for Failure {
    fn from(error: PrivacyError) -> Self {
        match error {
            PrivacyError::NotFound => IdentityError::NotFound("the request").into(),
            PrivacyError::Refused(reason) => IdentityError::Refused(reason).into(),
            // A guard's refusal is the identity's own error.
            PrivacyError::Events(error) => IdentityError::from(error).into(),
            other => Self::internal("privacy", &other),
        }
    }
}

fn refused(reason: impl Into<String>) -> Failure {
    IdentityError::Refused(reason.into()).into()
}

pub(crate) fn of(state: &AppState) -> Answer<&Privacy> {
    state.privacy.as_ref().ok_or_else(|| Failure::new(Code::ServiceOff, "this installation has no privacy"))
}

// --- views ----------------------------------------------------------------------------------------------------------

/// A request about what is kept of an account.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "PrivacyRequest")]
pub(crate) struct PrivacyRequestView {
    id: String,
    account: String,
    /// `export`, `erase`, `restrict` or `release`.
    kind: String,
    /// `requested`, `working` and `done`; an erasure also `checked`, `waiting` (its grace period), `restricted` (held
    /// back) and `erasing`; `withdrawn`.
    state: String,
    state_since: DateTime,
    /// `account:<id>`, or `operator`.
    requested_by: String,
    requested_at: DateTime,
    /// By when it is to be done, if the tenant set a period.
    due: Option<DateTime>,
    /// `on_time`, `due_soon` or `overdue`.
    standing: String,
    /// Until when an erasure can be withdrawn.
    grace_ends: Option<DateTime>,
    /// Until when a hold keeps an erasure back, if the hold has an end.
    held_until: Option<DateTime>,
    /// The SHA-256 of an export's manifest, hexadecimal.
    export_manifest: Option<String>,
    /// Until when the archive can be fetched.
    export_expires: Option<DateTime>,
    /// How often its present step failed; it is tried again.
    attempts: i32,
    /// Why it stands still. Only for administrators.
    last_error: Option<String>,
}

impl PrivacyRequestView {
    fn new(request: Request, periods: &Periods, now: Timestamp) -> Self {
        let standing = match (request.state.is_final(), periods.standing(request.due, now)) {
            (true, _) | (false, Standing::OnTime) => "on_time",
            (false, Standing::DueSoon) => "due_soon",
            (false, Standing::Overdue) => "overdue",
        };
        Self {
            id: request.id.to_string(),
            account: request.subject,
            kind: request.kind.to_string(),
            state: request.state.to_string(),
            state_since: request.state_since.into(),
            requested_by: request.requested_by,
            requested_at: request.requested_at.into(),
            due: request.due.map(Into::into),
            standing: standing.into(),
            grace_ends: request.grace_ends.map(Into::into),
            held_until: request.held_until.map(Into::into),
            export_manifest: request.export_manifest,
            export_expires: request.export_expires.map(Into::into),
            attempts: request.attempts,
            last_error: request.last_error,
        }
    }

    pub(crate) fn key(&self) -> String {
        self.id.clone()
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema, async_graphql::InputObject)]
#[graphql(name = "NewPrivacyRequest")]
pub(crate) struct NewPrivacyRequest {
    /// The account it is about: a person's, of the tenant.
    account: String,
    /// `export`, `erase`, `restrict` or `release`.
    kind: String,
}

/// Something that must not be erased.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "PrivacyHold")]
pub(crate) struct PrivacyHoldView {
    id: String,
    /// The account it covers …
    account: Option<String>,
    /// … or the kind of data, in the whole tenant.
    kind: Option<String>,
    reason: String,
    /// None: until it is lifted.
    end: Option<DateTime>,
    set_by: String,
    set_at: DateTime,
}

impl From<Held> for PrivacyHoldView {
    fn from(held: Held) -> Self {
        let (account, kind) = match held.hold.covers {
            Covers::Subject(account) => (Some(account), None),
            Covers::Kind(kind) => (None, Some(kind)),
            Covers::Object(object) => (None, Some(object)),
        };
        Self {
            id: held.id.to_string(),
            account,
            kind,
            reason: held.hold.reason,
            end: held.hold.end.map(Into::into),
            set_by: held.set_by,
            set_at: held.set_at.into(),
        }
    }
}

impl PrivacyHoldView {
    pub(crate) fn key(&self) -> String {
        self.id.clone()
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema, async_graphql::InputObject)]
#[graphql(name = "NewPrivacyHold")]
pub(crate) struct NewPrivacyHold {
    /// Everything kept about this account; either this or `kind`.
    account: Option<String>,
    /// Everything of this kind in the tenant, as the inventory names it.
    kind: Option<String>,
    reason: String,
    /// When it ends by itself, in RFC 3339; left out: when it is lifted.
    end: Option<String>,
}

/// How long a kind of data is kept.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "PrivacyRetention")]
pub(crate) struct PrivacyRetentionView {
    kind: String,
    minimum_days: Option<u32>,
    maximum_days: Option<u32>,
}

impl From<Rule> for PrivacyRetentionView {
    fn from(rule: Rule) -> Self {
        Self { kind: rule.kind, minimum_days: rule.minimum_days, maximum_days: rule.maximum_days }
    }
}

impl PrivacyRetentionView {
    pub(crate) fn key(&self) -> String {
        self.kind.clone()
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub(crate) struct PrivacyRetentionDays {
    /// Kept at least this long.
    minimum_days: Option<u32>,
    /// Removed after this long.
    maximum_days: Option<u32>,
}

/// The periods of requests in a tenant, in days.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema, async_graphql::SimpleObject, async_graphql::InputObject)]
#[graphql(name = "PrivacyPeriods", input_name = "PrivacyPeriodsInput")]
pub(crate) struct PrivacyPeriodsView {
    /// By when each kind of request is to be done; null: no due date.
    export_due_days: Option<u32>,
    erase_due_days: Option<u32>,
    restrict_due_days: Option<u32>,
    release_due_days: Option<u32>,
    /// How long an erasure can be withdrawn; 0: it begins at once and cannot be undone.
    grace_days: u32,
    /// How long the archive of an export can be fetched.
    link_days: u32,
    /// How long before the due date a request counts as `due_soon`.
    warn_days: u32,
}

/// Refuses periods nobody can mean.
pub fn check_periods(periods: &Periods) -> Result<(), String> {
    if periods.due_days.values().any(|days| *days == 0 || *days > MAX_DAYS) {
        return Err(format!("a due date is 1 to {MAX_DAYS} days away"));
    }
    if periods.grace_days > MAX_DAYS || periods.warn_days > MAX_DAYS {
        return Err(format!("at most {MAX_DAYS} days"));
    }
    if periods.link_days == 0 || periods.link_days > MAX_LINK_DAYS {
        return Err(format!("an export can be fetched for 1 to {MAX_LINK_DAYS} days"));
    }
    Ok(())
}

impl From<Periods> for PrivacyPeriodsView {
    fn from(periods: Periods) -> Self {
        let due = |kind| periods.due_days.get(&kind).copied();
        Self {
            export_due_days: due(Kind::Export),
            erase_due_days: due(Kind::Erase),
            restrict_due_days: due(Kind::Restrict),
            release_due_days: due(Kind::Release),
            grace_days: periods.grace_days,
            link_days: periods.link_days,
            warn_days: periods.warn_days,
        }
    }
}

impl PrivacyPeriodsView {
    fn checked(self) -> Answer<Periods> {
        let due = [
            (Kind::Export, self.export_due_days),
            (Kind::Erase, self.erase_due_days),
            (Kind::Restrict, self.restrict_due_days),
            (Kind::Release, self.release_due_days),
        ];
        let due_days: BTreeMap<Kind, u32> = due.into_iter().filter_map(|(kind, days)| Some((kind, days?))).collect();
        let (grace_days, link_days, warn_days) = (self.grace_days, self.link_days, self.warn_days);
        let periods = Periods { due_days, grace_days, link_days, warn_days };
        check_periods(&periods).map_err(refused)?;
        Ok(periods)
    }
}

/// One version of a text accounts agree to.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ConsentText")]
pub(crate) struct ConsentTextView {
    /// The same for all its versions.
    id: String,
    version: u32,
    /// The text by language (`de`, `en` …).
    texts: BTreeMap<String, String>,
    /// The kinds of data and purposes it covers.
    covers: Vec<String>,
}

impl From<consent::Text> for ConsentTextView {
    fn from(text: consent::Text) -> Self {
        Self { id: text.id, version: text.version, texts: text.texts, covers: text.covers }
    }
}

impl ConsentTextView {
    pub(crate) fn key(&self) -> String {
        format!("{}/{:010}", self.id, self.version)
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema, async_graphql::InputObject)]
#[graphql(name = "NewConsentText")]
pub(crate) struct NewConsentText {
    /// The id of the text: an existing one gets its next version.
    id: String,
    texts: BTreeMap<String, String>,
    #[serde(default)]
    #[graphql(default)]
    covers: Vec<String>,
}

/// That an account agreed to a version of a text, or withdrew.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ConsentDecision")]
pub(crate) struct ConsentDecisionView {
    text: String,
    version: u32,
    given: bool,
    /// Who decided for the account, if it was someone else.
    by: Option<String>,
    at: DateTime,
}

impl From<consent::Decision> for ConsentDecisionView {
    fn from(decision: consent::Decision) -> Self {
        Self {
            text: decision.text,
            version: decision.version,
            given: decision.given,
            by: decision.by,
            at: decision.at.into(),
        }
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema, async_graphql::InputObject)]
#[graphql(name = "NewConsentDecision")]
pub(crate) struct NewConsentDecision {
    text: String,
    version: u32,
    /// Agreed, or withdrawn.
    given: bool,
    /// Who decided for the account, if it was someone else. Only for administrators.
    by: Option<String>,
}

/// A text of one's tenant and what one decided about it.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "OwnConsentText")]
pub(crate) struct OwnConsentTextView {
    /// The newest version.
    text: ConsentTextView,
    /// The version agreed to; null: none, or withdrawn.
    agreed: Option<u32>,
    decided_at: Option<DateTime>,
}

/// What a finished erasure left: no word of whom it was about.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ErasureRecord")]
pub(crate) struct ErasureRecordView {
    request: String,
    /// A keyed hash of the account's id.
    subject_hash: String,
    erased: Vec<String>,
    held: Vec<HeldBackView>,
    done: DateTime,
}

/// A kind of data an erasure left, and why.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "HeldBack")]
pub(crate) struct HeldBackView {
    kind: String,
    reason: String,
    until: Option<DateTime>,
}

impl From<ErasureRecord> for ErasureRecordView {
    fn from(record: ErasureRecord) -> Self {
        let held = record.held.into_iter().map(|held| HeldBackView {
            kind: held.kind,
            reason: held.reason,
            until: held.until.map(Into::into),
        });
        Self {
            request: record.request.to_string(),
            subject_hash: record.subject_hash,
            erased: record.erased,
            held: held.collect(),
            done: record.done.into(),
        }
    }
}

impl ErasureRecordView {
    pub(crate) fn key(&self) -> String {
        self.request.clone()
    }
}

/// A kind of data kernoid keeps about people.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "PrivacyKind")]
pub(crate) struct PrivacyKindView {
    /// As holds name it.
    kind: String,
    purpose: String,
    basis: String,
    /// `server`, `device` or `encrypted` – end to end, unreadable for the server.
    location: String,
    /// How long it is kept.
    retention: String,
}

// --- the operations, for both APIs ----------------------------------------------------------------------------------

/// The person an administrator names: an account of a person in the tenant administered.
async fn person(identity: &Identity, admin: &Admin, account: &str) -> Answer<AccountInfo> {
    const WHAT: &str = "the account";
    let account = identity.account(id(account, WHAT)?).await?;
    if account.tenant != admin.tenant() || account.removed {
        return Err(IdentityError::NotFound(WHAT).into());
    }
    if account.shared || account.drive || account.service {
        return Err(refused("not the account of a person: it belongs to the tenant"));
    }
    Ok(account)
}

/// The privacy of the installation, whose commands run as `admin` – about `account`, if given.
fn acting(state: &AppState, admin: &Admin, account: Option<Uuid>) -> Answer<Privacy> {
    admin.require(Permission::PrivacyManage)?;
    Ok(of(state)?.guarded(state.identity.guard(admin, Permission::PrivacyManage, account)))
}

fn parse_kind(kind: &str) -> Answer<Kind> {
    kind.parse().map_err(refused)
}

pub(crate) async fn requests(state: &AppState, admin: &Admin, open: bool) -> Answer<Vec<PrivacyRequestView>> {
    admin.require(Permission::PrivacyManage)?;
    let (privacy, now) = (of(state)?, Timestamp::now());
    let periods = privacy.periods(admin.instance(), admin.tenant()).await?;
    let mut requests = privacy.requests(admin.instance(), admin.tenant()).await?;
    requests.retain(|request| !(open && request.state.is_final()));
    requests.sort_by_key(|request| request.id);
    Ok(requests.into_iter().map(|request| PrivacyRequestView::new(request, &periods, now)).collect())
}

/// A request of the tenant administered.
async fn of_tenant(privacy: &Privacy, admin: &Admin, request: &str) -> Answer<Request> {
    let request = privacy.request_view(id(request, "the request")?).await?;
    if request.owner != admin.tenant() {
        return Err(IdentityError::NotFound("the request").into());
    }
    Ok(request)
}

pub(crate) async fn request(state: &AppState, admin: &Admin, request: &str) -> Answer<PrivacyRequestView> {
    admin.require(Permission::PrivacyManage)?;
    let privacy = of(state)?;
    let request = of_tenant(privacy, admin, request).await?;
    let periods = privacy.periods(admin.instance(), admin.tenant()).await?;
    Ok(PrivacyRequestView::new(request, &periods, Timestamp::now()))
}

pub(crate) async fn make_request(
    state: &AppState,
    admin: &Admin,
    new: NewPrivacyRequest,
) -> Answer<PrivacyRequestView> {
    let kind = parse_kind(&new.kind)?;
    admin.require(Permission::PrivacyManage)?;
    let account = person(&state.identity, admin, &new.account).await?;
    state.identity.require_over(admin, account.id).await?;
    let made = acting(state, admin, Some(account.id))?
        .request(admin.instance(), admin.tenant(), &account.id.to_string(), kind, &admin.creator(), Timestamp::now())
        .await?;
    request(state, admin, &made.to_string()).await
}

pub(crate) async fn withdraw_request(state: &AppState, admin: &Admin, name: &str) -> Answer<PrivacyRequestView> {
    let privacy = acting(state, admin, None)?;
    let found = of_tenant(&privacy, admin, name).await?;
    acting(state, admin, Uuid::parse_str(&found.subject).ok())?
        .withdraw(admin.instance(), admin.tenant(), found.id, &admin.creator())
        .await?;
    request(state, admin, name).await
}

pub(crate) async fn holds(state: &AppState, admin: &Admin) -> Answer<Vec<PrivacyHoldView>> {
    admin.require(Permission::PrivacyManage)?;
    let holds = of(state)?.holds(admin.instance(), admin.tenant(), Timestamp::now()).await?;
    let mut holds: Vec<PrivacyHoldView> = holds.into_iter().map(Into::into).collect();
    holds.sort_by_key(PrivacyHoldView::key);
    Ok(holds)
}

pub(crate) async fn hold(state: &AppState, admin: &Admin, hold: &str) -> Answer<PrivacyHoldView> {
    let wanted = id(hold, "the hold")?.to_string();
    let found = holds(state, admin).await?.into_iter().find(|hold| hold.id == wanted);
    found.ok_or_else(|| IdentityError::NotFound("the hold").into())
}

pub(crate) async fn set_hold(state: &AppState, admin: &Admin, new: NewPrivacyHold) -> Answer<PrivacyHoldView> {
    let privacy = acting(state, admin, None)?;
    let end = match new.end {
        Some(end) => Some(end.parse::<Timestamp>().map_err(|_| refused("the end is a time in RFC 3339"))?),
        None => None,
    };
    if end.is_some_and(|end| end <= Timestamp::now()) {
        return Err(refused("the end of the hold is over"));
    }
    if new.reason.chars().count() > 1000 {
        return Err(refused("the reason is too long"));
    }
    let covers = match (new.account, new.kind) {
        (Some(account), None) => Covers::Subject(person(&state.identity, admin, &account).await?.id.to_string()),
        (None, Some(kind)) => {
            // A hold on a kind nobody knows would hold nothing, and nobody would notice.
            if !privacy.inventory().iter().any(|(_, kinds)| kinds.iter().any(|known| known.kind == kind)) {
                return Err(refused(format!("nothing kept here is of the kind {kind:?}")));
            }
            Covers::Kind(kind)
        }
        _ => return Err(refused("a hold covers either an account or a kind")),
    };
    let made = privacy
        .set_hold(admin.instance(), admin.tenant(), &Hold { covers, reason: new.reason, end }, &admin.creator())
        .await?;
    hold(state, admin, &made.to_string()).await
}

pub(crate) async fn lift_hold(state: &AppState, admin: &Admin, name: &str) -> Answer<()> {
    let privacy = acting(state, admin, None)?;
    let found = Uuid::parse_str(&hold(state, admin, name).await?.id).expect("made from one");
    Ok(privacy.lift_hold(admin.instance(), admin.tenant(), found, &admin.creator()).await?)
}

/// The rules of retention that are the tenant's policies (KPR 0002, 13.2; KPR 0005, 4): they have one home.
const MAIL_TRASH: &str = "mail.trash";
const MAIL_JUNK: &str = "mail.junk";
const FILES_TRASH: &str = "files.trash";

/// A refusal of the identity on its way through privacy's errors: [`Failure`] finds it again.
fn passed(error: IdentityError) -> PrivacyError {
    PrivacyError::Events(kernoid_store::events::Error::Refused(Box::new(error)))
}

/// The rules of retention of a tenant: its programs' and the ones kernoid applies itself.
pub async fn retention_rules(
    identity: &Identity,
    privacy: &Privacy,
    instance: Uuid,
    tenant: Uuid,
) -> Result<Vec<Rule>, PrivacyError> {
    let mut rules = privacy.retention(instance, tenant).await?;
    let (trash, junk) = identity.mail_retention(tenant).await.map_err(passed)?;
    let files = identity.files_retention(tenant).await.map_err(passed)?;
    for (kind, maximum) in [(MAIL_TRASH, trash), (MAIL_JUNK, junk), (FILES_TRASH, files)] {
        if maximum.is_some() {
            rules.push(Rule { kind: kind.into(), minimum_days: None, maximum_days: maximum });
        }
    }
    rules.sort_by(|a, b| a.kind.cmp(&b.kind));
    Ok(rules)
}

/// Sets the rule of a kind; without a minimum and a maximum, there is none any more.
pub async fn set_retention_rule(
    identity: &Identity,
    privacy: &Privacy,
    instance: Uuid,
    tenant: Uuid,
    rule: &Rule,
    by: &str,
) -> Result<(), PrivacyError> {
    let refused = |reason: String| Err(PrivacyError::Refused(reason));
    if [rule.minimum_days, rule.maximum_days].into_iter().flatten().any(|days| days == 0 || days > MAX_DAYS) {
        return refused(format!("retention is 1 to {MAX_DAYS} days"));
    }
    if [MAIL_TRASH, MAIL_JUNK, FILES_TRASH].contains(&rule.kind.as_str()) {
        if rule.minimum_days.is_some() {
            return refused("a person may empty their trash at any time: there is no minimum".into());
        }
        let (trash, junk) = identity.mail_retention(tenant).await.map_err(passed)?;
        let set = match rule.kind.as_str() {
            MAIL_TRASH => identity.set_mail_retention(tenant, rule.maximum_days, junk, by).await,
            MAIL_JUNK => identity.set_mail_retention(tenant, trash, rule.maximum_days, by).await,
            _ => identity.set_files_retention(tenant, rule.maximum_days, by).await,
        };
        return set.map_err(passed);
    }
    // kernoid's own stores apply no rule but those: accepting another would promise what nobody does.
    let ours = |kind: &str| rule.kind == kind || rule.kind.starts_with(&format!("{kind}."));
    if privacy.inventory().iter().any(|(_, kinds)| kinds.iter().any(|known| ours(&known.kind))) {
        return refused(format!("kernoid applies {MAIL_TRASH}, {MAIL_JUNK} and {FILES_TRASH}, not {}", rule.kind));
    }
    let shaped = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c);
    if rule.kind.is_empty() || rule.kind.len() > 100 || !rule.kind.chars().all(shaped) {
        return refused("a kind is up to 100 lower-case letters, digits, dots, hyphens and underscores".into());
    }
    match (rule.minimum_days, rule.maximum_days) {
        (None, None) => privacy.remove_retention(instance, tenant, &rule.kind, by).await,
        _ => privacy.set_retention(instance, tenant, rule, by).await,
    }
}

pub(crate) async fn retention(state: &AppState, admin: &Admin) -> Answer<Vec<PrivacyRetentionView>> {
    admin.require(Permission::PrivacyManage)?;
    let rules = retention_rules(&state.identity, of(state)?, admin.instance(), admin.tenant()).await?;
    Ok(rules.into_iter().map(Into::into).collect())
}

pub(crate) async fn set_retention(state: &AppState, admin: &Admin, rule: Rule) -> Answer<()> {
    let privacy = acting(state, admin, None)?;
    let identity = state.identity.acting(admin, Permission::PrivacyManage);
    let (instance, tenant) = (admin.instance(), admin.tenant());
    Ok(set_retention_rule(&identity, &privacy, instance, tenant, &rule, &admin.creator()).await?)
}

pub(crate) async fn periods(state: &AppState, admin: &Admin) -> Answer<PrivacyPeriodsView> {
    admin.require(Permission::PrivacyManage)?;
    Ok(of(state)?.periods(admin.instance(), admin.tenant()).await?.into())
}

pub(crate) async fn set_periods(
    state: &AppState,
    admin: &Admin,
    periods: PrivacyPeriodsView,
) -> Answer<PrivacyPeriodsView> {
    let (privacy, periods) = (acting(state, admin, None)?, periods.checked()?);
    privacy.set_periods(admin.instance(), admin.tenant(), &periods, &admin.creator()).await?;
    Ok(periods.into())
}

pub(crate) async fn consent_texts(state: &AppState, admin: &Admin) -> Answer<Vec<ConsentTextView>> {
    admin.require(Permission::PrivacyManage)?;
    let texts = of(state)?.consent_texts(admin.instance(), admin.tenant()).await?;
    Ok(texts.into_iter().map(Into::into).collect())
}

pub(crate) async fn publish_text(state: &AppState, admin: &Admin, new: NewConsentText) -> Answer<ConsentTextView> {
    let privacy = acting(state, admin, None)?;
    let shaped = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
    if new.id.is_empty() || new.id.len() > 100 || !new.id.chars().all(shaped) {
        return Err(refused("the id is up to 100 letters, digits, dots, hyphens and underscores"));
    }
    if new.texts.iter().any(|(language, text)| language.is_empty() || text.trim().is_empty()) {
        return Err(refused("every language needs its text"));
    }
    let version = privacy
        .publish_consent_text(
            admin.instance(),
            admin.tenant(),
            &new.id,
            new.texts.clone(),
            new.covers.clone(),
            &admin.creator(),
        )
        .await?;
    Ok(ConsentTextView { id: new.id, version, texts: new.texts, covers: new.covers })
}

pub(crate) async fn decisions(state: &AppState, admin: &Admin, account: &str) -> Answer<Vec<ConsentDecisionView>> {
    admin.require(Permission::PrivacyManage)?;
    let account = person(&state.identity, admin, account).await?;
    let decisions = of(state)?.consents(admin.instance(), &account.id.to_string()).await?;
    Ok(decisions.into_iter().map(Into::into).collect())
}

pub(crate) async fn decide(state: &AppState, admin: &Admin, account: &str, new: NewConsentDecision) -> Answer<()> {
    admin.require(Permission::PrivacyManage)?;
    let account = person(&state.identity, admin, account).await?;
    if new.by.as_ref().is_some_and(|by| by.trim().is_empty() || by.chars().count() > 200) {
        return Err(refused("who decided is a name of up to 200 characters"));
    }
    let privacy = acting(state, admin, Some(account.id))?;
    let (subject, by) = (account.id.to_string(), new.by.as_deref());
    let (instance, tenant, creator) = (admin.instance(), admin.tenant(), admin.creator());
    Ok(privacy.decide_consent(instance, tenant, &subject, &new.text, new.version, new.given, by, &creator).await?)
}

pub(crate) async fn records(state: &AppState, admin: &Admin) -> Answer<Vec<ErasureRecordView>> {
    admin.require(Permission::PrivacyManage)?;
    let records = of(state)?.records(admin.instance(), admin.tenant()).await?;
    let mut records: Vec<ErasureRecordView> = records.into_iter().map(Into::into).collect();
    records.sort_by_key(ErasureRecordView::key);
    Ok(records)
}

pub(crate) fn inventory(state: &AppState, admin: &Admin) -> Answer<Vec<PrivacyKindView>> {
    admin.require(Permission::PrivacyManage)?;
    let kinds = of(state)?.inventory().into_iter().flat_map(|(_, kinds)| kinds);
    Ok(kinds
        .map(|kind| PrivacyKindView {
            location: match serde_json::to_value(kind.location) {
                Ok(serde_json::Value::String(location)) => location,
                _ => "server".into(),
            },
            kind: kind.kind,
            purpose: kind.purpose,
            basis: kind.basis,
            retention: kind.retention,
        })
        .collect())
}

// --- the account's own ----------------------------------------------------------------------------------------------

/// The account of a session that meets its tenant's rules for data – with `fresh`, one that began a short while ago.
async fn own(state: &AppState, instance: Uuid, token: &str, fresh: bool) -> Answer<AccountInfo> {
    let session = state.identity.data_session(instance, token).await?;
    if fresh {
        state.identity.recent_session(instance, token).await?;
    }
    Ok(session.account)
}

fn own_view(mut request: Request, periods: &Periods) -> PrivacyRequestView {
    // Why a step failed speaks of the installation, not of the person.
    request.last_error = None;
    PrivacyRequestView::new(request, periods, Timestamp::now())
}

pub(crate) async fn own_requests(state: &AppState, instance: Uuid, token: &str) -> Answer<Vec<PrivacyRequestView>> {
    let account = own(state, instance, token, false).await?;
    let (privacy, subject) = (of(state)?, account.id.to_string());
    let periods = privacy.periods(instance, account.tenant).await?;
    let mut requests = privacy.requests(instance, account.tenant).await?;
    requests.retain(|request| request.subject == subject);
    Ok(requests.into_iter().map(|request| own_view(request, &periods)).collect())
}

/// One's own request to export or to erase – after a fresh login.
pub(crate) async fn ask(state: &AppState, instance: Uuid, token: &str, kind: &str) -> Answer<PrivacyRequestView> {
    let kind = parse_kind(kind)?;
    if !matches!(kind, Kind::Export | Kind::Erase) {
        return Err(refused("an account asks for an export or an erasure; anything else is for its administrators"));
    }
    let account = own(state, instance, token, true).await?;
    if account.shared || account.drive || account.service {
        return Err(refused("not the account of a person"));
    }
    let (privacy, by) = (of(state)?, format!("account:{}", account.id));
    let made = privacy.request(instance, account.tenant, &account.id.to_string(), kind, &by, Timestamp::now()).await?;
    let periods = privacy.periods(instance, account.tenant).await?;
    Ok(own_view(privacy.request_view(made).await?, &periods))
}

/// One of the account's own requests.
async fn own_request(privacy: &Privacy, account: &AccountInfo, request: &str) -> Answer<Request> {
    let request = privacy.request_view(id(request, "the request")?).await?;
    if request.owner != account.tenant || request.subject != account.id.to_string() {
        return Err(IdentityError::NotFound("the request").into());
    }
    Ok(request)
}

/// Withdraws what one asked for oneself. Once an erasure waits, the account cannot log in, and its administrators
/// withdraw it.
pub(crate) async fn withdraw_own(
    state: &AppState,
    instance: Uuid,
    token: &str,
    request: &str,
) -> Answer<PrivacyRequestView> {
    let account = own(state, instance, token, false).await?;
    let privacy = of(state)?;
    let found = own_request(privacy, &account, request).await?;
    let by = format!("account:{}", account.id);
    if found.requested_by != by {
        return Err(refused("someone else asked for it"));
    }
    privacy.withdraw(instance, account.tenant, found.id, &by).await?;
    let periods = privacy.periods(instance, account.tenant).await?;
    Ok(own_view(privacy.request_view(found.id).await?, &periods))
}

pub(crate) async fn own_consents(state: &AppState, instance: Uuid, token: &str) -> Answer<Vec<OwnConsentTextView>> {
    let account = own(state, instance, token, false).await?;
    let (privacy, subject) = (of(state)?, account.id.to_string());
    let decisions = privacy.consents(instance, &subject).await?;
    // The versions of a text come in their order; the last one counts.
    let mut newest: BTreeMap<String, consent::Text> = BTreeMap::new();
    for text in privacy.consent_texts(instance, account.tenant).await? {
        newest.insert(text.id.clone(), text);
    }
    let now = Timestamp::now();
    Ok(newest
        .into_values()
        .map(|text| OwnConsentTextView {
            agreed: consent::in_force(&decisions, &subject, &text.id, now).map(|decision| decision.version),
            decided_at: decisions.iter().rfind(|decision| decision.text == text.id).map(|found| found.at.into()),
            text: text.into(),
        })
        .collect())
}

pub(crate) async fn decide_own(state: &AppState, instance: Uuid, token: &str, new: NewConsentDecision) -> Answer<()> {
    if new.by.is_some() {
        return Err(refused("one decides for oneself here"));
    }
    let account = own(state, instance, token, false).await?;
    let (subject, creator) = (account.id.to_string(), format!("account:{}", account.id));
    Ok(of(state)?
        .decide_consent(instance, account.tenant, &subject, &new.text, new.version, new.given, None, &creator)
        .await?)
}

/// The archive of an export, read as it is sent.
async fn archive(privacy: &Privacy, instance: Uuid, request: &Request, by: &str) -> Answer<Response> {
    let file = privacy.export_file(request.id, Timestamp::now()).await?;
    privacy.collected(instance, request.owner, request.id, by).await?;
    let mut response = Body::from_stream(privacy.read_export(&file)?).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/zip"));
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(file.size));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    let name = format!("attachment; filename=\"export-{}.zip\"", request.id);
    if let Ok(name) = HeaderValue::from_str(&name) {
        headers.insert(header::CONTENT_DISPOSITION, name);
    }
    Ok(response)
}

// --- REST -----------------------------------------------------------------------------------------------------------

pub(crate) fn rest() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_requests, add_request))
        .routes(routes!(get_request))
        .routes(routes!(withdraw))
        .routes(routes!(download))
        .routes(routes!(list_holds, add_hold))
        .routes(routes!(get_hold, remove_hold))
        .routes(routes!(list_retention))
        .routes(routes!(put_retention, remove_retention))
        .routes(routes!(get_periods, put_periods))
        .routes(routes!(list_texts, add_text))
        .routes(routes!(list_decisions, add_decision))
        .routes(routes!(list_records))
        .routes(routes!(list_kinds))
        .routes(routes!(list_own, ask_own))
        .routes(routes!(withdraw_mine))
        .routes(routes!(download_own))
        .routes(routes!(list_own_consents, decide_mine))
}

#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct RequestFilter {
    /// Only what is neither done nor withdrawn.
    #[serde(default)]
    open: bool,
}

/// The requests about accounts of the tenant (needs `privacy.manage`).
#[utoipa::path(get, path = "/v1/privacy/requests", tag = "privacy", params(TenantHeader, PageParams, RequestFilter),
    responses((status = 200, body = List<PrivacyRequestView>), (status = 403, body = Problem)))]
pub(crate) async fn list_requests(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
    Query(filter): Query<RequestFilter>,
) -> Response {
    part(&page, requests(&state, &admin, filter.open).await, PrivacyRequestView::key)
}

/// Asks to export, erase, restrict or release what is kept about an account (needs `privacy.manage` and every permission
/// the account holds). An erasure takes the account out of use at once and, after its grace period, cannot be undone.
#[utoipa::path(post, path = "/v1/privacy/requests", tag = "privacy", params(TenantHeader),
    request_body = NewPrivacyRequest,
    responses((status = 201, body = PrivacyRequestView), (status = 400, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn add_request(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<NewPrivacyRequest>,
) -> Answer<Response> {
    Ok((StatusCode::CREATED, Json(make_request(&state, &admin, body).await?)).into_response())
}

/// One request (needs `privacy.manage`).
#[utoipa::path(get, path = "/v1/privacy/requests/{id}", tag = "privacy", params(TenantHeader),
    responses((status = 200, body = PrivacyRequestView), (status = 404, body = Problem)))]
pub(crate) async fn get_request(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(name): Path<String>,
) -> Answer<Response> {
    Ok(Json(request(&state, &admin, &name).await?).into_response())
}

/// Withdraws a request that has not begun to do anything final (needs `privacy.manage` and every permission the account
/// holds): an erasure during its grace period.
#[utoipa::path(post, path = "/v1/privacy/requests/{id}/withdraw", tag = "privacy", params(TenantHeader),
    responses((status = 200, body = PrivacyRequestView), (status = 400, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn withdraw(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(name): Path<String>,
) -> Answer<Response> {
    Ok(Json(withdraw_request(&state, &admin, &name).await?).into_response())
}

/// The archive of a finished export, a ZIP file (needs `privacy.manage`, every permission the account holds, and a login
/// not older than 15 minutes). Fetching it is in the audit log.
#[utoipa::path(get, path = "/v1/privacy/requests/{id}/export", tag = "privacy", params(TenantHeader),
    responses((status = 200, content_type = "application/zip", body = Vec<u8>), (status = 401, body = Problem),
        (status = 404, body = Problem)))]
pub(crate) async fn download(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(name): Path<String>,
) -> Answer<Response> {
    let found = of_tenant(&acting(&state, &admin, None)?, &admin, &name).await?;
    state.identity.require_recent(&admin).await?;
    let privacy = acting(&state, &admin, Uuid::parse_str(&found.subject).ok())?;
    archive(&privacy, admin.instance(), &found, &admin.creator()).await
}

/// The holds in force (needs `privacy.manage`).
#[utoipa::path(get, path = "/v1/privacy/holds", tag = "privacy", params(TenantHeader, PageParams),
    responses((status = 200, body = List<PrivacyHoldView>), (status = 403, body = Problem)))]
pub(crate) async fn list_holds(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part(&page, holds(&state, &admin).await, PrivacyHoldView::key)
}

/// Sets a hold on what is kept about an account, or on a kind of data in the tenant (needs `privacy.manage`): no
/// erasure and no retention period removes it until the hold ends.
#[utoipa::path(post, path = "/v1/privacy/holds", tag = "privacy", params(TenantHeader), request_body = NewPrivacyHold,
    responses((status = 201, body = PrivacyHoldView), (status = 400, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn add_hold(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<NewPrivacyHold>,
) -> Answer<Response> {
    Ok((StatusCode::CREATED, Json(set_hold(&state, &admin, body).await?)).into_response())
}

/// One hold in force (needs `privacy.manage`).
#[utoipa::path(get, path = "/v1/privacy/holds/{id}", tag = "privacy", params(TenantHeader),
    responses((status = 200, body = PrivacyHoldView), (status = 404, body = Problem)))]
pub(crate) async fn get_hold(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(name): Path<String>,
) -> Answer<Response> {
    Ok(Json(hold(&state, &admin, &name).await?).into_response())
}

/// Lifts a hold (needs `privacy.manage`). Erasures it kept back go on within minutes.
#[utoipa::path(delete, path = "/v1/privacy/holds/{id}", tag = "privacy", params(TenantHeader),
    responses((status = 204), (status = 404, body = Problem)))]
pub(crate) async fn remove_hold(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(name): Path<String>,
) -> Answer<Response> {
    Ok(no_content(lift_hold(&state, &admin, &name).await?))
}

/// The tenant's rules of how long kinds of data are kept (needs `privacy.manage`).
#[utoipa::path(get, path = "/v1/privacy/retention", tag = "privacy", params(TenantHeader, PageParams),
    responses((status = 200, body = List<PrivacyRetentionView>), (status = 403, body = Problem)))]
pub(crate) async fn list_retention(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part(&page, retention(&state, &admin).await, PrivacyRetentionView::key)
}

/// Sets how long a kind of data is kept (needs `privacy.manage`). kernoid applies `mail.trash`, `mail.junk` and
/// `files.trash`; other kinds are those of programs, which apply them themselves.
#[utoipa::path(put, path = "/v1/privacy/retention/{kind}", tag = "privacy", params(TenantHeader),
    request_body = PrivacyRetentionDays, responses((status = 204), (status = 400, body = Problem)))]
pub(crate) async fn put_retention(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(kind): Path<String>,
    Json(days): Json<PrivacyRetentionDays>,
) -> Answer<Response> {
    let rule = Rule { kind, minimum_days: days.minimum_days, maximum_days: days.maximum_days };
    Ok(no_content(set_retention(&state, &admin, rule).await?))
}

/// Removes the rule of a kind of data (needs `privacy.manage`): it is kept until someone deletes it.
#[utoipa::path(delete, path = "/v1/privacy/retention/{kind}", tag = "privacy", params(TenantHeader),
    responses((status = 204), (status = 403, body = Problem)))]
pub(crate) async fn remove_retention(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(kind): Path<String>,
) -> Answer<Response> {
    let rule = Rule { kind, minimum_days: None, maximum_days: None };
    Ok(no_content(set_retention(&state, &admin, rule).await?))
}

/// The periods of requests in the tenant (needs `privacy.manage`).
#[utoipa::path(get, path = "/v1/privacy/periods", tag = "privacy", params(TenantHeader),
    responses((status = 200, body = PrivacyPeriodsView), (status = 403, body = Problem)))]
pub(crate) async fn get_periods(State(state): State<AppState>, AdminSession(admin): AdminSession) -> Answer<Response> {
    Ok(Json(periods(&state, &admin).await?).into_response())
}

/// Sets the periods of requests in the tenant (needs `privacy.manage`). They count for what is asked from now on, and the
/// grace period for erasures that have not entered theirs.
#[utoipa::path(put, path = "/v1/privacy/periods", tag = "privacy", params(TenantHeader),
    request_body = PrivacyPeriodsView,
    responses((status = 200, body = PrivacyPeriodsView), (status = 400, body = Problem)))]
pub(crate) async fn put_periods(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<PrivacyPeriodsView>,
) -> Answer<Response> {
    Ok(Json(set_periods(&state, &admin, body).await?).into_response())
}

/// Every version of the tenant's consent texts (needs `privacy.manage`).
#[utoipa::path(get, path = "/v1/privacy/consent-texts", tag = "privacy", params(TenantHeader, PageParams),
    responses((status = 200, body = List<ConsentTextView>), (status = 403, body = Problem)))]
pub(crate) async fn list_texts(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part(&page, consent_texts(&state, &admin).await, ConsentTextView::key)
}

/// Publishes a consent text, or the next version of one (needs `privacy.manage`). A version is never changed.
#[utoipa::path(post, path = "/v1/privacy/consent-texts", tag = "privacy", params(TenantHeader),
    request_body = NewConsentText,
    responses((status = 201, body = ConsentTextView), (status = 400, body = Problem)))]
pub(crate) async fn add_text(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<NewConsentText>,
) -> Answer<Response> {
    Ok((StatusCode::CREATED, Json(publish_text(&state, &admin, body).await?)).into_response())
}

/// What an account agreed to and withdrew, oldest first (needs `privacy.manage`).
#[utoipa::path(get, path = "/v1/accounts/{id}/consent-decisions", tag = "privacy", params(TenantHeader),
    responses((status = 200, body = [ConsentDecisionView]), (status = 404, body = Problem)))]
pub(crate) async fn list_decisions(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(account): Path<String>,
) -> Answer<Response> {
    Ok(Json(decisions(&state, &admin, &account).await?).into_response())
}

/// Records that an account agreed to a version of a text, or withdrew – decided by itself elsewhere, or by someone for
/// it (needs `privacy.manage` and every permission the account holds).
#[utoipa::path(post, path = "/v1/accounts/{id}/consent-decisions", tag = "privacy", params(TenantHeader),
    request_body = NewConsentDecision,
    responses((status = 204), (status = 400, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn add_decision(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(account): Path<String>,
    Json(body): Json<NewConsentDecision>,
) -> Answer<Response> {
    Ok(no_content(decide(&state, &admin, &account, body).await?))
}

/// The records of finished erasures (needs `privacy.manage`): when what was erased and held back, not whose it was.
#[utoipa::path(get, path = "/v1/privacy/erasures", tag = "privacy", params(TenantHeader, PageParams),
    responses((status = 200, body = List<ErasureRecordView>), (status = 403, body = Problem)))]
pub(crate) async fn list_records(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part(&page, records(&state, &admin).await, ErasureRecordView::key)
}

/// The kinds of data kernoid keeps about people (needs `privacy.manage`).
#[utoipa::path(get, path = "/v1/privacy/kinds", tag = "privacy", params(TenantHeader),
    responses((status = 200, body = [PrivacyKindView]), (status = 403, body = Problem)))]
pub(crate) async fn list_kinds(State(state): State<AppState>, AdminSession(admin): AdminSession) -> Answer<Response> {
    Ok(Json(inventory(&state, &admin)?).into_response())
}

/// One's own requests, newest first.
#[utoipa::path(get, path = "/v1/account/privacy/requests", tag = "account",
    responses((status = 200, body = [PrivacyRequestView]), (status = 401, body = Problem)))]
pub(crate) async fn list_own(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
) -> Answer<Response> {
    Ok(Json(own_requests(&state, instance.id, &token).await?).into_response())
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub(crate) struct OwnPrivacyRequest {
    /// `export` or `erase`.
    kind: String,
}

/// Asks for an archive of everything kept about oneself, or for its erasure; needs a login not older than 15 minutes. An
/// erasure ends every session within minutes; until its grace period is over, the administrators of the tenant can still
/// withdraw it – after that it cannot be undone.
#[utoipa::path(post, path = "/v1/account/privacy/requests", tag = "account", request_body = OwnPrivacyRequest,
    responses((status = 201, body = PrivacyRequestView), (status = 400, body = Problem), (status = 401, body = Problem)))]
pub(crate) async fn ask_own(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
    Json(body): Json<OwnPrivacyRequest>,
) -> Answer<Response> {
    Ok((StatusCode::CREATED, Json(ask(&state, instance.id, &token, &body.kind).await?)).into_response())
}

/// Withdraws a request one made oneself, as long as nothing was done and one can still log in.
#[utoipa::path(post, path = "/v1/account/privacy/requests/{id}/withdraw", tag = "account",
    responses((status = 200, body = PrivacyRequestView), (status = 400, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn withdraw_mine(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
    Path(name): Path<String>,
) -> Answer<Response> {
    Ok(Json(withdraw_own(&state, instance.id, &token, &name).await?).into_response())
}

/// The archive of one's own export, a ZIP file; needs a login not older than 15 minutes.
#[utoipa::path(get, path = "/v1/account/privacy/requests/{id}/export", tag = "account",
    responses((status = 200, content_type = "application/zip", body = Vec<u8>), (status = 401, body = Problem),
        (status = 404, body = Problem)))]
pub(crate) async fn download_own(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
    Path(name): Path<String>,
) -> Answer<Response> {
    let account = own(&state, instance.id, &token, true).await?;
    let privacy = of(&state)?;
    let found = own_request(privacy, &account, &name).await?;
    archive(privacy, instance.id, &found, &format!("account:{}", account.id)).await
}

/// The texts of one's tenant in their newest versions, and what one agreed to.
#[utoipa::path(get, path = "/v1/account/privacy/consents", tag = "account",
    responses((status = 200, body = [OwnConsentTextView]), (status = 401, body = Problem)))]
pub(crate) async fn list_own_consents(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
) -> Answer<Response> {
    Ok(Json(own_consents(&state, instance.id, &token).await?).into_response())
}

/// Agrees to a version of a text, or withdraws.
#[utoipa::path(post, path = "/v1/account/privacy/consents", tag = "account", request_body = NewConsentDecision,
    responses((status = 204), (status = 400, body = Problem), (status = 401, body = Problem)))]
pub(crate) async fn decide_mine(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
    Json(body): Json<NewConsentDecision>,
) -> Answer<Response> {
    Ok(no_content(decide_own(&state, instance.id, &token, body).await?))
}
