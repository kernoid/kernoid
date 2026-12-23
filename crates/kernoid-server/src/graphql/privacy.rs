// SPDX-License-Identifier: AGPL-3.0-or-later
//! Privacy in GraphQL (KPR 0020) – the operations of `crate::privacy`, with the same checks as the REST routes. The
//! archive of an export is fetched over REST only.

use async_graphql::{Context, Object};
use kernoid_platform::privacy::kernoid_privacy::retention::Rule;

use super::{admin::admin, instance, paged, state, token};
use crate::{
    admin::List,
    privacy::{
        self, ConsentDecisionView, ConsentTextView, ErasureRecordView, NewConsentDecision, NewConsentText,
        NewPrivacyHold, NewPrivacyRequest, OwnConsentTextView, OwnPrivacyView, PrivacyHoldView, PrivacyKindView,
        PrivacyOwnRequestsView, PrivacyPeriodsView, PrivacyRequestView, PrivacyRetentionView,
    },
};

#[derive(Default)]
pub struct PrivacyQuery;

#[Object]
impl PrivacyQuery {
    /// The requests about accounts of the tenant (needs `privacy.manage`).
    async fn privacy_requests(
        &self,
        context: &Context<'_>,
        #[graphql(default)] open: bool,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<PrivacyRequestView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = privacy::requests(state(context)?, &admin, open).await?;
        Ok(List::part(&page, list, PrivacyRequestView::key))
    }

    /// One request (needs `privacy.manage`).
    async fn privacy_request(&self, context: &Context<'_>, id: String) -> async_graphql::Result<PrivacyRequestView> {
        let (_, admin) = admin(context).await?;
        Ok(privacy::request(state(context)?, &admin, &id).await?)
    }

    /// The holds in force (needs `privacy.manage`).
    async fn privacy_holds(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<PrivacyHoldView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::part(&page, privacy::holds(state(context)?, &admin).await?, PrivacyHoldView::key))
    }

    /// One hold in force (needs `privacy.manage`).
    async fn privacy_hold(&self, context: &Context<'_>, id: String) -> async_graphql::Result<PrivacyHoldView> {
        let (_, admin) = admin(context).await?;
        Ok(privacy::hold(state(context)?, &admin, &id).await?)
    }

    /// The tenant's rules of how long kinds of data are kept (needs `privacy.manage`).
    async fn privacy_retention(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<PrivacyRetentionView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::part(&page, privacy::retention(state(context)?, &admin).await?, PrivacyRetentionView::key))
    }

    /// How long a kind of data is kept (needs `privacy.manage`); an error without a rule.
    async fn privacy_retention_rule(
        &self,
        context: &Context<'_>,
        kind: String,
    ) -> async_graphql::Result<PrivacyRetentionView> {
        let (_, admin) = admin(context).await?;
        Ok(privacy::retention_of(state(context)?, &admin, &kind).await?)
    }

    /// The periods of requests in the tenant (needs `privacy.manage`).
    async fn privacy_periods(&self, context: &Context<'_>) -> async_graphql::Result<PrivacyPeriodsView> {
        let (_, admin) = admin(context).await?;
        Ok(privacy::periods(state(context)?, &admin).await?)
    }

    /// What the people of the tenant may ask for themselves (needs `privacy.manage`).
    async fn privacy_own_requests(&self, context: &Context<'_>) -> async_graphql::Result<PrivacyOwnRequestsView> {
        let (_, admin) = admin(context).await?;
        Ok(privacy::allowed_requests(state(context)?, &admin).await?)
    }

    /// Every version of the tenant's consent texts (needs `privacy.manage`).
    async fn consent_texts(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<ConsentTextView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::part(&page, privacy::consent_texts(state(context)?, &admin).await?, ConsentTextView::key))
    }

    /// One version of a consent text (needs `privacy.manage`).
    async fn consent_text(
        &self,
        context: &Context<'_>,
        id: String,
        version: u32,
    ) -> async_graphql::Result<ConsentTextView> {
        let (_, admin) = admin(context).await?;
        Ok(privacy::consent_text(state(context)?, &admin, &id, version).await?)
    }

    /// What an account agreed to and withdrew, oldest first (needs `privacy.manage`).
    async fn consent_decisions(
        &self,
        context: &Context<'_>,
        account: String,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<ConsentDecisionView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = privacy::decisions(state(context)?, &admin, &account).await?;
        Ok(List::part(&page, list, ConsentDecisionView::key))
    }

    /// The records of finished erasures (needs `privacy.manage`): when what was erased and held back, not whose it was.
    async fn erasure_records(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<ErasureRecordView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::part(&page, privacy::records(state(context)?, &admin).await?, ErasureRecordView::key))
    }

    /// The kinds of data kernoid keeps about people (needs `privacy.manage`).
    async fn privacy_kinds(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<PrivacyKindView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::part(&page, privacy::inventory(state(context)?, &admin)?, PrivacyKindView::key))
    }

    /// One kind of data kernoid keeps about people (needs `privacy.manage`).
    async fn privacy_kind(&self, context: &Context<'_>, kind: String) -> async_graphql::Result<PrivacyKindView> {
        let (_, admin) = admin(context).await?;
        Ok(privacy::kind_of_data(state(context)?, &admin, &kind)?)
    }

    /// The record of one erasure, by the id of its request (needs `privacy.manage`).
    async fn erasure_record(&self, context: &Context<'_>, id: String) -> async_graphql::Result<ErasureRecordView> {
        let (_, admin) = admin(context).await?;
        Ok(privacy::record(state(context)?, &admin, &id).await?)
    }

    /// What one may ask for oneself: whether the tenant lets its people ask for their own erasure.
    async fn my_privacy(&self, context: &Context<'_>) -> async_graphql::Result<OwnPrivacyView> {
        Ok(privacy::own_privacy(state(context)?, instance(context)?.id, token(context)?).await?)
    }

    /// One's own requests, newest first.
    async fn my_privacy_requests(&self, context: &Context<'_>) -> async_graphql::Result<Vec<PrivacyRequestView>> {
        Ok(privacy::own_requests(state(context)?, instance(context)?.id, token(context)?).await?)
    }

    /// The texts of one's tenant in their newest versions, and what one agreed to.
    async fn my_consent_texts(&self, context: &Context<'_>) -> async_graphql::Result<Vec<OwnConsentTextView>> {
        Ok(privacy::own_consents(state(context)?, instance(context)?.id, token(context)?).await?)
    }
}

#[derive(Default)]
pub struct PrivacyMutation;

#[Object]
impl PrivacyMutation {
    /// Asks to export, erase, restrict or release what is kept about an account (needs `privacy.manage` and every
    /// permission the account holds). An erasure cannot be undone after its grace period.
    async fn add_privacy_request(
        &self,
        context: &Context<'_>,
        request: NewPrivacyRequest,
    ) -> async_graphql::Result<PrivacyRequestView> {
        let (_, admin) = admin(context).await?;
        Ok(privacy::make_request(state(context)?, &admin, request)
            .await
            .map_err(|failure| failure.within("request"))?)
    }

    /// Withdraws a request that has not begun to do anything final (needs `privacy.manage` and every permission the
    /// account holds).
    async fn withdraw_privacy_request(
        &self,
        context: &Context<'_>,
        id: String,
    ) -> async_graphql::Result<PrivacyRequestView> {
        let (_, admin) = admin(context).await?;
        Ok(privacy::withdraw_request(state(context)?, &admin, &id).await?)
    }

    /// Sets a hold on what is kept about an account, or on a kind of data in the tenant (needs `privacy.manage`).
    async fn add_privacy_hold(
        &self,
        context: &Context<'_>,
        hold: NewPrivacyHold,
    ) -> async_graphql::Result<PrivacyHoldView> {
        let (_, admin) = admin(context).await?;
        Ok(privacy::set_hold(state(context)?, &admin, hold).await.map_err(|failure| failure.within("hold"))?)
    }

    /// Lifts a hold (needs `privacy.manage`). Erasures it kept back go on within minutes.
    async fn lift_privacy_hold(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        privacy::lift_hold(state(context)?, &admin, &id).await?;
        Ok(true)
    }

    /// Sets how long a kind of data is kept (needs `privacy.manage`); without days the rule is removed.
    async fn set_privacy_retention(
        &self,
        context: &Context<'_>,
        kind: String,
        minimum_days: Option<u32>,
        maximum_days: Option<u32>,
    ) -> async_graphql::Result<Option<PrivacyRetentionView>> {
        let (_, admin) = admin(context).await?;
        let state = state(context)?;
        if minimum_days.is_none() && maximum_days.is_none() {
            privacy::end_retention(state, &admin, &kind).await?;
            return Ok(None);
        }
        Ok(Some(privacy::set_retention(state, &admin, Rule { kind, minimum_days, maximum_days }).await?))
    }

    /// Sets the periods of requests in the tenant (needs `privacy.manage`).
    async fn set_privacy_periods(
        &self,
        context: &Context<'_>,
        periods: PrivacyPeriodsView,
    ) -> async_graphql::Result<PrivacyPeriodsView> {
        let (_, admin) = admin(context).await?;
        Ok(privacy::set_periods(state(context)?, &admin, periods).await.map_err(|failure| failure.within("periods"))?)
    }

    /// Sets what the people of the tenant may ask for themselves (needs `privacy.manage`). Requests already made go on
    /// and can still be withdrawn.
    async fn set_privacy_own_requests(
        &self,
        context: &Context<'_>,
        own_requests: PrivacyOwnRequestsView,
    ) -> async_graphql::Result<PrivacyOwnRequestsView> {
        let (_, admin) = admin(context).await?;
        Ok(privacy::allow_requests(state(context)?, &admin, own_requests).await?)
    }

    /// Publishes a consent text, or the next version of one (needs `privacy.manage`).
    async fn publish_consent_text(
        &self,
        context: &Context<'_>,
        text: NewConsentText,
    ) -> async_graphql::Result<ConsentTextView> {
        let (_, admin) = admin(context).await?;
        Ok(privacy::publish_text(state(context)?, &admin, text).await.map_err(|failure| failure.within("text"))?)
    }

    /// Records that an account agreed to a version of a text, or withdrew (needs `privacy.manage` and every permission
    /// the account holds).
    async fn add_consent_decision(
        &self,
        context: &Context<'_>,
        account: String,
        decision: NewConsentDecision,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        privacy::decide(state(context)?, &admin, &account, decision)
            .await
            .map_err(|failure| failure.within("decision"))?;
        Ok(true)
    }

    /// Asks for an archive of everything kept about oneself (`export`), or for its erasure (`erase`); needs a login not
    /// older than 15 minutes. An erasure cannot be undone after its grace period; a tenant can switch off that its people
    /// ask for theirs (`myPrivacy`).
    async fn request_my_privacy(
        &self,
        context: &Context<'_>,
        kind: String,
    ) -> async_graphql::Result<PrivacyRequestView> {
        Ok(privacy::ask(state(context)?, instance(context)?.id, token(context)?, &kind).await?)
    }

    /// Withdraws a request one made oneself, as long as nothing was done and one can still log in.
    async fn withdraw_my_privacy_request(
        &self,
        context: &Context<'_>,
        id: String,
    ) -> async_graphql::Result<PrivacyRequestView> {
        Ok(privacy::withdraw_own(state(context)?, instance(context)?.id, token(context)?, &id).await?)
    }

    /// Agrees to a version of a text of one's tenant, or withdraws.
    async fn decide_my_consent(
        &self,
        context: &Context<'_>,
        decision: NewConsentDecision,
    ) -> async_graphql::Result<bool> {
        privacy::decide_own(state(context)?, instance(context)?.id, token(context)?, decision)
            .await
            .map_err(|failure| failure.within("decision"))?;
        Ok(true)
    }
}
