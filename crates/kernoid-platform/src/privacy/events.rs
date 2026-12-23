// SPDX-License-Identifier: AGPL-3.0-or-later
//! The events of privacy (KPR 0020): requests, holds, a tenant's policy (retention and periods), consent texts and
//! consents – each in the tenant's audit log, each with a read model in its `privacy_` table, kept current inline.

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use kernoid_privacy::{
    request::{Kind, Periods, State},
    retention::Covers,
};
use kernoid_store::events::{
    Error, Event, InlineFuture,
    aggregate::{Aggregate, DomainEvent},
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

fn decode<E: DomainEvent>(event: &Event) -> Result<E, Error> {
    E::decode(&event.event_type, event.revision, event.payload.clone())
}

fn uuid_of(event: &Event) -> Result<uuid::Uuid, Error> {
    event.aggregate.aggregate_id.parse().map_err(|_| Error::Decode {
        event_type: event.event_type.clone(),
        revision: event.revision,
        message: "the aggregate id is not a UUID".into(),
    })
}

// --- requests -------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum RequestEvent {
    /// A subject's request; `requested_by` is an account id, `operator` or a program's service account.
    #[serde(rename = "privacy.requested")]
    Requested { subject: String, kind: Kind, requested_by: String, due: Option<Timestamp> },
    /// The request moved on.
    #[serde(rename = "privacy.request_moved")]
    Moved {
        state: State,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grace_ends: Option<Timestamp>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        held_until: Option<Timestamp>,
    },
    /// The archive of an export: the key its parts lie below, its size, the hash of its manifest, when its link
    /// expires.
    #[serde(rename = "privacy.exported")]
    Exported { object: String, manifest: String, expires: Timestamp, size: u64 },
    /// Someone fetched the archive.
    #[serde(rename = "privacy.export_collected")]
    Collected,
}

impl DomainEvent for RequestEvent {}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Request {
    pub exists: bool,
    pub subject: String,
    pub kind: Option<Kind>,
    pub state: Option<State>,
}

impl Aggregate for Request {
    const TYPE: &'static str = "privacy_request";
    type Event = RequestEvent;

    fn apply(&mut self, event: RequestEvent) {
        match event {
            RequestEvent::Requested { subject, kind, .. } => {
                *self = Request { exists: true, subject, kind: Some(kind), state: Some(State::Requested) }
            }
            RequestEvent::Moved { state, .. } => self.state = Some(state),
            RequestEvent::Exported { .. } | RequestEvent::Collected => {}
        }
    }
}

pub(crate) fn project_requests<'c>(connection: &'c mut PgConnection, events: &'c [Event]) -> InlineFuture<'c> {
    Box::pin(async move {
        for event in events {
            let id = uuid_of(event)?;
            let at = event.created_at.to_sqlx();
            match decode::<RequestEvent>(event)? {
                RequestEvent::Requested { subject, kind, requested_by, due } => {
                    sqlx::query!(
                        "INSERT INTO privacy_requests (id, instance_id, owner, subject, kind, state, requested_by,
                                                       requested_at, due_at, state_since)
                         VALUES ($1, $2, $3, $4, $5, 'requested', $6, $7, $8, $7)",
                        id,
                        event.aggregate.instance_id,
                        event.owner,
                        subject,
                        kind.as_str(),
                        requested_by,
                        at,
                        due.map(|due| due.to_sqlx()),
                    )
                    .execute(&mut *connection)
                    .await?;
                }
                RequestEvent::Moved { state, grace_ends, held_until } => {
                    sqlx::query!(
                        "UPDATE privacy_requests
                         SET state = $2, state_since = $3, grace_ends_at = coalesce($4, grace_ends_at),
                             held_until = $5, attempts = 0, last_error = NULL
                         WHERE id = $1",
                        id,
                        state.as_str(),
                        at,
                        grace_ends.map(|t| t.to_sqlx()),
                        held_until.map(|t| t.to_sqlx()),
                    )
                    .execute(&mut *connection)
                    .await?;
                }
                RequestEvent::Collected => {}
                RequestEvent::Exported { object, manifest, expires, size } => {
                    sqlx::query!(
                        "UPDATE privacy_requests SET export_object = $2, export_manifest = $3, export_expires_at = $4,
                                                     export_size = $5
                         WHERE id = $1",
                        id,
                        object,
                        manifest,
                        expires.to_sqlx(),
                        size as i64,
                    )
                    .execute(&mut *connection)
                    .await?;
                }
            }
        }
        Ok(())
    })
}

// --- holds ----------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum HoldEvent {
    #[serde(rename = "privacy.hold_set")]
    Set { covers: Covers, reason: String, end: Option<Timestamp> },
    #[serde(rename = "privacy.hold_lifted")]
    Lifted,
}

impl DomainEvent for HoldEvent {}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct HoldState {
    pub exists: bool,
    pub lifted: bool,
}

impl Aggregate for HoldState {
    const TYPE: &'static str = "privacy_hold";
    type Event = HoldEvent;

    fn apply(&mut self, event: HoldEvent) {
        match event {
            HoldEvent::Set { .. } => self.exists = true,
            HoldEvent::Lifted => self.lifted = true,
        }
    }
}

fn covers_parts(covers: &Covers) -> (&'static str, &str) {
    match covers {
        Covers::Object(id) => ("object", id),
        Covers::Kind(kind) => ("kind", kind),
        Covers::Subject(subject) => ("subject", subject),
    }
}

pub(crate) fn project_holds<'c>(connection: &'c mut PgConnection, events: &'c [Event]) -> InlineFuture<'c> {
    Box::pin(async move {
        for event in events {
            let id = uuid_of(event)?;
            match decode::<HoldEvent>(event)? {
                HoldEvent::Set { covers, reason, end } => {
                    let (covers_type, covers_id) = covers_parts(&covers);
                    sqlx::query!(
                        "INSERT INTO privacy_holds (id, instance_id, owner, covers_type, covers_id, reason, ends_at,
                                                    set_by, set_at)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                        id,
                        event.aggregate.instance_id,
                        event.owner,
                        covers_type,
                        covers_id,
                        reason,
                        end.map(|t| t.to_sqlx()),
                        event.creator,
                        event.created_at.to_sqlx(),
                    )
                    .execute(&mut *connection)
                    .await?;
                }
                HoldEvent::Lifted => {
                    sqlx::query!(
                        "UPDATE privacy_holds SET lifted_at = $2 WHERE id = $1",
                        id,
                        event.created_at.to_sqlx()
                    )
                    .execute(&mut *connection)
                    .await?;
                }
            }
        }
        Ok(())
    })
}

// --- a tenant's policy ----------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum PolicyEvent {
    #[serde(rename = "privacy.retention_set")]
    RetentionSet { kind: String, minimum_days: Option<u32>, maximum_days: Option<u32> },
    #[serde(rename = "privacy.retention_removed")]
    RetentionRemoved { kind: String },
    #[serde(rename = "privacy.periods_set")]
    PeriodsSet { periods: Periods },
    /// Whether accounts may ask for their own erasure.
    #[serde(rename = "privacy.own_erasure_set")]
    OwnErasureSet { allowed: bool },
}

impl DomainEvent for PolicyEvent {}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Policy;

impl Aggregate for Policy {
    const TYPE: &'static str = "privacy_policy";
    type Event = PolicyEvent;

    fn apply(&mut self, _event: PolicyEvent) {}
}

pub(crate) fn project_policy<'c>(connection: &'c mut PgConnection, events: &'c [Event]) -> InlineFuture<'c> {
    Box::pin(async move {
        for event in events {
            let (instance, owner) = (event.aggregate.instance_id, event.owner);
            match decode::<PolicyEvent>(event)? {
                PolicyEvent::RetentionSet { kind, minimum_days, maximum_days } => {
                    sqlx::query!(
                        "INSERT INTO privacy_retention (instance_id, owner, kind, minimum_days, maximum_days)
                         VALUES ($1, $2, $3, $4, $5)
                         ON CONFLICT (instance_id, owner, kind)
                         DO UPDATE SET minimum_days = EXCLUDED.minimum_days, maximum_days = EXCLUDED.maximum_days",
                        instance,
                        owner,
                        kind,
                        minimum_days.map(|d| d as i32),
                        maximum_days.map(|d| d as i32),
                    )
                    .execute(&mut *connection)
                    .await?;
                }
                PolicyEvent::RetentionRemoved { kind } => {
                    sqlx::query!(
                        "DELETE FROM privacy_retention WHERE instance_id = $1 AND owner = $2 AND kind = $3",
                        instance,
                        owner,
                        kind
                    )
                    .execute(&mut *connection)
                    .await?;
                }
                PolicyEvent::PeriodsSet { periods } => {
                    let periods = serde_json::to_value(periods).map_err(|error| Error::Encode(error.to_string()))?;
                    sqlx::query!(
                        "INSERT INTO privacy_settings (instance_id, owner, periods) VALUES ($1, $2, $3)
                         ON CONFLICT (instance_id, owner) DO UPDATE SET periods = EXCLUDED.periods",
                        instance,
                        owner,
                        periods,
                    )
                    .execute(&mut *connection)
                    .await?;
                }
                PolicyEvent::OwnErasureSet { allowed } => {
                    sqlx::query!(
                        "INSERT INTO privacy_settings (instance_id, owner, own_erasure) VALUES ($1, $2, $3)
                         ON CONFLICT (instance_id, owner) DO UPDATE SET own_erasure = EXCLUDED.own_erasure",
                        instance,
                        owner,
                        allowed,
                    )
                    .execute(&mut *connection)
                    .await?;
                }
            }
        }
        Ok(())
    })
}

// --- consent texts and consents -------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum ConsentTextEvent {
    /// A new version of a text (`<tenant>/<text id>` is the aggregate).
    #[serde(rename = "privacy.consent_text_published")]
    Published { text: String, version: u32, texts: std::collections::BTreeMap<String, String>, covers: Vec<String> },
}

impl DomainEvent for ConsentTextEvent {}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct ConsentText {
    pub version: u32,
}

impl Aggregate for ConsentText {
    const TYPE: &'static str = "privacy_consent_text";
    type Event = ConsentTextEvent;

    fn apply(&mut self, event: ConsentTextEvent) {
        let ConsentTextEvent::Published { version, .. } = event;
        self.version = version;
    }
}

pub(crate) fn project_consent_texts<'c>(connection: &'c mut PgConnection, events: &'c [Event]) -> InlineFuture<'c> {
    Box::pin(async move {
        for event in events {
            let ConsentTextEvent::Published { text, version, texts, covers } = decode(event)?;
            let encode = |value: serde_json::Result<serde_json::Value>| value.map_err(|e| Error::Encode(e.to_string()));
            sqlx::query!(
                "INSERT INTO privacy_consent_texts (instance_id, owner, text_id, version, texts, covers)
                 VALUES ($1, $2, $3, $4, $5, $6)",
                event.aggregate.instance_id,
                event.owner,
                text,
                version as i32,
                encode(serde_json::to_value(texts))?,
                encode(serde_json::to_value(covers))?,
            )
            .execute(&mut *connection)
            .await?;
        }
        Ok(())
    })
}

/// The consents of one subject (the subject's id is the aggregate): who gave or withdrew them for the subject, when
/// it was someone else, is personal data and sealed under the subject's key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum ConsentEvent {
    #[serde(rename = "privacy.consent_given")]
    Given { text: String, version: u32, by: Option<String> },
    #[serde(rename = "privacy.consent_withdrawn")]
    Withdrawn { text: String, version: u32, by: Option<String> },
}

impl DomainEvent for ConsentEvent {
    fn erasable(_event_type: &str) -> &'static [&'static str] {
        &["by"]
    }

    fn erased(_event_type: &str, _member: &str) -> serde_json::Value {
        serde_json::Value::String(String::new())
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Consents;

impl Aggregate for Consents {
    const TYPE: &'static str = "privacy_consent";
    type Event = ConsentEvent;

    fn apply(&mut self, _event: ConsentEvent) {}
}

pub(crate) fn project_consents<'c>(connection: &'c mut PgConnection, events: &'c [Event]) -> InlineFuture<'c> {
    Box::pin(async move {
        for event in events {
            let (text, version, given, by) = match decode::<ConsentEvent>(event)? {
                ConsentEvent::Given { text, version, by } => (text, version, true, by),
                ConsentEvent::Withdrawn { text, version, by } => (text, version, false, by),
            };
            sqlx::query!(
                "INSERT INTO privacy_consents (instance_id, owner, subject, sequence, text_id, version, given, on_behalf, at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                event.aggregate.instance_id,
                event.owner,
                event.aggregate.aggregate_id,
                event.sequence,
                text,
                version as i32,
                given,
                by.is_some_and(|by| !by.is_empty()),
                event.created_at.to_sqlx(),
            )
            .execute(&mut *connection)
            .await?;
        }
        Ok(())
    })
}
