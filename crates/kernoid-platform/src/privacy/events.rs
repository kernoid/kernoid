// SPDX-License-Identifier: AGPL-3.0-or-later
//! The events of privacy (KPR 0020): requests, holds, a tenant's policy (retention and periods), consent texts and
//! consents – each in the tenant's audit log, each with a read model in its `privacy_` table, kept current inline.

use jiff::Timestamp;
use kernoid_db::{
    BoxFuture, Changes, Object, Tx, Value,
    op::{is, one_of},
};
use kernoid_privacy::{
    request::{Kind, Periods, State},
    retention::Covers,
};
use kernoid_store::events::{
    Error, Event,
    aggregate::{Aggregate, DomainEvent},
};
use serde::{Deserialize, Serialize};

use super::{
    AlreadyOpen, PrivacyError, of_subject,
    tables::{OPEN, consent_texts, consents, erased, holds, lock_policy, requests, retention, settings},
    unhex,
};

/// Brings the read models up to date with events, in the transaction that writes them.
pub(super) type Project = for<'c, 'd> fn(&'c mut Tx<'d>, &'c [Event]) -> BoxFuture<'c, Result<(), PrivacyError>>;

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

/// What an event adds is new: there already, the event and the tables contradict each other.
fn added(new: bool) -> Result<(), PrivacyError> {
    if new { Ok(()) } else { Err(PrivacyError::Corrupt("an event adds what is there already")) }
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

/// As [`project_requests`], for a request somebody makes: refused if one of its kind is open for the subject. Whoever else
/// asks at the same moment waits for the tenant's policy, and then sees this one.
pub(super) fn project_only_request<'c>(
    tx: &'c mut Tx<'_>,
    events: &'c [Event],
) -> BoxFuture<'c, Result<(), PrivacyError>> {
    Box::pin(async move {
        for event in events {
            if let RequestEvent::Requested { subject, kind, .. } = decode::<RequestEvent>(event)? {
                let (instance, owner) = (event.aggregate.instance_id, event.owner);
                lock_policy(tx, instance, owner).await?;
                let open = of_subject(instance, owner, &subject).when(is("kind", kind.as_str()));
                if tx.first(open.when(one_of("state", OPEN))).await?.is_some() {
                    return Err(PrivacyError::Events(Error::Refused(Box::new(AlreadyOpen(kind)))));
                }
            }
        }
        project_requests(tx, events).await
    })
}

pub(super) fn project_requests<'c>(tx: &'c mut Tx<'_>, events: &'c [Event]) -> BoxFuture<'c, Result<(), PrivacyError>> {
    Box::pin(async move {
        for event in events {
            let (id, at) = (uuid_of(event)?, event.created_at);
            match decode::<RequestEvent>(event)? {
                RequestEvent::Requested { subject, kind, requested_by, due } => {
                    let request = Object::new()
                        .set("id", id)
                        .set("instance_id", event.aggregate.instance_id)
                        .set("owner", event.owner)
                        .set("subject", subject)
                        .set("kind", kind.as_str())
                        .set("state", State::Requested.as_str())
                        .set("requested_by", requested_by)
                        .set("requested_at", at)
                        .set("due_at", Value::from(due))
                        .set("state_since", at);
                    added(tx.insert(requests(), request).await?)?;
                }
                RequestEvent::Moved { state, grace_ends, held_until } => {
                    let mut moved = Changes::new()
                        .set("state", state.as_str())
                        .set("state_since", at)
                        .set("held_until", Value::from(held_until))
                        .set("attempts", 0)
                        .clear("last_error");
                    if let Some(grace_ends) = grace_ends {
                        moved = moved.set("grace_ends_at", grace_ends);
                    }
                    tx.change(requests().at([id]), moved).await?;
                }
                RequestEvent::Collected => {}
                RequestEvent::Exported { object, manifest, expires, size } => {
                    let exported = Changes::new()
                        .set("export_object", object)
                        .set("export_manifest", manifest)
                        .set("export_expires_at", expires)
                        .set("export_size", size as i64);
                    tx.change(requests().at([id]), exported).await?;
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
    Set {
        covers: Covers,
        /// Of an object: the kind of data it was of when the hold was set.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        object_kind: Option<String>,
        reason: String,
        end: Option<Timestamp>,
    },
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

pub(super) fn project_holds<'c>(tx: &'c mut Tx<'_>, events: &'c [Event]) -> BoxFuture<'c, Result<(), PrivacyError>> {
    Box::pin(async move {
        for event in events {
            let id = uuid_of(event)?;
            match decode::<HoldEvent>(event)? {
                HoldEvent::Set { covers, object_kind, reason, end } => {
                    let instance = event.aggregate.instance_id;
                    // Waits for a deletion that is being accepted, and the other way round.
                    lock_policy(tx, instance, event.owner).await?;
                    let (covers_type, covers_id) = covers_parts(&covers);
                    let hold = Object::new()
                        .set("id", id)
                        .set("instance_id", instance)
                        .set("owner", event.owner)
                        .set("covers_type", covers_type)
                        .set("covers_id", covers_id)
                        .set("object_kind", object_kind)
                        .set("reason", reason)
                        .set("ends_at", Value::from(end))
                        .set("set_by", &event.creator)
                        .set("set_at", event.created_at);
                    added(tx.insert(holds(), hold).await?)?;
                }
                HoldEvent::Lifted => {
                    let lifted = Changes::new().set("lifted_at", event.created_at);
                    tx.change(holds().at([id]), lifted).await?;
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
    /// Somebody erased, or the tenant itself, was taken off the list of erased subjects (KPR 0020, 4.4): a restored backup
    /// has them back on purpose.
    #[serde(rename = "privacy.brought_back")]
    BroughtBack { subject_hashes: Vec<String> },
}

impl DomainEvent for PolicyEvent {}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Policy;

impl Aggregate for Policy {
    const TYPE: &'static str = "privacy_policy";
    type Event = PolicyEvent;

    fn apply(&mut self, _event: PolicyEvent) {}
}

pub(super) fn project_policy<'c>(tx: &'c mut Tx<'_>, events: &'c [Event]) -> BoxFuture<'c, Result<(), PrivacyError>> {
    Box::pin(async move {
        for event in events {
            let (instance, owner) = (event.aggregate.instance_id, event.owner);
            let set = |changes: Changes| (settings().at([instance, owner]), changes);
            match decode::<PolicyEvent>(event)? {
                PolicyEvent::RetentionSet { kind, minimum_days, maximum_days } => {
                    let rule = Object::new()
                        .set("instance_id", instance)
                        .set("owner", owner)
                        .set("kind", kind)
                        .set("minimum_days", Value::from(minimum_days))
                        .set("maximum_days", Value::from(maximum_days));
                    tx.put(retention(), rule).await?;
                }
                PolicyEvent::RetentionRemoved { kind } => {
                    let rule = [Value::from(instance), Value::from(owner), Value::from(kind)];
                    tx.remove(retention().at(rule)).await?;
                }
                PolicyEvent::PeriodsSet { periods } => {
                    let periods = serde_json::to_value(periods).map_err(|error| Error::Encode(error.to_string()))?;
                    lock_policy(tx, instance, owner).await?;
                    let (one, changes) = set(Changes::new().set("periods", periods));
                    tx.change(one, changes).await?;
                }
                PolicyEvent::OwnErasureSet { allowed } => {
                    lock_policy(tx, instance, owner).await?;
                    let (one, changes) = set(Changes::new().set("own_erasure", allowed));
                    tx.change(one, changes).await?;
                }
                PolicyEvent::BroughtBack { subject_hashes } => {
                    for hash in subject_hashes {
                        let hash = unhex(&hash).ok_or(PrivacyError::Corrupt("the hash of an erased subject"))?;
                        tx.remove(erased().at([Value::from(instance), Value::from(hash)])).await?;
                    }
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

pub(super) fn project_consent_texts<'c>(
    tx: &'c mut Tx<'_>,
    events: &'c [Event],
) -> BoxFuture<'c, Result<(), PrivacyError>> {
    Box::pin(async move {
        for event in events {
            let ConsentTextEvent::Published { text, version, texts, covers } = decode(event)?;
            let encode = |value: serde_json::Result<serde_json::Value>| value.map_err(|e| Error::Encode(e.to_string()));
            let text = Object::new()
                .set("instance_id", event.aggregate.instance_id)
                .set("owner", event.owner)
                .set("text_id", text)
                .set("version", version)
                .set("texts", encode(serde_json::to_value(texts))?)
                .set("covers", encode(serde_json::to_value(covers))?);
            added(tx.insert(consent_texts(), text).await?)?;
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

pub(super) fn project_consents<'c>(tx: &'c mut Tx<'_>, events: &'c [Event]) -> BoxFuture<'c, Result<(), PrivacyError>> {
    Box::pin(async move {
        for event in events {
            let (text, version, given, by) = match decode::<ConsentEvent>(event)? {
                ConsentEvent::Given { text, version, by } => (text, version, true, by),
                ConsentEvent::Withdrawn { text, version, by } => (text, version, false, by),
            };
            let decision = Object::new()
                .set("instance_id", event.aggregate.instance_id)
                .set("owner", event.owner)
                .set("subject", &event.aggregate.aggregate_id)
                .set("sequence", event.sequence)
                .set("text_id", text)
                .set("version", version)
                .set("given", given)
                .set("on_behalf", by.is_some_and(|by| !by.is_empty()))
                .set("at", event.created_at);
            added(tx.insert(consents(), decision).await?)?;
        }
        Ok(())
    })
}
