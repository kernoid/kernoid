// SPDX-License-Identifier: MIT
//! Time stamps kept with the log they date (KPR 0015, 1.6): an event of kind [`TIMESTAMP`] of the device that asked,
//! `{"kind": "kernoid_timestamp", "target": "sha256:…", "tsa": "<name>", "token": "<base64url of the DER>"}`.
//!
//! What is stamped is the canonical encoding of a signed checkpoint or head as a whole – its event and its signature –
//! ([`target_of`]): the stamp dates the signature too. `target` is SHA-256 over those bytes; it is not the event's
//! identity, which is SHA-256 over the event alone.

use kernoid_base::log::{
    Event, EventError,
    checkpoint::{CHECKPOINT, HEAD},
};
use kernoid_base::{Sha256Hash, base64url, from_base64url};
use kernoid_crypt::{pki::Transport, signed::Signed};
use serde_json::{Map, Value};

use crate::tsp::{StampError, Timestamp, TokenError, Tsa, stamp};

/// The kind of an event that keeps a time stamp.
pub const TIMESTAMP: &str = "kernoid_timestamp";

/// The bytes a time stamp of a signed object is over: its canonical encoding as a root object.
pub fn target_of(signed: &Signed) -> Vec<u8> {
    signed.to_canonical()
}

/// What a time stamp's `target` names a signed object by: SHA-256 over [`target_of`].
pub fn target_hash(signed: &Signed) -> Sha256Hash {
    Sha256Hash::of(&target_of(signed))
}

/// A time stamp as a log keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stamp {
    /// SHA-256 over the bytes stamped.
    pub target: Sha256Hash,
    /// The name of the TSA, as the operator configured it.
    pub tsa: String,
    /// The token.
    pub token: Timestamp,
}

impl Stamp {
    /// The payload of the event that keeps it – write it with `Log::append` or `Event::new`, in the log the stamp
    /// dates; sign it as any event of the device.
    pub fn payload(&self) -> Value {
        let mut members = Map::new();
        members.insert("kind".into(), TIMESTAMP.into());
        members.insert("target".into(), Value::String(self.target.to_string()));
        members.insert("tsa".into(), Value::String(self.tsa.clone()));
        members.insert("token".into(), Value::String(base64url(self.token.token())));
        Value::Object(members)
    }

    /// The time stamp an event of kind [`TIMESTAMP`] keeps; the token read, not yet checked.
    pub fn from_event(event: &Event) -> Result<Self, EventError> {
        let invalid = |what: &str| EventError::Payload(format!("not a time stamp: {what}"));
        if event.kind != TIMESTAMP {
            return Err(EventError::Payload(format!("an event of kind {:?} keeps no time stamp", event.kind)));
        }
        let text = |name: &str| event.members.get(name).and_then(Value::as_str).ok_or_else(|| invalid(name));
        if event.members.len() != 3 {
            return Err(invalid("members besides target, tsa and token"));
        }
        let target = text("target")?.parse().map_err(|_| invalid("target"))?;
        let tsa = text("tsa")?.to_owned();
        let token = from_base64url(text("token")?).ok_or_else(|| invalid("token"))?;
        let token = Timestamp::read(&token).map_err(|e| invalid(&e.to_string()))?;
        Ok(Stamp { target, tsa, token })
    }
}

/// Why a signed object cannot be stamped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StampSignedError {
    /// The object is no checkpoint or head.
    #[error("only checkpoints and heads are stamped")]
    Kind,
    /// Asking the TSA failed, or its reply is refused.
    #[error(transparent)]
    Stamp(#[from] StampError),
}

/// Asks `tsa` (named `name`) for a time stamp of a signed checkpoint or head (KPR 0015, 1.6). The stamp's
/// [`Stamp::payload`] then goes into the log the checkpoint describes.
pub fn stamp_signed(
    tsa: &Tsa,
    name: &str,
    signed: &Signed,
    transport: &dyn Transport,
) -> Result<Stamp, StampSignedError> {
    if signed.event().kind != CHECKPOINT && signed.event().kind != HEAD {
        return Err(StampSignedError::Kind);
    }
    let target = target_of(signed);
    let token = stamp(tsa, &target, transport)?;
    Ok(Stamp { target: Sha256Hash::of(&target), tsa: name.to_owned(), token })
}

impl From<TokenError> for StampSignedError {
    fn from(error: TokenError) -> Self {
        StampSignedError::Stamp(StampError::Token(error))
    }
}
