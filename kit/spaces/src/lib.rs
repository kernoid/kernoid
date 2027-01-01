// SPDX-License-Identifier: MIT
//! A device's end-to-end encrypted spaces and their synchronisation through a relay (KPR 0012).
//!
//! [`streams`] is what one device – or server – holds of its spaces and does with them: rosters, streams, links,
//! originals, an outbox for what waits; it keeps them in a [`store`] and reaches relays through a [`transport`]. With the
//! feature `vault`, [`vault`]: vaults on spaces; with `collections`, [`collections`]: calendars, task lists and address
//! books in them.

#[cfg(feature = "collections")]
pub mod collections;
#[cfg(feature = "peer")]
pub mod peer;
pub mod store;
pub mod streams;
pub mod transport;
#[cfg(feature = "vault")]
pub mod vault;

use kernoid_blob::BlobError;
use kernoid_core::log::EventError;
use kernoid_crypt::EncryptionError;

use crate::store::StoreError;

/// How long an invitation is good for, in seconds.
pub const INVITATION_LIFETIME: u64 = 24 * 60 * 60;
/// The header with the token of the account that founds a space at a kernoid that keeps spaces only for its accounts.
pub const FOUNDER_HEADER: &str = "kernoid-session";

/// Why synchronising failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SyncError {
    /// The store.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The originals.
    #[error(transparent)]
    Blob(#[from] BlobError),
    /// An event.
    #[error(transparent)]
    Event(#[from] EventError),
    /// The encryption: a key, a signature, a record.
    #[error(transparent)]
    Encryption(#[from] EncryptionError),
    /// The relay answered with what is not an answer, or not what it has to.
    #[error("the relay: {0}")]
    Relay(String),
    /// The relay refused.
    #[error("the relay: refused ({status}): {message}")]
    Refused {
        /// The HTTP status.
        status: u16,
        /// Why, if the relay says so; what stands before one does not.
        code: Option<RefusalCode>,
        /// Why, for a person to read.
        message: String,
    },
    /// The relay could not be reached: the device is offline, or the relay is down. What a space of streams wrote
    /// waits in its outbox ([`streams::Streams::sync`] sends it).
    #[error("the relay cannot be reached: {0}")]
    Unreachable(String),
    /// The space is no longer at its relay: whoever runs the relay removed it, for good. The device keeps what it has,
    /// also what waits to be sent; nobody else gets it ([`streams::Streams::forget`]).
    #[error("the space was removed at its relay; this device keeps what it has")]
    SpaceRemoved,
    /// The relay no longer has what this device had read from it or sent to it: most likely it was restored from a
    /// backup (KPR 0025, 2). Named are the streams it lost records of, which this device read on as far as it could;
    /// with none, it is the space's roster, and synchronising ended there. The device keeps what it has; nobody sends
    /// the relay what it lost.
    #[error(
        "the relay no longer has everything this device knows of the space – it may have been restored from a backup"
    )]
    RelayBehind(Vec<kernoid_crypt::stream::StreamId>),
    /// Nothing can be written into the stream any more: an event there has the last time there is, and nothing could come
    /// after it. Only among peers and in a space on this device alone; at a relay such an event is held back
    /// ([`streams::StreamLog`]).
    #[error("the clock cannot go on: an event of the stream has the last time there is")]
    ClockExhausted,
    /// What was asked does not fit the state of the space.
    #[error("{0}")]
    State(String),
}

/// Why a relay refused a request (KPR 0012, 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefusalCode {
    /// The device is not, or no longer, one of the space.
    Removed,
    /// The device's clock is wrong; `now` is the relay's time in seconds since 1970, if it says it.
    Clock { now: Option<u64> },
    /// The account of the device's person, or its tenant, is deactivated.
    Deactivated,
    /// The device may not do this.
    NotAllowed,
    /// The stream is at a newer generation than the request's token – `latest`, if the relay says it.
    Generation { latest: Option<u32> },
    /// The relay has no room, for now.
    Full,
    /// The request is larger than the relay takes any.
    TooLarge,
    /// The same request may be taken if it is sent again.
    Again,
    /// The device's access to the space has ended ([`Device::until`](kernoid_crypt::stream::Device::until)).
    Ended,
}

impl RefusalCode {
    /// What an answer says; None for one without a code, and for a code this version does not know.
    fn of(answer: &serde_json::Value) -> Option<Self> {
        let number = |name: &str| answer.get(name).and_then(serde_json::Value::as_u64);
        Some(match answer.get("code")?.as_str()? {
            "removed" => Self::Removed,
            "ended" => Self::Ended,
            "clock" => Self::Clock { now: number("now") },
            "deactivated" => Self::Deactivated,
            "not_allowed" => Self::NotAllowed,
            "generation" => Self::Generation { latest: number("latest").and_then(|latest| latest.try_into().ok()) },
            "full" => Self::Full,
            "too_large" => Self::TooLarge,
            "again" => Self::Again,
            _ => return None,
        })
    }
}

fn state_error(message: impl Into<String>) -> SyncError {
    SyncError::State(message.into())
}

fn relay_error(message: impl std::fmt::Display) -> SyncError {
    SyncError::Relay(message.to_string())
}

/// Milliseconds since 1970-01-01 UTC.
#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
pub fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_millis() as u64)
}

/// Milliseconds since 1970-01-01 UTC: the browser's clock.
#[cfg(all(target_family = "wasm", target_os = "unknown"))]
pub fn now_ms() -> u64 {
    js_sys::Date::now() as u64
}
