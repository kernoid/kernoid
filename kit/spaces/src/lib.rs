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

use kernoid_base::log::EventError;
use kernoid_blob::BlobError;
use kernoid_crypt::EncryptionError;

use crate::store::StoreError;

/// How long an invitation is good for, in seconds.
pub const INVITATION_LIFETIME: u64 = 24 * 60 * 60;
/// The header with the token of the account that founds a space at a kernoid that keeps spaces only for its accounts.
pub const FOUNDER_HEADER: &str = "kernoid-session";

/// Why synchronising failed.
#[derive(Debug, thiserror::Error)]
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
    /// The relay refused, or answered with what is not an answer.
    #[error("the relay: {0}")]
    Relay(String),
    /// The relay could not be reached: the device is offline, or the relay is down. What a space of streams wrote
    /// waits in its outbox ([`streams::Streams::sync`] sends it).
    #[error("the relay cannot be reached: {0}")]
    Unreachable(String),
    /// The relay no longer has what this device had read from it or sent to it: most likely it was restored from a
    /// backup (KPR 0025, 2). Named are the streams it lost records of, which this device read on as far as it could;
    /// with none, it is the space's roster, and synchronising ended there. The device keeps what it has; nobody sends
    /// the relay what it lost.
    #[error(
        "the relay no longer has everything this device knows of the space – it may have been restored from a backup"
    )]
    RelayBehind(Vec<kernoid_crypt::stream::StreamId>),
    /// What was asked does not fit the state of the space.
    #[error("{0}")]
    State(String),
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
