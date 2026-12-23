// SPDX-License-Identifier: MIT
//! Streams (KPR 0012): a space as many logs – one per thing –, joined by a tree of keys, on hybrid post-quantum keys
//! ([`crate::pq`]).
//!
//! - The **roster** is the one strictly ordered list a relay reads: devices with the permissions the relay enforces,
//!   persons, each person's key (its seed sealed to its devices, chained back), and the links of the space stream to
//!   every person.
//! - A **stream** has a key per generation, chained back; **records** in it are events, new generations, links to the
//!   keys of streams below, or links sealed to a person (written into the person's stream without its key).
//! - The relay reads a stream for whoever shows a **read token** and appends for whoever shows a **write token** and
//!   signs as a device with `write`; tokens come from the stream key, the relay keeps their hashes.

mod ids;
mod joining;
mod keys;
mod links;
mod peer;
mod record;
mod request;
mod roster;

pub use ids::{PersonId, StreamId};
pub use joining::{Founding, Joining, found, found_as};
pub use keys::{StreamKey, Token, proves_recovery, recovery_proof, token_hash};
pub use links::{link_context, link_to_person, new_space_generation, new_space_generation_from, person_key};
pub use peer::{ChannelProof, Fork, ForkedBranch, MAX_BRANCH_RECORDS, PeerRole, Resolved, RosterTree};
pub use record::{LinkBody, RecordKind, StreamRecord, Writer};
pub use request::{
    READ_HEADER, REQUEST_SKEW, Request, WRITE_HEADER, parse_request, request_signature, signed_request, verify_request,
};
pub use roster::{
    Device, DeviceKeyId, Permission, Person, PersonKey, PersonLink, PersonPermissions, Roster, RosterProblem,
    RosterRecord, Seal, SpaceLinks,
};
