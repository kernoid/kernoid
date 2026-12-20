// SPDX-License-Identifier: MIT
//! kernoid's rules of privacy and retention (KPR 0020) – pure functions, usable on a server and on a device alike:
//!
//! - [`erasable`]: personal data sealed under a key of its subject, referenced from a log entry by the hash of the
//!   sealed bytes – destroying the key erases it, the entry and every hash and signature over it stay valid;
//! - [`retention`]: retention periods and holds, and what they decide for an item ([`retention::retained`]);
//! - [`request`]: requests of a subject – their due dates and the states of an erasure;
//! - [`consent`]: versioned consent texts and who agreed or withdrew when;
//! - [`holder`]: the interface of everything that keeps data about subjects;
//! - [`archive`]: the export archive – a ZIP by kernoid-codec ([`zip`]), and its manifest.
//!
//! Neutral to any law: the crate offers technical functions; which rules an operator follows is how they configure
//! them.

pub mod archive;
pub mod consent;
pub mod erasable;
pub mod holder;
pub mod request;
pub mod retention;

pub use kernoid_codec::zip;

pub use erasable::{Reference, SubjectKey};
pub use holder::{Holder, Subject};
pub use retention::{Decision, Hold, Item, Rule, retained};
