// SPDX-License-Identifier: MIT
//! The interface of everything that keeps data about subjects (KPR 0020, 3): every service and every program
//! implements a [`Holder`] per kind of data it keeps – what it keeps, everything about a subject as entries of an
//! archive, erasing what is not held, restricting.

use std::{fmt, future::Future, io, pin::Pin};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// A future a holder returns: boxed, so that the trait stays object safe without a dependency.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Someone data is kept about: an account, a person of a space, or an identifier a program gives for someone without
/// an account. Opaque to the building block.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Subject {
    /// The tenant (or space, or program) the subject belongs to.
    pub owner: String,
    /// The subject's id there – for kernoid's accounts, the account id.
    pub id: String,
}

impl Subject {
    pub fn new(owner: impl Into<String>, id: impl Into<String>) -> Self {
        Subject { owner: owner.into(), id: id.into() }
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.owner, self.id)
    }
}

/// Where data lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Location {
    /// On the server, readable by it.
    Server,
    /// On the subject's devices.
    Device,
    /// On the server, end-to-end encrypted: only ciphertext can be exported there.
    EndToEnd,
}

/// One kind of data a holder keeps, as the program states it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataKind {
    /// The kind's name, e.g. `identity.account`; retention rules and holds name it.
    pub kind: String,
    /// What it is kept for, in words.
    pub purpose: String,
    /// On what it is kept, in the program's words. Neutral: the building block does not know categories of it.
    pub basis: String,
    pub location: Location,
    /// How long it is kept, in words, when no retention rule of the tenant says more.
    pub retention: String,
}

/// What an erasure covers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    /// Only these kinds; none: every kind of the holder.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<String>,
}

impl Scope {
    pub fn includes(&self, kind: &str) -> bool {
        self.kinds.is_empty() || self.kinds.iter().any(|k| k == kind)
    }
}

/// Something a holder kept back from an erasure, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldBack {
    pub kind: String,
    pub reason: String,
    /// When it may go (none: until a hold is lifted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<Timestamp>,
}

/// What an erasure did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Erased {
    /// The kinds erased.
    pub erased: Vec<String>,
    /// The kinds held back, with their reason and end.
    pub held: Vec<HeldBack>,
}

/// Why a holder could not do what it was asked; the step is tried again.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct HolderError(pub String);

impl HolderError {
    pub fn new(error: impl fmt::Display) -> Self {
        HolderError(error.to_string())
    }
}

/// Where a holder writes its entries of an export.
pub trait ArchiveWriter: Send {
    /// One entry, given whole. `path` is relative, with `/` between its parts, below the holder's own directory.
    fn entry(&mut self, path: &str, bytes: &[u8]) -> io::Result<()>;
    /// One entry read to its end – for what is too large to hold in memory.
    fn entry_from(&mut self, path: &str, reader: &mut dyn io::Read) -> io::Result<()>;
    /// Starts an entry whose bytes follow with [`push`](Self::push) – for what a holder reads in pieces and cannot
    /// hold in memory. The next entry, whichever way it is written, comes after [`end`](Self::end).
    fn start(&mut self, path: &str) -> io::Result<()>;
    /// More bytes of the entry started.
    fn push(&mut self, bytes: &[u8]) -> io::Result<()>;
    /// Ends the entry started.
    fn end(&mut self) -> io::Result<()>;
    /// Waits until what was written has gone on its way: a holder awaits it between pieces and entries, so that an
    /// archive larger than memory does not pile up there.
    fn ready(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(std::future::ready(()))
    }
}

/// Everything that keeps data about subjects.
pub trait Holder: Send + Sync {
    /// The holder's name, e.g. `identity`; its entries in an export lie below a directory of this name.
    fn name(&self) -> &str;
    /// What it keeps: kinds, purposes and bases as the program states them, places, retention.
    fn inventory(&self) -> Vec<DataKind>;
    /// Why nothing of the subject may be erased as things stand, whatever the holds say – the subject is the last who
    /// can administer, or is not a person at all. Asked before anything is erased, by any holder; none: nothing.
    fn objection<'a>(&'a self, _subject: &'a Subject) -> BoxFuture<'a, Result<Option<HeldBack>, HolderError>> {
        Box::pin(std::future::ready(Ok(None)))
    }
    /// Which of the objects `ids` – ids a hold names, of this holder or of others – are the subject's here, and of which
    /// kind (id, kind). Erasing the subject leaves those kinds alone while the hold is in force, so a holder that leaves one
    /// out loses what is held.
    fn objects<'a>(
        &'a self,
        subject: &'a Subject,
        ids: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<(String, String)>, HolderError>>;
    /// The kind of the object `id` kept here, whoever's it is, if a hold can name it by itself: it is asked before such a
    /// hold is set, so that none is set on what is not there. What a holder names here it also keeps from being deleted.
    fn kind_of<'a>(&'a self, _tenant: &'a str, _id: &'a str) -> BoxFuture<'a, Result<Option<String>, HolderError>> {
        Box::pin(std::future::ready(Ok(None)))
    }
    /// Everything about the subject, as entries of the archive.
    fn export<'a>(
        &'a self,
        subject: &'a Subject,
        out: &'a mut dyn ArchiveWriter,
    ) -> BoxFuture<'a, Result<(), HolderError>>;
    /// Erase what is in `scope` and not held; report what was held back and why. Called again until it succeeds –
    /// it must not fail on what an earlier call already erased.
    fn erase<'a>(&'a self, subject: &'a Subject, scope: &'a Scope) -> BoxFuture<'a, Result<Erased, HolderError>>;
    /// Stop using – or use again – what is kept about the subject.
    fn restrict<'a>(&'a self, subject: &'a Subject, on: bool) -> BoxFuture<'a, Result<(), HolderError>>;
}
