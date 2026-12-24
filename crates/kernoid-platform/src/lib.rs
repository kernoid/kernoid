// SPDX-License-Identifier: AGPL-3.0-or-later
//! What programs on kernoid share on the server, each part behind a feature of its own (KPR 0008):
//!
//! - [`access`] (`access`): relationship-based access, the server side of the kit's `kernoid-access`
//!   (KPR 0016);
//! - [`jobs`] (`jobs`, with `service-accounts` for runners logging in as service accounts): a durable queue of jobs,
//!   schedules across processes, leases, retries, the protocol of runners – the server side of the kit's
//!   `kernoid-jobs` (KPR 0018);
//! - [`notify`] (`notify`): notifications – an inbox, push and mail on the channel a person chose (KPR 0019);
//! - [`webhooks`] (`webhooks`): telling services outside what happened – signed, in order, tried again (KPR 0024);
//! - [`privacy`] (`privacy`): inventory, export, erasure, retention and holds (KPR 0020);
//! - [`limits`] (`limits`): counts, bounds and blocks shared by all processes of a program (KPR 0021);
//! - [`metrics`] (always): counters, gauges and histograms, recorded by the process's recorder.
//!
//! Each part needs a database and nothing of kernoid's server: `access`, `jobs` and `webhooks` PostgreSQL or, with the
//! feature `sqlite`, SQLite, through kernoid-db (KPR 0025, 3) – each with a `migrate` for the program's own database –,
//! the others PostgreSQL.

#[cfg(feature = "access")]
pub mod access;
#[cfg(feature = "jobs")]
pub mod jobs;
#[cfg(feature = "limits")]
pub mod limits;
pub mod metrics;
#[cfg(feature = "notify")]
pub mod notify;
#[cfg(feature = "privacy")]
pub mod privacy;
#[cfg(feature = "webhooks")]
pub mod webhooks;

/// The README's examples, compiled.
#[cfg(all(doctest, feature = "access", feature = "jobs"))]
#[doc = include_str!("../README.md")]
struct Readme;
