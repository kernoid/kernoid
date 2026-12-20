// SPDX-License-Identifier: AGPL-3.0-or-later
//! What programs on kernoid share on the server, each part behind a feature of its own (KPR 0014):
//!
//! - [`grants`] (`grants`): relationship-based access in PostgreSQL, the server side of `kernoid-access` (KPR 0016);
//! - [`queue`] (`queue`, with `auth` for runners logging in as service accounts): a durable queue of jobs, schedules
//!   across processes, leases, retries, the protocol of runners (KPR 0018);
//! - [`notify`] (`notify`): notifications – an inbox, push and mail on the channel a person chose (KPR 0019);
//! - [`privacy`] (`privacy`): inventory, export, erasure, retention and holds (KPR 0020);
//! - [`metrics`] (always): counters, gauges and histograms, recorded by the process's recorder.
//!
//! Each part needs PostgreSQL and nothing of kernoid's server; `grants` and `queue` bring migrations with a history
//! table of their own, so a program runs them in its own database.

#[cfg(feature = "grants")]
pub mod grants;
pub mod metrics;
#[cfg(feature = "notify")]
pub mod notify;
#[cfg(feature = "privacy")]
pub mod privacy;
#[cfg(feature = "queue")]
pub mod queue;
