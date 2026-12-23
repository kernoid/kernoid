// SPDX-License-Identifier: AGPL-3.0-or-later
//! What one address may ask of the relay ([`gate`]): bodies are read whole before a signature is checked, and those of
//! originals are large. Counted in memory: a relay alone is one process.

use std::time::Duration;

use axum::http::Method;
use kernoid_config::serve::gate::{Bodies, Gate};

use super::config;
use crate::MAX_BODY;

const MIB: usize = 1024 * 1024;
/// Anything but an original: a record of the roster has up to 4 MiB.
const OTHERS: Bodies = Bodies { most: 5 * MIB, memory: 64 * MIB, timeout: Duration::from_secs(60) };
const ORIGINALS: Bodies = Bodies { most: MAX_BODY, memory: 512 * MIB, timeout: Duration::from_secs(15 * 60) };

pub(super) fn gate(limits: &config::Limits) -> Gate {
    Gate::new(limits.requests_per_second, limits.burst, OTHERS)
        .with(ORIGINALS, |method, path| method == Method::PUT && path.contains("/originals/"))
}
