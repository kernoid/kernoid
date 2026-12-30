// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid as a SCIM 2.0 client (RFC 7643, RFC 7644; KPR 0023, 9): a tenant's people and groups in the services it
//! connects, kept there as they are here.
//!
//! - [`settings`]: the services – an aggregate of its own –, who goes there, and what administrators do (`admin`);
//! - [`marks`]: what the events of accounts and groups concern, marked in the database;
//! - [`sync`]: one job per service that makes it what it is to be, with its pauses and its brake;
//! - [`preview`]: what the first run would do;
//! - `resource` and `client`: the protocol, without and with requests.

mod admin;
mod client;
pub mod marks;
pub mod preview;
mod resource;
pub mod settings;
pub mod sync;

use std::sync::Arc;

use kernoid_platform::jobs::Queue;
use kernoid_store::PgPool;

pub use resource::{MAX_MAPPING, Mapping, default_mapping};

use crate::{
    Oidc,
    outbound::{Reach, client_for_webhooks},
};

/// The worker's side of connected services. Cheap to clone.
#[derive(Debug, Clone)]
pub struct Provisioning {
    oidc: Arc<Oidc>,
    queue: Queue,
    client: kernoid_http::Client,
}

impl Provisioning {
    /// Requests go as far as `oidc`'s own may (`[outbound]`), and follow no redirect.
    pub fn new(oidc: Oidc) -> Self {
        let reach = Reach { allow_private: oidc.allow_private, trust_proxy: oidc.trust_proxy };
        Self::with_client(oidc, client_for_webhooks(reach, client::TIMEOUT))
    }

    /// As `new`, with another client – for tests.
    #[doc(hidden)]
    pub fn with_client(oidc: Oidc, client: kernoid_http::Client) -> Self {
        Self { queue: Queue::new(oidc.pool().clone()), oidc: Arc::new(oidc), client }
    }

    fn pool(&self) -> &PgPool {
        self.oidc.pool()
    }

    /// The projection that marks what changed.
    pub fn marks(&self) -> marks::Marks {
        marks::Marks::new(self.pool().clone())
    }
}
