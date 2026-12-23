// SPDX-License-Identifier: AGPL-3.0-or-later
//! A node and a relay in one process: the node reaches it without a port, and only the process founds spaces there.
//!
//! ```no_run
//! # use kernoid_relay::node::{Node, kernoid_db::Db};
//! use std::sync::Arc;
//! use kernoid_relay::{Founder, Relay, node::{InProcess, OnlyInProcess}};
//! use kernoid_spaces::streams::Streams;
//! use tokio::runtime::Handle;
//!
//! # fn example(db: Db, node: Node, tenant: uuid::Uuid, account: uuid::Uuid) -> Result<(), Box<dyn std::error::Error>> {
//! let founders = Arc::new(OnlyInProcess(Founder { tenant, account }));
//! let relay = Relay::alone(db, &["example".into()], None, founders);
//! // The devices of the spaces reach the same relay here, where the program serves `kernoid_relay::router(relay)`.
//! let transport = InProcess::new(relay.clone(), "https://app.example.org", Handle::current());
//! let domain = kernoid_crypt::Domain { label: "example/crypt", scheme: "example" };
//! let mut streams = Streams::with_transport(domain, "server".parse()?, node, Arc::new(transport)).as_server();
//! // On a thread of its own (`tokio::task::spawn_blocking`):
//! streams.found("https://app.example.org/relay/example", None, Some("Server"), Some("Acme"))?;
//! # Ok(()) }
//! ```

use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Extensions, HeaderMap, Request},
};
use kernoid_spaces::transport::Transport;
use tokio::runtime::Handle;
use tower::ServiceExt as _;

use crate::{BoxFuture, Founder, Founders, Relay};

/// As long as over HTTPS.
const TIMEOUT: Duration = Duration::from_secs(300);
/// The largest answer read: a page of records with originals.
const MAX_RESPONSE: usize = 512 * 1024 * 1024;

/// Marks a request as the process's own. Nobody else can make one, and nothing in a request from outside becomes one.
#[derive(Debug, Clone, Copy)]
struct FromHere;

/// Reaches a [`Relay`] in the same process, by the URL at which everyone else reaches it: a space keeps one URL for
/// all its devices. Synchronous, like the engine: to be called where [`Node`](super::Node) is
/// (`tokio::task::spawn_blocking`), never on one of the runtime's workers – there it panics instead of blocking them.
pub struct InProcess {
    relay: Router,
    origin: String,
    runtime: Handle,
    others: Option<Arc<dyn Transport>>,
}

impl std::fmt::Debug for InProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InProcess").field("origin", &self.origin).finish_non_exhaustive()
    }
}

impl InProcess {
    /// To `relay`, which others reach below `origin` – scheme, host and, if it has one, port: `https://app.example.org`.
    /// `runtime` answers the requests: the one the relay's database was opened on.
    pub fn new(relay: Relay, origin: &str, runtime: Handle) -> Self {
        Self { relay: crate::router(relay), origin: origin.trim_end_matches('/').to_owned(), runtime, others: None }
    }

    /// The same, with `others` for the relays elsewhere – `kernoid_spaces::transport::default_transport()` –, for a node
    /// that follows spaces there, too. Without it such a relay cannot be reached.
    pub fn with_others(mut self, others: Arc<dyn Transport>) -> Self {
        self.others = Some(others);
        self
    }
}

impl Transport for InProcess {
    fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
    ) -> Result<(u16, Vec<u8>), String> {
        let Some(path) = url.strip_prefix(&self.origin).filter(|path| path.starts_with('/')) else {
            return match &self.others {
                Some(others) => others.send(method, url, headers, body),
                None => Err(format!("{url} is not the relay of this process")),
            };
        };
        let mut request = Request::builder().method(method).uri(path).extension(FromHere);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Body::from(body.unwrap_or_default())).map_err(|error| error.to_string())?;
        let relay = self.relay.clone();
        let answer = async move {
            let Ok(response) = relay.oneshot(request).await;
            let status = response.status().as_u16();
            let body = to_bytes(response.into_body(), MAX_RESPONSE).await.map_err(|e| format!("its answer: {e}"))?;
            Ok((status, body.into()))
        };
        // A task of the runtime: what goes wrong in it is an error here, and the caller's thread only waits.
        let task = self.runtime.spawn(tokio::time::timeout(TIMEOUT, answer));
        match self.runtime.block_on(task) {
            Ok(Ok(answer)) => answer,
            Ok(Err(_)) => Err("the relay took too long".into()),
            Err(error) => Err(format!("the relay stopped: {error}")),
        }
    }
}

/// Who founds spaces on a relay that is for the spaces of its own process: the process, through [`InProcess`], in the
/// name of this founder – whom the program chooses, the relay counts its spaces and bytes by the tenant. A request
/// from outside founds none, whatever it says; devices take part in the spaces as on every relay.
#[derive(Debug, Clone, Copy)]
pub struct OnlyInProcess(pub Founder);

impl Founders for OnlyInProcess {
    fn founder<'a>(&'a self, extensions: &'a Extensions, _: &'a HeaderMap) -> BoxFuture<'a, Option<Founder>> {
        let here = extensions.get::<FromHere>().is_some();
        Box::pin(std::future::ready(here.then_some(self.0)))
    }

    fn refusal(&self) -> &'static str {
        "the spaces of this relay are founded by its own server"
    }
}
