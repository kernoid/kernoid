// SPDX-License-Identifier: AGPL-3.0-or-later
//! The runner's side of the protocol (`kernoid_platform::jobs::runner`): the same requests and bodies, without the queue's
//! database dependencies.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use kernoid_http::{Response, Status, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::Config;
use kernoid_config::bail;
use kernoid_config::error;

/// A job handed to this runner.
#[derive(Clone, Deserialize)]
pub struct RunnerJob {
    pub id: Uuid,
    pub kind: String,
    pub payload: Value,
    pub attempt: u32,
    pub max_attempts: u32,
    pub lease_seconds: u64,
}

/// Without the payload, which may hold secrets.
impl std::fmt::Debug for RunnerJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let RunnerJob { id, kind, attempt, .. } = self;
        f.debug_struct("RunnerJob")
            .field("id", id)
            .field("kind", kind)
            .field("attempt", attempt)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LogLine {
    pub seq: u64,
    pub stream: &'static str,
    pub text: String,
}

/// How a job ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finish {
    Done,
    Retry(String),
    Failed(String),
}

/// What a heartbeat answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Beat {
    Keep,
    Cancel,
    /// The job is not this runner's any more: its lease ended, or it ended.
    Lost,
}

/// How the runner proves who it is.
#[derive(Clone)]
pub enum Credentials {
    /// A token the operator handed out (`kernoid_platform::jobs::runner::StaticTokens`).
    Token(String),
    /// A service account of the program's project (kernoid's KPR 0023, 5): tokens from the client credentials grant
    /// of `issuer`, for `project`, fetched again before they expire.
    ServiceAccount { issuer: String, client_id: String, secret: String, project: String },
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Credentials::Token(_) => f.write_str("Token(***)"),
            Credentials::ServiceAccount { issuer, client_id, project, .. } => f
                .debug_struct("ServiceAccount")
                .field("issuer", issuer)
                .field("client_id", client_id)
                .field("project", project)
                .finish_non_exhaustive(),
        }
    }
}

/// A token fetched with the client credentials grant, and until when to use it.
#[derive(Default)]
struct Fetched {
    endpoint: Option<String>,
    token: Option<(String, Instant)>,
}

impl std::fmt::Debug for Fetched {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fetched").field("endpoint", &self.endpoint).finish_non_exhaustive()
    }
}

/// The largest answer read; a job's payload is most of it.
const MAX_ANSWER: usize = 64 * 1024 * 1024;
/// Fetch a new token this long before the old one expires.
const RENEW_BEFORE: Duration = Duration::from_secs(60);

fn checked_url(value: &str, what: &str) -> error::Result<Url> {
    let url = Url::parse(value)?;
    // Loopback: `localhost` and the names below it (RFC 6761, 6.3), and the loopback addresses.
    let local = url
        .host_str()
        .is_some_and(|host| matches!(host, "localhost" | "127.0.0.1" | "[::1]") || host.ends_with(".localhost"));
    if url.scheme() != "https" && !(url.scheme() == "http" && local) {
        bail!("{what} is HTTPS (plain HTTP only to localhost)");
    }
    Ok(url)
}

/// The program's runner routes, with the service account's token.
#[derive(Debug, Clone)]
pub struct Client {
    http: kernoid_http::Client,
    /// For results: as long as bytes move, however large they are.
    uploads: kernoid_http::Client,
    base: String,
    credentials: Arc<Credentials>,
    fetched: Arc<Mutex<Fetched>>,
}

impl Client {
    /// `base` is where the program mounted the routes; HTTPS, except on the loopback interface – the issuer of a
    /// service account too.
    pub fn new(base: &str, credentials: Credentials) -> error::Result<Client> {
        checked_url(base, "the program's URL")?;
        if let Credentials::ServiceAccount { issuer, .. } = &credentials {
            checked_url(issuer, "the issuer")?;
        }
        let builder = || kernoid_http::Client::builder().connect_timeout(Duration::from_secs(10)).redirects(3);
        Ok(Client {
            // A claim waits up to 50 s on the server.
            http: builder().timeout(Duration::from_secs(90)).build()?,
            uploads: builder().read_timeout(Duration::from_secs(90)).build()?,
            base: base.trim_end_matches('/').to_owned(),
            credentials: Arc::new(credentials),
            fetched: Arc::new(Mutex::new(Fetched::default())),
        })
    }

    /// The token to send: the operator's, or the service account's – fetched when there is none, or it is about to
    /// expire, or `again` (the program refused the last one).
    async fn token(&self, again: bool) -> error::Result<String> {
        let Credentials::ServiceAccount { issuer, client_id, secret, project } = &*self.credentials else {
            let Credentials::Token(token) = &*self.credentials else { unreachable!() };
            return Ok(token.clone());
        };
        let mut fetched = self.fetched.lock().await;
        if !again
            && let Some((token, until)) = &fetched.token
            && Instant::now() + RENEW_BEFORE < *until
        {
            return Ok(token.clone());
        }
        let endpoint = match &fetched.endpoint {
            Some(endpoint) => endpoint.clone(),
            None => {
                #[derive(Deserialize)]
                struct Metadata {
                    token_endpoint: String,
                }
                let discovery = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
                let metadata: Metadata =
                    self.http.get(discovery).send().await?.error_for_status()?.json(MAX_ANSWER).await?;
                checked_url(&metadata.token_endpoint, "the token endpoint")?;
                fetched.endpoint = Some(metadata.token_endpoint.clone());
                metadata.token_endpoint
            }
        };
        #[derive(Deserialize)]
        struct Tokens {
            access_token: String,
            expires_in: u64,
        }
        let scope = format!("urn:kernoid:project:id:{project}");
        let tokens: Tokens = self
            .http
            .post(endpoint)
            .basic_auth(client_id, secret)
            .form(&[("grant_type", "client_credentials"), ("scope", scope.as_str())])
            .send()
            .await?
            .error_for_status()?
            .json(MAX_ANSWER)
            .await?;
        let until = Instant::now() + Duration::from_secs(tokens.expires_in);
        fetched.token = Some((tokens.access_token.clone(), until));
        Ok(tokens.access_token)
    }

    /// Sends a request with the token; refused with 401, once more with a token fetched again.
    async fn send(&self, request: impl Fn(&str) -> kernoid_http::RequestBuilder) -> error::Result<Response> {
        let response = request(&self.token(false).await?).send().await?;
        if response.status() == Status::UNAUTHORIZED && matches!(*self.credentials, Credentials::ServiceAccount { .. })
        {
            return Ok(request(&self.token(true).await?).send().await?);
        }
        Ok(response)
    }

    async fn post(&self, path: &str, body: &Value) -> error::Result<Response> {
        let url = format!("{}{path}", self.base);
        self.send(|token| self.http.post(&url).bearer_auth(token).json(body)).await
    }

    pub async fn register(&self, config: &Config) -> error::Result<Uuid> {
        #[derive(Deserialize)]
        struct Registered {
            id: Uuid,
        }
        let body = json!({
            "name": config.name,
            "capabilities": config.capabilities,
            "kinds": config.kinds,
            "version": env!("CARGO_PKG_VERSION"),
        });
        let response = self.post("/runners/register", &body).await?.error_for_status()?;
        Ok(response.json::<Registered>(MAX_ANSWER).await?.id)
    }

    /// A job, or `None` when the long poll ended without one.
    pub async fn claim(&self, runner: Uuid) -> error::Result<Option<RunnerJob>> {
        let response = self.post(&format!("/runners/{runner}/claim"), &json!({})).await?;
        if response.status() == Status::NO_CONTENT {
            return Ok(None);
        }
        Ok(Some(response.error_for_status()?.json(MAX_ANSWER).await?))
    }

    /// A route of a job. Every request says which attempt it is of: one that comes late – of a job this runner lost and
    /// was handed again – is not taken for the new one's.
    fn of(&self, job: &RunnerJob, what: &str) -> String {
        format!("/jobs/{}/{what}?attempt={}", job.id, job.attempt)
    }

    pub async fn heartbeat(&self, job: &RunnerJob) -> error::Result<Beat> {
        #[derive(Deserialize)]
        struct Heartbeat {
            cancel: bool,
        }
        let response = self.post(&self.of(job, "heartbeat"), &json!({})).await?;
        if response.status() == Status::CONFLICT {
            return Ok(Beat::Lost);
        }
        let beat: Heartbeat = response.error_for_status()?.json(MAX_ANSWER).await?;
        Ok(if beat.cancel { Beat::Cancel } else { Beat::Keep })
    }

    /// Sends lines; false when the job is not this runner's any more.
    pub async fn logs(&self, job: &RunnerJob, lines: &[LogLine]) -> error::Result<bool> {
        let response = self.post(&self.of(job, "logs"), &json!({ "lines": lines })).await?;
        if response.status() == Status::CONFLICT {
            return Ok(false);
        }
        response.error_for_status()?;
        Ok(true)
    }

    pub async fn result(&self, job: &RunnerJob, name: &str, bytes: bytes::Bytes) -> error::Result<()> {
        let url = format!("{}{}", self.base, self.of(job, &format!("results/{name}")));
        self.send(|token| self.uploads.put(&url).bearer_auth(token).body(bytes.clone())).await?.error_for_status()?;
        Ok(())
    }

    /// Ends a job. One that is not this runner's any more needs no end.
    pub async fn finish(&self, job: &RunnerJob, finish: &Finish) -> error::Result<()> {
        let body = match finish {
            Finish::Done => json!({ "end": "done" }),
            Finish::Retry(reason) => json!({ "end": "retry", "reason": reason }),
            Finish::Failed(error) => json!({ "end": "failed", "error": error }),
        };
        let response = self.post(&self.of(job, "finish"), &body).await?;
        if response.status() != Status::CONFLICT {
            response.error_for_status()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_no_secrets() {
        let fetched = Fetched { endpoint: None, token: Some(("secret".into(), Instant::now())) };
        assert!(!format!("{fetched:?}").contains("secret"));
    }
}
