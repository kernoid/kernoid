// SPDX-License-Identifier: AGPL-3.0-or-later
//! The runner's side of the protocol (`kernoid_queue::runner`): the same requests and bodies, without the queue's
//! database dependencies.

use std::time::Duration;

use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::Config;

/// A job handed to this runner.
#[derive(Debug, Clone, Deserialize)]
pub struct RunnerJob {
    pub id: Uuid,
    pub kind: String,
    pub payload: Value,
    pub attempt: u32,
    pub max_attempts: u32,
    pub lease_seconds: u64,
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

/// The program's runner routes, with the service account's token.
#[derive(Debug, Clone)]
pub struct Client {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl Client {
    /// `base` is where the program mounted the routes; HTTPS, except on the loopback interface.
    pub fn new(base: &str, token: String) -> anyhow::Result<Client> {
        let url = reqwest::Url::parse(base)?;
        let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if url.scheme() != "https" && !(url.scheme() == "http" && local) {
            anyhow::bail!("the program's URL is HTTPS (plain HTTP only to localhost)");
        }
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            // A claim waits up to 50 s on the server.
            .timeout(Duration::from_secs(90))
            .build()?;
        Ok(Client { http, base: base.trim_end_matches('/').to_owned(), token })
    }

    fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.http.post(format!("{}{path}", self.base)).bearer_auth(&self.token)
    }

    pub async fn register(&self, config: &Config) -> anyhow::Result<Uuid> {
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
        let response = self.post("/runners/register").json(&body).send().await?.error_for_status()?;
        Ok(response.json::<Registered>().await?.id)
    }

    /// A job, or `None` when the long poll ended without one.
    pub async fn claim(&self, runner: Uuid) -> anyhow::Result<Option<RunnerJob>> {
        let response = self.post(&format!("/runners/{runner}/claim")).json(&json!({})).send().await?;
        if response.status() == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        Ok(Some(response.error_for_status()?.json().await?))
    }

    pub async fn heartbeat(&self, job: Uuid) -> anyhow::Result<Beat> {
        #[derive(Deserialize)]
        struct Heartbeat {
            cancel: bool,
        }
        let response = self.post(&format!("/jobs/{job}/heartbeat")).json(&json!({})).send().await?;
        if response.status() == StatusCode::CONFLICT {
            return Ok(Beat::Lost);
        }
        let beat: Heartbeat = response.error_for_status()?.json().await?;
        Ok(if beat.cancel { Beat::Cancel } else { Beat::Keep })
    }

    pub async fn logs(&self, job: Uuid, lines: &[LogLine]) -> anyhow::Result<()> {
        self.post(&format!("/jobs/{job}/logs")).json(&json!({ "lines": lines })).send().await?.error_for_status()?;
        Ok(())
    }

    pub async fn result(&self, job: Uuid, name: &str, bytes: bytes::Bytes) -> anyhow::Result<()> {
        self.http
            .put(format!("{}/jobs/{job}/results/{name}", self.base))
            .bearer_auth(&self.token)
            .body(bytes)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    pub async fn finish(&self, job: Uuid, finish: &Finish) -> anyhow::Result<()> {
        let body = match finish {
            Finish::Done => json!({ "end": "done" }),
            Finish::Retry(reason) => json!({ "end": "retry", "reason": reason }),
            Finish::Failed(error) => json!({ "end": "failed", "error": error }),
        };
        self.post(&format!("/jobs/{job}/finish")).json(&body).send().await?.error_for_status()?;
        Ok(())
    }
}
