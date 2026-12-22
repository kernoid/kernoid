// SPDX-License-Identifier: AGPL-3.0-or-later
//! The protocol of runners (KPR 0018, 4): workers outside the program's process, reached over HTTPS. The program mounts
//! [`router`] below a path of its own and says who may run jobs ([`Runners`]: a service account's bearer token with the
//! permission `runner`) and where results go ([`Results`]: its object storage).
//!
//! | Request | Does |
//! |---|---|
//! | `POST /runners/register` | name, capabilities, kinds, version – the runner's id |
//! | `POST /runners/{id}/claim` | long poll (up to 50 s): a job whose `requires` ⊆ the runner's capabilities |
//! | `POST /jobs/{job}/heartbeat` | moves the lease; `cancel: true` when the job was cancelled |
//! | `POST /jobs/{job}/logs` | lines with sequence numbers – resent safely |
//! | `PUT /jobs/{job}/results/{name}` | a result's bytes, to the program's storage; its SHA-256 in `queue_results` |
//! | `POST /jobs/{job}/finish` | `done`, `retry` with a reason, or `failed` with an error |
//!
//! Only the runner holding a job's lease writes its logs, results and end; requests without a valid token are refused
//! before anything is written.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use axum::{Json, Router};
use jiff::Timestamp;
use kernoid_crypt::secret;
use kernoid_db::op::{above, is, now, within};
use kernoid_db::{Changes, Isolation, Object};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::jobs::tables::{self, jobs, results, runners};
use crate::jobs::worker::BoxFuture;
use crate::jobs::{Claimed, End, Queue, QueueError};

/// A line of a job's log, at most this many bytes.
pub const MAX_LINE: usize = 16 * 1024;
/// A job's log, at most this many bytes in all; later lines are dropped.
pub const MAX_LOG: i64 = 64 * 1024 * 1024;
/// The longest a claim waits.
pub const LONG_POLL: Duration = Duration::from_secs(50);

/// Who may run jobs: the service account a request's bearer token names, if it holds the permission `runner`.
pub trait Runners: Send + Sync + 'static {
    fn account<'a>(&'a self, headers: &'a HeaderMap) -> BoxFuture<'a, Option<String>>;
}

/// Where results go: the program's object storage.
pub trait Results: Send + Sync + 'static {
    fn put<'a>(&'a self, job: Uuid, name: &'a str, bytes: Bytes) -> BoxFuture<'a, Result<(), String>>;
}

/// Runners by tokens the operator gave them: the SHA-256 of each token and the account it stands for. For programs
/// without service accounts of their own; one with kernoid-auth checks its tokens there instead.
#[derive(Debug, Clone, Default)]
pub struct StaticTokens {
    tokens: Vec<([u8; 32], String)>,
}

impl StaticTokens {
    pub fn new() -> StaticTokens {
        StaticTokens::default()
    }

    /// A token – kept only as its hash – for `account`.
    pub fn with(mut self, token: &str, account: impl Into<String>) -> StaticTokens {
        self.tokens.push((secret::lookup_hash(token), account.into()));
        self
    }
}

impl Runners for StaticTokens {
    fn account<'a>(&'a self, headers: &'a HeaderMap) -> BoxFuture<'a, Option<String>> {
        let token = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        let found = token.and_then(|token| {
            let hash = secret::lookup_hash(token);
            // Compared as hashes, in constant time: no timing tells a token's prefix.
            self.tokens.iter().find(|(known, _)| secret::eq(known, &hash)).map(|(_, account)| account.clone())
        });
        Box::pin(async move { found })
    }
}

/// Runners as service accounts of the program's project (KPR 0018, 4.1; kernoid's KPR 0003, 9): a token kernoid issued
/// to a service account with the client credentials grant, checked by the program's kernoid-auth, its account holding
/// the project role [`RUNNER_ROLE`] – at every request, as kernoid says when asked.
#[cfg(feature = "service-accounts")]
#[derive(Debug, Clone)]
pub struct ServiceAccounts {
    relying: kernoid_auth::relying::RelyingParty,
}

/// The project role a service account needs to run the program's jobs.
pub const RUNNER_ROLE: &str = "runner";

#[cfg(feature = "service-accounts")]
impl ServiceAccounts {
    /// `relying` is the program's login with kernoid: tokens are taken when they are for one of its project's
    /// applications – this one's client id among their audience. It needs the application's secret, to ask kernoid
    /// about the account.
    pub fn new(relying: kernoid_auth::relying::RelyingParty) -> ServiceAccounts {
        ServiceAccounts { relying }
    }
}

#[cfg(feature = "service-accounts")]
impl Runners for ServiceAccounts {
    fn account<'a>(&'a self, headers: &'a HeaderMap) -> BoxFuture<'a, Option<String>> {
        let token = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        Box::pin(async move {
            let principal = match self.relying.current_service(token?).await {
                Ok(principal) => principal,
                Err(error) => {
                    tracing::debug!(%error, "a runner's token is not taken");
                    return None;
                }
            };
            principal.has_role(RUNNER_ROLE).then_some(principal.subject)
        })
    }
}

/// What a runner tells when it registers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registration {
    pub name: String,
    /// What the machine offers: `linux-arm64`, `container`, `gpu` …
    pub capabilities: Vec<String>,
    /// The kinds of jobs it executes: `process`, `container`.
    pub kinds: Vec<String>,
    #[serde(default)]
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registered {
    pub id: Uuid,
}

/// A job handed to a runner.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunnerJob {
    pub id: Uuid,
    pub kind: String,
    pub payload: serde_json::Value,
    pub attempt: u32,
    pub max_attempts: u32,
    /// Heartbeats within this many seconds keep the job.
    pub lease_seconds: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub cancel: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stream {
    Stdout,
    Stderr,
    Event,
}

impl Stream {
    fn as_str(&self) -> &'static str {
        match self {
            Stream::Stdout => "stdout",
            Stream::Stderr => "stderr",
            Stream::Event => "event",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogLine {
    pub seq: u64,
    pub stream: Stream,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Logs {
    pub lines: Vec<LogLine>,
}

/// How a runner ends a job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "end")]
pub enum Finish {
    Done,
    Retry {
        reason: String,
        #[serde(default)]
        after_seconds: Option<u64>,
    },
    Failed {
        error: String,
    },
}

/// A log line as the operator reads it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LogView {
    pub seq: i64,
    pub at: Timestamp,
    pub stream: String,
    pub text: String,
}

/// A result's manifest entry.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ResultView {
    pub name: String,
    pub sha256: String,
    pub size: i64,
}

fn worker_name(runner: Uuid) -> String {
    format!("runner:{runner}")
}

impl Queue {
    pub async fn register_runner(&self, account: &str, registration: &Registration) -> Result<Uuid, QueueError> {
        if registration.name.is_empty() || registration.name.len() > 200 || registration.kinds.is_empty() {
            return Err(QueueError::Invalid("a runner has a name of 1 to 200 bytes and executes some kind".into()));
        }
        let id = Uuid::now_v7();
        let runner = Object::new()
            .set("id", id)
            .set("name", &registration.name)
            .set("account", account)
            .set("capabilities", registration.capabilities.as_slice())
            .set("kinds", registration.kinds.as_slice())
            .set("version", &registration.version)
            .set("created_at", now())
            .set("last_seen", now());
        self.db().insert(runners(), runner).await?;
        Ok(id)
    }

    /// Takes a job for runner `runner` of `account`: one for runners, whose `requires` its capabilities hold, of a kind
    /// it executes. `NotFound` when the runner is not the account's.
    pub async fn claim_for_runner(
        &self,
        runner: Uuid,
        account: &str,
        lease: Duration,
    ) -> Result<Option<Claimed>, QueueError> {
        let known = runners().at([runner]).when(is("account", account)).read(&["capabilities", "kinds"]);
        let known = self.db().change(known, Changes::new().set("last_seen", now())).await?;
        let known = known.ok_or(QueueError::NotFound)?;
        let (capabilities, kinds): (Vec<String>, Vec<String>) = (known.get("capabilities")?, known.get("kinds")?);
        self.take(within("requires", &capabilities), &kinds, &worker_name(runner), lease).await
    }

    /// The worker name under which a runner of `account` holds the running `job`, if one does.
    pub async fn runner_holding(&self, job: Uuid, account: &str) -> Result<Option<String>, QueueError> {
        let running = jobs().at([job]).when(is("state", "running")).read(&["worker"]);
        let Some(row) = self.db().get(running).await? else { return Ok(None) };
        let Some(worker) = row.get::<Option<String>>("worker")? else { return Ok(None) };
        let runner = worker.strip_prefix("runner:").and_then(|id| Uuid::try_parse(id).ok());
        let Some(runner) = runner.filter(|runner| worker_name(*runner) == worker) else { return Ok(None) };
        let own = self.db().get(runners().at([runner]).when(is("account", account)).read(&["id"])).await?;
        Ok(own.map(|_| worker))
    }

    /// Appends lines to a job's log; a line of a sequence number written already is not written again, lines beyond
    /// `MAX_LOG` are dropped. Returns the lines written.
    pub async fn append_logs(&self, job: Uuid, lines: &[LogLine]) -> Result<u64, QueueError> {
        kernoid_db::transaction!(self.db(), Isolation::Locked, |tx| {
            // One writer at a time per job, so that the bound holds.
            tx.lock(jobs().at([job]).read(&["id"])).await?;
            let mut used = tx.size(tables::logs().all().when(is("job", job)), "text").await?;
            let mut written = 0;
            for line in lines {
                // What a program prints may hold anything, a text in a database no NUL.
                let text = line.text.replace('\0', "\u{fffd}");
                let text = cut(&text, MAX_LINE);
                if used + text.len() as u64 > MAX_LOG as u64 {
                    break;
                }
                let new = Object::new()
                    .set("job", job)
                    .set("seq", i64::try_from(line.seq).unwrap_or(i64::MAX))
                    .set("at", now())
                    .set("stream", line.stream.as_str())
                    .set("text", text);
                if tx.insert(tables::logs(), new).await? {
                    used += text.len() as u64;
                    written += 1;
                }
            }
            Ok(written)
        })
    }

    pub async fn logs(&self, job: Uuid, after: i64, limit: i64) -> Result<Vec<LogView>, QueueError> {
        let lines =
            tables::logs().all().when(is("job", job)).when(above("seq", after)).limit(limit.clamp(1, 10_000) as u32);
        let lines = self.db().find(lines).await?;
        let lines = lines.iter().map(|row| {
            Ok(LogView { seq: row.get("seq")?, at: row.get("at")?, stream: row.get("stream")?, text: row.get("text")? })
        });
        lines.collect()
    }

    pub async fn add_result(&self, job: Uuid, name: &str, sha256: &[u8; 32], size: i64) -> Result<(), QueueError> {
        let result = Object::new().set("job", job).set("name", name).set("sha256", sha256.as_slice()).set("size", size);
        self.db().insert(results(), result.set("created_at", now())).await?;
        Ok(())
    }

    pub async fn results(&self, job: Uuid) -> Result<Vec<ResultView>, QueueError> {
        let found = self.db().find(results().all().when(is("job", job))).await?;
        let found = found.iter().map(|row| {
            let sha256: Vec<u8> = row.get("sha256")?;
            let sha256 = sha256.iter().map(|byte| format!("{byte:02x}")).collect();
            Ok(ResultView { name: row.get("name")?, sha256, size: row.get("size")? })
        });
        found.collect()
    }

    /// Runners, by when they were last seen.
    pub async fn runners(&self) -> Result<Vec<RunnerView>, QueueError> {
        let found = self.db().find(runners().all()).await?;
        let found = found.iter().map(|row| {
            Ok(RunnerView {
                id: row.get("id")?,
                name: row.get("name")?,
                account: row.get("account")?,
                capabilities: row.get("capabilities")?,
                kinds: row.get("kinds")?,
                version: row.get("version")?,
                last_seen: row.get("last_seen")?,
            })
        });
        let mut found = found.collect::<Result<Vec<_>, QueueError>>()?;
        found.sort_by_key(|runner| std::cmp::Reverse(runner.last_seen));
        Ok(found)
    }

    pub async fn remove_runner(&self, runner: Uuid) -> Result<bool, QueueError> {
        Ok(self.db().remove(runners().at([runner])).await?)
    }
}

/// A runner as the operator sees it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RunnerView {
    pub id: Uuid,
    pub name: String,
    pub account: String,
    pub capabilities: Vec<String>,
    pub kinds: Vec<String>,
    pub version: String,
    pub last_seen: Timestamp,
}

fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// How the routes behave.
#[derive(Debug, Clone)]
pub struct RunnerOptions {
    /// The lease of a job handed to a runner.
    pub lease: Duration,
    /// The longest a claim waits for a job.
    pub long_poll: Duration,
    /// The largest result accepted.
    pub max_result: usize,
}

impl Default for RunnerOptions {
    fn default() -> RunnerOptions {
        RunnerOptions { lease: Duration::from_secs(60), long_poll: LONG_POLL, max_result: 256 * 1024 * 1024 }
    }
}

struct Shared {
    queue: Queue,
    runners: Arc<dyn Runners>,
    results: Arc<dyn Results>,
    options: RunnerOptions,
}

type Api = State<Arc<Shared>>;

/// The runners' routes, to mount below a path of the program's (`Router::nest("/queue", …)`).
pub fn router(queue: Queue, runners: Arc<dyn Runners>, results: Arc<dyn Results>, options: RunnerOptions) -> Router {
    let max_result = options.max_result;
    let shared = Arc::new(Shared { queue, runners, results, options });
    Router::new()
        .route("/runners/register", post(register))
        .route("/runners/{id}/claim", post(claim))
        .route("/jobs/{job}/heartbeat", post(heartbeat))
        .route("/jobs/{job}/logs", post(logs))
        .route("/jobs/{job}/results/{name}", put(result).layer(DefaultBodyLimit::max(max_result)))
        .route("/jobs/{job}/finish", post(finish))
        .with_state(shared)
}

/// What a request gets wrong – never more than its status says.
#[derive(Debug)]
enum Refused {
    Unauthorized,
    NotHolder,
    NotFound,
    Invalid(String),
    Internal,
}

impl From<QueueError> for Refused {
    fn from(error: QueueError) -> Refused {
        match error {
            QueueError::NotFound => Refused::NotFound,
            QueueError::Invalid(reason) => Refused::Invalid(reason),
            QueueError::Database(error) => {
                tracing::warn!(%error, "the runners' routes");
                Refused::Internal
            }
        }
    }
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        match self {
            Refused::Unauthorized => StatusCode::UNAUTHORIZED.into_response(),
            // The lease is gone (taken back, or the job ended): the runner stops.
            Refused::NotHolder => (StatusCode::CONFLICT, "the job is not this runner's").into_response(),
            Refused::NotFound => StatusCode::NOT_FOUND.into_response(),
            Refused::Invalid(reason) => (StatusCode::BAD_REQUEST, reason).into_response(),
            Refused::Internal => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
}

async fn account(shared: &Shared, headers: &HeaderMap) -> Result<String, Refused> {
    shared.runners.account(headers).await.ok_or(Refused::Unauthorized)
}

/// The worker name of the runner holding `job`, if it is one of the request's account.
async fn holder(shared: &Shared, headers: &HeaderMap, job: Uuid) -> Result<String, Refused> {
    let account = account(shared, headers).await?;
    shared.queue.runner_holding(job, &account).await?.ok_or(Refused::NotHolder)
}

async fn register(
    State(shared): Api,
    headers: HeaderMap,
    Json(registration): Json<Registration>,
) -> Result<Json<Registered>, Refused> {
    let account = account(&shared, &headers).await?;
    Ok(Json(Registered { id: shared.queue.register_runner(&account, &registration).await? }))
}

async fn claim(State(shared): Api, headers: HeaderMap, Path(runner): Path<Uuid>) -> Result<Response, Refused> {
    let account = account(&shared, &headers).await?;
    let deadline = tokio::time::Instant::now() + shared.options.long_poll;
    let mut listener = shared.queue.listen().await.ok();
    loop {
        if let Some(job) = shared.queue.claim_for_runner(runner, &account, shared.options.lease).await? {
            let job = RunnerJob {
                id: job.id,
                kind: job.kind,
                payload: job.payload,
                attempt: job.attempt,
                max_attempts: job.max_attempts,
                lease_seconds: shared.options.lease.as_secs(),
            };
            return Ok(Json(job).into_response());
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        // Woken by a new job, or again in a few seconds (a job may come due without anyone telling).
        let wait = (deadline - now).min(Duration::from_secs(5));
        let woken = match listener.as_mut() {
            Some(listener) => listener.wait(wait).await.is_ok(),
            None => false,
        };
        if !woken {
            listener = None;
            tokio::time::sleep(wait).await;
        }
    }
}

async fn heartbeat(State(shared): Api, headers: HeaderMap, Path(job): Path<Uuid>) -> Result<Json<Heartbeat>, Refused> {
    let worker = holder(&shared, &headers, job).await?;
    match shared.queue.renew(job, &worker, shared.options.lease).await? {
        Some(cancel) => Ok(Json(Heartbeat { cancel })),
        None => Err(Refused::NotHolder),
    }
}

async fn logs(
    State(shared): Api,
    headers: HeaderMap,
    Path(job): Path<Uuid>,
    Json(logs): Json<Logs>,
) -> Result<StatusCode, Refused> {
    holder(&shared, &headers, job).await?;
    shared.queue.append_logs(job, &logs.lines).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn result(
    State(shared): Api,
    headers: HeaderMap,
    Path((job, name)): Path<(Uuid, String)>,
    bytes: Bytes,
) -> Result<StatusCode, Refused> {
    holder(&shared, &headers, job).await?;
    let valid = !name.is_empty()
        && name.len() <= 200
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        && !name.starts_with('.');
    if !valid {
        return Err(Refused::Invalid("a result's name has letters, digits, '.', '-' and '_'".into()));
    }
    let hash: [u8; 32] = Sha256::digest(&bytes).into();
    let size = bytes.len() as i64;
    shared.results.put(job, &name, bytes).await.map_err(|error| {
        tracing::warn!(%error, %job, "storing a runner's result");
        Refused::Internal
    })?;
    shared.queue.add_result(job, &name, &hash, size).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn finish(
    State(shared): Api,
    headers: HeaderMap,
    Path(job): Path<Uuid>,
    Json(finish): Json<Finish>,
) -> Result<StatusCode, Refused> {
    let worker = holder(&shared, &headers, job).await?;
    let view = shared.queue.job(job).await?.ok_or(Refused::NotFound)?;
    let end = match finish {
        Finish::Done => End::Done,
        Finish::Failed { error } => End::Failed { error },
        Finish::Retry { reason, .. } if view.attempts >= view.max_attempts => End::Failed { error: reason },
        Finish::Retry { reason, after_seconds } => {
            let seed = [job.as_bytes().as_slice(), &view.attempts.to_be_bytes()].concat();
            let after = after_seconds
                .map(Duration::from_secs)
                .unwrap_or_else(|| shared.queue.backoff().delay(view.attempts, kernoid_jobs::backoff::spread(&seed)));
            End::Retry { after, error: reason }
        }
    };
    if shared.queue.finish(job, &worker, &end).await? { Ok(StatusCode::NO_CONTENT) } else { Err(Refused::NotHolder) }
}

/// Results kept in memory – for tests.
#[derive(Debug, Default)]
pub struct MemoryResults {
    stored: std::sync::Mutex<std::collections::BTreeMap<(Uuid, String), Bytes>>,
}

impl MemoryResults {
    pub fn get(&self, job: Uuid, name: &str) -> Option<Bytes> {
        self.stored.lock().ok()?.get(&(job, name.to_owned())).cloned()
    }
}

impl Results for MemoryResults {
    fn put<'a>(&'a self, job: Uuid, name: &'a str, bytes: Bytes) -> BoxFuture<'a, Result<(), String>> {
        let stored = match self.stored.lock() {
            Ok(mut stored) => {
                stored.insert((job, name.to_owned()), bytes);
                Ok(())
            }
            Err(_) => Err("poisoned".to_owned()),
        };
        Box::pin(async move { stored })
    }
}
