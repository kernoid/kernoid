// SPDX-License-Identifier: AGPL-3.0-or-later
//! The protocol of runners (KPR 0018, 4): workers outside the program's process, reached over HTTPS. The program mounts
//! [`router`] below a path of its own and says who may run jobs ([`Runners`]: a service account's bearer token with the
//! permission `runner`) and where results go ([`Results`]: its object storage).
//!
//! | Request | Does |
//! |---|---|
//! | `POST /runners/register` | name, capabilities, kinds, version – the runner's id |
//! | `POST /runners/{id}/claim` | long poll (up to 50 s, or until the program stops): a job whose `requires` ⊆ the runner's capabilities |
//! | `POST /jobs/{job}/heartbeat` | moves the lease; `cancel: true` when the job was cancelled |
//! | `POST /jobs/{job}/logs` | lines with sequence numbers – resent safely |
//! | `PUT /jobs/{job}/results/{name}` | a result's bytes, to the program's storage; its SHA-256 in `queue_results` |
//! | `POST /jobs/{job}/finish` | `done`, `retry` with a reason, or `failed` with an error |
//!
//! Only the runner holding a job's lease writes its logs, results and end; requests without a valid token are refused
//! before anything is written. The requests of a job say which attempt they are of (`?attempt=2`): what comes late, of
//! one that ended, is refused with 409 like what comes from a runner that lost the job. One that does not say
//! it is taken to mean the running one.
//!
//! A program may complete a job at the moment it is handed out, or refuse to ([`Handover`],
//! [`router_with_handover`]) – with a secret that is in no table, say.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use axum::{Extension, Json, Router};
use jiff::Timestamp;
use kernoid_crypt::secret;
use kernoid_db::op::{above, all, any, at_least, empty, holds, is, now, within};
use kernoid_db::{Changes, Isolation, Object, Row, Tx};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::jobs::tables::{self, jobs, results, runners};
use crate::jobs::worker::BoxFuture;
use crate::jobs::{Claimed, End, Queue, QueueError, count};

/// A line of a job's log, at most this many bytes.
pub const MAX_LINE: usize = 16 * 1024;
/// The log of a job's attempt, at most this many bytes in all; later lines are dropped.
pub const MAX_LOG: i64 = 64 * 1024 * 1024;
/// The log of a job's attempt, at most this many lines, however short; later ones are dropped.
pub const MAX_LINES: u64 = 4 * 1024 * 1024;
/// The longest a claim waits.
pub const LONG_POLL: Duration = Duration::from_secs(50);

/// Who a request comes from cannot be told now: the login's provider does not answer, or is set up wrongly. What
/// happened is for the program's log, not for the runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("who the request comes from cannot be told now")]
pub struct Unavailable;

/// Who may run jobs: the service account a request's bearer token names, if it holds the permission `runner`.
pub trait Runners: Send + Sync + 'static {
    /// `None` refuses the runner (`401`), which then takes its credentials for wrong; [`Unavailable`] has it come again
    /// (`503`). Asked at every request, and again before a job is handed to a runner that waited for it.
    fn account<'a>(&'a self, headers: &'a HeaderMap) -> BoxFuture<'a, Result<Option<String>, Unavailable>>;
}

/// Where results go: the program's object storage.
pub trait Results: Send + Sync + 'static {
    fn put<'a>(&'a self, job: Uuid, name: &'a str, bytes: Bytes) -> BoxFuture<'a, Result<(), String>>;
}

/// Whom a job is handed to, as the program's login said ([`Runners`]) – never as the runner says of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    pub runner: Uuid,
    /// The account the runner logged in as.
    pub account: String,
}

/// What a program answers when a job is about to be handed out.
#[derive(Clone, PartialEq)]
pub enum Handed {
    /// The job as it was added.
    Unchanged,
    /// The job with this payload in place of the one it was added with. It goes to the runner in this one answer: the
    /// queue neither stores nor logs it, and the next attempt asks again.
    With(serde_json::Value),
    /// Not to be run. The job ends `failed` with the reason, whatever attempts are left – until an operator retries it,
    /// which asks again.
    Refuse { reason: String },
    /// Not now: what is needed is not there. An attempt like any other that is tried again – after `after`, or after the
    /// backoff –, and the last one fails the job with the reason.
    Later { reason: String, after: Option<Duration> },
}

/// Without the payload.
impl std::fmt::Debug for Handed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Handed::Unchanged => f.write_str("Unchanged"),
            Handed::With(_) => f.write_str("With(***)"),
            Handed::Refuse { reason } => f.debug_struct("Refuse").field("reason", reason).finish(),
            Handed::Later { reason, after } => {
                f.debug_struct("Later").field("reason", reason).field("after", after).finish()
            }
        }
    }
}

/// Asked between claiming a job for a runner and the answer that hands it over (KPR 0018, 4.4): the program may complete the
/// payload – with secrets that are read, or made, for this attempt and this runner –, or refuse the job.
///
/// The job is claimed already, so nobody else gets it meanwhile; the answer is waited for two thirds of the lease. Longer
/// than that is [`Handed::Later`]. Reasons are kept with the job and read by operators: they hold no secret. A runner that
/// breaks the connection off never gets what was answered; the job is tried again when its lease ends.
pub trait Handover: Send + Sync + 'static {
    fn hand_over<'a>(&'a self, job: &'a Claimed, to: &'a Recipient) -> BoxFuture<'a, Handed>;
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
    fn account<'a>(&'a self, headers: &'a HeaderMap) -> BoxFuture<'a, Result<Option<String>, Unavailable>> {
        let token = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        let found = token.and_then(|token| {
            let hash = secret::lookup_hash(token);
            // Compared as hashes, in constant time: no timing tells a token's prefix.
            self.tokens.iter().find(|(known, _)| secret::eq(known, &hash)).map(|(_, account)| account.clone())
        });
        Box::pin(async move { Ok(found) })
    }
}

/// Runners as service accounts of the program's project (KPR 0018, 4.1; kernoid's KPR 0023, 5): a token kernoid issued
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
    fn account<'a>(&'a self, headers: &'a HeaderMap) -> BoxFuture<'a, Result<Option<String>, Unavailable>> {
        let token = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        Box::pin(async move {
            let Some(token) = token else { return Ok(None) };
            match self.relying.current_service(token).await {
                Ok(principal) => Ok(principal.has_role(RUNNER_ROLE).then_some(principal.subject)),
                Err(error @ kernoid_auth::relying::AuthError::Token(_)) => {
                    tracing::debug!(%error, "a runner's token is not taken");
                    Ok(None)
                }
                Err(error) => {
                    tracing::warn!(%error, "a runner's token cannot be checked");
                    Err(Unavailable)
                }
            }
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
    /// The line's place in the log of all attempts: it grows, and [`Queue::logs`] goes on after it.
    pub seq: i64,
    /// The attempt that wrote it, counted from 1 – and on, when an operator retried the job.
    pub attempt: u32,
    /// The line's number in its attempt.
    pub line: u32,
    pub at: Timestamp,
    pub stream: String,
    pub text: String,
}

/// A result's manifest entry.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ResultView {
    pub name: String,
    /// The attempt that sent it, counted like [`LogView::attempt`]: an earlier one than the job's last, and the last did
    /// not send it again.
    pub attempt: u32,
    pub sha256: String,
    pub size: i64,
}

fn worker_name(runner: Uuid) -> String {
    format!("runner:{runner}")
}

/// A line's place among those of all attempts: the attempt's number above its own.
fn place(attempt: u32, line: u32) -> i64 {
    // Up to 2^31 attempts fit.
    i64::from(attempt.saturating_sub(1).min(i32::MAX as u32)) << 32 | i64::from(line)
}

/// How many attempts a job has had, over every operator's retry.
fn attempts_ever(job: &Row) -> Result<u32, kernoid_db::Error> {
    Ok(count(job, "attempts_ever")?.max(1))
}

/// Who writes to a job, and in which attempt: it is checked with the write.
#[derive(Debug, Clone)]
struct Holding {
    worker: String,
    attempt: u32,
}

impl Holding {
    fn is_of(&self, job: &Row) -> Result<bool, kernoid_db::Error> {
        Ok(job.get::<String>("state")? == "running"
            && job.get::<Option<String>>("worker")?.as_deref() == Some(&self.worker)
            && count(job, "attempts")? == self.attempt)
    }
}

/// Locks a job – one writer at a time, so that bounds hold – and gives the number of its running attempt; `None` when it
/// is not held as said, or gone.
async fn writing(tx: &mut Tx<'_>, job: Uuid, by: Option<&Holding>) -> Result<Option<u32>, QueueError> {
    let one = jobs().at([job]).read(&["state", "worker", "attempts", "attempts_ever"]);
    let Some(row) = tx.lock(one).await? else { return Ok(None) };
    if let Some(by) = by
        && !by.is_of(&row)?
    {
        return Ok(None);
    }
    Ok(Some(attempts_ever(&row)?))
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
    /// it executes, and bound to no other account ([`NewJob::accounts`](kernoid_jobs::NewJob::accounts)). `NotFound` when
    /// the runner is not the account's.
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
        let its_own = any([empty("accounts"), holds("accounts", account)]);
        self.take(all([within("requires", &capabilities), its_own]), &kinds, &worker_name(runner), lease).await
    }

    /// The worker name under which a runner of `account` holds the running `job`, if one does.
    pub async fn runner_holding(&self, job: Uuid, account: &str) -> Result<Option<String>, QueueError> {
        Ok(self.holding(job, account).await?.map(|holding| holding.worker))
    }

    async fn holding(&self, job: Uuid, account: &str) -> Result<Option<Holding>, QueueError> {
        let running = jobs().at([job]).when(is("state", "running")).read(&["worker", "attempts"]);
        let Some(row) = self.db().get(running).await? else { return Ok(None) };
        let Some(worker) = row.get::<Option<String>>("worker")? else { return Ok(None) };
        let runner = worker.strip_prefix("runner:").and_then(|id| Uuid::try_parse(id).ok());
        let Some(runner) = runner.filter(|runner| worker_name(*runner) == worker) else { return Ok(None) };
        let own = self.db().get(runners().at([runner]).when(is("account", account)).read(&["id"])).await?;
        let attempt = count(&row, "attempts")?;
        Ok(own.map(|_| Holding { worker, attempt }))
    }

    /// Appends lines to the log of a job's attempt; a line of a sequence number written already is not written again,
    /// lines beyond [`MAX_LOG`] and [`MAX_LINES`] are dropped. Returns the lines written.
    pub async fn append_logs(&self, job: Uuid, lines: &[LogLine]) -> Result<u64, QueueError> {
        Ok(self.append_logs_by(job, None, lines).await?.unwrap_or_default())
    }

    /// `None`: the job is not held as said.
    async fn append_logs_by(
        &self,
        job: Uuid,
        by: Option<&Holding>,
        lines: &[LogLine],
    ) -> Result<Option<u64>, QueueError> {
        kernoid_db::transaction!(self.db(), Isolation::Locked, |tx| {
            let Some(attempt) = writing(tx, job, by).await? else { return Ok(None) };
            let own = tables::logs().all().when(is("job", job)).when(at_least("seq", place(attempt, 0)));
            let mut used = tx.size(own, "text").await?;
            let mut written = 0;
            for line in lines {
                let Some(number) = u32::try_from(line.seq).ok().filter(|_| line.seq <= MAX_LINES) else { continue };
                // What a program prints may hold anything, a text in a database no NUL.
                let text = line.text.replace('\0', "\u{fffd}");
                let text = cut(&text, MAX_LINE);
                if used + text.len() as u64 > MAX_LOG as u64 {
                    break;
                }
                let new = Object::new()
                    .set("job", job)
                    .set("seq", place(attempt, number))
                    .set("at", now())
                    .set("stream", line.stream.as_str())
                    .set("text", text);
                if tx.insert(tables::logs(), new).await? {
                    used += text.len() as u64;
                    written += 1;
                }
            }
            Ok(Some(written))
        })
    }

    /// The lines of a job's log – those of all attempts, one after the other – after the place `after` (0: from the
    /// start).
    pub async fn logs(&self, job: Uuid, after: i64, limit: i64) -> Result<Vec<LogView>, QueueError> {
        let lines =
            tables::logs().all().when(is("job", job)).when(above("seq", after)).limit(limit.clamp(1, 10_000) as u32);
        let lines = self.db().find(lines).await?;
        let lines = lines.iter().map(|row| {
            let seq: i64 = row.get("seq")?;
            Ok(LogView {
                seq,
                attempt: (seq >> 32) as u32 + 1,
                line: (seq & 0xffff_ffff) as u32,
                at: row.get("at")?,
                stream: row.get("stream")?,
                text: row.get("text")?,
            })
        });
        lines.collect()
    }

    /// Notes a result in the manifest; one of the same name takes the place of the one before, as its bytes do.
    pub async fn add_result(&self, job: Uuid, name: &str, sha256: &[u8; 32], size: i64) -> Result<(), QueueError> {
        self.add_result_by(job, None, name, sha256, size).await.map(drop)
    }

    /// False: the job is not held as said.
    async fn add_result_by(
        &self,
        job: Uuid,
        by: Option<&Holding>,
        name: &str,
        sha256: &[u8; 32],
        size: i64,
    ) -> Result<bool, QueueError> {
        kernoid_db::transaction!(self.db(), Isolation::Locked, |tx| {
            let Some(attempt) = writing(tx, job, by).await? else { return Ok(false) };
            let result = Object::new().set("job", job).set("name", name).set("sha256", sha256.as_slice());
            let result = result.set("size", size).set("attempt", attempt).set("created_at", now());
            if !tx.insert(results(), result).await? {
                let newer = Changes::new().set("sha256", sha256.as_slice()).set("size", size).set("attempt", attempt);
                let one = results().at([kernoid_db::Value::from(job), name.into()]);
                tx.change(one, newer.set("created_at", now())).await?;
            }
            Ok(true)
        })
    }

    pub async fn results(&self, job: Uuid) -> Result<Vec<ResultView>, QueueError> {
        let found = self.db().find(results().all().when(is("job", job))).await?;
        let found = found.iter().map(|row| {
            let sha256: Vec<u8> = row.get("sha256")?;
            let sha256 = sha256.iter().map(|byte| format!("{byte:02x}")).collect();
            Ok(ResultView {
                name: row.get("name")?,
                attempt: count(row, "attempt")?.max(1),
                sha256,
                size: row.get("size")?,
            })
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
    handover: Option<Arc<dyn Handover>>,
    options: RunnerOptions,
    /// When leases that ended were last looked for.
    looked: std::sync::Mutex<Option<tokio::time::Instant>>,
}

type Api = State<Arc<Shared>>;

/// The runners' routes, to mount below a path of the program's (`Router::nest("/queue", …)`). Jobs of runners that are
/// gone are taken back as others ask for jobs; schedules, and removing old jobs, need a
/// [`Worker`](crate::jobs::worker::Worker) somewhere.
pub fn router(queue: Queue, runners: Arc<dyn Runners>, results: Arc<dyn Results>, options: RunnerOptions) -> Router {
    routes(Shared { queue, runners, results, handover: None, options, looked: Default::default() })
}

/// The same, and `handover` is asked before a job is handed to a runner.
pub fn router_with_handover(
    queue: Queue,
    runners: Arc<dyn Runners>,
    results: Arc<dyn Results>,
    handover: Arc<dyn Handover>,
    options: RunnerOptions,
) -> Router {
    routes(Shared { queue, runners, results, handover: Some(handover), options, looked: Default::default() })
}

fn routes(shared: Shared) -> Router {
    let max_result = shared.options.max_result;
    let shared = Arc::new(shared);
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
    Unavailable,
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
            Refused::Unavailable => {
                (StatusCode::SERVICE_UNAVAILABLE, "the program cannot check who the runner is; try again later")
                    .into_response()
            }
            // The lease is gone (taken back, or the job ended): the runner stops.
            Refused::NotHolder => (StatusCode::CONFLICT, "the job is not this runner's").into_response(),
            Refused::NotFound => StatusCode::NOT_FOUND.into_response(),
            Refused::Invalid(reason) => (StatusCode::BAD_REQUEST, reason).into_response(),
            Refused::Internal => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
}

async fn account(shared: &Shared, headers: &HeaderMap) -> Result<String, Refused> {
    shared.runners.account(headers).await.map_err(|_| Refused::Unavailable)?.ok_or(Refused::Unauthorized)
}

/// The attempt a request of a job is of.
#[derive(Debug, Deserialize)]
struct OfAttempt {
    attempt: Option<u32>,
}

/// How the runner holds `job`, if it is one of the request's account, and in the attempt the request is of.
async fn holder(shared: &Shared, headers: &HeaderMap, job: Uuid, of: &OfAttempt) -> Result<Holding, Refused> {
    let account = account(shared, headers).await?;
    let holding = shared.queue.holding(job, &account).await?.ok_or(Refused::NotHolder)?;
    if of.attempt.is_some_and(|attempt| attempt != holding.attempt) {
        return Err(Refused::NotHolder);
    }
    Ok(holding)
}

async fn register(
    State(shared): Api,
    headers: HeaderMap,
    Json(registration): Json<Registration>,
) -> Result<Json<Registered>, Refused> {
    let account = account(&shared, &headers).await?;
    Ok(Json(Registered { id: shared.queue.register_runner(&account, &registration).await? }))
}

/// How often a process looks for leases that ended, as runners ask it for jobs.
const LOOK: Duration = Duration::from_secs(30);

/// Takes back the jobs of runners that are gone: a program that mounts these routes and runs no worker has nobody else
/// who does.
async fn take_back(shared: &Shared) {
    {
        let mut looked = shared.looked.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if looked.is_some_and(|looked| looked.elapsed() < LOOK.min(shared.options.lease)) {
            return;
        }
        *looked = Some(tokio::time::Instant::now());
    }
    match shared.queue.reclaim().await {
        Ok(0) => {}
        Ok(reclaimed) => tracing::info!(reclaimed, "jobs of lost leases taken back"),
        Err(error) => tracing::warn!(%error, "taking back lost leases failed"),
    }
}

async fn claim(
    State(shared): Api,
    headers: HeaderMap,
    Path(runner): Path<Uuid>,
    stopping: Option<Extension<CancellationToken>>,
) -> Result<Response, Refused> {
    let stopping = stopping.unwrap_or_default().0;
    let to = Recipient { runner, account: account(&shared, &headers).await? };
    let deadline = tokio::time::Instant::now() + shared.options.long_poll;
    let mut listener = shared.queue.listen().await.ok();
    let mut just_checked = true;
    loop {
        take_back(&shared).await;
        if let Some(job) = shared.queue.claim_for_runner(runner, &to.account, shared.options.lease).await? {
            // The account may have lost its role while the runner waited, or while another job was not handed out.
            if !just_checked {
                let still = account(&shared, &headers).await;
                if still.as_ref().ok() != Some(&to.account) {
                    shared.queue.put_back(&job, &worker_name(runner)).await?;
                    return Err(still.err().unwrap_or(Refused::Unauthorized));
                }
            }
            just_checked = false;
            if let Some(job) = hand_over(&shared, job, &to).await? {
                // A payload may hold secrets.
                return Ok(([(header::CACHE_CONTROL, "no-store")], Json(job)).into_response());
            }
            // Not handed out: the next one, if there is time.
            if tokio::time::Instant::now() < deadline {
                continue;
            }
        }
        let now = tokio::time::Instant::now();
        // Nor longer than the process serves: the runner asks the next one.
        if now >= deadline || stopping.is_cancelled() {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        just_checked = false;
        // Woken by a new job, or again in a few seconds (a job may come due without anyone telling).
        let wait = (deadline - now).min(Duration::from_secs(5));
        let waiting = async {
            let woken = match listener.as_mut() {
                Some(listener) => listener.wait(wait).await.is_ok(),
                None => false,
            };
            if !woken {
                listener = None;
                tokio::time::sleep(wait).await;
            }
        };
        tokio::select! {
            () = waiting => {}
            () = stopping.cancelled() => {}
        }
    }
}

/// Asks the program about a job claimed for a runner; `None` when it does not go to it.
async fn hand_over(shared: &Shared, job: Claimed, to: &Recipient) -> Result<Option<RunnerJob>, Refused> {
    let lease = shared.options.lease;
    let worker = worker_name(to.runner);
    let mut payload = job.payload.clone();
    if let Some(handover) = &shared.handover {
        let handed = match tokio::time::timeout(lease * 2 / 3, handover.hand_over(&job, to)).await {
            Ok(handed) => handed,
            Err(_) => Handed::Later { reason: "the program took too long to hand the job over".into(), after: None },
        };
        let end = match handed {
            Handed::Unchanged => None,
            Handed::With(completed) => {
                payload = completed;
                None
            }
            Handed::Refuse { reason } => Some(End::Failed { error: reason }),
            Handed::Later { reason, after } => Some(retry(&shared.queue, &job, reason, after)),
        };
        if let Some(end) = end {
            tracing::info!(job = %job.id, account = to.account, ?end, "a job is not handed over");
            shared.queue.end(job.id, &worker, Some(job.attempt), &end).await?;
            return Ok(None);
        }
        // The runner's lease begins now.
        match shared.queue.renew(job.id, &worker, lease).await? {
            Some(false) => {}
            Some(true) => {
                let end = End::Failed { error: "cancelled".into() };
                shared.queue.end(job.id, &worker, Some(job.attempt), &end).await?;
                return Ok(None);
            }
            None => return Ok(None),
        }
    }
    Ok(Some(RunnerJob {
        id: job.id,
        kind: job.kind,
        payload,
        attempt: job.attempt,
        max_attempts: job.max_attempts,
        lease_seconds: lease.as_secs(),
    }))
}

/// The longest a retry is put off.
const LONGEST_WAIT: Duration = Duration::from_secs(366 * 24 * 3600);

/// The end of an attempt that is to be tried again: `after` or after the backoff; failed when it was the last.
fn retry(queue: &Queue, job: &Claimed, reason: String, after: Option<Duration>) -> End {
    let outcome = kernoid_jobs::Outcome::Retry { error: reason, after: after.map(|after| after.min(LONGEST_WAIT)) };
    crate::jobs::worker::end_of(queue, job, outcome)
}

async fn heartbeat(
    State(shared): Api,
    headers: HeaderMap,
    Path(job): Path<Uuid>,
    Query(of): Query<OfAttempt>,
) -> Result<Json<Heartbeat>, Refused> {
    let holding = holder(&shared, &headers, job, &of).await?;
    match shared.queue.renew(job, &holding.worker, shared.options.lease).await? {
        Some(cancel) => Ok(Json(Heartbeat { cancel })),
        None => Err(Refused::NotHolder),
    }
}

async fn logs(
    State(shared): Api,
    headers: HeaderMap,
    Path(job): Path<Uuid>,
    Query(of): Query<OfAttempt>,
    Json(logs): Json<Logs>,
) -> Result<StatusCode, Refused> {
    let holding = holder(&shared, &headers, job, &of).await?;
    match shared.queue.append_logs_by(job, Some(&holding), &logs.lines).await? {
        Some(_) => Ok(StatusCode::NO_CONTENT),
        None => Err(Refused::NotHolder),
    }
}

async fn result(
    State(shared): Api,
    headers: HeaderMap,
    Path((job, name)): Path<(Uuid, String)>,
    Query(of): Query<OfAttempt>,
    bytes: Bytes,
) -> Result<StatusCode, Refused> {
    let holding = holder(&shared, &headers, job, &of).await?;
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
    if !shared.queue.add_result_by(job, Some(&holding), &name, &hash, size).await? {
        return Err(Refused::NotHolder);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn finish(
    State(shared): Api,
    headers: HeaderMap,
    Path(job): Path<Uuid>,
    Query(of): Query<OfAttempt>,
    Json(finish): Json<Finish>,
) -> Result<StatusCode, Refused> {
    let Holding { worker, attempt } = holder(&shared, &headers, job, &of).await?;
    let end = match finish {
        Finish::Done => End::Done,
        Finish::Failed { error } => End::Failed { error },
        Finish::Retry { reason, after_seconds } => {
            let view = shared.queue.job(job).await?.ok_or(Refused::NotFound)?;
            let claimed = Claimed {
                id: job,
                kind: view.kind,
                payload: serde_json::Value::Null,
                attempt,
                max_attempts: view.max_attempts,
                schedule: None,
                scheduled_for: None,
            };
            retry(&shared.queue, &claimed, reason, after_seconds.map(Duration::from_secs))
        }
    };
    if shared.queue.end(job, &worker, Some(attempt), &end).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(Refused::NotHolder)
    }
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
