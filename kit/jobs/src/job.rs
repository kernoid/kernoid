// SPDX-License-Identifier: MIT
//! What a job is (KPR 0018, 1) – the same on devices and on servers.

use std::time::Duration;

use jiff::Timestamp;

/// Payloads larger than this are refused.
pub const MAX_PAYLOAD: usize = 256 * 1024;
/// A job's last error is cut to this many bytes.
pub const MAX_ERROR: usize = 4 * 1024;
/// Attempts of a job unless it names its own.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 10;

/// The states of a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Ready,
    Running,
    Done,
    Failed,
    Cancelled,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Ready => "ready",
            State::Running => "running",
            State::Done => "done",
            State::Failed => "failed",
            State::Cancelled => "cancelled",
        }
    }

    pub fn from_text(text: &str) -> Option<State> {
        Some(match text {
            "ready" => State::Ready,
            "running" => State::Running,
            "done" => State::Done,
            "failed" => State::Failed,
            "cancelled" => State::Cancelled,
            _ => return None,
        })
    }
}

/// What a job's key is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyMode {
    /// A job of the key that waits already is not added again: adding returns the one waiting.
    Dedupe,
    /// At most one job of the key runs at a time; the others wait.
    Exclusive,
}

impl KeyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyMode::Dedupe => "dedupe",
            KeyMode::Exclusive => "exclusive",
        }
    }

    pub fn from_text(text: &str) -> Option<KeyMode> {
        match text {
            "dedupe" => Some(KeyMode::Dedupe),
            "exclusive" => Some(KeyMode::Exclusive),
            _ => None,
        }
    }
}

/// A job to add.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct NewJob {
    /// The handler's name.
    pub kind: String,
    pub payload: serde_json::Value,
    /// Not before; now when `None`.
    pub run_at: Option<Timestamp>,
    /// −100…100, higher first.
    pub priority: i16,
    pub max_attempts: u32,
    pub key: Option<(String, KeyMode)>,
    /// For runners (KPR 0018, 4.2): the capabilities a runner needs to take it. `None`: a job for the program's own
    /// workers, which never take a job for runners.
    pub requires: Option<Vec<String>>,
    /// For runners (KPR 0018, 4.2): only one that logs in as one of these accounts takes it. `None`: whoever runs the
    /// program's jobs.
    #[serde(default)]
    pub accounts: Option<Vec<String>>,
}

impl NewJob {
    pub fn new(kind: impl Into<String>, payload: serde_json::Value) -> NewJob {
        NewJob {
            kind: kind.into(),
            payload,
            run_at: None,
            priority: 0,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            key: None,
            requires: None,
            accounts: None,
        }
    }

    pub fn at(mut self, run_at: Timestamp) -> NewJob {
        self.run_at = Some(run_at);
        self
    }

    pub fn priority(mut self, priority: i16) -> NewJob {
        self.priority = priority.clamp(-100, 100);
        self
    }

    pub fn max_attempts(mut self, max_attempts: u32) -> NewJob {
        self.max_attempts = max_attempts.max(1);
        self
    }

    /// Not added again while one of the key waits.
    pub fn dedupe(mut self, key: impl Into<String>) -> NewJob {
        self.key = Some((key.into(), KeyMode::Dedupe));
        self
    }

    /// Never running beside another of the key.
    pub fn exclusive(mut self, key: impl Into<String>) -> NewJob {
        self.key = Some((key.into(), KeyMode::Exclusive));
        self
    }

    /// For a runner with these capabilities.
    pub fn requires(mut self, capabilities: impl IntoIterator<Item = impl Into<String>>) -> NewJob {
        self.requires = Some(capabilities.into_iter().map(Into::into).collect());
        self
    }

    /// For a runner that logs in as one of these accounts – as the program knows them from its login, whatever the runner
    /// says of itself. The job is one for runners, with or without [`requires`](Self::requires).
    pub fn accounts(mut self, accounts: impl IntoIterator<Item = impl Into<String>>) -> NewJob {
        self.accounts = Some(accounts.into_iter().map(Into::into).collect());
        self.requires.get_or_insert_default();
        self
    }

    /// Checks what a store cannot: the kind, the size of the payload, the priority.
    pub fn check(&self) -> Result<(), crate::JobError> {
        if self.kind.is_empty() || self.kind.len() > 200 {
            return Err(crate::JobError::Invalid("a job's kind has 1 to 200 bytes".into()));
        }
        if !(-100..=100).contains(&self.priority) {
            return Err(crate::JobError::Invalid("a job's priority is between -100 and 100".into()));
        }
        if self.max_attempts == 0 {
            return Err(crate::JobError::Invalid("a job has at least one attempt".into()));
        }
        if serde_json::to_vec(&self.payload).map_or(true, |bytes| bytes.len() > MAX_PAYLOAD) {
            return Err(crate::JobError::Invalid(format!("a job's payload has at most {MAX_PAYLOAD} bytes")));
        }
        if let Some((key, _)) = &self.key
            && (key.is_empty() || key.len() > 500)
        {
            return Err(crate::JobError::Invalid("a job's key has 1 to 500 bytes".into()));
        }
        if let Some(accounts) = &self.accounts {
            if self.requires.is_none() {
                return Err(crate::JobError::Invalid("only a job for runners is bound to accounts".into()));
            }
            // An empty set is a mistake of the caller's, not a job for everyone.
            if accounts.is_empty() || accounts.iter().any(String::is_empty) {
                return Err(crate::JobError::Invalid("a job bound to accounts names them".into()));
            }
        }
        Ok(())
    }
}

/// What a handler says of its attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Done,
    /// Tried again – after `after`, or after the backoff – while attempts are left; failed otherwise.
    Retry {
        error: String,
        after: Option<Duration>,
    },
    /// Failed without another attempt.
    Fail(String),
}

impl Outcome {
    /// Tried again after the backoff.
    pub fn error(error: impl std::fmt::Display) -> Outcome {
        Outcome::Retry { error: error.to_string(), after: None }
    }

    pub fn retry_after(after: Duration, reason: impl std::fmt::Display) -> Outcome {
        Outcome::Retry { error: reason.to_string(), after: Some(after) }
    }

    pub fn fail_for_good(error: impl std::fmt::Display) -> Outcome {
        Outcome::Fail(error.to_string())
    }
}

impl<E: std::fmt::Display> From<Result<(), E>> for Outcome {
    fn from(result: Result<(), E>) -> Outcome {
        match result {
            Ok(()) => Outcome::Done,
            Err(error) => Outcome::error(error),
        }
    }
}

/// A job's error cut to `MAX_ERROR` bytes, at a character boundary.
pub fn cut_error(error: &str) -> &str {
    if error.len() <= MAX_ERROR {
        return error;
    }
    let mut end = MAX_ERROR;
    while !error.is_char_boundary(end) {
        end -= 1;
    }
    &error[..end]
}
