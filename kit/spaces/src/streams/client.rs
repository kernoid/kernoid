// SPDX-License-Identifier: MIT
//! Requests to a relay, signed by the device, and what its refusals mean.

use std::sync::Arc;

use kernoid_base::Bytes;
use kernoid_crypt::Domain;
use kernoid_crypt::pq::HybridKeys;
use kernoid_crypt::stream::{Request, StreamId, StreamKey, Token, request_signature, token_hash};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::State;
use super::joining::now_s;
use crate::transport::Transport;
use crate::{FOUNDER_HEADER, RefusalCode, SyncError, relay_error, state_error};

/// The status of a refusal of the relay.
pub(super) fn refused_status(error: &SyncError) -> Option<u16> {
    match error {
        SyncError::Refused { status, .. } => Some(*status),
        _ => None,
    }
}

/// Whether a refusal says that the relay does not know the device in the space (any more). One whose account is
/// deactivated is still a device of it, and may be served again; one whose clock is wrong signs what no relay takes.
pub(super) fn says_removed(error: &SyncError) -> bool {
    match error {
        SyncError::Refused { status: 401, code: Some(code), .. } => *code == RefusalCode::Removed,
        // A relay up to 0.10.0 says it in words alone. Any other 401 is of something else: of what stands before the
        // relay, or of a request changed on its way.
        SyncError::Refused { status: 401, code: None, message } => message.contains("not signed by a device"),
        _ => false,
    }
}

/// How far a device's clock may be from the relay's, in seconds – a little less than the relay allows, as its answer
/// was on its way.
const MAX_SKEW: u64 = 290;

/// Whether sending may go well later: the relay could not be reached, was busy, took too long, or answered with what is not an answer;
/// or this device is not known to it (removed – the synchronisation says so).
pub(super) fn transient(error: &SyncError) -> bool {
    match error {
        SyncError::Unreachable(_) => true,
        // Behind with the roster: what waits is not refused for good.
        SyncError::RelayBehind(streams) => streams.is_empty(),
        SyncError::Relay(_) => true,
        SyncError::Refused { status, .. } => *status >= 500 || matches!(status, 401 | 408 | 429),
        _ => false,
    }
}

/// What a person reads whose device's clock is not the relay's, which says `now`.
fn wrong_clock(now: u64) -> String {
    let here = now_s();
    let way = if here > now { "ahead of" } else { "behind" };
    format!("this device's clock is wrong by {} seconds: {way} the relay's", here.abs_diff(now))
}

fn not_published() -> SyncError {
    state_error("the space is on this device alone: publish it at a relay first")
}

/// The relay of a space that is kept at one.
pub(super) fn published(state: &State) -> Result<&str, SyncError> {
    state.relay.as_deref().ok_or_else(not_published)
}

/// Requests to a relay's protocol 2, signed by a device.
pub(super) struct Client<'a> {
    transport: Arc<dyn Transport>,
    base: String,
    domain: Domain,
    pub(super) keys: &'a HybridKeys,
}

/// Tokens a request carries.
#[derive(Default)]
pub(super) struct Tokens {
    pub(super) read: Option<String>,
    pub(super) write: Option<String>,
    pub(super) founder: Option<String>,
}

impl<'a> Client<'a> {
    pub(super) fn new(transport: &Arc<dyn Transport>, base: &str, domain: Domain, keys: &'a HybridKeys) -> Self {
        Client { transport: transport.clone(), base: base.trim_end_matches('/').to_owned(), domain, keys }
    }

    fn signed_path(&self, path: &str) -> String {
        let prefix = self.base.split("://").nth(1).and_then(|rest| rest.find('/').map(|i| &rest[i..])).unwrap_or("");
        format!("{prefix}{path}")
    }

    pub(super) fn send(
        &self,
        method: &str,
        path: &str,
        tokens: Tokens,
        body: Option<Vec<u8>>,
    ) -> Result<(u16, Vec<u8>), SyncError> {
        let url = format!("{}{path}", self.base);
        let signed = Request {
            method,
            path: &self.signed_path(path),
            body: body.as_deref().unwrap_or_default(),
            read: tokens.read.as_deref(),
            write: tokens.write.as_deref(),
        };
        let signature = request_signature(self.domain, self.keys, &signed, now_s());
        let mut headers = vec![("Authorization", signature.as_str())];
        if let Some(token) = &tokens.read {
            headers.push((kernoid_crypt::stream::READ_HEADER, token));
        }
        if let Some(token) = &tokens.write {
            headers.push((kernoid_crypt::stream::WRITE_HEADER, token));
        }
        if let Some(token) = &tokens.founder {
            headers.push((FOUNDER_HEADER, token));
        }
        if body.is_some() {
            headers.push(("Content-Type", "application/json"));
        }
        let (status, answer, date) = self
            .transport
            .send_dated(method, &url, &headers, body)
            .map_err(|e| SyncError::Unreachable(format!("{}: {e}", self.base)))?;
        // The relay takes a request signed within five minutes of its own time. One up to 0.10.0 refuses any other like
        // one of a device it does not know: then the time of its answer tells.
        if status == 401
            && let Some(date) = date
            && now_s().abs_diff(date) > MAX_SKEW
            && serde_json::from_slice(&answer).ok().and_then(|answer: Value| RefusalCode::of(&answer)).is_none()
        {
            return Ok((status, serde_json::to_vec(&json!({ "code": "clock", "now": date })).expect("JSON")));
        }
        Ok((status, answer))
    }

    pub(super) fn refused(status: u16, body: &[u8]) -> SyncError {
        let answer = serde_json::from_slice::<Value>(body).ok();
        let code = answer.as_ref().and_then(RefusalCode::of);
        let message = match code {
            Some(RefusalCode::Clock { now: Some(now) }) => wrong_clock(now),
            _ => answer
                .and_then(|answer| answer.get("error").and_then(Value::as_str).map(str::to_owned))
                .unwrap_or_else(|| String::from_utf8_lossy(body).into_owned()),
        };
        SyncError::Refused { status, code, message }
    }

    pub(super) fn json<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        tokens: Tokens,
        body: Option<Vec<u8>>,
    ) -> Result<T, SyncError> {
        let (status, answer) = self.send(method, path, tokens, body)?;
        if status != 200 {
            return Err(Self::refused(status, &answer));
        }
        serde_json::from_slice(&answer).map_err(relay_error)
    }

    pub(super) fn expect(
        &self,
        method: &str,
        path: &str,
        tokens: Tokens,
        body: Option<Vec<u8>>,
        ok: &[u16],
    ) -> Result<u16, SyncError> {
        let (status, answer) = self.send(method, path, tokens, body)?;
        if ok.contains(&status) { Ok(status) } else { Err(Self::refused(status, &answer)) }
    }
}

pub(super) fn stream_tokens(domain: Domain, key: &StreamKey, stream: &StreamId, generation: u32) -> Vec<u8> {
    let hash = |which| Bytes(token_hash(&key.token(domain, which, stream, generation)).0.to_vec());
    serde_json::to_vec(&json!({
        "generation": generation, "read": hash(Token::Read), "write": hash(Token::Write),
    }))
    .expect("JSON")
}
