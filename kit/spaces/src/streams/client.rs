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
use crate::{FOUNDER_HEADER, SyncError, relay_error, state_error};

/// The status of a refusal of the relay, and what it said.
pub(super) fn refusal(error: &SyncError) -> Option<(u16, &str)> {
    let SyncError::Relay(message) = error else { return None };
    let (status, text) = message.strip_prefix("refused (")?.split_once("): ")?;
    Some((status.parse().ok()?, text))
}

/// The status of a refusal of the relay.
pub(super) fn refused_status(error: &SyncError) -> Option<u16> {
    refusal(error).map(|(status, _)| status)
}

/// How a refusal reads that is this device's clock's fault: nothing is concluded from it about the device.
pub(super) const WRONG_CLOCK: &str = "this device's clock is wrong";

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
        SyncError::Relay(_) => {
            refused_status(error).is_none_or(|status| status >= 500 || matches!(status, 401 | 408 | 429))
        }
        _ => false,
    }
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
        // The relay takes a request signed within five minutes of its own time; it refuses any other like one of a
        // device it does not know.
        if status == 401
            && let Some(date) = date
            && now_s().abs_diff(date) > MAX_SKEW
        {
            let (off, way) = if now_s() > date { (now_s() - date, "ahead of") } else { (date - now_s(), "behind") };
            let error = json!({ "error": format!("{WRONG_CLOCK} by {off} seconds: {way} the relay's") });
            return Ok((status, serde_json::to_vec(&error).expect("JSON")));
        }
        Ok((status, answer))
    }

    pub(super) fn refused(status: u16, body: &[u8]) -> SyncError {
        let message = serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_else(|| String::from_utf8_lossy(body).into_owned());
        relay_error(format!("refused ({status}): {message}"))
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
