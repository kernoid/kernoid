// SPDX-License-Identifier: MIT
//! Answers.

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use tokio::time::Instant;

use crate::{
    conn::{Conn, Target, within},
    error::{Error, Kind, Result},
    message::{Headers, Status},
    pool::Pool,
    wire::{Decoder, Step},
};

/// An answer: its head, and its body as it comes. Read to its end, the connection serves the next request; dropped
/// before, it is closed.
pub struct Response {
    status: Status,
    headers: Headers,
    body: Incoming,
}

/// A body on its way.
pub(crate) struct Incoming {
    /// None at the end, and after an error.
    pub conn: Option<Conn>,
    pub decoder: Decoder,
    pub length: Option<u64>,
    /// Where the connection goes at the end, if it may be used again.
    pub pool: Option<Arc<Pool>>,
    pub target: Target,
    /// When the whole exchange must be over, and how long a read may take.
    pub deadline: Option<Instant>,
    pub idle: Option<Duration>,
}

impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Response").field("status", &self.status).field("headers", &self.headers).finish_non_exhaustive()
    }
}

impl Incoming {
    async fn chunk(&mut self) -> Result<Option<Bytes>> {
        loop {
            match self.ready() {
                Ok(Step::Data(bytes)) => return Ok(Some(bytes)),
                Ok(Step::End) => return Ok(None),
                Ok(Step::More) => {}
                Err(error) => return Err(self.failed(Kind::Protocol, error)),
            }
            let Some(conn) = &mut self.conn else {
                return Err(self.failed(Kind::Protocol, "the answer failed before".into()));
            };
            let left = self.deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
            let limit = left.into_iter().chain(self.idle).min();
            match within(limit, conn.fill()).await {
                Some(Ok(true)) => {}
                Some(Ok(false)) => {
                    if let Err(error) = self.decoder.closed() {
                        return Err(self.failed(Kind::Protocol, error));
                    }
                    self.conn = None;
                }
                Some(Err(error)) => return Err(self.failed(Kind::Io, format!("the answer: {error}"))),
                None => return Err(self.failed(Kind::Timeout, "the answer took too long".into())),
            }
        }
    }

    /// What the bytes read so far give; at the end, the connection goes back to the pool.
    fn ready(&mut self) -> std::result::Result<Step, String> {
        let Some(conn) = &mut self.conn else {
            return Ok(if self.decoder == Decoder::Done { Step::End } else { Step::More });
        };
        let step = self.decoder.step(&mut conn.buf)?;
        if step == Step::End {
            self.release();
        }
        Ok(step)
    }

    pub(crate) fn release(&mut self) {
        if let (Some(conn), Some(pool)) = (self.conn.take(), self.pool.take()) {
            pool.put(&self.target, conn);
        }
    }

    fn failed(&mut self, kind: Kind, message: String) -> Error {
        self.conn = None;
        Error::new(kind, message).at(&self.target.to_string())
    }
}

/// An answer not read whose end has come already – a short one, mostly – gives its connection back too.
impl Drop for Incoming {
    fn drop(&mut self) {
        while self.conn.is_some() && matches!(self.ready(), Ok(Step::Data(_))) {}
    }
}

impl Response {
    pub(crate) fn new(status: Status, headers: Headers, mut body: Incoming) -> Self {
        if body.decoder == Decoder::Done {
            body.release();
        }
        Response { status, headers, body }
    }

    pub fn status(&self) -> Status {
        self.status
    }

    pub fn headers(&self) -> &Headers {
        &self.headers
    }

    /// The length of the body that comes, if the server said it.
    pub fn content_length(&self) -> Option<u64> {
        self.body.length
    }

    /// This answer, or an error if its status is 4xx or 5xx.
    pub fn error_for_status(self) -> Result<Self> {
        if self.status.as_u16() < 400 {
            return Ok(self);
        }
        Err(self.error(Kind::Status, format!("the server answered {}", self.status)))
    }

    /// The next piece of the body, as the server sends it; `None` at its end. A body that breaks off before its end
    /// is an error, never a short body.
    pub async fn chunk(&mut self) -> Result<Option<Bytes>> {
        self.body.chunk().await
    }

    /// The whole body, of at most `limit` bytes; a longer one fails as soon as that is known.
    pub async fn bytes(mut self, limit: usize) -> Result<Bytes> {
        let too_large = |this: &Self| this.error(Kind::TooLarge, format!("an answer of more than {limit} bytes"));
        if self.content_length().is_some_and(|length| length > limit as u64) {
            return Err(too_large(&self));
        }
        let Some(first) = self.chunk().await? else { return Ok(Bytes::new()) };
        let mut whole = Vec::new();
        let mut next = Some(first);
        while let Some(piece) = next {
            if piece.len() > limit - whole.len() {
                return Err(too_large(&self));
            }
            whole.extend_from_slice(&piece);
            next = self.chunk().await?;
        }
        Ok(whole.into())
    }

    /// The whole body as text, which must be UTF-8.
    pub async fn text(self, limit: usize) -> Result<String> {
        let origin = self.body.target.to_string();
        let bytes = self.bytes(limit).await?;
        String::from_utf8(bytes.into()).map_err(|_| Error::new(Kind::Decode, "an answer that is not UTF-8").at(&origin))
    }

    /// The whole body as JSON.
    #[cfg(feature = "json")]
    pub async fn json<T: serde::de::DeserializeOwned>(self, limit: usize) -> Result<T> {
        let origin = self.body.target.to_string();
        let bytes = self.bytes(limit).await?;
        serde_json::from_slice(&bytes)
            .map_err(|error| Error::new(Kind::Decode, format!("not the JSON expected: {error}")).at(&origin))
    }

    fn error(&self, kind: Kind, message: String) -> Error {
        Error::new(kind, message).at(&self.body.target.to_string())
    }
}
