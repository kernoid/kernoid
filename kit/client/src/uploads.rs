// SPDX-License-Identifier: MIT
//! Upload sessions (KPR 0005, 5.1), kernoid's extension for large uploads: room is made for the whole before anything is
//! sent, the parts belong together, and one whose connection broke is sent again alone. [`Client::upload_large`] does it
//! all; the single steps are for programs that go on with an upload after a restart.

use std::{
    io::SeekFrom,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use bytes::Bytes;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncSeekExt};

use crate::{Client, Counted, Error, Result, UPLOAD_SESSIONS, Upload, check, encode, set_error};

/// Content up to this size goes up in one request.
pub const LARGE: u64 = 16 << 20;
/// How often a part, and finishing, are tried.
const TRIES: u32 = 4;
/// The largest part taken from a server: one is held in memory.
const LARGEST_PART: u64 = 64 << 20;

/// An upload under way at the server.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadSession {
    pub id: String,
    pub size: u64,
    /// Every part has so many bytes, but the last, which has the rest.
    pub part_size: u64,
    /// The parts that are there, numbered from 0.
    #[serde(default)]
    pub received: Vec<u32>,
}

impl UploadSession {
    /// The parts still to send: number, where it begins in the content, and its length.
    pub fn missing(&self) -> Vec<(u32, u64, u64)> {
        let count = self.size.div_ceil(self.part_size.max(1)) as u32;
        let part = |n: u32| (n, u64::from(n) * self.part_size);
        let parts = (0..count).filter(|n| !self.received.contains(n)).map(part);
        parts.map(|(n, start)| (n, start, self.part_size.min(self.size - start))).collect()
    }
}

/// Whether trying again may help: the connection broke, or the server is busy.
fn passes(error: &Error) -> bool {
    match error {
        Error::Transport(_) => true,
        Error::Status(status, _) => matches!(status, 408 | 429 | 500..),
        Error::Method { kind, .. } | Error::Set { kind, .. } => {
            matches!(kind.as_str(), "serverFail" | "serverUnavailable")
        }
        _ => false,
    }
}

/// Whether a session was refused only for lack of room for sessions: a plain upload may do.
pub(crate) fn no_room(error: &Error) -> bool {
    matches!(error, Error::Set { kind, .. } if kind == "noUploadRoom" || kind == "tooManyUploadSessions")
}

/// Whether a session is over with this error, and going on with it is of no use.
#[cfg(any(feature = "sync", test))]
pub(crate) fn over(error: &Error) -> bool {
    match error {
        Error::Status(status, _) => matches!(status, 400 | 404 | 409),
        Error::Set { .. } | Error::Method { .. } => !passes(error),
        _ => false,
    }
}

async fn wait(attempt: u32) {
    tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
}

impl Client {
    /// Whether the server takes uploads to `account` in sessions.
    pub fn has_upload_sessions(&self, account: &str) -> bool {
        self.session.capabilities.contains_key(UPLOAD_SESSIONS)
            && self
                .session
                .accounts
                .get(account)
                .is_some_and(|account| account.account_capabilities.contains_key(UPLOAD_SESSIONS))
    }

    /// Opens a session for content of `size` bytes. What has no room is refused here: `tooLarge`, `overQuota`,
    /// `noUploadRoom`, `tooManyUploadSessions` ([`Error::Set`]).
    pub async fn open_upload(&self, account: &str, kind: &str, size: u64) -> Result<UploadSession> {
        let arguments = json!({ "accountId": account, "create": { "u": { "size": size, "type": kind } } });
        let mut result = self.call(&[UPLOAD_SESSIONS], "UploadSession/set", arguments).await?;
        set_error(&result)?;
        read(result["created"]["u"].take())
    }

    /// A session of one's own as the server has it, to go on with it; `None` if it is gone.
    pub async fn upload_session(&self, account: &str, id: &str) -> Result<Option<UploadSession>> {
        let arguments = json!({ "accountId": account, "ids": [id] });
        let mut result = self.call(&[UPLOAD_SESSIONS], "UploadSession/get", arguments).await?;
        match result["list"].get_mut(0).map(Value::take) {
            Some(session) => read(session).map(Some),
            None => Ok(None),
        }
    }

    /// Sends one part; `progress` hears the bytes of it sent so far. Sending a part again that is there does no harm.
    pub async fn upload_part(
        &self,
        account: &str,
        session: &str,
        number: u32,
        content: Bytes,
        progress: impl FnMut(u64, u64) + Send + 'static,
    ) -> Result<()> {
        let template =
            self.session.capabilities.get(UPLOAD_SESSIONS).and_then(|sessions| sessions["uploadUrl"].as_str());
        let url = template
            .ok_or_else(|| Error::Protocol("no address for the parts of uploads".into()))?
            .replace("{accountId}", &encode(account))
            .replace("{sessionId}", &encode(session))
            .replace("{part}", &number.to_string());
        let size = content.len() as u64;
        let content =
            Counted { content: Box::pin(std::io::Cursor::new(content)), done: 0, size, progress: Box::new(progress) };
        let response = self
            .streaming
            .put(self.here(&url))
            .header("authorization", self.authorization())
            .header("content-type", "application/octet-stream")
            .body(kernoid_http::Body::reader(content, Some(size)))
            .send()
            .await?;
        check(response, 204).await.map(drop)
    }

    /// Makes an upload of a session that has all its parts. The server reads the whole for it, which takes its time; asking
    /// again after a connection broke answers the same upload.
    pub async fn finish_upload(&self, account: &str, session: &str) -> Result<Upload> {
        let arguments = json!({ "accountId": account, "ids": [session] });
        let calls = vec![("UploadSession/finish", arguments, "0")];
        let responses = self.request_with(&self.streaming, &[UPLOAD_SESSIONS], calls).await?;
        let mut result =
            responses.get("0").cloned().ok_or_else(|| Error::Protocol("no response to UploadSession/finish".into()))?;
        let refused = &result["notFinished"][session];
        if let Some(kind) = refused["type"].as_str() {
            let description = refused["description"].as_str().map(str::to_owned);
            return Err(Error::Set { kind: kind.to_owned(), description });
        }
        let mut upload = result["finished"][session].take();
        if let Some(upload) = upload.as_object_mut() {
            upload.insert("accountId".into(), json!(account));
        }
        read(upload)
    }

    /// Ends a session and lets its parts go.
    pub async fn discard_upload(&self, account: &str, session: &str) -> Result<()> {
        let arguments = json!({ "accountId": account, "destroy": [session] });
        self.call(&[UPLOAD_SESSIONS], "UploadSession/set", arguments).await.map(drop)
    }

    /// Sends what `session` still misses of `content` and finishes it; each part is tried a few times.
    /// `progress` hears the bytes of the whole that are there.
    pub async fn continue_upload(
        &self,
        account: &str,
        session: &UploadSession,
        content: &mut (impl AsyncRead + AsyncSeek + Send + Unpin),
        progress: impl FnMut(u64, u64) + Send + 'static,
    ) -> Result<Upload> {
        if session.part_size == 0 || session.part_size > LARGEST_PART {
            return Err(Error::Protocol(format!("parts of {} bytes", session.part_size)));
        }
        let progress = Arc::new(Mutex::new(progress));
        let missing = session.missing();
        let size = session.size;
        let mut done = size - missing.iter().map(|(_, _, length)| length).sum::<u64>();
        for (number, start, length) in missing {
            content.seek(SeekFrom::Start(start)).await?;
            let mut part = Vec::with_capacity(length as usize);
            (&mut *content).take(length).read_to_end(&mut part).await?;
            if part.len() as u64 != length {
                return Err(Error::Io(std::io::Error::other("the file changed while it was sent")));
            }
            let part = Bytes::from(part);
            let mut attempt = 1;
            loop {
                let progress = progress.clone();
                let tell = move |sent: u64, _: u64| {
                    (progress.lock().unwrap_or_else(PoisonError::into_inner))(done + sent, size);
                };
                match self.upload_part(account, &session.id, number, part.clone(), tell).await {
                    Ok(()) => break,
                    Err(error) if attempt < TRIES && passes(&error) => wait(attempt).await,
                    Err(error) => return Err(error),
                }
                attempt += 1;
            }
            done += length;
        }
        let mut attempt = 1;
        loop {
            match self.finish_upload(account, &session.id).await {
                Err(error) if attempt < TRIES && passes(&error) => wait(attempt).await,
                finished => return finished,
            }
            attempt += 1;
        }
    }

    /// Uploads content of any size: in a session if it is large and the server has them, else in one request.
    pub async fn upload_large(
        &self,
        account: &str,
        kind: &str,
        mut content: impl AsyncRead + AsyncSeek + Send + Unpin + 'static,
        size: u64,
        progress: impl FnMut(u64, u64) + Send + 'static,
    ) -> Result<Upload> {
        if size <= LARGE || !self.has_upload_sessions(account) {
            return self.upload(account, kind, content, size, progress).await;
        }
        let session = match self.open_upload(account, kind, size).await {
            Err(error) if no_room(&error) => return self.upload(account, kind, content, size, progress).await,
            session => session?,
        };
        let sent = self.continue_upload(account, &session, &mut content, progress).await;
        if sent.is_err() {
            // Its room is free again at once; if this fails too, it goes by itself.
            let _ = self.discard_upload(account, &session.id).await;
        }
        sent
    }
}

fn read<T: serde::de::DeserializeOwned>(value: Value) -> Result<T> {
    serde_json::from_value(value).map_err(|error| Error::Protocol(format!("the upload session: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_missing() {
        let session = |size, received| UploadSession { id: "s".into(), size, part_size: 10, received };
        assert_eq!(session(25, vec![]).missing(), [(0, 0, 10), (1, 10, 10), (2, 20, 5)]);
        assert_eq!(session(25, vec![2, 0]).missing(), [(1, 10, 10)]);
        assert_eq!(session(20, vec![0]).missing(), [(1, 10, 10)]);
        assert_eq!(session(0, vec![]).missing(), []);
    }

    #[test]
    fn errors_that_pass() {
        let set = |kind: &str| Error::Set { kind: kind.into(), description: None };
        for error in [Error::Transport("broke".into()), Error::Status(503, None), set("serverFail")] {
            assert!(passes(&error) && !over(&error), "{error}");
        }
        for error in [Error::Status(409, None), Error::Status(404, None), set("forbidden"), set("incomplete")] {
            assert!(!passes(&error) && over(&error), "{error}");
        }
        assert!(!passes(&Error::Unauthorized) && !over(&Error::Unauthorized));
        assert!(no_room(&set("noUploadRoom")) && !no_room(&set("overQuota")));
    }
}
