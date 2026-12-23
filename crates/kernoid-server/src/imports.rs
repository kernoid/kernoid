// SPDX-License-Identifier: AGPL-3.0-or-later
//! The bodies of imports – calendars, address books, mailboxes –, which may be as large as what is exported (KPR 0024,
//! 4). They are parsed as a whole, so they are held in memory, and bounded there: all that arrive at once share
//! [`ARRIVING`], and only one that is large is worked on at a time. A tenant has one large import under way, so that none
//! takes the room of all others.

use std::{
    collections::HashSet,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use axum::{
    body::Body,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use crate::{
    BODY_LIMIT, Problem,
    errors::{Code, Failure},
};

/// The largest import: what an export has in it at the most (64 MiB of attachments, written in base64), and its text.
pub(crate) const IMPORT_LIMIT: usize = 128 * 1024 * 1024;
/// Bytes of large imports in memory at once.
const ARRIVING: usize = 2 * IMPORT_LIMIT;
/// How long an import waits for room, and how long the next piece of it may take to arrive.
const PATIENCE: Duration = Duration::from_secs(30);
/// How long a large import may take to arrive.
const ARRIVAL: Duration = Duration::from_secs(15 * 60);

/// The large imports under way in this process.
#[derive(Debug, Clone)]
pub(crate) struct Imports {
    room: Arc<Semaphore>,
    work: Arc<Semaphore>,
    tenants: Arc<Mutex<HashSet<Uuid>>>,
    patience: Duration,
}

impl Default for Imports {
    fn default() -> Self {
        Self {
            room: Arc::new(Semaphore::new(ARRIVING)),
            work: Arc::new(Semaphore::new(1)),
            tenants: Arc::default(),
            patience: PATIENCE,
        }
    }
}

/// The body of an import. While it lives, its room is taken.
#[derive(Debug)]
pub(crate) struct Import {
    pub body: Vec<u8>,
    _large: Option<Large>,
}

#[derive(Debug)]
struct Large {
    _tenant: Tenant,
    _room: OwnedSemaphorePermit,
    _work: OwnedSemaphorePermit,
}

/// The tenant's one large import.
#[derive(Debug)]
struct Tenant(Arc<Mutex<HashSet<Uuid>>>, Uuid);

impl Drop for Tenant {
    fn drop(&mut self) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.1);
    }
}

fn later(code: Code, detail: &str) -> Response {
    Failure { retry_after: Some(PATIENCE.as_secs()), ..Failure::new(code, detail) }.into_response()
}

impl Imports {
    /// Reads the body of an import into the tenant, once it is settled that the caller may import there.
    #[allow(clippy::result_large_err, reason = "the error is the finished answer, built once on the error path")]
    pub async fn take(&self, tenant: Uuid, headers: &HeaderMap, body: Body) -> Result<Import, Response> {
        let length = headers.get(header::CONTENT_LENGTH).and_then(|length| length.to_str().ok()?.parse().ok());
        // One that does not say how large it is may be as large as any.
        let most = length.unwrap_or(IMPORT_LIMIT).min(IMPORT_LIMIT);
        if most <= BODY_LIMIT {
            return Ok(Import { body: self.arrive(body, most, crate::REQUEST_TIMEOUT).await?, _large: None });
        }
        let new = self.tenants.lock().unwrap_or_else(PoisonError::into_inner).insert(tenant);
        if !new {
            return Err(later(Code::TooManyAttempts, "another large import of the tenant is under way"));
        }
        let taken = Tenant(self.tenants.clone(), tenant);
        let busy = || later(Code::Unavailable, "too many large imports at once, try again later");
        let room = self.room.clone().acquire_many_owned(u32::try_from(most).unwrap_or(u32::MAX));
        let room = tokio::time::timeout(self.patience, room).await.ok().and_then(Result::ok).ok_or_else(busy)?;
        let body = self.arrive(body, most, ARRIVAL).await?;
        // What is worked on takes several times its size; whoever waits here holds only what has arrived.
        let work = self.work.clone().acquire_owned().await.map_err(|_| busy())?;
        Ok(Import { body, _large: Some(Large { _tenant: taken, _room: room, _work: work }) })
    }

    /// The whole body, of `most` bytes at the most, within `time`.
    #[allow(clippy::result_large_err, reason = "the error is the finished answer, built once on the error path")]
    async fn arrive(&self, body: Body, most: usize, time: Duration) -> Result<Vec<u8>, Response> {
        let too_late = |_| Problem::new(StatusCode::REQUEST_TIMEOUT).into_response();
        let reading = async {
            let mut pieces = body.into_data_stream();
            let mut read = Vec::new();
            while let Some(piece) = tokio::time::timeout(self.patience, pieces.next()).await.map_err(too_late)? {
                // Only a limit on the way to here breaks a body off, or the client.
                let piece = piece.ok().filter(|piece| read.len() + piece.len() <= most);
                let Some(piece) = piece else {
                    return Err(Failure::new(Code::TooLarge, "the file is too large").into_response());
                };
                if read.is_empty() {
                    // At once: growing would hold it twice.
                    read.reserve_exact(most);
                }
                read.extend_from_slice(&piece);
            }
            Ok(read)
        };
        tokio::time::timeout(time, reading).await.map_err(too_late)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Bytes;

    fn announced(length: usize) -> HeaderMap {
        HeaderMap::from_iter([(header::CONTENT_LENGTH, length.into())])
    }

    #[tokio::test]
    async fn small_ones_pass_and_large_ones_take_turns() {
        let imports = Imports::default();
        let (one, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let large = || Body::from(vec![b'x'; BODY_LIMIT + 1]);
        let first = imports.take(one, &announced(BODY_LIMIT + 1), large()).await.unwrap();
        assert_eq!(first.body.len(), BODY_LIMIT + 1);

        // The tenant has one; another one's waits until it is done. Small ones wait for nothing.
        let refused = imports.take(one, &HeaderMap::new(), large()).await.unwrap_err();
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(refused.headers().contains_key(header::RETRY_AFTER));
        assert_eq!(imports.take(one, &announced(1), Body::from("x")).await.unwrap().body, b"x");
        let theirs = imports.clone();
        let headers = announced(BODY_LIMIT + 1);
        let waiting = tokio::spawn(async move { theirs.take(other, &headers, large()).await.map(|_| ()) });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        drop(first);
        waiting.await.unwrap().unwrap();
        assert_eq!(imports.room.available_permits(), ARRIVING);
        assert!(imports.tenants.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn what_does_not_arrive_gives_its_room_back() {
        let imports = Imports { patience: Duration::from_millis(400), ..Imports::default() };
        let never = || Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>());
        let mut waiting = Vec::new();
        for tenant in 0..3 {
            let imports = imports.clone();
            waiting.push(tokio::spawn(async move {
                let taken = imports.take(Uuid::from_u128(tenant), &HeaderMap::new(), never()).await;
                taken.unwrap_err().status()
            }));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // Two fill the room; the third gets it when the first is given up.
        assert_eq!(imports.room.available_permits(), 0);
        for late in waiting {
            assert_eq!(late.await.unwrap(), StatusCode::REQUEST_TIMEOUT);
        }
        assert_eq!(imports.room.available_permits(), ARRIVING);

        // Without any, one is told to come back.
        let _all = imports.room.clone().acquire_many_owned(ARRIVING as u32).await.unwrap();
        let refused = imports.take(Uuid::nil(), &HeaderMap::new(), Body::empty()).await.unwrap_err();
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(refused.headers().contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    async fn no_more_is_read_than_was_announced_or_fits() {
        let imports = Imports::default();
        let refused = imports.take(Uuid::nil(), &announced(3), Body::from("four")).await.unwrap_err();
        assert_eq!(refused.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let piece = Bytes::from(vec![b'x'; IMPORT_LIMIT / 4]);
        let endless = futures_util::stream::repeat_with(move || Ok::<_, std::io::Error>(piece.clone()));
        let refused = imports.take(Uuid::nil(), &HeaderMap::new(), Body::from_stream(endless)).await.unwrap_err();
        assert_eq!(refused.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(imports.tenants.lock().unwrap().is_empty());
    }
}
