// SPDX-License-Identifier: MIT
//! Connections kept for the next request. Each is watched by a small task while it waits: one that the server closes,
//! that says something unasked or that has waited too long is dropped at once, not found broken by the next request.

use std::{
    collections::HashMap,
    future::poll_fn,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll},
    time::Duration,
};

use bytes::BytesMut;
use tokio::{
    io::{AsyncRead, ReadBuf},
    runtime::Handle,
    task::AbortHandle,
    time::{Instant, timeout},
};

use crate::conn::{Conn, Io, Target};

/// How long a connection waits. Shorter than servers and load balancers commonly wait (60 or 75 seconds), so that
/// they rarely close one just as a request goes out on it.
const IDLE: Duration = Duration::from_secs(45);
/// How many wait for one origin, and for all.
const PER_ORIGIN: usize = 16;
const ALL: usize = 128;

type Slot = Arc<Mutex<Option<Box<dyn Io>>>>;

struct Waiting {
    slot: Slot,
    watcher: AbortHandle,
    since: Instant,
}

impl Waiting {
    fn take(self) -> Option<Box<dyn Io>> {
        let io = lock(&self.slot).take();
        self.watcher.abort();
        io
    }
}

#[derive(Default)]
pub(crate) struct Pool {
    waiting: Mutex<HashMap<Target, Vec<Waiting>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Pool {
    /// The connection to `target` used last, if one is still open.
    pub async fn take(&self, target: &Target) -> Option<Conn> {
        if !lock(&self.waiting).contains_key(target) {
            return None;
        }
        // The watchers saw nothing while their runtime stood still – one that a thread only enters for its requests. So
        // the runtime looks at its sockets once, and the connection is asked itself.
        tokio::task::yield_now().await;
        while let Some(mut io) = self.last(target) {
            if poll_fn(|cx| Poll::Ready(silent(&mut io, cx).is_pending())).await {
                return Some(Conn { io, buf: BytesMut::new() });
            }
        }
        None
    }

    fn last(&self, target: &Target) -> Option<Box<dyn Io>> {
        let mut waiting = lock(&self.waiting);
        let list = waiting.get_mut(target)?;
        let mut found = None;
        while let Some(last) = list.pop() {
            found = Some(last).filter(|last| last.since.elapsed() < IDLE).and_then(Waiting::take);
            if found.is_some() {
                break;
            }
        }
        if list.is_empty() {
            waiting.remove(target);
        }
        found
    }

    /// Keeps a connection whose last answer was read to its end. One with more in its buffer than that answer is not
    /// in step with the server, and dropped.
    pub fn put(&self, target: &Target, conn: Conn) {
        // Outside a runtime there is nothing to watch it, nor to use it.
        let Ok(runtime) = Handle::try_current() else { return };
        if !conn.buf.is_empty() {
            return;
        }
        let mut waiting = lock(&self.waiting);
        waiting.retain(|_, list| {
            list.retain(|one| !one.watcher.is_finished());
            !list.is_empty()
        });
        if waiting.values().map(Vec::len).sum::<usize>() >= ALL
            || waiting.get(target).is_some_and(|list| list.len() >= PER_ORIGIN)
        {
            return;
        }
        let slot: Slot = Arc::new(Mutex::new(Some(conn.io)));
        let watcher = runtime.spawn(watch(slot.clone())).abort_handle();
        waiting.entry(target.clone()).or_default().push(Waiting { slot, watcher, since: Instant::now() });
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        lock(&self.waiting).values().flatten().filter(|one| !one.watcher.is_finished()).count()
    }
}

/// Closes what waits: the watchers would keep it for as long as it may wait.
impl Drop for Pool {
    fn drop(&mut self) {
        for (_, list) in lock(&self.waiting).drain() {
            for one in list {
                drop(one.take());
            }
        }
    }
}

/// Pending while the connection is open and says nothing. Bytes, the end and an error all mean the same: it is none
/// for another request.
fn silent(io: &mut Box<dyn Io>, cx: &mut Context<'_>) -> Poll<()> {
    let mut byte = [0; 1];
    Pin::new(io).poll_read(cx, &mut ReadBuf::new(&mut byte)).map(drop)
}

/// Until the connection is taken, closed, says anything, or has waited too long.
async fn watch(slot: Slot) {
    let quiet = poll_fn(|cx| match lock(&slot).as_mut() {
        Some(io) => silent(io, cx),
        None => Poll::Ready(()),
    });
    let _ = timeout(IDLE, quiet).await;
    drop(lock(&slot).take());
}
