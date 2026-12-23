// SPDX-License-Identifier: MIT
//! Push over EventSource (RFC 8620, 7.3): a task that listens to the stream and tells which types changed; after a
//! break it connects again, waiting longer each time (up to a minute).

use std::{
    collections::BTreeSet,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::{Buf, Bytes};
use futures_util::Stream;
use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader, ReadBuf};

use crate::Client;

/// What the stream tells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Push {
    /// The types whose state changed, in any account (`Email`, `Mailbox`, `FileNode` …).
    Changed(BTreeSet<String>),
    /// The stream broke; it is being opened again.
    Lost(String),
    /// The stream is open (again).
    Connected,
}

/// A reminder of a task that is due now (KPR 0004, 15): it names the task, never its title.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskAlert {
    pub account_id: String,
    pub task_id: String,
    /// For one instance of a task that repeats: which one.
    #[serde(default)]
    pub recurrence_id: Option<String>,
    pub alert_id: String,
}

impl TaskAlert {
    /// The id the task – or the instance – has in `Task/get`.
    pub fn id(&self) -> String {
        match &self.recurrence_id {
            Some(instance) => format!("{}_{}", self.task_id, instance.replace(['-', ':'], "")),
            None => self.task_id.clone(),
        }
    }
}

/// What [`listen_with_alerts`] hears.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard {
    Push(Push),
    TaskAlert(TaskAlert),
}

/// The events of an `text/event-stream` (HTML, 9.2): name and data of each, as they arrive.
#[derive(Debug)]
pub struct Events<R> {
    reader: BufReader<R>,
}

impl<R: AsyncRead + Unpin> Events<R> {
    pub fn new(reader: R) -> Self {
        Self { reader: BufReader::new(reader) }
    }

    /// The next event; `None` when the stream ends.
    pub async fn next(&mut self) -> Option<std::io::Result<(String, String)>> {
        let (mut name, mut data) = (String::new(), Vec::<String>::new());
        let mut line = String::new();
        loop {
            line.clear();
            match self.reader.read_line(&mut line).await {
                Ok(0) => return None,
                Ok(_) => {}
                Err(error) => return Some(Err(error)),
            }
            let line = line.trim_end_matches(['\r', '\n']);
            if line.is_empty() {
                if data.is_empty() && name.is_empty() {
                    continue;
                }
                let name = if name.is_empty() { "message".to_owned() } else { std::mem::take(&mut name) };
                return Some(Ok((name, data.join("\n"))));
            }
            if line.starts_with(':') {
                continue;
            }
            let (field, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "event" => name = value.to_owned(),
                "data" => data.push(value.to_owned()),
                _ => {}
            }
        }
    }
}

/// A stream of pieces, read as one.
struct Pieces<S> {
    stream: S,
    piece: Bytes,
}

impl<S: Stream<Item = io::Result<Bytes>> + Unpin> AsyncRead for Pieces<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        while self.piece.is_empty() {
            match ready!(Pin::new(&mut self.stream).poll_next(cx)) {
                Some(piece) => self.piece = piece?,
                None => return Poll::Ready(Ok(())),
            }
        }
        let count = self.piece.len().min(buf.remaining());
        buf.put_slice(&self.piece[..count]);
        self.piece.advance(count);
        Poll::Ready(Ok(()))
    }
}

/// The types a `StateChange` names (RFC 8620, 7.1).
pub fn changed_types(data: &str) -> BTreeSet<String> {
    let Ok(value) = serde_json::from_str::<Value>(data) else { return BTreeSet::new() };
    value
        .get("changed")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|accounts| accounts.values())
        .filter_map(Value::as_object)
        .flat_map(|types| types.keys().cloned())
        .collect()
}

/// Listens in a task of its own (on the current tokio runtime) until `out` returns false.
pub fn listen(client: Client, out: impl Fn(Push) -> bool + Send + 'static) -> tokio::task::JoinHandle<()> {
    listen_with_alerts(client, move |heard| match heard {
        Heard::Push(push) => out(push),
        Heard::TaskAlert(_) => true,
    })
}

/// Like [`listen`], and hears the reminders of tasks as they are due.
pub fn listen_with_alerts(client: Client, out: impl Fn(Heard) -> bool + Send + 'static) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut wait = Duration::from_secs(2);
        loop {
            match client.event_source(60).await {
                Ok(stream) => {
                    if !out(Heard::Push(Push::Connected)) {
                        return;
                    }
                    wait = Duration::from_secs(2);
                    let mut events = Events::new(Pieces { stream, piece: Bytes::new() });
                    while let Some(event) = events.next().await {
                        let Ok((name, data)) = event else { break };
                        if name == "taskAlert"
                            && let Ok(alert) = serde_json::from_str(&data)
                            && !out(Heard::TaskAlert(alert))
                        {
                            return;
                        }
                        if name != "state" {
                            continue;
                        }
                        let types = changed_types(&data);
                        if !types.is_empty() && !out(Heard::Push(Push::Changed(types))) {
                            return;
                        }
                    }
                    if !out(Heard::Push(Push::Lost("the stream ended".into()))) {
                        return;
                    }
                }
                Err(error) => {
                    if !out(Heard::Push(Push::Lost(error.to_string()))) {
                        return;
                    }
                }
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(Duration::from_secs(60));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn events() {
        let stream = ": hello\n\nevent: state\ndata: {\"@type\":\"StateChange\",\ndata: \"changed\":{\"a\":{\"Email\":\"1\",\"Mailbox\":\"2\"}}}\n\nevent: ping\ndata: {\"interval\":60}\n\n";
        let mut reader = Events::new(stream.as_bytes());
        let mut events = Vec::new();
        while let Some(event) = reader.next().await {
            events.push(event.unwrap());
        }
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].0, "state");
        let types: Vec<_> = changed_types(&events[0].1).into_iter().collect();
        assert_eq!(types, ["Email", "Mailbox"]);
        assert_eq!(events[1].0, "ping");
        assert!(changed_types(&events[1].1).is_empty());
        let alert = r#"{"@type":"TaskAlert","accountId":"A","taskId":"t","uid":"u","recurrenceId":"2027-01-08T18:00:00","alertId":"1"}"#;
        let alert: TaskAlert = serde_json::from_str(alert).unwrap();
        assert_eq!(alert.id(), "t_20270108T180000");
    }
}
