// SPDX-License-Identifier: AGPL-3.0-or-later
use std::{
    io,
    sync::{Arc, Mutex},
    time::{Duration, UNIX_EPOCH},
};

use super::*;

#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl io::Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Buffer {
    /// The lines written, each without its timestamp.
    fn lines(&self) -> Vec<String> {
        let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        text.lines()
            .map(|line| {
                let (stamp, rest) = line.split_once(' ').unwrap();
                let stamp = stamp.trim_start_matches("\x1b[2m").trim_end_matches("\x1b[0m");
                assert_eq!(stamp.len(), 27, "{stamp}");
                assert!(stamp.ends_with('Z') && &stamp[10..11] == "T", "{stamp}");
                rest.to_owned()
            })
            .collect()
    }

    fn json(&self) -> Vec<String> {
        let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        text.lines()
            .map(|line| {
                let rest = line.strip_prefix("{\"timestamp\":\"").unwrap();
                format!("{{{}", &rest[29..])
            })
            .collect()
    }
}

#[derive(Debug)]
struct Outer(Inner);
#[derive(Debug)]
struct Inner;
impl std::fmt::Display for Outer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cannot connect")
    }
}
impl std::fmt::Display for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("refused")
    }
}
impl std::error::Error for Outer {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}
impl std::error::Error for Inner {}

fn events() {
    let request = tracing::info_span!("request", method = "GET", id = 7u64, status = tracing::field::Empty);
    let _request = request.enter();
    tracing::info!(address = %"[::]:8080", ready = true, "listening");
    {
        let _query = tracing::info_span!("query", r#type = "select").entered();
        tracing::warn!(rows = -3i64, ratio = 0.5, name = "a \"b\"\n", "slow query");
        tracing::debug!("not shown");
        tracing::info!(target: "sqlx::query", "filtered out");
        tracing::error!(target: "sqlx::pool", error = &Outer(Inner) as &dyn std::error::Error, "pool");
    }
    request.record("status", 200);
    tracing::info!(log.target = "x", "recorded");
    drop(_request);
    tracing::info!("outside");
}

fn filter() -> Filter {
    Filter::parse("info,sqlx=warn").unwrap()
}

#[test]
fn text_is_tracing_subscribers_full_format() {
    let buffer = Buffer::default();
    let logger = Logger::new(filter(), LogFormat::Text, buffer.clone()).with_ansi(false);
    tracing::subscriber::with_default(logger, events);
    assert_eq!(
        buffer.lines(),
        [
            r#" INFO request{method="GET" id=7}: kernoid_config::log::tests: listening address=[::]:8080 ready=true"#,
            " WARN request{method=\"GET\" id=7}:query{type=\"select\"}: kernoid_config::log::tests: slow query rows=-3 ratio=0.5 name=\"a \\\"b\\\"\\n\"",
            "ERROR request{method=\"GET\" id=7}:query{type=\"select\"}: sqlx::pool: pool error=cannot connect error.sources=[refused]",
            r#" INFO request{method="GET" id=7 status=200}: kernoid_config::log::tests: recorded"#,
            " INFO kernoid_config::log::tests: outside",
        ]
        .join("\n")
        .lines()
        .map(str::to_owned)
        .collect::<Vec<_>>()
    );
}

#[test]
fn colours_as_before() {
    let buffer = Buffer::default();
    let logger = Logger::new(filter(), LogFormat::Text, buffer.clone()).with_ansi(true);
    tracing::subscriber::with_default(logger, || {
        let _span = tracing::info_span!("job", n = 1).entered();
        tracing::info!(kind = "mail", "done \x1b[31m\u{9b}");
    });
    assert_eq!(
        buffer.lines(),
        [
            "\x1b[32m INFO\x1b[0m \x1b[1mjob\x1b[0m\x1b[1m{\x1b[0m\x1b[3mn\x1b[0m\x1b[2m=\x1b[0m1\x1b[1m}\x1b[0m\x1b[2m:\x1b[0m \
          \x1b[2mkernoid_config::log::tests\x1b[0m\x1b[2m:\x1b[0m done \\x1b[31m\\u{9b} \x1b[3mkind\x1b[0m\x1b[2m=\x1b[0m\"mail\""
        ]
    );
}

#[test]
fn json_is_tracing_subscribers_json_format() {
    let buffer = Buffer::default();
    let logger = Logger::new(filter(), LogFormat::Json, buffer.clone());
    tracing::subscriber::with_default(logger, events);
    let request = r#"{"id":7,"method":"GET","name":"request"}"#;
    let query = r#"{"type":"select","name":"query"}"#;
    assert_eq!(
        buffer.json(),
        [
            format!(
                r#"{{"level":"INFO","fields":{{"message":"listening","address":"[::]:8080","ready":true}},"target":"kernoid_config::log::tests","span":{request},"spans":[{request}]}}"#
            ),
            format!(
                r#"{{"level":"WARN","fields":{{"message":"slow query","rows":-3,"ratio":0.5,"name":"a \"b\"\n"}},"target":"kernoid_config::log::tests","span":{query},"spans":[{request},{query}]}}"#
            ),
            format!(
                r#"{{"level":"ERROR","fields":{{"message":"pool","error":"cannot connect"}},"target":"sqlx::pool","span":{query},"spans":[{request},{query}]}}"#
            ),
            r#"{"level":"INFO","fields":{"message":"recorded"},"target":"kernoid_config::log::tests","span":{"id":7,"method":"GET","status":200,"name":"request"},"spans":[{"id":7,"method":"GET","status":200,"name":"request"}]}"#.to_owned(),
            r#"{"level":"INFO","fields":{"message":"outside"},"target":"kernoid_config::log::tests"}"#.to_owned(),
        ]
    );
}

#[test]
fn timestamps_in_utc() {
    assert_eq!(format::timestamp(UNIX_EPOCH), "1970-01-01T00:00:00.000000Z");
    let leap = UNIX_EPOCH + Duration::from_secs(951_825_600) + Duration::from_micros(123_456);
    assert_eq!(format::timestamp(leap), "2000-02-29T12:00:00.123456Z");
    let late = UNIX_EPOCH + Duration::from_secs(1_797_764_399);
    assert_eq!(format::timestamp(late), "2026-12-20T10:59:59.000000Z");
}

/// A hook recording what it saw: names with their parents, events and closes.
#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<String>>>);

impl Hook for Seen {
    type Span = (String, Option<String>);

    fn new_span(&self, attributes: &Attributes<'_>, parent: Option<&Self::Span>) -> Self::Span {
        let name = attributes.metadata().name().to_owned();
        self.0.lock().unwrap().push(format!("new {name} in {:?}", parent.map(|p| &p.0)));
        (name, parent.map(|p| p.0.clone()))
    }

    fn record(&self, span: &mut Self::Span, _: &Record<'_>) {
        self.0.lock().unwrap().push(format!("record {}", span.0));
    }

    fn event(&self, span: &mut Self::Span, event: &Event<'_>) {
        self.0.lock().unwrap().push(format!("event {} in {}", event.metadata().level(), span.0));
    }

    fn close(&self, span: Self::Span) {
        self.0.lock().unwrap().push(format!("close {}", span.0));
    }
}

#[test]
fn the_hook_sees_spans_until_their_last_handle_and_their_children_are_gone() {
    let seen = Seen::default();
    let logger = Logger::new(filter(), LogFormat::Text, io::sink()).with_hook(Some(seen.clone()));
    tracing::subscriber::with_default(logger, || {
        let outer = tracing::info_span!("outer", status = tracing::field::Empty);
        let copy = outer.clone();
        let inner = outer.in_scope(|| tracing::info_span!("inner"));
        let _hidden = tracing::debug_span!("hidden").entered();
        inner.in_scope(|| tracing::warn!("in inner"));
        tracing::info!(parent: &outer, "explicit");
        tracing::info!("outside");
        outer.record("status", 1);
        drop(outer);
        drop(copy);
        // The child still holds its parent.
        seen.0.lock().unwrap().push("dropped outer".into());
        drop(inner);
    });
    assert_eq!(
        *seen.0.lock().unwrap(),
        [
            "new outer in None",
            "new inner in Some(\"outer\")",
            "event WARN in inner",
            "event INFO in outer",
            "record outer",
            "dropped outer",
            "close inner",
            "close outer",
        ]
    );
}

#[test]
fn records_of_the_log_crate_are_lines_in_the_current_span() {
    let buffer = Buffer::default();
    let logger = Arc::new(Logger::new(filter(), LogFormat::Text, buffer.clone()).with_ansi(false));
    let bridge = LogBridge(logger.clone());
    tracing::dispatcher::with_default(&tracing_core::Dispatch::from(logger), || {
        let _span = tracing::info_span!("handshake").entered();
        let record = |level, target, text: &str| {
            log::Log::log(
                &bridge,
                &log::Record::builder().level(level).target(target).args(format_args!("{text}")).build(),
            );
        };
        record(log::Level::Warn, "rustls::server", "no certificate");
        record(log::Level::Debug, "rustls::server", "not shown");
        record(log::Level::Info, "sqlx::pool", "not shown either");
    });
    assert_eq!(buffer.lines(), [" WARN handshake: rustls::server: no certificate"]);
}

#[test]
fn colours_are_for_a_terminal() {
    let set = |value: &'static str| Some(std::ffi::OsStr::new(value));
    assert!(coloured(true, None) && coloured(true, set("")));
    assert!(!coloured(true, set("1")));
    assert!(!coloured(false, None));
}
