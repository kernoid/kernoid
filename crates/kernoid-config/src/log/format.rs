// SPDX-License-Identifier: AGPL-3.0-or-later
//! The lines: fields as they were recorded, written as text or JSON.

use std::{
    fmt::{self, Write as _},
    time::{SystemTime, UNIX_EPOCH},
};

use tracing_core::{
    Level,
    field::{Field, Visit},
};

/// A field's value as recorded.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Value {
    /// A string: quoted in text (except the message).
    Str(String),
    /// What `Debug` printed.
    Debug(String),
    I64(i64),
    U64(u64),
    Bool(bool),
    F64(f64),
    /// An error's message and those of its sources.
    Error(String, Vec<String>),
}

/// The fields of a span or event, in the order they were recorded (a span may record a name again).
#[derive(Debug, Clone, Default)]
pub(super) struct Fields(Vec<(&'static str, Value)>);

impl Fields {
    pub(super) fn message(text: String) -> Self {
        Self(vec![("message", Value::Debug(text))])
    }

    fn put(&mut self, field: &Field, value: Value) {
        let name = field.name();
        if name.starts_with("log.") {
            return;
        }
        self.0.push((name.strip_prefix("r#").unwrap_or(name), value));
    }
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.put(field, Value::Debug(format!("{value:?}")));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        let value =
            if field.name() == "message" { Value::Debug(value.to_owned()) } else { Value::Str(value.to_owned()) };
        self.put(field, value);
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.put(field, Value::I64(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.put(field, Value::U64(value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.put(field, Value::Bool(value));
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.put(field, Value::F64(value));
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        let sources = std::iter::successors(value.source(), |error| error.source()).map(ToString::to_string).collect();
        self.put(field, Value::Error(value.to_string(), sources));
    }
}

/// An event, or a record of the `log` crate.
pub(super) struct Line<'a> {
    pub level: Level,
    pub target: &'a str,
    pub fields: Fields,
}

/// Styles of the terminal (ECMA-48 SGR).
struct Style {
    ansi: bool,
}

impl Style {
    fn paint(&self, out: &mut String, code: &str, text: &str) {
        if self.ansi {
            let _ = write!(out, "\x1b[{code}m{text}\x1b[0m");
        } else {
            out.push_str(text);
        }
    }
}

const BOLD: &str = "1";
const DIMMED: &str = "2";
const ITALIC: &str = "3";

/// `name=value …`, the message without its name, separated by spaces.
fn text_fields(out: &mut String, fields: &Fields, style: &Style) {
    for (n, (name, value)) in fields.0.iter().enumerate() {
        if n > 0 {
            out.push(' ');
        }
        if *name == "message" {
            match value {
                Value::Debug(text) => escape(out, text),
                other => text_value(out, other, name, style),
            }
            continue;
        }
        style.paint(out, ITALIC, name);
        style.paint(out, DIMMED, "=");
        text_value(out, value, name, style);
    }
}

fn text_value(out: &mut String, value: &Value, name: &str, style: &Style) {
    let _ = match value {
        Value::Str(text) => write!(out, "{text:?}"),
        Value::Debug(text) => write!(out, "{text}"),
        Value::I64(number) => write!(out, "{number}"),
        Value::U64(number) => write!(out, "{number}"),
        Value::Bool(flag) => write!(out, "{flag}"),
        Value::F64(number) => write!(out, "{number:?}"),
        Value::Error(message, sources) => {
            escape(out, message);
            if !sources.is_empty() {
                out.push(' ');
                style.paint(out, ITALIC, name);
                style.paint(out, ITALIC, ".sources");
                style.paint(out, DIMMED, "=");
                out.push('[');
                for (n, source) in sources.iter().enumerate() {
                    if n > 0 {
                        out.push_str(", ");
                    }
                    escape(out, source);
                }
                out.push(']');
            }
            Ok(())
        }
    };
}

/// Text of the message or an error with the controls a terminal acts on written as escapes, so that what is logged
/// cannot move the cursor, recolour or retitle a terminal.
fn escape(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '\x1b' | '\x07' | '\x08' | '\x0c' | '\x7f' => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            '\u{80}'..='\u{9f}' => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
}

/// `2026-12-20T10:00:00.123456Z  INFO span{a=1}:inner: target: message b=2`
pub(super) fn text(line: &Line<'_>, spans: &[(&'static str, Fields)], ansi: bool) -> String {
    let style = Style { ansi };
    let mut out = String::with_capacity(128);
    style.paint(&mut out, DIMMED, &timestamp(SystemTime::now()));
    out.push(' ');
    let (colour, level) = match line.level {
        Level::TRACE => ("35", "TRACE"),
        Level::DEBUG => ("34", "DEBUG"),
        Level::INFO => ("32", " INFO"),
        Level::WARN => ("33", " WARN"),
        _ => ("31", "ERROR"),
    };
    style.paint(&mut out, colour, level);
    out.push(' ');
    for (name, fields) in spans {
        style.paint(&mut out, BOLD, name);
        if !fields.0.is_empty() {
            style.paint(&mut out, BOLD, "{");
            text_fields(&mut out, fields, &style);
            style.paint(&mut out, BOLD, "}");
        }
        style.paint(&mut out, DIMMED, ":");
    }
    if !spans.is_empty() {
        out.push(' ');
    }
    style.paint(&mut out, DIMMED, line.target);
    style.paint(&mut out, DIMMED, ":");
    out.push(' ');
    text_fields(&mut out, &line.fields, &style);
    out.push('\n');
    out
}

/// A JSON string.
fn json_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if c < ' ' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn json_value(out: &mut String, value: &Value) {
    match value {
        Value::Str(text) | Value::Debug(text) | Value::Error(text, _) => json_string(out, text),
        Value::I64(number) => {
            let _ = write!(out, "{number}");
        }
        Value::U64(number) => {
            let _ = write!(out, "{number}");
        }
        Value::Bool(flag) => {
            let _ = write!(out, "{flag}");
        }
        Value::F64(number) if number.is_finite() => {
            let _ = write!(out, "{number:?}");
        }
        Value::F64(_) => out.push_str("null"),
    }
}

/// A span as an object: its fields by name (the last value of each, sorted), then `name`.
fn json_span(out: &mut String, name: &str, fields: &Fields) {
    let mut sorted: std::collections::BTreeMap<&str, &Value> = std::collections::BTreeMap::new();
    for (field, value) in &fields.0 {
        sorted.insert(field, value);
    }
    out.push('{');
    for (field, value) in sorted {
        json_string(out, field);
        out.push(':');
        json_value(out, value);
        out.push(',');
    }
    out.push_str("\"name\":");
    json_string(out, name);
    out.push('}');
}

/// `{"timestamp":…,"level":…,"fields":{…},"target":…,"span":{…},"spans":[…]}`
pub(super) fn json(line: &Line<'_>, spans: &[(&'static str, Fields)]) -> String {
    let mut out = String::with_capacity(160);
    out.push_str("{\"timestamp\":");
    json_string(&mut out, &timestamp(SystemTime::now()));
    out.push_str(",\"level\":");
    json_string(&mut out, line.level.as_str());
    out.push_str(",\"fields\":{");
    for (n, (name, value)) in line.fields.0.iter().enumerate() {
        if n > 0 {
            out.push(',');
        }
        json_string(&mut out, name);
        out.push(':');
        json_value(&mut out, value);
    }
    out.push_str("},\"target\":");
    json_string(&mut out, line.target);
    if let Some((name, fields)) = spans.last() {
        out.push_str(",\"span\":");
        json_span(&mut out, name, fields);
        out.push_str(",\"spans\":[");
        for (n, (name, fields)) in spans.iter().enumerate() {
            if n > 0 {
                out.push(',');
            }
            json_span(&mut out, name, fields);
        }
        out.push(']');
    }
    out.push_str("}\n");
    out
}

/// RFC 3339 in UTC with microseconds: `2026-12-20T10:00:00.123456Z`.
pub(super) fn timestamp(time: SystemTime) -> String {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = since.as_secs();
    let (days, rest) = ((seconds / 86_400) as i64, seconds % 86_400);
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:06}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60,
        since.subsec_micros()
    )
}
