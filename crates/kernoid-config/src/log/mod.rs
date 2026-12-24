// SPDX-License-Identifier: AGPL-3.0-or-later
//! The logs of kernoid's programs (`kernoid`, `kernoid-runner`, `kernoid-operator`): kernoid's own `tracing`
//! subscriber – spans kept with their ids, parents and fields, a [`Filter`] of targets and levels, one line per event
//! on standard output as text or JSON, records of the `log` crate taken in, and a [`Hook`] that sees every span and
//! event the filter lets through (kernoid's OTLP exporter is one).
//!
//! Text, on a terminal with colours unless `NO_COLOR` is set:
//!
//! ```text
//! 2026-12-20T10:00:00.123456Z  INFO request{method=GET}: kernoid_server: listening address=[::]:8080
//! ```
//!
//! JSON, one object per line:
//!
//! ```text
//! {"timestamp":"2026-12-20T10:00:00.123456Z","level":"INFO","fields":{"message":"listening","address":"[::]:8080"},"target":"kernoid_server","span":{"method":"GET","name":"request"},"spans":[{"method":"GET","name":"request"}]}
//! ```

mod filter;
mod format;

use std::{
    cell::RefCell,
    collections::HashMap,
    io::{IsTerminal, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

pub use filter::{Filter, FilterError};
use tracing_core::{
    Event, Interest, LevelFilter, Metadata, Subscriber,
    span::{Attributes, Current, Id, Record},
    subscriber::NoSubscriber,
};

pub use crate::LogFormat;
use format::{Fields, Line};

/// What sees the spans and events a [`Logger`] lets through, besides its output – e.g. an exporter of traces.
pub trait Hook: Send + Sync + 'static {
    /// What the hook keeps for each open span.
    type Span: Send + 'static;

    /// A span opened; `parent` is what the hook keeps for its parent, if it has one.
    fn new_span(&self, attributes: &Attributes<'_>, parent: Option<&Self::Span>) -> Self::Span;

    /// Fields recorded on an open span.
    fn record(&self, span: &mut Self::Span, values: &Record<'_>);

    /// An event in a span.
    fn event(&self, span: &mut Self::Span, event: &Event<'_>);

    /// The span closed: no handle to it is left.
    fn close(&self, span: Self::Span);
}

/// No hook.
impl Hook for () {
    type Span = ();

    fn new_span(&self, _: &Attributes<'_>, _: Option<&()>) {}

    fn record(&self, _: &mut (), _: &Record<'_>) {}

    fn event(&self, _: &mut (), _: &Event<'_>) {}

    fn close(&self, _: ()) {}
}

/// Makes a [`Logger`] the process's subscriber, writing to standard output, and takes in the records of the `log`
/// crate.
pub fn init<H: Hook>(filter: Filter, format: LogFormat, hook: Option<H>) -> Result<(), InitError> {
    let out = std::io::stdout();
    let colours = coloured(out.is_terminal(), std::env::var_os("NO_COLOR").as_deref());
    let logger = Arc::new(Logger::new(filter, format, out).with_ansi(colours).with_hook(hook));
    let bridge = Box::new(LogBridge(logger.clone()));
    tracing_core::dispatcher::set_global_default(tracing_core::Dispatch::from(logger.clone()))
        .map_err(|_| InitError)?;
    if log::set_logger(Box::leak(bridge)).is_ok() {
        log::set_max_level(match logger.filter.max_level().into_level() {
            None => log::LevelFilter::Off,
            Some(tracing_core::Level::ERROR) => log::LevelFilter::Error,
            Some(tracing_core::Level::WARN) => log::LevelFilter::Warn,
            Some(tracing_core::Level::INFO) => log::LevelFilter::Info,
            Some(tracing_core::Level::DEBUG) => log::LevelFilter::Debug,
            Some(_) => log::LevelFilter::Trace,
        });
    }
    Ok(())
}

/// Whether text has colours: only for someone who looks at it, not in what a collector or a file keeps, and not for
/// who asks for none (<https://no-color.org>).
fn coloured(terminal: bool, no_color: Option<&std::ffi::OsStr>) -> bool {
    terminal && no_color.is_none_or(|value| value.is_empty())
}

/// A subscriber was set before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitError;

impl std::fmt::Display for InitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a logger is installed already")
    }
}

impl std::error::Error for InitError {}

/// kernoid's subscriber.
pub struct Logger<H: Hook = ()> {
    /// Tells this logger's entered spans from another's on the same thread.
    id: usize,
    filter: Filter,
    format: LogFormat,
    ansi: bool,
    out: Mutex<Box<dyn Write + Send>>,
    spans: Mutex<HashMap<u64, Arc<Span<H::Span>>>>,
    next: AtomicU64,
    hook: Option<H>,
}

impl<H: Hook> std::fmt::Debug for Logger<H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Logger").field("filter", &self.filter).field("format", &self.format).finish_non_exhaustive()
    }
}

struct Span<S> {
    metadata: &'static Metadata<'static>,
    parent: Option<u64>,
    /// Handles to the span, and its children (which keep it open).
    refs: AtomicUsize,
    data: Mutex<SpanData<S>>,
}

struct SpanData<S> {
    fields: Fields,
    hook: Option<S>,
}

static LOGGERS: AtomicUsize = AtomicUsize::new(1);

thread_local! {
    /// The spans entered on this thread: the logger's id and the span's.
    static ENTERED: RefCell<Vec<(usize, u64)>> = const { RefCell::new(Vec::new()) };
}

impl Logger<()> {
    /// A logger writing to `out`, without colours.
    pub fn new(filter: Filter, format: LogFormat, out: impl Write + Send + 'static) -> Self {
        Logger {
            id: LOGGERS.fetch_add(1, Ordering::Relaxed),
            filter,
            format,
            ansi: false,
            out: Mutex::new(Box::new(out)),
            spans: Mutex::default(),
            next: AtomicU64::new(1),
            hook: None,
        }
    }
}

impl<H: Hook> Logger<H> {
    /// The same logger with `hook`.
    pub fn with_hook<G: Hook>(self, hook: Option<G>) -> Logger<G> {
        Logger {
            id: self.id,
            filter: self.filter,
            format: self.format,
            ansi: self.ansi,
            out: self.out,
            spans: Mutex::default(),
            next: self.next,
            hook,
        }
    }

    /// The same logger, with colours or without.
    pub fn with_ansi(mut self, ansi: bool) -> Self {
        self.ansi = ansi;
        self
    }

    fn span(&self, id: u64) -> Option<Arc<Span<H::Span>>> {
        self.spans.lock().unwrap_or_else(|e| e.into_inner()).get(&id).cloned()
    }

    fn current(&self) -> Option<u64> {
        ENTERED.with(|entered| entered.borrow().iter().rev().find(|(logger, _)| *logger == self.id).map(|(_, id)| *id))
    }

    /// The spans from the root down to `id`.
    fn scope(&self, id: Option<u64>) -> Vec<Arc<Span<H::Span>>> {
        let mut scope = Vec::new();
        let mut next = id;
        while let Some(id) = next {
            let Some(span) = self.span(id) else { break };
            next = span.parent;
            scope.push(span);
        }
        scope.reverse();
        scope
    }

    fn write(&self, line: &str) {
        let mut out = self.out.lock().unwrap_or_else(|e| e.into_inner());
        let _ = out.write_all(line.as_bytes());
        let _ = out.flush();
    }

    /// One line of an event (or a `log` record) in the given span.
    fn line(&self, line: Line<'_>, in_span: Option<u64>) {
        let scope = self.scope(in_span);
        let spans: Vec<_> = scope
            .iter()
            .map(|span| {
                let data = span.data.lock().unwrap_or_else(|e| e.into_inner());
                (span.metadata.name(), data.fields.clone())
            })
            .collect();
        let text = match self.format {
            LogFormat::Text => format::text(&line, &spans, self.ansi),
            LogFormat::Json => format::json(&line, &spans),
        };
        self.write(&text);
    }

    /// Drops a handle to `id`; a span without handles closes and drops its handle to its parent. Whether `id` closed.
    fn release(&self, id: u64) -> bool {
        let mut closed = false;
        let mut next = Some(id);
        while let Some(current) = next.take() {
            let Some(span) = self.span(current) else { break };
            if span.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
                break;
            }
            self.spans.lock().unwrap_or_else(|e| e.into_inner()).remove(&current);
            closed |= current == id;
            let state = span.data.lock().unwrap_or_else(|e| e.into_inner()).hook.take();
            if let (Some(hook), Some(state)) = (&self.hook, state) {
                hook.close(state);
            }
            next = span.parent;
        }
        closed
    }
}

impl<H: Hook> Subscriber for Logger<H> {
    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        if self.filter.enabled(metadata.target(), metadata.level()) { Interest::always() } else { Interest::never() }
    }

    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.filter.enabled(metadata.target(), metadata.level())
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(self.filter.max_level())
    }

    fn new_span(&self, attributes: &Attributes<'_>) -> Id {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let parent = match attributes.parent() {
            Some(parent) => Some(parent.into_u64()),
            None if attributes.is_contextual() => self.current(),
            None => None,
        };
        let parent_span = parent.and_then(|parent| self.span(parent));
        // A child keeps its parent open.
        if let Some(parent) = &parent_span {
            parent.refs.fetch_add(1, Ordering::AcqRel);
        }
        let mut fields = Fields::default();
        attributes.record(&mut fields);
        let hook = self.hook.as_ref().map(|hook| match &parent_span {
            Some(parent) => {
                let data = parent.data.lock().unwrap_or_else(|e| e.into_inner());
                hook.new_span(attributes, data.hook.as_ref())
            }
            None => hook.new_span(attributes, None),
        });
        let span = Span {
            metadata: attributes.metadata(),
            parent: parent_span.and(parent),
            refs: AtomicUsize::new(1),
            data: Mutex::new(SpanData { fields, hook }),
        };
        self.spans.lock().unwrap_or_else(|e| e.into_inner()).insert(id, Arc::new(span));
        Id::from_u64(id)
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        let Some(span) = self.span(span.into_u64()) else { return };
        let mut data = span.data.lock().unwrap_or_else(|e| e.into_inner());
        values.record(&mut data.fields);
        if let (Some(hook), Some(state)) = (&self.hook, data.hook.as_mut()) {
            hook.record(state, values);
        }
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let in_span = match event.parent() {
            Some(parent) => Some(parent.into_u64()),
            None if event.is_contextual() => self.current(),
            None => None,
        };
        let mut fields = Fields::default();
        event.record(&mut fields);
        let metadata = event.metadata();
        self.line(Line { level: *metadata.level(), target: metadata.target(), fields }, in_span);
        if let Some(hook) = &self.hook
            && let Some(span) = in_span.and_then(|id| self.span(id))
            && let Some(state) = span.data.lock().unwrap_or_else(|e| e.into_inner()).hook.as_mut()
        {
            hook.event(state, event);
        }
    }

    fn enter(&self, span: &Id) {
        ENTERED.with(|entered| entered.borrow_mut().push((self.id, span.into_u64())));
    }

    fn exit(&self, span: &Id) {
        let id = span.into_u64();
        ENTERED.with(|entered| {
            let mut entered = entered.borrow_mut();
            if let Some(position) = entered.iter().rposition(|entry| *entry == (self.id, id)) {
                entered.remove(position);
            }
        });
    }

    fn clone_span(&self, id: &Id) -> Id {
        if let Some(span) = self.span(id.into_u64()) {
            span.refs.fetch_add(1, Ordering::AcqRel);
        }
        id.clone()
    }

    fn try_close(&self, id: Id) -> bool {
        self.release(id.into_u64())
    }

    fn current_span(&self) -> Current {
        match self.current().and_then(|id| self.span(id).map(|span| (id, span.metadata))) {
            Some((id, metadata)) => Current::new(Id::from_u64(id), metadata),
            None => Current::none(),
        }
    }
}

/// Records of the `log` crate as lines of the logger, in the current span.
struct LogBridge<H: Hook>(Arc<Logger<H>>);

impl<H: Hook> log::Log for LogBridge<H> {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        self.0.filter.enabled(metadata.target(), &level_of(metadata.level()))
    }

    fn log(&self, record: &log::Record<'_>) {
        if !log::Log::enabled(self, record.metadata()) {
            return;
        }
        // Lines written while logging (a `Debug` that logs) are not written again.
        let _quiet = tracing_core::dispatcher::set_default(&tracing_core::Dispatch::new(NoSubscriber::default()));
        let fields = Fields::message(record.args().to_string());
        self.0.line(Line { level: level_of(record.level()), target: record.target(), fields }, self.0.current());
    }

    fn flush(&self) {}
}

fn level_of(level: log::Level) -> tracing_core::Level {
    match level {
        log::Level::Error => tracing_core::Level::ERROR,
        log::Level::Warn => tracing_core::Level::WARN,
        log::Level::Info => tracing_core::Level::INFO,
        log::Level::Debug => tracing_core::Level::DEBUG,
        log::Level::Trace => tracing_core::Level::TRACE,
    }
}

#[cfg(test)]
mod tests;
