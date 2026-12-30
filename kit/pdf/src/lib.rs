// SPDX-License-Identifier: MIT
//! PDFs as pictures, drawn by the changed hayro in `../../hayro`. A file comes from anywhere, so opening it and drawing a
//! page each run on a thread of their own, within a budget of time and memory; a panic there is an error here. The
//! drawing asks the budget wherever it loops or allocates; below that the allocator watches (`watch.rs`; a program makes
//! [`Counting`] its allocator for that), and there is never more than one such thread, also if it does not end.
//!
//! In the browser there are no threads: there [`Document`] is of no use, and a worker with a bound to its memory stands in
//! for the thread (`wasm.rs`, `../web`).

use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use hayro::hayro_interpret::font::FontQuery;
use hayro::hayro_interpret::{InterpreterSettings, InterpreterWarning};
use hayro::hayro_syntax::budget::{self, Budget, Stop};
use hayro::hayro_syntax::page::Page;
use hayro::hayro_syntax::{LoadPdfError, Pdf};
use hayro::vello_cpu::color::palette::css::WHITE;
use hayro::{PixmapSettings, RenderCache, RenderSettings};

mod appearance;
mod fonts;
#[cfg(test)]
mod tests;
#[cfg(feature = "wasm")]
mod wasm;
#[allow(unsafe_code, reason = "an allocator has no safe form")]
mod watch;

use watch::Clock;
pub use watch::Counting;

/// A program has one allocator: the tests have this one, as the apps do.
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// What a phone gives an app before it ends it is far less than what a computer has.
const MEMORY: usize = if cfg!(any(target_os = "ios", target_os = "android")) { 512 << 20 } else { 1 << 30 };
const TIME: Duration = Duration::from_secs(if cfg!(test) { 4 } else { 20 });
/// How long after its time a thread may take to notice.
const GRACE: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 5 });
/// How long after its time a thread that still allocates is put to sleep. Until then it may end by itself.
const LAST: Duration = Duration::from_secs(if cfg!(test) { 4 } else { 60 });
/// A file that keeps more than this of what it decoded is let go, and read anew for the next page: several may be open.
const KEPT: usize = 64 << 20;
/// hayro's functions call themselves for what is nested; the threads of an app have 512 KiB to 2 MiB.
const STACK: usize = 16 << 20;
/// The most pixels of a page's picture, and of one of its sides.
const PIXELS: f64 = 40e6;
const SIDE: f64 = 16_384.0;

/// Why there is no picture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The file cannot be read, is not a PDF, or has no pages.
    Unreadable,
    /// The file is encrypted, and not with an empty password.
    Password,
    /// It would take too much memory.
    TooLarge,
    /// It takes too long.
    TooSlow,
    /// The file was closed.
    Closed,
    /// hayro failed.
    Failed,
    /// Another file is still being worked on although its time is over; nothing begins beside it.
    Busy,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unreadable => "not a PDF that can be read",
            Self::Password => "the PDF needs a password",
            Self::TooLarge => "the PDF needs too much memory",
            Self::TooSlow => "the PDF takes too long",
            Self::Closed => "the PDF was closed",
            Self::Failed => "the PDF cannot be drawn",
            Self::Busy => "another PDF does not come to an end",
        })
    }
}

impl std::error::Error for Error {}

/// A page as a picture.
pub struct Picture {
    pub width: u32,
    pub height: u32,
    /// Red, green, blue and alpha, a byte each, line by line from the top.
    pub pixels: Vec<u8>,
    /// What is missing in it.
    pub missing: Missing,
}

impl fmt::Debug for Picture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { width, height, missing, .. } = self;
        f.debug_struct("Picture")
            .field("width", width)
            .field("height", height)
            .field("missing", missing)
            .finish_non_exhaustive()
    }
}

/// What a picture lacks although it could be drawn.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Missing {
    /// Text whose font the file does not bring and the system does not have.
    pub fonts: bool,
    /// Pictures that cannot be read.
    pub images: bool,
    /// Something else that cannot be read, or that would cost too much.
    pub parts: bool,
}

/// A file that is open.
pub struct Document {
    bytes: Arc<Vec<u8>>,
    /// The file as hayro has read it, and how many bytes that keeps, unless it is to be read anew. Whoever has the turn
    /// takes it.
    opened: Arc<Mutex<Option<(Pdf, usize)>>>,
    /// Each page's width and height.
    sizes: Vec<(f32, f32)>,
    closed: Arc<AtomicBool>,
}

impl fmt::Debug for Document {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Document").field("pages", &self.sizes.len()).finish_non_exhaustive()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One at a time, whatever the file: the memory is for all. The turn is the thread's, not that of whoever waits for it:
/// it is over when the thread ends.
struct Turn(u64);

struct Turns {
    /// Whose turn it is.
    now: Option<u64>,
    /// Nobody waits for it any more.
    given_up: bool,
    next: u64,
}

static TURNS: Mutex<Turns> = Mutex::new(Turns { now: None, given_up: false, next: 0 });
static OVER: Condvar = Condvar::new();

impl Turn {
    /// Waits for the turn, as long as the file is open and there is one to be had.
    fn take(closed: &AtomicBool) -> Result<Self, Error> {
        let mut turns = lock(&TURNS);
        loop {
            if closed.load(Ordering::Relaxed) {
                return Err(Error::Closed);
            }
            if turns.now.is_none() {
                let own = turns.next;
                *turns = Turns { now: Some(own), given_up: false, next: own + 1 };
                return Ok(Self(own));
            }
            if turns.given_up {
                return Err(Error::Busy);
            }
            turns = OVER.wait_timeout(turns, Clock::ROUND).unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// Nobody waits for the thread any more. It keeps the turn if it still has it, and its time goes on.
    fn give_up(own: u64) {
        #[cfg(test)]
        tests::GIVEN_UP.fetch_add(1, Ordering::Relaxed);
        let mut turns = lock(&TURNS);
        if turns.now == Some(own) {
            turns.given_up = true;
            // Without it the thread is not put to sleep, that is all.
            let _ = thread::Builder::new().name("pdf clock".to_owned()).spawn(move || {
                let mut clock = Clock::start();
                while !watch::asleep() && lock(&TURNS).now == Some(own) {
                    thread::sleep(Clock::ROUND);
                    clock.round();
                }
            });
        }
        OVER.notify_all();
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        lock(&TURNS).now = None;
        OVER.notify_all();
    }
}

/// Runs `f` on a thread of its own within a budget. With what comes of it: whether something was left out.
fn guarded<T: Send + 'static>(
    closed: &Arc<AtomicBool>,
    f: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<(T, bool), Error> {
    let turn = Turn::take(closed)?;
    let own = turn.0;

    let end = Clock::now() + TIME;
    let budget = Budget { until: None, cancelled: closed.clone(), memory: MEMORY, watch: Some(watch::stop) };
    let (sender, receiver) = sync_channel(1);
    let thread = thread::Builder::new().name("pdf".to_owned()).stack_size(STACK).spawn(move || {
        // Dropped last, after a panic, too.
        let _turn = turn;
        watch::watch(MEMORY, end, end + LAST);
        let (result, report) = budget::run(budget, f);
        watch::over();
        // If nobody listens any more it is dropped here, before the turn is over.
        let _ = sender.send((result, report));
    });
    thread.map_err(|_| Error::Failed)?;

    let mut clock = Clock::start();
    let mut given_up = end + GRACE;
    let (result, report) = loop {
        match receiver.recv_timeout(Clock::ROUND) {
            Ok(done) => break done,
            // The thread panicked.
            Err(RecvTimeoutError::Disconnected) => return Err(Error::Failed),
            Err(RecvTimeoutError::Timeout) => {}
        }
        clock.round();
        let now = Clock::now();
        let is_closed = closed.load(Ordering::Relaxed);
        if is_closed {
            given_up = given_up.min(now + GRACE);
        }
        let asleep = watch::asleep();
        if asleep || now >= given_up {
            Turn::give_up(own);
            return Err(match (is_closed, asleep) {
                (true, _) => Error::Closed,
                (_, true) => Error::TooLarge,
                _ => Error::TooSlow,
            });
        }
    };
    // What was stopped is incomplete, whatever came of it.
    match report.stopped {
        Some(Stop::Memory) => Err(Error::TooLarge),
        Some(Stop::Time) => Err(Error::TooSlow),
        Some(Stop::Cancelled) => Err(Error::Closed),
        None => Ok((result?, report.incomplete)),
    }
}

fn read(bytes: &Arc<Vec<u8>>) -> Result<Pdf, Error> {
    Pdf::new(bytes.clone()).map_err(|error| match error {
        LoadPdfError::Decryption(_) => Error::Password,
        LoadPdfError::Invalid => Error::Unreadable,
    })
}

/// The file for the next page, unless it keeps too much.
fn keep(pdf: Pdf, kept: usize) -> Option<(Pdf, usize)> {
    (kept <= KEPT).then_some((pdf, kept))
}

impl Document {
    /// Opens a file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        Self::new(std::fs::read(path).map_err(|_| Error::Unreadable)?)
    }

    /// Reads a file that is in memory.
    pub fn new(bytes: Vec<u8>) -> Result<Self, Error> {
        let bytes = Arc::new(bytes);
        let closed = Arc::default();
        let own = bytes.clone();
        let ((opened, sizes), _) = guarded(&closed, move || {
            let pdf = read(&own)?;
            let size = |(width, height): (f32, f32)| (width.clamp(1.0, 1e6), height.clamp(1.0, 1e6));
            let sizes = pdf.pages().iter().map(|page| size(page.render_dimensions())).collect::<Vec<_>>();
            if sizes.is_empty() { Err(Error::Unreadable) } else { Ok((keep(pdf, watch::held()), sizes)) }
        })?;
        Ok(Self { bytes, opened: Arc::new(Mutex::new(opened)), sizes, closed })
    }

    /// The width and height of each page, in points.
    pub fn sizes(&self) -> &[(f32, f32)] {
        &self.sizes
    }

    /// Draws a page on white, so many pixels wide – or fewer, if it is very long.
    pub fn draw(&self, page: usize, width: u32) -> Result<Picture, Error> {
        let (across, down) = self.sizes.get(page).copied().ok_or(Error::Unreadable)?;
        let (across, down) = (f64::from(across), f64::from(down));
        let scale = (f64::from(width.max(1)) / across)
            .min(SIDE / across)
            .min(SIDE / down)
            .min((PIXELS / (across * down)).sqrt());
        let side = |length: f64| (length * scale).round().max(1.0) as u16;
        let (width, height) = (side(across), side(down));

        let (bytes, opened) = (self.bytes.clone(), self.opened.clone());
        let drawn = guarded(&self.closed, move || {
            // It is put back only if nothing went wrong: what was stopped may have read a part, and remembers that.
            let taken = lock(&opened).take();
            let (pdf, before) = match taken {
                Some(kept) => kept,
                None => (read(&bytes)?, 0),
            };
            let picture = picture(&pdf, page, width, height)?;
            let kept = before + watch::held().saturating_sub(picture.pixels.len());
            Ok((picture, keep(pdf, kept)))
        });
        let ((mut picture, opened), incomplete) = drawn?;
        picture.missing.parts |= incomplete;
        *lock(&self.opened) = opened;
        Ok(picture)
    }

    /// Stops what is being drawn; nothing is drawn after that.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }
}

impl Drop for Document {
    fn drop(&mut self) {
        self.close();
    }
}

fn picture(pdf: &Pdf, page: usize, width: u16, height: u16) -> Result<Picture, Error> {
    let page = pdf.pages().get(page).ok_or(Error::Unreadable)?;
    let count = usize::from(width) * usize::from(height);
    let mut pixels = vec![0; count * 4];
    let (across, down) = page.render_dimensions();
    let scale = (f32::from(width) / across, f32::from(height) / down);
    let missing = paint(page, &RenderCache::new(), scale, (0.0, 0.0), (width, height), &mut pixels);
    Ok(Picture { width: width.into(), height: height.into(), pixels, missing })
}

/// Draws on white what of a page lies at `from` and is of `size`, both in pixels, with `scale` pixels for a point.
fn paint<'a>(
    page: &'a Page<'a>,
    cache: &RenderCache<'a>,
    (x_scale, y_scale): (f32, f32),
    from: (f64, f64),
    size: (u16, u16),
    pixels: &mut [u8],
) -> Missing {
    let noticed = Arc::<Noticed>::default();
    let scale = PixmapSettings { x_scale, y_scale, bg_color: WHITE };
    hayro::render_part(page, cache, &settings(&noticed), &RenderSettings::default(), &scale, from, size, pixels);
    Missing {
        fonts: noticed.fonts.load(Ordering::Relaxed),
        images: noticed.images.load(Ordering::Relaxed),
        parts: noticed.parts.load(Ordering::Relaxed),
    }
}

#[derive(Default)]
struct Noticed {
    fonts: AtomicBool,
    images: AtomicBool,
    parts: AtomicBool,
}

fn settings(missing: &Arc<Noticed>) -> InterpreterSettings {
    let mut settings = InterpreterSettings::default();
    let noticed = missing.clone();
    settings.warning_sink = Arc::new(move |warning| match warning {
        InterpreterWarning::ImageDecodeFailure => noticed.images.store(true, Ordering::Relaxed),
        InterpreterWarning::UnsupportedFont => noticed.fonts.store(true, Ordering::Relaxed),
        // Whatever else there is, now and later: nothing is missing without a word.
        _ => noticed.parts.store(true, Ordering::Relaxed),
    });
    let noticed = missing.clone();
    let own = settings.font_resolver.clone();
    settings.font_resolver = Arc::new(move |query| {
        if let FontQuery::Fallback(font) = query
            && let Some(collection) = &font.character_collection
        {
            let found = watch::calm(|| fonts::of_system(&collection.family));
            if found.is_none() || !fonts::is_complete(&collection.family) {
                noticed.fonts.store(true, Ordering::Relaxed);
            }
            return found.or_else(|| own(query));
        }
        own(query)
    });
    let noticed = missing.clone();
    settings.renew_appearance = Some(Arc::new(appearance::is_to_be_renewed));
    settings.appearance = Some(Arc::new(move |annot, xref| appearance::of_annotation(annot, xref, &noticed.fonts)));
    settings
}
