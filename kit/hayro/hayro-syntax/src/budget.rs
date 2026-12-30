//! kernoid: what reading and drawing a file may cost.
//!
//! [`run`] gives the calling thread a [`Budget`] of time and memory. The places that loop or allocate by what a file
//! says ask here, so that nothing has to be handed through every function; outside of [`run`] they are never refused.
//! Once the budget is used up it stays so until [`run`] returns: everything after that ends quickly, and what was drawn
//! by then is incomplete – [`Report::stopped`] says so.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// How much a call of [`run`] may take.
#[derive(Clone, Debug)]
pub struct Budget {
    /// When to stop.
    pub until: Option<Instant>,
    /// Set by another thread to stop.
    pub cancelled: Arc<AtomicBool>,
    /// The most bytes decoded data, pictures and drawing commands may take up at a time. Counted is what grows with
    /// what a file says, not every allocation.
    pub memory: usize,
    /// Asked each time, too: a limit that is watched elsewhere, such as in the allocator.
    pub watch: Option<fn() -> Option<Stop>>,
}

/// Why a budget is used up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// It took too long.
    Time,
    /// It was cancelled.
    Cancelled,
    /// It would have taken too much memory.
    Memory,
}

/// What came of a call of [`run`].
#[derive(Clone, Copy, Debug)]
pub struct Report {
    /// Why it was stopped early, if it was.
    pub stopped: Option<Stop>,
    /// The bytes that are still held: what the document keeps for the next time.
    pub kept: usize,
    /// Whether something was left out ([`leave_out`]).
    pub incomplete: bool,
}

struct State {
    budget: Budget,
    held: Cell<usize>,
    asked: Cell<u32>,
    stopped: Cell<Option<Stop>>,
    incomplete: Cell<bool>,
}

impl State {
    fn stop(&self, why: Stop) {
        if self.stopped.get().is_none() {
            self.stopped.set(Some(why));
        }
    }

    fn new(budget: Budget) -> Rc<Self> {
        Rc::new(Self {
            budget,
            held: Cell::new(0),
            asked: Cell::new(0),
            stopped: Cell::new(None),
            incomplete: Cell::new(false),
        })
    }
}

thread_local! {
    static STATE: RefCell<Option<Rc<State>>> = const { RefCell::new(None) };
}

fn state() -> Option<Rc<State>> {
    STATE.with_borrow(Clone::clone)
}

/// Runs `f` on this thread with a budget. A budget within another replaces it for that time.
pub fn run<T>(budget: Budget, f: impl FnOnce() -> T) -> (T, Report) {
    let own = State::new(budget);
    let result = with(&own, f);
    let report = Report {
        stopped: own.stopped.get(),
        kept: own.held.get(),
        incomplete: own.incomplete.get(),
    };
    (result, report)
}

fn with<T>(own: &Rc<State>, f: impl FnOnce() -> T) -> T {
    /// Puts back what was there before, after a panic, too.
    struct Before(Option<Rc<State>>);
    impl Drop for Before {
        fn drop(&mut self) {
            STATE.set(self.0.take());
        }
    }

    let _before = Before(STATE.replace(Some(own.clone())));
    f()
}

/// Runs `f` with less memory than there is: if that does not do, `f` ends early and `None` comes back, but the budget
/// is not used up. For what is not worth more.
pub fn within<T>(memory: usize, f: impl FnOnce() -> T) -> Option<T> {
    let Some(outer) = state() else { return Some(f()) };
    let own = State::new(Budget { memory: memory.min(room()), ..outer.budget.clone() });
    let result = with(&own, f);
    if own.incomplete.get() {
        outer.incomplete.set(true);
    }
    match own.stopped.get() {
        None => {
            keep(own.held.get());
            return Some(result);
        }
        Some(Stop::Memory) => {}
        Some(why) => outer.stop(why),
    }
    None
}

/// Tells that something is left out that a reader would see: it cannot be read, or costs too much.
pub fn leave_out() {
    if let Some(state) = state() {
        state.incomplete.set(true);
    }
}

/// Whether to go on. Cheap enough to ask for every operator: the clock is looked at once in 64 times.
pub fn go_on() -> bool {
    STATE.with_borrow(|state| {
        let Some(state) = state else { return true };
        let asked = state.asked.get();
        state.asked.set(asked.wrapping_add(1));
        if state.stopped.get().is_none()
            && let Some(why) = state.budget.watch.and_then(|watch| watch())
        {
            state.stop(why);
        }
        if state.stopped.get().is_none() && asked.is_multiple_of(64) {
            if state.budget.cancelled.load(Ordering::Relaxed) {
                state.stop(Stop::Cancelled);
            } else if state.budget.until.is_some_and(|until| Instant::now() >= until) {
                state.stop(Stop::Time);
            }
        }
        state.stopped.get().is_none()
    })
}

/// As [`go_on`], but looks at the clock every time: between steps that take long.
pub fn look() -> bool {
    STATE.with_borrow(|state| {
        if let Some(state) = state {
            state.asked.set(0);
        }
    });
    go_on()
}

/// Whether this many bytes more have room now; if not, the budget is used up.
pub fn fits(bytes: usize) -> bool {
    STATE.with_borrow(|state| {
        let Some(state) = state else { return true };
        if state.held.get().saturating_add(bytes) > state.budget.memory {
            state.stop(Stop::Memory);
        }
        state.stopped.get().is_none()
    })
}

/// How many bytes still have room.
pub fn room() -> usize {
    STATE.with_borrow(|state| match state {
        Some(state) => state.budget.memory.saturating_sub(state.held.get()),
        None => usize::MAX,
    })
}

/// Counts bytes that stay until [`run`] returns, or longer; `false` if they have no room.
pub fn keep(bytes: usize) -> bool {
    let fits = fits(bytes);
    if let Some(state) = state() {
        state.held.set(state.held.get().saturating_add(bytes));
    }
    fits
}

/// Counts bytes as long as what is returned lives.
pub fn hold(bytes: usize) -> Held {
    keep(bytes);
    Held(state().map(|state| (state, bytes)))
}

/// Bytes that are counted until this is dropped.
pub struct Held(Option<(Rc<State>, usize)>);

impl Drop for Held {
    fn drop(&mut self) {
        if let Some((state, bytes)) = &self.0 {
            state.held.set(state.held.get().saturating_sub(*bytes));
        }
    }
}
