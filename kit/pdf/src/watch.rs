// SPDX-License-Identifier: MIT
//! The net below the checks of the changed hayro (`budget`): those depend on each place that loops or allocates by what
//! a file says to ask, and one that forgets to must not take the app down. So the allocator counts what the thread that
//! reads a PDF really holds, whoever allocates it.
//!
//! Above the limit that thread's budget is used up, and all that asks ends. If it goes on nonetheless, it is put to
//! sleep for good, before it gets what would take it over the limit's margin, or once its time is long over: it then
//! takes no computing time, and no more memory. Nothing else is safe there. An allocator must not panic; returning null
//! ends the process; and a thread stopped from outside, or whose memory were freed, could hold locks others wait for.
//! This one holds none: it sleeps before the system's allocator is asked, not while it panics (what is printed then is
//! locked), and not in [`calm`]. What it held stays taken until the app ends, and no other PDF is read meanwhile.
//!
//! Time is that of [`Clock`], which stands still while the program does.
//!
//! What it cannot do: a loop that neither asks nor allocates goes on until it ends by itself – on this one thread.

use std::alloc::{GlobalAlloc, Layout};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use hayro::hayro_syntax::budget::Stop;

/// The system's allocator, which counts for a thread that is [watched](watch). `lib.rs` makes it that of the program.
#[derive(Clone, Copy, Debug)]
pub struct Counting;

/// How long the program has run while a PDF was worked on, in microseconds.
static RUN: AtomicU64 = AtomicU64::new(0);

/// Counts the time a PDF takes. A phone stops an app that is not in sight, a computer sleeps, and one that is
/// overloaded lets nobody run: by the time of day a harmless page would be too slow after that. So whoever waits for
/// the thread counts it, round by round, and a round counts no more than it was to take. On an overloaded computer a page
/// may so take longer than its time by the clock on the wall, but hardly more computing time.
pub(super) struct Clock(Instant);

impl Clock {
    /// How long a round takes.
    pub(super) const ROUND: Duration = Duration::from_millis(50);

    pub(super) fn start() -> Self {
        Self(Instant::now())
    }

    /// A round is over. The system may wake a thread somewhat late.
    pub(super) fn round(&mut self) {
        let now = Instant::now();
        let took = now.duration_since(self.0).min(Self::ROUND * 2);
        self.0 = now;
        RUN.fetch_add(took.as_micros() as u64, Ordering::Relaxed);
    }

    pub(super) fn now() -> Duration {
        Duration::from_micros(RUN.load(Ordering::Relaxed))
    }
}

/// What a watched thread has allocated, less what it has freed. Without anything to drop, so that it is there from a
/// thread's first allocation to its last.
struct Watch {
    /// The limit; 0 on a thread that is not watched.
    limit: Cell<usize>,
    held: Cell<isize>,
    over: Cell<bool>,
    calm: Cell<bool>,
    /// When its time is over, and when it is put to sleep, by [`Clock`].
    time: Cell<(Duration, Duration)>,
}

thread_local! {
    static WATCH: Watch = const {
        Watch {
            limit: Cell::new(0),
            held: Cell::new(0),
            over: Cell::new(false),
            calm: Cell::new(false),
            time: Cell::new((Duration::MAX, Duration::MAX)),
        }
    };
}

static ASLEEP: AtomicBool = AtomicBool::new(false);

/// Whether a thread was put to sleep: for good.
pub(super) fn asleep() -> bool {
    ASLEEP.load(Ordering::Acquire)
}

/// From here on this thread may hold so many bytes more. By `end` it is to end, and from `last` on it may not allocate.
pub(super) fn watch(limit: usize, end: Duration, last: Duration) {
    WATCH.with(|watch| {
        watch.held.set(0);
        watch.time.set((end, last));
        watch.limit.set(limit);
    });
}

/// Ends it. What the thread does from here on is ours: it hands over what came of its work, which can take a lock.
pub(super) fn over() {
    WATCH.with(|watch| watch.limit.set(0));
}

/// How many bytes more than at first this thread holds.
pub(super) fn held() -> usize {
    WATCH.with(|watch| usize::try_from(watch.held.get()).unwrap_or(0))
}

/// For the budget: whether the limit is reached, or the time over.
pub(super) fn stop() -> Option<Stop> {
    WATCH.with(|watch| {
        if watch.over.get() { Some(Stop::Memory) } else { (Clock::now() >= watch.time.get().0).then_some(Stop::Time) }
    })
}

/// Runs `f`, which takes little whatever the file and may hold locks, without sending the thread to sleep.
pub(super) fn calm<T>(f: impl FnOnce() -> T) -> T {
    let before = WATCH.with(|watch| watch.calm.replace(true));
    let result = f();
    WATCH.with(|watch| watch.calm.set(before));
    result
}

impl Watch {
    /// How far above the limit a thread that ends by itself may come: a list that grows doubles.
    const MARGIN: usize = 4;

    fn grow(&self, bytes: usize) {
        let limit = self.limit.get();
        let held = self.held.get().saturating_add_unsigned(bytes);
        let most = limit.saturating_add(limit / Self::MARGIN);
        if held > limit.cast_signed() {
            self.over.set(true);
        }
        let late = Clock::now() >= self.time.get().1;
        if (held > most.cast_signed() || late) && !self.calm.get() && !thread::panicking() {
            ASLEEP.store(true, Ordering::Release);
            loop {
                thread::sleep(Duration::from_secs(3600));
            }
        }
        self.held.set(held);
    }
}

fn watched(f: impl FnOnce(&Watch)) {
    // Gone only while a thread ends, on systems that keep it elsewhere.
    let _ = WATCH.try_with(|watch| {
        if watch.limit.get() != 0 {
            f(watch);
        }
    });
}

// SAFETY: everything is `system`'s, with the same arguments. What is counted beside it neither allocates nor unwinds;
// `thread_local!` allocates, where it has to at all, from the system's allocator (Rust 1.93).
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        watched(|watch| watch.grow(layout.size()));
        // SAFETY: as the caller guarantees.
        unsafe { system::alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        watched(|watch| watch.grow(layout.size()));
        // SAFETY: as the caller guarantees.
        unsafe { system::alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        watched(|watch| watch.held.set(watch.held.get().saturating_sub_unsigned(layout.size())));
        // SAFETY: as the caller guarantees.
        unsafe { system::dealloc(pointer, layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // Nearly all large pieces are lists that grow: of the new half nothing is in use yet.
        watched(|watch| match size.checked_sub(layout.size()) {
            Some(more) => watch.grow(more),
            None => watch.held.set(watch.held.get().saturating_sub_unsigned(layout.size() - size)),
        });
        // SAFETY: as the caller guarantees.
        unsafe { system::realloc(pointer, layout, size) }
    }
}

#[cfg(not(target_vendor = "apple"))]
mod system {
    use std::alloc::{GlobalAlloc, Layout, System};

    pub(super) unsafe fn alloc(layout: Layout) -> *mut u8 {
        // SAFETY: as the caller guarantees.
        unsafe { System.alloc(layout) }
    }

    pub(super) unsafe fn alloc_zeroed(layout: Layout) -> *mut u8 {
        // SAFETY: as the caller guarantees.
        unsafe { System.alloc_zeroed(layout) }
    }

    pub(super) unsafe fn dealloc(pointer: *mut u8, layout: Layout) {
        // SAFETY: as the caller guarantees.
        unsafe { System.dealloc(pointer, layout) }
    }

    pub(super) unsafe fn realloc(pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: as the caller guarantees.
        unsafe { System.realloc(pointer, layout, size) }
    }
}

/// Large pieces come from the kernel and go back to it. Apple's allocator keeps those that were freed, and they count as
/// the program's: a file that is unpacked again and again left it with gigabytes, though it held next to nothing.
#[cfg(target_vendor = "apple")]
mod system {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::ffi::{c_int, c_void};
    use std::ptr;

    const LARGE: usize = 1 << 20;
    /// The smallest page of Apple's systems: a mapping lies at a multiple of it.
    const PAGE: usize = 4096;

    // As in <sys/mman.h>.
    const PROT_READ_WRITE: c_int = 1 | 2;
    const MAP_PRIVATE_ANON: c_int = 0x0002 | 0x1000;

    unsafe extern "C" {
        fn mmap(at: *mut c_void, size: usize, protection: c_int, flags: c_int, file: c_int, offset: i64)
        -> *mut c_void;
        fn munmap(at: *mut c_void, size: usize) -> c_int;
    }

    /// The same for a piece's whole life, whichever thread frees it.
    fn is_large(layout: Layout) -> bool {
        layout.size() >= LARGE && layout.align() <= PAGE
    }

    pub(super) unsafe fn alloc(layout: Layout) -> *mut u8 {
        if !is_large(layout) {
            // SAFETY: as the caller guarantees.
            return unsafe { System.alloc(layout) };
        }
        // SAFETY: a new mapping, which takes the place of none.
        let pointer = unsafe { mmap(ptr::null_mut(), layout.size(), PROT_READ_WRITE, MAP_PRIVATE_ANON, -1, 0) };
        // `MAP_FAILED` is -1.
        if pointer.addr() == usize::MAX { ptr::null_mut() } else { pointer.cast() }
    }

    pub(super) unsafe fn alloc_zeroed(layout: Layout) -> *mut u8 {
        if is_large(layout) {
            // SAFETY: as the caller guarantees; new mappings are zero.
            return unsafe { alloc(layout) };
        }
        // SAFETY: as the caller guarantees.
        unsafe { System.alloc_zeroed(layout) }
    }

    pub(super) unsafe fn dealloc(pointer: *mut u8, layout: Layout) {
        if is_large(layout) {
            // SAFETY: `alloc` mapped it in this size.
            unsafe { munmap(pointer.cast(), layout.size()) };
        } else {
            // SAFETY: as the caller guarantees.
            unsafe { System.dealloc(pointer, layout) };
        }
    }

    pub(super) unsafe fn realloc(pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: the caller guarantees that the size is a valid one for this alignment.
        let new = unsafe { Layout::from_size_align_unchecked(size, layout.align()) };
        if !is_large(layout) && !is_large(new) {
            // SAFETY: as the caller guarantees.
            return unsafe { System.realloc(pointer, layout, size) };
        }
        // SAFETY: both are as long as the shorter of the two, and the new one is no part of the old one.
        unsafe {
            let moved = alloc(new);
            if !moved.is_null() {
                ptr::copy_nonoverlapping(pointer, moved, layout.size().min(size));
                dealloc(pointer, layout);
            }
            moved
        }
    }
}
