//! Counts every allocation of a process. So nothing else may run beside what is measured.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
};

/// How many bytes are in use, and the most there ever were.
static NOW: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

struct Counts;

// SAFETY: it hands everything on to the system's allocator, and only counts.
unsafe impl GlobalAlloc for Counts {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let now = NOW.fetch_add(layout.size(), SeqCst) + layout.size();
        MOST.fetch_max(now, SeqCst);
        // SAFETY: as the caller promises.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        NOW.fetch_sub(layout.size(), SeqCst);
        // SAFETY: as the caller promises.
        unsafe { System.dealloc(at, layout) }
    }
}
#[global_allocator]
static COUNTS: Counts = Counts;

static ALONE: Mutex<()> = Mutex::new(());

/// A test has this from its first line to its last, so that no other one is counted with it.
pub fn alone() -> MutexGuard<'static, ()> {
    ALONE.lock().unwrap_or_else(|it| it.into_inner())
}

/// What this gives back, and the most bytes that it had at any moment beside what was there before.
pub fn most<R>(what: impl FnOnce() -> R) -> (R, u64) {
    let before = NOW.load(SeqCst);
    MOST.store(before, SeqCst);
    let done = what();
    (done, (MOST.load(SeqCst) - before) as u64)
}
