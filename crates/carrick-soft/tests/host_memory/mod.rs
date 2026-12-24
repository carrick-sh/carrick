//! How much of the host's memory this process has. The budgets of the two soft CPUs are tested against it, each in a test
//! program of its own, because other tests would disturb the numbers.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The host's allocator, and how much of it is in use.
struct Counting;
#[global_allocator]
static HEAP: Counting = Counting;
static IN_USE: AtomicUsize = AtomicUsize::new(0);

/// What a piece really takes. The allocator has a word before each.
fn taken(piece: *mut u8) -> usize {
    // SAFETY: the system's allocator has made this piece, and it is still there.
    (unsafe { libc::malloc_usable_size(piece.cast()) }) + size_of::<usize>()
}

// SAFETY: all of it is the system's allocator, which only is asked for sizes besides.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's promise.
        let piece = unsafe { System.alloc(layout) };
        IN_USE.fetch_add(taken(piece), Relaxed);
        piece
    }
    unsafe fn dealloc(&self, piece: *mut u8, layout: Layout) {
        IN_USE.fetch_sub(taken(piece), Relaxed);
        // SAFETY: the caller's promise.
        unsafe { System.dealloc(piece, layout) }
    }
}

/// How much of it is in use.
pub fn used() -> usize {
    IN_USE.load(Relaxed)
}
/// The allocator gives back to the host what nobody uses.
pub fn trim() {
    // SAFETY: it only gives back what nobody uses.
    unsafe { libc::malloc_trim(0) };
}

/// Each test here holds this, so that it finds nothing of another one's in the numbers.
pub fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How much memory this process has that isn't in a file.
pub fn resident() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let kib = |name| {
        let line = status.lines().find(|line| line.starts_with(name)).unwrap();
        let kib = line.split_whitespace().nth(1).unwrap();
        kib.parse::<usize>().unwrap()
    };
    (kib("RssAnon") + kib("RssShmem")) * 1024
}
