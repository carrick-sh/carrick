//! What the wait code needs from the machine under it.
use crate::{At, DrainList, Level, MaySleep};
use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicPtr, AtomicU64, Ordering},
};

/// The atomics, the lock, and how a thread leaves its CPU.
///
/// # Safety
/// Everything here trusts it: `Lock` keeps others out, a parked thread's `queue` runs it once, and
/// `drain_list` lends a list that no other CPU touches.
pub unsafe trait Platform: Sized + 'static {
    type U64: AtomU64;
    type Ptr<T>: AtomPtr<T>;
    type Cell<T>: Slot<T>;
    type Lock: RawLock;
    /// What a CPU needs to run a thread again: its saved stack, and its place in a run queue.
    type Seat: Send + Sync;

    /// Leaves the thread's stack, and only then calls `park`. If that says yes, the thread sleeps
    /// until `queue`. If it says no, the wait is already over. A drain point.
    /// # Safety
    /// Only `carrick-sync` calls it.
    unsafe fn switch_away<H: MaySleep>(
        seat: &Self::Seat,
        at: &mut At<'_, H>,
        park: impl FnOnce() -> bool,
    );
    /// Puts a parked thread on a run queue. Called exactly once for each `park` that said yes.
    /// # Safety
    /// Only `carrick-sync` calls it.
    unsafe fn queue<H: Level>(seat: &Self::Seat, at: &mut At<'_, H>);
    /// The thread was told something while awake. Interrupts its CPU, in case it is in user mode.
    fn nudge(seat: &Self::Seat);
    /// Lends this CPU's own list.
    /// # Safety
    /// Only `carrick-sync` calls it.
    unsafe fn drain_list<R>(f: impl FnOnce(&DrainList) -> R) -> R;
}

pub trait AtomU64: Send + Sync {
    fn new(v: u64) -> Self;
    fn load(&self, o: Ordering) -> u64;
    fn store(&self, v: u64, o: Ordering);
    fn cas(&self, old: u64, new: u64, ok: Ordering, err: Ordering) -> Result<u64, u64>;
}
pub trait AtomPtr<T> {
    fn new(v: *mut T) -> Self;
    fn load(&self, o: Ordering) -> *mut T;
    fn store(&self, v: *mut T, o: Ordering);
}
pub trait Slot<T> {
    fn new(v: T) -> Self;
    /// The caller must have the value to itself while it uses the pointer.
    fn with<R>(&self, f: impl FnOnce(*mut T) -> R) -> R;
}
pub trait RawLock {
    /// Every lock of this type is the same lock, so whoever holds one spinlock holds them all.
    const ONE: bool;
    fn new() -> Self;
    /// # Safety
    /// Only `carrick-sync` calls it.
    unsafe fn hold<R>(&self, f: impl FnOnce() -> R) -> R;
}

impl AtomU64 for AtomicU64 {
    fn new(v: u64) -> Self {
        AtomicU64::new(v)
    }
    fn load(&self, o: Ordering) -> u64 {
        self.load(o)
    }
    fn store(&self, v: u64, o: Ordering) {
        self.store(v, o)
    }
    fn cas(&self, old: u64, new: u64, ok: Ordering, err: Ordering) -> Result<u64, u64> {
        self.compare_exchange(old, new, ok, err)
    }
}
impl<T> AtomPtr<T> for AtomicPtr<T> {
    fn new(v: *mut T) -> Self {
        AtomicPtr::new(v)
    }
    fn load(&self, o: Ordering) -> *mut T {
        self.load(o)
    }
    fn store(&self, v: *mut T, o: Ordering) {
        self.store(v, o)
    }
}
impl<T> Slot<T> for UnsafeCell<T> {
    fn new(v: T) -> Self {
        UnsafeCell::new(v)
    }
    fn with<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
        f(self.get())
    }
}
