//! One way to wait, from `docs/design/core.md` 3 and `DESIGN.md` 4.4. A spike (#4403).
//!
//! The code is written once and is generic over a [`Platform`]: its atomics, cells, locks, and how
//! a thread leaves its CPU. The model checker and real threads run this same source.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

mod gate;
mod list;
mod lock;
mod word;

pub use gate::{Clock, Current, Gate, HostChange, Prompt, State, Timers, Until, Watch, Watched, wait_any};
pub use lock::{At, Level, MaySleep, MayWaitForever, SpinLock, level};
pub use word::{Ended, KILL, Posted, Runnable, Thread};

use core::sync::atomic::Ordering;

/// What the wait code needs from the machine under it.
pub trait Platform: Sized + 'static {
    type U64: AtomU64;
    type Ptr<T>: AtomPtr<T>;
    type Cell<T>: Slot<T>;
    type Lock: RawLock;
    /// What a CPU needs to run this thread again: its saved registers and its place in a queue.
    type Seat: Default;

    /// Leave the thread's stack, and only then call `park`. If it says yes, run something else
    /// until `queue` is called. If it says no, the wait is already over: carry on.
    fn switch_away(seat: &Self::Seat, park: impl FnOnce() -> bool);
    /// Put a parked thread on a run queue. Called exactly once for each `park` that said yes.
    fn queue(seat: &Self::Seat);
    /// Called before `switch_away`. It may watch `over` for a while, to save the switch.
    fn linger(_over: impl Fn() -> bool) {}
    /// Something happened. For counterexamples.
    fn note(_what: &'static str) {}

    /// Queue granted threads after the gate's lock opens, not inside it.
    fn queue_late() -> bool {
        false
    }
    /// Re-check the law each time a lock opens. Walks every waiter.
    const AUDIT: bool = false;
    /// The planted bug, from [`bug`]. Always zero, and compiled away, except in a model.
    #[inline(always)]
    fn bug() -> u8 {
        0
    }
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
    /// The caller must have the value to itself.
    fn with<R>(&self, f: impl FnOnce(*mut T) -> R) -> R;
}
pub trait RawLock {
    fn new() -> Self;
    fn hold<R>(&self, f: impl FnOnce() -> R) -> R;
}

/// Mistakes the model must catch.
pub mod bug {
    pub const TAKE_BEFORE_CLAIM: u8 = 1; // the wake is spent before we know the waiter can have it
    pub const GRANT_OUTSIDE_LOCK: u8 = 2; // claimed under the lock, result handed over after it
    pub const TIMEOUT_ALWAYS_WINS: u8 = 3; // the timer doesn't ask whether something else has won
    pub const REQUEUE_MOVES_CLAIMED: u8 = 4;
    pub const ARM_CHECKS_FIRST: u8 = 5; // the alert check and the arming are two steps
    pub const POST_IGNORES_ARMING: u8 = 6; // a kill between the check and the sleep is only noted
    pub const PARK_RELAXED: u8 = 7;
    pub const CLAIM_RELAXED: u8 = 8;
    pub const PARK_STORES: u8 = 9; // park overwrites a claim that came first
    pub const CHECK_THEN_ENROL: u8 = 10; // two lock holds where there must be one
    pub const TIMER_CLAIMS_LATE: u8 = 11; // expired under the clock's lock, claimed after it
    pub const LEAVE_WITHOUT_LAW: u8 = 12; // a waiter that gives up doesn't let the next one go
    pub const COUNT_LOST: u8 = 13; // a waiter that was already claimed uses up a wake
    pub const COMMITTED_TAKES_KILL: u8 = 14;
    pub const STALE_HOME: u8 = 15; // after a requeue, unlink under the old gate's lock
    pub const ANY_STAYS: u8 = 16; // waiting on several, leave only the gate that won
    pub const ONE_PASS: u8 = 17; // a take that lets an earlier waiter go isn't noticed
    pub const UNLOCK_RELAXED: u8 = 18;
    pub const BARGE: u8 = 19; // a newcomer doesn't look at the FIFO queue
    pub const ANY_REFUSED_BLIND: u8 = 20; // `wait_any` as designed: an alert hides a ready gate
    pub const BATCH_READS_LATE: u8 = 21; // the next thread to queue is looked up after queueing this one
    pub const POST_RELAXED: u8 = 22;
    pub const LOCKS_ONE_GATE_TWICE: u8 = 24; // a requeue whose two words share a bucket, as designed
    pub const REST_RELAXED: u8 = 23; // not a bug: every ordering that no scenario needs
}

/// `bug!()` in the design: the kernel contradicts itself.
#[inline]
#[track_caller]
pub(crate) fn check(ok: bool, what: &'static str) {
    if !ok {
        panic!("{what}")
    }
}
