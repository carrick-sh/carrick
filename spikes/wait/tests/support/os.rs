//! The wait code on real threads. A guest thread is an OS thread, and its run queue is `unpark`.
use carrick_sync::*;
use std::cell::UnsafeCell;
use std::sync::OnceLock;
use std::sync::atomic::Ordering::{self, Acquire, Release};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64};
use std::thread;

/// `LATE`: queue granted threads after the lock opens. `LINGER`: how often to look at the word
/// before leaving the CPU. `BUG`: a planted mistake.
pub struct Os<const LATE: bool = false, const LINGER: u32 = 0, const AUDIT: bool = false, const BUG: u8 = 0>;

pub struct Word(AtomicU64);
impl AtomU64 for Word {
    fn new(v: u64) -> Self {
        Word(AtomicU64::new(v))
    }
    fn load(&self, o: Ordering) -> u64 {
        self.0.load(o)
    }
    fn store(&self, v: u64, o: Ordering) {
        self.0.store(v, o)
    }
    fn cas(&self, a: u64, b: u64, ok: Ordering, err: Ordering) -> Result<u64, u64> {
        self.0.compare_exchange(a, b, ok, err)
    }
}
pub struct Ptr<T>(AtomicPtr<T>);
impl<T> AtomPtr<T> for Ptr<T> {
    fn new(v: *mut T) -> Self {
        Ptr(AtomicPtr::new(v))
    }
    fn load(&self, o: Ordering) -> *mut T {
        self.0.load(o)
    }
    fn store(&self, v: *mut T, o: Ordering) {
        self.0.store(v, o)
    }
}
pub struct Mem<T>(UnsafeCell<T>);
impl<T> Slot<T> for Mem<T> {
    fn new(v: T) -> Self {
        Mem(UnsafeCell::new(v))
    }
    fn with<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
        f(self.0.get())
    }
}
pub struct Lock(SpinLock<Os>);
impl RawLock for Lock {
    fn new() -> Self {
        Lock(SpinLock::new())
    }
    fn hold<R>(&self, f: impl FnOnce() -> R) -> R {
        // A guest kernel's lock holder is never descheduled by the guest. An OS thread may be.
        self.0.hold_with(|n| if n < 200 { std::hint::spin_loop() } else { thread::yield_now() }, f)
    }
}
#[derive(Default)]
pub struct Seat {
    thread: OnceLock<thread::Thread>,
    queued: AtomicBool,
}
impl<const LATE: bool, const LINGER: u32, const AUDIT: bool, const BUG: u8> Platform for Os<LATE, LINGER, AUDIT, BUG> {
    type U64 = Word;
    type Ptr<T> = Ptr<T>;
    type Cell<T> = Mem<T>;
    type Lock = Lock;
    type Seat = Seat;
    const AUDIT: bool = AUDIT;
    fn switch_away(seat: &Seat, park: impl FnOnce() -> bool) {
        seat.thread.get_or_init(thread::current);
        if park() {
            while !seat.queued.swap(false, Acquire) {
                thread::park()
            }
        }
    }
    /// The seat must outlive this call. These tests keep every seat until the end.
    fn queue(seat: &Seat) {
        assert!(!seat.queued.swap(true, Release), "I5: queued twice");
        seat.thread.get().expect("I5: queued before it slept").unpark()
    }
    fn linger(over: impl Fn() -> bool) {
        for _ in 0..LINGER {
            if over() {
                break;
            }
            std::hint::spin_loop()
        }
    }
    fn bug() -> u8 {
        BUG
    }
    fn queue_late() -> bool {
        LATE
    }
}
