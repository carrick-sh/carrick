//! Who is next at a spinlock. A CPU is stopped just after it has asked, or comes too late each time, so nothing
//! here is left to chance.
use carrick_sync::*;
use std::{
    cell::{Cell, UnsafeCell},
    marker::PhantomData,
    sync::{
        atomic::{
            AtomicPtr, AtomicU64,
            Ordering::{self, Acquire},
        },
        mpsc::{Receiver, Sender, channel},
    },
    thread::{self, ScopedJoinHandle},
};

struct NoLock;
impl RawLock for NoLock {
    const ONE: bool = false;
    fn new() -> Self {
        NoLock
    }
    unsafe fn hold<R>(&self, _: impl FnOnce() -> R) -> R {
        unreachable!("only the lock itself is tested here")
    }
}
struct Os<U = AtomicU64>(PhantomData<U>);
// SAFETY: nobody asks it for anything but atomics.
unsafe impl<U: AtomU64 + 'static> Platform for Os<U> {
    type U64 = U;
    type Ptr<T> = AtomicPtr<T>;
    type Cell<T> = UnsafeCell<T>;
    type Lock = NoLock;
    type Seat = ();
    unsafe fn switch_away<H: MaySleep>(_: &(), _: &mut At<'_, H>, _: impl FnOnce() -> bool) {
        unreachable!("nobody sleeps")
    }
    unsafe fn queue(_: *const (), _: &mut At<'_, Drain>) {
        unreachable!("nobody sleeps")
    }
    fn nudge(_: &()) {
        unreachable!("nobody sleeps")
    }
    unsafe fn drain_list<R>(_: impl FnOnce(&DrainList) -> R) -> R {
        unreachable!("there are no objects")
    }
    fn clock() -> &'static Timers<Self> {
        unreachable!("nobody has a deadline")
    }
    fn earlier(_: &Timers<Self>) {
        unreachable!("nobody has a deadline")
    }
    fn try_again(_: u32) -> bool {
        unreachable!("nobody wants a sleeping lock")
    }
}

/// `f` runs with the lock held. Says how often we have looked in vain, and `look` is told each time.
fn hold<U: AtomU64 + 'static>(lock: &SpinLock<Os<U>>, look: impl Fn(u32), f: impl FnOnce()) -> u32 {
    let looks = Cell::new(0);
    let relax = |n| {
        looks.set(looks.get() + 1);
        look(n)
    };
    // SAFETY: nobody here holds another lock, or sleeps with this one.
    unsafe { lock.hold_with(relax, f) }
    looks.get()
}

/// A CPU that has asked for the lock while we held it. The host has stopped it, and we've opened the lock.
struct Stopped<'a> {
    go: Sender<()>,
    /// It has been inside, and has left.
    done: Receiver<()>,
    thread: ScopedJoinHandle<'a, ()>,
}
fn stopped<'a>(s: &'a thread::Scope<'a, '_>, lock: &'a SpinLock<Os>) -> Stopped<'a> {
    let (asked, has_asked) = channel();
    let (go, goes) = channel();
    let (left, done) = channel();
    let thread = s.spawn(move || {
        let look = |n| {
            if n == 0 {
                asked.send(()).unwrap();
                _ = goes.recv()
            }
            thread::yield_now()
        };
        hold(lock, look, || ());
        left.send(()).unwrap()
    });
    hold(lock, |_| (), || has_asked.recv().unwrap());
    Stopped { go, done, thread }
}

#[test]
fn whoever_waits_goes_first() {
    let lock = SpinLock::new();
    thread::scope(|s| {
        let other = stopped(s, &lock);
        let look = |n| {
            assert_eq!(n, 0, "it's open, and nobody waits any more");
            other.go.send(()).unwrap();
            other.done.recv().unwrap()
        };
        let looks = hold(&lock, look, || ());
        // It would still be stopped then, and this lets it go.
        drop(other.go);
        assert_eq!(looks, 1, "somebody new has gone first");
        other.thread.join().unwrap();
    })
}

/// The host may stop it for long. Whoever is new leaves the lock to it once, and not again and again.
#[test]
fn a_stopped_cpu_holds_nobody_up_twice() {
    let lock = SpinLock::new();
    thread::scope(|s| {
        let other = stopped(s, &lock);
        let looks = [(); 3].map(|()| hold(&lock, |_| (), || ()));
        other.go.send(()).unwrap();
        other.thread.join().unwrap();
        assert_eq!(looks, [SpinLock::<Os>::PATIENCE, 0, 0]);
    })
}

/// Between our look at an open lock and our attempt to take it, another CPU takes it. It has opened it again when
/// we look next. So with these atomics we see an open lock each time, and are too late each time. That's how it
/// went on an M4 (#4521). The other CPU runs the real lock too, on our thread.
struct TooLate(AtomicU64);
thread_local! {
    static WANTED_BY_BOTH: Cell<Option<&'static SpinLock<Os<TooLate>>>> = const { Cell::new(None) };
    static TOO_LATE: Cell<u32> = const { Cell::new(0) };
}
impl AtomU64 for TooLate {
    fn new(v: u64) -> Self {
        TooLate(AtomicU64::new(v))
    }
    fn load(&self, o: Ordering) -> u64 {
        self.0.load(o)
    }
    fn store(&self, v: u64, o: Ordering) {
        self.0.store(v, o)
    }
    fn cas(&self, old: u64, new: u64, ok: Ordering, err: Ordering) -> Result<u64, u64> {
        // Whoever takes the lock acquires, and whoever asks for it doesn't. 0 is open to anybody.
        let takes_an_open_lock = ok == Acquire && old == 0;
        // The other CPU finds `None` here, so nobody gets in before it.
        let Some(lock) = takes_an_open_lock.then(|| WANTED_BY_BOTH.take()).flatten() else {
            return self.0.compare_exchange(old, new, ok, err);
        };
        let ours = Cell::new(Ok(old));
        let attempt = || ours.set(self.0.compare_exchange(old, new, ok, err));
        assert_eq!(hold(lock, |_| (), attempt), 0, "the lock was open");
        WANTED_BY_BOTH.set(Some(lock));
        TOO_LATE.set(TOO_LATE.get() + 1);
        assert!(TOO_LATE.get() < 10, "too late each time, and it never asks");
        ours.get()
    }
}

/// The first attempt is before its first look. After the second one it asks. The other CPU has opened the lock
/// before that, so there is a third one. Then the lock is left to it.
#[test]
fn whoever_is_too_late_asks() {
    let lock: &'static _ = Box::leak(Box::new(SpinLock::new()));
    WANTED_BY_BOTH.set(Some(lock));
    hold(lock, |_| (), || ());
    assert_eq!(TOO_LATE.get(), 3);
}
