//! Who is next at a spinlock. The host stops a CPU just after it has asked, so nothing here is left to chance.
use carrick_sync::*;
use std::{
    cell::{Cell, UnsafeCell},
    sync::{
        atomic::{AtomicPtr, AtomicU64},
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
struct Os;
// SAFETY: nobody asks it for anything but atomics.
unsafe impl Platform for Os {
    type U64 = AtomicU64;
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
fn hold(lock: &SpinLock<Os>, look: impl Fn(u32), f: impl FnOnce()) -> u32 {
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
