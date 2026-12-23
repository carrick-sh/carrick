//! Who is next at a spinlock. A CPU is stopped just after it has asked, or comes too late each time, or asks just
//! while the lock opens. So nothing here is left to chance.
use carrick_sync::*;
use std::{
    cell::{Cell, UnsafeCell},
    marker::PhantomData,
    sync::{
        atomic::{
            AtomicPtr, AtomicU64,
            Ordering::{self, Acquire, Release},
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
    fn time_was_set(_: &Timers<Self>, _: AlarmIs) {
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

const PATIENCE: u32 = SpinLock::<Os<AtomicU64>>::PATIENCE;

/// A CPU that waits for long, and asks for the lock. There the host stops it.
struct Stopped<'a> {
    comes: Sender<()>,
    asked: Receiver<()>,
    go: Sender<()>,
    /// It has been inside, and has left.
    done: Receiver<()>,
    thread: ScopedJoinHandle<'a, ()>,
}
fn stopped<'a, U: AtomU64 + 'static>(
    s: &'a thread::Scope<'a, '_>,
    lock: &'a SpinLock<Os<U>>,
) -> Stopped<'a> {
    let (comes, came) = channel();
    let (asks, asked) = channel();
    let (go, goes) = channel();
    let (left, done) = channel();
    let thread = s.spawn(move || {
        let look = |n| {
            if n == PATIENCE {
                asks.send(()).unwrap();
                _ = goes.recv()
            }
            thread::yield_now()
        };
        came.recv().unwrap();
        hold(lock, look, || ());
        left.send(()).unwrap()
    });
    Stopped {
        comes,
        asked,
        go,
        done,
        thread,
    }
}
impl Stopped<'_> {
    /// While the caller holds the lock.
    fn asks(&self) {
        self.comes.send(()).unwrap();
        self.asked.recv().unwrap()
    }
    fn goes_on(self) {
        self.go.send(()).unwrap();
        self.thread.join().unwrap()
    }
}

#[test]
fn whoever_waits_goes_first() {
    let lock = SpinLock::<Os>::new();
    thread::scope(|s| {
        let other = stopped(s, &lock);
        hold(&lock, |_| (), || other.asks());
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
    let lock = SpinLock::<Os>::new();
    thread::scope(|s| {
        let other = stopped(s, &lock);
        hold(&lock, |_| (), || other.asks());
        let looks = [(); 3].map(|()| hold(&lock, |_| (), || ()));
        other.goes_on();
        assert_eq!(looks, [PATIENCE, 0, 0]);
    })
}

/// Whoever has waited for long may go first, also if it's another one's question, who is stopped.
#[test]
fn it_doesnt_matter_who_has_asked() {
    let lock = &SpinLock::<Os>::new();
    let (waits, has_waited) = channel();
    let (opens, is_open) = channel();
    thread::scope(|s| {
        let other = stopped(s, lock);
        let mut ours = None;
        hold(
            lock,
            |_| (),
            || {
                other.asks();
                let look = move |n| {
                    if n == PATIENCE {
                        waits.send(()).unwrap();
                        is_open.recv().unwrap()
                    }
                };
                ours = Some(s.spawn(move || hold(lock, look, || ())));
                has_waited.recv().unwrap()
            },
        );
        opens.send(()).unwrap();
        let looks = ours.unwrap().join().unwrap();
        other.goes_on();
        assert_eq!(
            looks,
            PATIENCE + 1,
            "it has waited for long, and holds back"
        );
    })
}

thread_local! {
    /// Somebody who comes, and has asked, just before this thread opens a lock. It has looked for a question already.
    static ASKS_TOO_LATE: Cell<Option<(Sender<()>, Receiver<()>)>> = const { Cell::new(None) };
    /// The lock that another CPU always gets before this thread does.
    static WANTED_BY_BOTH: Cell<Option<&'static SpinLock<Os<Scripted>>>> = const { Cell::new(None) };
    static TOO_LATE: Cell<u32> = const { Cell::new(0) };
}
struct Scripted(AtomicU64);
impl AtomU64 for Scripted {
    fn new(v: u64) -> Self {
        Scripted(AtomicU64::new(v))
    }
    fn load(&self, o: Ordering) -> u64 {
        self.0.load(o)
    }
    /// Whoever opens the lock releases, and whoever asks for it doesn't.
    fn store(&self, v: u64, o: Ordering) {
        if o == Release
            && let Some((comes, asked)) = ASKS_TOO_LATE.take()
        {
            comes.send(()).unwrap();
            asked.recv().unwrap()
        }
        self.0.store(v, o)
    }
    /// Between our look at an open lock and our attempt to take it, another CPU takes it. It has opened it again
    /// when we look next. So we see an open lock each time, and are too late each time. That's how it went on an
    /// M4 (#4521). The other CPU runs the real lock too, on our thread.
    fn cas(&self, old: u64, new: u64, ok: Ordering, err: Ordering) -> Result<u64, u64> {
        // Whoever takes the lock acquires, and 0 is open to anybody.
        let takes_an_open_lock = ok == Acquire && old == 0;
        let lock = takes_an_open_lock.then(|| WANTED_BY_BOTH.take());
        // The other CPU finds `None` here, so nobody gets in before it.
        let Some(lock) = lock.flatten() else {
            return self.0.compare_exchange(old, new, ok, err);
        };
        let ours = Cell::new(Ok(old));
        let attempt = || ours.set(self.0.compare_exchange(old, new, ok, err));
        assert_eq!(hold(lock, |_| (), attempt), 0, "the lock was open");
        WANTED_BY_BOTH.set(Some(lock));
        let times = TOO_LATE.get() + 1;
        TOO_LATE.set(times);
        assert!(
            times < 2 * PATIENCE,
            "too late each time, and it never asks"
        );
        ours.get()
    }
}

/// One attempt is before the first look. After `PATIENCE` more, whoever is too late again asks. The other CPU has
/// opened the lock before that, so there is one more. Then the lock is left to us.
#[test]
fn whoever_is_too_late_asks() {
    let lock: &'static _ = Box::leak(Box::new(SpinLock::new()));
    WANTED_BY_BOTH.set(Some(lock));
    hold(lock, |_| (), || ());
    assert_eq!(TOO_LATE.get(), 1 + PATIENCE + 1 + 1);
}

/// Somebody asks just while the lock opens, so it opens for all. Somebody new gets in, who has looked only once.
#[test]
fn somebody_new_leaves_the_question_there() {
    let lock = &SpinLock::<Os<Scripted>>::new();
    let (looks, has_looked) = channel();
    let (opens, is_open) = channel();
    thread::scope(|s| {
        let other = stopped(s, lock);
        ASKS_TOO_LATE.set(Some((other.comes, other.asked)));
        let mut new = None;
        hold(
            lock,
            |_| (),
            || {
                let look = move |_| {
                    looks.send(()).unwrap();
                    is_open.recv().unwrap()
                };
                new = Some(s.spawn(move || hold(lock, look, || ())));
                has_looked.recv().unwrap()
            },
        );
        opens.send(()).unwrap();
        assert_eq!(new.unwrap().join().unwrap(), 1, "the lock was open");
        // Now it is left to the other one, unless the question is gone.
        let looks = hold(lock, |_| (), || ());
        other.go.send(()).unwrap();
        other.thread.join().unwrap();
        assert_eq!(looks, PATIENCE, "the question is gone");
    })
}
