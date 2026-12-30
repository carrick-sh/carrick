//! Who is next at a spinlock. A CPU is stopped just after it has said its number, or comes too late each time, or
//! says it just while the lock opens. So nothing here is left to chance.
use carrick_sync::*;
use std::{
    cell::{Cell, UnsafeCell},
    marker::PhantomData,
    sync::{
        LazyLock,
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
    fn has_a_line(&self) -> bool {
        unreachable!("only the lock itself is tested here")
    }
}
struct Os<U = AtomicU64>(PhantomData<U>);
// SAFETY: nobody asks it for anything but atomics.
unsafe impl<U: AtomU64 + 'static> Platform for Os<U> {
    type U64 = U;
    type Ptr<T> = AtomicPtr<T>;
    type Cell<T> = UnsafeCell<T>;
    type Lock<L: Spin> = NoLock;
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
    fn pauses_in_a_wait(_: &mut At<'_, ChangeL>) {}
    fn try_again(_: u32) -> bool {
        unreachable!("nobody wants a sleeping lock")
    }
}

/// `f` runs with the lock held. Says how often we have looked in vain, and `look` is told each time.
fn hold<U: AtomU64 + 'static>(lock: &SpinLock<Os<U>>, look: impl Fn(u32), f: impl FnOnce()) -> u32 {
    let looks = Cell::new(0);
    HAS_OPENED.set(false);
    let relax = |n| {
        looks.set(looks.get() + 1);
        look(n)
    };
    // SAFETY: nobody here holds another lock, or sleeps with this one.
    unsafe { lock.hold_with(relax, f) }
    looks.get()
}

const PATIENCE: u32 = SpinLock::<Os<AtomicU64>>::PATIENCE;

/// The kernel's one lock is wanted by every CPU all the time. If the word that they look at shares its cache line with the one that they
/// write, a Mac with 8 CPUs needs 40 % more time for a shell's work (#5401). An object's lock stays small, because there are many.
#[test]
fn the_words_of_a_busy_lock_lie_apart() {
    let busy = SpinLock::<Os, Apart>::new();
    assert!(busy.has_its_lines(), "a word shares its line");
    // Written out, because everything else goes by `LINE`. With 64 a Mac's CPUs would share one all the same, and x86-64 fetches two at once.
    assert_eq!(size_of_val(&busy), 3 * 128, "128 bytes for each word");
    let objects = SpinLock::<Os>::new();
    assert!(!objects.has_its_lines(), "an object's lock has whole lines");
    assert_eq!(size_of_val(&objects), 24, "how much an object pays for it");
}

/// Its words are far enough from each other, but the lock may begin in the middle of a line. Then its neighbour's words are there too.
#[test]
fn a_lock_that_begins_anywhere_has_no_lines() {
    struct FarApart;
    impl Words for FarApart {
        type Of<T> = (T, [u64; LINE / size_of::<u64>()]);
        fn of<T>(make: impl Fn() -> T) -> Self::Of<T> {
            (make(), [0; _])
        }
        fn word<T>((word, _): &Self::Of<T>) -> &T {
            word
        }
    }
    let lock = SpinLock::<Os, FarApart>::new();
    assert!(!lock.has_its_lines(), "its neighbour is on its line");
}

/// A CPU that waits for long, gets in line and says its number. There the host stops it.
///
/// Every channel here belongs to the scope's closure. If a test fails, they close, so nobody waits for ever and the
/// test can end.
struct Stopped<'a> {
    comes: Sender<()>,
    in_line: Receiver<()>,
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
    let (says, in_line) = channel();
    let (go, goes) = channel();
    let (left, done) = channel();
    let thread = s.spawn(move || {
        let look = |n| {
            if n == PATIENCE {
                says.send(()).unwrap();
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
        in_line,
        go,
        done,
        thread,
    }
}
impl Stopped<'_> {
    /// While the caller holds the lock.
    fn gets_in_line(&self) {
        self.comes.send(()).unwrap();
        self.in_line.recv().unwrap()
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
        hold(&lock, |_| (), || other.gets_in_line());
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
        hold(&lock, |_| (), || other.gets_in_line());
        let looks = [(); 3].map(|()| hold(&lock, |_| (), || ()));
        other.goes_on();
        assert_eq!(looks, [PATIENCE, 0, 0]);
    })
}

/// Two are in line, and the first one is stopped. So the lock is left to that one, though the other one sees it
/// open first.
#[test]
fn whoever_has_waited_longest_goes_first() {
    let lock = &SpinLock::<Os>::new();
    thread::scope(|s| {
        let (waits, has_waited) = channel();
        let (opens, is_open) = channel();
        let Stopped {
            comes,
            in_line,
            go,
            done,
            thread,
        } = stopped(s, lock);
        let first_goes = go.clone();
        let mut second = None;
        hold(
            lock,
            |_| (),
            || {
                comes.send(()).unwrap();
                in_line.recv().unwrap();
                let look = move |n, done: &Receiver<()>| {
                    if n == PATIENCE {
                        waits.send(()).unwrap();
                        is_open.recv().unwrap()
                    } else if n > PATIENCE {
                        // It has held back once. Now the first one comes, and has been inside when we look again.
                        first_goes.send(()).unwrap();
                        done.recv().unwrap()
                    }
                };
                // `done` stays, or the first one couldn't say so if we didn't wait for it.
                second = Some(s.spawn(move || (hold(lock, |n| look(n, &done), || ()), done)));
                has_waited.recv().unwrap()
            },
        );
        opens.send(()).unwrap();
        let (looks, _done) = second.unwrap().join().unwrap();
        // It would still be stopped if the second one hadn't held back.
        drop(go);
        thread.join().unwrap();
        assert_eq!(looks, PATIENCE + 2, "whoever came later has gone first");
    })
}

/// Whoever gets in from the line takes back what was said, for all. So whoever still waits says it again.
#[test]
fn whoever_still_waits_says_it_again() {
    let lock = &SpinLock::<Os>::new();
    thread::scope(|s| {
        let (says, said) = channel();
        let (go, goes) = channel::<()>();
        let look = move |n| {
            if n >= PATIENCE {
                _ = says.send(());
                _ = goes.recv()
            }
        };
        let wait = || {
            s.spawn(move || hold(lock, look, || ()));
            said.recv().unwrap()
        };
        hold(lock, |_| (), wait);
        // We take its number back, and it looks once more while we are inside.
        let looks_again = || {
            go.send(()).unwrap();
            said.recv().unwrap()
        };
        assert_eq!(hold(lock, |_| (), looks_again), PATIENCE);
        let looks = hold(lock, |_| (), || ());
        drop(go);
        assert_eq!(looks, PATIENCE, "it hasn't said its number again");
    })
}

/// Somebody who is stopped at each look once it is in line, until we let it look again.
struct Steps {
    go: Sender<()>,
    news: Receiver<bool>,
}
impl Steps {
    /// While the caller holds the lock.
    fn new<'a>(s: &'a thread::Scope<'a, '_>, lock: &'a SpinLock<Os>) -> Steps {
        let (go, goes) = channel::<()>();
        let (tells, news) = channel();
        s.spawn(move || {
            let look = |n| {
                if n >= PATIENCE {
                    _ = tells.send(false);
                    _ = goes.recv()
                }
            };
            hold(lock, look, || ());
            _ = tells.send(true)
        });
        assert!(!news.recv().unwrap(), "it got in, and the lock was held");
        Steps { go, news }
    }
    /// One look more. Says whether it has got in.
    fn gets_in(&self) -> bool {
        self.go.send(()).unwrap();
        self.news.recv().unwrap()
    }
}
/// Two are in line. Whatever comes between, and whoever says a number first, the lock is left to the first of them.
#[test]
fn the_line_keeps_its_order() {
    let lock = &SpinLock::<Os>::new();
    thread::scope(|s| {
        let mut both = None;
        let wait = || both = Some([Steps::new(s, lock), Steps::new(s, lock)]);
        hold(lock, |_| (), wait);
        let [first, second] = both.unwrap();
        // The first one is stopped, so we get in after 50 looks, and take its number back. The second one is quicker
        // to say its number.
        let says_it_first = || assert!(!second.gets_in() && !first.gets_in());
        assert_eq!(hold(lock, |_| (), says_it_first), PATIENCE);
        for _ in 1..PATIENCE {
            assert!(!second.gets_in(), "a higher number has stayed there")
        }
        assert_eq!(hold(lock, |_| (), says_it_first), PATIENCE);
        for _ in 1..PATIENCE {
            assert!(!second.gets_in(), "it has counted looks from before")
        }
        assert!(first.gets_in(), "it's next, and holds back");
        assert!(second.gets_in(), "nobody else is there")
    })
}

thread_local! {
    /// Somebody who comes, and has said a number, just before this thread opens a lock. It has looked for one already.
    static SAYS_IT_TOO_LATE: Cell<Option<(Sender<()>, Receiver<()>)>> = const { Cell::new(None) };
    /// The lock that another CPU always gets before this thread does.
    static WANTED_BY_BOTH: Cell<Option<&'static SpinLock<Os<Scripted>>>> = const { Cell::new(None) };
    static TOO_LATE: Cell<u32> = const { Cell::new(0) };
    /// This thread has opened the lock, and doesn't want it again yet. By now the lock may be gone.
    static HAS_OPENED: Cell<bool> = const { Cell::new(false) };
}
fn may_touch() {
    assert!(!HAS_OPENED.get(), "it touches a lock that it has opened")
}
struct Scripted(AtomicU64);
impl AtomU64 for Scripted {
    fn new(v: u64) -> Self {
        Scripted(AtomicU64::new(v))
    }
    fn load(&self, o: Ordering) -> u64 {
        may_touch();
        self.0.load(o)
    }
    /// Whoever opens the lock releases, and whoever says a number doesn't.
    fn store(&self, v: u64, o: Ordering) {
        may_touch();
        if o == Release
            && let Some((comes, in_line)) = SAYS_IT_TOO_LATE.take()
        {
            comes.send(()).unwrap();
            in_line.recv().unwrap()
        }
        self.0.store(v, o);
        HAS_OPENED.set(o == Release)
    }
    /// Between our look at an open lock and our attempt to take it, another CPU takes it. It has opened it again
    /// when we look next. So we see an open lock each time, and are too late each time. That's how it went on an
    /// M4 (#4521). The other CPU runs the real lock too, on our thread.
    fn cas(&self, old: u64, new: u64, ok: Ordering, err: Ordering) -> Result<u64, u64> {
        may_touch();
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
        // That was the other CPU. We still want it.
        HAS_OPENED.set(false);
        WANTED_BY_BOTH.set(Some(lock));
        let times = TOO_LATE.get() + 1;
        TOO_LATE.set(times);
        assert!(
            times < 2 * PATIENCE,
            "too late each time, and it never gets in line"
        );
        ours.get()
    }
    fn set_bits(&self, bits: u64, o: Ordering) {
        self.0.fetch_or(bits, o);
    }
    fn clear_bits(&self, bits: u64, o: Ordering) {
        self.0.fetch_and(!bits, o);
    }
    fn add(&self, v: u64, o: Ordering) -> u64 {
        self.0.fetch_add(v, o)
    }
    fn sub(&self, v: u64, o: Ordering) -> u64 {
        self.0.fetch_sub(v, o)
    }
    fn fence(o: Ordering) {
        std::sync::atomic::fence(o)
    }
}

/// One attempt is before the first look. After `PATIENCE` more, whoever is too late again gets in line. The other CPU
/// has opened the lock before that, so there is one more. Then the lock is left to us.
#[test]
fn whoever_is_too_late_gets_in_line() {
    static LOCK: LazyLock<SpinLock<Os<Scripted>>> = LazyLock::new(SpinLock::new);
    WANTED_BY_BOTH.set(Some(&LOCK));
    hold(&LOCK, |_| (), || ());
    assert_eq!(TOO_LATE.get(), 1 + PATIENCE + 1 + 1);
}

/// Somebody says a number just while the lock opens, so it opens for all. Somebody new gets in, who has looked only
/// once.
#[test]
fn somebody_new_leaves_the_number_there() {
    let lock = &SpinLock::<Os<Scripted>>::new();
    thread::scope(|s| {
        let (looks, has_looked) = channel();
        let (opens, is_open) = channel();
        let other = stopped(s, lock);
        SAYS_IT_TOO_LATE.set(Some((other.comes, other.in_line)));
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
        // Now it is left to the other one, unless the number is gone.
        let looks = hold(lock, |_| (), || ());
        other.go.send(()).unwrap();
        other.thread.join().unwrap();
        assert_eq!(looks, PATIENCE, "the number is gone");
    })
}
