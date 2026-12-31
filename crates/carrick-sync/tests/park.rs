//! Whoever puts a thread to sleep, and whoever wakes it, lets another CPU run it, to its end if it wants.
//! Then its memory goes while they are still inside `park` and `queue`. An ordinary run can't see whether
//! they rely on it. Miri does: `cargo +nightly miri test -p carrick-sync --test park`.
use carrick_sync::*;
use std::{
    cell::{Cell, UnsafeCell},
    mem::ManuallyDrop,
    ptr::NonNull,
    sync::{
        Mutex, OnceLock,
        atomic::{
            AtomicBool, AtomicPtr, AtomicU64,
            Ordering::{self, Acquire, Release},
        },
    },
    thread,
};

/// The step with which `park` lets others run the thread, and the end of that thread.
static PARKED: AtomicBool = AtomicBool::new(false);
static GONE: AtomicBool = AtomicBool::new(false);
fn wait_for(what: &AtomicBool) {
    while !what.load(Acquire) {
        thread::yield_now()
    }
}
thread_local! {
    static LIST: DrainList = const { DrainList::new() };
    static PARKS: Cell<bool> = const { Cell::new(false) };
}

/// After that step, whoever parks a thread goes on only once the thread has gone.
struct Slow(AtomicU64);
impl AtomU64 for Slow {
    fn new(v: u64) -> Self {
        Slow(AtomicU64::new(v))
    }
    fn load(&self, o: Ordering) -> u64 {
        self.0.load(o)
    }
    fn store(&self, v: u64, o: Ordering) {
        self.0.store(v, o)
    }
    fn cas(&self, old: u64, new: u64, ok: Ordering, err: Ordering) -> Result<u64, u64> {
        let was = self.0.compare_exchange(old, new, ok, err);
        if was.is_ok() && PARKS.get() {
            PARKED.store(true, Release);
            wait_for(&GONE)
        }
        was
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
struct Lock;
impl RawLock for Lock {
    const ONE: bool = true;
    fn new() -> Self {
        Lock
    }
    unsafe fn hold<R>(&self, f: impl FnOnce() -> R) -> R {
        static KERNEL: OnceLock<SpinLock<Os>> = OnceLock::new();
        // SAFETY: the caller's.
        unsafe {
            KERNEL
                .get_or_init(SpinLock::new)
                .hold_with(|_| thread::yield_now(), f)
        }
    }
    fn has_a_line(&self) -> bool {
        unreachable!("nobody asks")
    }
}

/// What a thread leaves to whoever runs next on its CPU: how to park it.
struct Left {
    park: NonNull<()>,
    call: unsafe fn(NonNull<()>) -> bool,
}
// SAFETY: the thread sleeps until this has run, and nothing else uses it.
unsafe impl Send for Left {}
impl Left {
    fn new<F: FnOnce() -> bool>(park: &mut ManuallyDrop<F>) -> Left {
        /// # Safety
        /// `park` is what `new` was given, and this is its only call.
        unsafe fn call<F: FnOnce() -> bool>(park: NonNull<()>) -> bool {
            // SAFETY: the caller's. It leaves the thread's stack before anybody else runs there.
            let park = unsafe { ManuallyDrop::take(park.cast::<ManuallyDrop<F>>().as_mut()) };
            park()
        }
        Left {
            park: NonNull::from(park).cast(),
            call: call::<F>,
        }
    }
}
static LEFT: Mutex<Option<Left>> = Mutex::new(None);
/// With a plain field, and padding.
struct Seat {
    queued: AtomicBool,
    number: u32,
}
struct Os;
// SAFETY: a lock is a real lock, a list belongs to one thread, and the clock is never freed.
unsafe impl Platform for Os {
    type U64 = Slow;
    type Ptr<T> = AtomicPtr<T>;
    type Cell<T> = UnsafeCell<T>;
    type Lock<L: Spin> = Lock;
    type Seat = Seat;
    unsafe fn switch_away<H: MaySleep>(
        seat: &Seat,
        _: &mut At<'_, H>,
        park: impl FnOnce() -> bool,
    ) {
        let mut park = ManuallyDrop::new(park);
        *LEFT.lock().unwrap() = Some(Left::new(&mut park));
        wait_for(&seat.queued)
    }
    unsafe fn queue(seat: *const Seat, _: &mut At<'_, Drain>) {
        // SAFETY: the thread is there until this has let it run.
        let seat = unsafe {
            assert_eq!((*seat).number, 7);
            &(*seat).queued
        };
        seat.store(true, Release);
        wait_for(&GONE)
    }
    fn nudge(_: &Seat) {
        unreachable!("nobody posts an alert")
    }
    unsafe fn drain_list<R>(f: impl FnOnce(&DrainList) -> R) -> R {
        LIST.with(f)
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

struct Event(bool);
impl State for Event {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "an event";
    fn ready(&self, _: &(), _: &()) -> bool {
        self.0
    }
    fn take(&mut self, _: &(), _: &()) {}
}

#[test]
fn a_thread_may_be_gone_before_park_and_queue_return() {
    let gate: Gate<Event, ObjectL, Os> = Gate::new(Event(false));
    thread::scope(|s| {
        // Whoever runs next on the sleeper's CPU.
        let next = s.spawn(|| {
            let Left { park, call } = loop {
                if let Some(left) = LEFT.lock().unwrap().take() {
                    break left;
                }
                thread::yield_now()
            };
            PARKS.set(true);
            // SAFETY: the sleeper left it here, once.
            unsafe { call(park) }
        });
        s.spawn(|| {
            let word = Box::new(Word::<Os>::new(Seat {
                queued: AtomicBool::new(false),
                number: 7,
            }));
            // SAFETY: this thread's own word, and its first token.
            #[expect(clippy::disallowed_methods, reason = "here a stack begins")]
            let (me, mut at) = unsafe { (Current::new(&word), At::enter()) };
            gate.wait(&mut at, &me, (), Until::default()).unwrap();
            // It ends, and its word goes with it.
            drop(word);
            GONE.store(true, Release)
        });
        wait_for(&PARKED);
        // SAFETY: this thread's first token.
        #[expect(clippy::disallowed_methods, reason = "here a stack begins")]
        gate.with(&mut unsafe { At::enter() }, |event, _| event.0 = true);
        assert!(next.join().unwrap(), "it was parked before anybody woke it");
    });
}
