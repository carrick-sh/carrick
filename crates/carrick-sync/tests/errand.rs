//! An errand may be left on one CPU's list while its object waits again. Then either CPU, the one that
//! grants it there and the one that has the list, may free the object as soon as the node's own lock
//! opens, while the other is still on its way out. An ordinary run can't see whether they rely on it.
//! Miri does: `cargo +nightly miri test -p carrick-sync --test errand`.
use carrick_sync::*;
use std::{
    cell::{Cell, UnsafeCell},
    ops::Deref,
    ptr::NonNull,
    sync::{
        Arc, Barrier,
        atomic::{
            AtomicBool, AtomicPtr, AtomicU64,
            Ordering::{self, Acquire, Release},
        },
    },
    thread,
};

/// A CPU that is slow to leave: the next time it opens a lock it says so, and goes on only once the
/// object has gone.
#[derive(Clone, Copy)]
struct Leaving {
    opened: &'static AtomicBool,
    gone: &'static AtomicBool,
}
thread_local! {
    static LIST: DrainList = const { DrainList::new() };
    static LEAVING: Cell<Option<Leaving>> = const { Cell::new(None) };
}
fn wait_for(what: &AtomicBool) {
    while !what.load(Acquire) {
        thread::yield_now()
    }
}

struct Slow(AtomicU64);
impl AtomU64 for Slow {
    fn new(v: u64) -> Self {
        Slow(AtomicU64::new(v))
    }
    fn load(&self, o: Ordering) -> u64 {
        self.0.load(o)
    }
    fn store(&self, v: u64, o: Ordering) {
        self.0.store(v, o);
        if let Some(Leaving { opened, gone }) = LEAVING.take() {
            opened.store(true, Release);
            wait_for(gone)
        }
    }
    fn cas(&self, old: u64, new: u64, ok: Ordering, err: Ordering) -> Result<u64, u64> {
        self.0.compare_exchange(old, new, ok, err)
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
struct Lock(SpinLock<Os>);
impl RawLock for Lock {
    const ONE: bool = false;
    fn new() -> Self {
        Lock(SpinLock::new())
    }
    unsafe fn hold<R>(&self, f: impl FnOnce() -> R) -> R {
        // SAFETY: the caller's.
        unsafe { self.0.hold_with(|_| thread::yield_now(), f) }
    }
    fn has_a_line(&self) -> bool {
        self.0.has_a_line()
    }
}
struct Os;
// SAFETY: a lock is a real lock, a list belongs to one thread, and nobody sleeps.
unsafe impl Platform for Os {
    type U64 = Slow;
    type Ptr<T> = AtomicPtr<T>;
    type Cell<T> = UnsafeCell<T>;
    type Lock<L: Spin> = Lock;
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
#[expect(clippy::disallowed_methods, reason = "each call is a CPU of its own")]
fn top() -> At<'static, Top> {
    // SAFETY: no thread here holds a lock between two calls.
    unsafe { At::enter() }
}
fn drain() {
    LIST.with(|list| list.run(&mut top().lend()));
}

/// Its alignment leaves padding between a lock and what it guards.
#[derive(Clone, Copy)]
#[repr(align(16))]
struct Wide;
struct Tokens(u32);
impl State for Tokens {
    type Shared = ();
    type Want = ();
    type Got = Wide;
    const NAME: &'static str = "tokens";
    fn ready(&self, _: &(), _: &()) -> bool {
        self.0 > 0
    }
    fn take(&mut self, _: &(), _: &()) -> Wide {
        self.0 -= 1;
        Wide
    }
}
type Tray = Gate<Tokens, ObjectL, Os>;
fn add(tray: &Tray) {
    tray.with(&mut top(), |tokens, _| tokens.0 += 1)
}
struct Taker {
    node: Node<Tokens, ObjectL, Os>,
}
impl Observer<Tokens> for Taker {
    type Ref = Shared;
    fn granted(_: &Shared, _: &mut At<'_, Drain>, _: Wide) {}
}
#[derive(Clone)]
struct Shared(Arc<Taker>);
impl Deref for Shared {
    type Target = Taker;
    fn deref(&self) -> &Taker {
        &self.0
    }
}
// SAFETY: an `Arc`'s value stays where it is until the last count has gone.
unsafe impl Keep<Taker> for Shared {
    fn into_raw(self) -> NonNull<Taker> {
        NonNull::new(Arc::into_raw(self.0).cast_mut()).expect("an `Arc` is never null")
    }
    unsafe fn from_raw(raw: NonNull<Taker>) -> Self {
        // SAFETY: the caller's.
        Shared(unsafe { Arc::from_raw(raw.as_ptr()) })
    }
}

/// The taker's errand is on this CPU's list, and it waits at the second tray. Nobody else has a count.
/// `list` and `other` say what each CPU does then.
fn waits_again(list: impl FnOnce() + Send, other: impl FnOnce(&Tray)) {
    let trays = [Gate::new(Tokens(0)), Gate::new(Tokens(0))];
    let taker = Shared(Arc::new(Taker { node: Node::new() }));
    trays[0].enrol(&mut top(), &taker, |t: &Taker| &t.node, ());
    let (listed, again) = (Barrier::new(2), Barrier::new(2));
    thread::scope(|s| {
        s.spawn(|| {
            add(&trays[0]);
            listed.wait();
            again.wait();
            list()
        });
        listed.wait();
        assert!(trays[0].withdraw(&mut top(), &taker.node).is_some());
        trays[1].enrol(&mut top(), &taker, |t: &Taker| &t.node, ());
        drop(taker);
        again.wait();
        other(&trays[1])
    })
}

/// Whoever holds a gate asks whether somebody stands in line at that one. A line at another gate is none of its business: a test that
/// went by it would count a meeting that never was.
#[test]
fn a_line_is_at_its_own_gate() {
    let [has_a_line, has_none] = [(); 2].map(|_| Gate::new(Tokens(0)));
    let (has_a_line, has_none): (&Tray, &Tray) = (&has_a_line, &has_none);
    let (is_held, there_is_one, has_asked) = (Barrier::new(3), Barrier::new(2), Barrier::new(2));
    thread::scope(|s| {
        s.spawn(|| {
            is_held.wait();
            add(has_a_line)
        });
        let other = s.spawn(|| {
            is_held.wait();
            has_none.with(&mut top(), |_, at| {
                there_is_one.wait();
                let others = has_none.others_want_it(at);
                has_asked.wait();
                others
            })
        });
        has_a_line.with(&mut top(), |_, at| {
            is_held.wait();
            while !has_a_line.others_want_it(at) {
                thread::yield_now()
            }
            there_is_one.wait();
            has_asked.wait();
        });
        let others = other.join().expect("it asks and goes");
        assert!(!others, "it stands in line at the other gate");
    })
}
#[test]
fn a_taker_may_be_gone_before_its_granter_has_left() {
    static OPENED: AtomicBool = AtomicBool::new(false);
    static GONE: AtomicBool = AtomicBool::new(false);
    let (opened, gone) = (&OPENED, &GONE);
    let list = move || {
        wait_for(opened);
        drain();
        gone.store(true, Release)
    };
    waits_again(list, |tray| {
        LEAVING.set(Some(Leaving { opened, gone }));
        add(tray)
    })
}
#[test]
fn a_taker_may_be_gone_before_its_errand_has_returned() {
    static OPENED: AtomicBool = AtomicBool::new(false);
    static GONE: AtomicBool = AtomicBool::new(false);
    let (opened, gone) = (&OPENED, &GONE);
    let list = move || {
        LEAVING.set(Some(Leaving { opened, gone }));
        drain()
    };
    waits_again(list, |tray| {
        wait_for(opened);
        add(tray);
        drain();
        gone.store(true, Release)
    })
}

/// Nothing is left on the list, but somebody has asked for the end of it, and that has yet to come. So the CPU isn't done: whoever waits for what
/// it says there would wait for ever.
#[test]
fn a_list_is_over_once_its_end_has_come() {
    let list = DrainList::new();
    assert!(list.is_over(), "a new list");
    assert!(list.at_the_end(|_| ()), "nobody has asked before");
    assert!(!list.is_over(), "its end has yet to come");
    assert!(!list.is_over(), "a look has taken it away");
    assert!(list.is_the_end(), "the caller does it now");
    assert!(list.is_over(), "all is done");
}
