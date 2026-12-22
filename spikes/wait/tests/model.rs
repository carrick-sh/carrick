//! The real wait code under loom: every interleaving, and every value a relaxed load may return.
//! `cargo test --test model` runs each scenario as designed, then each planted bug. Big scenarios
//! are cut off at the number of forced switches in the table. `MODEL_FULL=1` removes the limit.
use carrick_sync::level::{ObjectL, Top};
use carrick_sync::*;
use loom::sync::atomic::{AtomicU32, AtomicU64 as LoomU64};
use loom::thread::{ThreadId, current, spawn};
use std::cell::{Cell, RefCell};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::Ordering::{self, Relaxed, SeqCst};
use std::sync::atomic::{AtomicBool, AtomicU32 as Plain};

// ---- the platform -------------------------------------------------------------------------------

struct Loom;
struct U64(LoomU64);
struct Ptr<T>(loom::sync::atomic::AtomicPtr<T>);
struct Mem<T>(loom::cell::UnsafeCell<T>);
struct Lock(loom::sync::Mutex<()>);
/// `saved` stands for the registers. A CPU that runs the thread reads them.
struct Seat {
    saved: loom::cell::UnsafeCell<Option<loom::thread::Thread>>,
    queued: AtomicBool,
    /// Another thread may run between the gate's lock opening and a late `queue`.
    run_queue: AtomicU32,
}
unsafe impl Sync for Seat {}
unsafe impl Send for Seat {}

thread_local! {
    static BUG: Cell<u8> = const { Cell::new(0) };
    static LATE: Cell<bool> = const { Cell::new(false) };
    static LOG: RefCell<Vec<(ThreadId, &'static str)>> = const { RefCell::new(Vec::new()) };
}
fn note(what: &'static str) {
    LOG.with(|l| l.borrow_mut().push((current().id(), what)))
}
/// Did the thread that asks do this? (It then happened before whatever it does next.)
fn did(what: &str) -> bool {
    LOG.with(|l| l.borrow().contains(&(current().id(), what)))
}

impl AtomU64 for U64 {
    fn new(v: u64) -> Self {
        U64(LoomU64::new(v))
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
impl<T> AtomPtr<T> for Ptr<T> {
    fn new(v: *mut T) -> Self {
        Ptr(loom::sync::atomic::AtomicPtr::new(v))
    }
    fn load(&self, o: Ordering) -> *mut T {
        self.0.load(o)
    }
    fn store(&self, v: *mut T, o: Ordering) {
        self.0.store(v, o)
    }
}
impl<T> Slot<T> for Mem<T> {
    fn new(v: T) -> Self {
        Mem(loom::cell::UnsafeCell::new(v))
    }
    fn with<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
        self.0.with_mut(f)
    }
}
impl RawLock for Lock {
    fn new() -> Self {
        Lock(loom::sync::Mutex::new(()))
    }
    fn hold<R>(&self, f: impl FnOnce() -> R) -> R {
        let _held = self.0.lock().unwrap_or_else(|e| e.into_inner());
        f()
    }
}
impl Default for Seat {
    fn default() -> Self {
        Seat { saved: loom::cell::UnsafeCell::new(None), queued: AtomicBool::new(false), run_queue: AtomicU32::new(0) }
    }
}
impl Platform for Loom {
    type U64 = U64;
    type Ptr<T> = Ptr<T>;
    type Cell<T> = Mem<T>;
    type Lock = Lock;
    type Seat = Seat;
    const AUDIT: bool = true;
    fn switch_away(seat: &Seat, park: impl FnOnce() -> bool) {
        seat.saved.with_mut(|s| unsafe { *s = Some(current()) });
        if park() {
            loom::thread::park();
            assert!(seat.queued.swap(false, SeqCst), "I5: ran without being queued");
        }
    }
    fn queue(seat: &Seat) {
        if LATE.get() {
            seat.run_queue.fetch_add(1, Ordering::AcqRel);
        }
        assert!(!seat.queued.swap(true, SeqCst), "I5: queued twice");
        let thread = seat.saved.with_mut(|s| unsafe { (*s).clone() });
        thread.expect("I5: queued before its registers were saved").unpark();
    }
    fn note(what: &'static str) {
        note(what)
    }
    fn bug() -> u8 {
        BUG.get()
    }
    fn queue_late() -> bool {
        LATE.get()
    }
}

// ---- things to wait for -------------------------------------------------------------------------

/// A count. With `FIFO`, a waiter for two isn't overtaken by a waiter for one.
struct Tokens<const FIFO: bool>(u32);
impl<const FIFO: bool> State for Tokens<FIFO> {
    type Want = u32;
    type Got = u32;
    const NAME: &'static str = "tokens";
    const FIFO: bool = FIFO;
    fn ready(&self, n: &u32) -> bool {
        self.0 >= *n
    }
    fn take(&mut self, n: &u32) -> u32 {
        self.0 -= n;
        *n
    }
}
impl Prompt for Tokens<true> {}

/// Set once. Everybody goes. Also a host's answer to a change.
struct Event(Option<u32>);
impl State for Event {
    type Want = ();
    type Got = u32;
    const NAME: &'static str = "event";
    fn ready(&self, _: &()) -> bool {
        self.0.is_some()
    }
    fn take(&mut self, _: &()) -> u32 {
        self.0.unwrap()
    }
}
impl HostChange for Event {}

/// One futex hash bucket. A wake is a budget that lasts for one lock hold.
#[derive(Default)]
struct Bucket {
    key: u32,
    budget: u32,
    woken: u32,
    /// The end of a test: everybody goes.
    open: bool,
}
impl State for Bucket {
    type Want = u32;
    type Got = ();
    const NAME: &'static str = "futex";
    fn ready(&self, key: &u32) -> bool {
        self.open || self.budget > 0 && self.key == *key
    }
    fn take(&mut self, _: &u32) {
        self.budget -= !self.open as u32;
        self.woken += 1;
    }
}
type Futex = Gate<Bucket, ObjectL, Loom>;
impl Bucket {
    fn arm(&mut self, key: u32, budget: u32) {
        *self = Bucket { key, budget, ..Bucket::default() }
    }
    fn done(&mut self) -> u32 {
        self.budget = 0;
        self.woken
    }
}
fn wake(f: &Futex, key: u32, n: u32) -> u32 {
    f.pulse(&mut At::top(), |b| b.arm(key, n), Bucket::done)
}
fn requeue(from: &Futex, a: u32, to: &Futex, b: u32, n: u32) -> u32 {
    let r = from.pulse_and_requeue(to, &mut At::top(), n, |_| Ok::<_, ()>(()), |k| (*k == a).then_some(b), |_| ());
    r.unwrap().1
}

/// One slot: a writer waits for it to be empty, a reader for the flag.
struct Pass {
    full: bool,
    flag: bool,
}
impl State for Pass {
    type Want = bool;
    type Got = ();
    const NAME: &'static str = "pass";
    fn ready(&self, reader: &bool) -> bool {
        if *reader { self.full && self.flag } else { !self.full }
    }
    fn take(&mut self, reader: &bool) {
        self.full = !*reader
    }
}

/// The threads of a process (`core.md` 7.1), as far as exec needs them.
struct Members {
    count: u32,
    ending: bool,
}
impl State for Members {
    type Want = ();
    type Got = ();
    const NAME: &'static str = "members";
    fn ready(&self, _: &()) -> bool {
        self.count == 1 && !self.ending
    }
    fn take(&mut self, _: &()) {}
}

/// Stop state of a process, and what its parent waits for (`core.md` 8, S10).
#[derive(Default)]
struct Job {
    members: u32,
    stopped: u32,
    stop: bool,
    killed: bool,
    reported: bool,
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum JobWant {
    /// A stopped thread waits to go on.
    Go,
    /// The parent waits for "it stopped" (false) or "it ended" (true).
    News,
}
impl State for Job {
    type Want = JobWant;
    type Got = bool;
    const NAME: &'static str = "job";
    fn ready(&self, w: &JobWant) -> bool {
        match w {
            JobWant::Go => !self.stop,
            JobWant::News => self.members == 0 || self.stop && !self.killed && !self.reported && self.stopped == self.members,
        }
    }
    fn take(&mut self, w: &JobWant) -> bool {
        match w {
            JobWant::Go => self.stopped -= 1,
            JobWant::News => self.reported = self.members != 0,
        }
        self.members == 0
    }
}

// ---- scenarios ----------------------------------------------------------------------------------

#[derive(Default)]
struct World {
    t: [Thread<Loom>; 3],
    timers: Option<Timers<Loom>>,
}
impl World {
    fn new() -> Arc<Self> {
        Arc::new(World { t: Default::default(), timers: Some(Gate::new(Clock { now: 0 })) })
    }
    fn me(&self, i: usize) -> Current<'_, Loom> {
        Current { thread: &self.t[i], timers: self.timers() }
    }
    fn timers(&self) -> &Timers<Loom> {
        self.timers.as_ref().unwrap()
    }
    fn tick(&self) {
        self.timers().tick(&mut At::top(), 5)
    }
}
const FOREVER: Until = Until { deadline: None, accept: 0 };
const SOON: Until = Until { deadline: Some(5), accept: 0 };
const SIG: u8 = 2;
/// A mistake in the personality, not in the wait code: look at the signals, then clear the alert.
const LOOK_THEN_CLEAR: u8 = 100;
type G<T> = Arc<Gate<T, ObjectL, Loom>>;
fn gate<T: State>(t: T) -> G<T> {
    Arc::new(Gate::new(t))
}
fn top() -> At<'static, Top> {
    At::top()
}
/// Clone these, then run the block on a new thread.
macro_rules! go {
    ([$($v:ident),*] $body:expr) => {{ $(let $v = $v.clone();)* spawn(move || $body) }};
}

/// A grant against a deadline. The token is either returned or still there.
fn timeout() {
    let (w, g) = (World::new(), gate(Tokens::<false>(0)));
    let t = go!([w, g] g.wait(&mut top(), &w.me(0), 1, SOON));
    let c = go!([w] w.tick());
    g.with(&mut top(), |s, _| s.0 += 1);
    let got = match t.join().unwrap() {
        Ok(n) => n,
        Err(e) => (assert_eq!(e, Ended::TimedOut), 0).1,
    };
    c.join().unwrap();
    assert_eq!(got + g.with(&mut top(), |s, _| s.0), 1, "I4: a token was lost or made up");
}
/// The same, and then a second wait that has no deadline.
fn next_wait() {
    let (w, g) = (World::new(), gate(Tokens::<false>(0)));
    let t = go!([w, g] {
        let _ = g.wait(&mut top(), &w.me(0), 1, SOON);
        g.wait(&mut top(), &w.me(0), 1, FOREVER)
    });
    let c = go!([w] w.tick());
    g.with(&mut top(), |s, _| s.0 += 1);
    g.with(&mut top(), |s, _| s.0 += 1);
    assert_eq!(t.join().unwrap(), Ok(1));
    c.join().unwrap();
}
/// A grant against a kill. After the kill no wait succeeds by sleeping.
fn kill() {
    let (w, g) = (World::new(), gate(Tokens::<false>(0)));
    let t = go!([w, g] {
        let mut got = 0;
        loop {
            match g.wait(&mut top(), &w.me(0), 1, FOREVER) {
                Ok(n) => got += n,
                Err(e) => break (assert_eq!(e, Ended::Killed), got).1,
            }
        }
    });
    let k = go!([w] w.t[0].alert(KILL));
    g.with(&mut top(), |s, _| s.0 += 1);
    let got = t.join().unwrap();
    k.join().unwrap();
    assert_eq!(got + g.with(&mut top(), |s, _| s.0), 1, "I4: a token was lost or made up");
}
/// S3: a signal with a handler, and one that turns out to be nothing. The handler must run.
fn signal() {
    let (w, pipe, pending) = (World::new(), gate(Tokens::<false>(0)), gate(Tokens::<false>(0)));
    let t = go!([w, pipe, pending] loop {
        match pipe.wait(&mut top(), &w.me(0), 1, Until { deadline: None, accept: SIG }) {
            Err(Ended::Attention(_)) => {
                let look = || pending.try_now(&mut top(), &1).is_some();
                let early = BUG.get() == LOOK_THEN_CLEAR && look();
                w.t[0].take_attention();
                if early || BUG.get() != LOOK_THEN_CLEAR && look() {
                    break; // EINTR, and the handler runs
                }
            }
            other => panic!("{other:?}"),
        }
    });
    let nothing = go!([w] w.t[0].alert(SIG));
    pending.with(&mut top(), |s, _| s.0 += 1);
    w.t[0].alert(SIG);
    t.join().unwrap();
    nothing.join().unwrap();
}
/// S10: a process of two threads is stopped, then continued or killed, while its parent waits.
/// One thread reads a pipe. The other exits, perhaps during the stop.
fn stop_then(kill: bool, race: bool) {
    let (w, pipe) = (World::new(), gate(Tokens::<false>(0)));
    let job = gate(Job { members: 2, ..Job::default() });
    let took = Arc::new(Plain::new(0));
    let reader = go!([w, pipe, job, took] {
        let (me, until) = (w.me(0), Until { deadline: None, accept: SIG });
        let mut read = false;
        // Returns false if the thread must die.
        let attend = || {
            w.t[0].take_attention();
            let stop = |j: &mut Job, _: &mut At<ObjectL>| if j.stop { j.stopped += 1; Ok(()) } else { Err(()) };
            !matches!(job.wait_unless(&mut top(), &me, JobWant::Go, FOREVER, stop), Ok(Err(_)))
        };
        let lives = loop {
            let on = match pipe.wait(&mut top(), &me, 1, until) {
                Ok(_) => { took.store(1, SeqCst); read = true; true }
                Err(Ended::Attention(_)) => attend(),
                Err(_) => false,
            };
            // The way back to user mode.
            let on = on && loop {
                match w.t[0].alerts() { 0 => break true, a if a & KILL != 0 => break false, _ => if !attend() { break false } }
            };
            if !on || read { break on }
        };
        job.with(&mut top(), |j, _| {
            assert!(!lives || !j.reported, "I11: user code ran in a stopped process");
            j.members -= 1
        });
        lives
    });
    let other = go!([pipe, job] {
        if race { pipe.with(&mut top(), |s, _| s.0 += 1) }
        job.with(&mut top(), |j, _| j.members -= 1)
    });
    job.with(&mut top(), |j, _| j.stop = true);
    w.t[0].alert(SIG);
    let ended = job.wait(&mut top(), &w.me(2), JobWant::News, FOREVER).unwrap();
    if !ended {
        let before = took.load(SeqCst);
        if !race { pipe.with(&mut top(), |s, _| s.0 += 1) }
        if kill {
            job.with(&mut top(), |j, _| j.killed = true);
            w.t[0].alert(KILL);
        } else {
            job.with(&mut top(), |j, _| (j.stop, j.reported) = (false, false));
        }
        assert!(job.wait(&mut top(), &w.me(2), JobWant::News, FOREVER).unwrap());
        assert!(!kill || took.load(SeqCst) == before, "I11: a stopped process took input");
    }
    assert_eq!(reader.join().unwrap(), !kill || ended);
    other.join().unwrap();
}
/// Two waiters, two single wakes.
fn wake_one() {
    let (w, g) = (World::new(), gate(Tokens::<false>(0)));
    let t = [0, 1].map(|i| go!([w, g] g.wait(&mut top(), &w.me(i), 1, FOREVER)));
    g.with(&mut top(), |s, _| s.0 += 1);
    g.with(&mut top(), |s, _| s.0 += 1);
    let _ = t.map(|t| assert_eq!(t.join().unwrap(), Ok(1)));
}
/// Two waiters, one event. One of them waits again at once, and another thread wakes it.
fn wake_all() {
    let (w, g, h) = (World::new(), gate(Event(None)), gate(Event(None)));
    let t = [0, 1].map(|i| go!([w, g, h] {
        assert_eq!(g.wait(&mut top(), &w.me(i), (), FOREVER), Ok(1));
        assert!(i == 1 || h.wait(&mut top(), &w.me(i), (), FOREVER) == Ok(2));
    }));
    let again = go!([h] h.with(&mut top(), |s, _| s.0 = Some(2)));
    g.with(&mut top(), |s, _| s.0 = Some(1));
    let _ = t.map(|t| t.join().unwrap());
    again.join().unwrap();
}
/// Change the word, wake one; against a check of the word, and a deadline. The counts are exact.
fn futex(until: Until) {
    let (w, f, word) = (World::new(), gate(Bucket::default()), Arc::new(AtomicU32::new(0)));
    let t = go!([w, f, word] {
        let veto = |_: &mut Bucket, _: &mut At<ObjectL>| if word.load(Relaxed) == 0 { Ok(()) } else { Err("EAGAIN") };
        f.wait_unless(&mut top(), &w.me(0), 9, until, veto)
    });
    let c = go!([w] if until.deadline.is_some() { w.tick() });
    word.store(1, Relaxed);
    let woken = wake(&f, 9, 1);
    let slept_ok = t.join().unwrap() == Ok(Ok(()));
    c.join().unwrap();
    assert_eq!(woken, slept_ok as u32, "I9: the wake count is wrong");
}
/// S5: move one of two waiters, one of whose deadlines may have fired, then wake one there.
fn requeue_timed_out() {
    let (w, f, g) = (World::new(), gate(Bucket::default()), gate(Bucket::default()));
    let t = [SOON, FOREVER].map(|until| {
        let i = until.deadline.is_none() as usize;
        go!([w, f] f.wait(&mut top(), &w.me(i), 1, until).is_ok() as u32)
    });
    w.tick();
    let expired = did("the clock claims a thread");
    let moved = requeue(&f, 1, &g, 2, 1);
    let woken = wake(&g, 2, 1);
    assert!(!expired || woken == moved, "I9: a waiter that had timed out was moved");
    f.with(&mut top(), |b, _| b.open = true);
    let ok: u32 = t.map(|t| t.join().unwrap()).iter().sum();
    let rest = f.with(&mut top(), |b, _| b.woken);
    assert_eq!(woken + rest, ok, "I9: the wake counts don't add up");
}
/// The deadline fires at any moment around a move. It still applies.
fn requeue_deadline() {
    let (w, f, g) = (World::new(), gate(Bucket::default()), gate(Bucket::default()));
    let t = go!([w, f] f.wait(&mut top(), &w.me(0), 1, SOON).is_ok() as u32);
    let c = go!([w] w.tick());
    requeue(&f, 1, &g, 2, 1);
    let woken = wake(&g, 2, 1) + wake(&f, 1, 1);
    assert_eq!(woken, t.join().unwrap(), "I9: the wake counts don't add up");
    c.join().unwrap();
}
/// Both words in one bucket.
fn requeue_same_gate() {
    let (w, f) = (World::new(), gate(Bucket::default()));
    let t = go!([w, f] f.wait(&mut top(), &w.me(0), 1, SOON).is_ok() as u32);
    let c = go!([w] w.tick());
    let moved = requeue(&f, 1, &f, 2, 1);
    let woken = wake(&f, 2, 1);
    assert!(woken <= moved);
    assert_eq!(woken, t.join().unwrap(), "I9: the wake counts don't add up");
    c.join().unwrap();
}
/// Two sources, each with one token, and a thread that takes one at a time from either.
fn any() {
    let (w, a, b) = (World::new(), gate(Tokens::<false>(0)), gate(Tokens::<false>(0)));
    let t = go!([w, a, b] for _ in 0..2 {
        let me = w.me(0);
        let (x, y) = (pin!(Watch::new(&a, &me, 1)), pin!(Watch::new(&b, &me, 1)));
        let i = wait_any(&mut top(), &me, &[x.as_ref(), y.as_ref()], FOREVER).unwrap();
        assert_eq!([x.as_ref().got(), y.as_ref().got()], [(i == 0).then_some(1), (i == 1).then_some(1)]);
    });
    let u = go!([a] a.with(&mut top(), |s, _| s.0 += 1));
    b.with(&mut top(), |s, _| s.0 += 1);
    t.join().unwrap();
    u.join().unwrap();
}
/// One source, a deadline and a kill, through `wait_any`.
fn any_kill() {
    let (w, a) = (World::new(), gate(Tokens::<false>(0)));
    let t = go!([w, a] {
        let me = w.me(0);
        let x = pin!(Watch::new(&a, &me, 1));
        let r = wait_any(&mut top(), &me, &[x.as_ref()], SOON);
        assert_eq!(x.as_ref().got().is_some(), r.is_ok());
        r.is_ok() as u32
    });
    let c = go!([w] { w.tick(); w.t[0].alert(KILL) });
    a.with(&mut top(), |s, _| s.0 += 1);
    let got = t.join().unwrap();
    c.join().unwrap();
    assert_eq!(got + a.with(&mut top(), |s, _| s.0), 1, "I4: a token was lost or made up");
}
/// `ppoll` with a ready descriptor and a signal already pending returns the descriptor.
fn any_ready_and_signalled() {
    let (w, a) = (World::new(), gate(Event(Some(1))));
    w.t[0].alert(SIG);
    let me = w.me(0);
    let x = pin!(Watch::new(&a, &me, ()));
    let r = wait_any(&mut top(), &me, &[x.as_ref()], Until { deadline: None, accept: SIG });
    assert_eq!(r, Ok(0), "a pending signal hid a ready descriptor");
}
/// A host reply that may come before the wait, or after the waiter was killed and let go.
fn reply() {
    let (w, call) = (World::new(), loom::sync::Arc::new(Gate::<_, ObjectL, Loom>::new(Event(None))));
    let t = go!([w, call] {
        let r = call.wait(&mut top(), &w.me(0), (), FOREVER);
        assert!(matches!(r, Ok(7) | Err(Ended::Killed)));
        drop(call)
    });
    let k = go!([w] w.t[0].alert(KILL));
    call.with(&mut top(), |s, _| s.0 = Some(7));
    drop(call);
    t.join().unwrap();
    k.join().unwrap();
}
/// Charter decision 10: a killed thread waits for a rename's answer, and then dies.
fn committed() {
    let (w, call, never) = (World::new(), gate(Event(None)), gate(Event(None)));
    let t = go!([w, call, never] {
        assert_eq!(call.wait_committed(&mut top(), &w.me(0), ()), 7);
        assert_eq!(never.wait(&mut top(), &w.me(0), (), FOREVER), Err(Ended::Killed));
    });
    let k = go!([w] w.t[0].alert(KILL));
    call.with(&mut top(), |s, _| s.0 = Some(7));
    t.join().unwrap();
    k.join().unwrap();
}
/// A kernel lock that release hands to the next in line. Three threads.
fn mutex() {
    let (w, m) = (World::new(), gate(Tokens::<true>(1)));
    let data = Arc::new(Mem::new(0));
    let bump = |w: Arc<World>, m: G<Tokens<true>>, data: Arc<Mem<u32>>, i: usize| {
        m.wait_prompt(&mut top(), &w.me(i), 1);
        data.with(|d| unsafe { *d += 1 });
        m.with(&mut top(), |s, _| s.0 += 1);
    };
    let t = [1, 2].map(|i| go!([w, m, data] bump(w, m, data, i)));
    bump(w.clone(), m.clone(), data.clone(), 0);
    let _ = t.map(|t| t.join().unwrap());
    data.with(|d| assert_eq!(unsafe { *d }, 3));
}
/// The first in a FIFO queue wants two, gets tired, and leaves. The one behind it wants one.
fn fifo_quits() {
    let (w, g) = (World::new(), gate(Tokens::<true>(0)));
    let big = go!([w, g] g.wait(&mut top(), &w.me(0), 2, SOON));
    let small = go!([w, g] g.wait(&mut top(), &w.me(1), 1, FOREVER));
    g.with(&mut top(), |s, _| s.0 += 1);
    w.tick();
    assert_eq!(big.join().unwrap(), Err(Ended::TimedOut));
    assert_eq!(small.join().unwrap(), Ok(1));
}
/// The second waiter's take lets the first one go.
fn two_passes() {
    let (w, g) = (World::new(), gate(Pass { full: true, flag: false }));
    let t = [false, true].map(|reader| go!([w, g] g.wait(&mut top(), &w.me(reader as usize), reader, FOREVER)));
    g.with(&mut top(), |s, _| s.flag = true);
    let _ = t.map(|t| assert_eq!(t.join().unwrap(), Ok(())));
}
/// S2: one thread execs. One sibling sleeps in a pipe. Another exits, or ends the process.
fn exec(ends: bool) {
    let (w, pipe) = (World::new(), gate(Event(None)));
    let m = gate(Members { count: 3, ending: false });
    let leave = |m: &G<Members>| m.with(&mut top(), |m, _| m.count -= 1);
    let sleeper = go!([w, pipe, m] {
        assert_eq!(pipe.wait(&mut top(), &w.me(1), (), FOREVER), Err(Ended::Killed));
        leave(&m)
    });
    let other = go!([w, m] {
        if ends {
            m.with(&mut top(), |m, _| m.ending = true);
            w.t[0].alert(KILL);
            w.t[1].alert(KILL);
        }
        leave(&m)
    });
    w.t[1].alert(KILL);
    match m.wait(&mut top(), &w.me(0), (), FOREVER) {
        Ok(()) => assert!(!ends),
        Err(e) => assert!(ends && e == Ended::Killed),
    }
    sleeper.join().unwrap();
    other.join().unwrap();
}
/// The lock itself.
fn spinlock() {
    let (l, data) = (Arc::new(SpinLock::<Loom>::new()), Arc::new(Mem::new(0)));
    let bump = |l: &SpinLock<Loom>, d: &Mem<u32>| l.hold_with(|_| loom::thread::yield_now(), || d.with(|d| unsafe { *d += 1 }));
    let t = go!([l, data] bump(&l, &data));
    bump(&l, &data);
    t.join().unwrap();
    bump(&l, &data);
    data.with(|d| assert_eq!(unsafe { *d }, 3));
}

// ---- running them -------------------------------------------------------------------------------

/// Explore one scenario in this process. `None` is every interleaving. The first failure prints the
/// order of events and exits, because loom can't unwind out of a deadlock.
#[test]
#[ignore = "run by the others"]
fn child() {
    let Ok(what) = std::env::var("MODEL") else { return };
    let v: Vec<&str> = what.split(':').collect();
    let (f, bug, late) = (scenario(v[0]).1, v[1].parse().unwrap(), v[2] == "true");
    std::panic::set_hook(Box::new(|p| {
        let why = p.payload_as_str().unwrap_or("?").split(';').next().unwrap();
        println!("\nWHY {}", if why == "deadlock" { "a thread sleeps for ever" } else { why }.replace('\n', " "));
        LOG.with(|l| l.borrow().iter().for_each(|(who, what)| println!("  {who:?} {what}")));
        std::process::exit(9)
    }));
    let runs = Arc::new(Plain::new(0));
    let count = runs.clone();
    let mut b = loom::model::Builder::new();
    b.preemption_bound = v[3].parse().ok();
    b.max_branches = 5_000;
    b.check(move || {
        count.fetch_add(1, SeqCst);
        BUG.set(bug);
        LATE.set(late);
        LOG.with(|l| l.borrow_mut().clear());
        f()
    });
    println!("\nORDERS {}", runs.load(SeqCst));
}
/// The number of orders explored, or what went wrong.
fn explore(name: &str, bug: u8, late: bool, bound: Option<usize>) -> Result<String, String> {
    let bound = bound.map_or("all".into(), |b| b.to_string());
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "child", "--nocapture"])
        .env("MODEL", format!("{name}:{bug}:{late}:{bound}"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    match (out.status.success(), text.split_once("ORDERS "), text.split_once("WHY ")) {
        (true, Some((_, n)), _) => Ok(n.lines().next().unwrap().to_string()),
        (_, _, Some((_, why))) => Err(why.trim().to_string()),
        _ => panic!("{name}: the child broke\n{text}\n{}", String::from_utf8_lossy(&out.stderr)),
    }
}

type Scenario = (&'static str, fn(), Option<usize>);
fn scenario(name: &str) -> Scenario {
    *SCENARIOS.iter().find(|s| s.0 == name).unwrap()
}
fn holds(name: &str, late: bool) {
    let start = std::time::Instant::now();
    let full = std::env::var("MODEL_FULL").is_ok();
    let bound = if full { None } else { scenario(name).2 };
    match explore(name, 0, late, bound) {
        Ok(n) => println!("RESULT {name:<24} late={late:<5} {n:>10} orders, forced switches {bound:?}, {:.1?}", start.elapsed()),
        Err(e) => panic!("{name} (late={late}): {e}"),
    }
}
macro_rules! scenarios { ($($name:ident = $f:expr, $bound:expr;)*) => {
    const SCENARIOS: &[Scenario] = &[$((stringify!($name), $f, $bound)),*];
    /// As designed: a granted thread is queued while the gate is locked.
    mod designed { $(#[test] fn $name() { super::holds(stringify!($name), false) })* }
    /// Queued after the lock opens.
    mod late { $(#[test] fn $name() { super::holds(stringify!($name), true) })* }
} }
scenarios! {
    timeout = timeout, None;
    next_wait = next_wait, Some(5);
    kill = kill, Some(4);
    signal = signal, Some(4);
    stop_continue = || stop_then(false, false), Some(3);
    stop_kill = || stop_then(true, false), Some(3);
    stop_race = || stop_then(false, true), Some(3);
    wake_one = wake_one, None;
    wake_all = wake_all, Some(3);
    futex = || futex(FOREVER), None;
    futex_deadline = || futex(SOON), None;
    requeue_timed_out = requeue_timed_out, Some(4);
    requeue_deadline = requeue_deadline, Some(4);
    requeue_same_gate = requeue_same_gate, Some(4);
    any = any, None;
    any_kill = any_kill, Some(4);
    any_ready_and_signalled = any_ready_and_signalled, None;
    reply = reply, None;
    committed = committed, Some(4);
    mutex = mutex, None;
    fifo_quits = fifo_quits, Some(4);
    two_passes = two_passes, None;
    exec_exit = || exec(false), None;
    exec_exit_group = || exec(true), Some(3);
    spinlock = spinlock, None;
}

/// Each planted bug, and the scenarios that must catch it.
macro_rules! planted { ($($name:ident = $bug:expr, [$($in_:ident),+];)*) => {
    mod planted { $(#[test] fn $name() { super::caught(stringify!($name), $bug, &[$(stringify!($in_)),+]) })* }
} }
fn caught(name: &str, bug: u8, scenarios: &[&str]) {
    for s in scenarios {
        // The fewest forced switches that show it give the shortest story.
        let late = bug == bug::BATCH_READS_LATE; // it can't matter while the gate is still locked
        let found = (0..=4).find_map(|k| explore(s, bug, late, Some(k)).err().map(|e| (k, e)));
        let Some((k, why)) = found else { panic!("SURVIVED: {name} in {s}") };
        println!("CAUGHT {name:<24} by {s:<24} with {k} forced switches: {why}");
    }
}
planted! {
    take_before_claim = super::bug::TAKE_BEFORE_CLAIM, [timeout, kill];
    grant_outside_lock = super::bug::GRANT_OUTSIDE_LOCK, [wake_one];
    timeout_always_wins = super::bug::TIMEOUT_ALWAYS_WINS, [timeout];
    requeue_moves_claimed = super::bug::REQUEUE_MOVES_CLAIMED, [requeue_timed_out];
    arm_checks_first = super::bug::ARM_CHECKS_FIRST, [kill];
    post_ignores_arming = super::bug::POST_IGNORES_ARMING, [kill, signal];
    post_relaxed = super::bug::POST_RELAXED, [kill, signal];
    park_relaxed = super::bug::PARK_RELAXED, [wake_one, timeout, kill];
    claim_relaxed = super::bug::CLAIM_RELAXED, [wake_one];
    park_stores = super::bug::PARK_STORES, [wake_one, timeout, kill];
    check_then_enrol = super::bug::CHECK_THEN_ENROL, [wake_one, futex];
    timer_claims_late = super::bug::TIMER_CLAIMS_LATE, [next_wait];
    leave_without_law = super::bug::LEAVE_WITHOUT_LAW, [fifo_quits];
    count_lost = super::bug::COUNT_LOST, [futex_deadline, timeout];
    committed_takes_kill = super::bug::COMMITTED_TAKES_KILL, [committed];
    stale_home = super::bug::STALE_HOME, [requeue_deadline];
    any_stays = super::bug::ANY_STAYS, [any];
    one_pass = super::bug::ONE_PASS, [two_passes];
    unlock_relaxed = super::bug::UNLOCK_RELAXED, [spinlock];
    barge = super::bug::BARGE, [fifo_quits];
    any_refused_blind = super::bug::ANY_REFUSED_BLIND, [any_ready_and_signalled];
    batch_reads_late = super::bug::BATCH_READS_LATE, [wake_all];
    locks_one_gate_twice = super::bug::LOCKS_ONE_GATE_TWICE, [requeue_same_gate];
    look_then_clear = super::LOOK_THEN_CLEAR, [signal];
}
