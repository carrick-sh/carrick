//! Everything at once, on real threads: each OS thread is a CPU with one kernel thread on it.
use carrick_sync::*;
use std::{
    cell::{Cell, UnsafeCell},
    ops::Deref,
    pin::pin,
    ptr::NonNull,
    sync::{
        Arc, LazyLock,
        atomic::{
            AtomicBool, AtomicPtr, AtomicU64,
            Ordering::{AcqRel, Acquire, SeqCst},
        },
        mpsc::{RecvTimeoutError, channel},
    },
    thread,
    time::{Duration, Instant as HostTime},
};

// ---- the machine --------------------------------------------------------------------------------

/// `SHIPS`: every spinlock is the same lock.
pub struct Os<const SHIPS: bool>;
thread_local! {
    static LIST: DrainList = const { DrainList::new() };
    static HELD: Cell<u32> = const { Cell::new(0) };
    /// This storm's clocks, and the one that belongs to the CPU we are on.
    static CLOCKS: Cell<(*const (), usize)> = const { Cell::new((std::ptr::null(), 0)) };
}
fn no_lock_is_held(what: &str) {
    assert_eq!(HELD.get(), 0, "{what} with a lock held")
}

/// `SHIPS`: the locks are as the kernel has them. An object has one of its own, and all but these are one lock.
pub struct Lock<const SHIPS: bool, L: Spin>(
    SpinLock<Os<SHIPS>>,
    std::marker::PhantomData<fn() -> L>,
);
impl<const SHIPS: bool, L: Spin> RawLock for Lock<SHIPS, L> {
    const ONE: bool = SHIPS && !is_apart::<L>();
    fn new() -> Self {
        Lock(SpinLock::new(), std::marker::PhantomData)
    }
    unsafe fn hold<R>(&self, f: impl FnOnce() -> R) -> R {
        static KERNEL: LazyLock<SpinLock<Os<true>>> = LazyLock::new(SpinLock::new);
        // The host may stop a thread that holds the lock, so whoever spins lets it run.
        let relax = |n| match n {
            0..200 => std::hint::spin_loop(),
            _ => thread::yield_now(),
        };
        let f = || {
            HELD.set(HELD.get() + 1);
            let r = f();
            HELD.set(HELD.get() - 1);
            r
        };
        // SAFETY: the caller's.
        unsafe {
            if Self::ONE {
                KERNEL.hold_with(relax, f)
            } else {
                self.0.hold_with(relax, f)
            }
        }
    }
    fn has_a_line(&self) -> bool {
        unreachable!("nobody asks")
    }
}

/// `saved` stands for the registers. Whoever queues the thread reads them.
pub struct Seat {
    saved: UnsafeCell<Option<thread::Thread>>,
    queued: AtomicBool,
}
// SAFETY: `saved` is the thread's until it has parked, and then its waker's.
unsafe impl Sync for Seat {}
impl Seat {
    fn new() -> Self {
        Seat {
            saved: UnsafeCell::new(None),
            queued: AtomicBool::new(false),
        }
    }
}

// SAFETY: a lock is a real lock, a list belongs to one thread, and the clocks outlive the storm.
unsafe impl<const SHIPS: bool> Platform for Os<SHIPS> {
    type U64 = AtomicU64;
    type Ptr<T> = AtomicPtr<T>;
    type Cell<T> = UnsafeCell<T>;
    type Lock<L: Spin> = Lock<SHIPS, L>;
    type Seat = Seat;
    unsafe fn switch_away<H: MaySleep>(
        seat: &Seat,
        at: &mut At<'_, H>,
        park: impl FnOnce() -> bool,
    ) {
        no_lock_is_held("a thread sleeps");
        drain(at);
        // SAFETY: nobody queues us before `park` has said yes.
        unsafe { *seat.saved.get() = Some(thread::current()) };
        if park() {
            while !seat.queued.swap(false, Acquire) {
                thread::park()
            }
        }
        // It goes on, on another CPU.
        let (clocks, cpu) = CLOCKS.get();
        CLOCKS.set((clocks, 1 - cpu));
    }
    unsafe fn queue(seat: *const Seat, _: &mut At<'_, Drain>) {
        no_lock_is_held("a thread is queued");
        // SAFETY: the thread sleeps, and nobody else queues it.
        let thread = unsafe { (*(*seat).saved.get()).clone() };
        // SAFETY: the thread is there until this has let it run.
        let was = unsafe { &(*seat).queued }.swap(true, AcqRel);
        // From here on, the seat may be gone.
        assert!(!was, "I5: queued twice");
        thread
            .expect("I5: queued before its registers were saved")
            .unpark()
    }
    fn nudge(_: &Seat) {}
    unsafe fn drain_list<R>(f: impl FnOnce(&DrainList) -> R) -> R {
        LIST.with(f)
    }
    fn clock() -> &'static Timers<Self> {
        let (clocks, cpu) = CLOCKS.get();
        // SAFETY: `on_a_cpu` set it to clocks of this type, which outlive the thread.
        unsafe { &(*clocks.cast::<[Timers<Self>; 2]>())[cpu] }
    }
    /// Somebody ticks every clock all the time.
    fn time_was_set(_: &Timers<Self>, _: AlarmIs) {}
    fn pauses_in_a_wait(_: &mut At<'_, ChangeL>) {}
    fn try_again(tries: u32) -> bool {
        std::hint::spin_loop();
        tries < 50
    }
}
fn drain<H: MaySleep>(at: &mut At<'_, H>) {
    LIST.with(|l| {
        l.run(&mut at.lend());
        assert!(l.is_empty(), "O7: something was left to do")
    })
}

/// A counted object. Its last count frees it at once, wherever that is.
struct Shared<T>(Arc<T>);
impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Shared(self.0.clone())
    }
}
impl<T> Deref for Shared<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}
// SAFETY: an `Arc`'s value stays where it is until the last count has gone.
unsafe impl<T: Send + Sync> Keep<T> for Shared<T> {
    fn into_raw(self) -> NonNull<T> {
        // SAFETY: it is never null.
        unsafe { NonNull::new_unchecked(Arc::into_raw(self.0).cast_mut()) }
    }
    unsafe fn from_raw(raw: NonNull<T>) -> Self {
        // SAFETY: the caller's.
        Shared(unsafe { Arc::from_raw(raw.as_ptr()) })
    }
}

// ---- what they wait for -------------------------------------------------------------------------

/// How many, and which wait it was, for an object that needs to know.
type Some_ = (u32, u32);
struct Tokens<const FIFO: bool>(u32);
impl<const FIFO: bool> State for Tokens<FIFO> {
    type Shared = ();
    type Want = Some_;
    type Got = Some_;
    const NAME: &'static str = "tokens";
    const FIFO: bool = FIFO;
    fn ready(&self, _: &(), want: &Some_) -> bool {
        self.0 >= want.0
    }
    fn take(&mut self, _: &(), want: &Some_) -> Some_ {
        self.0 -= want.0;
        *want
    }
}
/// Two futex words that share a bucket. A wake is a budget for one lock hold.
#[derive(Default)]
struct Bucket {
    key: u8,
    budget: u32,
    woken: u32,
}
impl State for Bucket {
    type Shared = ();
    type Want = u8;
    type Got = ();
    const NAME: &'static str = "a futex";
    fn ready(&self, _: &(), key: &u8) -> bool {
        self.budget > 0 && self.key == *key
    }
    fn take(&mut self, _: &(), _: &u8) {
        self.budget -= 1;
        self.woken += 1
    }
    fn is_over(&self) -> bool {
        self.budget == 0
    }
}
struct Event(bool);
impl State for Event {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "a letter";
    fn ready(&self, _: &(), _: &()) -> bool {
        self.0
    }
    fn take(&mut self, _: &(), _: &()) {}
}

// ---- the objects --------------------------------------------------------------------------------

/// What an object keeps under a lock of its own. Nothing has to hold when that opens.
struct Own<T>(T);
impl<T> Law for Own<T> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}

/// Takes tokens for as long as it is on. Others turn it on and off meanwhile.
struct Taker<const SHIPS: bool> {
    world: &'static World<SHIPS>,
    node: Node<Tokens<false>, ObjectL, Os<SHIPS>>,
    /// Which wait it is in, and whether it is on.
    round: Locked<Own<(u32, bool)>, MembersL, Os<SHIPS>>,
}
impl<const SHIPS: bool> Taker<SHIPS> {
    fn wait<H: Level>(this: &Shared<Self>, round: &mut u32, at: &mut At<'_, H>) {
        *round += 1;
        this.world
            .tokens
            .enrol(at, this, |t: &Self| &t.node, (1, *round))
    }
    fn turn<H: Level>(this: &Shared<Self>, at: &mut At<'_, H>, to: bool) {
        this.round.with(at, |Own((round, on)), at| {
            if *on == to {
                return;
            }
            *on = to;
            if to {
                return Self::wait(this, round, at);
            }
            if let Some((n, _)) = this.world.tokens.withdraw(at, &this.node) {
                add(&this.world.n.took, n);
                add(&this.world.n.taken_back, 1)
            }
        })
    }
}
impl<const SHIPS: bool> Observer<Tokens<false>> for Taker<SHIPS> {
    type Ref = Shared<Self>;
    fn granted(this: &Shared<Self>, at: &mut At<'_, Drain>, (n, which): Some_) {
        no_lock_is_held("O5: `granted` runs");
        add(&this.world.n.took, n);
        add(&this.world.n.to_objects, 1);
        this.round.with(at, |Own((round, on)), at| {
            // Since the grant it may have been turned off, and on again. Then it waits already.
            if *on && *round == which {
                Self::wait(this, round, at)
            }
        })
    }
}
/// A timer that is set again whenever it fires. Others set it and cancel it meanwhile.
struct Alarm<const SHIPS: bool> {
    world: &'static World<SHIPS>,
    node: Node<Clock, TimerL, Os<SHIPS>>,
    /// The clock that it is on, and when it should fire.
    set: Locked<Own<Setting<SHIPS>>, MembersL, Os<SHIPS>>,
}
type Setting<const SHIPS: bool> = Option<(&'static Timers<Os<SHIPS>>, u64)>;
impl<const SHIPS: bool> Alarm<SHIPS> {
    fn change<H: Level>(
        this: &Shared<Self>,
        set: &mut Setting<SHIPS>,
        at: &mut At<'_, H>,
        to: Option<u64>,
    ) {
        if let Some((clock, _)) = set.take()
            && clock.withdraw(at, &this.node).is_some()
        {
            add(&this.world.n.cancelled_late, 1)
        }
        if let Some(when) = to {
            let clock = Os::<SHIPS>::clock();
            *set = Some((clock, when));
            clock.enrol_timer(at, this, |a: &Self| &a.node, Ticks(when))
        }
    }
    fn set<H: Level>(this: &Shared<Self>, at: &mut At<'_, H>, to: Option<u64>) {
        this.set
            .with(at, |Own(set), at| Self::change(this, set, at, to))
    }
}
impl<const SHIPS: bool> Timed for Alarm<SHIPS> {
    type P = Os<SHIPS>;
    type Ref = Shared<Self>;
    fn owed(&self) -> Option<&Owed<Self::P>> {
        None
    }
    fn time_is_over(this: &Shared<Self>, at: &mut At<'_, Drain>, Ticks(now): Ticks) {
        no_lock_is_held("O5: `granted` runs");
        this.set.with(at, |Own(set), at| {
            // It may have been set again since the grant. So it goes by the time, not by the call.
            if set.is_some_and(|(_, when)| now >= when) {
                add(&this.world.n.fired, 1);
                Self::change(this, set, at, Some(now + 2))
            }
        })
    }
}

/// Waits for one letter. Its gate goes away as soon as nobody needs it, and so does the reader.
struct Reader<const SHIPS: bool> {
    world: &'static World<SHIPS>,
    node: Node<Event, ObjectL, Os<SHIPS>>,
    read: AtomicBool,
    changed_its_mind: AtomicBool,
}
type Letter<const SHIPS: bool> = Arc<Gate<Event, ObjectL, Os<SHIPS>>>;
impl<const SHIPS: bool> Reader<SHIPS> {
    fn read(&self) {
        let was = self.read.swap(true, SeqCst);
        assert!(!was, "O1: a letter was read twice")
    }
    /// Waits for a new letter, then sometimes changes its mind.
    fn wait(world: &'static World<SHIPS>, at: &mut At<'_, Top>, rng: &mut Rng) {
        let letter: Letter<SHIPS> = Arc::new(Gate::new(Event(false)));
        let reader = Shared(Arc::new(Reader {
            world,
            node: Node::new(),
            read: AtomicBool::new(false),
            changed_its_mind: AtomicBool::new(false),
        }));
        add(&world.n.readers, 1);
        letter.enrol(at, &reader, |r: &Self| &r.node, ());
        world.post.lock().unwrap().push(letter.clone());
        if rng.below(2) == 0 {
            reader.changed_its_mind.store(true, SeqCst);
            let read = letter.withdraw(at, &reader.node).is_some();
            // Nobody waits for it now, so it may go. An errand may still be on another CPU's list.
            drop(letter);
            if read {
                reader.read()
            }
        }
    }
}
impl<const SHIPS: bool> Drop for Reader<SHIPS> {
    fn drop(&mut self) {
        let (read, changed) = (self.read.get_mut(), self.changed_its_mind.get_mut());
        assert!(*read || *changed, "O3: a letter was never read");
        add(&self.world.n.readers_gone, 1)
    }
}
impl<const SHIPS: bool> Observer<Event> for Reader<SHIPS> {
    type Ref = Shared<Self>;
    fn granted(this: &Shared<Self>, _: &mut At<'_, Drain>, _: ()) {
        no_lock_is_held("O5: `granted` runs");
        this.read()
    }
}

// ---- the storm ----------------------------------------------------------------------------------

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = (self.0.wrapping_mul(6364136223846793005)).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
    fn either(&mut self) -> bool {
        self.below(2) == 0
    }
}

macro_rules! counts { ($($(#[$doc:meta])* $name:ident,)*) => {
    /// How often each thing happened.
    #[derive(Default)]
    pub struct Counts { $($(#[$doc])* pub $name: AtomicU64,)* }
    impl Counts {
        pub fn all(&self) -> Vec<(&'static str, u64)> {
            vec![$((stringify!($name), self.$name.load(SeqCst))),*]
        }
    }
} }
counts! {
    waits,
    timed_out,
    told,
    /// Tokens.
    made, took,
    /// Futex waiters.
    woken, woke, moved, vetoed,
    /// Turns with a sleeping lock.
    locked, wrote, read,
    /// Threads that lived for one wait.
    short_lives,
    /// Grants that reached an object, and results that `withdraw` returned.
    to_objects, taken_back,
    fired, cancelled_late,
    readers, readers_gone,
}
fn add(n: &AtomicU64, by: u32) {
    n.fetch_add(by as u64, SeqCst);
}

const SLEEPERS: usize = 6;
const MOVERS: usize = 3;
const SIGNAL: Alert = Alert::new(1);

struct World<const SHIPS: bool> {
    n: Counts,
    words: [Word<Os<SHIPS>>; SLEEPERS],
    time: AtomicU64,
    clocks: [Timers<Os<SHIPS>>; 2],
    tokens: Gate<Tokens<false>, ObjectL, Os<SHIPS>>,
    in_line: Gate<Tokens<true>, ObjectL, Os<SHIPS>>,
    futex: [Gate<Bucket, ObjectL, Os<SHIPS>>; 2],
    outer: Locked<Own<()>, FamilyL, Os<SHIPS>>,
    mutex: Mutex<u64, NameL, Os<SHIPS>>,
    pair: RwMutex<[u64; 2], LayoutL, Os<SHIPS>>,
    post: std::sync::Mutex<Vec<Letter<SHIPS>>>,
    /// What each CPU had enrolled when it stopped.
    enrolled: std::sync::Mutex<isize>,
    done: AtomicU64,
}
impl<const SHIPS: bool> World<SHIPS> {
    fn new() -> Self {
        World {
            n: Counts::default(),
            words: [(); SLEEPERS].map(|_| Word::new(Seat::new())),
            time: AtomicU64::new(0),
            clocks: [(); 2].map(|_| Gate::new(Clock::new(Ticks(0)))),
            tokens: Gate::new(Tokens(0)),
            in_line: Gate::new(Tokens(0)),
            futex: [(); 2].map(|_| Gate::new(Bucket::default())),
            outer: Locked::new(Own(())),
            mutex: Mutex::new(0),
            pair: RwMutex::new([0, 0]),
            post: Default::default(),
            enrolled: Default::default(),
            done: AtomicU64::new(0),
        }
    }
    /// Runs `f` as a CPU's first thread, with nothing held.
    fn on_a_cpu<R>(&'static self, cpu: usize, f: impl FnOnce(&mut At<'_, Top>) -> R) -> R {
        CLOCKS.set(((&raw const self.clocks).cast(), cpu));
        // SAFETY: this OS thread runs nothing else.
        #[expect(clippy::disallowed_methods, reason = "here a stack begins")]
        let mut at = unsafe { At::enter() };
        let r = f(&mut at);
        drain(&mut at);
        *self.enrolled.lock().unwrap() += LIST.with(|l| l.enrolled());
        r
    }
    /// The hardware's time goes on, and then one CPU's clock hears of it.
    fn tick(&self, cpu: usize, at: &mut At<'_, Top>) {
        let now = self.time.fetch_add(1, SeqCst) + 1;
        let next = self.clocks[cpu].tick(at, Ticks(now));
        assert!(
            !matches!(next, NextTime::At(n) if n <= Ticks(now)),
            "a deadline was passed over"
        )
    }

    /// Waits for one thing after another, until it is killed.
    fn sleeper(&self, me: &Word<Os<SHIPS>>, rng: &mut Rng, at: &mut At<'_, Top>) {
        let n = &self.n;
        // SAFETY: only this thread uses this word.
        let cx = unsafe { Current::new(me) };
        loop {
            let now = self.time.load(SeqCst);
            let deadline = (rng.below(4) != 0).then(|| Ticks(now + rng.below(4)));
            let accept = match rng.either() {
                true => Alerts::NONE.with(SIGNAL),
                false => Alerts::NONE,
            };
            let until = Until { deadline, accept };
            let key = rng.below(2) as u8;
            add(&n.waits, 1);
            let r = match rng.below(9) {
                0 => self
                    .tokens
                    .wait(at, &cx, (1, 0), until)
                    .map(|g| add(&n.took, g.0)),
                1 | 2 => {
                    let want = (1 + rng.below(2) as u32, 0);
                    self.in_line
                        .wait(at, &cx, want, until)
                        .map(|g| add(&n.took, g.0))
                }
                3 | 4 => {
                    let stays = rng.below(4) != 0;
                    let veto = |_: &mut Bucket, _: &mut At<'_, _>| stays.then_some(()).ok_or(());
                    match self.futex[0].wait_unless(at, &cx, key, until, veto) {
                        Ok(r) => r.map(|()| add(&n.woke, 1)),
                        Err(()) => {
                            add(&n.vetoed, 1);
                            Ok(())
                        }
                    }
                }
                5 | 6 => {
                    let a = pin!(Watch::new(&self.tokens, &cx, (1, 0)));
                    let b = pin!(Watch::new(&self.futex[1], &cx, key));
                    let (a, b) = (a.as_ref(), b.as_ref());
                    wait_any(at, &cx, &[a, b], until).map(|i| {
                        let got = (a.got(), b.got());
                        match got {
                            (Some(g), None) if i == 0 => add(&n.took, g.0),
                            (None, Some(())) if i == 1 => add(&n.woke, 1),
                            _ => panic!("I3: the result isn't in the gate that won"),
                        }
                    })
                }
                7 => {
                    let turn = self.mutex.with(at, &cx, until, |v, _| *v += 1);
                    turn.map(|()| add(&n.locked, 1))
                }
                _ => {
                    self.locks(rng, &cx, at);
                    self.short_life(rng, at);
                    Ok(())
                }
            };
            match r {
                Ok(()) => {}
                Err(Ended::Killed(_)) => {
                    assert!(me.alive().is_err());
                    break;
                }
                Err(Ended::TimedOut) => {
                    let now = Ticks(self.time.load(SeqCst));
                    assert!(deadline.is_some_and(|d| now >= d), "I3: timed out early");
                    add(&n.timed_out, 1)
                }
                Err(Ended::Attention(a)) => {
                    assert!(
                        a.alerts().has(SIGNAL) && accept.has(SIGNAL),
                        "I3: not accepted"
                    );
                    assert!(me.take_attention().has(SIGNAL), "an alert was lost");
                    add(&n.told, 1)
                }
            }
        }
        self.done.fetch_add(1, SeqCst);
    }
    fn locks(&self, rng: &mut Rng, cx: &Current<'_, Os<SHIPS>>, at: &mut At<'_, Top>) {
        if rng.below(3) == 0 {
            self.pair.write(at, cx, |v, _| {
                v[0] += 1;
                v[1] += 1
            });
            add(&self.n.wrote, 1)
        } else {
            self.pair.read(at, cx, |v, _| assert_eq!(v[0], v[1]));
            add(&self.n.read, 1)
        }
    }
    /// A thread that waits once and ends. Its word goes with it.
    fn short_life(&self, rng: &mut Rng, at: &mut At<'_, Top>) {
        let word = Box::new(Word::new(Seat::new()));
        // SAFETY: as in `sleeper`.
        let cx = unsafe { Current::new(&word) };
        let until = Until {
            deadline: Some(Ticks(self.time.load(SeqCst) + rng.below(3))),
            accept: Alerts::NONE,
        };
        if let Ok((n, _)) = self.tokens.wait(at, &cx, (1, 0), until) {
            add(&self.n.took, n)
        }
        add(&self.n.short_lives, 1)
    }

    /// Does one thing to the others.
    fn mover(
        &'static self,
        (takers, alarms): (&[Shared<Taker<SHIPS>>], &[Shared<Alarm<SHIPS>>]),
        rng: &mut Rng,
        at: &mut At<'_, Top>,
    ) {
        let n = &self.n;
        let one_of = |rng: &mut Rng, of: usize| rng.below(of as u64) as usize;
        match rng.below(10) {
            // Tokens are scarce, so that most waits really sleep. Sometimes under another lock.
            0 | 1 => {
                let make = |t: &mut Tokens<false>| {
                    if t.0 < 2 {
                        t.0 += 1;
                        add(&n.made, 1)
                    }
                };
                match rng.either() {
                    true => self.tokens.with(at, |t, _| make(t)),
                    false => self
                        .outer
                        .with(at, |_, at| self.tokens.with(at, |t, _| make(t))),
                }
            }
            2 => self.in_line.with(at, |t, _| {
                if t.0 < 3 {
                    t.0 += 1;
                    add(&n.made, 1)
                }
            }),
            3 => {
                let to = &self.words[one_of(rng, SLEEPERS)];
                match rng.either() {
                    true => to.post(at, SIGNAL),
                    false => self.outer.with(at, |_, at| to.post(at, SIGNAL)),
                }
            }
            4 => self.tick(one_of(rng, 2), at),
            5 | 6 => {
                let (from, to) = (&self.futex[one_of(rng, 2)], &self.futex[one_of(rng, 2)]);
                let (key, budget) = (rng.below(2) as u8, rng.below(3) as u32);
                let moves = rng.below(3) as u32;
                let mut left = ToFind {
                    wakes: budget,
                    moves,
                };
                let woken = from.hold_two(to, at, u32::MAX, |both| {
                    *both.states().0 = Bucket {
                        key,
                        budget,
                        woken: 0,
                    };
                    let begins = Begins::AtTheFront;
                    let end = both.walk(Side::One, begins, &mut left, |_, k| {
                        if *k == key {
                            Meets::This(1 - key)
                        } else {
                            Meets::NotThis
                        }
                    });
                    assert_eq!(end, Walked::ToItsEnd);
                    let (bucket, _) = both.states();
                    bucket.budget = 0;
                    bucket.woken
                });
                add(&n.woken, woken);
                add(&n.moved, moves - left.moves)
            }
            7 => Taker::turn(&takers[one_of(rng, takers.len())], at, rng.below(3) != 0),
            8 => {
                let to = (rng.below(3) != 0).then(|| self.time.load(SeqCst) + rng.below(4));
                Alarm::set(&alarms[one_of(rng, alarms.len())], at, to)
            }
            _ => {
                Reader::wait(self, at, rng);
                self.open_letters(at)
            }
        }
        // It has gone back to user mode, or not yet.
        if rng.either() {
            drain(at)
        }
    }
    /// Except for one, which somebody else may open.
    fn open_letters(&self, at: &mut At<'_, Top>) {
        loop {
            let mut post = self.post.lock().unwrap();
            let Some(letter) = (post.len() > 1).then(|| post.remove(0)) else {
                return;
            };
            drop(post);
            letter.with(at, |e, _| e.0 = true)
        }
    }
}

/// Runs it for this long. Returns what happened, or what went wrong.
pub fn storm<const SHIPS: bool>(
    time: Duration,
    seed: u64,
) -> Result<Vec<(&'static str, u64)>, String> {
    let own = Box::into_raw(Box::new(World::new()));
    // SAFETY: it lives until the last line.
    let world: &'static World<SHIPS> = unsafe { &*own };
    let end = HostTime::now() + time;
    let takers: Vec<_> = (0..3)
        .map(|_| {
            Shared(Arc::new(Taker {
                world,
                node: Node::new(),
                round: Locked::new(Own((0, false))),
            }))
        })
        .collect();
    let alarms: Vec<_> = (0..2)
        .map(|_| {
            Shared(Arc::new(Alarm {
                world,
                node: Node::new(),
                set: Locked::new(Own(None)),
            }))
        })
        .collect();
    // Nobody sends anything. A thread that ends drops its sender, even if it panics, so a channel
    // without a sender says that all have ended.
    let (sleeping, sleepers) = channel::<()>();
    let mut threads = Vec::new();
    for (i, me) in world.words.iter().enumerate() {
        let (sleeping, mut rng) = (sleeping.clone(), Rng(seed + i as u64));
        threads.push(thread::spawn(move || {
            let _until_it_ends = sleeping;
            world.on_a_cpu(i % 2, |at| world.sleeper(me, &mut rng, at))
        }));
    }
    drop(sleeping);
    let (moving, moved) = channel::<()>();
    let movers: Vec<_> = (0..MOVERS)
        .map(|i| {
            let (takers, alarms, mut rng) =
                (takers.clone(), alarms.clone(), Rng(seed + 100 + i as u64));
            let moving = moving.clone();
            thread::spawn(move || {
                let _until_it_ends = moving;
                world.on_a_cpu(i % 2, |at| {
                    while HostTime::now() < end {
                        (0..64).for_each(|_| world.mover((&takers, &alarms), &mut rng, at))
                    }
                });
            })
        })
        .collect();
    drop(moving);
    let ended = |t: thread::JoinHandle<()>| t.join().map_err(|_| "a thread panicked".to_string());
    // Wait with a deadline so a deadlock (for instance opposite-order `hold_pair`) fails fast.
    if moved.recv_timeout(time + Duration::from_secs(20)) == Err(RecvTimeoutError::Timeout) {
        let finished = movers.iter().filter(|t| t.is_finished()).count();
        return Err(format!(
            "{finished} of {MOVERS} movers ended: the rest are stuck"
        ));
    }
    movers.into_iter().try_for_each(ended)?;

    // Nobody may be stuck. A kill ends every wait, and time goes on for whoever can't be killed.
    let left = world.on_a_cpu(0, |at| {
        world.words.iter().for_each(|w| w.kill(at));
        let limit = HostTime::now() + Duration::from_secs(20);
        while world.done.load(SeqCst) < SLEEPERS as u64 && HostTime::now() < limit {
            if threads.iter().any(|t| t.is_finished()) && world.done.load(SeqCst) == 0 {
                break; // it panicked
            }
            (0..2).for_each(|cpu| world.tick(cpu, at));
            drain(at);
            // The next tick is due in 1 ms, unless nobody needs it any more.
            if sleepers.recv_timeout(Duration::from_millis(1)) != Err(RecvTimeoutError::Timeout) {
                break;
            }
        }
        takers.iter().for_each(|t| Taker::turn(t, at, false));
        alarms.iter().for_each(|a| Alarm::set(a, at, None));
        while let Some(letter) = { world.post.lock().unwrap().pop() } {
            letter.with(at, |e, _| e.0 = true)
        }
        // Nobody takes any more.
        world.tokens.with(at, |t, _| t.0) + world.in_line.with(at, |t, _| t.0)
    });
    let done = world.done.load(SeqCst);
    if done < SLEEPERS as u64 {
        return Err(format!(
            "{done} of {SLEEPERS} threads ended: the rest are stuck, or have panicked"
        ));
    }
    threads.into_iter().try_for_each(ended)?;

    let n = &world.n;
    let get = |n: &AtomicU64| n.load(SeqCst);
    for (what, is, should_be) in [
        ("I4: tokens", get(&n.took) + left as u64, get(&n.made)),
        ("I9: futex waiters", get(&n.woke), get(&n.woken)),
        ("O2: readers", get(&n.readers_gone), get(&n.readers)),
        (
            "O8: enrolled nodes",
            *world.enrolled.lock().unwrap() as u64,
            0,
        ),
    ] {
        if is != should_be {
            return Err(format!("{what}: {is}, and it should be {should_be}"));
        }
    }
    let all = n.all();
    drop((takers, alarms));
    // SAFETY: every thread and every object that could use it has gone.
    drop(unsafe { Box::from_raw(own) });
    Ok(all)
}
