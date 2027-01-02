//! A machine for the model: as many CPUs as loom has threads, one RAM for all of them, and a scheduler that only notes
//! who may run. The locks and all else that two CPUs share are `carrick-sync`'s, from `platform.rs`.
//!
//! The memory is `carrick-mem`'s own. No program has a page, but in the one scenario that says so: [`have_pages`].
use super::platform::{Loom, Seat, cpu, join, top};
use crate::{
    Add, CpuSet, Cx, Ground, HowOften, Kernel, Owners, Process, Requests, Scheduler, Switches,
    ThisCpu, Thread, ThreadId, Usage, Used, drain_here,
    process::{Got, Want},
    sched::Where,
    time::Times,
    trace::count,
};
use carrick_arch::*;
use carrick_mem::{Memory, Pocket, PocketSize, Ref, Sys};
use carrick_sync::{
    Alerts, Apart, At, ChangeL, Current, Drain, Keep, MembersL, SpinLock, WhichWork, Word,
};
use carrick_wire::{Atomics, Count, Reply, Request, Seed, SlotId, SlotTable, TraceRing, WallClock};
use loom::{
    sync::atomic::{AtomicBool as LoomBool, AtomicU32, AtomicU64 as LoomU64, fence},
    thread::{JoinHandle, current, park, spawn, yield_now},
};
use std::{
    any::Any,
    cell::{Cell, OnceCell, RefCell, UnsafeCell},
    collections::VecDeque,
    mem::{ManuallyDrop, MaybeUninit},
    num::NonZeroU64,
    ptr::{self, NonNull, null},
    sync::Arc,
    sync::atomic::{
        AtomicBool, AtomicUsize,
        Ordering::{Acquire, Relaxed, Release, SeqCst},
    },
    thread::LocalKey,
};

/// Zeros at first, and atomic or only used by one at a time.
#[repr(align(16384))]
struct Zeros<T>(UnsafeCell<MaybeUninit<T>>);
// SAFETY: loom runs one thread at a time.
unsafe impl<T> Sync for Zeros<T> {}
impl<T> Zeros<T> {
    const fn new() -> Self {
        Zeros(UnsafeCell::new(MaybeUninit::zeroed()))
    }
    fn at(&'static self) -> NonNull<u8> {
        NonNull::from(self).cast()
    }
    fn all(&'static self) -> &'static T
    where
        T: Atomics,
    {
        // SAFETY: zeros are a value of an `Atomics`.
        unsafe { self.at().cast().as_ref() }
    }
}

const CPUS: usize = 4;
const FRAMES: usize = 2048;
const STACKS: usize = 32;
static RAM: Zeros<[[u8; PAGE]; FRAMES]> = Zeros::new();
static STACK_ROOM: Zeros<[[u8; KernelStack::LEN]; STACKS]> = Zeros::new();
static RINGS: Zeros<[TraceRing; CPUS]> = Zeros::new();
static SLOTS: Zeros<SlotTable> = Zeros::new();
static OWNERS: Zeros<Owners> = Zeros::new();
static SEED: Zeros<Seed> = Zeros::new();
static WALL: Zeros<WallClock> = Zeros::new();
static HEADS: [CpuHead; CPUS] = [
    CpuHead::new(CpuId(0)),
    CpuHead::new(CpuId(1)),
    CpuHead::new(CpuId(2)),
    CpuHead::new(CpuId(3)),
];
/// Somebody has used the RAM below this frame.
static USED: AtomicUsize = AtomicUsize::new(0);
/// This order asks the host for something.
static HOST_USED: AtomicBool = AtomicBool::new(false);
/// In this order programs have memory of their own.
static HAVE_PAGES: AtomicBool = AtomicBool::new(false);

// Loom runs all its threads on one, so these belong to the whole machine.
std::thread_local! {
    /// This order's [`Home`]. What is in it is never dropped, because loom has forgotten its locks by then.
    static KEPT: RefCell<Option<Box<dyn Any>>> = const { RefCell::new(None) };
    static HOME: Cell<*const ()> = const { Cell::new(null()) };
    /// Wake lines for `Cpu::wake` and `idle_until_wake`, reset on each `start_with`.
    static WAKES: RefCell<Option<std::sync::Arc<WakeLines>>> = const { RefCell::new(None) };
    /// The frames of each stack that is mapped, by its place.
    static PAGES_OF: RefCell<[Option<[Frame; KernelStack::PAGES]>; STACKS]> = const { RefCell::new([None; STACKS]) };
    /// Each new thread's stack, by its seat.
    static STACK_OF: RefCell<Vec<(*const Seat, KernelStack)>> = const { RefCell::new(Vec::new()) };
    /// Threads that have started, the oldest first, and the CPU that has started each. Each is a count on a [`Thread`].
    static STARTED: RefCell<VecDeque<(usize, NonNull<()>)>> = const { RefCell::new(VecDeque::new()) };
    /// What every CPU's counter says. It goes on only when a scenario says so.
    static NOW: RefCell<Option<Arc<Time>>> = const { RefCell::new(None) };
    /// So much every process has used, and all of it was its program's own time.
    static WORKED: RefCell<Option<Arc<Time>>> = const { RefCell::new(None) };
}
/// **It's loom's own.** So loom tries the orders in which one CPU looks at the time before another one says that it's later. With a plain number, a
/// scenario never had anybody who looked too early, and loom didn't know.
///
/// It's `Relaxed`, as a clock orders nothing: whoever sees a later time hasn't therefore seen what the other CPU wrote before.
struct Time(LoomU64);
impl Time {
    fn of(which: &'static LocalKey<RefCell<Option<Arc<Time>>>>) -> Arc<Time> {
        which
            .with_borrow(|time| time.clone())
            .expect("`start` made it")
    }
    fn is_at_least(&self, Ticks(now): Ticks) {
        self.0.fetch_max(now, Relaxed);
    }
    fn reads(&self) -> Ticks {
        Ticks(self.0.load(Relaxed))
    }
}
/// It's so late at least, on every CPU. A second is one tick.
pub fn it_is(now: Ticks) {
    Time::of(&NOW).is_at_least(now)
}
/// So much every process has used at least, and this CPU has looked how much this one has. Whoever waited for that is granted. No CPU looks by itself
/// here: `bells.rs` has that.
pub fn has_worked<const SHIPS: bool>(process: &Process<Loom<SHIPS>>, used: Ticks) {
    Time::of(&WORKED).is_at_least(used);
    for of in [WhichWork::All, WhichWork::Program] {
        let _next = process.bells.gate(of).has_used(&mut top(), used);
    }
}
fn all_that_is_used() -> Usage {
    Usage {
        time: Used {
            program: Time::of(&WORKED).reads(),
            kernel: Ticks(0),
        },
        faults: HowOften(0),
        switches: Switches {
            slept: HowOften(0),
            gave_way: HowOften(0),
        },
    }
}
/// Simulated `CpuHead::pending` wake bit and thread handle per CPU for `Cpu::wake`.
struct WakeLines {
    /// These CPUs are in [`idle_until_wake`]. Not loom's: only a mistake asks.
    #[cfg(carrick_planted)]
    asleep: [AtomicBool; CPUS],
    pending: [LoomBool; CPUS],
    threads: [std::sync::OnceLock<loom::thread::Thread>; CPUS],
}
impl WakeLines {
    fn new() -> Self {
        WakeLines {
            #[cfg(carrick_planted)]
            asleep: [const { AtomicBool::new(false) }; CPUS],
            pending: [(); CPUS].map(|_| LoomBool::new(false)),
            threads: [(); CPUS].map(|_| std::sync::OnceLock::new()),
        }
    }
    fn wake(&self, cpu: usize) {
        let Some(flag) = self.pending.get(cpu) else {
            return;
        };
        flag.store(true, SeqCst);
        if let Some(t) = self.threads.get(cpu).and_then(std::sync::OnceLock::get) {
            t.unpark();
        }
    }
}
loom::thread_local! {
    static HERE: Cell<usize> = Cell::new(0);
    /// What this CPU's alarm is set to. It never rings by itself: [`the_alarm_rings`].
    static ALARM: Cell<Option<Ticks>> = Cell::new(None);
    /// It has rung, and this CPU hasn't seen to it.
    static HAS_RUNG: Cell<bool> = Cell::new(false);
    /// The thread that this CPU runs.
    static RUNS: Cell<Option<ThreadId>> = Cell::new(None);
    /// This CPU's thread, for whoever waits for memory. Null if the scenario doesn't say.
    static ME: Cell<*const ()> = Cell::new(null());
    static ON_COUNT: Cell<Option<fn(Count)>> = Cell::new(None);
    static ON_PAUSE: Cell<Option<fn()>> = Cell::new(None);
    static ON_CLAIM: Cell<Option<fn()>> = Cell::new(None);
    static ON_BEFORE_CLAIM: Cell<Option<fn()>> = Cell::new(None);
    static ON_BEFORE_POCKET_FILL: Cell<Option<fn()>> = Cell::new(None);
}

/// All that one order's machine has.
struct Home<S: Sys> {
    memory: Memory<S>,
    lock: SpinLock<S, Apart>,
    requests: Requests<S>,
    cpus: [UnsafeCell<MaybeUninit<ThisCpu<S>>>; CPUS],
    pocket: Cell<PocketSize>,
    kernel: OnceCell<&'static Kernel<S>>,
    /// In the terms of its personality.
    program: RefCell<Option<Box<dyn Any>>>,
    /// What was out before there was any program.
    before: Cell<[u64; 3]>,
    /// The other CPUs, until somebody waits for them.
    others: RefCell<Vec<JoinHandle<()>>>,
    /// How far the scenario has come, for whoever waits for that.
    step: AtomicU32,
    /// Preemption point between claiming an empty slot and writing its page-table entry.
    shared_touch_point: AtomicU32,
    first: loom::thread::Thread,
}
/// This order's, which is of the type that `S` says.
fn home<S: Sys>() -> &'static Home<S> {
    // SAFETY: `start` put it there, and it stays until the next order.
    unsafe { &*HOME.get().cast() }
}
pub fn kernel<const SHIPS: bool>() -> &'static Kernel<Loom<SHIPS>> {
    home().kernel.get().expect("`start` made it")
}

/// The launch starts this. A program is a function here, and a [`Launch`](crate::Launch) has only bytes.
pub fn starts_with<S: Sys>(program: impl Any) {
    let home = home::<S>();
    let before = home.program.replace(Some(Box::new(program)));
    if before.is_some() {
        let kernel = home.kernel.get().expect("`start` made it");
        assert_eq!(kernel.processes.live(), 0, "one launch after another")
    }
}
/// For the personality that the launch has asked.
pub fn first_program<S: Sys, P: Any + Copy>() -> P {
    let program = home::<S>().program.borrow();
    let program = program.as_ref().and_then(|it| it.downcast_ref());
    *program.expect("`starts_with` had one for this personality")
}

/// A machine for this order. Whoever calls this is its first CPU.
pub fn start<const SHIPS: bool>(kinds: Add<Loom<SHIPS>>) {
    start_with(FRAMES, kinds)
}
/// The same with so many frames of RAM.
pub fn start_with<const SHIPS: bool>(frames: usize, kinds: Add<Loom<SHIPS>>) {
    STACK_OF.take();
    PAGES_OF.set([None; STACKS]);
    STARTED.take();
    for time in [&NOW, &WORKED] {
        time.set(Some(Arc::new(Time(LoomU64::new(0)))))
    }
    HAVE_PAGES.store(false, Relaxed);
    // SAFETY: the last order is over, and nobody uses its RAM any more.
    unsafe { RAM.at().write_bytes(0, USED.swap(0, Relaxed) * PAGE) };
    if HOST_USED.swap(false, Relaxed) {
        // SAFETY: the last order is over, and nobody uses its slots or owners any more.
        unsafe {
            SLOTS.at().write_bytes(0, size_of::<SlotTable>());
            OWNERS.at().write_bytes(0, size_of::<Owners>());
        }
    }
    let new = new_home::<SHIPS>(frames);
    WAKES.with_borrow_mut(|w| *w = Some(std::sync::Arc::new(WakeLines::new())));
    HOME.set((&raw const **new).cast());
    KEPT.set(Some(new));
    sit_down::<SHIPS>(0);
    let sched = const {
        &Scheduler {
            seat: Seat::new,
            prepare,
            may_run: may_run::<SHIPS>,
            unused_stack,
            give_way: |_, _| unreachable!("nobody here has a turn to give"),
            cpus: |_| CpuSet::only(CpuId(0)),
            inherits: |_, _, _| (),
            allowed: |_, _| CpuSet::only(CpuId(0)),
            restrict: |_, _, _| unreachable!("nobody is moved here"),
            restrict_me: |_, _| unreachable!("nobody is moved here"),
            leaves: |_, _, _| unreachable!("nobody is moved here"),
            usage: |_, _| all_that_is_used(),
            usage_in_a_hold: |_, _| all_that_is_used(),
            usage_of: |_, _| unreachable!("nobody here asks for the time"),
            last_usage: |_, _| unreachable!("nobody here asks for the time"),
            // No CPU looks by itself here: `has_worked`.
            sets_goal: |_, _, _, _| (),
            usage_here: || unreachable!("nobody here asks for the time"),
            #[cfg(carrick_planted)]
            turns_for_nothing: |_, _| unreachable!("nobody here has a turn to give"),
            hurry: hurry::<SHIPS>,
            runs_here: || RUNS.with(Cell::get),
            // The idle check doesn't run here. If it did, it would stop for want of these.
            checks: None,
        }
    };
    let times = Times {
        hz: NonZeroU64::MIN,
        wall: WALL.all(),
    };
    let kernel = Kernel::new(&mut top(), kinds, sched, SEED.all(), times);
    let home = home::<Loom<SHIPS>>();
    let twice = home
        .kernel
        .set(kernel.expect("there is memory for the kernel"));
    assert!(twice.is_ok());
    home.before.set(out())
}
/// A thread of a model has 32 KiB for its stack, and most of that is the scenario's. So each part is written where it stays. As one value,
/// it would lie on that stack more than once first, because nobody optimises these tests.
#[inline(never)]
fn new_home<const SHIPS: bool>(frames: usize) -> Box<ManuallyDrop<Home<Loom<SHIPS>>>> {
    let mut new = Box::<ManuallyDrop<Home<Loom<SHIPS>>>>::new_uninit();
    let home = new.as_mut_ptr().cast::<Home<Loom<SHIPS>>>();
    // SAFETY: a `ManuallyDrop` is laid out as what is in it, and the place is ours. Each part is written once, and nothing reads one
    // before that. The last lines don't build if a part is missing there. The zeros of `OWNERS` are what `Owners` begins with, and it's
    // used once in this order. Frame 0 is nobody's.
    unsafe {
        let ram = Frame(1).start()..Frame(frames as u64).start();
        (&raw mut (*home).memory).write(Memory::new(ram, Gpa(0)..Gpa(0)));
        (&raw mut (*home).lock).write(SpinLock::new());
        let requests = Requests::new(SLOTS.all(), OWNERS.at().cast().as_ref());
        (&raw mut (*home).requests).write(requests);
        for cpu in 0..CPUS {
            let empty = UnsafeCell::new(MaybeUninit::uninit());
            (&raw mut (*home).cpus[cpu]).write(empty);
        }
        (&raw mut (*home).pocket).write(Cell::new(PocketSize::NONE));
        (&raw mut (*home).kernel).write(OnceCell::new());
        (&raw mut (*home).program).write(RefCell::new(None));
        (&raw mut (*home).before).write(Cell::new([0; 3]));
        (&raw mut (*home).others).write(RefCell::new(Vec::new()));
        (&raw mut (*home).step).write(AtomicU32::new(0));
        (&raw mut (*home).shared_touch_point).write(AtomicU32::new(0));
        (&raw mut (*home).first).write(current());
        let Home {
            memory: _,
            lock: _,
            requests: _,
            cpus: _,
            pocket: _,
            kernel: _,
            program: _,
            before: _,
            others: _,
            step: _,
            shared_touch_point: _,
            first: _,
        } = &*home;
        new.assume_init()
    }
}
/// This CPU has a record from now on.
fn sit_down<const SHIPS: bool>(cpu: usize) {
    HERE.with(|here| here.set(cpu));
    let home = home::<Loom<SHIPS>>();
    let ground = Ground {
        memory: &home.memory,
        lock: &home.lock,
        requests: &home.requests,
        rings: RINGS.at().cast(),
        pocket: PocketSize::NONE, // `Loom::pocket_size` says it, because a scenario begins without one
    };
    let place = NonNull::new(home.cpus[cpu].get().cast()).expect("it's a place");
    // SAFETY: this CPU's own, until the next order. A `Loom` isn't `Real`.
    unsafe {
        Cpu::cpu().set_space(null());
        ThisCpu::install(place, Ticks(0), ground)
    }
}
/// This CPU's thread is this one from now on. So it can wait for memory that is on its way back.
pub fn runs<const SHIPS: bool>(me: Current<'static, Loom<SHIPS>>) {
    ME.with(|this| this.set(ptr::from_ref(me.word()).cast()))
}
/// Called on this CPU whenever `Sys::count` runs.
pub fn on_count(f: Option<fn(Count)>) {
    ON_COUNT.with(|slot| slot.set(f))
}
/// Called on this CPU right after `Sys::pauses` drains.
pub fn on_pause(f: Option<fn()>) {
    ON_PAUSE.with(|slot| slot.set(f))
}
/// Called on this CPU right before claiming an empty slot on the shared-list touch path.
pub fn on_before_claim(f: Option<fn()>) {
    ON_BEFORE_CLAIM.with(|slot| slot.set(f))
}
/// Called on this CPU between claiming an empty slot and writing its page-table entry.
pub fn on_claim(f: Option<fn()>) {
    ON_CLAIM.with(|slot| slot.set(f))
}
/// From now on each CPU may keep so many pages for itself, and no piece of the heap.
pub fn enable_pockets<const SHIPS: bool>(pages: Pages) {
    sets_pockets::<SHIPS>(PocketSize {
        pages,
        ..PocketSize::NONE
    })
}
pub fn sets_pockets<const SHIPS: bool>(size: PocketSize) {
    home::<Loom<SHIPS>>().pocket.set(size)
}
/// Registers a hook called between releasing `HeapL` after a pocket refill and storing the tail.
pub fn on_before_pocket_fill(f: Option<fn()>) {
    ON_BEFORE_POCKET_FILL.with(|slot| slot.set(f))
}
/// Registers this CPU's loom thread for `Cpu::wake` and `idle_until_wake`.
pub fn register_wake() {
    let cpu = HERE.with(Cell::get);
    let wakes = WAKES.with_borrow(|w| w.clone()).expect("WAKES initialized");
    if let Some(slot) = wakes.threads.get(cpu) {
        let _ = slot.set(current());
    }
}
/// It's as late as this CPU's alarm is set to, and the alarm rings. It says when that is, or `None` if it isn't set.
pub fn the_alarm_rings() -> Option<Ticks> {
    let when = ALARM.with(Cell::take)?;
    it_is(when);
    HAS_RUNG.with(|rings| rings.set(true));
    Some(when)
}
/// The real [`ThisCpu::catch_up`] on this CPU.
pub fn catches_up<const SHIPS: bool>() {
    ThisCpu::<Loom<SHIPS>>::mine().catch_up(&mut top().lend(), Where::InTheKernel);
}
/// Parks this CPU until somebody wakes it (`Arch::idle`). The note of that stays, for [`catches_up`].
pub fn idle_until_wake() {
    let cpu = HERE.with(Cell::get);
    let wakes = WAKES.with_borrow(|w| w.clone()).expect("WAKES initialized");
    #[cfg(carrick_planted)]
    wakes.asleep[cpu].store(true, Relaxed);
    while !wakes.pending.get(cpu).is_some_and(|flag| flag.load(SeqCst)) {
        park();
    }
    #[cfg(carrick_planted)]
    wakes.asleep[cpu].store(false, Relaxed);
}
/// Sends a simulated `Arch::wake` to `cpu`.
pub fn wake_cpu(cpu: usize) {
    Cpu::wake(CpuId(cpu as u32));
}
/// The next CPU does this.
pub fn beside<const SHIPS: bool>(f: impl FnOnce() + 'static) {
    let others = &home::<Loom<SHIPS>>().others;
    let n = others.borrow().len() + 1;
    let other = spawn(move || {
        sit_down::<SHIPS>(n);
        cpu(f)
    });
    others.borrow_mut().push(other)
}
/// Waits until all of them have done it.
pub fn join_all<const SHIPS: bool>() {
    home::<Loom<SHIPS>>()
        .others
        .take()
        .into_iter()
        .for_each(join)
}
/// Waits only for the one that began last.
pub fn join_the_last<const SHIPS: bool>() {
    let last = home::<Loom<SHIPS>>().others.borrow_mut().pop();
    join(last.expect("somebody is beside"))
}
/// The scenario has come so far.
pub fn reach<const SHIPS: bool>(step: u32) {
    has_come_to::<Loom<SHIPS>>(step)
}
/// The same, for a personality. Whoever is late with an earlier step changes nothing.
pub fn has_come_to<S: Sys>(step: u32) {
    let home = home::<S>();
    home.step.fetch_max(step, Release);
    let others: Vec<_> = (home.others.borrow().iter())
        .map(|other| other.thread().clone())
        .collect();
    others.iter().for_each(|other| other.unpark());
    home.first.unpark()
}
/// This CPU does nothing before that.
pub fn wait_for<const SHIPS: bool>(step: u32) {
    waits_until::<Loom<SHIPS>>(step)
}
/// The same, for a personality.
pub fn waits_until<S: Sys>(step: u32) {
    while home::<S>().step.load(Acquire) < step {
        park()
    }
}

/// All threads that have started, and those that they start, run here to their end.
pub fn run_all<const SHIPS: bool>() {
    while let Some((_, next)) = STARTED.with_borrow_mut(VecDeque::pop_front) {
        run::<SHIPS>(next)
    }
}
/// Only the one that has started first.
pub fn run_the_first<const SHIPS: bool>() {
    let first = STARTED.with_borrow_mut(VecDeque::pop_front);
    run::<SHIPS>(first.expect("somebody has started").1)
}
/// The one that this CPU has started last gets a CPU of its own. Unlike [`run_the_last`], that is right beside others that start threads.
pub fn runs_beside<const SHIPS: bool>() {
    runs_beside_and::<SHIPS>(|| ())
}
/// The same, and that CPU does `then` once the thread is through.
pub fn runs_beside_and<const SHIPS: bool>(then: impl FnOnce() + 'static) {
    let here = HERE.with(Cell::get);
    let mine = STARTED.with_borrow_mut(|all| {
        let place = all.iter().rposition(|(cpu, _)| *cpu == here)?;
        all.remove(place)
    });
    let (_, mine) = mine.expect("this CPU has started one");
    beside::<SHIPS>(move || {
        run::<SHIPS>(mine);
        then()
    })
}
/// Only the one that has started last.
pub fn run_the_last<const SHIPS: bool>() {
    let last = STARTED.with_borrow_mut(VecDeque::pop_back);
    run::<SHIPS>(last.expect("somebody has started").1)
}
/// The one that starts next, as soon as whoever started it has let go of all locks. That CPU may still be in the middle of what it does.
pub fn run_the_next<const SHIPS: bool>() {
    let is_queued = |(_, thread): &(usize, NonNull<()>)| {
        // SAFETY: `may_run` left it there with its count, and only this CPU takes it away.
        let thread = unsafe { thread.cast::<Thread<Loom<SHIPS>>>().as_ref() };
        thread.seat().queued.load(Acquire)
    };
    while !STARTED.with_borrow(|all| all.back().is_some_and(is_queued)) {
        yield_now()
    }
    run_the_last::<SHIPS>()
}
fn run<const SHIPS: bool>(thread: NonNull<()>) {
    // SAFETY: `may_run` left it there, with its count.
    let thread: Ref<Thread<Loom<SHIPS>>> = unsafe { Ref::from_raw(thread.cast()) };
    let queued = thread.seat().queued.swap(false, SeqCst);
    assert!(queued, "a thread could run, and nobody has queued it");
    let before = RUNS.with(|runs| runs.replace(Some(thread.id())));
    Thread::live(&thread);
    RUNS.with(|runs| runs.set(before));
    let stack = unused_stack(thread.seat()).expect("it had one");
    let stacks = &home::<Loom<SHIPS>>().memory.stacks;
    stacks.give(&mut top().lend(), stack);
    drop(thread);
    drain_here::<Loom<SHIPS>>(&mut top().lend())
}
/// This order uses the host's slot table.
pub fn use_host() {
    HOST_USED.store(true, Relaxed)
}
/// Programs have pages in this order. No CPU runs them, so nobody but the kernel ever reads one.
pub fn have_pages() {
    HAVE_PAGES.store(true, Relaxed)
}
/// All requests that any CPU has put in its outbox since the last look.
pub fn take_requests() -> Vec<(usize, SlotId, Request)> {
    let table = SLOTS.all();
    let mut all = Vec::new();
    for cpu in 0..CPUS {
        while let Some(slot) = table.cpus[cpu].outbox.pop().expect("a slot") {
            let request = table.slots[slot.0 as usize].asked().expect("a request");
            all.push((cpu, slot, request));
        }
    }
    all
}
/// Answers one request, on the CPU that sent it.
pub fn reply(cpu: usize, slot: SlotId, answer: Reply) {
    let table = SLOTS.all();
    table.slots[slot.0 as usize].answer(answer);
    let _ = table.cpus[cpu].replies.push(slot);
}
/// Nobody is in this process's container. As a job asks, which waits for that.
pub fn is_empty<const SHIPS: bool>(process: &Process<Loom<SHIPS>>) -> bool {
    let census = &process.container().census;
    census.try_now(&mut top(), &()).is_some()
}
/// How it has ended, once its last thread has left.
pub fn has_closed<const SHIPS: bool>(process: &Process<Loom<SHIPS>>) -> Option<carrick_wire::End> {
    match process.members.try_now(&mut top(), &Want::Closed)? {
        Got::Closed(end) => Some(end),
        Got::Sole(_) | Got::Loaded(_) => panic!("it asked for the end"),
    }
}
/// Nobody has ended this thread.
pub fn goes_on<const SHIPS: bool>(thread: &Thread<Loom<SHIPS>>) -> bool {
    thread.word().alive().is_ok()
}
/// A thread on its way out does nothing before it's told to look. It never looks again, so the alert is gone.
pub fn waits_until_told<S: Sys>(thread: &Thread<S>) {
    while thread.word().take_attention() == Alerts::NONE {
        yield_now()
    }
}
/// Whether this thread has something to look for. It has not from now on.
pub fn takes_attention<const SHIPS: bool>(thread: &Thread<Loom<SHIPS>>) -> bool {
    thread.word().take_attention() != Alerts::NONE
}
/// If the process of whoever calls has to end, this thread knows.
pub fn has_been_told<S: Sys>(cx: &mut Cx<'_, S>) {
    let not_told = cx.process().not_told(&mut cx.at.lend());
    assert!(not_told.is_none(), "a process ends, and its thread goes on")
}
/// Every program has gone, and has given everything back.
pub fn nothing_is_left<const SHIPS: bool>() {
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    let kernel = kernel::<SHIPS>();
    assert_eq!(kernel.threads.live(), 0, "threads are left");
    assert_eq!(kernel.processes.live(), 0, "processes are left");
    assert_eq!(kernel.containers.live(), 0, "containers are left");
    assert_eq!(kernel.jobs.live(), 0, "jobs are left");
    assert_eq!(kernel.requests.streams.live(), 0, "streams are left");
    assert_eq!(kernel.channels.live(), 0, "channels are left");
    assert!(
        kernel.requests.all_are_back(&mut top().lend()),
        "slots or stream numbers are left"
    );
    let home = home::<Loom<SHIPS>>();
    assert_eq!(out(), home.before.get(), "what is out");
    // SAFETY: every other CPU has stopped.
    let check = unsafe { home.memory.check(&mut top().lend()) };
    assert_eq!(check, Ok(()), "what memory says");
}
std::thread_local! {
    /// Loom runs all its threads on one, so this is the whole machine's.
    static STEPS: Cell<u64> = const { Cell::new(0) };
}
/// How many steps through lists all CPUs have made in all orders until now.
pub fn steps() -> u64 {
    STEPS.get()
}
/// How many pieces of the heap, frames and stacks somebody has taken in this order. Some may be back.
pub fn taken() -> [u64; 3] {
    [Count::PieceOut, Count::FrameOut, Count::StackOut].map(all)
}
/// How many pieces of the heap, frames and stacks somebody has.
fn out() -> [u64; 3] {
    [
        all(Count::PieceOut).wrapping_sub(all(Count::PieceBack)),
        all(Count::FrameOut).wrapping_sub(all(Count::FrameBack)),
        all(Count::StackOut).wrapping_sub(all(Count::StackBack)),
    ]
}
/// How often that has happened in this order, on all CPUs together.
fn all(what: Count) -> u64 {
    let one = |cpu| {
        // SAFETY: inside `RINGS`, and all its uses are atomic.
        let ring = unsafe { RINGS.at().cast::<TraceRing>().add(cpu).as_ref() };
        ring.counts[what as usize].load(Relaxed)
    };
    (0..CPUS).map(one).sum()
}

fn prepare(seat: &Seat, stack: KernelStack) {
    STACK_OF.with_borrow_mut(|all| all.push((seat, stack)))
}
/// Whoever asks this has ended its thread, or drops the last count on it. A child can do that for its lender, on a CPU of its own. It
/// sees what the lender did last, because a [`Ref`] goes with [`Release`] and [`Acquire`]. But that count isn't loom's, so here a
/// fence says the same. `the_last_ref_sees_what_the_others_did` shows under Miri that the count itself does.
fn unused_stack(seat: &Seat) -> Option<KernelStack> {
    fence(SeqCst);
    STACK_OF.with_borrow_mut(|all| {
        let place = all.iter().position(|(of, _)| ptr::eq(*of, seat))?;
        Some(all.swap_remove(place).1)
    })
}
fn may_run<const SHIPS: bool>(thread: Ref<Thread<Loom<SHIPS>>>) {
    // Whoever queues it reads there which of loom's threads to wake. It gets a CPU of its own later, from `run`.
    // SAFETY: nobody has it yet, and loom checks that.
    (thread.seat().saved).with_mut(|saved| unsafe { *saved = Some(current()) });
    let thread = thread.into_raw().cast();
    let here = HERE.with(Cell::get);
    STARTED.with_borrow_mut(|all| all.push_back((here, thread)))
}
/// The order of the run queue is `sched.rs`'s own, and its tests have that.
fn hurry<const SHIPS: bool>(_: &Seat, _: &mut At<'_, MembersL>) {}

impl<const SHIPS: bool> Sys for Loom<SHIPS> {
    type A = Cpu;
    const TOLD_AT_ONCE: usize = 1;
    const LOOKS_AT_ONCE: u32 = 1;
    fn memory() -> &'static Memory<Self> {
        &home().memory
    }
    fn step() {
        STEPS.set(STEPS.get() + 1)
    }
    fn count(what: Count) {
        count::<Self>(what);
        if let Some(f) = ON_COUNT.with(Cell::get) {
            f(what);
        }
    }
    /// Drains this CPU's list, as `Real::pauses` does. Whoever is ready runs whenever Loom wants that.
    fn pauses(at: &mut At<'_, ChangeL>) {
        drain_here::<Self>(&mut at.lend());
        if let Some(f) = ON_PAUSE.with(Cell::get) {
            f();
        }
    }
    fn with_me<R>(f: impl FnOnce(&Current<'_, Self>) -> R) -> Option<R> {
        let me = ME.with(Cell::get).cast::<Word<Self>>();
        // SAFETY: `runs` got it from this CPU's thread, for ever, and of this order's type.
        let me = unsafe { Current::new(me.as_ref()?) };
        Some(f(&me))
    }
    fn before_claim() {
        home::<Self>()
            .shared_touch_point
            .fetch_add(1, loom::sync::atomic::Ordering::Relaxed);
        if let Some(f) = ON_BEFORE_CLAIM.with(Cell::get) {
            f()
        }
    }
    fn before_a_look() {
        // It changes nothing. A plain load would do, but loom would also try older values of it, and here they say nothing.
        home::<Self>()
            .shared_touch_point
            .fetch_add(0, loom::sync::atomic::Ordering::Relaxed);
    }
    fn between_claim_and_entry() {
        home::<Self>()
            .shared_touch_point
            .fetch_add(1, loom::sync::atomic::Ordering::Relaxed);
        if let Some(f) = ON_CLAIM.with(Cell::get) {
            f()
        }
    }
    #[cfg(carrick_planted)]
    fn sleeps(cpu: CpuId) -> bool {
        let wakes = WAKES.with_borrow(|w| w.clone()).expect("WAKES initialized");
        wakes.asleep[cpu.0 as usize].load(Relaxed)
    }
    fn with_pocket<R>(f: impl FnOnce(&mut Pocket<Self>) -> R) -> Option<R> {
        // SAFETY: only the current CPU ever borrows its own pocket, and `f` never sleeps.
        Some(f(unsafe { &mut *ThisCpu::<Self>::mine().pocket.get() }))
    }
    /// Of loom's own, so it tries what may come in between.
    fn take_pending() -> u32 {
        let wakes = WAKES.with_borrow(|w| w.clone()).expect("WAKES initialized");
        let woken: u32 = wakes.pending[HERE.with(Cell::get)]
            .swap(false, SeqCst)
            .into();
        match HAS_RUNG.with(|rings| rings.replace(false)) {
            true => woken | CpuHead::ALARM,
            false => woken,
        }
    }
    fn pocket_size() -> PocketSize {
        home::<Self>().pocket.get()
    }
    fn drains(at: &mut At<'_, Drain>) {
        drain_here::<Self>(at)
    }
    fn before_pocket_fill() {
        if let Some(f) = ON_BEFORE_POCKET_FILL.with(Cell::get) {
            f()
        }
    }
}

/// It knows no user address. Whoever enters user mode here is back at once, with a call.
pub struct Cpu;
#[derive(Clone)]
pub struct Regs;
impl UserRegs for Regs {
    fn start(_: UserVa, _: UserVa) -> Self {
        Regs
    }
    fn pc(&self) -> u64 {
        0
    }
    fn sp(&self) -> u64 {
        0
    }
    fn call_words(&self) -> (u64, [u64; 6]) {
        (0, [0; 6])
    }
    fn mark(&self) -> Mark {
        Mark::of(&[])
    }
}
/// The frame's number is behind [`Pte::BITS`], and what kind of entry it is in the lowest of those. No program here runs any code.
pub struct Pte;
impl Pte {
    const TABLE: u64 = 1;
    const READ: u64 = 2;
    const WRITE: u64 = 3;
    const BITS: u32 = 2;
}
impl PteFormat for Pte {
    fn encode(entry: Entry) -> u64 {
        let (frame, kind) = match entry {
            Entry::Absent => return 0,
            Entry::Table(frame) => (frame, Pte::TABLE),
            Entry::Page(frame, rights) if rights.write => (frame, Pte::WRITE),
            Entry::Page(frame, _) => (frame, Pte::READ),
        };
        assert!(HAVE_PAGES.load(Relaxed), "no program here has a page");
        frame.0 << Pte::BITS | kind
    }
    fn decode(raw: u64) -> Entry {
        let frame = Frame(raw >> Pte::BITS);
        let page = |write| {
            Entry::Page(
                frame,
                Rights {
                    write,
                    execute: false,
                },
            )
        };
        match raw & Pte::WRITE {
            _ if raw == 0 => Entry::Absent,
            Pte::TABLE => Entry::Table(frame),
            Pte::READ => page(false),
            Pte::WRITE => page(true),
            _ => panic!("nobody wrote {raw:#x} as a page-table entry"),
        }
    }
}
pub struct Nobody;
impl Flush for Nobody {
    fn wait(self) {}
}
const NOT_HERE: &str = "no program here has memory of its own";
// SAFETY: `HERE` says which CPU this is. `window` is in `RAM`, for ever.
unsafe impl Arch for Cpu {
    type Regs = Regs;
    type Extra = ();
    type Pte = Pte;
    type Root = ();
    type Flush = Nobody;
    fn enter_user(_: &mut Regs) -> Left {
        Left::without_a_fault(Trap::Syscall { imm: 0 })
    }
    fn save_extra(_: &mut ()) {}
    fn load_extra(_: &()) {}
    unsafe fn switch(_: *mut SavedSp, _: SavedSp) {
        unreachable!("each thread runs to its end")
    }
    fn prepare_stack(_: &mut KernelStack, _: extern "C" fn(usize) -> !, _: usize) -> SavedSp {
        unreachable!("no thread here runs on its stack")
    }
    const STACKS: usize = STACKS;
    unsafe fn map_stack(
        place: usize,
        pages: [Frame; KernelStack::PAGES],
        table: Frame,
    ) -> (KernelStack, Option<Frame>) {
        let before = PAGES_OF.with_borrow_mut(|all| all[place].replace(pages));
        assert!(
            before.is_none(),
            "there is a stack at place {place} already"
        );
        // SAFETY: nobody has had the place in this order.
        (
            unsafe { KernelStack::new(Self::stack_at(place)) },
            Some(table),
        )
    }
    unsafe fn unmap_stack(place: usize) -> [Frame; KernelStack::PAGES] {
        let pages = PAGES_OF.with_borrow_mut(|all| all[place].take());
        pages.expect("there is a stack")
    }
    /// No CPU here remembers anything.
    fn flush_stacks(_: &[usize]) -> Nobody {
        Nobody
    }
    fn stack_at(place: usize) -> NonNull<u8> {
        assert!(place < STACKS, "there is no place {place} for a stack");
        // SAFETY: inside `STACK_ROOM`.
        unsafe { STACK_ROOM.at().add(place * KernelStack::LEN) }
    }
    fn own_stack_use(_: CpuId) -> StackUse {
        unreachable!("the idle check doesn't run here")
    }
    unsafe fn new_root(_: Frame) {}
    unsafe fn activate((): &()) {}
    fn activate_kernel() {}
    fn publish_entries() {}
    fn may_write_now((): &(), _: UserVa) -> Told {
        Told::Nobody
    }
    fn flush((): &(), _: VaRange) -> Nobody {
        Nobody
    }
    fn store_halves(_: &[core::sync::atomic::AtomicU32; 2], _: u64) {
        unreachable!("no page with the time is mapped here")
    }
    fn publish_code(_: Frame) {
        unreachable!("{NOT_HERE}")
    }
    fn window(frame: Frame) -> NonNull<u8> {
        let number = usize::try_from(frame.0).expect("a frame's number");
        assert!(number < FRAMES, "there is no frame {number}");
        USED.fetch_max(number + 1, Relaxed);
        // SAFETY: inside `RAM`.
        unsafe { RAM.at().add(number * PAGE) }
    }
    /// This CPU has no entry for any page, so it refuses the first byte. The kernel then copies through the page's own frame.
    unsafe fn read_user(_: *mut u8, _: UserVa, len: usize) -> usize {
        len
    }
    unsafe fn write_user(_: UserVa, _: *const u8, len: usize) -> usize {
        len
    }
    unsafe fn write_user_bytes(_: UserVa, _: &[u8]) -> usize {
        unreachable!("{NOT_HERE}")
    }
    fn user_u32(_: UserVa, _: UserOp) -> Result<u32, Refused> {
        unreachable!("{NOT_HERE}")
    }
    fn cpu() -> &'static CpuHead {
        &HEADS[HERE.with(Cell::get)]
    }
    fn now() -> Ticks {
        Time::of(&NOW).reads()
    }
    fn alarm(when: Option<Ticks>) {
        ALARM.with(|alarm| alarm.set(when))
    }
    fn idle() {
        unreachable!("a CPU stops when it has nothing to do")
    }
    fn wake(cpu: CpuId) {
        let wakes = WAKES.with_borrow(|w| w.clone()).expect("WAKES initialized");
        wakes.wake(cpu.0 as usize);
    }
    fn doorbell() {
        assert!(HOST_USED.load(Relaxed), "nobody asks the host for anything")
    }
    fn halt(_: HaltCode) -> ! {
        unreachable!("the machine never stops")
    }
}
