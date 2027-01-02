//! A machine for the model. Each loom thread is a CPU with one kernel thread on it: when that sleeps,
//! its CPU is idle.
//!
//! `carrick-kernel` compiles this file too, for its own model. So whatever is this crate's comes through `super`.
use super::{a_pause_does_nothing, a_pause_wants_a_step, lock_comes_first, queues, sync::*};
use carrick_wire::{CpuId, Stumble};
use loom::{
    cell::UnsafeCell,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, fence},
    },
    thread::{Thread, current, give_way, park, yield_now},
};
use std::{
    alloc::{Layout, dealloc},
    boxed::Box,
    cell::{Cell, OnceCell, RefCell},
    marker::PhantomData,
    mem::ManuallyDrop,
    ops::Deref,
    ptr::NonNull,
    sync::{
        Arc,
        atomic::{Ordering, Ordering::*},
    },
    vec::Vec,
};

/// `SHIPS`: the locks are as the kernel has them. An object has one of its own, and so has a node. All other spinlocks are one
/// lock. Otherwise each spinlock is a lock of its own, and that allows every order that the other mode allows.
pub struct Loom<const SHIPS: bool>;

// Loom runs all its threads on one, so these belong to the whole machine.
std::thread_local! {
    /// Objects that exist.
    static LIVE: Cell<isize> = const { Cell::new(0) };
    /// What the CPUs that have stopped had enrolled.
    static ENROLLED: Cell<isize> = const { Cell::new(0) };
    /// Memory whose value is gone. It stays until the next run, so that using it can be told from
    /// using what came after it.
    static GRAVES: RefCell<Vec<(*mut u8, Layout)>> = const { RefCell::new(Vec::new()) };
    /// This run's clocks, one for each of two CPUs.
    static CLOCKS: Cell<*const ()> = const { Cell::new(std::ptr::null()) };
    /// How often a sleeping lock tries before it queues.
    static TRIES: Cell<u32> = const { Cell::new(0) };
    /// How many times `Platform::fast_path_check` has been called in this run.
    static PAUSES: Cell<u32> = const { Cell::new(0) };
    static FAST_CHECKS: Cell<u32> = const { Cell::new(0) };
    /// Whether the next `Stumble::WaitOnce` check says yes (cleared after firing once).
    static WAIT_ONCE: Cell<bool> = const { Cell::new(false) };
    /// The scheduler of this order, if it has one. Only one thread may sleep there.
    static DESK: Cell<Option<Desk>> = const { Cell::new(None) };
    /// Optional Loom atomic flag set when `others_run` runs (for `Goes::Late` tests).
    #[cfg(carrick_planted)]
    static LATE_FLAG: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}
// These belong to one CPU.
loom::thread_local! {
    static LIST: DrainList = DrainList::new();
    static HELD: Cell<u32> = Cell::new(0);
    static CPU: Cell<usize> = Cell::new(0);
    static MANY_PAUSES: Cell<u32> = Cell::new(0);
}
/// What a scheduler hears of a thread that sleeps. A scenario without one has none, and then a CPU whose thread sleeps just stands still.
#[derive(Clone, Copy)]
pub struct Desk {
    /// Its thread is about to sleep, and the CPU has nobody else.
    pub sleeps: fn(),
    /// The thread that sleeps may run again. Whoever has woken it says so.
    pub is_queued: fn(),
    /// The thread goes on.
    pub comes: fn(),
}
loom::lazy_static! {
    static ref KERNEL: Mutex<()> = Mutex::new(());
}

pub struct Lock<const SHIPS: bool, L: Spin> {
    own: Mutex<()>,
    gone: Cell<bool>,
    level: PhantomData<fn() -> L>,
}
// SAFETY: loom runs one thread at a time.
unsafe impl<const SHIPS: bool, L: Spin> Sync for Lock<SHIPS, L> {}
impl<const SHIPS: bool, L: Spin> Lock<SHIPS, L> {
    fn lock(&self) -> &Mutex<()> {
        if Self::ONE { &KERNEL } else { &self.own }
    }
}
impl<const SHIPS: bool, L: Spin> RawLock for Lock<SHIPS, L> {
    const ONE: bool = SHIPS && !is_apart::<L>();
    fn new() -> Self {
        Lock {
            own: Mutex::new(()),
            gone: Cell::new(false),
            level: PhantomData,
        }
    }
    unsafe fn hold<R>(&self, f: impl FnOnce() -> R) -> R {
        let alive = || assert!(!self.gone.get(), "a lock was used after it went away");
        alive();
        let held = self.lock().lock().unwrap_or_else(|e| e.into_inner());
        alive(); // it may have gone while we waited
        HELD.with(|h| h.set(h.get() + 1));
        let r = f();
        HELD.with(|h| h.set(h.get() - 1));
        drop(held);
        r
    }
    fn has_a_line(&self) -> bool {
        unreachable!("a lock of loom has no line")
    }
}
impl<const SHIPS: bool, L: Spin> Drop for Lock<SHIPS, L> {
    fn drop(&mut self) {
        // Taking it shows loom that this can't change places with a `hold`.
        let _held = (HELD.with(|h| h.get()) == 0).then(|| self.lock().lock());
        self.gone.set(true)
    }
}
pub fn no_lock_is_held(what: &str) {
    assert_eq!(HELD.with(|h| h.get()), 0, "{what} with a lock held")
}

/// `saved` stands for the registers. Whoever queues the thread reads them. The flags are loom's,
/// because `queue` and `nudge` promise more than that somebody comes: he sees what we did before.
pub struct Seat {
    pub(super) saved: UnsafeCell<Option<Thread>>,
    pub(super) queued: AtomicBool,
    /// Another thread may run between the gate's lock opening and `queue`, and right after `queue`. By then this thread may
    /// have ended, and its seat with it.
    run_queue: Arc<AtomicUsize>,
    /// Each CPU, for this thread's sake. An interrupt that comes to another than the thread's helps nobody.
    interrupted: [AtomicBool; 2],
    on: OnCpu<Number>,
    thread: OnceCell<Thread>,
    /// The CPU that it runs on after its next sleep.
    pub moves_to: Cell<usize>,
}
// SAFETY: loom runs one thread at a time, and checks who uses `saved`.
unsafe impl Send for Seat {}
// SAFETY: as above.
unsafe impl Sync for Seat {}
impl Seat {
    pub fn new() -> Self {
        Seat {
            saved: UnsafeCell::new(None),
            queued: AtomicBool::new(false),
            run_queue: Arc::new(AtomicUsize::new(0)),
            interrupted: [(); 2].map(|_| AtomicBool::new(false)),
            on: OnCpu::new(Number(AtomicU32::new(0))),
            thread: OnceCell::new(),
            moves_to: Cell::new(0),
        }
    }
    /// Before anybody interrupts it, so that no interrupt gets lost.
    pub fn is_on(&self, thread: &Thread) {
        self.thread.set(thread.clone()).expect("once")
    }
    /// On that CPU. Its scheduler says so when the thread has another one than before.
    pub fn goes_on(&self, cpu: usize) {
        if CPU.with(|c| c.replace(cpu)) != cpu {
            self.on.moved_to(CpuId(cpu as u32))
        }
    }
    /// The program runs until something interrupts this CPU, or has done so since the last time.
    pub fn user_mode(&self) {
        while !self.interrupted[CPU.with(|c| c.get())].swap(false, SeqCst) {
            park()
        }
    }
}
/// In the story of an order: a thread has let go of its CPU, and waits until somebody lets it go on.
pub const SLEEPS: &str = "sleeps";
/// A number that several CPUs see.
struct Number(AtomicU32);
impl carrick_wire::Shared for Number {
    fn load(&self, o: Ordering) -> u32 {
        self.0.load(o)
    }
    fn store(&self, v: u32, o: Ordering) {
        self.0.store(v, o)
    }
    fn fetch_add(&self, v: u32, o: Ordering) -> u32 {
        self.0.fetch_add(v, o)
    }
    fn fetch_sub(&self, v: u32, o: Ordering) -> u32 {
        self.0.fetch_sub(v, o)
    }
    fn fence() {
        fence(SeqCst)
    }
}

pub struct Atom(AtomicU64);
impl AtomU64 for Atom {
    fn new(v: u64) -> Self {
        Atom(AtomicU64::new(v))
    }
    fn load(&self, o: Ordering) -> u64 {
        self.0.load(o)
    }
    fn store(&self, v: u64, o: Ordering) {
        self.0.store(v, o)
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
    fn cas(&self, old: u64, new: u64, ok: Ordering, err: Ordering) -> Result<u64, u64> {
        self.0.compare_exchange(old, new, ok, err)
    }
    fn fence(o: Ordering) {
        fence(o)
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
// SAFETY: loom checks who uses it.
unsafe impl<T: Send> Sync for Mem<T> {}
impl<T> Slot<T> for Mem<T> {
    fn new(v: T) -> Self {
        Mem(UnsafeCell::new(v))
    }
    fn with<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
        self.0.with_mut(f)
    }
    fn read<R>(&self, f: impl FnOnce(*const T) -> R) -> R {
        self.0.with(f)
    }
}

// SAFETY: loom checks it.
unsafe impl<const SHIPS: bool> Platform for Loom<SHIPS> {
    type U64 = Atom;
    type Ptr<T> = Ptr<T>;
    type Cell<T> = Mem<T>;
    type Lock<L: Spin> = Lock<SHIPS, L>;
    type Seat = Seat;
    /// So something may come between any two.
    const TIMES_IN_ONE_HOLD: usize = 1;
    fn fast_path_check() {
        FAST_CHECKS.set(FAST_CHECKS.get().wrapping_add(1));
    }
    fn fence(o: Ordering) {
        loom::sync::atomic::fence(o)
    }
    unsafe fn switch_away<H: MaySleep>(
        seat: &Seat,
        at: &mut At<'_, H>,
        wait: impl FnOnce() -> bool,
    ) {
        no_lock_is_held("a thread sleeps");
        // From here on it's the CPU, and not the thread.
        let rest = LIST.with(DrainList::takes_its_rest);
        drain_with(&mut at.lend());
        assert!(
            !LIST.with(DrainList::has_a_rest),
            "REST: something ends in parts, and no thread is behind it"
        );
        // SAFETY: loom checks it.
        seat.saved.with_mut(|s| unsafe { *s = Some(current()) });
        if wait() {
            carrick_model::note(SLEEPS);
            if let Some(desk) = DESK.get() {
                (desk.sleeps)()
            }
            while !seat.queued.swap(false, SeqCst) {
                park()
            }
            if let Some(desk) = DESK.get() {
                (desk.comes)()
            }
        }
        let cpu = seat.moves_to.get();
        seat.goes_on(cpu);
        LIST.with(|list| list.has_its_rest_again(rest))
    }
    unsafe fn queue(seat: *const Seat, _: &mut At<'_, Drain>) {
        no_lock_is_held("a thread is queued");
        // SAFETY: whoever is claimed or new doesn't run before `queued` below says that it may, so it can't have ended.
        let seat = unsafe { &*seat };
        let run_queue = seat.run_queue.clone();
        run_queue.fetch_add(1, AcqRel);
        // SAFETY: loom checks it.
        let thread = seat.saved.with(|s| unsafe { (*s).clone() });
        let thread = thread.expect("I5: queued before its registers were saved");
        if let Some(desk) = DESK.get() {
            (desk.is_queued)()
        }
        // From here on it may run, and save them again.
        assert!(!seat.queued.swap(true, queues()), "I5: queued twice");
        thread.unpark();
        // It may run, and wait again or end, before we go on.
        run_queue.fetch_add(1, AcqRel);
    }
    fn nudge(seat: &Seat) {
        let CpuId(cpu) = seat.on.to_interrupt();
        // Whoever takes the interrupt sees what we did before it. `Arch::wake` promises that.
        seat.interrupted[cpu as usize].swap(true, SeqCst);
        if let Some(t) = seat.thread.get() {
            t.unpark()
        }
    }
    unsafe fn drain_list<R>(f: impl FnOnce(&DrainList) -> R) -> R {
        LIST.with(f)
    }
    fn clock() -> &'static Timers<Self> {
        // SAFETY: this run's `World` is of our type, and lives until every thread has ended.
        let clocks = unsafe { &*CLOCKS.get().cast::<[Timers<Self>; 2]>() };
        &clocks[CPU.with(|c| c.get())]
    }
    fn time_was_set(_: &Timers<Self>, alarm: AlarmIs) {
        if alarm == AlarmIs::TooLate {
            note!("an earlier time")
        }
    }
    fn try_again(tries: u32) -> bool {
        note!("retries");
        yield_now();
        tries < TRIES.get()
    }
    fn stumbles(what: Stumble) -> bool {
        matches!(what, Stumble::WaitOnce) && WAIT_ONCE.replace(false)
    }
    fn pauses_in_a_wait(_: &mut At<'_, ChangeL>) {
        PAUSES.set(PAUSES.get().wrapping_add(1));
        MANY_PAUSES.with(|many| many.set(many.get() + 1));
        lets_others_go()
    }
    #[cfg(carrick_planted)]
    fn others_run<H: MaySleep>(_: &mut At<'_, H>) {
        note!("late");
        if let Some(flag) = LATE_FLAG.with(|f| f.borrow().clone()) {
            flag.store(true, Release);
        }
        lets_others_go()
    }
}
/// Others may go on here, and nobody has to: this thread waits for nobody. With a limit on forced switches, a switch here doesn't count.
///
/// `yield_now` is for whoever waits. It asks for a step of another thread first, if one can go on. So no other CPU would ever stand still while this one
/// goes from one part of its work to the next.
fn lets_others_go() {
    if a_pause_wants_a_step() {
        yield_now()
    } else if !a_pause_does_nothing() {
        give_way()
    }
}

// ---- each CPU -----------------------------------------------------------------------------------

pub fn top() -> At<'static, Top> {
    // SAFETY: the scenarios call it with nothing held.
    unsafe { At::enter() }
}
fn drain_with(at: &mut At<'_, Drain>) {
    LIST.with(|list| {
        list.run(at);
        assert!(
            list.is_empty(),
            "O7: a CPU went on with something left to do"
        );
    })
}
/// What a CPU does before it sleeps, waits for another, or enters user mode.
pub fn drain() {
    drain_with(&mut top().lend())
}
/// A CPU, for as long as `f` runs.
pub fn cpu<R>(f: impl FnOnce() -> R) -> R {
    let r = f();
    drain();
    ENROLLED.set(ENROLLED.get() + LIST.with(|l| l.enrolled()));
    r
}
/// Clones these, then runs the block on another CPU.
macro_rules! go {
    ([$($v:ident),*] $body:expr) => {{ $(let $v = $v.clone();)* loom::thread::spawn(move || cpu(|| $body)) }};
}
pub(super) use go;
/// From now on, this is the CPU with the second clock.
pub fn has_the_second_clock() {
    CPU.with(|cpu| cpu.set(1))
}
/// Waits for another CPU to stop.
pub fn join<T>(t: loom::thread::JoinHandle<T>) -> T {
    drain();
    t.join().unwrap()
}
pub fn set_tries(n: u32) {
    TRIES.set(n)
}
pub fn fast_checks() -> u32 {
    FAST_CHECKS.get()
}
/// How often this CPU alone lets others go on in the middle of a wait, or between two parts of an end, while `does` runs.
pub fn pauses_of(does: impl FnOnce()) -> u32 {
    let many = || MANY_PAUSES.with(Cell::get);
    let before = many();
    does();
    many() - before
}
/// So often a thread let others go on in the middle of its waits, whichever CPU it was on.
pub fn pauses() -> u32 {
    PAUSES.get()
}
/// From now on, in this order.
pub fn set_desk(desk: Option<Desk>) {
    DESK.set(desk)
}
pub fn set_wait_once() {
    WAIT_ONCE.set(true)
}
#[cfg(carrick_planted)]
pub fn set_late_flag(flag: Arc<AtomicBool>) {
    LATE_FLAG.with(|f| *f.borrow_mut() = Some(flag));
}

/// Before and after each run.
/// One order of a scenario, on a machine of its own.
pub fn whole(scenario: impl FnOnce()) {
    begin();
    scenario();
    finish()
}
fn begin() {
    // Loom shows whoever uses a lazy static all that its maker had done by then. So if the first CPU that wants the lock made it, the others
    // would see what that CPU had done without any lock, and no model would notice the race.
    if lock_comes_first() {
        let _: &Mutex<()> = &KERNEL;
    }
    for (at, layout) in GRAVES.take() {
        // SAFETY: a box's memory, whose value is gone.
        unsafe { dealloc(at, layout) }
    }
    LIVE.set(0);
    ENROLLED.set(0);
    TRIES.set(0);
    FAST_CHECKS.set(0);
    PAUSES.set(0);
    WAIT_ONCE.set(false);
    set_desk(None);
    #[cfg(carrick_planted)]
    LATE_FLAG.with(|f| *f.borrow_mut() = None);
}
fn finish() {
    cpu(|| ());
    assert_eq!(LIVE.get(), 0, "O2: objects were never let go");
    assert_eq!(
        ENROLLED.get(),
        0,
        "O8: the CPUs' counts of enrolled nodes are wrong"
    );
}
pub fn enrolled_here() -> isize {
    LIST.with(|l| l.enrolled())
}

// ---- threads and clocks -------------------------------------------------------------------------

/// Three threads that may wait, and a clock for each of two CPUs.
pub struct World<const SHIPS: bool> {
    pub word: [Word<Loom<SHIPS>>; 3],
    clocks: [Timers<Loom<SHIPS>>; 2],
}
impl<const SHIPS: bool> World<SHIPS> {
    pub fn new() -> Arc<Self> {
        let w = Arc::new(World {
            word: [(); 3].map(|_| Word::new(Seat::new())),
            clocks: [(); 2].map(|_| Gate::new(Clock::new(Ticks(0)))),
        });
        CLOCKS.set((&raw const w.clocks).cast());
        w
    }
    pub fn me(&self, i: usize) -> Current<'_, Loom<SHIPS>> {
        // SAFETY: each scenario gives each thread its own number.
        unsafe { Current::new(&self.word[i]) }
    }
    /// The first CPU's clock reaches 5. Only `clock_of_another_cpu` uses the second.
    pub fn tick(&self) {
        let _ = self.ticks(0, 5);
    }
    /// This clock shows `now`, and its CPU goes on until nobody is left who is due.
    pub fn ticks(&self, cpu: usize, now: u64) -> NextTime {
        loop {
            let next = self.clocks[cpu].tick(&mut top(), Ticks(now));
            if next != NextTime::ARest {
                return next;
            }
        }
    }
    pub fn clock(&self, cpu: usize) -> &Timers<Loom<SHIPS>> {
        &self.clocks[cpu]
    }
}

// ---- objects ------------------------------------------------------------------------------------

/// Its value goes when it is dropped, and its memory stays until the run is over.
pub struct Grave<T>(ManuallyDrop<Box<ManuallyDrop<T>>>);
impl<T> Grave<T> {
    pub fn new(v: T) -> Self {
        Grave(ManuallyDrop::new(Box::new(ManuallyDrop::new(v))))
    }
    /// It moves to another address. Every byte that it leaves behind is 1, so a lock there says that
    /// it has gone.
    pub fn moved(self) -> Self {
        let mut old = ManuallyDrop::new(self);
        // SAFETY: both are used once, and `begin` frees the memory.
        unsafe {
            let at: *mut ManuallyDrop<T> = Box::into_raw(ManuallyDrop::take(&mut old.0));
            #[expect(clippy::disallowed_methods, reason = "it is moved, not made of bytes")]
            let value = ManuallyDrop::into_inner(at.read());
            at.cast::<u8>().write_bytes(1, size_of::<T>());
            GRAVES.with(|g| g.borrow_mut().push((at.cast(), Layout::new::<T>())));
            Grave::new(value)
        }
    }
}
impl<T> Deref for Grave<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}
impl<T> Drop for Grave<T> {
    fn drop(&mut self) {
        // SAFETY: both are used once. The box's memory is freed by `begin`.
        unsafe {
            let value: &mut ManuallyDrop<T> = &mut self.0;
            ManuallyDrop::drop(value);
            let at = Box::into_raw(ManuallyDrop::take(&mut self.0));
            GRAVES.with(|g| g.borrow_mut().push((at.cast(), Layout::new::<T>())))
        }
    }
}

/// `carrick_mem::Ref`, as far as these need it: when the last one goes, the object is dropped at this
/// CPU's next drain point.
pub struct Ref<T: Send + Sync + 'static>(NonNull<Counted<T>>);
#[repr(C)]
pub struct Counted<T> {
    errand: Errand,
    count: AtomicUsize,
    value: ManuallyDrop<T>,
}
// SAFETY: as for `Arc`.
unsafe impl<T: Send + Sync> Send for Ref<T> {}
// SAFETY: as for `Arc`.
unsafe impl<T: Send + Sync> Sync for Ref<T> {}
impl<T: Send + Sync> Ref<T> {
    pub fn new(value: T) -> Self {
        LIVE.set(LIVE.get() + 1);
        let errand = Errand {
            next: Cell::new(None),
            run: Self::bury,
        };
        let count = AtomicUsize::new(1);
        let value = ManuallyDrop::new(value);
        Ref(NonNull::from(Box::leak(Box::new(Counted {
            errand,
            count,
            value,
        }))))
    }
    unsafe fn bury(errand: NonNull<Errand>, _: &mut At<'_, Drain>) {
        no_lock_is_held("an object goes away");
        // SAFETY: the last reference has gone.
        unsafe {
            let at = errand.cast::<Counted<T>>().as_ptr();
            ManuallyDrop::drop(&mut (*at).value);
            GRAVES.with(|g| {
                g.borrow_mut()
                    .push((at.cast(), Layout::new::<Counted<T>>()))
            });
        }
        LIVE.set(LIVE.get() - 1);
    }
}
impl<T: Send + Sync> Clone for Ref<T> {
    fn clone(&self) -> Self {
        // SAFETY: we hold a count.
        unsafe { self.0.as_ref() }.count.fetch_add(1, Relaxed);
        Ref(self.0)
    }
}
impl<T: Send + Sync> Deref for Ref<T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: we hold a count.
        unsafe { &(*self.0.as_ptr()).value }
    }
}
impl<T: Send + Sync> Drop for Ref<T> {
    fn drop(&mut self) {
        // SAFETY: we hold a count, until this line.
        if unsafe { self.0.as_ref() }.count.fetch_sub(1, AcqRel) == 1 {
            // SAFETY: that was the last.
            LIST.with(|l| unsafe { l.push(self.0.cast()) })
        }
    }
}
// SAFETY: the object lives at one address until the last count has gone.
unsafe impl<T: Send + Sync> Keep<T> for Ref<T> {
    fn into_raw(self) -> NonNull<T> {
        let me = ManuallyDrop::new(self);
        // SAFETY: a field of a live object.
        unsafe { NonNull::new_unchecked((&raw mut (*me.0.as_ptr()).value).cast()) }
    }
    unsafe fn from_raw(raw: NonNull<T>) -> Self {
        let field = std::mem::offset_of!(Counted<T>, value);
        // SAFETY: `into_raw` made it from a pointer to the whole object.
        Ref(unsafe { raw.byte_sub(field) }.cast())
    }
}

pub type G<T, const SHIPS: bool> = Arc<Grave<Gate<T, ObjectL, Loom<SHIPS>>>>;
pub fn gate<T: State, const SHIPS: bool>(t: T) -> G<T, SHIPS> {
    Arc::new(Grave::new(Gate::new(t)))
}
