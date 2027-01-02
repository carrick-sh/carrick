//! A machine with no scheduler: each CPU has one thread for its whole life, and when that sleeps, the
//! CPU is idle. `carrick-mem` is tested on it before there is a kernel: on a real CPU in a guest, and on a
//! fake one in a hosted test, where it is called [`Fake`](crate::fake_cpu::Fake).
#[cfg(not(target_os = "none"))]
pub use crate::fake_cpu::FakeCpu as Cpu;
use carrick_arch::{Arch, CpuId, Gpa, OwnerCount, Pages};
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub use carrick_cpu_arm64::Arm64 as Cpu;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub use carrick_cpu_x86::X86 as Cpu;
use carrick_mem::{Memory, STEPS_OF_A_LOOK, Sys};
#[cfg(not(target_os = "none"))]
use carrick_mem::{Pieces, PocketSize};
use carrick_sync::{
    AlarmIs, At, ChangeL, Clock, Current, Drain, DrainList, MaySleep, Platform, RawLock, Spin,
    SpinLock, Timers, Top, Word,
};
use carrick_wire::{Count, MAX_CPUS};
use core::{
    array,
    cell::UnsafeCell,
    hint::spin_loop,
    mem::MaybeUninit,
    ops::Range,
    ptr::{from_ref, null_mut},
    sync::atomic::{
        AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize,
        Ordering::{Acquire, Relaxed, Release, SeqCst},
    },
};

pub struct OneEach;
/// A place in the middle of something, where this machine can stop and let a test do something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// Where this is counted.
    Counts(Count),
    /// Somebody else has what this CPU wants. It looks again, or goes to sleep.
    HasToWait,
    /// The same, and it goes to sleep now. It is in its queue already. But who lets it go on from here may be so fast that nobody
    /// has to wake it, and then that one never comes to [`LetsGo`](Place::LetsGo).
    FallsAsleep,
    /// It sleeps. Whoever lets it go on has to wake it, and does come to [`LetsGo`](Place::LetsGo).
    Sleeps,
    /// This CPU has just opened a spinlock. It may still hold another one.
    Opens,
    /// It has just let somebody go on who slept. So that one has what it waited for, and this CPU holds no spinlock.
    LetsGo,
    /// In the middle of something long. It has nothing left to do for others, and holds no lock but the `change` of a space.
    Pauses,
    /// It has asked for a frame, and hears that there is none.
    #[cfg(not(target_os = "none"))]
    Refused,
    /// This CPU begins to copy to or from a program's memory by itself. Only a fake one says so.
    Copies,
    /// This CPU entered `Space::repair` under `LayoutLock::write`.
    ExclusiveTouch,
}
/// What a CPU does at a drain point. [`own_errands`] will do without a kernel.
pub type Errands = fn(&mut At<'_, Drain>);

/// See [`OneEach::before_it_left`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BeforeItLeft {
    /// So often it looked at its CPU's drain list.
    ///
    /// Bare: a count.
    pub looks: u64,
    /// So many entries of anything it went through.
    ///
    /// Bare: a count of steps.
    pub steps: u64,
}
/// What everybody does who has nothing to finish. One look as the last lock opens: is there anybody to queue? One for what it has let go. And
/// one, by a check, that nobody was woken and forgotten.
pub const NOTHING_TO_FINISH: BeforeItLeft = BeforeItLeft { looks: 3, steps: 0 };
struct Then {
    place: Place,
    /// A closure, and how to call it.
    what: *mut (),
    call: unsafe fn(*mut ()) -> bool,
}
struct OneCpu {
    /// Its thread's, once that has said so. Null until then.
    word: AtomicPtr<Word<OneEach>>,
    list: DrainList,
    /// What a test wants done on this CPU, and where. [`during`](OneEach::during) puts it here, and there may be one inside
    /// another.
    then: UnsafeCell<[Option<Then>; 2]>,
    clock: UnsafeCell<MaybeUninit<Timers<OneEach>>>,
    counts: [AtomicU64; Count::ALL],
    /// The spinlocks that it holds, by their addresses, and how many. What is behind those is old.
    holds: [AtomicUsize; DEEPEST],
    depth: AtomicUsize,
    /// Entries of maps that this CPU has looked at.
    steps: AtomicU64,
    /// The same for its looks at those who wait at a gate. They take their time in a hold, and are no steps to entries.
    steps_of_looks: AtomicU64,
    /// The most of them in one hold of a spinlock.
    longest_hold: AtomicU64,
    /// How many spinlocks this CPU has taken.
    taken: AtomicU64,
    /// How many times a page fault entered the exclusive `LayoutLock::write` repair path.
    exclusive_touches: AtomicU64,
    /// What `steps` was when it last opened one, and the most of them from one such moment to the next.
    opened: AtomicU64,
    longest_way: AtomicU64,
    /// What `steps` was at the end of its last pause, and the most of them from one pause to the next.
    paused: AtomicU64,
    longest_part: AtomicU64,
    /// How often it has looked at its drain list, and that when it last opened a spinlock.
    looks: AtomicU64,
    looks_then: AtomicU64,
    /// The last time that a thread left this CPU.
    left: [AtomicU64; 2],
    #[cfg(not(target_os = "none"))]
    pocket: UnsafeCell<carrick_mem::Pocket<OneEach>>,
}
/// More spinlocks than anybody holds at once. Each has a level of its own.
const DEEPEST: usize = 16;
/// This machine. There is one in a guest, and one in a process.
struct All {
    ready: AtomicBool,
    memory: UnsafeCell<MaybeUninit<Memory<OneEach>>>,
    drain: UnsafeCell<Errands>,
    cpus: [OneCpu; MAX_CPUS],
}
// SAFETY: CPU 0 writes `memory` and `drain` before `ready`. Each CPU's list, clock, pocket and `then` are its own.
unsafe impl Sync for All {}
static ALL: All = All {
    ready: AtomicBool::new(false),
    memory: UnsafeCell::new(MaybeUninit::uninit()),
    drain: UnsafeCell::new(own_errands),
    cpus: [const {
        OneCpu {
            word: AtomicPtr::new(null_mut()),
            list: DrainList::new(),
            then: UnsafeCell::new([None, None]),
            clock: UnsafeCell::new(MaybeUninit::uninit()),
            holds: [const { AtomicUsize::new(0) }; DEEPEST],
            depth: AtomicUsize::new(0),
            counts: [const { AtomicU64::new(0) }; Count::ALL],
            steps: AtomicU64::new(0),
            steps_of_looks: AtomicU64::new(0),
            longest_hold: AtomicU64::new(0),
            taken: AtomicU64::new(0),
            exclusive_touches: AtomicU64::new(0),
            opened: AtomicU64::new(0),
            longest_way: AtomicU64::new(0),
            paused: AtomicU64::new(0),
            longest_part: AtomicU64::new(0),
            looks: AtomicU64::new(0),
            looks_then: AtomicU64::new(0),
            left: [const { AtomicU64::new(0) }; 2],
            #[cfg(not(target_os = "none"))]
            pocket: UnsafeCell::new(carrick_mem::Pocket::empty()),
        }
    }; MAX_CPUS],
};
fn here() -> &'static OneCpu {
    &ALL.cpus[Cpu::cpu().id.0 as usize]
}
impl OneCpu {
    fn all_steps(&self) -> u64 {
        self.steps.load(Relaxed) + self.steps_of_looks.load(Relaxed)
    }
    /// It opens a spinlock, or somebody has a look at it in between.
    fn opens(&self) {
        let steps = self.all_steps();
        let before = self.opened.swap(steps, Relaxed);
        self.longest_way.fetch_max(steps - before, Relaxed);
        self.looks_then.store(self.looks.load(Relaxed), Relaxed)
    }
    /// It pauses, or somebody has a look at it in between.
    fn pauses(&self) {
        let steps = self.all_steps();
        let before = self.paused.swap(steps, Relaxed);
        self.longest_part.fetch_max(steps - before, Relaxed);
    }
    /// Its thread leaves it, and has done everything that comes before that.
    fn is_left(&self) {
        let [looks, steps] = &self.left;
        let since = |now: u64, then: &AtomicU64| now - then.load(Relaxed);
        let now = self.looks.load(Relaxed);
        looks.store(since(now, &self.looks_then), Relaxed);
        steps.store(since(self.all_steps(), &self.opened), Relaxed)
    }
}
impl OneEach {
    /// CPU 0 makes the memory. The others wait until it's there.
    ///
    /// # Safety
    /// Every CPU calls it once, before anything else, and holds nothing. `free` and `images` are as [`Memory::new`]
    /// wants them.
    pub unsafe fn enter<'x>(
        cpu: CpuId,
        free: Range<Gpa>,
        images: Range<Gpa>,
        drain: Errands,
    ) -> At<'x, Top> {
        // SAFETY: the clock is this CPU's, and CPU 0 is alone until `ready`.
        #[expect(clippy::disallowed_methods, reason = "here a stack begins")]
        unsafe {
            (*here().clock.get()).write(Timers::new(Clock::new(Cpu::now())));
            if cpu == CpuId(0) {
                *ALL.drain.get() = drain;
                (*ALL.memory.get()).write(Memory::new(free, images));
                ALL.ready.store(true, Release);
            }
            while !ALL.ready.load(Acquire) {
                spin_loop()
            }
            At::enter()
        }
    }
    /// This CPU's thread is this one from now on. So it can wait for memory that is on its way back.
    pub fn runs(me: &Current<'static, OneEach>) {
        here().word.store(from_ref(me.word()).cast_mut(), Relaxed)
    }
    /// Does `body`, and `then` in the middle of it: the first time that this CPU comes to `place`. `body` may do the same for
    /// another place.
    pub fn during<R>(place: Place, mut then: impl FnMut(), body: impl FnOnce() -> R) -> R {
        let first = || {
            then();
            true
        };
        OneEach::during_if(place, first, body)
    }
    /// The same, but `then` may say `false`: this wasn't the time that it wants. Then the next time is its turn again.
    pub fn during_if<F: FnMut() -> bool, R>(
        place: Place,
        mut then: F,
        body: impl FnOnce() -> R,
    ) -> R {
        /// # Safety
        /// `what` is an `F` that nobody else uses meanwhile.
        unsafe fn call<F: FnMut() -> bool>(what: *mut ()) -> bool {
            // SAFETY: the caller's.
            unsafe { (*what.cast::<F>())() }
        }
        /// Also when `body` panics. It has the number of its own.
        struct Over(usize);
        impl Drop for Over {
            fn drop(&mut self) {
                // SAFETY: only this CPU, and it's not in the middle of `here_is`.
                unsafe { (&mut *here().then.get())[self.0] = None }
            }
        }
        let then = Then {
            place,
            what: (&raw mut then).cast(),
            call: call::<F>,
        };
        let mine = {
            // SAFETY: only this CPU, and the reference ends here.
            let all = unsafe { &mut *here().then.get() };
            let mine = all.iter().position(Option::is_none);
            let mine = mine.expect("no more than one inside another");
            all[mine] = Some(then);
            mine
        };
        let _over = Over(mine);
        body()
    }
    /// This CPU has come to `place`.
    pub(crate) fn here_is(place: Place) {
        // SAFETY: only this CPU. And it's out of there before anything else runs.
        let all = here().then.get();
        // SAFETY: only this CPU. And it's out of there before anything else runs.
        let then = unsafe {
            let mut all = (*all).iter_mut().enumerate();
            all.find_map(|(n, then)| Some((n, then.take_if(|then| then.place == place)?)))
        };
        if let Some((mine, then)) = then {
            // SAFETY: `during_if` takes it away before the closure goes, and nobody else calls it.
            let done = unsafe { (then.call)(then.what) };
            if !done {
                // SAFETY: as above, and the closure is over. Its place is free: whatever began in there has ended too.
                unsafe { (&mut *all)[mine] = Some(then) }
            }
        }
    }
    /// Whether this CPU holds one of the locks on the machine's memory. Then it may not wait for another CPU, because that one may
    /// want some too.
    pub fn has_the_memory() -> bool {
        OneEach::holds_one_in(ALL.memory.get())
    }
    /// The same for any other thing that has a spinlock in it, and that both want. It's only asked where that is, so it need not
    /// be there any more.
    pub fn holds_one_in<T>(all: *const T) -> bool {
        let all = all.addr()..all.wrapping_add(1).addr();
        let holds = here().holds.iter().take(here().depth.load(Relaxed));
        holds
            .into_iter()
            .any(|lock| all.contains(&lock.load(Relaxed)))
    }
    /// How many steps `body` takes on this CPU, each to an entry of a list, a map or a page table.
    ///
    /// Bare: a count of steps.
    pub fn steps_of<R>(body: impl FnOnce() -> R) -> (R, u64) {
        let before = Self::steps();
        let done = body();
        (done, Self::steps() - before)
    }
    /// How many of them this CPU has taken so far, for whoever counts only some of those in a hold.
    ///
    /// Bare: a count of steps.
    pub fn steps() -> u64 {
        here().steps.load(Relaxed)
    }
    /// How long this CPU has held a spinlock at most while it did `body`: as many steps as it took, each to an entry of a
    /// [`Map`](carrick_mem::Map). Steps are the same on every machine, and time isn't.
    pub fn longest_hold<R>(body: impl FnOnce() -> R) -> (R, u64) {
        here().longest_hold.store(0, Relaxed);
        let done = body();
        (done, here().longest_hold.load(Relaxed))
    }
    /// The same from one spinlock that this CPU opens to the next, with what comes before the first and after the last. A sleeping lock
    /// has a spinlock for its turn, which opens as somebody takes it and as they let go of it. So whoever holds one, and takes no other
    /// lock meanwhile, has had it for no more steps than this.
    ///
    /// Bare: a count of steps.
    pub fn longest_way<R>(body: impl FnOnce() -> R) -> (R, u64) {
        let here = here();
        here.opened.store(here.all_steps(), Relaxed);
        here.longest_way.store(0, Relaxed);
        let done = body();
        here.opens();
        (done, here.longest_way.load(Relaxed))
    }
    /// The same from one pause to the next, with what comes before the first and after the last.
    ///
    /// Bare: a count of steps.
    pub fn longest_part<R>(body: impl FnOnce() -> R) -> (R, u64) {
        let here = here();
        here.paused.store(here.all_steps(), Relaxed);
        here.longest_part.store(0, Relaxed);
        let done = body();
        here.pauses();
        (done, here.longest_part.load(Relaxed))
    }
    /// What a thread did between its last spinlock and the moment when it left this CPU, the last time that one did.
    pub fn before_it_left() -> BeforeItLeft {
        let [looks, steps] = here().left.each_ref().map(|one| one.load(Relaxed));
        BeforeItLeft { looks, steps }
    }
    /// How many spinlocks this CPU takes while it does `body`, those inside another one too. At each of them another CPU may have to
    /// wait for this one.
    ///
    /// Bare: a count of holds.
    pub fn holds_of<R>(body: impl FnOnce() -> R) -> (R, u64) {
        let taken = || here().taken.load(Relaxed);
        let before = taken();
        let done = body();
        (done, taken() - before)
    }
    /// How many times the fault path entered `Space::repair` (exclusive `LayoutLock::write`) across all CPUs so far.
    ///
    /// Bare: a count of exclusive fault holds.
    pub fn exclusive_touches() -> u64 {
        ALL.cpus
            .iter()
            .map(|c| c.exclusive_touches.load(Relaxed))
            .sum()
    }
    /// Over all CPUs. Exact once they have finished.
    pub fn counts() -> [u64; Count::ALL] {
        let sum = |what: usize| {
            ALL.cpus
                .iter()
                .map(move |cpu| cpu.counts[what].load(Relaxed))
        };
        array::from_fn(|what| sum(what).sum())
    }
}

/// What this CPU still has to do for others.
pub fn own_errands(at: &mut At<'_, Drain>) {
    // SAFETY: an errand gets a token that can't sleep.
    unsafe { OneEach::drain_list(|list| list.run(at)) };
}
/// A drain point.
pub(crate) fn errands(at: &mut At<'_, Drain>) {
    // SAFETY: nobody writes it after `ready`.
    unsafe { (*ALL.drain.get())(at) }
}

/// See [`OneEach::brings`].
static AT_ONCE: AtomicUsize = AtomicUsize::new(1);
/// See [`OneEach::set_pocket_limit`].
#[cfg(not(target_os = "none"))]
static POCKET_LIMIT: AtomicUsize = AtomicUsize::new(0);
/// See [`OneEach::keeps`].
#[cfg(not(target_os = "none"))]
static PIECES_LIMIT: AtomicUsize = AtomicUsize::new(0);
impl OneEach {
    /// From now on, one fault may bring so many pages of an image.
    pub fn brings(pages: Pages) {
        AT_ONCE.store(pages.0, Relaxed)
    }
    /// Sets how many frames a CPU's pocket may refill on host tests. `0` leaves pockets disabled.
    #[cfg(not(target_os = "none"))]
    pub fn set_pocket_limit(pages: Pages) {
        POCKET_LIMIT.store(pages.0, Relaxed)
    }
    /// The same for pieces of the heap, of each size.
    #[cfg(not(target_os = "none"))]
    pub fn keeps(pieces: Pieces) {
        PIECES_LIMIT.store(pieces.0, Relaxed)
    }
}
impl Sys for OneEach {
    type A = Cpu;
    fn pages_at_once() -> Pages {
        Pages(AT_ONCE.load(Relaxed))
    }
    fn memory() -> &'static Memory<OneEach> {
        // SAFETY: `enter` returned, so it's there for ever.
        unsafe { (*ALL.memory.get()).assume_init_ref() }
    }
    fn count(what: Count) {
        here().counts[what as usize].fetch_add(1, Relaxed);
        OneEach::here_is(Place::Counts(what))
    }
    fn fewer_owners() -> Option<OwnerCount> {
        Cpu::fewer_owners()
    }
    /// Each CPU has one thread, so nobody waits for it.
    fn pauses(at: &mut At<'_, ChangeL>) {
        errands(&mut at.lend());
        here().pauses();
        OneEach::here_is(Place::Pauses)
    }
    fn with_me<R>(f: impl FnOnce(&Current<'_, OneEach>) -> R) -> Option<R> {
        // SAFETY: `runs` got it from this CPU's thread, for ever.
        let word: &'static _ = unsafe { here().word.load(Relaxed).as_ref()? };
        // SAFETY: the same thread is running.
        Some(f(&unsafe { Current::new(word) }))
    }
    #[cfg(not(target_os = "none"))]
    fn may_allocate() -> bool {
        let may = crate::fake_cpu::may_allocate();
        if !may {
            OneEach::here_is(Place::Refused)
        }
        may
    }
    fn step() {
        // Nobody else writes it. An atomic addition would take longer than what it counts.
        let steps = &here().steps;
        steps.store(steps.load(Relaxed) + 1, Relaxed)
    }
    fn exclusive_touch() {
        let touches = &here().exclusive_touches;
        touches.store(touches.load(Relaxed) + 1, Relaxed);
        OneEach::here_is(Place::ExclusiveTouch);
    }
    #[cfg(not(target_os = "none"))]
    fn with_pocket<R>(f: impl FnOnce(&mut carrick_mem::Pocket<OneEach>) -> R) -> Option<R> {
        if Self::pocket_size() == PocketSize::NONE {
            return None;
        }
        // SAFETY: each CPU owns its own pocket, and `f` never sleeps or switches CPUs.
        Some(f(unsafe { &mut *here().pocket.get() }))
    }
    #[cfg(not(target_os = "none"))]
    fn pocket_size() -> PocketSize {
        PocketSize {
            pages: Pages(POCKET_LIMIT.load(Relaxed)),
            pieces: Pieces(PIECES_LIMIT.load(Relaxed)),
        }
    }
    fn drains(at: &mut At<'_, Drain>) {
        errands(at)
    }
}
// SAFETY: each lock is a real spinlock, and a thread never leaves its CPU.
unsafe impl Platform for OneEach {
    type U64 = AtomicU64;
    type Ptr<T> = AtomicPtr<T>;
    type Cell<T> = UnsafeCell<T>;
    type Lock<L: Spin> = OwnLock;
    type Seat = OwnSeat;
    unsafe fn switch_away<H: MaySleep>(
        seat: &OwnSeat,
        at: &mut At<'_, H>,
        park: impl FnOnce() -> bool,
    ) {
        here().is_left();
        OneEach::here_is(Place::HasToWait);
        OneEach::here_is(Place::FallsAsleep);
        errands(&mut at.lend());
        seat.cpu.store(Cpu::cpu().id.0, Relaxed);
        if park() {
            OneEach::here_is(Place::Sleeps);
            while !seat.queued.swap(false, Acquire) {
                Cpu::idle();
                Cpu::cpu().pending.swap(0, SeqCst);
                errands(&mut at.lend());
            }
        }
    }
    unsafe fn queue(seat: *const OwnSeat, _: &mut At<'_, Drain>) {
        #[cfg(carrick_planted)]
        if carrick_wire::wrong!(QueueLooksAtAGoneSeat) {
            // SAFETY: none. That's the mistake.
            unsafe { look_too_late(seat) }
            return;
        }
        // SAFETY: the seat is there until `queued` is set. After that the thread may be gone, and its
        // seat with it. So the CPU is read first, and no reference to more than the word itself is left.
        let cpu = unsafe {
            let cpu = CpuId((*seat).cpu.load(Relaxed));
            (*seat).queued.store(true, Release);
            cpu
        };
        Cpu::wake(cpu);
        OneEach::here_is(Place::LetsGo)
    }
    fn nudge(seat: &OwnSeat) {
        Cpu::wake(CpuId(seat.cpu.load(Relaxed)))
    }
    unsafe fn drain_list<R>(f: impl FnOnce(&DrainList) -> R) -> R {
        #[cfg(all(carrick_planted, not(target_os = "none")))]
        if carrick_wire::wrong!(TheListIsTheThreads) {
            return crate::fake_cpu::OF_THIS_THREAD.with(f);
        }
        let here = here();
        here.looks.store(here.looks.load(Relaxed) + 1, Relaxed);
        f(&here.list)
    }
    fn clock() -> &'static Timers<OneEach> {
        // SAFETY: `enter` made it.
        unsafe { (*here().clock.get()).assume_init_ref() }
    }
    fn time_was_set(_: &Timers<OneEach>, _: AlarmIs) {
        unreachable!("nobody waits for a time here, and nobody would set the alarm")
    }
    fn pauses_in_a_wait(at: &mut At<'_, ChangeL>) {
        <OneEach as Sys>::pauses(&mut at.lend())
    }
    fn try_again(tries: u32) -> bool {
        OneEach::here_is(Place::HasToWait);
        spin_loop();
        tries < 100
    }
    fn looks_at_one() {
        let steps = &here().steps_of_looks;
        steps.store(steps.load(Relaxed) + u64::from(STEPS_OF_A_LOOK), Relaxed)
    }
}
/// Lets the thread run, and only then looks for its CPU. By that time the seat holds something else.
#[cfg(carrick_planted)]
unsafe fn look_too_late(seat: *const OwnSeat) {
    // SAFETY: none. That's the mistake.
    let (before, cpu) = unsafe { ((*seat).cpu.load(Relaxed), &raw const (*seat).cpu) };
    // SAFETY: as above.
    unsafe { (*seat).queued.store(true, Release) };
    // SAFETY: as above.
    let now = || unsafe { (*cpu).load(Relaxed) };
    while now() == before {
        spin_loop()
    }
    Cpu::wake(CpuId(now()))
}
/// Every gate has a real lock of its own, so a missing one shows.
pub struct OwnLock(SpinLock<OneEach>);
impl RawLock for OwnLock {
    const ONE: bool = false;
    fn new() -> Self {
        OwnLock(SpinLock::new())
    }
    unsafe fn hold<R>(&self, f: impl FnOnce() -> R) -> R {
        let steps = || here().all_steps();
        // SAFETY: the caller's.
        let done = unsafe {
            self.0.hold_with(
                |_| spin_loop(),
                || {
                    let before = steps();
                    let depth = here().depth.fetch_add(1, Relaxed);
                    here().holds[depth].store(from_ref(self).addr(), Relaxed);
                    here().taken.fetch_add(1, Relaxed);
                    let done = f();
                    here().depth.store(depth, Relaxed);
                    here().longest_hold.fetch_max(steps() - before, Relaxed);
                    here().opens();
                    done
                },
            )
        };
        OneEach::here_is(Place::Opens);
        done
    }
    fn has_a_line(&self) -> bool {
        self.0.has_a_line()
    }
}
/// Every field is atomic, because a late `nudge` may read it while `queue` is at work.
#[derive(Default)]
pub struct OwnSeat {
    cpu: AtomicU32,
    queued: AtomicBool,
}
