//! From the CPU leaf's call to the first thread.
#![expect(
    clippy::disallowed_types,
    reason = "it says that the kernel is there, before there is a lock"
)]
use crate::{
    AllIdle, Begin, Channel, Checker, Container, Copied, Ground, Kinds, Owners, Process, Program,
    Requests, Seat, ThisCpu, Thread, ThreadId,
    control::{ROOM, control},
    job::Job,
    random::Random,
    sched::{
        CpuSet, Desk, Lengths, Moved, OfEachCpu, Real, RunQueue, SLICE, Where, allowed, cpus,
        give_way, hurry, inherits, last_usage, leaves, may_run, out_if_alone, prepare, restrict,
        restrict_me, runs_here, sets_goal, usage, usage_here, usage_of,
    },
    shown::Rests,
    time::Times,
    worked::{Account, Usage},
};
use carrick_arch::{Arch, CpuId, Frame, Gpa, KernelStack, PAGE, Ticks};
use carrick_mem::{Memory, PocketSize, Pool, Pooled, Ref, Sys, TakeError};
use carrick_sync::{
    Apart, AskFor, At, AtomU64, ChangeL, CpuL, Current, Drain, Gate, Law, Level, Locked, MembersL,
    ObjectL, SpinLock, TimerL, Top, WhichWork,
};
use carrick_wire::{
    BootRecord, Count, CrashRecord, KERNEL_NEEDS, MAX_CPUS, Out, Seed, SlotTable, ThreadMap,
    WallClock, check, index, must, wrong,
};
use core::{
    mem::offset_of,
    num::NonZeroU64,
    ptr::NonNull,
    sync::atomic::{
        AtomicU32,
        Ordering::{Acquire, Relaxed, Release, SeqCst},
    },
};

/// Adds a kernel file's personalities, once there is memory for them.
pub type Add<S> = fn(&mut Kinds<S>, &mut At<'_, Top>) -> Result<(), TakeError>;
/// The machine's first thread, which belongs to no program. When it returns, the thread ends.
pub type First<S> = fn(&mut At<'_, Top>, &Current<'_, S>, &'static Kernel<S>);
/// So many threads from the start: the first one, and the one that [picks](crate::picker) who ends when memory runs out. That one never ends.
const OWN_THREADS: usize = 2;
/// Called once, when every thread sleeps or has ended, and nothing is coming that could wake one: no time
/// that somebody waits for, and no reply. When it returns, every CPU halts with
/// [`HaltCode::DONE`](carrick_arch::HaltCode::DONE).
pub type Quiet<S> = fn(&mut AllIdle<'_, S>);

/// What the CPU leaf calls on every CPU at once.
pub fn run<A: Arch>(record: &'static BootRecord, cpu: CpuId, kinds: Add<Real<A>>) -> ! {
    run_with::<A>(record, cpu, kinds, control, all_is_over)
}
/// The control thread always has a request out, until it is told to stop the machine. So that has happened.
fn all_is_over<S: Sys>(idle: &mut AllIdle<'_, S>) {
    let kernel = idle.kernel();
    check(
        kernel.processes.live() == 0,
        "LEAVE: the machine is over, and a program isn't",
    );
    check(
        kernel.containers.live() == 0,
        "LEAVE: the machine is over, and a container isn't",
    );
    check(
        kernel.jobs.live() == 0,
        "the machine is over, and nobody has heard of a job's end",
    );
    check(
        kernel.rests.is_empty(&mut idle.at()),
        "the machine is over, and somebody who waits hasn't been looked at",
    );
    check(
        kernel.requests.all_are_back(&mut idle.at()),
        "SLOT: the machine is over, and not every slot is back",
    );
}

/// [`run`], with another first thread than the control thread. For tests.
#[doc(hidden)]
pub fn run_with<A: Arch>(
    record: &'static BootRecord,
    cpu: CpuId,
    kinds: Add<Real<A>>,
    first: First<Real<A>>,
    quiet: Quiet<Real<A>>,
) -> ! {
    // Each stream has one of these for as long as the host has it open. With a few bytes more it would take 1,024, and so many streams would
    // no longer fit into a machine's memory.
    const {
        check(
            Pool::<Channel<Real<A>>>::EACH_LISTED <= 512,
            "a stream takes at most 512 bytes beside its buffer",
        )
    };
    let home = Home::<A>::at(record).as_ptr();
    // SAFETY: the leaf calls this once on each CPU. In fresh RAM, `ready` is 0.
    let ready = unsafe { &(*home).ready };
    if cpu == CpuId(0) {
        // SAFETY: nobody else goes on before `ready`.
        unsafe { Home::lay_the_ground(home, record) }
    }
    while cpu != CpuId(0) && ready.load(Acquire) == 0 {
        A::idle();
        A::cpu().pending.swap(0, SeqCst);
    }
    // SAFETY: the ground is laid, and never moves. This CPU's desk is its own.
    let desk = unsafe { Home::sit_down(home, record, cpu) };
    // From here on, this CPU can allocate.
    // SAFETY: this stack holds no lock, and has no other token.
    #[expect(clippy::disallowed_methods, reason = "here a stack begins")]
    let mut at = unsafe { At::enter() };
    if cpu == CpuId(0) {
        #[cfg(carrick_planted)]
        {
            let has_room = record.stumbling != 0;
            check(
                has_room,
                "the loader isn't of this build: it kept no room for a test",
            );
            // SAFETY: as for the seed below. The loader kept room for it.
            carrick_wire::stumble_by(unsafe { seen::<A>(record.stumbling).cast().as_ref() })
        }
        // SAFETY: the loader made it, and all its uses are atomic.
        let seed = unsafe { seen::<A>(record.seed).cast::<Seed>().as_ref() };
        // SAFETY: as above, and it stays there as long as the machine.
        let wall = unsafe { seen::<A>(record.wall).cast::<WallClock>().as_ref() };
        let kernel = must(
            Kernel::new(
                &mut at,
                kinds,
                &Real::<A>::SCHEDULER,
                seed,
                Times::new(record, wall),
            )
            .ok(),
            "no memory for the kernel",
        );
        // SAFETY: nobody reads it before `ready`.
        unsafe { (&raw mut (*home).kernel).write(kernel) };
        let own = |at: &mut At<'_, Top>, begin| {
            let id = kernel.next_id(at);
            let thread = kernel.new_thread(at, id, None, begin);
            must(thread.ok(), "no memory for the kernel's own threads")
        };
        let mut starts = own(&mut at, Begin::Kernel(first));
        if wrong!(TheFirstBeginsBesideThePicker) {
            Thread::start(&starts, &mut at)
        }
        if !wrong!(NobodyPicks) {
            starts = own(&mut at, Begin::Picks { then: starts });
            // It never ends. What is kept for ever isn't in `Out`.
            [Count::PieceBack, Count::StackBack]
                .into_iter()
                .for_each(Real::<A>::count);
        }
        Thread::start(&starts, &mut at);
        ready.store(1, Release);
        (1..record.cpus).for_each(|other| A::wake(CpuId(other)));
    }
    // SAFETY: written before `ready`, and never again.
    desk.turn(unsafe { (*home).kernel }, quiet)
}

/// One machine's kernel. CPU 0 builds it, and it lives as long as the machine.
pub struct Kernel<S: Sys> {
    pub(crate) kinds: Kinds<S>,
    pub(crate) containers: &'static Pool<Container<S>>,
    pub(crate) processes: &'static Pool<Process<S>>,
    pub(crate) threads: &'static Pool<Thread<S>>,
    pub(crate) jobs: &'static Pool<Job<S>>,
    pub(crate) channels: &'static Pool<Channel<S>>,
    pub(crate) copies: &'static Pool<Copied<S>>,
    pub(crate) requests: &'static Requests<S>,
    pub(crate) rests: &'static Rests<S>,
    /// The threads that no program has made: [`OWN_THREADS`], the one that has the [`Rests`] once it's there, and each program's [hidden one](Unseen).
    own_threads: S::U64,
    last: Locked<LastId, ObjectL, S>,
    random: &'static Random<S>,
    pub(crate) times: Times,
    pub(crate) wall_waiters: Gate<crate::time::WallWaiters, ObjectL, S>,
    pub(crate) sched: &'static Scheduler<S>,
}
/// What the scheduler does for the others. A personality doesn't know which machine it runs on, and it launches
/// programs too.
pub(crate) struct Scheduler<S: Sys> {
    pub(crate) seat: fn() -> S::Seat,
    /// Where the thread will begin.
    pub(crate) prepare: fn(&S::Seat, KernelStack),
    /// Its stack is prepared. Now somebody may queue it.
    pub(crate) may_run: fn(Ref<Thread<S>>),
    /// The stack of a thread that nobody has ever started.
    pub(crate) unused_stack: fn(&S::Seat) -> Option<KernelStack>,
    pub(crate) give_way: fn(&mut At<'_, ChangeL>, Where),
    pub(crate) cpus: fn(&mut At<'_, Top>) -> CpuSet,
    /// A new thread, that nobody can see yet, may run where its maker may.
    pub(crate) inherits: fn(&S::Seat, &S::Seat, &mut At<'_, Drain>),
    pub(crate) allowed: fn(&S::Seat, &mut At<'_, MembersL>) -> CpuSet,
    pub(crate) restrict: fn(&S::Seat, CpuSet, &mut At<'_, MembersL>) -> Option<Moved>,
    pub(crate) leaves: fn(&S::Seat, Moved, &mut At<'_, Top>),
    pub(crate) restrict_me: fn(CpuSet, &mut At<'_, Top>) -> bool,
    pub(crate) usage: fn(&Account, &mut At<'_, Drain>) -> Usage,
    /// The same for whoever holds a spinlock. No token stands for both.
    pub(crate) usage_in_a_hold: fn(&Account, &mut At<'_, TimerL>) -> Usage,
    pub(crate) usage_of: fn(&S::Seat, &mut At<'_, Drain>) -> Usage,
    pub(crate) usage_here: fn() -> Usage,
    pub(crate) last_usage: fn(&Account, &mut At<'_, Drain>) -> Usage,
    /// See [`bells::sets`](crate::bells::sets).
    pub(crate) sets_goal: fn(&Account, WhichWork, AskFor, &mut At<'_, TimerL>),
    #[cfg(carrick_planted)]
    pub(crate) turns_for_nothing: fn(&mut At<'_, Top>, u32),
    pub(crate) hurry: fn(&S::Seat, &mut At<'_, MembersL>),
    /// The thread that this CPU runs just now.
    pub(crate) runs_here: fn() -> Option<ThreadId>,
    /// Only in a checked build. So the kernel that ships has none of it.
    pub(crate) checks: Option<Checks<S>>,
}
/// What only a check asks for, or a test.
pub(crate) struct Checks<S: Sys> {
    /// For the idle check, and so is the next one.
    pub(crate) has_stack: fn(&S::Seat) -> bool,
    pub(crate) is_started: fn(&S::Seat) -> bool,
    pub(crate) out_if_alone: fn(&mut At<'_, Top>) -> Option<Out>,
}
struct LastId {
    id: ThreadId,
    /// The machine is to stop, and nothing is launched any more.
    closed: bool,
}
impl LastId {
    fn next(&mut self) -> ThreadId {
        self.id.0 += 1;
        self.id
    }
}
impl Law for LastId {
    /// Nothing waits for a number.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<A: Arch> Real<A> {
    const SCHEDULER: Scheduler<Self> = Scheduler {
        seat: Seat::new,
        prepare: prepare::<A>,
        may_run: may_run::<A>,
        unused_stack: Seat::unused_stack,
        give_way: give_way::<A>,
        cpus: cpus::<A>,
        inherits: inherits::<A>,
        allowed: allowed::<A>,
        restrict: restrict::<A, MembersL>,
        restrict_me: restrict_me::<A>,
        leaves: leaves::<A>,
        usage: usage::<A, Drain>,
        usage_in_a_hold: usage::<A, TimerL>,
        usage_of: usage_of::<A>,
        usage_here: usage_here::<A>,
        last_usage: last_usage::<A>,
        sets_goal: sets_goal::<A>,
        #[cfg(carrick_planted)]
        turns_for_nothing: crate::sched::turns_for_nothing::<A>,
        hurry: hurry::<A>,
        runs_here: runs_here::<A>,
        checks: if cfg!(debug_assertions) {
            Some(Checks {
                has_stack: Seat::has_stack,
                is_started: Seat::is_started,
                out_if_alone: out_if_alone::<A>,
            })
        } else {
            None
        },
    };
}
impl<S: Sys> Kernel<S> {
    /// This CPU has its record already.
    pub(crate) fn new(
        at: &mut At<'_, Top>,
        kinds: Add<S>,
        sched: &'static Scheduler<S>,
        seed: &Seed,
        times: Times,
    ) -> Result<&'static Self, TakeError> {
        // Before the personalities, because they may want some of it.
        let random = S::memory().keep(at, Random::new())?;
        random.begin(at, seed);
        let kernel = Self::parts(at, kinds, sched, random, times)?;
        S::memory().keep(at, kernel)
    }
    /// A function of its own, because both need much of the stack. Left to itself, the compiler makes one of them.
    #[inline(never)]
    fn parts(
        at: &mut At<'_, Top>,
        kinds: Add<S>,
        sched: &'static Scheduler<S>,
        random: &'static Random<S>,
        times: Times,
    ) -> Result<Self, TakeError> {
        let rests = S::memory().keep(at, Rests::default())?;
        let mut all = Kinds::new(random, rests, times.hz);
        kinds(&mut all, at)?;
        Ok(Kernel {
            kinds: all,
            containers: pool::<S, _>(at)?,
            processes: pool::<S, _>(at)?,
            threads: pool::<S, _>(at)?,
            jobs: pool::<S, _>(at)?,
            channels: pool::<S, _>(at)?,
            copies: S::memory().keep(at, Pool::new::<S>())?,
            requests: ThisCpu::here(at).0.ground.requests,
            rests,
            own_threads: S::U64::new(OWN_THREADS as u64),
            last: Locked::new(LastId {
                id: ThreadId(0),
                closed: false,
            }),
            random,
            times,
            wall_waiters: Gate::new(crate::time::WallWaiters::new()),
            sched,
        })
    }
}
/// One that knows who is live. It isn't in the [`Kernel`] itself, which has to fit on a stack while it's made.
pub(crate) fn pool<S: Sys, T: Pooled>(at: &mut At<'_, Top>) -> Result<&'static Pool<T>, TakeError> {
    let pool = Pool::listed::<S, _>(at)?;
    S::memory().keep(at, pool)
}
impl<S: Sys> Kernel<S> {
    /// Fills it with random bytes that nobody else gets.
    ///
    /// Bare: random bytes, which mean nothing until the caller says so.
    pub fn random<H: Level>(&self, at: &mut At<'_, H>, into: &mut [u8]) {
        self.random.fill(at, into)
    }
    /// How many user threads run, in all containers and of every kind (excluding the kernel's
    /// own threads and the hidden ones). Matches Linux `sysinfo(2)` `procs`. Exact once all CPUs are idle.
    ///
    /// Bare: a count of threads.
    pub fn threads_now(&self) -> usize {
        if wrong!(OnlyProcessesCount) {
            return self.processes.live();
        }
        self.threads.live().saturating_sub(self.own_threads())
    }
    /// Bare: a count of threads.
    fn own_threads(&self) -> usize {
        if wrong!(ItsOwnThreadIsAPrograms) {
            return OWN_THREADS;
        }
        index(self.own_threads.load(Relaxed))
    }
    /// The first thread begins one more, which has the [`Rests`] and sleeps nearly always. It ends once
    /// [that is over](Self::ends_the_rests). A test kernel with a first thread of its own asks for it too, if its rows end a pipe or a set.
    #[doc(hidden)]
    pub fn has_the_rests(&'static self, at: &mut At<'_, Top>) {
        if wrong!(NobodyHasTheRests) {
            return;
        }
        let id = self.next_id(at);
        let thread = self.new_thread(at, id, None, Begin::Rests);
        let thread = must(
            thread.ok(),
            "no memory for the thread that has what is left",
        );
        self.own_threads.store(OWN_THREADS as u64 + 1, Relaxed);
        Thread::start(&thread, at)
    }
    /// Once every program has left. Whoever still leaves may leave something for that thread, so this waits for them.
    #[doc(hidden)]
    pub fn ends_the_rests(&self, at: &mut At<'_, Top>, me: &Current<'_, S>) {
        let have_left = self.waits_for_the_last(at, me);
        self.rests.is_over(at, have_left)
    }
    /// For a new hidden thread, before its record is there.
    pub(crate) fn one_more_unseen(&'static self) -> Unseen<S> {
        if !wrong!(TheHiddenOneIsCounted) {
            self.own_threads.add(1, Relaxed);
        }
        Unseen(self)
    }
    /// All that the machine has, whoever runs there. Every thread may run on each of them.
    pub fn cpus(&self, at: &mut At<'_, Top>) -> CpuSet {
        (self.sched.cpus)(at)
    }
    /// A new thread's record, without a stack yet. A function of its own, because the compiler makes the record on the stack all the same,
    /// although it stays elsewhere: that is over a thousand bytes, and [`new_thread`](Self::new_thread) would still have them when it takes
    /// the new stack. That's the deepest place of a fork (STACK).
    #[inline(never)]
    fn a_record(
        &'static self,
        at: &mut At<'_, Top>,
        id: ThreadId,
        program: Option<Program<S>>,
        begin: Begin<S>,
    ) -> Result<Ref<Thread<S>>, TakeError> {
        // It's large, so it's made where it stays.
        let thread = move || Thread::new(self, id, (self.sched.seat)(), program);
        Ref::made(at, self.threads, thread, move |thread| {
            thread.begins_with(begin)
        })
    }
    /// A new thread with its stack, which nobody runs before [`Thread::start`]. To give it up, drop it.
    #[inline(never)]
    pub(crate) fn new_thread(
        &'static self,
        at: &mut At<'_, Top>,
        id: ThreadId,
        program: Option<Program<S>>,
        begin: Begin<S>,
    ) -> Result<Ref<Thread<S>>, TakeError> {
        let stacks = &S::memory().stacks;
        let mut early = None;
        if wrong!(LaunchLosesItsStack) {
            early = Some(stacks.take(at)?)
        }
        let thread = self.a_record(at, id, program, begin)?;
        // Last of all. Until the thread has it, nobody would give it back.
        let stack = match early {
            Some(stack) => stack,
            None => stacks.take(at)?,
        };
        (self.sched.prepare)(thread.seat(), stack);
        Ok(thread)
    }
    /// Has everything gone that any program ever had? Then only the kernel's own threads are there, and the control thread waits for its next command.
    /// For when every CPU is idle.
    pub(crate) fn is_empty(&self, at: &mut At<'_, Drain>) -> bool {
        self.processes.live() + self.containers.live() + self.jobs.live() == 0
            && self.threads.live() == self.own_threads()
            && self.requests.only_a_command_is_out(at)
    }
    /// For a new thread. Also after [`start_no_more`](Kernel::start_no_more), because a fork needs one then too: its
    /// container is about to end, and whoever forks hears of it from that.
    pub(crate) fn next_id(&self, at: &mut At<'_, Top>) -> ThreadId {
        self.last.with(at, |last, _| last.next())
    }
    /// For the thread of a launch. `None` once the machine is to stop.
    pub(crate) fn id_for_a_launch(&self, at: &mut At<'_, Top>) -> Option<ThreadId> {
        self.last
            .with(at, |last, _| (!last.closed).then(|| last.next()))
    }
    /// Nothing is launched from now on.
    pub(crate) fn start_no_more(&self, at: &mut At<'_, Top>) -> NoMoreStarts {
        if !wrong!(StartsBesideTheStop) {
            self.last.with(at, |last, _| last.closed = true)
        }
        NoMoreStarts(())
    }
}
/// There is a [hidden thread](crate::HiddenRole), so [`Kernel::threads_now`] leaves one out. The thread has this until it ends, or never was.
pub(crate) struct Unseen<S: Sys>(&'static Kernel<S>);
impl<S: Sys> Drop for Unseen<S> {
    fn drop(&mut self) {
        if !wrong!(TheHiddenOneIsCounted) {
            self.0.own_threads.sub(1, Relaxed);
        }
    }
}
/// Says that [`Kernel::start_no_more`] has been called. That can't be taken back, so it's true for ever.
pub(crate) struct NoMoreStarts(());

/// All that the machine has one of. It lies where free memory starts, so every CPU finds it by itself,
/// and there is no writable static. What is free starts behind it.
///
/// CPU 0 writes each part once, in this order. Nobody makes a reference to the whole, because most of it
/// isn't there at first.
struct Home<A: Arch> {
    /// 0 in fresh RAM, and 1 once all the rest is there but the other CPUs' desks.
    ready: AtomicU32,
    memory: Memory<Real<A>>,
    lock: SpinLock<Real<A>, Apart>,
    /// Never written: zeros will do.
    owners: Owners,
    requests: Requests<Real<A>>,
    queue: Locked<RunQueue, CpuL, Real<A>>,
    /// Never written: zeros will do (`Queue::new()` is two `None`s and `0`).
    each: OfEachCpu,
    /// Zeros will do.
    checker: Checker,
    kernel: &'static Kernel<Real<A>>,
    /// Each CPU writes its own.
    desks: [Desk<A>; MAX_CPUS],
}
/// For a kernel file's own section: see [`ThreadMap`].
pub const fn thread_map<A: Arch>() -> ThreadMap {
    let mut map = ThreadMap {
        kernel: offset_of!(Home<A>, kernel) as u64,
        threads: offset_of!(Kernel<Real<A>>, threads) as u64,
        list: 0,
        after: 0,
        changes: 0,
        id: 0,
        saved: 0,
        turns: 0,
        state: 0,
        away: 0,
        asleep: 0,
    };
    Thread::<Real<A>>::shown_to(&mut map);
    map
}
impl<A: Arch> Home<A> {
    fn at(record: &BootRecord) -> NonNull<Self> {
        const {
            check(
                align_of::<Self>() <= PAGE,
                "a page isn't aligned enough for the kernel",
            );
            // The buffer is a run of frames that begins at a multiple of its length. So it needs twice that to be sure.
            check(
                (size_of::<Self>() + 2 * ROOM) as u64 <= KERNEL_NEEDS,
                "the kernel and its first buffer need more than the loader leaves free",
            )
        };
        check(
            record.free_base.is_multiple_of(PAGE as u64),
            "free memory doesn't start with a page",
        );
        // Every CPU looks there, and only the first one makes sure that it is RAM.
        let end = record.ram_base + record.ram_len;
        check(
            record.free_base + KERNEL_NEEDS <= end || wrong!(NobodyLooksForRoom),
            "too little memory for the kernel",
        );
        seen::<A>(record.free_base).cast()
    }
    /// All that needs no allocation. An allocation needs it.
    ///
    /// # Safety
    /// Called once, before anybody else looks at `home`, which is in fresh RAM.
    unsafe fn lay_the_ground(home: *mut Self, record: &BootRecord) {
        // SAFETY: the caller's. RAM that nobody has used is zero.
        unsafe {
            Self::lay_the_memory(home, record);
            (&raw mut (*home).lock).write(SpinLock::new());
            check(
                (*home).lock.has_its_lines(),
                "LOCK: a word of the kernel's one lock shares its line",
            );
            let table = seen::<A>(record.slots).cast::<SlotTable>().as_ref();
            (&raw mut (*home).requests).write(Requests::new(table, &(*home).owners));
            let each = &mut (*home).each;
            (&raw mut (*home).queue).write(Locked::new(RunQueue::new_in(record.cpus, each)));
        }
    }
    /// With a frame of its own, because each of these states is on the stack for a moment.
    ///
    /// # Safety
    /// As in [`lay_the_ground`](Self::lay_the_ground).
    #[inline(never)]
    unsafe fn lay_the_memory(home: *mut Self, record: &BootRecord) {
        let behind = record.free_base + size_of::<Self>() as u64;
        let end = record.ram_base + record.ram_len;
        let free = Gpa(behind.next_multiple_of(PAGE as u64))..Gpa(end - end % PAGE as u64);
        // SAFETY: the caller's. RAM that nobody has used is zero.
        unsafe { (&raw mut (*home).memory).write(Memory::new(free, record.images())) }
    }
    /// This CPU's own record, with which it can allocate.
    ///
    /// # Safety
    /// After `lay_the_ground`. Each CPU calls it once.
    unsafe fn sit_down(home: *mut Self, record: &BootRecord, cpu: CpuId) -> &'static Desk<A> {
        check(cpu.0 < record.cpus, "a CPU that the machine doesn't have");
        let n = cpu.0 as usize;
        // SAFETY: the caller's. `n` is less than `MAX_CPUS`, as the leaf has checked. The loader made a crash
        // record for each CPU, and all its uses are atomic.
        unsafe {
            let ground = Ground {
                memory: &(*home).memory,
                lock: &(*home).lock,
                requests: &(*home).requests,
                rings: seen::<A>(record.trace).cast(),
                pocket: if A::may_have_pockets() {
                    PocketSize::of((*home).memory.frames.all(), record.cpus)
                } else {
                    PocketSize::NONE
                },
            };
            let crash = seen::<A>(record.crash).cast::<CrashRecord>().add(n);
            let desk = (&raw mut (*home).desks).cast::<Desk<A>>().add(n);
            let (queue, checker) = (&(*home).queue, &(*home).checker);
            let hz = must(
                NonZeroU64::new(record.counter_hz),
                "the host says that the counter stands still",
            );
            let times = Times::new(record, seen::<A>(record.wall).cast().as_ref());
            let slice = Ticks::after(SLICE, hz).unwrap_or(Ticks(1));
            let mut lengths = Lengths::of(slice);
            if wrong!(ASliceIsNothing) {
                lengths.slice = Ticks(1)
            }
            Desk::install(
                desk,
                ground,
                (queue, checker),
                crash.as_ref(),
                times,
                lengths,
            )
        }
    }
}
/// Where the kernel sees an address that the loader has chosen.
///
/// Bare until #4616: an address of the guest, as the boot record or the ring has it.
pub(crate) fn seen<A: Arch>(at: u64) -> NonNull<u8> {
    let page = A::window(Frame(at / PAGE as u64));
    // SAFETY: inside that page.
    unsafe { page.add(index(at % PAGE as u64)) }
}
