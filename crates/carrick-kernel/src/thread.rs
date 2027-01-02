//! Threads, and what kernel code running on one can reach.
use crate::{
    ContainerNr, CpuSet, First, HiddenRole, Kernel, Kill, LeftAt, Moved, Process, Seat, ThisCpu,
    ThreadRole, Trouble, WallWaiters,
    boot::Unseen,
    drain_here, finishes,
    picker::picks,
    process::{Borrowed, Goes, Lent, Retires, Sole},
    sched::Where,
    trace::{count, trace},
    turn::Stretch,
    worked::{Share, Usage},
};
use carrick_arch::{
    Access, Arch, CpuId, Left, PAGE, Rights, Ticks, Trap, UserOp, UserRegs, UserVa,
};
use carrick_mem::{
    AccessError, Bytes, Held, NoAccess, NotTaken, OneThread, Pool, Pooled, Ref, Refusal, Space,
    SpaceNr, Staying, Sys, TakeError, TouchError, Transfer, Unfilled, UserRange, Whose,
};
use carrick_sync::{
    Alert, Alerts, At, AtomPtr, AtomU64, Current, Drain, Gate, Keep, Killed, Law, Level, Locked,
    MembersL, Node, ObjectL, Observer, Top, Word,
};
use carrick_wire::{
    Count, Doing, End, Errand, Event, Out, Racy, Stumble, ThreadMap, check, index, must, stop,
    wrong,
};
#[expect(
    clippy::disallowed_types,
    reason = "a program's own number, whose partners are the programs that have the page"
)]
use core::sync::atomic::AtomicU32;
use core::{
    marker::PhantomData,
    mem::{ManuallyDrop, offset_of},
    num::NonZeroUsize,
    ops::Deref,
    ptr::null_mut,
    sync::atomic::Ordering::{Relaxed, SeqCst},
};

/// The core's own number for a thread. A program never sees it. The first is 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ThreadId(pub u64);
impl ThreadId {
    /// Lower than any.
    pub(crate) const NONE: ThreadId = ThreadId(0);
    /// Nobody is between the two.
    pub(crate) fn next(self) -> ThreadId {
        ThreadId(self.0 + 1)
    }
}

/// Alert bit posted when the host advances the wall clock while a thread sleeps on a
/// `CLOCK_REALTIME` deadline inside another gate (such as `futex`).
pub const WALL_CLOCK_ALERT: Alert = Alert::new(3);

/// Its stack belongs to the scheduler, which takes it back once the thread has left it for good.
pub struct Thread<S: Sys> {
    id: ThreadId,
    word: Word<S>,
    kernel: &'static Kernel<S>,
    /// Only a thread that has one can make a [`Cx`].
    pub(crate) program: Option<Program<S>>,
    begin: Locked<NotYet<S>, ObjectL, S>,
    /// Its time on a CPU is cut into slices if somebody else waits for that CPU: see [`Begin::may_take_long`]. Never changes once it runs.
    pub(crate) has_slices: bool,
    /// What the CPU's user addresses mean while this thread runs, for the scheduler. Null if it uses none.
    /// It is the thread's own count, from [`Ref::into_raw`](Keep::into_raw), and only the thread changes it.
    pub(crate) space: S::Ptr<Space<S>>,
    /// While a child has that space, the thread waits here: [`Cx::has_it_back`].
    pub(crate) lent: Gate<Lent, ObjectL, S>,
    /// Observer node enrolled in [`Kernel::wall_waiters`] during a wall-clock sleep in another gate.
    pub(crate) wall_node: Node<WallWaiters, ObjectL, S>,
    /// What it has to give back to such a thread of another process.
    pub(crate) loan: Locked<Borrowed<S>, ObjectL, S>,
    /// 1 while it waits for memory that is on its way back. Only the thread changes it, and whoever queues it reads it.
    pub(crate) wants_memory: S::U64,
    /// 1 while it sees to a page fault of its program. Only the thread itself uses it.
    pub(crate) has_fault: S::U64,
    /// How much of its time was its program's. Only the thread itself writes it.
    pub(crate) share: Share<S::U64>,
    /// 1 if its program hasn't run since the thread got a CPU: a new one, or one that has left its CPU meanwhile. Only the thread itself
    /// uses it.
    pub(crate) got_a_cpu: S::U64,
    /// Only a build with planted mistakes keeps anything there.
    pub(crate) errand: Errand,
    /// Where this thread came in while it is waiting (written only on sleep/wake, never on fast calls).
    waiting_at: crate::WaitingAt<S>,
    /// Pointer to the stack-pinned user registers while inside `run_program`. Written once at thread start,
    /// cleared on exit; only read by this thread itself in `enter_wait` when no `&mut` borrow is active.
    regs_ptr: S::Ptr<<S::A as Arch>::Regs>,
    /// 1 outside user syscalls (`load`, `attention`, `comes_back`, `trouble`, `leave`); 0 during the
    /// normal `run` loop so `Trap::Syscall` pays zero stores. Only the thread itself touches this.
    not_in_call: S::U64,
}
impl<S: Sys<Seat = Seat>> Thread<S> {
    /// Fills in what `map` says of each thread.
    pub(crate) const fn shown_to(map: &mut ThreadMap) {
        let behind = Pool::<Thread<S>>::BEHIND_ITS_LINKS;
        map.list = Pool::<Thread<S>>::LIST as u64;
        map.after = Pool::<Thread<S>>::AFTER as u64;
        map.changes = Pool::<Thread<S>>::CHANGES as u64;
        map.id = (behind + offset_of!(Thread<S>, id)) as u64;
        Seat::shown_to(map, behind + offset_of!(Thread<S>, word) + Word::<S>::SEAT);
    }
}
/// What a thread runs, on whose behalf.
pub(crate) struct Program<S: Sys> {
    pub(crate) process: Ref<Process<S>>,
    pub(crate) role: Role<S>,
}
/// What a thread of a process is there for.
pub(crate) enum Role<S: Sys> {
    /// It runs the program.
    Runs(Ref<dyn ThreadRole<S>>),
    /// It's the process's [hidden thread](HiddenRole).
    Hidden(Ref<dyn HiddenRole<S>>),
}
impl<S: Sys> Role<S> {
    /// The hidden thread never gets where somebody asks for this.
    pub(crate) fn runs(&self) -> &dyn ThreadRole<S> {
        match self {
            Role::Runs(role) => &**role,
            Role::Hidden(_) => stop("LEAVE: a hidden thread runs a program"),
        }
    }
}
/// What a new thread does.
pub(crate) enum Begin<S: Sys> {
    /// Something for the kernel itself.
    Kernel(First<S>),
    /// It [picks](picks) who ends when memory runs out, as long as the machine goes on. The machine's first thread begins once it can do that,
    /// and not beside it. So the two never want one CPU at once, and no alarm is set for them.
    Picks { then: Ref<Thread<S>> },
    /// It [goes round](crate::shown::Rests::goes_round) the things where somebody is left who waits.
    Rests,
    /// It loads a program into its new process, and then runs it.
    /// The bytes say which. If a running program has given them, they count for its container until the load is over.
    Load(Ref<Bytes<S>>, Option<Held<S>>),
    /// It goes on as a copy of another program.
    Copy(Ref<Copied<S>>),
    /// It's a process's [hidden thread](HiddenRole).
    Hidden(Unseen<S>),
}
impl<S: Sys> Begin<S> {
    /// May the thread go on for long without a sleep? A program may, and its hidden thread, and so may the thread with the [`Rests`](crate::shown::Rests): others
    /// can keep its list full, and it wakes many. Whoever it wakes gets the CPU after a slice. The kernel's other threads do one thing and then sleep,
    /// so an alarm for them would only cost.
    fn may_take_long(&self) -> bool {
        match self {
            Begin::Load(..) | Begin::Copy(..) | Begin::Hidden(..) => true,
            Begin::Rests => !wrong!(TheRestsHaveNoSlice),
            Begin::Kernel(_) | Begin::Picks { .. } => false,
        }
    }
}
/// The registers, the vector state and the thread pointer that a copy begins with. They are large, and only a fork has them. In the
/// [`Thread`] itself every thread would pay for them all its life, and so would the frame of each function that they go through on the
/// way there (STACK, #6012).
pub(crate) struct Copied<S: Sys> {
    regs: <S::A as Arch>::Regs,
    extra: <S::A as Arch>::Extra,
}
impl<S: Sys> Copied<S> {
    /// With nothing in it yet. Apart, so that the compiler makes it right where it stays, and not on the stack first (STACK).
    #[inline(never)]
    fn blank() -> Self {
        let nowhere = must(UserVa::new(0), "zero is a user address");
        Copied {
            regs: UserRegs::start(nowhere, nowhere),
            extra: Default::default(),
        }
    }
    /// These registers, and what else this CPU has now, as `change` leaves both. A function of its own, so that a fork doesn't keep the room
    /// for them (STACK).
    #[inline(never)]
    pub(crate) fn with(
        at: &mut At<'_, Top>,
        kernel: &Kernel<S>,
        regs: &<S::A as Arch>::Regs,
        change: impl FnOnce(&mut <S::A as Arch>::Regs, &mut <S::A as Arch>::Extra),
    ) -> Result<Ref<Self>, TakeError> {
        Ref::made(
            at,
            kernel.copies,
            Self::blank,
            // Both come only now that it has its place. Before that, all of it would lie on this stack first.
            |copied| {
                copied.regs.clone_from(regs);
                S::A::save_extra(&mut copied.extra);
                change(&mut copied.regs, &mut copied.extra)
            },
        )
    }
}
impl<S: Sys> Pooled for Copied<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// A new program finds the state that its CPU has after a reset. A function of its own, because everything that a thread ever does
/// is on top of its caller, and the state would stay there (STACK).
#[inline(never)]
fn fresh_extra<A: Arch>() {
    A::load_extra(&Default::default())
}
/// Here until the thread begins.
struct NotYet<S: Sys>(Option<Begin<S>>);
impl<S: Sys> Law for NotYet<S> {
    /// Nothing waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Observer<WallWaiters> for Thread<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, (): ()) {
        this.word.post(at, WALL_CLOCK_ALERT)
    }
}
impl<S: Sys> Pooled for Thread<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        // The model needs this first: its `unused_stack` says why.
        let stack = (self.kernel.sched.unused_stack)(self.seat());
        check(
            self.space.load(Relaxed).is_null(),
            "a thread went and kept its space",
        );
        check(
            self.loan.last_look(|its| its.is_nothing()),
            "a thread went and kept its loan",
        );
        if let Some(stack) = stack
            && !wrong!(UnusedStackIsLost)
        {
            S::memory().stacks.give(at, stack)
        }
    }
}
impl<S: Sys> Thread<S> {
    pub(crate) fn new(
        kernel: &'static Kernel<S>,
        id: ThreadId,
        seat: S::Seat,
        program: Option<Program<S>>,
    ) -> Thread<S> {
        Thread {
            id,
            word: Word::new(seat),
            kernel,
            program,
            begin: Locked::new(NotYet(None)),
            has_slices: false,
            space: S::Ptr::new(null_mut()),
            lent: Gate::new(Lent(false)),
            wall_node: Node::new(),
            loan: Locked::new(Borrowed::NOTHING),
            wants_memory: S::U64::new(0),
            has_fault: S::U64::new(0),
            share: Share::new(),
            got_a_cpu: S::U64::new(1),
            errand: Errand::new(),
            waiting_at: crate::WaitingAt::new(),
            regs_ptr: S::Ptr::new(null_mut()),
            not_in_call: S::U64::new(1),
        }
    }
    /// What it does first. It's large, so it goes straight to where the new thread stays (STACK).
    pub(crate) fn begins_with(&mut self, begin: Begin<S>) {
        self.has_slices = begin.may_take_long();
        self.begin = Locked::new(NotYet(Some(begin)))
    }
    /// Any CPU may run it from now on, once this one has opened its last spinlock. Can't fail, and is called once.
    pub(crate) fn start<H: Level>(this: &Ref<Self>, at: &mut At<'_, H>) {
        (this.kernel.sched.may_run)(this.clone());
        if !wrong!(NewThreadIsntQueued) {
            // SAFETY: `may_run` stops at the second call, and has just left the seat as a CPU wants it.
            unsafe { this.word.begin(at) }
        }
    }
    pub fn id(&self) -> ThreadId {
        self.id
    }
    /// What it does, if it's a [hidden thread](Cx::hidden_one). Its personality knows of which type that is, because it has made it.
    pub fn hidden_role(&self) -> Option<&dyn HiddenRole<S>> {
        match &self.program.as_ref()?.role {
            Role::Hidden(role) => Some(&**role),
            Role::Runs(_) => None,
        }
    }
    /// Only the thread's own personality posts, because only it knows what the bits mean.
    pub fn post<H: Level>(&self, at: &mut At<'_, H>, bit: Alert) {
        self.word.post(at, bit)
    }
    pub(crate) fn word(&self) -> &Word<S> {
        &self.word
    }
    /// Whether this thread is currently in a wait (`Arming` or `Parked`).
    ///
    /// Lock-free `Relaxed` load: never wakes, stops, or waits for the thread; a concurrent state
    /// change may be observed one step late. A thread that was woken and has no CPU yet reports
    /// `false`.
    pub fn is_waiting(&self) -> bool {
        self.word.is_waiting()
    }
    /// The same, with the alerts that end this wait, or `None` if it isn't in one. Only the personality knows what they mean.
    pub fn hears_in_its_wait(&self) -> Option<Alerts> {
        self.word.hears_in_its_wait()
    }
    /// Where this thread came in if it is currently waiting, or `None` if running, woken, or
    /// changed during the read.
    pub fn waiting_in(&self) -> Option<crate::WaitingIn> {
        if !wrong!(WaitingInIgnoresIsWaiting) && !self.is_waiting() {
            return None;
        }
        self.waiting_at.read()
    }
    /// The same for a thread that has counted itself in a [`Halt`](crate::Halt) which is on. The caller has the lock under which it did. It has
    /// written this down before that, so it's here also while it's still on its way to its sleep. `None` only if a kill has ended its standing.
    pub fn stands_in(&self) -> Option<crate::WaitingIn> {
        self.waiting_at.read()
    }
    /// Publishes where the running thread came in just before `park()`, or before it stands. Returns the odd seqlock turn, or `None` if it's
    /// there already.
    pub(crate) fn enter_wait(&self) -> Option<crate::WaitTurn> {
        if self.waiting_at.is_there() {
            return None;
        }
        let ptr = self.regs_ptr.load(Relaxed);
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `regs_ptr` is non-null only while this thread is inside `run_program`, and
        // `enter_wait` runs on this thread itself, inside `switch_away` or at the beginning of `Cx::stands_still`, with no `&mut` borrow of
        // `regs` live.
        let regs = unsafe { &*ptr };
        let what = if self.has_fault.load(Relaxed) == 0 && self.not_in_call.load(Relaxed) == 0 {
            let (nr, args) = regs.call_words();
            crate::WaitingIn::Call {
                nr: crate::RegWord::new(nr),
                args: args.map(crate::RegWord::new),
                sp: crate::RegWord::new(regs.sp()),
                pc: crate::RegWord::new(regs.pc()),
            }
        } else {
            crate::WaitingIn::Other {
                sp: crate::RegWord::new(regs.sp()),
                pc: crate::RegWord::new(regs.pc()),
            }
        };
        Some(self.waiting_at.enter(what))
    }
    /// Marks the running thread as no longer waiting right after `switch_away` returns, or once it needn't stand any more.
    pub(crate) fn leave_wait(&self, odd: Option<crate::WaitTurn>) {
        if let Some(odd) = odd {
            self.waiting_at.leave(odd);
        }
    }
    pub(crate) fn kernel(&self) -> &'static Kernel<S> {
        self.kernel
    }
    pub(crate) fn seat(&self) -> &S::Seat {
        self.word.seat()
    }
    /// Only for its process, which never ends one thread alone: [`HiddenRole`] leans on that. This thread has to go. It leaves as soon as it has a CPU, and if it waits for one just now, nobody goes before it.
    /// Says whether that was news.
    pub(crate) fn hears(&self, at: &mut At<'_, MembersL>) -> bool {
        let is_news = self.word.alive().is_ok();
        if is_news {
            self.word.kill(at);
            (self.kernel.sched.hurry)(self.seat(), at)
        }
        is_news
    }
    /// The same, and it doesn't stay for its last word either: the memory for which it would be ends as a whole.
    pub(crate) fn hears_at_once(&self, at: &mut At<'_, MembersL>) {
        self.word.kill_at_once(at);
        (self.kernel.sched.hurry)(self.seat(), at)
    }
    /// Which thread this CPU runs just now, whoever that is.
    pub(crate) fn runs_here(&self) -> Option<ThreadId> {
        (self.kernel.sched.runs_here)()
    }
    /// Which CPUs this thread may run on.
    pub fn allowed(&self, at: &mut At<'_, MembersL>) -> CpuSet {
        (self.kernel.sched.allowed)(self.seat(), at)
    }
    /// How long it has had a CPU, until now, and what else is counted of it.
    pub fn used<H: Level>(&self, at: &mut At<'_, H>) -> Usage {
        (self.kernel.sched.usage_of)(self.seat(), &mut at.lend())
    }
    /// Limits which CPUs this thread may run on. Returns `None`, and changes nothing, if none of the machine's CPUs are in `set`.
    ///
    /// It may still be on another one then. [`leaves`](Self::leaves) comes next, once the caller holds no lock.
    pub fn restrict(&self, at: &mut At<'_, MembersL>, set: CpuSet) -> Option<Moved> {
        (self.kernel.sched.restrict)(self.seat(), set, at)
    }
    /// Returns once this thread isn't on the CPU any more that [`restrict`](Self::restrict) has forbidden, or once the caller is
    /// killed. The caller itself has [a way of its own](Cx::may_run_on).
    ///
    /// If this thread has just let go of its CPU to sleep, and then needn't, it goes on with its own call there until its next look. Its
    /// program doesn't.
    ///
    /// It waits for a call of this thread only until that looks at its CPU again, and never for the end of the call. The caller has a
    /// turn or a loan of nothing.
    pub fn leaves(&self, at: &mut At<'_, Top>, moved: Moved) {
        (self.kernel.sched.leaves)(self.seat(), moved, at)
    }
    /// Killed threads and the kernel's own go first in the common line regardless of affinity mask (point 7).
    pub(crate) fn is_prompt_common(&self) -> bool {
        let own = self.program.is_none() && !wrong!(CommandsWaitTheirTurn);
        own || self.word.alive().is_err() && !wrong!(KilledSleeperWaitsItsTurn)
    }
    /// It never keeps a CPU for long: it is the kernel's own, or on its way out. So the scheduler lets it go
    /// first. Whoever runs programs that only compute can still end them.
    ///
    /// Or it has waited for memory. Then it may be in the middle of something that others wait for, such as a turn at a pipe, and it
    /// didn't choose to give up its CPU there. That goes for the one time that it's queued after such a wait, and not for the next.
    pub(crate) fn is_prompt(&self) -> bool {
        if self.wants_memory.load(Relaxed) != 0 && !wrong!(MemoryComesBehindPrograms) {
            return true;
        }
        let own = self.program.is_none() && !wrong!(CommandsWaitTheirTurn);
        own || self.word.alive().is_err() && !wrong!(KilledSleeperWaitsItsTurn)
    }

    /// All that the thread does, on its own new stack. When this returns, it has nothing left but the
    /// stack.
    pub(crate) fn live(this: &Ref<Self>) {
        // SAFETY: a new stack holds no lock, and has no other token. The scheduler calls this on the thread
        // itself.
        #[expect(clippy::disallowed_methods, reason = "here a stack begins")]
        let (mut at, me) = unsafe { (At::enter(), Current::new(&this.word)) };
        let me = match &this.program {
            Some(program) => me.owing(program.process.container().owed()),
            None => me,
        };
        let begin = this.begin.with(&mut at, |begin, _| begin.0.take());
        match must(begin, "a thread began twice") {
            Begin::Kernel(first) => first(&mut at, &me, this.kernel),
            Begin::Rests => this.kernel.rests.goes_round(&mut at, &me),
            Begin::Picks { then } => picks(&mut at, &me, this.kernel, then),
            Begin::Load(payload, held) => {
                let nowhere = must(UserVa::new(0), "zero is a user address");
                let mut regs = UserRegs::start(nowhere, nowhere);
                Self::run_program(this, at, me, &raw mut regs, |cx| cx.load(payload, held));
            }
            Begin::Copy(copied) => {
                let mut regs = copied.regs.clone();
                Self::run_program(this, at, me, &raw mut regs, |cx| cx.go_on(copied));
            }
            Begin::Hidden(_unseen) => Self::lives_hidden(this, at, me),
        }
    }
    /// `begin` says whether there is a program to run.
    fn run_program<'a>(
        this: &'a Ref<Self>,
        mut at: At<'a, Top>,
        me: Current<'a, S>,
        regs: *mut <S::A as Arch>::Regs,
        begin: impl FnOnce(&mut Cx<'a, S>) -> bool,
    ) {
        let program = must(this.program.as_ref(), "it runs a program, and has none");
        let role = program.role.runs();
        this.regs_ptr.store(regs, Relaxed);
        let mut cx = Cx {
            space: ActiveSpace::enter(this, &mut at, &program.process),
            at,
            me,
            thread: this,
            program,
            role,
            regs,
            goes: None,
        };
        if begin(&mut cx) {
            this.not_in_call.store(0, Relaxed);
            cx.run()
        }
        this.not_in_call.store(1, Relaxed);
        this.regs_ptr.store(null_mut(), Relaxed);
        cx.leave()
    }
}

/// The address space that the running thread is in, and the thread's one count on it. The count lasts
/// as long as the thread, or until [`Cx::commit_space`] changes it. If each call took a count,
/// all threads of a process would fight over one number.
pub struct ActiveSpace<S: Sys> {
    space: Ref<Space<S>>,
    here: PhantomData<*mut ()>,
}
impl<S: Sys> ActiveSpace<S> {
    /// The thread, and the CPU that it's on, use the process's space from now on. If the thread has had another one,
    /// whoever has that keeps it until this is back.
    pub(crate) fn enter(thread: &Thread<S>, at: &mut At<'_, Top>, process: &Process<S>) -> Self {
        let space = process.current_space(at).into_raw();
        let stays = wrong!(OldSpaceStaysActive) && !thread.space.load(Relaxed).is_null();
        thread.space.store(space.as_ptr(), Relaxed);
        let (cpu, _) = ThisCpu::here(at);
        // SAFETY: the count goes into `space` here, and `leave` clears `Thread::space` before it goes. An exec puts the
        // next one there first.
        unsafe {
            if !stays {
                cpu.enter(space)
            }
            ActiveSpace {
                space: Ref::from_raw(space),
                here: PhantomData,
            }
        }
    }
    /// A count of its own on the same space, for a piece of work that goes on while others get turns, such as the load of
    /// a program. A call doesn't need one.
    pub fn share(&self) -> Ref<Space<S>> {
        self.space.clone()
    }
    /// Neither uses it any more.
    pub(crate) fn leave(self, thread: &Thread<S>, at: &mut At<'_, Top>) {
        thread.space.store(null_mut(), Relaxed);
        #[cfg(carrick_planted)]
        if wrong!(OnlyALoneCpuLetsGo) && thread.kernel().cpus(at).each().nth(1).is_some() {
            return;
        }
        let (cpu, _) = ThisCpu::<S>::here(at);
        if !wrong!(CpuKeepsADeadSpace) {
            cpu.leave_space();
        }
    }
}
impl<S: Sys> Deref for ActiveSpace<S> {
    type Target = Space<S>;
    fn deref(&self) -> &Space<S> {
        &self.space
    }
}

/// A thread in the kernel, on behalf of its program. The token, the thread and its space are fields,
/// so that one call can borrow all three: `out.write(&mut cx.at, &cx.me, &mut from, ..)`, where
/// `from` is a copy out of `cx.space`.
pub struct Cx<'a, S: Sys> {
    pub at: At<'a, Top>,
    pub me: Current<'a, S>,
    pub space: ActiveSpace<S>,
    thread: &'a Ref<Thread<S>>,
    program: &'a Program<S>,
    role: &'a dyn ThreadRole<S>,
    regs: *mut <S::A as Arch>::Regs,
    /// The thread has said that it wants to go, and how its process has ended if it's the last one.
    goes: Option<End>,
}
impl<'a, S: Sys> Cx<'a, S> {
    pub fn kernel(&self) -> &'static Kernel<S> {
        self.thread.kernel
    }
    pub fn process(&self) -> &'a Ref<Process<S>> {
        &self.program.process
    }
    /// For a personality that wants to [`post`](Thread::post) to it later. If its role keeps a clone, it drops
    /// that in [`ThreadRole::ending`], or the two keep each other for ever.
    pub fn thread(&self) -> &'a Ref<Thread<S>> {
        self.thread
    }
    pub fn regs(&mut self) -> &mut <S::A as Arch>::Regs {
        // SAFETY: `regs` points to the stack-pinned `Regs` in `Thread::live`, outliving `Cx`, and
        // only this thread accesses it (and `enter_wait` only reads it when no `&mut` borrow is live).
        unsafe { &mut *self.regs }
    }
    /// The caller's own active call registers (number, up to six arguments, `sp`, `pc`).
    pub fn current_call(&mut self) -> crate::WaitingIn {
        let regs = self.regs();
        let (nr, args) = regs.call_words();
        crate::WaitingIn::Call {
            nr: crate::RegWord::new(nr),
            args: args.map(crate::RegWord::new),
            sp: crate::RegWord::new(regs.sp()),
            pc: crate::RegWord::new(regs.pc()),
        }
    }
    /// Only a process sets its own code. The thread ends when it next leaves the kernel. It has been killed from
    /// now on, so until then each wait that a kill can end does so with [`Killed`], in this call too.
    pub fn end_process(&mut self, end: End) {
        self.program.process.ends_itself(&mut self.at, end)
    }
    /// Only this thread ends, when it next leaves the kernel. `own` is how its process has ended if all others have gone or are on their
    /// way by then, and nobody has ended it. Unlike after [`end_process`](Cx::end_process), the rest of this call can still wait.
    pub fn end_thread(&mut self, own: End) {
        if wrong!(ExitEndsAll) {
            return self.end_process(own);
        }
        self.goes = Some(own)
    }
    /// The program's vector state and its thread pointer. They are in the CPU while it's in the kernel, and not in
    /// [`regs`](Cx::regs).
    ///
    /// Never a part of its caller. The state is large, and the caller would keep the room for it until it's done (STACK).
    #[inline(never)]
    pub fn extra(&mut self, change: impl FnOnce(&mut <S::A as Arch>::Extra)) {
        let mut extra = Default::default();
        S::A::save_extra(&mut extra);
        change(&mut extra);
        if !wrong!(ExtraIsOnlyLookedAt) {
            S::A::load_extra(&extra)
        }
    }
    /// The state that a new program finds. Nobody needs the old one any more, so it isn't on the stack beside the new one, as in
    /// [`extra`](Cx::extra). `execve` goes very deep after this (STACK).
    pub fn begin_extra(&mut self) {
        fresh_extra::<S::A>()
    }
    /// Behind everybody who is ready. Returns at once if nobody is. It doesn't look for a kill, because whoever
    /// goes back to its program does. A thread that has been killed goes before all others, so it has its CPU again at
    /// once. A loop that may last therefore needs [`breathe`](Cx::breathe).
    ///
    /// Not while the caller has a turn that others wait for, such as a flag in a gate that says who copies. The locks
    /// can't tell. Those others would wait for whatever program runs next, and that may compute for ever. So a function
    /// that takes such a turn gets the token and the thread, and no `Cx`, or takes the turn with `cx.at`, which is lent
    /// out until the turn is given back. A stream's and a pipe's do.
    pub fn give_way(&mut self) {
        let cpu = ThisCpu::<S>::mine();
        cpu.slice_ended.set(false);
        cpu.voluntary_yield.set(true);
        (self.kernel().sched.give_way)(&mut self.at.lend(), Where::InTheKernel)
    }
    /// This thread may run on these CPUs from now on, and is on one of them when this returns. It says no, and changes nothing, if the
    /// machine has none of them.
    pub fn may_run_on(&mut self, set: CpuSet) -> bool {
        (self.kernel().sched.restrict_me)(set, &mut self.at)
    }
    /// The CPU that runs this thread just now.
    pub fn cpu(&self) -> CpuId {
        ThisCpu::<S>::mine().id()
    }
    /// How long this thread has had a CPU, until now, and what else is counted of it.
    /// Nobody waits for that: it's read without the queue's lock.
    pub fn used_by_the_thread(&self) -> Usage {
        (self.kernel().sched.usage_here)()
    }
    /// The same for all threads of this process together, and those that have gone.
    pub fn used_by_the_process(&mut self) -> Usage {
        self.kernel().used(self.process(), &mut self.at.lend())
    }
    /// For a mistake. If the machine has more than one CPU, the thread is queued and gets a CPU again, so many times.
    #[cfg(carrick_planted)]
    pub fn turns_for_nothing(&mut self, turns: u32) {
        (self.kernel().sched.turns_for_nothing)(&mut self.at, turns)
    }
    /// For long loops. A drain point and a look at the clock, then [`give_way`](Cx::give_way), and then a look for a kill.
    /// So it's also not for anybody who has a turn that others wait for.
    pub fn breathe(&mut self) -> Result<(), Killed> {
        S::pauses(&mut self.at.lend());
        if wrong!(LongLoopIsDeaf) {
            return Ok(());
        }
        self.me.word().alive()
    }
    /// Goes over a long range of the program's in portions of so many bytes, the last one of what is left. It [breathes](Cx::breathe)
    /// between two of them, so others have their turn and a kill ends it there. `each` has let go of every lock by then: it can't
    /// keep one, because `breathe` needs the token. As `breathe`, it isn't for anybody who has a turn that others wait for.
    ///
    /// Bare: a count of bytes.
    pub fn in_portions<E: From<Killed>>(
        &mut self,
        range: UserRange,
        portion: NonZeroUsize,
        mut each: impl FnMut(&mut Self, UserRange) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut rest = range;
        while !rest.is_empty() {
            let some = rest.len().min(portion.get());
            let (part, later) = must(rest.split_at(some), "it's no longer than the rest");
            each(self, part)?;
            rest = later;
            if !rest.is_empty() && !wrong!(PortionsNeverBreathe) {
                self.breathe()?
            }
        }
        Ok(())
    }
    /// These bytes of the calling program's memory, at most as many as [`Bytes`] can hold. Each is copied once, a page's worth at
    /// a time, with [`in_portions`](Cx::in_portions).
    ///
    /// Another thread may change the memory meanwhile. Then the copy has some of each. Whoever checks it checks the copy, and never
    /// reads the program's memory a second time.
    ///
    /// All the room is there before the first byte, and lies in one piece: [`Unfilled`]. [`NotTaken`] tells apart whether that is missing or
    /// a page of the program's own.
    pub fn bytes_from(&mut self, from: UserRange) -> Result<Bytes<S>, NotTaken> {
        const PORTION: NonZeroUsize = NonZeroUsize::new(PAGE).unwrap();
        let mut all = Unfilled::new(&mut self.at, from.len())?;
        self.in_portions(from, PORTION, |cx, part| {
            all.take(&mut cx.at, &cx.me, &cx.space, part)
                .map_err(NotTaken::from)
        })?;
        Ok(must(all.filled(), "each portion has come"))
    }
    /// Withdraws this thread's wall-clock observer and clears any pending [`WALL_CLOCK_ALERT`]
    /// without disturbing other alerts (such as signals).
    pub fn withdraw_wall_wait(&mut self) {
        let _ = self
            .kernel()
            .wall_waiters()
            .withdraw(&mut self.at, &self.thread.wall_node);
        let _ = self.me.word().take_alert(WALL_CLOCK_ALERT);
    }
    /// The one that the process has now. The thread's count on the old one goes after that.
    pub(crate) fn enter_new_space(&mut self) {
        self.space = ActiveSpace::enter(self.thread, &mut self.at, &self.program.process)
    }
    /// What is out of the kernel's memory, if nobody but this thread does anything just now: every other CPU sleeps, and no
    /// thread waits for one. Otherwise `None`, because somebody may be in the middle of something. So a test can say that a
    /// program that goes on has left nothing behind (CLEAN). The caller's own is in it too.
    ///
    /// It can't see what the host still has to do. A program has ended, and the host hasn't answered yet that one of its
    /// streams is closed: then that stream is in it, and so are its pages. Whoever compares two of these sees to it that no
    /// program with a pipe or a file has ended just before.
    ///
    /// Only for a test, so the kernel that ships doesn't have it, and stops.
    pub fn out_if_alone(&mut self) -> Option<Out> {
        let checks = self.kernel().sched.checks.as_ref();
        (must(checks, "only a checked build counts").out_if_alone)(&mut self.at)
    }
    /// Says whether the new program may run. The CPU's other registers are reset first, because the personality may set some of
    /// them for its program, such as the thread pointer. Those stay, also if it sleeps after that: the thread has a space by now, and
    /// whoever has one keeps these registers over a sleep.
    ///
    /// `payload` goes before anybody hears that the program has loaded, and so does `held`, which counts it.
    fn load(&mut self, payload: Ref<Bytes<S>>, held: Option<Held<S>>) -> bool {
        let is_reset_late = wrong!(TheResetComesAfterTheLoad);
        if !is_reset_late && !wrong!(NewProgramSeesOldVectors) {
            fresh_extra::<S::A>()
        }
        let is_late = wrong!(LoadsBeforeItBegins);
        if !is_late {
            self.role.begins(self)
        }
        let loaded = self.role.load(self, &payload);
        if is_late {
            self.role.begins(self)
        }
        if wrong!(APayloadIsKept) {
            let _for_ever = ManuallyDrop::new(payload);
        } else {
            drop(payload)
        }
        // Otherwise it goes here.
        let _too_long = wrong!(ADescriptionCountsTooLong).then_some(held);
        if is_reset_late {
            fresh_extra::<S::A>()
        }
        let process = self.process();
        process.has_loaded(&mut self.at, loaded).is_ok()
    }
    /// From where the other program was. It may have been killed by now, and [`run`](Cx::run) sees that.
    fn go_on(&mut self, copied: Ref<Copied<S>>) -> bool {
        if !wrong!(ChildSeesOldVectors) {
            S::A::load_extra(&copied.extra)
        }
        drop(copied);
        if wrong!(ChildSkipsTheLook) {
            let left = S::A::enter_user(self.regs());
            self.see_to(left)
        }
        true
    }
    /// One word of the program's memory, in one step, while the sole remaining thread is leaving
    /// its old space (`execve`). Same as [`Exiting::user_u32`], staying through kills on
    /// `Space::change`.
    ///
    /// Bare: a word of the program's, that means something only to its personality.
    pub fn user_u32_sole(
        &mut self,
        sole: &Sole,
        at: UserVa,
        op: UserOp,
    ) -> Result<u32, AccessError> {
        self.is_ours(sole);
        user_u32_in(&mut self.at, &self.me, &self.space, sole.staying(), at, op)
    }
    /// Reads `to.len()` bytes from `range` in the program's memory, in one copy, while the sole
    /// remaining thread is leaving its old space (`execve`). Same as [`Exiting::read_user`],
    /// staying through kills on `Space::change`.
    pub fn read_user_sole(
        &mut self,
        sole: &Sole,
        range: UserRange,
        to: &Racy<'_>,
    ) -> Result<(), AccessError> {
        self.is_ours(sole);
        read_user_in(
            &mut self.at,
            &self.me,
            &self.space,
            sole.staying(),
            range,
            to,
        )
    }
    /// The program runs, and whatever stops it is seen to, until its process has ended.
    fn run(&mut self) {
        let mut left_at = LeftAt::ACall;
        while self.may_go_on(left_at) {
            check(
                self.space.is_active(),
                "a CPU runs a program, and has another space than the program's",
            );
            S::memory().frames.check_all_is_back();
            let now = S::A::now();
            // Last of all, because the program may read the page at once.
            if let Some(page) = &self.program.process.clock {
                let (cpu, mut at) = ThisCpu::<S>::here(&mut self.at);
                let owed = self.program.process.container().owed();
                cpu.passes_the_door(&mut at, page, now, owed, &self.thread.kernel.times)
            } else if wrong!(EveryProgramComesOutForThePage) {
                let hz = self.thread.kernel.times.hz.get();
                ThisCpu::<S>::mine().alarm_by(Ticks(now.0 + hz / 250))
            }
            trace::<S>(now, Event::EnterUser, self.regs().pc(), 0);
            if !wrong!(NobodySaysThatItGoesIn) {
                self.thread.share.goes_in(now)
            }
            let went_in = now;
            let before = ThisCpu::<S>::mine()
                .turn
                .has_to_know()
                .then(|| self.regs().mark());
            let left = S::A::enter_user(self.regs());
            let now = S::A::now();
            trace::<S>(now, Event::LeaveUser, self.regs().pc(), 0);
            if !wrong!(NobodySaysThatItComesOut) {
                self.thread.share.comes_out(now)
            }
            left_at = LeftAt::of(&left.trap);
            let cpu = ThisCpu::<S>::mine();
            match left.trap {
                // As it was, nothing has run, whatever the clock says: the interrupt was there first. Or it turns in a circle.
                Trap::Pending => {
                    if let Some(before) = before {
                        let has_moved =
                            self.regs().mark() != before || wrong!(TheRegistersSayNothing);
                        let took = Ticks(now.0.saturating_sub(went_in.0));
                        cpu.program_stopped(if has_moved {
                            Stretch::Ran(took)
                        } else {
                            Stretch::Unmoved(took)
                        })
                    }
                }
                Trap::PageFault { .. } | Trap::Fault(_) if wrong!(AFaultIsNoStep) => (),
                Trap::Syscall { .. } | Trap::PageFault { .. } | Trap::Fault(_) => cpu.gets_on(),
            }
            self.see_to(left)
        }
    }
    /// After the last look at the thread's word, nothing sleeps and nothing clears `pending`. So whoever tells
    /// the thread something after that look ends the program's turn before it begins.
    fn may_go_on(&mut self, left_at: LeftAt) -> bool {
        loop {
            let early = wrong!(LooksBeforeItDrains).then(|| self.me.word().alive());
            // A call or a fault may have let an object go, and that one may end this very program. If it has set a
            // time, `enter_user` is back at once, and `catch_up` sees to that.
            if !wrong!(CallsErrandsWait) {
                drain_here::<S>(&mut self.at.lend())
            }
            // Before the look at the word, because this may take a while. Whoever has been killed comes here too.
            if ThisCpu::<S>::mine().has_a_rest() && !wrong!(ACallGoesBackWithARest) {
                finishes::<S>(&mut self.at.lend())
            }
            if wrong!(CallsTakeTheInterrupt) {
                let (cpu, mut at) = ThisCpu::<S>::here(&mut self.at);
                cpu.catch_up(&mut at, Where::AtTheDoor);
                cpu.came.set(false)
            }
            let word = self.me.word();
            if early.unwrap_or_else(|| word.alive()).is_err() || self.goes.is_some() {
                return false;
            }
            let alerts = word.take_attention();
            if alerts != Alerts::NONE {
                self.thread.not_in_call.store(1, Relaxed);
                self.role.attention(self, alerts);
                self.thread.not_in_call.store(0, Relaxed);
                if wrong!(EntersWithoutLookingAgain) {
                    return true;
                }
                continue;
            }
            // Each CPU may have a program that never calls. So whoever is ready gets this one now, and the control
            // thread gets one for every command. After that the word may say something new.
            if ThisCpu::<S>::mine().has_to_look() {
                (self.kernel().sched.give_way)(&mut self.at.lend(), Where::AtTheDoor);
                continue;
            }
            // Last, so that it's this CPU if the role finds nothing to do. What it does may sleep, and the thread is on another one after
            // that. So it's cleared first, and all of this begins again.
            //
            // The call is over by then: `has_to_look` ends it once. So a wake that this CPU still owes stays owed while the role does its
            // part, and if that sleeps, it's paid as the CPU takes the next thread.
            let got_a_cpu = &self.thread.got_a_cpu;
            if got_a_cpu.load(Relaxed) == 0 {
                return true;
            }
            got_a_cpu.store(0, Relaxed);
            self.thread.not_in_call.store(1, Relaxed);
            let may_have_slept = self.role.comes_back(self, left_at);
            self.thread.not_in_call.store(0, Relaxed);
            if !may_have_slept || wrong!(ComesBackOnlyOnce) {
                return true;
            }
        }
    }
    /// Its role sees to a mistake of the program's. The thread is in no call meanwhile, and `/proc` says so.
    fn has_trouble(&mut self, trouble: Trouble) {
        self.thread.not_in_call.store(1, Relaxed);
        self.role.trouble(self, trouble);
        self.thread.not_in_call.store(0, Relaxed);
    }
    fn see_to(&mut self, Left { trap, cause }: Left) {
        let role = self.role;
        match trap {
            Trap::Syscall { imm } => {
                count::<S>(Count::Call);
                ThisCpu::<S>::mine().calls.set(true);
                role.syscall(self, imm)
            }
            Trap::PageFault { va, access } => {
                S::is_about(Doing::Fault);
                count::<S>(Count::Fault);
                self.thread.has_fault.store(1, Relaxed);
                let done = self.space.resolve(&mut self.at, &self.me, va, access);
                self.thread.has_fault.store(0, Relaxed);
                match done {
                    Ok(refusal) => {
                        let is_forgotten = match refusal {
                            Refusal::Repaired => {
                                if wrong!(NoFaultIsAnErrand) {
                                    S::is_about_nothing()
                                }
                                false
                            }
                            Refusal::OldEntry => {
                                if !wrong!(AnOldEntryIsAnErrand) {
                                    S::is_about_nothing()
                                }
                                count::<S>(Count::StaleRefusal);
                                wrong!(AnOldEntryIsNoFault)
                            }
                        };
                        if !is_forgotten && !wrong!(AFaultIsntCounted) {
                            self.thread.share.has_got_a_page()
                        }
                    }
                    Err(TouchError::PastTheEnd) => {
                        if wrong!(TheEndIsAFault) {
                            let why = NoAccess::NothingThere;
                            self.has_trouble(Trouble::Memory {
                                va,
                                access,
                                why,
                                cause,
                            });
                            return;
                        }
                        self.has_trouble(Trouble::PastTheEnd { va, access, cause })
                    }
                    Err(TouchError::NoRoom) => {
                        self.has_trouble(Trouble::NoRoom { va, access, cause })
                    }
                    Err(TouchError::Fault(why)) => {
                        if !wrong!(FaultEndsNobody) {
                            self.has_trouble(Trouble::Memory {
                                va,
                                access,
                                why,
                                cause,
                            })
                        }
                    }
                    Err(TouchError::Killed(_)) => {} // it won't go on
                    Err(TouchError::NoMemory) if wrong!(NoMemoryIsAFault) => {
                        let why = NoAccess::NothingThere;
                        self.has_trouble(Trouble::Memory {
                            va,
                            access,
                            why,
                            cause,
                        })
                    }
                    Err(TouchError::NoMemory) if wrong!(NoMemoryEndsNobody) => {}
                    // No memory is left that could end for it.
                    Err(TouchError::NoMemory) => {
                        // Only a test wants that. Somebody else ends the process just before this thread can.
                        while self.thread.errand.is_late(Stumble::NoMemory)
                            && self.breathe().is_ok()
                        {}
                        let process = &self.program.process;
                        if wrong!(NoMemoryEndsTheContainer) {
                            return process.container().end(&mut self.at, Kill::OutOfMemory);
                        }
                        process.end(&mut self.at, Kill::OutOfMemory);
                    }
                }
            }
            Trap::Fault(fault) => self.has_trouble(Trouble::Cpu(fault, cause)),
            Trap::Pending if wrong!(ProgramHidesTheClock) => {
                S::A::cpu().pending.swap(0, SeqCst);
            }
            Trap::Pending => {
                let (cpu, mut at) = ThisCpu::<S>::here(&mut self.at);
                cpu.catch_up(&mut at, Where::AtTheDoor);
                if wrong!(GivesWayForNothing) {
                    cpu.came.set(true)
                }
            }
        }
    }
    /// How a thread goes (LEAVE). It says so in its process, which may have ended with that. Its role says farewell to the program, while the thread still has the memory. Then it lets go of that, and
    /// its CPU does too. After that it retires, and only the last one of its process does the rest.
    fn leave(self) {
        S::is_about(Doing::Leaves);
        if !wrong!(WhoLeavesOwesToo) {
            ThisCpu::<S>::mine().calls.set(false)
        } // whoever it wakes from here on isn't for its CPU to keep: it may still have much to do
        let Cx {
            mut at,
            me,
            space,
            thread,
            program,
            role,
            goes,
            ..
        } = self;
        let process = &program.process;
        // Whoever hears its farewell may go at once, and is later than this one.
        if !wrong!(WhoGoesLastSaysHow) {
            process.goes(&mut at, goes)
        }
        let mut exiting = Exiting {
            at,
            me,
            space,
            thread,
            process,
        };
        role.ending(&mut exiting);
        let Exiting {
            mut at, me, space, ..
        } = exiting;
        if wrong!(WhoGoesLastSaysHow) {
            process.goes(&mut at, goes)
        }
        if wrong!(RetiresWithTheMemory) {
            let goes = process.retires(&mut at, thread.id(), Retires::OfTheProgram);
            space.leave(thread, &mut at);
            if let Goes::Last(end, counts) = goes {
                process.last_out(at, &me, thread, (end, counts))
            }
            return;
        }
        space.leave(thread, &mut at);
        #[cfg(carrick_planted)]
        if wrong!(ALoanGoesWithTheLastThread) && process.has_another(&mut at.lend(), thread.id()) {
            process.hands_the_loan_on(&mut at, thread)
        }
        match process.retires(&mut at, thread.id(), Retires::OfTheProgram) {
            // The others may still be in its space. A lender doesn't wait for them, and it isn't alone there when it goes on.
            Goes::Others => {
                #[cfg(carrick_planted)]
                if wrong!(AThreadGoesWithItsLoan) {
                    return;
                }
                let loan = thread.gives_back(&mut at);
                #[cfg(carrick_planted)]
                let loan = if wrong!(AnyThreadGivesALoanBack) {
                    loan.or_else(|| process.somebodys_loan(&mut at))
                } else {
                    loan
                };
                if let Some(loan) = loan {
                    loan.release(&mut at)
                }
            }
            Goes::Last(end, counts) => process.last_out(at, &me, thread, (end, counts)),
        }
    }
}

/// A thread on its way out, which still has the program's memory. It has obeyed its kill, or has said that it wants to go. So nothing
/// here can wait for what may never come.
pub struct Exiting<'a, S: Sys> {
    at: At<'a, Top>,
    me: Current<'a, S>,
    space: ActiveSpace<S>,
    thread: &'a Ref<Thread<S>>,
    process: &'a Ref<Process<S>>,
}
impl<'a, S: Sys> Exiting<'a, S> {
    /// Good for any spinlock.
    pub fn at(&mut self) -> At<'_, Drain> {
        self.at.lend()
    }
    /// For a wait that ends by itself, such as one for a turn. It's killed already, so nothing else would end it.
    pub fn may_sleep(&mut self) -> (&mut At<'a, Top>, &Current<'a, S>) {
        (&mut self.at, &self.me)
    }
    /// Whether the whole process is on its way out, and not only this thread. If one of its threads is about to run another program, only the
    /// others go.
    pub fn its_process_ends(&mut self) -> bool {
        self.process.is_ending(&mut self.at)
    }
    /// The place that this thread has in its container. It counts until whoever takes it here drops it, and otherwise until the thread retires. So a
    /// personality that lets others see when a thread has gone can give the place back by then. `None` if somebody has taken it before, and for a thread
    /// that is its process's place too: that one [stays longer](crate::LastOut::place).
    pub fn place(&mut self) -> Option<OneThread<S>> {
        if wrong!(AThreadTakesNoPlaceAlong) {
            return None;
        }
        self.process.place_of(&mut self.at.lend(), self.thread.id())
    }
    /// Whether anybody else has this memory: another thread of this process, or a program that this one has lent it to or has it from.
    /// If not, nobody can read there any more what this thread would still write.
    ///
    /// Another thread may be on its way out too, and somebody may just be about to have the memory. So whoever needs an exact answer
    /// has to know that nobody comes or goes.
    ///
    /// A [hidden thread](crate::HiddenRole) counts too. So a program's last thread may write its last word there although nobody reads it any
    /// more, and that does no harm.
    pub fn others_have_this_memory(&mut self) -> bool {
        self.process
            .has_another(&mut self.at.lend(), self.thread.id())
            || self.space.others_have_it(&mut self.at)
    }
    /// One word of the program's memory, in one step. If its page is missing, that comes first. Says what was there.
    ///
    /// Bare: a word of the program's, that means something only to its personality.
    pub fn user_u32(&mut self, at: UserVa, op: UserOp) -> Result<u32, AccessError> {
        let (to, me, space, staying) = self.staying_parts();
        user_u32_in(to, me, space, staying, at, op)
    }
    /// Reads `to.len()` bytes from `range` in the program's memory, in one copy.
    pub fn read_user(&mut self, range: UserRange, to: &Racy<'_>) -> Result<(), AccessError> {
        let (at, me, space, staying) = self.staying_parts();
        read_user_in(at, me, space, staying, range, to)
    }
    fn staying_parts<'b>(
        &'b mut self,
    ) -> (
        &'b mut At<'a, Top>,
        &'b Current<'a, S>,
        &'b Space<S>,
        Staying<'b>,
    ) {
        // SAFETY: `Exiting` exists only for a thread that is leaving its space.
        let staying = unsafe { Staying::new() };
        (&mut self.at, &self.me, &self.space, staying)
    }
    pub fn space(&self) -> SpaceNr {
        self.space.number()
    }
    pub fn container(&self) -> ContainerNr {
        self.process.container().number()
    }
    /// As [`Space::whose`].
    pub fn whose(&mut self, at: UserVa) -> Option<(Whose, Rights)> {
        self.space.whose(&mut self.at, &self.me, at)
    }
    /// For long loops (such as walking a robust list): a drain point, a look at the clock, and if this CPU's slice ended, a turn for
    /// whoever waits. No kill ends the loop, because the thread is on its way out already.
    pub fn pauses(&mut self) {
        S::pauses(&mut self.at.lend())
    }
    /// There was no memory for something that others may wait for. So the process ends, as one that can't have a page.
    pub fn has_no_memory(&mut self) {
        self.process.end(&mut self.at, Kill::OutOfMemory)
    }
}

/// Tries the CPU's own access first. If that fails, the page may be there all the same, and only this space's entry for it is missing, as in
/// a child that hasn't touched it since the fork. Then `through_its_frame` does it, which takes no memory. If the page isn't there,
/// `repair` waits for one like anybody else.
fn user_access<T>(
    at: &mut At<'_, Top>,
    try_cpu: impl FnOnce() -> Option<T>,
    through_its_frame: impl FnOnce(&mut At<'_, Top>) -> Option<T>,
    repair: impl FnOnce(&mut At<'_, Top>) -> Result<T, AccessError>,
) -> Result<T, AccessError> {
    if let Some(done) = try_cpu() {
        return Ok(done);
    }
    if let Some(done) = through_its_frame(at) {
        return Ok(done);
    }
    repair(at)
}
/// What [`Arch::user_u32`] does, to a number of a program that this CPU has no address for.
///
/// Bare: a word of the program's, that means something only to its personality.
#[expect(
    clippy::disallowed_types,
    reason = "its partners are the programs that have the page"
)]
fn does(op: UserOp, number: &AtomicU32) -> u32 {
    match op {
        UserOp::Load => number.load(SeqCst),
        UserOp::CompareAndSwap { .. } if wrong!(AMarkThroughTheFrameIsLost) => number.load(SeqCst),
        UserOp::CompareAndSwap { old, new } => {
            let (Ok(was) | Err(was)) = number.compare_exchange(old, new, SeqCst, SeqCst);
            if wrong!(ALostSwapSaysItsDone) {
                return old;
            }
            was
        }
    }
}

/// [`Exiting::user_u32`] and [`Cx::user_u32_sole`] have the rules.
///
/// Bare: a word of the program's, that means something only to its personality.
fn user_u32_in<S: Sys>(
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    space: &Space<S>,
    staying: Staying<'_>,
    addr: UserVa,
    op: UserOp,
) -> Result<u32, AccessError> {
    let access = match op {
        UserOp::Load => Access::Read,
        UserOp::CompareAndSwap { .. } => Access::Write,
    };
    // Each round but the first comes after a repair that has worked. Only another thread can undo that.
    loop {
        if let Some(before) = user_access(
            at,
            || S::A::user_u32(addr, op).ok().map(Some),
            |at| {
                let place = (addr, size_of::<u32>());
                let does = |bytes: &Racy<'_>| Some(does(op, bytes.view(0)?));
                space.with_what_is_there(at, me, place, access, does)
            },
            |at| {
                let done = space.resolve_staying(at, me, staying, addr, access);
                done.map_err(|why| match why {
                    TouchError::Killed(why) => AccessError::Killed(why),
                    TouchError::NoMemory => AccessError::NoMemory,
                    TouchError::Fault(_) | TouchError::PastTheEnd | TouchError::NoRoom => {
                        AccessError::Fault { done: 0 }
                    }
                })?;
                Ok(None)
            },
        )? {
            return Ok(before);
        }
    }
}

fn read_user_in<S: Sys>(
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    space: &Space<S>,
    staying: Staying<'_>,
    range: UserRange,
    to: &Racy<'_>,
) -> Result<(), AccessError> {
    check(to.len() <= range.len(), "a copy longer than what is left");
    let Some(start) = range.first() else {
        return Ok(());
    };
    if to.is_empty() {
        return Ok(());
    }
    user_access(
        at,
        || {
            // SAFETY: `range` is a `UserRange` with `to.len() <= range.len()`, so all bytes are
            // in the user half, and `space` is the thread's active space.
            let left = unsafe { S::A::read_user(to.as_ptr().as_ptr(), start, to.len()) };
            if left == 0 {
                count::<S>(Count::Copy);
                Some(())
            } else {
                None
            }
        },
        |at| {
            // A record may go on in the next page.
            let (mut from, mut done) = (range, 0);
            while done < to.len() {
                let start = from.first()?;
                let in_this_page = PAGE - index(start.get() % PAGE as u64);
                let len = in_this_page.min(to.len() - done);
                let ours = to.part(done, len)?;
                let copy = |bytes: &Racy<'_>| bytes.move_to(&ours);
                space.with_what_is_there(at, me, (start, len), Access::Read, copy)?;
                if wrong!(ARecordEndsWithItsPage) {
                    break;
                }
                (_, from) = from.split_at(len)?;
                done += len
            }
            count::<S>(Count::Copy);
            Some(())
        },
        |at| Transfer::new(space, range).get_staying(at, me, staying, to),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Somebody else has changed the number since the caller has looked. Then it stays as it is, and the caller hears what it says now, as it
    /// would from the CPU. Otherwise a leaving thread would take a lock for marked that it hasn't marked, and whoever waits there sleeps on.
    #[test]
    fn a_swap_that_comes_too_late_says_so() {
        let number = AtomicU32::new(7);
        let swap = |old, new| does(UserOp::CompareAndSwap { old, new }, &number);
        assert_eq!(swap(6, 9), 7, "it says that it has swapped");
        assert_eq!(number.load(SeqCst), 7, "it has swapped all the same");
        assert_eq!(swap(7, 9), 7);
        assert_eq!(does(UserOp::Load, &number), 9);
    }
}
