//! Threads, and what kernel code running on one can reach.
use crate::{
    First, Kernel, Launch, Personality, Process, ThisCpu, ThreadRole, Trouble, drain_here,
    trace::{count, trace},
};
use carrick_arch::{Arch, KernelStack, Trap, UserRegs, UserVa};
use carrick_mem::{AccessError, Pooled, Ref, Space, Sys, UserRange};
use carrick_sync::{
    Alert, Alerts, At, AtomPtr, Current, Drain, Keep, Killed, Law, Level, Locked, MembersL,
    ObjectL, Spin, Top, Word,
};
use carrick_wire::{Count, End, Event, Racy, check, must, wrong};
use core::{
    marker::PhantomData,
    ops::Deref,
    ptr::null_mut,
    sync::atomic::Ordering::{Relaxed, SeqCst},
};

/// The core's own number for a thread. A program never sees it. The first is 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ThreadId(pub u64);

/// Its stack belongs to the scheduler, which takes it back once the thread has left it for good.
pub struct Thread<S: Sys> {
    id: ThreadId,
    word: Word<S>,
    kernel: &'static Kernel<S>,
    /// Only a thread that has one can make a [`Cx`].
    pub(crate) program: Option<Program<S>>,
    begin: Locked<NotYet<S>, ObjectL, S>,
    /// What the CPU's user addresses mean while this thread runs, for the scheduler. Null if it uses none.
    /// It is the thread's own count, from [`Ref::into_raw`](Keep::into_raw), and only the thread changes it.
    pub(crate) space: S::Ptr<Space<S>>,
}
/// What a thread runs, on whose behalf.
pub(crate) struct Program<S: Sys> {
    pub(crate) process: Ref<Process<S>>,
    pub(crate) role: Ref<dyn ThreadRole<S>>,
}
/// What a new thread does.
pub(crate) enum Begin<S: Sys> {
    /// Something for the kernel itself.
    Kernel(First<S>),
    /// It loads a program into its new process, and then runs it.
    Load(&'static dyn Personality<S>, Launch<S>),
    Copy(<S::A as Arch>::Regs, Ref<Copied<S>>),
}
pub struct Copied<S: Sys>(pub(crate) Locked<Extra<S>, ObjectL, S>);
pub(crate) struct Extra<S: Sys>(pub(crate) <S::A as Arch>::Extra);
impl<S: Sys> Law for Extra<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for Copied<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// Here until the thread begins.
struct NotYet<S: Sys>(Option<Begin<S>>, Option<KernelStack>);
impl<S: Sys> Law for NotYet<S> {
    /// Nothing waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for Thread<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        if let Some(stack) = self.begin.with(at, |begin, _| begin.1.take()) {
            S::memory().stacks.give(at, stack)
        }
        check(
            self.space.load(Relaxed).is_null(),
            "a thread went and kept its space",
        );
    }
}
impl<S: Sys> Thread<S> {
    pub(crate) fn new(
        kernel: &'static Kernel<S>,
        id: ThreadId,
        seat: S::Seat,
        program: Option<Program<S>>,
        begin: Begin<S>,
    ) -> Thread<S> {
        Thread {
            id,
            word: Word::new(seat),
            kernel,
            program,
            begin: Locked::new(NotYet(Some(begin), None)),
            space: S::Ptr::new(null_mut()),
        }
    }
    pub fn id(&self) -> ThreadId {
        self.id
    }
    /// Only the thread's own personality posts, because only it knows what the bits mean.
    pub fn post<H: Level>(&self, at: &mut At<'_, H>, bit: Alert) {
        self.word.post(at, bit)
    }
    pub(crate) fn word(&self) -> &Word<S> {
        &self.word
    }
    pub(crate) fn seat(&self) -> &S::Seat {
        self.word.seat()
    }
    /// For its process, which has ended. It leaves as soon as it has a CPU.
    pub(crate) fn kill(&self, at: &mut At<'_, MembersL>) {
        self.word.kill(at)
    }
    /// It has been killed by somebody else, and may wait for a CPU. Nobody goes before it.
    pub(crate) fn hurry(&self, at: &mut At<'_, MembersL>) {
        (self.kernel.sched.hurry)(self.seat(), at)
    }
    /// It never keeps a CPU for long: it is the kernel's own, or on its way out. So the scheduler lets it go
    /// first. Whoever runs programs that only compute can still end them.
    pub(crate) fn is_prompt(&self) -> bool {
        let own = self.program.is_none() && !wrong!(CommandsWaitTheirTurn);
        own || self.word.alive().is_err() && !wrong!(KilledSleeperWaitsItsTurn)
    }

    /// All that the thread does, on its own new stack. When this returns, it has nothing left but the
    /// stack.
    pub(crate) fn live(this: &Ref<Self>) {
        // SAFETY: a new stack holds no lock, and has no other token. The scheduler calls this on the thread
        // itself.
        let (mut at, me) = unsafe { (At::enter(), Current::new(&this.word)) };
        let begin = this.begin.with(&mut at, |begin, _| begin.0.take());
        match must(begin, "a thread began twice") {
            Begin::Kernel(first) => first(&mut at, &me, this.kernel),
            Begin::Load(kind, what) => {
                let program = must(this.program.as_ref(), "a thread loads, and has no process");
                Self::run_program(this, at, me, program, kind, what);
            }
            Begin::Copy(mut regs, extra) => {
                let program = must(this.program.as_ref(), "a thread loads, and has no process");
                let mut cx = Cx {
                    space: ActiveSpace::enter(this, &mut at, &program.process),
                    at,
                    me,
                    thread: this,
                    program,
                    regs: &mut regs,
                };
                extra.0.with(&mut cx.at, |extra, _| S::A::load_extra(&extra.0));
                drop(extra);
                cx.run();
                cx.leave()
            }
        }
    }
    fn run_program<'a>(
        this: &'a Ref<Self>,
        mut at: At<'a, Top>,
        me: Current<'a, S>,
        program: &'a Program<S>,
        kind: &dyn Personality<S>,
        what: Launch<S>,
    ) {
        let nowhere = must(UserVa::new(0), "zero is a user address");
        let mut regs = UserRegs::start(nowhere, nowhere);
        let mut cx = Cx {
            space: ActiveSpace::enter(this, &mut at, &program.process),
            at,
            me,
            thread: this,
            program,
            regs: &mut regs,
        };
        let loaded = kind.load(&mut cx, &what);
        drop(what);
        if program.process.has_loaded(&mut cx.at, loaded).is_ok() {
            cx.run()
        }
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
    /// The thread, and the CPU that it's on, use the process's space from now on.
    fn enter(thread: &Thread<S>, at: &mut At<'_, Top>, process: &Process<S>) -> Self {
        let space = process.current_space(at).into_raw();
        thread.space.store(space.as_ptr(), Relaxed);
        let (cpu, _) = ThisCpu::here(at);
        // SAFETY: the count goes into `space` here, and `leave` clears `Thread::space` before it goes.
        unsafe {
            cpu.enter(space);
            ActiveSpace {
                space: Ref::from_raw(space),
                here: PhantomData,
            }
        }
    }
    /// Neither uses it any more.
    fn leave(self, thread: &Thread<S>, at: &mut At<'_, Top>) {
        thread.space.store(null_mut(), Relaxed);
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

impl<S: Sys> ActiveSpace<S> {
    pub(crate) fn change(&mut self, thread: &Thread<S>, at: &mut At<'_, Top>, new: Ref<Space<S>>) -> Ref<Space<S>> {
        let new = new.into_raw();
        thread.space.store(new.as_ptr(), Relaxed);
        let (cpu, _) = ThisCpu::here(at);
        // SAFETY: as in `enter`.
        unsafe {
            cpu.enter(new);
            core::mem::replace(&mut self.space, Ref::from_raw(new))
        }
    }
}
impl<S: Sys> Thread<S> {
    pub(crate) fn keep_stack(&self, at: &mut At<'_, Top>, stack: KernelStack) {
        self.begin.with(at, |begin, _| begin.1 = Some(stack))
    }
    pub(crate) fn take_stack<H: Level>(&self, at: &mut At<'_, H>) -> Option<KernelStack> {
        self.begin.with(at, |begin, _| begin.1.take())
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
    regs: &'a mut <S::A as Arch>::Regs,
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
        self.regs
    }
    /// Only a process sets its own code. The thread ends when it next leaves the kernel. It has been killed from
    /// now on, so until then each wait that a kill can end does so with [`Killed`], in this call too.
    pub fn end_process(&mut self, end: End) {
        self.program.process.ends_itself(&mut self.at, end)
    }
    /// The program's vector state and its thread pointer. They are in the CPU while it's in the kernel, and not in
    /// [`regs`](Cx::regs).
    pub fn extra(&mut self, change: impl FnOnce(&mut <S::A as Arch>::Extra)) {
        let mut extra = Default::default();
        S::A::save_extra(&mut extra);
        change(&mut extra);
        S::A::load_extra(&extra)
    }
    /// Behind everybody who is ready. Returns at once if nobody is. It doesn't look for a kill, because whoever
    /// goes back to its program does.
    pub fn give_way(&mut self) {
        (self.kernel().sched.give_way)(&mut self.at)
    }
    /// For long loops. A drain point, then [`give_way`](Cx::give_way), and then a look for a kill.
    pub fn breathe(&mut self) -> Result<(), Killed> {
        drain_here::<S>(&mut self.at.lend());
        self.give_way();
        self.me.word().alive()
    }
    /// The program runs, and whatever stops it is seen to, until its process has ended.
    fn run(&mut self) {
        if !wrong!(NewProgramSeesOldVectors) {
            S::A::load_extra(&Default::default())
        }
        while self.may_go_on() {
            check(
                self.space.is_active(),
                "a CPU runs a program, and has another space than the program's",
            );
            trace::<S>(Event::EnterUser, self.regs.pc(), 0);
            let trap = S::A::enter_user(self.regs);
            trace::<S>(Event::LeaveUser, self.regs.pc(), 0);
            self.see_to(trap)
        }
    }
    /// After the last look at the thread's word, nothing sleeps and nothing clears `pending`. So whoever tells
    /// the thread something after that look ends the program's turn before it begins.
    fn may_go_on(&mut self) -> bool {
        loop {
            let early = wrong!(LooksBeforeItDrains).then(|| self.me.word().alive());
            // A call or a fault may have let an object go, and that one may end this very program. If it has set a
            // time, `enter_user` is back at once, and `catch_up` sees to that.
            if !wrong!(CallsErrandsWait) {
                drain_here::<S>(&mut self.at.lend())
            }
            if wrong!(CallsTakeTheInterrupt) {
                let (cpu, mut at) = ThisCpu::<S>::here(&mut self.at);
                cpu.catch_up(&mut at);
                cpu.came.set(false)
            }
            let word = self.me.word();
            if early.unwrap_or_else(|| word.alive()).is_err() {
                return false;
            }
            let alerts = word.take_attention();
            if alerts != Alerts::NONE {
                self.program.role.attention(self, alerts);
                if wrong!(EntersWithoutLookingAgain) {
                    return true;
                }
                continue;
            }
            // Each CPU may have a program that never calls. So whoever is ready gets this one now, and the control
            // thread gets one for every command. After that the word may say something new.
            if !ThisCpu::<S>::mine().came.take() {
                return true;
            }
            (self.kernel().sched.give_way)(&mut self.at)
        }
    }
    fn see_to(&mut self, trap: Trap) {
        let role = &self.program.role;
        match trap {
            Trap::Syscall { imm } => {
                count::<S>(Count::Call);
                role.syscall(self, imm)
            }
            Trap::PageFault { va, access } => {
                count::<S>(Count::Fault);
                match self.space.resolve(&mut self.at, &self.me, va, access) {
                    Ok(()) => {}
                    Err(AccessError::Fault { .. }) => {
                        if !wrong!(FaultEndsNobody) {
                            role.trouble(self, Trouble::Memory { va, access })
                        }
                    }
                    Err(AccessError::Killed(_)) => {} // it won't go on
                    // Whoever needed the page dies of it, until slice 5 picks a better victim.
                    Err(AccessError::NoMemory) => todo!("slice 2, F2: it ends as `OutOfMemory`"),
                }
            }
            Trap::Fault(fault) => role.trouble(self, Trouble::Cpu(fault)),
            Trap::Pending if wrong!(ProgramHidesTheClock) => {
                S::A::cpu().pending.swap(0, SeqCst);
            }
            Trap::Pending => {
                let (cpu, mut at) = ThisCpu::<S>::here(&mut self.at);
                cpu.catch_up(&mut at);
                if wrong!(GivesWayForNothing) {
                    cpu.came.set(true)
                }
            }
        }
    }
    /// How a thread goes (LEAVE). In slice 1 every thread is its process's last.
    fn leave(self) {
        let Cx {
            at,
            me,
            space,
            thread,
            program,
            ..
        } = self;
        let mut exiting = Exiting { at, me, thread };
        program.role.ending(&mut exiting);
        let Exiting { mut at, .. } = exiting;
        // What it has dropped ends now. So a pipe's last writer goes before the process's role ends.
        if !wrong!(ThreadsErrandsWait) {
            drain_here::<S>(&mut at.lend())
        }
        space.leave(thread, &mut at);
        program.process.last_out(at);
    }
}

/// A thread on its way out. It has already obeyed its kill, so nothing here can be cut short, and
/// nothing can wait for what may never come.
pub struct Exiting<'a, S: Sys> {
    at: At<'a, Top>,
    me: Current<'a, S>,
    thread: &'a Thread<S>,
}
impl<S: Sys> Exiting<'_, S> {
    /// Good for any spinlock.
    pub fn at(&mut self) -> At<'_, Drain> {
        self.at.lend()
    }
    /// Uses a reserve of frames that nothing else can. Returns how many bytes were *not* written.
    pub fn put(&mut self, to: UserRange, from: &Racy<'_>) -> usize {
        todo!("slice 4: exit's reserve")
    }
}
impl<S: Sys> Thread<S> {
    pub(crate) fn start_soon<L: Spin>(this: &Ref<Self>, at: &mut At<'_, L>, stack: KernelStack) {
        (this.kernel.sched.prepare)(this.clone(), stack);
        // SAFETY: once, and just prepared.
        unsafe { this.word.begin(at) }
    }
}
