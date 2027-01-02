//! What the kernel knows of Linux: how a program starts, what its calls do, and how it ends.
use crate::{
    LinuxRegs,
    about::{self, About, OfTheMemory},
    at_file::AtFiles,
    bell::Bell,
    counter::Counters,
    descriptors::{Closing, OpenFile},
    door,
    epoll::{self, Sets},
    family::{BEGINS, Families, Family, Goes, Member},
    farewell::{self, Leaves},
    fifo::Fifos,
    files,
    futex::Futexes,
    launch, memory,
    mounting::Trees,
    news::News,
    node::{Mounts, Node, Place},
    paths,
    pipe::{self, Pipes},
    proc::Proc,
    process,
    regs::Heard,
    rseq, signal,
    streams::{self, Streams},
    table::{Going, LastTable, Table},
};
use carrick_arch::{Arch, UserFault, UserRegs};
use carrick_files::AsTree;
use carrick_kernel::{lookout::Lookouts, *};
use carrick_linux_abi::{Errno, Features, ItsMemory, LINUX, Payload, Signal, Status, ThreadName};
use carrick_mem::{Bytes, Pool, Pooled, Ref, Sys, TakeError, as_dyn};
use carrick_sync::{Alerts, At, Drain, Top};
use carrick_wire::{Doing, End, PersonalityName, StartError, must, wrong};
use core::fmt::Write;

/// For one kernel. `door` has its calls, and those that nobody has written yet answer ENOSYS.
pub struct Linux<S: Sys> {
    /// They have a place of their own. With them in here, making one of these took too much of the stack.
    families: &'static Families<S>,
    threads: Pool<LinuxThread<S>>,
    processes: Pool<LinuxProcess<S>>,
    /// For the same reason as the families.
    pub(crate) pools: &'static Pools<S>,
    /// What is mounted over an image.
    pub(crate) trees: &'static Trees<S>,
    /// What is kept at files.
    pub(crate) at_files: AtFiles<S>,
    pub(crate) pipes: Pipes<S>,
    pub(crate) fifos: Fifos<S>,
    /// Each shows its timer to the check of an idle machine: a file may belong to many processes.
    pub(crate) bells: Pool<Bell<S>>,
    futexes: Futexes<S>,
    pub(crate) sets: Lookouts<Sets, S>,
    pub(crate) counters: Counters<S>,
    /// For the same reason as the families.
    pub(crate) streams: &'static Streams<S>,
}
/// Where the objects are made that processes have of files and folders.
pub(crate) struct Pools<S: Sys> {
    pub(crate) files: Pool<OpenFile<S>>,
    pub(crate) tables: Pool<Table<S>>,
    pub(crate) mounts: Pool<Mounts<S>>,
    stands: Pool<paths::Stand<S>>,
    pub(crate) procs: Pool<AsTree<Proc<S>>>,
    pub(crate) news: Pool<News<S>>,
}
impl<S: Sys> Pools<S> {
    fn new() -> Self {
        Pools {
            files: Pool::new::<S>(),
            tables: Pool::new::<S>(),
            mounts: Pool::new::<S>(),
            stands: Pool::new::<S>(),
            procs: Pool::new::<S>(),
            news: Pool::new::<S>(),
        }
    }
}
/// What has a place of its own.
struct Kept<S: Sys> {
    families: &'static Families<S>,
    pools: &'static Pools<S>,
    trees: &'static Trees<S>,
    streams: &'static Streams<S>,
}
impl<S: Sys> Linux<S> {
    /// On a stack frame of its own: its parts are there beside the whole of it, and [`Kinds::link`] has the whole once more.
    ///
    /// [`Kinds::link`]: carrick_kernel::Kinds::link
    #[inline(never)]
    pub fn new(kinds: &Kinds<S>, at: &mut At<'_, Top>) -> Result<Self, TakeError> {
        Ok(Linux::with(
            Futexes::new(kinds, at)?,
            Pool::listed::<S, _>(at)?,
            epoll::all_sets(kinds, at)?,
            Counters::new(kinds.rests()),
            Self::keeps(kinds, at)?,
        ))
    }
    fn keeps_families(
        kinds: &Kinds<S>,
        at: &mut At<'_, Top>,
    ) -> Result<&'static Families<S>, TakeError> {
        S::memory().keep(at, Families::new(kinds.rests()))
    }
    #[inline(never)]
    fn keeps(kinds: &Kinds<S>, at: &mut At<'_, Top>) -> Result<Kept<S>, TakeError> {
        Ok(Kept {
            families: Self::keeps_families(kinds, at)?,
            pools: Self::keeps_pools(at)?,
            trees: Self::keeps_trees(kinds, at)?,
            streams: S::memory().keep(at, Streams::default())?,
        })
    }
    /// On a stack frame of its own, as the trees.
    #[inline(never)]
    fn keeps_pools(at: &mut At<'_, Top>) -> Result<&'static Pools<S>, TakeError> {
        S::memory().keep(at, Pools::new())
    }
    #[inline(never)]
    fn keeps_trees(kinds: &Kinds<S>, at: &mut At<'_, Top>) -> Result<&'static Trees<S>, TakeError> {
        let secret = kinds.random(at);
        S::memory().keep(at, Trees::new(secret))
    }
    /// All but these is there without memory.
    fn with(
        futexes: Futexes<S>,
        bells: Pool<Bell<S>>,
        sets: Lookouts<Sets, S>,
        counters: Counters<S>,
        Kept {
            families,
            pools,
            trees,
            streams,
        }: Kept<S>,
    ) -> Self {
        Linux {
            bells,
            futexes,
            sets,
            counters,
            families,
            pools,
            trees,
            streams,
            threads: Pool::new::<S>(),
            processes: Pool::new::<S>(),
            at_files: AtFiles::new(),
            pipes: Pipes::default(),
            fifos: Fifos::default(),
        }
    }
}
impl<S: Sys> Linked<S> for Linux<S>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    fn make(kinds: &Kinds<S>, at: &mut At<'_, Top>) -> Result<Self, TakeError> {
        Linux::new(kinds, at)
    }
}
impl<S: Sys> Linux<S> {
    fn roles(
        &'static self,
        at: &mut At<'_, Top>,
        process: Ref<LinuxProcess<S>>,
        thread: impl FnOnce(Ref<LinuxProcess<S>>) -> LinuxThread<S>,
    ) -> Result<Roles<S>, TakeError>
    where
        <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
    {
        let thread = Ref::new(at, &self.threads, thread(process.clone()))?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<S>),
            thread: as_dyn!(thread, dyn ThreadRole<S>),
        })
    }
}
impl<S: Sys> LinuxThread<S> {
    /// What others can ask about its process.
    pub(crate) fn about(&self) -> &About<S> {
        &self.process.family.member.about
    }
    /// Per-thread `prctl(2)` settings owned by this thread (`PR_SET_NAME`, `PR_SET_NO_NEW_PRIVS`,
    /// `PR_SET_KEEPCAPS`, `PR_SET_TIMERSLACK`, `PR_MCE_KILL`).
    pub(crate) fn about_thread(&self) -> &about::OfThread<S> {
        &self.about
    }
    pub(crate) fn futexes(&self) -> &'static Futexes<S> {
        &self.process.linux.futexes
    }
    /// Its process's signals, bound to this thread.
    pub(crate) fn signals(&self) -> signal::ForThread<'_, S> {
        signal::ForThread::new(&self.process.family.member, self.family.called.nth())
    }
    /// What a child of this process starts with, which `member` will be in its family, and its first thread `family`. Whoever
    /// gives a part something that a fork doesn't just copy says here what becomes of it: its `clone` no longer builds then, or
    /// isn't enough.
    ///
    /// A function of its own, so that a fork doesn't keep the room in which these parts are put together. It's over before the fork goes on,
    /// and that goes deeper than anything else (STACK).
    #[inline(never)]
    pub(crate) fn copy(
        &self,
        cx: &mut Cx<'_, S>,
        member: &Ref<Member<S>>,
        family: process::OfThread<S>,
        as_a: &process::AsAChild,
    ) -> Result<Roles<S>, Early>
    where
        <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
    {
        let LinuxProcess {
            linux,
            features,
            family: _,
            // The child's own, for its last thread.
            files: _,
            pipe,
            paths,
            memory,
            streams,
        } = &*self.process;
        let features = if wrong!(AChildGetsEverything) {
            Features::EVERYTHING
        } else {
            *features
        };
        let files = if wrong!(AChildStartsWithThree) {
            files::OfThread::first(
                &mut cx.at,
                (&linux.pools.tables, &linux.pools.files),
                &[None, None, None],
            )?
        } else {
            self.files.copy(cx, self)?
        };
        let at = &mut cx.at;
        if wrong!(AChildOpensItsOwn) {
            files.opens_its_own_input(at, &linux.pools.files)?
        }
        let process = LinuxProcess {
            linux,
            features,
            family: process::OfProcess {
                member: member.clone(),
            },
            files: LastTable::new(),
            pipe: pipe.clone(),
            paths: paths.copy(at, &linux.pools.stands, as_a.stands)?,
            memory: memory.clone(),
            streams: streams.clone(),
        };
        // Two that run beside each other can't have one other stack: sigaltstack(2).
        let signal = if as_a.runs_beside_in_one_memory() && !wrong!(AStackWithTwoOwners) {
            signal::OfThread::default()
        } else {
            self.signal.copy(at)
        };
        let about = self.about.for_a_child(at);
        // A child in the same memory would write its CPU into the record of its parent.
        let rseq = if as_a.is_in_its_memory() && !wrong!(AVforkKeepsTheRecord) {
            rseq::OfThread::none()
        } else {
            self.rseq.copy()
        };
        let thread = |process| LinuxThread {
            process,
            family,
            files,
            pipe: self.pipe.clone(),
            memory: self.memory.clone(),
            signal,
            about,
            rseq,
        };
        let process = Ref::new(at, &linux.processes, process)?;
        if !wrong!(AChildIsNotCounted) {
            process.paths.comes(at)
        }
        Ok(linux.roles(at, process, thread)?)
    }
    /// Another thread of this process, which `family` is about. It has all that the process has. Whoever gives a part something that a
    /// new thread must not find says here what becomes of it.
    pub(crate) fn beside(
        &self,
        at: &mut At<'_, Top>,
        family: process::OfThread<S>,
    ) -> Result<Ref<dyn ThreadRole<S>>, TakeError>
    where
        <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
    {
        let LinuxThread {
            process,
            family: _,
            files,
            pipe,
            memory,
            signal,
            about,
            rseq: _,
        } = self;
        let thread = LinuxThread {
            process: process.clone(),
            family,
            files: files.beside(),
            pipe: pipe.clone(),
            memory: memory.clone(),
            signal: signal.beside(at),
            about: about.for_a_thread(at),
            rseq: rseq::OfThread::none(),
        };
        let thread = Ref::new(at, &process.linux.threads, thread)?;
        Ok(as_dyn!(thread, dyn ThreadRole<S>))
    }
    /// The process becomes another program: execve(2). Nobody else is in it any more. Whoever gives a part something that the
    /// next program must not find says here what becomes of it. `memory` and `name` are the new one's.
    pub(crate) fn begin_again(
        &self,
        at: &mut At<'_, Top>,
        memory: Ref<OfTheMemory<S>>,
        before: ItsMemory,
        name: ThreadName,
    ) {
        let LinuxThread {
            process,
            family,
            files: _,
            pipe: _,
            memory: _,
            signal: its_signals,
            about,
            rseq,
        } = self;
        let LinuxProcess {
            linux: _,
            features: _,
            family: process::OfProcess { member },
            // There may be very many, so `execve` closes them once a kill may come in between.
            files: _,
            pipe: _,
            // Nor does the folder that it's in: execve(2).
            paths: _,
            memory: _,
            // It stays in its network, and the sockets go with their files.
            streams: _,
        } = &**process;
        // That place was in the old memory.
        family.will_clear(at, None);
        member.begins_again(at);
        // A child may end just before this. If the old program had SA_NOCLDWAIT, it leaves nothing then. On Linux that happens too: 86 times
        // in 40,000 tries (6.12, x86-64).
        member.signals.begin_again(at, family.called.nth(), name);
        its_signals.begin_again(at);
        rseq.begin_again();
        about.begin_again(at);
        member.about.begin_again(at, memory, before)
    }
}
impl<S: Sys> Linux<S>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    /// A program is a file of an image, and so is all that it can see. The host has written it. If it's no image, that is no
    /// program either.
    #[inline(never)]
    fn root_of(what: &Launch<S>) -> Result<Place<S>, StartError> {
        let image = what.image.ok_or(StartError::BadProgram)?;
        let root = Node::root_of(image).or(Err(StartError::BadProgram))?;
        Ok(Mounts::only_root(root))
    }
    /// It has a place of its own on the stack only until it is in its object.
    #[inline(never)]
    fn first_process(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
        features: Features,
    ) -> Result<Ref<LinuxProcess<S>>, StartError> {
        let root = Self::root_of(what)?;
        let member = self.families.first(at)?;
        let process = LinuxProcess {
            linux: self,
            features,
            family: process::OfProcess { member },
            files: LastTable::new(),
            pipe: Default::default(),
            paths: paths::OfProcess::new(at, &self.pools.stands, root)?,
            memory: Default::default(),
            streams: streams::OfProcess::new(at, self.streams)?,
        };
        let process = Ref::new(at, &self.processes, process)?;
        process.paths.comes(at);
        Ok(process)
    }
    fn admit_inner(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<(Roles<S>, Ref<Member<S>>), StartError> {
        let payload = Payload::read(&what.payload).ok_or(StartError::BadProgram)?;
        let features = if wrong!(TheSetGetsLost) {
            Features::EVERYTHING
        } else {
            payload.first().features
        };
        let process = self.first_process(at, what, features)?;
        let files =
            files::OfThread::first(at, (&self.pools.tables, &self.pools.files), &what.stdio)?;
        let member = process.family.member.clone();
        let family = process::OfThread::of_the_first(&process.family.member);
        let thread = |process| LinuxThread {
            process,
            family,
            files,
            pipe: Default::default(),
            memory: Default::default(),
            signal: Default::default(),
            about: about::OfThread::first(),
            rseq: rseq::OfThread::none(),
        };
        // Only now, because if the launch fails, the process's own last act takes it back.
        Member::begins(&process.family.member, at);
        Family::leak_for_planted(&member.family(), at);
        Ok((self.roles(at, process, thread)?, member))
    }
    #[cfg(test)]
    pub(crate) fn admit_with_member(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<(Roles<S>, Ref<Member<S>>), StartError> {
        self.admit_inner(at, what)
    }
    #[cfg(test)]
    pub(crate) fn thread_with_mounts(
        &'static self,
        at: &mut At<'_, Top>,
        payload: &Bytes<S>,
        mounts: Mounts<S>,
    ) -> Result<Ref<LinuxThread<S>>, StartError> {
        let payload = Payload::read(payload).ok_or(StartError::BadProgram)?;
        let features = payload.first().features;
        let root = mounts.root();
        let mounts = Ref::new(at, &self.pools.mounts, mounts)?;
        let member = self.families.first(at)?;
        let process = LinuxProcess {
            linux: self,
            features,
            family: process::OfProcess { member },
            files: LastTable::new(),
            pipe: Default::default(),
            paths: paths::OfProcess::new(at, &self.pools.stands, root)?,
            memory: Default::default(),
            streams: streams::OfProcess::new(at, self.streams)?,
        };
        process.paths.sees(at, mounts);
        let family = process::OfThread::of_the_first(&process.family.member);
        let process = Ref::new(at, &self.processes, process)?;
        process.paths.comes(at);
        let files = files::OfThread::first(
            at,
            (&self.pools.tables, &self.pools.files),
            &[None, None, None],
        )?;
        let thread = LinuxThread {
            process,
            family,
            files,
            pipe: Default::default(),
            memory: Default::default(),
            signal: Default::default(),
            about: about::OfThread::first(),
            rseq: rseq::OfThread::none(),
        };
        Ok(Ref::new(at, &self.threads, thread)?)
    }
}
impl<S: Sys> Named for Linux<S> {
    const NAME: PersonalityName = LINUX;
}
impl<S: Sys> Personality<S> for Linux<S>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        self.admit_inner(at, what).map(|(roles, _)| roles)
    }
    /// The kernel asks each thread by itself. An alarm is shown by its process. A timer that is a file waits without a thread, and so does an entry of a
    /// set.
    fn audit(&self, idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        if !wrong!(NobodyShowsABell) {
            idle.each(&self.bells, |bell, idle| idle.look_at_a_timer(&bell.timer))?
        }
        if wrong!(NobodyShowsASetsEntries) {
            return Ok(());
        }
        self.sets.audit(idle)
    }
}

/// Why a call returned early.
pub(crate) enum Early {
    Refused(Errno),
    /// There was no memory for it, and this call has another word for that than ENOMEM, as madvise(2) says EAGAIN.
    NoMemory(Errno),
    /// Nobody has written this call yet, or this case of it, such as a flag. The door counts it as an unknown call,
    /// and answers ENOSYS.
    Unwritten,
    /// The thread gets no answer, because nobody will read it.
    Dying,
    /// Something comes first, and then the program makes the same call once more. So nothing of it may have happened yet.
    Again,
    /// The registers already say how the program goes on (e.g. `rt_sigreturn`). The door writes no answer over them.
    Moved,
}
impl From<Errno> for Early {
    fn from(why: Errno) -> Self {
        Early::Refused(why)
    }
}

/// Each family of calls has a part of its own, and `OfThread` in its file says what that is.
pub(crate) struct LinuxThread<S: Sys> {
    pub(crate) process: Ref<LinuxProcess<S>>,
    pub(crate) family: process::OfThread<S>,
    pub(crate) files: files::OfThread<S>,
    pub(crate) pipe: pipe::OfThread,
    pub(crate) memory: memory::OfThread,
    pub(crate) signal: signal::OfThread<S>,
    pub(crate) about: about::OfThread<S>,
    pub(crate) rseq: rseq::OfThread<S>,
}
impl<S: Sys> Pooled for LinuxThread<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> ThreadRole<S> for LinuxThread<S>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    fn begins(&self, cx: &mut Cx<'_, S>) {
        let (process, thread) = (cx.process().clone(), cx.thread().clone());
        let member = &self.process.family.member;
        member.runs_on(&mut cx.at, Forked { process, thread })
    }
    fn load(&self, cx: &mut Cx<'_, S>, payload: &Bytes<S>) -> Result<(), StartError> {
        let payload = Payload::read(payload).ok_or(StartError::BadProgram)?;
        let start = launch::begin(cx, self, &payload)?;
        *cx.regs() = UserRegs::start(start.pc, start.sp);
        Ok(())
    }
    /// Linux doesn't look at the number in an arm64 program's `svc`.
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        S::is_about(Doing::Call(cx.regs().number()));
        door::enter(cx, self)
    }
    /// Each is a signal, which the thread takes at once. A question to the CPU that Linux answers is none.
    fn trouble(&self, cx: &mut Cx<'_, S>, t: Trouble) {
        if let Trouble::Cpu(UserFault::ReadsId(asks), _) = t
            && cx.regs().hears(asks) == Heard::Answer
        {
            return;
        }
        signal::by_mistake(cx, self, t)
    }
    fn attention(&self, cx: &mut Cx<'_, S>, bits: Alerts) {
        if bits.has(BEGINS) {
            process::begins(cx, self)
        }
        signal::on_the_way_out(cx, self)
    }
    fn comes_back(&self, cx: &mut Cx<'_, S>, left_at: LeftAt) -> bool {
        rseq::comes_back(cx, self, left_at)
    }
    /// Its number goes after its farewell, with the thread itself. Whoever got it before would seem to be this one, for all who still find it in the
    /// memory. If one of its children wants a signal then, both go only after that one has it.
    fn ending(&self, exiting: &mut Exiting<'_, S>) {
        let member = &self.process.family.member;
        let called = &self.family.called;
        // Whoever joins it goes on as soon as its farewell has been said. By then no signal may find it.
        let takes_no_more =
            |exiting: &mut Exiting<'_, S>| member.takes_no_more(&mut exiting.at(), called.nth());
        if !wrong!(WhoeverLeavesStillTakesSignals) {
            takes_no_more(exiting)
        }
        // Whichever row it has to sort, it stops as soon as that one is done.
        let sorts = |exiting: &mut Exiting<'_, S>, row| {
            while !member.sorts(&mut exiting.at(), row) {
                if !wrong!(AThreadsEndKeepsItsCpu) {
                    exiting.pauses()
                }
            }
        };
        let leaves_its_children = |exiting: &mut Exiting<'_, S>| {
            let ends = exiting.its_process_ends() && !wrong!(AProcessEndsTwiceForItsChildren);
            let who = if ends {
                Goes::ItsProcess
            } else {
                Goes::ItAlone
            };
            let mut place = exiting.place();
            let mut going = Going::new(&self.files.table, &self.process.files);
            while let Err(before) =
                member.thread_goes_with(&mut exiting.at(), called, who, &mut place, |at| {
                    going.is_the_last(at)
                })
            {
                sorts(exiting, before)
            }
            // If others of its process stay, but nobody else has this table.
            let mut closing = going.closes(&mut exiting.at());
            while closing.as_mut().is_some_and(Closing::goes_on) {
                exiting.pauses()
            }
            sorts(exiting, called.row());
            if wrong!(ANumberOutlivesItsThread) {
                member.forgets_its_number_late(&mut exiting.at(), called)
            }
        };
        if wrong!(TheNumberGoesFirst) {
            leaves_its_children(exiting)
        }
        farewell::says_farewell(self, &mut Leaves::ForGood(exiting));
        if wrong!(WhoeverLeavesStillTakesSignals) {
            takes_no_more(exiting)
        }
        if !wrong!(TheNumberGoesFirst) {
            leaves_its_children(exiting)
        }
    }
    #[cfg(carrick_planted)]
    fn page_wait_until(&self) -> carrick_sync::Until {
        signal::until_a_signal()
    }
    #[cfg(carrick_planted)]
    fn take_fatal_signal(
        &self,
        at: &mut At<'_, Drain>,
        process: &carrick_kernel::Process<S>,
    ) -> bool {
        signal::take_fatal_for_page(at, self, process)
    }
    #[cfg(carrick_planted)]
    fn repost_signals(&self, at: &mut At<'_, Drain>, thread: &carrick_kernel::Thread<S>) {
        self.signals().leave_only_fatal(at, thread);
    }
}
/// Each family of calls has a part of its own, and `OfProcess` in its file says what that is.
pub(crate) struct LinuxProcess<S: Sys> {
    pub(crate) linux: &'static Linux<S>,
    /// What it has of Linux. Nobody changes it: not `execve`, and a child gets the same.
    pub(crate) features: Features,
    pub(crate) family: process::OfProcess<S>,
    /// Empty as long as it has a thread.
    pub(crate) files: LastTable<S>,
    pub(crate) pipe: pipe::OfProcess,
    pub(crate) paths: paths::OfProcess<S>,
    pub(crate) memory: memory::OfProcess,
    pub(crate) streams: streams::OfProcess<S>,
}
impl<S: Sys> Pooled for LinuxProcess<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        Member::never_ran(&self.family.member, at);
        if !wrong!(ARefusedChildKeepsItsFolder) {
            self.paths.leaves(at)
        }
    }
}
impl<S: Sys> ProcessRole<S> for LinuxProcess<S> {
    fn ending(&self, last: &mut LastOut<'_, S>, end: End) {
        let how = must(
            Status::try_from(end).ok(),
            "no Linux process ends like that",
        );
        // It counts for as long as nobody has waited for it: what is left of it keeps the place.
        let mut place = last.place();
        if wrong!(AnEndedChildHasNoPlace) {
            place = None
        }
        let member = &self.family.member;
        let somebody_hears = member.has_a_parent(&mut last.at());
        // Before its files are closed, or somebody could hear of that and still find the list.
        member.about.has_ended(&mut last.at());
        // It may have had very many children, and they go a few at a time.
        let mut leaves = |last: &mut LastOut<'_, S>| {
            let its = last.spent();
            member.has_used(&mut last.at(), its);
            S::after_the_last_count();
            while !member.leaves_with(&mut last.at(), how, &mut place) {
                if !wrong!(AParentsEndNeverPauses) {
                    last.pauses()
                }
            }
        };
        if wrong!(StatusBeforeTheFiles) {
            leaves(last)
        }
        // It may have half a million, and meanwhile an alarm rings, or somebody waits for a file that is closed already.
        // Another process may still use the table. Then nothing is closed here.
        let mut closing = None;
        if !wrong!(AnEndLeavesFilesOpen) {
            let table = self.files.take(&mut last.at());
            closing = table.one_less(&mut last.at())
        }
        while closing.as_mut().is_some_and(Closing::goes_on) && !wrong!(AnEndStopsAtItsFirstPause) {
            if !wrong!(AnEndNeverPauses) {
                last.pauses()
            }
        }
        if !wrong!(AnEndKeepsItsFolder) {
            self.paths.leaves(&mut last.at())
        }
        // Whoever hears of its end may do something at once that others see. By then its files are closed for them too, the host
        // included. Without a parent nobody hears, and the kernel does this together with the rest.
        if somebody_hears && !wrong!(ClosesAfterTheStatus) {
            drain_here::<S>(&mut last.at());
            // One of them may have had more entries in sets than go at once, or more who wait for it.
            if !wrong!(TheStatusBeforeTheRest) {
                last.finishes()
            }
        }
        if !wrong!(StatusBeforeTheFiles) {
            leaves(last)
        }
    }
    /// As if somebody outside of its container had called `kill`. The program is process 1 there, so without a handler nothing happens:
    /// pid_namespaces(7).
    fn ask(&self, at: &mut At<'_, Top>, what: Ask) {
        if wrong!(NobodyHearsWhoAsks) {
            return;
        }
        self.family.member.is_asked(
            at,
            match what {
                Ask::Interrupt => Signal::SIGINT,
                Ask::Finish => Signal::SIGTERM,
            },
        )
    }
    fn oom_weight(&self) -> u8 {
        1
    }
    /// Its alarm waits by itself, without a thread.
    fn audit(&self, idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        if wrong!(NobodyShowsAnAlarm) {
            return Ok(());
        }
        idle.look_at_a_timer(&self.family.member.timer)
    }
    fn describe(&self, out: &mut StallReport) {
        // A report that is full has no room to say so.
        let (Ok(()) | Err(_)) = out.write_str("a Linux process");
    }
}
