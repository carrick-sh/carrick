//! Processes and threads: how they begin, who they are, and how their parents hear of their end.
//!
//! `family.rs` has who is whose child, and this what a program sees of it. Each declaration has its call's arguments in the
//! order of its man page.
use crate::{
    Arg, LinuxRegs, Place, PlaceInTheChild, PlaceOrNull,
    about::{EVERYBODY, Memory},
    args::{CloneAsked, PlaceOfCloneRecord},
    arguments,
    descriptors::{NoChange, What},
    family::{
        Begins, Belongs, Called, Got, Member, Newcomer, NoChild, NotNow, OfWhom, Stays, Unborn,
        Wants,
    },
    files,
    linux::{Early, LinuxThread},
    memory,
    paths::Stands,
    pidfd, rseq,
    signal::{self, Cut, waits},
    usage::as_rusage,
};
use carrick_arch::{Arch, UserVa};
use carrick_kernel::{Cx, ForkReady, Maker, NoThread, SiblingReady, Spent};
use carrick_linux_abi::{
    Asked, ChildNews, ChildStack, ChildTid, CloneFlags, Errno, ExitCode, Fd, FdWord, Feature,
    Group, Makes, NotAsked, ParentTid, Pid, Rusage, Session, SigInfo, Signal, Status, Tid, ToGroup,
    WaitOptions, WaitStatus, WaitidOptions, WaitsFor, Whom,
};
use carrick_mem::{NoFork, NoMemory, Ref, Sys, TakeError};
use carrick_sync::{At, Killed, Law, Level, Locked, ObjectL, Top};
use carrick_wire::{must, wrong};

pub(crate) struct OfProcess<S: Sys> {
    pub(crate) member: Ref<Member<S>>,
}
pub(crate) struct OfThread<S: Sys> {
    /// Its number, and where its signals are.
    pub(crate) called: Called<S>,
    places: Locked<Places, ObjectL, S>,
}
/// Where the thread's number is to be in the program's memory, if anybody wants that.
struct Places {
    /// It writes it there itself as it begins, and nobody knows of this place afterwards.
    begins: Option<PlaceInTheChild<ChildTid>>,
    /// It puts a 0 there when it ends: set_tid_address(2).
    ends: Option<UserVa>,
}
impl Law for Places {
    /// Nobody waits for it. The thread hears of the first one by an alert, `BEGINS`.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> OfThread<S> {
    fn new(
        called: Called<S>,
        begins: Option<PlaceInTheChild<ChildTid>>,
        ends: Option<UserVa>,
    ) -> Self {
        let places = Locked::new(Places { begins, ends });
        OfThread { called, places }
    }
    /// For the first thread of a container.
    pub(crate) fn of_the_first(member: &Member<S>) -> Self {
        OfThread::new(Called::as_the_first(member.pid()), None, None)
    }
    /// The thread is on its way out. `None` if nobody wants to hear of that.
    pub(crate) fn clears_at_its_end<H: Level>(&self, at: &mut At<'_, H>) -> Option<UserVa> {
        self.places.with(at, |places, _| places.ends)
    }
    /// `None` for no place.
    pub(crate) fn will_clear(&self, at: &mut At<'_, Top>, place: Option<UserVa>) {
        self.places.with(at, |places, _| places.ends = place)
    }
}

impl From<Killed> for Early {
    fn from(_: Killed) -> Self {
        Early::Dying
    }
}
impl From<TakeError> for Early {
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => NoMemory.into(),
            TakeError::Killed(why) => why.into(),
        }
    }
}
impl From<NoMemory> for Early {
    fn from(_: NoMemory) -> Self {
        Errno::ENOMEM.into()
    }
}
impl From<NoChange> for Early {
    fn from(why: NoChange) -> Self {
        match why {
            NoChange::Refused(why) => why.into(),
            NoChange::Killed(why) => why.into(),
        }
    }
}
impl From<NoFork> for Early {
    fn from(why: NoFork) -> Self {
        match why {
            NoFork::NoMemory => NoMemory.into(),
            NoFork::TooMany if wrong!(AFullContainerLacksMemoryForAChild) => NoMemory.into(),
            NoFork::TooMany => Errno::EAGAIN.into(),
            NoFork::Killed(why) => why.into(),
        }
    }
}
impl From<NoThread> for Early {
    fn from(why: NoThread) -> Self {
        match why {
            NoThread::NoMemory => NoMemory.into(),
            NoThread::TooMany if wrong!(AFullContainerLacksMemoryForAThread) => NoMemory.into(),
            NoThread::TooMany => Errno::EAGAIN.into(),
            NoThread::Killed(why) => why.into(),
        }
    }
}
/// fork(2)
fn no_child<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, why: NoChild) -> Early {
    match why {
        NoChild::NoMemory => NoMemory.into(),
        NoChild::Killed(why) => why.into(),
        NoChild::NoNumber => Errno::EAGAIN.into(),
        NoChild::Signal => signal::comes_first(cx, me),
    }
}

impl From<NotAsked> for Early {
    fn from(why: NotAsked) -> Self {
        match why {
            NotAsked::Refused => Errno::EINVAL.into(),
            NotAsked::NoSuchCgroup => Errno::EBADF.into(),
            NotAsked::Unwritten => Early::Unwritten,
        }
    }
}
arguments! {
    pub(crate) struct CloneArgs {
        flags: CloneFlags,
        stack: ChildStack,
        parent_tid: Place<ParentTid>,
        child_tid: PlaceInTheChild<ChildTid>,
        tls: Arg,
    }
}
/// clone(2), in x86-64's order on both CPUs. The caller hears which thread is new. If that is in a process of its own,
/// it's [`Tid::first_of`] that. What `fork`, `vfork` and `pthread_create` ask for is written, with the caller's stack or another, and
/// with any signal that a child sends when it ends, or none.
///
/// Bad places for the numbers are no error at all: the new one is there, and nobody hears of it. So nobody looks at what `put` says.
/// The new one writes `child_tid` itself, in its own memory: [`begins`].
///
/// With `CLONE_PIDFD` a descriptor goes where `parent_tid` would. There a bad place is EFAULT, and there is no child.
pub(crate) fn clone<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: CloneArgs,
) -> Result<Tid, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    let parent_tid = args.parent_tid.read();
    let asked = CloneAsked {
        asked: args.flags.read().asked()?,
        stack: args.stack.read(),
        pidfd: parent_tid.for_a_descriptor(),
        parent_tid,
        child_tid: args.child_tid.read(),
        tls: args.tls.read(),
    };
    let made = makes_one(cx, me, asked);
    if wrong!(RefusedForkHasAChild) && matches!(made, Err(Early::Refused(Errno::ENOMEM))) {
        // There is memory again. Only here, where nothing of the first one is on the stack any more: two forks on top of each other go deeper than
        // the kernel ever does.
        return fork(cx, me).and(made);
    }
    made
}
arguments! {
    pub(crate) struct Clone3Args {
        record(at, len): PlaceOfCloneRecord,
    }
}
/// `clone3`, on clone(2)'s page. What it makes is the same.
pub(crate) fn clone3<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Clone3Args,
) -> Result<Tid, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    let asked = args.record.read().get(cx)?;
    makes_one(cx, me, asked)
}
/// Without the feature a call says to such a descriptor what Linux says to whatever it doesn't know: EINVAL.
fn has_no_pidfds<S: Sys>(me: &LinuxThread<S>) -> bool {
    !me.process.features.has(Feature::PidFds) && !wrong!(PidfdsStayReachable)
}
/// A process or a thread, as `clone` or `clone3` has asked.
fn makes_one<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    asked: CloneAsked,
) -> Result<Tid, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    let CloneAsked {
        asked,
        stack,
        parent_tid,
        pidfd,
        child_tid,
        tls,
    } = asked;
    let Asked {
        makes,
        tells_the_parent,
        tells_the_child,
        clears_the_number,
        sets_the_thread_pointer,
        loses_its_handlers,
        gives_a_descriptor,
    } = asked;
    if gives_a_descriptor && has_no_pidfds(me) {
        return Err(Errno::EINVAL.into());
    }
    let mut regs = cx.regs().clone();
    let ends = child_tid.to_clear().filter(|_| clears_the_number);
    let mut told = Told {
        to_its_parent: tells_the_parent.then_some(parent_tid),
        to_itself: tells_the_child.then_some(child_tid),
        as_it_ends: ends,
        descriptor: gives_a_descriptor.then_some(pidfd),
    };
    if wrong!(TheParentHearsNoNumber) {
        told.to_its_parent = None
    }
    let pointer = sets_the_thread_pointer.then_some(tls);
    if wrong!(ASharedNumberIsNeverCleared) && !matches!(makes, Makes::Thread) {
        told.as_it_ends = None
    }
    let (memory, stands, files, maker, at_its_end) = match makes {
        Makes::Thread => {
            regs.moves_to(stack);
            return new_thread(cx, me, regs, pointer, told);
        }
        Makes::Process {
            shares_memory,
            shares_its_folder,
            shares_its_files,
            waits,
            at_its_end,
        } => {
            let forgotten = shares_memory && wrong!(ItsMemoryIsAllThatItLends);
            let stands = if shares_its_folder && !forgotten {
                Stands::WithItsParent
            } else {
                Stands::ByItself
            };
            let memory = if shares_memory || waits && wrong!(AVforkAloneShares) {
                Memory::Shared
            } else {
                Memory::Copied
            };
            let maker = if waits || shares_memory && wrong!(VmAloneWaits) {
                Maker::Waits
            } else {
                Maker::GoesOn
            };
            let shares = shares_its_files && !wrong!(ItsOwnCopyForWhoeverShares);
            let files = if shares || wrong!(AForkSharesTheTable) {
                ItsFiles::WithItsMaker
            } else {
                ItsFiles::Copied
            };
            (memory, stands, files, maker, at_its_end)
        }
    };
    regs.moves_to(stack);
    let at_its_end = if wrong!(EveryCloneIsAFork) {
        Some(Signal::SIGCHLD)
    } else {
        at_its_end
    };
    let as_a = AsAChild {
        memory,
        stands,
        files,
        maker,
        at_its_end,
        loses_its_handlers,
    };
    #[cfg(carrick_planted)]
    if wrong!(TheParentGetsTheNumber) {
        let its_own = told.to_itself.take();
        let child = new_process(cx, me, regs, pointer, as_a, told)?;
        if let Some(place) = its_own {
            let _forgotten = place.put_as_the_child(cx, Tid::first_of(child).into());
        }
        return Ok(Tid::first_of(child));
    }
    new_process(cx, me, regs, pointer, as_a, told).map(Tid::first_of)
}
/// Another thread of this process. It goes on with `regs`, and the call answers 0 to it. Its thread pointer is `pointer`, or its maker's.
///
/// What others may see of it comes at the end, when nothing can fail any more: the number in its maker's memory, and then the thread. So
/// whoever shares this memory finds the number there, also the thread itself.
///
/// A function of its own, or [`makes_one`] would have its room for a new process too, which goes much deeper (STACK).
#[inline(never)]
fn new_thread<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    mut regs: <S::A as Arch>::Regs,
    pointer: Option<Arg>,
    told: Told,
) -> Result<Tid, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    if wrong!(AThreadCloneSaysAgain) {
        return Err(Errno::EAGAIN.into());
    }
    let Told {
        to_its_parent,
        to_itself,
        as_it_ends,
        descriptor,
    } = told;
    #[cfg(carrick_planted)]
    if wrong!(AThreadTakesTwoMore) {
        cx.turns_for_nothing(2)
    }
    regs.answer(().into());
    let member = &me.process.family.member;
    let begins = match to_itself {
        Some(_) => Begins::WithAnAlert,
        None => Begins::AtOnce,
    };
    let new = member.expects_a_thread(&mut cx.at, begins);
    let (new, called) = new.map_err(|why| no_child(cx, me, why))?;
    let its = OfThread::new(called, to_itself, as_it_ends);
    let mut has_a_pointer = Ok(());
    let role = me.beside(&mut cx.at, its).map_err(Early::from);
    let ready = role.and_then(|role| {
        let ready = cx.sibling(role, |copy, extra| {
            *copy = regs;
            if let Some(to) = pointer
                && !wrong!(ASiblingHasItsMakersThreadPointer)
            {
                has_a_pointer = <S::A as Arch>::Regs::thread_pointer(extra, to)
            }
        })?;
        has_a_pointer?;
        Ok(ready)
    });
    let ready = match ready {
        Ok(ready) => ready,
        Err(why) => {
            if !wrong!(FailedThreadKeepsTheNumber) {
                member.never_comes_a_thread(&mut cx.at, new);
            }
            return Err(why);
        }
    };
    let tid = new.tid();
    if wrong!(ANumberIsWrittenTooLate) {
        is_there(cx, me, ready, new)?;
        return tells(cx, to_its_parent, tid).map(|()| tid);
    }
    if let Err(why) = tells(cx, to_its_parent, tid) {
        drop(ready);
        member.never_comes_a_thread(&mut cx.at, new);
        return Err(why);
    }
    match descriptor {
        None => is_there(cx, me, ready, new),
        Some(place) => a_thread_with_a_descriptor(cx, me, (ready, new), place),
    }
}
/// Now there is a new thread, which uses its maker's table of files too, or it's refused.
fn is_there<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    ready: SiblingReady<'_, S>,
    new: Newcomer<S>,
) -> Result<Tid, Early> {
    let (member, maker) = (&me.process.family.member, me.family.called.nth());
    let table = me.files.table(&mut cx.at);
    let done = table.has_one_more(&mut cx.at, |at| member.has_a_thread(at, maker, ready, new));
    Ok(done?)
}
/// The new thread is there, and so is a descriptor of it, or neither is.
#[inline(never)]
fn a_thread_with_a_descriptor<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (ready, new): (SiblingReady<'_, S>, Newcomer<S>),
    place: Place<FdWord>,
) -> Result<Tid, Early> {
    let table = me.files.table(&mut cx.at);
    let (member, open) = (&me.process.family.member, &table.open);
    let numbers = files::from(cx, me, Fd::STDIN);
    let (mut waits, mut tid) = (Some((ready, new)), None);
    let made = open.open_new(
        cx,
        |cx| &mut cx.at,
        numbers,
        |cx, [fd]| {
            let (_, new) = must(waits.as_mut(), "nobody has taken it yet");
            let its = member.opens_a_thread(&mut cx.at, new)?;
            let descriptor = pidfd::of_a_new_one(cx, me, its, (place, fd))?;
            let (ready, new) = must(waits.take(), "nobody has taken it yet");
            tid = Some(is_there(cx, me, ready, new)?);
            Ok::<_, Early>([descriptor])
        },
    );
    if let Some((ready, new)) = waits {
        drop(ready);
        member.never_comes_a_thread(&mut cx.at, new)
    }
    made?;
    Ok(must(tid, "it's there"))
}
/// Writes the number of a new thread or child into its maker's memory (`CLONE_PARENT_SETTID`). A bad place is no error on Linux, so only
/// [`crate::args::NotCopied::Dying`] ends the call.
fn tells<S: Sys>(
    cx: &mut Cx<'_, S>,
    place: Option<Place<ParentTid>>,
    who: Tid,
) -> Result<(), Early> {
    let Some(place) = place else {
        return Ok(());
    };
    told_result(place.put(cx, who.into()))
}
fn told_result(put: Result<(), crate::args::NotCopied>) -> Result<(), Early> {
    match put {
        Ok(()) => Ok(()),
        Err(crate::args::NotCopied::Fault) if !wrong!(ABadPlaceRefusesTheFork) => Ok(()),
        Err(crate::args::NotCopied::Dying) if wrong!(ADyingCloneStillAnswers) => Ok(()),
        Err(why) => Err(why.into()),
    }
}
/// Where a child's number goes, beside the answer to its parent. A bad place is no error.
struct Told {
    /// Into its parent's memory: `CLONE_PARENT_SETTID`.
    to_its_parent: Option<Place<ParentTid>>,
    /// Into its own: `CLONE_CHILD_SETTID`.
    to_itself: Option<PlaceInTheChild<ChildTid>>,
    /// A 0, when it ends: `CLONE_CHILD_CLEARTID`.
    as_it_ends: Option<UserVa>,
    /// The number of a descriptor that stands for it, into its maker's memory: `CLONE_PIDFD`. Unlike the others, a bad place for this one refuses the
    /// call.
    descriptor: Option<Place<FdWord>>,
}
impl Told {
    const NOWHERE: Told = Told {
        to_its_parent: None,
        to_itself: None,
        as_it_ends: None,
        descriptor: None,
    };
}
/// The first thing that a child or a new thread does, before its program's first instruction, if somebody wants its number. A child waits
/// until its parent has that. Then it writes its own, into whatever memory it has: a copy, or its parent's own.
///
/// If the place is bad, the program goes on, and nobody hears of it. If there is no memory for the page, the process has been ended.
pub(crate) fn begins<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) {
    let member = &me.process.family.member;
    if member.waits_for_its_parent(&mut cx.at, &cx.me).is_err() {
        // It has been killed, and never comes to its program.
        return;
    }
    let place = (me.family.places).with(&mut cx.at, |places, _| places.begins.take());
    let Some(place) = place else {
        return;
    };
    let put = place.put_as_the_child(cx, me.family.called.tid().into());
    if put.is_err() && wrong!(ABadPlaceEndsTheChild) {
        cx.end_process(Status::Signalled(Signal::SIGSEGV).into())
    }
}
/// fork(2)
pub(crate) fn fork<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<Pid, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    let regs = cx.regs().clone();
    new_process(cx, me, regs, None, AsAChild::OF_FORK, Told::NOWHERE)
}
/// vfork(2)
pub(crate) fn vfork<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<Pid, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    let regs = cx.regs().clone();
    new_process(cx, me, regs, None, AsAChild::OF_VFORK, Told::NOWHERE)
}
/// What a new process has of its parent, and what the two owe each other: clone(2).
#[derive(Clone, Copy)]
pub(crate) struct AsAChild {
    /// `CLONE_VM`
    memory: Memory,
    /// `CLONE_FS`
    pub(crate) stands: Stands,
    /// `CLONE_FILES`
    pub(crate) files: ItsFiles,
    /// `CLONE_VFORK`: the parent sleeps until the child has become another program, or has ended. Only what kills the parent ends that
    /// sleep. A signal that it would take itself waits until then.
    maker: Maker,
    /// What its parent gets when it ends.
    at_its_end: Option<Signal>,
    /// `CLONE_CLEAR_SIGHAND`
    loses_its_handlers: bool,
}
impl AsAChild {
    const OF_FORK: Self = AsAChild {
        memory: Memory::Copied,
        stands: Stands::ByItself,
        files: ItsFiles::Copied,
        maker: Maker::GoesOn,
        at_its_end: Some(Signal::SIGCHLD),
        loses_its_handlers: false,
    };
    const OF_VFORK: Self = AsAChild {
        memory: Memory::Shared,
        maker: Maker::Waits,
        ..Self::OF_FORK
    };
    pub(crate) fn is_in_its_memory(&self) -> bool {
        self.memory == Memory::Shared
    }
    pub(crate) fn runs_beside_in_one_memory(&self) -> bool {
        self.memory == Memory::Shared && self.maker == Maker::GoesOn
    }
}
/// The table of files that a new process uses.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ItsFiles {
    Copied,
    /// Each sees what the other one opens and closes.
    WithItsMaker,
}
/// The child's thread and its memory, which nobody can find yet.
fn gets_ready<'a, S: Sys>(
    cx: &mut Cx<'a, S>,
    me: &LinuxThread<S>,
    child: &Unborn<S>,
    its: OfThread<S>,
    regs: <S::A as Arch>::Regs,
    pointer: Option<Arg>,
    as_a: AsAChild,
) -> Result<ForkReady<'a, S>, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    let roles = me.copy(cx, child.member(), its, &as_a);
    let goes = memory::goes_to_a_child::<S>;
    let mut has_a_pointer = Ok(());
    let change = |copy: &mut _, extra: &mut _| {
        *copy = regs;
        if let Some(to) = pointer
            && !wrong!(AChildHasItsParentsThreadPointer)
        {
            has_a_pointer = <S::A as Arch>::Regs::thread_pointer(extra, to)
        }
    };
    let ready = roles.and_then(|roles| {
        #[cfg(carrick_planted)]
        let mut signal_came = false;
        let maker = as_a.maker;
        let ready = match as_a.memory {
            Memory::Shared if !wrong!(AVforkPromisesTwice) => cx.lend(roles, maker, change)?,
            Memory::Shared | Memory::Copied => cx.fork_with(roles, goes, maker, change, |at| {
                if !wrong!(ForkCopiesAboutBeforeChange) {
                    me.about().copy_memory_to(at, &child.member().about);
                }
                #[cfg(carrick_planted)]
                {
                    signal_came = after_memory_mistakes(at, me, child);
                }
            })?,
        };
        #[cfg(carrick_planted)]
        if signal_came {
            drop(ready);
            return Err(signal::comes_first(cx, me));
        }
        Ok(ready)
    });
    if wrong!(ARefusedPointerIsForgotten) {
        has_a_pointer = Ok(())
    }
    let ready = ready?;
    has_a_pointer?;
    Ok(ready)
}
/// Another process, `as_a` says what kind of child. It goes on with `regs`, and the call answers 0 to it. Its thread pointer is
/// `pointer`, or its parent's.
fn new_process<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    mut regs: <S::A as Arch>::Regs,
    pointer: Option<Arg>,
    as_a: AsAChild,
    told: Told,
) -> Result<Pid, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    regs.answer(().into());
    let child = expects(cx, me, as_a, &told)?;
    let Told {
        to_its_parent,
        to_itself,
        as_it_ends,
        descriptor,
    } = told;
    let its = OfThread::new(
        Called::as_the_first(child.member().pid()),
        to_itself,
        as_it_ends,
    );
    let ready = gets_ready(cx, me, &child, its, regs, pointer, as_a);
    let ready = match ready {
        Ok(ready) => ready,
        Err(why) => return has_no_child(cx, me, child, why),
    };
    #[cfg(carrick_planted)]
    let to_its_parent = a_number_of_nobody(cx, &child, to_its_parent);
    let its_member = child.member().clone();
    let child = match descriptor {
        None => commit(cx, me, ready, child, as_a.files)?,
        Some(place) => a_child_with_a_descriptor(cx, me, (ready, child), as_a.files, place)?,
    };
    // Only now, because before the commit there may be no child after all, and whoever shares this memory would find a number of
    // nobody. The child waits for it, so one in the same memory finds it at its first look. So it is on Linux. clone(2) only promises
    // the number before the call is back.
    if let Some(place) = to_its_parent {
        tell_parent(cx, place, child, &its_member)?;
    }
    if as_a.loses_its_handlers && wrong!(TheHandlersGoAfterwards) {
        its_member.signals.loses_its_handlers(&mut cx.at)
    }
    if as_a.maker == Maker::Waits && !wrong!(TheLenderGoesOn) {
        cx.has_it_back()?;
        if as_a.is_in_its_memory() {
            rseq::has_its_memory_back(cx, me)?
        }
    }
    Ok(child)
}
/// The parent gets its child's number before there is a child, and then nobody tells it again. In a function of its own, so that a fork has no room for this.
#[cfg(carrick_planted)]
#[inline(never)]
fn a_number_of_nobody<S: Sys>(
    cx: &mut Cx<'_, S>,
    child: &Unborn<S>,
    place: Option<Place<ParentTid>>,
) -> Option<Place<ParentTid>> {
    if !wrong!(ANumberOfNobody) {
        return place;
    }
    let _forgotten = place?.put(cx, Tid::first_of(child.member().pid()).into());
    child.member().may_begin(&mut cx.at);
    None
}
/// The child never comes, and `why` says what the call answers. It has a number already, and that goes back.
// In a function of its own, so that a fork that works has no room for this.
#[inline(never)]
fn has_no_child<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    child: Unborn<S>,
    why: Early,
) -> Result<Pid, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    let is_refused = matches!(why, Early::Refused(_));
    let keeps_it = is_refused && wrong!(ARefusedPointerKeepsTheNumber);
    if !keeps_it && !wrong!(FailedForkKeepsTheNumber) {
        me.process.family.member.never_comes(&mut cx.at, child)
    }
    if wrong!(RefusedForkEndsItsCaller) {
        cx.process().end(&mut cx.at, carrick_kernel::Kill::Asked)
    }
    Err(why)
}
fn commit<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    ready: ForkReady<'_, S>,
    child: Unborn<S>,
    files: ItsFiles,
) -> Result<Pid, Early> {
    let (member, maker) = (&me.process.family.member, me.family.called.nth());
    let done = match files {
        ItsFiles::Copied => member.commit(&mut cx.at, ready, child, maker),
        ItsFiles::WithItsMaker => {
            let table = me.files.table(&mut cx.at);
            table.has_one_more(&mut cx.at, |at| member.commit(at, ready, child, maker))
        }
    };
    done.map_err(|why| match why {
        NotNow::Killed(why) => why.into(),
        NotNow::Signal => signal::comes_first(cx, me),
    })
}
/// The child is there, and so is its parent's descriptor of it, or neither is. The child has a copy of its parent's memory and of its files by now, so it sees
/// nothing of that.
#[inline(never)]
fn a_child_with_a_descriptor<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    parts: (ForkReady<'_, S>, Unborn<S>),
    files: ItsFiles,
    place: Place<FdWord>,
) -> Result<Pid, Early> {
    let table = me.files.table(&mut cx.at);
    let (member, open) = (&me.process.family.member, &table.open);
    let numbers = files::from(cx, me, Fd::STDIN);
    let (mut waits, mut pid) = (Some(parts), None);
    let made = open.open_new(
        cx,
        |cx| &mut cx.at,
        numbers,
        |cx, [fd]| {
            let (_, child) = must(waits.as_ref(), "nobody has taken it yet");
            let its = member.opens_a_child(&mut cx.at, child.member())?;
            let descriptor = pidfd::of_a_new_one(cx, me, its, (place, fd))?;
            let (ready, child) = must(waits.take(), "nobody has taken it yet");
            pid = Some(commit(cx, me, ready, child, files)?);
            Ok::<_, Early>([descriptor])
        },
    );
    if let Some((ready, child)) = waits {
        drop(ready);
        if !wrong!(NoRoomForAPidfdKeepsTheNumber) {
            member.never_comes(&mut cx.at, child)
        }
    }
    made?;
    Ok(must(pid, "it's there"))
}
#[cfg(carrick_planted)]
#[inline(never)]
fn after_memory_mistakes<S: Sys>(
    at: &mut carrick_sync::At<'_, carrick_sync::Drain>,
    me: &LinuxThread<S>,
    child: &Unborn<S>,
) -> bool {
    if wrong!(ForkCopiesActionsAfterMemory) {
        me.process
            .family
            .member
            .signals
            .copy_actions_to(at, &child.member().signals);
    }
    wrong!(ForkChecksSignalsAfterMemory)
        && me
            .process
            .family
            .member
            .signals
            .has_any(at, me.family.called.nth())
}
/// All that the child needs of its family, and what the two have to do before its program begins.
// In a function of its own, or `new_process` would keep room for this while the child gets its memory.
#[inline(never)]
fn expects<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    as_a: AsAChild,
    told: &Told,
) -> Result<Unborn<S>, Early> {
    let member = &me.process.family.member;
    let nth = me.family.called.nth();
    let child = member.expects(&mut cx.at, nth, as_a.at_its_end, as_a.memory);
    let mut child = child.map_err(|why| no_child(cx, me, why))?;
    // Before anybody can find the child, on its own copy. A signal that came to it before that would run its parent's handler, maybe in
    // its parent's memory.
    if as_a.loses_its_handlers {
        if wrong!(TheParentsHandlersGo) {
            member.signals.loses_its_handlers(&mut cx.at)
        }
        let stay = [wrong!(HandlersComeAlong), wrong!(TheHandlersGoAfterwards)];
        if !stay.contains(&true) {
            child.member().signals.loses_its_handlers(&mut cx.at)
        }
    }
    if told.to_itself.is_some() {
        child.begins_with_an_alert()
    }
    if told.to_its_parent.is_some() {
        child.begins_behind_its_parent(&mut cx.at)
    }
    Ok(child)
}
/// [`tells`] the parent of a child, and lets the child begin.
fn tell_parent<S: Sys>(
    cx: &mut Cx<'_, S>,
    place: Place<ParentTid>,
    child: Pid,
    its_member: &Member<S>,
) -> Result<(), Early> {
    let put = place.put(cx, Tid::first_of(child).into());
    // Also if this one has been killed there.
    if put.is_ok() || !wrong!(ABadPlaceKeepsTheChild) {
        its_member.may_begin(&mut cx.at)
    }
    told_result(put)
}
arguments! {
    pub(crate) struct Wait4Args {
        whom: Whom | ESRCH,
        status: PlaceOrNull<WaitStatus>,
        options: WaitOptions | EINVAL,
        usage: PlaceOrNull<Rusage>,
    }
}
/// wait4(2). `None` if children are there, and none has ended yet.
///
/// Linux's order: the options (EINVAL), whom (ESRCH), then whether there are children (ECHILD). If the place for the
/// status is bad, it's EFAULT, and the child has been waited for all the same. The usage comes after the status, so if only
/// that place is bad, the status is there.
///
/// The usage is the child's own, and that of all whom it has waited for itself: getrusage(2), RUSAGE_CHILDREN.
pub(crate) fn wait4<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Wait4Args,
) -> Result<Option<Pid>, Early> {
    let how = args.options.read()?;
    let whom = args.whom.read()?;
    match wait(
        cx,
        me,
        Wants {
            whom,
            how,
            by: me.family.called.nth(),
        },
    )? {
        Got::Child(child, how, spent) => {
            if let Some(status) = args.status.read() {
                let put = status.put(cx, how.into());
                if !wrong!(ABadPlaceIsForgotten) {
                    put?
                }
            }
            if let Some(usage) = args.usage.read()
                && !wrong!(NobodyHearsWhatItUsed)
            {
                usage.put(cx, as_rusage(cx.kernel(), spent))?
            }
            let child = if wrong!(EveryWaitSays1) {
                Pid::FIRST
            } else {
                child
            };
            Ok(Some(child))
        }
        Got::NotYet => Ok(None),
        Got::Nobody => Err(Errno::ECHILD.into()),
    }
}
fn wait<S: Sys, W: Into<OfWhom> + Copy>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    wants: Wants<W>,
) -> Result<Got, Early> {
    if wrong!(WaitTakesMemory) {
        carrick_mem::Vacant::<Pid, Pid, S>::new(&mut cx.at)?;
    }
    let member = &me.process.family.member;
    let got = waits(cx, me, Cut::Restarts, |cx| {
        Ok(member.waits(&mut cx.at, &cx.me, wants)?)
    });
    if got.is_ok() && wrong!(AWaitForgetsTheSignal) {
        cx.me.word().take_attention();
    }
    got
}
arguments! {
    pub(crate) struct WaitidArgs {
        whom(kind, id): WaitsFor,
        news: PlaceOrNull<SigInfo>,
        options: WaitidOptions | EINVAL,
        usage: PlaceOrNull<Rusage>,
    }
}
/// waitid(2), whose fifth argument only the kernel knows: wait(2), "C library/kernel differences". Its answer is 0 also without
/// a place for the news, though the page says otherwise.
///
/// Linux writes the news last, and even if there are none: then they are zeros, whatever the error is. So a bad place is EFAULT
/// whatever else is wrong, and by then a child has been waited for. Otherwise it's bad options or whom (EINVAL), a descriptor
/// that is of no process (EBADF), and then no children (ECHILD).
///
/// The usage comes before the news, and only if there is a child: with a bad place for it nobody writes them, and the child is gone all
/// the same.
pub(crate) fn waitid<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: WaitidArgs,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let (whom, options) = (args.whom.read(), args.options.read());
    let (news, answer) = match end_of_one(cx, me, whom, options) {
        Ok(None) => (None, Ok(())),
        Ok(Some((news, spent))) => {
            if let Some(usage) = args.usage.read()
                && !wrong!(NobodyHearsWhatItUsed)
            {
                usage.put(cx, as_rusage(cx.kernel(), spent))?
            }
            (Some(news), Ok(()))
        }
        Err(Early::Refused(why)) => (None, Err(why)),
        Err(why) => return Err(why),
    };
    if let Some(place) = args.news.read()
        && (news.is_some() || !wrong!(NoNewsNoZeros))
    {
        place.put_news(cx, news.unwrap_or(ChildNews::NOBODY))?
    }
    Ok(answer?)
}
/// `None` if children are there, and none has ended yet.
fn end_of_one<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    whom: Result<WaitsFor, Errno>,
    options: Result<WaitidOptions, Errno>,
) -> Result<Option<(ChildNews, Spent)>, Early> {
    let WaitidOptions(how) = options?;
    let (whom, may_wait) = match whom? {
        WaitsFor::Children(whom) => (whom.into(), true),
        WaitsFor::Pidfd(_) if has_no_pidfds(me) => return Err(Errno::EINVAL.into()),
        WaitsFor::Pidfd(fd) => {
            let file = me.files.table(&mut cx.at).open.get(&mut cx.at, fd)?;
            let What::Somebody(one) = file.what() else {
                return Err(Errno::EBADF.into());
            };
            let may_wait = !file.flags(&mut cx.at).nonblocking || wrong!(AWaitMindsNoPidfdsFlag);
            (one.as_a_child(), may_wait)
        }
    };
    // With `PIDFD_NONBLOCK` it's an error that the child lives. With WNOHANG it's none, whatever the descriptor says.
    let (how, is_refused) = if may_wait || how.at_once() {
        (how, false)
    } else {
        (how.but_at_once(), true)
    };
    match wait(
        cx,
        me,
        Wants {
            whom,
            how,
            by: me.family.called.nth(),
        },
    )? {
        Got::Child(child, how, spent) => Ok(Some((ChildNews::new(child, EVERYBODY, how), spent))),
        Got::NotYet if is_refused => Err(Errno::EAGAIN.into()),
        Got::NotYet => Ok(None),
        Got::Nobody => Err(Errno::ECHILD.into()),
    }
}
arguments! {
    pub(crate) struct ExitArgs { code: ExitCode }
}
/// _exit(2), "C library/kernel differences": only this thread ends. If it's the last one, so does the process, with this code. Nobody
/// reads an answer.
pub(crate) fn exit<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: ExitArgs,
) -> Result<(), Early> {
    cx.end_thread(Status::Exited(args.code.read()).into());
    Err(Early::Dying)
}
arguments! {
    pub(crate) struct ExitGroupArgs { code: ExitCode }
}
/// _exit(2), which ends the whole process. So nobody reads an answer.
pub(crate) fn exit_group<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: ExitGroupArgs,
) -> Result<(), Early> {
    cx.end_process(Status::Exited(args.code.read()).into());
    Err(Early::Dying)
}
/// getpid(2)
pub(crate) fn getpid<S: Sys>(_: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<Pid, Early> {
    Ok(me.process.family.member.pid())
}
/// getppid(2). `None` if the parent is outside the container.
pub(crate) fn getppid<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
) -> Result<Option<Pid>, Early> {
    let parent = me.process.family.member.parent(&mut cx.at);
    Ok(parent.filter(|_| !wrong!(NobodyHasAParent)))
}
/// gettid(2)
pub(crate) fn gettid<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<Tid, Early> {
    if wrong!(EveryThreadHasTheProcessesNumber) {
        return getpid(cx, me).map(Tid::first_of);
    }
    Ok(me.family.called.tid())
}
impl From<Stays> for Early {
    fn from(why: Stays) -> Self {
        match why {
            Stays::NotMine if wrong!(AStrangerIsForbidden) => Errno::EPERM.into(),
            Stays::NotMine => Errno::ESRCH.into(),
            Stays::IsAnother => Errno::EACCES.into(),
            Stays::NotAllowed => Errno::EPERM.into(),
            Stays::IsAThread => Errno::EINVAL.into(),
        }
    }
}
arguments! {
    pub(crate) struct SetpgidArgs { to(who, group): ToGroup }
}
/// setpgid(2)
///
/// Linux's order: a group below 0 (EINVAL), whether that is the caller or a child of its (ESRCH), and then whether it may go
/// there (EPERM), or has become another program (EACCES). [`Member::moves`] has the rules.
pub(crate) fn setpgid<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SetpgidArgs,
) -> Result<(), Early> {
    let to = args.to.read()?;
    Ok(me.process.family.member.moves(&mut cx.at, to)?)
}
arguments! {
    pub(crate) struct GetpgidArgs { who: Option<Tid> | ESRCH }
    pub(crate) struct GetsidArgs { who: Option<Tid> | ESRCH }
}
/// getpgid(2). Anybody in the container may ask about anybody there, also about one that has ended.
pub(crate) fn getpgid<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: GetpgidArgs,
) -> Result<Group, Early> {
    Ok(belongs(cx, me, args.who.read()?)?.group)
}
/// getpgrp(2). Only x86-64 has it, and elsewhere the C library asks `getpgid`.
pub(crate) fn getpgrp<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<Group, Early> {
    Ok(belongs(cx, me, None)?.group)
}
/// getsid(2)
pub(crate) fn getsid<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: GetsidArgs,
) -> Result<Session, Early> {
    Ok(belongs(cx, me, args.who.read()?)?.session)
}
fn belongs<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    who: Option<Tid>,
) -> Result<Belongs, Errno> {
    let belongs = me.process.family.member.belongs(&mut cx.at, who);
    belongs.ok_or(Errno::ESRCH)
}
/// setsid(2)
pub(crate) fn setsid<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<Session, Early> {
    Ok(me.process.family.member.begins_a_session(&mut cx.at)?)
}
/// sched_yield(2). It never fails: whoever is alone goes on at once.
pub(crate) fn sched_yield<S: Sys>(cx: &mut Cx<'_, S>, _: &LinuxThread<S>) -> Result<(), Early> {
    if !wrong!(AYieldKeepsTheCpu) {
        cx.give_way()
    }
    Ok(())
}
