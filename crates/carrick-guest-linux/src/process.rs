//! Processes and threads: how they begin, who they are, and how their parents hear of their end.
//!
//! `family.rs` has who is whose child, and this what a program sees of it. Each declaration has its call's arguments in the
//! order of its man page.
use crate::{
    LinuxRegs, Place, PlaceInTheChild, PlaceOrNull,
    about::{EVERYBODY, Memory},
    arguments,
    family::{Belongs, Got, Member, NoChild, NotNow, Stays, Wants},
    linux::{Early, LinuxThread},
    memory,
    signal::{self, Cut, waits},
};
use carrick_arch::Arch;
use carrick_kernel::Cx;
use carrick_linux_abi::{
    ChildNews, ChildStack, ChildTid, CloneFlags, Errno, ExitCode, Group, ParentTid, Pid, Session,
    SigInfo, Signal, Status, Tid, ToGroup, WaitOptions, WaitStatus, WaitidOptions, WaitsFor, Whom,
    Word,
};
use carrick_mem::{NoFork, NoMemory, Ref, Sys};
use carrick_sync::{At, Killed, Law, Level, Locked, ObjectL};
use carrick_wire::wrong;

pub(crate) struct OfProcess<S: Sys> {
    pub(crate) member: Ref<Member<S>>,
}
/// Where a child is to find its own number, if whoever made it wants that. It's here until the child has begun.
pub(crate) struct OfThread<S: Sys> {
    number_goes: Locked<NumberGoes, ObjectL, S>,
}
struct NumberGoes(Option<PlaceInTheChild<ChildTid>>);
impl Law for NumberGoes {
    /// Nobody waits for it. The child hears of it by an alert, `BEGINS`.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> OfThread<S> {
    fn new(number_goes: Option<PlaceInTheChild<ChildTid>>) -> Self {
        let number_goes = Locked::new(NumberGoes(number_goes));
        OfThread { number_goes }
    }
}
impl<S: Sys> Default for OfThread<S> {
    fn default() -> Self {
        OfThread::new(None)
    }
}

impl From<Killed> for Early {
    fn from(_: Killed) -> Self {
        Early::Dying
    }
}
impl From<NoMemory> for Early {
    fn from(_: NoMemory) -> Self {
        Errno::ENOMEM.into()
    }
}
impl From<NoFork> for Early {
    fn from(why: NoFork) -> Self {
        match why {
            NoFork::NoMemory => NoMemory.into(),
            NoFork::Killed(why) => why.into(),
        }
    }
}
/// fork(2)
fn no_child<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, why: NoChild) -> Early {
    match why {
        NoChild::NoMemory => NoMemory.into(),
        NoChild::NoNumber => Errno::EAGAIN.into(),
        NoChild::Signal => signal::comes_first(cx, me),
    }
}

arguments! {
    pub(crate) struct CloneArgs {
        flags: CloneFlags,
        stack: ChildStack,
        parent_tid: Place<ParentTid>,
        child_tid: PlaceInTheChild<ChildTid>,
        #[expect(dead_code, reason = "slice 4: CLONE_SETTLS")]
        tls: Word,
    }
}
/// clone(2), in x86-64's order on both CPUs. The parent hears which thread is new. If that is in a process of its own,
/// it's [`Tid::first_of`] that. Only what `fork` and `vfork` do is written, also glibc's `fork`, with the parent's stack or another, and
/// with any signal that the child sends when it ends, or none.
///
/// Bad places for the numbers are no error at all: the child is there, and nobody hears of it. So nobody looks at what `put` says.
/// The child writes `child_tid` itself, in its own memory: [`begins`].
///
/// With `CLONE_PIDFD` a descriptor goes where `parent_tid` would. There a bad place is EFAULT, and there is no child. This
/// declaration has no room for that descriptor yet.
pub(crate) fn clone<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: CloneArgs,
) -> Result<Tid, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    let flags = args.flags.read();
    let memory = if flags.is_a_vfork() {
        Memory::Lent
    } else {
        Memory::Copied
    };
    if !(flags.is_a_fork() || memory == Memory::Lent) {
        return Err(Early::Unwritten);
    }
    let mut regs = cx.regs().clone();
    regs.moves_to(args.stack.read())?;
    let at_its_end = if wrong!(EveryCloneIsAFork) {
        Some(Signal::SIGCHLD)
    } else {
        flags.at_its_end()
    };
    let mut told = Told {
        to_its_parent: (flags.tells_the_parent()).then(|| args.parent_tid.read()),
        to_itself: (flags.tells_the_child()).then(|| args.child_tid.read()),
    };
    if wrong!(TheParentHearsNoNumber) {
        told.to_its_parent = None
    }
    #[cfg(carrick_planted)]
    if wrong!(TheParentGetsTheNumber) {
        let its_own = told.to_itself.take();
        let child = new_process(cx, me, regs, memory, at_its_end, told)?;
        if let Some(place) = its_own {
            let _forgotten = place.put_as_the_child(cx, Tid::first_of(child).into());
        }
        return Ok(Tid::first_of(child));
    }
    new_process(cx, me, regs, memory, at_its_end, told).map(Tid::first_of)
}
/// Where a child's number goes, beside the answer to its parent. A bad place is no error.
struct Told {
    /// Into its parent's memory: `CLONE_PARENT_SETTID`.
    to_its_parent: Option<Place<ParentTid>>,
    /// Into its own: `CLONE_CHILD_SETTID`.
    to_itself: Option<PlaceInTheChild<ChildTid>>,
}
impl Told {
    const NOWHERE: Told = Told {
        to_its_parent: None,
        to_itself: None,
    };
}
/// The first thing that a child does, before its program's first instruction, if somebody wants its number. It waits until its parent
/// has that. Then it writes its own: it has a copy of its parent's memory by now, and only it writes there.
///
/// If the place is bad, the program goes on, and nobody hears of it. If there is no memory for the page, the child has been ended.
pub(crate) fn begins<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) {
    let member = &me.process.family.member;
    if member.waits_for_its_parent(&mut cx.at, &cx.me).is_err() {
        // It has been killed, and never comes to its program.
        return;
    }
    let place = (me.family.number_goes).with(&mut cx.at, |place, _| place.0.take());
    let Some(place) = place else {
        return;
    };
    let number = Tid::first_of(member.pid());
    let put = place.put_as_the_child(cx, number.into());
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
    let last = Some(Signal::SIGCHLD);
    new_process(cx, me, regs, Memory::Copied, last, Told::NOWHERE)
}
/// vfork(2)
pub(crate) fn vfork<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<Pid, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    let regs = cx.regs().clone();
    let last = Some(Signal::SIGCHLD);
    new_process(cx, me, regs, Memory::Lent, last, Told::NOWHERE)
}
/// A copy of this one, with a `memory` of its own or the same. It goes on with `regs`, and the call answers 0 to it.
fn new_process<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    mut regs: <S::A as Arch>::Regs,
    memory: Memory,
    at_its_end: Option<Signal>,
    told: Told,
) -> Result<Pid, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    let Told {
        to_its_parent,
        to_itself,
    } = told;
    regs.answer(().into());
    let member = &me.process.family.member;
    let child = member.expects(&mut cx.at, at_its_end, memory);
    let mut child = child.map_err(|why| no_child(cx, me, why))?;
    if to_itself.is_some() {
        child.begins_with_an_alert()
    }
    if to_its_parent.is_some() {
        child.begins_behind_its_parent(&mut cx.at)
    }
    let roles = me.copy(cx, child.member(), OfThread::new(to_itself));
    let goes = memory::goes_to_a_child::<S>;
    let change = |copy: &mut _| *copy = regs;
    let ready = roles.and_then(|roles| {
        Ok(match memory {
            Memory::Lent if !wrong!(AVforkPromisesTwice) => cx.lend(roles, change)?,
            Memory::Lent | Memory::Copied => cx.fork(roles, goes, change)?,
        })
    });
    let ready = match ready {
        Ok(ready) => ready,
        Err(why) => {
            if !wrong!(FailedForkKeepsTheNumber) {
                member.never_comes(&mut cx.at, child)
            }
            if wrong!(RefusedForkEndsItsCaller) {
                cx.process().end(&mut cx.at, carrick_kernel::Kill::Asked)
            }
            if wrong!(RefusedForkHasAChild) {
                // There is memory again.
                return fork(cx, me).and(Err(Errno::ENOMEM.into()));
            }
            return Err(why);
        }
    };
    #[cfg(carrick_planted)]
    let mut to_its_parent = to_its_parent;
    #[cfg(carrick_planted)]
    if wrong!(ANumberOfNobody)
        && let Some(place) = to_its_parent.take()
    {
        let _forgotten = place.put(cx, Tid::first_of(child.member().pid()).into());
        child.member().may_begin(&mut cx.at)
    }
    let its_member = child.member().clone();
    let done = member.commit(&mut cx.at, ready, child);
    let child = done.map_err(|why| match why {
        NotNow::Killed(why) => why.into(),
        NotNow::Signal => signal::comes_first(cx, me),
    })?;
    // Only now, because before the commit there may be no child after all, and whoever shares this memory would find a number of
    // nobody. The child waits for it, so one in the same memory finds it at its first look. So it is on Linux. clone(2) only promises
    // the number before the call is back.
    if let Some(place) = to_its_parent {
        tell_parent(cx, place, child, &its_member)?;
    }
    if memory == Memory::Lent && !wrong!(TheLenderGoesOn) {
        cx.has_it_back()?
    }
    Ok(child)
}
/// Writes the child's number into its parent's memory (`CLONE_PARENT_SETTID`) and lets the child begin. A bad place is no
/// error on Linux, so only [`crate::args::NotCopied::Dying`] ends the call.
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
    match put {
        Ok(()) => Ok(()),
        Err(crate::args::NotCopied::Fault) if !wrong!(ABadPlaceRefusesTheFork) => Ok(()),
        Err(crate::args::NotCopied::Dying) if wrong!(ADyingCloneStillAnswers) => Ok(()),
        Err(why) => Err(why.into()),
    }
}
arguments! {
    pub(crate) struct Wait4Args {
        whom: Whom | ESRCH,
        status: PlaceOrNull<WaitStatus>,
        options: WaitOptions | EINVAL,
        usage: Word,
    }
}
/// wait4(2). `None` if children are there, and none has ended yet.
///
/// Linux's order: the options (EINVAL), whom (ESRCH), then whether there are children (ECHILD). If the place for the
/// status is bad, it's EFAULT, and the child has been waited for all the same. The usage comes after the status, so if only
/// that place is bad, the status is there.
///
/// How much CPU time a child has used comes with `getrusage`, in slice 4. Until then it's an unwritten case to ask for that.
pub(crate) fn wait4<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Wait4Args,
) -> Result<Option<Pid>, Early> {
    let how = args.options.read()?;
    let whom = args.whom.read()?;
    if args.usage.read() != Word::ZERO {
        return Err(Early::Unwritten);
    }
    match wait(cx, me, Wants { whom, how })? {
        Got::Child(child, how) => {
            if let Some(status) = args.status.read() {
                let put = status.put(cx, how.into());
                if !wrong!(ABadPlaceIsForgotten) {
                    put?
                }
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
fn wait<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, wants: Wants) -> Result<Got, Early> {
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
        usage: Word,
    }
}
/// waitid(2), whose fifth argument only the kernel knows: wait(2), "C library/kernel differences". Its answer is 0 also without
/// a place for the news, though the page says otherwise.
///
/// Linux writes the news last, and even if there are none: then they are zeros, whatever the error is. So a bad place is EFAULT
/// whatever else is wrong, and by then a child has been waited for. Otherwise it's bad options or whom (EINVAL), a descriptor
/// that is of no process (EBADF), and then no children (ECHILD).
///
/// The usage would come before the news, and only if there is a child: with a bad place for it nobody writes them, and the child
/// is gone all the same. As with [`wait4`], it's an unwritten case.
pub(crate) fn waitid<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: WaitidArgs,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let (whom, options) = (args.whom.read(), args.options.read());
    if args.usage.read() != Word::ZERO {
        return Err(Early::Unwritten);
    }
    let (news, answer) = match end_of_one(cx, me, whom, options) {
        Ok(news) => (news, Ok(())),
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
) -> Result<Option<ChildNews>, Early> {
    let WaitidOptions(how) = options?;
    let whom = match whom? {
        WaitsFor::Children(whom) => whom,
        // Nobody can have one of a process: `pidfd_open` and CLONE_PIDFD aren't written.
        WaitsFor::Pidfd(_) => return Err(Errno::EBADF.into()),
    };
    match wait(cx, me, Wants { whom, how })? {
        Got::Child(child, how) => Ok(Some(ChildNews::new(child, EVERYBODY, how))),
        Got::NotYet => Ok(None),
        Got::Nobody => Err(Errno::ECHILD.into()),
    }
}
arguments! {
    pub(crate) struct ExitArgs { code: ExitCode }
}
/// _exit(2), "C library/kernel differences": only this thread ends. Each process has just one before slice 4, so that is
/// the whole process. Nobody reads an answer.
pub(crate) fn exit<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: ExitArgs,
) -> Result<(), Early> {
    cx.end_process(Status::Exited(args.code.read()).into());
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
    // Each process has only its first thread before slice 4.
    getpid(cx, me).map(Tid::first_of)
}
impl From<Stays> for Early {
    fn from(why: Stays) -> Self {
        match why {
            Stays::NotMine if wrong!(AStrangerIsForbidden) => Errno::EPERM.into(),
            Stays::NotMine => Errno::ESRCH.into(),
            Stays::IsAnother => Errno::EACCES.into(),
            Stays::NotAllowed => Errno::EPERM.into(),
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
