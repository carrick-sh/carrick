//! Processes and threads: how they begin, who they are, and how their parents hear of their end.
//!
//! `family.rs` has who is whose child, and this what a program sees of it. Each declaration has its call's arguments in the
//! order of its man page.
use crate::{
    Arg, LinuxRegs, Place, PlaceInTheChild, PlaceOrNull,
    about::{EVERYBODY, Memory},
    arguments,
    family::{Begins, Belongs, Got, Member, NoChild, NotNow, Stays, Unborn, Wants},
    linux::{Early, LinuxThread},
    memory,
    signal::{self, Cut, waits},
};
use carrick_arch::{Arch, UserVa};
use carrick_kernel::{Cx, ForkFailed};
use carrick_linux_abi::{
    Asked, ChildNews, ChildStack, ChildTid, CloneFlags, Errno, ExitCode, Group, Makes, NotAsked,
    ParentTid, Pid, Session, SigInfo, Signal, Status, Tid, ToGroup, WaitOptions, WaitStatus,
    WaitidOptions, WaitsFor, Whom, Word,
};
use carrick_mem::{NoFork, NoMemory, Ref, Sys};
use carrick_sync::{At, Killed, Law, Level, Locked, MayWaitForever, ObjectL, Top};
use carrick_wire::wrong;

pub(crate) struct OfProcess<S: Sys> {
    pub(crate) member: Ref<Member<S>>,
}
pub(crate) struct OfThread<S: Sys> {
    /// The thread's own number, which nobody changes. The first one's is its process's.
    pub(crate) tid: Tid,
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
    fn new(tid: Tid, begins: Option<PlaceInTheChild<ChildTid>>, ends: Option<UserVa>) -> Self {
        let places = Locked::new(Places { begins, ends });
        OfThread { tid, places }
    }
    /// For the first thread of a container.
    pub(crate) fn of_the_first(member: &Member<S>) -> Self {
        OfThread::new(Tid::first_of(member.pid()), None, None)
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

impl From<NotAsked> for Early {
    fn from(why: NotAsked) -> Self {
        match why {
            NotAsked::Refused => Errno::EINVAL.into(),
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
    let Asked {
        makes,
        tells_the_parent,
        tells_the_child,
        clears_the_number,
        sets_the_thread_pointer,
    } = args.flags.read().asked()?;
    let mut regs = cx.regs().clone();
    let child_tid = args.child_tid.read();
    let ends = child_tid.to_clear().filter(|_| clears_the_number);
    let mut told = Told {
        to_its_parent: tells_the_parent.then(|| args.parent_tid.read()),
        to_itself: tells_the_child.then_some(child_tid),
        as_it_ends: ends,
    };
    if wrong!(TheParentHearsNoNumber) {
        told.to_its_parent = None
    }
    let pointer = sets_the_thread_pointer.then(|| args.tls.read());
    let (memory, at_its_end) = match makes {
        Makes::Thread => {
            regs.moves_to(args.stack.read())?;
            return new_thread(cx, me, regs, pointer, told);
        }
        // Slice 4: a child with a thread pointer of its own, and one that has either of these alone.
        Makes::Process { .. } if pointer.is_some() => return Err(Early::Unwritten),
        Makes::Process {
            shares_memory,
            waits,
            at_its_end,
        } => match (shares_memory, waits) {
            (false, false) => (Memory::Copied, at_its_end),
            (true, true) if told.is_nowhere() => (Memory::Lent, at_its_end),
            _ => return Err(Early::Unwritten),
        },
    };
    regs.moves_to(args.stack.read())?;
    let at_its_end = if wrong!(EveryCloneIsAFork) {
        Some(Signal::SIGCHLD)
    } else {
        at_its_end
    };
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
/// Another thread of this process. It goes on with `regs`, and the call answers 0 to it. Its thread pointer is `pointer`, or its maker's.
///
/// What others may see of it comes at the end, when nothing can fail any more: the number in its maker's memory, and then the thread. So
/// whoever shares this memory finds the number there, also the thread itself.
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
    } = told;
    regs.answer(().into());
    let member = &me.process.family.member;
    let begins = match to_itself {
        Some(_) => Begins::WithAnAlert,
        None => Begins::AtOnce,
    };
    let new = member.expects_a_thread(&mut cx.at, begins);
    let new = new.map_err(|why| no_child(cx, me, why))?;
    let its = OfThread::new(new.tid(), to_itself, as_it_ends);
    let mut has_a_pointer = Ok(());
    let ready = me.beside(&mut cx.at, its).and_then(|role| {
        cx.sibling(role, |copy, extra| {
            *copy = regs;
            if let Some(to) = pointer
                && !wrong!(ASiblingHasItsMakersThreadPointer)
            {
                has_a_pointer = <S::A as Arch>::Regs::thread_pointer(extra, to)
            }
        })
    });
    let ready = ready.map_err(Early::from);
    let ready = ready.and_then(|ready| has_a_pointer.map(|()| ready).map_err(Early::from));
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
        member.has_a_thread(&mut cx.at, ready, new)?;
        return tells(cx, to_its_parent, tid).map(|()| tid);
    }
    if let Err(why) = tells(cx, to_its_parent, tid) {
        drop(ready);
        member.never_comes_a_thread(&mut cx.at, new);
        return Err(why);
    }
    Ok(member.has_a_thread(&mut cx.at, ready, new)?)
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
}
impl Told {
    const NOWHERE: Told = Told {
        to_its_parent: None,
        to_itself: None,
        as_it_ends: None,
    };
    fn is_nowhere(&self) -> bool {
        self.to_its_parent.is_none() && self.to_itself.is_none() && self.as_it_ends.is_none()
    }
}
/// The first thing that a child or a new thread does, before its program's first instruction, if somebody wants its number. A child waits
/// until its parent has that. Then it writes its own: it has a copy of its parent's memory by now, and only it writes there.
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
    let put = place.put_as_the_child(cx, me.family.tid.into());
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
    regs.answer(().into());
    let member = &me.process.family.member;
    let Told {
        to_its_parent,
        to_itself,
        as_it_ends,
    } = told;
    let alerts_child = to_itself.is_some();
    let waits_for_parent = to_its_parent.is_some();
    let files = me.copy_files(cx)?;
    let is_lent = memory == Memory::Lent && !wrong!(AVforkPromisesTwice);
    let setup = ChildSetup {
        memory,
        at_its_end,
        alerts: (alerts_child, waits_for_parent),
        to_itself,
        as_it_ends,
    };
    let made = if is_lent || wrong!(ForkCopiesAboutBeforeChange) {
        make_child_outside(cx, me, files, &regs, setup)
    } else {
        make_child_copied(cx, me, files, &regs, setup)
    };
    let (ready, child) = match made {
        Ok(both) => both,
        Err(why) => {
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
/// What a child needs from its parent's `clone`/`fork` call.
struct ChildSetup {
    memory: Memory,
    at_its_end: Option<Signal>,
    alerts: (bool, bool),
    to_itself: Option<PlaceInTheChild<ChildTid>>,
    as_it_ends: Option<UserVa>,
}
/// The child ready to commit, or the reason it failed.
type MadeChild<'a, S> = Result<(carrick_kernel::ForkReady<'a, S>, Unborn<S>), Early>;
/// Builds a child that shares its parent's memory (`vfork`), or copies `About` outside `Space::change` when planted.
#[inline(never)]
fn make_child_outside<'a, S: Sys>(
    cx: &mut Cx<'a, S>,
    me: &LinuxThread<S>,
    files: crate::files::OfProcess<S>,
    regs: &<S::A as Arch>::Regs,
    setup: ChildSetup,
) -> MadeChild<'a, S>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    let is_lent = setup.memory == Memory::Lent && !wrong!(AVforkPromisesTwice);
    let member = &me.process.family.member;
    let child = expects_at(
        &mut cx.at,
        member,
        setup.memory,
        setup.at_its_end,
        setup.alerts,
    )
    .map_err(|why| no_child(cx, me, why))?;
    let its = OfThread::new(
        Tid::first_of(child.member().pid()),
        setup.to_itself,
        setup.as_it_ends,
    );
    let goes = memory::goes_to_a_child::<S>;
    let change = |copy: &mut <S::A as Arch>::Regs| copy.clone_from(regs);
    let ready = me
        .copy_with(&mut cx.at, files, child.member(), its)
        .map_err(Early::from)
        .and_then(|roles| {
            Ok(if is_lent {
                cx.lend(roles, change)?
            } else {
                cx.fork(roles, goes, change)?
            })
        });
    match ready {
        Ok(ready) => Ok((ready, child)),
        Err(why) => {
            if !wrong!(FailedForkKeepsTheNumber) {
                member.never_comes(&mut cx.at, child)
            }
            Err(why)
        }
    }
}
/// Copies the parent's memory and `OfTheMemory` in one hold of `Space::change`.
#[inline(never)]
fn make_child_copied<'a, S: Sys>(
    cx: &mut Cx<'a, S>,
    me: &LinuxThread<S>,
    files: crate::files::OfProcess<S>,
    regs: &<S::A as Arch>::Regs,
    setup: ChildSetup,
) -> MadeChild<'a, S>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    enum ForkWhy {
        Fork(NoFork),
        Child(NoChild),
    }
    impl From<NoFork> for ForkWhy {
        fn from(why: NoFork) -> Self {
            ForkWhy::Fork(why)
        }
    }
    impl From<NoChild> for ForkWhy {
        fn from(why: NoChild) -> Self {
            ForkWhy::Child(why)
        }
    }
    impl From<NoMemory> for ForkWhy {
        fn from(why: NoMemory) -> Self {
            ForkWhy::Fork(why.into())
        }
    }
    let member = &me.process.family.member;
    let goes = memory::goes_to_a_child::<S>;
    let change = |copy: &mut <S::A as Arch>::Regs| copy.clone_from(regs);
    match cx.fork_with(goes, change, |at| {
        let child = expects_at(at, member, setup.memory, setup.at_its_end, setup.alerts)?;
        let its = OfThread::new(
            Tid::first_of(child.member().pid()),
            setup.to_itself,
            setup.as_it_ends,
        );
        match me.copy_with(at, files, child.member(), its) {
            Ok(roles) => Ok((roles, child)),
            Err(why) => {
                if !wrong!(FailedForkKeepsTheNumber) {
                    member.never_comes(at, child)
                }
                Err(ForkWhy::from(why))
            }
        }
    }) {
        Ok(both) => Ok(both),
        Err(ForkFailed { why, made }) => {
            if let Some(child) = made
                && !wrong!(FailedForkKeepsTheNumber)
            {
                member.never_comes(&mut cx.at, child)
            }
            Err(match why {
                ForkWhy::Fork(why) => Early::from(why),
                ForkWhy::Child(why) => no_child(cx, me, why),
            })
        }
    }
}
/// All that the child needs of its family, and what the two have to do before its program begins.
fn expects_at<S: Sys, H: MayWaitForever>(
    at: &mut At<'_, H>,
    member: &Member<S>,
    memory: Memory,
    at_its_end: Option<Signal>,
    (alerts_child, waits_for_parent): (bool, bool),
) -> Result<Unborn<S>, NoChild> {
    let mut child = member.expects(at, at_its_end, memory)?;
    if alerts_child {
        child.begins_with_an_alert()
    }
    if waits_for_parent {
        child.begins_behind_its_parent(at)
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
    Ok(me.family.tid)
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
