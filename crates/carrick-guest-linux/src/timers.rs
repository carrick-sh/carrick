//! Times that come for a process or a descriptor, and not for a thread that sleeps. SLICE5.md, 5.8, writes them.
//!
//! Each declaration has its call's arguments in the order of its man page. What an alarm does when its time has come is with the signals.
use crate::{
    Place, PlaceOrNull,
    args::NotYet,
    arguments,
    family::{ItsLimits, Member},
    linux::{Early, LinuxThread},
    signal::{AtWork, ItsWork},
    wrong,
};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    AlarmIn, AlarmLeft, Answer, Errno, Interval, IntervalTimer, ItimerVal, Resource, Rlimit, Tid,
};
use carrick_mem::Sys;
use carrick_sync::WhichWork;
use core::time::Duration;

arguments! {
    pub(crate) struct AlarmArgs { after: AlarmIn }
    pub(crate) struct SetitimerArgs {
        which: IntervalTimer | EINVAL,
        new: PlaceOrNull<ItimerVal>,
        old: PlaceOrNull<ItimerVal>,
    }
    pub(crate) struct GetitimerArgs {
        which: IntervalTimer | EINVAL,
        to: Place<ItimerVal>,
    }
}
/// alarm(2). It sets the same timer as `setitimer`, so the two take it from each other.
pub(crate) fn alarm<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: AlarmArgs,
) -> Result<AlarmLeft, Early> {
    let new = Interval {
        every: Duration::ZERO,
        left: args.after.read().time().unwrap_or(Duration::ZERO),
    };
    let kernel = cx.kernel();
    let old = me.signals().sets_real_timer(&mut cx.at, kernel, new);
    Ok(old.in_seconds())
}
/// setitimer(2). Linux's order *(record: `getitimer`)*: the place of the new one (EFAULT), whether there is such a timer and such a time
/// (EINVAL), and then the timer is set. Only after that the old one goes to its place. So if that's a bad one (EFAULT), the new one counts all the
/// same.
///
/// Without a new one it stops the old one. Linux says in its log that it won't always do so.
pub(crate) fn setitimer<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SetitimerArgs,
) -> Result<(), Early> {
    let SetitimerArgs { which, new, old } = args;
    let new = match new.read() {
        Some(new) => new.get(cx)?.interval(),
        None => Some(Interval::default()),
    };
    let (which, new) = (which.read()?, new.ok_or(Errno::EINVAL)?);
    let before = match which {
        IntervalTimer::Real => {
            let kernel = cx.kernel();
            me.signals().sets_real_timer(&mut cx.at, kernel, new)
        }
        IntervalTimer::Virtual => sets_by_work(cx, me, WhichWork::Program, new)?,
        IntervalTimer::Prof => sets_by_work(cx, me, WhichWork::All, new)?,
    };
    if let Some(old) = old.read() {
        old.put(cx, before.into())?
    }
    Ok(())
}
/// A timer that goes by the process's work. The first one that a process asks for takes memory, and it never gives that back before its end.
fn sets_by_work<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    of: WhichWork,
    new: Interval,
) -> Result<Interval, Early> {
    let at_work = match me.signals().at_work(&mut cx.at) {
        Some(at_work) => at_work,
        None if new == Interval::default() => return Ok(Interval::default()),
        None => {
            let (member, kernel) = (&me.process.family.member, cx.kernel());
            let made = Member::wants_its_work(member, &mut cx.at, kernel)?;
            me.signals().goes_by_its_work(&mut cx.at, made)
        }
    };
    let its = its_work(cx);
    Ok(AtWork::sets(&at_work, &mut cx.at, &its, of, new))
}
fn asks_by_work<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, of: WhichWork) -> Interval {
    let its = its_work(cx);
    let at_work = me.signals().at_work(&mut cx.at);
    at_work.map_or_else(Interval::default, |at_work| {
        at_work.left(&mut cx.at, &its, of)
    })
}
/// prlimit(2) with a new limit on the CPU time of whoever has this number: seconds that all threads of a process share. The answer is the old one.
///
/// The memory that the process needs for it comes before anything is written.
pub(crate) fn limits_its_work<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    who: Option<Tid>,
    new: Rlimit,
) -> Result<Rlimit, Early> {
    let found = me.process.family.member.finds_its_limits(&mut cx.at, who);
    let ItsLimits { about, runs } = found.ok_or(Errno::ESRCH)?;
    if let Some(runs) = &runs {
        let kernel = cx.kernel();
        runs.may_get_a_limit(&mut cx.at, kernel, new)?
    }
    let old = about.limits(&mut cx.at, Resource::Cpu, new)?;
    if let Some(runs) = runs
        && !wrong!(ALimitOnTimeIsForgotten)
    {
        runs.has_a_new_limit(&mut cx.at)
    }
    Ok(old)
}
fn its_work<'a, S: Sys>(cx: &Cx<'a, S>) -> ItsWork<'a, S> {
    ItsWork {
        kernel: cx.kernel(),
        process: cx.process(),
    }
}
/// getitimer(2). Whether there is such a timer (EINVAL) comes before the place (EFAULT).
pub(crate) fn getitimer<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: GetitimerArgs,
) -> Result<(), Early> {
    let GetitimerArgs { which, to } = args;
    let now = match which.read()? {
        IntervalTimer::Real => {
            let kernel = cx.kernel();
            me.signals().real_timer(&mut cx.at, kernel)
        }
        IntervalTimer::Virtual => asks_by_work(cx, me, WhichWork::Program),
        IntervalTimer::Prof => asks_by_work(cx, me, WhichWork::All),
    };
    Ok(to.read().put(cx, now.into())?)
}
/// timerfd_create(2).
pub(crate) fn timerfd_create<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// timerfd_settime(2).
pub(crate) fn timerfd_settime<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// timerfd_gettime(2).
pub(crate) fn timerfd_gettime<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
