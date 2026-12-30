//! Times that come for a process or a descriptor, and not for a thread that sleeps. SLICE5.md, 5.8, writes them.
//!
//! Each declaration has its call's arguments in the order of its man page. What an alarm does when its time has come is with the signals.
use crate::{
    Place, PlaceOrNull,
    args::NotYet,
    arguments,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{AlarmIn, AlarmLeft, Answer, Errno, Interval, IntervalTimer, ItimerVal};
use carrick_mem::Sys;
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
        // Nobody can set one yet, so there is none to stop either.
        IntervalTimer::Virtual | IntervalTimer::Prof if new.left.is_zero() => Interval::default(),
        IntervalTimer::Virtual | IntervalTimer::Prof => return Err(Early::Unwritten),
    };
    if let Some(old) = old.read() {
        old.put(cx, before.into())?
    }
    Ok(())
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
        // As in `setitimer`.
        IntervalTimer::Virtual | IntervalTimer::Prof => Interval::default(),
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
