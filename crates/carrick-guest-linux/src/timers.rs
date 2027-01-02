//! Times that come for a process or a descriptor, and not for a thread that sleeps. SLICE5.md, 5.8, writes them.
//!
//! Each declaration has its call's arguments in the order of its man page. What an alarm does when its time has come is with the signals.
use crate::{
    Place, PlaceOrNull,
    args::not_copied,
    arguments,
    bell::{Bell, SetTo},
    descriptors::{FileFlags, OpenFile, What},
    family::Member,
    files,
    linux::{Early, LinuxThread},
    signal::{AtWork, Cut, ItsWork, waits},
};
use carrick_kernel::{Cx, Moment};
use carrick_linux_abi::{
    Access, AlarmIn, AlarmLeft, ByteCount, ClockId, Errno, Fd, Interval, IntervalTimer, ItimerSpec,
    ItimerVal, SleepTime, TimerCount, TimerFdFlags, TimerFdTime,
};
use carrick_mem::{Ref, Sys, Transfer, UserRange};
use carrick_sync::WhichWork;
use carrick_wire::sent;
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
            let member = &me.process.family.member;
            let made = Member::wants_its_work(member, &mut cx.at)?;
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
arguments! {
    pub(crate) struct TimerfdCreateArgs {
        clock: ClockId | EINVAL,
        flags: TimerFdFlags | EINVAL,
    }
    pub(crate) struct TimerfdSettimeArgs {
        fd: Fd | EBADF,
        flags: TimerFdTime | EINVAL,
        new: Place<ItimerSpec>,
        old: PlaceOrNull<ItimerSpec>,
    }
    pub(crate) struct TimerfdGettimeArgs {
        fd: Fd | EBADF,
        to: Place<ItimerSpec>,
    }
}
/// timerfd_create(2). Linux's order: the clock and the flags (EINVAL), and then whether a descriptor is free (EMFILE) *(record: `timerfd_create`)*.
///
/// Only a clock that nobody sets will do. Whoever sleeps by the wall clock has to hear that somebody has set it, and a timer can't yet.
pub(crate) fn timerfd_create<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: TimerfdCreateArgs,
) -> Result<Fd, Early> {
    let (clock, flags) = (args.clock.read()?, args.flags.read()?);
    match clock {
        // Nothing here ever sleeps with the machine, so the two are one.
        ClockId::Monotonic | ClockId::Boottime => {}
        ClockId::Realtime => return Err(Early::Unwritten),
        // As `clock_nanosleep` has it.
        ClockId::RealtimeAlarm | ClockId::BoottimeAlarm => return Err(Errno::EPERM.into()),
        ClockId::ProcessCpuTime
        | ClockId::ThreadCpuTime
        | ClockId::MonotonicRaw
        | ClockId::RealtimeCoarse
        | ClockId::MonotonicCoarse
        | ClockId::Tai
        | ClockId::CpuTimeOfOne(_) => return Err(Errno::EINVAL.into()),
    }
    let linux = me.process.linux;
    let bell = Ref::new(&mut cx.at, &linux.bells, Bell::new())?;
    let file = OpenFile::new(What::Timer(bell), Access::Both);
    let file = Ref::new(&mut cx.at, &linux.files, file)?;
    file.change_flags(&mut cx.at, |now| {
        *now = FileFlags {
            nonblocking: flags.never_waits(),
            ..FileFlags::default()
        }
    });
    let numbers = files::from(cx, me, Fd::STDIN);
    let table = me.files.table(&mut cx.at);
    let open = &table.open;
    Ok(open.open(&mut cx.at, file, numbers, flags.closes())?)
}
/// timerfd_settime(2). Linux's order *(record: `timerfd_create`)*: the place of the new one (EFAULT), the flags and the times (EINVAL), the descriptor
/// (EBADF, and EINVAL if it's no timer). Then the timer is set, and only after that the old one goes to its place. So if that's a bad one (EFAULT), the
/// new one counts all the same.
pub(crate) fn timerfd_settime<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: TimerfdSettimeArgs,
) -> Result<(), Early> {
    let new = args.new.read().get(cx)?;
    let TimerFdTime(means) = args.flags.read()?;
    let Interval { every, left } = new.interval().ok_or(Errno::EINVAL)?;
    let file = me
        .files
        .table(&mut cx.at)
        .open
        .get(&mut cx.at, args.fd.read()?)?;
    let bell = bell_of(&file)?;
    let kernel = cx.kernel();
    let every = every.min(Moment::LAST);
    let new = if left.is_zero() {
        SetTo::Off { every }
    } else {
        let then = match means {
            SleepTime::HowLong => kernel.moment_after(left),
            SleepTime::UntilWhen => Moment::since_zero(left),
        };
        SetTo::Comes { then, every }
    };
    let before = Bell::sets(bell, &mut cx.at, kernel, new);
    if let Some(old) = args.old.read() {
        old.put(cx, before.into())?
    }
    Ok(())
}
/// timerfd_gettime(2). The descriptor comes before the place (EFAULT).
pub(crate) fn timerfd_gettime<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: TimerfdGettimeArgs,
) -> Result<(), Early> {
    let file = me
        .files
        .table(&mut cx.at)
        .open
        .get(&mut cx.at, args.fd.read()?)?;
    let kernel = cx.kernel();
    let now = bell_of(&file)?.asks(&mut cx.at, kernel);
    Ok(args.to.read().put(cx, now.into())?)
}
fn bell_of<S: Sys>(file: &OpenFile<S>) -> Result<&Ref<Bell<S>>, Errno> {
    match file.what() {
        What::Timer(bell) => Ok(bell),
        What::Device(..)
        | What::Input(_)
        | What::Output(_)
        | What::Reading(_)
        | What::Writing(_)
        | What::Named(_)
        | What::Counter(_)
        | What::Somebody(_)
        | What::Signals(_)
        | What::Socket(_)
        | What::Set(_)
        | What::File(..)
        | What::Folder(..) => Err(Errno::EINVAL),
        // Whoever has only the place of a file can do nothing else with it: open(2), `O_PATH`.
        What::Place(_) => Err(Errno::EBADF),
    }
}
/// read(2) and readv(2) of one: how often it has come. As for an eventfd, a buffer with less room than the number is EINVAL, and the number is gone once
/// somebody has taken it, also if its place then has a hole: EFAULT *(record: `timerfd_create-expires`)*.
///
/// Bare: `len` is a count of bytes.
pub(crate) fn read<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (file, bell): (&OpenFile<S>, &Ref<Bell<S>>),
    len: usize,
    buffers: impl Iterator<Item = UserRange>,
) -> Result<ByteCount, Early> {
    const ALL: ByteCount = ByteCount::capped(size_of::<TimerCount>());
    if len < ALL.get() {
        return Err(Errno::EINVAL.into());
    }
    let count = waits(cx, me, Cut::Restarts, |cx| {
        let (until, kernel) = (file.waits(&mut cx.at), cx.kernel());
        let got = Bell::read(bell, &mut cx.at, &cx.me, kernel, until)?;
        got.ok_or(Errno::EAGAIN.into())
    })?;
    let mut to = Transfer::of_pieces(&cx.space, buffers, ALL.get());
    let done = sent(count, |from| to.put(&mut cx.at, &cx.me, from));
    done.map_err(|why| not_copied(cx, why))?;
    Ok(ALL)
}
