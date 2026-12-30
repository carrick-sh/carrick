//! Sleeping until a time comes: nanosleep(2) and clock_nanosleep(2). What sleeps until something happens is with that, and `pause` with the
//! signals.
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    Place, PlaceOrNull, arguments,
    linux::{Early, LinuxThread},
    signal::{BehindAStop, Cut, OrStood, until_a_signal, waits_unless_it_stands},
};
use carrick_kernel::{Cx, Moment};
use carrick_linux_abi::{ClockId, Errno, SleepTime, TimeSpec};
use carrick_mem::Sys;
use carrick_sync::{Ended, Until, wait_any};
use carrick_wire::{WallDeadline, WallTime, stop, wrong};
use core::{cell::Cell, time::Duration};

arguments! {
    pub(crate) struct NanosleepArgs {
        time: Place<TimeSpec>,
        left: PlaceOrNull<TimeSpec>,
    }
    pub(crate) struct ClockNanosleepArgs {
        clock: ClockId | EINVAL,
        means: SleepTime,
        time: Place<TimeSpec>,
        left: PlaceOrNull<TimeSpec>,
    }
}
/// nanosleep(2). A bad place for the time (EFAULT) comes before a bad time (EINVAL).
pub(crate) fn nanosleep<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: NanosleepArgs,
) -> Result<(), Early> {
    let time = asked(cx, args.time.read())?;
    let until = cx.kernel().moment_after(time);
    sleeps(cx, me, Target::Moment(until), args.left.read(), time)
}
/// What a sleep goes by. The two clocks go equally fast, so that makes a difference only for a time until when.
enum By {
    SinceZero,
    TheWall,
}
/// What a sleep waits for: a fixed tick on the monotonic counter, or a time on the wall clock (which may be set back while waiting).
#[derive(Clone, Copy)]
enum Target {
    Moment(Moment),
    Wall(WallTime),
}
/// clock_nanosleep(2). Linux's order: whether there is such a clock (EINVAL), whether anybody can sleep by it (EOPNOTSUPP), and then the
/// time as in `nanosleep`. After a time until when, nobody hears what is left.
///
/// If the wall clock is set back while somebody sleeps until a wall-clock time, it looks at the clock again when its timer ends and sleeps
/// on until the new time. If it jumps ahead, a sleeper still waits for its original tick.
pub(crate) fn clock_nanosleep<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ClockNanosleepArgs,
) -> Result<(), Early> {
    let (by, wakes_the_machine) = match args.clock.read()? {
        ClockId::Realtime | ClockId::Tai => (By::TheWall, false),
        ClockId::Monotonic | ClockId::Boottime => (By::SinceZero, false),
        ClockId::RealtimeAlarm => (By::TheWall, true),
        ClockId::BoottimeAlarm => (By::SinceZero, true),
        ClockId::ThreadCpuTime
        | ClockId::MonotonicRaw
        | ClockId::RealtimeCoarse
        | ClockId::MonotonicCoarse
            if !wrong!(AnyClockWakesSomebody) =>
        {
            return Err(Errno::EOPNOTSUPP.into());
        }
        ClockId::MonotonicRaw
        | ClockId::RealtimeCoarse
        | ClockId::MonotonicCoarse
        | ClockId::ThreadCpuTime => (By::SinceZero, false),
        // Something has to ring when a process has worked for so long. The timers of slice 5 need that too.
        ClockId::ProcessCpuTime | ClockId::CpuTimeOfOne(_) => return Err(Early::Unwritten),
    };
    let time = asked(cx, args.time.read())?;
    // Whoever wants to wake a machine that sleeps needs CAP_WAKE_ALARM, and a container's root hasn't got that: capabilities(7).
    if wakes_the_machine {
        return Err(Errno::EPERM.into());
    }
    match args.means.read() {
        SleepTime::HowLong => {
            let until = cx.kernel().moment_after(time);
            sleeps(cx, me, Target::Moment(until), args.left.read(), time)
        }
        SleepTime::UntilWhen => {
            let target = match by {
                By::SinceZero => Target::Moment(Moment::since_zero(time)),
                By::TheWall => Target::Wall(WallTime(0).saturating_add(time)),
            };
            let nobody_hears = wrong!(AnAbsoluteSleepSaysWhatIsLeft);
            let left = args.left.read().filter(|_| nobody_hears);
            sleeps(cx, me, target, left, time)
        }
    }
}
/// restart_syscall(2). When a thread is stopped in a sleep and goes on, Linux makes it call this, and then it sleeps for what was left. Here
/// it stays in its call all the time, so nothing is ever left to go on with. Linux answers the same to a program that calls it by itself.
pub(crate) fn restart_syscall() -> Result<(), Early> {
    Err(Errno::EINTR.into())
}

/// The time that the program has passed.
fn asked<S: Sys>(cx: &mut Cx<'_, S>, from: Place<TimeSpec>) -> Result<Duration, Early> {
    let time = from.get(cx)?.duration();
    if wrong!(ABadTimeSleeps) {
        return Ok(time.unwrap_or_default());
    }
    Ok(time.ok_or(Errno::EINVAL)?)
}
/// A sleep is a wait for nothing, with an end. A handler ends it before that, whatever its flags say: EINTR, and what is left goes there.
/// A signal that does nothing doesn't end it, nor does it begin anew then.
///
/// If the process has to stand, the sleep ends when it would have ended without that. But what is left as the stop comes goes there each time, and if
/// the program has no memory there, that ends the call: EFAULT *(record: `stopmatrix-edges`)*. A handler that comes during the stop doesn't hear how
/// long that took.
fn sleeps<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    target: Target,
    left: Option<Place<TimeSpec>>,
    asked: Duration,
) -> Result<(), Early> {
    let behind = if left.is_some() && !wrong!(AStopSaysNothingIsLeft) {
        BehindAStop::IsMadeAgain
    } else {
        BehindAStop::GoesOn
    };
    // As a signal cuts the sleep. The thread stands only after that.
    let is_left = Cell::new(Duration::ZERO);
    let mut once = |cx: &mut Cx<'_, S>| {
        loop {
            match target {
                Target::Moment(until) => {
                    // A look at the clock comes first, so a time that has come wins over a signal that came with it.
                    if cx.left_until(until).is_none() || wrong!(ASleepEndsEarly) {
                        return Ok(());
                    }
                    let limit = Until {
                        deadline: cx.kernel().deadline(until),
                        ..until_a_signal()
                    };
                    match wait_any(&mut cx.at, &cx.me, &[], limit) {
                        Ok(_) => stop("it waits for nothing, and that has come"),
                        Err(Ended::TimedOut) => return Ok(()),
                        Err(why) => {
                            if is_left.get() == Duration::ZERO || !wrong!(ASleepKeepsItsFirstRest) {
                                is_left.set(cx.left_until(until).unwrap_or_default())
                            }
                            return Err(why.into());
                        }
                    }
                }
                Target::Wall(wall) => {
                    let _guard = cx.kernel().enter_wall_wait();
                    let (deadline, version) = cx.wall_deadline(wall);
                    let deadline = match deadline {
                        WallDeadline::Reached => return Ok(()),
                        WallDeadline::At(tick) => Some(tick),
                        WallDeadline::Never => None,
                    };
                    let limit = Until {
                        deadline,
                        ..until_a_signal()
                    };
                    let woke =
                        cx.kernel()
                            .wall_waiters()
                            .wait_with(&mut cx.at, &cx.me, limit, |w, _| {
                                if w.is_older_than_latest(version) {
                                    Err(())
                                } else {
                                    Ok(version)
                                }
                            });
                    match woke {
                        Err(()) | Ok(Ok(())) => continue,
                        Ok(Err(Ended::TimedOut)) if wrong!(AWallSleepNeverLooksAgain) => {
                            return Ok(());
                        }
                        Ok(Err(Ended::TimedOut)) => continue,
                        Ok(Err(why)) => return Err(why.into()),
                    }
                }
            }
        }
    };
    loop {
        let why = match waits_unless_it_stands(cx, me, (Cut::Interrupted, behind), &mut once) {
            Ok(()) => return Ok(()),
            Err(why) => why,
        };
        let ends = match why {
            OrStood::Early(why @ Early::Refused(_)) => Some(why),
            OrStood::Early(why) => return Err(why),
            OrStood::Stood => None,
        };
        #[cfg(carrick_planted)]
        if wrong!(ASleepCountsItsStop)
            && let Target::Moment(until) = target
        {
            is_left.set(cx.left_until(until).unwrap_or_default())
        }
        if let Some(left) = &left {
            let rest = if wrong!(WhatIsLeftIsWhatWasAsked) {
                asked
            } else {
                is_left.get()
            };
            left.put_each_time(cx, rest.into())?
        }
        if let Some(why) = ends {
            return Err(why);
        }
    }
}
