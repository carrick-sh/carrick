//! What a program hears of the time.
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    Place, PlaceOrNull, arguments,
    family::{Asks, Works},
    linux::{Early, LinuxThread},
};
use carrick_kernel::{Cx, Used};
use carrick_linux_abi::{
    ClockId, CpuClock, CpuTime, Errno, Seconds, TimeSpec, TimeVal, TimeZone, Worker,
};
use carrick_mem::Sys;
use carrick_wire::{Ticks, wrong};
use core::time::Duration;

arguments! {
    pub(crate) struct ClockGettimeArgs {
        clock: ClockId | EINVAL,
        to: Place<TimeSpec>,
    }
    pub(crate) struct ClockGetresArgs {
        clock: ClockId | EINVAL,
        to: PlaceOrNull<TimeSpec>,
    }
    pub(crate) struct GettimeofdayArgs {
        to: PlaceOrNull<TimeVal>,
        zone: PlaceOrNull<TimeZone>,
    }
    pub(crate) struct TimeArgs {
        to: PlaceOrNull<Seconds>,
    }
}
/// How often a coarse clock goes on, as on Debian. It depends on how a Linux is built, and another one had 1 ms.
const COARSE: Duration = Duration::from_millis(4);

/// clock_gettime(2). The clock (EINVAL) comes before the place (EFAULT).
///
/// There are two clocks. A coarse one shows what one of them showed at its last step, and every other one is one of them:
/// `docs/linux.md`, "Different on purpose". Beside these, each thread and each process has one that goes on while it has a CPU.
pub(crate) fn clock_gettime<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ClockGettimeArgs,
) -> Result<(), Early> {
    let ClockGettimeArgs { clock, to } = args;
    let (clock, to) = (clock.read(), to.read());
    if wrong!(ABadClockIsABadAddress) && clock.is_err() {
        to.put(cx, TimeSpec::from(Duration::ZERO))?;
        return Err(Errno::EINVAL.into());
    }
    let now = cx.kernel().now();
    let time = match clock? {
        ClockId::Realtime | ClockId::RealtimeAlarm | ClockId::Tai => now.wall.into(),
        ClockId::RealtimeCoarse => now.at_the_last_step(COARSE).wall.into(),
        ClockId::MonotonicCoarse => now.at_the_last_step(COARSE).since_zero.into(),
        ClockId::Monotonic | ClockId::MonotonicRaw | ClockId::Boottime | ClockId::BoottimeAlarm => {
            now.since_zero.into()
        }
        ClockId::ProcessCpuTime if wrong!(TheProcessHearsItsThread) => {
            cx.kernel().time_of(its_own(cx).all()).into()
        }
        ClockId::ProcessCpuTime => {
            let used = cx.used_by_the_process().time.all();
            cx.kernel().time_of(used).into()
        }
        ClockId::ThreadCpuTime => cx.kernel().time_of(its_own(cx).all()).into(),
        ClockId::CpuTimeOfOne(clock) => has_worked(cx, me, clock, Asks::WhatItShows)?.into(),
    };
    Ok(to.put(cx, time)?)
}
/// What the clock of a process or a thread shows. EINVAL if nobody is called so, or if it's a thread of another process. That of a process
/// that has ended comes with the times of children, in slice 5.
fn has_worked<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    CpuClock { whose, counts }: CpuClock,
    asks: Asks,
) -> Result<Duration, Early> {
    let (member, caller) = (&me.process.family.member, me.family.called.tid());
    let is_my_own = match whose {
        Worker::Thread(who) => who.is_none_or(|who| who == caller) || wrong!(AnyThreadsClockIsMine),
        Worker::Process(_) => false,
    };
    // Nobody has to look for that.
    let time = if is_my_own {
        its_own(cx)
    } else {
        let who = member.who_works(&mut cx.at, caller, (whose, asks));
        match who.ok_or(Errno::EINVAL)? {
            Works::Process(process) => cx.kernel().used(&process, &mut cx.at.lend()).time,
            Works::Thread(thread) => thread.used(&mut cx.at).time,
            Works::HasEnded => return Err(Early::Unwritten),
        }
    };
    if wrong!(AnyTimeIsCpuTime) {
        return Ok(cx.kernel().now().since_zero);
    }
    Ok(cx.kernel().time_of(counted(time, counts)))
}
/// The time of the thread that asks. It needs no lock.
fn its_own<S: Sys>(cx: &mut Cx<'_, S>) -> Used {
    if wrong!(ItsOwnTimeTakesALock) {
        return cx.thread().used(&mut cx.at).time;
    }
    cx.used_by_the_thread().time
}
fn counted(time: Used, counts: CpuTime) -> Ticks {
    match counts {
        CpuTime::CoarseOfTheProgram if !wrong!(EveryCpuClockHasItAll) => time.program,
        CpuTime::Fine | CpuTime::Coarse | CpuTime::CoarseOfTheProgram => time.all(),
    }
}
/// clock_getres(2), in the same order. Without a place it only says whether there is such a clock.
pub(crate) fn clock_getres<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ClockGetresArgs,
) -> Result<(), Early> {
    const FINE: Duration = Duration::from_nanos(1);
    let step = match args.clock.read()? {
        ClockId::RealtimeCoarse | ClockId::MonotonicCoarse if !wrong!(EveryClockIsFine) => COARSE,
        ClockId::Realtime
        | ClockId::Monotonic
        | ClockId::MonotonicRaw
        | ClockId::RealtimeCoarse
        | ClockId::MonotonicCoarse
        | ClockId::Boottime
        | ClockId::RealtimeAlarm
        | ClockId::BoottimeAlarm
        | ClockId::Tai
        | ClockId::ProcessCpuTime
        | ClockId::ThreadCpuTime => FINE,
        ClockId::CpuTimeOfOne(clock) => {
            has_worked(cx, me, clock, Asks::HowFineItIs)?;
            match clock.counts {
                CpuTime::Fine => FINE,
                CpuTime::Coarse | CpuTime::CoarseOfTheProgram => COARSE,
            }
        }
    };
    if let Some(to) = args.to.read() {
        to.put(cx, step.into())?
    }
    Ok(())
}
/// gettimeofday(2). It writes the time first, so that is there even if the place for the zone is bad.
pub(crate) fn gettimeofday<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: GettimeofdayArgs,
) -> Result<(), Early> {
    let mut zone = args.zone.read();
    if wrong!(TheZoneComesFirst)
        && let Some(zone) = zone.take()
    {
        zone.put(cx, TimeZone::UTC)?
    }
    if let Some(to) = args.to.read() {
        let now = cx.kernel().now().wall;
        to.put(cx, now.into())?
    }
    if let Some(zone) = zone {
        zone.put(cx, TimeZone::UTC)?
    }
    Ok(())
}
/// time(2). Its answer goes to the place too, if there is one.
pub(crate) fn time<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: TimeArgs,
) -> Result<Seconds, Early> {
    let now = Seconds::from(cx.kernel().now().wall);
    if let Some(to) = args.to.read()
        && !wrong!(TheTimeIsOnlyAnswered)
    {
        to.put(cx, now)?
    }
    Ok(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_kind_of_clock_has_only_the_programs_part() {
        let time = Used {
            program: Ticks(3),
            kernel: Ticks(4),
        };
        let all = [CpuTime::Fine, CpuTime::Coarse, CpuTime::CoarseOfTheProgram];
        let shown = all.map(|counts| counted(time, counts));
        assert_eq!(
            shown,
            [Ticks(7), Ticks(7), Ticks(3)],
            "what each kind shows"
        );
    }
}
