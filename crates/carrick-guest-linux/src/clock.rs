//! What a program hears of the time.
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    Place, PlaceOrNull, arguments,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{ClockId, Errno, TimeSpec};
use carrick_mem::Sys;
use carrick_wire::wrong;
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
}
/// clock_gettime(2). The clock (EINVAL) comes before the place (EFAULT).
///
/// There are two clocks, and every other one is one of them: `docs/linux.md`, "Different on purpose".
pub(crate) fn clock_gettime<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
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
        ClockId::Realtime | ClockId::RealtimeCoarse | ClockId::RealtimeAlarm | ClockId::Tai => {
            now.wall.into()
        }
        ClockId::Monotonic
        | ClockId::MonotonicRaw
        | ClockId::MonotonicCoarse
        | ClockId::Boottime
        | ClockId::BoottimeAlarm => now.since_zero.into(),
        // Nobody counts how long a thread has worked. That comes with `getrusage` in slice 4.
        ClockId::ProcessCpuTime | ClockId::ThreadCpuTime | ClockId::CpuTimeOfOne => {
            if wrong!(AnyTimeIsCpuTime) {
                now.since_zero.into()
            } else {
                return Err(Early::Unwritten);
            }
        }
    };
    Ok(to.put(cx, time)?)
}
/// clock_getres(2), in the same order. Without a place it only says whether there is such a clock.
pub(crate) fn clock_getres<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: ClockGetresArgs,
) -> Result<(), Early> {
    /// As on Debian. It depends on how a Linux is built, and another one had 1 ms.
    const COARSE: Duration = Duration::from_millis(4);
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
        | ClockId::Tai => FINE,
        ClockId::ProcessCpuTime | ClockId::ThreadCpuTime | ClockId::CpuTimeOfOne => {
            return Err(Early::Unwritten);
        }
    };
    if let Some(to) = args.to.read() {
        to.put(cx, step.into())?
    }
    Ok(())
}
