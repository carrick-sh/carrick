//! Timers that a program reads from a descriptor: timerfd_create(2).
use crate::{CloseOnExec, FromArg, Interval, SleepTime, TimeSpec, call::only_here::OnlyHere};
use carrick_wire::{low_half, record, wrong};

record! {
    /// `struct itimerspec`: how often it comes after the first time, and when that is, or how long it is until then.
    pub struct ItimerSpec {
        every: TimeSpec,
        left: TimeSpec,
    }
}
record! {
    /// How often it has come since somebody has read it: 8 bytes.
    pub struct TimerCount(u64);
}
impl ItimerSpec {
    /// `None` if a number is negative, or if there is a whole second in the nanoseconds of either: EINVAL *(record: `timerfd_create`)*.
    pub fn interval(self) -> Option<Interval> {
        Some(Interval {
            every: self.every.duration()?,
            left: self.left.duration()?,
        })
    }
}
impl From<Interval> for ItimerSpec {
    fn from(Interval { every, left }: Interval) -> ItimerSpec {
        ItimerSpec {
            every: every.into(),
            left: left.into(),
        }
    }
}
impl TimerCount {
    pub const NONE: TimerCount = TimerCount(0);
    pub const ONCE: TimerCount = TimerCount(1);
    /// The first time, and so many after that.
    ///
    /// Bare: a count of times.
    pub const fn once_and(more: u64) -> TimerCount {
        TimerCount(more.saturating_add(1))
    }
    #[must_use]
    pub fn and(self, more: TimerCount) -> TimerCount {
        TimerCount(self.0.saturating_add(more.0))
    }
}
/// What timerfd_create(2) takes: `TFD_NONBLOCK` and `TFD_CLOEXEC`. Anything else is EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerFdFlags(u32);
impl TimerFdFlags {
    const NONBLOCK: u32 = 0x800;
    const CLOEXEC: u32 = 0x8_0000;
    pub fn never_waits(self) -> bool {
        self.0 & Self::NONBLOCK != 0
    }
    pub fn closes(self) -> CloseOnExec {
        CloseOnExec(self.0 & Self::CLOEXEC != 0)
    }
}
impl OnlyHere for TimerFdFlags {}
impl FromArg for TimerFdFlags {
    fn from_arg(raw: u64) -> Option<TimerFdFlags> {
        let flags = low_half(raw);
        let known = Self::NONBLOCK | Self::CLOEXEC;
        (flags & !known == 0 || wrong!(TimerfdTakesAnyFlag)).then_some(TimerFdFlags(flags))
    }
}
/// What timerfd_settime(2) takes. `TFD_TIMER_ABSTIME` says what the time means. `TFD_TIMER_CANCEL_ON_SET` is for the wall clock alone, and does nothing
/// to a timer that goes by another one. Anything else is EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerFdTime(pub SleepTime);
impl OnlyHere for TimerFdTime {}
impl FromArg for TimerFdTime {
    fn from_arg(raw: u64) -> Option<TimerFdTime> {
        const ABSTIME: u32 = 1;
        const CANCEL_ON_SET: u32 = 2;
        let flags = low_half(raw);
        let means = if flags & ABSTIME != 0 {
            SleepTime::UntilWhen
        } else {
            SleepTime::HowLong
        };
        (flags & !(ABSTIME | CANCEL_ON_SET) == 0).then_some(TimerFdTime(means))
    }
}
