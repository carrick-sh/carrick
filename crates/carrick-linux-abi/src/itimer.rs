//! Times that a process is told of by a signal: getitimer(2) and alarm(2).
use crate::{FromAnyArg, FromArg, TimeVal, call::only_here::OnlyHere};
use carrick_wire::{low_half, record, wrong};
use core::time::Duration;

/// Which of a process's three timers. It's an int, so Linux looks only at the low half *(record: `getitimer`)*.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntervalTimer {
    /// `ITIMER_REAL`: it goes by a clock on the wall, and `alarm` sets it too. SIGALRM comes.
    Real,
    /// `ITIMER_VIRTUAL`: it goes only while the program's own instructions run. SIGVTALRM comes.
    Virtual,
    /// `ITIMER_PROF`: it goes while the process or the kernel works for it. SIGPROF comes.
    Prof,
}
impl OnlyHere for IntervalTimer {}
impl FromArg for IntervalTimer {
    fn from_arg(raw: u64) -> Option<IntervalTimer> {
        let whole = raw != low_half(raw).into() && wrong!(ATimersNumberIsAWholeRegister);
        match low_half(raw) {
            _ if whole => None,
            0 => Some(IntervalTimer::Real),
            1 => Some(IntervalTimer::Virtual),
            2 => Some(IntervalTimer::Prof),
            _ => None,
        }
    }
}
/// What `alarm` asks for: whole seconds, or 0 for none. It's an unsigned int.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlarmIn(Option<Duration>);
impl AlarmIn {
    /// `None` stops the one that is there.
    pub fn time(self) -> Option<Duration> {
        self.0
    }
}
impl OnlyHere for AlarmIn {}
impl FromAnyArg for AlarmIn {
    fn from_any_arg(raw: u64) -> AlarmIn {
        let secs = low_half(raw);
        AlarmIn((secs != 0).then_some(Duration::from_secs(secs.into())))
    }
}

record! {
    /// `struct itimerval`: how often it comes after the first time, and how long it is until the next one.
    pub struct ItimerVal {
        every: TimeVal,
        left: TimeVal,
    }
}
/// The same as times.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Interval {
    /// 0 if it comes only once.
    pub every: Duration,
    /// 0 if there is none, or if it has rung and nobody has taken its signal.
    pub left: Duration,
}
impl ItimerVal {
    /// `None` if a number is negative, or if there is a whole second in the microseconds of either: EINVAL *(record: `getitimer`)*.
    pub fn interval(self) -> Option<Interval> {
        Some(Interval {
            every: self.every.duration()?,
            left: self.left.duration()?,
        })
    }
}
impl From<Interval> for ItimerVal {
    fn from(Interval { every, left }: Interval) -> ItimerVal {
        ItimerVal {
            every: every.into(),
            left: left.into(),
        }
    }
}
impl Interval {
    /// What `alarm` says was left: whole seconds, to the nearest one, and never 0 as long as there is something *(record: `getitimer-alarm`)*.
    pub fn in_seconds(self) -> AlarmLeft {
        let nearest = self
            .left
            .saturating_add(Duration::from_millis(500))
            .as_secs();
        let least = u64::from(!self.left.is_zero() && !wrong!(NothingIsLeftOfHalfASecond));
        AlarmLeft(u32::try_from(nearest.max(least)).unwrap_or(u32::MAX))
    }
}
/// The answer of `alarm`.
///
/// Bare: seconds, for a program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlarmLeft(pub(crate) u32);
