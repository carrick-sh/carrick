//! What a program calls a clock, and how the two older calls write what the wall clock shows: gettimeofday(2) and time(2).
use crate::{FromAnyArg, FromArg, Pid, Tid, TimeSpec, call::only_here::OnlyHere};
use carrick_wire::{WallTime, low_half, record, wrong};
use core::time::Duration;

/// Which clock a program means: clock_gettime(2) has the names. Linux looks only at the low half.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockId {
    Realtime,
    Monotonic,
    ProcessCpuTime,
    ThreadCpuTime,
    MonotonicRaw,
    RealtimeCoarse,
    MonotonicCoarse,
    Boottime,
    RealtimeAlarm,
    BoottimeAlarm,
    Tai,
    /// How long a process or a thread has worked, which is named by its number: clock_getcpuclockid(3).
    CpuTimeOfOne(CpuClock),
}
/// How long one has worked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuClock {
    pub whose: Worker,
    pub counts: CpuTime,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Worker {
    /// All threads of one process. `None` is the caller's.
    Process(Option<Tid>),
    /// `None` is the caller.
    Thread(Option<Tid>),
}
/// What counts as work, and how fine. No manual page has the numbers for these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuTime {
    /// Everything, to the nanosecond.
    Fine,
    /// Everything, as getrusage(2) has it.
    Coarse,
    /// Only the program's own instructions, as getrusage(2) has them.
    CoarseOfTheProgram,
}
impl OnlyHere for ClockId {}
impl FromArg for ClockId {
    fn from_arg(raw: u64) -> Option<ClockId> {
        Some(match low_half(raw) {
            0 => ClockId::Realtime,
            1 => ClockId::Monotonic,
            2 => ClockId::ProcessCpuTime,
            3 => ClockId::ThreadCpuTime,
            4 => ClockId::MonotonicRaw,
            5 => ClockId::RealtimeCoarse,
            6 => ClockId::MonotonicCoarse,
            7 => ClockId::Boottime,
            8 => ClockId::RealtimeAlarm,
            9 => ClockId::BoottimeAlarm,
            11 => ClockId::Tai,
            other => ClockId::CpuTimeOfOne(names_one(other)?),
        })
    }
}
/// Whether such a number may stand for a process or a thread. No manual page says how. The C library turns round each bit of its
/// number, and puts three bits behind them that say what kind of clock it is: `native/c-library-clocks` in `carrick-ladder`.
///
/// Real Linux says EINVAL to two of the eight kinds, whoever it is, and to a number that nobody can have (asked on 7.0). One of the
/// two is for a device: clock_gettime(2), "Dynamic clocks". There is none here.
///
/// Bare: the low half of a register.
fn names_one(clock: u32) -> Option<CpuClock> {
    let (number, kind) = (!(clock.cast_signed() >> 3), clock & 7);
    let number = if wrong!(AnyNegativeNumberIsAClock) && number >= 0 {
        number & 0xffff
    } else {
        number
    };
    let number = u32::try_from(number).ok()?;
    if number > Pid::HIGHEST.get() {
        return None;
    }
    let counts = match kind & 3 {
        0 => CpuTime::Coarse,
        1 => CpuTime::CoarseOfTheProgram,
        2 => CpuTime::Fine,
        _ if wrong!(AnyNegativeNumberIsAClock) => CpuTime::Fine,
        _ => return None,
    };
    // 0 is nobody's number, and stands for the caller.
    let who = Tid::new(number);
    let whose = if kind & 4 == 0 {
        Worker::Process(who)
    } else {
        Worker::Thread(who)
    };
    Some(CpuClock { whose, counts })
}

/// What the time that clock_nanosleep(2) gets means. `TIMER_ABSTIME` says so. Linux looks at no other flag for clocks 0, 1, 7 and 11
/// (`clock_nanosleep` in `carrick-ladder` asks about each), while the two alarm clocks (8 and 9) refuse other flags with EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SleepTime {
    /// How long the program sleeps.
    HowLong,
    /// What its clock shows when it wakes up.
    UntilWhen,
}
impl OnlyHere for SleepTime {}
impl FromAnyArg for SleepTime {
    fn from_any_arg(raw: u64) -> SleepTime {
        const TIMER_ABSTIME: u64 = 1;
        if raw & TIMER_ABSTIME != 0 && !wrong!(AnAbsoluteTimeCountsFromNow) {
            SleepTime::UntilWhen
        } else {
            SleepTime::HowLong
        }
    }
}

record! {
    /// The wall clock in microseconds, for gettimeofday(2): timeval(3type). Both numbers are signed in C.
    ///
    /// Bare: `secs` and `micros` are one's two numbers, and only a program reads them.
    pub struct TimeVal {
        pub(crate) secs: u64,
        pub(crate) micros: u64,
    }
    /// `struct timezone` of gettimeofday(2). Nobody goes by it any more: the C library has a time zone of its own, from a file.
    ///
    /// Bare: `minutes_west` and `summer_time` are one's two numbers. Linux has never used the second.
    pub struct TimeZone {
        minutes_west: u32,
        summer_time: u32,
    }
}
impl TimeZone {
    pub const UTC: TimeZone = TimeZone {
        minutes_west: 0,
        summer_time: 0,
    };
}
record! {
    /// The wall clock in whole seconds, for time(2): `time_t`, which is signed in C.
    ///
    /// It's the call's answer too. So just before 1970 it's the same number as an error, on Linux as well: time(2), "BUGS".
    pub struct Seconds(pub(crate) u64);
}
/// Rounded down, as each of Linux's clocks is.
impl From<WallTime> for TimeVal {
    fn from(at: WallTime) -> TimeVal {
        let TimeSpec { secs, nanos } = at.into();
        let micros = if wrong!(MicrosecondsAreNanoseconds) {
            nanos
        } else {
            nanos / 1_000
        };
        TimeVal { secs, micros }
    }
}
/// Rounded down too.
impl From<Duration> for TimeVal {
    fn from(so_long: Duration) -> TimeVal {
        TimeVal {
            secs: so_long.as_secs(),
            micros: so_long.subsec_micros().into(),
        }
    }
}
impl TimeVal {
    /// For a timer: setitimer(2). `None` if a number is negative, or if there's a whole second in the microseconds.
    pub fn duration(self) -> Option<Duration> {
        let secs = i64::try_from(self.secs).ok()?.unsigned_abs();
        let micros = u32::try_from(self.micros).ok()?;
        let good = micros < 1_000_000 || wrong!(ASecondOfMicroseconds);
        good.then(|| Duration::from_secs(secs).saturating_add(Duration::from_micros(micros.into())))
    }
    /// How long select(2) may wait. `None` if a number is negative: EINVAL. More than a second in the microseconds counts as well, and Linux has
    /// taken it as it is.
    pub fn to_wait(self) -> Option<Duration> {
        let secs = i64::try_from(self.secs).ok()?.unsigned_abs();
        let micros = i64::try_from(self.micros).ok()?.unsigned_abs();
        if wrong!(TooManyMicrosecondsAreNone) && micros >= 1_000_000 {
            return None;
        }
        Some(Duration::from_secs(secs).saturating_add(Duration::from_micros(micros)))
    }
}
impl From<WallTime> for Seconds {
    fn from(at: WallTime) -> Seconds {
        Seconds(TimeSpec::from(at).secs)
    }
}
