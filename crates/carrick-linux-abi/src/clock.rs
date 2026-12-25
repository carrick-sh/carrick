//! What a program calls a clock.
use crate::{FromArg, Pid, call::only_here::OnlyHere};
use carrick_wire::{low_half, wrong};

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
    CpuTimeOfOne,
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
            other if names_one(other) => ClockId::CpuTimeOfOne,
            _ => return None,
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
fn names_one(clock: u32) -> bool {
    let (number, kind) = (!(clock.cast_signed() >> 3), clock & 7);
    let may_be = u32::try_from(number).is_ok_and(|number| number <= Pid::HIGHEST.get());
    let is_one = may_be && !matches!(kind, 3 | 7);
    is_one || wrong!(AnyNegativeNumberIsAClock) && clock.cast_signed() < 0
}
