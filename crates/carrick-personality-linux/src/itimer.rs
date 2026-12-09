//! Linux `setitimer(2)`, `getitimer(2)`, x86 `alarm(2)` and x86 `pause(2)`
//! for ring-owned processes (#2876).
//!
//! The process owner keeps one per-process `ITIMER_REAL` on the guest
//! counter and raises SIGALRM through its process-directed signal path when
//! it expires. This module owns only the Linux argument contract: `which`
//! and `timeval` validation, the `itimerval` record, and `alarm`'s rounding.
//! `ITIMER_VIRTUAL` and `ITIMER_PROF` need a process CPU-time deadline the
//! ring does not carry yet: they stay a counted refusal, before any user
//! access, rather than an accepted timer that never fires.

use crate::abi::entry::SyscallResult;
use crate::signal::{SignalNative, SignalOutcome};
use carrick_abi::{LINUX_ITIMER_PROF, LINUX_ITIMER_REAL, LINUX_ITIMER_VIRTUAL};
use carrick_core::user_copy::CopyOutcome;
use carrick_guest_arch::UserVa;
use carrick_syscall_abi::{LINUX_EFAULT, LINUX_EINVAL, LinuxErrno};

const NANOS_PER_SECOND: u64 = 1_000_000_000;
const NANOS_PER_MICRO: u64 = 1_000;
const MICROS_PER_SECOND: u64 = 1_000_000;
/// `sizeof(struct itimerval)` on both 64-bit ABIs: two `timeval`s.
pub const ITIMERVAL_BYTES: usize = core::mem::size_of::<carrick_abi::LinuxItimerval>();

/// One interval timer's guest-visible value, in nanoseconds. A zero `value`
/// is a disarmed timer (setitimer(2)).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TimerValue {
    /// Time until the next expiry.
    pub value_ns: u64,
    /// The reload after each expiry; zero is a one-shot timer.
    pub interval_ns: u64,
}

impl TimerValue {
    pub const DISARMED: Self = Self {
        value_ns: 0,
        interval_ns: 0,
    };

    /// Decode an `itimerval` (`it_interval`, then `it_value`). Linux refuses
    /// a negative or out-of-range `tv_usec` and a negative `tv_sec` with
    /// EINVAL (setitimer(2)).
    pub fn from_itimerval(bytes: [u8; ITIMERVAL_BYTES]) -> Result<Self, LinuxErrno> {
        let word = |at: usize| {
            let mut word = [0; 8];
            word.copy_from_slice(&bytes[at..at + 8]);
            i64::from_le_bytes(word)
        };
        let interval_ns = timeval_nanos(word(0), word(8))?;
        let value_ns = timeval_nanos(word(16), word(24))?;
        Ok(Self {
            value_ns,
            interval_ns,
        })
    }

    /// Encode as an `itimerval`. A non-zero remainder is rounded up to the
    /// next microsecond, so an armed timer never reads back as disarmed.
    pub fn itimerval(self) -> [u8; ITIMERVAL_BYTES] {
        let mut bytes = [0; ITIMERVAL_BYTES];
        bytes[..16].copy_from_slice(&timeval_bytes(self.interval_ns));
        bytes[16..].copy_from_slice(&timeval_bytes(self.value_ns));
        bytes
    }

    /// `alarm(2)`'s answer: the seconds left on the previous timer, rounded to
    /// the nearest second (`>= 0.5s` rounds up, `< 0.5s` rounds down), with a
    /// floor of 1 whenever any non-zero remainder is armed.
    pub fn alarm_seconds(self) -> u64 {
        if self.value_ns == 0 {
            return 0;
        }
        let whole = self.value_ns / NANOS_PER_SECOND;
        let rem = self.value_ns % NANOS_PER_SECOND;
        whole
            .saturating_add(u64::from(rem >= NANOS_PER_SECOND / 2))
            .max(1)
    }
}

fn timeval_nanos(seconds: i64, micros: i64) -> Result<u64, LinuxErrno> {
    let seconds = u64::try_from(seconds).map_err(|_| LINUX_EINVAL)?;
    let micros = u64::try_from(micros).map_err(|_| LINUX_EINVAL)?;
    if micros >= MICROS_PER_SECOND {
        return Err(LINUX_EINVAL);
    }
    Ok(seconds
        .saturating_mul(NANOS_PER_SECOND)
        .saturating_add(micros * NANOS_PER_MICRO))
}

fn timeval_bytes(nanos: u64) -> [u8; 16] {
    let micros = nanos.div_ceil(NANOS_PER_MICRO);
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&(micros / MICROS_PER_SECOND).to_le_bytes());
    bytes[8..].copy_from_slice(&(micros % MICROS_PER_SECOND).to_le_bytes());
    bytes
}

/// What one `which` names on Linux.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimerWhich {
    /// `ITIMER_REAL`: served in ring.
    Real,
    /// `ITIMER_VIRTUAL`/`ITIMER_PROF`: a Linux timer the ring does not
    /// measure yet (process CPU time).
    Unserved,
    /// Not a timer: EINVAL.
    Invalid,
}

pub fn timer_which(which: u64) -> TimerWhich {
    // `which` is a C int: Linux never sees the register's upper half.
    match u64::from(which as u32) {
        LINUX_ITIMER_REAL => TimerWhich::Real,
        LINUX_ITIMER_VIRTUAL | LINUX_ITIMER_PROF => TimerWhich::Unserved,
        _ => TimerWhich::Invalid,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ItimerCall {
    Getitimer,
    Setitimer,
    /// x86 `alarm(seconds)`.
    Alarm,
}

fn returned(value: i64) -> Option<SignalOutcome> {
    Some(SignalOutcome::Returned {
        result: SyscallResult::new(value),
        work: false,
    })
}

/// Serve one routed interval-timer call. `None` leaves the call to its
/// counted refusal, always before any user access: an owner without a ring
/// interval timer, or a CPU-time timer.
pub fn invoke(call: ItimerCall, native: &mut dyn SignalNative<'_>) -> Option<SignalOutcome> {
    let args = native.arguments();
    match call {
        ItimerCall::Alarm => {
            // `alarm(unsigned int seconds)`.
            let seconds = u64::from(args[0] as u32);
            let new = TimerValue {
                value_ns: seconds * NANOS_PER_SECOND,
                interval_ns: 0,
            };
            match native.process_signals()?.real_timer(Some(new))? {
                Ok(old) => returned(old.alarm_seconds() as i64),
                Err(errno) => returned(errno.guest_retval()),
            }
        }
        ItimerCall::Getitimer => {
            let [which, address, ..] = args;
            match timer_which(which) {
                TimerWhich::Real => {}
                TimerWhich::Unserved => return None,
                TimerWhich::Invalid => return returned(LINUX_EINVAL.guest_retval()),
            }
            let current = match native.process_signals()?.real_timer(None)? {
                Ok(current) => current,
                Err(errno) => return returned(errno.guest_retval()),
            };
            write_itimerval(native, address, current)
        }
        ItimerCall::Setitimer => {
            let [which, new_address, old_address, ..] = args;
            match timer_which(which) {
                TimerWhich::Real => {}
                TimerWhich::Unserved => return None,
                TimerWhich::Invalid => return returned(LINUX_EINVAL.guest_retval()),
            }
            // A NULL new value reads as a disarm (Linux keeps this legacy
            // behaviour, with a warning; native probe answers 0).
            let new = if new_address == 0 {
                TimerValue::DISARMED
            } else {
                let mut bytes = [0; ITIMERVAL_BYTES];
                match native.copy_in(&mut bytes, UserVa::new(new_address)) {
                    CopyOutcome::Done => {}
                    CopyOutcome::Fault => return returned(LINUX_EFAULT.guest_retval()),
                    CopyOutcome::NotYet(request) => return Some(native.wait_guest_copy(request)),
                }
                match TimerValue::from_itimerval(bytes) {
                    Ok(value) => value,
                    Err(errno) => return returned(errno.guest_retval()),
                }
            };
            let old = match native.process_signals()?.real_timer(Some(new))? {
                Ok(old) => old,
                Err(errno) => return returned(errno.guest_retval()),
            };
            if old_address == 0 {
                return returned(0);
            }
            write_itimerval(native, old_address, old)
        }
    }
}

fn write_itimerval(
    native: &mut dyn SignalNative<'_>,
    address: u64,
    value: TimerValue,
) -> Option<SignalOutcome> {
    if address == 0 {
        return returned(LINUX_EFAULT.guest_retval());
    }
    let bytes = value.itimerval();
    match native.copy_out(UserVa::new(address), &bytes) {
        CopyOutcome::Done => returned(0),
        CopyOutcome::Fault => returned(LINUX_EFAULT.guest_retval()),
        // The timer already changed: retain the answer and its output.
        CopyOutcome::NotYet(_) => {
            Some(native.finish_signal_output(UserVa::new(address), alloc::vec::Vec::from(bytes)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn itimerval_round_trips_and_rounds_up_to_a_microsecond() {
        let mut bytes = [0; ITIMERVAL_BYTES];
        bytes[0..8].copy_from_slice(&0i64.to_le_bytes());
        bytes[8..16].copy_from_slice(&300_000i64.to_le_bytes());
        bytes[16..24].copy_from_slice(&2i64.to_le_bytes());
        bytes[24..32].copy_from_slice(&500_000i64.to_le_bytes());
        let value = TimerValue::from_itimerval(bytes).unwrap();
        assert_eq!(value.interval_ns, 300_000_000);
        assert_eq!(value.value_ns, 2_500_000_000);
        assert_eq!(value.itimerval(), bytes);
        // One nanosecond left is one microsecond, never a disarmed zero.
        let tail = TimerValue {
            value_ns: 1,
            interval_ns: 0,
        }
        .itimerval();
        assert_eq!(i64::from_le_bytes(tail[24..32].try_into().unwrap()), 1);
    }

    #[test]
    fn invalid_timevals_are_einval() {
        for (sec, usec) in [(0i64, 1_000_000i64), (0, -1), (-1, 0)] {
            let mut bytes = [0; ITIMERVAL_BYTES];
            bytes[16..24].copy_from_slice(&sec.to_le_bytes());
            bytes[24..32].copy_from_slice(&usec.to_le_bytes());
            assert_eq!(TimerValue::from_itimerval(bytes), Err(LINUX_EINVAL));
        }
    }

    #[test]
    fn alarm_rounds_remaining_seconds_up() {
        let at = |value_ns| TimerValue {
            value_ns,
            interval_ns: 0,
        };
        assert_eq!(at(0).alarm_seconds(), 0);
        assert_eq!(at(1).alarm_seconds(), 1);
        assert_eq!(at(200_000_000).alarm_seconds(), 1);
        assert_eq!(at(499_999_999).alarm_seconds(), 1);
        assert_eq!(at(500_000_000).alarm_seconds(), 1);
        assert_eq!(at(1_499_999_999).alarm_seconds(), 1);
        assert_eq!(at(1_500_000_000).alarm_seconds(), 2);
        assert_eq!(at(4_999_999_999).alarm_seconds(), 5);
        assert_eq!(at(5_000_000_000).alarm_seconds(), 5);
        assert_eq!(at(5_200_000_000).alarm_seconds(), 5);
        assert_eq!(at(5_499_999_999).alarm_seconds(), 5);
        assert_eq!(at(5_500_000_000).alarm_seconds(), 6);
        assert_eq!(
            at(u64::MAX).alarm_seconds(),
            u64::MAX / NANOS_PER_SECOND + 1
        );
    }

    #[test]
    fn which_takes_the_low_int_only() {
        assert_eq!(timer_which(0), TimerWhich::Real);
        assert_eq!(timer_which(0x1_0000_0000), TimerWhich::Real);
        assert_eq!(timer_which(1), TimerWhich::Unserved);
        assert_eq!(timer_which(2), TimerWhich::Unserved);
        assert_eq!(timer_which(3), TimerWhich::Invalid);
        assert_eq!(timer_which(u64::MAX), TimerWhich::Invalid);
    }
}
