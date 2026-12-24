//! `clock_getres` knows four clocks, and each counts in steps of less than a second.
//!
//! How long a step really is depends on the machine: one Linux says a nanosecond, another a millisecond. So the number
//! isn't printed. Before each call the time holds -1, or a kernel that answers 0 and writes nothing would look right.

use conformance_probes::report;

/// Whether the call went well, and whether what it wrote is more than nothing and less than a second.
fn step(clock: libc::clockid_t) -> (bool, bool) {
    let mut step = libc::timespec {
        tv_sec: -1,
        tv_nsec: -1,
    };
    let answer = unsafe { libc::clock_getres(clock, &mut step) };
    let fraction = step.tv_sec == 0 && (1..1_000_000_000).contains(&step.tv_nsec);
    (answer == 0, fraction)
}

fn main() {
    let (rc_r, sec_r) = step(libc::CLOCK_REALTIME);
    report!(realtime_rc_zero = rc_r, realtime_sec_zero = sec_r);
    let (rc_m, sec_m) = step(libc::CLOCK_MONOTONIC);
    report!(monotonic_rc_zero = rc_m, monotonic_sec_zero = sec_m);
    let (rc_raw, sec_raw) = step(libc::CLOCK_MONOTONIC_RAW);
    report!(monoraw_rc_zero = rc_raw, monoraw_sec_zero = sec_raw);
    let (rc_b, sec_b) = step(libc::CLOCK_BOOTTIME);
    report!(boottime_rc_zero = rc_b, boottime_sec_zero = sec_b);
}
