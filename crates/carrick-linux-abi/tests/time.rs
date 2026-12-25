//! Which times are none: timespec(3type) wants seconds from 0 on, and less than a second of nanoseconds.
use carrick_linux_abi::{ClockId, FromArg, TimeSpec};
use carrick_wire::{Cursor, WallTime, bytes_of};
use std::time::Duration;

const TIMES: [(u64, u64, bool); 9] = [
    (0, 0, true),
    (0, 1, true),
    (0, 999_999_999, true),
    (0, 1_000_000_000, false),
    (0, 1 << 32, false),
    (0, u64::MAX, false),
    (u64::MAX, 0, false),
    (1 << 63, 0, false),
    (i64::MAX as u64, 0, true),
];
fn time(secs: u64, nanos: u64) -> TimeSpec {
    Cursor::new(bytes_of(&[secs, nanos]))
        .take()
        .expect("two numbers")
}
#[test]
fn a_time_has_less_than_a_second_of_nanoseconds() {
    for (secs, nanos, good) in TIMES {
        let want = good.then(|| Duration::new(secs, nanos as u32));
        assert_eq!(time(secs, nanos).duration(), want, "{secs} s, {nanos} ns");
        if let Some(there) = want {
            assert_eq!(TimeSpec::from(there), time(secs, nanos));
        }
    }
}

/// The nanoseconds are never negative: timespec(3type).
#[test]
fn a_time_before_1970_has_nanoseconds_too() {
    const SECOND: i64 = 1_000_000_000;
    for (at, secs, nanos) in [
        (0, 0, 0),
        (5 * SECOND + 6, 5, 6),
        (-1, -1, 999_999_999),
        (-SECOND, -1, 0),
        (-SECOND - 1, -2, 999_999_999),
        (i64::MAX, 9_223_372_036, 854_775_807),
        (i64::MIN, -9_223_372_037, 145_224_192),
    ] {
        let want = time(i64::cast_unsigned(secs), nanos);
        assert_eq!(
            TimeSpec::from(WallTime(at)),
            want,
            "{} ns before 1970",
            -i128::from(at)
        );
    }
}

/// Which numbers are a clock. `clocks` in `carrick-ladder` asks real Linux for most of them, and `c_library_clocks` has how the C library
/// makes one out of a process's number.
#[test]
fn a_number_is_a_clock_or_isnt() {
    use ClockId::*;
    let named = [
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
    ];
    let is = |number: u64, clock| {
        for raw in [number, number | 1 << 32, number | u64::MAX << 32] {
            assert_eq!(
                ClockId::from_arg(raw),
                clock,
                "clock {number:#x}, as {raw:#x}"
            );
        }
    };
    for (number, clock) in (0..).zip(named) {
        is(number, Some(clock));
    }
    is(11, Some(Tai));
    for number in [10, 12, 15, 16, 1000, i32::MAX as u64] {
        is(number, None);
    }
    // Whose CPU time it is, and which of eight kinds. Real Linux has said the same to each of them.
    for (one, may_be) in [
        (0u32, true),
        (1, true),
        (4_194_303, true),
        (4_194_304, false),
        ((1 << 28) - 1, false),
    ] {
        for kind in 0..8 {
            let clock = may_be && kind != 3 && kind != 7;
            is((!one << 3 | kind).into(), clock.then_some(CpuTimeOfOne));
        }
    }
}

/// `ppoll` says EINVAL to the same ones.
#[test]
#[cfg(target_os = "linux")]
fn linux_refuses_the_same_times() {
    #[cfg(target_arch = "aarch64")]
    use carrick_linux_abi::aarch64 as host;
    #[cfg(target_arch = "x86_64")]
    use carrick_linux_abi::x86_64 as host;
    use carrick_linux_abi::{Fd, FdWord, PollEvents, PollFd};

    fn place<T>(there: &mut T) -> u64 {
        (&raw mut *there).expose_provenance() as u64
    }
    for (secs, nanos, good) in TIMES {
        // It isn't open. That's an answer, so nobody waits.
        let mut one = PollFd {
            fd: FdWord::from(Fd::new(i32::MAX as u64).unwrap()),
            events: PollEvents::NONE,
            revents: PollEvents::NONE,
        };
        let mut time = time(secs, nanos);
        let (one, time) = (place(&mut one), place(&mut time));
        // SAFETY: both are there for as long as the call takes.
        let answer = unsafe { libc::syscall(host::SYS_PPOLL.into(), one, 1u64, time, 0u64, 8u64) };
        let why = std::io::Error::last_os_error().raw_os_error();
        let refused = answer == -1 && why == Some(libc::EINVAL);
        assert!(
            refused != good && (refused || answer == 1),
            "{secs} s, {nanos} ns"
        );
    }
}

#[test]
fn how_long_poll_waits() {
    use carrick_linux_abi::{FromAnyArg, Patience};
    for (raw, want) in [
        (0, Patience::None),
        (1 << 32, Patience::None),
        (5, Patience::For(Duration::from_millis(5))),
        (
            0x7fff_ffff,
            Patience::For(Duration::from_millis(0x7fff_ffff)),
        ),
        (0x8000_0000, Patience::Forever),
        (u64::MAX, Patience::Forever),
    ] {
        assert_eq!(Patience::from_any_arg(raw), want, "{raw:#x} ms");
    }
    assert_eq!(Patience::from(Duration::ZERO), Patience::None);
    let short = Duration::from_nanos(1);
    assert_eq!(Patience::from(short), Patience::For(short));
}
