//! Which numbers are a clock.
use carrick_linux_abi::{ClockId, FromArg};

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
