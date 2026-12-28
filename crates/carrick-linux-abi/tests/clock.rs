//! Which numbers are a clock, and what the older calls say of the time.
use carrick_linux_abi::{
    Answer, ClockId, CpuClock, CpuTime::*, FromAnyArg, FromArg, Seconds, SleepTime, Tid, TimeVal,
    Worker,
};
use carrick_wire::{Cursor, WallTime, bytes_of};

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
            let counts = [Coarse, CoarseOfTheProgram, Fine].get(kind as usize & 3);
            let who = Tid::new(one);
            let whose = [Worker::Process(who), Worker::Thread(who)][kind as usize >> 2];
            let clock = counts.filter(|_| may_be);
            let clock = clock.map(|&counts| CpuTimeOfOne(CpuClock { whose, counts }));
            is((!one << 3 | kind).into(), clock);
        }
    }
}
/// clock_nanosleep(2): one flag says that it's a time until when, and no other one says anything. `clock_nanosleep` in `carrick-ladder`
/// asks real Linux.
#[test]
fn only_one_flag_says_until_when() {
    for others in [0, !1]
        .into_iter()
        .chain((1..u64::BITS).map(|bit| 1 << bit))
    {
        for (flag, means) in [(0, SleepTime::HowLong), (1, SleepTime::UntilWhen)] {
            let flags = others | flag;
            assert_eq!(SleepTime::from_any_arg(flags), means, "flags {flags:#x}")
        }
    }
}

/// gettimeofday(2) has microseconds, and time(2) only seconds. Both round down, before 1970 too, so neither is ever ahead of the
/// clock.
#[test]
fn an_older_call_says_less_of_the_same_time() {
    for (at, secs, micros) in [
        (0, 0, 0),
        (999, 0, 0),
        (1_000, 0, 1),
        (1_999_999_999, 1, 999_999),
        (-1, -1, 999_999),
        (-1_000_000_000, -1, 0),
        (-1_000_000_001, -2, 999_999),
        (i64::MAX, 9_223_372_036, 854_775),
    ] {
        let secs = i64::cast_unsigned(secs);
        let time = TimeVal::from(WallTime(at));
        let both = Cursor::new(bytes_of(&time)).take::<[u64; 2]>();
        assert_eq!(both, Some([secs, micros]), "{at} ns");
        let time = Seconds::from(WallTime(at));
        let one = Cursor::new(bytes_of(&time)).take::<u64>();
        assert_eq!(one, Some(secs), "{at} ns");
        assert_eq!(Answer::from(time).register(), secs, "{at} ns");
    }
}
