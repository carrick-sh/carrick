//! What a program passes to setitimer(2) and alarm(2), and what it hears.
use carrick_linux_abi::{AlarmIn, Answer, FromAnyArg, FromArg, Interval, IntervalTimer, ItimerVal};
use carrick_wire::{Cursor, bytes_of};
use std::time::Duration;

/// As a program writes it: seconds and microseconds, first until those that follow and then until the first one.
fn asked(numbers: [i64; 4]) -> Option<Interval> {
    let it: ItimerVal = Cursor::new(bytes_of(&numbers))
        .take()
        .expect("four numbers");
    it.interval()
}
/// Each is on record in `getitimer`: EINVAL, or it's taken.
#[test]
fn a_timer_has_less_than_a_second_of_microseconds() {
    for (numbers, good) in [
        ([500, 7, 1000, 9], true),
        ([0, 0, 1000, 999_999], true),
        ([0, 0, -1, 0], false),
        ([0, 0, 5, -1], false),
        ([0, 0, 5, 1_000_000], false),
        ([-1, 0, 5, 0], false),
        ([0, -1, 5, 0], false),
        ([0, 1_000_000, 5, 0], false),
        ([0, 1_000_000, 0, 0], false),
    ] {
        assert_eq!(asked(numbers).is_some(), good, "{numbers:?}");
    }
    let long = asked([500, 7, 1000, 9]).unwrap();
    let every = Duration::new(500, 7000);
    let left = Duration::new(1000, 9000);
    assert_eq!(long, Interval { every, left });
    assert_eq!(ItimerVal::from(long).interval(), Some(long));
}
#[test]
fn only_the_low_half_names_a_timer() {
    use IntervalTimer::*;
    for (number, which) in [
        (0, Some(Real)),
        (1, Some(Virtual)),
        (2, Some(Prof)),
        (3, None),
        (u64::MAX, None),
        (1 << 32, Some(Real)),
    ] {
        assert_eq!(IntervalTimer::from_arg(number), which, "{number:#x}");
    }
    let after = |number| AlarmIn::from_any_arg(number).time();
    assert_eq!(after(1 << 32), None);
    assert_eq!(after((1 << 32) + 1000), Some(Duration::from_secs(1000)));
    assert_eq!(after(u64::MAX), Some(Duration::from_secs(u32::MAX.into())));
}
/// The nearest second. 1.2 seconds are 1 *(record: `getitimer-alarm`)*. Less than half a second isn't nothing: alarm(2), "or zero if there was no
/// previously scheduled alarm".
#[test]
fn alarm_answers_in_whole_seconds() {
    for (millis, secs) in [
        (0, 0),
        (1, 1),
        (499, 1),
        (1200, 1),
        (1500, 2),
        (999_999, 1000),
    ] {
        let left = Duration::from_millis(millis);
        let every = Duration::ZERO;
        let said = Interval { every, left }.in_seconds();
        assert_eq!(Answer::from(said).register(), secs, "{millis} ms");
    }
}
