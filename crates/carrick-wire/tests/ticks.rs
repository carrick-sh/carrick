//! How the counter becomes a time: right to the nanosecond, however long it has run.
use carrick_wire::{Ticks, WallTime};
use std::{num::NonZeroU64, time::Duration};

const SECOND: u128 = 1_000_000_000;
const YEAR: u64 = 365 * 24 * 60 * 60;
/// How fast counters are: a Mac's, those of two arm64 machines in the cloud, two PCs', and three that no number of nanoseconds
/// divides. The last one is as fast as a number can say.
const SPEEDS: [u64; 8] = [
    24_000_000,
    1_000_000_000,
    1_050_000_000,
    2_995_200_000,
    4_200_131_000,
    3,
    999_999_937,
    u64::MAX,
];
fn hz(hz: u64) -> NonZeroU64 {
    NonZeroU64::new(hz).expect("it runs")
}

#[test]
fn a_year_is_right_to_the_nanosecond() {
    for speed in SPEEDS {
        let second = Ticks(speed).since_zero(hz(speed));
        let one = Duration::from_secs(1);
        assert_eq!(second, one, "{speed} ticks at {speed} Hz are a second");
        let seconds = [0, 1, 6, 7, YEAR, 100 * YEAR];
        let points = seconds.into_iter().filter_map(|n| speed.checked_mul(n));
        for point in points.chain([u64::MAX]) {
            for ticks in [point.saturating_sub(1), point, point.saturating_add(1)] {
                let time = Ticks(ticks).since_zero(hz(speed)).as_nanos();
                // It's the last whole nanosecond: not later than the counter, and less than one behind it.
                let (is, one) = (u128::from(ticks) * SECOND, u128::from(speed));
                let behind = is.checked_sub(time * one);
                assert!(
                    behind.is_some_and(|behind| behind < one),
                    "{ticks} ticks at {speed} Hz are {time} ns"
                );
            }
        }
    }
}

/// Whoever waits for a moment goes on at the first tick that isn't too early, at each speed that a counter has.
#[test]
fn no_moment_comes_too_early() {
    let times = [0, 1, 2, 999_999_999, 1_000_000_000, 1_000_000_001, u64::MAX];
    let year = Duration::from_secs(YEAR);
    let times = times.map(Duration::from_nanos).into_iter();
    for speed in SPEEDS {
        for time in times.clone().chain([year, year + Duration::from_nanos(1)]) {
            let Some(Ticks(first)) = Ticks::after(time, hz(speed)) else {
                let whole = u128::from(time.as_secs()) * u128::from(speed);
                assert!(
                    whole > u128::from(u64::MAX) - u128::from(speed),
                    "{time:?} at {speed} Hz: the counter gets there"
                );
                continue;
            };
            let shows = |ticks| Ticks(ticks).since_zero(hz(speed));
            assert!(
                shows(first) >= time,
                "{time:?} at {speed} Hz: tick {first} is too early"
            );
            if let Some(before) = first.checked_sub(1) {
                assert!(
                    shows(before) < time,
                    "{time:?} at {speed} Hz: tick {first} is later than it has to be"
                );
            }
        }
        assert_eq!(Ticks::after(Duration::MAX, hz(speed)), None, "{speed} Hz");
    }
}
/// How far two times on the wall are apart, and nothing if the second one is later.
#[test]
fn a_wall_clock_says_how_long_ago_that_was() {
    let day = Duration::from_secs(24 * 60 * 60);
    let since = |a: i64, b: i64| WallTime(a).since(WallTime(b));
    assert_eq!(WallTime(-5).saturating_add(day).since(WallTime(-5)), day);
    assert_eq!(since(3, 3), Duration::ZERO);
    assert_eq!(since(3, 4), Duration::ZERO, "it's later");
    assert_eq!(since(i64::MIN, i64::MAX), Duration::ZERO, "much later");
    let far = Duration::from_nanos(i64::MAX.unsigned_abs());
    assert_eq!(since(i64::MAX, i64::MIN), far, "as far as anybody can say");
}

#[test]
fn a_wall_clock_ends_and_doesnt_begin_again() {
    let (first, last) = (WallTime(i64::MIN), WallTime(i64::MAX));
    let day = Duration::from_secs(24 * 60 * 60);
    let ever = Duration::MAX;
    assert_eq!(
        WallTime(5).saturating_add(day),
        WallTime(86_400 * 1_000_000_000 + 5)
    );
    assert_eq!(
        WallTime(5).saturating_sub(day),
        WallTime(-86_400 * 1_000_000_000 + 5)
    );
    // From one end to the other, exactly.
    let all = Duration::from_nanos(u64::MAX);
    assert_eq!(first.saturating_add(all), last);
    assert_eq!(last.saturating_sub(all), first);
    for (is, ends) in [
        (last.saturating_add(day), last),
        (first.saturating_sub(day), first),
        (WallTime(0).saturating_add(ever), last),
        (WallTime(0).saturating_sub(ever), first),
    ] {
        assert_eq!(is, ends, "it has gone round");
    }
}
