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

/// Whoever waits for a time wakes at the first tick by which it has passed. If the counter can't count so far, that's its last one.
#[test]
fn the_tick_of_a_time_is_never_early() {
    let nano = Duration::from_nanos(1);
    let seconds = [0, 1, 6, 7, YEAR, 100 * YEAR].map(Duration::from_secs);
    let near = seconds.map(|time| [time.saturating_sub(nano), time, time + nano]);
    let far = [Duration::from_secs(i64::MAX as u64), Duration::MAX];
    for speed in SPEEDS {
        for time in near.into_iter().flatten().chain(far) {
            let Ticks(tick) = Ticks::after(time, hz(speed));
            // Ticks and times, both in billionths of a tick.
            let is = |ticks: u64| u128::from(ticks) * SECOND;
            let wants = time.as_nanos().saturating_mul(speed.into());
            if wants > is(u64::MAX) {
                assert_eq!(
                    tick,
                    u64::MAX,
                    "{time:?} at {speed} Hz is further than the counter can count"
                );
                continue;
            }
            assert!(
                is(tick) >= wants,
                "{time:?} at {speed} Hz: tick {tick} is too early"
            );
            let before = tick.checked_sub(1);
            let late = before.is_some_and(|before| is(before) >= wants);
            assert!(!late, "{time:?} at {speed} Hz: tick {tick} is too late");
        }
    }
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
