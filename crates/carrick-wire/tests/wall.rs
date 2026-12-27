//! How the wall clock goes on when the host has set it. `src/model.rs` tries in every order how a CPU reads that.
use carrick_wire::{Setting, Ticks, WallTime};
use std::num::NonZeroU64;

/// A Mac's counter, a slow one, and those of two PCs: the last one is faster than a nanosecond.
const SPEEDS: [u64; 4] = [24_000_000, 1_000, 999_999_937, 4_200_000_000];
/// The machine has been running for some days.
const RUNS: u64 = 500_000;
const ZERO: WallTime = WallTime(1_600_000_000_123_456_789);
const MS: i64 = 1_000_000;

/// The clock is off by so much, and somebody has corrected that. Then the setting before and after.
fn corrected(hz: NonZeroU64, off: i64) -> Option<[Setting; 2]> {
    let old = Setting::always(ZERO);
    let new = old.corrected(Ticks(RUNS * hz.get()), hz, WallTime(ZERO.0 + off));
    Some([old, new?])
}
fn each_speed() -> impl Iterator<Item = NonZeroU64> {
    SPEEDS.into_iter().map(|hz| NonZeroU64::new(hz).unwrap())
}

/// Nobody notices a millisecond. If it were less, the clock would be corrected again and again, because no two clocks go equally fast.
#[test]
fn a_clock_that_is_nearly_right_goes_on() {
    for hz in each_speed() {
        for off in [0, 1, -1, MS - 1, 1 - MS] {
            assert_eq!(corrected(hz, off), None, "off by {off} ns");
        }
        assert!(corrected(hz, MS).is_some(), "it's right enough");
        assert!(corrected(hz, -MS).is_some(), "it's right enough");
    }
}
/// It goes slower or faster until it's right, and never back: not from one tick to the next, and not between somebody who still reads the
/// old setting and somebody who has the new one.
#[test]
fn a_corrected_clock_never_goes_back() {
    for hz in each_speed() {
        for off in [MS, -MS, 100 * MS, -100 * MS, 77_777_777, -77_777_777] {
            let [old, new] = corrected(hz, off).expect("it's off");
            let now = RUNS * hz.get();
            let after = |parts| now + hz.get() * parts / 100;
            let at = |setting: Setting, tick| setting.shows(Ticks(tick), hz).0;
            let what = format!("off by {off} ns at {hz} Hz");
            // Nothing changes for half a second, so that everybody has heard of it by then.
            for parts in [0, 1, 50] {
                let (is, was) = (at(new, after(parts)), at(old, after(parts)));
                assert_eq!(is, was, "{what}: a jump");
            }
            let right = |tick| at(old, tick) + off;
            assert_eq!(
                at(new, after(150)),
                right(after(150)),
                "{what}: not right a second later"
            );
            assert_eq!(
                at(new, after(900)),
                right(after(900)),
                "{what}: not right later"
            );
            // Tick by tick where it begins to turn, in the middle of that, and where it ends.
            for begins in [50, 97, 150].map(|parts| after(parts) - 300) {
                for tick in begins..begins + 600 {
                    let (before, then) = (at(new, tick), at(new, tick + 1));
                    assert!(then >= before, "{what}: it goes back at tick {tick}");
                }
            }
            // In a hundred steps, each within a tenth of what the counter says.
            for part in 50..150 {
                let took = at(new, after(part + 1)) - at(new, after(part));
                let may = 10 * MS - MS - 1..=10 * MS + MS + 1;
                assert!(may.contains(&took), "{what}: {took} ns in 10 ms");
            }
        }
    }
}
/// Somebody has set the host's clock, or it has slept. Then ours says the same at once.
#[test]
fn a_clock_that_is_far_away_jumps() {
    let year = 365 * 24 * 3_600_000 * MS;
    for hz in each_speed() {
        for off in [100 * MS + 1, -100 * MS - 1, 50 * year, -50 * year] {
            let [old, new] = corrected(hz, off).expect("it's off");
            let now = Ticks(RUNS * hz.get());
            let (is, was) = (new.shows(now, hz).0, old.shows(now, hz).0);
            assert_eq!(is, was + off, "it isn't right at once");
        }
    }
}
/// While it's on its way to being right, nobody corrects it again. That would begin another second, and it might never come there.
#[test]
fn one_correction_ends_before_the_next() {
    for hz in each_speed() {
        let [_, new] = corrected(hz, 50 * MS).expect("it's off");
        let (now, right) = (RUNS * hz.get(), WallTime(ZERO.0 + 50 * MS));
        let far = WallTime(ZERO.0 + 5_000 * MS);
        for (parts, may) in [(0, false), (50, false), (149, false), (150, true)] {
            let then = Ticks(now + hz.get() * parts / 100);
            let next = new.corrected(then, hz, far);
            assert_eq!(next.is_some(), may, "after {parts} hundredths of a second");
            assert_eq!(new.corrected(then, hz, right), None, "it's right");
        }
    }
}
/// `Setting::when` finds the exact first tick at or past a target across constant settings,
/// faster ramps, and slower ramps, and reports `Reached` when already at or past the target.
///
/// No mistake: pure arithmetic unit test of `Setting::when` inverting `Setting::shows`.
#[test]
fn when_finds_the_exact_tick_across_a_ramp() {
    use carrick_wire::WallDeadline;
    for hz in each_speed() {
        for off in [0, 80 * MS, -80 * MS] {
            let setting = if off == 0 {
                Setting::always(ZERO)
            } else {
                corrected(hz, off).expect("it's off")[1]
            };
            let now = Ticks(RUNS * hz.get());
            let shown_now = setting.shows(now, hz);
            assert_eq!(setting.when(shown_now, now, hz), WallDeadline::Reached);
            // Check before ramp, mid-ramp, and after ramp.
            for delta_ms in [100u64, 900, 2_500] {
                let target = WallTime(shown_now.0 + (delta_ms as i64) * MS);
                let WallDeadline::At(tick) = setting.when(target, now, hz) else {
                    panic!("expected At for off={off} delta={delta_ms}ms hz={hz}");
                };
                assert!(tick > now);
                assert!(
                    setting.shows(tick, hz) >= target,
                    "tick {tick:?} is before target"
                );
                assert!(
                    setting.shows(Ticks(tick.0 - 1), hz) < target,
                    "tick {tick:?} is not the earliest"
                );
            }
        }
    }
}
