//! When a machine's counter begins, and what its wall clock says of that.
use carrick_machine::{Counter, HostTicks, Ticks, wall_time};
use std::{
    num::NonZeroU64,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::{Duration, SystemTime},
};

/// The host has been up for a year, by a counter that is as fast as this.
const HZ: u64 = 1_000_000_000;
const A_YEAR: u64 = 365 * 24 * 3600 * HZ;

/// All machines of a host are 0 at their own beginning, and agree with the host about how much later it is.
#[test]
fn a_counter_begins_with_its_machine() {
    static HOST: AtomicU64 = AtomicU64::new(A_YEAR);
    let host = || HostTicks(HOST.load(Relaxed));
    let first = Counter::begin(host);
    assert_eq!(first.now(), Ticks(0), "it began earlier");
    HOST.fetch_add(5, Relaxed);
    let second = Counter::begin(host);
    HOST.fetch_add(7, Relaxed);
    assert_eq!((first.now(), second.now()), (Ticks(12), Ticks(7)));
    let began = [first, second].map(|one| one.began());
    assert_eq!(began, [HostTicks(A_YEAR), HostTicks(A_YEAR + 5)]);
    // One of the host's CPUs may be a little behind the one that made the machine.
    HOST.store(A_YEAR - 1, Relaxed);
    assert_eq!(first.now(), Ticks(0), "before the machine there is nothing");
}
/// The host's wall clock then, and not when the host began.
#[test]
fn the_wall_clock_of_a_counter() {
    let hz = NonZeroU64::new(HZ).expect("it runs");
    // Somebody may set the wall clock a little meanwhile.
    const ABOUT: Duration = Duration::from_secs(1);
    let before = SystemTime::now();
    let says = Counter::begin(|| HostTicks(A_YEAR)).wall_at_zero(hz);
    let may = wall_time(before - ABOUT)..=wall_time(SystemTime::now() + ABOUT);
    assert!(
        may.contains(&says),
        "the wall clock said {says:?}, and not one of {may:?}"
    );
}
