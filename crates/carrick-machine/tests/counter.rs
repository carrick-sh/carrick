//! When a machine's counter begins.
use carrick_machine::{Counter, HostTicks, Ticks};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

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
