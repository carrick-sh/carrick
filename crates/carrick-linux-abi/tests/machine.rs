//! What a program reads of its machine: sysinfo(2).
use carrick_arch::{PAGE, Pages};
use carrick_linux_abi::{Sysinfo, WholeMachine};
use carrick_wire::{Cursor, bytes_of};
use std::time::Duration;

/// Each number has the place that the page gives it on a CPU with 64 bits.
#[test]
fn a_machine_says_what_it_is() {
    let says = |up, processes| {
        let machine = WholeMachine {
            up,
            memory: Pages(1 << 20),
            free: Pages(3),
            processes,
        };
        let words: Option<[u64; 14]> = Cursor::new(bytes_of(&Sysinfo::from(machine))).take();
        words.expect("112 bytes")
    };
    let page = PAGE as u64;
    let up = |time| says(time, 1)[0];
    for (time, seconds) in [
        (Duration::ZERO, 0),
        (Duration::from_nanos(1), 1),
        (Duration::from_secs(1), 1),
        (Duration::new(1, 999_999_999), 2),
        (Duration::MAX, u64::MAX),
    ] {
        assert_eq!(up(time), seconds, "how long it's up: {time:?}");
    }
    assert_eq!(
        says(Duration::from_secs(7), 5),
        [7, 0, 0, 0, page << 20, 3 * page, 0, 0, 0, 0, 5, 0, 0, 1]
    );
    // The place for it has 16 bits, and the gap behind it stays empty.
    for (there, counted) in [(65_535, 65_535), (65_536, 65_535), (usize::MAX, 65_535)] {
        assert_eq!(
            says(Duration::ZERO, there)[10],
            counted,
            "{there} processes"
        );
    }
}
