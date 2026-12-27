//! What a thread's description of a sequence says, whoever has written it.
use carrick_linux_abi::{RegVal, RseqSequence};
use carrick_wire::{Cursor, bytes_of};

/// `struct rseq_cs` with these numbers.
fn sequence(from: u64, len: u64) -> RseqSequence {
    const VERSION_AND_FLAGS: u64 = 0;
    const GOES_ON: u64 = 0x9000;
    let record = [VERSION_AND_FLAGS, from, len, GOES_ON];
    Cursor::new(bytes_of(&record)).take().expect("32 bytes")
}

/// Only a thread that is in the middle is sent out of it. The first instruction belongs to it, and the one behind the last doesn't.
/// `rseq sequence` has asked Linux 7.0 about those that go over the end of all addresses.
///
/// This doesn't take a program. One that is sent out of a sequence where it isn't goes on where nobody has called: on arm64 `ret` takes
/// it back to a place where it was before, and it can go round for ever.
#[test]
fn a_thread_is_in_the_middle_or_not() {
    for (from, len, pc, is_in_it) in [
        (0x1000, 0x20, 0x0fff, false),
        (0x1000, 0x20, 0x1000, true),
        (0x1000, 0x20, 0x101f, true),
        (0x1000, 0x20, 0x1020, false),
        (0x1000, 0x20, 0x8000, false),
        (0x1000, 0x20, 0, false),
        (0x1000, 0, 0x1000, false),
        // Over the end of all addresses.
        (0x1000, u64::MAX, 0x1000, true),
        (0x1000, u64::MAX, 0, true),
        (0x1000, u64::MAX, 0x0fff, false),
        (u64::MAX - 0xf, 0x20, 0xf, true),
        (u64::MAX - 0xf, 0x20, 0x10, false),
    ] {
        let said = sequence(from, len).has(RegVal::new(pc));
        assert_eq!(
            said, is_in_it,
            "at {pc:#x}, with {len:#x} bytes from {from:#x} on"
        );
    }
}
