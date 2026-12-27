//! What a program says to futex(2). That real Linux means the same is for `futex`, `futex_wake` and `futex_requeue` in the ladder.
use carrick_linux_abi::{
    FromAnyArg, FromArg, FutexAmong, FutexBits, FutexChange, FutexCommand, FutexCount, FutexNumber,
    FutexOperation,
};

const PRIVATE: u64 = 128;
const CLOCK_REALTIME: u64 = 256;
/// Nobody looks at the upper half of the register.
const HIGH: u64 = 0xdead_beef << 32;

#[test]
fn an_operation_says_what_it_is() {
    use FutexCommand::*;
    let all = [
        (0, Wait),
        (1, Wake),
        (2, Nothing),
        (3, Requeue),
        (4, CompareRequeue),
        (5, WakeOp),
        (6, OfAnOwner),
        (7, OfAnOwner),
        (8, OfAnOwner),
        (9, WaitBits),
        (10, WakeBits),
        (11, OfAnOwner),
        (12, OfAnOwner),
        (13, OfAnOwner),
        (14, Nothing),
        (127, Nothing),
        (512, Nothing),
        (u64::from(u32::MAX), Nothing),
    ];
    for (number, what) in all {
        for (is_private, by_the_wall) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let flags = [(is_private, PRIVATE), (by_the_wall, CLOCK_REALTIME)];
            let raw = flags
                .iter()
                .filter(|(on, _)| *on)
                .fold(number, |raw, (_, bit)| raw | bit);
            for raw in [raw, HIGH | raw] {
                let said = FutexOperation::from_any_arg(raw);
                assert_eq!(said.what, what, "{raw:#x}");
                if number < PRIVATE {
                    assert_eq!(
                        (said.among == FutexAmong::OneProcess, said.by_the_wall),
                        (is_private, by_the_wall),
                        "{raw:#x}"
                    );
                }
                let has_a_clock = matches!(what, WaitBits | OfAnOwner);
                let there = what != Nothing && (has_a_clock || !said.by_the_wall);
                assert_eq!(said.is_there(), there, "whether {raw:#x} is there");
            }
        }
    }
}

#[test]
fn whoever_wakes_nobody_wakes_one() {
    for (raw, wakes, moves) in [
        (0, 1, Some(0)),
        (1, 1, Some(1)),
        (2, 2, Some(2)),
        (0x7fff_ffff, 0x7fff_ffff, Some(0x7fff_ffff)),
        // It's an `int`.
        (0x8000_0000, 1, None),
        (0xffff_ffff, 1, None),
    ] {
        for raw in [raw, HIGH | raw] {
            let count = FutexCount::from_any_arg(raw);
            assert_eq!(count.at_least_one(), wakes, "{raw:#x}: even 0 wakes one");
            assert_eq!(count.exactly(), moves, "{raw:#x}");
        }
    }
}

#[test]
fn whoever_has_the_same_bit_meets() {
    let bits = |raw| FutexBits::from_arg(raw).expect("some bits");
    for none in [0, HIGH] {
        assert_eq!(FutexBits::from_arg(none), None);
    }
    assert_eq!(bits(HIGH | 0xffff_ffff), FutexBits::ANY);
    for (one, other, meet) in [
        (1, 1, true),
        (1, 3, true),
        (1 << 31, 0xf000_0000, true),
        (1, 2, false),
        (5, 10, false),
    ] {
        for (one, other) in [(one, other), (other, one)] {
            assert_eq!(
                bits(one).meet(bits(other)),
                meet,
                "{one:#x} and {other:#x}: they have no bit together, or one"
            );
            assert!(bits(one).meet(FutexBits::ANY));
        }
    }
}

/// `FUTEX_OP`: what it does, by how much, what it asks, and of which number.
fn change(does: u64, by: i32, asks: u64, than: i32) -> Option<FutexChange> {
    let small = |number: i32| u64::from(number.cast_unsigned() & 0xfff);
    let raw = does << 28 | asks << 24 | small(by) << 12 | small(than);
    let said = FutexChange::from_arg(raw);
    assert_eq!(said, FutexChange::from_arg(HIGH | raw), "{raw:#x}");
    said
}
#[test]
fn a_change_is_made_and_asks() {
    /// `by` says which bit.
    const ONE_BIT: u64 = 8;
    const OLD: u32 = 0b1100;
    for (does, by, new) in [
        (0, 5, 5),
        (0, -1, u32::MAX),
        (0, -2048, 0xffff_f800),
        (1, 5, OLD + 5),
        (1, -1, OLD - 1),
        (2, 5, OLD | 5),
        (3, 5, OLD & !5),
        (4, 5, OLD ^ 5),
        (ONE_BIT, 5, 1 << 5),
        (ONE_BIT | 1, 31, OLD.wrapping_add(1 << 31)),
        (ONE_BIT | 2, 0, OLD | 1),
        (ONE_BIT | 3, 2, OLD & !4),
        (ONE_BIT | 4, 3, OLD ^ 8),
    ] {
        let change = change(does, by, 0, 0).expect("Linux has it");
        assert_eq!(change.of(FutexNumber(OLD)).0, new, "{does} with {by}");
    }
    for does in [5, 6, 7, ONE_BIT | 5, ONE_BIT | 7] {
        assert_eq!(change(does, 0, 0, 0), None, "{does}");
    }
    // Both numbers have a sign.
    for (asks, wakes) in [
        (0, [false, true, false]),
        (1, [true, false, true]),
        (2, [true, false, false]),
        (3, [true, true, false]),
        (4, [false, false, true]),
        (5, [false, true, true]),
    ] {
        for ((old, than), wakes) in [(-2, -1), (-1, -1), (0, -1)].into_iter().zip(wakes) {
            let change = change(0, 0, asks, than).expect("Linux has it");
            let said = change.wakes_too(FutexNumber(i32::cast_unsigned(old)));
            assert_eq!(said, Some(wakes), "{old}, question {asks}, {than}");
        }
    }
    for asks in [6, 7, 15] {
        let change = change(0, 1, asks, 0).expect("Linux makes the change first");
        assert_eq!(change.wakes_too(FutexNumber(0)), None, "question {asks}");
    }
}
