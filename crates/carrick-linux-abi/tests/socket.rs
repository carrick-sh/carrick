//! What a program asks for with socket(2).
use carrick_linux_abi::{FromArg, SocketFamily, SocketKind};

/// The type is in the lowest four bits, and `SOCK_NONBLOCK` and `SOCK_CLOEXEC` stand beside it.
#[test]
fn only_two_flags_stand_beside_a_type() {
    const NONBLOCK: u64 = 0o4_000;
    const CLOEXEC: u64 = 0o2_000_000;
    for (raw, is_one) in [
        (1, true),
        (2 | NONBLOCK, true),
        (1 | CLOEXEC | NONBLOCK, true),
        // Whether there is such a type comes later.
        (0, true),
        (15, true),
        // What is above says nothing.
        (1 << 32 | 1, true),
        (16, false),
        (1 | 0o10_000, false),
        (u32::MAX.into(), false),
    ] {
        assert_eq!(
            SocketKind::from_arg(raw).is_some(),
            is_one,
            "a type of {raw:#x}"
        );
    }
}
/// `SOCK_STREAM` is 1, and `SOCK_PACKET` is 10. The flags beside a type change nothing.
#[test]
fn there_are_so_many_types() {
    for raw in 0..=15 {
        for flags in [0, 0o2_004_000] {
            let kind = SocketKind::from_arg(raw | flags).expect("no other flag");
            assert_eq!(kind.is_one(), raw <= 10, "type {raw} with {flags:#o}");
        }
    }
}
/// `AF_UNIX` is 1, and 45 is the last one that Linux 6.12 can have. Only the lower half counts.
#[test]
fn a_family_has_a_small_number() {
    for (raw, can_be) in [
        (0, true),
        (1, true),
        (45, true),
        (46, false),
        (255, false),
        (1 << 32 | 1, true),
        (u64::MAX, false),
    ] {
        let family = SocketFamily::from_arg(raw);
        assert_eq!(family.is_some(), can_be, "family {raw:#x}");
    }
}
