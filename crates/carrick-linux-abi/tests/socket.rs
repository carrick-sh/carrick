//! What a program asks for with socket(2).
use carrick_linux_abi::{FromArg, NoFamily, SocketKind};

/// The type is in the lowest four bits, and `SOCK_NONBLOCK` and `SOCK_CLOEXEC` stand beside it.
#[test]
fn only_two_flags_stand_beside_a_type() {
    const NONBLOCK: u64 = 0o4_000;
    const CLOEXEC: u64 = 0o2_000_000;
    for (raw, is_one) in [
        (1, true),
        (2 | NONBLOCK, true),
        (1 | CLOEXEC | NONBLOCK, true),
        // Whether there is such a type, its family says.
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
/// `AF_UNIX`, `AF_INET`, `AF_INET6` and `AF_NETLINK`, and some that Linux hasn't either.
#[test]
fn there_is_no_family() {
    for raw in [0, 1, 2, 10, 16, 46, 255, u64::MAX] {
        assert_eq!(NoFamily::from_arg(raw), None, "family {raw}");
    }
}
