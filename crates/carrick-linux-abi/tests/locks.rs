//! What a program asks for with flock(2).
use carrick_linux_abi::{FromArg, LockAsks, LockKind};

#[test]
fn a_lock_is_one_of_three() {
    let takes = |kind, may_wait| Some(LockAsks::Takes { kind, may_wait });
    for (raw, asks) in [
        (1, takes(LockKind::Shared, true)),
        (5, takes(LockKind::Shared, false)),
        (2, takes(LockKind::Alone, true)),
        (6, takes(LockKind::Alone, false)),
        (8, Some(LockAsks::LetsGo)),
        (12, Some(LockAsks::LetsGo)),
        // An `int`: what is above says nothing.
        (1 << 32 | 2, takes(LockKind::Alone, true)),
        (0, None),
        (4, None),
        (3, None),
        (9, None),
        (16, None),
        (1 << 31 | 1, None),
    ] {
        assert_eq!(LockAsks::from_arg(raw), asks, "{raw:#x}")
    }
}
#[cfg(target_os = "linux")]
#[test]
fn the_c_library_has_the_same_numbers() {
    use libc::{LOCK_EX, LOCK_NB, LOCK_SH, LOCK_UN};
    for (kind, number) in [(LockKind::Shared, LOCK_SH), (LockKind::Alone, LOCK_EX)] {
        for (may_wait, more) in [(true, 0), (false, LOCK_NB)] {
            let asked = LockAsks::from_arg((number | more) as u64);
            assert_eq!(asked, Some(LockAsks::Takes { kind, may_wait }));
        }
    }
    assert_eq!(LockAsks::from_arg(LOCK_UN as u64), Some(LockAsks::LetsGo));
}
