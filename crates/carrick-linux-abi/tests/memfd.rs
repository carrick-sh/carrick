//! What `memfd_create` takes: `nameless` in `programs` asked real Linux.
use carrick_linux_abi::{FromArg, MemfdFlags};

/// Each flag alone, and two that say the opposite. The size of a large page means something only for large pages.
#[test]
fn what_memfd_create_takes() {
    let takes = |flags| MemfdFlags::from_arg(flags);
    for flags in [0, 1, 2, 4, 8, 16, 0x1f & !8, 4 | 21 << 26] {
        assert!(takes(flags).is_some(), "{flags:#x}")
    }
    for flags in [8 | 16, 0x20, 0x8000, 21 << 26, 1 << 25] {
        assert!(takes(flags).is_none(), "{flags:#x}")
    }
    let (closes, plain) = (takes(1).expect("a flag"), takes(0).expect("none"));
    assert!(closes.closes().0 && !plain.closes().0);
    assert!(takes(4).is_some_and(MemfdFlags::wants_large_pages) && !plain.wants_large_pages());
    assert!(takes(8).is_some_and(MemfdFlags::never_runs) && !plain.never_runs());
}
