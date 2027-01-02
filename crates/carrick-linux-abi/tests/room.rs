//! What `fallocate` takes: Linux 6.12 was asked about a tree in memory.
use carrick_linux_abi::{Allocates, FromArg};

#[test]
fn what_fallocate_does() {
    let does = |mode| Allocates::from_arg(mode);
    assert_eq!(does(0), Some(Allocates::Room));
    assert_eq!(does(1), Some(Allocates::RoomBehindTheEnd));
    assert_eq!(does(3), Some(Allocates::AHole));
    for mode in [2, 8, 9, 0x10, 0x11, 0x12, 0x20, 0x40, 0x80, 0x100] {
        assert_eq!(does(mode), None, "{mode:#x}")
    }
}
