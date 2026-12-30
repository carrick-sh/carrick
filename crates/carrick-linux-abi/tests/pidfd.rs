//! The flags of the calls about a descriptor of a process: `pidfd_open` in `programs` asked real Linux.
use carrick_linux_abi::*;

const THREAD: u64 = 0x80;
const NONBLOCK: u64 = 0x800;

#[test]
fn what_pidfd_open_takes() {
    for (flags, of_a_thread, never_waits) in [
        (0, false, false),
        (THREAD, true, false),
        (NONBLOCK, false, true),
        (THREAD | NONBLOCK, true, true),
    ] {
        // Only the lower half of the register counts.
        let all = PidfdFlags::from_arg(flags | 1 << 32).expect("flags");
        let has = (all.is_of_a_thread(), all.never_waits());
        assert_eq!(has, (of_a_thread, never_waits), "{flags:#x}")
    }
    for bit in (0..32).map(|bit| 1 << bit) {
        let is_known = [THREAD, NONBLOCK].contains(&bit);
        assert_eq!(PidfdFlags::from_arg(bit).is_some(), is_known, "{bit:#x}")
    }
}
#[test]
fn what_pidfd_send_signal_takes() {
    for flags in 0..64 {
        let names =
            PidfdSignalFlags::from_arg(flags | 1 << 32).map(PidfdSignalFlags::names_somebody);
        let want = match flags {
            0 => Some(false),
            1 | 2 | 4 => Some(true),
            _ => None,
        };
        assert_eq!(names, want, "{flags:#x}")
    }
    for bit in (6..32).map(|bit| 1 << bit) {
        assert_eq!(PidfdSignalFlags::from_arg(bit), None, "{bit:#x}")
    }
}
