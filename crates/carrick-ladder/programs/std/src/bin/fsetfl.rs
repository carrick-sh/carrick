//! F_SETFL must NOT change the access mode (O_RDONLY/O_WRONLY/O_RDWR) and must
//! NOT store creation-only bits (O_CREAT/O_TRUNC); it only mutates the file
//! STATUS flags (O_APPEND/O_NONBLOCK/O_DIRECT/O_NOATIME/O_ASYNC). A later
//! F_GETFL must report the original access mode with only the mutable status
//! bits changed.
//!
//! carrick stores `arg & !O_CLOEXEC` wholesale via set_status_flags
//! (dispatch/fs.rs:1899), so it clobbers the access mode to whatever the guest
//! passed and persists creation-only bits. This probe round-trips a bogus
//! F_SETFL and reads it back: the booleans diverge from Linux exactly on the bug.
//!
//! Stands in for the F_SETFL/F_GETFL access-mode-preservation invariant that
//! LTP fcntl04 (fresh-fd F_GETFL only) does not exercise.

#[path = "../slice6/mod.rs"]
mod slice6;

use conformance_probes::{must, report};
use slice6::{at, close, remove};

fn main() {
    let path = at("fsetfl_probe");
    unsafe {
        let how = libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC;
        let file = must(libc::open(path.as_ptr(), how, 0o644));
        let before = must(libc::fcntl(file, libc::F_GETFL));
        // Another way to use it, two bits that count only for an open, and two that may change.
        let asks = libc::O_RDWR | libc::O_APPEND | libc::O_NONBLOCK | libc::O_CREAT | libc::O_TRUNC;
        let set = libc::fcntl(file, libc::F_SETFL, asks);
        let after = must(libc::fcntl(file, libc::F_GETFL));
        report!(
            setfl_rc_zero = set == 0,
            accmode_before_wronly = before & libc::O_ACCMODE == libc::O_WRONLY,
            accmode_after_still_wronly = after & libc::O_ACCMODE == libc::O_WRONLY,
            creat_bit_ignored = after & libc::O_CREAT == 0,
            trunc_bit_ignored = after & libc::O_TRUNC == 0,
            append_set = after & libc::O_APPEND != 0,
            nonblock_set = after & libc::O_NONBLOCK != 0,
        );
        close(file);
        remove(&path);
    }
}
