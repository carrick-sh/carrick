//! Children that go on beside their parent.
#![allow(dead_code, reason = "no program needs all of it")]

use conformance_probes::{Child, must};

/// Forks. The child does this and ends with what it returns. Here are its number, and the child to wait for.
pub fn beside(does: impl FnOnce() -> i32) -> (i32, Child) {
    unsafe {
        let child = must(libc::fork());
        if child == 0 {
            libc::_exit(does())
        }
        (child, Child::of(child))
    }
}
