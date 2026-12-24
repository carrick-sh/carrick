//! A child must be able to join its PARENT's existing process group:
//! setpgid(0, getpgrp()) succeeds. CPython's posix_spawn(setpgroup=os.getpgrp())
//! (test_posix.test_setpgroup) does exactly this in the pre-exec child; if it
//! fails, glibc aborts the spawn and the child exits 127.
//!
//! A new child is in its parent's group already. So this one goes into a group of its own first, and then back.
//!
//!  * child_leaves: it is in a group of its own
//!  * child_joins_parent_group: `setpgid` gives 0, and `getpgrp` says the parent's group

use conformance_probes::{Child, report};
use slice5::must;

#[path = "../slice5/mod.rs"]
mod slice5;

fn main() {
    unsafe {
        // Process 1 of a container leads a session, and its group may be another container's. So a child is the parent here.
        let parent = must(libc::fork());
        if parent == 0 {
            must(libc::setpgid(0, 0));
            let group = must(libc::getpgrp());
            let child = must(libc::fork());
            if child == 0 {
                must(libc::setpgid(0, 0));
                let left = libc::getpgrp() == libc::getpid();
                let joined = libc::setpgid(0, group) == 0 && libc::getpgrp() == group;
                libc::_exit(i32::from(left) | i32::from(joined) << 1);
            }
            let status = Child::of(child).ended();
            assert!(libc::WIFEXITED(status), "{status:#x}");
            libc::_exit(libc::WEXITSTATUS(status));
        }
        let status = Child::of(parent).ended();
        assert!(libc::WIFEXITED(status), "{status:#x}");
        let said = libc::WEXITSTATUS(status);
        report!(
            child_leaves = said & 1 != 0,
            child_joins_parent_group = said & 2 != 0,
        );
    }
}
