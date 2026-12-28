//! vfork-style spawn must SHARE the address space (`CLONE_VM`) and SUSPEND the
//! parent (`CLONE_VFORK`) — the exact shape Go `os/exec` and glibc `vfork`/
//! `posix_spawn` use:
//!
//!   clone(child_stack, CLONE_VM | CLONE_VFORK | SIGCHLD)   // + CLONE_PIDFD in Go
//!
//! The child sleeps for a moment, stores a word and ends. The parent, which must have waited, then finds the word. The
//! old carrick made a plain fork of this: the child wrote to a copy, and nobody waited.

use conformance_probes::{Child, report};
use std::sync::atomic::{AtomicUsize, Ordering};

/// A word in the data segment — shared with the child iff `CLONE_VM` is honoured.
static WORD: AtomicUsize = AtomicUsize::new(0);
const SENTINEL: usize = 0x00C0_FFEE;

/// Runs in the child on `child_stack`. Touches nothing but the shared word and
/// then `_exit`s (never returns), so it is safe under both the correct shared-VM
/// path and one that copies.
extern "C" fn child_fn(_arg: *mut libc::c_void) -> libc::c_int {
    unsafe {
        // A parent that doesn't wait would look before this is over.
        libc::usleep(50_000);
        WORD.store(SENTINEL, Ordering::SeqCst);
        libc::_exit(0)
    }
}

fn main() {
    // 64 KiB child stack, 16-byte aligned top (AArch64 SP alignment).
    let mut stack = vec![0u8; 1usize << 16];
    let top = unsafe { stack.as_mut_ptr().add(stack.len()) } as usize & !0xf;

    // CLONE_VM => shared address space; CLONE_VFORK => parent suspended until the
    // child execve/_exit (so the read below needs no synchronization).
    let flags = libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD;
    let pid = unsafe {
        libc::clone(
            child_fn,
            top as *mut libc::c_void,
            flags,
            std::ptr::null_mut(),
        )
    };

    let returned_child = pid > 0;
    // Under CLONE_VFORK the child has already _exited here; under a wrong
    // (non-suspending) fork this still reads a deterministic value (the private
    // copy the parent never sees the child write to => 0).
    let shared_write_visible = returned_child && WORD.load(Ordering::SeqCst) == SENTINEL;

    let child_ended_well = returned_child && unsafe { Child::of(pid).ended() } == 0;

    report!(
        vfork_clone_returned_child = returned_child,
        clone_vm_shared_write_visible = shared_write_visible,
        vfork_child_ended_well = child_ended_well,
    );
}
