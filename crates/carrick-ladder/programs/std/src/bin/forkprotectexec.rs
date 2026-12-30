//! What a child may run, of memory that it still shares with its parent.
//!
//! After a fork both have the same pages, until one of them writes. A child that changes the rights with `mprotect`,
//! before it has written anything, changes only its own: without PROT_EXEC the code there faults with SIGSEGV, and with it
//! the code runs. The parent's rights stay as they are, and so do those of the page beside.

use conformance_probes::{Child, errno, report};
use faults::fill_with_returns;
use slice5::must;

#[path = "../slice5/faults.rs"]
mod faults;

#[path = "../slice5/mod.rs"]
mod slice5;

const PAGE: usize = 4096;
const RW: i32 = libc::PROT_READ | libc::PROT_WRITE;
const RWX: i32 = RW | libc::PROT_EXEC;

/// So many pages with functions that only return.
unsafe fn code(pages: usize, rights: i32) -> *mut u8 {
    let memory = libc::mmap(
        core::ptr::null_mut(),
        pages * PAGE,
        rights,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
        -1,
        0,
    );
    assert_ne!(memory, libc::MAP_FAILED, "mmap: {}", errno());
    fill_with_returns(memory.cast(), pages * PAGE);
    memory.cast()
}

/// A child gives `change` other rights, and calls what is at `call`. It ends with 0, or by the signal that is given here.
unsafe fn child(call: *mut u8, change: Option<(*mut u8, i32)>) -> i32 {
    let pid = must(libc::fork());
    if pid == 0 {
        // Some end with SIGSEGV on purpose. Nobody wants a dump of their memory: core(5).
        must(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0));
        if let Some((page, rights)) = change {
            must(libc::mprotect(page.cast(), PAGE, rights));
        }
        let function: extern "C" fn() = core::mem::transmute(call);
        function();
        libc::_exit(0);
    }
    let status = Child::of(pid).ended();
    assert!(
        status == 0 || libc::WIFSIGNALED(status),
        "status {status:#x}"
    );
    libc::WTERMSIG(status)
}

fn main() {
    unsafe {
        let rwx = code(1, RWX);
        let rw = code(1, RW);
        let two = code(2, RWX);
        let beside = two.add(PAGE);
        report!(
            rwx = child(rwx, None),
            rw = child(rw, None),
            rwx_child_drops_exec = child(rwx, Some((rwx, RW))),
            rw_child_adds_exec = child(rw, Some((rw, RWX))),
            first_of_two_child_drops_exec = child(two, Some((two, RW))),
            beside_the_page_that_drops_exec = child(beside, Some((two, RW))),
            rwx_after_that = child(rwx, None),
            rw_after_that = child(rw, None),
        );
    }
}
