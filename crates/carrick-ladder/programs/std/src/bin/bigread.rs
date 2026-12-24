//! Read-side handlers eagerly allocate `vec![0u8; guest_count]` BEFORE bounding
//! the count (no MAX_RW_COUNT clamp; only sendfile caps — dispatch/mod.rs:3665,
//! net.rs:2323, proc.rs:1488, fs.rs:3148). A single read with a huge count
//! makes carrick attempt a terabyte-scale host allocation; the allocator's
//! failure path is handle_alloc_error -> abort(), tearing down the whole
//! runtime. Linux never makes such an allocation. It has two right answers: see
//! `read_huge_from_pipe`.
//!
//! Crash-class: the read runs in a forked child so the parent can observe how
//! the child terminated (clean short read vs killed).

use conformance_probes::{Child, errno, must, report};

// Returns (rc, errno). Linux says EFAULT if the buffer with all of its 1<<46 bytes
// would go past the last address that a program can have. Where a program has more
// addresses it doesn't, and the answer is the 4 bytes that are in the pipe. That
// is our reading of read(2): we have seen only EFAULT.
// pre-fix carrick aborted on the eager vec![0u8; 1<<46].
unsafe fn read_huge_from_pipe() -> (i64, i32) {
    let mut fds = [0i32; 2];
    if libc::pipe(fds.as_mut_ptr()) != 0 {
        return (-2, 0);
    }
    let data = b"data";
    libc::write(fds[1], data.as_ptr() as *const libc::c_void, data.len());
    must(libc::close(fds[1]));
    let mut buf = [0u8; 16];
    let r = libc::read(fds[0], buf.as_mut_ptr() as *mut libc::c_void, 1usize << 46);
    let e = if r < 0 { errno() } else { 0 };
    must(libc::close(fds[0]));
    (r as i64, e)
}

fn main() {
    unsafe {
        let pid = libc::fork();
        if pid == 0 {
            let (r, e) = read_huge_from_pipe();
            // pre-fix carrick is killed before reaching here.
            let handled = r == 4 || (r == -1 && e == libc::EFAULT);
            libc::_exit(if handled { 0 } else { 2 });
        }
        let status = Child::of(pid).ended();
        report!(
            runtime_survived_huge_read = libc::WIFEXITED(status),
            child_not_killed = !libc::WIFSIGNALED(status),
            child_handled_cleanly = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        );
    }
}
