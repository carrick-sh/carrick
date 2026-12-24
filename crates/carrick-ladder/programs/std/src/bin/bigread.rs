//! A `read` that asks for far more than there is, and far more than any machine has.
//!
//! The old carrick first made room for all that was asked for. No machine has that much, so carrick itself died. Linux
//! has two right answers: see `read_huge_from_pipe`. A child does it, so that the parent can see how that ended.

use conformance_probes::{Child, errno, must, report};

// Returns (rc, errno). Linux says EFAULT if the buffer with all of its 1<<46 bytes
// would go past the last address that a program can have. Where a program has more
// addresses it doesn't, and the answer is the 4 bytes that are in the pipe. That
// is our reading of read(2): we have seen only EFAULT.
// The old carrick died while it made room for them.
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
            // The old carrick never got here.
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
