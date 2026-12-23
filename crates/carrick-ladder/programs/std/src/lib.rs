//! What several of the programs need. Each prints one `key=value` line for each thing that it observes, and never a
//! number that may differ between two runs.

#![allow(clippy::missing_safety_doc)]

use std::io;

/// Last `errno`, or `-1` if libc gave us a non-os error.
#[inline]
pub fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(-1)
}

/// Create a pipe, returning `(read_fd, write_fd)` or panicking on failure.
pub fn pipe2() -> (i32, i32) {
    unsafe {
        let mut fds = [0i32; 2];
        let rc = libc::pipe(fds.as_mut_ptr());
        if rc != 0 {
            panic!("pipe() failed: errno={}", errno());
        }
        (fds[0], fds[1])
    }
}

/// `waitpid(pid, &status, 0)` retrying through EINTR. Returns the final
/// `(rc, status)` once the child has been reaped (or the wait stops on a
/// non-EINTR error, in which case `rc == -1`).
pub unsafe fn reap(pid: i32) -> (i32, i32) {
    let mut status = 0i32;
    loop {
        let r = libc::wait4(pid, &mut status, 0, core::ptr::null_mut());
        if r == -1 && errno() == libc::EINTR {
            continue;
        }
        return (r, status);
    }
}

/// Print one `key=value` boolean line on stdout.
#[macro_export]
macro_rules! report {
    ($($k:tt = $v:expr),+ $(,)?) => {
        $(
            println!("{}={}", stringify!($k), $v);
        )+
    };
}
