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

/// A child that exists. `fork` can fail, and gives -1 then. That isn't one, although `wait4` takes it too, and then waits
/// for anybody.
pub struct Child(i32);
impl Child {
    /// From what `fork` or `clone` gave the parent. If that is no child, the program ends here and says so.
    pub fn of(forked: i32) -> Child {
        assert!(
            forked > 0,
            "no child: fork gave {forked}, errno {}",
            errno()
        );
        Child(forked)
    }
    /// Waits for it, and gives its status. If nobody can wait for it, the program ends here and says so.
    pub unsafe fn ended(self) -> i32 {
        let mut status = 0;
        loop {
            let ended = libc::wait4(self.0, &mut status, 0, core::ptr::null_mut());
            if ended == -1 && errno() == libc::EINTR {
                continue;
            }
            assert_eq!(ended, self.0, "wait4: errno {}", errno());
            return status;
        }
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
