//! Linux's error codes, as errno(3) names them. Each call's man page says which it answers.
//!
//! There is no constructor from a number, and no public accessor to read the number back out:
//! only the constants below exist, and [`Answer`](crate::Answer) is the only way to encode one
//! (NUMBER).

/// A Linux error code.
///
/// Cannot be constructed from an arbitrary integer:
/// ```compile_fail,E0423
/// let _ = carrick_linux_abi::Errno(9);
/// ```
///
/// Cannot be read back out as a bare integer outside this crate:
/// ```compile_fail,E0624
/// let _ = carrick_linux_abi::Errno::EBADF.code();
/// ```
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Errno(u16);

impl Errno {
    pub const EPERM: Errno = Errno(1);
    pub const ESRCH: Errno = Errno(3);
    pub const EINTR: Errno = Errno(4);
    pub const EIO: Errno = Errno(5);
    pub const EBADF: Errno = Errno(9);
    pub const ECHILD: Errno = Errno(10);
    pub const EAGAIN: Errno = Errno(11);
    pub const ENOMEM: Errno = Errno(12);
    pub const EACCES: Errno = Errno(13);
    pub const EFAULT: Errno = Errno(14);
    pub const EBUSY: Errno = Errno(16);
    pub const EEXIST: Errno = Errno(17);
    pub const EINVAL: Errno = Errno(22);
    pub const EMFILE: Errno = Errno(24);
    pub const EPIPE: Errno = Errno(32);
    pub const ENOSYS: Errno = Errno(38);

    /// Crate-private so callers cannot feed an error code into a success count.
    pub(crate) const fn code(self) -> u16 {
        self.0
    }
}
