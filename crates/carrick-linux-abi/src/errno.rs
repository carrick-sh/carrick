//! Linux error codes used in slice 1.
//!
//! There is no constructor from a number: only the constants below exist (NUMBER).

/// A Linux error code.
///
/// Cannot be constructed from an arbitrary integer:
/// ```compile_fail,E0423
/// let _ = carrick_linux_abi::Errno(9);
/// ```
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Errno(u16);

impl Errno {
    pub const EIO: Errno = Errno(5);
    pub const EBADF: Errno = Errno(9);
    pub const EFAULT: Errno = Errno(14);
    pub const EPIPE: Errno = Errno(32);
    pub const ENOSYS: Errno = Errno(38);

    /// The positive Linux error number.
    pub const fn code(self) -> u16 {
        self.0
    }
}
