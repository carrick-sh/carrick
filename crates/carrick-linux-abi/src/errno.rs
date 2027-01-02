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

macro_rules! errors {
    ($($name:ident = $number:literal,)+) => {
        impl Errno { $(pub const $name: Errno = Errno($number);)+ }
        /// Each error as a type, for a declaration that says which one a call answers to an argument that means nothing.
        #[expect(
            clippy::upper_case_acronyms,
            reason = "these are the names that every man page has for them"
        )]
        pub mod or {
            use super::{Errno, Refusal};
            $(#[doc = concat!("[`Errno::", stringify!($name), "`]")]
            pub enum $name {}
            impl Refusal for $name {
                const WHY: Errno = Errno::$name;
            })+
        }
    };
}
errors! {
    EPERM = 1,
    ENOENT = 2,
    ESRCH = 3,
    EINTR = 4,
    EIO = 5,
    ENXIO = 6,
    E2BIG = 7,
    ENOEXEC = 8,
    EBADF = 9,
    ECHILD = 10,
    EAGAIN = 11,
    ENOMEM = 12,
    EACCES = 13,
    EFAULT = 14,
    EBUSY = 16,
    EEXIST = 17,
    EXDEV = 18,
    ENODEV = 19,
    ENOTDIR = 20,
    EISDIR = 21,
    EINVAL = 22,
    EMFILE = 24,
    ENOTTY = 25,
    ETXTBSY = 26,
    EFBIG = 27,
    ENOSPC = 28,
    ESPIPE = 29,
    EROFS = 30,
    EPIPE = 32,
    EDOM = 33,
    ERANGE = 34,
    ENAMETOOLONG = 36,
    ENOSYS = 38,
    ENOTEMPTY = 39,
    ELOOP = 40,
    EOVERFLOW = 75,
    ELIBBAD = 80,
    ENOTSOCK = 88,
    EMSGSIZE = 90,
    ENOPROTOOPT = 92,
    EPROTONOSUPPORT = 93,
    ESOCKTNOSUPPORT = 94,
    EOPNOTSUPP = 95,
    EAFNOSUPPORT = 97,
    EADDRINUSE = 98,
    EADDRNOTAVAIL = 99,
    ENETUNREACH = 101,
    ECONNABORTED = 103,
    ECONNRESET = 104,
    ENOBUFS = 105,
    EISCONN = 106,
    ENOTCONN = 107,
    ETOOMANYREFS = 109,
    ETIMEDOUT = 110,
    ECONNREFUSED = 111,
    EALREADY = 114,
    EINPROGRESS = 115,
}
/// What a call answers to an argument that means nothing. The types in [`or`] are the only ones.
pub trait Refusal {
    const WHY: Errno;
}

impl Errno {
    /// Crate-private so callers cannot feed an error code into a success count.
    ///
    /// Bare: the error's number.
    pub(crate) const fn code(self) -> u16 {
        self.0
    }
}
