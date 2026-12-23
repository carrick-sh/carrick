//! Where a program's numbers become something. Behind this file nobody sees one.
use carrick_linux_abi::{Errno, ExitCode, Fd};
use carrick_mem::UserRange;
use carrick_wire::index;

/// What a program passed to a call. Any number at all, until somebody says what it's meant to be.
#[derive(Clone, Copy)]
pub struct Arg(u64);
impl Arg {
    pub(crate) const fn new(n: u64) -> Arg {
        Arg(n)
    }
    /// A descriptor that may be open. Linux looks at the low half only.
    pub fn fd(self) -> Result<Fd, Errno> {
        Fd::new(self.0).ok_or(Errno::EBADF)
    }
    /// `len` bytes from here on, all in the user half. Whether anything is there is for whoever copies them.
    ///
    /// Without any bytes the address still has to be in the user half, or just behind it.
    pub fn buffer(self, len: Arg) -> Result<UserRange, Errno> {
        UserRange::new(self.0, index(len.0)).ok_or(Errno::EFAULT)
    }
    pub fn exit_code(self) -> ExitCode {
        ExitCode::from_arg(self.0)
    }
}

/// Nobody gets the number back:
/// ```compile_fail,E0616
/// fn f(arg: carrick_guest_linux::Arg) -> u64 { arg.0 }
/// ```
/// Nor can it be printed or compared:
/// ```compile_fail,E0277
/// fn f(arg: carrick_guest_linux::Arg) -> String { format!("{arg:?}") }
/// ```
/// ```compile_fail,E0369
/// fn f(a: carrick_guest_linux::Arg, b: carrick_guest_linux::Arg) -> bool { a == b }
/// ```
/// It becomes what a call wants, or an error:
/// ```
/// use carrick_linux_abi::{Errno, Fd};
/// fn f(arg: carrick_guest_linux::Arg) -> Result<Fd, Errno> { arg.fd() }
/// ```
#[cfg(doctest)]
mod an_argument_has_no_number {}
