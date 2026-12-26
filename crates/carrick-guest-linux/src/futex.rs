//! futex(2), as far as it says something true while nobody can wait: FUTEX_WAKE, with FUTEX_PRIVATE_FLAG or without.
//!
//! The C library wakes others in a program with a single thread too, once it has done something that is done only once. ENOSYS ends such
//! a program: Debian's `apt` didn't even print its version. How many have been woken is the answer, and so far that is 0.
//!
//! **Whoever writes the first operation that waits has to write this anew.** `nobody_can_wait_yet` fails then.
use crate::{Arg, arguments, linux::Early};
use carrick_kernel::Cx;
use carrick_linux_abi::{FutexNumber, FutexOperation};
use carrick_mem::Sys;
use carrick_wire::wrong;

#[cfg(test)]
mod tests;

arguments! {
    pub(crate) struct FutexArgs {
        number: Arg,
        operation: FutexOperation,
    }
}
/// Mistakes in this order: an operation that nobody has written (ENOSYS), a number that isn't at a multiple of 4 (EINVAL), and one that
/// isn't in the user half (EFAULT). If others may have the number too, it has to be there, or it's EFAULT as well. Linux looks for it to
/// find out who they are. Of one that only this process has, the address says enough, so nobody looks.
///
/// Nobody reads how many are to be woken, nor the other three arguments.
pub(crate) fn futex<S: Sys>(cx: &mut Cx<'_, S>, args: FutexArgs) -> Result<(), Early> {
    let looks = match args.operation.read() {
        FutexOperation::Wake => !wrong!(NobodyLooksForTheNumber),
        FutexOperation::WakeOwn => wrong!(ItsOwnNumberIsRead),
        FutexOperation::Another if wrong!(NobodyHasToWait) => return Ok(()),
        FutexOperation::Another => return Err(Early::Unwritten),
    };
    let number = args.number.read().futex_number()?;
    if looks {
        let FutexNumber(_) = number.get(cx)?;
    }
    Ok(())
}
