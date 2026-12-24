//! A program's memory.
//!
//! None of it is written yet. Each declaration has its call's arguments in the order of its man page.
use crate::{
    Undecided, arguments,
    linux::{Early, LinuxThread},
};
use carrick_arch::UserVa;
use carrick_kernel::Cx;
use carrick_linux_abi::Fd;
use carrick_mem::Sys;

#[derive(Clone, Default)]
pub(crate) struct OfProcess {}
#[derive(Clone, Default)]
pub(crate) struct OfThread {}

arguments! {
    pub(crate) unwritten struct BrkArgs {
        end: Option<UserVa>,
    }
}
/// brk(2), "C library/kernel differences": it answers where the heap ends now, whether or not that has changed.
pub(crate) fn brk<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: BrkArgs,
) -> Result<UserVa, Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct MmapArgs {
        at: Option<UserVa>,
        len: Undecided,
        rights: Undecided,
        flags: Undecided,
        fd: Fd | EBADF,
        offset: Undecided,
    }
}
/// mmap(2). Linux's order: an offset inside a page (EINVAL), the descriptor (EBADF) unless the flags say that there is none,
/// and then the length and the flags (EINVAL).
pub(crate) fn mmap<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: MmapArgs,
) -> Result<UserVa, Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct MunmapArgs {
        at: Option<UserVa>,
        len: Undecided,
    }
}
/// munmap(2)
pub(crate) fn munmap<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: MunmapArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct MprotectArgs {
        at: Option<UserVa>,
        len: Undecided,
        rights: Undecided,
    }
}
/// mprotect(2). Linux's order: an address inside a page (EINVAL), a length of 0, which is no error whatever the rights are,
/// one that goes beyond the last address (ENOMEM), bad rights (EINVAL), and then a hole (ENOMEM).
pub(crate) fn mprotect<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: MprotectArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
