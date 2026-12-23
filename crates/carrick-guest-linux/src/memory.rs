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

#[derive(Default)]
pub(crate) struct OfProcess {}
#[derive(Default)]
pub(crate) struct OfThread {}

arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct BrkArgs {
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
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct MmapArgs {
        at: Option<UserVa>,
        len: Undecided,
        rights: Undecided,
        flags: Undecided,
        fd: Fd | EBADF,
        offset: Undecided,
    }
}
/// mmap(2)
pub(crate) fn mmap<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: MmapArgs,
) -> Result<UserVa, Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct MunmapArgs {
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
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct MprotectArgs {
        at: Option<UserVa>,
        len: Undecided,
        rights: Undecided,
    }
}
/// mprotect(2)
pub(crate) fn mprotect<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: MprotectArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
