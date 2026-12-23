//! A program's memory.
//!
//! None of it is written yet. Each function takes its call's arguments in the order of its man page.
use crate::{
    Arg,
    linux::{Early, LinuxThread},
};
use carrick_arch::UserVa;
use carrick_kernel::Cx;
use carrick_mem::Sys;

#[derive(Default)]
pub(crate) struct OfProcess {}
#[derive(Default)]
pub(crate) struct OfThread {}

/// brk(2), "C library/kernel differences": it answers where the heap ends now, whether or not that has changed.
pub(crate) fn brk<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_end, ..]: &[Arg; 6],
) -> Result<UserVa, Early> {
    Err(Early::Unwritten)
}
/// mmap(2)
pub(crate) fn mmap<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_at, _len, _rights, _flags, _fd, _offset]: &[Arg; 6],
) -> Result<UserVa, Early> {
    Err(Early::Unwritten)
}
/// munmap(2)
pub(crate) fn munmap<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_at, _len, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
/// mprotect(2)
pub(crate) fn mprotect<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_at, _len, _rights, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
