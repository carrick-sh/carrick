//! What a C library asks for before `main`, and what a program can ask about the system.
//!
//! None of it is written yet. Each function takes its call's arguments in the order of its man page.
use crate::{
    Arg,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{Tid, WriteCount};
use carrick_mem::Sys;

#[derive(Default)]
pub(crate) struct OfProcess {}
#[derive(Default)]
pub(crate) struct OfThread {}

/// arch_prctl(2)
pub(crate) fn arch_prctl<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_code, _address, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
/// set_tid_address(2). It answers who the caller is, and it never fails.
pub(crate) fn set_tid_address<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_at, ..]: &[Arg; 6],
) -> Result<Tid, Early> {
    Err(Early::Unwritten)
}
/// set_robust_list(2)
pub(crate) fn set_robust_list<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_head, _len, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
/// get_robust_list(2). An `Option<Tid>` says whose, and `None` is the caller.
pub(crate) fn get_robust_list<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_who, _head, _len, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
/// `rseq` has no man page.
pub(crate) fn rseq<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_area, _len, _flags, _signature, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
/// prlimit(2). An `Option<Tid>` says whose, and `None` is the caller.
pub(crate) fn prlimit64<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_who, _what, _new, _old, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
/// getrandom(2). Its buffer is a `buffer_of_getrandom`.
pub(crate) fn getrandom<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_to, _len, _flags, ..]: &[Arg; 6],
) -> Result<WriteCount, Early> {
    Err(Early::Unwritten)
}
/// uname(2)
pub(crate) fn uname<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_to, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
