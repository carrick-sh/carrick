//! Pipes.
//!
//! None of it is written yet. Each function takes its call's arguments in the order of its man page.
use crate::{
    Arg,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_mem::Sys;

#[derive(Default)]
pub(crate) struct OfProcess {}
#[derive(Default)]
pub(crate) struct OfThread {}

/// pipe(2)
pub(crate) fn pipe<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_to, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
/// pipe2(2)
pub(crate) fn pipe2<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_to, _flags, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
