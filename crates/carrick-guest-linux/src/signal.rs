//! Signals: who gets one, and what a program wants done with it.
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

/// kill(2). Nobody there comes before a bad signal.
pub(crate) fn kill<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_whom, _signal, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
/// tkill(2). The first argument is a `Tid`. Nobody there comes before a bad signal.
pub(crate) fn tkill<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_thread, _signal, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
/// sigaction(2), with a fourth argument that only the kernel knows.
pub(crate) fn rt_sigaction<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_signal, _new, _old, _mask_len, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
/// sigprocmask(2), with a fourth argument that only the kernel knows.
pub(crate) fn rt_sigprocmask<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_how, _new, _old, _mask_len, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
/// sigaltstack(2)
pub(crate) fn sigaltstack<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_new, _old, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
