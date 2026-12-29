//! A process that a descriptor stands for. SLICE5.md, 5.9, writes it.
use crate::{
    args::NotYet,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::Answer;
use carrick_mem::Sys;
/// pidfd_open(2).
pub(crate) fn pidfd_open<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// pidfd_send_signal(2).
pub(crate) fn pidfd_send_signal<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
