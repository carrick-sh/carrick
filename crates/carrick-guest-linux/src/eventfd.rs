//! A counter that a descriptor stands for. SLICE5.md, 5.6, writes it.
use crate::{
    args::NotYet,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::Answer;
use carrick_mem::Sys;
/// eventfd(2).
pub(crate) fn eventfd<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// eventfd2(2).
pub(crate) fn eventfd2<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
