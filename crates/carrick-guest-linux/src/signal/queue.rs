//! Signals that come with a value and wait in a queue, and a wait for a signal. SLICE5.md, 5.4, writes them.
use crate::{
    args::NotYet,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::Answer;
use carrick_mem::Sys;
/// rt_sigtimedwait(2).
pub(crate) fn rt_sigtimedwait<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// rt_sigqueueinfo(2).
pub(crate) fn rt_sigqueueinfo<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// rt_tgsigqueueinfo(2).
pub(crate) fn rt_tgsigqueueinfo<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
