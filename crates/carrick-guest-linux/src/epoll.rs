//! Sets of descriptors that somebody waits for. SLICE5.md, 5.7, writes them.
use crate::{
    args::NotYet,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::Answer;
use carrick_mem::Sys;
/// epoll_create(2).
pub(crate) fn epoll_create<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// epoll_create1(2).
pub(crate) fn epoll_create1<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// epoll_ctl(2).
pub(crate) fn epoll_ctl<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// epoll_wait(2).
pub(crate) fn epoll_wait<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// epoll_pwait(2).
pub(crate) fn epoll_pwait<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// epoll_pwait2(2).
pub(crate) fn epoll_pwait2<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
