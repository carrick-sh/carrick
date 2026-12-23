//! Descriptors, and what a program does with an open file. `write` has a file of its own.
//!
//! None of it is written yet. Each function takes its call's arguments in the order of its man page.
use crate::{
    Arg,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{Answer, Fd, WriteCount};
use carrick_mem::Sys;

#[derive(Default)]
pub(crate) struct OfProcess {}
#[derive(Default)]
pub(crate) struct OfThread {}

/// read(2)
pub(crate) fn read<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_fd, _to, _len, ..]: &[Arg; 6],
) -> Result<WriteCount, Early> {
    Err(Early::Unwritten)
}
/// writev(2)
pub(crate) fn writev<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_fd, _pieces, _count, ..]: &[Arg; 6],
) -> Result<WriteCount, Early> {
    Err(Early::Unwritten)
}
/// close(2)
pub(crate) fn close<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_fd, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
/// fstat(2)
pub(crate) fn fstat<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_fd, _to, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
/// dup(2)
pub(crate) fn dup<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_old, ..]: &[Arg; 6],
) -> Result<Fd, Early> {
    Err(Early::Unwritten)
}
/// dup2(2)
pub(crate) fn dup2<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_old, _new, ..]: &[Arg; 6],
) -> Result<Fd, Early> {
    Err(Early::Unwritten)
}
/// dup3(2)
pub(crate) fn dup3<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_old, _new, _flags, ..]: &[Arg; 6],
) -> Result<Fd, Early> {
    Err(Early::Unwritten)
}
/// fcntl(2). What it answers depends on the command.
pub(crate) fn fcntl<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_fd, _command, _with, ..]: &[Arg; 6],
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// poll(2)
pub(crate) fn poll<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_fds, _count, _milliseconds, ..]: &[Arg; 6],
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// ppoll(2), whose fifth argument only the kernel knows: poll(2), "C library/kernel differences".
pub(crate) fn ppoll<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_fds, _count, _time, _mask, _mask_len, _]: &[Arg; 6],
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// umask(2)
pub(crate) fn umask<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_mask, ..]: &[Arg; 6],
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
