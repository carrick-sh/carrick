//! Processes and threads: how they begin, who they are, and how their parents hear of their end.
//!
//! None of it is written yet. Each function takes its call's arguments in the order of its man page.
use crate::{
    Arg,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{Pid, Tid};
use carrick_mem::Sys;

#[derive(Default)]
pub(crate) struct OfProcess {}
#[derive(Default)]
pub(crate) struct OfThread {}

/// clone(2), in x86-64's order on both CPUs. The parent hears which thread is new. If that is in a process of its own,
/// it's [`Tid::first_of`] that.
pub(crate) fn clone<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_flags, _stack, _parent_tid, _child_tid, _tls, _]: &[Arg; 6],
) -> Result<Tid, Early> {
    Err(Early::Unwritten)
}
/// fork(2)
pub(crate) fn fork<S: Sys>(_: &mut Cx<'_, S>, _: &LinuxThread<S>) -> Result<Pid, Early> {
    Err(Early::Unwritten)
}
/// wait4(2). `None` if children are there, and none has ended yet.
///
/// Without children it's ECHILD, wherever the status goes. If that address is bad, it's EFAULT, and the child has been
/// waited for all the same.
pub(crate) fn wait4<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_whom, _status, _options, _usage, ..]: &[Arg; 6],
) -> Result<Option<Pid>, Early> {
    Err(Early::Unwritten)
}
/// waitid(2), whose fifth argument only the kernel knows: wait(2), "C library/kernel differences". The first two are a
/// `WaitKind` and a word, which make a `WaitsFor`, and it writes a `ChildNews`.
pub(crate) fn waitid<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_kind, _id, _info, _options, _usage, _]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
/// _exit(2), "C library/kernel differences": only this thread ends. So once it's written, nobody reads an answer.
pub(crate) fn exit<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    &[_code, ..]: &[Arg; 6],
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
/// getpid(2)
pub(crate) fn getpid<S: Sys>(_: &mut Cx<'_, S>, _: &LinuxThread<S>) -> Result<Pid, Early> {
    Err(Early::Unwritten)
}
/// getppid(2). `None` if the parent is outside the container.
pub(crate) fn getppid<S: Sys>(_: &mut Cx<'_, S>, _: &LinuxThread<S>) -> Result<Option<Pid>, Early> {
    Err(Early::Unwritten)
}
/// gettid(2)
pub(crate) fn gettid<S: Sys>(_: &mut Cx<'_, S>, _: &LinuxThread<S>) -> Result<Tid, Early> {
    Err(Early::Unwritten)
}
/// sched_yield(2)
pub(crate) fn sched_yield<S: Sys>(_: &mut Cx<'_, S>, _: &LinuxThread<S>) -> Result<(), Early> {
    Err(Early::Unwritten)
}
