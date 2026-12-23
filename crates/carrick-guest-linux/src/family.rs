//! Processes and threads: how they begin, who they are, and how their parents hear of their end.
//!
//! Only `exit_group` is written yet. Each declaration has its call's arguments in the order of its man page.
use crate::{
    Place, PlaceInTheChild, PlaceOrNull, Undecided, arguments,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    ChildTid, ExitCode, ParentTid, Pid, SigInfo, Status, Tid, WaitStatus, WaitsFor, Whom, Word,
};
use carrick_mem::Sys;

#[derive(Default)]
pub(crate) struct OfProcess {}
#[derive(Default)]
pub(crate) struct OfThread {}

arguments! {
    pub(crate) unwritten struct CloneArgs {
        flags: Undecided,
        stack: Undecided,
        parent_tid: Place<ParentTid>,
        child_tid: PlaceInTheChild<ChildTid>,
        tls: Word,
    }
}
/// clone(2), in x86-64's order on both CPUs. The parent hears which thread is new. If that is in a process of its own,
/// it's [`Tid::first_of`] that.
///
/// Bad places for the numbers are no error at all: the child is there, and nobody hears of it. So forget what `put` says.
/// The child writes `child_tid` itself, in its own memory.
///
/// With `CLONE_PIDFD` a descriptor goes where `parent_tid` would. There a bad place is EFAULT, and there is no child. This
/// declaration has no room for that descriptor yet.
pub(crate) fn clone<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: CloneArgs,
) -> Result<Tid, Early> {
    Err(Early::Unwritten)
}
/// fork(2)
pub(crate) fn fork<S: Sys>(_: &mut Cx<'_, S>, _: &LinuxThread<S>) -> Result<Pid, Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct Wait4Args {
        whom: Whom | ESRCH,
        status: PlaceOrNull<WaitStatus>,
        options: Undecided,
        usage: Undecided,
    }
}
/// wait4(2). `None` if children are there, and none has ended yet.
///
/// Linux's order: the options (EINVAL), whom (ESRCH), then whether there are children (ECHILD). If the place for the
/// status is bad, it's EFAULT, and the child has been waited for all the same. The usage comes after the status, so if only
/// that place is bad, the status is there.
pub(crate) fn wait4<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: Wait4Args,
) -> Result<Option<Pid>, Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct WaitidArgs {
        whom(kind, id): WaitsFor,
        news: PlaceOrNull<SigInfo>,
        options: Undecided,
        usage: Undecided,
    }
}
/// waitid(2), whose fifth argument only the kernel knows: wait(2), "C library/kernel differences". The first two are a
/// `WaitKind` and a word, which make a `WaitsFor`, and it writes a `ChildNews`.
///
/// Linux writes the news last, and even if there are none: without children it's ECHILD, and the news are zeros. So a bad
/// place is EFAULT whatever else is wrong, and by then a child has been waited for. Otherwise it's bad options or whom
/// (EINVAL), then no children (ECHILD). The usage comes before the news: with a bad place for it nobody writes them, and the
/// child is gone all the same.
///
/// It writes two parts of a `SigInfo` and leaves the bytes between them alone, so `Place::put` is no use here. A way to put
/// the parts comes with the call.
pub(crate) fn waitid<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: WaitidArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct ExitArgs {
        code: ExitCode,
    }
}
/// _exit(2), "C library/kernel differences": only this thread ends. So once it's written, nobody reads an answer.
pub(crate) fn exit<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: ExitArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) struct ExitGroupArgs { code: ExitCode }
}
/// _exit(2), which ends the whole process. So nobody reads an answer.
pub(crate) fn exit_group<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: ExitGroupArgs,
) -> Result<(), Early> {
    cx.end_process(Status::Exited(args.code.read()).into());
    Err(Early::Dying)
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
