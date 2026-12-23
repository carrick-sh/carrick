//! Processes and threads: how they begin, who they are, and how their parents hear of their end.
//!
//! Only `exit_group` is written yet. Each declaration has its call's arguments in the order of its man page.
use crate::{
    Place, PlaceOrNull, Undecided, arguments,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    ExitCode, Pid, SigInfo, Status, Tid, TidWord, WaitStatus, WaitsFor, Whom, Word,
};
use carrick_mem::Sys;

#[derive(Default)]
pub(crate) struct OfProcess {}
#[derive(Default)]
pub(crate) struct OfThread {}

arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct CloneArgs {
        flags: Undecided,
        stack: Undecided,
        parent_tid: Place<TidWord>,
        child_tid: Place<TidWord>,
        tls: Word,
    }
}
/// clone(2), in x86-64's order on both CPUs. The parent hears which thread is new. If that is in a process of its own,
/// it's [`Tid::first_of`] that.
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
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct Wait4Args {
        whom: Whom | ESRCH,
        status: PlaceOrNull<WaitStatus>,
        options: Undecided,
        usage: Undecided,
    }
}
/// wait4(2). `None` if children are there, and none has ended yet.
///
/// Without children it's ECHILD, wherever the status goes. If that address is bad, it's EFAULT, and the child has been
/// waited for all the same.
pub(crate) fn wait4<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: Wait4Args,
) -> Result<Option<Pid>, Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct WaitidArgs {
        whom(kind, id): WaitsFor,
        news: PlaceOrNull<SigInfo>,
        options: Undecided,
        usage: Undecided,
    }
}
/// waitid(2), whose fifth argument only the kernel knows: wait(2), "C library/kernel differences". The first two are a
/// `WaitKind` and a word, which make a `WaitsFor`, and it writes a `ChildNews`.
pub(crate) fn waitid<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: WaitidArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct ExitArgs {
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
