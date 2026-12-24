//! Pipes.
//!
//! None of it is written yet. Each declaration has its call's arguments in the order of its man page.
use crate::{
    CpuOf, LinuxRegs, Place, arguments,
    linux::{Early, LinuxThread},
};
use carrick_arch::Arch;
use carrick_kernel::Cx;
use carrick_linux_abi::{Cpu, FdWord, PipeFlags};
use carrick_mem::Sys;

#[derive(Clone, Default)]
pub(crate) struct OfProcess {}
#[derive(Clone, Default)]
pub(crate) struct OfThread {}

arguments! {
    pub(crate) unwritten struct PipeArgs {
        to: Place<[FdWord; 2]>,
    }
}
/// pipe(2)
pub(crate) fn pipe<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: PipeArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct Pipe2Args<C: Cpu> {
        to: Place<[FdWord; 2]>,
        flags: PipeFlags<C> | EINVAL,
    }
}
/// pipe2(2). Linux's order: the flags (EINVAL), whether two descriptors are free (EMFILE), then the place (EFAULT).
pub(crate) fn pipe2<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: Pipe2Args<CpuOf<S>>,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    Err(Early::Unwritten)
}
