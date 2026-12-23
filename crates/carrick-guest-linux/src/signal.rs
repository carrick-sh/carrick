//! Signals: who gets one, and what a program wants done with it.
//!
//! None of it is written yet. Each declaration has its call's arguments in the order of its man page.
use crate::{
    LengthOf, PlaceOrNull, Undecided, arguments,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{SigAction, SigStack, Signal, SignalSet, Tid, Whom};
use carrick_mem::Sys;

#[derive(Clone, Default)]
pub(crate) struct OfProcess {}
#[derive(Clone, Default)]
pub(crate) struct OfThread {}

arguments! {
    pub(crate) unwritten struct KillArgs {
        whom: Whom | ESRCH,
        signal: Option<Signal> | EINVAL,
    }
}
/// kill(2). Nobody there (ESRCH) comes before a bad signal (EINVAL).
pub(crate) fn kill<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: KillArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct TkillArgs {
        thread: Tid | EINVAL,
        signal: Option<Signal> | EINVAL,
    }
}
/// tkill(2). The first argument is a `Tid`, and no such number is EINVAL. Nobody there (ESRCH) comes before a bad signal
/// (EINVAL).
pub(crate) fn tkill<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: TkillArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct RtSigactionArgs {
        signal: Signal | EINVAL,
        new: PlaceOrNull<SigAction>,
        old: PlaceOrNull<SigAction>,
        mask_len: LengthOf<SignalSet>,
    }
}
/// sigaction(2), with a fourth argument that only the kernel knows.
///
/// Linux's order: how long the mask is (EINVAL), the new action (EFAULT), the signal (EINVAL). If the place for the old
/// action is bad, it's EFAULT, and the new one is set all the same.
pub(crate) fn rt_sigaction<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: RtSigactionArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct RtSigprocmaskArgs {
        how: Undecided,
        new: PlaceOrNull<SignalSet>,
        old: PlaceOrNull<SignalSet>,
        mask_len: LengthOf<SignalSet>,
    }
}
/// sigprocmask(2), with a fourth argument that only the kernel knows.
///
/// Linux's order: how long the mask is (EINVAL), the new mask (EFAULT), how (EINVAL). Without a new mask nobody looks at how.
/// If the place for the old mask is bad, it's EFAULT, and the new one holds all the same.
pub(crate) fn rt_sigprocmask<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: RtSigprocmaskArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct SigaltstackArgs {
        new: PlaceOrNull<SigStack>,
        old: PlaceOrNull<SigStack>,
    }
}
/// sigaltstack(2). Linux's order: the new one (EFAULT), what is in it (EINVAL, ENOMEM), then the place for the old one
/// (EFAULT), and by then the new one is set.
pub(crate) fn sigaltstack<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: SigaltstackArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
