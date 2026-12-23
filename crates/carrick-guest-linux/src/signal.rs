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

#[derive(Default)]
pub(crate) struct OfProcess {}
#[derive(Default)]
pub(crate) struct OfThread {}

arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct KillArgs {
        whom: Whom | ESRCH,
        signal: Option<Signal> | EINVAL,
    }
}
/// kill(2). Nobody there comes before a bad signal.
pub(crate) fn kill<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: KillArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct TkillArgs {
        thread: Tid | EINVAL,
        signal: Option<Signal> | EINVAL,
    }
}
/// tkill(2). The first argument is a `Tid`. Nobody there comes before a bad signal.
pub(crate) fn tkill<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: TkillArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct RtSigactionArgs {
        signal: Signal | EINVAL,
        new: PlaceOrNull<SigAction>,
        old: PlaceOrNull<SigAction>,
        mask_len: LengthOf<SignalSet>,
    }
}
/// sigaction(2), with a fourth argument that only the kernel knows.
pub(crate) fn rt_sigaction<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: RtSigactionArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct RtSigprocmaskArgs {
        how: Undecided,
        new: PlaceOrNull<SignalSet>,
        old: PlaceOrNull<SignalSet>,
        mask_len: LengthOf<SignalSet>,
    }
}
/// sigprocmask(2), with a fourth argument that only the kernel knows.
pub(crate) fn rt_sigprocmask<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: RtSigprocmaskArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct SigaltstackArgs {
        new: PlaceOrNull<SigStack>,
        old: PlaceOrNull<SigStack>,
    }
}
/// sigaltstack(2)
pub(crate) fn sigaltstack<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: SigaltstackArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
