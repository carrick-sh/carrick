//! Signals that come with a value and wait in a queue, and a wait for a signal. SLICE5.md, 5.4, writes them.
use super::{Brings, To, send, send_to_thread};
use crate::{
    Place,
    args::NotYet,
    arguments,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{Answer, Errno, SaidInfo, SigInfo, Signal, Tid, Whom};
use carrick_mem::Sys;
use carrick_wire::wrong;

/// rt_sigtimedwait(2).
pub(crate) fn rt_sigtimedwait<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) struct RtSigqueueinfoArgs {
        process: Tid | ESRCH,
        signal: Option<Signal> | EINVAL,
        told: Place<SigInfo>,
    }
}
/// rt_sigqueueinfo(2): sigqueue(3) stands on it. The number may be that of any thread of the process, as for `kill`.
///
/// The order is Linux's *(records: `rt_sigqueueinfo`, `told_with_signals`)*: what is told (EFAULT, E2BIG), whether it may say so (EPERM), whether
/// anybody is there (ESRCH), and only then the signal (EINVAL).
pub(crate) fn rt_sigqueueinfo<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: RtSigqueueinfoArgs,
) -> Result<(), Early> {
    let signal = args.signal.read();
    let said = said(cx, args.told, signal)?;
    let to = args.process.read()?;
    may_say(me, to, said)?;
    let whom = (Whom::One(to.as_any_of_a_process()), To::Process);
    send(cx, me, whom, signal, Brings::Said(said))
}
arguments! {
    pub(crate) struct RtTgsigqueueinfoArgs {
        /// By its first thread, whose number it has.
        process: Tid | EINVAL,
        thread: Tid | EINVAL,
        signal: Option<Signal> | EINVAL,
        told: Place<SigInfo>,
    }
}
/// rt_tgsigqueueinfo(2): the same for one thread, and pthread_sigqueue(3) stands on it. A number below 1 is EINVAL.
pub(crate) fn rt_tgsigqueueinfo<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: RtTgsigqueueinfoArgs,
) -> Result<(), Early> {
    let signal = args.signal.read();
    let said = said(cx, args.told, signal)?;
    let (process, thread) = (args.process.read()?, args.thread.read()?);
    may_say(me, thread, said)?;
    let (member, from) = (&me.process.family.member, Brings::Said(said));
    send_to_thread(&mut cx.at, member, (Some(process), thread), signal, from)
}
/// It's copied once, and the kernel only looks at its own copy.
fn said<S: Sys>(
    cx: &mut Cx<'_, S>,
    from: crate::Unread<Place<SigInfo>>,
    signal: Result<Option<Signal>, Errno>,
) -> Result<SaidInfo, Early> {
    let all: SigInfo = from.read().get(cx)?;
    Ok(all.said_with(signal.ok().flatten()).ok_or(Errno::E2BIG)?)
}
/// The same for pidfd_send_signal(2). There it has to name the signal that is sent: EINVAL *(record: `pidfd_open-signals`)*.
pub(crate) fn said_by_a_pidfd<S: Sys>(
    cx: &mut Cx<'_, S>,
    from: Place<SigInfo>,
    signal: Result<Option<Signal>, Errno>,
) -> Result<SaidInfo, Early> {
    let all: SigInfo = from.get(cx)?;
    let said = all.said_with(signal.ok().flatten()).ok_or(Errno::E2BIG)?;
    match signal {
        Ok(signal) if !said.names(signal) && !wrong!(ItMayNameAnotherSignal) => {
            Err(Errno::EINVAL.into())
        }
        Ok(_) | Err(_) => Ok(said),
    }
}
/// Only to its own number may a thread say that the kernel has sent it, or `tkill`. Its process has that number only if it's the first thread.
pub(crate) fn may_say<S: Sys>(me: &LinuxThread<S>, to: Tid, said: SaidInfo) -> Result<(), Errno> {
    let is_itself = to == me.family.called.tid();
    let may = is_itself || !said.code().is_the_kernels();
    if may || wrong!(AnybodyMaySayItWasTheKernel) {
        Ok(())
    } else {
        Err(Errno::EPERM)
    }
}
