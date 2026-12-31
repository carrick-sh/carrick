//! Signals that come with a value and wait in a queue, and a wait for a signal. SLICE5.md, 5.4, writes them.
use super::{
    Brings, To, leaves_no_core, send, send_to_thread,
    state::{ItsTime, Looked},
    tests_beside, until_a_signal,
};
use crate::{
    LengthOf, Place, PlaceOrNull, arguments,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{Errno, SaidInfo, SigInfo, Signal, SignalSet, Tid, TimeSpec, Whom};
use carrick_mem::Sys;
use carrick_sync::{At, Ended, Killed, Top, Until, Word, wait_any};
use carrick_wire::{stop, wrong};
use core::time::Duration;

arguments! {
    pub(crate) struct RtSigtimedwaitArgs {
        set: Place<SignalSet>,
        told: PlaceOrNull<SigInfo>,
        time: PlaceOrNull<TimeSpec>,
        set_len: LengthOf<SignalSet>,
    }
}
/// rt_sigtimedwait(2): sigwait(3), sigwaitinfo(2) and sigtimedwait(2) stand on it. The thread sleeps until one of these signals waits, and takes that,
/// so no handler hears of it.
///
/// The order is Linux's *(record: `rt_sigtimedwait`)*: the length (EINVAL), the set and the time (EFAULT), and then what the time says (EINVAL). If
/// the signal is taken and can't be written, it's gone all the same.
///
/// `state.rs` has the rule for each look, and `told.rs` says whom a signal wakes.
pub(crate) fn rt_sigtimedwait<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: RtSigtimedwaitArgs,
) -> Result<Signal, Early> {
    args.set_len.read()?;
    let set = args.set.read().get(cx)?;
    let time = match args.time.read() {
        Some(time) => Some(time.get(cx)?.duration().ok_or(Errno::EINVAL)?),
        None => None,
    };
    let until = time.map(|time| cx.kernel().moment_after(time));
    let its_time = match time {
        Some(Duration::ZERO) => ItsTime::None,
        Some(_) | None => ItsTime::IsLeft,
    };
    let kernel = cx.kernel();
    let (process, thread) = (cx.process(), cx.thread());
    let current = &cx.me;
    let looks = |at: &mut At<'_, Top>, its_time| {
        (me.signals()).looks_for_one_of(at, set, its_time, process, thread, kernel)
    };
    let sleeps = |at: &mut At<'_, Top>| {
        let until = if wrong!(ItsTimeBeginsAnew) {
            time.map(|time| kernel.moment_after(time))
        } else {
            until
        };
        let limit = Until {
            deadline: until.and_then(|until| kernel.deadline(until)),
            ..until_a_signal()
        };
        match wait_any(at, current, &[], limit) {
            Ok(_) => stop("it waits for nothing, and that has come"),
            Err(why) => why,
        }
    };
    match has_an_answer(&mut cx.at, current.word(), its_time, looks, sleeps)? {
        Looked::Got(signal, info) => {
            if let Some(told) = args.told.read() {
                told.put(cx, info.to_siginfo(signal))?
            }
            Ok(signal)
        }
        Looked::TimeOver => Err(Errno::EAGAIN.into()),
        Looked::Interrupted => Err(Errno::EINTR.into()),
        Looked::Ends(signal) => {
            leaves_no_core(cx, me, signal);
            Err(Early::Dying)
        }
        Looked::Sleeps => stop("it has an answer, and sleeps"),
    }
}
/// The call looks and sleeps by turns until a look finds something, or until its time is over and one more look finds nothing. What comes back
/// is never [`Looked::Sleeps`].
fn has_an_answer<S: Sys>(
    at: &mut At<'_, Top>,
    word: &Word<S>,
    mut its_time: ItsTime,
    mut looks: impl FnMut(&mut At<'_, Top>, ItsTime) -> Looked,
    mut sleeps: impl FnMut(&mut At<'_, Top>) -> Ended,
) -> Result<Looked, Killed> {
    loop {
        let looked = looks(at, its_time);
        if looked != Looked::Sleeps {
            return Ok(looked);
        }
        if wrong!(TheAlertGoesAfterTheLook) {
            word.take_attention();
        }
        match sleeps(at) {
            // Before the look. Whoever sends one after it tells the thread once more.
            Ended::Attention(_) => {
                let went_already = wrong!(TheAlertGoesAfterTheLook);
                if !wrong!(TheAlertStays) && !went_already {
                    word.take_attention();
                }
            }
            Ended::TimedOut if wrong!(ATimeEndsWithoutALook) => return Ok(Looked::TimeOver),
            // One that came just now is still its answer.
            Ended::TimedOut => its_time = ItsTime::IsOver,
            Ended::Killed(why) => return Err(why),
        }
    }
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

tests_beside!();
