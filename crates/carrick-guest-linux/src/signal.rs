//! Signals: who gets one, and what a program wants done with it.
//!
//! A program can say what it wants, and hear what it has said. Nobody can handle a signal before slice 5: here it can only end a
//! process, wait, or do nothing. That is 2.7 of slice 2, and so far only the first of the three is there.
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    CpuOf, LengthOf, LinuxRegs, PlaceOrNull, arguments,
    family::NobodyThere,
    linux::{Early, LinuxThread},
};
use carrick_arch::Arch;
use carrick_kernel::{Cx, Forked, Kill};
use carrick_linux_abi::{
    Errno, MaskChange, SigAction, SigStack, Signal, SignalSet, Status, Tid, Whom,
};
use carrick_mem::{Array, NoMemory, Sys};
use carrick_sync::{At, FamilyL, Law, Level, Locked, SignalsL, Top};
use carrick_wire::{must, wrong};

/// What a process wants done with each signal. All its threads have the same, and a child begins with a copy: fork(2).
pub(crate) struct OfProcess<S: Sys> {
    actions: Locked<Actions<S>, SignalsL, S>,
}
/// In the order of the signals' numbers. They are 2 KiB, so they aren't in the process itself, which goes over the kernel's
/// stack once.
struct Actions<S: Sys>(Array<SigAction, S>);
impl<S: Sys> Law for Actions<S> {
    /// Any of them go together.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> OfProcess<S> {
    pub(crate) fn new(at: &mut At<'_, Top>) -> Result<Self, NoMemory> {
        let mut all = Array::new();
        all.reserve(at, Signal::all().count())?;
        for _ in Signal::all() {
            must(all.push(SigAction::NONE).ok(), "there is room for all")
        }
        let actions = Locked::new(Actions(all));
        Ok(OfProcess { actions })
    }
    /// For a child, before its fork is committed. Only this process's own threads change them, and it has one.
    pub(crate) fn copy(&self, at: &mut At<'_, Top>) -> Result<Self, NoMemory> {
        let copy = OfProcess::new(at)?;
        for signal in Signal::all() {
            let action = self.actions.with(at, |all, _| *all.of(signal));
            copy.actions.with(at, |all, _| *all.of(signal) = action)
        }
        Ok(copy)
    }
}
impl<S: Sys> Actions<S> {
    fn of(&mut self, signal: Signal) -> &mut SigAction {
        let place = usize::from(signal.get()).checked_sub(1);
        let there = place.and_then(|place| self.0.get_mut(place));
        must(there, "every signal has an action")
    }
}

/// What a thread has said about its signals. A child begins with a copy, and so does a thread that has a stack of its own,
/// but without the other stack: sigaltstack(2).
pub(crate) struct OfThread<S: Sys> {
    said: Locked<Said, SignalsL, S>,
}
struct Said {
    held_back: SignalSet,
    /// Another stack for its handlers.
    stack: SigStack,
}
impl Law for Said {
    /// Any set goes with any stack.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Default for OfThread<S> {
    fn default() -> Self {
        let said = Locked::new(Said {
            held_back: SignalSet::EMPTY,
            stack: SigStack::NONE,
        });
        OfThread { said }
    }
}
impl<S: Sys> OfThread<S> {
    /// For the only thread of a child: fork(2).
    pub(crate) fn copy(&self, at: &mut At<'_, Top>) -> Self {
        let said = self.said.with(at, |said, _| Said {
            held_back: said.held_back,
            stack: said.stack,
        });
        let said = Locked::new(said);
        OfThread { said }
    }
}

arguments! {
    pub(crate) struct KillArgs {
        whom: Whom | ESRCH,
        signal: Option<Signal> | EINVAL,
    }
}
/// kill(2). Nobody there (ESRCH) comes before a bad signal (EINVAL). It answers before the other one has ended.
///
/// So far it ends one process, with SIGTERM or SIGKILL, and doesn't ask what that one has said about its signals.
pub(crate) fn kill<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: KillArgs,
) -> Result<(), Early> {
    let Whom::One(whom) = args.whom.read()? else {
        return Err(Early::Unwritten);
    };
    let signal = args.signal.read();
    let mut done = Ok(());
    let send = |at: &mut At<'_, FamilyL>, it: &Forked<S>| match signal {
        Ok(None) => {}
        Ok(Some(signal @ (Signal::SIGTERM | Signal::SIGKILL))) => {
            // It counts from now on. Whatever comes later finds that the process has ended: #4698, fact 1.
            if wrong!(EverySignalIsSigkill) {
                return it.process.end(at, Kill::Asked);
            }
            it.process.end_as(at, Status::Signalled(signal).into())
        }
        Ok(Some(_)) => done = Err(Early::Unwritten),
        Err(_) => {}
    };
    let member = &me.process.family.member;
    let found = member.tells(&mut cx.at, whom, send);
    found.map_err(|NobodyThere| Errno::ESRCH)?;
    signal?;
    done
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
    pub(crate) struct RtSigactionArgs {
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
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: RtSigactionArgs,
) -> Result<(), Early> {
    args.mask_len.read()?;
    let new = args.new.read().map(|from| from.get(cx)).transpose()?;
    let signal = args.signal.read()?;
    // Whoever only asks may name these two.
    if new.is_some() && SignalSet::unstoppable().has(signal) {
        return Err(Errno::EINVAL.into());
    }
    let old = me.process.signal.actions.with(&mut cx.at, |all, _| {
        let action = all.of(signal);
        let old = *action;
        if let Some(new) = new {
            *action = new.kept()
        }
        old
    });
    if let Some(to) = args.old.read() {
        to.put(cx, old)?
    }
    Ok(())
}
arguments! {
    pub(crate) struct RtSigprocmaskArgs {
        how: MaskChange | EINVAL,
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
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: RtSigprocmaskArgs,
) -> Result<(), Early> {
    args.mask_len.read()?;
    let change = match args.new.read() {
        Some(from) => {
            let these = from.get(cx)?;
            Some((args.how.read()?, these))
        }
        None if wrong!(HowIsAlwaysRead) => {
            args.how.read()?;
            None
        }
        None => None,
    };
    let old = me.signal.said.with(&mut cx.at, |said, _| {
        let old = said.held_back;
        if let Some((how, these)) = change {
            said.held_back = how.of(old, these)
        }
        old
    });
    if let Some(to) = args.old.read() {
        to.put(cx, old)?
    }
    Ok(())
}
arguments! {
    pub(crate) struct SigaltstackArgs {
        new: PlaceOrNull<SigStack>,
        old: PlaceOrNull<SigStack>,
    }
}
/// sigaltstack(2). Linux's order: the new one (EFAULT), whether the thread is on the old one (EPERM), what is in the new one
/// (EINVAL, ENOMEM), then the place for the old one (EFAULT), and by then the new one is set.
pub(crate) fn sigaltstack<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SigaltstackArgs,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let new = args.new.read().map(|from| from.get(cx)).transpose()?;
    let sp = cx.regs().sp();
    let old = me.signal.said.with(&mut cx.at, |said, _| {
        let old = said.stack;
        if let Some(new) = new {
            if old.is_under(sp) && !wrong!(TheStackInUseCanChange) {
                return Err(Errno::EPERM);
            }
            said.stack = new.kept::<CpuOf<S>>()?
        }
        Ok(old.seen_from(sp))
    })?;
    if let Some(to) = args.old.read() {
        to.put(cx, old)?
    }
    Ok(())
}
