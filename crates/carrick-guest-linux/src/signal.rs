//! Signals: who gets one, and what a program wants done with it.
//!
//! Nobody sends one yet: that is 2.7 of slice 2. And nobody can handle one before slice 5. A program can say already what it
//! wants, and hear what it has said.
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    CpuOf, LengthOf, LinuxRegs, PlaceOrNull, arguments,
    linux::{Early, LinuxThread},
};
use carrick_arch::Arch;
use carrick_kernel::Cx;
use carrick_linux_abi::{
    Errno, MaskChange, SigAction, SigActionFlag, SigStack, Signal, SignalSet, Tid, Whom,
};
use carrick_mem::{Array, NoMemory, Sys};
use carrick_sync::{At, Law, Level, Locked, SignalsL, Top};
use carrick_wire::{must, wrong};

/// What a process wants done with each signal. All its threads have the same.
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
    /// For a program that the host starts. It has said nothing yet.
    pub(crate) fn new(at: &mut At<'_, Top>) -> Result<Self, NoMemory> {
        let actions = Locked::new(Actions::none(at)?);
        Ok(OfProcess { actions })
    }
    /// For a child, before its fork is committed: fork(2).
    pub(crate) fn copy(&self, at: &mut At<'_, Top>) -> Result<Self, NoMemory> {
        let mut copy = Actions::none(at)?;
        if !wrong!(AChildForgetsTheActions) {
            self.actions.with(at, |all, _| {
                let both = copy.0.iter_mut().zip(all.0.iter());
                both.for_each(|(to, from)| *to = *from)
            })
        }
        let actions = Locked::new(copy);
        Ok(OfProcess { actions })
    }
}
impl<S: Sys> OfProcess<S> {
    /// For the next program, which hasn't got the old one's handlers: execve(2). What is ignored stays so, but without its
    /// flags and its mask. No man page says that, but real Linux does it.
    pub(crate) fn begin_again(&self, at: &mut At<'_, Top>) {
        let next = |now: SigAction| {
            let stays = now.handler == SigAction::IGNORE && !wrong!(NobodyIgnoresAnyMore);
            let handler = if stays || wrong!(HandlersSurviveAnExec) {
                now.handler
            } else {
                SigAction::DEFAULT
            };
            SigAction {
                handler,
                ..if wrong!(FlagsSurviveAnExec) {
                    now
                } else {
                    SigAction::NONE
                }
            }
        };
        self.actions.with(at, |all, _| {
            all.0.iter_mut().for_each(|one| *one = next(*one))
        })
    }
}
impl<S: Sys> Actions<S> {
    fn none(at: &mut At<'_, Top>) -> Result<Self, NoMemory> {
        let mut all = Array::new();
        all.reserve(at, Signal::all().count())?;
        for _ in Signal::all() {
            must(all.push(SigAction::NONE).ok(), "there is room for all")
        }
        Ok(Actions(all))
    }
    fn of(&mut self, signal: Signal) -> &mut SigAction {
        let place = usize::from(signal.get()).checked_sub(1);
        let there = place.and_then(|place| self.0.get_mut(place));
        must(there, "every signal has an action")
    }
}

/// What a thread has said about its signals. Slice 4: a new thread begins with a copy too, but without the other stack, unless
/// it was made as `vfork` does it: sigaltstack(2).
pub(crate) struct OfThread<S: Sys> {
    said: Locked<Said, SignalsL, S>,
}
#[derive(Clone, Copy)]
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
    /// For the next program. The other stack was in the memory of the old one, so it goes: sigaltstack(2). One flag stays, see
    /// [`SigStack::disabled`]. Whatever is held back stays so: execve(2).
    pub(crate) fn begin_again(&self, at: &mut At<'_, Top>) {
        self.said.with(at, |said, _| {
            if !wrong!(TheOtherStackStays) {
                said.stack = if wrong!(AnExecForgetsAFlag) {
                    SigStack::NONE
                } else {
                    said.stack.disabled()
                }
            }
            if wrong!(AnExecHoldsNothingBack) {
                said.held_back = SignalSet::EMPTY
            }
        })
    }
    /// For the first thread of a child: fork(2), sigaltstack(2). Slice 5: no signal that waits for this one comes with it.
    pub(crate) fn copy(&self, at: &mut At<'_, Top>) -> Self {
        if wrong!(AChildHoldsNothingBack) {
            return OfThread::default();
        }
        let said = Locked::new(self.said.with(at, |said, _| *said));
        OfThread { said }
    }
}

/// Would `signal` start a handler of the program now? One that the thread holds back doesn't.
pub(crate) fn has_handler<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, signal: Signal) -> bool {
    let is_held_back = (me.signal.said).with(&mut cx.at, |said, _| said.held_back.has(signal));
    let actions = &me.process.signal.actions;
    let action = actions.with(&mut cx.at, |all, _| *all.of(signal));
    !is_held_back && ![SigAction::DEFAULT, SigAction::IGNORE].contains(&action.handler)
}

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
///
/// For SIGCHLD only the default is written. A child that ends sends that signal, and here nobody hears it before 2.7. Whoever
/// ignores it has no children to wait for once they have ended, and here each stays until 2.6: wait(2).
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
    let isnt_the_default = |new: SigAction| {
        new.handler != SigAction::DEFAULT || new.flags.has(SigActionFlag::NOCLDWAIT)
    };
    if signal == Signal::SIGCHLD && new.is_some_and(isnt_the_default) && !wrong!(ChildrenEndUnheard)
    {
        return Err(Early::Unwritten);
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
