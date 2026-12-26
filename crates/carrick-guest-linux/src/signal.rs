//! Signals: who gets one, and what a program wants done with it.
//!
//! A program can say what it wants, and hear what it has said. Nobody can handle a signal before slice 5: here it can only end a
//! process, wait, or do nothing.
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    CpuOf, Fits, LengthOf, LinuxRegs, Place, PlaceOrNull, RoomFor, arguments,
    family::{Found, Remains, process_of},
    linux::{Early, LinuxThread},
    tests_beside,
};
use carrick_arch::Arch;
use carrick_kernel::{Cx, Process, Thread};
use carrick_linux_abi::{
    Does, Errno, MaskChange, Pid, SigAction, SigStack, Signal, SignalSet, Status, Tid, Whom,
};
use carrick_mem::Sys;
use carrick_sync::{
    Alerts, At, Current, Ended, Law, Level, Locked, MayWaitForever, SignalsL, Top, Until,
};
use carrick_wire::{Count, check, must, stop, wrong};
use state::{Unwritten, misses_a_handler};

mod state;
pub(crate) use state::{OfProcess, SentToMany, To, Whose, until_a_signal};

impl From<Unwritten> for Early {
    fn from(_: Unwritten) -> Self {
        Early::Unwritten
    }
}
/// The thread takes the signals that wait for it. If one of them ends the process, it has done so after this, and no more are taken.
pub(crate) fn look<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) {
    let process = cx.process();
    if let Some(signal) = me.signals().takes(&mut cx.at, process) {
        leaves_no_core(&mut cx.at, me, signal)
    }
}
/// The signal ends the process. Linux also writes what the program had in its memory into a file, if it's such a signal and
/// `RLIMIT_CORE` lets it, and then the parent hears of that too: core(5). Nobody has written that.
fn leaves_no_core<S: Sys, H: Level>(at: &mut At<'_, H>, me: &LinuxThread<S>, signal: Signal) {
    let may = me.about().may_leave_a_core(at);
    if signal.does() == Does::EndsWithACore && may && !wrong!(NoCoreAndNobodyHears) {
        S::count(Count::UnknownCall)
    }
}
/// Proof that a wait is driven by [`wait_until_fatal`], so a fatal signal ends it and a signal
/// with a handler leaves the wait running. Has no [`Default`] and a private inner [`Until`],
/// making `Until::default()` impossible wherever this is asked for.
#[derive(Clone, Copy)]
pub(crate) struct Fatal(Until);
impl Fatal {
    pub(crate) fn until(self) -> Until {
        self.0
    }
}
/// What [`wait_until_fatal`] needs from the calling thread, at any lock level below `SignalsL`.
pub(crate) trait AtWait<S: Sys> {
    type Level: MayWaitForever;
    fn with_wait<R>(
        &mut self,
        f: impl FnOnce(&mut At<'_, Self::Level>, &Current<'_, S>, &Process<S>, &Thread<S>) -> R,
    ) -> R;
}
impl<S: Sys> AtWait<S> for Cx<'_, S> {
    type Level = Top;
    fn with_wait<R>(
        &mut self,
        f: impl FnOnce(&mut At<'_, Top>, &Current<'_, S>, &Process<S>, &Thread<S>) -> R,
    ) -> R {
        let (process, thread) = (self.process(), self.thread());
        f(&mut self.at, &self.me, process, thread)
    }
}
impl<H: MayWaitForever, S: Sys> AtWait<S>
    for (&mut At<'_, H>, &Current<'_, S>, &Process<S>, &Thread<S>)
{
    type Level = H;
    fn with_wait<R>(
        &mut self,
        f: impl FnOnce(&mut At<'_, H>, &Current<'_, S>, &Process<S>, &Thread<S>) -> R,
    ) -> R {
        f(self.0, self.1, self.2, self.3)
    }
}
/// Waits for a short kernel turn (such as a folder's position lock) or a file operation that only
/// a signal ending the process may cut short. A caught signal is left pending for the way out, and
/// the wait resumes.
pub(crate) fn wait_until_fatal<S: Sys, W: AtWait<S>, T>(
    at: &mut W,
    me: &LinuxThread<S>,
    mut once: impl FnMut(&mut W, Fatal) -> Result<T, Ended>,
) -> Result<T, Early> {
    let mut saw_attention = false;
    let done = loop {
        match once(at, Fatal(until_a_signal())) {
            Ok(got) => break Ok(got),
            Err(Ended::Killed(why)) => break Err(why.into()),
            Err(Ended::TimedOut) => stop("a turn wait has no time limit"),
            Err(Ended::Attention(_)) => {
                // Clear before inspecting so the next wait sleeps if only a caught signal waits,
                // while any subsequent fatal signal posts a fresh alert.
                let fatal = at.with_wait(|tok, current, process, _| {
                    current.word().take_attention();
                    let signal = me.signals().takes_fatal(tok, process)?;
                    leaves_no_core(tok, me, signal);
                    Some(signal)
                });
                if fatal.is_some() {
                    break Err(Early::Dying);
                }
                saw_attention = true;
            }
        }
    };
    if saw_attention && done.is_ok() {
        at.with_wait(|tok, _, _, thread| me.signals().repost_if_any(tok, thread));
    }
    done
}
/// A call can't go on because of a signal. Whoever tells the thread of one does so only if it ends the process. Slice 4: if another
/// thread has taken it by now, the process has ended by now too.
pub(crate) fn ends_it<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Early {
    look(cx, me);
    let ends = cx.me.word().alive().is_err();
    check(ends, "a signal has ended a call, and the program goes on");
    Early::Dying
}
/// What a call does whose wait has ended without a result.
pub(crate) fn ended<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, why: Ended) -> Early {
    match why {
        Ended::Killed(_) => Early::Dying,
        // Until handlers run, whatever disturbs a wait ends the process. So nobody reads an answer.
        Ended::Attention(_) => ends_it(cx, me),
        Ended::TimedOut => stop("no call has a time limit yet"),
    }
}

/// A call that may go on for long and doesn't wait gives way here, and hears what would end a wait.
pub(crate) fn breathe<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<(), Early> {
    cx.breathe()?;
    if !wrong!(LongCallIsDeafToSignals) && cx.me.word().take_attention() != Alerts::NONE {
        look(cx, me);
        cx.me.word().alive()?
    }
    Ok(())
}
/// The program has made a mistake, and the CPU says so. The signal ends it: signal(7). It doesn't help to ignore one that comes
/// from a fault, to hold it back, or to be process 1 (#4698, fact 19). If the program has a handler, Linux runs that, and nobody
/// has written it before slice 5. So the program ends all the same, and it's counted.
pub(crate) fn by_mistake<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, signal: Signal) {
    if me.signals().has_handler(&mut cx.at, signal) && !wrong!(AHandlerIsForgotten) {
        misses_a_handler::<S>()
    }
    leaves_no_core(&mut cx.at, me, signal);
    cx.end_process(Status::Signalled(signal).into())
}
/// Whoever writes, for the moment when nobody reads any more.
pub(crate) struct Writer<'a, S: Sys> {
    signals: &'a OfProcess<S>,
    its: (&'a Process<S>, &'a Thread<S>),
}
impl<'a, S: Sys> Writer<'a, S> {
    pub(crate) fn new(cx: &Cx<'a, S>, me: &'a LinuxThread<S>) -> Self {
        Writer {
            signals: me.signals(),
            its: (cx.process(), cx.thread()),
        }
    }
    /// The thread gets SIGPIPE, and if it lives on, its call answers EPIPE: pipe(7). It gets the signal too if the answer is how
    /// much went in before.
    pub(crate) fn finds_nobody<H: Level>(&self, at: &mut At<'_, H>) -> Errno {
        if !wrong!(NobodyHearsOfABrokenPipe) {
            let sent = (self.signals).gets(at, self.its, Signal::SIGPIPE, To::Thread);
            must(sent.ok(), "SIGPIPE stops nobody")
        }
        Errno::EPIPE
    }
}

/// What a thread has said that nobody else ever asks for. Slice 4: a new thread begins with a copy too, but without the other
/// stack, unless it was made as `vfork` does it: sigaltstack(2).
pub(crate) struct OfThread<S: Sys> {
    said: Locked<Said, SignalsL, S>,
}
#[derive(Clone, Copy)]
struct Said {
    /// Another stack for its handlers.
    stack: SigStack,
}
impl Law for Said {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Default for OfThread<S> {
    fn default() -> Self {
        let stack = SigStack::NONE;
        let said = Locked::new(Said { stack });
        OfThread { said }
    }
}
impl<S: Sys> OfThread<S> {
    /// For the next program. The other stack was in the memory of the old one, so it goes: sigaltstack(2). One flag stays, see
    /// [`SigStack::disabled`].
    pub(crate) fn begin_again(&self, at: &mut At<'_, Top>) {
        self.said.with(at, |said, _| {
            if !wrong!(TheOtherStackStays) {
                said.stack = if wrong!(AnExecForgetsAFlag) {
                    SigStack::NONE
                } else {
                    said.stack.disabled()
                }
            }
        })
    }
    /// For the first thread of a child: fork(2), sigaltstack(2).
    pub(crate) fn copy(&self, at: &mut At<'_, Top>) -> Self {
        if wrong!(AChildHasNoOtherStack) {
            return OfThread::default();
        }
        let said = Locked::new(self.said.with(at, |said, _| *said));
        OfThread { said }
    }
}

arguments! {
    pub(crate) struct KillArgs {
        whom: Whom | ESRCH,
        signal: Option<Signal> | EINVAL,
    }
}
/// kill(2). It answers before the other one has ended. But a program that ends itself never hears an answer.
pub(crate) fn kill<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: KillArgs,
) -> Result<(), Early> {
    let whom = args.whom.read()?;
    let to = match whom {
        Whom::One(_) => To::Process,
        Whom::OwnGroup | Whom::Group(_) if wrong!(AGroupIsOneProcess) => To::Process,
        Whom::OwnGroup | Whom::Everybody | Whom::Group(_) => To::Many,
    };
    send(cx, me, whom, args.signal.read(), to)
}
/// Nobody there (ESRCH) comes before a bad signal (EINVAL). Whoever has ended and hasn't been waited for is still there, and does
/// nothing with it.
fn send<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    whom: Whom,
    signal: Result<Option<Signal>, Errno>,
    to: To,
) -> Result<(), Early> {
    if wrong!(ABadSignalComesFirst) {
        signal?;
    }
    let mut sent = Ok(());
    let anybody = me
        .process
        .family
        .member
        .means(&mut cx.at, whom, |at, _, found| {
            if let (Ok(Some(signal)), Found::Lives { member, runs }) = (signal, found) {
                let its = must(runs, "somebody runs before the first process has a thread");
                let its = (&*its.process, &*its.thread);
                if let Err(why) = member.signals.gets(at, its, signal, to) {
                    sent = Err(why)
                }
            }
        });
    if !anybody {
        return Err(Errno::ESRCH.into());
    }
    signal?;
    Ok(sent?)
}
arguments! {
    pub(crate) struct TkillArgs {
        thread: Tid | EINVAL,
        signal: Option<Signal> | EINVAL,
    }
}
/// tkill(2). No such number is EINVAL. Then it goes like `kill`: nobody there (ESRCH) comes before a bad signal (EINVAL).
pub(crate) fn tkill<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: TkillArgs,
) -> Result<(), Early> {
    let thread = args.thread.read()?;
    let process = process_of(thread).ok_or(Errno::ESRCH)?;
    send(cx, me, Whom::One(process), args.signal.read(), To::Thread)
}
arguments! {
    pub(crate) struct TgkillArgs {
        /// By its first thread, whose number it has.
        process: Tid | EINVAL,
        thread: Tid | EINVAL,
        signal: Option<Signal> | EINVAL,
    }
}
/// tgkill(2). A thread of another process is nobody (ESRCH), and that also comes before a bad signal.
pub(crate) fn tgkill<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: TgkillArgs,
) -> Result<(), Early> {
    let (first, thread) = (args.process.read()?, args.thread.read()?);
    let is_its = |process: &Pid| Tid::first_of(*process) == first || wrong!(AnyProcessHasTheThread);
    let process = process_of(thread).filter(is_its);
    let process = process.ok_or(Errno::ESRCH)?;
    send(cx, me, Whom::One(process), args.signal.read(), To::Thread)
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
/// Every action is written, but no handler runs before slice 5. For SIGCHLD an action also says what remains of a child that ends:
/// [`Remains`].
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
    let old = match new {
        Some(new) => me.signals().wants(&mut cx.at, signal, new.kept()),
        None => me.signals().action(&mut cx.at, signal),
    };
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
    let thread = cx.thread();
    let old = (me.signals()).changes_mask(&mut cx.at, change, thread);
    if let Some(to) = args.old.read() {
        to.put(cx, old)?
    }
    Ok(())
}
arguments! {
    pub(crate) struct RtSigpendingArgs {
        to: Place<SignalSet>,
        len: RoomFor<SignalSet>,
    }
}
/// sigpending(2), with a second argument that only the kernel knows: how long the set is (EINVAL). Linux takes a shorter one too,
/// and then writes only so many bytes. No C library asks for that, and nobody has written it.
pub(crate) fn rt_sigpending<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: RtSigpendingArgs,
) -> Result<(), Early> {
    match args.len.read() {
        Fits::Whole => {}
        Fits::Shorter if wrong!(AShortSetIsWhole) => {}
        Fits::Shorter => return Err(Early::Unwritten),
        Fits::Longer => return Err(Errno::EINVAL.into()),
    }
    let waiting = me.signals().waiting(&mut cx.at);
    args.to.read().put(cx, waiting)?;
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
