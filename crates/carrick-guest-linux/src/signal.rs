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
};
use carrick_arch::Arch;
use carrick_kernel::{Cx, Kill, Process, Thread};
use carrick_linux_abi::{
    Does, Errno, MaskChange, Pid, SigAction, SigActionFlag, SigStack, Signal, SignalSet, Status,
    Tid, Whom,
};
use carrick_mem::{Array, NoMemory, Sys};
use carrick_sync::{Alert, Alerts, At, Ended, FamilyL, Law, Level, Locked, SignalsL, Top, Until};
use carrick_wire::{Count, check, must, stop, wrong};
use core::mem;

/// All that signals are to one process. Its family has it, because whoever sends one finds it there.
///
/// Everything is under one lock. Whether a signal waits, does nothing or ends the process depends on all of it at once.
pub(crate) struct OfProcess<S: Sys> {
    all: Locked<Signals<S>, SignalsL, S>,
}
/// Until slice 4 a process has one thread, so what is a thread's is in here once.
struct Signals<S: Sys> {
    actions: Actions<S>,
    /// It's process 1 of its container. No signal from in there does anything to that one unless it has a handler for it, not even
    /// SIGKILL: pid_namespaces(7).
    is_first: bool,
    /// What the thread holds back.
    held_back: SignalSet,
    /// What waits for the thread, and nobody else can take it.
    for_thread: SignalSet,
    /// What waits for any thread of the process.
    for_process: SignalSet,
}
impl<S: Sys> Law for Signals<S> {
    /// Nobody waits for it: the thread hears of a signal by an [alert](SIGNAL).
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// What a process wants done with each signal, in the order of their numbers. All its threads have the same.
///
/// They are 2 KiB, so they aren't in the process itself, which goes over the kernel's stack once.
struct Actions<S: Sys>(Array<SigAction, S>);
impl<S: Sys> Actions<S> {
    fn new(at: &mut At<'_, Top>) -> Result<Self, NoMemory> {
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
/// The only thing that anybody tells a Linux thread: a signal waits that it should take. It is told only of one that does
/// something. So a wait that ends with it doesn't go on.
pub(crate) const SIGNAL: Alert = Alert::new(1);

/// How every wait of a Linux call goes: until what it waits for is there, or a signal comes.
pub(crate) fn until_a_signal() -> Until {
    let mut until = Until::default();
    if !wrong!(AWaitThatHearsNothing) {
        until.accept = Alerts::NONE.with(SIGNAL)
    }
    until
}

/// To whom a signal goes. A thread's own come before its process's: #4698, fact 7.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum To {
    Process,
    Thread,
}
/// What becomes of a signal at the moment when it's sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Now {
    /// It waits, or nobody will ever hear of it.
    Nothing,
    /// The process ends of it, whatever comes later.
    Ends(Signal),
    /// It waits, and the thread has to take it.
    TakeIt,
    /// It would stop the process, and nobody has written that.
    Stops,
}
impl<S: Sys> Signals<S> {
    fn new(at: &mut At<'_, Top>, is_first: bool) -> Result<Self, NoMemory> {
        Ok(Signals {
            actions: Actions::new(at)?,
            is_first,
            held_back: SignalSet::EMPTY,
            for_thread: SignalSet::EMPTY,
            for_process: SignalSet::EMPTY,
        })
    }
    /// What it does to this process once nothing holds it back. A handler doesn't run before slice 5. So the signal does what it
    /// would do without one, and counts as something that nobody has written.
    fn does(&mut self, signal: Signal) -> Does {
        let handler = self.actions.of(signal).handler;
        if handler == SigAction::IGNORE {
            return Does::Nothing;
        }
        if handler != SigAction::DEFAULT {
            S::count(Count::UnknownCall)
        }
        if self.is_first && !wrong!(ProcessOneDies) {
            return Does::Nothing;
        }
        signal.does()
    }
    /// A program in the same container sends it. Whether it's held back comes before whether it does anything: an ignored one
    /// waits too, because by the time it is let through, the process may want something else.
    fn gets(&mut self, signal: Signal, to: To) -> Now {
        self.takes_back(signal);
        let now = if self.held_back.has(signal) && !wrong!(IgnoredBeforeHeldBack) {
            Now::Nothing
        } else {
            match self.does(signal) {
                Does::Nothing => return Now::Nothing,
                Does::Ends => return Now::Ends(signal),
                Does::EndsWithACore => Now::TakeIt,
                Does::Stops => return Now::Stops,
            }
        };
        let waiting = match to {
            To::Process => &mut self.for_process,
            To::Thread => &mut self.for_thread,
        };
        *waiting = waiting.with(signal.into());
        now
    }
    /// SIGCONT and the signals that stop a process take each other back, whether the new one then waits, does nothing or neither.
    /// Real Linux 6.12 does so for `kill` and for `tkill`.
    fn takes_back(&mut self, signal: Signal) {
        let gone = match signal {
            Signal::SIGCONT => SignalSet::that_stop(),
            _ if wrong!(AStopKeepsTheContinue) => return,
            _ if signal.does() == Does::Stops => Signal::SIGCONT.into(),
            _ => return,
        };
        self.for_thread = self.for_thread.without(gone);
        self.for_process = self.for_process.without(gone)
    }
    /// If SIGCHLD is ignored, nobody sends it at all: then it doesn't wait either, not even if it's held back (#4694, fact 14).
    fn child_has_ended(&mut self) {
        if self.actions.of(Signal::SIGCHLD).handler == SigAction::IGNORE
            && !wrong!(IgnoredSigchldWaits)
        {
            return;
        }
        let now = self.gets(Signal::SIGCHLD, To::Process);
        check(now == Now::Nothing, "SIGCHLD does something")
    }
    /// What the thread holds back from now on. What it no longer does, it takes before it goes on.
    fn changes_mask(&mut self, how: MaskChange, these: SignalSet) -> Now {
        self.held_back = how.of(self.held_back, these);
        if self.has_any() && !wrong!(UnblockDoesntLook) {
            Now::TakeIt
        } else {
            Now::Nothing
        }
    }
    /// The next one that ends the process. Whatever would come before it and does nothing is gone.
    fn takes(&mut self) -> Option<Signal> {
        loop {
            let own = self.for_thread.without(self.held_back);
            let shared = self.for_process.without(self.held_back);
            let last = wrong!(ProcessBeforeThread) && !shared.is_empty();
            let waits = if own.is_empty() || last {
                &mut self.for_process
            } else {
                &mut self.for_thread
            };
            let all = waits.without(self.held_back);
            let mistakes = if wrong!(TheLowestIsAlwaysFirst) {
                SignalSet::EMPTY
            } else {
                all.and(SignalSet::of_mistakes())
            };
            let next = mistakes.lowest().or_else(|| all.lowest())?;
            *waits = waits.without(next.into());
            match self.does(next) {
                Does::Nothing => {}
                Does::Ends | Does::EndsWithACore => return Some(next),
                Does::Stops => S::count(Count::UnknownCall),
            }
        }
    }
    /// Whether the thread has any to take.
    fn has_any(&self) -> bool {
        let all = self.for_thread.with(self.for_process);
        !all.without(self.held_back).is_empty()
    }
    /// sigpending(2)
    fn waiting(&self) -> SignalSet {
        self.for_thread.with(self.for_process).and(self.held_back)
    }
    /// If the signal does nothing from now on, one that waits is gone, also one that is held back: sigaction(2), "POSIX.1-2001
    /// specifies", and #4698, fact 5.
    fn wants(&mut self, signal: Signal, new: SigAction) -> SigAction {
        let old = mem::replace(self.actions.of(signal), new);
        let nothing = match new.handler {
            SigAction::IGNORE => true,
            SigAction::DEFAULT => signal.does() == Does::Nothing,
            _ => false,
        };
        if nothing && !wrong!(AnIgnoredOneStillWaits) {
            self.for_thread = self.for_thread.without(signal.into());
            self.for_process = self.for_process.without(signal.into())
        }
        old
    }
}
impl<S: Sys> OfProcess<S> {
    pub(crate) fn new(at: &mut At<'_, Top>, is_first: bool) -> Result<Self, NoMemory> {
        let all = Locked::new(Signals::new(at, is_first)?);
        Ok(OfProcess { all })
    }
    /// For a child, before its fork is committed: fork(2). It wants the same and holds back the same, and nothing waits for it.
    /// Only this process's own threads change any of that, and it has one.
    pub(crate) fn copy(&self, at: &mut At<'_, Top>) -> Result<Self, NoMemory> {
        let mut copy = Signals::new(at, false)?;
        self.all.with(at, |all, _| {
            for signal in Signal::all() {
                if !wrong!(AChildIgnoresNothing) {
                    *copy.actions.of(signal) = *all.actions.of(signal)
                }
            }
            copy.held_back = all.held_back;
            if wrong!(ChildInheritsWhatWaits) {
                copy.for_process = all.for_process
            }
        });
        let all = Locked::new(copy);
        Ok(OfProcess { all })
    }
    /// Its child sends it SIGCHLD. By default that does nothing, and so it disturbs nobody.
    pub(crate) fn child_has_ended(&self, at: &mut At<'_, FamilyL>) {
        self.all.with(at, |all, _| all.child_has_ended())
    }
    /// The process wants this done with the signal from now on. Gives back what it wanted before.
    pub(crate) fn wants(&self, at: &mut At<'_, Top>, signal: Signal, new: SigAction) -> SigAction {
        self.all.with(at, |all, _| all.wants(signal, new))
    }
    /// What a child leaves behind that ends now and sends SIGCHLD. It counts when the child ends, and never before or after (#4694,
    /// fact 6).
    pub(crate) fn what_remains<H: Level>(&self, at: &mut At<'_, H>) -> Remains {
        let action = self.all.with(at, |all, _| *all.actions.of(Signal::SIGCHLD));
        if action.handler == SigAction::IGNORE || action.flags.has(SigActionFlag::NOCLDWAIT) {
            Remains::Nothing
        } else {
            Remains::Status
        }
    }
    /// Whether the thread has any to take before it goes on.
    pub(crate) fn has_any<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.all.with(at, |all, _| all.has_any())
    }
    /// One of its container's programs sends it a signal, or it does so itself. These are its process and the thread.
    fn gets<H: Level>(
        &self,
        at: &mut At<'_, H>,
        (process, thread): (&Process<S>, &Thread<S>),
        signal: Signal,
        to: To,
    ) -> Result<(), Unwritten> {
        self.all.with(at, |all, at| {
            match all.gets(signal, to) {
                Now::Nothing => {}
                // It counts from now on. Whatever comes later finds that the process has ended: #4698, fact 1.
                Now::Ends(_) if wrong!(EverySignalIsSigkill) => process.end(at, Kill::Asked),
                Now::Ends(signal) => process.end_as(at, Status::Signalled(signal).into()),
                Now::TakeIt => thread.post(at, SIGNAL),
                Now::Stops => return Err(Unwritten),
            }
            Ok(())
        })
    }
}
/// The signal would stop the process.
pub(crate) struct Unwritten;
impl From<Unwritten> for Early {
    fn from(_: Unwritten) -> Self {
        Early::Unwritten
    }
}
/// The thread takes the signals that wait for it. If one of them ends the process, no more are taken.
pub(crate) fn look<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) {
    let next = me.signals().all.with(&mut cx.at, |all, _| all.takes());
    if let Some(signal) = next {
        cx.end_process(Status::Signalled(signal).into())
    }
}
/// A call can't go on because of a signal. Whoever tells the thread of one does so only if it ends the process.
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
/// The program has made a mistake, and the CPU says so. Its signal ends the process, whether that ignores it, holds it back or is
/// process 1 (#4698, fact 19). A handler would run instead if nothing held the signal back, and nobody has written that.
pub(crate) fn by_mistake<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, signal: Signal) {
    let has_a_handler = me.signals().all.with(&mut cx.at, |all, _| {
        let handler = all.actions.of(signal).handler;
        !all.held_back.has(signal) && handler != SigAction::DEFAULT && handler != SigAction::IGNORE
    });
    if has_a_handler {
        S::count(Count::UnknownCall)
    }
    cx.end_process(Status::Signalled(signal).into())
}
/// What a write answers when nobody can read what it writes any more: pipe(7). The thread gets SIGPIPE, and if it lives on, EPIPE.
pub(crate) fn nobody_reads<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Early {
    if !wrong!(NobodyHearsOfABrokenPipe) {
        let it = (&**cx.process(), &**cx.thread());
        let sent = me
            .signals()
            .gets(&mut cx.at, it, Signal::SIGPIPE, To::Thread);
        must(sent.ok(), "SIGPIPE stops nobody")
    }
    Errno::EPIPE.into()
}

/// What a thread has said that nobody else ever asks for. A child begins with a copy, and so does a thread that has a stack of its
/// own, but without the other stack: sigaltstack(2).
pub(crate) struct OfThread<S: Sys> {
    said: Locked<Said, SignalsL, S>,
}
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
    /// For the only thread of a child: fork(2).
    pub(crate) fn copy(&self, at: &mut At<'_, Top>) -> Self {
        let stack = self.said.with(at, |said, _| said.stack);
        let said = Locked::new(Said { stack });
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
    send(cx, me, whom, args.signal.read(), To::Process)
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
        None => (me.signals().all).with(&mut cx.at, |all, _| *all.actions.of(signal)),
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
    let old = me.signals().all.with(&mut cx.at, |all, at| {
        let old = all.held_back;
        if let Some((how, these)) = change
            && all.changes_mask(how, these) == Now::TakeIt
        {
            thread.post(at, SIGNAL)
        }
        old
    });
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
        Fits::Shorter => return Err(Early::Unwritten),
        Fits::Longer => return Err(Errno::EINVAL.into()),
    }
    let waiting = me.signals().all.with(&mut cx.at, |all, _| all.waiting());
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

#[cfg(test)]
mod tests;
