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
use carrick_kernel::{Cx, Forked, Kill, Process, Thread};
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
    whose: Whose,
    /// What the thread holds back.
    held_back: SignalSet,
    /// What waits for the thread, and nobody else can take it.
    for_thread: SignalSet,
    /// What waits for any thread of the process.
    for_process: SignalSet,
    sent_to_many: SentToMany,
}
/// How many signals have come to a process that were sent to many and that it has to take. A fork compares: if one has come since
/// it began, it was sent to a group that the child isn't in yet, and the child would never hear of it.
///
/// One that the process holds back or ignores doesn't count. It came before the child did, and nobody has to do anything first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SentToMany(u64);
/// Whose signals they are.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Whose {
    /// Process 1 of its container. No signal from in there does anything to that one unless it has a handler for it, not even
    /// SIGKILL: pid_namespaces(7).
    First,
    Another,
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
    /// To everybody in a group or in the container, and this process is one of them.
    Many,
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
impl Now {
    /// In the hold in which the signal was sent.
    fn happens_to<S: Sys>(
        self,
        at: &mut At<'_, SignalsL>,
        (process, thread): (&Process<S>, &Thread<S>),
    ) -> Result<(), Unwritten> {
        match self {
            Now::Nothing => {}
            // It counts from now on. Whatever comes later finds that the process has ended: #4698, fact 1.
            Now::Ends(_) if wrong!(EverySignalIsSigkill) => process.end(at, Kill::Asked),
            Now::Ends(signal) => process.end_as(at, Status::Signalled(signal).into()),
            Now::TakeIt => thread.post(at, SIGNAL),
            Now::Stops => return Err(Unwritten),
        }
        Ok(())
    }
}
impl<S: Sys> Signals<S> {
    fn new(at: &mut At<'_, Top>, whose: Whose) -> Result<Self, NoMemory> {
        Ok(Signals {
            actions: Actions::new(at)?,
            whose,
            held_back: SignalSet::EMPTY,
            for_thread: SignalSet::EMPTY,
            for_process: SignalSet::EMPTY,
            sent_to_many: SentToMany(0),
        })
    }
    /// What it does to this process once nothing holds it back. A handler doesn't run before slice 5. So the signal does what it
    /// would do without one, and whoever goes by that says so: [`a_handler_would_run`](Signals::a_handler_would_run).
    fn does(&mut self, signal: Signal) -> Does {
        if self.actions.of(signal).handler == SigAction::IGNORE {
            return Does::Nothing;
        }
        if self.whose == Whose::First && !wrong!(ProcessOneDies) {
            return Does::Nothing;
        }
        signal.does()
    }
    /// The process has just got the signal, and nothing holds it back. If the program has a handler, that would run now, and nobody
    /// has written it. So that counts, once for each signal.
    fn a_handler_would_run(&mut self, signal: Signal) {
        let its = wrong!(OnlySigchldsHandlerCounts) && signal != Signal::SIGCHLD;
        if self.has_handler(signal) && !its {
            S::count(Count::UnknownCall)
        }
    }
    /// A program in the same container sends it. Whether it's held back comes before whether it does anything: an ignored one
    /// waits too, because by the time it is let through, the process may want something else.
    fn gets(&mut self, signal: Signal, to: To) -> Now {
        self.takes_back(signal);
        let now = if self.held_back.has(signal) && !wrong!(IgnoredBeforeHeldBack) {
            Now::Nothing
        } else {
            let now = match self.does(signal) {
                Does::Nothing => Now::Nothing,
                Does::Ends => Now::Ends(signal),
                Does::EndsWithACore => Now::TakeIt,
                Does::Stops if wrong!(AStopDoesNothing) => Now::Nothing,
                Does::Stops => Now::Stops,
            };
            // The others count when the thread takes them, or as a stop.
            if matches!(now, Now::Nothing | Now::Ends(_)) || wrong!(AHandlerCountsTwice) {
                self.a_handler_would_run(signal)
            }
            if now != Now::TakeIt {
                return now;
            }
            if to == To::Many || wrong!(ATimerStopsAFork) {
                let so_many = self.sent_to_many.0.checked_add(1);
                self.sent_to_many.0 = must(so_many, "nobody sends 2^64 signals")
            }
            now
        };
        let waiting = match to {
            To::Process | To::Many => &mut self.for_process,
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
    /// A handler for it counts as unwritten when it would run, and that is only once nothing holds it back.
    fn child_has_ended(&mut self) -> Now {
        if wrong!(ChildrenEndUnheard) {
            return Now::Nothing;
        }
        if self.actions.of(Signal::SIGCHLD).handler == SigAction::IGNORE
            && !wrong!(IgnoredSigchldWaits)
        {
            return Now::Nothing;
        }
        self.gets(Signal::SIGCHLD, To::Process)
    }
    /// What a child leaves behind that ends now and sends SIGCHLD.
    fn what_remains(&mut self) -> Remains {
        let action = self.actions.of(Signal::SIGCHLD);
        if action.handler == SigAction::IGNORE || action.flags.has(SigActionFlag::NOCLDWAIT) {
            Remains::Nothing
        } else {
            Remains::Status
        }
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
            let does = self.does(next);
            if does == Does::Stops {
                if !wrong!(AStopThatWaitedIsForgotten) {
                    S::count(Count::UnknownCall)
                }
                continue;
            }
            self.a_handler_would_run(next);
            if does != Does::Nothing {
                return Some(next);
            }
        }
    }
    /// Would the signal start a handler of the program now? One that the thread holds back doesn't.
    fn has_handler(&mut self, signal: Signal) -> bool {
        let handler = self.actions.of(signal).handler;
        !self.held_back.has(signal) && ![SigAction::DEFAULT, SigAction::IGNORE].contains(&handler)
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
    pub(crate) fn new(at: &mut At<'_, Top>, whose: Whose) -> Result<Self, NoMemory> {
        let all = Locked::new(Signals::new(at, whose)?);
        Ok(OfProcess { all })
    }
    /// For the next program, which hasn't got the old one's handlers: execve(2). What is ignored stays so, but without its
    /// flags and its mask. No man page says that, but real Linux does it. What is held back stays so, and what waits goes on
    /// waiting.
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
        self.all.with(at, |all, _| {
            for signal in Signal::all() {
                let action = all.actions.of(signal);
                *action = next(*action)
            }
            if wrong!(AnExecHoldsNothingBack) {
                all.held_back = SignalSet::EMPTY
            }
            if wrong!(AnExecForgetsWhatWaits) {
                all.for_process = SignalSet::EMPTY
            }
            if wrong!(AnExecForgetsWhatWaitsForItsThread) {
                all.for_thread = SignalSet::EMPTY
            }
        })
    }
    /// For a child, as its fork begins: fork(2). It wants the same and holds back the same, and nothing waits for it. Only this
    /// process's own threads change any of that, and it has one.
    ///
    /// With it comes what the fork compares [when it's done](Self::sent_to_many). `None` if the process has a signal to take first:
    /// that one came before the fork, and it may have been sent to many.
    pub(crate) fn copy(
        &self,
        at: &mut At<'_, Top>,
    ) -> Result<Option<(Self, SentToMany)>, NoMemory> {
        let mut copy = Signals::new(at, Whose::Another)?;
        let since = self.all.with(at, |all, _| {
            if all.has_any() && !wrong!(AForkForgetsWhatWaits) {
                return None;
            }
            for signal in Signal::all() {
                if wrong!(AChildForgetsTheActions) {
                    continue;
                }
                if signal.get() >= 32 && wrong!(AChildForgetsTheLateActions) {
                    continue;
                }
                *copy.actions.of(signal) = *all.actions.of(signal)
            }
            if !wrong!(AChildHoldsNothingBack) {
                copy.held_back = all.held_back
            }
            if wrong!(ChildInheritsWhatWaits) {
                copy.for_process = all.for_process
            }
            Some(all.sent_to_many)
        });
        let all = Locked::new(copy);
        Ok(since.map(|since| (OfProcess { all }, since)))
    }
    /// A child of its has ended, or comes to it and had ended before. Everything that the process can learn of that is one step, in
    /// one hold of this lock: `enters`, which puts the child among its children, or doesn't if nothing remains, and what is `sent`. That
    /// is SIGCHLD, or what this process has asked for with `clone`, or both if orphans come with it. So whoever finds the signal finds
    /// the child too (#4694, fact 12).
    ///
    /// The child comes first. Slice 5: a handler for the signal ends a wait, and whoever waits for this child gets it all the same.
    ///
    /// By default SIGCHLD does nothing, and so it disturbs nobody. Any other signal does what it would do if `kill` had sent it, and
    /// most of them end the process (Linux 6.12, x86-64). What remains counts at this moment, and never before or after (#4694,
    /// fact 6).
    ///
    /// `runs` is what the process runs on.
    pub(crate) fn hears_of_a_child<T>(
        &self,
        at: &mut At<'_, FamilyL>,
        runs: Option<&Forked<S>>,
        sent: SignalSet,
        enters: impl FnOnce(&mut At<'_, SignalsL>, Remains) -> T,
    ) -> T {
        self.all.with(at, |all, at| {
            let remains = all.what_remains();
            let mut tells = |at: &mut At<'_, SignalsL>| {
                let mut rest = sent;
                while let Some(signal) = rest.lowest() {
                    rest = rest.without(signal.into());
                    let now = match signal {
                        Signal::SIGCHLD => all.child_has_ended(),
                        _ if wrong!(AnotherLastSignalIsUnheard) => Now::Nothing,
                        _ => all.gets(signal, To::Process),
                    };
                    if now == Now::Nothing {
                        continue;
                    }
                    let its = must(runs, "whoever has children runs");
                    if now.happens_to(at, (&its.process, &its.thread)).is_err() {
                        S::count(Count::UnknownCall)
                    }
                }
            };
            if wrong!(TheSignalComesFirst) {
                tells(at);
                return enters(at, remains);
            }
            let entered = enters(at, remains);
            tells(at);
            entered
        })
    }
    /// What would remain of a child that ended now and sent SIGCHLD.
    pub(crate) fn what_remains(&self, at: &mut At<'_, FamilyL>) -> Remains {
        self.all.with(at, |all, _| all.what_remains())
    }
    /// The process wants this done with the signal from now on. Gives back what it wanted before.
    pub(crate) fn wants(&self, at: &mut At<'_, Top>, signal: Signal, new: SigAction) -> SigAction {
        self.all.with(at, |all, _| all.wants(signal, new))
    }
    pub(crate) fn sent_to_many<H: Level>(&self, at: &mut At<'_, H>) -> SentToMany {
        self.all.with(at, |all, _| all.sent_to_many)
    }
    /// One of its container's programs sends it a signal, or it does so itself. These are its process and the thread.
    fn gets<H: Level>(
        &self,
        at: &mut At<'_, H>,
        its: (&Process<S>, &Thread<S>),
        signal: Signal,
        to: To,
    ) -> Result<(), Unwritten> {
        self.all
            .with(at, |all, at| all.gets(signal, to).happens_to(at, its))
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
        ends_of(cx, me, signal)
    }
}
/// The signal ends the process here and now. Linux also writes what the program had in its memory into a file, if it's such a
/// signal and `RLIMIT_CORE` lets it, and then the parent hears of that too: core(5). Nobody has written that.
fn ends_of<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, signal: Signal) {
    let may = me.about().may_leave_a_core(&mut cx.at);
    if signal.does() == Does::EndsWithACore && may && !wrong!(NoCoreAndNobodyHears) {
        S::count(Count::UnknownCall)
    }
    cx.end_process(Status::Signalled(signal).into())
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
/// The program has made a mistake, and the CPU says so. The signal ends it: signal(7). It doesn't help to ignore one that comes
/// from a fault, to hold it back, or to be process 1 (#4698, fact 19). If the program has a handler, Linux runs that, and nobody
/// has written it before slice 5. So the program ends all the same, and it's counted.
pub(crate) fn by_mistake<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, signal: Signal) {
    let has_handler = me
        .signals()
        .all
        .with(&mut cx.at, |all, _| all.has_handler(signal));
    if has_handler && !wrong!(AHandlerIsForgotten) {
        S::count(Count::UnknownCall)
    }
    ends_of(cx, me, signal)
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
    /// For the next program. The other stack was in the memory of the old one, so it goes: sigaltstack(2).
    pub(crate) fn begin_again(&self, at: &mut At<'_, Top>) {
        self.said.with(at, |said, _| {
            if !wrong!(TheOtherStackStays) {
                said.stack = SigStack::NONE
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
        Fits::Shorter if wrong!(AShortSetIsWhole) => {}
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
