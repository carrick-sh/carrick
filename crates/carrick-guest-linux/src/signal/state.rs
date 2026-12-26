//! What signals are to one process: what it wants done with each, what it holds back, and what waits.
//!
//! It knows nothing of registers, of calls or of a program's memory: `signal.rs` has those. So the loom model `families` in
//! `carrick-kernel` can run this very file beside Linux's own family, by its path. Whatever this takes from its own crate comes
//! through the first `use`, and the model has something there that goes by the same name.
use super::{Remains, tests_beside, wrong};
use carrick_kernel::{Forked, Kill, Process, Thread};
use carrick_linux_abi::{Does, MaskChange, SigAction, SigActionFlag, Signal, SignalSet, Status};
use carrick_mem::{Array, NoMemory, Sys};
use carrick_sync::{Alert, Alerts, At, FamilyL, Law, Level, Locked, SignalsL, Top, Until};
use carrick_wire::{Count, must};
use core::mem;

/// All that signals are to one process. Its family has it, because whoever sends one finds it there.
///
/// Everything is under one lock. Whether a signal waits, does nothing or ends the process depends on all of it at once.
pub(crate) struct OfProcess<S: Sys> {
    all: Locked<Signals<S>, SignalsL, S>,
}
/// A handler should run now. It has a count of its own, or nobody could tell it from a call that isn't written.
pub(super) fn misses_a_handler<S: Sys>() {
    let what = if wrong!(AMissedHandlerIsACall) {
        Count::UnknownCall
    } else {
        Count::HandlerMissed
    };
    S::count(what)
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
    /// The process has ended, and is leaving its family. Nothing that still comes does anything.
    is_over: bool,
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
/// A signal waits that the thread should take. It is told only of one that does something. So a wait that ends with this doesn't go
/// on. The only other thing that anybody tells a Linux thread is `BEGINS` in `family.rs`, and no wait ends with that.
const SIGNAL: Alert = Alert::new(1);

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
    /// The same if nobody has sent it, but a relative has ended. `runs` is what the process runs on.
    fn happens_in_the_family<S: Sys>(self, at: &mut At<'_, SignalsL>, runs: Option<&Forked<S>>) {
        if self == Now::Nothing {
            return;
        }
        let its = must(runs, "whoever has a relative runs");
        if self.happens_to(at, (&its.process, &its.thread)).is_err() {
            S::count(Count::UnknownCall)
        }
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
            is_over: false,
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
            misses_a_handler::<S>()
        }
    }
    /// A program in the same container sends it. Whether it's held back comes before whether it does anything: an ignored one
    /// waits too, because by the time it is let through, the process may want something else.
    fn gets(&mut self, signal: Signal, to: To) -> Now {
        if self.is_over && !wrong!(TheDeadStillHear) {
            return Now::Nothing;
        }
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
    fn is_caught(&mut self, signal: Signal) -> bool {
        let handler = self.actions.of(signal).handler;
        ![SigAction::DEFAULT, SigAction::IGNORE].contains(&handler)
    }
    /// Takes only a pending unblocked signal that ends the process, leaving caught signals pending.
    fn takes_fatal(&mut self) -> Option<Signal> {
        let held = self.held_back;
        for is_thread in [Queue::Thread, Queue::Process] {
            let mut candidates = match is_thread {
                Queue::Thread => self.for_thread.without(held),
                Queue::Process => self.for_process.without(held),
            };
            while let Some(sig) = candidates.lowest() {
                candidates = candidates.without(sig.into());
                if !self.is_caught(sig)
                    && matches!(self.does(sig), Does::Ends | Does::EndsWithACore)
                {
                    match is_thread {
                        Queue::Thread => self.for_thread = self.for_thread.without(sig.into()),
                        Queue::Process => self.for_process = self.for_process.without(sig.into()),
                    }
                    return Some(sig);
                }
            }
        }
        None
    }
    fn has_handler(&mut self, signal: Signal) -> bool {
        !self.held_back.has(signal) && self.is_caught(signal)
    }
    /// Whether the thread has any to take.
    fn has_any(&self) -> bool {
        let all = self.for_thread.with(self.for_process);
        !all.without(self.held_back).is_empty()
    }
    /// What is held back, and has come: sigpending(2).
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
    /// one hold of this lock: `enters`, which puts the child among its children, or doesn't if nothing remains, and what is
    /// `sent`. That is SIGCHLD, or what this process has asked for with `clone`, or both if orphans come with it. So whoever finds the
    /// signal finds the child too (#4694, fact 12).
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
                    now.happens_in_the_family(at, runs)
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
    /// Its parent has ended, and it wants this signal then. `runs` is what the process runs on.
    pub(crate) fn hears_of_its_parent(
        &self,
        at: &mut At<'_, FamilyL>,
        runs: Option<&Forked<S>>,
        signal: Signal,
    ) {
        self.all.with(at, |all, at| {
            (all.gets(signal, To::Process)).happens_in_the_family(at, runs)
        })
    }
    /// Its process has ended. A signal can still find it until it has left its family, and no handler would run for that one.
    pub(crate) fn are_over(&self, at: &mut At<'_, FamilyL>) {
        self.all.with(at, |all, _| all.is_over = true)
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
    /// What the process wants done with the signal now.
    pub(crate) fn action(&self, at: &mut At<'_, Top>, signal: Signal) -> SigAction {
        self.all.with(at, |all, _| *all.actions.of(signal))
    }
    /// Would the signal start a handler of the program now? One that the thread holds back doesn't.
    pub(crate) fn has_handler(&self, at: &mut At<'_, Top>, signal: Signal) -> bool {
        self.all.with(at, |all, _| all.has_handler(signal))
    }
    /// sigpending(2)
    pub(crate) fn waiting(&self, at: &mut At<'_, Top>) -> SignalSet {
        self.all.with(at, |all, _| all.waiting())
    }
    /// The thread takes what waits for it, until one ends its process: that one.
    ///
    /// Taking it and ending the process is one step. Slice 4: another thread of the process finds either the signal, or that the
    /// process has ended. In between, one that begins a fork would have a child that never hears of the signal, and one whose call
    /// the signal has ended would find no reason for that.
    pub(crate) fn takes(&self, at: &mut At<'_, Top>, process: &Process<S>) -> Option<Signal> {
        let end = |signal| Status::Signalled(signal).into();
        if wrong!(TakenBeforeItEnds) {
            let signal = self.all.with(at, |all, _| all.takes())?;
            process.end_as(at, end(signal));
            return Some(signal);
        }
        self.all.with(at, |all, at| {
            let signal = all.takes()?;
            process.end_as(at, end(signal));
            Some(signal)
        })
    }
    /// Takes only a pending unblocked signal that ends the process, leaving caught signals pending.
    pub(crate) fn takes_fatal<H: Level>(
        &self,
        at: &mut At<'_, H>,
        process: &Process<S>,
    ) -> Option<Signal> {
        self.all.with(at, |all, at| {
            let signal = all.takes_fatal()?;
            process.end_as(at, Status::Signalled(signal).into());
            Some(signal)
        })
    }
    /// Re-posts `SIGNAL` if a caught or deliverable signal still waits.
    pub(crate) fn repost_if_any<H: Level>(&self, at: &mut At<'_, H>, thread: &Thread<S>) {
        self.all.with(at, |all, at| {
            if all.has_any() {
                thread.post(at, SIGNAL);
            }
        })
    }
    /// Gives back what the thread has held back until now. If one waits that it no longer does, it takes that before it goes on.
    pub(crate) fn changes_mask(
        &self,
        at: &mut At<'_, Top>,
        change: Option<(MaskChange, SignalSet)>,
        thread: &Thread<S>,
    ) -> SignalSet {
        self.all.with(at, |all, at| {
            let old = all.held_back;
            if let Some((how, these)) = change
                && all.changes_mask(how, these) == Now::TakeIt
            {
                thread.post(at, SIGNAL)
            }
            old
        })
    }
    /// One of its container's programs sends it a signal, or it does so itself. These are its process and the thread.
    pub(crate) fn gets<H: Level>(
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
/// Which pending signal queue to inspect.
#[derive(Clone, Copy)]
enum Queue {
    Thread,
    Process,
}
/// The signal would stop the process.
pub(crate) struct Unwritten;

tests_beside!();
