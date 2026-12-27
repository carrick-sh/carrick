//! What signals are to one process: what it wants done with each, what each thread holds back, and what waits.
//!
//! It knows nothing of registers, of calls or of a program's memory: `signal.rs` and `signal/deliver.rs` have those. So the loom
//! model `families` in `carrick-kernel` can run this very file beside Linux's own family, by its path. Whatever this takes from
//! its own crate comes through the first `use`, and the model has something there that goes by the same name.
use super::{Remains, fewer_in_the_model, tests_beside, wrong};
use carrick_kernel::{Kill, Process, Thread};
use carrick_linux_abi::{
    ChildNews, Does, MaskChange, Pid, SigAction, SigActionFlag, SigCode, SigInfo, Signal,
    SignalSet, Status, Tid, Uid, Word,
};
use carrick_mem::{Array, Map, NoMemory, Ref, Sys, Vacant};
use carrick_sync::{Alert, Alerts, At, Drain, FamilyL, Law, Level, Locked, SignalsL, Top, Until};
use carrick_wire::{Count, InARow, check, must};
use core::mem;

/// How many threads (or processes) one hold of `SignalsL` / `FamilyL` visits, so no spinlock hold exceeds 6,000 steps.
const PORTION: usize = fewer_in_the_model!(64);

/// How many thread or process visits remain in one spinlock hold before releasing `SignalsL` / `FamilyL`.
pub(crate) struct Budget(usize);
impl Budget {
    pub(crate) const ONE_HOLD: Budget = Budget(PORTION);
    pub(crate) fn is_empty(&self) -> bool {
        self.0 == 0
    }
    pub(crate) fn spend_one(&mut self) {
        self.0 = self.0.saturating_sub(1);
    }
}

/// Identity of the [`OfProcess`] that a [`Walk`] belongs to.
///
/// Paired with a live [`Ref<Member<S>>`] across lock releases so neither a reused `Pid` nor a reused
/// allocation can ever inherit an old walk's cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Owner(usize);

/// Monotonic counter bumped whenever a stop signal or `SIGCONT` is delivered, so any in-flight
/// portioned clear of `for_thread` stops immediately if a newer stop/continue arrives.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct StopContEpoch(u64);

/// Whether a thread can currently run a signal handler, or is in a wait that only a fatal signal cuts short.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CanTake {
    Any,
    OnlyFatal,
}

/// One portioned walk over a single process's `Signals::each` map.
///
/// Remembers whose [`OfProcess`] it belongs to (`owner`), where it paused (`after`, private), and
/// why it continues (`why`). Every later hold checks both `owner` and that `why` still holds, and
/// every thread visit spends from [`Budget`]. Nobody can resume a walk with a bare [`Tid`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct Walk {
    owner: Owner,
    after: Option<Tid>,
    why: Why,
}
impl Walk {
    /// Starts a walk to deliver `signal` to `to` in `target`.
    pub(crate) fn deliver<S: Sys>(target: &OfProcess<S>, signal: Signal, to: To) -> Self {
        Walk {
            owner: target.owner(),
            after: None,
            why: Why::Deliver(Deliver {
                signal,
                to,
                queued: Queued::NotYet,
            }),
        }
    }
    fn ignore(owner: Owner, signal: Signal, after: Option<Tid>) -> Self {
        Walk {
            owner,
            after,
            why: Why::Ignore(signal),
        }
    }
    fn pass_on(owner: Owner, signals: SignalSet, skip: Tid) -> Self {
        Walk {
            owner,
            after: None,
            why: Why::PassOn { signals, skip },
        }
    }
    /// Whether this walk belongs to `target` (never true for another process, even if a `Pid` was reused).
    pub(crate) fn is_for<S: Sys>(&self, target: &OfProcess<S>) -> bool {
        self.owner == target.owner()
    }
    fn next_tid(&self) -> Option<Tid> {
        match self.after {
            Some(prev) => prev.after(),
            None => Some(Tid::FIRST),
        }
    }
}
/// Why a [`Walk`] continues across holds of `SignalsL`.
#[derive(Clone, Copy, Debug)]
enum Why {
    /// Clearing `clear` from `for_thread` because `SIGCONT` or a stop signal arrived at `epoch`,
    /// followed by delivering `then` once clearing finishes.
    ClearAndThen {
        clear: SignalSet,
        epoch: StopContEpoch,
        then: Option<Deliver>,
    },
    /// Delivering a process-wide (or directed) signal.
    Deliver(Deliver),
    /// Clearing `signal` from `for_thread` because its action became ignore / default-ignore.
    Ignore(Signal),
    /// Passing on pending `for_process` signals after `skip` blocked them, entered `OnlyFatal`, or exited.
    PassOn { signals: SignalSet, skip: Tid },
}
#[derive(Clone, Copy, Debug)]
struct Deliver {
    signal: Signal,
    to: To,
    queued: Queued,
}

/// Room for one thread's signal state in [`OfProcess`], reserved before taking `FamilyL` or `SignalsL`.
pub(crate) type ThreadPlace<S> = Vacant<Tid, OfOne<S>, S>;

/// All that signals are to one process. Its family has it, because whoever sends one finds it there.
///
/// Everything is under one lock. Whether a signal waits, does nothing or ends the process depends on all of it at once.
pub(crate) struct OfProcess<S: Sys> {
    all: Locked<Signals<S>, SignalsL, S>,
}
/// A handle to a process's signals bound to one calling thread's [`Tid`].
#[derive(Clone, Copy)]
pub(crate) struct ForThread<'a, S: Sys> {
    process: &'a OfProcess<S>,
    tid: Tid,
}
impl<'a, S: Sys> ForThread<'a, S> {
    pub(crate) fn new(process: &'a OfProcess<S>, tid: Tid) -> Self {
        ForThread { process, tid }
    }
    pub(crate) fn wants(self, at: &mut At<'_, Top>, signal: Signal, new: SigAction) -> SigAction {
        self.process.wants(at, signal, new)
    }
    pub(crate) fn action(self, at: &mut At<'_, Top>, signal: Signal) -> SigAction {
        self.process.action(at, signal)
    }
    pub(crate) fn has_handler(self, at: &mut At<'_, Top>, signal: Signal) -> bool {
        self.process.has_handler(at, self.tid, signal)
    }
    pub(crate) fn waiting(self, at: &mut At<'_, Top>) -> SignalSet {
        self.process.waiting(at, self.tid)
    }
    pub(crate) fn frame_mask(self, at: &mut At<'_, Top>) -> SignalSet {
        self.process.frame_mask(at, self.tid)
    }
    pub(crate) fn suspends(
        self,
        at: &mut At<'_, Top>,
        these: SignalSet,
        thread: &Thread<S>,
    ) -> Result<(), Unwritten> {
        self.process.suspends(at, self.tid, these, thread)
    }
    pub(crate) fn wakes(self, at: &mut At<'_, Top>, thread: &Thread<S>) {
        self.process.wakes(at, self.tid, thread)
    }
    pub(crate) fn takes(self, at: &mut At<'_, Top>, process: &Process<S>) -> Next {
        self.process.takes(at, self.tid, process)
    }
    pub(crate) fn takes_for_wait(
        self,
        at: &mut At<'_, Top>,
        process: &Process<S>,
        thread: &Thread<S>,
    ) -> WaitSignal {
        self.process.takes_for_wait(at, self.tid, process, thread)
    }
    pub(crate) fn takes_fatal<H: Level>(
        self,
        at: &mut At<'_, H>,
        process: &Process<S>,
    ) -> Option<Signal> {
        self.process.takes_fatal(at, self.tid, process)
    }
    pub(crate) fn takes_fatal_or_only_fatal<H: Level>(
        self,
        at: &mut At<'_, H>,
        process: &Process<S>,
    ) -> Result<bool, Signal> {
        self.process
            .takes_fatal_or_only_fatal(at, self.tid, process)
    }
    pub(crate) fn leave_only_fatal<H: Level>(self, at: &mut At<'_, H>, thread: &Thread<S>) {
        self.process.leave_only_fatal(at, self.tid, thread)
    }
    pub(crate) fn apply_handler_mask(
        self,
        at: &mut At<'_, Top>,
        signal: Signal,
        action: &SigAction,
    ) {
        self.process
            .apply_handler_mask(at, self.tid, signal, action)
    }
    pub(crate) fn restore_mask(self, at: &mut At<'_, Top>, mask: SignalSet, thread: &Thread<S>) {
        self.process.restore_mask(at, self.tid, mask, thread)
    }
    pub(crate) fn force_sigsegv(
        self,
        at: &mut At<'_, Top>,
        process: &Process<S>,
        failed_signal: Option<Signal>,
        code: SigCode,
        addr: Word,
    ) -> Option<Taken> {
        self.process
            .force_sigsegv(at, self.tid, process, failed_signal, code, addr)
    }
    pub(crate) fn queue_sigsegv(
        self,
        at: &mut At<'_, Top>,
        process: &Process<S>,
        thread: &Thread<S>,
        code: SigCode,
        addr: Word,
    ) -> bool {
        self.process
            .queue_sigsegv(at, self.tid, process, thread, code, addr)
    }
    pub(crate) fn changes_mask(
        self,
        at: &mut At<'_, Top>,
        change: Option<(MaskChange, SignalSet)>,
        thread: &Thread<S>,
    ) -> SignalSet {
        self.process.changes_mask(at, self.tid, change, thread)
    }
}
/// A handler should run now, and nobody has written that yet: one for a fault. It has a count of its own, or nobody could tell it from
/// a call that isn't written.
pub(super) fn misses_a_handler<S: Sys>() {
    let what = if wrong!(AMissedHandlerIsACall) {
        Count::UnknownCall
    } else {
        Count::HandlerMissed
    };
    S::count(what)
}
/// Compact `siginfo_t` payload carried by a [`Taken`] signal without putting 128 bytes in `Signals`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TakenInfo {
    Sent {
        code: SigCode,
        pid: Pid,
        user: Uid,
    },
    /// SIGCHLD, and which child has ended.
    Child(ChildNews),
    Fault {
        code: SigCode,
        addr: Word,
    },
}
impl TakenInfo {
    pub(crate) fn to_siginfo(self, signal: Signal) -> SigInfo {
        match self {
            TakenInfo::Sent { code, pid, user } => SigInfo::sent(signal, code, pid, user),
            TakenInfo::Child(news) => news.into(),
            TakenInfo::Fault { code, addr } => SigInfo::fault(signal, code, addr),
        }
    }
}
/// A signal that this thread has taken and whose handler is about to run. It waits nowhere else any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Taken {
    pub(crate) signal: Signal,
    pub(crate) action: SigAction,
    pub(crate) info: TakenInfo,
}
/// Per-thread signal state stored in [`Signals::each`].
pub(crate) struct OfOne<S: Sys> {
    /// What this thread holds back.
    held_back: SignalSet,
    /// What waits for this thread, and nobody else can take it.
    for_thread: SignalSet,
    /// A signal already taken (by a wait or a bad `rt_sigreturn`) waiting to be delivered on the way out.
    taken: Option<Taken>,
    /// What the thread held back before its call began to sleep with another mask: rt_sigsuspend(2), ppoll(2). The next handler's frame
    /// gets it, or [`wakes`](OfProcess::wakes) puts it back, and then it's gone.
    before: Option<SignalSet>,
    /// The kernel thread to alert when a signal arrives for this thread. `None` only before the first thread begins or in unit tests.
    runs: Option<Ref<Thread<S>>>,
    /// Whether this thread can currently run a signal handler, or is sleeping in an uninterruptible wait.
    can_take: CanTake,
}
impl<S: Sys> OfOne<S> {
    fn empty(held_back: SignalSet, runs: Option<Ref<Thread<S>>>) -> Self {
        OfOne {
            held_back,
            for_thread: SignalSet::EMPTY,
            taken: None,
            before: None,
            runs,
            can_take: CanTake::Any,
        }
    }
    /// Whether this thread has any pending unblocked signal.
    fn has_any(&self, for_process: SignalSet) -> bool {
        let all = self.for_thread.with(for_process);
        !all.without(self.held_back).is_empty()
    }
    /// Whether this thread has any pending unblocked signal after a mask change.
    fn has_any_after_mask(&self, for_process: SignalSet) -> bool {
        let shared = if wrong!(AMaskForgetsWhatWaits) {
            SignalSet::EMPTY
        } else {
            for_process
        };
        self.has_any(shared)
    }
    /// What is held back, and has come: sigpending(2).
    fn waiting(&self, for_process: SignalSet) -> SignalSet {
        self.for_thread.with(for_process).and(self.held_back)
    }
}
/// A process's signals: shared actions and process-wide pending set, plus each live thread's mask and private pending set.
struct Signals<S: Sys> {
    actions: Actions<S>,
    whose: Whose,
    /// What waits for any thread of the process.
    for_process: SignalSet,
    sent_to_many: SentToMany,
    /// What the SIGCHLD among [`for_process`](Signals::for_process) is about. `None` if a program has sent that, or if none waits.
    child: Option<ChildNews>,
    /// The process has ended, and is leaving its family. Nothing that still comes does anything.
    is_over: bool,
    /// Bumped whenever `SIGCONT` or a stop signal is delivered so stale `ClearAndThen` walks stop.
    stop_cont_epoch: StopContEpoch,
    /// One entry per live thread of this process, keyed by its [`Tid`].
    each: Map<Tid, OfOne<S>, S>,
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
    fn get(&self, signal: Signal) -> &SigAction {
        let place = usize::from(signal.get()).checked_sub(1);
        let there = place.and_then(|place| self.0.get(place));
        must(there, "every signal has an action")
    }
    fn of(&mut self, signal: Signal) -> &mut SigAction {
        let place = usize::from(signal.get()).checked_sub(1);
        let there = place.and_then(|place| self.0.get_mut(place));
        must(there, "every signal has an action")
    }
}
/// A signal waits that the thread should take. It is told only of one that does something: it ends the process, or a handler
/// runs. The only other thing that anybody tells a Linux thread is `BEGINS` in `family.rs`, and no wait ends with that.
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
    Thread(Tid),
}
/// What becomes of a signal at the moment when it's sent.
enum Now<S: Sys> {
    /// It waits, or nobody will ever hear of it.
    Nothing,
    /// The process ends of it, whatever comes later.
    Ends(Signal),
    /// It waits, and this thread has to take it: the process may leave a core file, or a handler runs.
    TakeIt(Option<Ref<Thread<S>>>),
    /// It would stop the process, and nobody has written that.
    Stops,
}
/// What a thread has taken on the way out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Next {
    /// None waits that does something.
    Nothing,
    /// The process has ended of it.
    Ends(Signal),
    /// Its handler runs now.
    Runs(Taken),
}
/// What a wait hears when `SIGNAL` wakes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WaitSignal {
    /// Nothing waits that disturbs the wait.
    Nothing,
    /// The process ended because of this signal.
    Ends(Signal),
    /// A handler is to run, and the thread has taken its signal: it's in `OfOne::taken`, and `SIGNAL` is posted again for the way
    /// out. Its action says what becomes of the call.
    Runs(Then),
}
/// `SA_RESTART` in sigaction(2): what a handler wants for a call that its signal has cut short.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Then {
    /// It's made again.
    Again,
    /// It answers EINTR.
    Interrupted,
}
/// Which thread-pending set to search in `takes_fatal`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Thread,
    Process,
}
impl<S: Sys> Now<S> {
    /// In the hold in which the signal was sent.
    fn happens_to(self, at: &mut At<'_, SignalsL>, process: &Process<S>) -> Result<(), Unwritten> {
        match self {
            Now::Nothing => {}
            // It counts from now on. Whatever comes later finds that the process has ended: #4698, fact 1.
            Now::Ends(_) if wrong!(EverySignalIsSigkill) => process.end(at, Kill::Asked),
            Now::Ends(signal) => process.end_as(at, Status::Signalled(signal).into()),
            Now::TakeIt(Some(thread)) => thread.post(at, SIGNAL),
            Now::TakeIt(None) => {}
            Now::Stops => return Err(Unwritten),
        }
        Ok(())
    }
    /// The same if nobody has sent it, but a relative has ended.
    fn happens_in_the_family(self, at: &mut At<'_, SignalsL>, process: Option<&Ref<Process<S>>>) {
        if matches!(self, Now::Nothing) {
            return;
        }
        let process = must(process, "whoever has a relative runs");
        if self.happens_to(at, process).is_err() {
            S::count(Count::UnknownCall)
        }
    }
}
/// Which signals `signal` cancels when sent (`SIGCONT` vs stop signals).
fn takes_back_set(signal: Signal) -> SignalSet {
    match signal {
        Signal::SIGCONT => SignalSet::that_stop(),
        _ if wrong!(AStopKeepsTheContinue) => SignalSet::EMPTY,
        _ if signal.does() == Does::Stops => Signal::SIGCONT.into(),
        _ => SignalSet::EMPTY,
    }
}
/// Whether a process-wide signal was already queued in `for_process` by an earlier portion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Queued {
    NotYet,
    Already,
}
impl<S: Sys> Signals<S> {
    fn empty(at: &mut At<'_, Top>, whose: Whose) -> Result<Self, NoMemory> {
        Ok(Signals {
            actions: Actions::new(at)?,
            whose,
            for_process: SignalSet::EMPTY,
            sent_to_many: SentToMany(0),
            child: None,
            is_over: false,
            stop_cont_epoch: StopContEpoch(0),
            each: Map::new(),
        })
    }
    fn new(at: &mut At<'_, Top>, whose: Whose, first: Tid) -> Result<Self, NoMemory> {
        let mut signals = Signals::empty(at, whose)?;
        let place = Vacant::new(at)?;
        let prev = signals
            .each
            .insert(place, first, OfOne::empty(SignalSet::EMPTY, None));
        check(prev.is_none(), "a new process has no threads yet");
        Ok(signals)
    }
    /// Resolves `tid` to its key in `each` (or the lowest entry when `OneMaskForAll` is planted).
    fn key_of(&self, tid: Tid) -> Tid {
        if wrong!(OneMaskForAll)
            && let Some((&first, _)) = self.each.starting_at(&Tid::FIRST)
        {
            return first;
        }
        tid
    }
    fn one(&self, tid: Tid) -> &OfOne<S> {
        let key = self.key_of(tid);
        must(self.each.get(&key), "every live thread has signal state")
    }
    fn one_mut(&mut self, tid: Tid) -> &mut OfOne<S> {
        let key = self.key_of(tid);
        must(
            self.each.get_mut(&key),
            "every live thread has signal state",
        )
    }
    /// Whether this signal currently has an installed user handler (neither `DEFAULT` nor `IGNORE`).
    fn is_caught(&self, signal: Signal) -> bool {
        let handler = self.actions.get(signal).handler;
        ![SigAction::DEFAULT, SigAction::IGNORE].contains(&handler)
    }
    /// What a signal without a user handler does to this process once nothing holds it back.
    fn does(&self, signal: Signal) -> Does {
        if self.actions.get(signal).handler == SigAction::IGNORE {
            return Does::Nothing;
        }
        if self.whose == Whose::First && !wrong!(ProcessOneDies) {
            return Does::Nothing;
        }
        signal.does()
    }
    /// Whether this signal currently does nothing (explicitly ignored, or default-ignore).
    fn is_ignored(&self, signal: Signal) -> bool {
        match self.actions.get(signal).handler {
            SigAction::IGNORE => true,
            SigAction::DEFAULT => signal.does() == Does::Nothing,
            _ => false,
        }
    }
    /// Clears `gone` from threads' `for_thread` starting from `start`, spending from `budget`.
    /// Returns `Some(last)` if `budget` ran out with more threads remaining.
    fn clear_for_thread_budgeted(
        &mut self,
        gone: SignalSet,
        start: Tid,
        budget: &mut Budget,
    ) -> Option<Tid> {
        if gone.is_empty() {
            return None;
        }
        let mut cursor = start;
        let mut last = None;
        while !budget.is_empty() {
            let (&tid, _) = self.each.starting_at(&cursor)?;
            if let Some(one) = self.each.get_mut(&tid) {
                one.for_thread = one.for_thread.without(gone);
            }
            last = Some(tid);
            if !wrong!(ClearIsFreeInBudget) {
                budget.spend_one();
            }
            cursor = tid.after()?;
        }
        self.each.starting_at(&cursor).and(last)
    }
    /// Decides what an unblocked `signal` does right now, queueing into `for_process` or `for_thread` as needed.
    fn decide_unblocked(
        &mut self,
        signal: Signal,
        to: To,
        recipient: Option<Ref<Thread<S>>>,
        queued: Queued,
    ) -> Now<S> {
        if self.is_caught(signal) {
            if matches!(to, To::Many) || wrong!(ATimerStopsAFork) {
                let so_many = self.sent_to_many.0.checked_add(1);
                self.sent_to_many.0 = must(so_many, "nobody sends 2^64 signals");
            }
            if queued == Queued::NotYet {
                match to {
                    To::Process | To::Many => {
                        self.for_process = self.for_process.with(signal.into())
                    }
                    To::Thread(tid) => {
                        if let Some(one) = self.each.get_mut(&tid) {
                            one.for_thread = one.for_thread.with(signal.into());
                        }
                    }
                }
            }
            return Now::TakeIt(recipient);
        }
        let now = match self.does(signal) {
            Does::Nothing => Now::Nothing,
            Does::Ends => Now::Ends(signal),
            Does::EndsWithACore => Now::TakeIt(recipient),
            Does::Stops if wrong!(AStopDoesNothing) => Now::Nothing,
            Does::Stops => Now::Stops,
        };
        if !matches!(now, Now::TakeIt(_)) {
            if queued == Queued::Already {
                self.for_process = self.for_process.without(signal.into());
                if signal == Signal::SIGCHLD {
                    self.child = None;
                }
            }
            return now;
        }
        if matches!(to, To::Many) || wrong!(ATimerStopsAFork) {
            let so_many = self.sent_to_many.0.checked_add(1);
            self.sent_to_many.0 = must(so_many, "nobody sends 2^64 signals");
        }
        if queued == Queued::NotYet {
            match to {
                To::Process | To::Many => self.for_process = self.for_process.with(signal.into()),
                To::Thread(tid) => {
                    if let Some(one) = self.each.get_mut(&tid) {
                        one.for_thread = one.for_thread.with(signal.into());
                    }
                }
            }
        }
        now
    }
    fn step_ignore(
        &mut self,
        owner: Owner,
        walk: Walk,
        signal: Signal,
        budget: &mut Budget,
    ) -> Option<Walk> {
        // If the signal was un-ignored and then ignored again between holds, clearing is
        // still right because the newer SIG_IGN also discards pending signals.
        if !self.is_ignored(signal) && !wrong!(IgnoreClearRunsOnAfterHandler) {
            return None;
        }
        let start = walk.next_tid()?;
        self.clear_for_thread_budgeted(signal.into(), start, budget)
            .map(|last| Walk::ignore(owner, signal, Some(last)))
    }
    fn step_clear_and_then(
        &mut self,
        owner: Owner,
        walk: Walk,
        clear: SignalSet,
        epoch: StopContEpoch,
        then: Option<Deliver>,
        budget: &mut Budget,
    ) -> (Now<S>, Option<Walk>) {
        if self.is_over && !wrong!(TheDeadStillHear) {
            return (Now::Nothing, None);
        }
        if self.stop_cont_epoch != epoch && !wrong!(StopContClearRunsOnAfterNew) {
            return (Now::Nothing, None);
        }
        if let Some(start) = walk.next_tid()
            && let Some(last) = self.clear_for_thread_budgeted(clear, start, budget)
        {
            return (
                Now::Nothing,
                Some(Walk {
                    owner,
                    after: Some(last),
                    why: Why::ClearAndThen { clear, epoch, then },
                }),
            );
        }
        let Some(deliver) = then else {
            return (Now::Nothing, None);
        };
        if budget.is_empty() {
            return (
                Now::Nothing,
                Some(Walk {
                    owner,
                    after: None,
                    why: Why::Deliver(deliver),
                }),
            );
        }
        self.step_deliver(owner, None, deliver, budget)
    }
    fn step_deliver_entry(
        &mut self,
        owner: Owner,
        walk: Walk,
        deliver: Deliver,
        budget: &mut Budget,
    ) -> (Now<S>, Option<Walk>) {
        if self.is_over && !wrong!(TheDeadStillHear) {
            return (Now::Nothing, None);
        }
        // On the first hold of a signal that cancels opposite signals (SIGCONT vs stops),
        // bump stop_cont_epoch and clear them within the same budget before delivering.
        if walk.after.is_none() && deliver.queued == Queued::NotYet {
            let gone = takes_back_set(deliver.signal);
            if !gone.is_empty() {
                self.stop_cont_epoch.0 = self.stop_cont_epoch.0.wrapping_add(1);
                let epoch = self.stop_cont_epoch;
                self.for_process = self.for_process.without(gone);
                if let Some(last) = self.clear_for_thread_budgeted(gone, Tid::FIRST, budget) {
                    return (
                        Now::Nothing,
                        Some(Walk {
                            owner,
                            after: Some(last),
                            why: Why::ClearAndThen {
                                clear: gone,
                                epoch,
                                then: Some(deliver),
                            },
                        }),
                    );
                }
                if budget.is_empty() {
                    return (
                        Now::Nothing,
                        Some(Walk {
                            owner,
                            after: None,
                            why: Why::Deliver(deliver),
                        }),
                    );
                }
            }
        }
        self.step_deliver(owner, walk.after, deliver, budget)
    }
    /// Advances a [`Walk`] by at most `budget` thread visits inside `SignalsL`.
    ///
    /// Checks both `walk.owner == owner` and that `walk.why` still holds before resuming.
    /// Returns `(now, next)` where `next` is `Some(walk)` if more threads remain for a later hold.
    fn step_walk(
        &mut self,
        at: &mut At<'_, SignalsL>,
        owner: Owner,
        walk: Walk,
        budget: &mut Budget,
    ) -> (Now<S>, Option<Walk>) {
        if walk.owner != owner && !wrong!(WalkForgetsItsProcess) {
            return (Now::Nothing, None);
        }
        match walk.why {
            Why::Ignore(signal) => (Now::Nothing, self.step_ignore(owner, walk, signal, budget)),
            Why::ClearAndThen { clear, epoch, then } => {
                self.step_clear_and_then(owner, walk, clear, epoch, then, budget)
            }
            Why::Deliver(deliver) => self.step_deliver_entry(owner, walk, deliver, budget),
            Why::PassOn { signals, skip } => {
                let more = self.step_pass_on(at, owner, walk.after, signals, skip, budget);
                (Now::Nothing, more)
            }
        }
    }
    fn step_deliver(
        &mut self,
        owner: Owner,
        after: Option<Tid>,
        deliver: Deliver,
        budget: &mut Budget,
    ) -> (Now<S>, Option<Walk>) {
        let Deliver { signal, to, queued } = deliver;
        let effective_to = match to {
            To::Thread(_) if wrong!(ASignalGoesWithTheWrongThread) => To::Process,
            To::Process => To::Process,
            To::Many => To::Many,
            To::Thread(tid) => To::Thread(tid),
        };
        if let To::Thread(target) = effective_to {
            budget.spend_one();
            let key = self.key_of(target);
            let is_caught = self.is_caught(signal);
            let Some(one) = self.each.get_mut(&key) else {
                return (Now::Nothing, None);
            };
            if one.held_back.has(signal) && !wrong!(IgnoredBeforeHeldBack) {
                one.for_thread = one.for_thread.with(signal.into());
                return (Now::Nothing, None);
            }
            if is_caught
                && one.can_take == CanTake::OnlyFatal
                && !wrong!(OnlyFatalTakesCaughtSignal)
            {
                one.for_thread = one.for_thread.with(signal.into());
                return (Now::Nothing, None);
            }
            let recipient = one.runs.clone();
            let now = self.decide_unblocked(signal, To::Thread(key), recipient, Queued::NotYet);
            return (now, None);
        }
        if queued == Queued::Already && !self.for_process.has(signal) {
            return (Now::Nothing, None);
        }
        let mut cursor = match after {
            Some(prev) => match prev.after() {
                Some(next) => next,
                None => return (Now::Nothing, None),
            },
            None => Tid::FIRST,
        };
        let is_caught = self.is_caught(signal);
        let mut last = None;
        while !budget.is_empty() {
            let Some((&tid, one)) = self.each.starting_at(&cursor) else {
                if last.is_none() {
                    budget.spend_one();
                }
                self.for_process = self.for_process.with(signal.into());
                return (Now::Nothing, None);
            };
            last = Some(tid);
            budget.spend_one();
            let blocked = one.held_back.has(signal) && !wrong!(IgnoredBeforeHeldBack);
            let only_fatal = is_caught
                && one.can_take == CanTake::OnlyFatal
                && !wrong!(OnlyFatalTakesCaughtSignal);
            if !blocked && !only_fatal {
                let recipient = one.runs.clone();
                let now = self.decide_unblocked(signal, effective_to, recipient, queued);
                return (now, None);
            }
            let Some(next) = tid.after() else {
                self.for_process = self.for_process.with(signal.into());
                return (Now::Nothing, None);
            };
            cursor = next;
        }
        if self.each.starting_at(&cursor).is_some() {
            self.for_process = self.for_process.with(signal.into());
            let after = must(last, "scanned at least one thread");
            let next = Walk {
                owner,
                after: Some(after),
                why: Why::Deliver(Deliver {
                    signal,
                    to,
                    queued: Queued::Already,
                }),
            };
            (Now::Nothing, Some(next))
        } else {
            self.for_process = self.for_process.with(signal.into());
            (Now::Nothing, None)
        }
    }
    fn step_pass_on(
        &mut self,
        at: &mut At<'_, SignalsL>,
        owner: Owner,
        after: Option<Tid>,
        signals: SignalSet,
        skip: Tid,
        budget: &mut Budget,
    ) -> Option<Walk> {
        let mut signals = signals.and(self.for_process);
        if signals.is_empty() {
            return None;
        }
        let mut cursor = match after {
            Some(prev) => prev.after()?,
            None => Tid::FIRST,
        };
        let mut last = None;
        while !budget.is_empty() {
            let (&tid, one) = self.each.starting_at(&cursor)?;
            last = Some(tid);
            budget.spend_one();
            if tid != skip {
                let open = signals.without(one.held_back);
                if !open.is_empty() {
                    let only_fatal =
                        one.can_take == CanTake::OnlyFatal && !wrong!(OnlyFatalTakesCaughtSignal);
                    let mut useful = SignalSet::EMPTY;
                    let mut rest = open;
                    while let Some(sig) = rest.lowest() {
                        rest = rest.without(sig.into());
                        let caught = self.is_caught(sig);
                        if only_fatal && caught {
                            continue;
                        }
                        if caught || self.does(sig) != Does::Nothing {
                            useful = useful.with(sig.into());
                        }
                    }
                    if !useful.is_empty() {
                        if let Some(thread) = &one.runs {
                            thread.post(at, SIGNAL);
                        }
                        signals = signals.without(useful);
                        if signals.is_empty() {
                            return None;
                        }
                    }
                }
            }
            cursor = tid.after()?;
        }
        self.each.starting_at(&cursor)?;
        let after = must(last, "scanned at least one thread");
        Some(Walk {
            owner,
            after: Some(after),
            why: Why::PassOn { signals, skip },
        })
    }
    /// If SIGCHLD is ignored, nobody sends it at all: then it doesn't wait either, not even if it's held back (#4694, fact 14).
    /// Otherwise it goes as any other signal. If one waits already, that one stays, and with it which child it's about.
    fn child_has_ended_portion(
        &mut self,
        at: &mut At<'_, SignalsL>,
        owner: Owner,
        child: Option<ChildNews>,
        budget: &mut Budget,
    ) -> (Now<S>, Option<Walk>) {
        if wrong!(ChildrenEndUnheard) {
            return (Now::Nothing, None);
        }
        if self.actions.of(Signal::SIGCHLD).handler == SigAction::IGNORE
            && !wrong!(IgnoredSigchldWaits)
        {
            return (Now::Nothing, None);
        }
        let is_first = !self.for_process.has(Signal::SIGCHLD) || wrong!(TheLastChildCounts);
        let walk = Walk {
            owner,
            after: None,
            why: Why::Deliver(Deliver {
                signal: Signal::SIGCHLD,
                to: To::Process,
                queued: Queued::NotYet,
            }),
        };
        let (now, more) = self.step_walk(at, owner, walk, budget);
        if is_first && self.for_process.has(Signal::SIGCHLD) {
            self.child = child
        }
        (now, more)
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
    /// Takes `signal`'s action for running a handler, honoring `SA_RESETHAND` (resetting the stored
    /// handler to `DEFAULT` while keeping its flags readable).
    fn take_action(&mut self, signal: Signal) -> SigAction {
        let slot = self.actions.of(signal);
        let action = *slot;
        if action.flags.has(SigActionFlag::RESETHAND) {
            slot.handler = SigAction::DEFAULT;
        }
        action
    }
    /// The next signal that does something for `tid`. Whatever would come before it and does nothing is gone.
    fn takes(&mut self, tid: Tid) -> Next {
        let key = self.key_of(tid);
        if let Some(taken) = self.one_mut(key).taken.take() {
            return Next::Runs(taken);
        }
        loop {
            let (held_back, own, shared) = {
                let one = self.one(key);
                (
                    one.held_back,
                    one.for_thread.without(one.held_back),
                    self.for_process.without(one.held_back),
                )
            };
            let last = wrong!(ProcessBeforeThread) && !shared.is_empty();
            let from_process = own.is_empty() || last;
            let all = if from_process { shared } else { own };
            let mistakes = if wrong!(TheLowestIsAlwaysFirst) {
                SignalSet::EMPTY
            } else {
                all.and(SignalSet::of_mistakes())
            };
            let Some(next) = mistakes.lowest().or_else(|| all.lowest()) else {
                return Next::Nothing;
            };
            if from_process {
                self.for_process = self.for_process.without(next.into());
            } else {
                let one = self.one_mut(key);
                one.for_thread = one.for_thread.without(next.into());
            }
            // One that waited for the thread alone was sent by a program.
            let is_shared = from_process || wrong!(EverySigchldIsAboutAChild);
            let child = (self.child).take_if(|_| next == Signal::SIGCHLD && is_shared);
            if self.is_caught(next) {
                let action = self.take_action(next);
                // #4825, step d: who has sent it.
                let sent = TakenInfo::Sent {
                    code: SigCode::USER,
                    pid: Pid::FIRST,
                    user: Uid(0),
                };
                return Next::Runs(Taken {
                    signal: next,
                    action,
                    info: child.map_or(sent, TakenInfo::Child),
                });
            }
            let does = self.does(next);
            if does == Does::Stops {
                if !wrong!(AStopThatWaitedIsForgotten) {
                    S::count(Count::UnknownCall)
                }
                continue;
            }
            if does != Does::Nothing {
                return Next::Ends(next);
            }
            let _ = held_back;
        }
    }
    /// Takes only a pending unblocked signal that ends the process, leaving caught signals pending.
    fn takes_fatal(&mut self, tid: Tid) -> Option<Signal> {
        let key = self.key_of(tid);
        let held = self.one(key).held_back;
        let check_from = |this: &mut Self, source: Source| -> Option<Signal> {
            let mut candidates = match source {
                Source::Thread => this.one(key).for_thread.without(held),
                Source::Process => this.for_process.without(held),
            };
            while let Some(sig) = candidates.lowest() {
                candidates = candidates.without(sig.into());
                if !this.is_caught(sig)
                    && matches!(this.does(sig), Does::Ends | Does::EndsWithACore)
                {
                    match source {
                        Source::Thread => {
                            let one = this.one_mut(key);
                            one.for_thread = one.for_thread.without(sig.into());
                        }
                        Source::Process => {
                            this.for_process = this.for_process.without(sig.into());
                        }
                    }
                    return Some(sig);
                }
            }
            None
        };
        check_from(self, Source::Thread).or_else(|| check_from(self, Source::Process))
    }
    fn has_handler(&mut self, tid: Tid, signal: Signal) -> bool {
        !self.one(tid).held_back.has(signal) && self.is_caught(signal)
    }
    /// If the signal does nothing from now on, one that waits is gone, also one that is held back: sigaction(2), "POSIX.1-2001
    /// specifies", and #4698, fact 5. Returns `(old, more)` where `more` is a [`Walk`] to finish clearing
    /// `signal` from remaining threads' `for_thread` in later holds.
    fn wants_first(
        &mut self,
        owner: Owner,
        signal: Signal,
        new: SigAction,
    ) -> (SigAction, Option<Walk>) {
        let old = mem::replace(self.actions.of(signal), new);
        let nothing = self.is_ignored(signal);
        let mut more = None;
        if nothing && !wrong!(AnIgnoredOneStillWaits) {
            self.for_process = self.for_process.without(signal.into());
            let mut budget = Budget::ONE_HOLD;
            more = self
                .clear_for_thread_budgeted(signal.into(), Tid::FIRST, &mut budget)
                .map(|last| Walk::ignore(owner, signal, Some(last)));
            let is_news = signal == Signal::SIGCHLD && !wrong!(AnIgnoredChildIsStillNews);
            self.child.take_if(|_| is_news);
        }
        (old, more)
    }
}
/// Remaining work to finish delivering a signal to a process with >64 threads after `FamilyL` is released.
pub(crate) struct PendingWalk<S: Sys> {
    process: Ref<Process<S>>,
    walk: Walk,
}
impl<S: Sys> PendingWalk<S> {
    pub(crate) fn of(process: &Ref<Process<S>>, walk: Walk) -> Self {
        let process = process.clone();
        PendingWalk { process, walk }
    }
}
impl<S: Sys> OfProcess<S> {
    fn owner(&self) -> Owner {
        Owner(core::ptr::from_ref(self) as usize)
    }
    pub(crate) fn new(at: &mut At<'_, Top>, whose: Whose, first: Tid) -> Result<Self, NoMemory> {
        let all = Locked::new(Signals::new(at, whose, first)?);
        Ok(OfProcess { all })
    }
    /// Attaches the kernel thread handle for `tid` (used when process 1 or a forked child begins).
    pub(crate) fn runs_on<H: Level>(&self, at: &mut At<'_, H>, tid: Tid, thread: Ref<Thread<S>>) {
        self.all
            .with(at, |all, _| all.one_mut(tid).runs = Some(thread))
    }
    /// Adds another thread's entry for tests.
    #[cfg(test)]
    pub(crate) fn adds_an_entry(&self, at: &mut At<'_, Top>, tid: Tid, held_back: SignalSet) {
        self.adds_an_entry_on(at, tid, held_back, None);
    }
    /// Adds another thread's entry with a kernel thread handle for tests.
    #[cfg(test)]
    pub(crate) fn adds_an_entry_on(
        &self,
        at: &mut At<'_, Top>,
        tid: Tid,
        held_back: SignalSet,
        runs: Option<Ref<Thread<S>>>,
    ) {
        let place = Vacant::new(at).expect("memory");
        self.all.with(at, |all, _| {
            all.each.insert(place, tid, OfOne::empty(held_back, runs));
        })
    }
    /// Returns the first live thread's kernel handle, if any (used by the loom model).
    #[cfg(test)]
    pub(crate) fn first_thread<H: Level>(&self, at: &mut At<'_, H>) -> Option<Ref<Thread<S>>> {
        self.all.with(at, |all, _| {
            all.each
                .starting_at(&Tid::FIRST)
                .and_then(|(_, one)| one.runs.clone())
        })
    }
    /// Inserts a new sibling thread's signal state inside `FamilyL`, holding `SignalsL` across `commit`
    /// so the new thread cannot observe `Signals` on another CPU before its entry exists.
    pub(crate) fn adds_thread_in<E>(
        &self,
        at: &mut At<'_, FamilyL>,
        place: ThreadPlace<S>,
        maker: Tid,
        tid: Tid,
        commit: impl FnOnce(&mut At<'_, SignalsL>) -> Result<Ref<Thread<S>>, E>,
    ) -> Result<Ref<Thread<S>>, E> {
        self.all.with(at, |all, at| {
            let thread = commit(at)?;
            let held_back = all.one(maker).held_back;
            let prev = all
                .each
                .insert(place, tid, OfOne::empty(held_back, Some(thread.clone())));
            check(prev.is_none(), "a new thread has no signal state yet");
            Ok(thread)
        })
    }
    /// Removes a leaving thread's signal state and passes on any unblocked `for_process` signals to a sibling.
    pub(crate) fn thread_goes(&self, at: &mut At<'_, Drain>, tid: Tid) {
        let (gone, orphan) = self.all.with(at, |all, _| {
            let Some(gone) = all.each.remove(&tid) else {
                return (None, SignalSet::EMPTY);
            };
            let orphan = all.for_process.without(gone.held_back);
            (Some(gone), orphan)
        });
        drop(gone);
        self.pass_on_signals(at, tid, orphan);
    }
    /// Finishes a [`Walk`] that does not need a kernel [`Process`] handle (`Why::Ignore` or `Why::PassOn`).
    pub(crate) fn finish_local_walk<H: Level>(&self, at: &mut At<'_, H>, mut walk: Option<Walk>) {
        let owner = self.owner();
        while let Some(next) = walk {
            walk = self.all.with(at, |all, at| {
                let mut budget = Budget::ONE_HOLD;
                let (now, more) = all.step_walk(at, owner, next, &mut budget);
                check(
                    matches!(now, Now::Nothing),
                    "local walk never ends a process",
                );
                more
            });
        }
    }
    /// Passes on any still-pending `for_process` signals in `signals` to another thread that does not block them,
    /// using [`Walk`] in 64-thread portions so no `SignalsL` hold exceeds 6,000 steps.
    fn pass_on_signals<H: Level>(&self, at: &mut At<'_, H>, skip: Tid, signals: SignalSet) {
        if signals.is_empty() || wrong!(NobodyPassesItOn) {
            return;
        }
        let walk = Walk::pass_on(self.owner(), signals, skip);
        self.finish_local_walk(at, Some(walk));
    }
    /// For the next program, which hasn't got the old one's handlers: execve(2). What is ignored stays so, but without its
    /// flags and its mask. No man page says that, but real Linux does it. What is held back stays so, and what waits goes on
    /// waiting. Only the sole surviving thread `tid` remains.
    pub(crate) fn begin_again(&self, at: &mut At<'_, Top>, tid: Tid) {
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
            let one = all.one_mut(tid);
            one.taken = None;
            if let Some(before) = one.before.take() {
                one.held_back = before
            }
            if wrong!(AnExecHoldsNothingBack) {
                one.held_back = SignalSet::EMPTY
            }
            if wrong!(AnExecForgetsWhatWaitsForItsThread) {
                one.for_thread = SignalSet::EMPTY
            }
            if wrong!(AnExecForgetsWhatWaits) {
                all.for_process = SignalSet::EMPTY
            }
        })
    }
    /// Seeds the first thread's entry of a newly copied [`OfProcess`] once its [`Pid`] is known.
    pub(crate) fn seed_first(
        &self,
        at: &mut At<'_, Top>,
        place: ThreadPlace<S>,
        first: Tid,
        held_back: SignalSet,
    ) {
        self.all.with(at, |all, _| {
            let prev = all.each.insert(place, first, OfOne::empty(held_back, None));
            check(prev.is_none(), "a new process has no threads yet");
        })
    }
    /// For a child, as its fork begins: fork(2). It wants the same and holds back what the calling thread `caller` holds back,
    /// and nothing waits for it. Checks only `caller`'s own signals and unblocked `for_process` signals (N6).
    ///
    /// With it comes what the fork compares [when it's done](Self::sent_to_many). `None` if `caller` has a signal to take first:
    /// that one came before the fork, and it may have been sent to many.
    pub(crate) fn copy(
        &self,
        at: &mut At<'_, Top>,
        caller: Tid,
    ) -> Result<Option<(Self, SignalSet, SentToMany)>, NoMemory> {
        let mut copy = Signals::empty(at, Whose::Another)?;
        let since = self.all.with(at, |all, _| {
            let one = all.one(caller);
            if (one.taken.is_some() || one.has_any(all.for_process))
                && !wrong!(AForkForgetsWhatWaits)
            {
                return None;
            }
            let held_back = if wrong!(AChildHoldsNothingBack) {
                SignalSet::EMPTY
            } else {
                one.held_back
            };
            if wrong!(ChildInheritsWhatWaits) {
                copy.for_process = all.for_process
            }
            let sent_to_many = all.sent_to_many;
            for signal in Signal::all() {
                if wrong!(AChildForgetsTheActions) {
                    continue;
                }
                if signal.get() >= 32 && wrong!(AChildForgetsTheLateActions) {
                    continue;
                }
                *copy.actions.of(signal) = *all.actions.of(signal)
            }
            Some((held_back, sent_to_many))
        });
        let all = Locked::new(copy);
        Ok(since.map(|(held_back, sent_to_many)| (OfProcess { all }, held_back, sent_to_many)))
    }
    /// A child of its has ended, or comes to it and had ended before. Everything that the process can learn of that is one step, in
    /// one hold of this lock: `enters`, which puts the child among its children, or doesn't if nothing remains, and what is
    /// `sent`. That is SIGCHLD, or what this process has asked for with `clone`, or both if orphans come with it. So whoever finds the
    /// signal finds the child too (#4694, fact 12). A SIGCHLD among them is about the child that `sent` has with it.
    ///
    /// If the process has >64 threads and all of the first 64 block a signal (or `SIGCONT`/stop needs
    /// further clearing), returns up to two [`PendingWalk`]s to finish once `FamilyL` opens (P1.5).
    pub(crate) fn hears_of_a_child<T>(
        &self,
        at: &mut At<'_, FamilyL>,
        process: Option<&Ref<Process<S>>>,
        (sent, about): (SignalSet, Option<ChildNews>),
        enters: impl FnOnce(&mut At<'_, SignalsL>, Remains) -> T,
    ) -> (T, [Option<PendingWalk<S>>; 2]) {
        let owner = self.owner();
        self.all.with(at, |all, at| {
            let remains = all.what_remains();
            let mut pending: [Option<PendingWalk<S>>; 2] = [None, None];
            let mut slot = 0usize;
            let mut tells = |at: &mut At<'_, SignalsL>| {
                let mut rest = sent;
                while let Some(signal) = rest.lowest() {
                    rest = rest.without(signal.into());
                    let mut budget = Budget::ONE_HOLD;
                    let (now, more) = match signal {
                        Signal::SIGCHLD => {
                            all.child_has_ended_portion(at, owner, about, &mut budget)
                        }
                        _ if wrong!(AnotherLastSignalIsUnheard) => (Now::Nothing, None),
                        _ => {
                            let walk = Walk {
                                owner,
                                after: None,
                                why: Why::Deliver(Deliver {
                                    signal,
                                    to: To::Process,
                                    queued: Queued::NotYet,
                                }),
                            };
                            all.step_walk(at, owner, walk, &mut budget)
                        }
                    };
                    now.happens_in_the_family(at, process);
                    if let Some(walk) = more
                        && let Some(process) = process
                    {
                        let target = if wrong!(SecondChildSignalIsDropped) {
                            0
                        } else {
                            slot
                        };
                        let entry = must(
                            pending.get_mut(target),
                            "at most two signals from a child's end",
                        );
                        *entry = Some(PendingWalk::of(process, walk));
                        slot = slot.saturating_add(1);
                    }
                }
            };
            if wrong!(TheSignalComesFirst) {
                tells(at);
                return (enters(at, remains), pending);
            }
            let entered = enters(at, remains);
            tells(at);
            (entered, pending)
        })
    }
    /// Its parent has ended, and it wants this signal then.
    pub(crate) fn hears_of_its_parent(
        &self,
        at: &mut At<'_, FamilyL>,
        process: Option<&Ref<Process<S>>>,
        signal: Signal,
    ) -> Option<PendingWalk<S>> {
        let owner = self.owner();
        self.all.with(at, |all, at| {
            let mut budget = Budget::ONE_HOLD;
            let walk = Walk {
                owner,
                after: None,
                why: Why::Deliver(Deliver {
                    signal,
                    to: To::Process,
                    queued: Queued::NotYet,
                }),
            };
            let (now, more) = all.step_walk(at, owner, walk, &mut budget);
            now.happens_in_the_family(at, process);
            let walk = more?;
            Some(PendingWalk::of(process?, walk))
        })
    }
    /// Finishes a [`PendingWalk`] once `FamilyL` has been released. Nobody is there to hear that a signal should have stopped the
    /// process, so that is counted.
    pub(crate) fn finish_walk<H: Level>(&self, at: &mut At<'_, H>, pending: PendingWalk<S>) {
        if self.finishes(at, pending).is_err() {
            S::count(Count::UnknownCall)
        }
    }
    /// The same for whoever sent the signal with a call, and answers for it.
    pub(crate) fn finishes<H: Level>(
        &self,
        at: &mut At<'_, H>,
        pending: PendingWalk<S>,
    ) -> Result<(), Unwritten> {
        self.goes_on(at, &pending.process, pending.walk)
    }
    /// Takes the walk to its end, one portion in each hold.
    fn goes_on<H: Level>(
        &self,
        at: &mut At<'_, H>,
        process: &Process<S>,
        mut walk: Walk,
    ) -> Result<(), Unwritten> {
        loop {
            let mut budget = Budget::ONE_HOLD;
            match self.step_walk(at, process, walk, &mut budget)? {
                Some(next) => walk = next,
                None => return Ok(()),
            }
        }
    }
    /// Its process has ended. A signal can still find it until it has left its family, and no handler would run for that one.
    pub(crate) fn are_over(&self, at: &mut At<'_, FamilyL>) {
        self.all.with(at, |all, _| {
            all.is_over = true;
            // In real Linux `thread_goes` has already emptied `each`; clear any remaining thread handles (e.g. in the loom model).
            let mut cursor = Tid::FIRST;
            while let Some((&tid, _)) = all.each.starting_at(&cursor) {
                if let Some(one) = all.each.get_mut(&tid) {
                    one.runs = None;
                }
                match tid.after() {
                    Some(next) => cursor = next,
                    None => break,
                }
            }
        })
    }
    /// What would remain of a child that ended now and sent SIGCHLD.
    pub(crate) fn what_remains(&self, at: &mut At<'_, FamilyL>) -> Remains {
        self.all.with(at, |all, _| all.what_remains())
    }
    /// The process wants this done with the signal from now on. Gives back what it wanted before.
    pub(crate) fn wants(&self, at: &mut At<'_, Top>, signal: Signal, new: SigAction) -> SigAction {
        let owner = self.owner();
        let (old, more) = self
            .all
            .with(at, |all, _| all.wants_first(owner, signal, new));
        self.finish_local_walk(at, more);
        old
    }
    pub(crate) fn sent_to_many<H: Level>(&self, at: &mut At<'_, H>) -> SentToMany {
        self.all.with(at, |all, _| all.sent_to_many)
    }
    /// What the process wants done with the signal now.
    pub(crate) fn action(&self, at: &mut At<'_, Top>, signal: Signal) -> SigAction {
        self.all.with(at, |all, _| *all.actions.of(signal))
    }
    /// Would the signal start a handler of the program now? One that the thread holds back doesn't.
    pub(crate) fn has_handler(&self, at: &mut At<'_, Top>, tid: Tid, signal: Signal) -> bool {
        self.all.with(at, |all, _| all.has_handler(tid, signal))
    }
    /// sigpending(2)
    pub(crate) fn waiting(&self, at: &mut At<'_, Top>, tid: Tid) -> SignalSet {
        self.all
            .with(at, |all, _| all.one(tid).waiting(all.for_process))
    }
    /// What the next handler's frame says that the thread holds back, and what it holds back again after that handler. That's what it
    /// did before its call, also if the call has [changed](Self::suspends) that for as long as it sleeps.
    pub(crate) fn frame_mask(&self, at: &mut At<'_, Top>, tid: Tid) -> SignalSet {
        self.all.with(at, |all, _| {
            let one = all.one(tid);
            let before = one.before.filter(|_| !wrong!(TheOldMaskIsLost));
            before.unwrap_or(one.held_back)
        })
    }
    /// The thread is about to sleep, and holds back only `these` until it wakes: rt_sigsuspend(2), ppoll(2). If one waits already that it
    /// no longer holds back, it takes that before it sleeps. All of that is one hold, so no signal falls in between.
    pub(crate) fn suspends(
        &self,
        at: &mut At<'_, Top>,
        tid: Tid,
        these: SignalSet,
        thread: &Thread<S>,
    ) -> Result<(), Unwritten> {
        let orphan = self.all.with(at, |all, at| {
            let for_process = all.for_process;
            let one = all.one_mut(tid);
            let before = one.held_back;
            let next = MaskChange::Set.of(before, these);
            one.held_back = next;
            check(
                one.before.replace(before).is_none(),
                "one call sleeps in another",
            );
            let wakes = one.has_any_after_mask(for_process) && !wrong!(UnblockDoesntLook);
            if wakes && !wrong!(ASleepOverWhatWaits) {
                thread.post(at, SIGNAL)
            }
            for_process.and(next.without(before))
        });
        self.pass_on_signals(at, tid, orphan);
        Ok(())
    }
    /// The sleep is over. If no handler has ended it, the thread holds back again what it did before: a signal that only the sleep let
    /// through goes on waiting (and is passed on to another eligible thread), and one that only the sleep held back comes now.
    /// A handler's frame has that mask already.
    pub(crate) fn wakes(&self, at: &mut At<'_, Top>, tid: Tid, thread: &Thread<S>) {
        let orphan = self.all.with(at, |all, at| {
            let for_process = all.for_process;
            let one = all.one_mut(tid);
            if one.taken.is_some() {
                return SignalSet::EMPTY;
            }
            let Some(before) = one.before.take() else {
                return SignalSet::EMPTY;
            };
            if wrong!(ASleepKeepsItsMask) {
                return SignalSet::EMPTY;
            }
            let prev = one.held_back;
            let next = MaskChange::Set.of(prev, before);
            one.held_back = next;
            if one.has_any_after_mask(for_process) && !wrong!(UnblockDoesntLook) {
                thread.post(at, SIGNAL)
            }
            for_process.and(next.without(prev))
        });
        self.pass_on_signals(at, tid, orphan);
    }
    /// The thread takes the next signal that waits for it and does something. The rest go on waiting.
    ///
    /// Taking it and ending the process is one step.
    pub(crate) fn takes(&self, at: &mut At<'_, Top>, tid: Tid, process: &Process<S>) -> Next {
        let end = |signal| Status::Signalled(signal).into();
        if wrong!(TakenBeforeItEnds) {
            let next = self.all.with(at, |all, _| all.takes(tid));
            if let Next::Ends(signal) = next {
                process.end_as(at, end(signal))
            }
            return next;
        }
        self.all.with(at, |all, at| {
            let next = all.takes(tid);
            if let Next::Ends(signal) = next {
                process.end_as(at, end(signal))
            }
            next
        })
    }
    /// Takes the next signal during an interrupted wait. If a handler is to run, keeps it in `taken`
    /// and re-posts `SIGNAL` so `on_the_way_out` delivers it before returning to user mode.
    pub(crate) fn takes_for_wait(
        &self,
        at: &mut At<'_, Top>,
        tid: Tid,
        process: &Process<S>,
        thread: &Thread<S>,
    ) -> WaitSignal {
        let end = |signal| Status::Signalled(signal).into();
        self.all.with(at, |all, at| match all.takes(tid) {
            Next::Nothing => WaitSignal::Nothing,
            Next::Ends(signal) => {
                process.end_as(at, end(signal));
                WaitSignal::Ends(signal)
            }
            Next::Runs(taken) => {
                let held_back = {
                    let one = all.one_mut(tid);
                    one.taken = Some(taken);
                    one.held_back
                };
                thread.post(at, SIGNAL);
                let rest = all.for_process.without(held_back).lowest();
                let decides = match rest {
                    Some(next) if wrong!(TheLastSignalDecides) => *all.actions.of(next),
                    _ => taken.action,
                };
                let restarts = decides.flags.has(SigActionFlag::RESTART);
                WaitSignal::Runs(if restarts {
                    Then::Again
                } else {
                    Then::Interrupted
                })
            }
        })
    }
    /// Takes only a pending unblocked signal that ends the process, leaving caught signals waiting.
    pub(crate) fn takes_fatal<H: Level>(
        &self,
        at: &mut At<'_, H>,
        tid: Tid,
        process: &Process<S>,
    ) -> Option<Signal> {
        self.all.with(at, |all, at| {
            let signal = all.takes_fatal(tid)?;
            process.end_as(at, Status::Signalled(signal).into());
            Some(signal)
        })
    }
    /// Checks for a pending unblocked fatal signal; if found, ends `process` and returns `Err(sig)`.
    /// Otherwise marks `tid` as [`CanTake::OnlyFatal`] and takes the first portion of passing on any
    /// unblocked `for_process` signals in the same `SignalsL` hold, returning `Ok(changed)` (`true` if
    /// `can_take` changed from `Any` to `OnlyFatal`). Finishes any >64-thread pass-on after releasing
    /// `SignalsL`.
    pub(crate) fn takes_fatal_or_only_fatal<H: Level>(
        &self,
        at: &mut At<'_, H>,
        tid: Tid,
        process: &Process<S>,
    ) -> Result<bool, Signal> {
        let owner = self.owner();
        let result = self.all.with(at, |all, at| {
            if let Some(signal) = all.takes_fatal(tid) {
                process.end_as(at, Status::Signalled(signal).into());
                return Err(signal);
            }
            let for_process = all.for_process;
            let (changed, open) = {
                let one = all.one_mut(tid);
                let changed = one.can_take == CanTake::Any;
                one.can_take = CanTake::OnlyFatal;
                (changed, for_process.without(one.held_back))
            };
            let more = if open.is_empty() || wrong!(NobodyPassesItOn) {
                None
            } else {
                let mut budget = Budget::ONE_HOLD;
                all.step_pass_on(at, owner, None, open, tid, &mut budget)
            };
            Ok((changed, more))
        });
        match result {
            Err(signal) => Err(signal),
            Ok((changed, more)) => {
                self.finish_local_walk(at, more);
                Ok(changed)
            }
        }
    }
    /// Restores `tid` to [`CanTake::Any`] after an uninterruptible wait and re-posts `SIGNAL` if
    /// any unblocked signal waits, all in one `SignalsL` hold.
    pub(crate) fn leave_only_fatal<H: Level>(
        &self,
        at: &mut At<'_, H>,
        tid: Tid,
        thread: &Thread<S>,
    ) {
        self.all.with(at, |all, at| {
            let for_process = all.for_process;
            let one = all.one_mut(tid);
            one.can_take = CanTake::Any;
            if one.taken.is_some() || one.has_any(for_process) {
                thread.post(at, SIGNAL);
            }
        })
    }
    /// Applies a handler's signal mask (`old | action.mask | (signal unless SA_NODEFER)` without
    /// unstoppable signals). Called only AFTER the frame is written into user memory.
    pub(crate) fn apply_handler_mask(
        &self,
        at: &mut At<'_, Top>,
        tid: Tid,
        signal: Signal,
        action: &SigAction,
    ) {
        let orphan = self.all.with(at, |all, _| {
            let for_process = all.for_process;
            let one = all.one_mut(tid);
            let prev = one.held_back;
            let mut next = if wrong!(AHandlersMaskIsForgotten) {
                prev
            } else {
                prev.with(action.mask)
            };
            if !action.flags.has(SigActionFlag::NODEFER) {
                next = next.with(signal.into());
            }
            next = next.without(SignalSet::unstoppable());
            one.held_back = next;
            one.before = None;
            for_process.and(next.without(prev))
        });
        self.pass_on_signals(at, tid, orphan);
    }
    /// Restores the signal mask on `rt_sigreturn`, stripping SIGKILL/SIGSTOP, posts `SIGNAL`
    /// if a newly unblocked signal waits, and passes on any newly blocked `for_process` signals.
    pub(crate) fn restore_mask(
        &self,
        at: &mut At<'_, Top>,
        tid: Tid,
        mask: SignalSet,
        thread: &Thread<S>,
    ) {
        let orphan = self.all.with(at, |all, at| {
            let for_process = all.for_process;
            let one = all.one_mut(tid);
            let prev = one.held_back;
            let kept = if wrong!(KillCanBeHeldBack) {
                mask
            } else {
                mask.without(SignalSet::unstoppable())
            };
            one.held_back = kept;
            if (one.taken.is_some() || one.has_any_after_mask(for_process))
                && !wrong!(NobodyLooksAfterAHandler)
            {
                thread.post(at, SIGNAL);
            }
            for_process.and(kept.without(prev))
        });
        self.pass_on_signals(at, tid, orphan);
    }
    /// Forces `SIGSEGV` when frame setup fails (`failed_signal = Some(sig)`) or `rt_sigreturn` fails
    /// (`failed_signal = None`). If `SIGSEGV` itself failed, or `SIGSEGV` is blocked, ignored, or
    /// default, ends the process immediately and returns `None`; otherwise takes `SIGSEGV`'s handler
    /// (honoring `SA_RESETHAND`) and returns `Some(Taken)` (keeping the old mask intact!).
    pub(crate) fn force_sigsegv(
        &self,
        at: &mut At<'_, Top>,
        tid: Tid,
        process: &Process<S>,
        failed_signal: Option<Signal>,
        code: SigCode,
        addr: Word,
    ) -> Option<Taken> {
        self.all.with(at, |all, at| {
            let recursive = failed_signal == Some(Signal::SIGSEGV);
            if !recursive && all.has_handler(tid, Signal::SIGSEGV) {
                let action = all.take_action(Signal::SIGSEGV);
                return Some(Taken {
                    signal: Signal::SIGSEGV,
                    action,
                    info: TakenInfo::Fault { code, addr },
                });
            }
            process.end_as(at, Status::Signalled(Signal::SIGSEGV).into());
            None
        })
    }
    /// Queues a forced `SIGSEGV` into `taken` and posts `SIGNAL` for `on_the_way_out` (used by
    /// `rt_sigreturn` when reading or validating the frame fails). Returns `true` if a `SIGSEGV`
    /// handler will run, or `false` if the process was ended.
    pub(crate) fn queue_sigsegv(
        &self,
        at: &mut At<'_, Top>,
        tid: Tid,
        process: &Process<S>,
        thread: &Thread<S>,
        code: SigCode,
        addr: Word,
    ) -> bool {
        self.all.with(at, |all, at| {
            if all.has_handler(tid, Signal::SIGSEGV) {
                let action = all.take_action(Signal::SIGSEGV);
                all.one_mut(tid).taken = Some(Taken {
                    signal: Signal::SIGSEGV,
                    action,
                    info: TakenInfo::Fault { code, addr },
                });
                thread.post(at, SIGNAL);
                true
            } else {
                process.end_as(at, Status::Signalled(Signal::SIGSEGV).into());
                false
            }
        })
    }
    /// Gives back what the thread has held back until now. If one waits that it no longer does, it takes that before it goes on.
    /// Any `for_process` signal newly blocked is passed on to another thread that lets it through.
    pub(crate) fn changes_mask(
        &self,
        at: &mut At<'_, Top>,
        tid: Tid,
        change: Option<(MaskChange, SignalSet)>,
        thread: &Thread<S>,
    ) -> SignalSet {
        let (old, orphan) = self.all.with(at, |all, at| {
            let for_process = all.for_process;
            let one = all.one_mut(tid);
            let old = one.held_back;
            let mut orphan = SignalSet::EMPTY;
            if let Some((how, these)) = change {
                let next = how.of(old, these);
                one.held_back = next;
                if one.has_any_after_mask(for_process) && !wrong!(UnblockDoesntLook) {
                    thread.post(at, SIGNAL)
                }
                orphan = for_process.and(next.without(old));
            }
            (old, orphan)
        });
        self.pass_on_signals(at, tid, orphan);
        old
    }
    /// Advances a [`Walk`] for this process by at most `budget` thread visits.
    pub(crate) fn step_walk<H: Level>(
        &self,
        at: &mut At<'_, H>,
        process: &Process<S>,
        walk: Walk,
        budget: &mut Budget,
    ) -> Result<Option<Walk>, Unwritten> {
        let owner = self.owner();
        self.all.with(at, |all, at| {
            let (now, more) = all.step_walk(at, owner, walk, budget);
            now.happens_to(at, process)?;
            Ok(more)
        })
    }
    /// Sends a signal to one thread or to a whole process, finishing any >64-thread walk in portions.
    pub(crate) fn gets<H: Level>(
        &self,
        at: &mut At<'_, H>,
        process: &Process<S>,
        signal: Signal,
        to: To,
    ) -> Result<(), Unwritten> {
        self.goes_on(at, process, Walk::deliver(self, signal, to))
    }
}
/// The signal would stop the process.
pub(crate) struct Unwritten;

tests_beside!();
