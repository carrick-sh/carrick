//! Signals: who gets one, and what a program wants done with it.
//!
//! A program can say what it wants, and hear what it has said. A signal ends its process, stops it or lets it go on, does nothing, or runs a
//! handler.
//!
//! **A thread stands still in two places,** if its process has to: in a call's wait ([`waits`]), and on the way out to its program. In both it
//! has given back whatever it holds in the kernel. [`breathe`], [`wait_until_fatal`] and [`comes_first`] only leave its alert for the way out.
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    CpuOf, Fits, LengthOf, LinuxRegs, Place, PlaceOrNull, RoomFor, arguments,
    family::{HasStood, Look, Member, ProcSyscall, Remains},
    fewer_in_the_model,
    linux::{Early, LinuxThread},
    news, tests_beside,
};
use carrick_arch::{Arch, UserVa};
use carrick_kernel::{Cx, Process, Thread, Trouble};
use carrick_linux_abi::{
    Cpu, Does, Errno, LastFault, MaskChange, Pid, SigAction, SigStack, Signal, SignalSet, Tid,
    Whom, Word,
};
use carrick_mem::Sys;
use carrick_sync::{
    Alerts, At, Current, Ended, Killed, Law, Level, Locked, MayWaitForever, SignalsL, Top, Until,
    wait_any,
};
use carrick_wire::{Count, must, stop, wrong};
use deliver::FrameRoom;
use state::{Next, Taken, TakenInfo, Then, WaitSignal};

mod deliver;
pub(crate) mod queue;
mod state;
mod told;
mod way_back;
pub(crate) use deliver::{on_the_way_out, rt_sigreturn};
pub(crate) use state::{
    AtMost, AtWork, Brings, Budget, Comes, ForThread, FromAChild, ItsPlace, ItsWork, LiveState,
    Message, Needs, NotSent, Nth, Numbered, OfAHalt, OfProcess, Rest, RestOfSigchld, SIGNAL,
    Sender, Sent, SentToMany, SignalMasks, StillCounts, ThreadPlace, To, Walk, Whose,
    goes_on_at_once, others_go_first, until_a_signal,
};
pub(crate) use way_back::{counts, maps};

impl From<NotSent> for Early {
    fn from(why: NotSent) -> Self {
        match why {
            NotSent::TooManyWait => Errno::EAGAIN.into(),
            NotSent::NoMemory => Early::NoMemory(Errno::EAGAIN),
        }
    }
}
/// The signal ends the process. Linux also writes what the program had in its memory into a file, if it's such a signal and
/// `RLIMIT_CORE` lets it, and then the parent hears of that too: core(5). Nobody has written that.
pub(super) fn leaves_no_core<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, signal: Signal) {
    leaves_no_core_at(&mut cx.at, me, signal)
}
fn leaves_no_core_at<S: Sys, H: Level>(at: &mut At<'_, H>, me: &LinuxThread<S>, signal: Signal) {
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
/// The thread takes its signals, and if none of them ends the process, the program makes its call once more. For a fork that is so
/// whatever a handler's flags say, so it never answers EINTR.
pub(crate) fn comes_first<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Early {
    cx.me.word().take_attention();
    let (process, thread) = (cx.process(), cx.thread());
    let kernel = cx.kernel();
    match me
        .signals()
        .takes_for_wait(&mut cx.at, process, thread, kernel)
    {
        WaitSignal::Ends(signal) => {
            leaves_no_core(cx, me, signal);
            Early::Dying
        }
        WaitSignal::Runs(Then::Interrupted) if wrong!(AForkIsNeverMadeAgain) => Errno::EINTR.into(),
        // It stands on its way out, and has its alert for that again.
        WaitSignal::Runs(_) | WaitSignal::Stops | WaitSignal::HasToStand | WaitSignal::Stands => {
            Early::Again
        }
        WaitSignal::Nothing => match cx.me.word().alive() {
            Ok(()) => Early::Again,
            Err(why) => why.into(),
        },
    }
}
/// What becomes of a call whose wait has been cut short by a handler: signal(7), "Interruption of system calls and library functions
/// by signal handlers". `docs/linux.md` says which call is of which kind. One that waits for its turn only, and never for another
/// program to do something, is of no kind: it hears only a signal that ends its process.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Cut {
    /// With `SA_RESTART` it's made again, and otherwise it answers EINTR.
    Restarts,
    /// It answers EINTR, whatever the handler's flags say.
    Interrupted,
}
impl Cut {
    fn answers(self, then: Then) -> Early {
        match (self, then) {
            (Cut::Restarts, Then::Again) if wrong!(RestartIsForgotten) => Errno::EINTR.into(),
            (Cut::Restarts, Then::Again) => Early::Again,
            (Cut::Restarts, Then::Interrupted) if wrong!(EveryCallIsMadeAgain) => Early::Again,
            (Cut::Interrupted, Then::Again) if wrong!(ASleepGoesOnBehindItsHandler) => Early::Again,
            (Cut::Restarts, Then::Interrupted) | (Cut::Interrupted, _) => Errno::EINTR.into(),
        }
    }
}
/// Why one try of a call has come to nothing.
pub(crate) enum NotYet {
    /// It has waited, and nothing has happened yet.
    Ended(Ended),
    Early(Early),
}
impl From<Ended> for NotYet {
    fn from(why: Ended) -> Self {
        NotYet::Ended(why)
    }
}
impl<Why: Into<Early>> From<Why> for NotYet {
    fn from(why: Why) -> Self {
        NotYet::Early(why.into())
    }
}
impl NotYet {
    /// For the wait for a lock, which only a kill ends.
    pub(crate) fn without_a_signal(self) -> Early {
        match self {
            NotYet::Early(why) => why,
            NotYet::Ended(Ended::Killed(why)) => why.into(),
            NotYet::Ended(Ended::Attention(_) | Ended::TimedOut) => {
                stop("only a kill ends the wait for a lock")
            }
        }
    }
}
/// How every call of Linux waits. `once` waits [until a signal comes](until_a_signal), and may run several times. So it gives back all
/// that it holds, and begins anew each time. If a part is done, that is its result.
///
/// What is there wins over a signal, also if it came a moment later. So a call that a signal has woken looks once more. The alert still
/// stands by then, and with one no wait sleeps.
///
/// The thread takes the signal here, before the call has its answer, because the first one that it takes says what that is.
///
/// If the process has to stand, it does so here, and then tries again: signal(7), "Interruption of system calls and library functions by stop
/// signals".
pub(crate) fn waits<S: Sys, T>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    cut: Cut,
    once: impl FnMut(&mut Cx<'_, S>) -> Result<T, NotYet>,
) -> Result<T, Early> {
    waits_unless_it_stands(cx, me, (cut, BehindAStop::GoesOn), once).map_err(|end| match end {
        OrStood::Early(why) => why,
        OrStood::Stood => stop("only a call that is made again ends with a stop"),
    })
}
/// What a call does once its process stood in the middle of it, and goes on.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BehindAStop {
    /// It waits on.
    GoesOn,
    /// It ends there with [`OrStood::Stood`], because its caller has something to do before it's made again, or before it's over.
    IsMadeAgain,
}
/// Why a wait has ended without what it waited for.
pub(crate) enum OrStood {
    Early(Early),
    /// Its process stood and goes on, and no signal ends the call.
    Stood,
}
impl<Why: Into<Early>> From<Why> for OrStood {
    fn from(why: Why) -> Self {
        OrStood::Early(why.into())
    }
}
/// [`waits`], for a call that says what it does behind a stop.
pub(crate) fn waits_unless_it_stands<S: Sys, T>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (cut, behind): (Cut, BehindAStop),
    mut once: impl FnMut(&mut Cx<'_, S>) -> Result<T, NotYet>,
) -> Result<T, OrStood> {
    loop {
        let mut end = once(cx);
        if let Err(NotYet::Ended(Ended::Attention(_))) = end
            && !wrong!(ASignalWinsOverWhatIsThere)
        {
            end = once(cx)
        }
        match end {
            Ok(got) => return Ok(got),
            Err(NotYet::Early(why)) => return Err(why.into()),
            Err(NotYet::Ended(Ended::Killed(why))) => return Err(why.into()),
            Err(NotYet::Ended(Ended::TimedOut)) => stop("no call has a time limit yet"),
            Err(NotYet::Ended(Ended::Attention(_))) => {}
        }
        match next_for_a_wait(cx, me)? {
            Awake::Ends(signal) => {
                leaves_no_core(cx, me, signal);
                return Err(Early::Dying.into());
            }
            // It runs on the way out, over the call as it stands then.
            Awake::Runs(then) => return Err(cut.answers(then).into()),
            Awake::Stood if behind == BehindAStop::IsMadeAgain => return Err(OrStood::Stood),
            // Another thread of the process was faster, and nothing has happened to this one. Or all of them stood, and go on.
            Awake::Stood | Awake::Nothing => {}
        }
    }
}
/// What a thread goes on with after its look, once it needn't stand any more.
enum Awake {
    Nothing,
    /// The same, and the thread stood before that.
    Stood,
    Ends(Signal),
    Runs(Then),
}
/// What a wait hears of a signal. The thread takes its alert before each look, so whoever tells it something behind that ends its next sleep.
fn next_for_a_wait<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<Awake, Killed> {
    let member = &me.process.family.member;
    let kernel = cx.kernel();
    let looks = |at: &mut At<'_, Top>, process: &Process<S>, thread: &Thread<S>| match me
        .signals()
        .takes_for_wait(at, process, thread, kernel)
    {
        WaitSignal::Nothing => Look::Got(None),
        WaitSignal::Ends(signal) => Look::Got(Some(Awake::Ends(signal))),
        WaitSignal::Runs(then) => Look::Got(Some(Awake::Runs(then))),
        WaitSignal::Stops => Look::Stops,
        WaitSignal::HasToStand => Look::HasToStand,
        WaitSignal::Stands => Look::Stands,
    };
    let (came, stood) = member.stands_or_goes_on(cx, me.family.called.nth(), looks)?;
    Ok(came.unwrap_or(match stood {
        HasStood::Yes => Awake::Stood,
        HasStood::No => Awake::Nothing,
    }))
}
/// The same on the way out, where the thread takes a signal to run its handler.
enum Leaving {
    Nothing,
    Ends(Signal),
    Runs(Taken),
}
fn next_on_the_way_out<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<Leaving, Killed> {
    let member = &me.process.family.member;
    #[cfg(carrick_planted)]
    let mut has_stood = false;
    let kernel = cx.kernel();
    let looks = |at: &mut At<'_, Top>, process: &Process<S>, _: &Thread<S>| match me
        .signals()
        .takes(at, process, kernel)
    {
        #[cfg(carrick_planted)]
        Next::Runs(_) if has_stood && wrong!(ASignalDuringTheStopIsForgotten) => {
            Look::Got(Leaving::Nothing)
        }
        Next::Nothing => Look::Got(Leaving::Nothing),
        Next::Ends(signal) => Look::Got(Leaving::Ends(signal)),
        Next::Runs(taken) => Look::Got(Leaving::Runs(taken)),
        Next::Stops => Look::Stops,
        Next::HasToStand => {
            #[cfg(carrick_planted)]
            {
                has_stood = true
            }
            Look::HasToStand
        }
        Next::Stands => Look::Stands,
    };
    let (next, _) = member.stands_or_goes_on(cx, me.family.called.nth(), looks)?;
    Ok(next)
}

/// Consumes any pending unblocked fatal signal, ends `process`, and accounts for any unwritten core.
#[cfg(carrick_planted)]
fn take_fatal_at<S: Sys, H: Level>(
    at: &mut At<'_, H>,
    me: &LinuxThread<S>,
    process: &Process<S>,
) -> Option<Signal> {
    let signal = me.signals().takes_fatal(at, process)?;
    leaves_no_core_at(at, me, signal);
    Some(signal)
}
/// For a personality-neutral object-page wait: ends `process` if a fatal signal is pending.
#[cfg(carrick_planted)]
pub(crate) fn take_fatal_for_page<S: Sys>(
    at: &mut At<'_, carrick_sync::Drain>,
    me: &LinuxThread<S>,
    process: &Process<S>,
) -> bool {
    take_fatal_at(at, me, process).is_some()
}
/// Waits for a short kernel turn (such as a folder's position lock) or a file operation that only
/// a signal ending the process may cut short. A caught signal is left pending for the way out, and
/// the wait resumes.
pub(crate) fn wait_until_fatal<S: Sys, W: AtWait<S>, T>(
    at: &mut W,
    me: &LinuxThread<S>,
    mut once: impl FnMut(&mut W, Fatal) -> Result<T, Ended>,
) -> Result<T, Early> {
    let mut changed_only_fatal = false;
    let done = loop {
        match once(at, Fatal(until_a_signal())) {
            Ok(got) => break Ok(got),
            Err(Ended::Killed(why)) => break Err(why.into()),
            Err(Ended::TimedOut) => stop("a turn wait has no time limit"),
            Err(Ended::Attention(_)) => {
                // Clear before inspecting so the next wait sleeps if only a caught signal waits,
                // while any subsequent fatal signal posts a fresh alert. Marking `OnlyFatal` and
                // passing on caught `for_process` signals happen in one `SignalsL` hold.
                let outcome = at.with_wait(|tok, current, process, _| {
                    current.word().take_attention();
                    match me.signals().takes_fatal_or_only_fatal(tok, process) {
                        Err(signal) => {
                            leaves_no_core_at(tok, me, signal);
                            Err(signal)
                        }
                        Ok(changed) => Ok(changed),
                    }
                });
                match outcome {
                    Err(_) => break Err(Early::Dying),
                    Ok(changed) => changed_only_fatal |= changed,
                }
            }
        }
    };
    if changed_only_fatal {
        at.with_wait(|tok, _, _, thread| me.signals().leave_only_fatal(tok, thread));
    }
    done
}

/// A call that may go on for long and doesn't wait gives way here, and hears only a signal that
/// ends the process. A signal with a handler is left pending (with its alert kept) so the call
/// finishes or answers its part before the handler runs on the way out.
pub(crate) fn breathe<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<(), Early> {
    cx.breathe()?;
    if wrong!(LongCallIsDeafToSignals) {
        return Ok(());
    }
    if wrong!(ABreathTakesAHandlersSignal) {
        if cx.me.word().take_attention() != Alerts::NONE {
            let (process, thread) = (cx.process(), cx.thread());
            let kernel = cx.kernel();
            match me
                .signals()
                .takes_for_wait(&mut cx.at, process, thread, kernel)
            {
                WaitSignal::Nothing
                | WaitSignal::Stops
                | WaitSignal::HasToStand
                | WaitSignal::Stands => {}
                WaitSignal::Ends(signal) => {
                    leaves_no_core(cx, me, signal);
                    return Err(Early::Dying);
                }
                WaitSignal::Runs(_) => return Err(Errno::EINTR.into()),
            }
        }
        return Ok(());
    }
    let process = cx.process();
    if let Some(signal) = me.signals().takes_fatal(&mut cx.at, process) {
        leaves_no_core(cx, me, signal);
        return Err(Early::Dying);
    }
    Ok(())
}
/// The program has made a mistake, and the CPU says so. This thread gets the signal at once, before any other, and nobody else can take it:
/// signal(7). If the program has no handler for it, or ignores it or holds it back, the signal ends it, also if it's process 1 (#4698, fact
/// 19). Otherwise the handler finds the program where it has made the mistake, and that's where it goes on after it *(record:
/// `faults-order`)*.
pub(crate) fn by_mistake<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, trouble: Trouble)
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    let before = me.signal.last_fault(&mut cx.at);
    let regs = cx.regs().clone();
    let mut mistake = None;
    cx.extra(|extra| mistake = Some(regs.mistake(trouble, extra, before)));
    let mistake = must(mistake, "every mistake is one of Linux's");
    me.signal.shows(&mut cx.at, mistake.shows);
    if wrong!(TheHandlerSkipsTheInstruction)
        && let Some(behind) = UserVa::new(carrick_arch::UserRegs::pc(&regs).wrapping_add(4))
    {
        cx.regs().goes_on_at(behind)
    }
    let (process, thread) = (cx.process(), cx.thread());
    let info = TakenInfo::Fault {
        code: mistake.code,
        addr: mistake.address,
    };
    let has_handler =
        (me.signals()).queues_a_mistake(&mut cx.at, process, thread, mistake.signal, info);
    if !has_handler {
        leaves_no_core(cx, me, mistake.signal)
    }
}
/// Whoever writes, for the moment when nobody reads any more.
pub(crate) struct Writer<'a, S: Sys> {
    signals: &'a OfProcess<S>,
    process: &'a Process<S>,
    nth: Nth,
    /// The writer's process.
    pid: Pid,
}
impl<'a, S: Sys> Writer<'a, S> {
    pub(crate) fn new(cx: &Cx<'a, S>, me: &'a LinuxThread<S>) -> Self {
        Writer {
            signals: &me.process.family.member.signals,
            process: cx.process(),
            nth: me.family.called.nth(),
            pid: me.process.family.member.pid(),
        }
    }
    /// The thread gets SIGPIPE, and if it lives on, its call answers EPIPE: pipe(7). It gets the signal too if the answer is how
    /// much went in before.
    pub(crate) fn finds_nobody<H: Level>(&self, at: &mut At<'_, H>) {
        if !wrong!(NobodyHearsOfABrokenPipe) {
            self.hears(at, Signal::SIGPIPE)
        }
    }
    /// The thread gets a signal for its own call. It has sent this itself, as far as anybody hears *(records: `who_sent`, `writes_files`)*.
    pub(crate) fn hears<H: Level>(&self, at: &mut At<'_, H>, signal: Signal) {
        let message = Message {
            signal,
            to: To::Thread(self.nth),
            from: Sender::Process(self.pid).into(),
        };
        (self.signals).gets(at, self.process, message)
    }
}

/// What a thread has said that nobody else ever asks for.
pub(crate) struct OfThread<S: Sys> {
    said: Locked<Said<S>, SignalsL, S>,
}
/// What a frame says of its thread, beside the registers.
#[derive(Clone, Copy)]
struct InAFrame {
    stack: SigStack,
    fault: LastFault,
}
struct Said<S: Sys> {
    /// Another stack for its handlers.
    stack: SigStack,
    /// What the CPU has said about its last mistake. It stays for ever: a new thread and a child begin with it, and so does the next program.
    last_fault: LastFault,
    /// Per-thread scratch buffer for one signal frame, lazily allocated on first handler or
    /// `rt_sigreturn` and freed on exit or `execve` (never copied on `fork`).
    frame_room: Option<FrameRoom<S>>,
}
impl<S: Sys> Law for Said<S> {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Default for OfThread<S> {
    fn default() -> Self {
        let said = Locked::new(Said {
            stack: SigStack::NONE,
            last_fault: LastFault::NONE,
            frame_room: None,
        });
        OfThread { said }
    }
}
impl<S: Sys> OfThread<S> {
    /// For the next program. The other stack was in the memory of the old one, so it goes: sigaltstack(2). One flag stays, see
    /// [`SigStack::disabled`]. The thread's frame buffer is freed too until the new program needs one.
    pub(crate) fn begin_again(&self, at: &mut At<'_, Top>) {
        let old_room = self.said.with(at, |said, _| {
            if !wrong!(TheOtherStackStays) {
                said.stack = if wrong!(AnExecForgetsAFlag) {
                    SigStack::NONE
                } else {
                    said.stack.disabled()
                }
            }
            said.frame_room.take()
        });
        drop(old_room);
    }
    /// For the first thread of a child: fork(2), sigaltstack(2). The child takes its own frame buffer lazily when needed.
    pub(crate) fn copy(&self, at: &mut At<'_, Top>) -> Self {
        if wrong!(AChildHasNoOtherStack) {
            return OfThread::default();
        }
        let InAFrame {
            stack,
            fault: last_fault,
        } = self.for_a_frame(at);
        let said = Locked::new(Said {
            stack,
            last_fault,
            frame_room: None,
        });
        OfThread { said }
    }
    /// For another thread of the process. Two can't have one other stack, so it begins without: sigaltstack(2).
    pub(crate) fn beside(&self, at: &mut At<'_, Top>) -> Self {
        if wrong!(ANewThreadHasItsMakersStack) {
            return self.copy(at);
        }
        let said = Locked::new(Said {
            stack: SigStack::NONE,
            last_fault: self.last_fault(at),
            frame_room: None,
        });
        OfThread { said }
    }
    fn last_fault(&self, at: &mut At<'_, Top>) -> LastFault {
        if wrong!(NobodyKnowsTheLastFault) {
            return LastFault::NONE;
        }
        self.said.with(at, |said, _| said.last_fault)
    }
    fn shows(&self, at: &mut At<'_, Top>, fault: LastFault) {
        self.said.with(at, |said, _| said.last_fault = fault)
    }
    /// Both in one hold.
    fn for_a_frame(&self, at: &mut At<'_, Top>) -> InAFrame {
        self.said.with(at, |said, _| InAFrame {
            stack: said.stack,
            fault: said.last_fault,
        })
    }
    pub(super) fn disarm_stack(&self, at: &mut At<'_, Top>) {
        self.said.with(at, |said, _| said.stack = SigStack::NONE)
    }
    pub(super) fn restore_stack<C: Cpu>(
        &self,
        at: &mut At<'_, Top>,
        check_sp: Word,
        from_frame: SigStack,
    ) {
        self.said.with(at, |said, _| {
            if !said.stack.is_under(check_sp)
                && let Ok(kept) = from_frame.kept::<C>()
            {
                said.stack = kept;
            }
        })
    }
    fn take_room(&self, at: &mut At<'_, Top>) -> Option<FrameRoom<S>> {
        self.said.with(at, |said, _| said.frame_room.take())
    }
    fn put_room(&self, at: &mut At<'_, Top>, room: FrameRoom<S>) {
        let replaced = self.said.with(at, |said, _| said.frame_room.replace(room));
        drop(replaced);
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
    let from = Sender::Process(me.process.family.member.pid());
    send(cx, me, (whom, to), args.signal.read(), from.into())
}
/// Nobody there (ESRCH) comes before a bad signal (EINVAL). Whoever has ended and hasn't been waited for is still there, and does
/// nothing with it.
fn send<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (whom, to): (Whom, To),
    signal: Result<Option<Signal>, Errno>,
    from: Brings,
) -> Result<(), Early> {
    if wrong!(ABadSignalComesFirst) {
        signal?;
    }
    let to_send = signal.ok().flatten();
    let member = &me.process.family.member;
    if !member.sends_as(&mut cx.at, whom, to_send, to, from)? {
        return Err(Errno::ESRCH.into());
    }
    signal?;
    Ok(())
}
arguments! {
    pub(crate) struct TkillArgs {
        thread: Tid | EINVAL,
        signal: Option<Signal> | EINVAL,
    }
}
/// tkill(2). No such number is EINVAL. Then it goes like `kill`: nobody there (ESRCH) comes before a bad signal (EINVAL).
pub(crate) fn tkill<S: Sys>(
    at: &mut At<'_, Top>,
    member: &Member<S>,
    args: TkillArgs,
) -> Result<(), Early> {
    let thread = args.thread.read()?;
    let from = Sender::ToOneThread(member.pid());
    send_to_thread(at, member, (None, thread), args.signal.read(), from.into())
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
    at: &mut At<'_, Top>,
    member: &Member<S>,
    args: TgkillArgs,
) -> Result<(), Early> {
    let (first, thread) = (args.process.read()?, args.thread.read()?);
    let process = (!wrong!(AnyProcessHasTheThread)).then_some(first);
    let from = Sender::ToOneThread(member.pid());
    send_to_thread(
        at,
        member,
        (process, thread),
        args.signal.read(),
        from.into(),
    )
}
/// As [`send`], for one thread, found and reached in one hold of the family's lock.
fn send_to_thread<S: Sys>(
    at: &mut At<'_, Top>,
    member: &Member<S>,
    (process, thread): (Option<Tid>, Tid),
    signal: Result<Option<Signal>, Errno>,
    from: Brings,
) -> Result<(), Early> {
    if wrong!(ABadSignalComesFirst) {
        signal?;
    }
    if !member.sends_to_one(at, (process, thread), signal.ok().flatten(), from)? {
        return Err(Errno::ESRCH.into());
    }
    signal?;
    Ok(())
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
/// For SIGCHLD an action also says what remains of a child that ends: [`Remains`].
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
    pub(crate) struct RtSigsuspendArgs {
        mask: Place<SignalSet>,
        mask_len: LengthOf<SignalSet>,
    }
}
/// sigsuspend(2), with a second argument that only the kernel knows: how long the mask is (EINVAL). That comes before the mask itself
/// (EFAULT).
///
/// The thread holds back `mask` for as long as it sleeps, and while its handler runs that and what the handler adds. Behind the handler it
/// holds back what it did before. A shell waits for its children like this. So no signal may come between its look and its sleep.
///
/// If its process has to stand, the call is made again once that goes on. In between the thread holds back what it did before the call. So a handler runs
/// that only `mask` held up, and the call sleeps on behind it *(record: `stopmatrix-edges`)*.
pub(crate) fn rt_sigsuspend<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: RtSigsuspendArgs,
) -> Result<(), Early> {
    args.mask_len.read()?;
    let these = args.mask.read().get(cx)?;
    let thread = cx.thread();
    me.signals().suspends(&mut cx.at, these, thread);
    let behind = if wrong!(AStopKeepsTheMaskOfACall) {
        BehindAStop::GoesOn
    } else {
        BehindAStop::IsMadeAgain
    };
    match waits_unless_it_stands(cx, me, (Cut::Interrupted, behind), sleeps_for_nothing) {
        Ok(()) => Ok(()),
        Err(OrStood::Early(why)) => Err(why),
        Err(OrStood::Stood) => {
            let thread = cx.thread();
            me.signals().wakes(&mut cx.at, thread);
            Err(Early::Again)
        }
    }
}
/// pause(2). Only x86-64 has it, and elsewhere the C library asks `rt_sigsuspend` or `ppoll`.
///
/// It sleeps until a handler has run, and there is no other answer than EINTR. A signal that does nothing doesn't end it.
pub(crate) fn pause<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<(), Early> {
    waits(cx, me, Cut::Interrupted, sleeps_for_nothing)
}
fn sleeps_for_nothing<S: Sys>(cx: &mut Cx<'_, S>) -> Result<(), NotYet> {
    let slept = wait_any(&mut cx.at, &cx.me, &[], until_a_signal());
    Ok(slept.map(|_| stop("it waits for nothing, and that has come"))?)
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
