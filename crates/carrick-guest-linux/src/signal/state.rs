//! What signals are to one process: what it wants done with each, what each thread holds back, and what waits.
//!
//! It knows nothing of registers, of calls or of a program's memory: `signal.rs` and `signal/deliver.rs` have those. So the loom
//! model `families` in `carrick-kernel` can run this very file beside Linux's own family, by its path. Whatever this takes from
//! its own crate comes through the first `use`, and the model has something there that goes by the same name.
use super::{
    Member, ProcSyscall, Remains, fewer_in_the_model,
    news::{News, Watches},
    tests_beside,
    told::{self, Ear},
    wrong,
};
use carrick_arch::Ticks;
use carrick_kernel::{
    AllStand, CpuSet, Halt, Kernel, Kill, Moment, Moved, Process, Stood, Thread, Usage, Was,
};
use carrick_linux_abi::{
    AtItsParentsEnd, ChildDid, ChildNews, Does, Interval, Limit, MaskChange, Pid, SaidInfo,
    SigAction, SigActionFlag, SigCode, SigInfo, Signal, SignalSet, Status, ThreadName, Uid, Word,
};
use carrick_mem::{Array, Lone, Loose, Map, Pooled, Ref, Rows, Sys, TakeError, Vacant};
use carrick_sync::{
    Alert, Alerts, At, Drain, FamilyL, Law, Level, Locked, Meter, Node, Observer, Rang, SignalsL,
    Timer, TimerL, Top, Until, WhichWork,
};
use carrick_wire::{InARow, check, must};
use core::{mem, time::Duration};

/// How many looks one hold of `SignalsL` or `FamilyL` has: at a thread, at a process, or at the start of a [`Walk`]. No hold may take
/// more than 6,000 steps, because it is a spinlock.
///
/// In the model that is one start and one thread. With less, nobody would ever be told in the hold in which a signal is sent, and no model
/// could notice what goes wrong there.
const PORTION: usize = 1 + fewer_in_the_model!(63);

/// How many looks are left in this hold. Whoever takes the lock makes one, and everybody who does something in that hold spends from the
/// same one, for however many processes.
///
/// Whoever sends a real-time signal, or says something with one, also has room here for all who may get it in this hold. Memory is taken before any
/// lock.
pub(crate) struct Budget<S: Sys> {
    /// Bare: a count of looks.
    looks: usize,
    /// For those that wait each with its own: real-time ones, and whatever brings what a program has said. Empty if nobody has brought any.
    rooms: Loose<Signal, TakenInfo, S>,
    /// So many real-time signals may wait for whoever gets this one: `RLIMIT_SIGPENDING` in getrlimit(2). Whoever doesn't ask for it means
    /// that there is room.
    limit: Limit,
    /// It should have waited with what it says, and had no place. So nobody has it, for this reason.
    was_refused: Option<NotSent>,
}
impl<S: Sys> Budget<S> {
    pub(crate) fn of_one_hold() -> Self {
        Budget::with(Self::looks_of_one_hold())
    }
    /// Bare: a count of looks.
    fn looks_of_one_hold() -> usize {
        /// A quarter less, for a mistake.
        const FEWER: usize = PORTION - PORTION / 4;
        if wrong!(AHoldLooksAtFewer) {
            FEWER
        } else {
            PORTION
        }
    }
    /// Bare: a count of looks.
    fn with(looks: usize) -> Self {
        Budget {
            looks,
            rooms: Loose::new(),
            limit: Limit::INFINITY,
            was_refused: None,
        }
    }
    /// The next hold looks as far as the first one, and has room for `most` who get this.
    ///
    /// If there is no memory, that is no error here. Then it's as if too many waited.
    pub(crate) fn renews(
        &mut self,
        at: &mut At<'_, Top>,
        needs: Needs,
        most: AtMost,
        brings: Brings,
    ) {
        self.looks = Self::looks_of_one_hold();
        if needs == Needs::NoRoom {
            return;
        }
        // It's plain to get them all each time. To make this faster, keep those that the last hold hasn't used.
        self.rooms = Loose::new();
        let how_many = match most {
            AtMost::One => 1,
            AtMost::AsManyAsItLooksAt => PORTION,
        };
        for _ in 0..how_many {
            let Ok(room) = Lone::new(at, brings.into()) else {
                return;
            };
            self.rooms.adds(room)
        }
    }
    /// The next one who gets the signal has this limit.
    pub(crate) fn is_for(&mut self, limit: Limit) {
        self.limit = if wrong!(NobodysQueueIsFull) {
            Limit::INFINITY
        } else {
            limit
        }
    }
    /// What the call answers if somebody should have had it and hasn't.
    pub(crate) fn says_so(&self) -> Result<(), NotSent> {
        let why = self.was_refused.filter(|_| !wrong!(AFullQueueSaysNothing));
        why.map_or(Ok(()), Err)
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.looks == 0
    }
    /// Whether there was one left. It's gone now.
    pub(crate) fn spends_one(&mut self) -> bool {
        let left = self.looks.checked_sub(1);
        self.looks = left.unwrap_or(0);
        left.is_some()
    }
}
/// Memory for one signal that waits with its own.
type Room<S> = Lone<Signal, TakenInfo, S>;
/// Whether a signal waits with memory of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Needs {
    NoRoom,
    Room,
}
impl Needs {
    pub(crate) fn new(signal: Option<Signal>, comes: Comes) -> Needs {
        match (signal, comes) {
            (Some(_), Comes::Said(_)) => Needs::Room,
            (Some(signal), Comes::Its(_)) if signal.is_real_time() => Needs::Room,
            _ => Needs::NoRoom,
        }
    }
}
/// How many can get a signal in one hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AtMost {
    One,
    AsManyAsItLooksAt,
}

/// A process's timer that goes by the time of day, and that `alarm` sets too: setitimer(2). Its place at a clock is in [`Member`], and only
/// [`Signals::sets_the_timer`] changes either.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RealTimer {
    Off,
    /// It comes at `then`. `at` is what that is by the counter, which a clock compares: `None` if the counter never gets there.
    Rings {
        at: Option<Ticks>,
        then: Moment,
        every: Duration,
    },
    /// It has rung, and stands still. Whoever takes a SIGALRM of the process's for a handler sets it again, whoever has sent that one *(record:
    /// `getitimer_again`)*.
    HasRung {
        then: Moment,
        every: Duration,
    },
}
impl RealTimer {
    /// For so long from now. `None` stops it, however often it was to come *(record: `getitimer`)*.
    fn after<S: Sys>(kernel: &Kernel<S>, Interval { every, left }: Interval) -> RealTimer {
        if left.is_zero() {
            return RealTimer::Off;
        }
        // Linux counts nanoseconds in 63 bits, and says so *(record: `getitimer_again`)*.
        let every = if wrong!(AnIntervalMayBeLonger) {
            every
        } else {
            every.min(Moment::LAST)
        };
        RealTimer::rings(kernel, kernel.moment_after(left), every)
    }
    fn rings<S: Sys>(kernel: &Kernel<S>, then: Moment, every: Duration) -> RealTimer {
        let at = kernel.deadline(then);
        RealTimer::Rings { at, then, every }
    }
    /// What a program hears of it.
    fn now<S: Sys>(self, kernel: &Kernel<S>) -> Interval {
        match self {
            RealTimer::Off => Interval::default(),
            RealTimer::Rings { then, every, .. } => {
                let left = kernel.left_until(then).unwrap_or(Duration::ZERO);
                let least = if wrong!(AnAlarmThatComesIsOff) {
                    Duration::ZERO
                } else {
                    HARDLY
                };
                let left = left.max(least);
                Interval { every, left }
            }
            RealTimer::HasRung { every, .. } => Interval {
                every,
                left: Duration::ZERO,
            },
        }
    }
}
/// Something has its time, and its signal hasn't come. With nothing left it would look like a timer that is switched off.
const HARDLY: Duration = Duration::from_micros(1);
/// A timer that goes by CPU time rings no more often than that, however short its interval is. Each ring uses CPU time itself, and the next one would
/// come before the program has done anything.
const BETWEEN_TWO_LOOKS: Duration = Duration::from_millis(1);
/// A process's timer that goes by the time that its threads work: `ITIMER_PROF` for all of it, and `ITIMER_VIRTUAL` for the program's share. Only
/// [`AtWork::changes`] changes it, together with its place at the process's gate.
///
/// It goes on by itself, whether anybody takes its signal or not *(record: `itimer_prof_threads`)*. So it's never like [`RealTimer::HasRung`].
///
/// Its moments are by the clock of what is used, which begins with the process. `then` is what the program hears of, and `at` is when it rings, in
/// ticks: then, or [`BETWEEN_TWO_LOOKS`] after the last time. When it rings, nobody is there who knows the kernel, so whoever has set it leaves that
/// here.
enum WorkTimer<S: Sys> {
    /// It doesn't ring. A program may still have named a time between two signals, and is told of it. No [`RealTimer`] keeps one *(record:
    /// `getitimer`)*.
    Off { every: Duration },
    Rings {
        by: &'static Kernel<S>,
        at: Option<Ticks>,
        then: Moment,
        every: Duration,
    },
}
impl<S: Sys> WorkTimer<S> {
    const NONE: Self = WorkTimer::Off {
        every: Duration::ZERO,
    };
    /// It rings then, but not before `earliest`.
    fn rings(by: &'static Kernel<S>, then: Moment, every: Duration, earliest: Moment) -> Self {
        let at = by.deadline(then.max(earliest));
        WorkTimer::Rings {
            by,
            at,
            then,
            every,
        }
    }
    /// What a program hears of it, which has used so much.
    fn when(&self, used: Moment) -> Interval {
        match *self {
            WorkTimer::Off { every } => Interval {
                every,
                left: Duration::ZERO,
            },
            WorkTimer::Rings { then, every, .. } => Interval {
                every,
                left: then.left_from(used).unwrap_or(HARDLY).max(HARDLY),
            },
        }
    }
}
/// Both timers of a process that go by its work.
struct WorkTimers<S: Sys> {
    all: WorkTimer<S>,
    program: WorkTimer<S>,
}
impl<S: Sys> WorkTimers<S> {
    fn of(&mut self, of: WhichWork) -> &mut WorkTimer<S> {
        match of {
            WhichWork::All => &mut self.all,
            WhichWork::Program => &mut self.program,
        }
    }
}
impl<S: Sys> Law for WorkTimers<S> {
    /// Nothing waits here.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// What a process has that wants to hear of its CPU time, from the first time that it asks for a timer that goes by that, and until it ends. Most
/// never ask, and have no memory for it.
///
/// Its lock is the one around each change of a timer and of its place at the gate: [`Kernel::enrol_for`]. Nobody has it together with that of the
/// signals.
pub(crate) struct AtWork<S: Sys> {
    /// Until it ends, the two keep each other.
    member: Ref<Member<S>>,
    timers: Locked<WorkTimers<S>, SignalsL, S>,
    all: Node<Meter, TimerL, S>,
    program: Node<Meter, TimerL, S>,
}
impl<S: Sys> Pooled for AtWork<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> AtWork<S> {
    pub(crate) fn of(member: &Ref<Member<S>>) -> Self {
        AtWork {
            member: member.clone(),
            timers: Locked::new(WorkTimers {
                all: WorkTimer::NONE,
                program: WorkTimer::NONE,
            }),
            all: Node::new(),
            program: Node::new(),
        }
    }
    /// What is left of the timer.
    pub(crate) fn left(
        &self,
        at: &mut At<'_, Top>,
        its: &ItsWork<'_, S>,
        of: WhichWork,
    ) -> Interval {
        self.beside_its_work(at, its, of, |timers, _, used| timers.of(of).when(used))
    }
    /// What is used is read in the hold that looks at the timers, and nobody can bring an older number along: a ring that came between the two would
    /// have set the timer to its next time already, and more would seem to be left than there ever was.
    fn beside_its_work<R>(
        &self,
        at: &mut At<'_, Top>,
        its: &ItsWork<'_, S>,
        of: WhichWork,
        does: impl FnOnce(&mut WorkTimers<S>, &mut At<'_, SignalsL>, Moment) -> R,
    ) -> R {
        let older = wrong!(WhatIsUsedIsReadBeforeTheHold)
            .then(|| its.moment(of, its.kernel.used(its.process, &mut at.lend())));
        self.timers.with(at, |timers, at| {
            let used =
                older.unwrap_or_else(|| its.moment(of, its.kernel.used_in_a_hold(its.process, at)));
            does(timers, at, used)
        })
    }
    /// It's set to this from now on. Says what was left of the old one. Both go by what is used in this very moment, and the call ends after it. So by
    /// what the program can know, it's never early.
    pub(crate) fn sets(
        this: &Ref<Self>,
        at: &mut At<'_, Top>,
        its: &ItsWork<'_, S>,
        of: WhichWork,
        new: Interval,
    ) -> Interval {
        let Interval { every, left } = new;
        this.beside_its_work(at, its, of, |timers, at, used| {
            let old = timers.of(of).when(used);
            let new = if left.is_zero() && wrong!(AWorkTimerThatIsOffForgetsAll) {
                WorkTimer::NONE
            } else if left.is_zero() {
                WorkTimer::Off { every }
            } else {
                WorkTimer::rings(its.kernel, used.and(left), every, used)
            };
            Self::changes(this, timers, at, its.process, (of, new));
            old
        })
    }
    /// The one place that changes a timer. Its place at the gate goes with it, in the same hold.
    fn changes(
        this: &Ref<Self>,
        timers: &mut WorkTimers<S>,
        at: &mut At<'_, SignalsL>,
        process: &Process<S>,
        (of, new): (WhichWork, WorkTimer<S>),
    ) {
        let node: fn(&Self) -> &Node<Meter, TimerL, S> = match of {
            WhichWork::All => |this| &this.all,
            WhichWork::Program => |this| &this.program,
        };
        process.forgets(at, of, node(this));
        if let WorkTimer::Rings {
            by, at: Some(when), ..
        } = new
        {
            by.enrol_for::<Self, _>(at, process, this, node, of, when)
        }
        *timers.of(of) = new
    }
    /// The process has used so much. If that is enough for the timer, this is the signal that comes. The timer goes on at once, in the same hold. So one
    /// ring brings one signal, however many times have been missed.
    ///
    /// `used` is from before this hold, and may be older than what the timer was set by. That does no harm: it only says "enough for the time that is set
    /// now", and a time that was set since then is later than it.
    fn rings(
        this: &Ref<Self>,
        at: &mut At<'_, FamilyL>,
        process: &Process<S>,
        Rang { of, used }: Rang,
    ) -> Option<Signal> {
        this.timers.with(at, |timers, at| {
            let (kernel, then, every) = match *timers.of(of) {
                WorkTimer::Rings {
                    by,
                    at: Some(when),
                    then,
                    every,
                } if used >= when || wrong!(AnOldWorkTimeRings) => (by, then, every),
                WorkTimer::Rings { .. } | WorkTimer::Off { .. } => return None,
            };
            let used = Moment::since_zero(kernel.time_of(used));
            let next = if every.is_zero() || wrong!(AWorkTimerRingsOnce) {
                WorkTimer::NONE
            } else {
                let earliest = if wrong!(AWorkTimerRingsWithoutABreak) {
                    used
                } else {
                    used.and(BETWEEN_TWO_LOOKS)
                };
                WorkTimer::rings(kernel, then.next_beat(used, every), every, earliest)
            };
            Self::changes(this, timers, at, process, (of, next));
            Some(match of {
                WhichWork::All => Signal::SIGPROF,
                WhichWork::Program => Signal::SIGVTALRM,
            })
        })
    }
    /// Its process ends. Nobody sets a timer any more, and none may stay at the process's gates.
    fn is_over(this: &Ref<Self>, at: &mut At<'_, FamilyL>, process: &Process<S>) {
        this.timers.with(at, |timers, at| {
            for of in [WhichWork::All, WhichWork::Program] {
                Self::changes(this, timers, at, process, (of, WorkTimer::NONE))
            }
        })
    }
}
/// The process has used so much, which is enough for one of its timers, or was enough for an earlier one: setitimer(2).
impl<S: Sys> Observer<Meter> for AtWork<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, rang: Rang) {
        this.member
            .hears_of_its_work(at, |at, process| Self::rings(this, at, process, rang))
    }
}
/// Whose work it is.
pub(crate) struct ItsWork<'a, S: Sys> {
    pub(crate) kernel: &'static Kernel<S>,
    pub(crate) process: &'a Process<S>,
}
impl<S: Sys> ItsWork<'_, S> {
    /// So much is used, as a moment of the timer's clock.
    fn moment(&self, of: WhichWork, used: Usage) -> Moment {
        let ticks = match of {
            WhichWork::All => used.time.all(),
            WhichWork::Program => used.time.program,
        };
        Moment::since_zero(self.kernel.time_of(ticks))
    }
}
/// Whose timer it is, and what it goes by.
pub(crate) struct ItsTimer<'a, S: Sys> {
    pub(crate) kernel: &'static Kernel<S>,
    pub(crate) member: &'a Ref<Member<S>>,
}
/// A signal has just been taken from where it waited. If that was the process's SIGALRM, the timer goes on: for a handler, for rt_sigtimedwait(2), and
/// also if it was ignored and only waited because it was held back *(record: `getitimer_again`)*. Whoever takes one has to say which. One that
/// `sigaction` throws away isn't taken, and the timer stands still.
#[must_use = "a timer that nobody sets again never comes any more"]
struct Gone {
    sets_the_timer: bool,
}
impl Gone {
    const NOTHING: Gone = Gone {
        sets_the_timer: false,
    };
    fn of(signals: impl Into<SignalSet>, source: Source) -> Gone {
        let is_alarm = signals.into().has(Signal::SIGALRM) || wrong!(AnySignalSetsTheTimer);
        Gone {
            sets_the_timer: is_alarm && source == Source::Process,
        }
    }
    fn and(self, other: Gone) -> Gone {
        Gone {
            sets_the_timer: self.sets_the_timer || other.sets_the_timer,
        }
    }
}

/// Why a process that others can find has its kernel's [`Process`].
pub(crate) const SOMEBODY_RUNS: &str = "somebody runs before the first process has a thread";

/// Whose [`Walk`] it is. Whoever keeps one over a hold also keeps the [`Ref`] of what it belongs to, so nobody else is there by then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Owner(usize);

/// How often signals of a kind have come that take the other kind back: SIGCONT, and those that stop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Times(u64);
impl Times {
    fn one_more(&mut self) {
        self.0 = must(self.0.checked_add(1), "nobody sends 2^64 signals")
    }
}

/// Whether a thread can currently run a signal handler, or is in a wait that only a fatal signal cuts short.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CanTake {
    Any,
    OnlyFatal,
}

/// Which thread of its process one is, by the order in which they were made. Signals are kept by it, and nothing else is.
///
/// Each process counts its own, and gives a number to one thread only. So it stays the same for as long as the thread lives, and nobody gets
/// it afterwards. The program's own number is no such thing: execve(2) gives the first thread's to whoever calls it, and a walk through all
/// threads would miss that one if its place moved ([`Walk`]). No program sees this one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Nth(u64);
impl Nth {
    /// The one that a process begins with, and that its program's `main` runs in. A signal for the process goes to the lowest that takes it,
    /// so this one comes before all others.
    pub(crate) const FIRST: Nth = Nth(1);
}
impl InARow for Nth {
    fn after(self) -> Option<Nth> {
        self.0.checked_add(1).map(Nth)
    }
}

/// Something that has to go through the threads of one process, however many there are. One hold looks at so many of them and no more
/// ([`Budget`]), and the next hold goes on where that one has stopped.
///
/// **It gets on with each step.** A step looks at one thread, and goes to a higher [`Nth`] or to a later [`Phase`]. [`Signals::goes`]
/// does all steps, and checks that.
///
/// **It has an end.** It goes to whoever was the last one when its phase began ([`Ahead`]). With T threads by then it takes at most
/// 2T/64 + 2 holds, however many more come meanwhile. Those have nothing to hear of it: nothing waits for a new thread alone, and it holds
/// back what its maker does. If its maker takes the signal, or passes it on, that is a look or a walk of its own.
///
/// **It misses nobody.** A thread keeps its place for as long as it lives, whatever its program calls it.
#[derive(Clone, Copy, Debug)]
#[must_use = "until it's over, somebody may not have heard of a signal"]
pub(crate) struct Walk {
    owner: Owner,
    stage: Stage,
    /// The threads that have been asked want these at their parent's end. Each is sent once the one before it is over.
    then: SignalSet,
    /// And this is who that parent was. `None` in a walk that nobody's end has begun.
    parent: Option<Pid>,
}
impl Walk {
    pub(crate) fn is_over(&self) -> bool {
        matches!(self.stage, Stage::Goes(Phase::Over)) && self.then.is_empty()
    }
}
/// Its process may have lost its parent, and then each thread is asked first. There is only one of the two at a time, so a walk stays small.
#[derive(Clone, Copy, Debug)]
enum Stage {
    /// These haven't been asked yet what they want at their parent's end.
    Asks(Ahead),
    Goes(Phase),
}
/// The threads that a [`Walk`] still has before it: from `next` to `last`, as far as they are there.
#[derive(Clone, Copy, Debug)]
struct Ahead {
    next: Nth,
    last: Nth,
}
impl Ahead {
    /// Whether this one was there as the walk began.
    fn has(self, nth: Nth) -> bool {
        nth <= self.last || wrong!(AWalkFollowsNewThreads)
    }
    /// Those behind this one. `None` if there can't be any.
    fn behind(self, nth: Nth) -> Option<Ahead> {
        let next = nth.after()?;
        self.has(next).then_some(Ahead { next, ..self })
    }
}
/// What a [`Walk`] does now, and with whom.
#[derive(Clone, Copy, Debug)]
enum Phase {
    /// `signal` takes back what is its opposite, from each thread: signal(7). After the last one it's sent.
    ///
    /// If an opposite one has come `since`, that has taken `signal` back too, and nothing is left to do. A newer one of its own kind changes
    /// nothing *(record: `stops_and_conts`)*.
    ///
    /// SIGCONT may have ended a halt. Then the same walk `tells` each thread to look, and that goes on to the last one, whatever comes
    /// meanwhile. A later signal may have a handler, or stop nobody, and then nobody else would ever tell those that stand.
    TakesBack {
        ahead: Ahead,
        message: Message,
        since: Times,
        tells: bool,
    },
    /// A halt has begun, and each thread has to look.
    Halts {
        ahead: Ahead,
    },
    /// `signal` waits for the process. This looks for a thread that takes it.
    Looks {
        ahead: Ahead,
        signal: Signal,
        to: To,
    },
    /// The process ignores `signal` from now on, so none of its threads has one that waits.
    Ignores {
        ahead: Ahead,
        signal: Signal,
    },
    /// These wait for the process, and `not` was told of them and doesn't take them now: it holds them back, sleeps in a wait that no
    /// handler ends, or leaves. This looks for others.
    PassesOn {
        ahead: Ahead,
        signals: SignalSet,
        not: Nth,
    },
    Over,
}
/// How far a [`Walk`] is. That only rises.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum HowFar {
    Clearing(Nth),
    Looking(Nth),
    Over,
}
impl Phase {
    fn how_far(&self) -> HowFar {
        match *self {
            Phase::TakesBack { ahead, .. } => HowFar::Clearing(ahead.next),
            Phase::Halts { ahead }
            | Phase::Looks { ahead, .. }
            | Phase::Ignores { ahead, .. }
            | Phase::PassesOn { ahead, .. } => HowFar::Looking(ahead.next),
            Phase::Over => HowFar::Over,
        }
    }
}
/// What is left of one or two [`Walk`]s in a process once the lock is open in which they began. Whoever has it finishes it.
#[must_use = "until it's finished, somebody may not have heard of a signal"]
pub(crate) struct Rest<S: Sys> {
    process: Option<Ref<Process<S>>>,
    sigchld: Walk,
    other: Walk,
}
/// What a child's end sends to its parent, or to whoever gets its children.
#[derive(Clone, Copy, Default)]
pub(crate) struct FromAChild {
    /// And which child it's about.
    sigchld: Option<Sender>,
    /// Another signal, which `clone` has asked for.
    other: Option<(Signal, Sender)>,
}
impl FromAChild {
    pub(crate) fn new(signal: Option<Signal>, about: Sender) -> Self {
        FromAChild {
            sigchld: (signal == Some(Signal::SIGCHLD)).then_some(about),
            other: signal
                .filter(|signal| *signal != Signal::SIGCHLD)
                .map(|signal| (signal, about)),
        }
    }
    /// It also sends SIGCHLD, for this one.
    pub(crate) fn and_sigchld(self, about: Sender) -> Self {
        FromAChild {
            sigchld: Some(about),
            ..self
        }
    }
}
/// Between two holds of a call that has more to do. It may have thousands of threads or processes before it, so others have this CPU for a
/// while.
///
/// The call doesn't stop if its own process has been killed by then: `kill(0, SIGKILL)` kills its caller too, and everybody behind it in
/// the group still has to get it. On real Linux all of that is one step.
pub(crate) fn others_go_first<S: Sys>(at: &mut At<'_, Top>) {
    if !wrong!(AKillKeepsItsCpu) {
        S::pauses(&mut at.lend())
    }
}
/// The same where nobody can give its CPU away: in a wait, or as a thread or a process goes. There it's only about the threads of one
/// process.
pub(crate) fn goes_on_at_once<H: Level>(_: &mut At<'_, H>) {}

/// Room for one thread's signal state in [`OfProcess`], reserved before taking `FamilyL` or `SignalsL`.
pub(crate) struct ThreadPlace<S: Sys> {
    entry: Vacant<Nth, OfOne<S>, S>,
    senders: Senders<S>,
}
impl<S: Sys> ThreadPlace<S> {
    pub(crate) fn new(at: &mut At<'_, Top>) -> Result<Self, TakeError> {
        Ok(ThreadPlace {
            entry: Vacant::new(at)?,
            senders: Senders::new(at)?,
        })
    }
}

/// All that signals are to one process. Its family has it, because whoever sends one finds it there.
///
/// Everything is under one lock. Whether a signal waits, does nothing or ends the process depends on all of it at once.
pub(crate) struct OfProcess<S: Sys> {
    all: Locked<Signals<S>, SignalsL, S>,
}
impl<S: Sys> Pooled for OfProcess<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// A handle to a process's signals bound to the thread that calls.
#[derive(Clone, Copy)]
pub(crate) struct ForThread<'a, S: Sys> {
    member: &'a Ref<Member<S>>,
    nth: Nth,
}
impl<'a, S: Sys> ForThread<'a, S> {
    pub(crate) fn new(member: &'a Ref<Member<S>>, nth: Nth) -> Self {
        ForThread { member, nth }
    }
    fn process(&self) -> &'a OfProcess<S> {
        &self.member.signals
    }
    fn timer(&self, kernel: &'static Kernel<S>) -> ItsTimer<'a, S> {
        let member = self.member;
        ItsTimer { kernel, member }
    }
    /// What is left of the timer: getitimer(2).
    pub(crate) fn real_timer(self, at: &mut At<'_, Top>, kernel: &'static Kernel<S>) -> Interval {
        self.process().all.with(at, |all, _| all.timer.now(kernel))
    }
    /// The timer is set to this, and the old one is gone: setitimer(2). It says what was left of that.
    pub(crate) fn sets_real_timer(
        self,
        at: &mut At<'_, Top>,
        kernel: &'static Kernel<S>,
        new: Interval,
    ) -> Interval {
        self.process().all.with(at, |all, at| {
            let old = all.timer.now(kernel);
            all.sets_the_timer(at, self.member, RealTimer::after(kernel, new));
            old
        })
    }
    /// What the process has for its timers that go by its work, if it has ever asked for one.
    pub(crate) fn at_work(self, at: &mut At<'_, Top>) -> Option<Ref<AtWork<S>>> {
        (self.process().all).with(at, |all, _| all.at_work.clone())
    }
    /// It has this from now on, or what another thread was faster with.
    pub(crate) fn goes_by_its_work(
        self,
        at: &mut At<'_, Top>,
        new: Ref<AtWork<S>>,
    ) -> Ref<AtWork<S>> {
        (self.process().all).with(at, |all, _| all.at_work.get_or_insert(new).clone())
    }
    pub(crate) fn wants(self, at: &mut At<'_, Top>, signal: Signal, new: SigAction) -> SigAction {
        self.process().wants(at, signal, new)
    }
    pub(crate) fn action(self, at: &mut At<'_, Top>, signal: Signal) -> SigAction {
        self.process().action(at, signal)
    }
    pub(crate) fn waiting(self, at: &mut At<'_, Top>) -> SignalSet {
        self.process().waiting(at, self.nth)
    }
    pub(crate) fn news(self, at: &mut At<'_, Top>) -> Option<Ref<News<S>>> {
        self.process().news(at)
    }
    pub(crate) fn has_news(self, at: &mut At<'_, Top>, new: Ref<News<S>>) -> Ref<News<S>> {
        self.process().has_news(at, new)
    }
    pub(crate) fn counts_a_new_set(self, at: &mut At<'_, Top>) {
        self.process().counts_a_new_set(at)
    }
    pub(crate) fn has_one_of(self, at: &mut At<'_, Top>, watches: &Watches<S>) -> bool {
        self.process().has_one_of(at, self.nth, watches)
    }
    pub(crate) fn takes_one_of(
        self,
        at: &mut At<'_, Top>,
        watches: &Watches<S>,
        kernel: &'static Kernel<S>,
    ) -> Option<(Signal, TakenInfo)> {
        self.process()
            .takes_one_of(at, self.nth, watches, &self.timer(kernel))
    }
    pub(crate) fn frame_mask(self, at: &mut At<'_, Top>) -> SignalSet {
        self.process().frame_mask(at, self.nth)
    }
    pub(crate) fn suspends(self, at: &mut At<'_, Top>, these: SignalSet, thread: &Thread<S>) {
        self.process().suspends(at, self.nth, these, thread)
    }
    pub(crate) fn wakes(self, at: &mut At<'_, Top>, thread: &Thread<S>) {
        self.process().wakes(at, self.nth, thread)
    }
    pub(crate) fn takes(
        self,
        at: &mut At<'_, Top>,
        process: &Process<S>,
        kernel: &'static Kernel<S>,
    ) -> Next {
        self.process()
            .takes(at, self.nth, process, &self.timer(kernel))
    }
    pub(crate) fn takes_for_wait(
        self,
        at: &mut At<'_, Top>,
        process: &Process<S>,
        thread: &Thread<S>,
        kernel: &'static Kernel<S>,
    ) -> WaitSignal {
        let its = self.timer(kernel);
        self.process()
            .takes_for_wait(at, self.nth, process, thread, &its)
    }
    pub(crate) fn looks_for_one_of(
        self,
        at: &mut At<'_, Top>,
        set: SignalSet,
        time: ItsTime,
        process: &Process<S>,
        thread: &Thread<S>,
        kernel: &'static Kernel<S>,
    ) -> Looked {
        let its = self.timer(kernel);
        self.process()
            .looks_for_one_of(at, self.nth, set, time, (process, thread), &its)
    }
    pub(crate) fn takes_fatal<H: Level>(
        self,
        at: &mut At<'_, H>,
        process: &Process<S>,
    ) -> Option<Signal> {
        self.process().takes_fatal(at, self.nth, process)
    }
    pub(crate) fn takes_fatal_or_only_fatal<H: Level>(
        self,
        at: &mut At<'_, H>,
        process: &Process<S>,
    ) -> Result<bool, Signal> {
        self.process()
            .takes_fatal_or_only_fatal(at, self.nth, process)
    }
    pub(crate) fn leave_only_fatal<H: Level>(self, at: &mut At<'_, H>, thread: &Thread<S>) {
        self.process().leave_only_fatal(at, self.nth, thread)
    }
    #[cfg(carrick_planted)]
    pub(crate) fn repost_if_any(self, at: &mut At<'_, Top>, thread: &Thread<S>) {
        self.process().repost_if_any(at, self.nth, thread)
    }
    pub(crate) fn apply_handler_mask(
        self,
        at: &mut At<'_, Top>,
        signal: Signal,
        action: &SigAction,
    ) {
        self.process()
            .apply_handler_mask(at, self.nth, signal, action)
    }
    pub(crate) fn restore_mask(self, at: &mut At<'_, Top>, mask: SignalSet, thread: &Thread<S>) {
        self.process().restore_mask(at, self.nth, mask, thread)
    }
    pub(crate) fn force_sigsegv(
        self,
        at: &mut At<'_, Top>,
        process: &Process<S>,
        failed_signal: Option<Signal>,
        code: SigCode,
        addr: Word,
    ) -> Option<Taken> {
        self.process()
            .force_sigsegv(at, self.nth, process, failed_signal, code, addr)
    }
    pub(crate) fn queues_a_mistake(
        self,
        at: &mut At<'_, Top>,
        process: &Process<S>,
        thread: &Thread<S>,
        signal: Signal,
        info: TakenInfo,
    ) -> bool {
        self.process()
            .queues_a_mistake(at, self.nth, process, thread, signal, info)
    }
    pub(crate) fn changes_mask(
        self,
        at: &mut At<'_, Top>,
        change: Option<(MaskChange, SignalSet)>,
        thread: &Thread<S>,
    ) -> SignalSet {
        self.process().changes_mask(at, self.nth, change, thread)
    }
    pub(crate) fn set_name(self, at: &mut At<'_, Top>, name: ThreadName) {
        self.process().is_called(at, self.nth, name)
    }
    pub(crate) fn name(self, at: &mut At<'_, Top>) -> ThreadName {
        self.process().name(at, self.nth)
    }
}
/// Live scheduling state of a thread for `/proc/.../stat` and `/proc/.../status`.
#[derive(Clone, Copy)]
pub(crate) enum LiveState {
    Running,
    /// A signal can end its sleep.
    Sleeping,
    /// Only a kill can, or nothing but what it waits for.
    SleepingDeep,
    Stopped,
}
/// Snapshot of a live thread's name, wait state, and process thread count for `/proc/.../stat`.
#[derive(Clone, Copy)]
pub(crate) struct ThreadStat {
    pub(crate) name: ThreadName,
    pub(crate) state: LiveState,
    /// Bare: count of threads in this process (including an exited leader while siblings live).
    pub(crate) threads: u32,
}
/// The five signal masks shown in `/proc/<pid>/status` and `/proc/<pid>/task/<tid>/status`.
#[derive(Clone, Copy)]
pub(crate) struct SignalMasks {
    pub(crate) sig_pnd: SignalSet,
    pub(crate) shd_pnd: SignalSet,
    pub(crate) sig_blk: SignalSet,
    pub(crate) sig_ign: SignalSet,
    pub(crate) sig_cgt: SignalSet,
}
impl SignalMasks {
    pub(crate) const EMPTY: Self = Self {
        sig_pnd: SignalSet::EMPTY,
        shd_pnd: SignalSet::EMPTY,
        sig_blk: SignalSet::EMPTY,
        sig_ign: SignalSet::EMPTY,
        sig_cgt: SignalSet::EMPTY,
    };
}
/// Snapshot of a thread's state and signal masks for `/proc/<pid>/status`.
#[derive(Clone, Copy)]
pub(crate) struct ThreadStatus {
    pub(crate) name: ThreadName,
    pub(crate) state: LiveState,
    /// Bare: count of threads in this process (including an exited leader while siblings live).
    pub(crate) threads: u32,
    pub(crate) masks: SignalMasks,
}
/// Compact `siginfo_t` payload carried by a [`Taken`] signal without putting 128 bytes in `Signals`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TakenInfo {
    Sent {
        code: SigCode,
        pid: Option<Pid>,
        user: Uid,
    },
    /// What a child did. That is SIGCHLD, or what its `clone` has asked for.
    Child(ChildNews),
    Fault {
        code: SigCode,
        addr: Word,
    },
    /// What a program has said: rt_sigqueueinfo(2).
    Said(SaidInfo),
    Nobody,
}
/// Who has sent a signal that waits, as its handler hears it. The numbers are those that the sender has in its container, and the receiver is in there too.
///
/// Everybody is user 0 for now, so nobody has to remember that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sender {
    /// `kill`, or something that a process has done itself: it has written where nobody reads, or was the parent that has gone *(record:
    /// `who_sent`)*.
    Process(Pid),
    /// `tkill` or `tgkill`.
    ToOneThread(Pid),
    /// Whoever has started the container. No process in it has that number, so it's 0: `programs/asked.rs`.
    Outside,
    /// The kernel itself, because a time has come. No number comes with it *(record: `getitimer-alarm`)*.
    ATimer,
    /// What this child did: it has ended, stands still, or goes on.
    AChild { child: Pid, did: ChildDid },
    /// The kernel itself, and no process: a group has lost its last tie. It comes with the number 0 *(record: `orphaned_group`)*.
    TheKernel,
    /// Too many wait already, so nobody knows any more.
    Nobody,
}
impl From<Sender> for TakenInfo {
    fn from(sender: Sender) -> TakenInfo {
        let sent = |code, pid| TakenInfo::Sent {
            code,
            pid,
            user: Uid(0),
        };
        match sender {
            _ if wrong!(EverybodyIsProcessOne) => sent(SigCode::USER, Some(Pid::FIRST)),
            Sender::ToOneThread(pid) if wrong!(ATgkillIsAKill) => sent(SigCode::USER, Some(pid)),
            Sender::Process(pid) => sent(SigCode::USER, Some(pid)),
            Sender::ToOneThread(pid) => sent(SigCode::TKILL, Some(pid)),
            Sender::Outside => sent(SigCode::USER, None),
            // Its numbers would lie where a fault has its address, and all are 0.
            Sender::ATimer | Sender::TheKernel => TakenInfo::Fault {
                code: SigCode::KERNEL,
                addr: 0.into(),
            },
            Sender::AChild { child, did } => TakenInfo::Child(ChildNews::new(child, Uid(0), did)),
            Sender::Nobody => TakenInfo::Nobody,
        }
    }
}
/// The sender of each signal that waits in one place. If a signal comes that waits there already, both are one, and the first sender stays, as on Linux
/// *(record: `who_sent`)*.
///
/// What it says of a signal that doesn't wait is old. Nobody asks for that, and the next sender takes its place.
///
/// It's half a KiB, so it has memory of its own, as [`Actions`] has.
struct Senders<S: Sys>(Array<Option<Sender>, S>);
impl<S: Sys> Senders<S> {
    fn new(at: &mut At<'_, Top>) -> Result<Self, TakeError> {
        let mut all = Array::new();
        all.reserve(at, Signal::all().count())?;
        for _ in Signal::all() {
            must(all.push(None).ok(), "there is room for all")
        }
        Ok(Senders(all))
    }
    fn of(&mut self, signal: Signal) -> &mut Option<Sender> {
        let place = usize::from(signal.get()).checked_sub(1);
        let there = place.and_then(|place| self.0.get_mut(place));
        must(there, "there is a place for every signal")
    }
    /// It's sent. `waits` says what waited there before.
    fn notes(&mut self, signal: Signal, sender: Sender, waits: SignalSet) {
        let old = self.of(signal);
        let was_an_end = matches!(old, Some(Sender::AChild { .. }));
        let is_new = !waits.has(signal) || wrong!(TheLastSenderCounts);
        if is_new && !(was_an_end && wrong!(AnIgnoredChildIsStillNews)) {
            *old = Some(sender)
        }
    }
}
/// What a signal brings along on its way.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Brings {
    Its(Sender),
    /// `rt_sigqueueinfo` or `rt_tgsigqueueinfo`, and it says whatever it wants. That waits in a [`Rows`], as [`Senders`] would be 6 times as large.
    Said(SaidInfo),
}
impl From<Sender> for Brings {
    fn from(sender: Sender) -> Brings {
        Brings::Its(sender)
    }
}
impl From<Brings> for TakenInfo {
    fn from(brings: Brings) -> TakenInfo {
        match brings {
            Brings::Its(sender) => sender.into(),
            Brings::Said(said) => TakenInfo::Said(said),
        }
    }
}
/// The same in a [`Message`], which many holds have on their stack. What a program has said is in the [`Budget`]'s rooms already.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Comes {
    Its(Sender),
    Said(SigCode),
}
impl From<Sender> for Comes {
    fn from(sender: Sender) -> Comes {
        Comes::Its(sender)
    }
}
impl From<Brings> for Comes {
    fn from(brings: Brings) -> Comes {
        match brings {
            Brings::Its(sender) => Comes::Its(sender),
            Brings::Said(said) => Comes::Said(said.code()),
        }
    }
}
/// One signal on its way to a process.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Message {
    pub(crate) signal: Signal,
    pub(crate) to: To,
    pub(crate) from: Comes,
}
#[cfg(test)]
impl Message {
    /// Process 1 has sent it with `kill`, for tests that don't ask who it was.
    pub(crate) fn of_process_1(signal: Signal, to: To) -> Message {
        let from = Sender::Process(Pid::FIRST).into();
        Message { signal, to, from }
    }
}
impl TakenInfo {
    pub(crate) fn to_siginfo(self, signal: Signal) -> SigInfo {
        match self {
            TakenInfo::Sent { code, pid, user } => SigInfo::sent(signal, code, pid, user),
            TakenInfo::Child(news) => SigInfo::of_a_child(signal, news),
            TakenInfo::Fault { code, addr } => SigInfo::fault(signal, code, addr),
            TakenInfo::Said(said) => SigInfo::of_said(signal, said),
            TakenInfo::Nobody => SigInfo::of_nobody(signal),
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
    /// What it sleeps for in rt_sigtimedwait(2). Empty but for the time from a look that has found nothing until the one that ends the call.
    waits_for: SignalSet,
    /// What waits for this thread, and nobody else can take it.
    for_thread: SignalSet,
    /// Who has sent those.
    senders: Senders<S>,
    /// And the real-time ones among them, each with its own.
    rows: Rows<Signal, TakenInfo, S>,
    /// A signal already taken (by a wait or a bad `rt_sigreturn`) waiting to be delivered on the way out.
    taken: Option<Taken>,
    /// What the thread held back before its call began to sleep with another mask: rt_sigsuspend(2), ppoll(2). The next handler's frame
    /// gets it, or [`wakes`](OfProcess::wakes) puts it back, and then it's gone.
    before: Option<SignalSet>,
    /// The kernel thread to alert when a signal arrives for this thread. `None` only before the first thread begins or in unit tests.
    runs: Option<Ref<Thread<S>>>,
    /// Whether this thread can currently run a signal handler, or is sleeping in an uninterruptible wait.
    can_take: CanTake,
    /// What this thread wants its process to get when that loses its parent. It's here because it goes with the thread and stays at an
    /// `execve`, whatever number the thread has then.
    at_its_parents_end: AtItsParentsEnd,
    /// What this thread is called: `PR_SET_NAME` and `/proc/.../stat`. One owner for all callers.
    name: ThreadName,
    /// It has [handed its children over](OfProcess::hands_over), and is here only until those of them have heard of its end that want to. So it's nobody's
    /// heir, and wants nothing more itself.
    has_handed_over: bool,
    /// `held_back` saved when `begins_to_leave` sets it to `SignalSet::EVERY` so
    /// `/proc/.../status` keeps reporting what the thread had blocked at exit.
    /// (`for_thread` is flushed on exit, matching Linux 7.0.)
    left_blk: Option<SignalSet>,
    /// For which halt of the process it has counted itself.
    stood: Stood,
    /// The halt counts it as a thread that could run. It does until it [takes no signals any more](OfProcess::takes_no_more).
    counts: bool,
    /// How many SIGCONT its process had been sent when a stop signal for this thread alone was sent. If there are more by now, that is void, though
    /// the walk of the SIGCONT may not have come here yet.
    conts_then: Times,
    /// It has an [alert](SIGNAL) and hasn't looked yet. A test without a kernel has no thread that would know.
    #[cfg(test)]
    is_told: core::cell::Cell<bool>,
}
/// What becomes of a thread's place among its process's, once it has [handed over](OfProcess::hands_over) what it had.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ItsPlace {
    /// Nobody finds the thread from this hold on.
    Goes,
    /// It can still be found, until some have heard of its end.
    Stays,
}
/// Whose number a thread has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Numbered {
    /// It's the first thread, and the process has the same number. So that outlives it.
    AsItsProcess,
    ByItself,
}
/// What [`OfProcess::sends`] has done.
pub(crate) enum Sent<S: Sys> {
    /// Once no lock is held, the caller waits until it [has left](Thread::leaves).
    Moved(Ref<Thread<S>>, Moved),
    /// It has gone, and never runs again.
    IsOver,
}
impl<S: Sys> OfOne<S> {
    /// `SigBlk` in `/proc/.../status`. What it sleeps for in rt_sigtimedwait(2) isn't in there *(record: `proc_status-sigtimedwait`)*.
    fn shows_as_blocked(&self) -> SignalSet {
        let now = if wrong!(ProcStatusShowsWhatItWaitsFor) {
            self.held_back
        } else {
            self.held_back.without(self.waits_for)
        };
        self.left_blk.unwrap_or(now)
    }
    fn empty(
        senders: Senders<S>,
        held_back: SignalSet,
        runs: Option<Ref<Thread<S>>>,
        name: ThreadName,
    ) -> Self {
        OfOne {
            held_back,
            waits_for: SignalSet::EMPTY,
            for_thread: SignalSet::EMPTY,
            senders,
            rows: Rows::new(),
            taken: None,
            before: None,
            runs,
            can_take: CanTake::Any,
            at_its_parents_end: AtItsParentsEnd(None),
            name,
            has_handed_over: false,
            left_blk: None,
            stood: Stood::default(),
            counts: true,
            conts_then: Times(0),
            #[cfg(test)]
            is_told: Default::default(),
        }
    }
    /// It has to look what waits.
    fn hears(&self, at: &mut At<'_, SignalsL>) {
        #[cfg(test)]
        self.is_told.set(true);
        if let Some(thread) = &self.runs {
            thread.post(at, SIGNAL)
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
    /// Who has sent what is in [`for_process`](Signals::for_process).
    senders: Senders<S>,
    /// The real-time ones among them, each with its own, in the order in which they came. One has a row unless there was no room for it. That one
    /// waits like a standard one.
    rows: Rows<Signal, TakenInfo, S>,
    /// So many are in the rows here, in those of the threads, and in `gone`. Only [`that_wait`](Self::that_wait) says how many of them count.
    ///
    /// Bare: a count of signals.
    in_rows: u64,
    /// They wait no more, and this is the only way out of the rows. The next ones that come have their places, or somebody
    /// [gives them back](OfProcess::gives_back) once the lock is open.
    gone: Loose<Signal, TakenInfo, S>,
    sent_to_many: SentToMany,
    timer: RealTimer,
    at_work: Option<Ref<AtWork<S>>>,
    /// The process has ended, and is leaving its family. Nothing that still comes does anything.
    is_over: bool,
    /// How often it was sent a signal that stops.
    stops: Times,
    /// How often it was sent SIGCONT.
    conts: Times,
    /// Whether all of its threads have to stand still, and which do. **Whoever changes that has the family's lock around this one,** because the
    /// parent hears of it in the same hold: see [`InTheFamily`]. Only a thread that comes off the count of a halt that is off needs nobody.
    halt: Halt,
    /// The signal that has begun the last one.
    stopped_by: Signal,
    /// Whoever was made last. The next one comes after it, also if that one never came or has gone.
    last: Nth,
    /// One entry for each thread that lives.
    each: Map<Nth, OfOne<S>, S>,
    /// How many entries are in [`each`](Self::each). Kept alongside because `carrick_mem::Map` has no `.len()`.
    ///
    /// Bare: a count of threads.
    count: u32,
    /// Where the thread with the process's number could run, from the hold in which that one has gone. Others may still live, and the
    /// number still has a set: sched_setaffinity(2). `None` until then: the thread knows it.
    the_first_ran_on: Option<CpuSet>,
    /// What the thread with the process's number was called, kept once that one has gone.
    the_first_name: ThreadName,
    /// Whoever watches at a signalfd sleeps there. There is one from the first such look on.
    news: Option<Ref<News<S>>>,
    /// Blocked signal mask of the thread with the process's number, kept once that one has gone
    /// so `/proc/<pid>/status` still reports it while siblings live or the process is a zombie.
    the_first_blk: SignalSet,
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
    fn new(at: &mut At<'_, Top>) -> Result<Self, TakeError> {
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
    fn ignored_and_caught(&self) -> (SignalSet, SignalSet) {
        let (mut ignored, mut caught) = (SignalSet::EMPTY, SignalSet::EMPTY);
        for signal in Signal::all() {
            let handler = self.get(signal).handler;
            if handler == SigAction::IGNORE {
                ignored = ignored.with(signal.into());
            } else if handler != SigAction::DEFAULT {
                caught = caught.with(signal.into());
            }
        }
        (ignored, caught)
    }
}
/// A signal waits that the thread should take. It is told only of one that does something: it ends the process, or a handler
/// runs. The only other thing that anybody tells a Linux thread is `BEGINS` in `family.rs`, and no wait ends with that.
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
    Thread(Nth),
}
/// What becomes of a signal at the moment when it's sent.
enum Now<S: Sys> {
    /// It waits, or nobody will ever hear of it.
    Nothing,
    /// The process ends of it, whatever comes later.
    Ends(Signal),
    /// It waits, and this thread has to take it: the process may leave a core file, or a handler runs.
    TakeIt(Option<Ref<Thread<S>>>),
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
    /// The next one stops the process, and still waits: see [`OfProcess::begins_to_stop`].
    Stops,
    /// The process has to stand still, and this thread hasn't counted itself yet: see [`OfProcess::stands`].
    HasToStand,
    /// It has, and sleeps on.
    Stands,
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
    /// As in [`Next`]. `SIGNAL` is posted again, because not everybody who asks can stand where it is.
    Stops,
    HasToStand,
    Stands,
}
/// What a look of rt_sigtimedwait(2) has found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Looked {
    Got(Signal, TakenInfo),
    /// A handler is to run. EINTR, whatever its action says.
    Interrupted,
    /// The process ended because of this signal.
    Ends(Signal),
    TimeOver,
    /// Nothing. Whoever sends one of its set from now on tells the thread.
    Sleeps,
}
/// How much time a call in rt_sigtimedwait(2) has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ItsTime {
    /// It came with a time of 0, so it only looks. Nothing cuts that short.
    None,
    IsLeft,
    IsOver,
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
    /// In the hold in which the signal was sent. Only a process without a thread has no `process` yet, and nobody sends it anything that
    /// ends it.
    fn happens_to(self, at: &mut At<'_, SignalsL>, process: Option<&Process<S>>) {
        match self {
            Now::Nothing | Now::TakeIt(None) => {}
            // It counts from now on. Whatever comes later finds that the process has ended: #4698, fact 1.
            Now::Ends(signal) => {
                let process = must(process, SOMEBODY_RUNS);
                if wrong!(EverySignalIsSigkill) {
                    process.end(at, Kill::Asked)
                } else {
                    process.end_as(at, Status::Signalled(signal).into())
                }
            }
            Now::TakeIt(Some(thread)) => thread.post(at, SIGNAL),
        }
    }
}
/// What a halt makes for the parent of its process to hear. The news comes out in a hold of the signals' lock, and the parent has to have it before
/// the family's lock is open: `Known::tells_of_a_halt`.
#[must_use = "its parent has to hear of it in the same hold of the family's lock"]
pub(crate) enum OfAHalt {
    /// None of its threads runs any more, by this signal.
    AllStand(AllStand, Signal),
    /// All stood, and now they go on.
    GoesOn,
    /// It goes on, and some of them had stood. That comes as SIGCHLD for a stop, and a wait says that it goes on *(record: `stop_short`)*.
    CutShort(Signal),
}
/// The family's lock is around this hold of the signals' lock. Whoever says so gets the [`OfAHalt`] that a SIGCONT may make.
pub(crate) struct InTheFamily {
    news: Option<OfAHalt>,
}
impl InTheFamily {
    fn new(_: &mut At<'_, FamilyL>) -> Self {
        InTheFamily { news: None }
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
impl<S: Sys> Signals<S> {
    /// Whoever makes one allocates, so that nobody moves a whole `Signals` once more to say whether there was memory.
    fn empty(whose: Whose, actions: Actions<S>, senders: Senders<S>) -> Self {
        Signals {
            actions,
            whose,
            for_process: SignalSet::EMPTY,
            senders,
            rows: Rows::new(),
            in_rows: 0,
            gone: Loose::new(),
            sent_to_many: SentToMany(0),
            timer: RealTimer::Off,
            at_work: None,
            is_over: false,
            stops: Times(0),
            conts: Times(0),
            halt: Halt::default(),
            stopped_by: Signal::SIGSTOP,
            last: Nth::FIRST,
            each: Map::new(),
            count: 0,
            the_first_ran_on: None,
            the_first_name: ThreadName::new(&[]),
            news: None,
            the_first_blk: SignalSet::EMPTY,
        }
    }
    fn new(at: &mut At<'_, Top>, whose: Whose) -> Result<Self, TakeError> {
        let place = ThreadPlace::new(at)?;
        // Its parts have no names here, or they would take room on the stack once more.
        let mut signals = Signals::empty(whose, Actions::new(at)?, Senders::new(at)?);
        signals.adds(
            place,
            Nth::FIRST,
            SignalSet::EMPTY,
            None,
            ThreadName::new(&[]),
        );
        Ok(signals)
    }
    /// From now on this is one of its threads.
    fn adds(
        &mut self,
        place: ThreadPlace<S>,
        nth: Nth,
        held_back: SignalSet,
        runs: Option<Ref<Thread<S>>>,
        name: ThreadName,
    ) {
        let new = OfOne::empty(place.senders, held_back, runs, name);
        self.halt.one_more();
        let prev = self.each.insert(place.entry, nth, new);
        check(prev.is_none(), "a new thread has no signal state yet");
        self.count = self.count.saturating_add(1);
    }
    /// See [`OfProcess::loses_its_handlers`].
    fn loses_its_handlers(&mut self) {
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
        for signal in Signal::all() {
            let action = self.actions.of(signal);
            *action = next(*action)
        }
    }
    /// This thread's own key in `each` (or the lowest entry when `OneMaskForAll` is planted).
    fn key_of(&self, nth: Nth) -> Nth {
        if wrong!(OneMaskForAll)
            && let Some((&first, _)) = self.each.starting_at(&Nth::FIRST)
        {
            return first;
        }
        nth
    }
    fn one(&self, nth: Nth) -> &OfOne<S> {
        let key = self.key_of(nth);
        must(self.each.get(&key), "every live thread has signal state")
    }
    fn one_mut(&mut self, nth: Nth) -> &mut OfOne<S> {
        let key = self.key_of(nth);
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
    /// How often the opposite of `signal` has come: SIGCONT, or one that stops.
    fn opposites(&mut self, signal: Signal) -> &mut Times {
        if signal == Signal::SIGCONT {
            &mut self.stops
        } else {
            &mut self.conts
        }
    }
    /// The signal is sent now, in this hold. What this doesn't finish is a [`Walk`]. It always has the same few things to do, so it does
    /// them also if this hold has no look left. A child's end counts on that: whoever finds the child finds that its SIGCHLD waits.
    ///
    /// SIGCONT ends a halt in this same hold, whatever the process wants done with the signal.
    fn starts(
        &mut self,
        at: &mut At<'_, SignalsL>,
        message: Message,
        (budget, family): (&mut Budget<S>, &mut InTheFamily),
    ) -> (Now<S>, Phase) {
        let signal = message.signal;
        if self.is_over && !wrong!(TheDeadStillHear) {
            return (Now::Nothing, Phase::Over);
        }
        let gone = takes_back_set(signal);
        if gone.is_empty() {
            return self.is_sent(at, message, budget);
        }
        // Its own kind, seen from the other one.
        let opposite = gone.lowest();
        let its_kind = self.opposites(must(opposite, "it takes something back"));
        its_kind.one_more();
        let mut since = *self.opposites(signal);
        if wrong!(ANewerOneDropsTheOlder) {
            since = self.both_kinds()
        }
        self.process_loses(gone);
        let ends = signal == Signal::SIGCONT && !wrong!(SigcontEndsNoStop);
        let was = if ends { self.halt.ends() } else { Was::Off };
        family.news = match was {
            Was::Off | Was::AllRan => None,
            Was::SomeStood if wrong!(AStopCutShortIsUnheard) => None,
            Was::SomeStood => Some(OfAHalt::CutShort(self.stopped_by)),
            Was::AllStood => Some(OfAHalt::GoesOn),
        };
        (
            Now::Nothing,
            Phase::TakesBack {
                ahead: self.everybody(),
                message,
                since,
                tells: match was {
                    Was::Off => false,
                    Was::AllRan => !wrong!(IfAllRanNobodyLooks),
                    Was::SomeStood => !wrong!(OnlyIfAllStoodTheyLook),
                    Was::AllStood => true,
                },
            },
        )
    }
    fn both_kinds(&self) -> Times {
        Times(self.stops.0.wrapping_add(self.conts.0))
    }
    /// It has taken back whatever it takes back. For one thread, that is all. For the process, it waits from now on, and somebody has to
    /// take it.
    fn is_sent(
        &mut self,
        at: &mut At<'_, SignalsL>,
        message: Message,
        budget: &mut Budget<S>,
    ) -> (Now<S>, Phase) {
        let Message { signal, to, from } = message;
        let thread = match to {
            To::Thread(thread) if !wrong!(ASignalGoesWithTheWrongThread) => thread,
            To::Thread(_) | To::Process | To::Many => {
                let hears = !self.nobody_is_at_the_door(signal);
                if !hears || !self.waits_from_now_on(at, None, signal, from, budget) {
                    return (Now::Nothing, Phase::Over);
                }
                let looks = Phase::Looks {
                    ahead: self.everybody(),
                    signal,
                    to,
                };
                return (Now::Nothing, looks);
            }
        };
        let key = self.key_of(thread);
        let Some(one) = self.each.get(&key) else {
            return (Now::Nothing, Phase::Over);
        };
        if self
            .ear(one)
            .has_no_use(signal, self.what_they_do(signal.into()))
        {
            return (Now::Nothing, Phase::Over);
        }
        let now = self.what_it_does(signal, one);
        let takes_it = matches!(now, Some(Now::TakeIt(_)));
        self.forgets_void_stops(key);
        let conts = self.conts;
        if takes_it && wrong!(ATimerStopsAFork) {
            self.counts_as_sent_to_many()
        }
        if takes_it || now.is_none() {
            let waits = self.waits_from_now_on(at, Some(key), signal, from, budget);
            if !waits {
                return (Now::Nothing, Phase::Over);
            }
            self.one_mut(key).conts_then = conts
        }
        (now.unwrap_or(Now::Nothing), Phase::Over)
    }
    /// A stop signal that waits for this thread alone is gone if a SIGCONT has come since, also if its walk hasn't been here yet. All that wait
    /// here have one number, so whoever adds one throws away those that are void.
    fn forgets_void_stops(&mut self, nth: Nth) {
        let conts = self.conts;
        let one = must(
            self.each.get_mut(&nth),
            "every live thread has signal state",
        );
        let stops = one.for_thread.and(SignalSet::that_stop());
        if !stops.is_empty() && one.conts_then != conts && !wrong!(AStopOutlivesTheContinue) {
            one.for_thread = one.for_thread.without(stops);
            // A program may have sent it with something to say. Then it has a place of its own, and that one doesn't count any more either.
            if wrong!(AVoidStopKeepsItsPlace) {
                return;
            }
            let goes = |signal: &Signal| stops.has(*signal) || wrong!(AVoidStopTakesAllAlong);
            one.rows.loses_all_of(goes, &mut self.gone)
        }
    }
    /// Whether this signal, which ends the process, does so now. As long as the process has to stand, only SIGKILL does. All others wait, and the end
    /// of the halt tells everybody to look *(record: `stop_short`)*.
    fn ends_it_now(&self, signal: Signal) -> bool {
        !self.halt.is_on() || signal == Signal::SIGKILL || wrong!(ASignalEndsAStoppedProcess)
    }
    /// It does nothing, and the first thread lets it through. Then it's gone at once, also if too many wait already, and whoever else may wait
    /// for it *(records: `waits_at_the_door`, `waits_for_signals`)*.
    fn nobody_is_at_the_door(&self, signal: Signal) -> bool {
        let does = self.what_they_do(signal.into());
        let first = self.each.starting_at(&Nth::FIRST);
        first.is_some_and(|(_, one)| self.ear(one).has_no_use(signal, does))
    }
    /// So many wait, each with its own: `RLIMIT_SIGPENDING`. Linux counts for a user, and standard ones too. What has left its row doesn't count,
    /// whoever has made it go.
    ///
    /// Bare: a count of signals.
    fn that_wait(&self) -> u64 {
        if wrong!(APlaceNeverComesBack) {
            return self.in_rows;
        }
        let that_wait = self.in_rows.checked_sub(self.gone.how_many());
        must(that_wait, "no more go than have come")
    }
    /// A place in a row for what is in `room`. One that is only there to be given back will do, and then `room` goes back with the sender. So
    /// all of them together never take more memory than the most that have waited at once.
    fn place_for(&mut self, room: Room<S>, budget: &mut Budget<S>) -> Room<S> {
        let old = (!wrong!(WhatIsGonePilesUp)).then(|| self.gone.takes());
        let Some(mut old) = old.flatten() else {
            self.in_rows = self.in_rows.saturating_add(1);
            return room;
        };
        *old = *room;
        budget.rooms.adds(room);
        old
    }
    /// It waits for this thread, or for the process. False if nobody has it, because too many wait: signal(7), getrlimit(2), and *(record:
    /// `told_with_signals-full`)*.
    fn waits_from_now_on(
        &mut self,
        at: &mut At<'_, SignalsL>,
        thread: Option<Nth>,
        signal: Signal,
        brings: Comes,
        budget: &mut Budget<S>,
    ) -> bool {
        let is_full = self.that_wait() >= budget.limit.0;
        let is_real_time = signal.is_real_time() && !wrong!(RealTimeSignalsMerge);
        let waits_already = match thread {
            Some(nth) => self.one(nth).for_thread.has(signal),
            None => self.for_process.has(signal),
        };
        if waits_already && !is_real_time && !wrong!(TheLastSenderCounts) {
            // Both are one, and the first one stays.
            return true;
        }
        // What a program says is no answer to EAGAIN: only these two calls hear that somebody has too many.
        let comes_as = match brings {
            Comes::Its(Sender::ToOneThread(_)) if is_full && is_real_time => None,
            Comes::Its(Sender::ToOneThread(_)) if is_full => Some(Sender::Nobody.into()),
            Comes::Its(Sender::AChild { .. }) if is_full && is_real_time => return false,
            Comes::Its(_) if is_full && is_real_time => Some(Sender::Nobody.into()),
            Comes::Said(code) if is_full && is_real_time => {
                let is_as_from_kill = code == SigCode::USER;
                is_as_from_kill.then_some(Sender::Nobody.into())
            }
            Comes::Said(code) if is_full && code.get() < 0 => Some(Sender::Nobody.into()),
            Comes::Its(_) | Comes::Said(_) => Some(brings),
        };
        let needs = Needs::new(Some(signal), comes_as.unwrap_or(brings)) == Needs::Room;
        let has_room = !is_full || !is_real_time;
        // One that nobody uses stays there, because nothing is given back in a hold.
        let room = (needs && has_room && !wrong!(RealTimeSignalsMerge))
            .then(|| budget.rooms.takes())
            .flatten()
            .map(|room| self.place_for(room, budget));
        let from = match (comes_as, &room) {
            (Some(brings), Some(_)) => brings,
            // Without memory it's as if too many waited.
            (Some(Comes::Its(Sender::ToOneThread(_))), None)
                if is_real_time && !wrong!(NobodyHearsThatATkillIsLost) =>
            {
                budget.was_refused = Some(NotSent::NoMemory);
                return false;
            }
            (Some(Comes::Its(from)), None) => from.into(),
            (Some(Comes::Said(_)), None) if !is_real_time => Sender::Nobody.into(),
            (Some(Comes::Said(_)) | None, None) | (None, Some(_)) => {
                budget.was_refused = Some(if is_full {
                    NotSent::TooManyWait
                } else {
                    NotSent::NoMemory
                });
                return false;
            }
        };
        let (waits, senders, rows) = match thread {
            Some(nth) => {
                let one = must(
                    self.each.get_mut(&nth),
                    "every live thread has signal state",
                );
                (&mut one.for_thread, &mut one.senders, &mut one.rows)
            }
            None => (&mut self.for_process, &mut self.senders, &mut self.rows),
        };
        match room {
            Some(mut room) => {
                // The other kind was there before the lock.
                if let Comes::Its(sender) = from {
                    *room = sender.into()
                }
                rows.adds(signal, room)
            }
            None => {
                let from = match from {
                    Comes::Its(from) => from,
                    Comes::Said(_) => Sender::Nobody,
                };
                senders.notes(signal, from, *waits)
            }
        }
        *waits = waits.with(signal.into());
        if let Some(news) = &self.news
            && !wrong!(ASignalComesUnshown)
        {
            news.counts(at)
        }
        true
    }
    /// All of these that wait for the process are gone, however many they are.
    fn process_loses(&mut self, these: SignalSet) {
        self.for_process = self.for_process.without(these);
        self.rows
            .loses_all_of(|signal| these.has(*signal), &mut self.gone)
    }
    /// What the [table](told) has to know of a thread.
    fn ear(&self, one: &OfOne<S>) -> Ear {
        let blocks = if wrong!(IgnoredBeforeHeldBack) {
            SignalSet::EMPTY
        } else {
            one.held_back
        };
        Ear {
            blocks,
            waits_for: one.waits_for,
            runs_no_handler: one.can_take == CanTake::OnlyFatal
                && !wrong!(OnlyFatalTakesCaughtSignal),
        }
    }
    /// And of these signals.
    fn what_they_do(&self, these: SignalSet) -> told::Does {
        let none = SignalSet::EMPTY;
        let mut does = told::Does {
            runs_a_handler: none,
            nothing: none,
            ends: none,
        };
        let mut rest = these;
        while let Some(signal) = rest.lowest() {
            let this = SignalSet::from(signal);
            rest = rest.without(this);
            let set = if self.is_caught(signal) {
                &mut does.runs_a_handler
            } else {
                match self.does(signal) {
                    Does::Nothing => &mut does.nothing,
                    Does::Ends if self.ends_it_now(signal) => &mut does.ends,
                    Does::Ends | Does::EndsWithACore | Does::Stops => continue,
                }
            };
            *set = set.with(this)
        }
        does
    }
    /// What becomes of a signal that this thread is asked about, by the [table](told). `None` if it goes by.
    fn what_it_does(&self, signal: Signal, one: &OfOne<S>) -> Option<Now<S>> {
        let (this, ear) = (signal.into(), self.ear(one));
        let does = self.what_they_do(this);
        let answer = ear.asks(this, does);
        if answer.gone.has(signal) {
            return Some(Now::Nothing);
        }
        if !answer.hears.has(signal) {
            return None;
        }
        if ear.ends(this, does).has(signal) {
            return Some(Now::Ends(signal));
        }
        let is_stop = !self.is_caught(signal) && self.does(signal) == Does::Stops;
        // What it waits for is its call's to take, and stops nobody.
        if is_stop && !ear.waits_for.has(signal) && wrong!(AStopDoesNothing) {
            return Some(Now::Nothing);
        }
        Some(Now::TakeIt(one.runs.clone()))
    }
    /// See [`OfProcess::next_stop`].
    fn next_stop(&mut self, nth: Nth) -> Option<(Signal, Source)> {
        let key = self.key_of(nth);
        let next = self.next_for(key);
        #[cfg(carrick_planted)]
        let next =
            next.or(wrong!(AStopIsntLookedForAgain).then_some((Signal::SIGSTOP, Source::Process)));
        next.filter(|&(signal, _)| {
            let is_off = !self.halt.is_on() || wrong!(TheSecondStopBeginsToo);
            let is_caught = self.is_caught(signal) && !wrong!(AStopIgnoresALaterHandler);
            is_off && !is_caught && self.does(signal) == Does::Stops
        })
    }
    /// See [`OfProcess::begins_to_stop`].
    fn begins_to_stop(
        &mut self,
        at: &mut At<'_, SignalsL>,
        nth: Nth,
        budget: &mut Budget<S>,
    ) -> Phase {
        let Some(next) = self.next_stop(nth) else {
            return Phase::Over;
        };
        if wrong!(ATakenStopKeepsItsPlace) {
            self.for_process = self.for_process.without(next.0.into())
        } else {
            self.loses(self.key_of(nth), next)
        }
        self.stopped_by = next.0;
        check(self.halt.begins(), "it was off a moment ago");
        let ahead = self.everybody();
        self.goes(at, Phase::Halts { ahead }, budget).1
    }
    /// See [`OfProcess::stands`].
    fn stands(&mut self, nth: Nth) -> Option<OfAHalt> {
        if !self.halt.is_on() {
            return None;
        }
        let key = self.key_of(nth);
        let one = must(
            self.each.get_mut(&key),
            "every live thread has signal state",
        );
        let all = self.halt.stands(&mut one.stood)?;
        Some(OfAHalt::AllStand(all, self.stopped_by))
    }
    /// This thread leaves, and the halt doesn't count it any more.
    fn counts_no_more(&mut self, nth: Nth) -> Option<OfAHalt> {
        let one = self.each.get_mut(&nth)?;
        if !mem::replace(&mut one.counts, false) {
            return None;
        }
        let all = self.halt.one_less(&one.stood)?;
        Some(OfAHalt::AllStand(all, self.stopped_by))
    }
    /// Whether this thread has to stand, and hasn't counted itself yet. So it needs its alert, or nobody would hear that all stand.
    fn has_to_stand(&self, nth: Nth) -> bool {
        let one = self.one(nth);
        self.halt.is_on() && !self.halt.has_counted(&one.stood) && !wrong!(AnAlertForTheHaltIsLost)
    }
    fn counts_as_sent_to_many(&mut self) {
        let so_many = self.sent_to_many.0.checked_add(1);
        self.sent_to_many.0 = must(so_many, "nobody sends 2^64 signals")
    }
    /// The oldest thread there is, but for this one and for one that has [handed its children over](OfProcess::hands_over). There is only one such at a
    /// time, so this takes three looks at most.
    fn oldest_but(&self, nth: Nth) -> Option<Nth> {
        let mut from = Nth::FIRST;
        loop {
            let (&oldest, one) = self.each.starting_at(&from)?;
            let is_heir = !one.has_handed_over || wrong!(WhoeverHasLeftIsAnHeir);
            if oldest != nth && is_heir {
                return Some(oldest);
            }
            from = oldest.after()?
        }
    }
    /// Only a planted mistake asks. It also finds whoever has handed its children over, and has gone but for that.
    fn nobody_has_state_but(&self, nth: Nth) -> bool {
        let from = |from: Nth| self.each.starting_at(&from).map(|(&nth, _)| nth);
        let other = from(Nth::FIRST).filter(|&first| first != nth);
        other.or_else(|| nth.after().and_then(from)).is_none()
    }
    /// All threads that there are now.
    fn everybody(&self) -> Ahead {
        Ahead {
            next: Nth::FIRST,
            last: self.last,
        }
    }
    /// The first of those, if there is one.
    fn first_of(&self, ahead: Ahead) -> Option<(Nth, &OfOne<S>)> {
        let (&nth, one) = self.each.starting_at(&ahead.next)?;
        ahead.has(nth).then_some((nth, one))
    }
    /// Whoever leaves holds everything back. Of those behind `nth`, this is the last one, or it's `nth` itself. Only a planted mistake asks.
    fn last_that_leaves(&self, nth: Nth) -> Nth {
        let (mut last, mut next) = (nth, nth.after());
        while let Some((&who, one)) = next.and_then(|from| self.each.starting_at(&from)) {
            if one.held_back == SignalSet::EVERY {
                last = who
            }
            next = who.after()
        }
        last
    }
    /// Takes these from the first of those, and says who comes behind it. `None` if there is nobody any more.
    fn clears_one(&mut self, ahead: Ahead, gone: SignalSet) -> Option<Ahead> {
        if wrong!(ALookGoesDownTwice) {
            self.first_of(ahead)?;
        }
        let (&nth, one) = self.each.starting_at_mut(&ahead.next)?;
        if !ahead.has(nth) {
            return None;
        }
        one.for_thread = one.for_thread.without(gone);
        one.rows
            .loses_all_of(|signal| gone.has(*signal), &mut self.gone);
        ahead.behind(nth)
    }
    /// One step. It looks at one thread, or finds that nobody is left.
    fn step(
        &mut self,
        at: &mut At<'_, SignalsL>,
        phase: Phase,
        budget: &mut Budget<S>,
    ) -> (Now<S>, Phase) {
        match phase {
            Phase::TakesBack { .. } | Phase::Looks { .. }
                if self.is_over && !wrong!(TheDeadStillHear) =>
            {
                (Now::Nothing, Phase::Over)
            }
            Phase::TakesBack {
                ahead,
                message,
                since,
                tells,
            } => {
                let signal = message.signal;
                let now = if wrong!(ANewerOneDropsTheOlder) {
                    self.both_kinds()
                } else {
                    *self.opposites(signal)
                };
                let is_void = now != since && !wrong!(StopContClearRunsOnAfterNew);
                if is_void && (!tells || wrong!(AnySignalEndsTheWalk)) {
                    return (Now::Nothing, Phase::Over);
                }
                if tells && let Some((_, one)) = self.first_of(ahead) {
                    one.hears(at)
                }
                let gone = if is_void {
                    SignalSet::EMPTY
                } else {
                    takes_back_set(signal)
                };
                let next = self.clears_one(ahead, gone);
                let next = next.or_else(|| wrong!(AClearingBeginsAgain).then(|| self.everybody()));
                match next {
                    Some(ahead) => (
                        Now::Nothing,
                        Phase::TakesBack {
                            ahead,
                            message,
                            since,
                            tells,
                        },
                    ),
                    None if is_void => (Now::Nothing, Phase::Over),
                    None => self.is_sent(at, message, budget),
                }
            }
            Phase::Halts { ahead } => {
                let next = self.first_of(ahead).and_then(|(nth, one)| {
                    one.hears(at);
                    ahead.behind(nth)
                });
                let goes_on = |ahead| Phase::Halts { ahead };
                (Now::Nothing, next.map_or(Phase::Over, goes_on))
            }
            Phase::Looks { ahead, signal, to } => self.looks_at_one(ahead, signal, to),
            Phase::Ignores { ahead, signal } => {
                // If it's ignored again after a handler, that one clears too, and this may as well go on.
                let is_ignored = self.is_ignored(signal) || wrong!(IgnoreClearRunsOnAfterHandler);
                let next = is_ignored.then(|| self.clears_one(ahead, signal.into()));
                let goes_on = |ahead| Phase::Ignores { ahead, signal };
                (Now::Nothing, next.flatten().map_or(Phase::Over, goes_on))
            }
            Phase::PassesOn {
                ahead,
                signals,
                not,
            } => (Now::Nothing, self.passes_on_to_one(at, ahead, signals, not)),
            Phase::Over => (Now::Nothing, Phase::Over),
        }
    }
    fn looks_at_one(&mut self, ahead: Ahead, signal: Signal, to: To) -> (Now<S>, Phase) {
        // Somebody has taken it by now, or another signal has taken it back.
        if !self.for_process.has(signal) {
            return (Now::Nothing, Phase::Over);
        }
        let Some((nth, one)) = self.first_of(ahead) else {
            return (Now::Nothing, Phase::Over);
        };
        let looks_on = wrong!(AStopTakesTheLastThread)
            && self.does(signal) == Does::Stops
            && ahead
                .behind(nth)
                .is_some_and(|ahead| self.first_of(ahead).is_some());
        let Some(now) = self.what_it_does(signal, one).filter(|_| !looks_on) else {
            let goes_on = |ahead| Phase::Looks { ahead, signal, to };
            return (Now::Nothing, ahead.behind(nth).map_or(Phase::Over, goes_on));
        };
        if matches!(now, Now::TakeIt(_)) {
            #[cfg(test)]
            one.is_told.set(true);
            if to == To::Many || wrong!(ATimerStopsAFork) {
                self.counts_as_sent_to_many()
            }
        } else {
            self.process_loses(signal.into())
        }
        (now, Phase::Over)
    }
    fn passes_on_to_one(
        &mut self,
        at: &mut At<'_, SignalsL>,
        ahead: Ahead,
        signals: SignalSet,
        not: Nth,
    ) -> Phase {
        let mut signals = signals.and(self.for_process);
        let Some((nth, one)) = self.first_of(ahead).filter(|_| !signals.is_empty()) else {
            return Phase::Over;
        };
        if nth != not {
            let answer = self.ear(one).asks(signals, self.what_they_do(signals));
            if !answer.hears.is_empty() {
                one.hears(at)
            }
            if !answer.gone.is_empty() {
                self.process_loses(answer.gone)
            }
            signals = signals.without(answer.hears).without(answer.gone)
        }
        let goes_on = |ahead| Phase::PassesOn {
            ahead,
            signals,
            not,
        };
        let is_done = signals.is_empty();
        let next = ahead.behind(nth).filter(|_| !is_done);
        next.map_or(Phase::Over, goes_on)
    }
    /// From now on this thread sleeps where no handler runs. Whether that is new, and which signals somebody else should take.
    ///
    /// A signal that stops the process isn't one of them. It waits for this thread, however long that sleeps. A parent in `vfork` never comes here,
    /// because it hears of nothing but a kill, and so a signal that it was told of waits for it too *(record: `stop_short`)*.
    fn sleeps_deeper(&mut self, nth: Nth) -> (bool, SignalSet) {
        let for_process = self.for_process;
        let before = mem::replace(&mut self.one_mut(nth).can_take, CanTake::OnlyFatal);
        // A stop is still this thread's, by row 4 of the table. It looks again as its sleep ends.
        let one = self.one(nth);
        let answer = self
            .ear(one)
            .asks(for_process, self.what_they_do(for_process));
        let mut others = for_process.without(one.held_back);
        if !wrong!(AStopIsPassedOn) {
            others = others.without(answer.hears).without(answer.gone)
        }
        (before == CanTake::Any, others)
    }
    /// Goes on with the walk for as long as this hold has looks. Nobody else makes a step.
    fn goes(
        &mut self,
        at: &mut At<'_, SignalsL>,
        mut phase: Phase,
        budget: &mut Budget<S>,
    ) -> (Now<S>, Phase) {
        let mut now = Now::Nothing;
        while !matches!(phase, Phase::Over) {
            let is_free = matches!(phase, Phase::TakesBack { .. }) && wrong!(ClearIsFreeInBudget);
            if !is_free && !budget.spends_one() {
                break;
            }
            let before = phase.how_far();
            (now, phase) = self.step(at, phase, budget);
            if cfg!(debug_assertions) {
                check(phase.how_far() > before, "a walk gets on with each step")
            }
        }
        (now, phase)
    }
    /// The first hold of [`Phase::PassesOn`].
    fn passes_on(
        &mut self,
        at: &mut At<'_, SignalsL>,
        not: Nth,
        signals: SignalSet,
        budget: &mut Budget<S>,
    ) -> Phase {
        if signals.is_empty() || wrong!(NobodyPassesItOn) {
            return Phase::Over;
        }
        let ahead = self.everybody();
        let phase = Phase::PassesOn {
            ahead,
            signals,
            not,
        };
        self.goes(at, phase, budget).1
    }
    /// Asks the next thread what it wants at its parent's end.
    fn asks_one(&self, walk: &mut Walk, ahead: Ahead) {
        let next = self.first_of(ahead).and_then(|(nth, one)| {
            let AtItsParentsEnd(wants) = one.at_its_parents_end;
            let wants = wants.map(Into::into).unwrap_or(SignalSet::EMPTY);
            walk.then = walk.then.with(wants);
            let ahead = ahead.behind(nth);
            ahead.filter(|_| !wrong!(OnlyItsFirstThreadIsAsked))
        });
        walk.stage = next.map_or(Stage::Goes(Phase::Over), Stage::Asks)
    }
    /// First all threads are asked. Then their signals are sent, one after the other. Nothing of that is over before the walk's own phase is.
    fn tells_of_its_parent(
        &mut self,
        at: &mut At<'_, SignalsL>,
        process: Option<&Process<S>>,
        mut walk: Walk,
        (budget, family): (&mut Budget<S>, &mut InTheFamily),
    ) -> Walk {
        while let Stage::Asks(ahead) = walk.stage
            && budget.spends_one()
        {
            self.asks_one(&mut walk, ahead)
        }
        while matches!(walk.stage, Stage::Goes(Phase::Over)) {
            let Some(signal) = walk.then.lowest().filter(|_| !budget.is_empty()) else {
                break;
            };
            walk.then = walk.then.without(signal.into());
            let message = Message {
                signal,
                to: To::Process,
                from: Sender::Process(must(walk.parent, "somebody's end has begun this")).into(),
            };
            let (now, phase) = self.is_told(at, message, (budget, family));
            now.happens_to(at, process);
            walk.stage = Stage::Goes(phase);
            // Whoever has this hold tells its parent first.
            if family.news.is_some() && !wrong!(TheNextSignalHidesTheNews) {
                break;
            }
        }
        walk
    }
    /// The signal is sent, and goes as far as this hold lets it.
    fn is_told(
        &mut self,
        at: &mut At<'_, SignalsL>,
        message: Message,
        (budget, family): (&mut Budget<S>, &mut InTheFamily),
    ) -> (Now<S>, Phase) {
        budget.spends_one();
        match self.starts(at, message, (budget, family)) {
            (now, Phase::Over) => (now, Phase::Over),
            (_, phase) => self.goes(at, phase, budget),
        }
    }
    /// If SIGCHLD is ignored, nobody sends it at all: then it doesn't wait either, not even if it's held back (#4694, fact 14).
    /// Otherwise it goes as any other signal. If one waits already, that one stays, and with it which child it's about.
    ///
    /// The same goes for a child that stands still or goes on, but nobody sends that if the action has `SA_NOCLDSTOP`: sigaction(2).
    fn child_has_news(
        &mut self,
        at: &mut At<'_, SignalsL>,
        about: Sender,
        does: (&mut Budget<S>, &mut InTheFamily),
    ) -> (Now<S>, Phase) {
        if wrong!(ChildrenEndUnheard) {
            return (Now::Nothing, Phase::Over);
        }
        if self.actions.of(Signal::SIGCHLD).handler == SigAction::IGNORE
            && !wrong!(IgnoredSigchldWaits)
        {
            return (Now::Nothing, Phase::Over);
        }
        let is_an_end = matches!(
            about,
            Sender::AChild {
                did: ChildDid::Ended(_),
                ..
            }
        );
        let flags = self.actions.of(Signal::SIGCHLD).flags;
        if !is_an_end && flags.has(SigActionFlag::NOCLDSTOP) && !wrong!(EveryStopIsHeard) {
            return (Now::Nothing, Phase::Over);
        }
        let message = Message {
            signal: Signal::SIGCHLD,
            to: To::Process,
            from: about.into(),
        };
        self.is_told(at, message, does)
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
    /// This thread holds these back from now on. Is there one that it has to look at? And which ones wait for the process, and may have been this
    /// thread's to take until now? Somebody else has to hear of those.
    fn holds_back(&mut self, nth: Nth, these: SignalSet) -> (bool, SignalSet) {
        let for_process = self.for_process;
        let one = self.one_mut(nth);
        let before = mem::replace(&mut one.held_back, these);
        let looks = one.has_any_after_mask(for_process) && !wrong!(UnblockDoesntLook);
        let orphan = if wrong!(NobodyAnswersAfterABlock) {
            SignalSet::EMPTY
        } else {
            for_process.and(these.without(before))
        };
        (looks, orphan)
    }
    /// The next signal that this thread would take, and where it waits.
    fn next_for(&mut self, nth: Nth) -> Option<(Signal, Source)> {
        self.forgets_void_stops(nth);
        let one = self.one(nth);
        let own = one.for_thread.without(one.held_back);
        let shared = self.for_process.without(one.held_back);
        let last = wrong!(ProcessBeforeThread) && !shared.is_empty();
        let (all, source) = if own.is_empty() || last {
            (shared, Source::Process)
        } else {
            (own, Source::Thread)
        };
        let mistakes = if wrong!(TheLowestIsAlwaysFirst) {
            SignalSet::EMPTY
        } else {
            all.and(SignalSet::of_mistakes())
        };
        let next = mistakes.lowest().or_else(|| all.lowest())?;
        Some((next, source))
    }
    /// If the timer stands still and its signal is gone now, it goes on, and keeps its beat.
    fn is_heard(&mut self, at: &mut At<'_, SignalsL>, gone: Gone, its: &ItsTimer<'_, S>) {
        let RealTimer::HasRung { then, every } = self.timer else {
            return;
        };
        if gone.sets_the_timer && !wrong!(ATakenAlarmIsTheLast) {
            let next = its.kernel.next_beat(then, every);
            self.sets_the_timer(at, its.member, RealTimer::rings(its.kernel, next, every))
        }
    }
    /// The one place that changes the timer. Its place at a clock goes with it, in the same hold.
    fn sets_the_timer(
        &mut self,
        at: &mut At<'_, SignalsL>,
        member: &Ref<Member<S>>,
        new: RealTimer,
    ) {
        self.timer = new;
        match new {
            RealTimer::Rings { at: Some(when), .. } => {
                Timer::set(at, member, |member: &Member<S>| &member.timer, when)
            }
            RealTimer::Rings { at: None, .. } | RealTimer::Off | RealTimer::HasRung { .. } => {
                member.timer.stop(at)
            }
        }
    }
    /// A clock has rung at `now`. That may be for a time that somebody has changed meanwhile. So it counts only if the timer's own time has come
    /// by then: [`Timed`](carrick_sync::Timed).
    fn has_to_ring(&self, now: Ticks) -> bool {
        let RealTimer::Rings { at: Some(when), .. } = self.timer else {
            return false;
        };
        now >= when || wrong!(AnOldTimeRings)
    }
    /// The next signal that does something for this thread. Whatever would come before it and does nothing is gone.
    ///
    /// **A halt comes before all of them.** As long as the process has to stand, no thread takes anything.
    /// What comes with it is for [`is_heard`](Self::is_heard), in the same hold.
    fn takes(&mut self, nth: Nth) -> (Next, Gone) {
        let key = self.key_of(nth);
        let runs_first = self.one(key).taken.is_some() && wrong!(ATakenSignalRunsBeforeTheHalt);
        if self.halt.is_on() && !runs_first && !wrong!(ASignalComesBeforeTheHalt) {
            if wrong!(AHaltForgetsATakenSignal) {
                self.one_mut(key).taken = None
            }
            let next = if self.halt.has_counted(&self.one(key).stood) {
                Next::Stands
            } else {
                Next::HasToStand
            };
            return (next, Gone::NOTHING);
        }
        if let Some(taken) = self.one_mut(key).taken.take() {
            return (Next::Runs(taken), Gone::NOTHING);
        }
        let mut gone = Gone::NOTHING;
        loop {
            let Some((next, source)) = self.next_for(key) else {
                return (Next::Nothing, gone);
            };
            let is_caught = self.is_caught(next);
            let does = self.does(next);
            if !is_caught && does == Does::Stops && !wrong!(AStopThatWaitedIsForgotten) {
                return (Next::Stops, gone);
            }
            if !is_caught && matches!(does, Does::Nothing | Does::Stops) {
                self.loses(key, (next, source));
                if !wrong!(AnIgnoredAlarmIsTheLast) {
                    gone = gone.and(Gone::of(next, source))
                }
                continue;
            }
            let (sender, one) = self.takes_one(key, (next, source));
            let gone = gone.and(one);
            if is_caught {
                let action = self.take_action(next);
                let taken = Taken {
                    signal: next,
                    action,
                    info: must(sender, "a signal waits, and nobody has sent it"),
                };
                return (Next::Runs(taken), gone);
            }
            return (Next::Ends(next), gone);
        }
    }
    /// The first one of this number that waits in this place, and what it brings. Whoever takes a signal does it here.
    // In a function of its own, or `takes` would have room for all that comes with a signal beside its answer.
    #[inline(never)]
    fn takes_one(
        &mut self,
        key: Nth,
        (next, source): (Signal, Source),
    ) -> (Option<TakenInfo>, Gone) {
        let (waits, senders, rows) = match source {
            Source::Process => (&mut self.for_process, &mut self.senders, &mut self.rows),
            Source::Thread => {
                let one = must(
                    self.each.get_mut(&key),
                    "every live thread has signal state",
                );
                (&mut one.for_thread, &mut one.senders, &mut one.rows)
            }
        };
        let its = rows.takes(&next);
        let sender = its.as_ref().map(|its| **its);
        let sender = sender.or_else(|| senders.of(next).map(Into::into));
        if its.is_none() || !rows.has(&next) {
            *waits = waits.without(next.into())
        }
        if let Some(its) = its {
            self.gone.adds(its)
        }
        // The process may never have had this signal. Then nobody else's name is there to take.
        #[cfg(carrick_planted)]
        let sender = if wrong!(AThreadsOwnHasTheProcessesSender) {
            self.senders.of(next).map(Into::into).or(sender)
        } else {
            sender
        };
        (sender, Gone::of(next, source))
    }
    /// The next one of these, whatever the thread holds back: for rt_sigtimedwait(2).
    fn takes_one_of(&mut self, nth: Nth, these: SignalSet) -> Option<(Signal, TakenInfo, Gone)> {
        let key = self.key_of(nth);
        if !wrong!(AVoidStopIsAnAnswer) {
            self.forgets_void_stops(key)
        }
        let own = self.one(key).for_thread.and(these);
        let (all, source) = if own.is_empty() {
            (self.for_process.and(these), Source::Process)
        } else {
            (own, Source::Thread)
        };
        let mistakes = all.and(SignalSet::of_mistakes());
        let next = mistakes.lowest().or_else(|| all.lowest())?;
        let (info, gone) = self.takes_one(key, (next, source));
        let info = must(info, "a signal waits, and nobody has sent it");
        Some((next, info, gone))
    }
    /// All of this number that wait there are gone, in one step: it does nothing, or it stops the process, and then there is only one.
    fn loses(&mut self, nth: Nth, (signal, source): (Signal, Source)) {
        match source {
            Source::Process => self.process_loses(signal.into()),
            Source::Thread => {
                let one = must(
                    self.each.get_mut(&nth),
                    "every live thread has signal state",
                );
                one.for_thread = one.for_thread.without(signal.into());
                if !wrong!(AThreadsOwnStopKeepsItsPlace) {
                    one.rows.loses(&signal, &mut self.gone)
                }
            }
        }
    }
    /// The same, and if that was SIGALRM the timer goes on.
    fn takes_and_sets(
        &mut self,
        at: &mut At<'_, SignalsL>,
        nth: Nth,
        its: &ItsTimer<'_, S>,
    ) -> Next {
        let (next, gone) = self.takes(nth);
        self.is_heard(at, gone, its);
        next
    }
    /// See [`OfProcess::takes_for_wait`].
    fn takes_for_wait(
        &mut self,
        at: &mut At<'_, SignalsL>,
        nth: Nth,
        process: &Process<S>,
        thread: &Thread<S>,
        its: &ItsTimer<'_, S>,
    ) -> WaitSignal {
        let has_to_stand = |at: &mut At<'_, SignalsL>, says| {
            if !wrong!(AnAlertForTheHaltIsLost) {
                thread.post(at, SIGNAL)
            }
            says
        };
        let next = if wrong!(AnAlarmThatWakesIsTheLast) {
            self.takes(nth).0
        } else {
            self.takes_and_sets(at, nth, its)
        };
        match next {
            Next::Nothing => WaitSignal::Nothing,
            Next::Stops => has_to_stand(at, WaitSignal::Stops),
            Next::HasToStand => has_to_stand(at, WaitSignal::HasToStand),
            Next::Stands => WaitSignal::Stands,
            Next::Ends(signal) => {
                process.end_as(at, Status::Signalled(signal).into());
                WaitSignal::Ends(signal)
            }
            Next::Runs(taken) => {
                let held_back = {
                    let one = self.one_mut(nth);
                    one.taken = Some(taken);
                    one.held_back
                };
                thread.post(at, SIGNAL);
                let rest = self.for_process.without(held_back).lowest();
                let decides = match rest {
                    Some(next) if wrong!(TheLastSignalDecides) => *self.actions.of(next),
                    _ => taken.action,
                };
                let restarts = decides.flags.has(SigActionFlag::RESTART);
                WaitSignal::Runs(if restarts {
                    Then::Again
                } else {
                    Then::Interrupted
                })
            }
        }
    }
    /// See [`OfProcess::looks_for_one_of`]. `lets_through` takes what every wait takes.
    fn looks_for_one_of(
        &mut self,
        at: &mut At<'_, SignalsL>,
        nth: Nth,
        set: SignalSet,
        time: ItsTime,
        lets_through: impl FnOnce(&mut Self, &mut At<'_, SignalsL>) -> WaitSignal,
    ) -> (Looked, Phase, Gone) {
        let set = if wrong!(AStopIsAnAnswer) {
            set
        } else {
            set.without(SignalSet::unstoppable())
        };
        // It may have slept for these.
        let has_slept = !mem::replace(&mut self.one_mut(nth).waits_for, set).is_empty();
        // A halt cuts a sleep short, as any signal does. What comes meanwhile is for the next call *(record: `waits_for_signals-stops`)*. But
        // the first look has whatever is there already: sigwaitinfo(2). With a time of 0 there is only that one.
        let is_cut = has_slept || time != ItsTime::None && wrong!(AStopHidesWhatIsThere);
        let stands = self.halt.is_on() && is_cut && !wrong!(AStoppedWaitTakesASignal);
        let its = (!stands).then(|| self.takes_one_of(nth, set)).flatten();
        let mut gone = Gone::NOTHING;
        let looked = if let Some((signal, info, its)) = its {
            if !wrong!(AnAlarmForACallIsTheLast) {
                gone = its
            }
            Looked::Got(signal, info)
        } else if time == ItsTime::None {
            Looked::TimeOver
        } else {
            match lets_through(self, at) {
                WaitSignal::Ends(signal) => Looked::Ends(signal),
                // It stands on its way out.
                WaitSignal::Runs(_)
                | WaitSignal::Stops
                | WaitSignal::HasToStand
                | WaitSignal::Stands => Looked::Interrupted,
                WaitSignal::Nothing if time == ItsTime::IsOver => Looked::TimeOver,
                WaitSignal::Nothing => Looked::Sleeps,
            }
        };
        if looked == Looked::TimeOver && wrong!(ItStopsWaitingInALaterHold) {
            return (looked, Phase::Over, gone);
        }
        if looked == Looked::Sleeps {
            if wrong!(ItSleepsBeforeItSaysSo) {
                self.one_mut(nth).waits_for = SignalSet::EMPTY
            }
            return (looked, Phase::Over, gone);
        }
        let (goes_by, let_through) = self.waits_no_more(at, nth);
        if !wrong!(AnAlarmBesideAnAnswerIsTheLast) {
            gone = gone.and(let_through)
        }
        if wrong!(WhoeverGetsOneTellsNobody) {
            return (looked, Phase::Over, gone);
        }
        (
            looked,
            self.passes_on(at, nth, goes_by, &mut Budget::of_one_hold()),
            gone,
        )
    }
    /// This thread's call in rt_sigtimedwait(2) has its answer, and waits for nothing from now on. So other rows of the [table](told) count for it, and
    /// it's asked what is left. What comes back goes by, and may be somebody else's.
    fn waits_no_more(&mut self, at: &mut At<'_, SignalsL>, nth: Nth) -> (SignalSet, Gone) {
        let key = self.key_of(nth);
        let one = self.one_mut(key);
        let set = mem::replace(&mut one.waits_for, SignalSet::EMPTY);
        let (own, shared) = (one.for_thread, self.for_process);
        let does = self.what_they_do(own.with(shared));
        let one = self.one(key);
        let ear = self.ear(one);
        let (own, others) = (ear.asks(own, does), ear.asks(shared, does));
        let hears = if wrong!(ItsOwnBesideItsAnswerIsUnheard) {
            others.hears
        } else {
            own.hears.with(others.hears)
        };
        if !hears.is_empty() && !wrong!(TheAnswerUsesUpTheAlert) {
            one.hears(at)
        }
        if !own.gone.is_empty() && !wrong!(ItForgetsWhatItLetsThrough) {
            let one = must(
                self.each.get_mut(&key),
                "every live thread has signal state",
            );
            one.for_thread = one.for_thread.without(own.gone);
            one.rows
                .loses_all_of(|signal| own.gone.has(*signal), &mut self.gone)
        }
        let mut gone = Gone::NOTHING;
        if !others.gone.is_empty() && !wrong!(ItForgetsWhatItLetsThrough) {
            self.process_loses(others.gone);
            gone = Gone::of(others.gone, Source::Process)
        }
        let goes_by = shared.without(others.hears).without(others.gone);
        (goes_by.and(set), gone)
    }
    /// Takes only a pending unblocked signal that ends the process, leaving caught signals pending.
    fn takes_fatal(&mut self, nth: Nth) -> Option<Signal> {
        let key = self.key_of(nth);
        let held = self.one(key).held_back;
        let check_from = |this: &mut Self, source: Source| -> Option<Signal> {
            let mut candidates = match source {
                Source::Thread => this.one(key).for_thread.without(held),
                Source::Process => this.for_process.without(held),
            };
            while let Some(sig) = candidates.lowest() {
                candidates = candidates.without(sig.into());
                if !this.is_caught(sig)
                    && (this.ends_it_now(sig) || wrong!(ABreathEndsAStoppedProcess))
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
    fn has_handler(&mut self, nth: Nth, signal: Signal) -> bool {
        !self.one(nth).held_back.has(signal) && self.is_caught(signal)
    }
    /// If the signal does nothing from now on, one that waits is gone, also one that is held back: sigaction(2), "POSIX.1-2001
    /// specifies", and #4698, fact 5. Gives back what the process wanted before.
    fn wants(&mut self, signal: Signal, new: SigAction) -> (SigAction, Phase) {
        let old = mem::replace(self.actions.of(signal), new);
        if !self.is_ignored(signal) || wrong!(AnIgnoredOneStillWaits) {
            return (old, Phase::Over);
        }
        self.process_loses(signal.into());
        let ahead = self.everybody();
        (old, Phase::Ignores { ahead, signal })
    }
}
impl<S: Sys> Rest<S> {
    /// `None` if nothing is left.
    pub(crate) fn of(process: Option<&Ref<Process<S>>>, walk: Walk) -> Option<Self> {
        let over = Walk {
            stage: Stage::Goes(Phase::Over),
            then: SignalSet::EMPTY,
            ..walk
        };
        Rest::of_both(process, over, walk)
    }
    fn of_both(process: Option<&Ref<Process<S>>>, sigchld: Walk, other: Walk) -> Option<Self> {
        let is_left = !sigchld.is_over() || !other.is_over();
        is_left.then(|| Rest {
            process: process.cloned(),
            sigchld,
            other,
        })
    }
    /// Whether it still has to send a signal, for its parent's end. That may be SIGCONT, so the family's lock has to be around it.
    pub(crate) fn has_to_send(&self) -> bool {
        !self.other.then.is_empty()
    }
    /// `signals` are those in which it began. `between` comes before each hold. If it has more signals to [send](Self::sends), that comes first.
    pub(crate) fn finishes<H: Level>(
        self,
        at: &mut At<'_, H>,
        signals: &OfProcess<S>,
        budget: &mut Budget<S>,
        between: fn(&mut At<'_, H>),
    ) {
        let process = self.process.as_deref();
        signals.finishes(
            at,
            process,
            self.sigchld,
            &mut Budget::of_one_hold(),
            between,
        );
        signals.finishes(at, process, self.other, budget, between)
    }
    /// One hold of those that it still [has to send](Self::has_to_send), and what is left then.
    pub(crate) fn sends(
        &mut self,
        at: &mut At<'_, FamilyL>,
        signals: &OfProcess<S>,
        budget: &mut Budget<S>,
    ) -> Option<OfAHalt> {
        let process = self.process.as_deref();
        let (other, news) = signals.sends_more(at, process, self.other, budget);
        self.other = other;
        news
    }
    /// If only SIGCHLD was sent, this is all of it, in less room.
    pub(crate) fn of_sigchld(self) -> RestOfSigchld<S> {
        check(self.other.is_over(), "another signal is on its way too");
        RestOfSigchld {
            process: self.process,
            walk: self.sigchld,
        }
    }
}
/// What is left of a SIGCHLD that came alone, as [`Rest`] has it for two signals.
#[must_use = "until it's finished, somebody may not have heard of a signal"]
pub(crate) struct RestOfSigchld<S: Sys> {
    process: Option<Ref<Process<S>>>,
    walk: Walk,
}
impl<S: Sys> RestOfSigchld<S> {
    /// As [`Rest::finishes`].
    pub(crate) fn finishes<H: Level>(
        self,
        at: &mut At<'_, H>,
        signals: &OfProcess<S>,
        between: fn(&mut At<'_, H>),
    ) {
        signals.finishes(
            at,
            self.process.as_deref(),
            self.walk,
            &mut Budget::of_one_hold(),
            between,
        )
    }
}
impl<S: Sys> OfProcess<S> {
    fn owner(&self) -> Owner {
        Owner(core::ptr::from_ref(self) as usize)
    }
    fn walk(&self, phase: Phase) -> Walk {
        let owner = self.owner();
        Walk {
            owner,
            stage: Stage::Goes(phase),
            then: SignalSet::EMPTY,
            parent: None,
        }
    }
    /// The signal is sent to one thread or to the whole process, in this hold of the caller's, or in one of its own.
    #[must_use = "its parent has to hear the news in this hold of the family's lock"]
    pub(crate) fn is_told(
        &self,
        at: &mut At<'_, FamilyL>,
        process: Option<&Process<S>>,
        message: Message,
        budget: &mut Budget<S>,
    ) -> (Walk, Option<OfAHalt>) {
        let mut family = InTheFamily::new(at);
        let walk = self.all.with(at, |all, at| {
            let (now, phase) = all.is_told(at, message, (budget, &mut family));
            now.happens_to(at, process);
            self.walk(phase)
        });
        (walk, family.news)
    }
    /// The same, and what is left to do of it.
    // In a function of its own, or its caller would have room for this too in a hold that goes through many processes.
    #[inline(never)]
    #[must_use = "its parent has to hear the news in this hold of the family's lock"]
    pub(crate) fn tells(
        &self,
        at: &mut At<'_, FamilyL>,
        process: Option<&Ref<Process<S>>>,
        message: Message,
        budget: &mut Budget<S>,
    ) -> (Option<Rest<S>>, Option<OfAHalt>) {
        let (walk, news) = self.is_told(at, process.map(|process| &**process), message, budget);
        (Rest::of(process, walk), news)
    }
    /// A clock has rung at `now` for the timer of `member`, whose signals these are. If its time has come, SIGALRM comes, as in [`Self::tells`]. The timer
    /// stands still from now on, until a handler has heard one.
    #[must_use = "its parent has to hear the news in this hold of the family's lock"]
    pub(crate) fn rings(
        &self,
        at: &mut At<'_, FamilyL>,
        now: Ticks,
        process: Option<&Ref<Process<S>>>,
        member: &Ref<Member<S>>,
        budget: &mut Budget<S>,
    ) -> (Option<Rest<S>>, Option<OfAHalt>) {
        let mut family = InTheFamily::new(at);
        let walk = self.all.with(at, |all, at| {
            if !all.has_to_ring(now) {
                return self.walk(Phase::Over);
            }
            let stands = match all.timer {
                #[cfg(carrick_planted)]
                RealTimer::Rings {
                    at: Some(when),
                    then,
                    every,
                } if wrong!(AnIgnoredTimerRingsOn) => RealTimer::Rings {
                    at: Some(Ticks(when.0.saturating_add(1_000))),
                    then,
                    every,
                },
                RealTimer::Rings { then, every, .. } if !every.is_zero() => {
                    RealTimer::HasRung { then, every }
                }
                RealTimer::Rings { .. } | RealTimer::HasRung { .. } | RealTimer::Off => {
                    RealTimer::Off
                }
            };
            all.sets_the_timer(at, member, stands);
            let message = Message {
                signal: Signal::SIGALRM,
                to: To::Process,
                from: Sender::ATimer.into(),
            };
            let (does, phase) = all.is_told(at, message, (budget, &mut family));
            does.happens_to(at, process.map(|process| &**process));
            self.walk(phase)
        });
        (Rest::of(process, walk), family.news)
    }
    /// One more hold of a walk, which sends no other signal.
    fn goes_on<H: Level>(
        &self,
        at: &mut At<'_, H>,
        process: Option<&Process<S>>,
        walk: Walk,
        budget: &mut Budget<S>,
    ) -> Walk {
        self.is_its(&walk);
        self.all.with(at, |all, at| {
            let mut walk = walk;
            if let Stage::Goes(phase) = walk.stage {
                let (now, phase) = all.goes(at, phase, budget);
                walk.stage = Stage::Goes(phase);
                now.happens_to(at, process)
            }
            walk
        })
    }
    /// The same for one that has more signals to send, once each of the threads has been asked: [`Self::hears_of_its_parent`].
    fn sends_more(
        &self,
        at: &mut At<'_, FamilyL>,
        process: Option<&Process<S>>,
        walk: Walk,
        budget: &mut Budget<S>,
    ) -> (Walk, Option<OfAHalt>) {
        let mut family = InTheFamily::new(at);
        let walk = self.goes_on(at, process, walk, budget);
        let walk = self.all.with(at, |all, at| {
            all.tells_of_its_parent(at, process, walk, (budget, &mut family))
        });
        (walk, family.news)
    }
    fn is_its(&self, walk: &Walk) {
        check(
            walk.owner == self.owner(),
            "a walk goes on in another process",
        )
    }
    /// All that is left of a walk, with something `between` two holds.
    fn finishes<H: Level>(
        &self,
        at: &mut At<'_, H>,
        process: Option<&Process<S>>,
        mut walk: Walk,
        budget: &mut Budget<S>,
        between: fn(&mut At<'_, H>),
    ) {
        check(
            walk.then.is_empty(),
            "a signal is sent without the family's lock",
        );
        while !walk.is_over() {
            between(at);
            budget.looks = Budget::<S>::looks_of_one_hold();
            walk = self.goes_on(at, process, walk, budget)
        }
    }
    /// The same for a walk that sends nothing, so it ends nobody.
    fn finishes_alone<H: Level>(
        &self,
        at: &mut At<'_, H>,
        walk: Walk,
        between: fn(&mut At<'_, H>),
    ) {
        self.finishes(at, None, walk, &mut Budget::of_one_hold(), between)
    }
    pub(crate) fn new(at: &mut At<'_, Top>, whose: Whose) -> Result<Self, TakeError> {
        let all = Locked::new(Signals::new(at, whose)?);
        Ok(OfProcess { all })
    }
    /// The kernel's thread for the first one, as process 1 or a child begins.
    pub(crate) fn runs_on<H: Level>(&self, at: &mut At<'_, H>, thread: Ref<Thread<S>>) {
        self.all
            .with(at, |all, _| all.one_mut(Nth::FIRST).runs = Some(thread))
    }
    /// Whether anybody has told this thread to look since the last time that a test asked.
    #[cfg(test)]
    pub(crate) fn has_been_told(&self, at: &mut At<'_, Top>, nth: Nth) -> bool {
        self.all.with(at, |all, _| all.one_mut(nth).is_told.take())
    }
    /// Whether this signal has come since the last time. From now on it's held back, so that it waits.
    #[cfg(test)]
    pub(crate) fn has_come(&self, at: &mut At<'_, Top>, signal: Signal) -> bool {
        self.came_from(at, signal).is_some()
    }
    /// The same, and who has sent it.
    #[cfg(test)]
    pub(crate) fn came_from(&self, at: &mut At<'_, Top>, signal: Signal) -> Option<Sender> {
        self.all.with(at, |all, _| {
            let first = *all
                .each
                .starting_at(&Nth::FIRST)
                .expect("a process has a thread")
                .0;
            let one = all.one_mut(first);
            one.held_back = one.held_back.with(signal.into());
            let has_come = all.for_process.has(signal);
            all.for_process = all.for_process.without(signal.into());
            has_come.then(|| must(*all.senders.of(signal), "somebody has sent it"))
        })
    }
    /// Another thread's entry, for tests.
    #[cfg(test)]
    pub(crate) fn adds_an_entry(&self, at: &mut At<'_, Top>, held_back: SignalSet) -> Nth {
        self.adds_an_entry_on(at, held_back, None)
    }
    /// The same with the kernel's thread for it.
    #[cfg(test)]
    pub(crate) fn adds_an_entry_on(
        &self,
        at: &mut At<'_, Top>,
        held_back: SignalSet,
        runs: Option<Ref<Thread<S>>>,
    ) -> Nth {
        let nth = self.expects_a_thread(at);
        self.enters(at, nth, held_back, runs);
        nth
    }
    /// The same for one that is expected already.
    #[cfg(test)]
    pub(crate) fn enters(
        &self,
        at: &mut At<'_, Top>,
        nth: Nth,
        held_back: SignalSet,
        runs: Option<Ref<Thread<S>>>,
    ) {
        let place = ThreadPlace::new(at).expect("memory");
        (self.all).with(at, |all, _| {
            all.adds(place, nth, held_back, runs, ThreadName::new(&[]))
        })
    }
    /// The mistake to guard against: a thread's signals go to the place of the first one, which has gone.
    #[cfg(carrick_planted)]
    pub(crate) fn move_to_the_first<H: Level>(
        &self,
        at: &mut At<'_, H>,
        nth: Nth,
        place: ThreadPlace<S>,
    ) {
        self.all.with(at, |all, _| {
            let its = must(all.each.remove(&nth), "every live thread has signal state");
            all.each.insert(place.entry, Nth::FIRST, its);
        })
    }
    /// The kernel thread that this process counts as `nth`, if it still lives.
    pub(crate) fn thread_of(&self, at: &mut At<'_, FamilyL>, nth: Nth) -> Option<Ref<Thread<S>>> {
        self.all.with(at, |all, _| {
            all.each.get(&nth).and_then(|one| one.runs.clone())
        })
    }
    /// Whether this is one of its threads (used by the loom model).
    #[cfg(test)]
    pub(crate) fn has_an_entry(&self, at: &mut At<'_, FamilyL>, nth: Nth) -> bool {
        self.all.with(at, |all, _| all.each.get(&nth).is_some())
    }
    /// Where the thread may run that this process counts as `nth`. `None` if it has gone, or is only about to come.
    pub(crate) fn runs_where(&self, at: &mut At<'_, FamilyL>, nth: Nth) -> Option<CpuSet> {
        self.all.with(at, |all, at| {
            let thread = all.each.get(&nth)?.runs.as_ref()?;
            Some(thread.allowed(&mut at.lend()))
        })
    }
    /// The same for the process's own number, whose thread has gone.
    pub(crate) fn the_first_ran_on(&self, at: &mut At<'_, FamilyL>) -> Option<CpuSet> {
        self.all.with(at, |all, _| all.the_first_ran_on)
    }
    /// Sets this thread's name (`prctl(PR_SET_NAME)` and program start).
    pub(crate) fn is_called(&self, at: &mut At<'_, Top>, nth: Nth, name: ThreadName) {
        self.all.with(at, |all, _| all.one_mut(nth).name = name)
    }
    /// Reads this thread's name (`prctl(PR_GET_NAME)`).
    pub(crate) fn name(&self, at: &mut At<'_, Top>, nth: Nth) -> ThreadName {
        self.all.with(at, |all, _| all.one(nth).name)
    }
    /// Name and five signal masks of the thread numbered as the process, or what it had before it left.
    pub(crate) fn first_status(
        &self,
        at: &mut At<'_, FamilyL>,
        main: Nth,
    ) -> (ThreadName, SignalMasks) {
        self.all.with(at, |all, _| {
            let (name, sig_blk) = all
                .each
                .get(&main)
                .map_or((all.the_first_name, all.the_first_blk), |one| {
                    (one.name, one.shows_as_blocked())
                });
            let (sig_ign, sig_cgt) = all.actions.ignored_and_caught();
            (
                name,
                SignalMasks {
                    sig_pnd: SignalSet::EMPTY,
                    shd_pnd: all.for_process,
                    sig_blk,
                    sig_ign,
                    sig_cgt,
                },
            )
        })
    }
    /// One rule for a live thread's state in `/proc/.../stat` and `/proc/.../status`.
    fn thread_live_state(all: &Signals<S>, one: &OfOne<S>) -> LiveState {
        let stood = all.halt.has_counted(&one.stood) || wrong!(ProcToldToStopShowsTAlready);
        let stopped = all.halt.is_on() && stood && !wrong!(ProcStoppedShowsAsSleeping);
        // Whoever began the wait has said what ends it.
        let hears = one.runs.as_ref().and_then(|it| it.hears_in_its_wait());
        if stopped && !(hears.is_some() && wrong!(ProcAsleepBeforeStopped)) {
            return LiveState::Stopped;
        }
        match hears {
            None => LiveState::Running,
            Some(alerts) if alerts.has(SIGNAL) || wrong!(ProcEachSleepIsLight) => {
                LiveState::Sleeping
            }
            Some(_) => LiveState::SleepingDeep,
        }
    }
    /// Read-only snapshot of a live thread for `/proc/.../stat`. Never wakes, stops, or waits.
    pub(crate) fn proc_thread_stat<H: Level>(
        &self,
        at: &mut At<'_, H>,
        nth: Nth,
        main: Nth,
    ) -> Option<ThreadStat> {
        self.all.with(at, |all, _| {
            let one = all.each.get(&nth)?;
            let state = Self::thread_live_state(all, one);
            let leader_gone = all.each.get(&main).is_none();
            Some(ThreadStat {
                name: one.name,
                state,
                threads: all.count.saturating_add(u32::from(leader_gone)),
            })
        })
    }
    /// Read-only snapshot of a live thread for `/proc/.../syscall`. Never wakes, stops, or waits.
    ///
    /// Returns `None` if `nth` has already exited. A thread stands from the hold in which it was counted, and that is before its parent hears
    /// of the stop. It never runs behind that, as on Linux *(record: `proc_syscall-stopped`)*. Only one that has been killed does.
    pub(crate) fn proc_thread_syscall<H: Level>(
        &self,
        at: &mut At<'_, H>,
        nth: Nth,
    ) -> Option<ProcSyscall> {
        self.all.with(at, |all, _| {
            let one = all.each.get(&nth)?;
            let stands = all.halt.has_counted(&one.stood) && !wrong!(OnlyWhoeverSleepsShowsWhere);
            let its = one.runs.as_ref().and_then(|thread| {
                if stands {
                    thread.stands_in().map(ProcSyscall::Stands)
                } else {
                    thread.waiting_in().map(ProcSyscall::Waiting)
                }
            });
            Some(its.unwrap_or(ProcSyscall::Running))
        })
    }
    /// Whether `nth` is still a live thread in this process.
    pub(crate) fn thread_is_alive<H: Level>(&self, at: &mut At<'_, H>, nth: Nth) -> bool {
        self.all.with(at, |all, _| all.each.get(&nth).is_some())
    }
    /// Snapshot of an exited thread-group leader while sibling threads still live.
    ///
    /// Bare: thread count.
    pub(crate) fn exited_leader_stat(&self, at: &mut At<'_, FamilyL>) -> (ThreadName, u32) {
        self.all.with(at, |all, _| {
            (all.the_first_name, all.count.saturating_add(1))
        })
    }
    /// Read-only snapshot of a live thread's status and signal masks for `/proc/.../status`.
    pub(crate) fn proc_thread_status<H: Level>(
        &self,
        at: &mut At<'_, H>,
        nth: Nth,
        main: Nth,
    ) -> Option<ThreadStatus> {
        self.all.with(at, |all, _| {
            let one = all.each.get(&nth)?;
            let state = Self::thread_live_state(all, one);
            let leader_gone = all.each.get(&main).is_none();
            let (sig_ign, sig_cgt) = all.actions.ignored_and_caught();
            let sig_blk = one.shows_as_blocked();
            Some(ThreadStatus {
                name: one.name,
                state,
                threads: all.count.saturating_add(u32::from(leader_gone)),
                masks: SignalMasks {
                    sig_pnd: one.for_thread,
                    shd_pnd: all.for_process,
                    sig_blk,
                    sig_ign,
                    sig_cgt,
                },
            })
        })
    }
    /// Snapshot of an exited thread-group leader's status while sibling threads still live.
    pub(crate) fn exited_leader_status(&self, at: &mut At<'_, FamilyL>) -> ThreadStatus {
        self.all.with(at, |all, _| {
            let (sig_ign, sig_cgt) = all.actions.ignored_and_caught();
            let sig_blk = if wrong!(ProcStatusZombieZeroMasks) {
                SignalSet::EMPTY
            } else {
                all.the_first_blk
            };
            ThreadStatus {
                name: all.the_first_name,
                state: LiveState::Running,
                threads: all.count.saturating_add(1),
                masks: SignalMasks {
                    sig_pnd: SignalSet::EMPTY,
                    shd_pnd: all.for_process,
                    sig_blk,
                    sig_ign,
                    sig_cgt,
                },
            }
        })
    }
    /// Updates a thread's name (`comm`), including an exited leader while siblings still live.
    /// Returns `false` if a non-leader thread has already exited.
    pub(crate) fn set_thread_name<H: Level>(
        &self,
        at: &mut At<'_, H>,
        nth: Nth,
        numbered: Numbered,
        name: ThreadName,
    ) -> bool {
        self.all.with(at, |all, _| {
            if let Some(one) = all.each.get_mut(&nth) {
                one.name = name;
                true
            } else if numbered == Numbered::AsItsProcess {
                all.the_first_name = name;
                true
            } else {
                false
            }
        })
    }
    /// From now on this thread may run there. The machine has some of these CPUs. If it has gone and is numbered as its process, that number still
    /// has a set, and nobody runs there. `None` if another one has gone, or it's only about to come.
    pub(crate) fn sends(
        &self,
        at: &mut At<'_, FamilyL>,
        nth: Nth,
        numbered: Numbered,
        to: CpuSet,
    ) -> Option<Sent<S>> {
        self.all.with(at, |all, at| {
            if let Some(one) = all.each.get(&nth) {
                let thread = one.runs.as_ref()?;
                let moved = must(
                    thread.restrict(&mut at.lend(), to),
                    "the machine has these CPUs",
                );
                return Some(Sent::Moved(thread.clone(), moved));
            }
            let kept = all.the_first_ran_on.as_mut();
            let kept = kept.filter(|_| numbered == Numbered::AsItsProcess)?;
            *kept = to;
            Some(Sent::IsOver)
        })
    }
    /// Returns the first live thread's kernel handle, if any (used by the loom model).
    #[cfg(test)]
    pub(crate) fn first_thread<H: Level>(&self, at: &mut At<'_, H>) -> Option<Ref<Thread<S>>> {
        self.all.with(at, |all, _| {
            all.each
                .starting_at(&Nth::FIRST)
                .and_then(|(_, one)| one.runs.clone())
        })
    }
    /// Another thread is to come, and this is which one it'll be.
    pub(crate) fn expects_a_thread(&self, at: &mut At<'_, Top>) -> Nth {
        self.all.with(at, |all, _| {
            all.last = must(all.last.after(), "nobody makes 2^64 threads");
            all.last
        })
    }
    /// What this one holds back and has waiting, whichever place it has (used by the loom model).
    #[cfg(test)]
    pub(crate) fn first_waits_for<H: Level>(&self, at: &mut At<'_, H>) -> SignalSet {
        self.all.with(at, |all, _| {
            let first = all.each.starting_at(&Nth::FIRST);
            let (_, one) = first.expect("a process has a thread");
            one.waiting(all.for_process)
        })
    }
    /// Inserts a new sibling thread's signal state inside `FamilyL`, holding `SignalsL` across `commit`
    /// so the new thread cannot observe `Signals` on another CPU before its entry exists.
    pub(crate) fn adds_thread_in<E>(
        &self,
        at: &mut At<'_, FamilyL>,
        place: ThreadPlace<S>,
        maker: Nth,
        nth: Nth,
        commit: impl FnOnce(&mut At<'_, SignalsL>) -> Result<Ref<Thread<S>>, E>,
    ) -> Result<Ref<Thread<S>>, E> {
        self.all.with(at, |all, at| {
            let thread = commit(at)?;
            // The halt counts it, so it stands before its first step.
            if all.halt.is_on() && !wrong!(ANewThreadMissesTheStop) {
                thread.post(at, SIGNAL)
            }
            let (held_back, wants, name) = {
                let its = all.one(maker);
                let name = if wrong!(AThreadHasNoName) {
                    ThreadName::new(&[])
                } else {
                    its.name
                };
                (its.held_back, its.at_its_parents_end, name)
            };
            all.adds(place, nth, held_back, Some(thread.clone()), name);
            if wrong!(AThreadGetsItsCreatorsSignal) {
                all.one_mut(nth).at_its_parents_end = wants
            }
            Ok(thread)
        })
    }
    /// This thread runs no more of its program, and is still there for a while. No signal finds it from now on: neither does one for it alone do
    /// anything, nor is it asked about one for its process *(Linux 6.12, x86-64)*.
    ///
    /// What waits for the process and what it could have taken goes to another one, and that begins in the same hold. If all others hold that
    /// back, it goes on waiting for the process, until one of them lets it through *(record: `thread_own-leaves`)*.
    ///
    /// It also comes off the halt's count, because what it does from now on may take long. If a halt is on, it may be the last that all others have
    /// waited for, and then its parent hears of that. So that needs the family's lock, and whoever hears [`StillCounts`] goes on with
    /// [`comes_off_the_count`](Self::comes_off_the_count).
    #[must_use = "as long as it counts, nobody hears that all others stand"]
    pub(crate) fn takes_no_more(
        &self,
        at: &mut At<'_, Drain>,
        nth: Nth,
    ) -> Result<(), StillCounts> {
        let (walk, counts) = self.begins_to_leave(at, nth, &mut Budget::of_one_hold());
        self.finishes_alone(at, walk, goes_on_at_once);
        self.gives_back(at);
        counts
    }
    /// The memory of those that wait no more goes back. Nobody has to do this: they don't count any more, and the next ones have their places.
    /// But then they stay until the process ends.
    ///
    /// They are given back in one go. If they ever hold somebody up, this is the place to pause.
    fn gives_back<H: Level>(&self, at: &mut At<'_, H>) {
        let gone = self.all.with(at, |all, _| {
            if !wrong!(APlaceNeverComesBack) {
                all.in_rows = all.that_wait()
            }
            mem::take(&mut all.gone)
        });
        drop(gone)
    }
    /// The first hold of that.
    fn begins_to_leave<H: Level>(
        &self,
        at: &mut At<'_, H>,
        nth: Nth,
        budget: &mut Budget<S>,
    ) -> (Walk, Result<(), StillCounts>) {
        let (phase, counts) = self.all.with(at, |all, at| {
            let Some(one) = all.each.get_mut(&nth) else {
                return (Phase::Over, Ok(()));
            };
            let before = one.held_back;
            if one.left_blk.is_none() {
                one.left_blk = Some(before);
            }
            if !wrong!(TheDeadStillAnswer) {
                one.held_back = SignalSet::EVERY
            }
            let waited_for = if wrong!(ADeadOneStillWaits) {
                one.waits_for
            } else {
                mem::replace(&mut one.waits_for, SignalSet::EMPTY)
            };
            // What waits for this one alone never comes to anybody.
            one.for_thread = SignalSet::EMPTY;
            one.rows.loses_all(&mut all.gone);
            let its = SignalSet::EVERY.without(before);
            let its = if wrong!(AKilledWaiterTellsNobody) {
                its
            } else {
                its.with(waited_for)
            };
            let orphan = all.for_process.and(its);
            let counts = if all.halt.is_on() {
                Err(StillCounts)
            } else {
                let all_stand = all.counts_no_more(nth);
                check(all_stand.is_none(), "nobody has to stand, and all do");
                Ok(())
            };
            (all.passes_on(at, nth, orphan, budget), counts)
        });
        (self.walk(phase), counts)
    }
    /// The rest of that, if a halt was on. It may be over by now, or another one.
    #[must_use = "its parent has to hear of it in the same hold of the family's lock"]
    pub(crate) fn comes_off_the_count(
        &self,
        at: &mut At<'_, FamilyL>,
        nth: Nth,
        _: StillCounts,
    ) -> Option<OfAHalt> {
        self.all.with(at, |all, _| all.counts_no_more(nth))
    }
    /// The process has a signal that stops it, and this thread takes that. So all threads have to stand from now on, and all are told to look.
    ///
    /// Somebody may have taken it back since the thread has [seen](Next::Stops) it, or it's another one's turn. Then nothing happens, and the thread
    /// looks again.
    pub(crate) fn begins_to_stop(
        &self,
        at: &mut At<'_, FamilyL>,
        nth: Nth,
        budget: &mut Budget<S>,
    ) -> Walk {
        let phase = self
            .all
            .with(at, |all, at| all.begins_to_stop(at, nth, budget));
        self.walk(phase)
    }
    /// The signal that would stop the process now, if this thread took it. `None` if somebody has taken it back, or if a halt is on.
    pub(crate) fn next_stop(&self, at: &mut At<'_, FamilyL>, nth: Nth) -> Option<Signal> {
        self.all
            .with(at, |all, _| all.next_stop(nth))
            .map(|(signal, _)| signal)
    }
    /// That signal does nothing, because the process's group is orphaned: setpgid(2).
    pub(crate) fn loses_a_stop(&self, at: &mut At<'_, FamilyL>, nth: Nth) {
        self.all.with(at, |all, _| {
            if let Some(stop) = all.next_stop(nth) {
                all.loses(all.key_of(nth), stop)
            }
        })
    }
    /// Whether the process has to stand just now.
    pub(crate) fn has_to_stand_still(&self, at: &mut At<'_, FamilyL>) -> bool {
        self.all.with(at, |all, _| all.halt.is_on())
    }
    /// The rest of that. Whoever has begun it finishes it before it stands itself, also if its process has been killed by then.
    pub(crate) fn tells_all_to_stand(&self, at: &mut At<'_, Top>, walk: Walk) {
        self.finishes_alone(at, walk, others_go_first::<S>)
    }
    /// This thread stands from now on, if it still has to.
    #[must_use = "its parent has to hear of it in the same hold of the family's lock"]
    pub(crate) fn stands(&self, at: &mut At<'_, FamilyL>, nth: Nth) -> Option<OfAHalt> {
        self.all.with(at, |all, _| all.stands(nth))
    }
    /// A leaving thread is no parent any more. It [took nothing any more](Self::takes_no_more) before that.
    ///
    /// This list says which threads there are. `leaves` hears of it before anybody else can look, and which is the oldest one that is left. It may say
    /// that the thread can't leave yet. Then nothing has happened. Or it says whether the thread's [place here goes](Self::thread_goes) too, in the
    /// caller's same hold of the family's lock.
    ///
    /// If nobody is left and the thread does leave, `is_the_last` hears of it in the same hold. So of two that go at once the first finds the second, and the
    /// second finds nobody. The hold in which the thread's [state goes](Self::thread_goes) can't say that: it may come later, and then two find each
    /// other still there.
    pub(crate) fn hands_over<E>(
        &self,
        at: &mut At<'_, FamilyL>,
        nth: Nth,
        leaves: impl FnOnce(&mut At<'_, SignalsL>, Option<Nth>) -> Result<ItsPlace, E>,
        is_the_last: impl FnOnce(&mut At<'_, SignalsL>),
    ) -> Result<ItsPlace, E> {
        self.all.with(at, |all, at| {
            let oldest = all.oldest_but(nth);
            let nobody_is_left = if wrong!(WhoeverStillHasItsStateIsLeft) {
                all.nobody_has_state_but(nth)
            } else {
                oldest.is_none()
            };
            let its_place = leaves(at, oldest);
            if nobody_is_left && (its_place.is_ok() || wrong!(ATableIsLeftTwice)) {
                is_the_last(at)
            }
            let its_place = its_place?;
            if its_place == ItsPlace::Stays {
                let one = all.one_mut(nth);
                one.has_handed_over = true;
                one.at_its_parents_end = AtItsParentsEnd(None)
            }
            Ok(its_place)
        })
    }
    /// A leaving thread's signal state goes, once it has [handed over](Self::hands_over) what it had.
    pub(crate) fn thread_goes(&self, at: &mut At<'_, impl Level>, nth: Nth, numbered: Numbered) {
        let gone = self.all.with(at, |all, at| {
            let nth = if wrong!(TheLastToLeaveGoes) {
                all.last_that_leaves(nth)
            } else {
                nth
            };
            let mut gone = all.each.remove(&nth);
            let counts = gone.as_ref().is_some_and(|gone| gone.counts);
            check(
                !counts,
                "a thread has gone, and its process's halt still counts it",
            );
            if let Some(gone) = &mut gone {
                // They have come since it took nothing any more. Whoever takes one of the process's gives these back too.
                gone.rows.loses_all(&mut all.gone);
                all.count = all.count.saturating_sub(1);
                if numbered == Numbered::AsItsProcess {
                    all.the_first_name = gone.name;
                    all.the_first_blk = gone.left_blk.unwrap_or(gone.held_back);
                    if !wrong!(TheDeadMayRunAnywhere) {
                        all.the_first_ran_on = gone
                            .runs
                            .as_ref()
                            .map(|thread| thread.allowed(&mut at.lend()))
                    }
                }
            }
            gone
        });
        drop(gone)
    }
    /// Both, if nobody else has to hear of it (used by the loom model).
    #[cfg(test)]
    pub(crate) fn thread_goes_alone(&self, at: &mut At<'_, Drain>, nth: Nth, numbered: Numbered) {
        let counts = self.takes_no_more(at, nth);
        assert!(counts.is_ok(), "nobody has to stand");
        self.thread_goes(at, nth, numbered)
    }
    /// `not` was told of these, and doesn't take them now. So somebody else has to hear of them who does. Most often there are none, and then
    /// this takes no lock.
    fn pass_on_signals<H: Level>(
        &self,
        at: &mut At<'_, H>,
        not: Nth,
        signals: SignalSet,
        between: fn(&mut At<'_, H>),
    ) {
        if signals.is_empty() && !wrong!(AnEmptySetTakesTheLock) {
            return;
        }
        let walk = self.begins_to_pass_on(at, not, signals, &mut Budget::of_one_hold());
        self.finishes_alone(at, walk, between)
    }
    /// The first hold of that.
    fn begins_to_pass_on<H: Level>(
        &self,
        at: &mut At<'_, H>,
        not: Nth,
        signals: SignalSet,
        budget: &mut Budget<S>,
    ) -> Walk {
        let phase = (self.all).with(at, |all, at| all.passes_on(at, not, signals, budget));
        self.walk(phase)
    }
    /// Every signal that has a handler gets its default, at an `execve` and for a child by `CLONE_CLEAR_SIGHAND`. What is ignored stays so,
    /// but without its flags and its mask. No man page says that, but real Linux does it, for both *(record: `clone3-signals`)*.
    pub(crate) fn loses_its_handlers(&self, at: &mut At<'_, Top>) {
        self.all.with(at, |all, _| all.loses_its_handlers())
    }
    /// For the next program, which hasn't got the old one's handlers: execve(2). What is held back stays so, and what waits goes on
    /// waiting. `nth` is the only thread that is left.
    pub(crate) fn begin_again(&self, at: &mut At<'_, Top>, nth: Nth, name: ThreadName) {
        self.all.with(at, |all, _| {
            all.loses_its_handlers();
            let one = all.one_mut(nth);
            if !wrong!(ANewProgramKeepsTheOldName) {
                one.name = name
            }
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
            if wrong!(AnExecForgetsTheStop) {
                mem::take(&mut all.halt);
            }
            if wrong!(AnExecEndsTheAlarm) {
                all.timer = RealTimer::Off
            }
            if wrong!(AnExecForgetsWhatWaits) {
                all.for_process = SignalSet::EMPTY
            }
        })
    }
    /// Seeds the first thread's entry of a newly copied [`OfProcess`] before anybody can find it.
    pub(crate) fn seed_first(
        &self,
        at: &mut At<'_, Top>,
        place: ThreadPlace<S>,
        held_back: SignalSet,
        name: ThreadName,
    ) {
        (self.all).with(at, |all, _| {
            all.adds(place, Nth::FIRST, held_back, None, name)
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
        caller: Nth,
    ) -> Result<Option<(Self, SignalSet, ThreadName, SentToMany)>, TakeError> {
        let actions = Actions::new(at)?;
        let senders = Senders::new(at)?;
        let mut copy = Signals::empty(Whose::Another, actions, senders);
        let since = self.all.with(at, |all, _| {
            let one = all.one(caller);
            // A group that is told to stop has to find the child too, and the child of a process that stands already would run on.
            let has_to_stand = all.halt.is_on() && !wrong!(AForkRunsOnInAHalt);
            if (one.taken.is_some() || one.has_any(all.for_process) || has_to_stand)
                && !wrong!(AForkForgetsWhatWaits)
            {
                return None;
            }
            let held_back = if wrong!(AChildHoldsNothingBack) {
                SignalSet::EMPTY
            } else {
                one.held_back
            };
            let name = if wrong!(AChildHasNoName) {
                ThreadName::new(&[])
            } else {
                one.name
            };
            if wrong!(ChildInheritsWhatWaits) {
                copy.for_process = all.for_process;
                for signal in Signal::all() {
                    *copy.senders.of(signal) = *all.senders.of(signal)
                }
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
            Some((held_back, name, sent_to_many))
        });
        let all = Locked::new(copy);
        Ok(since.map(|(held_back, name, sent_to_many)| {
            (OfProcess { all }, held_back, name, sent_to_many)
        }))
    }
    #[cfg(carrick_planted)]
    pub(crate) fn has_any(&self, at: &mut At<'_, impl Level>, caller: Nth) -> bool {
        self.all.with(at, |all, _| {
            let for_process = all.for_process;
            let one = all.one(caller);
            one.taken.is_some() || one.has_any(for_process)
        })
    }
    #[cfg(carrick_planted)]
    pub(crate) fn copy_actions_to(&self, at: &mut At<'_, impl Level>, child: &Self) {
        for signal in Signal::all() {
            let act = self.all.with(at, |all, _| *all.actions.of(signal));
            child.all.with(at, |all, _| *all.actions.of(signal) = act);
        }
    }
    /// A child of its has ended, or comes to it and had ended before. Everything that the process can learn of that is one step, in
    /// one hold of this lock: `enters`, which puts the child among its children, or doesn't if nothing remains, and what is
    /// `sent`. That is SIGCHLD, or what this process has asked for with `clone`, or both if orphans come with it. So whoever finds the
    /// signal finds the child too (#4694, fact 12). A SIGCHLD among them is about the child that `sent` has with it.
    ///
    /// SIGCHLD waits at the end of this hold, or has done what it does. So does any other signal that takes nothing back. SIGCONT and those
    /// that stop first take their opposites from every thread. If the process has more threads than this hold has looks, such a signal waits
    /// only after a later one. A parent that waits on another CPU can find its child before that, and has the signal soon after.
    /// Whatever is still to do is the [`Rest`].
    pub(crate) fn hears_of_a_child<T>(
        &self,
        at: &mut At<'_, FamilyL>,
        process: Option<&Ref<Process<S>>>,
        sent: FromAChild,
        budget: &mut Budget<S>,
        enters: impl FnOnce(&mut At<'_, SignalsL>, Remains) -> T,
    ) -> (T, Option<Rest<S>>, Option<OfAHalt>) {
        let mut family = InTheFamily::new(at);
        let (entered, rest) = self.all.with(at, |all, at| {
            let remains = all.what_remains();
            let its = process.map(|process| &**process);
            let mut tells = |at: &mut At<'_, SignalsL>| {
                let happens = |at: &mut At<'_, SignalsL>, (now, phase): (Now<S>, Phase)| {
                    now.happens_to(at, its);
                    self.walk(phase)
                };
                let sigchld = match sent.sigchld {
                    Some(about) => all.child_has_news(at, about, (budget, &mut family)),
                    None => (Now::Nothing, Phase::Over),
                };
                let sigchld = happens(at, sigchld);
                let other = sent.other.filter(|_| !wrong!(AnotherLastSignalIsUnheard));
                let other = match other {
                    Some((signal, from)) => {
                        let to = To::Process;
                        let from = from.into();
                        all.is_told(at, Message { signal, to, from }, (budget, &mut family))
                    }
                    None => (Now::Nothing, Phase::Over),
                };
                let mut other = happens(at, other);
                if wrong!(SecondChildSignalIsDropped) {
                    other.stage = Stage::Goes(Phase::Over)
                }
                Rest::of_both(process, sigchld, other)
            };
            if wrong!(TheSignalComesFirst) {
                let rest = tells(at);
                return (enters(at, remains), rest);
            }
            let entered = enters(at, remains);
            (entered, tells(at))
        });
        (entered, rest, family.news)
    }
    /// This thread wants its process to get this when that loses its parent: PR_SET_PDEATHSIG(2const).
    pub(crate) fn wants_at_its_parents_end<H: Level>(
        &self,
        at: &mut At<'_, H>,
        nth: Nth,
        signal: AtItsParentsEnd,
    ) {
        self.all.with(at, |all, _| {
            if signal.0.is_some() || !wrong!(AWishIsForGood) {
                all.one_mut(nth).at_its_parents_end = signal
            }
        })
    }
    /// And what that is now.
    pub(crate) fn at_its_parents_end<H: Level>(
        &self,
        at: &mut At<'_, H>,
        nth: Nth,
    ) -> AtItsParentsEnd {
        self.all.with(at, |all, _| all.one(nth).at_its_parents_end)
    }
    /// It has lost its parent. Each of its threads may have asked for a signal then, and all of these come, each for the whole process
    /// (Linux 6.12, x86-64). The budget pays for each thread that is asked, but for the first one, and for each signal.
    pub(crate) fn hears_of_its_parent(
        &self,
        at: &mut At<'_, FamilyL>,
        process: Option<&Ref<Process<S>>>,
        parent: Pid,
        budget: &mut Budget<S>,
    ) -> (Option<Rest<S>>, Option<OfAHalt>) {
        let mut family = InTheFamily::new(at);
        let rest = self.all.with(at, |all, at| {
            let mut walk = self.walk(Phase::Over);
            walk.parent = Some(parent);
            all.asks_one(&mut walk, all.everybody());
            let its = process.map(|process| &**process);
            let walk = all.tells_of_its_parent(at, its, walk, (budget, &mut family));
            Rest::of(process, walk)
        });
        (rest, family.news)
    }
    /// Its process has ended. A signal can still find it until it has left its family, and no handler would run for that one.
    ///
    /// `process` is there in the first of its holds, and it goes only after that.
    pub(crate) fn are_over(
        &self,
        at: &mut At<'_, FamilyL>,
        who: &Member<S>,
        process: Option<&Process<S>>,
    ) {
        let at_work = self.all.with(at, |all, _| all.at_work.take());
        if let (Some(at_work), Some(process)) = (at_work, process)
            && !wrong!(AWorkTimerOutlivesItsProcess)
        {
            AtWork::is_over(&at_work, at, process)
        }
        self.all.with(at, |all, at| {
            all.is_over = true;
            // Its clock would keep the process's entry until that time comes.
            if !wrong!(ATimerOutlivesItsProcess) {
                all.timer = RealTimer::Off;
                who.timer.stop(at)
            }
            // In real Linux `thread_goes` has already emptied `each`; clear any remaining thread handles (e.g. in the loom model).
            let mut ahead = Some(all.everybody());
            while let Some((nth, _)) = ahead.and_then(|ahead| all.first_of(ahead)) {
                must(all.each.get_mut(&nth), "it was just there").runs = None;
                ahead = ahead.and_then(|ahead| ahead.behind(nth))
            }
        })
    }
    /// What would remain of a child that ended now and sent SIGCHLD.
    pub(crate) fn what_remains(&self, at: &mut At<'_, FamilyL>) -> Remains {
        self.all.with(at, |all, _| all.what_remains())
    }
    /// The process wants this done with the signal from now on. Gives back what it wanted before.
    pub(crate) fn wants(&self, at: &mut At<'_, Top>, signal: Signal, new: SigAction) -> SigAction {
        let (old, phase) = self.all.with(at, |all, at| {
            let (old, phase) = all.wants(signal, new);
            let (_, phase) = all.goes(at, phase, &mut Budget::of_one_hold());
            (old, phase)
        });
        self.finishes_alone(at, self.walk(phase), others_go_first::<S>);
        if signal.is_real_time() {
            self.gives_back(at)
        }
        old
    }
    pub(crate) fn sent_to_many<H: Level>(&self, at: &mut At<'_, H>) -> SentToMany {
        self.all.with(at, |all, _| all.sent_to_many)
    }
    /// What the process wants done with the signal now.
    pub(crate) fn action(&self, at: &mut At<'_, Top>, signal: Signal) -> SigAction {
        self.all.with(at, |all, _| *all.actions.of(signal))
    }
    /// sigpending(2)
    pub(crate) fn waiting(&self, at: &mut At<'_, Top>, nth: Nth) -> SignalSet {
        self.all
            .with(at, |all, _| all.one(nth).waiting(all.for_process))
    }
    /// Where whoever watches at a signalfd sleeps. The first one has to make it.
    pub(crate) fn news(&self, at: &mut At<'_, Top>) -> Option<Ref<News<S>>> {
        self.all.with(at, |all, _| all.news.clone())
    }
    /// This one, unless another thread was faster.
    pub(crate) fn has_news(&self, at: &mut At<'_, Top>, new: Ref<News<S>>) -> Ref<News<S>> {
        let mut new = Some(new);
        self.all.with(at, |all, _| {
            if all.news.is_none() {
                all.news = new.take()
            }
            must(all.news.clone(), "it's there now")
        })
    }
    /// A signalfd has another set, and whoever watches there looks again. If nobody has watched yet, the first look finds the new one.
    pub(crate) fn counts_a_new_set(&self, at: &mut At<'_, Top>) {
        self.all.with(at, |all, at| {
            if let Some(news) = &all.news {
                news.counts(at)
            }
        })
    }
    /// Whether one that this signalfd watches for waits for this thread or for its process. Nobody loses it. As in
    /// [`takes_one_of`](Self::takes_one_of), one hold sees both.
    pub(crate) fn has_one_of(&self, at: &mut At<'_, Top>, nth: Nth, watches: &Watches<S>) -> bool {
        self.all.with(at, |all, at| {
            let set = watches.set(at);
            let key = all.key_of(nth);
            all.forgets_void_stops(key);
            let all_that_wait = all.one(key).for_thread.with(all.for_process);
            !all_that_wait.and(set).is_empty()
        })
    }
    /// Takes the next one that this signalfd watches for, for a `read`. The set is the one of this very hold. Otherwise somebody could set another one
    /// and then send a signal that isn't in it, and the read would take that.
    ///
    /// No handler hears of it. If it's the process's SIGALRM, the timer goes on *(record:
    /// `signalfd_alarm`)*.
    pub(crate) fn takes_one_of(
        &self,
        at: &mut At<'_, Top>,
        nth: Nth,
        watches: &Watches<S>,
        its_timer: &ItsTimer<'_, S>,
    ) -> Option<(Signal, TakenInfo)> {
        let before = wrong!(TheSetIsReadBeforeTheHold).then(|| watches.set(at));
        let (its, some_are_gone) = self.all.with(at, |all, at| {
            let set = before.unwrap_or_else(|| watches.set(at));
            let its = all.takes_one_of(nth, set).map(|(signal, info, gone)| {
                if !wrong!(AnAlarmForAReadIsTheLast) {
                    all.is_heard(at, gone, its_timer)
                }
                (signal, info)
            });
            #[cfg(carrick_planted)]
            if let Some((signal, _)) = its
                && wrong!(ASignalIsReadAndStays)
            {
                all.for_process = all.for_process.with(signal.into())
            }
            (its, !all.gone.is_empty())
        });
        if some_are_gone {
            self.gives_back(at)
        }
        its
    }
    /// What the next handler's frame says that the thread holds back, and what it holds back again after that handler. That's what it
    /// did before its call, also if the call has [changed](Self::suspends) that for as long as it sleeps.
    pub(crate) fn frame_mask(&self, at: &mut At<'_, Top>, nth: Nth) -> SignalSet {
        self.all.with(at, |all, _| {
            let one = all.one(nth);
            let before = one.before.filter(|_| !wrong!(TheOldMaskIsLost));
            before.unwrap_or(one.held_back)
        })
    }
    /// The thread is about to sleep, and holds back only `these` until it wakes: rt_sigsuspend(2), ppoll(2). If one waits already that it
    /// no longer holds back, it takes that before it sleeps. All of that is one hold, so no signal falls in between.
    pub(crate) fn suspends(
        &self,
        at: &mut At<'_, Top>,
        nth: Nth,
        these: SignalSet,
        thread: &Thread<S>,
    ) {
        let orphan = self.all.with(at, |all, at| {
            let for_process = all.for_process;
            let one = all.one_mut(nth);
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
            if wrong!(AShortMaskIsNobodysNews) {
                return SignalSet::EMPTY;
            }
            for_process.and(next.without(before))
        });
        self.pass_on_signals(at, nth, orphan, others_go_first::<S>)
    }
    /// The sleep is over. If no handler has ended it, the thread holds back again what it did before: a signal that only the sleep let
    /// through goes on waiting (and is passed on to another eligible thread), and one that only the sleep held back comes now.
    /// A handler's frame has that mask already.
    pub(crate) fn wakes(&self, at: &mut At<'_, Top>, nth: Nth, thread: &Thread<S>) {
        let orphan = self.all.with(at, |all, at| {
            let for_process = all.for_process;
            let one = all.one_mut(nth);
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
        self.pass_on_signals(at, nth, orphan, others_go_first::<S>);
    }
    /// The thread takes the next signal that waits for it and does something. The rest go on waiting.
    ///
    /// Taking it and ending the process is one step.
    pub(crate) fn takes(
        &self,
        at: &mut At<'_, Top>,
        nth: Nth,
        process: &Process<S>,
        its: &ItsTimer<'_, S>,
    ) -> Next {
        let end = |signal| Status::Signalled(signal).into();
        if wrong!(TakenBeforeItEnds) {
            let next = self
                .all
                .with(at, |all, at| all.takes_and_sets(at, nth, its));
            if let Next::Ends(signal) = next {
                process.end_as(at, end(signal))
            }
            return next;
        }
        let (next, some_are_gone) = self.all.with(at, |all, at| {
            let next = all.takes_and_sets(at, nth, its);
            if let Next::Ends(signal) = next {
                process.end_as(at, end(signal))
            }
            (next, !all.gone.is_empty())
        });
        if some_are_gone {
            self.gives_back(at)
        }
        next
    }
    /// Takes the next signal during an interrupted wait. If a handler is to run, keeps it in `taken`
    /// and re-posts `SIGNAL` so `on_the_way_out` delivers it before returning to user mode.
    pub(crate) fn takes_for_wait(
        &self,
        at: &mut At<'_, Top>,
        nth: Nth,
        process: &Process<S>,
        thread: &Thread<S>,
        its: &ItsTimer<'_, S>,
    ) -> WaitSignal {
        let (came, some_are_gone) = self.all.with(at, |all, at| {
            let came = all.takes_for_wait(at, nth, process, thread, its);
            (came, !all.gone.is_empty())
        });
        if some_are_gone {
            self.gives_back(at)
        }
        came
    }
    /// One look of rt_sigtimedwait(2), in one hold. `set` is what it waits for. If there is nothing, that is what the thread waits for from now on,
    /// so no signal falls in between. Whoever gets an answer stops waiting in the same hold, and others hear of what it was told.
    pub(crate) fn looks_for_one_of(
        &self,
        at: &mut At<'_, Top>,
        nth: Nth,
        set: SignalSet,
        time: ItsTime,
        (process, thread): (&Process<S>, &Thread<S>),
        its: &ItsTimer<'_, S>,
    ) -> Looked {
        let lets_through = |all: &mut Signals<S>, at: &mut At<'_, SignalsL>| {
            all.takes_for_wait(at, nth, process, thread, its)
        };
        let is_heard =
            |all: &mut Signals<S>, at: &mut At<'_, SignalsL>, gone| all.is_heard(at, gone, its);
        self.looks_to_its_end(at, nth, set, time, lets_through, is_heard)
    }
    /// All holds of that. What it took gives its memory back.
    fn looks_to_its_end(
        &self,
        at: &mut At<'_, Top>,
        nth: Nth,
        set: SignalSet,
        time: ItsTime,
        lets_through: impl FnOnce(&mut Signals<S>, &mut At<'_, SignalsL>) -> WaitSignal,
        is_heard: impl FnOnce(&mut Signals<S>, &mut At<'_, SignalsL>, Gone),
    ) -> Looked {
        let (looked, phase, some_are_gone) = self.all.with(at, |all, at| {
            let (looked, phase, gone) = all.looks_for_one_of(at, nth, set, time, lets_through);
            is_heard(all, at, gone);
            (looked, phase, !all.gone.is_empty())
        });
        if !wrong!(TheRestOfALookIsLost) {
            self.finishes_alone(at, self.walk(phase), others_go_first::<S>)
        }
        if some_are_gone && !wrong!(WhatIsTakenKeepsItsMemory) {
            self.gives_back(at)
        }
        looked
    }
    /// Takes only a pending unblocked signal that ends the process, leaving caught signals waiting.
    pub(crate) fn takes_fatal<H: Level>(
        &self,
        at: &mut At<'_, H>,
        nth: Nth,
        process: &Process<S>,
    ) -> Option<Signal> {
        self.all.with(at, |all, at| {
            let signal = all.takes_fatal(nth)?;
            process.end_as(at, Status::Signalled(signal).into());
            Some(signal)
        })
    }
    /// Checks for a pending unblocked fatal signal; if found, ends `process` and returns `Err(sig)`.
    /// Otherwise marks `nth` as [`CanTake::OnlyFatal`] and takes the first portion of passing on any
    /// unblocked `for_process` signals in the same `SignalsL` hold, returning `Ok(changed)` (`true` if
    /// `can_take` changed from `Any` to `OnlyFatal`). Finishes any >64-thread pass-on after releasing
    /// `SignalsL`.
    pub(crate) fn takes_fatal_or_only_fatal<H: Level>(
        &self,
        at: &mut At<'_, H>,
        nth: Nth,
        process: &Process<S>,
    ) -> Result<bool, Signal> {
        let result = self.all.with(at, |all, at| {
            if let Some(signal) = all.takes_fatal(nth) {
                process.end_as(at, Status::Signalled(signal).into());
                return Err(signal);
            }
            let (changed, signals) = all.sleeps_deeper(nth);
            let signals = if wrong!(AFirmSleepIsNobodysNews) {
                SignalSet::EMPTY
            } else {
                signals
            };
            let phase = all.passes_on(at, nth, signals, &mut Budget::of_one_hold());
            Ok((changed, phase))
        });
        let (changed, phase) = result?;
        self.finishes_alone(at, self.walk(phase), goes_on_at_once);
        Ok(changed)
    }
    /// Restores `nth` to [`CanTake::Any`] after an uninterruptible wait and re-posts `SIGNAL` if
    /// any unblocked signal waits, or if the process has to stand, all in one `SignalsL` hold. The wait has taken the alert that said so.
    pub(crate) fn leave_only_fatal<H: Level>(
        &self,
        at: &mut At<'_, H>,
        nth: Nth,
        thread: &Thread<S>,
    ) {
        self.all.with(at, |all, at| {
            let for_process = all.for_process;
            let one = all.one_mut(nth);
            one.can_take = CanTake::Any;
            let looks = one.taken.is_some() || one.has_any(for_process);
            if looks || all.has_to_stand(nth) {
                thread.post(at, SIGNAL);
            }
        })
    }
    /// `nth` has taken its alert, and doesn't look for its signal yet. So `SIGNAL` is posted again if there is still one that it may take,
    /// its own or the process's. Only a planted mistake needs that.
    #[cfg(carrick_planted)]
    pub(crate) fn repost_if_any(&self, at: &mut At<'_, Top>, nth: Nth, thread: &Thread<S>) {
        self.all.with(at, |all, at| {
            let one = all.one(nth);
            if one.taken.is_some() || one.has_any(all.for_process) {
                thread.post(at, SIGNAL)
            }
        })
    }
    /// Applies a handler's signal mask (`old | action.mask | (signal unless SA_NODEFER)` without
    /// unstoppable signals). Called only AFTER the frame is written into user memory.
    pub(crate) fn apply_handler_mask(
        &self,
        at: &mut At<'_, Top>,
        nth: Nth,
        signal: Signal,
        action: &SigAction,
    ) {
        let orphan = self.all.with(at, |all, _| {
            let for_process = all.for_process;
            let one = all.one_mut(nth);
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
            if wrong!(AHandlersMaskIsNobodysNews) {
                return SignalSet::EMPTY;
            }
            for_process.and(next.without(prev))
        });
        self.pass_on_signals(at, nth, orphan, others_go_first::<S>);
    }
    /// Restores the signal mask on `rt_sigreturn`, stripping SIGKILL/SIGSTOP, posts `SIGNAL`
    /// if a newly unblocked signal waits, and passes on any newly blocked `for_process` signals.
    pub(crate) fn restore_mask(
        &self,
        at: &mut At<'_, Top>,
        nth: Nth,
        mask: SignalSet,
        thread: &Thread<S>,
    ) {
        let orphan = self.all.with(at, |all, at| {
            let for_process = all.for_process;
            let one = all.one_mut(nth);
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
            if wrong!(TheWayBackIsNobodysNews) {
                return SignalSet::EMPTY;
            }
            for_process.and(kept.without(prev))
        });
        self.pass_on_signals(at, nth, orphan, others_go_first::<S>);
    }
    /// Forces `SIGSEGV` when frame setup fails (`failed_signal = Some(sig)`) or `rt_sigreturn` fails
    /// (`failed_signal = None`). If `SIGSEGV` itself failed, or `SIGSEGV` is blocked, ignored, or
    /// default, ends the process immediately and returns `None`; otherwise takes `SIGSEGV`'s handler
    /// (honoring `SA_RESETHAND`) and returns `Some(Taken)` (keeping the old mask intact!).
    pub(crate) fn force_sigsegv(
        &self,
        at: &mut At<'_, Top>,
        nth: Nth,
        process: &Process<S>,
        failed_signal: Option<Signal>,
        code: SigCode,
        addr: Word,
    ) -> Option<Taken> {
        self.all.with(at, |all, at| {
            let recursive = failed_signal == Some(Signal::SIGSEGV);
            if !recursive && all.has_handler(nth, Signal::SIGSEGV) {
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
    /// This thread has made a mistake: the CPU says so, or `rt_sigreturn` can't use its frame. It takes the signal in this very hold, with its
    /// action, and gets it on its way out before any other. So it never waits, and nobody else can take it. `false` if there is no handler,
    /// or if the thread holds it back. Then it ends the process.
    pub(crate) fn queues_a_mistake(
        &self,
        at: &mut At<'_, Top>,
        nth: Nth,
        process: &Process<S>,
        thread: &Thread<S>,
        signal: Signal,
        info: TakenInfo,
    ) -> bool {
        self.all.with(at, |all, at| {
            let runs = all.has_handler(nth, signal)
                || wrong!(AFaultRunsAHeldBackHandler) && all.is_caught(signal);
            if !runs {
                process.end_as(at, Status::Signalled(signal).into());
                return false;
            }
            let action = if wrong!(AFaultForgetsOneShot) {
                *all.actions.of(signal)
            } else {
                all.take_action(signal)
            };
            all.one_mut(nth).taken = Some(Taken {
                signal,
                action,
                info,
            });
            thread.post(at, SIGNAL);
            true
        })
    }
    /// Gives back what the thread has held back until now. If one waits that it no longer does, it takes that before it goes on.
    /// Any `for_process` signal newly blocked is passed on to another thread that lets it through.
    pub(crate) fn changes_mask(
        &self,
        at: &mut At<'_, Top>,
        nth: Nth,
        change: Option<(MaskChange, SignalSet)>,
        thread: &Thread<S>,
    ) -> SignalSet {
        let (old, orphan) = self.all.with(at, |all, at| {
            let old = all.one_mut(nth).held_back;
            let mut orphan = SignalSet::EMPTY;
            if let Some((how, these)) = change {
                let looks;
                (looks, orphan) = all.holds_back(nth, how.of(old, these));
                if looks {
                    thread.post(at, SIGNAL)
                }
            }
            (old, orphan)
        });
        self.pass_on_signals(at, nth, orphan, others_go_first::<S>);
        old
    }
    /// Sends a signal to one thread or to the whole process, to its end. It's none that takes others back: those need the family's lock.
    pub(crate) fn gets<H: Level>(
        &self,
        at: &mut At<'_, H>,
        process: &Process<S>,
        message: Message,
    ) {
        check(
            takes_back_set(message.signal).is_empty(),
            "a signal that ends a halt needs the family's lock",
        );
        let process = Some(process);
        let budget = &mut Budget::of_one_hold();
        let walk = self.all.with(at, |all, at| {
            if all.is_over {
                return self.walk(Phase::Over);
            }
            let (now, phase) = match all.is_sent(at, message, budget) {
                (now, Phase::Over) => (now, Phase::Over),
                (_, phase) => all.goes(at, phase, budget),
            };
            now.happens_to(at, process);
            self.walk(phase)
        });
        self.finishes(at, process, walk, budget, goes_on_at_once)
    }
}
/// A halt is on, and the leaving thread is still one of those that have to stand: [`OfProcess::takes_no_more`].
#[must_use = "as long as it counts, nobody hears that all others stand"]
pub(crate) struct StillCounts;
/// Why somebody hasn't got a signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotSent {
    /// More than may wait: EAGAIN in rt_sigqueueinfo(2) and tkill(2).
    TooManyWait,
    /// There is no memory for one more. Both calls have the same word for it.
    NoMemory,
}

tests_beside!();
