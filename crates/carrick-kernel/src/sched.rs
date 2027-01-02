//! Which thread runs, and what each CPU keeps for itself.
#![expect(
    clippy::disallowed_types,
    reason = "a late `nudge` reads a seat's CPU, and the rest is `Platform`'s own"
)]
use crate::{
    AllIdle, ClockPage, Finding, Ground, HostPort, Kernel, Quiet, Thread, ThreadId, audit,
    bells::{self, Ropes},
    drain::catch_up,
    drain_here, last_words,
    time::Times,
    trace::{count, noted, out, trace},
    turn::{Slice, Stretch, Turn},
    worked::{Account, Leaves, Usage, Worked},
};
use carrick_arch::{
    Arch, CpuHead, CpuId, HaltCode, KernelStack, LockOf, OwnerCount, SavedSp, Ticks,
};
use carrick_mem::{
    Active, Memory, Pocket, PocketSize, Ref, STEPS_IN_ONE_HOLD, STEPS_OF_A_LOOK, Space, Sys,
};
use carrick_sync::{
    AlarmIs, AskFor, At, ChangeL, Clock, CpuL, Current, Drain, DrainList, Keep, Keeps, Law, Level,
    Locked, MaySleep, MembersL, NextTime, OnCpu, Owed, Platform, RawLock, Spin, SpinLock, TimerL,
    Timers, Top, WhichWork, Words, is_apart,
};
#[cfg(carrick_planted)]
use carrick_wire::ForAPage;
use carrick_wire::{
    Count, CrashRecord, Doing, EndOfSleep, Errand, Event, Noted, Out, Stumble, ThreadMap, WakeKind,
    WallTime, check, must, stop, stumbling, wrong,
};
use core::{
    cell::{Cell, UnsafeCell},
    cmp::Ordering,
    hint::{black_box, spin_loop},
    marker::PhantomData,
    mem::{self, ManuallyDrop, offset_of},
    ptr::{self, NonNull},
    sync::atomic::{
        AtomicPtr, AtomicU32, AtomicU64,
        Ordering::{Acquire, Relaxed, Release, SeqCst},
    },
    time::Duration,
};

/// How long a thread keeps a CPU before giving way to another that waits (`SLICE4.md` 4.7).
pub(crate) const SLICE: Duration = Duration::from_millis(3);
/// How long a CPU may put off a wake at most, while a program computes: a tenth of a slice. So a wrong guess costs no more than that, and
/// a program whose guesses are right pays for one alarm in this time.
const BRAKES_IN_A_SLICE: u64 = 10;
/// If many times are due at once, programs have at least so much of a slice between two portions: 100 us. The way out to set the alarm and the one
/// back in come out of that. [`TIMES_IN_ONE_HOLD`](Platform::TIMES_IN_ONE_HOLD) says what was measured.
const PAUSES_IN_A_SLICE: u64 = 30;
/// A thread may lose a twentieth of its time by waiting for a CPU that owes its wake. So 20 times what it has lost has to go by.
const WHAT_IS_LOST_COUNTS: u64 = 20;
/// It saves up so many whole brakes at most, and is kept only while it has one. The second is there so that nothing changes if the host
/// holds a CPU up for a moment.
const SAVED_AT_MOST: u64 = 2;
/// How many brakes long the queue goes by what a [crossing](RunQueue::crossing) took, about 100 ms. Then one wake crosses to see. While all
/// guesses are right nobody else would, and a time that was measured on a busy machine would stay for good.
const A_CROSSING_IS_FRESH_FOR: u64 = 320;
/// Maximum number of CPUs a `u64` mask can represent.
const MAX_CPUS: usize = u64::BITS as usize;

/// Combine the next timer deadline and the current slice deadline.
fn earlier_alarm(timer: Option<Ticks>, slice: Option<Ticks>) -> Option<Ticks> {
    match (timer, slice) {
        (Some(_t), Some(s)) if wrong!(ASliceForgetsTheTimers) => Some(s),
        (Some(t), Some(s)) => Some(if t <= s { t } else { s }),
        (Some(t), None) => Some(t),
        (None, Some(s)) => Some(s),
        (None, None) => None,
    }
}

/// One brake on the fake CPU, whose clock has 24 ticks for each microsecond.
#[cfg(carrick_planted)]
const BRAKE_OF_A_MISTAKE: u64 = 7_200;
/// 4 ms there.
const STEP_OF_A_MISTAKE: u64 = 96_000;

/// What a thread has done since it last had to wait for a CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Woke {
    Nobody,
    /// It has woken somebody then, and hasn't left the kernel since.
    InThisCall(Ticks),
    /// The same, and it has gone back to its program once. If it's about to sleep, it does so in its next call.
    BeforeThisCall(Ticks),
    /// It didn't sleep there, or computes for too long.
    AndGoesOn,
}
/// Has a thread slept right after the last wakes that it made?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shown {
    Nothing,
    Once,
    /// Its CPU keeps the next one that it wakes, if that one has shown it too. Otherwise that one would work here, and the CPU that it left
    /// would sleep for longer: the next crossing takes longer then.
    Twice,
}
/// What this CPU keeps, and no other CPU touches.
pub struct ThisCpu<S: Sys> {
    pub host: HostPort<S>,
    /// For the threads that went to sleep here, and the objects that enrolled here.
    timers: Timers<S>,
    /// What this CPU's alarm is set to, until it has rung. On x86-64 each change leaves the machine.
    alarm: Cell<Option<Ticks>>,
    /// The earliest timer deadline on this CPU's clock, so a late timer counts even without an interrupt.
    timer_alarm: Cell<Option<Ticks>>,
    /// More were due at this CPU's clock than one hold lets go, and here it goes on with the rest: [`rests`](ThisCpu::rests).
    rest_at: Cell<Option<Ticks>>,
    /// How long programs have at least between two portions of a rest.
    pauses_for: Ticks,
    /// When this CPU's current 3 ms slice ends (belongs to the CPU, not each thread: point 6).
    /// `RunQueue::sliced` under `CpuL` is the sole truth of whether a slice is needed (point 4).
    slice_end: Cell<Option<Ticks>>,
    /// When it looks how much the process that has it has used, if somebody waits for that: `bells.rs`.
    looks_at: Cell<Option<Ticks>>,
    /// True once `slice_end` expired in `catch_up`, so `give_way` shares work only at slice end.
    pub(crate) slice_ended: Cell<bool>,
    /// True when the current `give_way` came from a voluntary `Cx::give_way` (`sched_yield`).
    pub(crate) voluntary_yield: Cell<bool>,
    drain_list: DrainList,
    /// The free memory that this CPU keeps for itself. It may sleep with that: whoever wants it wakes the CPU.
    pub(crate) pocket: UnsafeCell<Pocket<S>>,
    /// The space that is active here. So a space outlives every CPU that is on it.
    space: Cell<Option<Active<S>>>,
    pub(crate) ground: Ground<S>,
    /// The number of the thread that runs here, for the trace. 0 is none.
    ///
    /// Bare until #4616: a thread's number, for the trace.
    pub(crate) thread: Cell<u64>,
    /// What ended this CPU's last sleep, until a note says so.
    slept: Cell<EndOfSleep>,
    /// An interrupt, an answer of the host or a time has come here since this CPU last looked for a thread, and may
    /// have made one ready. Or somebody here has put a [prompt](Thread::is_prompt) thread first in the queue, and no
    /// other CPU was about to take it. This CPU looks before it goes on with a program, however long the thread that
    /// it has now stays in the kernel. An interrupt that was only for the CPU itself, such as a flush, doesn't count.
    pub(crate) came: Cell<bool>,
    /// The program that runs here is in a call, and hasn't slept there. It's over at the last look before the program.
    pub(crate) calls: Cell<bool>,
    /// When the thread that runs here has woken another one in a call.
    woke: Cell<Woke>,
    /// It has, or this CPU still owes a wake. Most calls end with a look at this and nothing else.
    has_woken: Cell<bool>,
    /// This CPU owes a wake, or did: the queue knows ([`RunQueue::owes`]).
    owes: Cell<bool>,
    /// Then it pays at the latest, whatever its program does.
    brake: Cell<Option<Ticks>>,
    /// How long after the wake that is.
    brakes_after: Ticks,
    /// How far the thread that runs here has got since it has this CPU.
    pub(crate) turn: Turn,
}
/// What a CPU has seen at its last look at the clock. It may have waited for a lock since then. So the note of a switch, which has this time,
/// can say a little less than the note before it, and the numbers of the notes give the order.
pub(crate) struct Looked {
    pub(crate) now: Ticks,
    /// The next time that somebody here waits for.
    first: Option<Ticks>,
}
impl<S: Sys> ThisCpu<S> {
    pub(crate) fn id(&self) -> CpuId {
        S::A::cpu().id
    }
    /// What ended its last sleep, if no note has said so yet.
    ///
    /// Bare: as a note has it.
    fn slept(&self) -> u64 {
        if wrong!(ACauseIsSaidTwice) {
            return self.slept.get().0.into();
        }
        self.slept.take().0.into()
    }
    /// From now on this CPU has a record, and can allocate.
    ///
    /// # Safety
    /// `place` is this CPU's alone, and stays there for as long as the machine runs. `ground` is the
    /// same on every CPU. `S` isn't [`Real`], whose CPUs each have a whole `Desk` there.
    pub unsafe fn install(place: NonNull<ThisCpu<S>>, now: Ticks, ground: Ground<S>) {
        // SAFETY: the caller's.
        unsafe {
            let lengths = Lengths {
                pause: Ticks(1), // so that a model has time in it
                ..Lengths::of(Ticks(0))
            };
            place.write(ThisCpu::new(now, ground, lengths));
            S::A::cpu().set_kernel(place.as_ptr().cast())
        }
    }
    fn new(now: Ticks, ground: Ground<S>, lengths: Lengths) -> ThisCpu<S> {
        ThisCpu {
            host: HostPort::new(ground.requests, S::A::cpu().id),
            timers: Timers::new(Clock::new(now)),
            alarm: Cell::new(None),
            timer_alarm: Cell::new(None),
            rest_at: Cell::new(None),
            pauses_for: lengths.pause,
            slice_end: Cell::new(None),
            looks_at: Cell::new(None),
            slice_ended: Cell::new(false),
            voluntary_yield: Cell::new(false),
            drain_list: DrainList::new(),
            pocket: UnsafeCell::new(Pocket::empty()),
            space: Cell::new(None),
            ground,
            thread: Cell::new(0),
            slept: Cell::default(),
            came: Cell::new(false),
            calls: Cell::new(false),
            woke: Cell::new(Woke::Nobody),
            has_woken: Cell::new(false),
            owes: Cell::new(false),
            brake: Cell::new(None),
            brakes_after: lengths.brake,
            turn: Turn::new(lengths.pause),
        }
    }
    /// The thread can't move to another CPU while it has this, because the token that comes with
    /// it can't sleep.
    pub fn here<'x, H: Level>(at: &'x mut At<'_, H>) -> (&'x ThisCpu<S>, At<'x, Drain>) {
        (Self::mine(), at.lend())
    }
    /// `here`, for whoever has no token. The thread mustn't sleep while it uses this.
    ///
    /// Each call of a program comes past it several times. Left to itself, the compiler makes a function of it once there are enough places, and
    /// `calls` takes 3% longer (#5286).
    #[inline(always)]
    pub(crate) fn mine() -> &'static ThisCpu<S> {
        let this = NonNull::new(S::A::cpu().kernel().cast::<ThisCpu<S>>());
        // SAFETY: `install` put it there, and it stays.
        unsafe { must(this, "this CPU has no record yet").as_ref() }
    }
    /// The running thread has let something go that ends in parts, and there is more of it.
    pub(crate) fn has_a_rest(&self) -> bool {
        self.drain_list.has_a_rest()
    }
    /// Does all that others want of this CPU, and looks at its clock. Returns that, and the next time that somebody here waits
    /// for. It has set the alarm to that. So whatever comes from now on is in [`CpuHead::pending`], which ends a
    /// program's turn, and an idle CPU's sleep. That goes for an earlier time too, which a call may set, or an
    /// errand. That something has come is in [`came`](ThisCpu::came).
    pub(crate) fn catch_up(&self, at: &mut At<'_, Drain>, place: Where) -> Looked {
        loop {
            if wrong!(LooksThenClears) {
                drain_here::<S>(at);
                (0..10_000).for_each(|_| spin_loop()); // time enough for the host to answer
            }
            if wrong!(AnswersThenClears) {
                _ = self.ground.memory.frames.empty_pocket_if_asked(at)
            }
            // First of all, or we'd lose what comes while we look.
            let came = S::take_pending();
            if came & !CpuHead::ALARM != 0 {
                self.came.set(true)
            }
            let stays_set = wrong!(AnOldAlarmStaysSet);
            if came & CpuHead::ALARM != 0 && !stays_set && !wrong!(RungAlarmStaysSet) {
                self.alarm.set(None); // it's off now, even if it came too early
            }
            if !wrong!(LooksThenClears) {
                drain_here::<S>(at);
            }
            // Whoever wants the pages in this CPU's pocket has noted that before it rang. What has just come back may be among them.
            if !wrong!(AnswersThenClears) {
                _ = self.ground.memory.frames.empty_pocket_if_asked(at)
            }
            let now = S::A::now();
            let timer_due = self.timer_alarm.get().is_some_and(|at| at <= now);
            if timer_due && !wrong!(LateAlarmsDontCount) {
                self.came.set(true); // it hasn't rung yet, and now it won't
            }
            let timer_first = self.looks_at_the_clock(at, now);
            self.timer_alarm.set(timer_first);
            // Whoever has set a goal has called this CPU. What has called it, only the look can say.
            if came != 0 || self.looks_at.get().is_some_and(|at| at <= now) {
                self.looks_at.set(S::looks_at_the_work(at))
            }
            if !self.drain_list.is_empty() && !wrong!(IdleSleepsOnErrands) {
                continue; // it was an object's time
            }
            let slice = self.slice_end.get().and_then(|end| {
                if end <= now {
                    self.slice_end.set(None);
                    self.slice_ended.set(true);
                    self.came.set(true);
                    None
                } else {
                    Some(end)
                }
            });
            let brake = self.brake.get().filter(|end| {
                let is_over = *end <= now;
                if is_over {
                    self.brake.set(None);
                    self.goes_on()
                }
                !is_over
            });
            let (turn, is_over) = self.turn.brake_at(now);
            if is_over && !wrong!(WhoWaitsIsForgotten) {
                self.came.set(true)
            }
            // Others wait already, and somebody has come. So the last look before the program will most likely put a look off, and it's right after this.
            // Its time counts here already. Otherwise the alarm would be set to the end of the slice, and then once more.
            let puts_off = place == Where::AtTheDoor
                && self.came.get()
                && slice.is_some()
                && !self.turn.has_got_on()
                && !wrong!(ABrakeIsATripOfItsOwn);
            let turn = if puts_off {
                Some(self.turn.puts_off(now))
            } else {
                turn
            };
            let first = earlier_alarm(earlier_alarm(timer_first, slice), brake);
            let first = earlier_alarm(first, turn);
            let first = earlier_alarm(first, self.looks_at.get());
            let first = if wrong!(AnIdleMachineWritesItsPage) && came & CpuHead::ALARM != 0 {
                S::count(Count::ClockPageWritten);
                earlier_alarm(first, Some(Ticks(now.0 + STEP_OF_A_MISTAKE)))
            } else {
                first
            };
            let set = self.alarm.get();
            // One that rings too early costs one look. Taking it back or moving it costs a trip out of the guest each time.
            let early = !wrong!(EarlyAlarmIsReplaced)
                && set.is_some_and(|set| first.is_none_or(|first| set <= first));
            if set != first && !early && (set.is_none() || !wrong!(KeepsTheLaterAlarm)) {
                self.alarm.set(first);
                if set.is_none() || !wrong!(AnEarlierAlarmIsOnlyNoted) {
                    S::count(Count::Alarm);
                    S::A::alarm(first);
                }
            }
            return Looked { now, first };
        }
    }
    /// For whoever waits for a time here.
    pub(crate) fn clock(&self) -> &Timers<S> {
        &self.timers
    }
    /// The next time at which this CPU has to look at its clock.
    ///
    /// If more are due than one hold lets go, there is a *rest*, and this CPU owes it, whatever becomes of the thread that runs here. Programs have
    /// the CPU before the next portion for as long as this one took, with all that it has set going, and for [100 us](PAUSES_IN_A_SLICE) more.
    /// Whoever is in the rest hears that much later, and is never forgotten: a
    /// CPU with a rest doesn't sleep ([`rests`](Self::rests)), and one with a program has its alarm set.
    fn looks_at_the_clock(&self, at: &mut At<'_, Drain>, now: Ticks) -> Option<Ticks> {
        if let Some(then) = self.rest_at.get().filter(|then| now < *then)
            && !wrong!(ARestHasNoPause)
        {
            return Some(then);
        }
        let next = match self.timers.tick(at, now) {
            NextTime::Nobody => None,
            NextTime::At(then) => Some(then),
            NextTime::ARest => {
                // Here and not in the caller's loop, because the time that this takes counts too.
                drain_here::<S>(at);
                let done = S::A::now();
                let took = done.0.saturating_sub(now.0);
                let pause = took.saturating_add(self.pauses_for.0);
                let then = Ticks(done.0.saturating_add(pause));
                self.rest_at.set(Some(then));
                return (!wrong!(ARestSetsNoAlarm)).then_some(then);
            }
        };
        if self.rest_at.take().is_some() && wrong!(ARestForgetsTheNextTime) {
            return None;
        }
        next
    }
    /// Is there a rest at this CPU's clock? For a CPU that has nobody to run: it goes on with that at once, and doesn't sleep.
    pub(crate) fn rests(&self) -> bool {
        self.rest_at.take().is_some() && !wrong!(ACpuSleepsWithARest)
    }
    /// Whether this CPU looks at the queue before it goes on with a program: something [came](ThisCpu::came). If this is the end of a call
    /// that has woken somebody, or of the next one, it sees to that first.
    pub(crate) fn has_to_look(&self) -> bool {
        let was_a_call = self.calls.replace(false);
        if self.has_woken.get() && was_a_call {
            self.call_is_over()
        }
        self.came.take()
    }
    /// The same in the middle of a long call, where the CPU never keeps a debt.
    fn has_to_look_now(&self) -> bool {
        self.came.take() || self.owes.get() && !wrong!(ALongCallKeepsItsDebt)
    }
    /// The program goes on now. The first time after a wake its CPU takes the debt along. The next call must sleep.
    #[cold]
    #[inline(never)]
    fn call_is_over(&self) {
        match self.woke.get() {
            Woke::InThisCall(then) => self.woke.set(Woke::BeforeThisCall(then)),
            Woke::BeforeThisCall(_) if !wrong!(ADebtIsForgotten) => self.goes_on(),
            // Its sleep came to nothing, because what it waited for was there by then.
            Woke::Nobody if self.owes.get() => self.goes_on(),
            Woke::Nobody => self.has_woken.set(false),
            Woke::BeforeThisCall(_) | Woke::AndGoesOn => {}
        }
    }
    /// It hasn't slept after its wake. If its CPU still owes that one, it pays now.
    fn goes_on(&self) {
        self.woke.set(Woke::AndGoesOn);
        self.has_woken.set(false); // its later calls have nothing to see to
        if self.owes.get() {
            self.came.set(true)
        }
    }
    /// Somebody waits until the thread here has got on. The CPU looks again at the end of a brake, and the slice ends in any case.
    ///
    /// Setting an alarm is a trip out of the guest. So nobody has the run queue meanwhile, and `_at` says so: every other CPU would wait too.
    fn has_one_that_waits(&self, now: Ticks, slice_ticks: Ticks, _at: &mut At<'_, ChangeL>) {
        if wrong!(ABrakeHidesAnEarlierTime) {
            self.alarm.set(None)
        }
        // The earlier one first, so the slice's end needs no trip of its own.
        self.alarm_by(self.turn.puts_off(now));
        if !wrong!(AWaitHasNoSlice) {
            self.arm_slice_if_unset(now, slice_ticks)
        }
    }
    /// This CPU owes a wake from now on. The limit begins here and not at the end of the call, which may still take its time.
    fn has_a_debt(&self, until: Ticks) {
        self.owes.set(true);
        if !wrong!(ADebtHasNoLimit) {
            self.brake.set(Some(until));
            self.alarm_by(until)
        }
    }
    /// The queue has seen to it: this CPU owes nothing any more.
    fn has_paid(&self) {
        self.owes.set(false);
        self.brake.set(None)
    }
    /// The program has made a call or a fault. Whoever has waited for that has its turn at the next look.
    #[inline(always)]
    pub(crate) fn gets_on(&self) {
        if self.turn.gets_on() && !wrong!(WhoWaitsIsForgotten) {
            self.came.set(true)
        }
    }
    /// An interrupt has ended a stretch of the program.
    pub(crate) fn program_stopped(&self, after: Stretch) {
        if self.turn.stopped(after) && !wrong!(WhoWaitsIsForgotten) {
            self.came.set(true)
        }
    }
    /// The thread that ran here has gone, and with it what it did.
    fn has_nobody(&self) {
        self.calls.set(false);
        self.woke.set(Woke::Nobody);
        self.has_woken.set(false);
        self.has_paid()
    }
    /// Arms a 3 ms slice on this CPU if it does not already have one in the future.
    pub(crate) fn arm_slice_if_unset(&self, now: Ticks, slice_ticks: Ticks) {
        if self.slice_end.get().is_some() || stumbling().is_some_and(|test| !test.slices_end()) {
            return;
        }
        let end = Ticks(now.0.saturating_add(slice_ticks.0));
        self.slice_end.set(Some(end));
        self.alarm_by(end)
    }
    /// A program goes on that has a page with the time. The page is right after this, for all that the program can know.
    ///
    /// The program may read it for as long as it likes, and never ask. So it comes out again at the latest once the page is old, and goes back in
    /// here. Nobody gives way for that. No program goes on but through here, so nobody else has to know of that time: if the program leaves this
    /// CPU before, the alarm rings once for nothing at most.
    #[inline(never)]
    pub(crate) fn passes_the_door(
        &self,
        at: &mut At<'_, Drain>,
        page: &ClockPage<S>,
        now: Ticks,
        owed: &Owed<S>,
        times: &Times,
    ) {
        if page.door(at, now, owed, times) {
            S::count(Count::ClockPageWritten)
        }
        if !wrong!(NoAlarmForAReader) {
            self.alarm_by(page.is_old_at(now))
        }
    }
    /// A test wants every thread to have its CPU until it waits, ends or gives up its turn: [`no_slice_ends`]. Does the one that runs here keep
    /// it now? An interrupt of the host doesn't take it away then, whatever it brings. It comes at another moment in each run, so the threads
    /// would have another order each time (#5482).
    ///
    /// The kernel that ships has nothing of this.
    ///
    /// [`no_slice_ends`]: carrick_wire::Stumbling::no_slice_ends
    #[cfg(carrick_planted)]
    fn only_gives_itself_up(&self) -> bool {
        stumbling().is_some_and(|test| !test.slices_end())
            && !self.voluntary_yield.get()
            && !wrong!(AnInterruptTakesTheCpu)
    }
    /// The alarm rings then or earlier.
    pub(crate) fn alarm_by(&self, end: Ticks) {
        let set = self.alarm.get();
        let earlier = set.is_none_or(|set| end < set);
        if earlier && (set.is_none() || !wrong!(KeepsTheLaterAlarm)) {
            self.alarm.set(Some(end));
            if set.is_none() || !wrong!(AnEarlierAlarmIsOnlyNoted) {
                S::count(Count::Alarm);
                S::A::alarm(Some(end));
            }
        }
    }
    /// This CPU's user addresses mean `space` from now on.
    ///
    /// # Safety
    /// `space` came from `Ref::into_raw`, and that count is still there.
    pub(crate) unsafe fn enter(&self, space: NonNull<Space<S>>) {
        if ptr::eq(S::A::cpu().space(), space.as_ptr().cast()) {
            return;
        }
        // SAFETY: the caller's, and the count stays with whoever has it.
        let theirs = ManuallyDrop::new(unsafe { Ref::from_raw(space) });
        let ours = Ref::clone(&theirs);
        // SAFETY: we keep it until the next one is active, or none is.
        let ours = unsafe { Active::new(ours) };
        drop(self.space.replace(Some(ours)));
    }
    /// This CPU has no user addresses from now on. False if it had none.
    pub(crate) fn leave_space(&self) -> bool {
        let old = self.space.take();
        if old.is_some() {
            Space::<S>::deactivate();
        }
        old.is_some()
    }
}

/// The real machine: CPU `A`, its atomics, and this crate's scheduler.
pub struct Real<A: Arch>(PhantomData<fn() -> A>);
impl<A: Arch> Sys for Real<A> {
    type A = A;
    /// The same on every CPU, so the thread may move meanwhile.
    fn memory() -> &'static Memory<Self> {
        ThisCpu::<Self>::mine().ground.memory
    }
    fn wall_at(then: Ticks) -> WallTime {
        Desk::<A>::here().one.times.at(then).wall
    }
    fn with_pocket<R>(f: impl FnOnce(&mut Pocket<Self>) -> R) -> Option<R> {
        // SAFETY: only its own CPU ever borrows it, and `f` neither sleeps nor borrows it again.
        Some(f(unsafe { &mut *ThisCpu::<Self>::mine().pocket.get() }))
    }
    fn pocket_size() -> PocketSize {
        ThisCpu::<Self>::mine().ground.pocket
    }
    /// With the bell: an errand may have started something at the host, and this CPU may sleep right after its answer.
    fn drains(at: &mut At<'_, Drain>) {
        if wrong!(AnAnswerRingsForNobody) {
            return crate::drain::drain_quietly::<Self>(at);
        }
        drain_here::<Self>(at)
    }
    fn count(what: Count) {
        count::<Self>(what)
    }
    fn looks_at_the_work(at: &mut At<'_, Drain>) -> Option<Ticks> {
        let desk = Desk::<A>::here();
        let seat = desk.seat.get()?;
        // SAFETY: it's the running thread's, and this CPU hasn't let go of it.
        let thread = unsafe { seat.as_ref().thread::<A>().as_ref() };
        let process = &thread.program.as_ref()?.process;
        if !process.account.goals.any() {
            return None;
        }
        process.bells.looks(at, desk, &process.account)
    }
    /// A drain point, a look at the clock, and then others have a turn.
    ///
    /// A long change of a space may do that although it has its `change`, and a fork does too. Only somebody else in the same space
    /// can wait for that. Two programs have one if a parent that sleeps in `vfork` lends it on, and whoever is between them is
    /// killed. Then one of them may wait there in the middle of a pipe's turn, and another program waits for that one. Nothing
    /// hangs for good, but programs that compute on every CPU hold up all three until there are time slices (SLICES.md, "The
    /// builders' gap list").
    fn pauses(at: &mut At<'_, ChangeL>) {
        catch_up::<Self>(at);
        // A long call gives way when its slice is over (or an interrupt arrived), still dropping locks at each breath.
        if ThisCpu::<Self>::mine().has_to_look_now() && !wrong!(LongLoopKeepsItsCpu) {
            give_way::<A>(at, Where::InTheKernel)
        }
    }
    fn with_me<R>(f: impl FnOnce(&Current<'_, Self>) -> R) -> Option<R> {
        let seat = Desk::<A>::here().seat.get()?;
        // SAFETY: the thread runs here and asks for itself, so it is there until `f` has returned, even if it sleeps meanwhile.
        let thread = unsafe { seat.as_ref().thread::<A>().as_ref() };
        thread.wants_memory.store(1, Relaxed);
        // SAFETY: its own word.
        let done = f(&unsafe { Current::new(thread.word()) });
        if !wrong!(MemoryStaysInFront) {
            thread.wants_memory.store(0, Relaxed);
        }
        Some(done)
    }
    fn is_about(what: Doing) {
        if cfg!(carrick_planted)
            && let Some(errand) = errand::<A>()
        {
            errand.is(what)
        }
    }
    fn is_about_nothing() {
        if cfg!(carrick_planted)
            && let Some(errand) = errand::<A>()
        {
            errand.was_none()
        }
    }
    fn notes(what: Noted) {
        if cfg!(carrick_planted)
            && let Some(errand) = errand::<A>()
        {
            errand.note(what)
        }
    }
    #[cfg(carrick_planted)]
    fn for_a_page(what: ForAPage) {
        if let Some(errand) = errand::<A>() {
            errand.for_a_page(what)
        }
    }
    fn stays_for_a_kill() -> bool {
        cfg!(carrick_planted)
            && errand::<A>().is_some_and(|errand| errand.is_late(Stumble::NoMemory))
    }
    fn step() {
        if cfg!(debug_assertions) {
            Desk::<A>::here().goes_on_by(1)
        }
    }
    fn has_an_object() -> bool {
        Desk::<A>::here().objects.get() != 0
    }
    fn in_fork() {
        A::in_fork()
    }
    fn after_copy() {
        A::after_copy()
    }
    fn zero_object_at(addr: usize) {
        A::zero_object_at(addr)
    }
    fn after_clear_tid() {
        A::after_clear_tid()
    }
    #[inline]
    fn after_the_last_count() {
        A::after_the_last_count()
    }
    #[inline]
    fn before_a_limit_changes() {
        A::before_a_limit_changes()
    }
    fn told_in_one_hold(count: usize) {
        A::told_in_one_hold(count)
    }
    #[inline]
    fn fewer_owners() -> Option<OwnerCount> {
        A::fewer_owners()
    }
    #[cfg(carrick_planted)]
    fn wait_until_fatal<H: carrick_sync::MayWaitForever>(
        at: &mut At<'_, H>,
        me: &Current<'_, Self>,
        mut once: impl FnMut(
            &mut At<'_, H>,
            &Current<'_, Self>,
            carrick_sync::Until,
        ) -> Result<(), carrick_sync::Ended>,
    ) -> Result<(), carrick_sync::Killed> {
        use crate::Role;
        let running = Desk::<A>::here().seat.get().and_then(|seat| {
            // SAFETY: the thread runs here and asks for itself, so its record stays live across waits.
            let thread = unsafe { seat.as_ref().thread::<A>().as_ref() };
            let program = thread.program.as_ref()?;
            match &program.role {
                Role::Runs(role) => Some((thread, program, role)),
                // It hears of nothing but a kill.
                Role::Hidden(_) => None,
            }
        });
        let Some((thread, program, role)) = running else {
            return match once(at, me, carrick_sync::Until::default()) {
                Ok(()) => Ok(()),
                Err(carrick_sync::Ended::Killed(why)) => Err(why),
                Err(carrick_sync::Ended::Attention(_) | carrick_sync::Ended::TimedOut) => {
                    stop("only a kill ends a wait for a page")
                }
            };
        };
        let until = role.page_wait_until();
        let mut saw_attention = false;
        let done = loop {
            match once(at, me, until) {
                Ok(()) => break Ok(()),
                Err(carrick_sync::Ended::Killed(why)) => break Err(why),
                Err(carrick_sync::Ended::TimedOut) => stop("a wait for a page has no time limit"),
                Err(carrick_sync::Ended::Attention(_)) => {
                    me.word().take_attention();
                    if role.take_fatal_signal(&mut at.lend(), &program.process) {
                        break Err(must(
                            me.word().alive().err(),
                            "a fatal signal ended this thread",
                        ));
                    }
                    saw_attention = true;
                }
            }
        };
        if saw_attention && done.is_ok() {
            role.repost_signals(&mut at.lend(), thread);
        }
        done
    }
}
/// The running thread's. `None` if this CPU is on its own stack.
fn errand<'a, A: Arch>() -> Option<&'a Errand> {
    let seat = Desk::<A>::here().seat.get()?;
    // SAFETY: the thread runs here and asks for itself, so it is there until it has the answer.
    Some(unsafe { &seat.as_ref().thread::<A>().as_ref().errand })
}
/// The running thread. `None` if this CPU is on its own stack.
pub(crate) fn runs_here<A: Arch>() -> Option<ThreadId> {
    let seat = Desk::<A>::here().seat.get()?;
    // SAFETY: as in `errand`.
    Some(unsafe { seat.as_ref().thread::<A>().as_ref() }.id())
}
// SAFETY: the lock is one real spinlock. A thread's `park` runs once its CPU is off its stack, and
// `queue` puts it into the run queue, which gives it to one CPU. A CPU's list and clock are in its own
// record, which is never freed.
unsafe impl<A: Arch> Platform for Real<A> {
    type U64 = AtomicU64;
    type Ptr<T> = AtomicPtr<T>;
    type Cell<T> = UnsafeCell<T>;
    type Lock<L: Spin> = KernelLock<A, L>;
    type Seat = Seat;
    unsafe fn switch_away<H: MaySleep>(
        seat: &Seat,
        _: &mut At<'_, H>,
        park: impl FnOnce() -> bool,
    ) {
        let thread = seat.thread.get().cast::<Thread<Real<A>>>();
        let wait_turn = if thread.is_null() {
            None
        } else {
            // SAFETY: `seat` is the running thread's own seat; `seat.thread` points to its `Thread`.
            unsafe { (*thread).enter_wait() }
        };
        // Another CPU may run the thread as soon as that has said that it sleeps.
        let park = || {
            let here = Desk::<A>::here().seat.get();
            check(
                here.is_none(),
                "a thread parks while it stands on its stack",
            );
            park()
        };
        if wrong!(ParksOnItsOwnStack) {
            let sleeps = park();
            // SAFETY: none. That's the mistake.
            unsafe { step_aside::<A>(seat, Left::sleeps(&mut ManuallyDrop::new(|| sleeps))) }
        } else {
            // SAFETY: the running thread's own seat. `park` stays on this stack until it has been called.
            unsafe { step_aside::<A>(seat, Left::sleeps(&mut ManuallyDrop::new(park))) }
        }
        if !thread.is_null() {
            // SAFETY: `seat` is still this running thread's own seat.
            unsafe { (*thread).leave_wait(wait_turn) }
        }
    }
    unsafe fn queue(seat: *const Seat, at: &mut At<'_, Drain>) {
        // SAFETY: the caller's. `park` said yes, so the thread has been saved.
        unsafe { ready::<A>(must(NonNull::new(seat.cast_mut()), "nobody's seat"), at) }
    }
    fn nudge(seat: &Seat) {
        let cpu = seat.cpu.to_interrupt();
        // On our own CPU no program runs just now. Whoever goes on to one here looks at its word first.
        if cpu != A::cpu().id && !wrong!(NudgeWakesNobody) {
            trace::<Real<A>>(A::now(), Event::Wake, cpu.0.into(), WakeKind::Nudge as u64);
            A::wake(cpu)
        }
    }
    unsafe fn drain_list<R>(f: impl FnOnce(&DrainList) -> R) -> R {
        f(&ThisCpu::<Self>::mine().drain_list)
    }
    fn clock() -> &'static Timers<Self> {
        ThisCpu::<Self>::mine().clock()
    }
    fn time_was_set(clock: &Timers<Self>, alarm: AlarmIs) {
        check(
            ptr::eq(clock, Self::clock()) || alarm == AlarmIs::Right && wrong!(LaterTimeOnAnyClock),
            "TIME: somebody waits for a time on another CPU's clock",
        );
        if alarm == AlarmIs::TooLate && !wrong!(EarlierTimeForgotten) {
            A::cpu().pending.fetch_or(CpuHead::EARLIER, SeqCst);
        }
    }
    /// No slice ends before others want the CPU, so this is mostly a look at one number.
    fn pauses_in_a_wait(at: &mut At<'_, ChangeL>) {
        <Self as Sys>::pauses(&mut at.lend())
    }
    fn try_again(tries: u32) -> bool {
        spin_loop();
        // The alarm can wait for so long.
        let can_wait = if wrong!(EarlierTimeEndsTheTries) {
            0
        } else {
            CpuHead::EARLIER
        };
        tries < 100 && A::cpu().pending.load(Relaxed) & !can_wait == 0
    }
    fn looks_at_one() {
        if cfg!(debug_assertions) {
            A::looks_at_one();
            if !wrong!(ALookIsNoStep) {
                Desk::<A>::here().goes_on_by(STEPS_OF_A_LOOK)
            }
        }
    }
    fn stumbles(what: Stumble) -> bool {
        cfg!(carrick_planted) && errand::<A>().is_some_and(|errand| errand.stumbles(what))
    }
    #[cfg(carrick_planted)]
    fn others_run<H: MaySleep>(_: &mut At<'_, H>) {
        Self::notes(Noted::Queued);
        if wrong!(AWaitLetsNobodyElseRun) {
            return;
        }
        let seat = must(Desk::<A>::here().seat.get(), "nobody runs here");
        // SAFETY: it's the running thread's, which may sleep now.
        unsafe { step_aside::<A>(seat.as_ptr(), Left::StepsBack) }
    }
    #[cfg(carrick_planted)]
    fn stays_until_killed<H: MaySleep>(at: &mut At<'_, H>) -> bool {
        let seat = must(Desk::<A>::here().seat.get(), "nobody runs here");
        // SAFETY: it's the running thread's, so the thread is there until this returns.
        let thread = unsafe { seat.as_ref().thread::<A>().as_ref() };
        let stays = thread.errand.is_late(Stumble::WaitOnce);
        while stays && thread.word().alive().is_ok() {
            Self::others_run(at)
        }
        stays
    }
    #[inline]
    fn fast_path_check() {
        if cfg!(debug_assertions) {
            let desk = Desk::<A>::here();
            desk.one.checker.lets_go_on(desk);
        }
    }
}

/// A spinlock at level `L`. An object has a lock of its own, and so has a node ([`is_apart`]). All others are one lock: [`Ground::lock`],
/// found through this CPU.
pub struct KernelLock<A: Arch, L: Spin>(L::Keeps<SpinLock<Real<A>>>);
impl<A: Arch, L: Spin> KernelLock<A, L> {
    /// # Safety
    /// As for [`RawLock::hold`]. `lock` is the one that this means.
    unsafe fn hold_it<W: Words, R>(lock: &SpinLock<Real<A>, W>, f: impl FnOnce() -> R) -> R {
        if !cfg!(debug_assertions) {
            // SAFETY: the caller's.
            return unsafe { lock.hold_with(|_| spin_loop(), f) };
        }
        let desk = Desk::<A>::here();
        if Self::ONE || !wrong!(AnObjectsLockSkipsTheChecker) {
            desk.one.checker.lets_go_on(desk)
        }
        let has_a_note = Self::ONE || wrong!(AnObjectsHoldClearsTheNote);
        let has_noted = Cell::new(!Self::ONE);
        let relax = |_| {
            if !has_noted.get() {
                has_noted.set(desk.one.checker.notes_who_has_it(desk))
            }
            spin_loop()
        };
        let f = || {
            if has_a_note {
                desk.one.checker.takes_it(desk)
            }
            A::has_the_lock(match Self::ONE {
                true => LockOf::TheKernel,
                false => LockOf::AnObject,
            });
            // Whoever waits for an outer lock waits for all that is done in here too. So that one's steps go on after this.
            let outer = desk.steps.replace(0);
            let objects = desk.objects.get();
            if !Self::ONE && !wrong!(NobodyKnowsOfAnObjectsLock) {
                desk.objects.set(objects.saturating_add(1))
            }
            let r = f();
            desk.objects.set(objects);
            let steps = desk.steps.get();
            let counts = Self::ONE || !wrong!(AnObjectsHoldCountsNoSteps);
            let few = steps <= STEPS_IN_ONE_HOLD || !counts;
            check(few, "LOCK: too many steps in one hold");
            if !wrong!(AHoldForgetsTheOuterSteps) {
                desk.steps.set(outer.saturating_add(steps))
            }
            if has_a_note {
                desk.one.checker.lets_go_of_it()
            }
            r
        };
        // SAFETY: the caller's.
        unsafe { lock.hold_with(relax, f) }
    }
}
impl<A: Arch, L: Spin> RawLock for KernelLock<A, L> {
    const ONE: bool = !is_apart::<L>();
    fn new() -> Self {
        KernelLock(Keeps::new(SpinLock::new))
    }
    unsafe fn hold<R>(&self, f: impl FnOnce() -> R) -> R {
        // SAFETY: the caller's.
        unsafe {
            match self.0.own() {
                Some(own) => Self::hold_it(own, f),
                None => Self::hold_it(Desk::<A>::here().cpu.ground.lock, f),
            }
        }
    }
    fn has_a_line(&self) -> bool {
        match self.0.own() {
            Some(own) if !wrong!(AnObjectAsksAboutTheKernelsLock) => own.has_a_line(),
            _ => Desk::<A>::here().cpu.ground.lock.has_a_line(),
        }
    }
}

/// What a CPU needs to run a thread, and all that the scheduler knows of it.
///
/// Whoever is about to run the thread has the seat to itself, and so has the CPU that it runs on. Only
/// `cpu` may be read at any time.
pub struct Seat {
    /// Where its stack was left.
    saved: Cell<SavedSp>,
    /// Its own, from [`prepare`] until it has left it for good.
    stack: Cell<Option<KernelStack>>,
    /// Whose seat this is: a [`Thread`], and the thread's one count on itself. Null until it [`may_run`].
    thread: Cell<*const ()>,
    state: Cell<SeatState>,
    /// How many turns on a CPU it has begun. Nobody in the kernel reads it. A tool on the host reads the stack between two looks at it.
    turns: AtomicU64,
    /// Its neighbours in the run queue, which only change under that one's lock. The first one there has nobody
    /// before it, and neither has one that isn't there.
    before: Cell<Option<NonNull<Seat>>>,
    next: Cell<Option<NonNull<Seat>>>,
    /// Arrival order in the run queue, so `take` compares two fronts in O(1). Owned by `CpuL` while queued.
    order: Cell<Order>,
    /// Which line this seat waits in, if any. Only `CpuL` changes this (point 2).
    in_queue: Cell<Option<QueueOf>>,
    /// Which CPU took this seat out of the run queue and since when, written in `take` under `CpuL` (point 1). And how long the thread
    /// has had one before.
    worked: Worked,
    /// True while this seat is hurried into the common line (killed or kernel thread, point 7).
    hurried: Cell<bool>,
    /// How a program's call has woken it, until a CPU takes it. Owned by `CpuL` while it's queued.
    arrives: Cell<Option<Arrives>>,
    /// Only the thread's own CPU writes it, and another one reads it only while the thread is on no CPU.
    shown: Cell<Shown>,
    /// It has [lost](Seat::has_lost) nothing since then, or it would be earlier. `None` until a CPU would first have kept it. Owned by
    /// `CpuL`.
    saves_since: Cell<Option<Ticks>>,
    cpu: OnCpu<AtomicU32>,
    /// Where it may run just now. It only changes under the run queue's lock (`CpuL`).
    allowed: Cell<CpuSet>,
    /// While it's on a [visit](RunQueue::visits): where it may run otherwise. It gets that back in the hold in which a CPU takes it, and
    /// until then whoever asks or changes where it may run means this one. Owned by `CpuL`.
    usually: Cell<Option<CpuSet>>,
}
/// How a call has woken a thread, and when.
#[derive(Clone, Copy, Debug)]
enum Arrives {
    /// A CPU that slept comes for it.
    ByCrossing(Ticks),
    /// The waker's CPU has kept it, whatever became of that later.
    ByWaiting(Ticks),
}
/// Arrival order in the run queue. Prompt threads get non-positive orders (`0, -1, -2, ...`); normal threads
/// get positive orders (`1, 2, 3, ...`). At one billion enqueues per second each side lasts ~292 years (matching
/// `Moment::LAST`). Operations saturate rather than wrap so a normal thread can never wrap into prompt space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Order(i64);
/// A model makes a queue for each of its orders, and that can be millions.
#[cfg(test)]
impl Drop for RunQueue {
    fn drop(&mut self) {
        // SAFETY: in a test all queues come from `new`, which made this box, and nobody else has it.
        drop(unsafe { std::boxed::Box::from_raw(self.each) })
    }
}
/// Which line holds a queued [`Seat`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueueOf {
    Common,
    Cpu(CpuId),
}
/// A tool on the host reads it too, so it's one byte whatever the compiler thinks: [`Seat::shown_to`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum SeatState {
    /// It has never run, or it runs. Either way nobody may queue it.
    Away,
    /// No CPU is on its stack, and somebody has to wake it.
    Saved,
    /// It is in the run queue.
    Queued,
    /// No CPU is on its stack, and nobody has to wake it: it is on its way into the run queue, or a CPU has just taken it from there.
    Between,
}
impl SeatState {
    /// What it is for that short time. A tool on the host tells the two apart, and the kernel needn't.
    fn between() -> SeatState {
        if wrong!(WhoeverIsBetweenSleeps) {
            SeatState::Saved
        } else {
            SeatState::Between
        }
    }
}
// SAFETY: every cell belongs to one CPU at a time, as the type says. The run queue's lock, and the
// thread's word, hand them on.
unsafe impl Sync for Seat {}
// SAFETY: as above. `thread` is a count, which may go anywhere.
unsafe impl Send for Seat {}
impl Seat {
    /// Fills in what `map` says of a thread's seat, which lies `behind` its links.
    ///
    /// Bare: a count of bytes.
    pub(crate) const fn shown_to(map: &mut ThreadMap, behind: usize) {
        map.saved = (behind + offset_of!(Seat, saved)) as u64;
        map.state = (behind + offset_of!(Seat, state)) as u64;
        map.turns = (behind + offset_of!(Seat, turns)) as u64;
        map.away = SeatState::Away as u64;
        map.asleep = SeatState::Saved as u64;
    }
    /// For a thread that hasn't been started.
    pub(crate) fn new() -> Seat {
        Seat {
            saved: Cell::new(SavedSp(0)),
            stack: Cell::new(None),
            thread: Cell::new(ptr::null()),
            state: Cell::new(SeatState::Away),
            turns: AtomicU64::new(0),
            before: Cell::new(None),
            next: Cell::new(None),
            order: Cell::new(Order(0)),
            in_queue: Cell::new(None),
            worked: Worked::new(),
            hurried: Cell::new(false),
            arrives: Cell::new(None),
            shown: Cell::new(Shown::Nothing),
            saves_since: Cell::new(None),
            cpu: OnCpu::new(AtomicU32::new(0)),
            allowed: Cell::new(CpuSet(u64::MAX)),
            usually: Cell::new(None),
        }
    }
    /// For the model: of a thread that sleeps.
    #[cfg(test)]
    pub(crate) fn saved(allowed: u64) -> Seat {
        let seat = Seat::new();
        seat.state.set(SeatState::Saved);
        seat.shows_all();
        seat.allowed.set(CpuSet(allowed));
        seat
    }
    /// For the models and the queue's own tests: its CPU may keep it, and it may be kept.
    #[cfg(test)]
    fn shows_all(&self) {
        self.shown.set(Shown::Twice);
        self.saves_since.set(Some(Ticks(0)))
    }
    /// Has it saved up enough to wait for a whole brake, if the guess is wrong? A new one hasn't: its time begins now.
    fn can_lose(&self, now: Ticks, brake: Ticks) -> bool {
        let one = brake.0.saturating_mul(WHAT_IS_LOST_COUNTS);
        let most = now.0.saturating_sub(one.saturating_mul(SAVED_AT_MOST));
        let since = match self.saves_since.get() {
            None if wrong!(ANewThreadHasSavedUp) => most,
            None => now.0,
            Some(since) => since.0.max(most),
        };
        self.saves_since.set(Some(Ticks(since)));
        now.0.saturating_sub(since) >= one || wrong!(WhatIsLostCostsNothing)
    }
    fn has_lost(&self, lost: Ticks) {
        let long = lost.0.saturating_mul(WHAT_IS_LOST_COUNTS);
        let since = self
            .saves_since
            .get()
            .map(|since| Ticks(since.0.saturating_add(long)));
        self.saves_since.set(since)
    }
    #[cfg(test)]
    pub(crate) fn worked(&self) -> &Worked {
        &self.worked
    }
    /// For the model: what `Desk::run` does.
    #[cfg(test)]
    pub(crate) fn is_on(&self, cpu: CpuId) {
        self.cpu.moved_to(cpu)
    }
    /// The thread goes, and nobody ever started it. Whoever has run has left it to its last CPU.
    pub(crate) fn unused_stack(&self) -> Option<KernelStack> {
        self.stack.take()
    }
    /// From [`prepare`] until its thread has left it for good. Exact only when every CPU is idle.
    pub(crate) fn has_stack(&self) -> bool {
        let stack = self.stack.take();
        let has = stack.is_some();
        self.stack.set(stack);
        has
    }
    /// It [may run](may_run), or has. As exact as `has_stack`.
    pub(crate) fn is_started(&self) -> bool {
        !self.thread.get().is_null()
    }
    fn thread<A: Arch>(&self) -> NonNull<Thread<Real<A>>> {
        must(
            NonNull::new(self.thread.get().cast_mut().cast()),
            "a thread was queued that nobody started",
        )
    }
}

/// An intrusive doubly-linked list of queued [`Seat`]s, owned by `CpuL`.
struct Queue {
    first: Option<NonNull<Seat>>,
    last: Option<NonNull<Seat>>,
    /// Bare: number of seats currently in this line.
    len: usize,
}
impl Queue {
    const fn new() -> Queue {
        Queue {
            first: None,
            last: None,
            len: 0,
        }
    }
    fn is_empty(&self) -> bool {
        self.first.is_none()
    }
    /// These two are neighbours from now on. Without a `before`, `next` is the first of all, and without a `next`,
    /// `before` is the last.
    fn link(&mut self, before: Option<NonNull<Seat>>, next: Option<NonNull<Seat>>) {
        match before {
            // SAFETY: it is in the queue.
            Some(before) => unsafe { before.as_ref() }.next.set(next),
            None => self.first = next,
        }
        match next {
            // SAFETY: as above.
            Some(next) => unsafe { next.as_ref() }.before.set(before),
            None => self.last = before,
        }
    }
    /// Between these two, which are neighbours, or at one end.
    fn join(
        &mut self,
        before: Option<NonNull<Seat>>,
        seat: NonNull<Seat>,
        next: Option<NonNull<Seat>>,
    ) {
        self.link(before, Some(seat));
        self.link(Some(seat), next)
    }
    fn push_front(&mut self, seat: NonNull<Seat>) {
        self.join(None, seat, self.first);
        self.len += 1;
    }
    fn push_back(&mut self, seat: NonNull<Seat>) {
        self.join(self.last, seat, None);
        self.len += 1;
    }
    fn remove(&mut self, seat: NonNull<Seat>) {
        // SAFETY: it is in this queue.
        let this = unsafe { seat.as_ref() };
        let before = this.before.take();
        let next = this.next.take();
        self.link(before, next);
        self.len -= 1;
    }
}

/// What the run queue keeps for each CPU. Lives in `Home` (zeroed RAM) so `RunQueue` stays small on the boot stack.
pub(crate) struct OfEachCpu {
    /// Lines for threads restricted to a proper subset of CPUs.
    pinned: [Queue; MAX_CPUS],
    /// In each line at most one thread that came there although it may run elsewhere too: whoever woke it runs on that CPU, or did.
    /// By its name an idle CPU finds it wherever it stands. [`RunQueue::owes`] says whether its CPU owes it a wake.
    kept: [Option<NonNull<Seat>>; MAX_CPUS],
    /// Whom the CPU has taken and not let go. The seat says the same: [`Worked::on`].
    runs: [Option<NonNull<Seat>>; MAX_CPUS],
}
impl OfEachCpu {
    #[cfg(test)]
    const fn new() -> OfEachCpu {
        OfEachCpu {
            pinned: [const { Queue::new() }; MAX_CPUS],
            kept: [None; MAX_CPUS],
            runs: [None; MAX_CPUS],
        }
    }
}

/// The threads that could run, and the CPUs that have nothing to do. The first to come is the first to run, but
/// for a [prompt](Thread::is_prompt) one: that is the next.
pub(crate) struct RunQueue {
    /// Threads allowed on all CPUs (and killed/kernel prompt threads: point 7).
    common: Queue,
    /// Threads restricted to a proper subset of CPUs wait in one of these (stored in `Home`).
    each: &'static mut OfEachCpu,
    /// Arrival order for the next normal thread.
    next_order: Order,
    /// Arrival order for the next prompt/hurried thread (decreases below 0).
    front_order: Order,
    /// All of the machine's CPUs, a bit for each. So are the next three.
    ///
    /// Bare until #4616: a set of CPUs, a bit for each.
    all: u64,
    /// These found nothing to run and sleep, and nobody has woken them since.
    ///
    /// Bare until #4616: a set of CPUs, a bit for each.
    asleep: u64,
    /// These have been woken, and have neither taken a thread yet nor gone to sleep again. Each takes the first one
    /// that it finds, and the next one after that. So no [prompt](Thread::is_prompt) thread needs another CPU.
    ///
    /// Bare until #4616: a set of CPUs, a bit for each.
    coming: u64,
    /// The host owes these of them a reply, so they will wake by themselves. An alarm wakes one too, but only the clocks
    /// say whether anybody still waits for that: [`sleep`](RunQueue::sleep).
    ///
    /// Bare until #4616: a set of CPUs, a bit for each.
    expecting: u64,
    /// Busy CPUs that currently have a time slice armed or have been told work waits (sole truth under `CpuL`, point 4).
    sliced: CpuSet,
    /// These have put off a wake. The thread is in the CPU's own line, where [`OfEachCpu::kept`] names it, and another CPU sleeps
    /// that may run it. Whoever moves that thread ends the debt in the same hold, and nobody else needs to know of it.
    ///
    /// So this holds after each hold: if a CPU sleeps and a thread waits that may run anywhere, another CPU comes for that thread, or owes it.
    owes: CpuSet,
    /// How long it takes until a CPU that sleeps has the thread that it was woken for, and when one last did.
    crossing: Option<Ticks>,
    crossed_at: Ticks,
    /// The last wake crossed only because the thread [can't lose](Seat::can_lose) any more. Whoever has put it there counts that.
    has_lost_too_much: bool,
    life: Life,
    /// How many objects wait. A CPU adds what is new on its side only as it goes to sleep, so this is right when
    /// all of them do.
    ///
    /// Bare: a count of objects that wait. One CPU alone may be below 0.
    waiting: isize,
}
// SAFETY: a seat in the queue belongs to the queue.
unsafe impl Send for RunQueue {}
impl Law for RunQueue {
    /// Whoever adds a thread wakes a CPU for it, once the lock is open.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// Whether somebody who wants memory has asked a CPU for its pocket, and that one hasn't answered yet (`carrick_mem`'s `Line`).
///
/// The CPU that was asked has an interrupt on its way. It may sleep until that comes, and then it brings the memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Question {
    IsOut,
    No,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wakes {
    /// The host owes it a reply.
    ByItself,
    IfAnotherWants,
}
/// Bare until #4616: a set of CPUs, a bit for each.
fn bit(cpu: CpuId) -> u64 {
    1 << cpu.0
}
/// Where a thread joins the queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Joins {
    AtTheEnd,
    /// Prompt, keeping its affinity mask (e.g. waited for memory: point 7).
    AtTheFront,
    /// Killed or kernel thread: goes first in the common line regardless of mask (point 7).
    CommonFront,
}
/// Some of the machine's CPUs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuSet(u64);
impl CpuSet {
    pub const EMPTY: CpuSet = CpuSet(0);
    pub fn only(cpu: CpuId) -> CpuSet {
        CpuSet(bit(cpu))
    }
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }
    pub(crate) fn with(self, cpu: CpuId) -> CpuSet {
        CpuSet(self.0 | bit(cpu))
    }
    pub(crate) fn without(self, cpu: CpuId) -> CpuSet {
        CpuSet(self.0 & !bit(cpu))
    }
    pub fn has(self, cpu: CpuId) -> bool {
        self.0 & bit(cpu) != 0
    }
    /// Bare: a count of CPUs.
    pub(crate) fn count(self) -> u32 {
        self.0.count_ones()
    }
    /// The lowest number comes first.
    pub fn each(self) -> impl Iterator<Item = CpuId> + Clone {
        each(self.0)
    }
    /// This one, if it's in the set, and otherwise the lowest number there.
    fn one_like(self, first: CpuId) -> CpuId {
        if self.has(first) {
            first
        } else {
            CpuId(self.0.trailing_zeros())
        }
    }
}
impl FromIterator<CpuId> for CpuSet {
    fn from_iter<T: IntoIterator<Item = CpuId>>(cpus: T) -> CpuSet {
        let mut bits = 0u64;
        for cpu in cpus {
            if cpu.0 < u64::BITS {
                bits |= bit(cpu);
            }
        }
        CpuSet(bits)
    }
}
/// What [`RunQueue::restrict_from`] has done.
struct Restricted {
    then: PutAction,
    /// The thread is on this CPU at this moment, and may no longer be there.
    still_on: Option<CpuId>,
}
impl Restricted {
    const NOTHING: Restricted = Restricted {
        then: PutAction::Nothing,
        still_on: None,
    };
}
/// A thread may no longer run on some CPUs, and could still be on one of them. [`Thread::leaves`](crate::Thread::leaves) waits until it
/// isn't.
#[must_use = "until then the thread may still be where it was"]
pub struct Moved {
    still_on: Option<CpuId>,
}
/// What the caller of `RunQueue::put_from` or [`RunQueue::restrict_from`] must do after releasing `CpuL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PutAction {
    /// Wake this sleeping CPU or interrupt this busy CPU.
    Wake(CpuId),
    /// Arm a 3 ms slice on the calling CPU if unset (no IPI, point 5 & 6).
    ArmOwnSlice,
    /// The calling CPU owes a wake, and pays then at the latest.
    Owes { until: Ticks },
    /// Nothing to wake or arm.
    Nothing,
}
/// A program's call makes this wake. Only [`Desk::own_wake`] makes one, and it says which wakes these are.
#[derive(Clone, Copy, Debug)]
struct OwnWake {
    on: CpuId,
    at: Ticks,
    /// The thread that makes it has slept right after its last two. So it will probably sleep again soon, and until then its CPU may put
    /// the wake off.
    may_be_owed: bool,
    /// How long that may take at most.
    brake: Ticks,
}
/// What [`RunQueue::goes`] says of the thread that a CPU has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Goes {
    /// Others wait for this CPU, or the thread may no longer be here.
    Leaves,
    /// Nobody does. If the CPU owed a wake, this is how it pays.
    Stays(PutAction),
    /// Others wait for this CPU, and the thread hasn't [got on](Turn) yet. So it stays for now, and the CPU pays as above.
    StaysForNow(PutAction),
}
/// Whether somebody who has come ends the turn of the thread that runs: [`Turn`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arrival {
    MayEndIt,
    HasToWait,
}
/// What a CPU has found in the queue.
struct Taken {
    seat: Option<NonNull<Seat>>,
    /// It owed another thread a wake and has taken this one instead. So it pays now.
    pays: PutAction,
    /// The thread was woken by a program's call, and has waited until now: for this CPU, which slept, or because its waker's CPU has kept it.
    arrives: Option<Arrives>,
}
/// Bare until #4616: a set of CPUs, a bit for each.
fn each(cpus: u64) -> impl Iterator<Item = CpuId> + Clone {
    let all = (0..u64::BITS).map(CpuId);
    all.filter(move |cpu| cpus & bit(*cpu) != 0)
}
#[derive(Debug, PartialEq, Eq)]
enum Life {
    Goes,
    /// `Quiet` has been called.
    Quiet,
    /// `Quiet` has returned.
    Over,
}
/// What a CPU does that has found nothing to run.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Rest {
    /// Not at all: a thread has come meanwhile.
    No,
    Sleep,
    /// As the last of all. That many objects wait. Only a checked build wants to know.
    Last(
        /// Bare: a count of objects that wait.
        isize,
    ),
    /// The same, and nothing is coming that could wake a CPU. Only one CPU ever hears this.
    ForEver(
        /// Bare: a count of objects that wait.
        isize,
    ),
    /// That has been seen to.
    Halt,
}
impl RunQueue {
    /// Bare: a count of CPUs.
    pub(crate) fn new_in(cpus: u32, each: &'static mut OfEachCpu) -> RunQueue {
        RunQueue {
            common: Queue::new(),
            each,
            next_order: Order(1),
            front_order: Order(0),
            all: u64::MAX >> (u64::BITS - cpus),
            asleep: 0,
            coming: 0,
            expecting: 0,
            sliced: CpuSet::EMPTY,
            owes: CpuSet::EMPTY,
            crossing: None,
            crossed_at: Ticks(0),
            has_lost_too_much: false,
            life: Life::Goes,
            waiting: 0,
        }
    }
    /// Bare: a count of CPUs.
    #[cfg(test)]
    pub(crate) fn new(cpus: u32) -> RunQueue {
        let each = std::boxed::Box::leak(std::boxed::Box::new(OfEachCpu::new()));
        RunQueue::new_in(cpus, each)
    }
    /// How many the machine has.
    ///
    /// Bare: a count of CPUs.
    pub(crate) fn cpus(&self) -> u32 {
        self.all.count_ones()
    }
    fn pinned(&self, cpu: CpuId) -> &Queue {
        must(
            self.each.pinned.get(cpu.0 as usize),
            "a CPU that the machine doesn't have",
        )
    }
    fn pinned_mut(&mut self, cpu: CpuId) -> &mut Queue {
        must(
            self.each.pinned.get_mut(cpu.0 as usize),
            "a CPU that the machine doesn't have",
        )
    }
    fn has_work_for(&self, cpu: CpuId) -> bool {
        !self.common.is_empty() || !self.pinned(cpu).is_empty()
    }
    fn has_any_work(&self) -> bool {
        !self.common.is_empty() || each(self.all).any(|c| !self.pinned(c).is_empty())
    }
    /// The thread in this CPU's line that came with a wake from here.
    fn kept(&self, cpu: CpuId) -> Option<NonNull<Seat>> {
        *must(
            self.each.kept.get(cpu.0 as usize),
            "a CPU that the machine doesn't have",
        )
    }
    fn keep(&mut self, cpu: CpuId, seat: Option<NonNull<Seat>>) {
        *must(
            self.each.kept.get_mut(cpu.0 as usize),
            "a CPU that the machine doesn't have",
        ) = seat
    }
    /// It leaves its line. If its CPU owed it a wake, that is over.
    fn lift(&mut self, which: QueueOf, seat: NonNull<Seat>) {
        self.queue_mut(which).remove(seat);
        if let QueueOf::Cpu(cpu) = which
            && self.kept(cpu) == Some(seat)
        {
            self.keep(cpu, None);
            self.owes.0 &= !bit(cpu)
        }
    }
    /// Does somebody wait for this CPU, other than the thread that it owes a wake?
    pub(crate) fn others_wait_for(&self, cpu: CpuId) -> bool {
        let owed = usize::from(self.owes.has(cpu));
        !self.common.is_empty() || self.pinned(cpu).len > owed
    }
    /// Is the next one to run here a [prompt](Thread::is_prompt) one? Those have the numbers up to 0: [`Order`].
    pub(crate) fn a_prompt_one_is_first(&self, cpu: CpuId) -> bool {
        let pinned = self.pinned(cpu).first;
        let pinned = pinned.filter(|_| !wrong!(OnlyTheCommonLineIsPrompt));
        let firsts = [self.common.first, pinned];
        // SAFETY: both are in our queues.
        let order = |seat: NonNull<Seat>| unsafe { seat.as_ref() }.order.get();
        firsts
            .into_iter()
            .flatten()
            .any(|seat| order(seat) <= Order(0))
    }
    /// The wake that this CPU has put off, if there is one. A CPU that sleeps gets the thread into its own line, where it finds it
    /// whoever else has come. If none sleeps any more, the thread stays where it is, as if it had come just now.
    fn pay(&mut self, cpu: CpuId) -> PutAction {
        if !self.owes.has(cpu) {
            return PutAction::Nothing;
        }
        let seat = must(self.kept(cpu), "a CPU owes a wake to nobody");
        self.owes.0 &= !bit(cpu);
        // SAFETY: it is in the queue.
        let this = unsafe { seat.as_ref() };
        let sleeping = self.asleep & self.allowed(this).0;
        if sleeping != 0 {
            let target = CpuSet(sleeping).one_like(this.cpu.last());
            self.lift(QueueOf::Cpu(cpu), seat);
            this.in_queue.set(Some(QueueOf::Cpu(target)));
            // A CPU sleeps only beside an empty line.
            self.pinned_mut(target).push_front(seat);
            self.keep(target, Some(seat));
            self.awake(target);
            return PutAction::Wake(target);
        }
        if self.sliced.has(cpu) {
            return PutAction::Nothing;
        }
        self.sliced.0 |= bit(cpu);
        PutAction::ArmOwnSlice
    }
    /// For the models, after each hold: the rule at [`owes`](RunQueue::owes).
    #[cfg(test)]
    pub(crate) fn check_nobody_is_left(&self) {
        let common = std::iter::successors(self.common.first, |seat| {
            // SAFETY: it is in the queue.
            unsafe { seat.as_ref() }.next.get()
        });
        // Whoever kills one sees to it that its own CPU looks for that one.
        // SAFETY: it is in the queue.
        let common = common.filter(|seat| !unsafe { seat.as_ref() }.hurried.get());
        let kept = each(self.all & !self.owes.0).filter(|cpu| self.kept(*cpu).is_some());
        let wait = common.count() + kept.count();
        let come = each(self.coming).count();
        assert!(
            self.asleep == 0 || wait <= come,
            "a CPU sleeps, and a thread waits that nobody comes for or owes"
        );
        for cpu in each(self.owes.0) {
            assert!(self.kept(cpu).is_some(), "a CPU owes a wake to nobody");
            assert!(self.asleep & bit(cpu) == 0, "a CPU sleeps and owes a wake");
        }
    }
    /// For the models too: whom a CPU owes, its wait has begun, and it is over for everybody who isn't in the queue. So nobody waits
    /// without paying for it, and nobody pays for a wait that another CPU has ended.
    #[cfg(test)]
    pub(crate) fn check_its_wait(&self, seat: &Seat) {
        let is_owed = each(self.owes.0).any(|cpu| self.kept(cpu) == Some(NonNull::from(seat)));
        let arrives = seat.arrives.get();
        assert!(
            !is_owed || matches!(arrives, Some(Arrives::ByWaiting(_))),
            "a CPU keeps a thread, and nobody knows since when"
        );
        assert!(
            seat.in_queue.get().is_some() || arrives.is_none(),
            "a thread has its CPU, and its wait goes on"
        );
    }
    fn queue_mut(&mut self, which: QueueOf) -> &mut Queue {
        match which {
            QueueOf::Common => &mut self.common,
            QueueOf::Cpu(cpu) => self.pinned_mut(cpu),
        }
    }
    /// Picks one allowed CPU for a thread that may not run on all CPUs (bounded by `MAX_CPUS`):
    /// prefers an allowed sleeping CPU (`last` first), else the allowed CPU with the shortest line (`last` on tie).
    fn pick_cpu_for(&self, allowed: CpuSet, last: CpuId) -> CpuId {
        let sleeping = self.asleep & allowed.0;
        if sleeping != 0 {
            return if sleeping & bit(last) != 0 {
                last
            } else {
                CpuId(sleeping.trailing_zeros())
            };
        }
        let mut best_cpu = CpuId(allowed.0.trailing_zeros());
        let mut best_len = usize::MAX;
        for cpu in allowed.each() {
            let len = self.pinned(cpu).len;
            if len < best_len || (len == best_len && cpu == last) {
                best_len = len;
                best_cpu = cpu;
            }
        }
        best_cpu
    }
    /// Decides whom to wake, interrupt, or slice after placing a thread in `queue_of`.
    /// Maintains the invariant: for every waiting thread, an eligible CPU is coming or has `sliced` set.
    fn notify_for(&mut self, queue_of: QueueOf, best: CpuId, me: Option<CpuId>) -> PutAction {
        let eligible = match queue_of {
            QueueOf::Common => self.all,
            QueueOf::Cpu(cpu) => bit(cpu),
        };
        let sleeping = self.asleep & eligible;
        if sleeping != 0 && !wrong!(ALonelyCpuSleepsOn) {
            let cpu = if sleeping & bit(best) != 0 {
                best
            } else {
                CpuId(sleeping.trailing_zeros())
            };
            self.awake(cpu);
            return PutAction::Wake(cpu);
        }
        if wrong!(WakesABusyCpu) {
            return PutAction::Wake(best);
        }
        if wrong!(EachArrivalInterrupts) {
            let others = eligible & !me.map_or(0, bit);
            let target = if others != 0 {
                CpuId(others.trailing_zeros())
            } else {
                CpuId(eligible.trailing_zeros())
            };
            return PutAction::Wake(target);
        }
        // If any eligible CPU is already coming or sliced, no extra interrupt is needed.
        let coming = if wrong!(AnyCpuComingWillDo) {
            self.coming
        } else {
            self.coming & eligible
        };
        if (coming | (self.sliced.0 & eligible)) != 0 {
            return PutAction::Nothing;
        }
        if wrong!(WakesACpuThatRuns) {
            return PutAction::Wake(best);
        }
        if wrong!(ASliceNeverEnds) {
            return PutAction::Nothing;
        }
        // No eligible CPU sleeps, comes, or has a slice yet.
        if let Some(me) = me
            && eligible & bit(me) != 0
        {
            self.sliced.0 |= bit(me);
            return PutAction::ArmOwnSlice;
        }
        let target = if eligible & bit(best) != 0 {
            best
        } else {
            CpuId(eligible.trailing_zeros())
        };
        self.sliced.0 |= bit(target);
        PutAction::Wake(target)
    }
    /// Model entry point for [`put_from`](Self::put_from) without a calling CPU.
    ///
    /// # Safety
    /// As for [`put_from`](Self::put_from).
    #[cfg(test)]
    pub(crate) unsafe fn put(&mut self, seat: NonNull<Seat>, joins: Joins) -> Option<CpuId> {
        // SAFETY: the caller's.
        unsafe { self.put_at(seat, joins, || Ticks(0)) }
    }
    /// The same with a clock.
    ///
    /// # Safety
    /// As for [`put_from`](Self::put_from).
    #[cfg(test)]
    pub(crate) unsafe fn put_at(
        &mut self,
        seat: NonNull<Seat>,
        joins: Joins,
        clock: impl Fn() -> Ticks,
    ) -> Option<CpuId> {
        // SAFETY: the caller's.
        match unsafe { self.put_from(seat, joins, None, None, clock) } {
            PutAction::Wake(cpu) => Some(cpu),
            PutAction::ArmOwnSlice | PutAction::Owes { .. } | PutAction::Nothing => None,
        }
    }
    /// Queues `seat` and says which CPU to wake (or whether the calling CPU should arm its own slice).
    ///
    /// If the wake [may be owed](OwnWake::may_be_owed), the calling CPU may keep the thread, and its wake is put off. That's only for a thread that some sleeping CPU
    /// could run, or there is no wake to put off, and only if nobody waits here already. So it's the next to run here, and each CPU owes
    /// one wake at most.
    ///
    /// # Safety
    /// `seat` is that of a thread that no CPU is on, and nobody else is about to run it.
    unsafe fn put_from(
        &mut self,
        seat: NonNull<Seat>,
        joins: Joins,
        me: Option<CpuId>,
        own: Option<OwnWake>,
        clock: impl Fn() -> Ticks,
    ) -> PutAction {
        // SAFETY: the caller's. It stays until somebody takes it, which needs this lock.
        let this = unsafe { seat.as_ref() };
        self.lets_go(this, Leaves::ForAnother, clock);
        let was = this.state.replace(SeatState::Queued);
        check(
            was != SeatState::Queued,
            "a thread is in the run queue twice",
        );
        check(
            was != SeatState::Away,
            "a thread was queued before it was saved",
        );
        let order = match joins {
            Joins::AtTheFront | Joins::CommonFront => {
                let o = self.front_order;
                self.front_order.0 = self.front_order.0.saturating_sub(1);
                o
            }
            Joins::AtTheEnd => {
                let o = self.next_order;
                self.next_order.0 = self.next_order.0.saturating_add(1);
                o
            }
        };
        this.order.set(order);
        this.hurried.set(joins == Joins::CommonFront);
        let allowed = this.allowed.get().0 & self.all;
        let best = this.cpu.last();
        let is_new = wrong!(AFirstRunIsPutOff)
            && this.shown.get() == Shown::Nothing
            && this.saves_since.get().is_none();
        if let Some(OwnWake {
            on: cpu,
            at,
            may_be_owed: true,
            brake,
        }) = own
            && joins == Joins::AtTheEnd
            && (this.shown.get() == Shown::Twice || wrong!(OneIsEnough) || is_new)
            && (allowed & bit(cpu) != 0 || wrong!(ADebtForWhomItMayNotRun))
            && (!self.has_work_for(cpu) || wrong!(ACpuOwesTwice))
            && self.asleep & allowed != 0
            && self.knows_a_crossing(at, brake)
            && (is_new || self.may_lose(this, at, brake))
        {
            let owes = PutAction::Owes {
                until: Ticks(at.0.saturating_add(brake.0)),
            };
            this.arrives.set(Some(Arrives::ByWaiting(at)));
            if wrong!(TheOwedOneWaitsWithAllOthers) {
                this.in_queue.set(Some(QueueOf::Common));
                self.common.push_back(seat);
                return owes;
            }
            this.in_queue.set(Some(QueueOf::Cpu(cpu)));
            self.pinned_mut(cpu).push_back(seat);
            self.keep(cpu, Some(seat));
            self.owes.0 |= bit(cpu);
            return owes;
        }
        // Point 7: killed and kernel threads go to the common line regardless of mask.
        let force_common = joins == Joins::CommonFront;
        let queue_of = if force_common || allowed == self.all || wrong!(TakesWhomItMayNot) {
            QueueOf::Common
        } else {
            QueueOf::Cpu(self.pick_cpu_for(CpuSet(allowed), best))
        };
        this.in_queue.set(Some(queue_of));
        let q = self.queue_mut(queue_of);
        match joins {
            Joins::AtTheFront | Joins::CommonFront => q.push_front(seat),
            Joins::AtTheEnd => q.push_back(seat),
        }
        let action = self.notify_for(queue_of, best, me);
        if let PutAction::Wake(to) = action
            && self.coming & bit(to) != 0
        {
            this.arrives.set(own.map(|own| Arrives::ByCrossing(own.at)))
        }
        action
    }
    /// Model entry point for [`restrict_from`](Self::restrict_from) without a calling CPU.
    ///
    /// # Safety
    /// As for [`restrict_from`](Self::restrict_from).
    #[cfg(test)]
    pub(crate) unsafe fn restrict(&mut self, seat: NonNull<Seat>, to: u64) -> Option<CpuId> {
        // SAFETY: the caller's.
        match unsafe { self.restrict_from(seat, CpuSet(to), None) }?.then {
            PutAction::Wake(cpu) => Some(cpu),
            PutAction::ArmOwnSlice | PutAction::Owes { .. } | PutAction::Nothing => None,
        }
    }
    /// Model entry point for [`restrict_from`](Self::restrict_from), for a thread on `me`: whom to interrupt, and where the other one
    /// still is.
    ///
    /// # Safety
    /// As for [`restrict_from`](Self::restrict_from).
    #[cfg(test)]
    pub(crate) unsafe fn moves(
        &mut self,
        seat: NonNull<Seat>,
        to: u64,
        me: CpuId,
    ) -> (Option<CpuId>, Option<CpuId>) {
        // SAFETY: the caller's.
        let done = unsafe { self.restrict_from(seat, CpuSet(to), Some(me)) };
        let Restricted { then, still_on } = done.expect("the machine has one of these CPUs");
        match then {
            PutAction::Wake(cpu) => (Some(cpu), still_on),
            PutAction::ArmOwnSlice | PutAction::Owes { .. } | PutAction::Nothing => {
                (None, still_on)
            }
        }
    }
    /// Restricts which CPUs `seat` may run on. Returns `None` if `set` has no CPU of this machine.
    /// Moves `seat` if it waits in a disallowed line (or if an allowed CPU sleeps), or interrupts `taken_by`
    /// if it is taken/running on a disallowed CPU (points 1 & 2). Whoever [visits](Self::visits) a CPU stays in its line.
    ///
    /// # Safety
    /// `seat` is that of a thread, which stays until this returns.
    unsafe fn restrict_from(
        &mut self,
        seat: NonNull<Seat>,
        set: CpuSet,
        me: Option<CpuId>,
    ) -> Option<Restricted> {
        let allowed = set.0 & self.all;
        if allowed == 0 {
            return None;
        }
        // SAFETY: the caller's.
        let this = unsafe { seat.as_ref() };
        if this.usually.get().is_some() && !wrong!(AVisitorGoesElsewhere) {
            // It isn't on the way to its program. So whoever does this has nothing to wait for.
            this.usually.set(Some(CpuSet(allowed)));
            return Some(Restricted::NOTHING);
        }
        this.allowed.set(CpuSet(allowed));
        if let Some(old) = this.in_queue.get() {
            let must_move = match old {
                QueueOf::Common => !this.hurried.get() && allowed != self.all,
                QueueOf::Cpu(c) => allowed == self.all || allowed & bit(c) == 0,
            };
            let sleeper_waits = self.asleep & allowed != 0;
            if !must_move && !sleeper_waits {
                return Some(Restricted::NOTHING);
            }
            if wrong!(RestrictStaysInOldLine) {
                return Some(Restricted::NOTHING);
            }
            self.lift(old, seat);
            if wrong!(AMoveForgetsTheWait) {
                this.arrives.set(None)
            }
            let best = this.cpu.last();
            let new_q = if allowed == self.all || wrong!(TakesWhomItMayNot) {
                QueueOf::Common
            } else {
                QueueOf::Cpu(self.pick_cpu_for(CpuSet(allowed), best))
            };
            // A thread that changes lines gets a new order (keeping promptness if it was prompt).
            let order = if this.order.get().0 <= 0 {
                let o = self.front_order;
                self.front_order.0 = self.front_order.0.saturating_sub(1);
                o
            } else {
                let o = self.next_order;
                self.next_order.0 = self.next_order.0.saturating_add(1);
                o
            };
            this.order.set(order);
            this.in_queue.set(Some(new_q));
            let q = self.queue_mut(new_q);
            if order.0 <= 0 {
                q.push_front(seat);
            } else {
                q.push_back(seat);
            }
            let then = self.notify_for(new_q, best, me);
            return Some(Restricted {
                then,
                still_on: None,
            });
        }
        // Not in any queue. Ask who TOOK it under CpuL, never `seat.cpu` (point 1).
        let on = if wrong!(RestrictAsksSeatCpu) {
            Some(this.cpu.last())
        } else {
            this.worked.on()
        };
        if let Some(on) = on
            && allowed & bit(on) == 0
            && me != Some(on)
            && !wrong!(TakesWhomItMayNot)
        {
            return Some(Restricted {
                then: PutAction::Wake(on),
                still_on: Some(on),
            });
        }
        Some(Restricted::NOTHING)
    }
    /// The thread in `seat` has just kept `of` from the CPU `on`, and leaves its own CPU until that one has put `of` down. It waits in the
    /// line of `on`, at the front, and no other CPU may take it. A CPU has one thread at a time. So once `on` has this one, `of` is off it,
    /// whatever it did meanwhile: slept, ended, or was moved again.
    ///
    /// Says no if `of` isn't there any more, or may be there again. Then nobody waits, or it could be for a stranger's whole slice.
    ///
    /// It needs no interrupt of its own. `of` may not stay on `on`, so that has had one, or gets it from whoever is about to send it.
    ///
    /// # Safety
    /// As for [`put_from`](Self::put_from), and the thread of `of` stays until this returns.
    pub(crate) unsafe fn visits(
        &mut self,
        seat: NonNull<Seat>,
        of: &Seat,
        on: CpuId,
        clock: impl Fn() -> Ticks,
    ) -> bool {
        let is_there = of.worked.on() == Some(on) && !self.may_run_on(of, on);
        let comes = is_there || wrong!(AVisitorDoesntLookAgain);
        if !comes || wrong!(NobodyWaitsForTheMove) {
            return false;
        }
        // SAFETY: the caller's. It stays until somebody takes it, which needs this lock.
        let this = unsafe { seat.as_ref() };
        // It gives its CPU up to wait for `of`. getrusage(2) counts that as a switch that a thread asks for.
        let leaves = if wrong!(AVisitIsNoWait) {
            Leaves::ForAnother
        } else {
            Leaves::ToSleep
        };
        self.lets_go(this, leaves, clock);
        check(
            this.state.replace(SeatState::Queued) == SeatState::between(),
            "a thread goes on a visit before it was saved",
        );
        let alone = CpuSet::only(on);
        let its = this.allowed.get();
        this.usually.set(Some(its));
        if !wrong!(AnyCpuTakesAVisitor) {
            this.allowed.set(alone);
        }
        let order = self.front_order;
        self.front_order.0 = self.front_order.0.saturating_sub(1);
        this.order.set(order);
        this.in_queue.set(Some(QueueOf::Cpu(on)));
        if wrong!(AVisitorJoinsAtTheEnd) {
            this.order.set(self.next_order);
            self.next_order.0 = self.next_order.0.saturating_add(1);
            self.pinned_mut(on).push_back(seat)
        } else {
            self.pinned_mut(on).push_front(seat)
        }
        true
    }
    /// Where it may run, for whoever asks. It may be on a visit elsewhere.
    pub(crate) fn allowed(&self, seat: &Seat) -> CpuSet {
        let visit = seat.usually.get().filter(|_| !wrong!(AVisitShows));
        CpuSet(visit.unwrap_or(seat.allowed.get()).0 & self.all)
    }
    /// This CPU has just taken a thread. Does it need an alarm for the end of a slice, because somebody waits who may run here?
    pub(crate) fn needs_alarm(&self, cpu: CpuId) -> bool {
        self.sliced.has(cpu)
    }
    /// The thread of this CPU has been interrupted or its slice ended. Does it leave, because another one waits
    /// for this CPU or because it may no longer be here? Clears `sliced` in this same hold if it stays (point 4).
    ///
    /// The one that the CPU owes a wake doesn't wait for this CPU. So the thread stays, and the CPU pays.
    ///
    /// An arrival ends no turn before the thread has [got on](Turn): then it `HasToWait`. A thread that is killed, or one of the kernel's
    /// own, doesn't wait for that.
    pub(crate) fn goes(&mut self, cpu: CpuId, seat: &Seat, arrival: Arrival) -> Goes {
        let must_leave = !self.may_run_on(seat, cpu) && !wrong!(TakesWhomItMayNot);
        let waits = if wrong!(APaidDebtTakesTheCpu) {
            self.has_work_for(cpu)
        } else {
            self.others_wait_for(cpu)
        };
        let is_prompt = self.a_prompt_one_is_first(cpu) && !wrong!(APromptOneWaitsToo);
        if must_leave || waits && (arrival == Arrival::MayEndIt || is_prompt) {
            return Goes::Leaves;
        }
        if waits {
            // This CPU counts as `sliced` already, since somebody waits. So whoever comes now needs no other one.
            return Goes::StaysForNow(if wrong!(WhoeverWaitsPutsTheDebtOff) {
                PutAction::Nothing
            } else {
                self.pay(cpu)
            });
        }
        if !wrong!(SlicedClearedOutsideLock) {
            self.sliced.0 &= !bit(cpu);
        }
        Goes::Stays(self.pay(cpu))
    }
    /// Model entry point for [`goes`](Self::goes): how it pays, or `None` if it leaves.
    #[cfg(test)]
    pub(crate) fn leaves(&mut self, cpu: CpuId, seat: &Seat) -> Option<PutAction> {
        match self.goes(cpu, seat, Arrival::MayEndIt) {
            Goes::Leaves => None,
            Goes::Stays(pays) | Goes::StaysForNow(pays) => Some(pays),
        }
    }
    /// Model entry point for [`put_from`](Self::put_from), for a wake by a program's call on this CPU.
    ///
    /// # Safety
    /// As for [`put_from`](Self::put_from).
    #[cfg(test)]
    pub(crate) unsafe fn put_by_call(&mut self, seat: NonNull<Seat>, cpu: CpuId) -> PutAction {
        let own = OwnWake {
            on: cpu,
            at: Ticks(0),
            may_be_owed: true,
            brake: Ticks(0),
        };
        // SAFETY: the caller's.
        unsafe { self.put_from(seat, Joins::AtTheEnd, Some(cpu), Some(own), || Ticks(0)) }
    }
    /// A CPU has slept, and has the thread that it was woken for. It took so long.
    ///
    /// What is kept is the middle one of the last ones, more or less: it goes up or down by an eighth, and how far away this one is doesn't
    /// count. So one that the host held up says no more than any other.
    fn has_crossed(&mut self, took: Ticks, now: Ticks) {
        self.crossed_at = now;
        self.crossing = Some(match self.crossing {
            None => took,
            Some(old) => {
                let step = old.0 / 8 + 1;
                match took.cmp(&old) {
                    Ordering::Less => Ticks(old.0.saturating_sub(step).max(took.0)),
                    Ordering::Equal => old,
                    Ordering::Greater => Ticks(old.0.saturating_add(step).min(took.0)),
                }
            }
        })
    }
    /// Has a CPU crossed lately? If not, this wake does, and says how long that takes.
    fn knows_a_crossing(&self, now: Ticks, brake: Ticks) -> bool {
        let fresh = brake.0.saturating_mul(A_CROSSING_IS_FRESH_FOR);
        now.0.saturating_sub(self.crossed_at.0) <= fresh || wrong!(ACrossingIsNeverMeasuredAgain)
    }
    fn may_lose(&mut self, seat: &Seat, now: Ticks, brake: Ticks) -> bool {
        let may = seat.can_lose(now, brake);
        self.has_lost_too_much = !may;
        may
    }
    /// A CPU has this thread now, which a call had woken. So this is where its wait ends, whether its wake was paid or not, and by whom.
    ///
    /// What it has lost is all that it has waited longer than another CPU would have needed. That can be more than a brake: the CPU that
    /// slept may be taken by the time the brake rings, or the host holds up the one that owes.
    fn has_come(&mut self, seat: &Seat, how: Arrives, now: Ticks) {
        let since = |then: Ticks| now.0.saturating_sub(then.0);
        match how {
            Arrives::ByCrossing(then) => self.has_crossed(Ticks(since(then)), now),
            Arrives::ByWaiting(then) => {
                let usual = self.crossing.unwrap_or(Ticks(0));
                let lost = Ticks(since(then).saturating_sub(usual.0));
                #[cfg(carrick_planted)]
                let lost = if wrong!(ALossHasALimit) {
                    lost.min(Ticks(BRAKE_OF_A_MISTAKE))
                } else {
                    lost
                };
                seat.has_lost(lost);
                if wrong!(AWaitIsACrossing) {
                    self.has_crossed(Ticks(since(then)), now)
                }
            }
        }
    }
    /// A thread sleeps so long after it has woken another one. Is that sooner than another CPU would have had that one?
    fn is_soon(&self, took: Ticks) -> bool {
        self.crossing.is_some_and(|crossing| took <= crossing) || wrong!(EachSleepIsSoon)
    }
    /// The thread leaves its CPU: to sleep, to end, or for another one. So [`restrict_from`](Self::restrict_from) knows that no CPU runs
    /// it, and its process hears how long it had one. Whoever is woken had none, and that is fine too.
    ///
    /// The clock is read in here: `worked.rs`.
    pub(crate) fn lets_go(&mut self, seat: &Seat, leaves: Leaves, clock: impl Fn() -> Ticks) {
        if let Some(on) = seat.worked.on() {
            *self.runs(on) = None
        }
        seat.worked.ends(leaves, clock)
    }
    /// `cpu` has the thread from now on. It may have looked at the clock before it had this lock.
    pub(crate) fn has_a_cpu(&mut self, seat: &Seat, cpu: CpuId, now: Ticks) {
        *self.runs(cpu) = Some(seat.into());
        seat.worked.begins(cpu, now)
    }
    /// `cpu` has let the thread go to sleep, and that didn't come to it.
    pub(crate) fn goes_on(&mut self, seat: &Seat, cpu: CpuId, now: Ticks) {
        seat.worked.didnt_sleep();
        self.has_a_cpu(seat, cpu, now)
    }
    fn runs(&mut self, cpu: CpuId) -> &mut Option<NonNull<Seat>> {
        must(
            self.each.runs.get_mut(cpu.0 as usize),
            "there is no such CPU",
        )
    }
    /// What a process has used until now. It looks only at the CPUs that run a thread of it, so at one for most.
    pub(crate) fn usage(&self, account: &Account, clock: impl Fn() -> Ticks) -> Usage {
        if wrong!(EachCpuIsAsked) {
            for _ in self.each.runs.iter() {
                let _: Ticks = clock();
            }
        }
        let runs = account.on().each().map(|cpu| {
            let seat = self.each.runs.get(cpu.0 as usize).copied().flatten();
            let seat = must(seat, "a CPU runs a thread and doesn't know it");
            // SAFETY: a thread keeps its seat until it has left its last CPU, and that takes this lock.
            unsafe { &seat.as_ref().worked }
        });
        account.usage(runs, clock)
    }
    /// What it has used in the end. Whatever its last thread still does counts for nobody.
    pub(crate) fn closes(&self, account: &Account, clock: impl Fn() -> Ticks) -> Usage {
        let last = self.usage(account, clock);
        account.closes(last);
        last
    }
    pub(crate) fn may_run_on(&self, seat: &Seat, cpu: CpuId) -> bool {
        (seat.allowed.get().0 & self.all) & bit(cpu) != 0
    }
    /// Takes the earliest thread that `cpu` may run (comparing `common.first` and `pinned(cpu).first` in O(1)).
    /// If both are empty, looks once at each other CPU's line (bounded by `MAX_CPUS`): at its front, and at the one that is
    /// [`kept`](OfEachCpu::kept) there.
    /// Says who took it and updates `sliced` in this same hold (points 1 & 4), and pays what this CPU still owes somebody else.
    fn take_and_pay(&mut self, cpu: CpuId, now: Ticks) -> Taken {
        let common_first = self.common.first;
        let pinned_first = self.pinned(cpu).first;
        let from = match (common_first, pinned_first) {
            (Some(c), Some(p)) => {
                // SAFETY: both `c` and `p` are in our queues.
                let (co, po) = unsafe { (c.as_ref().order.get(), p.as_ref().order.get()) };
                if co <= po {
                    Some((QueueOf::Common, c))
                } else {
                    Some((QueueOf::Cpu(cpu), p))
                }
            }
            (Some(c), None) => Some((QueueOf::Common, c)),
            (None, Some(p)) => Some((QueueOf::Cpu(cpu), p)),
            // Subset rule 2.
            (None, None) if wrong!(SleepsWithoutLookingAtOthers) => None,
            (None, None) => self.anothers_for(cpu),
        };
        let Some((from, seat)) = from else {
            self.sliced.0 &= !bit(cpu);
            return Taken {
                seat: None,
                pays: PutAction::Nothing,
                arrives: None,
            };
        };
        self.lift(from, seat);
        let comes = self.coming & bit(cpu) != 0;
        if wrong!(OneArrivalIsAll) {
            self.coming = 0
        }
        if !wrong!(StaysOnItsWay) {
            self.coming &= !bit(cpu)
        }
        // SAFETY: it was in the queue.
        let this = unsafe { seat.as_ref() };
        this.in_queue.set(None);
        this.hurried.set(false);
        this.state.set(SeatState::between());
        // Its visit is over, also if another CPU has it because it was killed.
        if let Some(usually) = this.usually.take()
            && !wrong!(AVisitorStays)
        {
            this.allowed.set(usually)
        }
        self.has_a_cpu(this, cpu, now);
        let pays = if wrong!(ADebtStaysBehindAnother) {
            PutAction::Nothing
        } else {
            self.pay(cpu)
        };
        // Point 4: decide `sliced` where the thread is taken, in this same hold.
        let more_wait = self.has_work_for(cpu);
        let never_ends = wrong!(ASliceNeverEnds);
        let for_nobody = wrong!(AnAlarmForNobody);
        if !never_ends && (for_nobody || more_wait) {
            self.sliced.0 |= bit(cpu);
        } else {
            self.sliced.0 &= !bit(cpu);
        }
        let arrives = this.arrives.take();
        if wrong!(AWaitIsNeverOver) {
            this.arrives.set(arrives)
        }
        Taken {
            seat: Some(seat),
            pays,
            arrives: arrives.filter(|how| comes || matches!(how, Arrives::ByWaiting(_))),
        }
    }
    /// One that waits in another CPU's line, and may run here.
    fn anothers_for(&self, cpu: CpuId) -> Option<(QueueOf, NonNull<Seat>)> {
        // SAFETY: it is in the queue.
        let may = |seat: &NonNull<Seat>| self.may_run_on(unsafe { seat.as_ref() }, cpu);
        let others = each(self.all).filter(|other| *other != cpu);
        others
            .map(|other| (other, self.pinned(other).first.filter(may)))
            .find_map(|(other, front)| {
                let seat = front.or_else(|| self.kept(other).filter(may))?;
                Some((QueueOf::Cpu(other), seat))
            })
    }
    /// Another CPU has a thread in its line that may run here, and doesn't owe it a wake. That one was woken just as this CPU ran out of work.
    fn one_was_kept_for(&self, cpu: CpuId) -> bool {
        let others = each(self.all & !self.owes.0).filter(|other| *other != cpu);
        // SAFETY: it is in the queue.
        others
            .filter_map(|other| self.kept(other))
            .any(|seat| self.may_run_on(unsafe { seat.as_ref() }, cpu))
    }
    /// Model entry point for [`take_and_pay`](Self::take_and_pay): the thread, and whom to wake.
    #[cfg(test)]
    pub(crate) fn takes(&mut self, cpu: CpuId) -> (Option<NonNull<Seat>>, Option<CpuId>) {
        let Taken { seat, pays, .. } = self.take_and_pay(cpu, Ticks(0));
        match pays {
            PutAction::Wake(other) => (seat, Some(other)),
            PutAction::ArmOwnSlice | PutAction::Owes { .. } | PutAction::Nothing => (seat, None),
        }
    }
    #[cfg(test)]
    pub(crate) fn owes_a_wake(&self, cpu: CpuId) -> bool {
        self.owes.has(cpu)
    }
    /// The same, where nobody owes anything.
    #[cfg(test)]
    pub(crate) fn take(&mut self, cpu: CpuId, now: Ticks) -> Option<NonNull<Seat>> {
        let Taken { seat, pays, .. } = self.take_and_pay(cpu, now);
        assert_eq!(pays, PutAction::Nothing, "nobody owes anything here");
        seat
    }
    /// At the end of a slice, if work still waits, interrupts one other busy CPU without a slice,
    /// or wakes a sleeping CPU that may run the front of `pinned(cpu)` (subset rule 3).
    fn share_work_from(&mut self, cpu: CpuId) -> Option<CpuId> {
        // Subset rule 3: if our pinned front may run on a sleeping CPU, move it there and wake that sleeper.
        if let Some(front) = self.pinned(cpu).first {
            // SAFETY: `front` is in `pinned(cpu)`.
            let allowed = unsafe { front.as_ref() }.allowed.get().0 & self.all;
            let sleeping = self.asleep & allowed;
            if sleeping != 0 {
                let target = CpuId(sleeping.trailing_zeros());
                self.lift(QueueOf::Cpu(cpu), front);
                // SAFETY: `front` was just there.
                unsafe { front.as_ref() }
                    .in_queue
                    .set(Some(QueueOf::Cpu(target)));
                self.pinned_mut(target).push_front(front);
                self.awake(target);
                return Some(target);
            }
        }
        if !self.has_work_for(cpu) || wrong!(OnlyOneCpuTakesTurns) {
            return None;
        }
        let busy_unsliced = (self.all & !self.asleep & !self.coming & !self.sliced.0) & !bit(cpu);
        let other = each(busy_unsliced).find(|&other| self.has_work_for(other))?;
        self.sliced.0 |= bit(other);
        Some(other)
    }
    /// It is the next to run, if it's here at all. Moves it to the front of the common line (point 7).
    /// Says whether a CPU has to look here for it that has a thread, and which sleeping one to wake. A CPU that owed it a wake pays that
    /// now, even if another one comes: that one comes for somebody else.
    ///
    /// # Safety
    /// `seat` is that of a thread, which stays until this returns.
    pub(crate) unsafe fn hurry(&mut self, seat: NonNull<Seat>) -> (bool, Option<CpuId>) {
        // SAFETY: the caller's. Its CPU may change the rest of it just now, and these are the queue's.
        let this = unsafe { seat.as_ref() };
        let Some(which) = this.in_queue.get() else {
            return (false, None);
        };
        if wrong!(AKillForgetsTheWait) {
            this.arrives.set(None)
        }
        let owed = matches!(which, QueueOf::Cpu(cpu) if self.owes.has(cpu) && self.kept(cpu) == Some(seat));
        if wrong!(HurryTakesFirstForNotQueued)
            && self.common.first != Some(seat)
            && this.before.get().is_none()
        {
            return (false, None);
        }
        if !(which == QueueOf::Common && self.common.first == Some(seat)) {
            self.lift(which, seat);
            let order = self.front_order;
            self.front_order.0 = self.front_order.0.saturating_sub(1);
            this.order.set(order);
            this.in_queue.set(Some(QueueOf::Common));
            self.common.push_front(seat);
        }
        this.hurried.set(true);
        let wakes = (owed && self.asleep != 0 && !wrong!(AKillLeavesTheDebt))
            .then(|| CpuSet(self.asleep).one_like(this.cpu.last()));
        if let Some(cpu) = wakes {
            self.awake(cpu)
        }
        (self.nobody_comes(), wakes)
    }
    /// Then each CPU may have a program that never calls, and the first thread here would wait for that.
    fn nobody_comes(&self) -> bool {
        self.coming == 0 || wrong!(EachWakerGivesWay)
    }
    /// `more` is how many objects have enrolled on this CPU since it last slept, less those that it has granted or
    /// taken back. `has_a_waiter` says whether anybody waits for a time on that CPU's clock. If so, it has set its alarm.
    ///
    /// Another CPU may take back what waits there, and doesn't tell the sleeper. So the last one that goes to sleep asks every
    /// clock. Once all sleep, none of them changes any more: each CPU needs this lock before it goes on.
    ///
    /// Bare: a count of objects that wait. One CPU alone may be below 0.
    pub(crate) fn sleep(
        &mut self,
        cpu: CpuId,
        wakes: Wakes,
        more: isize,
        has_a_waiter: impl Fn(CpuId) -> bool,
        question: Question,
    ) -> Rest {
        let was_kept = self.one_was_kept_for(cpu) && !wrong!(AKeptOneIsOverlooked);
        let one_waits = self.has_work_for(cpu) || was_kept;
        if one_waits && !wrong!(SleepsBesideAThread) {
            return Rest::No;
        }
        self.asleep |= bit(cpu);
        self.coming &= !bit(cpu);
        self.sliced.0 &= !bit(cpu);
        if wakes == Wakes::ByItself {
            self.expecting |= bit(cpu);
        }
        self.waiting += more;
        match self.life {
            Life::Goes if self.asleep == self.all => {
                // Point 3: a lost bound thread must never look like an idle machine.
                check(!self.has_any_work(), "a thread waits while all CPUs sleep");
            }
            Life::Goes | Life::Quiet => return Rest::Sleep,
            Life::Over => return Rest::Halt,
        }
        let is_asked = |its: &CpuId| *its == cpu || !wrong!(OnlyItsOwnClockCounts);
        // Whoever has asked sleeps too by now, and the CPU that it has asked may be this one. That CPU has been woken, and brings memory.
        let one_will_answer = question == Question::IsOut && !wrong!(TheLastOneForgetsTheQuestion);
        if self.expecting != 0
            || one_will_answer
            || each(self.all).filter(is_asked).any(has_a_waiter)
        {
            return if cfg!(debug_assertions) {
                Rest::Last(self.waiting)
            } else {
                Rest::Sleep
            };
        }
        self.life = Life::Quiet;
        Rest::ForEver(self.waiting)
    }
    /// Every other CPU sleeps, and no thread waits for one.
    fn has_only(&self, cpu: CpuId) -> bool {
        let another_runs = self.asleep | bit(cpu) != self.all && !wrong!(CountsBesideAnother);
        let one_waits = self.has_any_work() && !wrong!(CountsBeforeAnother);
        !another_runs && !one_waits
    }
    pub(crate) fn awake(&mut self, cpu: CpuId) {
        self.asleep &= !bit(cpu);
        self.expecting &= !bit(cpu);
        self.coming |= bit(cpu);
    }
}

/// The CPU that looks at everything while all are idle, plus 1. None of the others leaves meanwhile.
///
/// It's set in the hold of the run queue's lock in which the last CPU goes to sleep. A CPU that wakes has only
/// had an interrupt, and that sets a bit in its own [`CpuHead::pending`]. So nothing has changed that the check
/// looks at: the threads' words, the gates with their queues and nodes, what the personalities keep, and the
/// CPUs' counts of waiting objects. All of that is changed by a CPU that runs kernel code, and each such change
/// takes a spinlock, whichever that is (or calls [`Platform::fast_path_check`] on lock-free `RwMutex` fast paths). So both
/// are where a checked build notices a CPU that went on.
///
/// It also knows who has the kernel's lock: [`Event::WaitsForLock`]. There is one word for that, so it says nothing of an object's lock.
pub(crate) struct Checker {
    looks: AtomicU32,
    has_lock: AtomicU64,
}
/// So many bits of [`Checker::has_lock`] are for the CPU, and the others for how many notes it had made.
const CPU_BITS: u32 = 16;
impl Checker {
    /// This CPU has the kernel's lock now, and carries out something for a thread. What it does for itself, between two threads,
    /// belongs to nobody.
    fn takes_it<A: Arch>(&self, desk: &Desk<A>) {
        if desk.cpu.thread.get() != 0 {
            let cpu = u64::from(desk.cpu.id().0) + 1;
            let notes = noted::<Real<A>>() << CPU_BITS;
            self.has_lock.store(notes | cpu, Relaxed)
        }
    }
    fn lets_go_of_it(&self) {
        if !wrong!(TheLastOneStillHasTheLock) {
            self.has_lock.store(0, Relaxed)
        }
    }
    /// This CPU waits for the lock. Has it noted who has it?
    fn notes_who_has_it<A: Arch>(&self, desk: &Desk<A>) -> bool {
        let who = self.has_lock.load(Relaxed);
        let cpu = who & ((1 << CPU_BITS) - 1);
        if cpu == 0 || desk.cpu.thread.get() == 0 {
            return false;
        }
        trace::<Real<A>>(A::now(), Event::WaitsForLock, cpu - 1, who >> CPU_BITS);
        true
    }
    fn begin(&self, cpu: CpuId) {
        self.looks.store(cpu.0 + 1, Relaxed)
    }
    /// Whoever goes on from here comes after all that the check has looked at.
    fn end(&self) {
        self.looks.store(0, Release)
    }
    fn at_work(&self) -> bool {
        self.looks.load(Acquire) != 0
    }
    /// For a CPU that is about to take a spinlock.
    fn lets_go_on<A: Arch>(&self, desk: &Desk<A>) {
        let by = self.looks.load(Relaxed);
        check(
            by == 0 || by == desk.cpu.id().0 + 1 || desk.asks.get(),
            "IDLE: a CPU goes on while another one looks at everything",
        )
    }
}

/// Why a thread left its CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SwitchReason {
    /// Gave way itself (`sched_yield` or a long-loop breath).
    GaveWay,
    /// Went to sleep or ended.
    Slept,
    /// Its 3 ms time slice ended.
    SliceEnded,
    /// Had to leave this CPU because its affinity mask no longer allowed it, or to wait until another thread has left one for that.
    LeftCpu,
    /// Preempted at trap exit by a non-slice interrupt (e.g. a host reply or prompt thread).
    Preempted,
}
impl SwitchReason {
    fn count(self) -> Option<Count> {
        match self {
            SwitchReason::GaveWay => Some(Count::GaveWay),
            SwitchReason::Slept => Some(Count::Slept),
            SwitchReason::SliceEnded => Some(Count::SliceEnd),
            SwitchReason::LeftCpu => Some(Count::LeftCpu),
            SwitchReason::Preempted => Some(Count::Preempted),
        }
    }
}

/// How a thread has left its CPU.
enum Left {
    /// It goes to sleep. What it has left on its stack is still to be called, and only once.
    Sleeps {
        park: unsafe fn(*mut ()) -> bool,
        what: *mut (),
    },
    /// It could go on, but others are ready too, its slice ended, or this CPU is no longer allowed.
    GivesWay(SwitchReason),
    /// The same, for a test. It goes behind everybody even if it's [prompt](Thread::is_prompt).
    #[cfg(carrick_planted)]
    StepsBack,
    /// It waits until `of` has left the CPU `on`, if it's still there: [`RunQueue::visits`].
    Visits { of: NonNull<Seat>, on: CpuId },
    /// For good.
    Gone,
}
impl Left {
    fn sleeps<F: FnOnce() -> bool>(park: &mut ManuallyDrop<F>) -> Left {
        unsafe fn call<F: FnOnce() -> bool>(park: *mut ()) -> bool {
            // First off the thread's stack, which may be gone before it returns.
            // SAFETY: the caller's: it is the `park` below, and this is its only call.
            let park = unsafe { ManuallyDrop::take(&mut *park.cast::<ManuallyDrop<F>>()) };
            park()
        }
        Left::Sleeps {
            park: call::<F>,
            what: (&raw mut *park).cast(),
        }
    }
}

/// For a mistake that only more than one CPU may show: there, the running thread is queued and taken out again so many times.
#[cfg(carrick_planted)]
pub(crate) fn turns_for_nothing<A: Arch>(at: &mut At<'_, Top>, turns: u32) {
    let desk = Desk::<A>::here();
    let cpus = desk.queue.with(at, |queue, _| queue.all.count_ones());
    if cpus > 1 {
        (0..turns).for_each(|_| <Real<A> as Platform>::others_run(at))
    }
}
/// Where a thread is that may have to give way.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Where {
    /// About to go to its program. If that hasn't got on in this turn, an arrival has to wait: [`Turn`].
    AtTheDoor,
    /// In a call, which gets on with each piece, or gives up its turn by itself.
    InTheKernel,
}
/// If others wait for a CPU, the running thread goes behind them. It's on its way back to its program, or has nothing
/// that others wait for (see [`Cx::give_way`](crate::Cx::give_way)). So whoever waits for something in the kernel
/// never waits for a program too.
///
/// There is one queue for all CPUs. So whoever this CPU has just made ready is in it, and if a CPU sleeps, that
/// one has been woken for it. Then both look there, and each finds a thread.
pub(crate) fn give_way<A: Arch>(at: &mut At<'_, ChangeL>, place: Where) {
    let desk = Desk::<A>::here();
    let seat = must(desk.seat.get(), "nobody runs here");
    let me = desk.cpu.id();
    let (reason, wake, pays, waits) = desk.queue.with(at, |queue, _| {
        // SAFETY: `seat` is the running thread's seat.
        let this = unsafe { seat.as_ref() };
        let disallowed = queue.allowed(this).0 & bit(me) == 0;
        #[cfg(carrick_planted)]
        if !disallowed && desk.cpu.only_gives_itself_up() {
            desk.cpu.slice_ended.set(false);
            queue.sliced.0 &= !bit(me);
            return (None, None, queue.pay(me), false);
        }
        let slice = if desk.cpu.slice_ended.get() {
            Slice::IsOver
        } else {
            Slice::GoesOn
        };
        let arrival = desk.cpu.turn.meets(place, slice);
        let (goes, waits, pays) = match queue.goes(me, this, arrival) {
            Goes::Leaves => (true, false, PutAction::Nothing),
            Goes::Stays(pays) => (false, false, pays),
            Goes::StaysForNow(pays) => (false, true, pays),
        };
        let voluntary = desk.cpu.voluntary_yield.take();
        let from_slice = desk.cpu.slice_ended.take();
        let wake = if goes && from_slice {
            queue.share_work_from(me)
        } else {
            None
        };
        let reason = if !goes {
            None
        } else if disallowed {
            Some(SwitchReason::LeftCpu)
        } else if voluntary {
            Some(SwitchReason::GaveWay)
        } else if from_slice {
            Some(SwitchReason::SliceEnded)
        } else {
            Some(SwitchReason::Preempted)
        };
        (reason, wake, pays, waits)
    });
    if let Some(other) = wake {
        A::wake(other);
    }
    if waits {
        desk.cpu
            .has_one_that_waits(A::now(), desk.slice_ticks, &mut at.lend())
    }
    if reason.is_none() {
        desk.cpu.has_paid()
    }
    desk.do_put_action(pays);
    let reason = reason.or_else(|| wrong!(GivesWayToNobody).then_some(SwitchReason::GaveWay));
    let Some(reason) = reason else {
        return;
    };
    if wrong!(ProgramKeepsItsCpu) {
        return;
    }
    if wrong!(GivesWayWithoutItsRegisters) {
        // SAFETY: as below. That's the mistake.
        return unsafe { leave::<A>(seat.as_ptr(), Left::GivesWay(reason)) };
    }
    // SAFETY: it's the running thread's, which has its own token and no spinlock.
    unsafe { step_aside::<A>(seat.as_ptr(), Left::GivesWay(reason)) }
}
/// See [`Kernel::cpus`](crate::Kernel::cpus).
pub(crate) fn cpus<A: Arch>(at: &mut At<'_, Top>) -> CpuSet {
    CpuSet(Desk::<A>::here().queue.with(at, |queue, _| queue.all))
}
/// A new thread may run where its maker may.
pub(crate) fn inherits<A: Arch>(child: &Seat, maker: &Seat, at: &mut At<'_, Drain>) {
    Desk::<A>::here()
        .queue
        .with(at, |queue, _| child.allowed.set(queue.allowed(maker)))
}
/// See [`Thread::allowed`](crate::Thread::allowed).
pub(crate) fn allowed<A: Arch>(seat: &Seat, at: &mut At<'_, MembersL>) -> CpuSet {
    Desk::<A>::here()
        .queue
        .with(at, |queue, _| queue.allowed(seat))
}
/// What a process has used.
pub(crate) fn usage<A: Arch, H: Level>(account: &Account, at: &mut At<'_, H>) -> Usage {
    (Desk::<A>::here().queue).with(at, |queue, _| queue.usage(account, A::now))
}
/// See [`bells::sets`].
pub(crate) fn sets_goal<A: Arch>(
    account: &Account,
    of: WhichWork,
    ask: AskFor,
    at: &mut At<'_, TimerL>,
) {
    bells::sets(at, Desk::<A>::here(), account, of, ask)
}
impl<A: Arch> Ropes for Desk<A> {
    fn queue<H: Level, R>(&self, at: &mut At<'_, H>, f: impl FnOnce(&RunQueue) -> R) -> R {
        self.queue.with(at, |queue, _| f(queue))
    }
    fn here(&self) -> CpuId {
        self.cpu.id()
    }
    fn now(&self) -> Ticks {
        A::now()
    }
    /// A third of a slice, so 1 ms.
    fn least(&self) -> Ticks {
        Ticks(self.slice_ticks.0 / 3)
    }
    fn calls(&self, cpu: CpuId) {
        if cpu == self.cpu.id() {
            // As with an earlier time: its program's turn ends before it begins.
            A::cpu().pending.fetch_or(CpuHead::EARLIER, SeqCst);
            return;
        }
        count::<Real<A>>(Count::Wake);
        A::wake(cpu)
    }
}
/// See [`LastOut::spent`](crate::LastOut::spent).
pub(crate) fn last_usage<A: Arch>(account: &Account, at: &mut At<'_, Drain>) -> Usage {
    (Desk::<A>::here().queue).with(at, |queue, _| queue.closes(account, A::now))
}
/// See [`Thread::used`](crate::Thread::used).
pub(crate) fn usage_of<A: Arch>(seat: &Seat, at: &mut At<'_, Drain>) -> Usage {
    (Desk::<A>::here().queue).with(at, |_, _| seat.worked.usage(A::now))
}
/// What the thread that runs here has used. It has no token, so it can't take a lock.
pub(crate) fn usage_here<A: Arch>() -> Usage {
    let seat = must(Desk::<A>::here().seat.get(), "nobody runs here");
    // SAFETY: it's ours, and we run.
    unsafe { seat.as_ref() }.worked.usage(A::now)
}
/// See [`Thread::restrict`](crate::Thread::restrict).
pub(crate) fn restrict<A: Arch, H: Level>(
    seat: &Seat,
    set: CpuSet,
    at: &mut At<'_, H>,
) -> Option<Moved> {
    let desk = Desk::<A>::here();
    let me = desk.cpu.id();
    // SAFETY: `seat` stays valid until this returns.
    let Restricted { then, still_on } = desk.queue.with(at, |queue, _| unsafe {
        queue.restrict_from(NonNull::from(seat), set, Some(me))
    })?;
    desk.do_put_action(then);
    let is_mine = desk.seat.get() == Some(NonNull::from(seat));
    let is_out = is_mine && !set.has(me) && !wrong!(TakesWhomItMayNot);
    Some(Moved {
        still_on: if is_out { Some(me) } else { still_on },
    })
}
/// See [`Cx::may_run_on`](crate::Cx::may_run_on).
pub(crate) fn restrict_me<A: Arch>(set: CpuSet, at: &mut At<'_, Top>) -> bool {
    let me = must(Desk::<A>::here().seat.get(), "nobody runs here");
    // SAFETY: it's the running thread's, which stays while it runs.
    let me = unsafe { me.as_ref() };
    let moved = restrict::<A, _>(me, set, at);
    moved.map(|moved| leaves::<A>(me, moved, at)).is_some()
}
/// See [`Thread::leaves`](crate::Thread::leaves).
///
/// The caller holds nothing meanwhile that anybody could wait for: no lock, no turn and no loan, only its count on the thread. So that
/// one gets to its next look at its CPU, however long its call is, and two that move each other don't wait for one another: each has left
/// its own CPU, and nothing else is what the other one waits for.
pub(crate) fn leaves<A: Arch>(seat: &Seat, moved: Moved, at: &mut At<'_, Top>) {
    let Some(on) = moved.still_on else { return };
    let desk = Desk::<A>::here();
    let me = must(desk.seat.get(), "nobody runs here");
    if me == NonNull::from(seat) {
        return give_way::<A>(&mut at.lend(), Where::InTheKernel);
    }
    let of = NonNull::from(seat);
    // SAFETY: it's the running thread's, which has its own token and no spinlock. The caller has a count on the other one.
    unsafe { step_aside::<A>(me.as_ptr(), Left::Visits { of, on }) }
    // Not `desk`: this may be another CPU. If it's the one that we have visited, we may have to go back, and others wait for it.
    if Desk::<A>::here().cpu.id() == on {
        give_way::<A>(&mut at.lend(), Where::InTheKernel)
    }
}
/// See [`Cx::out_if_alone`](crate::Cx::out_if_alone).
///
/// A CPU goes to sleep only once its drain list is empty, and says so in a hold of the run queue's lock. It needs that lock before it does
/// anything again. So while we have it, what the others have counted stays as it is, and we see all of it. It doesn't matter which other
/// locks they took before, so this holds although objects have their own.
pub(crate) fn out_if_alone<A: Arch>(at: &mut At<'_, Top>) -> Option<Out> {
    drain_here::<Real<A>>(&mut at.lend());
    let desk = Desk::<A>::here();
    let me = desk.cpu.id();
    desk.queue.with(at, |queue, _| {
        (queue.has_only(me)).then(|| out::<Real<A>>(each(queue.all)))
    })
}
/// [`leave`], for a thread that comes back. It finds its program's registers as they were.
///
/// # Safety
/// As for [`leave`].
unsafe fn step_aside<A: Arch>(seat: *const Seat, left: Left) {
    // SAFETY: the caller's.
    let thread = unsafe { (*seat).thread::<A>().as_ref() };
    // What it still has to finish is its own, and it may come back on another CPU.
    let rest = (!wrong!(ARestStaysOnItsCpu)).then(|| {
        let list = &ThisCpu::<Real<A>>::mine().drain_list;
        list.takes_its_rest()
    });
    // The kernel itself never uses the other registers. So only a program can miss them.
    if thread.space.load(Relaxed).is_null() {
        // SAFETY: the caller's.
        unsafe { leave::<A>(seat, left) }
    } else if wrong!(ALeavingThreadGoesDeeper) {
        // SAFETY: the caller's.
        unsafe { leave_from_deeper::<A>(seat, left) }
    } else {
        // SAFETY: the caller's.
        unsafe { leave_a_program::<A>(seat, left) }
    }
    // Asked for anew: this may be another CPU.
    if let Some(rest) = rest {
        ThisCpu::<Real<A>>::mine()
            .drain_list
            .has_its_rest_again(rest)
    }
}
/// For a mistake. The thread has used more than 10 KiB of its stack when it leaves, wherever it comes from.
///
/// # Safety
/// As for [`leave`].
#[inline(never)]
unsafe fn leave_from_deeper<A: Arch>(seat: *const Seat, left: Left) {
    const DEEP: usize = 10 << 10;
    let room = black_box([0u64; 32]);
    // SAFETY: the caller's. The thread stands on this stack, so nobody takes it away.
    let stack = unsafe { (*(*seat).stack.as_ptr()).as_ref() };
    let lowest = stack.map_or(0, |stack| stack.lowest().addr().get());
    let used = lowest + KernelStack::LEN - (&raw const room).addr();
    // SAFETY: the caller's.
    unsafe {
        if used < DEEP {
            leave_from_deeper::<A>(seat, left)
        } else {
            leave_a_program::<A>(seat, left)
        }
    }
    black_box(&room);
}

/// [`leave`], and the vector state is on the thread's stack meanwhile. It's large, and a thread may leave from very deep. So
/// it's there once only, and is written where it stays: an `Option` around it cost two more copies (STACK).
///
/// # Safety
/// As for [`leave`].
#[inline(never)]
unsafe fn leave_a_program<A: Arch>(seat: *const Seat, left: Left) {
    let mut extra = A::Extra::default();
    A::save_extra(&mut extra);
    // SAFETY: the caller's.
    unsafe { leave::<A>(seat, left) }
    // SAFETY: the caller's, and the thread is back.
    let thread = unsafe { (*seat).thread::<A>().as_ref() };
    thread.got_a_cpu.store(1, Relaxed);
    if !wrong!(ExtraStaysBehind) {
        A::load_extra(&extra)
    }
}

/// Leaves the running thread's stack for this CPU's own, where [`Desk::turn`] goes on. Returns when some
/// CPU runs the thread again.
///
/// # Safety
/// `seat` is the running thread's, and valid until this CPU has left the stack. So is what `left` points
/// at.
unsafe fn leave<A: Arch>(seat: *const Seat, left: Left) {
    let desk = Desk::<A>::here();
    desk.left.set(Some(left));
    // SAFETY: `run` left this CPU's own stack there, and nobody has used it since. Nobody reads `saved`
    // before `turn` says so.
    unsafe { A::switch((*seat).saved.as_ptr(), desk.own.get()) }
    // Not `desk`: this may be another CPU.
}

/// Any CPU may run the thread from now on. Wakes one, if one has nothing to do.
///
/// # Safety
/// As for [`RunQueue::put`]. From here on the thread may end at any time, and take `seat` with it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PlaceIn {
    ByRole,
    AtEnd,
}
unsafe fn ready<A: Arch>(seat: NonNull<Seat>, at: &mut At<'_, Drain>) {
    // SAFETY: the caller's.
    unsafe { enqueue::<A>(seat, at, PlaceIn::ByRole) }
}
/// Queues a thread that gave way: goes to the end even if prompt (point 8 / N21).
///
/// # Safety
/// As for [`ready`].
unsafe fn ready_at_end<A: Arch>(seat: NonNull<Seat>, at: &mut At<'_, Drain>) {
    // SAFETY: the caller's.
    unsafe { enqueue::<A>(seat, at, PlaceIn::AtEnd) }
}
/// # Safety
/// As for [`RunQueue::put_from`].
unsafe fn enqueue<A: Arch>(seat: NonNull<Seat>, at: &mut At<'_, Drain>, place: PlaceIn) {
    let desk = Desk::<A>::here();
    let me = desk.cpu.id();
    // SAFETY: the caller's.
    let (action, looks) = desk.queue.with(at, |queue, _| unsafe {
        // While no CPU sleeps, nobody can be kept from one, and nothing is to be learned. So it doesn't even ask what time it is.
        let own = (queue.asleep != 0).then(|| desk.own_wake()).flatten();
        // In here, because whoever ends its process looks here after that. So one of the two sees the other.
        let thread = seat.as_ref().thread::<A>().as_ref();
        let joins = if place == PlaceIn::AtEnd {
            Joins::AtTheEnd
        } else if thread.is_prompt_common() {
            Joins::CommonFront
        } else if thread.is_prompt() {
            Joins::AtTheFront
        } else {
            Joins::AtTheEnd
        };
        let action = queue.put_from(seat, joins, Some(me), own, A::now);
        if mem::take(&mut queue.has_lost_too_much) {
            count::<Real<A>>(Count::LostTooMuch)
        }
        let forgotten = thread.program.is_none() && wrong!(CallerForgetsTheKernel);
        let looks = matches!(joins, Joins::AtTheFront | Joins::CommonFront)
            && !forgotten
            && queue.nobody_comes();
        (action, looks)
    });
    if looks && !wrong!(KillerForgetsWhoSlept) {
        desk.cpu.came.set(true)
    }
    desk.do_put_action(action);
}

/// The thread has just been killed. If it waits for a CPU, it's the next to get one.
pub(crate) fn hurry<A: Arch>(seat: &Seat, at: &mut At<'_, MembersL>) {
    if !wrong!(KilledWaitsItsTurn) {
        let desk = Desk::<A>::here();
        let seat = NonNull::from(seat);
        // SAFETY: we have it from the caller.
        let (looks, wakes) = desk.queue.with(at, |queue, _| unsafe { queue.hurry(seat) });
        if let Some(cpu) = wakes {
            desk.do_put_action(PutAction::Wake(cpu))
        }
        if looks && !wrong!(KillerForgetsWhoWaits) {
            desk.cpu.came.set(true)
        }
    }
}

/// A new thread will begin on this stack. If nobody ever starts it, the stack goes back with the thread.
pub(crate) fn prepare<A: Arch>(seat: &Seat, mut stack: KernelStack) {
    seat.saved.set(A::prepare_stack(&mut stack, begin::<A>, 0));
    seat.stack.set(Some(stack))
}
/// Whoever calls this queues the thread. From here on it has a count on itself, which goes once it has left its stack
/// for good.
pub(crate) fn may_run<A: Arch>(thread: Ref<Thread<Real<A>>>) {
    let thread = thread.into_raw();
    // SAFETY: the count that we have just taken over.
    let this = unsafe { thread.as_ref() };
    let seat = this.seat();
    check(
        seat.state.replace(SeatState::between()) == SeatState::Away && seat.thread.get().is_null(),
        "a thread was started twice",
    );
    if let Some(program) = &this.program {
        // SAFETY: the thread keeps both, and its seat has a count on it until it has left its last CPU.
        unsafe { seat.worked.is_for(&program.process.account, &this.share) }
    }
    seat.thread.set(thread.as_ptr().cast())
}

/// The first thing on a new stack. The thread finds itself through this CPU.
///
/// Bare: what `switch` hands to every new stack. Nobody looks at it.
extern "C" fn begin<A: Arch>(_: usize) -> ! {
    let seat = must(Desk::<A>::here().seat.get(), "nobody runs here");
    // SAFETY: the thread's count on itself keeps both, until this CPU has left the stack. The count stays in the
    // seat.
    unsafe {
        let thread = ManuallyDrop::new(Ref::from_raw(seat.as_ref().thread::<A>()));
        Thread::live(&thread);
        // `live` has returned, so there's no reference left that must stay good until its function ends.
        leave::<A>(seat.as_ptr(), Left::Gone);
    }
    stop("a thread came back that had left for good")
}

/// How long a turn is, and how long a CPU may owe a wake, on this machine's clock. Two fields, because `ASliceIsNothing` only takes the
/// slices away: a debt that is over as it begins says nothing about a slice.
#[derive(Clone, Copy)]
pub(crate) struct Lengths {
    pub(crate) slice: Ticks,
    brake: Ticks,
    pause: Ticks,
}
impl Lengths {
    pub(crate) fn of(slice: Ticks) -> Lengths {
        let brake = Ticks(slice.0 / BRAKES_IN_A_SLICE);
        let pause = Ticks(slice.0 / PAUSES_IN_A_SLICE);
        Lengths {
            slice,
            brake,
            pause,
        }
    }
}
/// There is one of each, and every CPU reads it.
pub(crate) struct OneForAll {
    /// Zeros will do.
    checker: Checker,
    /// For [`Sys::wall_at`]. The [`Kernel`](crate::Kernel) has the same, but a CPU doesn't know where that is.
    pub(crate) times: Times,
}
/// What the scheduler keeps for one CPU.
#[repr(C)]
pub(crate) struct Desk<A: Arch> {
    /// First, so that [`CpuHead::kernel`](carrick_arch::CpuHead::kernel) points at both.
    cpu: ThisCpu<Real<A>>,
    queue: &'static Locked<RunQueue, CpuL, Real<A>>,
    one: &'static OneForAll,
    /// It has woken, and takes the lock only to ask whether it may go on. Nobody else may have it during a check.
    asks: Cell<bool>,
    /// What this CPU's [`DrainList::enrolled`] was when the run queue last heard of it.
    ///
    /// Bare: a count of objects that wait. One CPU alone may be below 0.
    told: Cell<isize>,
    crash: &'static CrashRecord,
    /// Who runs here, unless this CPU is on its own stack.
    seat: Cell<Option<NonNull<Seat>>>,
    /// Where its own stack was left.
    own: Cell<SavedSp>,
    /// How the last thread left.
    left: Cell<Option<Left>>,
    /// Since this CPU took the lock. Only a checked kernel counts them.
    ///
    /// Bare: a count of steps.
    steps: Cell<u32>,
    /// The locks that this CPU has which aren't the kernel's one. Only a checked kernel counts them.
    ///
    /// Bare: a count of locks.
    objects: Cell<u32>,
    /// Length of one 3 ms time slice in counter ticks.
    slice_ticks: Ticks,
}
impl<A: Arch> Desk<A> {
    /// Bare: a count of steps.
    fn goes_on_by(&self, steps: u32) {
        self.steps.set(self.steps.get().saturating_add(steps))
    }
    /// A function of its own, so that neither this one nor `install` has both the desk and its largest part on the stack.
    #[inline(always)]
    fn new(
        ground: Ground<Real<A>>,
        queue: &'static Locked<RunQueue, CpuL, Real<A>>,
        one: &'static OneForAll,
        crash: &'static CrashRecord,
        lengths: Lengths,
    ) -> Desk<A> {
        Desk {
            cpu: ThisCpu::new(A::now(), ground, lengths),
            queue,
            one,
            asks: Cell::new(false),
            told: Cell::new(0),
            crash,
            seat: Cell::new(None),
            own: Cell::new(SavedSp(0)),
            left: Cell::new(None),
            steps: Cell::new(0),
            objects: Cell::new(0),
            slice_ticks: lengths.slice,
        }
    }
    /// # Safety
    /// As for [`ThisCpu::install`]. `place` is this CPU's in a row of desks, which has one for each CPU, the first CPU's first.
    pub(crate) unsafe fn install(
        place: *mut Desk<A>,
        ground: Ground<Real<A>>,
        queue: &'static Locked<RunQueue, CpuL, Real<A>>,
        one: &'static OneForAll,
        crash: &'static CrashRecord,
        lengths: Lengths,
    ) -> &'static Desk<A> {
        // SAFETY: the caller's.
        unsafe {
            // Written where it's made: it's too large to lie on the stack twice.
            place.write(Desk::new(ground, queue, one, crash, lengths));
            A::cpu().set_kernel(place.cast());
        }
        Self::here()
    }
    fn here() -> &'static Desk<A> {
        let desk = NonNull::new(A::cpu().kernel().cast::<Desk<A>>());
        // SAFETY: `install` put it there, and it stays.
        unsafe { must(desk, "this CPU has no record yet").as_ref() }
    }
    /// Is the wake that this CPU is about to make one of its program's own? These aren't:
    ///
    /// - a wake by a thread on its way out, which may still have much to do (it's in no call any more),
    /// - a wake by a call that has slept,
    /// - what the host, the clock or another CPU wants of this one, though a program's call may be in the middle of something here. Then
    ///   something has [come](ThisCpu::came), and the CPU looks for another thread anyway.
    ///
    /// Its CPU may put it off only if the thread has [shown](Shown) that it sleeps then.
    fn own_wake(&self) -> Option<OwnWake> {
        let leaves = !self.cpu.calls.get();
        let owes_all_the_same = leaves && wrong!(TheEndOfALoanIsPutOff);
        if leaves && !owes_all_the_same || self.cpu.came.get() {
            return None;
        }
        // SAFETY: the thread runs here, so it is there.
        let this = unsafe { self.seat.get()?.as_ref() };
        let at = A::now();
        self.cpu.has_woken.set(true);
        match self.cpu.woke.get() {
            // It counts from the first one.
            Woke::InThisCall(_) | Woke::BeforeThisCall(_) => {}
            Woke::Nobody => self.cpu.woke.set(Woke::InThisCall(at)),
            Woke::AndGoesOn => {
                this.shown.set(Shown::Nothing);
                self.cpu.woke.set(Woke::InThisCall(at))
            }
        }
        let has_shown =
            this.shown.get() == Shown::Twice || wrong!(EverybodyMayOwe) || owes_all_the_same;
        Some(OwnWake {
            on: self.cpu.id(),
            at,
            may_be_owed: has_shown && !wrong!(EachWakeCrosses),
            brake: self.cpu.brakes_after,
        })
    }
    /// The thread sleeps now, or has tried to. What does that say of the last one that it has woken?
    fn sleeps(&self, this: &Seat, queue: &RunQueue) {
        let shown = match self.cpu.woke.replace(Woke::Nobody) {
            Woke::Nobody => return,
            Woke::InThisCall(then) | Woke::BeforeThisCall(then) => {
                let took = Ticks(A::now().0.saturating_sub(then.0));
                match this.shown.get() {
                    _ if !queue.is_soon(took) => Shown::Nothing,
                    Shown::Nothing if !wrong!(OnceIsEnough) => Shown::Once,
                    Shown::Nothing | Shown::Once | Shown::Twice => Shown::Twice,
                }
            }
            Woke::AndGoesOn if wrong!(AWrongGuessIsForgiven) => return,
            Woke::AndGoesOn => Shown::Nothing,
        };
        this.shown.set(shown)
    }
    fn do_put_action(&self, action: PutAction) {
        match action {
            PutAction::Wake(cpu) if !wrong!(QueueDoesntWake) => {
                count::<Real<A>>(Count::Wake);
                trace::<Real<A>>(A::now(), Event::Wake, cpu.0.into(), WakeKind::Queued as u64);
                A::wake(cpu);
                if wrong!(EachWakeTwice) {
                    count::<Real<A>>(Count::Wake);
                    A::wake(cpu)
                }
            }
            PutAction::ArmOwnSlice => {
                // Most of the kernel's own threads sleep as soon as their command finishes: `Begin::may_take_long`.
                // A prompt wake already sets `came` so this CPU yields at the next breath/trap exit.
                let has_slices = self.seat.get().is_some_and(|seat| {
                    // SAFETY: `self.seat` is the currently running thread on this CPU.
                    unsafe { seat.as_ref().thread::<A>().as_ref().has_slices }
                });
                if has_slices && !self.cpu.came.get() {
                    self.cpu.arm_slice_if_unset(A::now(), self.slice_ticks);
                }
            }
            PutAction::Owes { until } => self.cpu.has_a_debt(until),
            PutAction::Wake(_) | PutAction::Nothing => {}
        }
    }
    /// Does anybody wait for a time on the clock of `cpu`? Every CPU has gone to sleep, or is this one.
    fn clock_has_a_waiter(cpu: CpuId, at: &At<'_, CpuL>) -> bool {
        let here = A::cpu();
        // SAFETY: the desks are in a row, one for each CPU, and never go away: `install`. That CPU has slept, so it has written its
        // own. Nobody holds a clock and takes the run queue's lock.
        unsafe {
            let first = here.kernel().cast::<Desk<A>>().sub(here.id.0 as usize);
            let clock = &raw const (*first.add(cpu.0 as usize)).cpu.timers;
            (*clock).has_a_waiter(at)
        }
    }
    /// All that this CPU does on its own stack: whatever the last thread has left behind, what it owes
    /// others, and then the next thread. If there is none, it sleeps.
    ///
    /// So nobody ever runs on the stack of a thread that has gone to sleep, or has ended, and a new thread
    /// owes nobody anything.
    pub(crate) fn turn(&self, kernel: &'static Kernel<Real<A>>, quiet: Quiet<Real<A>>) -> ! {
        // SAFETY: this stack holds no lock, and gives nobody else a token.
        #[expect(clippy::disallowed_methods, reason = "here a stack begins")]
        let mut at = unsafe { At::enter() };
        let mut again = None;
        loop {
            let seat = match self.next(&mut at.lend(), again, kernel) {
                Ok(seat) => seat,
                Err(waiting) => {
                    let mut idle = AllIdle::new(at.lend(), kernel, waiting);
                    quiet(&mut idle);
                    self.halt_all(&mut idle.at())
                }
            };
            // SAFETY: it came out of the run queue, or has just been here and doesn't sleep.
            unsafe { self.run(seat, &mut at.lend()) };
            again = match must(self.left.take(), "a thread left without a word") {
                Left::Sleeps { park, what } => {
                    // SAFETY: we're off its stack now, so whoever claims it may run it.
                    unsafe { seat.as_ref() }.state.set(SeatState::Saved);
                    // It has no CPU any more before it parks, so `restrict` treats a sleeping thread as off-CPU.
                    self.queue.with(&mut at, |queue, _| {
                        // SAFETY: `seat` is still ours until `park` returns true.
                        let this = unsafe { seat.as_ref() };
                        self.sleeps(this, queue);
                        queue.lets_go(this, Leaves::ToSleep, A::now)
                    });
                    // If that says yes, the thread may be gone.
                    // SAFETY: `switch_away` left it there, and nobody has called it.
                    let sleeps = unsafe { park(what) };
                    if sleeps {
                        if let Some(what) = SwitchReason::Slept.count() {
                            count::<Real<A>>(what);
                        }
                    } else {
                        let me = self.cpu.id();
                        let allowed = self.queue.with(&mut at, |queue, _| {
                            // SAFETY: didn't sleep, still owned by this CPU.
                            let this = unsafe { seat.as_ref() };
                            this.state.set(SeatState::between());
                            queue.goes_on(this, me, A::now());
                            queue.may_run_on(this, me)
                        });
                        if !allowed {
                            self.cpu.came.set(true);
                        }
                    }
                    (!sleeps).then_some(seat)
                }
                Left::GivesWay(reason) => {
                    if let Some(what) = reason.count() {
                        count::<Real<A>>(what);
                    }
                    // SAFETY: we're off its stack now, and nobody else runs it: it isn't in the queue.
                    unsafe {
                        // That it lost its CPU says nothing about it.
                        if self.cpu.woke.replace(Woke::Nobody) == Woke::AndGoesOn {
                            seat.as_ref().shown.set(Shown::Nothing)
                        }
                        seat.as_ref().state.set(SeatState::between());
                        ready_at_end::<A>(seat, &mut at.lend())
                    }
                    None
                }
                #[cfg(carrick_planted)]
                Left::StepsBack => {
                    // SAFETY: as above.
                    let action = unsafe {
                        seat.as_ref().state.set(SeatState::between());
                        let me = self.cpu.id();
                        self.queue.with(&mut at, |queue, _| {
                            queue.put_from(seat, Joins::AtTheEnd, Some(me), None, A::now)
                        })
                    };
                    self.do_put_action(action);
                    None
                }
                Left::Visits { of, on } => {
                    let waits = self.queue.with(&mut at, |queue, _| {
                        // SAFETY: we're off its stack now, and nobody else runs it. It has a count on the other one, and can't let go of
                        // it in this hold.
                        unsafe {
                            let this = seat.as_ref();
                            this.state.set(SeatState::between());
                            // In here, because whoever ends its process looks here after that. So one of the two sees the other.
                            let is_killed = this.thread::<A>().as_ref().is_prompt_common()
                                && !wrong!(AKilledVisitorWaits);
                            let waits = !is_killed && queue.visits(seat, of.as_ref(), on, A::now);
                            if waits && self.cpu.woke.get() == Woke::AndGoesOn {
                                this.shown.set(Shown::Nothing)
                            }
                            waits
                        }
                    });
                    if waits && let Some(what) = SwitchReason::LeftCpu.count() {
                        count::<Real<A>>(what);
                    }
                    (!waits).then_some(seat)
                }
                Left::Gone => {
                    if let Some(what) = SwitchReason::Slept.count() {
                        count::<Real<A>>(what);
                    }
                    self.queue.with(&mut at, |queue, _| {
                        // SAFETY: `seat` is still ours until `bury`.
                        queue.lets_go(unsafe { seat.as_ref() }, Leaves::ForGood, A::now)
                    });
                    // SAFETY: we're off its stack, and nobody will run it again.
                    unsafe { self.bury(seat, &mut at.lend()) };
                    None
                }
            }
        }
    }
    /// Each CPU halts for itself.
    fn halt_all(&self, at: &mut At<'_, Drain>) -> ! {
        let all = self.queue.with(at, |queue, _| {
            queue.life = Life::Over;
            queue.all
        });
        // Now the others may go on, and halt.
        self.one.checker.end();
        let others = each(all).filter(|cpu| *cpu != self.cpu.id());
        others.for_each(A::wake);
        A::halt(HaltCode::DONE)
    }
    /// Returns once there is a thread to run: `again`, or the first in the queue. If there will never be one, it
    /// says how many objects wait, and no other CPU goes on. Only one CPU ever hears that.
    ///
    /// Bare: a count of objects that wait.
    fn next(
        &self,
        at: &mut At<'_, Drain>,
        again: Option<NonNull<Seat>>,
        kernel: &'static Kernel<Real<A>>,
    ) -> Result<NonNull<Seat>, isize> {
        let id = self.cpu.id();
        if again.is_none() {
            self.cpu.has_nobody()
        }
        loop {
            // Before anything else, because a thread that has left for good may owe the host a bell: `drain_quietly`.
            let Looked { now, first } = self.cpu.catch_up(at, Where::InTheKernel);
            check(
                !self.cpu.drain_list.has_a_rest(),
                "REST: something ends in parts, and no thread is behind it",
            );
            self.cpu.ground.memory.frames.check_all_is_back();
            if let Some(again) = again {
                // It's in the middle of the kernel, and waits for nobody's program there.
                if wrong!(WhoGoesOnForgetsTheOthers) {
                    self.cpu.came.set(false)
                }
                return Ok(again);
            }
            self.cpu.came.set(false);
            self.cpu.slice_ended.set(false);
            let (Taken { seat, pays, .. }, needs_alarm) = self.queue.with(at, |queue, _| {
                let taken = queue.take_and_pay(id, now);
                if let (Some(seat), Some(how)) = (taken.seat, taken.arrives) {
                    // SAFETY: this CPU has just taken it.
                    let seat = unsafe { seat.as_ref() };
                    queue.has_come(seat, how, A::now())
                }
                (taken, queue.needs_alarm(id))
            });
            if let PutAction::Wake(_) = pays {
                self.do_put_action(pays) // whatever else it may say is in `needs_alarm`
            }
            if let Some(seat) = seat {
                self.cpu.turn.begins(self.cpu.pauses_for);
                count::<Real<A>>(Count::Switch);
                if needs_alarm {
                    // A whole slice for each turn. The alarm stays if it rings before that.
                    if !wrong!(TurnKeepsOldSlice) {
                        self.cpu.slice_end.set(None);
                    }
                    self.cpu.arm_slice_if_unset(now, self.slice_ticks);
                } else {
                    // Nobody else waits for this CPU; drop the slice deadline without a hardware alarm exit.
                    self.cpu.slice_end.set(None);
                }
                return Ok(seat);
            }
            // No work for this CPU: clear any leftover slice deadline before sleeping (point 5).
            if self.cpu.slice_end.take().is_some() {
                continue;
            }
            if self.cpu.rests() {
                continue;
            }
            // No program's flush interrupts a CPU that has no space. And its last one may end now.
            if !wrong!(IdleKeepsItsSpace) && self.cpu.leave_space() {
                continue;
            }
            // An alarm that is still set for nobody stays. It rings at most once for nothing, and until then the next slice or
            // time here needs no other. Taking it back is a trip out of the guest, and so is setting the next one (#5236).
            #[cfg(carrick_planted)]
            if wrong!(AnIdleCpuTakesItsAlarmBack) && self.cpu.alarm.get() != first {
                self.cpu.alarm.set(first);
                count::<Real<A>>(Count::Alarm);
                A::alarm(first);
            }
            // Nobody could name that later: whoever waits for a time waits rightly, until it comes.
            let rings_at = self.cpu.alarm.get();
            check(
                first.is_none_or(|first| rings_at.is_some_and(|at| at <= first)),
                "TIME: a CPU goes to sleep, and its alarm comes too late",
            );
            let old = first.is_some() && wrong!(AnOldAlarmCounts);
            let reply = self.cpu.host.has_requests_out() && !wrong!(IdleForgetsTheHost);
            let wakes = if reply || old {
                Wakes::ByItself
            } else {
                Wakes::IfAnotherWants
            };
            let enrolled = self.cpu.drain_list.enrolled();
            let rest = self.queue.with(at, |queue, at| {
                let has_a_waiter =
                    |cpu| Self::clock_has_a_waiter(cpu, at) && !wrong!(IdleForgetsTheAlarm);
                let more = enrolled - self.told.get();
                let question = match self.cpu.ground.memory.frames.a_question_is_out(at) {
                    true => Question::IsOut,
                    false => Question::No,
                };
                let rest = queue.sleep(id, wakes, more, has_a_waiter, question);
                if rest != Rest::No {
                    self.told.set(enrolled)
                }
                if matches!(rest, Rest::Last(_) | Rest::ForEver(_)) {
                    self.one.checker.begin(id)
                }
                rest
            });
            match rest {
                Rest::No => continue,
                Rest::Sleep => {}
                Rest::Last(waiting) => {
                    self.look_at_everything(at, kernel, waiting);
                    self.one.checker.end()
                }
                Rest::ForEver(waiting) => {
                    self.look_at_everything(at, kernel, waiting);
                    return Err(waiting);
                }
                Rest::Halt => A::halt(HaltCode::DONE),
            }
            trace::<Real<A>>(A::now(), Event::Idle, 0, self.cpu.slept());
            A::idle();
            if !wrong!(ASleepEndsWithoutItsCause) {
                // It stays there for `catch_up`. This only reads it.
                let came = A::cpu().pending.load(Relaxed);
                self.cpu.slept.set(EndOfSleep(came))
            }
            self.wake_up(at);
        }
    }
    /// Returns once this CPU may go on, and nobody thinks any more that it sleeps.
    fn wake_up(&self, at: &mut At<'_, Drain>) {
        if wrong!(WorksBeforeItAsks) {
            self.cpu.catch_up(at, Where::InTheKernel);
        }
        let mut may = false;
        while !may {
            // Without the lock, which the check needs again and again.
            while self.one.checker.at_work() && !wrong!(LeavesDuringTheCheck) {
                spin_loop()
            }
            // The check may have begun just now. Then it thinks that we sleep.
            let mut looks_again = !wrong!(LeavesDuringTheCheck);
            if wrong!(LooksOnlyWithoutTheLock) {
                // Until a check has begun, but not for ever, because none may come.
                let _ = (0..1_000_000).any(|_| {
                    spin_loop();
                    self.one.checker.at_work()
                });
                looks_again = false
            }
            self.asks.set(true);
            may = self.queue.with(at, |queue, _| {
                let may = !(looks_again && self.one.checker.at_work());
                if may && !wrong!(AnAwakeCpuCountsAsAsleep) {
                    queue.awake(self.cpu.id())
                }
                may
            });
            self.asks.set(false)
        }
    }
    /// All CPUs are idle, and none of the others goes on before [`Checker::end`]. This gives up if anybody should
    /// have gone on. In a checked build only, because it takes time for each thread.
    ///
    /// Bare: a count of objects that wait.
    fn look_at_everything(
        &self,
        at: &mut At<'_, Drain>,
        kernel: &'static Kernel<Real<A>>,
        waiting: isize,
    ) {
        // Known when the kernel is built. So the one that ships has nothing of what comes now.
        if !cfg!(debug_assertions) {
            return;
        }
        let checks = must(kernel.sched.checks.as_ref(), "only a checked build looks");
        let all = self.queue.with(at, |queue, _| queue.all);
        let mut idle = AllIdle::new(at.lend(), kernel, waiting);
        if let Err(Finding(what)) = audit(&mut idle, checks, each(all)) {
            let gap = if idle.report.is_empty() { "" } else { ": " };
            last_words::<A>(self.crash, format_args!("{what}{gap}{}", idle.report))
        }
        if let Some(test) = stumbling()
            && kernel.is_empty(&mut idle.at())
        {
            let deepest = Real::<A>::memory().stacks.deepest(&mut idle.at());
            test.is_quiet(deepest)
        }
    }
    /// Returns once the thread has left this CPU again.
    ///
    /// # Safety
    /// No CPU runs it, and nobody else is about to.
    unsafe fn run(&self, seat: NonNull<Seat>, at: &mut At<'_, Drain>) {
        // SAFETY: the caller's, and until it has left it can't end.
        let (this, thread) = unsafe {
            let this = seat.as_ref();
            (this, this.thread::<A>().as_ref())
        };
        this.state.set(SeatState::Away);
        // Release: whoever sees this turn sees the state as well. The switch below has a barrier, so nothing on its stack changes before.
        let turns = this.turns.load(Relaxed).wrapping_add(1);
        if !wrong!(ATurnLeavesNoTrace) {
            this.turns.store(turns, Release)
        }
        if !wrong!(OnlyItsFirstCpuIsKnown) || thread.space.load(Relaxed).is_null() {
            this.cpu.moved_to(self.cpu.id())
        }
        self.seat.set(Some(seat));
        // Whoever has set a goal before this CPU took the thread left it there. Whoever sets one later calls this CPU.
        if !wrong!(ACpuTakesAThreadWithoutItsGoal) {
            let looks_at = Real::<A>::looks_at_the_work(at);
            self.cpu.looks_at.set(looks_at);
            if let Some(looks_at) = looks_at {
                self.cpu.alarm_by(looks_at)
            }
        }
        self.name(thread.id().0);
        if let Some(space) = NonNull::new(thread.space.load(Relaxed))
            && !wrong!(SpaceNotSwitched)
        {
            // SAFETY: the thread has a count on it, for as long as it says so.
            unsafe { self.cpu.enter(space) }
        } else if wrong!(TheKernelsOwnThreadGivesItBack) {
            drop(self.cpu.space.take())
        } else if !wrong!(TheKernelsOwnThreadKeepsASpace) {
            // Its program may end elsewhere meanwhile. The memory would stay with this CPU then, on no list, and nobody would
            // wait for it.
            self.cpu.leave_space();
        }
        trace::<Real<A>>(
            this.worked.since(),
            Event::Switch,
            thread.id().0,
            self.cpu.slept(),
        );
        // SAFETY: whoever ran it last has saved it, or `start` has. This stack waits for the thread to leave.
        unsafe { A::switch(self.own.as_ptr(), this.saved.get()) }
        self.seat.set(None);
        self.name(0);
    }
    /// Who runs here, for the trace, and for whoever reads the wreckage.
    ///
    /// Bare until #4616: a thread's number, for the trace.
    fn name(&self, thread: u64) {
        self.cpu.thread.set(thread);
        if !wrong!(PanicHasNoThread) {
            self.crash.thread.store(thread, Relaxed);
        }
    }
    /// # Safety
    /// The thread has left its stack for good.
    unsafe fn bury(&self, seat: NonNull<Seat>, at: &mut At<'_, Drain>) {
        // SAFETY: the count that the thread had on itself. It goes at the end of this.
        let (stack, thread) = unsafe {
            let this = seat.as_ref();
            (this.stack.take(), Ref::from_raw(this.thread::<A>()))
        };
        let stack = must(stack, "a thread that ran had no stack");
        if thread.program.is_some() {
            Real::<A>::memory().frames.check_says_that_it_gives()
        }
        if !wrong!(StackNotGivenBack) {
            Real::<A>::memory().stacks.give(at, stack);
        }
        drop(thread);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HowOften;

    const LAST_ON_1: CpuId = CpuId(1);
    /// No alarm is set.
    const NOBODY_WAITS: fn(CpuId) -> bool = |_| false;
    /// Of a thread that has been saved.
    fn seat(cpu: CpuId) -> Seat {
        let seat = Seat::new();
        seat.state.set(SeatState::Saved);
        seat.shows_all();
        seat.cpu.moved_to(cpu);
        seat
    }
    fn put(queue: &mut RunQueue, seat: &Seat) -> Option<CpuId> {
        // SAFETY: there are no threads and no CPUs here, and the test keeps the seat.
        unsafe { queue.put(NonNull::from(seat), Joins::AtTheEnd) }
    }
    fn put_from(queue: &mut RunQueue, seat: &Seat, me: CpuId) -> PutAction {
        // SAFETY: there are no threads and no CPUs here, and the test keeps the seat.
        unsafe {
            queue.put_from(NonNull::from(seat), Joins::AtTheEnd, Some(me), None, || {
                Ticks(0)
            })
        }
    }

    #[test]
    fn a_thread_goes_to_its_last_cpu_if_that_sleeps() {
        let mut queue = RunQueue::new(3);
        let all = [LAST_ON_1; 4].map(seat);
        assert_eq!(
            put_from(&mut queue, &all[0], CpuId(0)),
            PutAction::ArmOwnSlice,
            "nobody sleeps, so calling CPU arms its own slice"
        );
        assert_eq!(queue.take(CpuId(0), Ticks(0)), Some(NonNull::from(&all[0])));
        for cpu in [2, 0, 1] {
            // The third sleeps too, and isn't the last word: it wakes by itself.
            let (wakes, rest) = if cpu == 1 {
                (Wakes::ByItself, Rest::Last(0))
            } else {
                (Wakes::IfAnotherWants, Rest::Sleep)
            };
            assert_eq!(
                queue.sleep(CpuId(cpu), wakes, 0, NOBODY_WAITS, Question::No),
                rest
            );
        }
        // Each is woken once, and the first to come is the first to run.
        let woken = [0, 1, 2, 3].map(|n| put(&mut queue, &all[n]).map(|cpu| cpu.0));
        assert_eq!(woken, [Some(1), Some(0), Some(2), None]);
        let order =
            [0, 1, 2, 3].map(|n| queue.take(CpuId(0), Ticks(0)) == Some(NonNull::from(&all[n])));
        assert_eq!(order, [true; 4]);
        assert_eq!(queue.take(CpuId(0), Ticks(0)), None);
    }
    /// Whoever looks from outside sees one byte. A thread that a CPU has taken runs in a moment, and waits for nobody.
    #[test]
    fn a_thread_that_a_cpu_has_taken_doesnt_sleep() {
        let mut queue = RunQueue::new(1);
        let thread = seat(CpuId(0));
        assert_eq!(thread.state.get(), SeatState::Saved);
        put(&mut queue, &thread);
        assert_eq!(thread.state.get(), SeatState::Queued);
        assert!(queue.take(CpuId(0), Ticks(0)).is_some());
        assert_eq!(thread.state.get(), SeatState::Between, "it is about to run");
    }
    #[test]
    fn no_cpu_sleeps_beside_a_thread() {
        let mut queue = RunQueue::new(2);
        let thread = seat(LAST_ON_1);
        assert_eq!(queue.take(CpuId(0), Ticks(0)), None);
        // It comes just before the CPU goes to sleep, and there's nobody to wake.
        assert_eq!(
            put_from(&mut queue, &thread, CpuId(0)),
            PutAction::ArmOwnSlice
        );
        let rest = queue.sleep(
            CpuId(0),
            Wakes::IfAnotherWants,
            0,
            NOBODY_WAITS,
            Question::No,
        );
        assert_eq!(rest, Rest::No, "a CPU sleeps beside a thread");
    }
    /// Nobody is in the middle of anything then: no other CPU, and no thread that has given way or has just been woken.
    #[test]
    fn a_cpu_is_alone_once_all_others_sleep() {
        const ME: CpuId = CpuId(0);
        let mut queue = RunQueue::new(3);
        let thread = seat(LAST_ON_1);
        for other in [1, 2] {
            assert!(!queue.has_only(ME), "CPU {other} is awake");
            let rest = queue.sleep(
                CpuId(other),
                Wakes::IfAnotherWants,
                0,
                NOBODY_WAITS,
                Question::No,
            );
            assert_eq!(rest, Rest::Sleep);
        }
        assert!(queue.has_only(ME));
        assert_eq!(put(&mut queue, &thread), Some(LAST_ON_1));
        assert!(!queue.has_only(ME), "a CPU comes for a thread");
        assert!(queue.take(ME, Ticks(0)).is_some());
        assert!(!queue.has_only(ME), "it comes, and there's nothing for it");
        queue.sleep(
            LAST_ON_1,
            Wakes::IfAnotherWants,
            0,
            NOBODY_WAITS,
            Question::No,
        );
        assert!(queue.has_only(ME));
        // With one CPU nobody else is ever awake.
        let mut queue = RunQueue::new(1);
        assert!(queue.has_only(ME));
        put(&mut queue, &thread);
        assert!(!queue.has_only(ME), "a thread waits for the only CPU");
    }
    /// Both CPUs sleep, and one of them has been asked for its pocket. It has been woken, so this isn't the end.
    #[test]
    fn it_isnt_over_while_a_question_is_out() {
        let mut queue = RunQueue::new(2);
        let mut sleep = |cpu, question| {
            queue.awake(CpuId(cpu));
            queue.sleep(CpuId(cpu), Wakes::IfAnotherWants, 0, NOBODY_WAITS, question)
        };
        assert_eq!(sleep(0, Question::IsOut), Rest::Sleep, "the other is awake");
        assert_eq!(sleep(1, Question::IsOut), Rest::Last(0), "0 will answer");
        assert_eq!(sleep(0, Question::No), Rest::ForEver(0), "it has answered");
    }
    #[test]
    fn it_is_over_once_and_only_when_nobody_wakes_by_himself() {
        let mut queue = RunQueue::new(2);
        let mut sleep = |cpu, wakes, waiting| {
            queue.awake(CpuId(cpu));
            queue.sleep(CpuId(cpu), wakes, waiting, NOBODY_WAITS, Question::No)
        };
        assert_eq!(sleep(0, Wakes::ByItself, 1), Rest::Sleep);
        let rest = sleep(1, Wakes::IfAnotherWants, 3);
        assert_eq!(rest, Rest::Last(4), "the other will wake by itself");
        // It has taken back its own, and one that 1 had enrolled.
        assert_eq!(sleep(0, Wakes::IfAnotherWants, -2), Rest::ForEver(2));
        // Somebody looks whether all is well, and nobody halts before that.
        let rest = sleep(1, Wakes::IfAnotherWants, 0);
        assert_eq!(rest, Rest::Sleep, "it's said once");
        queue.life = Life::Over;
        for cpu in [0, 1] {
            let rest = queue.sleep(
                CpuId(cpu),
                Wakes::IfAnotherWants,
                0,
                NOBODY_WAITS,
                Question::No,
            );
            assert_eq!(rest, Rest::Halt);
        }
    }
    /// Another CPU takes back what a sleeper waited for, and the sleeper doesn't hear of it.
    #[test]
    fn an_alarm_counts_while_somebody_waits_for_it() {
        for (waits, wanted) in [(Some(CpuId(0)), Rest::Last(0)), (None, Rest::ForEver(0))] {
            let mut queue = RunQueue::new(2);
            let has_a_waiter = |cpu| Some(cpu) == waits;
            let rest = queue.sleep(
                CpuId(0),
                Wakes::IfAnotherWants,
                0,
                has_a_waiter,
                Question::No,
            );
            assert_eq!(rest, Rest::Sleep);
            let rest = queue.sleep(
                CpuId(1),
                Wakes::IfAnotherWants,
                0,
                has_a_waiter,
                Question::No,
            );
            assert_eq!(
                rest, wanted,
                "CPU 0 has set its alarm, and {waits:?} has a waiter"
            );
        }
    }
    /// Takes all that are there.
    fn order(queue: &mut RunQueue, all: &[Seat]) -> [Option<usize>; 4] {
        [(); 4].map(|()| {
            let next = queue.take(CpuId(0), Ticks(0))?;
            all.iter().position(|one| next == NonNull::from(one))
        })
    }
    /// Two of them, one after the other, from each place in a queue, and when one isn't there. Whoever comes after
    /// that is still the last.
    #[test]
    fn a_killed_thread_is_the_next_to_run() {
        for (one, other) in (0..4).flat_map(|one| (0..4).map(move |other| (one, other))) {
            let mut queue = RunQueue::new(1);
            let all = [CpuId(0); 4].map(seat);
            for one in &all[..3] {
                put(&mut queue, one);
            }
            let mut wanted = [0, 1, 2, 3];
            for killed in [one, other] {
                // SAFETY: as in `put`.
                let (looks, _) = unsafe { queue.hurry(NonNull::from(&all[killed])) };
                assert_eq!(looks, killed < 3, "{killed} is in the queue");
                if killed < 3 {
                    let place = wanted.iter().position(|n| *n == killed).unwrap();
                    wanted[..=place].rotate_right(1)
                }
            }
            put(&mut queue, &all[3]);
            assert_eq!(
                order(&mut queue, &all),
                wanted.map(Some),
                "{one} was killed, then {other}"
            );
        }
    }
    /// Two CPUs have been woken, and nobody has to leave a program for the killed thread until both have a thread.
    #[test]
    fn a_kill_needs_no_cpu_while_another_one_comes() {
        let mut queue = RunQueue::new(3);
        let all = [CpuId(0), CpuId(1), CpuId(0)].map(seat);
        for cpu in [0, 1] {
            let rest = queue.sleep(
                CpuId(cpu),
                Wakes::IfAnotherWants,
                0,
                NOBODY_WAITS,
                Question::No,
            );
            assert_eq!(rest, Rest::Sleep);
        }
        for one in &all {
            put(&mut queue, one);
        }
        // SAFETY: as in `put`.
        let looks =
            |queue: &mut RunQueue, n: usize| unsafe { queue.hurry(NonNull::from(&all[n])).0 };
        assert!(!looks(&mut queue, 2), "two CPUs come");
        queue.take(CpuId(0), Ticks(0));
        assert!(!looks(&mut queue, 1), "one CPU still comes");
        queue.take(CpuId(1), Ticks(0));
        assert!(looks(&mut queue, 0), "no CPU comes any more");
    }
    /// One of two that a call has woken is owed, and a CPU comes for the other one. The owed one is killed and goes before that one. So the
    /// third CPU has to come too.
    #[test]
    fn a_kill_pays_for_the_owed_one() {
        const ME: CpuId = CpuId(0);
        let mut queue = RunQueue::new(3);
        for cpu in [1, 2] {
            let rest = queue.sleep(
                CpuId(cpu),
                Wakes::IfAnotherWants,
                0,
                NOBODY_WAITS,
                Question::No,
            );
            assert_eq!(rest, Rest::Sleep);
        }
        let [owed, other] = [LAST_ON_1; 2].map(seat);
        // SAFETY: as in `put`.
        let mut wakes = |one: &Seat| unsafe { queue.put_by_call(NonNull::from(one), ME) };
        assert_eq!(wakes(&owed), PutAction::Owes { until: Ticks(0) });
        assert_eq!(wakes(&other), PutAction::Wake(LAST_ON_1));
        // SAFETY: as in `put`.
        let (_, wakes) = unsafe { queue.hurry(NonNull::from(&owed)) };
        assert_eq!(
            wakes,
            Some(CpuId(2)),
            "a CPU comes for the other one, and this one needs its own"
        );
        assert_eq!(queue.take(LAST_ON_1, Ticks(0)), Some(NonNull::from(&owed)));
        assert_eq!(queue.take(CpuId(2), Ticks(0)), Some(NonNull::from(&other)));
    }
    /// CPU 1 has looked and found nobody. Before it sleeps, CPU 0 keeps a thread, because CPU 2 sleeps. That one wakes for something else,
    /// so CPU 0 has nobody left to wake: it owes nothing any more, and the thread waits in its line.
    #[test]
    fn a_cpu_stays_awake_for_one_that_another_has_kept() {
        const ME: CpuId = CpuId(0);
        const LOOKS: CpuId = CpuId(1);
        const ASLEEP: CpuId = CpuId(2);
        let mut queue = RunQueue::new(3);
        let [mine, kept] = [LOOKS; 2].map(seat);
        put(&mut queue, &mine);
        assert_eq!(queue.takes(ME).0, Some(NonNull::from(&mine)));
        let rest = queue.sleep(ASLEEP, Wakes::IfAnotherWants, 0, NOBODY_WAITS, Question::No);
        assert_eq!(rest, Rest::Sleep);
        assert_eq!(queue.takes(LOOKS), (None, None), "nobody waits yet");
        // SAFETY: as in `put`.
        let wakes = unsafe { queue.put_by_call(NonNull::from(&kept), ME) };
        assert_eq!(wakes, PutAction::Owes { until: Ticks(0) });
        queue.awake(ASLEEP);
        assert_eq!(queue.leaves(ME, &mine), Some(PutAction::ArmOwnSlice));
        let rest = queue.sleep(LOOKS, Wakes::IfAnotherWants, 0, NOBODY_WAITS, Question::No);
        assert_eq!(
            rest,
            Rest::No,
            "a CPU sleeps, and another one has kept a thread for which it has no time"
        );
        assert_eq!(queue.takes(LOOKS).0, Some(NonNull::from(&kept)));
    }
    /// A CPU keeps a thread. Whatever happens to it then, the CPU that takes it hears once that it was kept.
    #[test]
    fn a_wait_is_known_until_a_cpu_takes_the_thread() {
        const ME: CpuId = CpuId(0);
        const THIRD: CpuId = CpuId(2);
        type Then = fn(&mut RunQueue, NonNull<Seat>);
        let cases: [(&str, Then); 4] = [
            ("taken by its waker's CPU", |_, _| ()),
            // Another one runs out of work.
            ("taken by a third one", |_, _| ()),
            ("killed", |queue, seat| {
                // SAFETY: as in `put`.
                let _wakes = unsafe { queue.hurry(seat) };
            }),
            ("moved", |queue, seat| {
                // SAFETY: as in `put`.
                let _wakes = unsafe { queue.restrict(seat, bit(THIRD)) };
            }),
        ];
        for (n, (what, then)) in cases.into_iter().enumerate() {
            let mut queue = RunQueue::new(3);
            let rest = queue.sleep(
                LAST_ON_1,
                Wakes::IfAnotherWants,
                0,
                NOBODY_WAITS,
                Question::No,
            );
            assert_eq!(rest, Rest::Sleep);
            let one = seat(LAST_ON_1);
            let there = NonNull::from(&one);
            // SAFETY: as in `put`.
            let wake = unsafe { queue.put_by_call(there, ME) };
            assert_eq!(wake, PutAction::Owes { until: Ticks(0) });
            then(&mut queue, there);
            let taken = queue.take_and_pay(if n == 0 { ME } else { THIRD }, Ticks(0));
            assert_eq!(taken.seat, Some(there), "{what}");
            let was_kept = matches!(taken.arrives, Some(Arrives::ByWaiting(_)));
            assert!(was_kept, "it was kept, and then {what}");
            assert!(one.arrives.get().is_none(), "and nobody hears it twice");
        }
    }
    /// How long a CPU has kept a thread says nothing about how long another one needs to come.
    #[test]
    fn a_wait_is_no_crossing() {
        let mut queue = RunQueue::new(2);
        let one = seat(LAST_ON_1);
        queue.has_come(&one, Arrives::ByCrossing(Ticks(0)), Ticks(100));
        assert_eq!(queue.crossing, Some(Ticks(100)));
        queue.has_come(&one, Arrives::ByWaiting(Ticks(100)), Ticks(9_000));
        assert_eq!(
            queue.crossing,
            Some(Ticks(100)),
            "a crossing after a long wait"
        )
    }
    #[test]
    fn a_prompt_thread_goes_first() {
        let mut queue = RunQueue::new(1);
        let all = [CpuId(0); 4].map(seat);
        let seat = NonNull::from(&all[2]);
        // SAFETY: as in `put`.
        let prompt = |queue: &mut RunQueue| unsafe { queue.put(seat, Joins::AtTheFront) };
        prompt(&mut queue);
        put(&mut queue, &all[3]);
        assert_eq!(order(&mut queue, &all), [Some(2), Some(3), None, None]);
        put(&mut queue, &all[0]);
        put(&mut queue, &all[1]);
        prompt(&mut queue);
        put(&mut queue, &all[3]);
        assert_eq!(order(&mut queue, &all), [2, 0, 1, 3].map(Some));
    }
    #[test]
    #[should_panic = "a thread is in the run queue twice"]
    fn a_thread_is_queued_once() {
        let mut queue = RunQueue::new(1);
        let thread = seat(CpuId(0));
        put(&mut queue, &thread);
        put(&mut queue, &thread);
    }
    /// A thread alone on its CPU sets no slice alarm.
    #[test]
    fn alone_means_no_alarm() {
        let mut queue = RunQueue::new(2);
        let thread = seat(CpuId(0));
        put_from(&mut queue, &thread, CpuId(0));
        assert_eq!(queue.take(CpuId(0), Ticks(0)), Some(NonNull::from(&thread)));
        assert!(
            !queue.needs_alarm(CpuId(0)),
            "alone on CPU must set no alarm"
        );
    }
    /// New arrivals do not IPI busy CPUs; at a slice's end, one other busy unsliced CPU is interrupted.
    #[test]
    fn one_interrupt_for_each_slice() {
        let mut queue = RunQueue::new(3);
        let all = [CpuId(0); 3].map(seat);
        assert_eq!(
            put_from(&mut queue, &all[0], CpuId(0)),
            PutAction::ArmOwnSlice,
            "first arrival arms own slice, no interrupt"
        );
        assert_eq!(
            put_from(&mut queue, &all[1], CpuId(0)),
            PutAction::Nothing,
            "second arrival must not interrupt"
        );
        assert_eq!(
            put_from(&mut queue, &all[2], CpuId(0)),
            PutAction::Nothing,
            "third arrival must not interrupt"
        );
        assert_eq!(
            queue.share_work_from(CpuId(0)),
            Some(CpuId(1)),
            "slice end must interrupt one other busy CPU"
        );
    }
    /// Only the allowed CPU is woken when a pinned thread is queued; disallowed CPUs may sleep.
    #[test]
    fn the_only_allowed_cpu_sleeps() {
        let mut queue = RunQueue::new(2);
        let thread = seat(CpuId(0));
        // SAFETY: `thread` lives for the test.
        let ok =
            unsafe { queue.restrict_from(NonNull::from(&thread), CpuSet::only(CpuId(1)), None) };
        assert!(ok.is_some());
        assert_eq!(
            queue.sleep(
                CpuId(1),
                Wakes::IfAnotherWants,
                0,
                NOBODY_WAITS,
                Question::No
            ),
            Rest::Sleep
        );
        assert_eq!(
            put_from(&mut queue, &thread, CpuId(0)),
            PutAction::Wake(CpuId(1)),
            "the only allowed CPU must be woken"
        );
        assert_eq!(
            queue.sleep(
                CpuId(0),
                Wakes::IfAnotherWants,
                0,
                NOBODY_WAITS,
                Question::No
            ),
            Rest::Sleep
        );
        queue.awake(CpuId(1));
        assert_eq!(
            queue.sleep(
                CpuId(1),
                Wakes::IfAnotherWants,
                0,
                NOBODY_WAITS,
                Question::No
            ),
            Rest::No
        );
    }
    /// Thread 0 runs on CPU 0, and may no longer be there. Thread 1 comes from CPU 1 to wait for that. Two others are in line for CPU 0.
    /// The queue points at the seats, so they stay where the test has them.
    fn a_visit(queue: &mut RunQueue, all: &[Seat; 4]) {
        for (n, seat) in all.iter().enumerate() {
            put(queue, seat);
            if n < 2 {
                let taken = queue.take(CpuId(n as u32), Ticks(0));
                assert_eq!(taken, Some(NonNull::from(seat)));
            }
        }
        // SAFETY: there are no threads and no CPUs here, and the test keeps the seats.
        let moved = unsafe { queue.moves(NonNull::from(&all[0]), 0b10, CpuId(1)) };
        assert_eq!(moved, (Some(CpuId(0)), Some(CpuId(0))));
    }
    fn four() -> [Seat; 4] {
        [0b11, 0b10, 0b01, 0b01].map(Seat::saved)
    }
    fn visits(queue: &mut RunQueue, all: &[Seat; 4]) -> bool {
        // SAFETY: as above.
        unsafe { queue.visits(NonNull::from(&all[1]), &all[0], CpuId(0), || Ticks(0)) }
    }
    #[test]
    fn a_visitor_is_the_next_one() {
        let mut queue = RunQueue::new(2);
        let all = four();
        a_visit(&mut queue, &all);
        assert!(visits(&mut queue, &all), "it's still there");
        assert_eq!(queue.take(CpuId(1), Ticks(0)), None, "another CPU takes it");
        assert_eq!(
            queue.take(CpuId(0), Ticks(0)),
            Some(NonNull::from(&all[1])),
            "somebody else goes before the visitor"
        );
    }
    #[test]
    fn a_visit_is_a_wait() {
        let mut queue = RunQueue::new(2);
        let all = four();
        a_visit(&mut queue, &all);
        assert!(visits(&mut queue, &all));
        let switches = all[1].worked().usage(|| Ticks(0)).switches;
        assert_eq!(
            (switches.slept, switches.gave_way),
            (HowOften(1), HowOften(0)),
            "a visitor waits for somebody"
        );
    }
    #[test]
    fn nobody_visits_a_cpu_for_one_that_has_gone() {
        let mut queue = RunQueue::new(2);
        let all = four();
        a_visit(&mut queue, &all);
        queue.lets_go(&all[0], Leaves::ForGood, || Ticks(0));
        assert!(!visits(&mut queue, &all), "it waits behind strangers");
        assert_eq!(all[1].worked().on(), Some(CpuId(1)), "it has kept its CPU");
    }
    #[test]
    fn a_visitor_goes_back_to_where_it_may_run() {
        let mut queue = RunQueue::new(2);
        let all = four();
        a_visit(&mut queue, &all);
        assert!(visits(&mut queue, &all));
        assert_eq!(queue.allowed(&all[1]), CpuSet(0b10), "its visit shows");
        // SAFETY: as above.
        let moved = unsafe { queue.moves(NonNull::from(&all[1]), 0b11, CpuId(1)) };
        assert_eq!(moved, (None, None), "there's nothing to wait for");
        assert_eq!(queue.allowed(&all[1]), CpuSet(0b11));
        queue.take(CpuId(0), Ticks(0));
        assert!(
            queue.may_run_on(&all[1], CpuId(1)),
            "the visitor doesn't have its own CPUs back"
        );
        assert_eq!(queue.allowed(&all[1]), CpuSet(0b11));
    }
    #[test]
    fn a_visitor_that_is_killed_goes_anywhere() {
        let mut queue = RunQueue::new(2);
        let all = four();
        a_visit(&mut queue, &all);
        assert!(visits(&mut queue, &all));
        // SAFETY: as above.
        let (looks, _) = unsafe { queue.hurry(NonNull::from(&all[1])) };
        assert!(looks, "no CPU is on its way");
        assert_eq!(queue.take(CpuId(1), Ticks(0)), Some(NonNull::from(&all[1])));
        assert_eq!(
            queue.allowed(&all[1]),
            CpuSet(0b10),
            "it has its own CPUs again"
        );
    }
    /// A slice end never hides an earlier timer deadline.
    #[test]
    fn a_slice_keeps_an_earlier_timer() {
        assert_eq!(
            earlier_alarm(Some(Ticks(100)), Some(Ticks(500))),
            Some(Ticks(100)),
            "earlier timer must win over later slice"
        );
        assert_eq!(
            earlier_alarm(Some(Ticks(500)), Some(Ticks(100))),
            Some(Ticks(100)),
            "earlier slice must win over later timer"
        );
    }
    /// Hurrying the first thread of a pinned line moves it to the front of the common line.
    #[test]
    fn hurry_moves_first_of_pinned_line() {
        let mut queue = RunQueue::new(2);
        let thread = seat(CpuId(0));
        // SAFETY: `thread` lives for the test.
        assert!(unsafe {
            queue
                .restrict_from(NonNull::from(&thread), CpuSet::only(CpuId(1)), None)
                .is_some()
        });
        put_from(&mut queue, &thread, CpuId(0));
        // SAFETY: `thread` lives for the test.
        let (looks, _) = unsafe { queue.hurry(NonNull::from(&thread)) };
        assert!(looks, "hurry must move first of pinned line");
        assert_eq!(
            queue.common.first,
            Some(NonNull::from(&thread)),
            "hurry must move first of pinned line"
        );
    }
    /// A thread has just got this CPU. Whoever comes for it waits, unless that one is prompt, though it may run here only. And the thread itself goes
    /// at once if it may no longer be here.
    #[test]
    fn who_has_to_wait_for_a_new_turn() {
        let mut queue = RunQueue::new(2);
        let [runs, comes] = [0; 2].map(|cpu| seat(CpuId(cpu)));
        for one in [&runs, &comes] {
            // SAFETY: both live for the test.
            let may =
                unsafe { queue.restrict_from(NonNull::from(one), CpuSet::only(CpuId(0)), None) };
            assert!(may.is_some())
        }
        put_from(&mut queue, &runs, CpuId(0));
        assert_eq!(queue.take(CpuId(0), Ticks(0)), Some(NonNull::from(&runs)));
        put_from(&mut queue, &comes, CpuId(0));
        let goes = |queue: &mut RunQueue| queue.goes(CpuId(0), &runs, Arrival::HasToWait);
        assert_eq!(goes(&mut queue), Goes::StaysForNow(PutAction::Nothing));
        assert!(queue.needs_alarm(CpuId(0)), "somebody waits");
        assert_eq!(queue.take(CpuId(0), Ticks(0)), Some(NonNull::from(&comes)));
        // SAFETY: it lives for the test, and nobody has it in a line.
        unsafe { queue.put(NonNull::from(&comes), Joins::AtTheFront) };
        assert_eq!(goes(&mut queue), Goes::Leaves, "a prompt one has to wait");
        assert_eq!(queue.take(CpuId(0), Ticks(0)), Some(NonNull::from(&comes)));
        // SAFETY: it lives for the test.
        unsafe { queue.restrict_from(NonNull::from(&runs), CpuSet::only(CpuId(1)), None) };
        assert_eq!(goes(&mut queue), Goes::Leaves, "it may no longer be here")
    }
    /// A CPU owes a wake, and another thread comes that has to wait for the one here. The CPU pays all the same, because the owed one doesn't need this
    /// CPU.
    #[test]
    fn a_debt_is_paid_though_somebody_waits() {
        const ME: CpuId = CpuId(0);
        let mut queue = RunQueue::new(2);
        let rest = queue.sleep(
            LAST_ON_1,
            Wakes::IfAnotherWants,
            0,
            NOBODY_WAITS,
            Question::No,
        );
        assert_eq!(rest, Rest::Sleep);
        let [runs, comes] = [ME; 2].map(seat);
        let owed = seat(LAST_ON_1);
        // SAFETY: it lives for the test.
        let may = unsafe { queue.restrict_from(NonNull::from(&comes), CpuSet::only(ME), None) };
        assert!(may.is_some());
        // SAFETY: as in `put`.
        let wakes = unsafe { queue.put_by_call(NonNull::from(&owed), ME) };
        assert_eq!(wakes, PutAction::Owes { until: Ticks(0) });
        put_from(&mut queue, &comes, ME);
        assert_eq!(
            queue.goes(ME, &runs, Arrival::HasToWait),
            Goes::StaysForNow(PutAction::Wake(LAST_ON_1)),
            "the owed one waits too"
        );
        assert_eq!(queue.take(LAST_ON_1, Ticks(0)), Some(NonNull::from(&owed)));
        assert_eq!(queue.take(ME, Ticks(0)), Some(NonNull::from(&comes)))
    }
    /// `goes` clears `sliced` inside the lock when no other thread waits for this CPU (point 4).
    #[test]
    fn goes_clears_sliced_when_alone() {
        let mut queue = RunQueue::new(2);
        let a = seat(CpuId(0));
        let b = seat(CpuId(0));
        // SAFETY: `a` and `b` live for the test.
        unsafe {
            assert!(
                queue
                    .restrict_from(NonNull::from(&a), CpuSet::only(CpuId(0)), None)
                    .is_some()
            );
            assert!(
                queue
                    .restrict_from(NonNull::from(&b), CpuSet::only(CpuId(0)), None)
                    .is_some()
            );
        }
        put_from(&mut queue, &a, CpuId(0));
        assert_eq!(queue.take(CpuId(0), Ticks(0)), Some(NonNull::from(&a)));
        put_from(&mut queue, &b, CpuId(0));
        assert!(queue.needs_alarm(CpuId(0)));
        // Move `b` to CPU 1 so CPU 0 is now alone while `sliced(0)` is still set.
        // SAFETY: `b` lives for the test.
        unsafe {
            assert!(
                queue
                    .restrict_from(NonNull::from(&b), CpuSet::only(CpuId(1)), None)
                    .is_some()
            );
        }
        assert_eq!(
            queue.goes(CpuId(0), &a, Arrival::MayEndIt),
            Goes::Stays(PutAction::Nothing)
        );
        assert!(
            !queue.needs_alarm(CpuId(0)),
            "goes must clear sliced when alone"
        );
    }
    /// An idle CPU checks the front of other CPUs' pinned lines before sleeping (subset rule 2).
    #[test]
    fn idle_cpu_steals_front_of_other_pinned_line() {
        let mut queue = RunQueue::new(3);
        let thread = seat(CpuId(0));
        let set = CpuSet(0b011);
        // SAFETY: `thread` lives for the test.
        assert!(unsafe {
            queue
                .restrict_from(NonNull::from(&thread), set, None)
                .is_some()
        });
        put_from(&mut queue, &thread, CpuId(0));
        assert_eq!(
            queue.take(CpuId(1), Ticks(0)),
            Some(NonNull::from(&thread)),
            "idle cpu must steal front of other pinned line"
        );
    }
}
