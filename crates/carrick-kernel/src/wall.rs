//! Who sleeps until a time on the wall clock: one gate for the machine, in the order of the times, with one alarm.
//!
//! **The rule: whenever a hold of the gate ends, the alarm is set, and no later than the time of the first in the queue. If nobody is there, none
//! is set.** The gate sees to that by itself, at the end of each hold. Whoever comes, leaves or sets the clock does nothing for it.
//!
//! `docs/design/SLICE5.md`, 5.W, layer 2, has the page.
use crate::time::Times;
use carrick_arch::Ticks;
use carrick_mem::Sys;
use carrick_sync::{
    Alerts, At, Current, Drain, Ended, Gate, InOrder, MayWaitForever, Owed, Platform, Spin, State,
    Timed, Timer, Until, WallL, Watch,
};
use carrick_wire::{Shared, WallDeadline, WallTime, must, wrong};
use core::{
    cell::Cell,
    cmp::Ordering,
    sync::atomic::{AtomicU32, AtomicU64},
    time::Duration,
};

/// One of the numbers that the host shares. The model has others than the kernel.
pub(crate) trait Word<T>: Shared<T> + Send + Sync + 'static {}
impl<T, N: Shared<T> + Send + Sync + 'static> Word<T> for N {}

/// The gate and its alarm. Both are there for as long as the machine is, so whoever refers to them needs no count.
pub(crate) struct Sleepers<P: Platform, N: Word<u32>, W: Word<u64>> {
    gate: Gate<Wall<P, N, W>, WallL, P>,
    alarm: Timer<P>,
}
impl<P: Platform, N: Word<u32>, W: Word<u64>> Sleepers<P, N, W> {
    pub(crate) fn new(times: Times<N, W>, counter: fn() -> Ticks) -> Self {
        Sleepers {
            gate: Gate::new(Wall::new(times, counter)),
            alarm: Timer::new(),
        }
    }
    /// Once, before anybody sleeps here.
    pub(crate) fn begins(&'static self, at: &mut At<'_, Drain>) {
        self.gate.with(at, |wall, _| wall.has = Some(self))
    }
    pub(crate) fn gate(&self) -> &Gate<Wall<P, N, W>, WallL, P> {
        &self.gate
    }
    /// For the idle check.
    pub(crate) fn alarm(&self) -> &Timer<P> {
        &self.alarm
    }
    /// The host has set its clock, and somebody sleeps by it. The end of the hold does all that this needs.
    pub(crate) fn the_clock_was_set(&self, at: &mut At<'_, Drain>) {
        self.gate.with(at, |_, _| ())
    }
}
impl<P: Platform, N: Word<u32>, W: Word<u64>> Timed for Sleepers<P, N, W> {
    type P = P;
    type Ref = &'static Self;
    /// Whoever sleeps here hears of the time by itself, and notes that for its own container.
    fn owed(&self) -> Option<&Owed<P>> {
        None
    }
    fn time_is_over(this: &&'static Self, at: &mut At<'_, Drain>, _: Ticks) {
        this.gate.with(at, |wall, at| {
            if wrong!(ARungAlarmCountsAsSet) {
                return;
            }
            // Another CPU may have set it anew since it rang. Then it's off after this too, and the end of the hold sets it.
            if !wrong!(ARingForgetsTheNewAlarm) {
                this.alarm.stop(at)
            }
            #[cfg(carrick_planted)]
            if wrong!(TheTimeOfTheLastRingIsBelieved) {
                wall.now = wall.times.at(wall.began).wall
            }
            #[cfg(carrick_planted)]
            if wrong!(TheAlarmIsBelieved)
                && let Some(for_when) = wall.was_first
            {
                wall.now = wall.now.max(for_when)
            }
            wall.rings_at = None
        })
    }
}

/// What the gate knows of the time. It reads both clocks as a hold begins, and nobody becomes due before the next one.
pub(crate) struct Wall<P: Platform, N: Word<u32>, W: Word<u64>> {
    times: Times<N, W>,
    counter: fn() -> Ticks,
    /// `None` until [`Sleepers::begins`].
    has: Option<&'static Sleepers<P, N, W>>,
    /// For when the alarm is set, if it is.
    rings_at: Option<Ticks>,
    /// Whether the host has to say that its clock was set. It is so as long as somebody is here.
    is_counted: bool,
    began: Ticks,
    now: WallTime,
    /// Bare: so many looks this hold still has.
    looks: Cell<u32>,
    #[cfg(carrick_planted)]
    was_first: Option<WallTime>,
}
impl<P: Platform, N: Word<u32>, W: Word<u64>> Wall<P, N, W> {
    /// So many looks one hold has, also at those whose wait has ended already. Then others may have the lock.
    ///
    /// Bare: a count.
    const LOOKS: u32 = if cfg!(test) { 2 } else { 32 };
    /// So long the rest waits at least. The hold itself may be shorter than the way to the next one, and then no thread would run in between.
    const PAUSE: Duration = Duration::from_micros(50);
    fn new(times: Times<N, W>, counter: fn() -> Ticks) -> Self {
        Wall {
            times,
            counter,
            has: None,
            rings_at: None,
            is_counted: false,
            began: Ticks(0),
            now: WallTime(0),
            looks: Cell::new(0),
            #[cfg(carrick_planted)]
            was_first: None,
        }
    }
    /// No hold may be so long that others wait for the lock, so the rest goes later: after as long as this hold has taken, and never sooner than
    /// [`PAUSE`](Self::PAUSE). Both by the counter, because the host may have set the wall clock meanwhile.
    fn after_a_pause(&self, now: Ticks) -> Ticks {
        if wrong!(TheRestIsDueAtOnce) {
            return now;
        }
        let least = Ticks::after(Wall::<P, N, W>::PAUSE, self.times.hz).unwrap_or(Ticks(0));
        let least = if wrong!(ThePauseIsAsLongAsTheHoldAlone) {
            0
        } else {
            least.0
        };
        let took = now.0.saturating_sub(self.began.0);
        Ticks(now.0.saturating_add(took.max(least)))
    }
}
impl<P: Platform, N: Word<u32>, W: Word<u64>> State for Wall<P, N, W> {
    type Shared = InOrder;
    type Want = WallTime;
    /// When the hold began that has seen the time come. Whoever tells a program so notes this tick first: [`Current::has_come`].
    type Got = Ticks;
    const NAME: &'static str = "a time on the wall clock";
    const HAS_AN_ALARM: bool = true;
    fn cmp_want(a: &WallTime, b: &WallTime) -> Ordering {
        a.cmp(b)
    }
    fn ready(&self, _: &InOrder, until: &WallTime) -> bool {
        let Some(left) = self.looks.get().checked_sub(1) else {
            return false;
        };
        let is_due = self.now >= *until;
        if !(is_due && wrong!(ThoseWhoHaveGoneCostNothing)) {
            self.looks.set(left)
        }
        is_due
    }
    /// It counts no look.
    fn ready_for_audit(&self, _: &InOrder, until: &WallTime) -> bool {
        self.now >= *until && self.looks.get() > 0
    }
    fn take(&mut self, _: &InOrder, _: &WallTime) -> Ticks {
        if wrong!(ThoseWhoHaveGoneCostNothing) {
            self.looks.set(self.looks.get().saturating_sub(1))
        }
        self.began
    }
    fn is_over(&self) -> bool {
        self.looks.get() == 0
    }
    fn hold_begins(&mut self) {
        self.looks.set(Self::LOOKS);
        self.began = (self.counter)();
        if !wrong!(TheTimeOfTheLastRingIsBelieved) || self.has.is_none() {
            self.now = self.times.at(self.began).wall
        }
    }
    fn hold_ends<L: Spin>(&mut self, at: &mut At<'_, L>, first: Option<&WallTime>) {
        let Some(has) = self.has else {
            return must(
                first.is_none().then_some(()),
                "somebody sleeps before the gate begins",
            );
        };
        let Some(first) = first else {
            if core::mem::take(&mut self.is_counted) {
                self.times.wall.leave_wait()
            }
            if self.rings_at.take().is_some() && !wrong!(TheAlarmStaysForNobody) {
                has.alarm.stop(at)
            }
            return;
        };
        let early = wrong!(TheSettingIsReadBeforeTheCount).then(|| self.times.wall.get());
        if !core::mem::replace(&mut self.is_counted, true) {
            self.times.wall.enter_wait()
        }
        #[cfg(carrick_planted)]
        if self.was_first.replace(*first) == Some(*first) && wrong!(TheRuleRunsOnlyForANewFirst) {
            return;
        }
        // The clock is read anew, and only now: the host has been told that somebody is here. So either it says that it has set the clock
        // since, or this is the new setting.
        let now = (self.counter)();
        let setting = early.unwrap_or_else(|| self.times.wall.get());
        let when = match setting.when(*first, now, self.times.hz) {
            WallDeadline::At(tick) => tick,
            // It was due as this hold began, and only the limit keeps it here.
            WallDeadline::Reached if self.now >= *first => self.after_a_pause(now),
            // Its time has come since.
            WallDeadline::Reached => now,
            // Nobody ever sees that time, unless the host sets the clock. Then it says so.
            WallDeadline::Never => return,
        };
        // One that rings too early is a hold for nothing, and costs less than to move it each time that somebody leaves.
        let is_right = self.rings_at.is_some_and(|set| set <= when)
            || wrong!(AnEarlierSleeperMovesNothing) && self.rings_at.is_some();
        if !is_right {
            self.rings_at = Some(when);
            Timer::set(at, &has, |has: &Sleepers<P, N, W>| &has.alarm, when)
        }
    }
}

/// The kernel's, and not a model's.
pub(crate) type KernelWall<S> = Sleepers<S, AtomicU32, AtomicU64>;
/// A time on the wall clock that a program waits for: [`Cx::by_the_wall`](crate::Cx::by_the_wall).
pub struct ByTheWall<S: Sys> {
    gate: &'static Gate<Wall<S, AtomicU32, AtomicU64>, WallL, S>,
    until: WallTime,
}
impl<S: Sys> ByTheWall<S> {
    /// It has come, whatever the clock shows.
    const HAS_COME: WallTime = WallTime(i64::MIN);
    /// `None` if the program has read in its page that the time has come. This CPU's counter may be behind that.
    pub(crate) fn new(wall: &'static KernelWall<S>, until: Option<WallTime>) -> Self {
        ByTheWall {
            gate: wall.gate(),
            until: until.unwrap_or(Self::HAS_COME),
        }
    }
    /// Whether it had come already when the program asked.
    pub fn has_come(&self) -> bool {
        self.until == Self::HAS_COME
    }
    /// Sleeps until the clock shows it. A time that has come wins over an alert that came with it.
    ///
    /// # Errors
    /// What has ended the sleep before that.
    pub fn sleeps<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        accept: Alerts,
    ) -> Result<(), Ended> {
        let until = Until {
            deadline: None,
            accept,
        };
        let seen = self.gate.wait(at, me, self.until, until)?;
        me.has_come(seen);
        Ok(())
    }
    /// As one of several things that this thread waits for. If it wins, the time is over.
    pub(crate) fn watch<'g>(
        &self,
        me: &Current<'g, S>,
    ) -> Watch<'g, Wall<S, AtomicU32, AtomicU64>, WallL, S> {
        Watch::new(self.gate, me, self.until)
    }
}
