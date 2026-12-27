//! What time it is. The machine has one counter and one distance from there to the wall clock (`core.md` 10.3). Each personality
//! gives a time the form that its programs know, and none can set a clock. The host sets the wall clock now and then.
use crate::Kernel;
use carrick_arch::{Arch, Ticks};
use carrick_mem::Sys;
use carrick_sync::{At, Gate, ObjectL, State, Top};
use carrick_wire::{
    BootRecord, Setting, WallClock, WallDeadline, WallTime, WallVersion, must, wrong,
};
use core::{num::NonZeroU64, time::Duration};

/// Registers a thread as a wall-clock sleeper in [`WallClock`] for the duration of its wait.
/// Dropping this guard decrements the waiter count.
pub struct WallWaitGuard<'a>(&'a WallClock);
impl Drop for WallWaitGuard<'_> {
    fn drop(&mut self) {
        self.0.leave_wait();
    }
}

/// Waiters sleeping until a wall-clock time. Each waiter notes under [`ObjectL`] which
/// [`WallVersion`] its deadline was computed with; the single waker (`control`) advances `latest`
/// and wakes older waiters in chunks of 32 per lock hold so many sleepers never cause
/// one long hold of [`ObjectL`].
pub struct WallWaiters {
    latest: WallVersion,
    /// Remaining wakes allowed in this chunk, or `u32::MAX` once draining is done.
    ///
    /// Bare: a count of waiters to wake in one hold.
    budget: u32,
}
impl WallWaiters {
    pub(crate) const CHUNK: u32 = 32;
    pub(crate) fn new() -> Self {
        WallWaiters {
            latest: WallVersion(0),
            budget: u32::MAX,
        }
    }
    /// Wakes all waiters whose [`WallVersion`] is older than `read_latest()` in chunks of
    /// [`Self::CHUNK`] per lock hold, calling `pause` between holds.
    pub(crate) fn wake_older<S: Sys>(
        gate: &Gate<WallWaiters, ObjectL, S>,
        at: &mut At<'_, Top>,
        mut read_latest: impl FnMut() -> WallVersion,
        mut pause: impl FnMut(&mut At<'_, Top>),
    ) {
        loop {
            let latest = read_latest();
            gate.with(at, |w, _| {
                if w.latest.is_older_than(latest) {
                    w.latest = latest;
                }
                w.budget = WallWaiters::CHUNK;
            });
            let done = gate.with(at, |w, _| {
                if wrong!(WallWalkStopsAtOneChunk) {
                    return true;
                }
                let done = w.budget > 0;
                if done {
                    w.budget = u32::MAX;
                }
                done
            });
            if done {
                return;
            }
            pause(at);
        }
    }
}
impl State for WallWaiters {
    type Shared = ();
    type Want = WallVersion;
    type Got = ();
    const NAME: &'static str = "wall clock";
    fn ready(&self, _: &(), want: &WallVersion) -> bool {
        if wrong!(WallNumberIgnored) {
            return false;
        }
        want.is_older_than(self.latest) && self.budget > 0
    }
    fn take(&mut self, _: &(), _: &WallVersion) {
        if self.budget != u32::MAX {
            self.budget = self.budget.saturating_sub(1);
        }
    }
    fn is_over(&self) -> bool {
        self.budget == 0
    }
}

/// One moment, on both clocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    /// Since the counter was 0. That never goes back on one CPU. Two may differ by as much as the host's do, a few dozen
    /// nanoseconds (#5028). A system call takes longer than that.
    pub since_zero: Duration,
    /// What the host's wall clock says, within what a [`Setting`] calls right enough. It goes back only if somebody has set the host's.
    pub wall: WallTime,
}
impl Now {
    /// What both clocks showed at their last step, for one that goes on only every `step`. Both do so at the same moment. So such a clock
    /// is never ahead of a fine one, and the steps of the wall clock begin anywhere in a second.
    #[must_use]
    pub fn at_the_last_step(self, step: Duration) -> Now {
        let Now { since_zero, wall } = self;
        let behind = since_zero.as_nanos().checked_rem(step.as_nanos());
        let behind = Duration::from_nanos_u128(behind.unwrap_or(0));
        if wrong!(ACoarseClockIsAhead) {
            let ahead = step.saturating_sub(behind);
            return Now {
                since_zero: since_zero.saturating_add(ahead),
                wall: wall.saturating_add(ahead),
            };
        }
        Now {
            since_zero: since_zero.saturating_sub(behind),
            wall: wall.saturating_sub(behind),
        }
    }
}
/// A moment that somebody waits for, by how long the counter has run then. No clock here shows a later one than 292 years after zero,
/// as far as a [`WallTime`] reaches. Whoever waits for longer waits until then.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Moment(Duration);
impl Moment {
    const LAST: Duration = Duration::from_nanos(i64::MAX.unsigned_abs());
    /// When the counter has run for so long.
    pub fn since_zero(time: Duration) -> Moment {
        Moment(time.min(Moment::LAST))
    }
}
/// How the counter becomes a time, as the host has said it.
#[derive(Clone, Copy)]
pub(crate) struct Times {
    /// Bare: how many ticks a second has, and it's never 0.
    pub(crate) hz: NonZeroU64,
    pub(crate) wall: &'static WallClock,
}
impl Times {
    pub(crate) fn new(record: &BootRecord, wall: &'static WallClock) -> Times {
        let mut hz = record.counter_hz;
        if wrong!(EveryClockIsSlow) {
            hz *= 2
        }
        Times {
            hz: must(
                NonZeroU64::new(hz),
                "the host says that the counter stands still",
            ),
            wall,
        }
    }
    /// The counter has been read already. The other way round, a CPU could find a setting, stay away for a second, and then read a time by it
    /// that all others have corrected meanwhile.
    fn at(&self, now: Ticks) -> Now {
        let setting = if wrong!(WallIsForgotten) {
            Setting::always(WallTime(0))
        } else {
            self.wall.get()
        };
        Now {
            since_zero: now.since_zero(self.hz),
            wall: setting.shows(now, self.hz),
        }
    }
}
impl<S: Sys> Kernel<S> {
    pub fn now(&self) -> Now {
        let mut now = S::A::now();
        if wrong!(EachCpuHasItsOwnTime) {
            // An hour, or a slow test would take as long as they are apart.
            now.0 += u64::from(S::A::cpu().id.0) * 3600 * self.times.hz.get()
        }
        self.times.at(now)
    }
    /// So much later than now.
    pub fn moment_after(&self, time: Duration) -> Moment {
        Moment::since_zero(self.now().since_zero.saturating_add(time))
    }
    /// When the wall clock shows this, by how it is set now. Whatever it shows already has passed.
    pub fn moment_on_the_wall(&self, wall: WallTime) -> Moment {
        let now = self.now();
        Moment::since_zero(now.since_zero.saturating_add(wall.since(now.wall)))
    }
    /// How long it is until then. `None` if it has come.
    pub fn left_until(&self, then: Moment) -> Option<Duration> {
        let left = then.0.checked_sub(self.now().since_zero)?;
        (!left.is_zero()).then_some(left)
    }
    /// When the wall clock reaches `wall`, together with the [`WallVersion`] that deadline was
    /// worked out with, using a single reading of the counter so a slowing or stepping clock
    /// cannot make a sleep end early.
    pub fn wall_deadline(&self, wall: WallTime) -> (WallDeadline, WallVersion) {
        let mut now = S::A::now();
        if wrong!(EachCpuHasItsOwnTime) {
            now.0 += u64::from(S::A::cpu().id.0) * 3600 * self.times.hz.get()
        }
        let (setting, version) = if wrong!(WallIsForgotten) {
            (Setting::always(WallTime(0)), WallVersion(0))
        } else {
            self.times.wall.get_versioned()
        };
        (setting.when(wall, now, self.times.hz), version)
    }
    /// Registers the calling thread as a wall-clock sleeper and executes the full fence pairing
    /// with the host's [`WallClock::has_waiters`]. Must be called before [`wall_deadline`](Self::wall_deadline).
    pub fn enter_wall_wait(&self) -> WallWaitGuard<'_> {
        self.times.wall.enter_wait();
        WallWaitGuard(self.times.wall)
    }
    /// The gate that wakes wall-clock sleepers when the host moves the wall clock ahead.
    pub fn wall_waiters(&self) -> &Gate<WallWaiters, ObjectL, S> {
        &self.wall_waiters
    }
    /// Enrols `thread` in [`Self::wall_waiters`] for `version`.
    pub fn enrol_wall_wait<H: carrick_sync::Level>(
        &self,
        at: &mut At<'_, H>,
        thread: &carrick_mem::Ref<crate::Thread<S>>,
        version: WallVersion,
    ) {
        self.wall_waiters
            .enrol(at, thread, |t: &crate::Thread<S>| &t.wall_node, version);
    }
    /// Withdraws `thread` from [`Self::wall_waiters`] and clears any pending [`crate::WALL_CLOCK_ALERT`].
    pub fn withdraw_wall_wait<H: carrick_sync::Level>(
        &self,
        at: &mut At<'_, H>,
        thread: &crate::Thread<S>,
    ) {
        let _ = self.wall_waiters.withdraw(at, &thread.wall_node);
        let _ = thread.word().take_alert(crate::WALL_CLOCK_ALERT);
    }
    /// Wakes all wall-clock sleepers in chunks of [`WallWaiters::CHUNK`] per lock hold, breathing
    /// between chunks so many sleepers never hold [`ObjectL`] for too long.
    pub(crate) fn wall_changed(&self, at: &mut At<'_, Top>) {
        WallWaiters::wake_older(
            &self.wall_waiters,
            at,
            || self.times.wall.version(),
            |at| S::pauses(&mut at.lend()),
        );
    }
    /// The tick at which it comes, for [`Until`](carrick_sync::Until). `None` if the counter never gets there.
    pub fn deadline(&self, then: Moment) -> Option<Ticks> {
        Ticks::after(then.0, self.times.hz)
    }
}
