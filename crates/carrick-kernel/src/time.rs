//! What time it is. The machine has one counter and one distance from there to the wall clock (`core.md` 10.3). Each personality
//! gives a time the form that its programs know, and none can set a clock. The host sets the wall clock now and then.
use crate::Kernel;
use carrick_arch::{Arch, Ticks};
use carrick_mem::Sys;
use carrick_sync::{
    At, Clock, Current, Drain, Ended, Gate, Keep, Law, Level, Locked, MayWaitForever, Node, ObjectL,
    Observer, Others, Platform, Spin, State, TimerL, Timers, Top, Until, Watch, WatchL, Won,
    wait_any_of,
};
use carrick_wire::{
    BootRecord, Setting, WallClock, WallDeadline, WallTime, must, wrong,
};
use core::{num::NonZeroU64, pin::pin, time::Duration};

/// Registers a thread as a wall-clock sleeper in [`WallClock`] for the duration of its wait.
/// Dropping this guard decrements the waiter count.
pub struct WallWaitGuard<'a>(&'a WallClock);
impl Drop for WallWaitGuard<'_> {
    fn drop(&mut self) {
        self.0.leave_wait();
    }
}

/// The wall clock as a gate: whoever waits for a time on it waits here, in the order of their times. If somebody sets the clock, nobody
/// here wakes for that. Only [`WallTimes`]' one alarm moves.
pub struct Wall {
    /// What the clock showed when somebody looked last. It may go back.
    now: WallTime,
    /// Bare: how many may still go in this hold.
    left: u32,
}
impl State for Wall {
    type Shared = ();
    type Want = WallTime;
    type Got = ();
    const NAME: &'static str = "the wall clock";
    const SORTED: bool = true;
    fn cmp_want(a: &WallTime, b: &WallTime) -> core::cmp::Ordering {
        a.cmp(b)
    }
    fn ready(&self, _: &(), want: &WallTime) -> bool {
        self.left > 0 && self.now >= *want
    }
    fn take(&mut self, _: &(), _: &WallTime) {
        self.left = self.left.saturating_sub(1)
    }
    fn is_over(&self) -> bool {
        self.left == 0
    }
}
/// How the wall clock is read, and which tick a time on it is.
pub trait Reads: Send + Sync + 'static {
    fn shows(&self) -> WallTime;
    fn when(&self, wall: WallTime) -> WallDeadline;
}
/// Everybody who waits for a time on the wall clock, and the one alarm that rings for the first of them.
pub struct WallTimes<C: Reads, P: Platform> {
    pub(crate) gate: Gate<Wall, ObjectL, P>,
    clock: C,
    set: Locked<Set<P>, WatchL, P>,
    pub(crate) node: Node<Clock, TimerL, P>,
}
/// When the alarm rings, and at which CPU's clock it waits. It may ring too early, and then it is set again.
pub(crate) struct Set<P: Platform>(Option<(Ticks, &'static Timers<P>)>);
impl<P: Platform> Law for Set<P> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// It's never freed.
pub struct ForEver<T: 'static>(&'static T);
impl<T> Clone for ForEver<T> {
    fn clone(&self) -> Self {
        ForEver(self.0)
    }
}
impl<T> core::ops::Deref for ForEver<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.0
    }
}
// SAFETY: it's there for ever, so there is nothing to count.
unsafe impl<T: Sync> Keep<T> for ForEver<T> {
    fn into_raw(self) -> core::ptr::NonNull<T> {
        self.0.into()
    }
    unsafe fn from_raw(raw: core::ptr::NonNull<T>) -> Self {
        // SAFETY: it came from a `&'static`.
        ForEver(unsafe { raw.as_ref() })
    }
}
impl<C: Reads, P: Platform> Observer<Clock> for WallTimes<C, P> {
    type Ref = ForEver<Self>;
    fn granted(this: &ForEver<Self>, at: &mut At<'_, Drain>, (): ()) {
        this.0.reckons(at, true)
    }
}
impl<C: Reads, P: Platform> WallTimes<C, P> {
    /// So many go in one hold.
    pub(crate) const CHUNK: u32 = 32;
    pub(crate) fn new(clock: C) -> Self {
        WallTimes {
            gate: Gate::new(Wall {
                now: WallTime(i64::MIN),
                left: 0,
            }),
            clock,
            set: Locked::new(Set(None)),
            node: Node::new(),
        }
    }
    /// For the idle check.
    pub(crate) fn rings_at<H: Level>(&self, at: &mut At<'_, H>) -> Option<&'static Timers<P>> {
        self.set.with(at, |set, _| set.0.map(|(_, clock)| clock))
    }
    /// Lets go whoever's time has come, and sets the alarm for the next one. Right whoever calls it, and however often: after somebody has
    /// joined or left, once the clock was set, and as the alarm rings.
    pub(crate) fn reckons<H: Level>(&'static self, at: &mut At<'_, H>, has_rung: bool) {
        self.set.with(at, |set, at| {
            let now = self.clock.shows();
            self.gate.with(at, |wall, _| {
                wall.now = now;
                wall.left = Self::CHUNK
            });
            let first = self.gate.first(at);
            let rings = match first.map(|first| self.clock.when(first)) {
                None | Some(WallDeadline::Never) => None,
                // More than go in one hold. The others go at the next drain point.
                Some(WallDeadline::Reached) => Some(Ticks(0)),
                Some(WallDeadline::At(tick)) => Some(tick),
            };
            if !has_rung && let (Some((old, _)), Some(rings)) = (&set.0, rings) && *old <= rings {
                return;
            }
            if let Some((_, clock)) = set.0.take() {
                let _ = clock.withdraw(at, &self.node);
            }
            if let Some(rings) = rings {
                let clock = P::clock();
                clock.enrol(at, &ForEver(self), |all: &Self| &all.node, rings);
                set.0 = Some((rings, clock))
            }
        })
    }
}
/// The machine's own.
pub struct TheWall<S>(Times, core::marker::PhantomData<fn() -> S>);
impl<S: Sys> Reads for TheWall<S> {
    fn shows(&self) -> WallTime {
        self.0.at(S::A::now()).wall
    }
    fn when(&self, wall: WallTime) -> WallDeadline {
        self.0.wall.get().when(wall, S::A::now(), self.0.hz)
    }
}
impl<S> TheWall<S> {
    pub(crate) fn new(times: Times) -> Self {
        TheWall(times, core::marker::PhantomData)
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
    /// So long is this many ticks of the counter.
    pub fn time_of(&self, ticks: Ticks) -> Duration {
        ticks.since_zero(self.times.hz)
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
    /// Waits at `gate`, and until the wall clock shows `wall`.
    pub fn wait_until_wall<T: State, L: Spin, H: MayWaitForever, E>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        gate: &Gate<T, L, S>,
        until: Until,
        wall: WallTime,
        want: impl FnOnce(&mut T, &mut At<'_, L>) -> Result<T::Want, E>,
    ) -> Result<Result<T::Got, Ended>, E> {
        self.times.wall.enter_wait();
        let _guard = WallWaitGuard(self.times.wall);
        let all = self.wall_times;
        let watch = pin!(Watch::new(&all.gate, me, wall));
        let others = Others {
            set: &[watch.as_ref()],
            joined: &|at| all.reckons(at, false),
        };
        let done = gate.wait_or_any(at, me, until, others, want);
        // Else a machine that waits for nothing would have an alarm.
        all.reckons(at, false);
        Ok(done?.and_then(|won| match won {
            Won::This(got) => Ok(got),
            Won::Another(_) => Err(Ended::TimedOut),
        }))
    }
    /// Sleeps until the wall clock shows `wall`.
    pub fn sleep_until_wall(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        until: Until,
        wall: WallTime,
    ) -> Result<(), Ended> {
        self.times.wall.enter_wait();
        let _guard = WallWaitGuard(self.times.wall);
        let all = self.wall_times;
        let watch = pin!(Watch::new(&all.gate, me, wall));
        let others = Others {
            set: &[watch.as_ref()],
            joined: &|at| all.reckons(at, false),
        };
        let done = wait_any_of(at, me, others, until);
        all.reckons(at, false);
        done.map(|_| ())
    }
    /// The host has set the wall clock.
    pub(crate) fn wall_changed(&self, at: &mut At<'_, Top>) {
        self.wall_times.reckons(at, false)
    }
    /// The tick at which it comes, for [`Until`](carrick_sync::Until). `None` if the counter never gets there.
    pub fn deadline(&self, then: Moment) -> Option<Ticks> {
        Ticks::after(then.0, self.times.hz)
    }
}

