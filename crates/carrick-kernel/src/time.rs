//! What time it is. The machine has one counter and one distance from there to the wall clock (`core.md` 10.3). Each personality
//! gives a time the form that its programs know, and none can set a clock. The host sets the wall clock now and then.
#![expect(
    clippy::disallowed_types,
    reason = "these are the wall clock's: its partner is the host, and `WallClock` has the order"
)]
use crate::{ClockPage, Cx, Kernel, Shows, Thread};
use carrick_arch::{Arch, Ticks};
use carrick_mem::Sys;
use carrick_sync::{At, Gate, ObjectL, Platform, State, Top};
use carrick_wire::{
    BootRecord, Setting, Shared, WallClock, WallDeadline, WallTime, WallVersion, must, wrong,
};
use core::{
    num::NonZeroU64,
    sync::atomic::{AtomicU32, AtomicU64},
    time::Duration,
};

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
    /// `None` at rest (no walk in progress). `Some(left)` during a `wake_older` walk, where `left`
    /// is how many more sleepers may be woken in this hold (`0` means this chunk's budget is spent).
    ///
    /// Bare: a count of waiters to wake in one hold.
    walking: Option<u32>,
    /// Number of `State::ready` checks made by `settle`/`enrol` (excludes debug-only `audit`).
    #[cfg(test)]
    looks: core::sync::atomic::AtomicUsize,
}
impl WallWaiters {
    pub(crate) const CHUNK: u32 = 32;
    pub(crate) fn new() -> Self {
        WallWaiters {
            latest: WallVersion(0),
            walking: None,
            #[cfg(test)]
            looks: core::sync::atomic::AtomicUsize::new(0),
        }
    }
    #[cfg(test)]
    pub(crate) fn take_looks(&self) -> usize {
        self.looks.swap(0, core::sync::atomic::Ordering::Relaxed)
    }
    fn is_ready(&self, want: &WallVersion) -> bool {
        if wrong!(WallNumberIgnored) {
            return false;
        }
        want.is_older_than(self.latest) && self.walking.is_none_or(|left| left > 0)
    }
    /// `true` if `version` is already older than this gate's `latest` setting, meaning a late
    /// waiter must re-read the setting instead of inserting into the sorted queue.
    pub fn is_older_than_latest(&self, version: WallVersion) -> bool {
        version.is_older_than(self.latest)
    }
    /// Enrols `owner` in `gate` only if `version` is not older than `gate`'s current `latest`.
    /// Returns `false` if the clock setting has already advanced past `version` so the caller
    /// re-reads the setting instead of inserting an old version into the sorted queue.
    #[must_use]
    pub(crate) fn enrol_if_current<
        O: carrick_sync::Observer<WallWaiters>,
        P: carrick_sync::Platform,
        H: carrick_sync::Level,
    >(
        gate: &Gate<WallWaiters, ObjectL, P>,
        at: &mut At<'_, H>,
        owner: &O::Ref,
        node: fn(&O) -> &carrick_sync::Node<WallWaiters, ObjectL, P>,
        version: WallVersion,
    ) -> bool {
        gate.enrol_if(at, owner, node, version, |w, want| {
            !w.is_older_than_latest(*want)
        })
    }
    /// Loops calling `read()` until `read()` returns `Err(done)` or `gate` accepts
    /// [`Self::enrol_if_current`] (re-reading whenever the clock setting has already advanced).
    /// Shared by `futex.rs` and the loom model so the refusal-retry rule lives in one place.
    pub(crate) fn arm_wait<O, P, H, T>(
        gate: &Gate<WallWaiters, ObjectL, P>,
        at: &mut At<'_, H>,
        owner: &O::Ref,
        node: fn(&O) -> &carrick_sync::Node<WallWaiters, ObjectL, P>,
        mut read: impl FnMut() -> Result<(WallVersion, T), T>,
    ) -> T
    where
        O: carrick_sync::Observer<WallWaiters>,
        P: carrick_sync::Platform,
        H: carrick_sync::Level,
    {
        loop {
            match read() {
                Err(done) => return done,
                Ok((version, out)) => {
                    if Self::enrol_if_current(gate, at, owner, node, version)
                        || wrong!(WallRefusalIgnored)
                    {
                        return out;
                    }
                }
            }
        }
    }
    /// Wakes all waiters whose [`WallVersion`] is older than `read_latest()` in chunks of
    /// [`Self::CHUNK`] per lock hold, calling `pause` between holds.
    pub(crate) fn wake_older<P: carrick_sync::Platform>(
        gate: &Gate<WallWaiters, ObjectL, P>,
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
                w.walking = Some(WallWaiters::CHUNK);
            });
            let done = gate.with(at, |w, _| {
                if wrong!(WallWalkStopsAtOneChunk) {
                    w.walking = Some(0);
                    return true;
                }
                let done = w.walking.is_none_or(|left| left > 0);
                if done {
                    w.walking = None;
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
    const SORTED: bool = true;
    fn cmp_want(a: &WallVersion, b: &WallVersion) -> core::cmp::Ordering {
        if a.is_older_than(*b) {
            core::cmp::Ordering::Less
        } else if b.is_older_than(*a) {
            core::cmp::Ordering::Greater
        } else {
            core::cmp::Ordering::Equal
        }
    }
    fn ready(&self, _: &(), want: &WallVersion) -> bool {
        #[cfg(test)]
        self.looks
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        self.is_ready(want)
    }
    fn ready_for_audit(&self, _: &(), want: &WallVersion) -> bool {
        self.is_ready(want)
    }
    fn take(&mut self, _: &(), _: &WallVersion) {
        if let Some(left) = &mut self.walking {
            *left = left.saturating_sub(1);
        }
    }
    fn is_over(&self) -> bool {
        if wrong!(WallWaitersNeverOver) {
            return false;
        }
        self.walking.is_none_or(|left| left == 0)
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
pub struct Moment(pub(crate) Duration);
impl Moment {
    /// No time that a program gives is longer, and none is later.
    pub const LAST: Duration = Duration::from_nanos(i64::MAX.unsigned_abs());
    /// When the counter has run for so long.
    pub fn since_zero(time: Duration) -> Moment {
        Moment(time.min(Moment::LAST))
    }
    /// How long it is from `now` until then. `None` if it has come.
    pub fn left_from(self, now: Moment) -> Option<Duration> {
        let left = self.0.checked_sub(now.0)?;
        (!left.is_zero()).then_some(left)
    }
    /// So much later.
    pub fn and(self, time: Duration) -> Moment {
        Moment::since_zero(self.0.saturating_add(time))
    }
    /// The next time that is still to come `now`, if something comes at this moment, and after that again and again, so long after the one before.
    /// However many have been missed, the ones to come keep the beat.
    pub fn next_beat(self, Moment(now): Moment, every: Duration) -> Moment {
        let Some(late) = now.checked_sub(self.0) else {
            return self;
        };
        if wrong!(ALateBeatIsANewOne) {
            return Moment::since_zero(now.saturating_add(every));
        }
        let every = every.min(Moment::LAST);
        // Both fit: no moment is later than the last one.
        let nanos = |time: Duration| u64::try_from(time.as_nanos()).unwrap_or(u64::MAX);
        let into = nanos(late).checked_rem(nanos(every)).unwrap_or(0);
        let rest = every.saturating_sub(Duration::from_nanos(into));
        Moment::since_zero(now.saturating_add(rest))
    }
    /// Something comes at this moment, and after that again and again, so long after the one before. How often it has come again until `now`.
    ///
    /// Bare: a count of times.
    pub fn beats_until(self, Moment(now): Moment, every: Duration) -> u64 {
        let nanos = |time: Duration| u64::try_from(time.as_nanos()).unwrap_or(u64::MAX);
        let since = now.saturating_sub(self.0);
        nanos(since).checked_div(nanos(every)).unwrap_or(0)
    }
}
/// How the counter becomes a time, as the host has said it.
///
/// The model has other atomics.
pub(crate) struct Times<N: 'static = AtomicU32, W: 'static = AtomicU64> {
    /// Bare: how many ticks a second has, and it's never 0.
    pub(crate) hz: NonZeroU64,
    pub(crate) wall: &'static WallClock<N, W>,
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
}
impl<N: Shared<u32>, W: Shared<u64>> Times<N, W> {
    /// The counter has been read already. The other way round, a CPU could find a setting, stay away for a second, and then read a time by it
    /// that all others have corrected meanwhile.
    pub(crate) fn at(&self, now: Ticks) -> Now {
        self.at_with_version(now).0
    }
    /// The same, and by which setting of the wall clock. They are read as one, so nobody takes an old time for one by a new setting.
    pub(crate) fn at_with_version(&self, now: Ticks) -> (Now, WallVersion) {
        let (mut setting, version) = if wrong!(SettingAndVersionAreReadApart) {
            (self.wall.get(), self.wall.version())
        } else {
            self.wall.get_versioned()
        };
        if wrong!(WallIsForgotten) {
            setting = Setting::always(WallTime(0))
        }
        let now = Now {
            since_zero: now.since_zero(self.hz),
            wall: setting.shows(now, self.hz),
        };
        (now, version)
    }
    /// So much later than now, for a program that may have a page with the time. If it has, it never begins before what the program has read
    /// there, or it would be over too early by the page.
    pub(crate) fn moment_after<P: Platform, F: Shows + ?Sized>(
        &self,
        page: Option<&ClockPage<P, F>>,
        now: Ticks,
        time: Duration,
    ) -> Moment {
        // It's over whatever the time is. If it were a moment that has just come, each of them would have the page written.
        if page.is_some() && time.is_zero() && !wrong!(NoTimeAtAllIsAMoment) {
            return Moment(Duration::ZERO);
        }
        let page = page.filter(|_| !wrong!(ASleepBeginsAtItsOwnCounter));
        let now = page.map_or(now, |page| page.now(now));
        Moment::since_zero(now.since_zero(self.hz).saturating_add(time))
    }
}
impl<S: Sys> Cx<'_, S> {
    /// What time it is. If the program has a page with the time, this is never earlier than what it has read there.
    pub fn now(&self) -> Now {
        self.kernel().times.at(self.thread().counter())
    }
    /// So much later than [`now`](Self::now), for a wait of this program.
    pub fn moment_after(&self, time: Duration) -> Moment {
        let (kernel, page) = (self.kernel(), &self.process().clock);
        kernel
            .times
            .moment_after(page.as_deref(), kernel.counter(), time)
    }
    /// How long it is until then. `None` if it has come. If the program has read that moment in its page, or a later one, it has.
    pub fn left_until(&self, then: Moment) -> Option<Duration> {
        let kernel = self.kernel();
        let now = if wrong!(AMomentInThePageHasntCome) {
            kernel.counter()
        } else {
            self.thread().counter()
        };
        let left = then.0.checked_sub(now.since_zero(kernel.times.hz));
        let left = left.filter(|left| !left.is_zero());
        if left.is_none() {
            self.thread().has_heard(|| kernel.deadline(then))
        }
        left
    }
    /// When the wall clock reaches `wall` for this program, and by which setting: [`Kernel::arm_wall_wait`] asks the same.
    pub fn wall_deadline(&self, wall: WallTime) -> (WallDeadline, WallVersion) {
        self.kernel().wall_deadline(self.thread(), wall)
    }
}
impl<S: Sys> Thread<S> {
    /// This CPU's counter, for the thread that runs here. If its program has a page with the time, this is never less than what it has read
    /// there. Whatever the kernel tells a program about the time begins with this.
    fn counter(&self) -> Ticks {
        let now = self.kernel().counter();
        let program = self.program.as_ref();
        let page = program.and_then(|program| program.process.clock.as_ref());
        page.map_or(now, |page| page.now(now))
    }
    /// Its program hears now that this tick has come. So the container's page has to be as late, before any of its programs goes on.
    fn has_heard(&self, tick: impl FnOnce() -> Option<Ticks>) {
        let container = (self.program.as_ref()).map(|program| program.process.container());
        if let Some(owed) = container.map(|container| container.owed())
            && owed.latest().is_some()
            && !wrong!(NobodyNotesWhoAsks)
            && let Some(tick) = tick()
        {
            owed.has_come(tick)
        }
    }
}
impl<S: Sys> Kernel<S> {
    pub fn now(&self) -> Now {
        self.times.at(self.counter())
    }
    fn counter(&self) -> Ticks {
        let mut now = S::A::now();
        if wrong!(EachCpuHasItsOwnTime) {
            // An hour, or a slow test would take as long as they are apart.
            now.0 += u64::from(S::A::cpu().id.0) * 3600 * self.times.hz.get()
        }
        now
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
    /// Something comes at `then`, and after that again and again, so long after the one before. The next time that is still to come. However many
    /// have been missed, the ones to come keep the beat.
    pub fn next_beat(&self, then: Moment, every: Duration) -> Moment {
        then.next_beat(self.moment_after(Duration::ZERO), every)
    }
    /// How long it is until then. `None` if it has come.
    pub fn left_until(&self, then: Moment) -> Option<Duration> {
        then.left_from(self.moment_after(Duration::ZERO))
    }
    /// When the wall clock reaches `wall`, together with the [`WallVersion`] that deadline was
    /// worked out with, using a single reading of the counter so a slowing or stepping clock
    /// cannot make a sleep end early. If `thread`'s program has read a time in its page, then that one has come.
    fn wall_deadline(&self, thread: &Thread<S>, wall: WallTime) -> (WallDeadline, WallVersion) {
        let now = if wrong!(AWallTimeInThePageHasntCome) {
            self.counter()
        } else {
            thread.counter()
        };
        let (setting, version) = if wrong!(WallIsForgotten) {
            (Setting::always(WallTime(0)), WallVersion(0))
        } else {
            self.times.wall.get_versioned()
        };
        let when = setting.when(wall, now, self.times.hz);
        if when == WallDeadline::Reached {
            thread.has_heard(|| Some(now))
        }
        (when, version)
    }
    /// Registers the calling thread as a wall-clock sleeper and executes the full fence pairing
    /// with the host's [`WallClock::has_waiters`]. Must be called before [`Cx::wall_deadline`].
    pub fn enter_wall_wait(&self) -> WallWaitGuard<'_> {
        self.times.wall.enter_wait();
        WallWaitGuard(self.times.wall)
    }
    /// The gate that wakes wall-clock sleepers when the host moves the wall clock ahead.
    pub fn wall_waiters(&self) -> &Gate<WallWaiters, ObjectL, S> {
        &self.wall_waiters
    }
    /// Enrols `thread` in [`Self::wall_waiters`] for `version` if `version` is not already older
    /// than the gate's `latest`. Returns `false` if the caller must re-read the wall clock setting.
    #[must_use]
    pub fn enrol_wall_wait<H: carrick_sync::Level>(
        &self,
        at: &mut At<'_, H>,
        thread: &carrick_mem::Ref<Thread<S>>,
        version: WallVersion,
    ) -> bool {
        WallWaiters::enrol_if_current(
            &self.wall_waiters,
            at,
            thread,
            |t: &Thread<S>| &t.wall_node,
            version,
        )
    }
    /// Computes the wall-clock deadline for `wall` and enrols the running `thread` in [`Self::wall_waiters`]
    /// with the matching version, re-reading if the setting advanced before the lock was taken.
    pub fn arm_wall_wait<H: carrick_sync::Level>(
        &self,
        at: &mut At<'_, H>,
        thread: &carrick_mem::Ref<Thread<S>>,
        wall: WallTime,
    ) -> WallDeadline {
        WallWaiters::arm_wait(
            &self.wall_waiters,
            at,
            thread,
            |t: &Thread<S>| &t.wall_node,
            || {
                let (deadline, version) = self.wall_deadline(thread, wall);
                if matches!(deadline, WallDeadline::Reached) {
                    Err(deadline)
                } else {
                    Ok((version, deadline))
                }
            },
        )
    }
    /// Withdraws `thread` from [`Self::wall_waiters`] and clears any pending [`crate::WALL_CLOCK_ALERT`].
    pub fn withdraw_wall_wait<H: carrick_sync::Level>(
        &self,
        at: &mut At<'_, H>,
        thread: &Thread<S>,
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

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_sync::{
        AlarmIs, ChangeL, Drain, DrainList, Keep, MaySleep, Node, Observer, Platform, RawLock,
        Spin, Timers,
    };
    use core::{
        cell::{Cell, UnsafeCell},
        ops::Deref,
        sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering::Relaxed},
    };
    use std::{sync::Arc, vec::Vec};

    /// It comes at 10 seconds, and then every three.
    #[test]
    fn a_late_beat_keeps_its_time() {
        let seconds = Duration::from_secs;
        let next = |now| Moment::since_zero(seconds(10)).next_beat(now, seconds(3));
        let nano = Duration::from_nanos(1);
        for (now, then) in [
            (seconds(0), 10),
            (seconds(10) - nano, 10),
            // It comes just now, so the next one is meant.
            (seconds(10), 13),
            (seconds(12), 13),
            (seconds(13) - nano, 13),
            (seconds(13), 16),
            // Some have been missed.
            (seconds(3_600), 3_601),
        ] {
            let then = Moment::since_zero(seconds(then));
            let now = Moment::since_zero(now);
            assert_eq!(next(now), then, "the next one after {now:?}");
        }
        let last = Moment::since_zero(Duration::MAX);
        assert_eq!(
            last.next_beat(last, Duration::MAX),
            last,
            "no moment is later"
        );
    }

    /// With 1,000 sleepers enrolled, an idle hold that changes nothing looks at 0 sleepers (`is_over() == true`),
    /// and `wake_older` wakes all 1,000 in bounded portions of 32 without walking the queue on its final settle.
    #[test]
    fn a_thousand_sleepers_are_not_walked_at_rest() {
        std::thread_local! {
            static LIST: DrainList = const { DrainList::new() };
        }
        struct Alone;
        struct Held(Cell<bool>);
        impl RawLock for Held {
            const ONE: bool = false;
            fn new() -> Self {
                Held(Cell::new(false))
            }
            unsafe fn hold<R>(&self, f: impl FnOnce() -> R) -> R {
                assert!(!self.0.replace(true), "it is held already");
                let r = f();
                self.0.set(false);
                r
            }
            fn has_a_line(&self) -> bool {
                unreachable!("there is one CPU")
            }
        }
        // SAFETY: single-threaded test; nobody parks.
        unsafe impl Platform for Alone {
            type U64 = AtomicU64;
            type Ptr<T> = AtomicPtr<T>;
            type Cell<T> = UnsafeCell<T>;
            type Lock<L: Spin> = Held;
            type Seat = ();
            unsafe fn switch_away<H: MaySleep>(
                _: &(),
                _: &mut At<'_, H>,
                _: impl FnOnce() -> bool,
            ) {
                unreachable!("somebody sleeps")
            }
            unsafe fn queue(_: *const (), _: &mut At<'_, Drain>) {
                unreachable!("somebody slept")
            }
            fn nudge(_: &()) {}
            unsafe fn drain_list<R>(f: impl FnOnce(&DrainList) -> R) -> R {
                LIST.with(f)
            }
            fn clock() -> &'static Timers<Alone> {
                unreachable!("somebody asks for a clock")
            }
            fn time_was_set(_: &Timers<Alone>, _: AlarmIs) {}
            fn pauses_in_a_wait(_: &mut At<'_, ChangeL>) {}
            fn try_again(_: u32) -> bool {
                false
            }
        }
        struct Ref<T>(Arc<T>);
        impl<T> Clone for Ref<T> {
            fn clone(&self) -> Self {
                Ref(self.0.clone())
            }
        }
        impl<T> Deref for Ref<T> {
            type Target = T;
            fn deref(&self) -> &T {
                &self.0
            }
        }
        // SAFETY: `Arc::into_raw`/`Arc::from_raw` keep the object pinned in place.
        unsafe impl<T: Send + Sync> Keep<T> for Ref<T> {
            fn into_raw(self) -> core::ptr::NonNull<T> {
                // SAFETY: `Arc::into_raw` is always non-null.
                unsafe { core::ptr::NonNull::new_unchecked(Arc::into_raw(self.0).cast_mut()) }
            }
            unsafe fn from_raw(raw: core::ptr::NonNull<T>) -> Self {
                // SAFETY: paired with `into_raw`.
                Ref(unsafe { Arc::from_raw(raw.as_ptr()) })
            }
        }
        struct Counted {
            id: usize,
            woken: Arc<AtomicUsize>,
            just_woken: Arc<std::sync::Mutex<Vec<usize>>>,
            node: Node<WallWaiters, ObjectL, Alone>,
        }
        impl Observer<WallWaiters> for Counted {
            type Ref = Ref<Self>;
            fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, (): ()) {
                this.woken.fetch_add(1, Relaxed);
                this.just_woken.lock().expect("lock").push(this.id);
            }
        }
        let drain = || {
            // SAFETY: top-level drain in single-threaded test.
            #[expect(clippy::disallowed_methods, reason = "here a stack begins")]
            let mut at = unsafe { At::<Top>::enter() };
            LIST.with(|list| while list.run(&mut at.lend()) {});
        };
        // SAFETY: single-threaded test.
        #[expect(clippy::disallowed_methods, reason = "here a stack begins")]
        let mut at = unsafe { At::<Top>::enter() };
        let gate: Gate<WallWaiters, ObjectL, Alone> = Gate::new(WallWaiters::new());
        let woken = Arc::new(AtomicUsize::new(0));
        let just_woken = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut nodes = Vec::with_capacity(1000);
        for id in 0..1000 {
            let c = Ref(Arc::new(Counted {
                id,
                woken: woken.clone(),
                just_woken: just_woken.clone(),
                node: Node::new(),
            }));
            gate.enrol(&mut at, &c, |it: &Counted| &it.node, WallVersion(0));
            nodes.push(c);
        }
        let _ = gate.with(&mut at, |w, _| w.take_looks());
        let idle_looks = gate.with(&mut at, |w, _| w.take_looks());
        let mut pauses = 0usize;
        let mut max_looks = 0usize;
        let mut checked_late = false;
        let late_node = Ref(Arc::new(Counted {
            id: 1000,
            woken: woken.clone(),
            just_woken: just_woken.clone(),
            node: Node::new(),
        }));
        WallWaiters::wake_older(
            &gate,
            &mut at,
            || WallVersion(1),
            |at| {
                let hold_looks = gate.with(at, |w, _| w.take_looks());
                max_looks = max_looks.max(hold_looks);
                drain();
                let batch: Vec<usize> = core::mem::take(&mut *just_woken.lock().expect("lock"));
                for id in batch {
                    let c = &nodes[id];
                    let ok = WallWaiters::enrol_if_current(
                        &gate,
                        at,
                        c,
                        |it: &Counted| &it.node,
                        WallVersion(1),
                    );
                    assert!(ok, "re-enrolling with the new version must succeed");
                }
                if !checked_late && woken.load(Relaxed) >= 960 {
                    checked_late = true;
                    let stale_ok = WallWaiters::enrol_if_current(
                        &gate,
                        at,
                        &late_node,
                        |it: &Counted| &it.node,
                        WallVersion(0),
                    );
                    assert!(!stale_ok, "late stale waiter must be rejected");
                    assert_eq!(gate.withdraw(at, &late_node.node), None);
                }
                let _ = gate.with(at, |w, _| w.take_looks());
                pauses += 1;
            },
        );
        assert!(checked_late, "test must exercise a late stale waiter");
        let last_looks = gate.with(&mut at, |w, _| w.take_looks());
        max_looks = max_looks.max(last_looks);
        drain();
        let got_woken = woken.load(Relaxed);
        for c in &nodes {
            let _ = gate.withdraw(&mut at, &c.node);
        }
        drain();
        // Only now, with nobody enrolled: a gate that goes away with sleepers stops the whole program, and nobody would hear why.
        assert_eq!(idle_looks, 0, "idle hold walked the wall-clock queue");
        assert_eq!(got_woken, 1000, "all 1,000 sleepers wake");
        assert_eq!(pauses, 31, "1,000 sleepers take 32 chunks (31 pauses)");
        assert!(
            max_looks <= WallWaiters::CHUNK as usize + 1,
            "longest hold looked at {max_looks} sleepers (limit {})",
            WallWaiters::CHUNK + 1
        );
    }
}
