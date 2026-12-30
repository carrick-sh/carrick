//! What time it is. The machine has one counter and one distance from there to the wall clock (`core.md` 10.3). Each personality
//! gives a time the form that its programs know, and none can set a clock. The host sets the wall clock now and then.
#![expect(
    clippy::disallowed_types,
    reason = "these are the wall clock's: its partner is the host, and `WallClock` has the order"
)]
use crate::{ByTheWall, ClockPage, Cx, Kernel, Shows, Thread};
use carrick_arch::{Arch, Ticks};
use carrick_mem::Sys;
use carrick_sync::{At, Platform, Top};
use carrick_wire::{BootRecord, Setting, Shared, WallClock, WallTime, WallVersion, must, wrong};
use core::{
    num::NonZeroU64,
    sync::atomic::{AtomicU32, AtomicU64},
    time::Duration,
};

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
    /// See [`Kernel::next_beat`]. It's so late now.
    fn next_beat(self, now: Duration, every: Duration) -> Moment {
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
}
/// How the counter becomes a time, as the host has said it.
///
/// The model has other atomics.
pub(crate) struct Times<N: 'static = AtomicU32, W: 'static = AtomicU64> {
    /// Bare: how many ticks a second has, and it's never 0.
    pub(crate) hz: NonZeroU64,
    pub(crate) wall: &'static WallClock<N, W>,
}
impl<N, W> Clone for Times<N, W> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<N, W> Copy for Times<N, W> {}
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
    /// For a wait of this program until the wall clock shows `wall`. If the program has read that time in its page, then it has come.
    pub fn by_the_wall(&self, wall: WallTime) -> ByTheWall<S> {
        let (kernel, thread) = (self.kernel(), self.thread());
        let now = if wrong!(AWallTimeInThePageHasntCome) {
            kernel.counter()
        } else {
            thread.counter()
        };
        let has_come = kernel.times.at(now).wall >= wall;
        if has_come {
            thread.has_heard(|| Some(now))
        }
        ByTheWall::new(kernel.wall, (!has_come).then_some(wall))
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
        then.next_beat(self.now().since_zero, every)
    }
    /// How long it is until then. `None` if it has come.
    pub fn left_until(&self, then: Moment) -> Option<Duration> {
        let left = then.0.checked_sub(self.now().since_zero)?;
        (!left.is_zero()).then_some(left)
    }
    /// The host has set its wall clock ahead, or makes it faster for a while. Whoever sleeps by it may have to wake sooner.
    pub(crate) fn wall_changed(&self, at: &mut At<'_, Top>) {
        self.wall.the_clock_was_set(&mut at.lend())
    }
    /// The tick at which it comes, for [`Until`](carrick_sync::Until). `None` if the counter never gets there.
    pub fn deadline(&self, then: Moment) -> Option<Ticks> {
        Ticks::after(then.0, self.times.hz)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            assert_eq!(next(now), then, "the next one after {now:?}");
        }
        let last = Moment::since_zero(Duration::MAX);
        assert_eq!(
            last.next_beat(Moment::LAST, Duration::MAX),
            last,
            "no moment is later"
        );
    }
}
