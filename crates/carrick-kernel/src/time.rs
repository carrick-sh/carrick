//! What time it is. The machine has one counter and one distance from there to the wall clock (`core.md` 10.3). Each personality
//! gives a time the form that its programs know, and none can set a clock. The host sets the wall clock now and then.
use crate::Kernel;
use carrick_arch::{Arch, Ticks};
use carrick_mem::Sys;
use carrick_wire::{BootRecord, Setting, WallClock, WallTime, must, wrong};
use core::{num::NonZeroU64, time::Duration};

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
    /// The tick at which it comes, for [`Until`](carrick_sync::Until). `None` if the counter never gets there.
    pub fn deadline(&self, then: Moment) -> Option<Ticks> {
        Ticks::after(then.0, self.times.hz)
    }
}
