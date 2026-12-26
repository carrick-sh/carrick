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
}
