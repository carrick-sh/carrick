//! What time it is. The machine has one counter and one distance from there to the wall clock (`core.md` 10.3). Each personality
//! gives a time the form that its programs know, and none can set a clock.
use crate::Kernel;
use carrick_arch::{Arch, Ticks};
use carrick_mem::Sys;
use carrick_wire::{BootRecord, WallTime, must, wrong};
use core::{num::NonZeroU64, time::Duration};

/// One moment, on both clocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    /// Since the counter was 0. That never goes back on one CPU. Two may differ by as much as the host's do, a few dozen
    /// nanoseconds (#5028). A system call takes longer than that.
    pub since_zero: Duration,
    /// As right as the host's wall clock was when the machine began. If somebody sets that later, or the host sleeps, nobody
    /// here notices.
    pub wall: WallTime,
}
/// When a wait is over, as a program says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Moment {
    /// So long after now.
    FromNow(Duration),
    /// So long after the counter was 0.
    SinceZero(Duration),
    /// So long after 1970. Nobody here can set that clock, so it's one tick for as long as the machine lives.
    OnTheWall(Duration),
}
/// How the counter becomes a time, as the host has said it.
#[derive(Clone, Copy)]
pub(crate) struct Times {
    /// Bare: how many ticks a second has, and it's never 0.
    pub(crate) hz: NonZeroU64,
    pub(crate) wall_at_zero: WallTime,
}
impl Times {
    pub(crate) fn new(record: &BootRecord) -> Times {
        let mut hz = record.counter_hz;
        if wrong!(EveryClockIsSlow) {
            hz *= 2
        }
        Times {
            hz: must(
                NonZeroU64::new(hz),
                "the host says that the counter stands still",
            ),
            wall_at_zero: record.wall,
        }
    }
    fn at(&self, now: Ticks) -> Now {
        let since_zero = now.since_zero(self.hz);
        let zero = if wrong!(WallIsForgotten) {
            WallTime(0)
        } else {
            self.wall_at_zero
        };
        Now {
            since_zero,
            wall: zero.saturating_add(since_zero),
        }
    }
    fn tick_at(&self, now: Ticks, when: Moment) -> Ticks {
        let since_zero = match when {
            Moment::FromNow(time) if wrong!(ASleepBeginsWithTheMachine) => time,
            Moment::FromNow(time) => now.since_zero(self.hz).saturating_add(time),
            Moment::SinceZero(time) => time,
            Moment::OnTheWall(time) if wrong!(TheWallBeginsWithTheMachine) => time,
            Moment::OnTheWall(time) => {
                let WallTime(zero) = self.wall_at_zero;
                let zero_is = Duration::from_nanos(zero.unsigned_abs());
                if zero < 0 {
                    time.saturating_add(zero_is)
                } else {
                    time.saturating_sub(zero_is)
                }
            }
        };
        Ticks::after(since_zero, self.hz)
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
    /// The first tick at which it's as late as that. One that has passed already is as good as now.
    pub fn tick_at(&self, when: Moment) -> Ticks {
        self.times.tick_at(S::A::now(), when)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Three ways to say when a wait is over, on a machine whose counter was 0 at some moment before 1970 or after it.
    #[test]
    fn a_moment_is_one_tick() {
        const HZ: NonZeroU64 = NonZeroU64::new(1_000).unwrap();
        let secs = Duration::from_secs;
        for (zero, wall) in [(0, 10), (4, 6), (-5, 15), (10, 0), (11, 0)] {
            let times = Times {
                hz: HZ,
                wall_at_zero: WallTime(zero * 1_000_000_000),
            };
            let tick = |when| times.tick_at(Ticks(7_000), when);
            let begins = "a sleep begins now";
            assert_eq!(tick(Moment::FromNow(secs(10))), Ticks(17_000), "{begins}");
            assert_eq!(tick(Moment::SinceZero(secs(10))), Ticks(10_000));
            let on_the_wall = tick(Moment::OnTheWall(secs(10)));
            assert_eq!(
                on_the_wall,
                Ticks(wall * 1_000),
                "the counter was 0 at {zero} s"
            );
        }
    }
}
