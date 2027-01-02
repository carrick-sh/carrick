//! The timer behind a timerfd_create(2), and who waits for it.
//!
//! **It's a gate, as an eventfd's number is, and a clock opens it.** Whoever reads takes all times that have come, in the hold that lets it go. A `poll`
//! sleeps there too and takes nothing.
//!
//! **It rings once, and is set again only when somebody has read it.** So one that nobody reads costs one interrupt, however short its interval is.
//! None of its times is lost by that: the count is worked out from what the clock shows, and never counted up.
//!
//! **Two locks, one in the other.** What the timer waits for at a clock has its own, [`Asked`], and inside that one somebody opens the gate. A reader has
//! only the gate as it takes the times. So after that it goes through [`Bell::follows`], which asks the gate what comes next, whoever has set it by then.
//! A ring may come late, for a time that was read or changed meanwhile. So it only says how late it is, and the gate looks at its present time.
//!
//! A loom model compiles this file too, by its path (`tests/model/bells.rs`).
use super::wrong;
use carrick_kernel::{Kernel, Moment};
use carrick_linux_abi::{Interval, TimerCount};
use carrick_mem::{Pooled, Ref, Sys};
use carrick_sync::{
    At, Current, Drain, Ended, Gate, Law, Level, Locked, MayWaitForever, ObjectL, Owed, State,
    Ticks, Timed, Timer, Until, Watch, WatchL,
};
use core::time::Duration;

pub(crate) struct Bell<S: Sys> {
    due: Gate<Due, ObjectL, S>,
    asked: Locked<Asked, WatchL, S>,
    /// Its place at a clock. Whoever changes it has the lock of `asked`.
    pub(crate) timer: Timer<S>,
}
/// What it's set to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SetTo {
    /// It doesn't come. A program may still have named a time between two, and is told of it *(record: `timerfd_create`)*.
    Off { every: Duration },
    /// The next time that nobody has read, and how long it is from one to the next. With 0 there is only this one.
    Comes { then: Moment, every: Duration },
}
struct Due {
    set: SetTo,
    /// Which setting this is.
    setting: Setting,
    /// So late it is at least, as whoever was here last has seen it.
    now: Moment,
}
/// Each has another one. So a read that has got its count knows whether what comes after that is of the same timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Setting(u64);
/// How often it has come, and nothing for whoever only looks.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Came {
    times: TimerCount,
    of: Setting,
}
/// What the clock was asked for at last: this moment, and what that is in its ticks. `None` if it has rung, or if there is nothing to wait for.
struct Asked(Option<(Ticks, Moment)>);
impl Law for Asked {
    /// Nobody waits here.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// What somebody does there once it can.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Does {
    Takes,
    /// It changes nothing.
    Looks,
}
impl Due {
    fn is(&mut self, now: Moment) {
        self.now = self.now.max(now)
    }
    fn sets(&mut self, new: SetTo) {
        self.set = new;
        self.setting.0 = self.setting.0.wrapping_add(1)
    }
    fn has_come(&self) -> bool {
        matches!(self.set, SetTo::Comes { then, .. } if then <= self.now)
    }
    /// What a program hears of it.
    fn interval(&self) -> Interval {
        match self.set {
            SetTo::Off { every } => Interval {
                every,
                left: Duration::ZERO,
            },
            SetTo::Comes { then, every } => {
                let next = if every.is_zero() {
                    then
                } else {
                    then.next_beat(self.now, every)
                };
                let left = next.left_from(self.now).unwrap_or(Duration::ZERO);
                Interval { every, left }
            }
        }
    }
}
impl State for Due {
    type Shared = ();
    type Want = Does;
    type Got = Came;
    const NAME: &'static str = "the timer of a timerfd";
    fn ready(&self, _: &(), _: &Does) -> bool {
        self.has_come()
    }
    fn take(&mut self, _: &(), does: &Does) -> Came {
        let times = match (does, self.set) {
            (Does::Takes, SetTo::Comes { every, .. }) if every.is_zero() => {
                if !wrong!(OnceIsReadAgain) {
                    self.set = SetTo::Off { every }
                }
                TimerCount::ONCE
            }
            (Does::Takes, SetTo::Comes { then, every }) => {
                self.set = SetTo::Comes {
                    then: then.next_beat(self.now, every),
                    every,
                };
                if wrong!(OnlyOneTimeIsCounted) {
                    TimerCount::ONCE
                } else {
                    TimerCount::once_and(then.beats_until(self.now, every))
                }
            }
            (Does::Takes, SetTo::Off { .. }) | (Does::Looks, _) => TimerCount::NONE,
        };
        Came {
            times,
            of: self.setting,
        }
    }
}
impl<S: Sys> Pooled for Bell<S> {
    /// Its file has taken it from the clock: [`Bell::close`].
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Bell<S> {
    pub(crate) fn new() -> Self {
        let due = Due {
            set: SetTo::Off {
                every: Duration::ZERO,
            },
            setting: Setting(0),
            now: Moment::since_zero(Duration::ZERO),
        };
        Bell {
            due: Gate::new(due),
            asked: Locked::new(Asked(None)),
            timer: Timer::new(),
        }
    }
    /// Sets it, and says how it was until now. Whatever had come and nobody has read is gone *(record: `timerfd_create-expires`)*.
    pub(crate) fn sets<H: Level>(
        this: &Ref<Self>,
        at: &mut At<'_, H>,
        kernel: &Kernel<S>,
        new: SetTo,
    ) -> Interval {
        Self::follows(this, at, kernel, |due| {
            let old = due.interval();
            due.sets(new);
            old
        })
    }
    pub(crate) fn asks<H: Level>(&self, at: &mut At<'_, H>, kernel: &Kernel<S>) -> Interval {
        let now = kernel.moment_after(Duration::ZERO);
        self.due.with(at, |due, _| {
            if !wrong!(WhatIsLeftIsOld) {
                due.is(now)
            }
            due.interval()
        })
    }
    /// How often it has come since the last read. It sleeps until it comes. With `None` for `until` it mustn't, and that is `None`.
    pub(crate) fn read<H: MayWaitForever>(
        this: &Ref<Self>,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        kernel: &Kernel<S>,
        until: Option<Until>,
    ) -> Result<Option<TimerCount>, Ended> {
        if wrong!(TheNextReadSetsTheClock) {
            Self::follows(this, at, kernel, |_| ())
        }
        let now = kernel.moment_after(Duration::ZERO);
        this.due.with(at, |due, _| due.is(now));
        let got = match until {
            Some(until) => {
                let got = this.due.wait(at, me, Does::Takes, until);
                if wrong!(AKilledReaderTakesATimeAlong) && got.is_err() {
                    let _ = this.due.try_now(at, &Does::Takes);
                }
                Some(got?)
            }
            None => this.due.try_now(at, &Does::Takes),
        };
        let Some(got) = got else { return Ok(None) };
        if wrong!(TheNextReadSetsTheClock) {
            return Ok(Some(got.times));
        }
        // The clock may have let it go long before it has a CPU. What has come since then belongs to this read too, unless somebody has set it
        // meanwhile: that throws away what nobody has read, and the new setting's times are for the next read.
        let more = Self::follows(this, at, kernel, |due| {
            let same = due.setting == got.of || wrong!(OneReadAddsTwoSettings);
            if same && due.has_come() {
                due.take(&(), &Does::Takes).times
            } else {
                TimerCount::NONE
            }
        });
        if wrong!(WhatComesAfterTheGrantIsLost) {
            return Ok(Some(got.times));
        }
        Ok(Some(got.times.and(more)))
    }
    /// Does this to it, and the clock rings for its next time from then on, and for nothing else.
    fn follows<H: Level, R>(
        this: &Ref<Self>,
        at: &mut At<'_, H>,
        kernel: &Kernel<S>,
        does: impl FnOnce(&mut Due) -> R,
    ) -> R {
        let now = kernel.moment_after(Duration::ZERO);
        this.asked.with(at, |asked, at| {
            let (does, next) = this.due.with(at, |due, _| {
                #[cfg(carrick_planted)]
                let before = due.now;
                due.is(now);
                let does = does(due);
                #[cfg(carrick_planted)]
                if wrong!(ATimeThatIsOverWakesNobody) && due.has_come() {
                    due.now = before
                }
                let next = match due.set {
                    SetTo::Comes { then, .. } if !due.has_come() => Some(then),
                    SetTo::Comes { .. } | SetTo::Off { .. } => None,
                };
                (does, next)
            });
            *asked = Asked(next.and_then(|then| Some((kernel.deadline(then)?, then))));
            match *asked {
                Asked(Some((when, _))) if !wrong!(NobodySetsTheClock) => {
                    Timer::set(at, this, |bell: &Self| &bell.timer, when)
                }
                Asked(_) => this.timer.stop(at),
            }
            does
        })
    }
    /// Whether a read would get something. **It goes by how late it is, as a read does,** and doesn't wait for the clock to ring: a `poll` whose own
    /// time ends just after this one's may have a CPU before that.
    pub(crate) fn has_come<H: Level>(&self, at: &mut At<'_, H>, kernel: &Kernel<S>) -> bool {
        let now = kernel.moment_after(Duration::ZERO);
        self.due.with(at, |due, _| {
            if !wrong!(ALookWaitsForTheRing) {
                due.is(now)
            }
            due.has_come()
        })
    }
    /// For one of several things that a thread waits for, as [`Counter::watch`](super::counter::Counter::watch).
    pub(crate) fn watch<'a>(
        &'a self,
        me: &Current<'a, S>,
    ) -> Watch<'a, impl State + use<'a, S>, ObjectL, S> {
        Watch::new(&self.due, me, Does::Looks)
    }
    /// Its last descriptor has gone, and nobody can read it any more. The clock would keep it until its time comes.
    pub(crate) fn close(&self, at: &mut At<'_, Drain>) {
        self.asked.with(at, |asked, at| {
            *asked = Asked(None);
            if !wrong!(ABellOutlivesItsFile) {
                self.timer.stop(at)
            }
        })
    }
}
/// Its time has come, or an earlier one.
impl<S: Sys> Timed for Bell<S> {
    type P = S;
    type Ref = Ref<Self>;
    /// No program of Linux reads the time in a page of its container yet (#5402). Whoever gives them one names that container here.
    fn owed(&self) -> Option<&Owed<S>> {
        None
    }
    fn time_is_over(this: &Ref<Self>, at: &mut At<'_, Drain>, now: Ticks) {
        this.asked.with(at, |asked, at| {
            if let Asked(Some((when, then))) = *asked
                && (now >= when || wrong!(AnOldBellRings))
            {
                *asked = Asked(None);
                if !wrong!(ARingTellsNobody) {
                    this.due.with(at, |due, _| due.is(then))
                }
            }
        })
    }
}
