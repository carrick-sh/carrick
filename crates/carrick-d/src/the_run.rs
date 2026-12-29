//! What an answer says about the run: how long it was, who was seen, and who was missed.
//!
//! **It comes from one pass over the looks, after the script is over.** Of the script that pass knows only where it stopped: [`Stopped`]. Nothing here can
//! be written from outside, so whatever a script does in its `END`, or in how many clauses, changes no number of these.
use crate::{
    ast::DurationNs,
    catalog::Place,
    known::{Known, WhyNot},
    run::{Seen, ThreadRounds},
};
use carrick_look::{Look, Looks, RoundsASecond, State, Why};
use carrick_machine::{Missed as CpuMissed, Ticks};
use carrick_wire::wrong;
use std::{collections::BTreeSet, num::NonZeroU64};

/// About a run, whatever the script did with it.
#[derive(Clone, Debug, PartialEq)]
pub struct TheRun {
    length: Known<DurationNs>,
    looked: Known<DurationNs>,
    time_ran_out: Option<DurationNs>,
    cpus: Known<CpuLooks>,
    threads: Known<ThreadLooks>,
    lock_waits: Known<LockWaits>,
}
impl TheRun {
    /// Of the guest's time: from when somebody began to look until the script was over.
    pub fn length(&self) -> Known<DurationNs> {
        self.length
    }
    /// For so long somebody looked, also after the script was over.
    pub fn looked(&self) -> Known<DurationNs> {
        self.looked
    }
    /// The script went on for so long, and was stopped. `None` if it came to its end.
    pub fn time_ran_out(&self) -> Option<DurationNs> {
        self.time_ran_out
    }
    /// Looks at CPUs.
    pub fn cpus(&self) -> &Known<CpuLooks> {
        &self.cpus
    }
    /// Looks at threads that are on no CPU.
    pub fn threads(&self) -> &Known<ThreadLooks> {
        &self.threads
    }
    /// CPUs that waited for a spinlock. Only known if the script asked for them.
    pub fn lock_waits(&self) -> Known<LockWaits> {
        self.lock_waits
    }
}
/// Looks at CPUs. Bare: counts of looks.
#[derive(Clone, Debug, PartialEq)]
pub struct CpuLooks {
    /// So many came to the script, until it was over.
    pub samples: usize,
    /// Of these.
    pub in_the_kernel: usize,
    /// How often somebody looked.
    pub rate: Rate,
    /// CPUs that were asked, and gave no answer.
    pub missed: Missed,
    /// Rounds in which nobody was even asked.
    pub rounds_missed: Missed,
}
/// Looks at threads. Bare: counts of looks.
#[derive(Clone, Debug, PartialEq)]
pub struct ThreadLooks {
    /// So many of a thread that slept came to the script, until it was over.
    pub sleeping: usize,
    /// And so many of one that waited for a CPU.
    pub ready: usize,
    /// So many had a CPU then, or hadn't been started. No clause runs for them, because only the CPU could say where they were.
    pub on_a_cpu: usize,
    /// How often somebody looked.
    pub rate: Rate,
    /// Threads that weren't seen.
    pub missed: Missed,
}
/// How often somebody looked, in **all** of the time that they did, also after the script was over.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rate {
    /// So often they wanted to.
    pub wanted: Known<RoundsASecond>,
    /// So often they did.
    pub reached: Known<Reached>,
}
/// Rounds a second.
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
pub struct Reached(pub f64);
/// Of all CPUs that were found in the kernel. Bare: counts of looks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LockWaits {
    /// They waited for a spinlock.
    pub waited: usize,
    /// Nobody can say whether they did. Their stacks were cut, or have no function with a file.
    pub not_known: usize,
}
/// What should have been seen until the script was over, and wasn't. The round in which it ended counts as a whole. **Each kind has a share of its
/// own:** six lost CPUs are half of twelve, however many threads slept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Missed {
    /// At least so many. Bare: a count, here and below.
    pub missed: usize,
    /// Of so many, these and those that were seen. Not known if some were missed that nobody could count.
    pub of: Known<usize>,
    /// The reasons, each with its count.
    pub why: Vec<(&'static str, usize)>,
}

/// A moment of the guest's clock.
///
/// Bare: nanoseconds since that clock was 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Moment(pub(crate) u64);
impl Moment {
    /// `None` if no clock goes that far.
    pub(crate) fn later(self, DurationNs(time): DurationNs) -> Option<Moment> {
        self.0.checked_add(time).map(Moment)
    }
    fn since(self, before: Moment) -> DurationNs {
        DurationNs(self.0.saturating_sub(before.0))
    }
}
/// How the guest's clock runs, and between which two moments somebody looked.
#[derive(Clone, Copy)]
pub(crate) struct Clock {
    hz: NonZeroU64,
    pub(crate) looked: Known<(Moment, Moment)>,
}
impl Clock {
    pub(crate) fn of(looks: &Looks) -> Clock {
        let hz = looks.counter_hz;
        let watch = looks.watch.as_ref();
        let looked = watch.map(|watch| (moment(watch.began, hz), moment(watch.ended, hz)));
        Clock {
            hz,
            looked: Known::or_not(looked, WhyNot::NoClock),
        }
    }
    pub(crate) fn at(&self, ticks: Ticks) -> Moment {
        moment(ticks, self.hz)
    }
    /// When a script is over that doesn't end by itself: with the looks, or at the limit.
    pub(crate) fn latest(&self, limit: DurationNs) -> Known<Moment> {
        self.looked.map(|(began, ended)| {
            let from = if wrong!(TheLimitCountsFromZero) {
                Moment(0)
            } else {
                began
            };
            from.later(limit).map_or(ended, |limit| limit.min(ended))
        })
    }
}
fn moment(Ticks(ticks): Ticks, hz: NonZeroU64) -> Moment {
    if wrong!(CounterRateIsIgnored) {
        return Moment(ticks);
    }
    let ns = u128::from(ticks).saturating_mul(1_000_000_000);
    let ns = ns.checked_div(u128::from(hz.get())).unwrap_or(0);
    Moment(u64::try_from(ns).unwrap_or(u64::MAX))
}

/// Which clauses run for it. `None` for a thread of which nobody can say what it did: a look at the CPUs has that.
pub(crate) fn place_of(state: State) -> Option<Place> {
    Some(match state {
        State::Idle | State::InAProgram | State::InTheKernel => Place::Cpu,
        State::Ready if wrong!(ReadyThreadsSleep) => Place::Sleeping,
        State::Sleeps => Place::Sleeping,
        State::HasACpu if wrong!(WhoeverHasACpuIsReady) => Place::Ready,
        State::Ready => Place::Ready,
        State::HasACpu => return None,
    })
}
/// One look, and whether that CPU waits for a spinlock.
#[derive(Clone, Copy)]
pub(crate) struct Sample<'a> {
    pub(crate) look: &'a Look,
    pub(crate) at: Moment,
    pub(crate) waits: Known<bool>,
}
/// All looks, in the order in which a script gets them.
pub(crate) struct Samples<'a> {
    pub(crate) all: Vec<Sample<'a>>,
    /// Whether the script wants to know who waits for a spinlock.
    pub(crate) asks_for_locks: bool,
}

/// Where a script stopped. That is all that is known of it here.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Stopped {
    /// By its `exit()`.
    ByExit {
        at: Known<Moment>,
        /// So many of the [`Samples`] had come to it, with the one at which it said so. Bare: a count.
        came: usize,
    },
    /// It didn't, not before `END`.
    Never,
}

/// The pass over the looks.
struct Pass<'a> {
    seen: Seen<'a>,
    samples: &'a Samples<'a>,
    clock: Clock,
    stopped: Stopped,
    /// When the script was over.
    end: Known<Moment>,
    /// Bare: a count of samples that came to it.
    came: usize,
}
impl TheRun {
    pub(crate) fn of(
        seen: Seen<'_>,
        samples: &Samples<'_>,
        limit: DurationNs,
        stopped: Stopped,
    ) -> TheRun {
        let clock = Clock::of(seen.looks);
        let (end, came) = match stopped {
            Stopped::ByExit { at, came } => (at, came),
            Stopped::Never => {
                let end = clock.latest(limit);
                let in_time = |sample: &&Sample<'_>| match end {
                    Known::Is(end) => sample.at <= end,
                    Known::Not(_) => true,
                };
                (end, samples.all.iter().filter(in_time).count())
            }
        };
        let pass = Pass {
            seen,
            samples,
            clock,
            stopped,
            end,
            came,
        };
        pass.all(limit)
    }
}
/// One more of a count.
pub(crate) fn more(count: &mut usize) {
    *count = count.saturating_add(1);
}
impl Pass<'_> {
    fn all(&self, limit: DurationNs) -> TheRun {
        let looks = self.seen.looks;
        let (mut cpus, mut in_the_kernel) = (0, 0);
        let (mut sleeping, mut ready, mut on_a_cpu) = (0, 0, 0);
        let mut waits = LockWaits::default();
        let came = self.samples.all.iter().take(self.came);
        for (sample, number) in came.zip(1usize..) {
            match place_of(sample.look.state) {
                None => more(&mut on_a_cpu),
                Some(Place::Sleeping) => more(&mut sleeping),
                Some(Place::Ready) => more(&mut ready),
                Some(Place::Begin | Place::End | Place::Tick | Place::Cpu | Place::LockWaits) => {
                    more(&mut cpus)
                }
            }
            if sample.look.state != State::InTheKernel {
                continue;
            }
            more(&mut in_the_kernel);
            let by_exit = matches!(self.stopped, Stopped::ByExit { .. });
            if by_exit && number == self.came && wrong!(TheLastSampleDoesntWait) {
                continue;
            }
            match sample.waits {
                Known::Is(true) => more(&mut waits.waited),
                Known::Is(false) => {}
                Known::Not(_) => more(&mut waits.not_known),
            }
        }
        let (length, over) = match (self.clock.looked, self.end) {
            (Known::Is((began, ended)), _) if wrong!(TheLengthGoesOnAfterTheEnd) => {
                (Known::Is(ended.since(began)), true)
            }
            (Known::Is((began, ended)), Known::Is(end)) => {
                (Known::Is(end.since(began)), end >= ended)
            }
            (Known::Not(why), _) | (_, Known::Not(why)) => (Known::Not(why), true),
        };
        let cpus = CpuLooks {
            samples: cpus,
            in_the_kernel,
            rate: Rate {
                wanted: self.wanted(),
                reached: self.reached(looks.rounds()),
            },
            missed: self.cpus_missed(),
            rounds_missed: self.rounds_missed(),
        };
        TheRun {
            length,
            looked: self.clock.looked.map(|(began, ended)| ended.since(began)),
            time_ran_out: match self.stopped {
                Stopped::Never if !over => Some(limit),
                Stopped::Never | Stopped::ByExit { .. } => None,
            },
            cpus: if looks.rounds() == 0 {
                Known::Not(WhyNot::NobodyLooked)
            } else {
                Known::Is(cpus)
            },
            threads: match self.seen.threads {
                ThreadRounds::None => Known::Not(WhyNot::NobodyLooked),
                ThreadRounds::Some { wanted, rounds } => Known::Is(ThreadLooks {
                    sleeping,
                    ready,
                    on_a_cpu,
                    rate: Rate {
                        wanted,
                        reached: self.reached(rounds.get()),
                    },
                    missed: self.threads_missed(),
                }),
            },
            lock_waits: if self.samples.asks_for_locks {
                Known::Is(waits)
            } else if wrong!(ACountThatNobodyMadeIsZero) {
                Known::Is(LockWaits::default())
            } else {
                Known::Not(WhyNot::TheScriptDidntAsk)
            },
        }
    }
    fn wanted(&self) -> Known<RoundsASecond> {
        let watch = self.seen.looks.watch.as_ref();
        Known::or_not(watch.map(|watch| watch.wanted), WhyNot::NoClock)
    }
    /// Over all of the time that somebody looked. Bare: a count of rounds.
    fn reached(&self, rounds: usize) -> Known<Reached> {
        let Known::Is((began, ended)) = self.clock.looked else {
            return Known::Not(WhyNot::NoClock);
        };
        if let Known::Is(RoundsASecond(wanted)) = self.wanted()
            && wrong!(TheRateThatWasWantedWasReached)
        {
            return Known::Is(Reached(f64::from(wanted.get())));
        }
        let DurationNs(took) = ended.since(began);
        if took == 0 {
            return Known::Not(WhyNot::NoClock);
        }
        let took = took as f64 / 1e9;
        Known::Is(Reached(rounds as f64 / took))
    }
    /// Whether a round came before the script was over, or was the one in which it ended. A tick comes before the round of its moment, so a script that
    /// ends at a tick had nothing of that round.
    fn before(&self, asked: Ticks) -> bool {
        let at = self.clock.at(asked);
        match (self.stopped, self.end) {
            (Stopped::Never, Known::Is(end)) => at <= end,
            (Stopped::Never, Known::Not(_)) => true,
            (Stopped::ByExit { .. }, Known::Is(Moment(end))) if wrong!(LossesAfterTheEndCount) => {
                at <= Moment(end.saturating_mul(2))
            }
            (Stopped::ByExit { .. }, end) => {
                let last = self.came.checked_sub(1);
                let last = last.and_then(|last| self.samples.all.get(last));
                last.is_some_and(|last| at <= last.at) || matches!(end, Known::Is(end) if at < end)
            }
        }
    }
    /// How many looks there were at these before the end, with all of the last round, whoever in it the script still got.
    fn looked(&self, at: impl Fn(Option<Place>) -> bool) -> usize {
        let looks = self.seen.looks.seen.iter();
        let these = looks.filter(|look| at(place_of(look.state)) && self.before(look.asked));
        these.count()
    }
    fn cpus_missed(&self) -> Missed {
        let lost = self.seen.looks.lost.iter();
        let (mut late, mut not_running, mut refused) = (0usize, 0, 0);
        for lost in lost.filter(|lost| self.before(lost.asked)) {
            if let Why::Cpu(_, why) = &lost.why {
                more(match why {
                    CpuMissed::Late if wrong!(LateCpusArentRunning) => &mut not_running,
                    CpuMissed::Late => &mut late,
                    CpuMissed::NotRunning => &mut not_running,
                    CpuMissed::Refused(_) => &mut refused,
                })
            }
        }
        let missed = [late, not_running, refused]
            .into_iter()
            .fold(0, usize::saturating_add);
        let seen =
            self.looked(|place| place == Some(Place::Cpu) || wrong!(OneShareForCpusAndThreads));
        Missed {
            missed,
            of: Known::Is(missed.saturating_add(seen)),
            why: vec![
                ("late", late),
                ("not running", not_running),
                ("refused by the host", refused),
            ],
        }
    }
    fn threads_missed(&self) -> Missed {
        let lost = self.seen.looks.lost.iter();
        let (mut moved, mut changed, mut too_many) = (0usize, 0usize, 0usize);
        let (mut damaged, mut no_list) = (0usize, 0usize);
        for lost in lost.filter(|lost| self.before(lost.asked)) {
            match &lost.why {
                Why::Moved(_) => more(&mut moved),
                Why::ListChanged => more(&mut changed),
                Why::TooManyThreads => more(&mut too_many),
                Why::ListUnreadable(_) if wrong!(ADamagedListHasChanged) => more(&mut changed),
                Why::ListUnreadable(_) => more(&mut damaged),
                Why::NoList => more(&mut no_list),
                Why::Cpu(..) | Why::LeftOut(_) => {}
            }
        }
        let seen = self.looked(|place| place != Some(Place::Cpu));
        let uncounted = [changed, too_many, damaged, no_list];
        let can_count = uncounted == [0; 4] || wrong!(AShareOfWhatNobodyCounted);
        Missed {
            missed: moved,
            of: if can_count {
                Known::Is(moved.saturating_add(seen))
            } else {
                Known::Not(WhyNot::NobodyCouldCount)
            },
            why: vec![
                ("moved meanwhile", moved),
                ("rounds in which their list changed", changed),
                ("rounds with too many of them", too_many),
                ("rounds in which their list was damaged", damaged),
                ("rounds in a kernel without a list of them", no_list),
            ],
        }
    }
    /// Rounds that were due while whoever asks was held up. That is noticed later, so one that was noticed after the end may be from before it.
    fn rounds_missed(&self) -> Missed {
        let looks = self.seen.looks;
        let (mut missed, mut in_doubt) = (0u64, false);
        for lost in &looks.lost {
            let Why::LeftOut(rounds) = lost.why else {
                continue;
            };
            if self.before(lost.asked) {
                missed = missed.saturating_add(rounds);
            } else if let (Known::Is((began, _)), Known::Is(end), Known::Is(wanted)) =
                (self.clock.looked, self.end, self.wanted())
            {
                let every = 1_000_000_000u64.checked_div(u64::from(wanted.0.get()));
                let every = every.unwrap_or(0);
                // The first of them was due by so much earlier, and each may have been late itself.
                let earlier = every.saturating_mul(rounds.saturating_add(1));
                let first = self.clock.at(lost.asked).0.saturating_sub(earlier);
                in_doubt |= Moment(first) <= end && end > began;
            }
        }
        let of_a_cpu = looks.seen.iter().filter(|look| look.cpu.is_some());
        let lost = looks.lost.iter();
        let lost = lost.filter(|lost| matches!(lost.why, Why::Cpu(..)));
        let asked = of_a_cpu.map(|look| look.asked);
        let asked = asked.chain(lost.map(|lost| lost.asked));
        let asked: BTreeSet<Ticks> = asked.filter(|asked| self.before(*asked)).collect();
        let missed = usize::try_from(missed).unwrap_or(usize::MAX);
        Missed {
            missed,
            of: if in_doubt {
                Known::Not(WhyNot::NobodyCouldCount)
            } else {
                Known::Is(missed.saturating_add(asked.len()))
            },
            why: vec![("whoever asks was held up", missed)],
        }
    }
}
