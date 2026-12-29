//! What somebody has seen. Everything else that this tool does either makes such a list or reads one.
use carrick_inspect::{KernelId, KernelThread, ListEnd, NoWay, Stack};
use carrick_machine::{CpuId, Missed, Ticks};
use carrick_wire::wrong;
use std::{
    collections::{BTreeMap, BTreeSet},
    num::{NonZeroU32, NonZeroU64},
};

/// All that was seen of one run, and all that should have been seen and wasn't.
///
/// **It says for how long, and never how often.** A thread that is seen in 50 of 100 looks was there for half the time. Whether it came there once
/// or a million times, nobody knows.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Looks {
    /// Whose addresses these are. Those of two kernels can only be compared by the names that their own files have for them.
    pub kernel: KernelId,
    /// How often a second the guest's counter goes up, for all [`Ticks`] in here.
    pub counter_hz: NonZeroU64,
    /// In no order. What belongs to one look has the same [`Look::asked`].
    pub seen: Vec<Look>,
    /// In no order either. Whoever counts what was seen says these too: all of them, or those [up to](Looks::lost_until) a moment.
    pub lost: Vec<Lost>,
    /// `None` if nobody went by a clock, as in a single look.
    pub watch: Option<Watch>,
    /// [`Looks::at_one_moment`].
    together: BTreeSet<Ticks>,
}
impl Looks {
    /// Nothing has been seen yet.
    pub fn new(kernel: KernelId, counter_hz: NonZeroU64) -> Looks {
        Looks {
            kernel,
            counter_hz,
            seen: Vec::new(),
            lost: Vec::new(),
            watch: None,
            together: BTreeSet::new(),
        }
    }
    /// What had been missed by then.
    pub fn lost_until(&self, at: Ticks) -> impl Iterator<Item = &Lost> {
        let later = wrong!(WhatIsLostLaterCountsBefore);
        self.lost
            .iter()
            .filter(move |lost| lost.asked <= at || later)
    }
    /// How many rounds the CPUs were asked in, whether they answered or not.
    ///
    /// Bare: a count of rounds.
    pub fn rounds(&self) -> usize {
        let of_a_cpu = |lost: &&Lost| matches!(lost.why, Why::Cpu(..));
        let missed = self.lost.iter().filter(of_a_cpu).map(|lost| lost.asked);
        let seen = self.seen.iter().filter(|look| look.cpu.is_some());
        let all: BTreeSet<Ticks> = seen.map(|look| look.asked).chain(missed).collect();
        all.len()
    }
    /// How many rounds a second there really were. That's less than [`Watch::wanted`] if whoever asked was held up. `None` if nobody went by a clock,
    /// or not for any time.
    ///
    /// Bare: rounds a second.
    pub fn reached(&self) -> Option<f64> {
        let watch = self.watch.as_ref()?;
        let took = watch.ended.0.checked_sub(watch.began.0);
        let took = took.filter(|ticks| *ticks > 0)? as f64;
        Some(self.rounds() as f64 * self.counter_hz.get() as f64 / took)
    }
    /// In the look that was asked for then, every CPU stood still until the last one had answered. Only whoever held them may say so.
    pub fn stood_together(&mut self, asked: Ticks) {
        self.together.insert(asked);
    }
    /// The looks in which every CPU stood still until the last one had answered. Only there is what one CPU did also what happened while another
    /// did its own: who has a lock, and who waits for it. In every other look the CPUs were asked at once, but each answered a little later than
    /// the next, so none of those is in here. Nor is one in which a CPU didn't answer.
    pub fn at_one_moment(&self) -> impl Iterator<Item = (Ticks, Vec<&Look>)> {
        let mut moments: BTreeMap<Ticks, Vec<&Look>> = BTreeMap::new();
        for look in &self.seen {
            if self.together.contains(&look.asked) || wrong!(EveryLookIsOneMoment) {
                moments.entry(look.asked).or_default().push(look)
            }
        }
        for Lost { asked, why } in &self.lost {
            if matches!(why, Why::Cpu(..)) {
                moments.remove(asked);
            }
        }
        moments.into_iter()
    }
}
/// How long somebody looked, and how often they wanted to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watch {
    /// So often.
    pub wanted: RoundsASecond,
    /// Before the first look.
    pub began: Ticks,
    /// When nobody asked any more.
    pub ended: Ticks,
}
/// How often a second all CPUs are asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RoundsASecond(pub NonZeroU32);
/// One CPU or one thread, at one moment.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Look {
    /// When somebody asked. Whoever was asked in the same look has the same.
    pub asked: Ticks,
    /// `None` for a thread that is on no CPU.
    pub cpu: Option<CpuId>,
    /// `None` if the CPU has none, or if nobody could say.
    pub thread: Option<KernelThread>,
    /// What it was doing.
    pub state: State,
    /// Empty for [`State::Idle`], [`State::InAProgram`] and [`State::HasACpu`].
    pub stack: Stack,
}
impl Look {
    /// A thread that nobody knows of, on no CPU. Whoever knows more sets it.
    pub fn new(asked: Ticks, state: State, stack: Stack) -> Look {
        let (cpu, thread) = (None, None);
        Look {
            asked,
            cpu,
            thread,
            state,
            stack,
        }
    }
}
/// What a CPU or a thread was doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// A CPU that waits for an interrupt.
    Idle,
    /// A CPU that runs a program. Nobody looks where.
    InAProgram,
    /// A CPU that runs the kernel.
    InTheKernel,
    /// A thread that waits for somebody to wake it.
    Sleeps,
    /// A thread that needs only a CPU, or is about to run on one.
    Ready,
    /// A thread that had a CPU when somebody looked at all threads, or that nobody has started yet. Only the CPU could say where it is, so it has
    /// no stack here.
    HasACpu,
}

/// Somebody who should have been seen, and wasn't.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lost {
    /// As in [`Look::asked`]. For rounds that were left out, when that was noticed.
    pub asked: Ticks,
    /// Who, and why.
    pub why: Why,
}
/// Why somebody wasn't seen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Why {
    /// This CPU didn't say where it was.
    Cpu(CpuId, Missed),
    /// This thread went to a CPU while its stack was read, or ended.
    Moved(KernelThread),
    /// The list of threads changed while somebody went along it. Whoever comes behind that place wasn't seen, and nobody knows how many.
    ListChanged,
    /// There were more threads than one look goes to.
    TooManyThreads,
    /// The list of threads stood still, and something in it can't be read. It's damaged. Whoever comes behind that place wasn't seen.
    ListUnreadable(NoWay),
    /// The kernel has no list of threads: [`ListEnd::NoList`].
    NoList,
    /// So many rounds were due while whoever asks was held up, and nobody was asked in them.
    ///
    /// Bare: a count of rounds.
    LeftOut(u64),
}
impl Why {
    /// Why some threads weren't met, if the way along their list ended so. `None` if it ended as it should.
    pub(crate) fn of_the_list(end: ListEnd) -> Option<Why> {
        Some(match end {
            ListEnd::Whole => return None,
            ListEnd::Changed => Why::ListChanged,
            ListEnd::TooMany => Why::TooManyThreads,
            ListEnd::Unreadable(_) | ListEnd::NoList if wrong!(ABrokenListHasChanged) => {
                Why::ListChanged
            }
            ListEnd::Unreadable(why) => Why::ListUnreadable(why),
            ListEnd::NoList => Why::NoList,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Three looks at two CPUs. In the first one they only were asked at once. In the second one they stood together. In the third one they should
    /// have, and one of them didn't answer.
    #[test]
    fn only_cpus_that_stood_together_are_one_moment() {
        let mut looks = Looks::new(KernelId([0; 32]), NonZeroU64::MIN);
        let look = |asked, cpu| Look {
            cpu: Some(CpuId(cpu)),
            ..Look::new(Ticks(asked), State::InTheKernel, Stack::NONE)
        };
        looks.seen = vec![look(1, 0), look(1, 1), look(2, 0), look(2, 1), look(3, 0)];
        looks.lost = vec![Lost {
            asked: Ticks(3),
            why: Why::Cpu(CpuId(1), Missed::Late),
        }];
        looks.stood_together(Ticks(2));
        looks.stood_together(Ticks(3));
        let moments: Vec<_> = looks.at_one_moment().collect();
        let [one, other] = [&look(2, 0), &look(2, 1)];
        let wanted = vec![(Ticks(2), vec![one, other])];
        assert_eq!(moments, wanted, "what is shown as one moment");
    }
    #[test]
    fn each_end_of_the_list_has_its_own_reason() {
        let all = [
            (ListEnd::Whole, None),
            (ListEnd::Changed, Some(Why::ListChanged)),
            (ListEnd::TooMany, Some(Why::TooManyThreads)),
            (
                ListEnd::Unreadable(NoWay::NotMapped),
                Some(Why::ListUnreadable(NoWay::NotMapped)),
            ),
            (ListEnd::NoList, Some(Why::NoList)),
        ];
        for (end, why) in all {
            assert_eq!(Why::of_the_list(end), why, "why some weren't met");
        }
    }
    /// Half a second at 10 rounds a second. One round has an answer, one has none, and three were left out.
    #[test]
    fn looks_say_how_often_and_what_was_missed_by_then() {
        let hz = NonZeroU64::new(1000).unwrap();
        let mut looks = Looks::new(KernelId([0; 32]), hz);
        assert_eq!(looks.reached(), None, "nobody went by a clock");
        looks.watch = Some(Watch {
            wanted: RoundsASecond(NonZeroU32::new(10).unwrap()),
            began: Ticks(100),
            ended: Ticks(600),
        });
        let seen = [0, 1].map(|cpu| Look {
            cpu: Some(CpuId(cpu)),
            ..Look::new(Ticks(200), State::Idle, Stack::NONE)
        });
        looks.seen = seen.to_vec();
        let lost = |asked, why| Lost {
            asked: Ticks(asked),
            why,
        };
        looks.lost = vec![
            lost(500, Why::Cpu(CpuId(0), Missed::Late)),
            lost(400, Why::LeftOut(3)),
        ];
        assert_eq!((looks.rounds(), looks.reached()), (2, Some(4.0)));
        let by_then: Vec<_> = looks.lost_until(Ticks(400)).collect();
        assert_eq!(by_then, [&looks.lost[1]], "what was lost by then");
    }
}
