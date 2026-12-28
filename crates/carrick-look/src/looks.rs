//! What somebody has seen. Everything else that this tool does either makes such a list or reads one.
use carrick_inspect::{KernelId, KernelThread, Stack};
use carrick_machine::{CpuId, Missed, Ticks};
use carrick_wire::wrong;
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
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
    /// Whoever counts what was seen says these too.
    pub lost: Vec<Lost>,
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
            together: BTreeSet::new(),
        }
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
    /// Empty for [`State::Idle`] and [`State::InAProgram`].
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
    /// A thread that waits for something else than a CPU.
    Sleeps,
    /// A thread that waits for a CPU.
    Ready,
}

/// Somebody who should have been seen, and wasn't.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lost {
    /// As in [`Look::asked`].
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
}
