//! What somebody has seen. Everything else that this tool does either makes such a list or reads one.
use carrick_inspect::{KernelId, Stack};
use carrick_machine::{CpuId, Missed, Ticks};
use std::num::NonZeroU64;

/// All that was seen of one run, and all that should have been seen and wasn't.
///
/// **It says for how long, and never how often.** A thread that is seen in 50 of 100 looks was there for half the time. Whether it came there once
/// or a million times, nobody knows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Looks {
    /// Whose addresses these are. Those of two kernels can only be compared by the names that their own files have for them.
    pub kernel: KernelId,
    /// How often a second the guest's counter goes up, for all [`Ticks`] in here.
    pub counter_hz: NonZeroU64,
    /// In no order. What belongs to one look has the same [`Look::asked`].
    pub seen: Vec<Look>,
    /// Whoever counts what was seen says these too.
    pub lost: Vec<Lost>,
}
/// One CPU or one thread, at one moment.
#[derive(Clone, Debug, PartialEq, Eq)]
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
/// The kernel's own number for a thread, as its crash report and its trace have it. No program ever sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelThread(pub u64);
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
