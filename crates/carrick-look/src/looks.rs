//! What somebody has seen. Everything else that this tool does either makes such a list or reads one.
use carrick_machine::{CpuId, KernelVa, Missed, Ticks};
use std::{fmt, num::NonZeroU64};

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
/// Two kernels have the same one if a machine loads the same bytes to the same places for both: SHA-256 over that. Names, lines and tables in the
/// file aren't part of it, because no machine loads them.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelId(
    /// Bare: a hash.
    pub [u8; 32],
);
impl fmt::Display for KernelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}
impl fmt::Debug for KernelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KernelId({self})")
    }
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

/// Which functions somebody was in, from the innermost one out.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Stack {
    /// Only what is certain. Nobody ever guesses one.
    pub calls: Vec<Call>,
    /// Whether these are all.
    pub end: StackEnd,
}
impl Stack {
    /// Nobody was in the kernel.
    pub const NONE: Stack = Stack {
        calls: Vec::new(),
        end: StackEnd::Whole,
    };
}
/// One place in a stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Call {
    /// The next instruction is this one. So it is where a CPU stands, or where a trap came.
    At(KernelVa),
    /// It goes on here once the function that it has called is back. The call itself is right in front of this, and that may be another line or even
    /// another function: [`Call::place`].
    BackTo(KernelVa),
}
impl Call {
    /// The address whose function and line say where this is.
    pub fn place(self) -> KernelVa {
        match self {
            Call::At(at) => at,
            Call::BackTo(KernelVa(at)) => KernelVa(at.wrapping_sub(1)),
        }
    }
}
/// How a stack ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StackEnd {
    /// It goes back to where the stack begins.
    Whole,
    /// It goes on, and nobody could follow it there.
    Cut(Cut),
}
/// Why nobody could follow a stack to its beginning.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cut {
    /// The tables say nothing about the last place, such as the way in from a trap.
    NoTable,
    /// They say something that this reader doesn't know, or that needs a register that nobody has.
    TableTooHard,
    /// What should have been the next place is none: no call is in front of it, and no function begins there.
    NoCallThere,
    /// The next frame would lie outside of the stack, or below the one before it.
    OutsideTheStack,
    /// There were more calls than anybody follows.
    TooDeep,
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
