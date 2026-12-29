//! What a stack is, for whoever reads one and whoever gets it.
use carrick_machine::KernelVa;
use std::fmt;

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

/// Which functions somebody was in, from the innermost one out.
///
/// Even a whole one may have fewer calls than the source. If the last thing that a function does is a call, the compiler may leave it first and jump
/// there. Then nothing in memory knows of it any more, and its own caller comes next here.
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
