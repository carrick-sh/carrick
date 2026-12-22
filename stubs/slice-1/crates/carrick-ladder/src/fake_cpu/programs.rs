//! User programs (1.1c).
use carrick_arch::*;

/// One step of a user program: three words, 24 bytes. `enter_user` reads the next one through the page
/// tables, so the page has to be there and be executable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// A system call: its number, below 2⁶³, and two arguments. The answer goes into the first word of
    /// [`FakeRegs::call`].
    Call([u64; 3]),
    /// Reads a user address, or writes to it, as an ordinary instruction would.
    Load(u64),
    Store(u64, u64),
    /// Goes `back` steps, `times` times. Then goes on.
    Repeat { back: u64, times: u64 },
    /// Goes `back` steps unless the last answer was at least `n`.
    Until { back: u64, n: u64 },
}
impl Step {
    pub const fn words(self) -> [u64; 3] {
        const OWN: u64 = 1 << 63;
        match self {
            Step::Call(words) => words,
            Step::Load(at) => [OWN, at, 0],
            Step::Store(at, value) => [OWN | 1, at, value],
            Step::Repeat { back, times } => [OWN | 2, back, times],
            Step::Until { back, n } => [OWN | 3, back, n],
        }
    }
    /// `None` is an undefined instruction.
    pub const fn read(words: [u64; 3]) -> Option<Step> {
        todo!()
    }
}
#[derive(Clone)]
pub struct FakeRegs {
    pub pc: u64,
    pub sp: u64,
    /// The call's number and arguments. Its answer goes into the first.
    pub call: [u64; 3],
    /// How often the current `Repeat` has gone back.
    pub turns: u64,
}
impl UserRegs for FakeRegs {
    fn start(pc: UserVa, sp: UserVa) -> Self {
        FakeRegs { pc: pc.get(), sp: sp.get(), call: [0; 3], turns: 0 }
    }
    fn pc(&self) -> u64 {
        self.pc
    }
}
/// Runs the program up to its next call, or whatever else stops it.
pub(super) fn run(regs: &mut FakeRegs) -> Trap {
    todo!()
}
