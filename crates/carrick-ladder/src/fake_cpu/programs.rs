//! What a program is to a fake CPU.
#![expect(clippy::todo, reason = "1.1c: page tables and user programs")]
use carrick_arch::{Trap, UserRegs, UserVa};

#[derive(Clone)]
pub struct FakeRegs {
    pub pc: u64,
    pub sp: u64,
    /// The call's number and arguments. Its answer goes into the first.
    pub call: [u64; 3],
}
impl UserRegs for FakeRegs {
    fn start(pc: UserVa, sp: UserVa) -> Self {
        FakeRegs {
            pc: pc.get(),
            sp: sp.get(),
            call: [0; 3],
        }
    }
    fn pc(&self) -> u64 {
        self.pc
    }
}
pub fn enter_user(_: &mut FakeRegs) -> Trap {
    todo!("1.1c: user programs")
}
