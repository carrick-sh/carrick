//! What a program can see of its CPU.
use carrick_arch::{UserRegs, UserVa};

/// The general registers. Any value is safe in any field: of `flags`, only the bits that a program
/// can set for itself reach the CPU.
#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Regs {
    pub general: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub flags: u64,
}
impl UserRegs for Regs {
    fn start(pc: UserVa, sp: UserVa) -> Self {
        Regs {
            general: [0; 31],
            sp: sp.get(),
            pc: pc.get(),
            flags: 0,
        }
    }
    fn pc(&self) -> u64 {
        self.pc
    }
}

/// The vector registers and the thread pointer. A new program starts with zeros.
#[repr(C)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Extra {
    pub vectors: [u128; 32],
    pub fpcr: u64,
    pub fpsr: u64,
    pub tpidr: u64,
}
