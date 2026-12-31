//! What a program can see of its CPU.
use carrick_arch::{Mark, ReadsId, UserRegs, UserVa};
use carrick_wire::wrong;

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
    fn sp(&self) -> u64 {
        self.sp
    }
    fn call_words(&self) -> (u64, [u64; 6]) {
        let [x0, x1, x2, x3, x4, x5, _, _, x8, ..] = self.general;
        (x8, [x0, x1, x2, x3, x4, x5])
    }
    fn mark(&self) -> Mark {
        let Mark(general) = Mark::of(&self.general);
        Mark::of(&[general, self.sp, self.pc, self.flags])
    }
}

impl Regs {
    /// The program goes on as if the CPU had done this read itself and found `value` there.
    pub fn has_read(&mut self, read: ReadsId, value: u64) {
        /// `PSTATE.BTYPE`: what kind of branch came last. Whatever isn't one wipes it.
        const BRANCH_TYPE: u64 = 3 << 10;
        // Number 31 is no register, and what goes there is gone.
        if let Some(register) = self.general.get_mut(usize::from(read.into)) {
            *register = value
        }
        if !wrong!(AReadComesAgain) {
            self.pc = self.pc.wrapping_add(4);
        }
        self.flags &= !BRANCH_TYPE;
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

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_arch::IdRegister;

    /// Whichever of its registers a program changes, the kernel sees that it has run.
    #[test]
    fn each_register_counts_in_the_mark() {
        let before = Regs::start(UserVa::new(0x1000).unwrap(), UserVa::new(0x2000).unwrap());
        let changes = |change: &dyn Fn(&mut Regs)| {
            let mut regs = before.clone();
            change(&mut regs);
            regs.mark() != before.mark()
        };
        for n in 0..31 {
            assert!(changes(&|regs| regs.general[n] ^= 1), "register {n}")
        }
        assert!(changes(&|regs| regs.sp += 16));
        assert!(changes(&|regs| regs.pc += 4));
        assert!(changes(&|regs| regs.flags ^= 1 << 28));
        assert!(!changes(&|_| ()))
    }
    #[test]
    fn a_read_changes_one_register_and_goes_on() {
        let at = |pc| UserVa::new(pc).unwrap();
        let mut before = Regs::start(at(0x1000), at(0x2000));
        before.flags = 0xf << 28 | 3 << 10;
        for into in 0..32 {
            let mut regs = before.clone();
            let from = IdRegister(0);
            regs.has_read(ReadsId { from, into }, 7);
            let mut want = Regs {
                pc: 0x1004,
                flags: 0xf << 28,
                ..before.clone()
            };
            if into < 31 {
                want.general[usize::from(into)] = 7
            }
            assert_eq!(regs, want, "into {into}");
        }
    }
}
