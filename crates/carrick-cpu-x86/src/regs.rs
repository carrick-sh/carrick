//! What a program can see of its CPU.
use carrick_arch::{UserRegs, UserVa};

/// The general registers. Any value is safe in any field: of `rflags`, only the bits that a program
/// can set for itself reach the CPU, and it never gets to an `rip` outside its own half.
#[repr(C)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Regs {
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rsp: u64,
    pub rip: u64,
    pub rflags: u64,
}
impl UserRegs for Regs {
    fn start(pc: UserVa, sp: UserVa) -> Self {
        Regs {
            rip: pc.get(),
            rsp: sp.get(),
            ..Regs::default()
        }
    }
    fn pc(&self) -> u64 {
        self.rip
    }
}

/// Where in the vector state the CPU keeps the control word of the vector unit, and the header.
const MXCSR: usize = 24;
const HEADER: usize = 512;

/// The vector registers and the bases of FS and GS. Any base is safe. A new program starts with the
/// state that its CPU has after a reset.
#[repr(C, align(64))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extra {
    vectors: [u8; Extra::VECTORS],
    pub fs_base: u64,
    pub gs_base: u64,
}
impl Extra {
    /// x87, SSE and AVX, as `XSAVE` lays them out. The CPU model shows a program nothing more.
    pub const VECTORS: usize = 832;
    pub(crate) const PARTS: u8 = 7;

    /// As `XSAVE` wrote it.
    pub fn vectors(&self) -> &[u8; Self::VECTORS] {
        &self.vectors
    }
    /// Takes any bytes, such as those that a program has changed. What the CPU would refuse to load
    /// is cleared: control bits that it doesn't have, and a header that describes more.
    pub fn set_vectors(&mut self, from: &[u8; Self::VECTORS]) {
        self.vectors = *from;
        self.vectors[MXCSR + 2..MXCSR + 4].fill(0);
        self.vectors[HEADER] &= Self::PARTS;
        self.vectors[HEADER + 1..HEADER + 64].fill(0);
    }
}
impl Default for Extra {
    fn default() -> Extra {
        let mut vectors = [0; Self::VECTORS];
        // Each exception masked. The rest comes from the empty header, and is as after a reset.
        vectors[MXCSR..MXCSR + 2].copy_from_slice(&0x1f80u16.to_le_bytes());
        Extra {
            vectors,
            fs_base: 0,
            gs_base: 0,
        }
    }
}
