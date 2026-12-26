//! What a program can see of its CPU.
use carrick_arch::{UserRegs, UserVa};
use carrick_wire::{laid_out, x86::XSave};

/// The bits of `RFLAGS` that a program can set for itself: the six conditions, single steps, the
/// direction of string instructions, a nested task, alignment checks, and the test for CPUID.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) const USER_FLAGS: u64 = 1 << 21 | 1 << 18 | 1 << 14 | 1 << 11 | 1 << 10 | 1 << 8 | 0xd5;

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

/// What this CPU can do, as CPUID says it in EDX for function 1. A program may ask that itself, and hears the same.
///
/// Bare: each bit is a feature, and Intel's manual names them (volume 2, CPUID).
#[cfg(target_arch = "x86_64")]
pub fn features() -> u32 {
    core::arch::x86_64::__cpuid(1).edx
}

/// The vector registers, the bases of FS and GS, and the four data segment selectors. Any base or
/// selector value is safe: `load_extra` canonicalizes bases and replaces disallowed selectors with 0.
/// A new program starts with the state that its CPU has after a reset.
#[repr(C, align(64))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Extra {
    vectors: XSave,
    pub fs_base: u64,
    pub gs_base: u64,
    pub ds: u16,
    pub es: u16,
    pub fs: u16,
    pub gs: u16,
}
const _: () = {
    laid_out(core::mem::offset_of!(Extra, vectors) == 0);
    laid_out(align_of::<Extra>() == 64);
};
impl Extra {
    /// x87, SSE and AVX (`XCR0` bits 0..=2). The CPU model shows a program nothing more.
    pub(crate) const PARTS: u8 = 7;

    /// As `XSAVE` wrote it.
    pub fn vectors(&self) -> &XSave {
        &self.vectors
    }
    /// Takes any `XSave` image, such as one that a program has changed. What the CPU would refuse to
    /// load is cleared: unsupported `MXCSR` control bits, unknown `XSTATE_BV` bits, `XCOMP_BV`, and
    /// reserved header bytes.
    pub fn set_vectors(&mut self, from: &XSave) {
        self.set_vectors_with(|dst| *dst = *from);
    }
    /// Populates the `XSave` image in place without placing an 832-byte `XSave` on the caller's stack,
    /// then clears every bit that `XRSTOR` would refuse to load.
    pub fn set_vectors_with(&mut self, write: impl FnOnce(&mut XSave)) {
        write(&mut self.vectors);
        self.vectors.mxcsr &= 0xffff;
        self.vectors.xstate_bv &= u64::from(Self::PARTS);
        self.vectors.xcomp_bv = 0;
        self.vectors.header_reserved = [0; 48];
    }
    /// Resets x87, SSE and AVX registers to a fresh program's state while keeping segment bases and selectors.
    pub fn reset_vectors(&mut self) {
        self.vectors = XSave::default();
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_vectors_masks_mxcsr_and_header() {
        let mut extra = Extra::default();
        let mut bad = XSave {
            fcw: 0x037f,
            mxcsr: 0xffff_1f80,
            xstate_bv: u64::MAX,
            xcomp_bv: 0x8000_0000_0000_0007,
            header_reserved: [0xaa; 48],
            ..XSave::default()
        };
        bad.xmm[3] = [0x1122_3344, 0x5566_7788];
        bad.ymm_hi[15] = [0xdead_beef, 0xcafe_babe];
        extra.set_vectors(&bad);
        let got = extra.vectors();
        assert_eq!(got.fcw, 0x037f);
        assert_eq!(got.mxcsr, 0x1f80);
        assert_eq!(got.xstate_bv, u64::from(Extra::PARTS));
        assert_eq!(got.xcomp_bv, 0);
        assert_eq!(got.header_reserved, [0; 48]);
        assert_eq!(got.xmm[3], [0x1122_3344, 0x5566_7788]);
        assert_eq!(got.ymm_hi[15], [0xdead_beef, 0xcafe_babe]);

        extra.fs_base = 0x1234_5678;
        extra.gs_base = 0x8765_4321;
        extra.reset_vectors();
        assert_eq!(*extra.vectors(), XSave::default());
        assert_eq!(extra.fs_base, 0x1234_5678);
        assert_eq!(extra.gs_base, 0x8765_4321);
    }
}
