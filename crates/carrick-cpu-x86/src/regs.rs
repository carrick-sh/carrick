//! What a program can see of its CPU.
use carrick_arch::{UserRegs, UserVa};
use carrick_wire::laid_out;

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

/// One 16-byte x87/MMX register slot inside the legacy `XSAVE` region (Intel SDM Vol. 1 §13.4.1,
/// Table 13-1; AMD64 APM Vol. 2 §11.5.3, Table 11-2, rev. 3.38).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StReg {
    pub mantissa: u64,
    pub exponent_sign: u16,
    _reserved: [u8; 6],
}

/// The 832-byte x87, SSE, and AVX `XSAVE` area in 64-bit mode (Intel SDM Vol. 1 §13.4.1 Table 13-1,
/// §13.4.2, and §13.5.3; AMD64 APM Vol. 2 §11.5.3, Table 11-2, rev. 3.38).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XSave {
    /// x87 FPU control word.
    pub fcw: u16,
    /// x87 FPU status word.
    pub fsw: u16,
    /// Abridged x87 FPU tag word.
    pub ftw: u8,
    _reserved0: u8,
    /// Last x87 FPU opcode.
    pub fop: u16,
    /// Last x87 FPU instruction pointer (64-bit mode).
    pub fip: u64,
    /// Last x87 FPU data pointer (64-bit mode).
    pub fdp: u64,
    /// SSE control and status register.
    pub mxcsr: u32,
    /// Supported `MXCSR` bits mask.
    pub mxcsr_mask: u32,
    /// `ST0`–`ST7` / `MM0`–`MM7` slots.
    pub st: [StReg; 8],
    /// `XMM0`–`XMM15` (lower 128 bits of `YMM0`–`YMM15`).
    pub xmm: [[u64; 2]; 16],
    _reserved1: [u8; 96],
    /// `XSTATE_BV` bitmap in the 64-byte `XSAVE` header.
    pub xstate_bv: u64,
    /// `XCOMP_BV` bitmap in the 64-byte `XSAVE` header (0 for standard uncompacted format).
    pub xcomp_bv: u64,
    _header_reserved: [u8; 48],
    /// Upper 128-bit halves of `YMM0`–`YMM15` (`AVX` state component 2).
    pub ymm_hi: [[u64; 2]; 16],
}
const _: () = {
    use core::mem::offset_of;
    laid_out(size_of::<StReg>() == 16);
    laid_out(offset_of!(StReg, mantissa) == 0 && offset_of!(StReg, exponent_sign) == 8);
    laid_out(size_of::<XSave>() == 832 && align_of::<XSave>() == 64);
    laid_out(offset_of!(XSave, fcw) == 0 && offset_of!(XSave, fsw) == 2);
    laid_out(offset_of!(XSave, ftw) == 4 && offset_of!(XSave, fop) == 6);
    laid_out(offset_of!(XSave, fip) == 8 && offset_of!(XSave, fdp) == 16);
    laid_out(offset_of!(XSave, mxcsr) == 24 && offset_of!(XSave, mxcsr_mask) == 28);
    laid_out(offset_of!(XSave, st) == 32 && offset_of!(XSave, xmm) == 160);
    laid_out(offset_of!(XSave, xstate_bv) == 512 && offset_of!(XSave, xcomp_bv) == 520);
    laid_out(offset_of!(XSave, ymm_hi) == 576);
};
impl Default for XSave {
    fn default() -> XSave {
        XSave {
            fcw: 0,
            fsw: 0,
            ftw: 0,
            _reserved0: 0,
            fop: 0,
            fip: 0,
            fdp: 0,
            // Each SIMD exception masked; the rest comes from the empty header, as after a reset.
            mxcsr: 0x1f80,
            mxcsr_mask: 0,
            st: [StReg::default(); 8],
            xmm: [[0; 2]; 16],
            _reserved1: [0; 96],
            xstate_bv: 0,
            xcomp_bv: 0,
            _header_reserved: [0; 48],
            ymm_hi: [[0; 2]; 16],
        }
    }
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
        self.vectors = *from;
        self.vectors.mxcsr &= 0xffff;
        self.vectors.xstate_bv &= u64::from(Self::PARTS);
        self.vectors.xcomp_bv = 0;
        self.vectors._header_reserved = [0; 48];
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
            _header_reserved: [0xaa; 48],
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
        assert_eq!(got._header_reserved, [0; 48]);
        assert_eq!(got.xmm[3], [0x1122_3344, 0x5566_7788]);
        assert_eq!(got.ymm_hi[15], [0xdead_beef, 0xcafe_babe]);
    }
}
