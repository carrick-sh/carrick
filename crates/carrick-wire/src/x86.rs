//! What the x86-64 CPU leaf and its adapters agree on.
//!
//! No other code names these. Neither side may use the other, so the numbers are here.
use crate::{laid_out, record};
use core::{
    mem::offset_of,
    sync::atomic::{AtomicU8, AtomicU32, AtomicU64},
};

/// Registers, as [`KernelNote`](crate::KernelNote) and a crash report number them. The general ones
/// have the numbers of the CPU's own encoding, plus one, because zero is an unused place.
pub mod register {
    pub const RAX: u32 = 1;
    pub const RCX: u32 = 2;
    pub const RDX: u32 = 3;
    pub const RBX: u32 = 4;
    pub const RSP: u32 = 5;
    pub const RBP: u32 = 6;
    pub const RSI: u32 = 7;
    pub const RDI: u32 = 8;
    pub const R8: u32 = 9;
    pub const R9: u32 = 10;
    pub const R10: u32 = 11;
    pub const R11: u32 = 12;
    pub const R12: u32 = 13;
    pub const R13: u32 = 14;
    pub const R14: u32 = 15;
    pub const R15: u32 = 16;
    pub const RIP: u32 = 17;
    pub const RFLAGS: u32 = 18;
    pub const CR0: u32 = 0x20;
    pub const CR2: u32 = 0x22;
    pub const CR3: u32 = 0x23;
    pub const CR4: u32 = 0x24;
    /// This and the rest are model-specific registers, by their own numbers.
    pub const EFER: u32 = 0xc000_0080;
    pub const FS_BASE: u32 = 0xc000_0100;
    pub const GS_BASE: u32 = 0xc000_0101;
}

/// Every CPU starts in 64-bit mode with these selectors, for flat segments. It has no descriptor
/// table yet, so the leaf loads its own before it takes an interrupt.
pub const START_CODE: u16 = 8;
pub const START_DATA: u16 = 16;

/// Writing any byte here rings the doorbell.
pub const DOORBELL_PORT: u16 = 0x10;
/// Writing 32 bits here stops the machine. They are the [`HaltCode`](crate::HaltCode).
pub const HALT_PORT: u16 = 0x14;
/// Writing the number of a [`Soon`](crate::image::Soon) here, in 32 bits, says that some of its pages will be wanted soon. The
/// host may bring them all before it comes back. It leaves EAX as it is, or writes [`NEVER_BRINGS`] there.
///
/// Only if [`BRINGS_IMAGES`] is set.
pub const SOON_PORT: u16 = 0x18;
/// The host has found out that it can't do that, so there is no use in another request.
pub const NEVER_BRINGS: u32 = u32::MAX;
/// How the host's interrupt arrives.
pub const HOST_VECTOR: u8 = 0x40;

/// Set in the first word of [`BootRecord::platform`](crate::BootRecord::platform) if the hypervisor
/// says which CPUs it has parked, and will flush one of those itself. [`StealTime`] has the rest.
pub const FLUSHES_PARKED: u64 = 1;
/// Set in the same word if the hypervisor can bring many pages of an image at once: [`SOON_PORT`].
pub const BRINGS_IMAGES: u64 = 1 << 1;

/// KVM's record of one CPU, which the leaf puts in RAM and KVM keeps up to date.
///
/// Before starting: check [`FLUSHES_PARKED`] in [`BootRecord::platform`](crate::BootRecord::platform),
/// zero the record, and write its guest-physical address plus one to [`StealTime::REGISTER`]. To
/// read `steal`, read `version` before and after until both reads are equal and even.
///
/// The layout and register number are from the KVM documentation, "KVM-specific MSRs".
#[repr(C, align(64))]
pub struct StealTime {
    /// How long this CPU could have run but didn't, in nanoseconds.
    pub steal: AtomicU64,
    /// Odd while KVM changes `steal`.
    pub version: AtomicU32,
    pub flags: AtomicU32,
    /// Zero while the CPU runs. Change it only from [`StealTime::PARKED`], and only by compare and
    /// swap, because KVM swaps in a zero when the CPU goes on.
    pub parked: AtomicU8,
    _pad: [u8; 47],
}
const _: () = laid_out(size_of::<StealTime>() == 64 && offset_of!(StealTime, parked) == 16);
impl StealTime {
    /// Before KVM has written to it.
    pub const fn zeroed() -> StealTime {
        StealTime {
            steal: AtomicU64::new(0),
            version: AtomicU32::new(0),
            flags: AtomicU32::new(0),
            parked: AtomicU8::new(0),
            _pad: [0; 47],
        }
    }
    pub const REGISTER: u32 = 0x4b56_4d03;
    /// The host has taken the CPU's thread off its core.
    pub const PARKED: u8 = 1;
    /// Added to it: drop every translation before the CPU goes on. The documentation has the
    /// feature but not this bit. #4400 measured it on bare metal: 0 of 3,000 flushes came late with
    /// it, and 1,497 without.
    pub const FLUSH: u8 = 2;
    /// True if KVM will flush this CPU before it runs again; otherwise interrupt it.
    ///
    /// Change the page table first. The `SeqCst` compare-and-exchange compiles to a locked
    /// instruction on x86-64 (whether it succeeds or fails), keeping the page-table store visible
    /// before reading `parked`. A CPU already marked `PARKED | FLUSH` also returns `true` (matching
    /// `spike/4400-bare`'s `state & 1 != 0`, and additionally handling a concurrent `1 -> 3`),
    /// because KVM swaps in a zero when the CPU resumes and flushes before running guest code.
    ///
    /// While waiting for an interrupted CPU, call this again: the host may park it after the
    /// interrupt was sent.
    #[must_use]
    pub fn flush_if_parked(&self) -> bool {
        let asked = Self::PARKED | Self::FLUSH;
        match self.parked.compare_exchange(
            Self::PARKED,
            asked,
            core::sync::atomic::Ordering::SeqCst,
            core::sync::atomic::Ordering::SeqCst,
        ) {
            Ok(_) => true,
            Err(now) => now == asked,
        }
    }
}

record! {
    /// One x87 or MMX register, in the 16 bytes that `XSAVE` gives it (Intel SDM Vol. 1 §13.4.1,
    /// Table 13-1; AMD64 APM Vol. 2 §11.5.3, Table 11-2, rev. 3.38).
    #[derive(Default)]
    pub struct StReg {
        pub mantissa: u64,
        pub exponent_sign: u16,
        pub reserved: [u8; 6],
    }
}
record! {
    /// The area that `XSAVE` writes in 64-bit mode for x87, SSE and AVX, in the standard format, and that
    /// `XRSTOR` reads (Intel SDM Vol. 1 §13.4.1 Table 13-1, §13.4.2, and §13.5.3; AMD64 APM Vol. 2 §11.5.3,
    /// Table 11-2, rev. 3.38).
    ///
    /// Of the header, `XSAVE` writes only `xstate_bv`. It leaves `reserved_1` as it was, too. `XRSTOR` faults
    /// unless `xcomp_bv` and the first 8 bytes of `header_reserved` are zero (Intel SDM Vol. 2, `XSAVE` and
    /// `XRSTOR`). It doesn't look at the other 40.
    #[repr(align(64))]
    pub struct XSave {
        /// x87 FPU control word.
        pub fcw: u16,
        /// x87 FPU status word.
        pub fsw: u16,
        /// Abridged x87 FPU tag word.
        pub ftw: u8,
        pub reserved_0: u8,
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
        pub reserved_1: [u8; 96],
        /// `XSTATE_BV` bitmap in the 64-byte `XSAVE` header.
        pub xstate_bv: u64,
        /// `XCOMP_BV` bitmap in the 64-byte `XSAVE` header (0 for standard uncompacted format).
        pub xcomp_bv: u64,
        pub header_reserved: [u8; 48],
        /// Upper 128-bit halves of `YMM0`–`YMM15` (`AVX` state component 2).
        pub ymm_hi: [[u64; 2]; 16],
    }
}
const _: () = {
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
/// Which bits of `MXCSR` a CPU has. It says so in each area that `XSAVE` writes, and `XRSTOR` faults on any other bit. Intel's have 16. AMD's
/// also have bit 17, which lets SSE use addresses that aren't aligned (AMD64 APM Vol. 1 §4.2.2), and a program may set that one itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MxcsrBits(u32);
impl MxcsrBits {
    /// Every CPU with SSE has these. A 0 in the area says that these are all (Intel SDM Vol. 1 §11.6.6).
    const LEAST: u32 = 0xffbf;

    /// What the CPU has said in this area. Nobody else may have written that part.
    pub fn of(area: &XSave) -> MxcsrBits {
        MxcsrBits(match area.mxcsr_mask {
            0 => Self::LEAST,
            some => some,
        })
    }
    /// Bare: as it is in the area.
    pub const fn get(self) -> u32 {
        self.0
    }
    /// Whether the CPU can load this one.
    ///
    /// Bare: a program's `MXCSR`.
    pub const fn has_all_of(self, mxcsr: u32) -> bool {
        mxcsr & !self.0 == 0
    }
}
impl Default for XSave {
    /// As after a reset.
    fn default() -> XSave {
        XSave {
            fcw: 0,
            fsw: 0,
            ftw: 0,
            reserved_0: 0,
            fop: 0,
            fip: 0,
            fdp: 0,
            // Each SIMD exception masked; the rest comes from the empty header, as after a reset.
            mxcsr: 0x1f80,
            mxcsr_mask: 0,
            st: [StReg::default(); 8],
            xmm: [[0; 2]; 16],
            reserved_1: [0; 96],
            xstate_bv: 0,
            xcomp_bv: 0,
            header_reserved: [0; 48],
            ymm_hi: [[0; 2]; 16],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::Ordering::SeqCst;

    #[test]
    fn flush_if_parked_transitions() {
        let record = StealTime::zeroed();
        assert!(!record.flush_if_parked());
        assert_eq!(record.parked.load(SeqCst), 0);

        record.parked.store(StealTime::PARKED, SeqCst);
        assert!(record.flush_if_parked());
        assert_eq!(
            record.parked.load(SeqCst),
            StealTime::PARKED | StealTime::FLUSH
        );

        assert!(record.flush_if_parked());
        assert_eq!(
            record.parked.load(SeqCst),
            StealTime::PARKED | StealTime::FLUSH
        );

        record.parked.store(StealTime::FLUSH, SeqCst);
        assert!(!record.flush_if_parked());
        assert_eq!(record.parked.load(SeqCst), StealTime::FLUSH);
    }
}
