//! What the x86-64 CPU leaf and its adapters agree on.
//!
//! No other code names these. Neither side may use the other, so the numbers are here.
use crate::laid_out;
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
/// How the host's interrupt arrives.
pub const HOST_VECTOR: u8 = 0x40;

/// Set in the first word of [`BootRecord::platform`](crate::BootRecord::platform) if the hypervisor
/// says which CPUs it has parked, and will flush one of those itself. [`StealTime`] has the rest.
pub const FLUSHES_PARKED: u64 = 1;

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
