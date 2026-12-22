//! Platform-neutral linear guest-physical placement, software TLB, and stage-1 walker binding
//! for Carrick's software vCPU (`carrick-softmmu`).
//!
//! # Architecture (`carrick-sh/carrick#578`, slice 1a `#580`)
//!
//! - [`LinearPlacement`]: places guest-physical extents at `host = gpa + K` inside one reserved
//!   host virtual span and provides [`LinearPlacement::host`], the **only** conversion from an
//!   extent-authenticated guest-physical address ([`AuthenticatedGpa`]) to [`HostVa`].
//! - [`MmioHoles`]: excludes guest-physical MMIO regions (such as the xAPIC page at
//!   [`LAPIC_MMIO_BASE_GPA`] = `0xfee0_0000`) from placement and [`SoftTlb`] fills so accesses
//!   return [`WalkOutcome::Mmio`] / [`AccessOutcome::Mmio`] / [`ResolvedSpan::Mmio`] and never
//!   inject a `#PF`.
//! - [`SoftTlb`]: per-CPU direct-mapped 1024-entry L1 software TLB per access plane (`read`,
//!   `write`, `exec`) with 16-byte [`SoftTlbEntry`] records tagged by `va_page | mode_bits` and
//!   `addend = host_page - va_page`. Flushed on `mov cr3` ([`SoftTlb::flush_all`]), evicted across
//!   4 KiB or 2 MiB / 1 GiB sibling slots on `invlpg` ([`SoftTlb::evict_va`]), and write-plane
//!   flushed across CPUs when an authenticated frame becomes a code page
//!   ([`ExtentTable::mark_code_page`]).
//! - [`SoftWalker`]: binds [`HardwareWalker`], the x86 [`Stage1Walker`] over
//!   [`carrick_mmu_core::x86::descriptor_txn::translate_leaf_hardware`], over
//!   [`carrick_mmu_core::live_descriptor_words::LiveDescriptorWords`] in a single 4-level walk with
//!   hardware x86-64 permission semantics (`PRESENT`, `USER` vs CPL, `WRITE` with `CR0.WP`, `NX`
//!   with `EFER.NXE`, `CR4.SMAP` via `RFLAGS.AC` in `CPL0`, `CR4.SMEP` for `CPL0` instruction fetch
//!   on user pages, reserved bits vs `MAXPHYADDR`, non-leaf/leaf ignored software bits, atomic CAS
//!   `ACCESSED`/`DIRTY` updates, `COW` write classification, extent authentication
//!   `(Stage1Gpa, leaf.size, OwnerGeneration) -> AuthenticatedGpa`, and frame-keyed code-page
//!   generation bumping).
//! - [`resolve_leaf`]: the ISA-neutral slow path every binding shares: any [`Stage1Walker`] over
//!   [`AuthenticatedDescriptorWords`], the MMIO-hole screen, extent authentication of the leaf's
//!   whole span and [`LinearPlacement::host`]. x86 [`SoftWalker::walk_and_fill`] calls it with
//!   [`HardwareWalker`], and the contract test (`crates/carrick-softmmu/tests/softmmu_contract.rs`)
//!   calls it with `carrick_mmu_core::aarch64::stage1_walk::Aarch64Walker`; the AArch64 soft CPU
//!   engine uses [`physical_tlb::PhysicalTlb`] for stage-1 results and serves physical
//!   accesses through its memory provider.

#![no_std]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

#[cfg(any(test, feature = "std"))]
pub mod arbiter;
pub mod block_cache;
pub mod domains;
pub mod exclusive;
pub mod physical_tlb;
pub mod placement;
pub mod retirement;
pub mod slow_path;
pub mod tlb;
pub mod walker;

/// The neutral invalidation types a softmmu caller handles directly.
pub use carrick_core::mm::retirement::invalidation::{
    DomainCompletion, GenerationExhausted, InvalidationGeneration,
};
pub use domains::{
    ACCESSED, ADDRESS, Access, AuthenticatedGpa, COW, Cpl, CpuAccessMode, DEFAULT_MAX_PHY_ADDR,
    DIRTY, DescriptorRefusal, FaultClass, FrameGpa, GuestVa, HUGE, HardwareFaultClass,
    HardwareWalkConfig, HardwareWalkContext, HardwareWalker, LeafSize, LeafSpan,
    LiveDescriptorWords, MAX_AD_CAS_RETRIES, MAX_MAX_PHY_ADDR, MAY_EXEC, MAY_WRITE,
    MIN_MAX_PHY_ADDR, NX, OwnerGeneration, PAGE, PAGE_BASE_MASK_4K, PAGE_OFFSET_MASK_4K,
    PAGE_SHIFT_4K, PAGE_SIZE_4K, PAT_LARGE, PREPARED, PRESENT, PRIVATE, PageFaultClass,
    PageFaultErrorCode, PageFaultInfo, RETIRED, RootGpa, SoftCpuException, SoftFaultClass,
    SoftTranslationError, Stage1Gpa, Stage1Leaf, Stage1Walker, TranslatedLeaf, USER, UserVa, WRITE,
    WalkError, X86Page4K, has_hardware_reserved_bits_when_present, reserved_phyaddr_mask,
    translate_leaf_hardware,
};
pub use exclusive::ExclusiveFrame;
pub use placement::{
    HostVa, LAPIC_MMIO_BASE_GPA, LAPIC_MMIO_SIZE_BYTES, LinearPlacement, MAX_MMIO_HOLES, MmioHole,
    MmioHoles, PlacementError, PlacementGpa, PlacementSegment, X86HostPage4K,
};
pub use retirement::{
    InventoryTerminal, LookupAdmission, PendingRetirement, RetirementWaitError, RunningSeat,
    SOFT_VCPU_MEMBERS, SeatAdmission, SoftAdmitError, SoftDomainHandle, SoftRequester,
    SoftSeatError, SoftVcpu, SoftVcpuSeat,
};
pub use tlb::{
    InlinePage, InlineRamPage, InlineReadLease, InlineReadPage, InlineReadTlbStorage,
    InlineWriteLease, InlineWritePage, InlineWriteTlbStorage, PAGE_SIZE_4K_USIZE,
    PendingVaEvictions, PinnedReadPage, PinnedWritePage, ReadTlbView, SOFT_TLB_BITS,
    SOFT_TLB_ENTRIES, SOFT_TLB_INDEX_MASK, SOFT_TLB_PENDING_VA_CAP, SOFT_TLB_REGIME_SLOTS, SoftTlb,
    SoftTlbEntry, SoftTlbPlane, SoftTlbRegimeKey, SoftTlbRegimeOutcome, SoftTlbStats,
    TLB_MAX_REGIME_TAG, TLB_TAG_AC_BIT, TLB_TAG_CPL3_BIT, TLB_TAG_INVALID, TLB_TAG_MODE_MASK,
    TLB_TAG_NXE_OFF_BIT, TLB_TAG_REGIME_MASK, TLB_TAG_REGIME_SHIFT, TLB_TAG_SMAP_OFF_BIT,
    TLB_TAG_SMEP_OFF_BIT, TLB_TAG_WP_OFF_BIT, VaMatch, WriteTlbView,
};
pub use walker::{
    FIX_ACTIVATION, FIX_CODE_WRITE, FIX_EPOCH_AFTER_WALK, FIX_KICK_FIRST, FIX_LOCK_FREE_ADMIT, FIX_MIXED_BLOCK, FIX_SINGLE_STORE, FIX_SPLIT_STOP, FIX_XCHG,
    SPIKE_FIXES, spike_fix,
};
pub use walker::{
    AccessOutcome, AuthenticatedDescriptorWords, ExtentCloneError, ExtentCursorError,
    ExtentEditError, ExtentEpoch, ExtentRecord, ExtentRefresh, ExtentTable, ExtentTableId,
    ExtentViewCursor, HostWriteError, LeafResolveError, Reclaimed, ResolvedAccess, ResolvedLeaf,
    ResolvedSpan, RetiredIdentity, Retirement, SoftMmuMemory, SoftWalker, SoftWalkerStats,
    WalkOutcome, resolve_leaf,
};

/// Execution budget for a soft-CPU run, shared by the x86 and AArch64 soft
/// carriers (#4078).
///
/// Production runs use [`Self::Unbounded`] (matching hardware carriers, where
/// only traps, timer IRQs, kicks, and external deadlines end pure compute
/// loops); tests and probes that witness a finite block ceiling opt into
/// [`Self::Bounded`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SoftBlockBudget {
    #[default]
    Unbounded,
    Bounded(u64),
}

impl SoftBlockBudget {
    pub const UNBOUNDED: Self = Self::Unbounded;

    #[must_use]
    pub const fn bounded(limit: u64) -> Self {
        Self::Bounded(limit)
    }

    #[must_use]
    pub const fn bound(self) -> Option<u64> {
        match self {
            Self::Unbounded => None,
            Self::Bounded(limit) => Some(limit),
        }
    }

    #[must_use]
    pub const fn is_exhausted(self, spent: u64) -> bool {
        matches!(self, Self::Bounded(limit) if spent >= limit)
    }

    #[must_use]
    pub const fn remaining(self, spent: u64) -> Option<u64> {
        match self {
            Self::Unbounded => None,
            Self::Bounded(limit) => Some(limit.saturating_sub(spent)),
        }
    }
}

#[cfg(test)]
mod budget_tests {
    use super::SoftBlockBudget;

    #[test]
    fn soft_block_budget_distinguishes_unbounded_from_bounded() {
        let unbounded = SoftBlockBudget::Unbounded;
        assert_eq!(unbounded.bound(), None);
        assert!(!unbounded.is_exhausted(0));
        assert!(!unbounded.is_exhausted(u64::MAX));
        assert_eq!(unbounded.remaining(100_000_000), None);

        let bounded = SoftBlockBudget::bounded(8);
        assert_eq!(bounded.bound(), Some(8));
        assert!(!bounded.is_exhausted(7));
        assert!(bounded.is_exhausted(8));
        assert!(bounded.is_exhausted(9));
        assert_eq!(bounded.remaining(3), Some(5));
        assert_eq!(bounded.remaining(10), Some(0));
    }
}
