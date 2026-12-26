//! A soft CPU for x86-64 guests, on x86-64 Linux.
//!
//! It copies the guest's instructions into memory of its own, a block at a time. Most of them run there as they
//! are, with an address check in front of each access to memory (`emit`). The rest run in Rust, one by one
//! (`context`, `avx`, `privileged`). `cpu` finds the next block, `machine` delivers interrupts and faults, and
//! `apic` is the interrupt controller with its timer.
//!
//! It came from the old carrick, `main` at 0dca8939e7. On any other machine this crate is empty.
#![cfg_attr(
    all(target_os = "linux", target_arch = "x86_64"),
    expect(
        clippy::indexing_slicing,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::little_endian_bytes,
        clippy::disallowed_methods,
        clippy::wildcard_enum_match_arm,
        clippy::fn_params_excessive_bools,
        clippy::let_underscore_must_use,
        reason = "imported from main at 0dca8939e7: 1.7c"
    )
)]

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod address;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod apic;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod avx;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod bits;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod block;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod cflow;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod context;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod cpu;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod cpuid;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod decode;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod emit;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod machine;
#[cfg(carrick_planted)]
pub mod mistakes;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod mmu;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod msr;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod privileged;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod segment;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod span;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod tables;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use apic::{
    ApicCluster, ApicNode, BLOCK_TSC_FOLD_BLOCKS, LAPIC_APR_OFFSET, LAPIC_DEFAULT_PHYS_BASE,
    LAPIC_DFR_OFFSET, LAPIC_EOI_OFFSET, LAPIC_ESR_ILLEGAL_REG_ADDRESS, LAPIC_ESR_OFFSET,
    LAPIC_ESR_RECEIVE_ILLEGAL_VECTOR, LAPIC_ESR_SEND_ILLEGAL_VECTOR, LAPIC_ICR_DELIVERY_FIXED,
    LAPIC_ICR_DELIVERY_LOWEST_PRIORITY, LAPIC_ICR_DELIVERY_MODE_MASK,
    LAPIC_ICR_DELIVERY_STATUS_PENDING, LAPIC_ICR_DEST_MODE_LOGICAL, LAPIC_ICR_HIGH_OFFSET,
    LAPIC_ICR_LEVEL_ASSERT, LAPIC_ICR_LOW_OFFSET, LAPIC_ICR_SHORTHAND_ALL_EXCLUDING_SELF,
    LAPIC_ICR_SHORTHAND_ALL_INCLUDING_SELF, LAPIC_ICR_SHORTHAND_MASK, LAPIC_ICR_SHORTHAND_NONE,
    LAPIC_ICR_SHORTHAND_SELF, LAPIC_ICR_SHORTHAND_SHIFT, LAPIC_ICR_TRIGGER_LEVEL, LAPIC_ID_OFFSET,
    LAPIC_IRR_BASE_OFFSET, LAPIC_ISR_BASE_OFFSET, LAPIC_LDR_OFFSET, LAPIC_LVT_CMCI_OFFSET,
    LAPIC_LVT_ERROR_OFFSET, LAPIC_LVT_LINT0_OFFSET, LAPIC_LVT_LINT1_OFFSET, LAPIC_LVT_MASKED,
    LAPIC_LVT_PMC_OFFSET, LAPIC_LVT_THERMAL_OFFSET, LAPIC_LVT_TIMER_MODE_MASK,
    LAPIC_LVT_TIMER_MODE_ONESHOT, LAPIC_LVT_TIMER_MODE_PERIODIC, LAPIC_LVT_TIMER_MODE_SHIFT,
    LAPIC_LVT_TIMER_MODE_TSC_DEADLINE, LAPIC_LVT_TIMER_OFFSET, LAPIC_MIN_VALID_VECTOR,
    LAPIC_MMIO_SIZE, LAPIC_PPR_OFFSET, LAPIC_RRD_OFFSET, LAPIC_SVR_ENABLE, LAPIC_SVR_OFFSET,
    LAPIC_SVR_RESET, LAPIC_TIMER_CCR_OFFSET, LAPIC_TIMER_DCR_OFFSET, LAPIC_TIMER_ICR_OFFSET,
    LAPIC_TMR_BASE_OFFSET, LAPIC_TPR_OFFSET, LAPIC_VERSION_DEFAULT, LAPIC_VERSION_OFFSET,
    LapicTimerMode, LocalApic, ManualTscClock, MonotonicTscClock, TscClock,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use block::{BlockExit, BlockFetchFault, MAX_INSN_BYTES, PlannedBlock, plan_block_from_memory};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use cflow::{eval_cc, resolve_cflow};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use context::{
    AdmitRefused, DescriptorTablePtr, FxsaveArea, HostAccess, SoftCpuContext, SoftSegment,
    X86Exception, X86ExceptionVector, reg,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use cpu::{
    JitCodeBuffer, RunningContext, RunningCpu, SoftCpu, SoftCpuExit, SoftCpuNewError, X86_RESIDENCY,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use cpuid::{CpuidAuthority, CpuidRegs, DEFAULT_TSC_HZ, GuestCpuidView};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use decode::{CflowKind, DecodedInsn, InsnClass, Lacking, SensitiveOp, classify, gpr_index};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use emit::{EmitError, EmittedBlock, JitStage, emit_block};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use machine::{ChainedLaunch, RunningMachine, SoftMachine, SoftMachineExit};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use mmu::{
    Access, AuthenticatedDescriptorWords, AuthenticatedGpa, Cpl, CpuAccessMode, DescriptorRefusal,
    DomainCompletion, ExtentEditError, ExtentRecord, ExtentTable, FrameGpa, GuestVa, HostVa,
    InventoryTerminal, LinearPlacement, LiveDescriptorWords, LookupAdmission, MmioHoles,
    OwnerGeneration, PF_ERR_INSTR, PF_ERR_PRESENT, PF_ERR_RSVD, PF_ERR_USER, PF_ERR_WRITE,
    PageFaultErrorCode, PageFaultInfo, PendingRetirement, Reclaimed, RetiredIdentity, Retirement,
    RetirementWaitError, RootGpa, SOFT_TLB_BITS, SOFT_TLB_ENTRIES, SOFT_TLB_INDEX_MASK,
    SOFT_TLB_INVALID_TAG, SOFT_TLB_OFFSET_MASK, SOFT_TLB_PAGE_MASK, SOFT_TLB_PAGE_SHIFT,
    SOFT_TLB_PAGE_SIZE, SOFT_TLB_TAG_AC_BIT, SOFT_TLB_TAG_CPL3_BIT, SoftAccessKind,
    SoftCpuException, SoftMemoryFault, SoftMmuMemory, SoftPageFault, SoftRequester, SoftSeatError,
    SoftTlb, SoftTlbEntry, SoftTlbPlane, SoftTlbStats, SoftTranslationError, SoftVcpuSeat,
    SoftWalker, Stage1Gpa, WalkOutcome, cpu_access_mode, is_canonical_va, read_guest_bytes,
    tlb_tag_mode_bits, translate_va, translate_with_frame, write_guest_bytes,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use msr::{
    DEFAULT_IA32_APIC_BASE, DEFAULT_IA32_PAT, EFER_LMA, EFER_LME, EFER_NXE, EFER_SCE,
    EFER_VALID_MASK, MSR_IA32_APIC_BASE, MSR_IA32_CSTAR, MSR_IA32_EFER, MSR_IA32_FMASK,
    MSR_IA32_FS_BASE, MSR_IA32_GS_BASE, MSR_IA32_KERNEL_GS_BASE, MSR_IA32_LSTAR,
    MSR_IA32_MISC_ENABLE, MSR_IA32_PAT, MSR_IA32_SFMASK, MSR_IA32_STAR, MSR_IA32_TSC,
    MSR_IA32_TSC_DEADLINE, MsrCapabilities, MsrError, MsrFile, MsrIndex, MsrWriteEffects,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use segment::{Ring, Selector};
