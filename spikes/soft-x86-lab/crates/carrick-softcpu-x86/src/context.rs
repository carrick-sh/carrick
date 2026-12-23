//! Per-vCPU execution context (`SoftCpuContext`), gateway machine-code trampolines,
//! slow-path soft-TLB/bounce helpers, and checked complex instruction helpers.

use std::collections::HashMap;
use std::mem::offset_of;
use std::num::NonZeroU64;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use carrick_softmmu::{FIX_CODE_WRITE, FIX_SINGLE_STORE, FIX_SPLIT_STOP, spike_fix};

use crate::apic::{ApicCluster, ApicNode, LocalApic, TscClock};
use crate::cflow::compute_effective_va;
use crate::cpuid::DEFAULT_TSC_HZ;
use crate::decode::gpr_index;
use crate::emit::{EmitError, JitStage};
use crate::mmu::{
    Cpl, CpuAccessMode, ExtentTable, FrameGpa, RootGpa, SOFT_TLB_OFFSET_MASK, SOFT_TLB_PAGE_MASK,
    SOFT_TLB_PAGE_SIZE, SoftAccessKind, SoftMmuMemory, SoftPageFault, SoftSeatError, SoftTlb,
    SoftTlbStats, SoftVcpuSeat, SoftWalker, TranslatedTarget, is_canonical_va,
};

#[derive(Clone, Copy)]
pub(crate) struct ActiveInsn {
    va: u64,
    insn: Instruction,
    fp_leaf: Option<FpLeafFn>,
    avx_leaf: Option<crate::avx::LeafFn>,
    x87_opcode: u16,
    is_avx: bool,
    /// For an AVX-step instruction: which operands it writes, classified
    /// once when the block is prepared rather than on every step (#3920).
    avx_access: crate::avx::Access,
}

/// Pre-classified instruction metadata cached per translated block so block
/// cache hits skip per-instruction classification and `Vec` rebuilding.
pub(crate) struct PreparedBlock {
    pub(crate) insns: Box<[ActiveInsn]>,
    /// True when at least one AVX instruction needed a leaf whose control-register
    /// check failed at cache-insertion time (e.g. `CR4.OSXSAVE == 0`); those rare
    /// blocks re-run preparation on entry in case CR0/CR4/XCR0 changed.
    pub(crate) has_deferred_avx: bool,
    /// Precomputed check for `CR0.EM`/`CR0.TS` legacy XMM trapping on the first
    /// instruction of the block.
    pub(crate) first_is_legacy_xmm: bool,
    /// True when any instruction in the block may read or write host XMM/x87/MXCSR
    /// state. Integer-only blocks skip gateway `FXSAVE`/`FXRSTOR`/`MOVDQU` transitions.
    pub(crate) uses_native_simd: bool,
}

/// Monomorphized translation callback for active [`SoftMmuMemory`] during block execution.
type ActiveTranslateFn =
    unsafe fn(&mut SoftCpuContext, u64, SoftAccessKind) -> Result<TranslatedTarget, SoftPageFault>;

enum ActiveMemOp {
    CodePageWrite(carrick_softmmu::AuthenticatedGpa),
    AcquireSplitLock,
    ReleaseSplitLock,
}

type ActiveMemOpFn = unsafe fn(&mut SoftCpuContext, ActiveMemOp);

unsafe fn mem_op_for_mem<M: SoftMmuMemory>(ctx: &mut SoftCpuContext, op: ActiveMemOp) {
    let Some(mem_ptr) = ctx.active_mem_ptr else {
        return;
    };
    let mem = unsafe { mem_ptr.cast::<M>().as_mut() };
    match op {
        ActiveMemOp::CodePageWrite(frame) if spike_fix(FIX_CODE_WRITE) => {
            mem.with_extents_mut(|extents| extents.end_code_write(frame));
        }
        ActiveMemOp::CodePageWrite(frame) => {
            let _ = mem.with_extents_mut(|extents| extents.on_code_page_write(frame, &mut []));
        }
        ActiveMemOp::AcquireSplitLock => mem.acquire_split_lock(),
        ActiveMemOp::ReleaseSplitLock => mem.release_split_lock(),
    }
}

/// Monomorphized [`ActiveTranslateFn`] adapter for any `M: SoftMmuMemory`.
///
/// # Safety
///
/// `ctx.active_mem_ptr` must point to a valid, exclusively borrowed `M` for the call duration.
unsafe fn translate_for_mem<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    va: u64,
    kind: SoftAccessKind,
) -> Result<TranslatedTarget, SoftPageFault> {
    if ctx.seat.is_running() {
        let mode = ctx.access_mode();
        if let Some(host_addr) = ctx
            .tlb
            .probe(carrick_softmmu::GuestVa::new(va), 1, kind, mode)
        {
            return Ok(TranslatedTarget::Ram(host_addr as *mut u8));
        }
    }
    let mem_ptr = ctx.active_mem_ptr.ok_or(SoftPageFault::new(va, 0))?;
    let mem = unsafe { mem_ptr.cast::<M>().as_mut() };
    let (target, code_frame) = crate::mmu::translate_target_va_with_code_frame(ctx, mem, va, kind)?;
    if let Some(frame) = code_frame
        && !ctx.pending_code_write_frames.contains(&Some(frame))
        && (!spike_fix(FIX_CODE_WRITE)
            || mem.with_extents_mut(|extents| extents.begin_code_write(frame)))
    {
        ctx.record_pending_code_write(frame);
    }
    Ok(target)
}

/// Architectural x86_64 general-purpose register indices in [`SoftCpuContext::gpr`].
pub mod reg {
    pub const RAX: usize = 0;
    pub const RCX: usize = 1;
    pub const RDX: usize = 2;
    pub const RBX: usize = 3;
    pub const RSP: usize = 4;
    pub const RBP: usize = 5;
    pub const RSI: usize = 6;
    pub const RDI: usize = 7;
    pub const R8: usize = 8;
    pub const R9: usize = 9;
    pub const R10: usize = 10;
    pub const R11: usize = 11;
    pub const R12: usize = 12;
    pub const R13: usize = 13;
    pub const R14: usize = 14;
    pub const R15: usize = 15;
}

pub const EXIT_REASON_CONTINUE: u64 = 0;
pub const EXIT_REASON_SYSCALL: u64 = 1;
pub const EXIT_REASON_CFLOW: u64 = 2;
pub const EXIT_REASON_SENSITIVE: u64 = 3;
pub const EXIT_REASON_EXCEPTION: u64 = 4;
pub(crate) const EXIT_REASON_RESTART: u64 = 5;
/// Maximum completed REP elements per execution window (at most 32 KiB).
pub const REP_ITERATION_BUDGET: u64 = 4096;

pub const CTX_GPR_R14_OFF: usize = offset_of!(SoftCpuContext, gpr) + reg::R14 * 8;
pub const CTX_GPR_R15_OFF: usize = offset_of!(SoftCpuContext, gpr) + reg::R15 * 8;
pub const CTX_RIP_OFF: usize = offset_of!(SoftCpuContext, rip);
pub const CTX_FS_BASE_OFF: usize =
    offset_of!(SoftCpuContext, msrs) + crate::msr::MsrFile::FS_BASE_OFFSET;
pub const CTX_GS_BASE_OFF: usize =
    offset_of!(SoftCpuContext, msrs) + crate::msr::MsrFile::GS_BASE_OFFSET;
pub const CTX_TLB_TAG_BITS_OFF: usize = offset_of!(SoftCpuContext, tlb_tag_bits);
pub const CTX_EXIT_REASON_OFF: usize = offset_of!(SoftCpuContext, exit_reason);
pub const CTX_EXIT_INSN_VA_OFF: usize = offset_of!(SoftCpuContext, exit_insn_va);
pub const CTX_PROBE_SPILL0_OFF: usize = offset_of!(SoftCpuContext, probe_spill);
pub const CTX_PROBE_SPILL1_OFF: usize = offset_of!(SoftCpuContext, probe_spill) + 8;
pub const CTX_VIRT_SPILL0_OFF: usize = offset_of!(SoftCpuContext, virt_spill);
pub const CTX_VIRT_SPILL1_OFF: usize = offset_of!(SoftCpuContext, virt_spill) + 8;
pub const CTX_SAVED_LAHF_OFF: usize = offset_of!(SoftCpuContext, saved_lahf);
pub const CTX_SLOW_PATH_FN_OFF: usize = offset_of!(SoftCpuContext, slow_path_fn);
pub const CTX_BOUNCE_COMMIT_FN_OFF: usize = offset_of!(SoftCpuContext, bounce_commit_fn);
pub const CTX_COMPLEX_STEP_FN_OFF: usize = offset_of!(SoftCpuContext, complex_step_fn);
pub const CTX_EXIT_TRAMPOLINE_FN_OFF: usize = offset_of!(SoftCpuContext, exit_trampoline_fn);
pub(crate) const CTX_VIRT_RSP_SPILL_OFF: usize = offset_of!(SoftCpuContext, virt_rsp_spill);
pub(crate) const CTX_BLOCK_START_VA_OFF: usize = offset_of!(SoftCpuContext, block_start_va);
pub(crate) const CTX_ACTIVE_INSNS_PTR_OFF: usize =
    offset_of!(SoftCpuContext, active_block_insns_ptr);
pub(crate) const CTX_ACTIVE_INSNS_LEN_OFF: usize =
    offset_of!(SoftCpuContext, active_block_insns_len);
pub(crate) const CTX_CHAIN_FUEL_OFF: usize = offset_of!(SoftCpuContext, chain_fuel);
pub(crate) const CTX_CHAIN_SITE_OFF: usize = offset_of!(SoftCpuContext, chain_site);
pub(crate) const CTX_CHAIN_ATTENTION_OFF: usize = offset_of!(SoftCpuContext, chain_attention);
pub const CTX_FXSAVE_OFF: usize = offset_of!(SoftCpuContext, fxsave);
pub const CTX_TLB_READ_OFF: usize = offset_of!(SoftCpuContext, tlb);
pub const CTX_TLB_WRITE_OFF: usize = CTX_TLB_READ_OFF + SoftTlb::WRITE_PLANE_OFFSET;

/// Architectural x86_64 exception vectors surfaced by `carrick-softcpu-x86`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum X86ExceptionVector {
    DivideError = 0,
    Debug = 1,
    NonMaskableInterrupt = 2,
    Breakpoint = 3,
    Overflow = 4,
    BoundRangeExceeded = 5,
    InvalidOpcode = 6,
    DeviceNotAvailable = 7,
    DoubleFault = 8,
    InvalidTss = 10,
    SegmentNotPresent = 11,
    StackSegmentFault = 12,
    GeneralProtection = 13,
    PageFault = 14,
    X87FloatingPoint = 16,
    AlignmentCheck = 17,
    MachineCheck = 18,
    SimdFloatingPoint = 19,
}

impl X86ExceptionVector {
    /// Intel SDM Vol. 3A §6.13 / Table 6-1: whether hardware delivery of this
    /// exception vector pushes an error code onto the target stack.
    #[must_use]
    pub const fn has_error_code(self) -> bool {
        matches!(
            self,
            Self::DoubleFault
                | Self::InvalidTss
                | Self::SegmentNotPresent
                | Self::StackSegmentFault
                | Self::GeneralProtection
                | Self::PageFault
                | Self::AlignmentCheck
        )
    }
}

/// Typed architectural exception raised by guest execution without host signals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X86Exception {
    pub vector: X86ExceptionVector,
    pub rip: u64,
    pub error_code: Option<u32>,
    pub cr2: Option<u64>,
}

impl X86Exception {
    #[must_use]
    pub const fn new(
        vector: X86ExceptionVector,
        rip: u64,
        error_code: Option<u32>,
        cr2: Option<u64>,
    ) -> Self {
        Self {
            vector,
            rip,
            error_code,
            cr2,
        }
    }
    #[must_use]
    pub const fn divide_error(rip: u64) -> Self {
        Self::new(X86ExceptionVector::DivideError, rip, None, None)
    }
    #[must_use]
    pub const fn debug(rip: u64) -> Self {
        Self::new(X86ExceptionVector::Debug, rip, None, None)
    }
    #[must_use]
    pub const fn breakpoint(rip: u64) -> Self {
        Self::new(X86ExceptionVector::Breakpoint, rip, None, None)
    }
    #[must_use]
    pub const fn overflow(rip: u64) -> Self {
        Self::new(X86ExceptionVector::Overflow, rip, None, None)
    }
    #[must_use]
    pub const fn invalid_opcode(rip: u64) -> Self {
        Self::new(X86ExceptionVector::InvalidOpcode, rip, None, None)
    }
    #[must_use]
    pub const fn device_not_available(rip: u64) -> Self {
        Self::new(X86ExceptionVector::DeviceNotAvailable, rip, None, None)
    }
    #[must_use]
    pub const fn double_fault(rip: u64) -> Self {
        Self::new(X86ExceptionVector::DoubleFault, rip, Some(0), None)
    }
    #[must_use]
    pub const fn invalid_tss(rip: u64, code: u32) -> Self {
        Self::new(X86ExceptionVector::InvalidTss, rip, Some(code), None)
    }
    #[must_use]
    pub const fn segment_not_present(rip: u64, code: u32) -> Self {
        Self::new(X86ExceptionVector::SegmentNotPresent, rip, Some(code), None)
    }
    #[must_use]
    pub const fn stack_segment_fault(rip: u64, code: u32) -> Self {
        Self::new(X86ExceptionVector::StackSegmentFault, rip, Some(code), None)
    }
    #[must_use]
    pub const fn general_protection(rip: u64, code: u32) -> Self {
        Self::new(X86ExceptionVector::GeneralProtection, rip, Some(code), None)
    }
    #[must_use]
    pub const fn page_fault(rip: u64, code: u32, cr2: u64) -> Self {
        Self::new(X86ExceptionVector::PageFault, rip, Some(code), Some(cr2))
    }
    #[must_use]
    pub const fn alignment_check(rip: u64) -> Self {
        Self::new(X86ExceptionVector::AlignmentCheck, rip, Some(0), None)
    }
}

/// Architectural `GDTR`/`IDTR` 10-byte pseudo-descriptor (`u16` byte limit + 64-bit linear base).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DescriptorTablePtr {
    pub limit: u16,
    pub base: u64,
}

impl DescriptorTablePtr {
    #[must_use]
    pub const fn new(limit: u16, base: u64) -> Self {
        Self { limit, base }
    }
}

/// Hidden segment descriptor cache (`CS`, `SS`, `DS`, `ES`, `FS`, `GS`, `LDTR`, `TR`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SoftSegment {
    pub selector: u16,
    pub base: u64,
    pub limit: u32,
    /// VMX-formatted access rights: bits `[7:0]` = Type/S/DPL/P, bits `[15:12]` = AVL/L/DB/G, bit 16 = unusable.
    pub ar: u32,
}

impl SoftSegment {
    pub const UNUSABLE_BIT: u32 = 1 << 16;

    #[must_use]
    pub const fn unusable() -> Self {
        Self {
            selector: 0,
            base: 0,
            limit: 0,
            ar: Self::UNUSABLE_BIT,
        }
    }

    /// IA-32e NULL stack segment loaded on an inter-privilege IDT stack switch
    /// (SDM Vol. 3A §6.14.2), preserving `RPL == DPL == cpl` for VMX guest-state checks.
    #[must_use]
    pub fn null_stack(cpl: u8) -> Self {
        let rpl = u16::from(cpl & 3);
        Self {
            selector: rpl,
            base: 0,
            limit: 0,
            ar: Self::UNUSABLE_BIT | (u32::from(cpl & 3) << 5),
        }
    }

    #[must_use]
    pub const fn kernel_code64(selector: u16) -> Self {
        Self {
            selector: selector & !3,
            base: 0,
            limit: 0xffff_ffff,
            ar: 0xa09b,
        }
    }

    #[must_use]
    pub const fn kernel_data(selector: u16) -> Self {
        Self {
            selector: selector & !3,
            base: 0,
            limit: 0xffff_ffff,
            ar: 0xc093,
        }
    }

    #[must_use]
    pub const fn user_code64(selector: u16) -> Self {
        Self {
            selector: selector | 3,
            base: 0,
            limit: 0xffff_ffff,
            ar: 0xa0fb,
        }
    }

    #[must_use]
    pub const fn user_data(selector: u16) -> Self {
        Self {
            selector: selector | 3,
            base: 0,
            limit: 0xffff_ffff,
            ar: 0xc0f3,
        }
    }

    #[must_use]
    pub const fn tss64_busy(selector: u16, base: u64, limit: u32) -> Self {
        Self {
            selector: selector & !3,
            base,
            limit,
            ar: 0x008b,
        }
    }

    #[must_use]
    pub const fn is_unusable(self) -> bool {
        (self.ar & Self::UNUSABLE_BIT) != 0
    }

    #[must_use]
    pub const fn is_present(self) -> bool {
        !self.is_unusable() && (self.ar & (1 << 7)) != 0
    }

    #[must_use]
    pub const fn dpl(self) -> u8 {
        ((self.ar >> 5) & 3) as u8
    }

    #[must_use]
    pub const fn is_64bit_code(self) -> bool {
        !self.is_unusable()
            && (self.ar & (1 << 4)) != 0
            && (self.ar & (1 << 3)) != 0
            && (self.ar & (1 << 13)) != 0
            && (self.ar & (1 << 14)) == 0
    }
}

/// Bounce-buffer writeback descriptors populated when a writable operand straddles two 4 KiB pages.
#[derive(Clone, Copy, Debug, Default)]
struct BounceWriteback {
    pub host_ptr0: *mut u8,
    pub len0: usize,
    pub host_ptr1: *mut u8,
    pub len1: usize,
}

/// Fixed architectural MXCSR mask: DAZ is optional on x86_64 and is not exposed.
pub const GUEST_MXCSR_MASK: u32 = 0x0000_ffbf;

/// Aligned 512-byte FXSAVE area (`fxsave64`/`fxrstor64` require 16-byte alignment).
#[repr(C, align(16))]
#[derive(Clone, Debug)]
pub struct FxsaveArea(pub [u8; 512]);

impl Default for FxsaveArea {
    fn default() -> Self {
        let mut bytes = [0u8; 512];
        bytes[0..2].copy_from_slice(&0x037Fu16.to_le_bytes());
        bytes[24..28].copy_from_slice(&0x1F80u32.to_le_bytes());
        bytes[28..32].copy_from_slice(&GUEST_MXCSR_MASK.to_le_bytes());
        Self(bytes)
    }
}

/// Unique, non-reusable identity of one [`SoftCpuContext`] instance (#3863).
///
/// Allocated monotonically from a process-wide counter in
/// [`SoftCpuContext::new`], stored privately with no setter, and moved with
/// the context when a parked context is swapped or migrated. Because
/// `SoftCpuContext` is not `Clone` and its `tlb` and `seat` are `pub(crate)`,
/// equal identity guarantees the same TLB and invalidation seat vouched for
/// any cached chain links.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ContextIdentity(NonZeroU64);

impl ContextIdentity {
    fn allocate() -> Result<Self, SoftSeatError> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                cur.checked_add(1)
            })
            .map_err(|_| SoftSeatError::Full)?;
        NonZeroU64::new(id).map(Self).ok_or(SoftSeatError::Full)
    }
}

/// Per-CPU architectural and runtime context pointed to by `%r15` during block execution.
///
/// ```compile_fail
/// use carrick_softcpu_x86::context::{SoftCpuContext, softcpu_mem_slow_path};
/// softcpu_mem_slow_path(&mut SoftCpuContext::new(), 0, 0);
/// ```
///
/// ```compile_fail
/// use carrick_softcpu_x86::context::{SoftCpuContext, softcpu_commit_bounce};
/// softcpu_commit_bounce(&mut SoftCpuContext::new());
/// ```
///
/// ```compile_fail
/// use carrick_softcpu_x86::context::{SoftCpuContext, softcpu_step_complex};
/// softcpu_step_complex(&mut SoftCpuContext::new(), 0);
/// ```
///
/// The raw translated entry is internal even for callers using unsafe Rust.
/// ```compile_fail
/// use carrick_softcpu_x86::context::softcpu_enter_translated;
/// let _ = softcpu_enter_translated;
/// ```
/// Contexts carry a unique, non-reusable identity and cannot be cloned:
/// ```compile_fail,E0277
/// use carrick_softcpu_x86::SoftCpuContext;
/// fn assert_clone<T: Clone>() {}
/// fn main() { assert_clone::<SoftCpuContext>(); }
/// ```
/// Context identity is private and has no external getter or setter:
/// ```compile_fail,E0616
/// use carrick_softcpu_x86::SoftCpuContext;
/// fn read_field(ctx: &SoftCpuContext) { let _ = ctx.identity; }
/// ```
/// ```compile_fail,E0624
/// use carrick_softcpu_x86::SoftCpuContext;
/// fn read_id(ctx: &SoftCpuContext) { let _ = ctx.identity(); }
/// ```
#[repr(C, align(64))]
pub struct SoftCpuContext {
    pub gpr: [u64; 16],
    pub rip: u64,
    pub rflags: u64,
    pub tlb_tag_bits: u64,
    host_rsp: u64,
    entry_exec_addr: u64,
    pub exit_reason: u64,
    pub exit_insn_va: u64,
    probe_spill: [u64; 2],
    virt_spill: [u64; 2],
    saved_lahf: u64,
    slow_path_fn: u64,
    bounce_commit_fn: u64,
    complex_step_fn: u64,
    exit_trampoline_fn: u64,
    /// Blocks the current launch may still run (#3863). A chained edge
    /// decrements it and leaves translated code at zero.
    chain_fuel: u64,
    /// Address of the link word of the chained exit translated code last
    /// left through; zero when it left any other way. A chained block's
    /// entry clears it.
    chain_site: u64,
    /// Address of the vCPU's attention word ([`ApicNode`]): non-zero there
    /// ends a chain at the next edge.
    chain_attention: u64,
    /// Accounting for `chain_fuel`, and the domain code epoch the launch
    /// started under.
    chain_meter: carrick_softmmu::block_cache::ChainFuel,
    chain_epoch: u64,
    bounce_active: u64,
    bounce_buf: [u8; 64],
    pub fxsave: FxsaveArea,
    /// XSAVE component 2, in architectural YMM0..YMM15 order.
    pub ymm_hi128: [u8; 256],
    /// This CPU's translation cache. Private so it is only ever served
    /// through `seat` (one cache per member of the inventory's domain).
    pub(crate) tlb: SoftTlb,
    pub walker: SoftWalker,
    pub cpl: u8,
    pub pkru: u32,
    pub(crate) bmi1: bool,
    pub(crate) lzcnt: bool,
    pub(crate) legacy_features: u32,
    pub(crate) extended_features: u32,
    pub(crate) fpu: bool,
    pub(crate) baseline_features: u32,
    pub xcr0: u64,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub block_start_va: u64,
    pub pending_exception: Option<X86Exception>,
    bounce_writeback: BounceWriteback,
    active_mem_ptr: Option<NonNull<()>>,
    active_translate_fn: Option<ActiveTranslateFn>,
    active_mem_op_fn: Option<ActiveMemOpFn>,
    pending_code_write_frames: [Option<carrick_softmmu::AuthenticatedGpa>; 2],
    split_lock_held: bool,
    active_block_insns_ptr: *const ActiveInsn,
    active_block_insns_len: usize,
    fp_leaves: HashMap<Vec<u8>, FpLeaf>,
    avx_leaves: HashMap<Vec<u8>, crate::avx::Leaf>,
    host_fxsave: FxsaveArea,
    helper_resume: u64,
    /// Instructions the complex-step helper ran for this CPU, by class
    /// (#3935).
    complex_census: crate::slow_path::ComplexStepCensus,
    virt_rsp_spill: u64,
    /// Non-zero when the active translated block may touch host XMM/x87/MXCSR
    /// registers; `0` lets the gateway skip `FXSAVE`/`FXRSTOR`/`MOVDQU` on
    /// integer-only blocks. Defaults to `1` so direct gateway callers always
    /// preserve full FP state.
    block_uses_simd: u8,
    pub x87_code_selector: u16,
    pub x87_data_selector: u16,
    /// Membership in the physical inventory's invalidation domain.
    pub(crate) seat: SoftVcpuSeat,
    /// Architectural MSR register file (single owner of `EFER`, `FS_BASE`, `GS_BASE`, `KERNEL_GS_BASE`).
    msrs: crate::msr::MsrFile,
    /// Per-vCPU local xAPIC register file and timer state.
    pub lapic: LocalApic,
    /// Nominal TSC frequency in Hz used for `RDTSC`, `IA32_TSC`, and local APIC timer polling.
    pub tsc_hz: u64,
    pub cr8: u64,
    pub dr: [u64; 8],
    pub gdtr: DescriptorTablePtr,
    pub idtr: DescriptorTablePtr,
    pub cs: SoftSegment,
    pub ss: SoftSegment,
    pub ds: SoftSegment,
    pub es: SoftSegment,
    pub fs: SoftSegment,
    pub gs: SoftSegment,
    pub ldtr: SoftSegment,
    pub tr: SoftSegment,
    pub halted: bool,
    pub(crate) halted_rip: u64,
    /// One-instruction maskable interrupt shadow armed by `STI` when `RFLAGS.IF` transitions `0 -> 1`
    /// (Intel SDM Vol. 3A §6.8.3).
    pub interrupt_shadow: bool,
    pub(crate) icebp_trap: bool,
    pub(crate) debug_register_fault: bool,
    pub(crate) lapic_mmio_offset: u16,
    pub(crate) lapic_mmio_size: u8,
    /// Unique, non-reusable identity of this context instance (#3863).
    identity: ContextIdentity,
    /// Regimes invalidated or LRU-evicted by `MOV CR3` with `CR4.PCIDE == 1`
    /// awaiting consumption by [`crate::cpu::SoftCpu`] (#4038).
    pending_regime_invalidations: [Option<(
        carrick_softmmu::SoftTlbRegimeKey,
        carrick_softmmu::slow_path::LinkDropCause,
    )>; 8],
    pending_regime_invalidations_len: u8,
}

const _: () = {
    assert!(offset_of!(SoftCpuContext, gpr) == 0);
    assert!(offset_of!(SoftCpuContext, rip) == CTX_RIP_OFF);
    assert!(CTX_FS_BASE_OFF < i32::MAX as usize);
    assert!(CTX_GS_BASE_OFF < i32::MAX as usize);
    assert!(CTX_FXSAVE_OFF.is_multiple_of(16));
    assert!(CTX_TLB_READ_OFF.is_multiple_of(64));
};

/// A host-side guest access admitted for one CPU through a memory whose
/// inventory it is seated in. It borrows that CPU's context (so it cannot
/// be handed to another context) and dereferences read-only to it; every
/// TLB-using helper in [`crate::mmu`] requires one. Dropping it ends the
/// access: a CPU that was parked parks again.
///
/// It never exposes `&mut SoftCpuContext` publicly, so safe code cannot
/// swap or move the admitted context out of the guard and leave the
/// original seat running after drop:
///
/// ```compile_fail
/// use carrick_softcpu_x86::SoftCpuContext;
/// use carrick_softmmu::ExtentTable;
///
/// let inventory_a = ExtentTable::new().unwrap();
/// let inventory_b = ExtentTable::new().unwrap();
/// let mut context_a = SoftCpuContext::new(&inventory_a).unwrap();
/// let mut context_b = SoftCpuContext::new(&inventory_b).unwrap();
/// let mut access = context_a.admit_host_access(&inventory_a).unwrap();
/// std::mem::swap(&mut *access, &mut context_b);
/// ```
#[must_use = "the access ends when this is dropped"]
pub struct HostAccess<'c> {
    ctx: &'c mut SoftCpuContext,
    admission: Option<crate::mmu::LookupAdmission>,
}

impl HostAccess<'_> {
    pub(crate) fn context_mut(&mut self) -> &mut SoftCpuContext {
        self.ctx
    }
}

impl std::ops::Deref for HostAccess<'_> {
    type Target = SoftCpuContext;
    fn deref(&self) -> &SoftCpuContext {
        self.ctx
    }
}

impl Drop for HostAccess<'_> {
    fn drop(&mut self) {
        if let Some(admission) = self.admission.take() {
            self.ctx.seat.release(admission);
        }
    }
}

/// Why a host-side access was refused before the TLB was touched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitRefused {
    /// The memory's inventory is not the one this CPU is seated in: its
    /// retirements never reach this TLB.
    ForeignInventory,
    /// The inventory went terminal: no CPU may translate.
    Terminal,
}

// Host capabilities are immutable; guest feature admission remains per execution.
fn discover_host_clflush() -> bool {
    #[cfg(test)]
    CLFLUSH_DISCOVERIES.with(|count| count.set(count.get() + 1));
    std::arch::x86_64::__cpuid(1).edx & (1 << 19) != 0
}

#[cfg(test)]
thread_local! {
    static CLFLUSH_DISCOVERIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CLFLUSH_UNAVAILABLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn host_clflush_supported() -> bool {
    #[cfg(test)]
    if CLFLUSH_UNAVAILABLE.with(|missing| missing.get()) {
        return false;
    }
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTED.get_or_init(discover_host_clflush)
}

// SAFETY: the context's only non-`Send` fields are per-block borrows:
// `active_mem_ptr` (the memory seat of one `execute`) and the bounce
// descriptors gated by `bounce_active`. `execute`'s guard clears both before
// it returns, so a context that is not executing a block holds no live
// borrow, and moving it to another thread moves only owned state. A block
// runs on the thread that holds `&mut self` throughout.
unsafe impl Send for SoftCpuContext {}

impl SoftCpuContext {
    /// A context seated in `extents`' invalidation domain. Its TLB starts
    /// empty and the CPU starts parked.
    pub fn new(extents: &ExtentTable) -> Result<Self, SoftSeatError> {
        let identity = ContextIdentity::allocate()?;
        let mut tlb = SoftTlb::new();
        // SAFETY: `SoftCpuContext` owns `tlb` and `seat` in private fields and
        // never replaces either, preserving their 1:1 pairing.
        let seat = unsafe { extents.register_vcpu_unguarded(&mut tlb) }?;
        let gw = gateway_trampolines().ok();
        let msrs = crate::msr::MsrFile::new_anchored();
        let mut ctx = Self {
            gpr: [0; 16],
            rip: 0,
            rflags: 0x202,
            tlb_tag_bits: 0,
            host_rsp: 0,
            entry_exec_addr: 0,
            exit_reason: 0,
            exit_insn_va: 0,
            probe_spill: [0; 2],
            virt_spill: [0; 2],
            saved_lahf: 0,
            slow_path_fn: gw.map_or(0, |g| g.slow_path_shim),
            bounce_commit_fn: gw.map_or(0, |g| g.bounce_commit_shim),
            complex_step_fn: gw.map_or(0, |g| g.complex_step_shim),
            exit_trampoline_fn: gw.map_or(0, |g| g.exit_trampoline),
            chain_fuel: 1,
            chain_site: 0,
            chain_attention: 0,
            chain_meter: carrick_softmmu::block_cache::ChainFuel::granted(1),
            chain_epoch: 0,
            bounce_active: 0,
            bounce_buf: [0; 64],
            fxsave: FxsaveArea::default(),
            ymm_hi128: [0; 256],
            tlb,
            walker: SoftWalker::new(),
            cpl: 3,
            pkru: 0,
            bmi1: false,
            lzcnt: false,
            legacy_features: 0,
            extended_features: 0,
            fpu: false,
            baseline_features: 0,
            xcr0: 0x3,
            // EM stays clear for native-backed SSE and x87 operations. The
            // default CPUID remains conservative until shared-view admission.
            cr0: 0x8005_0033,
            cr2: 0,
            cr3: 0,
            cr4: 0x0034_06f0,
            block_start_va: 0,
            pending_exception: None,
            bounce_writeback: BounceWriteback::default(),
            active_mem_ptr: None,
            active_translate_fn: None,
            active_mem_op_fn: None,
            pending_code_write_frames: [None, None],
            split_lock_held: false,
            active_block_insns_ptr: core::ptr::null(),
            active_block_insns_len: 0,
            fp_leaves: HashMap::new(),
            avx_leaves: HashMap::new(),
            host_fxsave: FxsaveArea::default(),
            helper_resume: 0,
            complex_census: crate::slow_path::ComplexStepCensus::classes_only(),
            virt_rsp_spill: 0,
            block_uses_simd: 1,
            x87_code_selector: 0,
            x87_data_selector: 0,
            seat,
            msrs,
            lapic: LocalApic::new(0),
            tsc_hz: DEFAULT_TSC_HZ,
            cr8: 0,
            dr: [0, 0, 0, 0, 0, 0, 0xffff_0ff0, 0x0000_0400],
            gdtr: DescriptorTablePtr::default(),
            idtr: DescriptorTablePtr::default(),
            cs: SoftSegment::user_code64(0x23),
            ss: SoftSegment::user_data(0x1b),
            ds: SoftSegment::unusable(),
            es: SoftSegment::unusable(),
            fs: SoftSegment::unusable(),
            gs: SoftSegment::unusable(),
            ldtr: SoftSegment::unusable(),
            tr: SoftSegment {
                selector: 0,
                base: 0,
                limit: 0xffff,
                ar: 0x008b,
            },
            halted: false,
            halted_rip: 0,
            interrupt_shadow: false,
            icebp_trap: false,
            debug_register_fault: false,
            lapic_mmio_offset: 0,
            lapic_mmio_size: 0,
            identity,
            pending_regime_invalidations: [None; 8],
            pending_regime_invalidations_len: 0,
        };
        ctx.walker
            .set_nxe((ctx.msrs.efer() & crate::msr::EFER_NXE) != 0);
        ctx.sync_tlb_tag_bits();
        Ok(ctx)
    }

    #[must_use]
    pub const fn tlb_stats(&self) -> SoftTlbStats {
        self.tlb.stats()
    }

    /// Current local TLB flush generation (read-only diagnostic).
    #[must_use]
    pub const fn tlb_flush_generation(&self) -> u64 {
        self.tlb.flush_generation()
    }

    /// Current invalidation-domain code epoch (read-only diagnostic).
    #[must_use]
    pub fn code_epoch(&self) -> u64 {
        self.seat.code_epoch()
    }

    pub(crate) const fn identity(&self) -> ContextIdentity {
        self.identity
    }

    /// Active translation regime `(cr3_root_gpa, pcid)` for multi-regime
    /// `SoftTlb` and `RegimeChainState` pooling (#4038).
    #[must_use]
    pub const fn current_regime_key(&self) -> carrick_softmmu::SoftTlbRegimeKey {
        const CR4_PCIDE: u64 = 1 << 17;
        let pcid = if (self.cr4 & CR4_PCIDE) != 0 {
            (self.cr3 & 0xfff) as u16
        } else {
            0
        };
        carrick_softmmu::SoftTlbRegimeKey {
            root_gpa: self.cr3 & 0x000f_ffff_ffff_f000,
            pcid,
        }
    }

    fn queue_regime_invalidation(
        &mut self,
        regime: carrick_softmmu::SoftTlbRegimeKey,
        cause: carrick_softmmu::slow_path::LinkDropCause,
    ) {
        let len = usize::from(self.pending_regime_invalidations_len);
        if len < self.pending_regime_invalidations.len() {
            self.pending_regime_invalidations[len] = Some((regime, cause));
            self.pending_regime_invalidations_len = (len + 1) as u8;
        } else {
            // Queue full: fail closed via full TLB flush so no stale chain survives.
            self.flush_tlb();
        }
    }

    pub(crate) fn drain_pending_regime_invalidations(
        &mut self,
    ) -> (
        [Option<(
            carrick_softmmu::SoftTlbRegimeKey,
            carrick_softmmu::slow_path::LinkDropCause,
        )>; 8],
        usize,
    ) {
        let len = usize::from(self.pending_regime_invalidations_len);
        let out = self.pending_regime_invalidations;
        self.pending_regime_invalidations = [None; 8];
        self.pending_regime_invalidations_len = 0;
        (out, len)
    }

    /// `mov cr3` with `CR4.PCIDE == 1`: select or switch PCID inside
    /// [`SoftTlb`], flushing only the target PCID on `no_flush == false` and
    /// keeping up to 4 pooled PCIDs warm on `no_flush == true` (#4038).
    pub(crate) fn select_tlb_regime(&mut self, no_flush: bool, pge: bool) {
        let key = self.current_regime_key();
        let outcome = self.tlb.select_regime(key, no_flush, pge);
        self.sync_tlb_tag_bits();
        if let Some(evicted) = outcome.evicted_regime {
            let cause = if evicted.pcid == key.pcid {
                carrick_softmmu::slow_path::LinkDropCause::Tlb
            } else {
                carrick_softmmu::slow_path::LinkDropCause::Identity
            };
            self.queue_regime_invalidation(evicted, cause);
        }
        if outcome.flushed_target {
            self.queue_regime_invalidation(key, carrick_softmmu::slow_path::LinkDropCause::Tlb);
        }
    }

    /// `mov cr3` with `CR4.PCIDE == 0 && CR4.PGE == 1`: flush non-global
    /// entries while preserving global (`G == 1`) translations.
    pub(crate) fn flush_tlb_non_global(&mut self) {
        let key = self.current_regime_key();
        self.tlb.flush_non_global_for_regime(Some(key));
        self.pending_regime_invalidations = [None; 8];
        self.pending_regime_invalidations_len = 0;
        self.sync_tlb_tag_bits();
    }

    /// `mov cr3`-style local flush of this CPU's whole TLB.
    pub fn flush_tlb(&mut self) {
        self.tlb.flush_all();
        self.pending_regime_invalidations = [None; 8];
        self.pending_regime_invalidations_len = 0;
        self.sync_tlb_tag_bits();
    }

    /// `invlpg`-style local eviction of one 4 KiB linear page in this CPU's TLB.
    pub fn evict_tlb_va(&mut self, va: u64) {
        self.tlb.evict_va(crate::mmu::GuestVa::new(va));
    }

    pub fn reset_tlb_stats(&mut self) {
        self.tlb.reset_stats();
    }

    /// Borrow the single architectural MSR authority for this vCPU.
    #[must_use]
    pub const fn msrs(&self) -> &crate::msr::MsrFile {
        &self.msrs
    }

    /// Borrow this vCPU's local xAPIC model.
    #[must_use]
    pub const fn lapic(&self) -> &LocalApic {
        &self.lapic
    }

    /// Mutably borrow this vCPU's local xAPIC model.
    pub fn lapic_mut(&mut self) -> &mut LocalApic {
        &mut self.lapic
    }

    /// Returns a shared handle to this vCPU's [`ApicNode`] for cross-thread kicks and IPIs.
    #[must_use]
    pub fn apic_node(&self) -> Arc<ApicNode> {
        self.lapic.node()
    }

    /// Attaches an injectable [`TscClock`] to this vCPU's MSR/APIC timer subsystem.
    pub fn set_clock(&mut self, clock: Arc<dyn TscClock>) {
        clock.register_node(Arc::downgrade(&self.lapic.node()));
        self.msrs.set_clock(clock);
    }

    /// Attaches this vCPU's local xAPIC to a shared [`ApicCluster`].
    pub fn attach_apic_cluster(&mut self, cluster: Arc<ApicCluster>) {
        self.lapic.attach_cluster(cluster);
    }

    /// Sets `CR8` (`TPR[7:4]`) and synchronizes `LAPIC_TPR`.
    pub fn set_cr8(&mut self, value: u64) {
        let cr8 = (value & 0x0f) as u8;
        self.cr8 = u64::from(cr8);
        self.lapic.set_cr8(cr8);
    }

    /// Returns this vCPU's nominal TSC frequency in Hz.
    #[must_use]
    pub const fn tsc_hz(&self) -> u64 {
        self.tsc_hz
    }

    /// Samples the current TSC tick value from `MsrFile` (using the attached [`TscClock`] if any).
    #[must_use]
    pub fn now_tsc(&self) -> u64 {
        self.msrs.read_tsc(self.tsc_hz)
    }

    /// Returns `true` if `IA32_APIC_BASE.EN` (`bit 11`) is set.
    #[must_use]
    pub const fn apic_hw_enabled(&self) -> bool {
        (self.msrs.apic_base() & (1 << 11)) != 0
    }

    /// Returns the next armed local APIC timer deadline in TSC ticks, if any.
    #[must_use]
    pub fn next_timer_deadline_tsc(&self) -> Option<u64> {
        self.lapic
            .next_timer_deadline_tsc(self.apic_hw_enabled(), self.msrs.tsc_deadline())
    }

    /// MXCSR of the host FP image the gateway last saved. Read-only
    /// diagnostic: a block that skips the gateway's host `FXSAVE` leaves it
    /// at the value the last SIMD block saved.
    pub fn gateway_saved_host_mxcsr(&self) -> u32 {
        let b = &self.host_fxsave.0;
        u32::from_le_bytes([b[24], b[25], b[26], b[27]])
    }

    /// Polls the local APIC timer (`IA32_TSC_DEADLINE` or initial-count mode) against `now_tsc()`.
    pub fn poll_apic_timer(&mut self) -> bool {
        let hw_enabled = self.apic_hw_enabled();
        if !self
            .lapic
            .has_armed_timer(hw_enabled, self.msrs.tsc_deadline())
        {
            self.cr8 = u64::from(self.lapic.cr8());
            return false;
        }
        // The poll counts block progress this vCPU has not published yet, so an
        // unexpired timer costs no shared write (#3703).
        let now = self.msrs.poll_tsc(self.tsc_hz);
        let fired = self
            .lapic
            .poll_timer(hw_enabled, now, self.msrs.tsc_deadline_mut());
        if fired {
            // No sibling may read the counter below a timer that has fired.
            self.msrs.publish_blocks();
        }
        self.cr8 = u64::from(self.lapic.cr8());
        fired
    }

    /// Returns `true` if an unmasked local APIC interrupt outranks `PPR`.
    #[must_use]
    pub fn has_deliverable_apic_interrupt(&self) -> bool {
        self.lapic.has_deliverable_interrupt(self.apic_hw_enabled())
    }

    /// Accepts the highest-priority deliverable interrupt from `IRR` into `ISR`, if any.
    pub fn accept_apic_interrupt(&mut self) -> Option<u8> {
        self.accept_eligible_apic_interrupt(true)
    }

    pub(crate) fn accept_eligible_apic_interrupt(
        &mut self,
        bypass_timer_grace: bool,
    ) -> Option<u8> {
        let vec = self
            .lapic
            .accept_eligible_interrupt(self.apic_hw_enabled(), bypass_timer_grace);
        self.cr8 = u64::from(self.lapic.cr8());
        vec
    }

    /// Reads `size` (`1..=8`) bytes from the local xAPIC MMIO page at `offset`.
    pub fn lapic_mmio_read(&mut self, offset: u16, size: usize) -> [u8; 8] {
        self.fold_chain_blocks();
        let now = self.now_tsc();
        let _ = self
            .lapic
            .poll_timer(self.apic_hw_enabled(), now, self.msrs.tsc_deadline_mut());
        let out = self.lapic.mmio_read(offset, size, now);
        self.cr8 = u64::from(self.lapic.cr8());
        out
    }

    /// Writes `bytes` (`1..=8` bytes) to the local xAPIC MMIO page at `offset`.
    pub fn lapic_mmio_write(&mut self, offset: u16, bytes: &[u8]) {
        // A TPR, EOI or timer write can make an interrupt recognizable: the
        // dispatcher looks again before the next block.
        self.fold_chain_blocks();
        self.cut_chain();
        let now = self.now_tsc();
        self.lapic
            .mmio_write(offset, bytes, now, self.msrs.tsc_deadline_mut());
        self.cr8 = u64::from(self.lapic.cr8());
    }

    #[must_use]
    pub const fn efer(&self) -> u64 {
        self.msrs.efer()
    }

    #[must_use]
    pub const fn fs_base(&self) -> u64 {
        self.msrs.fs_base()
    }

    #[must_use]
    pub const fn gs_base(&self) -> u64 {
        self.msrs.gs_base()
    }

    #[must_use]
    pub const fn kernel_gs_base(&self) -> u64 {
        self.msrs.kernel_gs_base()
    }

    /// Validated MSR write (`WRMSR` rules) updating walker/TLB/segment state atomically.
    pub fn write_msr(
        &mut self,
        index: crate::msr::MsrIndex,
        value: u64,
        caps: crate::msr::MsrCapabilities,
    ) -> Result<crate::msr::MsrWriteEffects, crate::msr::MsrError> {
        let effects = self.msrs.write(index, value, self.cr0, caps)?;
        if index == crate::msr::MSR_IA32_TSC_DEADLINE && self.lapic.rejects_tsc_deadline_msr() {
            *self.msrs.tsc_deadline_mut() = 0;
        }
        self.fs.base = self.msrs.fs_base();
        self.gs.base = self.msrs.gs_base();
        self.walker
            .set_nxe((self.msrs.efer() & crate::msr::EFER_NXE) != 0);
        self.sync_tlb_tag_bits();
        if effects.flush_tlb {
            self.flush_tlb();
        }
        Ok(effects)
    }

    pub fn set_efer(
        &mut self,
        efer: u64,
        caps: crate::msr::MsrCapabilities,
    ) -> Result<(), crate::msr::MsrError> {
        self.write_msr(crate::msr::MSR_IA32_EFER, efer, caps)
            .map(|_| ())
    }

    pub fn set_fs_base(&mut self, fs_base: u64) -> Result<(), crate::msr::MsrError> {
        self.write_msr(
            crate::msr::MSR_IA32_FS_BASE,
            fs_base,
            crate::msr::MsrCapabilities::default(),
        )
        .map(|_| ())
    }

    pub fn set_gs_base(&mut self, gs_base: u64) -> Result<(), crate::msr::MsrError> {
        self.write_msr(
            crate::msr::MSR_IA32_GS_BASE,
            gs_base,
            crate::msr::MsrCapabilities::default(),
        )
        .map(|_| ())
    }

    pub fn set_kernel_gs_base(&mut self, kernel_gs_base: u64) -> Result<(), crate::msr::MsrError> {
        self.write_msr(
            crate::msr::MSR_IA32_KERNEL_GS_BASE,
            kernel_gs_base,
            crate::msr::MsrCapabilities::default(),
        )
        .map(|_| ())
    }

    /// Exchange `IA32_GS_BASE` and `IA32_KERNEL_GS_BASE` (`SWAPGS`).
    pub fn swapgs(&mut self) {
        self.msrs.swapgs();
        self.gs.base = self.msrs.gs_base();
    }

    /// Recompute `EFER.LMA` from `EFER.LME` and `CR0.PG`, as a `CR0` write
    /// does. A host programming a stopped CPU's `cr0` directly calls this.
    pub fn sync_efer_lma(&mut self) {
        self.msrs.sync_lma(self.cr0);
    }

    /// This CPU's membership in its inventory's invalidation domain.
    pub fn seat(&self) -> &SoftVcpuSeat {
        &self.seat
    }

    /// Admit a host-side guest access through `extents`. Refused, before
    /// the TLB is touched, when this CPU is not seated in `extents`'
    /// invalidation domain or the domain is terminal. A parked CPU enters
    /// (serving what it owes) for as long as the returned access lives.
    pub fn admit_host_access(
        &mut self,
        extents: &ExtentTable,
    ) -> Result<HostAccess<'_>, AdmitRefused> {
        if !extents.is_member(&self.seat) {
            return Err(AdmitRefused::ForeignInventory);
        }
        self.admit_member_access()
    }

    /// [`Self::admit_host_access`] once the caller has checked membership.
    pub(crate) fn admit_member_access(&mut self) -> Result<HostAccess<'_>, AdmitRefused> {
        // SAFETY: the returned `HostAccess` releases the admission on drop,
        // on every path, after the last use of the access's translations.
        let admission = unsafe { self.seat.admit_unguarded(&mut self.tlb) }
            .map_err(|_| AdmitRefused::Terminal)?;
        Ok(HostAccess {
            ctx: self,
            admission: Some(admission),
        })
    }

    /// This CPU as the requester of a retirement it issues itself: served
    /// inline, never kicked, so it cannot wait on its own safe point.
    pub fn requester(&mut self) -> crate::mmu::SoftRequester<'_> {
        // SAFETY: `self.seat` and `self.tlb` are this context's 1:1 pair.
        unsafe { crate::mmu::SoftRequester::new_unguarded(&mut self.seat, &mut self.tlb) }
    }

    pub(crate) fn prepare_block(
        &mut self,
        planned: &crate::block::PlannedBlock,
    ) -> Result<PreparedBlock, crate::emit::EmitError> {
        use crate::emit::{EmitError, JitStage};
        let mut insns = Vec::with_capacity(planned.insns.len());
        let mut has_deferred_avx = false;
        let first_is_legacy_xmm = planned.insns.first().is_some_and(|first| {
            !crate::avx::supported(&first.raw)
                && first.raw.encoding() != iced_x86::EncodingKind::VEX
                && (0..first.raw.op_count()).any(|i| {
                    first.raw.op_kind(i) == iced_x86::OpKind::Register
                        && first.raw.op_register(i).is_xmm()
                })
        });
        let uses_native_simd = planned.insns.iter().any(|d| {
            d.raw.encoding() != iced_x86::EncodingKind::Legacy
                || crate::decode::is_fp_arithmetic(&d.raw)
                || crate::decode::is_x87(&d.raw)
                || crate::decode::is_mmx(&d.raw)
                || (0..d.raw.op_count()).any(|i| {
                    d.raw.op_kind(i) == iced_x86::OpKind::Register && !d.raw.op_register(i).is_gpr()
                })
        });
        for (index, d) in planned.insns.iter().enumerate() {
            // CLFLUSH is separately enumerated by host CPUID even on x86_64.
            // Refuse preparation rather than allowing a host #UD in the helper.
            if d.raw.mnemonic() == Mnemonic::Clflush && !host_clflush_supported() {
                return Err(EmitError::EncodeFailed {
                    va: d.va,
                    detail: "CLFLUSH requires a CLFSH-capable same-ISA host".into(),
                });
            }
            #[cfg(target_arch = "x86_64")]
            if d.raw.mnemonic() == Mnemonic::Cmpxchg16b
                && !std::is_x86_feature_detected!("cmpxchg16b")
            {
                return Err(EmitError::EncodeFailed {
                    va: d.va,
                    detail: "CMPXCHG16B requires a CX16-capable same-ISA host".into(),
                });
            }
            #[cfg(target_arch = "x86_64")]
            if d.raw.mnemonic() == Mnemonic::Fisttp && !std::is_x86_feature_detected!("sse3") {
                return Err(EmitError::EncodeFailed {
                    va: d.va,
                    detail: "FISTTP requires an SSE3-capable same-ISA host".into(),
                });
            }
            let is_avx = crate::avx::supported(&d.raw);
            let leaf = if crate::decode::supported_body(&d.raw)
                && (crate::decode::is_fp_arithmetic(&d.raw)
                    || crate::decode::is_x87(&d.raw)
                    || crate::decode::is_mmx(&d.raw))
            {
                let bytes = native_fp_bytes(&d.raw)
                    .map_err(|detail| EmitError::EncodeFailed { va: d.va, detail })?;
                let entry = self.fp_leaves.entry(bytes);
                let leaf = match entry {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        let code = fp_leaf_image(entry.key());
                        let mut buffer = crate::cpu::JitCodeBuffer::new(code.len()).ok_or(
                            EmitError::HostJit {
                                va: d.va,
                                stage: JitStage::Allocate,
                            },
                        )?;
                        let addr = buffer.publish(&code).ok_or(EmitError::HostJit {
                            va: d.va,
                            stage: JitStage::Publish,
                        })?;
                        // SAFETY: this RX leaf has the FpRun ABI and buffer owns it until CPU drop.
                        let execute =
                            unsafe { std::mem::transmute::<usize, FpLeafFn>(addr as usize) };
                        entry.insert(FpLeaf {
                            _buffer: buffer,
                            execute,
                        })
                    }
                };
                Some(leaf.execute)
            } else {
                None
            };
            let avx = if crate::avx::needs_leaf(&d.raw) {
                if crate::avx::check_controls(self, &d.raw, d.va).is_ok() {
                    let key = crate::avx::key(&d.raw)
                        .map_err(|detail| EmitError::EncodeFailed { va: d.va, detail })?;
                    let leaf = match self.avx_leaves.entry(key) {
                        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                        std::collections::hash_map::Entry::Vacant(entry) => {
                            let image = crate::avx::image(&d.raw)
                                .map_err(|detail| EmitError::EncodeFailed { va: d.va, detail })?;
                            let mut buffer = crate::cpu::JitCodeBuffer::new(image.len()).ok_or(
                                EmitError::HostJit {
                                    va: d.va,
                                    stage: JitStage::Allocate,
                                },
                            )?;
                            let addr = buffer.publish(&image).ok_or(EmitError::HostJit {
                                va: d.va,
                                stage: JitStage::Publish,
                            })?;
                            // SAFETY: avx::image emits the Run ABI; the cache owns the RX allocation.
                            let execute = unsafe {
                                std::mem::transmute::<usize, crate::avx::LeafFn>(addr as usize)
                            };
                            entry.insert(crate::avx::Leaf {
                                _buffer: buffer,
                                execute,
                            })
                        }
                    };
                    Some(leaf.execute)
                } else {
                    has_deferred_avx = true;
                    None
                }
            } else {
                None
            };
            let x87_opcode = if crate::decode::is_x87(&d.raw) {
                planned.insn_bytes[index][..d.len]
                    .windows(2)
                    .find(|pair| (0xd8..=0xdf).contains(&pair[0]))
                    .map_or(0, |pair| (u16::from(pair[0] & 7) << 8) | u16::from(pair[1]))
            } else {
                0
            };
            insns.push(ActiveInsn {
                va: d.va,
                insn: d.raw,
                fp_leaf: leaf,
                avx_leaf: avx,
                x87_opcode,
                is_avx,
                avx_access: if is_avx {
                    crate::avx::Access::of(&d.raw)
                } else {
                    crate::avx::Access::NONE
                },
            });
        }
        Ok(PreparedBlock {
            insns: insns.into_boxed_slice(),
            has_deferred_avx,
            first_is_legacy_xmm,
            uses_native_simd,
        })
    }

    /// Instructions that left translated code for the complex-step helper.
    #[must_use]
    pub fn complex_step_count(&self) -> u64 {
        self.complex_census.total()
    }

    /// The complex-step helper's instructions by class (and, once
    /// [`Self::record_complex_step_sites`] is on, by guest site).
    #[must_use]
    pub fn complex_step_census(&self) -> &crate::slow_path::ComplexStepCensus {
        &self.complex_census
    }

    /// Also count complex steps by guest site, up to the census's bound. Off
    /// by default: a site count costs a map lookup per step.
    pub fn record_complex_step_sites(&mut self) {
        if !self.complex_census.keeps_sites() {
            let mut census = crate::slow_path::ComplexStepCensus::with_sites();
            census.accumulate(&self.complex_census);
            self.complex_census = census;
        }
    }

    /// The address translated code leaves through (zero without a gateway).
    pub(crate) const fn exit_trampoline(&self) -> u64 {
        self.exit_trampoline_fn
    }

    /// Load the launch's fuel: how many blocks translated code may run
    /// before it returns, chained edges included. One means no edge is taken.
    pub(crate) fn arm_chain(&mut self, fuel: u64, code_epoch: u64) {
        let fuel = fuel.max(1);
        self.chain_fuel = fuel;
        self.chain_meter = carrick_softmmu::block_cache::ChainFuel::granted(fuel);
        self.chain_epoch = code_epoch;
        self.chain_site = 0;
        self.chain_attention = self.lapic.node_ref().attention_word() as u64;
    }

    /// Count the chained blocks this launch retired so far into the vCPU's
    /// retired-block total, before a counter value the guest can see.
    pub(crate) fn fold_chain_blocks(&mut self) {
        let taken = self.chain_meter.fold_running(self.chain_fuel);
        if taken != 0 {
            self.msrs
                .set_retired_blocks(self.msrs.retired_blocks() + taken);
        }
    }

    /// End the chain at the next edge: something this block did may have
    /// invalidated a link (a write to code) or made an interrupt
    /// recognizable (a TPR or EOI write).
    pub(crate) fn cut_chain(&mut self) {
        self.chain_fuel = self.chain_meter.cut(self.chain_fuel);
    }

    /// Cut the chain if code was written anywhere in the domain since the
    /// launch started. Called by the helpers that can write guest memory.
    fn cut_chain_on_code_write(&mut self) {
        if self.seat.code_epoch() != self.chain_epoch {
            self.cut_chain();
        }
    }

    /// The launch left translated code: every chained block it ran (the
    /// blocks beyond its first, folded already or not), and the link word it
    /// left through, if it left through a chained exit. The blocks not yet
    /// folded are added to the vCPU's retired total here.
    pub(crate) fn finish_chain(&mut self) -> (u64, Option<usize>) {
        let site = core::mem::take(&mut self.chain_site);
        let edges = self.chain_meter.finish(self.chain_fuel, site != 0);
        self.chain_meter = carrick_softmmu::block_cache::ChainFuel::granted(1);
        self.chain_fuel = 1;
        if edges.unfolded != 0 {
            self.msrs
                .set_retired_blocks(self.msrs.retired_blocks() + edges.unfolded);
        }
        (edges.total, (site != 0).then_some(site as usize))
    }

    pub(crate) fn reset_bounce(&mut self) {
        self.bounce_active = 0;
    }

    // Only the CPU's freshly published JIT entry may enter this binding.
    pub(crate) unsafe fn execute<M: SoftMmuMemory>(
        &mut self,
        mem: &mut M,
        entry: u64,
        planned: &crate::block::PlannedBlock,
        prepared: &PreparedBlock,
    ) -> Result<u64, EmitError> {
        // Every exit from translated code converges here. A helper that
        // stored and then faulted (ENTER's push before its frame copy, any
        // multi-store instruction) leaves its authenticated code frames
        // pending; publish them before the memory binding goes away so no
        // exit path can keep a stale block or chain link. Publishing a frame
        // whose store never landed only costs a retranslation.
        struct Guard<'a>(&'a mut SoftCpuContext);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0.release_split_lock_if_held();
                self.0.flush_pending_code_writes();
                self.0.active_mem_ptr = None;
                self.0.active_translate_fn = None;
                self.0.active_mem_op_fn = None;
                self.0.active_block_insns_ptr = core::ptr::null();
                self.0.active_block_insns_len = 0;
                self.0.block_uses_simd = 1;
                self.0.bounce_active = 0;
            }
        }
        self.block_start_va = planned.start;
        self.entry_exec_addr = entry;
        self.exit_reason = 0;
        self.chain_site = 0;
        self.pending_exception = None;
        self.pending_code_write_frames = [None, None];
        self.split_lock_held = false;
        self.active_mem_ptr = Some(NonNull::from(mem).cast());
        self.active_translate_fn = Some(translate_for_mem::<M>);
        self.active_mem_op_fn = Some(mem_op_for_mem::<M>);
        self.active_block_insns_ptr = prepared.insns.as_ptr();
        self.active_block_insns_len = prepared.insns.len();
        self.block_uses_simd = u8::from(prepared.uses_native_simd);
        let guard = Guard(self);
        // SAFETY: the CPU owns entry, mem stays exclusively borrowed, and
        // `prepared.insns` outlives this call while Guard clears the pointer on exit.
        unsafe { softcpu_enter_translated((guard.0 as *mut SoftCpuContext).cast()) }.map_err(
            |stage| EmitError::HostJit {
                va: planned.start,
                stage,
            },
        )
    }

    #[inline]
    #[must_use]
    pub const fn ac(&self) -> bool {
        (self.rflags & (1 << 18)) != 0
    }

    #[inline]
    #[must_use]
    pub const fn root_gpa(&self) -> Option<RootGpa> {
        RootGpa::page_aligned(FrameGpa::new(self.cr3 & 0x000f_ffff_ffff_f000))
    }

    #[inline]
    #[must_use]
    pub const fn access_mode(&self) -> CpuAccessMode {
        let cpl = if self.cpl < 3 { Cpl::Ring0 } else { Cpl::Ring3 };
        CpuAccessMode {
            cpl,
            ac: self.ac(),
            cr0_wp: (self.cr0 & (1 << 16)) != 0,
            cr4_smep: (self.cr4 & (1 << 20)) != 0,
            cr4_smap: (self.cr4 & (1 << 21)) != 0,
            efer_nxe: (self.efer() & (1 << 11)) != 0,
            stack_access: false,
        }
    }

    /// Implicit supervisor-mode access rights for hardware descriptor/TSS/IDT walks
    /// (Intel SDM Vol. 3A §4.6.1: `Ring0` with `EFLAGS.AC` ignored under `CR4.SMAP`).
    #[inline]
    #[must_use]
    pub const fn system_access_mode(&self) -> CpuAccessMode {
        CpuAccessMode {
            cpl: Cpl::Ring0,
            ac: false,
            cr0_wp: (self.cr0 & (1 << 16)) != 0,
            cr4_smep: (self.cr4 & (1 << 20)) != 0,
            cr4_smap: (self.cr4 & (1 << 21)) != 0,
            efer_nxe: (self.efer() & (1 << 11)) != 0,
            stack_access: true,
        }
    }

    /// Access rights for an IA-32e IDT stack-frame push at `target_cpl`
    /// (SDM Vol. 3A §4.6.1 / §6.14.2: implicit supervisor stack access for `target_cpl < 3`,
    /// user-mode stack access for `target_cpl == 3`).
    #[inline]
    #[must_use]
    pub const fn stack_push_access_mode(&self, target_cpl: u8) -> CpuAccessMode {
        CpuAccessMode {
            cpl: if target_cpl < 3 {
                Cpl::Ring0
            } else {
                Cpl::Ring3
            },
            ac: false,
            cr0_wp: (self.cr0 & (1 << 16)) != 0,
            cr4_smep: (self.cr4 & (1 << 20)) != 0,
            cr4_smap: (self.cr4 & (1 << 21)) != 0,
            efer_nxe: (self.efer() & (1 << 11)) != 0,
            stack_access: true,
        }
    }

    #[inline]
    pub fn set_smap_enabled(&mut self, enabled: bool) {
        self.cr4 = if enabled {
            self.cr4 | (1 << 21)
        } else {
            self.cr4 & !(1 << 21)
        };
        self.sync_tlb_tag_bits();
    }

    #[inline]
    pub fn sync_tlb_tag_bits(&mut self) {
        self.tlb_tag_bits = self.tlb.active_tag_bits(self.access_mode());
    }

    #[inline]
    pub fn set_cpl(&mut self, cpl: u8) {
        self.cpl = cpl;
        self.sync_tlb_tag_bits();
    }

    pub(crate) fn check_alignment(
        &self,
        va: u64,
        alignment: usize,
        rip: u64,
    ) -> Result<(), X86Exception> {
        if self.cpl == 3
            && self.cr0 & (1 << 18) != 0
            && self.ac()
            && alignment > 1
            && !va.is_multiple_of(alignment as u64)
        {
            return Err(X86Exception::alignment_check(rip));
        }
        Ok(())
    }

    #[must_use]
    pub fn read_xmm(&self, index: usize) -> u128 {
        let off = 160 + index.min(15) * 16;
        if index >= 16 {
            0
        } else {
            u128::from_le_bytes(self.fxsave.0[off..off + 16].try_into().unwrap_or([0; 16]))
        }
    }

    pub fn write_xmm(&mut self, index: usize, val: u128) {
        if index < 16 {
            let off = 160 + index * 16;
            self.fxsave.0[off..off + 16].copy_from_slice(&val.to_le_bytes());
        }
    }
}

#[inline]
#[must_use]
pub const fn pack_slow_path_meta(
    insn_off: u32,
    size: u8,
    kind: u8,
    align16: bool,
    locked: bool,
) -> u64 {
    (insn_off as u64)
        | ((size as u64) << 32)
        | (((kind & 3) as u64) << 40)
        | (if align16 { 1u64 << 42 } else { 0 })
        | (if locked { 1u64 << 43 } else { 0 })
}

#[inline]
const fn unpack_slow_path_meta(meta: u64) -> (u32, usize, u8, bool, bool) {
    (
        meta as u32,
        ((meta >> 32) & 0xff) as usize,
        ((meta >> 40) & 3) as u8,
        ((meta >> 42) & 1) != 0,
        ((meta >> 43) & 1) != 0,
    )
}

fn translate_active(
    ctx: &mut SoftCpuContext,
    va: u64,
    kind: SoftAccessKind,
) -> Result<TranslatedTarget, SoftPageFault> {
    let translate_fn = ctx.active_translate_fn.ok_or(SoftPageFault::new(va, 0))?;
    // SAFETY: `active_mem_ptr` and `active_translate_fn` are paired by `SoftCpu::execute_planned_block`.
    unsafe { translate_fn(ctx, va, kind) }
}

fn translate_or_record_target(
    ctx: &mut SoftCpuContext,
    va: u64,
    kind: SoftAccessKind,
    insn_va: u64,
) -> Option<TranslatedTarget> {
    match translate_active(ctx, va, kind) {
        Ok(target) => Some(target),
        Err(pf) => {
            ctx.cr2 = pf.cr2;
            record_exception(
                ctx,
                X86Exception::page_fault(insn_va, pf.error_code, pf.cr2),
            );
            None
        }
    }
}

impl SoftCpuContext {
    fn record_pending_code_write(&mut self, frame: carrick_softmmu::AuthenticatedGpa) {
        for slot in &mut self.pending_code_write_frames {
            if *slot == Some(frame) {
                return;
            }
            if slot.is_none() {
                *slot = Some(frame);
                return;
            }
        }
        assert!(!spike_fix(FIX_CODE_WRITE), "a third code page in one store");
    }

    fn acquire_split_lock(&mut self) {
        if spike_fix(FIX_SPLIT_STOP) {
            if !self.split_lock_held {
                // SAFETY: the context's own TLB; `execute`'s guard releases on
                // every path, and no translated pointer is held yet.
                unsafe { self.seat.begin_exclusive(&mut self.tlb) };
                self.split_lock_held = true;
                // It may have flushed translations a chain link relies on.
                self.cut_chain();
            }
        } else if !self.split_lock_held
            && let Some(op) = self.active_mem_op_fn
        {
            // SAFETY: active_mem_ptr is valid for the active execute() call.
            unsafe { op(self, ActiveMemOp::AcquireSplitLock) };
            self.split_lock_held = true;
        }
    }

    fn release_split_lock_if_held(&mut self) {
        if self.split_lock_held {
            self.split_lock_held = false;
            if spike_fix(FIX_SPLIT_STOP) {
                self.seat.end_exclusive();
            } else if let Some(op) = self.active_mem_op_fn {
                // SAFETY: active_mem_ptr is valid for the active execute() call.
                unsafe { op(self, ActiveMemOp::ReleaseSplitLock) };
            }
        }
    }

    fn flush_pending_code_writes(&mut self) {
        let frames = self.pending_code_write_frames;
        self.pending_code_write_frames = [None, None];
        if frames.iter().any(Option::is_some) {
            std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
            if let Some(op) = self.active_mem_op_fn {
                for frame in frames.into_iter().flatten() {
                    // SAFETY: active_mem_ptr is valid for the active execute() call.
                    unsafe { op(self, ActiveMemOp::CodePageWrite(frame)) };
                }
            }
        }
    }

    /// Publish every code frame authenticated for the guest writes that just
    /// committed, then stop this launch before it can follow a stale link.
    /// All translated and helper store paths converge here.
    fn commit_guest_write(&mut self) {
        self.flush_pending_code_writes();
        self.cut_chain_on_code_write();
    }
}

fn translate_or_record_ram(
    ctx: &mut SoftCpuContext,
    va: u64,
    kind: SoftAccessKind,
    insn_va: u64,
) -> Option<*mut u8> {
    match translate_or_record_target(ctx, va, kind, insn_va)? {
        TranslatedTarget::Ram(ptr) => Some(ptr),
        TranslatedTarget::LapicMmio { .. } => {
            record_exception(ctx, X86Exception::general_protection(insn_va, 0));
            None
        }
    }
}

/// Slow-path memory translation and page-crossing / xAPIC MMIO bounce-buffer setup.
#[unsafe(no_mangle)]
extern "sysv64" fn softcpu_mem_slow_path(
    ctx: &mut SoftCpuContext,
    guest_va: u64,
    meta: u64,
) -> u64 {
    let (insn_offset, size, access_code, align16, locked) = unpack_slow_path_meta(meta);
    let insn_va = ctx.block_start_va.wrapping_add(u64::from(insn_offset));
    ctx.bounce_active = 0;
    if spike_fix(FIX_CODE_WRITE) {
        ctx.flush_pending_code_writes();
    }
    ctx.pending_code_write_frames = [None, None];
    ctx.release_split_lock_if_held();

    if size == 0 || size > ctx.bounce_buf.len() {
        record_exception(ctx, X86Exception::invalid_opcode(insn_va));
        return 0;
    }
    let last_va = guest_va.wrapping_add((size - 1) as u64);
    if !is_canonical_va(guest_va)
        || !is_canonical_va(last_va)
        || (align16 && (guest_va & 0xf) != 0)
        || ctx.active_mem_ptr.is_none()
        || ctx.active_translate_fn.is_none()
    {
        record_exception(ctx, X86Exception::general_protection(insn_va, 0));
        return 0;
    }

    // SDM Vol. 3A §6.15 (Vector 17): 128-bit legacy unaligned SIMD transfers (`MOVUPS`/`MOVUPD`/`MOVDQU`)
    // never generate `#AC`; aligned 128-bit transfers already faulted with `#GP(0)` above.
    let ac_align = if size > 8 && !align16 { 1 } else { size.min(8) };
    if let Err(exc) = ctx.check_alignment(guest_va, ac_align, insn_va) {
        let kind = if access_code == 0 {
            SoftAccessKind::Read
        } else {
            SoftAccessKind::Write
        };
        for addr in [
            guest_va,
            if guest_va & SOFT_TLB_PAGE_MASK == last_va & SOFT_TLB_PAGE_MASK {
                guest_va
            } else {
                last_va & SOFT_TLB_PAGE_MASK
            },
        ] {
            if translate_or_record_target(ctx, addr, kind, insn_va).is_none() {
                return 0;
            }
        }
        record_exception(ctx, exc);
        return 0;
    }

    let page_off = (guest_va & SOFT_TLB_OFFSET_MASK) as usize;
    if page_off + size <= SOFT_TLB_PAGE_SIZE as usize {
        let target = match access_code {
            0 => translate_or_record_target(ctx, guest_va, SoftAccessKind::Read, insn_va),
            1 => translate_or_record_target(ctx, guest_va, SoftAccessKind::Write, insn_va),
            // An RMW is a write access even when its read phase faults.
            // x86 writable memory is readable; Write checks both PKRU AD/WD.
            _ => translate_or_record_target(ctx, guest_va, SoftAccessKind::Write, insn_va),
        };
        let Some(target) = target else {
            return 0;
        };
        return match target {
            TranslatedTarget::Ram(ptr) => ptr as u64,
            TranslatedTarget::LapicMmio { offset } => {
                if size > 8 {
                    record_exception(ctx, X86Exception::general_protection(insn_va, 0));
                    return 0;
                }
                if access_code != 1 {
                    let bytes = ctx.lapic_mmio_read(offset, size);
                    ctx.bounce_buf[..size].copy_from_slice(&bytes[..size]);
                } else {
                    ctx.bounce_buf[..size].fill(0);
                }
                if access_code != 0 {
                    ctx.lapic_mmio_offset = offset;
                    ctx.lapic_mmio_size = size as u8;
                    ctx.bounce_active = 2;
                }
                ctx.bounce_buf.as_mut_ptr() as u64
            }
        };
    }

    let (len0, len1) = (
        (SOFT_TLB_PAGE_SIZE as usize) - page_off,
        size - ((SOFT_TLB_PAGE_SIZE as usize) - page_off),
    );
    let page1_va = (guest_va & SOFT_TLB_PAGE_MASK).wrapping_add(SOFT_TLB_PAGE_SIZE);
    let (needs_read, needs_write) = (access_code != 1, access_code != 0);
    if locked && needs_write && spike_fix(FIX_SPLIT_STOP) {
        ctx.acquire_split_lock();
    }

    let mut read_ptrs = (std::ptr::null_mut(), std::ptr::null_mut());
    if needs_read {
        let kind = if needs_write {
            SoftAccessKind::Write
        } else {
            SoftAccessKind::Read
        };
        let Some(p0) = translate_or_record_ram(ctx, guest_va, kind, insn_va) else {
            return 0;
        };
        let Some(p1) = translate_or_record_ram(ctx, page1_va, kind, insn_va) else {
            return 0;
        };
        read_ptrs = (p0, p1);
    }

    if needs_write {
        let Some(w0) = translate_or_record_ram(ctx, guest_va, SoftAccessKind::Write, insn_va)
        else {
            return 0;
        };
        let Some(w1) = translate_or_record_ram(ctx, page1_va, SoftAccessKind::Write, insn_va)
        else {
            return 0;
        };
        ctx.bounce_writeback = BounceWriteback {
            host_ptr0: w0,
            len0,
            host_ptr1: w1,
            len1,
        };
        ctx.bounce_active = 1;
        if !needs_read {
            read_ptrs = (w0, w1);
        }
    }

    if locked && ctx.bounce_active == 1 {
        ctx.acquire_split_lock();
    }
    {
        // SAFETY: `read_ptrs.0` has `len0` valid bytes and `read_ptrs.1` has `len1` valid bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(read_ptrs.0, ctx.bounce_buf.as_mut_ptr(), len0);
            std::ptr::copy_nonoverlapping(read_ptrs.1, ctx.bounce_buf.as_mut_ptr().add(len0), len1);
        }
    }
    ctx.bounce_buf.as_mut_ptr() as u64
}

/// Commit the per-CPU bounce buffer back to the two pre-validated guest pages or local xAPIC MMIO.
#[unsafe(no_mangle)]
extern "sysv64" fn softcpu_commit_bounce(ctx: &mut SoftCpuContext) {
    if ctx.bounce_active == 1 {
        let wb = ctx.bounce_writeback;
        // SAFETY: `wb.host_ptr0` and `wb.host_ptr1` were validated by `softcpu_mem_slow_path`.
        unsafe {
            if spike_fix(2048) {
                for i in 0..wb.len0 { wb.host_ptr0.add(i).write_volatile(ctx.bounce_buf[i]); }
                for i in 0..wb.len1 { wb.host_ptr1.add(i).write_volatile(ctx.bounce_buf[wb.len0 + i]); }
            } else {
            std::ptr::copy_nonoverlapping(ctx.bounce_buf.as_ptr(), wb.host_ptr0, wb.len0);
            std::ptr::copy_nonoverlapping(
                ctx.bounce_buf.as_ptr().add(wb.len0),
                wb.host_ptr1,
                wb.len1,
            );
            }
        }
        ctx.bounce_active = 0;
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        ctx.release_split_lock_if_held();
    } else if ctx.bounce_active == 2 {
        let size = usize::from(ctx.lapic_mmio_size).min(8);
        let mut bytes = [0u8; 8];
        bytes[..size].copy_from_slice(&ctx.bounce_buf[..size]);
        ctx.lapic_mmio_write(ctx.lapic_mmio_offset, &bytes[..size]);
        ctx.bounce_active = 0;
    }
    ctx.commit_guest_write();
}

fn record_exception(ctx: &mut SoftCpuContext, exc: X86Exception) {
    ctx.rip = exc.rip;
    ctx.exit_insn_va = exc.rip;
    ctx.exit_reason = EXIT_REASON_EXCEPTION;
    ctx.pending_exception = Some(exc);
}

/// Count one complex step in the CPU's slow-path census, under the class of
/// the active block's instruction `insn_idx` (#3935). An index outside the
/// block counts as [`crate::slow_path::ComplexStepClass::Other`]; the step
/// itself then raises `#UD`.
fn record_complex_step(ctx: &mut SoftCpuContext, insn_idx: u64) {
    use crate::slow_path::ComplexStepClass;
    use carrick_softmmu::slow_path::Privilege;
    let active = if ctx.active_block_insns_ptr.is_null() {
        &[][..]
    } else {
        // SAFETY: bound to a live `&[ActiveInsn]` for the duration of `execute`,
        // cleared in `Guard::drop`.
        unsafe {
            core::slice::from_raw_parts(ctx.active_block_insns_ptr, ctx.active_block_insns_len)
        }
    };
    let (pc, encoding, class) = match active.get(insn_idx as usize) {
        Some(a) => (
            a.va,
            a.insn.mnemonic() as u64,
            ComplexStepClass::of(&a.insn, a.is_avx, a.fp_leaf.is_some(), a.x87_opcode != 0),
        ),
        None => (ctx.rip, 0, ComplexStepClass::Other),
    };
    let privilege = if ctx.cpl < 3 {
        Privilege::Kernel
    } else {
        Privilege::User
    };
    ctx.complex_census.record(privilege, pc, encoding, class);
}

/// Execute a complex body instruction (`div`/`idiv`, string ops, `push`/`pop`, etc.).
#[unsafe(no_mangle)]
extern "sysv64" fn softcpu_step_complex(ctx: &mut SoftCpuContext, insn_idx: u64) -> u64 {
    record_complex_step(ctx, insn_idx);
    let active = if ctx.active_block_insns_ptr.is_null() {
        &[][..]
    } else {
        // SAFETY: bound to a live `&[ActiveInsn]` for the duration of `execute`,
        // cleared in `Guard::drop`.
        unsafe {
            core::slice::from_raw_parts(ctx.active_block_insns_ptr, ctx.active_block_insns_len)
        }
    };
    let Some(&ActiveInsn {
        va: insn_va,
        insn,
        fp_leaf,
        avx_leaf,
        x87_opcode,
        is_avx,
        avx_access,
    }) = active.get(insn_idx as usize)
    else {
        record_exception(ctx, X86Exception::invalid_opcode(ctx.rip));
        return 0;
    };
    ctx.fxsave.0[28..32].copy_from_slice(&GUEST_MXCSR_MASK.to_le_bytes());
    let entry_flags = ctx.rflags;
    match if is_avx {
        crate::avx::step(ctx, &insn, insn_va, avx_leaf, avx_access)
    } else {
        step_complex_inner(ctx, &insn, insn_va, fp_leaf, x87_opcode)
    } {
        Ok(()) => {
            // A string store, a push or an FP store may have written code.
            ctx.commit_guest_write();
            u64::from(ctx.exit_reason != EXIT_REASON_RESTART)
        }
        Err(exc) => {
            // Stores that committed before the fault stay pending; the
            // execute guard publishes them as the block exits.
            // REP comparison faults restore the pre-instruction flags (SDM
            // REPE/REPNE). Completed index/count progress remains restartable.
            if insn.is_string_instruction()
                && (insn.has_repe_prefix() || insn.has_repne_prefix())
                && matches!(
                    insn.mnemonic(),
                    Mnemonic::Cmpsb
                        | Mnemonic::Cmpsw
                        | Mnemonic::Cmpsd
                        | Mnemonic::Cmpsq
                        | Mnemonic::Scasb
                        | Mnemonic::Scasw
                        | Mnemonic::Scasd
                        | Mnemonic::Scasq
                )
            {
                ctx.rflags = entry_flags;
            }
            if let Some(cr2) = exc.cr2 {
                ctx.cr2 = cr2;
            }
            record_exception(ctx, exc);
            0
        }
    }
}

fn step_complex_inner(
    ctx: &mut SoftCpuContext,
    insn: &Instruction,
    insn_va: u64,
    fp_leaf: Option<FpLeafFn>,
    x87_opcode: u16,
) -> Result<(), X86Exception> {
    match insn.mnemonic() {
        Mnemonic::Clflush => {
            let va = compute_effective_va(insn, ctx);
            walk_active_span_aligned(
                ctx,
                va,
                1,
                SoftAccessKind::Read,
                insn_va,
                false,
                |_, _, target, _| {
                    if let TranslatedTarget::Ram(ptr) = target {
                        // SAFETY: the walker authenticated a readable guest byte.
                        // CLFLUSH uses only that byte's containing cache line.
                        unsafe {
                            core::arch::x86_64::_mm_clflush(ptr.cast_const());
                        }
                    }
                },
            )
        }
        _ if crate::decode::is_fp_arithmetic(insn) => {
            let entry = fp_leaf.ok_or_else(|| X86Exception::invalid_opcode(insn_va))?;
            step_fp(ctx, insn, insn_va, entry)
        }
        Mnemonic::Crc32 => {
            if ctx.legacy_features & (1 << 20) == 0 {
                return Err(X86Exception::invalid_opcode(insn_va));
            }
            let value = if insn.op1_kind() == OpKind::Memory {
                read_int(
                    ctx,
                    compute_effective_va(insn, ctx),
                    insn.memory_size().size(),
                    insn_va,
                )?
            } else {
                read_reg_sized(ctx, insn.op1_register()).0
            };
            let width = if insn.op1_kind() == OpKind::Memory {
                insn.memory_size().size()
            } else {
                insn.op1_register().size()
            };
            let mut crc = read_reg_sized(ctx, insn.op0_register()).0 as u32;
            for byte in value.to_le_bytes().iter().take(width) {
                crc ^= u32::from(*byte);
                for _ in 0..8 {
                    crc = (crc >> 1) ^ (0x82f6_3b78 & 0u32.wrapping_sub(crc & 1));
                }
            }
            write_reg_sized(ctx, insn.op0_register(), u64::from(crc));
            Ok(())
        }
        Mnemonic::Popcnt => {
            if ctx.legacy_features & (1 << 23) == 0 {
                return Err(X86Exception::invalid_opcode(insn_va));
            }
            let v = if insn.op1_kind() == OpKind::Memory {
                read_int(
                    ctx,
                    compute_effective_va(insn, ctx),
                    insn.op0_register().size(),
                    insn_va,
                )?
            } else {
                read_reg_sized(ctx, insn.op1_register()).0
            };
            write_reg_sized(ctx, insn.op0_register(), u64::from(v.count_ones()));
            ctx.rflags = (ctx.rflags & !0x8d5) | (u64::from(v == 0) << 6);
            Ok(())
        }
        Mnemonic::Tzcnt | Mnemonic::Lzcnt => step_bit_scan(ctx, insn, insn_va),
        _ if crate::decode::is_x87(insn) || crate::decode::is_mmx(insn) => {
            let entry = fp_leaf.ok_or_else(|| X86Exception::invalid_opcode(insn_va))?;
            step_x87(ctx, insn, insn_va, entry, x87_opcode)
        }
        Mnemonic::Div => step_div(ctx, insn, insn_va, false),
        Mnemonic::Idiv => step_div(ctx, insn, insn_va, true),
        Mnemonic::Push => step_push(ctx, insn, insn_va),
        Mnemonic::Pop => step_pop(ctx, insn, insn_va),
        Mnemonic::Pushfq | Mnemonic::Pushf => {
            let width = if insn.mnemonic() == Mnemonic::Pushfq {
                8
            } else {
                2
            };
            let new_rsp = ctx.gpr[reg::RSP].wrapping_sub(width as u64);
            write_int(
                ctx,
                new_rsp,
                // SDM Vol. 2B PUSHF: the saved image clears RF and VM.
                (ctx.rflags & 0x0024_7fd5) | 0x2,
                width,
                insn_va,
            )?;
            ctx.gpr[reg::RSP] = new_rsp;
            Ok(())
        }
        Mnemonic::Popfq | Mnemonic::Popf => {
            let is_64 = insn.mnemonic() == Mnemonic::Popfq;
            let (width, old_rsp) = (if is_64 { 8 } else { 2 }, ctx.gpr[reg::RSP]);
            let popped = read_int(ctx, old_rsp, width, insn_va)?;
            let mut mask: u64 = match (is_64, ctx.cpl == 0) {
                (true, true) => 0x0025_7fd5,
                (true, false) => 0x0024_0dd5,
                (false, true) => 0x7fd5,
                (false, false) => 0x0dd5,
            };
            // SDM Vol. 2B POPF: IF is writable iff CPL <= the *old* IOPL.
            if u64::from(ctx.cpl) <= ((ctx.rflags >> 12) & 3) {
                mask |= 1 << 9;
            } else {
                mask &= !(1 << 9);
            }
            ctx.rflags = ((ctx.rflags & !mask) | (popped & mask) | 0x2) & !(1 << 16);
            ctx.sync_tlb_tag_bits();
            ctx.gpr[reg::RSP] = old_rsp.wrapping_add(width as u64);
            Ok(())
        }
        Mnemonic::Leave => {
            let rbp = ctx.gpr[reg::RBP];
            ctx.gpr[reg::RBP] = read_int(ctx, rbp, 8, insn_va)?;
            ctx.gpr[reg::RSP] = rbp.wrapping_add(8);
            Ok(())
        }
        Mnemonic::Enter => {
            let (alloc, nesting) = (u64::from(insn.immediate16()), insn.immediate8_2nd() & 0x1f);
            let (mut rsp, old_rbp) = (ctx.gpr[reg::RSP].wrapping_sub(8), ctx.gpr[reg::RBP]);
            write_int(ctx, rsp, old_rbp, 8, insn_va)?;
            let frame_temp = rsp;
            if nesting > 0 {
                let mut rbp_cur = old_rbp;
                for _ in 1..nesting {
                    rbp_cur = rbp_cur.wrapping_sub(8);
                    let slot = read_int(ctx, rbp_cur, 8, insn_va)?;
                    rsp = rsp.wrapping_sub(8);
                    write_int(ctx, rsp, slot, 8, insn_va)?;
                }
                rsp = rsp.wrapping_sub(8);
                write_int(ctx, rsp, frame_temp, 8, insn_va)?;
            }
            ctx.gpr[reg::RBP] = frame_temp;
            ctx.gpr[reg::RSP] = rsp.wrapping_sub(alloc);
            Ok(())
        }
        Mnemonic::Maskmovdqu => step_maskmov(ctx, insn, insn_va),
        Mnemonic::Xlatb => {
            let addr = ctx.gpr[reg::RBX].wrapping_add(ctx.gpr[reg::RAX] & 0xff);
            let b = read_int(ctx, addr, 1, insn_va)?;
            ctx.gpr[reg::RAX] = (ctx.gpr[reg::RAX] & !0xff) | (b & 0xff);
            Ok(())
        }
        m if insn.is_string_instruction() => step_string_op(ctx, insn, m, insn_va),
        _ => Err(X86Exception::invalid_opcode(insn_va)),
    }
}

// Checked FP leaves see only aligned host-owned storage. SSE masks native
// exceptions and checks guest masks before publication; x87 retains deferred
// exceptions and uses nonwaiting save/restore around exactly one instruction.
#[repr(C, align(16))]
struct FpRun {
    working: FxsaveArea,
    host: FxsaveArea,
    operand: [u8; 16],
    flags: u64,
    ax: u64,
}

const _: () = {
    assert!(offset_of!(FpRun, host) == 512);
    assert!(offset_of!(FpRun, operand) == 1024);
    assert!(offset_of!(FpRun, flags) == 1040);
    assert!(offset_of!(FpRun, ax) == 1048);
};

type FpLeafFn = unsafe extern "sysv64" fn(*mut FpRun);
struct FpLeaf {
    _buffer: crate::cpu::JitCodeBuffer,
    execute: FpLeafFn,
}

fn native_fp_bytes(insn: &Instruction) -> Result<Vec<u8>, String> {
    let mut native = *insn;
    if insn.op_kinds().any(|kind| kind == OpKind::Memory) {
        native.set_segment_prefix(Register::None);
        native.set_memory_base(Register::RAX);
        native.set_memory_index(Register::None);
        native.set_memory_index_scale(1);
        native.set_memory_displacement64(0);
        native.set_memory_displ_size(0);
    }
    let mut encoder = iced_x86::Encoder::new(64);
    encoder.encode(&native, 0).map_err(|e| e.to_string())?;
    Ok(encoder.take_buffer())
}

fn fp_leaf_image(native: &[u8]) -> Vec<u8> {
    // fxsave64 [rdi+512]; fxrstor64 [rdi]; lea rax,[rdi+1024]
    let mut code = vec![
        0x48, 0x0f, 0xae, 0x87, 0, 2, 0, 0, 0x48, 0x0f, 0xae, 0x0f, 0x48, 0x8d, 0x87, 0, 4, 0, 0,
    ];
    // Load only guest arithmetic flags (FCMOV), then capture FCOMI/FNSTSW AX.
    code.extend_from_slice(&[0xff, 0xb7, 0x10, 4, 0, 0, 0x9d]);
    code.extend_from_slice(native);
    code.extend_from_slice(&[
        0x48, 0x89, 0x87, 0x18, 4, 0, 0, 0x9c, 0x8f, 0x87, 0x10, 4, 0, 0,
    ]);
    // fxsave64 [rdi]; fxrstor64 [rdi+512]; ret
    code.extend_from_slice(&[
        0x48, 0x0f, 0xae, 0x07, 0x48, 0x0f, 0xae, 0x8f, 0, 2, 0, 0, 0xc3,
    ]);
    code
}

/// One native x87 instruction, with no following waiting instruction. FXSAVE
/// and FXRSTOR do not deliver pending #MF (SDM Vol. 1 ch. 8): unmasked
/// exceptions remain guest state until the next waiting guest instruction.
fn step_x87(
    ctx: &mut SoftCpuContext,
    insn: &Instruction,
    ip: u64,
    execute: FpLeafFn,
    opcode: u16,
) -> Result<(), X86Exception> {
    let mmx = crate::decode::is_mmx(insn);
    // MMX uses #UD for emulation, unlike x87's #NM. EM wins over TS.
    if mmx && ctx.cr0 & 4 != 0 {
        return Err(X86Exception::invalid_opcode(ip));
    }
    if ctx.cr0 & 0xc != 0 {
        return Err(X86Exception::device_not_available(ip));
    }
    let no_wait = matches!(
        insn.mnemonic(),
        Mnemonic::Fninit | Mnemonic::Fnclex | Mnemonic::Fnstcw | Mnemonic::Fnstsw
    );
    let cw = u16::from_le_bytes([ctx.fxsave.0[0], ctx.fxsave.0[1]]);
    let sw = u16::from_le_bytes([ctx.fxsave.0[2], ctx.fxsave.0[3]]);
    if !no_wait && sw & !cw & 0x3f != 0 {
        return Err(X86Exception::new(
            X86ExceptionVector::X87FloatingPoint,
            ip,
            None,
            None,
        ));
    }
    let mut run = FpRun {
        working: ctx.fxsave.clone(),
        host: FxsaveArea::default(),
        operand: [0; 16],
        flags: (ctx.rflags & 0x8d5) | 2,
        ax: 0,
    };
    let memory = insn.op_kinds().any(|k| k == OpKind::Memory);
    let store = matches!(
        insn.mnemonic(),
        Mnemonic::Fst
            | Mnemonic::Fstp
            | Mnemonic::Fist
            | Mnemonic::Fistp
            | Mnemonic::Fisttp
            | Mnemonic::Fbstp
            | Mnemonic::Fnstcw
            | Mnemonic::Fnstsw
    ) || (mmx && insn.op0_kind() == OpKind::Memory);
    let ea = compute_effective_va(insn, ctx);
    // At most ten bytes, hence at most two page spans. Retain authenticated
    // destinations until publication, without a second fallible translation.
    let mut destinations = [None; 2];
    let mut count = 0;
    if memory {
        walk_active_span(
            ctx,
            ea,
            insn.memory_size().size(),
            if store {
                SoftAccessKind::Write
            } else {
                SoftAccessKind::Read
            },
            ip,
            |ctx, off, target, n| {
                if store {
                    destinations[count] = Some((off, target, n));
                    count += 1;
                } else {
                    match target {
                        TranslatedTarget::Ram(ptr) => {
                            // SAFETY: the walk authenticated this span; the admitted operand is <=10 bytes.
                            unsafe {
                                std::ptr::copy_nonoverlapping(
                                    ptr,
                                    run.operand[off..].as_mut_ptr(),
                                    n,
                                );
                            }
                        }
                        TranslatedTarget::LapicMmio { offset } => {
                            let bytes = ctx.lapic_mmio_read(offset, n);
                            run.operand[off..off + n].copy_from_slice(&bytes[..n]);
                        }
                    }
                }
            },
        )?;
    }
    // SAFETY: the cached leaf executes exactly one admitted instruction on
    // private aligned storage. Pending exceptions were checked above; its
    // nonwaiting save/restore returns host FP state before any Rust executes.
    unsafe {
        execute(&mut run);
    }
    let status = u16::from_le_bytes([run.working.0[2], run.working.0[3]]);
    // An unmasked precision exception is post-completion: the rounded
    // memory result is written (SDM FST/FIST). The other exception classes
    // suppress the store; native execution already supplies the correct pop.
    if no_wait || status & !cw & 0x1f == 0 {
        for (off, target, n) in destinations.into_iter().flatten() {
            match target {
                TranslatedTarget::Ram(ptr) => {
                    // SAFETY: write permission for all destination spans was established before execution.
                    unsafe {
                        std::ptr::copy_nonoverlapping(run.operand[off..].as_ptr(), ptr, n);
                    }
                }
                TranslatedTarget::LapicMmio { offset } => {
                    ctx.lapic_mmio_write(offset, &run.operand[off..off + n])
                }
            }
        }
    }
    // Never publish a native leaf IP or its private operand address. Control
    // instructions preserve the prior virtual pointers; FNINIT clears them.
    if insn.mnemonic() != Mnemonic::Fninit {
        run.working.0[6..24].copy_from_slice(&ctx.fxsave.0[6..24]);
        if !mmx && !no_wait && insn.mnemonic() != Mnemonic::Fldcw {
            run.working.0[8..16].copy_from_slice(&ip.to_le_bytes());
            run.working.0[6..8].copy_from_slice(&opcode.to_le_bytes());
            if memory {
                run.working.0[16..24].copy_from_slice(&ea.to_le_bytes());
            }
        }
    } else {
        ctx.x87_code_selector = 0;
        ctx.x87_data_selector = 0;
    }
    ctx.fxsave.0[..24].copy_from_slice(&run.working.0[..24]);
    ctx.fxsave.0[32..160].copy_from_slice(&run.working.0[32..160]);
    if insn.mnemonic() == Mnemonic::Fnstsw && !memory {
        ctx.gpr[reg::RAX] = (ctx.gpr[reg::RAX] & !0xffff) | (run.ax & 0xffff);
    }
    if matches!(
        insn.mnemonic(),
        Mnemonic::Fcomi | Mnemonic::Fcomip | Mnemonic::Fucomi | Mnemonic::Fucomip
    ) {
        ctx.rflags = (ctx.rflags & !0x8d5) | (run.flags & 0x8d5);
    }
    Ok(())
}

fn step_fp(
    ctx: &mut SoftCpuContext,
    insn: &Instruction,
    ip: u64,
    execute: FpLeafFn,
) -> Result<(), X86Exception> {
    let mut run = FpRun {
        working: ctx.fxsave.clone(),
        host: FxsaveArea::default(),
        operand: [0; 16],
        flags: 2,
        ax: 0,
    };
    let original = u32::from_le_bytes(
        ctx.fxsave.0[24..28]
            .try_into()
            .map_err(|_| X86Exception::invalid_opcode(ip))?,
    );
    let mut masked = (original | 0x1f80) & !0x3f;
    // SDM Vol. 1 11.5.2.5: FTZ applies only when UM is masked. Preserve
    // tiny results so unmasked underflow can be detected even when exact.
    if original & (1 << 11) == 0 {
        masked &= !(1 << 15);
    }
    run.working.0[24..28].copy_from_slice(&masked.to_le_bytes());
    if (0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::Memory) {
        let va = compute_effective_va(insn, ctx);
        let size = insn.memory_size().size();
        if size == 16 && va & 15 != 0 {
            return Err(X86Exception::general_protection(ip, 0));
        }
        walk_active_span(
            ctx,
            va,
            size,
            SoftAccessKind::Read,
            ip,
            |ctx, off, target, n| match target {
                TranslatedTarget::Ram(ptr) => {
                    // SAFETY: the walker authenticated this readable span; operand fits 16 bytes.
                    unsafe {
                        std::ptr::copy_nonoverlapping(ptr, run.operand[off..].as_mut_ptr(), n);
                    }
                }
                TranslatedTarget::LapicMmio { offset } => {
                    let bytes = ctx.lapic_mmio_read(offset, n);
                    run.operand[off..off + n].copy_from_slice(&bytes[..n]);
                }
            },
        )?;
    }
    // SAFETY: prepare_block admitted and published this immutable leaf for this
    // exact instruction; it touches only aligned FpRun storage and restores host FP state.
    unsafe {
        execute(&mut run);
    }
    let mut status = u32::from_le_bytes(
        run.working.0[24..28]
            .try_into()
            .map_err(|_| X86Exception::invalid_opcode(ip))?,
    ) & 0x3f;
    if original & (1 << 11) == 0 && tiny_arithmetic_result(insn, &run.working) {
        status |= 1 << 4;
    }
    let guest_mxcsr = original | status;
    if status & !(original >> 7) & 0x3f != 0 {
        ctx.fxsave.0[24..28].copy_from_slice(&guest_mxcsr.to_le_bytes());
        return Err(if ctx.cr4 & (1 << 10) != 0 {
            X86Exception::new(X86ExceptionVector::SimdFloatingPoint, ip, None, None)
        } else {
            X86Exception::invalid_opcode(ip)
        });
    }
    run.working.0[24..28].copy_from_slice(&guest_mxcsr.to_le_bytes());
    // x87 state belongs to the virtual context. No admitted native instruction
    // modifies it; hardware FXSAVE may discard its pointer metadata.
    ctx.fxsave.0[160..416].copy_from_slice(&run.working.0[160..416]);
    ctx.fxsave.0[24..28].copy_from_slice(&guest_mxcsr.to_le_bytes());
    Ok(())
}

// Only arithmetic instructions generate underflow. MIN/MAX select an input;
// comparisons and unchanged scalar upper lanes cannot cause this exception.
fn tiny_arithmetic_result(insn: &Instruction, state: &FxsaveArea) -> bool {
    let (width, lanes) = match insn.mnemonic() {
        Mnemonic::Addss | Mnemonic::Subss | Mnemonic::Mulss | Mnemonic::Divss => (4, 1),
        Mnemonic::Addsd | Mnemonic::Subsd | Mnemonic::Mulsd | Mnemonic::Divsd => (8, 1),
        Mnemonic::Addps | Mnemonic::Subps | Mnemonic::Mulps | Mnemonic::Divps => (4, 4),
        Mnemonic::Addpd | Mnemonic::Subpd | Mnemonic::Mulpd | Mnemonic::Divpd => (8, 2),
        _ => return false,
    };
    let start = 160 + insn.op0_register().number() * 16;
    state.0[start..start + width * lanes]
        .chunks_exact(width)
        .any(|lane| {
            let mut bytes = [0; 8];
            bytes[..width].copy_from_slice(lane);
            let bits = u64::from_le_bytes(bytes);
            let (significand, exponent) = if width == 4 {
                (0x007f_ffff, 0x7f80_0000)
            } else {
                (0x000f_ffff_ffff_ffff, 0x7ff0_0000_0000_0000)
            };
            bits & exponent == 0 && bits & significand != 0
        })
}

pub(crate) fn step_maskmov(
    ctx: &mut SoftCpuContext,
    insn: &Instruction,
    ip: u64,
) -> Result<(), X86Exception> {
    let regs: Vec<_> = (0..insn.op_count())
        .filter(|&i| insn.op_kind(i) == OpKind::Register)
        .map(|i| insn.op_register(i))
        .collect();
    let [data_reg, mask_reg] = regs.as_slice() else {
        return Err(X86Exception::invalid_opcode(ip));
    };
    if !data_reg.is_xmm() || !mask_reg.is_xmm() {
        return Err(X86Exception::invalid_opcode(ip));
    }
    let width = 16;
    let read_vector = |r: Register| ctx.read_xmm(r.number()).to_le_bytes();
    let (data, mask) = (read_vector(*data_reg), read_vector(*mask_reg));
    let mut addr = if (0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::MemorySegEDI) {
        ctx.gpr[reg::RDI] as u32 as u64
    } else {
        ctx.gpr[reg::RDI]
    };
    addr = addr.wrapping_add(match insn.segment_prefix() {
        Register::FS => ctx.fs_base(),
        Register::GS => ctx.gs_base(),
        _ => 0,
    });
    let mut destinations: [Option<TranslatedTarget>; 16] = [None; 16];
    for i in 0..width {
        if mask[i] & 0x80 != 0 {
            let va = addr.wrapping_add(i as u64);
            if !is_canonical_va(va) {
                return Err(X86Exception::general_protection(ip, 0));
            }
            destinations[i] = Some(
                translate_active(ctx, va, SoftAccessKind::Write)
                    .map_err(|pf| X86Exception::page_fault(ip, pf.error_code, pf.cr2))?,
            );
        }
    }
    for i in 0..width {
        if let Some(target) = destinations[i] {
            match target {
                TranslatedTarget::Ram(ptr) => {
                    // SAFETY: each selected byte was authenticated for writing above.
                    unsafe {
                        ptr.write(data[i]);
                    }
                }
                TranslatedTarget::LapicMmio { offset } => {
                    ctx.lapic_mmio_write(offset, &[data[i]]);
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn walk_active_span(
    ctx: &mut SoftCpuContext,
    va: u64,
    len: usize,
    kind: SoftAccessKind,
    insn_va: u64,
    commit: impl FnMut(&mut SoftCpuContext, usize, TranslatedTarget, usize),
) -> Result<(), X86Exception> {
    walk_active_span_aligned(ctx, va, len, kind, insn_va, true, commit)
}

pub(crate) fn walk_active_span_aligned(
    ctx: &mut SoftCpuContext,
    va: u64,
    len: usize,
    kind: SoftAccessKind,
    insn_va: u64,
    alignment_check: bool,
    mut commit: impl FnMut(&mut SoftCpuContext, usize, TranslatedTarget, usize),
) -> Result<(), X86Exception> {
    if len == 0 {
        return Ok(());
    }
    if !is_canonical_va(va)
        || !is_canonical_va(va.wrapping_add((len - 1) as u64))
        || ctx.active_mem_ptr.is_none()
        || ctx.active_translate_fn.is_none()
    {
        return Err(X86Exception::general_protection(insn_va, 0));
    }
    for pass in [false, true] {
        if pass && alignment_check {
            ctx.check_alignment(va, len.min(8), insn_va)?;
        }
        let (mut cur, mut off) = (va, 0usize);
        while off < len {
            let chunk =
                (len - off).min((SOFT_TLB_PAGE_SIZE - (cur & SOFT_TLB_OFFSET_MASK)) as usize);
            let target = translate_active(ctx, cur, kind)
                .map_err(|pf| X86Exception::page_fault(insn_va, pf.error_code, pf.cr2))?;
            if matches!(target, TranslatedTarget::LapicMmio { .. }) && len > 8 {
                return Err(X86Exception::general_protection(insn_va, 0));
            }
            if pass {
                commit(ctx, off, target, chunk);
            }
            cur = cur.wrapping_add(chunk as u64);
            off += chunk;
        }
    }
    Ok(())
}

fn read_int(
    ctx: &mut SoftCpuContext,
    va: u64,
    w: usize,
    insn_va: u64,
) -> Result<u64, X86Exception> {
    let mut buf = [0u8; 8];
    walk_active_span(
        ctx,
        va,
        w,
        SoftAccessKind::Read,
        insn_va,
        |ctx, off, target, n| match target {
            TranslatedTarget::Ram(ptr) => {
                // SAFETY: `ptr` has at least `n` readable bytes within its 4 KiB page.
                unsafe { std::ptr::copy_nonoverlapping(ptr, buf[off..].as_mut_ptr(), n) };
            }
            TranslatedTarget::LapicMmio { offset } => {
                let bytes = ctx.lapic_mmio_read(offset, n);
                buf[off..off + n].copy_from_slice(&bytes[..n]);
            }
        },
    )?;
    Ok(u64::from_le_bytes(buf))
}

fn write_int(
    ctx: &mut SoftCpuContext,
    va: u64,
    val: u64,
    w: usize,
    insn_va: u64,
) -> Result<(), X86Exception> {
    let bytes = val.to_le_bytes();
    walk_active_span(
        ctx,
        va,
        w,
        SoftAccessKind::Write,
        insn_va,
        |ctx, off, target, n| match target {
            TranslatedTarget::Ram(ptr) => {
                // SAFETY: `ptr` has at least `n` writable bytes within its 4 KiB page.
                unsafe { store_element(bytes[off..].as_ptr(), ptr, n) };
            }
            TranslatedTarget::LapicMmio { offset } => {
                ctx.lapic_mmio_write(offset, &bytes[off..off + n]);
            }
        },
    )
}

/// Copy one guest element of `n` bytes. `memcpy` may write the same bytes
/// twice, and a peer's store between the two would be lost.
///
/// # Safety
/// As [`std::ptr::copy_nonoverlapping`].
unsafe fn store_element(src: *const u8, dst: *mut u8, n: usize) {
    use core::arch::asm;
    // SAFETY: the caller's contract covers `n` bytes at both ends.
    unsafe {
        match n {
            _ if !spike_fix(FIX_SINGLE_STORE) => std::ptr::copy_nonoverlapping(src, dst, n),
            8 => asm!("mov [{}], {}", in(reg) dst, in(reg) src.cast::<u64>().read_unaligned()),
            4 => asm!("mov [{}], {:e}", in(reg) dst, in(reg) src.cast::<u32>().read_unaligned()),
            2 => asm!("mov [{}], {:x}", in(reg) dst, in(reg) src.cast::<u16>().read_unaligned()),
            _ => asm!("rep movsb", inout("rcx") n => _, inout("rsi") src => _, inout("rdi") dst => _),
        }
    }
}

pub(crate) fn read_reg_sized(ctx: &SoftCpuContext, r: Register) -> (u64, usize) {
    let Some(idx) = gpr_index(r) else {
        return (0, 8);
    };
    let val = ctx.gpr[idx];
    if matches!(r, Register::AH | Register::CH | Register::DH | Register::BH) {
        return ((val >> 8) & 0xff, 1);
    }
    let w = r.size();
    let mask = if w >= 8 {
        u64::MAX
    } else {
        (1u64 << (w * 8)) - 1
    };
    (val & mask, w)
}

pub(crate) fn write_reg_sized(ctx: &mut SoftCpuContext, r: Register, v: u64) {
    let Some(idx) = gpr_index(r) else { return };
    if matches!(r, Register::AH | Register::CH | Register::DH | Register::BH) {
        ctx.gpr[idx] = (ctx.gpr[idx] & !0xff00) | ((v & 0xff) << 8);
        return;
    }
    match r.size() {
        1 => ctx.gpr[idx] = (ctx.gpr[idx] & !0xff) | (v & 0xff),
        2 => ctx.gpr[idx] = (ctx.gpr[idx] & !0xffff) | (v & 0xffff),
        4 => ctx.gpr[idx] = v & 0xffff_ffff,
        _ => ctx.gpr[idx] = v,
    }
}

fn read_op0_val(
    ctx: &mut SoftCpuContext,
    insn: &Instruction,
    insn_va: u64,
) -> Result<(u64, usize), X86Exception> {
    match insn.op0_kind() {
        OpKind::Register => Ok(read_reg_sized(ctx, insn.op0_register())),
        OpKind::Memory => {
            let (ea, w) = (compute_effective_va(insn, ctx), insn.memory_size().size());
            Ok((read_int(ctx, ea, w, insn_va)?, w))
        }
        _ => Err(X86Exception::invalid_opcode(insn_va)),
    }
}

// F3 0F BC is BSF when the guest CPUID authority lacks BMI1. Never let
// the host CPU choose this encoding's semantics for the guest.
fn step_bit_scan(
    ctx: &mut SoftCpuContext,
    insn: &Instruction,
    va: u64,
) -> Result<(), X86Exception> {
    let width = insn.op0_register().size();
    let value = if insn.op1_kind() == OpKind::Memory {
        read_int(ctx, compute_effective_va(insn, ctx), width, va)?
    } else {
        read_reg_sized(ctx, insn.op1_register()).0
    };
    let leading = insn.mnemonic() == Mnemonic::Lzcnt;
    if if leading { ctx.lzcnt } else { ctx.bmi1 } {
        let count = if value == 0 {
            (width * 8) as u64
        } else if leading {
            u64::from((value << (64 - width * 8)).leading_zeros())
        } else {
            u64::from(value.trailing_zeros())
        };
        write_reg_sized(ctx, insn.op0_register(), count);
        ctx.rflags = (ctx.rflags & !0x41) | u64::from(value == 0) | (u64::from(count == 0) << 6);
    } else {
        ctx.rflags = (ctx.rflags & !0x40) | (u64::from(value == 0) << 6);
        if value != 0 {
            write_reg_sized(
                ctx,
                insn.op0_register(),
                if leading {
                    63 - u64::from(value.leading_zeros())
                } else {
                    u64::from(value.trailing_zeros())
                },
            );
        }
    }
    Ok(())
}

fn step_div(
    ctx: &mut SoftCpuContext,
    insn: &Instruction,
    insn_va: u64,
    signed: bool,
) -> Result<(), X86Exception> {
    let (divisor, width) = read_op0_val(ctx, insn, insn_va)?;
    if divisor == 0 || !matches!(width, 1 | 2 | 4 | 8) {
        return Err(if divisor == 0 {
            X86Exception::divide_error(insn_va)
        } else {
            X86Exception::invalid_opcode(insn_va)
        });
    }

    let bits = (width * 8) as u32;
    let mask = if bits == 64 {
        u128::from(u64::MAX)
    } else {
        (1u128 << bits) - 1
    };
    let raw_dividend: u128 = if width == 1 {
        u128::from(ctx.gpr[reg::RAX] & 0xffff)
    } else {
        ((u128::from(ctx.gpr[reg::RDX]) & mask) << bits) | (u128::from(ctx.gpr[reg::RAX]) & mask)
    };

    let (q_u64, r_u64) = if !signed {
        let d = u128::from(divisor) & mask;
        let (q, r) = (raw_dividend / d, raw_dividend % d);
        if q > mask {
            return Err(X86Exception::divide_error(insn_va));
        }
        (q as u64, r as u64)
    } else {
        let (shift, d_shift) = (128 - bits * 2, 128 - bits);
        let dividend = ((raw_dividend << shift) as i128) >> shift;
        let d = (((u128::from(divisor) & mask) << d_shift) as i128) >> d_shift;
        let (min_q, max_q) = (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1);
        if dividend == i128::MIN && d == -1 {
            return Err(X86Exception::divide_error(insn_va));
        }
        let (q, r) = (dividend / d, dividend % d);
        if q < min_q || q > max_q {
            return Err(X86Exception::divide_error(insn_va));
        }
        ((q as u128 & mask) as u64, (r as u128 & mask) as u64)
    };

    match width {
        1 => ctx.gpr[reg::RAX] = (ctx.gpr[reg::RAX] & !0xffff) | (r_u64 << 8) | q_u64,
        2 => {
            ctx.gpr[reg::RAX] = (ctx.gpr[reg::RAX] & !0xffff) | q_u64;
            ctx.gpr[reg::RDX] = (ctx.gpr[reg::RDX] & !0xffff) | r_u64;
        }
        _ => {
            ctx.gpr[reg::RAX] = q_u64;
            ctx.gpr[reg::RDX] = r_u64;
        }
    }
    Ok(())
}

fn step_push(
    ctx: &mut SoftCpuContext,
    insn: &Instruction,
    insn_va: u64,
) -> Result<(), X86Exception> {
    let (val, width) = match insn.op0_kind() {
        OpKind::Register | OpKind::Memory => read_op0_val(ctx, insn, insn_va)?,
        OpKind::Immediate8to16 => (insn.immediate8to16() as u16 as u64, 2),
        OpKind::Immediate16 => (u64::from(insn.immediate16()), 2),
        OpKind::Immediate8to64 => (insn.immediate8to64() as u64, 8),
        OpKind::Immediate32to64 => (insn.immediate32to64() as u64, 8),
        _ => return Err(X86Exception::invalid_opcode(insn_va)),
    };
    let width = if width == 2 { 2 } else { 8 };
    let new_rsp = ctx.gpr[reg::RSP].wrapping_sub(width as u64);
    write_int(ctx, new_rsp, val, width, insn_va)?;
    ctx.gpr[reg::RSP] = new_rsp;
    Ok(())
}

fn step_pop(
    ctx: &mut SoftCpuContext,
    insn: &Instruction,
    insn_va: u64,
) -> Result<(), X86Exception> {
    let is_16 = match insn.op0_kind() {
        OpKind::Register => read_reg_sized(ctx, insn.op0_register()).1 == 2,
        OpKind::Memory => insn.memory_size().size() == 2,
        _ => return Err(X86Exception::invalid_opcode(insn_va)),
    };
    let (width, old_rsp) = (if is_16 { 2 } else { 8 }, ctx.gpr[reg::RSP]);
    let popped = read_int(ctx, old_rsp, width, insn_va)?;
    ctx.gpr[reg::RSP] = old_rsp.wrapping_add(width as u64);
    match insn.op0_kind() {
        OpKind::Register => write_reg_sized(ctx, insn.op0_register(), popped),
        OpKind::Memory => {
            if let Err(e) = write_int(ctx, compute_effective_va(insn, ctx), popped, width, insn_va)
            {
                ctx.gpr[reg::RSP] = old_rsp;
                return Err(e);
            }
        }
        _ => return Err(X86Exception::invalid_opcode(insn_va)),
    }
    Ok(())
}

fn step_string_op(
    ctx: &mut SoftCpuContext,
    insn: &Instruction,
    mnemonic: Mnemonic,
    insn_va: u64,
) -> Result<(), X86Exception> {
    let width = insn.memory_size().size();
    let kind: u8 = match mnemonic {
        Mnemonic::Movsb | Mnemonic::Movsw | Mnemonic::Movsd | Mnemonic::Movsq => 0,
        Mnemonic::Stosb | Mnemonic::Stosw | Mnemonic::Stosd | Mnemonic::Stosq => 1,
        Mnemonic::Lodsb | Mnemonic::Lodsw | Mnemonic::Lodsd | Mnemonic::Lodsq => 2,
        Mnemonic::Cmpsb | Mnemonic::Cmpsw | Mnemonic::Cmpsd | Mnemonic::Cmpsq => 3,
        Mnemonic::Scasb | Mnemonic::Scasw | Mnemonic::Scasd | Mnemonic::Scasq => 4,
        _ => return Err(X86Exception::invalid_opcode(insn_va)),
    };
    let delta = if (ctx.rflags & (1 << 10)) != 0 {
        (width as u64).wrapping_neg()
    } else {
        width as u64
    };
    let has_rep = insn.has_rep_prefix() || insn.has_repe_prefix() || insn.has_repne_prefix();

    let budget = if ctx.rflags & (1 << 8) != 0 {
        1
    } else {
        REP_ITERATION_BUDGET
    };
    let mut completed = 0;
    while !has_rep || ctx.gpr[reg::RCX] != 0 {
        if completed == budget {
            ctx.rip = insn_va;
            ctx.exit_insn_va = insn_va;
            ctx.exit_reason = EXIT_REASON_RESTART;
            break;
        }
        let remaining = if has_rep { ctx.gpr[reg::RCX] } else { 1 };
        let chunk = if kind <= 1 {
            string_copy_chunk(
                ctx,
                kind,
                width,
                delta,
                remaining.min(budget - completed),
                insn_va,
            )?
        } else {
            0
        };
        if chunk != 0 {
            completed += chunk;
            if !has_rep {
                break;
            }
            ctx.gpr[reg::RCX] -= chunk;
            continue;
        }
        let (rsi, rdi) = (ctx.gpr[reg::RSI], ctx.gpr[reg::RDI]);
        match kind {
            0 => {
                let v = read_int(ctx, rsi, width, insn_va)?;
                write_int(ctx, rdi, v, width, insn_va)?;
                ctx.gpr[reg::RSI] = rsi.wrapping_add(delta);
                ctx.gpr[reg::RDI] = rdi.wrapping_add(delta);
            }
            1 => {
                write_int(ctx, rdi, ctx.gpr[reg::RAX], width, insn_va)?;
                ctx.gpr[reg::RDI] = rdi.wrapping_add(delta);
            }
            2 => {
                let val = read_int(ctx, rsi, width, insn_va)?;
                let r = match width {
                    1 => Register::AL,
                    2 => Register::AX,
                    4 => Register::EAX,
                    _ => Register::RAX,
                };
                write_reg_sized(ctx, r, val);
                ctx.gpr[reg::RSI] = rsi.wrapping_add(delta);
            }
            3 => {
                let (a, b) = (
                    read_int(ctx, rsi, width, insn_va)?,
                    read_int(ctx, rdi, width, insn_va)?,
                );
                ctx.rflags = sub_flags(ctx.rflags, a, b, width);
                ctx.gpr[reg::RSI] = rsi.wrapping_add(delta);
                ctx.gpr[reg::RDI] = rdi.wrapping_add(delta);
            }
            _ => {
                let b = read_int(ctx, rdi, width, insn_va)?;
                ctx.rflags = sub_flags(ctx.rflags, ctx.gpr[reg::RAX], b, width);
                ctx.gpr[reg::RDI] = rdi.wrapping_add(delta);
            }
        }
        completed += 1;
        if !has_rep {
            break;
        }
        ctx.gpr[reg::RCX] = ctx.gpr[reg::RCX].wrapping_sub(1);
        let zf = (ctx.rflags & (1 << 6)) != 0;
        if kind >= 3 && ((insn.has_repe_prefix() && !zf) || (insn.has_repne_prefix() && zf)) {
            break;
        }
    }
    Ok(())
}

/// The host's own `REP MOVS` at the guest's element width.
///
/// # Safety
/// As [`std::ptr::copy_nonoverlapping`] for `count * width` bytes.
unsafe fn rep_movs(src: *const u8, dst: *mut u8, count: usize, width: usize) {
    use core::arch::asm;
    macro_rules! rep {
        ($insn:literal) => {
            asm!($insn, inout("rcx") count => _, inout("rsi") src => _, inout("rdi") dst => _)
        };
    }
    // SAFETY: the caller's contract; the ABI keeps DF clear.
    unsafe {
        match width {
            1 => rep!("rep movsb"),
            2 => rep!("rep movsw"),
            4 => rep!("rep movsd"),
            _ => rep!("rep movsq"),
        }
    }
}

// Authenticate at most one source/destination page per chunk. Never preflight
// a later page: a fault there must expose all previously completed elements.
// Intel SDM Vol. 2 REP/MOVS/STOS: overlap follows element order, including DF.
fn string_copy_chunk(
    ctx: &mut SoftCpuContext,
    kind: u8,
    width: usize,
    delta: u64,
    limit: u64,
    rip: u64,
) -> Result<u64, X86Exception> {
    // A previous page-sized string chunk has committed. Publish it before
    // authenticating another page so the two-frame inline-store buffer can
    // never discard an earlier code write. The helper epilogue publishes the
    // last chunk, including when it stops at the REP budget.
    ctx.commit_guest_write();
    let (src, dst) = (ctx.gpr[reg::RSI], ctx.gpr[reg::RDI]);
    let reverse = delta >> 63 != 0;
    let page_elements = |va: u64| {
        let offset = va & SOFT_TLB_OFFSET_MASK;
        if offset + width as u64 > SOFT_TLB_PAGE_SIZE {
            return 0;
        }
        if reverse {
            offset / width as u64 + 1
        } else {
            (SOFT_TLB_PAGE_SIZE - offset) / width as u64
        }
    };
    let mut count = limit.min(page_elements(dst));
    if kind == 0 {
        count = count.min(page_elements(src));
    }
    // The scalar path preserves precise #PF/#AC priority for a split element.
    if count == 0
        || ctx.check_alignment(dst, width, rip).is_err()
        || (kind == 0 && ctx.check_alignment(src, width, rip).is_err())
    {
        return Ok(0);
    }
    let bytes = count as usize * width;
    let low = |va: u64| {
        if reverse {
            va.wrapping_sub((count - 1) * width as u64)
        } else {
            va
        }
    };
    let (src_low, dst_low) = (low(src), low(dst));
    for va in [dst_low, dst_low.wrapping_add(bytes as u64 - 1)] {
        if !is_canonical_va(va) {
            return Err(X86Exception::general_protection(rip, 0));
        }
    }
    let source = if kind == 0 {
        if !is_canonical_va(src_low) || !is_canonical_va(src_low.wrapping_add(bytes as u64 - 1)) {
            return Err(X86Exception::general_protection(rip, 0));
        }
        let TranslatedTarget::Ram(ptr) = translate_active(ctx, src, SoftAccessKind::Read)
            .map_err(|pf| X86Exception::page_fault(rip, pf.error_code, pf.cr2))?
        else {
            return Ok(0);
        };
        // SAFETY: src_low and src are in the same authenticated page.
        Some(ptr.wrapping_sub(src.wrapping_sub(src_low) as usize))
    } else {
        None
    };
    let TranslatedTarget::Ram(dest_ptr) = translate_active(ctx, dst, SoftAccessKind::Write)
        .map_err(|pf| X86Exception::page_fault(rip, pf.error_code, pf.cr2))?
    else {
        return Ok(0);
    };
    let destination = dest_ptr.wrapping_sub(dst.wrapping_sub(dst_low) as usize);
    let accumulator = ctx.gpr[reg::RAX].to_le_bytes();
    // SAFETY: both complete spans are authenticated within their respective
    // pages. Physical aliases require architectural element-order copying,
    // not memcpy/memmove, which would lose overlapping REP propagation.
    unsafe {
        if let Some(source) = source.filter(|source| {
            let a = *source as usize;
            let b = destination as usize;
            a + bytes <= b || b + bytes <= a
        }) {
            if spike_fix(FIX_SINGLE_STORE) {
                rep_movs(source, destination, count as usize, width);
            } else {
                std::ptr::copy_nonoverlapping(source, destination, bytes);
            }
        } else {
            for i in 0..count as usize {
                let offset = if reverse {
                    bytes - (i + 1) * width
                } else {
                    i * width
                };
                let mut element = accumulator;
                if let Some(source) = source {
                    std::ptr::copy_nonoverlapping(source.add(offset), element.as_mut_ptr(), width);
                }
                store_element(element.as_ptr(), destination.add(offset), width);
            }
        }
    }
    if kind == 0 {
        ctx.gpr[reg::RSI] = src.wrapping_add(delta.wrapping_mul(count));
    }
    ctx.gpr[reg::RDI] = dst.wrapping_add(delta.wrapping_mul(count));
    Ok(count)
}

fn sub_flags(old_rflags: u64, a: u64, b: u64, width: usize) -> u64 {
    let bits = (width * 8) as u32;
    let mask = if bits == 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let (sign_bit, ua, ub) = (1u64 << (bits - 1), a & mask, b & mask);
    let res = ua.wrapping_sub(ub) & mask;
    let cf = u64::from(ua < ub);
    let pf = u64::from((res as u8).count_ones().is_multiple_of(2));
    let af = u64::from(((ua ^ ub ^ res) & 0x10) != 0);
    let zf = u64::from(res == 0);
    let sf = u64::from((res & sign_bit) != 0);
    let of = u64::from((((ua ^ ub) & (ua ^ res)) & sign_bit) != 0);
    const ARITH_MASK: u64 = (1 << 0) | (1 << 2) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 11);
    (old_rflags & !ARITH_MASK) | cf | (pf << 2) | (af << 4) | (zf << 6) | (sf << 7) | (of << 11)
}

/// Enter the translated block at `ctx.entry_exec_addr`, returning `ctx.exit_reason`.
///
/// # Safety
///
/// `ctx` must point to a valid, initialized [`SoftCpuContext`] whose `entry_exec_addr`
/// points to a translated block emitted by [`crate::emit::emit_block`].
pub(crate) unsafe fn softcpu_enter_translated(ctx: *mut u8) -> Result<u64, JitStage> {
    let gw = gateway_trampolines()?;
    // SAFETY: `gw.enter_translated` points to the entry gateway in the executable page.
    let enter: unsafe extern "sysv64" fn(*mut u8) -> u64 =
        unsafe { std::mem::transmute(gw.enter_translated as usize) };
    Ok(unsafe { enter(ctx) })
}

#[derive(Clone, Copy)]
struct GatewayTrampolines {
    enter_translated: u64,
    exit_trampoline: u64,
    slow_path_shim: u64,
    bounce_commit_shim: u64,
    complex_step_shim: u64,
}

// Gateway code is built with named context offsets and branch relocations, so
// changing the ABI cannot silently leave stale offsets inside an opaque blob.
// RSP always belongs to the host. Guest RSP lives only in ctx.gpr[RSP] and is
// virtualized by the emitter; asynchronous host signals can use the host stack.
fn gateway_image() -> (Vec<u8>, [usize; 5]) {
    let mut code = Vec::new();
    let mut offsets = [0; 5];
    code.extend_from_slice(&[
        0x55, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xec, 8,
    ]);
    code.extend_from_slice(&[0x49, 0x89, 0xff]); // r15 = ctx
    gw_store(&mut code, 4, offset_of!(SoftCpuContext, host_rsp));
    // The host's vector registers are caller-saved across this call and a
    // native body never touches the x87 state, so MXCSR is the only host FP
    // state a SIMD block can change.
    gw_if_simd(&mut code, |code| {
        gw_mxcsr(code, false, offset_of!(SoftCpuContext, host_fxsave) + 24);
    });
    gw_restore_guest(&mut code);
    gw_jump_ctx(&mut code, offset_of!(SoftCpuContext, entry_exec_addr));

    offsets[1] = code.len();
    gw_save_guest(&mut code, false, false);
    gw_restore_host(&mut code);
    let host_return = code.len();
    gw_load(&mut code, 0, CTX_EXIT_REASON_OFF);
    code.extend_from_slice(&[
        0x48, 0x83, 0xc4, 8, 0x41, 0x5f, 0x41, 0x5e, 0x41, 0x5d, 0x41, 0x5c, 0x5b, 0x5d, 0xc3,
    ]);

    for (slot, helper, from_probe, from_lahf) in [
        (
            2,
            softcpu_mem_slow_path as *const () as usize as u64,
            true,
            true,
        ),
        (
            3,
            softcpu_commit_bounce as *const () as usize as u64,
            true,
            false,
        ),
        (
            4,
            softcpu_step_complex as *const () as usize as u64,
            true,
            true,
        ),
    ] {
        offsets[slot] = code.len();
        // Resume is in RCX and the helper argument (meta or index) is in RAX.
        gw_store(&mut code, 1, offset_of!(SoftCpuContext, helper_resume));
        gw_store(&mut code, 3, 3 * 8);
        code.extend_from_slice(&[0x48, 0x89, 0xc3]); // rbx = helper argument
        gw_save_guest(&mut code, from_probe, from_lahf);
        gw_restore_host(&mut code);
        code.extend_from_slice(&[0x4c, 0x89, 0xff]); // rdi = ctx
        if slot == 2 {
            code.extend_from_slice(&[0x4c, 0x89, 0xf6, 0x48, 0x89, 0xda]); // rsi = guest EA; rdx = meta
        } else if slot == 4 {
            code.extend_from_slice(&[0x48, 0x89, 0xde]); // rsi = index
        }
        code.extend_from_slice(&[0x48, 0xb8]);
        code.extend_from_slice(&helper.to_le_bytes());
        code.extend_from_slice(&[0xff, 0xd0]);
        if slot != 3 {
            code.extend_from_slice(&[0x48, 0x85, 0xc0, 0x0f, 0x84]);
            let patch = code.len();
            let rel = (host_return as isize - (patch + 4) as isize) as i32;
            code.extend_from_slice(&rel.to_le_bytes());
        }
        if slot == 2 {
            code.extend_from_slice(&[0x49, 0x89, 0xc6]);
        } // translated pointer in r14
        gw_restore_guest(&mut code);
        gw_jump_ctx(&mut code, offset_of!(SoftCpuContext, helper_resume));
    }
    (code, offsets)
}

fn gw_store(code: &mut Vec<u8>, gpr: usize, offset: usize) {
    code.extend_from_slice(&[
        0x49 | if gpr >= 8 { 4 } else { 0 },
        0x89,
        0x87 | (((gpr as u8) & 7) << 3),
    ]);
    code.extend_from_slice(&(offset as i32).to_le_bytes());
}

fn gw_load(code: &mut Vec<u8>, gpr: usize, offset: usize) {
    code.extend_from_slice(&[
        0x49 | if gpr >= 8 { 4 } else { 0 },
        0x8b,
        0x87 | (((gpr as u8) & 7) << 3),
    ]);
    code.extend_from_slice(&(offset as i32).to_le_bytes());
}

fn gw_if_simd(code: &mut Vec<u8>, body: impl FnOnce(&mut Vec<u8>)) {
    // cmp byte ptr [r15 + block_uses_simd], 0
    code.extend_from_slice(&[0x41, 0x80, 0xbf]);
    code.extend_from_slice(&(offset_of!(SoftCpuContext, block_uses_simd) as i32).to_le_bytes());
    code.push(0);
    // jz rel32
    code.extend_from_slice(&[0x0f, 0x84]);
    let patch = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    body(code);
    let rel = (code.len() - (patch + 4)) as i32;
    code[patch..patch + 4].copy_from_slice(&rel.to_le_bytes());
}

/// `LDMXCSR` (`load`) or `STMXCSR` on `[r15 + offset]`.
fn gw_mxcsr(code: &mut Vec<u8>, load: bool, offset: usize) {
    code.extend_from_slice(&[0x41, 0x0f, 0xae, if load { 0x97 } else { 0x9f }]);
    code.extend_from_slice(&(offset as i32).to_le_bytes());
}

/// `MOVDQU` between `xmm` and its slot in the guest `FXSAVE` image.
fn gw_guest_xmm(code: &mut Vec<u8>, load: bool, xmm: u8) {
    code.extend_from_slice(&[
        0xf3,
        0x41 | if xmm >= 8 { 4 } else { 0 },
        0x0f,
        if load { 0x6f } else { 0x7f },
        0x87 | ((xmm & 7) << 3),
    ]);
    code.extend_from_slice(&((CTX_FXSAVE_OFF + 160 + usize::from(xmm) * 16) as i32).to_le_bytes());
}

fn gw_jump_ctx(code: &mut Vec<u8>, offset: usize) {
    code.extend_from_slice(&[0x41, 0xff, 0xa7]);
    code.extend_from_slice(&(offset as i32).to_le_bytes());
}

/// RFLAGS bits a native guest body may change and the host flags register
/// carries between gateway transitions: CF, PF, AF, ZF, SF, DF and OF.
const GUEST_HOST_FLAGS: u64 = 0x0cd5;

fn gw_save_guest(code: &mut Vec<u8>, from_probe: bool, from_lahf: bool) {
    for gpr in 0..14 {
        if gpr == reg::RSP || (from_probe && gpr < 2) {
            continue;
        }
        // RBX holds the helper argument on helper transitions. Save its guest
        // value before repurposing it (the caller does that below).
        if from_probe && gpr == reg::RBX {
            continue;
        }
        gw_store(code, gpr, gpr * 8);
    }
    if from_probe {
        for (gpr, off) in [(0, CTX_PROBE_SPILL0_OFF), (1, CTX_PROBE_SPILL1_OFF)] {
            gw_load(code, 2, off);
            gw_store(code, 2, gpr * 8);
        }
    }
    if from_lahf {
        code.extend_from_slice(&[0x41, 0x8b, 0x87]);
        code.extend_from_slice(&(CTX_SAVED_LAHF_OFF as i32).to_le_bytes());
        code.extend_from_slice(&[0x04, 0x7f, 0x9e]);
    }
    code.extend_from_slice(&[0x9c, 0x58]); // pushfq; pop rax on the host stack
    gw_load(code, 1, offset_of!(SoftCpuContext, rflags));
    // Native guest bodies change only the status flags and DF
    // (`GUEST_HOST_FLAGS`); `PUSHF`/`POPF`/`IRETQ`/`CLI`/`STI` are emulated on
    // the context. Every system flag (TF, IF, IOPL, NT, RF, VM, AC, VIF, VIP,
    // ID) stays context-owned: a CPL3 host `POPF` cannot load IOPL/VM/VIF/VIP,
    // and Rosetta also drops NT, so taking them from host flags loses guest
    // state (SDM Vol. 1 §3.4.3, Vol. 2B `POPF`).
    // and rcx, !GUEST_HOST_FLAGS; and rax, GUEST_HOST_FLAGS; or rax, rcx
    code.extend_from_slice(&[0x48, 0x81, 0xe1]);
    code.extend_from_slice(&(!GUEST_HOST_FLAGS as u32).to_le_bytes());
    code.extend_from_slice(&[0x48, 0x25]);
    code.extend_from_slice(&(GUEST_HOST_FLAGS as u32).to_le_bytes());
    code.extend_from_slice(&[0x48, 0x09, 0xc8]);
    gw_store(code, 0, offset_of!(SoftCpuContext, rflags));
    gw_if_simd(code, gw_save_guest_simd);
}

fn gw_save_guest_simd(code: &mut Vec<u8>) {
    // Native bodies can modify XMM/MXCSR only. Keep the emulated x87 image,
    // including FIP/FDP, under context ownership across every block/helper.
    gw_mxcsr(code, false, CTX_FXSAVE_OFF + 24);
    for xmm in 0..16u8 {
        gw_guest_xmm(code, false, xmm);
    }
}

/// The inverse of [`gw_save_guest_simd`]: the same sixteen registers and
/// MXCSR, and nothing else. A full `FXRSTOR` here and a full host
/// `FXSAVE`/`FXRSTOR` pair around it cost three microcoded state switches for
/// every block that names a vector register (#3863).
fn gw_restore_guest_simd(code: &mut Vec<u8>) {
    gw_mxcsr(code, true, CTX_FXSAVE_OFF + 24);
    for xmm in 0..16u8 {
        gw_guest_xmm(code, true, xmm);
    }
}

fn gw_restore_host(code: &mut Vec<u8>) {
    code.push(0xfc); // CLD before every Rust call and host return
    gw_if_simd(code, |code| {
        gw_mxcsr(code, true, offset_of!(SoftCpuContext, host_fxsave) + 24);
    });
}

fn gw_restore_guest(code: &mut Vec<u8>) {
    gw_if_simd(code, gw_restore_guest_simd);
    gw_load(code, 0, offset_of!(SoftCpuContext, rflags));
    // Load only the native-body flags into the host: and rax, GUEST_HOST_FLAGS;
    // or rax, 0x202 (reserved bit 1, host IF); push rax; popfq.
    code.extend_from_slice(&[0x48, 0x25]);
    code.extend_from_slice(&(GUEST_HOST_FLAGS as u32).to_le_bytes());
    code.extend_from_slice(&[0x48, 0x0d, 0x02, 0x02, 0x00, 0x00, 0x50, 0x9d]);
    for gpr in 0..14 {
        if gpr != reg::RSP {
            gw_load(code, gpr, gpr * 8);
        }
    }
}

#[cfg(test)]
thread_local! {
    // A fresh cache exercises real gateway initialization failures without
    // poisoning the process-wide gateway used by concurrent tests.
    static TEST_GATEWAY: std::cell::RefCell<Option<OnceLock<Result<GatewayTrampolines, JitStage>>>> =
        const { std::cell::RefCell::new(None) };
}

pub(crate) fn prepare_gateway(va: u64) -> Result<(), EmitError> {
    gateway_trampolines()
        .map(|_| ())
        .map_err(|stage| EmitError::HostJit { va, stage })
}

fn gateway_trampolines() -> Result<GatewayTrampolines, JitStage> {
    #[cfg(test)]
    if let Some(result) = TEST_GATEWAY.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|cache| *cache.get_or_init(build_gateway))
    }) {
        return result;
    }
    static GATEWAY: OnceLock<Result<GatewayTrampolines, JitStage>> = OnceLock::new();
    *GATEWAY.get_or_init(build_gateway)
}

fn build_gateway() -> Result<GatewayTrampolines, JitStage> {
    let (image, offsets) = gateway_image();
    let mut buffer =
        Box::new(crate::cpu::JitCodeBuffer::new(image.len()).ok_or(JitStage::Allocate)?);
    let b = buffer.publish(&image).ok_or(JitStage::Publish)?;
    let _ = Box::leak(buffer); // one immutable gateway for the process lifetime
    Ok(GatewayTrampolines {
        enter_translated: b + offsets[0] as u64,
        exit_trampoline: b + offsets[1] as u64,
        slow_path_shim: b + offsets[2] as u64,
        bounce_commit_shim: b + offsets[3] as u64,
        complex_step_shim: b + offsets[4] as u64,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn test_extents() -> ExtentTable {
        ExtentTable::new().expect("fresh invalidation domain")
    }

    /// #3863: the gateway moves MXCSR and the sixteen XMM registers, never a
    /// whole FXSAVE image. One guest restore per way into translated code
    /// (entry and the three helper returns), one guest save per way out (the
    /// exit and the three helper calls), and the host MXCSR saved once and
    /// reloaded on each way out.
    #[test]
    fn gateway_switches_mxcsr_and_xmm_without_full_fp_state_switches() {
        use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind};
        let (image, _) = gateway_image();
        let (mut loads, mut stores, mut ldmxcsr, mut stmxcsr) = (0, 0, 0, 0);
        let mut loaded = std::collections::BTreeSet::new();
        for insn in Decoder::with_ip(64, &image, 0, DecoderOptions::NONE) {
            match insn.mnemonic() {
                Mnemonic::Fxsave
                | Mnemonic::Fxsave64
                | Mnemonic::Fxrstor
                | Mnemonic::Fxrstor64
                | Mnemonic::Xsave
                | Mnemonic::Xsave64
                | Mnemonic::Xrstor
                | Mnemonic::Xrstor64
                | Mnemonic::Fnsave
                | Mnemonic::Frstor => panic!("full FP state switch at {:#x}", insn.ip()),
                Mnemonic::Movdqu if insn.op0_kind() == OpKind::Register => {
                    loads += 1;
                    loaded.insert(insn.op0_register());
                }
                Mnemonic::Movdqu => stores += 1,
                Mnemonic::Ldmxcsr => ldmxcsr += 1,
                Mnemonic::Stmxcsr => stmxcsr += 1,
                _ => {}
            }
        }
        assert_eq!(loaded.len(), 16);
        assert_eq!((loads, stores), (4 * 16, 4 * 16));
        // Guest MXCSR: four loads and four stores. Host MXCSR: one store at
        // entry and four loads (the exit and the three helper calls).
        assert_eq!((ldmxcsr, stmxcsr), (4 + 4, 4 + 1));
    }

    #[test]
    fn gateway_returns_with_host_df_and_fp_controls_restored() {
        // Capture DF in a native wrapper immediately after the translated exit,
        // then restore host DF/FP controls before Rust even on the broken gateway.
        use crate::cpu::JitCodeBuffer;
        let mut ctx = SoftCpuContext::new(&test_extents()).unwrap();
        let mut block_jit = JitCodeBuffer::new(4096).unwrap();
        // std; jmp [r15 + exit trampoline] exercises the gateway's host return.
        let mut code = vec![0xfd, 0x41, 0xff, 0xa7];
        code.extend_from_slice(&(CTX_EXIT_TRAMPOLINE_FN_OFF as i32).to_le_bytes());
        ctx.entry_exec_addr = block_jit.publish(&code).unwrap();
        ctx.fxsave.0[..2].copy_from_slice(&0x027fu16.to_le_bytes());
        ctx.fxsave.0[24..28].copy_from_slice(&0x5f80u32.to_le_bytes());
        let mut snapshots = [0u8; 16];
        let mut wrapper = vec![
            0x53, 0x48, 0x89, 0xf3, 0x0f, 0xae, 0x1b, 0xd9, 0x7b, 4, 0x48, 0xb8,
        ];
        wrapper.extend_from_slice(
            &gateway_trampolines()
                .unwrap()
                .enter_translated
                .to_le_bytes(),
        );
        wrapper.extend_from_slice(&[
            0xff, 0xd0, 0x9c, 0x58, 0xfc, 0x0f, 0xae, 0x5b, 8, 0xd9, 0x7b, 12, 0x0f, 0xae, 0x13,
            0xd9, 0x6b, 4, 0x5b, 0xc3,
        ]);
        let mut wrapper_jit = JitCodeBuffer::new(4096).unwrap();
        let entry = wrapper_jit.publish(&wrapper).unwrap();
        let run: unsafe extern "sysv64" fn(*mut SoftCpuContext, *mut u8) -> u64 =
            unsafe { std::mem::transmute(entry as usize) };
        let flags = unsafe { run(&mut ctx, snapshots.as_mut_ptr()) };
        assert_eq!(
            &snapshots[..6],
            &snapshots[8..14],
            "guest MXCSR/FCW reached host ABI"
        );
        assert_eq!(flags & (1 << 10), 0, "guest DF reached the host ABI");
        assert_ne!(ctx.rflags & (1 << 10), 0, "guest DF was lost");
        assert_eq!(&ctx.fxsave.0[..2], &0x027fu16.to_le_bytes());
        assert_eq!(&ctx.fxsave.0[24..28], &0x5f80u32.to_le_bytes());
    }

    #[test]
    fn crossing_conditional_write_preserves_untouched_bounce_bytes() {
        use crate::mmu::{ExtentRecord, ExtentTable, LinearPlacement, MmioHoles, OwnerGeneration};
        struct Memory(LinearPlacement, ExtentTable);
        // SAFETY: this private fixture is used only while the aligned Pages box
        // below is live. Calls are synchronous, with no concurrent backing access,
        // and the context and translations are discarded before pages is dropped.
        unsafe impl SoftMmuMemory for Memory {
            fn with_placement<R>(&self, f: impl FnOnce(&LinearPlacement) -> R) -> R {
                f(&self.0)
            }
            fn with_extents<R>(&self, f: impl FnOnce(&ExtentTable) -> R) -> R {
                f(&self.1)
            }
            fn with_extents_mut<R>(&mut self, f: impl FnOnce(&mut ExtentTable) -> R) -> R {
                f(&mut self.1)
            }
        }
        #[repr(align(4096))]
        struct Pages([u64; 3072]);
        let mut pages = Box::new(Pages([0; 3072]));
        // Four live table levels map two adjacent user pages to frames 4 and 5.
        for (slot, frame) in [(0, 1), (512, 2), (1024, 3), (1536, 4), (1537, 5)] {
            pages.0[slot] = (frame << 12) | 7;
        }
        let host_base = pages.0.as_mut_ptr().cast::<u8>();
        // SAFETY: Pages is 4096-byte aligned and owns six initialized, writable
        // pages. The box stays live and stable through all memory/context uses;
        // no Rust reference into it overlaps the synchronous walker/native writes.
        let placement = unsafe {
            LinearPlacement::new(host_base as usize, 6 * 4096, MmioHoles::empty()).unwrap()
        };
        let mut extents = test_extents();
        let generation = OwnerGeneration::FIRST;
        assert!(extents.install(ExtentRecord::new(FrameGpa::new(0), 6 * 4096, generation)));
        extents.set_root_generation(RootGpa::page_aligned(FrameGpa::new(0)).unwrap(), generation);
        let mut ctx = SoftCpuContext::new(&extents).unwrap();
        let mut memory = Memory(placement, extents);
        // SAFETY: the 16 bytes span the last eight bytes of frame 4 and the first eight of frame 5.
        unsafe {
            std::ptr::write_bytes(host_base.add(0x4ff8), 0x55, 16);
        }
        ctx.bounce_buf.fill(0xcc);
        ctx.active_mem_ptr = Some(NonNull::from(&mut memory).cast());
        ctx.active_translate_fn = Some(translate_for_mem::<Memory>);
        ctx.active_mem_op_fn = Some(mem_op_for_mem::<Memory>);
        assert_ne!(
            softcpu_mem_slow_path(&mut ctx, 0xff8, pack_slow_path_meta(0, 16, 1, false, false)),
            0
        );
        ctx.bounce_buf[0] = 0xaa;
        ctx.bounce_buf[15] = 0xaa;
        softcpu_commit_bounce(&mut ctx);
        // SAFETY: the same owned data pages remain live; all writes have finished.
        let bytes = unsafe { std::slice::from_raw_parts(host_base.add(0x4ff8), 16) };
        assert_eq!(
            bytes,
            [
                0xaa, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
                0x55, 0xaa
            ]
        );
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn published_blocks_and_gateways_are_rx_and_never_writable() {
        use crate::JitCodeBuffer;
        fn permissions(addr: u64) -> String {
            std::fs::read_to_string("/proc/self/maps")
                .unwrap()
                .lines()
                .find_map(|line| {
                    let mut fields = line.split_whitespace();
                    let (start, end) = fields.next()?.split_once('-')?;
                    let start = u64::from_str_radix(start, 16).ok()?;
                    let end = u64::from_str_radix(end, 16).ok()?;
                    let perms = fields.next()?;
                    (start <= addr && addr < end).then(|| perms.to_owned())
                })
                .unwrap()
        }
        let mut jit = JitCodeBuffer::new(4096).unwrap();
        for _ in 0..2 {
            let addr = jit.publish(&[0xc3]).unwrap();
            assert_eq!(permissions(addr), "r-xp");
        }
        let ctx = SoftCpuContext::new(&test_extents()).unwrap();
        for addr in [
            ctx.slow_path_fn,
            ctx.bounce_commit_fn,
            ctx.complex_step_fn,
            ctx.exit_trampoline_fn,
        ] {
            assert_eq!(permissions(addr), "r-xp");
        }
    }
    struct NoMemory;
    // SAFETY: no placement or host pointer is ever returned; every memory method
    // panics. Register-only execution cannot obtain a dangling translation.
    unsafe impl SoftMmuMemory for NoMemory {
        fn with_placement<R>(&self, _: impl FnOnce(&crate::mmu::LinearPlacement) -> R) -> R {
            panic!("register-only fixture touched memory")
        }
        fn with_extents<R>(&self, _: impl FnOnce(&crate::mmu::ExtentTable) -> R) -> R {
            panic!("register-only fixture touched memory")
        }
        fn with_extents_mut<R>(&mut self, _: impl FnOnce(&mut crate::mmu::ExtentTable) -> R) -> R {
            panic!("register-only fixture touched memory")
        }
    }

    fn fp_block() -> crate::block::PlannedBlock {
        let ip = 0x400000;
        let mut bytes = [0; 15];
        bytes[..4].copy_from_slice(&[0xf3, 0x0f, 0x59, 0xc1]); // mulss xmm0,xmm1
        crate::block::PlannedBlock {
            code_pages: Vec::new(),
            start: ip,
            end: ip + 4,
            insns: vec![crate::decode::classify(&bytes[..4], ip).unwrap()],
            insn_bytes: vec![bytes],
            exit: crate::block::BlockExit::Syscall {
                va: ip + 4,
                resume: ip + 6,
            },
        }
    }

    #[test]
    fn fp_leaf_allocation_is_once_across_repeated_blocks() {
        let mut cpu = crate::SoftCpu::new(&test_extents()).unwrap();
        let planned = fp_block();
        crate::cpu::JIT_ALLOCATIONS.with(|count| count.set(0));
        for _ in 0..3 {
            cpu.execute_planned_block(&planned, &mut NoMemory).unwrap();
        }
        crate::cpu::JIT_ALLOCATIONS.with(|count| assert_eq!(count.get(), 1));
    }

    fn clflush_block() -> crate::block::PlannedBlock {
        let mut planned = fp_block();
        planned.insn_bytes[0][..3].copy_from_slice(&[0x0f, 0xae, 0x38]);
        planned.insns[0] =
            crate::decode::classify(&planned.insn_bytes[0][..3], planned.start).unwrap();
        planned
    }

    #[test]
    fn clflush_host_discovery_is_once_across_contexts_and_blocks() {
        let planned = clflush_block();
        let mut ctx = SoftCpuContext::new(&test_extents()).unwrap();
        ctx.prepare_block(&planned).unwrap();
        CLFLUSH_DISCOVERIES.with(|count| count.set(0));
        for _ in 0..8 {
            let mut peer = SoftCpuContext::new(&test_extents()).unwrap();
            peer.prepare_block(&planned).unwrap();
            ctx.prepare_block(&planned).unwrap();
        }
        CLFLUSH_DISCOVERIES.with(|count| assert_eq!(count.get(), 0));
    }

    #[test]
    fn clflush_unsupported_host_refuses_preparation() {
        let mut ctx = SoftCpuContext::new(&test_extents()).unwrap();
        CLFLUSH_UNAVAILABLE.with(|missing| missing.set(true));
        let result = ctx.prepare_block(&clflush_block());
        CLFLUSH_UNAVAILABLE.with(|missing| missing.set(false));
        assert!(matches!(
            result,
            Err(crate::emit::EmitError::EncodeFailed { .. })
        ));
    }

    #[test]
    fn x87_leaf_allocation_is_once_across_repeated_blocks() {
        let mut cpu = crate::SoftCpu::new(&test_extents()).unwrap();
        let mut planned = fp_block();
        planned.insn_bytes[0][..2].copy_from_slice(&[0xd9, 0xe5]); // FXAM
        planned.insns[0] =
            crate::decode::classify(&planned.insn_bytes[0][..2], planned.start).unwrap();
        crate::cpu::JIT_ALLOCATIONS.with(|count| count.set(0));
        for scale in [1, 4, 16] {
            for _ in 0..scale {
                cpu.execute_planned_block(&planned, &mut NoMemory).unwrap();
            }
            crate::cpu::JIT_ALLOCATIONS.with(|count| assert_eq!(count.get(), 1));
        }
    }

    #[test]
    fn avx_leaf_allocation_is_once_across_repeated_blocks() {
        let mut cpu = crate::SoftCpu::with_cpuid_view(
            &test_extents(),
            Box::new(crate::GuestCpuidView::default()),
        )
        .unwrap();
        cpu.context_mut().xcr0 = 7;
        let mut planned = fp_block();
        planned.insn_bytes[0][..4].copy_from_slice(&[0xc5, 0xf5, 0xfe, 0xc2]);
        planned.insns[0] =
            crate::decode::classify(&planned.insn_bytes[0][..4], planned.start).unwrap();
        crate::cpu::JIT_ALLOCATIONS.with(|count| count.set(0));
        for scale in [1, 4, 16] {
            for _ in 0..scale {
                cpu.execute_planned_block(&planned, &mut NoMemory).unwrap();
            }
            crate::cpu::JIT_ALLOCATIONS.with(|count| assert_eq!(count.get(), 1));
        }
    }

    fn fp_host_failure(publish: bool) {
        let mut cpu = crate::SoftCpu::new(&test_extents()).unwrap();
        let planned = fp_block();
        crate::cpu::FAIL_SMALL_JIT.with(|fault| fault.set(Some(publish)));
        let result = cpu.execute_planned_block(&planned, &mut NoMemory);
        assert_eq!(
            result,
            Err(crate::EmitError::HostJit {
                va: planned.start,
                stage: if publish {
                    crate::JitStage::Publish
                } else {
                    crate::JitStage::Allocate
                },
            })
        );
        assert_eq!(cpu.context().pending_exception, None);
    }

    #[test]
    fn fp_allocation_failure_is_a_host_error() {
        fp_host_failure(false);
    }

    #[test]
    fn fp_publication_failure_is_a_host_error() {
        fp_host_failure(true);
    }
    fn gateway_host_failure(publish: bool) {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                TEST_GATEWAY.with(|slot| *slot.borrow_mut() = None);
                crate::cpu::FAIL_SMALL_JIT.with(|fault| fault.set(None));
            }
        }
        TEST_GATEWAY.with(|slot| *slot.borrow_mut() = Some(OnceLock::new()));
        let _reset = Reset;
        crate::cpu::FAIL_SMALL_JIT.with(|fault| fault.set(Some(publish)));
        let mut cpu = crate::SoftCpu::new(&test_extents()).unwrap();
        let allocations = crate::cpu::JIT_ALLOCATIONS.with(|count| count.get());
        let planned = fp_block();
        cpu.context_mut().rip = planned.start;
        let expected = Err(crate::EmitError::HostJit {
            va: planned.start,
            stage: if publish {
                crate::JitStage::Publish
            } else {
                crate::JitStage::Allocate
            },
        });
        assert_eq!(cpu.execute_planned_block(&planned, &mut NoMemory), expected);
        assert_eq!(cpu.context().pending_exception, None);
        // The cached failure must also win before public step_block fetches.
        assert_eq!(cpu.step_block(&mut NoMemory), expected);
        assert_eq!(cpu.context().pending_exception, None);
        crate::cpu::JIT_ALLOCATIONS.with(|count| assert_eq!(count.get(), allocations));
    }

    #[test]
    fn gateway_allocation_failure_is_a_host_error() {
        gateway_host_failure(false);
    }

    #[test]
    fn gateway_publication_failure_is_a_host_error() {
        gateway_host_failure(true);
    }
}
