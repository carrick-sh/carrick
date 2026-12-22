//! Soft-MMU binding and frame-keyed code-page invalidation for `carrick-softcpu-x86`.
//!
//! `carrick-softcpu-x86` consumes [`carrick_softmmu::SoftMmuMemory`], [`carrick_softmmu::SoftWalker`],
//! and [`carrick_softmmu::SoftTlb`] directly (one memory trait, one TLB, no test double in the lib).
//!
//! Host memory requires an explicit unsafe commitment, including through these re-exports.
//! These witnesses run in the softcpu CI doctest gate.
//!
//! ```compile_fail,E0133
//! use carrick_softcpu_x86::{LinearPlacement, MmioHoles};
//! let _ = LinearPlacement::new(0x1000, 4096, MmioHoles::empty());
//! ```
//!
//! ```compile_fail,E0133
//! use carrick_softcpu_x86::LinearPlacement;
//! let _ = LinearPlacement::with_x86_defaults(0x1000, 4096);
//! ```
//!
//! ```compile_fail,E0200
//! use carrick_softcpu_x86::{ExtentTable, LinearPlacement, SoftMmuMemory};
//! struct ArbitraryMemory;
//! impl SoftMmuMemory for ArbitraryMemory {
//!     fn with_placement<R>(&self, f: impl FnOnce(&LinearPlacement) -> R) -> R { unimplemented!() }
//!     fn extents(&self) -> &ExtentTable { unimplemented!() }
//!     fn extents_mut(&mut self) -> &mut ExtentTable { unimplemented!() }
//! }
//! ```

pub use carrick_softmmu::{
    Access as SoftAccessKind, Access, AuthenticatedDescriptorWords, AuthenticatedGpa, Cpl,
    CpuAccessMode, DescriptorRefusal, DomainCompletion, ExtentEditError, ExtentRecord, ExtentTable,
    FrameGpa, GuestVa, HostVa, InventoryTerminal, LinearPlacement, LiveDescriptorWords,
    LookupAdmission, MmioHoles, OwnerGeneration, PAGE_BASE_MASK_4K as SOFT_TLB_PAGE_MASK,
    PAGE_OFFSET_MASK_4K as SOFT_TLB_OFFSET_MASK, PAGE_SHIFT_4K as SOFT_TLB_PAGE_SHIFT,
    PAGE_SIZE_4K as SOFT_TLB_PAGE_SIZE, PageFaultErrorCode, PageFaultInfo, PendingRetirement,
    PlacementError, Reclaimed, ResolvedAccess, ResolvedSpan, RetiredIdentity, Retirement,
    RetirementWaitError, RootGpa, RunningSeat, SOFT_TLB_BITS, SOFT_TLB_ENTRIES,
    SOFT_TLB_INDEX_MASK, SoftAdmitError, SoftCpuException, SoftFaultClass, SoftMmuMemory,
    SoftRequester, SoftSeatError, SoftTlb, SoftTlbEntry, SoftTlbPlane, SoftTlbStats,
    SoftTranslationError, SoftVcpu, SoftVcpuSeat, SoftWalker, Stage1Gpa,
    TLB_TAG_AC_BIT as SOFT_TLB_TAG_AC_BIT, TLB_TAG_CPL3_BIT as SOFT_TLB_TAG_CPL3_BIT,
    TLB_TAG_INVALID as SOFT_TLB_INVALID_TAG, WalkOutcome,
};

/// Hardware x86 `#PF` error-code bits.
pub const PF_ERR_PRESENT: u32 = PageFaultErrorCode::PRESENT;
pub const PF_ERR_WRITE: u32 = PageFaultErrorCode::WRITE;
pub const PF_ERR_USER: u32 = PageFaultErrorCode::USER;
pub const PF_ERR_RSVD: u32 = PageFaultErrorCode::RESERVED_WRITE;
pub const PF_ERR_INSTR: u32 = PageFaultErrorCode::INSTRUCTION_FETCH;

/// Check whether `va` is a canonical 48-bit x86_64 virtual address.
#[inline]
#[must_use]
pub const fn is_canonical_va(va: u64) -> bool {
    ((va as i64) << 16 >> 16) as u64 == va
}

/// Convert `(cpl, ac)` into [`carrick_softmmu::CpuAccessMode`].
#[inline]
#[must_use]
pub const fn cpu_access_mode(cpl: u8, ac: bool) -> CpuAccessMode {
    if cpl < 3 {
        CpuAccessMode::ring0(ac)
    } else {
        CpuAccessMode::ring3_with_ac(ac)
    }
}

/// Compute the low tag bits for [`SoftTlbEntry::tag`] via [`SoftTlb`].
#[inline]
#[must_use]
pub const fn tlb_tag_mode_bits(cpl: u8, ac: bool) -> u64 {
    SoftTlb::mode_tag_bits(cpu_access_mode(cpl, ac))
}

/// Hardware `#PF` details surfaced by [`SoftWalker`] on a translation failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SoftPageFault {
    pub cr2: u64,
    pub error_code: u32,
}

impl SoftPageFault {
    #[must_use]
    pub const fn new(cr2: u64, error_code: u32) -> Self {
        Self { cr2, error_code }
    }

    #[must_use]
    pub const fn from_info(info: PageFaultInfo) -> Self {
        Self::new(info.va.raw(), info.error_code.bits())
    }
}

/// A translated memory operand can fault either in paging or at a device boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoftMemoryFault {
    /// The page walker refused the access.
    PageFault(SoftPageFault),
    /// The operand width is unsupported by the xAPIC device.
    GeneralProtection,
}

impl From<SoftPageFault> for SoftMemoryFault {
    fn from(fault: SoftPageFault) -> Self {
        Self::PageFault(fault)
    }
}

impl SoftMemoryFault {
    /// Attach the faulting instruction address without changing the fault class.
    #[must_use]
    pub const fn exception(self, rip: u64) -> crate::context::X86Exception {
        match self {
            Self::PageFault(pf) => {
                crate::context::X86Exception::page_fault(rip, pf.error_code, pf.cr2)
            }
            Self::GeneralProtection => crate::context::X86Exception::general_protection(rip, 0),
        }
    }
}

use crate::context::{HostAccess, SoftCpuContext};

/// Admit `ctx` for a host-side access through `mem`, failing closed (a
/// fault with no TLB use) when the CPU is not seated in `mem`'s inventory
/// or the inventory is terminal.
fn admit<'c, M: SoftMmuMemory>(
    ctx: &'c mut SoftCpuContext,
    mem: &M,
    va: u64,
) -> Result<HostAccess<'c>, SoftPageFault> {
    if carrick_softmmu::spike_fix(carrick_softmmu::FIX_LOCK_FREE_ADMIT) {
        if !mem.is_seat_member(&ctx.seat) {
            return Err(SoftPageFault::new(va, 0));
        }
        return ctx
            .admit_member_access()
            .map_err(|_| SoftPageFault::new(va, 0));
    }
    mem.with_extents(|extents| ctx.admit_host_access(extents))
        .map_err(|_| SoftPageFault::new(va, 0))
}

/// Resolved target of a guest virtual address translation (either host-backed RAM or the local
/// xAPIC MMIO page at `IA32_APIC_BASE[35:12]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TranslatedTarget {
    Ram(*mut u8),
    LapicMmio { offset: u16 },
}

fn is_lapic_mmio_gpa(ctx: &SoftCpuContext, gpa: u64, kind: SoftAccessKind) -> Option<u16> {
    if kind == SoftAccessKind::Execute {
        return None;
    }
    let apic_base = ctx.msrs().apic_base();
    if (apic_base & (1 << 11)) == 0 {
        return None;
    }
    let lapic_page = apic_base & 0x000f_ffff_ffff_f000;
    if (gpa & !0xfff) == lapic_page {
        Some((gpa & 0xfff) as u16)
    } else {
        None
    }
}

/// Walk `va` through `ctx.walker` and `mem`, filling `ctx.tlb` and returning the host byte pointer
/// and authenticated [`AuthenticatedGpa`] of the resolved 4 KiB frame.
///
/// # Pointer validity
/// The returned pointer is valid only while the caller keeps the same
/// `&mut M` borrow it passed here: every retirement of `mem`'s frames needs
/// `mem.extents_mut()`, which that borrow excludes. A pointer kept past the
/// borrow may name a retired frame.
pub fn translate_with_frame<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    kind: SoftAccessKind,
) -> Result<(*mut u8, AuthenticatedGpa), SoftPageFault> {
    translate_with_frame_and_shift(ctx, mem, va, kind).map(|(ptr, frame, _)| (ptr, frame))
}

pub(crate) fn translate_with_frame_and_shift<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    kind: SoftAccessKind,
) -> Result<(*mut u8, AuthenticatedGpa, u8), SoftPageFault> {
    let mut access = admit(ctx, mem, va)?;
    let mode = access.access_mode();
    walk_with_frame_mode(&mut access, mem, va, kind, mode)
}

const fn leaf_shift_from_bytes(leaf_size_bytes: u64) -> u8 {
    if leaf_size_bytes >= (1 << 30) {
        30
    } else if leaf_size_bytes >= (1 << 21) {
        21
    } else {
        12
    }
}

fn walk_with_frame_mode<M: SoftMmuMemory>(
    access: &mut HostAccess<'_>,
    mem: &mut M,
    va: u64,
    kind: SoftAccessKind,
    mode: CpuAccessMode,
) -> Result<(*mut u8, AuthenticatedGpa, u8), SoftPageFault> {
    let ctx = access.context_mut();
    let root = ctx.root_gpa().ok_or(SoftPageFault::new(va, 0))?;
    match ctx
        .walker
        .walk_and_fill(mem, &mut ctx.tlb, root, GuestVa::new(va), kind, mode)
    {
        Ok(WalkOutcome::Ram(resolved)) => Ok((
            resolved.host_addr as *mut u8,
            resolved.frame_gpa,
            leaf_shift_from_bytes(resolved.leaf.size),
        )),
        Err(SoftTranslationError::CpuException(SoftCpuException::PageFault(info))) => {
            Err(SoftPageFault::from_info(info))
        }
        Ok(WalkOutcome::Mmio { .. }) | Err(_) => {
            let mut bits = if mode.cpl == Cpl::Ring3 {
                PF_ERR_USER
            } else {
                0
            };
            if kind == SoftAccessKind::Write {
                bits |= PF_ERR_WRITE;
            } else if kind == SoftAccessKind::Execute {
                bits |= PF_ERR_INSTR;
            }
            Err(SoftPageFault::new(va, bits))
        }
    }
}

fn walk_target_mode<M: SoftMmuMemory>(
    access: &mut HostAccess<'_>,
    mem: &mut M,
    va: u64,
    kind: SoftAccessKind,
    mode: CpuAccessMode,
) -> Result<(TranslatedTarget, Option<carrick_softmmu::AuthenticatedGpa>), SoftPageFault> {
    let ctx = access.context_mut();
    let root = ctx.root_gpa().ok_or(SoftPageFault::new(va, 0))?;
    match ctx
        .walker
        .walk_and_fill_deferred(mem, &mut ctx.tlb, root, GuestVa::new(va), kind, mode)
    {
        Ok(WalkOutcome::Ram(resolved)) => {
            let code_frame = (kind == SoftAccessKind::Write
                && mem.is_code_page(resolved.frame_gpa))
            .then_some(resolved.frame_gpa);
            Ok((
                TranslatedTarget::Ram(resolved.host_addr as *mut u8),
                code_frame,
            ))
        }
        Ok(WalkOutcome::Mmio { gpa, .. }) => {
            if let Some(offset) = is_lapic_mmio_gpa(ctx, gpa, kind) {
                return Ok((TranslatedTarget::LapicMmio { offset }, None));
            }
            let mut bits = if mode.cpl == Cpl::Ring3 {
                PF_ERR_USER
            } else {
                0
            };
            if kind == SoftAccessKind::Write {
                bits |= PF_ERR_WRITE;
            } else if kind == SoftAccessKind::Execute {
                bits |= PF_ERR_INSTR;
            }
            Err(SoftPageFault::new(va, bits))
        }
        Err(SoftTranslationError::UnauthenticatedExtent { leaf, .. }) => {
            if let Some(offset) = is_lapic_mmio_gpa(ctx, leaf.output.raw(), kind) {
                return Ok((TranslatedTarget::LapicMmio { offset }, None));
            }
            let mut bits = if mode.cpl == Cpl::Ring3 {
                PF_ERR_USER
            } else {
                0
            };
            if kind == SoftAccessKind::Write {
                bits |= PF_ERR_WRITE;
            } else if kind == SoftAccessKind::Execute {
                bits |= PF_ERR_INSTR;
            }
            Err(SoftPageFault::new(va, bits))
        }
        Err(SoftTranslationError::CpuException(SoftCpuException::PageFault(info))) => {
            Err(SoftPageFault::from_info(info))
        }
        Err(_) => {
            let mut bits = if mode.cpl == Cpl::Ring3 {
                PF_ERR_USER
            } else {
                0
            };
            if kind == SoftAccessKind::Write {
                bits |= PF_ERR_WRITE;
            } else if kind == SoftAccessKind::Execute {
                bits |= PF_ERR_INSTR;
            }
            Err(SoftPageFault::new(va, bits))
        }
    }
}

/// Translate `va` using `ctx.tlb` as a front cache, falling back to `ctx.walker` on a miss.
///
/// A parked CPU is admitted for the lookup, so a retirement that completed
/// while it was parked is served before its TLB is probed. The pointer rule
/// of [`translate_with_frame`] applies.
pub fn translate_va<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    kind: SoftAccessKind,
) -> Result<*mut u8, SoftPageFault> {
    let mut access = admit(ctx, mem, va)?;
    let mode = access.access_mode();
    probe_or_walk_mode(&mut access, mem, va, kind, mode)
}

pub(crate) fn translate_target_va<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    kind: SoftAccessKind,
) -> Result<TranslatedTarget, SoftPageFault> {
    translate_target_va_with_code_frame(ctx, mem, va, kind).map(|(target, _)| target)
}

pub(crate) fn translate_target_va_with_code_frame<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    kind: SoftAccessKind,
) -> Result<(TranslatedTarget, Option<carrick_softmmu::AuthenticatedGpa>), SoftPageFault> {
    let mut access = admit(ctx, mem, va)?;
    let mode = access.access_mode();
    probe_or_walk_target_mode_with_code_frame(&mut access, mem, va, kind, mode)
}

fn probe_or_walk_mode<M: SoftMmuMemory>(
    access: &mut HostAccess<'_>,
    mem: &mut M,
    va: u64,
    kind: SoftAccessKind,
    mode: CpuAccessMode,
) -> Result<*mut u8, SoftPageFault> {
    if let Some(host_addr) = access
        .context_mut()
        .tlb
        .probe(GuestVa::new(va), 1, kind, mode)
    {
        return Ok(host_addr as *mut u8);
    }
    walk_with_frame_mode(access, mem, va, kind, mode).map(|(ptr, _, _)| ptr)
}

fn probe_or_walk_target_mode<M: SoftMmuMemory>(
    access: &mut HostAccess<'_>,
    mem: &mut M,
    va: u64,
    kind: SoftAccessKind,
    mode: CpuAccessMode,
) -> Result<TranslatedTarget, SoftPageFault> {
    probe_or_walk_target_mode_with_code_frame(access, mem, va, kind, mode).map(|(target, _)| target)
}

fn probe_or_walk_target_mode_with_code_frame<M: SoftMmuMemory>(
    access: &mut HostAccess<'_>,
    mem: &mut M,
    va: u64,
    kind: SoftAccessKind,
    mode: CpuAccessMode,
) -> Result<(TranslatedTarget, Option<carrick_softmmu::AuthenticatedGpa>), SoftPageFault> {
    if let Some(host_addr) = access
        .context_mut()
        .tlb
        .probe(GuestVa::new(va), 1, kind, mode)
    {
        return Ok((TranslatedTarget::Ram(host_addr as *mut u8), None));
    }
    walk_target_mode(access, mem, va, kind, mode)
}

/// Read `dst.len()` bytes starting at guest `va`, pre-validating all spanned pages.
pub fn read_guest_bytes<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    dst: &mut [u8],
    kind: SoftAccessKind,
) -> Result<(), SoftMemoryFault> {
    let mode = ctx.access_mode();
    walk_span_mode(
        ctx,
        mem,
        va,
        dst.len(),
        kind,
        mode,
        |ctx, off, target, chunk| {
            match target {
                TranslatedTarget::Ram(ptr) => {
                    // SAFETY: `ptr` has at least `chunk` valid bytes within its 4 KiB page.
                    unsafe { std::ptr::copy_nonoverlapping(ptr, dst[off..].as_mut_ptr(), chunk) };
                }
                TranslatedTarget::LapicMmio { offset } => {
                    let bytes = ctx.lapic_mmio_read(offset, chunk);
                    dst[off..off + chunk].copy_from_slice(&bytes[..chunk]);
                }
            }
        },
    )
}

/// Write `src` to guest `va`, pre-validating all spanned pages before writing any byte.
pub fn write_guest_bytes<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    src: &[u8],
) -> Result<(), SoftMemoryFault> {
    let mode = ctx.access_mode();
    let w = SoftAccessKind::Write;
    walk_span_mode(
        ctx,
        mem,
        va,
        src.len(),
        w,
        mode,
        |ctx, off, target, chunk| {
            match target {
                TranslatedTarget::Ram(ptr) => {
                    // SAFETY: `ptr` has at least `chunk` writable bytes within its 4 KiB page.
                    unsafe { std::ptr::copy_nonoverlapping(src[off..].as_ptr(), ptr, chunk) };
                }
                TranslatedTarget::LapicMmio { offset } => {
                    ctx.lapic_mmio_write(offset, &src[off..off + chunk]);
                }
            }
        },
    )
}

/// Read `dst.len()` bytes using implicit supervisor system-table access rights
/// (Intel SDM Vol. 3A §4.6.1: `Cpl::Ring0` with `AC` ignored for GDT/LDT/IDT/TSS).
pub fn read_system_bytes<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    dst: &mut [u8],
) -> Result<(), SoftMemoryFault> {
    let mode = ctx.system_access_mode();
    walk_span_mode(
        ctx,
        mem,
        va,
        dst.len(),
        SoftAccessKind::Read,
        mode,
        |ctx, off, target, chunk| match target {
            TranslatedTarget::Ram(ptr) => {
                // SAFETY: `ptr` has at least `chunk` valid bytes within its 4 KiB page.
                unsafe { std::ptr::copy_nonoverlapping(ptr, dst[off..].as_mut_ptr(), chunk) };
            }
            TranslatedTarget::LapicMmio { offset } => {
                let bytes = ctx.lapic_mmio_read(offset, chunk);
                dst[off..off + chunk].copy_from_slice(&bytes[..chunk]);
            }
        },
    )
}

/// Write `src` using implicit supervisor system-table access rights (`Cpl::Ring0`, `AC=false`).
pub fn write_system_bytes<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    src: &[u8],
) -> Result<(), SoftMemoryFault> {
    let mode = ctx.system_access_mode();
    walk_span_mode(
        ctx,
        mem,
        va,
        src.len(),
        SoftAccessKind::Write,
        mode,
        |ctx, off, target, chunk| match target {
            TranslatedTarget::Ram(ptr) => {
                // SAFETY: `ptr` has at least `chunk` writable bytes within its 4 KiB page.
                unsafe { std::ptr::copy_nonoverlapping(src[off..].as_ptr(), ptr, chunk) };
            }
            TranslatedTarget::LapicMmio { offset } => {
                ctx.lapic_mmio_write(offset, &src[off..off + chunk]);
            }
        },
    )
}

/// Pre-validate an implicit supervisor system-table write of `len` bytes without modifying memory.
pub(crate) fn check_system_write<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    len: usize,
) -> Result<(), SoftMemoryFault> {
    let mode = ctx.system_access_mode();
    walk_span_mode(
        ctx,
        mem,
        va,
        len,
        SoftAccessKind::Write,
        mode,
        |_, _, _, _| {},
    )
}

/// Write an IA-32e IDT exception/interrupt stack frame at `va` using `target_cpl`'s paging rights
/// (SDM Vol. 3A §4.6.1 / §6.14.2: supervisor implicit stack access for `target_cpl < 3`,
/// user-mode stack access for `target_cpl == 3`).
pub(crate) fn write_idt_stack_frame<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    target_cpl: u8,
    src: &[u8],
) -> Result<(), SoftMemoryFault> {
    let mode = ctx.stack_push_access_mode(target_cpl);
    walk_span_mode(
        ctx,
        mem,
        va,
        src.len(),
        SoftAccessKind::Write,
        mode,
        |ctx, off, target, chunk| match target {
            TranslatedTarget::Ram(ptr) => {
                // SAFETY: `ptr` has at least `chunk` writable bytes within its 4 KiB page.
                unsafe { std::ptr::copy_nonoverlapping(src[off..].as_ptr(), ptr, chunk) };
            }
            TranslatedTarget::LapicMmio { offset } => {
                ctx.lapic_mmio_write(offset, &src[off..off + chunk]);
            }
        },
    )
}

/// Validate then copy a span. One admission covers both passes and every
/// copy, so no pointer outlives the CPU's admission.
fn walk_span_mode<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    len: usize,
    kind: SoftAccessKind,
    mode: CpuAccessMode,
    mut commit: impl FnMut(&mut SoftCpuContext, usize, TranslatedTarget, usize),
) -> Result<(), SoftMemoryFault> {
    if len == 0 {
        return Ok(());
    }
    let mut access = admit(ctx, mem, va)?;
    for pass in [false, true] {
        let (mut cur, mut off) = (va, 0usize);
        while off < len {
            let chunk =
                (len - off).min((SOFT_TLB_PAGE_SIZE - (cur & SOFT_TLB_OFFSET_MASK)) as usize);
            let code_frame = if pass
                && kind == SoftAccessKind::Write
                && access
                    .context_mut()
                    .tlb
                    .probe(GuestVa::new(cur), 1, SoftAccessKind::Write, mode)
                    .is_none()
            {
                walk_with_frame_mode(&mut access, mem, cur, kind, mode)
                    .ok()
                    .map(|(_, frame, _)| frame)
            } else {
                None
            };
            let target = probe_or_walk_target_mode(&mut access, mem, cur, kind, mode)?;
            // Validate the complete operand before any copy or device side effect.
            // A page boundary must not split an unsupported wide operand into valid chunks.
            if matches!(target, TranslatedTarget::LapicMmio { .. }) && len > 8 {
                return Err(SoftMemoryFault::GeneralProtection);
            }
            if pass {
                let begun = code_frame.filter(|frame| {
                    carrick_softmmu::spike_fix(carrick_softmmu::FIX_CODE_WRITE)
                        && matches!(target, TranslatedTarget::Ram(_))
                        && mem.with_extents_mut(|extents| extents.begin_code_write(*frame))
                });
                commit(access.context_mut(), off, target, chunk);
                if let Some(frame) = begun {
                    std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
                    mem.with_extents_mut(|extents| extents.end_code_write(frame));
                } else if let Some(frame) = code_frame
                    && matches!(target, TranslatedTarget::Ram(_))
                    && mem.is_code_page(frame)
                {
                    std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
                    let _ =
                        mem.with_extents_mut(|extents| extents.on_code_page_write(frame, &mut []));
                }
            }
            cur = cur.wrapping_add(chunk as u64);
            off += chunk;
        }
    }
    Ok(())
}

/// Check a guest data operand's alignment without extra walks on the aligned
/// path. If #AC is pending, authenticate every page first: #PF has priority.
/// Callers validate canonicality and select the architectural alignment.
pub(crate) fn check_guest_alignment<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    len: usize,
    alignment: usize,
    kind: SoftAccessKind,
    rip: u64,
) -> Result<(), crate::context::X86Exception> {
    let Err(exc) = ctx.check_alignment(va, alignment, rip) else {
        return Ok(());
    };
    let mut offset = 0;
    while offset < len {
        let current = va.wrapping_add(offset as u64);
        translate_target_va(ctx, mem, current, kind)
            .map_err(|pf| crate::context::X86Exception::page_fault(rip, pf.error_code, pf.cr2))?;
        offset +=
            (len - offset).min((SOFT_TLB_PAGE_SIZE - (current & SOFT_TLB_OFFSET_MASK)) as usize);
    }
    Err(exc)
}

/// Validate a translation dependency without walking a warm executable TLB entry.
/// A miss must authenticate the physical frame again after remap or shootdown.
/// Re-authenticate execute permission and physical frame identity for `page`
/// when `ctx` is already admitted in `mem`'s domain (inside `step_block_in_run`).
/// Hits the local `SoftTlb` without touching `mem.with_extents`.
#[inline]
pub(crate) fn code_page_tlb_matches_running<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    page: &crate::block::CodePage,
) -> bool {
    let mode = ctx.access_mode();
    if let Some(host) = ctx.tlb.probe(page.va, 1, SoftAccessKind::Execute, mode) {
        return host == page.host_page.raw();
    }
    let Ok(mut access) = admit(ctx, mem, page.va.raw()) else {
        return false;
    };
    walk_with_frame_mode(
        &mut access,
        mem,
        page.va.raw(),
        SoftAccessKind::Execute,
        mode,
    )
    .is_ok_and(|(ptr, frame, _)| frame == page.frame && ptr as usize == page.host_page.raw())
}
