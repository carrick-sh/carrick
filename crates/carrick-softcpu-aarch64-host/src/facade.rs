//! Soft AArch64 VMM + vCPU facade (`Aarch64Vmm` + `Aarch64Vcpu`) over
//! [`carrick_softcpu_aarch64`] and [`carrick_softmmu::ExtentTable`].
//!
//! `SoftAarch64Engine<X>` is a type alias to
//! `carrick_aarch64::Aarch64EngineCore<SoftAarch64Vmm<X>>`, reusing the one
//! shared AArch64 trap/stage-1/guest-memory engine (`ONE LANE`) with stage-2
//! GPA translation, execute-permission enforcement, extent-backed code-page
//! generation tracking, and `HVC #2` `Aarch64SyscallMailbox` transport.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Instant;

use crate::host_shared_abi::{HostSharedAbiTable, HostSharedAccess, to_atomic_width};
use carrick_aarch64::esr::decode_el0_sys64_read;
use carrick_aarch64::mailbox::{
    AARCH64_SYSCALL_MAILBOX_SIZE, Aarch64SyscallMailbox, HvcImmediateKind, MailboxSlot,
    classify_hvc_immediate,
};
use carrick_aarch64::staged_cpu::{RootBootFields, StagedCpu};
use carrick_aarch64::user_transfer::{TransferPreparation, TransferTarget};
use carrick_aarch64::{
    Aarch64EngineCore, Aarch64Exit, Aarch64Vcpu, Aarch64VcpuSnapshot, Aarch64Vmm, ForkRamStrategy,
};
use carrick_core::mm::own::{
    BackendResult, CarrierCore, CarrierId, CoreVenue, GpaExtent, Holding, MappingSpec, Retire,
};
use carrick_el1_abi::{
    EL1_DYNAMIC_METADATA_BASE, EL1_DYNAMIC_METADATA_SIZE, EL1_IPC_BASE, EL1_IPC_POOL_BASE,
    EL1_REGION_BASE, EL1_REGION_SIZE, EL1_STACK_GUARD_TABLES_BASE, EL1_STACK_GUARD_TABLES_OFFSET,
    EL1_STACK_GUARD_TABLES_SIZE, IpcWindowBacking, MetadataExtent, MetadataExtentResolver,
    MetadataResolutionError, PinnedMetadataExtent, is_el1_stack_guard,
};
use carrick_guest_arch::host_shared_abi::HostSharedAtomicWidth;
use carrick_guest_arch::{FrameGpa, Mpidr};
use carrick_guest_mem::protections::MemoryProtections;
use carrick_guest_mem::{
    Gpa, HostVa, LegacyProtectionRead, MemoryError, SharedFutexLocation, UserMemoryAuthority,
    zero_range_chunked,
};
use carrick_hal::retained_metadata::{
    RetainedMetadataBacking, RetainedMetadataExtent, RetainedMetadataMapper,
};
use carrick_hal::{
    FrameEventCapacity, FrameId, FrameInventoryCommit, FrameInventoryEvent,
    FrameInventoryReservation, FrameLength, GenericVcpuRegistry, GuestEntryRegs, GuestVmBackend,
    HostAliasBacking, HostAliasSharing, MappingGeneration, MappingId, MemPerms, OsError, Reg,
    SysReg, TrapError, VcpuKick, VcpuRegistry,
};
use carrick_kernel::dispatch::mem::el1_reservations::CarrierReservationAccess;
use carrick_kernel::kernel::{Kernel, MmId};
use carrick_mem::memory::{
    AddressSpace, CarrierMaintenanceRoot, LINUX_CARRIER_MAINT_ROOT_BASE, LINUX_EL1_IMAGE_SIZE,
    LINUX_EL1_KERNEL_BASE, LINUX_EL1_KERNEL_SIZE, LINUX_FD_CEILING_CONTROL_BASE,
    LINUX_FD_CEILING_CONTROL_SIZE, LINUX_SYSCALL_MAILBOX_BASE, el1_stack_guard_tables,
    stage1_carrier_maintenance_page_tables,
};
use carrick_mmu_core::aarch64::PageTableError;
use carrick_softcpu_aarch64::dispatch::{
    AARCH64_RESIDENCY, Controls, DispatchCache, ExecuteBlock, HandoffRule, InlineSessionStep,
    RunControl, RunWork, SessionRun, SpawnExecutor, Stop, Tenure,
};
use carrick_softcpu_aarch64::exception::Syndrome;
use carrick_softcpu_aarch64::handler::{
    AtomicOrdering, AtomicWidth, CodeGeneration, Event, ExclusiveGranuleTable, ExclusiveMonitor,
    ExclusiveShape, ExclusiveToken, ExclusiveValue, GuestMemory as SoftGuestMemory,
    InlineRunMemory, MemoryFault, apply_atomic_rmw,
};
use carrick_softcpu_aarch64::state::{
    CounterSource, CpuState, ProgramCounter, Pstate, RegisterValue, SavedPstate, Sctlr,
    StackPointer, SystemValue, VirtualAddress,
};
use carrick_softcpu_aarch64::translate::BlockLimits;
use carrick_softcpu_aarch64::{AtomicRmwOp, Gpr, Hint, OperandRegister};
use carrick_softmmu::arbiter::{HandoffSeat, SeatArbiter};
use carrick_softmmu::block_cache::{CodeFootprint, ResidencyBudget, ResidencyCensus};
use carrick_softmmu::{ExtentRecord, ExtentTable, OwnerGeneration, PAGE_SIZE_4K};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use crate::HostBlockRunner;

/// Architectural guest page granule (4 KiB) decoupled from host mmap backing.
pub const GUEST_PAGE_BYTES: u64 = PAGE_SIZE_4K;
const PAGE_BYTES_USIZE: usize = GUEST_PAGE_BYTES as usize;
const OWNER: OwnerGeneration = OwnerGeneration::FIRST;

/// Stage-2 GPA cursor for dynamic `MapHostAlias` installations (`< 1 TiB` 40-bit IPA).
pub const SOFT_ALIAS_GPA_BASE: u64 = 0x30_0000_0000;
pub const SOFT_ALIAS_GPA_LIMIT: u64 = 0xFF_0000_0000;

/// Soft AArch64 currently has one root execution seat.
pub struct SoftArmCarrier;
impl carrick_hal::carrier::CarrierBackend for SoftArmCarrier {
    type Image = carrick_hal::carrier::El1Image;
    const PROFILE: carrick_hal::carrier::CarrierProfile =
        <SoftAarch64Vmm<HostBlockRunner> as Aarch64Vmm>::PROFILE;
    fn per_vm_vcpu_max(&self) -> core::num::NonZeroU32 {
        core::num::NonZeroU32::MIN
    }
}

/// Prefix attached by soft A64 when EL1 crosses `hvc #3` with `PANIC_SENTINEL`.
pub const SOFT_A64_EL1_FATAL_PREFIX: &str = "soft A64 EL1 fatal: ";

/// Default soft-CPU block slice per `run_controlled` poll; production runs
/// keep an unbounded [`carrick_softmmu::SoftBlockBudget::Unbounded`] ceiling
/// (matching soft-x86) while still polling SGIs, virtual timers, kicks, and
/// handoffs every quantum.
const DEFAULT_BLOCK_QUANTUM: u64 = 250_000;
/// The virtual counter ticks at 1 GHz (1 tick = 1 ns) aligned to the host's
/// uptime monotonic clock (`carrick_host::clock::host_clock_uptime_ns`), so
/// counter values share the exact epoch of host `CLOCK_MONOTONIC` (matching
/// HVF and KVM ARM64).
const DEFAULT_CNTFRQ_HZ: u64 = 1_000_000_000;

/// Build the immutable carrier-wide `CarrierCapabilities` published by the
/// soft AArch64 carrier before any EL1 boot instruction runs.
pub fn soft_carrier_capabilities()
-> Result<carrick_guest_arch::carrier_capabilities::CarrierCapabilities, TrapError> {
    let slot = soft_stamped_slot()?;
    slot.read()
        .ok_or_else(|| TrapError::Hypervisor("soft carrier stamp missing".into()))
}

fn soft_stamped_slot() -> Result<carrick_hal::carrier::RawCarrierCapabilitiesSlot, TrapError> {
    let frequency = core::num::NonZeroU64::new(DEFAULT_CNTFRQ_HZ).ok_or_else(|| {
        TrapError::Hypervisor("soft carrier counter frequency absent or zero".into())
    })?;
    let topology = carrick_hal::carrier::carrier_topology(&SoftArmCarrier);
    let slot = carrick_hal::carrier::RawCarrierCapabilitiesSlot::new();
    let branded =
        unsafe { carrick_hal::carrier::CarrierCapabilitiesSlot::<SoftArmCarrier>::from_raw(&slot) };
    carrick_hal::carrier::stamp_carrier_capabilities::<SoftArmCarrier>(
        &topology,
        &branded,
        carrick_guest_arch::CounterFrequency::new(frequency),
    )
    .map_err(|error| TrapError::Hypervisor(format!("soft capability stamp: {error:?}")))?;
    Ok(slot)
}

/// Stamp the soft carrier's `CarrierCapabilities` and matching `CNTFRQ_EL0`
/// into a bare-image boot harness before EL1 boot code runs, using the same
/// production capabilities and `ZoneTables` wire encoding as
/// [`SoftAarch64Vmm::bring_up_with_executor`].
pub fn stamp_soft_boot_carrier_capabilities(
    cpu: &mut CpuState,
    write_gpa: impl FnOnce(u64, &[u8]) -> Result<(), TrapError>,
) -> Result<carrick_guest_arch::carrier_capabilities::CarrierCapabilities, TrapError> {
    let slot = soft_stamped_slot()?;
    let capabilities = slot
        .read()
        .ok_or_else(|| TrapError::Hypervisor("soft carrier stamp missing".into()))?;
    cpu.named.cntfrq = SystemValue(capabilities.counter_frequency().raw().get());
    let slot_gpa = carrick_el1_abi::EL1_ZONE_BASE
        + carrick_el1_abi::ZoneTables::carrier_capabilities_offset() as u64;
    let slot_bytes = slot
        .encoded()
        .ok_or_else(|| TrapError::Hypervisor("soft carrier encoded stamp missing".into()))?;
    write_gpa(slot_gpa, &slot_bytes)?;
    Ok(capabilities)
}
const _: () = assert!(
    carrick_softcpu_aarch64::gic::VIRTUAL_TIMER_INTID == carrick_el1_abi::GIC_VTIMER_INTID,
    "the soft CPU's timer PPI is the one Carrick's EL1 acknowledges"
);

/// The soft carrier's physical count: nanoseconds of host uptime from the
/// shared [`carrick_host::clock::host_clock_uptime_ns`] clock.
///
/// EPOCH INVARIANT: the shared host dispatcher (`clock_gettime(CLOCK_MONOTONIC)`)
/// and ring-served `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, ...)` compare
/// guest `CNTVCT_EL0 / CNTFRQ_EL0` directly against host monotonic uptime
/// (matching HVF `cow_engine.rs` and KVM ARM64 `kvm.rs`). Zeroing `CNTVCT_EL0`
/// at VM boot shifted every ring-served absolute monotonic deadline by
/// +host_uptime (~hours on hosted runners), hanging CPython `time.sleep` (#4151).
fn soft_physical_count() -> u64 {
    carrick_host::clock::host_clock_uptime_ns()
}

/// Read-only handle to a soft A64 carrier's virtual counter (`CNTVCT_EL0`),
/// safe to share with the runtime's `DeadlineDriver` independent of vCPU
/// execution leases.
#[derive(Clone, Copy, Debug)]
pub struct SoftVirtualClock {
    boot_count: u64,
}

impl SoftVirtualClock {
    /// Current virtual counter tick (`soft_physical_count - boot_count`).
    #[must_use]
    pub fn now(&self) -> carrick_guest_arch::CounterTick {
        carrick_guest_arch::CounterTick::new(soft_physical_count().saturating_sub(self.boot_count))
    }

    /// The host instant the virtual counter reaches `count`.
    fn counter_instant(&self, count: u64) -> Option<Instant> {
        let remaining = self.until_virtual_count(count)?;
        Instant::now().checked_add(remaining)
    }

    /// How long until this carrier's virtual counter reaches `count` (zero
    /// once it has); `None` when `count` is outside the counter's range.
    #[must_use]
    pub fn until_virtual_count(&self, count: u64) -> Option<Duration> {
        let target = count.checked_add(self.boot_count)?;
        Some(Duration::from_nanos(
            target.saturating_sub(soft_physical_count()),
        ))
    }
}

#[cfg(target_os = "linux")]
const MAP_NORESERVE_OPT: libc::c_int = libc::MAP_NORESERVE;
#[cfg(not(target_os = "linux"))]
const MAP_NORESERVE_OPT: libc::c_int = 0;

/// Separation between 4 KiB logical guest pages and the host kernel's mmap page size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappingGeometry {
    pub guest_page_bytes: u64,
    pub host_backing_granule: u64,
}

impl MappingGeometry {
    #[must_use]
    pub fn probe() -> Self {
        // SAFETY: `sysconf(_SC_PAGESIZE)` is thread-safe and reads process configuration.
        let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let host = u64::try_from(raw)
            .ok()
            .filter(|v| *v >= GUEST_PAGE_BYTES && v.is_power_of_two())
            .unwrap_or(GUEST_PAGE_BYTES);
        Self {
            guest_page_bytes: GUEST_PAGE_BYTES,
            host_backing_granule: host,
        }
    }

    #[must_use]
    pub const fn align_up_guest(&self, len: u64) -> Option<u64> {
        let mask = self.guest_page_bytes - 1;
        match len.checked_add(mask) {
            Some(v) => Some(v & !mask),
            None => None,
        }
    }

    #[must_use]
    pub const fn align_up_host(&self, len: u64) -> Option<u64> {
        let mask = self.host_backing_granule - 1;
        match len.checked_add(mask) {
            Some(v) => Some(v & !mask),
            None => None,
        }
    }
}

impl Default for MappingGeometry {
    fn default() -> Self {
        Self::probe()
    }
}

/// Access class that triggered a stage-2 GPA refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage2AbortAccess {
    Read,
    Write,
    Fetch,
}

/// Why a stage-2 GPA access was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage2AbortReason {
    Unmapped,
    PermissionDenied,
    /// Guest access overlapped a registered host-shared ABI atomic word at a
    /// different width, misaligned offset, or spanning beyond that single word.
    HostSharedWidthMismatch {
        access_bytes: usize,
        field_gpa: u64,
        field_width: HostSharedAtomicWidth,
    },
}

/// Typed stage-2 GPA abort diagnostic recorded on refused guest physical access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stage2Abort {
    pub gpa: u64,
    pub access: Stage2AbortAccess,
    pub reason: Stage2AbortReason,
}

struct OwnedMmapAlloc {
    base: NonNull<u8>,
    mapped_len: usize,
}

impl Drop for OwnedMmapAlloc {
    fn drop(&mut self) {
        if self.mapped_len > 0 {
            // SAFETY: `base` and `mapped_len` came from a successful `libc::mmap`
            // (or a host-page-aligned sub-range thereof) owned exclusively by this alloc.
            let rc = unsafe { libc::munmap(self.base.as_ptr().cast(), self.mapped_len) };
            if rc != 0 {
                soft_carrier_broken(format_args!(
                    "soft stage-2 host munmap({:#x}, {:#x}) failed: {}",
                    self.base.as_ptr() as usize,
                    self.mapped_len,
                    OsError::last("soft stage-2 munmap")
                ));
            }
        }
    }
}

// SAFETY: `OwnedMmapAlloc` owns an isolated host `mmap` region accessed only
// through `ExclusiveStage2`'s Acquire/Release borrow guard.
unsafe impl Send for OwnedMmapAlloc {}
unsafe impl Sync for OwnedMmapAlloc {}

/// A fresh demand-paged anonymous host mapping of `mapped_len` bytes, read
/// and write, shared or private, owned by the returned allocation.
fn anonymous_host_mmap(mapped_len: usize, shared: bool) -> Result<OwnedMmapAlloc, TrapError> {
    let map_flags = if shared {
        libc::MAP_SHARED | libc::MAP_ANON | MAP_NORESERVE_OPT
    } else {
        libc::MAP_PRIVATE | libc::MAP_ANON | MAP_NORESERVE_OPT
    };
    // SAFETY: anonymous `mmap` with `addr = null` creates a fresh host mapping.
    let raw = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            mapped_len,
            libc::PROT_READ | libc::PROT_WRITE,
            map_flags,
            -1,
            0,
        )
    };
    if raw == libc::MAP_FAILED {
        return Err(OsError::last("soft stage-2 anonymous mmap").into());
    }
    let base = NonNull::new(raw.cast::<u8>())
        .ok_or_else(|| TrapError::Hypervisor("mmap returned null".to_owned()))?;
    Ok(OwnedMmapAlloc { base, mapped_len })
}

/// One host-page-aligned segment backing a stage-2 window: either exclusively
/// owned, or a single straddling host page shared with an adjacent survivor on
/// hosts where `host_backing_granule > GUEST_PAGE_BYTES`.
enum HostSegment {
    Owned(OwnedMmapAlloc),
    Shared(Arc<OwnedMmapAlloc>),
}

impl HostSegment {
    fn base(&self) -> NonNull<u8> {
        match self {
            Self::Owned(alloc) => alloc.base,
            Self::Shared(alloc) => alloc.base,
        }
    }

    fn mapped_len(&self) -> usize {
        match self {
            Self::Owned(alloc) => alloc.mapped_len,
            Self::Shared(alloc) => alloc.mapped_len,
        }
    }
}

struct BackingSlice {
    host_ptr: NonNull<u8>,
    backing: WindowBacking,
}

struct SplitBacking {
    left: Option<BackingSlice>,
    right: Option<BackingSlice>,
}

enum WindowBacking {
    /// Contiguous host-page-aligned `mmap` segments covering this window.
    /// Normally one `Owned` segment; on hosts with `host_backing_granule > GUEST_PAGE_BYTES`,
    /// a sub-host-page boundary places only the single straddling host page in a
    /// `Shared` segment so interior whole host pages remain `Owned` and are
    /// immediately unmapped when retired.
    Mmap {
        segments: Vec<HostSegment>,
        /// Byte offset of this window's guest start within `segments[0]`.
        host_offset: usize,
    },
    External,
}

fn checked_host_munmap(base: NonNull<u8>, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: caller transfers exclusive ownership of `[base, base + len)`,
    // which is a host-page-aligned sub-range of a live `libc::mmap`.
    let rc = unsafe { libc::munmap(base.as_ptr().cast(), len) };
    if rc != 0 {
        soft_carrier_broken(format_args!(
            "soft stage-2 partial munmap({:#x}, {:#x}) failed: {}",
            base.as_ptr() as usize,
            len,
            OsError::last("soft stage-2 partial munmap")
        ));
    }
}

impl WindowBacking {
    fn from_owned_mmap(alloc: OwnedMmapAlloc) -> Self {
        Self::Mmap {
            segments: vec![HostSegment::Owned(alloc)],
            host_offset: 0,
        }
    }

    #[cfg(test)]
    fn host_mmap_bytes(&self) -> usize {
        match self {
            Self::Mmap { segments, .. } => segments.iter().map(HostSegment::mapped_len).sum(),
            Self::External => 0,
        }
    }

    /// Split or trim this backing by removing guest byte slice `[cut_start, cut_end)`
    /// out of `[0, guest_len)`, immediately `munmap`ping any whole host pages that
    /// no surviving slice needs. An empty cut (`cut_start == cut_end`, strictly
    /// inside) drops nothing: both sides survive with every byte in place, and a
    /// host page the cut point straddles is `Shared` between them
    /// (`split_at`, #4128).
    fn split_and_drop(
        self,
        host_ptr: NonNull<u8>,
        guest_len: usize,
        cut_start: usize,
        cut_end: usize,
        host_granule: usize,
    ) -> SplitBacking {
        debug_assert!(cut_start <= cut_end && cut_end <= guest_len);
        debug_assert!(cut_start < cut_end || (cut_start > 0 && cut_end < guest_len));
        debug_assert!(host_granule.is_power_of_two());
        if cut_start == 0 && cut_end == guest_len {
            drop(self);
            return SplitBacking {
                left: None,
                right: None,
            };
        }
        match self {
            Self::External => {
                let left = (cut_start > 0).then_some(BackingSlice {
                    host_ptr,
                    backing: Self::External,
                });
                let right = (cut_end < guest_len).then(|| {
                    // SAFETY: `cut_end < guest_len` lies within the external window.
                    let ptr = unsafe { NonNull::new_unchecked(host_ptr.as_ptr().add(cut_end)) };
                    BackingSlice {
                        host_ptr: ptr,
                        backing: Self::External,
                    }
                });
                SplitBacking { left, right }
            }
            Self::Mmap {
                segments,
                host_offset,
            } => {
                let total_host_len: usize = segments.iter().map(HostSegment::mapped_len).sum();
                let mask = host_granule - 1;
                let align_down = |v: usize| v & !mask;
                let align_up = |v: usize| v.saturating_add(mask).min(total_host_len) & !mask;

                let left_keep_end = if cut_start > 0 {
                    align_up(host_offset + cut_start)
                } else {
                    0
                };
                let right_keep_start = if cut_end < guest_len {
                    align_down(host_offset + cut_end)
                } else {
                    total_host_len
                };

                let mut left_segs = Vec::new();
                let mut right_segs = Vec::new();
                let mut seg_off = 0usize;

                for seg in segments {
                    let seg_len = seg.mapped_len();
                    let seg_end = seg_off + seg_len;
                    match seg {
                        HostSegment::Shared(arc) => {
                            let need_left = seg_off < left_keep_end;
                            let need_right = seg_end > right_keep_start;
                            if need_left && need_right {
                                left_segs.push(HostSegment::Shared(Arc::clone(&arc)));
                                right_segs.push(HostSegment::Shared(arc));
                            } else if need_left {
                                left_segs.push(HostSegment::Shared(arc));
                            } else if need_right {
                                right_segs.push(HostSegment::Shared(arc));
                            } else {
                                drop(arc);
                            }
                        }
                        HostSegment::Owned(alloc) => {
                            let base = alloc.base;
                            core::mem::forget(alloc);
                            let left_end = left_keep_end.clamp(seg_off, seg_end);
                            let right_start = right_keep_start.clamp(seg_off, seg_end);
                            if left_end <= right_start {
                                // Disjoint host pages within this owned segment.
                                if left_end > seg_off {
                                    left_segs.push(HostSegment::Owned(OwnedMmapAlloc {
                                        base,
                                        mapped_len: left_end - seg_off,
                                    }));
                                }
                                if right_start > left_end {
                                    // SAFETY: `left_end - seg_off` is host-page-aligned inside `[0, seg_len]`.
                                    let hole_base = unsafe {
                                        NonNull::new_unchecked(
                                            base.as_ptr().add(left_end - seg_off),
                                        )
                                    };
                                    checked_host_munmap(hole_base, right_start - left_end);
                                }
                                if seg_end > right_start {
                                    // SAFETY: `right_start - seg_off` is host-page-aligned inside `[0, seg_len]`.
                                    let r_base = unsafe {
                                        NonNull::new_unchecked(
                                            base.as_ptr().add(right_start - seg_off),
                                        )
                                    };
                                    right_segs.push(HostSegment::Owned(OwnedMmapAlloc {
                                        base: r_base,
                                        mapped_len: seg_end - right_start,
                                    }));
                                }
                            } else {
                                // Only `[right_start, left_end)` (one single host page) is straddled.
                                if right_start > seg_off {
                                    left_segs.push(HostSegment::Owned(OwnedMmapAlloc {
                                        base,
                                        mapped_len: right_start - seg_off,
                                    }));
                                }
                                // SAFETY: `right_start - seg_off` is host-page-aligned inside `[0, seg_len]`.
                                let straddle_base = unsafe {
                                    NonNull::new_unchecked(base.as_ptr().add(right_start - seg_off))
                                };
                                let shared = Arc::new(OwnedMmapAlloc {
                                    base: straddle_base,
                                    mapped_len: left_end - right_start,
                                });
                                left_segs.push(HostSegment::Shared(Arc::clone(&shared)));
                                right_segs.push(HostSegment::Shared(shared));
                                if seg_end > left_end {
                                    // SAFETY: `left_end - seg_off` is host-page-aligned inside `[0, seg_len]`.
                                    let r_base = unsafe {
                                        NonNull::new_unchecked(
                                            base.as_ptr().add(left_end - seg_off),
                                        )
                                    };
                                    right_segs.push(HostSegment::Owned(OwnedMmapAlloc {
                                        base: r_base,
                                        mapped_len: seg_end - left_end,
                                    }));
                                }
                            }
                        }
                    }
                    seg_off = seg_end;
                }

                let left = (cut_start > 0).then(|| {
                    let first_base = left_segs[0].base();
                    // SAFETY: `host_offset` lies inside `left_segs[0]`.
                    let ptr =
                        unsafe { NonNull::new_unchecked(first_base.as_ptr().add(host_offset)) };
                    BackingSlice {
                        host_ptr: ptr,
                        backing: Self::Mmap {
                            segments: left_segs,
                            host_offset,
                        },
                    }
                });
                let right = (cut_end < guest_len).then(|| {
                    let right_off = (host_offset + cut_end) - right_keep_start;
                    let first_base = right_segs[0].base();
                    // SAFETY: `right_off` lies inside `right_segs[0]`.
                    let ptr = unsafe { NonNull::new_unchecked(first_base.as_ptr().add(right_off)) };
                    BackingSlice {
                        host_ptr: ptr,
                        backing: Self::Mmap {
                            segments: right_segs,
                            host_offset: right_off,
                        },
                    }
                });
                SplitBacking { left, right }
            }
        }
    }
}

/// Backing host file object identity and file offset of a shared stage-2
/// window (#4275), matching HVF's `shared_key_base`/`shared_key_offset`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SharedFileObject {
    identity: carrick_guest_mem::SharedFutexFileIdentity,
    offset: u64,
}

impl SharedFileObject {
    fn advance(self, delta: u64) -> Option<Self> {
        let (identity, offset) = carrick_aarch64::alias_registry::advance_shared_key(
            Some(self.identity),
            self.offset,
            delta,
        );
        Some(Self {
            identity: identity?,
            offset,
        })
    }
}

/// What one soft stage-2 window's backend mapping owns in the carrier core:
/// its host backing and its default permissions. The core keeps it until
/// the window's unmap or the carrier's destroy.
struct WindowHost {
    default_perms: MemPerms,
    shared: bool,
    shared_object: Option<SharedFileObject>,
    access: HostAccess,
    _backing: WindowBacking,
}

/// What the host may do with one window's bytes, which decides what the fork
/// frame venue answers for it (#4110 review): the venue names only bytes a
/// fork stock can read and write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HostAccess {
    /// Host-readable and writable bytes this carrier owns: an anonymous
    /// window, a private file view, or a shared file alias mapped
    /// `PROT_READ | PROT_WRITE`. The only windows `frame_host` answers.
    ReadWrite,
    /// Retained ABI storage mapped into the EL1 dynamic metadata aperture
    /// (`map_retained_metadata`), read-write. The only windows
    /// `retained_metadata` answers.
    RetainedMetadata,
    /// A carrier-owned shared file mmap with limited host protection.
    /// A child can pin its lifetime without acquiring host byte access.
    SharedFilePinOnly,
    /// External memory another owner maps and frees.
    Opaque,
}

impl HostAccess {
    /// A shared file alias's access from its host protection.
    fn of_shared_alias(host_prot: libc::c_int) -> Self {
        let rw = libc::PROT_READ | libc::PROT_WRITE;
        if host_prot & rw == rw {
            Self::ReadWrite
        } else {
            Self::SharedFilePinOnly
        }
    }
}

/// What every piece of a split window keeps from the window: all of
/// `WindowHost` but its backing.
#[derive(Clone, Copy)]
struct WindowTemplate {
    default_perms: MemPerms,
    shared: bool,
    shared_object: Option<SharedFileObject>,
    access: HostAccess,
}

impl WindowTemplate {
    fn of(host: &WindowHost) -> Self {
        Self {
            default_perms: host.default_perms,
            shared: host.shared,
            shared_object: host.shared_object,
            access: host.access,
        }
    }

    fn advance_shared(mut self, delta: u64) -> Self {
        self.shared_object = self.shared_object.and_then(|obj| obj.advance(delta));
        self
    }

    fn host(self, backing: WindowBacking) -> WindowHost {
        WindowHost {
            default_perms: self.default_perms,
            shared: self.shared,
            shared_object: self.shared_object,
            access: self.access,
            _backing: backing,
        }
    }
}

// SAFETY: `WindowHost` owns an isolated `mmap` or caller-pinned shared window
// accessed only through `ExclusiveStage2`'s Acquire/Release borrow guard.
unsafe impl Send for WindowHost {}

/// What retiring one window did (#4102 L6a-2 part 2b).
enum WindowRetirement {
    /// The window left the core: its host base and owned backing.
    Unmapped {
        host_ptr: NonNull<u8>,
        host: WindowHost,
    },
    /// A fork pin holds the window's extent: the core keeps it `Retiring`,
    /// reserved and unreachable, until the last pin's release unmaps it.
    Deferred,
    /// A fork child maps the window shared (#4182): another stage 1 still
    /// names its IPA, so it stays live and reachable. The last shared
    /// inheritor's pin release retires it.
    Inherited,
}

/// The fork children that map one window `MAP_SHARED` (#4182), and whether
/// the mapping owner that installed it has retired it since.
///
/// A private row's pin only keeps bytes for a copy, so a retired window may
/// become unreachable. A shared row is a mapping: the child's stage 1 keeps
/// naming the parent's IPA, so the window must stay reachable for as long as
/// any shared inheritor holds it, whatever the parent does.
#[derive(Clone, Copy, Debug)]
struct SharedInheritors {
    extent: GpaExtent,
    count: NonZeroU64,
    /// The owner retired the window while inheritors still map it.
    owner_retired: bool,
}

/// A copy of one installed window's geometry, read from the core.
#[derive(Clone, Copy)]
struct Stage2Window {
    start: u64,
    end: u64,
    host: NonNull<u8>,
    default_perms: MemPerms,
    shared: bool,
    shared_object: Option<SharedFileObject>,
    access: HostAccess,
}

const FRAME_CACHE_SLOTS: usize = 256;

/// `Send`-safe cached copy of [`Stage2Window`] (`host` stored as `usize`).
#[derive(Clone, Copy)]
struct CachedWindow {
    start: u64,
    end: u64,
    host: usize,
    default_perms: MemPerms,
    shared: bool,
    shared_object: Option<SharedFileObject>,
    access: HostAccess,
}

impl CachedWindow {
    const EMPTY: Self = Self {
        start: 0,
        end: 0,
        host: 0,
        default_perms: MemPerms {
            read: false,
            write: false,
            exec: false,
        },
        shared: false,
        shared_object: None,
        access: HostAccess::Opaque,
    };

    fn from_window(window: Stage2Window) -> Self {
        Self {
            start: window.start,
            end: window.end,
            host: window.host.as_ptr() as usize,
            default_perms: window.default_perms,
            shared: window.shared,
            shared_object: window.shared_object,
            access: window.access,
        }
    }

    fn to_window(self) -> Option<Stage2Window> {
        Some(Stage2Window {
            start: self.start,
            end: self.end,
            host: NonNull::new(self.host as *mut u8)?,
            default_perms: self.default_perms,
            shared: self.shared,
            shared_object: self.shared_object,
            access: self.access,
        })
    }

    fn covers(self, gpa: u64, len: usize) -> bool {
        if gpa < self.start {
            return false;
        }
        if len == 0 {
            // Strictly `<`: at `gpa == self.end` an adjacent window may start at `gpa`,
            // so `installed_at_or_below` must decide which window answers.
            return gpa < self.end;
        }
        u64::try_from(len)
            .ok()
            .and_then(|n| gpa.checked_add(n))
            .is_some_and(|end| end <= self.end)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CachedCodeState {
    Unchecked,
    Unauthenticated,
    Data,
    Code(CodeGeneration),
}

#[derive(Clone, Copy)]
struct CachedFrame {
    frame_gpa: u64,
    window_epoch: u64,
    perms_epoch: u64,
    code_epoch: u64,
    window: CachedWindow,
    perms: MemPerms,
    code_state: CachedCodeState,
}

impl CachedFrame {
    const EMPTY: Self = Self {
        frame_gpa: 0,
        window_epoch: 0,
        perms_epoch: 0,
        code_epoch: 0,
        window: CachedWindow::EMPTY,
        perms: MemPerms {
            read: false,
            write: false,
            exec: false,
        },
        code_state: CachedCodeState::Unchecked,
    };
}

/// Generation-stamped O(1) lookup cache in front of [`SoftStage2`]'s
/// `CarrierCore` window map, `page_perms` map, and `ExtentTable`.
///
/// Epoch `0` fails closed to uncached backing lookups, so saturation can
/// never alias an earlier mapping, permission override, or code incarnation.
struct Stage2LookupCache {
    window_epoch: u64,
    perms_epoch: u64,
    last_window: Cell<Option<(u64, CachedWindow)>>,
    frames: Box<[Cell<CachedFrame>]>,
    #[cfg(test)]
    window_probes: Cell<u64>,
    #[cfg(test)]
    perms_probes: Cell<u64>,
}

impl Stage2LookupCache {
    fn new() -> Self {
        Self {
            window_epoch: 1,
            perms_epoch: 1,
            last_window: Cell::new(None),
            frames: vec![Cell::new(CachedFrame::EMPTY); FRAME_CACHE_SLOTS].into_boxed_slice(),
            #[cfg(test)]
            window_probes: Cell::new(0),
            #[cfg(test)]
            perms_probes: Cell::new(0),
        }
    }

    #[inline]
    fn slot_index(frame_gpa: u64) -> usize {
        const { assert!(FRAME_CACHE_SLOTS == 256) };
        // Fibonacci hash avoids collapsing power-of-two window strides (e.g. 1 MiB / 2 MiB)
        // onto the same direct-mapped cache slot.
        ((frame_gpa >> 12).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as usize
    }

    #[inline]
    fn sticky_bump_epoch(epoch: u64) -> u64 {
        if epoch == 0 || epoch == u64::MAX {
            0
        } else {
            epoch + 1
        }
    }

    #[inline]
    fn invalidate_windows(&mut self) {
        self.window_epoch = Self::sticky_bump_epoch(self.window_epoch);
        self.last_window.set(None);
    }

    #[inline]
    fn invalidate_perms(&mut self) {
        self.perms_epoch = Self::sticky_bump_epoch(self.perms_epoch);
    }

    #[inline]
    fn invalidate_frame(&mut self, frame_gpa: u64) {
        self.frames[Self::slot_index(frame_gpa)].set(CachedFrame::EMPTY);
    }

    #[inline]
    fn lookup_window(&self, gpa: u64, len: usize) -> Option<Stage2Window> {
        let wep = self.window_epoch;
        if wep == 0 {
            return None;
        }
        if let Some((ep, cached)) = self.last_window.get()
            && ep == wep
            && cached.covers(gpa, len)
        {
            return cached.to_window();
        }
        let frame_gpa = gpa & !(GUEST_PAGE_BYTES - 1);
        let entry = self.frames[Self::slot_index(frame_gpa)].get();
        if entry.window_epoch == wep && entry.window.covers(gpa, len) {
            self.last_window.set(Some((wep, entry.window)));
            return entry.window.to_window();
        }
        None
    }

    #[inline]
    fn record_last_window(&self, window: Stage2Window) {
        let wep = self.window_epoch;
        if wep == 0 {
            return;
        }
        self.last_window
            .set(Some((wep, CachedWindow::from_window(window))));
    }

    #[inline]
    fn record_window(&self, frame_gpa: u64, window: Stage2Window) {
        let wep = self.window_epoch;
        if wep == 0 {
            return;
        }
        let cw = CachedWindow::from_window(window);
        self.last_window.set(Some((wep, cw)));
        if frame_gpa >= cw.start && frame_gpa < cw.end {
            let slot = &self.frames[Self::slot_index(frame_gpa)];
            let cur = slot.get();
            if cur.frame_gpa != frame_gpa || cur.window_epoch != wep {
                slot.set(CachedFrame {
                    frame_gpa,
                    window_epoch: wep,
                    perms_epoch: 0,
                    code_epoch: 0,
                    window: cw,
                    perms: cw.default_perms,
                    code_state: CachedCodeState::Unchecked,
                });
            }
        }
    }

    #[inline]
    fn lookup_perms(&self, frame_gpa: u64) -> Option<MemPerms> {
        let (wep, pep) = (self.window_epoch, self.perms_epoch);
        if wep == 0 || pep == 0 {
            return None;
        }
        let entry = self.frames[Self::slot_index(frame_gpa)].get();
        (entry.frame_gpa == frame_gpa && entry.window_epoch == wep && entry.perms_epoch == pep)
            .then_some(entry.perms)
    }

    #[inline]
    fn record_perms(&self, frame_gpa: u64, window: Stage2Window, perms: MemPerms) {
        let (wep, pep) = (self.window_epoch, self.perms_epoch);
        if wep == 0 || pep == 0 {
            return;
        }
        let slot = &self.frames[Self::slot_index(frame_gpa)];
        let cur = slot.get();
        if cur.frame_gpa == frame_gpa && cur.window_epoch == wep && cur.perms_epoch == pep {
            return;
        }
        slot.set(CachedFrame {
            frame_gpa,
            window_epoch: wep,
            perms_epoch: pep,
            code_epoch: 0,
            window: CachedWindow::from_window(window),
            perms,
            code_state: CachedCodeState::Unchecked,
        });
    }

    #[inline]
    fn lookup_frame_with_code(
        &self,
        frame_gpa: u64,
        code_epoch: u64,
    ) -> Option<(Stage2Window, MemPerms, CachedCodeState)> {
        let (wep, pep) = (self.window_epoch, self.perms_epoch);
        if wep == 0 || pep == 0 || code_epoch == 0 {
            return None;
        }
        let entry = self.frames[Self::slot_index(frame_gpa)].get();
        if entry.frame_gpa == frame_gpa
            && entry.window_epoch == wep
            && entry.perms_epoch == pep
            && entry.code_epoch == code_epoch
            && entry.code_state != CachedCodeState::Unchecked
        {
            Some((entry.window.to_window()?, entry.perms, entry.code_state))
        } else {
            None
        }
    }

    #[inline]
    fn record_frame_with_code(
        &self,
        frame_gpa: u64,
        code_epoch: u64,
        window: Stage2Window,
        perms: MemPerms,
        code_state: CachedCodeState,
    ) {
        let (wep, pep) = (self.window_epoch, self.perms_epoch);
        if wep == 0 || pep == 0 || code_epoch == 0 {
            return;
        }
        let cw = CachedWindow::from_window(window);
        self.last_window.set(Some((wep, cw)));
        self.frames[Self::slot_index(frame_gpa)].set(CachedFrame {
            frame_gpa,
            window_epoch: wep,
            perms_epoch: pep,
            code_epoch,
            window: cw,
            perms,
            code_state,
        });
    }

    #[cfg(test)]
    fn reset_probes(&self) {
        self.window_probes.set(0);
        self.perms_probes.set(0);
    }

    #[cfg(test)]
    fn window_probes(&self) -> u64 {
        self.window_probes.get()
    }

    #[cfg(test)]
    fn perms_probes(&self) -> u64 {
        self.perms_probes.get()
    }
}

/// The soft carrier's one answer to a broken invariant of its records: a
/// core dropped holding something, or a ticket the core refused at once.
/// It ends the carrier (`carrick_fatal`).
#[cold]
fn soft_carrier_broken(what: core::fmt::Arguments<'_>) -> ! {
    carrick_fatal::carrick_fatal!("softcpu::carrier_core", "{what}")
}

mod fork_stock;
pub(crate) use fork_stock::SoftForkTables;
pub use fork_stock::SoftNativeExecImage;
mod owner_fork;

/// The soft carrier's venue: a core dropped holding a mapping is a broken
/// invariant, and ends the carrier.
enum SoftCoreVenue {}

impl CoreVenue for SoftCoreVenue {
    fn dropped_holding(holding: Holding) -> ! {
        soft_carrier_broken(format_args!(
            "soft carrier core dropped holding {holding:?}"
        ))
    }
}

/// The lease of one retained metadata extent: the backing EL1 reads and
/// writes through it. A metadata pin is a clone of it, so the bytes outlive
/// the carrier for as long as any pin is out, and the extent does not retire
/// while one is.
#[derive(Debug)]
struct RetainedLease(Arc<Arc<dyn RetainedMetadataBacking>>);

/// The soft carrier's stage-2 records: every window is one backend mapping.
/// The vCPU's run borrows them for as long as it executes.
type SoftCore = CarrierCore<SoftCoreVenue, WindowHost, ()>;

/// The soft carrier's retained-metadata grants: each retained window is one
/// mapping here with one frame extent carved over it, whose `ExtentId` is
/// the grant token EL1 names it by. It lives under its own leaf lock, apart
/// from the stage-2 records, so a pin never meets the running vCPU's
/// borrow (as HVF's aperture records live under their own mutex).
type SoftApertureCore = CarrierCore<SoftCoreVenue, (), RetainedLease>;

/// The leaf-locked aperture records of one soft carrier. Lock order: the
/// stage-2 borrow, then this lock; nothing is taken or awaited under it.
struct SoftAperture(Mutex<SoftApertureCore>);

impl SoftAperture {
    fn new() -> Result<Self, TrapError> {
        let carrier = CarrierId::allocate().ok_or_else(|| {
            TrapError::Hypervisor("soft aperture carrier identities exhausted".to_owned())
        })?;
        let mut core = SoftApertureCore::new(carrier);
        // Live from the start, as the stage 2's own generation.
        core.create()
            .and_then(|_| core.commit_create())
            .map_err(|e| TrapError::Hypervisor(format!("soft aperture generation: {e:?}")))?;
        Ok(Self(Mutex::new(core)))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, SoftApertureCore> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Record one retained window mapped at `extent`: its aperture mapping
    /// and the extent carved over it. A refusal hands the backing back.
    fn record(
        &self,
        extent: GpaExtent,
        host: NonNull<u8>,
        backing: Arc<dyn RetainedMetadataBacking>,
    ) -> Result<carrick_core::mm::own::ExtentId, Arc<dyn RetainedMetadataBacking>> {
        let mut core = self.lock();
        let spec = MappingSpec {
            extent,
            host_addr: host.as_ptr() as usize,
            host: (),
        };
        let Ok((ticket, _map)) = core.begin_map(spec) else {
            return Err(backing);
        };
        if let Err(refused) = core.finish_map(ticket, BackendResult::Done) {
            soft_carrier_broken(format_args!(
                "soft aperture map ticket refused at once: {:?}",
                refused.reason
            ));
        }
        match core.carve(extent, RetainedLease(Arc::new(backing))) {
            Ok(id) => Ok(id),
            Err(refused) => {
                Self::unmap(&mut core, extent);
                Err(Arc::try_unwrap(refused.offered.0).unwrap_or_else(|arc| Arc::clone(&*arc)))
            }
        }
    }

    /// Remove the aperture mapping at exactly `extent`, which holds nothing.
    fn unmap(core: &mut SoftApertureCore, extent: GpaExtent) {
        let Some(mapping) = core
            .installed_at_or_below(extent.ipa())
            .filter(|view| view.extent == extent)
            .map(|view| view.id)
        else {
            soft_carrier_broken(format_args!(
                "soft aperture lost its mapping at {:#x}",
                extent.ipa()
            ));
        };
        let settled = core
            .begin_unmap(mapping)
            .map_err(|reason| format!("{reason:?}"))
            .and_then(|(ticket, _unmap)| {
                core.finish_unmap(ticket, BackendResult::Done)
                    .map_err(|refused| format!("{:?}", refused.reason))
            });
        if let Err(reason) = settled {
            soft_carrier_broken(format_args!(
                "soft aperture mapping at {:#x} refused its unmap: {reason}",
                extent.ipa()
            ));
        }
    }

    /// Pin the retained mapping EL1 names by `extent`, authenticated by its
    /// exact base, length and grant token: a successor carved over the same
    /// range carries another token and is refused.
    fn pin(&self, extent: MetadataExtent) -> Result<SoftMetadataPin, MetadataResolutionError> {
        let core = self.lock();
        let view = core
            .live_extent_at(extent.base())
            .filter(|view| {
                view.extent.ipa() == extent.base()
                    && view.extent.len().get() == extent.len()
                    && view.id.token() == extent.token()
            })
            .ok_or(MetadataResolutionError::StaleOwner)?;
        let host = NonNull::new(view.lease.0.host_base().as_mut_ptr())
            .ok_or(MetadataResolutionError::InvalidExtent)?;
        Ok(SoftMetadataPin {
            extent,
            host,
            _backing: Arc::clone(&view.lease.0),
        })
    }

    /// Pin the live retained mapping covering guest range
    /// `address..address + len` with the required alignment, returning the
    /// pinned host pointer to `address` and its backing pin.
    pub(crate) fn pin_range(
        &self,
        address: u64,
        len: usize,
        alignment: usize,
    ) -> Result<(NonNull<u8>, SoftMetadataPin), MetadataResolutionError> {
        if len == 0 || !alignment.is_power_of_two() || !address.is_multiple_of(alignment as u64) {
            return Err(MetadataResolutionError::InvalidExtent);
        }
        let end = address
            .checked_add(u64::try_from(len).map_err(|_| MetadataResolutionError::InvalidExtent)?)
            .ok_or(MetadataResolutionError::InvalidExtent)?;
        let core = self.lock();
        let base_ipa = core
            .installed_at_or_below(address)
            .filter(|view| address >= view.extent.ipa() && end <= view.extent.end())
            .map(|view| view.extent.ipa())
            .ok_or(MetadataResolutionError::StaleOwner)?;
        let view = core
            .live_extent_at(base_ipa)
            .filter(|view| address >= view.extent.ipa() && end <= view.extent.end())
            .ok_or(MetadataResolutionError::StaleOwner)?;
        let offset = usize::try_from(address - view.extent.ipa())
            .map_err(|_| MetadataResolutionError::InvalidExtent)?;
        let host_base: NonNull<u8> = NonNull::new(view.lease.0.host_base().as_mut_ptr())
            .ok_or(MetadataResolutionError::InvalidExtent)?;
        // SAFETY: `address..end` is contained in `view.extent`, which matches
        // `view.lease.0`'s backing length.
        let pointer = unsafe { host_base.as_ptr().add(offset) };
        if !(pointer as usize).is_multiple_of(alignment) {
            return Err(MetadataResolutionError::InvalidExtent);
        }
        let pointer = NonNull::new(pointer).ok_or(MetadataResolutionError::InvalidExtent)?;
        let extent =
            MetadataExtent::new(view.extent.ipa(), view.extent.len().get(), view.id.token())
                .ok_or(MetadataResolutionError::InvalidExtent)?;
        Ok((
            pointer,
            SoftMetadataPin {
                extent,
                host: host_base,
                _backing: Arc::clone(&view.lease.0),
            },
        ))
    }

    /// Release the unpinned retained mapping EL1 names by `extent`, and its
    /// aperture mapping; the caller unmaps its stage-2 window before the
    /// returned backing drops. A pinned mapping is refused and stays, as is
    /// one this carrier no longer holds.
    fn release(&self, extent: MetadataExtent) -> Result<(GpaExtent, RetainedLease), TrapError> {
        let mut core = self.lock();
        let view = core
            .live_extent_at(extent.base())
            .filter(|view| view.extent.ipa() == extent.base() && view.id.token() == extent.token())
            .ok_or_else(|| {
                TrapError::Hypervisor(format!(
                    "no retained metadata mapping at {:#x}",
                    extent.base()
                ))
            })?;
        if Arc::strong_count(&view.lease.0) != 1 {
            return Err(TrapError::Hypervisor(format!(
                "retained metadata mapping at {:#x} is pinned",
                extent.base()
            )));
        }
        let (id, window) = (view.id, view.extent);
        let released = match core.retire_extent(id) {
            Ok(Retire::Released(released)) => released,
            other => soft_carrier_broken(format_args!(
                "unpinned retained metadata extent {id:?} did not release: {other:?}"
            )),
        };
        Self::unmap(&mut core, window);
        Ok((window, released.lease))
    }
}

impl MetadataExtentResolver for SoftAperture {
    type Pin = SoftMetadataPin;

    fn pin(&self, extent: MetadataExtent) -> Result<Self::Pin, MetadataResolutionError> {
        SoftAperture::pin(self, extent)
    }
}

impl Drop for SoftAperture {
    /// End the aperture's generation: every retained lease comes back and
    /// drops here (a pin holds its own clone of the backing).
    fn drop(&mut self) {
        let core = self.0.get_mut().unwrap_or_else(|p| p.into_inner());
        let Ok((ticket, _destroy)) = core.begin_destroy() else {
            return;
        };
        match core.finish_destroy(ticket, BackendResult::Done) {
            Ok(destroyed) => drop(destroyed),
            Err(refused) => soft_carrier_broken(format_args!(
                "soft aperture destroy ticket refused at once: {:?}",
                refused.reason
            )),
        }
    }
}

/// A carrier identity no other live soft core holds.
fn next_soft_carrier() -> CarrierId {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let raw = NEXT.fetch_add(1, Ordering::Relaxed);
    let raw = NonZeroU64::new(raw)
        .unwrap_or_else(|| soft_carrier_broken(format_args!("soft carrier identities wrapped")));
    // SAFETY: a process-wide monotonic counter, never reused.
    unsafe { CarrierId::assume_unique(raw) }
}

/// Stage-2 GPA translation, permission enforcement, and `ExtentTable` code-page
/// generation authority for the soft AArch64 VMM.
pub struct SoftStage2 {
    geometry: MappingGeometry,
    extents: ExtentTable,
    core: SoftCore,
    page_perms: BTreeMap<u64, MemPerms>,
    /// Monotonic non-zero TLB/stage-2 mapping generation (`0` on saturation ->
    /// fails closed). Advanced on every `protect_stage2`, `unmap_stage2*`, and
    /// guest `TLBI` (`record_tlbi`), so persistent `PhysicalTlb` and `TargetTable`
    /// entries invalidate across vCPUs and host exits.
    tlb_generation: u64,
    last_abort: Option<Stage2Abort>,
    granules: Arc<ExclusiveGranuleTable>,
    host_shared: HostSharedAbiTable,
    /// Windows fork children map shared, by window start (#4182).
    shared_inheritors: BTreeMap<u64, SharedInheritors>,
    lookup_cache: Stage2LookupCache,
    _ipc_pin: Option<Arc<dyn IpcWindowBacking>>,
}

impl Drop for SoftStage2 {
    /// End the carrier's generation through the core: every window's host
    /// backing comes back and drops here, before the retained metadata and
    /// IPC backings the external windows borrow.
    fn drop(&mut self) {
        self.lookup_cache.invalidate_windows();
        let Ok((ticket, _destroy)) = self.core.begin_destroy() else {
            return;
        };
        match self.core.finish_destroy(ticket, BackendResult::Done) {
            Ok(destroyed) => drop(destroyed),
            Err(refused) => soft_carrier_broken(format_args!(
                "soft destroy ticket refused at once: {:?}",
                refused.reason
            )),
        }
    }
}

impl SoftStage2 {
    pub fn new() -> Result<Self, TrapError> {
        let extents = ExtentTable::new()
            .map_err(|e| TrapError::Hypervisor(format!("soft stage-2 extent table: {e:?}")))?;
        let mut core = SoftCore::new(next_soft_carrier());
        // The soft VM has no backend object to create: its generation is live
        // from the start, and ends with this stage 2.
        core.create()
            .and_then(|_| core.commit_create())
            .map_err(|e| TrapError::Hypervisor(format!("soft carrier generation: {e:?}")))?;
        Ok(Self {
            geometry: MappingGeometry::probe(),
            extents,
            core,
            page_perms: BTreeMap::new(),
            tlb_generation: 1,
            last_abort: None,
            granules: Arc::new(ExclusiveGranuleTable::new()),
            host_shared: HostSharedAbiTable::default(),
            shared_inheritors: BTreeMap::new(),
            lookup_cache: Stage2LookupCache::new(),
            _ipc_pin: None,
        })
    }

    /// Register a tightly packed run of `count` host-shared atomic ABI words of
    /// declared width `width` starting at `gpa` (unit tests only).
    #[cfg(test)]
    pub(crate) fn register_host_shared_uniform(
        &mut self,
        gpa: u64,
        count: u64,
        width: HostSharedAtomicWidth,
    ) -> Result<(), TrapError> {
        self.host_shared.register_uniform(gpa, count, width)?;
        self.bump_tlb_generation();
        Ok(())
    }

    /// Inspect the mapped EL1 [`carrick_el1_abi::Counters`] struct through typed
    /// `&AtomicU64` references (never raw `read_gpa_bytes` copies).
    pub fn with_el1_counters<R>(
        &self,
        f: impl FnOnce(&carrick_el1_abi::Counters) -> R,
    ) -> Option<R> {
        let ptr = self.host_ptr(
            carrick_el1_abi::EL1_COUNTERS_BASE,
            core::mem::size_of::<carrick_el1_abi::Counters>(),
        )?;
        if !(ptr as usize).is_multiple_of(core::mem::align_of::<carrick_el1_abi::Counters>()) {
            return None;
        }
        // SAFETY: `host_ptr` verified a full live mapped `Counters` region
        // owned by `self` for the duration of `&self`, naturally aligned.
        Some(f(unsafe { &*ptr.cast::<carrick_el1_abi::Counters>() }))
    }

    /// Shared 64-byte granule monitor backing `GuestExclusive` reservations.
    #[cfg(test)]
    pub(crate) fn exclusive_granules(&self) -> Arc<ExclusiveGranuleTable> {
        Arc::clone(&self.granules)
    }

    fn bump_tlb_generation(&mut self) {
        self.bump_tlb_generation_by(1);
    }

    fn bump_tlb_generation_by(&mut self, delta: u64) {
        if self.tlb_generation == 0 {
            return;
        }
        self.tlb_generation = self.tlb_generation.checked_add(delta).unwrap_or(0);
    }

    #[must_use]
    pub const fn geometry(&self) -> MappingGeometry {
        self.geometry
    }

    #[must_use]
    pub const fn last_abort(&self) -> Option<Stage2Abort> {
        self.last_abort
    }

    pub fn retain_ipc_backing(&mut self, ipc: Arc<dyn IpcWindowBacking>) {
        self._ipc_pin = Some(ipc);
    }

    /// Map retained ABI storage read/write, never executable, at the lowest
    /// free range of the EL1-only dynamic metadata aperture, without copying
    /// it, and record its grant in `aperture`. The aperture keeps `backing`
    /// until the exact mapping retires or the carrier drops.
    fn map_retained_metadata(
        &mut self,
        aperture: &SoftAperture,
        backing: Arc<dyn RetainedMetadataBacking>,
    ) -> Result<MetadataExtent, MetadataResolutionError> {
        let len = u64::try_from(backing.mapped_len())
            .map_err(|_| MetadataResolutionError::InvalidExtent)?;
        let host = NonNull::new(backing.host_base().raw() as *mut u8)
            .ok_or(MetadataResolutionError::InvalidExtent)?;
        if len == 0
            || len > EL1_DYNAMIC_METADATA_SIZE
            || !len.is_multiple_of(GUEST_PAGE_BYTES)
            || !(host.as_ptr() as usize).is_multiple_of(PAGE_BYTES_USIZE)
        {
            return Err(MetadataResolutionError::InvalidExtent);
        }
        let gpa = self
            .allocate_free_gpa(
                EL1_DYNAMIC_METADATA_BASE,
                EL1_DYNAMIC_METADATA_BASE + EL1_DYNAMIC_METADATA_SIZE,
                len,
            )
            .ok_or(MetadataResolutionError::Busy)?;
        let rw = MemPerms {
            read: true,
            write: true,
            exec: false,
        };
        let extent = GpaExtent::new(gpa, len).ok_or(MetadataResolutionError::InvalidExtent)?;
        let layout = backing.host_shared_layout();
        // SAFETY: the aperture record made below keeps `backing`, and with it
        // the range, until `retire_retained_metadata` unmaps this exact window
        // or the carrier drops.
        unsafe { self.map_external_window(gpa, host, len, rw, true, HostAccess::RetainedMetadata) }
            .map_err(|_| MetadataResolutionError::Busy)?;
        let has_host_shared_layout = !matches!(
            layout,
            carrick_hal::retained_metadata::RetainedMetadataLayout::None
        );
        if self
            .host_shared
            .register_retained_metadata(gpa, len, layout)
            .is_err()
        {
            let _ = self.unmap_stage2(gpa, len);
            return Err(MetadataResolutionError::InvalidExtent);
        }
        if has_host_shared_layout {
            self.bump_tlb_generation();
        }
        let id = match aperture.record(extent, host, backing) {
            Ok(id) => id,
            Err(backing) => {
                // Nothing was recorded: unmap the window before its backing goes.
                if self.unmap_stage2(gpa, len).is_err() {
                    soft_carrier_broken(format_args!(
                        "retained metadata window {gpa:#x} refused its record and its unmap"
                    ));
                }
                drop(backing);
                return Err(MetadataResolutionError::Busy);
            }
        };
        MetadataExtent::new(gpa, len, id.token()).ok_or(MetadataResolutionError::InvalidExtent)
    }

    /// Retire the retained mapping EL1 names by `extent`: release its grant,
    /// unmap its window, then drop its backing. A pinned mapping is refused
    /// and stays, as is one this carrier no longer holds.
    fn retire_retained_metadata(
        &mut self,
        aperture: &SoftAperture,
        extent: MetadataExtent,
    ) -> Result<(), TrapError> {
        let (window, lease) = aperture.release(extent)?;
        // The backing stays until its window is unmapped.
        if let Err(error) = self.unmap_stage2(window.ipa(), window.len().get()) {
            soft_carrier_broken(format_args!(
                "released retained metadata window {:#x} refused its unmap: {error:?}",
                window.ipa()
            ));
        }
        drop(lease);
        Ok(())
    }

    fn window_for_range(&self, gpa: u64, len: usize) -> Option<Stage2Window> {
        if let Some(window) = self.lookup_cache.lookup_window(gpa, len) {
            return Some(window);
        }
        #[cfg(test)]
        self.lookup_cache
            .window_probes
            .set(self.lookup_cache.window_probes.get() + 1);
        let end = gpa.checked_add(u64::try_from(len).ok()?)?;
        let view = self.core.installed_at_or_below(gpa)?;
        // A retired window whose unmap a fork pin defers stays reserved in
        // the core but is no longer reachable: only a live extent answers.
        self.core
            .live_extent_at(view.extent.ipa())
            .filter(|live| live.extent == view.extent)?;
        let window = Stage2Window {
            start: view.extent.ipa(),
            end: view.extent.end(),
            host: NonNull::new(view.host_addr as *mut u8)?,
            default_perms: view.host.default_perms,
            shared: view.host.shared,
            shared_object: view.host.shared_object,
            access: view.host.access,
        };
        let frame_gpa = gpa & !(GUEST_PAGE_BYTES - 1);
        if frame_gpa >= window.start && frame_gpa < window.end {
            self.lookup_cache.record_window(frame_gpa, window);
        } else {
            self.lookup_cache.record_last_window(window);
        }
        if len == 0 {
            (gpa <= window.end).then_some(window)
        } else {
            (end <= window.end).then_some(window)
        }
    }

    fn perms_for_frame(&self, window: Stage2Window, frame_gpa: u64) -> MemPerms {
        if self.page_perms.is_empty() {
            return window.default_perms;
        }
        if let Some(perms) = self.lookup_cache.lookup_perms(frame_gpa) {
            return perms;
        }
        #[cfg(test)]
        self.lookup_cache
            .perms_probes
            .set(self.lookup_cache.perms_probes.get() + 1);
        let perms = self
            .page_perms
            .get(&frame_gpa)
            .copied()
            .unwrap_or(window.default_perms);
        self.lookup_cache.record_perms(frame_gpa, window, perms);
        perms
    }

    fn frame_code_entry(
        &self,
        frame: FrameGpa,
    ) -> Option<(Stage2Window, MemPerms, CachedCodeState)> {
        if self.extents.is_terminal() {
            return None;
        }
        let code_epoch = self.extents.code_epoch();
        if let Some(hit) = self
            .lookup_cache
            .lookup_frame_with_code(frame.raw(), code_epoch)
        {
            return Some(hit);
        }
        let win = self.window_for_range(frame.raw(), PAGE_BYTES_USIZE)?;
        let perms = self.perms_for_frame(win, frame.raw());
        let code_state = match self.extents.authenticate_frame(frame, OWNER) {
            None => CachedCodeState::Unauthenticated,
            Some(page) => match self.extents.active_code_generation(page) {
                Some(gen_val) => CachedCodeState::Code(CodeGeneration(gen_val)),
                None => CachedCodeState::Data,
            },
        };
        self.lookup_cache
            .record_frame_with_code(frame.raw(), code_epoch, win, perms, code_state);
        Some((win, perms, code_state))
    }

    fn invalidate_code_on_write(&mut self, frame: FrameGpa) -> Result<(), ()> {
        if matches!(
            self.frame_code_entry(frame),
            Some((_, _, CachedCodeState::Data))
        ) {
            return Ok(());
        }
        self.extents
            .invalidate_host_written_page(frame, OWNER)
            .map_err(|_| ())
    }

    fn checked_window_extent(start: u64, end: u64) -> Result<GpaExtent, TrapError> {
        if !start.is_multiple_of(GUEST_PAGE_BYTES)
            || !end.is_multiple_of(GUEST_PAGE_BYTES)
            || end <= start
        {
            return Err(TrapError::Hypervisor(format!(
                "unaligned or empty stage-2 range {start:#x}..{end:#x}"
            )));
        }
        GpaExtent::new(start, end - start).ok_or_else(|| {
            TrapError::Hypervisor(format!("stage-2 range {start:#x}..{end:#x} overflows"))
        })
    }

    /// Install one window in the carrier core: reserve its extent and map it
    /// (the soft backend's map is the record itself, so it completes at
    /// once), then carve one frame extent over the whole window, which is
    /// what a fork pins (`CarrierCore` pins extents, not mappings; #4102
    /// L6a-2 part 2b). A refusal hands the host backing back, so a failed
    /// install unmaps it.
    fn install_window(
        &mut self,
        extent: GpaExtent,
        host: NonNull<u8>,
        window: WindowHost,
    ) -> Result<(), TrapError> {
        let spec = MappingSpec {
            extent,
            host_addr: host.as_ptr() as usize,
            host: window,
        };
        let (ticket, _map) = self.core.begin_map(spec).map_err(|refused| {
            TrapError::Hypervisor(format!(
                "soft stage-2 window {:#x}..{:#x} refused: {:?}",
                extent.ipa(),
                extent.end(),
                refused.reason
            ))
        })?;
        let mapping = ticket.mapping();
        if let Err(refused) = self.core.finish_map(ticket, BackendResult::Done) {
            soft_carrier_broken(format_args!(
                "soft map ticket refused at once: {:?}",
                refused.reason
            ));
        }
        if let Err(refused) = self.core.carve(extent, ()) {
            // Nothing is carved inside: unmap the window, and its backing
            // drops here.
            drop(self.unmap_mapping(mapping, extent)?);
            return Err(TrapError::Hypervisor(format!(
                "soft stage-2 window {:#x}..{:#x} refused its frame extent: {:?}",
                extent.ipa(),
                extent.end(),
                refused.reason
            )));
        }
        self.lookup_cache.invalidate_windows();
        Ok(())
    }

    /// Find the lowest unmapped 4 KiB-aligned GPA range of size `len` within
    /// `[min_gpa, limit_gpa)`.
    #[must_use]
    pub fn allocate_free_gpa(&self, min_gpa: u64, limit_gpa: u64, len: u64) -> Option<u64> {
        let len = self.geometry.align_up_guest(len).filter(|v| *v > 0)?;
        let mut cursor = self.geometry.align_up_guest(min_gpa)?;
        for window in self.core.reserved_extents() {
            if window.end() <= cursor {
                continue;
            }
            if cursor
                .checked_add(len)
                .is_some_and(|end| end <= window.ipa() && end <= limit_gpa)
            {
                return Some(cursor);
            }
            cursor = self.geometry.align_up_guest(window.end())?;
            if cursor >= limit_gpa {
                return None;
            }
        }
        cursor
            .checked_add(len)
            .filter(|end| *end <= limit_gpa)
            .map(|_| cursor)
    }

    /// Allocate and map a demand-paged anonymous stage-2 window `[gpa, gpa + len)`.
    pub(crate) fn has_mapped_frame(&self, frame: FrameGpa) -> bool {
        frame.raw().is_multiple_of(GUEST_PAGE_BYTES)
            && self
                .window_for_range(frame.raw(), PAGE_BYTES_USIZE)
                .is_some()
    }

    pub fn map_owned_anonymous(
        &mut self,
        gpa: u64,
        len: u64,
        perms: MemPerms,
        shared: bool,
    ) -> Result<NonNull<u8>, TrapError> {
        let guest_len = self
            .geometry
            .align_up_guest(len)
            .filter(|v| *v > 0)
            .ok_or_else(|| TrapError::Hypervisor(format!("invalid stage-2 length {len:#x}")))?;
        let end = gpa
            .checked_add(guest_len)
            .ok_or_else(|| TrapError::Hypervisor("stage-2 GPA overflow".to_owned()))?;
        let extent = Self::checked_window_extent(gpa, end)?;

        let host_len_u64 = self
            .geometry
            .align_up_host(guest_len)
            .ok_or_else(|| TrapError::Hypervisor("host backing length overflow".to_owned()))?;
        let mapped_len = usize::try_from(host_len_u64)
            .map_err(|_| TrapError::Hypervisor("stage-2 window exceeds host usize".to_owned()))?;
        let alloc = anonymous_host_mmap(mapped_len, shared)?;
        let base = alloc.base;
        let backing = WindowBacking::from_owned_mmap(alloc);
        self.install_window(
            extent,
            base,
            WindowHost {
                default_perms: perms,
                shared,
                shared_object: None,
                access: HostAccess::ReadWrite,
                _backing: backing,
            },
        )?;
        self.install_code_record(extent)?;
        Ok(base)
    }

    /// Allocate and map one 2 MiB-aligned stage-1 table pool slot after the
    /// reserved fork-stock arenas, returning its root GPA, host pointer, and
    /// exact linear `SoftNativeOwner` token.
    pub(crate) fn allocate_table_pool_slot_with_owner(
        &mut self,
    ) -> Result<
        (
            carrick_guest_arch::RootGpa,
            NonNull<u8>,
            owner_fork::SoftNativeOwner,
        ),
        TrapError,
    > {
        let arena = carrick_aarch64::stage1_authority::STAGE1_TABLE_ARENA_SIZE;
        let pool_start = carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_BASE
            + (fork_stock::SOFT_FORK_TABLE_ARENAS as u64) * arena;
        let pool_end = carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_BASE
            + carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_SIZE;
        let mut cursor = pool_start.next_multiple_of(arena);
        let base = loop {
            let found = self
                .allocate_free_gpa(cursor, pool_end, arena)
                .ok_or_else(|| TrapError::Hypervisor("soft stage-1 table pool exhausted".into()))?;
            if found.is_multiple_of(arena) {
                break found;
            }
            cursor = found.next_multiple_of(arena);
        };
        let root =
            carrick_guest_arch::RootGpa::page_aligned(FrameGpa::new(base)).ok_or_else(|| {
                TrapError::Hypervisor("soft stage-1 table pool slot unaligned".into())
            })?;
        let rw = MemPerms {
            read: true,
            write: true,
            exec: false,
        };
        let host = self.map_owned_anonymous(base, arena, rw, true)?;
        let Some(live) = self.core.live_extent_at(base) else {
            let _ = self.unmap_stage2(base, arena);
            return Err(TrapError::Hypervisor(
                "soft stage-1 table pool slot missing live extent".into(),
            ));
        };
        Ok((
            root,
            host,
            owner_fork::SoftNativeOwner::new(live.extent, live.id.token()),
        ))
    }

    /// Allocate and map one owned backing window of `len` bytes aligned to
    /// `align` inside the soft alias arena below the stage-1 table pool,
    /// returning its host pointer, GPA, and linear [`owner_fork::SoftNativeOwner`] token.
    pub(crate) fn allocate_owned_backing_aligned(
        &mut self,
        len: u64,
        align: u64,
        perms: MemPerms,
    ) -> Result<(NonNull<u8>, u64, owner_fork::SoftNativeOwner), TrapError> {
        let align = align.max(GUEST_PAGE_BYTES);
        let guest_len = self
            .geometry
            .align_up_guest(len)
            .filter(|v| *v > 0)
            .ok_or_else(|| {
                TrapError::Hypervisor(format!("invalid soft backing length {len:#x}"))
            })?;
        let limit = carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_BASE.min(SOFT_ALIAS_GPA_LIMIT);
        let mut cursor = SOFT_ALIAS_GPA_BASE.next_multiple_of(align);
        let base = loop {
            let found = self
                .allocate_free_gpa(cursor, limit, guest_len)
                .ok_or_else(|| {
                    TrapError::Hypervisor("soft native backing arena exhausted".into())
                })?;
            if found.is_multiple_of(align) {
                break found;
            }
            cursor = found.next_multiple_of(align);
        };
        let host = self.map_owned_anonymous(base, guest_len, perms, true)?;
        let Some(live) = self.core.live_extent_at(base) else {
            let _ = self.unmap_stage2(base, guest_len);
            return Err(TrapError::Hypervisor(
                "soft native backing missing live extent".into(),
            ));
        };
        Ok((
            host,
            base,
            owner_fork::SoftNativeOwner::new(live.extent, live.id.token()),
        ))
    }

    /// Allocate and map a shared host-file window `[offset, offset + len)` into
    /// a free stage-2 GPA slot, returning the GPA and linear owner token
    /// (#4275). The host page cache backs the window directly so stores from
    /// root and native children are coherent across distinct GPAs and VAs.
    pub(crate) fn allocate_shared_file_window_backing(
        &mut self,
        raw_fd: std::os::fd::RawFd,
        file_offset: u64,
        len: u64,
        perms: MemPerms,
    ) -> Result<(u64, owner_fork::SoftNativeOwner), TrapError> {
        let guest_len = self
            .geometry
            .align_up_guest(len)
            .filter(|v| *v > 0)
            .ok_or_else(|| {
                TrapError::Hypervisor(format!("invalid shared window length {len:#x}"))
            })?;
        if !file_offset.is_multiple_of(self.geometry.host_backing_granule) {
            return Err(TrapError::Hypervisor(format!(
                "unaligned shared window file offset {file_offset:#x}"
            )));
        }
        let offset = libc::off_t::try_from(file_offset)
            .map_err(|_| TrapError::Hypervisor("shared window offset overflow".into()))?;
        let limit = carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_BASE.min(SOFT_ALIAS_GPA_LIMIT);
        let base = self
            .allocate_free_gpa(SOFT_ALIAS_GPA_BASE, limit, guest_len)
            .ok_or_else(|| TrapError::Hypervisor("soft native backing arena exhausted".into()))?;
        let host_prot = if perms.write {
            libc::PROT_READ | libc::PROT_WRITE
        } else {
            libc::PROT_READ
        };
        self.map_file_alias(
            base,
            guest_len,
            FileAliasSpec {
                raw_fd,
                offset,
                host_prot,
                sharing: HostAliasSharing::Shared,
                perms,
            },
        )?;
        let Some(live) = self.core.live_extent_at(base) else {
            let _ = self.unmap_stage2(base, guest_len);
            return Err(TrapError::Hypervisor(
                "soft shared window missing live extent".into(),
            ));
        };
        Ok((
            base,
            owner_fork::SoftNativeOwner::new(live.extent, live.id.token()),
        ))
    }

    /// Allocate one 2 MiB-aligned stage-1 root table slot inside `[pool_start, pool_end)`
    /// (the EL1-mapped `AARCH64_STAGE1_TABLE_POOL_BASE` aperture), returning its
    /// host bytes, `RootGpa`, and linear [`owner_fork::SoftNativeOwner`] token.
    pub(crate) fn allocate_owned_table_slot(
        &mut self,
        pool_start: u64,
        pool_end: u64,
    ) -> Result<
        (
            NonNull<u8>,
            carrick_guest_arch::RootGpa,
            owner_fork::SoftNativeOwner,
        ),
        TrapError,
    > {
        let align = carrick_aarch64::stage1_authority::STAGE1_TABLE_ARENA_SIZE;
        let mut cursor = pool_start.next_multiple_of(align);
        let base = loop {
            let found = self
                .allocate_free_gpa(cursor, pool_end, align)
                .ok_or_else(|| {
                    TrapError::Hypervisor("soft exec stage-1 table pool exhausted".into())
                })?;
            if found.is_multiple_of(align) {
                break found;
            }
            cursor = found.next_multiple_of(align);
        };
        let rw = MemPerms {
            read: true,
            write: true,
            exec: false,
        };
        let host = self.map_owned_anonymous(base, align, rw, true)?;
        let (extent, token) = match self.core.live_extent_at(base) {
            Some(live) => (live.extent, live.id.token()),
            None => {
                let _ = self.unmap_stage2(base, align);
                return Err(TrapError::Hypervisor(
                    "soft exec table slot missing live extent".into(),
                ));
            }
        };
        let Some(root) = carrick_guest_arch::RootGpa::page_aligned(FrameGpa::new(base)) else {
            let _ = self.unmap_stage2(base, align);
            return Err(TrapError::Hypervisor(
                "soft exec table slot unaligned".into(),
            ));
        };
        Ok((host, root, owner_fork::SoftNativeOwner::new(extent, token)))
    }

    /// Register an installed window with the code-generation table; a
    /// refusal removes the window again.
    fn install_code_record(&mut self, extent: GpaExtent) -> Result<(), TrapError> {
        if self.extents.install(ExtentRecord::new(
            FrameGpa::new(extent.ipa()),
            extent.len().get(),
            OWNER,
        )) {
            return Ok(());
        }
        self.remove_window(extent)?;
        Err(TrapError::Hypervisor(format!(
            "ExtentTable refused stage-2 install at {:#x}..{:#x}",
            extent.ipa(),
            extent.end()
        )))
    }

    /// Retire the window at exactly `extent`. Its frame extent retires
    /// first: an unpinned window leaves the core at once, and its host
    /// pointer and owned backing come back. A pinned one is
    /// [`WindowRetirement::Deferred`]: the core keeps its extent `Retiring`,
    /// so the window stays reserved (no GPA reuse) and keeps its bytes, but
    /// the stage 2 no longer reaches it; the last pin's release
    /// ([`Self::release_frame_pin`]) finishes the unmap. A window fork
    /// children map shared is [`WindowRetirement::Inherited`] and stays
    /// whole, live and reachable ([`Self::retain_for_inheritors`]).
    fn retire_window(&mut self, extent: GpaExtent) -> Result<WindowRetirement, TrapError> {
        if self.retain_for_inheritors(extent) {
            return Ok(WindowRetirement::Inherited);
        }
        let view = self
            .core
            .installed_at_or_below(extent.ipa())
            .filter(|view| view.extent == extent)
            .ok_or_else(|| {
                TrapError::Hypervisor(format!("no soft window at {:#x}", extent.ipa()))
            })?;
        let mapping = view.id;
        let host_ptr = NonNull::new(view.host_addr as *mut u8).ok_or_else(|| {
            TrapError::Hypervisor(format!("null soft window host_addr at {:#x}", extent.ipa()))
        })?;
        let id = self
            .core
            .live_extent_at(extent.ipa())
            .filter(|live| live.extent == extent)
            .map(|live| live.id)
            .ok_or_else(|| {
                TrapError::Hypervisor(format!(
                    "soft window at {:#x} has no live frame extent",
                    extent.ipa()
                ))
            })?;
        match self.core.retire_extent(id) {
            Ok(Retire::Released(_)) => {}
            Ok(Retire::Deferred) => {
                self.lookup_cache.invalidate_windows();
                return Ok(WindowRetirement::Deferred);
            }
            Err(reason) => {
                return Err(TrapError::Hypervisor(format!(
                    "soft window extent at {:#x} refused its retirement: {reason:?}",
                    extent.ipa()
                )));
            }
        }
        let host = self.unmap_mapping(mapping, extent)?;
        Ok(WindowRetirement::Unmapped { host_ptr, host })
    }

    /// Whether fork children map `extent` shared (#4182). If they do, the
    /// owner's retirement is recorded and the window is left untouched: its
    /// bytes, permissions and code record stay for the children's stage 1,
    /// and the last inheritor's release retires it
    /// ([`Self::release_frame_pin`]).
    fn retain_for_inheritors(&mut self, extent: GpaExtent) -> bool {
        match self.shared_inheritors.get_mut(&extent.ipa()) {
            Some(inheritors) if inheritors.extent == extent => {
                inheritors.owner_retired = true;
                true
            }
            _ => false,
        }
    }

    /// Unmap one installed mapping with nothing carved inside, and hand its
    /// host backing back. Also reclaims any remaining code-generation extent
    /// record and per-page permission overrides for `extent` so deferred or
    /// owner-backing retirements never leave a stale `ExtentRecord` blocking
    /// GPA reuse.
    fn unmap_mapping(
        &mut self,
        mapping: carrick_core::mm::own::MappingId,
        extent: GpaExtent,
    ) -> Result<WindowHost, TrapError> {
        let gpa = extent.ipa();
        let end = gpa.saturating_add(extent.len().get());
        if let Some(retirement) = self
            .extents
            .remove(FrameGpa::new(gpa), None)
            .map_err(|e| TrapError::Hypervisor(format!("extent remove {gpa:#x}: {e:?}")))?
        {
            let completion = retirement
                .pending
                .try_complete()
                .map_err(|e| TrapError::Hypervisor(format!("extent complete {gpa:#x}: {e:?}")))?;
            self.extents.reclaim(&completion);
        }
        let stale_keys: Vec<u64> = self.page_perms.range(gpa..end).map(|(k, _)| *k).collect();
        for key in stale_keys {
            self.page_perms.remove(&key);
        }
        self.lookup_cache.invalidate_perms();
        self.lookup_cache.invalidate_windows();
        self.bump_tlb_generation();
        let (ticket, _unmap) = self.core.begin_unmap(mapping).map_err(|reason| {
            TrapError::Hypervisor(format!("soft window unmap refused: {reason:?}"))
        })?;
        match self.core.finish_unmap(ticket, BackendResult::Done) {
            Ok(Some(host)) => Ok(host),
            Ok(None) => Err(TrapError::Hypervisor(format!(
                "soft window unmap returned no host at {:#x}",
                extent.ipa()
            ))),
            Err(refused) => soft_carrier_broken(format_args!(
                "soft unmap ticket refused at once: {:?}",
                refused.reason
            )),
        }
    }

    /// Retire the window at exactly `extent`; an unpinned window's host
    /// backing drops here, a pinned one's when its last pin returns.
    fn remove_window(&mut self, extent: GpaExtent) -> Result<(), TrapError> {
        self.retire_window(extent).map(drop)
    }
}

// SAFETY: an installed window's `WindowHost` keeps its host backing mapped
// over exactly the window's GPA range until the window is unmapped or the
// carrier drops. `frame_host` answers only a non-empty span one installed
// `HostAccess::ReadWrite` window covers (bytes this carrier owns, host
// readable and writable); `retained_metadata` answers only a whole
// `HostAccess::RetainedMetadata` window inside the EL1 dynamic metadata
// aperture, which EL1 maps identity (kernel VA = GPA). Pin-only aliases
// and opaque external windows are never answered.
unsafe impl carrick_hal::fork_stock::frame_venue::ForkFrameVenue for SoftStage2 {
    fn frame_host(&self, frame: FrameGpa, len: usize) -> Option<NonNull<u8>> {
        if len == 0 {
            return None;
        }
        let window = self.window_for_range(frame.raw(), len)?;
        if window.access != HostAccess::ReadWrite {
            return None;
        }
        NonNull::new(self.host_ptr(frame.raw(), len)?)
    }

    fn retained_metadata(
        &self,
        address: carrick_guest_arch::KernelVa,
        len: usize,
    ) -> Option<(NonNull<u8>, u64, usize)> {
        if len == 0 {
            return None;
        }
        let window = self.window_for_range(address.raw(), len)?;
        if window.access != HostAccess::RetainedMetadata {
            return None;
        }
        let span = usize::try_from(window.end.checked_sub(window.start)?).ok()?;
        carrick_aarch64::carrier_custody::el1_dynamic_metadata_holds(window.start, span)
            .then_some((window.host, window.start, span))
    }
}

/// Host file backing parameters for [`SoftStage2::map_file_alias`].
#[derive(Debug, Clone, Copy)]
pub struct FileAliasSpec {
    pub raw_fd: libc::c_int,
    pub offset: libc::off_t,
    pub host_prot: libc::c_int,
    pub sharing: HostAliasSharing,
    pub perms: MemPerms,
}

impl SoftStage2 {
    /// Map a host file backing into stage-2 `[gpa, gpa + len)`.
    pub fn map_file_alias(
        &mut self,
        gpa: u64,
        len: u64,
        spec: FileAliasSpec,
    ) -> Result<(), TrapError> {
        let FileAliasSpec {
            raw_fd,
            offset,
            host_prot,
            sharing,
            perms,
        } = spec;
        let guest_len = self
            .geometry
            .align_up_guest(len)
            .filter(|v| *v > 0)
            .ok_or_else(|| TrapError::Hypervisor(format!("invalid file alias length {len:#x}")))?;
        let end = gpa
            .checked_add(guest_len)
            .ok_or_else(|| TrapError::Hypervisor("file alias GPA overflow".to_owned()))?;
        let extent = Self::checked_window_extent(gpa, end)?;

        let host_len_u64 = self
            .geometry
            .align_up_host(guest_len)
            .ok_or_else(|| TrapError::Hypervisor("file alias host length overflow".to_owned()))?;
        let mapped_len = usize::try_from(host_len_u64)
            .map_err(|_| TrapError::Hypervisor("file alias exceeds host usize".to_owned()))?;

        let offset_u64 = u64::try_from(offset)
            .map_err(|_| TrapError::Hypervisor(format!("negative file alias offset {offset}")))?;
        let shared = sharing.is_shared();

        // When a 16 KiB/64 KiB host runs a 4 KiB-offset private file segment,
        // `mmap` rejects the unaligned offset; materialize into an owned anonymous
        // mapping via `pread` so 4 KiB guest page geometry remains exact.
        if !shared && !offset_u64.is_multiple_of(self.geometry.host_backing_granule) {
            let ptr = self.map_owned_anonymous(gpa, guest_len, perms, false)?;
            let mut read_total = 0usize;
            let target_len = usize::try_from(guest_len).unwrap_or(mapped_len);
            while read_total < target_len {
                let cur_off = offset
                    .saturating_add(libc::off_t::try_from(read_total).unwrap_or(libc::off_t::MAX));
                // SAFETY: `ptr` points to `mapped_len >= target_len` writable bytes.
                let n = unsafe {
                    libc::pread(
                        raw_fd,
                        ptr.as_ptr().add(read_total).cast(),
                        target_len - read_total,
                        cur_off,
                    )
                };
                if n < 0 {
                    let err = OsError::last("soft stage-2 pread unaligned alias");
                    let _ = self.unmap_stage2(gpa, guest_len);
                    return Err(err.into());
                }
                if n == 0 {
                    break;
                }
                read_total += n as usize;
            }
            return Ok(());
        }

        let (flags, prot) = match sharing {
            HostAliasSharing::Shared => (libc::MAP_SHARED, host_prot),
            HostAliasSharing::Private => (libc::MAP_PRIVATE, libc::PROT_READ | libc::PROT_WRITE),
        };
        // SAFETY: `raw_fd` is a valid open descriptor owned by the caller across `mmap`.
        let raw = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                mapped_len,
                prot,
                flags,
                raw_fd,
                offset,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(OsError::last("soft stage-2 file mmap").into());
        }
        let base = NonNull::new(raw.cast::<u8>())
            .ok_or_else(|| TrapError::Hypervisor("file mmap returned null".to_owned()))?;
        let backing = WindowBacking::from_owned_mmap(OwnedMmapAlloc { base, mapped_len });
        let access = match sharing {
            HostAliasSharing::Shared => HostAccess::of_shared_alias(host_prot),
            HostAliasSharing::Private => HostAccess::ReadWrite,
        };
        let shared_object = shared
            .then(|| carrick_host::futex_key::shared_file_key_base(raw_fd))
            .flatten()
            .map(|identity| SharedFileObject {
                identity,
                offset: offset_u64,
            });
        self.install_window(
            extent,
            base,
            WindowHost {
                default_perms: perms,
                shared,
                shared_object,
                access,
                _backing: backing,
            },
        )?;
        self.install_code_record(extent)
    }

    /// Map caller-retained external host memory into stage-2 `[gpa, gpa + len)`.
    ///
    /// # Safety
    ///
    /// `host` must point to at least `len` bytes of valid memory that remains
    /// live until `unmap_stage2` or `SoftStage2` drop.
    pub unsafe fn map_external_stage2(
        &mut self,
        gpa: u64,
        host: NonNull<u8>,
        len: u64,
        perms: MemPerms,
        shared: bool,
    ) -> Result<(), TrapError> {
        // SAFETY: the caller's contract is this function's.
        unsafe { self.map_external_window(gpa, host, len, perms, shared, HostAccess::Opaque) }
    }

    /// [`Self::map_external_stage2`] with the window's host access.
    ///
    /// # Safety
    ///
    /// As for [`Self::map_external_stage2`]; and for
    /// [`HostAccess::RetainedMetadata`], `host` is readable and writable
    /// retained ABI storage.
    unsafe fn map_external_window(
        &mut self,
        gpa: u64,
        host: NonNull<u8>,
        len: u64,
        perms: MemPerms,
        shared: bool,
        access: HostAccess,
    ) -> Result<(), TrapError> {
        let guest_len = self
            .geometry
            .align_up_guest(len)
            .filter(|v| *v > 0)
            .ok_or_else(|| {
                TrapError::Hypervisor(format!("invalid external stage-2 len {len:#x}"))
            })?;
        let end = gpa
            .checked_add(guest_len)
            .ok_or_else(|| TrapError::Hypervisor("external stage-2 GPA overflow".to_owned()))?;
        let extent = Self::checked_window_extent(gpa, end)?;
        self.install_window(
            extent,
            host,
            WindowHost {
                default_perms: perms,
                shared,
                shared_object: None,
                access,
                _backing: WindowBacking::External,
            },
        )?;
        self.install_code_record(extent)
    }

    /// Update stage-2 permissions on 4 KiB logical frames in `[gpa, gpa + len)`.
    pub fn protect_stage2(&mut self, gpa: u64, len: u64, perms: MemPerms) -> Result<(), TrapError> {
        if len == 0 {
            return Ok(());
        }
        let end = gpa
            .checked_add(len)
            .ok_or_else(|| TrapError::Hypervisor("protect_stage2 overflow".to_owned()))?;
        if !gpa.is_multiple_of(GUEST_PAGE_BYTES) || !end.is_multiple_of(GUEST_PAGE_BYTES) {
            return Err(TrapError::Hypervisor(format!(
                "unaligned protect_stage2 {gpa:#x}..{end:#x}"
            )));
        }
        let len_usize = usize::try_from(len)
            .map_err(|_| TrapError::Hypervisor("protect_stage2 len overflow".to_owned()))?;
        let window_default = self
            .window_for_range(gpa, len_usize)
            .ok_or_else(|| {
                TrapError::Hypervisor(format!("protect_stage2 {gpa:#x}..{end:#x} unmapped"))
            })?
            .default_perms;
        let mut frame = gpa;
        while frame < end {
            if !perms.exec {
                let _ = self
                    .extents
                    .invalidate_host_written_page(FrameGpa::new(frame), OWNER);
            }
            if perms == window_default {
                self.page_perms.remove(&frame);
            } else {
                self.page_perms.insert(frame, perms);
            }
            frame += GUEST_PAGE_BYTES;
        }
        self.lookup_cache.invalidate_perms();
        self.bump_tlb_generation();
        Ok(())
    }

    /// Retire an exact stage-2 window starting at `gpa`.
    pub fn unmap_stage2(&mut self, gpa: u64, len: u64) -> Result<(), TrapError> {
        let Some(window) = self
            .window_for_range(gpa, 0)
            .filter(|window| window.start == gpa)
        else {
            return Err(TrapError::Hypervisor(format!(
                "unmap_stage2: no window at {gpa:#x}"
            )));
        };
        let expected_end = gpa
            .checked_add(len)
            .ok_or_else(|| TrapError::Hypervisor("unmap_stage2 overflow".to_owned()))?;
        if window.end != expected_end {
            return Err(TrapError::Hypervisor(format!(
                "unmap_stage2: partial window unmap {gpa:#x}..{expected_end:#x} vs {:#x}..{:#x}",
                window.start, window.end
            )));
        }
        let extent = Self::checked_window_extent(window.start, window.end)?;
        if self.retain_for_inheritors(extent) {
            return Ok(());
        }
        self.retire_code_record(gpa)?;
        let stale_keys: Vec<u64> = self
            .page_perms
            .range(gpa..expected_end)
            .map(|(k, _)| *k)
            .collect();
        for key in stale_keys {
            self.page_perms.remove(&key);
        }
        self.lookup_cache.invalidate_perms();
        self.lookup_cache.invalidate_windows();
        let prev_dyn = self.host_shared.dynamic_publication_count();
        self.host_shared
            .unregister_range(window.start, window.end - window.start);
        let cur_dyn = self.host_shared.dynamic_publication_count();
        self.bump_tlb_generation_by(prev_dyn.saturating_sub(cur_dyn).saturating_add(1));
        self.remove_window(extent)
    }

    /// Retire `[gpa, gpa + len)` from stage 2, splitting or trimming any window
    /// that only partly overlaps the unmapped range and immediately releasing
    /// retired GPA extents and whole host pages.
    pub fn unmap_stage2_range(&mut self, gpa: u64, len: u64) -> Result<(), TrapError> {
        let Some((end, overlapping)) = self.stage2_cut(gpa, len)? else {
            return Ok(());
        };
        self.cut_live_windows(gpa, end, overlapping)
    }

    /// Validate a stage-2 cut of `[gpa, gpa + len)` without changing
    /// anything: the live windows it reaches, and its end, or `None` for an
    /// empty cut. Refused, before anything changes, when it is unaligned or
    /// cuts part of a pinned window. [`Self::unmap_stage2_range`] runs this
    /// same check; a caller that edits other state before the cut runs it
    /// first, so a refusal leaves that state untouched too.
    pub(crate) fn stage2_cut(
        &self,
        gpa: u64,
        len: u64,
    ) -> Result<Option<(u64, Vec<GpaExtent>)>, TrapError> {
        if len == 0 {
            return Ok(None);
        }
        let end = gpa
            .checked_add(len)
            .ok_or_else(|| TrapError::Hypervisor("unmap_stage2_range overflow".to_owned()))?;
        if !gpa.is_multiple_of(GUEST_PAGE_BYTES) || !end.is_multiple_of(GUEST_PAGE_BYTES) {
            return Err(TrapError::Hypervisor(format!(
                "unaligned unmap_stage2_range {gpa:#x}..{end:#x}"
            )));
        }
        // O(log N) fast path: when `[gpa, end)` lies inside a single installed window
        // (the common case for host-alias retirement), avoid scanning unrelated windows.
        let overlapping: Vec<GpaExtent> = match self.core.installed_at_or_below(gpa) {
            Some(view) if view.extent.end() >= end => vec![view.extent],
            _ => self
                .core
                .reserved_extents()
                .filter(|ext| ext.end() > gpa && ext.ipa() < end)
                .collect(),
        };
        // A window already retired under a fork pin is not reachable and has
        // nothing left to retire. A pinned live window retires whole or not
        // at all: its backing cannot be split under the pin, so a partial
        // cut is refused before anything changes. A pin isolates its span
        // into a window of its own first (`SoftStage2::pin_frame`, #4128),
        // so a page pin never meets a partial cut; only a cut through a
        // multi-page span one pin names (a structural copy's) is refused.
        let mut live = Vec::with_capacity(overlapping.len());
        for extent in overlapping {
            let Some(pins) = self
                .core
                .live_extent_at(extent.ipa())
                .filter(|view| view.extent == extent)
                .map(|view| view.pins)
            else {
                continue;
            };
            if pins != 0 && (gpa > extent.ipa() || end < extent.end()) {
                return Err(TrapError::Hypervisor(format!(
                    "unmap_stage2_range {gpa:#x}..{end:#x} cuts pinned window {:#x}..{:#x}",
                    extent.ipa(),
                    extent.end()
                )));
            }
            live.push(extent);
        }
        Ok(Some((end, live)))
    }

    /// Cut `[gpa, end)` out of the live windows [`Self::stage2_cut`] admitted.
    fn cut_live_windows(
        &mut self,
        gpa: u64,
        end: u64,
        overlapping: Vec<GpaExtent>,
    ) -> Result<(), TrapError> {
        let host_granule = usize::try_from(self.geometry.host_backing_granule)
            .map_err(|_| TrapError::Hypervisor("host granule exceeds usize".to_owned()))?;
        if !overlapping.is_empty() {
            let prev_dyn = self.host_shared.dynamic_publication_count();
            self.host_shared.unregister_range(gpa, end - gpa);
            let cur_dyn = self.host_shared.dynamic_publication_count();
            self.bump_tlb_generation_by(prev_dyn.saturating_sub(cur_dyn).saturating_add(1));
        }
        for extent in overlapping {
            // A window fork children map shared is pinned, so the cut covers
            // it whole (`stage2_cut`); it stays as it is for them.
            if self.retain_for_inheritors(extent) {
                continue;
            }
            let win_start = extent.ipa();
            let win_end = extent.end();
            let cut_start = gpa.max(win_start);
            let cut_end = end.min(win_end);
            let guest_len = usize::try_from(win_end - win_start).map_err(|_| {
                TrapError::Hypervisor("stage-2 window exceeds host usize".to_owned())
            })?;
            let cut_start_off = usize::try_from(cut_start - win_start).map_err(|_| {
                TrapError::Hypervisor("stage-2 cut start exceeds host usize".to_owned())
            })?;
            let cut_end_off = usize::try_from(cut_end - win_start).map_err(|_| {
                TrapError::Hypervisor("stage-2 cut end exceeds host usize".to_owned())
            })?;
            self.retire_code_record(win_start)?;
            let stale_keys: Vec<u64> = self
                .page_perms
                .range(cut_start..cut_end)
                .map(|(k, _)| *k)
                .collect();
            for key in stale_keys {
                self.page_perms.remove(&key);
            }
            self.lookup_cache.invalidate_perms();
            let WindowRetirement::Unmapped {
                host_ptr: old_ptr,
                host: old_host,
            } = self.retire_window(extent)?
            else {
                // Pinned and cut whole (a partial cut was refused above):
                // nothing survives to reinstall.
                continue;
            };
            let template = WindowTemplate::of(&old_host);
            let SplitBacking { left, right } = old_host._backing.split_and_drop(
                old_ptr,
                guest_len,
                cut_start_off,
                cut_end_off,
                host_granule,
            );
            if let Some(left) = left {
                let left_extent = Self::checked_window_extent(win_start, cut_start)?;
                self.reinstall_survivor(left_extent, left, template);
            }
            if let Some(right) = right {
                let right_extent = Self::checked_window_extent(cut_end, win_end)?;
                self.reinstall_survivor(
                    right_extent,
                    right,
                    template.advance_shared(cut_end_off as u64),
                );
            }
        }
        Ok(())
    }

    /// Remove the code-generation record of the window starting at
    /// `win_start`, completing its retirement at once (the soft carrier has
    /// no translated block in flight across a stage-2 edit).
    fn retire_code_record(&mut self, win_start: u64) -> Result<(), TrapError> {
        self.lookup_cache.invalidate_windows();
        if let Some(retirement) = self
            .extents
            .remove(FrameGpa::new(win_start), None)
            .map_err(|e| TrapError::Hypervisor(format!("extent remove {win_start:#x}: {e:?}")))?
        {
            let completion = retirement.pending.try_complete().map_err(|e| {
                TrapError::Hypervisor(format!("extent complete {win_start:#x}: {e:?}"))
            })?;
            self.extents.reclaim(&completion);
        }
        Ok(())
    }

    /// Reinstall one survivor of a window this carrier just took out of the
    /// core, with the window's own permissions, sharing and host access.
    /// The range was the window's a moment ago, so a refusal is a broken
    /// invariant.
    fn reinstall_survivor(
        &mut self,
        extent: GpaExtent,
        slice: BackingSlice,
        template: WindowTemplate,
    ) {
        let BackingSlice { host_ptr, backing } = slice;
        if let Err(err) = self
            .install_window(extent, host_ptr, template.host(backing))
            .and_then(|()| self.install_code_record(extent))
        {
            soft_carrier_broken(format_args!(
                "reinstalling survivor {:#x}..{:#x} after a split failed: {err}",
                extent.ipa(),
                extent.end()
            ));
        }
    }

    #[cfg(test)]
    fn host_mmap_bytes(&self) -> usize {
        self.core
            .reserved_extents()
            .filter_map(|ext| self.core.installed_at_or_below(ext.ipa()))
            .map(|view| view.host._backing.host_mmap_bytes())
            .sum()
    }

    /// Total stage-2 GPA bytes currently occupied inside the soft alias arena
    /// `[SOFT_ALIAS_GPA_BASE, SOFT_ALIAS_GPA_LIMIT)`.
    #[must_use]
    pub fn alias_arena_occupied_bytes(&self) -> u64 {
        self.core
            .reserved_extents()
            .filter(|ext| ext.end() > SOFT_ALIAS_GPA_BASE && ext.ipa() < SOFT_ALIAS_GPA_LIMIT)
            .map(|ext| {
                let start = ext.ipa().max(SOFT_ALIAS_GPA_BASE);
                let end = ext.end().min(SOFT_ALIAS_GPA_LIMIT);
                end.saturating_sub(start)
            })
            .sum()
    }

    #[must_use]
    pub fn host_ptr(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        let window = self.window_for_range(gpa, len)?;
        let offset = usize::try_from(gpa - window.start).ok()?;
        // SAFETY: `window_for_range` verified `[gpa, gpa + len)` lies within `window`.
        Some(unsafe { window.host.as_ptr().add(offset) })
    }

    #[must_use]
    pub fn shared_futex_location(&self, gpa: u64, len: usize) -> Option<SharedFutexLocation> {
        let window = self.window_for_range(gpa, len)?;
        if !window.shared {
            return None;
        }
        let delta = gpa - window.start;
        let offset = usize::try_from(delta).ok()?;
        // SAFETY: `window_for_range` verified `[gpa, gpa + len)` lies within `window`.
        let word = unsafe { window.host.as_ptr().add(offset) } as usize;
        if let Some(object) = window.shared_object
            && let Some(file_offset) = object.offset.checked_add(delta)
        {
            let waiter_key =
                carrick_host::futex_key::shared_futex_waiter_key(object.identity, file_offset);
            return Some(SharedFutexLocation::File {
                word: HostVa::new(word),
                identity: object.identity,
                offset: file_offset,
                waiter_key,
            });
        }
        Some(SharedFutexLocation::Direct {
            word: HostVa::new(word),
            waiter_key: word,
        })
    }

    pub fn read_gpa_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), TrapError> {
        if dst.is_empty() {
            return Ok(());
        }
        if let Some((field_gpa, field_width)) = self.host_shared.overlaps_any_atomic(gpa, dst.len())
        {
            return Err(TrapError::Hypervisor(format!(
                "soft stage-2: raw read_gpa_bytes {gpa:#x}+{} overlaps host-shared atomic word {field_gpa:#x} ({field_width:?})",
                dst.len()
            )));
        }
        let src = self.host_ptr(gpa, dst.len()).ok_or_else(|| {
            TrapError::Hypervisor(format!(
                "soft stage-2: read_gpa {gpa:#x}+{} unmapped",
                dst.len()
            ))
        })?;
        // SAFETY: `host_ptr` verified `dst.len()` readable bytes in one live
        // window; no byte overlaps a host-shared atomic word; the granule
        // stripe lock(s) order against concurrent writers.
        self.granules.with_read_range(gpa, dst.len(), || unsafe {
            core::ptr::copy_nonoverlapping(src.cast_const(), dst.as_mut_ptr(), dst.len());
        });
        Ok(())
    }

    /// Host-side write to guest physical memory; revokes `ExtentTable` code
    /// generations for every touched 4 KiB frame and invalidates overlapping
    /// exact-granule exclusive watches before returning. Refuses any range
    /// overlapping a registered host-shared atomic ABI word.
    pub fn write_gpa_bytes(&mut self, gpa: u64, bytes: &[u8]) -> Result<(), TrapError> {
        if bytes.is_empty() {
            return Ok(());
        }
        if let Some((field_gpa, field_width)) =
            self.host_shared.overlaps_any_atomic(gpa, bytes.len())
        {
            return Err(TrapError::Hypervisor(format!(
                "soft stage-2: raw write_gpa_bytes {gpa:#x}+{} overlaps host-shared atomic word {field_gpa:#x} ({field_width:?})",
                bytes.len()
            )));
        }
        let end = gpa
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| TrapError::Hypervisor("soft stage-2: write_gpa overflow".to_owned()))?;
        let dst = self.host_ptr(gpa, bytes.len()).ok_or_else(|| {
            TrapError::Hypervisor(format!(
                "soft stage-2: write_gpa {gpa:#x}+{} unmapped",
                bytes.len()
            ))
        })?;
        let first = gpa & !(GUEST_PAGE_BYTES - 1);
        let last = (end - 1) & !(GUEST_PAGE_BYTES - 1);
        let mut frame = first;
        while frame <= last {
            self.extents
                .invalidate_host_written_page(FrameGpa::new(frame), OWNER)
                .map_err(|e| {
                    TrapError::Hypervisor(format!(
                        "soft stage-2: invalidate code frame {frame:#x}: {e:?}"
                    ))
                })?;
            frame += GUEST_PAGE_BYTES;
        }
        // SAFETY: `host_ptr` verified `bytes.len()` writable bytes in one live
        // window; no byte overlaps a host-shared atomic word; `with_write_range`
        // invalidates any open guest exclusive reservation on those exact granules.
        let _ = self
            .granules
            .with_write_range(gpa, bytes.len(), || -> Result<(), ()> {
                unsafe {
                    core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
                }
                Ok(())
            });
        Ok(())
    }

    fn guest_read_with_access(
        &mut self,
        address: VirtualAddress,
        mut bytes: &mut [u8],
        access: Stage2AbortAccess,
    ) -> Result<(), MemoryFault> {
        const { assert!(cfg!(target_endian = "little")) };
        if self.extents.is_terminal() {
            self.last_abort = Some(Stage2Abort {
                gpa: address.0,
                access,
                reason: Stage2AbortReason::Unmapped,
            });
            return Err(MemoryFault { address });
        }
        if bytes.is_empty() {
            return Ok(());
        }
        let Some(end) = address.0.checked_add(bytes.len() as u64) else {
            self.last_abort = Some(Stage2Abort {
                gpa: address.0,
                access,
                reason: Stage2AbortReason::Unmapped,
            });
            return Err(MemoryFault { address });
        };
        // Pre-validate every touched page before classifying or touching memory.
        let mut single_window: Option<Stage2Window> = None;
        let mut check_at = address.0;
        let mut check_rem = bytes.len();
        while check_at < end {
            let frame = check_at & !(GUEST_PAGE_BYTES - 1);
            let offset_in_page = (check_at - frame) as usize;
            let chunk_len = check_rem.min(PAGE_BYTES_USIZE - offset_in_page);
            let Some(window) = self.window_for_range(check_at, chunk_len) else {
                self.last_abort = Some(Stage2Abort {
                    gpa: check_at,
                    access,
                    reason: Stage2AbortReason::Unmapped,
                });
                return Err(MemoryFault {
                    address: VirtualAddress(check_at),
                });
            };
            if check_at == address.0 && end <= frame + GUEST_PAGE_BYTES {
                single_window = Some(window);
            }
            let perms = self.perms_for_frame(window, frame);
            let allowed = match access {
                Stage2AbortAccess::Read => perms.read,
                Stage2AbortAccess::Fetch => perms.read && perms.exec,
                Stage2AbortAccess::Write => perms.write,
            };
            if !allowed {
                self.last_abort = Some(Stage2Abort {
                    gpa: check_at,
                    access,
                    reason: Stage2AbortReason::PermissionDenied,
                });
                return Err(MemoryFault {
                    address: VirtualAddress(check_at),
                });
            }
            check_at += chunk_len as u64;
            check_rem -= chunk_len;
        }

        match self.host_shared.classify(address.0, bytes.len()) {
            HostSharedAccess::WidthMismatch {
                field_gpa,
                field_width,
            } => {
                self.last_abort = Some(Stage2Abort {
                    gpa: address.0,
                    access,
                    reason: Stage2AbortReason::HostSharedWidthMismatch {
                        access_bytes: bytes.len(),
                        field_gpa,
                        field_width,
                    },
                });
                return Err(MemoryFault { address });
            }
            HostSharedAccess::Atomic { field_gpa, width } => {
                let window = match single_window {
                    Some(window) => window,
                    None => self
                        .window_for_range(address.0, bytes.len())
                        .ok_or(MemoryFault { address })?,
                };
                let win_offset = (address.0 - window.start) as usize;
                // SAFETY: `window_for_range` verified `bytes.len()` live bytes.
                let src = unsafe { window.host.as_ptr().add(win_offset).cast_const() };
                if !(src as usize).is_multiple_of(width.bytes()) {
                    self.last_abort = Some(Stage2Abort {
                        gpa: address.0,
                        access,
                        reason: Stage2AbortReason::HostSharedWidthMismatch {
                            access_bytes: bytes.len(),
                            field_gpa,
                            field_width: width,
                        },
                    });
                    return Err(MemoryFault { address });
                }
                // SAFETY: `classify` proved exact field GPA and width, and host
                // alignment was checked above.
                let val = unsafe {
                    host_shared_atomic_load(src, to_atomic_width(width), AtomicOrdering::Relaxed)
                };
                bytes.copy_from_slice(&val.to_le_bytes()[..bytes.len()]);
                return Ok(());
            }
            HostSharedAccess::NonAtomic => {}
        }

        let mut at = address.0;
        while at < end {
            let frame = at & !(GUEST_PAGE_BYTES - 1);
            let offset_in_page = (at - frame) as usize;
            let chunk_len = bytes.len().min(PAGE_BYTES_USIZE - offset_in_page);
            let Some(window) = (if at == address.0 { single_window } else { None })
                .or_else(|| self.window_for_range(at, chunk_len))
            else {
                self.last_abort = Some(Stage2Abort {
                    gpa: at,
                    access,
                    reason: Stage2AbortReason::Unmapped,
                });
                return Err(MemoryFault {
                    address: VirtualAddress(at),
                });
            };
            let win_offset = (at - window.start) as usize;
            let src = unsafe { window.host.as_ptr().add(win_offset).cast_const() };
            // SAFETY: `window_for_range` verified `chunk_len` live bytes from
            // `win_offset`; no byte overlaps a host-shared atomic word; the
            // granule stripe lock(s) establish happens-before against every
            // concurrent guest writer on those granules, and naturally aligned
            // 4-byte reads use relaxed `AtomicU32` so a `MAP_SHARED` futex word
            // stays same-width with `shared_futex_location`.
            self.granules.with_read_range(at, chunk_len, || unsafe {
                if chunk_len == 4 && (src as usize).is_multiple_of(4) {
                    let v = (&*src.cast::<AtomicU32>()).load(Ordering::Relaxed);
                    bytes[..4].copy_from_slice(&v.to_ne_bytes());
                } else {
                    core::ptr::copy_nonoverlapping(src, bytes.as_mut_ptr(), chunk_len);
                }
            });
            bytes = &mut bytes[chunk_len..];
            at += chunk_len as u64;
        }
        Ok(())
    }

    /// Validate stage-2 mapping, natural alignment, permissions, host-pointer
    /// alignment, and exact host-shared ABI field width for a scalar atomic or
    /// exclusive access of `size` bytes, invalidating code tracking on the
    /// target frame only when requested and only after every validation passes.
    /// The granule table's in-place `LoadExclusive` of `shape` at `address`,
    /// from the frame `prepare_*_access` resolved it to and its host address
    /// `ptr`. A table refusal (a frame that does not back `address`, or a
    /// misaligned cell) is a fault, never a token.
    fn exclusive_load_in_frame(
        &self,
        address: VirtualAddress,
        ptr: *mut u8,
        frame: FrameGpa,
        shape: ExclusiveShape,
    ) -> Result<(ExclusiveValue, ExclusiveToken), MemoryFault> {
        let page = ptr
            .wrapping_sub((address.0 % GUEST_PAGE_BYTES) as usize)
            .cast::<[u8; PAGE_BYTES_USIZE]>();
        let page = core::ptr::NonNull::new(page).ok_or(MemoryFault { address })?;
        // SAFETY: `prepare_*_access` resolved `address` to `frame` and its
        // mapped host address `ptr` in this stage 2, whose backing stays
        // mapped while `&self` is borrowed; `page` is that frame's 4 KiB host
        // page. Every concurrent writer of guest exclusive memory takes this
        // granule table's stripe lock, and host-shared ABI words never reach
        // here (they take the unprovable path).
        let backing = unsafe { carrick_softmmu::ExclusiveFrame::new(frame, page) };
        self.granules
            .exclusive_load(address.0, &backing, shape)
            .ok_or(MemoryFault { address })
    }

    fn prepare_atomic_access(
        &mut self,
        address: VirtualAddress,
        size: usize,
        require_read: bool,
        require_write: bool,
        invalidate_code: bool,
    ) -> Result<(*mut u8, FrameGpa, Option<HostSharedAtomicWidth>), MemoryFault> {
        let primary_access = if require_write {
            Stage2AbortAccess::Write
        } else {
            Stage2AbortAccess::Read
        };
        if self.extents.is_terminal() || !address.0.is_multiple_of(size as u64) {
            self.last_abort = Some(Stage2Abort {
                gpa: address.0,
                access: primary_access,
                reason: Stage2AbortReason::Unmapped,
            });
            return Err(MemoryFault { address });
        }
        let Some(window) = self.window_for_range(address.0, size) else {
            self.last_abort = Some(Stage2Abort {
                gpa: address.0,
                access: primary_access,
                reason: Stage2AbortReason::Unmapped,
            });
            return Err(MemoryFault { address });
        };
        let frame = address.0 & !(GUEST_PAGE_BYTES - 1);
        let perms = self.perms_for_frame(window, frame);
        if require_write && !perms.write {
            self.last_abort = Some(Stage2Abort {
                gpa: address.0,
                access: Stage2AbortAccess::Write,
                reason: Stage2AbortReason::PermissionDenied,
            });
            return Err(MemoryFault { address });
        }
        if require_read && !perms.read {
            self.last_abort = Some(Stage2Abort {
                gpa: address.0,
                access: Stage2AbortAccess::Read,
                reason: Stage2AbortReason::PermissionDenied,
            });
            return Err(MemoryFault { address });
        }
        let win_offset = (address.0 - window.start) as usize;
        // SAFETY: `window_for_range` verified `size` live bytes starting at `win_offset`.
        let ptr = unsafe { window.host.as_ptr().add(win_offset) };
        if !(ptr as usize).is_multiple_of(size) {
            self.last_abort = Some(Stage2Abort {
                gpa: address.0,
                access: primary_access,
                reason: Stage2AbortReason::Unmapped,
            });
            return Err(MemoryFault { address });
        }
        let shared_width = match self.host_shared.classify(address.0, size) {
            HostSharedAccess::NonAtomic => None,
            HostSharedAccess::Atomic { width, .. } => Some(width),
            HostSharedAccess::WidthMismatch {
                field_gpa,
                field_width,
            } => {
                self.last_abort = Some(Stage2Abort {
                    gpa: address.0,
                    access: primary_access,
                    reason: Stage2AbortReason::HostSharedWidthMismatch {
                        access_bytes: size,
                        field_gpa,
                        field_width,
                    },
                });
                return Err(MemoryFault { address });
            }
        };
        let frame_gpa = FrameGpa::new(frame);
        if invalidate_code {
            self.invalidate_code_on_write(frame_gpa)
                .map_err(|()| MemoryFault { address })?;
        }
        Ok((ptr, frame_gpa, shared_width))
    }

    /// Validate an exclusive pair (`PairU64` = 2×U32, `PairU128` = 2×U64) by
    /// checking alignment/mapping/permissions on the full pair and classifying
    /// each half independently against the typed `HostSharedAbiTable` BEFORE
    /// reading, writing, or invalidating code.
    fn prepare_exclusive_pair_access(
        &mut self,
        address: VirtualAddress,
        half: AtomicWidth,
        require_read: bool,
        require_write: bool,
    ) -> Result<(*mut u8, FrameGpa, [Option<HostSharedAtomicWidth>; 2]), MemoryFault> {
        let half_bytes = half.bytes();
        let total = half_bytes * 2;
        let primary_access = if require_write {
            Stage2AbortAccess::Write
        } else {
            Stage2AbortAccess::Read
        };
        if self.extents.is_terminal() || !address.0.is_multiple_of(total as u64) {
            self.last_abort = Some(Stage2Abort {
                gpa: address.0,
                access: primary_access,
                reason: Stage2AbortReason::Unmapped,
            });
            return Err(MemoryFault { address });
        }
        let Some(window) = self.window_for_range(address.0, total) else {
            self.last_abort = Some(Stage2Abort {
                gpa: address.0,
                access: primary_access,
                reason: Stage2AbortReason::Unmapped,
            });
            return Err(MemoryFault { address });
        };
        let frame = address.0 & !(GUEST_PAGE_BYTES - 1);
        let perms = self.perms_for_frame(window, frame);
        if require_write && !perms.write {
            self.last_abort = Some(Stage2Abort {
                gpa: address.0,
                access: Stage2AbortAccess::Write,
                reason: Stage2AbortReason::PermissionDenied,
            });
            return Err(MemoryFault { address });
        }
        if require_read && !perms.read {
            self.last_abort = Some(Stage2Abort {
                gpa: address.0,
                access: Stage2AbortAccess::Read,
                reason: Stage2AbortReason::PermissionDenied,
            });
            return Err(MemoryFault { address });
        }
        let win_offset = (address.0 - window.start) as usize;
        // SAFETY: `window_for_range` verified `total` live bytes starting at `win_offset`.
        let ptr = unsafe { window.host.as_ptr().add(win_offset) };
        if !(ptr as usize).is_multiple_of(half_bytes) {
            self.last_abort = Some(Stage2Abort {
                gpa: address.0,
                access: primary_access,
                reason: Stage2AbortReason::Unmapped,
            });
            return Err(MemoryFault { address });
        }
        let mut widths = [None; 2];
        for (i, slot) in widths.iter_mut().enumerate() {
            let half_gpa = address.0 + (i * half_bytes) as u64;
            match self.host_shared.classify(half_gpa, half_bytes) {
                HostSharedAccess::NonAtomic => *slot = None,
                HostSharedAccess::Atomic { width, .. } => *slot = Some(width),
                HostSharedAccess::WidthMismatch {
                    field_gpa,
                    field_width,
                } => {
                    self.last_abort = Some(Stage2Abort {
                        gpa: address.0,
                        access: primary_access,
                        reason: Stage2AbortReason::HostSharedWidthMismatch {
                            access_bytes: total,
                            field_gpa,
                            field_width,
                        },
                    });
                    return Err(MemoryFault { address });
                }
            }
        }
        Ok((ptr, FrameGpa::new(frame), widths))
    }
    /// Resolve one 4 KiB frame into a pinned [`carrick_softmmu::InlineRamPage`]
    /// bound to lifetime `'m`.
    ///
    /// # Safety
    /// Caller must guarantee that `self` cannot be unmapped, permission-downgraded,
    /// or dropped for the entire lifetime `'m`, and that no conflicting host
    /// mutable alias exists to any loaned writable frame during `'m`.
    unsafe fn inline_ram_page_pinned<'m>(
        &self,
        frame: FrameGpa,
        writable: bool,
    ) -> Option<carrick_softmmu::InlineRamPage<'m>> {
        if self.extents.is_terminal()
            || self.tlb_generation() == 0
            || !frame.raw().is_multiple_of(GUEST_PAGE_BYTES)
            || self.host_shared.frame_has_host_shared(frame.raw())
        {
            return None;
        }
        let (win, perms, code_state) = if writable {
            let (win, perms, code_state) = self.frame_code_entry(frame)?;
            (win, perms, Some(code_state))
        } else {
            let win = self.window_for_range(frame.raw(), PAGE_BYTES_USIZE)?;
            let perms = self.perms_for_frame(win, frame.raw());
            (win, perms, None)
        };
        let off = usize::try_from(frame.raw() - win.start).ok()?;
        // SAFETY: `window_for_range` verified a full 4 KiB page inside `win`,
        // `win.host` is non-null, and the caller upholds the `'m` pinning
        // invariant above.
        let ptr = unsafe {
            core::ptr::NonNull::new_unchecked(
                win.host
                    .as_ptr()
                    .add(off)
                    .cast::<[u8; carrick_softmmu::PAGE_SIZE_4K_USIZE]>(),
            )
        };
        if writable {
            if !perms.write || !matches!(code_state, Some(CachedCodeState::Data)) {
                return None;
            }
            // SAFETY: verified `perms.write`, authenticated non-code page,
            // `!is_terminal`, and 4 KiB in-bounds backing pinned for `'m`.
            Some(unsafe { carrick_softmmu::InlineRamPage::from_pinned_read_write(ptr) })
        } else {
            if !perms.read {
                return None;
            }
            // SAFETY: verified `perms.read`, `!is_terminal`, and 4 KiB
            // in-bounds backing pinned for `'m`. Read requests always yield a
            // read-only loan that cannot populate a write plane.
            Some(unsafe { carrick_softmmu::InlineRamPage::from_pinned_read_only(ptr) })
        }
    }
}

fn atomic_load_ordering(ordering: AtomicOrdering) -> Ordering {
    match ordering {
        AtomicOrdering::Relaxed | AtomicOrdering::Release => Ordering::Relaxed,
        AtomicOrdering::Acquire | AtomicOrdering::AcqRel => Ordering::Acquire,
    }
}

fn atomic_store_ordering(ordering: AtomicOrdering) -> Ordering {
    match ordering {
        AtomicOrdering::Relaxed | AtomicOrdering::Acquire => Ordering::Relaxed,
        AtomicOrdering::Release | AtomicOrdering::AcqRel => Ordering::Release,
    }
}

fn atomic_rmw_ordering(ordering: AtomicOrdering) -> Ordering {
    match ordering {
        AtomicOrdering::Relaxed => Ordering::Relaxed,
        AtomicOrdering::Acquire => Ordering::Acquire,
        AtomicOrdering::Release => Ordering::Release,
        AtomicOrdering::AcqRel => Ordering::AcqRel,
    }
}

/// Read a naturally aligned `width`-byte scalar from `GuestExclusive` memory
/// while holding its `ExclusiveGranuleTable` stripe lock. Uses `AtomicU32` for
/// 4-byte accesses so `MAP_SHARED` futex reads stay same-width with host
/// `shared_futex_location`; all other widths use plain little-endian copies
/// strictly synchronized by the granule lock (zero mixed-size atomic overlap).
unsafe fn guest_locked_read_scalar(ptr: *const u8, width: AtomicWidth) -> u64 {
    unsafe {
        match width {
            AtomicWidth::U32 => u64::from((&*ptr.cast::<AtomicU32>()).load(Ordering::Relaxed)),
            _ => {
                let mut buf = [0u8; 8];
                core::ptr::copy_nonoverlapping(ptr, buf.as_mut_ptr(), width.bytes());
                u64::from_le_bytes(buf)
            }
        }
    }
}

/// Write a naturally aligned `width`-byte scalar to `GuestExclusive` memory
/// while holding its `ExclusiveGranuleTable` stripe lock.
unsafe fn guest_locked_write_scalar(ptr: *mut u8, width: AtomicWidth, value: u64) {
    unsafe {
        match width {
            AtomicWidth::U32 => (&*ptr.cast::<AtomicU32>()).store(value as u32, Ordering::Relaxed),
            _ => {
                let bytes = value.to_le_bytes();
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, width.bytes());
            }
        }
    }
}

/// Execute one same-width scalar atomic load on `HostSharedAbi` memory.
unsafe fn host_shared_atomic_load(
    ptr: *const u8,
    width: AtomicWidth,
    ordering: AtomicOrdering,
) -> u64 {
    let ord = atomic_load_ordering(ordering);
    unsafe {
        match width {
            AtomicWidth::U8 => u64::from((&*ptr.cast::<AtomicU8>()).load(ord)),
            AtomicWidth::U16 => u64::from((&*ptr.cast::<AtomicU16>()).load(ord)),
            AtomicWidth::U32 => u64::from((&*ptr.cast::<AtomicU32>()).load(ord)),
            AtomicWidth::U64 => (&*ptr.cast::<AtomicU64>()).load(ord),
        }
    }
}

/// Execute one same-width scalar atomic store on `HostSharedAbi` memory.
unsafe fn host_shared_atomic_store(
    ptr: *mut u8,
    width: AtomicWidth,
    value: u64,
    ordering: AtomicOrdering,
) {
    let ord = atomic_store_ordering(ordering);
    unsafe {
        match width {
            AtomicWidth::U8 => (&*ptr.cast::<AtomicU8>()).store(value as u8, ord),
            AtomicWidth::U16 => (&*ptr.cast::<AtomicU16>()).store(value as u16, ord),
            AtomicWidth::U32 => (&*ptr.cast::<AtomicU32>()).store(value as u32, ord),
            AtomicWidth::U64 => (&*ptr.cast::<AtomicU64>()).store(value, ord),
        }
    }
}

/// Execute one same-width scalar CAS on `HostSharedAbi` memory, returning the
/// previous zero-extended value observed in memory.
unsafe fn host_shared_atomic_cas(
    ptr: *mut u8,
    width: AtomicWidth,
    expected: u64,
    desired: u64,
    success: AtomicOrdering,
    failure: AtomicOrdering,
) -> u64 {
    let succ = atomic_rmw_ordering(success);
    let fail = atomic_load_ordering(failure);
    unsafe {
        match width {
            AtomicWidth::U8 => {
                let old = match (&*ptr.cast::<AtomicU8>()).compare_exchange(
                    expected as u8,
                    desired as u8,
                    succ,
                    fail,
                ) {
                    Ok(v) | Err(v) => v,
                };
                u64::from(old)
            }
            AtomicWidth::U16 => {
                let old = match (&*ptr.cast::<AtomicU16>()).compare_exchange(
                    expected as u16,
                    desired as u16,
                    succ,
                    fail,
                ) {
                    Ok(v) | Err(v) => v,
                };
                u64::from(old)
            }
            AtomicWidth::U32 => {
                let old = match (&*ptr.cast::<AtomicU32>()).compare_exchange(
                    expected as u32,
                    desired as u32,
                    succ,
                    fail,
                ) {
                    Ok(v) | Err(v) => v,
                };
                u64::from(old)
            }
            AtomicWidth::U64 => {
                match (&*ptr.cast::<AtomicU64>()).compare_exchange(expected, desired, succ, fail) {
                    Ok(v) | Err(v) => v,
                }
            }
        }
    }
}

/// Execute one same-width ARMv8.1 LSE RMW operation on `HostSharedAbi` memory
/// without ever retyping or widening the atomic access.
unsafe fn host_shared_atomic_rmw(
    ptr: *mut u8,
    width: AtomicWidth,
    op: AtomicRmwOp,
    operand: u64,
    ordering: AtomicOrdering,
) -> u64 {
    let ord = atomic_rmw_ordering(ordering);
    let fail_ord = atomic_load_ordering(ordering);
    unsafe {
        match width {
            AtomicWidth::U8 => {
                let a = &*ptr.cast::<AtomicU8>();
                let v = operand as u8;
                u64::from(match op {
                    AtomicRmwOp::Add => a.fetch_add(v, ord),
                    AtomicRmwOp::Clear => a.fetch_and(!v, ord),
                    AtomicRmwOp::Xor => a.fetch_xor(v, ord),
                    AtomicRmwOp::Set => a.fetch_or(v, ord),
                    AtomicRmwOp::Swap => a.swap(v, ord),
                    AtomicRmwOp::Umax => a.fetch_max(v, ord),
                    AtomicRmwOp::Umin => a.fetch_min(v, ord),
                    AtomicRmwOp::Smax | AtomicRmwOp::Smin => {
                        let mut cur = a.load(Ordering::Relaxed);
                        loop {
                            let next =
                                apply_atomic_rmw(AtomicWidth::U8, op, u64::from(cur), operand)
                                    as u8;
                            match a.compare_exchange_weak(cur, next, ord, fail_ord) {
                                Ok(old) => break old,
                                Err(observed) => cur = observed,
                            }
                        }
                    }
                })
            }
            AtomicWidth::U16 => {
                let a = &*ptr.cast::<AtomicU16>();
                let v = operand as u16;
                u64::from(match op {
                    AtomicRmwOp::Add => a.fetch_add(v, ord),
                    AtomicRmwOp::Clear => a.fetch_and(!v, ord),
                    AtomicRmwOp::Xor => a.fetch_xor(v, ord),
                    AtomicRmwOp::Set => a.fetch_or(v, ord),
                    AtomicRmwOp::Swap => a.swap(v, ord),
                    AtomicRmwOp::Umax => a.fetch_max(v, ord),
                    AtomicRmwOp::Umin => a.fetch_min(v, ord),
                    AtomicRmwOp::Smax | AtomicRmwOp::Smin => {
                        let mut cur = a.load(Ordering::Relaxed);
                        loop {
                            let next =
                                apply_atomic_rmw(AtomicWidth::U16, op, u64::from(cur), operand)
                                    as u16;
                            match a.compare_exchange_weak(cur, next, ord, fail_ord) {
                                Ok(old) => break old,
                                Err(observed) => cur = observed,
                            }
                        }
                    }
                })
            }
            AtomicWidth::U32 => {
                let a = &*ptr.cast::<AtomicU32>();
                let v = operand as u32;
                u64::from(match op {
                    AtomicRmwOp::Add => a.fetch_add(v, ord),
                    AtomicRmwOp::Clear => a.fetch_and(!v, ord),
                    AtomicRmwOp::Xor => a.fetch_xor(v, ord),
                    AtomicRmwOp::Set => a.fetch_or(v, ord),
                    AtomicRmwOp::Swap => a.swap(v, ord),
                    AtomicRmwOp::Umax => a.fetch_max(v, ord),
                    AtomicRmwOp::Umin => a.fetch_min(v, ord),
                    AtomicRmwOp::Smax | AtomicRmwOp::Smin => {
                        let mut cur = a.load(Ordering::Relaxed);
                        loop {
                            let next =
                                apply_atomic_rmw(AtomicWidth::U32, op, u64::from(cur), operand)
                                    as u32;
                            match a.compare_exchange_weak(cur, next, ord, fail_ord) {
                                Ok(old) => break old,
                                Err(observed) => cur = observed,
                            }
                        }
                    }
                })
            }
            AtomicWidth::U64 => {
                let a = &*ptr.cast::<AtomicU64>();
                match op {
                    AtomicRmwOp::Add => a.fetch_add(operand, ord),
                    AtomicRmwOp::Clear => a.fetch_and(!operand, ord),
                    AtomicRmwOp::Xor => a.fetch_xor(operand, ord),
                    AtomicRmwOp::Set => a.fetch_or(operand, ord),
                    AtomicRmwOp::Swap => a.swap(operand, ord),
                    AtomicRmwOp::Umax => a.fetch_max(operand, ord),
                    AtomicRmwOp::Umin => a.fetch_min(operand, ord),
                    AtomicRmwOp::Smax | AtomicRmwOp::Smin => {
                        let mut cur = a.load(Ordering::Relaxed);
                        loop {
                            let next = apply_atomic_rmw(AtomicWidth::U64, op, cur, operand);
                            match a.compare_exchange_weak(cur, next, ord, fail_ord) {
                                Ok(old) => break old,
                                Err(observed) => cur = observed,
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Private rank-2 run view over `&'run mut SoftStage2`.
///
/// Implements ONLY [`InlineRunMemory<'run>`] (never `GuestMemory`, never
/// `mark_code_page`, `unmap_stage2_range`, `protect_stage2`, or
/// `&mut SoftStage2`), so no frame loaned through `inline_ram_page_for_run`
/// can be unmapped, permission-downgraded, or transitioned from non-code to
/// code-tracked during `'run`.
struct SoftStage2RunView<'run>(&'run mut SoftStage2);

impl<'run> InlineRunMemory<'run> for SoftStage2RunView<'run> {
    fn stage1_is_local(&self) -> bool {
        self.0.stage1_is_local()
    }

    fn code_cache_domain(&self) -> Option<carrick_softmmu::ExtentTableId> {
        self.0.code_cache_domain()
    }

    fn code_epoch(&self) -> u64 {
        self.0.code_epoch()
    }

    fn tlb_generation(&self) -> u64 {
        self.0.tlb_generation()
    }

    fn record_tlbi(&mut self) {
        self.0.record_tlbi();
    }

    fn read(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.0.read(address, bytes)
    }

    fn fetch(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.0.fetch(address, bytes)
    }

    fn write(&mut self, address: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
        self.0.write(address, bytes)
    }

    fn atomic_load(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        self.0.atomic_load(address, width, ordering)
    }

    fn atomic_store(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        value: u64,
        ordering: AtomicOrdering,
    ) -> Result<(), MemoryFault> {
        self.0.atomic_store(address, width, value, ordering)
    }

    fn atomic_compare_exchange_value(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        expected: u64,
        desired: u64,
        success: AtomicOrdering,
        failure: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        self.0
            .atomic_compare_exchange_value(address, width, expected, desired, success, failure)
    }

    fn atomic_rmw(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        op: AtomicRmwOp,
        operand: u64,
        ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        self.0.atomic_rmw(address, width, op, operand, ordering)
    }

    fn exclusive_load(
        &mut self,
        address: VirtualAddress,
        shape: ExclusiveShape,
        ordering: AtomicOrdering,
    ) -> Result<(ExclusiveValue, ExclusiveToken), MemoryFault> {
        self.0.exclusive_load(address, shape, ordering)
    }

    fn exclusive_store(
        &mut self,
        address: VirtualAddress,
        token: ExclusiveToken,
        shape: ExclusiveShape,
        value: ExclusiveValue,
        ordering: AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        self.0
            .exclusive_store(address, token, shape, value, ordering)
    }

    fn invalidate_code_frame(&mut self, frame: FrameGpa) -> Result<bool, MemoryFault> {
        self.0.invalidate_code_frame(frame)
    }

    fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
        self.0.code_generation(frame)
    }

    fn inline_ram_page_for_run(
        &self,
        frame: FrameGpa,
        writable: bool,
    ) -> Option<carrick_softmmu::InlineRamPage<'run>> {
        // SAFETY: `SoftStage2RunView<'run>` holds `&'run mut SoftStage2`
        // privately for the entire rank-2 `enter_inline_run` scope `'run` and
        // exposes no unmap, permission-downgrade, or `mark_code_page` methods
        // on `self.0`. Every returned read or write loan therefore remains
        // mapped, permission-valid, and (for writes) non-code-tracked for all
        // of `'run`.
        unsafe { self.0.inline_ram_page_pinned(frame, writable) }
    }
}

impl SoftGuestMemory for SoftStage2 {
    fn stage1_is_local(&self) -> bool {
        true
    }

    /// Every write to guest RAM that can change code advances the frame's
    /// generation in this inventory: guest stores, `write_gpa_bytes`, and
    /// `publish_user_executable` for each new EL0-executable leaf. Removing
    /// execute permission and retiring a window clear the frame as well.
    fn code_cache_domain(&self) -> Option<carrick_softmmu::ExtentTableId> {
        Some(self.extents.identity())
    }

    fn code_epoch(&self) -> u64 {
        self.extents.code_epoch()
    }

    fn tlb_generation(&self) -> u64 {
        if self.extents.is_terminal() || self.tlb_generation == 0 {
            0
        } else {
            self.tlb_generation
                .checked_add(self.host_shared.dynamic_publication_count())
                .unwrap_or(0)
        }
    }

    fn record_tlbi(&mut self) {
        self.bump_tlb_generation();
    }

    fn read(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.guest_read_with_access(address, bytes, Stage2AbortAccess::Read)
    }

    fn fetch(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.guest_read_with_access(address, bytes, Stage2AbortAccess::Fetch)
    }

    fn write(&mut self, address: VirtualAddress, mut bytes: &[u8]) -> Result<(), MemoryFault> {
        if self.extents.is_terminal() {
            self.last_abort = Some(Stage2Abort {
                gpa: address.0,
                access: Stage2AbortAccess::Write,
                reason: Stage2AbortReason::Unmapped,
            });
            return Err(MemoryFault { address });
        }
        if bytes.is_empty() {
            return Ok(());
        }
        let Some(end) = address.0.checked_add(bytes.len() as u64) else {
            self.last_abort = Some(Stage2Abort {
                gpa: address.0,
                access: Stage2AbortAccess::Write,
                reason: Stage2AbortReason::Unmapped,
            });
            return Err(MemoryFault { address });
        };
        let first = address.0 & !(GUEST_PAGE_BYTES - 1);
        let last = (end - 1) & !(GUEST_PAGE_BYTES - 1);
        let mut single_window: Option<Stage2Window> = None;
        let mut frame = first;
        while frame <= last {
            let fault_at = address.0.max(frame);
            let Some(window) = self.window_for_range(fault_at, 1) else {
                self.last_abort = Some(Stage2Abort {
                    gpa: fault_at,
                    access: Stage2AbortAccess::Write,
                    reason: Stage2AbortReason::Unmapped,
                });
                return Err(MemoryFault {
                    address: VirtualAddress(fault_at),
                });
            };
            if first == last && end <= window.end {
                single_window = Some(window);
            }
            if !self.perms_for_frame(window, frame).write {
                self.last_abort = Some(Stage2Abort {
                    gpa: fault_at,
                    access: Stage2AbortAccess::Write,
                    reason: Stage2AbortReason::PermissionDenied,
                });
                return Err(MemoryFault {
                    address: VirtualAddress(fault_at),
                });
            }
            frame += GUEST_PAGE_BYTES;
        }
        // Classify against the exact host-shared ABI field table BEFORE
        // invalidating any code page or mutating any byte.
        match self.host_shared.classify(address.0, bytes.len()) {
            HostSharedAccess::WidthMismatch {
                field_gpa,
                field_width,
            } => {
                self.last_abort = Some(Stage2Abort {
                    gpa: address.0,
                    access: Stage2AbortAccess::Write,
                    reason: Stage2AbortReason::HostSharedWidthMismatch {
                        access_bytes: bytes.len(),
                        field_gpa,
                        field_width,
                    },
                });
                return Err(MemoryFault { address });
            }
            HostSharedAccess::Atomic { field_gpa, width } => {
                const { assert!(cfg!(target_endian = "little")) };
                let window = match single_window {
                    Some(window) => window,
                    None => self
                        .window_for_range(address.0, bytes.len())
                        .ok_or(MemoryFault { address })?,
                };
                let win_offset = (address.0 - window.start) as usize;
                let dst = unsafe { window.host.as_ptr().add(win_offset) };
                if !(dst as usize).is_multiple_of(width.bytes()) {
                    self.last_abort = Some(Stage2Abort {
                        gpa: address.0,
                        access: Stage2AbortAccess::Write,
                        reason: Stage2AbortReason::HostSharedWidthMismatch {
                            access_bytes: bytes.len(),
                            field_gpa,
                            field_width: width,
                        },
                    });
                    return Err(MemoryFault { address });
                }
                self.invalidate_code_on_write(FrameGpa::new(first))
                    .map_err(|()| MemoryFault { address })?;
                let mut raw = [0u8; 8];
                raw[..bytes.len()].copy_from_slice(bytes);
                let val = u64::from_le_bytes(raw);
                // SAFETY: permissions, exact field GPA/width, and alignment
                // were validated above.
                unsafe {
                    host_shared_atomic_store(
                        dst,
                        to_atomic_width(width),
                        val,
                        AtomicOrdering::Relaxed,
                    );
                }
                self.granules.bump_write_range(address.0, width.bytes());
                return Ok(());
            }
            HostSharedAccess::NonAtomic => {}
        }

        let mut frame = first;
        while frame <= last {
            self.invalidate_code_on_write(FrameGpa::new(frame))
                .map_err(|()| MemoryFault {
                    address: VirtualAddress(address.0.max(frame)),
                })?;
            frame += GUEST_PAGE_BYTES;
        }
        let mut at = address.0;
        while at < end {
            let frame_base = at & !(GUEST_PAGE_BYTES - 1);
            let offset_in_page = (at - frame_base) as usize;
            let chunk_len = bytes.len().min(PAGE_BYTES_USIZE - offset_in_page);
            let Some(window) = (if at == address.0 { single_window } else { None })
                .or_else(|| self.window_for_range(at, chunk_len))
            else {
                self.last_abort = Some(Stage2Abort {
                    gpa: at,
                    access: Stage2AbortAccess::Write,
                    reason: Stage2AbortReason::Unmapped,
                });
                return Err(MemoryFault {
                    address: VirtualAddress(at),
                });
            };
            let win_offset = (at - window.start) as usize;
            let dst = unsafe { window.host.as_ptr().add(win_offset) };
            // SAFETY: permissions, bounds, non-overlap with host-shared atomic
            // words, and code invalidation were verified above. The granule
            // stripe lock(s) strictly serialize this write against every
            // concurrent guest reader/writer and invalidate open watches on
            // the touched exact 64-byte granules.
            let _ = self
                .granules
                .with_write_range(at, chunk_len, || -> Result<(), ()> {
                    unsafe {
                        if chunk_len == 4 && (dst as usize).is_multiple_of(4) {
                            let v = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                            (&*dst.cast::<AtomicU32>()).store(v, Ordering::Relaxed);
                        } else {
                            core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, chunk_len);
                        }
                    }
                    Ok(())
                });
            bytes = &bytes[chunk_len..];
            at += chunk_len as u64;
        }
        Ok(())
    }

    fn atomic_load(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        const { assert!(cfg!(target_endian = "little")) };
        let (ptr, _frame, shared) =
            self.prepare_atomic_access(address, width.bytes(), true, false, false)?;
        let value = match shared {
            None => self
                .granules
                .with_read_range(address.0, width.bytes(), || unsafe {
                    guest_locked_read_scalar(ptr.cast_const(), width)
                }),
            Some(field_width) => unsafe {
                host_shared_atomic_load(ptr.cast_const(), to_atomic_width(field_width), ordering)
            },
        };
        Ok(value)
    }

    fn atomic_store(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        value: u64,
        ordering: AtomicOrdering,
    ) -> Result<(), MemoryFault> {
        const { assert!(cfg!(target_endian = "little")) };
        let (ptr, _frame, shared) =
            self.prepare_atomic_access(address, width.bytes(), false, true, true)?;
        match shared {
            None => {
                let _ = self.granules.with_write_range(
                    address.0,
                    width.bytes(),
                    || -> Result<(), ()> {
                        unsafe { guest_locked_write_scalar(ptr, width, value) };
                        Ok(())
                    },
                );
            }
            Some(field_width) => {
                unsafe {
                    host_shared_atomic_store(ptr, to_atomic_width(field_width), value, ordering)
                };
                self.granules.bump_write_range(address.0, width.bytes());
            }
        }
        Ok(())
    }

    fn atomic_compare_exchange_value(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        expected: u64,
        desired: u64,
        success: AtomicOrdering,
        failure: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        const { assert!(cfg!(target_endian = "little")) };
        let (ptr, _frame, shared) =
            self.prepare_atomic_access(address, width.bytes(), true, true, true)?;
        let old = match shared {
            None => {
                let mut observed = 0u64;
                let _ = self.granules.with_write_range(
                    address.0,
                    width.bytes(),
                    || -> Result<(), ()> {
                        let cur = unsafe { guest_locked_read_scalar(ptr.cast_const(), width) };
                        observed = cur;
                        if cur == (expected & width.mask()) {
                            unsafe { guest_locked_write_scalar(ptr, width, desired) };
                        }
                        Ok(())
                    },
                );
                observed
            }
            Some(field_width) => {
                let old = unsafe {
                    host_shared_atomic_cas(
                        ptr,
                        to_atomic_width(field_width),
                        expected,
                        desired,
                        success,
                        failure,
                    )
                };
                self.granules.bump_write_range(address.0, width.bytes());
                old
            }
        };
        Ok(old)
    }

    fn atomic_rmw(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        op: AtomicRmwOp,
        operand: u64,
        ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        const { assert!(cfg!(target_endian = "little")) };
        let (ptr, _frame, shared) =
            self.prepare_atomic_access(address, width.bytes(), true, true, true)?;
        let old = match shared {
            None => {
                let mut prev = 0u64;
                let _ = self.granules.with_write_range(
                    address.0,
                    width.bytes(),
                    || -> Result<(), ()> {
                        let cur = unsafe { guest_locked_read_scalar(ptr.cast_const(), width) };
                        prev = cur;
                        let next = apply_atomic_rmw(width, op, cur, operand);
                        unsafe { guest_locked_write_scalar(ptr, width, next) };
                        Ok(())
                    },
                );
                prev
            }
            Some(field_width) => {
                let old = unsafe {
                    host_shared_atomic_rmw(ptr, to_atomic_width(field_width), op, operand, ordering)
                };
                self.granules.bump_write_range(address.0, width.bytes());
                old
            }
        };
        Ok(old)
    }

    fn exclusive_load(
        &mut self,
        address: VirtualAddress,
        shape: ExclusiveShape,
        ordering: AtomicOrdering,
    ) -> Result<(ExclusiveValue, ExclusiveToken), MemoryFault> {
        const { assert!(cfg!(target_endian = "little")) };
        match shape {
            ExclusiveShape::Scalar(width) => {
                let (ptr, frame, shared) =
                    self.prepare_atomic_access(address, width.bytes(), true, false, false)?;
                match shared {
                    None => self.exclusive_load_in_frame(address, ptr, frame, shape),
                    Some(field_width) => {
                        let value = ExclusiveValue::Scalar(unsafe {
                            host_shared_atomic_load(
                                ptr.cast_const(),
                                to_atomic_width(field_width),
                                ordering,
                            )
                        });
                        Ok((value, ExclusiveToken::unprovable()))
                    }
                }
            }
            ExclusiveShape::PairU64 => {
                let (ptr, frame, [lo_shared, hi_shared]) =
                    self.prepare_exclusive_pair_access(address, AtomicWidth::U32, true, false)?;
                if lo_shared.is_none() && hi_shared.is_none() {
                    self.exclusive_load_in_frame(address, ptr, frame, shape)
                } else {
                    let lo = match lo_shared {
                        Some(w) => unsafe {
                            host_shared_atomic_load(ptr.cast_const(), to_atomic_width(w), ordering)
                                as u32
                        },
                        None => self.granules.with_read_range(address.0, 4, || unsafe {
                            guest_locked_read_scalar(ptr.cast_const(), AtomicWidth::U32)
                        }) as u32,
                    };
                    let hi = match hi_shared {
                        Some(w) => unsafe {
                            host_shared_atomic_load(
                                ptr.add(4).cast_const(),
                                to_atomic_width(w),
                                ordering,
                            ) as u32
                        },
                        None => self.granules.with_read_range(address.0 + 4, 4, || unsafe {
                            guest_locked_read_scalar(ptr.add(4).cast_const(), AtomicWidth::U32)
                        }) as u32,
                    };
                    Ok((
                        ExclusiveValue::PairU64(lo, hi),
                        ExclusiveToken::unprovable(),
                    ))
                }
            }
            ExclusiveShape::PairU128 => {
                let (ptr, frame, [lo_shared, hi_shared]) =
                    self.prepare_exclusive_pair_access(address, AtomicWidth::U64, true, false)?;
                if lo_shared.is_none() && hi_shared.is_none() {
                    self.exclusive_load_in_frame(address, ptr, frame, shape)
                } else {
                    let lo = match lo_shared {
                        Some(w) => unsafe {
                            host_shared_atomic_load(ptr.cast_const(), to_atomic_width(w), ordering)
                        },
                        None => self.granules.with_read_range(address.0, 8, || unsafe {
                            guest_locked_read_scalar(ptr.cast_const(), AtomicWidth::U64)
                        }),
                    };
                    let hi = match hi_shared {
                        Some(w) => unsafe {
                            host_shared_atomic_load(
                                ptr.add(8).cast_const(),
                                to_atomic_width(w),
                                ordering,
                            )
                        },
                        None => self.granules.with_read_range(address.0 + 8, 8, || unsafe {
                            guest_locked_read_scalar(ptr.add(8).cast_const(), AtomicWidth::U64)
                        }),
                    };
                    Ok((
                        ExclusiveValue::PairU128(lo, hi),
                        ExclusiveToken::unprovable(),
                    ))
                }
            }
        }
    }

    fn exclusive_store(
        &mut self,
        address: VirtualAddress,
        token: ExclusiveToken,
        shape: ExclusiveShape,
        value: ExclusiveValue,
        _ordering: AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        const { assert!(cfg!(target_endian = "little")) };
        // Validate mapping, natural alignment, permissions, host alignment, and
        // exact host-shared ABI field widths before attempting commit or
        // touching code generations.
        let (ptr, frame, any_host_shared) = match shape {
            ExclusiveShape::Scalar(width) => {
                let (ptr, frame, shared) =
                    self.prepare_atomic_access(address, width.bytes(), true, true, false)?;
                (ptr, frame, shared.is_some())
            }
            ExclusiveShape::PairU64 => {
                let (ptr, frame, [lo, hi]) =
                    self.prepare_exclusive_pair_access(address, AtomicWidth::U32, true, true)?;
                (ptr, frame, lo.is_some() || hi.is_some())
            }
            ExclusiveShape::PairU128 => {
                let (ptr, frame, [lo, hi]) =
                    self.prepare_exclusive_pair_access(address, AtomicWidth::U64, true, true)?;
                (ptr, frame, lo.is_some() || hi.is_some())
            }
        };
        if any_host_shared {
            return Ok(false);
        }
        let extents = &mut self.extents;
        let committed = self.granules.try_exclusive_commit(address.0, token, || {
            extents
                .invalidate_host_written_page(frame, OWNER)
                .map_err(|_| MemoryFault { address })?;
            match (shape, value) {
                (ExclusiveShape::Scalar(width), ExclusiveValue::Scalar(val)) => unsafe {
                    guest_locked_write_scalar(ptr, width, val);
                },
                (ExclusiveShape::PairU64, ExclusiveValue::PairU64(lo, hi)) => unsafe {
                    guest_locked_write_scalar(ptr, AtomicWidth::U32, u64::from(lo));
                    guest_locked_write_scalar(ptr.add(4), AtomicWidth::U32, u64::from(hi));
                },
                (ExclusiveShape::PairU128, ExclusiveValue::PairU128(lo, hi)) => unsafe {
                    guest_locked_write_scalar(ptr, AtomicWidth::U64, lo);
                    guest_locked_write_scalar(ptr.add(8), AtomicWidth::U64, hi);
                },
                _ => return Ok(()),
            }
            Ok(())
        })?;
        Ok(committed.is_some())
    }

    fn inline_ram_page(
        &self,
        frame: FrameGpa,
        writable: bool,
    ) -> Option<carrick_softmmu::InlineRamPage<'_>> {
        // SAFETY: `&self` borrows `SoftStage2` for the returned loan's
        // lifetime, preventing any `&mut self` unmap, re-protect, or drop while
        // the loan exists.
        unsafe { self.inline_ram_page_pinned(frame, writable) }
    }

    fn enter_inline_run<R>(
        &mut self,
        f: impl for<'a, 'run> FnOnce(&'a mut (dyn InlineRunMemory<'run> + 'a)) -> R,
    ) -> R {
        let mut view = SoftStage2RunView(self);
        f(&mut view)
    }

    fn invalidate_code_frame(&mut self, frame: FrameGpa) -> Result<bool, MemoryFault> {
        if self
            .window_for_range(frame.raw(), PAGE_BYTES_USIZE)
            .is_some()
        {
            self.extents
                .invalidate_host_written_page(frame, OWNER)
                .map_err(|_| MemoryFault {
                    address: VirtualAddress(frame.raw()),
                })?;
        }
        Ok(true)
    }

    fn mark_code_page(&mut self, frame: FrameGpa) -> Option<CodeGeneration> {
        let win = self.window_for_range(frame.raw(), PAGE_BYTES_USIZE)?;
        let perms = self.perms_for_frame(win, frame.raw());
        if !(perms.read && perms.exec) {
            return None;
        }
        let page = self.extents.authenticate_frame(frame, OWNER)?;
        let generation = self.extents.mark_code_page(page, &mut []);
        self.lookup_cache.invalidate_frame(frame.raw());
        (generation != 0).then_some(CodeGeneration(generation))
    }

    fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
        let (_win, perms, code_state) = self.frame_code_entry(frame)?;
        if !(perms.read && perms.exec) {
            return None;
        }
        match code_state {
            CachedCodeState::Code(generation) => Some(generation),
            CachedCodeState::Unchecked
            | CachedCodeState::Unauthenticated
            | CachedCodeState::Data => None,
        }
    }
}

/// Single-borrow carrier state sharing `SoftStage2` between `SoftAarch64Vmm`
/// and every `SoftAarch64Vcpu` seat inside `Aarch64EngineCore`: the borrow,
/// FIFO and hand-off live in [`carrick_softmmu::arbiter::SeatArbiter`]; the
/// retained-metadata grants live beside it, in their own leaf lock.
struct ExclusiveStage2 {
    arbiter: SeatArbiter<SoftStage2, SoftRunSeat>,
    /// The carrier identity of the core inside, fixed for its life.
    carrier: CarrierId,
    /// Dropped after `arbiter`, so the stage 2's external windows over these
    /// backings are gone before they are.
    aperture: SoftAperture,
    /// The carrier's native fork stock and its one ASID allocator, under its
    /// own leaf lock: taken after the stage-2 borrow, before the aperture's.
    fork_stock: fork_stock::SoftForkStock,
}

impl ExclusiveStage2 {
    fn new(stage2: SoftStage2) -> Result<Self, TrapError> {
        let carrier = stage2.core.carrier();
        Ok(Self {
            arbiter: SeatArbiter::new(stage2),
            carrier,
            aperture: SoftAperture::new()?,
            fork_stock: fork_stock::SoftForkStock::new(carrier.raw()),
        })
    }
}

impl Drop for ExclusiveStage2 {
    /// The stock's child custodies hold linear frame pins on this stage 2's
    /// windows. They go back to the core here, under the last borrow, before
    /// the fields drop and the stage 2 ends its generation: a pin still out
    /// then would be V6, a broken invariant (#4102 L6a-2 PR 3).
    fn drop(&mut self) {
        let mut stage2 = self.arbiter.borrow_when_released();
        self.fork_stock.drain_at_teardown(&mut stage2);
    }
}

/// One soft carrier's authority to map retained ABI storage into its EL1
/// dynamic metadata aperture ([`RetainedMetadataMapper`]). It retains its
/// carrier's stage 2, so the EL1 region it names (and every reference the
/// reservation views and publication backing borrow from it) stays mapped
/// for as long as this access lives, as HVF's carrier mappings do.
#[derive(Clone)]
pub struct SoftRetainedMetadata {
    stage2: Arc<ExclusiveStage2>,
    /// The EL1 region's host base, fixed for the stage 2's life: the region
    /// is mapped when the carrier is built and unmapped only when it drops.
    region: NonNull<u8>,
    carrier: CarrierId,
}

// SAFETY: `region` points into the EL1 region the retained `stage2` keeps
// mapped; it is only handed out as a raw base, and every access through it
// synchronizes through the ABI's atomics and locks.
unsafe impl Send for SoftRetainedMetadata {}
unsafe impl Sync for SoftRetainedMetadata {}

impl SoftRetainedMetadata {
    /// How many stage-2 borrowers met another's borrow and waited for its
    /// release ("not now"), over this carrier's life.
    #[must_use]
    pub fn contended_stage2_borrows(&self) -> u64 {
        self.stage2.arbiter.contended()
    }

    /// Borrow the EL1 counters block from this retained soft carrier mapping.
    #[must_use]
    pub fn el1_counters(&self) -> &carrick_el1_abi::Counters {
        // SAFETY: `self.stage2` retains the EL1 region for `&self`'s lifetime,
        // and `Counters` exposes atomic fields for cross-thread reads.
        unsafe {
            &*(self
                .region
                .as_ptr()
                .add(carrick_el1_abi::EL1_COUNTERS_OFFSET as usize)
                as *const carrick_el1_abi::Counters)
        }
    }

    /// Borrow the zone tables from this retained soft carrier mapping.
    #[must_use]
    pub fn zone_tables(&self) -> &carrick_el1_abi::ZoneTables {
        // SAFETY: `self.stage2` retains the EL1 region for `&self`'s lifetime,
        // and `ZoneTables` synchronizes cross-zone reads through atomics.
        unsafe {
            &*(self
                .region
                .as_ptr()
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                as *const carrick_el1_abi::ZoneTables)
        }
    }

    /// Borrow the shared signal ingress queue from this retained soft carrier mapping.
    #[must_use]
    pub fn signal_ingress(&self) -> &carrick_el1_abi::SharedSignalIngressQueue {
        // SAFETY: `self.stage2` retains the EL1 region for `&self`'s lifetime,
        // and `SharedSignalIngressQueue` is synchronized with atomics.
        unsafe {
            &*(self
                .region
                .as_ptr()
                .add(carrick_el1_abi::EL1_SIGNAL_INGRESS_OFFSET as usize)
                as *const carrick_el1_abi::SharedSignalIngressQueue)
        }
    }

    /// Pin a retained metadata range in this carrier's dynamic metadata
    /// aperture, for native-service intake (`RetainedNativeService::take`).
    pub fn pin_metadata_range(
        &self,
        address: u64,
        len: usize,
        alignment: usize,
    ) -> Result<(NonNull<u8>, SoftMetadataPin), MetadataResolutionError> {
        self.stage2.aperture.pin_range(address, len, alignment)
    }

    /// Resolve a typed record in either the retained EL1 bootstrap/heap window
    /// or a live dynamic metadata aperture extent (pinned for the guard's life).
    fn pin_record<T>(&self, address: u64) -> Option<(NonNull<T>, Option<SoftMetadataPin>)> {
        let len = core::mem::size_of::<T>();
        let align = core::mem::align_of::<T>();
        if len == 0 || !align.is_power_of_two() || !address.is_multiple_of(align as u64) {
            return None;
        }
        if address < carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE {
            let offset =
                usize::try_from(address.checked_sub(carrick_el1_abi::EL1_REGION_BASE)?).ok()?;
            if !carrick_aarch64::fork_crossing::fork_custody_in_retained_region(offset, len) {
                return None;
            }
            // SAFETY: `self.stage2` retains `EL1_REGION_SIZE` bytes at
            // `self.region`, and `fork_custody_in_retained_region` verified
            // `offset..offset + len` lies within it.
            let pointer = unsafe { self.region.as_ptr().add(offset) };
            if !(pointer as usize).is_multiple_of(align) {
                return None;
            }
            return NonNull::new(pointer.cast::<T>()).map(|ptr| (ptr, None));
        }
        let (pointer, pin) = self.pin_metadata_range(address, len, align).ok()?;
        Some((pointer.cast::<T>(), Some(pin)))
    }
}

impl carrick_el1_abi::ZoneNamespaceSource for SoftRetainedMetadata {
    fn record_namespace_ids(
        &self,
        control_slot: u64,
        lifecycle_page: u64,
    ) -> Result<Option<carrick_el1_abi::ZoneNamespaceIds>, carrick_el1_abi::ParkedSnapshotBusy>
    {
        if lifecycle_page == 0 {
            return Ok(None);
        }
        let Some((control_ptr, _control_pin)) =
            self.pin_record::<carrick_el1_abi::ThreadControlSlot>(control_slot)
        else {
            return Ok(None);
        };
        let Some((page_ptr, _page_pin)) =
            self.pin_record::<carrick_el1_abi::ThreadLifecyclePage>(lifecycle_page)
        else {
            return Ok(None);
        };
        // SAFETY: `pin_record` proved bounds, alignment, and retained backing
        // for `page_ptr` and `control_ptr` (pinned by `_page_pin`/`_control_pin`
        // or the retained EL1 region), and the accessors perform only atomic loads.
        let page = unsafe { page_ptr.as_ref() };
        let control = unsafe { control_ptr.as_ref() };
        let Some(namespace) = page.visible_namespace() else {
            return Ok(None);
        };
        let Some(member) = control.visible_tid().and_then(core::num::NonZeroU32::new) else {
            return Ok(None);
        };
        let group = page.root_identity().map(|id| id.pid());
        let credentials = control.credentials()?;
        Ok(Some(carrick_el1_abi::ZoneNamespaceIds {
            namespace,
            member,
            group,
            credentials,
        }))
    }
}

/// One retained mapping in its exact soft carrier, by its grant identity.
pub struct SoftRetainedExtent {
    stage2: Weak<ExclusiveStage2>,
    extent: MetadataExtent,
}

impl RetainedMetadataMapper for SoftRetainedMetadata {
    type Extent = SoftRetainedExtent;

    /// The retained region's base: no stage-2 borrow, so it never meets the
    /// running vCPU's.
    fn region(&self) -> Result<NonNull<u8>, MetadataResolutionError> {
        Ok(self.region)
    }

    /// Editing stage 2 needs the borrow: a running vCPU's is "not now", so
    /// this kicks it, waits for its release and maps then.
    fn map_retained(
        &self,
        backing: Arc<dyn RetainedMetadataBacking>,
    ) -> Result<SoftRetainedExtent, MetadataResolutionError> {
        let extent = self
            .stage2
            .arbiter
            .borrow_when_released()
            .map_retained_metadata(&self.stage2.aperture, backing)?;
        Ok(SoftRetainedExtent {
            stage2: Arc::downgrade(&self.stage2),
            extent,
        })
    }
}

impl MetadataExtentResolver for SoftRetainedMetadata {
    type Pin = SoftMetadataPin;

    /// A pin reads only the leaf-locked aperture records, never the
    /// stage-2 borrow, so a running vCPU never makes it "not now".
    fn pin(&self, extent: MetadataExtent) -> Result<SoftMetadataPin, MetadataResolutionError> {
        self.stage2.aperture.pin(extent)
    }
}

/// Soft A64 implementation of [`carrick_el1_abi::CowGrantSettlement`]: settles
/// completed guest COW grants for live native children and the live root MM
/// under host editor exclusion, and releases unused pool entries on MM
/// retirement. Holds a `Weak<ExclusiveStage2>` so the settlement never keeps a
/// retired carrier alive and becomes a safe no-op once the carrier drops.
struct SoftGuestCowSettlement {
    stage2: Weak<ExclusiveStage2>,
    region: NonNull<u8>,
}

// SAFETY: `region` is dereferenced only after `self.stage2.upgrade()` succeeds,
// which retains the mapped EL1 region for the duration of the borrow;
// `CowGrantPool` synchronizes through atomics and `SoftForkStock` through its
// leaf mutex.
unsafe impl Send for SoftGuestCowSettlement {}
unsafe impl Sync for SoftGuestCowSettlement {}

impl SoftGuestCowSettlement {
    fn new(stage2: &Arc<ExclusiveStage2>, region: NonNull<u8>) -> Self {
        Self {
            stage2: Arc::downgrade(stage2),
            region,
        }
    }

    fn with_live_pool<R>(
        &self,
        use_pool: impl FnOnce(&ExclusiveStage2, &carrick_el1_abi::CowGrantPool) -> R,
    ) -> Option<R> {
        let stage2 = self.stage2.upgrade()?;
        let offset = usize::try_from(carrick_el1_abi::EL1_COW_GRANT_POOL_OFFSET).ok()?;
        let end = offset.checked_add(size_of::<carrick_el1_abi::CowGrantPool>())?;
        let len = usize::try_from(EL1_REGION_SIZE).ok()?;
        if end > len {
            return None;
        }
        // SAFETY: `stage2` retains the mapped `EL1_REGION_SIZE` EL1 region for
        // this borrow, and `end <= len`.
        let ptr = unsafe { self.region.as_ptr().add(offset) };
        if !ptr
            .addr()
            .is_multiple_of(align_of::<carrick_el1_abi::CowGrantPool>())
        {
            return None;
        }
        // SAFETY: aligned, initialized `CowGrantPool` inside the live EL1 region.
        let pool = unsafe { &*ptr.cast::<carrick_el1_abi::CowGrantPool>() };
        Some(use_pool(&stage2, pool))
    }
}

impl carrick_el1_abi::CowGrantSettlement for SoftGuestCowSettlement {
    fn settle(&self, excluded: &carrick_aarch64::fork_crossing::ExcludedEditor<'_>) {
        if let Some(Err(error)) = self.with_live_pool(|stage2, pool| {
            fork_stock::settle_soft_guest_cow_completions(&stage2.fork_stock, pool, excluded)
        }) {
            soft_carrier_broken(format_args!("soft COW completion settlement: {error}"));
        }
    }

    fn release(&self, excluded: &carrick_aarch64::fork_crossing::ExcludedEditor<'_>) {
        let _ = self.with_live_pool(|stage2, pool| {
            fork_stock::release_soft_guest_cow_pool(&stage2.fork_stock, pool, excluded);
        });
    }
}

impl CarrierReservationAccess for SoftRetainedMetadata {
    fn carrier_identity(&self) -> NonZeroU64 {
        self.carrier.raw()
    }

    fn guest_cow_settlement(&self) -> Option<Arc<dyn carrick_el1_abi::CowGrantSettlement>> {
        Some(Arc::new(SoftGuestCowSettlement::new(
            &self.stage2,
            self.region,
        )))
    }
}

/// A pin of one retained soft mapping: it holds the mapping's backing, so
/// the bytes stay even after the carrier drops, and its retirement is
/// refused while the pin is out.
pub struct SoftMetadataPin {
    extent: MetadataExtent,
    host: NonNull<u8>,
    _backing: Arc<Arc<dyn RetainedMetadataBacking>>,
}

// SAFETY: the held backing keeps the stable host range allocated; access to
// the bytes synchronizes through the ABI's atomics.
unsafe impl Send for SoftMetadataPin {}
unsafe impl Sync for SoftMetadataPin {}

// SAFETY: `_backing` keeps `host` mapped for the pin's lifetime, and
// the aperture's release refuses while the pin holds the backing.
unsafe impl PinnedMetadataExtent for SoftMetadataPin {
    fn extent(&self) -> MetadataExtent {
        self.extent
    }
    fn host_base(&self) -> NonNull<u8> {
        self.host
    }
}

impl RetainedMetadataExtent for SoftRetainedExtent {
    type Pin = SoftMetadataPin;

    fn pin(&self) -> Result<SoftMetadataPin, MetadataResolutionError> {
        let stage2 = self
            .stage2
            .upgrade()
            .ok_or(MetadataResolutionError::StaleOwner)?;
        stage2.aperture.pin(self.extent)
    }

    /// Unmapping the window needs the stage-2 borrow: a running vCPU's is
    /// "not now", so this kicks it and waits for its release. A pinned
    /// mapping is refused and stays.
    fn try_retire(self) -> Result<(), Self> {
        // A dropped carrier released this mapping and its backing with it.
        let Some(stage2) = self.stage2.upgrade() else {
            return Ok(());
        };
        let mut guard = stage2.arbiter.borrow_when_released();
        if guard
            .retire_retained_metadata(&stage2.aperture, self.extent)
            .is_err()
        {
            drop(guard);
            return Err(self);
        }
        Ok(())
    }
}

/// Lock-free snapshot of a soft AArch64 vCPU's live architectural state,
/// published at every `run_controlled` boundary inside `with_inline_session`
/// so stall reports expose the looping EL1/EL0 PC even when an inline run
/// never exits to the host (#4280).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftLiveCpuSnapshot {
    pub seq: u64,
    pub pc: u64,
    pub pstate: u64,
    pub el: u8,
    pub elr_el1: u64,
    pub esr_el1: u64,
    pub far_el1: u64,
    pub lr: u64,
    pub sp_el0: u64,
    pub sp_el1: u64,
    pub x0: u64,
    pub x1: u64,
    pub x8: u64,
}

impl std::fmt::Display for SoftLiveCpuSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "seq={} pc={:#x} el={} pstate={:#x} elr_el1={:#x} esr_el1={:#x} far_el1={:#x} lr={:#x} sp_el0={:#x} sp_el1={:#x} x0={:#x} x1={:#x} x8={}",
            self.seq,
            self.pc,
            self.el,
            self.pstate,
            self.elr_el1,
            self.esr_el1,
            self.far_el1,
            self.lr,
            self.sp_el0,
            self.sp_el1,
            self.x0,
            self.x1,
            self.x8,
        )
    }
}

/// Seqlock-protected cell written by the single vCPU thread at each
/// `run_controlled` boundary and read non-blocking by the stall reporter.
#[derive(Default)]
struct SoftLiveCpuState {
    seq: AtomicU64,
    pc: AtomicU64,
    pstate: AtomicU64,
    elr_el1: AtomicU64,
    esr_el1: AtomicU64,
    far_el1: AtomicU64,
    lr: AtomicU64,
    sp_el0: AtomicU64,
    sp_el1: AtomicU64,
    x0: AtomicU64,
    x1: AtomicU64,
    x8: AtomicU64,
}

impl SoftLiveCpuState {
    #[inline]
    fn record(&self, cpu: &CpuState) {
        let gpr = |index: u8| {
            Gpr::new(index).map_or(0, |reg| cpu.read_operand(OperandRegister::Gpr(reg)).0)
        };
        let seq = self.seq.load(Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(1), Ordering::Release);
        self.pc.store(cpu.pc.0, Ordering::Relaxed);
        self.pstate.store(cpu.pstate.save().0, Ordering::Relaxed);
        self.elr_el1.store(cpu.el1.elr.0, Ordering::Relaxed);
        self.esr_el1.store(cpu.el1.esr.0, Ordering::Relaxed);
        self.far_el1.store(cpu.el1.far.0, Ordering::Relaxed);
        self.lr.store(gpr(30), Ordering::Relaxed);
        self.sp_el0.store(cpu.sp_el0.0, Ordering::Relaxed);
        self.sp_el1.store(cpu.sp_el1.0, Ordering::Relaxed);
        self.x0.store(gpr(0), Ordering::Relaxed);
        self.x1.store(gpr(1), Ordering::Relaxed);
        self.x8.store(gpr(8), Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(2), Ordering::Release);
    }

    fn snapshot(&self) -> Option<SoftLiveCpuSnapshot> {
        for _ in 0..8 {
            let before = self.seq.load(Ordering::Acquire);
            if before == 0 {
                return None;
            }
            if before & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }
            let pc = self.pc.load(Ordering::Relaxed);
            let pstate = self.pstate.load(Ordering::Relaxed);
            let elr_el1 = self.elr_el1.load(Ordering::Relaxed);
            let esr_el1 = self.esr_el1.load(Ordering::Relaxed);
            let far_el1 = self.far_el1.load(Ordering::Relaxed);
            let lr = self.lr.load(Ordering::Relaxed);
            let sp_el0 = self.sp_el0.load(Ordering::Relaxed);
            let sp_el1 = self.sp_el1.load(Ordering::Relaxed);
            let x0 = self.x0.load(Ordering::Relaxed);
            let x1 = self.x1.load(Ordering::Relaxed);
            let x8 = self.x8.load(Ordering::Relaxed);
            std::sync::atomic::fence(Ordering::Acquire);
            let after = self.seq.load(Ordering::Relaxed);
            if before == after {
                return Some(SoftLiveCpuSnapshot {
                    seq: after,
                    pc,
                    pstate,
                    el: ((pstate >> 2) & 0x3) as u8,
                    elr_el1,
                    esr_el1,
                    far_el1,
                    lr,
                    sp_el0,
                    sp_el1,
                    x0,
                    x1,
                    x8,
                });
            }
        }
        None
    }
}

/// Read-only handle to a soft vCPU's `SoftLiveCpuState`, retained by the
/// carrier's stall reporter so it can inspect the live guest PC without
/// stopping the vCPU (#4280).
#[derive(Clone)]
pub struct SoftLiveCpuObserver(Arc<SoftLiveCpuState>);

impl SoftLiveCpuObserver {
    pub fn snapshot(&self) -> Option<SoftLiveCpuSnapshot> {
        self.0.snapshot()
    }
}

/// One soft vCPU's run seat: the requests its dispatcher services at block
/// boundaries, the SGIs other seats made pending on it, and the wake a WFI
/// parks on.
struct SoftRunSeat {
    control: RunControl,
    /// The seat's `MPIDR_EL1` affinity, fixed when it is seated.
    mpidr: u64,
    /// SGIs (one bit per INTID 0-15) another seat sent this one, not yet
    /// made pending in its redistributor ([`SoftAarch64Vcpu::absorb_sgis`]).
    sgis: AtomicU32,
    parked: Mutex<()>,
    wake: Condvar,
    /// Latest architectural state sampled at `run_controlled` boundaries (#4280).
    live_cpu: Arc<SoftLiveCpuState>,
    /// Hand-offs served by this seat, mirrored for cross-thread witness
    /// epoch binding (#3409).
    #[cfg(any(test, feature = "test-support"))]
    handoffs: AtomicU64,
}

// Attribute requests to the actual issuing thread. A whole-run IRQ census
// includes unrelated senders and coalesces simultaneous requests (#4208).
#[cfg(any(test, feature = "test-support"))]
std::thread_local! {
    static RESCHEDULES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static CANCELLATIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static NOTIFICATIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

impl SoftRunSeat {
    fn new(mpidr: u64) -> Self {
        Self {
            control: RunControl::default(),
            mpidr,
            sgis: AtomicU32::new(0),
            parked: Mutex::new(()),
            wake: Condvar::new(),
            live_cpu: Arc::new(SoftLiveCpuState::default()),
            #[cfg(any(test, feature = "test-support"))]
            handoffs: AtomicU64::new(0),
        }
    }

    /// Request the vCPU leave `run`, and end a WFI park.
    fn kick(&self) {
        #[cfg(any(test, feature = "test-support"))]
        CANCELLATIONS.set(CANCELLATIONS.get() + 1);
        self.control.kick();
        self.ring();
    }

    /// Make SGI `intid` pending on this seat: its redistributor takes it at
    /// the seat's next quantum, and it ends a WFI park (D1.16.2: a pending
    /// interrupt wakes a WFI, masked or not).
    fn raise_sgi(&self, intid: u32) {
        self.sgis.fetch_or(1 << (intid & 0xf), Ordering::Release);
        self.ring();
    }

    /// Publish under the park lock: a parking vCPU either probes what was
    /// published after enrolling or is already waiting for this notify.
    fn ring(&self) {
        drop(self.parked.lock().unwrap_or_else(|p| p.into_inner()));
        self.wake.notify_all();
        #[cfg(any(test, feature = "test-support"))]
        NOTIFICATIONS.set(NOTIFICATIONS.get() + 1);
    }

    /// D1.16.2 WFI: wait until a kick, an SGI from another seat, or
    /// `deadline` (the virtual timer's), whichever is first. Enrol on the
    /// wake, then probe once; a spurious condvar return re-probes.
    fn park(&self, deadline: Option<Instant>) {
        let mut guard = self.parked.lock().unwrap_or_else(|p| p.into_inner());
        while !self.control.requested() && self.sgis.load(Ordering::Acquire) == 0 {
            let now = Instant::now();
            guard = match deadline {
                Some(deadline) if deadline <= now => return,
                Some(deadline) => {
                    self.wake
                        .wait_timeout(guard, deadline - now)
                        .unwrap_or_else(|p| p.into_inner())
                        .0
                }
                None => self.wake.wait(guard).unwrap_or_else(|p| p.into_inner()),
            };
        }
    }
}

impl HandoffSeat for SoftRunSeat {
    fn request_handoff(&self) {
        self.control.request_handoff();
    }

    fn withdraw_handoff(&self) {
        self.control.withdraw_handoff();
    }
}

/// Cross-thread kick handle interrupting `SoftAarch64Vcpu::run` at a block
/// boundary, or in its WFI park.
#[derive(Clone)]
pub struct SoftKickHandle {
    seat: Arc<SoftRunSeat>,
}

impl VcpuKick for SoftKickHandle {
    fn kick(&self) {
        self.seat.kick();
    }
}

impl SoftKickHandle {
    pub(crate) fn reschedule(&self) {
        #[cfg(any(test, feature = "test-support"))]
        RESCHEDULES.set(RESCHEDULES.get() + 1);
        self.seat.control.request_reschedule();
        self.seat.ring();
    }

    /// Make `GIC_KICK_INTID` pending on this seat so the next guest entry
    /// traps into EL1 even if EL0 is spinning without syscalls.
    pub fn raise_kick_sgi(&self) {
        self.seat.raise_sgi(carrick_el1_abi::GIC_KICK_INTID);
    }
}

#[cfg(any(test, feature = "test-support"))]
impl SoftKickHandle {
    /// Scheduling prompts, raw cancellations and park notifications issued
    /// on this host thread. Timer expiry can otherwise mask a missed notify.
    #[doc(hidden)]
    pub fn requests_on_current_thread() -> (u64, u64, u64) {
        (RESCHEDULES.get(), CANCELLATIONS.get(), NOTIFICATIONS.get())
    }

    /// The SGIs (one bit per INTID 0-15) other seats delivered to this seat
    /// that its redistributor has not taken yet: what a witness reads to
    /// order a delivery against the sender's next block (#3409).
    #[doc(hidden)]
    pub fn untaken_sgis(&self) -> u32 {
        self.seat.sgis.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn run_requested(&self) -> bool {
        self.seat.control.requested()
    }

    /// Whether a hand-off request is currently pending on this seat (#3409).
    #[doc(hidden)]
    pub fn handoff_requested(&self) -> bool {
        self.seat.control.handoff_requested()
    }

    /// How many stage-2 hand-offs this seat has served so far (#3409).
    #[doc(hidden)]
    pub fn handoffs(&self) -> u64 {
        self.seat.handoffs.load(Ordering::Acquire)
    }
}

/// The executor's kick for one soft AArch64 carrier CPU.
///
/// The executor creates it before the CPU it stops exists
/// ([`carrick_hal::CarrierCpu::for_current_thread_kick`]), so it names no
/// seat. [`carrick_hal::ArmedKick::arm`] binds it to the entering CPU's run
/// seat and the token's drop unbinds it; it binds one seat at a time. A kick while it is bound sets the
/// seat's `KICK` stop bit, which the block runner reads before every block,
/// the first one included, so an entry after the arm returns
/// [`Aarch64Exit::Kicked`] before any guest instruction retires. A kick while
/// it is unbound reaches no seat: the kicker published its reason first, and
/// the binding goes through the same lock, so the executor's final check
/// after the next arm sees that reason.
#[derive(Clone, Default)]
pub struct SoftA64Kick(Arc<Mutex<Option<SoftKickHandle>>>);

impl SoftA64Kick {
    fn bound(&self) -> std::sync::MutexGuard<'_, Option<SoftKickHandle>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl VcpuKick for SoftA64Kick {
    fn kick(&self) {
        if let Some(seat) = self.bound().as_ref() {
            seat.kick();
        }
    }
}

/// The stage-2 hand-offs a soft vCPU served, how many of them its hand-off
/// rule forced through an open exclusive monitor (each fires
/// `carrick:soft-handoff-forced`, and its guest's STXR fails), and the block
/// boundaries at which an open monitor withheld one (#3392).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HandoffCensus {
    pub handoffs: u64,
    pub forced: u64,
    pub withheld: u64,
}

/// Soft AArch64 vCPU implementing [`carrick_aarch64::Aarch64Vcpu`].
pub struct SoftAarch64Vcpu<X: ExecuteBlock> {
    cpu: CpuState,
    monitor: ExclusiveMonitor,
    executor: X,
    /// Compiled code kept across `run` calls; `None` under
    /// `CARRICK_SOFT_AARCH64_HANDOFF_CACHE=0`.
    code: Option<DispatchCache<X::Code>>,
    stage2: Arc<ExclusiveStage2>,
    seat: Arc<SoftRunSeat>,
    seat_lease: Option<(
        usize,
        Arc<Mutex<[bool; carrick_softmmu::SOFT_VCPU_MEMBERS]>>,
    )>,
    mailbox: Option<MailboxSlot>,
    actlr_el1: u64,
    cpacr_el1: u64,
    tpidrro_pending: AtomicU64,
    tpidrro_dirty: AtomicBool,
    sp_pending: AtomicU64,
    sp_dirty: AtomicBool,
    /// The physical count at this vCPU's boot: its virtual count's offset.
    boot_count: u64,
    block_quantum: u64,
    max_quanta_per_exit: carrick_softmmu::SoftBlockBudget,
    work: RunWork,
    idle_parks: u64,
    #[cfg(feature = "test-support")]
    run_entries: u64,
    #[cfg(feature = "test-support")]
    reschedule_checks: u64,
    /// This vCPU's tenure of the stage-2 borrow, under its hand-off rule.
    tenure: Tenure,
    handoffs: HandoffCensus,
    /// The vCPU has run guest code. Until its first run it caches no
    /// translation: its stage-1 TLB model and block cache start empty.
    ran: bool,
    /// Binds each `carrick_hal::ArmedKick` to this seat (#3669).
    arm: carrick_hal::ArmCell,
}

impl<X: ExecuteBlock> SoftAarch64Vcpu<X> {
    /// Guest-engine work accumulated across every `run` of this vCPU.
    #[must_use]
    pub const fn run_work(&self) -> RunWork {
        self.work
    }

    /// Code kept across `run` calls now, and its high-water mark; `None`
    /// when the handoff cache is off.
    #[must_use]
    pub fn code_residency(&self) -> Option<ResidencyCensus> {
        self.code.as_ref().map(DispatchCache::census)
    }

    /// Memory-exit breakdown accumulated across runs of this vCPU; `None`
    /// when the handoff cache is off.
    #[must_use]
    pub fn memory_exit_census(
        &self,
    ) -> Option<&carrick_softcpu_aarch64::dispatch::MemoryExitCensus> {
        self.code.as_ref().map(DispatchCache::memory_exit_census)
    }

    /// How many times a WFI parked this vCPU's thread.
    #[must_use]
    pub const fn idle_parks(&self) -> u64 {
        self.idle_parks
    }

    /// One scheduler check is unconditional at entry. A recheck within a
    /// run must survive even when a later entry would deliver the same IRQ.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn checked_reschedule_within_run(&self) -> bool {
        self.reschedule_checks > self.run_entries
    }

    /// The stage-2 hand-offs this vCPU served across every `run`.
    #[must_use]
    pub const fn handoff_census(&self) -> HandoffCensus {
        HandoffCensus {
            withheld: self.tenure.withheld(),
            ..self.handoffs
        }
    }

    /// The hand-off rule this vCPU's runs keep the stage-2 borrow under.
    #[must_use]
    pub const fn handoff_rule(&self) -> HandoffRule {
        self.tenure.rule()
    }

    /// Bound one `run` to `max_quanta_per_exit` quanta of `block_quantum`
    /// blocks each, so a witness can reach the bound in a few blocks.
    /// Production keeps the defaults.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_block_bound(&mut self, block_quantum: u64, max_quanta_per_exit: u64) {
        self.block_quantum = block_quantum;
        self.max_quanta_per_exit = carrick_softmmu::SoftBlockBudget::bounded(max_quanta_per_exit);
    }

    /// Cross-thread kick handle interrupting this vCPU's own seat.
    #[must_use]
    pub fn kick_handle(&self) -> SoftKickHandle {
        SoftKickHandle {
            seat: Arc::clone(&self.seat),
        }
    }

    /// Advance the virtual counter to the host's monotonic clock.
    fn sample_counter(&mut self) {
        self.cpu.sample_counter();
    }
}

impl<X: ExecuteBlock + Send> SoftAarch64Vcpu<X>
where
    X::Error: core::fmt::Debug,
{
    /// Route a stopped EL0 vCPU through the EL1 native signal checkpoint.
    pub fn enter_native_signal_checkpoint_el0(&mut self) -> Result<(), TrapError> {
        let mailbox = self
            .mailbox
            .as_mut()
            .ok_or_else(|| TrapError::Hypervisor("soft vCPU has no syscall mailbox".to_owned()))?;
        mailbox
            .publish_native_el0_signal_checkpoint()
            .map_err(|e| {
                TrapError::Hypervisor(format!("aarch64 syscall mailbox protocol error: {e:?}"))
            })?;
        carrick_aarch64::vmm::enter_native_signal_checkpoint_el0(
            self,
            carrick_guest_mem::GuestVa::new(carrick_mem::memory::LINUX_SYSCALL_MAILBOX_BASE),
        )
    }

    fn present_reschedule(&mut self) {
        #[cfg(feature = "test-support")]
        {
            self.reschedule_checks += 1;
        }
        // A host placement queued a thread on this slot, or threads wait here
        // with no slice timer armed (queued while the slot was at a host exit):
        // pend the reschedule SGI and unmask EL0 IRQs, mirroring HVF's run loop
        // (`carrick-vmm-hvf/src/trap.rs`) so a spinning guest thread enters
        // EL1's scheduler IRQ boundary and starts its preemption slice.
        if let (Some(slot), Some(zone)) = (
            self.mailbox_slot()
                .and_then(carrick_el1_abi::SlotId::from_index),
            carrick_el1_abi::zone_tables(),
        ) && carrick_aarch64::owed_kick::take_slot_resched_sgi(zone, slot)
        {
            self.cpu
                .gic
                .set_pending(carrick_el1_abi::GIC_RESCHED_INTID, true);
            if self.cpu.pstate.el == carrick_softcpu_aarch64::state::ExceptionLevel::El0 {
                if !carrick_mem::memory::is_carrick_el0_clock_stub_va(self.cpu.pc.0) {
                    self.cpu.pstate.daif.0 &= !2;
                }
            } else if self.cpu.el1.spsr.0 & 0xf == 0
                && !carrick_mem::memory::is_carrick_el0_clock_stub_va(self.cpu.el1.elr.0)
            {
                self.cpu.el1.spsr.0 &= !(1 << 7);
            }
        }
    }

    /// One `run` on this seat's stage-2 borrow: [`Aarch64Vcpu::run`] clears
    /// the exclusive monitor after it returns.
    fn run_seated(&mut self) -> Result<Aarch64Exit, TrapError> {
        #[cfg(feature = "test-support")]
        {
            self.run_entries += 1;
        }
        self.ran = true;
        self.sync_shared_overrides();
        self.present_reschedule();
        let stage2_owner = Arc::clone(&self.stage2);
        // Move `self.code` into a local before the borrow-epoch loop so
        // `code.with_inline_session(&mut *stage2, ...)` borrows both `code`
        // and `&mut *stage2` inside rank-2 `enter_inline_run` while leaving
        // `self` free for `absorb_sgis` / `sample_counter` / `deliver_sgis`.
        let mut resident = self.code.take();
        let mut discarded: Option<DispatchCache<X::Code>> = None;
        let code = match resident.as_mut() {
            Some(code) => code,
            None => {
                let cache = discarded.get_or_insert_with(DispatchCache::default);
                cache.clear();
                cache
            }
        };
        let mut quanta = 0;
        // Blocks of the current quantum spent by launches an SGI ended: that
        // stop ends the launch, not the quantum, so the run's block bound
        // (`block_quantum * max_quanta_per_exit`) holds however often the
        // guest sends one.
        let mut spent = 0;
        enum SessionOutcome {
            Return(Result<Aarch64Exit, TrapError>),
            Handoff,
            Wfi(Option<std::time::Instant>),
            CheckRootExit,
            ForkStock,
            ForkLifecycleGrant(u64),
            CurrentElPanic {
                x0: u64,
                source_line: u64,
                registers: carrick_el1_abi::ArmEntryFatalRegisters,
            },
            FetchFault(VirtualAddress),
            MemoryFault {
                gpa: u64,
                pc: u64,
            },
        }
        let outcome = (|| -> Result<Aarch64Exit, TrapError> {
            let mut stage2 = stage2_owner.arbiter.borrow_for_run(&self.seat);
            self.tenure.acquire();
            loop {
                let step = code.with_inline_session(&mut *stage2, |session| loop {
                    if self.max_quanta_per_exit.is_exhausted(quanta) {
                        return InlineSessionStep::Done(SessionOutcome::Return(Err(
                            TrapError::UnexpectedExit {
                                reason: format!(
                                    "soft CPU block budget ({}) exhausted at PC={:#x}",
                                    self.block_quantum.saturating_mul(
                                        self.max_quanta_per_exit.bound().unwrap_or(quanta)
                                    ),
                                    self.cpu.pc.0
                                ),
                            },
                        )));
                    }
                    self.absorb_sgis();
                    self.sample_counter();
                    self.seat.live_cpu.record(&self.cpu);
                    let report = match session.run_controlled(
                        &mut self.cpu,
                        &mut self.monitor,
                        &mut self.executor,
                        BlockLimits::default(),
                        self.block_quantum - spent,
                        Controls {
                            control: &self.seat.control,
                            tenure: &mut self.tenure,
                        },
                    ) {
                        SessionRun::MarkCodePage {
                            request,
                            blocks,
                            work,
                        } => {
                            self.seat.live_cpu.record(&self.cpu);
                            self.work.accumulate(work);
                            spent += blocks;
                            return InlineSessionStep::MarkCodePage(request);
                        }
                        SessionRun::Finished(report) => {
                            self.seat.live_cpu.record(&self.cpu);
                            report
                        }
                    };
                    self.work.accumulate(report.work);
                    self.deliver_sgis(&stage2_owner);
                    match report.stop {
                        Stop::Budget => {
                            quanta += 1;
                            spent = 0;
                        }
                        // Guest SGI writes were delivered above (#3409). For a
                        // host placement, check the slot's scheduler debt here.
                        // Both stops keep the borrow and exclusive monitor and
                        // charge the blocks before the stop once.
                        Stop::SgiSent | Stop::Reschedule => {
                            if matches!(report.stop, Stop::Reschedule) {
                                self.present_reschedule();
                            }
                            spent += report.blocks;
                            if spent >= self.block_quantum {
                                quanta += 1;
                                spent = 0;
                            }
                        }
                        Stop::Kicked => {
                            return InlineSessionStep::Done(SessionOutcome::Return(Ok(
                                Aarch64Exit::Kicked,
                            )));
                        }
                        // A hand-off is not a kick (#3392): the borrow goes to the
                        // borrower first in line and this run queues behind it,
                        // inside this `run`, so the engine never sees an exit and
                        // the guest never a kick IRQ. Its SGIs were delivered above,
                        // under the borrow. Giving the borrow up is a context
                        // switch, which may clear the local monitor (D1.7.2), and
                        // is not a quantum.
                        //
                        // The hand-off rule withholds a hand-off while the monitor is
                        // open, up to its `CAP`; one served with it open is forced.
                        Stop::Handoff => {
                            self.handoffs.handoffs += 1;
                            #[cfg(any(test, feature = "test-support"))]
                            self.seat.handoffs.fetch_add(1, Ordering::Release);
                            if self.monitor.is_open() {
                                self.handoffs.forced += 1;
                                carrick_kernel::probes::soft_handoff_forced(
                                    self.seat.mpidr,
                                    u64::from(self.tenure.deferred()),
                                );
                            }
                            self.monitor.clear();
                            return InlineSessionStep::Done(SessionOutcome::Handoff);
                        }
                        // The WFI retired. It completes when the GIC asserts this
                        // PE's IRQ input, masked or not; until then the thread parks
                        // outside the stage-2 borrow for the timer or a kick.
                        Stop::Event {
                            event: Event::Hint(Hint::Wfi),
                            ..
                        } => {
                            self.absorb_sgis();
                            self.sample_counter();
                            if self.cpu.irq_pending() {
                                continue;
                            }
                            let deadline = self
                                .cpu
                                .virtual_timer_deadline()
                                .and_then(|count| self.virtual_clock().counter_instant(count));
                            return InlineSessionStep::Done(SessionOutcome::Wfi(deadline));
                        }
                        Stop::Event {
                            event: Event::Hint(Hint::Wfe),
                            ..
                        } => {
                            return InlineSessionStep::Done(SessionOutcome::Return(Ok(
                                Aarch64Exit::Halt,
                            )));
                        }
                        Stop::Event {
                            event: Event::ProviderExit(exit),
                            ..
                        } => match classify_hvc_immediate(exit.immediate.value()) {
                            HvcImmediateKind::Maintenance | HvcImmediateKind::ServiceReturn => {
                                return InlineSessionStep::Done(SessionOutcome::Return(Ok(
                                    Aarch64Exit::MaintenanceDone,
                                )));
                            }
                            HvcImmediateKind::Kick => {
                                return InlineSessionStep::Done(SessionOutcome::Return(
                                    self.take_el0_kick_boundary().map(|()| Aarch64Exit::Kicked),
                                ));
                            }
                            HvcImmediateKind::Idle => {
                                return InlineSessionStep::Done(SessionOutcome::Return(Ok(
                                    Aarch64Exit::Halt,
                                )));
                            }
                            HvcImmediateKind::MetadataGrant => match self.read_gpr(0) {
                                Err(err) => {
                                    return InlineSessionStep::Done(SessionOutcome::Return(Err(
                                        err,
                                    )));
                                }
                                Ok(x0) if x0 == carrick_el1_abi::GRANT_OP_ROOT_EXIT => {
                                    return InlineSessionStep::Done(SessionOutcome::CheckRootExit);
                                }
                                Ok(x0) if x0 == carrick_el1_abi::GRANT_OP_FORK_STOCK => {
                                    return InlineSessionStep::Done(SessionOutcome::ForkStock);
                                }
                                Ok(x0)
                                    if matches!(
                                        x0,
                                        carrick_el1_abi::GRANT_OP_ROOT_FORK_SEED
                                            | carrick_el1_abi::GRANT_OP_CHILD_RETIRE
                                            | carrick_el1_abi::GRANT_OP_COW_SUPPLY
                                            | carrick_el1_abi::GRANT_OP_WAIT_CHANNEL_WAKE
                                            | carrick_el1_abi::GRANT_OP_CHILD_RECLAIM
                                            | carrick_el1_abi::GRANT_OP_EXEC_ADOPT
                                            | carrick_el1_abi::GRANT_OP_EXEC_SETTLE
                                            | carrick_el1_abi::GRANT_OP_EXEC_CANCEL
                                            | carrick_el1_abi::GRANT_OP_RETURN_SETTLE
                                    ) =>
                                {
                                    return InlineSessionStep::Done(
                                        SessionOutcome::ForkLifecycleGrant(x0),
                                    );
                                }
                                Ok(_) => {
                                    // Single-process soft bring-up does not run a dynamic
                                    // metadata allocator; fail closed with `ERR_DENIED`
                                    // rather than echoing unallocated request arguments.
                                    if let Some(mb) = carrick_el1_abi::metadata_mailbox_host()
                                        && mb.claim_request().is_some()
                                    {
                                        mb.publish_response(
                                            carrick_el1_abi::METADATA_GRANT_ERR_DENIED,
                                            0,
                                            0,
                                            0,
                                        );
                                    }
                                    quanta += 1;
                                }
                            },
                            HvcImmediateKind::SyscallOrFault => {
                                if let Some(mailbox) = self.mailbox.as_mut() {
                                    match mailbox.take_request() {
                                        Ok(Some(req)) => {
                                            // Keep `cpu.el1.esr` synchronized with the
                                            // mailbox's saved syndrome for fault diagnostics.
                                            self.cpu.el1.esr = Syndrome(req.esr);
                                            return InlineSessionStep::Done(
                                                SessionOutcome::Return(Ok(Aarch64Exit::Syscall {
                                                    frame: req.frame,
                                                    resume_pc: req.resume_pc,
                                                    current_guest_sp: Some(req.sp),
                                                })),
                                            );
                                        }
                                        Ok(None) => {}
                                        Err(err) => {
                                            return InlineSessionStep::Done(
                                                SessionOutcome::Return(Err(TrapError::Hypervisor(
                                                    format!(
                                                        "aarch64 syscall mailbox protocol error: {err:?}"
                                                    ),
                                                ))),
                                            );
                                        }
                                    }
                                }
                                let syndrome = self.cpu.el1.esr.0;
                                if decode_el0_sys64_read(syndrome).is_some() {
                                    return InlineSessionStep::Done(SessionOutcome::Return(Ok(
                                        Aarch64Exit::Sys64Read { esr: syndrome },
                                    )));
                                }
                                let fault = (|| -> Result<Aarch64Exit, TrapError> {
                                    Ok(Aarch64Exit::EL0Fault {
                                        syndrome,
                                        elr: self.cpu.el1.elr.0,
                                        far: self.cpu.el1.far.0,
                                        x16: self.read_gpr(16)?,
                                        x17: self.read_gpr(17)?,
                                        x29: self.read_gpr(29)?,
                                        x30: self.read_gpr(30)?,
                                        sp: self.cpu.sp_el0.0,
                                        from_el0_direct: false,
                                    })
                                })();
                                return InlineSessionStep::Done(SessionOutcome::Return(fault));
                            }
                            HvcImmediateKind::CurrentElFault => {
                                let x0 = self.read_gpr(0).unwrap_or(0);
                                if x0 == carrick_el1_abi::PANIC_SENTINEL {
                                    let source_line = self.read_gpr(1).unwrap_or(0);
                                    let registers = carrick_el1_abi::ArmEntryFatalRegisters {
                                        reason: self.read_gpr(2).ok(),
                                        source_location: self.read_gpr(3).ok(),
                                        pc: Some(self.cpu.pc.0),
                                        lr: self.read_gpr(30).ok(),
                                        fp: self.read_gpr(29).ok(),
                                        sp_el0: Some(self.cpu.sp_el0.0),
                                        sp_el1: Some(self.cpu.sp_el1.0),
                                        esr_el1: Some(self.cpu.el1.esr.0),
                                        far_el1: Some(self.cpu.el1.far.0),
                                        elr_el1: Some(self.cpu.el1.elr.0),
                                        spsr_el1: Some(self.cpu.el1.spsr.0),
                                    };
                                    return InlineSessionStep::Done(
                                        SessionOutcome::CurrentElPanic {
                                            x0,
                                            source_line,
                                            registers,
                                        },
                                    );
                                }
                                return InlineSessionStep::Done(SessionOutcome::Return(Err(
                                    TrapError::UnexpectedException {
                                        syndrome: self.cpu.el1.esr.0,
                                        virtual_address: self.cpu.el1.far.0,
                                        physical_address: self.cpu.el1.elr.0,
                                    },
                                )));
                            }
                            HvcImmediateKind::Unknown(imm) => {
                                return InlineSessionStep::Done(SessionOutcome::Return(Err(
                                    TrapError::UnexpectedExit {
                                        reason: format!(
                                            "unallocated HVC #{imm} at PC={:#x} ELR={:#x} ESR={:#x}",
                                            self.cpu.pc.0, self.cpu.el1.elr.0, self.cpu.el1.esr.0
                                        ),
                                    },
                                )));
                            }
                        },
                        Stop::Fetch(va) => {
                            return InlineSessionStep::Done(SessionOutcome::FetchFault(va));
                        }
                        Stop::Event {
                            instruction,
                            event: Event::MemoryFault(fault),
                        } => {
                            return InlineSessionStep::Done(SessionOutcome::MemoryFault {
                                gpa: fault.address.0,
                                pc: instruction.pc().0,
                            });
                        }
                        other => {
                            return InlineSessionStep::Done(SessionOutcome::Return(Err(
                                TrapError::UnexpectedExit {
                                    reason: format!(
                                        "soft CPU stopped: {other:?} at PC={:#x}",
                                        self.cpu.pc.0
                                    ),
                                },
                            )));
                        }
                    }
                });
                match step {
                    SessionOutcome::Return(result) => return result,
                    // `with_inline_session` has dropped and flushed every inline
                    // TLB lease before returning, so releasing `stage2` cannot
                    // leave any borrowed host pointer live.
                    SessionOutcome::Handoff => {
                        drop(stage2);
                        stage2 = stage2_owner.arbiter.borrow_for_run(&self.seat);
                        self.tenure.acquire();
                    }
                    SessionOutcome::Wfi(deadline) => {
                        // The park gives the borrow up: a context switch, which
                        // may clear the local monitor (D1.7.2).
                        drop(stage2);
                        self.monitor.clear();
                        self.idle_parks += 1;
                        self.seat.park(deadline);
                        stage2 = stage2_owner.arbiter.borrow_for_run(&self.seat);
                        self.tenure.acquire();
                    }
                    SessionOutcome::CheckRootExit => {
                        // The in-ring root owner's terminal crossing. A
                        // refused one leaves EL1 to fail closed.
                        let exit = authenticated_root_exit(
                            &stage2,
                            self.read_gpr(1)?,
                            self.read_gpr(2)?,
                            self.cpu.named.ttbr0.0,
                        );
                        self.write_gpr(
                            0,
                            if exit.is_some() {
                                carrick_el1_abi::METADATA_GRANT_SUCCESS
                            } else {
                                carrick_el1_abi::METADATA_GRANT_ERR_DENIED
                            },
                        )?;
                        match exit {
                            Some(exit) => return Ok(exit),
                            None => quanta += 1,
                        }
                    }
                    SessionOutcome::ForkStock => {
                        // The ring's fork-stock crossing (op 3), served on
                        // this carrier's stock under the run's borrow.
                        let reply = fork_stock::service_soft_fork_stock(
                            &mut stage2,
                            &stage2_owner.aperture,
                            &stage2_owner.fork_stock,
                            SOFT_CPU,
                            carrick_guest_arch::KernelVa::new(self.read_gpr(1)?),
                            self.read_gpr(2)?,
                            self.cpu.named.ttbr0.0,
                        )?;
                        self.write_gpr(0, reply)?;
                        quanta += 1;
                    }
                    SessionOutcome::ForkLifecycleGrant(op) => {
                        let args = [
                            self.read_gpr(1)?,
                            self.read_gpr(2)?,
                            self.read_gpr(3)?,
                            self.read_gpr(4)?,
                        ];
                        let reply = fork_stock::service_soft_fork_lifecycle_grant(
                            &mut stage2,
                            &stage2_owner.aperture,
                            &stage2_owner.fork_stock,
                            SOFT_CPU,
                            op,
                            args,
                            self.cpu.named.ttbr0.0,
                            carrick_kernel::el1_zone::wake_exit_wait_channel,
                        )?;
                        for (reg, word) in reply.into_iter().enumerate() {
                            self.write_gpr(reg as u8, word)?;
                        }
                        quanta += 1;
                    }
                    SessionOutcome::CurrentElPanic {
                        x0,
                        source_line,
                        registers,
                    } => {
                        let message = if carrick_el1_abi::is_entry_binding_fatal(x0, source_line) {
                            match soft_entry_binding_fatal(&stage2, registers) {
                                Some(context) => format!("{context}"),
                                None => format!(
                                    "{}",
                                    carrick_el1_abi::ArmEl1FatalReport::EntryUnavailable(
                                        &registers
                                    )
                                ),
                            }
                        } else {
                            format!(
                                "{}",
                                carrick_el1_abi::ArmEl1FatalReport::Panic {
                                    sentinel: x0,
                                    elr_el1: self.cpu.el1.elr.0,
                                    source_line,
                                    source_column: self.read_gpr(2).unwrap_or(0),
                                    publication_detail: self.read_gpr(3).unwrap_or(0),
                                }
                            )
                        };
                        return Err(TrapError::Hypervisor(format!(
                            "{SOFT_A64_EL1_FATAL_PREFIX}{message}"
                        )));
                    }
                    SessionOutcome::FetchFault(va) => {
                        return Err(TrapError::UnexpectedExit {
                            reason: format!(
                                "soft CPU instruction fetch fault at VA={:#x} stage2_abort={:?}",
                                va.0,
                                stage2.last_abort()
                            ),
                        });
                    }
                    SessionOutcome::MemoryFault { gpa, pc } => {
                        return Err(TrapError::UnexpectedExit {
                            reason: format!(
                                "soft CPU stage-2 memory fault at GPA={gpa:#x} PC={pc:#x} abort={:?}",
                                stage2.last_abort()
                            ),
                        });
                    }
                }
            }
        })();
        self.code = resident;
        outcome
    }
}

impl<X: ExecuteBlock> SoftAarch64Vcpu<X> {
    /// Decode the EL1 vector's `hvc #4` kick boundary as HVF does: EL1 has
    /// left its IRQ or signal-check hook with ELR/SPSR_EL1 holding the
    /// interrupted EL0 state, so the kick is served (withdrawn) and that EL0
    /// state becomes the live PC and PSTATE. Left at the vector, the engine
    /// absorbs it as a kick landed inside EL1, re-pends the kick IRQ, and the
    /// guest re-takes it into the same hook and `hvc #4`: a livelock (#3506).
    fn take_el0_kick_boundary(&mut self) -> Result<(), TrapError> {
        let pstate = Pstate::restore(self.cpu.el1.spsr).ok_or_else(|| {
            TrapError::Hypervisor(format!(
                "hvc #4 kick boundary with illegal SPSR_EL1 {:#x} at PC={:#x}",
                self.cpu.el1.spsr.0, self.cpu.pc.0
            ))
        })?;
        if pstate.el != carrick_softcpu_aarch64::state::ExceptionLevel::El0 {
            return Err(TrapError::Hypervisor(format!(
                "hvc #4 kick boundary with a non-EL0 SPSR_EL1 {:#x} at PC={:#x}",
                self.cpu.el1.spsr.0, self.cpu.pc.0
            )));
        }
        self.cpu
            .gic
            .set_pending(carrick_el1_abi::GIC_KICK_INTID, false);
        self.cpu.pc = self.cpu.el1.elr;
        self.cpu.pstate = pstate;
        Ok(())
    }

    /// Make pending in this seat's redistributor the SGIs other seats sent
    /// it ([`SoftRunSeat::raise_sgi`]).
    fn absorb_sgis(&mut self) {
        let mut sgis = self.seat.sgis.swap(0, Ordering::AcqRel);
        while sgis != 0 {
            let intid = sgis.trailing_zeros();
            self.cpu.gic.set_pending(intid, true);
            sgis &= sgis - 1;
        }
    }

    /// Deliver this seat's `ICC_SGI1R_EL1` writes that reach other seats to
    /// each target's redistributor, by affinity (12.2.21).
    fn deliver_sgis(&mut self, stage2: &ExclusiveStage2) {
        if self.cpu.sgi_writes.is_empty() {
            return;
        }
        let seats = stage2.arbiter.seats();
        for sgi1r in self.cpu.sgi_writes.drain(..) {
            for seat in seats.iter().filter(|seat| !Arc::ptr_eq(seat, &self.seat)) {
                if let Some(intid) = carrick_softcpu_aarch64::gic::GicCpuInterface::sgi_for(
                    sgi1r,
                    self.seat.mpidr,
                    seat.mpidr,
                ) {
                    seat.raise_sgi(intid);
                }
            }
        }
    }

    /// Read-only handle to this vCPU's virtual counter (`CNTVCT_EL0`).
    #[must_use]
    pub fn virtual_clock(&self) -> SoftVirtualClock {
        SoftVirtualClock {
            boot_count: self.boot_count,
        }
    }

    /// Read-only handle to this vCPU's live architectural state snapshot,
    /// sampled at every `run_controlled` boundary (#4280).
    #[must_use]
    pub fn live_cpu_observer(&self) -> SoftLiveCpuObserver {
        SoftLiveCpuObserver(Arc::clone(&self.seat.live_cpu))
    }

    /// How long until this vCPU's virtual counter reaches `count` (zero
    /// once it has); `None` when `count` is outside the counter's range.
    pub fn until_virtual_count(&self, count: u64) -> Option<Duration> {
        self.virtual_clock().until_virtual_count(count)
    }

    fn sync_shared_overrides(&mut self) {
        if self.tpidrro_dirty.swap(false, Ordering::AcqRel) {
            self.cpu.named.tpidrroel0 = SystemValue(self.tpidrro_pending.load(Ordering::Acquire));
        }
        if self.sp_dirty.swap(false, Ordering::AcqRel) {
            self.cpu.sp_el0 = StackPointer(self.sp_pending.load(Ordering::Acquire));
        }
    }

    fn effective_sp_el0(&self) -> u64 {
        if self.sp_dirty.load(Ordering::Acquire) {
            self.sp_pending.load(Ordering::Acquire)
        } else {
            self.cpu.sp_el0.0
        }
    }

    fn effective_tpidrro(&self) -> u64 {
        if self.tpidrro_dirty.load(Ordering::Acquire) {
            self.tpidrro_pending.load(Ordering::Acquire)
        } else {
            self.cpu.named.tpidrroel0.0
        }
    }

    fn read_gpr(&self, index: u8) -> Result<u64, TrapError> {
        let gpr = Gpr::new(index)
            .ok_or_else(|| TrapError::Hypervisor(format!("invalid AArch64 GPR X{index}")))?;
        Ok(self.cpu.read_operand(OperandRegister::Gpr(gpr)).0)
    }

    fn write_gpr(&mut self, index: u8, value: u64) -> Result<(), TrapError> {
        let gpr = Gpr::new(index)
            .ok_or_else(|| TrapError::Hypervisor(format!("invalid AArch64 GPR X{index}")))?;
        self.cpu
            .write_operand(OperandRegister::Gpr(gpr), RegisterValue(value));
        Ok(())
    }
}

impl<X: ExecuteBlock + Send> Aarch64Vcpu for SoftAarch64Vcpu<X>
where
    X::Error: core::fmt::Debug,
{
    fn force_clock_host_boundary(&mut self) -> Result<bool, TrapError> {
        let pc = self.cpu.pc.0;
        if !carrick_mem::memory::is_carrick_el1_clock_handler_va(pc)
            && !carrick_mem::memory::is_carrick_el0_clock_stub_va(pc)
        {
            if !carrick_aarch64::mailbox::needs_clock_entry_latch(
                self.read_gpr(8)?,
                self.cpu.el1.esr.0,
            ) {
                return Ok(false);
            }
            let Some(mailbox) = self.mailbox.as_mut() else {
                return Ok(false);
            };
            return mailbox
                .force_clock_host_boundary()
                .map(|()| false)
                .map_err(|error| {
                    TrapError::Hypervisor(format!("mailbox kick latch failed: {error:?}"))
                });
        }
        let Some(mailbox) = self.mailbox.as_mut() else {
            return Ok(false);
        };
        let esr = self.cpu.el1.esr.0;
        let elr = self.cpu.el1.elr.0;
        let spsr = self.cpu.el1.spsr.0;
        let restart = mailbox
            .clock_kick_restart(pc, elr, spsr, esr)
            .map_err(|error| {
                TrapError::Hypervisor(format!("mailbox kick normalization failed: {error:?}"))
            })?;
        if let Some(restart) = restart {
            for (r, value) in restart.registers {
                self.set_reg(Reg::X(r), value)?;
            }
            self.set_reg(Reg::Pc, restart.pc)?;
            self.set_reg(Reg::Pstate, restart.pstate)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn mailbox_slot(&self) -> Option<usize> {
        self.mailbox.as_ref().map(|_| 0)
    }

    /// Stage-1 maintenance owed before this vCPU's first run has nothing to
    /// invalidate (it has cached no translation), so it is discharged here
    /// without running the maintenance trampoline.
    fn defer_stage1_maintenance(
        &mut self,
        _maintenance: carrick_aarch64::vmm::Stage1Maintenance,
    ) -> bool {
        !self.ran
    }

    /// The loaded task's roots when EL1 may install them itself: one root
    /// for both halves, under a process ASID (ASID 0 is the carrier
    /// maintenance root's). The soft CPU has no per-task memory model, so
    /// nothing else of the task's translation state stays behind a switch.
    fn el1_switchable_roots(&self) -> Option<(u64, u64)> {
        let (ttbr0, ttbr1) = (self.cpu.named.ttbr0.0, self.cpu.named.ttbr1.0);
        (ttbr0 >> 48 != 0 && ttbr1 == ttbr0).then_some((ttbr0, ttbr1))
    }

    fn get_reg(&self, r: Reg) -> Result<u64, TrapError> {
        match r {
            Reg::X(n) if n <= 30 => self.read_gpr(n as u8),
            Reg::Sp => Ok(self.effective_sp_el0()),
            Reg::Pc => Ok(self.cpu.pc.0),
            Reg::Pstate => Ok(self.cpu.pstate.save().0),
            Reg::SpEl1 => Ok(self.cpu.sp_el1.0),
            Reg::ElrEl1 => Ok(self.cpu.el1.elr.0),
            Reg::SpsrEl1 => Ok(self.cpu.el1.spsr.0),
            other => Err(TrapError::Hypervisor(format!(
                "unsupported register {other:?} on SoftAarch64Vcpu"
            ))),
        }
    }

    fn set_reg(&mut self, r: Reg, v: u64) -> Result<(), TrapError> {
        self.sync_shared_overrides();
        match r {
            Reg::X(n) if n <= 30 => self.write_gpr(n as u8, v),
            Reg::Sp => {
                self.cpu.sp_el0 = StackPointer(v);
                Ok(())
            }
            Reg::Pc => {
                self.cpu.pc = ProgramCounter(v);
                Ok(())
            }
            Reg::Pstate => {
                self.cpu.pstate = Pstate::restore(SavedPstate(v)).ok_or_else(|| {
                    TrapError::Hypervisor(format!("illegal AArch64 PSTATE {v:#x}"))
                })?;
                Ok(())
            }
            Reg::SpEl1 => {
                self.cpu.sp_el1 = StackPointer(v);
                Ok(())
            }
            Reg::ElrEl1 => {
                self.cpu.el1.elr = ProgramCounter(v);
                Ok(())
            }
            Reg::SpsrEl1 => {
                self.cpu.el1.spsr = SavedPstate(v & 0xffff_ffff);
                Ok(())
            }
            other => Err(TrapError::Hypervisor(format!(
                "unsupported register {other:?} on SoftAarch64Vcpu"
            ))),
        }
    }

    fn get_sys_reg(&self, r: SysReg) -> Result<u64, TrapError> {
        match r {
            SysReg::Sctlr => Ok(self.cpu.el1.sctlr.0),
            SysReg::Ttbr0 => Ok(self.cpu.named.ttbr0.0),
            SysReg::Ttbr1 => Ok(self.cpu.named.ttbr1.0),
            SysReg::Tcr => Ok(self.cpu.el1.tcr.0),
            SysReg::Mair => Ok(self.cpu.el1.mair.0),
            SysReg::Vbar => Ok(self.cpu.el1.vbar.0),
            SysReg::Cpacr => Ok(self.cpacr_el1),
            SysReg::CntkctlEl1 => Ok(self.cpu.el1.cntkctl.0),
            SysReg::TpidrEl0 => Ok(self.cpu.named.tpidrel0.0),
            SysReg::FsBase | SysReg::GsBase => Err(TrapError::Hypervisor(format!(
                "unsupported x86 sysreg {r:?} on SoftAarch64Vcpu"
            ))),
        }
    }

    fn set_sys_reg(&mut self, r: SysReg, v: u64) -> Result<(), TrapError> {
        self.sync_shared_overrides();
        match r {
            SysReg::Sctlr => self.cpu.el1.sctlr = Sctlr(v),
            SysReg::Ttbr0 => self.cpu.named.ttbr0 = SystemValue(v),
            SysReg::Ttbr1 => self.cpu.named.ttbr1 = SystemValue(v),
            SysReg::Tcr => self.cpu.el1.tcr = SystemValue(v),
            SysReg::Mair => self.cpu.el1.mair = SystemValue(v),
            SysReg::Vbar => self.cpu.el1.vbar = VirtualAddress(v & !0x7ff),
            SysReg::Cpacr => self.cpacr_el1 = v,
            SysReg::CntkctlEl1 => self.cpu.el1.cntkctl = SystemValue(v),
            SysReg::TpidrEl0 => self.cpu.named.tpidrel0 = SystemValue(v),
            SysReg::FsBase | SysReg::GsBase => {
                return Err(TrapError::Hypervisor(format!(
                    "unsupported x86 sysreg {r:?} on SoftAarch64Vcpu"
                )));
            }
        }
        Ok(())
    }

    fn get_vreg(&self, n: u32) -> Result<u128, TrapError> {
        self.cpu
            .vectors
            .get(n as usize)
            .copied()
            .ok_or_else(|| TrapError::Hypervisor(format!("SIMD register V{n} out of range")))
    }

    fn set_vreg(&mut self, n: u32, v: u128) -> Result<(), TrapError> {
        let slot = self
            .cpu
            .vectors
            .get_mut(n as usize)
            .ok_or_else(|| TrapError::Hypervisor(format!("SIMD register V{n} out of range")))?;
        *slot = v;
        Ok(())
    }

    fn get_fpcr(&self) -> Result<u64, TrapError> {
        Ok(self.cpu.named.fpcr.0)
    }

    fn set_fpcr(&mut self, v: u64) -> Result<(), TrapError> {
        self.cpu.named.fpcr = SystemValue(v & 0xffff_ffff);
        Ok(())
    }

    fn get_fpsr(&self) -> Result<u64, TrapError> {
        Ok(self.cpu.named.fpsr.0)
    }

    fn set_fpsr(&mut self, v: u64) -> Result<(), TrapError> {
        self.cpu.named.fpsr = SystemValue(v & 0xffff_ffff);
        Ok(())
    }

    fn get_esr_el1(&self) -> Result<u64, TrapError> {
        Ok(self.cpu.el1.esr.0)
    }

    fn get_far_el1(&self) -> Result<u64, TrapError> {
        Ok(self.cpu.el1.far.0)
    }

    fn snapshot(&self) -> Result<Aarch64VcpuSnapshot, TrapError> {
        let mut gprs = [0u64; 31];
        for (i, dst) in gprs.iter_mut().enumerate() {
            *dst = self.read_gpr(i as u8)?;
        }
        Ok(Aarch64VcpuSnapshot {
            gprs,
            pc: self.cpu.pc.0,
            pstate: self.cpu.pstate.save().0,
            sp_el0: self.effective_sp_el0(),
            sp_el1: self.cpu.sp_el1.0,
            elr_el1: self.cpu.el1.elr.0,
            spsr_el1: self.cpu.el1.spsr.0,
            ttbr0: self.cpu.named.ttbr0.0,
            ttbr1: self.cpu.named.ttbr1.0,
            tcr: self.cpu.el1.tcr.0,
            sctlr: self.cpu.el1.sctlr.0,
            mair: self.cpu.el1.mair.0,
            vbar: self.cpu.el1.vbar.0,
            cpacr: self.cpacr_el1,
            cntkctl_el1: self.cpu.el1.cntkctl.0,
            tpidr_el0: self.cpu.named.tpidrel0.0,
            tpidrro_el0: self.effective_tpidrro(),
            tpidr_el1: self.cpu.el1.tpidr.0,
            contextidr_el1: self.cpu.named.contextidr.0,
            actlr_el1: self.actlr_el1,
            vregs: self.cpu.vectors,
            fpsr: self.cpu.named.fpsr.0 as u32,
            fpcr: self.cpu.named.fpcr.0 as u32,
        })
    }

    fn restore(&mut self, snap: &Aarch64VcpuSnapshot) -> Result<(), TrapError> {
        let pstate = Pstate::restore(SavedPstate(snap.pstate)).ok_or_else(|| {
            TrapError::Hypervisor(format!("restore illegal AArch64 PSTATE {:#x}", snap.pstate))
        })?;
        self.tpidrro_dirty.store(false, Ordering::Release);
        self.sp_dirty.store(false, Ordering::Release);
        for (i, &val) in snap.gprs.iter().enumerate() {
            self.write_gpr(i as u8, val)?;
        }
        self.cpu.pc = ProgramCounter(snap.pc);
        self.cpu.pstate = pstate;
        self.cpu.sp_el0 = StackPointer(snap.sp_el0);
        self.cpu.sp_el1 = StackPointer(snap.sp_el1);
        self.cpu.el1.elr = ProgramCounter(snap.elr_el1);
        self.cpu.el1.spsr = SavedPstate(snap.spsr_el1 & 0xffff_ffff);
        self.cpu.named.ttbr0 = SystemValue(snap.ttbr0);
        self.cpu.named.ttbr1 = SystemValue(snap.ttbr1);
        self.cpu.el1.tcr = SystemValue(snap.tcr);
        self.cpu.el1.sctlr = Sctlr(snap.sctlr);
        self.cpu.el1.mair = SystemValue(snap.mair);
        self.cpu.el1.vbar = VirtualAddress(snap.vbar & !0x7ff);
        self.cpacr_el1 = snap.cpacr;
        self.cpu.el1.cntkctl = SystemValue(snap.cntkctl_el1);
        self.cpu.named.tpidrel0 = SystemValue(snap.tpidr_el0);
        self.cpu.named.tpidrroel0 = SystemValue(snap.tpidrro_el0);
        self.cpu.el1.tpidr = SystemValue(snap.tpidr_el1);
        self.cpu.named.contextidr = SystemValue(snap.contextidr_el1);
        self.actlr_el1 = snap.actlr_el1;
        self.cpu.vectors = snap.vregs;
        self.cpu.named.fpsr = SystemValue(u64::from(snap.fpsr));
        self.cpu.named.fpcr = SystemValue(u64::from(snap.fpcr));
        Ok(())
    }

    fn complete_syscall_return(&mut self, return_value: i64) -> Result<(), TrapError> {
        if let Some(mailbox) = self.mailbox.as_mut() {
            return mailbox.publish_normal_return(return_value).map_err(|e| {
                TrapError::Hypervisor(format!("aarch64 syscall mailbox protocol error: {e:?}"))
            });
        }
        self.set_reg(Reg::X(0), return_value as u64)
    }

    fn complete_native_signal_return(
        &mut self,
        return_value: i64,
        restart_eligible: bool,
    ) -> Result<(), TrapError> {
        if let Some(mailbox) = self.mailbox.as_mut() {
            return mailbox
                .publish_native_signal_return(return_value, restart_eligible)
                .map_err(|e| {
                    TrapError::Hypervisor(format!("aarch64 syscall mailbox protocol error: {e:?}"))
                });
        }
        self.complete_syscall_return(return_value)
    }

    fn cancel_native_owner_wait(
        &mut self,
        origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    ) -> Result<(), TrapError> {
        let Some(mailbox) = self.mailbox.as_mut() else {
            return Err(TrapError::UnsupportedPlatform);
        };
        mailbox.publish_native_owner_cancel(origin).map_err(|e| {
            TrapError::Hypervisor(format!("aarch64 syscall mailbox protocol error: {e:?}"))
        })?;
        if origin == carrick_hal::threaded::NativeOwnerWaitOrigin::HostEl0 {
            carrick_aarch64::vmm::enter_native_owner_cancel_el0(
                self,
                carrick_guest_mem::GuestVa::new(LINUX_SYSCALL_MAILBOX_BASE),
            )?;
        }
        Ok(())
    }

    fn cancel_native_fault_wait(&mut self) -> Result<(), TrapError> {
        let Some(mailbox) = self.mailbox.as_mut() else {
            return Err(TrapError::UnsupportedPlatform);
        };
        mailbox
            .publish_native_owner_cancel(carrick_hal::threaded::NativeOwnerWaitOrigin::HostEl0)
            .map_err(|e| {
                TrapError::Hypervisor(format!("aarch64 syscall mailbox protocol error: {e:?}"))
            })?;
        carrick_aarch64::vmm::enter_native_fault_cancel(
            self,
            carrick_guest_mem::GuestVa::new(LINUX_SYSCALL_MAILBOX_BASE),
        )
    }

    fn pending_syscall_return(&self) -> Result<Option<i64>, TrapError> {
        let Some(mailbox) = self.mailbox.as_ref() else {
            return Ok(None);
        };
        mailbox.pending_normal_return().map_err(|e| {
            TrapError::Hypervisor(format!("aarch64 syscall mailbox protocol error: {e:?}"))
        })
    }

    fn prepare_register_resume(&mut self) -> Result<(), TrapError> {
        if let Some(mailbox) = self.mailbox.as_mut() {
            mailbox.prepare_register_resume().map_err(|e| {
                TrapError::Hypervisor(format!("aarch64 syscall mailbox protocol error: {e:?}"))
            })?;
        }
        Ok(())
    }

    fn stamp_guest_thread_id(&self, tid: u64) -> Result<(), TrapError> {
        self.tpidrro_pending.store(tid, Ordering::Relaxed);
        self.tpidrro_dirty.store(true, Ordering::Release);
        Ok(())
    }

    fn kick(&self) -> Result<(), TrapError> {
        self.seat.kick();
        Ok(())
    }

    /// The owed kick is the kick SGI made pending in this vCPU's
    /// redistributor, and withdrawn once served (as on HVF's GIC).
    fn set_pending_irq(&mut self, pending: bool) -> Result<(), TrapError> {
        self.cpu
            .gic
            .set_pending(carrick_el1_abi::GIC_KICK_INTID, pending);
        Ok(())
    }

    /// The kick SGI [`Self::set_pending_irq`] makes pending is taken at the
    /// first EL0 instruction with `PSTATE.I` clear, through EL1's lower-EL
    /// IRQ vector into its `hvc #4` kick boundary
    /// (`take_el0_kick_boundary`), as on HVF's GIC. A kick absorbed
    /// inside EL1 may therefore unmask the EL0 return state: left masked
    /// (Carrick's EL0 runs `DAIF` masked), a spinning EL0 never takes it and
    /// the owed kick is lost (#3368).
    fn injects_kick_irq(&self) -> bool {
        true
    }

    /// The EL1 hook's pending-host-work check sees an owed kick, as on HVF:
    /// a served syscall still inside the hook leaves through the host on it,
    /// and one past its last `SPSR_EL1` write keeps the owed unmask. Publishing
    /// the kick bit (rather than ordinary return work) lets signal delivery
    /// finish rewriting the user frame before the boundary exit (#4142).
    fn publish_owed_kick(&mut self) -> Result<(), TrapError> {
        if let Some(slot) = <Self as Aarch64Vcpu>::mailbox_slot(self) {
            carrick_el1_abi::mark_pending_host_kick(slot);
        }
        Ok(())
    }

    fn run(&mut self) -> Result<Aarch64Exit, TrapError> {
        let exit = self.run_seated();
        // Every return gives the stage-2 borrow up, and another seat may run
        // and store before this one runs again: a context switch, which may
        // clear the local monitor (D1.7.2), so a store-exclusive across it
        // fails rather than overwriting the other seat's store.
        self.monitor.clear();
        exit
    }
}

/// One soft AArch64 vCPU is a carrier CPU: the executor arms its kick, then
/// enters it through [`Aarch64Vcpu::run`] (s3b-plan section 2.1, commit 5).
impl<X: ExecuteBlock + Send + 'static> carrick_hal::CarrierCpu for SoftAarch64Vcpu<X>
where
    X::Error: core::fmt::Debug,
    X::Code: Send + Sync,
{
    type Image = Aarch64VcpuSnapshot;
    type Reg = Reg;
    type SysReg = SysReg;
    type Kick = SoftA64Kick;
    type Watchdog = carrick_hal::ReportingWatchdog;
    type Exit = Aarch64Exit;

    fn for_current_thread_kick() -> Self::Kick {
        SoftA64Kick::default()
    }

    fn read_image(&self) -> Result<Aarch64VcpuSnapshot, TrapError> {
        Aarch64Vcpu::snapshot(self)
    }

    fn write_image(&mut self, image: &Aarch64VcpuSnapshot) -> Result<(), TrapError> {
        Aarch64Vcpu::restore(self, image)
    }

    fn arm_cell(&self) -> &carrick_hal::ArmCell {
        &self.arm
    }

    fn run(
        &mut self,
        _: carrick_hal::ArmedEntry<'_, SoftA64Kick>,
    ) -> Result<Aarch64Exit, TrapError> {
        Aarch64Vcpu::run(self)
    }

    /// A soft exit already left the guest at its resume point.
    fn complete_pending_io(&mut self) -> Result<(), TrapError> {
        Ok(())
    }

    /// A kick binds one seat at a time: binding a second while the first is
    /// armed would let the first token's drop unbind the second seat's live
    /// arm, so the second arm is refused.
    fn arm_run_kick(
        &mut self,
        kick: &SoftA64Kick,
        _: carrick_hal::KickCustody,
    ) -> Result<(), TrapError> {
        let mut bound = kick.bound();
        if bound.is_some() {
            return Err(TrapError::ArmedKickRefused(
                carrick_hal::ArmRefusal::AlreadyArmed,
            ));
        }
        *bound = Some(self.kick_handle());
        Ok(())
    }

    fn disarm_run_kick(kick: &SoftA64Kick, _: carrick_hal::KickCustody) {
        *kick.bound() = None;
    }

    fn physical_slot(&self) -> Option<carrick_guest_arch::CpuId> {
        let slot = self.seat_lease.as_ref().map_or(0, |(slot, _)| *slot);
        u32::try_from(slot).ok().map(carrick_guest_arch::CpuId::new)
    }

    fn get_reg(&self, reg: Reg) -> Result<u64, TrapError> {
        Aarch64Vcpu::get_reg(self, reg)
    }

    fn read_sys_reg(&self, reg: SysReg) -> Result<u64, TrapError> {
        Aarch64Vcpu::get_sys_reg(self, reg)
    }

    fn write_sys_reg(&mut self, reg: SysReg, value: u64) -> Result<(), TrapError> {
        Aarch64Vcpu::set_sys_reg(self, reg, value)
    }
}

enum PendingAliasInventory {
    Armed(FrameInventoryReservation),
    Committed(FrameInventoryCommit<()>),
}

/// The hand-off rule, with `Q` from `CARRICK_SOFT_AARCH64_HANDOFF_QUANTUM`
/// when it is set to a positive block count: the knob the LL/SC contract's
/// paired A/B measures (#3392).
fn default_handoff_rule() -> HandoffRule {
    let quantum = std::env::var("CARRICK_SOFT_AARCH64_HANDOFF_QUANTUM")
        .ok()
        .and_then(|value| value.parse::<NonZeroU64>().ok())
        .unwrap_or(HandoffRule::DEFAULT_QUANTUM);
    HandoffRule {
        quantum,
        ..HandoffRule::DEFAULT
    }
}

fn default_handoff_cache<C: CodeFootprint>() -> Option<DispatchCache<C>> {
    (std::env::var_os("CARRICK_SOFT_AARCH64_HANDOFF_CACHE").as_deref()
        != Some(std::ffi::OsStr::new("0")))
    .then(|| DispatchCache::new(ResidencyBudget::for_owner(AARCH64_RESIDENCY)))
}

/// The `MPIDR_EL1` affinity of the vCPU seated in `slot`: the one layout
/// HVF's vCPUs use too, so an `ICC_SGI1R_EL1` target list reaches every
/// slot the same way on both carriers.
fn slot_mpidr(slot: u64) -> u64 {
    // `add_vcpu` seats at most `SOFT_VCPU_MEMBERS` slots, far below `u16::MAX`.
    let slot = u16::try_from(slot).unwrap_or(u16::MAX);
    Mpidr::for_index(slot).raw()
}

/// Build one soft vCPU's initial architectural state and GIC CPU interface
/// for `slot` sharing `boot_count` as its virtual-counter origin.
fn boot_cpu(slot: u64, boot_count: u64) -> CpuState {
    let mut cpu = CpuState::default();
    cpu.named.cntfrq = SystemValue(DEFAULT_CNTFRQ_HZ);
    cpu.counter = CounterSource::provider(soft_physical_count, boot_count);
    cpu.sample_counter();
    cpu.named.mpidr = SystemValue(slot_mpidr(slot));
    // What a driver's CPU bring-up programs on every carrier's GIC (HVF:
    // `carrick-vmm-hvf/src/gic.rs`): Carrick's three private interrupts
    // enabled in group 1 with their priorities, and the priority mask.
    cpu.gic.enable(
        carrick_el1_abi::GIC_VTIMER_INTID,
        carrick_el1_abi::GIC_VTIMER_PRIORITY,
    );
    cpu.gic.enable(
        carrick_el1_abi::GIC_RESCHED_INTID,
        carrick_el1_abi::GIC_RESCHED_PRIORITY,
    );
    cpu.gic.enable(
        carrick_el1_abi::GIC_KICK_INTID,
        carrick_el1_abi::GIC_KICK_PRIORITY,
    );
    cpu.gic.configure(carrick_el1_abi::GIC_PRIORITY_MASK, true);
    cpu
}

impl<X: ExecuteBlock> SoftAarch64Vcpu<X> {
    fn new_seated(
        cpu: CpuState,
        executor: X,
        stage2: Arc<ExclusiveStage2>,
        seat: Arc<SoftRunSeat>,
        seat_lease: Option<(
            usize,
            Arc<Mutex<[bool; carrick_softmmu::SOFT_VCPU_MEMBERS]>>,
        )>,
        mailbox: Option<MailboxSlot>,
        boot_count: u64,
    ) -> Self {
        Self {
            cpu,
            monitor: ExclusiveMonitor::default(),
            executor,
            code: default_handoff_cache(),
            stage2,
            seat,
            seat_lease,
            mailbox,
            actlr_el1: 0,
            cpacr_el1: 0,
            tpidrro_pending: AtomicU64::new(0),
            tpidrro_dirty: AtomicBool::new(false),
            sp_pending: AtomicU64::new(0),
            sp_dirty: AtomicBool::new(false),
            boot_count,
            block_quantum: DEFAULT_BLOCK_QUANTUM,
            max_quanta_per_exit: carrick_softmmu::SoftBlockBudget::Unbounded,
            work: RunWork::default(),
            idle_parks: 0,
            #[cfg(feature = "test-support")]
            run_entries: 0,
            #[cfg(feature = "test-support")]
            reschedule_checks: 0,
            tenure: Tenure::new(default_handoff_rule()),
            handoffs: HandoffCensus::default(),
            ran: false,
            arm: carrick_hal::ArmCell::new(),
        }
    }
}

impl<X: SpawnExecutor> SoftAarch64Vmm<X> {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn seated_arbiter_count(&self) -> usize {
        self.stage2.arbiter.seats().len()
    }
}

impl<X: ExecuteBlock> Drop for SoftAarch64Vcpu<X> {
    fn drop(&mut self) {
        // The vCPU's slow-path census goes to the file `CARRICK_SOFT_CENSUS`
        // names (#3935), as a dropped soft x86 vCPU's does.
        if let Some(code) = &self.code {
            let work = self.work;
            let chain = work.chain.work_entries();
            let mut counters =
                [("", 0u64); 6 + carrick_softmmu::slow_path::ChainWorkCounters::WORK_COUNT];
            counters[0] = ("retired_instructions", work.retired_instructions);
            counters[1] = ("blocks", work.executed_blocks);
            counters[2] = ("dispatches", work.dispatches);
            counters[3] = ("memory_exits", work.memory_exits);
            counters[4] = ("decoded_blocks", work.decoded_blocks);
            counters[5] = ("quantum_exits", work.quantum_exits);
            counters[6..].copy_from_slice(&chain);
            let records = carrick_softmmu::slow_path::CensusRecords {
                isa: "a64",
                vcpu: self.seat_lease.as_ref().map_or(0, |(slot, _)| *slot as u64),
                census: code.memory_exit_census(),
                work: &counters,
                describe: None,
            };
            // A census the host cannot write is lost, never a guest error.
            let _ = carrick_softmmu::slow_path::append_census_records(&records);
        }
        if let Some((slot, seat_slots)) = self.seat_lease.take() {
            self.stage2.arbiter.unseat(&self.seat);
            let mut slots = seat_slots.lock().unwrap_or_else(|p| p.into_inner());
            slots[slot] = false;
        }
    }
}

/// Kernel frame-inventory record published for one live host alias extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AliasInventoryRecord {
    frame: FrameId,
    mapping: MappingId,
    generation: NonZeroU64,
    permissions: MemPerms,
}

/// Live guest-VA to stage-2-GPA extent for one host alias mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SoftHostAlias {
    va_end: u64,
    gpa_start: u64,
    inventory: Option<AliasInventoryRecord>,
}

/// One host alias's share of an unmap: the cut of its VA range, the GPAs
/// that cut names, and the slices of the alias that survive on either side
/// (`(gpa, len)`).
struct AliasCut {
    entry_start: u64,
    alias: SoftHostAlias,
    va_end: u64,
    gpa_start: u64,
    gpa_end: u64,
    left: Option<(u64, u64)>,
    right: Option<(u64, u64)>,
}

impl AliasCut {
    fn of(entry_start: u64, alias: SoftHostAlias, unmap_start: u64, unmap_end: u64) -> Self {
        let cut_va_start = unmap_start.max(entry_start);
        let cut_va_end = unmap_end.min(alias.va_end);
        let gpa_start = alias.gpa_start + (cut_va_start - entry_start);
        let gpa_end = alias.gpa_start + (cut_va_end - entry_start);
        Self {
            entry_start,
            alias,
            va_end: cut_va_end,
            gpa_start,
            gpa_end,
            left: (entry_start < cut_va_start)
                .then_some((alias.gpa_start, cut_va_start - entry_start)),
            right: (cut_va_end < alias.va_end).then_some((gpa_end, alias.va_end - cut_va_end)),
        }
    }

    /// The surviving slices, keyed by their VA start.
    fn survivors(&self) -> impl Iterator<Item = (u64, (u64, u64))> + '_ {
        self.left
            .map(|slice| (self.entry_start, slice))
            .into_iter()
            .chain(self.right.map(|slice| (self.va_end, slice)))
    }
}

/// Subtract all GPA ranges still covered by any remaining entry in `host_aliases`
/// from `[gpa_start, gpa_end)`, returning the sorted disjoint sub-ranges that have
/// zero remaining VA references.
fn uncovered_gpa_ranges(
    host_aliases: &BTreeMap<u64, SoftHostAlias>,
    exclude_va: u64,
    gpa_start: u64,
    gpa_end: u64,
) -> Vec<(u64, u64)> {
    let mut covered: Vec<(u64, u64)> = host_aliases
        .iter()
        .filter(|&(&va_start, _)| va_start != exclude_va)
        .filter_map(|(&va_start, alias)| {
            let alias_gpa_end = alias.gpa_start.saturating_add(alias.va_end - va_start);
            let s = alias.gpa_start.max(gpa_start);
            let e = alias_gpa_end.min(gpa_end);
            (s < e).then_some((s, e))
        })
        .collect();
    if covered.is_empty() {
        return vec![(gpa_start, gpa_end)];
    }
    covered.sort_unstable();
    let mut uncovered = Vec::new();
    let mut cursor = gpa_start;
    for (s, e) in covered {
        if s > cursor {
            uncovered.push((cursor, s));
        }
        cursor = cursor.max(e);
        if cursor >= gpa_end {
            break;
        }
    }
    if cursor < gpa_end {
        uncovered.push((cursor, gpa_end));
    }
    uncovered
}

/// Retire one alias's kernel frame-inventory mapping AND frame (`RetireFrameIfLastUnmap`)
/// and publish fresh `(frame, mapping)` records for each surviving slice in `slices`,
/// all in one atomic `FrameInventory` transaction before returning reclaimed GPAs.
fn update_alias_frame_inventory(
    kernel_inventory: Option<&(std::sync::Weak<Kernel>, MmId)>,
    old_record: Option<AliasInventoryRecord>,
    slices: &[(u64, u64)],
) -> Result<Vec<Option<AliasInventoryRecord>>, TrapError> {
    let (Some((weak_kernel, mm_id)), Some(rec)) = (kernel_inventory, old_record) else {
        return Ok(vec![None; slices.len()]);
    };
    let Some(kernel) = weak_kernel.upgrade() else {
        return Ok(vec![None; slices.len()]);
    };
    let survivor_count = slices.len();
    let event_cap = FrameEventCapacity::for_event_count(2 + 2 * survivor_count).map_err(|e| {
        TrapError::Hypervisor(format!("alias retirement event capacity invalid: {e}"))
    })?;
    let mut reservation = kernel
        .reserve_frame_inventory(survivor_count, survivor_count, event_cap)
        .map_err(|e| TrapError::Hypervisor(format!("reserve alias inventory retire: {e}")))?;
    let transaction = reservation.transaction();
    let next_gen = rec
        .generation
        .checked_add(1)
        .ok_or_else(|| TrapError::Hypervisor("alias inventory generation overflow".into()))?;
    let next_generation = MappingGeneration::from_backend_counter(next_gen);
    reservation
        .push(FrameInventoryEvent::UnmapMapping {
            transaction,
            mapping: rec.mapping,
            generation: next_generation,
        })
        .map_err(|e| TrapError::Hypervisor(format!("alias UnmapMapping: {e}")))?;
    reservation
        .push(FrameInventoryEvent::RetireFrameIfLastUnmap {
            transaction,
            frame: rec.frame,
            generation: next_generation,
        })
        .map_err(|e| TrapError::Hypervisor(format!("alias RetireFrameIfLastUnmap: {e}")))?;

    let mut new_records = Vec::with_capacity(survivor_count);
    for &(gpa, len) in slices {
        let frame = reservation
            .claim_frame()
            .map_err(|e| TrapError::Hypervisor(format!("alias split claim_frame: {e}")))?;
        let mapping = reservation
            .claim_mapping()
            .map_err(|e| TrapError::Hypervisor(format!("alias split claim_mapping: {e}")))?;
        let length_nz = NonZeroU64::new(len)
            .ok_or_else(|| TrapError::Hypervisor("alias split zero length".into()))?;
        let generation = MappingGeneration::from_backend_counter(NonZeroU64::MIN);
        reservation
            .push(FrameInventoryEvent::PrepareMapping {
                transaction,
                frame,
                mapping,
                generation,
                gpa: Gpa::new(gpa),
                length: FrameLength::from_mapping_extent(length_nz),
                permissions: rec.permissions,
            })
            .map_err(|e| TrapError::Hypervisor(format!("alias split PrepareMapping: {e}")))?;
        reservation
            .push(FrameInventoryEvent::PublishMapping {
                transaction,
                mapping,
                generation,
            })
            .map_err(|e| TrapError::Hypervisor(format!("alias split PublishMapping: {e}")))?;
        new_records.push(Some(AliasInventoryRecord {
            frame,
            mapping,
            generation: NonZeroU64::MIN,
            permissions: rec.permissions,
        }));
    }

    kernel
        .frame_inventory()
        .apply(*mm_id, reservation.commit(()))
        .map_err(|e| TrapError::Hypervisor(format!("apply alias inventory retirement: {e}")))?;
    Ok(new_records)
}

/// Retire `[va, va + aligned_len)` from `host_aliases`, updating kernel frame
/// inventory first and only unmapping GPA sub-ranges with zero remaining VA
/// references (preserving `MREMAP_FIXED` destinations published via
/// `publish_shared_repoint`).
fn retire_host_alias_range(
    host_aliases: &mut BTreeMap<u64, SoftHostAlias>,
    kernel_inventory: Option<&(std::sync::Weak<Kernel>, MmId)>,
    stage2: &ExclusiveStage2,
    next_alias_gpa: &mut u64,
    va: u64,
    aligned_len: u64,
) -> Result<(), TrapError> {
    if aligned_len == 0 || host_aliases.is_empty() {
        return Ok(());
    }
    let unmap_start = va;
    let unmap_end = va.saturating_add(aligned_len);
    let mut overlapping = Vec::new();
    if let Some((&entry_start, &alias)) = host_aliases.range(..unmap_start).next_back()
        && alias.va_end > unmap_start
    {
        overlapping.push((entry_start, alias));
    }
    for (&entry_start, &alias) in host_aliases.range(unmap_start..unmap_end) {
        overlapping.push((entry_start, alias));
    }
    if overlapping.is_empty() {
        return Ok(());
    }
    let cuts: Vec<AliasCut> = overlapping
        .into_iter()
        .map(|(entry_start, alias)| AliasCut::of(entry_start, alias, unmap_start, unmap_end))
        .collect();

    // Validate every stage-2 cut before anything changes. A refused cut
    // (one through part of a pinned span, #4128) then leaves the aliases,
    // the kernel's frame inventory and stage 2 as they were. Each alias's
    // uncovered GPAs depend on the aliases cut before it, so the cuts are
    // replayed over a copy of the alias map, as the edit below makes them.
    let mut coverage = host_aliases.clone();
    let mut stage2_cuts = Vec::new();
    for cut in &cuts {
        stage2_cuts.extend(uncovered_gpa_ranges(
            &coverage,
            cut.entry_start,
            cut.gpa_start,
            cut.gpa_end,
        ));
        coverage.remove(&cut.entry_start);
        for (va, (gpa, len)) in cut.survivors() {
            coverage.insert(
                va,
                SoftHostAlias {
                    va_end: va + len,
                    gpa_start: gpa,
                    inventory: None,
                },
            );
        }
    }
    if !stage2_cuts.is_empty() {
        let s2 = stage2.arbiter.borrow_when_released();
        for &(start, end) in &stage2_cuts {
            s2.stage2_cut(start, end - start)?;
        }
    }

    for cut in cuts {
        let AliasCut {
            entry_start,
            alias,
            va_end: cut_va_end,
            gpa_start: cut_gpa_start,
            gpa_end: cut_gpa_end,
            left: left_slice,
            right: right_slice,
        } = cut;

        let uncovered = uncovered_gpa_ranges(host_aliases, entry_start, cut_gpa_start, cut_gpa_end);
        if uncovered.is_empty() && left_slice.is_none() && right_slice.is_none() {
            // Whole-extent move (e.g. full-range `MREMAP_FIXED` from
            // `publish_shared_repoint`): transfer the live inventory record directly
            // when a single unowned destination covers the exact same extent.
            let alias_len = alias.va_end - entry_start;
            let mut transfer_va = None;
            if alias.inventory.is_some() {
                for (&other_va, other) in host_aliases.iter() {
                    if other_va != entry_start
                        && other.inventory.is_none()
                        && other.gpa_start == alias.gpa_start
                        && (other.va_end - other_va) == alias_len
                    {
                        transfer_va = Some(other_va);
                        break;
                    }
                }
            }
            if let Some(target_va) = transfer_va {
                host_aliases.remove(&entry_start);
                if let Some(target) = host_aliases.get_mut(&target_va) {
                    target.inventory = alias.inventory;
                }
                continue;
            }
            if alias.inventory.is_none() {
                host_aliases.remove(&entry_start);
                continue;
            }
        }

        // Collect every surviving slice that needs a split inventory record:
        // left/right source survivors plus any unowned repointed destination(s)
        // whose GPA extent overlaps `[cut_gpa_start, cut_gpa_end)` (including
        // exact, growing, or shrinking subrange `MREMAP_FIXED`).
        let mut repoint_targets: Vec<(u64, u64, u64)> = Vec::new();
        if alias.inventory.is_some() {
            for (&other_va, other) in host_aliases.iter() {
                if other_va == entry_start || other.inventory.is_some() {
                    continue;
                }
                let other_len = other.va_end - other_va;
                let other_gpa_end = other.gpa_start.saturating_add(other_len);
                if other.gpa_start < cut_gpa_end && other_gpa_end > cut_gpa_start {
                    repoint_targets.push((other_va, other.gpa_start, other_len));
                }
            }
        }

        let mut inv_slices = Vec::with_capacity(2 + repoint_targets.len());
        let left_idx = left_slice.map(|s| {
            let idx = inv_slices.len();
            inv_slices.push(s);
            idx
        });
        let right_idx = right_slice.map(|s| {
            let idx = inv_slices.len();
            inv_slices.push(s);
            idx
        });
        let repoint_indices: Vec<(u64, usize)> = repoint_targets
            .into_iter()
            .map(|(target_va, target_gpa, target_len)| {
                let idx = inv_slices.len();
                inv_slices.push((target_gpa, target_len));
                (target_va, idx)
            })
            .collect();

        // Update authoritative kernel frame inventory BEFORE mutating `host_aliases`
        // or releasing GPAs to stage 2, so an error preserves predecessor ownership.
        let new_invs =
            update_alias_frame_inventory(kernel_inventory, alias.inventory, &inv_slices)?;

        host_aliases.remove(&entry_start);
        if let Some((gpa, len)) = left_slice {
            host_aliases.insert(
                entry_start,
                SoftHostAlias {
                    va_end: entry_start + len,
                    gpa_start: gpa,
                    inventory: left_idx.and_then(|i| new_invs[i]),
                },
            );
        }
        if let Some((gpa, len)) = right_slice {
            host_aliases.insert(
                cut_va_end,
                SoftHostAlias {
                    va_end: cut_va_end + len,
                    gpa_start: gpa,
                    inventory: right_idx.and_then(|i| new_invs[i]),
                },
            );
        }
        for (target_va, idx) in repoint_indices {
            if let Some(target) = host_aliases.get_mut(&target_va) {
                target.inventory = new_invs[idx];
            }
        }
        if !uncovered.is_empty() {
            let mut s2 = stage2.arbiter.borrow_when_released();
            for (u_start, u_end) in uncovered {
                s2.unmap_stage2_range(u_start, u_end - u_start)?;
                *next_alias_gpa = (*next_alias_gpa).min(u_start);
            }
        }
    }
    Ok(())
}

/// Soft AArch64 VM backend implementing [`Aarch64Vmm`] over [`SoftStage2`].
fn initial_seat_slots() -> Arc<Mutex<[bool; carrick_softmmu::SOFT_VCPU_MEMBERS]>> {
    let mut slots = [false; carrick_softmmu::SOFT_VCPU_MEMBERS];
    slots[0] = true;
    Arc::new(Mutex::new(slots))
}

pub struct SoftAarch64Vmm<X: SpawnExecutor = HostBlockRunner> {
    stage2: Arc<ExclusiveStage2>,
    protections: Arc<MemoryProtections>,
    seat: Arc<SoftRunSeat>,
    next_alias_gpa: u64,
    host_aliases: BTreeMap<u64, SoftHostAlias>,
    pending_alias_inventory: Option<PendingAliasInventory>,
    staged_alias_va: Option<u64>,
    kernel_inventory: Option<(std::sync::Weak<Kernel>, MmId)>,
    frame_cow_authority: Option<Arc<dyn carrick_hal::FrameCowAuthority>>,
    spawner: Mutex<X::Spawner>,
    seat_slots: Arc<Mutex<[bool; carrick_softmmu::SOFT_VCPU_MEMBERS]>>,
    boot_count: u64,
}

/// Shared AArch64 trap/stage-1 engine parameterized over [`SoftAarch64Vmm`].
#[allow(type_alias_bounds)]
pub type SoftAarch64Engine<X: SpawnExecutor = HostBlockRunner> =
    Aarch64EngineCore<SoftAarch64Vmm<X>>;

impl SoftAarch64Vmm<HostBlockRunner> {
    /// Bring up a [`SoftAarch64Engine`] using the native Linux arm64 [`HostBlockRunner`].
    pub fn bring_up(
        image: &AddressSpace,
        el1_elf_override: Option<&[u8]>,
        ipc: Option<Arc<dyn IpcWindowBacking>>,
    ) -> Result<SoftAarch64Engine<HostBlockRunner>, TrapError> {
        let executor = HostBlockRunner::new()
            .map_err(|e| TrapError::Hypervisor(format!("HostBlockRunner::new: {e:?}")))?;
        Self::bring_up_with_executor(image, el1_elf_override, ipc, executor)
    }
}

impl<X: SpawnExecutor + Send + 'static> SoftAarch64Vmm<X>
where
    X::Error: core::fmt::Debug,
{
    /// Bring up a [`SoftAarch64Engine`] over a [`SpawnExecutor`] implementation.
    pub fn bring_up_with_executor(
        image: &AddressSpace,
        el1_elf_override: Option<&[u8]>,
        ipc: Option<Arc<dyn IpcWindowBacking>>,
        executor: X,
    ) -> Result<SoftAarch64Engine<X>, TrapError> {
        let topology = carrick_hal::carrier::carrier_topology(&SoftArmCarrier);
        Self::bring_up_with_executor_and_topology(image, el1_elf_override, ipc, executor, &topology)
    }

    /// Bring up a [`SoftAarch64Engine`] using a topology already minted for
    /// [`SoftArmCarrier`] so the runner and EL1 zone stamp share one capture
    /// (#3657).
    ///
    /// A topology minted for a different backend cannot be passed here:
    /// ```compile_fail,E0308
    /// use carrick_hal::carrier::{CarrierBackend, CarrierTopology};
    /// use carrick_mem::AddressSpace;
    /// use carrick_softcpu_aarch64_host::{HostBlockRunner, SoftAarch64Vmm};
    /// fn wrong_backend<B: CarrierBackend>(
    ///     image: &AddressSpace,
    ///     executor: HostBlockRunner,
    ///     topology: &CarrierTopology<B>,
    /// ) {
    ///     let _ = SoftAarch64Vmm::bring_up_with_executor_and_topology(
    ///         image, None, None, executor, topology,
    ///     );
    /// }
    /// ```
    pub fn bring_up_with_executor_and_topology(
        image: &AddressSpace,
        el1_elf_override: Option<&[u8]>,
        ipc: Option<Arc<dyn IpcWindowBacking>>,
        executor: X,
        topology: &carrick_hal::carrier::CarrierTopology<SoftArmCarrier>,
    ) -> Result<SoftAarch64Engine<X>, TrapError> {
        let spawner = Mutex::new(executor.spawner());
        let stage2 = populate_stage2_for_image(image, el1_elf_override, ipc)?;
        let zone = stage2
            .host_ptr(
                carrick_el1_abi::EL1_ZONE_BASE,
                core::mem::size_of::<carrick_el1_abi::ZoneTables>(),
            )
            .map(|ptr| ptr.cast::<carrick_el1_abi::ZoneTables>());
        if image
            .regions()
            .iter()
            .any(|region| region.start == LINUX_EL1_KERNEL_BASE)
            && zone.is_none()
        {
            return Err(TrapError::Hypervisor(
                "soft carrier capability zone unavailable before EL1 boot".into(),
            ));
        }
        let local_slot = carrick_hal::carrier::RawCarrierCapabilitiesSlot::new();
        let slot = if let Some(zone) = zone {
            // SAFETY: the boot image owns this retained zone and no guest has run.
            unsafe { &*zone }.carrier_capabilities_slot()
        } else {
            &local_slot
        };
        let branded = unsafe {
            carrick_hal::carrier::CarrierCapabilitiesSlot::<SoftArmCarrier>::from_raw(slot)
        };
        carrick_hal::carrier::stamp_carrier_capabilities::<SoftArmCarrier>(
            topology,
            &branded,
            carrick_guest_arch::CounterFrequency::new(
                core::num::NonZeroU64::new(DEFAULT_CNTFRQ_HZ).unwrap_or(core::num::NonZeroU64::MIN),
            ),
        )
        .map_err(|error| TrapError::Hypervisor(format!("soft capability stamp: {error:?}")))?;
        // The guest-visible count is the carrier KERNEL's (#3635): the soft
        // runner publishes it there. The engine publishes only its own zone.
        slot.read()
            .ok_or_else(|| TrapError::Hypervisor("soft carrier stamp missing".into()))?;
        if let Some(zone) = zone {
            // SAFETY: this stopped engine retains the zone and has not entered EL1.
            let zone = unsafe { &*zone };
            zone.publish_stamped_carrier_topology()
                .ok_or_else(|| TrapError::Hypervisor("soft online topology missing".into()))?;
            // Publish the carrier-owned initial realtime offset against the
            // same host uptime clock backing `CNTVCT_EL0`, matching HVF
            // (`cow_engine.rs`) and x86 CPL0 (`cpl0_boot.rs`).
            zone.publish_initial_realtime_offset(carrick_host::clock::host_realtime_offset_ns());
        }
        let mailbox_ptr = stage2
            .host_ptr(
                LINUX_SYSCALL_MAILBOX_BASE,
                AARCH64_SYSCALL_MAILBOX_SIZE as usize,
            )
            .and_then(|p| NonNull::new(p.cast::<Aarch64SyscallMailbox>()));
        // SAFETY: `mailbox_ptr` points to the 4 KiB-aligned `LINUX_SYSCALL_MAILBOX_BASE`
        // window owned by `stage2`, which outlives `vcpu`.
        let mailbox = mailbox_ptr.map(|ptr| unsafe { MailboxSlot::new(ptr, 1) });

        let seat = Arc::new(SoftRunSeat::new(slot_mpidr(0)));
        let stage2 = Arc::new(ExclusiveStage2::new(stage2)?);
        stage2.arbiter.seat(&seat);
        let protections = Arc::new(MemoryProtections::default());

        let staged = StagedCpu::initial_root(&RootBootFields {
            entry: image.entry(),
            initial_stack_pointer: image.initial_stack_pointer(),
            el0_trampoline_entry: image.el0_trampoline_entry(),
            el1_vectors_base: image.el1_vectors_base(),
            stage1_page_tables_base: image.stage1_page_tables_base(),
        });
        // Keep virtual offset 0 so `CNTVCT_EL0` reads host monotonic uptime
        // directly (EPOCH INVARIANT: matches HVF, KVM ARM64, and host
        // `clock_gettime(CLOCK_MONOTONIC)`).
        let boot_count = 0;
        let cpu = boot_cpu(0, boot_count);

        let mut vcpu = SoftAarch64Vcpu::new_seated(
            cpu,
            executor,
            Arc::clone(&stage2),
            Arc::clone(&seat),
            None,
            mailbox,
            boot_count,
        );
        vcpu.restore(&staged.snapshot())?;
        if vcpu.mailbox.is_some() {
            vcpu.cpu.sp_el1 = StackPointer(LINUX_SYSCALL_MAILBOX_BASE);
        }

        let vmm = Self {
            stage2,
            protections,
            seat,
            next_alias_gpa: SOFT_ALIAS_GPA_BASE,
            host_aliases: BTreeMap::new(),
            pending_alias_inventory: None,
            staged_alias_va: None,
            kernel_inventory: None,
            frame_cow_authority: None,
            spawner,
            seat_slots: initial_seat_slots(),
            boot_count,
        };
        Ok(Aarch64EngineCore::from_parts(vmm, vcpu))
    }
}

impl<X: SpawnExecutor> SoftAarch64Vmm<X> {
    /// This carrier's one identity, minted once with its stage 2's core.
    /// The MM portal and the birth source bind to it, so nothing mints a
    /// second one for the same carrier.
    #[must_use]
    pub fn carrier(&self) -> CarrierId {
        self.stage2.carrier
    }

    pub(crate) fn set_frame_cow_authority(
        &mut self,
        authority: Arc<dyn carrick_hal::FrameCowAuthority>,
    ) {
        self.frame_cow_authority = Some(authority);
    }

    /// Register the root process's fork-seed handler for op 14
    /// (`GRANT_OP_ROOT_FORK_SEED`), bound to its exact `ExecCapabilityId`.
    pub(crate) fn install_root_fork_seed(
        &self,
        capability: carrick_el1_abi::service::ExecCapabilityId,
        seed: impl Fn(
            &mut carrick_el1_abi::service::RootForkSeed,
        ) -> (
            bool,
            Option<Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>>,
        ) + Send
        + Sync
        + 'static,
    ) {
        self.stage2
            .fork_stock
            .install_root_fork_seed(capability, seed);
    }

    /// Register the root process's host byte-source retainer for op-3 `Reserve`.
    pub(crate) fn install_root_host_backing_retainer(
        &self,
        retainer: fork_stock::RootHostBackingRetainer,
    ) {
        self.stage2
            .fork_stock
            .install_root_host_backing_retainer(retainer);
    }

    /// Serve a native forked child's `ServiceOperation::Exec` ticket on soft
    /// A64: claims an exec receipt, runs `prepare_image` to build the AArch64
    /// successor image and import its lazy rows into the successor's
    /// reservation root, stages its stage-2 windows and stage-1 tables in
    /// `AARCH64_STAGE1_TABLE_POOL_BASE`, and publishes the sealed manifest.
    ///
    /// Consumes a linear [`crate::runner::SoftNativeService`] (not `Copy` or
    /// `Clone`, unsafe to construct); safe external code cannot serve the same
    /// ticket twice or reach the crate-private custody helpers:
    /// ```compile_fail,E0382
    /// use carrick_softcpu_aarch64_host::{SoftAarch64Vmm, SoftNativeExecImage};
    /// use carrick_softcpu_aarch64_host::runner::SoftNativeService;
    /// fn serve_twice<X: carrick_softcpu_aarch64::dispatch::SpawnExecutor>(
    ///     vmm: &SoftAarch64Vmm<X>,
    ///     service: SoftNativeService,
    /// ) {
    ///     let _ = vmm.serve_native_child_exec(service, |_, _, _| Err(carrick_el1_abi::service::ServiceFailureCode::MINIMUM));
    ///     let _ = vmm.serve_native_child_exec(service, |_, _, _| Err(carrick_el1_abi::service::ServiceFailureCode::MINIMUM));
    /// }
    /// ```
    pub fn serve_native_child_exec(
        &self,
        service: crate::runner::SoftNativeService,
        prepare_image: impl FnOnce(
            carrick_el1_abi::service::ServiceRequest,
            &[u8],
            carrick_el1_abi::ReservationMm,
        ) -> Result<
            SoftNativeExecImage,
            carrick_el1_abi::service::ServiceFailureCode,
        >,
    ) -> Result<carrick_aarch64::fork_crossing::WakeEffects, TrapError> {
        let mut stage2 = self.stage2.arbiter.borrow_when_released();
        fork_stock::serve_soft_native_child_exec(
            &mut stage2,
            &self.stage2.fork_stock,
            service,
            prepare_image,
        )
    }

    /// Serve a native forked child's `ServiceOperation::Fault` (`Backing`,
    /// `Prepared`, `Cow`, or unselected) under this carrier's stage-2 borrow.
    ///
    /// Consumes the linear [`crate::runner::SoftNativeService`] by value:
    /// ```compile_fail,E0382
    /// use carrick_softcpu_aarch64_host::SoftAarch64Vmm;
    /// use carrick_softcpu_aarch64_host::runner::SoftNativeService;
    /// fn serve_twice<X: carrick_softcpu_aarch64::dispatch::SpawnExecutor>(
    ///     vmm: &SoftAarch64Vmm<X>,
    ///     service: SoftNativeService,
    /// ) {
    ///     let _ = vmm.serve_native_child_fault(service);
    ///     let _ = vmm.serve_native_child_fault(service);
    /// }
    /// ```
    pub fn serve_native_child_fault(
        &self,
        service: crate::runner::SoftNativeService,
    ) -> Result<carrick_aarch64::fork_crossing::WakeEffects, TrapError> {
        let mut stage2 = self.stage2.arbiter.borrow_when_released();
        fork_stock::serve_soft_native_child_fault(
            &mut stage2,
            &self.stage2.aperture,
            &self.stage2.fork_stock,
            service,
        )
    }

    /// Serve the carrier root MM's `ServiceOperation::Fault` with
    /// `ServiceFaultSupply::Cow` (refilling `CowGrantPool` under row-7
    /// admission and editor exclusion).
    ///
    /// External crates cannot call the crate-private bare-MM helper
    /// `try_serve_root_cow_fault` or root-custody writers (`register_root_mm`,
    /// `install_root_fork_seed`, `install_root_host_backing_retainer`,
    /// `authenticate_exec_capability`) directly:
    /// ```compile_fail,E0624
    /// use carrick_softcpu_aarch64_host::SoftAarch64Vmm;
    /// fn bypass<X: carrick_softcpu_aarch64::dispatch::SpawnExecutor>(vmm: &SoftAarch64Vmm<X>) {
    ///     let _ = vmm.try_serve_root_cow_fault(1, 0x4000, 0x10000, true);
    /// }
    /// ```
    /// ```compile_fail,E0624
    /// use carrick_softcpu_aarch64_host::SoftAarch64Vmm;
    /// fn forge_root<X: carrick_softcpu_aarch64::dispatch::SpawnExecutor>(vmm: &SoftAarch64Vmm<X>) {
    ///     let _ = vmm.register_root_mm(todo!(), todo!(), todo!(), todo!());
    /// }
    /// ```
    /// ```compile_fail,E0624
    /// use carrick_softcpu_aarch64_host::SoftAarch64Vmm;
    /// fn forge_seed<X: carrick_softcpu_aarch64::dispatch::SpawnExecutor>(vmm: &SoftAarch64Vmm<X>) {
    ///     vmm.install_root_fork_seed(todo!(), |_| (false, None));
    /// }
    /// ```
    /// ```compile_fail,E0624
    /// use carrick_softcpu_aarch64_host::SoftAarch64Vmm;
    /// fn forge_retainer<X: carrick_softcpu_aarch64::dispatch::SpawnExecutor>(vmm: &SoftAarch64Vmm<X>) {
    ///     vmm.install_root_host_backing_retainer(todo!());
    /// }
    /// ```
    /// ```compile_fail,E0624
    /// use carrick_softcpu_aarch64_host::SoftAarch64Vmm;
    /// fn forge_cap<X: carrick_softcpu_aarch64::dispatch::SpawnExecutor>(vmm: &SoftAarch64Vmm<X>) {
    ///     let _ = vmm.authenticate_exec_capability(todo!());
    /// }
    /// ```
    pub fn serve_native_root_cow_fault(
        &self,
        service: crate::runner::SoftNativeService,
        root_ttbr0: u64,
    ) -> Result<carrick_aarch64::fork_crossing::WakeEffects, TrapError> {
        let root = carrick_guest_arch::RootGpa::page_aligned(FrameGpa::new(
            root_ttbr0 & carrick_aarch64::fork_crossing::AARCH64_ROOT_ADDRESS_MASK,
        ))
        .ok_or_else(|| TrapError::Hypervisor("soft root COW fault root unaligned".into()))?;
        let mut stage2 = self.stage2.arbiter.borrow_when_released();
        fork_stock::serve_soft_native_root_cow_fault(
            &mut stage2,
            &self.stage2.fork_stock,
            service,
            root,
        )
    }

    /// Serve a native-owned thread's `ServiceOperation::HostFile` ticket under
    /// this carrier's capability and live descendant byte-source custody:
    /// verifies `capability == expected_capability` AND the carrier's
    /// registered run `ExecCapabilityId`, authenticates descendant source
    /// custody under the child's sealed incarnation before invoking `serve`,
    /// and retains any returned private-mapping byte source linearly.
    ///
    /// External crates cannot directly borrow `&mut ForkHostBackingCustody`
    /// via the crate-private `with_live_child_sources` helper:
    /// ```compile_fail,E0624
    /// use carrick_el1_abi::El1MmHandle;
    /// use carrick_softcpu_aarch64_host::SoftAarch64Vmm;
    /// fn mutate_sources<X: carrick_softcpu_aarch64::dispatch::SpawnExecutor>(
    ///     vmm: &SoftAarch64Vmm<X>,
    ///     owner: El1MmHandle,
    /// ) {
    ///     let _ = vmm.with_live_child_sources(owner, |_| ());
    /// }
    /// ```
    pub fn serve_native_host_file(
        &self,
        service: crate::runner::SoftNativeService,
        expected_capability: carrick_el1_abi::service::ExecCapabilityId,
        serve: impl FnOnce(
            carrick_el1_abi::service::ServiceRequest,
            &mut [u8],
            Option<Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>>,
        ) -> Result<
            carrick_hal::fork_stock::NativeHostFileReply,
            carrick_hal::fork_stock::NativeHostFileRefused,
        >,
    ) -> Result<carrick_aarch64::fork_crossing::WakeEffects, TrapError> {
        use carrick_aarch64::persistent::Aarch64NativeService as _;
        let request = service.request();
        let is_descendant = matches!(
            request.identity.birth.origin,
            carrick_el1_abi::service::ServiceOrigin::Descendant
        );
        let owner = request.identity.birth.mm;
        let stock = &self.stage2.fork_stock;
        service.supply_host_file_with_sources(
            |capability| {
                (capability == expected_capability
                    && stock.authenticate_exec_capability(capability))
                .then_some(())
            },
            |edit| {
                if !is_descendant {
                    return None;
                }
                stock.with_live_child_sources(owner, |sources| {
                    edit(sources);
                })
            },
            |(), request, record, executable| serve(request, record, executable),
        )
    }

    /// Inspect a forwarded root `TrapError::EL0Fault` and refill `CowGrantPool`
    /// when EL1 either published a pending COW fault selection on slot 0 or
    /// forwarded a host-owned write permission fault on a COW-armed leaf.
    /// Contention on the MM editor returns
    /// [`carrick_aarch64::fork_crossing::ArmExcludedOutcome::Wait`] with the
    /// release ticket so the caller waits and reruns instead of falling through
    /// to a guest fault (#4145 P0-3).
    pub(crate) fn try_serve_root_cow_fault(
        &self,
        root_mm: u64,
        far: u64,
        ttbr0: u64,
        is_write_permission: bool,
    ) -> Result<carrick_aarch64::fork_crossing::ArmExcludedOutcome<bool>, TrapError> {
        let mut stage2 = self.stage2.arbiter.borrow_when_released();
        fork_stock::try_serve_soft_root_el0_cow_fault(
            &mut stage2,
            &self.stage2.fork_stock,
            root_mm,
            far,
            ttbr0,
            is_write_permission,
        )
    }

    /// Register the carrier's initial root MM `(mm, incarnation, root, context_generation)`
    /// in `ForkStock` for positive root COW authentication (#4145 P0-2, #4172 Round-1 P0-1).
    pub(crate) fn register_root_mm(
        &self,
        mm: carrick_el1_abi::ReservationMm,
        incarnation: core::num::NonZeroU64,
        root: carrick_guest_arch::RootGpa,
        context_generation: carrick_guest_arch::ContextGeneration,
    ) -> Result<(), carrick_hal::fork_stock::ForkStockServiceError> {
        // SAFETY: carrier owns this initial root MM incarnation at boot.
        let owner = unsafe {
            carrick_el1_abi::El1MmHandle::from_admitted_owner(
                self.stage2.fork_stock.carrier(),
                mm,
                incarnation,
            )
        };
        self.stage2
            .fork_stock
            .register_root(owner, root, context_generation)
    }

    /// Authenticate `capability` against the carrier's registered run
    /// `ExecCapabilityId` (#4145 P0-7).
    #[allow(dead_code)]
    pub(crate) fn authenticate_exec_capability(
        &self,
        capability: carrick_el1_abi::service::ExecCapabilityId,
    ) -> bool {
        self.stage2
            .fork_stock
            .authenticate_exec_capability(capability)
    }

    /// Access an authenticated live native child's retained byte sources and
    /// executable identity under its sealed `ChildIncarnation`.
    #[allow(dead_code)]
    pub(crate) fn with_live_child_sources<R>(
        &self,
        owner: carrick_el1_abi::El1MmHandle,
        f: impl FnOnce(&mut carrick_hal::fork_stock::ForkHostBackingCustody) -> R,
    ) -> Option<R> {
        self.stage2.fork_stock.with_live_child_sources(owner, f)
    }

    /// Number of live stage-2 host alias windows currently registered.
    #[must_use]
    pub fn live_host_alias_count(&self) -> usize {
        self.host_aliases.len()
    }

    /// Resolve a guest VA to its stage-2 alias GPA when `ipa == va` and
    /// `[va, va + len)` lies inside a live `host_aliases` entry.
    fn resolve_alias_gpa(&self, va: u64, ipa: u64, len: usize) -> Option<u64> {
        if ipa != va || len == 0 || self.host_aliases.is_empty() {
            return None;
        }
        let end = va.checked_add(len as u64)?;
        let (&entry_start, alias) = self.host_aliases.range(..=va).next_back()?;
        (end <= alias.va_end).then_some(alias.gpa_start + (va - entry_start))
    }

    /// Total stage-2 GPA bytes currently occupied in the soft alias arena.
    #[must_use]
    pub fn alias_arena_occupied_bytes(&self) -> u64 {
        self.stage2
            .arbiter
            .borrow_when_released()
            .alias_arena_occupied_bytes()
    }

    /// Lowest free GPA of size `len` in the soft alias arena, if any.
    #[must_use]
    pub fn alias_arena_free_gpa(&self, len: u64) -> Option<u64> {
        self.stage2
            .arbiter
            .borrow_when_released()
            .allocate_free_gpa(SOFT_ALIAS_GPA_BASE, SOFT_ALIAS_GPA_LIMIT, len)
    }

    /// Bind the kernel's authoritative frame inventory for this carrier's root MM
    /// so alias retirement and splitting keep the kernel inventory synchronized
    /// before returning reclaimed GPAs to the stage-2 allocator.
    pub fn bind_kernel_frame_inventory(&mut self, kernel: &Arc<Kernel>, mm: MmId) {
        self.kernel_inventory = Some((Arc::downgrade(kernel), mm));
    }

    pub fn stage2_geometry(&self) -> Result<MappingGeometry, TrapError> {
        Ok(self.stage2.arbiter.borrow_when_released().geometry())
    }

    pub fn last_stage2_abort(&self) -> Result<Option<Stage2Abort>, TrapError> {
        Ok(self.stage2.arbiter.borrow_when_released().last_abort())
    }

    pub fn protect_stage2(&mut self, gpa: u64, len: u64, perms: MemPerms) -> Result<(), TrapError> {
        self.stage2
            .arbiter
            .borrow_when_released()
            .protect_stage2(gpa, len, perms)
    }

    pub fn code_generation(&self, frame: FrameGpa) -> Result<Option<CodeGeneration>, TrapError> {
        Ok(self
            .stage2
            .arbiter
            .borrow_when_released()
            .code_generation(frame))
    }

    /// This carrier's retained-metadata mapping capability, retaining its
    /// stage 2 and EL1 region.
    pub fn retained_metadata(&self) -> Result<SoftRetainedMetadata, TrapError> {
        let region = self
            .stage2
            .arbiter
            .borrow_when_released()
            .host_ptr(EL1_REGION_BASE, EL1_REGION_SIZE as usize)
            .and_then(NonNull::new)
            .ok_or_else(|| TrapError::Hypervisor("soft carrier EL1 region is not mapped".into()))?;
        Ok(SoftRetainedMetadata {
            stage2: Arc::clone(&self.stage2),
            region,
            carrier: self.stage2.carrier,
        })
    }

    /// Issue this carrier's birth and MM source over its EL1 zone tables, the
    /// one issuer EL1 and the host kernel share for task, thread and MM
    /// identities and the PID namespace. Each call issues a distinct source
    /// identity: a kernel binds exactly one.
    pub fn birth_serial_source(
        &self,
    ) -> Result<Arc<dyn carrick_hal::birth_serial::BirthSerialSource>, TrapError> {
        let zone = self
            .stage2
            .arbiter
            .borrow_when_released()
            .host_ptr(
                EL1_REGION_BASE + carrick_el1_abi::EL1_ZONE_OFFSET,
                size_of::<carrick_el1_abi::ZoneTables>(),
            )
            .and_then(|ptr| NonNull::new(ptr.cast::<carrick_el1_abi::ZoneTables>()))
            .filter(|ptr| ptr.is_aligned())
            .ok_or_else(|| TrapError::Hypervisor("soft carrier EL1 zone is not mapped".into()))?;
        let stage2 = Arc::downgrade(&self.stage2);
        let identity = carrick_hal::birth_serial::BirthSourceIdentity::from_backend_identity(
            Arc::new(stage2.clone()),
            self.carrier().raw(),
            NonZeroU64::MIN,
        );
        Ok(Arc::new(SoftBirthZone {
            stage2,
            zone,
            identity,
        }))
    }
}

/// The soft carrier's one vCPU, on mailbox slot 0.
const SOFT_CPU: carrick_guest_arch::CpuId = carrick_guest_arch::CpuId::new(0);

/// Capture the stopped soft vCPU's EL1 entry-binding diagnostic (vector
/// `TrapFrame`, loaded binding, zone slot/record, and queue head) through the
/// shared [`carrick_aarch64::stopped_abi::entry_binding_fatal_context`] helper.
fn soft_entry_binding_fatal(
    stage2: &SoftStage2,
    registers: carrick_el1_abi::ArmEntryFatalRegisters,
) -> Option<carrick_aarch64::stopped_abi::StoppedEntryBindingFatal> {
    use carrick_aarch64::stopped_abi::{RetainedAbiRegion, entry_binding_fatal_context};

    let base = stage2.host_ptr(EL1_REGION_BASE, EL1_REGION_SIZE as usize)?;
    // SAFETY: the borrowed stage 2 retains the initialized EL1 region, and
    // its only vCPU is stopped at this fatal crossing.
    let region = unsafe { RetainedAbiRegion::new(base, EL1_REGION_SIZE as usize) }?;
    entry_binding_fatal_context(region, SOFT_CPU, registers)
}

/// Authenticate a stopped soft vCPU's native root-exit crossing
/// (`GRANT_OP_ROOT_EXIT`) as HVF does: the record lies on this CPU's EL1
/// stack and names the issued execution installed under `ttbr0`.
fn authenticated_root_exit(
    stage2: &SoftStage2,
    record_va: u64,
    cpu: u64,
    ttbr0: u64,
) -> Option<Aarch64Exit> {
    use carrick_aarch64::stopped_abi::{
        RetainedAbiRegion, StoppedAbiCrossing, root_stack_record, stopped_execution,
    };

    if !record_va.is_multiple_of(64) || cpu != u64::from(SOFT_CPU.raw()) {
        return None;
    }
    let base = stage2.host_ptr(EL1_REGION_BASE, EL1_REGION_SIZE as usize)?;
    // SAFETY: the borrowed stage 2 retains the initialized EL1 region, and
    // its only vCPU is stopped at this crossing.
    let region = unsafe { RetainedAbiRegion::new(base, EL1_REGION_SIZE as usize) }?;
    let execution = stopped_execution(region, SOFT_CPU, ttbr0)?;
    // SAFETY: `SOFT_CPU` is synchronously stopped at this root-exit crossing.
    let crossing = unsafe { StoppedAbiCrossing::new(region, SOFT_CPU) };
    let record = root_stack_record(&crossing, carrick_guest_arch::KernelVa::new(record_va))?;
    Some(Aarch64Exit::NativeRootExit {
        status: record.status_for(execution.binding)?,
        binding: execution.binding,
    })
}

/// One soft carrier's EL1 zone tables, retained for birth and MM issuance.
/// It names its carrier weakly: once that stage 2 drops, issuance refuses.
struct SoftBirthZone {
    stage2: Weak<ExclusiveStage2>,
    zone: NonNull<carrick_el1_abi::ZoneTables>,
    identity: carrick_hal::birth_serial::BirthSourceIdentity,
}

impl core::fmt::Debug for SoftBirthZone {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("SoftBirthZone")
            .field(&self.identity)
            .finish()
    }
}

// SAFETY: `zone` points into the EL1 region the stage 2 owns; it is only
// dereferenced while an upgraded `stage2` keeps that mapping alive, and only
// the zone's atomic issuers and leaf-locked namespace are touched.
unsafe impl Send for SoftBirthZone {}
unsafe impl Sync for SoftBirthZone {}

impl carrick_hal::birth_serial::RetainedBirthZone for SoftBirthZone {
    type Context = carrick_el1_abi::Aarch64ParkedContext;

    fn source_identity(&self) -> &carrick_hal::birth_serial::BirthSourceIdentity {
        &self.identity
    }

    fn with_retained_zone<T>(
        &self,
        op: impl FnOnce(&carrick_el1_abi::ZoneTables) -> T,
    ) -> Result<T, carrick_hal::birth_serial::BirthSourceError> {
        let _stage2 = self
            .stage2
            .upgrade()
            .ok_or(carrick_hal::birth_serial::BirthSourceError::StaleOwner)?;
        // SAFETY: the upgraded stage 2 owns the EL1 region mapping, which is
        // never unmapped before the stage 2 drops; `zone` is aligned inside it.
        Ok(op(unsafe { self.zone.as_ref() }))
    }
}

fn populate_stage2_for_image(
    image: &AddressSpace,
    el1_elf_override: Option<&[u8]>,
    ipc: Option<Arc<dyn IpcWindowBacking>>,
) -> Result<SoftStage2, TrapError> {
    let mut stage2 = SoftStage2::new()?;
    for region in image.regions() {
        let len = region.len();
        if len == 0 {
            continue;
        }
        let perms = MemPerms {
            read: region.perms.read,
            write: region.perms.write,
            exec: region.perms.execute,
        };
        let base = stage2.map_owned_anonymous(region.start, len, perms, region.shared)?;
        if region.start == LINUX_EL1_KERNEL_BASE {
            stage2
                .host_shared
                .register_aarch64_el1_region(LINUX_EL1_KERNEL_BASE, base.as_ptr())?;
        }
        let (init_off, bytes) = region.shared_initialized_bytes();
        if !bytes.is_empty() {
            if region.start == LINUX_EL1_KERNEL_BASE && init_off == 0 {
                // `AddressSpace::with_el1_region` packs `EL1_IMAGE`, zero
                // padding across `Counters`..`MmPortalSlots`, and
                // `EL1_STACK_GUARD_TABLES` into one slice. Copy only the
                // non-HostSharedAbi sub-ranges; the fresh anonymous mmap is
                // already zero-initialized across all HostSharedAbi tables.
                let image_end = bytes.len().min(LINUX_EL1_IMAGE_SIZE.raw() as usize);
                if image_end > 0 {
                    stage2.write_gpa_bytes(LINUX_EL1_KERNEL_BASE, &bytes[..image_end])?;
                }
                if bytes.len() > image_end {
                    let guard_start = (EL1_STACK_GUARD_TABLES_OFFSET as usize).min(bytes.len());
                    let guard_end = ((EL1_STACK_GUARD_TABLES_OFFSET + EL1_STACK_GUARD_TABLES_SIZE)
                        as usize)
                        .min(bytes.len());
                    if !bytes[image_end..guard_start].iter().all(|&b| b == 0)
                        || !bytes[guard_end..].iter().all(|&b| b == 0)
                    {
                        return Err(TrapError::Hypervisor(
                            "EL1 region initialized bytes contain non-zero data outside EL1_IMAGE and EL1_STACK_GUARD_TABLES".to_owned(),
                        ));
                    }
                    if guard_start < guard_end {
                        stage2.write_gpa_bytes(
                            EL1_STACK_GUARD_TABLES_BASE,
                            &bytes[guard_start..guard_end],
                        )?;
                    }
                }
            } else {
                let init_gpa = region.start.checked_add(init_off).ok_or_else(|| {
                    TrapError::Hypervisor("region init offset overflow".to_owned())
                })?;
                stage2.write_gpa_bytes(init_gpa, &bytes)?;
            }
        }
    }

    // Ensure the carrier maintenance root exists when an EL1 kernel region
    // is present.
    if stage2
        .host_ptr(LINUX_EL1_KERNEL_BASE, PAGE_BYTES_USIZE)
        .is_some()
    {
        if let Some(el1_elf) = el1_elf_override {
            overlay_el1_elf(&mut stage2, el1_elf)?;
        }
        // Enforce EL1 stack guard pages at stage 2 in addition to stage 1.
        let mut page = LINUX_EL1_KERNEL_BASE;
        while page < LINUX_EL1_KERNEL_BASE + LINUX_EL1_KERNEL_SIZE {
            if is_el1_stack_guard(page) {
                stage2.protect_stage2(
                    page,
                    GUEST_PAGE_BYTES,
                    MemPerms {
                        read: false,
                        write: false,
                        exec: false,
                    },
                )?;
            }
            page += GUEST_PAGE_BYTES;
        }
        // The dynamic metadata aperture stays unmapped at stage 2 until the
        // carrier maps retained ABI storage into it
        // (`SoftStage2::map_retained_metadata`), as on HVF.
        if stage2
            .host_ptr(LINUX_CARRIER_MAINT_ROOT_BASE, PAGE_BYTES_USIZE)
            .is_none()
        {
            let maint_tables = stage1_carrier_maintenance_page_tables();
            stage2.map_owned_anonymous(
                LINUX_CARRIER_MAINT_ROOT_BASE,
                maint_tables.len() as u64,
                MemPerms {
                    read: true,
                    write: true,
                    exec: false,
                },
                true,
            )?;
            stage2.write_gpa_bytes(LINUX_CARRIER_MAINT_ROOT_BASE, &maint_tables)?;
        }
        if stage2
            .host_ptr(LINUX_FD_CEILING_CONTROL_BASE, PAGE_BYTES_USIZE)
            .is_none()
        {
            stage2.map_owned_anonymous(
                LINUX_FD_CEILING_CONTROL_BASE,
                LINUX_FD_CEILING_CONTROL_SIZE,
                MemPerms {
                    read: true,
                    write: true,
                    exec: false,
                },
                true,
            )?;
            stage2
                .host_shared
                .register_fd_ceiling(LINUX_FD_CEILING_CONTROL_BASE)?;
        }
    }

    if let Some(ipc) = ipc {
        let dir_ptr = NonNull::new(ipc.directory_ptr())
            .ok_or_else(|| TrapError::Hypervisor("null IPC directory pointer".to_owned()))?;
        let pool_ptr = NonNull::new(ipc.pool_ptr())
            .ok_or_else(|| TrapError::Hypervisor("null IPC pool pointer".to_owned()))?;
        let dir_len = ipc.directory_len() as u64;
        let pool_len = ipc.pool_len() as u64;
        let rw = MemPerms {
            read: true,
            write: true,
            exec: false,
        };
        // SAFETY: `stage2.retain_ipc_backing(ipc)` pins both allocations for the
        // entire lifetime of `stage2`.
        unsafe {
            stage2.map_external_stage2(EL1_IPC_BASE, dir_ptr, dir_len, rw, true)?;
            stage2.map_external_stage2(EL1_IPC_POOL_BASE, pool_ptr, pool_len, rw, true)?;
        }
        stage2
            .host_shared
            .register_ipc_directory(EL1_IPC_BASE, dir_len)?;
        stage2
            .host_shared
            .register_ipc_pool(EL1_IPC_POOL_BASE, pool_len)?;
        stage2.retain_ipc_backing(ipc);
    }

    Ok(stage2)
}

fn overlay_el1_elf(stage2: &mut SoftStage2, el1_elf: &[u8]) -> Result<(), TrapError> {
    let plan = carrick_mem::elf::plan_elf_load_bytes_for(el1_elf, 183)
        .map_err(|e| TrapError::Hypervisor(format!("parse EL1 ELF override: {e}")))?;
    let image_span = usize::try_from(LINUX_EL1_IMAGE_SIZE.raw())
        .map_err(|_| TrapError::Hypervisor("EL1 image size overflow".to_owned()))?;
    zero_range_chunked(LINUX_EL1_KERNEL_BASE, image_span, |addr, zeros| {
        stage2
            .write_gpa_bytes(addr, zeros)
            .map_err(|_| MemoryError::OutOfBounds {
                address: addr,
                length: zeros.len(),
            })
    })
    .map_err(|e| TrapError::Hypervisor(format!("zero EL1 image: {e}")))?;
    for seg in &plan.segments {
        let file_off = usize::try_from(seg.file_offset)
            .map_err(|_| TrapError::Hypervisor("EL1 segment offset overflow".to_owned()))?;
        let file_sz = usize::try_from(seg.file_size)
            .map_err(|_| TrapError::Hypervisor("EL1 segment size overflow".to_owned()))?;
        let slice = el1_elf
            .get(file_off..file_off.saturating_add(file_sz))
            .ok_or_else(|| TrapError::Hypervisor("EL1 segment truncated".to_owned()))?;
        stage2.write_gpa_bytes(seg.virtual_address, slice)?;
    }
    if let Some(loaded_ptr) = stage2.host_ptr(LINUX_EL1_KERNEL_BASE, image_span) {
        // SAFETY: `loaded_ptr` spans `image_span` initialized bytes in `stage2`.
        let loaded_image =
            unsafe { core::slice::from_raw_parts(loaded_ptr.cast_const(), image_span) };
        carrick_el1_abi::check_image_abi(loaded_image)
            .map_err(|e| TrapError::Hypervisor(format!("EL1 image ABI mismatch: {e:?}")))?;
    }
    stage2.write_gpa_bytes(EL1_STACK_GUARD_TABLES_BASE, &el1_stack_guard_tables())?;
    Ok(())
}

impl<X: SpawnExecutor> SoftAarch64Vmm<X> {
    /// Inspect the mapped EL1 [`carrick_el1_abi::Counters`] struct through
    /// typed `&AtomicU64` loads (never raw `read_gpa` byte copies).
    pub fn with_el1_counters<R>(
        &self,
        f: impl FnOnce(&carrick_el1_abi::Counters) -> R,
    ) -> Option<R> {
        self.stage2
            .arbiter
            .borrow_when_released()
            .with_el1_counters(f)
    }
}

impl<X: SpawnExecutor> GuestVmBackend for SoftAarch64Vmm<X> {
    fn host_ptr(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        self.stage2
            .arbiter
            .borrow_when_released()
            .host_ptr(gpa, len)
    }

    fn write_gpa(&self, gpa: u64, bytes: &[u8]) -> Result<(), TrapError> {
        self.stage2
            .arbiter
            .borrow_when_released()
            .write_gpa_bytes(gpa, bytes)
    }

    fn fork_ram_strategy(&self) -> ForkRamStrategy {
        ForkRamStrategy::Cow
    }

    fn wait_for_vcpu_slot() {}
}

impl<X: SpawnExecutor + Send + 'static> SoftAarch64Vmm<X>
where
    X::Error: core::fmt::Debug,
{
    /// Table arena source allocating 2 MiB stage-1 table pool slots for the
    /// soft root's relocated primary root and any extension arenas.
    pub(crate) fn table_arena_source(
        &self,
    ) -> Box<dyn carrick_mmu_core::aarch64::TableArenaSource> {
        Box::new(SoftStage1ArenaSource {
            stage2: Arc::clone(&self.stage2),
        })
    }
}

/// Resolves live read-write stage-1 table arenas in `SoftStage2` for
/// `Stage1Authority` (relocating the root into the stage-1 table pool and
/// editing extension arenas).
struct SoftStage1HostResolver {
    stage2: Arc<ExclusiveStage2>,
}

// SAFETY: Every pointer answered by `frame_host` points into a live
// `HostAccess::ReadWrite` stage-2 window retained by `self.stage2` for the
// carrier's lifetime (or until explicitly unmapped as unused).
unsafe impl carrick_mmu_core::aarch64::HostArenaResolver for SoftStage1HostResolver {
    fn host_ptr_for_range(&self, base: u64, len: usize) -> Option<*mut u8> {
        use carrick_hal::fork_stock::frame_venue::ForkFrameVenue as _;
        let needed = if len == 0 {
            if base == carrick_mem::memory::LINUX_PAGE_TABLES_BASE {
                carrick_mem::memory::LINUX_PAGE_TABLES_SIZE as usize
            } else {
                carrick_aarch64::stage1_authority::STAGE1_TABLE_ARENA_SIZE as usize
            }
        } else {
            len
        };
        self.stage2
            .arbiter
            .borrow_when_released()
            .frame_host(FrameGpa::new(base), needed)
            .map(NonNull::as_ptr)
    }

    fn host_ptr_for_base(&self, base: u64) -> Option<*mut u8> {
        self.host_ptr_for_range(base, 0)
    }

    fn publish_user_executable(&self, output: u64, len: u64) -> Result<(), PageTableError> {
        self.stage2
            .arbiter
            .borrow_when_released()
            .publish_user_executable(output, len)
    }
}

impl carrick_aarch64::stage1_authority::TableArenaPublisher for SoftStage1HostResolver {
    fn publish_extension_arenas(
        &self,
        manager: &carrick_mmu_core::aarch64::PageTableManager,
    ) -> Result<(), String> {
        use carrick_hal::fork_stock::frame_venue::ForkFrameVenue as _;
        let stage2 = self.stage2.arbiter.borrow_when_released();
        let arena_len = carrick_aarch64::stage1_authority::STAGE1_TABLE_ARENA_SIZE as usize;
        for base in manager.extension_arena_bases() {
            if stage2.frame_host(FrameGpa::new(base), arena_len).is_none() {
                return Err(format!("soft stage-1 extension arena {base:#x} not backed"));
            }
        }
        Ok(())
    }

    fn publish_raw_table_arena(&self, base: u64) -> Result<(), String> {
        use carrick_hal::fork_stock::frame_venue::ForkFrameVenue as _;
        let arena_len = carrick_aarch64::stage1_authority::STAGE1_TABLE_ARENA_SIZE as usize;
        self.stage2
            .arbiter
            .borrow_when_released()
            .frame_host(FrameGpa::new(base), arena_len)
            .map(|_| ())
            .ok_or_else(|| format!("soft stage-1 raw table arena {base:#x} not backed"))
    }

    fn retire_raw_table_arena(&self, _base: u64) -> Result<(), String> {
        // `SoftStage1ArenaSource::return_arena` unmaps the unused pool slot.
        Ok(())
    }
}

/// Allocates 2 MiB pool slots in `AARCH64_STAGE1_TABLE_POOL_BASE` (after the
/// fork-stock arenas) for the soft root's relocated primary table and growth.
struct SoftStage1ArenaSource {
    stage2: Arc<ExclusiveStage2>,
}

impl core::fmt::Debug for SoftStage1ArenaSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SoftStage1ArenaSource")
            .finish_non_exhaustive()
    }
}

impl carrick_mmu_core::aarch64::TableArenaSource for SoftStage1ArenaSource {
    fn id(&self) -> carrick_mmu_core::aarch64::TableArenaSourceId {
        carrick_mmu_core::aarch64::TableArenaSourceId(carrick_mmu_core::aarch64::SubstrateGpa(
            carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_BASE,
        ))
    }

    fn take_arena(&mut self) -> Option<carrick_mmu_core::aarch64::SubstrateGpa> {
        self.stage2
            .arbiter
            .borrow_when_released()
            .allocate_table_pool_slot_with_owner()
            .ok()
            .map(|(root, _, _)| carrick_mmu_core::aarch64::SubstrateGpa(root.address().raw()))
    }

    fn return_arena(&mut self, arena: carrick_mmu_core::aarch64::SubstrateGpa) {
        let _ = self.stage2.arbiter.borrow_when_released().unmap_stage2(
            arena.0,
            carrick_aarch64::stage1_authority::STAGE1_TABLE_ARENA_SIZE,
        );
    }
}

impl<X: SpawnExecutor + Send + 'static> Aarch64Vmm for SoftAarch64Vmm<X>
where
    X::Error: core::fmt::Debug,
{
    /// The soft carrier's executor pool adopts every born thread and gives
    /// it its own task binding; the threads take turns on the one seat.
    /// Soft A64 serves sibling threads (#3901), guest COW grant supply /
    /// settlement (`CowSupply::GuestGrant`), and native process fork / vfork
    /// (`ProcessFork::Native`, #4102 L6a-2 slice 3).
    const PROFILE: carrick_hal::carrier::CarrierProfile = carrick_hal::carrier::CarrierProfile {
        executors: carrick_guest_arch::carrier_capabilities::ThreadExecutors::Siblings,
        policies: carrick_guest_arch::carrier_capabilities::ImplementedPolicies {
            process_fork: carrick_guest_arch::carrier_capabilities::ProcessFork::Native,
            job_control: carrick_guest_arch::carrier_capabilities::JobControl::Served,
            cow_supply: carrick_guest_arch::carrier_capabilities::CowSupply::GuestGrant,
            host_thread_birth: carrick_guest_arch::carrier_capabilities::HostThreadBirth::Refused,
            ..carrick_aarch64::AARCH64_DEFAULT_PROFILE.policies
        },
    };

    fn carrier_counter_frequency(&self) -> Result<carrick_guest_arch::CounterFrequency, TrapError> {
        let frequency = core::num::NonZeroU64::new(DEFAULT_CNTFRQ_HZ).ok_or_else(|| {
            TrapError::Hypervisor(
                "soft carrier counter frequency absent or zero before ARM guest entry".into(),
            )
        })?;
        Ok(carrick_guest_arch::CounterFrequency::new(frequency))
    }

    type Vcpu = SoftAarch64Vcpu<X>;
    type AnonymousDiscard = ();
    type KickHandle = SoftKickHandle;
    type SiblingBuilder = ();
    type ProcessBuilder = ();

    fn publish_user_executable(&self, output: u64, len: u64) -> Result<(), PageTableError> {
        self.stage2
            .arbiter
            .borrow_when_released()
            .publish_user_executable(output, len)
    }

    fn carrier_maintenance_root(&self) -> Result<CarrierMaintenanceRoot, TrapError> {
        Ok(CarrierMaintenanceRoot::new(Gpa::new(
            LINUX_CARRIER_MAINT_ROOT_BASE,
        )))
    }

    /// The soft carrier stocks the same bounded number of fork-table arenas
    /// as HVF.
    fn native_fork_table_arenas(&self) -> usize {
        fork_stock::SOFT_FORK_TABLE_ARENAS
    }

    /// Install the soft carrier's fork stock once, through the neutral
    /// install: each arena's pool slot becomes a stage-2 window, and the
    /// lifecycle records live in one retained aperture extent.
    fn install_native_fork_stock(
        &self,
        resources: carrick_hal::fork_stock::NativeForkStockResources,
    ) -> Result<(), TrapError> {
        let mut stage2 = self.stage2.arbiter.borrow_when_released();
        self.stage2
            .fork_stock
            .install(&mut stage2, &self.stage2.aperture, resources)
    }

    fn bind_stage1_page_tables(
        &mut self,
        page_tables: carrick_aarch64::stage1_authority::Stage1Authority,
    ) {
        let resolver = Arc::new(SoftStage1HostResolver {
            stage2: Arc::clone(&self.stage2),
        });
        page_tables.set_arena_publisher(Arc::clone(&resolver)
            as Arc<dyn carrick_aarch64::stage1_authority::TableArenaPublisher>);
        // SAFETY: `SoftStage1HostResolver` resolves only live `HostAccess::ReadWrite`
        // stage-2 windows retained by `self.stage2` (`Arc<ExclusiveStage2>`).
        unsafe {
            let _ = page_tables.bind_live_backing(resolver);
        }
    }

    /// The carrier's one ASID allocator: the root's ASID and every forked
    /// child's come from it, so no two live address spaces share one.
    fn carrier_asid_allocator(&self) -> Option<carrick_hal::asid::AsidAllocator> {
        Some(self.stage2.fork_stock.asids())
    }

    fn map_stage2(
        &mut self,
        ipa: u64,
        host: *mut u8,
        len: u64,
        perms: MemPerms,
    ) -> Result<(), TrapError> {
        let ptr = NonNull::new(host)
            .ok_or_else(|| TrapError::Hypervisor("map_stage2 given null host ptr".to_owned()))?;
        // SAFETY: `Aarch64Vmm::map_stage2` caller retains `host` for the mapping's life.
        unsafe {
            self.stage2
                .arbiter
                .borrow_when_released()
                .map_external_stage2(ipa, ptr, len, perms, false)
        }
    }

    fn read_gpa(&self, gpa: u64, len: usize) -> Result<Vec<u8>, TrapError> {
        let mut out = vec![0u8; len];
        self.stage2
            .arbiter
            .borrow_when_released()
            .read_gpa_bytes(gpa, &mut out)?;
        Ok(out)
    }

    fn protections(&self) -> Option<LegacyProtectionRead<'_>> {
        Some(LegacyProtectionRead::borrowed(&self.protections))
    }

    fn exec_protections(&self) -> Option<UserMemoryAuthority> {
        Some(UserMemoryAuthority::from_legacy(Arc::clone(
            &self.protections,
        )))
    }

    fn frame_cow_authority(&self) -> Option<Arc<dyn carrick_hal::FrameCowAuthority>> {
        self.frame_cow_authority.clone()
    }

    fn backs_external_first_touch(&self) -> bool {
        true
    }

    fn translated_read(&self, va: u64, ipa: u64, len: usize) -> Result<Vec<u8>, MemoryError> {
        let mut out = vec![0u8; len];
        self.translated_read_into(va, ipa, &mut out)?;
        Ok(out)
    }

    fn translated_read_into(&self, va: u64, ipa: u64, dst: &mut [u8]) -> Result<(), MemoryError> {
        let gpa = self.resolve_alias_gpa(va, ipa, dst.len()).unwrap_or(ipa);
        self.stage2
            .arbiter
            .borrow_when_released()
            .read_gpa_bytes(gpa, dst)
            .map_err(|_| MemoryError::OutOfBounds {
                address: va,
                length: dst.len(),
            })
    }

    fn translated_write(&mut self, va: u64, ipa: u64, bytes: &[u8]) -> Result<(), MemoryError> {
        let gpa = self.resolve_alias_gpa(va, ipa, bytes.len()).unwrap_or(ipa);
        self.stage2
            .arbiter
            .borrow_when_released()
            .write_gpa_bytes(gpa, bytes)
            .map_err(|_| MemoryError::OutOfBounds {
                address: va,
                length: bytes.len(),
            })
    }

    fn translated_atomic_load_u32(&self, va: u64, ipa: u64) -> Result<u32, MemoryError> {
        if va & 3 != 0 || ipa & 3 != 0 {
            return Err(MemoryError::OutOfBounds {
                address: va,
                length: size_of::<u32>(),
            });
        }
        let gpa = self
            .resolve_alias_gpa(va, ipa, size_of::<u32>())
            .unwrap_or(ipa);
        let stage2 = self.stage2.arbiter.borrow_when_released();
        let ptr = stage2
            .host_ptr(gpa, size_of::<u32>())
            .ok_or(MemoryError::OutOfBounds {
                address: va,
                length: size_of::<u32>(),
            })?;
        if (ptr as usize) & 3 != 0 {
            return Err(MemoryError::OutOfBounds {
                address: va,
                length: size_of::<u32>(),
            });
        }
        // SAFETY: `host_ptr` verified 4 live bytes in one mapped stage-2 window
        // and we checked 4-byte alignment; the stage-2 borrow keeps the window
        // mapped for the duration of this atomic load.
        let atomic = unsafe { &*(ptr.cast::<std::sync::atomic::AtomicU32>()) };
        Ok(atomic.load(Ordering::Acquire))
    }

    fn translated_atomic_compare_exchange_u32(
        &mut self,
        va: u64,
        ipa: u64,
        expected: u32,
        desired: u32,
    ) -> Result<u32, MemoryError> {
        if va & 3 != 0 || ipa & 3 != 0 {
            return Err(MemoryError::OutOfBounds {
                address: va,
                length: size_of::<u32>(),
            });
        }
        let gpa = self
            .resolve_alias_gpa(va, ipa, size_of::<u32>())
            .unwrap_or(ipa);
        let mut stage2 = self.stage2.arbiter.borrow_when_released();
        let ptr = stage2
            .host_ptr(gpa, size_of::<u32>())
            .ok_or(MemoryError::OutOfBounds {
                address: va,
                length: size_of::<u32>(),
            })?;
        if (ptr as usize) & 3 != 0 {
            return Err(MemoryError::OutOfBounds {
                address: va,
                length: size_of::<u32>(),
            });
        }
        let frame = gpa & !(GUEST_PAGE_BYTES - 1);
        stage2
            .extents
            .invalidate_host_written_page(FrameGpa::new(frame), OWNER)
            .map_err(|e| {
                MemoryError::HostMap(format!(
                    "soft stage-2: invalidate code frame {frame:#x}: {e:?}"
                ))
            })?;
        // SAFETY: `host_ptr` verified 4 live writable bytes in one mapped
        // stage-2 window and we checked 4-byte alignment.
        let atomic = unsafe { &*(ptr.cast::<std::sync::atomic::AtomicU32>()) };
        Ok(
            match atomic.compare_exchange(expected, desired, Ordering::AcqRel, Ordering::Acquire) {
                Ok(prev) | Err(prev) => prev,
            },
        )
    }

    fn set_no_access(&mut self, address: u64, len: usize, no_access: bool) {
        self.protections.set_no_access(address, len, no_access);
    }

    fn zero_backing(&mut self, address: u64, len: usize) -> Result<(), MemoryError> {
        let mut stage2 = self.stage2.arbiter.borrow_when_released();
        let host_aliases = &self.host_aliases;
        zero_range_chunked(address, len, |addr, zeros| {
            let gpa = if !host_aliases.is_empty()
                && let Some(end) = addr.checked_add(zeros.len() as u64)
                && let Some((&entry_start, alias)) = host_aliases.range(..=addr).next_back()
                && end <= alias.va_end
            {
                alias.gpa_start + (addr - entry_start)
            } else {
                addr
            };
            stage2
                .write_gpa_bytes(gpa, zeros)
                .map_err(|_| MemoryError::OutOfBounds {
                    address: addr,
                    length: zeros.len(),
                })
        })
    }

    fn begin_alias_inventory(
        &mut self,
        reservation: FrameInventoryReservation,
    ) -> Result<(), TrapError> {
        if self.pending_alias_inventory.is_some() {
            return Err(TrapError::Hypervisor(
                "overlapping soft AArch64 alias inventory transaction".to_owned(),
            ));
        }
        self.pending_alias_inventory = Some(PendingAliasInventory::Armed(reservation));
        Ok(())
    }

    fn take_alias_inventory(&mut self) -> Option<FrameInventoryCommit<()>> {
        match self.pending_alias_inventory.take() {
            Some(PendingAliasInventory::Committed(commit)) => {
                self.staged_alias_va = None;
                Some(commit)
            }
            other => {
                self.pending_alias_inventory = other;
                None
            }
        }
    }

    fn abandon_alias_inventory(&mut self) -> bool {
        if let Some(va) = self.staged_alias_va.take()
            && let Some(alias) = self.host_aliases.get_mut(&va)
        {
            alias.inventory = None;
        }
        self.pending_alias_inventory.take().is_some()
    }

    fn shared_futex_location(&self, backing_gpa: Gpa) -> Option<SharedFutexLocation> {
        self.stage2
            .arbiter
            .borrow_when_released()
            .shared_futex_location(backing_gpa.raw(), 4)
    }

    fn publish_shared_repoint(
        &mut self,
        va: u64,
        target_ipa: u64,
        len: usize,
        _access: carrick_mmu_core::aarch64::UserLeafAccess,
    ) -> Result<(), TrapError> {
        if len == 0 || !(SOFT_ALIAS_GPA_BASE..SOFT_ALIAS_GPA_LIMIT).contains(&target_ipa) {
            return Ok(());
        }
        if !va.is_multiple_of(GUEST_PAGE_BYTES) || !target_ipa.is_multiple_of(GUEST_PAGE_BYTES) {
            return Err(TrapError::Hypervisor(format!(
                "unaligned shared repoint va={va:#x} target_ipa={target_ipa:#x}"
            )));
        }
        let aligned_len = self
            .stage2
            .arbiter
            .borrow_when_released()
            .geometry()
            .align_up_guest(len as u64)
            .filter(|v| *v > 0)
            .ok_or_else(|| TrapError::Hypervisor(format!("invalid repoint length {len:#x}")))?;
        let va_end = va.checked_add(aligned_len).ok_or_else(|| {
            TrapError::Hypervisor(format!("repoint VA overflow {va:#x}+{aligned_len:#x}"))
        })?;
        retire_host_alias_range(
            &mut self.host_aliases,
            self.kernel_inventory.as_ref(),
            &self.stage2,
            &mut self.next_alias_gpa,
            va,
            aligned_len,
        )?;
        self.host_aliases.insert(
            va,
            SoftHostAlias {
                va_end,
                gpa_start: target_ipa,
                inventory: None,
            },
        );
        Ok(())
    }

    fn on_unmap(&mut self, va: u64, len: usize) -> Result<(), TrapError> {
        if len == 0 || self.host_aliases.is_empty() {
            return Ok(());
        }
        let aligned_len = self
            .stage2
            .arbiter
            .borrow_when_released()
            .geometry()
            .align_up_guest(len as u64)
            .filter(|v| *v > 0)
            .ok_or_else(|| TrapError::Hypervisor(format!("invalid unmap length {len:#x}")))?;
        retire_host_alias_range(
            &mut self.host_aliases,
            self.kernel_inventory.as_ref(),
            &self.stage2,
            &mut self.next_alias_gpa,
            va,
            aligned_len,
        )
    }

    fn add_alias(
        &mut self,
        va: u64,
        _ipa: u64,
        len: u64,
        payload: &[u8],
        backing: HostAliasBacking,
    ) -> Result<(u64, bool), TrapError> {
        if !va.is_multiple_of(GUEST_PAGE_BYTES) {
            return Err(TrapError::Hypervisor(format!(
                "unaligned alias guest VA {va:#x}"
            )));
        }
        let mut stage2 = self.stage2.arbiter.borrow_when_released();
        let aligned_len = stage2
            .geometry()
            .align_up_guest(len)
            .filter(|v| *v > 0)
            .ok_or_else(|| TrapError::Hypervisor(format!("invalid alias length {len:#x}")))?;
        let va_end = va.checked_add(aligned_len).ok_or_else(|| {
            TrapError::Hypervisor(format!("alias VA overflow {va:#x}+{aligned_len:#x}"))
        })?;
        let gpa = stage2
            .allocate_free_gpa(self.next_alias_gpa, SOFT_ALIAS_GPA_LIMIT, aligned_len)
            .or_else(|| {
                stage2.allocate_free_gpa(SOFT_ALIAS_GPA_BASE, SOFT_ALIAS_GPA_LIMIT, aligned_len)
            })
            .ok_or_else(|| {
                TrapError::Hypervisor("soft stage-2 alias arena exhausted".to_owned())
            })?;

        let writable = match &backing {
            HostAliasBacking::Anonymous { .. } => true,
            HostAliasBacking::File {
                host_prot, sharing, ..
            } => match sharing {
                HostAliasSharing::Private => true,
                HostAliasSharing::Shared => (*host_prot & libc::PROT_WRITE) != 0,
            },
        };
        let perms = MemPerms::ReadWriteExec;

        match backing {
            HostAliasBacking::Anonymous { sharing } => {
                stage2.map_owned_anonymous(gpa, aligned_len, perms, sharing.is_shared())?;
                if !payload.is_empty()
                    && let Err(err) = stage2.write_gpa_bytes(gpa, payload)
                {
                    let _ = stage2.unmap_stage2(gpa, aligned_len);
                    return Err(err);
                }
            }
            HostAliasBacking::File {
                fd,
                offset,
                host_prot,
                sharing,
            } => {
                stage2.map_file_alias(
                    gpa,
                    aligned_len,
                    FileAliasSpec {
                        raw_fd: fd.as_raw_fd(),
                        offset,
                        host_prot,
                        sharing,
                        perms,
                    },
                )?;
            }
        }
        drop(stage2);

        let inv_record = if let Some(PendingAliasInventory::Armed(mut reservation)) =
            self.pending_alias_inventory.take()
        {
            let stage_result = (|| -> Result<AliasInventoryRecord, TrapError> {
                let transaction = reservation.transaction();
                let frame = reservation
                    .claim_frame()
                    .map_err(|e| TrapError::Hypervisor(format!("alias claim_frame: {e}")))?;
                let mapping = reservation
                    .claim_mapping()
                    .map_err(|e| TrapError::Hypervisor(format!("alias claim_mapping: {e}")))?;
                let generation = MappingGeneration::from_backend_counter(NonZeroU64::MIN);
                let length_nz = NonZeroU64::new(aligned_len)
                    .ok_or_else(|| TrapError::Hypervisor("alias zero aligned_len".to_owned()))?;
                let length = FrameLength::from_mapping_extent(length_nz);
                let inv_perms = MemPerms {
                    read: true,
                    write: writable,
                    exec: false,
                };
                reservation
                    .push(FrameInventoryEvent::PrepareMapping {
                        transaction,
                        frame,
                        mapping,
                        generation,
                        gpa: Gpa::new(gpa),
                        length,
                        permissions: inv_perms,
                    })
                    .map_err(|e| TrapError::Hypervisor(format!("alias PrepareMapping: {e}")))?;
                reservation
                    .push(FrameInventoryEvent::PublishMapping {
                        transaction,
                        mapping,
                        generation,
                    })
                    .map_err(|e| TrapError::Hypervisor(format!("alias PublishMapping: {e}")))?;
                self.pending_alias_inventory =
                    Some(PendingAliasInventory::Committed(reservation.commit(())));
                Ok(AliasInventoryRecord {
                    frame,
                    mapping,
                    generation: NonZeroU64::MIN,
                    permissions: inv_perms,
                })
            })();
            match stage_result {
                Ok(rec) => Some(rec),
                Err(err) => {
                    let _ = self
                        .stage2
                        .arbiter
                        .borrow_when_released()
                        .unmap_stage2(gpa, aligned_len);
                    return Err(err);
                }
            }
        } else {
            None
        };

        if let Err(err) = retire_host_alias_range(
            &mut self.host_aliases,
            self.kernel_inventory.as_ref(),
            &self.stage2,
            &mut self.next_alias_gpa,
            va,
            aligned_len,
        ) {
            let _ = self.abandon_alias_inventory();
            let _ = self
                .stage2
                .arbiter
                .borrow_when_released()
                .unmap_stage2(gpa, aligned_len);
            return Err(err);
        }
        self.host_aliases.insert(
            va,
            SoftHostAlias {
                va_end,
                gpa_start: gpa,
                inventory: inv_record,
            },
        );
        if inv_record.is_some() {
            self.staged_alias_va = Some(va);
        }
        if aligned_len <= 0x1_0000_0000
            && let Some(next) = gpa.checked_add(aligned_len)
            && next < SOFT_ALIAS_GPA_LIMIT
        {
            self.next_alias_gpa = next;
        }

        Ok((gpa, writable))
    }

    fn add_vcpu(&mut self) -> Result<Self::Vcpu, TrapError> {
        struct ReservedSeatGuard {
            slot: usize,
            slots: Arc<Mutex<[bool; carrick_softmmu::SOFT_VCPU_MEMBERS]>>,
            armed: bool,
        }
        impl Drop for ReservedSeatGuard {
            fn drop(&mut self) {
                if self.armed {
                    let mut slots = self.slots.lock().unwrap_or_else(|p| p.into_inner());
                    slots[self.slot] = false;
                }
            }
        }
        let slot = {
            let mut slots = self.seat_slots.lock().unwrap_or_else(|p| p.into_inner());
            let slot = (1..carrick_softmmu::SOFT_VCPU_MEMBERS)
                .find(|&idx| !slots[idx])
                .ok_or_else(|| {
                    TrapError::Hypervisor("soft carrier: every vCPU slot is seated".into())
                })?;
            slots[slot] = true;
            slot
        };
        let mut guard = ReservedSeatGuard {
            slot,
            slots: Arc::clone(&self.seat_slots),
            armed: true,
        };
        let executor = {
            let spawner = self.spawner.lock().unwrap_or_else(|p| p.into_inner());
            X::spawn(&*spawner)
        }
        .map_err(|e| TrapError::Hypervisor(format!("spawn sibling executor: {e:?}")))?;
        let n = slot as u64;
        let seat = Arc::new(SoftRunSeat::new(slot_mpidr(n)));
        self.stage2.arbiter.seat(&seat);
        guard.armed = false;
        let vcpu = SoftAarch64Vcpu::new_seated(
            boot_cpu(n, self.boot_count),
            executor,
            Arc::clone(&self.stage2),
            seat,
            Some((slot, Arc::clone(&self.seat_slots))),
            None,
            self.boot_count,
        );
        Ok(vcpu)
    }

    fn execve_rebuild(
        &mut self,
        _vcpu: &mut Self::Vcpu,
        _new_image: &AddressSpace,
    ) -> Result<(), TrapError> {
        Err(TrapError::Hypervisor(
            "SoftAarch64Vmm single-process facade does not implement execve_rebuild (#1236 M2 R1)"
                .to_owned(),
        ))
    }

    fn kick_handle(&self) -> Self::KickHandle {
        SoftKickHandle {
            seat: Arc::clone(&self.seat),
        }
    }

    fn build_sibling_builder(
        &self,
        _vcpu: &Self::Vcpu,
        _entry: GuestEntryRegs,
    ) -> Result<Self::SiblingBuilder, TrapError> {
        Err(TrapError::Hypervisor(
            "SoftAarch64Vmm single-process facade does not implement sibling threads (#1236 M2 R1)"
                .to_owned(),
        ))
    }

    fn materialize_sibling(
        _builder: Self::SiblingBuilder,
    ) -> Result<(Self, Self::Vcpu), TrapError> {
        Err(TrapError::Hypervisor(
            "SoftAarch64Vmm single-process facade does not implement sibling threads (#1236 M2 R1)"
                .to_owned(),
        ))
    }

    fn set_guest_sp(&self, vcpu: &Self::Vcpu, sp: u64) -> Result<(), TrapError> {
        vcpu.sp_pending.store(sp, Ordering::Relaxed);
        vcpu.sp_dirty.store(true, Ordering::Release);
        Ok(())
    }

    fn fresh_fork_kicker(&self) -> Arc<dyn VcpuRegistry> {
        Arc::new(GenericVcpuRegistry::new())
    }

    /// Soft file windows are mapped whole when they are added, so no lazy
    /// file grant is ever owed. One reaching here fails the run loudly; it
    /// must never decline and turn a valid page into the fault's `SIGSEGV`.
    fn prepare_owner_frame_grant(
        &self,
        _target: TransferTarget,
        _window: carrick_el1_abi::PortalGrantWindow,
    ) -> Result<TransferPreparation, TrapError> {
        Err(TrapError::Hypervisor(
            "the soft carrier does not serve lazy owner file grants".to_owned(),
        ))
    }

    fn task_continuation(
        &self,
        vcpu: &Self::Vcpu,
    ) -> Result<Option<carrick_hal::threaded::Aarch64SyscallContinuationV1>, TrapError> {
        let Some(mailbox) = vcpu.mailbox.as_ref() else {
            return Ok(None);
        };
        mailbox.export_task_continuation().map_err(|error| {
            TrapError::Hypervisor(format!("export syscall continuation: {error:?}"))
        })
    }

    fn take_task_continuation_for_executor_switch(
        &mut self,
        vcpu: &mut Self::Vcpu,
    ) -> Result<Option<carrick_hal::threaded::Aarch64SyscallContinuationV1>, TrapError> {
        let Some(mailbox) = vcpu.mailbox.as_mut() else {
            return Ok(None);
        };
        mailbox
            .take_task_continuation_for_executor_switch()
            .map_err(|error| {
                TrapError::Hypervisor(format!("detach syscall continuation: {error:?}"))
            })
    }

    fn install_task_continuation_for_executor_switch(
        &mut self,
        vcpu: &mut Self::Vcpu,
        continuation: Option<carrick_hal::threaded::Aarch64SyscallContinuationV1>,
    ) -> Result<(), TrapError> {
        if let Some(continuation) = continuation {
            let mailbox = vcpu.mailbox.as_mut().ok_or_else(|| {
                TrapError::Hypervisor(
                    "attach syscall continuation: soft vCPU has no syscall mailbox".to_owned(),
                )
            })?;
            mailbox
                .import_task_continuation(continuation)
                .map_err(|error| {
                    TrapError::Hypervisor(format!("attach syscall continuation: {error:?}"))
                })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rw_perms() -> MemPerms {
        MemPerms {
            read: true,
            write: true,
            exec: false,
        }
    }

    /// The soft carrier as the fork stock's frame venue (#4102 L6a-2): the
    /// shared hygiene in `carrick_hal::fork_stock::frame_venue` reads and
    /// clears through the soft windows `map_owned_anonymous` installs.
    #[test]
    fn soft_frame_venue_answers_only_a_span_one_installed_window_covers() {
        use carrick_hal::fork_stock::frame_venue::{
            ForkFrameVenue, clear_tables, physical_ptr, tables_clean,
        };
        let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
        let gpa = carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_BASE;
        let len = 4 * GUEST_PAGE_BYTES;
        let host = stage2
            .map_owned_anonymous(gpa, len, rw_perms(), false)
            .expect("map a table arena window");

        let frame = FrameGpa::new(gpa + 0x3000);
        assert_eq!(
            stage2.frame_host(frame, 4096),
            NonNull::new(host.as_ptr().wrapping_add(0x3000))
        );
        assert_eq!(
            physical_ptr::<[u8; 4096]>(&stage2, frame).map(|ptr| ptr as usize),
            Ok(host.as_ptr() as usize + 0x3000)
        );
        assert_eq!(
            stage2.frame_host(FrameGpa::new(gpa + len - 4095), 4096),
            None,
            "a span past the window's end was answered"
        );
        assert_eq!(stage2.frame_host(FrameGpa::new(gpa - 4096), 4096), None);

        // Two table frames, dirtied at their last byte, cleared all or
        // nothing through the shared hygiene.
        let tables = [
            carrick_guest_arch::RootGpa::page_aligned(FrameGpa::new(gpa + 0x1000)).unwrap(),
            carrick_guest_arch::RootGpa::page_aligned(FrameGpa::new(gpa + 0x2000)).unwrap(),
        ];
        stage2.write_gpa_bytes(gpa + 0x1fff, &[0x81]).unwrap();
        stage2.write_gpa_bytes(gpa + 0x2fff, &[0x18]).unwrap();
        // SAFETY (every hygiene call below): read-write test frames in a
        // window this stage 2 owns, which nothing else touches.
        assert!(!unsafe { tables_clean(&stage2, &tables) });
        let unmapped = carrick_guest_arch::RootGpa::page_aligned(FrameGpa::new(gpa + len)).unwrap();
        // SAFETY: test frames nothing else uses.
        assert!(!unsafe { clear_tables(&stage2, &[tables[0], unmapped]) });
        let mut byte = [0u8; 1];
        stage2.read_gpa_bytes(gpa + 0x1fff, &mut byte).unwrap();
        assert_eq!(byte, [0x81], "a frame was cleared beside an unmapped one");
        // SAFETY: as above.
        assert!(unsafe { clear_tables(&stage2, &tables) });
        assert!(unsafe { tables_clean(&stage2, &tables) });
        assert_eq!(
            stage2.frame_host(FrameGpa::new(gpa + len), 0),
            None,
            "an empty span one past the window was answered"
        );
    }

    /// Host memory for an external window, unmapped when dropped.
    #[derive(Debug)]
    struct TestHostPages {
        base: NonNull<u8>,
        len: usize,
    }

    impl TestHostPages {
        fn new(len: usize) -> Self {
            // SAFETY: a fresh private anonymous mapping.
            let raw = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            assert_ne!(raw, libc::MAP_FAILED);
            Self {
                base: NonNull::new(raw.cast()).unwrap(),
                len,
            }
        }
    }

    // SAFETY: the mapping is owned by this value alone and only handed out
    // as a raw base.
    unsafe impl Send for TestHostPages {}
    // SAFETY: as above; the value holds no interior state.
    unsafe impl Sync for TestHostPages {}

    impl Drop for TestHostPages {
        fn drop(&mut self) {
            // SAFETY: the mapping `new` made, unmapped once.
            unsafe { libc::munmap(self.base.as_ptr().cast(), self.len) };
        }
    }

    // SAFETY: a private anonymous mapping of `len` bytes, live until drop.
    unsafe impl RetainedMetadataBacking for TestHostPages {
        fn host_base(&self) -> carrick_guest_mem::HostVa {
            carrick_guest_mem::HostVa::new(self.base.as_ptr() as usize)
        }
        fn mapped_len(&self) -> usize {
            self.len
        }
    }

    /// Review of #4111 (P0-1): the venue answers only bytes a fork stock can
    /// read and write. A shared file alias mapped without read and write, an
    /// external window another owner frees, or an ordinary window in the
    /// aperture is never answered.
    #[test]
    fn soft_frame_venue_never_answers_a_window_the_stock_cannot_read_and_write() {
        use carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE;
        use carrick_guest_arch::KernelVa;
        use carrick_hal::fork_stock::frame_venue::ForkFrameVenue;
        use std::os::fd::AsRawFd;
        let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
        let file = tempfile::tempfile().expect("a backing file");
        let len = 4 * GUEST_PAGE_BYTES;
        file.set_len(len).expect("size the backing file");
        let alias = |host_prot| FileAliasSpec {
            raw_fd: file.as_raw_fd(),
            offset: 0,
            host_prot,
            sharing: HostAliasSharing::Shared,
            perms: rw_perms(),
        };
        let pool = carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_BASE;
        let rows = [
            (pool, libc::PROT_READ | libc::PROT_WRITE, true),
            (pool + 0x10_0000, libc::PROT_READ, false),
            (pool + 0x20_0000, libc::PROT_NONE, false),
            (pool + 0x30_0000, libc::PROT_WRITE, false),
        ];
        for (gpa, host_prot, answered) in rows {
            stage2
                .map_file_alias(gpa, len, alias(host_prot))
                .expect("map a shared file alias");
            assert_eq!(
                stage2
                    .frame_host(FrameGpa::new(gpa + 0x1000), 4096)
                    .is_some(),
                answered,
                "a shared alias mapped {host_prot:#x} was answered: {}",
                !answered
            );
        }

        // Inside the aperture: neither a read-only alias nor an ordinary
        // owned window is retained metadata.
        let read_only = EL1_DYNAMIC_METADATA_BASE + 0x40_0000;
        stage2
            .map_file_alias(read_only, len, alias(libc::PROT_READ))
            .expect("map a read-only alias in the aperture");
        assert_eq!(stage2.retained_metadata(KernelVa::new(read_only), 64), None);
        let owned = EL1_DYNAMIC_METADATA_BASE + 0x50_0000;
        stage2
            .map_owned_anonymous(owned, len, rw_perms(), false)
            .expect("map an owned window in the aperture");
        assert_eq!(
            stage2.retained_metadata(KernelVa::new(owned), 64),
            None,
            "an ordinary window in the aperture was taken for retained metadata"
        );

        // External memory another owner frees is never a table frame.
        let pages = TestHostPages::new(len as usize);
        let external = pool + 0x40_0000;
        // SAFETY: `pages` outlives the window, which is unmapped below.
        unsafe { stage2.map_external_stage2(external, pages.base, len, rw_perms(), true) }
            .expect("map an external window");
        assert_eq!(stage2.frame_host(FrameGpa::new(external), 4096), None);
        stage2.unmap_stage2(external, len).unwrap();
        drop(pages);

        // Retained ABI storage mapped through the production path is.
        let aperture = SoftAperture::new().expect("an aperture");
        let storage = Arc::new(TestHostPages::new(len as usize));
        let host = storage.base;
        let extent = stage2
            .map_retained_metadata(&aperture, storage)
            .expect("map retained metadata");
        assert_eq!(
            stage2.retained_metadata(KernelVa::new(extent.base() + 0x80), 64),
            Some((host, extent.base(), len as usize))
        );
        assert_eq!(
            stage2.retained_metadata(KernelVa::new(extent.base() + len), 0),
            None,
            "an empty span one past the extent was answered"
        );
        stage2
            .retire_retained_metadata(&aperture, extent)
            .expect("retire the retained metadata");
    }

    #[test]
    fn soft_frame_venue_answers_retained_metadata_only_inside_the_el1_aperture() {
        use carrick_el1_abi::{
            EL1_DYNAMIC_METADATA_BASE, EL1_DYNAMIC_METADATA_SIZE, ForkLifecycleLoan,
        };
        use carrick_guest_arch::KernelVa;
        use carrick_hal::fork_stock::frame_venue::{ForkFrameVenue, lifecycle_window};
        let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
        let life = ForkLifecycleLoan::ARM_DEFAULT;
        let len = 16 * GUEST_PAGE_BYTES;
        // Retained storage at the loan's page and at each bound row, mapped
        // as `map_retained_metadata` maps it, at a chosen GPA.
        let storage = [
            TestHostPages::new(len as usize),
            TestHostPages::new(0x10000),
            TestHostPages::new(0x10000),
        ];
        let host = storage[0].base;
        // SAFETY: `storage` outlives `stage2`, which is dropped first below.
        unsafe {
            stage2.map_external_window(
                life.page.raw(),
                host,
                len,
                rw_perms(),
                true,
                HostAccess::RetainedMetadata,
            )
        }
        .expect("map a lifecycle window");
        assert_eq!(
            stage2.retained_metadata(KernelVa::new(life.page.raw() + 0x80), 64),
            Some((host, life.page.raw(), len as usize))
        );
        // SAFETY: the window's storage is read-write, outlives every use of
        // the window, and nothing else touches it.
        let window =
            unsafe { lifecycle_window(&stage2, life) }.expect("the loan's record is retained");
        stage2
            .write_gpa_bytes(life.page.raw() + 0x28, &[0x5e])
            .unwrap();
        assert!(!window.is_zero(life));
        assert!(window.clear(life).is_cleared());
        assert!(window.is_zero(life));

        // A window straddling the aperture's end, and one below it.
        let straddle = EL1_DYNAMIC_METADATA_BASE + EL1_DYNAMIC_METADATA_SIZE - 0x8000;
        // SAFETY: as above.
        unsafe {
            stage2.map_external_window(
                straddle,
                storage[1].base,
                0x10000,
                rw_perms(),
                true,
                HostAccess::RetainedMetadata,
            )
        }
        .expect("map a straddling window");
        assert_eq!(
            stage2.retained_metadata(KernelVa::new(straddle), 64),
            None,
            "a window straddling the aperture's end was answered"
        );
        let below = EL1_DYNAMIC_METADATA_BASE - 0x10_0000;
        // SAFETY: as above.
        unsafe {
            stage2.map_external_window(
                below,
                storage[2].base,
                0x10000,
                rw_perms(),
                true,
                HostAccess::RetainedMetadata,
            )
        }
        .expect("map a window below the aperture");
        assert_eq!(
            stage2.retained_metadata(KernelVa::new(below), 64),
            None,
            "a window below the aperture was answered"
        );
        drop(stage2);
        drop(storage);
    }

    #[test]
    fn soft_retained_metadata_reads_zone_namespace_ids_from_region_and_dynamic_extent() {
        use carrick_el1_abi::{
            EL1_BOOTSTRAP_METADATA_OFFSET, EL1_DYNAMIC_METADATA_BASE, EL1_REGION_BASE,
            EL1_REGION_SIZE, ThreadControlSlot, ThreadLifecyclePage, ZoneNamespaceIds,
            ZoneNamespaceSource,
        };

        let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
        stage2
            .map_owned_anonymous(EL1_REGION_BASE, EL1_REGION_SIZE, rw_perms(), false)
            .expect("map EL1 region");
        let region = NonNull::new(
            stage2
                .host_ptr(EL1_REGION_BASE, EL1_REGION_SIZE as usize)
                .expect("EL1 region host ptr"),
        )
        .expect("non-null EL1 region");
        let stage2 = Arc::new(ExclusiveStage2::new(stage2).expect("ExclusiveStage2"));
        let retained = SoftRetainedMetadata {
            carrier: stage2.carrier,
            stage2: Arc::clone(&stage2),
            region,
        };

        // Bootstrap/heap metadata window inside the retained EL1 region.
        let boot_ctl_va = EL1_REGION_BASE + EL1_BOOTSTRAP_METADATA_OFFSET;
        let boot_ctl_off = EL1_BOOTSTRAP_METADATA_OFFSET as usize;
        // SAFETY: `boot_ctl_off` lies in the mapped zeroed EL1 region with
        // page alignment (greater than `align_of::<ThreadControlSlot>()`).
        let boot_ctl = unsafe {
            let ptr = region
                .as_ptr()
                .add(boot_ctl_off)
                .cast::<ThreadControlSlot>();
            assert!(ptr.is_aligned());
            &*ptr
        };
        assert!(boot_ctl.publish_visible_tid(41));
        assert_eq!(
            retained.record_namespace_ids(boot_ctl_va, 0),
            Ok(None),
            "missing lifecycle_page must fail closed"
        );

        // Reject out-of-bounds (below bootstrap metadata) and unaligned addresses.
        assert_eq!(retained.record_namespace_ids(EL1_REGION_BASE, 0), Ok(None));
        assert_eq!(retained.record_namespace_ids(boot_ctl_va + 1, 0), Ok(None));

        // Dynamic metadata extent (mapped via `RetainedMetadataMapper`).
        let dyn_len = core::mem::size_of::<ThreadLifecyclePage>()
            .next_power_of_two()
            .max(16 * GUEST_PAGE_BYTES as usize);
        let storage = Arc::new(TestHostPages::new(dyn_len));
        let extent = retained
            .map_retained(storage.clone())
            .expect("map retained dynamic extent");
        let page_va = extent.extent.base();
        let ctl_off = core::mem::size_of::<ThreadLifecyclePage>()
            .next_multiple_of(core::mem::align_of::<ThreadControlSlot>());
        let ctl_va = page_va + ctl_off as u64;
        let namespace = carrick_el1_abi::VisibleNamespace::new(
            core::num::NonZeroU32::new(7).unwrap(),
            core::num::NonZeroU32::new(1).unwrap(),
        );
        let creds = carrick_el1_abi::ZoneCredentials {
            ruid: 1000,
            euid: 1000,
            suid: 1000,
            fsuid: 1000,
            rgid: 1000,
            egid: 1000,
            sgid: 1000,
            fsgid: 1000,
            dumpable: 1,
            cap_flags: 0,
        };
        // SAFETY: `storage` is zeroed, page-aligned, and large enough for both
        // `ThreadLifecyclePage` at 0 and `ThreadControlSlot` at `ctl_off`.
        unsafe {
            let page = storage.base.cast::<ThreadLifecyclePage>().as_ref();
            let root_id = carrick_guest_arch::carrier_capabilities::RootIdentity::of_namespace(
                Some(10),
                Some(10),
            )
            .expect("root identity");
            assert!(page.publish_root_identity(root_id));
            let ctl = storage
                .base
                .add(ctl_off)
                .cast::<ThreadControlSlot>()
                .as_ref();
            assert!(ctl.publish_visible_tid(23));
            // Without visible_namespace published, resolution fails closed.
            assert_eq!(retained.record_namespace_ids(ctl_va, page_va), Ok(None));
            assert!(page.publish_visible_namespace(namespace));
            ctl.publish_credentials(|| creds);
        }
        assert_eq!(
            retained.record_namespace_ids(ctl_va, page_va),
            Ok(Some(ZoneNamespaceIds {
                namespace,
                member: core::num::NonZeroU32::new(23).unwrap(),
                group: core::num::NonZeroU32::new(10),
                credentials: Some(creds),
            }))
        );
        assert_eq!(
            retained.record_namespace_ids(EL1_DYNAMIC_METADATA_BASE + 0x7000_0000, page_va),
            Ok(None)
        );

        assert!(
            extent.try_retire().is_ok(),
            "retire unpinned dynamic extent"
        );
        assert_eq!(retained.record_namespace_ids(ctl_va, page_va), Ok(None));
    }

    pub(in crate::facade) fn stage2_with_granule(host_backing_granule: u64) -> SoftStage2 {
        let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
        stage2.geometry = MappingGeometry {
            guest_page_bytes: GUEST_PAGE_BYTES,
            host_backing_granule,
        };
        stage2
    }

    #[test]
    fn soft_stage2_partial_unmap_prefix_suffix_and_middle_across_granules() {
        let host_page = MappingGeometry::probe().host_backing_granule;
        for granule in [
            host_page,
            host_page.max(16 * 1024),
            host_page.max(64 * 1024),
        ] {
            // 1) Prefix trim then suffix trim on a 5-page window.
            let mut stage2 = stage2_with_granule(granule);
            let gpa = SOFT_ALIAS_GPA_BASE;
            let pages = 5u64;
            stage2
                .map_owned_anonymous(gpa, pages * GUEST_PAGE_BYTES, rw_perms(), true)
                .expect("map 5-page alias");
            for i in 0..pages {
                let tag = (0xA0u64 + i).to_le_bytes();
                stage2
                    .write_gpa_bytes(gpa + i * GUEST_PAGE_BYTES, &tag)
                    .expect("seed page");
            }
            stage2
                .unmap_stage2_range(gpa, 2 * GUEST_PAGE_BYTES)
                .expect("prefix trim");
            assert_eq!(stage2.alias_arena_occupied_bytes(), 3 * GUEST_PAGE_BYTES);
            assert!(stage2.host_ptr(gpa, GUEST_PAGE_BYTES as usize).is_none());
            assert!(
                stage2
                    .host_ptr(gpa + GUEST_PAGE_BYTES, GUEST_PAGE_BYTES as usize)
                    .is_none()
            );
            stage2
                .unmap_stage2_range(gpa + 4 * GUEST_PAGE_BYTES, GUEST_PAGE_BYTES)
                .expect("suffix trim");
            assert_eq!(stage2.alias_arena_occupied_bytes(), 2 * GUEST_PAGE_BYTES);
            assert!(
                stage2
                    .host_ptr(gpa + 4 * GUEST_PAGE_BYTES, GUEST_PAGE_BYTES as usize)
                    .is_none()
            );
            for i in 2..4 {
                let ptr = stage2
                    .host_ptr(gpa + i * GUEST_PAGE_BYTES, 8)
                    .expect("surviving page mapped");
                // SAFETY: `host_ptr` verified 8 live bytes.
                let got = u64::from_le_bytes(unsafe { *(ptr as *const [u8; 8]) });
                assert_eq!(got, 0xA0u64 + i, "granule={granule} page={i}");
            }
            stage2
                .unmap_stage2_range(gpa + 2 * GUEST_PAGE_BYTES, 2 * GUEST_PAGE_BYTES)
                .expect("retire remainder");
            assert_eq!(stage2.alias_arena_occupied_bytes(), 0);
            assert_eq!(stage2.host_mmap_bytes(), 0);

            // 2) Sub-host-page middle punch on a 2 MiB window: punching page 1 and then
            // removing the right survivor must release the tail host pages so the 4 KiB
            // left survivor retains only one host granule, not the full 2 MiB mapping.
            let mut stage2 = stage2_with_granule(granule);
            let two_mib = 2 * 1024 * 1024u64;
            stage2
                .map_owned_anonymous(gpa, two_mib, rw_perms(), true)
                .expect("map 2 MiB alias");
            stage2
                .write_gpa_bytes(gpa, &0xB0u64.to_le_bytes())
                .expect("seed page 0");
            stage2
                .write_gpa_bytes(gpa + 2 * GUEST_PAGE_BYTES, &0xB2u64.to_le_bytes())
                .expect("seed page 2");
            stage2
                .unmap_stage2_range(gpa + GUEST_PAGE_BYTES, GUEST_PAGE_BYTES)
                .expect("middle punch page 1");
            assert_eq!(
                stage2.alias_arena_occupied_bytes(),
                two_mib - GUEST_PAGE_BYTES
            );
            assert!(
                stage2
                    .host_ptr(gpa + GUEST_PAGE_BYTES, GUEST_PAGE_BYTES as usize)
                    .is_none()
            );
            let p0 = stage2.host_ptr(gpa, 8).expect("page 0 mapped");
            let p2 = stage2
                .host_ptr(gpa + 2 * GUEST_PAGE_BYTES, 8)
                .expect("page 2 mapped");
            // SAFETY: `host_ptr` verified 8 live bytes.
            assert_eq!(u64::from_le_bytes(unsafe { *(p0 as *const [u8; 8]) }), 0xB0);
            assert_eq!(u64::from_le_bytes(unsafe { *(p2 as *const [u8; 8]) }), 0xB2);

            // Retire the entire right survivor [8 KiB, 2 MiB): left survivor [0, 4 KiB)
            // must retain only one host granule (not 2 MiB!).
            stage2
                .unmap_stage2_range(gpa + 2 * GUEST_PAGE_BYTES, two_mib - 2 * GUEST_PAGE_BYTES)
                .expect("retire right survivor");
            assert_eq!(stage2.alias_arena_occupied_bytes(), GUEST_PAGE_BYTES);
            assert_eq!(
                stage2.host_mmap_bytes(),
                granule as usize,
                "left survivor must retain at most one host granule ({granule} B), not 2 MiB"
            );
            let p0_after = stage2.host_ptr(gpa, 8).expect("page 0 still mapped");
            assert_eq!(
                u64::from_le_bytes(unsafe { *(p0_after as *const [u8; 8]) }),
                0xB0
            );
            stage2
                .unmap_stage2_range(gpa, GUEST_PAGE_BYTES)
                .expect("retire left survivor");
            assert_eq!(stage2.alias_arena_occupied_bytes(), 0);
            assert_eq!(stage2.host_mmap_bytes(), 0);
        }
    }

    #[test]
    fn soft_shared_repoint_keeps_stage2_backing_alive_across_source_unmap() {
        const OLD_VA: u64 = 0x4000_0000_0000;
        const NEW_VA: u64 = 0x4000_1000_0000;
        const LEN: u64 = 2 * GUEST_PAGE_BYTES;

        let stage2 = ExclusiveStage2::new(SoftStage2::new().expect("allocate SoftStage2"))
            .expect("ExclusiveStage2");
        let gpa = {
            let mut s2 = stage2.arbiter.borrow_when_released();
            let gpa = s2
                .allocate_free_gpa(SOFT_ALIAS_GPA_BASE, SOFT_ALIAS_GPA_LIMIT, LEN)
                .expect("allocate GPA");
            s2.map_owned_anonymous(gpa, LEN, rw_perms(), true)
                .expect("map alias");
            s2.write_gpa_bytes(gpa, &0xCAFE_BABEu64.to_le_bytes())
                .expect("seed");
            gpa
        };

        let mut host_aliases = BTreeMap::new();
        host_aliases.insert(
            OLD_VA,
            SoftHostAlias {
                va_end: OLD_VA + LEN,
                gpa_start: gpa,
                inventory: None,
            },
        );
        // Simulate `MREMAP_FIXED` `publish_shared_repoint` onto NEW_VA before unmapping OLD_VA.
        host_aliases.insert(
            NEW_VA,
            SoftHostAlias {
                va_end: NEW_VA + LEN,
                gpa_start: gpa,
                inventory: None,
            },
        );
        let mut next_alias_gpa = gpa + LEN;
        retire_host_alias_range(
            &mut host_aliases,
            None,
            &stage2,
            &mut next_alias_gpa,
            OLD_VA,
            LEN,
        )
        .expect("unmap old VA");
        {
            let s2 = stage2.arbiter.borrow_when_released();
            assert_eq!(
                s2.alias_arena_occupied_bytes(),
                LEN,
                "repointed destination must keep stage-2 backing live after source unmap"
            );
            let ptr = s2.host_ptr(gpa, 8).expect("GPA still mapped");
            // SAFETY: `host_ptr` verified 8 live bytes.
            assert_eq!(
                u64::from_le_bytes(unsafe { *(ptr as *const [u8; 8]) }),
                0xCAFE_BABE
            );
        }

        // Now unmapping NEW_VA releases the last reference and reclaims the GPA.
        retire_host_alias_range(
            &mut host_aliases,
            None,
            &stage2,
            &mut next_alias_gpa,
            NEW_VA,
            LEN,
        )
        .expect("unmap new VA");
        assert_eq!(
            stage2
                .arbiter
                .borrow_when_released()
                .alias_arena_occupied_bytes(),
            0
        );
    }

    #[test]
    fn soft_alias_arena_reclaims_past_full_828_gib_limit_on_partial_unmap() {
        // 4 GiB * 220 = 880 GiB > 828 GiB (SOFT_ALIAS_GPA_LIMIT - SOFT_ALIAS_GPA_BASE).
        const CHUNK: u64 = 4 * 1024 * 1024 * 1024;
        const HALF: u64 = CHUNK / 2;
        const ITERS: u64 = 220;
        const HIGH_VA: u64 = 0x4000_0000_0000;

        let stage2 = ExclusiveStage2::new(SoftStage2::new().expect("allocate SoftStage2"))
            .expect("ExclusiveStage2");
        let mut host_aliases = BTreeMap::new();
        let mut next_alias_gpa = SOFT_ALIAS_GPA_BASE;

        // Pattern 1: map 4 GiB, partial-unmap first 2 GiB, then second 2 GiB, past 828 GiB.
        for i in 0..ITERS {
            let gpa = {
                let mut s2 = stage2.arbiter.borrow_when_released();
                let gpa = s2
                    .allocate_free_gpa(next_alias_gpa, SOFT_ALIAS_GPA_LIMIT, CHUNK)
                    .or_else(|| {
                        s2.allocate_free_gpa(SOFT_ALIAS_GPA_BASE, SOFT_ALIAS_GPA_LIMIT, CHUNK)
                    })
                    .unwrap_or_else(|| panic!("split-then-full arena exhausted at iter {i}"));
                s2.map_owned_anonymous(gpa, CHUNK, rw_perms(), true)
                    .expect("map 4 GiB alias");
                gpa
            };
            host_aliases.insert(
                HIGH_VA,
                SoftHostAlias {
                    va_end: HIGH_VA + CHUNK,
                    gpa_start: gpa,
                    inventory: None,
                },
            );
            if let Some(next) = gpa.checked_add(CHUNK)
                && next < SOFT_ALIAS_GPA_LIMIT
            {
                next_alias_gpa = next;
            }
            retire_host_alias_range(
                &mut host_aliases,
                None,
                &stage2,
                &mut next_alias_gpa,
                HIGH_VA,
                HALF,
            )
            .expect("unmap first half");
            assert_eq!(
                stage2
                    .arbiter
                    .borrow_when_released()
                    .alias_arena_occupied_bytes(),
                HALF
            );
            retire_host_alias_range(
                &mut host_aliases,
                None,
                &stage2,
                &mut next_alias_gpa,
                HIGH_VA + HALF,
                HALF,
            )
            .expect("unmap second half");
            assert_eq!(
                stage2
                    .arbiter
                    .borrow_when_released()
                    .alias_arena_occupied_bytes(),
                0
            );
        }

        // Pattern 2: map 4 GiB, unmap 4 GiB - 4 KiB while keeping 4 KiB live, past 828 GiB.
        for i in 0..ITERS {
            let va = HIGH_VA + i * GUEST_PAGE_BYTES;
            let gpa = {
                let mut s2 = stage2.arbiter.borrow_when_released();
                let gpa = s2
                    .allocate_free_gpa(next_alias_gpa, SOFT_ALIAS_GPA_LIMIT, CHUNK)
                    .or_else(|| {
                        s2.allocate_free_gpa(SOFT_ALIAS_GPA_BASE, SOFT_ALIAS_GPA_LIMIT, CHUNK)
                    })
                    .unwrap_or_else(|| panic!("keep-first-page arena exhausted at iter {i}"));
                s2.map_owned_anonymous(gpa, CHUNK, rw_perms(), true)
                    .expect("map 4 GiB alias");
                gpa
            };
            host_aliases.insert(
                va,
                SoftHostAlias {
                    va_end: va + CHUNK,
                    gpa_start: gpa,
                    inventory: None,
                },
            );
            if let Some(next) = gpa.checked_add(CHUNK)
                && next < SOFT_ALIAS_GPA_LIMIT
            {
                next_alias_gpa = next;
            }
            retire_host_alias_range(
                &mut host_aliases,
                None,
                &stage2,
                &mut next_alias_gpa,
                va + GUEST_PAGE_BYTES,
                CHUNK - GUEST_PAGE_BYTES,
            )
            .expect("trim tail");
        }
        assert_eq!(
            stage2
                .arbiter
                .borrow_when_released()
                .alias_arena_occupied_bytes(),
            ITERS * GUEST_PAGE_BYTES
        );
    }

    pub(in crate::facade) struct DummyExecutor;

    impl carrick_softcpu_aarch64::dispatch::ExecuteBlock for DummyExecutor {
        type Error = String;
        type Code = ();

        fn prepare(
            &mut self,
            _block: &carrick_softcpu_aarch64::translate::TranslatedBlock,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        fn execute(
            &mut self,
            _block: &carrick_softcpu_aarch64::translate::TranslatedBlock,
            _code: &(),
            _cpu: &mut carrick_softcpu_aarch64::state::CpuState,
        ) -> Result<usize, Self::Error> {
            Ok(0)
        }
    }

    impl SpawnExecutor for DummyExecutor {
        type Spawner = ();

        fn spawner(&self) -> Self::Spawner {}

        fn spawn(_spawner: &Self::Spawner) -> Result<Self, Self::Error> {
            Ok(Self)
        }
    }

    pub(in crate::facade) fn make_test_vmm() -> (
        SoftAarch64Vmm<DummyExecutor>,
        carrick_kernel::dispatch::SyscallDispatcher,
        Arc<Kernel>,
        MmId,
    ) {
        let stage2 = Arc::new(
            ExclusiveStage2::new(SoftStage2::new().expect("allocate SoftStage2"))
                .expect("ExclusiveStage2"),
        );
        let seat = Arc::new(SoftRunSeat::new(slot_mpidr(0)));
        stage2.arbiter.seat(&seat);
        let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::with_bridges(
            crate::runner::soft_bridges(),
        );
        let ctx = dispatcher.capture_one_task_context().expect("task context");
        let kernel = Arc::clone(ctx.kernel());
        let mm = ctx.shared().mm().id();
        drop(ctx);
        let mut vmm = SoftAarch64Vmm {
            stage2,
            protections: Arc::new(MemoryProtections::default()),
            seat,
            next_alias_gpa: SOFT_ALIAS_GPA_BASE,
            host_aliases: BTreeMap::new(),
            pending_alias_inventory: None,
            staged_alias_va: None,
            kernel_inventory: None,
            frame_cow_authority: None,
            spawner: Mutex::new(()),
            seat_slots: initial_seat_slots(),
            boot_count: 1,
        };
        vmm.bind_kernel_frame_inventory(&kernel, mm);
        (vmm, dispatcher, kernel, mm)
    }

    pub(in crate::facade) fn vmm_add_anon_alias(
        vmm: &mut SoftAarch64Vmm<DummyExecutor>,
        kernel: &Arc<Kernel>,
        mm: MmId,
        va: u64,
        len: u64,
    ) -> u64 {
        vmm_add_anon_alias_with(vmm, kernel, mm, va, len, HostAliasSharing::Shared)
    }

    /// Map an anonymous alias of `sharing` at `va` through the production
    /// `Aarch64Vmm::add_alias`, with its kernel frame-inventory record.
    pub(in crate::facade) fn vmm_add_anon_alias_with(
        vmm: &mut SoftAarch64Vmm<DummyExecutor>,
        kernel: &Arc<Kernel>,
        mm: MmId,
        va: u64,
        len: u64,
        sharing: HostAliasSharing,
    ) -> u64 {
        let reservation = kernel
            .reserve_frame_inventory(1, 1, FrameEventCapacity::for_event_count(2).expect("cap 2"))
            .expect("reserve alias");
        vmm.begin_alias_inventory(reservation)
            .expect("begin_alias_inventory");
        let (gpa, writable) = vmm
            .add_alias(va, 0, len, &[], HostAliasBacking::Anonymous { sharing })
            .expect("add_alias");
        assert!(writable);
        let commit = vmm.take_alias_inventory().expect("staged alias inventory");
        kernel
            .frame_inventory()
            .apply(mm, commit)
            .expect("apply alias inventory");
        gpa
    }

    /// Regression witness for rv3449 P0 #1 & rv3449r2 P0 #3: replacing the first
    /// page of a 3-page host alias at the same start VA via `Aarch64Vmm::add_alias`
    /// must trim the predecessor's pages 2..3 rather than overwriting by start VA
    /// and orphaning pages 2..3's stage-2 GPA extent and kernel frame-inventory row.
    #[test]
    fn soft_map_fixed_partial_replacement_preserves_and_retires_tail_without_leaking_frames() {
        const VA: u64 = 0x4000_0000_0000;
        let (mut vmm, _dispatcher, kernel, mm) = make_test_vmm();

        // 1) Map 3 pages at VA..VA+3P through Aarch64Vmm::add_alias.
        let _gpa3 = vmm_add_anon_alias(&mut vmm, &kernel, mm, VA, 3 * GUEST_PAGE_BYTES);

        // 2) Replace page 0 at the same start VA through Aarch64Vmm::add_alias.
        let _gpa1 = vmm_add_anon_alias(&mut vmm, &kernel, mm, VA, GUEST_PAGE_BYTES);

        // Pages 1..3 of the predecessor must remain tracked and live (total 3 pages: 1P new + 2P tail).
        assert_eq!(vmm.alias_arena_occupied_bytes(), 3 * GUEST_PAGE_BYTES);
        let mid_snap = kernel.frame_inventory().snapshot();
        assert_eq!(mid_snap.mappings.len(), 2);
        assert_eq!(mid_snap.frames.len(), 2);

        // 3) Unmap all 3 pages through Aarch64Vmm::on_unmap: both stage 2 and kernel frame inventory return to 0.
        vmm.on_unmap(VA, (3 * GUEST_PAGE_BYTES) as usize)
            .expect("on_unmap 3P");
        assert_eq!(vmm.alias_arena_occupied_bytes(), 0);
        let final_snap = kernel.frame_inventory().snapshot();
        assert!(
            final_snap.mappings.is_empty(),
            "leaked mappings: {:?}",
            final_snap.mappings
        );
        assert!(
            final_snap.frames.is_empty(),
            "leaked frames: {:?}",
            final_snap.frames
        );
    }

    /// Regression witness for rv3449r2 P0 #1: if predecessor retirement fails inside
    /// `Aarch64Vmm::add_alias` (e.g. due to an inventory error), `host_aliases` must
    /// keep the predecessor intact so a subsequent `on_unmap` still reclaims it, while
    /// the candidate's stage-2 window and staged inventory are rolled back.
    #[test]
    fn soft_map_fixed_failed_predecessor_retire_preserves_predecessor_ownership() {
        const VA: u64 = 0x4000_0000_0000;
        let (mut vmm, _dispatcher, kernel, mm) = make_test_vmm();

        let _gpa3 = vmm_add_anon_alias(&mut vmm, &kernel, mm, VA, 3 * GUEST_PAGE_BYTES);
        // Corrupt the predecessor's recorded generation so `update_alias_frame_inventory`
        // fails with `GenerationMismatch` when `add_alias` tries to trim it.
        let orig_gen = vmm
            .host_aliases
            .get_mut(&VA)
            .and_then(|a| a.inventory.as_mut())
            .expect("predecessor inventory");
        let saved_gen = orig_gen.generation;
        orig_gen.generation = NonZeroU64::new(99).expect("99");

        let reservation = kernel
            .reserve_frame_inventory(1, 1, FrameEventCapacity::for_event_count(2).expect("cap 2"))
            .expect("reserve candidate");
        vmm.begin_alias_inventory(reservation)
            .expect("begin_alias_inventory");
        let err = vmm
            .add_alias(
                VA,
                0,
                GUEST_PAGE_BYTES,
                &[],
                HostAliasBacking::Anonymous {
                    sharing: HostAliasSharing::Shared,
                },
            )
            .expect_err("corrupted predecessor generation must fail retirement");
        assert!(
            err.to_string().contains("apply alias inventory retirement"),
            "unexpected error: {err}"
        );
        // Candidate window was rolled back (only the original 3P remains) and predecessor stays tracked.
        assert_eq!(vmm.alias_arena_occupied_bytes(), 3 * GUEST_PAGE_BYTES);
        assert!(
            vmm.host_aliases.contains_key(&VA),
            "predecessor must remain in host_aliases after failed retirement"
        );

        // Restore valid generation and verify `on_unmap` cleanly retires the intact predecessor.
        vmm.host_aliases
            .get_mut(&VA)
            .and_then(|a| a.inventory.as_mut())
            .expect("predecessor still present")
            .generation = saved_gen;
        vmm.on_unmap(VA, (3 * GUEST_PAGE_BYTES) as usize)
            .expect("on_unmap intact predecessor");
        assert_eq!(vmm.alias_arena_occupied_bytes(), 0);
        let snap = kernel.frame_inventory().snapshot();
        assert!(
            snap.mappings.is_empty(),
            "leaked mappings: {:?}",
            snap.mappings
        );
        assert!(snap.frames.is_empty(), "leaked frames: {:?}", snap.frames);

        // Multi-predecessor partial failure (rv3449r3 P0 #1): span two adjacent
        // predecessor aliases [VA, VA+1P) and [VA+1P, VA+2P) where the second fails
        // inventory retirement. The first alias's stage-2 backing must already be
        // reclaimed (never orphaned) while the second stays intact in host_aliases.
        let gpa_a = vmm_add_anon_alias(&mut vmm, &kernel, mm, VA, GUEST_PAGE_BYTES);
        let _gpa_b = vmm_add_anon_alias(
            &mut vmm,
            &kernel,
            mm,
            VA + GUEST_PAGE_BYTES,
            GUEST_PAGE_BYTES,
        );
        let b_inv = vmm
            .host_aliases
            .get_mut(&(VA + GUEST_PAGE_BYTES))
            .and_then(|a| a.inventory.as_mut())
            .expect("second predecessor inventory");
        let saved_b_gen = b_inv.generation;
        b_inv.generation = NonZeroU64::new(99).expect("99");

        let reservation2 = kernel
            .reserve_frame_inventory(1, 1, FrameEventCapacity::for_event_count(2).expect("cap 2"))
            .expect("reserve 2P candidate");
        vmm.begin_alias_inventory(reservation2)
            .expect("begin_alias_inventory");
        let err2 = vmm
            .add_alias(
                VA,
                0,
                2 * GUEST_PAGE_BYTES,
                &[],
                HostAliasBacking::Anonymous {
                    sharing: HostAliasSharing::Shared,
                },
            )
            .expect_err("second predecessor error must abort add_alias");
        assert!(
            err2.to_string()
                .contains("apply alias inventory retirement")
        );
        // First predecessor was committed AND its stage-2 GPA was reclaimed; only the second remains.
        assert_eq!(vmm.alias_arena_occupied_bytes(), GUEST_PAGE_BYTES);
        assert!(
            vmm.stage2
                .arbiter
                .borrow_when_released()
                .host_ptr(gpa_a, GUEST_PAGE_BYTES as usize)
                .is_none(),
            "committed first predecessor must not have orphaned stage-2 backing"
        );
        assert!(!vmm.host_aliases.contains_key(&VA));
        assert!(vmm.host_aliases.contains_key(&(VA + GUEST_PAGE_BYTES)));

        // Restore second predecessor's generation and retire it cleanly.
        vmm.host_aliases
            .get_mut(&(VA + GUEST_PAGE_BYTES))
            .and_then(|a| a.inventory.as_mut())
            .expect("second predecessor intact")
            .generation = saved_b_gen;
        vmm.on_unmap(VA + GUEST_PAGE_BYTES, GUEST_PAGE_BYTES as usize)
            .expect("unmap intact second predecessor");
        assert_eq!(vmm.alias_arena_occupied_bytes(), 0);
        let snap2 = kernel.frame_inventory().snapshot();
        assert!(
            snap2.mappings.is_empty(),
            "leaked mappings: {:?}",
            snap2.mappings
        );
        assert!(snap2.frames.is_empty(), "leaked frames: {:?}", snap2.frames);
    }

    /// Regression witness for rv3449 P0 #2/#3 and rv3449r2 P0 #2/#3: both exact
    /// subrange and growing subrange `MREMAP_FIXED` through
    /// `Aarch64Vmm::publish_shared_repoint` + `Aarch64Vmm::on_unmap` must split the
    /// original inventory record across source survivors and the repointed destination
    /// so every live VA retires cleanly with zero leaked mappings or `FrameId` rows.
    #[test]
    fn soft_subrange_shared_repoint_splits_and_retires_frame_inventory() {
        const OLD_VA: u64 = 0x4000_0000_0000;
        const NEW_VA: u64 = 0x4000_1000_0000;
        for dest_pages in [1u64, 2u64] {
            let (mut vmm, _dispatcher, kernel, mm) = make_test_vmm();
            let gpa = vmm_add_anon_alias(&mut vmm, &kernel, mm, OLD_VA, 3 * GUEST_PAGE_BYTES);
            // Seed a live predecessor at NEW_VA so publish_shared_repoint must retire it.
            let old_dest_gpa =
                vmm_add_anon_alias(&mut vmm, &kernel, mm, NEW_VA, dest_pages * GUEST_PAGE_BYTES);
            assert_eq!(
                vmm.alias_arena_occupied_bytes(),
                (3 + dest_pages) * GUEST_PAGE_BYTES
            );

            // Publish subrange MREMAP_FIXED destination (1P exact or 2P growing) via Aarch64Vmm::publish_shared_repoint.
            vmm.publish_shared_repoint(
                NEW_VA,
                gpa + GUEST_PAGE_BYTES,
                (dest_pages * GUEST_PAGE_BYTES) as usize,
                carrick_mmu_core::aarch64::UserLeafAccess::READ_WRITE,
            )
            .expect("publish_shared_repoint");
            assert_eq!(
                vmm.alias_arena_occupied_bytes(),
                3 * GUEST_PAGE_BYTES,
                "publish_shared_repoint must retire the destination predecessor's stage-2 backing"
            );
            assert!(
                vmm.stage2
                    .arbiter
                    .borrow_when_released()
                    .host_ptr(old_dest_gpa, GUEST_PAGE_BYTES as usize)
                    .is_none(),
                "retired destination predecessor GPA must be unmapped in stage 2"
            );
            let after_repoint_snap = kernel.frame_inventory().snapshot();
            assert_eq!(
                after_repoint_snap.mappings.len(),
                1,
                "destination predecessor mapping must be retired before source unmap: {:?}",
                after_repoint_snap.mappings
            );
            assert_eq!(
                after_repoint_snap.frames.len(),
                1,
                "destination predecessor frame must be retired before source unmap: {:?}",
                after_repoint_snap.frames
            );
            vmm.on_unmap(OLD_VA + GUEST_PAGE_BYTES, GUEST_PAGE_BYTES as usize)
                .expect("unmap moved middle source page");

            assert_eq!(vmm.alias_arena_occupied_bytes(), 3 * GUEST_PAGE_BYTES);
            let mid_snap = kernel.frame_inventory().snapshot();
            assert_eq!(
                mid_snap.mappings.len(),
                3,
                "dest_pages={dest_pages}: expected 3 split mappings (left, right, dest): {:?}",
                mid_snap.mappings
            );
            assert_eq!(
                mid_snap.frames.len(),
                3,
                "dest_pages={dest_pages}: expected 3 live frames (old 3P frame retired): {:?}",
                mid_snap.frames
            );
            assert!(
                mid_snap
                    .mappings
                    .iter()
                    .any(|m| m.gpa.raw() == gpa + GUEST_PAGE_BYTES
                        && m.length.raw() == dest_pages * GUEST_PAGE_BYTES),
                "dest_pages={dest_pages}: destination must own its {dest_pages}P inventory record: {:?}",
                mid_snap.mappings
            );

            // Unmap source ends and repointed destination through Aarch64Vmm::on_unmap: everything returns to 0.
            vmm.on_unmap(OLD_VA, (3 * GUEST_PAGE_BYTES) as usize)
                .expect("unmap old VA ends");
            vmm.on_unmap(NEW_VA, (dest_pages * GUEST_PAGE_BYTES) as usize)
                .expect("unmap repointed destination");

            assert_eq!(vmm.alias_arena_occupied_bytes(), 0);
            let final_snap = kernel.frame_inventory().snapshot();
            assert!(
                final_snap.mappings.is_empty(),
                "dest_pages={dest_pages}: leaked mappings: {:?}",
                final_snap.mappings
            );
            assert!(
                final_snap.frames.is_empty(),
                "dest_pages={dest_pages}: leaked frames: {:?}",
                final_snap.frames
            );
        }
    }

    /// `SoftAarch64Vmm`'s `Aarch64Vmm` continuation hooks must export, detach,
    /// and reattach a real `MailboxSlot` continuation across executor switches,
    /// and refuse attaching a continuation to a vCPU with no syscall mailbox.
    #[test]
    fn soft_vmm_exports_detaches_and_reattaches_mailbox_task_continuation() {
        let (mut vmm, _dispatcher, _kernel, _mm) = make_test_vmm();
        // SAFETY: `Aarch64SyscallMailbox` is `#[repr(C)]` plain integer/atomic ABI storage.
        let mut storage: Box<carrick_aarch64::mailbox::Aarch64SyscallMailbox> =
            Box::new(unsafe { core::mem::zeroed() });
        let ptr = core::ptr::NonNull::from(storage.as_mut());
        // SAFETY: `storage` outlives `vcpu` and is exclusively owned by this test.
        let mailbox = unsafe { MailboxSlot::new(ptr, 1) };
        let mut vcpu = SoftAarch64Vcpu::new_seated(
            boot_cpu(0, vmm.boot_count),
            DummyExecutor,
            Arc::clone(&vmm.stage2),
            Arc::clone(&vmm.seat),
            None,
            Some(mailbox),
            vmm.boot_count,
        );
        assert_eq!(vmm.task_continuation(&vcpu).expect("empty export"), None);
        let continuation = carrick_hal::threaded::Aarch64SyscallContinuationV1 {
            sequence: 7,
            state: carrick_aarch64::mailbox::MailboxState::RequestReady.raw(),
            trap_kind: 1,
            response_action: 0,
            flags: 0,
            native_nr: 98,
            args: [0x1000, 0x80, 1, 0, 0, 0],
            x8: 98,
            resume_pc: 0x0040_1234,
            spsr: 0x2000_0000,
            fp: 0x0000_ffff_e000_1000,
            lr: 0x0040_1200,
            sp: 0x0000_ffff_e000_0f80,
            esr: 0x5600_0000,
            return_value: 0,
            resume_x16: 0x1600_0000_0000_0016,
            resume_x17: 0x1700_0000_0000_0017,
        };
        vmm.install_task_continuation_for_executor_switch(&mut vcpu, Some(continuation))
            .expect("attach continuation");
        assert_eq!(
            vmm.task_continuation(&vcpu).expect("export attached"),
            Some(continuation)
        );
        let detached = vmm
            .take_task_continuation_for_executor_switch(&mut vcpu)
            .expect("detach continuation");
        assert_eq!(detached, Some(continuation));
        assert_eq!(
            vmm.task_continuation(&vcpu).expect("empty after detach"),
            None
        );

        // Negative witness: attaching a continuation to a vCPU without a mailbox fails loud.
        let mut no_mailbox_vcpu = SoftAarch64Vcpu::new_seated(
            boot_cpu(0, vmm.boot_count),
            DummyExecutor,
            Arc::clone(&vmm.stage2),
            Arc::clone(&vmm.seat),
            None,
            None,
            vmm.boot_count,
        );
        let err = vmm
            .install_task_continuation_for_executor_switch(&mut no_mailbox_vcpu, Some(continuation))
            .expect_err("attach without mailbox must fail");
        assert!(
            err.to_string().contains("no syscall mailbox"),
            "unexpected error: {err}"
        );
    }

    /// A kick inside the EL1 clock handler (`MailboxState::ClockActive`) must
    /// be normalized back to the original EL0 `SVC` with the mailbox returned to
    /// `Idle`, so saving/detaching the task never hits `UnexpectedState(3)`.
    #[test]
    fn soft_vcpu_force_clock_host_boundary_normalizes_clock_active_kick() {
        let (mut vmm, _dispatcher, _kernel, _mm) = make_test_vmm();
        // SAFETY: `Aarch64SyscallMailbox` is `#[repr(C)]` plain integer/atomic ABI storage.
        let mut storage: Box<carrick_aarch64::mailbox::Aarch64SyscallMailbox> =
            Box::new(unsafe { core::mem::zeroed() });
        let ptr = core::ptr::NonNull::from(storage.as_mut());
        // SAFETY: `storage` outlives `vcpu` and is exclusively owned by this test.
        let mailbox = unsafe { MailboxSlot::new(ptr, 1) };
        // Populate `ClockActive` after `MailboxSlot::new` initializes the slot header.
        storage.state.store(
            carrick_aarch64::mailbox::MailboxState::ClockActive.raw(),
            Ordering::Release,
        );
        storage.resume_pc = 0x8004;
        storage.spsr = 0x6000_0000;
        storage.native_nr = 113;
        storage.args = [1, 0x2000, 0, 0, 0, 0];
        storage.resume_x16 = 0x16;
        storage.resume_x17 = 0x17;
        let mut vcpu = SoftAarch64Vcpu::new_seated(
            boot_cpu(0, vmm.boot_count),
            DummyExecutor,
            Arc::clone(&vmm.stage2),
            Arc::clone(&vmm.seat),
            None,
            Some(mailbox),
            vmm.boot_count,
        );
        // Outside the clock handler and non-clock syscall: leaves PC and state untouched.
        vcpu.cpu.pc = ProgramCounter(0x10_0000);
        vcpu.write_gpr(8, 64).unwrap();
        assert!(
            !vcpu
                .force_clock_host_boundary()
                .expect("non-clock PC must not fail"),
            "non-clock PC must not normalize"
        );
        assert_eq!(vcpu.get_reg(Reg::Pc).unwrap(), 0x10_0000);
        assert_eq!(
            storage.state.load(Ordering::Acquire),
            carrick_aarch64::mailbox::MailboxState::ClockActive.raw()
        );

        vcpu.cpu.pc = ProgramCounter(carrick_mem::memory::clock_handler_layout().start + 16);
        assert!(
            vcpu.force_clock_host_boundary()
                .expect("normalize clock kick"),
            "kick inside ClockActive handler must normalize to EL0 SVC"
        );
        assert_eq!(vcpu.get_reg(Reg::Pc).unwrap(), 0x8000);
        assert_eq!(vcpu.get_reg(Reg::Pstate).unwrap(), 0x6000_0000);
        assert_eq!(vcpu.get_reg(Reg::X(8)).unwrap(), 113);
        assert_eq!(vcpu.get_reg(Reg::X(0)).unwrap(), 1);
        assert_eq!(vcpu.get_reg(Reg::X(1)).unwrap(), 0x2000);
        assert_eq!(
            vmm.take_task_continuation_for_executor_switch(&mut vcpu)
                .expect("detach after clock normalization must succeed"),
            None
        );
    }

    /// `SoftVirtualClock` shares the vCPU's `boot_count` epoch so the runtime's
    /// `DeadlineDriver` reads the exact same `CNTVCT_EL0` timebase as EL1.
    #[test]
    fn soft_virtual_clock_matches_vcpu_counter_and_computes_remaining() {
        let (vmm, _dispatcher, _kernel, _mm) = make_test_vmm();
        let vcpu = SoftAarch64Vcpu::new_seated(
            boot_cpu(0, vmm.boot_count),
            DummyExecutor,
            Arc::clone(&vmm.stage2),
            Arc::clone(&vmm.seat),
            None,
            None,
            vmm.boot_count,
        );
        let clock = vcpu.virtual_clock();
        let now = clock.now().raw();
        assert_eq!(
            clock.until_virtual_count(now),
            Some(Duration::ZERO),
            "a deadline at or before now must report zero remaining"
        );
        let future = now.saturating_add(50_000_000);
        let remaining = clock
            .until_virtual_count(future)
            .expect("future deadline within counter range");
        assert!(
            remaining > Duration::ZERO && remaining <= Duration::from_millis(50),
            "unexpected remaining duration for +50ms deadline: {remaining:?}"
        );
        assert_eq!(
            clock.until_virtual_count(u64::MAX),
            None,
            "overflowing counter deadline must return None"
        );
    }

    #[test]
    fn inline_ram_page_resolves_pages_and_refuses_readonly_and_code_page_writes() {
        use carrick_softcpu_aarch64::handler::GuestMemory as _;
        let (vmm, _dispatcher, _kernel, _mm) = make_test_vmm();
        let mut stage2 = vmm.stage2.arbiter.borrow_when_released();
        let base_host = stage2
            .map_owned_anonymous(
                0x4000_0000,
                4 * GUEST_PAGE_BYTES,
                MemPerms {
                    read: true,
                    write: true,
                    exec: true,
                },
                false,
            )
            .unwrap()
            .as_ptr() as usize;
        let ro_host = stage2
            .map_owned_anonymous(
                0x4001_0000,
                GUEST_PAGE_BYTES,
                MemPerms {
                    read: true,
                    write: false,
                    exec: false,
                },
                false,
            )
            .unwrap()
            .as_ptr() as usize;
        let page0 = FrameGpa::new(0x4000_0000);
        let page1 = FrameGpa::new(0x4000_1000);
        let page2 = FrameGpa::new(0x4000_2000);
        let ro_page = FrameGpa::new(0x4001_0000);

        let p0_read = stage2.inline_ram_page(page0, false).expect("page0 read");
        assert_eq!(p0_read.host_va(), carrick_softmmu::HostVa::new(base_host));
        assert!(
            !p0_read.is_writable(),
            "read request must yield a read-only InlineRamPage even on an RW frame"
        );
        let p1_write = stage2.inline_ram_page(page1, true).expect("page1 write");
        assert_eq!(
            p1_write.host_va(),
            carrick_softmmu::HostVa::new(base_host + 0x1000)
        );
        assert!(p1_write.is_writable());
        let p2_write = stage2.inline_ram_page(page2, true).expect("page2 write");
        assert_eq!(
            p2_write.host_va(),
            carrick_softmmu::HostVa::new(base_host + 0x2000)
        );
        assert!(p2_write.is_writable());
        // Negative witness: read-only stage-2 page resolves for reads (read-only loan), never writes.
        let ro_read = stage2.inline_ram_page(ro_page, false).expect("ro read");
        assert_eq!(ro_read.host_va(), carrick_softmmu::HostVa::new(ro_host));
        assert!(!ro_read.is_writable());
        assert_eq!(ro_read.into_write(), None);
        assert_eq!(
            stage2.inline_ram_page(ro_page, true),
            None,
            "read-only stage-2 page must never receive a writable inline RAM page"
        );
        // Negative witness: unaligned frame is refused.
        assert_eq!(
            stage2.inline_ram_page(FrameGpa::new(0x4000_0004), false),
            None
        );

        // Once a frame is tracked as a code page, write loans for it must be
        // refused while read loans remain valid (and read-only).
        let _ = stage2.mark_code_page(page2).unwrap();
        let p2_read = stage2
            .inline_ram_page(page2, false)
            .expect("code page read");
        assert_eq!(
            p2_read.host_va(),
            carrick_softmmu::HostVa::new(base_host + 0x2000)
        );
        assert!(!p2_read.is_writable());
        assert_eq!(
            stage2.inline_ram_page(page2, true),
            None,
            "code-tracked frame must never receive a writable inline RAM loan"
        );
    }

    #[test]
    fn soft_current_el_fault_captures_entry_binding_context_and_falls_back_when_unmapped() {
        use carrick_el1_abi::{
            CurrentTask, EL1_CURRENT_TASKS_OFFSET, EL1_ZONE_OFFSET, ENTRY_BINDING_FATAL_TAG,
            EntryBindingFatalReason, OwedPasses, PANIC_SENTINEL, SlotId, SnapshotGeneration,
            ThreadIdentity, TrapFrame, ZoneTables, el1_slot_frame_va,
        };

        const CODE_GPA: u64 = 0x4000_0000;
        const HVC_3_CURRENT_EL_FAULT: u32 = 0xd400_0062;

        // 1. Negative path: when EL1_REGION_BASE is unmapped, HVC #3 falls back
        // to EntryUnavailable rather than panicking.
        {
            let (vmm, _dispatcher, _kernel, _mm) = make_test_vmm();
            {
                let mut stage2 = vmm.stage2.arbiter.borrow_when_released();
                let code_ptr = stage2
                    .map_owned_anonymous(
                        CODE_GPA,
                        GUEST_PAGE_BYTES,
                        MemPerms {
                            read: true,
                            write: true,
                            exec: true,
                        },
                        false,
                    )
                    .unwrap()
                    .as_ptr();
                // SAFETY: freshly mapped 4 KiB page owned by stage2.
                unsafe {
                    code_ptr
                        .cast::<u32>()
                        .write_unaligned(HVC_3_CURRENT_EL_FAULT);
                }
            }
            let mut vcpu = SoftAarch64Vcpu::new_seated(
                boot_cpu(0, vmm.boot_count),
                DummyExecutor,
                Arc::clone(&vmm.stage2),
                Arc::clone(&vmm.seat),
                None,
                None,
                vmm.boot_count,
            );
            vcpu.set_reg(Reg::Pc, CODE_GPA).unwrap();
            vcpu.set_reg(Reg::Pstate, 0x5).unwrap();
            vcpu.set_reg(Reg::X(0), PANIC_SENTINEL).unwrap();
            vcpu.set_reg(Reg::X(1), ENTRY_BINDING_FATAL_TAG).unwrap();
            vcpu.set_reg(Reg::X(2), EntryBindingFatalReason::EntryBinding as u64)
                .unwrap();
            let err = vcpu.run().expect_err("HVC #3 panic must return TrapError");
            let msg = format!("{err}");
            assert!(
                msg.contains("retained_entry=unavailable"),
                "unmapped EL1 region must fall back to EntryUnavailable, got: {msg}"
            );
        }

        // 2. Production path: mapped EL1 region decodes saved_x8 and queue head
        // through shared `carrick_aarch64::stopped_abi::entry_binding_fatal_context`.
        {
            let (vmm, _dispatcher, _kernel, _mm) = make_test_vmm();
            {
                let mut stage2 = vmm.stage2.arbiter.borrow_when_released();
                let code_ptr = stage2
                    .map_owned_anonymous(
                        CODE_GPA,
                        GUEST_PAGE_BYTES,
                        MemPerms {
                            read: true,
                            write: true,
                            exec: true,
                        },
                        false,
                    )
                    .unwrap()
                    .as_ptr();
                // SAFETY: freshly mapped 4 KiB page owned by stage2.
                unsafe {
                    code_ptr
                        .cast::<u32>()
                        .write_unaligned(HVC_3_CURRENT_EL_FAULT);
                }
                let el1_ptr = stage2
                    .map_owned_anonymous(
                        EL1_REGION_BASE,
                        EL1_REGION_SIZE,
                        MemPerms {
                            read: true,
                            write: true,
                            exec: true,
                        },
                        false,
                    )
                    .unwrap()
                    .as_ptr();
                // SAFETY: `el1_ptr` owns `EL1_REGION_SIZE` zeroed bytes at the ABI base.
                unsafe {
                    let task = &*el1_ptr
                        .add(EL1_CURRENT_TASKS_OFFSET as usize)
                        .cast::<CurrentTask>();
                    task.execution.task.store(1008, Ordering::Relaxed);
                    task.execution
                        .generation
                        .store(SnapshotGeneration::from_raw(77), Ordering::Relaxed);
                    task.mm.key.store(1, Ordering::Relaxed);
                    task.mm.thread_generation.store(8, Ordering::Relaxed);

                    let frame_offset = (el1_slot_frame_va(0) - EL1_REGION_BASE) as usize;
                    let frame = &mut *el1_ptr.add(frame_offset).cast::<TrapFrame>();
                    frame.x[8] = 124;

                    let zone = &*el1_ptr.add(EL1_ZONE_OFFSET as usize).cast::<ZoneTables>();
                    let slot = SlotId::new(0);
                    let passes = OwedPasses::new();
                    zone.drive(slot, 1, &passes);
                    zone.publish_slot(slot, 1, Some(0), 1, &passes);
                    let head = zone
                        .alloc_host_runnable(ThreadIdentity {
                            tid: 1001,
                            generation: 76,
                            mm: 1,
                            serial: 1,
                            affinity: 1,
                            ..Default::default()
                        })
                        .unwrap();
                    assert!(zone.place_from_host(head, &passes).is_some());
                }
            }
            let mut vcpu = SoftAarch64Vcpu::new_seated(
                boot_cpu(0, vmm.boot_count),
                DummyExecutor,
                Arc::clone(&vmm.stage2),
                Arc::clone(&vmm.seat),
                None,
                None,
                vmm.boot_count,
            );
            vcpu.set_reg(Reg::Pc, CODE_GPA).unwrap();
            vcpu.set_reg(Reg::Pstate, 0x5).unwrap();
            vcpu.set_reg(Reg::X(0), PANIC_SENTINEL).unwrap();
            vcpu.set_reg(Reg::X(1), ENTRY_BINDING_FATAL_TAG).unwrap();
            vcpu.set_reg(Reg::X(2), EntryBindingFatalReason::EntryBinding as u64)
                .unwrap();
            vcpu.cpu.el1.esr = carrick_softcpu_aarch64::exception::Syndrome(0x5600_0000);
            let err = vcpu.run().expect_err("HVC #3 panic must return TrapError");
            let msg = format!("{err}");
            assert!(
                msg.contains("reason=EntryBinding")
                    && msg.contains("saved_x8=124")
                    && msg.contains("head_needs_host=true")
                    && msg.contains("loaded_task=0x3f0"),
                "expected full entry-binding fatal context from soft HVC #3, got: {msg}"
            );
        }
    }

    /// #4078: production `SoftAarch64Vcpu` must not fatally abort pure compute
    /// runs after 400 quanta (100,000,000 blocks) — matching soft-x86's
    /// unbounded production execution — while an explicit `set_block_bound`
    /// still enforces its exact finite budget.
    #[test]
    fn soft_vcpu_default_budget_runs_past_400_quanta_while_explicit_bound_still_stops() {
        use carrick_softcpu_aarch64::dispatch::{
            BlockMemory, ChainBudget, ChainExit, ExecuteBlock, ResidentBlock,
        };
        use carrick_softcpu_aarch64::translate::TranslatedBlock;
        use std::sync::Arc;

        struct ComputeQuantaExecutor {
            target_blocks: u64,
            ran: u64,
        }

        impl ExecuteBlock for ComputeQuantaExecutor {
            type Error = &'static str;
            type Code = ();

            fn chain_blocks(&self) -> bool {
                true
            }

            fn link_block(&mut self, _: &Arc<ResidentBlock<()>>) -> bool {
                false
            }

            fn unlink(&mut self, _: Option<FrameGpa>) -> bool {
                false
            }

            fn prepare(&mut self, _: &TranslatedBlock) -> Result<(), Self::Error> {
                Ok(())
            }

            fn execute(
                &mut self,
                _: &TranslatedBlock,
                _: &(),
                _: &mut CpuState,
            ) -> Result<usize, Self::Error> {
                self.ran += 1;
                Ok(0)
            }

            fn execute_chain(
                &mut self,
                block: &TranslatedBlock,
                _: &(),
                cpu: &mut CpuState,
                _: BlockMemory<'_>,
                budget: ChainBudget<'_>,
            ) -> Result<ChainExit<()>, Self::Error> {
                let remaining_target = self.target_blocks.saturating_sub(self.ran);
                if remaining_target == 0 {
                    // Advance PC past the `b .` loop onto `hvc #4` kick/exit boundary or HVC #0.
                    return Ok(ChainExit::single(0, ProgramCounter(cpu.pc.0 + 4)));
                }
                let step = remaining_target.min(budget.steps).max(1);
                self.ran += step;
                let mut out = ChainExit::single(0, cpu.pc);
                out.preceding_blocks = step - 1;
                out.preceding_instructions = step - 1;
                if self.ran >= self.target_blocks {
                    // Land on the terminating HVC #2 / #0 right after the loop.
                    let _ = block;
                    out.indirect_target = ProgramCounter(cpu.pc.0 + 4);
                }
                Ok(out)
            }
        }

        let (vmm, _dispatcher, _kernel, _mm) = make_test_vmm();
        let code_ipa = 0x4000_0000u64;
        {
            let mut stage2 = vmm.stage2.arbiter.borrow_when_released();
            stage2
                .map_owned_anonymous(
                    code_ipa,
                    GUEST_PAGE_BYTES,
                    MemPerms {
                        read: true,
                        write: true,
                        exec: true,
                    },
                    false,
                )
                .expect("map code page");
            // 0x4000_0000: `br x0` (Indirect exit to `indirect_target` in ComputeQuantaExecutor)
            // 0x4000_0004: `hvc #5` (HvcImmediateKind::Idle -> returns Aarch64Exit::Halt)
            let words: [u32; 2] = [0xd61f_0000, 0xd400_00a2];
            let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
            stage2
                .write_gpa_bytes(code_ipa, &bytes)
                .expect("write loop");
        }

        // 1. Default (production) budget: must survive past 400 quanta (100M blocks)
        //    and finish cleanly at 405 quanta (101,250,000 blocks).
        let target_blocks = DEFAULT_BLOCK_QUANTUM * 405;
        let mut cpu = boot_cpu(0, vmm.boot_count);
        cpu.pstate.el = carrick_softcpu_aarch64::state::ExceptionLevel::El1;
        cpu.pc = ProgramCounter(code_ipa);
        let mut vcpu = SoftAarch64Vcpu::new_seated(
            cpu,
            ComputeQuantaExecutor {
                target_blocks,
                ran: 0,
            },
            Arc::clone(&vmm.stage2),
            Arc::clone(&vmm.seat),
            None,
            None,
            vmm.boot_count,
        );
        let exit = vcpu.run().expect(
            "production SoftAarch64Vcpu must not fatally exhaust an artificial 100M-block budget",
        );
        assert!(
            matches!(exit, Aarch64Exit::Halt),
            "expected clean Halt exit after >400 quanta, got {exit:?}"
        );
        assert!(
            vcpu.run_work().executed_blocks >= target_blocks,
            "expected at least {target_blocks} executed blocks, got {}",
            vcpu.run_work().executed_blocks
        );

        // 2. Negative witness: explicit `set_block_bound(4, 2)` must still stop
        //    with "soft CPU block budget (8) exhausted".
        let mut bounded_cpu = boot_cpu(0, vmm.boot_count);
        bounded_cpu.pstate.el = carrick_softcpu_aarch64::state::ExceptionLevel::El1;
        bounded_cpu.pc = ProgramCounter(code_ipa);
        let mut bounded = SoftAarch64Vcpu::new_seated(
            bounded_cpu,
            ComputeQuantaExecutor {
                target_blocks: 1_000,
                ran: 0,
            },
            Arc::clone(&vmm.stage2),
            Arc::clone(&vmm.seat),
            None,
            None,
            vmm.boot_count,
        );
        bounded.set_block_bound(4, 2);
        let err = bounded
            .run()
            .expect_err("explicit set_block_bound(4, 2) must still enforce its 8-block limit");
        let msg = err.to_string();
        assert!(
            msg.contains("soft CPU block budget (8) exhausted"),
            "unexpected bounded-run error: {msg}"
        );
    }

    /// #4078 Factor #1 red-first counter-budget witness: across EL0 <-> EL1
    /// `SVC`/`ERET` transitions, `Stop::Budget` quanta, and unchanged-epoch
    /// `HVC` host exits, `SoftAarch64Vcpu::run` must keep chains and stage-1
    /// translations resident (`link_drops{mode} == 0`, total `link_drops == 0`,
    /// cold-only `stage1_walks`) while still dropping links on real code writes
    /// (`LinkDropCause::Code`) and stage-2 permission/TLB changes
    /// (`LinkDropCause::Tlb`).
    #[test]
    fn soft_vcpu_preserves_chains_and_stage1_tlb_across_el_switches_quanta_and_clean_hvcs() {
        use carrick_softcpu_aarch64::dispatch::{
            BlockMemory, ChainBudget, ChainExit, ExecuteBlock, ResidentBlock,
        };
        use carrick_softcpu_aarch64::state::{ExceptionLevel, Sctlr, StackSelect, SystemValue};
        use carrick_softcpu_aarch64::translate::{BlockExit, TranslatedBlock};
        use carrick_softmmu::slow_path::LinkDropCause;
        use std::collections::BTreeSet;
        use std::sync::Arc;

        struct LinkTrackingExecutor {
            linked: BTreeSet<(bool, u64)>,
            unlinks: u64,
        }

        impl ExecuteBlock for LinkTrackingExecutor {
            type Error = &'static str;
            type Code = ();

            fn chain_blocks(&self) -> bool {
                true
            }

            fn link_block(&mut self, resident: &Arc<ResidentBlock<()>>) -> bool {
                self.linked
                    .insert((resident.is_el1(), resident.prepared().0.guest().start().0))
            }

            fn unlink(&mut self, frame: Option<FrameGpa>) -> bool {
                let had = !self.linked.is_empty();
                if let Some(target) = frame {
                    let before = self.linked.len();
                    self.linked
                        .retain(|&(_, pc)| (pc & !(GUEST_PAGE_BYTES - 1)) != target.raw());
                    let dropped = self.linked.len() != before;
                    if dropped {
                        self.unlinks += 1;
                    }
                    dropped
                } else {
                    self.linked.clear();
                    if had {
                        self.unlinks += 1;
                    }
                    had
                }
            }

            fn prepare(&mut self, _: &TranslatedBlock) -> Result<(), Self::Error> {
                Ok(())
            }

            fn execute(
                &mut self,
                block: &TranslatedBlock,
                _: &(),
                cpu: &mut CpuState,
            ) -> Result<usize, Self::Error> {
                let _ = (block, cpu);
                Ok(0)
            }

            fn execute_chain(
                &mut self,
                block: &TranslatedBlock,
                _: &(),
                cpu: &mut CpuState,
                _: BlockMemory<'_>,
                _budget: ChainBudget<'_>,
            ) -> Result<ChainExit<()>, Self::Error> {
                let target = match block.exits().first().copied() {
                    Some(BlockExit::Continue(pc)) => pc,
                    _ => cpu.pc,
                };
                Ok(ChainExit::single(0, target))
            }
        }

        const TABLES: u64 = 0x4000_0000;
        const EL0_CODE: u64 = 0x4000_4000;
        const VBAR: u64 = 0x4000_8000;
        const PAGE: u64 = GUEST_PAGE_BYTES;
        use carrick_mem::arch_sysregs::{
            MAIR_EL1_BOOTSTRAP, SCTLR_EL1_BOOTSTRAP, TCR_EL1_BOOTSTRAP,
        };

        let (vmm, _dispatcher, _kernel, _mm) = make_test_vmm();
        {
            let mut stage2 = vmm.stage2.arbiter.borrow_when_released();
            stage2
                .map_owned_anonymous(
                    TABLES,
                    16 * PAGE,
                    MemPerms {
                        read: true,
                        write: true,
                        exec: true,
                    },
                    false,
                )
                .expect("map test stage-2 region");

            // Build 4-level stage-1 tables for VA 0x4000_0000..0x4001_0000 (L0[0]->L1[1]->L2[0]->L3).
            let table = |next: u64| next | 0b11;
            // AF=1 (bit 10), SH=11 (bits 9:8), AP=01 (EL0+EL1 RW, bit 6), page desc (0b11).
            let user_exec_leaf = |pa: u64| pa | (1 << 10) | (0b11 << 8) | (1 << 6) | 0b11;
            // EL1-only RWX leaf (AP=00, UXN=1 bit 54).
            let kern_exec_leaf = |pa: u64| pa | (1 << 54) | (1 << 10) | (0b11 << 8) | 0b11;

            let l0 = TABLES;
            let l1 = TABLES + PAGE;
            let l2 = TABLES + 2 * PAGE;
            let l3 = TABLES + 3 * PAGE;
            stage2
                .write_gpa_bytes(l0, &table(l1).to_le_bytes())
                .unwrap();
            // VA 0x4000_0000 has L1 index 1 (1 GiB).
            stage2
                .write_gpa_bytes(l1 + 8, &table(l2).to_le_bytes())
                .unwrap();
            stage2
                .write_gpa_bytes(l2, &table(l3).to_le_bytes())
                .unwrap();
            // L3 indices: EL0_CODE = 4, VBAR = 8.
            stage2
                .write_gpa_bytes(l3 + 4 * 8, &user_exec_leaf(EL0_CODE).to_le_bytes())
                .unwrap();
            stage2
                .write_gpa_bytes(l3 + 8 * 8, &kern_exec_leaf(VBAR).to_le_bytes())
                .unwrap();

            // EL0 code at EL0_CODE:
            //   +0x00: nop; b +8 (chainable block 1 -> EL0_CODE+0x08)
            //   +0x08: svc #0   (traps to EL1 VBAR+0x400; ELR = EL0_CODE+0x0c)
            //   +0x0c: b -0x0c  (chainable block 2 -> EL0_CODE)
            let el0_words: [u32; 4] = [0xd503_201f, 0x1400_0001, 0xd400_0001, 0x17ff_fffd];
            let el0_bytes: Vec<u8> = el0_words.iter().flat_map(|w| w.to_le_bytes()).collect();
            stage2.write_gpa_bytes(EL0_CODE, &el0_bytes).unwrap();

            // EL1 vector at VBAR + 0x400 (Lower EL AArch64 sync):
            //   +0x00: nop; b +8 (chainable EL1 block -> VBAR+0x408)
            //   +0x08: hvc #5   (exits SoftAarch64Vcpu::run with Aarch64Exit::Halt)
            //   +0x0c: eret     (returns to EL0 EL0_CODE+0x0c)
            let el1_words: [u32; 4] = [0xd503_201f, 0x1400_0001, 0xd400_00a2, 0xd69f_03e0];
            let el1_bytes: Vec<u8> = el1_words.iter().flat_map(|w| w.to_le_bytes()).collect();
            stage2.write_gpa_bytes(VBAR + 0x400, &el1_bytes).unwrap();
        }

        let mut cpu = boot_cpu(0, vmm.boot_count);
        cpu.pstate.el = ExceptionLevel::El0;
        cpu.pstate.sp = StackSelect::El0;
        cpu.pc = ProgramCounter(EL0_CODE);
        cpu.el1.vbar = VirtualAddress(VBAR);
        cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
        cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
        cpu.named.ttbr0 = SystemValue(TABLES);
        cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);

        let mut vcpu = SoftAarch64Vcpu::new_seated(
            cpu,
            LinkTrackingExecutor {
                linked: BTreeSet::new(),
                unlinks: 0,
            },
            Arc::clone(&vmm.stage2),
            Arc::clone(&vmm.seat),
            None,
            None,
            vmm.boot_count,
        );
        // Small quantum (2 blocks) so each round-trip also crosses `Stop::Budget`.
        vcpu.block_quantum = 2;

        // Run 6 full EL0 -> SVC -> EL1 -> HVC #5 -> (host return) -> ERET -> EL0 cycles.
        for cycle in 0..6 {
            let exit = vcpu.run().expect("cycle must reach HVC #5 cleanly");
            assert!(
                matches!(exit, Aarch64Exit::Halt),
                "cycle {cycle}: expected Halt from HVC #5, got {exit:?}"
            );
        }

        let work = vcpu.run_work();
        assert_eq!(
            work.chain.link_drops_for(LinkDropCause::Mode),
            0,
            "EL0 <-> EL1 SVC/ERET transitions must not drop chain links: {work:?}"
        );
        assert_eq!(
            work.chain.link_drops(),
            0,
            "Stop::Budget quanta and unchanged-epoch HVC exits must not drop chain links: {work:?}"
        );
        assert!(
            work.stage1_walks <= 4,
            "persistent PhysicalTlb must walk only cold pages across quanta and clean HVCs (got {} walks): {work:?}",
            work.stage1_walks
        );

        // Negative witness 1: host code write to EL0_CODE between runs must bump
        // `code_epoch` so `ChainState::reconcile` IMMEDIATELY drops links with
        // `LinkDropCause::Code` on the very first block at untouched `VBAR + 0x40c`
        // (before `EL0_CODE` is even fetched!).
        {
            let mut stage2 = vmm.stage2.arbiter.borrow_when_released();
            stage2
                .write_gpa_bytes(EL0_CODE, &0xd503_201f_u32.to_le_bytes())
                .expect("rewrite code word");
        }
        vcpu.set_block_bound(1, 1);
        let _ = vcpu.run();
        assert_eq!(
            vcpu.run_work().chain.link_drops_for(LinkDropCause::Code),
            1,
            "host write to a code page between runs must immediately trigger LinkDropCause::Code on next entry"
        );
        // Resume unbounded to complete the cycle back to HVC #5 (re-linking cleanly).
        vcpu.max_quanta_per_exit = carrick_softmmu::SoftBlockBudget::Unbounded;
        vcpu.block_quantum = 2;
        let exit = vcpu.run().expect("post-code-write cycle");
        assert!(matches!(exit, Aarch64Exit::Halt));
        assert_eq!(
            vcpu.run_work().chain.link_drops_for(LinkDropCause::Code),
            1,
            "re-translating other stale blocks on EL0_CODE must not spuriously unlink newly linked gen2 blocks"
        );
        let walks_before_protect = vcpu.run_work().stage1_walks;

        // Negative witness 2: stage-2 permission edit between runs must bump
        // `tlb_generation` so `ChainState::reconcile` immediately drops links
        // with `LinkDropCause::Tlb` and invalidates persistent `PhysicalTlb`.
        {
            let mut stage2 = vmm.stage2.arbiter.borrow_when_released();
            stage2
                .protect_stage2(
                    EL0_CODE,
                    PAGE,
                    MemPerms {
                        read: true,
                        write: false,
                        exec: true,
                    },
                )
                .expect("protect code page RX");
        }
        let exit = vcpu.run().expect("post-protect cycle");
        assert!(matches!(exit, Aarch64Exit::Halt));
        assert_eq!(
            vcpu.run_work().chain.link_drops_for(LinkDropCause::Tlb),
            1,
            "stage-2 permission edit between runs must trigger LinkDropCause::Tlb"
        );
        assert!(
            vcpu.run_work().stage1_walks > walks_before_protect,
            "stage-2 permission edit must invalidate persistent PhysicalTlb and force re-walk"
        );
    }

    /// P0 #1 witness: mixed-width guest accesses, raw `read_gpa_bytes` /
    /// `write_gpa_bytes` copies, and `inline_ram_page` loans over host-shared
    /// ABI atomic fields (`Counters`, `FD_CEILING`, `ZoneTables`, `IpcDirectory`,
    /// `ipc_descriptor_area`, dynamic `AbiSlab` retained metadata) must be
    /// refused with `Stage2AbortReason::HostSharedWidthMismatch` before touching
    /// memory, while non-atomic EL1 regions (`EL1_IMAGE`, `EL1_STACKS`,
    /// `LINUX_CARRIER_MAINT_ROOT_BASE`, `ZoneRecord::ctx`, `ipc_ring_area`)
    /// remain accessible. Also proves typed `Counters` sampling succeeds while
    /// raw `read_gpa_bytes` refuses `EL1_COUNTERS_BASE`.
    #[test]
    fn host_shared_abi_refuses_mixed_width_and_raw_copies_on_production_stage2() {
        use carrick_el1_abi::{
            Counters, EL1_COUNTERS_BASE, EL1_STACK_GUARD_SIZE, EL1_STACKS_BASE, EL1_ZONE_BASE,
            ThreadControlSlot, ThreadLifecyclePage, ZoneTables,
        };
        use carrick_hal::retained_metadata::{
            AbiSlabGranuleKind, AbiSlabLayoutQuery, RetainedMetadataBacking, RetainedMetadataLayout,
        };
        use carrick_kernel::el1_ipc::HostIpc;
        use carrick_softcpu_aarch64::handler::{
            AtomicOrdering, AtomicWidth, ExclusiveShape, ExclusiveToken, ExclusiveValue,
            GuestMemory as _,
        };
        use carrick_softcpu_aarch64::state::VirtualAddress;

        let image = AddressSpace::from_regions(0x40_0000, Vec::new())
            .expect("empty base image")
            .with_el1_region()
            .expect("build EL1 image");
        let ipc = Arc::new(HostIpc::new(HostIpc::DEFAULT_POOL_BYTES).expect("allocate HostIpc"));
        let mut stage2 = populate_stage2_for_image(
            &image,
            None,
            Some(Arc::clone(&ipc) as Arc<dyn IpcWindowBacking>),
        )
        .expect("populate stage 2");
        assert!(
            stage2.host_shared.region_count() < 128,
            "compact HostSharedAbiTable must stay small, got {}",
            stage2.host_shared.region_count()
        );

        // 1. Seed Counters::served[0] (AtomicU64) via exact 8-byte typed atomic.
        let init: u64 = 0x8000_1122_3344_5566;
        let ptr = stage2
            .host_ptr(EL1_COUNTERS_BASE, 8)
            .expect("mapped counters");
        // SAFETY: aligned AtomicU64 slot in live EL1 Counters region.
        unsafe { (&*ptr.cast::<AtomicU64>()).store(init, Ordering::Release) };

        // 2. Guest 1-byte, 2-byte, 4-byte, and unaligned 8-byte reads/writes,
        //    LSE atomics, and exclusives on AtomicU64 Counters::served[0] must
        //    all fail with exact HostSharedWidthMismatch and leave memory intact.
        for (addr, len) in [
            (EL1_COUNTERS_BASE, 1usize),
            (EL1_COUNTERS_BASE + 3, 1),
            (EL1_COUNTERS_BASE, 2),
            (EL1_COUNTERS_BASE, 4),
            (EL1_COUNTERS_BASE + 1, 8),
        ] {
            let mut rbuf = vec![0u8; len];
            assert!(
                stage2.read(VirtualAddress(addr), &mut rbuf).is_err(),
                "{len}-byte guest read at {addr:#x} on AtomicU64 must be refused"
            );
            assert_eq!(
                stage2.last_abort(),
                Some(Stage2Abort {
                    gpa: addr,
                    access: Stage2AbortAccess::Read,
                    reason: Stage2AbortReason::HostSharedWidthMismatch {
                        access_bytes: len,
                        field_gpa: EL1_COUNTERS_BASE,
                        field_width: HostSharedAtomicWidth::U64,
                    },
                })
            );
            let wbuf = vec![0xaa; len];
            assert!(
                stage2.write(VirtualAddress(addr), &wbuf).is_err(),
                "{len}-byte guest write at {addr:#x} on AtomicU64 must be refused"
            );
            assert_eq!(
                stage2.last_abort(),
                Some(Stage2Abort {
                    gpa: addr,
                    access: Stage2AbortAccess::Write,
                    reason: Stage2AbortReason::HostSharedWidthMismatch {
                        access_bytes: len,
                        field_gpa: EL1_COUNTERS_BASE,
                        field_width: HostSharedAtomicWidth::U64,
                    },
                })
            );
        }
        for width in [AtomicWidth::U8, AtomicWidth::U16, AtomicWidth::U32] {
            assert!(
                stage2
                    .atomic_load(
                        VirtualAddress(EL1_COUNTERS_BASE),
                        width,
                        AtomicOrdering::Acquire
                    )
                    .is_err()
            );
            assert_eq!(
                stage2.last_abort().map(|a| a.reason),
                Some(Stage2AbortReason::HostSharedWidthMismatch {
                    access_bytes: width.bytes(),
                    field_gpa: EL1_COUNTERS_BASE,
                    field_width: HostSharedAtomicWidth::U64,
                })
            );
            assert!(
                stage2
                    .atomic_store(
                        VirtualAddress(EL1_COUNTERS_BASE),
                        width,
                        0xdead,
                        AtomicOrdering::Release
                    )
                    .is_err()
            );
            assert!(
                stage2
                    .atomic_compare_exchange_value(
                        VirtualAddress(EL1_COUNTERS_BASE),
                        width,
                        init,
                        0x1234,
                        AtomicOrdering::AcqRel,
                        AtomicOrdering::Acquire,
                    )
                    .is_err()
            );
            assert!(
                stage2
                    .atomic_rmw(
                        VirtualAddress(EL1_COUNTERS_BASE),
                        width,
                        carrick_softcpu_aarch64::AtomicRmwOp::Add,
                        1,
                        AtomicOrdering::AcqRel,
                    )
                    .is_err()
            );
            assert!(
                stage2
                    .exclusive_load(
                        VirtualAddress(EL1_COUNTERS_BASE),
                        ExclusiveShape::Scalar(width),
                        AtomicOrdering::Acquire,
                    )
                    .is_err()
            );
            assert!(
                stage2
                    .exclusive_store(
                        VirtualAddress(EL1_COUNTERS_BASE),
                        ExclusiveToken::unprovable(),
                        ExclusiveShape::Scalar(width),
                        ExclusiveValue::Scalar(1),
                        AtomicOrdering::Release,
                    )
                    .is_err()
            );
        }
        // PairU64 (2×U32) on an AtomicU64 must also fail with HostSharedWidthMismatch.
        assert!(
            stage2
                .exclusive_load(
                    VirtualAddress(EL1_COUNTERS_BASE),
                    ExclusiveShape::PairU64,
                    AtomicOrdering::Acquire,
                )
                .is_err()
        );
        assert_eq!(
            stage2.last_abort().map(|a| a.reason),
            Some(Stage2AbortReason::HostSharedWidthMismatch {
                access_bytes: 8,
                field_gpa: EL1_COUNTERS_BASE,
                field_width: HostSharedAtomicWidth::U64,
            })
        );
        assert_eq!(
            unsafe { (&*ptr.cast::<AtomicU64>()).load(Ordering::Acquire) },
            init,
            "every refused mixed-width write must leave AtomicU64 byte-identical"
        );
        // Exact 8-byte guest read/write on AtomicU64 succeeds.
        let mut ok8 = [0u8; 8];
        stage2
            .read(VirtualAddress(EL1_COUNTERS_BASE), &mut ok8)
            .expect("exact 8-byte guest read of Counters::served[0] must succeed");
        assert_eq!(u64::from_le_bytes(ok8), init);

        // 3. FD_CEILING: exact 2×AtomicU32 at +0 and +4; 8-byte straddle fails,
        //    4-byte on +0/+4 succeeds, and 1-byte at +64 (outside the 2 words) succeeds.
        let mut b8 = [0u8; 8];
        assert!(
            stage2
                .read(VirtualAddress(LINUX_FD_CEILING_CONTROL_BASE), &mut b8)
                .is_err(),
            "8-byte guest read straddling two AtomicU32s on FD_CEILING must be refused"
        );
        assert_eq!(
            stage2.last_abort(),
            Some(Stage2Abort {
                gpa: LINUX_FD_CEILING_CONTROL_BASE,
                access: Stage2AbortAccess::Read,
                reason: Stage2AbortReason::HostSharedWidthMismatch {
                    access_bytes: 8,
                    field_gpa: LINUX_FD_CEILING_CONTROL_BASE,
                    field_width: HostSharedAtomicWidth::U32,
                },
            })
        );
        stage2
            .write(
                VirtualAddress(LINUX_FD_CEILING_CONTROL_BASE),
                &0x1234_5678u32.to_le_bytes(),
            )
            .expect("exact 4-byte write to FD_CEILING ceiling word");
        stage2
            .write(
                VirtualAddress(LINUX_FD_CEILING_CONTROL_BASE + 4),
                &1u32.to_le_bytes(),
            )
            .expect("exact 4-byte write to FD_CEILING gate word");
        stage2
            .write(VirtualAddress(LINUX_FD_CEILING_CONTROL_BASE + 64), &[0x5a])
            .expect("non-atomic tail of FD_CEILING page must accept 1-byte write");

        // 4. Raw read_gpa_bytes / write_gpa_bytes overlapping Counters or ZoneTables
        //    must be refused, while typed `with_el1_counters` succeeds!
        assert!(
            stage2.read_gpa_bytes(EL1_COUNTERS_BASE, &mut b8).is_err(),
            "read_gpa_bytes overlapping HostSharedAbi Counters must be refused"
        );
        assert!(
            stage2
                .write_gpa_bytes(EL1_COUNTERS_BASE, &0xdead_beef_u64.to_le_bytes())
                .is_err(),
            "write_gpa_bytes overlapping HostSharedAbi Counters must be refused"
        );
        assert!(
            stage2.read_gpa_bytes(EL1_ZONE_BASE, &mut b8).is_err(),
            "read_gpa_bytes overlapping HostSharedAbi ZoneTables must be refused"
        );
        assert_eq!(
            unsafe { (&*ptr.cast::<AtomicU64>()).load(Ordering::Acquire) },
            init,
            "refused write_gpa_bytes must leave Counters byte-identical"
        );
        let typed_served0 = stage2
            .with_el1_counters(|counters: &Counters| counters.served[0].load(Ordering::Acquire))
            .expect("typed with_el1_counters must succeed");
        assert_eq!(typed_served0, init);

        // 5. inline_ram_page must refuse HostSharedAbi frames while allowing
        //    EL1_IMAGE, EL1_STACKS, LINUX_CARRIER_MAINT_ROOT_BASE, and ipc_ring_area.
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(EL1_COUNTERS_BASE), false)
                .is_none(),
            "inline_ram_page must refuse read loan on HostSharedAbi Counters frame"
        );
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(EL1_COUNTERS_BASE), true)
                .is_none(),
            "inline_ram_page must refuse write loan on HostSharedAbi Counters frame"
        );
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(EL1_ZONE_BASE), false)
                .is_none(),
            "inline_ram_page must refuse read loan on HostSharedAbi ZoneTables frame"
        );
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(LINUX_FD_CEILING_CONTROL_BASE), false)
                .is_none(),
            "inline_ram_page must refuse read loan on FD_CEILING frame"
        );
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(LINUX_EL1_KERNEL_BASE), false)
                .is_some(),
            "EL1_IMAGE must remain inline-eligible (not HostSharedAbi)"
        );
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(EL1_STACKS_BASE + EL1_STACK_GUARD_SIZE), true)
                .is_some(),
            "EL1_STACKS usable page must remain inline-eligible (not HostSharedAbi)"
        );
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(LINUX_CARRIER_MAINT_ROOT_BASE), false)
                .is_some(),
            "LINUX_CARRIER_MAINT_ROOT_BASE must remain inline-eligible"
        );
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(EL1_IPC_POOL_BASE), true)
                .is_some(),
            "ipc_ring_area must remain inline-eligible (plain lock-protected pipe bytes)"
        );
        let desc_area = carrick_el1_abi::ipc::ipc_descriptor_area(ipc.pool_len() as u64);
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(EL1_IPC_POOL_BASE + desc_area.start), false)
                .is_none(),
            "ipc_descriptor_area (uniform AtomicU64) must not be inline-eligible"
        );
        assert!(
            stage2
                .write(VirtualAddress(EL1_IPC_POOL_BASE + desc_area.start), &[0x77])
                .is_err(),
            "1-byte write to ipc_descriptor_area AtomicU64 must be refused"
        );
        stage2
            .write(VirtualAddress(EL1_IPC_POOL_BASE), &[0x77])
            .expect("1-byte write to ipc_ring_area pipe bytes must succeed");

        // 6. Non-atomic UnsafeCell payload (`ZoneRecord::ctx`) vs adjacent
        //    atomic `ZoneRecord::claim`: 1-byte access to `ctx` succeeds while
        //    1-byte access to `claim` fails with HostSharedWidthMismatch.
        let zone_ptr = stage2
            .host_ptr(EL1_ZONE_BASE, core::mem::size_of::<ZoneTables>())
            .expect("mapped ZoneTables");
        // SAFETY: live mapped ZoneTables; take offsets of record 0's claim & ctx.
        let zone_ref = unsafe { &*zone_ptr.cast::<ZoneTables>() };
        let rec0 = zone_ref.record(carrick_el1_abi::RecordId::from_raw(1).unwrap());
        let rec0_off = (core::ptr::from_ref(rec0) as usize) - (zone_ptr as usize);
        let rec0_gpa = EL1_ZONE_BASE + rec0_off as u64;
        // `claim` is at offset 0 of `ZoneRecord` (AtomicU64); `ctx` is an
        // UnsafeCell<Aarch64ParkedContext> near the end of `ZoneRecord`.
        assert!(
            stage2.write(VirtualAddress(rec0_gpa), &[0x11]).is_err(),
            "1-byte write to ZoneRecord::claim (AtomicU64) must be refused"
        );
        assert_eq!(
            stage2.last_abort().map(|a| a.reason),
            Some(Stage2AbortReason::HostSharedWidthMismatch {
                access_bytes: 1,
                field_gpa: rec0_gpa,
                field_width: HostSharedAtomicWidth::U64,
            })
        );
        // SAFETY: stopped `stage2` owns the exclusive test ZoneTables mapping.
        let ctx_off =
            (core::ptr::from_ref(unsafe { rec0.ctx_mut() }) as usize) - (zone_ptr as usize);
        let ctx_gpa = EL1_ZONE_BASE + ctx_off as u64;
        stage2
            .write(VirtualAddress(ctx_gpa), &[0x5c])
            .expect("1-byte guest write to non-atomic UnsafeCell ZoneRecord::ctx must succeed");
        let mut ctx_b = [0u8; 1];
        stage2
            .read(VirtualAddress(ctx_gpa), &mut ctx_b)
            .expect("1-byte guest read of non-atomic UnsafeCell ZoneRecord::ctx must succeed");
        assert_eq!(ctx_b[0], 0x5c);

        // 7. Dynamic AbiSlab retained metadata transitions a 16 KiB granule
        //    through Vacant -> LifecyclePage -> ControlPage -> ActivityPage -> Vacant.
        #[derive(Debug)]
        struct TestSlabQuery(AtomicU8);
        impl AbiSlabLayoutQuery for TestSlabQuery {
            fn granule_bytes(&self) -> usize {
                16 * 1024
            }
            fn granule_kind(&self, index: usize) -> AbiSlabGranuleKind {
                if index == 0 {
                    AbiSlabGranuleKind::from_u8(self.0.load(Ordering::Acquire))
                } else {
                    AbiSlabGranuleKind::Vacant
                }
            }
        }
        #[derive(Debug)]
        struct TestSlabBacking {
            pages: TestHostPages,
            query: Arc<TestSlabQuery>,
        }
        unsafe impl RetainedMetadataBacking for TestSlabBacking {
            fn host_base(&self) -> HostVa {
                self.pages.host_base()
            }
            fn mapped_len(&self) -> usize {
                self.pages.mapped_len()
            }
            fn host_shared_layout(&self) -> RetainedMetadataLayout {
                RetainedMetadataLayout::AbiSlab(
                    Arc::clone(&self.query) as Arc<dyn AbiSlabLayoutQuery>
                )
            }
        }
        let aperture = SoftAperture::new().expect("aperture");
        let query = Arc::new(TestSlabQuery(AtomicU8::new(
            AbiSlabGranuleKind::Vacant as u8,
        )));
        let backing = Arc::new(TestSlabBacking {
            pages: TestHostPages::new(32 * 1024),
            query: Arc::clone(&query),
        });
        let extent = stage2
            .map_retained_metadata(&aperture, backing)
            .expect("map dynamic AbiSlab");
        let slab_base = extent.base();
        // Vacant: 1-byte write succeeds; inline_ram_page still returns None (live slab).
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(slab_base), false)
                .is_none()
        );
        stage2
            .write(VirtualAddress(slab_base), &[0x22])
            .expect("vacant slab granule permits 1-byte write");

        // Transition granule 0 -> LifecyclePage (`gate: AtomicU32` @0, `live: AtomicU64` @8).
        query
            .0
            .store(AbiSlabGranuleKind::LifecyclePage as u8, Ordering::Release);
        assert!(
            stage2
                .write(VirtualAddress(slab_base + 8), &[0x33])
                .is_err(),
            "LifecyclePage::live (AtomicU64 @+8) must refuse 1-byte write"
        );
        assert_eq!(
            stage2.last_abort().map(|a| a.reason),
            Some(Stage2AbortReason::HostSharedWidthMismatch {
                access_bytes: 1,
                field_gpa: slab_base + 8,
                field_width: HostSharedAtomicWidth::U64,
            })
        );
        assert!(
            stage2.read_gpa_bytes(slab_base + 8, &mut b8).is_err(),
            "read_gpa_bytes over live LifecyclePage::live must be refused"
        );
        stage2
            .write(VirtualAddress(slab_base), &0u32.to_le_bytes())
            .expect("exact 4-byte write to LifecyclePage::gate must succeed");
        stage2
            .write(VirtualAddress(slab_base + 8), &1u64.to_le_bytes())
            .expect("exact 8-byte write to LifecyclePage::live must succeed");
        const {
            assert!(core::mem::size_of::<ThreadLifecyclePage>() <= 16 * 1024);
            assert!(core::mem::size_of::<ThreadControlSlot>() <= 16 * 1024);
        }

        // Transition granule 0 -> ControlPage (`visible_tid: AtomicU32` @0, `fault_address: AtomicU64` @8).
        query
            .0
            .store(AbiSlabGranuleKind::ControlPage as u8, Ordering::Release);
        assert!(
            stage2
                .write(VirtualAddress(slab_base + 8), &[0x44])
                .is_err(),
            "ControlPage ThreadControlSlot::fault_address (AtomicU64 @+8) must refuse 1-byte write"
        );
        stage2
            .write(VirtualAddress(slab_base + 8), &0x1000u64.to_le_bytes())
            .expect("exact 8-byte write to ThreadControlSlot::fault_address must succeed");

        // Transition granule 0 -> ActivityPage (`pending: AtomicU64` @0).
        query
            .0
            .store(AbiSlabGranuleKind::ActivityPage as u8, Ordering::Release);
        assert!(
            stage2.write(VirtualAddress(slab_base), &[0x55]).is_err(),
            "ActivityPage::pending (AtomicU64 @+0) must refuse 1-byte write"
        );
        stage2
            .write(VirtualAddress(slab_base), &7u64.to_le_bytes())
            .expect("exact 8-byte write to ActivityPage::pending must succeed");

        // Retire slab -> unregister_range cleans up cleanly.
        stage2
            .retire_retained_metadata(&aperture, extent)
            .expect("retire dynamic AbiSlab");
    }

    /// M27 + M28 production-entry witness:
    /// 1. Non-atomic EL1 kernel heap pages inside `EL1_BOOTSTRAP_METADATA` must
    ///    remain inline-eligible (`inline_ram_page` returns `Some` and
    ///    `run_controlled` serves loads/stores through `SoftTlbPlane` inline).
    /// 2. Publishing a dynamic `ResidencySegment` mid-run via a guest `STLR` to
    ///    `FrameGrantResidencyTable::storage.directory.count` must advance
    ///    `tlb_generation()` and immediately flush stale `SoftTlbPlane` inline
    ///    loans BEFORE the very next instruction (in the same `run_controlled`
    ///    call!), so a subsequent 1-byte `STRB` to an `AtomicU64` in that
    ///    newly published segment traps with `HostSharedWidthMismatch` instead
    ///    of corrupting it through the stale inline write loan.
    /// 3. Publishing a dynamic `ReservationNode` bank between runs inside an
    ///    `EL1_DYNAMIC_METADATA` heap extent (`RetainedMetadataLayout::None`)
    ///    must advance `tlb_generation()`, flush `SoftTlbPlane` on the next
    ///    `run_controlled` entry, refuse `inline_ram_page`, and abort 1-byte
    ///    writes with `HostSharedWidthMismatch`.
    /// 4. Unmapping the EL1 region with live dynamic publications must keep
    ///    `tlb_generation()` strictly monotonic.
    #[test]
    fn el1_bootstrap_heap_is_inline_eligible_and_flushes_on_dynamic_abi_publication() {
        use carrick_core::mm::reservation::{
            Charges, Decision, HostBankGrant, HostBankInstall, Mapping, MoveTarget, Placement,
            Refusal, ReservationGeometry, ReservationNodeData, ReservationPolicy,
            SharedReservations,
        };
        use carrick_el1_abi::{
            AnonymousHintVenue, EL1_BOOTSTRAP_METADATA_BASE, EL1_BOOTSTRAP_METADATA_SIZE,
            EL1_FRAME_GRANT_RESIDENCY_BASE, EL1_RESERVATIONS_OFFSET, EL1_ZONE_OFFSET,
            FileMapSharing, FrameGrantResidencyTable, GuestLen, HostBackingIdentity, Layout,
            MetadataExtent, NO_METADATA_WAITERS, PinnedMetadataExtent, ReservationGeneration,
            ReservationNodeFlags, ReservationPolicyAccess, ReservationPolicyPayload,
            ReservationProtection, ReservationRange, ReservationRequest, ResidencySegment, UserVa,
        };
        use carrick_guest_arch::GuestVa;
        use carrick_hal::retained_metadata::{RetainedMetadataBacking, RetainedMetadataLayout};
        use carrick_mem::arch_sysregs::{
            MAIR_EL1_BOOTSTRAP, SCTLR_EL1_BOOTSTRAP, TCR_EL1_BOOTSTRAP,
        };
        use carrick_softcpu_aarch64::dispatch::{
            AARCH64_RESIDENCY, BlockMemory, Controls, DispatchCache, ExecuteBlock, HandoffRule,
            RunControl, Stop, Tenure, run_controlled,
        };
        use carrick_softcpu_aarch64::handler::{Event, ExclusiveMonitor, GuestMemory as _};
        use carrick_softcpu_aarch64::state::{
            CpuState, ExceptionLevel, ProgramCounter, RegisterValue, Sctlr, StackSelect,
            SystemValue, VirtualAddress,
        };
        use carrick_softcpu_aarch64::translate::{
            BlockExit, BlockLimits, Terminator, TranslatedBlock,
        };
        use carrick_softcpu_aarch64::{
            AtomicTransferKind, Gpr, Instruction, MemoryAddress, MemoryOperation, MemoryRegister,
            OperandRegister,
        };
        use carrick_softmmu::{SoftTlb, SoftTlbEntry};

        const PAGE: u64 = GUEST_PAGE_BYTES;
        const CODE: u64 = 0x1_0000;
        const VBAR: u64 = 0x2_0000;
        const TABLES: u64 = 0x4_0000;
        const TABLES_PAGES: u64 = 32;
        const HVC_DONE: u32 = 0xd400_0042; // hvc #2
        const HVC_ABORT: u32 = 0xd400_0062; // hvc #3
        const TABLE_DESC: u64 = 0b11;
        const LEAF_DESC: u64 = 0b11 | (1 << 10) | (0b11 << 8);

        struct InlineScalarExecutor {
            read_hits: u64,
            write_hits: u64,
        }
        impl ExecuteBlock for InlineScalarExecutor {
            type Error = &'static str;
            type Code = ();
            fn retain_blocks(&self) -> bool {
                true
            }
            fn retain_stage1(&self) -> bool {
                true
            }
            fn inline_memory(&self) -> bool {
                true
            }
            fn prepare(&mut self, _: &TranslatedBlock) -> Result<(), Self::Error> {
                Ok(())
            }
            fn execute(
                &mut self,
                block: &TranslatedBlock,
                code: &(),
                cpu: &mut CpuState,
            ) -> Result<usize, Self::Error> {
                self.execute_with_memory(block, code, cpu, BlockMemory::empty())
            }
            fn execute_with_memory(
                &mut self,
                block: &TranslatedBlock,
                _: &(),
                cpu: &mut CpuState,
                memory: BlockMemory<'_>,
            ) -> Result<usize, Self::Error> {
                for i in block.guest().instructions() {
                    if let Instruction::ScalarMemory(s) = i.instruction() {
                        let MemoryAddress::Immediate { base, offset, .. } = s.address else {
                            return Err("unexpected scalar address");
                        };
                        let va = cpu
                            .read_operand(base)
                            .0
                            .wrapping_add(offset.bytes() as i64 as u64);
                        let va_page = va & !(PAGE - 1);
                        let idx = SoftTlb::index_for(GuestVa::new(va));
                        let width = usize::from(s.size.bytes());
                        match s.operation {
                            MemoryOperation::Load => {
                                let entry = memory
                                    .read_tlb()
                                    .map_or(SoftTlbEntry::INVALID, |v| v.entry(idx));
                                if (entry.tag & 1) == 0 && entry.tag == va_page {
                                    let host_ptr = entry.translate(GuestVa::new(va)) as *const u8;
                                    let mut raw = [0u8; 8];
                                    // SAFETY: `read_tlb` entry is live for this launch.
                                    unsafe {
                                        core::ptr::copy_nonoverlapping(
                                            host_ptr,
                                            raw.as_mut_ptr(),
                                            width,
                                        );
                                    }
                                    if let MemoryRegister::Integer { register, .. } = s.register {
                                        cpu.write_operand(
                                            register,
                                            RegisterValue(u64::from_le_bytes(raw)),
                                        );
                                    }
                                    self.read_hits += 1;
                                    continue;
                                }
                            }
                            MemoryOperation::Store => {
                                let entry = memory
                                    .write_tlb()
                                    .map_or(SoftTlbEntry::INVALID, |v| v.entry(idx));
                                if (entry.tag & 1) == 0 && entry.tag == va_page {
                                    let host_ptr = entry.translate(GuestVa::new(va)) as *mut u8;
                                    let val = match s.register {
                                        MemoryRegister::Integer { register, .. } => {
                                            cpu.read_operand(register).0
                                        }
                                        _ => return Err("unexpected store reg"),
                                    };
                                    let raw = val.to_le_bytes();
                                    // SAFETY: `write_tlb` entry is live and writable for this launch.
                                    unsafe {
                                        core::ptr::copy_nonoverlapping(
                                            raw.as_ptr(),
                                            host_ptr,
                                            width,
                                        );
                                    }
                                    self.write_hits += 1;
                                    continue;
                                }
                            }
                            _ => return Err("unexpected scalar op"),
                        }
                        let exit_idx = block
                            .exits()
                            .iter()
                            .position(|e| *e == BlockExit::Handler(*i))
                            .ok_or("missing inline handler exit")?;
                        return Ok(exit_idx);
                    }
                    if let Instruction::AtomicTransfer(a) = i.instruction() {
                        let va = cpu.read_operand(a.base).0;
                        let va_page = va & !(PAGE - 1);
                        let idx = SoftTlb::index_for(GuestVa::new(va));
                        let is_store = matches!(a.kind, AtomicTransferKind::StoreRelease);
                        let entry = if is_store {
                            memory
                                .write_tlb()
                                .map_or(SoftTlbEntry::INVALID, |v| v.entry(idx))
                        } else {
                            memory
                                .read_tlb()
                                .map_or(SoftTlbEntry::INVALID, |v| v.entry(idx))
                        };
                        if (entry.tag & 1) == 0 && entry.tag == va_page {
                            return Err("host-shared STLR/LDAR must never hit SoftTlbPlane inline");
                        }
                        let exit_idx = block
                            .exits()
                            .iter()
                            .position(|e| *e == BlockExit::Handler(*i))
                            .ok_or("missing atomic transfer handler exit")?;
                        return Ok(exit_idx);
                    }
                    match i.instruction() {
                        Instruction::Hint(carrick_softcpu_aarch64::Hint::Nop)
                        | Instruction::Barrier(_) => {}
                        _ if i.class().terminates() => {}
                        _ => return Err("unexpected non-inline instruction"),
                    }
                }
                match block.terminator() {
                    Terminator::Handler(e) | Terminator::Jump(e) | Terminator::Fallthrough(e) => {
                        Ok(e)
                    }
                    Terminator::Conditional { .. } => Err("unexpected conditional"),
                }
            }
        }

        let image = AddressSpace::from_regions(0x40_0000, Vec::new())
            .expect("empty base image")
            .with_el1_region()
            .expect("build EL1 image");
        let mut stage2 = populate_stage2_for_image(&image, None, None).expect("populate stage 2");

        // Map code, VBAR, and stage-1 table pages.
        stage2
            .map_owned_anonymous(
                CODE,
                PAGE,
                MemPerms {
                    read: true,
                    write: true,
                    exec: true,
                },
                true,
            )
            .expect("map CODE");
        stage2
            .map_owned_anonymous(
                VBAR,
                PAGE,
                MemPerms {
                    read: true,
                    write: true,
                    exec: true,
                },
                true,
            )
            .expect("map VBAR");
        stage2
            .map_owned_anonymous(
                TABLES,
                TABLES_PAGES * PAGE,
                MemPerms {
                    read: true,
                    write: true,
                    exec: false,
                },
                true,
            )
            .expect("map TABLES");
        stage2
            .write_gpa_bytes(VBAR + 0x200, &HVC_ABORT.to_le_bytes())
            .expect("install sync abort vector");

        // Identity-map a 4 KiB VA == PA page into the 4-level stage-1 tables at `TABLES`.
        let mut next_table_page = TABLES + PAGE;
        let mut map_s1 = |s2: &mut SoftStage2, va: u64| {
            let mut tbl = TABLES;
            for shift in [39u32, 30, 21] {
                let idx = (va >> shift) & 511;
                let entry_gpa = tbl + idx * 8;
                let mut cur = [0u8; 8];
                s2.read_gpa_bytes(entry_gpa, &mut cur).expect("read pte");
                let desc = u64::from_le_bytes(cur);
                if (desc & 1) == 0 {
                    let child = next_table_page;
                    next_table_page += PAGE;
                    assert!(child < TABLES + TABLES_PAGES * PAGE, "stage-1 table pool");
                    s2.write_gpa_bytes(entry_gpa, &(child | TABLE_DESC).to_le_bytes())
                        .expect("write table pte");
                    tbl = child;
                } else {
                    tbl = desc & !0xfff;
                }
            }
            let l3_idx = (va >> 12) & 511;
            s2.write_gpa_bytes(tbl + l3_idx * 8, &(va | LEAF_DESC).to_le_bytes())
                .expect("write leaf pte");
        };

        let heap_page_a = EL1_BOOTSTRAP_METADATA_BASE + 0x10_0000;
        let heap_page_b = EL1_BOOTSTRAP_METADATA_BASE + 0x20_0000;
        let residency_dir_off =
            (core::mem::size_of::<ResidencySegment>() as u64).next_multiple_of(8);
        let residency_count_gpa = EL1_FRAME_GRANT_RESIDENCY_BASE + residency_dir_off + 8;
        let residency_entry0_gpa = EL1_FRAME_GRANT_RESIDENCY_BASE + residency_dir_off + 16;

        // Initialize FrameGrantResidencyTable in place at EL1_FRAME_GRANT_RESIDENCY_BASE.
        {
            let ptr = stage2
                .host_ptr(
                    EL1_FRAME_GRANT_RESIDENCY_BASE,
                    core::mem::size_of::<FrameGrantResidencyTable>(),
                )
                .expect("mapped residency table");
            // SAFETY: aligned live EL1 residency table before guest execution.
            unsafe {
                FrameGrantResidencyTable::init_in_place(ptr.cast::<FrameGrantResidencyTable>());
            }
        }

        // Map dynamic heap extent (RetainedMetadataLayout::None) in EL1_DYNAMIC_METADATA_BASE.
        #[derive(Debug)]
        struct PlainDynamicHeap(TestHostPages);
        unsafe impl RetainedMetadataBacking for PlainDynamicHeap {
            fn host_base(&self) -> HostVa {
                self.0.host_base()
            }
            fn mapped_len(&self) -> usize {
                self.0.mapped_len()
            }
            fn host_shared_layout(&self) -> RetainedMetadataLayout {
                RetainedMetadataLayout::None
            }
        }
        let aperture = SoftAperture::new().expect("aperture");
        struct TestReservationPolicy;
        impl ReservationPolicy for TestReservationPolicy {
            fn validates_layout(_: Layout) -> bool {
                true
            }
            fn external_anonymous_aperture(
                _: Layout,
                _: ReservationRange,
                _: u64,
                _: AnonymousHintVenue,
            ) -> bool {
                false
            }
            fn active_value(_: ReservationPolicyPayload) -> u64 {
                0
            }
            fn apply_value(_: &mut ReservationPolicyPayload, _: u64) {}
            fn admits_charges(
                _: ReservationPolicyPayload,
                _: Charges,
                _: Charges,
                _: Charges,
            ) -> Result<(), Refusal> {
                Ok(())
            }
            fn update_limits(_: &mut ReservationPolicyPayload, _: u64, _: u64) {}
            fn update_external_charges(_: &mut ReservationPolicyPayload, _: u64, _: u64) {}
            fn authenticates_maintenance(_: Layout, _: ReservationRequest, _: u64) -> bool {
                false
            }
            fn validates_attributes(_: &ReservationNodeData, _: ReservationNodeFlags) -> bool {
                true
            }
            fn inherits(_: &ReservationNodeData) -> bool {
                true
            }
            fn place<M: ReservationPolicyAccess>(
                _: &mut M,
                _: Placement,
                _: GuestLen,
            ) -> Result<ReservationRange, Refusal> {
                Err(Refusal::Invalid)
            }
            fn mmap<M: ReservationPolicyAccess>(
                _: &mut M,
                _: Placement,
                _: GuestLen,
                _: ReservationProtection,
            ) -> Result<Decision, Refusal> {
                Err(Refusal::Invalid)
            }
            fn mmap_private_file<M: ReservationPolicyAccess>(
                _: &mut M,
                _: Placement,
                _: GuestLen,
                _: ReservationProtection,
                _: HostBackingIdentity,
                _: FileMapSharing,
            ) -> Result<Decision, Refusal> {
                Err(Refusal::Invalid)
            }
            fn mremap<M: ReservationPolicyAccess>(
                _: &mut M,
                _: ReservationRange,
                _: GuestLen,
                _: MoveTarget,
            ) -> Result<Decision, Refusal> {
                Err(Refusal::Invalid)
            }
            fn brk<M: ReservationPolicyAccess>(_: &mut M, _: UserVa) -> Result<Decision, Refusal> {
                Err(Refusal::Invalid)
            }
            fn root_editable(_: &ReservationNodeData) -> bool {
                false
            }
            fn flags(_: &ReservationNodeData) -> ReservationNodeFlags {
                ReservationNodeFlags::ANONYMOUS
            }
            fn protection(_: &ReservationNodeData) -> ReservationProtection {
                ReservationProtection::NONE
            }
            fn protection_ceiling(_: &ReservationNodeData) -> ReservationProtection {
                ReservationProtection::NONE
            }
            fn charged_data(_: &ReservationNodeData) -> u64 {
                0
            }
            fn charged_locked(_: &ReservationNodeData) -> u64 {
                0
            }
            fn charges_within(_: &ReservationNodeData, _: u64, _: u64) -> Charges {
                Charges::default()
            }
            fn mapping(
                _: &ReservationNodeData,
                _: ReservationGeneration,
            ) -> Result<Mapping, Refusal> {
                Err(Refusal::Invalid)
            }
            fn same_mapping(_: &ReservationNodeData, _: &ReservationNodeData) -> bool {
                false
            }
            fn charges_data(_: ReservationNodeFlags, _: ReservationProtection) -> bool {
                false
            }
        }
        let bank_len = carrick_core::mm::reservation::SharedReservations::<
            TestReservationPolicy,
            TestReservationGeometry,
        >::metadata_bank_layout()
        .size();
        struct TestReservationGeometry;
        impl ReservationGeometry for TestReservationGeometry {
            const RESERVATIONS_OFFSET: usize = EL1_RESERVATIONS_OFFSET as usize;
            const ZONE_OFFSET: usize = EL1_ZONE_OFFSET as usize;
            const BOOTSTRAP_BASE: u64 = EL1_BOOTSTRAP_METADATA_BASE;
            const BOOTSTRAP_SIZE: u64 = EL1_BOOTSTRAP_METADATA_SIZE;
            const USER_VA_END: u64 = carrick_guest_arch::AARCH64_USER_VA_END;
            const ROOT_HINT_VENUE: AnonymousHintVenue = AnonymousHintVenue::Host;
            fn authorizes_identity_write(_: u64, _: u64) -> bool {
                false
            }
            fn authorizes_internal_read(_: u64, _: u64) -> bool {
                false
            }
        }
        let dyn_pages_len = bank_len.next_multiple_of(PAGE_BYTES_USIZE);
        let dyn_backing = Arc::new(PlainDynamicHeap(TestHostPages::new(dyn_pages_len)));
        let dyn_host_base = dyn_backing.host_base();
        let dyn_extent = stage2
            .map_retained_metadata(&aperture, dyn_backing)
            .expect("map plain dynamic heap extent");
        let dyn_bank_gpa = dyn_extent.base();

        for va in [
            CODE,
            VBAR,
            heap_page_a,
            heap_page_b,
            residency_count_gpa & !(PAGE - 1),
            dyn_bank_gpa,
        ] {
            map_s1(&mut stage2, va);
        }

        // 1. M27: non-atomic EL1_BOOTSTRAP_METADATA and plain EL1_DYNAMIC_METADATA
        //    heap pages MUST remain inline-eligible (`inline_ram_page` returns `Some`).
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(heap_page_a), false)
                .is_some(),
            "non-atomic EL1_BOOTSTRAP_METADATA heap page must be read inline-eligible"
        );
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(heap_page_a), true)
                .is_some(),
            "non-atomic EL1_BOOTSTRAP_METADATA heap page must be write inline-eligible"
        );
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(dyn_bank_gpa), true)
                .is_some(),
            "plain EL1_DYNAMIC_METADATA heap page must be write inline-eligible before bank publication"
        );

        let make_cpu = |pc: u64, x0: u64, x1: u64, x5: u64, x6: u64, x7: u64| {
            let mut cpu = CpuState::default();
            cpu.pstate.el = ExceptionLevel::El1;
            cpu.pstate.sp = StackSelect::El1;
            cpu.pc = ProgramCounter(pc);
            cpu.el1.vbar = VirtualAddress(VBAR);
            cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
            cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
            cpu.named.ttbr0 = SystemValue(TABLES);
            cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);
            for (reg, val) in [(0, x0), (1, x1), (5, x5), (6, x6), (7, x7)] {
                cpu.write_operand(
                    OperandRegister::Gpr(Gpr::new(reg).unwrap()),
                    RegisterValue(val),
                );
            }
            cpu
        };

        let mut monitor = ExclusiveMonitor::default();
        let mut cache = DispatchCache::new(AARCH64_RESIDENCY);
        let control = RunControl::default();
        let mut tenure = Tenure::new(HandoffRule::DEFAULT);
        let mut exec = InlineScalarExecutor {
            read_hits: 0,
            write_hits: 0,
        };

        // Install all test programs into `CODE` upfront so later runs never
        // mutate the code page or disturb cached `SoftTlbPlane` loans.
        let prog_heap: [u32; 7] = [
            0xf900_0001, // str x1, [x0, #0]
            0xf940_0002, // ldr x2, [x0, #0]
            0xf900_0401, // str x1, [x0, #8]
            0xf940_0403, // ldr x3, [x0, #8]
            0xf900_0801, // str x1, [x0, #16]
            0xf940_0804, // ldr x4, [x0, #16]
            HVC_DONE,    // hvc #2
        ];
        for (i, w) in prog_heap.into_iter().enumerate() {
            stage2
                .write_gpa_bytes(CODE + 4 * i as u64, &w.to_le_bytes())
                .expect("write prog_heap");
        }
        let prog_midrun_publish: [u32; 5] = [
            0xf900_0001, // 0x00: str x1, [x0, #0]  (cold miss populates write SoftTlbPlane for heap_page_a)
            0xf900_0001, // 0x04: str x1, [x0, #0]  (hits warm write SoftTlbPlane on heap_page_a!)
            0xc89f_fcc5, // 0x08: stlr x5, [x6]     (publishes directory.count = 1!)
            0x3900_0007, // 0x0c: strb w7, [x0, #0] (MUST NOT hit stale write SoftTlbPlane -> abort!)
            HVC_DONE,    // 0x10: hvc #2
        ];
        for (i, w) in prog_midrun_publish.into_iter().enumerate() {
            stage2
                .write_gpa_bytes(CODE + 0x100 + 4 * i as u64, &w.to_le_bytes())
                .expect("write prog_midrun_publish");
        }
        let prog_warm_dyn: [u32; 3] = [
            0xf900_0001, // str x1, [x0, #0] (cold miss populates write_tlb)
            0xf900_0001, // str x1, [x0, #0] (hits write_tlb inline!)
            HVC_DONE,    // hvc #2
        ];
        for (i, w) in prog_warm_dyn.into_iter().enumerate() {
            stage2
                .write_gpa_bytes(CODE + 0x200 + 4 * i as u64, &w.to_le_bytes())
                .expect("write prog_warm_dyn");
        }
        let prog_narrow_bank: [u32; 2] = [
            0x3900_0007, // strb w7, [x0, #0]
            HVC_DONE,    // hvc #2
        ];
        for (i, w) in prog_narrow_bank.into_iter().enumerate() {
            stage2
                .write_gpa_bytes(CODE + 0x300 + 4 * i as u64, &w.to_le_bytes())
                .expect("write prog_narrow_bank");
        }

        // Run 1 (M27): 3 stores + 3 loads on EL1_BOOTSTRAP_METADATA heap_page_a.
        // Only the first store and first load cold-miss; the remaining 2 stores
        // and 2 loads MUST hit SoftTlbPlane inline.
        let sentinel: u64 = 0x8000_dead_beef_cafe;
        let mut cpu = make_cpu(CODE, heap_page_a, sentinel, 0, 0, 0);
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut stage2,
            &mut exec,
            BlockLimits::default(),
            32,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert!(
            matches!(
                report.stop,
                Stop::Event {
                    event: Event::ProviderExit(hvc),
                    ..
                } if hvc.immediate.value() == 2
            ),
            "heap inline loop must finish cleanly at hvc #2: {report}"
        );
        assert_eq!(
            (exec.read_hits, exec.write_hits),
            (2, 2),
            "non-atomic EL1_BOOTSTRAP_METADATA heap loads/stores must hit SoftTlbPlane inline"
        );
        assert_eq!(
            report.work.memory_exits, 2,
            "only cold read/write misses should exit on EL1_BOOTSTRAP_METADATA heap"
        );

        // 2. M28a/M28b/M28c: mid-run guest dynamic ResidencySegment publication
        //    into `heap_page_a` (already warm in SoftTlbPlane!) via `STLR` to
        //    `directory.count` must immediately flush SoftTlbPlane so the very
        //    next `STRB` to `heap_page_a` aborts with HostSharedWidthMismatch.
        stage2
            .write_gpa_bytes(heap_page_a, &sentinel.to_le_bytes())
            .expect("seed sentinel before publish");
        // Write entries[0] (`guest_base = heap_page_a`, `extent_base`, `extent_size`, `extent_token`)
        // via exact 8-byte HostSharedAbi atomic writes while count == 0.
        for (idx, word) in [
            heap_page_a,
            EL1_BOOTSTRAP_METADATA_BASE,
            EL1_BOOTSTRAP_METADATA_SIZE,
            0u64,
        ]
        .into_iter()
        .enumerate()
        {
            stage2
                .write(
                    VirtualAddress(residency_entry0_gpa + 8 * idx as u64),
                    &word.to_le_bytes(),
                )
                .expect("write residency entry0 word");
        }
        exec.read_hits = 0;
        exec.write_hits = 0;
        let gen_before_publish = stage2.tlb_generation();
        let mut cpu = make_cpu(
            CODE + 0x100,
            heap_page_a,
            sentinel,
            1,
            residency_count_gpa,
            0xaa,
        );
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut stage2,
            &mut exec,
            BlockLimits::default(),
            32,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        // Confirm the pre-publish `str` actually hit the warm SoftTlbPlane entry
        // (proving the stale loan really existed right before `stlr`), while the
        // post-publish `strb` was refused at the sync abort vector (`hvc #3`).
        assert_eq!(
            exec.write_hits, 1,
            "pre-publish store must hit warm SoftTlbPlane while post-publish strb must miss"
        );
        assert!(
            matches!(
                report.stop,
                Stop::Event {
                    event: Event::MemoryFault(fault),
                    ..
                } if fault.address == VirtualAddress(heap_page_a)
            ),
            "post-publish 1-byte strb to newly published ResidencySegment must stage-2 fault at heap_page_a, got {report}"
        );
        assert_eq!(
            stage2.last_abort().map(|a| a.reason),
            Some(Stage2AbortReason::HostSharedWidthMismatch {
                access_bytes: 1,
                field_gpa: heap_page_a,
                field_width: HostSharedAtomicWidth::U64,
            }),
            "post-publish 1-byte strb must fail with HostSharedWidthMismatch"
        );
        assert!(
            stage2.tlb_generation() > gen_before_publish,
            "publishing dynamic ResidencySegment must advance tlb_generation()"
        );
        // Verify the published AtomicU64 word stayed byte-identical.
        let heap_a_host = stage2.host_ptr(heap_page_a, 8).expect("heap_page_a host");
        // SAFETY: aligned AtomicU64 slot in live EL1 region.
        let observed = unsafe { (&*heap_a_host.cast::<AtomicU64>()).load(Ordering::Acquire) };
        assert_eq!(
            observed, sentinel,
            "refused post-publish strb must leave ResidencySegment AtomicU64 byte-identical"
        );
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(heap_page_a), false)
                .is_none(),
            "published ResidencySegment frame must no longer be read inline-eligible"
        );
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(heap_page_a), true)
                .is_none(),
            "published ResidencySegment frame must no longer be write inline-eligible"
        );
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(heap_page_b), true)
                .is_some(),
            "unrelated EL1_BOOTSTRAP_METADATA heap page must stay inline-eligible"
        );

        // 3. Between-runs publication of a ReservationNode bank inside
        //    EL1_DYNAMIC_METADATA (`RetainedMetadataLayout::None`): warm
        //    SoftTlbPlane on `dyn_bank_gpa`, publish the bank into
        //    `SharedReservations`, then prove run 2 flushes SoftTlbPlane and
        //    refuses a 1-byte `strb` to `ReservationNode::next_free` (AtomicU64 @+0).
        exec.read_hits = 0;
        exec.write_hits = 0;
        let mut cpu = make_cpu(CODE + 0x200, dyn_bank_gpa, sentinel, 0, 0, 0);
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut stage2,
            &mut exec,
            BlockLimits::default(),
            32,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert!(matches!(
            report.stop,
            Stop::Event {
                event: Event::ProviderExit(hvc),
                ..
            } if hvc.immediate.value() == 2
        ));
        assert_eq!(exec.write_hits, 1, "dyn_bank_gpa must warm write_tlb");

        // Publish `dyn_bank_gpa` as ReservationNode bank 0 between runs via
        // production `SharedReservations::install_host_bank`.
        let gen_before_bank = stage2.tlb_generation();
        {
            struct TestBankPin(MetadataExtent, NonNull<u8>);
            unsafe impl Send for TestBankPin {}
            unsafe impl Sync for TestBankPin {}
            unsafe impl PinnedMetadataExtent for TestBankPin {
                fn extent(&self) -> MetadataExtent {
                    self.0
                }
                fn host_base(&self) -> NonNull<u8> {
                    self.1
                }
            }
            struct TestBankGrant(MetadataExtent, NonNull<u8>);
            impl HostBankGrant for TestBankGrant {
                type Pin = TestBankPin;
                fn pin(&self) -> Result<Self::Pin, carrick_core::mm::reservation::Refusal> {
                    Ok(TestBankPin(self.0, self.1))
                }
            }
            let res_ptr = stage2
                .host_ptr(
                    LINUX_EL1_KERNEL_BASE + EL1_RESERVATIONS_OFFSET,
                    core::mem::size_of::<
                        SharedReservations<TestReservationPolicy, TestReservationGeometry>,
                    >(),
                )
                .expect("mapped SharedReservations");
            // SAFETY: aligned live EL1 SharedReservations region.
            let table = unsafe {
                &*res_ptr
                    .cast::<SharedReservations<TestReservationPolicy, TestReservationGeometry>>()
            };
            let observed_cap = table.node_capacity();
            let decision = table.install_host_bank(
                observed_cap,
                || {
                    Ok(Some(TestBankGrant(
                        dyn_extent,
                        NonNull::new(dyn_host_base.raw() as *mut u8).unwrap(),
                    )))
                },
                &NO_METADATA_WAITERS,
            );
            assert_eq!(decision.answer, Ok(HostBankInstall::Published));
        }
        assert!(
            stage2.tlb_generation() > gen_before_bank,
            "publishing dynamic ReservationNode bank must advance tlb_generation()"
        );
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(dyn_bank_gpa), true)
                .is_none(),
            "published ReservationNode bank in EL1_DYNAMIC_METADATA must refuse inline loan"
        );
        let bank_sentinel =
            unsafe { (&*(dyn_host_base.raw() as *const AtomicU64)).load(Ordering::Acquire) };
        exec.write_hits = 0;
        let mut cpu = make_cpu(CODE + 0x300, dyn_bank_gpa, 0, 0, 0, 0xbb);
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut stage2,
            &mut exec,
            BlockLimits::default(),
            32,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert_eq!(
            exec.write_hits, 0,
            "stale SoftTlbPlane write loan on dyn_bank_gpa must be flushed before run 2"
        );
        assert!(
            matches!(
                report.stop,
                Stop::Event {
                    event: Event::MemoryFault(fault),
                    ..
                } if fault.address == VirtualAddress(dyn_bank_gpa)
            ),
            "1-byte strb to published ReservationNode bank in EL1_DYNAMIC_METADATA must stage-2 fault at dyn_bank_gpa: {report}"
        );
        assert_eq!(
            stage2.last_abort().map(|a| a.reason),
            Some(Stage2AbortReason::HostSharedWidthMismatch {
                access_bytes: 1,
                field_gpa: dyn_bank_gpa,
                field_width: HostSharedAtomicWidth::U64,
            })
        );
        let bank_after =
            unsafe { (&*(dyn_host_base.raw() as *const AtomicU64)).load(Ordering::Acquire) };
        assert_eq!(
            bank_after, bank_sentinel,
            "refused 1-byte strb must leave ReservationNode::next_free byte-identical"
        );

        // 4. Unmapping the EL1 region with 2 live dynamic publications must keep
        //    tlb_generation() strictly monotonic (never regress when dynamic count drops to 0).
        let gen_before_unmap = stage2.tlb_generation();
        stage2
            .unmap_stage2(LINUX_EL1_KERNEL_BASE, LINUX_EL1_KERNEL_SIZE)
            .expect("unmap EL1 region");
        assert!(
            stage2.tlb_generation() > gen_before_unmap,
            "unmap_stage2 dropping live dynamic publications must keep tlb_generation strictly monotonic ({} <= {})",
            stage2.tlb_generation(),
            gen_before_unmap
        );
    }

    #[test]
    fn soft_stage2_repeated_code_generation_and_inline_loan_avoid_extent_walks() {
        let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
        let rwx = MemPerms {
            read: true,
            write: true,
            exec: true,
        };
        let rw = rw_perms();
        let code_base = SOFT_ALIAS_GPA_BASE;
        let data_base = SOFT_ALIAS_GPA_BASE + 0x10_0000;
        let mut bases = Vec::with_capacity(64);
        for i in 0..64u64 {
            let base = data_base + i * 0x2000;
            stage2
                .map_owned_anonymous(base, GUEST_PAGE_BYTES, rw, true)
                .expect("map data window");
            bases.push(base);
        }
        stage2
            .map_owned_anonymous(code_base, GUEST_PAGE_BYTES, rwx, true)
            .expect("map code window");
        let code_frame = FrameGpa::new(code_base);
        let data_frame = FrameGpa::new(bases[17]);
        stage2
            .protect_stage2(data_frame.raw(), GUEST_PAGE_BYTES, rw)
            .expect("touch perms");
        let code_gen = stage2.mark_code_page(code_frame).expect("mark code page");

        // Warm up both frames once.
        assert_eq!(stage2.code_generation(code_frame), Some(code_gen));
        assert!(stage2.inline_ram_page(data_frame, true).is_some());
        stage2.extents.reset_extents_visited();

        for _ in 0..256 {
            assert_eq!(stage2.code_generation(code_frame), Some(code_gen));
            assert!(stage2.inline_ram_page(data_frame, true).is_some());
            assert!(stage2.inline_ram_page(code_frame, false).is_some());
            assert!(stage2.inline_ram_page(code_frame, true).is_none());
        }
        let visited = stage2.extents.extents_visited();
        assert_eq!(
            visited, 0,
            "warm SoftStage2 code_generation and inline_ram_page must not walk ExtentTable (visited {visited})"
        );
    }

    #[test]
    fn soft_stage2_lookup_cache_avoids_backing_probes_on_warm_alternating_accesses() {
        let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
        let rwx = MemPerms {
            read: true,
            write: true,
            exec: true,
        };
        let rw = rw_perms();
        let ro = MemPerms {
            read: true,
            write: false,
            exec: false,
        };
        let code_base = SOFT_ALIAS_GPA_BASE;
        let data_a = SOFT_ALIAS_GPA_BASE + 0x10_0000;
        let data_b = SOFT_ALIAS_GPA_BASE + 0x20_0000;
        stage2
            .map_owned_anonymous(code_base, GUEST_PAGE_BYTES, rwx, true)
            .expect("map code");
        stage2
            .map_owned_anonymous(data_a, 2 * GUEST_PAGE_BYTES, rw, true)
            .expect("map data_a");
        stage2
            .map_owned_anonymous(data_b, GUEST_PAGE_BYTES, rw, true)
            .expect("map data_b");
        // Populate `page_perms` so `perms_for_frame` exercises its cache path.
        stage2
            .protect_stage2(data_a + GUEST_PAGE_BYTES, GUEST_PAGE_BYTES, ro)
            .expect("protect second page of data_a RO");
        let code_frame = FrameGpa::new(code_base);
        let data_a0 = FrameGpa::new(data_a);
        let data_b0 = FrameGpa::new(data_b);
        let code_gen = stage2.mark_code_page(code_frame).expect("mark code page");

        // Warm up every distinct frame once.
        let mut buf = [0u8; 8];
        stage2
            .write(
                VirtualAddress(data_a),
                &0x1122_3344_5566_7788u64.to_le_bytes(),
            )
            .expect("warm write a");
        stage2
            .read(VirtualAddress(data_a), &mut buf)
            .expect("warm read a");
        stage2
            .read(VirtualAddress(data_a + GUEST_PAGE_BYTES), &mut buf)
            .expect("warm read ro");
        stage2
            .write(
                VirtualAddress(data_b),
                &0xaabb_ccdd_eeff_0011u64.to_le_bytes(),
            )
            .expect("warm write b");
        stage2
            .read(VirtualAddress(data_b), &mut buf)
            .expect("warm read b");
        assert_eq!(stage2.code_generation(code_frame), Some(code_gen));
        assert!(stage2.inline_ram_page(data_a0, true).is_some());
        assert!(stage2.inline_ram_page(data_b0, true).is_some());
        assert!(stage2.inline_ram_page(code_frame, false).is_some());
        assert!(stage2.inline_ram_page(code_frame, true).is_none());

        stage2.lookup_cache.reset_probes();
        stage2.extents.reset_extents_visited();

        for i in 0..256u64 {
            assert_eq!(stage2.code_generation(code_frame), Some(code_gen));
            stage2
                .write(VirtualAddress(data_a), &i.to_le_bytes())
                .expect("write a");
            stage2
                .read(VirtualAddress(data_a), &mut buf)
                .expect("read a");
            assert_eq!(u64::from_le_bytes(buf), i);
            stage2
                .read(VirtualAddress(data_a + GUEST_PAGE_BYTES), &mut buf)
                .expect("read ro");
            stage2
                .write(VirtualAddress(data_b), &(!i).to_le_bytes())
                .expect("write b");
            stage2
                .read(VirtualAddress(data_b), &mut buf)
                .expect("read b");
            assert_eq!(u64::from_le_bytes(buf), !i);
            assert!(stage2.inline_ram_page(data_a0, true).is_some());
            assert!(stage2.inline_ram_page(data_b0, true).is_some());
            assert!(stage2.inline_ram_page(code_frame, false).is_some());
            assert!(stage2.inline_ram_page(code_frame, true).is_none());
        }
        assert_eq!(
            stage2.lookup_cache.window_probes(),
            0,
            "warm alternating accesses must not walk CarrierCore"
        );
        assert_eq!(
            stage2.lookup_cache.perms_probes(),
            0,
            "warm alternating accesses must not probe page_perms"
        );
        assert_eq!(
            stage2.extents.extents_visited(),
            0,
            "warm alternating accesses must not walk ExtentTable"
        );
    }

    #[test]
    fn soft_stage2_lookup_cache_invalidates_every_mutation_edge() {
        let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
        let rw = rw_perms();
        let ro = MemPerms {
            read: true,
            write: false,
            exec: false,
        };
        let rwx = MemPerms {
            read: true,
            write: true,
            exec: true,
        };
        let base = SOFT_ALIAS_GPA_BASE;
        let base_slot = Stage2LookupCache::slot_index(base);
        let colliding = (2u64..)
            .map(|i| base + (i << 12))
            .find(|&gpa| Stage2LookupCache::slot_index(gpa) == base_slot)
            .expect("find direct-mapped colliding frame");
        assert_eq!(Stage2LookupCache::slot_index(colliding), base_slot);
        let two_pages = 2 * GUEST_PAGE_BYTES;
        stage2
            .map_owned_anonymous(base, two_pages, rw, true)
            .expect("map base");
        stage2
            .map_owned_anonymous(colliding, GUEST_PAGE_BYTES, rwx, true)
            .expect("map colliding");

        let frame = FrameGpa::new(base);
        let colliding_frame = FrameGpa::new(colliding);
        let mut buf = [0u8; 8];

        // 1. Cached Data frame -> mark_code_page must invalidate stale Data/None.
        stage2
            .protect_stage2(base, GUEST_PAGE_BYTES, rwx)
            .expect("promote base RWX");
        assert_eq!(stage2.code_generation(frame), None);
        assert!(stage2.inline_ram_page(frame, true).is_some());
        let g1 = stage2.mark_code_page(frame).expect("mark code");
        assert_eq!(stage2.code_generation(frame), Some(g1));
        assert!(stage2.inline_ram_page(frame, true).is_none());

        // 2. Write and invalidate_code_frame bump code_epoch -> new generation.
        stage2
            .write(VirtualAddress(base), &0xd503_201f_u32.to_le_bytes())
            .expect("write code page");
        let g2 = stage2.code_generation(frame).expect("post-write code gen");
        assert!(g2.0 > g1.0, "write must bump cached code generation");
        assert!(
            stage2
                .invalidate_code_frame(frame)
                .expect("invalidate code")
        );
        let g3 = stage2
            .code_generation(frame)
            .expect("post-invalidate code gen");
        assert!(
            g3.0 > g2.0,
            "invalidate_code_frame must bump cached code gen"
        );

        // 3. Direct-mapped slot collision must never alias window/perms/code_gen.
        let cg = stage2
            .mark_code_page(colliding_frame)
            .expect("mark colliding code");
        assert_eq!(stage2.code_generation(frame), Some(g3));
        assert_eq!(stage2.code_generation(colliding_frame), Some(cg));
        stage2
            .write(
                VirtualAddress(base),
                &0x1111_2222_3333_4444u64.to_le_bytes(),
            )
            .expect("write base");
        stage2
            .write(
                VirtualAddress(colliding),
                &0x5555_6666_7777_8888u64.to_le_bytes(),
            )
            .expect("write colliding");
        stage2
            .read(VirtualAddress(base), &mut buf)
            .expect("read base");
        assert_eq!(u64::from_le_bytes(buf), 0x1111_2222_3333_4444);
        stage2
            .read(VirtualAddress(colliding), &mut buf)
            .expect("read colliding");
        assert_eq!(u64::from_le_bytes(buf), 0x5555_6666_7777_8888);

        // 4. protect_stage2 RW -> RO on a warmed non-code data page must deny write;
        //    RWX -> RO on a warmed code page must drop code_generation.
        let data_page = base + GUEST_PAGE_BYTES;
        stage2
            .write(VirtualAddress(data_page), &0x7777u64.to_le_bytes())
            .expect("warm data_page write");
        stage2
            .read(VirtualAddress(data_page), &mut buf)
            .expect("warm data_page read");
        stage2
            .protect_stage2(data_page, GUEST_PAGE_BYTES, ro)
            .expect("protect data_page RO");
        assert!(
            stage2
                .write(VirtualAddress(data_page), &1u64.to_le_bytes())
                .is_err(),
            "stale RW perms must not allow write after protect_stage2 RO"
        );
        assert!(
            stage2
                .inline_ram_page(FrameGpa::new(data_page), true)
                .is_none(),
            "stale RW perms must not allow writable inline loan after protect_stage2 RO"
        );
        let g4 = stage2
            .code_generation(frame)
            .expect("code gen still active after colliding write");
        assert!(g4.0 > g3.0);
        stage2
            .protect_stage2(base, GUEST_PAGE_BYTES, ro)
            .expect("protect RO");
        assert_eq!(stage2.code_generation(frame), None);
        assert!(stage2.inline_ram_page(frame, true).is_none());
        assert!(
            stage2
                .write(VirtualAddress(base), &1u64.to_le_bytes())
                .is_err()
        );
        assert!(stage2.read(VirtualAddress(base), &mut buf).is_ok());

        // 5. Boundary semantics: adjacent windows at `gpa == window.end`
        //    must return the window starting at `gpa`, never the preceding one;
        //    trailing `len==0` at the last window's end succeeds; spanning past end fails.
        let adj = base + two_pages;
        stage2
            .map_owned_anonymous(adj, GUEST_PAGE_BYTES, rw, true)
            .expect("map adjacent window");
        assert!(stage2.read(VirtualAddress(base), &mut buf).is_ok());
        assert_eq!(
            stage2.window_for_range(adj, 0).map(|w| w.start),
            Some(adj),
            "len==0 at boundary must resolve the adjacent window starting at adj"
        );
        stage2
            .unmap_stage2(adj, GUEST_PAGE_BYTES)
            .expect("unmap adjacent window after reading preceding window");
        assert!(stage2.read(VirtualAddress(base), &mut buf).is_ok());
        assert!(stage2.window_for_range(base + two_pages, 0).is_some());
        assert!(stage2.window_for_range(base + two_pages - 4, 8).is_none());

        // 6. Partial unmap_stage2_range invalidates cut page, keeps survivor.
        stage2
            .protect_stage2(base + GUEST_PAGE_BYTES, GUEST_PAGE_BYTES, rw)
            .expect("restore page 1 RW");
        stage2
            .write(
                VirtualAddress(base + GUEST_PAGE_BYTES),
                &0x9999u64.to_le_bytes(),
            )
            .expect("seed page 1");
        stage2
            .unmap_stage2_range(base, GUEST_PAGE_BYTES)
            .expect("unmap page 0");
        assert!(stage2.window_for_range(base, 8).is_none());
        assert!(stage2.read(VirtualAddress(base), &mut buf).is_err());
        stage2
            .read(VirtualAddress(base + GUEST_PAGE_BYTES), &mut buf)
            .expect("read survivor");
        assert_eq!(u64::from_le_bytes(buf), 0x9999);

        // 7. Remap at same GPA with different permissions becomes visible immediately.
        stage2
            .map_owned_anonymous(base, GUEST_PAGE_BYTES, rw, true)
            .expect("remap base RW");
        stage2
            .write(VirtualAddress(base), &0x4242u64.to_le_bytes())
            .expect("write remapped base");
        stage2
            .read(VirtualAddress(base), &mut buf)
            .expect("read remapped base");
        assert_eq!(u64::from_le_bytes(buf), 0x4242);

        // 8. Deferred retire_window (pinned extent) stops answering immediately.
        let extent = GpaExtent::new(base, GUEST_PAGE_BYTES).expect("extent");
        let pin = stage2.core.pin(base, GUEST_PAGE_BYTES).expect("pin base");
        assert!(matches!(
            stage2.retire_window(extent).expect("deferred retire"),
            WindowRetirement::Deferred
        ));
        assert!(stage2.window_for_range(base, 8).is_none());
        assert!(stage2.read(VirtualAddress(base), &mut buf).is_err());
        assert!(stage2.inline_ram_page(frame, false).is_none());
        let released = stage2
            .core
            .unpin(pin)
            .expect("unpin")
            .expect("deferred extent released");
        let mapping = stage2
            .core
            .installed_at_or_below(released.extent.ipa())
            .filter(|v| v.extent == released.extent)
            .expect("installed mapping")
            .id;
        drop(
            stage2
                .unmap_mapping(mapping, released.extent)
                .expect("unmap"),
        );

        // 9. unmap_stage2 invalidates cached colliding window and code_generation.
        stage2
            .unmap_stage2(colliding, GUEST_PAGE_BYTES)
            .expect("unmap colliding");
        assert!(stage2.window_for_range(colliding, 8).is_none());
        assert_eq!(stage2.code_generation(colliding_frame), None);

        // 10. Epoch saturation (0) stays sticky and fails closed without aliasing.
        let survivor = base + GUEST_PAGE_BYTES;
        stage2
            .protect_stage2(survivor, GUEST_PAGE_BYTES, ro)
            .expect("populate page_perms for survivor");
        stage2.lookup_cache.window_epoch = 1;
        stage2.lookup_cache.perms_epoch = 1;
        stage2
            .read(VirtualAddress(survivor), &mut buf)
            .expect("seed epoch 1 entry");
        assert!(stage2.lookup_cache.lookup_window(survivor, 8).is_some());
        assert_eq!(stage2.lookup_cache.lookup_perms(survivor), Some(ro));
        stage2.lookup_cache.window_epoch = u64::MAX;
        stage2.lookup_cache.invalidate_windows();
        assert_eq!(stage2.lookup_cache.window_epoch, 0);
        stage2.lookup_cache.invalidate_windows();
        assert_eq!(
            stage2.lookup_cache.window_epoch, 0,
            "saturated window_epoch must stay stuck at 0, never wrap to 1"
        );
        stage2.lookup_cache.perms_epoch = u64::MAX;
        stage2.lookup_cache.invalidate_perms();
        assert_eq!(stage2.lookup_cache.perms_epoch, 0);
        stage2.lookup_cache.invalidate_perms();
        assert_eq!(
            stage2.lookup_cache.perms_epoch, 0,
            "saturated perms_epoch must stay stuck at 0, never wrap to 1"
        );
        assert!(
            stage2.lookup_cache.lookup_window(survivor, 8).is_none(),
            "saturated window_epoch must not alias an epoch 1 slot entry"
        );
        assert!(
            stage2.lookup_cache.lookup_perms(survivor).is_none(),
            "saturated perms_epoch must not alias an epoch 1 slot entry"
        );
        stage2.lookup_cache.reset_probes();
        stage2
            .read(VirtualAddress(survivor), &mut buf)
            .expect("saturated read falls back");
        assert!(stage2.lookup_cache.window_probes() > 0);
    }

    #[test]
    fn soft_stage2_lookup_cache_code_epoch_saturation_fails_closed() {
        let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
        stage2.extents =
            ExtentTable::new_near_code_epoch_saturation().expect("near-saturation ExtentTable");
        let rwx = MemPerms {
            read: true,
            write: true,
            exec: true,
        };
        let base = SOFT_ALIAS_GPA_BASE;
        stage2
            .map_owned_anonymous(base, GUEST_PAGE_BYTES, rwx, true)
            .expect("map");
        let frame = FrameGpa::new(base);
        let g1 = stage2.mark_code_page(frame).expect("mark");
        assert_eq!(stage2.code_generation(frame), Some(g1));
        stage2
            .write(VirtualAddress(base), &0xd503_201f_u32.to_le_bytes())
            .expect("write 1 reaches u64::MAX");
        let g2 = stage2
            .code_generation(frame)
            .expect("code gen still active at u64::MAX");
        assert!(g2.0 > g1.0);
        // Write 2 saturates code_epoch to 0: cache must never serve stale g2.
        stage2
            .write(VirtualAddress(base), &0xd503_201f_u32.to_le_bytes())
            .expect("write 2 saturates code_epoch");
        assert_eq!(stage2.extents.code_epoch(), 0);
        stage2.extents.reset_extents_visited();
        let g3 = stage2
            .code_generation(frame)
            .expect("saturated code_epoch falls back to ExtentTable");
        assert!(g3.0 > g2.0);
        assert!(
            stage2.extents.extents_visited() > 0,
            "saturated code_epoch must bypass frame cache and walk ExtentTable"
        );
    }

    #[test]
    fn soft_stage2_lookup_cache_install_and_direct_unmap_invalidate_windows() {
        let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
        let rw = rw_perms();
        let first = SOFT_ALIAS_GPA_BASE;
        let second = SOFT_ALIAS_GPA_BASE + 2 * GUEST_PAGE_BYTES;
        stage2
            .map_owned_anonymous(first, GUEST_PAGE_BYTES, rw, true)
            .expect("map first");
        let mut buf = [0u8; 8];
        stage2
            .read(VirtualAddress(first), &mut buf)
            .expect("warm first in last_window");
        assert!(stage2.lookup_cache.last_window.get().is_some());
        let epoch_before_install = stage2.lookup_cache.window_epoch;

        // install_window bumps window_epoch and clears last_window defensively.
        stage2
            .map_owned_anonymous(second, GUEST_PAGE_BYTES, rw, true)
            .expect("map second");
        assert_eq!(
            stage2.lookup_cache.window_epoch,
            epoch_before_install + 1,
            "install_window must advance window_epoch"
        );
        assert!(
            stage2.lookup_cache.last_window.get().is_none(),
            "install_window must clear last_window"
        );

        // Direct unmap_mapping (without retire_code_record) must invalidate a warmed window.
        let extent = GpaExtent::new(second, GUEST_PAGE_BYTES).expect("extent");
        let mapping = stage2
            .core
            .installed_at_or_below(second)
            .filter(|v| v.extent == extent)
            .expect("installed mapping")
            .id;
        let live_id = stage2
            .core
            .live_extent_at(second)
            .filter(|live| live.extent == extent)
            .expect("live extent")
            .id;
        assert!(
            stage2.window_for_range(second, 8).is_some(),
            "warm second in lookup_cache before retiring its extent"
        );
        assert!(matches!(
            stage2.core.retire_extent(live_id).expect("retire extent"),
            Retire::Released(_)
        ));
        drop(
            stage2
                .unmap_mapping(mapping, extent)
                .expect("direct unmap_mapping"),
        );
        assert!(
            stage2.window_for_range(second, 8).is_none(),
            "unmap_mapping must invalidate cached window immediately"
        );
        assert!(
            stage2.read(VirtualAddress(second), &mut buf).is_err(),
            "read after unmap_mapping must not hit stale cached window"
        );
    }

    #[test]
    fn live_cpu_observer_records_el1_pc_and_exception_registers() {
        use carrick_softcpu_aarch64::exception::Syndrome;
        use carrick_softcpu_aarch64::state::{ExceptionLevel, InterruptMasks, Pstate, StackSelect};

        let seat = SoftRunSeat::new(slot_mpidr(0));
        let observer = SoftLiveCpuObserver(Arc::clone(&seat.live_cpu));
        assert_eq!(observer.snapshot(), None);

        let mut cpu = CpuState::default();
        cpu.pc = ProgramCounter(0x2d_0414_a490);
        cpu.pstate = Pstate {
            el: ExceptionLevel::El1,
            sp: StackSelect::El1,
            nzcv: 0x6,
            daif: InterruptMasks(0x2),
            pan: true,
            uao: false,
            il: false,
        };
        cpu.el1.elr = ProgramCounter(0x40_01e8);
        cpu.el1.esr = Syndrome(0x5600_0000);
        cpu.el1.far = VirtualAddress(0x60_0000_0040);
        cpu.sp_el0 = StackPointer(0xff_fffe_fdd0);
        cpu.sp_el1 = StackPointer(0x2d_0420_1000);
        cpu.write_operand(OperandRegister::Gpr(Gpr::new(0).unwrap()), RegisterValue(8));
        cpu.write_operand(
            OperandRegister::Gpr(Gpr::new(1).unwrap()),
            RegisterValue(0x60_0000_0040),
        );
        cpu.write_operand(
            OperandRegister::Gpr(Gpr::new(8).unwrap()),
            RegisterValue(63),
        );
        cpu.write_operand(
            OperandRegister::Gpr(Gpr::new(30).unwrap()),
            RegisterValue(0x2d_0414_a410),
        );

        seat.live_cpu.record(&cpu);
        let snap = observer.snapshot().expect("snapshot after record");
        assert_eq!(snap.seq, 2);
        assert_eq!(snap.pc, 0x2d_0414_a490);
        assert_eq!(snap.el, 1);
        assert_eq!(snap.pstate, cpu.pstate.save().0);
        assert_eq!(snap.elr_el1, 0x40_01e8);
        assert_eq!(snap.esr_el1, 0x5600_0000);
        assert_eq!(snap.far_el1, 0x60_0000_0040);
        assert_eq!(snap.lr, 0x2d_0414_a410);
        assert_eq!(snap.sp_el0, 0xff_fffe_fdd0);
        assert_eq!(snap.sp_el1, 0x2d_0420_1000);
        assert_eq!(snap.x0, 8);
        assert_eq!(snap.x1, 0x60_0000_0040);
        assert_eq!(snap.x8, 63);
        let formatted = snap.to_string();
        assert!(formatted.contains("pc=0x2d0414a490"), "{formatted}");
        assert!(formatted.contains("el=1"), "{formatted}");
        assert!(formatted.contains("elr_el1=0x4001e8"), "{formatted}");
        assert!(formatted.contains("esr_el1=0x56000000"), "{formatted}");
        assert!(formatted.contains("far_el1=0x6000000040"), "{formatted}");
        assert!(formatted.contains("lr=0x2d0414a410"), "{formatted}");

        cpu.pc = ProgramCounter(0x2d_0414_a500);
        cpu.pstate.el = ExceptionLevel::El0;
        seat.live_cpu.record(&cpu);
        let next = observer.snapshot().expect("snapshot after second record");
        assert_eq!(next.seq, 4);
        assert_eq!(next.pc, 0x2d_0414_a500);
        assert_eq!(next.el, 0);
    }

    #[test]
    fn soft_stage2_shared_file_window_preserves_object_identity_and_offset_across_splits() {
        use std::os::fd::AsRawFd;
        let file_a = tempfile::NamedTempFile::new().expect("temp file a");
        let file_b = tempfile::NamedTempFile::new().expect("temp file b");
        file_a.as_file().set_len(3 * GUEST_PAGE_BYTES).unwrap();
        file_b.as_file().set_len(GUEST_PAGE_BYTES).unwrap();

        let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
        let rw = rw_perms();
        let gpa_a1 = SOFT_ALIAS_GPA_BASE;
        let gpa_a2 = SOFT_ALIAS_GPA_BASE + 8 * GUEST_PAGE_BYTES;
        let gpa_b = SOFT_ALIAS_GPA_BASE + 16 * GUEST_PAGE_BYTES;

        stage2
            .map_file_alias(
                gpa_a1,
                3 * GUEST_PAGE_BYTES,
                FileAliasSpec {
                    raw_fd: file_a.as_file().as_raw_fd(),
                    offset: 0,
                    host_prot: libc::PROT_READ | libc::PROT_WRITE,
                    sharing: HostAliasSharing::Shared,
                    perms: rw,
                },
            )
            .expect("map file a first view");
        stage2
            .map_file_alias(
                gpa_a2,
                GUEST_PAGE_BYTES,
                FileAliasSpec {
                    raw_fd: file_a.as_file().as_raw_fd(),
                    offset: (2 * GUEST_PAGE_BYTES) as libc::off_t,
                    host_prot: libc::PROT_READ | libc::PROT_WRITE,
                    sharing: HostAliasSharing::Shared,
                    perms: rw,
                },
            )
            .expect("map file a second view at page 2");
        stage2
            .map_file_alias(
                gpa_b,
                GUEST_PAGE_BYTES,
                FileAliasSpec {
                    raw_fd: file_b.as_file().as_raw_fd(),
                    offset: 0,
                    host_prot: libc::PROT_READ | libc::PROT_WRITE,
                    sharing: HostAliasSharing::Shared,
                    perms: rw,
                },
            )
            .expect("map file b");

        let loc_a1_p2 = stage2
            .shared_futex_location(gpa_a1 + 2 * GUEST_PAGE_BYTES + 0x40, 4)
            .expect("loc a1 page 2");
        let loc_a2_p2 = stage2
            .shared_futex_location(gpa_a2 + 0x40, 4)
            .expect("loc a2 page 2");
        let loc_b = stage2
            .shared_futex_location(gpa_b + 0x40, 4)
            .expect("loc b");
        assert!(matches!(loc_a1_p2, SharedFutexLocation::File { .. }));
        assert_eq!(loc_a1_p2.key(), loc_a2_p2.key());
        assert_ne!(loc_a1_p2.key(), loc_b.key());

        // Cut the middle page out of gpa_a1; the right survivor (page 2) must
        // advance its file offset to 2 * GUEST_PAGE_BYTES and still match gpa_a2.
        stage2
            .unmap_stage2_range(gpa_a1 + GUEST_PAGE_BYTES, GUEST_PAGE_BYTES)
            .expect("unmap middle page");
        let loc_right = stage2
            .shared_futex_location(gpa_a1 + 2 * GUEST_PAGE_BYTES + 0x40, 4)
            .expect("loc right survivor");
        assert_eq!(loc_right.key(), loc_a2_p2.key());
        let loc_left = stage2
            .shared_futex_location(gpa_a1 + 0x40, 4)
            .expect("loc left survivor");
        assert_ne!(loc_left.key(), loc_a2_p2.key());
    }
}
