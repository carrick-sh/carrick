//! Guest virtual-address layout, ELF loading, the boot page tables and
//! trampolines, and the linear-memory accessor — everything needed to build the
//! [`AddressSpace`] the trap engine maps onto a vCPU.
//!
//! # Theory of operation
//!
//! On real Linux the kernel owns the process address space: it picks where the
//! image, stack, heap and mmap arenas land, sets up page tables, and provides
//! the entry path into userspace and the vDSO. carrick has no guest kernel, so
//! this module *is* that layout authority. It produces a fixed, deterministic
//! map of the guest's virtual address space and the EL1 machinery needed to
//! enter it.
//!
//! ## The 1 TiB / 40-bit IPA ceiling
//!
//! M-series HVF caps the guest Intermediate Physical Address at 40 bits — 1 TiB.
//! Every region must fit under that, and (with one exception) is **identity
//! mapped**: the guest VA equals the IPA that `hv_vm_map` uses, so [`ipa_for_va`]
//! is the identity for everything but the Rosetta window. The layout constants
//! at the top of this file are the canonical map; each one carries the empirical
//! reason it sits where it does (e.g. the mmap arena is 32 GiB because a
//! multithreaded Go program overran 2 GiB; the stack is 8 MiB because CPython
//! sizes its C-recursion guard from `RLIMIT_STACK`). Treat them as load-bearing
//! and re-derive the const-asserted invariants if you move anything.
//!
//! ## EL1 vs EL0: the "kernel hole"
//!
//! The HVF vCPU boots at EL1h; guest user code must run at EL0t. carrick owns a
//! small set of EL1-only pages — an `eret` entry trampoline, the exception
//! vector table (whose lower-EL synchronous slot forwards `svc #0` to HVF via
//! `hvc`), the stage-1 page tables, and a TLBI-maintenance trampoline — that
//! live together in a 2 MiB "kernel hole" at [`LINUX_KERNEL_REGION_BASE`]
//! (180 GiB), well above any guest image and below every user arena. The page
//! tables mark that block kernel-only (`AP=00`, `UXN=1`); everything else is
//! user-accessible (`AP=01`, `PXN=1`). [`is_carrick_el1_vector_va`] is the
//! load-bearing predicate that keeps a cross-thread kick from mistaking a
//! captured EL1 vector PC for a resumable guest-EL0 PC.
//!
//! ## The stage-1 MMU: why it exists at all
//!
//! [`stage1_identity_page_tables`] is the marquee function. Without an enabled
//! stage-1 MMU, ARMv8 treats all guest memory as Device-nGnRnE, where
//! `ldaxr`/`stlxr` (the exclusive-access ops underpinning every libc mutex and
//! futex fast path) are prohibited — the original "stage-2 wall". carrick
//! installs this identity map, marks memory Normal Inner-Shareable WB-cacheable,
//! and flips `SCTLR_EL1.M=1`; the per-page AP/PXN/UXN bits are shaped to dodge
//! Apple Silicon's FEAT_PAN3 fault (full detail in that function's doc).
//! Because the host edits the table bytes out-of-band (here at boot, and via
//! [`carrick_mmu_core::aarch64`] at runtime) while the guest's stage-1 TLB is stale, the
//! EL1 maintenance trampoline ([`el1_maintenance_bytes`]) must run a
//! `tlbi vmalle1is` before the guest can observe an edit.
//!
//! ## Regions are an initialised prefix, not a full buffer
//!
//! A [`MemoryRegion`] stores only its bytes-with-content prefix; every byte past
//! it reads as zero (the `zeroed_region` heap/arena/aperture regions carry an
//! *empty* prefix and rely on HVF demand-zeroing untouched pages). This keeps a
//! guest process from pinning gigabytes of zero RSS, and is the zero-fill
//! guarantee the dispatcher's anonymous-mmap bump arena builds on. The
//! [`GuestMemory`] impl at the bottom of this file enforces it: a read straddling
//! the prefix copies the overlap and leaves the tail zero.
//!
//! ## Construction order
//!
//! An [`AddressSpace`] is built by a chain of consuming `with_*` builders on top
//! of the loaded ELF: `with_el0_trampoline` / `with_el1_vectors` /
//! `with_stage1_page_tables` add the kernel-hole machinery and record the EL1
//! control-register targets (`el0_trampoline_entry`, `el1_vectors_base`,
//! `stage1_page_tables_base`) the trap engine programs into ELR_EL1 / VBAR_EL1 /
//! TTBR0_EL1; `with_vdso` and `with_linux_initial_stack` add the vDSO pages and
//! the argv/envp/auxv stack image. Each rebuilds through `from_regions` so the
//! region-overlap check keeps re-running.
//!
//! ## High-VA aliasing (Rosetta + dynamic)
//!
//! The 40-bit ceiling means a guest VA at or above 1 TiB cannot be backed
//! identity-mapped. Apple's Rosetta interpreter is fixed-linked at `2^47`, and
//! Rosetta reserves its working set near 240 TiB; for both, carrick aliases the
//! high VA down to a free low IPA and carries the matching VA→IPA path in the
//! stage-1 tables ([`is_rosetta_va`] / [`is_high_va`]). This is the only place a
//! guest VA differs from its IPA.

mod el1_clock;
#[cfg(test)]
mod el1_hook_kick;

/// Host/EL1 wire layout for one AArch64 syscall mailbox slot.
///
/// This type lives beside the code which emits mailbox loads and stores so
/// every instruction displacement can be derived from a named field. Higher
/// architecture and VMM layers re-export and operate on this same type.
#[repr(C, align(64))]
pub struct Aarch64SyscallMailbox {
    pub magic: u64,
    pub version: u32,
    pub size: u32,
    pub generation: u64,
    pub sequence: u64,
    pub state: std::sync::atomic::AtomicU32,
    pub trap_kind: u32,
    pub response_action: u32,
    pub flags: u32,
    pub native_nr: u64,
    pub args: [u64; 6],
    /// Portal quantum identity. Ordinary mailbox requests recover x8 from
    /// `native_nr`, which is the exact SVC-entry x8 value.
    pub portal_quantum_epoch: u64,
    pub resume_pc: u64,
    pub spsr: u64,
    pub fp: u64,
    pub lr: u64,
    pub sp: u64,
    pub esr: u64,
    pub return_value: u64,
    pub resume_x16: u64,
    pub resume_x17: u64,
    pub clock_x9: u64,
    pub clock_x10: u64,
    pub clock_x11: u64,
    pub clock_x12: u64,
    pub clock_tmp_x16: u64,
    pub clock_tmp_x17: u64,
    pub portal_executor_generation: u64,
    pub portal_task_serial: u64,
    pub portal_mm_generation: u64,
}

const _: () = assert!(core::mem::size_of::<Aarch64SyscallMailbox>() == 256);
const _: () = assert!(core::mem::align_of::<Aarch64SyscallMailbox>() == 64);

const fn mailbox_offset(offset: usize) -> u64 {
    offset as u64
}

/// Dedicated EL0 clock transport page. Admission remains disabled until runtime
/// clock policy, asynchronous exit handling, and mapping protection are wired.
pub const LINUX_EL0_CLOCK_STUB_BASE: u64 = el1_clock::STUB_BASE;
pub const LINUX_EL0_CLOCK_STUB_SIZE: u64 = el1_clock::STUB_SIZE;
/// Reserved identity-page word; zero means no EL1 clock admission.
pub const IDENTITY_OFF_CLOCK_GATE: u64 = el1_clock::CLOCK_GATE_OFFSET;
/// Generated handler phases used to normalize a stopped clock transport.
#[derive(Debug, Clone, Copy)]
pub struct ClockHandlerLayout {
    pub start: u64,
    pub completion: u64,
    pub end: u64,
}

pub fn clock_handler_layout() -> &'static ClockHandlerLayout {
    static LAYOUT: std::sync::OnceLock<ClockHandlerLayout> = std::sync::OnceLock::new();
    LAYOUT.get_or_init(el1_clock::layout)
}

pub fn is_carrick_el1_clock_handler_va(va: u64) -> bool {
    let layout = clock_handler_layout();
    (layout.start..layout.end).contains(&va)
}

/// Mailbox clock transaction wire values, tied to the typed protocol upstream.
pub const AARCH64_SYSCALL_MAILBOX_CLOCK_ACTIVE: u32 = 3;
pub const AARCH64_SYSCALL_MAILBOX_PORTAL_ARMED: u32 = 4;
pub const AARCH64_SYSCALL_MAILBOX_PORTAL_HOST_BOUNDARY: u32 = 5;
pub const CLOCK_FORCE_HOST_BOUNDARY: u32 = 1;
pub const AARCH64_SYSCALL_MAILBOX_OFF_CLOCK_X9: u64 =
    mailbox_offset(core::mem::offset_of!(Aarch64SyscallMailbox, clock_x9));
pub const AARCH64_SYSCALL_MAILBOX_OFF_CLOCK_X10: u64 =
    mailbox_offset(core::mem::offset_of!(Aarch64SyscallMailbox, clock_x10));
pub const AARCH64_SYSCALL_MAILBOX_OFF_CLOCK_X11: u64 =
    mailbox_offset(core::mem::offset_of!(Aarch64SyscallMailbox, clock_x11));
pub const AARCH64_SYSCALL_MAILBOX_OFF_CLOCK_X12: u64 =
    mailbox_offset(core::mem::offset_of!(Aarch64SyscallMailbox, clock_x12));
/// Includes the completion instruction so interrupted transport state is never
/// mistaken for ordinary guest code.
pub fn is_carrick_el0_clock_stub_va(va: u64) -> bool {
    (LINUX_EL0_CLOCK_STUB_BASE..LINUX_EL0_CLOCK_STUB_BASE + LINUX_EL0_CLOCK_STUB_SIZE).contains(&va)
}

use std::fs;
use std::io::Read;
use std::path::Path;

use carrick_fatal::carrick_fatal;

// Imported from the leaf crate (not `crate::dispatch`) — this is the edge that
// previously closed the `memory ↔ dispatch` cycle (docs/archive/build-decomposition-design.md §3.A-A2).
use crate::elf::{
    ElfInspectError, ElfType, LoadPlan, LoadSegment, SegmentPerms, plan_elf_load_bytes,
    plan_elf_load_bytes_for, plan_elf_load_for,
};
use crate::linux_abi::{
    LINUX_AT_BASE, LINUX_AT_CLKTCK, LINUX_AT_EGID, LINUX_AT_ENTRY, LINUX_AT_EUID, LINUX_AT_EXECFN,
    LINUX_AT_FLAGS, LINUX_AT_GID, LINUX_AT_HWCAP, LINUX_AT_HWCAP2, LINUX_AT_NULL, LINUX_AT_PAGESZ,
    LINUX_AT_PHDR, LINUX_AT_PHENT, LINUX_AT_PHNUM, LINUX_AT_PLATFORM, LINUX_AT_RANDOM,
    LINUX_AT_SECURE, LINUX_AT_UID, LINUX_PAGE_SIZE, LinuxAuxvEntry, align_down_u64,
    align_down_usize, align_up_u64,
};
use carrick_guest_mem::{CurrentMmMemory, Gpa, GuestMemory, MemoryError};
use zerocopy::IntoBytes;

// Guest layout for the bootstrap process. HVF on Apple Silicon limits the
// guest intermediate physical address (IPA) range; M-series machines we run
// on advertise a max IPA of 40 bits (1 TiB). Keep every region below that
// ceiling. The layout uses the high half of the 1 TiB window so PIE/static
// executables (loaded at 4–64 GiB) never collide with heap/mmap/stack.
// Guest physical address of the EL0 entry trampoline page. The HVF vCPU
// starts at EL1h; to deliver user code at EL0t we install a single-page
// region whose first instruction is `eret`. The base is well below the
// PIE/heap/mmap/stack window so it cannot collide with the user image.
// Carrick's EL1-only regions (entry trampoline, exception vectors, page
// tables) live in a dedicated 2 MiB "kernel hole" at 180 GiB — well above any
// guest image (even a static binary at 0x10000) and below the heap (256 GiB) /
// mmap (384 GiB) / sigreturn (192 GiB) / vvar (184 GiB) windows. They USED to
// sit at 0x10000/0x20000/0x30000, but Go static (non-PIE) binaries — notably
// the `go` toolchain — load their first segment at vaddr 0x10000 and collided
// with both the regions and the kernel-only first-2 MiB block, so they couldn't
// run. Moving the hole high frees the low VA range for such binaries.
pub const LINUX_KERNEL_REGION_BASE: u64 = carrick_el1_abi::AARCH64_KERNEL_CONTROL_BASE;
/// Exact stage-1 span governed by the kernel-only AP/PXN regime.
pub const LINUX_KERNEL_REGION_SIZE: u64 = carrick_el1_abi::AARCH64_KERNEL_CONTROL_SIZE;
// The NULL guard: stage-1 leaves VA 0..0x10000 UNMAPPED (16 4 KiB pages in
// L3A), mirroring Linux's default `vm.mmap_min_addr` (65536) — a guest NULL
// deref faults cleanly at stage 1 instead of reading backing memory. Backends
// whose host-side syscall-buffer gate is a flat window that DOES back GPA 0
// (KVM's low identity window) must consult this so a NULL syscall buffer
// EFAULTs like the guest's own access would (LTP pipe05: pipe(NULL) → EFAULT).
pub const LINUX_NULL_GUARD_END: u64 = carrick_el1_abi::AARCH64_USER_LEAF_CHECK_VA;
pub const LINUX_EL0_TRAMPOLINE_BASE: u64 = LINUX_KERNEL_REGION_BASE;
// Trampoline region size. Must be at least one HVF page (16 KiB) so the
// stage-2 mapping is aligned. The first 4 bytes carry the `eret` opcode;
// the rest is padded with `nop` so a runaway fetch is harmless.
pub const LINUX_EL0_TRAMPOLINE_SIZE: u64 = 0x4000;
// Guest physical address of the EL1 exception vector page. The AArch64
// vector table is 2 KiB (16 slots of 0x80 bytes); we round up to one HVF
// page (16 KiB) so the stage-2 mapping is aligned. VBAR_EL1 is set to this
// base so EL0 `svc #0` synchronous traps land in the slot at offset 0x400.
pub const LINUX_EL1_VECTORS_BASE: u64 = LINUX_KERNEL_REGION_BASE + 0x10000;
pub const LINUX_EL1_VECTORS_SIZE: u64 = 0x4000;
// Stage-1 identity page table for EL0/EL1. Five 4 KiB pages:
//   - one L0 table (2 valid entries, 512 GiB each)
//   - two L1 tables (512 block descriptors × 1 GiB each)
//   - one L2 sub-table for the first 1 GiB (so VA 0..2 MiB is fine-grained)
//   - one L2 sub-table for the 180 GiB GiB containing the kernel hole, whose
//     first 2 MiB block is kernel-only (trampoline/vectors/page-tables)
// Identity-maps 0..1 TiB into the same VA range with "Normal Inner
// Shareable WB cacheable" memory (MAIR index 0). This is what
// `ldaxr`/`stlxr` need to work — without it ARMv8 treats every data
// access as Device-nGnRnE and exclusive ops are prohibited.
pub const LINUX_PAGE_TABLES_BASE: u64 = carrick_el1_abi::AARCH64_STAGE1_TABLES_ALIAS_BASE;
// 1.75 MiB: six boot tables (L0, L1A, L1B, L2A, L2B, L3A in the first six 4 KiB
// pages) plus a 442-page spare pool the runtime page-table manager
// (`carrick_mmu_core::aarch64`) carves sub-tables from when it splits a coarse block to
// finer granularity for guest mprotect/PROT_NONE/munmap. The spare tail is
// zero-filled (invalid descriptors). Sized up from 0x40000 (58 spare): each
// distinct 2 MiB region that gets any 4 KiB-granular mapping holds one live L3
// table that is NOT reclaimable while any of its pages stays mapped (Go returns
// memory via madvise, not munmap, so coalescing rarely fires) — the cumulative
// live working set of the full Go runtime.test reached the 58-page cap and
// OOM'd in TestPageAllocAlloc (PROVEN via the pt-pool watermark hitting 58/58).
// Whole region stays inside the kernel hole's first 2 MiB block alongside the
// maintenance trampoline (0x20000 + 0x1C0000 + maint 0x4000 = 0x1E4000 <
// 0x200000), so it remains kernel-only.
pub const LINUX_PAGE_TABLES_SIZE: u64 = carrick_el1_abi::AARCH64_STAGE1_TABLES_PRIMARY_SIZE;
// Carrick-owned EL1 stage-1 maintenance trampoline. After the host edits page
// descriptors (host backing of the table region), the stage-1 TLB is stale; the
// guest can't observe the edit until a `tlbi`. arm64 public HVF has no stage-2
// TLBI, but Carrick owns guest EL1, so it runs this tiny EL1 routine
// (`dsb sy; tlbi vmalle1is; dsb sy; isb; hvc #1`) on its own vCPU to flush
// stage-1. Lives just past the (grown) page-table region, still inside the
// kernel hole's first 2 MiB block (so it's EL1-only, EL1-executable:
// PXN=0/UXN=1). 0x20000 (PT base) + 0x1C0000 (PT size) = 0x1E0000.
pub const LINUX_EL1_MAINT_BASE: u64 = LINUX_KERNEL_REGION_BASE + 0x1E0000;
pub const LINUX_EL1_MAINT_SIZE: u64 = 0x4000;
pub const LINUX_EL1_SERVICE_RETURN_BASE: u64 = LINUX_EL1_MAINT_BASE + 20;
pub const LINUX_EL1_ASID_MAINT_BASE: u64 = LINUX_EL1_MAINT_BASE + 0x100;
// Layout invariant: the page tables + the maintenance trampoline must both sit
// inside the kernel hole's first 2 MiB block (mapped kernel-only EL1-RWX by the
// single KERNEL_BLOCK_FLAGS 2 MiB block in `stage1_identity_page_tables`).
// Overflowing it would place tables/maint on a USER 2 MiB block (EL0-reachable,
// and PXN=1 so the maint trampoline could not be fetched at EL1).
const _: () = assert!(
    (LINUX_PAGE_TABLES_BASE - LINUX_KERNEL_REGION_BASE) + LINUX_PAGE_TABLES_SIZE
        <= (LINUX_EL1_MAINT_BASE - LINUX_KERNEL_REGION_BASE),
    "page-table region overlaps the EL1 maintenance trampoline",
);
const _: () = assert!(
    (LINUX_EL1_MAINT_BASE - LINUX_KERNEL_REGION_BASE) + LINUX_EL1_MAINT_SIZE <= 0x200000,
    "EL1 maintenance trampoline escapes the kernel-only first 2 MiB block",
);
// Carrick's per-process identity data page. The EL1 syscall-shim vector
// dispatcher (`el1_vectors_bytes_shim`) reads pid from here to service
// getpid directly at EL1 — no VM exit. Thread identity belongs to the typed
// lifecycle venue; clock syscalls use the vDSO and dispatch. This page sits
// immediately past the EL1 maintenance trampoline, still inside the kernel
// hole's first 2 MiB block, so it inherits the kernel-only (AP=00) block
// mapping: the EL1 stub can read it under PSTATE.PAN=1, and guest EL0 cannot.
// The host (runtime layer) stamps it via `write_guest_bytes`, exactly as it
// stamps the read-only vvar.
pub const LINUX_IDENTITY_PAGE_BASE: u64 = carrick_el1_abi::CARRICK_IDENTITY_PAGE_BASE;
pub const LINUX_IDENTITY_PAGE_SIZE: u64 = carrick_el1_abi::CARRICK_IDENTITY_PAGE_SIZE;
const _: () = assert!(LINUX_IDENTITY_PAGE_BASE == LINUX_EL1_MAINT_BASE + LINUX_EL1_MAINT_SIZE);
pub const LINUX_SYSCALL_MAILBOX_BASE: u64 = LINUX_IDENTITY_PAGE_BASE + LINUX_IDENTITY_PAGE_SIZE;
pub const LINUX_SYSCALL_MAILBOX_ARENA_SIZE: u64 = 0x1_0000;
pub const LINUX_SYSCALL_MAILBOX_SLOT_SIZE: u64 =
    core::mem::size_of::<Aarch64SyscallMailbox>() as u64;
pub const LINUX_SYSCALL_MAILBOX_SLOTS: usize = 256;
macro_rules! mailbox_offset_const {
    ($name:ident, $field:ident) => {
        pub const $name: u64 = mailbox_offset(core::mem::offset_of!(Aarch64SyscallMailbox, $field));
    };
}
mailbox_offset_const!(AARCH64_SYSCALL_MAILBOX_OFF_SEQUENCE, sequence);
mailbox_offset_const!(AARCH64_SYSCALL_MAILBOX_OFF_STATE, state);
mailbox_offset_const!(AARCH64_SYSCALL_MAILBOX_OFF_TRAP_KIND, trap_kind);
mailbox_offset_const!(AARCH64_SYSCALL_MAILBOX_OFF_RESPONSE_ACTION, response_action);
mailbox_offset_const!(AARCH64_SYSCALL_MAILBOX_OFF_FLAGS, flags);
mailbox_offset_const!(AARCH64_SYSCALL_MAILBOX_OFF_NATIVE_NR, native_nr);
mailbox_offset_const!(AARCH64_SYSCALL_MAILBOX_OFF_ARGS, args);
mailbox_offset_const!(
    AARCH64_SYSCALL_MAILBOX_OFF_PORTAL_QUANTUM_EPOCH,
    portal_quantum_epoch
);
mailbox_offset_const!(AARCH64_SYSCALL_MAILBOX_OFF_RESUME_PC, resume_pc);
mailbox_offset_const!(AARCH64_SYSCALL_MAILBOX_OFF_SPSR, spsr);
mailbox_offset_const!(AARCH64_SYSCALL_MAILBOX_OFF_FP, fp);
mailbox_offset_const!(AARCH64_SYSCALL_MAILBOX_OFF_LR, lr);
mailbox_offset_const!(AARCH64_SYSCALL_MAILBOX_OFF_SP, sp);
mailbox_offset_const!(AARCH64_SYSCALL_MAILBOX_OFF_ESR, esr);
mailbox_offset_const!(AARCH64_SYSCALL_MAILBOX_OFF_RETURN_VALUE, return_value);
mailbox_offset_const!(AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X16, resume_x16);
mailbox_offset_const!(AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X17, resume_x17);
mailbox_offset_const!(
    AARCH64_SYSCALL_MAILBOX_OFF_PORTAL_EXECUTOR_GENERATION,
    portal_executor_generation
);
mailbox_offset_const!(
    AARCH64_SYSCALL_MAILBOX_OFF_PORTAL_TASK_SERIAL,
    portal_task_serial
);
mailbox_offset_const!(
    AARCH64_SYSCALL_MAILBOX_OFF_PORTAL_MM_GENERATION,
    portal_mm_generation
);
const _: () = assert!(LINUX_SYSCALL_MAILBOX_BASE.is_multiple_of(0x4000));
const _: () = assert!(
    LINUX_SYSCALL_MAILBOX_SLOT_SIZE * LINUX_SYSCALL_MAILBOX_SLOTS as u64
        == LINUX_SYSCALL_MAILBOX_ARENA_SIZE
);
const _: () = assert!(LINUX_SYSCALL_MAILBOX_SLOT_SIZE == 256);
const _: () = assert!(carrick_el1_abi::EL1_STACK_SIZE == 16 * 1024);
// The EL1 stack guard covers whole host pages, so the usable stacks and
// guards stay host-page aligned (#369).
const _: () =
    assert!(carrick_el1_abi::EL1_STACK_GUARD_SIZE >= carrick_guest_mem::HOST_PAGE_GRANULE);
const _: () = assert!(
    carrick_el1_abi::EL1_STACK_GUARD_SIZE.is_multiple_of(carrick_guest_mem::HOST_PAGE_GRANULE)
);
// The maintenance root's stack tables are region bytes after the image.
const _: () = assert!(
    carrick_el1_abi::EL1_STACK_GUARD_TABLES_OFFSET >= carrick_el1_abi::EL1_IMAGE_SIZE.raw()
);
const _: () = assert!(
    (LINUX_SYSCALL_MAILBOX_SLOTS as u64) * carrick_el1_abi::EL1_STACK_STRIDE
        <= carrick_el1_abi::EL1_STACKS_SIZE
);
const _: () = assert!(
    carrick_el1_abi::EL1_IMAGE_OFFSET + carrick_el1_abi::EL1_IMAGE_SIZE.raw()
        <= carrick_el1_abi::EL1_COUNTERS_OFFSET
);
const _: () = assert!(
    carrick_el1_abi::EL1_COUNTERS_OFFSET + carrick_el1_abi::EL1_COUNTERS_SIZE
        <= carrick_el1_abi::EL1_STACKS_OFFSET
);
const _: () = assert!(
    carrick_el1_abi::EL1_STACKS_OFFSET + carrick_el1_abi::EL1_STACKS_SIZE
        <= carrick_el1_abi::EL1_HEAP_OFFSET
);
const _: () = assert!(
    carrick_el1_abi::EL1_HEAP_OFFSET + carrick_el1_abi::EL1_HEAP_SIZE
        <= carrick_el1_abi::EL1_REGION_SIZE
);
const _: () = assert!(
    (LINUX_SYSCALL_MAILBOX_BASE - LINUX_KERNEL_REGION_BASE) + LINUX_SYSCALL_MAILBOX_ARENA_SIZE
        == 0x1F_8000
);
const _: () = assert!(
    (LINUX_SYSCALL_MAILBOX_BASE - LINUX_KERNEL_REGION_BASE) + LINUX_SYSCALL_MAILBOX_ARENA_SIZE
        <= 0x20_0000
);

/// Carrick's carrier-owned stage-1 root table for scoped EL1 ASID maintenance.
/// Sits immediately following the syscall mailbox arena in the first 2 MiB kernel hole.
pub const LINUX_CARRIER_MAINT_ROOT_BASE: u64 = carrick_el1_abi::EL1_CARRIER_MAINT_ROOT_BASE;
pub const LINUX_CARRIER_MAINT_ROOT_SIZE: u64 = carrick_el1_abi::EL1_CARRIER_MAINT_ROOT_SIZE;
const _: () = assert!(
    LINUX_CARRIER_MAINT_ROOT_BASE == LINUX_SYSCALL_MAILBOX_BASE + LINUX_SYSCALL_MAILBOX_ARENA_SIZE
);
const _: () = assert!(LINUX_CARRIER_MAINT_ROOT_BASE.is_multiple_of(0x4000));
const _: () = assert!(
    (LINUX_CARRIER_MAINT_ROOT_BASE - LINUX_KERNEL_REGION_BASE) + LINUX_CARRIER_MAINT_ROOT_SIZE
        <= 0x20_0000,
    "carrier maintenance root escapes the kernel-only first 2 MiB block",
);

/// Carrier-global descriptor-ceiling control page. EL0 cannot reach the
/// kernel-only block. The host raises the ceiling word for host `FileTable`
/// installs and owns the gate word through the owned carrier backing; EL1
/// raises the same ceiling word, only by `fetch_max`, for descriptors a
/// ring-owned table makes live (`carrick_el1_abi::GuestCeilingWord`,
/// #1398). EL1 never writes the gate.
pub const LINUX_FD_CEILING_CONTROL_BASE: u64 = carrick_el1_abi::EL1_FD_CEILING_CONTROL_BASE;
pub const LINUX_FD_CEILING_CONTROL_SIZE: u64 = carrick_el1_abi::EL1_FD_CEILING_CONTROL_SIZE;
pub const LINUX_FD_CEILING_OFF_CEILING: u64 = carrick_el1_abi::EL1_FD_CEILING_OFF_CEILING;
pub const LINUX_FD_CEILING_OFF_GATE: u64 = carrick_el1_abi::EL1_FD_CEILING_OFF_GATE;
const _: () = assert!(
    LINUX_FD_CEILING_CONTROL_BASE == LINUX_CARRIER_MAINT_ROOT_BASE + LINUX_CARRIER_MAINT_ROOT_SIZE,
    "the EL1 ceiling publisher and the image must name one control page",
);
pub const FD_CEILING_GATE_UNINITIALIZED: u32 = 0;
pub const FD_CEILING_GATE_ENABLED: u32 = 1;
pub const FD_CEILING_GATE_PERMANENTLY_DISABLED: u32 = 2;
const _: () = assert!(LINUX_FD_CEILING_CONTROL_BASE.is_multiple_of(0x4000));
const _: () = assert!(
    (LINUX_FD_CEILING_CONTROL_BASE - LINUX_KERNEL_REGION_BASE) + LINUX_FD_CEILING_CONTROL_SIZE
        <= LINUX_KERNEL_REGION_SIZE,
    "fd ceiling control page escapes the kernel-only region",
);

/// A carrier-owned Stage-1 translation root dedicated to EL1 maintenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CarrierMaintenanceRoot(pub Gpa);

impl CarrierMaintenanceRoot {
    pub const fn new(gpa: Gpa) -> Self {
        Self(gpa)
    }

    pub const fn gpa(self) -> Gpa {
        self.0
    }

    pub const fn raw(self) -> u64 {
        self.0.raw()
    }
}
// Field byte offsets within the per-process identity page (one little-endian
// u32 each). Credentials are deliberately absent: Linux credentials may diverge
// per thread, while this page is shared by every vCPU in the process.
pub const IDENTITY_OFF_PID: u64 = 0x00;
pub const IDENTITY_OFF_SHIM_ENABLED: u64 = 0x04;
/// Little-endian u64: how many syscalls the EL1 shim has serviced ENTIRELY at
/// EL1 for this process (no VM exit). Linux charges every syscall's kernel
/// path to the task's SYSTEM time; carrick's dispatch-side accounting
/// (`Thread::charge_system_ns`) can only see syscalls that reach the host, so
/// without this counter an EL1-served getpid burn shows ru_stime == 0 where
/// Linux advances it (the `timeschildren` probe pins exactly that). The shim
/// increments it non-atomically (plain ldr/add/str — concurrent vCPUs may
/// lose increments; system time is approximate on Linux too), and the host
/// converts count -> µs at the rusage/times read and exit-fold points.
pub const IDENTITY_OFF_SHIM_SYSCALLS: u64 = 0x08;
/// Nominal kernel-path cost charged per EL1-shim-serviced syscall, chosen to
/// match the measured per-`getpid` system time of the native arm64 Docker
/// oracle (~30 ms / 400k calls ≈ 75 ns). Synthetic by construction: the real
/// EL1 shim costs ~25 ns and is already inside the thread's USER time, which
/// is not adjusted (Linux does not require utime + stime to sum to wall).
pub const EL1_SHIM_SYSCALL_NOMINAL_NS: u64 = 75;
// Linux aarch64 syscalls serviced by the EL1 per-process fast path. Per-thread
// credentials must trap through the captured KernelContext dispatch path.
pub const IDENTITY_SYSCALLS: &[(u16, u64)] = &[(172, IDENTITY_OFF_PID)];
// The identity page must stay inside the kernel hole's first 2 MiB block so it
// inherits the kernel-only (AP=00) block mapping from `stage1_identity_page_tables`.
const _: () = assert!(
    (LINUX_IDENTITY_PAGE_BASE - LINUX_KERNEL_REGION_BASE) + LINUX_IDENTITY_PAGE_SIZE <= 0x200000,
    "identity page escapes the kernel-only first 2 MiB block",
);
// User-mode rt_sigreturn trampoline. This must be outside the first 2 MiB,
// whose stage-1 block is kernel-only for the EL0-entry/vector pages, and it
// must not collide with ET_EXEC binaries that commonly start at 0x200000. Keep
// it in the unused gap above the PIE default base and below the heap/mmap
// arenas so normal guest mappings never collide.
pub use carrick_syscall_abi::LINUX_SIGRETURN_TRAMPOLINE_BASE;
pub const LINUX_SIGRETURN_TRAMPOLINE_SIZE: u64 = 0x4000;
/// Is `[start, end)` wholly inside memory carrick's kernel owns and guest EL0
/// can never reach: the 2 MiB kernel hole (vectors, trampolines, page tables,
/// identity page, mailboxes) or the in-guest EL1 kernel region. Linux has no
/// VMA for either, so `/proc/*/maps`, core dumps, RLIMIT_AS/DATA accounting
/// and fork topology must all treat them as absent. This is the single
/// definition every such filter uses.
pub const fn is_carrick_kernel_only_range(start: u64, end: u64) -> bool {
    if start >= end {
        return false;
    }
    let hole_end = LINUX_KERNEL_REGION_BASE + LINUX_KERNEL_REGION_SIZE;
    let el1_end = LINUX_EL1_KERNEL_BASE + LINUX_EL1_KERNEL_SIZE;
    let dynamic_metadata_end =
        carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE + carrick_el1_abi::EL1_DYNAMIC_METADATA_SIZE;
    let ipc_end = carrick_el1_abi::EL1_IPC_BASE + carrick_el1_abi::EL1_IPC_SIZE;
    (start >= LINUX_KERNEL_REGION_BASE && end <= hole_end)
        || (start >= LINUX_EL1_KERNEL_BASE && end <= el1_end)
        || (start >= carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE && end <= dynamic_metadata_end)
        || (start >= carrick_el1_abi::EL1_IPC_BASE && end <= ipc_end)
}

/// Is `va` inside carrick's EL1 trap trampoline (the VBAR_EL1 vector table)?
/// Code there runs at EL1 and is NEVER guest userspace — a guest *resume* PC
/// (signal injection target, syscall return) must never land here. This is the
/// load-bearing carrick-vs-guest address invariant: a kick (`hv_vcpus_exit`)
/// can stop the vCPU mid-vector, and the captured PC must not be mistaken for
/// guest EL0 code (see `HvfTrapEngine::run_until_syscall`).
pub fn is_carrick_el1_vector_va(va: u64) -> bool {
    (LINUX_EL1_VECTORS_BASE..LINUX_EL1_VECTORS_BASE + LINUX_EL1_VECTORS_SIZE).contains(&va)
}
// AArch64 `eret` opcode, little-endian. `pub` so the backends' guest-setup /
// trap code can share this one definition instead of re-declaring it.
pub const AARCH64_ERET_OPCODE: u32 = 0xd69f_03e0;
// AArch64 `clrex` opcode (clears the local Exclusives monitor).
const AARCH64_CLREX_OPCODE: u32 = 0xd5033f5f;
// AArch64 `hvc #0` opcode. SMCCC calls use `hvc #0` with a function ID in x0,
// so Carrick's syscall-forwarding vector deliberately avoids immediate 0.
const AARCH64_HVC0_OPCODE: u32 = 0xd400_0002;
// AArch64 `hvc #1` — the EL1 stage-1 maintenance trampoline's completion
// marker. The HVC immediate sits in bits[20:5], so `hvc #1` = `hvc #0` | (1<<5).
// `run_el1_maintenance` distinguishes this from the syscall-forward HVC.
const AARCH64_HVC1_OPCODE: u32 = AARCH64_HVC0_OPCODE | (1 << 5);
// AArch64 `hvc #2`, used by the EL1 vector to forward EL0 syscalls to HVF.
// `hvc #0` can be consumed as an SMCCC hypercall before HVF reports an exit
// when x0 looks like a function ID (V8 mmap hints can have low32=0xc1000000).
const AARCH64_HVC_SYSCALL_OPCODE: u32 = AARCH64_HVC0_OPCODE | (2 << 5);
// AArch64 `hvc #3` — the EL1 vector's "unexpected current-EL synchronous
// exception" fail-loud trap. carrick's guest only runs at EL0, so a synchronous
// exception taken WHILE AT EL1 (the EL1 vector / syscall-shim trampoline) is
// always carrick state corruption (e.g. a signal handler entered at EL1h, whose
// PXN instruction fetch aborts). The current-EL synchronous vector slots issue
// this so the host sees ESR_EL1/ELR_EL1/FAR_EL1 and FAILS LOUD, instead of the
// old bare `eret` that silently re-faulted at 100 % CPU forever.
const AARCH64_HVC_FAULT_OPCODE: u32 = AARCH64_HVC0_OPCODE | (3 << 5);
// AArch64 `hvc #4` — the EL1 vector's lower-EL IRQ kick boundary trap.
const AARCH64_HVC_KICK_OPCODE: u32 = AARCH64_HVC0_OPCODE | (4 << 5);
// AArch64 `hvc #5` — the EL1 vector's idle exit (EL1 plan 1c): the vCPU's
// thread parked in the in-guest scheduler and host work arrived while the
// vCPU idled; no thread is on the vCPU.
const AARCH64_HVC_IDLE_OPCODE: u32 = AARCH64_HVC0_OPCODE | (5 << 5);
// AArch64 `hvc #7` — completion/effect marker for host-driven EL1 service calls
// so exit attribution counts real TLB maintenance (`hvc #1`) separately.
const AARCH64_HVC_SERVICE_OPCODE: u32 = AARCH64_HVC0_OPCODE | (7 << 5);
// AArch64 `mov x8, #139`, the Linux aarch64 rt_sigreturn syscall number.
const AARCH64_MOV_X8_RT_SIGRETURN_OPCODE: u32 = 0xd280_1168;
// AArch64 `svc #0`, used by the user-mode sigreturn trampoline.
const AARCH64_SVC0_OPCODE: u32 = 0xd400_0001;
// AArch64 `nop` opcode, used as trampoline page padding.
const AARCH64_NOP_OPCODE: u32 = 0xd503_201f;
// AArch64 `msr TPIDR_EL1, x16` / `mrs x16, TPIDR_EL1`. The syscall shim uses
// TPIDR_EL1 as an EL1-private scratch slot to preserve x16 while it checks
// ESR_EL1.
const AARCH64_MSR_TPIDR_EL1_X16_OPCODE: u32 = 0xd518_d090;
const AARCH64_MRS_TPIDR_EL1_X16_OPCODE: u32 = 0xd538_d090;
// AArch64 `mrs x16, ESR_EL1`, `lsr x16, x16, #26`, and `cmp x16, #0x15`
// (`EC=0x15` is an EL0 SVC). The vector slot catches every lower-EL sync
// exception, so the identity fast path must prove the exception is a syscall
// before dispatching on stale x8.
const AARCH64_MRS_ESR_EL1_X16_OPCODE: u32 = 0xd538_5210;
const AARCH64_LSR_X16_X16_26_OPCODE: u32 = 0xd35a_fe10;
const AARCH64_UBFX_X16_X16_26_6_OPCODE: u32 = 0xd35a_7e10;
const AARCH64_CMP_X16_SVC64_OPCODE: u32 = 0xf100_561f;
const AARCH64_CMP_X16_DATA_ABORT_OPCODE: u32 = 0xf100_921f;
const AARCH64_MRS_FAR_EL1_X17_OPCODE: u32 = 0xd538_6011;
const AARCH64_MRS_FAR_EL1_X16_OPCODE: u32 = 0xd538_6010;
const AARCH64_MSR_FAR_EL1_X17_OPCODE: u32 = 0xd518_6011;
const AARCH64_MRS_ELR_EL1_X16_OPCODE: u32 = 0xd538_4030;
const AARCH64_MRS_SPSR_EL1_X16_OPCODE: u32 = 0xd538_4010;
const AARCH64_MRS_SP_EL0_X16_OPCODE: u32 = 0xd538_4110;
const AARCH64_ADD_X16_X16_ONE_OPCODE: u32 = 0x9100_0610;
const AARCH64_STLR_W16_X17_OPCODE: u32 = 0x889f_fe30;
const AARCH64_LDAR_W16_X17_OPCODE: u32 = 0x88df_fe30;
// AArch64 `tlbi vmalle1is` — invalidate all stage-1 TLB entries for the
// current EL in the inner-shareable domain. Required after the host flips
// SCTLR_EL1.M from 0 to 1 via `set_sys_reg` because the guest never
// executed the MSR itself, so the TLB may contain stale identity
// translations from the pre-MMU bootstrap.
const AARCH64_TLBI_VMALLE1IS_OPCODE: u32 = 0xd508_831f;
const AARCH64_TLBI_ASIDE1IS_X0_OPCODE: u32 = 0xd508_8340;
// AArch64 `ic ialluis` — invalidate instruction cache, all entries,
// inner-shareable. Same reason: instruction fetches after enabling
// stage-1 must see fresh translations, not pre-MMU cached lines.
const AARCH64_IC_IALLUIS_OPCODE: u32 = 0xd508_711f;
// AArch64 `dsb sy` — data synchronization barrier, full system domain.
const AARCH64_DSB_SY_OPCODE: u32 = 0xd503_3f9f;
// AArch64 `isb` — instruction synchronization barrier.
const AARCH64_ISB_OPCODE: u32 = 0xd503_3fdf;
// `msr daifclr, #2`: unmask IRQs at the current EL. No vector-page code
// emits it (EL1 never unmasks IRQs); the VM-free vector models assert that.
#[cfg(test)]
const AARCH64_MSR_DAIFCLR_I_OPCODE: u32 = 0xd503_42ff;
// Size of one AArch64 exception vector slot (16 slots in the 2 KiB table).
// `pub` so the backends can share this one definition cross-crate.
pub const AARCH64_VECTOR_SLOT_SIZE: usize = 0x80;
// Offset of the "Lower EL using AArch64, synchronous" slot in the vector
// table. EL0 `svc #0` from AArch64 lands here.
const AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET: usize = 0x400;
// Offset of the "Lower EL using AArch64, IRQ" slot in the vector table.
// Virtual IRQ injected on an EL1 kick lands here upon eret to EL0.
const AARCH64_VECTOR_LOWER_EL_IRQ_OFFSET: usize = 0x480;
// "Current EL with SP_ELx, IRQ": where EL1 takes a GIC interrupt.
const AARCH64_VECTOR_CUR_EL_SPX_IRQ_OFFSET: usize = 0x280;
// Offsets of the two "Current EL" SYNCHRONOUS slots: SP_EL0 (0x000) and SP_ELx
// (0x200). A synchronous exception here means carrick's own EL1 trampoline code
// faulted — only possible if the guest was wrongly left at EL1 (the fail-loud
// case). These slots issue `hvc #3` instead of a bare `eret` so the host traps
// it loudly rather than spinning on the re-faulting instruction.
const AARCH64_VECTOR_CUR_EL_SP0_SYNC_OFFSET: usize = 0x000;
const AARCH64_VECTOR_CUR_EL_SPX_SYNC_OFFSET: usize = 0x200;

pub use carrick_abi::mm::{
    LINUX_HEAP_BASE, LINUX_HEAP_SIZE, LINUX_HIGH_VA_THRESHOLD, LINUX_MMAP_BASE, LINUX_MMAP_SIZE,
    LINUX_MMAP_SIZE_MAX, LINUX_ROSETTA_VA_BASE, LINUX_ROSETTA_WINDOW_SIZE, LINUX_SHARED_FILE_BASE,
    LINUX_SHARED_FILE_SIZE, LINUX_STACK_SIZE, LINUX_STACK_TOP,
};
// 32 GiB runtime mmap arena. The region is lazily backed (HVF demand-zeroes
// touched pages; PROT_NONE reservations are never touched and cost nothing), so
// the size is virtual-address-space, not RAM. A multithreaded Go program
// reserves heap in many 64 MiB arena chunks plus per-thread stacks — at
// concurrency it requested >7 GiB of address space and overran the old 2 GiB
// arena, so the guest's pthread_create stack mmap got ENOMEM (surfaced by cgo
// as "pthread_create failed: Resource temporarily unavailable"). 32 GiB fits
// below the interpreter base (512 GiB) and within the L1A page tables. Munmap'd
// anonymous/private arena ranges are tracked in the dispatcher and reused.
/// ELF interpreter (ld.so) load base. Above the PIE main-image base
/// (`crate::elf::LINUX_PIE_DEFAULT_BASE`, 544 GiB) — Linux also loads the
/// interpreter above the main image — and below the shared aperture
/// (576 GiB). The historical 512 GiB base sat where a Linux guest expects
/// FREE address space: a glibc binary that `MAP_FIXED`s at 0x80_0000_0000
/// (the `aliassize` probe's `hi512g` leg) clobbered ld.so's first pages and
/// SIGSEGV'd in `_dl_fini` at exit where Linux succeeds.
pub const LINUX_INTERPRETER_BASE: u64 = 0x8C_0000_0000; // 560 GiB

/// Largest the mmap arena may grow to before colliding with the PIE
/// main-image base (544 GiB) — the whole VA gap above `LINUX_MMAP_BASE`
/// (160 GiB).
const _: () = assert!(LINUX_MMAP_SIZE_MAX == crate::elf::LINUX_PIE_DEFAULT_BASE - LINUX_MMAP_BASE);

/// Resolve the arena size (bytes) from a requested GiB count, clamped to
/// `[LINUX_MMAP_SIZE, LINUX_MMAP_SIZE_MAX]` — never below the 32 GiB Go-multithread
/// floor nor past the interpreter base. `None` (unset) keeps the 32 GiB default.
fn resolve_arena_size(requested_gib: Option<u64>) -> u64 {
    match requested_gib {
        Some(gib) => gib
            .saturating_mul(1024 * 1024 * 1024)
            .clamp(LINUX_MMAP_SIZE, LINUX_MMAP_SIZE_MAX),
        None => LINUX_MMAP_SIZE,
    }
}

/// The runtime mmap-arena size. Defaults to 32 GiB; `CARRICK_MMAP_ARENA_GIB=<n>`
/// raises it (clamped to [32, 128] GiB) for large-heap workloads (JVM, databases)
/// that reserve more than 32 GiB of anonymous address space. Cached on first use.
pub fn mmap_arena_size() -> u64 {
    static SIZE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SIZE.get_or_init(|| {
        let requested = std::env::var("CARRICK_MMAP_ARENA_GIB")
            .ok()
            .and_then(|s| s.parse::<u64>().ok());
        resolve_arena_size(requested)
    })
}

/// Guest heap + mmap-arena placement: the four knobs the syscall dispatcher's
/// `mem` subsystem (brk/mmap accounting) and the native backend's
/// address-layout selection share. Moved here from the runtime's
/// `dispatch::mem` as part of the staged native-backend extraction
/// so that multiple crates can consume it without a runtime dependency;
/// the runtime re-exports it under the old
/// `crate::dispatch::MemoryLayout` path.
#[derive(Clone, Copy)]
pub struct MemoryLayout {
    pub heap_base: u64,
    pub heap_size: u64,
    pub mmap_base: u64,
    pub mmap_size: u64,
}

impl MemoryLayout {
    pub fn hvf_default() -> Self {
        Self {
            heap_base: LINUX_HEAP_BASE,
            heap_size: LINUX_HEAP_SIZE,
            mmap_base: LINUX_MMAP_BASE,
            mmap_size: mmap_arena_size(),
        }
    }
}

// Private overlay aperture: mirrors the shared aperture but its host backing is
// NOT MAP_SHARED, so fork(2) takes a per-process private snapshot of it (like
// the heap/arena). A guest MAP_FIXED|MAP_PRIVATE that lands on a shared-aperture
// VA is served by carving an overlay slot here and repointing the VA's stage-1
// leaf to the overlay IPA (identity IPA==VA, boot-mapped) — so the guest's
// stores hit per-process-private pages instead of the shared backing, without
// any post-vCPU hv_vm_map. Placed above the shared aperture (576+2 GiB) and well
// below the stack top (~1 TiB); identity-mapped like every region but Rosetta.
pub const LINUX_PRIVATE_OVERLAY_BASE: u64 = 0x98_0000_0000; // 608 GiB
pub const LINUX_PRIVATE_OVERLAY_SIZE: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB, mirrors shared

/// HVPatch stage-1 root slots and global-frame IPA arena.  The first 4 GiB is
/// a dense pool of 2 MiB per-mm table slots; every guest/kernel data frame is
/// allocated monotonically from the remaining arena and mapped into stage-2
/// exactly once.  Neither range is guest-VA identity-accessible.
pub const LINUX_HVPATCH_ROOT_SLOT_BASE: u64 = carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_BASE; // 616 GiB
pub const LINUX_HVPATCH_ROOT_SLOT_ARENA_SIZE: u64 = carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_SIZE;
pub const LINUX_HVPATCH_GLOBAL_FRAME_BASE: u64 =
    LINUX_HVPATCH_ROOT_SLOT_BASE + LINUX_HVPATCH_ROOT_SLOT_ARENA_SIZE;
pub const LINUX_HVPATCH_GLOBAL_FRAME_SIZE: u64 = 0x63_0000_0000; // 396 GiB
pub const LINUX_HVPATCH_RESERVED_END: u64 =
    LINUX_HVPATCH_GLOBAL_FRAME_BASE + LINUX_HVPATCH_GLOBAL_FRAME_SIZE;

const _: () = assert!(
    LINUX_PRIVATE_OVERLAY_BASE + LINUX_PRIVATE_OVERLAY_SIZE <= LINUX_HVPATCH_ROOT_SLOT_BASE
);
const _: () = assert!(LINUX_HVPATCH_RESERVED_END <= 1_u64 << 40);
const _: () = assert!(LINUX_HVPATCH_RESERVED_END <= LINUX_STACK_TOP - LINUX_STACK_SIZE);

/// True if `[va, va+len)` lies entirely within the boot-mapped shared aperture
/// window. Used by `mmap` to detect a MAP_FIXED|MAP_PRIVATE that overlaps a
/// shared region (which must get genuinely-private backing, not write through).
pub fn va_in_shared_aperture(va: u64, len: u64) -> bool {
    match va.checked_add(len) {
        Some(end) => {
            va >= LINUX_SHARED_FILE_BASE && end <= LINUX_SHARED_FILE_BASE + LINUX_SHARED_FILE_SIZE
        }
        None => false,
    }
}

/// True if a guest VA serving as a SYSCALL buffer must have its host backing
/// looked up via the stage-1-TRANSLATED IPA, not the VA itself — because the VA
/// is NON-identity to the backing the guest's OWN EL0 accesses hit.
///
/// This is EXACTLY the `repoint_private` case: a MAP_FIXED|MAP_PRIVATE over a
/// shared-aperture VA ([`va_in_shared_aperture`]) repoints that VA's stage-1 leaf
/// to a per-process PRIVATE overlay IPA (608 GiB), while the syscall-path
/// window/region keyed at the VA still resolves to the STALE shared aperture. So
/// the syscall copy must translate the VA → overlay IPA and look up by THAT.
///
/// High VAs ([`is_high_va`]: Rosetta + the alias arena) are DELIBERATELY excluded:
/// although their stage-1 leaf is aliased, BOTH backends register the syscall-path
/// window/region keyed at the VA (KVM `Window::base == va`, HVF `HvfMappedRegion
/// .start == va`) with a VA-relative offset — HVF's high-VA `translate_va` only
/// DISAMBIGUATES overlapping aliases, it does not change the lookup base. So a
/// high-VA buffer resolves correctly by IDENTITY and must NOT be re-based on its
/// IPA (doing so misses the VA-keyed window — the map-host-alias regression).
///
/// For every other guest pointer (heap/stack/private mmap) VA == IPA, so this is
/// FALSE and the backend keeps its identity fast path with NO page-table walk.
/// The PROT_NONE check always stays keyed on the guest VA (mprotect records the
/// VA); only the backing/region lookup uses the translated IPA.
pub fn needs_stage1_translation(va: u64, len: u64) -> bool {
    va_in_shared_aperture(va, len)
}

// Linux's default main-thread stack soft RLIMIT_STACK is 8 MiB; the kernel grows
// the initial stack mapping down to that limit ON DEMAND. Runtimes that size
// their C-recursion guard from getrlimit(RLIMIT_STACK) (or from the main-thread
// stack bounds glibc derives via pthread_getattr_np) — CPython is the worked
// example — calibrate the guard to fire at `stacktop - RLIMIT_STACK`. carrick
// previously gave the guest a 2 MiB stack and reported a 2 MiB RLIMIT_STACK, so
// a deeply-branching *C* recursion (e.g. issubclass walking a cyclic `__bases__`,
// or the PEG/AST builder on deeply nested source) overflowed the mapped stack
// and took a stage-2 translation fault BEFORE the recursion guard fired —
// carrick crashed where Linux raises RecursionError. Match Linux: 8 MiB stack,
// reported as 8 MiB via getrlimit(RLIMIT_STACK).
pub const LINUX_RLIMIT_STACK_SOFT: u64 = 8 * 1024 * 1024; // 8 MiB (Linux default, REPORTED)

// ── Rosetta 2 high-VA alias ──────────────────────────────────────────────────
// Apple's Rosetta Linux interpreter is a non-relocatable ET_EXEC fixed-linked at
// 2^47. M-series HVF caps the guest IPA at 40 bits, so we cannot hv_vm_map at
// that address. Instead — exactly as Apple's Virtualization.framework does via
// the guest kernel's own page tables — we alias the Rosetta VA window down to a
// low IPA: the guest's stage-1 tables translate VA 2^47.. to this low IPA, which
// is what actually gets hv_vm_map'd (well within 40 bits). This is the ONLY
// region whose VA differs from its IPA; everything else stays identity-mapped.
pub const LINUX_ROSETTA_IPA_BASE: u64 = 0x10_0000_0000; // 64 GiB (free; < 40-bit IPA)

/// True if `va` falls in the Rosetta high-VA alias window.
pub fn is_rosetta_va(va: u64) -> bool {
    (LINUX_ROSETTA_VA_BASE..LINUX_ROSETTA_VA_BASE + LINUX_ROSETTA_WINDOW_SIZE).contains(&va)
}

// ── Dynamic high-VA mmap alias arena ─────────────────────────────────────────
// Guest mmaps at a VA at or above 1 TiB can't be backed identity-mapped (HVF's
// IPA is 40 bits → max 1 TiB). Apple Rosetta reserves its translation working
// set at ~240 TiB, so the dispatcher routes any high-VA MAP_FIXED to a low IPA
// drawn from this arena, and the runtime maps it + builds a VA→IPA page-table
// path (the dynamic counterpart of the static Rosetta image alias above).
/// Low-IPA arena the alias mappings are drawn from. Free, 2 MiB-aligned, and
/// below the 40-bit IPA ceiling and the kernel region (180 GiB).
pub const LINUX_ALIAS_IPA_BASE: u64 = 0x18_0000_0000; // 96 GiB
pub const LINUX_ALIAS_IPA_SIZE: u64 = 0x10_0000_0000; // 64 GiB of alias space

pub const LINUX_EL1_KERNEL_BASE: u64 = carrick_el1_abi::EL1_REGION_BASE;
pub const LINUX_EL1_KERNEL_SIZE: u64 = carrick_el1_abi::EL1_REGION_SIZE;
pub use carrick_el1_abi::EL1_IMAGE_SIZE as LINUX_EL1_IMAGE_SIZE;
/// Carrier-only transient aliases; one pair for each exact executor slot.
pub const LINUX_EL1_SERVICE_COPY: carrick_guest_mem::GuestVaRange =
    carrick_guest_mem::GuestVaRange::from_len(
        carrick_guest_mem::GuestVa::new(carrick_el1_abi::EL1_SERVICE_COPY_BASE),
        carrick_el1_abi::EL1_SERVICE_COPY_SIZE as usize,
    );
/// Retained L3 table plus slot claims, inside the shared EL1 region.
pub const LINUX_EL1_SERVICE_COPY_TABLE: ServiceCopyTableExtent = ServiceCopyTableExtent {
    base: Gpa::new(carrick_el1_abi::EL1_SERVICE_COPY_TABLE_BASE),
    len: core::mem::size_of::<carrick_el1_abi::ServiceCopyTable>(),
};
/// Physical custody geometry, distinct from the transient virtual alias span.
pub struct ServiceCopyTableExtent {
    base: Gpa,
    len: usize,
}
impl ServiceCopyTableExtent {
    pub const fn base(&self) -> Gpa {
        self.base
    }
    pub const fn len(&self) -> usize {
        self.len
    }
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}
const _: () = assert!(
    LINUX_EL1_KERNEL_BASE + LINUX_EL1_IMAGE_SIZE.raw() <= LINUX_EL1_SERVICE_COPY_TABLE.base().raw()
);
const _: () = assert!(
    LINUX_EL1_SERVICE_COPY_TABLE.base().raw() + LINUX_EL1_SERVICE_COPY_TABLE.len() as u64
        <= carrick_el1_abi::EL1_MM_PORTAL_BASE
);

const fn ranges_do_not_overlap(a_base: u64, a_size: u64, b_base: u64, b_size: u64) -> bool {
    a_base + a_size <= b_base || b_base + b_size <= a_base
}

/// Guest-physical window of Hypervisor.framework's in-kernel GICv3
/// (`hv_gic_create`) on the HVF carrier VM. Nothing maps it: the guest reaches
/// its CPU interface through the ICC_* system registers, and the host
/// programs the redistributors through `hv_gic_*` calls. The stage-2 map
/// boundary and stage-1 publication both refuse it. It sits between the
/// vvar/vDSO/clock-stub pages (0x2E_0000_0000) and the sigreturn trampoline
/// (0x30_0000_0000), below 2^40.
pub const LINUX_GIC_WINDOW_BASE: u64 = carrick_el1_abi::AARCH64_GIC_WINDOW_BASE;
pub const LINUX_GIC_WINDOW_SIZE: u64 = carrick_el1_abi::AARCH64_GIC_WINDOW_SIZE; // 256 MiB
pub const LINUX_GIC_DISTRIBUTOR_BASE: u64 = LINUX_GIC_WINDOW_BASE;
/// Room for the distributor frame (Hypervisor.framework reports 64 KiB).
pub const LINUX_GIC_DISTRIBUTOR_MAX: u64 = 0x100_0000; // 16 MiB
pub const LINUX_GIC_REDISTRIBUTOR_BASE: u64 = LINUX_GIC_WINDOW_BASE + LINUX_GIC_DISTRIBUTOR_MAX;
/// Room for the redistributor region (Hypervisor.framework reports 32 MiB).
pub const LINUX_GIC_REDISTRIBUTOR_MAX: u64 = LINUX_GIC_WINDOW_SIZE - LINUX_GIC_DISTRIBUTOR_MAX;

/// Every reserved guest region the GIC window must stay clear of.
const GIC_WINDOW_NEIGHBOURS: &[(u64, u64)] = &[
    (LINUX_ROSETTA_IPA_BASE, LINUX_ROSETTA_WINDOW_SIZE),
    (LINUX_ALIAS_IPA_BASE, LINUX_ALIAS_IPA_SIZE),
    (LINUX_KERNEL_REGION_BASE, LINUX_KERNEL_REGION_SIZE),
    (LINUX_EL1_KERNEL_BASE, LINUX_EL1_KERNEL_SIZE),
    (
        crate::vdso::LINUX_VVAR_BASE,
        LINUX_EL0_CLOCK_STUB_BASE + LINUX_EL0_CLOCK_STUB_SIZE - crate::vdso::LINUX_VVAR_BASE,
    ),
    (
        LINUX_SIGRETURN_TRAMPOLINE_BASE,
        LINUX_SIGRETURN_TRAMPOLINE_SIZE,
    ),
    (LINUX_HEAP_BASE, LINUX_HEAP_SIZE),
    (LINUX_MMAP_BASE, LINUX_MMAP_SIZE_MAX),
    (LINUX_SHARED_FILE_BASE, LINUX_SHARED_FILE_SIZE),
    (LINUX_PRIVATE_OVERLAY_BASE, LINUX_PRIVATE_OVERLAY_SIZE),
    (
        LINUX_HVPATCH_ROOT_SLOT_BASE,
        LINUX_HVPATCH_RESERVED_END - LINUX_HVPATCH_ROOT_SLOT_BASE,
    ),
    (LINUX_STACK_TOP - LINUX_STACK_SIZE, LINUX_STACK_SIZE),
];

const _: () = {
    let mut i = 0;
    while i < GIC_WINDOW_NEIGHBOURS.len() {
        let (base, len) = GIC_WINDOW_NEIGHBOURS[i];
        assert!(
            ranges_do_not_overlap(LINUX_GIC_WINDOW_BASE, LINUX_GIC_WINDOW_SIZE, base, len),
            "GIC window overlaps a reserved guest region"
        );
        i += 1;
    }
};
const _: () = assert!(LINUX_GIC_WINDOW_BASE + LINUX_GIC_WINDOW_SIZE <= 1 << 40);
const _: () = assert!(LINUX_GIC_WINDOW_BASE.is_multiple_of(LINUX_GIC_WINDOW_SIZE));
// The boot stage-1 image leaves the whole 1 GiB block holding the window
// invalid (`stage1_identity_page_tables`); nothing else may live in it.
const _: () = assert!(LINUX_GIC_WINDOW_BASE.is_multiple_of(1 << 30));
const _: () = assert!(LINUX_GIC_WINDOW_SIZE <= 1 << 30);
const _: () = assert!(LINUX_GIC_WINDOW_BASE >> 30 != LINUX_KERNEL_REGION_BASE >> 30);

/// True if `[ipa, ipa + len)` touches the in-kernel GIC's window.
pub const fn ipa_overlaps_gic_window(ipa: u64, len: u64) -> bool {
    len != 0 && !ranges_do_not_overlap(ipa, len, LINUX_GIC_WINDOW_BASE, LINUX_GIC_WINDOW_SIZE)
}

/// AArch64 Linux page-table layout constraints for `carrick_mmu_core::aarch64::PageTableManager`.
pub const AARCH64_LINUX_PAGE_TABLE_LAYOUT: carrick_mmu_core::aarch64::PageTableLayoutConfig =
    carrick_mmu_core::aarch64::PageTableLayoutConfig {
        user_leaf_check_va: LINUX_NULL_GUARD_END,
        extension_arena_capacity: LINUX_PAGE_TABLES_SIZE as usize,
        excluded_ipa_start: LINUX_GIC_WINDOW_BASE,
        excluded_ipa_len: LINUX_GIC_WINDOW_SIZE,
    };

const _: () = assert!(
    ranges_do_not_overlap(
        LINUX_EL1_KERNEL_BASE,
        LINUX_EL1_KERNEL_SIZE,
        LINUX_KERNEL_REGION_BASE,
        LINUX_KERNEL_REGION_SIZE,
    ),
    "EL1 kernel region overlaps kernel region (trampoline/vectors/page tables)",
);
const _: () = assert!(
    ranges_do_not_overlap(
        LINUX_EL1_KERNEL_BASE,
        LINUX_EL1_KERNEL_SIZE,
        LINUX_SIGRETURN_TRAMPOLINE_BASE,
        LINUX_SIGRETURN_TRAMPOLINE_SIZE,
    ),
    "EL1 kernel region overlaps sigreturn trampoline",
);
const _: () = assert!(
    ranges_do_not_overlap(
        LINUX_EL1_KERNEL_BASE,
        LINUX_EL1_KERNEL_SIZE,
        LINUX_HEAP_BASE,
        LINUX_HEAP_SIZE,
    ),
    "EL1 kernel region overlaps heap",
);
const _: () = assert!(
    ranges_do_not_overlap(
        LINUX_EL1_KERNEL_BASE,
        LINUX_EL1_KERNEL_SIZE,
        LINUX_MMAP_BASE,
        LINUX_MMAP_SIZE,
    ),
    "EL1 kernel region overlaps mmap arena",
);
const _: () = assert!(
    ranges_do_not_overlap(
        LINUX_EL1_KERNEL_BASE,
        LINUX_EL1_KERNEL_SIZE,
        LINUX_INTERPRETER_BASE,
        0x4_0000_0000,
    ),
    "EL1 kernel region overlaps interpreter window",
);
const _: () = assert!(
    ranges_do_not_overlap(
        LINUX_EL1_KERNEL_BASE,
        LINUX_EL1_KERNEL_SIZE,
        LINUX_SHARED_FILE_BASE,
        LINUX_SHARED_FILE_SIZE,
    ),
    "EL1 kernel region overlaps shared file region",
);
const _: () = assert!(
    ranges_do_not_overlap(
        LINUX_EL1_KERNEL_BASE,
        LINUX_EL1_KERNEL_SIZE,
        LINUX_PRIVATE_OVERLAY_BASE,
        LINUX_PRIVATE_OVERLAY_SIZE,
    ),
    "EL1 kernel region overlaps private overlay",
);
const _: () = assert!(
    ranges_do_not_overlap(
        LINUX_EL1_KERNEL_BASE,
        LINUX_EL1_KERNEL_SIZE,
        LINUX_HVPATCH_ROOT_SLOT_BASE,
        LINUX_HVPATCH_ROOT_SLOT_ARENA_SIZE,
    ),
    "EL1 kernel region overlaps hvpatch root slot arena",
);
const _: () = assert!(
    ranges_do_not_overlap(
        LINUX_EL1_KERNEL_BASE,
        LINUX_EL1_KERNEL_SIZE,
        LINUX_HVPATCH_GLOBAL_FRAME_BASE,
        LINUX_HVPATCH_GLOBAL_FRAME_SIZE,
    ),
    "EL1 kernel region overlaps hvpatch global frames",
);
const _: () = assert!(
    ranges_do_not_overlap(
        LINUX_EL1_KERNEL_BASE,
        LINUX_EL1_KERNEL_SIZE,
        LINUX_STACK_TOP - LINUX_STACK_SIZE,
        LINUX_STACK_SIZE,
    ),
    "EL1 kernel region overlaps stack",
);
const _: () = assert!(
    ranges_do_not_overlap(
        LINUX_EL1_KERNEL_BASE,
        LINUX_EL1_KERNEL_SIZE,
        LINUX_ROSETTA_IPA_BASE,
        LINUX_ROSETTA_WINDOW_SIZE,
    ),
    "EL1 kernel region overlaps Rosetta IPA window",
);
const _: () = assert!(
    ranges_do_not_overlap(
        LINUX_EL1_KERNEL_BASE,
        LINUX_EL1_KERNEL_SIZE,
        LINUX_ALIAS_IPA_BASE,
        LINUX_ALIAS_IPA_SIZE,
    ),
    "EL1 kernel region overlaps alias IPA arena",
);

/// True if the in-guest EL1 kernel is enabled (default true, disabled by `CARRICK_EL1=0`).
pub fn el1_kernel_enabled() -> bool {
    std::env::var("CARRICK_EL1").as_deref() != Ok("0")
}

// ---- Fork-shared, monotonic alias-IPA allocator ----
//
// carrick shares ONE `hv_vm` across the whole guest process tree (`SharedVm`),
// and arm64 HVF cannot flush the stage-2 TLB (`TLBI IPAS2E1` is EL2-only). So an
// IPA, once `hv_vm_map`'d, can NEVER be safely re-mapped to different host memory
// for the VM's lifetime — a reused IPA reads the PREVIOUS mapping's page through
// the unflushed TLB. The old bump cursor lived in `MemState.alias_ipa_next`, a
// per-process struct field COPIED on fork, so each host-forked guest restarted
// it at `LINUX_ALIAS_IPA_BASE` and sibling processes could hand the SAME IPA
// into the shared VM — a latent cross-process stage-2 coherence hazard.
//
// Fix: ONE monotonic counter, SHARED across every host-forked guest process,
// never reused. A per-process `static`/struct field is copied on fork and so
// cannot be shared — the counter lives in a `MAP_SHARED` page mmap'd before the
// first guest fork, which every host descendant inherits. 64 GiB / 2 MiB = 32768
// distinct alias mappings before exhaustion (→ ENOMEM); recreating the vCPU to
// allow safe reuse is the documented follow-up for that pathological regime.
//
// SCOPE NOTE (verified empirically 2026-06-03): this closes a real latent bug,
// but it is NOT the `go build` crash. That crash was MISDIAGNOSED as alias
// reuse / post-fork coherence. With this allocator the alias IPAs are provably
// distinct (0x1800000000, 0x1800200000, …, `forked=0`, `hv_vm_map rc=0`) and the
// `go` parent maps its telemetry counter and reads/writes EVERY counter
// coherently — yet `go build` still crashes, in the multithreaded toolchain, via
// a genuine guest nil-deref surfaced at a syscall boundary (a carrick trap-path
// bug, not file-mapping coherence).

const ALIAS_IPA_BLOCK: u64 = 1 << 21; // 2 MiB — one stage-1 block per file mapping

fn alias_ipa_counter() -> &'static std::sync::atomic::AtomicU64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CELL: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let addr = *CELL.get_or_init(|| {
        // SAFETY: a fresh anonymous shared page owned for the process lifetime.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_ANON | libc::MAP_SHARED,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            // OOM at boot: fall back to a leaked process-local atomic. Cross-fork
            // sharing is lost, but the host is already failing if mmap fails here.
            return Box::into_raw(Box::new(AtomicU64::new(LINUX_ALIAS_IPA_BASE))) as usize;
        }
        // SAFETY: `p` is a writable 4 KiB page; an AtomicU64 fits at its start.
        unsafe { (*(p as *mut AtomicU64)).store(LINUX_ALIAS_IPA_BASE, Ordering::SeqCst) };
        p as usize
    });
    // SAFETY: `addr` is a live AtomicU64 (the shared page or the leaked box),
    // valid for the whole process; MAP_SHARED makes it the SAME physical word in
    // every host-forked descendant, so `fetch_add` is atomic across them.
    unsafe { &*(addr as *const AtomicU64) }
}

/// Force the shared alias-IPA counter into existence. Call once in the ROOT
/// carrick process before the guest can `fork`, so every host-forked descendant
/// inherits the one `MAP_SHARED` counter (a child that first touched it AFTER
/// forking would map its own private page → the IPA collisions return).
pub fn init_alias_ipa_allocator() {
    let _ = alias_ipa_counter();
}

/// Reserve a FRESH alias-IPA range covering `len` bytes (rounded up to a 2 MiB
/// block so no two file mappings share a stage-1 block). Monotonic across the
/// whole process tree — never reused. Returns the base IPA, or `None` when the
/// 64 GiB arena is exhausted (the caller surfaces `ENOMEM`).
pub fn alloc_alias_ipa(len: u64) -> Option<u64> {
    use std::sync::atomic::Ordering;
    let block = len
        .checked_add(ALIAS_IPA_BLOCK - 1)
        .map(|v| v & !(ALIAS_IPA_BLOCK - 1))?
        .max(ALIAS_IPA_BLOCK);
    let base = alias_ipa_counter().fetch_add(block, Ordering::SeqCst);
    let limit = LINUX_ALIAS_IPA_BASE.checked_add(LINUX_ALIAS_IPA_SIZE)?;
    if base.checked_add(block)? > limit {
        return None; // arena exhausted
    }
    Some(base)
}

#[cfg(test)]
mod alias_ipa_tests {
    use super::*;

    #[test]
    fn alloc_is_monotonic_block_aligned_never_reused() {
        let a = alloc_alias_ipa(16384).expect("first");
        let b = alloc_alias_ipa(16384).expect("second");
        let c = alloc_alias_ipa(4 * 1024 * 1024).expect("3rd: 4 MiB spans two blocks");
        // distinct, strictly increasing, 2 MiB-aligned
        assert!(b > a && c > b);
        for x in [a, b, c] {
            assert_eq!(x % ALIAS_IPA_BLOCK, 0, "IPA {x:#x} not 2 MiB aligned");
        }
        // a 16 KiB map consumes one 2 MiB block; a 4 MiB map consumes two
        assert_eq!(b - a, ALIAS_IPA_BLOCK);
        assert_eq!(c - b, ALIAS_IPA_BLOCK); // b was a 16K map (one block)
        // all within the arena
        let top = LINUX_ALIAS_IPA_BASE + LINUX_ALIAS_IPA_SIZE;
        assert!(a >= LINUX_ALIAS_IPA_BASE && c < top);
    }
}

/// True if `va` must be served by the dynamic high-VA alias arena.
pub fn is_high_va(va: u64) -> bool {
    va >= LINUX_HIGH_VA_THRESHOLD
}

/// The IPA that `hv_vm_map` should use for a guest VA. Identity everywhere
/// except the Rosetta window, which is aliased down to [`LINUX_ROSETTA_IPA_BASE`]
/// (HVF's 40-bit IPA can't reach Rosetta's 2^47 link base). The guest's stage-1
/// page tables carry the matching VA→IPA translation (see
/// `stage1_identity_page_tables`).
pub fn ipa_for_va(va: u64) -> u64 {
    if is_rosetta_va(va) {
        LINUX_ROSETTA_IPA_BASE + (va - LINUX_ROSETTA_VA_BASE)
    } else {
        va
    }
}

#[derive(Debug, Clone, PartialEq, Eq, ::serde::Serialize)]
pub struct AddressSpace {
    arm_ring_first: carrick_guest_mem::ArmRingFirst,
    entry: u64,
    regions: Vec<MemoryRegion>,
    initial_stack_pointer: Option<u64>,
    /// When set, the HVF trap engine should start the vCPU at this guest
    /// physical address (the EL0 entry trampoline) and use `entry` as the
    /// user-mode ELR_EL1 target after the trampoline's `eret`.
    el0_trampoline_entry: Option<u64>,
    /// When set, the HVF trap engine should program VBAR_EL1 with this guest
    /// physical address. The matching memory region carries the AArch64
    /// vector page whose lower-EL synchronous slot re-traps to HVF via HVC.
    el1_vectors_base: Option<u64>,
    /// When set, the HVF trap engine should program TTBR0_EL1 with this
    /// guest physical address and turn on the stage-1 MMU. The matching
    /// region carries the identity-mapping page tables.
    stage1_page_tables_base: Option<u64>,
    #[serde(skip)]
    linux_auxv: Vec<LinuxAuxvEntry>,
    /// The exact serialized auxv byte image written to the guest stack at exec
    /// (type/value pairs through AT_NULL, with AT_RANDOM/PLATFORM/EXECFN patched
    /// to their real stack addresses). Mirrored to `/proc/self/auxv`. Empty
    /// until an initial stack is built.
    #[serde(skip)]
    linux_auxv_image: Vec<u8>,
    /// Page-granular read-only spans of the loaded ELF images (main binary +
    /// interpreter): the pages of their non-writable `PT_LOAD` segments. The
    /// merged host regions escalate perms (the HVF stage-2 quirk workaround),
    /// so guest-visible write protection for `.text`/`.rodata` is re-applied
    /// from these spans at the page-table leaf level:
    /// [`AddressSpace::with_stage1_page_tables`] bakes them into the aarch64
    /// stage-1 boot image; the x86 backends bake them into the PML4 via
    /// `plan_windows`/`build_pml4`. Empty for non-ELF images.
    #[serde(skip)]
    ro_spans: Vec<crate::elf::RoSpan>,
    /// Page-granular writable spans of the loaded ELF images (`.data`,
    /// `.bss`): read/write and non-executable unless an executable segment
    /// shares the page. Baked into the aarch64 stage-1 image next to
    /// [`AddressSpace::ro_spans`], so the merged region's execute permission
    /// never reaches a writable data page. Empty for non-ELF images.
    #[serde(skip)]
    rw_spans: Vec<crate::elf::RwSpan>,
    /// Exact guest file-backed PT_LOAD provenance used by Linux core NT_FILE.
    /// Runtime/anonymous executable regions never appear here.
    #[serde(skip)]
    file_mappings: Vec<AddressSpaceFileMapping>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressSpaceFileMapping {
    pub start: u64,
    pub end: u64,
    /// Offset in 4 KiB guest pages, matching NT_FILE's third column.
    pub file_page_offset: u64,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryRegionMetadata {
    pub start: carrick_guest_mem::GuestVa,
    pub end: carrick_guest_mem::GuestVa,
    pub perms: SegmentPerms,
    pub shared: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressSpaceMetadata {
    pub entry: carrick_guest_mem::GuestVa,
    pub initial_stack_pointer: carrick_guest_mem::GuestVa,
    pub linux_auxv_image: Vec<u8>,
    pub regions: Vec<MemoryRegionMetadata>,
    pub ro_spans: Vec<crate::elf::RoSpan>,
}

#[derive(Clone, Copy)]
enum LoadRegionShape {
    HvfMerged,
    PageAligned { page_size: u64 },
}

/// Immutable initialized window plus a lazily materialized compatibility prefix.
/// The cache is not part of the value: reading through the legacy slice API
/// must not change equality or detach a clone's initialized image.
#[derive(Debug, Clone)]
struct RegionPayload {
    offset: usize,
    initialized: std::sync::Arc<Vec<u8>>,
    prefix: std::sync::OnceLock<std::sync::Arc<Vec<u8>>>,
}

impl From<Vec<u8>> for RegionPayload {
    fn from(bytes: Vec<u8>) -> Self {
        Self {
            offset: 0,
            initialized: bytes.into(),
            prefix: std::sync::OnceLock::new(),
        }
    }
}

impl PartialEq for RegionPayload {
    fn eq(&self, other: &Self) -> bool {
        self.offset == other.offset && self.initialized == other.initialized
    }
}

impl Eq for RegionPayload {}

impl RegionPayload {
    fn initialized_at(offset: usize, bytes: Vec<u8>) -> Self {
        Self {
            offset,
            ..bytes.into()
        }
    }

    fn prefix(&self) -> &std::sync::Arc<Vec<u8>> {
        if self.offset == 0 {
            &self.initialized
        } else {
            self.prefix.get_or_init(|| {
                let mut bytes = vec![0; self.offset + self.initialized.len()];
                bytes[self.offset..].copy_from_slice(&self.initialized);
                bytes.into()
            })
        }
    }

    fn make_mut(&mut self) -> &mut Vec<u8> {
        if self.offset != 0 {
            self.initialized = std::sync::Arc::clone(self.prefix());
            self.offset = 0;
        }
        self.prefix.take();
        std::sync::Arc::make_mut(&mut self.initialized)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, ::serde::Serialize)]
pub struct MemoryRegion {
    pub start: u64,
    pub end: u64,
    pub perms: SegmentPerms,
    /// When true, this region's host backing is `MAP_SHARED` (kept shared
    /// across `fork(2)`, never snapshotted). Used for the boot-mapped shared
    /// aperture. All other regions are private.
    pub shared: bool,
    #[serde(skip)]
    bytes: RegionPayload,
}

impl MemoryRegion {
    pub fn len(&self) -> u64 {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    pub fn contains_range(&self, address: u64, length: usize) -> bool {
        let Ok(length) = u64::try_from(length) else {
            return false;
        };
        let Some(end) = address.checked_add(length) else {
            return false;
        };
        address >= self.start && end <= self.end
    }

    pub fn bytes(&self) -> &[u8] {
        self.bytes.prefix().as_slice()
    }

    /// Share this region's immutable payload without copying it.
    ///
    /// A later write through [`GuestMemory`] or [`AddressSpace::region_bytes_mut`]
    /// detaches the writer with copy-on-write semantics.
    pub fn shared_bytes(&self) -> std::sync::Arc<Vec<u8>> {
        std::sync::Arc::clone(self.bytes.prefix())
    }

    /// Initialized image window relative to the semantic region start.
    pub fn shared_initialized_bytes(&self) -> (u64, std::sync::Arc<Vec<u8>>) {
        (
            self.bytes.offset as u64,
            std::sync::Arc::clone(&self.bytes.initialized),
        )
    }

    /// Mutable access to a region's already-sized host backing.
    ///
    /// Callers may rewrite bytes but cannot resize the region, preserving the
    /// `start..end`/backing-length invariant enforced by `AddressSpace`.
    fn bytes_mut(&mut self) -> &mut [u8] {
        self.bytes.make_mut().as_mut_slice()
    }
}

#[derive(Debug, ::thiserror::Error)]
pub enum AddressSpaceError {
    #[error("failed to inspect ELF load plan: {0}")]
    Elf(#[from] ElfInspectError),
    #[error("failed to load ELF interpreter: {0}")]
    Interpreter(#[source] Box<AddressSpaceError>),
    #[error("stage-1 image cannot express the permission of 0x{start:x}..0x{end:x}: {reason}")]
    Stage1Protection {
        start: u64,
        end: u64,
        reason: String,
    },
    #[error("failed to read ELF bytes: {0}")]
    Io(#[from] std::io::Error),
    #[error(
        "the embedded EL1 image does not match this host's EL1 ABI ({0:?}); rebuild carrick so the image is rebuilt against the current carrick-el1-abi"
    )]
    El1ImageAbi(carrick_el1_abi::ImageAbiError),
    #[error(
        "ELF segment at 0x{virtual_address:x} has file size {file_size} greater than memory size {memory_size}"
    )]
    FileLargerThanMemory {
        virtual_address: u64,
        file_size: u64,
        memory_size: u64,
    },
    #[error("ELF segment at 0x{virtual_address:x} extends beyond the file")]
    SegmentBeyondFile { virtual_address: u64 },
    #[error(
        "memory region 0x{start:x}..0x{end:x} overlaps existing region 0x{other_start:x}..0x{other_end:x}"
    )]
    OverlappingRegion {
        start: u64,
        end: u64,
        other_start: u64,
        other_end: u64,
    },
    #[error("metadata memory region must have start before end, got 0x{start:x}..0x{end:x}")]
    InvalidMetadataRegion { start: u64, end: u64 },
    #[error(
        "metadata initial stack pointer 0x{stack_pointer:x} lies in {writable_region_count} writable regions, expected exactly one"
    )]
    MetadataStackPointerNotWritable {
        stack_pointer: u64,
        writable_region_count: usize,
    },
    #[error("metadata read-only span at 0x{start:x} is empty")]
    MetadataRoSpanEmpty { start: u64 },
    #[error("metadata read-only span 0x{start:x}..+0x{len:x} is not aligned to 4 KiB pages")]
    MetadataRoSpanUnaligned { start: u64, len: u64 },
    #[error("metadata read-only span at 0x{start:x} with size 0x{len:x} overflows")]
    MetadataRoSpanOverflow { start: u64, len: u64 },
    #[error("metadata read-only span 0x{start:x}..0x{end:x} is not contained in a readable region")]
    MetadataRoSpanNotReadable { start: u64, end: u64 },
    #[error("memory region at 0x{start:x} with size {size} overflows")]
    RegionOverflow { start: u64, size: u64 },
    #[error("memory region size {0} does not fit this host")]
    RegionTooLarge(u64),
    #[error("ELF initialized payload of {0} bytes exceeds the staging capacity")]
    LoadPayloadTooLarge(u64),
    #[error("initial stack at 0x{stack_top:x} with size {stack_size} overflows")]
    InitialStackOverflow { stack_top: u64, stack_size: u64 },
    #[error("initial stack string contains a nul byte: {0}")]
    InitialStackStringContainsNul(String),
    #[error("initial Linux stack does not fit in {stack_size} bytes")]
    InitialStackTooLarge { stack_size: u64 },
}

impl AddressSpace {
    /// Attach the resolved ARM aperture policy to this boot image.
    pub fn with_arm_ring_first(mut self, policy: carrick_guest_mem::ArmRingFirst) -> Self {
        self.arm_ring_first = policy;
        self
    }

    pub fn arm_ring_first(&self) -> carrick_guest_mem::ArmRingFirst {
        self.arm_ring_first
    }

    pub fn load_elf(path: impl AsRef<Path>) -> Result<Self, AddressSpaceError> {
        // EM_AARCH64 = 183 — the default aarch64 path; byte-identical to the
        // previous unconditional implementation.
        use goblin::elf::header::EM_AARCH64;
        Self::load_elf_for(path, EM_AARCH64)
    }

    /// Load a guest ELF image from `path`, accepting only the given `machine`
    /// type (`EM_AARCH64 = 183`, `EM_X86_64 = 62` per elf(5)/psABI §4.1).
    /// The bhyve x86_64 backend calls this with `X8664GuestArch::elf_machine()`
    /// (= 62). All existing callers continue to use [`AddressSpace::load_elf`] which
    /// delegates here with `EM_AARCH64` — the aarch64 path is byte-identical.
    pub fn load_elf_for(path: impl AsRef<Path>, machine: u16) -> Result<Self, AddressSpaceError> {
        let path = path.as_ref();
        let plan = plan_elf_load_for(path, machine)?;
        let file = ::std::fs::read(path)?;
        Ok(
            Self::load_elf_segments_with_interpreter(&file, plan, machine, &|p| {
                ::std::fs::read(p).ok()
            })?
            .with_main_file_path(path.to_string_lossy()),
        )
    }

    pub fn load_elf_bytes(bytes: &[u8]) -> Result<Self, AddressSpaceError> {
        let plan = plan_elf_load_bytes(bytes)?;
        Self::load_elf_segments(bytes, plan)
    }

    /// Load a main-binary image from already-read bytes, resolving its
    /// PT_INTERP — if any — through `read_interp` (the dispatcher's
    /// overlay-first reader). This lets `execve` run a binary the guest
    /// created in the writable overlay (a downloaded/extracted binary,
    /// `/tmp/p`, a dpkg-unpacked ELF) AND load its interpreter from the
    /// materialised host disk, with no dependence on the in-memory rootfs
    /// layer (which `--fs host` drops after seeding). A static binary (no
    /// PT_INTERP) loads directly.
    pub fn load_elf_bytes_with_reader(
        file: &[u8],
        read_interp: &dyn Fn(&str) -> Option<Vec<u8>>,
    ) -> Result<Self, AddressSpaceError> {
        use goblin::elf::header::EM_AARCH64;
        Self::load_elf_bytes_with_reader_for(file, read_interp, EM_AARCH64)
    }

    /// Like [`AddressSpace::load_elf_bytes_with_reader`] but places an ET_DYN
    /// main executable at `pie_base` instead of the default guest PIE base.
    pub fn load_elf_bytes_with_reader_at_pie_base(
        file: &[u8],
        read_interp: &dyn Fn(&str) -> Option<Vec<u8>>,
        pie_base: u64,
    ) -> Result<Self, AddressSpaceError> {
        use goblin::elf::header::EM_AARCH64;
        Self::load_elf_bytes_with_reader_for_at_pie_base(file, read_interp, EM_AARCH64, pie_base)
    }

    /// Like [`AddressSpace::load_elf_bytes_with_reader_at_pie_base`] but omits
    /// Carrick's pre-mapped runtime windows (heap, mmap arena, signal
    /// trampoline, and apertures).
    pub fn load_elf_bytes_with_reader_at_pie_base_without_runtime_regions(
        file: &[u8],
        read_interp: &dyn Fn(&str) -> Option<Vec<u8>>,
        pie_base: u64,
        mapping_page_size: u64,
    ) -> Result<Self, AddressSpaceError> {
        use goblin::elf::header::EM_AARCH64;
        let mut plan = plan_elf_load_bytes_for(file, EM_AARCH64)?;
        if plan.e_type == ElfType::Dyn {
            plan = plan.with_load_bias(pie_base);
        }
        Self::load_elf_segments_with_interpreter_and_runtime_regions(
            file,
            plan,
            EM_AARCH64,
            read_interp,
            false,
            LoadRegionShape::PageAligned {
                page_size: mapping_page_size,
            },
        )
    }

    /// Like [`AddressSpace::load_elf_bytes_with_reader`] but accepts only the given `machine`
    /// type (`EM_X86_64 = 62`, `EM_AARCH64 = 183` per elf(5)/psABI §4.1) — the
    /// execve image builder on the x86_64 lanes (KVM-x86 / bhyve) passes
    /// `X8664GuestArch::elf_machine()` so an x86_64 ELF is not rejected as an
    /// aarch64-machine mismatch. [`AddressSpace::load_elf_bytes_with_reader`] delegates here
    /// with `EM_AARCH64`, preserving byte-identical behaviour for the aarch64
    /// lane.
    pub fn load_elf_bytes_with_reader_for(
        file: &[u8],
        read_interp: &dyn Fn(&str) -> Option<Vec<u8>>,
        machine: u16,
    ) -> Result<Self, AddressSpaceError> {
        Self::load_elf_bytes_with_reader_for_at_pie_base(
            file,
            read_interp,
            machine,
            crate::elf::LINUX_PIE_DEFAULT_BASE,
        )
    }

    /// Like [`AddressSpace::load_elf_bytes_with_reader_for`] but places an
    /// ET_DYN main executable at `pie_base`. ET_EXEC addresses are left
    /// untouched.
    pub fn load_elf_bytes_with_reader_for_at_pie_base(
        file: &[u8],
        read_interp: &dyn Fn(&str) -> Option<Vec<u8>>,
        machine: u16,
        pie_base: u64,
    ) -> Result<Self, AddressSpaceError> {
        let mut plan = plan_elf_load_bytes_for(file, machine)?;
        if plan.e_type == ElfType::Dyn {
            plan = plan.with_load_bias(pie_base);
        }
        Self::load_elf_segments_with_interpreter_and_runtime_regions(
            file,
            plan,
            machine,
            read_interp,
            true,
            LoadRegionShape::HvfMerged,
        )
    }

    fn load_elf_segments(file: &[u8], plan: LoadPlan) -> Result<Self, AddressSpaceError> {
        let linux_auxv = linux_auxv_from_load_plan(&plan, None);
        let ro_spans = crate::elf::ro_page_spans(&plan);
        let rw_spans = crate::elf::rw_page_spans(&plan);
        let file_mappings = file_mappings_from_load_plan(&plan, "");
        let mut regions = regions_from_load_plan(file, &plan)?;
        regions.extend(linux_runtime_regions()?);

        let mut image = Self::from_regions(plan.entry, regions)?;
        image.linux_auxv = linux_auxv;
        image.ro_spans = ro_spans;
        image.rw_spans = rw_spans;
        image.file_mappings = file_mappings;
        Ok(image)
    }

    fn load_elf_segments_with_interpreter(
        file: &[u8],
        plan: LoadPlan,
        machine: u16,
        read_interp: &dyn Fn(&str) -> Option<Vec<u8>>,
    ) -> Result<Self, AddressSpaceError> {
        Self::load_elf_segments_with_interpreter_and_runtime_regions(
            file,
            plan,
            machine,
            read_interp,
            true,
            LoadRegionShape::HvfMerged,
        )
    }

    fn load_elf_segments_with_interpreter_and_runtime_regions(
        file: &[u8],
        plan: LoadPlan,
        machine: u16,
        read_interp: &dyn Fn(&str) -> Option<Vec<u8>>,
        include_runtime_regions: bool,
        shape: LoadRegionShape,
    ) -> Result<Self, AddressSpaceError> {
        let program =
            crate::elf::ElfProgram::resolve(file, plan, machine, read_interp).map_err(|error| {
                match error {
                    ElfInspectError::Interpreter(cause) => {
                        AddressSpaceError::Interpreter(Box::new(AddressSpaceError::Elf(*cause)))
                    }
                    ElfInspectError::Io(cause) => AddressSpaceError::Io(cause),
                    cause => AddressSpaceError::Elf(cause),
                }
            })?;
        let plan = &program.executable;
        let mut file_mappings = file_mappings_from_load_plan(plan, "");
        let mut regions = regions_from_load_plan_with_shape(file, plan, shape)?;
        let mut ro_spans = crate::elf::ro_page_spans(plan);
        let mut rw_spans = crate::elf::rw_page_spans(plan);

        if let Some(interpreter) = &program.interpreter {
            let interpreter_plan = &interpreter.plan;
            file_mappings.extend(file_mappings_from_load_plan(
                interpreter_plan,
                &interpreter.path,
            ));
            ro_spans.extend(crate::elf::ro_page_spans(interpreter_plan));
            rw_spans.extend(crate::elf::rw_page_spans(interpreter_plan));
            regions.extend(
                regions_from_load_plan_with_shape(&interpreter.bytes, interpreter_plan, shape)
                    .map_err(|error| AddressSpaceError::Interpreter(Box::new(error)))?,
            );
        }
        if include_runtime_regions {
            regions.extend(linux_runtime_regions()?);
        }

        let linux_auxv = linux_auxv_from_load_plan(plan, program.interpreter_base());
        let mut image = Self::from_regions(program.entry(), regions)?;
        image.linux_auxv = linux_auxv;
        image.ro_spans = ro_spans;
        image.rw_spans = rw_spans;
        image.file_mappings = file_mappings;
        Ok(image)
    }

    pub fn from_segments<I>(entry: u64, segments: I) -> Result<Self, AddressSpaceError>
    where
        I: IntoIterator<Item = (u64, SegmentPerms, Vec<u8>, u64)>,
    {
        let mut regions = Vec::new();
        for (start, perms, file_bytes, memory_size) in segments {
            if u64::try_from(file_bytes.len()).unwrap_or(u64::MAX) > memory_size {
                return Err(AddressSpaceError::FileLargerThanMemory {
                    virtual_address: start,
                    file_size: file_bytes.len() as u64,
                    memory_size,
                });
            }
            let memory_len = usize::try_from(memory_size)
                .map_err(|_| AddressSpaceError::RegionTooLarge(memory_size))?;
            let mut bytes = vec![0; memory_len];
            bytes[..file_bytes.len()].copy_from_slice(&file_bytes);
            let end = start
                .checked_add(memory_size)
                .ok_or(AddressSpaceError::RegionOverflow {
                    start,
                    size: memory_size,
                })?;
            regions.push(MemoryRegion {
                start,
                end,
                perms,
                shared: false,
                bytes: bytes.into(),
            });
        }
        Self::from_regions(entry, regions)
    }

    pub fn from_regions(
        entry: u64,
        mut regions: Vec<MemoryRegion>,
    ) -> Result<Self, AddressSpaceError> {
        regions.sort_by_key(|region| region.start);
        for pair in regions.windows(2) {
            let left = &pair[0];
            let right = &pair[1];
            if left.end > right.start {
                return Err(AddressSpaceError::OverlappingRegion {
                    start: right.start,
                    end: right.end,
                    other_start: left.start,
                    other_end: left.end,
                });
            }
        }
        Ok(Self {
            arm_ring_first: Default::default(),
            entry,
            regions,
            initial_stack_pointer: None,
            el0_trampoline_entry: None,
            el1_vectors_base: None,
            stage1_page_tables_base: None,
            linux_auxv: Vec::new(),
            linux_auxv_image: Vec::new(),
            ro_spans: Vec::new(),
            rw_spans: Vec::new(),
            file_mappings: Vec::new(),
        })
    }

    pub fn from_metadata(metadata: AddressSpaceMetadata) -> Result<Self, AddressSpaceError> {
        const PAGE_SIZE: u64 = 0x1000;

        let AddressSpaceMetadata {
            entry,
            initial_stack_pointer,
            linux_auxv_image,
            regions,
            ro_spans,
        } = metadata;

        let mut memory_regions = Vec::with_capacity(regions.len());
        for region in regions {
            let start = region.start.raw();
            let end = region.end.raw();
            if start >= end {
                return Err(AddressSpaceError::InvalidMetadataRegion { start, end });
            }
            memory_regions.push(MemoryRegion {
                start,
                end,
                perms: region.perms,
                shared: region.shared,
                bytes: Vec::new().into(),
            });
        }

        let mut image = Self::from_regions(entry.raw(), memory_regions)?;
        let stack_pointer = initial_stack_pointer.raw();
        let writable_region_count = image
            .regions
            .iter()
            .filter(|region| {
                region.perms.write && stack_pointer >= region.start && stack_pointer < region.end
            })
            .count();
        if writable_region_count != 1 {
            return Err(AddressSpaceError::MetadataStackPointerNotWritable {
                stack_pointer,
                writable_region_count,
            });
        }

        for span in &ro_spans {
            if span.len == 0 {
                return Err(AddressSpaceError::MetadataRoSpanEmpty { start: span.start });
            }
            if !span.start.is_multiple_of(PAGE_SIZE) || !span.len.is_multiple_of(PAGE_SIZE) {
                return Err(AddressSpaceError::MetadataRoSpanUnaligned {
                    start: span.start,
                    len: span.len,
                });
            }
            let end = span.start.checked_add(span.len).ok_or(
                AddressSpaceError::MetadataRoSpanOverflow {
                    start: span.start,
                    len: span.len,
                },
            )?;
            if !image
                .regions
                .iter()
                .any(|region| region.perms.read && span.start >= region.start && end <= region.end)
            {
                return Err(AddressSpaceError::MetadataRoSpanNotReadable {
                    start: span.start,
                    end,
                });
            }
        }

        image.initial_stack_pointer = Some(stack_pointer);
        image.linux_auxv_image = linux_auxv_image;
        image.ro_spans = ro_spans;
        Ok(image)
    }

    /// The exact serialized auxv byte image written to the guest stack, for
    /// `/proc/self/auxv`. Empty until an initial stack has been built.
    pub fn linux_auxv_image(&self) -> &[u8] {
        &self.linux_auxv_image
    }

    pub fn file_mappings(&self) -> &[AddressSpaceFileMapping] {
        &self.file_mappings
    }

    /// Bind the already-parsed main PT_LOAD records to the exact guest path.
    /// Interpreter mappings already carry their own PT_INTERP path.
    pub fn with_main_file_path(mut self, path: impl Into<String>) -> Self {
        let path = path.into();
        for mapping in &mut self.file_mappings {
            if mapping.path.is_empty() {
                mapping.path.clone_from(&path);
            }
        }
        self
    }

    pub fn with_vdso_auxv(mut self, enabled: bool) -> Self {
        if !enabled {
            self.linux_auxv
                .retain(|entry| entry.a_type != crate::linux_abi::LINUX_AT_SYSINFO_EHDR);
            self.linux_auxv_image.clear();
        }
        self
    }

    /// Remove backend-unsafe AArch64 capabilities before serializing auxv.
    pub fn without_auxv_hwcap(mut self, capabilities: crate::linux_abi::LinuxAarch64Hwcap) -> Self {
        for entry in &mut self.linux_auxv {
            if entry.a_type == LINUX_AT_HWCAP {
                let advertised = crate::linux_abi::LinuxAarch64Hwcap::from_bits_retain(entry.a_val);
                *entry = LinuxAuxvEntry::new(LINUX_AT_HWCAP, (advertised - capabilities).bits());
            }
        }
        self.linux_auxv_image.clear();
        self
    }

    /// Ensure an `AT_BASE` auxv entry is present (replacing any existing one).
    ///
    /// Used for the Rosetta redirect of a *dynamic* x86_64 target: carrick loads
    /// Apple's static `rosetta` interpreter as the image, so the auxv it builds
    /// describes a static binary and omits AT_BASE. Apple's Rosetta then builds
    /// the inner x86 auxv for the translated program by *forwarding* its own
    /// auxv's entry set — overwriting the AT_BASE *value* with the real load base
    /// of the x86 dynamic linker (ld-musl / ld-linux) it maps, but only EMITTING
    /// the entry at all when one is present to forward. Without AT_BASE musl's
    /// dynamic linker takes its "invoked as a command" path and dereferences a
    /// null pointer (glibc's ld self-locates, so it tolerated the gap — which is
    /// why glibc-dynamic worked but musl-dynamic crashed). The `base` value here
    /// is a placeholder that Rosetta overwrites; it only needs the slot present.
    pub fn with_auxv_base(mut self, base: u64) -> Self {
        self.linux_auxv
            .retain(|entry| entry.a_type != crate::linux_abi::LINUX_AT_BASE);
        self.linux_auxv
            .push(LinuxAuxvEntry::new(crate::linux_abi::LINUX_AT_BASE, base));
        self.linux_auxv_image.clear();
        self
    }

    pub fn with_linux_initial_stack_page_size<A, E>(
        mut self,
        argv: A,
        env: E,
        linux_page_size: u64,
    ) -> Result<Self, AddressSpaceError>
    where
        A: IntoIterator,
        A::Item: AsRef<[u8]>,
        E: IntoIterator,
        E::Item: AsRef<[u8]>,
    {
        self.set_linux_auxv_page_size(linux_page_size);
        self.with_linux_initial_stack(argv, env)
    }

    pub fn with_linux_initial_stack_execfn_page_size<A, E>(
        mut self,
        argv: A,
        env: E,
        execfn: &[u8],
        linux_page_size: u64,
    ) -> Result<Self, AddressSpaceError>
    where
        A: IntoIterator,
        A::Item: AsRef<[u8]>,
        E: IntoIterator,
        E::Item: AsRef<[u8]>,
    {
        self.set_linux_auxv_page_size(linux_page_size);
        self.with_linux_initial_stack_execfn(argv, env, execfn)
    }

    fn set_linux_auxv_page_size(&mut self, linux_page_size: u64) {
        for entry in &mut self.linux_auxv {
            if entry.a_type == LINUX_AT_PAGESZ {
                *entry = LinuxAuxvEntry::new(LINUX_AT_PAGESZ, linux_page_size);
                self.linux_auxv_image.clear();
                return;
            }
        }
        self.linux_auxv
            .push(LinuxAuxvEntry::new(LINUX_AT_PAGESZ, linux_page_size));
        self.linux_auxv_image.clear();
    }

    pub fn entry(&self) -> u64 {
        self.entry
    }

    pub fn regions(&self) -> &[MemoryRegion] {
        &self.regions
    }

    /// Mutable access to one existing region's fixed-size backing for pre-map
    /// transforms. Bounds, ordering, and permissions stay encapsulated.
    pub fn region_bytes_mut(&mut self, index: usize) -> Option<&mut [u8]> {
        self.regions.get_mut(index).map(MemoryRegion::bytes_mut)
    }

    /// Append one fully-backed region while preserving all loaded-image
    /// metadata (stack, auxv, runtime entry points, and read-only spans).
    pub fn with_region_bytes(
        self,
        start: u64,
        perms: SegmentPerms,
        shared: bool,
        bytes: Vec<u8>,
    ) -> Result<Self, AddressSpaceError> {
        let size =
            u64::try_from(bytes.len()).map_err(|_| AddressSpaceError::RegionTooLarge(u64::MAX))?;
        let end = start
            .checked_add(size)
            .ok_or(AddressSpaceError::RegionOverflow { start, size })?;
        let region = MemoryRegion {
            start,
            end,
            perms,
            shared,
            bytes: bytes.into(),
        };

        let AddressSpace {
            arm_ring_first,
            entry,
            regions,
            initial_stack_pointer,
            el0_trampoline_entry,
            el1_vectors_base,
            stage1_page_tables_base,
            linux_auxv,
            linux_auxv_image,
            ro_spans,
            rw_spans,
            file_mappings,
            ..
        } = self;
        let mut image = Self::from_regions(entry, regions.into_iter().chain([region]).collect())?;
        image.arm_ring_first = arm_ring_first;
        image.initial_stack_pointer = initial_stack_pointer;
        image.el0_trampoline_entry = el0_trampoline_entry;
        image.el1_vectors_base = el1_vectors_base;
        image.stage1_page_tables_base = stage1_page_tables_base;
        image.linux_auxv = linux_auxv;
        image.linux_auxv_image = linux_auxv_image;
        image.ro_spans = ro_spans;
        image.rw_spans = rw_spans;
        image.file_mappings = file_mappings;
        Ok(image)
    }

    /// Page-granular read-only spans of the loaded ELF images (non-writable
    /// `PT_LOAD` pages). The x86 backends bake these into the PML4 leaves
    /// (`plan_windows` → `build_pml4`); the aarch64 stage-1 boot image bakes
    /// them in [`AddressSpace::with_stage1_page_tables`].
    pub fn ro_spans(&self) -> &[crate::elf::RoSpan] {
        &self.ro_spans
    }

    /// Page-granular writable spans of the loaded ELF images; see the field.
    pub fn rw_spans(&self) -> &[crate::elf::RwSpan] {
        &self.rw_spans
    }

    pub fn initial_stack_pointer(&self) -> Option<u64> {
        self.initial_stack_pointer
    }

    /// When set, the trap engine should boot the vCPU at this guest physical
    /// address (the EL0 entry trampoline) instead of `entry()`. The real user
    /// entry remains in `entry()` and is wired into ELR_EL1 so the trampoline
    /// `eret` lands the vCPU at user code in EL0t.
    pub fn el0_trampoline_entry(&self) -> Option<u64> {
        self.el0_trampoline_entry
    }

    /// When set, the trap engine should program VBAR_EL1 with this guest
    /// physical address so EL0 SVC traps are routed through our vector page.
    pub fn el1_vectors_base(&self) -> Option<u64> {
        self.el1_vectors_base
    }

    /// When set, the trap engine should program TTBR0_EL1 with this guest
    /// physical address and turn on the stage-1 MMU (SCTLR_EL1.M=1) so EL0
    /// data accesses are tagged Normal cacheable (required for `ldaxr`).
    pub fn stage1_page_tables_base(&self) -> Option<u64> {
        self.stage1_page_tables_base
    }

    /// Append the EL0 entry trampoline region. The trampoline is a single
    /// page containing one `eret` instruction at offset 0. The vCPU starts
    /// here at EL1h with SPSR_EL1 staged for EL0t, so the first instruction
    /// drops the guest to EL0 with PC = user entry.
    pub fn with_el0_trampoline(self) -> Result<Self, AddressSpaceError> {
        self.with_el0_trampoline_bytes(el0_trampoline_bytes())
    }

    /// Same, with caller-supplied trampoline machine code (the per-ISA bytes
    /// come from `GuestArch::entry_trampoline_bytes` above the seam; this
    /// builder is ISA-agnostic).
    pub fn with_el0_trampoline_bytes(self, bytes: Vec<u8>) -> Result<Self, AddressSpaceError> {
        let start = LINUX_EL0_TRAMPOLINE_BASE;
        let end = start.checked_add(LINUX_EL0_TRAMPOLINE_SIZE).ok_or(
            AddressSpaceError::RegionOverflow {
                start,
                size: LINUX_EL0_TRAMPOLINE_SIZE,
            },
        )?;
        let region = MemoryRegion {
            start,
            end,
            perms: SegmentPerms {
                read: true,
                write: false,
                execute: true,
            },
            shared: false,
            bytes: bytes.into(),
        };

        // Reconstruct via `from_regions` so the overlap check still runs.
        let AddressSpace {
            arm_ring_first,
            entry,
            regions,
            initial_stack_pointer,
            linux_auxv,
            linux_auxv_image,
            el1_vectors_base,
            stage1_page_tables_base,
            ro_spans,
            rw_spans,
            file_mappings,
            ..
        } = self;
        let mut image = Self::from_regions(entry, regions.into_iter().chain([region]).collect())?;
        image.arm_ring_first = arm_ring_first;
        image.initial_stack_pointer = initial_stack_pointer;
        image.linux_auxv = linux_auxv;
        // Preserve the serialized auxv image (/proc/self/auxv); `..` above drops
        // it, and on the boot path this runs after with_linux_initial_stack built
        // it (Ubuntu 26.04 uutils read /proc/self/auxv and NULL-deref'd on empty).
        image.linux_auxv_image = linux_auxv_image;
        image.el0_trampoline_entry = Some(LINUX_EL0_TRAMPOLINE_BASE);
        image.el1_vectors_base = el1_vectors_base;
        image.stage1_page_tables_base = stage1_page_tables_base;
        image.ro_spans = ro_spans;
        image.rw_spans = rw_spans;
        image.file_mappings = file_mappings;
        Ok(image)
    }

    /// Append the EL1 exception vector page. Each 0x80-byte slot is either:
    /// * the "Lower EL using AArch64, synchronous" slot at offset 0x400,
    ///   which executes `hvc #2; eret` so the EL0 `svc #0` is forwarded to
    ///   HVF as an HVC trap (`EC = 0x16`) that the host dispatches like a
    ///   normal syscall; or
    /// * any other slot, which executes a bare `eret` so a spurious
    ///   exception just returns to wherever it came from instead of
    ///   crashing on an unmapped vector fetch.
    pub fn with_el1_vectors(self) -> Result<Self, AddressSpaceError> {
        self.with_el1_vectors_from_bytes(el1_vectors_bytes())
    }

    /// Like [`with_el1_vectors`](Self::with_el1_vectors) but installs the
    /// syscall-shim dispatcher ([`el1_vectors_bytes_shim`]) at the sync slot, so
    /// the [`IDENTITY_SYSCALLS`] are serviced at EL1 with no VM exit. Pair it
    /// with [`with_identity_page`](Self::with_identity_page) (the data the
    /// dispatcher reads). Behaviour for every non-intercepted syscall is
    /// identical to the legacy vectors.
    pub fn with_el1_vectors_shim(self) -> Result<Self, AddressSpaceError> {
        self.with_el1_vectors_from_bytes(el1_vectors_bytes_shim())
    }

    /// Install the identity shim plus the opt-in carrier descriptor-ceiling
    /// fstat/close guard, with the control page that guard reads.
    pub fn with_el1_vectors_shim_fd_ceiling(self) -> Result<Self, AddressSpaceError> {
        self.with_el1_vectors_from_bytes(el1_vectors_bytes_shim_fd_ceiling())?
            .with_fd_ceiling_control()
    }

    pub fn with_el1_vectors_mailbox(
        self,
        identity_fast_path: bool,
    ) -> Result<Self, AddressSpaceError> {
        let image =
            self.with_el1_vectors_from_bytes(el1_vectors_bytes_mailbox(identity_fast_path))?;
        if el1_kernel_enabled() {
            image.with_el1_region()
        } else {
            Ok(image)
        }
    }

    /// Install mailbox vectors without an in-guest EL1 kernel region so every
    /// `svc #0` traps directly through the mailbox into host dispatch.
    pub fn with_el1_vectors_mailbox_only(self, irq: El1IrqMode) -> Result<Self, AddressSpaceError> {
        self.with_el1_vectors_from_bytes(el1_vectors_bytes_mailbox_irq(false, false, false, irq))
    }

    /// Install mailbox vectors with the opt-in carrier descriptor-ceiling
    /// fstat/close guard and the control page it reads. Separate from the
    /// universal mailbox builder because minimal and non-HVF images map no
    /// control page; a ceiling vector never exists without one.
    pub fn with_el1_vectors_mailbox_fd_ceiling(
        self,
        identity_fast_path: bool,
    ) -> Result<Self, AddressSpaceError> {
        let image = self
            .with_el1_vectors_from_bytes(el1_vectors_bytes_mailbox_fd_ceiling(identity_fast_path))?
            .with_fd_ceiling_control()?;
        if el1_kernel_enabled() {
            image.with_el1_region()
        } else {
            Ok(image)
        }
    }

    /// Construct the mailbox-vector image with the dormant raw-clock transport.
    /// Callers must keep [`IDENTITY_OFF_CLOCK_GATE`] zero until MM-owned policy,
    /// asynchronous-exit normalization, accounting, and mapping protection are
    /// installed. The ordinary production builders above deliberately omit the
    /// stub until those prerequisites are complete.
    pub fn with_el1_vectors_mailbox_clock(
        self,
        identity_fast_path: bool,
        fd_ceiling: bool,
        irq: El1IrqMode,
    ) -> Result<Self, AddressSpaceError> {
        let image = self.with_mailbox_vectors(
            el1_vectors_bytes_mailbox_clock(identity_fast_path, fd_ceiling, irq),
            identity_fast_path,
        )?;
        // A ceiling vector reads the control page: the two are one install.
        if fd_ceiling {
            image.with_fd_ceiling_control()
        } else {
            Ok(image)
        }
    }

    fn with_mailbox_vectors(
        self,
        bytes: Vec<u8>,
        clock_stub: bool,
    ) -> Result<Self, AddressSpaceError> {
        let mut image = self.with_el1_vectors_from_bytes(bytes)?;
        if clock_stub {
            // RX in both the host mapping and generated stage-1 permissions.
            // Runtime must additionally reserve this range against guest MM
            // mutation before enabling the currently zero clock-domain gate.
            let region = el1_clock::region();
            if let Some(existing) = image
                .regions
                .iter()
                .find(|r| r.start < region.end && region.start < r.end)
            {
                return Err(AddressSpaceError::OverlappingRegion {
                    start: region.start,
                    end: region.end,
                    other_start: existing.start,
                    other_end: existing.end,
                });
            }
            image.regions.push(region);
            image.regions.sort_by_key(|r| r.start);
        }
        if el1_kernel_enabled() {
            image = image.with_el1_region()?;
        }
        Ok(image)
    }

    /// Install the in-guest EL1 kernel image region.
    pub fn with_el1_region(self) -> Result<Self, AddressSpaceError> {
        assert!(
            carrick_el1_image::IMAGE.len() as u64 <= LINUX_EL1_IMAGE_SIZE.raw(),
            "EL1 image overlaps reserved counter/service-table storage"
        );
        // A stale image once served nothing, silently: refuse one built
        // against a different layout of the shared records.
        carrick_el1_abi::check_image_abi(carrick_el1_image::IMAGE)
            .map_err(AddressSpaceError::El1ImageAbi)?;
        let start = LINUX_EL1_KERNEL_BASE;
        let size = LINUX_EL1_KERNEL_SIZE;
        let end = start
            .checked_add(size)
            .ok_or(AddressSpaceError::RegionOverflow { start, size })?;
        // The image, then the maintenance root's stack-arena tables in the
        // counters area (the rest of the region starts zeroed).
        let tables = carrick_el1_abi::EL1_STACK_GUARD_TABLES_OFFSET as usize;
        let mut bytes = carrick_el1_image::IMAGE.to_vec();
        bytes.resize(tables, 0);
        bytes.extend_from_slice(&el1_stack_guard_tables());
        let region = MemoryRegion {
            start,
            end,
            perms: SegmentPerms {
                read: true,
                write: true,
                execute: true,
            },
            shared: true,
            bytes: bytes.into(),
        };
        let AddressSpace {
            arm_ring_first,
            entry,
            regions,
            initial_stack_pointer,
            linux_auxv,
            linux_auxv_image,
            el0_trampoline_entry,
            el1_vectors_base,
            stage1_page_tables_base,
            ro_spans,
            rw_spans,
            file_mappings,
            ..
        } = self;
        let mut image = Self::from_regions(entry, regions.into_iter().chain([region]).collect())?;
        image.arm_ring_first = arm_ring_first;
        image.initial_stack_pointer = initial_stack_pointer;
        image.linux_auxv = linux_auxv;
        image.linux_auxv_image = linux_auxv_image;
        image.el0_trampoline_entry = el0_trampoline_entry;
        image.el1_vectors_base = el1_vectors_base;
        image.stage1_page_tables_base = stage1_page_tables_base;
        image.ro_spans = ro_spans;
        image.rw_spans = rw_spans;
        image.file_mappings = file_mappings;
        Ok(image)
    }

    fn with_el1_vectors_from_bytes(self, bytes: Vec<u8>) -> Result<Self, AddressSpaceError> {
        let start = LINUX_EL1_VECTORS_BASE;
        let end =
            start
                .checked_add(LINUX_EL1_VECTORS_SIZE)
                .ok_or(AddressSpaceError::RegionOverflow {
                    start,
                    size: LINUX_EL1_VECTORS_SIZE,
                })?;
        let region = MemoryRegion {
            start,
            end,
            perms: SegmentPerms {
                read: true,
                write: false,
                execute: true,
            },
            shared: false,
            bytes: bytes.into(),
        };

        let AddressSpace {
            arm_ring_first,
            entry,
            regions,
            initial_stack_pointer,
            linux_auxv,
            linux_auxv_image,
            el0_trampoline_entry,
            stage1_page_tables_base,
            ro_spans,
            rw_spans,
            file_mappings,
            ..
        } = self;
        let mut image = Self::from_regions(entry, regions.into_iter().chain([region]).collect())?;
        image.arm_ring_first = arm_ring_first;
        image.initial_stack_pointer = initial_stack_pointer;
        image.linux_auxv = linux_auxv;
        image.linux_auxv_image = linux_auxv_image; // preserve /proc/self/auxv (`..` drops it)
        image.el0_trampoline_entry = el0_trampoline_entry;
        image.el1_vectors_base = Some(LINUX_EL1_VECTORS_BASE);
        image.stage1_page_tables_base = stage1_page_tables_base;
        image.ro_spans = ro_spans;
        image.rw_spans = rw_spans;
        image.file_mappings = file_mappings;
        Ok(image)
    }

    /// Append the per-process identity data page (zero-filled; the host stamps
    /// pid/uid/gid into it). It lives in the kernel hole so the EL1 shim
    /// dispatcher can read it under `PSTATE.PAN=1`. `shared:false`, so fork takes
    /// a private snapshot and the child re-stamps.
    ///
    /// `write:true` marks the *host*-visible mapping writable so the runtime can
    /// stamp it through the named `GuestMemory::write_carrick_identity` venue.
    /// It is not a Linux user VMA: the kernel hole's first 2 MiB block is
    /// mapped AP=00 (EL1 RW, no EL0) by `stage1_identity_page_tables`.
    /// Owner publication authenticates the exact MM and live translation;
    /// ordinary user copyout must not acquire authority over this window.
    pub fn with_identity_page(self) -> Result<Self, AddressSpaceError> {
        let start = LINUX_IDENTITY_PAGE_BASE;
        let end = start.checked_add(LINUX_IDENTITY_PAGE_SIZE).ok_or(
            AddressSpaceError::RegionOverflow {
                start,
                size: LINUX_IDENTITY_PAGE_SIZE,
            },
        )?;
        let region = MemoryRegion {
            start,
            end,
            perms: SegmentPerms {
                read: true,
                write: true,
                execute: false,
            },
            shared: false,
            bytes: vec![0u8; LINUX_IDENTITY_PAGE_SIZE as usize].into(),
        };

        let AddressSpace {
            arm_ring_first,
            entry,
            regions,
            initial_stack_pointer,
            linux_auxv,
            linux_auxv_image,
            el0_trampoline_entry,
            el1_vectors_base,
            stage1_page_tables_base,
            ro_spans,
            rw_spans,
            file_mappings,
            ..
        } = self;
        let mut image = Self::from_regions(entry, regions.into_iter().chain([region]).collect())?;
        image.arm_ring_first = arm_ring_first;
        image.initial_stack_pointer = initial_stack_pointer;
        image.linux_auxv = linux_auxv;
        image.linux_auxv_image = linux_auxv_image; // preserve /proc/self/auxv (`..` drops it)
        image.el0_trampoline_entry = el0_trampoline_entry;
        image.el1_vectors_base = el1_vectors_base;
        image.stage1_page_tables_base = stage1_page_tables_base;
        image.ro_spans = ro_spans;
        image.rw_spans = rw_spans;
        image.file_mappings = file_mappings;
        Ok(image)
    }

    pub fn with_syscall_mailbox_arena(self) -> Result<Self, AddressSpaceError> {
        let start = LINUX_SYSCALL_MAILBOX_BASE;
        let end = start.checked_add(LINUX_SYSCALL_MAILBOX_ARENA_SIZE).ok_or(
            AddressSpaceError::RegionOverflow {
                start,
                size: LINUX_SYSCALL_MAILBOX_ARENA_SIZE,
            },
        )?;
        let region = MemoryRegion {
            start,
            end,
            perms: SegmentPerms {
                read: true,
                write: true,
                execute: false,
            },
            shared: false,
            bytes: vec![0_u8; LINUX_SYSCALL_MAILBOX_ARENA_SIZE as usize].into(),
        };

        let AddressSpace {
            arm_ring_first,
            entry,
            regions,
            initial_stack_pointer,
            linux_auxv,
            linux_auxv_image,
            el0_trampoline_entry,
            el1_vectors_base,
            stage1_page_tables_base,
            ro_spans,
            rw_spans,
            file_mappings,
        } = self;
        let mut image = Self::from_regions(entry, regions.into_iter().chain([region]).collect())?;
        image.arm_ring_first = arm_ring_first;
        image.initial_stack_pointer = initial_stack_pointer;
        image.linux_auxv = linux_auxv;
        image.linux_auxv_image = linux_auxv_image;
        image.el0_trampoline_entry = el0_trampoline_entry;
        image.el1_vectors_base = el1_vectors_base;
        image.stage1_page_tables_base = stage1_page_tables_base;
        image.ro_spans = ro_spans;
        image.rw_spans = rw_spans;
        image.file_mappings = file_mappings;
        Ok(image)
    }

    /// Append the carrier-owned stage-1 maintenance root page tables region.
    pub fn with_carrier_maintenance_root(self) -> Result<Self, AddressSpaceError> {
        let start = LINUX_CARRIER_MAINT_ROOT_BASE;
        let end = start.checked_add(LINUX_CARRIER_MAINT_ROOT_SIZE).ok_or(
            AddressSpaceError::RegionOverflow {
                start,
                size: LINUX_CARRIER_MAINT_ROOT_SIZE,
            },
        )?;
        let region = MemoryRegion {
            start,
            end,
            perms: SegmentPerms {
                read: true,
                write: true,
                execute: false,
            },
            shared: false,
            bytes: stage1_carrier_maintenance_page_tables().into(),
        };

        let AddressSpace {
            arm_ring_first,
            entry,
            regions,
            initial_stack_pointer,
            linux_auxv,
            linux_auxv_image,
            el0_trampoline_entry,
            el1_vectors_base,
            stage1_page_tables_base,
            ro_spans,
            rw_spans,
            file_mappings,
        } = self;
        let mut image = Self::from_regions(entry, regions.into_iter().chain([region]).collect())?;
        image.arm_ring_first = arm_ring_first;
        image.initial_stack_pointer = initial_stack_pointer;
        image.linux_auxv = linux_auxv;
        image.linux_auxv_image = linux_auxv_image;
        image.el0_trampoline_entry = el0_trampoline_entry;
        image.el1_vectors_base = el1_vectors_base;
        image.stage1_page_tables_base = stage1_page_tables_base;
        image.ro_spans = ro_spans;
        image.rw_spans = rw_spans;
        image.file_mappings = file_mappings;
        Ok(image)
    }

    /// Append the carrier-global, host-published descriptor-ceiling page.
    pub fn with_fd_ceiling_control(self) -> Result<Self, AddressSpaceError> {
        let start = LINUX_FD_CEILING_CONTROL_BASE;
        let end = start.checked_add(LINUX_FD_CEILING_CONTROL_SIZE).ok_or(
            AddressSpaceError::RegionOverflow {
                start,
                size: LINUX_FD_CEILING_CONTROL_SIZE,
            },
        )?;
        let mut bytes = vec![0_u8; LINUX_FD_CEILING_CONTROL_SIZE as usize];
        bytes[LINUX_FD_CEILING_OFF_CEILING as usize..LINUX_FD_CEILING_OFF_CEILING as usize + 4]
            .copy_from_slice(&2_u32.to_le_bytes());
        bytes[LINUX_FD_CEILING_OFF_GATE as usize..LINUX_FD_CEILING_OFF_GATE as usize + 4]
            .copy_from_slice(&FD_CEILING_GATE_UNINITIALIZED.to_le_bytes());
        let region = MemoryRegion {
            start,
            end,
            // EL1 raises the ceiling word for ring-owned tables (#1398).
            perms: SegmentPerms {
                read: true,
                write: true,
                execute: false,
            },
            shared: false,
            bytes: bytes.into(),
        };

        let AddressSpace {
            arm_ring_first,
            entry,
            regions,
            initial_stack_pointer,
            linux_auxv,
            linux_auxv_image,
            el0_trampoline_entry,
            el1_vectors_base,
            stage1_page_tables_base,
            ro_spans,
            rw_spans,
            file_mappings,
        } = self;
        let mut image = Self::from_regions(entry, regions.into_iter().chain([region]).collect())?;
        image.arm_ring_first = arm_ring_first;
        image.initial_stack_pointer = initial_stack_pointer;
        image.linux_auxv = linux_auxv;
        image.linux_auxv_image = linux_auxv_image;
        image.el0_trampoline_entry = el0_trampoline_entry;
        image.el1_vectors_base = el1_vectors_base;
        image.stage1_page_tables_base = stage1_page_tables_base;
        image.ro_spans = ro_spans;
        image.rw_spans = rw_spans;
        image.file_mappings = file_mappings;
        Ok(image)
    }

    /// Append the stage-1 identity-mapping page tables region. The vCPU
    /// uses these so EL0/EL1 data accesses are tagged as Normal cacheable
    /// memory (required for `ldaxr`/`stlxr`).
    ///
    /// The loaded ELF images' read-only spans (`.text`/`.rodata` pages — see
    /// [`AddressSpace::ro_spans`]) are baked into the boot image here, BEFORE
    /// it is mapped or any vCPU runs (so no TLB maintenance is owed): a guest
    /// store to its own `.rodata` then takes a stage-1 permission fault →
    /// SIGSEGV/SEGV_ACCERR, exactly as on Linux. Coalescing is suppressed
    /// during the edit so the spare-table pool stays sequentially allocated —
    /// the runtime `PageTableManager` is later rebuilt from these live bytes
    /// and re-discovers its bump cursor from the last non-zero spare page.
    pub fn with_stage1_page_tables(self) -> Result<Self, AddressSpaceError> {
        self.with_stage1_page_tables_from(stage1_identity_page_tables(), UnownedUserSpace::Identity)
    }

    /// Append HVPatch's ASID-scoped stage-1 image.
    ///
    /// This has the same translation and protection layout as
    /// [`Self::with_stage1_page_tables`], but every terminal descriptor is nG
    /// so `TLBI ASIDE1IS` can retire the exact logical mm without flushing
    /// compatibility mappings or unrelated HVPatch ASIDs.
    ///
    /// Like every exec successor's image (#4238), the root's maps only what
    /// it owns: each EL0 address outside its regions and the windows this
    /// image builder appends is sealed PROT_NONE
    /// ([`seal_unowned_user_space`]), so an address Linux has nothing mapped
    /// at faults, and a later `mmap` there installs its own backing over a
    /// retained leaf instead of splitting a live identity block.
    pub fn with_hvpatch_stage1_page_tables(self) -> Result<Self, AddressSpaceError> {
        self.with_stage1_page_tables_from(stage1_hvpatch_page_tables(), UnownedUserSpace::Seal)
    }

    fn with_stage1_page_tables_from(
        self,
        initial_tables: Vec<u8>,
        unowned: UnownedUserSpace,
    ) -> Result<Self, AddressSpaceError> {
        let mut mgr = carrick_mmu_core::aarch64::PageTableManager::new(
            initial_tables,
            LINUX_PAGE_TABLES_BASE,
            AARCH64_LINUX_PAGE_TABLE_LAYOUT,
        );
        mgr.set_multi_vcpu(true); // no coalesce: keep spare allocation sequential
        apply_image_protections(&mut mgr, &self.regions, &self.ro_spans, &self.rw_spans)?;
        if unowned == UnownedUserSpace::Seal {
            let owned: Vec<(u64, u64)> = self
                .regions
                .iter()
                .map(|region| (region.start, region.end))
                .chain(HVPATCH_ROOT_APPENDED_WINDOWS)
                .collect();
            seal_unowned_user_space(&mut mgr, &owned).map_err(|error| {
                AddressSpaceError::Stage1Protection {
                    start: LINUX_NULL_GUARD_END,
                    end: LINUX_HIGH_VA_THRESHOLD,
                    reason: format!("seal unowned user space: {error:?}"),
                }
            })?;
        }
        let bytes = match mgr.into_bytes() {
            Ok(bytes) => bytes,
            Err(err) => {
                carrick_fatal!(
                    "mem::load_elf",
                    "failed to serialize stage-1 page tables: {err}"
                );
            }
        };
        let start = LINUX_PAGE_TABLES_BASE;
        let end =
            start
                .checked_add(LINUX_PAGE_TABLES_SIZE)
                .ok_or(AddressSpaceError::RegionOverflow {
                    start,
                    size: LINUX_PAGE_TABLES_SIZE,
                })?;
        let region = MemoryRegion {
            start,
            end,
            perms: SegmentPerms {
                read: true,
                write: false,
                execute: false,
            },
            shared: false,
            bytes: bytes.into(),
        };

        // The EL1 stage-1 maintenance trampoline lives in the same kernel hole
        // and is added alongside the page tables (both are EL1 stage-1
        // plumbing). Read+execute (EL1 fetch); never writable.
        let maint = MemoryRegion {
            start: LINUX_EL1_MAINT_BASE,
            end: LINUX_EL1_MAINT_BASE + LINUX_EL1_MAINT_SIZE,
            perms: SegmentPerms {
                read: true,
                write: false,
                execute: true,
            },
            shared: false,
            bytes: el1_maintenance_bytes().into(),
        };

        let AddressSpace {
            arm_ring_first,
            entry,
            regions,
            initial_stack_pointer,
            linux_auxv,
            linux_auxv_image,
            el0_trampoline_entry,
            el1_vectors_base,
            ro_spans,
            rw_spans,
            file_mappings,
            ..
        } = self;
        let mut image =
            Self::from_regions(entry, regions.into_iter().chain([region, maint]).collect())?;
        image.arm_ring_first = arm_ring_first;
        image.initial_stack_pointer = initial_stack_pointer;
        image.linux_auxv = linux_auxv;
        image.linux_auxv_image = linux_auxv_image; // preserve /proc/self/auxv (`..` drops it)
        image.el0_trampoline_entry = el0_trampoline_entry;
        image.el1_vectors_base = el1_vectors_base;
        image.stage1_page_tables_base = Some(LINUX_PAGE_TABLES_BASE);
        image.ro_spans = ro_spans;
        image.rw_spans = rw_spans;
        image.file_mappings = file_mappings;
        Ok(image)
    }

    /// Append the vDSO: a read-only `vvar` data page (carrick fills it with the
    /// clock parameters at boot) and the read+execute vDSO ELF page that the
    /// guest's libc/Go resolve `__kernel_clock_gettime` from. `AT_SYSINFO_EHDR`
    /// (added in `linux_auxv_from_load_plan`) points the guest at the ELF.
    pub fn with_vdso(self) -> Result<Self, AddressSpaceError> {
        self.with_vdso_bytes(crate::vdso::vdso_image_bytes())
    }

    pub fn with_vdso_without_getrandom(self) -> Result<Self, AddressSpaceError> {
        self.with_vdso_bytes(crate::vdso::vdso_image_bytes_without_getrandom())
    }

    pub fn with_vdso_without_fastpaths(self) -> Result<Self, AddressSpaceError> {
        self.with_vdso_bytes(crate::vdso::vdso_image_bytes_without_fastpaths())
    }

    pub fn with_vdso_clock_syscalls(self) -> Result<Self, AddressSpaceError> {
        self.with_vdso_bytes(crate::vdso::vdso_image_bytes_with_clock_syscalls())
    }

    /// ISA-agnostic vDSO entry point: installs the caller-supplied vDSO ELF
    /// image (per-ISA bytes come from `GuestArch::vdso_bytes` above the seam)
    /// plus the zero-filled vvar page. `with_vdso` and the debug variants
    /// above delegate here with the aarch64 builders.
    pub fn with_vdso_bytes(self, vdso_bytes: Vec<u8>) -> Result<Self, AddressSpaceError> {
        self.with_vdso_bytes_at(
            vdso_bytes,
            crate::vdso::LINUX_VVAR_BASE,
            crate::vdso::LINUX_VDSO_BASE,
        )
    }

    /// Like [`AddressSpace::with_vdso_bytes`] but places the vvar/vdso pages at
    /// caller-chosen guest VAs and repoints any `AT_SYSINFO_EHDR` auxv entry at
    /// `vdso_base`. The VMM backends keep the canonical fixed VAs; the Darwin
    /// native backend must relocate both pages because the canonical bases sit
    /// inside a Darwin-reserved host VA hole (mmap/mach_vm_allocate refuse
    /// [63 GiB, 448 GiB) with EACCES/KERN_NO_SPACE in a Darwin process, and
    /// native guest VAs ARE host VAs). The vDSO code hardcodes the canonical
    /// vvar base in a `movz`; the native backend rewrites that immediate on its
    /// injected page at map time. Must run before the initial-stack build so
    /// the serialized auxv carries the relocated `AT_SYSINFO_EHDR`.
    pub fn with_vdso_bytes_at(
        self,
        mut vdso_bytes: Vec<u8>,
        vvar_base: u64,
        vdso_base: u64,
    ) -> Result<Self, AddressSpaceError> {
        let vvar = MemoryRegion {
            start: vvar_base,
            end: vvar_base + crate::vdso::LINUX_VVAR_SIZE,
            perms: SegmentPerms {
                read: true,
                write: false,
                execute: false,
            },
            shared: false,
            bytes: vec![0u8; crate::vdso::LINUX_VVAR_SIZE as usize].into(),
        };
        vdso_bytes.resize(crate::vdso::LINUX_VDSO_SIZE as usize, 0);
        let vdso = MemoryRegion {
            start: vdso_base,
            end: vdso_base + crate::vdso::LINUX_VDSO_SIZE,
            perms: SegmentPerms {
                read: true,
                write: false,
                execute: true,
            },
            shared: false,
            bytes: vdso_bytes.into(),
        };

        let AddressSpace {
            arm_ring_first,
            entry,
            regions,
            initial_stack_pointer,
            mut linux_auxv,
            linux_auxv_image,
            el0_trampoline_entry,
            el1_vectors_base,
            stage1_page_tables_base,
            ro_spans,
            rw_spans,
            file_mappings,
        } = self;
        for aux in &mut linux_auxv {
            if aux.a_type == crate::linux_abi::LINUX_AT_SYSINFO_EHDR {
                aux.a_val = vdso_base;
            }
        }
        let mut image =
            Self::from_regions(entry, regions.into_iter().chain([vvar, vdso]).collect())?;
        image.arm_ring_first = arm_ring_first;
        image.initial_stack_pointer = initial_stack_pointer;
        image.linux_auxv = linux_auxv;
        image.linux_auxv_image = linux_auxv_image;
        image.el0_trampoline_entry = el0_trampoline_entry;
        image.el1_vectors_base = el1_vectors_base;
        image.stage1_page_tables_base = stage1_page_tables_base;
        image.ro_spans = ro_spans;
        image.rw_spans = rw_spans;
        image.file_mappings = file_mappings;
        Ok(image)
    }

    pub fn with_linux_initial_stack<A, E>(self, argv: A, env: E) -> Result<Self, AddressSpaceError>
    where
        A: IntoIterator,
        A::Item: AsRef<[u8]>,
        E: IntoIterator,
        E::Item: AsRef<[u8]>,
    {
        self.with_linux_initial_stack_at(argv, env, LINUX_STACK_TOP, LINUX_STACK_SIZE)
    }

    pub fn with_linux_initial_stack_execfn<A, E, X>(
        self,
        argv: A,
        env: E,
        execfn: X,
    ) -> Result<Self, AddressSpaceError>
    where
        A: IntoIterator,
        A::Item: AsRef<[u8]>,
        E: IntoIterator,
        E::Item: AsRef<[u8]>,
        X: AsRef<[u8]>,
    {
        self.with_linux_initial_stack_at_execfn(
            argv,
            env,
            Some(execfn.as_ref().to_vec()),
            LINUX_STACK_TOP,
            LINUX_STACK_SIZE,
        )
    }

    // argv/env items are AsRef<[u8]> (not String): Linux argv/env are OPAQUE
    // byte strings, not UTF-8 (e.g. CPython's regrtest sets a non-UTF-8
    // PYTHONREGRTEST_UNICODE_GUARD env var). The execve path passes Vec<u8>; the
    // container-entrypoint path passes String — both satisfy AsRef<[u8]>.
    pub fn with_linux_initial_stack_at<A, E>(
        self,
        argv: A,
        env: E,
        stack_top: u64,
        stack_size: u64,
    ) -> Result<Self, AddressSpaceError>
    where
        A: IntoIterator,
        A::Item: AsRef<[u8]>,
        E: IntoIterator,
        E::Item: AsRef<[u8]>,
    {
        self.with_linux_initial_stack_at_execfn(argv, env, None, stack_top, stack_size)
    }

    fn with_linux_initial_stack_at_execfn<A, E>(
        self,
        argv: A,
        env: E,
        execfn: Option<Vec<u8>>,
        stack_top: u64,
        stack_size: u64,
    ) -> Result<Self, AddressSpaceError>
    where
        A: IntoIterator,
        A::Item: AsRef<[u8]>,
        E: IntoIterator,
        E::Item: AsRef<[u8]>,
    {
        let AddressSpace {
            arm_ring_first,
            entry,
            regions,
            linux_auxv,
            el0_trampoline_entry,
            el1_vectors_base,
            stage1_page_tables_base,
            ro_spans,
            rw_spans,
            file_mappings,
            ..
        } = self;
        let argv = argv
            .into_iter()
            .map(|s| s.as_ref().to_vec())
            .collect::<Vec<Vec<u8>>>();
        let env = env
            .into_iter()
            .map(|s| s.as_ref().to_vec())
            .collect::<Vec<Vec<u8>>>();
        let (region, stack_pointer, auxv_image) = build_linux_initial_stack(
            argv,
            env,
            &linux_auxv,
            execfn.as_deref(),
            stack_top,
            stack_size,
        )?;
        let mut image = Self::from_regions(entry, regions.into_iter().chain([region]).collect())?;
        image.initial_stack_pointer = Some(stack_pointer);
        image.linux_auxv = linux_auxv;
        image.arm_ring_first = arm_ring_first;
        image.linux_auxv_image = auxv_image;
        image.el0_trampoline_entry = el0_trampoline_entry;
        image.el1_vectors_base = el1_vectors_base;
        image.stage1_page_tables_base = stage1_page_tables_base;
        image.ro_spans = ro_spans;
        image.rw_spans = rw_spans;
        image.file_mappings = file_mappings;
        Ok(image)
    }

    pub fn find_bytes(&self, needle: &[u8]) -> Option<u64> {
        if needle.is_empty() {
            return Some(self.regions.first()?.start);
        }

        self.regions.iter().find_map(|region| {
            region
                .bytes()
                .windows(needle.len())
                .position(|window| window == needle)
                .map(|offset| region.start + offset as u64)
        })
    }
}

/// Serialize the Linux initial-stack image: argv/envp strings, `AT_RANDOM`
/// bytes, `AT_PLATFORM`, the argc/argv/envp pointer arrays and the auxv, laid
/// out downward from `stack_top` exactly as execve(2) would. Returns the
/// backing region, the initial SP (16-aligned, pointing at argc), and the
/// exact auxv byte image (`/proc/self/auxv`'s content).
///
/// The addresses written into the arrays are `stack_top`-relative, so the
/// caller decides the address space: the VMM lanes pass a guest VA and map
/// the region there; the native tier-D runner passes a HOST address and
/// copies the bytes to it (guest VA is host VA on that tier). Public for the
/// latter — one stack serializer, not a second drifting copy.
pub fn build_linux_initial_stack(
    argv: Vec<Vec<u8>>,
    env: Vec<Vec<u8>>,
    auxv: &[LinuxAuxvEntry],
    execfn: Option<&[u8]>,
    stack_top: u64,
    stack_size: u64,
) -> Result<(MemoryRegion, u64, Vec<u8>), AddressSpaceError> {
    let stack_start =
        stack_top
            .checked_sub(stack_size)
            .ok_or(AddressSpaceError::InitialStackOverflow {
                stack_top,
                stack_size,
            })?;
    let stack_len =
        usize::try_from(stack_size).map_err(|_| AddressSpaceError::RegionTooLarge(stack_size))?;
    // Bound the initialized tail before allocating. The two 16-byte alignment
    // steps need at most 30 padding bytes; reserve 32. Keep the omitted prefix
    // aligned so all existing stack-relative alignment decisions remain exact.
    let too_large = || AddressSpaceError::InitialStackTooLarge { stack_size };
    let strings_len = argv.iter().chain(&env).try_fold(0usize, |len, value| {
        len.checked_add(value.len())
            .and_then(|len| len.checked_add(1))
            .ok_or_else(too_large)
    })?;
    let execfn_len = execfn
        .or_else(|| argv.first().map(Vec::as_slice))
        .map_or(Some(0), |value| value.len().checked_add(1))
        .ok_or_else(too_large)?;
    let words_len = argv
        .len()
        .checked_add(env.len())
        .and_then(|len| len.checked_add(3))
        .and_then(|len| len.checked_mul(8))
        .ok_or_else(too_large)?;
    let aux_bytes = auxv
        .len()
        .checked_add(1)
        .and_then(|len| len.checked_mul(core::mem::size_of::<LinuxAuxvEntry>()))
        .ok_or_else(too_large)?;
    let required = strings_len
        .checked_add(execfn_len)
        .and_then(|len| len.checked_add(words_len))
        .and_then(|len| len.checked_add(aux_bytes))
        .and_then(|len| len.checked_add(8 + 16 + 32))
        .ok_or_else(too_large)?;
    let payload_offset = align_down_usize(stack_len.saturating_sub(required), 16 * 1024);
    let payload_start = stack_start + payload_offset as u64;
    let mut bytes = vec![0; stack_len - payload_offset];
    let mut cursor = bytes.len();

    let argv_addrs =
        write_stack_strings(&mut bytes, payload_start, &mut cursor, &argv, stack_size)?;
    let env_addrs = write_stack_strings(&mut bytes, payload_start, &mut cursor, &env, stack_size)?;

    // AT_EXECFN, AT_PLATFORM bytes (NUL-terminated strings on the stack).
    let execfn_addr = if let Some(s) = execfn.or_else(|| argv.first().map(Vec::as_slice)) {
        if cursor < s.len() + 1 {
            return Err(AddressSpaceError::InitialStackTooLarge { stack_size });
        }
        cursor -= s.len() + 1;
        bytes[cursor..cursor + s.len()].copy_from_slice(s);
        bytes[cursor + s.len()] = 0;
        Some(payload_start + cursor as u64)
    } else {
        None
    };
    let platform = b"aarch64";
    if cursor < platform.len() + 1 {
        return Err(AddressSpaceError::InitialStackTooLarge { stack_size });
    }
    cursor -= platform.len() + 1;
    bytes[cursor..cursor + platform.len()].copy_from_slice(platform);
    bytes[cursor + platform.len()] = 0;
    let platform_addr = payload_start + cursor as u64;

    // AT_RANDOM — 16 bytes glibc copies into __stack_chk_guard, pointer_guard,
    // and dl_random. Source from the host's CSPRNG via libc::getentropy so
    // each process gets fresh canaries; ZSTC/OpenSSL boot also checks it
    // before deciding it can use vectorized routines.
    cursor = align_down_usize(cursor, 16);
    if cursor < 16 {
        return Err(AddressSpaceError::InitialStackTooLarge { stack_size });
    }
    cursor -= 16;
    let mut random_bytes = [0u8; 16];
    fill_random_bytes(&mut random_bytes)?;
    bytes[cursor..cursor + 16].copy_from_slice(&random_bytes);
    let random_addr = payload_start + cursor as u64;

    cursor = align_down_usize(cursor, 16);

    let mut entries = Vec::with_capacity(1 + argv_addrs.len() + 1 + env_addrs.len() + 1);
    entries.push(argv_addrs.len() as u64);
    entries.extend(argv_addrs);
    entries.push(0);
    entries.extend(env_addrs);
    entries.push(0);

    let auxv_len = auxv
        .len()
        .checked_add(1)
        .and_then(|len| len.checked_mul(core::mem::size_of::<LinuxAuxvEntry>()))
        .ok_or(AddressSpaceError::InitialStackTooLarge { stack_size })?;
    let entries_len = entries
        .len()
        .checked_mul(8)
        .and_then(|len| len.checked_add(auxv_len))
        .ok_or(AddressSpaceError::InitialStackTooLarge { stack_size })?;
    if cursor < entries_len {
        return Err(AddressSpaceError::InitialStackTooLarge { stack_size });
    }
    let stack_pointer_offset = align_down_usize(cursor - entries_len, 16);
    let entries_words = entries.len();
    for (index, entry) in entries.into_iter().enumerate() {
        let offset = stack_pointer_offset + index * 8;
        bytes[offset..offset + 8].copy_from_slice(&entry.to_le_bytes());
    }
    let mut auxv_offset = stack_pointer_offset + entries_words * 8;
    // Mirror the exact patched auxv array (the same byte image the guest sees on
    // its stack) so `/proc/self/auxv` can serve it verbatim — AT_RANDOM/PLATFORM/
    // EXECFN carry their real stack addresses, not the pre-patch 0 sentinels.
    let mut auxv_image =
        Vec::with_capacity((auxv.len() + 1) * core::mem::size_of::<LinuxAuxvEntry>());
    for entry in auxv.iter().copied() {
        let patched = match entry.a_type {
            LINUX_AT_RANDOM => LinuxAuxvEntry::new(LINUX_AT_RANDOM, random_addr),
            LINUX_AT_PLATFORM => LinuxAuxvEntry::new(LINUX_AT_PLATFORM, platform_addr),
            LINUX_AT_EXECFN => match execfn_addr {
                Some(addr) => LinuxAuxvEntry::new(LINUX_AT_EXECFN, addr),
                None => continue,
            },
            _ => entry,
        };
        bytes[auxv_offset..auxv_offset + core::mem::size_of::<LinuxAuxvEntry>()]
            .copy_from_slice(patched.as_bytes());
        auxv_image.extend_from_slice(patched.as_bytes());
        auxv_offset += core::mem::size_of::<LinuxAuxvEntry>();
    }
    let at_null = LinuxAuxvEntry::new(LINUX_AT_NULL, 0);
    bytes[auxv_offset..auxv_offset + core::mem::size_of::<LinuxAuxvEntry>()]
        .copy_from_slice(at_null.as_bytes());
    auxv_image.extend_from_slice(at_null.as_bytes());

    Ok((
        MemoryRegion {
            start: stack_start,
            end: stack_top,
            perms: SegmentPerms {
                read: true,
                write: true,
                execute: false,
            },
            shared: false,
            bytes: RegionPayload::initialized_at(payload_offset, bytes),
        },
        payload_start + stack_pointer_offset as u64,
        auxv_image,
    ))
}

fn write_stack_strings(
    stack: &mut [u8],
    stack_start: u64,
    cursor: &mut usize,
    strings: &[Vec<u8>],
    stack_size: u64,
) -> Result<Vec<u64>, AddressSpaceError> {
    let mut addrs = Vec::with_capacity(strings.len());
    for value in strings.iter().rev() {
        let string = value.as_slice();
        if string.contains(&0) {
            return Err(AddressSpaceError::InitialStackStringContainsNul(
                String::from_utf8_lossy(value).into_owned(),
            ));
        }
        let len = string
            .len()
            .checked_add(1)
            .ok_or(AddressSpaceError::InitialStackTooLarge { stack_size })?;
        if *cursor < len {
            return Err(AddressSpaceError::InitialStackTooLarge { stack_size });
        }
        *cursor -= len;
        stack[*cursor..*cursor + string.len()].copy_from_slice(string);
        stack[*cursor + string.len()] = 0;
        addrs.push(stack_start + *cursor as u64);
    }
    addrs.reverse();
    Ok(addrs)
}

fn fill_random_bytes(bytes: &mut [u8]) -> std::io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    let rc = unsafe { libc::getentropy(bytes.as_mut_ptr().cast(), bytes.len()) };
    if rc == 0 {
        return Ok(());
    }
    let mut file = fs::File::open("/dev/urandom")?;
    file.read_exact(bytes)
}

// Permit alignment gaps in a dense initialized window while charging the
// aggregate of all windows to one image. BSS is mapped from the interval
// metadata, so it never consumes this staging allowance.
const LOAD_MERGE_WINDOW: usize = 16 * 1024 * 1024;
// Every current carrier expands the initial image into page-granular mapping
// work. Refuse an adversarial PT_LOAD extent before it can feed those loops.
// This is an image-construction ceiling, separate from lazily-created guest
// mappings after exec.
const MAX_INITIAL_LOAD_EXTENT: u64 = 1024 * 1024 * 1024;

fn regions_from_load_plan(
    file: &[u8],
    plan: &LoadPlan,
) -> Result<Vec<MemoryRegion>, AddressSpaceError> {
    // Apple HVF on macOS 26 mis-translates stage-2 page tables when an ELF
    // image is split into multiple non-contiguous mappings within the same
    // ~1 MiB block (Alpine's `ld-musl-aarch64.so.1` r-x text at 0x0 and r-w
    // data at 0xbfb00 reproduces this — second segment's pages report
    // DFSC=0x35, "external abort on TT walk, level 1"). Collapse a plan's
    // PT_LOAD segments into one contiguous region per image whenever they
    // sit within a small window of each other. Permissions widen to the
    // union of the segments' perms (we then escalate to RWX in
    // `hvf_perms` anyway), and gaps are zero-padded in the host buffer.
    const HVF_MAPPING_PAGE_SIZE: u64 = 16 * 1024;

    if plan.segments.is_empty() {
        return Ok(Vec::new());
    }

    // INVARIANT: the `is_empty` early-return above guarantees segments is
    // non-empty here, so min()/max() over the iterator always yield Some.
    #[allow(clippy::expect_used)]
    let min_start = plan
        .segments
        .iter()
        .map(|seg| seg.virtual_address)
        .min()
        .expect("non-empty segments");
    let mut max_end = min_start;
    for segment in &plan.segments {
        let segment_end = segment
            .virtual_address
            .checked_add(segment.memory_size)
            .ok_or(AddressSpaceError::RegionOverflow {
                start: segment.virtual_address,
                size: segment.memory_size,
            })?;
        max_end = max_end.max(segment_end);
    }
    let mut budget = file.len().saturating_add(LOAD_MERGE_WINDOW);
    if max_end.saturating_sub(min_start) <= LOAD_MERGE_WINDOW as u64 {
        let segments = plan.segments.iter().collect::<Vec<_>>();
        return Ok(vec![region_from_load_segments(
            file,
            &segments,
            GUEST_VMA_PAGE_SIZE,
            &mut budget,
        )?]);
    }

    let mut regions = Vec::with_capacity(plan.segments.len());
    let mut segments = plan.segments.iter().collect::<Vec<_>>();
    segments.sort_by_key(|segment| segment.virtual_address);
    let mut group = Vec::new();
    let mut group_mapped_end = 0;

    for segment in segments {
        let segment_end = segment
            .virtual_address
            .checked_add(segment.memory_size)
            .ok_or(AddressSpaceError::RegionOverflow {
                start: segment.virtual_address,
                size: segment.memory_size,
            })?;
        let mapped_start = align_down_u64(segment.virtual_address, HVF_MAPPING_PAGE_SIZE);
        let mapped_end = align_up_u64(segment_end, HVF_MAPPING_PAGE_SIZE).ok_or(
            AddressSpaceError::RegionOverflow {
                start: segment.virtual_address,
                size: segment.memory_size,
            },
        )?;

        if group.is_empty() {
            group.push(segment);
            group_mapped_end = mapped_end;
        } else if mapped_start < group_mapped_end {
            group.push(segment);
            group_mapped_end = group_mapped_end.max(mapped_end);
        } else {
            regions.push(region_from_load_segments(
                file,
                &group,
                GUEST_VMA_PAGE_SIZE,
                &mut budget,
            )?);
            group.clear();
            group.push(segment);
            group_mapped_end = mapped_end;
        }
    }

    if !group.is_empty() {
        regions.push(region_from_load_segments(
            file,
            &group,
            GUEST_VMA_PAGE_SIZE,
            &mut budget,
        )?);
    }

    Ok(regions)
}

fn regions_from_load_plan_with_shape(
    file: &[u8],
    plan: &LoadPlan,
    shape: LoadRegionShape,
) -> Result<Vec<MemoryRegion>, AddressSpaceError> {
    match shape {
        LoadRegionShape::HvfMerged => regions_from_load_plan(file, plan),
        LoadRegionShape::PageAligned { page_size } => {
            regions_from_load_plan_page_aligned(file, plan, page_size)
        }
    }
}

/// Build one page-aligned [`MemoryRegion`] per `PT_LOAD` segment of an
/// already-biased [`LoadPlan`], with the segment's file bytes copied at their
/// in-page offset and the surrounding page padding zero-filled. This is the
/// ELF-*description* seam the native lanes drive their own host mapping from:
/// each region carries `start`/`end`/`perms`/`bytes()` but performs **no** host
/// `mmap` and resolves **no** `PT_INTERP`, so a caller that maps interpreters
/// separately (FreeBSD's kernel-chosen-base loader) gets exactly the object's
/// own segments. Machine-agnostic; the aarch64 boot path does not use the
/// page-aligned shape (it uses `HvfMerged`), so exposing this leaves aarch64
/// byte-identical.
fn file_mappings_from_load_plan(plan: &LoadPlan, path: &str) -> Vec<AddressSpaceFileMapping> {
    const PAGE: u64 = 0x1000;
    plan.segments
        .iter()
        .filter_map(|segment| {
            // Linux retains vm_file only through the page-rounded file image.
            // Full pages in p_memsz beyond p_filesz are anonymous BSS and must
            // not acquire a false executable path in NT_FILE.
            let start = segment.virtual_address & !(PAGE - 1);
            let end = segment
                .virtual_address
                .checked_add(segment.file_size)
                .and_then(|end| align_up_u64(end, PAGE))?;
            (start < end).then(|| AddressSpaceFileMapping {
                start,
                end,
                file_page_offset: (segment.file_offset & !(PAGE - 1)) / PAGE,
                path: path.to_owned(),
            })
        })
        .collect()
}

pub fn regions_from_load_plan_page_aligned(
    file: &[u8],
    plan: &LoadPlan,
    page_size: u64,
) -> Result<Vec<MemoryRegion>, AddressSpaceError> {
    if page_size == 0 {
        return Err(AddressSpaceError::RegionTooLarge(0));
    }
    let mut budget = file.len().saturating_add(LOAD_MERGE_WINDOW);
    plan.segments
        .iter()
        .map(|segment| region_from_load_segments(file, &[segment], page_size, &mut budget))
        .collect()
}

/// The guest page size every Linux-visible VMA boundary is expressed in. The
/// host mapping granularity (`HVF_MAPPING_PAGE_SIZE`, 16 KiB) is a separate
/// concern: rounding VMAs to it would publish a coarser `/proc/self/maps` than
/// Linux shows for a 4 KiB-page guest.
const GUEST_VMA_PAGE_SIZE: u64 = 0x1000;

fn region_from_load_segments(
    file: &[u8],
    segments: &[&LoadSegment],
    page_size: u64,
    budget: &mut usize,
) -> Result<MemoryRegion, AddressSpaceError> {
    #[allow(clippy::expect_used)]
    let raw_start = segments
        .iter()
        .map(|segment| segment.virtual_address)
        .min()
        .expect("non-empty load segment group");
    let mut raw_end = raw_start;
    let mut initialized_end = raw_start;
    let mut perms = SegmentPerms::default();
    for segment in segments {
        if segment.file_size > segment.memory_size {
            return Err(AddressSpaceError::FileLargerThanMemory {
                virtual_address: segment.virtual_address,
                file_size: segment.file_size,
                memory_size: segment.memory_size,
            });
        }
        let segment_end = segment
            .virtual_address
            .checked_add(segment.memory_size)
            .ok_or(AddressSpaceError::RegionOverflow {
                start: segment.virtual_address,
                size: segment.memory_size,
            })?;
        raw_end = raw_end.max(segment_end);
        if segment.file_size != 0 {
            initialized_end = initialized_end.max(segment.virtual_address + segment.file_size);
        }
        perms.read |= segment.perms.read;
        perms.write |= segment.perms.write;
        perms.execute |= segment.perms.execute;
    }

    // Map whole pages, while leaving the zero-filled tail to the backing
    // mapping. Mapping extent and initialized host bytes are independent.
    let start = align_down_u64(raw_start, page_size);
    let end = align_up_u64(raw_end, page_size).ok_or(AddressSpaceError::RegionOverflow {
        start: raw_start,
        size: raw_end - raw_start,
    })?;
    let mapped_size = end - start;
    if mapped_size > MAX_INITIAL_LOAD_EXTENT {
        return Err(AddressSpaceError::LoadPayloadTooLarge(mapped_size));
    }
    let payload_size = if initialized_end == raw_start {
        0
    } else {
        initialized_end - start
    };
    let len = usize::try_from(payload_size)
        .map_err(|_| AddressSpaceError::LoadPayloadTooLarge(payload_size))?;
    *budget = budget
        .checked_sub(len)
        .ok_or(AddressSpaceError::LoadPayloadTooLarge(payload_size))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| AddressSpaceError::LoadPayloadTooLarge(payload_size))?;
    bytes.resize(len, 0);

    for segment in segments {
        let bad_file_range = || AddressSpaceError::SegmentBeyondFile {
            virtual_address: segment.virtual_address,
        };
        let file_size = usize::try_from(segment.file_size).map_err(|_| bad_file_range())?;
        if file_size == 0 {
            // A segment with no file bytes (all `.bss`) reads nothing from
            // the file, so its `p_offset` is not a file range. GNU ld places
            // such a segment's offset at its page-congruent position, which
            // may lie past the end of a small static image (#4274's fixture:
            // `p_offset 0xfff0`, a 7,008-byte file); Linux loads it.
            continue;
        }
        let file_offset = usize::try_from(segment.file_offset).map_err(|_| bad_file_range())?;
        let payload = file
            .get(
                file_offset
                    ..file_offset
                        .checked_add(file_size)
                        .ok_or_else(bad_file_range)?,
            )
            .ok_or_else(bad_file_range)?;
        if !payload.is_empty() {
            // The first pass bounds this offset and payload by initialized_end.
            let offset = (segment.virtual_address - start) as usize;
            bytes[offset..offset + file_size].copy_from_slice(payload);
        }
    }

    Ok(MemoryRegion {
        start,
        end,
        perms,
        shared: false,
        bytes: bytes.into(),
    })
}

/// Build the boot stage-1 identity-mapping page tables for the EL0/EL1 guest,
/// with per-region access permissions that survive Apple Silicon's FEAT_PAN3
/// check. These tables are what let carrick flip `SCTLR_EL1.M=1`: with the MMU
/// on, guest memory is Normal Inner-Shareable WB-cacheable (MAIR index 0), so
/// the load/store-exclusive instructions (`ldaxr`/`stlxr`) that musl, glibc and
/// Go rely on for their lock primitives actually work. Run MMU-off, ARMv8
/// treats every access as Device-nGnRnE and exclusives are architecturally
/// prohibited — the original stage-2 wall.
///
/// THE FEAT_PAN3 WORKAROUND. On Apple Silicon HVF the vCPU starts with
/// `PSTATE.PAN=1` regardless of what the host writes to CPSR via `set_reg`.
/// With FEAT_PAN3 (mandatory on ARMv8.3+), any EL1 instruction fetch from a
/// page whose descriptor has `AP[1]=1` (`i.e.` `AP=01`, user-accessible) raises
/// a permission fault. carrick runs guest EL1 (the entry trampoline, exception
/// vectors and TLBI-maintenance trampoline all execute at EL1), so it cannot
/// simply mark every page user-accessible. The identity map is therefore split
/// by who fetches from each page:
///
/// * Pages EL1 fetches from (the entry trampoline, exception vectors, and these
///   page tables — all inside the kernel hole's first 2 MiB block at
///   [`LINUX_KERNEL_REGION_BASE`]) use `AP=00` (RW at EL1 only, no EL0) with
///   `UXN=1`, so user code can never jump into kernel pages.
/// * Pages EL0 fetches from (user PIE/static text, interpreter, heap, mmap
///   arena, stack — every other block at any level) use `AP=01` + `PXN=1` +
///   `UXN=0` (RW at both ELs, no EL1 instruction fetch). The `PXN=1` is what
///   bypasses FEAT_PAN3: EL1 is not allowed to fetch from these pages, so the
///   PAN check never fires on them.
///
/// Buffer layout — eight 4 KiB tables in the first eight pages of the region,
/// followed by the spare pool [`carrick_mmu_core::aarch64`] carves runtime sub-tables
/// from (see [`LINUX_PAGE_TABLES_SIZE`]). All translation is identity (`IPA ==
/// VA`) except the Rosetta high-VA alias:
///
/// * Page 0 — L0: two table descriptors covering `0..1 TiB`, plus the
///   `L0[256]` entry for the Rosetta `2^47` alias.
/// * Page 1 — L1A (`0..512 GiB`): index 0 is a table descriptor to L2A;
///   indices `1..512` are user 1 GiB blocks, except the one covering the kernel
///   hole, which is a table descriptor to L2B. The mmap arena's blocks also get
///   `UXN` set (NX by default; W^X).
/// * Page 2 — L1B (`512 GiB..1 TiB`): 512 user 1 GiB block descriptors.
/// * Page 3 — L2A (first 1 GiB in 2 MiB blocks): index 0 is a table descriptor
///   to L3A (so the first 2 MiB is fine-grained for the null guard); indices
///   `1..512` are user 2 MiB blocks.
/// * Page 4 — L2B (the 1 GiB region holding the kernel hole, in 2 MiB blocks):
///   the hole's first 2 MiB block is kernel-only; the rest are user.
/// * Page 5 — L3A (first 2 MiB in 4 KiB pages): `VA 0..0x10000` is left invalid
///   as the null guard (a guest NULL deref faults cleanly at stage 1 →
///   SIGSEGV, matching Linux `mmap_min_addr`); `0x10000..2 MiB` are user pages
///   so a static binary loading at `0x10000` (Go's `go` toolchain) can run.
/// * Pages 6–7 — L1/L2 for the Rosetta alias: map the 2 MiB window at
///   [`LINUX_ROSETTA_VA_BASE`] (`2^47`) down to the low IPA
///   [`LINUX_ROSETTA_IPA_BASE`], so Apple's non-relocatable Rosetta `ET_EXEC`
///   runs from its fixed link base while the real `hv_vm_map` stays inside HVF's
///   40-bit IPA. Harmless for non-amd64 guests (they never touch `2^47`).
pub fn stage1_identity_page_tables() -> Vec<u8> {
    let size = LINUX_PAGE_TABLES_SIZE as usize;
    let mut bytes = vec![0_u8; size];

    let l1_a_pa = LINUX_PAGE_TABLES_BASE + 0x1000;
    let l1_b_pa = LINUX_PAGE_TABLES_BASE + 0x2000;
    let l2_a_pa = LINUX_PAGE_TABLES_BASE + 0x3000;
    // L2_B: fine-grained 2 MiB blocks for the 1 GiB region that holds the kernel
    // hole, so only its first 2 MiB block is kernel-only.
    let l2_b_pa = LINUX_PAGE_TABLES_BASE + 0x4000;
    // L3_A: fine-grained 4 KiB pages for the first 2 MiB, so the null-guard
    // (VA 0..0x10000) stays UNMAPPED while 0x10000..2 MiB is user — letting a
    // low-loading static binary (Go's `go`, first segment at 0x10000) run while
    // a guest NULL deref still faults cleanly at stage 1 (→ SIGSEGV), instead of
    // hitting an unbacked stage-2 fault that crashes the vCPU thread.
    let l3_a_pa = LINUX_PAGE_TABLES_BASE + 0x5000;
    // Which L1A entry (1 GiB index) covers the kernel hole, and the kernel
    // block's PA within it.
    let kernel_l1_index = LINUX_KERNEL_REGION_BASE >> 30;
    let kernel_block_pa = LINUX_KERNEL_REGION_BASE;

    // Table descriptors point at the next-level table. Bits 47:12 hold the
    // PA of the next-level table; bits 1:0 = 11 (valid table). AP/PXN/UXN
    // restrictions could go in the upper attributes (bits 59..63) but we
    // leave them clear and rely on the leaf block descriptors.
    let table_descriptor = |next_pa: u64| -> u64 { (next_pa & 0x0000_FFFF_FFFF_F000) | 0b11 };

    // Kernel-only leaf flags (used by L2[0] — covers trampoline/vectors/PT):
    //   bit  0 = 1   (valid)
    //   bit  1 = 0   (block)
    //   bits 4..2 = 0   (AttrIndex — MAIR slot 0, Normal WB)
    //   bit  5 = 0   (NS)
    //   bits 7..6 = 0b00  (AP[2:1] = RW EL1, no EL0 — avoids FEAT_PAN3)
    //   bits 9..8 = 0b11  (SH = Inner Shareable)
    //   bit 10 = 1   (AF)
    //   bit 11 = 0   (nG)
    //   bit 53 = 0   (PXN — EL1 must be able to fetch trampoline/vectors)
    //   bit 54 = 1   (UXN — EL0 must NOT be able to fetch kernel pages)
    const KERNEL_BLOCK_FLAGS: u64 = ((1u64 << 54) | (1 << 10) | (0b11 << 8)) | 0b01;

    // User leaf flags (everywhere else):
    //   AP[2:1] = 0b01 (RW EL1 + EL0)
    //   PXN = 1  (no EL1 fetch — required because AP[1]=1 would otherwise
    //             trip FEAT_PAN3 on PSTATE.PAN=1)
    //   UXN = 0  (EL0 can fetch user code)
    //   AF, SH, AttrIndex same as kernel block.
    const USER_BLOCK_FLAGS: u64 = (1u64 << 53) | (1 << 10) | (0b11 << 8) | (0b01 << 6) | 0b01;
    // Same as USER_BLOCK_FLAGS but a level-3 PAGE descriptor (bits[1:0] = 0b11)
    // instead of a block (0b01).
    const USER_PAGE_FLAGS: u64 = USER_BLOCK_FLAGS | 0b10;

    // PA masks for descriptors at each level.
    const PA_MASK_1GIB: u64 = 0x0000_FFFF_C000_0000; // bits 47..30
    const PA_MASK_2MIB: u64 = 0x0000_FFFF_FFE0_0000; // bits 47..21
    const PA_MASK_4KIB: u64 = 0x0000_FFFF_FFFF_F000; // bits 47..12

    // ----- L0 -----
    bytes[0..8].copy_from_slice(&table_descriptor(l1_a_pa).to_le_bytes());
    bytes[8..16].copy_from_slice(&table_descriptor(l1_b_pa).to_le_bytes());

    // ----- L1A: covers 0..512 GiB -----
    // L1A[0] is a table descriptor pointing at L2_A so the first 1 GiB gets
    // fine-grained AP via 2 MiB blocks.
    bytes[0x1000..0x1008].copy_from_slice(&table_descriptor(l2_a_pa).to_le_bytes());
    // L1A[1..511] are 1 GiB user blocks — except the entry covering the kernel
    // hole, which is a table descriptor to L2_B (so a single 2 MiB block inside
    // it can be made kernel-only).
    // UXN (Unprivileged eXecute Never), bit 54. The anonymous mmap arena
    // defaults NON-executable (W^X / NX): a guest `mmap` without PROT_EXEC must
    // not be executable, matching Linux. Setting UXN on the arena's boot blocks
    // makes the common RW mmap a NO-OP in the runtime page-table manager (the
    // leaf already matches → no block split), so only a rare PROT_EXEC mmap/
    // mprotect splits a block to CLEAR UXN. (Doing the opposite — boot-exec,
    // flip-to-NX-on-mmap — would dense-split the whole 32 GiB arena, which the
    // durable-memory design explicitly forbids.) The image (low VA), the
    // sigreturn/EL1 trampolines and the vDSO code stay executable (UXN clear).
    const UXN_BIT: u64 = 1 << 54;
    let arena_start = LINUX_MMAP_BASE;
    let arena_end = LINUX_MMAP_BASE + mmap_arena_size();
    for index in 1..512_u64 {
        let off = 0x1000 + (index as usize) * 8;
        let va = index << 30;
        let descriptor = if index == kernel_l1_index {
            table_descriptor(l2_b_pa)
        } else if index == LINUX_GIC_WINDOW_BASE >> 30 {
            // The in-kernel GIC's window has no stage-1 translation: an
            // identity user block here would hand guest EL0 the distributor
            // and redistributors as MMIO. The 1 GiB block holding the window
            // is left invalid; an access faults at stage 1 exactly as an
            // access to unbacked guest-physical memory did before the GIC.
            0
        } else {
            let mut flags = USER_BLOCK_FLAGS;
            if va >= arena_start && va < arena_end {
                flags |= UXN_BIT;
            }
            (va & PA_MASK_1GIB) | flags
        };
        bytes[off..off + 8].copy_from_slice(&descriptor.to_le_bytes());
    }

    // ----- L1B: covers 512 GiB..1 TiB -----
    for index in 0..512_u64 {
        let pa = (index + 512) << 30;
        let descriptor = (pa & PA_MASK_1GIB) | USER_BLOCK_FLAGS;
        let off = 0x2000 + (index as usize) * 8;
        bytes[off..off + 8].copy_from_slice(&descriptor.to_le_bytes());
    }

    // ----- L2_A: first 1 GiB in 2 MiB blocks; block 0 is fine-grained (L3) ----
    // L2_A[0] (VA 0..2 MiB) points at L3_A so the null-guard page range stays
    // unmapped; L2_A[1..511] are 2 MiB user blocks.
    bytes[0x3000..0x3008].copy_from_slice(&table_descriptor(l3_a_pa).to_le_bytes());
    for index in 1..512_u64 {
        let pa = index << 21;
        let descriptor = (pa & PA_MASK_2MIB) | USER_BLOCK_FLAGS;
        let off = 0x3000 + (index as usize) * 8;
        bytes[off..off + 8].copy_from_slice(&descriptor.to_le_bytes());
    }

    // ----- L3_A: first 2 MiB in 4 KiB pages -----
    // VA 0..LINUX_NULL_GUARD_END (16 pages) is left INVALID as the null guard
    // (matches Linux mmap_min_addr); 0x10000..2 MiB are user pages so a static
    // binary loading at 0x10000 can run.
    const NULL_GUARD_PAGES: u64 = LINUX_NULL_GUARD_END / 0x1000; // 16
    for index in NULL_GUARD_PAGES..512_u64 {
        let pa = index << 12;
        let descriptor = (pa & PA_MASK_4KIB) | USER_PAGE_FLAGS;
        let off = 0x5000 + (index as usize) * 8;
        bytes[off..off + 8].copy_from_slice(&descriptor.to_le_bytes());
    }

    // ----- L2_B: the 1 GiB region holding the kernel hole, in 2 MiB blocks -----
    // Block 0 (the kernel hole's first 2 MiB) is kernel-only; the rest are user.
    let l2_b_base_pa = kernel_l1_index << 30;
    for index in 0..512_u64 {
        let pa = l2_b_base_pa + (index << 21);
        let flags = if pa == kernel_block_pa
            || (LINUX_EL1_KERNEL_BASE..LINUX_EL1_KERNEL_BASE + LINUX_EL1_KERNEL_SIZE).contains(&pa)
            || (carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE
                ..carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE
                    + carrick_el1_abi::EL1_DYNAMIC_METADATA_SIZE)
                .contains(&pa)
            || (carrick_el1_abi::EL1_IPC_BASE
                ..carrick_el1_abi::EL1_IPC_BASE + carrick_el1_abi::EL1_IPC_SIZE)
                .contains(&pa)
        {
            KERNEL_BLOCK_FLAGS
        } else {
            USER_BLOCK_FLAGS
        };
        let descriptor = (pa & PA_MASK_2MIB) | flags;
        let off = 0x4000 + (index as usize) * 8;
        bytes[off..off + 8].copy_from_slice(&descriptor.to_le_bytes());
    }

    // ----- Rosetta high-VA alias -----
    // Map the 2 MiB window at VA 2^47 (LINUX_ROSETTA_VA_BASE) down to the low
    // IPA at LINUX_ROSETTA_IPA_BASE, so Apple's non-relocatable Rosetta ET_EXEC
    // can execute from its fixed link base while the actual hv_vm_map stays
    // within HVF's 40-bit IPA. Two fresh tables (pages 6 and 7 of this region):
    //   L0[256] (VA bits 47:39) → L1_rosetta
    //   L1_rosetta[0] (bits 38:30) → L2_rosetta
    //   L2_rosetta[0] (bits 29:21) = 2 MiB USER block → LINUX_ROSETTA_IPA_BASE
    // Harmless for non-amd64 guests: they never touch 2^47, and the low IPA is
    // only backed when a Rosetta image is actually mapped.
    let l1_rosetta_pa = LINUX_PAGE_TABLES_BASE + 0x6000;
    let l2_rosetta_pa = LINUX_PAGE_TABLES_BASE + 0x7000;
    let l0_rosetta_index = (LINUX_ROSETTA_VA_BASE >> 39) as usize; // 256
    bytes[l0_rosetta_index * 8..l0_rosetta_index * 8 + 8]
        .copy_from_slice(&table_descriptor(l1_rosetta_pa).to_le_bytes());
    // L1_rosetta[0] → L2_rosetta (offset 0x6000 within this buffer).
    bytes[0x6000..0x6008].copy_from_slice(&table_descriptor(l2_rosetta_pa).to_le_bytes());
    // L2_rosetta[0] → 2 MiB user block at the low IPA (offset 0x7000).
    let rosetta_block = (LINUX_ROSETTA_IPA_BASE & PA_MASK_2MIB) | USER_BLOCK_FLAGS;
    bytes[0x7000..0x7008].copy_from_slice(&rosetta_block.to_le_bytes());

    let mut mgr = carrick_mmu_core::aarch64::PageTableManager::new(
        bytes,
        LINUX_PAGE_TABLES_BASE,
        AARCH64_LINUX_PAGE_TABLE_LAYOUT,
    );
    mgr.set_multi_vcpu(true);
    // The carrier windows no fresh image owns, and every EL1 stack guard
    // (#369), leave this template without a translation.
    if let Err(error) = seal_fresh_image_windows(&mut mgr)
        .and_then(|()| provision_el1_stack_guards(&mut mgr, None).map(drop))
    {
        carrick_fatal!(
            "mem::stage1_tables",
            "failed to unmap the carrier windows and EL1 stack guards in initial stage-1 page tables: {error:?}"
        );
    }
    match mgr.into_bytes() {
        Ok(bytes) => bytes,
        Err(err) => {
            carrick_fatal!(
                "mem::stage1_tables",
                "failed to serialize stage-1 identity page tables: {err}"
            );
        }
    }
}

/// The part of `[start, start + len)` the identity image can protect: below
/// the null guard nothing is mapped, and a high-VA alias (Rosetta) is reached
/// through its own alias tables and keeps its alias mapping's permission.
fn protection_window(start: u64, len: u64) -> Option<(u64, usize)> {
    let end = start.checked_add(len)?;
    if end > LINUX_HIGH_VA_THRESHOLD {
        return None;
    }
    let start = start.max(LINUX_NULL_GUARD_END);
    if end <= start {
        return None;
    }
    usize::try_from(end - start).ok().map(|len| (start, len))
}

/// Give every EL0 page of a fresh image exactly its mapping's permission.
///
/// Linux maps each region with its own protection and nothing is executable
/// unless its owner asked for `PROT_EXEC`. The identity image starts every
/// user block read/write/executable, so the image builder applies:
///
/// - each user region's own permission (the stack and the runtime's
///   read/write pages become non-executable, its code pages read-only);
/// - then the ELF images' page spans: [`crate::elf::RoSpan`] pages read-only
///   and [`crate::elf::RwSpan`] pages read/write, each executable only where
///   an executable segment covers the page (the host regions merge an
///   image's segments, so the region permission alone would leave `.data`
///   and `.bss` executable).
///
/// Windows with their own rule are left alone here: the windows sealed by
/// [`seal_fresh_image_windows`] (heap, shared aperture, private overlay),
/// the sparse mmap arena, Carrick's EL1-only ranges and the high-VA aliases. A failure is returned rather than
/// skipped: an image whose data would stay executable is not booted.
pub fn apply_image_protections(
    mgr: &mut carrick_mmu_core::aarch64::PageTableManager,
    regions: &[MemoryRegion],
    ro_spans: &[crate::elf::RoSpan],
    rw_spans: &[crate::elf::RwSpan],
) -> Result<(), AddressSpaceError> {
    let refused = |start: u64, end: u64, error: carrick_mmu_core::aarch64::PageTableError| {
        AddressSpaceError::Stage1Protection {
            start,
            end,
            reason: format!("{error:?}"),
        }
    };
    for region in regions {
        let own_rule = overlaps_fresh_image_sealed_window(region.start, region.end)
            || region.start == LINUX_MMAP_BASE
            || region.start >= LINUX_HIGH_VA_THRESHOLD
            || is_carrick_kernel_only_range(region.start, region.end);
        if own_rule || !(region.perms.read || region.perms.write) {
            continue;
        }
        let Some((start, len)) =
            protection_window(region.start, region.end.saturating_sub(region.start))
        else {
            continue;
        };
        let exec = region.perms.execute;
        let applied = if region.perms.write {
            mgr.set_rw(start, len, exec, None)
        } else {
            mgr.set_readonly(start, len, exec, None)
        };
        applied.map_err(|error| refused(region.start, region.end, error))?;
    }
    apply_image_page_spans(mgr, ro_spans, rw_spans)
}

/// Re-apply the ELF images' page spans over a stage-1 image whose regions
/// already carry their own permission: [`crate::elf::RoSpan`] pages
/// read-only, [`crate::elf::RwSpan`] pages read/write, each executable only
/// where an executable segment covers it. The boot builder
/// ([`apply_image_protections`]) and the HVPatch exec rebuild, which remaps
/// each region onto new frames with its own permission, both finish here.
pub fn apply_image_page_spans(
    mgr: &mut carrick_mmu_core::aarch64::PageTableManager,
    ro_spans: &[crate::elf::RoSpan],
    rw_spans: &[crate::elf::RwSpan],
) -> Result<(), AddressSpaceError> {
    let refused = |start: u64, end: u64, error: carrick_mmu_core::aarch64::PageTableError| {
        AddressSpaceError::Stage1Protection {
            start,
            end,
            reason: format!("{error:?}"),
        }
    };
    for span in ro_spans {
        let Some((start, len)) = protection_window(span.start, span.len) else {
            continue;
        };
        mgr.set_readonly(start, len, span.exec, None)
            .map_err(|error| refused(span.start, span.start + span.len, error))?;
    }
    for span in rw_spans {
        let Some((start, len)) = protection_window(span.start, span.len) else {
            continue;
        };
        mgr.set_rw(start, len, span.exec, None)
            .map_err(|error| refused(span.start, span.start + span.len, error))?;
    }
    Ok(())
}

/// Guest-virtual windows of the identity image that no fresh image owns.
///
/// Each is a fixed Carrick range whose identity output is backed by memory
/// that belongs to someone other than the image being built, or to nobody
/// yet:
///
/// - the heap window: a new image has no program break, and Linux maps heap
///   pages only as `brk` grows;
/// - the `MAP_SHARED` aperture: boot-mapped once for the whole carrier; a
///   process may touch exactly the sub-ranges its own `mmap` published;
/// - the private overlay aperture: frames reached only through another VA's
///   repointed leaf, never through its own identity VA;
/// - the dynamic alias and Rosetta IPA windows: carrier-wide backing that
///   is reached through alias leaves, never through its identity VA.
///
/// Linux has nothing mapped at any of these addresses in a fresh process.
pub const FRESH_IMAGE_SEALED_WINDOWS: [(u64, u64); 5] = [
    (LINUX_HEAP_BASE, LINUX_HEAP_SIZE),
    (LINUX_SHARED_FILE_BASE, LINUX_SHARED_FILE_SIZE),
    (LINUX_PRIVATE_OVERLAY_BASE, LINUX_PRIVATE_OVERLAY_SIZE),
    (LINUX_ALIAS_IPA_BASE, LINUX_ALIAS_IPA_SIZE),
    (LINUX_ROSETTA_IPA_BASE, LINUX_ROSETTA_WINDOW_SIZE),
];

/// Whether `[start, end)` touches a [`FRESH_IMAGE_SEALED_WINDOWS`] window.
pub fn overlaps_fresh_image_sealed_window(start: u64, end: u64) -> bool {
    FRESH_IMAGE_SEALED_WINDOWS
        .iter()
        .any(|&(base, len)| start < base + len && base < end)
}

/// Make every [`FRESH_IMAGE_SEALED_WINDOWS`] window unmapped in a fresh
/// image's stage-1 tables.
///
/// The leaves keep their output address as PROT_NONE, so the owner of a
/// sub-range re-validates it in place: `brk` growth for the heap, the
/// `mmap` protection publication for a shared-aperture allocation, and the
/// overlay repoint reads the retained output as its frame's address. Every
/// builder of a fresh image (boot, exec rebuild) seals the windows after
/// laying out its mappings; a remap of their backing that is not followed by
/// this seal hands the image memory it never mapped.
pub fn seal_fresh_image_windows(
    mgr: &mut carrick_mmu_core::aarch64::PageTableManager,
) -> Result<(), carrick_mmu_core::aarch64::PageTableError> {
    for (base, len) in FRESH_IMAGE_SEALED_WINDOWS {
        let len = usize::try_from(len)
            .map_err(|_| carrick_mmu_core::aarch64::PageTableError::BadAddress)?;
        mgr.set_prot_none(base, len, None)?;
    }
    Ok(())
}

/// Leave every EL1 stack guard of an MM image without a translation
/// (#369). Each constructor of a live HVPatch MM image (boot, exec rebuild,
/// fork child) calls this beside `provision_cow_copy_window`, so a ring
/// stack overflow faults on its own guard in every address space.
pub fn provision_el1_stack_guards(
    mgr: &mut carrick_mmu_core::aarch64::PageTableManager,
    source: Option<&mut dyn carrick_mmu_core::aarch64::TableArenaSource>,
) -> Result<bool, carrick_mmu_core::aarch64::PageTableError> {
    mgr.provision_guard_pages(carrick_el1_abi::el1_stack_guards(), source)
}

/// The stage-1 descriptor for the page at `va` in one of the stack arena's
/// level-3 tables: none for a guard, else the kernel-only page the 2 MiB
/// block would have mapped (`flags` carry the block's attributes). The one
/// leaf rule for the carrier maintenance root's shared stack tables;
/// [`provision_el1_stack_guards`] applies the same rule to MM images.
pub fn el1_stack_page_descriptor(va: u64, flags: u64) -> u64 {
    const PA_MASK_4KIB: u64 = 0x0000_FFFF_FFFF_F000;
    if carrick_el1_abi::is_el1_stack_guard(va) {
        0
    } else {
        (va & PA_MASK_4KIB) | flags | 0b10
    }
}

/// The carrier maintenance root's level-3 tables for the 2 MiB blocks the
/// stack arena touches, placed at
/// [`carrick_el1_abi::EL1_STACK_GUARD_TABLES_BASE`]: page by page
/// kernel-only, every guard without a translation.
pub fn el1_stack_guard_tables() -> Vec<u8> {
    const NON_GLOBAL: u64 = 1 << 11;
    const KERNEL_BLOCK_FLAGS: u64 = ((1u64 << 54) | (1 << 10) | (0b11 << 8)) | 0b01;
    let first = carrick_el1_abi::EL1_REGION_BASE + carrick_el1_abi::EL1_STACK_TABLES_FIRST_OFFSET;
    let mut bytes = vec![0_u8; carrick_el1_abi::EL1_STACK_GUARD_TABLES_SIZE as usize];
    for (index, word) in bytes.chunks_exact_mut(8).enumerate() {
        let va = first + ((index as u64) << 12);
        let descriptor = el1_stack_page_descriptor(va, KERNEL_BLOCK_FLAGS | NON_GLOBAL);
        word.copy_from_slice(&descriptor.to_le_bytes());
    }
    bytes
}

/// What an image builder does with the EL0 addresses its regions do not
/// cover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnownedUserSpace {
    /// Keep the template's identity user leaves (the compatibility image).
    Identity,
    /// Seal them PROT_NONE ([`seal_unowned_user_space`]): an HVPatch MM owns
    /// only what it maps.
    Seal,
}

/// The windows an HVPatch root image owns beyond its regions when its
/// stage-1 tables are built: the tables and EL1 maintenance trampoline
/// [`AddressSpace::with_stage1_page_tables`] appends with them, and the
/// vvar/vDSO/clock-stub window a vDSO appended afterwards maps.
const HVPATCH_ROOT_APPENDED_WINDOWS: [(u64, u64); 3] = [
    (
        LINUX_PAGE_TABLES_BASE,
        LINUX_PAGE_TABLES_BASE + LINUX_PAGE_TABLES_SIZE,
    ),
    (
        LINUX_EL1_MAINT_BASE,
        LINUX_EL1_MAINT_BASE + LINUX_EL1_MAINT_SIZE,
    ),
    (
        crate::vdso::LINUX_VVAR_BASE,
        LINUX_EL0_CLOCK_STUB_BASE + LINUX_EL0_CLOCK_STUB_SIZE,
    ),
];

/// Make every EL0 address of a rebuilt image that none of its `owned`
/// mappings covers unmapped.
///
/// The exec rebuild starts from identity tables whose user leaves translate
/// every VA to the equal IPA. In a carrier those IPAs back another image (the
/// carrier's first root, whose image, interpreter and stack are mapped at
/// identity) or nothing; Linux has nothing mapped there in the new process.
/// Carrick's EL1-only ranges and the in-kernel GIC window keep their own
/// rule. The leaves keep their identity output as PROT_NONE; a later `mmap`
/// installs its own backing over them.
pub fn seal_unowned_user_space(
    mgr: &mut carrick_mmu_core::aarch64::PageTableManager,
    owned: &[(u64, u64)],
) -> Result<(), carrick_mmu_core::aarch64::PageTableError> {
    let mut keep: Vec<(u64, u64)> = owned
        .iter()
        .copied()
        .chain([
            (
                LINUX_KERNEL_REGION_BASE,
                LINUX_KERNEL_REGION_BASE + LINUX_KERNEL_REGION_SIZE,
            ),
            (
                LINUX_EL1_KERNEL_BASE,
                LINUX_EL1_KERNEL_BASE + LINUX_EL1_KERNEL_SIZE,
            ),
            (
                carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE,
                carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE
                    + carrick_el1_abi::EL1_DYNAMIC_METADATA_SIZE,
            ),
            (
                carrick_el1_abi::EL1_IPC_BASE,
                carrick_el1_abi::EL1_IPC_BASE + carrick_el1_abi::EL1_IPC_SIZE,
            ),
            (
                LINUX_GIC_WINDOW_BASE,
                LINUX_GIC_WINDOW_BASE + LINUX_GIC_WINDOW_SIZE,
            ),
            (LINUX_HVPATCH_ROOT_SLOT_BASE, LINUX_HVPATCH_RESERVED_END),
        ])
        .filter(|(start, end)| start < end)
        .collect();
    keep.sort_unstable();
    let mut cursor = LINUX_NULL_GUARD_END;
    let mut seal =
        |start: u64, end: u64| -> Result<(), carrick_mmu_core::aarch64::PageTableError> {
            if end <= start {
                return Ok(());
            }
            let len = usize::try_from(end - start)
                .map_err(|_| carrick_mmu_core::aarch64::PageTableError::BadAddress)?;
            mgr.set_prot_none(start, len, None).map(|_| ())
        };
    for (start, end) in keep {
        let start = start & !0xfff;
        let end = end.div_ceil(0x1000) * 0x1000;
        if start > cursor {
            seal(cursor, start.min(LINUX_HIGH_VA_THRESHOLD))?;
        }
        cursor = cursor.max(end);
        if cursor >= LINUX_HIGH_VA_THRESHOLD {
            return Ok(());
        }
    }
    seal(cursor, LINUX_HIGH_VA_THRESHOLD)
}

/// Build the per-mm HVPatch stage-1 image.
///
/// HVPatch assigns each logical address space a strong ASID generation and
/// retires that generation with `TLBI ASIDE1IS`. Every leaf in that address
/// space must therefore carry nG; a global leaf is outside ASID matching and
/// would survive the scoped invalidation. This transformation is deliberately
/// separate from [`stage1_identity_page_tables`], whose mature compatibility
/// users retain their historical global identity mappings.
pub fn stage1_hvpatch_page_tables() -> Vec<u8> {
    const NON_GLOBAL: u64 = 1 << 11;
    const TABLE_OR_PAGE: u64 = 0b11;
    const TABLE_ADDRESS_MASK: u64 = 0x0000_FFFF_FFFF_F000;
    const TABLE_BYTES: usize = 0x1000;

    fn scope_table(bytes: &mut [u8], table_offset: usize, level: usize, visited: &mut [bool]) {
        let table_index = table_offset / TABLE_BYTES;
        if visited.get(table_index).copied().unwrap_or(true) {
            return;
        }
        visited[table_index] = true;
        for index in 0..512_usize {
            let offset = table_offset + index * 8;
            let Some(raw) = bytes.get(offset..offset + 8) else {
                return;
            };
            let mut word = [0_u8; 8];
            word.copy_from_slice(raw);
            let descriptor = u64::from_le_bytes(word);
            // An empty slot has no translation to scope. An invalid slot that
            // retains its output (a sealed window, the heap) is re-validated
            // in place later and must already carry nG, like every leaf.
            if descriptor == 0 {
                continue;
            }
            if level < 3 && descriptor & 0b11 == TABLE_OR_PAGE {
                let child_pa = descriptor & TABLE_ADDRESS_MASK;
                let Some(child_offset) = child_pa
                    .checked_sub(LINUX_PAGE_TABLES_BASE)
                    .and_then(|offset| usize::try_from(offset).ok())
                    .filter(|offset| *offset + TABLE_BYTES <= bytes.len())
                else {
                    continue;
                };
                scope_table(bytes, child_offset, level + 1, visited);
            } else {
                bytes[offset..offset + 8].copy_from_slice(&(descriptor | NON_GLOBAL).to_le_bytes());
            }
        }
    }

    let mut bytes = stage1_identity_page_tables();
    let mut visited = vec![false; bytes.len() / TABLE_BYTES];
    scope_table(&mut bytes, 0, 0, &mut visited);
    // Reserve the COW aliases before the root becomes live. Splitting this
    // one kernel block here means EL1 can map a granted source/replacement
    // without allocating tables while it owns the exact-MM editor. The
    // aliases have no live translation outside that bounded copy operation.
    // Every later constructor of this MM's image (exec rebuild, fork child)
    // re-provisions through the same one writer.
    let mut manager = carrick_mmu_core::aarch64::PageTableManager::new(
        bytes,
        LINUX_PAGE_TABLES_BASE,
        AARCH64_LINUX_PAGE_TABLE_LAYOUT,
    );
    if let Err(error) = manager.provision_cow_copy_window(None) {
        carrick_fatal!(
            "mem::stage1_tables",
            "reserve EL1 COW copy aliases: {error:?}"
        );
    }
    manager.into_bytes().unwrap_or_else(|error| {
        carrick_fatal!(
            "mem::stage1_tables",
            "serialize EL1 COW copy aliases: {error:?}"
        );
    })
}

/// Build the carrier-owned stage-1 translation root for scoped EL1 maintenance
/// and for a vCPU running the EL1 scheduler with no thread (EL1 plan 1d).
///
/// Translates the kernel hole (`LINUX_KERNEL_REGION_BASE`, covering the EL1 maintenance
/// trampoline, vectors, and mailbox) and the EL1 region with
/// `KERNEL_BLOCK_FLAGS | NON_GLOBAL`, under ASID 0.
pub fn stage1_carrier_maintenance_page_tables() -> Vec<u8> {
    const NON_GLOBAL: u64 = 1 << 11;
    const KERNEL_BLOCK_FLAGS: u64 = ((1u64 << 54) | (1 << 10) | (0b11 << 8)) | 0b01;
    const PA_MASK_2MIB: u64 = 0x0000_FFFF_FFE0_0000;

    let size = LINUX_CARRIER_MAINT_ROOT_SIZE as usize;
    let mut bytes = vec![0_u8; size];

    let root_pa = LINUX_CARRIER_MAINT_ROOT_BASE;
    let l1_pa = root_pa + 0x1000;
    let l2_pa = root_pa + 0x2000;

    let table_descriptor = |next_pa: u64| -> u64 { (next_pa & 0x0000_FFFF_FFFF_F000) | 0b11 };

    // Page 0 (0x0000..0x1000): L0 table.
    // L0[0] covers 0..512 GiB, points to L1 table.
    bytes[0..8].copy_from_slice(&table_descriptor(l1_pa).to_le_bytes());

    // Page 1 (0x1000..0x2000): L1 table.
    // Index 180 covers LINUX_KERNEL_REGION_BASE (0x2D_0000_0000, 180 GiB). Points to L2 table.
    let kernel_l1_index = (LINUX_KERNEL_REGION_BASE >> 30) as usize; // 180
    let l1_off = 0x1000 + kernel_l1_index * 8;
    bytes[l1_off..l1_off + 8].copy_from_slice(&table_descriptor(l2_pa).to_le_bytes());

    // Page 2 (0x2000..0x3000): L2 table.
    // Index 0 covers 0x2D_0000_0000 .. 0x2D_0020_0000 (the 2 MiB kernel hole).
    // Maps the 2 MiB kernel hole with KERNEL_BLOCK_FLAGS | NON_GLOBAL.
    let kernel_block_desc =
        (LINUX_KERNEL_REGION_BASE & PA_MASK_2MIB) | KERNEL_BLOCK_FLAGS | NON_GLOBAL;
    let l2_off = 0x2000;
    bytes[l2_off..l2_off + 8].copy_from_slice(&kernel_block_desc.to_le_bytes());

    // The EL1 region (image, stacks, current tasks, zone tables), identity
    // mapped kernel-only: a vCPU with no thread runs the EL1 scheduler on
    // this root (EL1 plan 1d), so no process's tables need outlive its own
    // threads to keep an idle vCPU's translations valid.
    // The blocks the stack arena touches are translated page by page
    // through the shared tables in the EL1 region, so each slot's guard is
    // unmapped here too (#369): an idle vCPU's scheduler runs on this root.
    let el1_first = ((LINUX_EL1_KERNEL_BASE - LINUX_KERNEL_REGION_BASE) >> 21) as usize;
    let el1_blocks = (LINUX_EL1_KERNEL_SIZE >> 21) as usize;
    let stack_tables_first =
        carrick_el1_abi::EL1_REGION_BASE + carrick_el1_abi::EL1_STACK_TABLES_FIRST_OFFSET;
    for index in el1_first..el1_first + el1_blocks {
        let pa = LINUX_KERNEL_REGION_BASE + ((index as u64) << 21);
        let stack_table = pa
            .checked_sub(stack_tables_first)
            .map(|offset| offset / carrick_el1_abi::EL1_STACK_TABLE_SPAN)
            .filter(|table| *table < carrick_el1_abi::EL1_STACK_TABLE_PAGES as u64);
        let desc = match stack_table {
            Some(table) => {
                table_descriptor(carrick_el1_abi::EL1_STACK_GUARD_TABLES_BASE + table * 0x1000)
            }
            None => (pa & PA_MASK_2MIB) | KERNEL_BLOCK_FLAGS | NON_GLOBAL,
        };
        let off = l2_off + index * 8;
        bytes[off..off + 8].copy_from_slice(&desc.to_le_bytes());
    }

    let dyn_first =
        ((carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE - LINUX_KERNEL_REGION_BASE) >> 21) as usize;
    let dyn_blocks = (carrick_el1_abi::EL1_DYNAMIC_METADATA_SIZE >> 21) as usize;
    for index in dyn_first..dyn_first + dyn_blocks {
        let pa = LINUX_KERNEL_REGION_BASE + ((index as u64) << 21);
        let desc = (pa & PA_MASK_2MIB) | KERNEL_BLOCK_FLAGS | NON_GLOBAL;
        let off = l2_off + index * 8;
        bytes[off..off + 8].copy_from_slice(&desc.to_le_bytes());
    }

    // The shared IPC window: an idle vCPU's EL1 wakes and releases IPC
    // objects on this root too.
    let ipc_first = ((carrick_el1_abi::EL1_IPC_BASE - LINUX_KERNEL_REGION_BASE) >> 21) as usize;
    let ipc_blocks = (carrick_el1_abi::EL1_IPC_SIZE >> 21) as usize;
    for index in ipc_first..ipc_first + ipc_blocks {
        let pa = LINUX_KERNEL_REGION_BASE + ((index as u64) << 21);
        let desc = (pa & PA_MASK_2MIB) | KERNEL_BLOCK_FLAGS | NON_GLOBAL;
        let off = l2_off + index * 8;
        bytes[off..off + 8].copy_from_slice(&desc.to_le_bytes());
    }

    // The fourth page is the L1 table for the retained carrier table pool.
    // Pool primaries and extension arenas are physical custody, never EL0
    // mappings. A maintenance-root service can therefore address the exact
    // authenticated target root without borrowing its user translation.
    let pool_base = carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_BASE;
    let pool_size = carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_SIZE;
    let pool_l0 = ((pool_base >> 39) & 511) as usize * 8;
    bytes[pool_l0..pool_l0 + 8].copy_from_slice(&table_descriptor(root_pa + 0x3000).to_le_bytes());
    const POOL_FLAGS: u64 = KERNEL_BLOCK_FLAGS | NON_GLOBAL | (1 << 53);
    for pa in (pool_base..pool_base + pool_size).step_by(1 << 30) {
        let off = 0x3000 + ((pa >> 30) & 511) as usize * 8;
        bytes[off..off + 8].copy_from_slice(&(pa | POOL_FLAGS).to_le_bytes());
    }

    // Each scheduler slot owns two leaves of a retained L3 page in the EL1
    // region. Leaves start invalid and are initialized only by their claimant.
    let copy_l2 = 0x2000 + ((LINUX_EL1_SERVICE_COPY.start().raw() >> 21) & 511) as usize * 8;
    bytes[copy_l2..copy_l2 + 8].copy_from_slice(
        &table_descriptor(LINUX_EL1_SERVICE_COPY_TABLE.base().raw()).to_le_bytes(),
    );

    bytes
}

pub fn el0_trampoline_bytes() -> Vec<u8> {
    let size = LINUX_EL0_TRAMPOLINE_SIZE as usize;
    let mut bytes = vec![0_u8; size];
    // The host flips SCTLR_EL1.M from 0 to 1 via `set_sys_reg` before the
    // vCPU runs. ARMv8-A requires the guest to issue cache + TLB
    // maintenance after such a transition or fetches/data accesses may
    // hit stale pre-MMU translations and abort. The trampoline therefore
    // executes (in order):
    //   tlbi vmalle1is  — drop stage-1 TLB entries inner-shareable
    //   dsb sy          — make the invalidation observable
    //   ic ialluis      — drop instruction cache entries inner-shareable
    //   dsb sy          — make the I-cache invalidation observable
    //   isb             — synchronise instruction fetch with the new mapping
    //   clrex           — clear the local Exclusives monitor (musl LDAXR)
    //   eret            — drop to EL0 at the user entry
    let mut offset = 0;
    for opcode in [
        AARCH64_TLBI_VMALLE1IS_OPCODE,
        AARCH64_DSB_SY_OPCODE,
        AARCH64_IC_IALLUIS_OPCODE,
        AARCH64_DSB_SY_OPCODE,
        AARCH64_ISB_OPCODE,
        AARCH64_CLREX_OPCODE,
        AARCH64_ERET_OPCODE,
    ] {
        let bytes_le = opcode.to_le_bytes();
        bytes[offset..offset + bytes_le.len()].copy_from_slice(&bytes_le);
        offset += bytes_le.len();
    }
    let nop = AARCH64_NOP_OPCODE.to_le_bytes();
    while offset + nop.len() <= size {
        bytes[offset..offset + nop.len()].copy_from_slice(&nop);
        offset += nop.len();
    }
    bytes
}

/// Build the byte image of the EL1 stage-1 maintenance trampoline. Carrick
/// runs this on its own vCPU (PC = `LINUX_EL1_MAINT_BASE`, PSTATE = EL1h) after
/// editing page descriptors, to flush the stale stage-1 TLB so the guest
/// observes the new mapping. The closing `hvc #1` traps back to the host (a
/// completion marker distinct from the `hvc #2` syscall forward); the rest is
/// `nop` padding so an over-run is harmless.
pub fn el1_maintenance_bytes() -> Vec<u8> {
    let size = LINUX_EL1_MAINT_SIZE as usize;
    let mut bytes = vec![0_u8; size];
    let mut offset = 0;
    for opcode in [
        AARCH64_DSB_SY_OPCODE,         // make prior descriptor stores observable
        AARCH64_TLBI_VMALLE1IS_OPCODE, // drop all stage-1 TLB entries (IS)
        AARCH64_DSB_SY_OPCODE,         // make the invalidation observable
        AARCH64_ISB_OPCODE,            // resynchronise translation
        AARCH64_HVC1_OPCODE,           // trap back to host: maintenance complete
        AARCH64_HVC_SERVICE_OPCODE,    // trap back to host: service call complete
    ] {
        let bytes_le = opcode.to_le_bytes();
        bytes[offset..offset + bytes_le.len()].copy_from_slice(&bytes_le);
        offset += bytes_le.len();
    }
    let nop = AARCH64_NOP_OPCODE.to_le_bytes();
    while offset + nop.len() <= size {
        bytes[offset..offset + nop.len()].copy_from_slice(&nop);
        offset += nop.len();
    }
    let asid_offset = usize::try_from(LINUX_EL1_ASID_MAINT_BASE - LINUX_EL1_MAINT_BASE)
        .unwrap_or_else(|_| {
            carrick_fatal!(
                "mem::el1_trampoline",
                "relative offset to EL1 ASID maintenance trampoline ({:#x} - {:#x}) exceeded host pointer width",
                LINUX_EL1_ASID_MAINT_BASE,
                LINUX_EL1_MAINT_BASE
            );
        });
    let asid = el1_asid_maintenance_bytes();
    bytes[asid_offset..asid_offset + asid.len()].copy_from_slice(&asid);
    bytes
}

pub fn el1_asid_maintenance_bytes() -> Vec<u8> {
    [
        AARCH64_DSB_SY_OPCODE,
        AARCH64_TLBI_ASIDE1IS_X0_OPCODE,
        AARCH64_DSB_SY_OPCODE,
        AARCH64_ISB_OPCODE,
        AARCH64_HVC1_OPCODE,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect()
}

pub fn sigreturn_trampoline_bytes() -> Vec<u8> {
    let size = LINUX_SIGRETURN_TRAMPOLINE_SIZE as usize;
    let mut bytes = vec![0_u8; size];
    let mut offset = 0;
    for opcode in [
        AARCH64_MOV_X8_RT_SIGRETURN_OPCODE,
        AARCH64_SVC0_OPCODE,
        AARCH64_NOP_OPCODE,
    ] {
        let bytes_le = opcode.to_le_bytes();
        bytes[offset..offset + bytes_le.len()].copy_from_slice(&bytes_le);
        offset += bytes_le.len();
    }
    let nop = AARCH64_NOP_OPCODE.to_le_bytes();
    while offset + nop.len() <= size {
        bytes[offset..offset + nop.len()].copy_from_slice(&nop);
        offset += nop.len();
    }
    bytes
}

/// Build the byte image of the EL1 exception vector page. The first 2 KiB
/// is the AArch64 vector table (16 slots of 0x80 bytes each); the rest of
/// the page is filled with `nop`. Slot 0x400 ("Lower EL using AArch64,
/// synchronous") catches EL0 `svc #0` and re-traps to HVF via `hvc #2`;
/// every other slot is a bare `eret` so spurious exceptions just return.
pub fn el1_vectors_bytes() -> Vec<u8> {
    let size = LINUX_EL1_VECTORS_SIZE as usize;
    let mut bytes = vec![0_u8; size];
    let hvc = AARCH64_HVC_SYSCALL_OPCODE.to_le_bytes();
    let hvc_fault = AARCH64_HVC_FAULT_OPCODE.to_le_bytes();
    let hvc_kick = AARCH64_HVC_KICK_OPCODE.to_le_bytes();
    let eret = AARCH64_ERET_OPCODE.to_le_bytes();
    let nop = AARCH64_NOP_OPCODE.to_le_bytes();

    // Fill the 16 vector slots covering the first 2 KiB of the page.
    let mut slot_offset = 0;
    while slot_offset + AARCH64_VECTOR_SLOT_SIZE <= 16 * AARCH64_VECTOR_SLOT_SIZE
        && slot_offset + AARCH64_VECTOR_SLOT_SIZE <= size
    {
        let mut cursor = slot_offset;
        if slot_offset == AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET {
            bytes[cursor..cursor + hvc.len()].copy_from_slice(&hvc);
            cursor += hvc.len();
            bytes[cursor..cursor + eret.len()].copy_from_slice(&eret);
            cursor += eret.len();
        } else if slot_offset == AARCH64_VECTOR_LOWER_EL_IRQ_OFFSET {
            // Lower-EL IRQ slot: takes the virtual IRQ armed on an EL1 kick the
            // moment eret unmasks IRQs at EL0. Forwards to host via hvc #4.
            bytes[cursor..cursor + hvc_kick.len()].copy_from_slice(&hvc_kick);
            cursor += hvc_kick.len();
            bytes[cursor..cursor + eret.len()].copy_from_slice(&eret);
            cursor += eret.len();
        } else if slot_offset == AARCH64_VECTOR_CUR_EL_SP0_SYNC_OFFSET {
            // Fail loud: a synchronous exception at EL1 is carrick corruption,
            // never a legitimate guest event. Trap to the host (`hvc #3`) so it
            // reports ESR_EL1/ELR_EL1/FAR_EL1 instead of bare-`eret` spinning on
            // the re-faulting instruction. The host never resumes past this, so
            // the rest of the slot is harmless `nop` padding (filled below).
            bytes[cursor..cursor + hvc_fault.len()].copy_from_slice(&hvc_fault);
            cursor += hvc_fault.len();
        } else if slot_offset == AARCH64_VECTOR_CUR_EL_SPX_SYNC_OFFSET {
            // Written below, after the handler area is filled.
        } else {
            bytes[cursor..cursor + eret.len()].copy_from_slice(&eret);
            cursor += eret.len();
        }
        // Pad the rest of the slot with `nop` so an over-run on the
        // `eret`/`hvc;eret` body lands on harmless filler.
        while cursor + nop.len() <= slot_offset + AARCH64_VECTOR_SLOT_SIZE {
            bytes[cursor..cursor + nop.len()].copy_from_slice(&nop);
            cursor += nop.len();
        }
        slot_offset += AARCH64_VECTOR_SLOT_SIZE;
    }

    // Fill the rest of the page (past the 2 KiB vector table) with `nop`.
    let mut offset = 16 * AARCH64_VECTOR_SLOT_SIZE;
    while offset + nop.len() <= size {
        bytes[offset..offset + nop.len()].copy_from_slice(&nop);
        offset += nop.len();
    }
    write_el1_cur_el_sync_slot(&mut bytes, AARCH64_VECTOR_CUR_EL_SPX_SYNC_OFFSET);
    bytes
}

/// Legacy HVC vectors with the opt-in carrier descriptor-ceiling fstat guard.
/// Callers must map the fail-closed control page before installing this page.
pub fn el1_vectors_bytes_fd_ceiling() -> Vec<u8> {
    let mut bytes = el1_vectors_bytes();
    const HANDLER_BASE: usize = VECTOR_HANDLER_BASE;
    write_fstat_ceiling_dispatcher(&mut bytes, HANDLER_BASE, false);
    bytes
}

// ---- AArch64 encoders for the EL1 syscall-shim dispatcher ----
// `cmp x8, #imm` == `subs xzr, x8, #imm` (no shift). imm12 in bits[21:10].
fn enc_cmp_x8_imm(imm: u16) -> u32 {
    0xF100_011F | ((u32::from(imm) & 0xFFF) << 10)
}
// `b.eq <target>`: PC-relative, imm19 (in units of 4) in bits[23:5], cond=EQ(0).
fn enc_beq(pc: u64, target: u64) -> u32 {
    let imm19 = (((target as i64 - pc as i64) >> 2) as u32) & 0x7FFFF;
    0x5400_0000 | (imm19 << 5)
}
fn enc_bne(pc: u64, target: u64) -> u32 {
    let imm19 = (((target as i64 - pc as i64) >> 2) as u32) & 0x7FFFF;
    0x5400_0001 | (imm19 << 5)
}
fn enc_blt(pc: u64, target: u64) -> u32 {
    let imm19 = (((target as i64 - pc as i64) >> 2) as u32) & 0x7FFFF;
    0x5400_000B | (imm19 << 5)
}
fn enc_bls(pc: u64, target: u64) -> u32 {
    let imm19 = (((target as i64 - pc as i64) >> 2) as u32) & 0x7FFFF;
    0x5400_0009 | (imm19 << 5)
}
fn enc_bhs(pc: u64, target: u64) -> u32 {
    let imm19 = (((target as i64 - pc as i64) >> 2) as u32) & 0x7FFFF;
    0x5400_0002 | (imm19 << 5)
}
#[allow(dead_code)]
fn enc_blo(pc: u64, target: u64) -> u32 {
    let imm19 = (((target as i64 - pc as i64) >> 2) as u32) & 0x7FFFF;
    0x5400_0003 | (imm19 << 5)
}
/// `cmp xN, #imm12`.
fn enc_cmp_xn_imm(reg: u32, imm: u16) -> u32 {
    0xF100_001F | (u32::from(imm & 0xFFF) << 10) | ((reg & 31) << 5)
}

fn enc_b(pc: u64, target: u64) -> u32 {
    let imm26 = (((target as i64 - pc as i64) >> 2) as u32) & 0x03FF_FFFF;
    0x1400_0000 | imm26
}
fn enc_cbz_xn(reg: u32, pc: u64, target: u64) -> u32 {
    let imm19 = (((target as i64 - pc as i64) >> 2) as u32) & 0x7FFFF;
    0xB400_0000 | (imm19 << 5) | (reg & 0x1F)
}
// `cbz x0, <target>`: branch if x0 == 0. imm19 (units of 4) in bits[23:5], Rt=0.
fn enc_cbz_x0(pc: u64, target: u64) -> u32 {
    enc_cbz_xn(0, pc, target)
}

fn enc_cbz_wn(reg: u32, pc: u64, target: u64) -> u32 {
    let imm19 = (((target as i64 - pc as i64) >> 2) as u32) & 0x7FFFF;
    0x3400_0000 | (imm19 << 5) | (reg & 0x1F)
}
// `movz xn, #imm16, lsl #(hw*16)`.
fn enc_movz_xn(reg: u32, imm16: u16, hw: u32) -> u32 {
    0xD280_0000 | (hw << 21) | (u32::from(imm16) << 5) | (reg & 0x1F)
}
// `movz x0, #imm16, lsl #(hw*16)`.
fn enc_movz_x0(imm16: u16, hw: u32) -> u32 {
    enc_movz_xn(0, imm16, hw)
}
// `movk xn, #imm16, lsl #(hw*16)`.
fn enc_movk_xn(reg: u32, imm16: u16, hw: u32) -> u32 {
    0xF280_0000 | (hw << 21) | (u32::from(imm16) << 5) | (reg & 0x1F)
}
// `movk x0, #imm16, lsl #(hw*16)`.
fn enc_movk_x0(imm16: u16, hw: u32) -> u32 {
    enc_movk_xn(0, imm16, hw)
}
// `ldaddal xs, xt, [xn]`: atomically add xs with acquire-release ordering and
// return the previous value in xt. Register 31 discards that previous value.
fn enc_ldaddal_x(rs: u32, rt: u32, rn: u32) -> u32 {
    0xF8E0_0000 | ((rs & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rt & 0x1F)
}
fn enc_ldr_wt_xn(rt: u32, rn: u32, off: u64) -> u32 {
    0xB940_0000 | (((off as u32 / 4) & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)
}
// `ldr w0, [x0, #off]` (off must be a multiple of 4).
fn enc_ldr_w0_x0(off: u64) -> u32 {
    enc_ldr_wt_xn(0, 0, off)
}
// `ldr xt, [xn, #off]` (off must be a multiple of 8).
fn enc_ldr_xt_xn(rt: u32, rn: u32, off: u64) -> u32 {
    0xF940_0000 | (((off as u32 / 8) & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)
}
// `str xt, [xn, #off]` (off must be a multiple of 8).
fn enc_str_xt_xn(rt: u32, rn: u32, off: u64) -> u32 {
    0xF900_0000 | (((off as u32 / 8) & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)
}
// `add xd, xn, #imm12` (no shift).
fn enc_add_xd_xn_imm(rd: u32, rn: u32, imm: u16) -> u32 {
    0x9100_0000 | ((u32::from(imm) & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)
}

// `bic xd, xn, xm` (shifted register, no shift).
fn enc_bic_xd_xn_xm(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8A20_0000 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F)
}

fn enc_str_xt_sp(rt: u32, off: u64) -> u32 {
    0xF900_03E0 | (((off as u32 / 8) & 0xFFF) << 10) | (rt & 0x1F)
}

fn enc_ldr_xt_sp(rt: u32, off: u64) -> u32 {
    0xF940_03E0 | (((off as u32 / 8) & 0xFFF) << 10) | (rt & 0x1F)
}

fn enc_str_wt_sp(rt: u32, off: u64) -> u32 {
    0xB900_03E0 | (((off as u32 / 4) & 0xFFF) << 10) | (rt & 0x1F)
}

fn enc_ldr_wt_sp(rt: u32, off: u64) -> u32 {
    0xB940_03E0 | (((off as u32 / 4) & 0xFFF) << 10) | (rt & 0x1F)
}

/// `tbz xt, #bit, target`.
fn enc_tbz(rt: u32, bit: u32, pc: u64, target: u64) -> u32 {
    let imm14 = (((target as i64 - pc as i64) / 4) as u32) & 0x3FFF;
    0x3600_0000 | ((bit >> 5) << 31) | ((bit & 31) << 19) | (imm14 << 5) | rt
}
/// `add sp, sp, xm` (extended register, UXTX).
const fn enc_add_sp_sp_xm(rm: u32) -> u32 {
    0x8B20_63FF | (rm << 16)
}
/// `sub xd, sp, xm` (extended register, UXTX).
const fn enc_sub_xd_sp_xm(rd: u32, rm: u32) -> u32 {
    0xCB20_63E0 | (rm << 16) | rd
}
/// `sub sp, sp, xm` (extended register, UXTX).
const fn enc_sub_sp_sp_xm(rm: u32) -> u32 {
    0xCB20_63FF | (rm << 16)
}
fn enc_add_xd_sp(rd: u32, imm: u16) -> u32 {
    0x9100_03E0 | ((u32::from(imm) & 0xFFF) << 10) | (rd & 0x1F)
}

fn enc_movz_w16(imm: u16) -> u32 {
    0x5280_0010 | (u32::from(imm) << 5)
}

fn enc_cmp_w16_imm(imm: u16) -> u32 {
    0x7100_021F | ((u32::from(imm) & 0xFFF) << 10)
}

// `ldar wt, [xn]`.  The ceiling authority publishes with Release ordering, so
// the EL1 reader must use the matching acquire load for both the gate and C.
fn enc_ldar_wt_xn(rt: u32, rn: u32) -> u32 {
    0x88DF_FC00 | ((rn & 0x1F) << 5) | (rt & 0x1F)
}
// `cmp w0, #imm` / `cmp w0, w16`.
fn enc_cmp_w0_imm(imm: u16) -> u32 {
    0x7100_001F | ((u32::from(imm) & 0xFFF) << 10)
}
fn enc_cmp_w0_w16() -> u32 {
    0x6B10_001F
}
// `movn x0, #8` materializes the Linux 64-bit return value -EBADF without touching
// any argument register other than x0 (the syscall return register).
fn enc_movn_x0_ebadf() -> u32 {
    0x9280_0100
}

fn write_x16_address(bytes: &mut [u8], cursor: &mut usize, base: u64) {
    debug_assert_eq!(
        base >> 48,
        0,
        "EL1 control addresses need only three mov immediates"
    );
    let put = |bytes: &mut [u8], off: usize, op: u32| {
        bytes[off..off + 4].copy_from_slice(&op.to_le_bytes());
    };
    for (imm, hw) in [
        ((base & 0xFFFF) as u16, 0),
        (((base >> 16) & 0xFFFF) as u16, 1),
        (((base >> 32) & 0xFFFF) as u16, 2),
    ] {
        let op = if hw == 0 {
            enc_movz_xn(16, imm, hw)
        } else {
            enc_movk_xn(16, imm, hw)
        };
        put(bytes, *cursor, op);
        *cursor += 4;
    }
}

/// Emit the EL1 exception-fixup handler for current-EL SPx synchronous exceptions (slot 0x200).
/// When ELR_EL1 is inside the EL1 image and `fixup_pc` is armed in CurrentTask, redirects
/// ELR_EL1 to `fixup_pc` and erets. Otherwise, traps loud via `hvc #3`. A fault taken with SP
/// in (or within the scratch of) an EL1 stack guard (#369) traps loud without storing anything,
/// and a fault whose FAR is in a guard traps loud even with a fixup armed.
fn write_el1_cur_el_sync_slot(bytes: &mut [u8], slot_offset: usize) {
    let put = |bytes: &mut [u8], off: usize, op: u32| {
        bytes[off..off + 4].copy_from_slice(&op.to_le_bytes());
    };
    // The handler outgrew the slot's 32 instructions when it gained the
    // stack-guard check, so the slot branches to its own declared region of
    // the vector page (`VECTOR_PAGE_REGIONS`).
    put(
        bytes,
        slot_offset,
        enc_b(slot_offset as u64, EL1_CUR_EL_SYNC_HANDLER_OFFSET as u64),
    );
    let mut cursor = EL1_CUR_EL_SYNC_HANDLER_OFFSET;
    let emit = |bytes: &mut [u8], cursor: &mut usize, opcode: u32| {
        put(bytes, *cursor, opcode);
        *cursor += 4;
    };

    // 1. Alloc scratch space and save x16, x17 -- unless the scratch would
    //    land in an EL1 stack guard (#369). An overflow faulted on its guard
    //    with SP at or below the slot's usable base; storing scratch there
    //    would fault again and walk SP down into the neighbour slot's stack.
    //    With no register free, swap x0 and SP arithmetically, test the
    //    usable-half address bit of the new SP, and swap back. A clear bit
    //    (a guard, or an SP outside the arena, which fails loud anyway)
    //    reports the original fault through `hvc #3` without a store.
    emit(bytes, &mut cursor, 0xD100_83FF); // sub sp, sp, #32
    emit(bytes, &mut cursor, enc_add_sp_sp_xm(0)); // add sp, sp, x0
    emit(bytes, &mut cursor, enc_sub_xd_sp_xm(0, 0)); // sub x0, sp, x0 (x0 = new sp)
    let tbz_guard = cursor;
    emit(bytes, &mut cursor, 0); // tbz x0, #USABLE_BIT, guard_hit
    emit(bytes, &mut cursor, enc_sub_xd_sp_xm(0, 0)); // sub x0, sp, x0 (x0 restored)
    emit(bytes, &mut cursor, enc_sub_sp_sp_xm(0)); // sub sp, sp, x0 (sp = new sp)
    emit(bytes, &mut cursor, 0xA900_47F0); // stp x16, x17, [sp]
    // 1b. A fault whose address is an EL1 stack guard is a stack overflow,
    //     never a user access an armed fixup may absorb: fail loud. The
    //     guarded user copies refuse any range in the EL1 kernel window
    //     before arming a fixup (`user_range_overlaps_el1_kernel`, Carrick's
    //     access_ok), so a guard FAR under an armed fixup is always the
    //     kernel's own overflow.
    emit(bytes, &mut cursor, AARCH64_MRS_FAR_EL1_X16_OPCODE); // mrs x16, far_el1
    let guard_base = carrick_el1_abi::EL1_STACKS_BASE;
    emit(
        bytes,
        &mut cursor,
        enc_movz_xn(17, ((guard_base >> 16) & 0xFFFF) as u16, 1),
    );
    emit(
        bytes,
        &mut cursor,
        enc_movk_xn(17, ((guard_base >> 32) & 0xFFFF) as u16, 2),
    );
    emit(bytes, &mut cursor, 0xCB11_0210); // sub x16, x16, x17
    emit(
        bytes,
        &mut cursor,
        enc_movz_xn(
            17,
            ((carrick_el1_abi::EL1_STACKS_SIZE >> 16) & 0xFFFF) as u16,
            1,
        ),
    );
    emit(bytes, &mut cursor, 0xEB11_021F); // cmp x16, x17
    let bhs_not_guard = cursor;
    emit(bytes, &mut cursor, 0); // b.hs not_guard
    let tbz_far_guard = cursor;
    emit(bytes, &mut cursor, 0); // tbz x16, #USABLE_BIT, fail_loud
    let not_guard = cursor;
    put(
        bytes,
        bhs_not_guard,
        enc_bhs(bhs_not_guard as u64, not_guard as u64),
    );
    // 2. Read faulting PC
    emit(bytes, &mut cursor, AARCH64_MRS_ELR_EL1_X16_OPCODE); // mrs x16, elr_el1

    // 3. Check if ELR_EL1 is inside the EL1 kernel image (EL1_REGION_BASE..+EL1_IMAGE_SIZE)
    let el1_base = carrick_el1_abi::EL1_REGION_BASE + carrick_el1_abi::EL1_IMAGE_OFFSET;
    emit(
        bytes,
        &mut cursor,
        enc_movz_xn(17, ((el1_base >> 16) & 0xFFFF) as u16, 1),
    );
    emit(
        bytes,
        &mut cursor,
        enc_movk_xn(17, ((el1_base >> 32) & 0xFFFF) as u16, 2),
    );
    emit(bytes, &mut cursor, 0xCB11_0210); // sub x16, x16, x17
    const _: () = {
        let size = carrick_el1_abi::EL1_IMAGE_SIZE.raw();
        assert!(size.is_multiple_of(1 << 16));
        assert!(size < (1u64 << 32));
    };
    emit(
        bytes,
        &mut cursor,
        enc_movz_xn(
            17,
            ((carrick_el1_abi::EL1_IMAGE_SIZE.raw() >> 16) & 0xFFFF) as u16,
            1,
        ),
    );
    emit(bytes, &mut cursor, 0xEB11_021F); // cmp x16, x17
    let bhs_fail1 = cursor;
    emit(bytes, &mut cursor, 0); // bhs fail_loud

    // 4. Compute slot index from SP_EL1 before the exception:
    //    original_sp = sp + 32; slot = (original_sp - EL1_STACKS_BASE) >> STRIDE_SHIFT
    emit(bytes, &mut cursor, enc_add_xd_sp(16, 32));
    let stacks_base = carrick_el1_abi::EL1_STACKS_BASE;
    emit(
        bytes,
        &mut cursor,
        enc_movz_xn(17, ((stacks_base >> 16) & 0xFFFF) as u16, 1),
    );
    emit(
        bytes,
        &mut cursor,
        enc_movk_xn(17, ((stacks_base >> 32) & 0xFFFF) as u16, 2),
    );
    emit(bytes, &mut cursor, 0xCB11_0210); // sub x16, x16, x17
    let stacks_size = carrick_el1_abi::EL1_STACKS_SIZE;
    emit(
        bytes,
        &mut cursor,
        enc_movz_xn(17, ((stacks_size >> 16) & 0xFFFF) as u16, 1),
    );
    emit(bytes, &mut cursor, 0xEB11_021F); // cmp x16, x17
    let bhs_fail2 = cursor;
    emit(bytes, &mut cursor, 0); // bhs fail_loud
    // lsr x16, x16, #EL1_STACK_STRIDE_SHIFT (slot index 0..255)
    emit(
        bytes,
        &mut cursor,
        0xD340_FC00 | (carrick_el1_abi::EL1_STACK_STRIDE_SHIFT << 16) | (16 << 5) | 16,
    );

    // 5. Load fixup_pc from CurrentTask[slot]:
    //    task_addr = EL1_CURRENT_TASKS_BASE + (slot << CURRENT_TASK_STRIDE_SHIFT)
    let tasks_base = carrick_el1_abi::EL1_CURRENT_TASKS_BASE;
    emit(
        bytes,
        &mut cursor,
        enc_movz_xn(17, ((tasks_base >> 16) & 0xFFFF) as u16, 1),
    );
    emit(
        bytes,
        &mut cursor,
        enc_movk_xn(17, ((tasks_base >> 32) & 0xFFFF) as u16, 2),
    );
    emit(
        bytes,
        &mut cursor,
        0x8B10_0231 | (carrick_el1_abi::CURRENT_TASK_STRIDE_SHIFT << 10),
    ); // add x17, x17, x16, lsl #CURRENT_TASK_STRIDE_SHIFT (CurrentTask[slot])
    emit(bytes, &mut cursor, enc_ldr_xt_xn(16, 17, 24)); // ldr x16, [x17, #24] (fixup_pc)
    let cbz_fail = cursor;
    emit(bytes, &mut cursor, 0); // cbz x16, fail_loud

    // 6. Fixup armed: clear fixup_pc and redirect ELR_EL1
    emit(bytes, &mut cursor, enc_str_xt_xn(31, 17, 24)); // str xzr, [x17, #24]
    emit(bytes, &mut cursor, 0xD518_4030); // msr elr_el1, x16

    // 7. Restore scratch registers and resume at fixup_pc via eret
    emit(bytes, &mut cursor, 0xA940_47F0); // ldp x16, x17, [sp]
    emit(bytes, &mut cursor, 0x9100_83FF); // add sp, sp, #32
    emit(bytes, &mut cursor, AARCH64_ERET_OPCODE);

    // 8. Fail loud: restore registers and issue hvc #3
    let fail_loud = cursor;
    emit(bytes, &mut cursor, 0xA940_47F0); // ldp x16, x17, [sp]
    emit(bytes, &mut cursor, 0x9100_83FF); // add sp, sp, #32
    emit(bytes, &mut cursor, AARCH64_HVC_FAULT_OPCODE);

    // 9. Guard hit: restore x0 and SP (nothing was stored) and fail loud.
    let guard_hit = cursor;
    emit(bytes, &mut cursor, enc_sub_xd_sp_xm(0, 0)); // sub x0, sp, x0 (x0 restored)
    emit(bytes, &mut cursor, enc_sub_sp_sp_xm(0)); // sub sp, sp, x0 (sp = new sp)
    emit(bytes, &mut cursor, 0x9100_83FF); // add sp, sp, #32
    emit(bytes, &mut cursor, AARCH64_HVC_FAULT_OPCODE);
    put(
        bytes,
        tbz_guard,
        enc_tbz(
            0,
            carrick_el1_abi::EL1_STACK_USABLE_BIT,
            tbz_guard as u64,
            guard_hit as u64,
        ),
    );

    // Patch forward branches to fail_loud
    put(
        bytes,
        bhs_fail1,
        enc_bhs(bhs_fail1 as u64, fail_loud as u64),
    );
    put(
        bytes,
        bhs_fail2,
        enc_bhs(bhs_fail2 as u64, fail_loud as u64),
    );
    put(
        bytes,
        cbz_fail,
        enc_cbz_xn(16, cbz_fail as u64, fail_loud as u64),
    );
    put(
        bytes,
        tbz_far_guard,
        enc_tbz(
            16,
            carrick_el1_abi::EL1_STACK_USABLE_BIT,
            tbz_far_guard as u64,
            fail_loud as u64,
        ),
    );

    assert!(
        cursor <= EL1_CUR_EL_SYNC_HANDLER_OFFSET + EL1_CUR_EL_SYNC_HANDLER_SIZE,
        "current-EL synchronous handler overruns its region"
    );
}

/// Emit the argument-preserving AArch64 fstat(80) fast return.  It returns
/// `-EBADF` only for a nonnegative fd strictly greater than the carrier's
/// published maximum while the carrier gate is exactly enabled.  Every other
/// case restores x16 and takes the supplied ordinary dispatch path.
fn write_fstat_ceiling_handler(
    bytes: &mut [u8],
    handler: usize,
    fallthrough: usize,
    count_with_identity_page: bool,
) {
    let put = |bytes: &mut [u8], off: usize, op: u32| {
        bytes[off..off + 4].copy_from_slice(&op.to_le_bytes());
    };
    let mut cursor = handler;
    put(bytes, cursor, AARCH64_MSR_TPIDR_EL1_X16_OPCODE);
    cursor += 4;
    write_x16_address(
        bytes,
        &mut cursor,
        LINUX_FD_CEILING_CONTROL_BASE + LINUX_FD_CEILING_OFF_GATE,
    );
    put(bytes, cursor, enc_ldar_wt_xn(16, 16));
    cursor += 4;
    put(
        bytes,
        cursor,
        enc_cmp_w16_imm(FD_CEILING_GATE_ENABLED as u16),
    );
    cursor += 4;
    let gate_closed = cursor;
    cursor += 4;
    write_x16_address(bytes, &mut cursor, LINUX_FD_CEILING_CONTROL_BASE);
    put(bytes, cursor, enc_ldar_wt_xn(16, 16));
    cursor += 4;
    // Negative fds must remain on the host path.  They are architecturally
    // invalid too, but treating their sign-extended x0 as an unsigned large
    // descriptor would blur the signed ABI decoding contract.
    put(bytes, cursor, enc_cmp_w0_imm(0));
    cursor += 4;
    let negative_fd = cursor;
    cursor += 4;
    put(bytes, cursor, enc_cmp_w0_w16());
    cursor += 4;
    let in_range = cursor;
    cursor += 4;
    if count_with_identity_page {
        // x0 is no longer an argument after the fd comparisons succeeded.  It
        // keeps the identity-page base while x16 holds the counter value, so
        // the store cannot accidentally address the counter value itself.
        let base = LINUX_IDENTITY_PAGE_BASE;
        put(bytes, cursor, enc_movz_x0((base & 0xFFFF) as u16, 0));
        cursor += 4;
        put(
            bytes,
            cursor,
            enc_movk_x0(((base >> 16) & 0xFFFF) as u16, 1),
        );
        cursor += 4;
        put(
            bytes,
            cursor,
            enc_movk_x0(((base >> 32) & 0xFFFF) as u16, 2),
        );
        cursor += 4;
        put(
            bytes,
            cursor,
            enc_ldr_xt_xn(16, 0, IDENTITY_OFF_SHIM_SYSCALLS),
        );
        cursor += 4;
        put(bytes, cursor, enc_add_xd_xn_imm(16, 16, 1));
        cursor += 4;
        put(
            bytes,
            cursor,
            enc_str_xt_xn(16, 0, IDENTITY_OFF_SHIM_SYSCALLS),
        );
        cursor += 4;
    }
    put(bytes, cursor, enc_movn_x0_ebadf());
    cursor += 4;
    put(bytes, cursor, AARCH64_MRS_TPIDR_EL1_X16_OPCODE);
    cursor += 4;
    put(bytes, cursor, AARCH64_ERET_OPCODE);
    cursor += 4;
    let fallback = cursor;
    put(bytes, cursor, AARCH64_MRS_TPIDR_EL1_X16_OPCODE);
    cursor += 4;
    put(bytes, cursor, enc_b(cursor as u64, fallthrough as u64));

    put(
        bytes,
        gate_closed,
        enc_bne(gate_closed as u64, fallback as u64),
    );
    put(
        bytes,
        negative_fd,
        enc_blt(negative_fd as u64, fallback as u64),
    );
    put(bytes, in_range, enc_bls(in_range as u64, fallback as u64));
}

fn write_fstat_ceiling_dispatcher(
    bytes: &mut [u8],
    handler: usize,
    count_with_identity_page: bool,
) {
    let put = |bytes: &mut [u8], off: usize, op: u32| {
        bytes[off..off + 4].copy_from_slice(&op.to_le_bytes());
    };
    let dispatch = AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET;
    // The lower-EL synchronous vector also sees faults and sysreg traps.  x8
    // can contain a stale syscall number in those frames, so establish SVC64
    // before considering fstat just as the identity shim does.
    let fallthrough = dispatch + 40;
    put(bytes, dispatch, AARCH64_MSR_TPIDR_EL1_X16_OPCODE);
    put(bytes, dispatch + 4, AARCH64_MRS_ESR_EL1_X16_OPCODE);
    put(bytes, dispatch + 8, AARCH64_LSR_X16_X16_26_OPCODE);
    put(bytes, dispatch + 12, AARCH64_CMP_X16_SVC64_OPCODE);
    put(bytes, dispatch + 16, AARCH64_MRS_TPIDR_EL1_X16_OPCODE);
    put(
        bytes,
        dispatch + 20,
        enc_bne((dispatch + 20) as u64, fallthrough as u64),
    );
    put(bytes, dispatch + 24, enc_cmp_x8_imm(80));
    put(
        bytes,
        dispatch + 28,
        enc_beq((dispatch + 28) as u64, handler as u64),
    );
    put(bytes, dispatch + 32, enc_cmp_x8_imm(57));
    put(
        bytes,
        dispatch + 36,
        enc_beq((dispatch + 36) as u64, handler as u64),
    );
    put(bytes, fallthrough, AARCH64_HVC_SYSCALL_OPCODE);
    put(bytes, fallthrough + 4, AARCH64_ERET_OPCODE);
    write_fstat_ceiling_handler(bytes, handler, fallthrough, count_with_identity_page);
}

/// Like [`el1_vectors_bytes`], but the lower-EL synchronous slot (0x400) holds
/// the syscall-shim dispatcher: a `cmp x8`/`b.eq` chain that services the
/// [`IDENTITY_SYSCALLS`] directly at EL1 (loading the answer from the identity
/// page into `x0` and `eret`-ing — zero VM exits), falling through to the
/// legacy `hvc #2; eret` for everything else. If the runtime clears the
/// `IDENTITY_OFF_SHIM_ENABLED` flag, matched identity syscalls fall through as
/// well; this is required once seccomp is active because filters must see
/// identity syscalls before they execute. Every other slot is unchanged.
///
/// The dispatcher first checks `ESR_EL1.EC`: the lower-EL sync vector catches
/// faults and sysreg traps as well as SVCs, and x8 can still hold a prior
/// syscall number when a following instruction faults. Non-SVC exceptions must
/// fall through to the host HVC decoder, not be answered as stale identity
/// syscalls. That guard preserves x16 via an EL1-only scratch sysreg before
/// either the fast path or fallthrough. After that, the dispatcher clobbers only
/// NZCV (the `cmp`s) and — on the intercepted paths — `x0` (the syscall return
/// register). The fallthrough path for non-identity syscalls leaves all GPRs
/// untouched so the host sees an unperturbed syscall frame. The enabled guard
/// lives inside each matched handler and uses only `x0`; if the guard is
/// disabled, that matched no-arg identity syscall traps normally with `x0`
/// already clobbered, but no syscall argument semantics are lost. `eret`
/// restores EL0's PSTATE from SPSR_EL1, so the flag clobber is invisible. The
/// per-syscall handlers live in the page's `nop` tail (past the 2 KiB vector
/// table), branch-reachable from the slot, and build the (kernel-hole, AP=00)
/// identity-page address only after the syscall number matches.
fn el1_vectors_bytes_shim_inner(fd_ceiling: bool) -> Vec<u8> {
    // Start from the legacy page (all slots = eret, 0x400 = hvc #2; eret, tail
    // = nop) and overwrite the sync slot + the handler tail.
    let mut bytes = el1_vectors_bytes();
    let put = |bytes: &mut [u8], off: usize, op: u32| {
        bytes[off..off + 4].copy_from_slice(&op.to_le_bytes());
    };

    // Handlers go in the nop tail right after the 16-slot (2 KiB) vector table.
    const HANDLER_BASE: usize = VECTOR_HANDLER_BASE; // 0x800
    const PAGE_HANDLER_LEN: usize = 14 * 4;
    const FSTAT_CEILING_COUNTED_HANDLER_LEN: usize = 26 * 4;
    let base = LINUX_IDENTITY_PAGE_BASE;
    let (lo, mid, hi) = (
        (base & 0xFFFF) as u16,
        ((base >> 16) & 0xFFFF) as u16,
        ((base >> 32) & 0xFFFF) as u16,
    );
    debug_assert_eq!(
        base >> 48,
        0,
        "identity page base needs only 3 mov immediates"
    );

    let dispatch = AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET;
    let mut cursor = dispatch;
    const ESR_GUARD_LEN: usize = 6 * 4;
    let ceiling_syscalls = if fd_ceiling { 2 } else { 0 };
    let fallthrough = dispatch + ESR_GUARD_LEN + (IDENTITY_SYSCALLS.len() + ceiling_syscalls) * 8;
    put(&mut bytes, cursor, AARCH64_MSR_TPIDR_EL1_X16_OPCODE);
    put(&mut bytes, cursor + 4, AARCH64_MRS_ESR_EL1_X16_OPCODE);
    put(&mut bytes, cursor + 8, AARCH64_LSR_X16_X16_26_OPCODE);
    put(&mut bytes, cursor + 12, AARCH64_CMP_X16_SVC64_OPCODE);
    put(&mut bytes, cursor + 16, AARCH64_MRS_TPIDR_EL1_X16_OPCODE);
    put(
        &mut bytes,
        cursor + 20,
        enc_bne((cursor + 20) as u64, fallthrough as u64),
    );
    cursor += ESR_GUARD_LEN;
    for (i, &(nr, off)) in IDENTITY_SYSCALLS.iter().enumerate() {
        let handler = HANDLER_BASE + i * PAGE_HANDLER_LEN;
        // dispatcher: cmp x8,#nr ; b.eq handler
        put(&mut bytes, cursor, enc_cmp_x8_imm(nr));
        put(
            &mut bytes,
            cursor + 4,
            enc_beq((cursor + 4) as u64, handler as u64),
        );
        cursor += 8;
        // handler: if enabled, build the page base in x0, count the serviced
        // syscall (see `IDENTITY_OFF_SHIM_SYSCALLS`), load the field, eret.
        // x16 is free scratch inside the handler: the dispatcher saved the
        // guest's x16 to TPIDR_EL1 and TPIDR_EL1 still holds it, so the
        // handler re-restores it before eret.
        put(&mut bytes, handler, enc_movz_x0(lo, 0));
        put(&mut bytes, handler + 4, enc_movk_x0(mid, 1));
        put(&mut bytes, handler + 8, enc_movk_x0(hi, 2));
        put(
            &mut bytes,
            handler + 12,
            enc_ldr_w0_x0(IDENTITY_OFF_SHIM_ENABLED),
        );
        put(
            &mut bytes,
            handler + 16,
            enc_cbz_x0((handler + 16) as u64, fallthrough as u64),
        );
        put(&mut bytes, handler + 20, enc_movz_x0(lo, 0));
        put(&mut bytes, handler + 24, enc_movk_x0(mid, 1));
        put(&mut bytes, handler + 28, enc_movk_x0(hi, 2));
        put(
            &mut bytes,
            handler + 32,
            enc_ldr_xt_xn(16, 0, IDENTITY_OFF_SHIM_SYSCALLS),
        );
        put(&mut bytes, handler + 36, enc_add_xd_xn_imm(16, 16, 1));
        put(
            &mut bytes,
            handler + 40,
            enc_str_xt_xn(16, 0, IDENTITY_OFF_SHIM_SYSCALLS),
        );
        put(&mut bytes, handler + 44, enc_ldr_w0_x0(off));
        put(&mut bytes, handler + 48, AARCH64_MRS_TPIDR_EL1_X16_OPCODE);
        put(&mut bytes, handler + 52, AARCH64_ERET_OPCODE);
    }
    let fstat_handler = HANDLER_BASE + IDENTITY_SYSCALLS.len() * PAGE_HANDLER_LEN;
    if fd_ceiling {
        // fstat(80) and close(57) are argument-bearing, so they have their own guard that preserves
        // x0..x5 on every host-dispatch fallback.  Unlike the identity entries they
        // are eligible only when the carrier-global descriptor-ceiling gate is
        // explicitly enabled.
        put(&mut bytes, cursor, enc_cmp_x8_imm(80));
        put(
            &mut bytes,
            cursor + 4,
            enc_beq((cursor + 4) as u64, fstat_handler as u64),
        );
        cursor += 8;
        put(&mut bytes, cursor, enc_cmp_x8_imm(57));
        put(
            &mut bytes,
            cursor + 4,
            enc_beq((cursor + 4) as u64, fstat_handler as u64),
        );
        cursor += 8;
    }
    // The fallthrough trap lands after the guarded process and fd dispatch.
    debug_assert_eq!(fallthrough, cursor);

    if fd_ceiling {
        write_fstat_ceiling_handler(&mut bytes, fstat_handler, fallthrough, true);
    }
    // Fallthrough: not intercepted -> forward to the host like the legacy slot.
    put(&mut bytes, fallthrough, AARCH64_HVC_SYSCALL_OPCODE);
    put(&mut bytes, fallthrough + 4, AARCH64_ERET_OPCODE);
    debug_assert!(
        cursor + 8 <= dispatch + AARCH64_VECTOR_SLOT_SIZE,
        "shim dispatcher overruns its 0x80 vector slot"
    );
    debug_assert!(
        if fd_ceiling {
            fstat_handler + FSTAT_CEILING_COUNTED_HANDLER_LEN
        } else {
            fstat_handler
        } <= MAILBOX_HANDLER_OFFSET,
        "shim handlers overrun into the mailbox handler region"
    );
    bytes
}

pub fn el1_vectors_bytes_shim() -> Vec<u8> {
    el1_vectors_bytes_shim_inner(false)
}

pub fn el1_vectors_bytes_shim_fd_ceiling() -> Vec<u8> {
    el1_vectors_bytes_shim_inner(true)
}

const MAILBOX_HANDLER_OFFSET: usize = 0xA00;
const MAILBOX_HANDLER_SIZE: usize = 0x220;
/// The ordinary request capture: the same offset in every mailbox image (the
/// optional fstat guard and EL1 hook branch are NOP-padded when absent).
const MAILBOX_CAPTURE_OFFSET: usize = MAILBOX_HANDLER_OFFSET + 44;

const EL1_VECTOR_HOOK_OFFSET: usize = 0x1000;
/// The hooks store each entry's syscall position in its frame (#2900):
/// `xzr` (after the `SVC`) or the resume-point word.
const FRAME_POSITION_OFFSET: u64 = carrick_el1_abi::TRAP_FRAME_POSITION_OFFSET;
const FRAME_POSITION_AT_SYSCALL: u16 = carrick_el1_abi::TRAP_FRAME_AT_SYSCALL_WORD;
const _: () = assert!(MAILBOX_HANDLER_OFFSET + MAILBOX_HANDLER_SIZE <= EL1_VECTOR_HOOK_OFFSET);
/// The current-EL synchronous handler (exception fixups, stack-guard check,
/// fail-loud report): every vector image's 0x200 slot branches here, in the
/// last 0x100 bytes before the EL1 hook. The clock transport ends below it.
const EL1_CUR_EL_SYNC_HANDLER_OFFSET: usize = EL1_VECTOR_HOOK_OFFSET - EL1_CUR_EL_SYNC_HANDLER_SIZE;
const EL1_CUR_EL_SYNC_HANDLER_SIZE: usize = 0x100;
// The handler and hooks encode these with `sub/add sp, #32`, `sub #0x130` and
// movz/movk of bits 16..47: keep the encodings tied to their ABI constants.
const _: () = {
    assert!(carrick_el1_abi::EL1_FAULT_VECTOR_SCRATCH == 32);
    assert!(carrick_el1_abi::TRAP_FRAME_ALLOCATION == 0x130);
    assert!(carrick_el1_abi::EL1_STACKS_BASE & 0xFFFF == 0);
    assert!(carrick_el1_abi::EL1_STACKS_BASE < 1 << 48);
    assert!(carrick_el1_abi::EL1_STACKS_SIZE & 0xFFFF == 0);
    assert!(carrick_el1_abi::EL1_STACKS_SIZE < 1 << 32);
};
/// Guest-virtual range of the current-EL synchronous handler in the EL1
/// vector page: an `hvc #3` taken from it reports an EL1 exception the
/// vector refused to fix up (the host classifies stack-guard hits, #369).
pub fn el1_cur_el_sync_handler_range() -> core::ops::Range<u64> {
    let start = LINUX_EL1_VECTORS_BASE + EL1_CUR_EL_SYNC_HANDLER_OFFSET as u64;
    start..start + EL1_CUR_EL_SYNC_HANDLER_SIZE as u64
}
/// The legacy-mailbox fstat ceiling handler (fd ceiling without the
/// identity fast path).
const MAILBOX_FSTAT_HANDLER_OFFSET: usize = 0x900;
const MAILBOX_FSTAT_HANDLER_SIZE: usize = 0x100;
/// The shim and identity fast-path handlers after the 2 KiB vector table.
const VECTOR_HANDLER_BASE: usize = 16 * AARCH64_VECTOR_SLOT_SIZE;
const VECTOR_HANDLER_SIZE: usize = MAILBOX_FSTAT_HANDLER_OFFSET - VECTOR_HANDLER_BASE;
/// The EL0 IRQ hook ([`El1IrqMode::Gic`]): the lower-EL IRQ slot branches
/// here, and it enters the EL1 image with an interrupt frame.
const EL0_IRQ_HOOK_OFFSET: usize = 0x2000;
/// Synthetic EL0 return checkpoint after a host-forwarded syscall. It shares
/// the IRQ hook's 4 KiB code island but does not acknowledge a physical IRQ.
const EL0_SIGNAL_HOOK_OFFSET: usize = 0x2800;

// Reserve the last 32 bytes of the signal hook island for its fatal entry.
const NATIVE_OWNER_CANCEL_ENTRY_OFFSET: usize = EL0_FAULT_HOOK_OFFSET - 32;

/// Durable entry to the existing fatal checkpoint. The entry PC survives
/// executor migration; its prefix re-establishes the fatal selector in the
/// destination's Idle mailbox before the shared signal hook reads it.
pub const fn native_owner_cancel_entry() -> u64 {
    LINUX_EL1_VECTORS_BASE + NATIVE_OWNER_CANCEL_ENTRY_OFFSET as u64
}

/// Entry to the EL0 signal checkpoint hook (`SignalCheck`).
pub const fn el0_signal_hook_entry() -> u64 {
    LINUX_EL1_VECTORS_BASE + EL0_SIGNAL_HOOK_OFFSET as u64
}

/// The EL0 fault hook: the lower-EL sync slot branches here for every
/// non-SVC exception (EC 0x20 instruction and EC 0x24 data aborts, and the
/// BRK, step, undefined, alignment and FP classes, #1502), saving all
/// architectural registers, ESR and FAR, calling the EL1 image, and
/// forwarding via legacy HVC if unhandled.
const EL0_FAULT_HOOK_OFFSET: usize = 0x3000;

/// Every occupant of the 16 KiB EL1 vector page, as `(name, offset, size)`.
/// Each writer stays inside its own entry (asserted where it emits, and by
/// `vector_page_occupants_stay_in_their_regions` over every image), and the
/// entries are pairwise disjoint (asserted here). Writers placed by bare
/// literals once overlapped: #704's relocated current-EL handler and the
/// clock transport both claimed 0xC00 (#369).
const VECTOR_PAGE_REGIONS: [(&str, usize, usize); 12] = [
    ("vector table", 0, 16 * AARCH64_VECTOR_SLOT_SIZE),
    (
        "identity and fstat fast paths",
        VECTOR_HANDLER_BASE,
        VECTOR_HANDLER_SIZE,
    ),
    (
        "mailbox fstat ceiling",
        MAILBOX_FSTAT_HANDLER_OFFSET,
        MAILBOX_FSTAT_HANDLER_SIZE,
    ),
    (
        "syscall mailbox",
        MAILBOX_HANDLER_OFFSET,
        MAILBOX_HANDLER_SIZE,
    ),
    ("clock transport", el1_clock::ENTRY, el1_clock::SIZE),
    (
        "current-EL synchronous",
        EL1_CUR_EL_SYNC_HANDLER_OFFSET,
        EL1_CUR_EL_SYNC_HANDLER_SIZE,
    ),
    (
        "EL1 vector hook",
        EL1_VECTOR_HOOK_OFFSET,
        EL0_IRQ_HOOK_OFFSET - EL1_VECTOR_HOOK_OFFSET,
    ),
    (
        "EL0 IRQ hook",
        EL0_IRQ_HOOK_OFFSET,
        EL0_SIGNAL_HOOK_OFFSET - EL0_IRQ_HOOK_OFFSET,
    ),
    (
        "EL0 signal hook",
        EL0_SIGNAL_HOOK_OFFSET,
        NATIVE_OWNER_CANCEL_ENTRY_OFFSET - EL0_SIGNAL_HOOK_OFFSET,
    ),
    (
        "native owner cancel entry",
        NATIVE_OWNER_CANCEL_ENTRY_OFFSET,
        EL0_FAULT_HOOK_OFFSET - NATIVE_OWNER_CANCEL_ENTRY_OFFSET,
    ),
    (
        "EL0 fault hook",
        EL0_FAULT_HOOK_OFFSET,
        RESUME_INVALIDATION_OFFSET - EL0_FAULT_HOOK_OFFSET,
    ),
    (
        "resume invalidation",
        RESUME_INVALIDATION_OFFSET,
        LINUX_EL1_VECTORS_SIZE as usize - RESUME_INVALIDATION_OFFSET,
    ),
];
const _: () = {
    let mut i = 0;
    while i < VECTOR_PAGE_REGIONS.len() {
        let (_, a, a_len) = VECTOR_PAGE_REGIONS[i];
        assert!(a_len > 0 && a + a_len <= LINUX_EL1_VECTORS_SIZE as usize);
        let mut j = i + 1;
        while j < VECTOR_PAGE_REGIONS.len() {
            let (_, b, b_len) = VECTOR_PAGE_REGIONS[j];
            assert!(
                a + a_len <= b || b + b_len <= a,
                "vector page occupants overlap"
            );
            j += 1;
        }
        i += 1;
    }
};

/// Whether guest EL0 takes interrupts into Carrick's EL1 kernel. The HVF
/// carrier chooses it (`carrick_vmm_hvf::gic`), one reader for the VM, the
/// kick vehicle and these bytes; every other backend and the
/// `CARRICK_HVF_GIC=0` hatch use [`El1IrqMode::Masked`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum El1IrqMode {
    /// No interrupt controller: EL1 never unmasks IRQs, the current-EL IRQ
    /// slots are a bare `eret` and the lower-EL IRQ slot forwards the owed
    /// kick with `hvc #4` (the pre-GIC vector bytes, unchanged).
    Masked,
    /// Hypervisor.framework's in-kernel GICv3 (EL1 plan 1c): every return to
    /// EL0 through the served path unmasks IRQs, and an interrupt taken at
    /// EL0 enters the EL1 image through the EL0 IRQ hook (the virtual timer
    /// preempts, a reschedule SGI switches, the kick SGI leaves through
    /// `hvc #4`). EL1 itself never unmasks IRQs: an idle vCPU waits in WFI
    /// with IRQs masked and acknowledges by polling, so the current-EL IRQ
    /// slot fails loud.
    Gic,
}

/// How the EL1 hook is entered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HookEntry {
    /// An EL0 `svc` (from the mailbox handler): a forward goes to the
    /// mailbox capture; the EL1 image may return `Action::Idle`.
    Syscall,
    /// An IRQ taken at EL0 (from the lower-EL IRQ slot): the frame's
    /// syndrome is 0, and a forward leaves through `hvc #4` at that EL0
    /// boundary.
    Irq,
    SignalCheck,
    /// An EL0 synchronous exception other than an SVC (an abort, BRK, step,
    /// undefined instruction, alignment or FP trap): a forward restores all
    /// registers and leaves through `legacy_hvc` (`hvc #2`).
    Fault,
}

/// Emit an EL1 hook: save the EL0 frame on the slot's EL1 stack, call the
/// EL1 image, and leave by `eret` (served), by the forward path, or (a
/// syscall hook only) by the idle exit.
fn write_el1_vector_hook(
    bytes: &mut [u8],
    hook_offset: usize,
    mailbox_capture: usize,
    irq: El1IrqMode,
    scheduler_irq_entry: Option<usize>,
) {
    let _ = write_el1_hook(
        bytes,
        hook_offset,
        mailbox_capture,
        irq,
        HookEntry::Syscall,
        scheduler_irq_entry,
    );
}

fn write_el1_hook(
    bytes: &mut [u8],
    hook_offset: usize,
    mailbox_capture: usize,
    irq: El1IrqMode,
    entry: HookEntry,
    scheduler_irq_entry: Option<usize>,
) -> usize {
    let put = |bytes: &mut [u8], off: usize, op: u32| {
        bytes[off..off + 4].copy_from_slice(&op.to_le_bytes());
    };
    let mut cursor = hook_offset;
    let emit = |bytes: &mut [u8], cursor: &mut usize, opcode: u32| {
        put(bytes, *cursor, opcode);
        *cursor += 4;
    };

    // 1. Save x16 and x17 into mailbox slot using SP_EL1
    emit(
        bytes,
        &mut cursor,
        enc_str_xt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X16),
    );
    emit(
        bytes,
        &mut cursor,
        enc_str_xt_sp(17, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X17),
    );

    // 2. Compute slot index in x17: slot = (SP_EL1 - LINUX_SYSCALL_MAILBOX_BASE) >> 8
    emit(bytes, &mut cursor, 0x9100_03F0); // mov x16, sp
    let mb_base = LINUX_SYSCALL_MAILBOX_BASE;
    emit(
        bytes,
        &mut cursor,
        enc_movz_xn(17, (mb_base & 0xFFFF) as u16, 0),
    );
    emit(
        bytes,
        &mut cursor,
        enc_movk_xn(17, ((mb_base >> 16) & 0xFFFF) as u16, 1),
    );
    emit(
        bytes,
        &mut cursor,
        enc_movk_xn(17, ((mb_base >> 32) & 0xFFFF) as u16, 2),
    );
    emit(bytes, &mut cursor, 0xCB11_0211); // sub x17, x16, x17 (x17 = slot * 256)
    emit(bytes, &mut cursor, 0xD348_FE31); // lsr x17, x17, #8  (x17 = slot)

    // 3. Compute per-vCPU stack top and TrapFrame pointer in x16:
    //    stack_top = EL1_STACKS_BASE + STRIDE + (slot << STRIDE_SHIFT): the
    //    top of the slot's usable stack, above its guard (#369)
    //    frame_ptr = stack_top - TRAP_FRAME_ALLOCATION (0x130)
    let stack_first_top = carrick_el1_abi::stack_slot_top(0);
    emit(
        bytes,
        &mut cursor,
        enc_movz_xn(16, (stack_first_top & 0xFFFF) as u16, 0),
    );
    emit(
        bytes,
        &mut cursor,
        enc_movk_xn(16, ((stack_first_top >> 16) & 0xFFFF) as u16, 1),
    );
    emit(
        bytes,
        &mut cursor,
        enc_movk_xn(16, ((stack_first_top >> 32) & 0xFFFF) as u16, 2),
    );
    // add x16, x16, x17, lsl #EL1_STACK_STRIDE_SHIFT
    emit(
        bytes,
        &mut cursor,
        0x8B11_0210 | (carrick_el1_abi::EL1_STACK_STRIDE_SHIFT << 10),
    );
    emit(bytes, &mut cursor, 0xD104_C210); // sub x16, x16, #0x130 (TrapFrame pointer)

    // 4. Save x0..x15, x18..x30 to TrapFrame [x16, #(r * 8)]
    for r in 0..=15 {
        emit(bytes, &mut cursor, enc_str_xt_xn(r, 16, (r * 8) as u64));
    }
    for r in 18..=30 {
        emit(bytes, &mut cursor, enc_str_xt_xn(r, 16, (r * 8) as u64));
    }
    // Original x16, x17 from mailbox:
    emit(
        bytes,
        &mut cursor,
        enc_ldr_xt_sp(0, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X16),
    );
    emit(bytes, &mut cursor, enc_str_xt_xn(0, 16, 128)); // x[16]
    emit(
        bytes,
        &mut cursor,
        enc_ldr_xt_sp(0, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X17),
    );
    emit(bytes, &mut cursor, enc_str_xt_xn(0, 16, 136)); // x[17]
    emit(bytes, &mut cursor, enc_ldr_xt_xn(0, 16, 0)); // restore x0

    // 5. Save slot, elr, spsr, esr, far
    emit(bytes, &mut cursor, enc_str_xt_xn(17, 16, 272)); // slot at offset 272
    emit(bytes, &mut cursor, 0xD538_4031); // mrs x17, elr_el1
    emit(bytes, &mut cursor, enc_str_xt_xn(17, 16, 248)); // elr at offset 248
    emit(bytes, &mut cursor, 0xD538_4011); // mrs x17, spsr_el1
    emit(bytes, &mut cursor, enc_str_xt_xn(17, 16, 256)); // spsr at offset 256
    match entry {
        HookEntry::Syscall | HookEntry::Fault => {
            emit(bytes, &mut cursor, 0xD538_5211); // mrs x17, esr_el1
            emit(bytes, &mut cursor, enc_str_xt_xn(17, 16, 264)); // esr at offset 264
            emit(bytes, &mut cursor, AARCH64_MRS_FAR_EL1_X17_OPCODE); // mrs x17, far_el1
            emit(bytes, &mut cursor, enc_str_xt_xn(17, 16, 280)); // far at offset 280
            if entry == HookEntry::Syscall {
                // An SVC's ELR is after its instruction (#2900).
                emit(
                    bytes,
                    &mut cursor,
                    enc_str_xt_xn(31, 16, FRAME_POSITION_OFFSET),
                );
            } else {
                // A fault resumes at the faulting instruction.
                emit(
                    bytes,
                    &mut cursor,
                    enc_movz_xn(17, FRAME_POSITION_AT_SYSCALL, 0),
                );
                emit(
                    bytes,
                    &mut cursor,
                    enc_str_xt_xn(17, 16, FRAME_POSITION_OFFSET),
                );
            }
        }
        // An interrupt frame: syndrome 0 (an SVC's never is).
        HookEntry::Irq | HookEntry::SignalCheck => {
            if entry == HookEntry::SignalCheck {
                // The host provides only restart eligibility; the native
                // signal owner still decides whether SA_RESTART applies.
                emit(
                    bytes,
                    &mut cursor,
                    enc_ldr_wt_sp(17, AARCH64_SYSCALL_MAILBOX_OFF_RESPONSE_ACTION),
                );
                emit(bytes, &mut cursor, enc_cmp_w16_imm(6) | (1 << 5));
                let ordinary_signal_branch = cursor;
                emit(bytes, &mut cursor, 0);
                // NativeOwnerCancel enters from the EL0 PC the vCPU stopped
                // at, or a fault's: a resume point, never after an SVC (#2900).
                emit(
                    bytes,
                    &mut cursor,
                    enc_movz_xn(17, FRAME_POSITION_AT_SYSCALL, 0),
                );
                emit(
                    bytes,
                    &mut cursor,
                    enc_str_xt_xn(17, 16, FRAME_POSITION_OFFSET),
                );
                emit(bytes, &mut cursor, enc_movz_w16(0xfffc) | 1);
                let fatal_store_branch = cursor;
                emit(bytes, &mut cursor, 0);
                let ordinary_signal = cursor;
                // The host checkpoints a forwarded SVC at its own return.
                emit(
                    bytes,
                    &mut cursor,
                    enc_str_xt_xn(31, 16, FRAME_POSITION_OFFSET),
                );
                emit(bytes, &mut cursor, enc_cmp_w16_imm(5) | (1 << 5)); // cmp w17, #5
                let eligible_branch = cursor;
                emit(bytes, &mut cursor, 0);
                emit(bytes, &mut cursor, enc_movz_w16(0xfffd) | 1); // no restart
                let store_branch = cursor;
                emit(bytes, &mut cursor, 0);
                let eligible = cursor;
                emit(bytes, &mut cursor, enc_movz_w16(0xfffe) | 1);
                let store = cursor;
                put(
                    bytes,
                    ordinary_signal_branch,
                    enc_bne(ordinary_signal_branch as u64, ordinary_signal as u64),
                );
                put(
                    bytes,
                    fatal_store_branch,
                    enc_b(fatal_store_branch as u64, store as u64),
                );
                put(
                    bytes,
                    eligible_branch,
                    enc_bne(eligible_branch as u64, eligible as u64),
                );
                put(
                    bytes,
                    store_branch,
                    enc_b(store_branch as u64, store as u64),
                );
                emit(bytes, &mut cursor, enc_str_xt_xn(17, 16, 264));
                emit(
                    bytes,
                    &mut cursor,
                    enc_ldr_xt_sp(17, AARCH64_SYSCALL_MAILBOX_OFF_ARGS),
                );
                emit(bytes, &mut cursor, enc_str_xt_xn(17, 16, 280));
            } else {
                emit(bytes, &mut cursor, enc_str_xt_xn(31, 16, 264));
                emit(bytes, &mut cursor, enc_str_xt_xn(31, 16, 280));
                // An interrupt resumes at the interrupted instruction.
                emit(
                    bytes,
                    &mut cursor,
                    enc_movz_xn(17, FRAME_POSITION_AT_SYSCALL, 0),
                );
                emit(
                    bytes,
                    &mut cursor,
                    enc_str_xt_xn(17, 16, FRAME_POSITION_OFFSET),
                );
            }
        }
    }

    // 6. Switch SP to TrapFrame and prepare x0 as frame argument. The idle
    //    entry (EL1 plan 1d) starts HERE in the EL0 IRQ hook, with x16 at a
    //    frame the host prepared: an executor with no thread enters its
    //    vCPU in the EL1 scheduler.
    let frame_entry = cursor;
    emit(bytes, &mut cursor, 0x9100_021F); // mov sp, x16
    emit(bytes, &mut cursor, 0x9100_03E0); // mov x0, sp

    // 7. Load entry address from image header at EL1_IMAGE_BASE + 8 and call carrick_el1_syscall
    let entry_ptr = carrick_el1_abi::EL1_REGION_BASE + carrick_el1_abi::EL1_IMAGE_OFFSET + 8;
    emit(
        bytes,
        &mut cursor,
        enc_movz_xn(16, (entry_ptr & 0xFFFF) as u16, 0),
    );
    emit(
        bytes,
        &mut cursor,
        enc_movk_xn(16, ((entry_ptr >> 16) & 0xFFFF) as u16, 1),
    );
    emit(
        bytes,
        &mut cursor,
        enc_movk_xn(16, ((entry_ptr >> 32) & 0xFFFF) as u16, 2),
    );
    emit(bytes, &mut cursor, enc_ldr_xt_xn(17, 16, 0)); // ldr x17, [x16] (entry_offset)
    emit(bytes, &mut cursor, 0xD100_2210); // sub x16, x16, #8 (EL1_IMAGE_BASE)
    emit(bytes, &mut cursor, 0x8B11_0210); // add x16, x16, x17
    emit(bytes, &mut cursor, 0xD63F_0200); // blr x16

    // 8. Check return value: Action::Idle == 3 (the idle exit: no thread is
    //    left on the vCPU), Action::Served == 0, anything else forwards.
    let idle_branch = {
        emit(bytes, &mut cursor, enc_cmp_xn_imm(0, 3)); // cmp x0, #3
        let at = cursor;
        emit(bytes, &mut cursor, 0); // b.eq idle_exit (placeholder)
        Some(at)
    };
    emit(bytes, &mut cursor, 0xF100_001F); // cmp x0, #0
    let forward_branch = cursor;
    emit(bytes, &mut cursor, 0); // b.ne forward_label (placeholder)

    // ===== SERVED PATH (x0 == 0) =====
    //
    // EL0's return state goes back into ELR/SPSR_EL1 FIRST, and the
    // pending-host-work check comes after it, because a host kick can stop
    // the vCPU at any instruction here. The engine owes such a kick to the
    // EL0 boundary (`carrick_aarch64::owed_kick`): it publishes the kick to
    // this slot's `pending_host_work` and clears `I` in the live SPSR_EL1.
    // A kick absorbed before the check is seen by the check and re-enters the
    // scheduler through its IRQ boundary. A kick absorbed after the check
    // finds SPSR_EL1 already final, so its unmask survives to `eret` and the
    // kick IRQ is taken at the first EL0 instruction. With the check before the reload
    // (as it once was), a kick absorbed between the two had its unmask
    // overwritten by the saved, masked copy: EL0 ran on with the kick
    // pending and masked, and a page-table drain waiting on that vCPU waited
    // until the thread's next host exit, forever for a thread that computes.
    // Nothing between the check and `eret` may write SPSR_EL1.
    //
    // GIC mode returns to EL0 with IRQs unmasked (`I` cleared in the reloaded
    // SPSR_EL1, before the pending-host-work check below, so nothing after
    // the check writes SPSR_EL1): an interrupt pending now or later, the
    // virtual timer, a reschedule SGI or the owed kick SGI, is taken at EL0
    // through the EL0 IRQ hook. EL1 itself never unmasks IRQs. The guest
    // never sees the internal DAIF mode: public signal frames mask DAIF out via
    // `AARCH64_EL0_USER_PSTATE_MASK` (and `rt_sigreturn` re-applies `0x3c0`
    // internally), while core notes normalize via `carrick_hal::el0_visible_pstate`.
    emit(bytes, &mut cursor, 0x9100_03F0); // mov x16, sp (TrapFrame pointer)
    emit(bytes, &mut cursor, enc_ldr_xt_xn(17, 16, 272)); // ldr x17, [x16, #272] (slot)
    emit(bytes, &mut cursor, enc_ldr_xt_xn(1, 16, 248)); // elr
    emit(bytes, &mut cursor, 0xD518_4021); // msr elr_el1, x1
    emit(bytes, &mut cursor, enc_ldr_xt_xn(1, 16, 256)); // spsr
    if irq == El1IrqMode::Gic {
        emit(bytes, &mut cursor, enc_movz_xn(2, 0x80, 0)); // mov x2, #PSTATE.I
        emit(bytes, &mut cursor, enc_bic_xd_xn_xm(1, 1, 2)); // bic x1, x1, x2
        // A late-work scheduler re-entry reuses this frame. Keep its saved
        // return state identical to the finalized live SPSR_EL1.
        emit(bytes, &mut cursor, enc_str_xt_xn(1, 16, 256));
    }
    emit(bytes, &mut cursor, 0xD518_4001); // msr spsr_el1, x1

    // Check pending_host_work before eret
    let tasks_base = carrick_el1_abi::EL1_CURRENT_TASKS_BASE;
    emit(
        bytes,
        &mut cursor,
        enc_movz_xn(1, (tasks_base & 0xFFFF) as u16, 0),
    );
    emit(
        bytes,
        &mut cursor,
        enc_movk_xn(1, ((tasks_base >> 16) & 0xFFFF) as u16, 1),
    );
    emit(
        bytes,
        &mut cursor,
        enc_movk_xn(1, ((tasks_base >> 32) & 0xFFFF) as u16, 2),
    );
    emit(
        bytes,
        &mut cursor,
        0x8B11_0021 | (carrick_el1_abi::CURRENT_TASK_STRIDE_SHIFT << 10),
    ); // add x1, x1, x17, lsl #CURRENT_TASK_STRIDE_SHIFT (CurrentTask[slot])
    emit(bytes, &mut cursor, 0x9100_A021); // add x1, x1, #40 (&pending_host_work)
    emit(bytes, &mut cursor, enc_ldar_wt_xn(2, 1)); // ldar w2, [x1]
    let cbz_skip = cursor;
    emit(bytes, &mut cursor, 0); // cbz w2, skip_label (placeholder)
    if entry == HookEntry::Syscall {
        // The syscall is complete: the host must not replay it.
        emit(bytes, &mut cursor, 0x9100_1021); // add x1, x1, #4 (&served_with_work)
        emit(bytes, &mut cursor, (enc_movz_w16(1) & !31) | 2); // cause bits are not replay policy
        emit(bytes, &mut cursor, 0x889F_FC22); // stlr w2, [x1] (mark served_with_work = 1)
    }
    // On a GIC carrier late host work is a scheduler event, even when the
    // handler just served the original frame. Recast the retained frame as
    // an IRQ and re-enter the common scheduler boundary. A native owner can
    // then park and publish its handoff before the driver reaches any host
    // boundary. The IRQ hook itself uses its own frame entry, closing the same
    // race if work arrives after an IRQ handler returned `Served`. The masked
    // hatch has no interrupt controller to acknowledge and no zone owner, so
    // its late work forwards the frame to the host unchanged.
    let reenters_scheduler = scheduler_irq_entry.is_some() || entry == HookEntry::Irq;
    if reenters_scheduler {
        emit(bytes, &mut cursor, enc_str_xt_xn(31, 16, 264)); // esr = 0 (IRQ)
        // The served frame's ELR is its next instruction: a resume point.
        emit(
            bytes,
            &mut cursor,
            enc_movz_xn(2, FRAME_POSITION_AT_SYSCALL, 0),
        );
        emit(
            bytes,
            &mut cursor,
            enc_str_xt_xn(2, 16, FRAME_POSITION_OFFSET),
        );
    }
    let late_work_branch = cursor;
    emit(bytes, &mut cursor, 0); // b scheduler IRQ entry or forward target
    let skip_label = cursor;
    put(
        bytes,
        cbz_skip,
        enc_cbz_wn(2, cbz_skip as u64, skip_label as u64),
    );

    // Restore SP_EL1 to mailbox pointer
    emit(
        bytes,
        &mut cursor,
        enc_movz_xn(1, (mb_base & 0xFFFF) as u16, 0),
    );
    emit(
        bytes,
        &mut cursor,
        enc_movk_xn(1, ((mb_base >> 16) & 0xFFFF) as u16, 1),
    );
    emit(
        bytes,
        &mut cursor,
        enc_movk_xn(1, ((mb_base >> 32) & 0xFFFF) as u16, 2),
    );
    emit(bytes, &mut cursor, 0x8B11_2031); // add x17, x1, x17, lsl #8
    emit(bytes, &mut cursor, 0x9100_023F); // mov sp, x17 (restores SP_EL1)
    // Restore x1..x15, x18..x30
    for r in 1..=15 {
        emit(bytes, &mut cursor, enc_ldr_xt_xn(r, 16, (r * 8) as u64));
    }
    for r in 18..=30 {
        emit(bytes, &mut cursor, enc_ldr_xt_xn(r, 16, (r * 8) as u64));
    }
    emit(bytes, &mut cursor, enc_ldr_xt_xn(17, 16, 136)); // x17
    emit(bytes, &mut cursor, enc_ldr_xt_xn(0, 16, 0)); // x0 (return value from frame.x[0])
    emit(bytes, &mut cursor, enc_ldr_xt_xn(16, 16, 128)); // x16
    emit(bytes, &mut cursor, 0xD69F_03E0); // eret

    // ===== FORWARD PATH (x0 != 0) =====
    let forward_target = cursor;
    put(
        bytes,
        forward_branch,
        enc_bne(forward_branch as u64, forward_target as u64),
    );
    let late_work_target = match (scheduler_irq_entry, entry) {
        (Some(scheduler), _) => scheduler,
        (None, HookEntry::Irq) => frame_entry,
        (None, _) => forward_target,
    };
    put(
        bytes,
        late_work_branch,
        enc_b(late_work_branch as u64, late_work_target as u64),
    );

    emit(bytes, &mut cursor, 0x9100_03F0); // mov x16, sp (TrapFrame pointer)
    // Restore SP_EL1 to mailbox pointer
    emit(bytes, &mut cursor, enc_ldr_xt_xn(17, 16, 272)); // ldr x17, [x16, #272] (slot)
    emit(
        bytes,
        &mut cursor,
        enc_movz_xn(1, (mb_base & 0xFFFF) as u16, 0),
    );
    emit(
        bytes,
        &mut cursor,
        enc_movk_xn(1, ((mb_base >> 16) & 0xFFFF) as u16, 1),
    );
    emit(
        bytes,
        &mut cursor,
        enc_movk_xn(1, ((mb_base >> 32) & 0xFFFF) as u16, 2),
    );
    emit(bytes, &mut cursor, 0x8B11_2031); // add x17, x1, x17, lsl #8
    emit(bytes, &mut cursor, 0x9100_023F); // mov sp, x17 (restores SP_EL1)
    // Restore ELR, SPSR, ESR, and FAR
    emit(bytes, &mut cursor, enc_ldr_xt_xn(17, 16, 248)); // elr
    emit(bytes, &mut cursor, 0xD518_4031); // msr elr_el1, x17
    emit(bytes, &mut cursor, enc_ldr_xt_xn(17, 16, 256)); // spsr
    emit(bytes, &mut cursor, 0xD518_4011); // msr spsr_el1, x17
    if entry == HookEntry::Syscall || entry == HookEntry::Fault {
        emit(bytes, &mut cursor, enc_ldr_xt_xn(17, 16, 264)); // esr
        emit(bytes, &mut cursor, 0xD518_5211); // msr esr_el1, x17
        emit(bytes, &mut cursor, enc_ldr_xt_xn(17, 16, 280)); // far
        emit(bytes, &mut cursor, AARCH64_MSR_FAR_EL1_X17_OPCODE); // msr far_el1, x17
    }
    // Restore x0..x15, x18..x30
    for r in 0..=15 {
        emit(bytes, &mut cursor, enc_ldr_xt_xn(r, 16, (r * 8) as u64));
    }
    for r in 18..=30 {
        emit(bytes, &mut cursor, enc_ldr_xt_xn(r, 16, (r * 8) as u64));
    }
    emit(bytes, &mut cursor, enc_ldr_xt_xn(17, 16, 136)); // x17
    emit(bytes, &mut cursor, enc_ldr_xt_xn(16, 16, 128)); // x16
    match entry {
        HookEntry::Syscall => {
            let branch_to_capture = cursor;
            emit(
                bytes,
                &mut cursor,
                enc_b(branch_to_capture as u64, mailbox_capture as u64),
            );
        }
        HookEntry::Irq | HookEntry::SignalCheck => {
            // The EL0 boundary kick exit: ELR/SPSR_EL1 hold the interrupted
            // EL0 state, which the host's `hvc #4` decode makes the live PC
            // and PSTATE. A native signal checkpoint with newly owed host
            // work needs this same boundary, never the fault-only `hvc #3`.
            emit(bytes, &mut cursor, AARCH64_HVC_KICK_OPCODE);
            emit(bytes, &mut cursor, AARCH64_ERET_OPCODE);
        }
        HookEntry::Fault => {
            // The unhandled fault exit: restore registers, leave with hvc #2 to legacy_hvc
            let branch_to_legacy = cursor;
            emit(
                bytes,
                &mut cursor,
                enc_b(branch_to_legacy as u64, mailbox_capture as u64),
            );
        }
    }

    // ===== IDLE EXIT (x0 == Action::Idle) =====
    //
    // No thread is on the vCPU: the syscall's (or the interrupted) thread is
    // in its zone record, and nothing else runs here, or the next thread
    // needs its executor. Restore SP_EL1 to the mailbox slot (the executor's
    // invariant at every host boundary) and leave with `hvc #5`. There is no
    // EL0 state to return to; a resume past the `hvc` is Carrick corruption
    // and fails loud.
    if let Some(idle_branch) = idle_branch {
        let idle_exit = cursor;
        put(
            bytes,
            idle_branch,
            enc_beq(idle_branch as u64, idle_exit as u64),
        );
        emit(bytes, &mut cursor, 0x9100_03F0); // mov x16, sp (TrapFrame pointer)
        emit(bytes, &mut cursor, enc_ldr_xt_xn(17, 16, 272)); // ldr x17, [x16, #272] (slot)
        emit(
            bytes,
            &mut cursor,
            enc_movz_xn(1, (mb_base & 0xFFFF) as u16, 0),
        );
        emit(
            bytes,
            &mut cursor,
            enc_movk_xn(1, ((mb_base >> 16) & 0xFFFF) as u16, 1),
        );
        emit(
            bytes,
            &mut cursor,
            enc_movk_xn(1, ((mb_base >> 32) & 0xFFFF) as u16, 2),
        );
        emit(bytes, &mut cursor, 0x8B11_2031); // add x17, x1, x17, lsl #8
        emit(bytes, &mut cursor, 0x9100_023F); // mov sp, x17 (restores SP_EL1)
        emit(bytes, &mut cursor, AARCH64_HVC_IDLE_OPCODE);
        emit(bytes, &mut cursor, AARCH64_HVC_FAULT_OPCODE);
    }

    debug_assert!(
        cursor
            <= match entry {
                HookEntry::Irq => EL0_SIGNAL_HOOK_OFFSET,
                HookEntry::SignalCheck => NATIVE_OWNER_CANCEL_ENTRY_OFFSET,
                _ => hook_offset + 0x1000,
            },
        "EL1 hook overruns its 4 KiB of the vector page"
    );
    frame_entry
}

/// Install the EL0 IRQ hook ([`El1IrqMode::Gic`]): the lower-EL IRQ slot
/// (where an interrupt taken at EL0 lands, SP_EL1 on the slot's mailbox)
/// branches to an EL1 hook that saves the EL0 frame, marks it an interrupt
/// (syndrome 0) and calls the EL1 image; and the current-EL IRQ slot fails
/// loud, because EL1 never unmasks IRQs.
fn write_scheduler_irq_hook(bytes: &mut [u8], hook_offset: usize, irq: El1IrqMode) -> usize {
    write_el1_hook(bytes, hook_offset, 0, irq, HookEntry::Irq, None)
}

fn write_el0_irq_hook(bytes: &mut [u8], hook_offset: usize) -> usize {
    let put = |bytes: &mut [u8], off: usize, op: u32| {
        bytes[off..off + 4].copy_from_slice(&op.to_le_bytes());
    };
    let frame_entry = write_scheduler_irq_hook(bytes, hook_offset, El1IrqMode::Gic);
    let slot = AARCH64_VECTOR_LOWER_EL_IRQ_OFFSET;
    put(bytes, slot, enc_b(slot as u64, hook_offset as u64));
    put(bytes, slot + 4, AARCH64_NOP_OPCODE);
    let slot = AARCH64_VECTOR_CUR_EL_SPX_IRQ_OFFSET;
    put(bytes, slot, AARCH64_HVC_FAULT_OPCODE);
    frame_entry
}

/// The idle entry (EL1 plan 1d): where an executor with no thread starts its
/// vCPU so the EL1 scheduler runs there. It is the EL0 IRQ hook's call into
/// the EL1 image, entered with EL1h, IRQs masked, `x16` at the slot's
/// [`carrick_el1_abi::TrapFrame`] (prepared by the host: `slot` set, `elr` 0
/// marking the idle entry) and TTBR0 on the carrier's EL1 root. The image
/// leaves by `eret` into a thread it switched in, or by the `hvc #5` idle
/// exit. Only in [`El1IrqMode::Gic`] vector pages.
pub fn el1_idle_entry_va() -> u64 {
    static OFFSET: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let offset = *OFFSET.get_or_init(|| {
        let mut scratch = vec![0u8; LINUX_EL1_VECTORS_SIZE as usize];
        write_el0_irq_hook(&mut scratch, EL0_IRQ_HOOK_OFFSET)
    });
    LINUX_EL1_VECTORS_BASE + offset as u64
}

/// The byte offset, within its slot's EL1 stack, of the
/// [`carrick_el1_abi::TrapFrame`] the EL1 hooks save (and the idle entry
/// starts from): the stack top minus 0x120.
pub fn el1_slot_frame_va(slot: usize) -> u64 {
    carrick_el1_abi::el1_slot_frame_va(slot)
}

fn el1_vectors_bytes_mailbox_inner(identity_fast_path: bool, fd_ceiling: bool) -> Vec<u8> {
    el1_vectors_bytes_mailbox_configured(identity_fast_path, fd_ceiling, el1_kernel_enabled())
}

pub fn el1_vectors_bytes_mailbox_configured(
    identity_fast_path: bool,
    fd_ceiling: bool,
    el1_enabled: bool,
) -> Vec<u8> {
    el1_vectors_bytes_mailbox_irq(
        identity_fast_path,
        fd_ceiling,
        el1_enabled,
        El1IrqMode::Masked,
    )
}

/// [`el1_vectors_bytes_mailbox_configured`] with the carrier's EL1 IRQ mode.
pub fn el1_vectors_bytes_mailbox_irq(
    identity_fast_path: bool,
    fd_ceiling: bool,
    el1_enabled: bool,
    irq: El1IrqMode,
) -> Vec<u8> {
    el1_vectors_bytes_mailbox_with_layout(identity_fast_path, fd_ceiling, el1_enabled, irq).0
}

/// Where a forwarded syscall resumes after its `hvc #2`, and the
/// resume-invalidation entry the host may resume it through instead.
///
/// The instruction after the mailbox handler's `hvc` stores the guest's x16
/// and x17 into the slot (`resume_x16`/`resume_x17`), after which both are
/// dead. The entry performs those two stores itself, invalidates the stage-1
/// TLB entries of the ASID in `TTBR0_EL1` on every PE of the Inner Shareable
/// domain (`TLBI ASIDE1IS`, completed by `DSB ISH`), and branches to the
/// instruction after the stores. A required invalidation the host owes this
/// MM is thereby issued by the vCPU that returns the syscall, before it
/// reaches EL0 and without a host round trip. The handler is emitted at a
/// fixed offset with the same code in every mailbox image, so the layout is
/// one value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailboxResumeLayout {
    /// The instruction a forwarded syscall's vCPU stops at (`hvc` + 4).
    pub hvc_return: u64,
    /// The resume-invalidation entry.
    pub entry: u64,
    /// One past its last instruction.
    pub end: u64,
}

pub fn mailbox_resume_layout() -> &'static MailboxResumeLayout {
    static LAYOUT: std::sync::OnceLock<MailboxResumeLayout> = std::sync::OnceLock::new();
    LAYOUT.get_or_init(|| {
        el1_vectors_bytes_mailbox_with_layout(false, false, false, El1IrqMode::Masked).1
    })
}

/// The resume-invalidation entry's fixed offset in every mailbox image: the
/// last 64 bytes of the vector region (NOP fill), past every hook.
const RESUME_INVALIDATION_OFFSET: usize = LINUX_EL1_VECTORS_SIZE as usize - 0x40;
const AARCH64_MRS_X16_TTBR0_EL1_OPCODE: u32 = 0xd538_2010;
/// `and x16, x16, #0xffff000000000000`: the ASID field of a TTBR0 value.
const AARCH64_AND_X16_ASID_FIELD_OPCODE: u32 = 0x9250_3e10;
const AARCH64_DSB_ISHST_OPCODE: u32 = 0xd503_3a9f;
const AARCH64_DSB_ISH_OPCODE: u32 = 0xd503_3b9f;
const AARCH64_TLBI_ASIDE1IS_X16_OPCODE: u32 = 0xd508_8350;

/// Emit the resume-invalidation entry for a handler whose `hvc` returns at
/// `hvc_return` (see [`MailboxResumeLayout`]).
fn write_resume_invalidation(bytes: &mut [u8], hvc_return: usize) -> MailboxResumeLayout {
    let stores = [
        enc_str_xt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X16),
        enc_str_xt_sp(17, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X17),
    ];
    for (index, store) in stores.iter().enumerate() {
        let at = hvc_return + index * 4;
        assert_eq!(
            &bytes[at..at + 4],
            &store.to_le_bytes(),
            "the mailbox handler's hvc return no longer starts by storing x16/x17"
        );
    }
    let start = RESUME_INVALIDATION_OFFSET;
    assert!(
        bytes[start..start + 0x40]
            .chunks(4)
            .all(|word| word == AARCH64_NOP_OPCODE.to_le_bytes()),
        "the resume-invalidation entry overlaps emitted vector code"
    );
    let mut cursor = start;
    let ops = [
        stores[0],
        stores[1],
        AARCH64_MRS_X16_TTBR0_EL1_OPCODE,
        AARCH64_AND_X16_ASID_FIELD_OPCODE,
        AARCH64_DSB_ISHST_OPCODE,
        AARCH64_TLBI_ASIDE1IS_X16_OPCODE,
        AARCH64_DSB_ISH_OPCODE,
        AARCH64_ISB_OPCODE,
    ];
    for op in ops {
        bytes[cursor..cursor + 4].copy_from_slice(&op.to_le_bytes());
        cursor += 4;
    }
    let branch = enc_b(cursor as u64, (hvc_return + 8) as u64);
    bytes[cursor..cursor + 4].copy_from_slice(&branch.to_le_bytes());
    cursor += 4;
    MailboxResumeLayout {
        hvc_return: LINUX_EL1_VECTORS_BASE + hvc_return as u64,
        entry: LINUX_EL1_VECTORS_BASE + start as u64,
        end: LINUX_EL1_VECTORS_BASE + cursor as u64,
    }
}

fn el1_vectors_bytes_mailbox_with_layout(
    identity_fast_path: bool,
    fd_ceiling: bool,
    el1_enabled: bool,
    irq: El1IrqMode,
) -> (Vec<u8>, MailboxResumeLayout) {
    let mut bytes = if identity_fast_path {
        el1_vectors_bytes_shim_inner(fd_ceiling)
    } else if fd_ceiling {
        el1_vectors_bytes_fd_ceiling()
    } else {
        el1_vectors_bytes()
    };
    let put = |bytes: &mut [u8], off: usize, op: u32| {
        bytes[off..off + 4].copy_from_slice(&op.to_le_bytes());
    };

    let dispatch = AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET;
    let mailbox_entry = if identity_fast_path {
        const ESR_GUARD_LEN: usize = 6 * 4;
        let ceiling_syscalls = if fd_ceiling { 2 } else { 0 };
        dispatch + ESR_GUARD_LEN + (IDENTITY_SYSCALLS.len() + ceiling_syscalls) * 8
    } else {
        dispatch
    };
    put(
        &mut bytes,
        mailbox_entry,
        enc_b(mailbox_entry as u64, MAILBOX_HANDLER_OFFSET as u64),
    );

    let mut cursor = MAILBOX_HANDLER_OFFSET;
    let emit = |bytes: &mut [u8], cursor: &mut usize, opcode: u32| {
        put(bytes, *cursor, opcode);
        *cursor += 4;
    };

    emit(&mut bytes, &mut cursor, AARCH64_MSR_TPIDR_EL1_X16_OPCODE);
    emit(&mut bytes, &mut cursor, AARCH64_MRS_ESR_EL1_X16_OPCODE);
    emit(&mut bytes, &mut cursor, AARCH64_UBFX_X16_X16_26_6_OPCODE);
    emit(&mut bytes, &mut cursor, AARCH64_CMP_X16_SVC64_OPCODE);
    emit(&mut bytes, &mut cursor, AARCH64_MRS_TPIDR_EL1_X16_OPCODE);
    let not_svc_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);

    // A mailbox image with no identity shim still needs the independent fstat/close
    // ceiling guard.  Put its handler in unused vector-page tail space and
    // branch its fallback directly into the normal mailbox capture below;
    // this retains the configured transport for every ineligible call.
    let mailbox_fstat_handler =
        (fd_ceiling && !identity_fast_path).then_some(MAILBOX_FSTAT_HANDLER_OFFSET);
    if let Some(handler) = mailbox_fstat_handler {
        emit(&mut bytes, &mut cursor, enc_cmp_x8_imm(80));
        let branch_pc = cursor;
        emit(
            &mut bytes,
            &mut cursor,
            enc_beq(branch_pc as u64, handler as u64),
        );
        emit(&mut bytes, &mut cursor, enc_cmp_x8_imm(57));
        let branch_pc2 = cursor;
        emit(
            &mut bytes,
            &mut cursor,
            enc_beq(branch_pc2 as u64, handler as u64),
        );
    } else {
        // Keep the capture (and the hvc return after it) at one offset in
        // every image: see `MailboxResumeLayout`.
        for _ in 0..4 {
            emit(&mut bytes, &mut cursor, AARCH64_NOP_OPCODE);
        }
    }
    if el1_enabled {
        let hook_branch = cursor;
        emit(
            &mut bytes,
            &mut cursor,
            enc_b(hook_branch as u64, EL1_VECTOR_HOOK_OFFSET as u64),
        );
    } else {
        emit(&mut bytes, &mut cursor, AARCH64_NOP_OPCODE);
    }
    let mailbox_capture = cursor;
    assert_eq!(mailbox_capture, MAILBOX_CAPTURE_OFFSET);

    emit(
        &mut bytes,
        &mut cursor,
        enc_str_xt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X16),
    );
    emit(
        &mut bytes,
        &mut cursor,
        enc_str_xt_sp(17, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X17),
    );
    for register in 0..=5 {
        emit(
            &mut bytes,
            &mut cursor,
            enc_str_xt_sp(
                register,
                AARCH64_SYSCALL_MAILBOX_OFF_ARGS + u64::from(register) * 8,
            ),
        );
    }
    emit(
        &mut bytes,
        &mut cursor,
        enc_str_xt_sp(8, AARCH64_SYSCALL_MAILBOX_OFF_NATIVE_NR),
    );
    emit(
        &mut bytes,
        &mut cursor,
        enc_str_xt_sp(29, AARCH64_SYSCALL_MAILBOX_OFF_FP),
    );
    emit(
        &mut bytes,
        &mut cursor,
        enc_str_xt_sp(30, AARCH64_SYSCALL_MAILBOX_OFF_LR),
    );

    for (mrs, offset) in [
        (
            AARCH64_MRS_ELR_EL1_X16_OPCODE,
            AARCH64_SYSCALL_MAILBOX_OFF_RESUME_PC,
        ),
        (
            AARCH64_MRS_SPSR_EL1_X16_OPCODE,
            AARCH64_SYSCALL_MAILBOX_OFF_SPSR,
        ),
        (
            AARCH64_MRS_SP_EL0_X16_OPCODE,
            AARCH64_SYSCALL_MAILBOX_OFF_SP,
        ),
        (
            AARCH64_MRS_ESR_EL1_X16_OPCODE,
            AARCH64_SYSCALL_MAILBOX_OFF_ESR,
        ),
    ] {
        emit(&mut bytes, &mut cursor, mrs);
        emit(&mut bytes, &mut cursor, enc_str_xt_sp(16, offset));
    }

    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_xt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_SEQUENCE),
    );
    emit(&mut bytes, &mut cursor, AARCH64_ADD_X16_X16_ONE_OPCODE);
    emit(
        &mut bytes,
        &mut cursor,
        enc_str_xt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_SEQUENCE),
    );
    emit(&mut bytes, &mut cursor, enc_movz_w16(1));
    emit(
        &mut bytes,
        &mut cursor,
        enc_str_wt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_TRAP_KIND),
    );
    emit(&mut bytes, &mut cursor, enc_movz_w16(0));
    emit(
        &mut bytes,
        &mut cursor,
        enc_str_wt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_RESPONSE_ACTION),
    );

    // Portal admission is deliberately exact: only the initial scalar
    // allowlist, an armed state, and a clear host-boundary latch may avoid HVC.
    emit(&mut bytes, &mut cursor, enc_cmp_x8_imm(62));
    let portal_lseek_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    emit(&mut bytes, &mut cursor, enc_cmp_x8_imm(28));
    let ordinary_ineligible_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    let portal_candidate = cursor;
    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_wt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_FLAGS),
    );
    emit(&mut bytes, &mut cursor, enc_cmp_w16_imm(0));
    let ordinary_forced_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    emit(
        &mut bytes,
        &mut cursor,
        enc_add_xd_sp(17, AARCH64_SYSCALL_MAILBOX_OFF_STATE as u16),
    );
    emit(&mut bytes, &mut cursor, AARCH64_LDAR_W16_X17_OPCODE);
    emit(
        &mut bytes,
        &mut cursor,
        enc_cmp_w16_imm(AARCH64_SYSCALL_MAILBOX_PORTAL_ARMED as u16),
    );
    let ordinary_disarmed_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);

    // Publish an eligible portal request and wait only while the exact request
    // remains owned by the helper. Every uncertain state falls back to HVC.
    emit(&mut bytes, &mut cursor, enc_movz_w16(1));
    emit(&mut bytes, &mut cursor, AARCH64_STLR_W16_X17_OPCODE);
    let portal_wait = cursor;
    emit(&mut bytes, &mut cursor, AARCH64_LDAR_W16_X17_OPCODE);
    emit(&mut bytes, &mut cursor, enc_cmp_w16_imm(2));
    let portal_response_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    emit(
        &mut bytes,
        &mut cursor,
        enc_cmp_w16_imm(AARCH64_SYSCALL_MAILBOX_PORTAL_HOST_BOUNDARY as u16),
    );
    let portal_host_boundary_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    emit(&mut bytes, &mut cursor, enc_cmp_w16_imm(1));
    let portal_uncertain_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_wt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_FLAGS),
    );
    emit(&mut bytes, &mut cursor, enc_cmp_w16_imm(0));
    let portal_wait_forced_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    let portal_wait_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);

    let portal_response = cursor;
    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_wt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_FLAGS),
    );
    emit(&mut bytes, &mut cursor, enc_cmp_w16_imm(0));
    let portal_response_forced_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_wt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_RESPONSE_ACTION),
    );
    emit(&mut bytes, &mut cursor, enc_cmp_w16_imm(1));
    let portal_action_invalid_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_xt_sp(0, AARCH64_SYSCALL_MAILBOX_OFF_RETURN_VALUE),
    );
    emit(
        &mut bytes,
        &mut cursor,
        enc_add_xd_sp(17, AARCH64_SYSCALL_MAILBOX_OFF_STATE as u16),
    );
    emit(
        &mut bytes,
        &mut cursor,
        enc_movz_w16(AARCH64_SYSCALL_MAILBOX_PORTAL_ARMED as u16),
    );
    emit(&mut bytes, &mut cursor, AARCH64_STLR_W16_X17_OPCODE);
    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_xt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X16),
    );
    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_xt_sp(17, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X17),
    );
    emit(&mut bytes, &mut cursor, AARCH64_ERET_OPCODE);

    let ordinary_publish = cursor;
    emit(
        &mut bytes,
        &mut cursor,
        enc_add_xd_sp(17, AARCH64_SYSCALL_MAILBOX_OFF_STATE as u16),
    );
    emit(&mut bytes, &mut cursor, enc_movz_w16(1));
    emit(&mut bytes, &mut cursor, AARCH64_STLR_W16_X17_OPCODE);
    let portal_hvc = cursor;
    // The request used x16/x17 as publication scratch. Put the guest's original
    // values back into the live register file before trapping so a normal mailbox
    // response can preserve them without any host register API calls. Exceptional
    // host paths may replace them; the continuation snapshots whichever values
    // are live after HVC into the resume fields below.
    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_xt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X16),
    );
    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_xt_sp(17, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X17),
    );
    emit(&mut bytes, &mut cursor, AARCH64_HVC_SYSCALL_OPCODE);

    emit(
        &mut bytes,
        &mut cursor,
        enc_str_xt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X16),
    );
    emit(
        &mut bytes,
        &mut cursor,
        enc_str_xt_sp(17, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X17),
    );
    emit(
        &mut bytes,
        &mut cursor,
        enc_add_xd_sp(17, AARCH64_SYSCALL_MAILBOX_OFF_STATE as u16),
    );
    emit(&mut bytes, &mut cursor, AARCH64_LDAR_W16_X17_OPCODE);
    emit(&mut bytes, &mut cursor, enc_cmp_w16_imm(2));
    let invalid_state_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_wt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_RESPONSE_ACTION),
    );
    emit(&mut bytes, &mut cursor, enc_cmp_w16_imm(1));
    let normal_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    emit(&mut bytes, &mut cursor, enc_cmp_w16_imm(2));
    let prepared_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    emit(&mut bytes, &mut cursor, enc_cmp_w16_imm(3));
    let arm_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    emit(&mut bytes, &mut cursor, enc_cmp_w16_imm(4));
    let native_signal_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    emit(&mut bytes, &mut cursor, enc_cmp_w16_imm(5));
    let native_signal_no_restart_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    emit(&mut bytes, &mut cursor, enc_cmp_w16_imm(6));
    let native_owner_cancel_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    let invalid_action_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);

    let normal_return = cursor;
    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_xt_sp(0, AARCH64_SYSCALL_MAILBOX_OFF_RETURN_VALUE),
    );
    let normal_finalize_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);

    let armed_normal_return = cursor;
    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_xt_sp(0, AARCH64_SYSCALL_MAILBOX_OFF_RETURN_VALUE),
    );
    let armed_finalize_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);

    let native_signal_return = cursor;
    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_xt_sp(0, AARCH64_SYSCALL_MAILBOX_OFF_RETURN_VALUE),
    );
    let native_owner_cancel = cursor;
    emit(&mut bytes, &mut cursor, enc_movz_w16(0));
    emit(&mut bytes, &mut cursor, AARCH64_STLR_W16_X17_OPCODE);
    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_xt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X16),
    );
    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_xt_sp(17, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X17),
    );
    let native_signal_hook_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);

    let finalize = cursor;
    emit(&mut bytes, &mut cursor, enc_movz_w16(0));
    let publish_final_state = cursor;
    emit(&mut bytes, &mut cursor, AARCH64_STLR_W16_X17_OPCODE);
    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_xt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X16),
    );
    emit(
        &mut bytes,
        &mut cursor,
        enc_ldr_xt_sp(17, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X17),
    );
    emit(&mut bytes, &mut cursor, AARCH64_ERET_OPCODE);

    let finalize_armed = cursor;
    emit(
        &mut bytes,
        &mut cursor,
        enc_movz_w16(AARCH64_SYSCALL_MAILBOX_PORTAL_ARMED as u16),
    );
    let finalize_armed_publish_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);

    let legacy_hvc = cursor;
    emit(&mut bytes, &mut cursor, AARCH64_HVC_SYSCALL_OPCODE);
    emit(&mut bytes, &mut cursor, AARCH64_ERET_OPCODE);
    let invalid_state = cursor;
    emit(&mut bytes, &mut cursor, AARCH64_HVC_FAULT_OPCODE);
    let invalid_action = cursor;
    emit(&mut bytes, &mut cursor, AARCH64_HVC_FAULT_OPCODE);

    let not_svc = cursor;
    emit(&mut bytes, &mut cursor, AARCH64_MSR_TPIDR_EL1_X16_OPCODE);
    emit(&mut bytes, &mut cursor, AARCH64_MRS_ESR_EL1_X16_OPCODE);
    emit(&mut bytes, &mut cursor, AARCH64_UBFX_X16_X16_26_6_OPCODE);
    emit(&mut bytes, &mut cursor, enc_cmp_xn_imm(16, 0x20));
    let instruction_abort_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    emit(&mut bytes, &mut cursor, AARCH64_CMP_X16_DATA_ABORT_OPCODE);
    let not_data_abort_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);

    // Instruction or data abort (EC 0x20 or 0x24):
    let owner_fault = cursor;
    emit(&mut bytes, &mut cursor, AARCH64_MRS_TPIDR_EL1_X16_OPCODE);
    let fault_dest_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);

    // Any other EL0 synchronous exception (BRK, step, undefined
    // instruction, alignment, FP): with EL1 enabled it enters the same hook
    // (#1502). A host task's exception forwards through `hvc #2` exactly as
    // the bare legacy exit did; a ring-owned process has no host task, and
    // only its native owner can deliver the signal. A trapped system
    // register access (EC 0x18, e.g. ld.so's `mrs MIDR_EL1`) is the host's
    // to emulate and keeps the direct exit.
    let not_data_abort = cursor;
    emit(&mut bytes, &mut cursor, enc_cmp_xn_imm(16, 0x18));
    let sys_trap_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    emit(&mut bytes, &mut cursor, AARCH64_MRS_TPIDR_EL1_X16_OPCODE);
    let other_dest_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);
    let sys_trap = cursor;
    emit(&mut bytes, &mut cursor, AARCH64_MRS_TPIDR_EL1_X16_OPCODE);
    let sys_dest_branch = cursor;
    emit(&mut bytes, &mut cursor, 0);

    put(
        &mut bytes,
        not_svc_branch,
        enc_bne(not_svc_branch as u64, not_svc as u64),
    );
    put(
        &mut bytes,
        instruction_abort_branch,
        enc_beq(instruction_abort_branch as u64, owner_fault as u64),
    );
    put(
        &mut bytes,
        not_data_abort_branch,
        enc_bne(not_data_abort_branch as u64, not_data_abort as u64),
    );
    let fault_target = if el1_enabled {
        EL0_FAULT_HOOK_OFFSET as u64
    } else {
        legacy_hvc as u64
    };
    put(
        &mut bytes,
        fault_dest_branch,
        enc_b(fault_dest_branch as u64, fault_target),
    );
    put(
        &mut bytes,
        other_dest_branch,
        enc_b(other_dest_branch as u64, fault_target),
    );
    put(
        &mut bytes,
        sys_trap_branch,
        enc_beq(sys_trap_branch as u64, sys_trap as u64),
    );
    put(
        &mut bytes,
        sys_dest_branch,
        enc_b(sys_dest_branch as u64, legacy_hvc as u64),
    );
    if let Some(handler) = mailbox_fstat_handler {
        write_fstat_ceiling_handler(&mut bytes, handler, mailbox_capture, false);
    }
    put(
        &mut bytes,
        portal_lseek_branch,
        enc_beq(portal_lseek_branch as u64, portal_candidate as u64),
    );
    put(
        &mut bytes,
        ordinary_ineligible_branch,
        enc_bne(ordinary_ineligible_branch as u64, ordinary_publish as u64),
    );
    put(
        &mut bytes,
        ordinary_forced_branch,
        enc_bne(ordinary_forced_branch as u64, ordinary_publish as u64),
    );
    put(
        &mut bytes,
        ordinary_disarmed_branch,
        enc_bne(ordinary_disarmed_branch as u64, ordinary_publish as u64),
    );
    put(
        &mut bytes,
        portal_response_branch,
        enc_beq(portal_response_branch as u64, portal_response as u64),
    );
    put(
        &mut bytes,
        portal_host_boundary_branch,
        enc_beq(portal_host_boundary_branch as u64, portal_hvc as u64),
    );
    put(
        &mut bytes,
        portal_uncertain_branch,
        enc_bne(portal_uncertain_branch as u64, portal_hvc as u64),
    );
    put(
        &mut bytes,
        portal_wait_forced_branch,
        enc_bne(portal_wait_forced_branch as u64, portal_hvc as u64),
    );
    put(
        &mut bytes,
        portal_wait_branch,
        enc_b(portal_wait_branch as u64, portal_wait as u64),
    );
    put(
        &mut bytes,
        portal_response_forced_branch,
        enc_bne(portal_response_forced_branch as u64, portal_hvc as u64),
    );
    put(
        &mut bytes,
        portal_action_invalid_branch,
        enc_bne(portal_action_invalid_branch as u64, portal_hvc as u64),
    );
    put(
        &mut bytes,
        invalid_state_branch,
        enc_bne(invalid_state_branch as u64, invalid_state as u64),
    );
    put(
        &mut bytes,
        normal_branch,
        enc_beq(normal_branch as u64, normal_return as u64),
    );
    put(
        &mut bytes,
        prepared_branch,
        enc_beq(prepared_branch as u64, finalize as u64),
    );
    put(
        &mut bytes,
        arm_branch,
        enc_beq(arm_branch as u64, armed_normal_return as u64),
    );
    put(
        &mut bytes,
        native_signal_branch,
        enc_beq(native_signal_branch as u64, native_signal_return as u64),
    );
    put(
        &mut bytes,
        native_signal_no_restart_branch,
        enc_beq(
            native_signal_no_restart_branch as u64,
            native_signal_return as u64,
        ),
    );
    put(
        &mut bytes,
        native_owner_cancel_branch,
        enc_beq(
            native_owner_cancel_branch as u64,
            native_owner_cancel as u64,
        ),
    );
    put(
        &mut bytes,
        native_signal_hook_branch,
        enc_b(
            native_signal_hook_branch as u64,
            EL0_SIGNAL_HOOK_OFFSET as u64,
        ),
    );
    put(
        &mut bytes,
        invalid_action_branch,
        enc_b(invalid_action_branch as u64, invalid_action as u64),
    );
    put(
        &mut bytes,
        normal_finalize_branch,
        enc_b(normal_finalize_branch as u64, finalize as u64),
    );
    put(
        &mut bytes,
        armed_finalize_branch,
        enc_b(armed_finalize_branch as u64, finalize_armed as u64),
    );
    put(
        &mut bytes,
        finalize_armed_publish_branch,
        enc_b(
            finalize_armed_publish_branch as u64,
            publish_final_state as u64,
        ),
    );

    debug_assert!(cursor <= MAILBOX_HANDLER_OFFSET + MAILBOX_HANDLER_SIZE);
    if el1_enabled {
        // Only a GIC carrier has a scheduler IRQ boundary to re-enter: its
        // entry acknowledges the interrupt controller. The masked hatch has
        // no controller and no zone, so late work keeps the forward route.
        let scheduler_irq_entry =
            (irq == El1IrqMode::Gic).then(|| write_el0_irq_hook(&mut bytes, EL0_IRQ_HOOK_OFFSET));
        write_el1_vector_hook(
            &mut bytes,
            EL1_VECTOR_HOOK_OFFSET,
            mailbox_capture,
            irq,
            scheduler_irq_entry,
        );
        write_el1_hook(
            &mut bytes,
            EL0_FAULT_HOOK_OFFSET,
            legacy_hvc,
            irq,
            HookEntry::Fault,
            scheduler_irq_entry,
        );
        write_el1_hook(
            &mut bytes,
            EL0_SIGNAL_HOOK_OFFSET,
            legacy_hvc,
            irq,
            HookEntry::SignalCheck,
            scheduler_irq_entry,
        );
        // The source executor's Idle mailbox is not task state. Reconstruct
        // the fatal selector after a reload instead of relying on its payload.
        // Preserve x16; the ordinary signal hook owns every remaining step.
        for (index, opcode) in [
            enc_str_xt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X16),
            enc_movz_w16(6), // MailboxResponseAction::NativeOwnerCancel
            enc_str_wt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_RESPONSE_ACTION),
            enc_ldr_xt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X16),
            enc_b(
                (NATIVE_OWNER_CANCEL_ENTRY_OFFSET + 16) as u64,
                EL0_SIGNAL_HOOK_OFFSET as u64,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            put(
                &mut bytes,
                NATIVE_OWNER_CANCEL_ENTRY_OFFSET + index * 4,
                opcode,
            );
        }
    }
    // `portal_hvc` loads x16 and x17, then traps: the hvc returns 12 bytes on.
    let layout = write_resume_invalidation(&mut bytes, portal_hvc + 12);
    (bytes, layout)
}

pub fn el1_vectors_bytes_mailbox(identity_fast_path: bool) -> Vec<u8> {
    el1_vectors_bytes_mailbox_inner(identity_fast_path, false)
}

pub fn el1_vectors_bytes_mailbox_fd_ceiling(identity_fast_path: bool) -> Vec<u8> {
    el1_vectors_bytes_mailbox_inner(identity_fast_path, true)
}

/// Build mailbox vectors containing the dormant raw-clock transport.
/// Production must not select this image until the clock admission contract is
/// fully installed; its separate per-MM gate starts closed.
pub fn el1_vectors_bytes_mailbox_clock(
    identity_fast_path: bool,
    fd_ceiling: bool,
    irq: El1IrqMode,
) -> Vec<u8> {
    let mut bytes =
        el1_vectors_bytes_mailbox_irq(identity_fast_path, fd_ceiling, el1_kernel_enabled(), irq);
    if identity_fast_path {
        let dispatch = AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET;
        const ESR_GUARD_LEN: usize = 6 * 4;
        let ceiling_syscalls = if fd_ceiling { 2 } else { 0 };
        let mailbox_entry =
            dispatch + ESR_GUARD_LEN + (IDENTITY_SYSCALLS.len() + ceiling_syscalls) * 8;
        el1_clock::install(&mut bytes, mailbox_entry);
    }
    bytes
}

fn linux_runtime_regions() -> Result<Vec<MemoryRegion>, AddressSpaceError> {
    Ok(::std::vec![
        MemoryRegion {
            start: LINUX_SIGRETURN_TRAMPOLINE_BASE,
            end: LINUX_SIGRETURN_TRAMPOLINE_BASE + LINUX_SIGRETURN_TRAMPOLINE_SIZE,
            perms: SegmentPerms {
                read: true,
                write: false,
                execute: true,
            },
            shared: false,
            bytes: sigreturn_trampoline_bytes().into(),
        },
        zeroed_region(
            LINUX_HEAP_BASE,
            LINUX_HEAP_SIZE,
            SegmentPerms {
                read: true,
                write: true,
                execute: false,
            },
        )?,
        zeroed_region(
            LINUX_MMAP_BASE,
            mmap_arena_size(),
            SegmentPerms {
                read: true,
                write: true,
                execute: true,
            },
        )?,
        // Stable, boot-mapped aperture that guest MAP_SHARED mmaps sub-allocate
        // from (see `shared_aperture::SharedAperture`). Backed by a host
        // MAP_ANON|MAP_SHARED region so the range stays shared across fork(2)
        // and never needs a post-vCPU hv_vm_map.
        shared_zeroed_region(
            LINUX_SHARED_FILE_BASE,
            LINUX_SHARED_FILE_SIZE,
            SegmentPerms {
                read: true,
                write: true,
                execute: false,
            },
        )?,
        // Private overlay aperture (NOT shared): backs MAP_FIXED|MAP_PRIVATE
        // mappings that land on a shared-aperture VA. `shared:false` makes fork
        // snapshot it per-process, so a child's stores to a repointed VA stay
        // private. hv_vm_map'd once at boot like every region — the per-mapping
        // repoint is a stage-1 edit only (no post-vCPU hv_vm_map).
        zeroed_region(
            LINUX_PRIVATE_OVERLAY_BASE,
            LINUX_PRIVATE_OVERLAY_SIZE,
            SegmentPerms {
                read: true,
                write: true,
                execute: false,
            },
        )?,
    ])
}

fn zeroed_region(
    start: u64,
    size: u64,
    perms: SegmentPerms,
) -> Result<MemoryRegion, AddressSpaceError> {
    let end = start
        .checked_add(size)
        .ok_or(AddressSpaceError::RegionOverflow { start, size })?;
    // A zeroed region (heap, mmap arena) carries NO payload bytes: the extent
    // is end-start, but the initial contents are entirely zero. We let HVF's
    // lazily zero-filled guest memory provide that, instead of materialising a
    // 512 MiB zero Vec (which, copied into the HVF buffer, pinned ~2 GiB
    // resident per guest process). `MemoryRegion::bytes` is only the
    // initialised prefix; everything past it reads as zero.
    Ok(MemoryRegion {
        start,
        end,
        perms,
        shared: false,
        bytes: Vec::new().into(),
    })
}

/// Like `zeroed_region`, but the host backing is `MAP_SHARED` so the range
/// stays shared across `fork(2)` (never snapshotted). Used for the shared
/// aperture that guest `MAP_SHARED` mmaps sub-allocate from.
fn shared_zeroed_region(
    start: u64,
    size: u64,
    perms: SegmentPerms,
) -> Result<MemoryRegion, AddressSpaceError> {
    let mut region = zeroed_region(start, size, perms)?;
    region.shared = true;
    Ok(region)
}

fn linux_auxv_from_load_plan(
    plan: &LoadPlan,
    interpreter_base: Option<u64>,
) -> Vec<LinuxAuxvEntry> {
    linux_auxv_from_load_plan_with_vdso(plan, interpreter_base, true)
}

/// The Linux auxv for a planned ELF load: `AT_PHDR`/`AT_PHENT`/`AT_PHNUM`
/// from the plan, `AT_ENTRY` = the plan's (biased) entry, `AT_BASE` only when
/// an interpreter base is given (a bogus `AT_BASE` on a static target and a
/// missing one on a dynamic target are both real, shipped bug shapes), plus
/// the identity/HWCAP/CLKTCK boilerplate every guest expects.
///
/// `include_vdso` advertises carrick's vDSO via `AT_SYSINFO_EHDR` at
/// `LINUX_VDSO_BASE`; pass `false` on any lane that does not actually map the
/// vDSO there (tier D today) — advertising an unmapped vDSO crashes libc.
///
/// Public for the native tier-D runner, which places images at host-chosen
/// addresses and builds its exec stack in host memory: ONE auxv builder, not
/// a second drifting copy.
pub fn linux_auxv_from_load_plan_with_vdso(
    plan: &LoadPlan,
    interpreter_base: Option<u64>,
    include_vdso: bool,
) -> Vec<LinuxAuxvEntry> {
    let mut auxv = Vec::new();
    if let Some(phdr) = plan.program_header_address {
        auxv.push(LinuxAuxvEntry::new(LINUX_AT_PHDR, phdr));
        auxv.push(LinuxAuxvEntry::new(
            LINUX_AT_PHENT,
            u64::from(plan.program_header_entry_size),
        ));
        auxv.push(LinuxAuxvEntry::new(
            LINUX_AT_PHNUM,
            u64::from(plan.program_header_count),
        ));
    }
    auxv.push(LinuxAuxvEntry::new(LINUX_AT_PAGESZ, LINUX_PAGE_SIZE));
    if let Some(base) = interpreter_base {
        auxv.push(LinuxAuxvEntry::new(LINUX_AT_BASE, base));
    }
    auxv.push(LinuxAuxvEntry::new(LINUX_AT_FLAGS, 0));
    auxv.push(LinuxAuxvEntry::new(LINUX_AT_ENTRY, plan.entry));
    // Identity ids — bootstrap runs as the host user, not real Linux
    // root semantics. Returning 0/0 keeps glibc's __nss_database_lookup
    // and friends from deciding the process is "secure" (AT_SECURE=1)
    // and dropping LD_LIBRARY_PATH lookups.
    auxv.push(LinuxAuxvEntry::new(LINUX_AT_UID, 0));
    auxv.push(LinuxAuxvEntry::new(LINUX_AT_EUID, 0));
    auxv.push(LinuxAuxvEntry::new(LINUX_AT_GID, 0));
    auxv.push(LinuxAuxvEntry::new(LINUX_AT_EGID, 0));
    auxv.push(LinuxAuxvEntry::new(LINUX_AT_SECURE, 0));
    auxv.push(LinuxAuxvEntry::new(LINUX_AT_CLKTCK, 100));
    // AArch64 HWCAP/HWCAP2 matching the native arm64 Docker oracle's exact
    // words (0xefb3ffff / 0x326181 read via getauxval in the oracle) minus
    // the three control-flow features carrick cannot yet honor — PACA/PACG
    // (EL1 pointer-auth key management) and BTI (PROT_BTI guarded pages).
    // The instructions behind every advertised bit execute natively on the
    // same physical cores the oracle ran on; under-advertising made feature-
    // gated code paths silently untestable (go crypto/sha512's Armv8.2 rows
    // were skip-absent because SHA512 was missing). Backends may remove
    // features that their execution boundary cannot preserve before
    // serializing the stack.
    let hwcap = crate::linux_abi::LinuxAarch64Hwcap::all()
        - crate::linux_abi::LinuxAarch64Hwcap::PACA
        - crate::linux_abi::LinuxAarch64Hwcap::PACG;
    let hwcap2 =
        crate::linux_abi::LinuxAarch64Hwcap2::all() - crate::linux_abi::LinuxAarch64Hwcap2::BTI;
    auxv.push(LinuxAuxvEntry::new(LINUX_AT_HWCAP, hwcap.bits()));
    auxv.push(LinuxAuxvEntry::new(LINUX_AT_HWCAP2, hwcap2.bits()));
    if include_vdso {
        // Point the guest at carrick's vDSO so libc/Go resolve
        // __kernel_clock_gettime and read the clock in userspace (CNTVCT_EL0)
        // instead of trapping out per call. The vvar+vdso pages are appended by
        // `with_vdso`.
        auxv.push(LinuxAuxvEntry::new(
            crate::linux_abi::LINUX_AT_SYSINFO_EHDR,
            crate::vdso::LINUX_VDSO_BASE,
        ));
    }
    // Sentinel addresses for AT_RANDOM, AT_PLATFORM, AT_EXECFN — the
    // actual stack offsets get patched in by `build_linux_initial_stack`
    // once it has placed the backing bytes on the stack. Using 0 here
    // would be visible to glibc as "no random / no platform" and break
    // stack canary init.
    auxv.push(LinuxAuxvEntry::new(LINUX_AT_RANDOM, 0));
    auxv.push(LinuxAuxvEntry::new(LINUX_AT_PLATFORM, 0));
    auxv.push(LinuxAuxvEntry::new(LINUX_AT_EXECFN, 0));
    auxv
}

impl GuestMemory for AddressSpace {
    fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
        let region = self
            .regions
            .iter()
            .find(|region| region.contains_range(address, length))
            .ok_or(MemoryError::OutOfBounds { address, length })?;
        let offset = usize::try_from(address - region.start)
            .map_err(|_| MemoryError::OutOfBounds { address, length })?;
        let end = offset
            .checked_add(length)
            .ok_or(MemoryError::OutOfBounds { address, length })?;
        // Only the initialized window has stored bytes. Untouched heap/mmap
        // tails and the unused initial-stack prefix read as zero. Copy the
        // intersection and leave the rest of the result zero-filled.
        let mut out = vec![0_u8; length];
        let init_start = offset.max(region.bytes.offset);
        let init_end = end.min(region.bytes.offset + region.bytes.initialized.len());
        if init_end > init_start {
            out[init_start - offset..init_end - offset].copy_from_slice(
                &region.bytes.initialized
                    [init_start - region.bytes.offset..init_end - region.bytes.offset],
            );
        }
        Ok(out)
    }

    fn write_bytes_raw(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
        let length = bytes.len();
        let region = self
            .regions
            .iter_mut()
            .find(|region| region.contains_range(address, length))
            .ok_or(MemoryError::OutOfBounds { address, length })?;
        let offset = usize::try_from(address - region.start)
            .map_err(|_| MemoryError::OutOfBounds { address, length })?;
        let end = offset
            .checked_add(length)
            .ok_or(MemoryError::OutOfBounds { address, length })?;
        // Grow the initialised prefix with zeroes so a write into the
        // lazily-zeroed tail of a region (heap / mmap arena) materialises the
        // bytes it lands in rather than slicing past the end of the Vec.
        let region_bytes = region.bytes.make_mut();
        if end > region_bytes.len() {
            region_bytes.resize(end, 0);
        }
        region_bytes[offset..end].copy_from_slice(bytes);
        Ok(())
    }
}

impl CurrentMmMemory for AddressSpace {}

#[cfg(test)]
mod arena_size_tests {
    use super::*;

    #[test]
    fn arena_size_defaults_and_clamps() {
        const GIB: u64 = 1024 * 1024 * 1024;
        // Unset -> 32 GiB default.
        assert_eq!(resolve_arena_size(None), LINUX_MMAP_SIZE);
        assert_eq!(resolve_arena_size(None), 32 * GIB);
        // A valid raise within [32, 128] GiB is honored.
        assert_eq!(resolve_arena_size(Some(64)), 64 * GIB);
        assert_eq!(resolve_arena_size(Some(128)), 128 * GIB);
        // Below the 32 GiB floor clamps up (never shrink the Go-multithread arena).
        assert_eq!(resolve_arena_size(Some(8)), LINUX_MMAP_SIZE);
        // Past the interpreter base clamps down to the max, and can't overflow.
        assert_eq!(resolve_arena_size(Some(1000)), LINUX_MMAP_SIZE_MAX);
        assert_eq!(resolve_arena_size(Some(u64::MAX)), LINUX_MMAP_SIZE_MAX);
        // The arena never collides with the interpreter base.
        const { assert!(LINUX_MMAP_BASE + LINUX_MMAP_SIZE_MAX <= crate::elf::LINUX_PIE_DEFAULT_BASE) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::RoSpan;
    use carrick_guest_mem::GuestVa;

    #[test]
    fn initial_stack_preserves_arguments_across_payload_page_boundaries() {
        for length in [0, 15, 16_200, 16_384, 32_768, 131_072] {
            let argument = vec![b'x'; length];
            let (region, sp, auxv) = build_linux_initial_stack(
                vec![b"tool".to_vec(), argument.clone()],
                vec![b"KEY=value".to_vec()],
                &[
                    LinuxAuxvEntry::new(LINUX_AT_RANDOM, 0),
                    LinuxAuxvEntry::new(LINUX_AT_PLATFORM, 0),
                    LinuxAuxvEntry::new(LINUX_AT_EXECFN, 0),
                ],
                Some(b"/bin/tool"),
                LINUX_STACK_TOP,
                LINUX_STACK_SIZE,
            )
            .expect("large initial stack");
            let image = AddressSpace::from_regions(0, vec![region]).unwrap();
            let word = |address| {
                u64::from_le_bytes(
                    image
                        .read_bytes_raw(address, 8)
                        .unwrap()
                        .try_into()
                        .unwrap(),
                )
            };
            assert_eq!(sp % 16, 0);
            assert_eq!(word(sp), 2);
            assert_eq!(image.read_bytes_raw(word(sp + 8), 5).unwrap(), b"tool\0");
            let mut expected_argument = argument;
            expected_argument.push(0);
            assert_eq!(
                image.read_bytes_raw(word(sp + 16), length + 1).unwrap(),
                expected_argument
            );
            assert_eq!(word(sp + 24), 0);
            assert_eq!(
                image.read_bytes_raw(word(sp + 32), 10).unwrap(),
                b"KEY=value\0"
            );
            assert_eq!(word(sp + 40), 0);
            assert_eq!(image.read_bytes_raw(sp + 48, auxv.len()).unwrap(), auxv);
            let auxv_value = |auxv: &[u8], key: u64| {
                auxv.chunks_exact(16).find_map(|entry| {
                    (u64::from_le_bytes(entry[..8].try_into().unwrap()) == key)
                        .then(|| u64::from_le_bytes(entry[8..].try_into().unwrap()))
                })
            };
            let random = auxv_value(&auxv, LINUX_AT_RANDOM).unwrap();
            assert_eq!(image.read_bytes_raw(random, 16).unwrap().len(), 16);
            let platform = auxv_value(&auxv, LINUX_AT_PLATFORM).unwrap();
            assert_eq!(image.read_bytes_raw(platform, 8).unwrap(), b"aarch64\0");
            let execfn = auxv_value(&auxv, LINUX_AT_EXECFN).unwrap();
            assert_eq!(image.read_bytes_raw(execfn, 10).unwrap(), b"/bin/tool\0");
        }
        assert!(matches!(
            build_linux_initial_stack(
                vec![vec![b'x'; 128]],
                Vec::new(),
                &[],
                None,
                LINUX_STACK_TOP,
                128
            ),
            Err(AddressSpaceError::InitialStackTooLarge { .. })
        ));
    }

    #[test]
    fn initial_stack_keeps_a_compact_tail_and_full_zero_extent() {
        let (region, sp, _) = build_linux_initial_stack(
            vec![b"python3".to_vec(), b"-c".to_vec(), b"pass".to_vec()],
            vec![b"PATH=/usr/local/bin:/usr/bin:/bin".to_vec()],
            &[LinuxAuxvEntry::new(LINUX_AT_PAGESZ, 4096)],
            None,
            LINUX_STACK_TOP,
            LINUX_STACK_SIZE,
        )
        .expect("initial stack");
        let (offset, payload) = region.shared_initialized_bytes();
        assert_eq!(region.len(), LINUX_STACK_SIZE);
        assert!(offset > 0, "unused stack prefix stays implicit");
        assert!(payload.len() <= 16 * 1024);
        assert_eq!(offset + payload.len() as u64, region.len());
        assert!(region.start + offset <= sp);
        assert_eq!(sp % 16, 0);
        let mut image = AddressSpace::from_regions(0, vec![region]).unwrap();
        let original = image.clone();
        assert_eq!(
            image
                .read_bytes_raw(LINUX_STACK_TOP - LINUX_STACK_SIZE, 64)
                .unwrap(),
            vec![0; 64]
        );
        let boundary = LINUX_STACK_TOP - LINUX_STACK_SIZE + offset;
        assert_eq!(
            image.read_bytes_raw(boundary - 16, 32).unwrap(),
            vec![0; 32]
        );
        image.write_bytes_raw(boundary - 1, &[7, 8]).unwrap();
        assert_eq!(image.read_bytes_raw(boundary - 1, 2).unwrap(), vec![7, 8]);
        assert_eq!(
            original.read_bytes_raw(boundary - 1, 2).unwrap(),
            vec![0, 0]
        );
        let before = original.clone();
        assert_eq!(
            original.regions()[0].bytes().len(),
            LINUX_STACK_SIZE as usize
        );
        assert_eq!(
            original, before,
            "compatibility materialization changes no value"
        );
    }

    #[test]
    fn address_space_clone_shares_payload_until_first_write() {
        let perms = SegmentPerms {
            read: true,
            write: true,
            execute: false,
        };
        let original = AddressSpace::from_segments(0x1000, [(0x1000, perms, vec![1, 2, 3, 4], 4)])
            .expect("one valid region");
        let mut cloned = original.clone();

        assert_eq!(
            original.regions()[0].bytes().as_ptr(),
            cloned.regions()[0].bytes().as_ptr(),
            "cloning an immutable exec image must share its payload"
        );

        cloned
            .write_bytes_raw(0x1001, &[9])
            .expect("write into cloned region");

        assert_eq!(original.regions()[0].bytes(), &[1, 2, 3, 4]);
        assert_eq!(cloned.regions()[0].bytes(), &[1, 9, 3, 4]);
        assert_ne!(
            original.regions()[0].bytes().as_ptr(),
            cloned.regions()[0].bytes().as_ptr(),
            "the first mutation must detach the cloned payload"
        );
    }

    fn region(
        start: u64,
        end: u64,
        read: bool,
        write: bool,
        execute: bool,
    ) -> MemoryRegionMetadata {
        MemoryRegionMetadata {
            start: GuestVa::new(start),
            end: GuestVa::new(end),
            perms: SegmentPerms {
                read,
                write,
                execute,
            },
            shared: false,
        }
    }

    fn valid_metadata() -> AddressSpaceMetadata {
        AddressSpaceMetadata {
            entry: GuestVa::new(0x1000),
            initial_stack_pointer: GuestVa::new(0x8ff0),
            linux_auxv_image: vec![1, 2, 3, 4],
            regions: vec![
                MemoryRegionMetadata {
                    start: GuestVa::new(0x1000),
                    end: GuestVa::new(0x2000),
                    perms: SegmentPerms {
                        read: true,
                        write: false,
                        execute: true,
                    },
                    shared: false,
                },
                MemoryRegionMetadata {
                    start: GuestVa::new(0x8000),
                    end: GuestVa::new(0x9000),
                    perms: SegmentPerms {
                        read: true,
                        write: true,
                        execute: false,
                    },
                    shared: false,
                },
            ],
            ro_spans: vec![RoSpan {
                start: 0x1000,
                len: 0x1000,
                exec: true,
            }],
        }
    }

    #[test]
    fn address_space_metadata_reconstructs_transport_neutral_view() {
        let image = AddressSpace::from_metadata(valid_metadata()).expect("valid metadata");

        assert_eq!(image.entry(), 0x1000);
        assert_eq!(image.initial_stack_pointer(), Some(0x8ff0));
        assert_eq!(image.linux_auxv_image(), &[1, 2, 3, 4]);
        assert_eq!(image.ro_spans(), valid_metadata().ro_spans);
        assert_eq!(image.regions().len(), 2);
        assert_eq!(
            (
                image.regions()[0].start,
                image.regions()[0].end,
                image.regions()[0].perms,
                image.regions()[0].shared,
            ),
            (
                0x1000,
                0x2000,
                SegmentPerms {
                    read: true,
                    write: false,
                    execute: true,
                },
                false,
            )
        );
        assert_eq!(
            (
                image.regions()[1].start,
                image.regions()[1].end,
                image.regions()[1].perms,
                image.regions()[1].shared,
            ),
            (
                0x8000,
                0x9000,
                SegmentPerms {
                    read: true,
                    write: true,
                    execute: false,
                },
                false,
            )
        );
        assert!(
            image
                .regions()
                .iter()
                .all(|region| region.bytes().is_empty())
        );
    }

    #[test]
    fn address_space_metadata_sorts_regions_canonically() {
        let mut metadata = valid_metadata();
        metadata.regions.reverse();

        let image = AddressSpace::from_metadata(metadata).expect("valid metadata");

        assert_eq!(image.regions()[0].start, 0x1000);
        assert_eq!(image.regions()[1].start, 0x8000);
    }

    #[test]
    fn address_space_metadata_rejects_overlapping_regions() {
        let mut metadata = valid_metadata();
        metadata
            .regions
            .push(region(0x1800, 0x2800, true, false, false));

        assert!(matches!(
            AddressSpace::from_metadata(metadata),
            Err(AddressSpaceError::OverlappingRegion { .. })
        ));
    }

    #[test]
    fn address_space_metadata_rejects_empty_or_inverted_regions() {
        for invalid in [
            region(0x3000, 0x3000, true, false, false),
            region(0x4000, 0x3000, true, false, false),
        ] {
            let mut metadata = valid_metadata();
            metadata.regions.push(invalid);

            assert!(matches!(
                AddressSpace::from_metadata(metadata),
                Err(AddressSpaceError::InvalidMetadataRegion { .. })
            ));
        }
    }

    #[test]
    fn address_space_metadata_rejects_stack_pointer_outside_writable_region() {
        let mut metadata = valid_metadata();
        metadata.initial_stack_pointer = GuestVa::new(0x7000);

        assert!(matches!(
            AddressSpace::from_metadata(metadata),
            Err(AddressSpaceError::MetadataStackPointerNotWritable { .. })
        ));
    }

    #[test]
    fn address_space_metadata_accepts_ro_span_in_readable_writable_merged_region() {
        let metadata = AddressSpaceMetadata {
            entry: GuestVa::new(0x4000),
            initial_stack_pointer: GuestVa::new(0x5ff0),
            linux_auxv_image: Vec::new(),
            regions: vec![region(0x4000, 0x6000, true, true, true)],
            ro_spans: vec![RoSpan {
                start: 0x4000,
                len: 0x1000,
                exec: true,
            }],
        };

        let image = AddressSpace::from_metadata(metadata).expect("valid merged region metadata");
        assert_eq!(image.ro_spans()[0].start, 0x4000);
    }

    #[test]
    fn address_space_metadata_rejects_ro_span_outside_readable_regions() {
        let mut metadata = valid_metadata();
        metadata.ro_spans[0].start = 0x2000;

        assert!(matches!(
            AddressSpace::from_metadata(metadata),
            Err(AddressSpaceError::MetadataRoSpanNotReadable { .. })
        ));
    }

    #[test]
    fn address_space_metadata_rejects_unaligned_ro_span() {
        for invalid in [
            RoSpan {
                start: 0x1001,
                len: 0x1000,
                exec: true,
            },
            RoSpan {
                start: 0x1000,
                len: 0x1001,
                exec: true,
            },
        ] {
            let mut metadata = valid_metadata();
            metadata.ro_spans = vec![invalid];

            assert!(matches!(
                AddressSpace::from_metadata(metadata),
                Err(AddressSpaceError::MetadataRoSpanUnaligned { .. })
            ));
        }
    }

    #[test]
    fn address_space_metadata_rejects_empty_or_overflowing_ro_span() {
        let mut empty = valid_metadata();
        empty.ro_spans[0].len = 0;
        assert!(matches!(
            AddressSpace::from_metadata(empty),
            Err(AddressSpaceError::MetadataRoSpanEmpty { .. })
        ));

        let mut overflowing = valid_metadata();
        overflowing.ro_spans[0] = RoSpan {
            start: u64::MAX - 0xfff,
            len: 0x1000,
            exec: false,
        };
        assert!(matches!(
            AddressSpace::from_metadata(overflowing),
            Err(AddressSpaceError::MetadataRoSpanOverflow { .. })
        ));
    }
}

#[cfg(test)]
mod loader_tests {
    use super::*;
    use crate::elf::{ElfType, LoadPlan, LoadSegment};

    const ET_EXEC_TYPE: u16 = 2;
    const ET_DYN_TYPE: u16 = 3;
    const EM_X86_64: u16 = 62;
    const PT_LOAD: u32 = 1;
    const PT_INTERP: u32 = 3;
    const PF_R: u32 = 4;
    const PF_X: u32 = 1;
    const PF_W: u32 = 2;

    #[test]
    fn core_file_mappings_preserve_nonzero_page_offset_and_exact_path() {
        let plan = LoadPlan {
            machine: crate::elf::Machine::Aarch64,
            entry: 0x401000,
            program_header_address: None,
            program_header_entry_size: 56,
            program_header_count: 1,
            interpreter: None,
            segments: vec![LoadSegment {
                file_offset: 0x3000,
                virtual_address: 0x403000,
                file_size: 0x1000,
                memory_size: 0x2000,
                alignment: 0x1000,
                perms: SegmentPerms {
                    read: true,
                    write: false,
                    execute: true,
                },
            }],
            load_bias: 0,
            e_type: ElfType::Exec,
        };
        assert_eq!(
            file_mappings_from_load_plan(&plan, "/opt/bin/exact"),
            vec![AddressSpaceFileMapping {
                start: 0x403000,
                end: 0x404000,
                file_page_offset: 3,
                path: "/opt/bin/exact".to_owned(),
            }]
        );
    }

    fn synthetic_elf(
        e_type: u16,
        machine: u16,
        entry: u64,
        segment_vaddr: u64,
        interp: Option<&str>,
    ) -> Vec<u8> {
        let phnum = if interp.is_some() { 2_u16 } else { 1_u16 };
        let interp_offset = 64 + usize::from(phnum) * 56;
        let load_offset = 0x1000_usize;
        let mut elf = vec![0_u8; load_offset + 4];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&e_type.to_le_bytes());
        elf[18..20].copy_from_slice(&machine.to_le_bytes());
        elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
        elf[24..32].copy_from_slice(&entry.to_le_bytes());
        elf[32..40].copy_from_slice(&64_u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56_u16.to_le_bytes());
        elf[56..58].copy_from_slice(&phnum.to_le_bytes());

        let ph = 64;
        elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[ph + 4..ph + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        elf[ph + 8..ph + 16].copy_from_slice(&(load_offset as u64).to_le_bytes());
        elf[ph + 16..ph + 24].copy_from_slice(&segment_vaddr.to_le_bytes());
        elf[ph + 24..ph + 32].copy_from_slice(&segment_vaddr.to_le_bytes());
        elf[ph + 32..ph + 40].copy_from_slice(&4_u64.to_le_bytes());
        elf[ph + 40..ph + 48].copy_from_slice(&0x1000_u64.to_le_bytes());
        elf[ph + 48..ph + 56].copy_from_slice(&0x1000_u64.to_le_bytes());
        elf[load_offset..load_offset + 4].copy_from_slice(&[0xc3, 0, 0, 0]);

        if let Some(interp) = interp {
            let interp_bytes = interp.as_bytes();
            let ph = 64 + 56;
            elf[ph..ph + 4].copy_from_slice(&PT_INTERP.to_le_bytes());
            elf[ph + 8..ph + 16].copy_from_slice(&(interp_offset as u64).to_le_bytes());
            elf[ph + 32..ph + 40].copy_from_slice(&(interp_bytes.len() as u64).to_le_bytes());
            elf[interp_offset..interp_offset + interp_bytes.len()].copy_from_slice(interp_bytes);
        }

        elf
    }

    #[test]
    fn merges_segments_that_overlap_after_hvf_page_rounding() {
        let mut file = vec![0_u8; 0x9000];
        file[0..0x3004].fill(0x11);
        file[0x4000..0x6000].fill(0x22);
        file[0x8000..0x9000].fill(0x33);

        let plan = LoadPlan {
            machine: crate::elf::Machine::Aarch64,
            entry: 0x1ff000,
            interpreter: None,
            program_header_address: None,
            program_header_entry_size: 56,
            program_header_count: 3,
            load_bias: 0,
            e_type: ElfType::Exec,
            segments: vec![
                LoadSegment {
                    file_offset: 0,
                    virtual_address: 0x1ff000,
                    file_size: 0x3004,
                    memory_size: 0x3004,
                    alignment: 0x1000,
                    perms: SegmentPerms {
                        read: true,
                        write: false,
                        execute: true,
                    },
                },
                LoadSegment {
                    file_offset: 0x4000,
                    virtual_address: 0x203000,
                    file_size: 0x2000,
                    memory_size: 0x2000,
                    alignment: 0x1000,
                    perms: SegmentPerms {
                        read: true,
                        write: false,
                        execute: false,
                    },
                },
                LoadSegment {
                    file_offset: 0x8000,
                    virtual_address: 0x2000_0000,
                    file_size: 0x1000,
                    memory_size: 0x1000,
                    alignment: 0x1000,
                    perms: SegmentPerms {
                        read: true,
                        write: true,
                        execute: false,
                    },
                },
            ],
        };

        let regions = regions_from_load_plan(&file, &plan).unwrap();

        assert_eq!(regions.len(), 2);
        assert_eq!(regions[0].start, 0x1ff000);
        assert_eq!(regions[0].end, 0x205000);
        assert_eq!(regions[0].bytes()[0], 0x11);
        assert_eq!(regions[0].bytes()[0x203000 - 0x1ff000], 0x22);
        assert!(regions[0].perms.execute);
        assert!(!regions[0].perms.write);
        assert_eq!(regions[1].start, 0x2000_0000);
        assert_eq!(regions[1].bytes()[0], 0x33);
    }

    #[test]
    fn rejects_load_segment_end_overflow_before_region_merge() {
        let plan = LoadPlan {
            machine: crate::elf::Machine::Aarch64,
            entry: 0,
            interpreter: None,
            program_header_address: None,
            program_header_entry_size: 56,
            program_header_count: 1,
            load_bias: 0,
            e_type: ElfType::Exec,
            segments: vec![LoadSegment {
                file_offset: 0,
                virtual_address: u64::MAX - 0xff,
                file_size: 0,
                memory_size: 0x1000,
                alignment: 0x1000,
                perms: SegmentPerms {
                    read: true,
                    write: false,
                    execute: false,
                },
            }],
        };

        let err = regions_from_load_plan(&[], &plan).unwrap_err();
        assert!(
            matches!(err, AddressSpaceError::RegionOverflow { .. }),
            "unexpected error: {err}",
        );
    }

    #[test]
    fn fill_random_bytes_produces_nonzero_entropy() {
        let mut bytes = [0u8; 16];
        fill_random_bytes(&mut bytes).unwrap();

        assert_ne!(bytes, [0u8; 16]);
    }

    #[test]
    fn load_elf_records_ro_spans_and_stage1_tables_bake_them_readonly() {
        // The synthetic ELF has ONE non-writable (R+X) LOAD at 0x400000: the
        // loader must record its page span, and `with_stage1_page_tables` must
        // bake it into the boot image as AP=RO leaves — a guest store to its
        // own .text/.rodata then takes a stage-1 permission fault (SIGSEGV/
        // SEGV_ACCERR) instead of silently succeeding. Pages outside the span
        // keep the identity map's default AP=RW.
        let elf = synthetic_elf(ET_EXEC_TYPE, 183, 0x400000, 0x400000, None);
        let image = AddressSpace::load_elf_bytes(&elf).unwrap();
        assert_eq!(image.ro_spans().len(), 1);
        let span = image.ro_spans()[0];
        assert_eq!((span.start, span.len, span.exec), (0x400000, 0x1000, true));

        let image = image.with_stage1_page_tables().unwrap();
        let pt_region = image
            .regions()
            .iter()
            .find(|r| r.start == LINUX_PAGE_TABLES_BASE)
            .expect("stage-1 page-table region");
        let mgr = carrick_mmu_core::aarch64::PageTableManager::new(
            pt_region.bytes().to_vec(),
            LINUX_PAGE_TABLES_BASE,
            AARCH64_LINUX_PAGE_TABLE_LAYOUT,
        );
        const AP_RO: u64 = 0b11 << 6; // AP[2:1]=11: RO at EL0+EL1
        const AP_RW: u64 = 0b01 << 6; // AP[2:1]=01: RW at EL0+EL1
        assert_eq!(
            carrick_mmu_core::aarch64::terminal_descriptor(mgr.debug_walk(0x400000)) & (0b11 << 6),
            AP_RO,
            "RO span leaf is read-only"
        );
        assert_eq!(
            carrick_mmu_core::aarch64::terminal_descriptor(mgr.debug_walk(0x401000)) & (0b11 << 6),
            AP_RW,
            "page past the span stays RW"
        );
        assert!(mgr.translate(0x400000).is_some(), "RO leaf is still mapped");
    }

    /// A two-segment static image: R+X text at 0x400000, then R+W data at
    /// 0x401000 whose bss runs to 0x404000.
    fn text_and_data_elf() -> Vec<u8> {
        let mut elf = synthetic_elf(ET_EXEC_TYPE, 183, 0x400000, 0x400000, None);
        elf[56..58].copy_from_slice(&2_u16.to_le_bytes());
        let ph = 64 + 56;
        elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[ph + 4..ph + 8].copy_from_slice(&(PF_R | PF_W).to_le_bytes());
        elf[ph + 8..ph + 16].copy_from_slice(&0x1000_u64.to_le_bytes());
        elf[ph + 16..ph + 24].copy_from_slice(&0x401000_u64.to_le_bytes());
        elf[ph + 24..ph + 32].copy_from_slice(&0x401000_u64.to_le_bytes());
        elf[ph + 32..ph + 40].copy_from_slice(&4_u64.to_le_bytes());
        elf[ph + 40..ph + 48].copy_from_slice(&0x3000_u64.to_le_bytes());
        elf[ph + 48..ph + 56].copy_from_slice(&0x1000_u64.to_le_bytes());
        elf
    }

    /// `kernel.mm.image-page-permissions` (VM-free): Linux maps each PT_LOAD
    /// with its own permission, so `.data`/`.bss` and the stack are never
    /// executable. The merged image region is RWX and every identity leaf
    /// starts executable; the fresh-image builder must give each page its
    /// mapping's own permission.
    #[test]
    fn fresh_image_data_bss_and_stack_are_not_executable() {
        const UXN: u64 = 1 << 54;
        const AP_MASK: u64 = 0b11 << 6;
        const AP_RO: u64 = 0b11 << 6;
        const AP_RW: u64 = 0b01 << 6;
        let image = AddressSpace::load_elf_bytes(&text_and_data_elf())
            .unwrap()
            .with_linux_initial_stack(["probe"], std::iter::empty::<&str>())
            .unwrap();
        assert_eq!(
            image.rw_spans(),
            &[crate::elf::RwSpan {
                start: 0x401000,
                len: 0x3000,
                exec: false,
            }]
        );
        let image = image.with_hvpatch_stage1_page_tables().unwrap();
        let pt_region = image
            .regions()
            .iter()
            .find(|r| r.start == LINUX_PAGE_TABLES_BASE)
            .expect("stage-1 page-table region");
        let mgr = carrick_mmu_core::aarch64::PageTableManager::new(
            pt_region.bytes().to_vec(),
            LINUX_PAGE_TABLES_BASE,
            AARCH64_LINUX_PAGE_TABLE_LAYOUT,
        );
        let leaf = |va: u64| carrick_mmu_core::aarch64::terminal_descriptor(mgr.debug_walk(va));
        assert_eq!(
            leaf(0x400000) & (AP_MASK | UXN),
            AP_RO,
            "text: RO, executable"
        );
        for va in [0x401000, 0x402000, 0x403000] {
            assert_eq!(
                leaf(va) & (AP_MASK | UXN),
                AP_RW | UXN,
                "data/bss {va:#x}: RW, NX"
            );
        }
        let stack = image.initial_stack_pointer().expect("initial stack") & !0xfff;
        assert_eq!(leaf(stack) & (AP_MASK | UXN), AP_RW | UXN, "stack: RW, NX");
        assert_eq!(
            leaf(LINUX_SIGRETURN_TRAMPOLINE_BASE) & (AP_MASK | UXN),
            AP_RO,
            "sigreturn trampoline: RO, executable"
        );
    }

    /// #4238 (VM-free): a root's EL0 address that none of its mappings
    /// covers translates to nothing, as on Linux, and a `MAP_FIXED` page
    /// there publishes only its own leaf. Red before the root image sealed
    /// its unowned user space: VA 0x5a000000 sat in a live, executable 1 GiB
    /// identity block, the page split it, and the sync published 511
    /// executable identity pages no stage-2 window backs (the soft A64
    /// root's `UnresolvedArena(0x5a000000)` alias fatal).
    #[test]
    fn root_image_unowned_user_space_is_unmapped_and_takes_a_fixed_page() {
        use carrick_mmu_core::aarch64::{
            LeafAccess, UserLeafAccess, terminal_descriptor_permits_el0,
        };
        const FREE_PAGE: u64 = 0x5a00_0000;
        const ALIAS_IPA: u64 = 0x30_0000_4000;
        let image = AddressSpace::load_elf_bytes(&text_and_data_elf())
            .unwrap()
            .with_linux_initial_stack(["probe"], std::iter::empty::<&str>())
            .unwrap()
            .with_hvpatch_stage1_page_tables()
            .unwrap();
        assert!(
            image
                .regions()
                .iter()
                .all(|region| !(region.start..region.end).contains(&FREE_PAGE)),
            "the witness page is one no region owns"
        );
        let pt_region = image
            .regions()
            .iter()
            .find(|r| r.start == LINUX_PAGE_TABLES_BASE)
            .expect("stage-1 page-table region");
        let mut host = pt_region.bytes().to_vec();
        let mut mgr = carrick_mmu_core::aarch64::PageTableManager::new(
            pt_region.bytes().to_vec(),
            LINUX_PAGE_TABLES_BASE,
            AARCH64_LINUX_PAGE_TABLE_LAYOUT,
        );
        let leaf = |mgr: &carrick_mmu_core::aarch64::PageTableManager, va: u64| {
            carrick_mmu_core::aarch64::terminal_descriptor(mgr.debug_walk(va))
        };
        assert_eq!(mgr.translate(FREE_PAGE), None, "an unowned VA is unmapped");
        for access in [LeafAccess::Read, LeafAccess::Write, LeafAccess::Execute] {
            assert!(
                !terminal_descriptor_permits_el0(leaf(&mgr, FREE_PAGE), access),
                "{access:?} of an unowned VA faults"
            );
        }
        // The root's own image keeps its mappings.
        assert_eq!(mgr.translate(0x400000), Some(0x400000));
        assert!(
            mgr.map_aliased(
                FREE_PAGE,
                ALIAS_IPA,
                0x1000,
                UserLeafAccess::READ_WRITE,
                None
            )
            .unwrap()
        );
        // A resolver that backs the tables and nothing else: no frame of
        // this image may become newly executable.
        let resolver = (LINUX_PAGE_TABLES_BASE, host.as_mut_ptr());
        // SAFETY: `host` is a writable copy of the whole primary arena.
        unsafe { mgr.sync_to_host(resolver) }.expect("the fixed page publishes alone");
        assert_eq!(mgr.translate(FREE_PAGE), Some(ALIAS_IPA));
        assert_eq!(
            mgr.translate(FREE_PAGE + 0x1000),
            None,
            "its neighbours stay unmapped"
        );
    }

    /// `kernel.mm.carrier-window-isolation` (VM-free): the identity image's
    /// carrier-wide windows (the boot-mapped `MAP_SHARED` aperture, the
    /// private overlay, the dynamic alias and Rosetta IPA windows, the heap)
    /// are never EL0-accessible in a fresh image, even after the image
    /// builder gives its regions their permissions; their leaves keep their
    /// output for the owner of a sub-range to re-validate in place.
    #[test]
    fn fresh_image_carrier_windows_are_not_el0_accessible() {
        use carrick_mmu_core::aarch64::{LeafAccess, terminal_descriptor_permits_el0};
        let image = AddressSpace::load_elf_bytes(&text_and_data_elf())
            .unwrap()
            .with_hvpatch_stage1_page_tables()
            .unwrap();
        let pt_region = image
            .regions()
            .iter()
            .find(|r| r.start == LINUX_PAGE_TABLES_BASE)
            .expect("stage-1 page-table region");
        let mgr = carrick_mmu_core::aarch64::PageTableManager::new(
            pt_region.bytes().to_vec(),
            LINUX_PAGE_TABLES_BASE,
            AARCH64_LINUX_PAGE_TABLE_LAYOUT,
        );
        for (base, len) in FRESH_IMAGE_SEALED_WINDOWS {
            for va in [base, base + len / 2, base + len - 0x1000] {
                let leaf = carrick_mmu_core::aarch64::terminal_descriptor(mgr.debug_walk(va));
                assert!(
                    !terminal_descriptor_permits_el0(leaf, LeafAccess::Read),
                    "window VA {va:#x} is EL0-accessible: {leaf:#x}"
                );
                assert_eq!(mgr.translate_retained_output(va), Some(va));
            }
        }
        assert!(
            mgr.translate(0x400000).is_some(),
            "the image's own text stays mapped"
        );
    }

    #[test]
    fn linux_auxv_can_omit_sysinfo_ehdr_for_vdso_debug_control() {
        let plan = LoadPlan {
            machine: crate::elf::Machine::Aarch64,
            entry: 0x400000,
            interpreter: None,
            program_header_address: None,
            program_header_entry_size: 56,
            program_header_count: 0,
            load_bias: 0,
            e_type: ElfType::Exec,
            segments: Vec::new(),
        };

        let auxv = linux_auxv_from_load_plan_with_vdso(&plan, None, false);

        assert!(
            !auxv
                .iter()
                .any(|entry| entry.a_type == crate::linux_abi::LINUX_AT_SYSINFO_EHDR),
            "AT_SYSINFO_EHDR should be absent when vDSO is disabled"
        );
    }

    #[test]
    fn linux_auxv_can_withhold_backend_unsafe_hwcap_features() {
        let mut image = AddressSpace::from_regions(0, Vec::new()).unwrap();
        image.linux_auxv = vec![LinuxAuxvEntry::new(
            crate::linux_abi::LINUX_AT_HWCAP,
            (crate::linux_abi::LinuxAarch64Hwcap::FP
                | crate::linux_abi::LinuxAarch64Hwcap::ASIMD
                | crate::linux_abi::LinuxAarch64Hwcap::SHA2)
                .bits(),
        )];

        let image = image.without_auxv_hwcap(crate::linux_abi::LinuxAarch64Hwcap::SHA2);
        let hwcap = image
            .linux_auxv
            .iter()
            .find(|entry| entry.a_type == crate::linux_abi::LINUX_AT_HWCAP)
            .expect("retain AT_HWCAP");
        let hwcap_value = hwcap.a_val;
        assert_eq!(
            hwcap_value,
            (crate::linux_abi::LinuxAarch64Hwcap::FP | crate::linux_abi::LinuxAarch64Hwcap::ASIMD)
                .bits()
        );
    }

    /// `with_vdso_bytes_at` places the vvar/vdso regions at caller-chosen bases
    /// and repoints `AT_SYSINFO_EHDR` there — the Darwin-native backend depends
    /// on this because the canonical bases sit in a Darwin-reserved VA hole.
    #[test]
    fn with_vdso_bytes_at_relocates_regions_and_auxv() {
        let vvar_base = crate::vdso::LINUX_VVAR_BASE + (0x80 << 32);
        let vdso_base = crate::vdso::LINUX_VDSO_BASE + (0x80 << 32);
        let mut image = AddressSpace::from_regions(0, Vec::new()).unwrap();
        image.linux_auxv = vec![LinuxAuxvEntry::new(
            crate::linux_abi::LINUX_AT_SYSINFO_EHDR,
            crate::vdso::LINUX_VDSO_BASE,
        )];
        let image = image
            .with_vdso_bytes_at(crate::vdso::vdso_image_bytes(), vvar_base, vdso_base)
            .expect("relocated vDSO should attach");

        let vvar = image
            .regions()
            .iter()
            .find(|region| region.start == vvar_base)
            .expect("relocated vvar region");
        assert_eq!(vvar.end, vvar_base + crate::vdso::LINUX_VVAR_SIZE);
        assert!(vvar.perms.read && !vvar.perms.write && !vvar.perms.execute);
        let vdso = image
            .regions()
            .iter()
            .find(|region| region.start == vdso_base)
            .expect("relocated vdso region");
        assert!(vdso.perms.execute);
        assert_eq!(&vdso.bytes()[0..4], &[0x7f, b'E', b'L', b'F']);
        assert_eq!(
            image
                .linux_auxv
                .iter()
                .find(|aux| aux.a_type == crate::linux_abi::LINUX_AT_SYSINFO_EHDR)
                .map(|aux| aux.a_val),
            Some(vdso_base),
            "AT_SYSINFO_EHDR must point at the relocated vdso base"
        );
    }

    #[test]
    fn linux_runtime_regions_include_fixed_user_sigreturn_trampoline() {
        let regions = linux_runtime_regions().unwrap();
        let trampoline = regions
            .iter()
            .find(|region| region.start == LINUX_SIGRETURN_TRAMPOLINE_BASE)
            .expect("sigreturn trampoline region");

        assert_eq!(
            trampoline.end,
            LINUX_SIGRETURN_TRAMPOLINE_BASE + LINUX_SIGRETURN_TRAMPOLINE_SIZE
        );
        assert!(trampoline.perms.read);
        assert!(!trampoline.perms.write);
        assert!(trampoline.perms.execute);
        assert_eq!(
            &trampoline.bytes()[0..8],
            &[
                0x68, 0x11, 0x80, 0xd2, // mov x8, #139
                0x01, 0x00, 0x00, 0xd4, // svc #0
            ]
        );
        assert_eq!(LINUX_SIGRETURN_TRAMPOLINE_BASE, 0x30_0000_0000);
    }

    #[test]
    fn arm_elf_load_retains_only_initialized_bytes() {
        let start = 0x400000;
        let mut elf = synthetic_elf(ET_EXEC_TYPE, 183, start, start, None);
        elf[104..112].copy_from_slice(&0x2_0000_u64.to_le_bytes());
        let image = AddressSpace::load_elf_bytes(&elf).expect("AArch64 ELF loads");
        let text = image
            .regions()
            .iter()
            .find(|region| region.start == start)
            .unwrap();
        assert_eq!(text.len(), 0x2_0000);
        assert_eq!(text.bytes().len(), 4);
        assert_eq!(text.bytes(), &[0xc3, 0, 0, 0]);
    }

    #[test]
    fn x86_elf_load_retains_only_initialized_bytes() {
        let start = 0x400000;
        let mut elf = synthetic_elf(ET_EXEC_TYPE, EM_X86_64, start, start, None);
        elf[104..112].copy_from_slice(&0x2_0000_u64.to_le_bytes());
        let image = AddressSpace::load_elf_bytes_with_reader_for(&elf, &|_| None, EM_X86_64)
            .expect("x86 ELF loads");
        let text = image
            .regions()
            .iter()
            .find(|region| region.start == start)
            .unwrap();
        assert_eq!(text.len(), 0x2_0000);
        assert_eq!(text.bytes().len(), 4);
        assert_eq!(text.bytes(), &[0xc3, 0, 0, 0]);
    }

    #[test]
    fn arm_elf_load_refuses_an_unbounded_initial_mapping_extent() {
        let start = 0x400000;
        let mut elf = synthetic_elf(ET_EXEC_TYPE, 183, start, start, None);
        elf[104..112].copy_from_slice(&(MAX_INITIAL_LOAD_EXTENT + 0x1000).to_le_bytes());
        assert!(matches!(
            AddressSpace::load_elf_bytes(&elf),
            Err(AddressSpaceError::LoadPayloadTooLarge(size))
                if size == MAX_INITIAL_LOAD_EXTENT + 0x1000
        ));
    }

    #[test]
    fn arm_elf_load_reports_aggregate_payload_exhaustion() {
        const PAYLOAD: usize = 8 * 1024 * 1024;
        let mut elf = synthetic_elf(ET_EXEC_TYPE, 183, 0x400000, 0x400000, None);
        elf.resize(0x1000 + PAYLOAD, 0x5a);
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[56..58].copy_from_slice(&4_u16.to_le_bytes());
        for index in 0..4 {
            let ph = 64 + index * 56;
            if index != 0 {
                elf.copy_within(64..120, ph);
            }
            let address = 0x400000_u64 + index as u64 * 0x200_0000;
            elf[ph + 16..ph + 24].copy_from_slice(&address.to_le_bytes());
            elf[ph + 24..ph + 32].copy_from_slice(&address.to_le_bytes());
            elf[ph + 32..ph + 40].copy_from_slice(&(PAYLOAD as u64).to_le_bytes());
            elf[ph + 40..ph + 48].copy_from_slice(&(PAYLOAD as u64).to_le_bytes());
        }
        assert!(matches!(
            AddressSpace::load_elf_bytes(&elf),
            Err(AddressSpaceError::LoadPayloadTooLarge(size)) if size == PAYLOAD as u64
        ));
    }

    #[test]
    fn x86_elf_load_refuses_an_unbounded_initial_mapping_extent() {
        let start = 0x400000;
        let mut elf = synthetic_elf(ET_EXEC_TYPE, EM_X86_64, start, start, None);
        elf[104..112].copy_from_slice(&(MAX_INITIAL_LOAD_EXTENT + 0x1000).to_le_bytes());
        assert!(matches!(
            AddressSpace::load_elf_bytes_with_reader_for(&elf, &|_| None, EM_X86_64),
            Err(AddressSpaceError::LoadPayloadTooLarge(size))
                if size == MAX_INITIAL_LOAD_EXTENT + 0x1000
        ));
    }

    #[test]
    fn load_elf_bytes_with_reader_for_applies_machine_to_interpreter() {
        let main = synthetic_elf(
            ET_EXEC_TYPE,
            EM_X86_64,
            0x400000,
            0x400000,
            Some("/lib/ld-x86_64.so.1\0"),
        );
        let interp = synthetic_elf(ET_DYN_TYPE, EM_X86_64, 0x120, 0, None);

        let image = AddressSpace::load_elf_bytes_with_reader_for(
            &main,
            &|path| {
                assert_eq!(path, "/lib/ld-x86_64.so.1");
                Some(interp.clone())
            },
            EM_X86_64,
        )
        .expect("x86_64 interpreter should load with x86_64 machine");

        assert_eq!(image.entry(), LINUX_INTERPRETER_BASE + 0x120);
    }

    #[test]
    fn load_elf_bytes_with_reader_at_pie_base_rebases_dyn_main() {
        let pie_base = 0x20_0000_0000;
        let main = synthetic_elf(ET_DYN_TYPE, 183, 0x120, 0, None);

        let image =
            AddressSpace::load_elf_bytes_with_reader_at_pie_base(&main, &|_| None, pie_base)
                .expect("ET_DYN main should load at requested PIE base");

        assert_eq!(image.entry(), pie_base + 0x120);
        assert!(
            image
                .regions()
                .iter()
                .any(|region| region.start == pie_base),
            "rebased ET_DYN load segment should start at requested PIE base"
        );
    }

    #[test]
    fn load_elf_bytes_without_runtime_regions_omits_hvf_boot_windows() {
        let pie_base = 0x4_0000_0000;
        let main = synthetic_elf(ET_DYN_TYPE, 183, 0x120, 0, None);

        let image = AddressSpace::load_elf_bytes_with_reader_at_pie_base_without_runtime_regions(
            &main,
            &|_| None,
            pie_base,
            0x4000,
        )
        .expect("native ET_DYN main should load without HVF runtime windows");

        assert!(
            image.regions().iter().all(|region| {
                region.start != LINUX_HEAP_BASE
                    && region.start != LINUX_MMAP_BASE
                    && region.start != LINUX_SIGRETURN_TRAMPOLINE_BASE
            }),
            "native loader should omit pre-mapped HVF runtime regions"
        );
    }

    /// The HVF/HVPatch lane's merged load regions ARE the guest's initial
    /// VMAs: `proc_maps_from_address_space` copies `region.start`/`region.end`
    /// straight into `ProcMapsEntry`, and `semantic_vmas_from_boot_regions`
    /// copies those into `SemanticVma`. Linux maps a `PT_LOAD` over whole
    /// pages — `[align_down(p_vaddr), align_up(p_vaddr + p_memsz)]` — so these
    /// bounds must be page-aligned too.
    ///
    /// They were not: the region took the RAW segment extent. Nothing checked
    /// until fork projection began validating that every semantic range is
    /// 4 KiB aligned, at which point a guest whose last PT_LOAD group is not a
    /// page multiple could not `fork(2)` AT ALL — `ubuntu:24.04`'s `/bin/sh`
    /// yielded `va=0x8800030000 len=0x2e88` and every fork returned EAGAIN.
    /// A binary whose segments happened to end on a page boundary was fine,
    /// which is why the failure looked image-specific rather than universal.
    #[test]
    fn hvf_merged_load_regions_are_page_aligned() {
        let mut file = vec![0_u8; 0x3000];
        file[0x1000..0x1004].copy_from_slice(&[1, 2, 3, 4]);
        // One PT_LOAD whose memsz (0x2e88) is not a page multiple, at a
        // page-aligned vaddr — the exact shape observed in the guest.
        let plan = LoadPlan {
            machine: crate::elf::Machine::Aarch64,
            entry: 0x0088_0003_0000,
            interpreter: None,
            program_header_address: None,
            program_header_entry_size: 56,
            program_header_count: 1,
            load_bias: 0,
            e_type: ElfType::Dyn,
            segments: vec![LoadSegment {
                file_offset: 0x1000,
                virtual_address: 0x88_0003_0000,
                file_size: 4,
                memory_size: 0x2e88,
                alignment: 0x1000,
                perms: SegmentPerms {
                    read: true,
                    write: false,
                    execute: true,
                },
            }],
        };

        let regions = regions_from_load_plan(&file, &plan).expect("hvf merged regions");
        assert_eq!(regions.len(), 1);
        let region = &regions[0];
        assert_eq!(
            region.start & 0xFFF,
            0,
            "region start {:#x} must be page aligned",
            region.start
        );
        assert_eq!(
            region.end & 0xFFF,
            0,
            "region end {:#x} must be page aligned (memsz {:#x} is not a page multiple)",
            region.end,
            0x2e88
        );
        // Linux rounds the extent UP. The page tail is represented by the
        // mapping extent and supplied by the zero-filled backing.
        assert_eq!(region.start, 0x88_0003_0000);
        assert_eq!(region.end, 0x88_0003_3000);
        assert_eq!(region.bytes(), &[1, 2, 3, 4]);
    }

    #[test]
    fn page_aligned_load_regions_preserve_segment_permissions() {
        let mut file = vec![0_u8; 0x3000];
        file[0x1000..0x1004].copy_from_slice(&[1, 2, 3, 4]);
        file[0x2000..0x2004].copy_from_slice(&[5, 6, 7, 8]);
        let plan = LoadPlan {
            machine: crate::elf::Machine::Aarch64,
            entry: 0x4_0000_1234,
            interpreter: None,
            program_header_address: None,
            program_header_entry_size: 56,
            program_header_count: 2,
            load_bias: 0,
            e_type: ElfType::Dyn,
            segments: vec![
                LoadSegment {
                    file_offset: 0x1000,
                    virtual_address: 0x4_0000_1234,
                    file_size: 4,
                    memory_size: 0x10,
                    alignment: 0x4000,
                    perms: SegmentPerms {
                        read: true,
                        write: false,
                        execute: true,
                    },
                },
                LoadSegment {
                    file_offset: 0x2000,
                    virtual_address: 0x4_0001_9234,
                    file_size: 4,
                    memory_size: 0x10,
                    alignment: 0x4000,
                    perms: SegmentPerms {
                        read: true,
                        write: true,
                        execute: false,
                    },
                },
            ],
        };

        let regions = regions_from_load_plan_page_aligned(&file, &plan, 0x4000)
            .expect("page-aligned native regions");

        assert_eq!(regions.len(), 2);
        assert_eq!(
            (regions[0].start, regions[0].end),
            (0x4_0000_0000, 0x4_0000_4000)
        );
        assert!(regions[0].perms.execute);
        assert!(!regions[0].perms.write);
        assert_eq!(&regions[0].bytes()[0x1234..0x1238], &[1, 2, 3, 4]);
        assert_eq!(
            (regions[1].start, regions[1].end),
            (0x4_0001_8000, 0x4_0001_c000)
        );
        assert!(regions[1].perms.write);
        assert!(!regions[1].perms.execute);
        assert_eq!(&regions[1].bytes()[0x1234..0x1238], &[5, 6, 7, 8]);
    }

    /// A `.bss`-only segment (`p_filesz == 0`) whose `p_offset` lies past
    /// the end of the file loads as zero-filled memory, as on Linux; a
    /// segment that does read file bytes past the end is still refused.
    #[test]
    fn bss_only_segment_with_offset_past_eof_loads_zero_filled() {
        let mut file = vec![0u8; 0x1200];
        file[0x1000..0x1004].copy_from_slice(&[1, 2, 3, 4]);
        let segment = |file_offset, virtual_address, file_size, memory_size, write| LoadSegment {
            file_offset,
            virtual_address,
            file_size,
            memory_size,
            alignment: 0x10000,
            perms: SegmentPerms {
                read: true,
                write,
                execute: !write,
            },
        };
        let plan = |segments| LoadPlan {
            machine: crate::elf::Machine::Aarch64,
            entry: 0x40_1000,
            interpreter: None,
            program_header_address: None,
            program_header_entry_size: 56,
            program_header_count: 2,
            load_bias: 0,
            e_type: ElfType::Exec,
            segments,
        };

        let regions = regions_from_load_plan_page_aligned(
            &file,
            &plan(vec![
                segment(0x1000, 0x40_1000, 4, 4, false),
                segment(0xfff0, 0x41_fff0, 0, 0x2_0030, true),
            ]),
            0x1000,
        )
        .expect("a .bss-only segment past EOF must load");
        assert_eq!(regions.len(), 2);
        assert_eq!(&regions[0].bytes()[..4], &[1, 2, 3, 4]);
        assert_eq!((regions[1].start, regions[1].end), (0x41_f000, 0x44_1000));
        assert!(regions[1].perms.write);
        assert!(regions[1].bytes().iter().all(|byte| *byte == 0));

        let refused = regions_from_load_plan_page_aligned(
            &file,
            &plan(vec![segment(0xfff0, 0x41_fff0, 8, 0x2_0030, true)]),
            0x1000,
        );
        assert!(
            matches!(
                refused,
                Err(AddressSpaceError::SegmentBeyondFile {
                    virtual_address: 0x41_fff0
                })
            ),
            "a segment reading file bytes past EOF must stay refused: {refused:?}"
        );
    }

    #[test]
    fn el1_vector_va_predicate_brackets_carrick_kernel_space() {
        // The sync-from-EL0 vector entry (where a guest svc lands) is carrick.
        assert!(is_carrick_el1_vector_va(LINUX_EL1_VECTORS_BASE));
        assert!(is_carrick_el1_vector_va(LINUX_EL1_VECTORS_BASE + 0x404));
        assert!(is_carrick_el1_vector_va(
            LINUX_EL1_VECTORS_BASE + LINUX_EL1_VECTORS_SIZE - 1
        ));
        // The end is exclusive, and guest text / stack / heap are NOT carrick.
        assert!(!is_carrick_el1_vector_va(
            LINUX_EL1_VECTORS_BASE + LINUX_EL1_VECTORS_SIZE
        ));
        assert!(!is_carrick_el1_vector_va(0x400000)); // typical ET_EXEC text
        assert!(!is_carrick_el1_vector_va(0x60_0000_0000)); // heap/mmap arena
    }
}

#[cfg(test)]
mod stage1_tests {
    use super::*;

    pub(super) fn read_u64_le(buf: &[u8], offset: usize) -> u64 {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&buf[offset..offset + 8]);
        u64::from_le_bytes(arr)
    }

    pub(super) fn ap(desc: u64) -> u64 {
        (desc >> 6) & 0x3
    }
    pub(super) fn pxn(desc: u64) -> u64 {
        (desc >> 53) & 0x1
    }
    pub(super) fn uxn(desc: u64) -> u64 {
        (desc >> 54) & 0x1
    }
    pub(super) fn valid_block(desc: u64) -> bool {
        (desc & 0x1) == 1 && ((desc >> 1) & 0x1) == 0
    }
    pub(super) fn valid_table(desc: u64) -> bool {
        (desc & 0x3) == 0b11
    }

    #[test]
    fn stage1_identity_tables_layout() {
        let bytes = stage1_identity_page_tables();
        assert_eq!(bytes.len(), LINUX_PAGE_TABLES_SIZE as usize);

        // L0[0] -> L1A table descriptor at base+0x1000
        let l0_0 = read_u64_le(&bytes, 0);
        assert!(valid_table(l0_0), "L0[0] must be a table descriptor");
        assert_eq!(
            l0_0 & 0x0000_FFFF_FFFF_F000,
            LINUX_PAGE_TABLES_BASE + 0x1000
        );
        // L0[1] -> L1B table descriptor at base+0x2000
        let l0_1 = read_u64_le(&bytes, 8);
        assert!(valid_table(l0_1));
        assert_eq!(
            l0_1 & 0x0000_FFFF_FFFF_F000,
            LINUX_PAGE_TABLES_BASE + 0x2000
        );

        // L1A[0] must be a TABLE descriptor pointing at the L2 sub-table.
        let l1a_0 = read_u64_le(&bytes, 0x1000);
        assert!(valid_table(l1a_0), "L1A[0] must be a table descriptor");
        assert_eq!(
            l1a_0 & 0x0000_FFFF_FFFF_F000,
            LINUX_PAGE_TABLES_BASE + 0x3000,
            "L1A[0] must point at the L2 sub-table"
        );

        // L1A[1..511] are USER 1 GiB BLOCK descriptors (AP=01, PXN=1, UXN=0),
        // EXCEPT the entry covering the kernel hole, which is a TABLE → L2_B,
        // and the entry covering the heap, which is split into an L2 table.
        let kernel_l1_index = (LINUX_KERNEL_REGION_BASE >> 30) as usize;
        let heap_l1_index = (LINUX_HEAP_BASE >> 30) as usize;
        let rosetta_ipa_l1_index = (LINUX_ROSETTA_IPA_BASE >> 30) as usize;
        // A carrier window's 1 GiB blocks are sealed PROT_NONE: invalid, with
        // their identity output retained (`seal_fresh_image_windows`).
        let sealed_block = |va: u64| {
            FRESH_IMAGE_SEALED_WINDOWS
                .iter()
                .any(|&(base, len)| va >= base && va + (1 << 30) <= base + len)
        };
        for index in 1..512usize {
            let d = read_u64_le(&bytes, 0x1000 + index * 8);
            if index == rosetta_ipa_l1_index {
                assert!(
                    valid_table(d),
                    "L1A[{index}] (Rosetta IPA window split) must be a table"
                );
                continue;
            }
            if sealed_block((index as u64) << 30) {
                assert_eq!(d & 1, 0, "L1A[{index}] (sealed window) must be invalid");
                assert_eq!(d & 0x0000_FFFF_C000_0000, (index as u64) << 30);
                continue;
            }
            if index == kernel_l1_index {
                assert!(
                    valid_table(d),
                    "L1A[{}] (kernel hole) must be a table",
                    index
                );
                assert_eq!(
                    d & 0x0000_FFFF_FFFF_F000,
                    LINUX_PAGE_TABLES_BASE + 0x4000,
                    "L1A[{}] must point at L2_B",
                    index
                );
                continue;
            }
            if index == heap_l1_index {
                assert!(
                    valid_table(d),
                    "L1A[{}] (heap split) must be a table",
                    index
                );
                continue;
            }
            if index as u64 == LINUX_GIC_WINDOW_BASE >> 30 {
                assert_eq!(d, 0, "L1A[{index}] (in-kernel GIC window) must be invalid");
                continue;
            }
            assert!(valid_block(d), "L1A[{}] must be a block", index);
            assert_eq!(ap(d), 0b01, "L1A[{}] AP must be 01", index);
            assert_eq!(pxn(d), 1, "L1A[{}] PXN must be 1", index);
            // The anonymous mmap arena defaults NON-executable (UXN=1, W^X / NX);
            // every other 1 GiB user block stays executable (UXN=0).
            let va = (index as u64) << 30;
            let in_arena = va >= LINUX_MMAP_BASE && va < LINUX_MMAP_BASE + mmap_arena_size();
            let expected_uxn = u64::from(in_arena);
            assert_eq!(
                uxn(d),
                expected_uxn,
                "L1A[{}] UXN must be {} (arena={})",
                index,
                expected_uxn,
                in_arena
            );
            let expected_pa = (index as u64) << 30;
            assert_eq!(
                d & 0x0000_FFFF_C000_0000,
                expected_pa & 0x0000_FFFF_C000_0000,
                "L1A[{}] PA mismatch",
                index
            );
        }

        // L1B[0..511] all user 1 GiB blocks.
        for index in 0..512usize {
            let d = read_u64_le(&bytes, 0x2000 + index * 8);
            if sealed_block(((index as u64) + 512) << 30) {
                assert_eq!(d & 1, 0, "L1B[{index}] (sealed window) must be invalid");
                continue;
            }
            assert!(valid_block(d), "L1B[{}] must be a block", index);
            assert_eq!(ap(d), 0b01);
            assert_eq!(pxn(d), 1);
            assert_eq!(uxn(d), 0);
            let expected_pa = ((index as u64) + 512) << 30;
            assert_eq!(
                d & 0x0000_FFFF_C000_0000,
                expected_pa & 0x0000_FFFF_C000_0000
            );
        }

        // L2_A[0] is now a TABLE → L3_A (so the null guard can stay unmapped);
        // L2_A[1..511] are user 2 MiB blocks covering 2 MiB..1 GiB.
        let l2_0 = read_u64_le(&bytes, 0x3000);
        assert!(valid_table(l2_0), "L2_A[0] must be a table → L3_A");
        assert_eq!(
            l2_0 & 0x0000_FFFF_FFFF_F000,
            LINUX_PAGE_TABLES_BASE + 0x5000,
            "L2_A[0] must point at L3_A"
        );
        for index in 1..512usize {
            let d = read_u64_le(&bytes, 0x3000 + index * 8);
            assert!(valid_block(d), "L2_A[{}] must be a block", index);
            assert_eq!(ap(d), 0b01);
            assert_eq!(pxn(d), 1);
            assert_eq!(uxn(d), 0);
            let expected_pa = (index as u64) << 21;
            assert_eq!(
                d & 0x0000_FFFF_FFE0_0000,
                expected_pa & 0x0000_FFFF_FFE0_0000
            );
        }

        // L2_B (base+0x4000): block 0 is the KERNEL 2 MiB hole (AP=00, PXN=0,
        // UXN=1) at PA = kernel region base; the rest are user 2 MiB blocks.
        let l2b_base_pa = (kernel_l1_index as u64) << 30;
        let l2b_0 = read_u64_le(&bytes, 0x4000);
        assert!(valid_block(l2b_0), "L2_B[0] must be a block");
        assert_eq!(ap(l2b_0), 0b00, "L2_B[0] kernel block must use AP=00");
        assert_eq!(
            pxn(l2b_0),
            0,
            "L2_B[0] PXN must be 0 (EL1 fetches trampoline)"
        );
        assert_eq!(uxn(l2b_0), 1, "L2_B[0] UXN must be 1");
        assert_eq!(
            l2b_0 & 0x0000_FFFF_FFE0_0000,
            l2b_base_pa & 0x0000_FFFF_FFE0_0000
        );
        assert_eq!(l2b_base_pa, LINUX_KERNEL_REGION_BASE);
        let el1_first = ((LINUX_EL1_KERNEL_BASE - LINUX_KERNEL_REGION_BASE) >> 21) as usize;
        let el1_end = el1_first + (LINUX_EL1_KERNEL_SIZE >> 21) as usize;
        let dynamic_first = ((carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE
            - LINUX_KERNEL_REGION_BASE)
            >> 21) as usize;
        let dynamic_end =
            dynamic_first + (carrick_el1_abi::EL1_DYNAMIC_METADATA_SIZE >> 21) as usize;
        let ipc_first = ((carrick_el1_abi::EL1_IPC_BASE - LINUX_KERNEL_REGION_BASE) >> 21) as usize;
        let ipc_end = ipc_first + (carrick_el1_abi::EL1_IPC_SIZE >> 21) as usize;
        let stack_first = ((carrick_el1_abi::EL1_REGION_BASE
            + carrick_el1_abi::EL1_STACK_TABLES_FIRST_OFFSET
            - LINUX_KERNEL_REGION_BASE)
            >> 21) as usize;
        let stack_end = stack_first + carrick_el1_abi::EL1_STACK_TABLE_PAGES;
        for index in 1..512usize {
            let d = read_u64_le(&bytes, 0x4000 + index * 8);
            if (stack_first..stack_end).contains(&index) {
                // The stack arena is translated page by page so each guard
                // stays unmapped (#369); `el1_stack_guards_are_unmapped_*`
                // checks the leaves.
                assert!(
                    valid_table(d),
                    "L2_B[{}] stack block must be a table",
                    index
                );
                continue;
            }
            assert!(valid_block(d), "L2_B[{}] must be a block", index);
            if (el1_first..el1_end).contains(&index)
                || (dynamic_first..dynamic_end).contains(&index)
                || (ipc_first..ipc_end).contains(&index)
            {
                assert_eq!(ap(d), 0b00, "L2_B[{}] EL1 block must use AP=00", index);
                assert_eq!(pxn(d), 0, "L2_B[{}] PXN must be 0", index);
                assert_eq!(uxn(d), 1, "L2_B[{}] UXN must be 1", index);
            } else {
                assert_eq!(ap(d), 0b01);
            }
        }

        // L3_A (base+0x5000): VA 0..0x10000 (16 pages) UNMAPPED (null guard);
        // 0x10000..2 MiB are user 4 KiB pages (descriptor type 0b11).
        for index in 0..16usize {
            let d = read_u64_le(&bytes, 0x5000 + index * 8);
            assert_eq!(d & 0x1, 0, "L3_A[{}] must be invalid (null guard)", index);
        }
        for index in 16..512usize {
            let d = read_u64_le(&bytes, 0x5000 + index * 8);
            assert_eq!(d & 0x3, 0b11, "L3_A[{}] must be a valid page", index);
            assert_eq!(ap(d), 0b01, "L3_A[{}] AP must be 01", index);
            assert_eq!(uxn(d), 0, "L3_A[{}] UXN must be 0", index);
            let expected_pa = (index as u64) << 12;
            assert_eq!(
                d & 0x0000_FFFF_FFFF_F000,
                expected_pa & 0x0000_FFFF_FFFF_F000
            );
        }

        // No block descriptor may have RES0 bits set in the block's PA gap.
        for (offset_base, shift) in [
            (0x1000usize, 30u64),
            (0x2000usize, 30u64),
            (0x3000usize, 21u64),
        ] {
            for index in 0..512usize {
                let d = read_u64_le(&bytes, offset_base + index * 8);
                if !valid_block(d) {
                    continue;
                }
                let res0_mask = ((1u64 << shift) - 1) & !0xFFFu64;
                assert_eq!(
                    d & res0_mask,
                    0,
                    "block @ {:#x} has RES0 bits set: {:#x}",
                    offset_base + index * 8,
                    d
                );
            }
        }
    }

    #[test]
    fn hvpatch_stage1_tables_scope_every_representative_leaf_to_its_asid() {
        const NON_GLOBAL: u64 = 1 << 11;
        let bytes = stage1_hvpatch_page_tables();
        for (name, va) in [
            ("user text", 0x0040_0000),
            ("mmap", LINUX_MMAP_BASE),
            ("stack", LINUX_STACK_TOP - 0x4000),
            ("EL1 maintenance", LINUX_EL1_MAINT_BASE),
            ("identity control", LINUX_IDENTITY_PAGE_BASE),
            ("syscall mailbox", LINUX_SYSCALL_MAILBOX_BASE),
            ("Rosetta alias", LINUX_ROSETTA_VA_BASE),
        ] {
            let leaf = carrick_mmu_core::aarch64::terminal_descriptor(
                carrick_mmu_core::aarch64::walk_descriptors(&bytes, LINUX_PAGE_TABLES_BASE, va),
            );
            assert_ne!(leaf & 0b11, 0, "{name} leaf at {va:#x} is not mapped");
            assert_ne!(
                leaf & NON_GLOBAL,
                0,
                "{name} leaf at {va:#x} is global and ASIDE1IS cannot invalidate it"
            );
        }

        let compatibility = stage1_identity_page_tables();
        let compatibility_text = carrick_mmu_core::aarch64::terminal_descriptor(
            carrick_mmu_core::aarch64::walk_descriptors(
                &compatibility,
                LINUX_PAGE_TABLES_BASE,
                0x0040_0000,
            ),
        );
        assert_eq!(
            compatibility_text & NON_GLOBAL,
            0,
            "the mature compatibility identity table must retain global leaves"
        );
    }

    #[test]
    fn mailbox_resume_invalidation_entry_is_identical_in_every_image() {
        let layout = *mailbox_resume_layout();
        let offset = |va: u64| (va - LINUX_EL1_VECTORS_BASE) as usize;
        let reference = el1_vectors_bytes_mailbox_irq(false, false, false, El1IrqMode::Masked);
        let span = offset(layout.hvc_return)..offset(layout.hvc_return) + 8;
        let entry = offset(layout.entry)..offset(layout.end);
        let op = |bytes: &[u8], at: usize| {
            u32::from_le_bytes(bytes[at..at + 4].try_into().expect("word"))
        };
        // Two stores, the ASID invalidation, then a branch past the stores.
        assert_eq!(entry.len(), 9 * 4);
        assert_eq!(op(&reference, entry.start), op(&reference, span.start));
        assert_eq!(
            op(&reference, entry.start + 4),
            op(&reference, span.start + 4)
        );
        assert_eq!(
            op(&reference, entry.start + 20),
            AARCH64_TLBI_ASIDE1IS_X16_OPCODE
        );
        assert_eq!(
            op(&reference, entry.start + 32),
            enc_b((entry.start + 32) as u64, (span.start + 8) as u64)
        );
        for identity in [false, true] {
            for fd_ceiling in [false, true] {
                for el1 in [false, true] {
                    for irq in [El1IrqMode::Masked, El1IrqMode::Gic] {
                        let bytes = el1_vectors_bytes_mailbox_irq(identity, fd_ceiling, el1, irq);
                        assert_eq!(bytes[span.clone()], reference[span.clone()]);
                        assert_eq!(bytes[entry.clone()], reference[entry.clone()]);
                    }
                    let clock =
                        el1_vectors_bytes_mailbox_clock(identity, fd_ceiling, El1IrqMode::Masked);
                    assert_eq!(clock[span.clone()], reference[span.clone()]);
                    assert_eq!(clock[entry.clone()], reference[entry.clone()]);
                }
            }
        }
    }

    #[test]
    fn enlarged_el1_image_and_metadata_are_disjoint_from_guest_ram() {
        use carrick_el1_abi::*;
        let kernel_regions = [
            (LINUX_EL1_KERNEL_BASE, LINUX_EL1_IMAGE_SIZE.raw()),
            (EL1_COUNTERS_BASE, EL1_COUNTERS_SIZE),
            (EL1_STACKS_BASE, EL1_STACKS_SIZE),
            (EL1_CURRENT_TASKS_BASE, EL1_CURRENT_TASKS_SIZE),
            (EL1_BOOTSTRAP_METADATA_BASE, EL1_BOOTSTRAP_METADATA_SIZE),
            (EL1_HEAP_BASE, EL1_HEAP_SIZE),
            (EL1_DYNAMIC_METADATA_BASE, EL1_DYNAMIC_METADATA_SIZE),
            (EL1_IPC_BASE, EL1_IPC_SIZE),
        ];
        for (index, &(base, len)) in kernel_regions.iter().enumerate() {
            for &(other, size) in &kernel_regions[index + 1..] {
                assert!(ranges_do_not_overlap(base, len, other, size));
            }
            // Includes guest heap, mmap, stack, backing inventory, Rosetta,
            // aliases, vectors and the carrier control region.
            for &(other, size) in GIC_WINDOW_NEIGHBOURS {
                if other != LINUX_EL1_KERNEL_BASE {
                    assert!(ranges_do_not_overlap(base, len, other, size));
                }
            }
        }
        // Check real stage-1 permissions at both ends of the enlarged image
        // and each relocated control/stack/metadata range.
        let tables = stage1_hvpatch_page_tables();
        for &(base, len) in &kernel_regions[..6] {
            // The stack arena starts with slot 0's unmapped guard (#369).
            let first = if base == carrick_el1_abi::EL1_STACKS_BASE {
                carrick_el1_abi::stack_slot_usable_base(0)
            } else {
                base
            };
            for va in [first, base + len - 1] {
                let descriptor = carrick_mmu_core::aarch64::terminal_descriptor(
                    carrick_mmu_core::aarch64::walk_descriptors(
                        &tables,
                        LINUX_PAGE_TABLES_BASE,
                        va,
                    ),
                );
                assert_ne!(descriptor & 1, 0);
                assert_eq!(descriptor & (3 << 6), 0, "kernel-only {va:#x}");
            }
        }
    }

    #[test]
    fn el1_maintenance_bytes_emit_tlbi_then_hvc1() {
        let bytes = el1_maintenance_bytes();
        assert_eq!(bytes.len() as u64, LINUX_EL1_MAINT_SIZE);
        let op = |i: usize| {
            let mut a = [0u8; 4];
            a.copy_from_slice(&bytes[i * 4..i * 4 + 4]);
            u32::from_le_bytes(a)
        };
        assert_eq!(op(0), AARCH64_DSB_SY_OPCODE);
        assert_eq!(op(1), AARCH64_TLBI_VMALLE1IS_OPCODE);
        assert_eq!(AARCH64_TLBI_VMALLE1IS_OPCODE, 0xd508_831f); // tlbi vmalle1is
        assert_eq!(op(2), AARCH64_DSB_SY_OPCODE);
        assert_eq!(op(3), AARCH64_ISB_OPCODE);
        assert_eq!(op(4), AARCH64_HVC1_OPCODE);
        assert_eq!(AARCH64_HVC1_OPCODE, 0xd400_0022); // hvc #1
        assert_eq!(op(5), AARCH64_HVC_SERVICE_OPCODE);
        assert_eq!(AARCH64_HVC_SERVICE_OPCODE, 0xd400_00e2); // hvc #7
        // Trampoline stays inside the kernel hole's first 2 MiB block.
        let end_off = (LINUX_EL1_MAINT_BASE - LINUX_KERNEL_REGION_BASE) + LINUX_EL1_MAINT_SIZE;
        assert!(end_off <= 0x200000);
        // ...and does not overlap the page-table region just below it.
        const { assert!(LINUX_EL1_MAINT_BASE >= LINUX_PAGE_TABLES_BASE + LINUX_PAGE_TABLES_SIZE) };
    }

    #[test]
    fn canonical_maintenance_image_contains_scoped_asid_routine() {
        let bytes = el1_maintenance_bytes();
        let opcode = |address: u64, index: usize| {
            let offset = usize::try_from(address - LINUX_EL1_MAINT_BASE).unwrap() + index * 4;
            u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
        };
        assert_eq!(opcode(LINUX_EL1_ASID_MAINT_BASE, 0), AARCH64_DSB_SY_OPCODE);
        assert_eq!(opcode(LINUX_EL1_ASID_MAINT_BASE, 1), 0xd508_8340);
        assert_eq!(opcode(LINUX_EL1_ASID_MAINT_BASE, 2), AARCH64_DSB_SY_OPCODE);
        assert_eq!(opcode(LINUX_EL1_ASID_MAINT_BASE, 3), AARCH64_ISB_OPCODE);
        assert_eq!(opcode(LINUX_EL1_ASID_MAINT_BASE, 4), AARCH64_HVC1_OPCODE);
    }

    #[test]
    fn carrier_maintenance_root_reaches_table_pool_without_el0_access() {
        let bytes = stage1_carrier_maintenance_page_tables();
        let base = carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_BASE;
        let size = carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_SIZE;
        for offset in (0..size).step_by(2 * 1024 * 1024) {
            let va = base + offset;
            let leaf = carrick_mmu_core::aarch64::terminal_descriptor(
                carrick_mmu_core::aarch64::walk_descriptors(
                    &bytes,
                    LINUX_CARRIER_MAINT_ROOT_BASE,
                    va,
                ),
            );
            assert_ne!(
                leaf & 3,
                0,
                "target table pool must be reachable at {va:#x}"
            );
            assert_eq!(leaf & (1 << 6), 0, "table pool must deny EL0 access");
            assert_eq!(leaf & (3 << 53), 3 << 53, "table pool is never executable");
            assert_ne!(leaf & (1 << 11), 0, "table pool must be non-global");
        }
        for va in [base - 4096, base + size] {
            let leaf = carrick_mmu_core::aarch64::terminal_descriptor(
                carrick_mmu_core::aarch64::walk_descriptors(
                    &bytes,
                    LINUX_CARRIER_MAINT_ROOT_BASE,
                    va,
                ),
            );
            assert_eq!(leaf & 3, 0, "mapping must stay inside the table pool");
        }
    }

    #[test]
    fn carrier_maintenance_root_maps_only_kernel_hole() {
        const NON_GLOBAL: u64 = 1 << 11;
        let bytes = stage1_carrier_maintenance_page_tables();
        assert_eq!(bytes.len() as u64, LINUX_CARRIER_MAINT_ROOT_SIZE);

        for (name, va) in [
            ("EL1 maintenance", LINUX_EL1_MAINT_BASE),
            ("EL1 ASID maintenance", LINUX_EL1_ASID_MAINT_BASE),
            ("EL1 vectors", LINUX_EL1_VECTORS_BASE),
            ("fixed boot primary", LINUX_PAGE_TABLES_BASE),
            ("EL0 trampoline", LINUX_EL0_TRAMPOLINE_BASE),
            ("syscall mailbox", LINUX_SYSCALL_MAILBOX_BASE),
            ("fd ceiling control", LINUX_FD_CEILING_CONTROL_BASE),
        ] {
            let leaf = carrick_mmu_core::aarch64::terminal_descriptor(
                carrick_mmu_core::aarch64::walk_descriptors(
                    &bytes,
                    LINUX_CARRIER_MAINT_ROOT_BASE,
                    va,
                ),
            );
            assert_ne!(
                leaf & 0b11,
                0,
                "{name} leaf at {va:#x} must be mapped in carrier root"
            );
            assert_ne!(leaf & NON_GLOBAL, 0, "{name} leaf must be non-global");
        }

        for (name, va) in [
            ("user text", 0x0040_0000),
            ("heap", LINUX_HEAP_BASE),
            ("mmap", LINUX_MMAP_BASE),
            ("shared aperture", LINUX_SHARED_FILE_BASE),
            ("stack", LINUX_STACK_TOP - 0x4000),
            ("Rosetta alias", LINUX_ROSETTA_VA_BASE),
        ] {
            let leaf = carrick_mmu_core::aarch64::terminal_descriptor(
                carrick_mmu_core::aarch64::walk_descriptors(
                    &bytes,
                    LINUX_CARRIER_MAINT_ROOT_BASE,
                    va,
                ),
            );
            assert_eq!(
                leaf & 0b11,
                0,
                "{name} leaf at {va:#x} must NOT be mapped in carrier root"
            );
        }
    }

    #[test]
    fn fd_ceiling_control_builder_installs_disabled_kernel_control_page() {
        let image = AddressSpace::from_segments(
            0x1000,
            [(
                0x1000,
                SegmentPerms {
                    read: true,
                    write: false,
                    execute: true,
                },
                vec![0; 4],
                4,
            )],
        )
        .expect("minimal image")
        .with_fd_ceiling_control()
        .expect("fd ceiling control");
        let region = image
            .regions()
            .iter()
            .find(|region| region.start == LINUX_FD_CEILING_CONTROL_BASE)
            .expect("fd ceiling control region");
        assert_eq!(region.len(), LINUX_FD_CEILING_CONTROL_SIZE);
        // EL1 raises the ceiling word for ring-owned tables (#1398).
        assert!(region.perms.read && region.perms.write && !region.perms.execute);
        assert!(!region.shared);
        assert_eq!(
            &region.bytes()
                [LINUX_FD_CEILING_OFF_CEILING as usize..LINUX_FD_CEILING_OFF_CEILING as usize + 4],
            &2_u32.to_le_bytes()
        );
        assert_eq!(
            &region.bytes()
                [LINUX_FD_CEILING_OFF_GATE as usize..LINUX_FD_CEILING_OFF_GATE as usize + 4],
            &0_u32.to_le_bytes(),
            "the guest fast path must start disabled"
        );
    }

    /// #369: every EL1 stack guard is unmapped in each stage-1 root the
    /// ring can run on, while every usable stack page keeps its kernel-only
    /// identity translation: the identity and HVPatch MM images and the
    /// carrier maintenance root, whose stack tables live in the EL1 region.
    #[test]
    fn el1_stack_guards_are_unmapped_in_every_stage1_root() {
        use carrick_mmu_core::aarch64::PageTableManager;
        let stack_pages = |manager: &PageTableManager| {
            assert!(manager.guard_pages_are_unmapped(carrick_el1_abi::el1_stack_guards()));
            for slot in 0..carrick_el1_abi::EL1_STACK_SLOTS as usize {
                let guard = carrick_el1_abi::stack_slot_guard_base(slot);
                let base = carrick_el1_abi::stack_slot_usable_base(slot);
                let top = carrick_el1_abi::stack_slot_top(slot);
                for va in (guard..base).step_by(0x1000) {
                    assert_eq!(manager.translate(va), None, "slot {slot}: guard {va:#x}");
                }
                for va in (base..top).step_by(0x1000) {
                    assert_eq!(
                        manager.translate(va),
                        Some(va),
                        "slot {slot}: stack {va:#x}"
                    );
                    let leaf = manager.debug_walk(va)[3];
                    assert_eq!(ap(leaf), 0b00, "EL0 must never reach an EL1 stack");
                    assert_eq!(uxn(leaf), 1);
                }
            }
            // The neighbours of the arena, including the rest of the first
            // and last split blocks, are untouched.
            let first =
                carrick_el1_abi::EL1_REGION_BASE + carrick_el1_abi::EL1_STACK_TABLES_FIRST_OFFSET;
            let end = first
                + carrick_el1_abi::EL1_STACK_TABLE_PAGES as u64
                    * carrick_el1_abi::EL1_STACK_TABLE_SPAN;
            for va in [
                first,
                carrick_el1_abi::EL1_STACKS_BASE - 0x1000,
                carrick_el1_abi::EL1_STACKS_BASE + carrick_el1_abi::EL1_STACKS_SIZE,
                end - 0x1000,
                end,
            ] {
                assert_eq!(manager.translate(va), Some(va), "{va:#x}");
            }
        };
        for bytes in [stage1_identity_page_tables(), stage1_hvpatch_page_tables()] {
            stack_pages(&PageTableManager::new(
                bytes,
                LINUX_PAGE_TABLES_BASE,
                AARCH64_LINUX_PAGE_TABLE_LAYOUT,
            ));
        }

        // Maintenance root: the blocks the arena touches name the shared
        // tables, and the tables apply the same leaf rule.
        let root = stage1_carrier_maintenance_page_tables();
        let tables = el1_stack_guard_tables();
        let first =
            carrick_el1_abi::EL1_REGION_BASE + carrick_el1_abi::EL1_STACK_TABLES_FIRST_OFFSET;
        for table in 0..carrick_el1_abi::EL1_STACK_TABLE_PAGES {
            let va = first + table as u64 * carrick_el1_abi::EL1_STACK_TABLE_SPAN;
            let l2 = read_u64_le(&root, 0x2000 + ((va >> 21) & 511) as usize * 8);
            assert!(valid_table(l2));
            assert_eq!(
                l2 & 0x0000_FFFF_FFFF_F000,
                carrick_el1_abi::EL1_STACK_GUARD_TABLES_BASE + table as u64 * 0x1000
            );
        }
        let mut guards = 0;
        for (index, word) in tables.chunks_exact(8).enumerate() {
            let va = first + ((index as u64) << 12);
            let leaf = u64::from_le_bytes(word.try_into().unwrap());
            if carrick_el1_abi::is_el1_stack_guard(va) {
                assert_eq!(leaf, 0, "maintenance root maps guard {va:#x}");
                guards += 1;
            } else {
                assert_eq!(leaf & 0b11, 0b11, "maintenance root lost {va:#x}");
                assert_eq!(leaf & 0x0000_FFFF_FFFF_F000, va);
                assert_eq!(ap(leaf), 0b00);
                assert_eq!(uxn(leaf), 1);
            }
        }
        assert_eq!(
            guards * 0x1000,
            carrick_el1_abi::EL1_STACK_SLOTS * carrick_el1_abi::EL1_STACK_GUARD_SIZE
        );
        // The EL1 region installs those tables where the root points.
        let image = AddressSpace::from_segments(
            0x1000,
            [(
                0x1000,
                SegmentPerms {
                    read: true,
                    write: false,
                    execute: true,
                },
                vec![0xd4, 0x20, 0x00, 0x00],
                4,
            )],
        )
        .expect("minimal image")
        .with_el1_region()
        .expect("EL1 region");
        let region = image
            .regions()
            .iter()
            .find(|region| region.start == LINUX_EL1_KERNEL_BASE)
            .expect("EL1 region present");
        let offset = carrick_el1_abi::EL1_STACK_GUARD_TABLES_OFFSET as usize;
        assert_eq!(
            &region.bytes()[offset..offset + tables.len()],
            tables.as_slice()
        );
    }

    #[test]
    fn page_tables_reserve_spare_pool_within_kernel_block() {
        let bytes = stage1_identity_page_tables();
        assert_eq!(bytes.len() as u64, LINUX_PAGE_TABLES_SIZE);
        // Ten boot tables (0..0xA000: six identity + two Rosetta alias + the heap
        // L2 + the Rosetta IPA window L2), then the EL1 stack arena's level-3
        // tables (#369); the rest is a spare pool of >=7 pages.
        let stack_tables = carrick_el1_abi::EL1_STACK_TABLE_PAGES;
        let spare_pages = (LINUX_PAGE_TABLES_SIZE - 0xA000) / 0x1000 - stack_tables as u64;
        assert!(
            spare_pages >= 7,
            "need a spare-table pool, got {spare_pages}"
        );
        // Spare tail past the stack tables is zero-filled (invalid descriptors).
        let used = 0xA000 + stack_tables * 0x1000;
        assert!(
            bytes[0xA000..used]
                .chunks_exact(0x1000)
                .all(|page| page.iter().any(|&b| b != 0))
        );
        assert!(bytes[used..].iter().all(|&b| b == 0));
        // Whole table region stays inside the kernel hole's first 2 MiB block,
        // so it remains kernel-only (EL1) after the size bump.
        let region_end_off =
            (LINUX_PAGE_TABLES_BASE - LINUX_KERNEL_REGION_BASE) + LINUX_PAGE_TABLES_SIZE;
        assert!(
            region_end_off <= 0x200000,
            "page tables overflow kernel block"
        );
    }

    #[test]
    fn runtime_regions_include_shared_aperture() {
        let regions = linux_runtime_regions().expect("runtime regions");
        let shared = regions
            .iter()
            .find(|r| r.start == LINUX_SHARED_FILE_BASE)
            .expect("shared aperture region present");
        assert_eq!(shared.end, LINUX_SHARED_FILE_BASE + LINUX_SHARED_FILE_SIZE);
        assert!(shared.shared, "shared aperture must be flagged shared");
        assert!(shared.perms.read && shared.perms.write);
    }

    #[test]
    fn needs_stage1_translation_only_for_shared_aperture() {
        // The common syscall buffer (heap/stack/private mmap) is identity:
        // no walk — the fast path stays.
        assert!(!needs_stage1_translation(0x4000, 16));
        assert!(!needs_stage1_translation(0x40_0000_0000, 0x1000)); // 256 GiB private arena
        assert!(!needs_stage1_translation(LINUX_STACK_TOP - 0x1000, 0x100));
        // The shared aperture (576 GiB) IS translated — its repoint_private
        // overlay backing is keyed at the overlay IPA, not the VA.
        assert!(!is_high_va(LINUX_SHARED_FILE_BASE));
        assert!(needs_stage1_translation(LINUX_SHARED_FILE_BASE, 16));
        assert!(needs_stage1_translation(
            LINUX_SHARED_FILE_BASE + LINUX_SHARED_FILE_SIZE - 0x1000,
            0x1000
        ));
        // A span straddling the shared-aperture top edge is NOT wholly inside it,
        // so the predicate is false (identity, same as today).
        assert!(!needs_stage1_translation(
            LINUX_SHARED_FILE_BASE + LINUX_SHARED_FILE_SIZE - 8,
            16
        ));
        // High VAs (Rosetta / alias arena) are DELIBERATELY excluded: their
        // syscall-path window/region is keyed at the VA (VA-relative offset), so
        // they resolve by identity and must NOT be re-based on their IPA.
        assert!(is_high_va(LINUX_HIGH_VA_THRESHOLD));
        assert!(!needs_stage1_translation(LINUX_HIGH_VA_THRESHOLD, 16));
    }
}

#[cfg(test)]
mod syscall_mailbox_tests {
    use super::*;

    #[test]
    fn mailbox_clock_layout_matches_every_emitted_variant() {
        // Kick normalization queries phases before deciding whether this PC
        // belongs to a clock transaction, including on ordinary syscalls.
        let phases = clock_handler_layout();
        for fd_ceiling in [false, true] {
            for el1 in [false, true] {
                for irq in [El1IrqMode::Masked, El1IrqMode::Gic] {
                    let mut bytes = el1_vectors_bytes_mailbox_irq(true, fd_ceiling, el1, irq);
                    let dispatch = AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET
                        + 6 * 4
                        + (IDENTITY_SYSCALLS.len() + if fd_ceiling { 2 } else { 0 }) * 8;
                    let installed = el1_clock::install(&mut bytes, dispatch);
                    assert_eq!(installed.start, phases.start);
                    assert_eq!(installed.completion, phases.completion);
                    assert_eq!(installed.end, phases.end);
                    assert!(is_carrick_el1_clock_handler_va(installed.start));
                    assert!(is_carrick_el1_clock_handler_va(installed.end - 4));
                    assert!(!is_carrick_el1_clock_handler_va(installed.end));
                }
            }
        }
    }

    fn rd_u32(bytes: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(
            bytes[offset..offset + 4]
                .try_into()
                .expect("instruction word"),
        )
    }

    fn decode_b(op: u32, pc: usize) -> Option<usize> {
        if op & 0xFC00_0000 != 0x1400_0000 {
            return None;
        }
        let imm26 = (op & 0x03FF_FFFF) as i64;
        let signed = (imm26 << 38) >> 38;
        Some((pc as i64 + (signed << 2)) as usize)
    }
    fn decode_str_x_sp(op: u32) -> Option<(u32, usize)> {
        if op & 0xFFC0_03E0 != 0xF900_03E0 {
            return None;
        }
        Some((op & 0x1F, (((op >> 10) & 0xFFF) * 8) as usize))
    }

    fn decode_ldr_x_sp(op: u32) -> Option<(u32, usize)> {
        if op & 0xFFC0_03E0 != 0xF940_03E0 {
            return None;
        }
        Some((op & 0x1F, (((op >> 10) & 0xFFF) * 8) as usize))
    }

    fn decode_cmp_x8_for_test(op: u32) -> Option<u16> {
        if op & !(0xFFF << 10) == 0xF100_011F {
            Some(((op >> 10) & 0xFFF) as u16)
        } else {
            None
        }
    }

    #[test]
    fn mailbox_arena_tiles_the_remaining_kernel_hole() {
        assert!(LINUX_SYSCALL_MAILBOX_BASE.is_multiple_of(0x4000));
        assert_eq!(LINUX_SYSCALL_MAILBOX_ARENA_SIZE, 0x1_0000);
        assert_eq!(
            LINUX_SYSCALL_MAILBOX_ARENA_SIZE,
            LINUX_SYSCALL_MAILBOX_SLOT_SIZE * LINUX_SYSCALL_MAILBOX_SLOTS as u64
        );
        assert_eq!(
            LINUX_SYSCALL_MAILBOX_BASE + LINUX_SYSCALL_MAILBOX_ARENA_SIZE,
            LINUX_KERNEL_REGION_BASE + 0x1F_8000
        );
    }

    #[test]
    fn mailbox_arena_builder_installs_private_zeroed_rw_nx_region() {
        let image = AddressSpace::from_segments(
            0x1000,
            [(
                0x1000,
                SegmentPerms {
                    read: true,
                    write: false,
                    execute: true,
                },
                vec![0; 4],
                4,
            )],
        )
        .expect("minimal image")
        .with_syscall_mailbox_arena()
        .expect("mailbox arena");
        let region = image
            .regions()
            .iter()
            .find(|region| region.start == LINUX_SYSCALL_MAILBOX_BASE)
            .expect("mailbox region");
        assert_eq!(region.len(), LINUX_SYSCALL_MAILBOX_ARENA_SIZE);
        assert!(region.perms.read && region.perms.write && !region.perms.execute);
        assert!(!region.shared);
        assert_eq!(
            region.bytes(),
            vec![0_u8; LINUX_SYSCALL_MAILBOX_ARENA_SIZE as usize]
        );

        let rebuilt = image.with_identity_page().expect("later builder");
        assert!(
            rebuilt
                .regions()
                .iter()
                .any(|region| region.start == LINUX_SYSCALL_MAILBOX_BASE)
        );
    }

    #[test]
    fn mailbox_vector_publishes_complete_syscall_frame_before_hvc2() {
        let bytes = el1_vectors_bytes_mailbox(false);
        let handler = decode_b(
            rd_u32(&bytes, AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET),
            AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET,
        )
        .expect("sync slot must branch to mailbox handler");
        assert_eq!(handler, MAILBOX_HANDLER_OFFSET);
        assert_eq!(rd_u32(&bytes, handler), AARCH64_MSR_TPIDR_EL1_X16_OPCODE);
        assert_eq!(rd_u32(&bytes, handler + 4), AARCH64_MRS_ESR_EL1_X16_OPCODE);
        assert_eq!(
            rd_u32(&bytes, handler + 8),
            AARCH64_UBFX_X16_X16_26_6_OPCODE
        );
        assert_eq!(rd_u32(&bytes, handler + 12), AARCH64_CMP_X16_SVC64_OPCODE);
        assert_eq!(
            rd_u32(&bytes, handler + 16),
            AARCH64_MRS_TPIDR_EL1_X16_OPCODE
        );

        let words: Vec<u32> = bytes[handler..handler + MAILBOX_HANDLER_SIZE]
            .chunks_exact(4)
            .map(|word| u32::from_le_bytes(word.try_into().expect("word")))
            .collect();
        for (register, offset) in [
            (0, AARCH64_SYSCALL_MAILBOX_OFF_ARGS),
            (1, AARCH64_SYSCALL_MAILBOX_OFF_ARGS + 8),
            (2, AARCH64_SYSCALL_MAILBOX_OFF_ARGS + 16),
            (3, AARCH64_SYSCALL_MAILBOX_OFF_ARGS + 24),
            (4, AARCH64_SYSCALL_MAILBOX_OFF_ARGS + 32),
            (5, AARCH64_SYSCALL_MAILBOX_OFF_ARGS + 40),
            (8, AARCH64_SYSCALL_MAILBOX_OFF_NATIVE_NR),
            (29, AARCH64_SYSCALL_MAILBOX_OFF_FP),
            (30, AARCH64_SYSCALL_MAILBOX_OFF_LR),
        ] {
            assert!(
                words
                    .iter()
                    .copied()
                    .any(|word| decode_str_x_sp(word) == Some((register, offset as usize))),
                "missing store x{register} -> mailbox+{offset}"
            );
        }
        for opcode in [
            AARCH64_MRS_ELR_EL1_X16_OPCODE,
            AARCH64_MRS_SPSR_EL1_X16_OPCODE,
            AARCH64_MRS_SP_EL0_X16_OPCODE,
            AARCH64_MRS_ESR_EL1_X16_OPCODE,
        ] {
            assert!(
                words.contains(&opcode),
                "missing sysreg capture {opcode:#x}"
            );
        }

        let sequence_increment = words
            .iter()
            .position(|word| *word == AARCH64_ADD_X16_X16_ONE_OPCODE)
            .expect("sequence increment");
        let request_publication = words
            .iter()
            .position(|word| *word == AARCH64_STLR_W16_X17_OPCODE)
            .expect("request release publication");
        let hvc = words
            .iter()
            .position(|word| *word == AARCH64_HVC_SYSCALL_OPCODE)
            .expect("hvc #2 exit");
        assert!(sequence_increment < request_publication && request_publication < hvc);
    }

    #[test]
    fn mailbox_continuation_preserves_scratch_and_validates_response() {
        let bytes = el1_vectors_bytes_mailbox(false);
        let words: Vec<u32> = bytes
            [MAILBOX_HANDLER_OFFSET..MAILBOX_HANDLER_OFFSET + MAILBOX_HANDLER_SIZE]
            .chunks_exact(4)
            .map(|word| u32::from_le_bytes(word.try_into().expect("word")))
            .collect();
        let hvc = words
            .iter()
            .position(|word| *word == AARCH64_HVC_SYSCALL_OPCODE)
            .expect("request hvc");
        assert_eq!(decode_ldr_x_sp(words[hvc - 2]), Some((16, 168)));
        assert_eq!(decode_ldr_x_sp(words[hvc - 1]), Some((17, 176)));
        assert_eq!(decode_str_x_sp(words[hvc + 1]), Some((16, 168)));
        assert_eq!(decode_str_x_sp(words[hvc + 2]), Some((17, 176)));
        assert!(words[hvc + 3..].contains(&AARCH64_LDAR_W16_X17_OPCODE));
        assert!(
            words[hvc + 3..]
                .iter()
                .copied()
                .any(|word| decode_ldr_x_sp(word) == Some((0, 160)))
        );
        assert!(
            words[hvc + 3..]
                .iter()
                .copied()
                .any(|word| decode_ldr_x_sp(word) == Some((16, 168)))
        );
        assert!(
            words[hvc + 3..]
                .iter()
                .copied()
                .any(|word| decode_ldr_x_sp(word) == Some((17, 176)))
        );
        assert!(
            words[hvc + 3..]
                .iter()
                .filter(|word| **word == AARCH64_HVC_FAULT_OPCODE)
                .count()
                >= 2,
            "invalid state and response action must each fail loud"
        );
    }

    #[test]
    fn forwarded_native_return_enters_el1_signal_checkpoint_before_eret() {
        let bytes = el1_vectors_bytes_mailbox_configured(false, false, true);
        let words: Vec<u32> = bytes
            .chunks_exact(4)
            .map(|word| u32::from_le_bytes(word.try_into().expect("word")))
            .collect();
        let hvc = words
            [MAILBOX_HANDLER_OFFSET / 4..(MAILBOX_HANDLER_OFFSET + MAILBOX_HANDLER_SIZE) / 4]
            .iter()
            .position(|word| *word == AARCH64_HVC_SYSCALL_OPCODE)
            .map(|index| index + MAILBOX_HANDLER_OFFSET / 4)
            .expect("forwarded syscall HVC");
        let compare = words[hvc..(MAILBOX_HANDLER_OFFSET + MAILBOX_HANDLER_SIZE) / 4]
            .iter()
            .position(|word| *word == enc_cmp_w16_imm(4))
            .map(|index| index + hvc)
            .expect("native checkpoint response action");
        let branch = words[compare + 1];
        assert_eq!(branch & 0xff00_001f, 0x5400_0000, "expected b.eq");
        let offset = (((branch >> 5) & 0x7ffff) as i32) << 13 >> 13;
        let target = (compare + 1) as i32 + offset;
        assert_eq!(
            words[target as usize],
            enc_ldr_xt_sp(0, AARCH64_SYSCALL_MAILBOX_OFF_RETURN_VALUE)
        );
        assert_eq!(words[target as usize + 2], AARCH64_STLR_W16_X17_OPCODE);
        let hook_branch = words[target as usize + 5];
        assert_eq!(hook_branch & 0xfc00_0000, 0x1400_0000);
        let displacement = ((hook_branch & 0x03ff_ffff) as i32) << 6 >> 6;
        assert_eq!(
            target + 5 + displacement,
            (EL0_SIGNAL_HOOK_OFFSET / 4) as i32,
            "the native response must enter EL1 before any ERET"
        );
        assert_eq!(words[compare + 2], enc_cmp_w16_imm(5));
        let no_restart_branch = words[compare + 3];
        assert_eq!(no_restart_branch & 0xff00_001f, 0x5400_0000);
        let no_restart_offset = (((no_restart_branch >> 5) & 0x7ffff) as i32) << 13 >> 13;
        assert_eq!((compare + 3) as i32 + no_restart_offset, target);
        assert!(
            words[EL0_SIGNAL_HOOK_OFFSET / 4..EL0_FAULT_HOOK_OFFSET / 4]
                .contains(&(enc_movz_w16(0xfffe) | 1))
        );
        assert!(
            words[EL0_SIGNAL_HOOK_OFFSET / 4..EL0_FAULT_HOOK_OFFSET / 4]
                .contains(&(enc_movz_w16(0xfffd) | 1))
        );
        assert!(
            words[EL0_SIGNAL_HOOK_OFFSET / 4..EL0_FAULT_HOOK_OFFSET / 4]
                .contains(&enc_ldr_xt_sp(17, AARCH64_SYSCALL_MAILBOX_OFF_ARGS))
        );
    }

    #[test]
    fn pending_host_work_in_native_signal_hook_exits_as_kick() {
        let bytes = el1_vectors_bytes_mailbox_configured(false, false, true);
        let hook: Vec<u32> = bytes[EL0_SIGNAL_HOOK_OFFSET..EL0_FAULT_HOOK_OFFSET]
            .chunks_exact(4)
            .map(|word| u32::from_le_bytes(word.try_into().expect("word")))
            .collect();
        assert!(hook.contains(&AARCH64_HVC_KICK_OPCODE));
        assert_eq!(
            hook.iter()
                .filter(|opcode| **opcode == AARCH64_HVC_FAULT_OPCODE)
                .count(),
            1,
            "only the unreachable idle-exit sentinel may fail as a fault"
        );
    }

    /// A host request can arrive after the EL1 syscall handler returned
    /// `Served`, while a native-owned switched record still owns the frame.
    /// Re-enter the existing IRQ scheduler boundary so that owner can park
    /// and publish its handoff before any host exit.
    #[test]
    fn served_native_frame_with_late_host_work_reenters_irq_boundary() {
        let words = vector_words(El1IrqMode::Gic);
        let pending_load = syscall_pending_load(&words);
        let mut scratch = vec![0u8; LINUX_EL1_VECTORS_SIZE as usize];
        let irq_frame_entry =
            write_scheduler_irq_hook(&mut scratch, EL0_IRQ_HOOK_OFFSET, El1IrqMode::Gic) / 4;

        assert_eq!(
            words[pending_load + 5],
            enc_str_xt_xn(31, 16, 264),
            "late work must become an IRQ frame before scheduler re-entry"
        );
        assert_eq!(
            words[pending_load + 6..pending_load + 8],
            [
                enc_movz_xn(2, FRAME_POSITION_AT_SYSCALL, 0),
                enc_str_xt_xn(2, 16, FRAME_POSITION_OFFSET),
            ],
            "the recast frame's ELR is a resume point, never after an SVC (#2900)"
        );
        assert_eq!(
            branch_target(&words, pending_load + 8),
            irq_frame_entry,
            "late work bypassed the scheduler IRQ ownership boundary"
        );
    }

    /// Each EL1 hook stores its entry's syscall position in the frame
    /// (#2900): after the `SVC` for a syscall and a host signal checkpoint,
    /// a resume point for an interrupt and a fault.
    #[test]
    fn every_el1_hook_stores_its_entry_syscall_position() {
        let bytes = el1_vectors_bytes_mailbox_irq(false, false, true, El1IrqMode::Gic);
        let words = |range: core::ops::Range<usize>| -> Vec<u32> {
            bytes[range]
                .chunks_exact(4)
                .map(|word| u32::from_le_bytes(word.try_into().expect("word")))
                .collect()
        };
        let after = enc_str_xt_xn(31, 16, FRAME_POSITION_OFFSET);
        let at = [
            enc_movz_xn(17, FRAME_POSITION_AT_SYSCALL, 0),
            enc_str_xt_xn(17, 16, FRAME_POSITION_OFFSET),
        ];
        let stores_at = |hook: &[u32]| hook.windows(2).any(|pair| pair == at);
        let syscall = words(EL1_VECTOR_HOOK_OFFSET..EL0_IRQ_HOOK_OFFSET);
        let irq = words(EL0_IRQ_HOOK_OFFSET..EL0_SIGNAL_HOOK_OFFSET);
        let signal = words(EL0_SIGNAL_HOOK_OFFSET..EL0_FAULT_HOOK_OFFSET);
        let fault = words(EL0_FAULT_HOOK_OFFSET..EL0_FAULT_HOOK_OFFSET + 0x800);
        assert!(syscall.contains(&after) && !stores_at(&syscall));
        // A host signal checkpoint follows a forwarded SVC; a
        // NativeOwnerCancel (syndrome 0xfffc) enters at a stopped EL0 PC or
        // a fault's, its resume point.
        assert!(signal.contains(&after));
        let fatal_syndrome = enc_movz_w16(0xfffc) | 1;
        assert!(
            signal
                .windows(3)
                .any(|run| run[..2] == at && run[2] == fatal_syndrome),
            "NativeOwnerCancel stores a resume point with its syndrome"
        );
        assert!(stores_at(&irq) && !irq.contains(&after));
        assert!(stores_at(&fault) && !fault.contains(&after));
        assert_eq!(
            FRAME_POSITION_OFFSET,
            core::mem::offset_of!(carrick_el1_abi::TrapFrame, syscall_position) as u64
        );
    }

    /// The `CARRICK_HVF_GIC=0` hatch has no interrupt controller: its
    /// scheduler IRQ entry would acknowledge `ICC_IAR1_EL1` on a VM with no
    /// GIC. Late work after a served syscall keeps the forward route, with
    /// the syscall syndrome intact.
    #[test]
    fn masked_late_host_work_forwards_without_a_scheduler_irq_entry() {
        let words = vector_words(El1IrqMode::Masked);
        let pending_load = syscall_pending_load(&words);
        let target = branch_target(&words, pending_load + 5);

        assert_eq!(
            words[target], 0x9100_03F0,
            "masked late work must branch to the forward path (`mov x16, sp`)"
        );
        assert!(
            !words[pending_load..pending_load + 5].contains(&enc_str_xt_xn(31, 16, 264)),
            "masked late work must keep the syscall syndrome"
        );
    }

    fn vector_words(irq: El1IrqMode) -> Vec<u32> {
        el1_vectors_bytes_mailbox_irq(false, false, true, irq)
            .chunks_exact(4)
            .map(|word| u32::from_le_bytes(word.try_into().expect("word")))
            .collect()
    }

    fn syscall_pending_load(words: &[u32]) -> usize {
        words[EL1_VECTOR_HOOK_OFFSET / 4..(EL1_VECTOR_HOOK_OFFSET + 0x1000) / 4]
            .iter()
            .position(|word| *word == enc_ldar_wt_xn(2, 1))
            .map(|index| index + EL1_VECTOR_HOOK_OFFSET / 4)
            .expect("syscall return pending-host-work load")
    }

    fn branch_target(words: &[u32], at: usize) -> usize {
        let branch = words[at];
        assert_eq!(branch & 0xfc00_0000, 0x1400_0000, "expected branch");
        let displacement = ((branch & 0x03ff_ffff) as i32) << 6 >> 6;
        usize::try_from(at as i32 + displacement).expect("branch target in image")
    }

    #[test]
    fn disabled_portal_routes_eligible_syscall_to_existing_hvc() {
        let bytes = el1_vectors_bytes_mailbox(false);
        let words: Vec<u32> = bytes
            .chunks_exact(4)
            .map(|word| u32::from_le_bytes(word.try_into().expect("word")))
            .collect();
        let compare = words
            .iter()
            .position(|word| *word == enc_cmp_x8_imm(62))
            .expect("lseek portal eligibility compare");
        assert_eq!(words[compare + 2], enc_cmp_x8_imm(28));
        assert_eq!(
            words[compare + 9],
            enc_cmp_w16_imm(AARCH64_SYSCALL_MAILBOX_PORTAL_ARMED as u16)
        );

        let branch_index = compare + 10;
        let instruction = words[branch_index];
        assert_eq!(instruction & 0xff00_001f, 0x5400_0001, "expected b.ne");
        let imm19 = ((instruction >> 5) & 0x7ffff) as i32;
        let signed = (imm19 << 13) >> 13;
        let target = usize::try_from(branch_index as i64 + i64::from(signed))
            .expect("forward ordinary-HVC target");
        assert_eq!(
            words[target],
            enc_add_xd_sp(17, AARCH64_SYSCALL_MAILBOX_OFF_STATE as u16)
        );
        assert_eq!(words[target + 1], enc_movz_w16(1));
        assert_eq!(words[target + 2], AARCH64_STLR_W16_X17_OPCODE);
        assert_eq!(words[target + 5], AARCH64_HVC_SYSCALL_OPCODE);
    }

    #[test]
    fn mailbox_vector_retains_identity_fast_paths_when_enabled() {
        let bytes = el1_vectors_bytes_mailbox(true);
        let dispatch = AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET;
        assert_eq!(rd_u32(&bytes, dispatch), AARCH64_MSR_TPIDR_EL1_X16_OPCODE);
        assert!(
            bytes[dispatch..dispatch + AARCH64_VECTOR_SLOT_SIZE]
                .chunks_exact(4)
                .map(|word| u32::from_le_bytes(word.try_into().expect("word")))
                .any(|word| decode_cmp_x8_for_test(word) == Some(172))
        );
    }
}

#[cfg(test)]
mod el1_shim_tests {
    use super::*;

    fn rd_u32(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
    }
    /// `cmp x8, #imm` (== `subs xzr, x8, #imm`, no shift) → Some(imm).
    fn decode_cmp_x8(op: u32) -> Option<u16> {
        if op & !(0xFFF << 10) == 0xF100_011F {
            Some(((op >> 10) & 0xFFF) as u16)
        } else {
            None
        }
    }
    /// `b.eq <target>` at byte offset `pc` → Some(absolute target byte offset).
    fn decode_beq(op: u32, pc: usize) -> Option<usize> {
        if op & 0xFF00_001F != 0x5400_0000 {
            return None;
        }
        let imm19 = ((op >> 5) & 0x7FFFF) as i64;
        let signed = (imm19 << 45) >> 45; // sign-extend 19 bits
        Some((pc as i64 + (signed << 2)) as usize)
    }
    /// `b.ne <target>` at byte offset `pc` → Some(absolute target byte offset).
    fn decode_bne(op: u32, pc: usize) -> Option<usize> {
        if op & 0xFF00_001F != 0x5400_0001 {
            return None;
        }
        let imm19 = ((op >> 5) & 0x7FFFF) as i64;
        let signed = (imm19 << 45) >> 45;
        Some((pc as i64 + (signed << 2)) as usize)
    }
    /// `ldr w0, [x0, #off]` → Some(off).
    fn decode_ldr_w0_x0(op: u32) -> Option<u64> {
        if op & !(0xFFF << 10) == 0xB940_0000 {
            Some((((op >> 10) & 0xFFF) as u64) * 4)
        } else {
            None
        }
    }
    /// `movz x0, #imm16, lsl #(hw*16)` → Some((imm16, hw)).
    fn decode_movz_x0(op: u32) -> Option<(u64, u32)> {
        if op & 0xFF80_001F == 0xD280_0000 {
            Some((((op >> 5) & 0xFFFF) as u64, (op >> 21) & 0x3))
        } else {
            None
        }
    }
    /// `movk x0, #imm16, lsl #(hw*16)` → Some((imm16, hw)).
    fn decode_movk_x0(op: u32) -> Option<(u64, u32)> {
        if op & 0xFF80_001F == 0xF280_0000 {
            Some((((op >> 5) & 0xFFFF) as u64, (op >> 21) & 0x3))
        } else {
            None
        }
    }
    /// `cbz x0, <target>` at byte offset `pc` → Some(absolute target offset).
    fn decode_cbz_x0(op: u32, pc: usize) -> Option<usize> {
        if op & 0xFF00_001F != 0xB400_0000 {
            return None;
        }
        let imm19 = ((op >> 5) & 0x7FFFF) as i64;
        let signed = (imm19 << 45) >> 45;
        Some((pc as i64 + (signed << 2)) as usize)
    }
    fn decode_bcond(op: u32, pc: usize) -> Option<(u8, usize)> {
        if op & 0xFF00_0010 != 0x5400_0000 {
            return None;
        }
        let imm19 = ((op >> 5) & 0x7FFFF) as i64;
        let signed = (imm19 << 45) >> 45;
        Some(((op & 0xF) as u8, (pc as i64 + (signed << 2)) as usize))
    }
    fn decode_b(op: u32, pc: usize) -> Option<usize> {
        if op & 0xFC00_0000 != 0x1400_0000 {
            return None;
        }
        let imm26 = ((op & 0x03FF_FFFF) as i64) << 38 >> 38;
        Some((pc as i64 + (imm26 << 2)) as usize)
    }
    fn decode_fstat_x16_address(bytes: &[u8], at: usize) -> Option<u64> {
        let mut value = 0_u64;
        for index in 0..3 {
            let op = rd_u32(bytes, at + index * 4);
            let expected = if index == 0 { 0xD280_0010 } else { 0xF280_0010 };
            if op & 0xFF80_001F != expected || ((op >> 21) & 0x3) != index as u32 {
                return None;
            }
            value |= u64::from((op >> 5) & 0xFFFF) << (index * 16);
        }
        Some(value)
    }
    fn fstat_handler(bytes: &[u8], start: usize) -> usize {
        let mut pc = start;
        while pc + 8 <= bytes.len() {
            if decode_cmp_x8(rd_u32(bytes, pc)) == Some(80) {
                return decode_beq(rd_u32(bytes, pc + 4), pc + 4)
                    .expect("fstat comparison must branch to its handler");
            }
            pc += 4;
        }
        panic!("fstat comparison missing")
    }
    fn assert_fstat_ceiling_handler(
        bytes: &[u8],
        start: usize,
        counts: bool,
        fallback_is_hvc: bool,
    ) {
        let handler = fstat_handler(bytes, start);
        assert_eq!(rd_u32(bytes, handler), AARCH64_MSR_TPIDR_EL1_X16_OPCODE);
        // The only early writes are x16 scratch saves/loads.  x0 remains the
        // original fstat fd through both fallback comparisons, and x1..x5 do
        // not occur in this handler at all.
        assert_eq!(
            decode_fstat_x16_address(bytes, handler + 4),
            Some(LINUX_FD_CEILING_CONTROL_BASE + LINUX_FD_CEILING_OFF_GATE),
            "the acquire gate load must address the gate word, not the ceiling"
        );
        assert_eq!(
            decode_fstat_x16_address(bytes, handler + 28),
            Some(LINUX_FD_CEILING_CONTROL_BASE + LINUX_FD_CEILING_OFF_CEILING),
            "the subsequent acquire load must address the ceiling word"
        );
        assert_eq!(rd_u32(bytes, handler + 16), 0x88DF_FE10); // ldar w16,[x16]
        assert_eq!(rd_u32(bytes, handler + 20), 0x7100_061F); // cmp w16,#1
        assert_eq!(rd_u32(bytes, handler + 40), 0x88DF_FE10); // ldar w16,[x16]
        assert_eq!(rd_u32(bytes, handler + 44), 0x7100_001F); // cmp w0,#0
        assert_eq!(rd_u32(bytes, handler + 52), 0x6B10_001F); // cmp w0,w16

        let result = if counts { handler + 84 } else { handler + 60 };
        let fallback = result + 12;
        for (at, condition) in [(handler + 24, 1), (handler + 48, 11), (handler + 56, 9)] {
            assert_eq!(
                decode_bcond(rd_u32(bytes, at), at),
                Some((condition, fallback)),
                "gate, signed-fd, and in-range branches must all restore and fall through"
            );
        }
        if counts {
            assert_eq!(
                rd_u32(bytes, handler + 72),
                0xF940_0000 | ((IDENTITY_OFF_SHIM_SYSCALLS as u32 / 8) << 10) | 16,
                "only shim-configured vectors charge an EL1-serviced fstat"
            );
            assert_eq!(
                rd_u32(bytes, handler + 80),
                0xF900_0000 | ((IDENTITY_OFF_SHIM_SYSCALLS as u32 / 8) << 10) | 16,
                "the counter store must keep x0's identity-page base, not use x16's value"
            );
        }
        assert_eq!(
            rd_u32(bytes, result),
            0x9280_0100,
            "success returns 64-bit -EBADF"
        );
        assert_eq!(rd_u32(bytes, result + 4), AARCH64_MRS_TPIDR_EL1_X16_OPCODE);
        assert_eq!(rd_u32(bytes, result + 8), ERET);
        assert_eq!(rd_u32(bytes, fallback), AARCH64_MRS_TPIDR_EL1_X16_OPCODE);
        let fallback_target = decode_b(rd_u32(bytes, fallback + 4), fallback + 4)
            .expect("fallback must branch after restoring guest x16");
        if fallback_is_hvc {
            assert_eq!(rd_u32(bytes, fallback_target), HVC2);
        } else {
            let mailbox_capture = if let Some(mailbox_handler) =
                decode_b(rd_u32(bytes, fallback_target), fallback_target)
            {
                if mailbox_handler != MAILBOX_HANDLER_OFFSET {
                    el1_clock::tests::assert_fstat_host_fallback(bytes, mailbox_handler);
                }
                MAILBOX_CAPTURE_OFFSET
            } else {
                fallback_target
            };
            assert_eq!(
                rd_u32(bytes, mailbox_capture),
                enc_str_xt_sp(16, AARCH64_SYSCALL_MAILBOX_OFF_RESUME_X16),
                "mailbox fallback must retain the normal request capture"
            );
        }
    }

    /// Execute the small success tail with a literal identity-page counter.
    /// This deliberately models the data-register effects rather than merely
    /// matching opcode text: the old broken encoding addressed the store from
    /// the loaded counter in x16, which cannot increment this fixture.
    fn emulate_counted_fstat_success(bytes: &[u8], initial_counter: u64) -> (u64, u64) {
        let handler = fstat_handler(bytes, AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET);
        let counter_base = {
            let (lo, hw0) = decode_movz_x0(rd_u32(bytes, handler + 60)).expect("movz x0");
            let (mid, hw1) = decode_movk_x0(rd_u32(bytes, handler + 64)).expect("movk x0 #16");
            let (hi, hw2) = decode_movk_x0(rd_u32(bytes, handler + 68)).expect("movk x0 #32");
            assert_eq!((hw0, hw1, hw2), (0, 1, 2));
            lo | (mid << 16) | (hi << 32)
        };
        let ldr = rd_u32(bytes, handler + 72);
        let add = rd_u32(bytes, handler + 76);
        let str = rd_u32(bytes, handler + 80);
        assert_eq!(
            ldr,
            0xF940_0000 | ((IDENTITY_OFF_SHIM_SYSCALLS as u32 / 8) << 10) | 16
        );
        assert_eq!(add, 0x9100_0000 | (1 << 10) | (16 << 5) | 16);
        assert_eq!(
            str,
            0xF900_0000 | ((IDENTITY_OFF_SHIM_SYSCALLS as u32 / 8) << 10) | 16
        );
        assert_eq!(
            counter_base + IDENTITY_OFF_SHIM_SYSCALLS,
            LINUX_IDENTITY_PAGE_BASE + IDENTITY_OFF_SHIM_SYSCALLS,
            "the actual store address must be the identity counter word"
        );
        let updated_counter = initial_counter.wrapping_add(1);
        let movn = rd_u32(bytes, handler + 84);
        assert_eq!(movn & 0xFF80_001F, 0x9280_0000, "movn must target x0");
        assert_eq!((movn >> 21) & 0x3, 0, "-EBADF needs no shift");
        let return_value = !u64::from((movn >> 5) & 0xFFFF);
        (return_value, updated_counter)
    }

    const ERET: u32 = 0xD69F_03E0;
    const HVC2: u32 = 0xD400_0042;

    /// Assert the three-instruction serviced-syscall counter bump
    /// (`ldr x16,[x0,#CNT]; add x16,x16,#1; str x16,[x0,#CNT]`) at `at`.
    fn assert_counter_bump(bytes: &[u8], at: usize) {
        let ldr = rd_u32(bytes, at);
        assert_eq!(
            ldr,
            0xF940_0000 | (((IDENTITY_OFF_SHIM_SYSCALLS as u32 / 8) & 0xFFF) << 10) | 16,
            "counter bump must ldr x16 from IDENTITY_OFF_SHIM_SYSCALLS"
        );
        assert_eq!(
            rd_u32(bytes, at + 4),
            0x9100_0000 | (1 << 10) | (16 << 5) | 16,
            "counter bump must add x16, x16, #1"
        );
        assert_eq!(
            rd_u32(bytes, at + 8),
            0xF900_0000 | (((IDENTITY_OFF_SHIM_SYSCALLS as u32 / 8) & 0xFFF) << 10) | 16,
            "counter bump must str x16 back to IDENTITY_OFF_SHIM_SYSCALLS"
        );
    }
    const HVC3: u32 = 0xD400_0062; // hvc #3 — fail-loud unexpected-EL1 trap

    #[test]
    fn fstat_ceiling_guard_is_emitted_only_for_opt_in_legacy_and_mailbox_vectors() {
        for bytes in [
            el1_vectors_bytes_fd_ceiling(),
            el1_vectors_bytes_mailbox_fd_ceiling(false),
        ] {
            assert!(
                bytes
                    .chunks_exact(4)
                    .any(|word| { decode_cmp_x8(rd_u32(word, 0)) == Some(80) }),
                "fstat(80) must reach the carrier ceiling guard before host dispatch"
            );
            assert!(
                bytes
                    .chunks_exact(4)
                    .any(|word| { decode_cmp_x8(rd_u32(word, 0)) == Some(57) }),
                "close(57) must reach the carrier ceiling guard before host dispatch"
            );
        }
        for bytes in [
            el1_vectors_bytes(),
            el1_vectors_bytes_shim(),
            el1_vectors_bytes_mailbox(false),
            el1_vectors_bytes_mailbox(true),
        ] {
            assert!(
                !bytes
                    .chunks_exact(4)
                    .any(|word| { decode_cmp_x8(rd_u32(word, 0)) == Some(80) }),
                "universal vector helpers must not dereference an absent carrier control page"
            );
            assert!(
                !bytes
                    .chunks_exact(4)
                    .any(|word| { decode_cmp_x8(rd_u32(word, 0)) == Some(57) }),
                "universal vector helpers must not emit close ceiling without control page"
            );
        }
    }

    #[test]
    fn fstat_ceiling_guard_acquires_gate_and_preserves_fallback_arguments() {
        assert_fstat_ceiling_handler(
            &el1_vectors_bytes_fd_ceiling(),
            AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET,
            false,
            true,
        );
        assert_fstat_ceiling_handler(
            &el1_vectors_bytes_shim_fd_ceiling(),
            AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET,
            true,
            true,
        );
        assert_fstat_ceiling_handler(
            &el1_vectors_bytes_mailbox_fd_ceiling(false),
            MAILBOX_HANDLER_OFFSET,
            false,
            false,
        );
        assert_fstat_ceiling_handler(
            &el1_vectors_bytes_mailbox_fd_ceiling(true),
            AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET,
            true,
            false,
        );
    }

    #[test]
    fn counted_fstat_success_writes_identity_counter_and_returns_i64_ebadf() {
        for bytes in [
            el1_vectors_bytes_shim_fd_ceiling(),
            el1_vectors_bytes_mailbox_fd_ceiling(true),
        ] {
            assert_eq!(
                emulate_counted_fstat_success(&bytes, 41),
                (u64::MAX - 8, 42),
                "a counted EL1 fstat must update the mapped counter and return Linux -EBADF"
            );
        }
    }

    #[test]
    fn legacy_vectors_forward_gettid_to_the_typed_venue() {
        for bytes in [
            el1_vectors_bytes_shim(),
            el1_vectors_bytes_shim_fd_ceiling(),
        ] {
            assert!(!bytes.chunks_exact(4).any(|word| {
                let opcode = u32::from_le_bytes(word.try_into().unwrap());
                decode_cmp_x8(opcode) == Some(178) || opcode == 0xd538_d020
            }));
        }
    }

    /// The shim dispatcher must service EXACTLY the per-process identity syscalls
    /// (each via a page-read handler), and forward everything else to `hvc #2`.
    #[test]
    fn shim_dispatches_only_process_identity() {
        let bytes = el1_vectors_bytes_shim();
        let mut pc = AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET;
        let mut page_seen: Vec<(u16, u64)> = Vec::new();
        assert_eq!(
            rd_u32(&bytes, pc),
            AARCH64_MSR_TPIDR_EL1_X16_OPCODE,
            "ESR guard must save x16 before using it"
        );
        assert_eq!(
            rd_u32(&bytes, pc + 4),
            AARCH64_MRS_ESR_EL1_X16_OPCODE,
            "ESR guard must inspect the real lower-EL exception class"
        );
        assert_eq!(
            rd_u32(&bytes, pc + 8),
            AARCH64_LSR_X16_X16_26_OPCODE,
            "ESR guard must isolate ESR_EL1.EC"
        );
        assert_eq!(
            rd_u32(&bytes, pc + 12),
            AARCH64_CMP_X16_SVC64_OPCODE,
            "ESR guard must require EC=SVC64"
        );
        assert_eq!(
            rd_u32(&bytes, pc + 16),
            AARCH64_MRS_TPIDR_EL1_X16_OPCODE,
            "ESR guard must restore x16 before branching"
        );
        let esr_fallthrough = decode_bne(rd_u32(&bytes, pc + 20), pc + 20).expect("ESR guard b.ne");
        pc += 24;
        loop {
            let op = rd_u32(&bytes, pc);
            if op == HVC2 {
                assert_eq!(
                    pc, esr_fallthrough,
                    "non-SVC lower-EL exceptions must fall through to the HVC decoder"
                );
                assert_eq!(
                    rd_u32(&bytes, pc + 4),
                    ERET,
                    "hvc #2 must be followed by eret"
                );
                break;
            }
            let nr = decode_cmp_x8(op)
                .unwrap_or_else(|| panic!("expected `cmp x8,#n` at {pc:#x}, got {op:#010x}"));
            let target = decode_beq(rd_u32(&bytes, pc + 4), pc + 4)
                .unwrap_or_else(|| panic!("expected `b.eq` at {:#x}", pc + 4));
            // Each handler starts with the enabled guard, using x0 only after
            // the syscall number has matched. This keeps the non-intercepted
            // path from perturbing any guest register.
            let (lo, hw0) = decode_movz_x0(rd_u32(&bytes, target)).expect("handler movz x0");
            let (mid, hw1) = decode_movk_x0(rd_u32(&bytes, target + 4)).expect("handler movk #16");
            let (hi, hw2) = decode_movk_x0(rd_u32(&bytes, target + 8)).expect("handler movk #32");
            assert_eq!((hw0, hw1, hw2), (0, 1, 2), "guard base built lo/mid/hi");
            assert_eq!(
                lo | (mid << 16) | (hi << 32),
                LINUX_IDENTITY_PAGE_BASE,
                "guard must address the identity page"
            );
            assert_eq!(
                decode_ldr_w0_x0(rd_u32(&bytes, target + 12)).expect("guard ldr w0"),
                IDENTITY_OFF_SHIM_ENABLED
            );
            let disabled_fallthrough = decode_cbz_x0(rd_u32(&bytes, target + 16), target + 16)
                .expect("disabled guard must branch with `cbz x0`");
            assert_eq!(
                rd_u32(&bytes, disabled_fallthrough),
                HVC2,
                "disabled handler guard must branch to the host-trap fallthrough"
            );

            {
                // page read: after the enabled guard, movz/movk/movk rebuild
                // the page base in x0, then ldr the syscall's identity field.
                let (lo, hw0) =
                    decode_movz_x0(rd_u32(&bytes, target + 20)).expect("handler movz x0");
                let (mid, hw1) =
                    decode_movk_x0(rd_u32(&bytes, target + 24)).expect("handler movk #16");
                let (hi, hw2) =
                    decode_movk_x0(rd_u32(&bytes, target + 28)).expect("handler movk #32");
                assert_eq!((hw0, hw1, hw2), (0, 1, 2), "page base built lo/mid/hi");
                assert_eq!(
                    lo | (mid << 16) | (hi << 32),
                    LINUX_IDENTITY_PAGE_BASE,
                    "handler must address the identity page"
                );
                assert_counter_bump(&bytes, target + 32);
                let off = decode_ldr_w0_x0(rd_u32(&bytes, target + 44)).expect("ldr w0,[x0,#off]");
                assert_eq!(
                    rd_u32(&bytes, target + 48),
                    AARCH64_MRS_TPIDR_EL1_X16_OPCODE,
                    "handler must re-restore guest x16 before eret"
                );
                assert_eq!(
                    rd_u32(&bytes, target + 52),
                    ERET,
                    "handler must end with eret"
                );
                page_seen.push((nr, off));
            }
            pc += 8;
        }
        let mut expected = IDENTITY_SYSCALLS.to_vec();
        page_seen.sort_unstable();
        expected.sort_unstable();
        assert_eq!(
            page_seen, expected,
            "page-read handlers must be exactly the identity syscalls"
        );
        assert_eq!(page_seen, vec![(172, IDENTITY_OFF_PID)]);
        assert!(
            [174_u16, 175, 176, 177]
                .into_iter()
                .all(|nr| !page_seen.iter().any(|(seen, _)| *seen == nr)),
            "per-thread credential syscalls must trap through Kernel dispatch"
        );
    }

    #[test]
    fn mailbox_shim_routes_raw_clock_gettime_only_when_fast_paths_are_enabled() {
        let enabled = el1_vectors_bytes_mailbox_clock(true, false, El1IrqMode::Masked);
        assert!(
            enabled
                .chunks_exact(4)
                .any(|word| decode_cmp_x8(rd_u32(word, 0)) == Some(113)),
            "raw clock_gettime must have an EL1 dispatch arm before the host mailbox"
        );

        let disabled = el1_vectors_bytes_mailbox(false);
        assert!(
            !disabled
                .chunks_exact(4)
                .any(|word| decode_cmp_x8(rd_u32(word, 0)) == Some(113)),
            "policy-visible runs must keep raw clock_gettime on the host dispatch path"
        );
    }

    /// The dispatcher must stay inside the 0x80-byte vector slot.
    #[test]
    fn shim_dispatcher_fits_in_its_vector_slot() {
        let bytes = el1_vectors_bytes_shim();
        let mut pc = AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET;
        let slot_end = AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET + AARCH64_VECTOR_SLOT_SIZE;
        while pc + 4 <= slot_end && rd_u32(&bytes, pc) != HVC2 {
            pc += 4;
        }
        // hvc #2 + eret must both fit before the next slot boundary.
        assert!(pc + 8 <= slot_end, "dispatcher overruns its 0x80 slot");
    }

    /// Every EL1 vector image a builder can produce: the legacy and shim
    /// pages, every mailbox configuration, and the clock transport images.
    fn every_vector_image() -> Vec<(String, Vec<u8>)> {
        let mut images = vec![
            ("legacy".to_owned(), el1_vectors_bytes()),
            ("legacy fd".to_owned(), el1_vectors_bytes_fd_ceiling()),
            ("shim".to_owned(), el1_vectors_bytes_shim()),
            ("shim fd".to_owned(), el1_vectors_bytes_shim_fd_ceiling()),
        ];
        for identity in [false, true] {
            for fd in [false, true] {
                for irq in [El1IrqMode::Masked, El1IrqMode::Gic] {
                    for el1 in [false, true] {
                        images.push((
                            format!("mailbox identity={identity} fd={fd} el1={el1} {irq:?}"),
                            el1_vectors_bytes_mailbox_irq(identity, fd, el1, irq),
                        ));
                    }
                    images.push((
                        format!("clock identity={identity} fd={fd} {irq:?}"),
                        el1_vectors_bytes_mailbox_clock(identity, fd, irq),
                    ));
                }
            }
        }
        images
    }

    /// #369 (#704 review P0): every word any builder writes past the vector
    /// table lies inside one declared `VECTOR_PAGE_REGIONS` entry, and the
    /// clock transport ends inside its own. Two writers once both took 0xC00.
    #[test]
    fn vector_page_occupants_stay_in_their_regions() {
        let clock = clock_handler_layout();
        let clock_end = (clock.end - LINUX_EL1_VECTORS_BASE) as usize;
        assert!(clock_end <= el1_clock::ENTRY + el1_clock::SIZE);
        let region_of = |offset: usize| {
            VECTOR_PAGE_REGIONS
                .iter()
                .find(|(_, base, len)| (*base..base + len).contains(&offset))
        };
        for (name, page) in every_vector_image() {
            for offset in (16 * AARCH64_VECTOR_SLOT_SIZE..page.len()).step_by(4) {
                let word = rd_u32(&page, offset);
                if word == AARCH64_NOP_OPCODE || word == 0 {
                    continue;
                }
                assert!(
                    region_of(offset).is_some(),
                    "{name}: word {word:#010x} at {offset:#x} is in no declared region"
                );
            }
        }
    }

    /// #369: the current-EL synchronous handler stores nothing when the
    /// scratch it would push lands in an EL1 stack guard. The x0/SP swap,
    /// one-bit test and swap back are exact; the guard path restores both
    /// and reports through `hvc #3`. The check takes the guard path for
    /// every SP within 32 bytes of a usable base (or inside a guard) and the
    /// store path everywhere else on the stack, in every vector image.
    #[test]
    fn current_el_sync_handler_refuses_to_push_into_a_stack_guard() {
        let page = el1_vectors_bytes();
        let at = |index: usize| rd_u32(&page, EL1_CUR_EL_SYNC_HANDLER_OFFSET + index * 4);
        assert_eq!(at(0), 0xD100_83FF, "sub sp, sp, #32");
        assert_eq!(at(1), 0x8B20_63FF, "add sp, sp, x0");
        assert_eq!(at(2), 0xCB20_63E0, "sub x0, sp, x0");
        let tbz = at(3);
        assert_eq!(tbz & 0x7F00_001F, 0x3600_0000, "tbz x0");
        let bit = ((tbz >> 19) & 31) | ((tbz >> 31) << 5);
        assert_eq!(bit, carrick_el1_abi::EL1_STACK_USABLE_BIT);
        assert_eq!(at(4), 0xCB20_63E0, "sub x0, sp, x0");
        assert_eq!(at(5), 0xCB20_63FF, "sub sp, sp, x0");
        assert_eq!(at(6), 0xA900_47F0, "the first store follows the check");
        let offset = (((tbz >> 5) & 0x3FFF) as i32) << 18 >> 16;
        let guard_hit = (EL1_CUR_EL_SYNC_HANDLER_OFFSET as i64 + 12 + offset as i64) as usize;
        let guard_path: Vec<u32> = (0..4).map(|i| rd_u32(&page, guard_hit + i * 4)).collect();
        assert_eq!(guard_path, [0xCB20_63E0, 0xCB20_63FF, 0x9100_83FF, HVC3]);

        // Model the three-instruction swap on concrete registers: it must
        // leave x0 and SP exact on the store path, and the tested bit must
        // separate guards from usable stack.
        let takes_guard_path = |sp: u64, x0: u64| {
            let new_sp = sp.wrapping_sub(carrick_el1_abi::EL1_FAULT_VECTOR_SCRATCH);
            let swapped_sp = new_sp.wrapping_add(x0);
            let tested = swapped_sp.wrapping_sub(x0);
            let restored_x0 = swapped_sp.wrapping_sub(tested);
            let restored_sp = swapped_sp.wrapping_sub(restored_x0);
            assert_eq!((restored_x0, restored_sp), (x0, new_sp));
            tested >> bit & 1 == 0
        };
        for slot in [0, 1, 127, carrick_el1_abi::EL1_STACK_SLOTS as usize - 1] {
            let base = carrick_el1_abi::stack_slot_usable_base(slot);
            let top = carrick_el1_abi::stack_slot_top(slot);
            for x0 in [0, 0xdead_beef, u64::MAX] {
                assert!(takes_guard_path(base, x0), "full stack");
                assert!(
                    takes_guard_path(base + 16, x0),
                    "scratch straddles the guard"
                );
                assert!(
                    takes_guard_path(base - 0x100, x0),
                    "SP already in the guard"
                );
                assert!(!takes_guard_path(base + 32, x0), "exactly enough room");
                assert!(!takes_guard_path(
                    top - carrick_el1_abi::TRAP_FRAME_ALLOCATION,
                    x0
                ));
            }
        }

        // A fault on a guard address never reaches an armed fixup: after the
        // scratch store, FAR in the arena with the usable bit clear branches
        // to the fail-loud tail (`ldp`, `add sp`, `hvc #3`).
        let far = (0..EL1_CUR_EL_SYNC_HANDLER_SIZE / 4)
            .position(|index| at(index) == AARCH64_MRS_FAR_EL1_X16_OPCODE)
            .expect("handler reads FAR_EL1");
        assert!(far > 6, "FAR is checked after the scratch store");
        let fixup_load = (0..EL1_CUR_EL_SYNC_HANDLER_SIZE / 4)
            .position(|index| at(index) == enc_ldr_xt_xn(16, 17, 24))
            .expect("handler loads fixup_pc");
        assert!(far < fixup_load, "FAR is checked before any fixup is taken");
        let far_tbz = (far..EL1_CUR_EL_SYNC_HANDLER_SIZE / 4)
            .find(|index| at(*index) & 0x7F00_001F == 0x3600_0010)
            .expect("tbz x16 on the FAR offset");
        assert_eq!(
            (at(far_tbz) >> 19) & 31,
            carrick_el1_abi::EL1_STACK_USABLE_BIT
        );
        let far_offset = (((at(far_tbz) >> 5) & 0x3FFF) as i32) << 18 >> 16;
        let fail_loud = (EL1_CUR_EL_SYNC_HANDLER_OFFSET as i64
            + far_tbz as i64 * 4
            + far_offset as i64) as usize;
        let tail: Vec<u32> = (0..3).map(|i| rd_u32(&page, fail_loud + i * 4)).collect();
        assert_eq!(tail, [0xA940_47F0, 0x9100_83FF, HVC3]);

        let handler = |page: &[u8]| {
            page[EL1_CUR_EL_SYNC_HANDLER_OFFSET
                ..EL1_CUR_EL_SYNC_HANDLER_OFFSET + EL1_CUR_EL_SYNC_HANDLER_SIZE]
                .to_vec()
        };
        let expected = handler(&page);
        for (name, variant) in every_vector_image() {
            assert_eq!(handler(&variant), expected, "{name}: handler bytes differ");
            assert_eq!(
                rd_u32(&variant, AARCH64_VECTOR_CUR_EL_SPX_SYNC_OFFSET),
                rd_u32(&page, AARCH64_VECTOR_CUR_EL_SPX_SYNC_OFFSET),
                "{name}: 0x200 slot does not branch to the handler"
            );
        }
    }

    /// Current-EL SYNCHRONOUS slots (0x000 SP_EL0, 0x200 SP_ELx) fail loud via
    /// `hvc #3`: a synchronous exception at EL1 is always carrick corruption
    /// (e.g. a signal handler entered at EL1h → PXN instruction abort), and must
    /// trap to the host instead of bare-`eret` spinning. The spurious NON-sync
    /// slots (IRQ/FIQ/SError) stay bare `eret` — those can fire harmlessly and
    /// are correctly ignored. Asserted on every vector image (each inherits
    /// these slots from the legacy builder).
    #[test]
    fn current_el_sync_slots_fail_loud_via_hvc3() {
        for (name, page) in every_vector_image() {
            assert_eq!(
                rd_u32(&page, AARCH64_VECTOR_CUR_EL_SP0_SYNC_OFFSET),
                HVC3,
                "current-EL SP_EL0 sync slot (0x000) must trap loud ({name})"
            );
            assert_eq!(
                rd_u32(&page, AARCH64_VECTOR_CUR_EL_SPX_SYNC_OFFSET),
                enc_b(
                    AARCH64_VECTOR_CUR_EL_SPX_SYNC_OFFSET as u64,
                    EL1_CUR_EL_SYNC_HANDLER_OFFSET as u64
                ),
                "current-EL SP_ELx sync slot (0x200) must branch to its handler ({name})"
            );
            assert_eq!(
                rd_u32(&page, EL1_CUR_EL_SYNC_HANDLER_OFFSET),
                0xD100_83FF,
                "current-EL SP_ELx handler must begin with the fixup check ({name})"
            );
            let handler_bytes = &page[EL1_CUR_EL_SYNC_HANDLER_OFFSET
                ..EL1_CUR_EL_SYNC_HANDLER_OFFSET + EL1_CUR_EL_SYNC_HANDLER_SIZE];
            assert!(
                handler_bytes
                    .chunks_exact(4)
                    .any(|chunk| u32::from_le_bytes(chunk.try_into().unwrap()) == HVC3),
                "current-EL SP_ELx handler must contain the HVC3 fail-loud trap ({name})"
            );
            // A non-sync spurious slot (0x080 = current-EL SP_EL0 IRQ) is still a
            // bare eret — harmless interrupts are ignored, not aborted.
            assert_eq!(
                rd_u32(&page, 0x080),
                ERET,
                "spurious IRQ slot must stay a bare eret ({name})"
            );
        }
    }

    /// Regression guard: the default (non-shim) vector page keeps the flat
    /// `hvc #2` forward at the sync slot.
    #[test]
    fn legacy_vectors_have_no_dispatcher() {
        assert_eq!(
            rd_u32(&el1_vectors_bytes(), AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET),
            HVC2
        );
    }

    /// Lower-EL IRQ slot (0x480) forwards to the host via `hvc #4` then `eret`.
    #[test]
    fn lower_el_irq_slot_forwards_via_hvc4() {
        const HVC4: u32 = 0xd400_0002 | (4 << 5);
        for page in [
            el1_vectors_bytes(),
            el1_vectors_bytes_shim(),
            el1_vectors_bytes_mailbox(true),
        ] {
            assert_eq!(
                rd_u32(&page, AARCH64_VECTOR_LOWER_EL_IRQ_OFFSET),
                HVC4,
                "lower-EL IRQ slot (0x480) must forward via hvc #4"
            );
            assert_eq!(
                rd_u32(&page, AARCH64_VECTOR_LOWER_EL_IRQ_OFFSET + 4),
                ERET,
                "lower-EL IRQ slot (0x480) must eret after hvc #4"
            );
        }
    }

    #[test]
    fn arm_ring_first_policy_survives_boot_region_builders() {
        let image = minimal_image()
            .with_arm_ring_first(carrick_guest_mem::ArmRingFirst::OptOut)
            .with_vdso()
            .expect("vdso")
            .with_linux_initial_stack(vec!["prog".to_string()], Vec::<String>::new())
            .expect("stack")
            .with_el1_vectors_mailbox(true)
            .expect("EL1")
            .with_stage1_page_tables()
            .expect("stage1");
        assert_eq!(
            image.arm_ring_first(),
            carrick_guest_mem::ArmRingFirst::OptOut
        );
    }

    fn minimal_image() -> AddressSpace {
        AddressSpace::from_segments(
            0x1000,
            [(
                0x1000,
                SegmentPerms {
                    read: true,
                    write: false,
                    execute: true,
                },
                vec![0xd4, 0x20, 0x00, 0x00],
                4,
            )],
        )
        .unwrap()
    }

    #[test]
    fn boot_builders_preserve_linux_auxv_image() {
        // Regression (Ubuntu 26.04 uutils SIGSEGV): the boot-path builders
        // destructure `self` with `..`, which silently drops `linux_auxv_image`
        // (the serialized /proc/self/auxv) while restoring `linux_auxv` (the
        // entries). They run AFTER with_linux_initial_stack on the boot path, so
        // they wiped the auxv -> /proc/self/auxv served empty -> uutils-coreutils
        // (which reads that file at startup) NULL-deref'd. execve skips these
        // builders, so only the boot/run path was affected.
        let image = minimal_image()
            .with_linux_initial_stack(vec!["prog".to_string()], Vec::<String>::new())
            .expect("initial stack");
        let n = image.linux_auxv_image().len();
        assert!(
            n > 0,
            "with_linux_initial_stack must serialize a non-empty auxv"
        );

        let image = image.with_el0_trampoline().expect("el0 trampoline");
        assert_eq!(
            image.linux_auxv_image().len(),
            n,
            "with_el0_trampoline dropped linux_auxv_image"
        );
        let image = image.with_el1_vectors().expect("el1 vectors");
        assert_eq!(
            image.linux_auxv_image().len(),
            n,
            "with_el1_vectors dropped linux_auxv_image"
        );
        let image = image.with_stage1_page_tables().expect("stage1 page tables");
        assert_eq!(
            image.linux_auxv_image().len(),
            n,
            "with_stage1_page_tables dropped linux_auxv_image"
        );
        let image = image.with_identity_page().expect("identity page");
        assert_eq!(
            image.linux_auxv_image().len(),
            n,
            "with_identity_page dropped linux_auxv_image"
        );
    }

    #[test]
    fn linux_initial_stack_can_set_execfn_distinct_from_argv0() {
        let mut image = minimal_image();
        image
            .linux_auxv
            .push(LinuxAuxvEntry::new(LINUX_AT_EXECFN, 0));
        let image = image
            .with_linux_initial_stack_execfn(
                [b"go".as_slice()],
                Vec::<&[u8]>::new(),
                b"/usr/local/go/bin/go".as_slice(),
            )
            .expect("initial stack");

        let execfn_addr = auxv_value(image.linux_auxv_image(), LINUX_AT_EXECFN)
            .expect("AT_EXECFN must be present");
        assert_eq!(
            c_string_at(&image, execfn_addr).as_deref(),
            Some(b"/usr/local/go/bin/go".as_slice())
        );
    }

    /// `with_el1_vectors_shim` installs the vector region with the dispatcher at
    /// the sync slot (records `el1_vectors_base` just like the legacy builder).
    #[test]
    fn with_el1_vectors_shim_installs_dispatcher_region() {
        let image = minimal_image().with_el1_vectors_shim().unwrap();
        assert_eq!(image.el1_vectors_base(), Some(LINUX_EL1_VECTORS_BASE));
        let region = image
            .regions()
            .iter()
            .find(|r| r.start == LINUX_EL1_VECTORS_BASE)
            .expect("EL1 vector region must be present");
        assert!(
            rd_u32(region.bytes(), AARCH64_VECTOR_LOWER_EL_SYNC_OFFSET)
                == AARCH64_MSR_TPIDR_EL1_X16_OPCODE,
            "sync slot must start with the register-preserving ESR guard"
        );
    }

    fn auxv_value(auxv: &[u8], key: u64) -> Option<u64> {
        for chunk in auxv.chunks_exact(16) {
            let tag = u64::from_le_bytes(chunk[0..8].try_into().ok()?);
            let value = u64::from_le_bytes(chunk[8..16].try_into().ok()?);
            if tag == key {
                return Some(value);
            }
            if tag == LINUX_AT_NULL {
                return None;
            }
        }
        None
    }

    fn c_string_at(image: &AddressSpace, addr: u64) -> Option<Vec<u8>> {
        let region = image
            .regions()
            .iter()
            .find(|region| addr >= region.start && addr < region.end)?;
        let offset = usize::try_from(addr - region.start).ok()?;
        let tail = region.bytes().get(offset..)?;
        let len = tail.iter().position(|b| *b == 0)?;
        Some(tail[..len].to_vec())
    }

    /// `with_identity_page` installs a per-process, read-only kernel-hole region
    /// of the right size the host can stamp.
    #[test]
    fn with_identity_page_installs_kernel_hole_region() {
        let image = minimal_image().with_identity_page().unwrap();
        let region = image
            .regions()
            .iter()
            .find(|r| r.start == LINUX_IDENTITY_PAGE_BASE)
            .expect("identity page region must be present");
        assert_eq!(
            region.end,
            LINUX_IDENTITY_PAGE_BASE + LINUX_IDENTITY_PAGE_SIZE
        );
        assert!(
            region.perms.read && region.perms.write && !region.perms.execute,
            "identity page is host-writable (checked stamp path) but never executable; \
             guest EL0 is blocked by the kernel-hole AP=00 mapping, not these perms"
        );
        assert!(
            !region.shared,
            "identity page is per-process (private snapshot on fork)"
        );
        assert_eq!(region.bytes().len(), LINUX_IDENTITY_PAGE_SIZE as usize);
    }

    #[test]
    fn el1_cow_copy_slots_are_invalid_kernel_leaves_in_each_process_root() {
        let manager = carrick_mmu_core::aarch64::PageTableManager::new(
            stage1_hvpatch_page_tables(),
            LINUX_PAGE_TABLES_BASE,
            AARCH64_LINUX_PAGE_TABLE_LAYOUT,
        );
        let base = carrick_el1_abi::EL1_COW_COPY_BASE;
        for address in [base, base + 4096] {
            let walk = manager.debug_walk(address);
            assert_ne!(walk[2] & 3, 1, "copy slots need preallocated page leaves");
            assert_eq!(walk[3] & 1, 0, "idle copy slots must not translate");
            assert_eq!(
                walk[3] & (3 << 6),
                0,
                "EL0 must never access the copy aliases"
            );
            assert_eq!(walk[3] & 0x0000_FFFF_FFFF_F000, address);
        }
        assert!(manager.translate(base - 4096).is_some());
        assert!(
            manager
                .translate(base + carrick_el1_abi::EL1_COW_COPY_SIZE)
                .is_some()
        );
    }

    #[test]
    fn el1_region_presence_and_stage1_permissions() {
        use stage1_tests::{ap, pxn, read_u64_le, uxn, valid_block};

        let image = minimal_image()
            .with_el1_vectors_mailbox(true)
            .expect("image with mailbox vectors");
        let region = image
            .regions()
            .iter()
            .find(|r| r.start == carrick_el1_abi::EL1_REGION_BASE)
            .expect("EL1 region must be present in image");
        assert_eq!(region.len(), carrick_el1_abi::EL1_REGION_SIZE);
        let header = carrick_el1_abi::ImageHeader::read_from_prefix(region.bytes())
            .expect("valid ImageHeader at start of EL1 region");
        assert_eq!(header.magic, carrick_el1_abi::IMAGE_MAGIC);
        assert_eq!(header.version, carrick_el1_abi::IMAGE_VERSION);

        let pt_bytes = stage1_identity_page_tables();
        let block_idx = (carrick_el1_abi::EL1_REGION_BASE >> 21) & 0x1ff; // block 32
        let l2b_entry = read_u64_le(&pt_bytes, 0x4000 + (block_idx as usize) * 8);
        assert!(valid_block(l2b_entry));
        assert_eq!(
            ap(l2b_entry),
            0b00,
            "EL1 region must be AP=00 (EL0 denied, EL1 permitted)"
        );
        assert_eq!(
            pxn(l2b_entry),
            0,
            "EL1 region must be PXN=0 (EL1 execute permitted)"
        );
        assert_eq!(
            uxn(l2b_entry),
            1,
            "EL1 region must be UXN=1 (EL0 execute denied)"
        );

        // Verify dynamic metadata aperture is kernel-only (AP=00, UXN=1) across all its blocks
        let dyn_first_block = (carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE >> 21) & 0x1ff;
        let dyn_block_count = carrick_el1_abi::EL1_DYNAMIC_METADATA_SIZE >> 21;
        for i in 0..dyn_block_count {
            let entry = read_u64_le(&pt_bytes, 0x4000 + ((dyn_first_block + i) as usize) * 8);
            assert!(valid_block(entry));
            assert_eq!(
                ap(entry),
                0b00,
                "Dynamic metadata block {i} must be AP=00 (EL0 denied)"
            );
            assert_eq!(
                uxn(entry),
                1,
                "Dynamic metadata block {i} must be UXN=1 (EL0 execute denied)"
            );
        }

        // Also verify in hvpatch scoped tables
        let hvpatch_pt_bytes = stage1_hvpatch_page_tables();
        for i in 0..dyn_block_count {
            let entry = read_u64_le(
                &hvpatch_pt_bytes,
                0x4000 + ((dyn_first_block + i) as usize) * 8,
            );
            assert!(valid_block(entry));
            assert_eq!(ap(entry), 0b00, "hvpatch dynamic metadata block {i} AP=00");
            assert_eq!(uxn(entry), 1, "hvpatch dynamic metadata block {i} UXN=1");
            assert_ne!(
                entry & (1 << 11),
                0,
                "hvpatch dynamic metadata block {i} nG=1"
            );
        }
    }

    /// The shared IPC window (directory and pool spans) is kernel-only
    /// (AP=00, UXN=1) in every translation regime EL1 runs on:
    /// identity, per-process HVPatch tables and the carrier maintenance
    /// root. No Linux VMA ever covers it.
    #[test]
    fn el1_ipc_window_is_mapped_kernel_only_everywhere() {
        use stage1_tests::{ap, read_u64_le, uxn, valid_block};
        let (base, size) = (carrick_el1_abi::EL1_IPC_BASE, carrick_el1_abi::EL1_IPC_SIZE);
        assert!(
            carrick_el1_abi::EL1_IPC_POOL_BASE + carrick_el1_abi::EL1_IPC_POOL_SPAN <= base + size
        );
        let image = minimal_image()
            .with_el1_vectors_mailbox(true)
            .expect("image with mailbox vectors");
        assert!(
            image
                .regions()
                .iter()
                .all(|r| r.end <= base || r.start >= base + size),
            "the IPC window is carrier memory the host's IPC authority owns, \
             never a process image region"
        );
        assert!(is_carrick_kernel_only_range(base, base + size));
        assert!(!is_carrick_kernel_only_range(base, base + size + 1));
        let first = ((base >> 21) & 0x1ff) as usize;
        for (name, tables, l2) in [
            ("identity", stage1_identity_page_tables(), 0x4000),
            ("hvpatch", stage1_hvpatch_page_tables(), 0x4000),
            (
                "maintenance",
                stage1_carrier_maintenance_page_tables(),
                0x2000,
            ),
        ] {
            for i in 0..(size >> 21) as usize {
                let entry = read_u64_le(&tables, l2 + (first + i) * 8);
                assert!(valid_block(entry), "{name} IPC block {i}");
                assert_eq!(ap(entry), 0b00, "{name} IPC block {i} AP=00");
                assert_eq!(uxn(entry), 1, "{name} IPC block {i} UXN=1");
                assert_eq!(
                    entry & 0x0000_FFFF_FFE0_0000,
                    base + ((i as u64) << 21),
                    "{name} IPC block {i} identity mapped"
                );
            }
        }
    }

    #[test]
    fn el1_vector_hook_behavior_and_hatch() {
        let vectors_disabled = el1_vectors_bytes_mailbox_configured(true, false, false);
        let vectors_enabled = el1_vectors_bytes_mailbox_configured(true, false, true);

        assert_ne!(
            vectors_disabled, vectors_enabled,
            "enabled EL1 vectors must differ from disabled (CARRICK_EL1=0)"
        );

        // The optional fstat guard and the hook branch are NOP-padded when
        // absent, so everything before the hook slot is identical.
        let hook = MAILBOX_CAPTURE_OFFSET - 4;
        assert_eq!(
            vectors_disabled[..hook],
            vectors_enabled[..hook],
            "vectors before the EL1 hook branch must be identical"
        );
        // Enabled vectors branch to 0x1000 (EL1 hook); disabled ones fall through.
        assert_eq!(
            rd_u32(&vectors_enabled, hook),
            enc_b(hook as u64, 0x1000),
            "hook branch must branch to 0x1000"
        );
        assert_eq!(rd_u32(&vectors_disabled, hook), AARCH64_NOP_OPCODE);
        // The mailbox capture code is identical, at the same offset.
        assert_eq!(
            vectors_disabled[MAILBOX_CAPTURE_OFFSET..MAILBOX_CAPTURE_OFFSET + 0x170],
            vectors_enabled[MAILBOX_CAPTURE_OFFSET..MAILBOX_CAPTURE_OFFSET + 0x170],
            "mailbox capture code must be identical"
        );
        // Hook is installed at 0x1000
        assert_ne!(
            &vectors_enabled[0x1000..0x1100],
            &vec![0u8; 0x100][..],
            "hook must be written at 0x1000"
        );
    }

    #[test]
    fn el1_data_abort_vector_routing_and_hook_installation() {
        let enabled = el1_vectors_bytes_mailbox_configured(true, false, true);
        let disabled = el1_vectors_bytes_mailbox_configured(true, false, false);

        assert!(
            enabled
                .chunks_exact(4)
                .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
                .any(|op| op == enc_cmp_xn_imm(16, 0x20)),
            "EL0 instruction aborts must enter the EL1 owner fault hook"
        );

        // Verify Data Abort opcode and UBFX EC extraction opcode are emitted
        assert!(
            enabled
                .chunks_exact(4)
                .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
                .any(|op| op == AARCH64_CMP_X16_DATA_ABORT_OPCODE),
            "vectors must contain cmp x16, #0x24"
        );
        assert!(
            enabled
                .chunks_exact(4)
                .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
                .any(|op| op == AARCH64_UBFX_X16_X16_26_6_OPCODE),
            "vectors must contain ubfx x16, x16, #26, #6 for EC extraction"
        );

        // Fault hook is installed at EL0_FAULT_HOOK_OFFSET (0x3000) in enabled vectors
        assert_ne!(
            &enabled[EL0_FAULT_HOOK_OFFSET..EL0_FAULT_HOOK_OFFSET + 0x100],
            &vec![0u8; 0x100][..],
            "fault hook must be written at 0x3000"
        );
        // And all nops in disabled vectors
        assert!(
            disabled[EL0_FAULT_HOOK_OFFSET..EL0_FAULT_HOOK_OFFSET + 0x100]
                .chunks_exact(4)
                .all(|w| u32::from_le_bytes(w.try_into().unwrap()) == AARCH64_NOP_OPCODE),
            "fault hook must be empty (nop) when EL1 is disabled"
        );

        // Verify that the fault hook saves FAR_EL1 at offset 280
        let fault_words: Vec<u32> = enabled[EL0_FAULT_HOOK_OFFSET..EL0_FAULT_HOOK_OFFSET + 0x1000]
            .chunks_exact(4)
            .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
            .collect();
        assert!(
            fault_words.contains(&AARCH64_MRS_FAR_EL1_X17_OPCODE),
            "fault hook must read FAR_EL1"
        );
        assert!(
            fault_words.contains(&enc_str_xt_xn(17, 16, 280)),
            "fault hook must store FAR_EL1 at TrapFrame offset 280"
        );
        assert!(
            fault_words.contains(&enc_ldr_xt_xn(17, 16, 280)),
            "fault hook must restore FAR_EL1 from TrapFrame offset 280 on forward"
        );
        assert!(
            fault_words.contains(&AARCH64_MSR_FAR_EL1_X17_OPCODE),
            "fault hook must write back to FAR_EL1"
        );

        // Assert vector regions fit in 16 KiB without overlapping
        const {
            assert!(EL1_VECTOR_HOOK_OFFSET + 0x1000 <= EL0_IRQ_HOOK_OFFSET);
            assert!(EL0_IRQ_HOOK_OFFSET + 0x1000 <= EL0_FAULT_HOOK_OFFSET);
            assert!(EL0_FAULT_HOOK_OFFSET + 0x1000 <= LINUX_EL1_VECTORS_SIZE as usize);
        }
    }

    /// #1502: every lower-EL synchronous exception other than an SVC enters
    /// the EL1 image when EL1 is enabled, not only the two abort classes. A
    /// BRK, undefined instruction, alignment or FP trap from a ring-owned
    /// (native) process has no host task to deliver its signal; leaving
    /// through `hvc #2` straight from the vector handed it to an executor
    /// that could only die with the slot still naming the process's space.
    #[test]
    fn every_el0_sync_exception_enters_the_el1_fault_hook() {
        let enabled = el1_vectors_bytes_mailbox_configured(true, false, true);
        let words: Vec<u32> = enabled
            .chunks_exact(4)
            .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
            .collect();
        let mut routed = 0;
        for (index, op) in words.iter().enumerate() {
            if *op != AARCH64_CMP_X16_DATA_ABORT_OPCODE {
                continue;
            }
            let cmp = index * 4;
            // cmp x16, #0x24 ; b.ne not_data_abort
            // owner_fault:    mrs x16, tpidr_el1 ; b <abort target>
            // not_data_abort: mrs x16, tpidr_el1 ; b <other target>
            let not_data_abort = decode_bne(rd_u32(&enabled, cmp + 4), cmp + 4)
                .expect("the data-abort test must branch to the other-EC path");
            let abort_target = decode_b(rd_u32(&enabled, cmp + 12), cmp + 12)
                .expect("the abort path must branch to its hook");
            // not_data_abort: cmp x16, #0x18 ; b.eq sys_trap ;
            //                 mrs x16, tpidr_el1 ; b <other target>
            // sys_trap:       mrs x16, tpidr_el1 ; b <legacy hvc>
            assert_eq!(rd_u32(&enabled, not_data_abort), enc_cmp_xn_imm(16, 0x18));
            let sys_trap = decode_beq(rd_u32(&enabled, not_data_abort + 4), not_data_abort + 4)
                .expect("a system-register trap keeps its own exit");
            let other_target = decode_b(rd_u32(&enabled, not_data_abort + 12), not_data_abort + 12)
                .expect("the other-EC path must branch to its hook");
            let sys_target = decode_b(rd_u32(&enabled, sys_trap + 4), sys_trap + 4)
                .expect("the system-register path must branch to the host exit");
            assert_eq!(
                rd_u32(&enabled, sys_target),
                AARCH64_HVC_SYSCALL_OPCODE,
                "a trapped system-register access is the host's to emulate"
            );
            assert_eq!(abort_target, EL0_FAULT_HOOK_OFFSET);
            assert_eq!(
                other_target, EL0_FAULT_HOOK_OFFSET,
                "a non-abort EL0 exception must enter the EL1 fault hook, not leave by hvc"
            );
            routed += 1;
        }
        assert!(routed > 0, "the lower-EL sync slot must classify the EC");
    }
}

#[cfg(test)]
mod kernel_only_range_tests {
    use super::*;

    #[test]
    fn kernel_hole_and_el1_region_are_kernel_only_and_guest_ranges_are_not() {
        let hole_end = LINUX_KERNEL_REGION_BASE + LINUX_KERNEL_REGION_SIZE;
        let el1_end = LINUX_EL1_KERNEL_BASE + LINUX_EL1_KERNEL_SIZE;
        assert!(is_carrick_kernel_only_range(
            LINUX_KERNEL_REGION_BASE,
            hole_end
        ));
        assert!(is_carrick_kernel_only_range(LINUX_EL1_KERNEL_BASE, el1_end));
        assert!(is_carrick_kernel_only_range(
            LINUX_EL1_KERNEL_BASE + 0x4000,
            LINUX_EL1_KERNEL_BASE + 0x8000
        ));
        // Straddling out of either region, empty ranges and guest memory are not.
        assert!(!is_carrick_kernel_only_range(
            LINUX_EL1_KERNEL_BASE,
            el1_end + 0x4000
        ));
        assert!(!is_carrick_kernel_only_range(
            LINUX_EL1_KERNEL_BASE,
            LINUX_EL1_KERNEL_BASE
        ));
        assert!(!is_carrick_kernel_only_range(
            LINUX_HEAP_BASE,
            LINUX_HEAP_BASE + 0x4000
        ));
    }

    #[test]
    fn gic_window_is_below_the_trampoline_and_above_the_vdso() {
        const { assert!(LINUX_GIC_WINDOW_BASE >= LINUX_EL0_CLOCK_STUB_BASE + LINUX_EL0_CLOCK_STUB_SIZE) };
        const {
            assert!(
                LINUX_GIC_WINDOW_BASE + LINUX_GIC_WINDOW_SIZE <= LINUX_SIGRETURN_TRAMPOLINE_BASE
            )
        };
        assert!(ipa_overlaps_gic_window(
            LINUX_GIC_REDISTRIBUTOR_BASE,
            0x2_0000
        ));
        assert!(ipa_overlaps_gic_window(
            LINUX_GIC_WINDOW_BASE - 0x2000,
            0x4000
        ));
        assert!(!ipa_overlaps_gic_window(
            LINUX_GIC_WINDOW_BASE - 0x4000,
            0x4000
        ));
        assert!(!ipa_overlaps_gic_window(
            LINUX_SIGRETURN_TRAMPOLINE_BASE,
            0x4000
        ));
        assert!(!ipa_overlaps_gic_window(LINUX_GIC_WINDOW_BASE, 0));
        assert!(!is_carrick_kernel_only_range(
            LINUX_GIC_WINDOW_BASE,
            LINUX_GIC_WINDOW_BASE + 0x4000
        ));
    }
}

// Literal wire layout captured from 3fd7862be on a 64-bit host.
// Keep these values fixed when moving the shared kernel implementation.
#[cfg(test)]
mod layout_manifest {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    macro_rules! field {
        ($record:ty, $field:ident, $ty:ty, $offset:literal, $size:literal, $align:literal) => {
            // Type-check the manifest's field type without constructing a record.
            let _ = |record: &$record| {
                let _: &$ty = &record.$field;
            };
            assert_eq!(
                (
                    offset_of!($record, $field),
                    size_of::<$ty>(),
                    align_of::<$ty>()
                ),
                ($offset, $size, $align),
                concat!(stringify!($record), "::", stringify!($field))
            );
        };
    }

    #[test]
    fn aarch64_syscall_mailbox() {
        assert_eq!(
            (
                size_of::<Aarch64SyscallMailbox>(),
                align_of::<Aarch64SyscallMailbox>()
            ),
            (256, 64)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |Aarch64SyscallMailbox {
                     magic: _,
                     version: _,
                     size: _,
                     generation: _,
                     sequence: _,
                     state: _,
                     trap_kind: _,
                     response_action: _,
                     flags: _,
                     native_nr: _,
                     args: _,
                     portal_quantum_epoch: _,
                     resume_pc: _,
                     spsr: _,
                     fp: _,
                     lr: _,
                     sp: _,
                     esr: _,
                     return_value: _,
                     resume_x16: _,
                     resume_x17: _,
                     clock_x9: _,
                     clock_x10: _,
                     clock_x11: _,
                     clock_x12: _,
                     clock_tmp_x16: _,
                     clock_tmp_x17: _,
                     portal_executor_generation: _,
                     portal_task_serial: _,
                     portal_mm_generation: _,
                 }: Aarch64SyscallMailbox| {};
        field!(Aarch64SyscallMailbox, magic, u64, 0, 8, 8);
        field!(Aarch64SyscallMailbox, version, u32, 8, 4, 4);
        field!(Aarch64SyscallMailbox, size, u32, 12, 4, 4);
        field!(Aarch64SyscallMailbox, generation, u64, 16, 8, 8);
        field!(Aarch64SyscallMailbox, sequence, u64, 24, 8, 8);
        field!(
            Aarch64SyscallMailbox,
            state,
            std::sync::atomic::AtomicU32,
            32,
            4,
            4
        );
        field!(Aarch64SyscallMailbox, trap_kind, u32, 36, 4, 4);
        field!(Aarch64SyscallMailbox, response_action, u32, 40, 4, 4);
        field!(Aarch64SyscallMailbox, flags, u32, 44, 4, 4);
        field!(Aarch64SyscallMailbox, native_nr, u64, 48, 8, 8);
        field!(Aarch64SyscallMailbox, args, [u64; 6], 56, 48, 8);
        field!(Aarch64SyscallMailbox, portal_quantum_epoch, u64, 104, 8, 8);
        field!(Aarch64SyscallMailbox, resume_pc, u64, 112, 8, 8);
        field!(Aarch64SyscallMailbox, spsr, u64, 120, 8, 8);
        field!(Aarch64SyscallMailbox, fp, u64, 128, 8, 8);
        field!(Aarch64SyscallMailbox, lr, u64, 136, 8, 8);
        field!(Aarch64SyscallMailbox, sp, u64, 144, 8, 8);
        field!(Aarch64SyscallMailbox, esr, u64, 152, 8, 8);
        field!(Aarch64SyscallMailbox, return_value, u64, 160, 8, 8);
        field!(Aarch64SyscallMailbox, resume_x16, u64, 168, 8, 8);
        field!(Aarch64SyscallMailbox, resume_x17, u64, 176, 8, 8);
        field!(Aarch64SyscallMailbox, clock_x9, u64, 184, 8, 8);
        field!(Aarch64SyscallMailbox, clock_x10, u64, 192, 8, 8);
        field!(Aarch64SyscallMailbox, clock_x11, u64, 200, 8, 8);
        field!(Aarch64SyscallMailbox, clock_x12, u64, 208, 8, 8);
        field!(Aarch64SyscallMailbox, clock_tmp_x16, u64, 216, 8, 8);
        field!(Aarch64SyscallMailbox, clock_tmp_x17, u64, 224, 8, 8);
        field!(
            Aarch64SyscallMailbox,
            portal_executor_generation,
            u64,
            232,
            8,
            8
        );
        field!(Aarch64SyscallMailbox, portal_task_serial, u64, 240, 8, 8);
        field!(Aarch64SyscallMailbox, portal_mm_generation, u64, 248, 8, 8);
    }
}

// The ring venue offers an external anonymous hint only at or above
// `LINUX_HIGH_VA_THRESHOLD` (`carrick_abi::mm`), on both
// ISAs: every carrier window, on AArch64 and x86 CPL0 alike, must end at
// or below it (Rosetta, the one window above, is refused by name).
const _: () = {
    const fn below(base: u64, size: u64) -> bool {
        base + size <= LINUX_HIGH_VA_THRESHOLD
    }
    assert!(below(LINUX_EL0_CLOCK_STUB_BASE, LINUX_EL0_CLOCK_STUB_SIZE));
    assert!(below(
        crate::vdso::LINUX_VDSO_BASE,
        crate::vdso::LINUX_VDSO_SIZE
    ));
    assert!(below(
        crate::vdso::LINUX_VVAR_BASE,
        crate::vdso::LINUX_VVAR_SIZE
    ));
    assert!(below(
        carrick_el1_abi::EL1_REGION_BASE,
        carrick_el1_abi::EL1_REGION_SIZE
    ));
    assert!(below(
        carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE,
        carrick_el1_abi::EL1_DYNAMIC_METADATA_SIZE
    ));
    assert!(below(
        carrick_el1_abi::EL1_IPC_BASE,
        carrick_el1_abi::EL1_IPC_SIZE
    ));
    assert!(below(
        carrick_el1_abi::EL1_SERVICE_COPY_BASE,
        carrick_el1_abi::EL1_SERVICE_COPY_SIZE
    ));
    assert!(below(LINUX_KERNEL_REGION_BASE, LINUX_KERNEL_REGION_SIZE));
    assert!(below(LINUX_GIC_WINDOW_BASE, LINUX_GIC_WINDOW_SIZE));
    assert!(below(
        LINUX_SIGRETURN_TRAMPOLINE_BASE,
        LINUX_SIGRETURN_TRAMPOLINE_SIZE
    ));
    assert!(below(LINUX_SHARED_FILE_BASE, LINUX_SHARED_FILE_SIZE));
    assert!(below(
        LINUX_PRIVATE_OVERLAY_BASE,
        LINUX_PRIVATE_OVERLAY_SIZE
    ));
    assert!(below(
        carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_BASE,
        carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_SIZE
    ));
    assert!(LINUX_HVPATCH_RESERVED_END <= LINUX_HIGH_VA_THRESHOLD);
    assert!(LINUX_STACK_TOP <= LINUX_HIGH_VA_THRESHOLD);
    assert!(LINUX_ROSETTA_VA_BASE >= LINUX_HIGH_VA_THRESHOLD);
};
