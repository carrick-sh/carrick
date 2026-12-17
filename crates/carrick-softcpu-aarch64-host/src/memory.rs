//! Single-owner physical RAM facade over [`SoftStage2`].
//!
//! [`SoftStage2`] is the sole owner of `carrick-softmmu::ExtentTable` in
//! `carrick-softcpu-aarch64-host` (#2683). `SoftMemory` holds a `SoftStage2`
//! and delegates every `GuestMemory` read, fetch, write, inline-RAM, permission
//! check, and code-page generation query directly to it so stage-2 permissions
//! and code generations can never diverge.

use crate::facade::SoftStage2;
use carrick_guest_arch::FrameGpa;
use carrick_hal::MemPerms;
use carrick_hal::trap::TrapError;
use carrick_softcpu_aarch64::AtomicRmwOp;
use carrick_softcpu_aarch64::handler::{
    AtomicOrdering, AtomicWidth, CodeGeneration, ExclusiveShape, ExclusiveToken, ExclusiveValue,
    GuestMemory, InlineRunMemory, MemoryFault,
};
use carrick_softcpu_aarch64::state::VirtualAddress;
use carrick_softmmu::{ExtentTableId, PAGE_SIZE_4K};

/// Sparse 4 KiB RAM facade backed directly by [`SoftStage2`].
///
/// Loader and guest writes use the same `SoftStage2` mutation path. A mutable
/// borrow for dispatch excludes all external writes and extent edits.
///
/// Pinned inline RAM loans borrow `SoftMemory` and are neither `Copy` nor
/// `Clone`, so safe code cannot unmap or drop the backing while a loan exists:
///
/// ```compile_fail,E0502
/// #![forbid(unsafe_code)]
/// use carrick_guest_arch::FrameGpa;
/// use carrick_softcpu_aarch64::handler::GuestMemory;
/// use carrick_softcpu_aarch64_host::SoftMemory;
/// use carrick_softmmu::{GuestVa, InlineWriteTlbStorage};
///
/// let frame = FrameGpa::new(0x4000);
/// let va = GuestVa::new(0x4000);
/// let mut mem = SoftMemory::new().unwrap();
/// mem.map_zero(frame).unwrap();
/// let loan = mem.inline_ram_page(frame, true).unwrap();
/// mem.unmap_frame(frame).unwrap();
/// drop(mem);
/// let mut storage = InlineWriteTlbStorage::new();
/// let mut lease = storage.lease();
/// let _ = lease.install_pinned_4k(va, loan);
/// ```
///
/// Dropping `SoftMemory` while a loan is still held or installed into an outer
/// lease is rejected at compile time:
///
/// ```compile_fail,E0597
/// #![forbid(unsafe_code)]
/// use carrick_guest_arch::FrameGpa;
/// use carrick_softcpu_aarch64::handler::GuestMemory;
/// use carrick_softcpu_aarch64_host::SoftMemory;
/// use carrick_softmmu::{GuestVa, InlineWriteTlbStorage};
///
/// let frame = FrameGpa::new(0x4000);
/// let va = GuestVa::new(0x4000);
/// let mut storage = InlineWriteTlbStorage::new();
/// let mut lease = storage.lease();
/// {
///     let mut mem = SoftMemory::new().unwrap();
///     mem.map_zero(frame).unwrap();
///     let loan = mem.inline_ram_page(frame, true).unwrap();
///     let _ = lease.install_pinned_4k(va, loan);
/// }
/// let _ = lease.view();
/// ```
///
/// Installing a loan into a lease binds the lease to `&SoftMemory` so unmapping
/// the backing while the lease (or its view) is live is rejected at compile time:
///
/// ```compile_fail,E0502
/// #![forbid(unsafe_code)]
/// use carrick_guest_arch::FrameGpa;
/// use carrick_softcpu_aarch64::handler::GuestMemory;
/// use carrick_softcpu_aarch64_host::SoftMemory;
/// use carrick_softmmu::{GuestVa, InlineWriteTlbStorage};
///
/// let frame = FrameGpa::new(0x4000);
/// let va = GuestVa::new(0x4000);
/// let mut mem = SoftMemory::new().unwrap();
/// mem.map_zero(frame).unwrap();
/// let mut storage = InlineWriteTlbStorage::new();
/// let mut lease = storage.lease();
/// let loan = mem.inline_ram_page(frame, true).unwrap();
/// let _ = lease.install_pinned_4k(va, loan);
/// let view = lease.view();
/// mem.unmap_frame(frame).unwrap();
/// let _ = view.entries_ptr();
/// ```
///
/// Rank-2 run loans from [`GuestMemory::enter_inline_run`] cannot escape into
/// an outer lease that outlives the closure:
///
/// ```compile_fail,E0521
/// #![forbid(unsafe_code)]
/// use carrick_guest_arch::FrameGpa;
/// use carrick_softcpu_aarch64::handler::GuestMemory;
/// use carrick_softcpu_aarch64_host::SoftMemory;
/// use carrick_softmmu::{GuestVa, InlineWriteTlbStorage};
///
/// let frame = FrameGpa::new(0x4000);
/// let va = GuestVa::new(0x4000);
/// let mut storage = InlineWriteTlbStorage::new();
/// let mut lease = storage.lease();
/// let mut mem = SoftMemory::new().unwrap();
/// mem.map_zero(frame).unwrap();
/// mem.enter_inline_run(|view| {
///     let loan = view.inline_ram_page_for_run(frame, true).unwrap();
///     let _ = lease.install_pinned_4k(va, loan);
/// });
/// ```
///
/// The rank-2 run view passed to [`GuestMemory::enter_inline_run`] exposes no
/// `mark_code_page` transition, so a writable loan can never outlive its frame
/// becoming code-tracked inside a run:
///
/// ```compile_fail,E0599
/// #![forbid(unsafe_code)]
/// use carrick_guest_arch::FrameGpa;
/// use carrick_softcpu_aarch64::handler::GuestMemory;
/// use carrick_softcpu_aarch64_host::SoftMemory;
/// use carrick_softmmu::{GuestVa, InlineWriteTlbStorage};
///
/// let frame = FrameGpa::new(0x4000);
/// let va = GuestVa::new(0x4000);
/// let mut mem = SoftMemory::new().unwrap();
/// mem.map_zero(frame).unwrap();
/// mem.enter_inline_run(|view| {
///     let loan = view.inline_ram_page_for_run(frame, true).unwrap();
///     let _ = view.mark_code_page(frame);
///     let mut storage = InlineWriteTlbStorage::new();
///     let mut lease = storage.lease();
///     let _ = lease.install_pinned_4k(va, loan);
/// });
/// ```
///
/// Calling `mark_code_page` on the outer `SoftMemory` inside `enter_inline_run`
/// is also rejected by the exclusive borrow:
///
/// ```compile_fail,E0499
/// #![forbid(unsafe_code)]
/// use carrick_guest_arch::FrameGpa;
/// use carrick_softcpu_aarch64::handler::GuestMemory;
/// use carrick_softcpu_aarch64_host::SoftMemory;
///
/// let frame = FrameGpa::new(0x4000);
/// let mut mem = SoftMemory::new().unwrap();
/// mem.map_zero(frame).unwrap();
/// mem.enter_inline_run(|view| {
///     let _loan = view.inline_ram_page_for_run(frame, true).unwrap();
///     let _ = mem.mark_code_page(frame);
/// });
/// ```
///
/// Outside `enter_inline_run`, holding a writable loan or a lease populated from
/// it borrows `SoftMemory`, rejecting `mark_code_page` at compile time:
///
/// ```compile_fail,E0502
/// #![forbid(unsafe_code)]
/// use carrick_guest_arch::FrameGpa;
/// use carrick_softcpu_aarch64::handler::GuestMemory;
/// use carrick_softcpu_aarch64_host::SoftMemory;
/// use carrick_softmmu::{GuestVa, InlineWriteTlbStorage};
///
/// let frame = FrameGpa::new(0x4000);
/// let va = GuestVa::new(0x4000);
/// let mut mem = SoftMemory::new().unwrap();
/// mem.map_zero(frame).unwrap();
/// let mut storage = InlineWriteTlbStorage::new();
/// let mut lease = storage.lease();
/// let loan = mem.inline_ram_page(frame, true).unwrap();
/// let _ = lease.install_pinned_4k(va, loan);
/// let _ = mem.mark_code_page(frame);
/// let _ = lease.view();
/// ```
pub struct SoftMemory {
    stage2: SoftStage2,
}

impl SoftMemory {
    pub fn new() -> Result<Self, TrapError> {
        Ok(Self {
            stage2: SoftStage2::new()?,
        })
    }

    #[must_use]
    pub const fn from_stage2(stage2: SoftStage2) -> Self {
        Self { stage2 }
    }

    #[must_use]
    pub const fn stage2(&self) -> &SoftStage2 {
        &self.stage2
    }

    #[must_use]
    pub const fn stage2_mut(&mut self) -> &mut SoftStage2 {
        &mut self.stage2
    }

    #[must_use]
    pub fn into_stage2(self) -> SoftStage2 {
        self.stage2
    }

    /// Back an aligned 4 KiB physical page with zeroes in `SoftStage2`. An
    /// existing mapping and its contents are preserved.
    pub fn map_zero(&mut self, frame: FrameGpa) -> Result<(), MemoryFault> {
        if !frame.raw().is_multiple_of(PAGE_SIZE_4K) {
            return Err(MemoryFault {
                address: VirtualAddress(frame.raw()),
            });
        }
        if self.stage2.has_mapped_frame(frame) {
            return Ok(());
        }
        self.stage2
            .map_owned_anonymous(
                frame.raw(),
                PAGE_SIZE_4K,
                MemPerms {
                    read: true,
                    write: true,
                    exec: true,
                },
                false,
            )
            .map(|_| ())
            .map_err(|_| MemoryFault {
                address: VirtualAddress(frame.raw()),
            })
    }

    /// Retire one 4 KiB frame through `SoftStage2` before releasing its
    /// backing. Reinstalling the physical page gets a fresh code incarnation.
    pub fn unmap_frame(&mut self, frame: FrameGpa) -> Result<(), MemoryFault> {
        if !frame.raw().is_multiple_of(PAGE_SIZE_4K) {
            return Err(MemoryFault {
                address: VirtualAddress(frame.raw()),
            });
        }
        if !self.stage2.has_mapped_frame(frame) {
            return Ok(());
        }
        self.stage2
            .unmap_stage2_range(frame.raw(), PAGE_SIZE_4K)
            .map_err(|_| MemoryFault {
                address: VirtualAddress(frame.raw()),
            })
    }
}

impl GuestMemory for SoftMemory {
    fn stage1_is_local(&self) -> bool {
        self.stage2.stage1_is_local()
    }

    fn code_cache_domain(&self) -> Option<ExtentTableId> {
        self.stage2.code_cache_domain()
    }

    fn code_epoch(&self) -> u64 {
        self.stage2.code_epoch()
    }

    fn tlb_generation(&self) -> u64 {
        self.stage2.tlb_generation()
    }

    fn record_tlbi(&mut self) {
        self.stage2.record_tlbi();
    }

    fn read(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.stage2.read(address, bytes)
    }

    fn fetch(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.stage2.fetch(address, bytes)
    }

    fn write(&mut self, address: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
        self.stage2.write(address, bytes)
    }

    fn atomic_load(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        self.stage2.atomic_load(address, width, ordering)
    }

    fn atomic_store(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        value: u64,
        ordering: AtomicOrdering,
    ) -> Result<(), MemoryFault> {
        self.stage2.atomic_store(address, width, value, ordering)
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
        self.stage2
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
        self.stage2
            .atomic_rmw(address, width, op, operand, ordering)
    }

    fn exclusive_load(
        &mut self,
        address: VirtualAddress,
        shape: ExclusiveShape,
        ordering: AtomicOrdering,
    ) -> Result<(ExclusiveValue, ExclusiveToken), MemoryFault> {
        self.stage2.exclusive_load(address, shape, ordering)
    }

    fn exclusive_store(
        &mut self,
        address: VirtualAddress,
        token: ExclusiveToken,
        shape: ExclusiveShape,
        value: ExclusiveValue,
        ordering: AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        self.stage2
            .exclusive_store(address, token, shape, value, ordering)
    }

    fn inline_ram_page(
        &self,
        frame: FrameGpa,
        writable: bool,
    ) -> Option<carrick_softmmu::InlineRamPage<'_>> {
        self.stage2.inline_ram_page(frame, writable)
    }

    fn enter_inline_run<R>(
        &mut self,
        f: impl for<'a, 'run> FnOnce(&'a mut (dyn InlineRunMemory<'run> + 'a)) -> R,
    ) -> R {
        self.stage2.enter_inline_run(f)
    }

    fn invalidate_code_frame(&mut self, frame: FrameGpa) -> Result<bool, MemoryFault> {
        self.stage2.invalidate_code_frame(frame)
    }

    fn mark_code_page(&mut self, frame: FrameGpa) -> Option<CodeGeneration> {
        self.stage2.mark_code_page(frame)
    }

    fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
        self.stage2.code_generation(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::SoftMemory;
    use crate::facade::{SoftStage2, Stage2AbortAccess, Stage2AbortReason};
    use carrick_guest_arch::FrameGpa;
    use carrick_hal::MemPerms;
    use carrick_softcpu_aarch64::handler::GuestMemory;
    use carrick_softcpu_aarch64::state::VirtualAddress;
    use carrick_softmmu::PAGE_SIZE_4K;

    #[test]
    fn soft_memory_shares_single_extent_table_domain_with_soft_stage2() {
        let fresh = SoftMemory::new().expect("allocate SoftMemory");
        let fresh_domain = fresh.code_cache_domain().expect("SoftMemory::new domain");
        assert_eq!(fresh.stage2().code_cache_domain(), Some(fresh_domain));

        let stage2 = SoftStage2::new().expect("allocate SoftStage2");
        let expected_domain = stage2.code_cache_domain().expect("stage2 domain");
        let mut memory = SoftMemory::from_stage2(stage2);
        assert_eq!(memory.code_cache_domain(), Some(expected_domain));
        assert_eq!(memory.stage2().code_cache_domain(), Some(expected_domain));

        let frame = FrameGpa::new(0x0040_0000);
        let addr = VirtualAddress(frame.raw());
        memory.map_zero(frame).expect("map zero page");
        assert!(memory.map_zero(FrameGpa::new(frame.raw() + 16)).is_err());
        assert!(memory.unmap_frame(FrameGpa::new(frame.raw() + 16)).is_err());

        let nop = 0xd503_201fu32.to_le_bytes();
        memory.write(addr, &nop).expect("write code bytes");
        memory
            .map_zero(frame)
            .expect("map_zero preserves existing mapping");
        let mut readback = [0u8; 4];
        memory.read(addr, &mut readback).expect("read back bytes");
        assert_eq!(readback, nop);

        let gen1 = memory.mark_code_page(frame).expect("mark RWX code page");
        assert_eq!(memory.code_generation(frame), Some(gen1));
        assert_eq!(memory.stage2().code_generation(frame), Some(gen1));
        assert!(
            memory.inline_ram_page(frame, false).is_some(),
            "code page remains readable"
        );
        assert_eq!(
            memory.inline_ram_page(frame, true),
            None,
            "code page must never get a write loan"
        );

        memory
            .stage2_mut()
            .protect_stage2(
                frame.raw(),
                PAGE_SIZE_4K,
                MemPerms {
                    read: true,
                    write: true,
                    exec: false,
                },
            )
            .expect("NX");
        assert_eq!(memory.code_generation(frame), None);
        assert!(memory.fetch(addr, &mut readback).is_err());
        let abort = memory.stage2().last_abort().expect("fetch abort");
        assert_eq!(abort.access, Stage2AbortAccess::Fetch);
        assert_eq!(abort.reason, Stage2AbortReason::PermissionDenied);

        memory
            .stage2_mut()
            .protect_stage2(
                frame.raw(),
                PAGE_SIZE_4K,
                MemPerms {
                    read: true,
                    write: false,
                    exec: false,
                },
            )
            .expect("RO");
        let mutated = [0xaa, 0xbb, 0xcc, 0xdd];
        assert!(memory.write(addr, &mutated).is_err());
        memory
            .read(addr, &mut readback)
            .expect("read back unchanged bytes after denied write");
        assert_eq!(readback, nop);
        let abort = memory.stage2().last_abort().expect("write abort");
        assert_eq!(abort.access, Stage2AbortAccess::Write);
        assert_eq!(abort.reason, Stage2AbortReason::PermissionDenied);
        assert!(
            memory.inline_ram_page(frame, false).is_some(),
            "stage-2 RO page remains readable"
        );
        assert_eq!(
            memory.inline_ram_page(frame, true),
            None,
            "stage-2 RO page must never receive a write loan"
        );

        memory
            .stage2_mut()
            .protect_stage2(
                frame.raw(),
                PAGE_SIZE_4K,
                MemPerms {
                    read: true,
                    write: true,
                    exec: true,
                },
            )
            .expect("RWX");
        let gen2 = memory.mark_code_page(frame).expect("re-mark");
        assert!(gen2.0 > gen1.0);
        memory.write(addr, &nop).expect("guest write");
        let gen3 = memory
            .code_generation(frame)
            .expect("gen after guest write");
        assert!(gen3.0 > gen2.0);
        assert_eq!(memory.stage2().code_generation(frame), Some(gen3));
        memory
            .stage2_mut()
            .write_gpa_bytes(frame.raw(), &nop)
            .expect("host write");
        let gen_host = memory.code_generation(frame).expect("gen after host write");
        assert!(gen_host.0 > gen3.0);
        assert_eq!(memory.stage2().code_generation(frame), Some(gen_host));

        let multi_base = 0x0080_0000u64;
        memory
            .stage2_mut()
            .map_owned_anonymous(
                multi_base,
                PAGE_SIZE_4K * 2,
                MemPerms {
                    read: true,
                    write: true,
                    exec: false,
                },
                false,
            )
            .expect("2-page window");
        let f0 = FrameGpa::new(multi_base);
        let f1 = FrameGpa::new(multi_base + PAGE_SIZE_4K);
        let misaligned = FrameGpa::new(multi_base + 16);
        let r0 = memory.inline_ram_page(f0, false).expect("f0 readable");
        let r1 = memory.inline_ram_page(f1, false).expect("f1 readable");
        let w0 = memory.inline_ram_page(f0, true).expect("f0 writable");
        let w1 = memory.inline_ram_page(f1, true).expect("f1 writable");
        assert!(!r0.is_writable() && !r1.is_writable());
        assert!(w0.is_writable() && w1.is_writable());
        assert_eq!(r0.host_va(), w0.host_va());
        assert_eq!(r1.host_va(), w1.host_va());
        assert_ne!(r0.host_va(), r1.host_va());

        assert_eq!(
            memory.inline_ram_page(misaligned, false),
            None,
            "misaligned read frame refused"
        );
        assert_eq!(
            memory.inline_ram_page(misaligned, true),
            None,
            "misaligned write frame refused"
        );

        // Non-code data page demoted to stage-2 RO: must be refused for writes
        // solely by stage-2 write permission (is_code_page is false).
        memory
            .stage2_mut()
            .protect_stage2(
                f1.raw(),
                PAGE_SIZE_4K,
                MemPerms {
                    read: true,
                    write: false,
                    exec: false,
                },
            )
            .expect("protect non-code f1 RO");
        assert!(memory.inline_ram_page(f0, false).is_some());
        assert!(memory.inline_ram_page(f1, false).is_some());
        assert!(
            memory.inline_ram_page(f0, true).is_some(),
            "RW f0 still writable"
        );
        assert_eq!(
            memory.inline_ram_page(f1, true),
            None,
            "stage-2 RO non-code f1 must never receive a write loan"
        );

        memory.unmap_frame(frame).expect("unmap");
        memory.unmap_frame(frame).expect("idempotent unmap");
        assert_eq!(memory.code_generation(frame), None);
        assert!(memory.read(addr, &mut readback).is_err());

        memory.map_zero(frame).expect("remap");
        memory.read(addr, &mut readback).expect("read remapped");
        assert_eq!(readback, [0u8; 4]);
        let gen4 = memory.mark_code_page(frame).expect("fresh incarnation");
        assert!(gen4.0 > gen_host.0);
    }

    fn collect_rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read src dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    #[test]
    fn soft_stage2_is_the_only_extent_table_owner_in_crate() {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let src_dir = manifest_dir.join("src");
        let mut files = Vec::new();
        collect_rs_files(&src_dir, &mut files);
        files.sort();
        let mut extent_table_owners = Vec::new();
        for path in files {
            let rel = path
                .strip_prefix(&src_dir)
                .expect("rel")
                .to_string_lossy()
                .into_owned();
            let content = std::fs::read_to_string(&path).expect("read src file");
            let prod = content
                .split(
                    "
#[cfg(test)]
mod tests",
                )
                .next()
                .unwrap_or(&content);
            let code: String = prod
                .lines()
                .map(|l| l.split("//").next().unwrap_or(""))
                .collect::<Vec<_>>()
                .join(
                    "
",
                );
            let count = code.matches("ExtentTable::new(").count();
            if count > 0 {
                extent_table_owners.push((rel.clone(), count));
            }
            let without_id = code.replace("ExtentTableId", "");
            if rel == "facade.rs" {
                assert_eq!(
                    without_id.matches("ExtentTable").count(),
                    4,
                    "facade.rs must reference ExtentTable only in its import, SoftStage2 field, single ExtentTable::new(), and install error text"
                );
            } else {
                assert!(
                    !without_id.contains("ExtentTable"),
                    "{rel} must not reference or alias ExtentTable; SoftStage2 in facade.rs is the sole owner"
                );
            }
        }
        assert_eq!(
            extent_table_owners,
            vec![("facade.rs".to_owned(), 1)],
            "SoftStage2 in facade.rs must be the sole ExtentTable owner"
        );
    }

    /// Production-entry `run_controlled` + real `SoftMemory` witness (#4098 P0-2 & M13):
    /// drives an `inline_memory() == true` executor over real `BlockMemory::read_tlb()`
    /// and `BlockMemory::write_tlb()` across:
    /// 1. Non-zero page offset (`0x128`) PA masking into both read and write planes (M13).
    /// 2. Guest `MSR TTBR0_EL1` + `ISB` address-space switch inside one run without
    ///    `TLBI` (M17 `regime-read` + M18 `regime-write`).
    /// 3. Host stage-1 remap (`DATA_A -> DATA_C`) + stage-2 RO permission downgrade
    ///    between two `run_controlled` calls sharing one `DispatchCache` (M15
    ///    `drop-read` + M16 `drop-write`).
    #[test]
    fn run_controlled_flushes_inline_planes_on_run_end_backing_change_and_regime_switch() {
        use carrick_guest_arch::GuestVa;
        use carrick_mem::arch_sysregs::{
            MAIR_EL1_BOOTSTRAP, SCTLR_EL1_BOOTSTRAP, TCR_EL1_BOOTSTRAP,
        };
        use carrick_softcpu_aarch64::dispatch::{
            AARCH64_RESIDENCY, BlockMemory, Controls, DispatchCache, ExecuteBlock, HandoffRule,
            RunControl, Stop, Tenure, run_controlled,
        };
        use carrick_softcpu_aarch64::handler::{Event, ExclusiveMonitor};
        use carrick_softcpu_aarch64::state::{
            CpuState, ExceptionLevel, ProgramCounter, RegisterValue, Sctlr, StackSelect,
            SystemValue,
        };
        use carrick_softcpu_aarch64::translate::{
            BlockExit, BlockLimits, Terminator, TranslatedBlock,
        };
        use carrick_softcpu_aarch64::{
            Gpr, Instruction, MemoryAddress, MemoryOperation, MemoryRegister, OperandRegister,
        };
        use carrick_softmmu::{SoftTlb, SoftTlbEntry};

        const PAGE: u64 = PAGE_SIZE_4K;
        const CODE: u64 = 0x1_0000;
        const DATA_VA: u64 = 0x2_0000;
        const DATA_OFF: u64 = 0x128;
        const TABLES_A: u64 = 0x4_0000;
        const TABLES_B: u64 = 0x5_0000;
        const DATA_A: u64 = 0x6_0000;
        const DATA_B: u64 = 0x7_0000;
        const DATA_C: u64 = 0x8_0000;

        struct InlineProbeExecutor {
            read_hits: u64,
            write_hits: u64,
        }

        impl ExecuteBlock for InlineProbeExecutor {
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
                        match s.operation {
                            MemoryOperation::Load => {
                                let entry = memory
                                    .read_tlb()
                                    .map_or(SoftTlbEntry::INVALID, |v| v.entry(idx));
                                if (entry.tag & 1) == 0 && entry.tag == va_page {
                                    let host_ptr = entry.translate(GuestVa::new(va)) as *const u64;
                                    // SAFETY: `read_tlb` entry is live for this launch.
                                    let val = unsafe { core::ptr::read_unaligned(host_ptr) };
                                    if let MemoryRegister::Integer { register, .. } = s.register {
                                        cpu.write_operand(register, RegisterValue(val));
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
                                    let host_ptr = entry.translate(GuestVa::new(va)) as *mut u64;
                                    let val = match s.register {
                                        MemoryRegister::Integer { register, .. } => {
                                            cpu.read_operand(register).0
                                        }
                                        _ => return Err("unexpected store reg"),
                                    };
                                    // SAFETY: `write_tlb` entry is live and writable for this launch.
                                    unsafe { core::ptr::write_unaligned(host_ptr, val) };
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

        let put = |mem: &mut SoftMemory, pa: u64, bytes: &[u8]| {
            mem.stage2_mut()
                .write_gpa_bytes(pa, bytes)
                .expect("write fixture bytes");
        };
        let get_u64 = |mem: &mut SoftMemory, pa: u64| -> u64 {
            let mut buf = [0u8; 8];
            mem.read(VirtualAddress(pa), &mut buf).expect("read u64");
            u64::from_le_bytes(buf)
        };
        let set_x = |cpu: &mut CpuState, n: u8, v: u64| {
            cpu.write_operand(OperandRegister::Gpr(Gpr::new(n).unwrap()), RegisterValue(v));
        };
        let get_x = |cpu: &CpuState, n: u8| {
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(n).unwrap()))
                .0
        };

        let mut memory = SoftMemory::new().expect("allocate SoftMemory");
        for pa in [
            TABLES_A,
            TABLES_A + PAGE,
            TABLES_A + 2 * PAGE,
            TABLES_A + 3 * PAGE,
            TABLES_B,
            TABLES_B + PAGE,
            TABLES_B + 2 * PAGE,
            TABLES_B + 3 * PAGE,
            CODE,
            DATA_A,
            DATA_B,
            DATA_C,
        ] {
            memory.map_zero(FrameGpa::new(pa)).expect("map page");
        }
        let table = |next: u64| next | 0b11;
        let leaf = |pa: u64| pa | (1 << 10) | (0b11 << 8) | 0b11;
        for (root, data_pa) in [(TABLES_A, DATA_A), (TABLES_B, DATA_B)] {
            put(&mut memory, root, &table(root + PAGE).to_le_bytes());
            put(
                &mut memory,
                root + PAGE,
                &table(root + 2 * PAGE).to_le_bytes(),
            );
            put(
                &mut memory,
                root + 2 * PAGE,
                &table(root + 3 * PAGE).to_le_bytes(),
            );
            let l3 = root + 3 * PAGE;
            put(
                &mut memory,
                l3 + 8 * (CODE / PAGE),
                &leaf(CODE).to_le_bytes(),
            );
            put(
                &mut memory,
                l3 + 8 * (DATA_VA / PAGE),
                &leaf(data_pa).to_le_bytes(),
            );
            put(&mut memory, l3 + 8 * (l3 / PAGE), &leaf(l3).to_le_bytes());
        }

        // Program 1: warm read+write at non-zero offset DATA_OFF (0x128), hit
        // both inline once (proves PA masking installed page-aligned frames),
        // then switch TTBR0_EL1 to TABLES_B + ISB and read+write DATA_VA again.
        let prog1: [u32; 9] = [
            0xf940_0144, // ldr x4, [x10]  (cold -> populates inline_read)
            0xf900_0145, // str x5, [x10]  (cold -> populates inline_write)
            0xf940_0148, // ldr x8, [x10]  (hot -> MUST hit inline_read)
            0xf900_0145, // str x5, [x10]  (hot -> MUST hit inline_write)
            0xd518_2002, // msr ttbr0_el1, x2 (switch to TABLES_B)
            0xd503_3fdf, // isb
            0xf940_0146, // ldr x6, [x10]  (MUST read DATA_B, not stale DATA_A)
            0xf900_0147, // str x7, [x10]  (MUST write DATA_B, not clobber DATA_A)
            0xd400_0042, // hvc #2
        ];
        for (idx, word) in prog1.into_iter().enumerate() {
            put(&mut memory, CODE + 4 * idx as u64, &word.to_le_bytes());
        }
        // Program 2: read + write + hvc #2 (tests run-end drop flush across remap + RO).
        let prog2: [u32; 3] = [
            0xf940_0144, // ldr x4, [x10]
            0xf900_0145, // str x5, [x10]
            0xd400_0042, // hvc #2
        ];
        for (idx, word) in prog2.into_iter().enumerate() {
            put(
                &mut memory,
                CODE + 0x100 + 4 * idx as u64,
                &word.to_le_bytes(),
            );
        }
        // Program 3: warm read+write on DATA_A, remap L3 PTE to DATA_B, issue
        // TLBI VMALLE1 + DSB ISH + ISB, then read+write DATA_VA (tests both
        // read and write inline TLB flush on TLBI independently of regime sync).
        let prog3: [u32; 9] = [
            0xf940_0144, // ldr x4, [x10]  (cold -> populates inline_read -> DATA_A)
            0xf900_0145, // str x5, [x10]  (cold -> populates inline_write -> DATA_A)
            0xf900_018b, // str x11, [x12] (remap DATA_VA L3 PTE -> DATA_B)
            0xd508_871f, // tlbi vmalle1
            0xd503_3b9f, // dsb ish
            0xd503_3fdf, // isb
            0xf940_0146, // ldr x6, [x10]  (MUST observe DATA_B, not stale DATA_A)
            0xf900_0147, // str x7, [x10]  (MUST update DATA_B, not clobber DATA_A)
            0xd400_0042, // hvc #2
        ];
        for (idx, word) in prog3.into_iter().enumerate() {
            put(
                &mut memory,
                CODE + 0x200 + 4 * idx as u64,
                &word.to_le_bytes(),
            );
        }

        put(
            &mut memory,
            DATA_A + DATA_OFF,
            &0xaaaa_1111_2222_3333u64.to_le_bytes(),
        );
        put(
            &mut memory,
            DATA_B + DATA_OFF,
            &0xbbbb_4444_5555_6666u64.to_le_bytes(),
        );
        put(
            &mut memory,
            DATA_C + DATA_OFF,
            &0xfeed_face_cafe_beefu64.to_le_bytes(),
        );

        let mut cpu = CpuState::default();
        cpu.pstate.el = ExceptionLevel::El1;
        cpu.pstate.sp = StackSelect::El1;
        cpu.pc = ProgramCounter(CODE);
        cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
        cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
        cpu.named.ttbr0 = SystemValue(TABLES_A);
        cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);
        set_x(&mut cpu, 2, TABLES_B);
        set_x(&mut cpu, 5, 0x5555_aaaa_0000_0001);
        set_x(&mut cpu, 7, 0x7777_bbbb_0000_0002);
        set_x(&mut cpu, 10, DATA_VA + DATA_OFF);

        let mut monitor = ExclusiveMonitor::default();
        let mut exec = InlineProbeExecutor {
            read_hits: 0,
            write_hits: 0,
        };
        let mut cache = DispatchCache::new(AARCH64_RESIDENCY);
        let control = RunControl::default();
        let mut tenure = Tenure::new(HandoffRule::DEFAULT);

        let r1 = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            64,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert!(matches!(
            r1.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        assert!(
            exec.read_hits >= 1 && exec.write_hits >= 1,
            "non-zero page offset read/write must install page-aligned frame into inline_read and inline_write (hits r={} w={})",
            exec.read_hits,
            exec.write_hits
        );
        assert_eq!(get_x(&cpu, 4), 0xaaaa_1111_2222_3333);
        assert_eq!(get_x(&cpu, 8), 0x5555_aaaa_0000_0001);
        assert_eq!(
            get_x(&cpu, 6),
            0xbbbb_4444_5555_6666,
            "post-TTBR0 load must observe TABLES_B (regime-read flush)"
        );
        assert_eq!(
            get_u64(&mut memory, DATA_A + DATA_OFF),
            0x5555_aaaa_0000_0001,
            "post-TTBR0 store must NOT clobber DATA_A (regime-write flush)"
        );
        assert_eq!(
            get_u64(&mut memory, DATA_B + DATA_OFF),
            0x7777_bbbb_0000_0002,
            "post-TTBR0 store must update DATA_B (regime-write flush)"
        );

        // Part 1b (#4098 Astra P0-4): TLBI VMALLE1 inside a single run must
        // independently flush BOTH inline_read and inline_write without relying
        // on regime-sync reset.
        put(
            &mut memory,
            DATA_A + DATA_OFF,
            &0xaaaa_1111_2222_3333u64.to_le_bytes(),
        );
        put(
            &mut memory,
            DATA_B + DATA_OFF,
            &0xbbbb_8888_9999_0000u64.to_le_bytes(),
        );
        cpu.named.ttbr0 = SystemValue(TABLES_A);
        cpu.pc = ProgramCounter(CODE + 0x200);
        set_x(&mut cpu, 4, 0);
        set_x(&mut cpu, 5, 0x3333_cccc_0000_0003);
        set_x(&mut cpu, 6, 0);
        set_x(&mut cpu, 7, 0x4444_dddd_0000_0004);
        set_x(&mut cpu, 11, leaf(DATA_B));
        set_x(&mut cpu, 12, TABLES_A + 3 * PAGE + 8 * (DATA_VA / PAGE));
        let r_tlbi = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            64,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert!(matches!(
            r_tlbi.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        assert_eq!(
            get_x(&cpu, 6),
            0xbbbb_8888_9999_0000,
            "post-TLBI load must observe remapped DATA_B (tlbi-read flush)"
        );
        assert_eq!(
            get_u64(&mut memory, DATA_A + DATA_OFF),
            0x3333_cccc_0000_0003,
            "post-TLBI store must NOT clobber old DATA_A (tlbi-write flush)"
        );
        assert_eq!(
            get_u64(&mut memory, DATA_B + DATA_OFF),
            0x4444_dddd_0000_0004,
            "post-TLBI store must update remapped DATA_B (tlbi-write flush)"
        );
        // Restore TABLES_A mapping to DATA_A before Part 2 and record the
        // architectural TLB maintenance so persistent PhysicalTlb invalidates.
        put(
            &mut memory,
            TABLES_A + 3 * PAGE + 8 * (DATA_VA / PAGE),
            &leaf(DATA_A).to_le_bytes(),
        );
        memory.record_tlbi();

        // Part 2a: populate BOTH read and write planes for DATA_VA -> DATA_A under TABLES_A.
        cpu.named.ttbr0 = SystemValue(TABLES_A);
        cpu.pc = ProgramCounter(CODE + 0x100);
        set_x(&mut cpu, 5, 0x1234_5678_9abc_def0);
        let r2a = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            64,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert!(matches!(
            r2a.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        assert!(
            cache.inline_read_is_empty(),
            "run_controlled must flush inline_read before returning (drop-read flush)"
        );
        assert!(
            cache.inline_write_is_empty(),
            "run_controlled must flush inline_write before returning (drop-write flush)"
        );
        assert_eq!(
            get_u64(&mut memory, DATA_A + DATA_OFF),
            0x1234_5678_9abc_def0
        );

        // Between runs (same DispatchCache, same TTBR0): remap DATA_VA -> DATA_C
        // and protect DATA_C stage-2 RO.
        put(
            &mut memory,
            TABLES_A + 3 * PAGE + 8 * (DATA_VA / PAGE),
            &leaf(DATA_C).to_le_bytes(),
        );
        memory
            .stage2_mut()
            .protect_stage2(
                DATA_C,
                PAGE,
                MemPerms {
                    read: true,
                    write: false,
                    exec: false,
                },
            )
            .expect("protect DATA_C RO");

        cpu.pc = ProgramCounter(CODE + 0x100);
        set_x(&mut cpu, 4, 0);
        set_x(&mut cpu, 5, 0xbad0_0bad_0bad_0bad);
        let r2b = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            64,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert!(
            matches!(
                r2b.stop,
                Stop::Event {
                    event: Event::MemoryFault(_),
                    ..
                }
            ),
            "RO write after run-end remap/protect must fault through handler (drop-write flush), got {:?}",
            r2b.stop
        );
        assert_eq!(
            get_x(&cpu, 4),
            0xfeed_face_cafe_beef,
            "load after run-end remap must observe DATA_C (drop-read flush)"
        );
        assert_eq!(
            get_u64(&mut memory, DATA_A + DATA_OFF),
            0x1234_5678_9abc_def0,
            "stale inline write must NOT mutate DATA_A (drop-write flush)"
        );
        assert_eq!(
            get_u64(&mut memory, DATA_C + DATA_OFF),
            0xfeed_face_cafe_beef,
            "RO DATA_C must remain unchanged"
        );
    }

    /// Production-entry consumer-side permission witness (#4098 P0-1): wraps
    /// `SoftMemory` in a buggy provider that ignores `writable == true` and
    /// hands back a read-only `InlineRamPage`. Drives real `run_controlled`
    /// and proves `InlineWriteLease` STILL refuses to install the read-only
    /// loan into `BlockMemory::write_tlb()`, while `read_tlb()` succeeds.
    #[test]
    fn run_controlled_refuses_read_only_inline_ram_page_from_buggy_provider() {
        use carrick_guest_arch::GuestVa;
        use carrick_mem::arch_sysregs::{
            MAIR_EL1_BOOTSTRAP, SCTLR_EL1_BOOTSTRAP, TCR_EL1_BOOTSTRAP,
        };
        use carrick_softcpu_aarch64::dispatch::{
            AARCH64_RESIDENCY, BlockMemory, Controls, DispatchCache, ExecuteBlock, HandoffRule,
            RunControl, Stop, Tenure, run_controlled,
        };
        use carrick_softcpu_aarch64::handler::{
            CodeGeneration, Event, ExclusiveMonitor, InlineRunMemory, MemoryFault,
        };
        use carrick_softcpu_aarch64::state::{
            CpuState, ExceptionLevel, ProgramCounter, RegisterValue, Sctlr, StackSelect,
            SystemValue,
        };
        use carrick_softcpu_aarch64::translate::{BlockLimits, Terminator, TranslatedBlock};
        use carrick_softcpu_aarch64::{Gpr, OperandRegister};
        use carrick_softmmu::{ExtentTableId, InlineRamPage, SoftTlb, SoftTlbEntry};

        const PAGE: u64 = PAGE_SIZE_4K;
        const CODE: u64 = 0x1_0000;
        const DATA_VA: u64 = 0x2_0000;
        const TABLES: u64 = 0x4_0000;
        const DATA_PA: u64 = 0x6_0000;

        struct BuggyRunView<'a, 'run>(&'a mut (dyn InlineRunMemory<'run> + 'a));
        impl<'run> InlineRunMemory<'run> for BuggyRunView<'_, 'run> {
            fn stage1_is_local(&self) -> bool {
                self.0.stage1_is_local()
            }
            fn code_cache_domain(&self) -> Option<ExtentTableId> {
                self.0.code_cache_domain()
            }
            fn read(&mut self, a: VirtualAddress, b: &mut [u8]) -> Result<(), MemoryFault> {
                self.0.read(a, b)
            }
            fn fetch(&mut self, a: VirtualAddress, b: &mut [u8]) -> Result<(), MemoryFault> {
                self.0.fetch(a, b)
            }
            fn write(&mut self, a: VirtualAddress, b: &[u8]) -> Result<(), MemoryFault> {
                self.0.write(a, b)
            }
            fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
                self.0.code_generation(frame)
            }
            fn invalidate_code_frame(&mut self, frame: FrameGpa) -> Result<bool, MemoryFault> {
                self.0.invalidate_code_frame(frame)
            }
            fn record_stage1_walk(&mut self) {
                self.0.record_stage1_walk();
            }
            fn inline_ram_page_for_run(
                &self,
                frame: FrameGpa,
                _writable: bool,
            ) -> Option<InlineRamPage<'run>> {
                // Deliberately ignore `_writable == true` and always return a read-only loan!
                self.0.inline_ram_page_for_run(frame, false)
            }
        }

        struct BuggyProvider(SoftMemory);
        impl GuestMemory for BuggyProvider {
            fn stage1_is_local(&self) -> bool {
                self.0.stage1_is_local()
            }
            fn code_cache_domain(&self) -> Option<ExtentTableId> {
                self.0.code_cache_domain()
            }
            fn read(&mut self, a: VirtualAddress, b: &mut [u8]) -> Result<(), MemoryFault> {
                self.0.read(a, b)
            }
            fn fetch(&mut self, a: VirtualAddress, b: &mut [u8]) -> Result<(), MemoryFault> {
                self.0.fetch(a, b)
            }
            fn write(&mut self, a: VirtualAddress, b: &[u8]) -> Result<(), MemoryFault> {
                self.0.write(a, b)
            }
            fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
                self.0.code_generation(frame)
            }
            fn mark_code_page(&mut self, frame: FrameGpa) -> Option<CodeGeneration> {
                self.0.mark_code_page(frame)
            }
            fn inline_ram_page(
                &self,
                frame: FrameGpa,
                _writable: bool,
            ) -> Option<InlineRamPage<'_>> {
                // Deliberately ignore `_writable == true` and always return a read-only loan!
                self.0.inline_ram_page(frame, false)
            }
            fn enter_inline_run<R>(
                &mut self,
                f: impl for<'a, 'run> FnOnce(&'a mut (dyn InlineRunMemory<'run> + 'a)) -> R,
            ) -> R {
                self.0.enter_inline_run(|view| {
                    let mut buggy = BuggyRunView(view);
                    f(&mut buggy)
                })
            }
        }

        struct ObservingExecutor {
            saw_read_valid: bool,
            saw_write_valid: bool,
        }
        impl ExecuteBlock for ObservingExecutor {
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
                _cpu: &mut CpuState,
                memory: BlockMemory<'_>,
            ) -> Result<usize, Self::Error> {
                let idx = SoftTlb::index_for(GuestVa::new(DATA_VA));
                if memory
                    .read_tlb()
                    .is_some_and(|v| v.entry(idx) != SoftTlbEntry::INVALID)
                {
                    self.saw_read_valid = true;
                }
                if memory
                    .write_tlb()
                    .is_some_and(|v| v.entry(idx) != SoftTlbEntry::INVALID)
                {
                    self.saw_write_valid = true;
                }
                // Force every memory instruction to exit to the handler so
                // `translate_stage1` runs for both `ldr` and `str`.
                if let Some((exit_idx, _)) = block.exits().iter().enumerate().find(|(_, e)| {
                    matches!(e, carrick_softcpu_aarch64::translate::BlockExit::Handler(_))
                }) {
                    return Ok(exit_idx);
                }
                match block.terminator() {
                    Terminator::Handler(e) | Terminator::Jump(e) | Terminator::Fallthrough(e) => {
                        Ok(e)
                    }
                    Terminator::Conditional { .. } => Err("unexpected conditional"),
                }
            }
        }

        let mut memory = SoftMemory::new().expect("allocate SoftMemory");
        for pa in [
            TABLES,
            TABLES + PAGE,
            TABLES + 2 * PAGE,
            TABLES + 3 * PAGE,
            CODE,
            DATA_PA,
        ] {
            memory.map_zero(FrameGpa::new(pa)).expect("map page");
        }
        let table = |next: u64| next | 0b11;
        let leaf = |pa: u64| pa | (1 << 10) | (0b11 << 8) | 0b11;
        let put = |mem: &mut SoftMemory, pa: u64, bytes: &[u8]| {
            mem.stage2_mut()
                .write_gpa_bytes(pa, bytes)
                .expect("write bytes");
        };
        put(&mut memory, TABLES, &table(TABLES + PAGE).to_le_bytes());
        put(
            &mut memory,
            TABLES + PAGE,
            &table(TABLES + 2 * PAGE).to_le_bytes(),
        );
        put(
            &mut memory,
            TABLES + 2 * PAGE,
            &table(TABLES + 3 * PAGE).to_le_bytes(),
        );
        let l3 = TABLES + 3 * PAGE;
        put(
            &mut memory,
            l3 + 8 * (CODE / PAGE),
            &leaf(CODE).to_le_bytes(),
        );
        put(
            &mut memory,
            l3 + 8 * (DATA_VA / PAGE),
            &leaf(DATA_PA).to_le_bytes(),
        );
        // `ldr x4, [x10]; str x5, [x10]; str x5, [x10]; hvc #2`
        // The second `str` ensures the post-write block has `has_inline_memory()`
        // so `ObservingExecutor` inspects `BlockMemory::write_tlb()` after
        // `translate_stage1(..., Write)` runs.
        for (idx, word) in [0xf940_0144u32, 0xf900_0145, 0xf900_0145, 0xd400_0042]
            .into_iter()
            .enumerate()
        {
            put(&mut memory, CODE + 4 * idx as u64, &word.to_le_bytes());
        }

        let mut buggy = BuggyProvider(memory);
        let mut cpu = CpuState::default();
        cpu.pstate.el = ExceptionLevel::El1;
        cpu.pstate.sp = StackSelect::El1;
        cpu.pc = ProgramCounter(CODE);
        cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
        cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
        cpu.named.ttbr0 = SystemValue(TABLES);
        cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);
        cpu.write_operand(
            OperandRegister::Gpr(Gpr::new(10).unwrap()),
            RegisterValue(DATA_VA + 0x128),
        );

        let mut monitor = ExclusiveMonitor::default();
        let mut exec = ObservingExecutor {
            saw_read_valid: false,
            saw_write_valid: false,
        };
        let mut cache = DispatchCache::new(AARCH64_RESIDENCY);
        let control = RunControl::default();
        let mut tenure = Tenure::new(HandoffRule::DEFAULT);
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut buggy,
            &mut exec,
            BlockLimits::default(),
            64,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert!(matches!(
            report.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        assert!(
            exec.saw_read_valid,
            "read-only InlineRamPage must populate read_tlb"
        );
        assert!(
            !exec.saw_write_valid,
            "read-only InlineRamPage must NEVER populate write_tlb even from a buggy provider"
        );
    }

    /// Production `run_controlled` witness for Daybreak P0-1 (#4098):
    /// A guest writes an instruction (`hvc #2`) into an initially non-code RWX
    /// page `TARGET` (populating the inline write TLB for `TARGET`), then jumps
    /// to `TARGET`. Because `InlineRunMemory<'run>` exposes no `mark_code_page`,
    /// `run_controlled` exits `enter_inline_run` (dropping and flushing the
    /// inline write lease), marks `TARGET` as code, and re-enters. When the
    /// block at `TARGET` launches, the write TLB entry for `TARGET` MUST be
    /// INVALID and `TARGET` must be code-tracked so subsequent writes invalidate
    /// its code generation.
    #[test]
    fn run_controlled_flushes_inline_write_tlb_before_marking_rwx_frame_as_code() {
        use carrick_guest_arch::GuestVa;
        use carrick_mem::arch_sysregs::{
            MAIR_EL1_BOOTSTRAP, SCTLR_EL1_BOOTSTRAP, TCR_EL1_BOOTSTRAP,
        };
        use carrick_softcpu_aarch64::dispatch::{
            AARCH64_RESIDENCY, BlockMemory, Controls, DispatchCache, ExecuteBlock, HandoffRule,
            RunControl, Stop, Tenure, run_controlled,
        };
        use carrick_softcpu_aarch64::handler::{Event, ExclusiveMonitor};
        use carrick_softcpu_aarch64::state::{
            CpuState, ExceptionLevel, ProgramCounter, RegisterValue, Sctlr, StackSelect,
            SystemValue,
        };
        use carrick_softcpu_aarch64::translate::{BlockLimits, Terminator, TranslatedBlock};
        use carrick_softcpu_aarch64::{Gpr, OperandRegister};
        use carrick_softmmu::{SoftTlb, SoftTlbEntry};

        const PAGE: u64 = PAGE_SIZE_4K;
        const CODE: u64 = 0x1_0000;
        const CODE2: u64 = 0x1_1000;
        const TARGET: u64 = 0x2_0000;
        const TABLES: u64 = 0x4_0000;
        const HVC_DONE: u32 = 0xd400_0042; // hvc #2

        struct TargetObservingExecutor {
            saw_target_write_valid_before_jump: bool,
            saw_write_tlb_at_target: bool,
            saw_target_write_valid_at_target: bool,
            entered_target: bool,
        }
        impl ExecuteBlock for TargetObservingExecutor {
            type Error = &'static str;
            type Code = ();
            fn retain_blocks(&self) -> bool {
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
                _: &TranslatedBlock,
                _: &Self::Code,
                _: &mut CpuState,
            ) -> Result<usize, Self::Error> {
                unreachable!("execute_with_memory is overridden")
            }
            fn execute_with_memory(
                &mut self,
                block: &TranslatedBlock,
                _: &Self::Code,
                cpu: &mut CpuState,
                memory: BlockMemory<'_>,
            ) -> Result<usize, Self::Error> {
                let idx = SoftTlb::index_for(GuestVa::new(TARGET));
                let write_tlb = memory.write_tlb();
                let write_valid = write_tlb.is_some_and(|v| v.entry(idx) != SoftTlbEntry::INVALID);
                if cpu.pc.0 == CODE2 {
                    self.saw_target_write_valid_before_jump |= write_valid;
                } else if cpu.pc.0 == TARGET {
                    self.entered_target = true;
                    self.saw_write_tlb_at_target |= write_tlb.is_some();
                    self.saw_target_write_valid_at_target |= write_valid;
                }
                if let Some((exit_idx, _)) = block.exits().iter().enumerate().find(|(_, e)| {
                    matches!(e, carrick_softcpu_aarch64::translate::BlockExit::Handler(_))
                }) {
                    return Ok(exit_idx);
                }
                match block.terminator() {
                    Terminator::Handler(e) | Terminator::Jump(e) | Terminator::Fallthrough(e) => {
                        Ok(e)
                    }
                    Terminator::Conditional { .. } => Err("unexpected conditional"),
                }
            }
        }

        let mut memory = SoftMemory::new().expect("allocate SoftMemory");
        for pa in [
            TABLES,
            TABLES + PAGE,
            TABLES + 2 * PAGE,
            TABLES + 3 * PAGE,
            CODE,
            CODE2,
            TARGET,
        ] {
            memory.map_zero(FrameGpa::new(pa)).expect("map page");
        }
        let table = |next: u64| next | 0b11;
        let leaf = |pa: u64| pa | (1 << 10) | (0b11 << 8) | 0b11;
        let put = |mem: &mut SoftMemory, pa: u64, bytes: &[u8]| {
            mem.stage2_mut()
                .write_gpa_bytes(pa, bytes)
                .expect("write bytes");
        };
        put(&mut memory, TABLES, &table(TABLES + PAGE).to_le_bytes());
        put(
            &mut memory,
            TABLES + PAGE,
            &table(TABLES + 2 * PAGE).to_le_bytes(),
        );
        put(
            &mut memory,
            TABLES + 2 * PAGE,
            &table(TABLES + 3 * PAGE).to_le_bytes(),
        );
        let l3 = TABLES + 3 * PAGE;
        put(
            &mut memory,
            l3 + 8 * (CODE / PAGE),
            &leaf(CODE).to_le_bytes(),
        );
        put(
            &mut memory,
            l3 + 8 * (CODE2 / PAGE),
            &leaf(CODE2).to_le_bytes(),
        );
        put(
            &mut memory,
            l3 + 8 * (TARGET / PAGE),
            &leaf(TARGET).to_le_bytes(),
        );
        // Program at CODE (already code-tracked):
        //   0x00: str x4, [x10]   (writes [ldr w6, [x10]; hvc #2] into non-code RWX TARGET -> populates write TLB)
        //   0x04: b CODE2         (+0xffc -> 0x1_1000, another already-code-tracked page; must NOT flush write TLB)
        // At CODE2 (already code-tracked):
        //   0x00: ldr w5, [x10]   (has_inline_memory() == true -> observes write TLB still populated for TARGET)
        //   0x04: br x10          (jumps to untracked RWX TARGET)
        // At TARGET (0x2_0000):
        //   0x00: ldr w6, [x10]   (RunStep::MarkCodePage(TARGET) drops & flushes write TLB, marks TARGET as code;
        //                          has_inline_memory() == true -> observes write_tlb.is_some() with TARGET INVALID)
        //   0x04: hvc #2
        const LDR_W6_X10: u32 = 0xb940_0146;
        let target_pair: u64 = u64::from(LDR_W6_X10) | (u64::from(HVC_DONE) << 32);
        let prog_code: [u32; 2] = [
            0xf900_0144, // str x4, [x10]
            0x1400_03ff, // b +0xffc (CODE2)
        ];
        for (i, w) in prog_code.into_iter().enumerate() {
            put(&mut memory, CODE + 4 * i as u64, &w.to_le_bytes());
        }
        let prog_code2: [u32; 2] = [
            0xb940_0145, // ldr w5, [x10]
            0xd61f_0140, // br x10
        ];
        for (i, w) in prog_code2.into_iter().enumerate() {
            put(&mut memory, CODE2 + 4 * i as u64, &w.to_le_bytes());
        }

        let mut cpu = CpuState::default();
        cpu.pstate.el = ExceptionLevel::El1;
        cpu.pstate.sp = StackSelect::El1;
        cpu.pc = ProgramCounter(CODE);
        cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
        cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
        cpu.named.ttbr0 = SystemValue(TABLES);
        cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);
        cpu.write_operand(
            OperandRegister::Gpr(Gpr::new(4).unwrap()),
            RegisterValue(target_pair),
        );
        cpu.write_operand(
            OperandRegister::Gpr(Gpr::new(10).unwrap()),
            RegisterValue(TARGET),
        );

        // Pre-mark CODE and CODE2 so both are already code-tracked before the
        // run while TARGET starts as non-code writable RAM.
        assert!(
            memory.mark_code_page(FrameGpa::new(CODE)).is_some(),
            "CODE must be markable as code"
        );
        assert!(
            memory.mark_code_page(FrameGpa::new(CODE2)).is_some(),
            "CODE2 must be markable as code"
        );
        assert!(
            memory.code_generation(FrameGpa::new(TARGET)).is_none(),
            "TARGET must start as non-code writable RAM"
        );
        let mut monitor = ExclusiveMonitor::default();
        let mut exec = TargetObservingExecutor {
            saw_target_write_valid_before_jump: false,
            saw_write_tlb_at_target: false,
            saw_target_write_valid_at_target: false,
            entered_target: false,
        };
        let mut cache = DispatchCache::new(AARCH64_RESIDENCY);
        let control = RunControl::default();
        let mut tenure = Tenure::new(HandoffRule::DEFAULT);
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            64,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert!(matches!(
            report.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        assert!(
            exec.saw_target_write_valid_before_jump,
            "control: store to non-code RWX TARGET must populate inline write TLB before jump"
        );
        assert!(exec.entered_target, "guest must execute TARGET block");
        assert!(
            memory.code_generation(FrameGpa::new(TARGET)).is_some(),
            "TARGET must be code-tracked after RunStep::MarkCodePage"
        );
        assert!(
            exec.saw_write_tlb_at_target,
            "control: TARGET block must receive active write_tlb view (not None)"
        );
        assert!(
            !exec.saw_target_write_valid_at_target,
            "marking TARGET as code must drop/flush inline write TLB before executing TARGET"
        );
        assert!(
            memory
                .inline_ram_page(FrameGpa::new(TARGET), true)
                .is_none(),
            "code-tracked TARGET must refuse subsequent writable loans"
        );
    }

    /// Production `run_controlled` + `SoftMemory` (`SoftStage2` +
    /// `SoftStage2RunView` + `MeasuredMemory` + `handler::execute`) concurrency
    /// witness for #4164:
    ///
    /// End-to-end production-entry (`run_controlled` -> `SoftStage2RunView` ->
    /// `MeasuredMemory` -> `handler::execute` -> `SoftStage2`) witnesses for
    /// both coherency domains (#4168 round 19):
    ///
    /// 1. `GuestExclusive`: live two-thread A->B->A peer write invalidates
    ///    `STLXR` (`status = 1`).
    /// 2. `GuestExclusive`: live two-thread same-granule different-word (`+56`)
    ///    peer write invalidates `STLXR` (`status = 1`), while a
    ///    different-granule (`+64`) peer write still allows `STLXR`
    ///    (`status = 0`).
    /// 3. `GuestExclusive`: concurrent 64-bit `LDAXR`/`STLXR` increment loop
    ///    against a coherent peer thread loses zero updates.
    /// 4. `GuestExclusive`: concurrent 128-bit `LDAXP`/`STLXP` pair loop (split
    ///    into two 64-bit ops under the granule lock — zero `AtomicU128`, zero
    ///    mixed-size overlap) against a coherent 64-bit peer updating the upper
    ///    word loses zero updates.
    /// 5. `HostSharedAbi` (`ZoneTables` / `EL1_REGION_BASE` model): concurrent
    ///    64-bit LSE `CASAL X`, 32-bit LSE `CASAL W`, and 64-bit `LDADDAL X`
    ///    loops against a raw host thread executing plain `AtomicU64` /
    ///    `AtomicU32` (same width, no granule lock) lose zero updates.
    /// 6. `HostSharedAbi` negative refusal: `LDAXR`/`STLXR` and `LDAXP`/`STLXP`
    ///    against a `HostSharedAbi` window fail closed (`status = 1`, memory
    ///    unchanged).
    /// 7. Stage-2 permissions: read-only stage-2 page refuses `STLXR`,
    ///    `LDADDAL`, and `CASAL` with `Stage2AbortReason::PermissionDenied`
    ///    without mutating memory.
    /// 8. Code-tracked page invalidation: advances `code_epoch` on `STLXR` and
    ///    `CASAL`, while a failed `STLXR` does not mutate memory.
    #[test]
    fn soft_stage2_atomics_are_coherent_against_concurrent_host_peer() {
        use carrick_mem::arch_sysregs::{
            MAIR_EL1_BOOTSTRAP, SCTLR_EL1_BOOTSTRAP, TCR_EL1_BOOTSTRAP,
        };
        use carrick_softcpu_aarch64::dispatch::{
            AARCH64_RESIDENCY, BlockMemory, Controls, DispatchCache, ExecuteBlock, HandoffRule,
            RunControl, Stop, Tenure, run_controlled,
        };
        use carrick_softcpu_aarch64::handler::{Event, ExclusiveMonitor};
        use carrick_softcpu_aarch64::state::{
            CpuState, ExceptionLevel, ProgramCounter, RegisterValue, Sctlr, StackSelect,
            SystemValue,
        };
        use carrick_softcpu_aarch64::translate::{
            BlockExit, BlockLimits, Terminator, TranslatedBlock,
        };
        use carrick_softcpu_aarch64::{Gpr, OperandRegister};
        use std::ptr::NonNull;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

        const PAGE: u64 = PAGE_SIZE_4K;
        const CODE: u64 = 0x1_0000;
        const DATA: u64 = 0x2_0000;
        const RO_DATA: u64 = 0x3_0000;
        const TABLES: u64 = 0x4_0000;
        const HOST_SHARED: u64 = 0x5_0000;
        const DATA2: u64 = 0x6_0000;
        const DATA2_ALIAS: u64 = DATA2 + 0x1_0000;
        const HVC_DONE: u32 = 0xd400_0042; // hvc #2
        const ITERS: u64 = 40_000;

        /// Minimal block executor running only non-memory ALU/branch prefix
        /// instructions (`ADD`, `SUBS`, `SUB`, `MOV`, `CBNZ`) while routing
        /// every `LDAXR`/`STLXR`/`LDAXP`/`STLXP`/`CASAL`/`LDADDAL`/`HVC`
        /// through the real production `dispatch::run_controlled` ->
        /// `SoftStage2RunView` -> `MeasuredMemory` -> `handler::execute` path.
        struct AtomicLoopExecutor;
        impl ExecuteBlock for AtomicLoopExecutor {
            type Error = &'static str;
            type Code = ();
            fn retain_blocks(&self) -> bool {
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
                _: &Self::Code,
                cpu: &mut CpuState,
            ) -> Result<usize, Self::Error> {
                for insn in block.guest().instructions() {
                    let w = insn.word();
                    // ADD Xd, Xn, #imm12 (sf=1, op=0, S=0, sh=0)
                    if (w & 0xffc0_0000) == 0x9100_0000 {
                        let rd = (w & 31) as u8;
                        let rn = ((w >> 5) & 31) as u8;
                        let imm = u64::from((w >> 10) & 0xfff);
                        let v = cpu
                            .read_operand(OperandRegister::Gpr(Gpr::new(rn).unwrap()))
                            .0;
                        cpu.write_operand(
                            OperandRegister::Gpr(Gpr::new(rd).unwrap()),
                            RegisterValue(v.wrapping_add(imm)),
                        );
                    // SUBS Xd, Xn, #imm12 (sf=1, op=1, S=1, sh=0)
                    } else if (w & 0xffc0_0000) == 0xf100_0000 {
                        let rd = (w & 31) as u8;
                        let rn = ((w >> 5) & 31) as u8;
                        let imm = u64::from((w >> 10) & 0xfff);
                        let v = cpu
                            .read_operand(OperandRegister::Gpr(Gpr::new(rn).unwrap()))
                            .0;
                        cpu.write_operand(
                            OperandRegister::Gpr(Gpr::new(rd).unwrap()),
                            RegisterValue(v.wrapping_sub(imm)),
                        );
                    // MOV Xd, Xm (`ORR Xd, XZR, Xm`: 0xaa00_03e0)
                    } else if (w & 0xffe0_ffe0) == 0xaa00_03e0 {
                        let rd = (w & 31) as u8;
                        let rm = ((w >> 16) & 31) as u8;
                        let v = cpu
                            .read_operand(OperandRegister::Gpr(Gpr::new(rm).unwrap()))
                            .0;
                        cpu.write_operand(
                            OperandRegister::Gpr(Gpr::new(rd).unwrap()),
                            RegisterValue(v),
                        );
                    // SUB Xd, Xn, Xm (shifted register, shift=0: 0xcb00_0000)
                    } else if (w & 0xffe0_fc00) == 0xcb00_0000 {
                        let rd = (w & 31) as u8;
                        let rn = ((w >> 5) & 31) as u8;
                        let rm = ((w >> 16) & 31) as u8;
                        let lhs = cpu
                            .read_operand(OperandRegister::Gpr(Gpr::new(rn).unwrap()))
                            .0;
                        let rhs = cpu
                            .read_operand(OperandRegister::Gpr(Gpr::new(rm).unwrap()))
                            .0;
                        cpu.write_operand(
                            OperandRegister::Gpr(Gpr::new(rd).unwrap()),
                            RegisterValue(lhs.wrapping_sub(rhs)),
                        );
                    // CBNZ Wt/Xt, label
                    } else if (w & 0x7f00_0000) == 0x3500_0000 {
                        let sf = (w >> 31) != 0;
                        let rt = (w & 31) as u8;
                        let raw = cpu
                            .read_operand(OperandRegister::Gpr(Gpr::new(rt).unwrap()))
                            .0;
                        let val = if sf { raw } else { raw & 0xffff_ffff };
                        let taken = val != 0;
                        return block
                            .exits()
                            .iter()
                            .position(|e| match (taken, e) {
                                (true, BlockExit::Continue(target)) => {
                                    target.0 != insn.pc().0.wrapping_add(4)
                                }
                                (false, BlockExit::Continue(target)) => {
                                    target.0 == insn.pc().0.wrapping_add(4)
                                }
                                _ => false,
                            })
                            .ok_or("cbnz exit missing");
                    }
                }
                match block.terminator() {
                    Terminator::Handler(_) => block
                        .exits()
                        .iter()
                        .position(|e| matches!(e, BlockExit::Handler(_)))
                        .ok_or("handler exit missing"),
                    _ => Ok(0),
                }
            }
            fn execute_with_memory(
                &mut self,
                block: &TranslatedBlock,
                code: &Self::Code,
                cpu: &mut CpuState,
                _memory: BlockMemory<'_>,
            ) -> Result<usize, Self::Error> {
                self.execute(block, code, cpu)
            }
        }

        #[repr(C, align(4096))]
        struct HostSharedPage([u8; PAGE as usize]);

        let mut host_shared_backing = Box::new(HostSharedPage([0u8; PAGE as usize]));
        let host_shared_ptr = NonNull::new(host_shared_backing.0.as_mut_ptr()).unwrap();
        let host_shared_addr = host_shared_ptr.as_ptr() as usize;

        let put = |memory: &mut SoftMemory, gpa: u64, bytes: &[u8]| {
            memory.write(VirtualAddress(gpa), bytes).unwrap();
        };
        let mut memory = SoftMemory::new().expect("allocate SoftMemory");
        for frame in [CODE, DATA, RO_DATA, DATA2, DATA2_ALIAS] {
            memory.map_zero(FrameGpa::new(frame)).unwrap();
        }
        // Map `HOST_SHARED` as an external shared stage-2 window and register
        // exact typed host-shared ABI atomic words on it (modeling `ZoneTables`
        // and `Counters` mutated by raw host atomics).
        // SAFETY: `host_shared_backing` outlives `memory` (dropped after `memory`).
        unsafe {
            memory
                .stage2_mut()
                .map_external_stage2(
                    HOST_SHARED,
                    host_shared_ptr,
                    PAGE,
                    MemPerms {
                        read: true,
                        write: true,
                        exec: false,
                    },
                    true,
                )
                .unwrap();
        }
        {
            use crate::HostSharedAtomicWidth;
            let s2 = memory.stage2_mut();
            s2.register_host_shared_uniform(HOST_SHARED, 1, HostSharedAtomicWidth::U64)
                .unwrap();
            s2.register_host_shared_uniform(HOST_SHARED + 0x20, 1, HostSharedAtomicWidth::U32)
                .unwrap();
            s2.register_host_shared_uniform(HOST_SHARED + 0x40, 1, HostSharedAtomicWidth::U64)
                .unwrap();
            s2.register_host_shared_uniform(HOST_SHARED + 0x80, 2, HostSharedAtomicWidth::U64)
                .unwrap();
        }
        assert!(
            memory
                .inline_ram_page(FrameGpa::new(HOST_SHARED), false)
                .is_none(),
            "inline_ram_page must refuse read loan on frame containing HostSharedAbi words"
        );
        assert!(
            memory
                .inline_ram_page(FrameGpa::new(HOST_SHARED), true)
                .is_none(),
            "inline_ram_page must refuse write loan on frame containing HostSharedAbi words"
        );
        memory
            .stage2_mut()
            .protect_stage2(
                RO_DATA,
                PAGE,
                MemPerms {
                    read: true,
                    write: false,
                    exec: false,
                },
            )
            .unwrap();
        for t in 0..4 {
            memory.map_zero(FrameGpa::new(TABLES + t * PAGE)).unwrap();
        }
        let (l0, l1, l2, l3) = (TABLES, TABLES + PAGE, TABLES + 2 * PAGE, TABLES + 3 * PAGE);
        const TABLE: u64 = 0b11;
        const LEAF: u64 = 0b11 | (1 << 10); // AF | EL1 RW | AttrIndx=0 (Normal)
        put(&mut memory, l0, &(l1 | TABLE).to_le_bytes());
        put(&mut memory, l1, &(l2 | TABLE).to_le_bytes());
        put(&mut memory, l2, &(l3 | TABLE).to_le_bytes());
        for frame in [CODE, DATA, RO_DATA, HOST_SHARED, DATA2, DATA2_ALIAS] {
            let idx = (frame >> 12) & 511;
            put(&mut memory, l3 + idx * 8, &(frame | LEAF).to_le_bytes());
        }

        let data_host_addr = memory
            .inline_ram_page(FrameGpa::new(DATA), true)
            .expect("DATA writable host loan")
            .host_va()
            .raw();
        let granules = memory.stage2().exclusive_granules();

        let make_cpu = |pc: u64, x0: u64, x4: u64| {
            let mut cpu = CpuState::default();
            cpu.pstate.el = ExceptionLevel::El1;
            cpu.pstate.sp = StackSelect::El1;
            cpu.pc = ProgramCounter(pc);
            cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
            cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
            cpu.named.ttbr0 = SystemValue(TABLES);
            cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);
            cpu.write_operand(
                OperandRegister::Gpr(Gpr::new(0).unwrap()),
                RegisterValue(x0),
            );
            cpu.write_operand(
                OperandRegister::Gpr(Gpr::new(4).unwrap()),
                RegisterValue(x4),
            );
            cpu
        };

        let mut monitor = ExclusiveMonitor::default();
        let mut exec = AtomicLoopExecutor;
        let mut cache = DispatchCache::new(AARCH64_RESIDENCY);
        let control = RunControl::default();
        let mut tenure = Tenure::new(HandoffRule::DEFAULT);

        // =====================================================================
        // A1 & A2. Live two-thread ABA + same-granule different-word + different
        //          granule positive witness on GuestExclusive through production
        //          `run_controlled` -> `SoftStage2RunView` -> `handler::execute`.
        // =====================================================================
        let prog_ldxr_pause_stxr: [u32; 5] = [
            0xc85f_fc01, // 0: ldaxr x1, [x0]
            HVC_DONE,    // 4: hvc #2 (hand off to peer thread between LDXR and STXR)
            0x9100_0421, // 8: add x1, x1, #1
            0xc802_fc01, // 12: stlxr w2, x1, [x0]
            HVC_DONE,    // 16: hvc #2
        ];
        for (i, w) in prog_ldxr_pause_stxr.into_iter().enumerate() {
            put(&mut memory, CODE + 0x500 + 4 * i as u64, &w.to_le_bytes());
        }
        let sentinel = 0x8000_1111_2222_3333u64;

        // A1: Live two-thread A->B->A peer write on [DATA].
        put(&mut memory, DATA, &sentinel.to_le_bytes());
        let mut cpu = make_cpu(CODE + 0x500, DATA, 0);
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            16,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert!(matches!(
            report.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        assert!(monitor.is_open(), "monitor must be open after LDAXR");

        let g_aba = Arc::clone(&granules);
        let aba_peer = std::thread::spawn(move || {
            // Write A -> B -> A through the shared ExclusiveGranuleTable.
            let _ = g_aba.with_write_range(DATA, 8, || -> Result<(), ()> {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        0x9000_cafe_babe_0001u64.to_le_bytes().as_ptr(),
                        data_host_addr as *mut u8,
                        8,
                    );
                }
                Ok(())
            });
            let _ = g_aba.with_write_range(DATA, 8, || -> Result<(), ()> {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        sentinel.to_le_bytes().as_ptr(),
                        data_host_addr as *mut u8,
                        8,
                    );
                }
                Ok(())
            });
        });
        aba_peer.join().unwrap();

        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            16,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert!(matches!(
            report.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        assert_eq!(
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(2).unwrap()))
                .0,
            1,
            "live two-thread A->B->A peer write must fail STLXR (status = 1)"
        );
        let mut obs_bytes = [0u8; 8];
        memory.read(VirtualAddress(DATA), &mut obs_bytes).unwrap();
        assert_eq!(
            u64::from_le_bytes(obs_bytes),
            sentinel,
            "failed STLXR after A->B->A must leave memory byte-identical"
        );

        // A2: Live two-thread same-granule different-word (+56) peer write.
        let mut cpu = make_cpu(CODE + 0x500, DATA, 0);
        let _ = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            16,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert!(monitor.is_open());

        let g_same = Arc::clone(&granules);
        let same_granule_peer = std::thread::spawn(move || {
            let _ = g_same.with_write_range(DATA + 56, 8, || -> Result<(), ()> {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        0xdead_beef_cafe_0007u64.to_le_bytes().as_ptr(),
                        (data_host_addr + 56) as *mut u8,
                        8,
                    );
                }
                Ok(())
            });
        });
        same_granule_peer.join().unwrap();

        let _ = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            16,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert_eq!(
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(2).unwrap()))
                .0,
            1,
            "live two-thread peer write to +56 in the same 64B granule must fail STLXR"
        );
        memory.read(VirtualAddress(DATA), &mut obs_bytes).unwrap();
        assert_eq!(u64::from_le_bytes(obs_bytes), sentinel);

        // Positive control: live two-thread peer write to a DIFFERENT 64B granule (+64).
        let mut cpu = make_cpu(CODE + 0x500, DATA, 0);
        let _ = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            16,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        let g_diff = Arc::clone(&granules);
        let diff_granule_peer = std::thread::spawn(move || {
            let _ = g_diff.with_write_range(DATA + 64, 8, || -> Result<(), ()> {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        0x1122_3344_5566_7788u64.to_le_bytes().as_ptr(),
                        (data_host_addr + 64) as *mut u8,
                        8,
                    );
                }
                Ok(())
            });
        });
        diff_granule_peer.join().unwrap();
        let _ = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            16,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert_eq!(
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(2).unwrap()))
                .0,
            0,
            "live two-thread peer write to +64 (different granule) must allow STLXR"
        );
        memory.read(VirtualAddress(DATA), &mut obs_bytes).unwrap();
        assert_eq!(u64::from_le_bytes(obs_bytes), sentinel + 1);

        // A2b: Host `write_gpa_bytes` writing the exact same value (A->A) into
        // the reserved granule must also advance the granule generation and
        // invalidate `STLXR` (`status = 1`), leaving memory byte-identical.
        let mut cpu = make_cpu(CODE + 0x500, DATA, 0);
        let _ = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            16,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert!(monitor.is_open());
        let same_val = sentinel + 1;
        memory
            .stage2_mut()
            .write_gpa_bytes(DATA, &same_val.to_le_bytes())
            .unwrap();
        let _ = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            16,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert_eq!(
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(2).unwrap()))
                .0,
            1,
            "host write_gpa_bytes (even A->A) must invalidate open STLXR (status = 1)"
        );
        memory.read(VirtualAddress(DATA), &mut obs_bytes).unwrap();
        assert_eq!(u64::from_le_bytes(obs_bytes), same_val);

        // =====================================================================
        // A3. Concurrent 64-bit LDAXR/STLXR increment race against coherent peer.
        // =====================================================================
        let prog_cas64: [u32; 7] = [
            0xc85f_fc01, // 0: ldaxr x1, [x0]
            0x9100_0421, // 4: add   x1, x1, #1
            0xc802_fc01, // 8: stlxr w2, x1, [x0]
            0x35ff_ffa2, // 12: cbnz w2, -12 (-> 0)
            0xf100_0484, // 16: subs x4, x4, #1
            0xb5ff_ff64, // 20: cbnz x4, -20 (-> 0)
            HVC_DONE,    // 24: hvc  #2
        ];
        for (i, w) in prog_cas64.into_iter().enumerate() {
            put(&mut memory, CODE + 4 * i as u64, &w.to_le_bytes());
        }
        put(&mut memory, DATA, &0u64.to_le_bytes());

        let done = Arc::new(AtomicBool::new(false));
        let done_peer = Arc::clone(&done);
        let g_peer = Arc::clone(&granules);
        // The guest starts only after the peer's first write, so the peer
        // contends by construction, not by scheduling luck.
        let (started_peer, started) = std::sync::mpsc::channel::<()>();
        let peer = std::thread::spawn(move || -> u64 {
            let mut adds = 0u64;
            while !done_peer.load(Ordering::Acquire) {
                let mut after = 0u64;
                let _ = g_peer.with_write_range(DATA, 8, || -> Result<(), ()> {
                    unsafe {
                        let mut buf = [0u8; 8];
                        core::ptr::copy_nonoverlapping(
                            data_host_addr as *const u8,
                            buf.as_mut_ptr(),
                            8,
                        );
                        after = u64::from_le_bytes(buf).wrapping_add(1);
                        core::ptr::copy_nonoverlapping(
                            after.to_le_bytes().as_ptr(),
                            data_host_addr as *mut u8,
                            8,
                        );
                    }
                    Ok(())
                });
                adds += 1;
                if adds == 1 {
                    let _ = started_peer.send(());
                }
                for _ in 0..256 {
                    if done_peer.load(Ordering::Acquire) {
                        break;
                    }
                    core::hint::spin_loop();
                }
            }
            adds
        });
        started
            .recv()
            .expect("the coherent peer made its first write");
        let mut cpu = make_cpu(CODE, DATA, ITERS);
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            ITERS * 256,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        done.store(true, Ordering::Release);
        let peer_adds = peer.join().unwrap();
        assert!(peer_adds > 0, "coherent peer must contend concurrently");
        assert!(matches!(
            report.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        let mut final_bytes = [0u8; 8];
        memory.read(VirtualAddress(DATA), &mut final_bytes).unwrap();
        assert_eq!(
            u64::from_le_bytes(final_bytes),
            ITERS + peer_adds,
            "64-bit LDAXR/STLXR lost updates against coherent peer"
        );

        // =====================================================================
        // A4. Concurrent 128-bit LDAXP/STLXP pair increment race against coherent
        //     64-bit peer on the upper word (+8): ZERO AtomicU128, ZERO UB!
        // =====================================================================
        let prog_cas128: [u32; 8] = [
            0xc87f_8c01, // 0: ldaxp x1, x3, [x0]
            0x9100_0421, // 4: add   x1, x1, #1
            0x9100_0463, // 8: add   x3, x3, #1
            0xc822_8c01, // 12: stlxp w2, x1, x3, [x0]
            0x35ff_ff82, // 16: cbnz w2, -16 (-> 0)
            0xf100_0484, // 20: subs x4, x4, #1
            0xb5ff_ff44, // 24: cbnz x4, -24 (-> 0)
            HVC_DONE,    // 28: hvc  #2
        ];
        for (i, w) in prog_cas128.into_iter().enumerate() {
            put(&mut memory, CODE + 0x200 + 4 * i as u64, &w.to_le_bytes());
        }
        put(&mut memory, DATA + 0x80, &0u64.to_le_bytes());
        put(&mut memory, DATA + 0x88, &0u64.to_le_bytes());
        let done = Arc::new(AtomicBool::new(false));
        let done_peer = Arc::clone(&done);
        let g_peer128 = Arc::clone(&granules);
        let peer_hi_addr = data_host_addr + 0x88;
        // The guest starts only after the peer's first write, so the peer
        // contends by construction, not by scheduling luck.
        let (started_peer, started) = std::sync::mpsc::channel::<()>();
        let peer = std::thread::spawn(move || -> u64 {
            let mut adds = 0u64;
            while !done_peer.load(Ordering::Acquire) {
                let _ = g_peer128.with_write_range(DATA + 0x88, 8, || -> Result<(), ()> {
                    unsafe {
                        let mut buf = [0u8; 8];
                        core::ptr::copy_nonoverlapping(
                            peer_hi_addr as *const u8,
                            buf.as_mut_ptr(),
                            8,
                        );
                        let next = u64::from_le_bytes(buf).wrapping_add(1);
                        core::ptr::copy_nonoverlapping(
                            next.to_le_bytes().as_ptr(),
                            peer_hi_addr as *mut u8,
                            8,
                        );
                    }
                    Ok(())
                });
                adds += 1;
                if adds == 1 {
                    let _ = started_peer.send(());
                }
                for _ in 0..256 {
                    if done_peer.load(Ordering::Acquire) {
                        break;
                    }
                    core::hint::spin_loop();
                }
            }
            adds
        });
        started
            .recv()
            .expect("the coherent 64-bit pair peer made its first write");
        let mut cpu = make_cpu(CODE + 0x200, DATA + 0x80, ITERS);
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            ITERS * 256,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        done.store(true, Ordering::Release);
        let peer_adds = peer.join().unwrap();
        assert!(
            peer_adds > 0,
            "coherent 64-bit peer must contend concurrently"
        );
        assert!(matches!(
            report.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        let mut lo_bytes = [0u8; 8];
        let mut hi_bytes = [0u8; 8];
        memory
            .read(VirtualAddress(DATA + 0x80), &mut lo_bytes)
            .unwrap();
        memory
            .read(VirtualAddress(DATA + 0x88), &mut hi_bytes)
            .unwrap();
        assert_eq!(
            (u64::from_le_bytes(lo_bytes), u64::from_le_bytes(hi_bytes)),
            (ITERS, ITERS + peer_adds),
            "128-bit LDAXP/STLXP lost updates against coherent 64-bit peer on upper word"
        );

        // =====================================================================
        // B1–B3. HostSharedAbi (ZoneTables model): raw host AtomicU64/AtomicU32
        //        racing directly against guest LSE CASAL X, CASAL W, and LDADDAL X.
        // =====================================================================
        let prog_casal64: [u32; 10] = [
            0x9100_0423, // 0: add   x3, x1, #1
            0xaa01_03e2, // 4: mov   x2, x1
            0xc8e2_fc03, // 8: casal x2, x3, [x0]
            0xcb01_0045, // 12: sub  x5, x2, x1
            0xaa02_03e1, // 16: mov  x1, x2
            0xb5ff_ff65, // 20: cbnz x5, -20 (-> 0)
            0x9100_0421, // 24: add  x1, x1, #1
            0xf100_0484, // 28: subs x4, x4, #1
            0xb5ff_ff04, // 32: cbnz x4, -32 (-> 0)
            HVC_DONE,    // 36: hvc  #2
        ];
        for (i, w) in prog_casal64.into_iter().enumerate() {
            put(&mut memory, CODE + 0x600 + 4 * i as u64, &w.to_le_bytes());
        }
        put(&mut memory, HOST_SHARED, &0u64.to_le_bytes());
        let done = Arc::new(AtomicBool::new(false));
        let done_host = Arc::clone(&done);
        // The guest starts only after the peer's first write, so the peer
        // contends by construction, not by scheduling luck.
        let (started_peer, started) = std::sync::mpsc::channel::<()>();
        let peer = std::thread::spawn(move || -> u64 {
            // SAFETY: `host_shared_backing` outlives `peer.join()`; 4 KiB aligned.
            let word = unsafe { &*(host_shared_addr as *const AtomicU64) };
            let mut adds = 0u64;
            while !done_host.load(Ordering::Acquire) {
                let _ = word.fetch_add(1, Ordering::AcqRel);
                adds += 1;
                if adds == 1 {
                    let _ = started_peer.send(());
                }
                for _ in 0..512 {
                    core::hint::spin_loop();
                }
            }
            adds
        });
        started
            .recv()
            .expect("the host AtomicU64 peer made its first write");
        let mut cpu = make_cpu(CODE + 0x600, HOST_SHARED, ITERS);
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            ITERS * 256,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        done.store(true, Ordering::Release);
        let host_adds = peer.join().unwrap();
        assert!(
            host_adds > 0,
            "host AtomicU64 peer must contend concurrently"
        );
        assert!(matches!(
            report.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        memory
            .read(VirtualAddress(HOST_SHARED), &mut final_bytes)
            .unwrap();
        assert_eq!(
            u64::from_le_bytes(final_bytes),
            ITERS + host_adds,
            "64-bit LSE CASAL lost updates against concurrent raw host AtomicU64"
        );

        // B2: 32-bit LSE CASAL W against raw host AtomicU32 (same 32-bit width!).
        let prog_casal32: [u32; 10] = [
            0x9100_0423, // 0: add   x3, x1, #1
            0xaa01_03e2, // 4: mov   x2, x1
            0x88e2_fc03, // 8: casal w2, w3, [x0]
            0xcb01_0045, // 12: sub  x5, x2, x1
            0xaa02_03e1, // 16: mov  x1, x2
            0xb5ff_ff65, // 20: cbnz x5, -20 (-> 0)
            0x9100_0421, // 24: add  x1, x1, #1
            0xf100_0484, // 28: subs x4, x4, #1
            0xb5ff_ff04, // 32: cbnz x4, -32 (-> 0)
            HVC_DONE,    // 36: hvc  #2
        ];
        for (i, w) in prog_casal32.into_iter().enumerate() {
            put(&mut memory, CODE + 0x640 + 4 * i as u64, &w.to_le_bytes());
        }
        put(&mut memory, HOST_SHARED + 0x20, &0u32.to_le_bytes());
        let done = Arc::new(AtomicBool::new(false));
        let done_host = Arc::clone(&done);
        let peer_u32_addr = host_shared_addr + 0x20;
        // The guest starts only after the peer's first write, so the peer
        // contends by construction, not by scheduling luck.
        let (started_peer, started) = std::sync::mpsc::channel::<()>();
        let peer = std::thread::spawn(move || -> u32 {
            // SAFETY: `host_shared_backing` outlives `peer.join()`; offset 0x20 is 4-byte aligned.
            let word = unsafe { &*(peer_u32_addr as *const AtomicU32) };
            let mut adds = 0u32;
            while !done_host.load(Ordering::Acquire) {
                let _ = word.fetch_add(1, Ordering::AcqRel);
                adds += 1;
                if adds == 1 {
                    let _ = started_peer.send(());
                }
                for _ in 0..512 {
                    core::hint::spin_loop();
                }
            }
            adds
        });
        started
            .recv()
            .expect("the host AtomicU32 peer made its first write");
        let mut cpu = make_cpu(CODE + 0x640, HOST_SHARED + 0x20, ITERS);
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            ITERS * 256,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        done.store(true, Ordering::Release);
        let host_adds32 = peer.join().unwrap();
        assert!(
            host_adds32 > 0,
            "host AtomicU32 peer must contend concurrently"
        );
        assert!(matches!(
            report.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        let mut final_u32 = [0u8; 4];
        memory
            .read(VirtualAddress(HOST_SHARED + 0x20), &mut final_u32)
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(final_u32),
            (ITERS as u32).wrapping_add(host_adds32),
            "32-bit LSE CASAL lost updates against concurrent raw host AtomicU32"
        );

        // B3: Concurrent LDADDAL X RMW increment race against raw host AtomicU64.
        let prog_ldadd: [u32; 4] = [
            0xf8e1_0002, // 0: ldaddal x1, x2, [x0]
            0xf100_0484, // 4: subs x4, x4, #1
            0xb5ff_ffc4, // 8: cbnz x4, -8 (-> 0)
            HVC_DONE,    // 12: hvc #2
        ];
        for (i, w) in prog_ldadd.into_iter().enumerate() {
            put(&mut memory, CODE + 0x100 + 4 * i as u64, &w.to_le_bytes());
        }
        put(&mut memory, HOST_SHARED + 0x40, &0u64.to_le_bytes());
        let done = Arc::new(AtomicBool::new(false));
        let done_host = Arc::clone(&done);
        let peer_addr = host_shared_addr + 0x40;
        // The guest starts only after the peer's first write, so the peer
        // contends by construction, not by scheduling luck.
        let (started_peer, started) = std::sync::mpsc::channel::<()>();
        let peer = std::thread::spawn(move || -> u64 {
            // SAFETY: `host_shared_backing` outlives `peer.join()`; offset 0x40 is 8-byte aligned.
            let word = unsafe { &*(peer_addr as *const AtomicU64) };
            let mut adds = 0u64;
            while !done_host.load(Ordering::Acquire) {
                let _ = word.fetch_add(1, Ordering::AcqRel);
                adds += 1;
                if adds == 1 {
                    let _ = started_peer.send(());
                }
            }
            adds
        });
        started
            .recv()
            .expect("the host AtomicU64 LDADD peer made its first write");
        let mut cpu = make_cpu(CODE + 0x100, HOST_SHARED + 0x40, ITERS);
        cpu.write_operand(OperandRegister::Gpr(Gpr::new(1).unwrap()), RegisterValue(1));
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            ITERS * 16,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        done.store(true, Ordering::Release);
        let host_adds = peer.join().unwrap();
        assert!(
            host_adds > 0,
            "host AtomicU64 peer must contend concurrently"
        );
        assert!(matches!(
            report.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        memory
            .read(VirtualAddress(HOST_SHARED + 0x40), &mut final_bytes)
            .unwrap();
        assert_eq!(
            u64::from_le_bytes(final_bytes),
            ITERS + host_adds,
            "LDADDAL lost updates against concurrent raw host AtomicU64::fetch_add"
        );

        // B4: Negative witness — HostSharedAbi refuses STLXR and 128-bit STLXP
        //     (status = 1, memory byte-identical).
        let shared_orig_lo = 0x8000_aaaa_bbbb_0001u64;
        let shared_orig_hi = 0x8000_cccc_dddd_0002u64;
        put(
            &mut memory,
            HOST_SHARED + 0x80,
            &shared_orig_lo.to_le_bytes(),
        );
        put(
            &mut memory,
            HOST_SHARED + 0x88,
            &shared_orig_hi.to_le_bytes(),
        );
        let prog_shared_stxr: [u32; 4] = [
            0xc85f_fc01, // ldaxr x1, [x0]
            0x9100_0421, // add x1, x1, #1
            0xc802_fc01, // stlxr w2, x1, [x0]
            HVC_DONE,
        ];
        for (i, w) in prog_shared_stxr.into_iter().enumerate() {
            put(&mut memory, CODE + 0x700 + 4 * i as u64, &w.to_le_bytes());
        }
        let mut cpu = make_cpu(CODE + 0x700, HOST_SHARED + 0x80, 0);
        let _ = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            16,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert_eq!(
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(2).unwrap()))
                .0,
            1,
            "HostSharedAbi must refuse STLXR (status = 1)"
        );
        let prog_shared_stxp: [u32; 5] = [
            0xc87f_8c01, // ldaxp x1, x3, [x0]
            0x9100_0421, // add x1, x1, #1
            0x9100_0463, // add x3, x3, #1
            0xc822_8c01, // stlxp w2, x1, x3, [x0]
            HVC_DONE,
        ];
        for (i, w) in prog_shared_stxp.into_iter().enumerate() {
            put(&mut memory, CODE + 0x740 + 4 * i as u64, &w.to_le_bytes());
        }
        let mut cpu = make_cpu(CODE + 0x740, HOST_SHARED + 0x80, 0);
        let _ = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            16,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert_eq!(
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(2).unwrap()))
                .0,
            1,
            "HostSharedAbi must refuse 128-bit STLXP (status = 1)"
        );
        memory
            .read(VirtualAddress(HOST_SHARED + 0x80), &mut lo_bytes)
            .unwrap();
        memory
            .read(VirtualAddress(HOST_SHARED + 0x88), &mut hi_bytes)
            .unwrap();
        assert_eq!(
            (u64::from_le_bytes(lo_bytes), u64::from_le_bytes(hi_bytes)),
            (shared_orig_lo, shared_orig_hi),
            "refused STLXR/STLXP on HostSharedAbi must leave memory byte-identical"
        );

        // B5: P0 #1 mixed-width refusal through `run_controlled` (including
        //     concurrent live host `AtomicU64` updates on the same field).
        //     1) 1-byte `casalb w2, w3, [x0]` on `AtomicU64` at `HOST_SHARED` ->
        //        refused with `HostSharedWidthMismatch`, zero host memory corruption.
        //     2) 64-bit `casal x2, x3, [x0]` on `AtomicU32` at `HOST_SHARED + 0x20` ->
        //        refused with `HostSharedWidthMismatch`, leaving the U32 untouched.
        //     3) `ldaxp w1, w3, [x0]` (`PairU64` = 2×U32) on `AtomicU64` at
        //        `HOST_SHARED + 0x80` -> refused with `HostSharedWidthMismatch`.
        {
            use crate::HostSharedAtomicWidth;

            // Seed HOST_SHARED (AtomicU64) and hammer it from a live host thread
            // while the guest attempts a 1-byte `casalb` on byte +1 of that word.
            // SAFETY: `host_shared_backing` outlives `peer.join()`.
            let host_word = unsafe { &*(host_shared_addr as *const AtomicU64) };
            host_word.store(0x8000_0000_0000_0000, Ordering::Release);
            let prog_bad_casalb: [u32; 2] = [
                0x08e2_fc03, // casalb w2, w3, [x0]
                HVC_DONE,
            ];
            for (i, w) in prog_bad_casalb.into_iter().enumerate() {
                put(&mut memory, CODE + 0x780 + 4 * i as u64, &w.to_le_bytes());
            }
            // Deterministic interleaving: before each guest attempt the host
            // peer performs exactly one AtomicU64 write and acknowledges it,
            // so every refused guest op lands between two host writes.
            const B5_ATTEMPTS: u64 = 32;
            let (step_b5, step_b5_peer) = std::sync::mpsc::channel::<()>();
            let (ack_b5_peer, ack_b5) = std::sync::mpsc::channel::<()>();
            let peer_b5 = std::thread::spawn(move || -> u64 {
                let word = unsafe { &*(host_shared_addr as *const AtomicU64) };
                let mut ops = 0u64;
                while step_b5_peer.recv().is_ok() {
                    word.fetch_add(1, Ordering::AcqRel);
                    ops += 1;
                    if ack_b5_peer.send(()).is_err() {
                        break;
                    }
                }
                ops
            });
            for _ in 0..B5_ATTEMPTS {
                step_b5.send(()).expect("host peer is waiting for its step");
                ack_b5.recv().expect("host peer acknowledged its write");
                let mut cpu = make_cpu(CODE + 0x780, HOST_SHARED + 1, 0);
                cpu.write_operand(OperandRegister::Gpr(Gpr::new(2).unwrap()), RegisterValue(0));
                cpu.write_operand(
                    OperandRegister::Gpr(Gpr::new(3).unwrap()),
                    RegisterValue(0xff),
                );
                let report = run_controlled(
                    &mut cpu,
                    &mut monitor,
                    &mut memory,
                    &mut exec,
                    BlockLimits::default(),
                    4,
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
                            event: Event::MemoryFault(carrick_softcpu_aarch64::handler::MemoryFault {
                                address: VirtualAddress(addr),
                            }),
                            ..
                        } if addr == HOST_SHARED + 1
                    ),
                    "1-byte casalb on AtomicU64 must fault, got {:?}",
                    report.stop
                );
                assert_eq!(
                    memory.stage2().last_abort(),
                    Some(crate::facade::Stage2Abort {
                        gpa: HOST_SHARED + 1,
                        access: Stage2AbortAccess::Write,
                        reason: Stage2AbortReason::HostSharedWidthMismatch {
                            access_bytes: 1,
                            field_gpa: HOST_SHARED,
                            field_width: HostSharedAtomicWidth::U64,
                        },
                    })
                );
            }
            drop(step_b5);
            let peer_ops = peer_b5.join().unwrap();
            assert_eq!(peer_ops, B5_ATTEMPTS, "one host write per guest attempt");
            assert_eq!(
                host_word.load(Ordering::Acquire),
                0x8000_0000_0000_0000u64.wrapping_add(B5_ATTEMPTS),
                "refused interleaved mixed-width guest ops must not corrupt AtomicU64"
            );

            // 64-bit `casal x2, x3, [x0]` on 32-bit `HOST_SHARED + 0x20`.
            let u32_word = unsafe { &*((host_shared_addr + 0x20) as *const AtomicU32) };
            u32_word.store(0x89ab_cdef, Ordering::Release);
            let prog_bad_casal64: [u32; 2] = [
                0xc8e2_fc03, // casal x2, x3, [x0]
                HVC_DONE,
            ];
            for (i, w) in prog_bad_casal64.into_iter().enumerate() {
                put(&mut memory, CODE + 0x790 + 4 * i as u64, &w.to_le_bytes());
            }
            let mut cpu = make_cpu(CODE + 0x790, HOST_SHARED + 0x20, 0);
            cpu.write_operand(
                OperandRegister::Gpr(Gpr::new(2).unwrap()),
                RegisterValue(0x89ab_cdef),
            );
            cpu.write_operand(
                OperandRegister::Gpr(Gpr::new(3).unwrap()),
                RegisterValue(0x1111_2222_3333_4444),
            );
            let report = run_controlled(
                &mut cpu,
                &mut monitor,
                &mut memory,
                &mut exec,
                BlockLimits::default(),
                4,
                Controls {
                    control: &control,
                    tenure: &mut tenure,
                },
                &mut cache,
            );
            assert!(matches!(
                report.stop,
                Stop::Event {
                    event: Event::MemoryFault { .. },
                    ..
                }
            ));
            assert_eq!(
                memory.stage2().last_abort(),
                Some(crate::facade::Stage2Abort {
                    gpa: HOST_SHARED + 0x20,
                    access: Stage2AbortAccess::Write,
                    reason: Stage2AbortReason::HostSharedWidthMismatch {
                        access_bytes: 8,
                        field_gpa: HOST_SHARED + 0x20,
                        field_width: HostSharedAtomicWidth::U32,
                    },
                })
            );
            assert_eq!(
                u32_word.load(Ordering::Acquire),
                0x89ab_cdef,
                "refused 64-bit casal on AtomicU32 must leave field byte-identical"
            );

            // `ldaxp w1, w3, [x0]` (`PairU64` = 2×U32) on `AtomicU64` at `HOST_SHARED + 0x80`.
            let prog_bad_ldaxp32: [u32; 2] = [
                0x887f_8c01, // ldaxp w1, w3, [x0]
                HVC_DONE,
            ];
            for (i, w) in prog_bad_ldaxp32.into_iter().enumerate() {
                put(&mut memory, CODE + 0x7a0 + 4 * i as u64, &w.to_le_bytes());
            }
            let mut cpu = make_cpu(CODE + 0x7a0, HOST_SHARED + 0x80, 0);
            let report = run_controlled(
                &mut cpu,
                &mut monitor,
                &mut memory,
                &mut exec,
                BlockLimits::default(),
                4,
                Controls {
                    control: &control,
                    tenure: &mut tenure,
                },
                &mut cache,
            );
            assert!(matches!(
                report.stop,
                Stop::Event {
                    event: Event::MemoryFault { .. },
                    ..
                }
            ));
            assert_eq!(
                memory.stage2().last_abort(),
                Some(crate::facade::Stage2Abort {
                    gpa: HOST_SHARED + 0x80,
                    access: Stage2AbortAccess::Read,
                    reason: Stage2AbortReason::HostSharedWidthMismatch {
                        access_bytes: 8,
                        field_gpa: HOST_SHARED + 0x80,
                        field_width: HostSharedAtomicWidth::U64,
                    },
                })
            );
        }

        // B6: P0 #2 live witness through `run_controlled`: continuous unrelated
        //     writes to `DATA2 + 0x10000` (exact 64 KiB stripe alias) must NOT
        //     revoke open `LDAXR`/`STLXR` commits on `DATA2` (every commit
        //     succeeds on the first attempt with `status = 0`).
        {
            let alias_host_addr = memory
                .inline_ram_page(FrameGpa::new(DATA2_ALIAS), true)
                .expect("DATA2_ALIAS writable host loan")
                .host_va()
                .raw();
            let seed = 0x8000_5555_6666_7777u64;
            put(&mut memory, DATA2, &seed.to_le_bytes());
            let prog_one_shot: [u32; 4] = [
                0xc85f_fc01, // ldaxr x1, [x0]
                0x9100_0421, // add   x1, x1, #1
                0xc802_fc01, // stlxr w2, x1, [x0]
                HVC_DONE,
            ];
            for (i, w) in prog_one_shot.into_iter().enumerate() {
                put(&mut memory, CODE + 0x7c0 + 4 * i as u64, &w.to_le_bytes());
            }
            let stop_alias = Arc::new(AtomicBool::new(false));
            let alias_ops = Arc::new(AtomicU64::new(0));
            let stop_alias_w = Arc::clone(&stop_alias);
            let alias_ops_w = Arc::clone(&alias_ops);
            let g_alias = Arc::clone(&granules);
            let writer = std::thread::spawn(move || {
                let mut seq = 0u64;
                while !stop_alias_w.load(Ordering::Relaxed) {
                    seq = seq.wrapping_add(1);
                    let _ = g_alias.with_write_range(DATA2_ALIAS, 8, || -> Result<(), ()> {
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                seq.to_le_bytes().as_ptr(),
                                alias_host_addr as *mut u8,
                                8,
                            );
                        }
                        Ok(())
                    });
                    alias_ops_w.fetch_add(1, Ordering::Relaxed);
                }
            });
            while alias_ops.load(Ordering::Relaxed) == 0 {
                core::hint::spin_loop();
            }
            for step in 0..200u64 {
                let mut cpu = make_cpu(CODE + 0x7c0, DATA2, 0);
                let _ = run_controlled(
                    &mut cpu,
                    &mut monitor,
                    &mut memory,
                    &mut exec,
                    BlockLimits::default(),
                    16,
                    Controls {
                        control: &control,
                        tenure: &mut tenure,
                    },
                    &mut cache,
                );
                assert_eq!(
                    cpu.read_operand(OperandRegister::Gpr(Gpr::new(2).unwrap()))
                        .0,
                    0,
                    "step {step}: continuous +0x10000 stripe-aliased writer must never fail STLXR"
                );
            }
            stop_alias.store(true, Ordering::Relaxed);
            writer.join().unwrap();
            assert!(alias_ops.load(Ordering::Relaxed) > 0);
            let mut out = [0u8; 8];
            memory.read(VirtualAddress(DATA2), &mut out).unwrap();
            assert_eq!(u64::from_le_bytes(out), seed.wrapping_add(200));
        }

        // =====================================================================
        // C1. Negative witness: stage-2 read-only page refuses STLXR, LDADDAL,
        //     and CASAL with Stage2AbortReason::PermissionDenied.
        // =====================================================================
        let prog_ro_stxr: [u32; 3] = [
            0xc85f_fc01, // ldaxr x1, [x0]
            0xc802_fc01, // stlxr w2, x1, [x0]
            HVC_DONE,
        ];
        for (i, w) in prog_ro_stxr.into_iter().enumerate() {
            put(&mut memory, CODE + 0x300 + 4 * i as u64, &w.to_le_bytes());
        }
        let mut cpu = make_cpu(CODE + 0x300, RO_DATA, 0);
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            8,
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
                    event: Event::MemoryFault(carrick_softcpu_aarch64::handler::MemoryFault {
                        address,
                    }),
                    ..
                } if address == VirtualAddress(RO_DATA)
            ),
            "STLXR to stage-2 read-only page must fault, got {:?}",
            report.stop
        );
        assert_eq!(
            memory.stage2().last_abort(),
            Some(crate::facade::Stage2Abort {
                gpa: RO_DATA,
                access: Stage2AbortAccess::Write,
                reason: Stage2AbortReason::PermissionDenied,
            })
        );
        monitor.clear();

        let prog_ro_ldadd: [u32; 2] = [0xf8e1_0002, HVC_DONE];
        for (i, w) in prog_ro_ldadd.into_iter().enumerate() {
            put(&mut memory, CODE + 0x340 + 4 * i as u64, &w.to_le_bytes());
        }
        let mut cpu = make_cpu(CODE + 0x340, RO_DATA, 0);
        cpu.write_operand(OperandRegister::Gpr(Gpr::new(1).unwrap()), RegisterValue(7));
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            8,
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
                    event: Event::MemoryFault(carrick_softcpu_aarch64::handler::MemoryFault {
                        address,
                    }),
                    ..
                } if address == VirtualAddress(RO_DATA)
            ),
            "LDADDAL to stage-2 read-only page must fault, got {:?}",
            report.stop
        );
        assert_eq!(
            memory.stage2().last_abort(),
            Some(crate::facade::Stage2Abort {
                gpa: RO_DATA,
                access: Stage2AbortAccess::Write,
                reason: Stage2AbortReason::PermissionDenied,
            })
        );

        let prog_ro_casal: [u32; 2] = [0xc8e2_fc03, HVC_DONE];
        for (i, w) in prog_ro_casal.into_iter().enumerate() {
            put(&mut memory, CODE + 0x380 + 4 * i as u64, &w.to_le_bytes());
        }
        let mut cpu = make_cpu(CODE + 0x380, RO_DATA, 0);
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            8,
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
                    event: Event::MemoryFault(carrick_softcpu_aarch64::handler::MemoryFault {
                        address,
                    }),
                    ..
                } if address == VirtualAddress(RO_DATA)
            ),
            "CASAL to stage-2 read-only page must fault, got {:?}",
            report.stop
        );
        assert_eq!(
            memory.stage2().last_abort(),
            Some(crate::facade::Stage2Abort {
                gpa: RO_DATA,
                access: Stage2AbortAccess::Write,
                reason: Stage2AbortReason::PermissionDenied,
            })
        );

        // =====================================================================
        // C2. Code-page invalidation witness: STLXR writing to a code-tracked
        //     page must advance code_epoch.
        // =====================================================================
        let code_target = CODE + 0x800;
        let gen_before = memory
            .mark_code_page(FrameGpa::new(CODE))
            .expect("CODE markable");
        let epoch_before = memory.code_epoch();
        let prog_code_stxr: [u32; 4] = [
            0xc85f_fc01, // ldaxr x1, [x0]
            0x9100_0421, // add   x1, x1, #1
            0xc802_fc01, // stlxr w2, x1, [x0]
            HVC_DONE,
        ];
        for (i, w) in prog_code_stxr.into_iter().enumerate() {
            put(&mut memory, CODE + 0x400 + 4 * i as u64, &w.to_le_bytes());
        }
        let gen_after_put = memory
            .mark_code_page(FrameGpa::new(CODE))
            .expect("CODE re-markable");
        assert!(gen_after_put.0 > gen_before.0);
        let epoch_after_put = memory.code_epoch();
        let mut cpu = make_cpu(CODE + 0x400, code_target, 0);
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut exec,
            BlockLimits::default(),
            8,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert!(matches!(
            report.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        assert_eq!(
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(2).unwrap()))
                .0,
            0,
            "STLXR to writable code page must succeed"
        );
        assert!(
            memory.code_epoch() > epoch_after_put && epoch_after_put > epoch_before,
            "STLXR to code-tracked page must bump code_epoch"
        );

        // Drop `memory` explicitly before `host_shared_backing` leaves scope.
        drop(memory);
        drop(host_shared_backing);
    }
}
