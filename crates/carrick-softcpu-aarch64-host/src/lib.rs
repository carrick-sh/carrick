//! `carrick-softcpu-aarch64-host` — the arm64 host launch for the aarch64
//! copy-through engine (#1236, docs/design/soft-aarch64-translator.md, "Host
//! adapter"). [`HostBlockRunner`] publishes a translated block through
//! the shared `carrick_host_jit::CodeArena` and calls it with host SP on an engine
//! frame at the top of a dedicated region, implementing the dispatcher's
//! `ExecuteBlock`. Native execution exists only on Linux arm64; every other
//! host gets [`HostError::UnsupportedHost`] from [`HostBlockRunner::new`].
//! macOS arm64 (MAP_JIT and `pthread_jit_write_protect_np`) is a later slice.
#![deny(unsafe_op_in_unsafe_fn)]

pub mod facade;
mod host_shared_abi;
mod memory;
pub mod rootfs_command;
pub mod runner;

pub use carrick_guest_arch::host_shared_abi::HostSharedAtomicWidth;

pub use facade::{
    GUEST_PAGE_BYTES, HandoffCensus, MappingGeometry, SOFT_A64_EL1_FATAL_PREFIX,
    SOFT_ALIAS_GPA_BASE, SoftA64Kick, SoftAarch64Engine, SoftAarch64Vcpu, SoftAarch64Vmm,
    SoftKickHandle, SoftLiveCpuObserver, SoftLiveCpuSnapshot, SoftNativeExecImage,
    SoftRetainedExtent, SoftRetainedMetadata, SoftStage2, SoftVirtualClock, Stage2Abort,
    Stage2AbortAccess, Stage2AbortReason, soft_carrier_capabilities,
    stamp_soft_boot_carrier_capabilities,
};
pub use memory::SoftMemory;
#[cfg(any(test, feature = "test-support"))]
pub use runner::take_soft_retirement_trace;
pub use runner::{
    El1RouteCensus, Hvc2ReplyCensus, SingleProcessSummary, SoftCarrierActiveError,
    SoftEl0FaultVerdict, SoftFaultTermination, SoftHostSignalScope, SoftNativeService,
    SoftProcessRun, SoftRetirementStep, SoftRootBoot, SoftRootEnd, SoftRootPublication,
    SoftRootView, SoftRunTally, SoftSeatCarrier, SoftSeatView, SoftSingleProcessConfig,
    SoftTerminalOwner, SoftZone, SoftZoneExit, boot_soft_root, boot_soft_root_with_dispatcher,
    finalize_soft_root_image, finish_single_process_summary, sample_el1_counted_enosys,
    sample_el1_lifecycle_declines, sample_el1_process_entries, sample_el1_routes,
    sample_el1_served, sample_root_publication, serve_soft_el0_fault, soft_capability_refusal,
    soft_native_signal_checkpoint, soft_root_entry_verdict, soft_stall_census,
};

use carrick_softcpu_aarch64::dispatch::ExecuteBlock;
pub use carrick_softcpu_aarch64::dispatch::SpawnExecutor;
use carrick_softcpu_aarch64::state::CpuState;
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
use carrick_softcpu_aarch64::translate::BlockFrame;
use carrick_softcpu_aarch64::translate::TranslatedBlock;
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
use carrick_softcpu_aarch64::{
    dispatch::{BlockMemory, ChainBudget, ChainExit, ResidentBlock},
    state::ProgramCounter,
    translate::frame,
};
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
use std::sync::Arc;

/// Why a block could not be launched on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostError {
    /// This host cannot run A64 blocks natively (not Linux arm64).
    UnsupportedHost,
    /// The executable code buffer could not be mapped.
    Allocate,
    /// The block's words could not be published executable.
    Publish,
}

/// Bytes of the region host SP points into while a block runs; a host signal
/// delivered mid-block writes its frame below the engine frame, inside it.
pub const FRAME_REGION_BYTES: usize = 64 * 1024;

/// An immutable executable block. It owns its code arena slot for as long as
/// the resident dispatcher entry lives, so no later publication can change
/// these instructions.
pub struct HostCode {
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    _mapping: carrick_host_jit::ArenaCode,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    entry: usize,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    linked: Option<(ProgramCounter, usize)>,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    simd: bool,
    #[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
    _unsupported: core::convert::Infallible,
}

impl carrick_softmmu::block_cache::CodeFootprint for HostCode {
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn code_bytes(&self) -> carrick_softmmu::block_cache::CodeBytes {
        carrick_softmmu::block_cache::CodeBytes::new(self._mapping.slot_bytes())
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
    fn code_bytes(&self) -> carrick_softmmu::block_cache::CodeBytes {
        match self._unsupported {}
    }
}

// SAFETY: HostCode is constructed only after publishing its private mapping.
// It exposes no mutable access. Readers may run its immutable instructions
// concurrently, with separate frames, and the mapping lives through each call.
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
unsafe impl Sync for HostCode {}

/// Carrier-private owner brand for soft AArch64's shared [`TargetTable`] banks.
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
enum SoftA64TargetBrand {}

/// Crate-private, non-`Default` capability seal guarding soft AArch64's target
/// table banks. Never exposed outside this module.
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
struct SoftA64TargetSeal(());

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
const SOFT_A64_TARGET_SEAL: SoftA64TargetSeal = SoftA64TargetSeal(());

// SAFETY: `SoftA64TargetSeal` is private to this module, has no public
// constructor, and does not implement `Default`.
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
unsafe impl carrick_softmmu::block_cache::TargetTableBrand for SoftA64TargetBrand {
    type Seal = SoftA64TargetSeal;
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
type SoftA64TargetTable = carrick_softmmu::block_cache::TargetTable<
    SoftA64TargetBrand,
    Arc<ResidentBlock<HostCode>>,
    { frame::CHAIN_INDEX_BITS },
>;

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
const _: () = {
    use carrick_softmmu::block_cache::TargetRecord;
    assert!(SoftA64TargetTable::SLOTS == frame::CHAIN_SLOTS);
    assert!(core::mem::size_of::<TargetRecord>() == 16);
    assert!(core::mem::align_of::<TargetRecord>() == 8);
    assert!((1usize << frame::LINK_SHIFT) == 16);
    assert!(frame::LINK_PC == 0);
    assert!(frame::LINK_ENTRY == 8);
};

/// Runs translated blocks natively on a Linux arm64 host.
pub struct HostBlockRunner {
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    publication: carrick_host_jit::PublicationWork,
    /// Executable memory for this runner's blocks (#3710). A block's
    /// [`HostCode`] keeps its slot, and the arena, alive on its own.
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    arena: carrick_host_jit::CodeArena,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    retain_blocks: bool,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    retain_stage1: bool,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    inline_memory: bool,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    chain_blocks: bool,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    native_atomics: bool,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    late_code_tag: bool,
    /// Lazily allocated `[regime_slot][el1][simd]` target table banks: up to 4
    /// pooled translation regimes (ASIDs, #4038) × EL0/EL1 (`SVC`/`ERET` drops
    /// zero links) × scalar/SIMD. Each regime slot is allocated only when used.
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    links: [Option<Box<[[SoftA64TargetTable; 2]; 2]>>; 4],
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    active_slot: usize,
    /// The engine frame region: the frame is its last element, so everything
    /// below it is headroom for host signal frames.
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    region: Box<[BlockFrame]>,
    #[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
    _unsupported: (),
}

impl HostBlockRunner {
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    pub fn publication_work(&self) -> carrick_host_jit::PublicationWork {
        self.publication
    }

    /// What this runner's code arena holds of the host now (#3710).
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    pub fn code_arena(&self) -> carrick_host_jit::ArenaCensus {
        self.arena.census()
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    pub fn new() -> Result<Self, HostError> {
        let frames = FRAME_REGION_BYTES / core::mem::size_of::<BlockFrame>();
        Ok(Self {
            publication: carrick_host_jit::PublicationWork::default(),
            arena: carrick_host_jit::CodeArena::new(),
            retain_blocks: std::env::var_os("CARRICK_SOFT_AARCH64_CACHE").as_deref()
                != Some(std::ffi::OsStr::new("0")),
            retain_stage1: std::env::var_os("CARRICK_SOFT_AARCH64_TLB").as_deref()
                != Some(std::ffi::OsStr::new("0")),
            inline_memory: cfg!(target_endian = "little")
                && std::env::var_os("CARRICK_SOFT_AARCH64_INLINE_MEMORY").as_deref()
                    != Some(std::ffi::OsStr::new("0")),
            chain_blocks: std::env::var_os("CARRICK_SOFT_AARCH64_CHAIN").as_deref()
                != Some(std::ffi::OsStr::new("0")),
            native_atomics: false,
            late_code_tag: false,
            links: [const { None }; 4],
            active_slot: 0,
            region: vec![BlockFrame::default(); frames].into_boxed_slice(),
        })
    }

    /// Spike #4398: run exclusive windows and LSE atomics as host atomics.
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    pub fn with_native_atomics(mut self, enabled: bool) -> Self {
        self.native_atomics = enabled;
        self
    }

    /// Spike #4398: put back the late generation read, for a test.
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    pub fn with_late_code_tag(mut self, enabled: bool) -> Self {
        self.late_code_tag = enabled;
        self
    }

    /// Override the environment setting for an explicit on/off differential.
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    pub fn with_chaining(mut self, enabled: bool) -> Self {
        self.chain_blocks = enabled;
        self
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
    pub fn new() -> Result<Self, HostError> {
        Err(HostError::UnsupportedHost)
    }
}

/// The runner settings a sibling vCPU's runner inherits from the root's: the
/// environment read at the root's `new()` and every override applied to it
/// since (`with_chaining`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostRunnerSettings {
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    retain_blocks: bool,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    retain_stage1: bool,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    inline_memory: bool,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    chain_blocks: bool,
    #[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
    _unsupported: (),
}

impl SpawnExecutor for HostBlockRunner {
    type Spawner = HostRunnerSettings;

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn spawner(&self) -> Self::Spawner {
        HostRunnerSettings {
            retain_blocks: self.retain_blocks,
            retain_stage1: self.retain_stage1,
            inline_memory: self.inline_memory,
            chain_blocks: self.chain_blocks,
        }
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
    fn spawner(&self) -> Self::Spawner {
        HostRunnerSettings { _unsupported: () }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn spawn(settings: &Self::Spawner) -> Result<Self, Self::Error> {
        let mut runner = Self::new()?;
        runner.retain_blocks = settings.retain_blocks;
        runner.retain_stage1 = settings.retain_stage1;
        runner.inline_memory = settings.inline_memory;
        runner.chain_blocks = settings.chain_blocks;
        Ok(runner)
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
    fn spawn(_settings: &Self::Spawner) -> Result<Self, Self::Error> {
        Self::new()
    }
}

impl ExecuteBlock for HostBlockRunner {
    type Error = HostError;
    type Code = HostCode;

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn retain_blocks(&self) -> bool {
        self.retain_blocks
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn retain_stage1(&self) -> bool {
        self.retain_stage1
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn inline_memory(&self) -> bool {
        self.inline_memory
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn native_atomics(&self) -> bool {
        self.native_atomics
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn late_code_tag(&self) -> bool {
        self.late_code_tag
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn chain_blocks(&self) -> bool {
        self.chain_blocks
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn select_chain_slot(&mut self, slot: usize) {
        if slot < self.links.len() {
            self.active_slot = slot;
        }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn unlink_slot(&mut self, slot: usize) -> bool {
        let Some(el_banks) = self.links.get_mut(slot).and_then(Option::as_mut) else {
            return false;
        };
        let mut removed = false;
        for simd_banks in el_banks.iter_mut() {
            for bank in simd_banks.iter_mut() {
                removed |= bank.unlink_all(&SOFT_A64_TARGET_SEAL) > 0;
            }
        }
        removed
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn link_block(&mut self, resident: &Arc<ResidentBlock<HostCode>>) -> bool {
        let (_, code) = resident.prepared();
        if let Some((pc, entry)) = code.linked
            && let Some(entry) = core::num::NonZeroU64::new(entry as u64)
        {
            let slot_banks = self.links[self.active_slot].get_or_insert_with(|| {
                Box::new(core::array::from_fn(|_| {
                    core::array::from_fn(|_| SoftA64TargetTable::new(&SOFT_A64_TARGET_SEAL))
                }))
            });
            let bank = &mut slot_banks[usize::from(resident.is_el1())][usize::from(code.simd)];
            let index = frame::chain_slot(pc.0);
            if bank
                .owner_at(&SOFT_A64_TARGET_SEAL, index)
                .is_some_and(|owner| Arc::ptr_eq(owner, resident))
            {
                return false;
            }
            bank.link(
                &SOFT_A64_TARGET_SEAL,
                index,
                pc.0,
                entry,
                Arc::clone(resident),
            )
        } else {
            false
        }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn unlink(&mut self, frame: Option<carrick_guest_arch::FrameGpa>) -> bool {
        let mut removed = false;
        for slot_banks in self.links.iter_mut().flatten() {
            for el_banks in slot_banks.iter_mut() {
                for bank in el_banks.iter_mut() {
                    let cleared = match frame {
                        None => bank.unlink_all(&SOFT_A64_TARGET_SEAL),
                        Some(target) => bank
                            .unlink_where(&SOFT_A64_TARGET_SEAL, |owner| owner.frame() == target),
                    };
                    removed |= cleared > 0;
                }
            }
        }
        removed
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn prepare(&mut self, block: &TranslatedBlock) -> Result<HostCode, HostError> {
        let words = block.words();
        #[cfg(target_endian = "little")]
        // SAFETY: the initialized u32 slice contains contiguous little-endian
        // instructions. The byte slice borrows exactly the same storage.
        let bytes =
            unsafe { core::slice::from_raw_parts(words.as_ptr().cast(), size_of_val(words)) };
        #[cfg(target_endian = "big")]
        let little_endian: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        #[cfg(target_endian = "big")]
        let bytes = little_endian.as_slice();
        // One `pwrite` into a shared region and the cache maintenance for
        // these bytes: no mapping is created or re-protected per block.
        let mapping = self.arena.publish(bytes).map_err(|refused| match refused {
            carrick_host_jit::ArenaError::Publish => HostError::Publish,
            carrick_host_jit::ArenaError::Size | carrick_host_jit::ArenaError::Allocate => {
                HostError::Allocate
            }
        })?;
        self.publication.publications += 1;
        self.publication.icache_syncs += 1;
        let entry = mapping.entry() as usize;
        Ok(HostCode {
            _mapping: mapping,
            entry,
            linked: block
                .linked_entry()
                .map(|offset| (block.guest().start(), entry + offset)),
            simd: block.uses_simd(),
        })
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
    fn prepare(&mut self, _block: &TranslatedBlock) -> Result<HostCode, HostError> {
        Err(HostError::UnsupportedHost)
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn execute(
        &mut self,
        block: &TranslatedBlock,
        code: &HostCode,
        cpu: &mut CpuState,
    ) -> Result<usize, HostError> {
        self.execute_with_memory(block, code, cpu, BlockMemory::default())
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn execute_with_memory(
        &mut self,
        block: &TranslatedBlock,
        code: &HostCode,
        cpu: &mut CpuState,
        memory: BlockMemory<'_>,
    ) -> Result<usize, HostError> {
        Ok(self.launch(block, code, cpu, memory, None).exit)
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn execute_chain(
        &mut self,
        block: &TranslatedBlock,
        code: &HostCode,
        cpu: &mut CpuState,
        memory: BlockMemory<'_>,
        budget: ChainBudget<'_>,
    ) -> Result<ChainExit<HostCode>, HostError> {
        Ok(self.launch(block, code, cpu, memory, Some(budget)))
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
    fn execute(
        &mut self,
        _block: &TranslatedBlock,
        _code: &HostCode,
        _cpu: &mut CpuState,
    ) -> Result<usize, HostError> {
        Err(HostError::UnsupportedHost)
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
impl HostBlockRunner {
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn launch(
        &mut self,
        block: &TranslatedBlock,
        code: &HostCode,
        cpu: &mut CpuState,
        memory: BlockMemory<'_>,
        budget: Option<ChainBudget<'_>>,
    ) -> ChainExit<HostCode> {
        let top = self.region.len() - 1;
        let el1 = cpu.pstate.el == carrick_softcpu_aarch64::state::ExceptionLevel::El1;
        let slot_banks = self.links[self.active_slot].get_or_insert_with(|| {
            Box::new(core::array::from_fn(|_| {
                core::array::from_fn(|_| SoftA64TargetTable::new(&SOFT_A64_TARGET_SEAL))
            }))
        });
        let bank = &slot_banks[usize::from(el1)][usize::from(code.simd)];
        self.region[top].load_from_for(cpu, code.simd);
        let slots = &mut self.region[top].slots;
        let mut remaining = 0;
        if let Some(budget) = &budget {
            slots[frame::CHAIN_LAST as usize / 8] = u64::MAX;
            slots[frame::CHAIN_RETIRED as usize / 8] = 0;
            remaining = budget.steps.saturating_sub(1);
            slots[frame::CHAIN_TABLE as usize / 8] = bank.records_ptr(&SOFT_A64_TARGET_SEAL) as u64;
            slots[frame::CHAIN_REMAINING as usize / 8] = remaining;
            slots[frame::CHAIN_PENDING as usize / 8] = budget
                .pending
                .map_or(0, |pending| core::ptr::from_ref(pending) as u64);
            slots[frame::CHAIN_POLL_MASK as usize / 8] = u64::from(budget.poll_mask);
        }
        slots[frame::INLINE_READ_TLB as usize / 8] = memory
            .read_tlb()
            .map_or(0, |plane| plane.entries_ptr() as u64);
        slots[frame::INLINE_WRITE_TLB as usize / 8] = memory
            .write_tlb()
            .map_or(0, |plane| plane.entries_ptr() as u64);
        // Derived from the whole region: host signal frames land below `top`.
        let slot = self.region.as_mut_ptr().wrapping_add(top);
        // SAFETY: `code.entry` is the RX start of an emitted AAPCS64
        // function (translate::entry_stub/common_exit) that takes the frame
        // in x0, restores x19..x30 and host SP before returning the exit
        // index in x0. `memory` is a sealed `BlockMemory<'_>` that only
        // `carrick-softcpu-aarch64::dispatch` can construct from live
        // `InlineReadLease` (`ReadTlbView`) and `InlineWriteLease`
        // (`WriteTlbView`) guards bound to the rank-2 `enter_inline_run`
        // `'run` scope (`InlineRunMemory<'run>`, which privately holds
        // `&'run mut SoftStage2` without exposing unmap or re-protect); every
        // installed entry comes from a non-`Copy`, invariant-lifetime `'run`
        // `InlineRamPage<'run>` whose 4 KiB backing remains mapped and
        // permission-valid for `'run`, lease acquisition clears any residual
        // entries even after `mem::forget`, and read-only loans can never
        // enter `WriteTlbView`.
        // Inline accesses probe those direct-mapped `SoftTlbPlane`s after
        // checking natural alignment and page span; invalid slots
        // (`TLB_TAG_INVALID`, bit 0 set) or a null plane exit before
        // transferring bytes. `slot` is the 16-byte aligned last frame of the
        // live region. Code and all backing allocations outlive the call. A
        // linked entry inherits this same frame, inline TLB pointers and ABI
        // prologue. The immutable bank can only name published entries of the
        // same SIMD mode and pins each mapping for the entire call. The
        // pending byte is loaded with LDARB while the AtomicU8 borrow is live.
        let index = unsafe {
            let block_fn =
                core::mem::transmute::<usize, extern "C" fn(*mut BlockFrame) -> u64>(code.entry);
            block_fn(slot)
        };
        self.region[top].slots[frame::INLINE_READ_TLB as usize / 8] = 0;
        self.region[top].slots[frame::INLINE_WRITE_TLB as usize / 8] = 0;
        self.region[top].store_to_for(cpu, code.simd);
        let slots = &mut self.region[top].slots;
        if budget.is_some() {
            let last = usize::try_from(slots[frame::CHAIN_LAST as usize / 8])
                .ok()
                .and_then(|index| bank.owner_at(&SOFT_A64_TARGET_SEAL, index))
                .cloned();
            let target = slots[frame::CHAIN_TARGET as usize / 8];
            let final_block = last.as_ref().map_or(block, |last| last.prepared().0);
            let table_miss = matches!(
                final_block.exits().get(index as usize),
                Some(
                    carrick_softcpu_aarch64::translate::BlockExit::Continue(_)
                        | carrick_softcpu_aarch64::translate::BlockExit::Indirect
                )
            ) && !bank
                .record_at(&SOFT_A64_TARGET_SEAL, frame::chain_slot(target))
                .is_some_and(|record| record.tag() == target && record.entry() != 0);
            slots[frame::CHAIN_TABLE as usize / 8] = 0;
            slots[frame::CHAIN_PENDING as usize / 8] = 0;
            ChainExit {
                exit: index as usize,
                last,
                preceding_blocks: remaining - slots[frame::CHAIN_REMAINING as usize / 8],
                preceding_instructions: slots[frame::CHAIN_RETIRED as usize / 8],
                indirect_target: ProgramCounter(target),
                table_miss,
            }
        } else {
            ChainExit::single(index as usize, cpu.pc)
        }
    }
}
#[cfg(all(test, not(all(target_arch = "aarch64", target_os = "linux"))))]
mod tests {
    use super::*;

    #[test]
    fn other_hosts_refuse_with_a_typed_error() {
        assert!(matches!(
            HostBlockRunner::new(),
            Err(HostError::UnsupportedHost)
        ));
    }
}

#[cfg(all(test, target_arch = "aarch64", target_os = "linux"))]
mod spawner_tests {
    use super::*;

    #[test]
    fn sibling_runner_inherits_the_roots_chaining_override() {
        let root = HostBlockRunner::new().unwrap().with_chaining(false);
        let sibling = HostBlockRunner::spawn(&root.spawner()).unwrap();
        assert!(!sibling.chain_blocks);
        assert_eq!(sibling.retain_blocks, root.retain_blocks);
        assert_eq!(sibling.retain_stage1, root.retain_stage1);
        assert_eq!(sibling.inline_memory, root.inline_memory);
    }
}
