//! Runs translated blocks on the host's own CPU.
//!
//! A block is a function with the C calling convention. It gets a frame at the top of a small stack of its own, and
//! leaves the guest's registers there. The guest can use every register of the host, `SP` included, because the frame
//! holds the host's.
use crate::dispatch::{
    BlockMemory, ChainBudget, ChainExit, ExecuteBlock, KeptBlock, ResidentBlock,
};
use crate::state::{CpuState, ExceptionLevel, ProgramCounter};
use crate::translate::frame::LinkBits;
use crate::translate::{BlockExit, BlockFrame, TranslatedBlock, frame};
use carrick_soft::FrameGpa;
use carrick_soft::arena::{ArenaCode, ArenaError, CodeArena, Held};
use carrick_soft::block_cache::{
    CodeBytes, CodeFootprint, TargetRecord, TargetTable, TargetTableBrand,
};
use carrick_soft::budget::{CpuBudget, HostBytes};
use carrick_wire::wrong;
use core::{num::NonZeroU64, ops::Range};

/// Why a block could not be launched on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostError {
    /// The host has no atomic instructions of its own (FEAT_LSE), and the guest's run as they are.
    NoAtomics,
}

/// Bytes of the region host SP points into while a block runs; a host signal
/// delivered mid-block writes its frame below the engine frame, inside it.
pub const FRAME_REGION_BYTES: usize = 64 * 1024;

/// An immutable executable block. It owns its code arena slot for as long as
/// the resident dispatcher entry lives, so no later publication can change
/// these instructions.
pub struct HostCode {
    mapping: ArenaCode,
    entry: usize,
    linked: Option<(ProgramCounter, usize)>,
    simd: bool,
}

impl CodeFootprint for HostCode {
    fn code_bytes(&self) -> CodeBytes {
        CodeBytes::new(self.mapping.slot_bytes())
    }
}

/// Whose the [`TargetTable`]s are.
enum TargetBrand {}

/// Only this file can open them.
struct TargetSeal(());

const SEAL: TargetSeal = TargetSeal(());

// SAFETY: `TargetSeal` is private to this module, has no public
// constructor, and does not implement `Default`.
unsafe impl TargetTableBrand for TargetBrand {
    type Seal = TargetSeal;
}

type Targets = TargetTable<TargetBrand, Held<ResidentBlock<HostCode>>, { LinkBits::MOST.get() }>;

const _: () = {
    assert!(core::mem::size_of::<TargetRecord>() == 16);
    assert!(core::mem::align_of::<TargetRecord>() == 8);
    assert!((1usize << frame::LINK_SHIFT) == 16);
    assert!(frame::LINK_PC == 0);
    assert!(frame::LINK_ENTRY == 8);
};

/// So many regimes have links at the same time.
const REGIMES: usize = 4;

/// Runs translated blocks natively on a Linux arm64 host.
pub struct HostBlockRunner {
    /// How large each of the tables in `links` is.
    bits: LinkBits,
    /// Lazily allocated `[regime_slot][el1][simd]` target table banks: up to 4
    /// pooled translation regimes (ASIDs, #4038) × EL0/EL1 (`SVC`/`ERET` drops
    /// zero links) × scalar/SIMD. Each regime slot is allocated only when used.
    links: [Option<Box<[[Targets; 2]; 2]>>; REGIMES],
    active_slot: usize,
    /// The engine frame region: the frame is its last element, so everything
    /// below it is headroom for host signal frames.
    region: Box<[BlockFrame]>,
}

impl HostBlockRunner {
    /// Its tables fit into this budget, and leave most of it for the blocks.
    pub fn new(budget: CpuBudget) -> Result<Self, HostError> {
        if !std::arch::is_aarch64_feature_detected!("lse") {
            return Err(HostError::NoAtomics);
        }
        let frames = FRAME_REGION_BYTES / core::mem::size_of::<BlockFrame>();
        Ok(Self {
            bits: LinkBits::within(budget),
            links: [const { None }; REGIMES],
            active_slot: 0,
            region: vec![BlockFrame::default(); frames].into_boxed_slice(),
        })
    }

    /// The tables of the active regime, for EL0 and EL1, and for blocks without and with SIMD.
    fn active_links(&mut self) -> &mut [[Targets; 2]; 2] {
        let bits = self.bits.get();
        self.links[self.active_slot].get_or_insert_with(|| {
            Box::new(core::array::from_fn(|_| {
                core::array::from_fn(|_| Targets::with_bits(&SEAL, bits))
            }))
        })
    }
}

impl ExecuteBlock for HostBlockRunner {
    type Error = HostError;
    type Code = HostCode;

    fn retain_blocks(&self) -> bool {
        true
    }

    fn retain_stage1(&self) -> bool {
        true
    }

    fn inline_memory(&self) -> bool {
        true
    }

    fn chain_blocks(&self) -> bool {
        true
    }

    fn links(&self) -> LinkBits {
        self.bits
    }

    fn table_bytes(&self) -> HostBytes {
        Targets::bytes(self.bits.get()).times(REGIMES * 2 * 2)
    }

    fn select_chain_slot(&mut self, slot: usize) {
        if slot < self.links.len() {
            self.active_slot = slot;
        }
    }

    fn unlink_slot(&mut self, slot: usize) -> bool {
        self.unlink_levels(slot, 0..2)
    }

    fn unlink_programs(&mut self, slot: usize) -> bool {
        self.unlink_levels(slot, 0..1)
    }

    fn link_block(&mut self, resident: &Held<ResidentBlock<HostCode>>) -> bool {
        let (_, code) = resident.prepared();
        if let Some((pc, entry)) = code.linked
            && let Some(entry) = NonZeroU64::new(entry as u64)
        {
            let index = self.bits.place(pc.0);
            let el1 = usize::from(resident.is_el1());
            let bank = &mut self.active_links()[el1][usize::from(code.simd)];
            if bank
                .owner_at(&SEAL, index)
                .is_some_and(|owner| Held::is(owner, resident))
            {
                return false;
            }
            bank.link(&SEAL, index, pc.0, entry, Held::clone(resident))
        } else {
            false
        }
    }

    fn forget(&mut self, gone: &Held<ResidentBlock<HostCode>>) {
        let (_, code) = gone.prepared();
        let Some((pc, entry)) = code.linked else {
            return;
        };
        let Some(entry) = NonZeroU64::new(entry as u64) else {
            return;
        };
        if wrong!(LinksKeepBlocks) {
            return;
        }
        // It has one place in each table, and only blocks of its own kind are in the same ones.
        let index = self.bits.place(pc.0);
        for (slot, regime) in self.links.iter_mut().enumerate() {
            if slot != self.active_slot && wrong!(LinksKeepBlocksElsewhere) {
                continue;
            }
            let Some(regime) = regime else { continue };
            let bank = &mut regime[usize::from(gone.is_el1())][usize::from(code.simd)];
            bank.unlink_if(&SEAL, index, pc.0, entry);
        }
    }

    fn unlink(&mut self, frame: Option<FrameGpa>) -> bool {
        let mut removed = false;
        for slot_banks in self.links.iter_mut().flatten() {
            for el_banks in slot_banks.iter_mut() {
                for bank in el_banks.iter_mut() {
                    let cleared = match frame {
                        None => bank.unlink_all(&SEAL),
                        Some(target) => bank.unlink_where(&SEAL, |owner| owner.frame() == target),
                    };
                    removed |= cleared > 0;
                }
            }
        }
        removed
    }

    fn prepare(
        &mut self,
        block: &TranslatedBlock,
        arena: &CodeArena,
        most: HostBytes,
    ) -> Result<HostCode, ArenaError> {
        let words = block.words();
        // SAFETY: the initialized u32 slice contains contiguous little-endian
        // instructions. The byte slice borrows exactly the same storage.
        let bytes =
            unsafe { core::slice::from_raw_parts(words.as_ptr().cast(), size_of_val(words)) };
        // One `pwrite` into a shared region and the cache maintenance for
        // these bytes: no mapping is created or re-protected per block.
        let mapping = arena.publish_within(bytes, most)?;
        let entry = mapping.entry() as usize;
        Ok(HostCode {
            mapping,
            entry,
            linked: block
                .linked_entry()
                .map(|offset| (block.guest().start(), entry + offset)),
            simd: block.uses_simd(),
        })
    }

    fn execute(
        &mut self,
        block: &KeptBlock,
        code: &HostCode,
        cpu: &mut CpuState,
    ) -> Result<usize, HostError> {
        self.execute_with_memory(block, code, cpu, BlockMemory::default())
    }

    fn execute_with_memory(
        &mut self,
        block: &KeptBlock,
        code: &HostCode,
        cpu: &mut CpuState,
        memory: BlockMemory<'_>,
    ) -> Result<usize, HostError> {
        Ok(self.launch(block, code, cpu, memory, None).exit)
    }

    fn execute_chain(
        &mut self,
        block: &KeptBlock,
        code: &HostCode,
        cpu: &mut CpuState,
        memory: BlockMemory<'_>,
        budget: ChainBudget<'_>,
    ) -> Result<ChainExit<HostCode>, HostError> {
        Ok(self.launch(block, code, cpu, memory, Some(budget)))
    }
}

impl HostBlockRunner {
    /// `levels` are those of the exceptions.
    fn unlink_levels(&mut self, slot: usize, levels: Range<usize>) -> bool {
        let Some(banks) = self.links.get_mut(slot).and_then(Option::as_mut) else {
            return false;
        };
        let mut removed = false;
        for bank in banks[levels].iter_mut().flatten() {
            removed |= bank.unlink_all(&SEAL) > 0;
        }
        removed
    }

    fn launch(
        &mut self,
        block: &KeptBlock,
        code: &HostCode,
        cpu: &mut CpuState,
        memory: BlockMemory<'_>,
        budget: Option<ChainBudget<'_>>,
    ) -> ChainExit<HostCode> {
        let top = self.region.len() - 1;
        let el1 = cpu.pstate.el == ExceptionLevel::El1;
        self.active_links();
        let Some(banks) = &self.links[self.active_slot] else {
            unreachable!("they are there now")
        };
        let bank = &banks[usize::from(el1)][usize::from(code.simd)];
        self.region[top].load_from_for(cpu, code.simd);
        let slots = &mut self.region[top].slots;
        let mut remaining = 0;
        if let Some(budget) = &budget {
            slots[frame::CHAIN_LAST as usize / 8] = u64::MAX;
            slots[frame::CHAIN_RETIRED as usize / 8] = 0;
            remaining = budget.steps.saturating_sub(1);
            slots[frame::CHAIN_TABLE as usize / 8] = bank.records_ptr(&SEAL) as u64;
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
        let seen = memory.code();
        slots[frame::CODE_EPOCH as usize / 8] =
            seen.map_or(0, |seen| core::ptr::from_ref(seen.place) as u64);
        slots[frame::CODE_SEEN as usize / 8] = seen.map_or(0, |seen| seen.count);
        // Derived from the whole region: host signal frames land below `top`.
        let slot = self.region.as_mut_ptr().wrapping_add(top);
        // SAFETY: `code.entry` is the RX start of an emitted AAPCS64
        // function (translate::entry_stub/common_exit) that takes the frame
        // in x0, restores x19..x30 and host SP before returning the exit
        // index in x0. The TLBs in `memory` are leases that live through the
        // call. Each entry came from an `InlineRamPage<'ram>`, whose page stays
        // mapped for `'ram`, and a page that may only be read never enters the
        // TLB for writes.
        // Inline accesses probe those direct-mapped `SoftTlbPlane`s after
        // checking natural alignment and page span; invalid slots
        // (`TLB_TAG_INVALID`, bit 0 set) or a null plane exit before
        // transferring bytes. `slot` is the 16-byte aligned last frame of the
        // live region. Code and all backing allocations outlive the call. A
        // linked entry inherits this same frame, inline TLB pointers and ABI
        // prologue. The immutable bank can only name published entries of the
        // same SIMD mode and pins each mapping for the entire call. The
        // pending byte is loaded with LDARB while the AtomicU8 borrow is live.
        TOGETHER[0].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        if TOGETHER[2].fetch_add(1, core::sync::atomic::Ordering::SeqCst) > 0 {
            TOGETHER[1].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        let index = unsafe {
            let block_fn =
                core::mem::transmute::<usize, extern "C" fn(*mut BlockFrame) -> u64>(code.entry);
            block_fn(slot)
        };
        TOGETHER[2].fetch_sub(1, core::sync::atomic::Ordering::SeqCst);
        self.region[top].slots[frame::CODE_EPOCH as usize / 8] = 0;
        self.region[top].slots[frame::INLINE_READ_TLB as usize / 8] = 0;
        self.region[top].slots[frame::INLINE_WRITE_TLB as usize / 8] = 0;
        self.region[top].store_to_for(cpu, code.simd);
        let slots = &mut self.region[top].slots;
        if budget.is_some() {
            let last = usize::try_from(slots[frame::CHAIN_LAST as usize / 8])
                .ok()
                .and_then(|index| bank.owner_at(&SEAL, index))
                .cloned();
            let target = slots[frame::CHAIN_TARGET as usize / 8];
            let final_block = last.as_ref().map_or(block, |last| last.prepared().0);
            let table_miss = matches!(
                final_block.exit(index as usize),
                Some(BlockExit::Continue(_) | BlockExit::Indirect)
            ) && !bank
                .record_at(&SEAL, self.bits.place(target))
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

/// In the trial only: launches, those that began while another CPU was in translated code, and who is in now.
pub static TOGETHER: [core::sync::atomic::AtomicU64; 3] = [const { core::sync::atomic::AtomicU64::new(0) }; 3];
