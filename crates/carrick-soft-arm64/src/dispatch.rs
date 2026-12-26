//! The dispatcher: split and translate the block at `cpu.pc`, run it through
//! an `ExecuteBlock` (the host launch, implemented outside this crate on an
//! arm64 host), map the exit index back to a guest exit, run its handler, and
//! repeat under a block budget. Resident blocks are reused only after checking
//! the current execute translation and the memory owner's code generation.
use crate::AtomicRmwOp;
use crate::exception::{Exception, take_exception};
use crate::handler::{
    self, AtomicOrdering, AtomicWidth, CodeGeneration, Event, ExclusiveMonitor, ExclusiveRefusal,
    ExclusiveShape, ExclusiveValue, Flush, GuestMemory, MemoryFault, Outcome, Recorded, RunMemory,
    TlbiNotice,
};
use crate::memory::MachineId;
use crate::mmu::{
    self, AccessClass, PermissionMode, Stage1Error, Stage1MemoryType, Stage1Registers,
};
use crate::physical_tlb::PhysicalTlb;
use crate::state::{CpuState, ExceptionLevel, ProgramCounter, VirtualAddress};
use crate::translate::frame::LinkBits;
use crate::translate::{
    BlockExit, BlockLimits, CODE_PAGE_BYTES, ExitReason, GuestInstruction, InlineAccessPolicy,
    InstructionClass, Terminator, TranslateError, TranslatedBlock, emit_block_for_run,
    is_load_exclusive, is_store_exclusive, split_block_for_run,
};
use alloc::vec::Vec;
use carrick_soft::arena::{ArenaError, CodeArena, Held, Placed};
use carrick_soft::block_cache::{
    BlockCache, BlockCacheL1Stats, CHAIN_QUANTUM, CodeFootprint, DEFAULT_REGIME_SLOTS, Kept,
    RegimeChainGeneration, RegimeChainState, RegimeChainTransition, ResidencyCensus, SlotMask,
    block_cache_l1_hash,
};
use carrick_soft::budget::{CpuBudget, HostBytes};
use carrick_soft::slow_path::{ChainWorkCounters, LinkDropCause};
use carrick_soft::{
    FrameGpa, GuestVa, InlineReadLease, InlineReadTlbStorage, InlineWriteLease,
    InlineWriteTlbStorage, LeafAccess, ReadTlbView, Stage1Leaf, VaMatch, WriteTlbView,
};
use carrick_wire::{Gpa, wrong};
use core::fmt;
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

/// Sealed, permission-checked inline TLB views, borrowed for one
/// native block launch inside an active dispatcher run.
///
/// The read and write plane views have distinct types ([`ReadTlbView`] vs
/// [`WriteTlbView`]) and private fields so outside callers cannot fabricate a
/// non-empty `BlockMemory` or swap a read plane into the write slot:
///
/// ```compile_fail,E0451
/// use carrick_soft_arm64::dispatch::BlockMemory;
///
/// let _ = BlockMemory {
///     read_tlb: None,
///     write_tlb: None,
///     window_tlb: None,
///     code: None,
/// };
/// ```
#[derive(Default)]
pub struct BlockMemory<'a> {
    read_tlb: Option<ReadTlbView<'a>>,
    write_tlb: Option<WriteTlbView<'a>>,
    window_tlb: Option<WriteTlbView<'a>>,
    code: Option<CodeSeen<'a>>,
}
/// How often code had changed before the CPU looked for a block, and where it can see whether that is still so.
#[derive(Clone, Copy)]
pub struct CodeSeen<'a> {
    pub place: &'a AtomicU64,
    pub count: u64,
}
impl<'a> BlockMemory<'a> {
    /// An empty inline memory view (no direct RAM loans).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            read_tlb: None,
            write_tlb: None,
            window_tlb: None,
            code: None,
        }
    }

    pub(crate) const fn new(
        read_tlb: Option<ReadTlbView<'a>>,
        write_tlb: Option<WriteTlbView<'a>>,
        window_tlb: Option<WriteTlbView<'a>>,
        code: Option<CodeSeen<'a>>,
    ) -> Self {
        Self {
            read_tlb,
            write_tlb,
            window_tlb,
            code,
        }
    }
    #[must_use]
    pub const fn code(&self) -> Option<CodeSeen<'a>> {
        self.code
    }

    /// Read-only inline TLB view for this launch, if active.
    #[must_use]
    pub const fn read_tlb(&self) -> Option<ReadTlbView<'a>> {
        self.read_tlb
    }

    /// Writable inline TLB view for this launch, if active.
    #[must_use]
    pub const fn write_tlb(&self) -> Option<WriteTlbView<'a>> {
        self.write_tlb
    }

    /// The same, for a copied exclusive window.
    #[must_use]
    pub const fn window_tlb(&self) -> Option<WriteTlbView<'a>> {
        self.window_tlb
    }
}

/// Asynchronous requests for a single run seat. The dispatcher owns delivery.
/// The soft AArch64 facade handles virtual timers and SGIs at the run
/// boundary (#4191).
#[derive(Default)]
pub struct RunControl(AtomicU8);

impl RunControl {
    const KICK: u8 = 1;
    const IRQ: u8 = 2;
    const RESCHEDULE: u8 = 4;

    /// Break a running chain to let the provider present an owed scheduler
    /// interrupt. A host cancellation remains independently deliverable.
    pub fn request_reschedule(&self) {
        self.0.fetch_or(Self::RESCHEDULE, Ordering::Release);
    }

    pub fn kick(&self) {
        self.0.fetch_or(Self::KICK, Ordering::Release);
    }

    /// Request an IRQ at a dispatcher boundary with IRQs unmasked. The
    /// synthetic IRQ witnesses use this request.
    pub fn request_irq(&self) {
        self.0.fetch_or(Self::IRQ, Ordering::Release);
    }

    /// Whether a kick, reschedule or IRQ request is outstanding, without taking it: a
    /// parked provider probes this after enrolling for its wake.
    pub fn requested(&self) -> bool {
        self.0.load(Ordering::Acquire) & (Self::KICK | Self::IRQ | Self::RESCHEDULE) != 0
    }

    fn take(&self, mask: u8) -> bool {
        self.pending(mask) && self.0.fetch_and(!mask, Ordering::AcqRel) & mask != 0
    }

    fn pending(&self, mask: u8) -> bool {
        self.0.load(Ordering::Acquire) & mask != 0
    }
}

/// The remaining guest step budget and the requests this launch can service.
pub struct ChainBudget<'a> {
    pub steps: u64,
    pub pending: Option<&'a AtomicU8>,
    pub poll_mask: u8,
}

/// Exit of the final block. The intermediate successful edges have already
/// retired their entire blocks and spent one step apiece.
pub struct ChainExit<C> {
    pub exit: usize,
    pub last: Option<Held<ResidentBlock<C>>>,
    pub preceding_blocks: u64,
    pub preceding_instructions: u64,
    pub indirect_target: ProgramCounter,
    /// Whether the final block left `chain_tail` because the target table missed
    /// (tag mismatch or empty slot), rather than budget exhaustion, a pending
    /// request, or a handler exit.
    pub table_miss: bool,
}

impl<C> ChainExit<C> {
    pub fn single(exit: usize, pc: ProgramCounter) -> Self {
        Self {
            exit,
            last: None,
            preceding_blocks: 0,
            preceding_instructions: 0,
            indirect_target: pc,
            table_miss: false,
        }
    }
}

/// Prepares translated code and runs it against the CPU's architectural state.
/// The implementation owns executable memory; this crate never executes it.
pub trait ExecuteBlock {
    type Error;
    /// Whatever it takes lies in the CPU's arena, where it counts.
    type Code: CodeFootprint;

    /// Whether the dispatcher may keep prepared blocks resident.
    fn retain_blocks(&self) -> bool {
        true
    }

    /// Whether to cache stage-1 translations on providers with a local seat.
    fn retain_stage1(&self) -> bool {
        true
    }

    /// Whether translated code reaches RAM by itself. Then the host also runs the exclusive windows and the atomic
    /// instructions as its own.
    fn inline_memory(&self) -> bool {
        false
    }

    fn execute_with_memory(
        &mut self,
        block: &KeptBlock,
        code: &Self::Code,
        cpu: &mut CpuState,
        _memory: BlockMemory<'_>,
    ) -> Result<usize, Self::Error> {
        self.execute(block, code, cpu)
    }

    fn chain_blocks(&self) -> bool {
        false
    }

    /// How large its tables of links are.
    fn links(&self) -> LinkBits {
        LinkBits::MOST
    }

    /// What those tables take of the host's memory at most. It never changes.
    fn table_bytes(&self) -> HostBytes {
        HostBytes::default()
    }

    /// Select the active pooled translation-regime slot (`0..4`) for subsequent
    /// [`Self::link_block`] and [`Self::execute_chain`] calls (#4038).
    fn select_chain_slot(&mut self, _slot: usize) {}

    /// Revoke all links in a single pooled translation-regime slot (`0..4`),
    /// returning whether at least one link record was removed (#4036, #4038).
    /// Defaults to [`Self::unlink`]`(None)` for single-slot executors.
    fn unlink_slot(&mut self, _slot: usize) -> bool {
        self.unlink(None)
    }

    /// The same, but the links between blocks of EL1 stay.
    fn unlink_programs(&mut self, slot: usize) -> bool {
        self.unlink_slot(slot)
    }

    /// The dispatcher admits links only after checking the current execute
    /// translation and code generation. All admitted links share the currently
    /// selected regime slot.
    /// Returns `true` when a new or updated link record was written.
    fn link_block(&mut self, _resident: &Held<ResidentBlock<Self::Code>>) -> bool {
        false
    }

    /// The CPU doesn't keep this block any longer. Whoever has a link to it still holds it, and then its memory isn't free.
    /// So every such link goes.
    fn forget(&mut self, _gone: &Held<ResidentBlock<Self::Code>>) {}

    /// Revoke links to a frame, or all links at a regime or TLBI boundary.
    /// Returns `true` when at least one occupied link record was removed.
    fn unlink(&mut self, _frame: Option<FrameGpa>) -> bool {
        false
    }

    fn execute_chain(
        &mut self,
        block: &KeptBlock,
        code: &Self::Code,
        cpu: &mut CpuState,
        memory: BlockMemory<'_>,
        _budget: ChainBudget<'_>,
    ) -> Result<ChainExit<Self::Code>, Self::Error> {
        let exit = self.execute_with_memory(block, code, cpu, memory)?;
        Ok(ChainExit::single(exit, cpu.pc))
    }

    /// Puts the code into `arena`, if the arena takes no more than `most` then.
    fn prepare(
        &mut self,
        block: &TranslatedBlock,
        arena: &CodeArena,
        most: HostBytes,
    ) -> Result<Self::Code, ArenaError>;

    /// Run the code prepared for `block`, update `cpu` on success, and return the
    /// index into the block's exit table.
    fn execute(
        &mut self,
        block: &KeptBlock,
        code: &Self::Code,
        cpu: &mut CpuState,
    ) -> Result<usize, Self::Error>;
}

/// Why `run` returned. `cpu` holds the exact state at that point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop<E> {
    /// A host request interrupted execution at a guest block boundary.
    Kicked,
    /// Recheck the slot's scheduler interrupt without cancelling this run.
    Reschedule,
    /// The block before `cpu.pc` wrote `ICC_SGI1R_EL1` with a target set
    /// that reaches another PE (`cpu.sgi_writes` holds it). The provider
    /// routes it to the other seats before this PE runs another block, and
    /// keeps what it holds: not a kick, not a hand-off (#3409).
    SgiSent,
    /// The memory asks for it ([`RunMemory::must_go_out`]). Do what it owes, and go on.
    GoOut,
    /// The CPU has waited for another one long enough.
    GiveWay,
    /// The block budget was spent; `cpu.pc` is the next block.
    Budget,
    /// The first word of a block could not be fetched.
    Fetch(VirtualAddress),
    /// The engine can't walk the guest's page tables for the next instruction.
    Tables(Stage1Error),
    /// A handler event the dispatcher does not absorb, at the instruction's PC.
    Event {
        instruction: GuestInstruction,
        event: Event,
    },
    Translate(TranslateError),
    /// The host launch failed, or returned an exit index outside the table.
    Execute(E),
    /// There is no room for a block, even without any other.
    NoRoom(ArenaError),
    BadExit(usize),
    /// A panic ended this CPU while it was running; its instruction may be done by half, so it never runs again.
    Broken,
}

/// Guest-engine work performed during one bounded run.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RunWork {
    pub retired_instructions: u64,
    /// Host launch attempts.
    pub dispatches: u64,
    /// Guest blocks that ran to a valid exit, including native chain edges.
    pub executed_blocks: u64,
    /// Calls to split and decode a block.
    pub decoded_blocks: u64,
    /// Calls to emit a decoded block.
    pub emitted_blocks: u64,
    pub stage1_walks: u64,
    /// Exits into a scalar, pair, atomic or cache-zero memory handler.
    pub memory_exits: u64,
    /// How often a page got a new version while a block was made from it.
    pub moved_under_a_block: u64,
    /// Whole-cache discards of resident code: an `IC IALLU`/`IC IALLUIS`
    /// event, or a call that found its resident code under another context.
    pub code_flushes: u64,
    /// Stage-1 TLB invalidations taken (`TLBI` events).
    pub tlb_invalidations: u64,
    /// Chained launches that ran every step [`CHAIN_QUANTUM`] gave them and
    /// returned to the dispatcher for nothing else: no handler, table miss,
    /// request or run budget ended them (#4171).
    pub quantum_exits: u64,
    /// How often it has given its core away.
    pub gave_way: u64,
    /// Shared target-table and chaining counters (#3863).
    pub chain: ChainWorkCounters,
}

impl RunWork {
    /// Add another bounded run's work to this running total.
    pub fn accumulate(&mut self, other: Self) {
        let Self {
            retired_instructions,
            dispatches,
            executed_blocks,
            decoded_blocks,
            emitted_blocks,
            stage1_walks,
            memory_exits,
            moved_under_a_block,
            code_flushes,
            tlb_invalidations,
            quantum_exits,
            gave_way,
            chain,
        } = other;
        self.retired_instructions = self
            .retired_instructions
            .saturating_add(retired_instructions);
        self.dispatches = self.dispatches.saturating_add(dispatches);
        self.executed_blocks = self.executed_blocks.saturating_add(executed_blocks);
        self.decoded_blocks = self.decoded_blocks.saturating_add(decoded_blocks);
        self.emitted_blocks = self.emitted_blocks.saturating_add(emitted_blocks);
        self.stage1_walks = self.stage1_walks.saturating_add(stage1_walks);
        self.memory_exits = self.memory_exits.saturating_add(memory_exits);
        self.moved_under_a_block = self.moved_under_a_block.saturating_add(moved_under_a_block);
        self.code_flushes = self.code_flushes.saturating_add(code_flushes);
        self.tlb_invalidations = self.tlb_invalidations.saturating_add(tlb_invalidations);
        self.quantum_exits = self.quantum_exits.saturating_add(quantum_exits);
        self.gave_way = self.gave_way.saturating_add(gave_way);
        self.chain.accumulate(chain);
    }
}

/// The result of a bounded run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report<E> {
    /// Budget steps, including instruction aborts taken before a launch.
    pub blocks: u64,
    pub work: RunWork,
    pub undefined_el0_deliveries: u64,
    pub pc: ProgramCounter,
    pub stop: Stop<E>,
}

impl<E: fmt::Debug> fmt::Display for Report<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "boots to PC={:#x} after {} blocks (EL0 undefined deliveries: {}) / ",
            self.pc.0, self.blocks, self.undefined_el0_deliveries
        )?;
        match self.stop {
            Stop::Kicked => write!(f, "stops at a host kick"),
            Stop::Reschedule => write!(f, "stops for a scheduler interrupt"),
            Stop::GoOut => write!(f, "stops because another CPU wants to be alone"),
            Stop::GiveWay => write!(f, "stops because it waits for another CPU"),
            Stop::SgiSent => write!(f, "stops to route an SGI to another PE"),
            Stop::Budget => write!(f, "stops at the block budget"),
            Stop::Fetch(a) => write!(f, "fails at: instruction fetch from {:#x}", a.0),
            Stop::Tables(refused) => write!(f, "fails at: page tables: {refused:?}"),
            Stop::Event {
                instruction: i,
                event: Event::MmuEnable { value },
            } => write!(
                f,
                "fails at: SCTLR_EL1.M enable at PC={:#x} (word {:#010x}, value {:#x})",
                i.pc().0,
                i.word(),
                value.0
            ),
            Stop::Event {
                instruction: i,
                event: Event::MemoryFault(m),
            } => write!(
                f,
                "fails at: unmapped guest access {:#x} at PC={:#x} (word {:#010x}, {:?})",
                m.address.0,
                i.pc().0,
                i.word(),
                i.instruction()
            ),
            Stop::Event {
                instruction: i,
                event,
            } => write!(
                f,
                "fails at: {:?} at PC={:#x} (word {:#010x}, {:?})",
                event,
                i.pc().0,
                i.word(),
                i.class()
            ),
            Stop::Translate(e) => write!(f, "fails at: translation {e:?}"),
            Stop::Execute(ref e) => write!(f, "fails at: host launch {e:?}"),
            Stop::NoRoom(refused) => write!(f, "fails at: room for a block: {refused:?}"),
            Stop::BadExit(i) => write!(f, "fails at: exit index {i} outside the block"),
            Stop::Broken => write!(f, "is broken after a panic"),
        }
    }
}

/// Events the dispatcher absorbs and continues past.
fn absorbed(event: Event) -> bool {
    matches!(
        event,
        Event::Tlbi(_)
            | Event::Ic(_)
            | Event::IcFrame(_)
            | Event::Hint(crate::Hint::Sev | crate::Hint::Sevl)
    )
}

fn fetch_address_with_leaf(
    cpu: &CpuState,
    memory: &mut MeasuredMemory<'_, '_, '_>,
    pc: ProgramCounter,
) -> Result<(Gpa, u8, bool), Stage1Error> {
    if !mmu::enabled(cpu) {
        return mmu::translate(
            cpu,
            memory,
            pc.0,
            LeafAccess::Execute,
            AccessClass::Ordinary,
        )
        .map(|pa| (Gpa(pa), 12, true));
    }
    memory.translate_stage1_with_leaf(
        cpu,
        GuestVa::new(pc.0),
        LeafAccess::Execute,
        AccessClass::Ordinary,
    )
}

fn fetch_address(
    cpu: &CpuState,
    memory: &mut impl GuestMemory,
    pc: ProgramCounter,
) -> Result<Gpa, Stage1Error> {
    mmu::translate(
        cpu,
        memory,
        pc.0,
        LeafAccess::Execute,
        AccessClass::Ordinary,
    )
    .map(Gpa)
}

fn read_word(memory: &mut impl GuestMemory, pa: Gpa) -> Result<u32, MemoryFault> {
    let mut bytes = [0; 4];
    memory.fetch(VirtualAddress(pa.0), &mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct BlockKey {
    pc: u64,
    /// Not the space that maps it: a kernel's code is the same in all of them, and so is that of a program and its child.
    frame: FrameGpa,
    el1: bool,
    /// It says which accesses a block may do by itself.
    sctlr: u64,
}

impl BlockKey {
    fn for_cpu(cpu: &CpuState, frame: FrameGpa) -> Self {
        Self {
            pc: cpu.pc.0,
            frame,
            el1: cpu.pstate.el == ExceptionLevel::El1,
            sctlr: if wrong!(BlocksForAnySctlr) {
                0
            } else {
                cpu.el1.sctlr.0
            },
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CodeIdentity {
    frame: FrameGpa,
    generation: CodeGeneration,
}

/// One of a block's exits.
#[derive(Clone, Copy)]
struct KeptExit {
    exit: BlockExit,
    /// The instruction that it stops at is the first one of an exclusive window.
    opens_window: bool,
}

/// What is left of a block once it has been translated, besides its code.
pub struct KeptBlock {
    start: ProgramCounter,
    instructions: usize,
    terminator: Terminator,
    inline_memory: bool,
    exits: Placed<[KeptExit]>,
}

impl KeptBlock {
    fn new(
        block: &TranslatedBlock,
        arena: &CodeArena,
        most: HostBytes,
    ) -> Result<KeptBlock, ArenaError> {
        let guest = block.guest();
        let exits = block.exits().iter().map(|&exit| KeptExit {
            exit,
            opens_window: matches!(exit, BlockExit::Handler(i) if guest.window_at(i.pc())),
        });
        let exits: Vec<KeptExit> = exits.collect();
        Ok(KeptBlock {
            start: guest.start(),
            instructions: guest.instructions().len(),
            terminator: block.terminator(),
            inline_memory: block.has_inline_memory(),
            exits: arena.place(&exits, most)?,
        })
    }
    pub fn start(&self) -> ProgramCounter {
        self.start
    }
    /// How many it has.
    pub fn instructions(&self) -> u64 {
        self.instructions as u64
    }
    pub fn exit(&self, index: usize) -> Option<BlockExit> {
        self.exits.get(index).map(|kept| kept.exit)
    }
}

/// Finds room for something in the arena: `take` does so if the arena takes no more than it says then. If there is none
/// within the budget, other blocks go.
fn find_room<X: ExecuteBlock, T>(
    blocks: &mut BlockCache<BlockKey, Held<ResidentBlock<X::Code>>>,
    executor: &mut X,
    (arena, most): (&CodeArena, HostBytes),
    mut take: impl FnMut(&mut X, &CodeArena, HostBytes) -> Result<T, ArenaError>,
) -> Result<T, ArenaError> {
    loop {
        match take(executor, arena, most) {
            Err(ArenaError::Full) => {
                let gone = blocks.evict_one().ok_or(ArenaError::Full)?;
                executor.forget(&gone);
            }
            done => return done,
        }
    }
}

pub struct ResidentBlock<C> {
    identity: CodeIdentity,
    el1: bool,
    prepared: (KeptBlock, C),
}

impl<C> ResidentBlock<C> {
    pub fn frame(&self) -> FrameGpa {
        self.identity.frame
    }

    /// Whether this resident block was translated for `EL1` (`true`) or `EL0` (`false`).
    #[must_use]
    pub fn is_el1(&self) -> bool {
        self.el1
    }

    pub fn prepared(&self) -> (&KeptBlock, &C) {
        (&self.prepared.0, &self.prepared.1)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CacheContext {
    domain: MachineId,
    limits: BlockLimits,
    /// How large the executor's tables of links are. A block has that in its code.
    links: Option<LinkBits>,
    inline_memory: bool,
}

type InlineRegimeKey = (Stage1Registers, PermissionMode, PermissionMode);

/// One privilege bank (`EL0` or `EL1`) of permission-typed inline RAM TLB
/// storage paired with the exact stage-1 register and permission regime they
/// were populated under.
struct InlineBankStorage {
    regime: Option<InlineRegimeKey>,
    read: InlineReadTlbStorage,
    write: InlineWriteTlbStorage,
}

impl InlineBankStorage {
    fn new() -> Self {
        Self {
            regime: None,
            read: InlineReadTlbStorage::new(),
            write: InlineWriteTlbStorage::new(),
        }
    }

    fn flush(&mut self) {
        self.read.flush();
        self.write.flush();
        self.regime = None;
    }

    fn lease<'storage, 'run>(&'storage mut self) -> InlineBankLease<'storage, 'run> {
        self.regime = None;
        InlineBankLease {
            regime: &mut self.regime,
            read: self.read.lease(),
            write: self.write.lease(),
        }
    }
}

/// Active RAII borrow of one privilege bank's read and write inline TLB leases
/// scoped to one rank-2 `'run` lifetime. Dropping `InlineBankLease` drops both
/// [`InlineReadLease`] and [`InlineWriteLease`], unconditionally flushing every
/// installed slot.
struct InlineBankLease<'storage, 'run> {
    regime: &'storage mut Option<InlineRegimeKey>,
    read: InlineReadLease<'storage, 'run>,
    write: InlineWriteLease<'storage, 'run>,
}

impl InlineBankLease<'_, '_> {
    fn flush(&mut self) {
        self.read.flush();
        self.write.flush();
        *self.regime = None;
    }

    fn flush_keeping_regime(&mut self) {
        self.read.flush();
        self.write.flush();
    }

    fn evict_va(&mut self, va: GuestVa) {
        let _ = self.read.evict_va(va, VaMatch::Low56);
        let _ = self.write.evict_va(va, VaMatch::Low56);
    }
}

const A64_REGIME_SLOTS: usize = DEFAULT_REGIME_SLOTS;

type A64ChainDomain = (Option<MachineId>, bool);
type A64ChainGeneration = RegimeChainGeneration<A64ChainDomain, Stage1Registers, BlockLimits>;
type A64ChainState =
    RegimeChainState<A64ChainDomain, Stage1Registers, BlockLimits, A64_REGIME_SLOTS>;

fn unlink_executor_slots<X: ExecuteBlock>(
    executor: &mut X,
    mask: SlotMask<A64_REGIME_SLOTS>,
) -> bool {
    let mut removed = false;
    for slot in mask.iter() {
        removed |= executor.unlink_slot(slot);
    }
    removed
}

/// The links between blocks, and what a flush has to know to cut the right ones.
struct Linked<'a, X> {
    executor: &'a mut X,
    chain_state: &'a mut A64ChainState,
    own_code: &'a mut [bool; A64_REGIME_SLOTS],
    chaining: bool,
}

/// What a `TLBI` names goes: links to blocks, and translations. What is lent to translated code is up to the caller.
fn drop_translations<X: ExecuteBlock>(
    flush: Flush,
    tlb: &mut A64Tlb,
    linked: &mut Linked<'_, X>,
    work: &mut RunWork,
) {
    let Linked {
        executor,
        chain_state,
        own_code,
        chaining,
    } = linked;
    let links = match flush {
        Flush::Page { va, asid } => {
            let _ = tlb.evict_va(va, VaMatch::Low56, |r| {
                asid.is_none_or(|asid| r.asid() == asid)
            });
            // Of every regime that has run code there, because a page of the kernel is in all of them.
            chain_state.invalidate_va(va, |r| {
                !wrong!(PageFlushIsForOneSpace) || asid.is_none_or(|asid| r.asid() == asid)
            })
        }
        Flush::Space(asid) => {
            if !wrong!(SpaceFlushLeavesPages) {
                let _ = tlb.evict_non_global_where(|r| r.asid() == asid);
            }
            // A kernel's code is global, so this flush isn't for its links. It flushes a space each time that it goes to one.
            let mut kept = [None; A64_REGIME_SLOTS];
            for (slot, kept) in kept.iter_mut().enumerate() {
                let regime = chain_state.slot_regime(slot).filter(|r| r.asid() == asid);
                if regime.is_none() || core::mem::take(&mut own_code[slot]) {
                    continue;
                }
                *kept = regime;
                if *chaining && !wrong!(ProgramsKeepTheirLinks) && executor.unlink_programs(slot) {
                    work.chain.record_link_drop(Some(LinkDropCause::Tlb));
                }
            }
            chain_state.invalidate_where(|r| r.asid() == asid && !kept.contains(&Some(*r)))
        }
        Flush::All => {
            tlb.invalidate();
            chain_state.invalidate_all()
        }
    };
    if *chaining && unlink_executor_slots(*executor, links) {
        work.chain.record_link_drop(Some(LinkDropCause::Tlb));
    }
}

/// Tells the others what this CPU has dropped itself.
fn record_broadcast_tlbi<X: ExecuteBlock>(
    flush: Flush,
    memory: &mut MeasuredMemory<'_, '_, '_>,
    linked: &mut Linked<'_, X>,
    tlb_epoch: &mut Option<(MachineId, u64)>,
    persist_domain: Option<MachineId>,
    work: &mut RunWork,
) {
    let prev_tlb_gen = memory.inner.tlb_generation();
    let recorded = memory.inner.record_tlbi(flush);
    if recorded == Recorded::WhenOut {
        // The count goes up later. When this CPU comes in again, it finds its own flush among the others'.
        return;
    }
    let new_tlb_gen = memory.inner.tlb_generation();
    let sole_bump = prev_tlb_gen != 0 && new_tlb_gen == prev_tlb_gen.wrapping_add(1);
    if sole_bump {
        let _ = (linked.chain_state).advance_tlb_generation_checked(prev_tlb_gen, new_tlb_gen);
        *tlb_epoch = persist_domain.map(|d| (d, new_tlb_gen));
    } else {
        // Concurrent sibling TLBI or exhaustion: fail closed.
        drop_translations(Flush::All, memory.tlb, linked, work);
        memory.flush_inline();
        *tlb_epoch = persist_domain.and_then(|d| (new_tlb_gen != 0).then_some((d, new_tlb_gen)));
    }
}

/// After so many `ISB`s in translated code, a CPU gives its core away once. A guest's loop runs one each time that it looks for
/// what another CPU is to do, and that one may be waiting for a core.
///
/// Bare: a count of instructions.
const PATIENCE: u64 = 1000;

/// What a `TLBI` names, and whether it is for every CPU.
fn classify_tlbi(notice: TlbiNotice, tcr: u64) -> (Flush, bool) {
    use crate::TlbiOperation as Op;
    let va = || mmu::decode_tlbi_va(notice.operand);
    let asid = || mmu::decode_tlbi_asid(notice.operand, tcr);
    let page = |asid| Flush::Page { va: va(), asid };
    match notice.operation {
        Op::Vae1 | Op::Vale1 => (page(Some(asid())), false),
        Op::Vae1is | Op::Vae1os | Op::Vale1is | Op::Vale1os => (page(Some(asid())), true),
        Op::Vaae1 | Op::Vaale1 => (page(None), false),
        Op::Vaae1is | Op::Vaae1os | Op::Vaale1is | Op::Vaale1os => (page(None), true),
        Op::Aside1 => (Flush::Space(asid()), false),
        Op::Aside1is | Op::Aside1os => (Flush::Space(asid()), true),
        _ => (Flush::All, true),
    }
}

type A64Tlb = PhysicalTlb<Stage1Registers, PermissionMode, Stage1MemoryType, A64_REGIME_SLOTS>;
struct DispatchState<C> {
    context: Option<CacheContext>,
    blocks: BlockCache<BlockKey, Held<ResidentBlock<C>>>,
    tlb: A64Tlb,
    tlb_epoch: Option<(MachineId, u64)>,
    /// Shared multi-regime chain-lifecycle state machine (`carrick-soft`)
    /// governing persistent `TargetTable` links across ASIDs, quanta, and
    /// narrow `TLBI` maintenance (#4036, #4038).
    chain_state: A64ChainState,
    /// For each of its slots, whether EL1 has run code there that isn't global.
    own_code: [bool; A64_REGIME_SLOTS],
}

#[derive(Clone, Copy, Default)]
struct InlineBankPoolState {
    stage1: [Option<Stage1Registers>; A64_REGIME_SLOTS],
    lru: [u64; A64_REGIME_SLOTS],
    lru_clock: u64,
    active_slot: usize,
}

impl InlineBankPoolState {
    fn reset(&mut self) {
        self.stage1 = [None; A64_REGIME_SLOTS];
        self.lru = [0; A64_REGIME_SLOTS];
        self.lru_clock = 0;
        self.active_slot = 0;
    }

    fn next_lru(&mut self) -> u64 {
        self.lru_clock = self.lru_clock.wrapping_add(1);
        self.lru_clock
    }
}

/// Compiled code, stage-1 `PhysicalTlb`, EL0/EL1 inline TLB storage, and
/// shared [`RegimeChainState`] kept across [`run`] calls.
///
/// Code, stage-1 translations, and native chain links persist across quanta and
/// clean provider exits only while `GuestMemory::code_cache_domain`, non-zero
/// `code_epoch`, and non-zero `tlb_generation` match; any domain, code-epoch,
/// or TLB-generation change invalidates immediately, and `0` fails closed.
pub struct DispatchCache<C> {
    state: DispatchState<C>,
    /// Where the blocks are, with all that belongs to them.
    arena: CodeArena,
    budget: CpuBudget,
    /// What the tables for translated code take of the host's memory, without the executor's. They never grow.
    tables: HostBytes,
    /// Pooled `[regime_slot][el1]` inline RAM banks so up to 4
    /// active ASIDs × EL0/EL1 (`SVC`/`ERET`) keep their hot pages resident.
    inline_banks: [[InlineBankStorage; 2]; A64_REGIME_SLOTS],
}

impl<C> Default for DispatchCache<C> {
    fn default() -> Self {
        Self::new(CpuBudget::DEFAULT)
    }
}

impl<C> DispatchCache<C> {
    pub fn new(budget: CpuBudget) -> Self {
        let blocks = BlockCache::new(budget.residency());
        Self {
            tables: blocks.bytes().plus(budget.for_pages(A64_REGIME_SLOTS)),
            budget,
            arena: CodeArena::new(),
            state: DispatchState {
                context: None,
                blocks,
                tlb: PhysicalTlb::default(),
                tlb_epoch: None,
                chain_state: RegimeChainState::new(VaMatch::Low56, budget.pages(A64_REGIME_SLOTS)),
                own_code: [false; A64_REGIME_SLOTS],
            },
            inline_banks: core::array::from_fn(|_| {
                [InlineBankStorage::new(), InlineBankStorage::new()]
            }),
        }
    }

    /// All of the host's memory that translated code takes now, without the executor's tables. With them it stays within the
    /// budget. Two things aren't in it: what the CPU has anyway, such as its TLB, and what it needs for a moment while it
    /// translates one block.
    #[must_use]
    pub fn translation_bytes(&self) -> HostBytes {
        self.tables.plus(self.arena.bytes())
    }

    /// Resident code now, and its high-water mark.
    pub fn census(&self) -> ResidencyCensus {
        self.state.blocks.census()
    }

    /// Direct-mapped L1 slot index hit/miss counters on this cache's
    /// [`BlockCache`].
    #[must_use]
    pub fn block_cache_l1_stats(&self) -> BlockCacheL1Stats {
        self.state.blocks.l1_stats()
    }

    /// Whether all read-side inline TLB storage banks hold zero borrowed
    /// entries (must always hold outside an active run).
    #[must_use]
    pub fn inline_read_is_empty(&self) -> bool {
        self.inline_banks
            .iter()
            .flatten()
            .all(|bank| bank.read.is_empty())
    }

    /// Whether all write-side inline TLB storage banks hold zero borrowed
    /// entries (must always hold outside an active run).
    #[must_use]
    pub fn inline_write_is_empty(&self) -> bool {
        self.inline_banks
            .iter()
            .flatten()
            .all(|bank| bank.write.is_empty())
    }

    /// Drop all resident code, persistent stage-1 translations, inline TLB
    /// banks, and chain lifecycle state.
    pub fn clear(&mut self) {
        self.state.context = None;
        self.state.blocks.clear();
        self.state.tlb.invalidate();
        self.state.tlb_epoch = None;
        self.state.chain_state.reset();
        for bank in self.inline_banks.iter_mut().flatten() {
            bank.flush();
        }
    }
}

struct MeasuredMemory<'a, 'b, 'run> {
    inline_banks: &'a mut [[InlineBankLease<'b, 'run>; 2]; A64_REGIME_SLOTS],
    inline_pool: &'a mut InlineBankPoolState,
    inner: &'a mut (dyn RunMemory<'run> + 'a),
    walks: u64,
    retain_stage1: bool,
    inline_memory: bool,
    tlb: &'a mut PhysicalTlb<Stage1Registers, PermissionMode, Stage1MemoryType, A64_REGIME_SLOTS>,
}

impl MeasuredMemory<'_, '_, '_> {
    fn bank_index(cpu: &CpuState) -> usize {
        usize::from(cpu.pstate.el == ExceptionLevel::El1)
    }

    fn regime_key(cpu: &CpuState) -> InlineRegimeKey {
        (
            Stage1Registers::for_cpu(cpu),
            PermissionMode::for_access(cpu, LeafAccess::Read, AccessClass::Ordinary),
            PermissionMode::for_access(cpu, LeafAccess::Write, AccessClass::Ordinary),
        )
    }

    fn select_inline_slot(&mut self, regs: Stage1Registers) -> usize {
        if self.inline_pool.stage1[self.inline_pool.active_slot] == Some(regs) {
            self.inline_pool.lru[self.inline_pool.active_slot] = self.inline_pool.next_lru();
            return self.inline_pool.active_slot;
        }
        if let Some(found) = self
            .inline_pool
            .stage1
            .iter()
            .position(|slot| *slot == Some(regs))
        {
            self.inline_pool.lru[found] = self.inline_pool.next_lru();
            self.inline_pool.active_slot = found;
            return found;
        }
        let chosen = if let Some(free) = self.inline_pool.stage1.iter().position(Option::is_none) {
            free
        } else {
            let lru = self
                .inline_pool
                .lru
                .iter()
                .enumerate()
                .min_by_key(|&(_, &tick)| tick)
                .map_or(0, |(idx, _)| idx);
            self.inline_banks[lru][0].flush();
            self.inline_banks[lru][1].flush();
            lru
        };
        self.inline_pool.stage1[chosen] = Some(regs);
        self.inline_pool.lru[chosen] = self.inline_pool.next_lru();
        self.inline_pool.active_slot = chosen;
        chosen
    }

    fn sync_inline_regime(&mut self, cpu: &CpuState) -> (usize, usize) {
        let key = Self::regime_key(cpu);
        let slot = self.select_inline_slot(key.0);
        let el_idx = Self::bank_index(cpu);
        let bank = &mut self.inline_banks[slot][el_idx];
        if *bank.regime != Some(key) {
            if bank.regime.is_some() {
                bank.flush();
            }
            *bank.regime = Some(key);
        }
        (slot, el_idx)
    }

    fn flush_inline(&mut self) {
        for slot_banks in self.inline_banks.iter_mut() {
            for bank in slot_banks.iter_mut() {
                bank.flush_keeping_regime();
            }
        }
    }

    fn evict_inline_va(&mut self, va: GuestVa) {
        for slot_banks in self.inline_banks.iter_mut() {
            for bank in slot_banks.iter_mut() {
                bank.evict_va(va);
            }
        }
    }

    fn flush_inline_asid(&mut self, asid: u16) {
        for (slot, slot_banks) in self.inline_banks.iter_mut().enumerate() {
            let matches_pool = self.inline_pool.stage1[slot].is_some_and(|r| r.asid() == asid);
            for bank in slot_banks.iter_mut() {
                if matches_pool || bank.regime.is_some_and(|(r, _, _)| r.asid() == asid) {
                    bank.flush_keeping_regime();
                }
            }
        }
    }

    fn inline_ram(
        &mut self,
        cpu: &CpuState,
        allow_write: bool,
        monitor: &ExclusiveMonitor,
        code_seen: Option<u64>,
    ) -> BlockMemory<'_> {
        if !self.inline_memory || !mmu::enabled(cpu) {
            return BlockMemory::empty();
        }
        let (slot, idx) = self.sync_inline_regime(cpu);
        let bank = &self.inline_banks[slot][idx];
        // The note of an open load has to hear of each store.
        let writes = (allow_write && !monitor.is_open()).then(|| bank.write.view());
        let window = writes.filter(|_| !monitor.whole_window);
        BlockMemory::new(
            Some(bank.read.view()),
            if wrong!(StrayStoresTakeThePages) {
                window
            } else {
                writes
            },
            window,
            code_seen
                .zip(self.inner.code_epoch_place())
                .map(|(count, place)| CodeSeen { place, count }),
        )
    }

    /// Lends translated code the page at `va` for writing. Does its next run find it there? If not, the instruction that
    /// wants it has to go to the handler, or it would come back here for ever.
    fn lend(
        &mut self,
        cpu: &CpuState,
        allow_write: bool,
        monitor: &ExclusiveMonitor,
        va: GuestVa,
        for_window: bool,
    ) -> bool {
        let (write, ordinary) = (LeafAccess::Write, AccessClass::Ordinary);
        let found = self.translate_stage1_with_type(cpu, va, write, ordinary);
        if wrong!(LentInVain) {
            return found.is_ok();
        }
        let lent = self.inline_ram(cpu, allow_write, monitor, None);
        let lent = if for_window {
            lent.window_tlb()
        } else {
            lent.write_tlb()
        };
        found.is_ok() && lent.is_some_and(|lent| lent.loan(va).is_valid())
    }

    fn translate_stage1_with_leaf_and_type(
        &mut self,
        cpu: &CpuState,
        va: GuestVa,
        access: LeafAccess,
        class: AccessClass,
    ) -> Result<(Gpa, Stage1MemoryType, u8, bool), Stage1Error> {
        let mode = PermissionMode::for_access(cpu, access, class);
        let (pa, mem_type, leaf_shift, global) = if self.retain_stage1 {
            if let Some(found) =
                self.tlb
                    .probe_with_leaf(Stage1Registers::for_cpu(cpu), va, access, mode)
            {
                found
            } else {
                let leaf = mmu::walk(cpu, self, va.raw(), access, class)?;
                let pa = Gpa(leaf.output().raw());
                let mem_type = Stage1MemoryType::from_mair(cpu.el1.mair.0, leaf.attr_index());
                let shift = mmu::leaf_shift(leaf.level());
                let _ =
                    self.tlb
                        .fill_with_leaf(va, access, mode, pa, mem_type, shift, leaf.global());
                (pa, mem_type, shift, leaf.global())
            }
        } else {
            let leaf = mmu::walk(cpu, self, va.raw(), access, class)?;
            (
                Gpa(leaf.output().raw()),
                Stage1MemoryType::from_mair(cpu.el1.mair.0, leaf.attr_index()),
                mmu::leaf_shift(leaf.level()),
                leaf.global(),
            )
        };
        // Normal-only invariant: Device pages (`MAIR` `attr & 0xf0 == 0`) NEVER
        // enter `SoftTlbPlane`, so every Device access (including unaligned
        // loads/stores and `DC ZVA`) takes `handler.rs` and enforces Alignment.
        if self.inline_memory && class == AccessClass::Ordinary && mem_type.is_normal() {
            let (slot, idx) = self.sync_inline_regime(cpu);
            let va_page = GuestVa::new(va.raw() & !(CODE_PAGE_BYTES - 1));
            let frame = FrameGpa::new(pa.0 & !(CODE_PAGE_BYTES - 1));
            match access {
                LeafAccess::Read => {
                    if let Some(page) = self.inner.inline_ram_page(frame, false) {
                        let _ = self.inline_banks[slot][idx]
                            .read
                            .install_pinned_with_leaf_shift(va_page, page, leaf_shift);
                    }
                }
                LeafAccess::Write => {
                    if let Some(page) = self.inner.inline_ram_page(frame, true) {
                        let _ = self.inline_banks[slot][idx]
                            .write
                            .install_pinned_with_leaf_shift(va_page, page, leaf_shift);
                    }
                }
                LeafAccess::Execute => {}
            }
        }
        Ok((pa, mem_type, leaf_shift, global))
    }

    fn translate_stage1_with_leaf(
        &mut self,
        cpu: &CpuState,
        va: GuestVa,
        access: LeafAccess,
        class: AccessClass,
    ) -> Result<(Gpa, u8, bool), Stage1Error> {
        self.translate_stage1_with_leaf_and_type(cpu, va, access, class)
            .map(|(pa, _, shift, global)| (pa, shift, global))
    }
}

impl GuestMemory for MeasuredMemory<'_, '_, '_> {
    fn read(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.inner.read(address, bytes)
    }

    fn fetch(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.inner.fetch(address, bytes)
    }

    fn write(&mut self, address: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
        self.inner.write(address, bytes)
    }

    fn atomic_load(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        self.inner.atomic_load(address, width, ordering)
    }

    fn atomic_store(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        value: u64,
        ordering: AtomicOrdering,
    ) -> Result<(), MemoryFault> {
        self.inner.atomic_store(address, width, value, ordering)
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
        self.inner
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
        self.inner.atomic_rmw(address, width, op, operand, ordering)
    }

    fn exclusive_load(
        &mut self,
        address: VirtualAddress,
        shape: ExclusiveShape,
        ordering: AtomicOrdering,
    ) -> Result<ExclusiveValue, ExclusiveRefusal> {
        self.inner.exclusive_load(address, shape, ordering)
    }

    fn exclusive_store(
        &mut self,
        address: VirtualAddress,
        shape: ExclusiveShape,
        value: ExclusiveValue,
        ordering: AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        self.inner.exclusive_store(address, shape, value, ordering)
    }

    fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
        self.inner.code_generation(frame)
    }

    fn invalidate_code_frame(&mut self, frame: FrameGpa) -> Result<bool, MemoryFault> {
        self.inner.invalidate_code_frame(frame)
    }

    fn translate_stage1_with_type(
        &mut self,
        cpu: &CpuState,
        va: GuestVa,
        access: LeafAccess,
        class: AccessClass,
    ) -> Result<(Gpa, Stage1MemoryType), Stage1Error> {
        self.translate_stage1_with_leaf_and_type(cpu, va, access, class)
            .map(|(pa, mem_type, _, _)| (pa, mem_type))
    }

    fn record_stage1_walk(&mut self) {
        self.walks += 1;
        self.inner.record_stage1_walk();
    }
}

/// Run at most `budget` blocks from `cpu.pc`, and look for requests in `control` between them. `cache` carries what
/// the CPU has translated from one call to the next.
#[expect(
    clippy::too_many_arguments,
    reason = "each is a part of the CPU, and `Cpu` puts them together"
)]
pub fn run<'ram, X: ExecuteBlock>(
    cpu: &mut CpuState,
    monitor: &mut ExclusiveMonitor,
    memory: &mut (dyn RunMemory<'ram> + '_),
    executor: &mut X,
    limits: BlockLimits,
    budget: u64,
    control: &RunControl,
    dispatch_cache: &mut DispatchCache<X::Code>,
) -> Report<X::Error> {
    if cpu.broken {
        return Report {
            blocks: 0,
            work: RunWork::default(),
            undefined_el0_deliveries: 0,
            pc: cpu.pc,
            stop: Stop::Broken,
        };
    }
    carrick_soft::guard_panic(cpu, |cpu| {
        run_inner(
            cpu,
            monitor,
            memory,
            executor,
            limits,
            budget,
            control,
            dispatch_cache,
        )
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "each is a part of the CPU, and `Cpu` puts them together"
)]
fn run_inner<'ram, X: ExecuteBlock>(
    cpu: &mut CpuState,
    monitor: &mut ExclusiveMonitor,
    memory: &mut (dyn RunMemory<'ram> + '_),
    executor: &mut X,
    limits: BlockLimits,
    budget: u64,
    control: &RunControl,
    dispatch_cache: &mut DispatchCache<X::Code>,
) -> Report<X::Error> {
    let state = &mut dispatch_cache.state;
    let taken = dispatch_cache.tables.plus(executor.table_bytes());
    let room = (
        &dispatch_cache.arena,
        dispatch_cache.budget.bytes().less(taken),
    );
    // Dropping these leases clears every address that this run has borrowed.
    let mut inline_banks = (dispatch_cache.inline_banks)
        .each_mut()
        .map(|slot| slot.each_mut().map(InlineBankStorage::lease));
    let mut inline_pool = InlineBankPoolState::default();
    let retain_blocks = executor.retain_blocks();
    let retain_stage1 = executor.retain_stage1() && memory.stage1_is_local();
    let chaining = retain_blocks && retain_stage1 && executor.chain_blocks();
    let inline_memory = retain_stage1 && executor.inline_memory();
    let native_atomics = inline_memory && !wrong!(ExclusivesCompareValues);
    // The page that the last exit lent, and to which instruction. If that comes back all the same, the page isn't what
    // is wrong, and it takes the handler.
    let mut filled: Option<(ProgramCounter, u64)> = None;
    let mut blocks = 0;
    let mut work = RunWork::default();

    let persist_domain = memory.code_cache_domain();
    let links = chaining.then(|| executor.links());
    let context = if retain_blocks {
        persist_domain.map(|domain| CacheContext {
            domain,
            limits,
            links: links.filter(|_| !wrong!(BlocksForAnyTable)),
            inline_memory,
        })
    } else {
        None
    };
    if context.is_none() || state.context != context {
        if state.blocks.census().blocks > 0 {
            work.code_flushes += 1;
        }
        state.blocks.clear();
        state.tlb.invalidate();
        state.tlb_epoch = None;
        for bank in inline_banks.iter_mut().flatten() {
            bank.flush();
        }
        inline_pool.reset();
        if chaining && executor.unlink(None) {
            work.chain.record_link_drop(None);
        }
        state.chain_state.reset();
    }
    state.context = context;

    let entry_tlb_gen = memory.tlb_generation();
    let entry_code_epoch = memory.code_epoch();
    let can_persist = retain_stage1
        && persist_domain.is_some()
        && entry_tlb_gen != 0
        && (!chaining || entry_code_epoch != 0);

    if can_persist {
        let expected_epoch = persist_domain.map(|d| (d, entry_tlb_gen));
        if state.tlb_epoch != expected_epoch {
            // Nothing is lent to translated code yet, so there is nothing to take back.
            let seen = state
                .tlb_epoch
                .filter(|&(domain, _)| Some(domain) == persist_domain)
                .map(|(_, seen)| seen);
            let missed = seen.and_then(|seen| memory.flushes_since(seen));
            for flush in missed.unwrap_or_else(|| alloc::vec![Flush::All]) {
                drop_translations(
                    flush,
                    &mut state.tlb,
                    &mut Linked {
                        executor: &mut *executor,
                        chain_state: &mut state.chain_state,
                        own_code: &mut state.own_code,
                        chaining,
                    },
                    &mut work,
                );
            }
            if let Some(seen) = seen {
                for count in seen..entry_tlb_gen {
                    let _ = (state.chain_state).advance_tlb_generation_checked(count, count + 1);
                }
            }
            state.tlb_epoch = expected_epoch;
        }
    } else {
        state.tlb.invalidate();
        state.tlb_epoch = None;
        for bank in inline_banks.iter_mut().flatten() {
            bank.flush();
        }
        inline_pool.reset();
        if chaining && executor.unlink(None) {
            work.chain.record_link_drop(None);
        }
        state.chain_state.reset();
    }

    let initial_undefined = cpu.undefined_el0_deliveries;

    let mut measured = MeasuredMemory {
        inline_banks: &mut inline_banks,
        inline_pool: &mut inline_pool,
        inner: memory,
        walks: 0,
        retain_stage1,
        inline_memory,
        tlb: &mut state.tlb,
    };
    let memory = &mut measured;
    let cache = &mut state.blocks;
    let chain_state = &mut state.chain_state;
    let own_code = &mut state.own_code;
    let tlb_epoch = &mut state.tlb_epoch;

    let stop = loop {
        if blocks >= budget {
            break Stop::Budget;
        }
        if memory.inner.must_go_out() {
            break Stop::GoOut;
        }
        if cpu.spins >= PATIENCE && !wrong!(SpinsForEver) {
            cpu.spins = 0;
            break Stop::GiveWay;
        }
        // An SGI to another PE is owed to it now (12.2.21), not when this
        // launch ends: the next block waits until the provider routes it.
        if !cpu.sgi_writes.is_empty() {
            break Stop::SgiSent;
        }
        if control.take(RunControl::KICK) && !wrong!(KickIsForgotten) {
            break Stop::Kicked;
        }
        if control.take(RunControl::RESCHEDULE) {
            break Stop::Reschedule;
        }
        // The timer may have come due since the guest last looked at the clock.
        if !cpu.pstate.daif.irq_masked() && cpu.virtual_timer_deadline().is_some() {
            cpu.sample_counter();
        }
        // D1.13.4: an unmasked IRQ is taken at the next instruction
        // boundary, from the provider's line or the GIC CPU interface.
        if !cpu.pstate.daif.irq_masked() && (control.take(RunControl::IRQ) || cpu.irq_pending()) {
            monitor.clear();
            take_exception(cpu, Exception::Irq);
        }
        // DDI0487G.a D1.12.4: PC alignment precedes instruction aborts
        // and illegal execution state, so both checks precede block fetch.
        if !cpu.pc.0.is_multiple_of(4) {
            take_exception(cpu, Exception::PcAlignment);
        } else if cpu.pstate.il {
            take_exception(cpu, Exception::IllegalExecutionState);
        }
        // D5.8: an instruction abort on the block's first word is taken at
        // that PC; later words that fault end the block before them, and
        // fault as the first word of the next block.
        let (pa, fetch_leaf_shift, global) = match fetch_address_with_leaf(cpu, memory, cpu.pc) {
            Ok(found) => found,
            Err(Stage1Error::Abort(fault)) => match mmu::fault_exception(fault) {
                Some(exception) => {
                    // A taken abort spends one budget step, so a vector that
                    // itself faults cannot spin without bound.
                    take_exception(cpu, exception);
                    blocks += 1;
                    continue;
                }
                None => break Stop::Fetch(VirtualAddress(cpu.pc.0)),
            },
            Err(refused) => break Stop::Tables(refused),
        };
        let frame = FrameGpa::new(pa.0 & !(CODE_PAGE_BYTES - 1));
        let key = BlockKey::for_cpu(cpu, frame);
        let mut active_handle = None;
        // Before the look for the block. A later count could hide that the block is out of date.
        let mut code_seen = None;
        if chaining {
            let (domain, enabled, cur_code_epoch, cur_tlb_gen) = if can_persist {
                let cur_code_epoch = memory.inner.code_epoch();
                code_seen = Some(cur_code_epoch);
                let cur_tlb_gen = memory.inner.tlb_generation();
                (
                    (persist_domain, inline_memory),
                    cur_tlb_gen != 0,
                    cur_code_epoch,
                    cur_tlb_gen,
                )
            } else {
                ((None, inline_memory), true, 1, 1)
            };
            let was_empty = chain_state.occupied_count() == 0;
            let generation = A64ChainGeneration {
                domain,
                regime: Stage1Registers::for_cpu(cpu),
                code_epoch: cur_code_epoch,
                tlb_generation: cur_tlb_gen,
                limits,
            };
            match chain_state.reconcile(enabled, generation) {
                RegimeChainTransition::Active {
                    handle,
                    unlink,
                    cause,
                    reused_existing,
                } => {
                    if !unlink.is_empty() && unlink_executor_slots(executor, unlink) {
                        work.chain.record_link_drop(cause);
                    } else if was_empty && !reused_existing {
                        // Fresh binding on this DispatchCache: clear any stale
                        // entries if the executor was previously used elsewhere.
                        let _ = executor.unlink(None);
                    }
                    executor.select_chain_slot(handle.slot_index());
                    active_handle = Some(handle);
                }
                RegimeChainTransition::DisabledDrop { unlink, cause } => {
                    if unlink_executor_slots(executor, unlink) {
                        work.chain.record_link_drop(Some(cause));
                    }
                }
                RegimeChainTransition::Disabled => {
                    if executor.unlink(None) {
                        work.chain.record_link_drop(Some(LinkDropCause::Off));
                    }
                }
            }
        }
        let identified = |generation| CodeIdentity { frame, generation };
        let known = memory.inner.known_code_generation(frame).map(identified);
        let uncached;
        let key_hash = block_cache_l1_hash(cpu.pc.0, u64::from(key.el1));
        let cached = cache.get_hashed(&key, key_hash);
        let (resident, (block, executable)) = if let Some(resident) =
            cached.filter(|r| Some(r.identity) == known)
        {
            (Some(resident), resident.prepared())
        } else {
            if let Some(stale) = cached {
                if chaining && !can_persist && executor.unlink(Some(stale.identity.frame)) {
                    work.chain.record_link_drop(Some(LinkDropCause::Code));
                }
                executor.forget(stale);
            }
            let code = if retain_blocks {
                memory.code_generation(frame).map(identified)
            } else {
                None
            };
            let Ok(first) = read_word(memory, pa) else {
                break Stop::Fetch(VirtualAddress(cpu.pc.0));
            };
            let mut fetched_whole_block = true;
            let inline_policy = InlineAccessPolicy::for_cpu(cpu, inline_memory, native_atomics);
            let guest = split_block_for_run(cpu.pc, limits, cpu.pstate.el, inline_policy, |pc| {
                let word = if pc == cpu.pc {
                    Some(first)
                } else {
                    fetch_address(cpu, memory, pc)
                        .ok()
                        .and_then(|pa| read_word(memory, pa).ok())
                };
                fetched_whole_block &= word.is_some();
                word
            });
            work.decoded_blocks += 1;
            work.emitted_blocks += 1;
            let block = match emit_block_for_run(&guest, links) {
                Ok(block) => block,
                Err(error) => break Stop::Translate(error),
            };
            let kept = find_room(cache, executor, room, |_, arena, most| {
                KeptBlock::new(&block, arena, most)
            });
            let prepared = kept.and_then(|kept| {
                let code = find_room(cache, executor, room, |executor, arena, most| {
                    executor.prepare(&block, arena, most)
                })?;
                Ok((kept, code))
            });
            let prepared = match prepared {
                Ok(prepared) => prepared,
                Err(refused) => break Stop::NoRoom(refused),
            };
            // The version from before the fetch: one read now could
            // belong to words that another CPU wrote since (#4397's bug 1).
            if wrong!(LateVersion) {
                carrick_soft::linger();
            }
            let after = memory.code_generation(frame).map(identified);
            work.moved_under_a_block += u64::from(after != code);
            let tag = if wrong!(LateVersion) { after } else { code };
            let identity = tag.filter(|_| fetched_whole_block);
            if let Some(identity) = identity {
                let place = find_room(cache, executor, room, |_, arena, most| {
                    arena.room_to_hold(most)
                });
                let place = match place {
                    Ok(place) => place,
                    Err(refused) => break Stop::NoRoom(refused),
                };
                while let Some(gone) = cache.evict_for(&key) {
                    executor.forget(&gone);
                }
                let code = prepared.1.code_bytes();
                let exits = Placed::slot_bytes(&prepared.0.exits);
                let resident = place.put(ResidentBlock {
                    identity,
                    el1: key.el1,
                    prepared,
                });
                let beside = exits + Held::slot_bytes(&resident);
                let kept = Kept { code, beside };
                let resident = cache.insert_hashed(key, key_hash, resident, kept);
                (Some(resident), resident.prepared())
            } else {
                uncached = prepared;
                (None, (&uncached.0, &uncached.1))
            }
        };
        let fetch_leaf_shift = if wrong!(LargeCodeIsSmall) {
            12
        } else {
            fetch_leaf_shift
        };
        if chaining
            && let Some(handle) = active_handle
            && let Some(resident) = resident
            && chain_state
                .record_exec_page(handle, GuestVa::new(cpu.pc.0), fetch_leaf_shift)
                .is_ok()
        {
            own_code[handle.slot_index()] |= key.el1 && !global && !wrong!(SpacesOwnNoCode);
            if executor.link_block(resident) {
                work.chain.record_link_written();
            }
        }
        work.dispatches += 1;
        // Every successor inherits these loans. The memory owner refuses
        // writable loans to all tracked code, including other linked pages.
        let chain_exit = chaining && !matches!(block.terminator, Terminator::Handler(_));
        // The steps this launch was given, and whether the chain quantum
        // (not the run budget) set them.
        let mut launch_steps = 1;
        let mut launch_quantum_bound = false;
        let inline_ram =
            if block.inline_memory || (chain_exit && inline_memory && mmu::enabled(cpu)) {
                // Changes to a page that has no version aren't counted.
                let code_seen = code_seen.filter(|_| resident.is_some());
                memory.inline_ram(cpu, resident.is_some(), monitor, code_seen)
            } else {
                BlockMemory::default()
            };
        let result = if chain_exit {
            // It comes back after a few hundred blocks at the latest, because
            // another CPU may want to be alone, or a timer may be due.
            let poll_mask = RunControl::KICK
                | RunControl::RESCHEDULE
                | if cpu.pstate.daif.irq_masked() {
                    0
                } else {
                    RunControl::IRQ
                };
            let left = budget - blocks;
            launch_quantum_bound = resident.is_some() && CHAIN_QUANTUM < left;
            launch_steps = if resident.is_some() {
                left.min(CHAIN_QUANTUM)
            } else {
                1
            };
            executor.execute_chain(
                block,
                executable,
                cpu,
                inline_ram,
                ChainBudget {
                    steps: launch_steps,
                    pending: Some(&control.0),
                    poll_mask,
                },
            )
        } else {
            executor
                .execute_with_memory(block, executable, cpu, inline_ram)
                .map(|exit| ChainExit::single(exit, cpu.pc))
        };
        let result = match result {
            Ok(result) => result,
            Err(e) => break Stop::Execute(e),
        };
        blocks += 1 + result.preceding_blocks;
        work.executed_blocks += result.preceding_blocks;
        work.retired_instructions += result.preceding_instructions;
        if chain_exit {
            work.chain.record_table_hits(result.preceding_blocks);
            if result.table_miss {
                work.chain.record_table_misses(1);
            }
        }
        let block = result.last.as_ref().map_or(block, |last| last.prepared().0);
        let index = result.exit;
        let Some(&KeptExit { exit, opens_window }) = block.exits.get(index) else {
            break Stop::BadExit(index);
        };
        work.executed_blocks += 1;
        if launch_quantum_bound
            && !result.table_miss
            && result.preceding_blocks + 1 == launch_steps
            && matches!(exit, BlockExit::Continue(_) | BlockExit::Indirect)
        {
            work.quantum_exits += 1;
        }
        let instructions = block.instructions();
        match exit {
            BlockExit::Continue(pc) => {
                work.retired_instructions += instructions;
                cpu.pc = pc;
            }
            BlockExit::Indirect => {
                work.retired_instructions += instructions;
                cpu.pc = result.indirect_target;
            }
            BlockExit::Handler(i) => {
                // The generated block retires the prefix before the handler.
                work.retired_instructions += i.pc().0.wrapping_sub(block.start.0) / 4;
                // It didn't run. Lend its page for writing, and run it again.
                let wants_its_page = match i.instruction() {
                    _ if !native_atomics => None,
                    // The store-exclusive of its window writes there.
                    crate::Instruction::AtomicTransfer(t) if opens_window => {
                        monitor.clear();
                        Some(t.base)
                    }
                    // The handler wants the other CPUs stopped, and for that it leaves `run`. Then every page goes
                    // back, so the next one would go the same way, for ever.
                    crate::Instruction::AtomicPairCas(c) if !wrong!(PairsGetNoPage) => Some(c.base),
                    _ => None,
                };
                if let Some(base) = wants_its_page {
                    let va = handler::operand(cpu, base);
                    let site = (i.pc(), va & !(CODE_PAGE_BYTES - 1));
                    if filled != Some(site)
                        && memory.lend(
                            cpu,
                            resident.is_some(),
                            monitor,
                            GuestVa::new(va),
                            opens_window,
                        )
                    {
                        filled = Some(site);
                        cpu.pc = i.pc();
                        continue;
                    }
                    filled = None;
                }
                let monitor_was_open = monitor.is_open();
                if i.class() == InstructionClass::Exit(ExitReason::Memory)
                    || matches!(i.instruction(), crate::Instruction::DataCacheZero(_))
                {
                    work.memory_exits += 1;
                }
                cpu.pc = i.pc();
                let prev_code_epoch = memory.inner.code_epoch();
                let prev_tlb_gen = memory.inner.tlb_generation();
                let outcome = handler::execute(cpu, monitor, memory, &i);
                if native_atomics {
                    // A store-exclusive the handler met with no reservation
                    // belongs to a load a native window ran and left by a
                    // side exit. It failed, which is allowed once; the next
                    // load goes through the handler so its store can pass.
                    if is_store_exclusive(&i) && !monitor_was_open {
                        monitor.whole_window = true;
                    } else if is_load_exclusive(&i) && monitor.is_open() {
                        monitor.whole_window = false;
                    }
                }
                let cur_tlb_gen = memory.inner.tlb_generation();
                if cur_tlb_gen != prev_tlb_gen {
                    // A memory write during `handler::execute` altered
                    // host-shared inline-loan eligibility (e.g., EL1
                    // dynamically published a new `ResidencySegment`
                    // extension or `ReservationNode` bank). Evict all
                    // inline RAM loans before the next guest instruction
                    // can hit a stale `SoftTlbPlane` entry.
                    memory.flush_inline();
                    *tlb_epoch =
                        persist_domain.and_then(|d| (cur_tlb_gen != 0).then_some((d, cur_tlb_gen)));
                    if chaining {
                        let mask = chain_state.invalidate_all();
                        if unlink_executor_slots(executor, mask) {
                            work.chain.record_link_drop(Some(LinkDropCause::Tlb));
                        }
                    }
                }
                match outcome {
                    Outcome::Continue => {
                        work.retired_instructions += 1;
                        // A flat access bypasses the TLB. Drop the previous
                        // regime now, even if the guest later restores its
                        // exact register values before re-enabling stage 1.
                        if !mmu::enabled(cpu) {
                            memory.tlb.invalidate();
                            memory.flush_inline();
                        }
                    }
                    Outcome::Fault => {}
                    Outcome::Event(event) => {
                        match event {
                            Event::Ic(_) => {
                                work.code_flushes += 1;
                                cache.clear();
                                memory.inner.invalidate_all_code();
                                let _ = chain_state.invalidate_all();
                                if chaining && executor.unlink(None) {
                                    work.chain.record_link_drop(Some(LinkDropCause::Code));
                                }
                            }
                            Event::IcFrame(frame) if chaining => {
                                if executor.unlink(Some(frame)) {
                                    work.chain.record_link_drop(Some(LinkDropCause::Code));
                                }
                                let new_code_epoch = memory.inner.code_epoch();
                                let _ = chain_state
                                    .advance_code_epoch_checked(prev_code_epoch, new_code_epoch);
                            }
                            Event::Tlbi(notice) => {
                                work.tlb_invalidations += 1;
                                let (flush, everywhere) = classify_tlbi(notice, cpu.el1.tcr.0);
                                let mut linked = Linked {
                                    executor: &mut *executor,
                                    chain_state: &mut *chain_state,
                                    own_code: &mut *own_code,
                                    chaining,
                                };
                                drop_translations(flush, memory.tlb, &mut linked, &mut work);
                                match flush {
                                    Flush::Page { va, .. } => memory.evict_inline_va(va),
                                    Flush::Space(_) if wrong!(SpaceFlushLeavesLoans) => {}
                                    Flush::Space(asid) => memory.flush_inline_asid(asid),
                                    Flush::All => memory.flush_inline(),
                                }
                                if everywhere {
                                    record_broadcast_tlbi(
                                        flush,
                                        memory,
                                        &mut linked,
                                        tlb_epoch,
                                        persist_domain,
                                        &mut work,
                                    );
                                }
                            }
                            _ => {}
                        }
                        if matches!(
                            event,
                            Event::ProviderExit(_)
                                | Event::Tlbi(_)
                                | Event::Ic(_)
                                | Event::IcFrame(_)
                                | Event::Hint(_)
                        ) {
                            work.retired_instructions += 1;
                        }
                        if !absorbed(event) {
                            break Stop::Event {
                                instruction: i,
                                event,
                            };
                        }
                    }
                }
            }
        }
    };

    work.stage1_walks = measured.walks;
    let end_tlb_gen = measured.inner.tlb_generation();
    let end_code_epoch = measured.inner.code_epoch();

    let end_persist = retain_stage1
        && persist_domain.is_some()
        && end_tlb_gen != 0
        && (!chaining || end_code_epoch != 0);
    if !end_persist {
        if chaining && executor.unlink(None) {
            work.chain.record_link_drop(None);
        }
        state.chain_state.reset();
        state.tlb.invalidate();
        state.tlb_epoch = None;
        for bank in inline_banks.iter_mut().flatten() {
            bank.flush();
        }
        inline_pool.reset();
    }
    if context.is_none() {
        // Without an inventory identity the code is not valid past this call.
        state.context = None;
        state.blocks.clear();
    }
    Report {
        blocks,
        work,
        undefined_el0_deliveries: cpu.undefined_el0_deliveries.wrapping_sub(initial_undefined),
        pc: cpu.pc,
        stop,
    }
}

#[cfg(test)]
mod tests {
    //! Dispatcher tests. `GuestSemantics` is a test-only `ExecuteBlock` double
    //! that applies a block's guest meaning for a tiny instruction subset; it
    //! exists only to drive the dispatcher's exit mapping and is never a
    //! product path (the product launch runs the emitted host words).
    extern crate std;
    use super::*;
    use crate::handler::CodeGeneration;
    use crate::memory::{MachineId, Memory, Shared};
    use crate::state::{ExceptionLevel, StackSelect};
    use crate::translate::{BlockFrame, Terminator, frame};
    use crate::{
        AddSubtract, ArithmeticOperand, Branch, Condition, Instruction, MoveWideOperation,
    };
    use alloc::sync::Arc;
    use carrick_soft::block_cache::CodeBytes;
    use carrick_soft::budget::TranslationBudget;
    use std::collections::BTreeMap;

    struct GuestSemantics;

    fn gpr(frame: &BlockFrame, r: crate::OperandRegister) -> u64 {
        match r {
            crate::OperandRegister::Gpr(g) => frame.slots[usize::from(g.number())],
            crate::OperandRegister::Zr => 0,
            crate::OperandRegister::Sp => frame.slots[(frame::GUEST_SP / 8) as usize],
        }
    }
    fn set(frame: &mut BlockFrame, r: crate::OperandRegister, v: u64) {
        match r {
            crate::OperandRegister::Gpr(g) => frame.slots[usize::from(g.number())] = v,
            crate::OperandRegister::Zr => {}
            crate::OperandRegister::Sp => frame.slots[(frame::GUEST_SP / 8) as usize] = v,
        }
    }

    impl CodeFootprint for TranslatedBlock {
        fn code_bytes(&self) -> CodeBytes {
            CodeBytes::new(size_of_val(self.words()))
        }
    }

    impl ExecuteBlock for GuestSemantics {
        type Error = &'static str;
        type Code = TranslatedBlock;
        fn prepare(
            &mut self,
            block: &TranslatedBlock,
            _: &CodeArena,
            _: HostBytes,
        ) -> Result<TranslatedBlock, ArenaError> {
            Ok(block.clone())
        }

        fn execute(
            &mut self,
            _: &KeptBlock,
            block: &TranslatedBlock,
            cpu: &mut CpuState,
        ) -> Result<usize, &'static str> {
            let mut frame = BlockFrame::from_cpu(cpu);
            let f = &mut frame;
            let nzcv = (frame::NZCV / 8) as usize;
            for i in block.guest().instructions() {
                match i.instruction() {
                    Instruction::MoveWide(m) => {
                        let shift = u32::from(m.shift.value());
                        let imm = u64::from(m.immediate) << shift;
                        let v = match m.operation {
                            MoveWideOperation::Zero => imm,
                            MoveWideOperation::Keep => (gpr(f, m.rd) & !(0xffff << shift)) | imm,
                            MoveWideOperation::Not => !imm,
                        };
                        set(f, m.rd, v);
                    }
                    Instruction::Arithmetic(a) => {
                        let ArithmeticOperand::Immediate(imm) = a.operand else {
                            return Err("double: register operands");
                        };
                        let n = gpr(f, a.rn);
                        let r = match a.op {
                            AddSubtract::Add => n.wrapping_add(imm.value()),
                            AddSubtract::Subtract => n.wrapping_sub(imm.value()),
                        };
                        if a.set_flags {
                            let z = u64::from(r == 0) << 30;
                            let neg = (r >> 63) << 31;
                            let c = u64::from(match a.op {
                                AddSubtract::Add => r < n,
                                AddSubtract::Subtract => n >= imm.value(),
                            }) << 29;
                            f.slots[nzcv] = neg | z | c;
                        }
                        set(f, a.rd, r);
                    }
                    Instruction::Hint(crate::Hint::Nop) | Instruction::Barrier(_) => {}
                    _ if i.class().terminates() => {}
                    _ => return Err("double: instruction outside its subset"),
                }
            }
            let index = match block.terminator() {
                Terminator::Handler(e) | Terminator::Jump(e) | Terminator::Fallthrough(e) => e,
                Terminator::Conditional { fallthrough, taken } => {
                    let Some(Instruction::Branch(Branch::Conditional { condition, .. })) =
                        block.guest().terminator().map(|t| t.instruction())
                    else {
                        return Err("double: only B.cond");
                    };
                    let z = f.slots[nzcv] & (1 << 30) != 0;
                    match condition {
                        Condition::Eq if z => taken,
                        Condition::Ne if !z => taken,
                        Condition::Eq | Condition::Ne => fallthrough,
                        _ => return Err("double: only EQ/NE"),
                    }
                }
            };
            frame.store_to(cpu);
            Ok(index)
        }
    }

    /// Lies about its exit index, to witness the dispatcher's bounds check.
    struct WrongExit;
    impl ExecuteBlock for WrongExit {
        type Error = ();
        type Code = ();
        fn prepare(
            &mut self,
            _: &TranslatedBlock,
            _: &CodeArena,
            _: HostBytes,
        ) -> Result<(), ArenaError> {
            Ok(())
        }
        fn execute(&mut self, b: &KeptBlock, _: &(), _: &mut CpuState) -> Result<usize, ()> {
            Ok(b.exits.len())
        }
    }

    #[derive(Default)]
    struct Flat(BTreeMap<u64, u8>);
    impl Flat {
        fn code(&mut self, at: u64, words: &[u32]) {
            for (i, w) in words.iter().enumerate() {
                for (j, b) in w.to_le_bytes().iter().enumerate() {
                    self.0.insert(at + 4 * i as u64 + j as u64, *b);
                }
            }
        }
    }
    impl RunMemory<'_> for Flat {}
    impl GuestMemory for Flat {
        fn read(&mut self, a: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
            for (i, b) in bytes.iter_mut().enumerate() {
                *b = *self.0.get(&(a.0 + i as u64)).ok_or(MemoryFault {
                    access: LeafAccess::Read,
                    address: VirtualAddress(a.0 + i as u64),
                })?;
            }
            Ok(())
        }
        fn write(&mut self, a: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
            for (i, b) in bytes.iter().enumerate() {
                self.0.insert(a.0 + i as u64, *b);
            }
            Ok(())
        }
    }

    const ENTRY: u64 = 0x4000;
    const VBAR: u64 = 0x8000;

    fn el1() -> CpuState {
        let mut cpu = CpuState::default();
        cpu.pstate.el = ExceptionLevel::El1;
        cpu.pstate.sp = StackSelect::El1;
        cpu.el1.vbar = VirtualAddress(VBAR);
        cpu.pc = ProgramCounter(ENTRY);
        cpu
    }

    /// [`run`] with a new cache, and nobody who asks for anything.
    fn run_afresh<X: ExecuteBlock>(
        cpu: &mut CpuState,
        monitor: &mut ExclusiveMonitor,
        memory: &mut dyn RunMemory<'_>,
        executor: &mut X,
        limits: BlockLimits,
        budget: u64,
    ) -> Report<X::Error> {
        let mut cache = DispatchCache::new(CpuBudget::DEFAULT);
        run(
            cpu,
            monitor,
            memory,
            executor,
            limits,
            budget,
            &RunControl::default(),
            &mut cache,
        )
    }

    fn go<X: ExecuteBlock>(
        cpu: &mut CpuState,
        m: &mut Flat,
        x: &mut X,
        budget: u64,
    ) -> Report<X::Error> {
        run_afresh(
            cpu,
            &mut ExclusiveMonitor::default(),
            m,
            x,
            BlockLimits::default(),
            budget,
        )
    }

    #[test]
    fn run_work_distinguishes_retired_instructions_from_memory_exits() {
        let mut m = Flat::default();
        // movz x1, #0; ldr x2, [x1]; hvc #2
        m.code(ENTRY, &[0xd280_0001, 0xf940_0022, 0xd400_0042]);
        let r = go(&mut el1(), &mut m, &mut GuestSemantics, 10);
        assert!(matches!(
            r.stop,
            Stop::Event {
                event: Event::MemoryFault(_),
                ..
            }
        ));
        assert_eq!(r.blocks, 1);
        assert_eq!(
            r.work,
            RunWork {
                retired_instructions: 1,
                dispatches: 1,
                executed_blocks: 1,
                decoded_blocks: 1,
                emitted_blocks: 1,
                stage1_walks: 0,
                moved_under_a_block: 0,
                memory_exits: 1,
                code_flushes: 0,
                tlb_invalidations: 0,
                quantum_exits: 0,
                gave_way: 0,
                chain: ChainWorkCounters::default(),
            }
        );

        m.code(0, &[42, 0]);
        let r = go(&mut el1(), &mut m, &mut GuestSemantics, 10);
        assert!(matches!(
            r.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        assert_eq!(r.work.retired_instructions, 3);
        assert_eq!(r.work.memory_exits, 1);

        // A fault delivered to the guest vector never retired.
        m.code(ENTRY, &[0xd280_0001, 0]);
        m.code(VBAR + 0x200, &[0xd400_0042]);
        let r = go(&mut el1(), &mut m, &mut GuestSemantics, 10);
        assert!(matches!(
            r.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        assert_eq!(r.work.retired_instructions, 2);
    }

    /// D1.13.4: the GIC's IRQ output is taken at a block boundary while
    /// `PSTATE.I` is clear, at the lower-EL AArch64 IRQ vector with the
    /// interrupted PC; while masked it waits and the thread runs on.
    #[test]
    fn gic_timer_interrupt_preempts_el0_only_when_unmasked() {
        let mut m = Flat::default();
        // nop; hvc #2 (at EL0: undefined), and hvc #2 at the IRQ vector.
        m.code(ENTRY, &[0xd503_201f, 0xd400_0042]);
        m.code(VBAR + 0x480, &[0xd400_0042]);
        let mut cpu = el1();
        cpu.pstate.el = ExceptionLevel::El0;
        cpu.pstate.sp = StackSelect::El0;
        cpu.gic.enable(crate::gic::VIRTUAL_TIMER_INTID, 0x80);
        cpu.gic.configure(0xf0, true);
        cpu.named.cntvcval = crate::state::SystemValue(10);
        cpu.named.cntvctl = crate::state::SystemValue(1);
        cpu.named.cntvct = crate::state::SystemValue(10);
        cpu.pstate.daif = crate::state::InterruptMasks(2);
        let masked = go(&mut cpu.clone(), &mut m, &mut GuestSemantics, 1);
        assert!(matches!(masked.stop, Stop::Budget));

        cpu.pstate.daif = crate::state::InterruptMasks(0);
        let r = go(&mut cpu, &mut m, &mut GuestSemantics, 10);
        assert!(matches!(
            r.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        assert_eq!(cpu.el1.elr, ProgramCounter(ENTRY));
        assert_eq!(cpu.pstate.el, ExceptionLevel::El1);
        assert!(cpu.pstate.daif.irq_masked());
        // Taken, not acknowledged: the GIC still signals it.
        assert!(cpu.irq_pending());
    }

    #[test]
    fn report_counts_each_el0_undefined_delivery_once_per_run() {
        let mut cpu = el1();
        cpu.pstate.el = ExceptionLevel::El0;
        cpu.pstate.sp = StackSelect::El0;
        let mut memory = Flat::default();
        // `ptrue p0.b`: we have no SVE. The EL1 vector executes an unrelated
        // provider exit, which must not affect the EL0 counter.
        memory.code(ENTRY, &[0x2518_e3e0]);
        memory.code(VBAR + 0x400, &[0xd400_0002]);
        let first = go(&mut cpu, &mut memory, &mut GuestSemantics, 4);
        assert_eq!(first.undefined_el0_deliveries, 1);
        assert_eq!(cpu.el1.elr, ProgramCounter(ENTRY));
        assert_eq!(cpu.el1.esr.0, 0x0200_0000);
        let second = go(&mut cpu, &mut memory, &mut GuestSemantics, 4);
        assert_eq!(second.undefined_el0_deliveries, 0);
    }

    #[test]
    fn loop_svc_vector_and_hvc_reach_the_provider_exit() {
        let mut m = Flat::default();
        // movz x0, #3 ; loop: subs x0, x0, #1 ; b.ne loop ; svc #0
        m.code(ENTRY, &[0xd2800060, 0xf1000400, 0x54ffffe1, 0xd4000001]);
        // EL1h synchronous vector: movz x1, #7 ; hvc #2
        m.code(VBAR + 0x200, &[0xd28000e1, 0xd4000042]);
        let mut cpu = el1();
        let r = go(&mut cpu, &mut m, &mut GuestSemantics, 100);
        // Blocks: [movz,subs,b.ne] + 2x[subs,b.ne] + [svc] + [movz,hvc].
        assert_eq!(r.blocks, 5);
        let Stop::Event {
            instruction,
            event: Event::ProviderExit(exit),
        } = r.stop
        else {
            panic!("{r}");
        };
        assert_eq!(
            (instruction.pc().0, exit.immediate.value()),
            (VBAR + 0x204, 2)
        );
        assert_eq!(r.pc, ProgramCounter(VBAR + 0x208));
        assert_eq!(cpu.el1.elr, ProgramCounter(ENTRY + 16));
        let x = |n| cpu.read_operand(crate::OperandRegister::field(n, false)).0;
        assert_eq!((x(0), x(1)), (0, 7));
        assert_eq!(cpu.pstate.nzcv & 0b0100, 0b0100, "Z from the last subs");
    }

    #[test]
    fn budget_fetch_and_mmu_enable_stop_with_exact_pcs() {
        let mut m = Flat::default();
        m.code(ENTRY, &[0x14000000]); // b . (self loop)
        let r = go(&mut el1(), &mut m, &mut GuestSemantics, 3);
        assert_eq!(
            (r.blocks, r.pc, r.stop),
            (3, ProgramCounter(ENTRY), Stop::Budget)
        );

        let r = go(&mut el1(), &mut Flat::default(), &mut GuestSemantics, 3);
        assert_eq!(r.stop, Stop::Fetch(VirtualAddress(ENTRY)));
        assert_eq!(
            std::format!("{r}"),
            "boots to PC=0x4000 after 0 blocks (EL0 undefined deliveries: 0) / fails at: instruction fetch from 0x4000"
        );

        let mut m = Flat::default();
        // movz x0, #1 ; msr sctlr_el1, x0
        m.code(ENTRY, &[0xd2800020, 0xd5181000]);
        let mut cpu = el1();
        let r = go(&mut cpu, &mut m, &mut GuestSemantics, 10);
        assert_eq!(
            std::format!("{r}"),
            "boots to PC=0x4004 after 1 blocks (EL0 undefined deliveries: 0) / fails at: SCTLR_EL1.M enable at \
             PC=0x4004 (word 0xd5181000, value 0x1)"
        );
        assert_eq!(cpu.el1.sctlr.0, 0);
    }

    #[test]
    fn an_exit_index_outside_the_table_is_a_launch_defect() {
        let mut m = Flat::default();
        m.code(ENTRY, &[0xd4000001]);
        let r = go(&mut el1(), &mut m, &mut WrongExit, 10);
        assert_eq!(r.stop, Stop::BadExit(1));
        assert_eq!(r.pc, ProgramCounter(ENTRY));
    }

    #[test]
    fn misaligned_pc_takes_priority_over_illegal_execution_state() {
        for (el, sp, offset, mode) in [
            (ExceptionLevel::El0, StackSelect::El0, 0x400, 0),
            (ExceptionLevel::El1, StackSelect::El0, 0, 4),
            (ExceptionLevel::El1, StackSelect::El1, 0x200, 5),
        ] {
            let mut cpu = el1();
            cpu.pc = ProgramCounter(ENTRY + 2);
            cpu.pstate.el = el;
            cpu.pstate.sp = sp;
            cpu.pstate.il = true;
            let mut m = Flat::default();
            m.code(VBAR + offset, &[0xd4000002]); // hvc #0
            let r = go(&mut cpu, &mut m, &mut GuestSemantics, 1);
            assert!(
                matches!(
                    r.stop,
                    Stop::Event {
                        event: Event::ProviderExit(_),
                        ..
                    }
                ),
                "{r}"
            );
            assert_eq!(cpu.el1.esr.0, 0x8a00_0000);
            assert_eq!(cpu.el1.far.0, ENTRY + 2);
            assert_eq!(cpu.el1.elr.0, ENTRY + 2);
            assert_eq!(cpu.el1.spsr.0, (1 << 20) | mode);
            assert!(!cpu.pstate.il);
        }
    }

    #[test]
    fn restored_il_takes_an_exception_before_the_next_guest_instruction() {
        for (saved_mode, vector, expected_mode) in [
            (1 << 20, 0x400, 0), // legal EL0t return with SPSR.IL set
            (8, 0x200, 5),       // illegal EL2t return retains EL1h
        ] {
            let mut cpu = el1();
            cpu.el1.spsr = crate::state::SavedPstate(saved_mode);
            cpu.el1.elr = ProgramCounter(ENTRY + 4);
            let mut m = Flat::default();
            m.code(ENTRY, &[0xd69f03e0, 0xd28000e0]); // eret; movz x0, #7
            m.code(VBAR + vector, &[0xd4000002]); // hvc #0
            let r = go(&mut cpu, &mut m, &mut GuestSemantics, 2);
            assert!(
                matches!(
                    r.stop,
                    Stop::Event {
                        event: Event::ProviderExit(_),
                        ..
                    }
                ),
                "{r}"
            );
            assert_eq!(cpu.el1.esr.0, 0x3a00_0000);
            assert_eq!(cpu.el1.elr.0, ENTRY + 4);
            assert_eq!(cpu.el1.spsr.0 & 0x10_001f, (1 << 20) | expected_mode);
            assert_eq!(
                cpu.read_operand(crate::OperandRegister::field(0, false)).0,
                0
            );
            assert!(!cpu.pstate.il);
        }
    }

    #[test]
    fn svc_and_eret_restore_the_origin_and_signal_one_local_event() {
        for (el, sp, offset, mode) in [
            (ExceptionLevel::El0, StackSelect::El0, 0x400, 0),
            (ExceptionLevel::El1, StackSelect::El0, 0, 4),
            (ExceptionLevel::El1, StackSelect::El1, 0x200, 5),
        ] {
            let mut cpu = el1();
            cpu.pstate.el = el;
            cpu.pstate.sp = sp;
            cpu.pstate.nzcv = 0xa;
            cpu.pstate.daif.0 = 5;
            cpu.pstate.uao = true;
            let initial = cpu.pstate;
            // Permit WFE so a second wait reports a suspension at either EL.
            cpu.el1.sctlr.0 = 1 << 18;
            let mut m = Flat::default();
            m.code(ENTRY, &[0xd40000e1, 0xd503205f, 0xd503205f]); // svc #7; wfe; wfe
            m.code(VBAR + offset, &[0xd69f03e0]); // eret

            let entry = go(&mut cpu, &mut m, &mut GuestSemantics, 1);
            assert_eq!(entry.pc, ProgramCounter(VBAR + offset));
            assert_eq!(cpu.el1.esr.0, 0x5600_0007);
            assert_eq!(cpu.el1.elr.0, ENTRY + 4);
            assert_eq!(cpu.el1.spsr.0, 0xa080_0140 | mode);
            assert_eq!(cpu.pstate.sp, StackSelect::El1);
            assert_eq!(cpu.pstate.daif.0, 15);
            assert!(cpu.pstate.pan);
            assert!(!cpu.pstate.uao);

            let returned = go(&mut cpu, &mut m, &mut GuestSemantics, 3);
            assert_eq!(cpu.pstate, initial);
            let Stop::Event {
                instruction,
                event: Event::Hint(crate::Hint::Wfe),
            } = returned.stop
            else {
                panic!("{returned}");
            };
            assert_eq!(instruction.pc().0, ENTRY + 8);
            assert_eq!(returned.pc.0, ENTRY + 12);
        }
    }

    #[test]
    fn tlbi_is_absorbed_and_execution_continues() {
        let mut m = Flat::default();
        // tlbi vmalle1 ; hvc #0
        m.code(ENTRY, &[0xd508871f, 0xd4000002]);
        let r = go(&mut el1(), &mut m, &mut GuestSemantics, 10);
        assert_eq!(r.blocks, 2);
        assert!(matches!(
            r.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
    }

    #[test]
    fn inline_plane_retains_six_pages_and_flushes_on_regime_or_code_mark() {
        use carrick_soft::{InlineReadPage, InlineWritePage};

        let mut read_storage = InlineReadTlbStorage::new();
        let mut write_storage = InlineWriteTlbStorage::new();
        let read_backing = [[0u8; CODE_PAGE_BYTES as usize]; 6];
        let mut write_backing = [[0u8; CODE_PAGE_BYTES as usize]; 6];
        let mut read_addrs = [0usize; 6];
        let mut write_addrs = [0usize; 6];
        {
            let mut read_lease = read_storage.lease();
            let mut write_lease = write_storage.lease();
            for (i, (r_page, w_page)) in read_backing
                .iter()
                .zip(write_backing.iter_mut())
                .enumerate()
            {
                let va = GuestVa::new(0x6000_170000 + (i as u64) * CODE_PAGE_BYTES);
                read_addrs[i] = r_page.as_ptr() as usize;
                write_addrs[i] = w_page.as_mut_ptr() as usize;
                read_lease
                    .install_read_page_4k(va, InlineReadPage::new(r_page))
                    .expect("install read");
                write_lease
                    .install_write_page_4k(va, InlineWritePage::new(w_page))
                    .expect("install write");
            }
            assert!(!read_lease.is_empty());
            assert!(!write_lease.is_empty());
            for i in 0..6usize {
                let va = GuestVa::new(0x6000_170000 + (i as u64) * CODE_PAGE_BYTES);
                let r_entry = read_lease.view().loan(va);
                let w_entry = write_lease.view().loan(va);
                assert_eq!(r_entry.tag, va.raw());
                assert_eq!(
                    r_entry.translate(GuestVa::new(va.raw() + 0x120)),
                    read_addrs[i] + 0x120
                );
                assert_eq!(w_entry.tag, va.raw());
                assert_eq!(
                    w_entry.translate(GuestVa::new(va.raw() + 0x340)),
                    write_addrs[i] + 0x340
                );
            }

            // Flushing write lease clears every installed write slot cleanly.
            assert_eq!(write_lease.flush(), 6);
            assert!(write_lease.is_empty());
            for i in 0..6u64 {
                let va = GuestVa::new(0x6000_170000 + i * CODE_PAGE_BYTES);
                assert!(!write_lease.view().loan(va).is_valid());
            }
            // Read plane remains intact until explicitly flushed.
            for i in 0..6u64 {
                let va = GuestVa::new(0x6000_170000 + i * CODE_PAGE_BYTES);
                assert!(read_lease.view().loan(va).is_valid());
            }
            assert_eq!(read_lease.flush(), 6);
            assert!(read_lease.is_empty());
        }
        assert!(read_storage.is_empty());
        assert!(write_storage.is_empty());
    }

    /// Restored consumer-side permission invariant (#4098 P0-1): a read-only
    /// `InlinePage::Read` can populate `InlineReadLease` but is refused by
    /// `InlineWriteLease`, leaving the write TLB slot `SoftTlbEntry::INVALID`.
    #[test]
    fn inline_ram_slots_refuses_write_pointer_for_read_only_page() {
        use carrick_soft::{InlinePage, InlineReadTlbStorage, InlineWriteTlbStorage, SoftTlbEntry};

        let ro_buf = [0x11u8; CODE_PAGE_BYTES as usize];
        let mut rw_buf = [0x22u8; CODE_PAGE_BYTES as usize];
        let ro_va = GuestVa::new(0x10000);
        let rw_va = GuestVa::new(0x20000);
        let mut read_storage = InlineReadTlbStorage::new();
        let mut write_storage = InlineWriteTlbStorage::new();
        let mut read_lease = read_storage.lease();
        let mut write_lease = write_storage.lease();

        let ro_loan = InlinePage::read(&ro_buf);
        assert!(read_lease.install_inline_page_4k(ro_va, &ro_loan).is_some());
        assert!(
            read_lease.view().loan(ro_va).is_valid(),
            "read-only loan should populate read plane"
        );
        assert_eq!(
            write_lease.install_inline_page_4k(ro_va, ro_loan),
            None,
            "InlineWriteLease must refuse InlinePage::Read"
        );
        assert_eq!(
            write_lease.view().loan(ro_va),
            SoftTlbEntry::INVALID,
            "read-only loan must never populate write plane"
        );
        assert!(write_lease.is_empty());

        assert!(
            write_lease
                .install_inline_page_4k(rw_va, InlinePage::read_write(&mut rw_buf))
                .is_some()
        );
        assert!(write_lease.view().loan(rw_va).is_valid());
    }

    #[test]
    fn measured_memory_refuses_write_tlb_when_monitor_open_or_uncached_and_flushes_on_code_mark() {
        use carrick_soft::{InlineReadPage, InlineWritePage};

        struct CodeTrackMemory {
            code_frame: FrameGpa,
            code_marked: bool,
        }

        impl RunMemory<'_> for CodeTrackMemory {}
        impl GuestMemory for CodeTrackMemory {
            fn read(&mut self, _: VirtualAddress, _: &mut [u8]) -> Result<(), MemoryFault> {
                Ok(())
            }
            fn write(&mut self, _: VirtualAddress, _: &[u8]) -> Result<(), MemoryFault> {
                Ok(())
            }
            fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
                (frame == self.code_frame && self.code_marked).then_some(CodeGeneration(1))
            }
        }

        let ro_buf = [0x11u8; CODE_PAGE_BYTES as usize];
        let mut rw_buf = [0x22u8; CODE_PAGE_BYTES as usize];
        let mut data_buf = [0x33u8; CODE_PAGE_BYTES as usize];
        let code_frame = FrameGpa::new(0x20000);
        let mut inner = CodeTrackMemory {
            code_frame,
            code_marked: false,
        };
        let mut bank_storages: [[InlineBankStorage; 2]; A64_REGIME_SLOTS] =
            core::array::from_fn(|_| [InlineBankStorage::new(), InlineBankStorage::new()]);
        let [[s0_0, s0_1], [s1_0, s1_1], [s2_0, s2_1], [s3_0, s3_1]] = &mut bank_storages;
        let mut bank_leases = [
            [s0_0.lease(), s0_1.lease()],
            [s1_0.lease(), s1_1.lease()],
            [s2_0.lease(), s2_1.lease()],
            [s3_0.lease(), s3_1.lease()],
        ];
        let mut tlb = PhysicalTlb::default();
        let mut cpu = el1();
        cpu.el1.sctlr = crate::state::Sctlr(1); // MMU enabled

        let ro_va = GuestVa::new(0x10000);
        let rw_va = GuestVa::new(0x20000);
        let data_va = GuestVa::new(0x30000);
        let view = &mut inner;
        let mut pool = InlineBankPoolState::default();
        let mut mm = MeasuredMemory {
            inline_banks: &mut bank_leases,
            inline_pool: &mut pool,
            inner: view,
            walks: 0,
            retain_stage1: true,
            inline_memory: true,
            tlb: &mut tlb,
        };
        let (slot0, _) = mm.sync_inline_regime(&cpu);
        mm.inline_banks[slot0][1]
            .read
            .install_read_page_4k(ro_va, InlineReadPage::new(&ro_buf))
            .expect("install RO read");
        mm.inline_banks[slot0][1]
            .write
            .install_write_page_4k(rw_va, InlineWritePage::new(&mut rw_buf))
            .expect("install RW write");

        let mut monitor = ExclusiveMonitor::default();
        // Closed monitor + code-tracked block: both planes lent.
        let bm = mm.inline_ram(&cpu, true, &monitor, None);
        assert!(bm.read_tlb().is_some());
        assert!(bm.write_tlb().is_some() && bm.window_tlb().is_some());
        // Only a copied window hears that it has to run in Rust.
        monitor.whole_window = true;
        let stray = mm.inline_ram(&cpu, true, &monitor, None);
        assert!(stray.write_tlb().is_some() && stray.window_tlb().is_none());
        monitor.whole_window = false;
        let bm = mm.inline_ram(&cpu, true, &monitor, None);
        assert!(bm.write_tlb().unwrap().loan(rw_va).is_valid());
        assert!(!bm.write_tlb().unwrap().loan(ro_va).is_valid());
        // Negative witness 1: open exclusive monitor (via real LDXR) suppresses write plane.
        let mut ldxr_cpu = el1();
        ldxr_cpu.write_operand(
            crate::OperandRegister::Gpr(crate::Gpr::new(1).unwrap()),
            crate::state::RegisterValue(rw_va.raw()),
        );
        let ldxr_word = 0xc85f_7c20u32; // ldxr x0, [x1]
        let ldxr_insn =
            crate::translate::split_block(ProgramCounter(ENTRY), BlockLimits::default(), |_| {
                Some(ldxr_word)
            })
            .instructions()[0];
        assert_eq!(
            handler::execute(&mut ldxr_cpu, &mut monitor, &mut mm, &ldxr_insn),
            Outcome::Continue
        );
        assert!(monitor.is_open());
        let bm_open = mm.inline_ram(&cpu, true, &monitor, None);
        assert!(bm_open.read_tlb().is_some());
        assert!(bm_open.write_tlb().is_none());
        monitor.clear();
        // Negative witness 2: uncached block (`allow_write == false`) suppresses write plane.
        let bm_uncached = mm.inline_ram(&cpu, false, &monitor, None);
        assert!(bm_uncached.read_tlb().is_some());
        assert!(bm_uncached.write_tlb().is_none());
        let _ = (&data_va, &mut data_buf);
    }

    /// Dedicated non-masked Drop witness (#4098 P0-2 + #4105 EL0/EL1 banks):
    /// populates BOTH EL0 and EL1 read AND write planes inside active
    /// `InlineBankLease`s with NO regime change before drop, so omitting either
    /// `InlineReadLease::drop` or `InlineWriteLease::drop` flush immediately
    /// fails this test.
    #[test]
    fn inline_lease_drop_flushes_populated_read_and_write_planes() {
        use carrick_soft::{InlineReadPage, InlineWritePage};

        let ro_buf = [0x11u8; CODE_PAGE_BYTES as usize];
        let mut rw_buf0 = [0x22u8; CODE_PAGE_BYTES as usize];
        let mut rw_buf1 = [0x33u8; CODE_PAGE_BYTES as usize];
        let ro_va = GuestVa::new(0x40000);
        let rw_va = GuestVa::new(0x50000);

        let mut banks = [InlineBankStorage::new(), InlineBankStorage::new()];
        {
            let [el0, el1] = &mut banks;
            let mut leases = [el0.lease(), el1.lease()];
            leases[0]
                .read
                .install_read_page_4k(ro_va, InlineReadPage::new(&ro_buf))
                .expect("populate EL0 read plane");
            leases[0]
                .write
                .install_write_page_4k(rw_va, InlineWritePage::new(&mut rw_buf0))
                .expect("populate EL0 write plane");
            leases[1]
                .read
                .install_read_page_4k(ro_va, InlineReadPage::new(&ro_buf))
                .expect("populate EL1 read plane");
            leases[1]
                .write
                .install_write_page_4k(rw_va, InlineWritePage::new(&mut rw_buf1))
                .expect("populate EL1 write plane");
            for bank in &leases {
                assert!(bank.read.lends(ro_va));
                assert!(bank.write.lends(rw_va));
                assert!(!bank.read.is_empty());
                assert!(!bank.write.is_empty());
            }
        }
        assert!(
            banks.iter().all(|bank| bank.read.is_empty()),
            "Drop of InlineRunSession/InlineReadLease must flush populated read planes"
        );
        assert!(
            banks.iter().all(|bank| bank.write.is_empty()),
            "Drop of InlineRunSession/InlineWriteLease must flush populated write planes"
        );
        for bank in &banks {
            assert!(
                !bank.read.lends(ro_va),
                "read entry must be INVALID after lease drop"
            );
            assert!(
                !bank.write.lends(rw_va),
                "write entry must be INVALID after lease drop"
            );
        }
    }

    /// Dedicated non-masked regime-switch witness (#4098 P0-2 + #4105 EL0/EL1
    /// banking): EL1->EL0 keeps EL1's populated bank resident across SVC/ERET,
    /// while TTBR0/ASID and PAN changes inside EL1 flush BOTH read and write
    /// planes immediately before drop.
    #[test]
    fn inline_regime_switch_flushes_both_populated_read_and_write_planes() {
        use carrick_soft::{InlineReadPage, InlineWritePage, SoftTlbEntry};

        let ro_buf = [0x11u8; CODE_PAGE_BYTES as usize];
        let mut rw_bufs = [[0x22u8; CODE_PAGE_BYTES as usize]; 3];
        let ro_va = GuestVa::new(0x40000);
        let rw_va = GuestVa::new(0x50000);

        let mut bank_storages: [[InlineBankStorage; 2]; A64_REGIME_SLOTS] =
            core::array::from_fn(|_| [InlineBankStorage::new(), InlineBankStorage::new()]);
        let [[s0_0, s0_1], [s1_0, s1_1], [s2_0, s2_1], [s3_0, s3_1]] = &mut bank_storages;
        let mut bank_leases = [
            [s0_0.lease(), s0_1.lease()],
            [s1_0.lease(), s1_1.lease()],
            [s2_0.lease(), s2_1.lease()],
            [s3_0.lease(), s3_1.lease()],
        ];
        let mut tlb = PhysicalTlb::default();
        let mut flat = Flat::default();
        let monitor = ExclusiveMonitor::default();
        let view = &mut flat;
        let mut pool = InlineBankPoolState::default();
        let mut mm = MeasuredMemory {
            inline_banks: &mut bank_leases,
            inline_pool: &mut pool,
            inner: view,
            walks: 0,
            retain_stage1: true,
            inline_memory: true,
            tlb: &mut tlb,
        };

        let mut cpu = el1();
        cpu.el1.sctlr = crate::state::Sctlr(1);
        cpu.named.ttbr0 = crate::state::SystemValue(0x1000);
        let mut rw_iter = rw_bufs.iter_mut();

        let assert_el1_both_flushed =
            |mm: &mut MeasuredMemory<'_, '_, '_>, cpu: &CpuState, label: &str| {
                let bm = mm.inline_ram(cpu, true, &monitor, None);
                assert_eq!(
                    bm.read_tlb().unwrap().loan(ro_va),
                    SoftTlbEntry::INVALID,
                    "{label}: regime switch must expose empty inline read plane"
                );
                assert_eq!(
                    bm.write_tlb().unwrap().loan(rw_va),
                    SoftTlbEntry::INVALID,
                    "{label}: regime switch must expose empty inline write plane"
                );
                let active = mm.inline_pool.active_slot;
                assert!(
                    mm.inline_banks[active][1].read.is_empty(),
                    "{label}: read plane not empty"
                );
                assert!(
                    mm.inline_banks[active][1].write.is_empty(),
                    "{label}: write plane not empty"
                );
            };

        // Case 1: EL1 -> EL0 -> EL1 keeps EL1's bank isolated and resident
        // while EL0 starts with its own empty bank (zero privilege crosstalk).
        let (slot0, _) = mm.sync_inline_regime(&cpu);
        mm.inline_banks[slot0][1]
            .read
            .install_read_page_4k(ro_va, InlineReadPage::new(&ro_buf))
            .expect("populate EL1 read");
        mm.inline_banks[slot0][1]
            .write
            .install_write_page_4k(rw_va, InlineWritePage::new(rw_iter.next().unwrap()))
            .expect("populate EL1 write");
        assert!(mm.inline_banks[slot0][1].read.lends(ro_va));
        assert!(mm.inline_banks[slot0][1].write.lends(rw_va));
        cpu.pstate.el = ExceptionLevel::El0;
        {
            let bm_el0 = mm.inline_ram(&cpu, true, &monitor, None);
            assert_eq!(
                bm_el0.read_tlb().unwrap().loan(ro_va),
                SoftTlbEntry::INVALID,
                "EL0 must never observe EL1's read bank entries"
            );
            assert_eq!(
                bm_el0.write_tlb().unwrap().loan(rw_va),
                SoftTlbEntry::INVALID,
                "EL0 must never observe EL1's write bank entries"
            );
        }
        cpu.pstate.el = ExceptionLevel::El1;
        {
            let bm_el1 = mm.inline_ram(&cpu, true, &monitor, None);
            assert!(
                bm_el1.read_tlb().unwrap().loan(ro_va).is_valid(),
                "EL1 read bank must stay resident across EL1 -> EL0 -> EL1 transitions"
            );
            assert!(
                bm_el1.write_tlb().unwrap().loan(rw_va).is_valid(),
                "EL1 write bank must stay resident across EL1 -> EL0 -> EL1 transitions"
            );
        }

        // Case 2: TTBR0/ASID switch at EL1 isolates the new ASID into a clean
        // pooled bank while keeping the previous ASID's bank resident on return.
        cpu.named.ttbr0 = crate::state::SystemValue((1u64 << 48) | 0x2000);
        assert_el1_both_flushed(&mut mm, &cpu, "TTBR0/ASID");
        assert_ne!(
            mm.inline_pool.active_slot, slot0,
            "new ASID must get its own pooled inline bank slot"
        );
        cpu.named.ttbr0 = crate::state::SystemValue(0x1000);
        {
            let bm_back = mm.inline_ram(&cpu, true, &monitor, None);
            assert!(
                bm_back.read_tlb().unwrap().loan(ro_va).is_valid(),
                "returning to prior ASID must retain its warm pooled inline read plane"
            );
            assert!(
                bm_back.write_tlb().unwrap().loan(rw_va).is_valid(),
                "returning to prior ASID must retain its warm pooled inline write plane"
            );
        }
        cpu.named.ttbr0 = crate::state::SystemValue((1u64 << 48) | 0x2000);

        // Case 3: PAN toggle at EL1 flushes BOTH read and write planes in-place.
        let (slot1, _) = mm.sync_inline_regime(&cpu);
        mm.inline_banks[slot1][1]
            .read
            .install_read_page_4k(ro_va, InlineReadPage::new(&ro_buf))
            .expect("populate EL1 read");
        mm.inline_banks[slot1][1]
            .write
            .install_write_page_4k(rw_va, InlineWritePage::new(rw_iter.next().unwrap()))
            .expect("populate EL1 write");
        assert!(mm.inline_banks[slot1][1].read.lends(ro_va));
        assert!(mm.inline_banks[slot1][1].write.lends(rw_va));
        cpu.pstate.pan = !cpu.pstate.pan;
        assert_el1_both_flushed(&mut mm, &cpu, "PAN");
    }

    /// A chaining executor whose launch runs a resident self loop for as many
    /// steps as the dispatcher grants, stopping early only where `chain_tail`
    /// does: a request the poll mask names, or an edge it has not linked. It
    /// records every launch's granted steps (#4171).
    struct SelfLoopChain {
        linked: std::collections::BTreeSet<u64>,
        granted: Vec<u64>,
        /// Blocks run across every launch.
        ran: u64,
        /// After this many blocks, raise this request on the run's control,
        /// as another thread would while the chain spins.
        request_at: Option<MidChainRequest>,
    }

    /// After this many blocks, raise this request on this control.
    type MidChainRequest = (u64, Arc<RunControl>, fn(&RunControl));

    impl SelfLoopChain {
        fn new() -> Self {
            Self {
                linked: std::collections::BTreeSet::new(),
                granted: Vec::new(),
                ran: 0,
                request_at: None,
            }
        }
    }

    impl ExecuteBlock for SelfLoopChain {
        type Error = &'static str;
        type Code = TranslatedBlock;

        fn chain_blocks(&self) -> bool {
            true
        }

        fn link_block(&mut self, resident: &Held<ResidentBlock<TranslatedBlock>>) -> bool {
            self.linked.insert(resident.prepared().0.start().0)
        }

        fn unlink(&mut self, _frame: Option<FrameGpa>) -> bool {
            let had = !self.linked.is_empty();
            self.linked.clear();
            had
        }

        fn prepare(
            &mut self,
            block: &TranslatedBlock,
            _: &CodeArena,
            _: HostBytes,
        ) -> Result<TranslatedBlock, ArenaError> {
            Ok(block.clone())
        }

        fn execute(
            &mut self,
            block: &KeptBlock,
            code: &TranslatedBlock,
            cpu: &mut CpuState,
        ) -> Result<usize, Self::Error> {
            GuestSemantics.execute(block, code, cpu)
        }

        fn execute_chain(
            &mut self,
            block: &KeptBlock,
            code: &TranslatedBlock,
            cpu: &mut CpuState,
            _memory: BlockMemory<'_>,
            budget: ChainBudget<'_>,
        ) -> Result<ChainExit<TranslatedBlock>, Self::Error> {
            self.granted.push(budget.steps);
            let start = block.start().0;
            let len = block.instructions();
            let mut out = ChainExit::single(0, cpu.pc);
            let mut ran = 0;
            loop {
                let exit = GuestSemantics.execute(block, code, cpu)?;
                ran += 1;
                self.ran += 1;
                if let Some((at, control, request)) = &self.request_at
                    && self.ran == *at
                {
                    request(control);
                }
                out.exit = exit;
                let Some(crate::translate::BlockExit::Continue(target)) = block.exit(exit) else {
                    break;
                };
                cpu.pc = target;
                if ran == budget.steps {
                    break;
                }
                if target.0 != start || !self.linked.contains(&target.0) {
                    out.table_miss = true;
                    break;
                }
                if budget
                    .pending
                    .is_some_and(|p| p.load(Ordering::Acquire) & budget.poll_mask != 0)
                {
                    break;
                }
            }
            out.preceding_blocks = ran - 1;
            out.preceding_instructions = (ran - 1) * len;
            Ok(out)
        }
    }

    /// Resident, chained memory: one local stage 1 and one code generation.
    struct ChainFlat(Flat);
    impl RunMemory<'_> for ChainFlat {}
    impl GuestMemory for ChainFlat {
        fn read(&mut self, a: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
            self.0.read(a, bytes)
        }
        fn write(&mut self, a: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
            self.0.write(a, bytes)
        }
        fn stage1_is_local(&self) -> bool {
            true
        }
        fn code_generation(&self, _: FrameGpa) -> Option<CodeGeneration> {
            Some(CodeGeneration(1))
        }
    }

    fn xreg(cpu: &CpuState, n: u8) -> u64 {
        cpu.read_operand(crate::OperandRegister::Gpr(crate::Gpr::new(n).unwrap()))
            .0
    }

    const SELF_LOOP: [u32; 2] = [0x9100_04a5, 0x17ff_ffff]; // add x5, x5, #1; b to add.

    /// A launch is over after [`CHAIN_QUANTUM`] blocks at the latest, however long the chain is. Another CPU may wait
    /// for this one to come out.
    #[test]
    fn a_chain_comes_back_after_each_quantum() {
        const BUDGET: u64 = 3 * CHAIN_QUANTUM + 3;
        let mut mem = ChainFlat(Flat::default());
        mem.0.code(ENTRY, &SELF_LOOP);
        let mut exec = SelfLoopChain::new();
        let mut cpu = el1();
        let report = run_afresh(
            &mut cpu,
            &mut ExclusiveMonitor::default(),
            &mut mem,
            &mut exec,
            BlockLimits::default(),
            BUDGET,
        );
        assert_eq!(report.stop, Stop::Budget);
        assert_eq!((report.blocks, xreg(&cpu, 5)), (BUDGET, BUDGET));
        assert_eq!(report.work.retired_instructions, 2 * BUDGET);
        assert_eq!(
            exec.granted,
            [CHAIN_QUANTUM, CHAIN_QUANTUM, CHAIN_QUANTUM, 3]
        );
        assert_eq!((report.work.dispatches, report.work.quantum_exits), (4, 3));
    }

    /// A kick, or an IRQ request with `PSTATE.I` clear, raised while the chain
    /// spins (as another thread's would be) ends the launch at its next link,
    /// and the dispatcher serves it there, exactly one block after it landed.
    #[test]
    fn a_request_landing_mid_chain_ends_the_launch_at_the_next_link() {
        const BUDGET: u64 = 1 << 20;
        const AT: u64 = CHAIN_QUANTUM / 2;
        for (request, stop) in [
            (RunControl::kick as fn(&RunControl), Some(Stop::Kicked)),
            (RunControl::request_reschedule, Some(Stop::Reschedule)),
            (RunControl::request_irq, None),
        ] {
            let mut mem = ChainFlat(Flat::default());
            mem.0.code(ENTRY, &SELF_LOOP);
            mem.0.code(VBAR + 0x280, &[0xd400_0042]); // hvc #2 at the EL1h IRQ vector.
            let control = Arc::new(RunControl::default());
            let mut exec = SelfLoopChain::new();
            exec.request_at = Some((AT, Arc::clone(&control), request));
            let mut cpu = el1();
            cpu.pstate.daif.0 &= !2;
            let report = run(
                &mut cpu,
                &mut ExclusiveMonitor::default(),
                &mut mem,
                &mut exec,
                BlockLimits::default(),
                BUDGET,
                &control,
                &mut DispatchCache::new(CpuBudget::DEFAULT),
            );
            assert_eq!(exec.granted, [CHAIN_QUANTUM]);
            assert_eq!(xreg(&cpu, 5), AT, "the chain stopped at the next link");
            assert_eq!(report.work.quantum_exits, 0);
            if let Some(stop) = stop {
                assert_eq!((report.stop, report.blocks), (stop, AT));
                assert_eq!(report.pc, ProgramCounter(ENTRY));
            } else {
                assert!(
                    matches!(
                        report.stop,
                        Stop::Event {
                            event: Event::ProviderExit(_),
                            instruction,
                        } if instruction.pc() == ProgramCounter(VBAR + 0x280)
                    ),
                    "the IRQ was taken at the next link: {report}"
                );
                assert_eq!(report.blocks, AT + 1);
                assert_eq!(cpu.el1.elr, ProgramCounter(ENTRY));
            }
        }
    }

    #[test]
    fn a_run_accounts_chain_table_hits_misses_links_and_drop_causes() {
        struct ChainRecording {
            linked: std::collections::BTreeSet<u64>,
        }

        impl ExecuteBlock for ChainRecording {
            type Error = &'static str;
            type Code = TranslatedBlock;

            fn chain_blocks(&self) -> bool {
                true
            }

            fn link_block(&mut self, resident: &Held<ResidentBlock<TranslatedBlock>>) -> bool {
                self.linked.insert(resident.prepared().0.start().0)
            }

            fn unlink(&mut self, _frame: Option<FrameGpa>) -> bool {
                let had = !self.linked.is_empty();
                self.linked.clear();
                had
            }

            fn prepare(
                &mut self,
                block: &TranslatedBlock,
                _: &CodeArena,
                _: HostBytes,
            ) -> Result<TranslatedBlock, ArenaError> {
                Ok(block.clone())
            }

            fn execute(
                &mut self,
                block: &KeptBlock,
                code: &TranslatedBlock,
                cpu: &mut CpuState,
            ) -> Result<usize, Self::Error> {
                GuestSemantics.execute(block, code, cpu)
            }

            fn execute_chain(
                &mut self,
                block: &KeptBlock,
                code: &TranslatedBlock,
                cpu: &mut CpuState,
                _memory: BlockMemory<'_>,
                budget: ChainBudget<'_>,
            ) -> Result<ChainExit<TranslatedBlock>, Self::Error> {
                let exit = GuestSemantics.execute(block, code, cpu)?;
                let mut out = ChainExit::single(exit, cpu.pc);
                if let Some(crate::translate::BlockExit::Continue(target)) = block.exit(exit) {
                    if self.linked.contains(&target.0) && budget.steps > 1 {
                        out.preceding_blocks = 1;
                    } else {
                        out.table_miss = true;
                    }
                }
                Ok(out)
            }
        }

        struct LocalFlat(Flat);
        impl RunMemory<'_> for LocalFlat {}
        impl GuestMemory for LocalFlat {
            fn read(&mut self, a: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
                self.0.read(a, bytes)
            }
            fn write(&mut self, a: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
                self.0.write(a, bytes)
            }
            fn stage1_is_local(&self) -> bool {
                true
            }
            fn code_generation(&self, _: FrameGpa) -> Option<CodeGeneration> {
                Some(CodeGeneration(1))
            }
        }

        let mut mem = LocalFlat(Flat::default());
        // ENTRY: movz x1, #2; b ENTRY+0x20
        // ENTRY+0x20: subs x1, x1, #1; b.ne ENTRY+0x20 (loops once -> table hit!)
        // ENTRY+0x28: ic iallu; tlbi vmalle1; hvc #2
        // (movz x1, #2 = 0xd280_0041, b +0x1c = 0x1400_0007,
        //  subs x1, x1, #1 = 0xf100_0421, b.ne -4 = 0x54ff_ffe1,
        //  ic iallu = 0xd508_751f, tlbi vmalle1 = 0xd508_871f, hvc #2 = 0xd400_0042)
        mem.0.code(ENTRY, &[0xd280_0041, 0x1400_0007]);
        mem.0.code(
            ENTRY + 0x20,
            &[
                0xf100_0421,
                0x54ff_ffe1,
                0xd508_751f,
                0xd508_871f,
                0xd400_0042,
            ],
        );

        let mut cpu = el1();
        let mut monitor = ExclusiveMonitor::default();
        let mut exec = ChainRecording {
            linked: std::collections::BTreeSet::new(),
        };
        let mut cache = DispatchCache::new(CpuBudget::DEFAULT);
        let control = RunControl::default();
        let report = run(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            BlockLimits::default(),
            32,
            &control,
            &mut cache,
        );
        assert!(
            matches!(
                report.stop,
                Stop::Event {
                    event: Event::ProviderExit(_),
                    ..
                }
            ),
            "unexpected stop={:?} pc={:#x}",
            report.stop,
            cpu.pc.0
        );
        assert_eq!(report.work.chain.table_hits(), 1);
        assert_eq!(report.work.chain.table_misses(), 2);
        assert_eq!(report.work.chain.links_written(), 5);
        assert_eq!(
            report.work.chain.link_drops_for(LinkDropCause::Code),
            1,
            "IC IALLU attributes one code drop"
        );
        assert_eq!(
            report.work.chain.link_drops_for(LinkDropCause::Tlb),
            1,
            "TLBI attributes one tlb drop"
        );
        assert_eq!(
            report.work.chain.link_drops(),
            3,
            "IC + TLBI + end-of-run unlink"
        );
    }

    /// Follows links by PC, as translated code does. Its tables would be those of this budget.
    struct Follows(
        BTreeMap<u64, Held<ResidentBlock<TranslatedBlock>>>,
        CpuBudget,
    );
    impl ExecuteBlock for Follows {
        type Error = &'static str;
        type Code = TranslatedBlock;
        fn retain_blocks(&self) -> bool {
            true
        }
        fn retain_stage1(&self) -> bool {
            true
        }
        fn chain_blocks(&self) -> bool {
            true
        }
        fn links(&self) -> LinkBits {
            LinkBits::within(self.1)
        }
        fn link_block(&mut self, resident: &Held<ResidentBlock<TranslatedBlock>>) -> bool {
            let pc = resident.prepared().0.start().0;
            let before = self.0.insert(pc, resident.clone());
            before.is_none_or(|before| !Held::is(&before, resident))
        }
        fn forget(&mut self, gone: &Held<ResidentBlock<TranslatedBlock>>) {
            self.0.retain(|_, block| !Held::is(block, gone));
        }
        fn unlink(&mut self, frame: Option<FrameGpa>) -> bool {
            let before = self.0.len();
            self.0
                .retain(|_, block| frame.is_some_and(|frame| block.frame() != frame));
            self.0.len() != before
        }
        fn prepare(
            &mut self,
            block: &TranslatedBlock,
            _: &CodeArena,
            _: HostBytes,
        ) -> Result<TranslatedBlock, ArenaError> {
            Ok(block.clone())
        }
        fn execute(
            &mut self,
            block: &KeptBlock,
            code: &TranslatedBlock,
            cpu: &mut CpuState,
        ) -> Result<usize, Self::Error> {
            GuestSemantics.execute(block, code, cpu)
        }
        fn execute_chain(
            &mut self,
            block: &KeptBlock,
            code: &TranslatedBlock,
            cpu: &mut CpuState,
            _: BlockMemory<'_>,
            budget: ChainBudget<'_>,
        ) -> Result<ChainExit<TranslatedBlock>, Self::Error> {
            let mut end = ChainExit::single(self.execute(block, code, cpu)?, cpu.pc);
            loop {
                let now = end.last.as_ref().map_or(block, |last| last.prepared().0);
                let Some(BlockExit::Continue(to)) = now.exit(end.exit) else {
                    return Ok(end);
                };
                let Some(next) = self.0.get(&to.0).cloned() else {
                    end.table_miss = true;
                    return Ok(end);
                };
                if end.preceding_blocks + 1 == budget.steps {
                    return Ok(end);
                }
                end.preceding_blocks += 1;
                end.preceding_instructions += now.instructions();
                end.exit = self.execute(next.prepared().0, next.prepared().1, cpu)?;
                end.last = Some(next);
            }
        }
    }

    /// The memory of one CPU. While that CPU stores something in Rust, another one publishes new code at `code`.
    struct PublishesMeanwhile<'m> {
        own: Memory<'m>,
        other: Memory<'m>,
        code: u64,
    }
    impl RunMemory<'_> for PublishesMeanwhile<'_> {}
    impl GuestMemory for PublishesMeanwhile<'_> {
        fn read(&mut self, at: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
            self.own.read(at, bytes)
        }
        fn write(&mut self, at: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
            const MOVZ_X5_2: u32 = 0xd280_0045;
            let code = VirtualAddress(self.code);
            self.other.write(code, &MOVZ_X5_2.to_le_bytes())?;
            let frame = FrameGpa::new(self.code);
            self.other.invalidate_code_frame(frame)?;
            self.own.write(at, bytes)
        }
        fn code_cache_domain(&self) -> Option<MachineId> {
            self.own.code_cache_domain()
        }
        fn code_epoch(&self) -> u64 {
            self.own.code_epoch()
        }
        fn tlb_generation(&self) -> u64 {
            self.own.tlb_generation()
        }
        fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
            self.own.code_generation(frame)
        }
        fn stage1_is_local(&self) -> bool {
            self.own.stage1_is_local()
        }
    }

    fn shared(base: u64) -> Shared {
        let ram = carrick_machine::GuestRam::new(Gpa(base), 2 << 20).unwrap();
        let images = carrick_machine::Images::after(base + (2 << 20), 1 << 36).unwrap();
        let two = carrick_machine::CpuCount::new(2).unwrap();
        Shared::new(Arc::new(ram), images, two, TranslationBudget::DEFAULT).unwrap()
    }

    /// Nothing stops the host while a CPU has stopped the others. What it stores between the two halves must stay.
    #[test]
    fn a_host_write_breaks_an_exclusive_window() {
        const AT: u64 = 4 << 30;
        let shared = shared(AT);
        let shape = ExclusiveShape::Scalar(AtomicWidth::U64);
        let order = AtomicOrdering::Relaxed;
        for host_writes in [false, true] {
            let mut memory = Memory::new(&shared, 0);
            memory.stop_others();
            let at = VirtualAddress(AT);
            let old = memory.exclusive_load(at, shape, order).unwrap();
            let bytes = shared.ram().bytes(Gpa(AT), 8).unwrap();
            if host_writes {
                bytes.write(0, &7_u64).unwrap();
                shared.ram().wrote(Gpa(AT), 8);
            }
            assert_ne!(old, ExclusiveValue::Scalar(7));
            let new = ExclusiveValue::Scalar(5);
            let stored = memory.exclusive_store(at, shape, new, order).unwrap();
            memory.let_others_go();
            assert_eq!(stored, !host_writes);
            assert_eq!(bytes.read::<u64>(0).unwrap(), if stored { 5 } else { 7 });
        }
    }

    /// Whoever runs an `IC` takes one step of the count for its own. So each `IC` has to be one, wherever its page is.
    #[test]
    fn each_ic_counts() {
        let shared = shared(4 << 30);
        let mut memory = Memory::new(&shared, 0);
        for frame in [4 << 30, 1 << 30].map(FrameGpa::new) {
            let before = memory.code_epoch();
            assert_eq!(memory.invalidate_code_frame(frame), Ok(true));
            assert_eq!(memory.code_epoch(), before + 1, "{frame:?}");
        }
    }

    /// The store goes to a page with linked code or to one without. Either way, the other CPU's new code runs after an
    /// `ISB`.
    #[test]
    fn a_store_beside_another_cpus_new_code_keeps_no_old_link() {
        const BASE: u64 = 4 << 30;
        const CODE: u64 = BASE + 0x1000;
        for data in [BASE + 0x800, BASE + 0x2000] {
            let shared = shared(BASE);
            let mut memory = PublishesMeanwhile {
                own: Memory::new(&shared, 0),
                other: Memory::new(&shared, 1),
                code: CODE,
            };
            let mut put = |at: u64, words: &[u32]| {
                let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
                memory.own.write(VirtualAddress(at), &bytes).unwrap();
            };
            // b CODE
            put(BASE, &[0x1400_0400]);
            // CODE: movz x5, #1; b BASE + 0x10
            put(CODE, &[0xd280_0025, 0x17ff_fc03]);
            // subs x1, x1, #1; b.eq BASE + 0x30; str x2, [x3]; isb; b CODE
            let after = [
                0xf100_0421,
                0x5400_00e0,
                0xf900_0062,
                0xd503_3fdf,
                0x1400_03f8,
            ];
            put(BASE + 0x10, &after);
            put(BASE + 0x30, &[0xd400_0042]); // hvc #2

            let mut cpu = el1();
            cpu.pc = ProgramCounter(BASE);
            for (number, value) in [(1, 2), (3, data)] {
                let register = crate::OperandRegister::Gpr(crate::Gpr::new(number).unwrap());
                cpu.write_operand(register, crate::state::RegisterValue(value));
            }
            let report = run(
                &mut cpu,
                &mut ExclusiveMonitor::default(),
                &mut memory,
                &mut Follows(BTreeMap::new(), CpuBudget::DEFAULT),
                BlockLimits::default(),
                100,
                &RunControl::default(),
                &mut DispatchCache::new(CpuBudget::DEFAULT),
            );
            let called = matches!(
                report.stop,
                Stop::Event {
                    event: Event::ProviderExit(_),
                    ..
                }
            );
            assert!(called, "{report}");
            assert_eq!(xreg(&cpu, 5), 2, "it ran old code after an ISB");
            let beside = memory
                .own
                .known_code_generation(FrameGpa::new(BASE + 0x2000));
            assert_eq!(beside, None, "a store has made its page one with code");
        }
    }

    /// A block goes when there is no place for another one, and then nobody has a link to it any more. Otherwise its memory
    /// would stay, and wouldn't count.
    #[test]
    fn no_link_outlives_its_block() {
        const BASE: u64 = 4 << 30;
        let shared = shared(BASE);
        let mut memory = Memory::new(&shared, 0);
        let budget = CpuBudget::new(CpuBudget::LEAST).unwrap();
        let places = budget.residency().blocks.get();
        // Each jumps to the next one, and the last to the first.
        let blocks = places + 100;
        for number in 0..blocks {
            let next = (number + 1) % blocks;
            let offset = (next as u32).wrapping_sub(number as u32) & 0x3ff_ffff;
            let at = VirtualAddress(BASE + 4 * number as u64);
            let jump = 0x1400_0000 | offset;
            memory.write(at, &jump.to_le_bytes()).unwrap();
        }
        let mut links = Follows(BTreeMap::new(), budget);
        let mut cache = DispatchCache::new(budget);
        let mut cpu = el1();
        cpu.pc = ProgramCounter(BASE);
        for turn in 0..3 {
            // In two parts, so that links are in use at the first block that has to go.
            for part in [places, 100] {
                let report = run(
                    &mut cpu,
                    &mut ExclusiveMonitor::default(),
                    &mut memory,
                    &mut links,
                    BlockLimits::default(),
                    part as u64,
                    &RunControl::default(),
                    &mut cache,
                );
                assert_eq!((report.stop, report.blocks), (Stop::Budget, part as u64));
                let kept = cache.census().blocks;
                assert!(kept <= places && links.0.len() <= kept, "{kept} blocks");
            }
            assert_eq!(cpu.pc.0, BASE, "turn {turn} went another way");
        }
        assert_eq!(cache.census().blocks, places);
        assert!(cache.census().evictions >= 100);
        assert_eq!(links.0.len(), places, "there are no links to speak of");
    }

    /// A block has the size of its executor's tables in its code. With smaller tables it would look past their end.
    #[test]
    fn a_block_runs_only_with_tables_of_its_size() {
        const BASE: u64 = 4 << 30;
        let shared = shared(BASE);
        let mut memory = Memory::new(&shared, 0);
        // b .
        let jump = 0x1400_0000_u32.to_le_bytes();
        memory.write(VirtualAddress(BASE), &jump).unwrap();
        let mut cache = DispatchCache::default();
        let least = CpuBudget::new(CpuBudget::LEAST).unwrap();
        let mut translated = |links: &mut Follows| {
            let mut cpu = el1();
            cpu.pc = ProgramCounter(BASE);
            let report = run(
                &mut cpu,
                &mut ExclusiveMonitor::default(),
                &mut memory,
                links,
                BlockLimits::default(),
                3,
                &RunControl::default(),
                &mut cache,
            );
            assert_eq!(report.stop, Stop::Budget);
            report.work.emitted_blocks
        };
        let [mut large, mut small] =
            [CpuBudget::DEFAULT, least].map(|budget| Follows(BTreeMap::new(), budget));
        assert_ne!(large.links(), small.links());
        let each = [&mut large, &mut small].map(&mut translated);
        assert_eq!(each, [1, 1], "a block for other tables ran");
        assert_eq!(translated(&mut small), 0, "it translates again for nothing");
    }

    /// #4078: soft-a64's resident code cache must hold at least 64K blocks
    /// (matching X86_RESIDENCY from #3863) so CPython's ~78k block working set
    /// does not thrash re-decoding millions of blocks.
    #[test]
    fn aarch64_residency_holds_64k_blocks_matching_x86() {
        assert!(
            CpuBudget::DEFAULT.residency().blocks.get() >= 64 * 1024,
            "the default budget must hold at least 64K blocks (got {:?})",
            CpuBudget::DEFAULT.residency()
        );
    }

    /// #4078 Factor #1 AArch64 dispatcher witness: a 1,024-block working set
    /// executed through `run` with `retain_blocks = true` must hit
    /// the shared 4,096-entry `BlockCache` L1 index at >=75% in steady state
    /// (proves both 4K L1 capacity and full 12-bit hashing without `>> 56`
    /// truncation).
    #[test]
    fn dispatch_cache_l1_holds_1024_hot_blocks_without_thrashing() {
        struct DomainFlat {
            flat: Flat,
            domain: MachineId,
        }
        impl RunMemory<'_> for DomainFlat {}
        impl GuestMemory for DomainFlat {
            fn read(&mut self, a: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
                self.flat.read(a, bytes)
            }
            fn write(&mut self, a: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
                self.flat.write(a, bytes)
            }
            fn code_cache_domain(&self) -> Option<MachineId> {
                Some(self.domain)
            }
            fn code_generation(&self, _: FrameGpa) -> Option<CodeGeneration> {
                Some(CodeGeneration(1))
            }
        }

        const BLOCKS: usize = 1024;
        const PASSES: u64 = 4;
        let mut mem = DomainFlat {
            flat: Flat::default(),
            domain: MachineId::new(),
        };
        // 1,023 `b .+4` blocks, then `subs x1, x1, #1; b.ne ENTRY`, then `hvc #2`.
        let mut words = alloc::vec![0x1400_0001u32; BLOCKS - 1];
        words.push(0xf100_0421); // subs x1, x1, #1
        let back = -(BLOCKS as i32);
        words.push(0x5400_0001u32 | (((back as u32) & 0x7_ffff) << 5)); // b.ne ENTRY
        words.push(0xd400_0042); // hvc #2
        mem.flat.code(ENTRY, &words);

        let mut cpu = el1();
        // Single warm pass: `insert_hashed` seeds the L1 slot index on cold
        // insert so steady-state lookups hit L1 immediately on the next pass.
        cpu.write_operand(
            crate::OperandRegister::Gpr(crate::Gpr::new(1).unwrap()),
            crate::state::RegisterValue(1),
        );
        let mut monitor = ExclusiveMonitor::default();
        let mut cache = DispatchCache::new(CpuBudget::DEFAULT);
        let control = RunControl::default();
        // Warm pass (1 iteration).
        let warm = run(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut GuestSemantics,
            BlockLimits::default(),
            (BLOCKS as u64) * 4,
            &control,
            &mut cache,
        );
        assert!(matches!(
            warm.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        let after_warm = cache.block_cache_l1_stats();

        // Steady-state passes (4 iterations).
        cpu.pc = ProgramCounter(ENTRY);
        cpu.write_operand(
            crate::OperandRegister::Gpr(crate::Gpr::new(1).unwrap()),
            crate::state::RegisterValue(PASSES),
        );
        let steady_run = run(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut GuestSemantics,
            BlockLimits::default(),
            (BLOCKS as u64) * (PASSES + 2),
            &control,
            &mut cache,
        );
        assert!(matches!(
            steady_run.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        let steady = cache.block_cache_l1_stats().since(after_warm);
        let total = steady.hits() + steady.misses();
        assert!(total >= (BLOCKS as u64) * PASSES);
        assert!(
            steady.hits() * 100 >= total * 75,
            "soft-a64 DispatchCache L1 must hit >=75% on 1,024 hot blocks (hits={} misses={})",
            steady.hits(),
            steady.misses()
        );
    }

    /// #4078 Rank #1a dispatcher/MMU witness:
    /// - `MeasuredMemory::translate_stage1_with_type` installs ONLY `Normal`
    ///   pages into `INLINE_READ_TLB` / `INLINE_WRITE_TLB`; `Device` pages
    ///   (`MAIR` `attr & 0xf0 == 0`) NEVER enter `SoftTlbPlane` even when the
    ///   stage-2 backing is writable RAM and `PhysicalTlb` caches the walk.
    /// - Changing `MAIR_EL1` (`Stage1Registers.mair`) immediately invalidates
    ///   `PhysicalTlb` and flushes both `INLINE_READ_TLB` and `INLINE_WRITE_TLB`.
    #[test]
    fn measured_memory_refuses_device_inline_loans_and_flushes_on_mair_change() {
        use carrick_soft::{InlineRamPage, InlineReadPage, InlineWritePage, SoftTlbEntry};

        const PAGE: u64 = CODE_PAGE_BYTES;
        const TABLES: u64 = 0x10_0000;
        const NORMAL_VA: u64 = 0x1_0000;
        const DEVICE_VA: u64 = 0x1_1000;
        const NORMAL_PA: u64 = 0x6_0000;
        const DEVICE_PA: u64 = 0x7_0000;
        const TCR: u64 = 16 | (16 << 16) | (0b10 << 30) | (0b010 << 32) | (1 << 37) | (1 << 38);

        struct SpyStage1Mem {
            flat: Flat,
            normal_loan_requests: AtomicU64,
            device_loan_requests: AtomicU64,
        }

        struct SpyRunView<'run>(&'run mut SpyStage1Mem);

        impl GuestMemory for SpyRunView<'_> {
            fn read(&mut self, a: VirtualAddress, b: &mut [u8]) -> Result<(), MemoryFault> {
                self.0.flat.read(a, b)
            }
            fn write(&mut self, a: VirtualAddress, b: &[u8]) -> Result<(), MemoryFault> {
                self.0.flat.write(a, b)
            }
        }
        impl<'run> RunMemory<'run> for SpyRunView<'run> {
            fn inline_ram_page(
                &self,
                frame: FrameGpa,
                _writable: bool,
            ) -> Option<InlineRamPage<'run>> {
                match frame.raw() {
                    NORMAL_PA => {
                        self.0.normal_loan_requests.fetch_add(1, Ordering::Relaxed);
                    }
                    DEVICE_PA => {
                        self.0.device_loan_requests.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
                None
            }
        }

        let mut backing = SpyStage1Mem {
            flat: Flat::default(),
            normal_loan_requests: AtomicU64::new(0),
            device_loan_requests: AtomicU64::new(0),
        };
        let put_u64 = |flat: &mut Flat, pa: u64, v: u64| {
            flat.write(VirtualAddress(pa), &v.to_le_bytes()).unwrap();
        };
        for t in 0..4 {
            backing
                .flat
                .write(VirtualAddress(TABLES + t * PAGE), &[0u8; PAGE as usize])
                .unwrap();
        }
        put_u64(&mut backing.flat, TABLES, (TABLES + PAGE) | 0b11);
        put_u64(&mut backing.flat, TABLES + PAGE, (TABLES + 2 * PAGE) | 0b11);
        put_u64(
            &mut backing.flat,
            TABLES + 2 * PAGE,
            (TABLES + 3 * PAGE) | 0b11,
        );
        let l3 = TABLES + 3 * PAGE;
        // Normal leaf: AttrIndx = 0 (bits 4:2 = 0); Device leaf: AttrIndx = 1 (bits 4:2 = 1).
        put_u64(
            &mut backing.flat,
            l3 + 8 * (NORMAL_VA / PAGE),
            NORMAL_PA | (1 << 10) | (0b11 << 8) | 0b11,
        );
        put_u64(
            &mut backing.flat,
            l3 + 8 * (DEVICE_VA / PAGE),
            DEVICE_PA | (1 << 10) | (1 << 2) | 0b11,
        );

        let mut cpu = el1();
        cpu.el1.sctlr = crate::state::Sctlr(1); // M=1, A=0
        cpu.el1.tcr = crate::state::SystemValue(TCR);
        cpu.named.ttbr0 = crate::state::SystemValue(TABLES);
        cpu.el1.mair = crate::state::SystemValue(0x00_ff); // slot 0 = Normal WB, slot 1 = Device

        let ro_buf = [0x11u8; PAGE as usize];
        let mut rw_buf = [0x22u8; PAGE as usize];
        let mut bank_storages: [[InlineBankStorage; 2]; A64_REGIME_SLOTS] =
            core::array::from_fn(|_| [InlineBankStorage::new(), InlineBankStorage::new()]);
        let mut inline_pool = InlineBankPoolState::default();
        let mut tlb = PhysicalTlb::default();
        let monitor = ExclusiveMonitor::default();
        {
            let mut bank_leases: [[InlineBankLease<'_, '_>; 2]; A64_REGIME_SLOTS] =
                bank_storages.each_mut().map(|pair| {
                    let [el0, el1] = pair;
                    [el0.lease(), el1.lease()]
                });
            let view = &mut SpyRunView(&mut backing);
            let mut mm = MeasuredMemory {
                inline_banks: &mut bank_leases,
                inline_pool: &mut inline_pool,
                inner: view,
                walks: 0,
                retain_stage1: true,
                inline_memory: true,
                tlb: &mut tlb,
            };

            // 1. Normal page requests inline loans for Read and Write.
            let (pa_r, ty_r) = mm
                .translate_stage1_with_type(
                    &cpu,
                    GuestVa::new(NORMAL_VA + 3),
                    LeafAccess::Read,
                    AccessClass::Ordinary,
                )
                .expect("normal read walk");
            assert_eq!((pa_r, ty_r), (Gpa(NORMAL_PA + 3), Stage1MemoryType::Normal));
            let (pa_w, ty_w) = mm
                .translate_stage1_with_type(
                    &cpu,
                    GuestVa::new(NORMAL_VA + 5),
                    LeafAccess::Write,
                    AccessClass::Ordinary,
                )
                .expect("normal write walk");
            assert_eq!((pa_w, ty_w), (Gpa(NORMAL_PA + 5), Stage1MemoryType::Normal));
            // Populate safe inline read/write entries under the active Normal regime.
            let active_slot = mm.inline_pool.active_slot;
            mm.inline_banks[active_slot][1]
                .read
                .install_read_page_4k(GuestVa::new(NORMAL_VA), InlineReadPage::new(&ro_buf))
                .expect("install normal read");
            mm.inline_banks[active_slot][1]
                .write
                .install_write_page_4k(GuestVa::new(NORMAL_VA), InlineWritePage::new(&mut rw_buf))
                .expect("install normal write");

            // 2. Device page NEVER requests an inline loan on cold walk OR cached PhysicalTlb hit.
            let walks_before_dev = mm.walks;
            let (dpa_r, dty_r) = mm
                .translate_stage1_with_type(
                    &cpu,
                    GuestVa::new(DEVICE_VA + 3),
                    LeafAccess::Read,
                    AccessClass::Ordinary,
                )
                .expect("device read walk");
            assert_eq!(
                (dpa_r, dty_r),
                (Gpa(DEVICE_PA + 3), Stage1MemoryType::Device)
            );
            let (dpa_w, dty_w) = mm
                .translate_stage1_with_type(
                    &cpu,
                    GuestVa::new(DEVICE_VA + 5),
                    LeafAccess::Write,
                    AccessClass::Ordinary,
                )
                .expect("device write walk");
            assert_eq!(
                (dpa_w, dty_w),
                (Gpa(DEVICE_PA + 5), Stage1MemoryType::Device)
            );
            assert_eq!(mm.walks, walks_before_dev + 2);
            // Second probe hits PhysicalTlb (zero new walks) and preserves Stage1MemoryType::Device!
            let (dpa_hit, dty_hit) = mm
                .translate_stage1_with_type(
                    &cpu,
                    GuestVa::new(DEVICE_VA + 9),
                    LeafAccess::Write,
                    AccessClass::Ordinary,
                )
                .expect("device cached hit");
            assert_eq!(
                (dpa_hit, dty_hit),
                (Gpa(DEVICE_PA + 9), Stage1MemoryType::Device),
                "cached PhysicalTlb hit must preserve Stage1MemoryType::Device"
            );
            assert_eq!(
                mm.walks,
                walks_before_dev + 2,
                "second Device probe must hit PhysicalTlb while preserving Device attr"
            );

            // 3. MSR MAIR_EL1 Normal -> Device invalidates PhysicalTlb AND flushes SoftTlbPlane.
            cpu.el1.mair = crate::state::SystemValue(0x00_00);
            {
                let bm = mm.inline_ram(&cpu, true, &monitor, None);
                assert_eq!(
                    bm.read_tlb().unwrap().loan(GuestVa::new(NORMAL_VA)),
                    SoftTlbEntry::INVALID,
                    "MSR MAIR_EL1 change must flush stale Normal INLINE_READ_TLB loan"
                );
                assert_eq!(
                    bm.write_tlb().unwrap().loan(GuestVa::new(NORMAL_VA)),
                    SoftTlbEntry::INVALID,
                    "MSR MAIR_EL1 change must flush stale Normal INLINE_WRITE_TLB loan"
                );
            }
            let walks_before_remap = mm.walks;
            let (remap_pa, remap_ty) = mm
                .translate_stage1_with_type(
                    &cpu,
                    GuestVa::new(NORMAL_VA + 3),
                    LeafAccess::Write,
                    AccessClass::Ordinary,
                )
                .expect("remapped normal->device walk");
            assert_eq!(
                (remap_pa, remap_ty),
                (Gpa(NORMAL_PA + 3), Stage1MemoryType::Device)
            );
            assert_eq!(
                mm.walks,
                walks_before_remap + 1,
                "MSR MAIR_EL1 must invalidate PhysicalTlb and re-walk"
            );
        }
        assert_eq!(
            backing.device_loan_requests.load(Ordering::Relaxed),
            0,
            "Device page must NEVER request a SoftTlbPlane inline loan"
        );
        assert_eq!(
            backing.normal_loan_requests.load(Ordering::Relaxed),
            2,
            "Normal page should request inline loans only while MAIR maps it Normal (2 before remap, 0 after)"
        );
    }

    /// Minimal persistent stage-1 guest memory for AArch64 dispatcher tests:
    /// provides a stable `ExtentTableId`, non-zero `code_epoch` / `tlb_generation`,
    /// and a 4-level stage-1 page table backing so `run` exercises
    /// real `PhysicalTlb`, `ChainState`, and `TLBI`/`MSR TTBR0_EL1` paths on
    /// every host architecture (both x86_64 and arm64).
    struct Stage1PersistentMem {
        flat: Flat,
        domain: MachineId,
        code_epoch: u64,
        tlb_generation: u64,
        tlbi_step: u64,
        code_gens: std::collections::BTreeMap<FrameGpa, u64>,
    }

    impl Stage1PersistentMem {
        fn new() -> Self {
            Self {
                flat: Flat::default(),
                domain: MachineId::new(),
                code_epoch: 1,
                tlb_generation: 1,
                tlbi_step: 1,
                code_gens: std::collections::BTreeMap::new(),
            }
        }

        fn write_u64(&mut self, pa: u64, val: u64) {
            self.flat
                .write(VirtualAddress(pa), &val.to_le_bytes())
                .expect("write_u64");
        }

        fn install_l3_root(&mut self, root_pa: u64, mappings: &[(u64, u64)]) {
            let table = |next: u64| next | 0b11;
            self.write_u64(root_pa, table(root_pa + 0x1000));
            self.write_u64(root_pa + 0x1000, table(root_pa + 0x2000));
            self.write_u64(root_pa + 0x2000, table(root_pa + 0x3000));
            let l3 = root_pa + 0x3000;
            for &(va, desc) in mappings {
                self.write_u64(l3 + 8 * ((va >> 12) & 0x1ff), desc);
            }
        }

        fn set_l3_leaf(&mut self, root_pa: u64, va: u64, desc: u64) {
            let l3 = root_pa + 0x3000;
            self.write_u64(l3 + 8 * ((va >> 12) & 0x1ff), desc);
        }
    }

    impl RunMemory<'_> for Stage1PersistentMem {}
    impl GuestMemory for Stage1PersistentMem {
        fn read(&mut self, a: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
            self.flat.read(a, bytes)
        }
        fn write(&mut self, a: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
            let frame = FrameGpa::new(a.0 & !0xfff);
            *self.code_gens.entry(frame).or_insert(1) += 1;
            self.code_epoch += 1;
            self.flat.write(a, bytes)
        }
        fn stage1_is_local(&self) -> bool {
            true
        }
        fn code_cache_domain(&self) -> Option<MachineId> {
            Some(self.domain)
        }
        fn code_epoch(&self) -> u64 {
            self.code_epoch
        }
        fn tlb_generation(&self) -> u64 {
            self.tlb_generation
        }
        fn record_tlbi(&mut self, _: Flush) -> Recorded {
            self.tlb_generation += self.tlbi_step;
            Recorded::Now
        }
        fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
            Some(CodeGeneration(
                self.code_gens.get(&frame).copied().unwrap_or(1),
            ))
        }
    }

    struct SlotChainExecutor {
        active_slot: usize,
        slots: [std::collections::BTreeMap<u64, FrameGpa>; 4],
    }

    impl SlotChainExecutor {
        fn new() -> Self {
            Self {
                active_slot: 0,
                slots: core::array::from_fn(|_| std::collections::BTreeMap::new()),
            }
        }
    }

    impl ExecuteBlock for SlotChainExecutor {
        type Error = <GuestSemantics as ExecuteBlock>::Error;
        type Code = TranslatedBlock;
        fn retain_blocks(&self) -> bool {
            true
        }
        fn retain_stage1(&self) -> bool {
            true
        }
        fn chain_blocks(&self) -> bool {
            true
        }
        fn select_chain_slot(&mut self, slot: usize) {
            self.active_slot = slot;
        }
        fn unlink_slot(&mut self, slot: usize) -> bool {
            let before = self.slots[slot].len();
            self.slots[slot].clear();
            before != 0
        }
        fn link_block(&mut self, resident: &Held<ResidentBlock<TranslatedBlock>>) -> bool {
            let pc = resident.prepared().0.start().0;
            let frame = resident.frame();
            self.slots[self.active_slot].insert(pc, frame).is_none()
        }
        fn unlink(&mut self, frame: Option<FrameGpa>) -> bool {
            let mut removed = false;
            for slot in &mut self.slots {
                let before = slot.len();
                match frame {
                    None => slot.clear(),
                    Some(f) => slot.retain(|_, v| *v != f),
                }
                removed |= slot.len() != before;
            }
            removed
        }
        fn prepare(
            &mut self,
            block: &TranslatedBlock,
            arena: &CodeArena,
            most: HostBytes,
        ) -> Result<TranslatedBlock, ArenaError> {
            GuestSemantics.prepare(block, arena, most)
        }
        fn execute(
            &mut self,
            block: &KeptBlock,
            code: &TranslatedBlock,
            cpu: &mut CpuState,
        ) -> Result<usize, Self::Error> {
            GuestSemantics.execute(block, code, cpu)
        }
        fn execute_chain(
            &mut self,
            block: &KeptBlock,
            code: &TranslatedBlock,
            cpu: &mut CpuState,
            memory: BlockMemory<'_>,
            budget: ChainBudget<'_>,
        ) -> Result<ChainExit<Self::Code>, Self::Error> {
            let exit = GuestSemantics.execute_with_memory(block, code, cpu, memory)?;
            let mut out = ChainExit::single(exit, cpu.pc);
            if let Some(BlockExit::Continue(target)) = block.exit(exit) {
                if self.slots[self.active_slot].contains_key(&target.0) && budget.steps > 1 {
                    out.preceding_blocks = 1;
                } else {
                    out.table_miss = true;
                }
            }
            Ok(out)
        }
    }

    /// #4036 (narrow `TLBI VAE1` on AArch64 soft CPU): executing `TLBI VAE1` on
    /// a data-only VA must drop ZERO chain links (`link_drops{tlb} == 0`) and
    /// keep untouched pages warm in `PhysicalTlb`, while still evicting the
    /// targeted data VA and invalidating links when `TLBI VAE1` targets a code
    /// page.
    #[test]
    fn narrow_data_tlbi_vae1_drops_zero_links_while_code_tlbi_invalidates() {
        use crate::state::{RegisterValue, Sctlr, SystemValue};
        use crate::{Gpr, OperandRegister};
        const ROOT: u64 = 0x1_0000;
        const CODE_VA: u64 = 0x2_0000;
        const TARGET_VA: u64 = 0x2_1000;
        const DATA_VA: u64 = 0x2_2000;
        const KEEP_DATA_VA: u64 = 0x2_3000;
        const DATA_PA_2: u64 = 0x2_4000;
        const TARGET_PA_2: u64 = 0x2_5000;
        const TCR_4K: u64 = 16 | (16 << 16) | (0b10 << 30) | (1 << 36); // T0SZ=16, T1SZ=16, TG1=4K, AS=16b

        // Normal EL1 RWX non-global leaf: AF=1(10), SH=11(9:8), nG=1(11), AttrIndx=0(4:2), page=0b11
        let leaf = |pa: u64| pa | (1 << 11) | (1 << 10) | (0b11 << 8) | 0b11;

        let mut mem = Stage1PersistentMem::new();
        mem.install_l3_root(
            ROOT,
            &[
                (CODE_VA, leaf(CODE_VA)),
                (TARGET_VA, leaf(TARGET_VA)),
                (DATA_VA, leaf(DATA_VA)),
                (KEEP_DATA_VA, leaf(KEEP_DATA_VA)),
            ],
        );
        mem.write_u64(DATA_VA, 0x1111_2222);
        mem.write_u64(DATA_PA_2, 0x3333_4444);
        mem.write_u64(KEEP_DATA_VA, 0x5555_6666);

        // CODE_VA:
        //   +0x00: tlbi vae1, x10   (0xd508_872a: op1=0, crn=8, crm=7, op2=1, rt=10)
        //   +0x04: ldr x2, [x11]    (0xf940_0162) -> reads DATA_VA
        //   +0x08: ldr x3, [x12]    (0xf940_0183) -> reads KEEP_DATA_VA (untouched!)
        //   +0x0c: b TARGET_VA      (offset = +0xff4 -> imm26 = 0x3fd -> 0x1400_03fd)
        mem.flat.code(
            CODE_VA,
            &[0xd508_872a, 0xf940_0162, 0xf940_0183, 0x1400_03fd],
        );
        // TARGET_VA (old): movz x4, #0x11; subs x1, x1, #1; b.ne CODE_VA; hvc #2
        //   +0x00: movz x4, #0x11   (0xd280_0224)
        //   +0x04: subs x1, x1, #1  (0xf100_0421)
        //   +0x08: b.ne -0x1008     (imm19 = -0x402 = 0x7fbfe -> 0x54ff_7fc1)
        //   +0x0c: hvc #2           (0xd400_0042)
        mem.flat.code(
            TARGET_VA,
            &[0xd280_0224, 0xf100_0421, 0x54ff_7fc1, 0xd400_0042],
        );
        // TARGET_PA_2 (new): movz x4, #0x22; subs x1, x1, #1; b.ne CODE_VA; hvc #2
        mem.flat.code(
            TARGET_PA_2,
            &[0xd280_0444, 0xf100_0421, 0x54ff_7fc1, 0xd400_0042],
        );

        let mut cpu = el1();
        cpu.pc = ProgramCounter(CODE_VA);
        cpu.named.ttbr0 = SystemValue((1u64 << 48) | ROOT);
        cpu.el1.tcr = SystemValue(TCR_4K);
        cpu.el1.mair = SystemValue(0xff);
        cpu.el1.sctlr = Sctlr(1); // M=1
        cpu.write_operand(
            OperandRegister::Gpr(Gpr::new(1).unwrap()),
            RegisterValue(20),
        );
        cpu.write_operand(
            OperandRegister::Gpr(Gpr::new(10).unwrap()),
            RegisterValue((1u64 << 48) | (DATA_VA >> 12)),
        );
        cpu.write_operand(
            OperandRegister::Gpr(Gpr::new(11).unwrap()),
            RegisterValue(DATA_VA),
        );
        cpu.write_operand(
            OperandRegister::Gpr(Gpr::new(12).unwrap()),
            RegisterValue(KEEP_DATA_VA),
        );

        let mut monitor = ExclusiveMonitor::default();
        let mut exec = SlotChainExecutor::new();
        let mut cache = DispatchCache::new(CpuBudget::DEFAULT);
        let control = RunControl::default();
        let report = run(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            BlockLimits::default(),
            2000,
            &control,
            &mut cache,
        );
        assert!(
            matches!(
                report.stop,
                Stop::Event {
                    event: Event::ProviderExit(_),
                    ..
                }
            ),
            "unexpected stop={:?} pc={:#x}",
            report.stop,
            cpu.pc.0
        );
        assert_eq!(
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(2).unwrap()))
                .0,
            0x1111_2222
        );
        assert_eq!(
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(3).unwrap()))
                .0,
            0x5555_6666
        );
        assert_eq!(
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(4).unwrap()))
                .0,
            0x11
        );
        assert_eq!(
            report.work.chain.link_drops_for(LinkDropCause::Tlb),
            0,
            "#4036: data-page TLBI VAE1 must drop zero code chain links"
        );
        // Only cold walks (CODE_VA, TARGET_VA, KEEP_DATA_VA = 3) + 20 DATA_VA re-walks = 23.
        assert!(
            report.work.stage1_walks <= 26,
            "narrow data-page TLBI VAE1 must not flush untouched CODE/TARGET/KEEP_DATA from PhysicalTlb (got {} walks)",
            report.work.stage1_walks
        );

        // Remap DATA_VA -> DATA_PA_2 and run 1 iteration: must observe 0x3333_4444 with 0 link drops.
        mem.set_l3_leaf(ROOT, DATA_VA, leaf(DATA_PA_2));
        cpu.pc = ProgramCounter(CODE_VA);
        cpu.write_operand(OperandRegister::Gpr(Gpr::new(1).unwrap()), RegisterValue(1));
        let r2 = run(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            BlockLimits::default(),
            200,
            &control,
            &mut cache,
        );
        assert_eq!(
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(2).unwrap()))
                .0,
            0x3333_4444
        );
        assert_eq!(r2.work.chain.link_drops_for(LinkDropCause::Tlb), 0);

        // Negative: remap TARGET_VA -> TARGET_PA_2 and issue `tlbi vae1` on TARGET_VA.
        // Must invalidate links (`link_drops{tlb} >= 1`) and execute x4 = 0x22!
        mem.set_l3_leaf(ROOT, TARGET_VA, leaf(TARGET_PA_2));
        cpu.pc = ProgramCounter(CODE_VA);
        cpu.write_operand(OperandRegister::Gpr(Gpr::new(1).unwrap()), RegisterValue(1));
        cpu.write_operand(
            OperandRegister::Gpr(Gpr::new(10).unwrap()),
            RegisterValue((1u64 << 48) | (TARGET_VA >> 12)),
        );
        let r3 = run(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            BlockLimits::default(),
            200,
            &control,
            &mut cache,
        );
        assert_eq!(
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(4).unwrap()))
                .0,
            0x22,
            "code-page TLBI VAE1 must execute remapped code"
        );
        assert!(
            r3.work.chain.link_drops_for(LinkDropCause::Tlb) >= 1,
            "code-page TLBI VAE1 must drop chain links"
        );
    }

    /// #4038 (multi-regime ASID `PhysicalTlb` + `RegimeChainState` on AArch64):
    /// toggling `MSR TTBR0_EL1` between ASID 1 and ASID 2 must drop ZERO
    /// identity links (`link_drops{identity} == 0`) and keep both ASIDs warm in
    /// `PhysicalTlb` while strictly isolating same-VA translations across ASIDs.
    #[test]
    fn asid_ttbr0_switches_drop_zero_identity_links_and_isolate_same_va() {
        use crate::state::{RegisterValue, Sctlr, SystemValue};
        use crate::{Gpr, OperandRegister};
        const ROOT_A: u64 = 0x1_0000;
        const ROOT_B: u64 = 0x1_8000;
        const TRAMP_VA: u64 = 0x2_0000;
        const WORK_VA: u64 = 0x2_1000;
        const DATA_VA: u64 = 0x2_2000;
        const WORK_PA_B: u64 = 0x2_4000;
        const DATA_PA_B: u64 = 0x2_5000;
        const TCR_4K: u64 = 16 | (16 << 16) | (0b10 << 30) | (1 << 36);

        let global_leaf = |pa: u64| pa | (1 << 10) | (0b11 << 8) | 0b11; // nG=0
        let ng_leaf = |pa: u64| pa | (1 << 11) | (1 << 10) | (0b11 << 8) | 0b11; // nG=1

        let mut mem = Stage1PersistentMem::new();
        mem.install_l3_root(
            ROOT_A,
            &[
                (TRAMP_VA, global_leaf(TRAMP_VA)),
                (WORK_VA, ng_leaf(WORK_VA)),
                (DATA_VA, ng_leaf(DATA_VA)),
            ],
        );
        mem.install_l3_root(
            ROOT_B,
            &[
                (TRAMP_VA, global_leaf(TRAMP_VA)),
                (WORK_VA, ng_leaf(WORK_PA_B)),
                (DATA_VA, ng_leaf(DATA_PA_B)),
            ],
        );
        mem.write_u64(DATA_VA, 0xaaaa_0001);
        mem.write_u64(DATA_PA_B, 0xbbbb_0002);

        // TRAMP_VA:
        //   +0x00: msr ttbr0_el1, x10   (0xd518_200a) -> ASID 1
        //   +0x04: isb                  (0xd503_3fdf)
        //   +0x08: b WORK_VA            (offset +0xff8 -> imm26=0x3fe -> 0x1400_03fe)
        //   +0x0c: ldr x3, [x12]        (0xf940_0183) -> DATA_VA under ASID 1
        //   +0x10: msr ttbr0_el1, x11   (0xd518_200b) -> ASID 2
        //   +0x14: isb                  (0xd503_3fdf)
        //   +0x18: b WORK_VA            (offset +0xfe8 -> imm26=0x3fa -> 0x1400_03fa)
        //   +0x1c: ldr x5, [x12]        (0xf940_0185) -> DATA_VA under ASID 2
        //   +0x20: subs x1, x1, #1      (0xf100_0421)
        //   +0x24: b.ne TRAMP_VA        (offset -0x24 -> imm19=-9=0x7fff7 -> 0x54ff_fee1)
        //   +0x28: hvc #2               (0xd400_0042)
        mem.flat.code(
            TRAMP_VA,
            &[
                0xd518_200a,
                0xd503_3fdf,
                0x1400_03fe,
                0xf940_0183,
                0xd518_200b,
                0xd503_3fdf,
                0x1400_03fa,
                0xf940_0185,
                0xf100_0421,
                0x54ff_fee1,
                0xd400_0042,
            ],
        );
        // WORK_VA (ASID 1): movz x2, #0x101 (0xd280_2022); b TRAMP_VA+0x0c (off=-0xff8 -> imm26=-0x3fe -> 0x17ff_fc02)
        mem.flat.code(WORK_VA, &[0xd280_2022, 0x17ff_fc02]);
        // WORK_PA_B (ASID 2): movz x4, #0x202 (0xd280_4044); b TRAMP_VA+0x1c (off=-0xfe8 -> imm26=-0x3fa -> 0x17ff_fc06)
        mem.flat.code(WORK_PA_B, &[0xd280_4044, 0x17ff_fc06]);

        let mut cpu = el1();
        cpu.pc = ProgramCounter(TRAMP_VA);
        cpu.named.ttbr0 = SystemValue((1u64 << 48) | ROOT_A);
        cpu.el1.tcr = SystemValue(TCR_4K);
        cpu.el1.mair = SystemValue(0xff);
        cpu.el1.sctlr = Sctlr(1);
        cpu.write_operand(
            OperandRegister::Gpr(Gpr::new(1).unwrap()),
            RegisterValue(30),
        );
        cpu.write_operand(
            OperandRegister::Gpr(Gpr::new(10).unwrap()),
            RegisterValue((1u64 << 48) | ROOT_A),
        );
        cpu.write_operand(
            OperandRegister::Gpr(Gpr::new(11).unwrap()),
            RegisterValue((2u64 << 48) | ROOT_B),
        );
        cpu.write_operand(
            OperandRegister::Gpr(Gpr::new(12).unwrap()),
            RegisterValue(DATA_VA),
        );

        let mut monitor = ExclusiveMonitor::default();
        let mut exec = SlotChainExecutor::new();
        let mut cache = DispatchCache::new(CpuBudget::DEFAULT);
        let control = RunControl::default();
        let report = run(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            BlockLimits::default(),
            4000,
            &control,
            &mut cache,
        );
        assert!(
            matches!(
                report.stop,
                Stop::Event {
                    event: Event::ProviderExit(_),
                    ..
                }
            ),
            "unexpected stop={:?} pc={:#x}",
            report.stop,
            cpu.pc.0
        );
        assert_eq!(
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(2).unwrap()))
                .0,
            0x101
        );
        assert_eq!(
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(3).unwrap()))
                .0,
            0xaaaa_0001
        );
        assert_eq!(
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(4).unwrap()))
                .0,
            0x202
        );
        assert_eq!(
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(5).unwrap()))
                .0,
            0xbbbb_0002
        );
        assert_eq!(
            report.work.chain.link_drops_for(LinkDropCause::Identity),
            0,
            "#4038: pooled ASID 1 <-> ASID 2 TTBR0 switches must drop zero identity links"
        );
        assert!(
            report.work.stage1_walks <= 12,
            "#4038: pooled PhysicalTlb must walk only cold pages across 60 ASID switches (got {} walks)",
            report.work.stage1_walks
        );
        // Blocks begin at eight places of the first page, because each `MSR`, `ISB` and `B` ends one, and one in each work
        // page. Both spaces run the first of them, from the same frame.
        assert_eq!(
            report.work.emitted_blocks, 10,
            "it translated the same code twice"
        );
    }

    /// #4036 + #4038 comprehensive production-entry witness on AArch64 soft CPU:
    /// 1. Self-modifying code via aliased RW mapping (`ALIAS_RW_VA != WORK_VA`,
    ///    same physical frame) mapped RX in BOTH ASID 1 and ASID 2 invalidates
    ///    and executes patched code in BOTH ASIDs with no `TLBI`.
    /// 2. Narrow `TLBI VAE1` issued for ASID 1 ONLY on a global (`nG=0`) shared
    ///    code page invalidates BOTH ASID 1 and ASID 2.
    /// 3. TTBR1 high-VA (`0xffff_0000_0002_1000`, bit 55 set) narrow `TLBI VAE1`
    ///    sign-extension invalidates TTBR1 code cleanly.
    /// 4. 2 MiB (L2 block) executable leaf remapped + narrow `TLBI VAE1` on a
    ///    sibling 4 KiB subpage (`+0x5000`) invalidates and executes new code.
    /// 5. `TLBI ASIDE1` invalidates only the target ASID while keeping other
    ///    ASIDs warm, `TLBI VMALLE1` clears all pooled slots, and 5-ASID LRU
    ///    rotation across 4 pooled slots evicts cleanly with `LinkDropCause::Identity`.
    #[test]
    fn smc_aliased_mapping_shared_code_tlbi_ttbr1_sign_ext_and_2mib_leaf() {
        use crate::state::{RegisterValue, Sctlr, SystemValue};
        use crate::{Gpr, OperandRegister};

        const ROOT_A: u64 = 0x1_0000;
        const ROOT_B: u64 = 0x1_8000;
        const ROOT_TTBR1: u64 = 0x3_0000;
        const TRAMP_VA: u64 = 0x2_0000;
        const WORK_VA: u64 = 0x2_1000;
        const ALIAS_RW_VA: u64 = 0x2_2000;
        const WORK_PA_SHARED: u64 = 0x2_1000;
        const WORK_PA_REMAPPED: u64 = 0x2_5000;
        const TTBR1_CODE_VA: u64 = 0xffff_0000_0002_0000;
        const TTBR1_TARGET_VA: u64 = 0xffff_0000_0002_1000;
        const TTBR1_CODE_PA: u64 = 0x3_4000;
        const TTBR1_TARGET_OLD_PA: u64 = 0x3_5000;
        const TTBR1_TARGET_NEW_PA: u64 = 0x3_6000;
        const L2_VA: u64 = 0x20_0000;
        const L2_CODE_VA: u64 = L2_VA + 0x1000;
        const L2_SUBPAGE_VA: u64 = L2_VA + 0x5000;
        const L2_OLD_PA: u64 = 0x20_0000;
        const L2_NEW_PA: u64 = 0x40_0000;
        const WORK_NG_A1: u64 = 0x5_0000;
        const WORK_NG_A2: u64 = 0x5_1000;
        const WORK_NG_B1: u64 = 0x5_2000;
        const WORK_NG_B2: u64 = 0x5_3000;
        const TCR_4K: u64 = 16 | (16 << 16) | (0b10 << 30) | (1 << 36);

        let global_leaf = |pa: u64| pa | (1 << 10) | (0b11 << 8) | 0b11; // nG=0
        let ng_leaf = |pa: u64| pa | (1 << 11) | (1 << 10) | (0b11 << 8) | 0b11; // nG=1
        let l2_block = |pa: u64| pa | (1 << 11) | (1 << 10) | (0b11 << 8) | 0b01; // L2 2 MiB block

        let b_rel = |from: u64, to: u64| -> u32 {
            let words = ((to.wrapping_sub(from) as i64) >> 2) as i32;
            0x1400_0000 | ((words as u32) & 0x03ff_ffff)
        };
        let b_ne_rel = |from: u64, to: u64| -> u32 {
            let words = ((to.wrapping_sub(from) as i64) >> 2) as i32;
            0x5400_0001 | (((words as u32) & 0x7_ffff) << 5)
        };
        let movz_x2 = |imm16: u16| -> u32 { 0xd280_0000 | (u32::from(imm16) << 5) | 2 };

        let mut mem = Stage1PersistentMem::new();
        mem.install_l3_root(
            ROOT_A,
            &[
                (TRAMP_VA, global_leaf(TRAMP_VA)),
                (WORK_VA, global_leaf(WORK_PA_SHARED)),
                (ALIAS_RW_VA, ng_leaf(WORK_PA_SHARED)),
            ],
        );
        mem.install_l3_root(
            ROOT_B,
            &[
                (TRAMP_VA, global_leaf(TRAMP_VA)),
                (WORK_VA, global_leaf(WORK_PA_SHARED)),
            ],
        );
        // L2 entry 1 (`0x20_0000..0x40_0000`) -> 2 MiB block leaf in ROOT_A.
        mem.write_u64(ROOT_A + 0x2000 + 8, l2_block(L2_OLD_PA));
        // TTBR1 root mapping TTBR1_CODE_VA and TTBR1_TARGET_VA.
        mem.install_l3_root(
            ROOT_TTBR1,
            &[
                (TTBR1_CODE_VA, global_leaf(TTBR1_CODE_PA)),
                (TTBR1_TARGET_VA, ng_leaf(TTBR1_TARGET_OLD_PA)),
            ],
        );

        // TRAMP_VA routines:
        // +0x00: msr ttbr0_el1, x10; isb; b WORK_VA; subs x1, x1, #1; b.ne +0x08; hvc #2
        mem.flat.code(
            TRAMP_VA,
            &[
                0xd518_200a,
                0xd503_3fdf,
                b_rel(TRAMP_VA + 0x08, WORK_VA),
                0xf100_0421,
                b_ne_rel(TRAMP_VA + 0x10, TRAMP_VA + 0x08),
                0xd400_0042,
            ],
        );
        // +0x40 (SMC via ALIAS_RW_VA in ASID 1): msr ttbr0_el1, x10; isb; str w14, [x13]; b WORK_VA
        mem.flat.code(
            TRAMP_VA + 0x40,
            &[
                0xd518_200a,
                0xd503_3fdf,
                0xb900_01ae, // str w14, [x13]
                b_rel(TRAMP_VA + 0x4c, WORK_VA),
            ],
        );
        // +0x80 (TLBI VAE1): msr ttbr0_el1, x10; isb; tlbi vae1, x15; b WORK_VA
        mem.flat.code(
            TRAMP_VA + 0x80,
            &[
                0xd518_200a,
                0xd503_3fdf,
                0xd508_872f, // tlbi vae1, x15
                b_rel(TRAMP_VA + 0x8c, WORK_VA),
            ],
        );
        // +0xa0 (2 MiB subpage TLBI VAE1): tlbi vae1, x15; b L2_CODE_VA
        mem.flat.code(
            TRAMP_VA + 0xa0,
            &[0xd508_872f, b_rel(TRAMP_VA + 0xa4, L2_CODE_VA)],
        );
        // +0xc0 (TLBI ASIDE1): tlbi aside1, x15; hvc #2
        mem.flat.code(TRAMP_VA + 0xc0, &[0xd508_874f, 0xd400_0042]);
        // +0xd0 (TLBI VMALLE1): tlbi vmalle1; hvc #2
        mem.flat.code(TRAMP_VA + 0xd0, &[0xd508_871f, 0xd400_0042]);

        // WORK_PA_SHARED (old: 0x111) and WORK_PA_REMAPPED (0x333)
        mem.flat.code(
            WORK_PA_SHARED,
            &[movz_x2(0x111), b_rel(WORK_VA + 4, TRAMP_VA + 0x0c)],
        );
        mem.flat.code(
            WORK_PA_REMAPPED,
            &[movz_x2(0x333), b_rel(WORK_VA + 4, TRAMP_VA + 0x0c)],
        );

        // TTBR1 routines:
        mem.flat.code(
            TTBR1_CODE_PA,
            &[
                b_rel(TTBR1_CODE_VA, TTBR1_TARGET_VA),
                0xf100_0421,
                b_ne_rel(TTBR1_CODE_VA + 8, TTBR1_CODE_VA),
                0xd400_0042,
                0xd508_872f, // +0x10: tlbi vae1, x15
                b_rel(TTBR1_CODE_VA + 0x14, TTBR1_TARGET_VA),
            ],
        );
        mem.flat.code(
            TTBR1_TARGET_OLD_PA,
            &[
                movz_x2(0x444),
                b_rel(TTBR1_TARGET_VA + 4, TTBR1_CODE_VA + 4),
            ],
        );
        mem.flat.code(
            TTBR1_TARGET_NEW_PA,
            &[
                movz_x2(0x555),
                b_rel(TTBR1_TARGET_VA + 4, TTBR1_CODE_VA + 4),
            ],
        );

        // 2 MiB L2 block code routines:
        mem.flat.code(
            L2_OLD_PA + 0x1000,
            &[
                movz_x2(0x666),
                0xf100_0421,
                b_ne_rel(L2_CODE_VA + 8, L2_CODE_VA),
                0xd400_0042,
            ],
        );
        mem.flat.code(
            L2_NEW_PA + 0x1000,
            &[
                movz_x2(0x777),
                0xf100_0421,
                b_ne_rel(L2_CODE_VA + 8, L2_CODE_VA),
                0xd400_0042,
            ],
        );

        // Non-global ASID 1 & ASID 2 code routines for TLBI ASIDE1 / VMALLE1:
        for &(pa, imm) in &[
            (WORK_NG_A1, 0x811u16),
            (WORK_NG_A2, 0x812),
            (WORK_NG_B1, 0x821),
            (WORK_NG_B2, 0x822),
        ] {
            mem.flat
                .code(pa, &[movz_x2(imm), b_rel(WORK_VA + 4, TRAMP_VA + 0x0c)]);
        }

        // 5 distinct ASID roots (ASIDs 11..=15) for LRU eviction test:
        let mut lru_roots = Vec::new();
        for i in 0u64..5 {
            let root = 0x6_0000 + i * 0x8000;
            let work_pa = 0x6_4000 + i * 0x8000;
            let asid = 11 + i;
            let tag = 0x900u16 + i as u16;
            mem.install_l3_root(
                root,
                &[
                    (TRAMP_VA, global_leaf(TRAMP_VA)),
                    (WORK_VA, ng_leaf(work_pa)),
                ],
            );
            mem.flat.code(
                work_pa,
                &[movz_x2(tag), b_rel(WORK_VA + 4, TRAMP_VA + 0x0c)],
            );
            lru_roots.push((asid, root, u64::from(tag)));
        }

        let mut cpu = el1();
        cpu.named.ttbr0 = SystemValue((1u64 << 48) | ROOT_A);
        cpu.named.ttbr1 = SystemValue(ROOT_TTBR1);
        cpu.el1.tcr = SystemValue(TCR_4K);
        cpu.el1.mair = SystemValue(0xff);
        cpu.el1.sctlr = Sctlr(1);
        let mut monitor = ExclusiveMonitor::default();
        let mut exec = SlotChainExecutor::new();
        let mut cache = DispatchCache::new(CpuBudget::DEFAULT);
        let control = RunControl::default();

        let set_x = |cpu: &mut CpuState, reg: u8, val: u64| {
            cpu.write_operand(
                OperandRegister::Gpr(Gpr::new(reg).unwrap()),
                RegisterValue(val),
            );
        };
        let get_x = |cpu: &CpuState, reg: u8| -> u64 {
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(reg).unwrap()))
                .0
        };
        let run_step = |cpu: &mut CpuState,
                        monitor: &mut ExclusiveMonitor,
                        mem: &mut Stage1PersistentMem,
                        exec: &mut SlotChainExecutor,
                        cache: &mut DispatchCache<TranslatedBlock>| {
            let r = run(
                cpu,
                monitor,
                mem,
                exec,
                BlockLimits::default(),
                2000,
                &control,
                cache,
            );
            assert!(
                matches!(
                    r.stop,
                    Stop::Event {
                        event: Event::ProviderExit(_),
                        ..
                    }
                ),
                "unexpected stop={:?} pc={:#x}",
                r.stop,
                cpu.pc.0
            );
            r
        };

        // 1. Warm shared WORK_VA in BOTH ASID 1 and ASID 2, then SMC via ALIAS_RW_VA in ASID 1.
        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (1u64 << 48) | ROOT_A);
        set_x(&mut cpu, 1, 4);
        let r = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(get_x(&cpu, 2), 0x111);
        assert_eq!(r.work.chain.link_drops(), 0);

        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (2u64 << 48) | ROOT_B);
        set_x(&mut cpu, 1, 4);
        let r = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(get_x(&cpu, 2), 0x111);
        assert_eq!(r.work.chain.link_drops(), 0);

        // Patch WORK_PA_SHARED via ALIAS_RW_VA in ASID 1 (NO TLBI, NO IC!).
        cpu.pc = ProgramCounter(TRAMP_VA + 0x40);
        set_x(&mut cpu, 10, (1u64 << 48) | ROOT_A);
        set_x(&mut cpu, 13, ALIAS_RW_VA);
        set_x(&mut cpu, 14, u64::from(movz_x2(0x222)));
        set_x(&mut cpu, 1, 1);
        let r_smc1 = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(
            get_x(&cpu, 2),
            0x222,
            "ASID 1 must execute SMC patched through ALIAS_RW_VA"
        );
        assert!(
            r_smc1.work.chain.link_drops_for(LinkDropCause::Code) >= 1,
            "aliased SMC write must drop chain links with LinkDropCause::Code"
        );

        // Immediately switch to ASID 2 with NO TLBI: ASID 2 MUST also execute 0x222!
        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (2u64 << 48) | ROOT_B);
        set_x(&mut cpu, 1, 3);
        let _ = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(
            get_x(&cpu, 2),
            0x222,
            "ASID 2 must ALSO execute SMC patched via ALIAS_RW_VA in ASID 1"
        );

        // Re-warm ASID 1 at 0x222 so both ASID 1 and ASID 2 hold live links to global WORK_VA.
        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (1u64 << 48) | ROOT_A);
        set_x(&mut cpu, 1, 3);
        let _ = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(get_x(&cpu, 2), 0x222);

        // 2. Shared global (`nG=0`) code page narrow `TLBI VAE1` in ASID 1 ONLY:
        //    must invalidate BOTH ASID 1 and ASID 2!
        let code_epoch_before = mem.code_epoch;
        mem.set_l3_leaf(ROOT_A, WORK_VA, global_leaf(WORK_PA_REMAPPED));
        mem.set_l3_leaf(ROOT_B, WORK_VA, global_leaf(WORK_PA_REMAPPED));
        assert_eq!(mem.code_epoch, code_epoch_before);

        cpu.pc = ProgramCounter(TRAMP_VA + 0x80);
        set_x(&mut cpu, 10, (1u64 << 48) | ROOT_A);
        set_x(&mut cpu, 15, (1u64 << 48) | (WORK_VA >> 12));
        set_x(&mut cpu, 1, 1);
        let r_g1 = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(
            get_x(&cpu, 2),
            0x333,
            "ASID 1 must run remapped global WORK_VA after narrow TLBI VAE1"
        );
        assert!(
            r_g1.work.chain.link_drops_for(LinkDropCause::Tlb) >= 1,
            "narrow TLBI VAE1 on global code page must drop links with LinkDropCause::Tlb"
        );

        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (2u64 << 48) | ROOT_B);
        set_x(&mut cpu, 1, 1);
        let _ = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(
            get_x(&cpu, 2),
            0x333,
            "ASID 2 must ALSO invalidate global (nG=0) WORK_VA after ASID 1 narrow TLBI VAE1"
        );

        // 3. TTBR1 high-VA narrow `TLBI VAE1` with bit 55 sign-extension:
        let ttbr1_operand = (1u64 << 48) | ((TTBR1_TARGET_VA >> 12) & ((1u64 << 44) - 1));
        assert_eq!(
            mmu::decode_tlbi_va(ttbr1_operand),
            GuestVa::new(TTBR1_TARGET_VA),
            "decode_tlbi_va must sign-extend bit 55 into bits [63:56] for TTBR1"
        );
        cpu.named.ttbr0 = SystemValue((1u64 << 48) | ROOT_A);
        cpu.pc = ProgramCounter(TTBR1_CODE_VA);
        set_x(&mut cpu, 1, 4);
        let _ = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(get_x(&cpu, 2), 0x444);

        mem.set_l3_leaf(ROOT_TTBR1, TTBR1_TARGET_VA, ng_leaf(TTBR1_TARGET_NEW_PA));
        cpu.pc = ProgramCounter(TTBR1_CODE_VA + 0x10);
        set_x(&mut cpu, 15, ttbr1_operand);
        set_x(&mut cpu, 1, 1);
        let r_ttbr1 = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(
            get_x(&cpu, 2),
            0x555,
            "TTBR1 narrow TLBI VAE1 must invalidate and execute remapped high-VA code"
        );
        assert!(
            r_ttbr1.work.chain.link_drops_for(LinkDropCause::Tlb) >= 1,
            "TTBR1 code-page TLBI VAE1 must drop links with LinkDropCause::Tlb"
        );

        // 4. 2 MiB L2 block executable leaf remapped + narrow `TLBI VAE1` on sibling subpage +0x5000:
        cpu.pc = ProgramCounter(L2_CODE_VA);
        set_x(&mut cpu, 1, 4);
        let _ = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(get_x(&cpu, 2), 0x666);

        mem.write_u64(ROOT_A + 0x2000 + 8, l2_block(L2_NEW_PA));
        cpu.pc = ProgramCounter(TRAMP_VA + 0xa0);
        set_x(&mut cpu, 15, (1u64 << 48) | (L2_SUBPAGE_VA >> 12));
        set_x(&mut cpu, 1, 1);
        let r_2m = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(
            get_x(&cpu, 2),
            0x777,
            "narrow TLBI VAE1 on sibling 4 KiB subpage of 2 MiB L2 block must invalidate code"
        );
        assert!(
            r_2m.work.chain.link_drops_for(LinkDropCause::Tlb) >= 1,
            "2 MiB code-leaf subpage TLBI VAE1 must drop links with LinkDropCause::Tlb"
        );

        // 5. `TLBI ASIDE1` isolates ASID 1 from ASID 2, `TLBI VMALLE1` clears all,
        //    and 5-ASID LRU rotation across 4 pooled slots evicts cleanly.
        mem.set_l3_leaf(ROOT_A, WORK_VA, ng_leaf(WORK_NG_A1));
        mem.set_l3_leaf(ROOT_B, WORK_VA, ng_leaf(WORK_NG_B1));
        cpu.pc = ProgramCounter(TRAMP_VA + 0xd0); // TLBI VMALLE1
        let _ = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);

        // Warm ASID 1 (0x811) and ASID 2 (0x821).
        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (1u64 << 48) | ROOT_A);
        set_x(&mut cpu, 1, 3);
        let _ = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(get_x(&cpu, 2), 0x811);

        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (2u64 << 48) | ROOT_B);
        set_x(&mut cpu, 1, 3);
        let _ = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(get_x(&cpu, 2), 0x821);

        // Remap BOTH roots without bumping code_epoch, then issue `TLBI ASIDE1` for ASID 1 ONLY.
        mem.set_l3_leaf(ROOT_A, WORK_VA, ng_leaf(WORK_NG_A2));
        mem.set_l3_leaf(ROOT_B, WORK_VA, ng_leaf(WORK_NG_B2));
        cpu.pc = ProgramCounter(TRAMP_VA + 0xc0);
        set_x(&mut cpu, 15, 1u64 << 48); // ASID 1 only
        let r_aside = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert!(
            r_aside.work.chain.link_drops_for(LinkDropCause::Tlb) >= 1,
            "TLBI ASIDE1 on ASID 1 must drop ASID 1 links"
        );

        // ASID 1 sees remapped 0x812; ASID 2 STILL runs warm cached 0x821 with 0 walks!
        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (1u64 << 48) | ROOT_A);
        set_x(&mut cpu, 1, 1);
        let _ = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(get_x(&cpu, 2), 0x812, "TLBI ASIDE1 must invalidate ASID 1");

        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (2u64 << 48) | ROOT_B);
        set_x(&mut cpu, 1, 1);
        let r_asid2_warm = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(
            get_x(&cpu, 2),
            0x821,
            "TLBI ASIDE1 for ASID 1 must leave ASID 2 warm and untouched"
        );
        assert_eq!(
            r_asid2_warm.work.stage1_walks, 0,
            "ASID 2 must suffer zero stage-1 walks after ASID 1 TLBI ASIDE1"
        );

        // Global TLBI VMALLE1 clears ALL pooled slots, so ASID 2 now observes 0x822!
        cpu.pc = ProgramCounter(TRAMP_VA + 0xd0);
        let r_vmall = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert!(
            r_vmall.work.chain.link_drops_for(LinkDropCause::Tlb) >= 1,
            "TLBI VMALLE1 must drop remaining warm slots"
        );
        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (2u64 << 48) | ROOT_B);
        set_x(&mut cpu, 1, 1);
        let _ = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(
            get_x(&cpu, 2),
            0x822,
            "TLBI VMALLE1 must clear ASID 2 so remapped 0x822 executes"
        );

        // 5-ASID LRU rotation across 4 pooled slots:
        cpu.pc = ProgramCounter(TRAMP_VA + 0xd0); // start from clean pool
        let _ = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        let mut lru_id_drops = 0u64;
        for (idx, &(asid, root, expected_tag)) in lru_roots.iter().enumerate() {
            cpu.pc = ProgramCounter(TRAMP_VA);
            set_x(&mut cpu, 10, (asid << 48) | root);
            set_x(&mut cpu, 1, 3);
            let r_lru = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
            assert_eq!(get_x(&cpu, 2), expected_tag, "ASID {asid} tag mismatch");
            if idx < 3 {
                assert_eq!(
                    r_lru.work.chain.link_drops_for(LinkDropCause::Identity),
                    0,
                    "first 3 new ASIDs (alongside initial ASID 2) must fit without LRU eviction"
                );
            }
            lru_id_drops += r_lru.work.chain.link_drops_for(LinkDropCause::Identity);
        }
        assert!(
            lru_id_drops >= 1,
            "5th distinct ASID over 4 pooled slots must LRU-evict with LinkDropCause::Identity"
        );
        // Returning to LRU-evicted ASID 11 must still execute ASID 11's exact code (zero aliasing).
        let (asid11, root11, tag11) = lru_roots[0];
        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (asid11 << 48) | root11);
        set_x(&mut cpu, 1, 2);
        let _ = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(get_x(&cpu, 2), tag11);
    }

    /// Production-entry AArch64 witness covering every non-`VAE1`/`ASIDE1` arm
    /// of `classify_tlbi` (`VALE1`, `VAAE1`, `VAALE1`, and all 10 `*IS`/`*OS`
    /// broadcast variants) plus the broadcast `record_broadcast_tlbi` shootdown
    /// path against a sibling vCPU sharing one `Stage1PersistentMem`:
    ///
    /// - Local `VALE1` invalidates only the targeted `(VA, ASID)` without
    ///   touching other VAs, other ASIDs, or `tlb_generation`.
    /// - Local `VAAE1` and `VAALE1` (with operand ASID=0) invalidate `VA`
    ///   across BOTH ASID 1 and ASID 2 while keeping `KEEP_VA` warm (0 walks)
    ///   and leaving `tlb_generation` unchanged.
    /// - Every broadcast arm (`VAE1IS/OS`, `VALE1IS/OS`, `VAAE1IS/OS`,
    ///   `VAALE1IS/OS`, `ASIDE1IS/OS`) bumps `tlb_generation` by +1, preserves
    ///   unaffected warm pages on the issuing vCPU (proving neither fallback to
    ///   `Global` nor self-flush), and forces sibling vCPU #2 (which issued no
    ///   local `TLBI`) to drop stale caches/links and execute remapped code.
    /// - A concurrent sibling `TLBI` (`tlbi_step == 2`, `sole_bump == false`)
    ///   fails closed and flushes local vCPU #1.
    #[test]
    fn tlbi_last_level_all_asid_and_broadcast_variants_invalidate_and_bump_sibling_generation() {
        use crate::state::{RegisterValue, Sctlr, SystemValue};
        use crate::{Gpr, OperandRegister};

        const ROOT_A: u64 = 0x1_0000;
        const ROOT_B: u64 = 0x1_8000;
        const TRAMP_VA: u64 = 0x2_0000;
        const WORK_VA: u64 = 0x2_1000;
        const KEEP_VA: u64 = 0x2_2000;
        const DATA_VA: u64 = 0x2_3000;
        const WORK_A_OLD: u64 = 0x3_0000;
        const WORK_A_NEW: u64 = 0x3_1000;
        const WORK_B_OLD: u64 = 0x3_2000;
        const WORK_B_NEW: u64 = 0x3_3000;
        const KEEP_A_OLD: u64 = 0x3_4000;
        const KEEP_A_NEW: u64 = 0x3_5000;
        const KEEP_B_OLD: u64 = 0x3_6000;
        const DATA_PA: u64 = 0x3_7000;
        const TCR_4K: u64 = 16 | (16 << 16) | (0b10 << 30) | (1 << 36);

        let global_leaf = |pa: u64| pa | (1 << 10) | (0b11 << 8) | 0b11; // nG=0
        let ng_leaf = |pa: u64| pa | (1 << 11) | (1 << 10) | (0b11 << 8) | 0b11; // nG=1
        let b_rel = |from: u64, to: u64| -> u32 {
            let words = ((to.wrapping_sub(from) as i64) >> 2) as i32;
            0x1400_0000 | ((words as u32) & 0x03ff_ffff)
        };
        let b_ne_rel = |from: u64, to: u64| -> u32 {
            let words = ((to.wrapping_sub(from) as i64) >> 2) as i32;
            0x5400_0001 | (((words as u32) & 0x7_ffff) << 5)
        };
        let movz_x2 = |imm16: u16| -> u32 { 0xd280_0000 | (u32::from(imm16) << 5) | 2 };
        let tlbi_sys_x15 =
            |crm: u32, op2: u32| -> u32 { 0xd508_800f | ((crm & 0xf) << 8) | ((op2 & 0x7) << 5) };

        let mut mem = Stage1PersistentMem::new();
        mem.install_l3_root(
            ROOT_A,
            &[
                (TRAMP_VA, global_leaf(TRAMP_VA)),
                (WORK_VA, ng_leaf(WORK_A_OLD)),
                (KEEP_VA, ng_leaf(KEEP_A_OLD)),
                (DATA_VA, ng_leaf(DATA_PA)),
            ],
        );
        mem.install_l3_root(
            ROOT_B,
            &[
                (TRAMP_VA, global_leaf(TRAMP_VA)),
                (WORK_VA, ng_leaf(WORK_B_OLD)),
                (KEEP_VA, ng_leaf(KEEP_B_OLD)),
                (DATA_VA, ng_leaf(DATA_PA)),
            ],
        );

        // TRAMP_VA + 0x00: switch TTBR0=x10; isb; b WORK_VA; subs x1, x1, #1; b.ne +0x08; hvc #2
        mem.flat.code(
            TRAMP_VA,
            &[
                0xd518_200a,
                0xd503_3fdf,
                b_rel(TRAMP_VA + 0x08, WORK_VA),
                0xf100_0421,
                b_ne_rel(TRAMP_VA + 0x10, TRAMP_VA + 0x08),
                0xd400_0042,
            ],
        );
        // TRAMP_VA + 0x20: switch TTBR0=x10; isb; b KEEP_VA; subs x1, x1, #1; b.ne +0x28; hvc #2
        mem.flat.code(
            TRAMP_VA + 0x20,
            &[
                0xd518_200a,
                0xd503_3fdf,
                b_rel(TRAMP_VA + 0x28, KEEP_VA),
                0xf100_0421,
                b_ne_rel(TRAMP_VA + 0x30, TRAMP_VA + 0x28),
                0xd400_0042,
            ],
        );
        // Install one 8-byte stub (`tlbi <op>, x15; hvc #2`) for every TLBI variant.
        let stub_slot = |idx: u64| TRAMP_VA + 0x100 + idx * 8;
        let ops: [(&str, u32, u32, bool, bool, bool); 13] = [
            // (name, crm, op2, all_asid, asid_wide, broadcast)
            ("vale1", 7, 5, false, false, false),
            ("vaae1", 7, 3, true, false, false),
            ("vaale1", 7, 7, true, false, false),
            ("vae1is", 3, 1, false, false, true),
            ("vae1os", 1, 1, false, false, true),
            ("vale1is", 3, 5, false, false, true),
            ("vale1os", 1, 5, false, false, true),
            ("vaae1is", 3, 3, true, false, true),
            ("vaae1os", 1, 3, true, false, true),
            ("vaale1is", 3, 7, true, false, true),
            ("vaale1os", 1, 7, true, false, true),
            ("aside1is", 3, 2, false, true, true),
            ("aside1os", 1, 2, false, true, true),
        ];
        for (idx, &(_, crm, op2, _, _, _)) in ops.iter().enumerate() {
            mem.flat.code(
                stub_slot(idx as u64),
                &[tlbi_sys_x15(crm, op2), 0xd400_0042],
            );
        }
        // Global VMALLE1 reset helper at TRAMP_VA + 0x80.
        mem.flat.code(TRAMP_VA + 0x80, &[0xd508_871f, 0xd400_0042]);

        for &(pa, imm, ret_off) in &[
            (WORK_A_OLD, 0x111u16, 0x0cu64),
            (WORK_A_NEW, 0x112, 0x0c),
            (WORK_B_OLD, 0x221, 0x0c),
            (WORK_B_NEW, 0x222, 0x0c),
            (KEEP_A_OLD, 0x331, 0x2c),
            (KEEP_A_NEW, 0x332, 0x2c),
            (KEEP_B_OLD, 0x441, 0x2c),
        ] {
            let va = if ret_off == 0x0c { WORK_VA } else { KEEP_VA };
            mem.flat
                .code(pa, &[movz_x2(imm), b_rel(va + 4, TRAMP_VA + ret_off)]);
        }

        let make_cpu = || {
            let mut c = el1();
            c.named.ttbr0 = SystemValue((1u64 << 48) | ROOT_A);
            c.el1.tcr = SystemValue(TCR_4K);
            c.el1.mair = SystemValue(0xff);
            c.el1.sctlr = Sctlr(1);
            c
        };
        let set_x = |cpu: &mut CpuState, reg: u8, val: u64| {
            cpu.write_operand(
                OperandRegister::Gpr(Gpr::new(reg).unwrap()),
                RegisterValue(val),
            );
        };
        let get_x = |cpu: &CpuState, reg: u8| -> u64 {
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(reg).unwrap()))
                .0
        };
        let control = RunControl::default();
        let run_vcpu = |cpu: &mut CpuState,
                        monitor: &mut ExclusiveMonitor,
                        mem: &mut Stage1PersistentMem,
                        exec: &mut SlotChainExecutor,
                        cache: &mut DispatchCache<TranslatedBlock>| {
            let r = run(
                cpu,
                monitor,
                mem,
                exec,
                BlockLimits::default(),
                2000,
                &control,
                cache,
            );
            assert!(
                matches!(
                    r.stop,
                    Stop::Event {
                        event: Event::ProviderExit(_),
                        ..
                    }
                ),
                "unexpected stop={:?} pc={:#x}",
                r.stop,
                cpu.pc.0
            );
            r
        };

        let mut cpu1 = make_cpu();
        let mut mon1 = ExclusiveMonitor::default();
        let mut exec1 = SlotChainExecutor::new();
        let mut cache1 = DispatchCache::new(CpuBudget::DEFAULT);

        let mut cpu2 = make_cpu();
        let mut mon2 = ExclusiveMonitor::default();
        let mut exec2 = SlotChainExecutor::new();
        let mut cache2 = DispatchCache::new(CpuBudget::DEFAULT);

        for (idx, &(name, _, _, all_asid, asid_wide, broadcast)) in ops.iter().enumerate() {
            // Reset roots to OLD and clear both vCPUs cleanly before each variant.
            mem.set_l3_leaf(ROOT_A, WORK_VA, ng_leaf(WORK_A_OLD));
            mem.set_l3_leaf(ROOT_B, WORK_VA, ng_leaf(WORK_B_OLD));
            mem.set_l3_leaf(ROOT_A, KEEP_VA, ng_leaf(KEEP_A_OLD));
            mem.set_l3_leaf(ROOT_B, KEEP_VA, ng_leaf(KEEP_B_OLD));
            cpu1.pc = ProgramCounter(TRAMP_VA + 0x80);
            let _ = run_vcpu(&mut cpu1, &mut mon1, &mut mem, &mut exec1, &mut cache1);
            cpu2.pc = ProgramCounter(TRAMP_VA + 0x80);
            let _ = run_vcpu(&mut cpu2, &mut mon2, &mut mem, &mut exec2, &mut cache2);

            // Warm vCPU #1 on ASID 1 (WORK_VA + KEEP_VA) and ASID 2 (WORK_VA + KEEP_VA),
            // and warm sibling vCPU #2 on ASID 1 WORK_VA.
            for (pc, ttbr0, want) in [
                (TRAMP_VA, (1u64 << 48) | ROOT_A, 0x111u64),
                (TRAMP_VA + 0x20, (1u64 << 48) | ROOT_A, 0x331),
                (TRAMP_VA, (2u64 << 48) | ROOT_B, 0x221),
                (TRAMP_VA + 0x20, (2u64 << 48) | ROOT_B, 0x441),
            ] {
                cpu1.pc = ProgramCounter(pc);
                set_x(&mut cpu1, 10, ttbr0);
                set_x(&mut cpu1, 1, 3);
                let _ = run_vcpu(&mut cpu1, &mut mon1, &mut mem, &mut exec1, &mut cache1);
                assert_eq!(get_x(&cpu1, 2), want, "{name}: warm vcpu1 failed");
            }
            cpu2.pc = ProgramCounter(TRAMP_VA);
            set_x(&mut cpu2, 10, (1u64 << 48) | ROOT_A);
            set_x(&mut cpu2, 1, 3);
            let _ = run_vcpu(&mut cpu2, &mut mon2, &mut mem, &mut exec2, &mut cache2);
            assert_eq!(get_x(&cpu2, 2), 0x111, "{name}: warm sibling vcpu2 failed");

            // For VA-narrow ops, first prove targeting DATA_VA drops ZERO links on vCPU #1.
            if !asid_wide {
                let gen_before_data = mem.tlb_generation;
                cpu1.pc = ProgramCounter(stub_slot(idx as u64));
                let data_op = if all_asid {
                    DATA_VA >> 12
                } else {
                    (1u64 << 48) | (DATA_VA >> 12)
                };
                set_x(&mut cpu1, 15, data_op);
                let r_data = run_vcpu(&mut cpu1, &mut mon1, &mut mem, &mut exec1, &mut cache1);
                assert_eq!(
                    r_data.work.chain.link_drops(),
                    0,
                    "{name}: data-page TLBI must drop 0 chain links"
                );
                let expected_gen = gen_before_data + u64::from(broadcast);
                assert_eq!(
                    mem.tlb_generation, expected_gen,
                    "{name}: data-page TLBI tlb_generation delta mismatch"
                );
                // Re-warm sibling vCPU #2 if broadcast bumped generation during the data-page probe.
                if broadcast {
                    cpu2.pc = ProgramCounter(TRAMP_VA);
                    set_x(&mut cpu2, 10, (1u64 << 48) | ROOT_A);
                    set_x(&mut cpu2, 1, 3);
                    let _ = run_vcpu(&mut cpu2, &mut mon2, &mut mem, &mut exec2, &mut cache2);
                    assert_eq!(get_x(&cpu2, 2), 0x111);
                }
            }

            // Remap WORK_VA in BOTH ASID 1 and ASID 2 (without bumping code_epoch).
            let code_epoch_before = mem.code_epoch;
            mem.set_l3_leaf(ROOT_A, WORK_VA, ng_leaf(WORK_A_NEW));
            mem.set_l3_leaf(ROOT_B, WORK_VA, ng_leaf(WORK_B_NEW));
            assert_eq!(mem.code_epoch, code_epoch_before);

            // Execute the TLBI variant on vCPU #1 ONLY.
            let gen_before = mem.tlb_generation;
            cpu1.pc = ProgramCounter(stub_slot(idx as u64));
            let operand = if asid_wide {
                1u64 << 48 // ASID 1 only
            } else if all_asid {
                WORK_VA >> 12 // ASID field intentionally 0; must still hit ASID 1 & ASID 2!
            } else {
                (1u64 << 48) | (WORK_VA >> 12) // ASID 1 + WORK_VA
            };
            set_x(&mut cpu1, 15, operand);
            let r_tlbi = run_vcpu(&mut cpu1, &mut mon1, &mut mem, &mut exec1, &mut cache1);
            assert!(
                r_tlbi.work.chain.link_drops_for(LinkDropCause::Tlb) >= 1,
                "{name}: code-target TLBI must drop links with LinkDropCause::Tlb"
            );
            assert_eq!(
                mem.tlb_generation,
                gen_before + u64::from(broadcast),
                "{name}: broadcast={broadcast} tlb_generation delta mismatch"
            );

            // 1. vCPU #1 ASID 1 WORK_VA must execute remapped 0x112.
            cpu1.pc = ProgramCounter(TRAMP_VA);
            set_x(&mut cpu1, 10, (1u64 << 48) | ROOT_A);
            set_x(&mut cpu1, 1, 1);
            let _ = run_vcpu(&mut cpu1, &mut mon1, &mut mem, &mut exec1, &mut cache1);
            assert_eq!(
                get_x(&cpu1, 2),
                0x112,
                "{name}: ASID 1 WORK_VA must see remapped code"
            );

            // 2. vCPU #1 ASID 2 WORK_VA: all_asid invalidates it (0x222); ASID-1-scoped keeps it warm (0x221, 0 walks)!
            cpu1.pc = ProgramCounter(TRAMP_VA);
            set_x(&mut cpu1, 10, (2u64 << 48) | ROOT_B);
            set_x(&mut cpu1, 1, 1);
            let r_asid2 = run_vcpu(&mut cpu1, &mut mon1, &mut mem, &mut exec1, &mut cache1);
            if all_asid {
                assert_eq!(
                    get_x(&cpu1, 2),
                    0x222,
                    "{name}: VaAllAsid with operand ASID=0 must invalidate ASID 2 WORK_VA"
                );
            } else {
                assert_eq!(
                    get_x(&cpu1, 2),
                    0x221,
                    "{name}: ASID-1-scoped TLBI must preserve ASID 2 WORK_VA"
                );
                assert_eq!(
                    r_asid2.work.stage1_walks, 0,
                    "{name}: ASID 2 must suffer 0 stage-1 walks on ASID-1-scoped TLBI"
                );
            }

            // 3. Unaffected KEEP_VA stays warm with 0 stage-1 walks on vCPU #1 (proves NOT Global flush!).
            let (keep_ttbr0, keep_tag) = if asid_wide {
                ((2u64 << 48) | ROOT_B, 0x441u64)
            } else {
                ((1u64 << 48) | ROOT_A, 0x331u64)
            };
            cpu1.pc = ProgramCounter(TRAMP_VA + 0x20);
            set_x(&mut cpu1, 10, keep_ttbr0);
            set_x(&mut cpu1, 1, 1);
            let r_keep = run_vcpu(&mut cpu1, &mut mon1, &mut mem, &mut exec1, &mut cache1);
            assert_eq!(get_x(&cpu1, 2), keep_tag, "{name}: KEEP_VA tag mismatch");
            assert_eq!(
                r_keep.work.stage1_walks, 0,
                "{name}: unaffected KEEP_VA must suffer 0 stage-1 walks (not a global flush)"
            );

            // 4. Sibling vCPU #2 (which ran NO local TLBI!):
            //    - For broadcast ops (*IS/*OS): MUST observe bumped tlb_generation and execute remapped 0x112!
            //    - For local-only ops: stays isolated at cached 0x111 with 0 stage-1 walks!
            cpu2.pc = ProgramCounter(TRAMP_VA);
            set_x(&mut cpu2, 10, (1u64 << 48) | ROOT_A);
            set_x(&mut cpu2, 1, 1);
            let r_sib = run_vcpu(&mut cpu2, &mut mon2, &mut mem, &mut exec2, &mut cache2);
            if broadcast {
                assert_eq!(
                    get_x(&cpu2, 2),
                    0x112,
                    "{name}: broadcast TLBI must shoot down sibling vCPU #2 to remapped 0x112"
                );
                assert!(
                    r_sib.work.chain.link_drops_for(LinkDropCause::Tlb) >= 1,
                    "{name}: sibling vCPU #2 must record LinkDropCause::Tlb on broadcast generation bump"
                );
            } else {
                assert_eq!(
                    get_x(&cpu2, 2),
                    0x111,
                    "{name}: non-broadcast TLBI must not disturb sibling vCPU #2"
                );
                assert_eq!(r_sib.work.stage1_walks, 0);
            }
        }

        // 5. Concurrent sibling TLBI (`tlbi_step == 2`, `sole_bump == false`) must fail closed
        //    and flush vCPU #1's local KEEP_VA even when vCPU #1 only targeted DATA_VA.
        mem.set_l3_leaf(ROOT_A, KEEP_VA, ng_leaf(KEEP_A_OLD));
        cpu1.pc = ProgramCounter(TRAMP_VA + 0x80);
        let _ = run_vcpu(&mut cpu1, &mut mon1, &mut mem, &mut exec1, &mut cache1);
        cpu1.pc = ProgramCounter(TRAMP_VA + 0x20);
        set_x(&mut cpu1, 10, (1u64 << 48) | ROOT_A);
        set_x(&mut cpu1, 1, 3);
        let _ = run_vcpu(&mut cpu1, &mut mon1, &mut mem, &mut exec1, &mut cache1);
        assert_eq!(get_x(&cpu1, 2), 0x331);

        mem.set_l3_leaf(ROOT_A, KEEP_VA, ng_leaf(KEEP_A_NEW));
        mem.tlbi_step = 2; // simulate concurrent sibling TLBI bump
        cpu1.pc = ProgramCounter(stub_slot(3)); // vae1is on DATA_VA
        set_x(&mut cpu1, 15, (1u64 << 48) | (DATA_VA >> 12));
        let r_conc = run_vcpu(&mut cpu1, &mut mon1, &mut mem, &mut exec1, &mut cache1);
        mem.tlbi_step = 1;
        assert!(
            r_conc.work.chain.link_drops_for(LinkDropCause::Tlb) >= 1,
            "concurrent sibling TLBI bump (sole_bump=false) must fail closed and drop local links"
        );
        cpu1.pc = ProgramCounter(TRAMP_VA + 0x20);
        set_x(&mut cpu1, 10, (1u64 << 48) | ROOT_A);
        set_x(&mut cpu1, 1, 1);
        let _ = run_vcpu(&mut cpu1, &mut mon1, &mut mem, &mut exec1, &mut cache1);
        assert_eq!(
            get_x(&cpu1, 2),
            0x332,
            "fail-closed broadcast TLBI must flush local KEEP_VA so remapped 0x332 executes"
        );
    }

    /// Production-entry AArch64 witness for 1 GiB L1 block leaf invalidation
    /// (`mmu::leaf_shift(Aarch64Level::L1) == 30`):
    /// warms chained code at `0x4000_1000` inside L1 1 GiB block `[0x4000_0000,
    /// 0x8000_0000)`, remaps the L1 descriptor to a new 1 GiB physical frame,
    /// and executes `TLBI VAE1` on a distant subpage `+0x40_5000` (> 2 MiB away)
    /// so even a wrong 2 MiB (`21`) shift fails to invalidate.
    #[test]
    fn narrow_tlbi_vae1_invalidates_1gib_l1_block_code_leaf_from_distant_subpage() {
        use crate::state::{RegisterValue, Sctlr, SystemValue};
        use crate::{Gpr, OperandRegister};

        const ROOT_A: u64 = 0x1_0000;
        const TRAMP_VA: u64 = 0x2_0000;
        const KEEP_VA: u64 = 0x2_2000;
        const KEEP_PA: u64 = 0x2_2000;
        const L1_BASE_VA: u64 = 0x4000_0000; // L1 entry 1 (1 GiB)
        const L1_CODE_VA: u64 = L1_BASE_VA + 0x1000;
        // +4 MiB + 20 KiB from L1_CODE_VA: same 1 GiB leaf, DIFFERENT 2 MiB block!
        const L1_DISTANT_SUBPAGE_VA: u64 = L1_BASE_VA + 0x40_5000;
        const L1_OLD_PA: u64 = 0x4000_0000;
        const L1_NEW_PA: u64 = 0x8000_0000;
        const TCR_4K: u64 = 16 | (16 << 16) | (0b10 << 30) | (1 << 36);

        let global_leaf = |pa: u64| pa | (1 << 10) | (0b11 << 8) | 0b11;
        let ng_leaf = |pa: u64| pa | (1 << 11) | (1 << 10) | (0b11 << 8) | 0b11;
        let l1_block = |pa: u64| pa | (1 << 11) | (1 << 10) | (0b11 << 8) | 0b01; // L1 1 GiB block
        let b_rel = |from: u64, to: u64| -> u32 {
            let words = ((to.wrapping_sub(from) as i64) >> 2) as i32;
            0x1400_0000 | ((words as u32) & 0x03ff_ffff)
        };
        let b_ne_rel = |from: u64, to: u64| -> u32 {
            let words = ((to.wrapping_sub(from) as i64) >> 2) as i32;
            0x5400_0001 | (((words as u32) & 0x7_ffff) << 5)
        };
        let movz_x2 = |imm16: u16| -> u32 { 0xd280_0000 | (u32::from(imm16) << 5) | 2 };

        let mut mem = Stage1PersistentMem::new();
        mem.install_l3_root(
            ROOT_A,
            &[
                (TRAMP_VA, global_leaf(TRAMP_VA)),
                (KEEP_VA, ng_leaf(KEEP_PA)),
            ],
        );
        // L1 entry 1 (`ROOT_A + 0x1000 + 8`) -> 1 GiB block leaf covering `0x4000_0000..0x8000_0000`.
        mem.write_u64(ROOT_A + 0x1000 + 8, l1_block(L1_OLD_PA));

        // TRAMP_VA: `tlbi vae1, x15; hvc #2`
        mem.flat.code(TRAMP_VA, &[0xd508_872f, 0xd400_0042]);
        // KEEP_VA (outside 1 GiB leaf): `movz x2, #0x505; hvc #2`
        mem.flat.code(KEEP_PA, &[movz_x2(0x505), 0xd400_0042]);
        // Chained 2-block loop inside the 1 GiB leaf (old: 0xa11, new: 0xa22):
        for &(pa, imm) in &[(L1_OLD_PA, 0xa11u16), (L1_NEW_PA, 0xa22)] {
            mem.flat.code(
                pa + 0x1000,
                &[movz_x2(imm), b_rel(L1_CODE_VA + 4, L1_CODE_VA + 0x10)],
            );
            mem.flat.code(
                pa + 0x1010,
                &[
                    0xf100_0421, // subs x1, x1, #1
                    b_ne_rel(L1_CODE_VA + 0x14, L1_CODE_VA),
                    0xd400_0042, // hvc #2
                ],
            );
        }

        let mut cpu = el1();
        cpu.named.ttbr0 = SystemValue((1u64 << 48) | ROOT_A);
        cpu.el1.tcr = SystemValue(TCR_4K);
        cpu.el1.mair = SystemValue(0xff);
        cpu.el1.sctlr = Sctlr(1);
        let mut monitor = ExclusiveMonitor::default();
        let mut exec = SlotChainExecutor::new();
        let mut cache = DispatchCache::new(CpuBudget::DEFAULT);
        let control = RunControl::default();

        let set_x = |cpu: &mut CpuState, reg: u8, val: u64| {
            cpu.write_operand(
                OperandRegister::Gpr(Gpr::new(reg).unwrap()),
                RegisterValue(val),
            );
        };
        let get_x = |cpu: &CpuState, reg: u8| -> u64 {
            cpu.read_operand(OperandRegister::Gpr(Gpr::new(reg).unwrap()))
                .0
        };
        let run_step = |cpu: &mut CpuState,
                        monitor: &mut ExclusiveMonitor,
                        mem: &mut Stage1PersistentMem,
                        exec: &mut SlotChainExecutor,
                        cache: &mut DispatchCache<TranslatedBlock>| {
            let r = run(
                cpu,
                monitor,
                mem,
                exec,
                BlockLimits::default(),
                2000,
                &control,
                cache,
            );
            assert!(
                matches!(
                    r.stop,
                    Stop::Event {
                        event: Event::ProviderExit(_),
                        ..
                    }
                ),
                "unexpected stop={:?} pc={:#x}",
                r.stop,
                cpu.pc.0
            );
            r
        };

        // 1. Warm KEEP_VA and chained 1 GiB leaf at L1_CODE_VA (0xa11).
        cpu.pc = ProgramCounter(KEEP_VA);
        let _ = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(get_x(&cpu, 2), 0x505);

        cpu.pc = ProgramCounter(L1_CODE_VA);
        set_x(&mut cpu, 1, 4);
        let _ = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(get_x(&cpu, 2), 0xa11);

        // 2. Remap L1 1 GiB block -> L1_NEW_PA without bumping code_epoch, then execute
        //    narrow TLBI VAE1 on distant subpage +0x40_5000 (> 2 MiB away!).
        let code_epoch_before = mem.code_epoch;
        mem.write_u64(ROOT_A + 0x1000 + 8, l1_block(L1_NEW_PA));
        assert_eq!(mem.code_epoch, code_epoch_before);

        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 15, (1u64 << 48) | (L1_DISTANT_SUBPAGE_VA >> 12));
        let r_tlbi = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert!(
            r_tlbi.work.chain.link_drops_for(LinkDropCause::Tlb) >= 1,
            "narrow TLBI VAE1 on distant (+4 MiB) subpage of 1 GiB L1 block must drop links"
        );

        // 3. L1_CODE_VA must now execute remapped 0xa22, while KEEP_VA stays warm with 0 walks!
        cpu.pc = ProgramCounter(L1_CODE_VA);
        set_x(&mut cpu, 1, 2);
        let _ = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(
            get_x(&cpu, 2),
            0xa22,
            "1 GiB L1 block distant-subpage TLBI VAE1 must invalidate and execute remapped 0xa22"
        );

        cpu.pc = ProgramCounter(KEEP_VA);
        let r_keep = run_step(&mut cpu, &mut monitor, &mut mem, &mut exec, &mut cache);
        assert_eq!(get_x(&cpu, 2), 0x505);
        assert_eq!(
            r_keep.work.stage1_walks, 0,
            "unrelated KEEP_VA outside 1 GiB leaf must stay warm with 0 stage-1 walks"
        );
    }

    /// A panic in memory, in a handler-executed instruction, in the block executor, or in the
    /// counter callback leaves the CPU broken so every subsequent `run` does nothing and keeps
    /// every register unchanged.
    #[test]
    fn a_cpu_that_panicked_never_runs_again() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        use std::sync::atomic::AtomicBool;

        struct PanickingMemory {
            inner: Flat,
            fetch_fuse: AtomicBool,
            write_fuse: AtomicBool,
        }
        impl RunMemory<'_> for PanickingMemory {}
        impl GuestMemory for PanickingMemory {
            fn read(&mut self, a: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
                self.inner.read(a, bytes)
            }
            fn fetch(&mut self, a: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
                assert!(
                    !self.fetch_fuse.swap(false, Ordering::SeqCst),
                    "fetch fuse blown"
                );
                self.inner.fetch(a, bytes)
            }
            fn write(&mut self, a: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
                assert!(
                    !self.write_fuse.swap(false, Ordering::SeqCst),
                    "write fuse blown"
                );
                self.inner.write(a, bytes)
            }
        }

        struct PanickingExecutor {
            fuse: AtomicBool,
        }
        impl ExecuteBlock for PanickingExecutor {
            type Error = &'static str;
            type Code = TranslatedBlock;
            fn prepare(
                &mut self,
                block: &TranslatedBlock,
                arena: &CodeArena,
                most: HostBytes,
            ) -> Result<TranslatedBlock, ArenaError> {
                GuestSemantics.prepare(block, arena, most)
            }
            fn execute(
                &mut self,
                kept: &KeptBlock,
                block: &TranslatedBlock,
                cpu: &mut CpuState,
            ) -> Result<usize, &'static str> {
                assert!(
                    !self.fuse.swap(false, Ordering::SeqCst),
                    "executor fuse blown"
                );
                GuestSemantics.execute(kept, block, cpu)
            }
        }

        static COUNTER_FUSE: AtomicBool = AtomicBool::new(false);
        fn panicking_counter() -> u64 {
            assert!(
                !COUNTER_FUSE.swap(false, Ordering::SeqCst),
                "counter fuse blown"
            );
            42
        }

        const MOVZ_X0_1: u32 = 0xd280_0020;
        const ADD_X0_X0_1: u32 = 0x9100_0400;
        const STR_X0_X1: u32 = 0xf900_0020;
        const MRS_X0_CNTPCT: u32 = 0xd53b_e020;

        enum Kind {
            FetchMemory,
            HandlerWriteMemory,
            ExecutorCallback,
            CounterLoopCallback,
            CounterHandlerCallback,
        }

        for kind in [
            Kind::FetchMemory,
            Kind::HandlerWriteMemory,
            Kind::ExecutorCallback,
            Kind::CounterLoopCallback,
            Kind::CounterHandlerCallback,
        ] {
            let mut mem = PanickingMemory {
                inner: Flat::default(),
                fetch_fuse: AtomicBool::new(matches!(kind, Kind::FetchMemory)),
                write_fuse: AtomicBool::new(matches!(kind, Kind::HandlerWriteMemory)),
            };
            let code: &[u32] = match kind {
                Kind::FetchMemory | Kind::ExecutorCallback | Kind::CounterLoopCallback => {
                    &[MOVZ_X0_1, ADD_X0_X0_1]
                }
                Kind::HandlerWriteMemory => &[STR_X0_X1, MOVZ_X0_1],
                Kind::CounterHandlerCallback => &[MRS_X0_CNTPCT, MOVZ_X0_1],
            };
            mem.inner.code(ENTRY, code);
            let mut cpu = el1();
            cpu.write_operand(
                crate::OperandRegister::Gpr(crate::Gpr::new(1).unwrap()),
                crate::state::RegisterValue(0x9000),
            );
            if matches!(
                kind,
                Kind::CounterLoopCallback | Kind::CounterHandlerCallback
            ) {
                cpu.counter = crate::state::CounterSource::provider(panicking_counter, 0);
                COUNTER_FUSE.store(true, Ordering::SeqCst);
            }
            if matches!(kind, Kind::CounterLoopCallback) {
                cpu.pstate.daif = crate::state::InterruptMasks(0);
                cpu.named.cntvctl = crate::state::SystemValue(1);
                cpu.named.cntvcval = crate::state::SystemValue(100);
            }
            let mut monitor = ExclusiveMonitor::default();
            let mut exec = PanickingExecutor {
                fuse: AtomicBool::new(matches!(kind, Kind::ExecutorCallback)),
            };
            let mut cache = DispatchCache::new(CpuBudget::DEFAULT);
            let control = RunControl::default();

            let caught = catch_unwind(AssertUnwindSafe(|| {
                run(
                    &mut cpu,
                    &mut monitor,
                    &mut mem,
                    &mut exec,
                    BlockLimits::default(),
                    4,
                    &control,
                    &mut cache,
                )
            }));
            assert!(caught.is_err(), "expected panic");
            let at_panic = cpu.clone();

            // Retry with normal control, with a pending kick, and with an unmasked IRQ.
            let r1 = run(
                &mut cpu,
                &mut monitor,
                &mut mem,
                &mut exec,
                BlockLimits::default(),
                4,
                &control,
                &mut cache,
            );
            assert_eq!(r1.stop, Stop::Broken, "it ran again after a panic");
            assert_eq!(r1.blocks, 0, "it ran again after a panic");
            assert_eq!(cpu, at_panic, "registers changed after a panic");

            control.kick();
            let r2 = run(
                &mut cpu,
                &mut monitor,
                &mut mem,
                &mut exec,
                BlockLimits::default(),
                4,
                &control,
                &mut cache,
            );
            assert_eq!(r2.stop, Stop::Broken, "it ran again after a panic");
            assert_eq!(r2.blocks, 0, "it ran again after a panic");
            assert_eq!(cpu, at_panic, "registers changed after a panic");

            cpu.pstate.daif = crate::state::InterruptMasks(0);
            let with_irq = cpu.clone();
            control.request_irq();
            let r3 = run(
                &mut cpu,
                &mut monitor,
                &mut mem,
                &mut exec,
                BlockLimits::default(),
                4,
                &control,
                &mut cache,
            );
            assert_eq!(r3.stop, Stop::Broken, "it ran again after a panic");
            assert_eq!(r3.blocks, 0, "it ran again after a panic");
            assert_eq!(cpu, with_irq, "IRQ ran on a broken CPU");
        }
    }
}
