//! The dispatcher: split and translate the block at `cpu.pc`, run it through
//! an `ExecuteBlock` (the host launch, implemented outside this crate on an
//! arm64 host), map the exit index back to a guest exit, run its handler, and
//! repeat under a block budget. Resident blocks are reused only after checking
//! the current execute translation and the memory owner's code generation.
use crate::AtomicRmwOp;
use crate::exception::{Exception, take_exception};
use crate::handler::{
    self, AtomicOrdering, AtomicWidth, CodeGeneration, Event, ExclusiveMonitor, ExclusiveShape,
    ExclusiveToken, ExclusiveValue, GuestMemory, InlineRunMemory, MemoryFault, Outcome, TlbiNotice,
};
use crate::mmu::{
    self, AccessClass, PermissionMode, Stage1Error, Stage1MemoryType, Stage1Registers,
};
use crate::state::{CpuState, ExceptionLevel, ProgramCounter, VirtualAddress};
use crate::translate::{
    BlockExit, BlockLimits, CODE_PAGE_BYTES, ExitReason, GuestInstruction, InlineAccessPolicy,
    InstructionClass, Terminator, TranslateError, TranslatedBlock, emit_block_for_run,
    is_inline_memory_op, is_load_exclusive, is_store_exclusive, split_block_for_run,
};
use alloc::{sync::Arc, vec::Vec};
use carrick_guest_arch::{FrameGpa, Gpa, GuestVa};
use carrick_mmu_core::stage1::{LeafAccess, Stage1Leaf};
use carrick_softmmu::block_cache::{
    BlockCache, BlockCacheL1Stats, CodeBytes, CodeFootprint, DEFAULT_REGIME_SLOTS,
    RegimeChainGeneration, RegimeChainState, RegimeChainTransition, ResidencyBudget,
    ResidencyCensus, ResidentBlocks, SlotMask, block_cache_l1_hash,
};
use carrick_softmmu::physical_tlb::PhysicalTlb;
use carrick_softmmu::slow_path::{
    ChainWorkCounters, LinkDropCause, Privilege, SlowPathCensus, SlowPathClass,
};
use carrick_softmmu::{
    ExtentTableId, InlineReadLease, InlineReadTlbStorage, InlineWriteLease, InlineWriteTlbStorage,
    ReadTlbView, VaMatch, WriteTlbView,
};
use core::fmt;
use core::num::{NonZeroU64, NonZeroUsize};
use core::sync::atomic::{AtomicU8, Ordering};

/// Sealed, permission-checked direct-mapped inline TLB views, borrowed for one
/// native block launch inside an active dispatcher run.
///
/// The read and write plane views have distinct types ([`ReadTlbView`] vs
/// [`WriteTlbView`]) and private fields so outside callers cannot fabricate a
/// non-empty `BlockMemory` or swap a read plane into the write slot:
///
/// ```compile_fail,E0451
/// use carrick_softcpu_aarch64::dispatch::BlockMemory;
///
/// let _ = BlockMemory {
///     read_tlb: None,
///     write_tlb: None,
/// };
/// ```
#[derive(Default)]
pub struct BlockMemory<'a> {
    read_tlb: Option<ReadTlbView<'a>>,
    write_tlb: Option<WriteTlbView<'a>>,
}

impl<'a> BlockMemory<'a> {
    /// An empty inline memory view (no direct RAM loans).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            read_tlb: None,
            write_tlb: None,
        }
    }

    pub(crate) const fn new(
        read_tlb: Option<ReadTlbView<'a>>,
        write_tlb: Option<WriteTlbView<'a>>,
    ) -> Self {
        Self {
            read_tlb,
            write_tlb,
        }
    }

    /// Read-only direct-mapped inline TLB view for this launch, if active.
    #[must_use]
    pub const fn read_tlb(&self) -> Option<ReadTlbView<'a>> {
        self.read_tlb
    }

    /// Writable direct-mapped inline TLB view for this launch, if active.
    #[must_use]
    pub const fn write_tlb(&self) -> Option<WriteTlbView<'a>> {
        self.write_tlb
    }
}

/// The maximum block grant for a chained launch with the exclusive monitor
/// open. Closed-monitor launches use the run and tenure budgets and poll
/// [`RunControl`] at each link (#4171).
pub use carrick_softmmu::block_cache::CHAIN_QUANTUM;

/// Asynchronous requests for a single run seat. The dispatcher owns delivery.
/// The soft AArch64 facade handles virtual timers and SGIs at the run
/// boundary (#4191).
#[derive(Default)]
pub struct RunControl(AtomicU8);

impl RunControl {
    const KICK: u8 = 1;
    const IRQ: u8 = 2;
    const HANDOFF: u8 = 4;
    const RESCHEDULE: u8 = 8;

    /// Break a running chain to let the provider present an owed scheduler
    /// interrupt. A host cancellation remains independently deliverable.
    pub fn request_reschedule(&self) {
        self.0.fetch_or(Self::RESCHEDULE, Ordering::Release);
    }

    pub fn kick(&self) {
        self.0.fetch_or(Self::KICK, Ordering::Release);
    }

    /// Ask the run to give up what it holds at a block boundary where its
    /// [`Tenure`] makes the hand-off due, stopping as [`Stop::Handoff`]. A
    /// run that waits for what this run holds asks. The request stays set
    /// while a hand-off is withheld; only the boundary that serves it takes
    /// it.
    pub fn request_handoff(&self) {
        self.0.fetch_or(Self::HANDOFF, Ordering::Release);
    }

    /// Drop a hand-off request a run no longer holds anything for: the
    /// run that takes what was asked for withdraws the stale request first.
    pub fn withdraw_handoff(&self) {
        self.0.fetch_and(!Self::HANDOFF, Ordering::AcqRel);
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

    /// Whether a hand-off request is outstanding, without taking it.
    pub fn handoff_requested(&self) -> bool {
        self.pending(Self::HANDOFF)
    }

    fn take(&self, mask: u8) -> bool {
        self.pending(mask) && self.0.fetch_and(!mask, Ordering::AcqRel) & mask != 0
    }

    fn pending(&self, mask: u8) -> bool {
        self.0.load(Ordering::Acquire) & mask != 0
    }
}

/// How long a run keeps what it took before a hand-off is due (#3392 item 2;
/// `carrick-model`'s `soft_smp` hand-off rule, with its `Q` and `CAP`).
///
/// At a block boundary the hand-off is due when it is requested, the run has
/// executed `quantum` blocks since it took what it holds, and its exclusive
/// monitor is closed or the hand-off was already withheld `cap` times.
/// Otherwise, with the monitor open, the boundary withholds it once and
/// leaves the request set: an LDXR/STXR window is not split by a hand-off,
/// which would clear the monitor and fail the STXR.
///
/// **Stated limit:** `cap` counts dispatcher boundaries, not blocks. While a
/// hand-off is withheld a native chain does not exit for it, so one withheld
/// boundary can span up to [`CHAIN_QUANTUM`] chained blocks, and a waiter
/// waits at most `quantum + cap * CHAIN_QUANTUM` blocks of a run it asked.
/// A guest window longer than `cap` boundaries is cut (a *forced* hand-off),
/// and its STXR fails; under contention such a guest can livelock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandoffRule {
    /// `Q`: blocks run since taking what it holds before a hand-off is due.
    /// At least 1, so two runs that ask each other cannot both stop before
    /// either runs.
    pub quantum: NonZeroU64,
    /// `CAP`: boundaries at which an open monitor may withhold a hand-off.
    pub cap: u32,
}

impl HandoffRule {
    /// The production `Q`, from the LL/SC contract's paired A/B (#3392, W9
    /// at Q = 1, 16, 256 and 4096, ten interleaved rounds on one host:
    /// medians 419, 114, 82 and 90 ms). Q = 1 hands off nearly every block
    /// (5x); past one chain quantum nothing is gained.
    pub const DEFAULT_QUANTUM: NonZeroU64 = NonZeroU64::new(CHAIN_QUANTUM).unwrap();
    /// The production `CAP`: an LL/SC window is two to four boundaries (a
    /// CAS loop's LDXR, compare and STXR, plus a load), with room to spare.
    pub const DEFAULT_CAP: u32 = 8;
    pub const DEFAULT: Self = Self {
        quantum: Self::DEFAULT_QUANTUM,
        cap: Self::DEFAULT_CAP,
    };
}

impl Default for HandoffRule {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// What a run did since it took what it holds: blocks run (saturating at
/// `Q`) and hand-offs withheld. [`Self::acquire`] resets both when the run
/// takes it again; [`Self::withheld`] counts every withheld boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tenure {
    rule: HandoffRule,
    ran: u64,
    deferred: u32,
    withheld: u64,
}

/// What a block boundary does with a hand-off request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Boundary {
    /// Run on: nothing asked, or the run has not had its quantum.
    Run,
    /// Asked, but the monitor is open: withheld once, the request kept.
    Withhold,
    /// Due: serve it.
    HandOff,
}

impl Tenure {
    #[must_use]
    pub const fn new(rule: HandoffRule) -> Self {
        Self {
            rule,
            ran: 0,
            deferred: 0,
            withheld: 0,
        }
    }

    /// The run took what it holds (again): its tenure starts over.
    pub fn acquire(&mut self) {
        self.ran = 0;
        self.deferred = 0;
    }

    #[must_use]
    pub const fn rule(&self) -> HandoffRule {
        self.rule
    }

    /// Boundaries that withheld a hand-off, across every tenure.
    #[must_use]
    pub const fn withheld(&self) -> u64 {
        self.withheld
    }

    /// Hand-offs withheld since the run took what it holds.
    #[must_use]
    pub const fn deferred(&self) -> u32 {
        self.deferred
    }

    fn has_quantum(&self) -> bool {
        self.ran >= self.rule.quantum.get()
    }

    /// Blocks left before the quantum is met.
    fn quantum_left(&self) -> u64 {
        self.rule.quantum.get().saturating_sub(self.ran)
    }

    fn may_hand_off(&self, monitor_open: bool) -> bool {
        self.has_quantum() && (!monitor_open || self.deferred >= self.rule.cap)
    }

    fn ran_blocks(&mut self, blocks: u64) {
        self.ran = self.ran.saturating_add(blocks).min(self.rule.quantum.get());
    }

    /// One block boundary: counts a withheld hand-off, never the request.
    fn boundary(&mut self, requested: bool, monitor_open: bool) -> Boundary {
        if !requested || !self.has_quantum() {
            Boundary::Run
        } else if self.may_hand_off(monitor_open) {
            Boundary::HandOff
        } else {
            self.deferred = self.deferred.saturating_add(1);
            self.withheld = self.withheld.saturating_add(1);
            Boundary::Withhold
        }
    }
}

/// The remaining guest step budget and the requests this launch can service.
pub struct ChainBudget<'a> {
    pub steps: u64,
    pub pending: Option<&'a AtomicU8>,
    pub poll_mask: u8,
}

/// The steps one chained launch may run, and what set them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LaunchBound {
    steps: u64,
    /// [`CHAIN_QUANTUM`] set `steps`, not the run budget or the tenure.
    quantum: bool,
}

/// How far one chained launch may run before it returns to the dispatcher
/// (#4171).
///
/// A launch polls kicks, unmasked `RunControl` IRQ requests and due hand-offs
/// at each link. Guest SGI writes, GIC and timer accesses, `ISB`, `TLBI`,
/// `IC` and guest code writes enter handlers that end the launch. Another
/// seat or a host borrower asks for a hand-off before editing stage 2.
/// With the monitor closed, the run budget (`budget_left`) and the tenure
/// quantum (`until_quantum`) set the launch's block budget.
///
/// The polled IRQ is the [`RunControl`] request. No production timer or SGI
/// sender sets it today: a seat samples its virtual timer and absorbs SGIs
/// before each `run_controlled` call, so their latency is bounded by the run,
/// not by a link (#4191).
///
/// The one request a launch cannot see is a hand-off withheld while the
/// exclusive monitor is open: the poll mask drops it so that each block does
/// not count one more withheld boundary. [`CHAIN_QUANTUM`] still bounds such
/// a launch, which keeps [`HandoffRule`]'s stated limit: a waiter waits at
/// most `quantum + cap * CHAIN_QUANTUM` blocks.
fn launch_bound(budget_left: u64, until_quantum: u64, monitor_open: bool) -> LaunchBound {
    let run = budget_left.min(until_quantum);
    if monitor_open && CHAIN_QUANTUM < run {
        LaunchBound {
            steps: CHAIN_QUANTUM,
            quantum: true,
        }
    } else {
        LaunchBound {
            steps: run,
            quantum: false,
        }
    }
}

/// Exit of the final block. The intermediate successful edges have already
/// retired their entire blocks and spent one step apiece.
pub struct ChainExit<C> {
    pub exit: usize,
    pub last: Option<Arc<ResidentBlock<C>>>,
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
    /// Its footprint is charged to the owner's [`ResidencyBudget`].
    type Code: CodeFootprint;

    /// Whether the dispatcher may keep prepared blocks resident.
    fn retain_blocks(&self) -> bool {
        true
    }

    /// Whether to cache stage-1 translations on providers with a local seat.
    fn retain_stage1(&self) -> bool {
        true
    }

    /// Spike #4398: whether this host runs exclusive windows and LSE atomics
    /// as its own.
    fn native_atomics(&self) -> bool {
        false
    }

    /// Spike #4398, a deliberate bug: read a block's generation after its
    /// fetch, as the engine did before.
    fn late_code_tag(&self) -> bool {
        false
    }

    fn inline_memory(&self) -> bool {
        false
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

    fn chain_blocks(&self) -> bool {
        false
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

    /// The dispatcher admits links only after checking the current execute
    /// translation and code generation. All admitted links share the currently
    /// selected regime slot.
    /// Returns `true` when a new or updated link record was written.
    fn link_block(&mut self, _resident: &Arc<ResidentBlock<Self::Code>>) -> bool {
        false
    }

    /// Revoke links to a frame, or all links at a regime or TLBI boundary.
    /// Returns `true` when at least one occupied link record was removed.
    fn unlink(&mut self, _frame: Option<FrameGpa>) -> bool {
        false
    }

    fn execute_chain(
        &mut self,
        block: &TranslatedBlock,
        code: &Self::Code,
        cpu: &mut CpuState,
        memory: BlockMemory<'_>,
        _budget: ChainBudget<'_>,
    ) -> Result<ChainExit<Self::Code>, Self::Error> {
        let exit = self.execute_with_memory(block, code, cpu, memory)?;
        Ok(ChainExit::single(exit, cpu.pc))
    }

    fn prepare(&mut self, block: &TranslatedBlock) -> Result<Self::Code, Self::Error>;

    /// Run the code prepared for `block`, update `cpu` on success, and return the
    /// index into the block's exit table.
    fn execute(
        &mut self,
        block: &TranslatedBlock,
        code: &Self::Code,
        cpu: &mut CpuState,
    ) -> Result<usize, Self::Error>;
}

/// An [`ExecuteBlock`] the soft carrier can build again for a sibling vCPU.
/// The carrier keeps only the [`Self::Spawner`] (configuration or shared
/// handles, never a built executor) and builds the sibling's executor when
/// the sibling is seated.
pub trait SpawnExecutor: ExecuteBlock + Sized {
    type Spawner: Send + 'static;
    /// What a later [`Self::spawn`] needs, taken from the root's executor.
    fn spawner(&self) -> Self::Spawner;
    fn spawn(spawner: &Self::Spawner) -> Result<Self, Self::Error>;
}

/// Why `run` returned. `cpu` holds the exact state at that point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop<E> {
    /// A host request interrupted execution at a guest block boundary.
    Kicked,
    /// Recheck the slot's scheduler interrupt without cancelling this run.
    Reschedule,
    /// A run waiting for what this run holds asked it to hand it on, at a
    /// guest block boundary. Not a kick: the guest is owed nothing, so the
    /// owner gives up what it holds and runs on (#3392).
    Handoff,
    /// The block before `cpu.pc` wrote `ICC_SGI1R_EL1` with a target set
    /// that reaches another PE (`cpu.sgi_writes` holds it). The provider
    /// routes it to the other seats before this PE runs another block, and
    /// keeps what it holds: not a kick, not a hand-off (#3409).
    SgiSent,
    /// The block budget was spent; `cpu.pc` is the next block.
    Budget,
    /// The first word of a block could not be fetched.
    Fetch(VirtualAddress),
    /// A handler event the dispatcher does not absorb, at the instruction's PC.
    Event {
        instruction: GuestInstruction,
        event: Event,
    },
    Translate(TranslateError),
    /// The host launch failed, or returned an exit index outside the table.
    Execute(E),
    BadExit(usize),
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
    /// Whole-cache discards of resident code: an `IC IALLU`/`IC IALLUIS`
    /// event, or a call that found its resident code under another context.
    pub code_flushes: u64,
    /// Stage-1 TLB invalidations taken (`TLBI` events).
    pub tlb_invalidations: u64,
    /// Chained launches that ran every step [`CHAIN_QUANTUM`] gave them and
    /// returned to the dispatcher for nothing else: no handler, table miss,
    /// request, run budget or tenure quantum ended them (#4171).
    pub quantum_exits: u64,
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
            code_flushes,
            tlb_invalidations,
            quantum_exits,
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
        self.code_flushes = self.code_flushes.saturating_add(code_flushes);
        self.tlb_invalidations = self.tlb_invalidations.saturating_add(tlb_invalidations);
        self.quantum_exits = self.quantum_exits.saturating_add(quantum_exits);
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
            Stop::Handoff => write!(f, "stops to hand off at a block boundary"),
            Stop::SgiSent => write!(f, "stops to route an SGI to another PE"),
            Stop::Budget => write!(f, "stops at the block budget"),
            Stop::Fetch(a) => write!(f, "fails at: instruction fetch from {:#x}", a.0),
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
            Stop::BadExit(i) => write!(f, "fails at: exit index {i} outside the block"),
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
) -> Result<(Gpa, u8), Stage1Error> {
    if !mmu::enabled(cpu) {
        return Ok((Gpa::new(pc.0), 12));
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
    .map(Gpa::new)
}

fn read_word(memory: &mut impl GuestMemory, pa: Gpa) -> Result<u32, MemoryFault> {
    let mut bytes = [0; 4];
    memory.fetch(VirtualAddress(pa.raw()), &mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct BlockKey {
    pc: u64,
    registers: Stage1Registers,
    el1: bool,
}

impl BlockKey {
    fn for_cpu(cpu: &CpuState) -> Self {
        Self {
            pc: cpu.pc.0,
            registers: Stage1Registers::for_cpu(cpu),
            el1: cpu.pstate.el == ExceptionLevel::El1,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CodeIdentity {
    frame: FrameGpa,
    generation: CodeGeneration,
}

pub struct ResidentBlock<C> {
    identity: CodeIdentity,
    el1: bool,
    prepared: (TranslatedBlock, C),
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

    pub fn prepared(&self) -> (&TranslatedBlock, &C) {
        (&self.prepared.0, &self.prepared.1)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CacheContext {
    domain: ExtentTableId,
    limits: BlockLimits,
    chaining: bool,
    inline_memory: bool,
}

/// The AArch64 soft CPU's resident code budget (#2717, #4078). Sized to
/// 65,536 blocks (matching `X86_RESIDENCY` from #3863) and 128 MiB of code so
/// CPython's ~78k-block working set stays resident instead of thrashing
/// millions of block re-decodes and JIT publications. On the arm64 host each
/// block owns one slot of its runner's shared code arena (#3710) and the byte
/// budget counts that slot, the block's code rounded up to a cache line.
pub const AARCH64_RESIDENCY: ResidencyBudget = ResidencyBudget::use_aware(
    ResidentBlocks::new(NonZeroUsize::new(64 * 1024).unwrap()),
    CodeBytes::new(128 << 20),
);

/// Why a guest memory instruction left native block execution for the Rust
/// handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MemoryExitCause {
    InlineReadMiss,
    InlineWriteMiss,
    InlineReadNoLoan,
    InlineWriteNoLoan,
    InlineReadCodePageReload,
    InlineWriteCodePageReload,
    InlineWriteMonitorOpen,
    InlineNoTlb,
    AtomicTransfer,
    AtomicRmw,
    AtomicCas,
    SimdScalarOrPair,
    StructureMemory,
    DataCacheZero,
    Unprivileged,
    Prefetch,
    OtherScalarOrPair,
    OtherMemory,
}

impl MemoryExitCause {
    pub const fn name(self) -> &'static str {
        match self {
            Self::InlineReadMiss => "inline_read_miss",
            Self::InlineWriteMiss => "inline_write_miss",
            Self::InlineReadNoLoan => "inline_read_no_loan",
            Self::InlineWriteNoLoan => "inline_write_no_loan",
            Self::InlineReadCodePageReload => "inline_read_code_page_reload",
            Self::InlineWriteCodePageReload => "inline_write_code_page_reload",
            Self::InlineWriteMonitorOpen => "inline_write_monitor_open",
            Self::InlineNoTlb => "inline_no_tlb",
            Self::AtomicTransfer => "atomic_transfer",
            Self::AtomicRmw => "atomic_rmw",
            Self::AtomicCas => "atomic_cas",
            Self::SimdScalarOrPair => "simd_scalar_or_pair",
            Self::StructureMemory => "structure_memory",
            Self::DataCacheZero => "dc_zva",
            Self::Unprivileged => "unprivileged",
            Self::Prefetch => "prefetch",
            Self::OtherScalarOrPair => "other_scalar_or_pair",
            Self::OtherMemory => "other_memory",
        }
    }
}

impl SlowPathClass for MemoryExitCause {
    const ALL: &'static [Self] = &[
        Self::InlineReadMiss,
        Self::InlineWriteMiss,
        Self::InlineReadNoLoan,
        Self::InlineWriteNoLoan,
        Self::InlineReadCodePageReload,
        Self::InlineWriteCodePageReload,
        Self::InlineWriteMonitorOpen,
        Self::InlineNoTlb,
        Self::AtomicTransfer,
        Self::AtomicRmw,
        Self::AtomicCas,
        Self::SimdScalarOrPair,
        Self::StructureMemory,
        Self::DataCacheZero,
        Self::Unprivileged,
        Self::Prefetch,
        Self::OtherScalarOrPair,
        Self::OtherMemory,
    ];

    fn index(self) -> usize {
        self as usize
    }

    fn name(self) -> &'static str {
        Self::name(self)
    }
}

/// Per-cause and top-PC breakdown of memory handler exits accumulated on a
/// [`DispatchCache`]: the shared soft-CPU [`SlowPathCensus`] over A64
/// memory-exit causes.
pub type MemoryExitCensus = SlowPathCensus<MemoryExitCause>;

fn record_memory_exit(
    census: &mut MemoryExitCensus,
    el: ExceptionLevel,
    i: &GuestInstruction,
    cause: MemoryExitCause,
) {
    let privilege = match el {
        ExceptionLevel::El0 => Privilege::User,
        ExceptionLevel::El1 => Privilege::Kernel,
    };
    census.record(privilege, i.pc().0, u64::from(i.word()), cause);
}

fn classify_memory_exit(
    el: ExceptionLevel,
    i: &GuestInstruction,
    memory: &MeasuredMemory<'_, '_, '_>,
    monitor: &ExclusiveMonitor,
) -> MemoryExitCause {
    if let Some(is_store) = is_inline_memory_op(i) {
        if !memory.retain_stage1 {
            return MemoryExitCause::InlineNoTlb;
        }
        let bank = &memory.inline_banks[memory.inline_pool.active_slot]
            [usize::from(el == ExceptionLevel::El1)];
        if is_store {
            if monitor.is_open() {
                return MemoryExitCause::InlineWriteMonitorOpen;
            }
            if bank.write.is_empty() {
                if *bank.write_flushed_by_code_page {
                    return MemoryExitCause::InlineWriteCodePageReload;
                }
                return MemoryExitCause::InlineWriteNoLoan;
            }
            return MemoryExitCause::InlineWriteMiss;
        }
        if bank.read.is_empty() {
            if *bank.read_flushed_by_code_page {
                return MemoryExitCause::InlineReadCodePageReload;
            }
            return MemoryExitCause::InlineReadNoLoan;
        }
        return MemoryExitCause::InlineReadMiss;
    }
    match i.instruction() {
        crate::Instruction::AtomicTransfer(_) => MemoryExitCause::AtomicTransfer,
        crate::Instruction::AtomicRmw(_) => MemoryExitCause::AtomicRmw,
        crate::Instruction::AtomicCas(_) => MemoryExitCause::AtomicCas,
        crate::Instruction::ScalarMemory(op)
            if matches!(op.register, crate::MemoryRegister::Vector { .. }) =>
        {
            MemoryExitCause::SimdScalarOrPair
        }
        crate::Instruction::PairMemory(op)
            if matches!(op.first, crate::MemoryRegister::Vector { .. }) =>
        {
            MemoryExitCause::SimdScalarOrPair
        }
        crate::Instruction::ScalarMemory(_) | crate::Instruction::PairMemory(_) => {
            MemoryExitCause::OtherScalarOrPair
        }
        crate::Instruction::StructureMemory(_) => MemoryExitCause::StructureMemory,
        crate::Instruction::DataCacheZero(_) => MemoryExitCause::DataCacheZero,
        crate::Instruction::UnprivilegedMemory(_) => MemoryExitCause::Unprivileged,
        crate::Instruction::Prefetch => MemoryExitCause::Prefetch,
        _ => MemoryExitCause::OtherMemory,
    }
}

type InlineRegimeKey = (Stage1Registers, PermissionMode, PermissionMode);

/// One privilege bank (`EL0` or `EL1`) of permission-typed inline RAM TLB
/// storage paired with the exact stage-1 register and permission regime they
/// were populated under.
struct InlineBankStorage {
    regime: Option<InlineRegimeKey>,
    read: InlineReadTlbStorage,
    write: InlineWriteTlbStorage,
    read_flushed_by_code_page: bool,
    write_flushed_by_code_page: bool,
}

impl InlineBankStorage {
    fn new() -> Self {
        Self {
            regime: None,
            read: InlineReadTlbStorage::new(),
            write: InlineWriteTlbStorage::new(),
            read_flushed_by_code_page: false,
            write_flushed_by_code_page: false,
        }
    }

    fn flush(&mut self) {
        self.read.flush();
        self.write.flush();
        self.regime = None;
        self.read_flushed_by_code_page = false;
        self.write_flushed_by_code_page = false;
    }

    fn lease<'storage, 'run>(
        &'storage mut self,
        read_code_reload: bool,
        write_code_reload: bool,
    ) -> InlineBankLease<'storage, 'run> {
        self.regime = None;
        self.read_flushed_by_code_page = read_code_reload;
        self.write_flushed_by_code_page = write_code_reload;
        InlineBankLease {
            regime: &mut self.regime,
            read: self.read.lease(),
            write: self.write.lease(),
            read_flushed_by_code_page: &mut self.read_flushed_by_code_page,
            write_flushed_by_code_page: &mut self.write_flushed_by_code_page,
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
    read_flushed_by_code_page: &'storage mut bool,
    write_flushed_by_code_page: &'storage mut bool,
}

impl InlineBankLease<'_, '_> {
    fn flush(&mut self) {
        self.read.flush();
        self.write.flush();
        *self.regime = None;
        *self.read_flushed_by_code_page = false;
        *self.write_flushed_by_code_page = false;
    }

    fn flush_keeping_regime(&mut self) {
        self.read.flush();
        self.write.flush();
        *self.read_flushed_by_code_page = false;
        *self.write_flushed_by_code_page = false;
    }

    fn evict_va(&mut self, va: GuestVa) {
        let _ = self.read.evict_va(va, VaMatch::Low56);
        let _ = self.write.evict_va(va, VaMatch::Low56);
    }
}

const A64_REGIME_SLOTS: usize = DEFAULT_REGIME_SLOTS;

type A64ChainDomain = (Option<ExtentTableId>, bool);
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

#[allow(clippy::too_many_arguments)]
fn record_broadcast_tlbi<X: ExecuteBlock>(
    memory: &mut MeasuredMemory<'_, '_, '_>,
    executor: &mut X,
    chain_state: &mut A64ChainState,
    tlb_epoch: &mut Option<(ExtentTableId, u64)>,
    persist_domain: Option<ExtentTableId>,
    chaining: bool,
    work: &mut RunWork,
) {
    let prev_tlb_gen = memory.inner.tlb_generation();
    memory.inner.record_tlbi();
    let new_tlb_gen = memory.inner.tlb_generation();
    let sole_bump = prev_tlb_gen != 0 && new_tlb_gen == prev_tlb_gen.wrapping_add(1);
    if sole_bump {
        let _ = chain_state.advance_tlb_generation_checked(prev_tlb_gen, new_tlb_gen);
        *tlb_epoch = persist_domain.map(|d| (d, new_tlb_gen));
    } else {
        // Concurrent sibling TLBI or exhaustion: fail closed.
        memory.tlb.invalidate();
        memory.flush_inline();
        let mask = chain_state.invalidate_all();
        if chaining && unlink_executor_slots(executor, mask) {
            work.chain.record_link_drop(Some(LinkDropCause::Tlb));
        }
        *tlb_epoch = persist_domain.and_then(|d| (new_tlb_gen != 0).then_some((d, new_tlb_gen)));
    }
}

enum TlbiScope {
    /// Single VA + ASID (`VAE1*`, `VALE1*`).
    VaAsid {
        va: GuestVa,
        asid: u16,
        broadcast: bool,
    },
    /// Single VA across all ASIDs (`VAAE1*`, `VAALE1*`).
    VaAllAsid { va: GuestVa, broadcast: bool },
    /// All non-global entries matching ASID (`ASIDE1*`).
    Asid { asid: u16, broadcast: bool },
    /// Global / whole-TLB invalidation (`VMALLE1*`, `ALLE1*`, etc.).
    Global,
}

fn classify_tlbi(notice: TlbiNotice, tcr: u64) -> TlbiScope {
    use crate::TlbiOperation as Op;
    match notice.operation {
        Op::Vae1 | Op::Vale1 => TlbiScope::VaAsid {
            va: mmu::decode_tlbi_va(notice.operand),
            asid: mmu::decode_tlbi_asid(notice.operand, tcr),
            broadcast: false,
        },
        Op::Vae1is | Op::Vae1os | Op::Vale1is | Op::Vale1os => TlbiScope::VaAsid {
            va: mmu::decode_tlbi_va(notice.operand),
            asid: mmu::decode_tlbi_asid(notice.operand, tcr),
            broadcast: true,
        },
        Op::Vaae1 | Op::Vaale1 => TlbiScope::VaAllAsid {
            va: mmu::decode_tlbi_va(notice.operand),
            broadcast: false,
        },
        Op::Vaae1is | Op::Vaae1os | Op::Vaale1is | Op::Vaale1os => TlbiScope::VaAllAsid {
            va: mmu::decode_tlbi_va(notice.operand),
            broadcast: true,
        },
        Op::Aside1 => TlbiScope::Asid {
            asid: mmu::decode_tlbi_asid(notice.operand, tcr),
            broadcast: false,
        },
        Op::Aside1is | Op::Aside1os => TlbiScope::Asid {
            asid: mmu::decode_tlbi_asid(notice.operand, tcr),
            broadcast: true,
        },
        _ => TlbiScope::Global,
    }
}

struct DispatchState<C> {
    context: Option<CacheContext>,
    blocks: BlockCache<BlockKey, Arc<ResidentBlock<C>>>,
    memory_exits: MemoryExitCensus,
    tlb: PhysicalTlb<Stage1Registers, PermissionMode, Stage1MemoryType, A64_REGIME_SLOTS>,
    tlb_epoch: Option<(ExtentTableId, u64)>,
    /// Shared multi-regime chain-lifecycle state machine (`carrick-softmmu`)
    /// governing persistent `TargetTable` links across ASIDs, quanta, and
    /// narrow `TLBI` maintenance (#4036, #4038).
    chain_state: A64ChainState,
}

/// Opaque, linear, session-bound request emitted by
/// [`InlineRunSession::run_controlled`] when a cold block hits an untracked
/// code frame.
///
/// The type is non-`Copy`, non-`Clone`, keeps its payload private, and is
/// invariant in the active rank-2 `'run` lifetime of
/// [`DispatchCache::with_inline_session`], so a request minted by one memory
/// owner's inline session can never be forged, copied, escaped, or replayed
/// against another memory owner or session.
///
/// External code cannot construct a request directly:
///
/// ```compile_fail,E0451
/// use carrick_guest_arch::FrameGpa;
/// use carrick_softcpu_aarch64::dispatch::MarkCodePageRequest;
/// let _ = MarkCodePageRequest {
///     frame: FrameGpa::new(0x1000),
///     _brand: core::marker::PhantomData,
/// };
/// ```
///
/// A legitimately returned request cannot be replayed against another memory
/// owner (Daybreak #4105 P0 probe verbatim with `bool`, rejected for both
/// non-`Copy` move out of `FnMut` and invariant `'run` mismatch):
///
/// ```compile_fail,E0507
/// #![forbid(unsafe_code)]
/// use carrick_softcpu_aarch64::dispatch::{
///     DispatchCache, InlineSessionStep, MarkCodePageRequest,
/// };
/// use carrick_softcpu_aarch64::handler::{GuestMemory, MemoryFault};
/// use carrick_softcpu_aarch64::state::VirtualAddress;
///
/// struct OtherMemory;
/// impl GuestMemory for OtherMemory {
///     fn read(&mut self, _: VirtualAddress, _: &mut [u8]) -> Result<(), MemoryFault> { Ok(()) }
///     fn write(&mut self, _: VirtualAddress, _: &[u8]) -> Result<(), MemoryFault> { Ok(()) }
/// }
///
/// fn replay(request: MarkCodePageRequest<'_>) {
///     let mut cache = DispatchCache::<()>::default();
///     let mut other_memory = OtherMemory;
///     let mut first = true;
///     cache.with_inline_session(&mut other_memory, |_| {
///         if first {
///             first = false;
///             InlineSessionStep::MarkCodePage(request)
///         } else {
///             InlineSessionStep::Done(())
///         }
///     });
/// }
/// ```
///
/// Even taking the request once via `Option::take` is rejected because `'run`
/// is invariant and universally quantified over the target session:
///
/// ```compile_fail
/// #![forbid(unsafe_code)]
/// use carrick_softcpu_aarch64::dispatch::{
///     DispatchCache, InlineSessionStep, MarkCodePageRequest,
/// };
/// use carrick_softcpu_aarch64::handler::{GuestMemory, MemoryFault};
/// use carrick_softcpu_aarch64::state::VirtualAddress;
///
/// struct OtherMemory;
/// impl GuestMemory for OtherMemory {
///     fn read(&mut self, _: VirtualAddress, _: &mut [u8]) -> Result<(), MemoryFault> { Ok(()) }
///     fn write(&mut self, _: VirtualAddress, _: &[u8]) -> Result<(), MemoryFault> { Ok(()) }
/// }
///
/// fn replay(request: MarkCodePageRequest<'_>) {
///     let mut cache = DispatchCache::<()>::default();
///     let mut other_memory = OtherMemory;
///     let mut pending = Some(request);
///     cache.with_inline_session(&mut other_memory, |_| {
///         if let Some(req) = pending.take() {
///             InlineSessionStep::MarkCodePage(req)
///         } else {
///             InlineSessionStep::Done(())
///         }
///     });
/// }
/// ```
///
/// A request emitted by [`InlineRunSession::run_controlled`] cannot escape the
/// originating [`DispatchCache::with_inline_session`] closure either via
/// [`InlineSessionStep::Done`] or via an outer `Option`:
///
/// ```compile_fail,E0521
/// #![forbid(unsafe_code)]
/// use carrick_softcpu_aarch64::dispatch::{
///     Controls, DispatchCache, ExecuteBlock, InlineSessionStep, MarkCodePageRequest,
///     SessionRun,
/// };
/// use carrick_softcpu_aarch64::handler::{ExclusiveMonitor, GuestMemory, MemoryFault};
/// use carrick_softcpu_aarch64::state::{CpuState, VirtualAddress};
/// use carrick_softcpu_aarch64::translate::BlockLimits;
///
/// struct OtherMemory;
/// impl GuestMemory for OtherMemory {
///     fn read(&mut self, _: VirtualAddress, _: &mut [u8]) -> Result<(), MemoryFault> { Ok(()) }
///     fn write(&mut self, _: VirtualAddress, _: &[u8]) -> Result<(), MemoryFault> { Ok(()) }
/// }
///
/// fn escape_request<X: ExecuteBlock<Code = ()>>(
///     cache: &mut DispatchCache<()>,
///     mem: &mut OtherMemory,
///     cpu: &mut CpuState,
///     monitor: &mut ExclusiveMonitor,
///     exec: &mut X,
///     controls: Controls<'_>,
/// ) {
///     let mut escaped: Option<MarkCodePageRequest<'_>> = None;
///     cache.with_inline_session(mem, |session| {
///         let ctl = Controls {
///             control: controls.control,
///             tenure: &mut *controls.tenure,
///         };
///         match session.run_controlled(cpu, monitor, exec, BlockLimits::default(), 1, ctl) {
///             SessionRun::MarkCodePage { request, .. } => {
///                 escaped = Some(request);
///                 InlineSessionStep::Done(())
///             }
///             SessionRun::Finished(_) => InlineSessionStep::Done(()),
///         }
///     });
///     let _ = escaped;
/// }
/// ```
///
/// Nor can a request minted inside one live session be replayed into a nested
/// session over another memory owner, or copied for reuse:
///
/// ```compile_fail,E0382
/// #![forbid(unsafe_code)]
/// use carrick_softcpu_aarch64::dispatch::MarkCodePageRequest;
///
/// fn duplicate<'r>(req: MarkCodePageRequest<'r>) -> (MarkCodePageRequest<'r>, MarkCodePageRequest<'r>) {
///     (req, req)
/// }
/// ```
///
/// ```compile_fail,E0521
/// #![forbid(unsafe_code)]
/// use carrick_softcpu_aarch64::dispatch::{
///     DispatchCache, InlineSessionStep, MarkCodePageRequest,
/// };
/// use carrick_softcpu_aarch64::handler::{GuestMemory, MemoryFault};
/// use carrick_softcpu_aarch64::state::VirtualAddress;
///
/// struct OtherMemory;
/// impl GuestMemory for OtherMemory {
///     fn read(&mut self, _: VirtualAddress, _: &mut [u8]) -> Result<(), MemoryFault> { Ok(()) }
///     fn write(&mut self, _: VirtualAddress, _: &[u8]) -> Result<(), MemoryFault> { Ok(()) }
/// }
///
/// fn escape_and_replay_nested<'outer>(
///     cache1: &mut DispatchCache<()>,
///     mem1: &mut OtherMemory,
///     cache2: &mut DispatchCache<()>,
///     mem2: &mut OtherMemory,
///     make_req: impl FnOnce() -> MarkCodePageRequest<'outer>,
/// ) {
///     let mut pending = Some(make_req());
///     cache1.with_inline_session(mem1, |_| {
///         cache2.with_inline_session(mem2, |_| {
///             if let Some(req) = pending.take() {
///                 InlineSessionStep::MarkCodePage(req)
///             } else {
///                 InlineSessionStep::Done(())
///             }
///         });
///         InlineSessionStep::Done(())
///     });
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct MarkCodePageRequest<'run> {
    frame: FrameGpa,
    _brand: core::marker::PhantomData<fn(&'run ()) -> &'run ()>,
}

impl<'run> MarkCodePageRequest<'run> {
    const fn new(frame: FrameGpa) -> Self {
        Self {
            frame,
            _brand: core::marker::PhantomData,
        }
    }
}

/// Outcome of one [`InlineRunSession::run_controlled`] call inside
/// [`DispatchCache::with_inline_session`].
pub enum SessionRun<'run, E> {
    /// Execution paused before a cold block on an untracked code page; return
    /// [`InlineSessionStep::MarkCodePage`] so [`DispatchCache::with_inline_session`]
    /// exits `enter_inline_run` (dropping and flushing all inline TLB leases),
    /// calls `GuestMemory::mark_code_page`, and re-enters the closure.
    MarkCodePage {
        request: MarkCodePageRequest<'run>,
        blocks: u64,
        work: RunWork,
    },
    /// The bounded run step completed normally.
    Finished(Report<E>),
}

/// Control decision returned by the closure passed to
/// [`DispatchCache::with_inline_session`].
pub enum InlineSessionStep<'run, R> {
    /// Exit the rank-2 inline-memory lease, mark the requested code page after
    /// all inline TLB leases drop and flush, then re-enter the closure.
    MarkCodePage(MarkCodePageRequest<'run>),
    /// End the inline-memory session, dropping and flushing all inline TLB
    /// leases, and return `R`.
    Done(R),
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

/// Active rank-2 inline-memory session entered through
/// [`DispatchCache::with_inline_session`].
///
/// Holds exclusively leased EL0/EL1 inline TLB banks whose backing lifetime
/// `'run` is universally quantified (`for<'run>`), paired privately with
/// `&mut dyn InlineRunMemory<'run>`. Because `InlineRunMemory<'run>` exposes no
/// `mark_code_page`, unmap, or permission-downgrade operations and the closure
/// cannot escape the `&mut InlineRunSession` reference, every borrowed inline
/// pointer stays valid for `'run` and is unconditionally flushed on exit or
/// unwind.
///
/// External callers cannot construct an `InlineRunSession` directly:
///
/// ```compile_fail,E0451
/// use carrick_softcpu_aarch64::dispatch::InlineRunSession;
/// fn forge<'c, 'a, 'run>() -> InlineRunSession<'c, 'a, 'run, ()> {
///     InlineRunSession {
///         inline_banks: todo!(),
///         inline_pool: todo!(),
///         state: todo!(),
///         memory: todo!(),
///         tried_mark_frame: None,
///     }
/// }
/// ```
///
/// Nor can an external caller access the underlying `memory` from a session:
///
/// ```compile_fail,E0599
/// use carrick_softcpu_aarch64::dispatch::InlineRunSession;
/// fn steal(session: &mut InlineRunSession<'_, '_, '_, ()>) {
///     let _ = session.memory();
/// }
/// ```
pub struct InlineRunSession<'c, 'a, 'run, C> {
    // Declared before `memory` so all pooled EL0/EL1 RAII inline TLB leases
    // drop and flush every borrowed host pointer before the rank-2 run view is
    // released (including on unwind).
    inline_banks: [[InlineBankLease<'c, 'run>; 2]; A64_REGIME_SLOTS],
    inline_pool: InlineBankPoolState,
    state: &'c mut DispatchState<C>,
    memory: &'a mut (dyn InlineRunMemory<'run> + 'a),
    tried_mark_frame: Option<FrameGpa>,
}

/// Compiled code, stage-1 [`PhysicalTlb`], EL0/EL1 inline TLB storage, and
/// shared [`RegimeChainState`] kept across [`run_controlled`] calls and
/// [`Self::with_inline_session`] quanta.
///
/// Code, stage-1 translations, and native chain links persist across quanta and
/// clean provider exits only while `GuestMemory::code_cache_domain`, non-zero
/// `code_epoch`, and non-zero `tlb_generation` match; any domain, code-epoch,
/// or TLB-generation change invalidates immediately, and `0` fails closed.
///
/// While [`Self::with_inline_session`] is active, the underlying `GuestMemory`
/// is exclusively borrowed inside `enter_inline_run`, so mutating or dropping
/// `memory` inside the closure is rejected at compile time:
///
/// ```compile_fail,E0499
/// #![forbid(unsafe_code)]
/// use carrick_guest_arch::FrameGpa;
/// use carrick_softcpu_aarch64::dispatch::{
///     AARCH64_RESIDENCY, DispatchCache, InlineSessionStep,
/// };
/// use carrick_softcpu_aarch64::handler::{GuestMemory, MemoryFault};
/// use carrick_softcpu_aarch64::state::VirtualAddress;
///
/// struct DummyMem;
/// impl GuestMemory for DummyMem {
///     fn read(&mut self, _: VirtualAddress, _: &mut [u8]) -> Result<(), MemoryFault> { Ok(()) }
///     fn write(&mut self, _: VirtualAddress, _: &[u8]) -> Result<(), MemoryFault> { Ok(()) }
/// }
///
/// let mut cache = DispatchCache::<()>::new(AARCH64_RESIDENCY);
/// let mut mem = DummyMem;
/// cache.with_inline_session(&mut mem, |_session| {
///     let _ = mem.mark_code_page(FrameGpa::new(0x1000));
///     InlineSessionStep::Done(())
/// });
/// ```
///
/// Dropping `memory` while inside `with_inline_session` is also rejected at
/// compile time:
///
/// ```compile_fail,E0505
/// #![forbid(unsafe_code)]
/// use carrick_softcpu_aarch64::dispatch::{
///     AARCH64_RESIDENCY, DispatchCache, InlineSessionStep,
/// };
/// use carrick_softcpu_aarch64::handler::{GuestMemory, MemoryFault};
/// use carrick_softcpu_aarch64::state::VirtualAddress;
///
/// struct DummyMem;
/// impl GuestMemory for DummyMem {
///     fn read(&mut self, _: VirtualAddress, _: &mut [u8]) -> Result<(), MemoryFault> { Ok(()) }
///     fn write(&mut self, _: VirtualAddress, _: &[u8]) -> Result<(), MemoryFault> { Ok(()) }
/// }
///
/// let mut cache = DispatchCache::<()>::new(AARCH64_RESIDENCY);
/// let mut mem = DummyMem;
/// cache.with_inline_session(&mut mem, |_session| {
///     drop(mem);
///     InlineSessionStep::Done(())
/// });
/// ```
pub struct DispatchCache<C> {
    state: DispatchState<C>,
    /// Pooled `[regime_slot][el1]` direct-mapped inline RAM banks so up to 4
    /// active ASIDs × EL0/EL1 (`SVC`/`ERET`) keep their hot pages resident.
    inline_banks: [[InlineBankStorage; 2]; A64_REGIME_SLOTS],
}

impl<C> Default for DispatchCache<C> {
    fn default() -> Self {
        Self::new(AARCH64_RESIDENCY)
    }
}

impl<C> DispatchCache<C> {
    pub fn new(budget: ResidencyBudget) -> Self {
        Self {
            state: DispatchState {
                context: None,
                blocks: BlockCache::new(budget),
                memory_exits: MemoryExitCensus::with_sites(),
                tlb: PhysicalTlb::default(),
                tlb_epoch: None,
                chain_state: RegimeChainState::new(VaMatch::Low56),
            },
            inline_banks: core::array::from_fn(|_| {
                [InlineBankStorage::new(), InlineBankStorage::new()]
            }),
        }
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

    /// Memory-exit breakdown accumulated across runs sharing this cache.
    #[must_use]
    pub fn memory_exit_census(&self) -> &MemoryExitCensus {
        &self.state.memory_exits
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

    /// Enter a rank-2 inline-memory session over `memory`, keeping pooled
    /// EL0/EL1 inline TLB leases alive across repeated
    /// [`InlineRunSession::run_controlled`] quanta while automatically dropping
    /// and flushing all inline leases before invoking
    /// `GuestMemory::mark_code_page` on [`InlineSessionStep::MarkCodePage`].
    pub fn with_inline_session<M, R>(
        &mut self,
        memory: &mut M,
        mut f: impl for<'s, 'a, 'run> FnMut(
            &'s mut InlineRunSession<'_, 'a, 'run, C>,
        ) -> InlineSessionStep<'run, R>,
    ) -> R
    where
        M: GuestMemory,
    {
        enum ResolvedStep<R> {
            MarkCodePage(FrameGpa),
            Done(R),
        }

        let mut tried_mark_frame: Option<FrameGpa> = None;
        let mut read_code_reload = [[false; 2]; A64_REGIME_SLOTS];
        let mut write_code_reload = [[false; 2]; A64_REGIME_SLOTS];
        let mut inline_pool = InlineBankPoolState::default();
        loop {
            let state = &mut self.state;
            let [[s0_0, s0_1], [s1_0, s1_1], [s2_0, s2_1], [s3_0, s3_1]] = &mut self.inline_banks;
            let (step, next_read_reload, next_write_reload, next_pool) =
                memory.enter_inline_run(|run_mem| {
                    let mut session = InlineRunSession {
                        inline_banks: [
                            [
                                s0_0.lease(read_code_reload[0][0], write_code_reload[0][0]),
                                s0_1.lease(read_code_reload[0][1], write_code_reload[0][1]),
                            ],
                            [
                                s1_0.lease(read_code_reload[1][0], write_code_reload[1][0]),
                                s1_1.lease(read_code_reload[1][1], write_code_reload[1][1]),
                            ],
                            [
                                s2_0.lease(read_code_reload[2][0], write_code_reload[2][0]),
                                s2_1.lease(read_code_reload[2][1], write_code_reload[2][1]),
                            ],
                            [
                                s3_0.lease(read_code_reload[3][0], write_code_reload[3][0]),
                                s3_1.lease(read_code_reload[3][1], write_code_reload[3][1]),
                            ],
                        ],
                        inline_pool,
                        state,
                        memory: run_mem,
                        tried_mark_frame,
                    };
                    let step = match f(&mut session) {
                        InlineSessionStep::Done(value) => ResolvedStep::Done(value),
                        InlineSessionStep::MarkCodePage(request) => {
                            ResolvedStep::MarkCodePage(request.frame)
                        }
                    };
                    let r_occ = core::array::from_fn(|slot| {
                        [
                            !session.inline_banks[slot][0].read.is_empty()
                                || *session.inline_banks[slot][0].read_flushed_by_code_page,
                            !session.inline_banks[slot][1].read.is_empty()
                                || *session.inline_banks[slot][1].read_flushed_by_code_page,
                        ]
                    });
                    let w_occ = core::array::from_fn(|slot| {
                        [
                            !session.inline_banks[slot][0].write.is_empty()
                                || *session.inline_banks[slot][0].write_flushed_by_code_page,
                            !session.inline_banks[slot][1].write.is_empty()
                                || *session.inline_banks[slot][1].write_flushed_by_code_page,
                        ]
                    });
                    let next_pool = session.inline_pool;
                    drop(session);
                    (step, r_occ, w_occ, next_pool)
                });
            match step {
                ResolvedStep::Done(value) => return value,
                ResolvedStep::MarkCodePage(frame) => {
                    // All pooled EL0/EL1 read and write inline TLB leases
                    // dropped and flushed when `enter_inline_run` returned;
                    // `memory` is mutably owned again. Always record
                    // `tried_mark_frame` so a provider whose `code_generation`
                    // stays `None` cannot livelock.
                    let _ = memory.mark_code_page(frame);
                    tried_mark_frame = Some(frame);
                    read_code_reload = next_read_reload;
                    write_code_reload = next_write_reload;
                    inline_pool = next_pool;
                }
            }
        }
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
    inner: &'a mut (dyn InlineRunMemory<'run> + 'a),
    walks: u64,
    retain_stage1: bool,
    inline_memory: bool,
    tlb: &'a mut PhysicalTlb<Stage1Registers, PermissionMode, Stage1MemoryType, A64_REGIME_SLOTS>,
    code_writes: Option<Vec<FrameGpa>>,
    code_write_failed: bool,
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
            // Preserve `*bank.{read,write}_flushed_by_code_page` on initial
            // empty-bank entry (`bank.regime.is_none()`) so cross-bank
            // `MarkCodePage` reloads classify accurately; flush on any real
            // permission-mode switch (`Some(prev) != Some(key)`).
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
    ) -> BlockMemory<'_> {
        if !self.inline_memory || !mmu::enabled(cpu) {
            return BlockMemory::empty();
        }
        let (slot, idx) = self.sync_inline_regime(cpu);
        let bank = &self.inline_banks[slot][idx];
        BlockMemory::new(
            Some(bank.read.view()),
            (allow_write && !monitor.is_open() && !monitor.whole_window).then(|| bank.write.view()),
        )
    }

    fn translate_stage1_with_leaf_and_type(
        &mut self,
        cpu: &CpuState,
        va: GuestVa,
        access: LeafAccess,
        class: AccessClass,
    ) -> Result<(Gpa, Stage1MemoryType, u8), Stage1Error> {
        let mode = PermissionMode::for_access(cpu, access, class);
        let (pa, mem_type, leaf_shift) = if self.retain_stage1 {
            if let Some((pa, mem_type, shift)) =
                self.tlb
                    .probe_with_leaf(Stage1Registers::for_cpu(cpu), va, access, mode)
            {
                (pa, mem_type, shift)
            } else {
                let leaf = mmu::walk(cpu, self, va.raw(), access, class)?;
                let pa = Gpa::from_frame_gpa(leaf.output());
                let mem_type = Stage1MemoryType::from_mair(cpu.el1.mair.0, leaf.attr_index());
                let shift = mmu::leaf_shift(leaf.level());
                let _ =
                    self.tlb
                        .fill_with_leaf(va, access, mode, pa, mem_type, shift, leaf.global());
                (pa, mem_type, shift)
            }
        } else {
            let leaf = mmu::walk(cpu, self, va.raw(), access, class)?;
            (
                Gpa::from_frame_gpa(leaf.output()),
                Stage1MemoryType::from_mair(cpu.el1.mair.0, leaf.attr_index()),
                mmu::leaf_shift(leaf.level()),
            )
        };
        // Normal-only invariant: Device pages (`MAIR` `attr & 0xf0 == 0`) NEVER
        // enter `SoftTlbPlane`, so every Device access (including unaligned
        // loads/stores and `DC ZVA`) takes `handler.rs` and enforces Alignment.
        if self.inline_memory && class == AccessClass::Ordinary && mem_type.is_normal() {
            let (slot, idx) = self.sync_inline_regime(cpu);
            let va_page = GuestVa::new(va.raw() & !(CODE_PAGE_BYTES - 1));
            let frame = FrameGpa::new(pa.raw() & !(CODE_PAGE_BYTES - 1));
            match access {
                LeafAccess::Read => {
                    if let Some(page) = self.inner.inline_ram_page_for_run(frame, false)
                        && self.inline_banks[slot][idx]
                            .read
                            .install_pinned_with_leaf_shift(va_page, page, leaf_shift)
                            .is_some()
                    {
                        *self.inline_banks[slot][idx].read_flushed_by_code_page = false;
                    }
                }
                LeafAccess::Write => {
                    if let Some(page) = self.inner.inline_ram_page_for_run(frame, true)
                        && self.inline_banks[slot][idx]
                            .write
                            .install_pinned_with_leaf_shift(va_page, page, leaf_shift)
                            .is_some()
                    {
                        *self.inline_banks[slot][idx].write_flushed_by_code_page = false;
                    }
                }
                LeafAccess::Execute => {}
            }
        }
        Ok((pa, mem_type, leaf_shift))
    }

    fn translate_stage1_with_leaf(
        &mut self,
        cpu: &CpuState,
        va: GuestVa,
        access: LeafAccess,
        class: AccessClass,
    ) -> Result<(Gpa, u8), Stage1Error> {
        self.translate_stage1_with_leaf_and_type(cpu, va, access, class)
            .map(|(pa, _, shift)| (pa, shift))
    }

    fn record_code_write_range(&mut self, address: VirtualAddress, len: usize) {
        if let Some(frames) = &mut self.code_writes
            && len > 0
            && let Some(last) = address.0.checked_add(len as u64 - 1)
        {
            // Only tracked pages can have links. Notify after the owner has
            // handled the write and while no emitted code is running.
            let first = address.0 & !(CODE_PAGE_BYTES - 1);
            let last = last & !(CODE_PAGE_BYTES - 1);
            frames.extend(
                (first..=last)
                    .step_by(CODE_PAGE_BYTES as usize)
                    .map(FrameGpa::new)
                    .filter(|frame| self.inner.code_generation(*frame).is_some()),
            );
        }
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
        self.record_code_write_range(address, bytes.len());
        let result = self.inner.write(address, bytes);
        self.code_write_failed |= result.is_err();
        result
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
        self.record_code_write_range(address, width.bytes());
        let result = self.inner.atomic_store(address, width, value, ordering);
        self.code_write_failed |= result.is_err();
        result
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
        self.record_code_write_range(address, width.bytes());
        let result = self
            .inner
            .atomic_compare_exchange_value(address, width, expected, desired, success, failure);
        self.code_write_failed |= result.is_err();
        result
    }

    fn atomic_rmw(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        op: AtomicRmwOp,
        operand: u64,
        ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        self.record_code_write_range(address, width.bytes());
        let result = self.inner.atomic_rmw(address, width, op, operand, ordering);
        self.code_write_failed |= result.is_err();
        result
    }

    fn exclusive_load(
        &mut self,
        address: VirtualAddress,
        shape: ExclusiveShape,
        ordering: AtomicOrdering,
    ) -> Result<(ExclusiveValue, ExclusiveToken), MemoryFault> {
        self.inner.exclusive_load(address, shape, ordering)
    }

    fn exclusive_store(
        &mut self,
        address: VirtualAddress,
        token: ExclusiveToken,
        shape: ExclusiveShape,
        value: ExclusiveValue,
        ordering: AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        self.record_code_write_range(address, shape.bytes());
        let result = self
            .inner
            .exclusive_store(address, token, shape, value, ordering);
        self.code_write_failed |= result.is_err();
        result
    }

    fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
        self.inner.code_generation(frame)
    }

    fn invalidate_code_frame(&mut self, frame: FrameGpa) -> Result<bool, MemoryFault> {
        let result = self.inner.invalidate_code_frame(frame);
        self.code_write_failed |= result.is_err();
        result
    }

    fn translate_stage1_with_type(
        &mut self,
        cpu: &CpuState,
        va: GuestVa,
        access: LeafAccess,
        class: AccessClass,
    ) -> Result<(Gpa, Stage1MemoryType), Stage1Error> {
        self.translate_stage1_with_leaf_and_type(cpu, va, access, class)
            .map(|(pa, mem_type, _)| (pa, mem_type))
    }

    fn record_stage1_walk(&mut self) {
        self.walks += 1;
        self.inner.record_stage1_walk();
    }
}

/// Run at most `budget` blocks from `cpu.pc`.
pub fn run<X: ExecuteBlock>(
    cpu: &mut CpuState,
    monitor: &mut ExclusiveMonitor,
    memory: &mut impl GuestMemory,
    executor: &mut X,
    limits: BlockLimits,
    budget: u64,
) -> Report<X::Error> {
    // A plain run keeps code only for its own duration.
    let mut cache = DispatchCache::new(AARCH64_RESIDENCY);
    run_with_cache(
        cpu, monitor, memory, executor, limits, budget, None, &mut cache,
    )
}

/// The requests a controlled run services, and its tenure of what it holds.
pub struct Controls<'a> {
    pub control: &'a RunControl,
    pub tenure: &'a mut Tenure,
}

/// Like [`run`], with asynchronous requests serviced at block boundaries,
/// and a hand-off served when `controls.tenure` makes it due.
/// `cache` carries compiled code, persistent `PhysicalTlb`, and `ChainState`
/// from one call to the next when the memory owner supplies a domain and
/// non-zero `code_epoch`/`tlb_generation`.
#[allow(clippy::too_many_arguments)]
pub fn run_controlled<X: ExecuteBlock>(
    cpu: &mut CpuState,
    monitor: &mut ExclusiveMonitor,
    memory: &mut impl GuestMemory,
    executor: &mut X,
    limits: BlockLimits,
    budget: u64,
    controls: Controls<'_>,
    cache: &mut DispatchCache<X::Code>,
) -> Report<X::Error> {
    run_with_cache(
        cpu,
        monitor,
        memory,
        executor,
        limits,
        budget,
        Some(controls),
        cache,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_with_cache<X: ExecuteBlock>(
    cpu: &mut CpuState,
    monitor: &mut ExclusiveMonitor,
    memory: &mut impl GuestMemory,
    executor: &mut X,
    limits: BlockLimits,
    budget: u64,
    mut controls: Option<Controls<'_>>,
    cache: &mut DispatchCache<X::Code>,
) -> Report<X::Error> {
    let mut remaining = budget;
    let mut total_blocks = 0u64;
    let mut total_work = RunWork::default();
    let initial_undefined = cpu.undefined_el0_deliveries;
    let mut resuming_mark_code = false;
    cache.with_inline_session(memory, |session| {
        match session.run_inner(
            cpu,
            monitor,
            executor,
            limits,
            remaining,
            controls.as_mut(),
            resuming_mark_code,
        ) {
            SessionRun::MarkCodePage {
                request,
                blocks,
                work,
            } => {
                total_blocks += blocks;
                remaining = remaining.saturating_sub(blocks);
                total_work.accumulate(work);
                resuming_mark_code = true;
                InlineSessionStep::MarkCodePage(request)
            }
            SessionRun::Finished(mut report) => {
                report.blocks += total_blocks;
                total_work.accumulate(report.work);
                report.work = total_work;
                report.undefined_el0_deliveries =
                    cpu.undefined_el0_deliveries.wrapping_sub(initial_undefined);
                InlineSessionStep::Done(report)
            }
        }
    })
}

impl<'run, C: CodeFootprint> InlineRunSession<'_, '_, 'run, C> {
    /// Run at most `budget` blocks inside this rank-2 inline-memory session,
    /// preserving EL0/EL1 inline TLB leases across `Stop::Budget` and
    /// `Stop::SgiSent` quanta.
    #[allow(clippy::too_many_arguments)]
    pub fn run_controlled<X: ExecuteBlock<Code = C>>(
        &mut self,
        cpu: &mut CpuState,
        monitor: &mut ExclusiveMonitor,
        executor: &mut X,
        limits: BlockLimits,
        budget: u64,
        mut controls: Controls<'_>,
    ) -> SessionRun<'run, X::Error> {
        self.run_inner(
            cpu,
            monitor,
            executor,
            limits,
            budget,
            Some(&mut controls),
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_inner<X: ExecuteBlock<Code = C>>(
        &mut self,
        cpu: &mut CpuState,
        monitor: &mut ExclusiveMonitor,
        executor: &mut X,
        limits: BlockLimits,
        budget: u64,
        controls: Option<&mut Controls<'_>>,
        resuming_mark_code: bool,
    ) -> SessionRun<'run, X::Error> {
        let (control, mut tenure) = match controls {
            Some(Controls { control, tenure }) => (Some(*control), Some(&mut **tenure)),
            None => (None, None),
        };
        let retain_blocks = executor.retain_blocks();
        let retain_stage1 = executor.retain_stage1() && self.memory.stage1_is_local();
        let chaining = retain_blocks && retain_stage1 && executor.chain_blocks();
        let inline_memory = retain_stage1 && executor.inline_memory();
        let native_atomics = inline_memory && executor.native_atomics();
        // The window whose write translation the last exit filled: a second
        // miss there means the page can't be lent, and takes the handler.
        let mut filled: Option<(ProgramCounter, u64)> = None;
        let mut blocks = 0;
        let mut work = RunWork::default();

        let persist_domain = self.memory.code_cache_domain();
        let context = if retain_blocks {
            persist_domain.map(|domain| CacheContext {
                domain,
                limits,
                chaining,
                inline_memory,
            })
        } else {
            None
        };
        if !resuming_mark_code && (context.is_none() || self.state.context != context) {
            if self.state.blocks.census().blocks > 0 {
                work.code_flushes += 1;
            }
            self.state.blocks.clear();
            self.state.tlb.invalidate();
            self.state.tlb_epoch = None;
            for bank in self.inline_banks.iter_mut().flatten() {
                bank.flush();
            }
            self.inline_pool.reset();
            if chaining && executor.unlink(None) {
                work.chain.record_link_drop(None);
            }
            self.state.chain_state.reset();
        }
        self.state.context = context;

        let entry_tlb_gen = self.memory.tlb_generation();
        let entry_code_epoch = self.memory.code_epoch();
        let can_persist = retain_stage1
            && persist_domain.is_some()
            && entry_tlb_gen != 0
            && (!chaining || entry_code_epoch != 0);

        if can_persist {
            let expected_epoch = persist_domain.map(|d| (d, entry_tlb_gen));
            if self.state.tlb_epoch != expected_epoch {
                self.state.tlb.invalidate();
                for bank in self.inline_banks.iter_mut().flatten() {
                    bank.flush();
                }
                self.inline_pool.reset();
                self.state.tlb_epoch = expected_epoch;
            }
        } else if !resuming_mark_code {
            self.state.tlb.invalidate();
            self.state.tlb_epoch = None;
            for bank in self.inline_banks.iter_mut().flatten() {
                bank.flush();
            }
            self.inline_pool.reset();
            if chaining && executor.unlink(None) {
                work.chain.record_link_drop(None);
            }
            self.state.chain_state.reset();
        }

        let initial_undefined = cpu.undefined_el0_deliveries;
        let tried_mark_frame = self.tried_mark_frame;

        let mut measured = MeasuredMemory {
            inline_banks: &mut self.inline_banks,
            inline_pool: &mut self.inline_pool,
            inner: self.memory,
            walks: 0,
            retain_stage1,
            inline_memory,
            tlb: &mut self.state.tlb,
            code_writes: chaining.then(Vec::new),
            code_write_failed: false,
        };
        let memory = &mut measured;
        let cache = &mut self.state.blocks;
        let chain_state = &mut self.state.chain_state;
        let tlb_epoch = &mut self.state.tlb_epoch;
        let memory_exits = &mut self.state.memory_exits;

        enum RunStep<E> {
            Done(Stop<E>),
            MarkCodePage(FrameGpa),
        }

        let step = loop {
            if blocks >= budget {
                break RunStep::Done(Stop::Budget);
            }
            if let Some(control) = control {
                // An SGI to another PE is owed to it now (12.2.21), not when this
                // launch ends: the next block waits until the provider routes it.
                if !cpu.sgi_writes.is_empty() {
                    break RunStep::Done(Stop::SgiSent);
                }
                if control.take(RunControl::KICK) {
                    break RunStep::Done(Stop::Kicked);
                }
                if control.take(RunControl::RESCHEDULE) {
                    break RunStep::Done(Stop::Reschedule);
                }
                if let Some(tenure) = tenure.as_deref_mut() {
                    match tenure.boundary(control.pending(RunControl::HANDOFF), monitor.is_open()) {
                        Boundary::HandOff if control.take(RunControl::HANDOFF) => {
                            break RunStep::Done(Stop::Handoff);
                        }
                        // A withheld hand-off keeps the request: a take-then-
                        // decline would lose the hand-off owed once the window
                        // closes (#3391's lost hand-off again).
                        Boundary::Withhold | Boundary::HandOff | Boundary::Run => {}
                    }
                }
            }
            // D1.13.4: an unmasked IRQ is taken at the next instruction
            // boundary, from the provider's line or the GIC CPU interface.
            if !cpu.pstate.daif.irq_masked()
                && (control.is_some_and(|control| control.take(RunControl::IRQ))
                    || cpu.irq_pending())
            {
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
            let (pa, fetch_leaf_shift) = match fetch_address_with_leaf(cpu, memory, cpu.pc) {
                Ok(found) => found,
                Err(Stage1Error::Abort(fault)) => match mmu::fault_exception(fault) {
                    Some(exception) => {
                        // A taken abort spends one budget step, so a vector that
                        // itself faults cannot spin without bound.
                        take_exception(cpu, exception);
                        blocks += 1;
                        if let Some(tenure) = tenure.as_deref_mut() {
                            tenure.ran_blocks(1);
                        }
                        continue;
                    }
                    None => break RunStep::Done(Stop::Fetch(VirtualAddress(cpu.pc.0))),
                },
                Err(_) => break RunStep::Done(Stop::Fetch(VirtualAddress(cpu.pc.0))),
            };
            let key = BlockKey::for_cpu(cpu);
            let mut active_handle = None;
            if chaining {
                let (domain, enabled, cur_code_epoch, cur_tlb_gen) = if can_persist {
                    let cur_code_epoch = memory.inner.code_epoch();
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
                    regime: key.registers,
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
            let frame = Gpa::new(pa.raw() & !(CODE_PAGE_BYTES - 1)).to_frame_gpa();
            let code = if retain_blocks {
                memory
                    .code_generation(frame)
                    .map(|generation| CodeIdentity { frame, generation })
            } else {
                None
            };
            let uncached;
            let key_hash = block_cache_l1_hash(cpu.pc.0, u64::from(key.el1));
            let cached = cache.get_hashed(&key, key_hash);
            let (resident, (block, executable)) = if let Some(resident) =
                cached.filter(|r| Some(r.identity) == code)
            {
                (Some(resident), resident.prepared())
            } else {
                if chaining
                    && !can_persist
                    && let Some(stale) = cached
                    && executor.unlink(Some(stale.identity.frame))
                {
                    work.chain.record_link_drop(Some(LinkDropCause::Code));
                }
                let Ok(first) = read_word(memory, pa) else {
                    break RunStep::Done(Stop::Fetch(VirtualAddress(cpu.pc.0)));
                };
                let mut fetched_whole_block = true;
                let inline_policy = InlineAccessPolicy::for_cpu(cpu, inline_memory, native_atomics);
                let guest =
                    split_block_for_run(cpu.pc, limits, cpu.pstate.el, inline_policy, |pc| {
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
                if retain_blocks
                    && fetched_whole_block
                    && memory.inner.code_generation(frame).is_none()
                    && tried_mark_frame != Some(frame)
                {
                    // Exit `enter_inline_run` so all EL0/EL1 RAII inline TLB
                    // leases drop and flush every borrowed host pointer BEFORE
                    // `mark_code_page` transitions `frame` from writable data
                    // to code-tracked.
                    break RunStep::MarkCodePage(frame);
                }
                work.decoded_blocks += 1;
                work.emitted_blocks += 1;
                let block = match emit_block_for_run(&guest, chaining) {
                    Ok(block) => block,
                    Err(error) => break RunStep::Done(Stop::Translate(error)),
                };
                let executable = match executor.prepare(&block) {
                    Ok(code) => code,
                    Err(error) => break RunStep::Done(Stop::Execute(error)),
                };
                let prepared = (block, executable);
                // The generation from before the fetch: one read now could
                // belong to words another CPU wrote since (#4397's bug 1).
                let tag = if retain_blocks && executor.late_code_tag() {
                    memory
                        .code_generation(frame)
                        .map(|generation| CodeIdentity { frame, generation })
                } else {
                    code
                };
                let identity = tag.filter(|_| fetched_whole_block);
                if let Some(identity) = identity {
                    let bytes = prepared.1.code_bytes();
                    let resident = cache.insert_hashed(
                        key,
                        key_hash,
                        Arc::new(ResidentBlock {
                            identity,
                            el1: key.el1,
                            prepared,
                        }),
                        bytes,
                    );
                    (Some(resident), resident.prepared())
                } else {
                    uncached = prepared;
                    (None, (&uncached.0, &uncached.1))
                }
            };
            if chaining
                && let Some(handle) = active_handle
                && let Some(resident) = resident
                && chain_state
                    .record_exec_page(handle, GuestVa::new(cpu.pc.0), fetch_leaf_shift)
                    .is_ok()
                && executor.link_block(resident)
            {
                work.chain.record_link_written();
            }
            work.dispatches += 1;
            // Every successor inherits these loans. The memory owner refuses
            // writable loans to all tracked code, including other linked pages.
            let chain_exit = chaining && !matches!(block.terminator(), Terminator::Handler(_));
            // The steps this launch was given, and whether the chain quantum
            // (not the run budget or the tenure) set them.
            let mut launch_steps = 1;
            let mut launch_quantum_bound = false;
            let inline_ram = if block.has_inline_memory()
                || (chain_exit && inline_memory && mmu::enabled(cpu))
            {
                // Only code-tracked blocks (`resident.is_some()`) allow inline
                // writes: `RunStep::MarkCodePage` already exited
                // `enter_inline_run` (dropping and flushing every inline write
                // lease before `mark_code_page`), and `inline_ram_page_for_run(..., true)`
                // refuses code-tracked frames.
                memory.inline_ram(cpu, resident.is_some(), monitor)
            } else {
                BlockMemory::default()
            };
            let result = if chain_exit {
                // A chained launch runs at least one block. It exits for a
                // hand-off request only where the next boundary would serve it:
                // not while the monitor withholds it (each exit would be one
                // more withheld boundary), and not before the quantum, which
                // instead bounds the launch to end where the quantum is met.
                let handoff = tenure
                    .as_deref()
                    .is_some_and(|tenure| tenure.may_hand_off(monitor.is_open()));
                let poll_mask = RunControl::KICK
                    | RunControl::RESCHEDULE
                    | if handoff { RunControl::HANDOFF } else { 0 }
                    | if cpu.pstate.daif.irq_masked() {
                        0
                    } else {
                        RunControl::IRQ
                    };
                let until_quantum =
                    tenure
                        .as_deref()
                        .map_or(u64::MAX, |tenure| match tenure.quantum_left() {
                            0 => u64::MAX,
                            left => left,
                        });
                let bound = launch_bound(budget - blocks, until_quantum, monitor.is_open());
                launch_quantum_bound = resident.is_some() && bound.quantum;
                launch_steps = if resident.is_some() { bound.steps } else { 1 };
                executor.execute_chain(
                    block,
                    executable,
                    cpu,
                    inline_ram,
                    ChainBudget {
                        steps: launch_steps,
                        pending: control.map(|control| &control.0),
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
                Err(e) => break RunStep::Done(Stop::Execute(e)),
            };
            blocks += 1 + result.preceding_blocks;
            if let Some(tenure) = tenure.as_deref_mut() {
                tenure.ran_blocks(1 + result.preceding_blocks);
            }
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
            let Some(exit) = block.exits().get(index).copied() else {
                break RunStep::Done(Stop::BadExit(index));
            };
            work.executed_blocks += 1;
            if launch_quantum_bound
                && !result.table_miss
                && result.preceding_blocks + 1 == launch_steps
                && matches!(exit, BlockExit::Continue(_) | BlockExit::Indirect)
            {
                work.quantum_exits += 1;
            }
            let instructions = block.guest().instructions().len() as u64;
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
                    work.retired_instructions += i.pc().0.wrapping_sub(block.guest().start().0) / 4;
                    if native_atomics
                        && !monitor.whole_window
                        && block.guest().window_at(i.pc())
                        && let crate::Instruction::AtomicTransfer(t) = i.instruction()
                    {
                        // The load didn't run. Lend its page for writing (the
                        // store-exclusive needs that) and run the window again.
                        monitor.clear();
                        let va = handler::operand(cpu, t.base);
                        let site = (i.pc(), va & !(CODE_PAGE_BYTES - 1));
                        if filled != Some(site)
                            && memory
                                .translate_stage1_with_type(
                                    cpu,
                                    GuestVa::new(va),
                                    LeafAccess::Write,
                                    AccessClass::Ordinary,
                                )
                                .is_ok()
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
                        let cause = classify_memory_exit(cpu.pstate.el, &i, memory, monitor);
                        record_memory_exit(memory_exits, cpu.pstate.el, &i, cause);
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
                        *tlb_epoch = persist_domain
                            .and_then(|d| (cur_tlb_gen != 0).then_some((d, cur_tlb_gen)));
                        if chaining {
                            let mask = chain_state.invalidate_all();
                            if unlink_executor_slots(executor, mask) {
                                work.chain.record_link_drop(Some(LinkDropCause::Tlb));
                            }
                        }
                    }
                    if let Some(frames) = &mut memory.code_writes {
                        let mut unlinked = false;
                        for frame in frames.drain(..) {
                            if executor.unlink(Some(frame)) {
                                work.chain.record_link_drop(Some(LinkDropCause::Code));
                                unlinked = true;
                            }
                        }
                        if core::mem::take(&mut memory.code_write_failed) && executor.unlink(None) {
                            work.chain.record_link_drop(Some(LinkDropCause::Code));
                            let _ = chain_state.invalidate_all();
                            unlinked = false;
                        }
                        if unlinked {
                            let new_code_epoch = memory.inner.code_epoch();
                            let _ = chain_state
                                .advance_code_epoch_checked(prev_code_epoch, new_code_epoch);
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
                                    let _ = chain_state.advance_code_epoch_checked(
                                        prev_code_epoch,
                                        new_code_epoch,
                                    );
                                }
                                Event::Tlbi(notice) => {
                                    work.tlb_invalidations += 1;
                                    match classify_tlbi(notice, cpu.el1.tcr.0) {
                                        TlbiScope::VaAsid {
                                            va,
                                            asid,
                                            broadcast,
                                        } => {
                                            let _ = memory
                                                .tlb
                                                .evict_va(va, VaMatch::Low56, |r| r.asid() == asid);
                                            memory.evict_inline_va(va);
                                            if chaining {
                                                // Invalidate EVERY pooled regime whose executable
                                                // tracker covers `va` (covering both ASID-local and
                                                // global `nG=0` code pages; 0 drops on data pages).
                                                let mask = chain_state.invalidate_va(va, |_| true);
                                                if unlink_executor_slots(executor, mask) {
                                                    work.chain
                                                        .record_link_drop(Some(LinkDropCause::Tlb));
                                                }
                                            }
                                            if broadcast {
                                                record_broadcast_tlbi(
                                                    memory,
                                                    executor,
                                                    chain_state,
                                                    tlb_epoch,
                                                    persist_domain,
                                                    chaining,
                                                    &mut work,
                                                );
                                            }
                                        }
                                        TlbiScope::VaAllAsid { va, broadcast } => {
                                            let _ =
                                                memory.tlb.evict_va(va, VaMatch::Low56, |_| true);
                                            memory.evict_inline_va(va);
                                            if chaining {
                                                let mask = chain_state.invalidate_va(va, |_| true);
                                                if unlink_executor_slots(executor, mask) {
                                                    work.chain
                                                        .record_link_drop(Some(LinkDropCause::Tlb));
                                                }
                                            }
                                            if broadcast {
                                                record_broadcast_tlbi(
                                                    memory,
                                                    executor,
                                                    chain_state,
                                                    tlb_epoch,
                                                    persist_domain,
                                                    chaining,
                                                    &mut work,
                                                );
                                            }
                                        }
                                        TlbiScope::Asid { asid, broadcast } => {
                                            let _ = memory
                                                .tlb
                                                .evict_non_global_where(|r| r.asid() == asid);
                                            memory.flush_inline_asid(asid);
                                            if chaining {
                                                let mask = chain_state
                                                    .invalidate_where(|r| r.asid() == asid);
                                                if unlink_executor_slots(executor, mask) {
                                                    work.chain
                                                        .record_link_drop(Some(LinkDropCause::Tlb));
                                                }
                                            }
                                            if broadcast {
                                                record_broadcast_tlbi(
                                                    memory,
                                                    executor,
                                                    chain_state,
                                                    tlb_epoch,
                                                    persist_domain,
                                                    chaining,
                                                    &mut work,
                                                );
                                            }
                                        }
                                        TlbiScope::Global => {
                                            memory.inner.record_tlbi();
                                            let new_tlb_gen = memory.inner.tlb_generation();
                                            let _ = chain_state.invalidate_all();
                                            if chaining && executor.unlink(None) {
                                                work.chain
                                                    .record_link_drop(Some(LinkDropCause::Tlb));
                                            }
                                            memory.tlb.invalidate();
                                            memory.flush_inline();
                                            *tlb_epoch = persist_domain.and_then(|d| {
                                                (new_tlb_gen != 0).then_some((d, new_tlb_gen))
                                            });
                                        }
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
                                break RunStep::Done(Stop::Event {
                                    instruction: i,
                                    event,
                                });
                            }
                        }
                    }
                }
            }
        };

        work.stage1_walks = measured.walks;
        let end_tlb_gen = measured.inner.tlb_generation();
        let end_code_epoch = measured.inner.code_epoch();
        drop(measured);

        match step {
            RunStep::MarkCodePage(frame) => SessionRun::MarkCodePage {
                request: MarkCodePageRequest::new(frame),
                blocks,
                work,
            },
            RunStep::Done(stop) => {
                let end_persist = retain_stage1
                    && persist_domain.is_some()
                    && end_tlb_gen != 0
                    && (!chaining || end_code_epoch != 0);
                if !end_persist {
                    if chaining && executor.unlink(None) {
                        work.chain.record_link_drop(None);
                    }
                    self.state.chain_state.reset();
                    self.state.tlb.invalidate();
                    self.state.tlb_epoch = None;
                    for bank in self.inline_banks.iter_mut().flatten() {
                        bank.flush();
                    }
                    self.inline_pool.reset();
                }
                if context.is_none() {
                    // Without an inventory identity the code is not valid past this call.
                    self.state.context = None;
                    self.state.blocks.clear();
                }
                SessionRun::Finished(Report {
                    blocks,
                    work,
                    undefined_el0_deliveries: cpu
                        .undefined_el0_deliveries
                        .wrapping_sub(initial_undefined),
                    pc: cpu.pc,
                    stop,
                })
            }
        }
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
    use crate::state::{ExceptionLevel, StackSelect};
    use crate::translate::{BlockFrame, Terminator, frame};
    use crate::{
        AddSubtract, ArithmeticOperand, Branch, Condition, Instruction, MoveWideOperation,
    };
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

    impl ExecuteBlock for GuestSemantics {
        type Error = &'static str;
        type Code = ();
        fn prepare(&mut self, _: &TranslatedBlock) -> Result<(), Self::Error> {
            Ok(())
        }

        fn execute(
            &mut self,
            block: &TranslatedBlock,
            _: &(),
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
        fn prepare(&mut self, _: &TranslatedBlock) -> Result<(), ()> {
            Ok(())
        }
        fn execute(&mut self, b: &TranslatedBlock, _: &(), _: &mut CpuState) -> Result<usize, ()> {
            Ok(b.exits().len())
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
    impl GuestMemory for Flat {
        fn read(&mut self, a: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
            for (i, b) in bytes.iter_mut().enumerate() {
                *b = *self.0.get(&(a.0 + i as u64)).ok_or(MemoryFault {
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

    fn go<X: ExecuteBlock>(
        cpu: &mut CpuState,
        m: &mut Flat,
        x: &mut X,
        budget: u64,
    ) -> Report<X::Error> {
        run(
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
                memory_exits: 1,
                code_flushes: 0,
                tlb_invalidations: 0,
                quantum_exits: 0,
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

    /// #3935: every memory exit the dispatcher takes lands in the cache's
    /// shared slow-path census under its cause, privilege and site, so the
    /// census totals equal `RunWork::memory_exits` across runs that share
    /// one [`DispatchCache`].
    #[test]
    fn memory_exit_census_counts_each_exit_by_cause_privilege_and_site() {
        let mut m = Flat::default();
        // movz x1, #0; ldr x2, [x1]; ldadd x3, x4, [x1]; hvc #2
        m.code(ENTRY, &[0xd280_0001, 0xf940_0022, 0xf823_0024, 0xd400_0042]);
        m.code(0, &[42, 0]);
        let mut cache = DispatchCache::new(AARCH64_RESIDENCY);
        let mut total = 0;
        for _ in 0..3 {
            let control = RunControl::default();
            let mut tenure = Tenure::new(HandoffRule::DEFAULT);
            let r = run_controlled(
                &mut el1(),
                &mut ExclusiveMonitor::default(),
                &mut m,
                &mut GuestSemantics,
                BlockLimits::default(),
                10,
                Controls {
                    control: &control,
                    tenure: &mut tenure,
                },
                &mut cache,
            );
            total += r.work.memory_exits;
        }
        assert_eq!(total, 6);
        let census = cache.memory_exit_census();
        assert_eq!(census.total(), total);
        // Each exit sits under its own cause: the inline load without a
        // TLB, and the atomic add that always leaves translated code.
        let mut classes = census.by_class();
        classes.sort();
        let mut expected = [
            (Privilege::Kernel, MemoryExitCause::InlineNoTlb, 3),
            (Privilege::Kernel, MemoryExitCause::AtomicRmw, 3),
        ];
        expected.sort();
        assert_eq!(classes, expected);
        for cause in [MemoryExitCause::InlineNoTlb, MemoryExitCause::AtomicRmw] {
            assert_eq!(census.count(Privilege::User, cause), 0);
        }
        let mut sites: Vec<_> = census
            .top_sites(4)
            .iter()
            .map(|s| (s.privilege, s.class, s.pc, s.encoding, s.count))
            .collect();
        sites.sort();
        let mut expected = [
            (
                Privilege::Kernel,
                MemoryExitCause::InlineNoTlb,
                ENTRY + 4,
                0xf940_0022,
                3,
            ),
            (
                Privilege::Kernel,
                MemoryExitCause::AtomicRmw,
                ENTRY + 8,
                0xf823_0024,
                3,
            ),
        ];
        expected.sort();
        assert_eq!(sites, expected);
    }

    #[test]
    fn memory_exit_cause_table_matches_its_index() {
        for (i, cause) in MemoryExitCause::ALL.iter().enumerate() {
            assert_eq!(cause.index(), i, "{}", cause.name());
        }
        assert_eq!(
            MemoryExitCause::ALL.last().map(|c| c.index()),
            Some(MemoryExitCause::OtherMemory as usize)
        );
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
        // Masked LSE instruction. The EL1 vector executes an unrelated
        // provider exit, which must not affect the EL0 counter.
        memory.code(ENTRY, &[0xf821_0002]);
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

    /// #3392 item 2: a hand-off requested before the run starts is served
    /// only once the run has executed its quantum of blocks, `Q`, since it
    /// took what it holds: never before a block (two runs that ask each
    /// other would both stop before either ran), and not later.
    #[test]
    fn a_requested_hand_off_waits_for_the_quantum() {
        for q in [1_u64, 3] {
            let mut m = Flat::default();
            m.code(ENTRY, &[0x14000000]); // b . (self loop)
            let control = RunControl::default();
            control.request_handoff();
            let mut tenure = Tenure::new(HandoffRule {
                quantum: NonZeroU64::new(q).unwrap(),
                ..HandoffRule::DEFAULT
            });
            let r = run_controlled(
                &mut el1(),
                &mut ExclusiveMonitor::default(),
                &mut m,
                &mut GuestSemantics,
                BlockLimits::default(),
                10,
                Controls {
                    control: &control,
                    tenure: &mut tenure,
                },
                &mut DispatchCache::new(AARCH64_RESIDENCY),
            );
            assert_eq!(
                (r.stop, r.blocks),
                (Stop::Handoff, q),
                "Q = {q}: the hand-off waits for the run's quantum of blocks"
            );
        }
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
    fn isb_retires_and_starts_a_new_dispatch_at_the_next_word() {
        let mut m = Flat::default();
        m.code(ENTRY, &[0xd503_3fdf, 0xd400_0002]); // isb; hvc #0
        let r = go(&mut el1(), &mut m, &mut GuestSemantics, 2);
        assert_eq!((r.blocks, r.pc), (2, ProgramCounter(ENTRY + 8)));
        assert!(matches!(
            r.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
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
    fn production_el0_entry_trampoline_drops_to_el0_and_enters_lower_el_svc_vector() {
        use crate::state::{InterruptMasks, SavedPstate};
        let trampoline = carrick_mem::memory::el0_trampoline_bytes();
        let words: std::vec::Vec<u32> = trampoline
            .chunks_exact(4)
            .take(8)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .collect();
        let tramp_base = carrick_mem::memory::LINUX_EL0_TRAMPOLINE_BASE;
        let user_entry = 0x21_0120;
        let mut m = Flat::default();
        m.code(tramp_base, &words);
        // Unmodified EL0 SVC #0 at user entry.
        m.code(user_entry, &[0xd400_0001]);
        // Current-EL sync fault vector (hvc #3) vs Lower-EL sync vector (hvc #2).
        m.code(VBAR + 0x200, &[0xd400_0062]);
        m.code(VBAR + 0x400, &[0xd400_0042]);

        let mut cpu = el1();
        cpu.pc = ProgramCounter(tramp_base);
        cpu.pstate.daif = InterruptMasks::ALL;
        cpu.el1.elr = ProgramCounter(user_entry);
        // SPSR_EL1 = EL0t with DAIF masked (0x3c0), matching StagedCpu::initial_root.
        cpu.el1.spsr = SavedPstate(0x3c0);

        let r = go(&mut cpu, &mut m, &mut GuestSemantics, 16);
        let Stop::Event {
            instruction,
            event: Event::ProviderExit(exit),
        } = r.stop
        else {
            panic!("{r}");
        };
        assert_eq!(
            (instruction.pc().0, exit.immediate.value()),
            (VBAR + 0x400, 2),
            "expected lower-EL SVC vector (HVC #2), got ESR={:#x} ELR={:#x}: {r}",
            cpu.el1.esr.0,
            cpu.el1.elr.0
        );
        assert_eq!(cpu.el1.elr, ProgramCounter(user_entry + 4));
        assert_eq!(cpu.el1.esr.0, (0x15 << 26) | (1 << 25));
    }

    #[test]
    fn direct_mapped_inline_plane_retains_six_pages_and_flushes_on_regime_or_code_mark() {
        use carrick_softmmu::{InlineReadPage, InlineWritePage, SoftTlb};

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
                let idx = SoftTlb::index_for(va);
                let r_entry = read_lease.view().entry(idx);
                let w_entry = write_lease.view().entry(idx);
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
                assert!(!write_lease.view().entry(SoftTlb::index_for(va)).is_valid());
            }
            // Read plane remains intact until explicitly flushed.
            for i in 0..6u64 {
                let va = GuestVa::new(0x6000_170000 + i * CODE_PAGE_BYTES);
                assert!(read_lease.view().entry(SoftTlb::index_for(va)).is_valid());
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
    /// (The pinned `InlineRamPage` buggy-provider witness runs through
    /// production `run_controlled` in `carrick-softcpu-aarch64-host::memory::tests`.)
    #[test]
    fn inline_ram_slots_refuses_write_pointer_for_read_only_page() {
        use carrick_softmmu::{
            InlinePage, InlineReadTlbStorage, InlineWriteTlbStorage, SoftTlb, SoftTlbEntry,
        };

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
            read_lease
                .view()
                .entry(SoftTlb::index_for(ro_va))
                .is_valid(),
            "read-only loan should populate read plane"
        );
        assert_eq!(
            write_lease.install_inline_page_4k(ro_va, ro_loan),
            None,
            "InlineWriteLease must refuse InlinePage::Read"
        );
        assert_eq!(
            write_lease.view().entry(SoftTlb::index_for(ro_va)),
            SoftTlbEntry::INVALID,
            "read-only loan must never populate write plane"
        );
        assert!(write_lease.is_empty());

        assert!(
            write_lease
                .install_inline_page_4k(rw_va, InlinePage::read_write(&mut rw_buf))
                .is_some()
        );
        assert!(
            write_lease
                .view()
                .entry(SoftTlb::index_for(rw_va))
                .is_valid()
        );
    }

    #[test]
    fn measured_memory_refuses_write_tlb_when_monitor_open_or_uncached_and_flushes_on_code_mark() {
        use carrick_softmmu::{InlineReadPage, InlineWritePage, SoftTlb};

        struct CodeTrackMemory {
            code_frame: FrameGpa,
            code_marked: bool,
        }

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
            fn mark_code_page(&mut self, frame: FrameGpa) -> Option<CodeGeneration> {
                if frame == self.code_frame {
                    self.code_marked = true;
                }
                Some(CodeGeneration(1))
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
            [s0_0.lease(false, false), s0_1.lease(false, false)],
            [s1_0.lease(false, false), s1_1.lease(false, false)],
            [s2_0.lease(false, false), s2_1.lease(false, false)],
            [s3_0.lease(false, false), s3_1.lease(false, false)],
        ];
        let mut tlb = PhysicalTlb::default();
        let mut cpu = el1();
        cpu.el1.sctlr = crate::state::Sctlr(1); // MMU enabled

        let ro_va = GuestVa::new(0x10000);
        let rw_va = GuestVa::new(0x20000);
        let data_va = GuestVa::new(0x30000);
        let mut view = handler::UnpinnedRunView(&mut inner);
        let mut pool = InlineBankPoolState::default();
        let mut mm = MeasuredMemory {
            inline_banks: &mut bank_leases,
            inline_pool: &mut pool,
            inner: &mut view,
            walks: 0,
            retain_stage1: true,
            inline_memory: true,
            tlb: &mut tlb,
            code_writes: None,
            code_write_failed: false,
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
        let bm = mm.inline_ram(&cpu, true, &monitor);
        assert!(bm.read_tlb().is_some());
        assert!(bm.write_tlb().is_some());
        assert!(
            bm.write_tlb()
                .unwrap()
                .entry(SoftTlb::index_for(rw_va))
                .is_valid()
        );
        assert!(
            !bm.write_tlb()
                .unwrap()
                .entry(SoftTlb::index_for(ro_va))
                .is_valid()
        );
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
        let bm_open = mm.inline_ram(&cpu, true, &monitor);
        assert!(bm_open.read_tlb().is_some());
        assert!(bm_open.write_tlb().is_none());
        monitor.clear();
        // Negative witness 2: uncached block (`allow_write == false`) suppresses write plane.
        let bm_uncached = mm.inline_ram(&cpu, false, &monitor);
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
        use carrick_softmmu::{InlineReadPage, InlineWritePage, SoftTlb};

        let ro_buf = [0x11u8; CODE_PAGE_BYTES as usize];
        let mut rw_buf0 = [0x22u8; CODE_PAGE_BYTES as usize];
        let mut rw_buf1 = [0x33u8; CODE_PAGE_BYTES as usize];
        let ro_va = GuestVa::new(0x40000);
        let rw_va = GuestVa::new(0x50000);

        let mut banks = [InlineBankStorage::new(), InlineBankStorage::new()];
        {
            let [el0, el1] = &mut banks;
            let mut leases = [el0.lease(false, false), el1.lease(false, false)];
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
                assert!(bank.read.entry(SoftTlb::index_for(ro_va)).is_valid());
                assert!(bank.write.entry(SoftTlb::index_for(rw_va)).is_valid());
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
                !bank.read.entry_is_valid(SoftTlb::index_for(ro_va)),
                "read entry must be INVALID after lease drop"
            );
            assert!(
                !bank.write.entry_is_valid(SoftTlb::index_for(rw_va)),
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
        use carrick_softmmu::{InlineReadPage, InlineWritePage, SoftTlb, SoftTlbEntry};

        let ro_buf = [0x11u8; CODE_PAGE_BYTES as usize];
        let mut rw_bufs = [[0x22u8; CODE_PAGE_BYTES as usize]; 3];
        let ro_va = GuestVa::new(0x40000);
        let rw_va = GuestVa::new(0x50000);

        let mut bank_storages: [[InlineBankStorage; 2]; A64_REGIME_SLOTS] =
            core::array::from_fn(|_| [InlineBankStorage::new(), InlineBankStorage::new()]);
        let [[s0_0, s0_1], [s1_0, s1_1], [s2_0, s2_1], [s3_0, s3_1]] = &mut bank_storages;
        let mut bank_leases = [
            [s0_0.lease(false, false), s0_1.lease(false, false)],
            [s1_0.lease(false, false), s1_1.lease(false, false)],
            [s2_0.lease(false, false), s2_1.lease(false, false)],
            [s3_0.lease(false, false), s3_1.lease(false, false)],
        ];
        let mut tlb = PhysicalTlb::default();
        let mut flat = Flat::default();
        let monitor = ExclusiveMonitor::default();
        let mut view = handler::UnpinnedRunView(&mut flat);
        let mut pool = InlineBankPoolState::default();
        let mut mm = MeasuredMemory {
            inline_banks: &mut bank_leases,
            inline_pool: &mut pool,
            inner: &mut view,
            walks: 0,
            retain_stage1: true,
            inline_memory: true,
            tlb: &mut tlb,
            code_writes: None,
            code_write_failed: false,
        };

        let mut cpu = el1();
        cpu.el1.sctlr = crate::state::Sctlr(1);
        cpu.named.ttbr0 = crate::state::SystemValue(0x1000);
        let mut rw_iter = rw_bufs.iter_mut();

        let assert_el1_both_flushed =
            |mm: &mut MeasuredMemory<'_, '_, '_>, cpu: &CpuState, label: &str| {
                let bm = mm.inline_ram(cpu, true, &monitor);
                assert_eq!(
                    bm.read_tlb().unwrap().entry(SoftTlb::index_for(ro_va)),
                    SoftTlbEntry::INVALID,
                    "{label}: regime switch must expose empty inline read plane"
                );
                assert_eq!(
                    bm.write_tlb().unwrap().entry(SoftTlb::index_for(rw_va)),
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
        assert!(
            mm.inline_banks[slot0][1]
                .read
                .entry(SoftTlb::index_for(ro_va))
                .is_valid()
        );
        assert!(
            mm.inline_banks[slot0][1]
                .write
                .entry(SoftTlb::index_for(rw_va))
                .is_valid()
        );
        cpu.pstate.el = ExceptionLevel::El0;
        {
            let bm_el0 = mm.inline_ram(&cpu, true, &monitor);
            assert_eq!(
                bm_el0.read_tlb().unwrap().entry(SoftTlb::index_for(ro_va)),
                SoftTlbEntry::INVALID,
                "EL0 must never observe EL1's read bank entries"
            );
            assert_eq!(
                bm_el0.write_tlb().unwrap().entry(SoftTlb::index_for(rw_va)),
                SoftTlbEntry::INVALID,
                "EL0 must never observe EL1's write bank entries"
            );
        }
        cpu.pstate.el = ExceptionLevel::El1;
        {
            let bm_el1 = mm.inline_ram(&cpu, true, &monitor);
            assert!(
                bm_el1
                    .read_tlb()
                    .unwrap()
                    .entry(SoftTlb::index_for(ro_va))
                    .is_valid(),
                "EL1 read bank must stay resident across EL1 -> EL0 -> EL1 transitions"
            );
            assert!(
                bm_el1
                    .write_tlb()
                    .unwrap()
                    .entry(SoftTlb::index_for(rw_va))
                    .is_valid(),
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
            let bm_back = mm.inline_ram(&cpu, true, &monitor);
            assert!(
                bm_back
                    .read_tlb()
                    .unwrap()
                    .entry(SoftTlb::index_for(ro_va))
                    .is_valid(),
                "returning to prior ASID must retain its warm pooled inline read plane"
            );
            assert!(
                bm_back
                    .write_tlb()
                    .unwrap()
                    .entry(SoftTlb::index_for(rw_va))
                    .is_valid(),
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
        assert!(
            mm.inline_banks[slot1][1]
                .read
                .entry(SoftTlb::index_for(ro_va))
                .is_valid()
        );
        assert!(
            mm.inline_banks[slot1][1]
                .write
                .entry(SoftTlb::index_for(rw_va))
                .is_valid()
        );
        cpu.pstate.pan = !cpu.pstate.pan;
        assert_el1_both_flushed(&mut mm, &cpu, "PAN");
    }

    /// #4105 by-cause witness: when `with_inline_session` handles
    /// `InlineSessionStep::MarkCodePage`, all populated EL0/EL1 inline banks
    /// drop and flush BEFORE `memory.mark_code_page` runs, and upon re-entry
    /// previously-populated EL0 banks classify reloads as
    /// `InlineReadCodePageReload` / `InlineWriteCodePageReload` while
    /// previously-empty EL1 banks still classify cold fills as
    /// `InlineReadNoLoan` / `InlineWriteNoLoan`.
    #[test]
    fn code_page_activation_cross_bank_write_flush_classifies_reload_by_cause() {
        use carrick_softmmu::InlineReadPage;

        static EL0_RO: [u8; CODE_PAGE_BYTES as usize] = [0x11u8; CODE_PAGE_BYTES as usize];

        struct TwoCodeMemory {
            marked: std::collections::BTreeSet<FrameGpa>,
        }
        impl GuestMemory for TwoCodeMemory {
            fn read(&mut self, _: VirtualAddress, _: &mut [u8]) -> Result<(), MemoryFault> {
                Ok(())
            }
            fn write(&mut self, _: VirtualAddress, _: &[u8]) -> Result<(), MemoryFault> {
                Ok(())
            }
            fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
                self.marked.contains(&frame).then_some(CodeGeneration(1))
            }
            fn mark_code_page(&mut self, frame: FrameGpa) -> Option<CodeGeneration> {
                self.marked.insert(frame);
                Some(CodeGeneration(1))
            }
        }

        let mut mem = TwoCodeMemory {
            marked: std::collections::BTreeSet::new(),
        };
        let mut cache = DispatchCache::<()>::new(AARCH64_RESIDENCY);
        let monitor = ExclusiveMonitor::default();
        let ldr_insn =
            crate::translate::split_block(ProgramCounter(ENTRY), BlockLimits::default(), |_| {
                Some(0xf940_0144u32) // ldr x4, [x10]
            })
            .instructions()[0];
        let str_insn =
            crate::translate::split_block(ProgramCounter(ENTRY), BlockLimits::default(), |_| {
                Some(0xf900_0144u32) // str x4, [x10]
            })
            .instructions()[0];
        let vbar_frame = FrameGpa::new(0x8000);
        let mut phase = 0u8;
        cache.with_inline_session(&mut mem, |session| {
            let mm = MeasuredMemory {
                inline_banks: &mut session.inline_banks,
                inline_pool: &mut session.inline_pool,
                inner: session.memory,
                walks: 0,
                retain_stage1: true,
                inline_memory: true,
                tlb: &mut session.state.tlb,
                code_writes: None,
                code_write_failed: false,
            };
            if phase == 0 {
                assert_eq!(
                    classify_memory_exit(ExceptionLevel::El0, &ldr_insn, &mm, &monitor),
                    MemoryExitCause::InlineReadNoLoan
                );
                assert_eq!(
                    classify_memory_exit(ExceptionLevel::El0, &str_insn, &mm, &monitor),
                    MemoryExitCause::InlineWriteNoLoan
                );
                mm.inline_banks[0][0]
                    .read
                    .install_read_page_4k(GuestVa::new(0x2_1000), InlineReadPage::new(&EL0_RO))
                    .expect("install EL0 read");
                // Mark EL0 write bank as flushed by a prior code-page activation
                // to verify carry-forward across consecutive MarkCodePage exits.
                *mm.inline_banks[0][0].write_flushed_by_code_page = true;
                phase = 1;
                InlineSessionStep::MarkCodePage(MarkCodePageRequest::new(vbar_frame))
            } else {
                assert!(
                    mm.inline_banks[0][0].read.is_empty(),
                    "cross-bank MarkCodePage must drop and flush EL0 read bank"
                );
                assert!(
                    mm.inline_banks[0][0].write.is_empty(),
                    "cross-bank MarkCodePage must drop and flush EL0 write bank"
                );
                assert_eq!(
                    classify_memory_exit(ExceptionLevel::El0, &ldr_insn, &mm, &monitor),
                    MemoryExitCause::InlineReadCodePageReload,
                    "EL0 read reload after cross-bank MarkCodePage flush must classify as InlineReadCodePageReload"
                );
                assert_eq!(
                    classify_memory_exit(ExceptionLevel::El0, &str_insn, &mm, &monitor),
                    MemoryExitCause::InlineWriteCodePageReload,
                    "EL0 write reload after cross-bank MarkCodePage flush must classify as InlineWriteCodePageReload"
                );
                assert_eq!(
                    classify_memory_exit(ExceptionLevel::El1, &ldr_insn, &mm, &monitor),
                    MemoryExitCause::InlineReadNoLoan
                );
                assert_eq!(
                    classify_memory_exit(ExceptionLevel::El1, &str_insn, &mm, &monitor),
                    MemoryExitCause::InlineWriteNoLoan
                );
                InlineSessionStep::Done(())
            }
        });
        assert_eq!(phase, 1);
        assert!(mem.code_generation(vbar_frame).is_some());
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
        type Code = ();

        fn chain_blocks(&self) -> bool {
            true
        }

        fn link_block(&mut self, resident: &Arc<ResidentBlock<()>>) -> bool {
            self.linked.insert(resident.prepared().0.guest().start().0)
        }

        fn unlink(&mut self, _frame: Option<FrameGpa>) -> bool {
            let had = !self.linked.is_empty();
            self.linked.clear();
            had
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
            GuestSemantics.execute(block, code, cpu)
        }

        fn execute_chain(
            &mut self,
            block: &TranslatedBlock,
            code: &(),
            cpu: &mut CpuState,
            _memory: BlockMemory<'_>,
            budget: ChainBudget<'_>,
        ) -> Result<ChainExit<()>, Self::Error> {
            self.granted.push(budget.steps);
            let start = block.guest().start().0;
            let len = block.guest().instructions().len() as u64;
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
                let Some(crate::translate::BlockExit::Continue(target)) =
                    block.exits().get(exit).copied()
                else {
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
        fn mark_code_page(&mut self, _: FrameGpa) -> Option<CodeGeneration> {
            Some(CodeGeneration(1))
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
    const LDXR_X1_X0: u32 = 0xc85f_7c01;
    const EXCLUSIVE_DATA: u64 = 0x9000;

    /// #4171: with the exclusive monitor closed, a chained launch is bounded
    /// by the run budget and the tenure quantum, not by [`CHAIN_QUANTUM`]. A
    /// resident self loop runs `8 * CHAIN_QUANTUM + 3` blocks in one launch
    /// uncontrolled, and in two controlled launches (the first ends where the
    /// tenure quantum is met). Before #4171 each took one dispatch per chain
    /// quantum.
    #[test]
    fn a_closed_monitor_chain_runs_to_its_budget_in_one_launch() {
        const BUDGET: u64 = 8 * CHAIN_QUANTUM + 3;
        let mut mem = ChainFlat(Flat::default());
        mem.0.code(ENTRY, &SELF_LOOP);
        let mut exec = SelfLoopChain::new();
        let mut cpu = el1();
        let report = run(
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
            [BUDGET],
            "one launch, granted the whole budget"
        );
        assert_eq!((report.work.dispatches, report.work.quantum_exits), (1, 0));

        let mut exec = SelfLoopChain::new();
        let mut cpu = el1();
        let control = RunControl::default();
        let mut tenure = Tenure::new(HandoffRule::DEFAULT);
        let report = run_controlled(
            &mut cpu,
            &mut ExclusiveMonitor::default(),
            &mut mem,
            &mut exec,
            BlockLimits::default(),
            BUDGET,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut DispatchCache::new(AARCH64_RESIDENCY),
        );
        assert_eq!(report.stop, Stop::Budget);
        assert_eq!((report.blocks, xreg(&cpu, 5)), (BUDGET, BUDGET));
        let q = HandoffRule::DEFAULT_QUANTUM.get();
        assert_eq!(
            exec.granted,
            [q, BUDGET - q],
            "the tenure quantum, then the rest of the budget"
        );
        assert_eq!((report.work.dispatches, report.work.quantum_exits), (2, 0));
    }

    /// #4171: what bounds a closed-monitor launch granted the whole budget is
    /// the per-link poll. A kick, or an IRQ request with `PSTATE.I` clear,
    /// raised while the chain spins (as another thread's would be) ends the
    /// launch at its next link, and the dispatcher serves it there, exactly
    /// one block after it landed and far inside the budget.
    #[test]
    fn a_request_landing_mid_chain_ends_a_closed_monitor_launch_at_the_next_link() {
        const BUDGET: u64 = 1 << 20;
        const AT: u64 = 1000;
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
            let mut tenure = Tenure::new(HandoffRule {
                quantum: NonZeroU64::MIN,
                ..HandoffRule::DEFAULT
            });
            let report = run_controlled(
                &mut cpu,
                &mut ExclusiveMonitor::default(),
                &mut mem,
                &mut exec,
                BlockLimits::default(),
                BUDGET,
                Controls {
                    control: &control,
                    tenure: &mut tenure,
                },
                &mut DispatchCache::new(AARCH64_RESIDENCY),
            );
            assert_eq!(
                exec.granted,
                [1, BUDGET - 1],
                "the tenure quantum, then the whole budget"
            );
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

    /// #4171: while the exclusive monitor is open the launch does not poll a
    /// withheld hand-off, so [`CHAIN_QUANTUM`] still bounds it; the census
    /// counts each launch the quantum ended.
    #[test]
    fn an_open_monitor_chain_is_still_bounded_by_the_chain_quantum() {
        const LOOP: u64 = ENTRY + 4;
        let mut mem = ChainFlat(Flat::default());
        mem.0.code(ENTRY, &[LDXR_X1_X0]);
        mem.0.code(LOOP, &SELF_LOOP);
        mem.0
            .write(VirtualAddress(EXCLUSIVE_DATA), &[0; 8])
            .unwrap();
        let mut exec = SelfLoopChain::new();
        let mut cpu = el1();
        cpu.write_operand(
            crate::OperandRegister::Gpr(crate::Gpr::new(0).unwrap()),
            crate::state::RegisterValue(EXCLUSIVE_DATA),
        );
        let mut monitor = ExclusiveMonitor::default();
        let control = RunControl::default();
        let mut tenure = Tenure::new(HandoffRule {
            quantum: NonZeroU64::MIN,
            ..HandoffRule::DEFAULT
        });
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            BlockLimits::default(),
            1 + 4 * CHAIN_QUANTUM,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut DispatchCache::new(AARCH64_RESIDENCY),
        );
        assert_eq!(report.stop, Stop::Budget);
        assert!(monitor.is_open(), "no STXR closed the window");
        assert_eq!(xreg(&cpu, 5), 4 * CHAIN_QUANTUM);
        assert_eq!(exec.granted, [CHAIN_QUANTUM; 4]);
        assert_eq!(
            (report.work.dispatches, report.work.quantum_exits),
            (5, 3),
            "the LDXR, then four quantum launches; the last met the budget too"
        );
    }

    /// #4171 negative row: a hand-off withheld under an open monitor is still
    /// served within `cap` chain quanta. The window outlasts `cap` boundaries,
    /// so the hand-off is forced and the STXR never runs.
    #[test]
    fn a_withheld_hand_off_is_forced_within_cap_chain_quanta() {
        const LOOP: u64 = ENTRY + 4;
        let mut mem = ChainFlat(Flat::default());
        mem.0.code(ENTRY, &[LDXR_X1_X0]);
        mem.0.code(LOOP, &SELF_LOOP);
        mem.0
            .write(VirtualAddress(EXCLUSIVE_DATA), &[0; 8])
            .unwrap();
        let mut exec = SelfLoopChain::new();
        let mut cpu = el1();
        cpu.write_operand(
            crate::OperandRegister::Gpr(crate::Gpr::new(0).unwrap()),
            crate::state::RegisterValue(EXCLUSIVE_DATA),
        );
        let mut monitor = ExclusiveMonitor::default();
        let control = RunControl::default();
        control.request_handoff();
        let rule = HandoffRule {
            quantum: NonZeroU64::MIN,
            ..HandoffRule::DEFAULT
        };
        let mut tenure = Tenure::new(rule);
        let budget = 64 * CHAIN_QUANTUM;
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            BlockLimits::default(),
            budget,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut DispatchCache::new(AARCH64_RESIDENCY),
        );
        assert_eq!(report.stop, Stop::Handoff, "{report}");
        assert_eq!(tenure.withheld(), u64::from(rule.cap));
        let bound = rule.quantum.get() + u64::from(rule.cap) * CHAIN_QUANTUM;
        assert!(
            report.blocks <= bound,
            "the waiter waited {} blocks (bound Q + CAP * CHAIN_QUANTUM = {bound})",
            report.blocks
        );
        assert!(monitor.is_open(), "the forced hand-off cut the window");
        // The LDXR, `CAP - 1` withheld quantum launches, then the forced
        // launch, which stops after one block for the polled hand-off.
        assert_eq!(report.work.quantum_exits, u64::from(rule.cap) - 1);
        assert_eq!(
            report.blocks,
            1 + (u64::from(rule.cap) - 1) * CHAIN_QUANTUM + 1
        );
    }

    #[test]
    fn run_controlled_accounts_chain_table_hits_misses_links_and_drop_causes() {
        struct ChainRecording {
            linked: std::collections::BTreeSet<u64>,
        }

        impl ExecuteBlock for ChainRecording {
            type Error = &'static str;
            type Code = ();

            fn chain_blocks(&self) -> bool {
                true
            }

            fn link_block(&mut self, resident: &Arc<ResidentBlock<()>>) -> bool {
                self.linked.insert(resident.prepared().0.guest().start().0)
            }

            fn unlink(&mut self, _frame: Option<FrameGpa>) -> bool {
                let had = !self.linked.is_empty();
                self.linked.clear();
                had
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
                GuestSemantics.execute(block, code, cpu)
            }

            fn execute_chain(
                &mut self,
                block: &TranslatedBlock,
                code: &(),
                cpu: &mut CpuState,
                _memory: BlockMemory<'_>,
                budget: ChainBudget<'_>,
            ) -> Result<ChainExit<()>, Self::Error> {
                let exit = GuestSemantics.execute(block, code, cpu)?;
                let mut out = ChainExit::single(exit, cpu.pc);
                if let Some(crate::translate::BlockExit::Continue(target)) =
                    block.exits().get(exit).copied()
                {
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
            fn mark_code_page(&mut self, _: FrameGpa) -> Option<CodeGeneration> {
                Some(CodeGeneration(1))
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
        let mut cache = DispatchCache::new(AARCH64_RESIDENCY);
        let control = RunControl::default();
        let mut tenure = Tenure::new(HandoffRule::DEFAULT);
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut mem,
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

    /// #4078: soft-a64's resident code cache must hold at least 64K blocks
    /// (matching X86_RESIDENCY from #3863) so CPython's ~78k block working set
    /// does not thrash re-decoding millions of blocks.
    #[test]
    fn aarch64_residency_holds_64k_blocks_matching_x86() {
        assert!(
            AARCH64_RESIDENCY.blocks.get() >= 64 * 1024,
            "AARCH64_RESIDENCY must hold at least 64K blocks (got {})",
            AARCH64_RESIDENCY.blocks.get()
        );
    }

    /// #4078 Factor #1 AArch64 dispatcher witness: a 1,024-block working set
    /// executed through `run_controlled` with `retain_blocks = true` must hit
    /// the shared 4,096-entry `BlockCache` L1 index at >=75% in steady state
    /// (proves both 4K L1 capacity and full 12-bit hashing without `>> 56`
    /// truncation).
    #[test]
    fn dispatch_cache_l1_holds_1024_hot_blocks_without_thrashing() {
        struct DomainFlat {
            flat: Flat,
            domain: ExtentTableId,
        }
        impl GuestMemory for DomainFlat {
            fn read(&mut self, a: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
                self.flat.read(a, bytes)
            }
            fn write(&mut self, a: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
                self.flat.write(a, bytes)
            }
            fn code_cache_domain(&self) -> Option<ExtentTableId> {
                Some(self.domain)
            }
            fn code_generation(&self, _: FrameGpa) -> Option<CodeGeneration> {
                Some(CodeGeneration(1))
            }
            fn mark_code_page(&mut self, _: FrameGpa) -> Option<CodeGeneration> {
                Some(CodeGeneration(1))
            }
        }

        const BLOCKS: usize = 1024;
        const PASSES: u64 = 4;
        let table = carrick_softmmu::ExtentTable::new().expect("extent table");
        let mut mem = DomainFlat {
            flat: Flat::default(),
            domain: table.identity(),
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
        let mut cache = DispatchCache::new(AARCH64_RESIDENCY);
        let control = RunControl::default();
        let mut tenure = Tenure::new(HandoffRule::DEFAULT);
        // Warm pass (1 iteration).
        let warm = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut GuestSemantics,
            BlockLimits::default(),
            (BLOCKS as u64) * 4,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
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
        let steady_run = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut GuestSemantics,
            BlockLimits::default(),
            (BLOCKS as u64) * (PASSES + 2),
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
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
        use carrick_softmmu::{
            InlineRamPage, InlineReadPage, InlineWritePage, SoftTlb, SoftTlbEntry,
        };
        use core::sync::atomic::{AtomicU64, Ordering};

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

        impl<'run> InlineRunMemory<'run> for SpyRunView<'run> {
            fn read(&mut self, a: VirtualAddress, b: &mut [u8]) -> Result<(), MemoryFault> {
                self.0.flat.read(a, b)
            }
            fn write(&mut self, a: VirtualAddress, b: &[u8]) -> Result<(), MemoryFault> {
                self.0.flat.write(a, b)
            }
            fn inline_ram_page_for_run(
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
                    [el0.lease(false, false), el1.lease(false, false)]
                });
            let mut view = SpyRunView(&mut backing);
            let mut mm = MeasuredMemory {
                inline_banks: &mut bank_leases,
                inline_pool: &mut inline_pool,
                inner: &mut view,
                walks: 0,
                retain_stage1: true,
                inline_memory: true,
                tlb: &mut tlb,
                code_writes: None,
                code_write_failed: false,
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
            assert_eq!(
                (pa_r, ty_r),
                (Gpa::new(NORMAL_PA + 3), Stage1MemoryType::Normal)
            );
            let (pa_w, ty_w) = mm
                .translate_stage1_with_type(
                    &cpu,
                    GuestVa::new(NORMAL_VA + 5),
                    LeafAccess::Write,
                    AccessClass::Ordinary,
                )
                .expect("normal write walk");
            assert_eq!(
                (pa_w, ty_w),
                (Gpa::new(NORMAL_PA + 5), Stage1MemoryType::Normal)
            );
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
                (Gpa::new(DEVICE_PA + 3), Stage1MemoryType::Device)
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
                (Gpa::new(DEVICE_PA + 5), Stage1MemoryType::Device)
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
                (Gpa::new(DEVICE_PA + 9), Stage1MemoryType::Device),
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
                let bm = mm.inline_ram(&cpu, true, &monitor);
                assert_eq!(
                    bm.read_tlb()
                        .unwrap()
                        .entry(SoftTlb::index_for(GuestVa::new(NORMAL_VA))),
                    SoftTlbEntry::INVALID,
                    "MSR MAIR_EL1 change must flush stale Normal INLINE_READ_TLB loan"
                );
                assert_eq!(
                    bm.write_tlb()
                        .unwrap()
                        .entry(SoftTlb::index_for(GuestVa::new(NORMAL_VA))),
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
                (Gpa::new(NORMAL_PA + 3), Stage1MemoryType::Device)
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
    /// and a 4-level stage-1 page table backing so `run_controlled` exercises
    /// real `PhysicalTlb`, `ChainState`, and `TLBI`/`MSR TTBR0_EL1` paths on
    /// every host architecture (both x86_64 and arm64).
    struct Stage1PersistentMem {
        flat: Flat,
        domain: ExtentTableId,
        code_epoch: u64,
        tlb_generation: u64,
        tlbi_step: u64,
        code_gens: std::collections::BTreeMap<FrameGpa, u64>,
    }

    impl Stage1PersistentMem {
        fn new() -> Self {
            let table = carrick_softmmu::ExtentTable::new().expect("extent table");
            Self {
                flat: Flat::default(),
                domain: table.identity(),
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

    impl GuestMemory for Stage1PersistentMem {
        fn read(&mut self, a: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
            self.flat.read(a, bytes)
        }
        fn write(&mut self, a: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
            let frame = FrameGpa::new(a.0 & !0xfff);
            if let Some(code_gen) = self.code_gens.get_mut(&frame) {
                *code_gen += 1;
                self.code_epoch += 1;
            }
            self.flat.write(a, bytes)
        }
        fn stage1_is_local(&self) -> bool {
            true
        }
        fn code_cache_domain(&self) -> Option<ExtentTableId> {
            Some(self.domain)
        }
        fn code_epoch(&self) -> u64 {
            self.code_epoch
        }
        fn tlb_generation(&self) -> u64 {
            self.tlb_generation
        }
        fn record_tlbi(&mut self) {
            self.tlb_generation += self.tlbi_step;
        }
        fn mark_code_page(&mut self, frame: FrameGpa) -> Option<CodeGeneration> {
            let entry = self.code_gens.entry(frame).or_insert(1);
            Some(CodeGeneration(*entry))
        }
        fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
            self.code_gens.get(&frame).copied().map(CodeGeneration)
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
        type Code = ();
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
        fn link_block(&mut self, resident: &Arc<ResidentBlock<Self::Code>>) -> bool {
            let pc = resident.prepared().0.guest().start().0;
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
        fn prepare(&mut self, block: &TranslatedBlock) -> Result<Self::Code, Self::Error> {
            GuestSemantics.prepare(block)
        }
        fn execute(
            &mut self,
            block: &TranslatedBlock,
            code: &Self::Code,
            cpu: &mut CpuState,
        ) -> Result<usize, Self::Error> {
            GuestSemantics.execute(block, code, cpu)
        }
        fn execute_chain(
            &mut self,
            block: &TranslatedBlock,
            code: &Self::Code,
            cpu: &mut CpuState,
            memory: BlockMemory<'_>,
            budget: ChainBudget<'_>,
        ) -> Result<ChainExit<Self::Code>, Self::Error> {
            let exit = GuestSemantics.execute_with_memory(block, code, cpu, memory)?;
            let mut out = ChainExit::single(exit, cpu.pc);
            if let Some(BlockExit::Continue(target)) = block.exits().get(exit).copied() {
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
        let mut cache = DispatchCache::new(AARCH64_RESIDENCY);
        let control = RunControl::default();
        let mut tenure = Tenure::new(HandoffRule::DEFAULT);
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            BlockLimits::default(),
            2000,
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
        let r2 = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            BlockLimits::default(),
            200,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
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
        let r3 = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            BlockLimits::default(),
            200,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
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
        let mut cache = DispatchCache::new(AARCH64_RESIDENCY);
        let control = RunControl::default();
        let mut tenure = Tenure::new(HandoffRule::DEFAULT);
        let report = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            BlockLimits::default(),
            4000,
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
        let mut cache = DispatchCache::new(AARCH64_RESIDENCY);
        let control = RunControl::default();
        let mut tenure = Tenure::new(HandoffRule::DEFAULT);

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
                        cache: &mut DispatchCache<()>,
                        tenure: &mut Tenure| {
            let r = run_controlled(
                cpu,
                monitor,
                mem,
                exec,
                BlockLimits::default(),
                2000,
                Controls {
                    control: &control,
                    tenure,
                },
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
        let r = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
        assert_eq!(get_x(&cpu, 2), 0x111);
        assert_eq!(r.work.chain.link_drops(), 0);

        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (2u64 << 48) | ROOT_B);
        set_x(&mut cpu, 1, 4);
        let r = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
        assert_eq!(get_x(&cpu, 2), 0x111);
        assert_eq!(r.work.chain.link_drops(), 0);

        // Patch WORK_PA_SHARED via ALIAS_RW_VA in ASID 1 (NO TLBI, NO IC!).
        cpu.pc = ProgramCounter(TRAMP_VA + 0x40);
        set_x(&mut cpu, 10, (1u64 << 48) | ROOT_A);
        set_x(&mut cpu, 13, ALIAS_RW_VA);
        set_x(&mut cpu, 14, u64::from(movz_x2(0x222)));
        set_x(&mut cpu, 1, 1);
        let r_smc1 = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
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
        let _ = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
        assert_eq!(
            get_x(&cpu, 2),
            0x222,
            "ASID 2 must ALSO execute SMC patched via ALIAS_RW_VA in ASID 1"
        );

        // Re-warm ASID 1 at 0x222 so both ASID 1 and ASID 2 hold live links to global WORK_VA.
        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (1u64 << 48) | ROOT_A);
        set_x(&mut cpu, 1, 3);
        let _ = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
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
        let r_g1 = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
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
        let _ = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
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
        let _ = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
        assert_eq!(get_x(&cpu, 2), 0x444);

        mem.set_l3_leaf(ROOT_TTBR1, TTBR1_TARGET_VA, ng_leaf(TTBR1_TARGET_NEW_PA));
        cpu.pc = ProgramCounter(TTBR1_CODE_VA + 0x10);
        set_x(&mut cpu, 15, ttbr1_operand);
        set_x(&mut cpu, 1, 1);
        let r_ttbr1 = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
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
        let _ = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
        assert_eq!(get_x(&cpu, 2), 0x666);

        mem.write_u64(ROOT_A + 0x2000 + 8, l2_block(L2_NEW_PA));
        cpu.pc = ProgramCounter(TRAMP_VA + 0xa0);
        set_x(&mut cpu, 15, (1u64 << 48) | (L2_SUBPAGE_VA >> 12));
        set_x(&mut cpu, 1, 1);
        let r_2m = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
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
        let _ = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );

        // Warm ASID 1 (0x811) and ASID 2 (0x821).
        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (1u64 << 48) | ROOT_A);
        set_x(&mut cpu, 1, 3);
        let _ = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
        assert_eq!(get_x(&cpu, 2), 0x811);

        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (2u64 << 48) | ROOT_B);
        set_x(&mut cpu, 1, 3);
        let _ = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
        assert_eq!(get_x(&cpu, 2), 0x821);

        // Remap BOTH roots without bumping code_epoch, then issue `TLBI ASIDE1` for ASID 1 ONLY.
        mem.set_l3_leaf(ROOT_A, WORK_VA, ng_leaf(WORK_NG_A2));
        mem.set_l3_leaf(ROOT_B, WORK_VA, ng_leaf(WORK_NG_B2));
        cpu.pc = ProgramCounter(TRAMP_VA + 0xc0);
        set_x(&mut cpu, 15, 1u64 << 48); // ASID 1 only
        let r_aside = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
        assert!(
            r_aside.work.chain.link_drops_for(LinkDropCause::Tlb) >= 1,
            "TLBI ASIDE1 on ASID 1 must drop ASID 1 links"
        );

        // ASID 1 sees remapped 0x812; ASID 2 STILL runs warm cached 0x821 with 0 walks!
        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (1u64 << 48) | ROOT_A);
        set_x(&mut cpu, 1, 1);
        let _ = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
        assert_eq!(get_x(&cpu, 2), 0x812, "TLBI ASIDE1 must invalidate ASID 1");

        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (2u64 << 48) | ROOT_B);
        set_x(&mut cpu, 1, 1);
        let r_asid2_warm = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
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
        let r_vmall = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
        assert!(
            r_vmall.work.chain.link_drops_for(LinkDropCause::Tlb) >= 1,
            "TLBI VMALLE1 must drop remaining warm slots"
        );
        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 10, (2u64 << 48) | ROOT_B);
        set_x(&mut cpu, 1, 1);
        let _ = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
        assert_eq!(
            get_x(&cpu, 2),
            0x822,
            "TLBI VMALLE1 must clear ASID 2 so remapped 0x822 executes"
        );

        // 5-ASID LRU rotation across 4 pooled slots:
        cpu.pc = ProgramCounter(TRAMP_VA + 0xd0); // start from clean pool
        let _ = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
        let mut lru_id_drops = 0u64;
        for (idx, &(asid, root, expected_tag)) in lru_roots.iter().enumerate() {
            cpu.pc = ProgramCounter(TRAMP_VA);
            set_x(&mut cpu, 10, (asid << 48) | root);
            set_x(&mut cpu, 1, 3);
            let r_lru = run_step(
                &mut cpu,
                &mut monitor,
                &mut mem,
                &mut exec,
                &mut cache,
                &mut tenure,
            );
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
        let _ = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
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
                        cache: &mut DispatchCache<()>,
                        tenure: &mut Tenure| {
            let r = run_controlled(
                cpu,
                monitor,
                mem,
                exec,
                BlockLimits::default(),
                2000,
                Controls {
                    control: &control,
                    tenure,
                },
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
        let mut cache1 = DispatchCache::new(AARCH64_RESIDENCY);
        let mut tenure1 = Tenure::new(HandoffRule::DEFAULT);

        let mut cpu2 = make_cpu();
        let mut mon2 = ExclusiveMonitor::default();
        let mut exec2 = SlotChainExecutor::new();
        let mut cache2 = DispatchCache::new(AARCH64_RESIDENCY);
        let mut tenure2 = Tenure::new(HandoffRule::DEFAULT);

        for (idx, &(name, _, _, all_asid, asid_wide, broadcast)) in ops.iter().enumerate() {
            // Reset roots to OLD and clear both vCPUs cleanly before each variant.
            mem.set_l3_leaf(ROOT_A, WORK_VA, ng_leaf(WORK_A_OLD));
            mem.set_l3_leaf(ROOT_B, WORK_VA, ng_leaf(WORK_B_OLD));
            mem.set_l3_leaf(ROOT_A, KEEP_VA, ng_leaf(KEEP_A_OLD));
            mem.set_l3_leaf(ROOT_B, KEEP_VA, ng_leaf(KEEP_B_OLD));
            cpu1.pc = ProgramCounter(TRAMP_VA + 0x80);
            let _ = run_vcpu(
                &mut cpu1,
                &mut mon1,
                &mut mem,
                &mut exec1,
                &mut cache1,
                &mut tenure1,
            );
            cpu2.pc = ProgramCounter(TRAMP_VA + 0x80);
            let _ = run_vcpu(
                &mut cpu2,
                &mut mon2,
                &mut mem,
                &mut exec2,
                &mut cache2,
                &mut tenure2,
            );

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
                let _ = run_vcpu(
                    &mut cpu1,
                    &mut mon1,
                    &mut mem,
                    &mut exec1,
                    &mut cache1,
                    &mut tenure1,
                );
                assert_eq!(get_x(&cpu1, 2), want, "{name}: warm vcpu1 failed");
            }
            cpu2.pc = ProgramCounter(TRAMP_VA);
            set_x(&mut cpu2, 10, (1u64 << 48) | ROOT_A);
            set_x(&mut cpu2, 1, 3);
            let _ = run_vcpu(
                &mut cpu2,
                &mut mon2,
                &mut mem,
                &mut exec2,
                &mut cache2,
                &mut tenure2,
            );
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
                let r_data = run_vcpu(
                    &mut cpu1,
                    &mut mon1,
                    &mut mem,
                    &mut exec1,
                    &mut cache1,
                    &mut tenure1,
                );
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
                    let _ = run_vcpu(
                        &mut cpu2,
                        &mut mon2,
                        &mut mem,
                        &mut exec2,
                        &mut cache2,
                        &mut tenure2,
                    );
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
            let r_tlbi = run_vcpu(
                &mut cpu1,
                &mut mon1,
                &mut mem,
                &mut exec1,
                &mut cache1,
                &mut tenure1,
            );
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
            let _ = run_vcpu(
                &mut cpu1,
                &mut mon1,
                &mut mem,
                &mut exec1,
                &mut cache1,
                &mut tenure1,
            );
            assert_eq!(
                get_x(&cpu1, 2),
                0x112,
                "{name}: ASID 1 WORK_VA must see remapped code"
            );

            // 2. vCPU #1 ASID 2 WORK_VA: all_asid invalidates it (0x222); ASID-1-scoped keeps it warm (0x221, 0 walks)!
            cpu1.pc = ProgramCounter(TRAMP_VA);
            set_x(&mut cpu1, 10, (2u64 << 48) | ROOT_B);
            set_x(&mut cpu1, 1, 1);
            let r_asid2 = run_vcpu(
                &mut cpu1,
                &mut mon1,
                &mut mem,
                &mut exec1,
                &mut cache1,
                &mut tenure1,
            );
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
            let r_keep = run_vcpu(
                &mut cpu1,
                &mut mon1,
                &mut mem,
                &mut exec1,
                &mut cache1,
                &mut tenure1,
            );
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
            let r_sib = run_vcpu(
                &mut cpu2,
                &mut mon2,
                &mut mem,
                &mut exec2,
                &mut cache2,
                &mut tenure2,
            );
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
        let _ = run_vcpu(
            &mut cpu1,
            &mut mon1,
            &mut mem,
            &mut exec1,
            &mut cache1,
            &mut tenure1,
        );
        cpu1.pc = ProgramCounter(TRAMP_VA + 0x20);
        set_x(&mut cpu1, 10, (1u64 << 48) | ROOT_A);
        set_x(&mut cpu1, 1, 3);
        let _ = run_vcpu(
            &mut cpu1,
            &mut mon1,
            &mut mem,
            &mut exec1,
            &mut cache1,
            &mut tenure1,
        );
        assert_eq!(get_x(&cpu1, 2), 0x331);

        mem.set_l3_leaf(ROOT_A, KEEP_VA, ng_leaf(KEEP_A_NEW));
        mem.tlbi_step = 2; // simulate concurrent sibling TLBI bump
        cpu1.pc = ProgramCounter(stub_slot(3)); // vae1is on DATA_VA
        set_x(&mut cpu1, 15, (1u64 << 48) | (DATA_VA >> 12));
        let r_conc = run_vcpu(
            &mut cpu1,
            &mut mon1,
            &mut mem,
            &mut exec1,
            &mut cache1,
            &mut tenure1,
        );
        mem.tlbi_step = 1;
        assert!(
            r_conc.work.chain.link_drops_for(LinkDropCause::Tlb) >= 1,
            "concurrent sibling TLBI bump (sole_bump=false) must fail closed and drop local links"
        );
        cpu1.pc = ProgramCounter(TRAMP_VA + 0x20);
        set_x(&mut cpu1, 10, (1u64 << 48) | ROOT_A);
        set_x(&mut cpu1, 1, 1);
        let _ = run_vcpu(
            &mut cpu1,
            &mut mon1,
            &mut mem,
            &mut exec1,
            &mut cache1,
            &mut tenure1,
        );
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
        let mut cache = DispatchCache::new(AARCH64_RESIDENCY);
        let control = RunControl::default();
        let mut tenure = Tenure::new(HandoffRule::DEFAULT);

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
                        cache: &mut DispatchCache<()>,
                        tenure: &mut Tenure| {
            let r = run_controlled(
                cpu,
                monitor,
                mem,
                exec,
                BlockLimits::default(),
                2000,
                Controls {
                    control: &control,
                    tenure,
                },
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
        let _ = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
        assert_eq!(get_x(&cpu, 2), 0x505);

        cpu.pc = ProgramCounter(L1_CODE_VA);
        set_x(&mut cpu, 1, 4);
        let _ = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
        assert_eq!(get_x(&cpu, 2), 0xa11);

        // 2. Remap L1 1 GiB block -> L1_NEW_PA without bumping code_epoch, then execute
        //    narrow TLBI VAE1 on distant subpage +0x40_5000 (> 2 MiB away!).
        let code_epoch_before = mem.code_epoch;
        mem.write_u64(ROOT_A + 0x1000 + 8, l1_block(L1_NEW_PA));
        assert_eq!(mem.code_epoch, code_epoch_before);

        cpu.pc = ProgramCounter(TRAMP_VA);
        set_x(&mut cpu, 15, (1u64 << 48) | (L1_DISTANT_SUBPAGE_VA >> 12));
        let r_tlbi = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
        assert!(
            r_tlbi.work.chain.link_drops_for(LinkDropCause::Tlb) >= 1,
            "narrow TLBI VAE1 on distant (+4 MiB) subpage of 1 GiB L1 block must drop links"
        );

        // 3. L1_CODE_VA must now execute remapped 0xa22, while KEEP_VA stays warm with 0 walks!
        cpu.pc = ProgramCounter(L1_CODE_VA);
        set_x(&mut cpu, 1, 2);
        let _ = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
        assert_eq!(
            get_x(&cpu, 2),
            0xa22,
            "1 GiB L1 block distant-subpage TLBI VAE1 must invalidate and execute remapped 0xa22"
        );

        cpu.pc = ProgramCounter(KEEP_VA);
        let r_keep = run_step(
            &mut cpu,
            &mut monitor,
            &mut mem,
            &mut exec,
            &mut cache,
            &mut tenure,
        );
        assert_eq!(get_x(&cpu, 2), 0x505);
        assert_eq!(
            r_keep.work.stage1_walks, 0,
            "unrelated KEEP_VA outside 1 GiB leaf must stay warm with 0 stage-1 walks"
        );
    }
}
