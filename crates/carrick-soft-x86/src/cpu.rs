//! Level 0 `SoftCpu` execution engine and executable code-buffer management.

use carrick_soft::arena::{ArenaCode, ArenaError, CodeArena, Placed};
use carrick_soft::block_cache::{
    BlockCache, BlockCacheL1Stats, BlockLink, ChainPlace, ChainSlot, ChainSlots, CodeBytes, Kept,
    RegimeChainGeneration, RegimeChainState, RegimeChainTransition, RegimeHandle, ResidencyBudget,
    ResidencyCensus, SlotMask, block_cache_l1_hash,
};
use carrick_soft::budget::{CpuBudget, HostBytes};
use carrick_soft::slow_path::{ChainWorkCounters, LinkDropCause};
use carrick_soft::{
    ExtentTable, ExtentTableId, InventoryTerminal, SOFT_TLB_REGIME_SLOTS, SoftRequester,
    SoftSeatError, SoftTlb, SoftTlbRegimeKey, VaMatch,
};
use carrick_wire::{wrong, x86::XSave};
use iced_x86::{Instruction, Mnemonic};
use std::mem::offset_of;
use std::sync::atomic::{Ordering::SeqCst, fence};

use crate::GuestCpuidView;
#[cfg(test)]
use crate::block::PlannedBlock;
use crate::block::{BlockExit, BlockFetchFault, KeptPlan, plan_block_from_memory};
use crate::cflow::{compute_effective_va, resolve_cflow};
use crate::context::{
    EXIT_REASON_CFLOW, EXIT_REASON_CONTINUE, EXIT_REASON_RESTART, EXIT_REASON_SENSITIVE,
    EXIT_REASON_SYSCALL, GUEST_MXCSR_MASK, GatewayTrampolines, HostCode, SoftCpuContext,
    X86Exception, X86ExceptionVector, prepare_block, reg,
};
use crate::cpuid::CpuidAuthority;
use crate::decode::{Lacking, SensitiveOp};
use crate::emit::{ChainEmit, EmitError, emit_block_chained};
use crate::mmu::{
    SoftAccessKind, SoftMmuMemory, is_canonical_va, read_guest_bytes, write_guest_bytes,
};
use crate::msr::EFER_SCE;
use crate::privileged::{PrivilegedOutcome, emulate_sensitive_op};

/// The state that a guest may switch on: x87, SSE and AVX.
const XCR0_SHOWN: u64 = 7;
const DEFAULT_JIT_CAPACITY: usize = 256 * 1024;

/// Outcome of executing one basic block on [`SoftCpu`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoftCpuExit {
    Continue {
        next_rip: u64,
    },
    Syscall {
        rip: u64,
        next_rip: u64,
    },
    Hlt {
        rip: u64,
        next_rip: u64,
    },
    Sensitive {
        rip: u64,
        next_rip: u64,
        op: SensitiveOp,
    },
    Exception(X86Exception),
    SoftwareInterrupt {
        vector: u8,
        rip: u64,
        next_rip: u64,
    },
}

pub use carrick_soft::arena::JitCodeBuffer;

/// Access-mode tag bits captured once per dispatcher launch (`SoftTlb::mode_tag_bits`).
///
/// Keying translated blocks and pending link requests by mode keeps CPL, AC,
/// WP, SMEP, SMAP, and NXE transitions from dropping in-JIT links (#3863).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ModeKey(u64);

/// Translation regime key `(cr3_root_gpa, pcid)` included in [`BlockKey`] so
/// concurrently pooled PCIDs mapping the same `rip` keep independent resident
/// blocks and chain slots (#4038).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct RegimeKey(u64, u16);

impl From<SoftTlbRegimeKey> for RegimeKey {
    fn from(key: SoftTlbRegimeKey) -> Self {
        Self(key.root_gpa, key.pcid)
    }
}

type BlockKey = (u64, (usize, usize, bool), ModeKey, RegimeKey);

#[inline(always)]
const fn block_key_hash(rip: u64, mode: ModeKey, regime: RegimeKey) -> usize {
    block_cache_l1_hash(rip, mode.0 ^ ((regime.1 as u64) << 16))
}

/// What a CPU keeps of the code that it has translated, if nobody says anything else (#2717). It takes no more of the host's
/// memory for that than [`CpuBudget::DEFAULT`], with everything that it keeps beside the code (#4592).
///
/// The block bound is sized to a language runtime's working set (#3863). An
/// x86 block ends at every branch, so the same code needs several times the
/// blocks an AArch64 translation does: one CPython regrtest row
/// (`test_fnmatch`) translates about 93,000 distinct blocks. Under the
/// earlier 16,384-block bound that row translated 1.85 million times, about
/// half its wall time.
pub const X86_RESIDENCY: ResidencyBudget = CpuBudget::DEFAULT.residency();

struct CachedBlock {
    plan: KeptPlan,
    prepared: crate::context::PreparedBlock,
    entry: crate::mmu::HostVa,
    validated_epoch: core::cell::Cell<u64>,
    /// The blocks that last followed this one (#3644): a conditional branch's
    /// two arms, or the two most recent targets of an indirect one. Hints
    /// only: [`BlockCache::get_linked`] re-checks the key, and the successor
    /// is validated on entry like any cached block.
    successors: [core::cell::Cell<(BlockKey, BlockLink)>; 2],
    next_successor: core::cell::Cell<bool>,
    /// In-JIT chaining (#3863). `Some` when the block was emitted
    /// with a chained-entry prologue and chain tails. It is given back when the block dies,
    /// before its code is, because fields are dropped in the order that they are declared in.
    chain: Option<BlockChain>,
    _code: ArenaCode,
}

struct BlockChain {
    slots: std::sync::Arc<ChainSlots>,
    /// `None` only while it drops.
    place: Option<ChainPlace>,
}

impl BlockChain {
    fn new(slots: &std::sync::Arc<ChainSlots>) -> Option<BlockChain> {
        Some(BlockChain {
            place: Some(slots.enter()?),
            slots: std::sync::Arc::clone(slots),
        })
    }
}

impl Drop for BlockChain {
    fn drop(&mut self) {
        // No link word may name this block's code once it is gone.
        if let Some(place) = self.place.take() {
            self.slots.leave(place);
        }
    }
}

/// Multi-regime chain generation (#3863, #4036, #4038): outer domain is
/// the `CpuId`, pooled regime is `SoftTlbRegimeKey (cr3_root_gpa, pcid)`,
/// global TLB generation is `SoftTlb::global_flush_generation()`, and limits
/// are `(max_block_insns, max_block_span)`.
type X86ChainGeneration =
    RegimeChainGeneration<carrick_wire::CpuId, SoftTlbRegimeKey, (usize, usize)>;
type X86ChainState =
    RegimeChainState<carrick_wire::CpuId, SoftTlbRegimeKey, (usize, usize), SOFT_TLB_REGIME_SLOTS>;

/// Pending direct-exit link request left by the previous launch (#3863, #4038).
/// Bound to the launch's native SIMD class, [`ModeKey`], and monotonic
/// [`RegimeHandle`] so an exit from an invalidated or switched regime can never
/// link into another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingChainSite {
    slot: ChainSlot,
    simd: bool,
    mode: ModeKey,
    handle: RegimeHandle,
}

impl CachedBlock {
    #[inline(always)]
    fn successor(&self, key: &BlockKey) -> Option<BlockLink> {
        self.successors
            .iter()
            .map(core::cell::Cell::get)
            .find_map(|(to, link)| (to == *key && link != BlockLink::NONE).then_some(link))
    }

    fn record_successor(&self, key: BlockKey, link: BlockLink) {
        let at = match self.successors.iter().position(|s| s.get().0 == key) {
            Some(at) => at,
            None => usize::from(self.next_successor.replace(!self.next_successor.get())),
        };
        self.successors[at].set((key, link));
    }
}

/// Level 0 x86_64 soft vCPU.
///
/// Raw plans contain native bytes and are not an externally callable execution API.
/// ```compile_fail,E0599
/// use carrick_soft_x86::{SoftCpu, SoftMmuMemory};
/// fn raw_entry<M: SoftMmuMemory>() { let _ = SoftCpu::execute_planned_block::<M>; }
/// ```
/// [`SoftCpu::context_mut`] lets a caller put another context in. That is sound: the blocks, and the host's code that they
/// need, belong to the CPU. If the context comes from another machine, the blocks go, because they are that machine's.
pub struct SoftCpu {
    ctx: Box<SoftCpuContext>,
    host: HostCode,
    /// Whose code is in `blocks`.
    translated: ExtentTableId,
    #[cfg(test)]
    jit: JitCodeBuffer,
    cpuid: Box<dyn CpuidAuthority>,
    translations: u64,
    emissions: u64,
    preparations: u64,
    blocks: BlockCache<BlockKey, Placed<CachedBlock>>,
    /// Memory for `blocks`, for their code and for all else that they have. Declared after it: the cache's blocks
    /// return their slots before the arena's last handle goes.
    arena: CodeArena,
    /// The block that just ran, when it ended in plain control flow, and the
    /// RIP it flowed to: the next entry looks its successor up through it.
    chain_pred: BlockLink,
    chain_next_rip: u64,
    chain_links: bool,
    linked_entries: u64,
    cflow: CflowCounters,
    last_exit_plain: bool,
    budget: CpuBudget,
    /// What the tables for translated code take of the host's memory. They never grow.
    tables: HostBytes,
    /// In-JIT chaining (#3863, #4036, #4038): the link words, and the multi-regime generation state machine.
    chain_slots: std::sync::Arc<ChainSlots>,
    chain_state: X86ChainState,
    jit_chaining: bool,
    /// The link word the last launch left through, its native SIMD class,
    /// and the launch mode key it was taken under.
    chain_site: Option<PendingChainSite>,
    chained_blocks: u64,
    chained_total: u64,
    dispatches: u64,
    chain_work: ChainWorkCounters,
    lacking: Option<Lacking>,
    ras_hits: u64,
    ras_misses: u64,
    stepping_launches: u64,
    predictor_set_evictions: u64,
    pub max_block_insns: usize,
    pub max_block_span: usize,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct CflowCounters {
    resolutions: u64,
    returns: u64,
    indirect_jumps: u64,
    indirect_calls: u64,
}

impl CflowCounters {
    fn record(&mut self, kind: crate::decode::CflowKind) {
        self.resolutions += 1;
        match kind {
            crate::decode::CflowKind::Return { .. } => self.returns += 1,
            crate::decode::CflowKind::IndirectJump => self.indirect_jumps += 1,
            crate::decode::CflowKind::IndirectCall { .. } => self.indirect_calls += 1,
            crate::decode::CflowKind::DirectJump { .. }
            | crate::decode::CflowKind::ConditionalBranch { .. }
            | crate::decode::CflowKind::DirectCall { .. } => {}
        }
    }
}

/// Scoped mutable view of architectural state on a [`RunningCpu`] that
/// never exposes `&mut SoftCpuContext`, so the running context and its
/// seat cannot be moved or swapped out of the active run guard.
pub struct RunningContext<'c> {
    ctx: &'c mut SoftCpuContext,
}

impl std::ops::Deref for RunningContext<'_> {
    type Target = SoftCpuContext;
    fn deref(&self) -> &SoftCpuContext {
        self.ctx
    }
}

impl RunningContext<'_> {
    pub fn set_rip(&mut self, rip: u64) {
        self.ctx.rip = rip;
    }

    pub fn gpr_mut(&mut self) -> &mut [u64; 16] {
        &mut self.ctx.gpr
    }

    pub fn set_rflags(&mut self, rflags: u64) {
        self.ctx.rflags = rflags;
    }

    pub fn set_fs_base(&mut self, fs_base: u64) -> Result<(), crate::msr::MsrError> {
        self.ctx.set_fs_base(fs_base)
    }

    pub fn set_gs_base(&mut self, gs_base: u64) -> Result<(), crate::msr::MsrError> {
        self.ctx.set_gs_base(gs_base)
    }

    pub fn set_kernel_gs_base(&mut self, kernel_gs_base: u64) -> Result<(), crate::msr::MsrError> {
        self.ctx.set_kernel_gs_base(kernel_gs_base)
    }

    pub fn set_cpl(&mut self, cpl: u8) {
        self.ctx.set_cpl(cpl);
    }

    pub fn set_smap_enabled(&mut self, enabled: bool) {
        self.ctx.set_smap_enabled(enabled);
    }

    pub fn set_cr3(&mut self, cr3: u64) {
        self.ctx.cr3 = cr3;
    }

    pub fn flush_tlb(&mut self) {
        self.ctx.flush_tlb();
    }

    pub fn reset_tlb_stats(&mut self) {
        self.ctx.reset_tlb_stats();
    }
}

/// A run of blocks on one [`SoftCpu`]; the CPU parks when this drops.
///
/// Never exposes `&mut SoftCpuContext`, so safe code cannot swap the
/// running context out of the guard and leave the original seat running
/// after drop:
///
/// ```compile_fail,E0596
/// use carrick_soft_x86::{SoftCpu, SoftCpuContext};
/// use carrick_soft::ExtentTable;
///
/// let inventory = ExtentTable::new();
/// let mut cpu = SoftCpu::new(&inventory).unwrap();
/// let mut other = SoftCpuContext::new(&inventory).unwrap();
/// let mut run = cpu.run();
/// std::mem::swap(&mut *run.context_mut(), &mut other);
/// ```
pub struct RunningCpu<'c> {
    cpu: &'c mut SoftCpu,
}

impl RunningCpu<'_> {
    /// One block; this CPU stays running until the guard drops.
    pub fn step_block<M: SoftMmuMemory>(&mut self, mem: &mut M) -> Result<SoftCpuExit, EmitError> {
        // SAFETY: this guard parks the CPU on drop.
        unsafe { self.cpu.step_block_in_run(mem) }
    }

    pub fn context(&self) -> &SoftCpuContext {
        &self.cpu.ctx
    }

    /// Scoped mutable architectural access between blocks of the run
    /// without exposing `&mut SoftCpuContext`.
    pub fn context_mut(&mut self) -> RunningContext<'_> {
        RunningContext {
            ctx: &mut self.cpu.ctx,
        }
    }

    /// Whether a retirement asked this CPU to reach block entry.
    pub fn exit_requested(&self) -> bool {
        self.cpu.ctx.seat.exit_requested()
    }

    /// This running CPU as the requester of a retirement it issues itself:
    /// served inline, never kicked.
    pub fn requester(&mut self) -> SoftRequester<'_> {
        self.cpu.ctx.requester()
    }
}

impl Drop for RunningCpu<'_> {
    fn drop(&mut self) {
        self.cpu.ctx.seat.park();
    }
}

/// Why a [`SoftCpu`] could not be created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoftCpuNewError {
    /// Every member of the inventory's invalidation domain is seated.
    Seat(SoftSeatError),
    /// The host refused the JIT code buffer.
    Jit,
    /// An advertised native instruction needs a host capability that is absent.
    UnsupportedHostFeature(&'static str),
}

/// Has this host what the engine runs natively? It does the rest itself. `without` is for a test: one
/// feature that isn't there.
fn qualify_native_cpuid(
    cpuid: &dyn CpuidAuthority,
    without: Option<&str>,
) -> Result<(), SoftCpuNewError> {
    let leaf1 = cpuid.cpuid(1, 0).ecx;
    let leaf7 = cpuid.cpuid(7, 0).ebx;
    macro_rules! require {
        ($advertised:expr, $feature:tt) => {
            require!(
                $advertised,
                $feature,
                std::is_x86_feature_detected!($feature)
            );
        };
        ($advertised:expr, $feature:tt, $there:expr) => {
            if $advertised && (without == Some($feature) || !$there) {
                return Err(SoftCpuNewError::UnsupportedHostFeature($feature));
            }
        };
    }
    // VEX leaves load the full guest YMM bank, including integer VEX forms.
    // Legacy crypto/MOVBE leaves never use YMM; bit scans run in software.
    let checked_leaf = leaf1 & ((1 << 12) | (1 << 28) | (1 << 29)) != 0
        || leaf7 & ((1 << 3) | (1 << 5) | (1 << 8)) != 0;
    require!(checked_leaf, "avx");
    require!(checked_leaf, "avx2");
    require!(leaf1 & 1 != 0, "sse3");
    require!(leaf1 & (1 << 9) != 0, "ssse3");
    require!(leaf1 & (1 << 19) != 0, "sse4.1");
    require!(leaf1 & (1 << 20) != 0, "sse4.2");
    require!(leaf1 & (1 << 1) != 0, "pclmulqdq");
    require!(leaf1 & (1 << 12) != 0, "fma");
    require!(leaf1 & (1 << 22) != 0, "movbe");
    require!(leaf1 & (1 << 25) != 0, "aes");
    require!(leaf1 & (1 << 29) != 0, "f16c");
    require!(leaf7 & (1 << 3) != 0, "bmi1");
    require!(leaf7 & (1 << 8) != 0, "bmi2");
    let host = std::arch::x86_64::__cpuid(1).edx;
    let baseline = cpuid.cpuid(1, 0).edx;
    require!(baseline & (1 << 19) != 0, "clflush", host & (1 << 19) != 0);
    Ok(())
}

impl SoftCpu {
    /// Create a new [`SoftCpu`] initialized for 64-bit user mode (`CPL = 3`),
    /// seated in `extents`' invalidation domain and parked, using [`GuestCpuidView`].
    pub fn new(extents: &ExtentTable) -> Result<Self, SoftCpuNewError> {
        Self::with_cpuid_view(extents, Box::new(GuestCpuidView::default()))
    }

    /// Create a new [`SoftCpu`] configured with a custom [`CpuidAuthority`].
    pub fn with_cpuid_view(
        extents: &ExtentTable,
        cpuid: Box<dyn CpuidAuthority>,
    ) -> Result<Self, SoftCpuNewError> {
        Self::with_view_but(extents, cpuid, CpuBudget::DEFAULT, None)
    }

    /// As [`with_cpuid_view`](Self::with_cpuid_view), for a CPU that has no more than `budget` for translated code.
    pub fn with_budget(
        extents: &ExtentTable,
        cpuid: Box<dyn CpuidAuthority>,
        budget: CpuBudget,
    ) -> Result<Self, SoftCpuNewError> {
        Self::with_view_but(extents, cpuid, budget, None)
    }

    fn with_view_but(
        extents: &ExtentTable,
        cpuid: Box<dyn CpuidAuthority>,
        budget: CpuBudget,
        without: Option<&str>,
    ) -> Result<Self, SoftCpuNewError> {
        qualify_native_cpuid(&*cpuid, without)?;
        let mut ctx = SoftCpuContext::new(extents).map_err(SoftCpuNewError::Seat)?;
        ctx.walker.set_max_phy_addr(cpuid.max_phy_addr());
        ctx.tsc_hz = cpuid.tsc_hz();
        ctx.legacy_features = cpuid.cpuid(1, 0).ecx;
        ctx.extended_features = cpuid.cpuid(7, 0).ebx;
        ctx.fpu = cpuid.cpuid(1, 0).edx & 1 != 0;
        ctx.baseline_features = cpuid.cpuid(1, 0).edx;
        ctx.lzcnt = cpuid.cpuid(0x8000_0001, 0).ecx & (1 << 5) != 0;
        ctx.bmi1 = cpuid.cpuid(7, 0).ebx & (1 << 3) != 0;
        ctx.lapic.set_apic_id(cpuid.apic_id());
        let host = HostCode::new();
        let residency = budget.residency();
        let blocks = BlockCache::new(residency);
        // A new block is there before an old one goes. Without a gateway nothing ever runs, so nothing is linked.
        let new_one = usize::from(!wrong!(NoPlaceForTheNewBlock));
        let linked = u32::try_from(residency.blocks.get() + new_one).unwrap_or(u32::MAX);
        let (linked, exit) = host
            .gateway(0)
            .map_or((0, 0), |at| (linked, at.exit_trampoline));
        let regimes = SOFT_TLB_REGIME_SLOTS as u32;
        let chain_slots = std::sync::Arc::new(ChainSlots::new(linked, regimes, exit));
        let tables = (blocks.bytes())
            .plus(chain_slots.bytes())
            .plus(budget.for_pages(SOFT_TLB_REGIME_SLOTS));
        Ok(Self {
            translated: ctx.seat.inventory(),
            ctx: Box::new(ctx),
            host,
            #[cfg(test)]
            jit: JitCodeBuffer::new(DEFAULT_JIT_CAPACITY).ok_or(SoftCpuNewError::Jit)?,
            cpuid,
            translations: 0,
            emissions: 0,
            preparations: 0,
            blocks,
            budget,
            tables,
            arena: CodeArena::new(),
            chain_pred: BlockLink::NONE,
            chain_next_rip: 0,
            chain_links: true,
            linked_entries: 0,
            cflow: CflowCounters::default(),
            last_exit_plain: false,
            chain_slots,
            chain_state: RegimeChainState::new(
                VaMatch::Full64,
                budget.pages(SOFT_TLB_REGIME_SLOTS),
            ),
            jit_chaining: true,
            chain_site: None,
            chained_blocks: 0,
            chained_total: 0,
            dispatches: 0,
            chain_work: ChainWorkCounters::default(),
            lacking: None,
            ras_hits: 0,
            ras_misses: 0,
            stepping_launches: 0,
            predictor_set_evictions: 0,
            max_block_insns: 64,
            max_block_span: 4096,
        })
    }

    /// Inspect the installed [`CpuidAuthority`].
    #[must_use]
    pub fn cpuid_view(&self) -> &dyn CpuidAuthority {
        &*self.cpuid
    }

    /// Replace the installed [`CpuidAuthority`] between runs, updating `MAXPHYADDR`, `tsc_hz`,
    /// and local APIC ID.
    pub fn set_cpuid_view(
        &mut self,
        cpuid: Box<dyn CpuidAuthority>,
    ) -> Result<(), SoftCpuNewError> {
        self.set_view_but(cpuid, None)
    }

    fn set_view_but(
        &mut self,
        cpuid: Box<dyn CpuidAuthority>,
        without: Option<&str>,
    ) -> Result<(), SoftCpuNewError> {
        qualify_native_cpuid(&*cpuid, without)?;
        self.ctx.walker.set_max_phy_addr(cpuid.max_phy_addr());
        self.ctx.tsc_hz = cpuid.tsc_hz();
        self.ctx.legacy_features = cpuid.cpuid(1, 0).ecx;
        self.ctx.extended_features = cpuid.cpuid(7, 0).ebx;
        self.ctx.fpu = cpuid.cpuid(1, 0).edx & 1 != 0;
        self.ctx.baseline_features = cpuid.cpuid(1, 0).edx;
        self.ctx.lzcnt = cpuid.cpuid(0x8000_0001, 0).ecx & (1 << 5) != 0;
        self.ctx.bmi1 = cpuid.cpuid(7, 0).ebx & (1 << 3) != 0;
        self.ctx.lapic.set_apic_id(cpuid.apic_id());
        // Planning admits x87, CX16 and baseline encodings against this view.
        // Cached plans must not retain either admission or refusal across a change.
        self.invalidate_translated_blocks();
        self.cpuid = cpuid;
        Ok(())
    }

    /// Attaches an injectable [`crate::apic::TscClock`] to this CPU.
    pub fn set_clock(&mut self, clock: std::sync::Arc<dyn crate::apic::TscClock>) {
        self.ctx.set_clock(clock);
    }

    /// Attaches this CPU's local xAPIC to a shared [`crate::apic::ApicCluster`].
    pub fn attach_apic_cluster(&mut self, cluster: std::sync::Arc<crate::apic::ApicCluster>) {
        self.ctx.attach_apic_cluster(cluster);
    }

    /// Returns a shared handle to this CPU's [`crate::apic::ApicNode`] for cross-thread IPIs and kicks.
    #[must_use]
    pub fn apic_node(&self) -> std::sync::Arc<crate::apic::ApicNode> {
        self.ctx.apic_node()
    }

    /// Polls the local APIC timer against the current TSC value.
    pub fn poll_apic_timer(&mut self) -> bool {
        self.ctx.poll_apic_timer()
    }

    /// Injects an external interrupt `vector` into this CPU's local APIC `IRR` and kicks it.
    pub fn inject_interrupt(&self, vector: u8) -> bool {
        self.ctx.lapic.inject_interrupt(vector)
    }

    /// Run a sequence of blocks. Block entry inside the run costs own-line
    /// loads only; dropping the guard parks the CPU, so a finished run never
    /// holds a retirement up.
    pub fn run(&mut self) -> RunningCpu<'_> {
        RunningCpu { cpu: self }
    }

    /// Whether a retirement asked this CPU to reach block entry.
    pub fn exit_requested(&self) -> bool {
        self.ctx.seat.exit_requested()
    }

    /// This (parked) CPU as the requester of a retirement it issues itself.
    pub fn requester(&mut self) -> SoftRequester<'_> {
        self.ctx.requester()
    }

    /// Borrow architectural state; gateway addresses and memory bindings stay private.
    pub fn context(&self) -> &SoftCpuContext {
        &self.ctx
    }

    /// Mutate architectural state between blocks.
    pub fn context_mut(&mut self) -> &mut SoftCpuContext {
        &mut self.ctx
    }

    /// The last instruction that got `#UD` because the engine doesn't have it yet. If a program was ended by a signal for an
    /// undefined instruction, look here first.
    #[must_use]
    pub fn lacking(&self) -> Option<Lacking> {
        self.lacking
    }

    /// Actual instruction-fetch page-table walks; data walks are excluded.
    pub fn code_walk_count(&self) -> u64 {
        self.ctx.walker.stats().code_walks
    }

    /// Native blocks emitted on translation misses.
    pub fn emission_count(&self) -> u64 {
        self.emissions
    }

    /// Blocks planned from instruction bytes on translation misses.
    pub fn translation_count(&self) -> u64 {
        self.translations
    }

    /// Block instruction-preparation passes performed.
    pub fn preparation_count(&self) -> u64 {
        self.preparations
    }

    /// Block entries that reached their block through a predecessor's
    /// successor link instead of a keyed lookup (#3644).
    pub fn linked_entry_count(&self) -> u64 {
        self.linked_entries
    }

    /// Block exits whose branch the Rust resolver evaluated
    /// ([`crate::cflow::resolve_cflow`]): calls, returns, indirect branches,
    /// `JRCXZ`/`LOOP*` and non-canonical destinations. A direct `JMP` or `Jcc`
    /// resolves inside its translated block and is not counted.
    #[must_use]
    pub fn cflow_resolution_count(&self) -> u64 {
        self.cflow.resolutions
    }

    /// Resolver exits for `RET` / `RET imm16`.
    #[must_use]
    pub fn cflow_return_count(&self) -> u64 {
        self.cflow.returns
    }

    /// Resolver exits for indirect `JMP r/m64`.
    #[must_use]
    pub fn cflow_indirect_jump_count(&self) -> u64 {
        self.cflow.indirect_jumps
    }

    /// Resolver exits for indirect `CALL r/m64`.
    #[must_use]
    pub fn cflow_indirect_call_count(&self) -> u64 {
        self.cflow.indirect_calls
    }

    /// Return-address-stack hits taken inside translated code.
    #[must_use]
    pub fn ras_hit_count(&self) -> u64 {
        self.ras_hits
    }

    /// Return-address-stack misses leaving translated code.
    #[must_use]
    pub fn ras_miss_count(&self) -> u64 {
        self.ras_misses
    }

    /// Dispatcher launches that entered with the stepping bit (`limits.2`) set.
    #[must_use]
    pub fn stepping_launch_count(&self) -> u64 {
        self.stepping_launches
    }

    /// Predictor-set evictions when more than four mode keys are active.
    #[must_use]
    pub fn predictor_set_eviction_count(&self) -> u64 {
        self.predictor_set_evictions
    }

    /// Shared chaining and target-table work counters (#3863).
    #[must_use]
    pub fn chain_work(&self) -> ChainWorkCounters {
        self.chain_work
    }

    /// Instructions that left translated code for the complex-step helper.
    #[must_use]
    pub fn complex_step_count(&self) -> u64 {
        self.ctx.complex_step_count()
    }

    /// Follow successor links on block entry (the default), or look every
    /// block up by key. Either way each entry validates the block it found.
    pub fn set_chain_links(&mut self, enabled: bool) {
        self.chain_links = enabled;
        self.chain_pred = BlockLink::NONE;
    }

    /// Chain blocks inside translated code (the default, #3863), or return
    /// to the dispatcher on every block edge. Turning it off drops all links
    /// on the next dispatcher entry (`Bound(g) -> Unbound`); blocks
    /// translated meanwhile carry no chained exits.
    pub fn set_jit_chaining(&mut self, enabled: bool) {
        self.jit_chaining = enabled;
        if !enabled {
            self.chain_site = None;
        }
    }

    /// Block entries made by the dispatcher (the slow path). A launch that
    /// chains inside translated code enters once and runs several blocks.
    #[must_use]
    pub fn dispatch_count(&self) -> u64 {
        self.dispatches
    }

    /// Blocks entered from another block inside translated code, through a
    /// link word, without the dispatcher (#3863).
    #[must_use]
    pub fn chained_block_count(&self) -> u64 {
        self.chained_total
    }

    /// Times every in-JIT link was dropped because the chain generation
    /// moved (a code write, a TLB flush, a mode or root change).
    #[must_use]
    pub fn chain_unlink_count(&self) -> u64 {
        self.chain_work.link_drops()
    }

    /// Times the dispatcher newly wrote an in-JIT link word or table record.
    #[must_use]
    pub fn links_written_count(&self) -> u64 {
        self.chain_work.links_written()
    }

    /// Link words that currently name a successor's entry across all pooled regimes.
    #[must_use]
    pub fn chain_link_count(&self) -> usize {
        self.chain_slots.linked()
    }

    /// Blocks the last dispatcher entry ran beyond its first, chained inside
    /// translated code. Reading it clears it.
    pub(crate) fn take_chained_blocks(&mut self) -> u64 {
        core::mem::take(&mut self.chained_blocks)
    }

    fn unlink_chain_slots(
        &mut self,
        mask: SlotMask<SOFT_TLB_REGIME_SLOTS>,
        cause: Option<LinkDropCause>,
    ) {
        let mut had_links = false;
        for regime in mask.iter() {
            had_links |= self.chain_slots.unlink_under(regime);
        }
        if had_links {
            self.chain_work.record_link_drop(cause);
        }
    }

    /// All of the host's memory that this CPU takes for translated code now. It stays within the budget. Two things aren't in it:
    /// what the CPU has anyway, such as its TLB, and what it needs for a moment while it translates one block.
    #[must_use]
    pub fn translation_bytes(&self) -> HostBytes {
        self.tables.plus(self.arena.bytes())
    }

    /// Finds room for something in the arena: `take` does so if the arena takes no more than it says then. If there is none
    /// within the budget, other blocks go.
    fn find_room<T>(
        &mut self,
        va: u64,
        mut take: impl FnMut(&CodeArena, HostBytes) -> Result<T, ArenaError>,
    ) -> Result<T, EmitError> {
        let most = self.budget.bytes().less(self.tables);
        loop {
            match take(&self.arena, most) {
                Ok(taken) => return Ok(taken),
                Err(ArenaError::Full) if self.blocks.evict_one().is_some() => {}
                Err(refused) => {
                    return Err(EmitError::EncodeFailed {
                        va,
                        detail: format!("translation cache publication failed: {refused:?}"),
                    });
                }
            }
        }
    }

    fn unlink_all_chains(&mut self, cause: Option<LinkDropCause>) {
        let mut had_links = false;
        for regime in 0..SOFT_TLB_REGIME_SLOTS {
            had_links |= self.chain_slots.unlink_under(regime);
        }
        if had_links {
            self.chain_work.record_link_drop(cause);
        }
    }

    /// Invalidate cached translations and every piece of dispatcher/JIT
    /// chain state that can name their owned links. Chain slots may be reused
    /// as soon as the cache is cleared, so no slot identity may cross this
    /// boundary.
    fn invalidate_translated_blocks(&mut self) {
        self.chain_site = None;
        self.chain_pred = BlockLink::NONE;
        self.unlink_all_chains(None);
        self.chain_state.reset();
        self.blocks.clear();
    }

    /// Whether the last block ended in plain control flow (a fallthrough or
    /// a resolved branch) rather than a sensitive instruction, a syscall, a
    /// restart or a fault. Only such a block may be followed without the
    /// machine polling for asynchronous work first.
    pub(crate) fn last_exit_plain(&self) -> bool {
        self.last_exit_plain
    }

    /// Number of times this CPU's invalidation seat transitioned from parked to running.
    pub fn seat_enter_count(&self) -> u64 {
        self.ctx.seat.enter_count()
    }

    /// What this CPU's code arena holds of the host now (#3710).
    pub fn code_arena(&self) -> carrick_soft::arena::ArenaCensus {
        self.arena.census()
    }

    /// What this CPU's code arena has asked the host to map and unmap.
    pub fn code_mapping_calls(&self) -> carrick_soft::arena::MappingCalls {
        self.arena.mapping_calls()
    }

    /// The same for what its translated blocks have besides their code.
    pub fn data_mapping_calls(&self) -> carrick_soft::arena::MappingCalls {
        self.arena.data_mapping_calls()
    }

    /// The host address ranges this CPU's translated blocks are mapped at.
    pub fn code_arena_spans(&self) -> Vec<(usize, usize)> {
        self.arena.region_spans()
    }

    /// Resident translated code now, and its high-water mark.
    pub fn code_residency(&self) -> ResidencyCensus {
        self.blocks.census()
    }

    /// Shared [`BlockCache`] L1 slot index hit/miss counters.
    #[must_use]
    pub fn block_cache_l1_stats(&self) -> BlockCacheL1Stats {
        self.blocks.l1_stats()
    }

    fn engine(&mut self) -> Engine<'_> {
        Engine {
            ctx: &mut self.ctx,
            cpuid: &*self.cpuid,
            last_exit_plain: &mut self.last_exit_plain,
            cflow: &mut self.cflow,
        }
    }

    fn raise(&mut self, exc: X86Exception) -> Result<SoftCpuExit, EmitError> {
        self.engine().raise(exc)
    }

    /// Plan, emit, and execute one basic block starting at `self.ctx.rip`
    /// over `mem`, as a run of one block: the CPU parks again afterwards.
    /// A loop of blocks uses [`Self::run`].
    pub fn step_block<M: SoftMmuMemory>(&mut self, mem: &mut M) -> Result<SoftCpuExit, EmitError> {
        self.run().step_block(mem)
    }

    /// Park this CPU's invalidation seat (safe when already parked).
    pub(crate) fn park_seat(&mut self) {
        self.ctx.seat.park();
    }

    /// One block on a running CPU, skipping the initial APIC timer poll when
    /// the caller (`SoftMachine`) already polled it at this boundary.
    ///
    /// # Safety
    /// Called only by a guard (`RunningCpu` / `RunningMachine`) whose drop parks the seat.
    pub(crate) unsafe fn step_block_in_run_polled<M: SoftMmuMemory>(
        &mut self,
        mem: &mut M,
        fuel: u64,
    ) -> Result<SoftCpuExit, EmitError> {
        // SAFETY: the caller's promise.
        unsafe { self.step_block_in_run_inner(mem, false, fuel) }
    }

    /// One block on a running CPU. Block entry is the invalidation safe
    /// point: it enters a parked CPU (serving what it owes) and otherwise
    /// checks its own debt with own-line loads, flushing only when owed.
    ///
    /// # Safety
    /// Called only by [`RunningCpu`], whose drop parks the CPU.
    unsafe fn step_block_in_run<M: SoftMmuMemory>(
        &mut self,
        mem: &mut M,
    ) -> Result<SoftCpuExit, EmitError> {
        // SAFETY: the caller's promise.
        unsafe { self.step_block_in_run_inner(mem, true, 1) }
    }

    unsafe fn step_block_in_run_inner<M: SoftMmuMemory>(
        &mut self,
        mem: &mut M,
        poll_timer: bool,
        fuel: u64,
    ) -> Result<SoftCpuExit, EmitError> {
        self.dispatches += 1;
        self.chained_blocks = 0;
        let chain_site = self.chain_site.take();
        self.last_exit_plain = false;
        let pred = core::mem::replace(&mut self.chain_pred, BlockLink::NONE);
        self.ctx.pending_exception = None;
        self.ctx.icebp_trap = false;
        self.ctx.debug_register_fault = false;
        self.ctx.halted = false;
        if poll_timer {
            let _ = self.ctx.poll_apic_timer();
        }
        let gateway = self.host.gateway(self.ctx.rip)?;
        if !mem.is_seat_member(&self.ctx.seat) {
            return Err(EmitError::ForeignInventory { va: self.ctx.rip });
        }
        if self.translated != self.ctx.seat.inventory() {
            // In another machine the same frame, with the same count of stores, holds other code.
            self.invalidate_translated_blocks();
            self.translated = self.ctx.seat.inventory();
        }
        // SAFETY: the caller is a running guard (`RunningCpu` / `RunningMachine`)
        // whose drop parks the CPU.
        unsafe { self.ctx.seat.block_entry_unguarded(&mut self.ctx.tlb) }
            .map_err(|InventoryTerminal| EmitError::InventoryTerminal { va: self.ctx.rip })?;
        self.ctx.reset_bounce();
        // Synchronize direct host `ctx.cr3` edits (outside `emulate_mov_to_cr`)
        // against `SoftTlb`'s active regime so host CR3 mutations never alias.
        let current_regime = self.ctx.current_regime_key();
        match self.ctx.tlb.active_regime_key() {
            Some(active) if active == current_regime => {}
            None => {
                let _ = self.ctx.tlb.select_regime(current_regime, true, false);
            }
            Some(_) => {
                self.ctx.flush_tlb();
                let _ = self.ctx.tlb.select_regime(current_regime, true, false);
            }
        }
        self.ctx.sync_tlb_tag_bits();
        // Capture the launch's architectural mode key once at dispatcher entry
        // so every block lookup (including `last_key` after a `POPFQ` that flips
        // AC) and pending link request uses the mode under which this launch ran.
        let mode = ModeKey(SoftTlb::mode_tag_bits(self.ctx.access_mode()));
        let regime_key = RegimeKey::from(current_regime);

        let (rip, max_i, max_s) = (self.ctx.rip, self.max_block_insns, self.max_block_span);
        // SDM Vol. 3A §17.3.1.1 / §18.2.4: instruction-execution breakpoints (DR0..DR3 with
        // R/W_i == 0b00 and LEN_i == 0b00) fire as pre-fetch faults when RFLAGS.RF == 0.
        if (self.ctx.rflags & (1 << 16)) == 0 && (self.ctx.dr[7] & 0xff) != 0 {
            let dr7 = self.ctx.dr[7];
            let mut matched = 0u64;
            for i in 0..4 {
                let enabled = (dr7 & (0x3 << (i * 2))) != 0;
                let rw = (dr7 >> (16 + i * 4)) & 0x3;
                let len = (dr7 >> (18 + i * 4)) & 0x3;
                if enabled && rw == 0 && len == 0 && self.ctx.dr[i] == rip {
                    matched |= 1 << i;
                }
            }
            if matched != 0 {
                self.ctx.dr[6] = (self.ctx.dr[6] & !0xf) | matched | 0xffff_0ff0;
                self.ctx.dr[7] &= !(1 << 13);
                return self.raise(X86Exception::debug(rip));
            }
        }

        let limits = (
            max_i,
            max_s,
            (self.ctx.rflags & ((1 << 8) | (1 << 16))) != 0
                || self.ctx.interrupt_shadow
                || (self.ctx.dr[7] & 0xff) != 0
                || (self.ctx.cr0 & 0xc) != 0,
        );
        if limits.2 {
            self.stepping_launches += 1;
        }
        // Drain per-regime invalidations queued by `MOV CR3` with `CR4.PCIDE=1`
        // (`NOFLUSH=0` or LRU eviction) before reconciling the active regime.
        let (pending_regimes, pending_regime_len) = self.ctx.drain_pending_regime_invalidations();
        for (evicted_regime, cause) in pending_regimes[..pending_regime_len].iter().flatten() {
            let mask = self.chain_state.invalidate_where(|r| *r == *evicted_regime);
            self.unlink_chain_slots(mask, Some(*cause));
        }

        // Drain narrow `INVLPG` page evictions queued on `SoftTlb` (#4036):
        // invalidate ONLY regime slots whose `ExecPageTracker` intersects the
        // evicted VA (dropping zero links for data-only pages, and invalidating
        // every regime/PCID that mapped an executable page). If the queue
        // overflowed, `global_flush_generation` already advanced fail-closed.
        let pending_vas = self.ctx.tlb.drain_pending_va_evictions();
        if !pending_vas.overflowed() {
            for &va in pending_vas.pages() {
                let mask = self.chain_state.invalidate_va(va, |_| true);
                self.unlink_chain_slots(mask, Some(LinkDropCause::Tlb));
            }
        }

        // Re-authenticate execute permission and physical identity through the live
        // TLB. Retirement/shootdown invalidates that TLB; writes/clears bump the
        // domain's code_epoch. No guest pointer or mapping authority is cached here.
        let domain_code_epoch = self.ctx.seat.code().epoch();
        let tlb_global_generation = self.ctx.tlb.global_flush_generation();
        // Multi-regime in-JIT link lifecycle state machine (#3863, #4036, #4038).
        let chaining_enabled = self.jit_chaining && domain_code_epoch != 0;
        let chainable = chaining_enabled && !limits.2;
        let generation = X86ChainGeneration {
            domain: self.ctx.identity(),
            regime: current_regime,
            code_epoch: domain_code_epoch,
            tlb_generation: tlb_global_generation,
            limits: (max_i, max_s),
        };
        let (active_handle, same_generation) =
            match self.chain_state.reconcile(chaining_enabled, generation) {
                RegimeChainTransition::Disabled => (None, false),
                RegimeChainTransition::DisabledDrop { unlink, cause } => {
                    self.unlink_chain_slots(unlink, Some(cause));
                    (None, false)
                }
                RegimeChainTransition::Active {
                    handle,
                    unlink,
                    cause,
                    reused_existing,
                } => {
                    self.unlink_chain_slots(unlink, cause);
                    (Some(handle), reused_existing)
                }
            };
        // An exit taken under another generation, regime handle, or mode is not
        // linked; a stepping launch (`!chainable`) also discards any pending
        // link request. It links the next time it is taken normally.
        let chain_site = chain_site.filter(|site| {
            chainable
                && same_generation
                && active_handle == Some(site.handle)
                && self.chain_state.is_current_handle(site.handle)
                && self.chain_next_rip == rip
                && site.mode == mode
        });
        let key = (rip, limits, mode, regime_key);
        let key_hash = block_key_hash(rip, mode, regime_key);
        // A predecessor that flowed here by plain control flow names its
        // successor's slot. Anything else moved RIP (an interrupt delivery,
        // the embedder): then the predecessor says nothing about this entry.
        let pred = if self.chain_links && self.chain_next_rip == rip {
            pred
        } else {
            BlockLink::NONE
        };
        let linked = self
            .blocks
            .peek_linked(pred)
            .and_then(|from| from.successor(&key))
            .and_then(|link| self.blocks.get_linked(link, &key).map(|b| (link, b)));
        let was_linked = linked.is_some();
        let found = match linked {
            Some(found) => Some(found),
            None => self.blocks.get_hashed_link(&key, key_hash),
        };
        let mut this_link = found.map_or(BlockLink::NONE, |(link, _)| link);
        // A linked block is validated exactly as a keyed hit is: the link
        // only replaced the lookup.
        let cached = found.map(|(_, b)| b).filter(|b| {
            let pages = &b.plan.code_pages;
            // Nobody has stored to this code since it was translated.
            let unchanged = |ctx: &SoftCpuContext| {
                let code = ctx.seat.code();
                let epoch = code.epoch();
                if epoch != 0 && b.validated_epoch.get() == epoch {
                    return true;
                }
                let unchanged = pages.iter().all(|p| code.is_still(p.frame, p.version));
                if unchanged && epoch != 0 {
                    b.validated_epoch.set(epoch);
                }
                unchanged
            };
            let mut too_early = true;
            if wrong!(CounterBeforeTheWalk) {
                too_early = unchanged(&self.ctx);
            }
            let mut found =
                |page| crate::mmu::code_page_tlb_matches_running(&mut self.ctx, mem, page);
            if !pages.iter().all(&mut found) {
                return false;
            }
            // This comes after the walk. That may have found an entry which somebody wrote a moment ago, with new code
            // behind it. A store to code counts up before anybody can see it, so then the count has moved too.
            if wrong!(CounterBeforeTheWalk) {
                too_early
            } else {
                unchanged(&self.ctx)
            }
        });
        // The block runs borrowed from its cache slot: nothing between here
        // and its exit can reach the cache, so the entry needs no reference
        // count of its own (two atomic pairs a block, #3644).
        let block = match cached {
            Some(block) => {
                self.linked_entries += u64::from(was_linked);
                block
            }
            None => {
                self.translations += 1;
                let plan = match plan_block_from_memory(rip, max_i, max_s, &mut self.ctx, mem) {
                    Ok(plan) => plan,
                    Err(BlockFetchFault::GeneralProtection { rip, error_code }) => {
                        return self.raise(X86Exception::general_protection(rip, error_code));
                    }
                    Err(BlockFetchFault::PageFault { rip, fault }) => {
                        return self.raise(X86Exception::page_fault(
                            rip,
                            fault.error_code,
                            fault.cr2,
                        ));
                    }
                };
                self.preparations += 1;
                let (mut prepared, helped, leaves) = prepare_block(&plan)?;
                // This comes before anything looks for room. The block that has just run may go for that, and the exit that it
                // left through would become an exit of this block: a link to itself.
                let mut chain = None;
                if chainable && !wrong!(ExitsComeAfterTheRoom) {
                    chain = BlockChain::new(&self.chain_slots);
                }
                if !helped.is_empty() {
                    let placed = self.find_room(rip, |arena, most| arena.place(&helped, most))?;
                    prepared.helped = Some(placed);
                }
                if chainable && wrong!(ExitsComeAfterTheRoom) {
                    chain = BlockChain::new(&self.chain_slots);
                }
                let mut chain_emit = chain.as_ref().and_then(|chain| {
                    Some(ChainEmit {
                        insns_ptr: prepared.helped().as_ptr() as u64,
                        insns_len: prepared.helped().len() as u64,
                        slots: &chain.slots,
                        exits: chain.slots.exits(chain.place.as_ref()?).into_iter(),
                    })
                });
                let mut emitted = emit_block_chained(&plan, chain_emit.as_mut())?;
                self.emissions += 1;
                let leaves_from = leaves.append_to(&mut emitted.code);
                if emitted.code.len() > DEFAULT_JIT_CAPACITY {
                    return Err(EmitError::EncodeFailed {
                        va: rip,
                        detail: "translated block exceeds JIT buffer capacity".to_string(),
                    });
                }
                let code =
                    self.find_room(rip, |arena, most| arena.publish_within(&emitted.code, most))?;
                let entry = crate::mmu::HostVa::new(code.entry() as usize);
                // SAFETY: the leaves were appended to this code, which lives as long as the block that has both.
                unsafe {
                    prepared.bind(&leaves, crate::mmu::HostVa::new(entry.raw() + leaves_from));
                }
                let pages =
                    self.find_room(rip, |arena, most| arena.place(&plan.code_pages, most))?;
                let room = self.find_room(rip, CodeArena::room)?;
                let code_bytes = CodeBytes::new(code.slot_bytes());
                let beside = Placed::slot_bytes(&pages)
                    + prepared.helped.as_ref().map_or(0, Placed::slot_bytes);
                let block = room.put(CachedBlock {
                    plan: plan.translated(pages),
                    prepared,
                    entry,
                    // The epoch read before planning: a peer write that
                    // landed while this block was planned moved the epoch
                    // past it, so the next entry re-checks the generation.
                    validated_epoch: core::cell::Cell::new(domain_code_epoch),
                    successors: Default::default(),
                    next_successor: core::cell::Cell::new(false),
                    chain,
                    _code: code,
                });
                let kept = Kept {
                    code: code_bytes,
                    beside: beside + Placed::slot_bytes(&block),
                };
                this_link = self.blocks.insert_hashed_link(key, key_hash, block, kept);
                // An insert never evicts the value it inserted. Read it back
                // without marking it used: a block is hot once it is entered
                // again, not when it is first translated.
                let Some(block) = self.blocks.peek_linked(this_link) else {
                    return Err(EmitError::EncodeFailed {
                        va: rip,
                        detail: "translated block is not resident".to_string(),
                    });
                };
                block
            }
        };
        if !was_linked && let Some(from) = self.blocks.peek_linked(pred) {
            from.record_successor(key, this_link);
        }
        // Record every code page (and its leaf shift) of this block in the
        // active regime's `ExecPageTracker` BEFORE publishing any link word
        // (#4036): covers both predecessor exits (when this block leaves with
        // a pending `chain_site`) and successor targets (when `chain_site`
        // links into this block), including multi-page blocks and 2 MiB/1 GiB
        // large leaves. Validate-then-mutate: refuse linking if any page fails.
        let exec_pages_tracked = if let Some(handle) = active_handle
            && block.chain.is_some()
        {
            block.plan.code_pages.iter().all(|page| {
                self.chain_state
                    .record_exec_page(handle, page.va, page.leaf_shift)
                    .is_ok()
            })
        } else {
            false
        };
        // Link the exit the last launch left through to this block: it was
        // validated above under the current generation. Only a block with a
        // chained entry can be a target, and only from a launch with the
        // same native SIMD state (the gateway loads XMM once per launch).
        if exec_pages_tracked
            && let Some(handle) = active_handle
            && let Some(PendingChainSite { slot, simd, .. }) = chain_site
            && let Some(to) = block.chain.as_ref().and_then(|chain| chain.place.as_ref())
            && block.prepared.uses_native_simd == simd
            && let entry = block.entry.raw() as u64
            && self.chain_slots.link(slot, to, entry, handle.slot_index()) == Some(true)
        {
            self.chain_work.record_link_written();
        }
        let single_step = self.ctx.rflags & (1 << 8) != 0;
        let had_sti_shadow = self.ctx.interrupt_shadow;
        let launch_simd = block.prepared.uses_native_simd;
        // Fuel above one lets translated code follow links: only where the
        // links are valid (`chainable`) and the block has chained exits.
        let fuel = if chainable && block.chain.is_some() {
            fuel
        } else {
            1
        };
        self.ctx.arm_chain(fuel, domain_code_epoch);
        let mut engine = Engine {
            ctx: &mut self.ctx,
            cpuid: &*self.cpuid,
            last_exit_plain: &mut self.last_exit_plain,
            cflow: &mut self.cflow,
        };
        let launched =
            engine.launch_block_at(&block.plan, &block.prepared, mem, block.entry, gateway);
        // Chained blocks are counted before anything reads a counter.
        let (chained, left_through) = engine.ctx.finish_chain();
        self.chained_blocks = chained;
        self.chained_total += chained;
        let raw_exit = match launched? {
            Launched::Left(raw_exit) => raw_exit,
            Launched::Refused(exit) => return Ok(exit),
        };
        // The exit belongs to the last block the launch ran: the one whose
        // chained entry stored its start, when the launch followed a link.
        let last = if chained == 0 {
            block
        } else {
            let last_key = (engine.ctx.block_start_va, limits, mode, regime_key);
            let last_hash = block_key_hash(last_key.0, mode, regime_key);
            let Some((link, last)) = self.blocks.get_hashed_link(&last_key, last_hash) else {
                return Err(EmitError::EncodeFailed {
                    va: last_key.0,
                    detail: "chained block is not resident".to_string(),
                });
            };
            this_link = link;
            last
        };
        let last_exit = &last.plan.exit;
        let is_iret = matches!(
            last_exit,
            BlockExit::Sensitive {
                op: SensitiveOp::Iretq,
                ..
            }
        );
        let result = engine.conclude_block(&last.plan, raw_exit, chained != 0, mem)?;
        if let BlockExit::InvalidOpcode { va, raw } = last_exit
            && result == SoftCpuExit::Exception(X86Exception::invalid_opcode(*va))
            && crate::decode::is_promised(raw, &*self.cpuid)
        {
            self.lacking = Some(Lacking {
                rip: *va,
                kind: raw.code(),
            });
        }
        if had_sti_shadow {
            self.ctx.interrupt_shadow = false;
        }
        if !is_iret && !matches!(result, SoftCpuExit::Exception(_)) {
            // SDM Vol. 3A §2.3 / §17.3.1.1: RF is cleared after any non-IRET instruction
            // completes without faulting; IRET loads RF from stacked RFLAGS so RF=1 can
            // suppress an instruction breakpoint on the returned-to instruction.
            self.ctx.rflags &= !(1 << 16);
        }
        // The next instruction loads RSP for the new stack segment, and nobody stops between the two (volume 3A, "Masking
        // Exceptions and Interrupts When Switching Stacks").
        let stack_is_half_new = matches!(last_exit,
            BlockExit::Sensitive { op: SensitiveOp::MovSegment, raw, .. }
                if raw.op0_register() == iced_x86::Register::SS);
        if single_step && !stack_is_half_new && matches!(result, SoftCpuExit::Continue { .. }) {
            self.ctx.dr[6] = (self.ctx.dr[6] & !0xf) | (1 << 14) | 0xffff_0ff0;
            self.ctx.dr[7] &= !(1 << 13);
            return self.raise(X86Exception::debug(self.ctx.rip));
        }
        if self.last_exit_plain {
            self.chain_pred = this_link;
            self.chain_next_rip = self.ctx.rip;
            if raw_exit == EXIT_REASON_CONTINUE
                && exec_pages_tracked
                && let Some(handle) = active_handle
            {
                self.chain_site = left_through
                    .and_then(|word| self.chain_slots.slot_at(word))
                    .map(|slot| PendingChainSite {
                        slot,
                        simd: launch_simd,
                        mode,
                        handle,
                    });
            }
        }
        Ok(result)
    }

    #[cfg(test)]
    pub(crate) fn host_code(&mut self) -> &mut HostCode {
        &mut self.host
    }

    /// Execute only plans produced by this crate: raw bytes must agree with decoded metadata.
    #[cfg(test)]
    pub(crate) fn execute_planned_block<M: SoftMmuMemory>(
        &mut self,
        planned: &PlannedBlock,
        mem: &mut M,
    ) -> Result<SoftCpuExit, EmitError> {
        self.preparations += 1;
        let (mut prepared, helped, leaves) = prepare_block(planned)?;
        let arena = CodeArena::new();
        if !helped.is_empty() {
            prepared.helped = Some(arena.place(&helped, HostBytes::UNBOUNDED).unwrap());
        }
        let mut emitted = emit_block_chained(planned, None)?;
        let leaves_from = leaves.append_to(&mut emitted.code);
        let entry = self
            .jit
            .publish(&emitted.code)
            .ok_or_else(|| EmitError::EncodeFailed {
                va: planned.start,
                detail: "test translation publication failed".to_string(),
            })?;
        let gateway = self.host.gateway(self.ctx.rip)?;
        let entry = crate::mmu::HostVa::new(entry as usize);
        // SAFETY: the leaves were appended to this code, and nothing is published over it before it has run.
        unsafe { prepared.bind(&leaves, crate::mmu::HostVa::new(entry.raw() + leaves_from)) };
        let pages = arena.place(&planned.code_pages, HostBytes::UNBOUNDED);
        let planned = &planned.clone().translated(pages.unwrap());
        self.ctx.arm_chain(1, 0);
        let mut engine = self.engine();
        let launched = engine.launch_block_at(planned, &prepared, mem, entry, gateway);
        let _ = engine.ctx.finish_chain();
        match launched? {
            Launched::Left(raw_exit) => engine.conclude_block(planned, raw_exit, false, mem),
            Launched::Refused(exit) => Ok(exit),
        }
    }
}

/// What [`Engine::launch_block_at`] did.
enum Launched {
    /// Translated code ran and left with this raw exit reason.
    Left(u64),
    /// The first block was refused before entry (`CR0.EM`/`CR0.TS`).
    Refused(SoftCpuExit),
}

/// One block's execution over the CPU's architectural state, apart from its
/// block cache: the running block stays borrowed from the cache meanwhile.
struct Engine<'a> {
    ctx: &'a mut SoftCpuContext,
    cpuid: &'a dyn CpuidAuthority,
    last_exit_plain: &'a mut bool,
    cflow: &'a mut CflowCounters,
}

impl Engine<'_> {
    fn raise(&mut self, exc: X86Exception) -> Result<SoftCpuExit, EmitError> {
        if let Some(cr2) = exc.cr2 {
            self.ctx.cr2 = cr2;
        }
        self.ctx.rip = exc.rip;
        self.ctx.pending_exception = Some(exc);
        Ok(SoftCpuExit::Exception(exc))
    }

    /// Enter translated code at `planned`'s entry. It returns when a block
    /// of the launch (this one, or one it chained to) leaves.
    fn launch_block_at<M: SoftMmuMemory>(
        &mut self,
        planned: &KeptPlan,
        prepared: &crate::context::PreparedBlock,
        mem: &mut M,
        exec_addr: crate::mmu::HostVa,
        gateway: GatewayTrampolines,
    ) -> Result<Launched, EmitError> {
        if (self.ctx.cr0 & 0xc) != 0 && prepared.first_is_legacy_xmm {
            if (self.ctx.cr0 & (1 << 2)) != 0 {
                return self
                    .raise(X86Exception::invalid_opcode(planned.start))
                    .map(Launched::Refused);
            }
            if (self.ctx.cr0 & (1 << 3)) != 0 {
                return self
                    .raise(X86Exception::device_not_available(planned.start))
                    .map(Launched::Refused);
            }
        }
        // SAFETY: entry belongs to an RX buffer owned by this CPU for this call,
        // the leaves in `prepared` too, `gateway` to its `HostCode`, and
        // `prepared.helped` outlives the call. Every block a chain reaches
        // is resident for the whole call (nothing can reach the cache) and
        // publishes its own instruction table on entry.
        let raw_exit = unsafe {
            self.ctx.execute(
                mem,
                exec_addr.raw() as u64,
                planned.start,
                prepared,
                gateway,
            )
        };
        Ok(Launched::Left(raw_exit))
    }

    /// Resolve the exit of `planned`, the last block the launch ran.
    /// `chained` says the launch reached it through a link.
    fn conclude_block<M: SoftMmuMemory>(
        &mut self,
        planned: &KeptPlan,
        raw_exit: u64,
        chained: bool,
        mem: &mut M,
    ) -> Result<SoftCpuExit, EmitError> {
        self.ctx.fxsave.0[28..32].copy_from_slice(&GUEST_MXCSR_MASK.to_le_bytes());
        self.ctx.sync_tlb_tag_bits();
        if let Some(exc) = self.ctx.pending_exception.take() {
            return Ok(SoftCpuExit::Exception(exc));
        }

        match raw_exit {
            EXIT_REASON_RESTART => Ok(SoftCpuExit::Continue {
                next_rip: self.ctx.rip,
            }),
            EXIT_REASON_CONTINUE => {
                // Every exit that reports plain control flow stored its RIP.
                // (A fallthrough's is restated for a block that was not
                // reached through a link, as before chaining.)
                if !chained && let BlockExit::Continue { target } = planned.exit {
                    self.ctx.rip = target;
                }
                *self.last_exit_plain = true;
                Ok(SoftCpuExit::Continue {
                    next_rip: self.ctx.rip,
                })
            }
            EXIT_REASON_SYSCALL => {
                let (va, resume) = match planned.exit {
                    BlockExit::Syscall { va, resume, .. } => (va, resume),
                    _ => (self.ctx.exit_insn_va, self.ctx.rip),
                };
                if (self.ctx.efer() & EFER_SCE) == 0 || !self.ctx.cs.is_64bit_code() {
                    return self.raise(X86Exception::invalid_opcode(va));
                }
                self.ctx.rip = resume;
                Ok(SoftCpuExit::Syscall {
                    rip: va,
                    next_rip: resume,
                })
            }
            EXIT_REASON_CFLOW => match &planned.exit {
                BlockExit::ControlFlow { va, kind, raw, .. } => {
                    self.cflow.record(*kind);
                    match resolve_cflow(raw, *va, *kind, self.ctx, mem) {
                        Ok(target) => {
                            *self.last_exit_plain = true;
                            Ok(SoftCpuExit::Continue { next_rip: target })
                        }
                        Err(exc) => self.raise(exc),
                    }
                }
                _ => Ok(SoftCpuExit::Continue {
                    next_rip: self.ctx.rip,
                }),
            },
            EXIT_REASON_SENSITIVE => match &planned.exit {
                BlockExit::Sensitive {
                    va,
                    resume,
                    op,
                    raw,
                    ..
                } => {
                    // All serializing instructions are among these. Before the next instruction runs, every store
                    // must be where the others see it (Intel's Software Developer's Manual, volume 3A, "Serializing
                    // Instructions"). No test notices when this is gone: something on the way to the next block
                    // always happens to be locked.
                    fence(SeqCst);
                    self.handle_sensitive_exit(*va, *resume, *op, raw, mem)
                }
                _ => Ok(SoftCpuExit::Continue {
                    next_rip: self.ctx.rip,
                }),
            },
            _ => self.raise(X86Exception::invalid_opcode(self.ctx.exit_insn_va)),
        }
    }

    fn handle_sensitive_exit<M: SoftMmuMemory>(
        &mut self,
        va: u64,
        resume: u64,
        op: SensitiveOp,
        raw: &Instruction,
        mem: &mut M,
    ) -> Result<SoftCpuExit, EmitError> {
        self.ctx.exit_insn_va = va;
        match emulate_sensitive_op(self.ctx, self.cpuid, va, resume, op, raw, mem) {
            PrivilegedOutcome::Continue { next_rip } => Ok(SoftCpuExit::Continue { next_rip }),
            PrivilegedOutcome::Hlt { rip, next_rip } => Ok(SoftCpuExit::Hlt { rip, next_rip }),
            PrivilegedOutcome::Exception(exc) => self.raise(exc),
            PrivilegedOutcome::Unhandled => {
                if op.is_privileged() {
                    if self.ctx.cpl != 0 {
                        return self.raise(X86Exception::general_protection(va, 0));
                    }
                    self.ctx.rip = va;
                    return Ok(SoftCpuExit::Sensitive {
                        rip: va,
                        next_rip: resume,
                        op,
                    });
                }

                match op {
                    SensitiveOp::Icebp => {
                        self.ctx.icebp_trap = true;
                        // SDM Vol. 3B §17.3.1: INT1 does not modify DR6.
                        self.ctx.dr[7] &= !(1 << 13);
                        self.ctx.rflags &= !(1 << 16);
                        self.raise(X86Exception::debug(resume))
                    }
                    SensitiveOp::Interrupt { vector } => {
                        self.ctx.rip = resume;
                        if raw.mnemonic() == iced_x86::Mnemonic::Int3 {
                            return self.raise(X86Exception::breakpoint(resume));
                        }
                        Ok(SoftCpuExit::SoftwareInterrupt {
                            vector,
                            rip: va,
                            next_rip: resume,
                        })
                    }
                    SensitiveOp::Ldmxcsr | SensitiveOp::Stmxcsr => {
                        if raw.encoding() == iced_x86::EncodingKind::VEX
                            && (self.ctx.legacy_features & (1 << 28) == 0
                                || self.ctx.cr4 & (1 << 18) == 0
                                || self.ctx.xcr0 & 6 != 6)
                        {
                            return self.raise(X86Exception::invalid_opcode(va));
                        }
                        if raw.encoding() != iced_x86::EncodingKind::VEX
                            && (self.ctx.cr0 & (1 << 2)) != 0
                        {
                            return self.raise(X86Exception::invalid_opcode(va));
                        }
                        if (self.ctx.cr0 & (1 << 3)) != 0 {
                            return self.raise(X86Exception::device_not_available(va));
                        }
                        let ea = compute_effective_va(raw, self.ctx);
                        if !is_canonical_va(ea) || !is_canonical_va(ea.wrapping_add(3)) {
                            return self.raise(X86Exception::general_protection(va, 0));
                        }
                        if let Err(exc) = crate::mmu::check_guest_alignment(
                            self.ctx,
                            mem,
                            ea,
                            4,
                            4,
                            if op == SensitiveOp::Stmxcsr {
                                SoftAccessKind::Write
                            } else {
                                SoftAccessKind::Read
                            },
                            va,
                        ) {
                            return self.raise(exc);
                        }
                        let mut bytes = [0; 4];
                        let result = if op == SensitiveOp::Stmxcsr {
                            bytes.copy_from_slice(&self.ctx.fxsave.0[24..28]);
                            write_guest_bytes(self.ctx, mem, ea, &bytes)
                        } else {
                            read_guest_bytes(self.ctx, mem, ea, &mut bytes, SoftAccessKind::Read)
                        };
                        if let Err(pf) = result {
                            return self.raise(pf.exception(va));
                        }
                        if op == SensitiveOp::Ldmxcsr {
                            if u32::from_le_bytes(bytes) & !GUEST_MXCSR_MASK != 0 {
                                return self.raise(X86Exception::general_protection(va, 0));
                            }
                            self.ctx.fxsave.0[24..28].copy_from_slice(&bytes);
                        }
                        self.ctx.rip = resume;
                        Ok(SoftCpuExit::Continue { next_rip: resume })
                    }
                    SensitiveOp::Rdssp { .. } => {
                        self.ctx.rip = resume;
                        Ok(SoftCpuExit::Continue { next_rip: resume })
                    }
                    SensitiveOp::Rdpkru | SensitiveOp::Wrpkru | SensitiveOp::Rdtscp => {
                        // These extensions are absent from this layer's CPUID/CR4 view.
                        self.raise(X86Exception::invalid_opcode(va))
                    }
                    SensitiveOp::Fnsave
                    | SensitiveOp::Fnstenv
                    | SensitiveOp::Fldenv
                    | SensitiveOp::Frstor
                    | SensitiveOp::Fwait => {
                        if let Err(exc) = emulate_legacy_x87(self.ctx, mem, raw, op, va) {
                            return self.raise(exc);
                        }
                        self.ctx.rip = resume;
                        Ok(SoftCpuExit::Continue { next_rip: resume })
                    }
                    SensitiveOp::Fxsave
                    | SensitiveOp::Xsave
                    | SensitiveOp::Xsaveopt
                    | SensitiveOp::Xsavec
                    | SensitiveOp::Fxrstor
                    | SensitiveOp::Xrstor => {
                        let advertised = match op {
                            SensitiveOp::Xsaveopt => self.cpuid.cpuid(0xd, 1).eax & 1 != 0,
                            SensitiveOp::Xsavec => self.cpuid.cpuid(0xd, 1).eax & 2 != 0,
                            SensitiveOp::Xsave | SensitiveOp::Xrstor => self.cpuid.supports_xsave(),
                            _ => true,
                        };
                        if !advertised {
                            return self.raise(X86Exception::invalid_opcode(va));
                        }
                        if let Err(exc) = emulate_xstate(self.ctx, mem, raw, op, va) {
                            return self.raise(exc);
                        }
                        self.ctx.rip = resume;
                        Ok(SoftCpuExit::Continue { next_rip: resume })
                    }
                    _ => {
                        self.ctx.rip = va;
                        Ok(SoftCpuExit::Sensitive {
                            rip: va,
                            next_rip: resume,
                            op,
                        })
                    }
                }
            }
        }
    }
}

// Intel SDM Vol. 1, chapter 13: only requested legacy components participate.
// No YMM/supervisor component is enabled or exposed by this CPU.
fn emulate_xstate<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    insn: &Instruction,
    op: SensitiveOp,
    ip: u64,
) -> Result<(), X86Exception> {
    let format64 = matches!(
        insn.mnemonic(),
        Mnemonic::Fxsave64
            | Mnemonic::Fxrstor64
            | Mnemonic::Xsave64
            | Mnemonic::Xsaveopt64
            | Mnemonic::Xsavec64
            | Mnemonic::Xrstor64
    );
    let ext = !matches!(op, SensitiveOp::Fxsave | SensitiveOp::Fxrstor);
    if ext && (ctx.cr4 & (1 << 18)) == 0 {
        return Err(X86Exception::invalid_opcode(ip));
    }
    if (ctx.cr0 & (1 << 3)) != 0 || (!ext && (ctx.cr0 & (1 << 2)) != 0) {
        return Err(X86Exception::device_not_available(ip));
    }
    let save = !matches!(op, SensitiveOp::Fxrstor | SensitiveOp::Xrstor);
    let compact = op == SensitiveOp::Xsavec;
    let ea = compute_effective_va(insn, ctx);
    if ea & (if ext { 63 } else { 15 }) != 0
        || !is_canonical_va(ea)
        || !is_canonical_va(ea.wrapping_add(if ext { 575 } else { 511 }))
    {
        return Err(X86Exception::general_protection(ip, 0));
    }
    let request = if ext {
        ((ctx.gpr[reg::RAX] as u32 as u64) | ((ctx.gpr[reg::RDX] as u32 as u64) << 32))
            & ctx.xcr0
            & XCR0_SHOWN
    } else {
        3
    };
    let mut area = [0u8; size_of::<XSave>()];
    let mut ranges = Vec::new();
    let fault = |fault: crate::mmu::SoftMemoryFault| fault.exception(ip);
    let mut state = request;
    let mut xcomp = 0;
    if ext {
        if !save || !compact {
            read_guest_bytes(
                ctx,
                mem,
                ea.wrapping_add(512),
                &mut area[512..576],
                // XSAVE/XSAVEOPT update XSTATE_BV as part of a write access.
                if save {
                    SoftAccessKind::Write
                } else {
                    SoftAccessKind::Read
                },
            )
            .map_err(fault)?;
        }
        let header = u64::from_le_bytes(
            area[512..520]
                .try_into()
                .map_err(|_| X86Exception::invalid_opcode(ip))?,
        );
        xcomp = u64::from_le_bytes(
            area[520..528]
                .try_into()
                .map_err(|_| X86Exception::invalid_opcode(ip))?,
        );
        if !save {
            if header & !ctx.xcr0 != 0
                || (xcomp != 0
                    && (xcomp & (1 << 63) == 0
                        || xcomp & !((1 << 63) | ctx.xcr0) != 0
                        || header & !xcomp != 0))
                // SDM Vol. 1 13.8.1 checks header bytes 8..24 for the
                // standard form; 13.8.2 checks bytes 16..64 when compacted.
                || area[528..if xcomp == 0 { 536 } else { 576 }].iter().any(|&b| b != 0)
            {
                return Err(X86Exception::general_protection(ip, 0));
            }
            state = header;
        } else {
            let bits = if compact {
                request
            } else {
                (header & !request) | request
            };
            area[512..520].copy_from_slice(&bits.to_le_bytes());
            if compact {
                area[520..528].copy_from_slice(&((1u64 << 63) | request).to_le_bytes());
                ranges.push((512, 576));
            } else {
                ranges.push((512, 520));
            }
        }
    }
    if !ext {
        ranges.push((0, if save { 464 } else { 512 }));
    } else {
        if request & 1 != 0 && (save || state & 1 != 0) {
            ranges.extend_from_slice(&[(0, 24), (32, 160)]);
        }
        // MXCSR belongs to both SSE and AVX save/restore requests.
        if (save || xcomp == 0) && request & 6 != 0
            || !save && xcomp != 0 && request & 2 != 0 && state & 2 != 0
        {
            ranges.push((24, 32));
        }
        if request & 2 != 0 && (save || state & 2 != 0) {
            ranges.push((160, 416));
        }
    }
    if ext && request & 4 != 0 && (save || state & 4 != 0) {
        ranges.push((offset_of!(XSave, ymm_hi), area.len()));
    }
    if save {
        area[576..].copy_from_slice(&ctx.ymm_hi128);
        let mut legacy = ctx.fxsave.clone();
        if !format64 {
            legacy.0[12..16].fill(0);
            legacy.0[12..14].copy_from_slice(&ctx.x87_code_selector.to_le_bytes());
            legacy.0[20..24].fill(0);
            legacy.0[20..22].copy_from_slice(&ctx.x87_data_selector.to_le_bytes());
        }
        if !ext {
            // Validate the nominal operand, but never overwrite software bytes
            // 464..512 (Intel SDM, FXSAVE layout).
            for off in [0, 511] {
                crate::mmu::translate_va(ctx, mem, ea.wrapping_add(off), SoftAccessKind::Write)
                    .map_err(|pf| X86Exception::page_fault(ip, pf.error_code, pf.cr2))?;
            }
        }
        for &(start, end) in &ranges {
            if start < 512 {
                area[start..end].copy_from_slice(&legacy.0[start..end]);
            }
            // Validate every touched page before publishing any component.
            if !is_canonical_va(ea.wrapping_add((end - 1) as u64)) {
                return Err(X86Exception::general_protection(ip, 0));
            }
            let mut off = start;
            while off < end {
                let va = ea.wrapping_add(off as u64);
                if !is_canonical_va(va) {
                    return Err(X86Exception::general_protection(ip, 0));
                }
                crate::mmu::translate_va(ctx, mem, va, SoftAccessKind::Write)
                    .map_err(|pf| X86Exception::page_fault(ip, pf.error_code, pf.cr2))?;
                off += (4096 - (va as usize & 4095)).min(end - off);
            }
        }
        for (start, end) in ranges {
            write_guest_bytes(ctx, mem, ea.wrapping_add(start as u64), &area[start..end])
                .map_err(fault)?;
        }
    } else {
        for &(start, end) in &ranges {
            let va = ea.wrapping_add(start as u64);
            if !is_canonical_va(va) || !is_canonical_va(ea.wrapping_add((end - 1) as u64)) {
                return Err(X86Exception::general_protection(ip, 0));
            }
            read_guest_bytes(ctx, mem, va, &mut area[start..end], SoftAccessKind::Read)
                .map_err(fault)?;
        }
        if request & 6 != 0
            && u32::from_le_bytes([area[24], area[25], area[26], area[27]]) & !GUEST_MXCSR_MASK != 0
        {
            return Err(X86Exception::general_protection(ip, 0));
        }
        let mut restored = ctx.fxsave.clone();
        if ext {
            let init = crate::context::FxsaveArea::default();
            if request & 1 != 0 && state & 1 == 0 {
                restored.0[..24].copy_from_slice(&init.0[..24]);
                restored.0[32..160].copy_from_slice(&init.0[32..160]);
            }
            if request & 2 != 0 && state & 2 == 0 {
                restored.0[160..416].fill(0);
            }
            if request & 2 != 0 && state & 2 == 0 && xcomp != 0 {
                restored.0[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
            }
        }
        for (start, end) in ranges {
            if start < 512 {
                restored.0[start..end].copy_from_slice(&area[start..end]);
            }
        }
        if request & 1 != 0 {
            if ext && state & 1 == 0 {
                ctx.x87_code_selector = 0;
                ctx.x87_data_selector = 0;
            } else if !format64 {
                ctx.x87_code_selector = u16::from_le_bytes([area[12], area[13]]);
                ctx.x87_data_selector = u16::from_le_bytes([area[20], area[21]]);
                restored.0[12..16].fill(0);
                restored.0[20..24].fill(0);
            }
        }
        if request & 1 != 0 {
            normalize_x87_exception_summary(&mut restored);
        }
        restored.0[28..32].copy_from_slice(&GUEST_MXCSR_MASK.to_le_bytes());
        ctx.fxsave = restored;
        if ext && request & 4 != 0 {
            if state & 4 != 0 {
                ctx.ymm_hi128.copy_from_slice(&area[576..]);
            } else {
                ctx.ymm_hi128.fill(0);
            }
        }
    }
    Ok(())
}

/// The state gets a new top of the stack, from the upper byte of a status word. The registers themselves stay where they
/// are, but the image counts them from the top on.
fn turn_x87_registers(state: &mut crate::context::FxsaveArea, status: u8) {
    let top = |status: u8| usize::from(status >> 3 & 7);
    let by = (top(status) + 8 - top(state.0[3])) % 8;
    state.0[32..160].rotate_left(by * 16);
}

// SDM Vol. 1 ch. 8: environment restores derive ES/B from exception
// flags and masks, rather than trusting those summary bits in the image.
fn normalize_x87_exception_summary(state: &mut crate::context::FxsaveArea) {
    let control = u16::from_le_bytes([state.0[0], state.0[1]]);
    let mut status = u16::from_le_bytes([state.0[2], state.0[3]]) & !0x8080;
    if status & !control & 0x3f != 0 {
        status |= 0x8080;
    }
    state.0[2..4].copy_from_slice(&status.to_le_bytes());
}

/// Intel SDM Vol. 1, x87 environment and FSAVE/FXSAVE formats. The largest
/// legacy image is 108 bytes; no legacy state instruction executes on host RAM.
fn emulate_legacy_x87<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    insn: &Instruction,
    op: SensitiveOp,
    ip: u64,
) -> Result<(), X86Exception> {
    if op == SensitiveOp::Fwait {
        if (ctx.cr0 & 0xa) == 0xa {
            return Err(X86Exception::device_not_available(ip));
        }
        let cw = u16::from_le_bytes([ctx.fxsave.0[0], ctx.fxsave.0[1]]);
        let sw = u16::from_le_bytes([ctx.fxsave.0[2], ctx.fxsave.0[3]]);
        return if sw & !cw & 0x3f != 0 {
            Err(X86Exception::new(
                X86ExceptionVector::X87FloatingPoint,
                ip,
                None,
                None,
            ))
        } else {
            Ok(())
        };
    }
    if (ctx.cr0 & 0xc) != 0 {
        return Err(X86Exception::device_not_available(ip));
    }
    if matches!(op, SensitiveOp::Fldenv | SensitiveOp::Frstor) {
        let cw = u16::from_le_bytes([ctx.fxsave.0[0], ctx.fxsave.0[1]]);
        let sw = u16::from_le_bytes([ctx.fxsave.0[2], ctx.fxsave.0[3]]);
        if sw & !cw & 0x3f != 0 {
            return Err(X86Exception::new(
                X86ExceptionVector::X87FloatingPoint,
                ip,
                None,
                None,
            ));
        }
    }
    let size = insn.memory_size().size();
    let full = matches!(op, SensitiveOp::Fnsave | SensitiveOp::Frstor);
    let env_len = match (size, full) {
        (108, true) | (28, false) => 28,
        (94, true) | (14, false) => 14,
        _ => return Err(X86Exception::invalid_opcode(ip)),
    };
    let ea = compute_effective_va(insn, ctx);
    if !is_canonical_va(ea) || !is_canonical_va(ea.wrapping_add((size - 1) as u64)) {
        return Err(X86Exception::general_protection(ip, 0));
    }
    let save = matches!(op, SensitiveOp::Fnsave | SensitiveOp::Fnstenv);
    crate::mmu::check_guest_alignment(
        ctx,
        mem,
        ea,
        size,
        if env_len == 28 { 4 } else { 2 },
        if save {
            SoftAccessKind::Write
        } else {
            SoftAccessKind::Read
        },
        ip,
    )?;
    let mut image = [0u8; 108];
    let fault = |fault: crate::mmu::SoftMemoryFault| fault.exception(ip);
    let (cw, sw, tag, fip, fcs, fdp, fds) = if env_len == 28 {
        (0, 4, 8, 12, 16, 20, 24)
    } else {
        (0, 2, 4, 6, 8, 10, 12)
    };
    if save {
        image[cw..cw + 2].copy_from_slice(&ctx.fxsave.0[..2]);
        image[sw..sw + 2].copy_from_slice(&ctx.fxsave.0[2..4]);
        let top = (u16::from_le_bytes([ctx.fxsave.0[2], ctx.fxsave.0[3]]) >> 11) as usize & 7;
        let mut tags = 0u16;
        for physical in 0..8 {
            let logical = (physical + 8 - top) & 7;
            let off = 32 + logical * 16;
            let significand = u64::from_le_bytes(
                ctx.fxsave.0[off..off + 8]
                    .try_into()
                    .map_err(|_| X86Exception::invalid_opcode(ip))?,
            );
            let exp = u16::from_le_bytes([ctx.fxsave.0[off + 8], ctx.fxsave.0[off + 9]]) & 0x7fff;
            let kind = if ctx.fxsave.0[4] & (1 << physical) == 0 {
                3
            } else if exp == 0 && significand == 0 {
                1
            } else if exp == 0 || exp == 0x7fff || significand >> 63 == 0 {
                2
            } else {
                0
            };
            tags |= kind << (physical * 2);
            if full {
                image[env_len + logical * 10..env_len + logical * 10 + 10]
                    .copy_from_slice(&ctx.fxsave.0[off..off + 10]);
            }
        }
        image[tag..tag + 2].copy_from_slice(&tags.to_le_bytes());
        let ptr_width = if env_len == 28 { 4 } else { 2 };
        image[fip..fip + ptr_width].copy_from_slice(&ctx.fxsave.0[8..8 + ptr_width]);
        image[fdp..fdp + ptr_width].copy_from_slice(&ctx.fxsave.0[16..16 + ptr_width]);
        image[fcs..fcs + 2].copy_from_slice(&ctx.x87_code_selector.to_le_bytes());
        image[fds..fds + 2].copy_from_slice(&ctx.x87_data_selector.to_le_bytes());
        if env_len == 28 {
            image[18..20].copy_from_slice(&ctx.fxsave.0[6..8]);
            for off in [2, 6, 10, 26] {
                image[off..off + 2].fill(0xff);
            }
        }
        write_guest_bytes(ctx, mem, ea, &image[..size]).map_err(fault)?;
        if full {
            // FNSAVE initializes x87 only; SSE state is unaffected. The registers are empty now, but keep their bits.
            let initial = crate::context::FxsaveArea::default();
            turn_x87_registers(&mut ctx.fxsave, initial.0[3]);
            ctx.fxsave.0[..24].copy_from_slice(&initial.0[..24]);
            ctx.x87_code_selector = 0;
            ctx.x87_data_selector = 0;
        } else {
            ctx.fxsave.0[0] |= 0x3f;
            // The stored environment retains the pending exception summary;
            // masking all exceptions clears ES/B in the live environment.
            ctx.fxsave.0[2] &= !0x80;
            ctx.fxsave.0[3] &= !0x80;
        }
    } else {
        read_guest_bytes(ctx, mem, ea, &mut image[..size], SoftAccessKind::Read).map_err(fault)?;
        let mut restored = ctx.fxsave.clone();
        // In the control word, bit 6 is always 1. Bit 7 and the last three are always 0.
        restored.0[0] = image[cw] & 0x7f | 0x40;
        restored.0[1] = image[cw + 1] & 0x1f;
        turn_x87_registers(&mut restored, image[sw + 1]);
        restored.0[2..4].copy_from_slice(&image[sw..sw + 2]);
        normalize_x87_exception_summary(&mut restored);
        let tags = u16::from_le_bytes([image[tag], image[tag + 1]]);
        restored.0[4] = (0..8).fold(0u8, |v, i| {
            v | if (tags >> (i * 2)) & 3 != 3 {
                1 << i
            } else {
                0
            }
        });
        let ptr_width = if env_len == 28 { 4 } else { 2 };
        restored.0[8..24].fill(0);
        restored.0[8..8 + ptr_width].copy_from_slice(&image[fip..fip + ptr_width]);
        restored.0[16..16 + ptr_width].copy_from_slice(&image[fdp..fdp + ptr_width]);
        if env_len == 28 {
            restored.0[6..8].copy_from_slice(&image[18..20]);
        }
        if full {
            for i in 0..8 {
                restored.0[32 + i * 16..42 + i * 16]
                    .copy_from_slice(&image[env_len + i * 10..env_len + i * 10 + 10]);
            }
        }
        ctx.x87_code_selector = u16::from_le_bytes([image[fcs], image[fcs + 1]]);
        ctx.x87_data_selector = u16::from_le_bytes([image[fds], image[fds + 1]]);
        restored.0[28..32].copy_from_slice(&GUEST_MXCSR_MASK.to_le_bytes());
        ctx.fxsave = restored;
    }
    Ok(())
}

#[cfg(test)]
mod cpuid_admission_tests {
    use super::*;

    struct CryptoOnly;
    impl CpuidAuthority for CryptoOnly {
        fn mirrors_osxsave(&self) -> bool {
            false
        }
        fn cpuid(&self, leaf: u32, _subleaf: u32) -> crate::CpuidRegs {
            if leaf == 1 {
                crate::CpuidRegs {
                    ecx: 1 << 25,
                    ..Default::default()
                }
            } else {
                crate::CpuidRegs::default()
            }
        }
    }

    #[test]
    fn legacy_crypto_profile_does_not_require_host_vector_storage() {
        let extents = ExtentTable::new();
        let mut cpu = SoftCpu::new(&extents).unwrap();
        let constructed = SoftCpu::with_view_but(
            &extents,
            Box::new(CryptoOnly),
            CpuBudget::DEFAULT,
            Some("avx2"),
        );
        let replaced = cpu.set_view_but(Box::new(CryptoOnly), Some("avx2"));
        assert!(constructed.is_ok());
        assert_eq!(replaced, Ok(()));
        assert_eq!(cpu.cpuid_view().cpuid(1, 0), CryptoOnly.cpuid(1, 0));
    }

    #[test]
    fn cpuid_admission_refuses_missing_host_features_before_mutating_cpu() {
        let extents = ExtentTable::new();
        let mut cpu = SoftCpu::new(&extents).unwrap();
        for feature in [
            "sse3",
            "ssse3",
            "sse4.1",
            "sse4.2",
            "avx",
            "avx2",
            "fma",
            "f16c",
            "bmi1",
            "bmi2",
            "movbe",
            "aes",
            "pclmulqdq",
            "clflush",
        ] {
            let view = crate::GuestCpuidView::default()
                .with_apic_id(7)
                .with_tsc_hz(1_000_000_000);
            let result =
                SoftCpu::with_view_but(&extents, Box::new(view), CpuBudget::DEFAULT, Some(feature));
            let replaced = cpu.set_view_but(Box::new(view), Some(feature));
            assert!(
                matches!(result, Err(SoftCpuNewError::UnsupportedHostFeature(f)) if f == feature),
                "{feature}"
            );
            assert_eq!(
                replaced,
                Err(SoftCpuNewError::UnsupportedHostFeature(feature))
            );
            assert_eq!(
                cpu.cpuid_view().cpuid(1, 0),
                GuestCpuidView::default().cpuid(1, 0)
            );
            assert_eq!(cpu.context().tsc_hz, crate::cpuid::DEFAULT_TSC_HZ);
        }
    }
}
