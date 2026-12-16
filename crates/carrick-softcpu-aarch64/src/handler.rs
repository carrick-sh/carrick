//! Exit handlers: the Rust half of the copy-through engine. A block exits
//! before an instruction it cannot run natively; the handler performs that one
//! instruction against `CpuState` and `GuestMemory` and leaves `cpu.pc` at the
//! next guest PC (the exception vector, the branch target or PC+4).
//! Semantics: Arm ARM DDI0487G.a C6.2 instruction pages (LDR/STR/LDP/STP,
//! LDXR/STXR, LDADD, BR/BLR/RET, MSR immediate), D1.10/D1.11 exception entry
//! and return (via `exception`), and D13.2 register access (via `state`).
//! Data alignment is checked before translation; with SCTLR_EL1.M set every
//! access uses stage-1 translation (`mmu`) and its faults are
//! taken as EL1 data aborts.
use crate::exception::{
    DataAccess, Exception, ExceptionOutcome, ProviderExit, WaitInstruction, eret, take_exception,
};
use crate::mmu::{self, AccessClass, Stage1Error, Stage1MemoryType};
use crate::state::{
    CpuState, DC_ZVA_BYTES, ExceptionLevel, InterruptMasks, ProgramCounter, RegisterValue,
    StackSelect, SystemAccessException, SystemValue, VirtualAddress,
};
use crate::translate::GuestInstruction;
use crate::{
    AtomicTransferKind, Barrier, BarrierKind, Branch, Crc32, CrcPolynomial, Decoded, ExceptionKind,
    Extend, GUEST_CPU_PROFILE, Hint, IcOperation, Immediate16, Instruction, MemoryAddress,
    MemoryIndex, MemoryOperation, MemoryRegister, MemorySize, OperandRegister, PstateField,
    RegisterBranch, StructureLayout, StructureMemory, StructureWriteback, SystemDirection,
    SystemRegister, TlbiOperation, Width,
};
use carrick_guest_arch::{FrameGpa, Gpa, GuestVa};
use carrick_mmu_core::aarch64::stage1_walk::Aarch64Fault;
use carrick_mmu_core::stage1::{LeafAccess, Stage1Leaf};

/// A guest access guest memory cannot serve (an unbacked physical address,
/// such as MMIO). Not an architectural abort: stage-1 faults are delivered
/// as aborts through `mmu`; this is the provider's boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryFault {
    pub address: VirtualAddress,
}

/// Identifies the bytes and backing of one guest-physical code frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeGeneration(pub u64);

/// Naturally aligned scalar width for host-coherent atomic memory operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomicWidth {
    U8,
    U16,
    U32,
    U64,
}

impl AtomicWidth {
    pub const fn bytes(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::U16 => 2,
            Self::U32 => 4,
            Self::U64 => 8,
        }
    }

    pub const fn mask(self) -> u64 {
        match self {
            Self::U8 => 0xff,
            Self::U16 => 0xffff,
            Self::U32 => 0xffff_ffff,
            Self::U64 => u64::MAX,
        }
    }

    pub(crate) const fn from_memory_size(size: MemorySize) -> Option<Self> {
        match size {
            MemorySize::Byte => Some(Self::U8),
            MemorySize::Half => Some(Self::U16),
            MemorySize::Word => Some(Self::U32),
            MemorySize::Double => Some(Self::U64),
            MemorySize::Quad => None,
        }
    }
}

/// Memory ordering for host-coherent atomic memory operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomicOrdering {
    Relaxed,
    Acquire,
    Release,
    AcqRel,
}

/// Guest memory as the handlers see it. Little-endian data. Addresses are
/// physical: with SCTLR_EL1.M clear they equal the virtual address, with M
/// set they are the stage-1 output.
pub trait GuestMemory {
    fn read(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault>;
    fn write(&mut self, address: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault>;

    /// Naturally aligned, host-coherent atomic load of `width` bytes.
    fn atomic_load(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        _ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        let mut bytes = [0u8; 8];
        self.read(address, &mut bytes[..width.bytes()])?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// Naturally aligned, host-coherent atomic store of `width` bytes.
    fn atomic_store(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        value: u64,
        _ordering: AtomicOrdering,
    ) -> Result<(), MemoryFault> {
        self.write(address, &value.to_le_bytes()[..width.bytes()])
    }

    /// Naturally aligned, host-coherent compare-and-swap of `width` bytes.
    /// Returns `Ok(true)` iff memory equalled `expected` (truncated to `width`)
    /// and was atomically replaced with `desired`.
    fn atomic_compare_exchange(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        expected: u64,
        desired: u64,
        _success: AtomicOrdering,
        _failure: AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        let current = self.atomic_load(address, width, AtomicOrdering::Relaxed)?;
        if current != (expected & width.mask()) {
            return Ok(false);
        }
        self.atomic_store(address, width, desired, AtomicOrdering::Relaxed)?;
        Ok(true)
    }

    /// Naturally aligned, host-coherent atomic fetch-add of `width` bytes.
    /// Returns the previous zero-extended value.
    fn atomic_fetch_add(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        addend: u64,
        _ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        let old = self.atomic_load(address, width, AtomicOrdering::Relaxed)?;
        let next = old.wrapping_add(addend) & width.mask();
        self.atomic_store(address, width, next, AtomicOrdering::Relaxed)?;
        Ok(old)
    }

    /// 16-byte aligned, host-coherent 128-bit load returning `(lo, hi)`.
    fn atomic_load_u128(
        &mut self,
        address: VirtualAddress,
        _ordering: AtomicOrdering,
    ) -> Result<(u64, u64), MemoryFault> {
        let mut bytes = [0u8; 16];
        self.read(address, &mut bytes)?;
        let lo = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let hi = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        Ok((lo, hi))
    }

    /// 16-byte aligned, host-coherent 128-bit compare-and-swap over `(lo, hi)`.
    fn atomic_compare_exchange_u128(
        &mut self,
        address: VirtualAddress,
        expected: (u64, u64),
        desired: (u64, u64),
        _success: AtomicOrdering,
        _failure: AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        let current = self.atomic_load_u128(address, AtomicOrdering::Relaxed)?;
        if current != expected {
            return Ok(false);
        }
        let mut bytes = [0u8; 16];
        bytes[0..8].copy_from_slice(&desired.0.to_le_bytes());
        bytes[8..16].copy_from_slice(&desired.1.to_le_bytes());
        self.write(address, &bytes)?;
        Ok(true)
    }

    /// Fetch instruction bytes from a physical address. Defaults to
    /// [`Self::read`] for flat memory providers; stage-2 memory providers
    /// enforce stage-2 execute permission here independently of stage-1
    /// `UXN`/`PXN`.
    fn fetch(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.read(address, bytes)
    }

    /// Resolve one 4 KiB guest-physical RAM frame to a lifetime-bound,
    /// non-`Copy`, permission-typed [`carrick_softmmu::InlineRamPage`] tied
    /// directly to `&self`.
    ///
    /// Borrowing `&self` ensures safe code cannot unmap, re-protect, or drop
    /// `self` while the returned loan exists. For exclusive dispatcher runs
    /// that also mutate guest memory (`read`/`write`/`mark_code_page`),
    /// providers expose pinned run-scoped loans through
    /// [`Self::enter_inline_run`] / [`InlineRunMemory::inline_ram_page_for_run`].
    fn inline_ram_page(
        &self,
        _frame: FrameGpa,
        _writable: bool,
    ) -> Option<carrick_softmmu::InlineRamPage<'_>> {
        None
    }

    /// Enter an exclusive dispatch run over `&mut self` with a rank-2 scoped
    /// [`InlineRunMemory<'run>`] view whose lifetime `'run` strictly confines
    /// any pinned [`carrick_softmmu::InlineRamPage<'run>`] loans to the body
    /// of `f`.
    ///
    /// Default wraps `&mut self` in an unpinned view whose
    /// [`InlineRunMemory::inline_ram_page_for_run`] returns `None`. Audited
    /// stage-2 providers (`SoftStage2`, `SoftMemory`) override this with a
    /// private run view that holds `&'run mut Self` exclusively and exposes no
    /// unmap or permission-downgrade methods during `'run`.
    fn enter_inline_run<R>(
        &mut self,
        f: impl for<'a, 'run> FnOnce(&'a mut (dyn InlineRunMemory<'run> + 'a)) -> R,
    ) -> R
    where
        Self: Sized,
    {
        let mut view = UnpinnedRunView(self);
        f(&mut view)
    }

    /// Identify the inventory whose code generations stay valid across
    /// dispatcher calls. The dispatcher still rechecks the execute mapping
    /// and frame generation at every cold entry. Memory without this
    /// guarantee keeps residency scoped to one dispatcher call.
    fn code_cache_domain(&self) -> Option<carrick_softmmu::ExtentTableId> {
        None
    }

    /// Monotonic non-zero domain code-invalidation epoch (`0` when untracked
    /// or exhausted, failing closed so in-JIT chain links do not persist
    /// across dispatcher calls). Must advance on every code-page write,
    /// `invalidate_code_frame`, execute-permission removal, or extent unmap.
    fn code_epoch(&self) -> u64 {
        0
    }

    /// Monotonic non-zero stage-1/stage-2 TLB invalidation epoch (`0` when
    /// untracked or exhausted, failing closed so `PhysicalTlb` and chain links
    /// do not persist across dispatcher calls). Must advance on every stage-2
    /// unmap/permission edit and every guest `TLBI` via [`Self::record_tlbi`].
    fn tlb_generation(&self) -> u64 {
        0
    }

    /// Record a guest `TLBI` against a shared memory owner so peer vCPUs
    /// observe the bumped [`Self::tlb_generation`].
    fn record_tlbi(&mut self) {}

    /// A generation is supplied only for a fully readable code frame whose
    /// memory owner tracks all guest and host writes and backing changes.
    /// The owner must never reuse a generation for changed bytes or backing
    /// during a run, and must exclude concurrent mutation during dispatch.
    /// Untracked memory is translated afresh.
    fn code_generation(&self, _frame: FrameGpa) -> Option<CodeGeneration> {
        None
    }

    /// Invalidate all resident translations for this frame, including aliases.
    /// False asks the dispatcher to discard its cache when the provider
    /// cannot revoke a physical code identity.
    fn invalidate_code_frame(&mut self, _frame: FrameGpa) -> Result<bool, MemoryFault> {
        Ok(false)
    }

    /// Activate tracking for a frame before publishing a resident block.
    /// Owners that already track every frame can return the current generation.
    fn mark_code_page(&mut self, frame: FrameGpa) -> Option<CodeGeneration> {
        self.code_generation(frame)
    }

    /// Whether this provider serves one local stage-1 seat for the duration
    /// of a dispatcher run. Shared providers must leave this disabled until
    /// their external invalidations are delivered before translation reuse.
    fn stage1_is_local(&self) -> bool {
        false
    }

    /// Translate a single-page access with stage 1 enabled, retaining its
    /// `MAIR_EL1`-selected [`Stage1MemoryType`]. The dispatcher wrapper may
    /// reuse successful walks within the current run and install `Normal`
    /// pages into `SoftTlbPlane`.
    #[doc(hidden)]
    fn translate_stage1_with_type(
        &mut self,
        cpu: &CpuState,
        va: GuestVa,
        access: LeafAccess,
        class: AccessClass,
    ) -> Result<(Gpa, Stage1MemoryType), Stage1Error>
    where
        Self: Sized,
    {
        mmu::walk(cpu, self, va.raw(), access, class).map(|leaf| {
            (
                Gpa::from_frame_gpa(leaf.output()),
                Stage1MemoryType::from_mair(cpu.el1.mair.0, leaf.attr_index()),
            )
        })
    }

    /// Translate a single-page access with stage 1 enabled. The dispatcher
    /// wrapper may reuse successful walks within the current run.
    #[doc(hidden)]
    fn translate_stage1(
        &mut self,
        cpu: &CpuState,
        va: GuestVa,
        access: LeafAccess,
        class: AccessClass,
    ) -> Result<Gpa, Stage1Error>
    where
        Self: Sized,
    {
        self.translate_stage1_with_type(cpu, va, access, class)
            .map(|(pa, _)| pa)
    }

    /// Observe an attempted hardware-format stage-1 walk, including faults.
    fn record_stage1_walk(&mut self) {}
}

/// Guest-memory view active for one rank-2 exclusive dispatch run `'run`
/// entered through [`GuestMemory::enter_inline_run`].
///
/// Deliberately does **not** extend [`GuestMemory`] and exposes **no**
/// `mark_code_page`, unmap, permission-downgrade, or drop operations. Because
/// `'run` is universally quantified (`for<'run>`) and nothing reachable through
/// `InlineRunMemory<'run>` can unmap a frame, downgrade stage-2 permissions,
/// or transition a writable non-code frame into a code-tracked frame, every
/// [`carrick_softmmu::InlineRamPage<'run>`] returned by
/// [`Self::inline_ram_page_for_run`] remains valid for the entire run `'run`
/// and can never escape the closure or outlive a code-page transition.
pub trait InlineRunMemory<'run> {
    fn read(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault>;
    fn write(&mut self, address: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault>;

    fn atomic_load(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        _ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        let mut bytes = [0u8; 8];
        self.read(address, &mut bytes[..width.bytes()])?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn atomic_store(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        value: u64,
        _ordering: AtomicOrdering,
    ) -> Result<(), MemoryFault> {
        self.write(address, &value.to_le_bytes()[..width.bytes()])
    }

    fn atomic_compare_exchange(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        expected: u64,
        desired: u64,
        _success: AtomicOrdering,
        _failure: AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        let current = self.atomic_load(address, width, AtomicOrdering::Relaxed)?;
        if current != (expected & width.mask()) {
            return Ok(false);
        }
        self.atomic_store(address, width, desired, AtomicOrdering::Relaxed)?;
        Ok(true)
    }

    fn atomic_fetch_add(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        addend: u64,
        _ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        let old = self.atomic_load(address, width, AtomicOrdering::Relaxed)?;
        let next = old.wrapping_add(addend) & width.mask();
        self.atomic_store(address, width, next, AtomicOrdering::Relaxed)?;
        Ok(old)
    }

    fn atomic_load_u128(
        &mut self,
        address: VirtualAddress,
        _ordering: AtomicOrdering,
    ) -> Result<(u64, u64), MemoryFault> {
        let mut bytes = [0u8; 16];
        self.read(address, &mut bytes)?;
        let lo = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let hi = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        Ok((lo, hi))
    }

    fn atomic_compare_exchange_u128(
        &mut self,
        address: VirtualAddress,
        expected: (u64, u64),
        desired: (u64, u64),
        _success: AtomicOrdering,
        _failure: AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        let current = self.atomic_load_u128(address, AtomicOrdering::Relaxed)?;
        if current != expected {
            return Ok(false);
        }
        let mut bytes = [0u8; 16];
        bytes[0..8].copy_from_slice(&desired.0.to_le_bytes());
        bytes[8..16].copy_from_slice(&desired.1.to_le_bytes());
        self.write(address, &bytes)?;
        Ok(true)
    }

    fn fetch(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.read(address, bytes)
    }

    fn code_cache_domain(&self) -> Option<carrick_softmmu::ExtentTableId> {
        None
    }

    fn code_epoch(&self) -> u64 {
        0
    }

    fn tlb_generation(&self) -> u64 {
        0
    }

    fn record_tlbi(&mut self) {}

    fn code_generation(&self, _frame: FrameGpa) -> Option<CodeGeneration> {
        None
    }

    fn invalidate_code_frame(&mut self, _frame: FrameGpa) -> Result<bool, MemoryFault> {
        Ok(false)
    }

    fn stage1_is_local(&self) -> bool {
        false
    }

    fn record_stage1_walk(&mut self) {}

    /// Resolve one 4 KiB RAM frame into a pinned loan valid for the entire
    /// rank-2 run `'run`, or `None` when stage-2 lacks the requested
    /// permission, the frame is code-tracked on a write request, or the
    /// provider does not pin RAM across runs.
    fn inline_ram_page_for_run(
        &self,
        _frame: FrameGpa,
        _writable: bool,
    ) -> Option<carrick_softmmu::InlineRamPage<'run>> {
        None
    }
}

pub(crate) struct UnpinnedRunView<'a, M: ?Sized>(pub(crate) &'a mut M);

impl<M: GuestMemory + ?Sized> InlineRunMemory<'_> for UnpinnedRunView<'_, M> {
    fn read(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.0.read(address, bytes)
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

    fn atomic_compare_exchange(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        expected: u64,
        desired: u64,
        success: AtomicOrdering,
        failure: AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        self.0
            .atomic_compare_exchange(address, width, expected, desired, success, failure)
    }

    fn atomic_fetch_add(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        addend: u64,
        ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        self.0.atomic_fetch_add(address, width, addend, ordering)
    }

    fn atomic_load_u128(
        &mut self,
        address: VirtualAddress,
        ordering: AtomicOrdering,
    ) -> Result<(u64, u64), MemoryFault> {
        self.0.atomic_load_u128(address, ordering)
    }

    fn atomic_compare_exchange_u128(
        &mut self,
        address: VirtualAddress,
        expected: (u64, u64),
        desired: (u64, u64),
        success: AtomicOrdering,
        failure: AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        self.0
            .atomic_compare_exchange_u128(address, expected, desired, success, failure)
    }

    fn fetch(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.0.fetch(address, bytes)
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

    fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
        self.0.code_generation(frame)
    }

    fn invalidate_code_frame(&mut self, frame: FrameGpa) -> Result<bool, MemoryFault> {
        self.0.invalidate_code_frame(frame)
    }

    fn stage1_is_local(&self) -> bool {
        self.0.stage1_is_local()
    }

    fn record_stage1_walk(&mut self) {
        self.0.record_stage1_walk();
    }
}

/// 64-byte exclusive reservation granule mask (matching `DC_ZVA_BYTES` /
/// `CTR_EL0.ERG`).
const EXCLUSIVE_GRANULE_MASK: u64 = !63;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExclusiveAccess {
    Scalar { width: AtomicWidth, expected: u64 },
    PairU64 { expected: u64 },
    PairU128 { expected: (u64, u64) },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExclusiveReservation {
    va: u64,
    pa: u64,
    access: ExclusiveAccess,
}

/// The virtual per-CPU exclusive monitor (D1.7 local monitor): a host
/// reservation never survives a handler, so the monitor records the guest VA,
/// translated physical address, access shape, and observed value so that
/// `StoreExclusive` commits via host-coherent CAS against concurrent host
/// threads (e.g. `WaitService` mutating `ZoneTables`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ExclusiveMonitor {
    reservation: Option<ExclusiveReservation>,
}

impl ExclusiveMonitor {
    pub fn clear(&mut self) {
        self.reservation = None;
    }

    pub fn is_open(&self) -> bool {
        self.reservation.is_some()
    }

    fn invalidate_range(&mut self, pa: u64, len: usize) {
        let Some(res) = self.reservation else {
            return;
        };
        if len == 0 {
            return;
        }
        let res_granule = res.pa & EXCLUSIVE_GRANULE_MASK;
        let first = pa & EXCLUSIVE_GRANULE_MASK;
        let last = pa.saturating_add(len as u64 - 1) & EXCLUSIVE_GRANULE_MASK;
        if res_granule >= first && res_granule <= last {
            self.reservation = None;
        }
    }
}

/// Architectural `TLBI` operation together with its source register value `Xt`
/// (Arm ARM D5.10.2: `VA[55:12]` in `[43:0]`, `ASID` in `[63:48]`, `TTL` in
/// `[47:44]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlbiNotice {
    pub operation: TlbiOperation,
    pub operand: u64,
}

/// Something the handler's owner must apply or decide; the instruction has
/// retired unless stated otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// HVC at EL1: Carrick's provider boundary. PC is the next instruction.
    ProviderExit(ProviderExit),
    Tlbi(TlbiNotice),
    Ic(IcOperation),
    /// The physical owner has invalidated the translated frame generation.
    IcFrame(FrameGpa),
    Hint(Hint),
    /// MSR SCTLR_EL1 would set M under a TCR_EL1 the stage-1 walker does
    /// not admit. Not retired.
    MmuEnable {
        value: SystemValue,
    },
    /// Not retired: guest memory could not serve this (physical) access.
    MemoryFault(MemoryFault),
    /// Not retired: the stage-1 walk could not run (descriptor memory
    /// refused, or translation enabled under an unadmitted TCR_EL1).
    Translation(Stage1Error),
    /// Not retired: decoded, but not implemented by this slice.
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Retired; continue at `cpu.pc` (including SVC's exception entry).
    Continue,
    /// Entered a guest exception without retiring the instruction.
    Fault,
    Event(Event),
}

fn next(cpu: &mut CpuState) {
    cpu.pc = ProgramCounter(cpu.pc.0.wrapping_add(4));
}

fn undefined(cpu: &mut CpuState) -> Outcome {
    take_exception(cpu, Exception::Unknown);
    Outcome::Fault
}

fn operand(cpu: &CpuState, r: OperandRegister) -> u64 {
    cpu.read_operand(r).0
}

fn set_operand(cpu: &mut CpuState, r: OperandRegister, value: u64) {
    cpu.write_operand(r, RegisterValue(value));
}

/// D13.2.116: SCTLR_EL1 is op0=3, op1=0, CRn=1, CRm=0, op2=0.
fn is_sctlr(r: SystemRegister) -> bool {
    (r.op0, r.op1, r.crn, r.crm, r.op2) == (3, 0, 1, 0, 0)
}

fn read_system_register(
    cpu: &mut CpuState,
    register: SystemRegister,
    rt: OperandRegister,
) -> Result<SystemValue, SystemAccessException> {
    if let Some(value) = GUEST_CPU_PROFILE.read_id(register, cpu.pstate.el) {
        return Ok(value);
    }
    // D13.8 CNTPCT_EL0 and CNTKCTL_EL1. Without an EL2 counter offset,
    // physical and virtual views read the same provider-owned count.
    if (
        register.op0,
        register.op1,
        register.crn,
        register.crm,
        register.op2,
    ) == (3, 3, 14, 0, 1)
    {
        if cpu.pstate.el == ExceptionLevel::El0 && cpu.el1.cntkctl.0 & 1 == 0 {
            return Err(SystemAccessException::sys64(register, rt, true));
        }
        cpu.sample_counter();
        return Ok(cpu.named.cntvct);
    }
    cpu.mrs(register, rt)
}

/// Perform the instruction a block exited on. `cpu.pc` must equal `i.pc()`.
pub fn execute(
    cpu: &mut CpuState,
    monitor: &mut ExclusiveMonitor,
    memory: &mut impl GuestMemory,
    i: &GuestInstruction,
) -> Outcome {
    debug_assert_eq!(cpu.pc, i.pc());
    if !GUEST_CPU_PROFILE.admits(i.instruction(), cpu.pstate.el) {
        return undefined(cpu);
    }
    match i.instruction() {
        Instruction::Crc32(crc) => {
            execute_crc32(cpu, crc);
            next(cpu);
            Outcome::Continue
        }
        Instruction::SystemAccess(a) => match a.direction {
            SystemDirection::Read => match read_system_register(cpu, a.encoding, a.rt) {
                Ok(v) => {
                    set_operand(cpu, a.rt, v.0);
                    next(cpu);
                    Outcome::Continue
                }
                Err(e) => system_trap(cpu, e),
            },
            SystemDirection::Write => {
                let value = SystemValue(operand(cpu, a.rt));
                // Setting M under a TCR_EL1 the walker does not admit stops;
                // an admitted regime enables translation (`mmu`).
                if is_sctlr(a.encoding)
                    && cpu.pstate.el == ExceptionLevel::El1
                    && value.0 & 1 != 0
                    && cpu.el1.sctlr.0 & 1 == 0
                    && mmu::regime(cpu).is_err()
                {
                    return Outcome::Event(Event::MmuEnable { value });
                }
                match cpu.msr(a.encoding, a.rt, value) {
                    Ok(()) => {
                        next(cpu);
                        Outcome::Continue
                    }
                    Err(e) => system_trap(cpu, e),
                }
            }
        },
        Instruction::PstateImmediate(p) => pstate(cpu, i.word(), p.field, p.immediate),
        Instruction::InstructionCache(op) => match op {
            IcOperation::Ialluis | IcOperation::Iallu => {
                // C5.3 Table C5-6: the whole-cache forms require EL1.
                if cpu.pstate.el == ExceptionLevel::El0 {
                    return undefined(cpu);
                }
                next(cpu);
                Outcome::Event(Event::Ic(op))
            }
            IcOperation::Ivau(rt) => {
                if cpu.pstate.el == ExceptionLevel::El0 && !cpu.el1.sctlr.uci() {
                    return sys_trap(cpu, i.word(), rt);
                }
                let address = operand(cpu, rt);
                // Translate as a data cache-maintenance address, not as a
                // fetch: execute permission is not needed to invalidate it.
                match mmu::translate(
                    cpu,
                    memory,
                    address,
                    LeafAccess::Read,
                    AccessClass::Ordinary,
                ) {
                    Ok(pa) => {
                        let frame = FrameGpa::new(pa & !(PAGE - 1));
                        let event = match memory.invalidate_code_frame(frame) {
                            Ok(true) => Event::IcFrame(frame),
                            Ok(false) => Event::Ic(op),
                            Err(fault) => return Outcome::Event(Event::MemoryFault(fault)),
                        };
                        next(cpu);
                        Outcome::Event(event)
                    }
                    Err(Stage1Error::Abort(fault)) => enter_memory_exception(
                        cpu,
                        mmu::fault_status(fault).map(|status| Exception::CacheMaintenanceAbort {
                            status,
                            address: VirtualAddress(fault.va.raw()),
                        }),
                    ),
                    Err(error) => Outcome::Event(Event::Translation(error)),
                }
            }
        },
        Instruction::DataCacheZero(rt) => {
            if cpu.pstate.el == ExceptionLevel::El0 && !cpu.el1.sctlr.dze() {
                return sys_trap(cpu, i.word(), rt);
            }
            let result = dc_zva(cpu, monitor, memory, operand(cpu, rt));
            finish_memory(cpu, result.map(Some))
        }
        Instruction::SystemOperation(op) => {
            // C5.4: op1 selects the minimum EL for these TLBI encodings.
            if cpu.pstate.el == ExceptionLevel::El0 || op.op1 != 0 {
                return undefined(cpu);
            }
            let xt = operand(cpu, op.rt);
            next(cpu);
            Outcome::Event(Event::Tlbi(TlbiNotice {
                operation: op.operation,
                operand: xt,
            }))
        }
        Instruction::CensusGap(Decoded::AddressTranslate { op, xt }) => {
            // C5.3, Table C5-3: only the op1=0 AT aliases are available at EL1.
            if cpu.pstate.el == ExceptionLevel::El0 {
                return undefined(cpu);
            }
            let va = match crate::Gpr::new(xt.number()) {
                Some(r) => cpu.read_operand(OperandRegister::Gpr(r)).0,
                None => 0, // C6.2.21: Rt=31 is XZR.
            };
            let Some(result) = mmu::address_translate(cpu, memory, op, va) else {
                return undefined(cpu);
            };
            match result {
                Ok(par) => {
                    cpu.named.par = SystemValue(par);
                    next(cpu);
                    Outcome::Continue
                }
                Err(error) => Outcome::Event(Event::Translation(error)),
            }
        }
        Instruction::CensusGap(Decoded::ClearExclusive { .. }) => {
            monitor.clear();
            next(cpu);
            Outcome::Continue
        }
        Instruction::CensusGap(Decoded::Breakpoint { immediate }) => {
            take_exception(cpu, Exception::Brk(immediate.value()));
            Outcome::Fault
        }
        Instruction::ExceptionGeneration(e) => {
            let immediate = Immediate16::new(e.immediate);
            let exception = match e.kind {
                ExceptionKind::Svc => Exception::Svc(immediate),
                ExceptionKind::Hvc => Exception::Hvc(immediate),
                ExceptionKind::Brk => Exception::Brk(e.immediate),
                // No EL2/EL3, no halting debug: SMC, HLT and DCPS are undefined.
                _ => Exception::Unknown,
            };
            match take_exception(cpu, exception) {
                ExceptionOutcome::Entered if e.kind == ExceptionKind::Svc => Outcome::Continue,
                ExceptionOutcome::Entered => Outcome::Fault,
                ExceptionOutcome::ProviderExit(exit) => {
                    next(cpu);
                    Outcome::Event(Event::ProviderExit(exit))
                }
            }
        }
        Instruction::Eret => match eret(cpu) {
            Ok(()) => {
                monitor.clear();
                Outcome::Continue
            }
            Err(_) => undefined(cpu),
        },
        Instruction::Barrier(Barrier {
            kind: BarrierKind::Isb,
            ..
        }) => {
            // B2.3.4: the next guest fetch must occur after this boundary.
            next(cpu);
            Outcome::Continue
        }
        Instruction::Hint(h) => {
            // Hint_WFE consumes a pending event before testing for a trap.
            if h == Hint::Wfe && cpu.consume_local_event() {
                next(cpu);
                return Outcome::Continue;
            }
            if matches!(h, Hint::Sev | Hint::Sevl) {
                cpu.signal_local_event();
            }
            let wait = match h {
                Hint::Wfi => Some(WaitInstruction::Wfi),
                Hint::Wfe => Some(WaitInstruction::Wfe),
                _ => None,
            };
            // This dispatcher surfaces waits that would otherwise suspend the CPU.
            if cpu.pstate.el == ExceptionLevel::El0
                && let Some(wait) = wait
                && cpu.el1.sctlr.traps_el0_wait(wait)
            {
                take_exception(cpu, Exception::WaitTrap(wait));
                return Outcome::Fault;
            }
            next(cpu);
            Outcome::Event(Event::Hint(h))
        }
        Instruction::Unallocated => undefined(cpu),
        Instruction::Branch(Branch::Register { op, rn }) => {
            let target = operand(cpu, rn);
            if op == RegisterBranch::Call {
                let link = cpu.pc.0.wrapping_add(4);
                set_operand(cpu, OperandRegister::Gpr(LINK), link);
            }
            cpu.pc = ProgramCounter(target);
            Outcome::Continue
        }
        _ => {
            let result = memory_operation(cpu, monitor, memory, i);
            finish_memory(cpu, result)
        }
    }
}

// DDI0487 CRC32 pseudocode, using reflected polynomials and the operand
// in little-endian byte order. The architectural accumulator is uncomplemented.
fn execute_crc32(cpu: &mut CpuState, crc: Crc32) {
    let mut value = operand(cpu, crc.accumulator) as u32;
    let polynomial = match crc.polynomial {
        CrcPolynomial::Ieee => 0xedb8_8320,
        CrcPolynomial::Castagnoli => 0x82f6_3b78,
    };
    let mut data = operand(cpu, crc.data);
    for _ in 0..8 * crc.size.bytes() {
        let bit = (value ^ data as u32) & 1;
        value = (value >> 1) ^ (polynomial & 0u32.wrapping_sub(bit));
        data >>= 1;
    }
    set_operand(cpu, crc.destination, u64::from(value));
}

fn enter_memory_exception(cpu: &mut CpuState, exception: Option<Exception>) -> Outcome {
    match exception {
        Some(exception) => {
            take_exception(cpu, exception);
            Outcome::Fault
        }
        None => Outcome::Event(Event::Unsupported),
    }
}

fn finish_memory(cpu: &mut CpuState, result: Result<Option<()>, MemoryAccessError>) -> Outcome {
    match result {
        Ok(Some(())) => {
            next(cpu);
            Outcome::Continue
        }
        Ok(None) => Outcome::Event(Event::Unsupported),
        Err(MemoryAccessError::Provider(fault)) => Outcome::Event(Event::MemoryFault(fault)),
        Err(MemoryAccessError::Alignment { access, address }) => {
            enter_memory_exception(cpu, Some(Exception::Alignment { access, address }))
        }
        Err(MemoryAccessError::Abort(fault)) => {
            enter_memory_exception(cpu, mmu::fault_exception(fault))
        }
        Err(MemoryAccessError::Translation(error)) => Outcome::Event(Event::Translation(error)),
    }
}

/// DC ZVA translates the operand as a store and zeros a single aligned block.
/// At 64 bytes the block cannot straddle this profile's 4 KiB translation.
/// Routing through `mmu::translate_with_type` reuses `PhysicalTlb` and warms
/// `INLINE_WRITE_TLB` for writable Normal non-code pages while still rejecting
/// Device memory and flat mode (`SCTLR_EL1.M == 0`) with `Alignment`.
fn dc_zva(
    cpu: &CpuState,
    monitor: &mut ExclusiveMonitor,
    memory: &mut impl GuestMemory,
    address: u64,
) -> Result<(), MemoryAccessError> {
    let (pa, mem_type) = mmu::translate_with_type(
        cpu,
        memory,
        address,
        LeafAccess::Write,
        AccessClass::Ordinary,
    )?;
    if !mem_type.is_normal() {
        return Err(MemoryAccessError::Alignment {
            access: DataAccess::Write,
            address: VirtualAddress(address),
        });
    }
    let base = pa & !(DC_ZVA_BYTES as u64 - 1);
    memory.write(VirtualAddress(base), &[0; DC_ZVA_BYTES])?;
    monitor.invalidate_range(base, DC_ZVA_BYTES);
    Ok(())
}

const LINK: crate::Gpr = match crate::Gpr::new(30) {
    Some(r) => r,
    None => panic!("X30 is a general-purpose register"),
};

fn system_trap(cpu: &mut CpuState, e: SystemAccessException) -> Outcome {
    take_exception(cpu, Exception::SystemAccess(e));
    Outcome::Fault
}

fn sys_trap(cpu: &mut CpuState, word: u32, rt: OperandRegister) -> Outcome {
    system_trap(
        cpu,
        SystemAccessException::sys64(SystemRegister::from_word(word), rt, false),
    )
}

/// C6.2.195 MSR (immediate), C5.2.2 DAIF, C5.2.10 PAN, C5.2.16 SPSel.
/// At EL0, DAIFSet/DAIFClr trap with EC=0x18 unless SCTLR_EL1.UMA; every other
/// field is undefined there. DIT, SSBS and TCO are not implemented, so those
/// encodings are undefined.
fn pstate(cpu: &mut CpuState, word: u32, field: PstateField, immediate: u8) -> Outcome {
    let el0 = cpu.pstate.el == ExceptionLevel::El0;
    match field {
        PstateField::DaifSet | PstateField::DaifClr => {
            if el0 && cpu.el1.sctlr.0 & (1 << 9) == 0 {
                let iss = (u64::from((word >> 5) & 7) << 17)
                    | (u64::from((word >> 16) & 7) << 14)
                    | (4 << 10)
                    | (31 << 5)
                    | (u64::from((word >> 8) & 15) << 1);
                return system_trap(
                    cpu,
                    SystemAccessException {
                        syndrome: crate::exception::Syndrome((0x18 << 26) | (1 << 25) | iss),
                    },
                );
            }
            let daif = cpu.pstate.daif.0;
            cpu.pstate.daif = InterruptMasks(if field == PstateField::DaifSet {
                daif | immediate
            } else {
                daif & !immediate
            });
        }
        PstateField::SpSel if !el0 => {
            cpu.pstate.sp = if immediate & 1 == 0 {
                StackSelect::El0
            } else {
                StackSelect::El1
            };
        }
        PstateField::Pan if !el0 => cpu.pstate.pan = immediate & 1 != 0,
        PstateField::Uao if !el0 => cpu.pstate.uao = immediate & 1 != 0,
        _ => return undefined(cpu),
    }
    next(cpu);
    Outcome::Continue
}

fn extend(value: u64, e: Extend) -> u64 {
    match e {
        Extend::Uxtb => value & 0xff,
        Extend::Uxth => value & 0xffff,
        Extend::Uxtw => value & 0xffff_ffff,
        Extend::Uxtx | Extend::Sxtx => value,
        Extend::Sxtb => value as u8 as i8 as i64 as u64,
        Extend::Sxth => value as u16 as i16 as i64 as u64,
        Extend::Sxtw => value as u32 as i32 as i64 as u64,
    }
}

/// One data access at `address`: stage-1 translated piecewise when
/// SCTLR_EL1.M is set (`mmu`), every page translated before any byte moves,
/// so a fault on the second page of a crossing access writes nothing.
struct DataAccessor {
    class: AccessClass,
}

impl DataAccessor {
    /// The physical pieces of `[address, address + len)`, at most two.
    ///
    /// Enforces Arm ARM D5.2.9 / B2.5.2 Device-memory alignment whenever
    /// `align > 1`:
    /// - When stage-1 translation is disabled (`SCTLR_EL1.M == 0`), data
    ///   accesses have Device-nGnRnE memory type, so any misaligned access
    ///   returns `MemoryAccessError::Alignment` before any byte is read or
    ///   written.
    /// - When stage-1 translation is enabled (`SCTLR_EL1.M == 1`), if `address`
    ///   is not aligned to `align` and any touched page has
    ///   `Stage1MemoryType::Device`, returns `MemoryAccessError::Alignment`
    ///   before any byte is read or written.
    fn pieces_checked(
        &self,
        cpu: &CpuState,
        memory: &mut impl GuestMemory,
        address: u64,
        len: usize,
        align: u64,
        access: LeafAccess,
    ) -> Result<([(u64, usize); 2], usize), MemoryAccessError> {
        let fault_access = if access == LeafAccess::Write {
            DataAccess::Write
        } else {
            DataAccess::Read
        };
        let misaligned = align > 1 && !address.is_multiple_of(align);
        if !mmu::enabled(cpu) {
            if misaligned {
                return Err(MemoryAccessError::Alignment {
                    access: fault_access,
                    address: VirtualAddress(address),
                });
            }
            return Ok(([(address, len), (0, 0)], 1));
        }
        let first = (PAGE - (address & (PAGE - 1))) as usize;
        let (pa, mem_type) = mmu::translate_with_type(cpu, memory, address, access, self.class)?;
        if misaligned && mem_type.is_device() {
            return Err(MemoryAccessError::Alignment {
                access: fault_access,
                address: VirtualAddress(address),
            });
        }
        if len <= first {
            return Ok(([(pa, len), (0, 0)], 1));
        }
        // FAR for a second-page fault is the lowest address it touches.
        let (next, next_type) = mmu::translate_with_type(
            cpu,
            memory,
            address.wrapping_add(first as u64),
            access,
            self.class,
        )?;
        if misaligned && next_type.is_device() {
            return Err(MemoryAccessError::Alignment {
                access: fault_access,
                address: VirtualAddress(address),
            });
        }
        if next == pa.wrapping_add(first as u64) {
            return Ok(([(pa, len), (0, 0)], 1));
        }
        Ok(([(pa, first), (next, len - first)], 2))
    }

    fn translate_aligned(
        &self,
        cpu: &CpuState,
        memory: &mut impl GuestMemory,
        address: u64,
        access: LeafAccess,
    ) -> Result<u64, MemoryAccessError> {
        if !mmu::enabled(cpu) {
            return Ok(address);
        }
        let (pa, _) = mmu::translate_with_type(cpu, memory, address, access, self.class)?;
        Ok(pa)
    }

    fn read_checked(
        &self,
        cpu: &CpuState,
        memory: &mut impl GuestMemory,
        address: u64,
        bytes: &mut [u8],
        align: u64,
    ) -> Result<(), MemoryAccessError> {
        let (pieces, count) =
            self.pieces_checked(cpu, memory, address, bytes.len(), align, LeafAccess::Read)?;
        let mut at = 0;
        for &(pa, len) in &pieces[..count] {
            memory.read(VirtualAddress(pa), &mut bytes[at..at + len])?;
            at += len;
        }
        Ok(())
    }

    fn write_checked(
        &self,
        cpu: &CpuState,
        monitor: &mut ExclusiveMonitor,
        memory: &mut impl GuestMemory,
        address: u64,
        bytes: &[u8],
        align: u64,
    ) -> Result<(), MemoryAccessError> {
        let (pieces, count) =
            self.pieces_checked(cpu, memory, address, bytes.len(), align, LeafAccess::Write)?;
        let mut at = 0;
        for &(pa, len) in &pieces[..count] {
            memory.write(VirtualAddress(pa), &bytes[at..at + len])?;
            monitor.invalidate_range(pa, len);
            at += len;
        }
        Ok(())
    }
}

const PAGE: u64 = 4096;

/// Sign-extend a `size`-byte value to `width` (W results are zero-extended
/// into the X register, C6.2.142 LDRSB and friends).
fn sign_extend(value: u64, size: MemorySize, width: Width) -> u64 {
    let bits = 8 * u32::from(size.bytes());
    let wide = ((value << (64 - bits)) as i64 >> (64 - bits)) as u64;
    match width {
        Width::X64 => wide,
        Width::W32 => wide & 0xffff_ffff,
    }
}

fn loaded(value: u64, size: MemorySize, op: MemoryOperation, width: Width) -> u64 {
    if op == MemoryOperation::LoadSigned {
        sign_extend(value, size, width)
    } else {
        value
    }
}

fn register_bytes(cpu: &CpuState, register: MemoryRegister) -> [u8; 16] {
    match register {
        MemoryRegister::Integer { register, .. } => u128::from(operand(cpu, register)),
        MemoryRegister::Vector(register) => cpu.read_vector(register),
    }
    .to_le_bytes()
}

fn set_memory_register(
    cpu: &mut CpuState,
    register: MemoryRegister,
    bytes: [u8; 16],
    size: MemorySize,
    op: MemoryOperation,
) {
    let value = u128::from_le_bytes(bytes);
    match register {
        MemoryRegister::Integer { register, width } => {
            set_operand(cpu, register, loaded(value as u64, size, op, width));
        }
        // A narrow SIMD&FP load zeros the upper bits of the 128-bit register.
        MemoryRegister::Vector(register) => cpu.write_vector(register, value),
    }
}

enum MemoryAccessError {
    Provider(MemoryFault),
    Alignment {
        access: DataAccess,
        address: VirtualAddress,
    },
    Abort(Aarch64Fault),
    Translation(Stage1Error),
}

impl From<MemoryFault> for MemoryAccessError {
    fn from(fault: MemoryFault) -> Self {
        Self::Provider(fault)
    }
}

impl From<Stage1Error> for MemoryAccessError {
    fn from(error: Stage1Error) -> Self {
        match error {
            Stage1Error::Abort(fault) => Self::Abort(fault),
            other => Self::Translation(other),
        }
    }
}

fn data_access(operation: MemoryOperation) -> DataAccess {
    if operation == MemoryOperation::Store {
        DataAccess::Write
    } else {
        DataAccess::Read
    }
}

/// DDI0487G.a J1.1 AArch64.CheckAlignment; this profile lacks FEAT_LSE2.
fn check_alignment(address: u64, bytes: u64, access: DataAccess) -> Result<(), MemoryAccessError> {
    if !address.is_multiple_of(bytes) {
        return Err(MemoryAccessError::Alignment {
            access,
            address: VirtualAddress(address),
        });
    }
    Ok(())
}

/// A structure instruction touches at most 64 bytes, even if its vector list
/// wraps from V31 to V0. Stage-1 faults precede any load result or writeback.
fn structure_access(
    cpu: &mut CpuState,
    monitor: &mut ExclusiveMonitor,
    memory: &mut impl GuestMemory,
    m: StructureMemory,
) -> Result<(), MemoryAccessError> {
    let address = operand(cpu, m.base);
    let access = data_access(m.operation);
    let element = usize::from(m.element.bytes());
    if cpu.el1.sctlr.alignment_check() {
        check_alignment(address, element as u64, access)?;
    }
    let register_count = usize::from(m.register_count);
    let vector_bytes = usize::from(m.vector_bytes);
    let lanes = vector_bytes / element;
    let transfer_lanes = match m.layout {
        StructureLayout::Sequential | StructureLayout::Interleaved => lanes,
        StructureLayout::Lane(_) | StructureLayout::Replicate => 1,
    };
    let len = register_count * transfer_lanes * element;
    let mut buffer = [0; 64];
    let data = DataAccessor {
        class: AccessClass::Ordinary,
    };
    if access == DataAccess::Read {
        data.read_checked(cpu, memory, address, &mut buffer[..len], element as u64)?;
    }
    for register in 0..register_count {
        let index = (usize::from(m.first.number()) + register) % cpu.vectors.len();
        let mut bytes =
            if access == DataAccess::Write || matches!(m.layout, StructureLayout::Lane(_)) {
                cpu.vectors[index].to_le_bytes()
            } else {
                [0; 16]
            };
        let result_lanes = if matches!(m.layout, StructureLayout::Replicate) {
            lanes
        } else {
            transfer_lanes
        };
        for lane in 0..result_lanes {
            let (in_memory, in_vector) = match m.layout {
                StructureLayout::Sequential => (register * lanes + lane, lane),
                StructureLayout::Interleaved => (lane * register_count + register, lane),
                StructureLayout::Lane(index) => (register, usize::from(index)),
                StructureLayout::Replicate => (register, lane),
            };
            let mem = &mut buffer[in_memory * element..][..element];
            let reg = &mut bytes[in_vector * element..][..element];
            if access == DataAccess::Read {
                reg.copy_from_slice(mem);
            } else {
                mem.copy_from_slice(reg);
            }
        }
        if access == DataAccess::Read {
            cpu.vectors[index] = u128::from_le_bytes(bytes);
        }
    }
    if access == DataAccess::Write {
        data.write_checked(
            cpu,
            monitor,
            memory,
            address,
            &buffer[..len],
            element as u64,
        )?;
    }
    match m.writeback {
        StructureWriteback::None => {}
        StructureWriteback::TransferBytes => {
            set_operand(cpu, m.base, address.wrapping_add(len as u64));
        }
        StructureWriteback::Register(r) => {
            let offset = operand(cpu, OperandRegister::Gpr(r));
            set_operand(cpu, m.base, address.wrapping_add(offset));
        }
    }
    Ok(())
}

/// Returns Ok(None) when the instruction is not a supported memory form.
fn memory_operation(
    cpu: &mut CpuState,
    monitor: &mut ExclusiveMonitor,
    memory: &mut impl GuestMemory,
    i: &GuestInstruction,
) -> Result<Option<()>, MemoryAccessError> {
    match i.instruction() {
        Instruction::Prefetch => {}
        Instruction::StructureMemory(m) => structure_access(cpu, monitor, memory, m)?,
        Instruction::ScalarMemory(m) | Instruction::UnprivilegedMemory(m) => {
            let data = DataAccessor {
                class: if matches!(i.instruction(), Instruction::UnprivilegedMemory(_)) {
                    AccessClass::Unprivileged
                } else {
                    AccessClass::Ordinary
                },
            };
            let (address, writeback) = match m.address {
                MemoryAddress::Immediate {
                    base,
                    offset,
                    index,
                    ..
                } => {
                    let b = operand(cpu, base);
                    let moved = b.wrapping_add(offset.bytes() as i64 as u64);
                    match index {
                        MemoryIndex::Offset => (moved, None),
                        MemoryIndex::Pre => (moved, Some((base, moved))),
                        MemoryIndex::Post => (b, Some((base, moved))),
                    }
                }
                MemoryAddress::Register {
                    base,
                    offset,
                    extend: e,
                    scaled,
                } => {
                    let shift = if scaled {
                        m.size.bytes().trailing_zeros()
                    } else {
                        0
                    };
                    let index = extend(operand(cpu, offset), e) << shift;
                    (operand(cpu, base).wrapping_add(index), None)
                }
                MemoryAddress::Literal(offset) => {
                    (cpu.pc.0.wrapping_add(offset.bytes() as u64), None)
                }
            };
            let access = data_access(m.operation);
            if cpu.el1.sctlr.alignment_check() {
                check_alignment(address, u64::from(m.size.bytes()), access)?;
            }
            let size = usize::from(m.size.bytes());
            let align = u64::from(m.size.bytes());
            if access == DataAccess::Write {
                data.write_checked(
                    cpu,
                    monitor,
                    memory,
                    address,
                    &register_bytes(cpu, m.register)[..size],
                    align,
                )?;
            } else {
                let mut bytes = [0; 16];
                data.read_checked(cpu, memory, address, &mut bytes[..size], align)?;
                set_memory_register(cpu, m.register, bytes, m.size, m.operation);
            }
            if let Some((base, value)) = writeback {
                set_operand(cpu, base, value);
            }
        }
        Instruction::PairMemory(p) => {
            let b = operand(cpu, p.base);
            let moved = b.wrapping_add(p.offset.bytes() as i64 as u64);
            let address = if p.index == MemoryIndex::Post {
                b
            } else {
                moved
            };
            let step = u64::from(p.size.bytes());
            let access = data_access(p.operation);
            let data = DataAccessor {
                class: AccessClass::Ordinary,
            };
            if cpu.el1.sctlr.alignment_check() {
                check_alignment(address, step, access)?;
            }
            let size = usize::from(p.size.bytes());
            let next_address = address.wrapping_add(step);
            if access == DataAccess::Write {
                // Both halves translate and pass Device alignment before either is written.
                data.pieces_checked(cpu, memory, address, 2 * size, step, LeafAccess::Write)?;
                data.write_checked(
                    cpu,
                    monitor,
                    memory,
                    address,
                    &register_bytes(cpu, p.first)[..size],
                    step,
                )?;
                data.write_checked(
                    cpu,
                    monitor,
                    memory,
                    next_address,
                    &register_bytes(cpu, p.second)[..size],
                    step,
                )?;
            } else {
                let mut first = [0; 16];
                let mut second = [0; 16];
                data.read_checked(cpu, memory, address, &mut first[..size], step)?;
                data.read_checked(cpu, memory, next_address, &mut second[..size], step)?;
                set_memory_register(cpu, p.first, first, p.size, p.operation);
                set_memory_register(cpu, p.second, second, p.size, p.operation);
            }
            if p.index != MemoryIndex::Offset {
                set_operand(cpu, p.base, moved);
            }
        }
        Instruction::AtomicTransfer(t) => {
            let Some(width) = AtomicWidth::from_memory_size(t.size) else {
                return Ok(None);
            };
            let data = DataAccessor {
                class: AccessClass::Ordinary,
            };
            let address = operand(cpu, t.base);
            let step = width.bytes() as u64;
            let count = if t.second.is_some() { 2 } else { 1 };
            // An exclusive pair checks its full size. Check before the
            // reservation test, the early-fault choice permitted by STXR.
            let access = match t.kind {
                AtomicTransferKind::LoadAcquire | AtomicTransferKind::LoadExclusive { .. } => {
                    DataAccess::Read
                }
                AtomicTransferKind::StoreRelease | AtomicTransferKind::StoreExclusive { .. } => {
                    DataAccess::Write
                }
            };
            check_alignment(address, step * count, access)?;
            match t.kind {
                AtomicTransferKind::LoadAcquire => {
                    let pa = data.translate_aligned(cpu, memory, address, LeafAccess::Read)?;
                    let value =
                        memory.atomic_load(VirtualAddress(pa), width, AtomicOrdering::Acquire)?;
                    set_operand(cpu, t.first, value);
                }
                AtomicTransferKind::StoreRelease => {
                    let pa = data.translate_aligned(cpu, memory, address, LeafAccess::Write)?;
                    memory.atomic_store(
                        VirtualAddress(pa),
                        width,
                        operand(cpu, t.first),
                        AtomicOrdering::Release,
                    )?;
                    monitor.invalidate_range(pa, width.bytes());
                }
                AtomicTransferKind::LoadExclusive { acquire } => {
                    let pa = data.translate_aligned(cpu, memory, address, LeafAccess::Read)?;
                    let ordering = if acquire {
                        AtomicOrdering::Acquire
                    } else {
                        AtomicOrdering::Relaxed
                    };
                    let reservation = match (t.second, width) {
                        (None, width) => {
                            let val = memory.atomic_load(VirtualAddress(pa), width, ordering)?;
                            set_operand(cpu, t.first, val);
                            ExclusiveAccess::Scalar {
                                width,
                                expected: val,
                            }
                        }
                        (Some(second), AtomicWidth::U32) => {
                            let packed = memory.atomic_load(
                                VirtualAddress(pa),
                                AtomicWidth::U64,
                                ordering,
                            )?;
                            set_operand(cpu, t.first, packed & 0xffff_ffff);
                            set_operand(cpu, second, packed >> 32);
                            ExclusiveAccess::PairU64 { expected: packed }
                        }
                        (Some(second), AtomicWidth::U64) => {
                            let (lo, hi) = memory.atomic_load_u128(VirtualAddress(pa), ordering)?;
                            set_operand(cpu, t.first, lo);
                            set_operand(cpu, second, hi);
                            ExclusiveAccess::PairU128 { expected: (lo, hi) }
                        }
                        (Some(_), _) => return Ok(None),
                    };
                    monitor.reservation = Some(ExclusiveReservation {
                        va: address,
                        pa,
                        access: reservation,
                    });
                }
                AtomicTransferKind::StoreExclusive { release, status } => {
                    let success_ord = if release {
                        AtomicOrdering::Release
                    } else {
                        AtomicOrdering::Relaxed
                    };
                    let matched = monitor.reservation.filter(|res| {
                        res.va == address
                            && match (t.second, width, res.access) {
                                (None, w, ExclusiveAccess::Scalar { width: rw, .. }) => w == rw,
                                (Some(_), AtomicWidth::U32, ExclusiveAccess::PairU64 { .. }) => {
                                    true
                                }
                                (Some(_), AtomicWidth::U64, ExclusiveAccess::PairU128 { .. }) => {
                                    true
                                }
                                _ => false,
                            }
                    });
                    let succeeded = if let Some(res) = matched {
                        let pa = data.translate_aligned(cpu, memory, address, LeafAccess::Write)?;
                        if pa != res.pa {
                            false
                        } else {
                            match (t.second, res.access) {
                                (None, ExclusiveAccess::Scalar { width, expected }) => memory
                                    .atomic_compare_exchange(
                                        VirtualAddress(pa),
                                        width,
                                        expected,
                                        operand(cpu, t.first),
                                        success_ord,
                                        AtomicOrdering::Relaxed,
                                    )?,
                                (Some(second), ExclusiveAccess::PairU64 { expected }) => {
                                    let lo = operand(cpu, t.first) & 0xffff_ffff;
                                    let hi = operand(cpu, second) & 0xffff_ffff;
                                    let desired = lo | (hi << 32);
                                    memory.atomic_compare_exchange(
                                        VirtualAddress(pa),
                                        AtomicWidth::U64,
                                        expected,
                                        desired,
                                        success_ord,
                                        AtomicOrdering::Relaxed,
                                    )?
                                }
                                (Some(second), ExclusiveAccess::PairU128 { expected }) => {
                                    let desired = (operand(cpu, t.first), operand(cpu, second));
                                    memory.atomic_compare_exchange_u128(
                                        VirtualAddress(pa),
                                        expected,
                                        desired,
                                        success_ord,
                                        AtomicOrdering::Relaxed,
                                    )?
                                }
                                _ => false,
                            }
                        }
                    } else {
                        false
                    };
                    monitor.clear();
                    set_operand(cpu, status, u64::from(!succeeded));
                }
            }
        }
        Instruction::AtomicAdd(a) => {
            let Some(width) = AtomicWidth::from_memory_size(a.size) else {
                return Ok(None);
            };
            let address = operand(cpu, a.base);
            // TranslateAddressForAtomicAccess checks alignment as a read.
            check_alignment(address, width.bytes() as u64, DataAccess::Read)?;
            let data = DataAccessor {
                class: AccessClass::Ordinary,
            };
            let pa = data.translate_aligned(cpu, memory, address, LeafAccess::Write)?;
            let ordering = match (a.acquires(), a.release) {
                (false, false) => AtomicOrdering::Relaxed,
                (true, false) => AtomicOrdering::Acquire,
                (false, true) => AtomicOrdering::Release,
                (true, true) => AtomicOrdering::AcqRel,
            };
            let addend = operand(cpu, a.source);
            let old = memory.atomic_fetch_add(VirtualAddress(pa), width, addend, ordering)?;
            monitor.invalidate_range(pa, width.bytes());
            set_operand(cpu, a.destination, old);
        }
        _ => return Ok(None),
    }
    Ok(Some(()))
}
