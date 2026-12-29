//! Native copy-through translation, host-independent half
//! (docs/design/soft-aarch64-translator.md). Guest A64 words become host A64
//! words: register-only words are copied, PC-relative words are rewritten as
//! immediates, branches are relocated, and everything else leaves the block
//! through an exit stub. No word is executed here.
//! Encodings: Arm ARM DDI0487G.a C4.1 encoding index and C6.2 instruction
//! pages (LDP/STP C6.2.130/C6.2.277, LDR/STR immediate C6.2.132/C6.2.278,
//! ADD immediate C6.2.4, MOVZ/MOVK C6.2.193/C6.2.191, B C6.2.26, RET C6.2.219,
//! MRS/MSR C6.2.194/C6.2.196, B.cond C6.2.25, CBZ C6.2.45, TBZ C6.2.331).
use crate::exception::Syndrome;
use crate::state::{
    CpuState, DC_ZVA_BYTES, ExceptionLevel, FPCR_MASK, FPSR_MASK, InterruptMasks, ProgramCounter,
    SavedPstate, StackPointer, StackSelect, SystemValue, VirtualAddress,
};
use crate::{
    AddressBase, AtomicTransfer, AtomicTransferKind, Barrier, BarrierKind, Branch, Decoded,
    ExceptionKind, Extend, Hint, Instruction, LogicalOperand, MemoryAddress, MemoryIndex,
    MemoryOperation, MemoryRegister, MemorySize, NamedSystemRegister, OperandRegister, PairMemory,
    PstateField, RegisterBranch, ScalarMemory, SystemAccess, SystemDirection, decode_instruction,
};
use alloc::vec::Vec;
use carrick_soft::{LOAN_SECOND_PLACE, LOAN_SET_BITS, SoftTlbEntry};
use carrick_wire::wrong;
use frame::LinkBits;

/// How a copy-through word reaches the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyKind {
    /// The guest word runs unchanged.
    Verbatim,
    /// Use a plain NOP so host CPU extensions cannot execute a guest hint.
    NoOperation,
    /// The word names SP; it runs against a scratch register holding guest SP.
    StackPointer,
    /// ADR/ADRP: the guest PC is known, so Rd is loaded with an immediate.
    PcRelative,
    /// MRS and MSR of a register that is only a value. While translated code runs, the frame has it.
    Value(SystemValueRegister, SystemDirection),
    /// `MSR SPSel` at EL1. The frame has both stack pointers, and says which one is in use.
    SelectStack(StackSelect),
    /// MRS and MSR of `SP_EL0` at EL1. If that one is in use itself, the handler refuses it.
    OtherStack(SystemDirection),
    /// `MSR DAIFSet`. Whoever takes interrupts away has nothing to look at, unlike `DAIFClr`.
    MaskInterrupts(InterruptMasks),
    /// Reads of `CNTVCT_EL0` at EL1, if the guest's counter is the host's but for where it began. Otherwise the handler has it.
    Clock,
    /// ISB. While no CPU has new code, no block is out of date. If one has, or nobody can say, the handler goes on.
    Synchronize,
}
impl CopyKind {
    /// What a system instruction does that changes neither translation nor what the CPU has to look at next.
    fn of_system(instruction: Instruction, el: ExceptionLevel) -> Option<Self> {
        let el1 = el == ExceptionLevel::El1;
        match instruction {
            Instruction::SystemAccess(a) if el1 && a.register == NamedSystemRegister::SpEl0 => {
                Some(Self::OtherStack(a.direction))
            }
            Instruction::SystemAccess(a)
                if el1
                    && a.register == NamedSystemRegister::CntvctEl0
                    && a.direction == SystemDirection::Read =>
            {
                Some(Self::Clock)
            }
            Instruction::Barrier(Barrier {
                kind: BarrierKind::Isb,
                ..
            }) => Some(Self::Synchronize),
            Instruction::SystemAccess(a) => {
                SystemValueRegister::of(a, el).map(|register| Self::Value(register, a.direction))
            }
            Instruction::PstateImmediate(p) if el1 => match (p.field, p.immediate) {
                (PstateField::SpSel, 0) => Some(Self::SelectStack(StackSelect::El0)),
                (PstateField::SpSel, 1) => Some(Self::SelectStack(StackSelect::El1)),
                (PstateField::DaifSet, bits) => {
                    Some(Self::MaskInterrupts(InterruptMasks(bits & 15)))
                }
                _ => None,
            },
            _ => None,
        }
    }
}

/// The system registers that are nothing but a value: neither reading nor writing one has an effect. An exception reads and
/// writes some of them, but it is taken between two blocks, where the CPU has them back from the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemValueRegister {
    TpidrEl0,
    TpidrroEl0,
    TpidrEl1,
    ElrEl1,
    SpsrEl1,
    EsrEl1,
    FarEl1,
}
impl SystemValueRegister {
    /// If `access` always succeeds at `el`, and does no more than move the value.
    fn of(access: SystemAccess, el: ExceptionLevel) -> Option<Self> {
        let r = access.encoding;
        let register = match (r.op0, r.op1, r.crn, r.crm, r.op2) {
            (3, 3, 13, 0, 2) => return Some(Self::TpidrEl0),
            (3, 3, 13, 0, 3) if access.direction == SystemDirection::Read => {
                return Some(Self::TpidrroEl0);
            }
            (3, 3, 13, 0, 3) => Self::TpidrroEl0,
            (3, 0, 13, 0, 4) => Self::TpidrEl1,
            (3, 0, 4, 0, 1) => Self::ElrEl1,
            (3, 0, 4, 0, 0) => Self::SpsrEl1,
            (3, 0, 5, 2, 0) => Self::EsrEl1,
            (3, 0, 6, 0, 0) => Self::FarEl1,
            _ => return None,
        };
        (el == ExceptionLevel::El1).then_some(register)
    }
    /// Its place in the frame.
    const fn place(self) -> u32 {
        frame::VALUES + 8 * self as u32
    }
    /// Its upper half is always 0.
    fn is_a_word(self) -> bool {
        matches!(self, Self::SpsrEl1 | Self::EsrEl1)
    }
}

/// Why an instruction leaves native execution for a Rust handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReason {
    Memory,
    RegisterCompute,
    SystemRegister,
    Pstate,
    SystemOperation,
    AddressTranslate,
    ClearExclusive,
    Exception(ExceptionKind),
    Eret,
    Hint(Hint),
    Undefined,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchKind {
    Direct { link: bool },
    Conditional,
    Indirect(RegisterBranch),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstructionClass {
    Copy(CopyKind),
    Exit(ExitReason),
    Branch(BranchKind),
}

impl InstructionClass {
    /// True for every class that ends a block.
    pub fn terminates(self) -> bool {
        !matches!(self, Self::Copy(_))
    }
}

/// Classify one typed instruction for the copy-through engine.
pub fn classify_instruction(instruction: Instruction) -> InstructionClass {
    match instruction {
        Instruction::Arithmetic(a) => {
            if a.rd == OperandRegister::Sp || a.rn == OperandRegister::Sp {
                InstructionClass::Copy(CopyKind::StackPointer)
            } else {
                InstructionClass::Copy(CopyKind::Verbatim)
            }
        }
        Instruction::Logical(l) => {
            if l.rd == OperandRegister::Sp || l.rn == OperandRegister::Sp {
                InstructionClass::Copy(CopyKind::StackPointer)
            } else {
                InstructionClass::Copy(CopyKind::Verbatim)
            }
        }
        Instruction::Barrier(_) if wrong!(BarrierDropped) => {
            InstructionClass::Copy(CopyKind::NoOperation)
        }
        Instruction::MoveWide(_)
        | Instruction::Bitfield(_)
        | Instruction::Extract(_)
        | Instruction::Multiply(_)
        | Instruction::Divide(_)
        | Instruction::SimdCopy(_)
        | Instruction::SimdCompute(_)
        | Instruction::ConditionalSelect(_)
        | Instruction::ConditionalCompare(_)
        | Instruction::Barrier(_)
        | Instruction::CensusGap(Decoded::VariableShift { .. } | Decoded::OneSource { .. })
        | Instruction::Hint(Hint::Nop | Hint::Yield) => InstructionClass::Copy(CopyKind::Verbatim),
        Instruction::CompatibilityHint => InstructionClass::Copy(CopyKind::NoOperation),
        Instruction::Address(_) => InstructionClass::Copy(CopyKind::PcRelative),
        Instruction::Hint(hint) => InstructionClass::Exit(ExitReason::Hint(hint)),
        Instruction::ScalarMemory(_)
        | Instruction::UnprivilegedMemory(_)
        | Instruction::PairMemory(_)
        | Instruction::AtomicTransfer(_)
        | Instruction::AtomicRmw(_)
        | Instruction::AtomicCas(_)
        | Instruction::AtomicPairCas(_)
        | Instruction::StructureMemory(_)
        | Instruction::Prefetch => InstructionClass::Exit(ExitReason::Memory),
        Instruction::Crc32(_) => InstructionClass::Exit(ExitReason::RegisterCompute),
        Instruction::SystemAccess(_) => InstructionClass::Exit(ExitReason::SystemRegister),
        Instruction::PstateImmediate(_) => InstructionClass::Exit(ExitReason::Pstate),
        Instruction::SystemOperation(_)
        | Instruction::InstructionCache(_)
        | Instruction::DataCacheZero(_)
        | Instruction::DataCacheClean(_) => InstructionClass::Exit(ExitReason::SystemOperation),
        Instruction::CensusGap(Decoded::AddressTranslate { .. }) => {
            InstructionClass::Exit(ExitReason::AddressTranslate)
        }
        Instruction::CensusGap(Decoded::ClearExclusive { .. }) => {
            InstructionClass::Exit(ExitReason::ClearExclusive)
        }
        Instruction::CensusGap(Decoded::Breakpoint { .. }) => {
            InstructionClass::Exit(ExitReason::Exception(ExceptionKind::Brk))
        }
        Instruction::ExceptionGeneration(e) => {
            InstructionClass::Exit(ExitReason::Exception(e.kind))
        }
        Instruction::Eret => InstructionClass::Exit(ExitReason::Eret),
        Instruction::Unallocated => InstructionClass::Exit(ExitReason::Undefined),
        Instruction::Branch(Branch::Immediate { link, .. }) => {
            InstructionClass::Branch(BranchKind::Direct { link })
        }
        Instruction::Branch(
            Branch::Conditional { .. } | Branch::Compare { .. } | Branch::Test { .. },
        ) => InstructionClass::Branch(BranchKind::Conditional),
        Instruction::Branch(Branch::Register { op, .. }) => {
            InstructionClass::Branch(BranchKind::Indirect(op))
        }
    }
}

/// One decoded guest instruction at its guest address.
///
/// The raw word and its decoded classification are inseparable.
/// ```compile_fail,E0616
/// use carrick_soft_arm64::{state::ProgramCounter, translate::GuestInstruction};
/// let mut instruction = GuestInstruction::decode(ProgramCounter(0), 0xd503_201f);
/// instruction.word = 0;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestInstruction {
    pc: ProgramCounter,
    word: u32,
    instruction: Instruction,
    class: InstructionClass,
}

impl GuestInstruction {
    pub fn pc(&self) -> ProgramCounter {
        self.pc
    }

    pub fn word(&self) -> u32 {
        self.word
    }

    pub fn instruction(&self) -> Instruction {
        self.instruction
    }

    pub fn class(&self) -> InstructionClass {
        self.class
    }

    pub fn decode(pc: ProgramCounter, word: u32) -> Self {
        Self::decode_at_level(pc, word, ExceptionLevel::El1)
    }

    pub fn decode_el0(pc: ProgramCounter, word: u32) -> Self {
        Self::decode_at_level(pc, word, ExceptionLevel::El0)
    }

    fn decode_at_level(pc: ProgramCounter, word: u32, el: ExceptionLevel) -> Self {
        let instruction = decode_instruction(word);
        Self {
            pc,
            word,
            instruction,
            class: match CopyKind::of_system(instruction, el) {
                Some(kind) => InstructionClass::Copy(kind),
                None => classify_instruction(instruction),
            },
        }
    }
}

/// Structural limits on one block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockLimits {
    pub max_instructions: usize,
}

impl Default for BlockLimits {
    fn default() -> Self {
        Self {
            max_instructions: 64,
        }
    }
}

/// The guest code page: a block never crosses one, so a page is the unit of
/// code invalidation.
pub const CODE_PAGE_BYTES: u64 = 4096;

/// Architectural policy governing inline memory emission for a translated
/// block. Every field is derived from state already keyed into `BlockKey` and
/// `A64ChainIdentity` (`SCTLR_EL1.{M,A,DZE}`, `ExceptionLevel`, `inline_memory`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InlineAccessPolicy {
    /// Whether inline memory fast-path emission is enabled (`inline_memory && mmu::enabled`).
    pub(crate) enabled: bool,
    /// `SCTLR_EL1.A`: when `true`, ordinary `Scalar`/`Pair` accesses check
    /// natural element alignment before executing inline.
    pub(crate) align_check: bool,
    /// `DCZID_EL0.DZP == 0` (`el == El1 || sctlr.dze()`): whether `DC ZVA` is
    /// permitted to run inline rather than trapping `EC=0x18`.
    pub(crate) dze_allowed: bool,
    /// Spike #4398: run whole `LDXR`...`STXR` windows and LSE atomics as host
    /// atomics on the translated address.
    pub(crate) native_atomics: bool,
}

impl InlineAccessPolicy {
    pub(crate) const DISABLED: Self = Self {
        enabled: false,
        align_check: true,
        dze_allowed: false,
        native_atomics: false,
    };

    pub(crate) fn for_cpu(cpu: &CpuState, inline_memory: bool, native_atomics: bool) -> Self {
        Self {
            enabled: inline_memory && crate::mmu::enabled(cpu),
            align_check: cpu.el1.sctlr.alignment_check(),
            dze_allowed: cpu.pstate.el == ExceptionLevel::El1 || cpu.el1.sctlr.dze(),
            native_atomics,
        }
    }
}

/// A straight-line guest block. If the last instruction terminates, it is the
/// block's terminator; otherwise the block was cut by a limit, a page
/// boundary or an unfetchable word, and falls through to `next_pc`.
/// Only the splitter constructs blocks, enforcing page and terminator boundaries.
/// ```compile_fail
/// use carrick_soft_arm64::{state::ProgramCounter, translate::GuestBlock};
/// let _ = GuestBlock { start: ProgramCounter(0), instructions: vec![] };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestBlock {
    start: ProgramCounter,
    instructions: Vec<GuestInstruction>,
    inline_policy: InlineAccessPolicy,
    /// Native exclusive windows as `(first instruction, count)`.
    windows: Vec<(usize, usize)>,
}

impl GuestBlock {
    pub fn start(&self) -> ProgramCounter {
        self.start
    }

    pub fn instructions(&self) -> &[GuestInstruction] {
        &self.instructions
    }

    pub fn terminator(&self) -> Option<&GuestInstruction> {
        if let Some(&(first, count)) = self.windows.last()
            && first + count == self.instructions.len()
        {
            return None;
        }
        self.instructions
            .last()
            .filter(|i| i.class.terminates() && self.inline_op(i).is_none())
    }

    /// Whether a native exclusive window starts at `pc`.
    pub(crate) fn window_at(&self, pc: ProgramCounter) -> bool {
        self.windows
            .iter()
            .any(|&(first, _)| self.instructions[first].pc == pc)
    }
    fn inline_op(&self, i: &GuestInstruction) -> Option<InlineMemory> {
        self.inline_policy
            .enabled
            .then(|| inline_op(i, self.inline_policy))
            .flatten()
    }

    /// The PC after the last instruction of the block.
    pub fn next_pc(&self) -> ProgramCounter {
        ProgramCounter(
            self.start
                .0
                .wrapping_add(4 * self.instructions.len() as u64),
        )
    }
}

/// Split one block starting at `start`. `fetch` returns the guest word at an
/// address, or None when it cannot be fetched. An unaligned start returns an
/// empty block without calling `fetch`; otherwise an empty block means the
/// first word could not be fetched.
pub fn split_block(
    start: ProgramCounter,
    limits: BlockLimits,
    fetch: impl FnMut(ProgramCounter) -> Option<u32>,
) -> GuestBlock {
    split_block_for_run(
        start,
        limits,
        ExceptionLevel::El1,
        InlineAccessPolicy::DISABLED,
        fetch,
    )
}

pub(crate) fn split_block_for_run(
    start: ProgramCounter,
    limits: BlockLimits,
    el: ExceptionLevel,
    inline_policy: InlineAccessPolicy,
    mut fetch: impl FnMut(ProgramCounter) -> Option<u32>,
) -> GuestBlock {
    let mut instructions = Vec::new();
    if !start.0.is_multiple_of(4) {
        return GuestBlock {
            start,
            instructions,
            inline_policy,
            windows: Vec::new(),
        };
    }
    let mut windows = Vec::new();
    let mut pc = start;
    let page = start.0 / CODE_PAGE_BYTES;
    while instructions.len() < limits.max_instructions.max(1) && pc.0 / CODE_PAGE_BYTES == page {
        let Some(word) = fetch(pc) else { break };
        let instruction = GuestInstruction::decode_at_level(pc, word, el);
        if inline_policy.enabled && inline_policy.native_atomics && is_load_exclusive(&instruction)
        {
            let window = exclusive_window(instruction, |pc| {
                (pc.0 / CODE_PAGE_BYTES == page)
                    .then(|| fetch(pc))
                    .flatten()
                    .map(|word| GuestInstruction::decode_at_level(pc, word, el))
            });
            if let Some(window) = window {
                if !instructions.is_empty()
                    && instructions.len() + window.len() > limits.max_instructions
                {
                    break;
                }
                windows.push((instructions.len(), window.len()));
                pc = ProgramCounter(pc.0.wrapping_add(4 * window.len() as u64));
                instructions.extend(window);
                continue;
            }
        }
        instructions.push(instruction);
        if instruction.class.terminates()
            && !(inline_policy.enabled && inline_op(&instruction, inline_policy).is_some())
        {
            break;
        }
        pc = ProgramCounter(pc.0.wrapping_add(4));
    }
    GuestBlock {
        start,
        instructions,
        inline_policy,
        windows,
    }
}

/// The most instructions in a native window. DDI0487 B2.9.5 only promises
/// forward progress for short, contiguous, memory-free exclusive loops.
const MAX_WINDOW: usize = 16;

pub(crate) fn is_load_exclusive(i: &GuestInstruction) -> bool {
    matches!(
        i.instruction,
        Instruction::AtomicTransfer(AtomicTransfer {
            kind: AtomicTransferKind::LoadExclusive { .. },
            ..
        })
    )
}

pub(crate) fn is_store_exclusive(i: &GuestInstruction) -> bool {
    matches!(
        i.instruction,
        Instruction::AtomicTransfer(AtomicTransfer {
            kind: AtomicTransferKind::StoreExclusive { .. },
            ..
        })
    )
}

/// A register that no instruction of a window names. It holds the host's address while the window runs. Without one, the
/// window takes the slow way.
fn free_register(window: &[GuestInstruction]) -> Option<u32> {
    let named = window.iter().fold(0u32, |set, i| {
        [0, 5, 10, 16]
            .iter()
            .fold(set, |set, at| set | 1 << ((i.word >> at) & 31))
    });
    (0..29).rev().find(|r| named & (1 << r) == 0)
}

/// The window from `head` (a load-exclusive) to its store-exclusive, when all
/// of it can run on the host unchanged but for the base register: only
/// register instructions and conditional branches that leave the window lie
/// between the two, and the base register survives.
fn exclusive_window(
    head: GuestInstruction,
    mut next: impl FnMut(ProgramCounter) -> Option<GuestInstruction>,
) -> Option<Vec<GuestInstruction>> {
    let Instruction::AtomicTransfer(load) = head.instruction else {
        return None;
    };
    let base = gpr_number(load.base);
    let clobbers = |r: u32| r != 31 && base == Some(r);
    if clobbers(head.word & 31) || (load.second.is_some() && clobbers((head.word >> 10) & 31)) {
        return None;
    }
    let mut window = Vec::from([head]);
    let mut targets = Vec::new();
    loop {
        if window.len() == MAX_WINDOW {
            return None;
        }
        let pc = ProgramCounter(head.pc.0.wrapping_add(4 * window.len() as u64));
        let i = next(pc)?;
        window.push(i);
        match i.instruction {
            Instruction::AtomicTransfer(AtomicTransfer {
                kind: AtomicTransferKind::StoreExclusive { status, .. },
                size,
                first,
                second,
                base: store_base,
            }) => {
                let status = gpr_number(status)?;
                let same = size == load.size
                    && second.is_some() == load.second.is_some()
                    && store_base == load.base;
                let overlaps = base == Some(status)
                    || gpr_number(first) == Some(status)
                    || second.and_then(gpr_number) == Some(status);
                let leaves = targets
                    .iter()
                    .all(|t: &ProgramCounter| t.0 <= head.pc.0 || t.0 > pc.0);
                let copied = same && !overlaps && leaves && free_register(&window).is_some();
                return copied.then_some(window);
            }
            Instruction::SimdCopy(_) | Instruction::SimdCompute(_) => return None,
            _ => {}
        }
        match i.class {
            InstructionClass::Copy(CopyKind::Verbatim | CopyKind::NoOperation) => {
                let compare = matches!(i.instruction, Instruction::ConditionalCompare(_));
                if !compare && clobbers(i.word & 31) {
                    return None;
                }
            }
            InstructionClass::Branch(BranchKind::Conditional) => targets.push(branch_target(&i)?),
            _ => return None,
        }
    }
}

/// A guest memory access the emitter runs inline against the borrowed
/// read or write page, falling back to its handler on any miss.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InlineMemory {
    Scalar(ScalarMemory),
    Pair(PairMemory),
    /// Non-exclusive load-acquire / store-release (`LDAR`/`LDARB`/`LDARH`,
    /// `STLR`/`STLRB`/`STLRH`): no exclusive monitor interaction, natural
    /// alignment ALWAYS checked inline even when `SCTLR_EL1.A == 0`, emitted
    /// directly as the host ordered access.
    AcquireRelease(AtomicTransfer),
    /// `DC ZVA, Xt`: zeroes one `DC_ZVA_BYTES`-aligned block on writable Normal
    /// non-code RAM via `INLINE_WRITE_TLB`. Admitted ONLY when
    /// `policy.dze_allowed` (`el == El1 || sctlr.dze()`).
    DataCacheZero(OperandRegister),
    /// Spike #4398: an LSE read-modify-write, run as the host's own.
    Lse {
        base: OperandRegister,
        size: MemorySize,
        /// `CASP`: Rs and Rt each name the register behind them too.
        pairs: bool,
    },
}

// Admit integer loads and stores (sign-extending loads included) at an
// unsigned or unscaled immediate offset, with pre- or post-index writeback,
// or at an extended register offset, and integer register pairs (LDP/STP,
// C6.2.130 and C6.2.277) at a signed offset or with pre- or post-index
// writeback: the frame saves, restores and struct moves that dominate
// compiled code. Go's every prologue and epilogue (`str x30, [sp, #-n]!`,
// `stur x29, [sp, #-8]`, `ldr x30, [sp], #n`) and its indexed loads were
// handler exits, one per seven retired instructions (#3897). Keep exclusives,
// LSE atomics, SIMD, signed pairs (LDPSW), non-temporal pairs, the unprivileged
// forms (their own `Instruction::UnprivilegedMemory`), and the CONSTRAINED
// UNPREDICTABLE writebacks (a load into one register twice, or writeback into a
// transfer register) on the handler. Admit `DC ZVA` only when `policy.dze_allowed`.
fn inline_op(i: &GuestInstruction, policy: InlineAccessPolicy) -> Option<InlineMemory> {
    match i.instruction {
        Instruction::ScalarMemory(
            op @ ScalarMemory {
                operation:
                    MemoryOperation::Load | MemoryOperation::Store | MemoryOperation::LoadSigned,
                register: MemoryRegister::Integer { register: rt, .. },
                address,
                ..
            },
        ) => match address {
            MemoryAddress::Immediate {
                index: MemoryIndex::Offset,
                ..
            } => Some(InlineMemory::Scalar(op)),
            MemoryAddress::Immediate {
                base,
                index: MemoryIndex::Pre | MemoryIndex::Post,
                ..
            } if gpr_number(base).is_none() || gpr_number(base) != gpr_number(rt) => {
                Some(InlineMemory::Scalar(op))
            }
            MemoryAddress::Register { .. } | MemoryAddress::Literal(_) => {
                Some(InlineMemory::Scalar(op))
            }
            _ => None,
        },
        Instruction::PairMemory(
            op @ PairMemory {
                operation: MemoryOperation::Load | MemoryOperation::Store,
                first:
                    MemoryRegister::Integer {
                        register: first, ..
                    },
                second:
                    MemoryRegister::Integer {
                        register: second, ..
                    },
                index,
                non_temporal: false,
                base,
                ..
            },
        ) if (op.operation == MemoryOperation::Store || first != second)
            && (index == MemoryIndex::Offset
                || (gpr_number(base) != gpr_number(first)
                    && gpr_number(base) != gpr_number(second))
                || gpr_number(base).is_none()) =>
        {
            Some(InlineMemory::Pair(op))
        }
        Instruction::AtomicTransfer(
            op @ AtomicTransfer {
                kind: AtomicTransferKind::LoadAcquire | AtomicTransferKind::StoreRelease,
                second: None,
                ..
            },
        ) => Some(InlineMemory::AcquireRelease(op)),
        Instruction::DataCacheZero(rt) if policy.dze_allowed => {
            Some(InlineMemory::DataCacheZero(rt))
        }
        Instruction::AtomicRmw(a) if policy.native_atomics => Some(InlineMemory::Lse {
            base: a.base,
            size: a.size,
            pairs: false,
        }),
        Instruction::AtomicCas(c) if policy.native_atomics => Some(InlineMemory::Lse {
            base: c.base,
            size: c.size,
            pairs: false,
        }),
        Instruction::AtomicPairCas(c) if policy.native_atomics => Some(InlineMemory::Lse {
            base: c.base,
            size: c.size,
            pairs: true,
        }),
        _ => None,
    }
}

/// Partition a linear code span into consecutive blocks, each starting where
/// the previous one ended. An unaligned base yields no blocks. Used to
/// measure real images.
pub fn split_span(base: ProgramCounter, words: &[u32], limits: BlockLimits) -> Vec<GuestBlock> {
    let mut blocks = Vec::new();
    let mut pc = base;
    let end = base.0.wrapping_add(4 * words.len() as u64);
    while pc.0 < end {
        let block = split_block(pc, limits, |at| {
            words
                .get(usize::try_from((at.0 - base.0) / 4).ok()?)
                .copied()
        });
        if block.instructions.is_empty() {
            break;
        }
        pc = block.next_pc();
        blocks.push(block);
    }
    blocks
}

/// Engine frame layout, in bytes. Host SP points at the frame while a block
/// runs (see the design doc's "Register convention").
pub mod frame {
    /// Guest X0..X30 at `8 * n`.
    pub const GPRS: u32 = 0x000;
    pub const GUEST_SP: u32 = 0x0f8;
    /// Guest NZCV in MRS NZCV format (bits 31:28).
    pub const NZCV: u32 = 0x100;
    pub const HOST_SP: u32 = 0x108;
    pub const SCRATCH: u32 = 0x110;
    pub const SCRATCH_2: u32 = 0x120;
    pub const INLINE_READ_TLB: u32 = 0x128;
    pub const INLINE_WRITE_TLB: u32 = 0x130;
    pub const CHAIN_TABLE: u32 = 0x138;
    pub const CHAIN_REMAINING: u32 = 0x140;
    pub const CHAIN_RETIRED: u32 = 0x148;
    pub const CHAIN_LAST: u32 = 0x150;
    pub const CHAIN_TARGET: u32 = 0x158;
    pub const CHAIN_EXIT: u32 = 0x160;
    pub const CHAIN_PENDING: u32 = 0x168;
    pub const CHAIN_POLL_MASK: u32 = 0x170;
    pub const CHAIN_X2: u32 = 0x178;
    pub const FPCR: u32 = 0x180;
    pub const FPSR: u32 = 0x188;
    pub const HOST_FPCR: u32 = 0x190;
    pub const HOST_FPSR: u32 = 0x198;
    /// Each `SystemValueRegister`, in their order.
    pub const VALUES: u32 = 0x1a0;
    /// 1 if `SP_EL1` is in use, and 0 if it is `SP_EL0`.
    pub const STACK: u32 = 0x1d8;
    /// `SP_EL0` and `SP_EL1`. The one in use is out of date, because `GUEST_SP` has it.
    pub const STACKS: u32 = 0x1e0;
    /// `PSTATE.DAIF`, as `DAIFSet` has it.
    pub const DAIF: u32 = 0x1f0;
    /// How far the host's counter is ahead of the guest's, or 0 if the handler has to read it.
    pub const HOST_CLOCK: u32 = 0x1f8;
    /// Where the count of changes to code is, or 0, and what it was before the CPU looked for this block.
    pub const CODE_EPOCH: u32 = 0x200;
    pub const CODE_SEEN: u32 = 0x208;
    /// How many `ISB`s have run since the CPU last gave its core away.
    pub const SPINS: u32 = 0x210;
    /// The pages that a copied exclusive window may write. They are those of `INLINE_WRITE_TLB`, or 0 if the next window has
    /// to run in Rust.
    pub const WINDOW_TLB: u32 = 0x218;
    /// The vectors behind them need a multiple of 16 bytes.
    pub const SLOTS: usize = 68;

    /// How many places a table of links has, as a power of two. Each block has the number in its code, so a CPU never
    /// changes it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct LinkBits(u32);
    impl LinkBits {
        pub const MOST: LinkBits = LinkBits(16);
        /// About a place for each block that fits into `budget`.
        pub const fn within(budget: carrick_soft::budget::CpuBudget) -> LinkBits {
            let bits = budget.residency().blocks.get().ilog2();
            if bits < LinkBits::MOST.0 {
                LinkBits(bits)
            } else {
                LinkBits::MOST
            }
        }
        pub const fn get(self) -> u32 {
            self.0
        }
        /// The place for a block that starts at `pc`.
        pub const fn place(self, pc: u64) -> usize {
            (((pc ^ (pc >> CHAIN_PAGE_XOR_SHIFT)) >> 2) as usize) & ((1 << self.0) - 1)
        }
    }
    // Fold upper virtual page bits (bits 18..34) into bits 2..18 so hot blocks
    // across Go and CPython's code space do not alias equal 256 KiB offsets.
    pub const CHAIN_PAGE_XOR_SHIFT: u32 = 16;

    pub const LINK_PC: u32 = 0;
    pub const LINK_ENTRY: u32 = 8;
    pub const LINK_SHIFT: u32 = 4;
    /// Guest Q0..Q31, sixteen bytes per register.
    pub const VECTORS: u32 = (SLOTS * 8) as u32;
    pub const BYTES: usize = SLOTS * 8 + 32 * 16;
}

const _: () = {
    use carrick_soft::block_cache::TargetRecord;
    use carrick_soft::{LOAN_SECOND_PLACE, SoftTlbEntry, TLB_TAG_INVALID};
    assert!(TargetRecord::SIZE == 16);
    assert!(TargetRecord::ALIGN == 8);
    assert!(TargetRecord::SHIFT == 4);
    assert!(TargetRecord::TAG_OFFSET == 0);
    assert!(TargetRecord::ENTRY_OFFSET == 8);
    assert!(frame::LINK_PC as usize == TargetRecord::TAG_OFFSET);
    assert!(frame::LINK_ENTRY as usize == TargetRecord::ENTRY_OFFSET);
    assert!(frame::LINK_SHIFT == TargetRecord::SHIFT);
    assert!((1usize << frame::LINK_SHIFT) == TargetRecord::SIZE);
    assert!(LOAN_SECOND_PLACE == 2 << 12);
    assert!(SoftTlbEntry::SIZE == 16);
    assert!(SoftTlbEntry::TAG_OFFSET == 0);
    assert!(SoftTlbEntry::ADDEND_OFFSET == 8);
    assert!((TLB_TAG_INVALID & 1) == 1);
    assert!(frame::VECTORS.is_multiple_of(16));
};

/// The frame a block runs against. The host adapter places it at the top of a
/// dedicated host stack region; this crate only defines its contents.
#[derive(Debug, Clone, PartialEq, Eq)]
#[repr(C, align(16))]
pub struct BlockFrame {
    pub slots: [u64; frame::SLOTS],
    pub vectors: [u128; 32],
}

const _: () = {
    assert!(core::mem::offset_of!(BlockFrame, vectors) == frame::VECTORS as usize);
    assert!(core::mem::size_of::<BlockFrame>() == frame::BYTES);
};

impl Default for BlockFrame {
    fn default() -> Self {
        Self {
            slots: [0; frame::SLOTS],
            vectors: [0; 32],
        }
    }
}

const fn slot(offset: u32) -> usize {
    (offset / 8) as usize
}

impl BlockFrame {
    pub fn from_cpu(cpu: &CpuState) -> Self {
        let mut f = Self::default();
        f.load_from(cpu);
        f
    }

    /// Load the guest registers a block can observe: X0..X30, the current
    /// banked SP, NZCV, and (when `simd` is true) Q0..Q31, FPCR, and FPSR.
    #[inline]
    pub fn load_from_for(&mut self, cpu: &CpuState, simd: bool) {
        cpu.copy_gprs_to(&mut self.slots[..31]);
        if simd {
            self.vectors = cpu.vectors;
            self.slots[slot(frame::FPCR)] = cpu.named.fpcr.0 & FPCR_MASK;
            self.slots[slot(frame::FPSR)] = cpu.named.fpsr.0 & FPSR_MASK;
        }
        self.slots[slot(frame::VALUES)..][..7].copy_from_slice(&[
            cpu.named.tpidrel0.0,
            cpu.named.tpidrroel0.0,
            cpu.el1.tpidr.0,
            cpu.el1.elr.0,
            cpu.el1.spsr.0,
            cpu.el1.esr.0,
            cpu.el1.far.0,
        ]);
        let el1_stack = cpu.pstate.el == ExceptionLevel::El1 && cpu.pstate.sp == StackSelect::El1;
        self.slots[slot(frame::STACK)] = el1_stack.into();
        self.slots[slot(frame::STACKS)] = cpu.sp_el0.0;
        self.slots[slot(frame::STACKS) + 1] = cpu.sp_el1.0;
        self.slots[slot(frame::DAIF)] = cpu.pstate.daif.0.into();
        self.slots[slot(frame::HOST_CLOCK)] = cpu.counter.hosts_offset();
        self.slots[slot(frame::SPINS)] = cpu.spins;
        self.slots[slot(frame::GUEST_SP)] = cpu.sp().0;
        self.slots[slot(frame::NZCV)] = u64::from(cpu.pstate.nzcv & 15) << 28;
    }

    /// Load all guest registers (GPRs, SP, NZCV, and SIMD/FP state).
    pub fn load_from(&mut self, cpu: &CpuState) {
        self.load_from_for(cpu, true);
    }

    /// Write back what a block may have changed (skipping the 512-byte vector
    /// file and FPCR/FPSR for scalar-only launches where emitted code never
    /// touches Q0..Q31 or chains into a SIMD bank).
    #[inline]
    pub fn store_to_for(&self, cpu: &mut CpuState, simd: bool) {
        cpu.copy_gprs_from(&self.slots[..31]);
        if simd {
            cpu.vectors = self.vectors;
            cpu.named.fpcr = SystemValue(self.slots[slot(frame::FPCR)] & FPCR_MASK);
            cpu.named.fpsr = SystemValue(self.slots[slot(frame::FPSR)] & FPSR_MASK);
        }
        let value = |register: SystemValueRegister| self.slots[slot(register.place())];
        cpu.named.tpidrel0 = SystemValue(value(SystemValueRegister::TpidrEl0));
        cpu.named.tpidrroel0 = SystemValue(value(SystemValueRegister::TpidrroEl0));
        cpu.el1.tpidr = SystemValue(value(SystemValueRegister::TpidrEl1));
        cpu.el1.elr = ProgramCounter(value(SystemValueRegister::ElrEl1));
        cpu.el1.spsr = SavedPstate(value(SystemValueRegister::SpsrEl1));
        cpu.el1.esr = Syndrome(value(SystemValueRegister::EsrEl1));
        cpu.el1.far = VirtualAddress(value(SystemValueRegister::FarEl1));
        // At EL0 nobody can change these, and `SP_EL0` is in use whatever `SPSel` says.
        if cpu.pstate.el == ExceptionLevel::El1 {
            cpu.pstate.sp = match self.slots[slot(frame::STACK)] {
                0 => StackSelect::El0,
                _ => StackSelect::El1,
            };
            cpu.sp_el0 = StackPointer(self.slots[slot(frame::STACKS)]);
            cpu.sp_el1 = StackPointer(self.slots[slot(frame::STACKS) + 1]);
            cpu.pstate.daif = InterruptMasks((self.slots[slot(frame::DAIF)] & 15) as u8);
        }
        cpu.spins = self.slots[slot(frame::SPINS)];
        cpu.set_sp(StackPointer(self.slots[slot(frame::GUEST_SP)]));
        cpu.pstate.nzcv = ((self.slots[slot(frame::NZCV)] >> 28) & 15) as u8;
    }

    /// Write back all guest registers (GPRs, SP, NZCV, and SIMD/FP state).
    pub fn store_to(&self, cpu: &mut CpuState) {
        self.store_to_for(cpu, true);
    }
}

/// What the dispatcher does when a block returns exit index `i`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockExit {
    /// Every instruction up to here retired; continue at this guest PC.
    Continue(ProgramCounter),
    /// A register branch retired with the next guest PC in CHAIN_TARGET.
    Indirect,
    /// The instruction at `pc` did not run; its handler performs it.
    Handler(GuestInstruction),
}

/// How the block ends, by exit index, for diagnostics and the test double.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Terminator {
    Handler(usize),
    Jump(usize),
    Conditional { fallthrough: usize, taken: usize },
    Fallthrough(usize),
}

/// A translated block: host words (an AAPCS64 function taking the frame in
/// x0 and returning the exit index in x0) plus its exit table.
/// Only the emitter constructs blocks that a native runner can execute.
/// ```compile_fail
/// use carrick_soft_arm64::{
///     state::ProgramCounter,
///     translate::{BlockLimits, Terminator, TranslatedBlock, split_block},
/// };
/// let guest = split_block(ProgramCounter(0), BlockLimits::default(), |_| None);
/// let _ = TranslatedBlock {
///     guest,
///     words: vec![],
///     exits: vec![],
///     terminator: Terminator::Fallthrough(0),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranslatedBlock {
    guest: GuestBlock,
    words: Vec<u32>,
    exits: Vec<BlockExit>,
    terminator: Terminator,
    inline_memory: bool,
    linked_entry: Option<usize>,
    simd: bool,
}

impl TranslatedBlock {
    pub fn guest(&self) -> &GuestBlock {
        &self.guest
    }

    /// Read-only AAPCS64 machine code produced by the emitter.
    pub fn words(&self) -> &[u32] {
        &self.words
    }

    pub fn exits(&self) -> &[BlockExit] {
        &self.exits
    }

    pub fn has_inline_memory(&self) -> bool {
        self.inline_memory
    }

    /// Offset in bytes to the entry that inherits the current guest
    /// registers, frame and host return address.
    pub fn linked_entry(&self) -> Option<usize> {
        self.linked_entry
    }

    pub fn uses_simd(&self) -> bool {
        self.simd
    }

    pub fn terminator(&self) -> Terminator {
        self.terminator
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TranslateError {
    /// The block holds no instruction (its first word was not fetchable).
    Empty,
    /// A copy-through word could not be re-encoded; a host JIT defect, never a
    /// guest exception.
    Encoding(u32),
}

/// Host instruction encoders (DDI0487G.a C6.2).
pub mod encode {
    pub const SP: u32 = 31;
    use carrick_wire::wrong;

    /// Every number that goes into an instruction comes through here, but for those of registers. With its upper bits cut off,
    /// it would make another instruction, without a word (#5486).
    #[track_caller]
    fn fits(it_does: bool, number: i64) {
        assert!(
            it_does || wrong!(NumbersAreCutOff),
            "{number} doesn't fit into its instruction"
        );
    }
    /// `number` in units of `step`, in a field of so many bits that has no sign.
    #[track_caller]
    fn unsigned(number: u32, step: u32, bits: u32) -> u32 {
        let units = number / step;
        fits(
            number.is_multiple_of(step) && units < 1 << bits,
            number.into(),
        );
        units & ((1 << bits) - 1)
    }
    /// The same for a field with a sign.
    #[track_caller]
    fn signed(number: i64, step: i64, bits: u32) -> u32 {
        let (units, reach) = (number / step, 1 << (bits - 1));
        fits(
            number % step == 0 && (-reach..reach).contains(&units),
            number,
        );
        units as u32 & ((1 << bits) - 1)
    }
    /// The offset for a pair, as a signed number of registers. Whoever wants to go further needs another base.
    #[track_caller]
    fn pair_offset(bytes: i32, register: i32) -> u32 {
        signed(bytes.into(), register.into(), 7)
    }
    /// Where a conditional branch goes, in instructions from itself: `B.cond`, `CBZ` and `CBNZ`.
    #[track_caller]
    pub(super) fn conditional(words: i64) -> u32 {
        signed(words, 1, 19) << 5
    }
    /// The same for `TBZ` and `TBNZ`.
    #[track_caller]
    pub(super) fn of_a_bit(words: i64) -> u32 {
        signed(words, 1, 14) << 5
    }
    /// STP Xt1, Xt2, [Xn|SP, #imm] (signed offset).
    #[track_caller]
    pub fn stp(rt: u32, rt2: u32, rn: u32, offset: i32) -> u32 {
        0xa900_0000 | (pair_offset(offset, 8) << 15) | (rt2 << 10) | (rn << 5) | rt
    }
    /// STP Xt1, Xt2, [Xn|SP, #imm]! (pre-index).
    #[track_caller]
    pub fn stp_pre(rt: u32, rt2: u32, rn: u32, offset: i32) -> u32 {
        0xa980_0000 | (pair_offset(offset, 8) << 15) | (rt2 << 10) | (rn << 5) | rt
    }
    /// LDP Xt1, Xt2, [Xn|SP, #imm] (signed offset).
    #[track_caller]
    pub fn ldp(rt: u32, rt2: u32, rn: u32, offset: i32) -> u32 {
        0xa940_0000 | (pair_offset(offset, 8) << 15) | (rt2 << 10) | (rn << 5) | rt
    }
    /// LDP Xt1, Xt2, [Xn|SP], #imm (post-index).
    #[track_caller]
    pub fn ldp_post(rt: u32, rt2: u32, rn: u32, offset: i32) -> u32 {
        0xa8c0_0000 | (pair_offset(offset, 8) << 15) | (rt2 << 10) | (rn << 5) | rt
    }
    /// STP Qt1, Qt2, [Xn|SP, #imm] (signed offset).
    #[track_caller]
    pub fn stp_q(rt: u32, rt2: u32, rn: u32, offset: i32) -> u32 {
        0xad00_0000 | (pair_offset(offset, 16) << 15) | (rt2 << 10) | (rn << 5) | rt
    }
    /// LDP Qt1, Qt2, [Xn|SP, #imm] (signed offset).
    #[track_caller]
    pub fn ldp_q(rt: u32, rt2: u32, rn: u32, offset: i32) -> u32 {
        stp_q(rt, rt2, rn, offset) | (1 << 22)
    }
    /// STP Qt1, Qt2, [Xn|SP, #imm]! (pre-index).
    #[track_caller]
    pub fn stp_q_pre(rt: u32, rt2: u32, rn: u32, offset: i32) -> u32 {
        stp_q(rt, rt2, rn, offset) | (1 << 23)
    }
    /// STR Xt, [Xn|SP, #imm] (unsigned offset).
    #[track_caller]
    pub fn str(rt: u32, rn: u32, offset: u32) -> u32 {
        0xf900_0000 | (unsigned(offset, 8, 12) << 10) | (rn << 5) | rt
    }
    pub const DMB_ISHLD: u32 = 0xd503_39bf;
    pub const ISB: u32 = 0xd503_3fdf;
    /// `MRS Xt, CNTVCT_EL0`.
    pub const fn mrs_cntvct(rt: u32) -> u32 {
        0xd53b_e040 | rt
    }
    /// ORR Xd, Xn, Xm.
    pub const fn orr(rd: u32, rn: u32, rm: u32) -> u32 {
        0xaa00_0000 | (rm << 16) | (rn << 5) | rd
    }
    /// STR Wt, [Xn|SP, #imm] (unsigned offset).
    #[track_caller]
    pub fn str_w(rt: u32, rn: u32, offset: u32) -> u32 {
        0xb900_0000 | (unsigned(offset, 4, 12) << 10) | (rn << 5) | rt
    }
    /// LDR Xt, [Xn|SP, #imm] (unsigned offset).
    #[track_caller]
    pub fn ldr(rt: u32, rn: u32, offset: u32) -> u32 {
        0xf940_0000 | (unsigned(offset, 8, 12) << 10) | (rn << 5) | rt
    }
    /// ADD Xd|SP, Xn|SP, #imm12 (MOV to or from SP when imm12 = 0).
    #[track_caller]
    pub fn add_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
        0x9100_0000 | (unsigned(imm12, 1, 12) << 10) | (rn << 5) | rd
    }
    pub(super) const fn eor(rd: u32, rn: u32, rm: u32) -> u32 {
        0xca00_0000 | (rm << 16) | (rn << 5) | rd
    }
    #[track_caller]
    pub(super) fn eor_lsr(rd: u32, rn: u32, rm: u32, shift: u32) -> u32 {
        eor(rd, rn, rm) | (1 << 22) | (unsigned(shift, 1, 6) << 10)
    }
    pub(super) const fn add(rd: u32, rn: u32, rm: u32) -> u32 {
        0x8b00_0000 | (rm << 16) | (rn << 5) | rd
    }
    /// SUB Xd, Xn, Xm (64-bit shifted register, shift = 0, preserves NZCV).
    pub(super) const fn sub(rd: u32, rn: u32, rm: u32) -> u32 {
        0xcb00_0000 | (rm << 16) | (rn << 5) | rd
    }
    #[track_caller]
    pub(super) fn ubfx(rd: u32, rn: u32, lsb: u32, width: u32) -> u32 {
        let lsb = unsigned(lsb, 1, 6);
        fits(0 < width && width <= 64 - lsb, width.into());
        0xd340_0000 | (lsb << 16) | (((lsb + width - 1) & 63) << 10) | (rn << 5) | rd
    }
    #[track_caller]
    pub(super) fn cbz(rt: u32, nonzero: bool, words: usize) -> u32 {
        0xb400_0000 | ((nonzero as u32) << 24) | conditional(words as i64) | rt
    }
    /// TBNZ Rt, #bit, label (C6.2.323), `words` forward from this instruction.
    #[track_caller]
    pub(super) fn tbnz(rt: u32, bit: u32, words: usize) -> u32 {
        let bit = unsigned(bit, 1, 6);
        0x3700_0000 | ((bit >> 5) << 31) | ((bit & 0x1f) << 19) | of_a_bit(words as i64) | rt
    }
    /// MOVZ Xd, #imm16, LSL #(16 * hw).
    #[track_caller]
    pub fn movz(rd: u32, imm16: u16, hw: u32) -> u32 {
        0xd280_0000 | (unsigned(hw, 1, 2) << 21) | ((imm16 as u32) << 5) | rd
    }
    /// The number of an exit, in one MOVZ.
    #[track_caller]
    pub(super) fn exit_number(rd: u32, index: usize) -> u32 {
        fits(index <= u16::MAX.into(), index as i64);
        movz(rd, index as u16, 0)
    }
    /// MOVK Xd, #imm16, LSL #(16 * hw).
    #[track_caller]
    pub fn movk(rd: u32, imm16: u16, hw: u32) -> u32 {
        0xf280_0000 | (unsigned(hw, 1, 2) << 21) | ((imm16 as u32) << 5) | rd
    }
    /// MRS Xt, NZCV (op0=3, op1=3, CRn=4, CRm=2, op2=0).
    pub const fn mrs_nzcv(rt: u32) -> u32 {
        0xd53b_4200 | rt
    }
    /// MSR NZCV, Xt.
    pub const fn msr_nzcv(rt: u32) -> u32 {
        0xd51b_4200 | rt
    }
    pub(super) const fn mrs_fpcr(rt: u32) -> u32 {
        0xd53b_4400 | rt
    }
    pub(super) const fn msr_fpcr(rt: u32) -> u32 {
        0xd51b_4400 | rt
    }
    pub(super) const fn mrs_fpsr(rt: u32) -> u32 {
        0xd53b_4420 | rt
    }
    pub(super) const fn msr_fpsr(rt: u32) -> u32 {
        0xd51b_4420 | rt
    }
    /// B label, `offset` in bytes from this word.
    #[track_caller]
    pub fn b(offset: i64) -> u32 {
        0x1400_0000 | signed(offset, 4, 26)
    }
    pub(super) const fn br(rn: u32) -> u32 {
        0xd61f_0000 | (rn << 5)
    }
    pub(super) const fn ldar_b(rt: u32, rn: u32) -> u32 {
        0x08df_fc00 | (rn << 5) | rt
    }
    pub(super) const fn and(rd: u32, rn: u32, rm: u32) -> u32 {
        0x8a00_0000 | (rm << 16) | (rn << 5) | rd
    }
    #[track_caller]
    pub(super) fn sub_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
        0xd100_0000 | (unsigned(imm12, 1, 12) << 10) | (rn << 5) | rd
    }
    /// `ADD Xd, Xn, Rm, <option> #amount` (extended register, C6.2.3).
    #[track_caller]
    pub(super) fn add_ext(rd: u32, rn: u32, rm: u32, option: u32, amount: u32) -> u32 {
        fits(amount <= 4, amount.into());
        0x8b20_0000
            | (rm << 16)
            | (unsigned(option, 1, 3) << 13)
            | ((amount & 7) << 10)
            | (rn << 5)
            | rd
    }
    #[track_caller]
    pub(super) fn add_shift(rd: u32, rn: u32, rm: u32, shift: u32) -> u32 {
        add(rd, rn, rm) | (unsigned(shift, 1, 6) << 10)
    }
    /// RET (X30).
    pub const RET: u32 = 0xd65f_03c0;
}

use encode::SP;

/// Host words that enter a block: an AAPCS64 prologue saving x19..x30, then
/// host SP to the frame, SP = frame, guest NZCV and guest X0..X30.
pub fn entry_stub() -> Vec<u32> {
    entry_stub_for(false)
}

/// Where a vector register is behind `frame::VECTORS`. The last ones are too far from the stack pointer for an instruction, so
/// the code before and behind a block has X1 there. The guest's own X1 isn't in it yet, or no longer.
fn among_vectors(register: u32) -> i32 {
    16 * register as i32
}

fn entry_stub_for(simd: bool) -> Vec<u32> {
    let mut w = Vec::with_capacity(if simd { 56 } else { 27 });
    w.push(encode::stp_pre(29, 30, SP, -96));
    for (i, r) in [19, 21, 23, 25, 27].into_iter().enumerate() {
        w.push(encode::stp(r, r + 1, SP, 16 * (i as i32 + 1)));
    }
    if simd {
        // AAPCS64 requires the low half of V8..V15 to survive. Save full
        // vectors in pairs, on the host stack, before loading guest state.
        w.push(encode::stp_q_pre(8, 9, SP, -128));
        for r in [10, 12, 14] {
            w.push(encode::stp_q(r, r + 1, SP, 16 * (r as i32 - 8)));
        }
    }
    w.push(encode::add_imm(1, SP, 0));
    w.push(encode::str(1, 0, frame::HOST_SP));
    w.push(encode::add_imm(SP, 0, 0));
    if simd {
        w.extend([
            encode::mrs_fpcr(1),
            encode::str(1, SP, frame::HOST_FPCR),
            encode::mrs_fpsr(1),
            encode::str(1, SP, frame::HOST_FPSR),
            encode::ldr(1, SP, frame::FPCR),
            encode::msr_fpcr(1),
            encode::ldr(1, SP, frame::FPSR),
            encode::msr_fpsr(1),
        ]);
    }
    w.push(encode::ldr(1, SP, frame::NZCV));
    w.push(encode::msr_nzcv(1));
    if simd {
        w.push(encode::add_imm(1, SP, frame::VECTORS));
        for r in (0..32).step_by(2) {
            let from = if r == 30 && wrong!(TheLastVectorsComeFromElsewhere) {
                0
            } else {
                r
            };
            w.push(encode::ldp_q(r, r + 1, 1, among_vectors(from)));
        }
    }
    for r in (0..30).step_by(2) {
        w.push(encode::ldp(r, r + 1, SP, 8 * r as i32));
    }
    w.push(encode::ldr(30, SP, 8 * 30));
    if simd && wrong!(TheVectorsKeepTheGuestsX1) {
        w.push(encode::add_imm(1, SP, frame::VECTORS));
    }
    w
}

/// Host words shared by every exit site, entered with guest x0/x1 already
/// stored and the exit index in x0: store guest X2..X30 and NZCV, restore the
/// host stack and callee-saved registers, return the exit index.
pub fn common_exit() -> Vec<u32> {
    common_exit_for(false)
}

fn common_exit_for(simd: bool) -> Vec<u32> {
    let mut w = Vec::with_capacity(if simd { 58 } else { 28 });
    for r in (2..30).step_by(2) {
        w.push(encode::stp(r, r + 1, SP, 8 * r as i32));
    }
    w.push(encode::str(30, SP, 8 * 30));
    w.push(encode::mrs_nzcv(1));
    w.push(encode::str(1, SP, frame::NZCV));
    if simd {
        w.push(encode::add_imm(1, SP, frame::VECTORS));
        for r in (0..32).step_by(2) {
            let to = if r == 30 && wrong!(TheLastVectorsGoElsewhere) {
                0
            } else {
                r
            };
            w.push(encode::stp_q(r, r + 1, 1, among_vectors(to)));
        }
        w.extend([
            encode::mrs_fpcr(1),
            encode::str(1, SP, frame::FPCR),
            encode::mrs_fpsr(1),
            encode::str(1, SP, frame::FPSR),
            encode::ldr(1, SP, frame::HOST_FPCR),
            encode::msr_fpcr(1),
            encode::ldr(1, SP, frame::HOST_FPSR),
            encode::msr_fpsr(1),
        ]);
    }
    w.push(encode::ldr(1, SP, frame::HOST_SP));
    w.push(encode::add_imm(SP, 1, 0));
    if simd {
        for r in [8, 10, 12, 14] {
            w.push(encode::ldp_q(r, r + 1, SP, 16 * (r as i32 - 8)));
        }
        w.push(encode::add_imm(SP, SP, 128));
    }
    for (i, r) in [19, 21, 23, 25, 27].into_iter().enumerate() {
        w.push(encode::ldp(r, r + 1, SP, 16 * (i as i32 + 1)));
    }
    w.push(encode::ldp_post(29, 30, SP, 96));
    w.push(encode::RET);
    w
}

/// Words an exit site occupies: `stp x0, x1, [sp]; movz x0, #i; b common`.
pub const EXIT_SITE_WORDS: usize = 3;

/// Immediate materialisation of `value` into Xd: MOVZ of the low halfword,
/// then MOVK for each nonzero higher halfword.
pub fn materialize(rd: u32, value: u64) -> Vec<u32> {
    let mut w = alloc::vec![encode::movz(rd, value as u16, 0)];
    for hw in 1..4 {
        let half = (value >> (16 * hw)) as u16;
        if half != 0 {
            w.push(encode::movk(rd, half, hw));
        }
    }
    w
}

fn gpr_number(r: OperandRegister) -> Option<u32> {
    match r {
        OperandRegister::Gpr(g) => Some(u32::from(g.number())),
        _ => None,
    }
}

/// Rewrite a word that names SP to use scratch register `s`: each register
/// field (Rd, Rn) that the typed decode reports as SP is replaced by `s`.
/// Returns the rewritten word and whether SP is written.
fn stack_pointer_rewrite(i: &GuestInstruction, s: u32) -> Option<(u32, bool)> {
    let (rd, rn) = match i.instruction {
        Instruction::Arithmetic(a) => (a.rd, a.rn),
        Instruction::Logical(l) => {
            if !matches!(l.operand, LogicalOperand::Immediate(_)) {
                return None;
            }
            (l.rd, l.rn)
        }
        _ => return None,
    };
    let mut word = i.word;
    if rd == OperandRegister::Sp {
        word = (word & !0x1f) | s;
    }
    if rn == OperandRegister::Sp {
        word = (word & !(0x1f << 5)) | (s << 5);
    }
    Some((word, rd == OperandRegister::Sp))
}

/// A scratch register not named by any register field of a rewritten word:
/// Rd, Rn and (extended register form) Rm. Immediate forms are treated as if
/// bits 20:16 named a register too, which only narrows the choice.
fn scratch_for(w: u32) -> u32 {
    let fields = [w & 31, (w >> 5) & 31, (w >> 16) & 31];
    [16, 17, 15, 14]
        .into_iter()
        .find(|s| !fields.contains(s))
        .unwrap_or(13)
}

/// Relocate a conditional branch so that it targets `offset` bytes ahead.
fn relocate_conditional(i: &GuestInstruction, offset: i64) -> Option<u32> {
    let words = offset / 4;
    match i.instruction {
        Instruction::Branch(Branch::Conditional { .. } | Branch::Compare { .. }) => {
            Some((i.word & 0xff00_001f) | encode::conditional(words))
        }
        Instruction::Branch(Branch::Test { .. }) => {
            Some((i.word & 0xfff8_001f) | encode::of_a_bit(words))
        }
        _ => None,
    }
}

fn branch_target(i: &GuestInstruction) -> Option<ProgramCounter> {
    let offset = match i.instruction {
        Instruction::Branch(
            Branch::Immediate { offset, .. }
            | Branch::Conditional { offset, .. }
            | Branch::Compare { offset, .. }
            | Branch::Test { offset, .. },
        ) => offset,
        _ => return None,
    };
    Some(ProgramCounter(i.pc.0.wrapping_add(offset.bytes() as u64)))
}

struct Emitter {
    words: Vec<u32>,
    exits: Vec<BlockExit>,
    /// Positions of the `b common` words to patch.
    sites: Vec<usize>,
    chain_sites: Vec<usize>,
    /// How many places its table has, if the block is one of a chain.
    links: Option<LinkBits>,
    /// Where the guest's block starts, and how many instructions it has.
    guest: (ProgramCounter, u32),
    /// Where that start is in `words`.
    body: usize,
}

impl Emitter {
    fn exit(&mut self, exit: BlockExit) -> usize {
        let index = self.exits.len();
        self.exits.push(exit);
        self.words.push(encode::stp(0, 1, SP, 0));
        self.words.push(encode::exit_number(0, index));
        self.sites.push(self.words.len());
        self.words.push(0);
        index
    }

    fn continuation(&mut self, pc: ProgramCounter) -> usize {
        if self.links.is_none() {
            return self.exit(BlockExit::Continue(pc));
        }
        if pc == self.guest.0 && !wrong!(LoopsLookForThemselves) {
            self.back_to_start();
        }
        let index = self.chain_site(BlockExit::Continue(pc));
        self.words.extend(materialize(0, pc.0));
        self.branch_to_chain(index);
        index
    }

    /// Puts the stack pointer in use back to its place, and takes the other one.
    fn select_stack(&mut self, to: StackSelect) {
        use encode::{add_ext, ldp, ldr, movz, stp, str};
        /// UXTX: all 64 bits.
        const ALL: u32 = 0b011;
        let to = u32::from(to == StackSelect::El1);
        self.words.extend([
            stp(16, 17, SP, frame::SCRATCH as i32),
            ldr(16, SP, frame::STACK),
            add_ext(17, SP, 16, ALL, 3),
            ldr(16, SP, frame::GUEST_SP),
            str(16, 17, frame::STACKS),
            ldr(16, SP, frame::STACKS + 8 * to),
            str(16, SP, frame::GUEST_SP),
            movz(16, to as u16, 0),
            str(16, SP, frame::STACK),
            ldp(16, 17, SP, frame::SCRATCH as i32),
        ]);
    }

    fn other_stack(&mut self, i: &GuestInstruction, direction: SystemDirection) {
        use encode::{b, cbz, ldr, str};
        let (rt, s) = (i.word & 31, scratch_for(i.word));
        let words = &mut self.words;
        words.extend([str(s, SP, frame::SCRATCH), ldr(s, SP, frame::STACK)]);
        let in_use = words.len();
        words.extend([0, ldr(s, SP, frame::SCRATCH)]);
        match direction {
            SystemDirection::Read if rt == 31 => {}
            SystemDirection::Read => words.push(ldr(rt, SP, frame::STACKS)),
            SystemDirection::Write => words.push(str(rt, SP, frame::STACKS)),
        }
        let done = words.len();
        words.push(0);
        words[in_use] = cbz(s, false, words.len() - in_use);
        words.push(ldr(s, SP, frame::SCRATCH));
        self.exit(BlockExit::Handler(*i));
        self.words[done] = b(4 * (self.words.len() - done) as i64);
    }

    fn clock(&mut self, i: &GuestInstruction) {
        use encode::{b, cbz, ldr, mrs_cntvct, str, sub};
        let (rt, s) = (i.word & 31, scratch_for(i.word));
        let words = &mut self.words;
        words.extend([str(s, SP, frame::SCRATCH), ldr(s, SP, frame::HOST_CLOCK)]);
        let handler = words.len();
        words.extend([0, mrs_cntvct(rt)]);
        if !wrong!(TranslatedCodeReadsTheHostsClock) {
            words.push(sub(rt, rt, s))
        }
        words.push(ldr(s, SP, frame::SCRATCH));
        let done = words.len();
        words.push(0);
        words[handler] = cbz(s, false, words.len() - handler);
        words.push(ldr(s, SP, frame::SCRATCH));
        self.exit(BlockExit::Handler(*i));
        self.words[done] = b(4 * (self.words.len() - done) as i64);
    }

    fn synchronize(&mut self, i: &GuestInstruction) {
        use encode::{DMB_ISHLD, ISB, add_imm, b, cbz, eor, ldp, ldr, stp, str};
        let words = &mut self.words;
        // What the guest loaded before, such as a flag that says "the code is new", comes before the look at the count.
        words.extend([
            stp(16, 17, SP, frame::SCRATCH as i32),
            DMB_ISHLD,
            ldr(16, SP, frame::CODE_EPOCH),
        ]);
        let unknown = words.len();
        words.extend([
            0,
            ldr(16, 16, 0),
            ldr(17, SP, frame::CODE_SEEN),
            eor(16, 16, 17),
        ]);
        let changed = words.len();
        words.extend([
            0,
            // Whoever waits for another CPU in a loop runs one each time (see `PATIENCE`).
            ldr(16, SP, frame::SPINS),
            add_imm(16, 16, 1),
            str(16, SP, frame::SPINS),
            ldp(16, 17, SP, frame::SCRATCH as i32),
            ISB,
        ]);
        let done = words.len();
        words.push(0);
        words[unknown] = cbz(16, false, words.len() - unknown);
        words[changed] = if wrong!(IsbSeesNoNewCode) {
            b(4)
        } else {
            cbz(16, true, words.len() - changed)
        };
        words.push(ldp(16, 17, SP, frame::SCRATCH as i32));
        self.exit(BlockExit::Handler(*i));
        self.words[done] = b(4 * (self.words.len() - done) as i64);
    }

    /// A loop in one block. Links change only while no block runs, so the block need not look for itself. It only counts, as
    /// every step of a chain does. After the last step it goes on here, and leaves like any other. A request from outside
    /// waits until then: that is `CHAIN_QUANTUM` times at most.
    fn back_to_start(&mut self) {
        use encode::{add_imm, b, cbz, ldr, str, sub_imm};
        let words = &mut self.words;
        words.extend([str(0, SP, 0), ldr(0, SP, frame::CHAIN_REMAINING)]);
        let no_budget = words.len();
        words.extend([
            0,
            sub_imm(0, 0, 1),
            str(0, SP, frame::CHAIN_REMAINING),
            ldr(0, SP, frame::CHAIN_RETIRED),
            add_imm(0, 0, self.guest.1),
            str(0, SP, frame::CHAIN_RETIRED),
            ldr(0, SP, 0),
        ]);
        words.push(b(4 * (self.body as i64 - words.len() as i64)));
        words[no_budget] = cbz(0, false, words.len() - no_budget);
        words.push(ldr(0, SP, 0));
    }

    fn indirect(&mut self, i: &GuestInstruction) -> Result<usize, TranslateError> {
        let Instruction::Branch(Branch::Register { op, rn }) = i.instruction else {
            return Err(TranslateError::Encoding(i.word));
        };
        let index = self.chain_site(BlockExit::Indirect);
        // ORR X0, XZR, Xn (MOV). Read the target before writing LR for BLR X30.
        self.words.push(match rn {
            OperandRegister::Zr => 0xaa1f_03e0,
            OperandRegister::Gpr(r) => 0xaa00_03e0 | (u32::from(r.number()) << 16),
            OperandRegister::Sp => return Err(TranslateError::Encoding(i.word)),
        });
        if op == RegisterBranch::Call {
            self.words.extend(materialize(30, i.pc.0.wrapping_add(4)));
        }
        self.branch_to_chain(index);
        Ok(index)
    }

    fn chain_site(&mut self, exit: BlockExit) -> usize {
        let index = self.exits.len();
        self.exits.push(exit);
        self.words.push(encode::stp(0, 1, SP, 0));
        index
    }

    fn branch_to_chain(&mut self, index: usize) {
        self.words.push(encode::exit_number(1, index));
        self.words.push(encode::str(1, SP, frame::CHAIN_EXIT));
        self.chain_sites.push(self.words.len());
        self.words.push(0);
    }

    /// X0 is the guest target PC; guest X0/X1 are already spilled. All
    /// checks preserve NZCV. A hit branches over the target's host prologue.
    /// A miss, pending event, or exhausted quantum takes the normal epilogue.
    fn chain_tail(&mut self, instructions: u32, links: LinkBits) {
        use encode::{
            add_imm, add_shift, and, br, cbz, eor, eor_lsr, ldar_b, ldr, str, sub_imm, ubfx,
        };
        let words = &mut self.words;
        words.extend([
            str(0, SP, frame::CHAIN_TARGET),
            str(2, SP, frame::CHAIN_X2),
            ldr(2, SP, frame::CHAIN_TABLE),
        ]);
        let no_table = words.len();
        words.extend([
            0, // CBZ X2, stop
            eor_lsr(1, 0, 0, frame::CHAIN_PAGE_XOR_SHIFT),
            ubfx(1, 1, 2, links.get()),
            add_shift(2, 2, 1, frame::LINK_SHIFT),
            ldr(1, 2, frame::LINK_PC),
            eor(1, 1, 0),
        ]);
        let mismatch = words.len();
        words.extend([0, ldr(1, 2, frame::LINK_ENTRY)]);
        let empty = words.len();
        words.extend([0, ldr(2, SP, frame::CHAIN_REMAINING)]);
        let no_budget = words.len();
        words.extend([0, ldr(2, SP, frame::CHAIN_PENDING)]);
        let no_control = words.len();
        words.extend([
            0, // CBZ X2, commit
            ldar_b(2, 2),
            ldr(0, SP, frame::CHAIN_POLL_MASK),
            and(2, 2, 0),
        ]);
        let pending = words.len();
        words.extend([0, ldr(0, SP, frame::CHAIN_TARGET)]);
        let commit = words.len();
        words[no_control] = cbz(2, false, commit - no_control);
        words.extend([
            eor_lsr(0, 0, 0, frame::CHAIN_PAGE_XOR_SHIFT),
            ubfx(0, 0, 2, links.get()),
            str(0, SP, frame::CHAIN_LAST),
            ldr(2, SP, frame::CHAIN_REMAINING),
            sub_imm(2, 2, 1),
            str(2, SP, frame::CHAIN_REMAINING),
            ldr(2, SP, frame::CHAIN_RETIRED),
            add_imm(2, 2, instructions),
            str(2, SP, frame::CHAIN_RETIRED),
            ldr(2, SP, frame::CHAIN_X2),
            br(1),
        ]);
        let stop = words.len();
        for (at, register, nonzero) in [
            (no_table, 2, false),
            (mismatch, 1, true),
            (empty, 1, false),
            (no_budget, 2, false),
            (pending, 2, true),
        ] {
            words[at] = cbz(register, nonzero, stop - at);
        }
        words.extend([ldr(2, SP, frame::CHAIN_X2), ldr(0, SP, frame::CHAIN_EXIT)]);
    }

    fn inline_memory(
        &mut self,
        i: &GuestInstruction,
        op: InlineMemory,
        policy: InlineAccessPolicy,
    ) -> Result<(), TranslateError> {
        // Compile-time invariants tying inline DC ZVA directly to `DCZID_EL0.BS`
        // (`DC_ZVA_BYTES`) and host `STP XZR, XZR, [Xn, #imm7*8]` encoding bounds.
        const _: () = {
            assert!(DC_ZVA_BYTES.is_power_of_two());
            assert!(DC_ZVA_BYTES >= 16);
            assert!(DC_ZVA_BYTES <= 512);
            assert!(DC_ZVA_BYTES <= CODE_PAGE_BYTES as usize);
            assert!(DC_ZVA_BYTES.is_multiple_of(16));
        };

        // Base, byte offset from it, element size, and the registers the
        // guest word names besides the base (never a scratch).
        // An extended register offset is `index`: `(Rm, option, amount)`.
        let mut literal = None;
        let (base, offset, element, span, rt2, writeback, index) = match op {
            InlineMemory::Scalar(op) => {
                let bytes = op.size.bytes() as i64;
                match op.address {
                    MemoryAddress::Immediate {
                        base,
                        offset,
                        index,
                        ..
                    } => {
                        let delta = offset.bytes();
                        let (offset, writeback) = match index {
                            MemoryIndex::Offset => (delta, None),
                            MemoryIndex::Pre => (delta, Some(delta)),
                            MemoryIndex::Post => (0, Some(delta)),
                        };
                        (base, offset, bytes, bytes, None, writeback, None)
                    }
                    MemoryAddress::Register {
                        base,
                        offset: rm,
                        extend,
                        scaled,
                    } => {
                        let option = match extend {
                            Extend::Uxtw => 0b010,
                            Extend::Uxtx => 0b011,
                            Extend::Sxtw => 0b110,
                            Extend::Sxtx => 0b111,
                            _ => return Err(TranslateError::Encoding(i.word)),
                        };
                        let amount = if scaled { bytes.trailing_zeros() } else { 0 };
                        let rm = gpr_number(rm).unwrap_or(31);
                        (
                            base,
                            0,
                            bytes,
                            bytes,
                            None,
                            None,
                            Some((rm, option, amount)),
                        )
                    }
                    MemoryAddress::Literal(offset) => {
                        literal = Some(i.pc.0.wrapping_add_signed(offset.bytes()));
                        (OperandRegister::Zr, 0, bytes, bytes, None, None, None)
                    }
                }
            }
            InlineMemory::Pair(op) => {
                let bytes = op.size.bytes() as i64;
                let delta = op.offset.bytes();
                let (offset, writeback) = match op.index {
                    MemoryIndex::Offset => (delta, None),
                    MemoryIndex::Pre => (delta, Some(delta)),
                    MemoryIndex::Post => (0, Some(delta)),
                };
                (
                    op.base,
                    offset,
                    bytes,
                    2 * bytes,
                    Some((i.word >> 10) & 31),
                    writeback,
                    None,
                )
            }
            InlineMemory::AcquireRelease(op) => {
                let bytes = op.size.bytes() as i64;
                (op.base, 0, bytes, bytes, None, None, None)
            }
            InlineMemory::DataCacheZero(rt_op) => (rt_op, 0, 1, 1, None, None, None),
            // Rs (bits 20:16) is named besides Rt and Rn.
            InlineMemory::Lse { base, size, pairs } => {
                // A pair is aligned as a whole.
                let bytes = size.bytes() as i64 * if pairs { 2 } else { 1 };
                let rs = Some((i.word >> 16) & 31);
                (base, 0, bytes, bytes, rs, None, None)
            }
        };
        let rn = gpr_number(base).unwrap_or(SP);
        let rt = i.word & 31;
        // With two pairs and a base, five of them are taken.
        let pairs =
            matches!(op, InlineMemory::Lse { pairs: true, .. }) && !wrong!(PairsAreOneRegister);
        let taken = |r: u32, by: u32| r == by || (pairs && r == by + 1);
        let mut scratches = [9, 10, 11, 12, 13, 14, 15, 16]
            .into_iter()
            .filter(|r| *r != rn && !taken(*r, rt) && rt2.is_none_or(|rt2| !taken(*r, rt2)))
            .filter(|r| index.is_none_or(|(rm, _, _)| *r != rm));
        let (Some(address), Some(temp), Some(entry_ptr)) =
            (scratches.next(), scratches.next(), scratches.next())
        else {
            return Err(TranslateError::Encoding(i.word));
        };
        let store = matches!(
            op,
            InlineMemory::Scalar(ScalarMemory {
                operation: MemoryOperation::Store,
                ..
            }) | InlineMemory::Pair(PairMemory {
                operation: MemoryOperation::Store,
                ..
            }) | InlineMemory::AcquireRelease(AtomicTransfer {
                kind: AtomicTransferKind::StoreRelease,
                ..
            }) | InlineMemory::DataCacheZero(_)
                | InlineMemory::Lse { .. }
        );
        let only_reads = matches!(op, InlineMemory::Lse { .. }) && wrong!(AtomicsNeedOnlyRead);
        let tlb_slot = if store && !only_reads {
            frame::INLINE_WRITE_TLB
        } else {
            frame::INLINE_READ_TLB
        };
        let step_by = |negative: bool, rd, rn, imm12| {
            if negative {
                encode::sub_imm(rd, rn, imm12)
            } else {
                encode::add_imm(rd, rn, imm12)
            }
        };
        let w = &mut self.words;
        w.push(encode::stp(address, temp, SP, frame::SCRATCH as i32));
        w.push(encode::str(entry_ptr, SP, frame::SCRATCH_2));
        let mut stack_miss = None;
        if let Some(at) = literal {
            w.extend(materialize(address, at));
        } else if let InlineMemory::DataCacheZero(rt_op) = op {
            // Align `Xt` down to `DC_ZVA_BYTES` without modifying `Xt` or NZCV.
            // Because `DC_ZVA_BYTES` divides 4096, the aligned block stays on
            // the same 4 KiB page as `Xt` and cannot straddle a page boundary.
            if let Some(rt_reg) = gpr_number(rt_op) {
                w.push(encode::ubfx(temp, rt_reg, 0, DC_ZVA_BYTES.trailing_zeros()));
                w.push(encode::sub(address, rt_reg, temp));
            } else {
                w.push(encode::movz(address, 0, 0));
            }
        } else {
            let base_reg = if rn == SP {
                w.push(encode::ldr(address, SP, frame::GUEST_SP));
                if !wrong!(OddStackIsFast) {
                    stack_miss = Some(odd_stack(w, address, temp));
                }
                address
            } else {
                rn
            };
            let magnitude = offset.unsigned_abs();
            if magnitude >= 1 << 24 {
                return Err(TranslateError::Encoding(i.word));
            }
            let step = |rd, rn, imm12| step_by(offset < 0, rd, rn, imm12);
            let base_reg = if magnitude >= 4096 {
                w.push(step(address, base_reg, magnitude >> 12) | (1 << 22));
                address
            } else {
                base_reg
            };
            w.push(match index {
                Some((rm, option, amount)) => {
                    encode::add_ext(address, base_reg, rm, option, amount)
                }
                None => step(address, base_reg, magnitude & 4095),
            });
        }
        // `AcquireRelease` (`LDAR`/`STLR`) ALWAYS checks natural alignment even
        // when `SCTLR_EL1.A == 0`. Ordinary `Scalar`/`Pair` checks alignment
        // only when `SCTLR_EL1.A == 1`; when `A == 0` they rely on the
        // Normal-only `SoftTlbPlane` invariant plus `span_miss` below so
        // same-page unaligned Normal RAM accesses execute inline while
        // page-crossing accesses always exit atomically to `handler.rs`.
        let needs_align_check = matches!(
            op,
            InlineMemory::AcquireRelease(_) | InlineMemory::Lse { .. }
        ) || policy.align_check;
        let alignment_miss =
            if !matches!(op, InlineMemory::DataCacheZero(_)) && needs_align_check && element > 1 {
                w.push(encode::ubfx(temp, address, 0, element.trailing_zeros()));
                let site = w.len();
                w.push(0);
                Some(site)
            } else {
                None
            };
        // Every multi-byte inline access that is not guaranteed aligned to its
        // own power-of-two span must prove its last byte stays on the borrowed
        // 4 KiB page before executing or applying writeback.
        let span_miss = if !matches!(op, InlineMemory::DataCacheZero(_))
            && span > 1
            && (!needs_align_check || span > element)
        {
            w.push(encode::ubfx(temp, address, 0, 12));
            w.push(encode::add_imm(temp, temp, (span - 1) as u32));
            w.push(encode::ubfx(temp, temp, 12, 1));
            let site = w.len();
            w.push(0);
            Some(site)
        } else {
            None
        };
        let loan = FindLoan::emit(w, address, temp, entry_ptr, tlb_slot);
        // Reuse the admitted opcode with the translated base and immediate
        // zero. Width, Rt and Rt2 (including ZR) remain unchanged.
        // A pair's writeback forms keep their opcode in bits 24:23; the host
        // runs the signed-offset form (`0b10`) and writes the base back below.
        // `DC ZVA` zeroes `DC_ZVA_BYTES` via aligned `STP XZR, XZR` stores.
        match op {
            // Every scalar form becomes the immediate-zero form of its own
            // class: an unscaled or indexed word LDUR/STUR #0, a register
            // offset (bit 24 set) the unsigned-offset LDR/STR #0.
            InlineMemory::Scalar(ScalarMemory {
                address: MemoryAddress::Register { .. },
                ..
            }) => w.push((i.word & !0x003f_ffe0) | (1 << 24) | (address << 5)),
            // LDR and LDRSW have other opcodes for a literal: `opc` is in bits 31:30.
            InlineMemory::Scalar(_) if literal.is_some() => {
                let opcode = match i.word >> 30 {
                    0 => 0xb940_0000,
                    1 => 0xf940_0000,
                    2 => 0xb980_0000,
                    _ => return Err(TranslateError::Encoding(i.word)),
                };
                w.push(opcode | (address << 5) | rt);
            }
            InlineMemory::Scalar(_) => w.push((i.word & !0x003f_ffe0) | (address << 5)),
            InlineMemory::Pair(_) => {
                w.push((i.word & !0x01bf_83e0) | (0b10 << 23) | (address << 5))
            }
            // LDAR/STLR have no immediate offset; replace only Rn (bits 9:5).
            InlineMemory::AcquireRelease(_) | InlineMemory::Lse { .. } => {
                w.push((i.word & !(0x1f << 5)) | (address << 5));
            }
            InlineMemory::DataCacheZero(_) => {
                for off in (0..DC_ZVA_BYTES).step_by(16) {
                    w.push(encode::stp(31, 31, address, off as i32));
                }
            }
        }
        // Writeback happens only once the access completed: the base is the
        // guest's own register (never a scratch or a transfer register), or
        // the guest SP in the frame.
        if let Some(delta) = writeback {
            let negative = delta < 0;
            let delta = delta.unsigned_abs();
            if delta >= 4096 {
                return Err(TranslateError::Encoding(i.word));
            }
            if rn == SP {
                w.push(encode::ldr(temp, SP, frame::GUEST_SP));
                w.push(step_by(negative, temp, temp, delta));
                w.push(encode::str(temp, SP, frame::GUEST_SP));
            } else {
                w.push(step_by(negative, rn, rn, delta));
            }
        }
        w.push(encode::ldr(entry_ptr, SP, frame::SCRATCH_2));
        w.push(encode::ldp(address, temp, SP, frame::SCRATCH as i32));
        let skip = w.len();
        w.push(0);
        let slow = loan.second_place(w);
        for site in [stack_miss, alignment_miss, span_miss]
            .into_iter()
            .flatten()
        {
            w[site] = encode::cbz(temp, true, slow - site);
        }
        w.push(encode::ldr(entry_ptr, SP, frame::SCRATCH_2));
        w.push(encode::ldp(address, temp, SP, frame::SCRATCH as i32));
        self.exit(BlockExit::Handler(*i));
        self.words[skip] = encode::b(4 * (self.words.len() - skip) as i64);
        Ok(())
    }

    /// Spike #4398: run a whole `LDXR`...`STXR` window as host exclusives.
    ///
    /// Alignment and the write-TLB probe come first, so nothing but the
    /// guest's own instructions runs between the host's load-exclusive and
    /// store-exclusive: the host's monitor is the guest's. A probe miss exits
    /// at the load, before anything happened. Only `address` differs from the
    /// guest's registers inside the window, and every way out restores it.
    fn exclusive_window(&mut self, window: &[GuestInstruction]) -> Result<(), TranslateError> {
        let head = window[0];
        let Instruction::AtomicTransfer(load) = head.instruction else {
            return Err(TranslateError::Encoding(head.word));
        };
        let address = free_register(window).ok_or(TranslateError::Encoding(head.word))?;
        let rn = gpr_number(load.base).unwrap_or(SP);
        let mut free = [9, 10, 11, 12]
            .into_iter()
            .filter(|r| *r != rn && *r != address);
        let (Some(temp), Some(entry)) = (free.next(), free.next()) else {
            return Err(TranslateError::Encoding(head.word));
        };
        let bytes = load.size.bytes() as u32 * if load.second.is_some() { 2 } else { 1 };
        let w = &mut self.words;
        w.push(encode::stp(address, temp, SP, frame::SCRATCH as i32));
        w.push(encode::str(entry, SP, frame::SCRATCH_2));
        let odd_stack = if rn == SP {
            w.push(encode::ldr(address, SP, frame::GUEST_SP));
            (!wrong!(OddStackWindowIsFast)).then(|| odd_stack(w, address, temp))
        } else {
            w.push(encode::add_imm(address, rn, 0));
            None
        };
        let misaligned = (bytes > 1).then(|| {
            w.push(encode::ubfx(temp, address, 0, bytes.trailing_zeros()));
            w.push(0);
            w.len() - 1
        });
        let tlb = if wrong!(WindowsNeedOnlyRead) {
            frame::INLINE_READ_TLB
        } else {
            frame::WINDOW_TLB
        };
        let loan = FindLoan::emit(w, address, temp, entry, tlb);
        w.push(encode::ldr(entry, SP, frame::SCRATCH_2));
        w.push(encode::ldr(temp, SP, frame::SCRATCH + 8));
        let mut side_exits = Vec::new();
        for (at, i) in window.iter().enumerate() {
            if at == 0 || at == window.len() - 1 {
                w.push((i.word & !(0x1f << 5)) | (address << 5));
            } else if i.class == InstructionClass::Branch(BranchKind::Conditional) {
                side_exits.push((w.len(), *i));
                w.push(0);
            } else if i.class == InstructionClass::Copy(CopyKind::NoOperation) {
                w.push(0xd503_201f);
            } else {
                w.push(i.word);
            }
        }
        w.push(encode::ldr(address, SP, frame::SCRATCH));
        let skip = w.len();
        w.push(0);
        let slow = loan.second_place(w);
        for site in [odd_stack, misaligned].into_iter().flatten() {
            w[site] = encode::cbz(temp, true, slow - site);
        }
        w.push(encode::ldr(entry, SP, frame::SCRATCH_2));
        w.push(encode::ldp(address, temp, SP, frame::SCRATCH as i32));
        self.exit(BlockExit::Handler(head));
        for (site, i) in side_exits {
            let target = branch_target(&i).ok_or(TranslateError::Encoding(i.word))?;
            self.words[site] = relocate_conditional(&i, 4 * (self.words.len() - site) as i64)
                .ok_or(TranslateError::Encoding(i.word))?;
            self.words.push(encode::ldr(address, SP, frame::SCRATCH));
            self.continuation(target);
        }
        self.words[skip] = encode::b(4 * (self.words.len() - skip) as i64);
        Ok(())
    }
}

/// Finds the page of `address` among those that are lent to translated code, and turns `address` into the host's. It leaves
/// the guest's NZCV alone.
///
/// A valid entry has the page as its tag, with bit 0 clear, and what to add to an address there. One that isn't valid has bit
/// 0 set, so not even the last page matches it. A page has two places. The second one's code is out of the way, so
/// a page in its first place costs no more than if there were only that.
struct FindLoan {
    address: u32,
    temp: u32,
    entry: u32,
    /// Where it leaves if nothing is lent at all.
    nothing_lent: usize,
    /// Where it leaves if the first place has no page or another one.
    not_first: [usize; 2],
    /// Where `entry` has the page.
    found: usize,
}
impl FindLoan {
    fn emit(w: &mut Vec<u32>, address: u32, temp: u32, entry: u32, table: u32) -> Self {
        w.push(encode::ldr(entry, SP, table));
        let nothing_lent = w.len();
        w.push(0);
        w.push(encode::ubfx(temp, address, 12, LOAN_SET_BITS));
        w.push(encode::add_shift(entry, entry, temp, 4));
        let not_first = Self::compare(w, address, temp, entry);
        let found = w.len();
        w.push(encode::ldr(temp, entry, SoftTlbEntry::ADDEND_OFFSET as u32));
        w.push(encode::add(address, address, temp));
        Self {
            address,
            temp,
            entry,
            nothing_lent,
            not_first,
            found,
        }
    }
    /// Leaves room for two branches, taken if the page at `entry` is none, and if it's another one.
    fn compare(w: &mut Vec<u32>, address: u32, temp: u32, entry: u32) -> [usize; 2] {
        w.push(encode::ldr(temp, entry, SoftTlbEntry::TAG_OFFSET as u32));
        let none = w.len();
        w.push(0);
        w.push(encode::eor(temp, address, temp));
        w.push(encode::ubfx(temp, temp, 12, 52));
        w.push(0);
        [none, w.len() - 1]
    }
    /// The look at the second place. Gives where the slow way begins, which is right behind it.
    fn second_place(self, w: &mut Vec<u32>) -> usize {
        let Self { temp, entry, .. } = self;
        let leave = |w: &mut Vec<u32>, [none, other]: [usize; 2], to: usize| {
            w[none] = encode::tbnz(temp, 0, to - none);
            w[other] = encode::cbz(temp, true, to - other);
        };
        let second = w.len();
        leave(w, self.not_first, second);
        // In units of 4 KiB.
        w.push(encode::add_imm(entry, entry, (LOAN_SECOND_PLACE >> 12) as u32) | (1 << 22));
        let not_second = Self::compare(w, self.address, temp, entry);
        w.push(encode::b(4 * (self.found as i64 - w.len() as i64)));
        let slow = w.len();
        leave(w, not_second, slow);
        w[self.nothing_lent] = encode::cbz(entry, false, slow - self.nothing_lent);
        slow
    }
}

/// What the stack pointer has to be a multiple of, for whoever accesses memory through it.
pub(crate) const STACK_ALIGNMENT: u64 = 16;
/// Leaves room for a branch to the slow way, taken if `temp` isn't 0: the guest's stack pointer, in `stack`, is odd. The
/// handler knows whether that is a fault.
fn odd_stack(words: &mut Vec<u32>, stack: u32, temp: u32) -> usize {
    words.push(encode::ubfx(
        temp,
        stack,
        0,
        STACK_ALIGNMENT.trailing_zeros(),
    ));
    words.push(0);
    words.len() - 1
}

/// Translate a guest block into host words. Pure and deterministic.
pub fn emit_block(guest: &GuestBlock) -> Result<TranslatedBlock, TranslateError> {
    emit_block_for_run(guest, None)
}

pub(crate) fn emit_block_for_run(
    guest: &GuestBlock,
    links: Option<LinkBits>,
) -> Result<TranslatedBlock, TranslateError> {
    if guest.instructions.is_empty() {
        return Err(TranslateError::Empty);
    }
    let simd = guest.instructions.iter().any(|i| {
        matches!(
            i.instruction,
            Instruction::SimdCopy(_) | Instruction::SimdCompute(_)
        )
    });
    let words = entry_stub_for(simd);
    let body = words.len();
    let mut e = Emitter {
        words,
        guest: (guest.start, guest.instructions.len() as u32),
        body,
        exits: Vec::new(),
        sites: Vec::new(),
        chain_sites: Vec::new(),
        links,
    };
    let mut terminator = None;
    let mut inline_memory = false;
    let mut windows = guest.windows.iter().copied().peekable();
    let mut skip = 0;
    for (at, i) in guest.instructions.iter().enumerate() {
        if skip > 0 {
            skip -= 1;
            continue;
        }
        if let Some((first, count)) = windows.next_if(|w| w.0 == at) {
            e.exclusive_window(&guest.instructions[first..first + count])?;
            inline_memory = true;
            skip = count - 1;
            continue;
        }
        if let Some(op) = guest.inline_op(i) {
            e.inline_memory(i, op, guest.inline_policy)?;
            inline_memory = true;
            continue;
        }
        match i.class {
            InstructionClass::Copy(CopyKind::Verbatim) => e.words.push(i.word),
            InstructionClass::Copy(CopyKind::NoOperation) => e.words.push(0xd503_201f),
            InstructionClass::Copy(CopyKind::StackPointer) => {
                let s = scratch_for(i.word);
                let (word, writes) =
                    stack_pointer_rewrite(i, s).ok_or(TranslateError::Encoding(i.word))?;
                e.words.push(encode::str(s, SP, frame::SCRATCH));
                e.words.push(encode::ldr(s, SP, frame::GUEST_SP));
                e.words.push(word);
                if writes {
                    e.words.push(encode::str(s, SP, frame::GUEST_SP));
                }
                e.words.push(encode::ldr(s, SP, frame::SCRATCH));
            }
            InstructionClass::Copy(CopyKind::Value(register, direction)) => {
                let (rt, place) = (i.word & 31, register.place());
                match direction {
                    SystemDirection::Read if rt == 31 => {}
                    SystemDirection::Read => e.words.push(encode::ldr(rt, SP, place)),
                    SystemDirection::Write => {
                        // Bits 0 to 31 are at the lower address.
                        e.words.push(encode::str(rt, SP, place));
                        if register.is_a_word() {
                            e.words.push(encode::str_w(31, SP, place + 4));
                        }
                    }
                }
            }
            InstructionClass::Copy(CopyKind::SelectStack(to)) => e.select_stack(to),
            InstructionClass::Copy(CopyKind::OtherStack(direction)) => e.other_stack(i, direction),
            InstructionClass::Copy(CopyKind::Clock) => e.clock(i),
            InstructionClass::Copy(CopyKind::Synchronize) => {
                e.synchronize(i);
                // So that the frame has the count.
                inline_memory = true;
            }
            InstructionClass::Copy(CopyKind::MaskInterrupts(bits)) => e.words.extend([
                encode::stp(16, 17, SP, frame::SCRATCH as i32),
                encode::ldr(16, SP, frame::DAIF),
                encode::movz(17, bits.0.into(), 0),
                encode::orr(16, 16, 17),
                encode::str(16, SP, frame::DAIF),
                encode::ldp(16, 17, SP, frame::SCRATCH as i32),
            ]),
            InstructionClass::Copy(CopyKind::PcRelative) => {
                let Instruction::Address(a) = i.instruction else {
                    return Err(TranslateError::Encoding(i.word));
                };
                let base = match a.base {
                    AddressBase::Pc => i.pc.0,
                    AddressBase::Page => i.pc.0 & !0xfff,
                };
                if let Some(rd) = gpr_number(a.rd) {
                    e.words
                        .extend(materialize(rd, base.wrapping_add(a.offset.bytes() as u64)));
                }
            }
            InstructionClass::Branch(BranchKind::Indirect(_)) if links.is_some() => {
                terminator = Some(Terminator::Jump(e.indirect(i)?));
            }
            InstructionClass::Exit(_) | InstructionClass::Branch(BranchKind::Indirect(_)) => {
                terminator = Some(Terminator::Handler(e.exit(BlockExit::Handler(*i))));
            }
            InstructionClass::Branch(BranchKind::Direct { link }) => {
                let target = branch_target(i).ok_or(TranslateError::Encoding(i.word))?;
                if link {
                    e.words.extend(materialize(30, i.pc.0.wrapping_add(4)));
                }
                terminator = Some(Terminator::Jump(e.continuation(target)));
            }
            InstructionClass::Branch(BranchKind::Conditional) => {
                let target = branch_target(i).ok_or(TranslateError::Encoding(i.word))?;
                let conditional = e.words.len();
                e.words.push(0);
                let fallthrough = e.continuation(ProgramCounter(i.pc.0.wrapping_add(4)));
                let taken_offset = 4 * (e.words.len() - conditional) as i64;
                e.words[conditional] = relocate_conditional(i, taken_offset)
                    .ok_or(TranslateError::Encoding(i.word))?;
                let taken = e.continuation(target);
                terminator = Some(Terminator::Conditional { fallthrough, taken });
            }
        }
    }
    let terminator = match terminator {
        Some(t) => t,
        None => Terminator::Fallthrough(e.continuation(guest.next_pc())),
    };
    if let Some(links) = links
        && !e.chain_sites.is_empty()
    {
        let chain = e.words.len();
        for site in core::mem::take(&mut e.chain_sites) {
            e.words[site] = encode::b(4 * (chain as i64 - site as i64));
        }
        e.chain_tail(guest.instructions.len() as u32, links);
    }
    let common = e.words.len();
    e.words.extend(common_exit_for(simd));
    for site in core::mem::take(&mut e.sites) {
        e.words[site] = encode::b(4 * (common as i64 - site as i64));
    }
    let linked_entry = links.map(|_| {
        let entry = e.words.len();
        e.words.extend([
            encode::ldp(0, 1, SP, 0),
            encode::b(4 * (body as i64 - entry as i64 - 1)),
        ]);
        entry * size_of::<u32>()
    });
    Ok(TranslatedBlock {
        guest: guest.clone(),
        words: e.words,
        exits: e.exits,
        terminator,
        inline_memory,
        linked_entry,
        simd,
    })
}

#[cfg(test)]
mod inline_pair_tests {
    //! Which register pairs run inline (#3787). Everything refused here
    //! stays on the pair handler, which implements every architectural case.
    use super::*;

    const POLICY_UNALIGNED_DZE: InlineAccessPolicy = InlineAccessPolicy {
        enabled: true,
        align_check: false,
        dze_allowed: true,
        native_atomics: false,
    };

    const POLICY_ALIGNED: InlineAccessPolicy = InlineAccessPolicy {
        enabled: true,
        align_check: true,
        dze_allowed: true,
        native_atomics: false,
    };

    fn admitted(word: u32) -> bool {
        inline_op(
            &GuestInstruction::decode_at_level(ProgramCounter(0x1000), word, ExceptionLevel::El1),
            POLICY_UNALIGNED_DZE,
        )
        .is_some()
    }

    #[test]
    fn integer_pairs_at_an_offset_or_with_writeback_run_inline() {
        for (word, text) in [
            (0xa9bf_7bfd, "stp x29, x30, [sp, #-16]!"),
            (0xa8c1_7bfd, "ldp x29, x30, [sp], #16"),
            (0xa941_0801, "ldp x1, x2, [x0, #16]"),
            (0xa941_0400, "ldp x0, x1, [x0, #16]"),
            (0x293f_10a3, "stp w3, w4, [x5, #-8]"),
            (0xa900_0020, "stp x0, x0, [x1]"),
        ] {
            assert!(admitted(word), "{text} ({word:#010x}) must run inline");
        }
    }

    #[test]
    fn signed_vector_non_temporal_and_unpredictable_pairs_stay_on_the_handler() {
        for (word, text) in [
            (0xa940_0401, "ldp x1, x1, [x0]: one register loaded twice"),
            (
                0xa8c1_0400,
                "ldp x0, x1, [x0], #16: writeback into a transfer register",
            ),
            (
                0xa8c1_0001,
                "ldp x1, x0, [x0], #16: writeback into the second transfer register",
            ),
            (
                0xa9bf_0400,
                "stp x0, x1, [x0, #-16]!: pre-index writeback into a stored register",
            ),
            (
                0xa881_0001,
                "stp x1, x0, [x0], #16: post-index writeback into the second stored register",
            ),
            (0x6940_0801, "ldpsw x1, x2, [x0]: sign-extending"),
            (0xa840_0801, "ldnp x1, x2, [x0]: non-temporal"),
            (0xad40_0400, "ldp q0, q1, [x0]: SIMD"),
        ] {
            assert!(
                !admitted(word),
                "{text} ({word:#010x}) must stay on the handler"
            );
        }
    }

    /// The host runs the signed-offset form at the translated base with
    /// immediate zero, whatever the guest's index mode, and writes a
    /// pre-index SP back through the frame only after the access.
    #[test]
    fn a_pre_index_sp_pair_runs_as_an_offset_pair_and_writes_sp_back() {
        let block = split_block_for_run(
            ProgramCounter(0x1000),
            BlockLimits::default(),
            ExceptionLevel::El1,
            POLICY_UNALIGNED_DZE,
            |pc| (pc.0 == 0x1000).then_some(0xa9bf_7bfd),
        );
        assert_eq!(block.instructions().len(), 1);
        let translated = emit_block_for_run(&block, None).unwrap();
        let words = translated.words();
        let pair = words
            .iter()
            .position(|w| w & 0xffc0_7c1f == 0xa900_781d)
            .expect("host stp x29, x30, [xN]");
        assert_eq!(words[pair] & 0x003f_8000, 0, "immediate zero");
        let sp_stores: Vec<usize> = words
            .iter()
            .enumerate()
            .filter(|(_, w)| *w & !0x1f == encode::str(0, SP, frame::GUEST_SP))
            .map(|(k, _)| k)
            .collect();
        assert!(!sp_stores.is_empty(), "SP is written back");
        // Scratches are x9 (address) and x10 (temp): none of SP, x29, x30.
        // The step right after the access is the guest's own -16.
        assert_eq!(
            words[pair + 1..pair + 4],
            [
                encode::ldr(10, SP, frame::GUEST_SP),
                encode::sub_imm(10, 10, 16),
                encode::str(10, SP, frame::GUEST_SP),
            ],
            "SP steps down by 16 through the frame, right after the access"
        );
        assert!(
            sp_stores.iter().all(|&k| k > pair),
            "SP is written back only after the access: {sp_stores:?} vs {pair}"
        );
    }

    fn emitted_with(word: u32, policy: InlineAccessPolicy) -> Vec<u32> {
        let block = split_block_for_run(
            ProgramCounter(0x1000),
            BlockLimits::default(),
            ExceptionLevel::El1,
            policy,
            |pc| (pc.0 == 0x1000).then_some(word),
        );
        emit_block_for_run(&block, None).unwrap().words().to_vec()
    }

    fn emitted(word: u32) -> Vec<u32> {
        emitted_with(word, POLICY_UNALIGNED_DZE)
    }

    /// What each register has after `MRS Xt, CNTVCT_EL0`, and how the block ended. The host's counter says `HOSTS`, and `ahead` is in
    /// the frame. It goes through the few words that such a block has, as a CPU would.
    fn reads_the_clock(rt: u32, ahead: u64) -> ([u64; 32], BlockExit) {
        let block = split_block_for_run(
            ProgramCounter(0x1000),
            BlockLimits::default(),
            ExceptionLevel::El1,
            POLICY_UNALIGNED_DZE,
            |pc| (pc.0 == 0x1000).then_some(encode::mrs_cntvct(rt)),
        );
        let block = emit_block_for_run(&block, None).unwrap();
        let mut registers = BEFORE;
        let mut frame = std::collections::BTreeMap::from([(frame::HOST_CLOCK, ahead)]);
        // Before that, the block saves what is the host's.
        let saves = |word: &u32| word & !31 == encode::str(0, SP, frame::SCRATCH);
        let begins = block.words().iter().position(saves);
        let mut at = begins.expect("it needs a register");
        loop {
            let word = block.words()[at];
            let [to, first, second] = [0, 5, 16].map(|bit| (word >> bit & 31) as usize);
            let place = (word >> 10 & 0xfff) * 8;
            at += 1;
            if word & 0xffc0_03e0 == encode::str(0, SP, 0) {
                frame.insert(place, registers[to]);
            } else if word & 0xffc0_03e0 == encode::ldr(0, SP, 0) {
                registers[to] = frame[&place];
            } else if word & !31 == encode::mrs_cntvct(0) {
                registers[to] = HOSTS;
            } else if word & 0xffe0_fc00 == encode::sub(0, 0, 0) {
                registers[to] = registers[first].wrapping_sub(registers[second]);
            } else if word & 0xff00_0000 == encode::cbz(0, false, 0) {
                if registers[to] == 0 {
                    at += (word >> 5 & 0x7_ffff) as usize - 1
                }
            } else if word & 0xfc00_0000 == encode::b(0) {
                at += (word & 0x3ff_ffff) as usize - 1
            } else if word == encode::stp(0, 1, SP, 0) {
                let exit = block.words()[at] >> 5 & 0xffff;
                return (registers, block.exits()[exit as usize]);
            } else {
                panic!("no clock needs {word:#010x}, at {at}")
            }
            // XZR.
            registers[31] = 0
        }
    }
    const HOSTS: u64 = 1 << 40;
    const BEFORE: [u64; 32] = {
        let mut all = [0; 32];
        let mut n = 0;
        while n < 31 {
            all[n] = 1000 + n as u64;
            n += 1
        }
        all
    };
    /// The guest's counter begins with its machine. Any register may take it, also one that the block would like to use meanwhile.
    #[test]
    fn a_read_of_the_clock_takes_off_what_was_before() {
        const AHEAD: u64 = 12_345;
        for rt in 0..32 {
            let (registers, exit) = reads_the_clock(rt, AHEAD);
            let mut after = BEFORE;
            if rt < 31 {
                after[rt as usize] = HOSTS - AHEAD
            }
            assert_eq!(registers, after, "what it reads into x{rt}");
            let on = matches!(exit, BlockExit::Continue(ProgramCounter(0x1004)));
            assert!(on, "it goes on: {exit:?}");
            // The handler has to do it, and finds everything as it was.
            let (registers, exit) = reads_the_clock(rt, 0);
            assert_eq!(registers, BEFORE, "what the handler finds");
            assert!(matches!(exit, BlockExit::Handler(_)), "{exit:?}");
        }
    }

    /// A post-index pair on a general base advances that register by the
    /// guest's offset, after the access, and the host access itself uses
    /// the pre-writeback base.
    #[test]
    fn a_post_index_pair_advances_its_base_register_after_the_access() {
        // ldp x1, x2, [x0], #16
        let words = emitted(0xa8c1_0801);
        let pair = words
            .iter()
            .position(|w| w & 0xffc0_7c1f == 0xa940_0801)
            .expect("host ldp x1, x2, [xN]");
        let advance = words
            .iter()
            .position(|&w| w == encode::add_imm(0, 0, 16))
            .expect("add x0, x0, #16");
        assert!(advance > pair, "writeback after the access");
        // A pre-index pair with a negative offset steps its base down.
        // stp x3, x4, [x5, #-32]!
        let words = emitted(0xa9be_10a3);
        assert!(
            words.contains(&encode::sub_imm(5, 5, 32)),
            "sub x5, x5, #32"
        );
    }

    /// A pair's last byte must stay on the borrowed page: the emitter adds
    /// `span - 1` to the page offset and branches to the handler when that
    /// carries into bit 12, before the access, to the same slow path the
    /// page-tag check takes.
    #[test]
    fn a_pair_checks_that_its_last_byte_stays_on_the_page() {
        // Base x0, transfers x1 and x2: the scratches are x9 (address) and
        // x10 (temp).
        let (address, temp) = (9, 10);
        let target = |words: &[u32], at: usize| {
            assert_eq!(
                words[at] & 0xff00_001f,
                encode::cbz(temp, true, 0),
                "cbnz x{temp} at word {at}: {:#010x}",
                words[at]
            );
            at + ((words[at] >> 5) & 0x7_ffff) as usize
        };
        // ldp x1, x2, [x0, #16] spans 16 bytes; ldp w1, w2, [x0, #8] spans 8.
        for (word, last) in [(0xa941_0801_u32, 15), (0x2941_0801, 7)] {
            let words = emitted(word);
            let pair = words
                .iter()
                .position(|w| w & 0x7fc0_7c1f == 0x2940_0801)
                .expect("host ldp");
            let span = words
                .iter()
                .position(|&w| w == encode::ubfx(temp, address, 0, 12))
                .expect("page offset of the access");
            assert_eq!(
                words[span + 1..span + 3],
                [
                    encode::add_imm(temp, temp, last),
                    encode::ubfx(temp, temp, 12, 1),
                ],
                "{word:#010x}: offset + {last} carries into bit 12 on a straddle"
            );
            assert!(span + 3 < pair, "span check before the access");
            let tag = words
                .iter()
                .rposition(|&w| w == encode::ubfx(temp, temp, 12, 52))
                .expect("second-slot page tag check")
                + 1;
            let slow = target(&words, tag);
            assert!(slow > pair, "the slow path follows the access");
            assert_eq!(
                target(&words, span + 3),
                slow,
                "{word:#010x}: a straddling pair takes the handler"
            );
        }
    }

    /// #3897: Go's prologues and epilogues and its indexed loads run
    /// inline: unscaled, pre- and post-index and register-offset integer
    /// loads and stores, sign-extending loads included.
    #[test]
    fn scalar_unscaled_indexed_and_register_offset_forms_run_inline() {
        for (word, text) in [
            (0xf81f_8061, "stur x1, [x3, #-8]"),
            (0xf85f_8061, "ldur x1, [x3, #-8]"),
            (0xf81f_0fe1, "str x1, [sp, #-16]!"),
            (0xf841_0461, "ldr x1, [x3], #16"),
            (0xf842_07fe, "ldr x30, [sp], #32"),
            (0xf864_7861, "ldr x1, [x3, x4, lsl #3]"),
            (0xb824_d861, "str w1, [x3, w4, sxtw #2]"),
            (0x7864_6861, "ldrh w1, [x3, x4]"),
            (0xb980_0461, "ldrsw x1, [x3, #4]"),
            (0x38df_f061, "ldursb w1, [x3, #-1]"),
        ] {
            assert!(admitted(word), "{text} ({word:#010x}) must run inline");
        }
    }

    #[test]
    fn unpredictable_unprivileged_and_vector_scalars_stay_on_the_handler() {
        for (word, text) in [
            (
                0xf840_8463,
                "ldr x3, [x3], #8: writeback into the transfer register",
            ),
            (
                0xf800_8c63,
                "str x3, [x3, #8]!: writeback into the stored register",
            ),
            (0xf840_0861, "ldtr x1, [x3]: unprivileged"),
            (0x3dc0_0060, "ldr q0, [x3]: SIMD"),
        ] {
            assert!(
                !admitted(word),
                "{text} ({word:#010x}) must stay on the handler"
            );
        }
    }

    /// Each scalar form runs on the host as the immediate-zero form of its
    /// own class at the translated address: `ldur`/`stur #0` for unscaled
    /// and indexed words, the unsigned-offset `#0` form for a register
    /// offset, whose address is one extended-register ADD.
    #[test]
    fn scalar_forms_run_as_their_immediate_zero_form_at_the_translated_address() {
        for (word, host) in [
            // stur x1, [x3, #-8] -> stur x1, [x9]
            (0xf81f_8061_u32, 0xf800_0121_u32),
            // ldr x1, [x3], #16 -> ldur x1, [x9]
            (0xf841_0461, 0xf840_0121),
            // ldr x1, [x3, x4, lsl #3] -> ldr x1, [x9]
            (0xf864_7861, 0xf940_0121),
            // str w1, [x3, w4, sxtw #2] -> str w1, [x9]
            (0xb824_d861, 0xb900_0121),
        ] {
            let words = emitted(word);
            assert!(
                words.contains(&host),
                "{word:#010x}: host access {host:#010x} in {words:x?}"
            );
        }
        // The register offset's address: x9 = x3 + (x4 << 3), and
        // x9 = x3 + sxtw(w4) << 2.
        assert!(emitted(0xf864_7861).contains(&encode::add_ext(9, 3, 4, 0b011, 3)));
        assert!(emitted(0xb824_d861).contains(&encode::add_ext(9, 3, 4, 0b110, 2)));
        // A post-index load advances its base after the access.
        let words = emitted(0xf841_0461);
        let access = words.iter().position(|&w| w == 0xf840_0121).unwrap();
        assert_eq!(words[access + 1], encode::add_imm(3, 3, 16));
        // A pre-index SP store reaches its address at SP - 16 and writes
        // SP back through the frame after the access.
        let words = emitted(0xf81f_0fe1);
        let access = words.iter().position(|&w| w == 0xf800_0121).unwrap();
        assert!(words[..access].contains(&encode::sub_imm(9, 9, 16)));
        assert_eq!(
            words[access + 1..access + 4],
            [
                encode::ldr(10, SP, frame::GUEST_SP),
                encode::sub_imm(10, 10, 16),
                encode::str(10, SP, frame::GUEST_SP),
            ]
        );
    }

    /// The register-offset index register is never a scratch: with the
    /// guest's own x9 as the index, the address goes to x10 and x9 is read.
    #[test]
    fn a_register_offset_never_uses_its_index_register_as_scratch() {
        // ldr x1, [x3, x9, lsl #3]
        let words = emitted(0xf869_7861);
        assert!(words.contains(&encode::add_ext(10, 3, 9, 0b011, 3)));
    }

    /// #3901: non-exclusive load-acquire and store-release (`LDAR`/`LDARB`/
    /// `LDARH`, `STLR`/`STLRB`/`STLRH`) dominate EL1 atomic loads/stores and
    /// run inline with their host ordered opcode at the translated base, while
    /// exclusives (`LDXR`/`LDAXR`/`STXR`/`STLXR`/`LDAXP`/`STLXP`) stay on the
    /// handler to own the exclusive monitor.
    #[test]
    fn non_exclusive_acquire_release_runs_inline_and_exclusives_stay_on_handler() {
        for (word, host, text) in [
            // ldar w8, [x0] -> ldar w8, [x9]
            (0x88df_fc08_u32, 0x88df_fd28_u32, "ldar w8, [x0]"),
            // ldar x0, [x0] -> ldar x0, [x9]
            (0xc8df_fc00, 0xc8df_fd20, "ldar x0, [x0]"),
            // ldarb w1, [x2] -> ldarb w1, [x9]
            (0x08df_fc41, 0x08df_fd21, "ldarb w1, [x2]"),
            // ldarh w1, [x2] -> ldarh w1, [x9]
            (0x48df_fc41, 0x48df_fd21, "ldarh w1, [x2]"),
            // stlr x1, [x2] -> stlr x1, [x9]
            (0xc89f_fc41, 0xc89f_fd21, "stlr x1, [x2]"),
            // stlr w1, [x2] -> stlr w1, [x9]
            (0x889f_fc41, 0x889f_fd21, "stlr w1, [x2]"),
            // stlrb w1, [x2] -> stlrb w1, [x9]
            (0x089f_fc41, 0x089f_fd21, "stlrb w1, [x2]"),
            // stlrh w1, [x2] -> stlrh w1, [x9]
            (0x489f_fc41, 0x489f_fd21, "stlrh w1, [x2]"),
            // ldar x0, [sp] -> ldar x0, [x9]
            (0xc8df_ffe0, 0xc8df_fd20, "ldar x0, [sp]"),
        ] {
            assert!(admitted(word), "{text} ({word:#010x}) must run inline");
            let words = emitted(word);
            assert!(
                words.contains(&host),
                "{text} ({word:#010x}): expected host word {host:#010x} in {words:x?}"
            );
        }
        for (word, text) in [
            (0xc85f_7c20_u32, "ldxr x0, [x1]"),
            (0xc85f_fc20, "ldaxr x0, [x1]"),
            (0xc802_7c20, "stxr w2, x0, [x1]"),
            (0xc802_fc20, "stlxr w2, x0, [x1]"),
            (0xc87f_8420, "ldaxp x0, x1, [x2]"),
            (0xc823_8440, "stlxp w3, x0, x1, [x2]"),
        ] {
            assert!(
                !admitted(word),
                "{text} ({word:#010x}) must stay on the handler"
            );
        }
    }

    /// #4078: inline loads and stores probe the shared 1,024-entry
    /// `carrick_soft::SoftTlbPlane` (`INLINE_READ_TLB` / `INLINE_WRITE_TLB`),
    /// testing `TLB_TAG_INVALID` bit 0 via `TBNZ x10, #0, slow` (pinning both
    /// `b5` bit 31 and `b40` bits 23:19 as 0, and distinguishing the slow-path
    /// handler exit from the successful access path's `skip` branch) and
    /// translating via `addend`.
    #[test]
    fn inline_tlb_lookup_probes_both_places() {
        let emit_translated = |word: u32| {
            let b = split_block_for_run(
                ProgramCounter(0x1000),
                BlockLimits::default(),
                ExceptionLevel::El1,
                POLICY_UNALIGNED_DZE,
                |pc| (pc.0 == 0x1000).then_some(word),
            );
            emit_block_for_run(&b, None).expect("emit inline memory block")
        };

        let assert_tbnz_bit0_targets_slow = |block: &TranslatedBlock, label: &str| {
            let words = block.words();
            // TBNZ Rt, #imm, label: b5[31] | 0b0110111[30:24] | b40[23:19] | imm14[18:5] | Rt[4:0].
            // Masking out only imm14 (0x0007_ffe0) pins b5=0, b40=0 (bit 0) and Rt=10.
            let (idx, tbnz_word) = words
                .iter()
                .copied()
                .enumerate()
                .find(|&(_, w)| (w & 0xfff8_001f) == 0x3700_000a)
                .unwrap_or_else(|| {
                    panic!("{label}: missing `tbnz x10, #0, slow` (bit-0 selector pinned)")
                });
            let target_of = |idx: usize, tbnz_word: u32| {
                let imm14 = ((tbnz_word >> 5) & 0x3fff) as i32;
                let rel = (imm14 << 18) >> 18;
                usize::try_from(idx as isize + rel as isize)
                    .expect("TBNZ slow-path target must be in bounds")
            };
            let second = target_of(idx, tbnz_word);
            assert_eq!(
                words.get(second).copied(),
                Some(encode::add_imm(11, 11, 2) | (1 << 22)),
                "{label}: a page that isn't in its first place may be in its second"
            );
            let tbnz_word = words.get(second + 2).copied().unwrap();
            assert_eq!(tbnz_word & 0xfff8_001f, 0x3700_000a, "{label}");
            let target = target_of(second + 2, tbnz_word);
            // The word before is the way back from the second place. Both the success path and slow path (`slow`) emit
            // `ldr SCRATCH_2; ldp SCRATCH`, so pin that branch AND the following handler-exit
            // sequence (`stp x0, x1, [sp, #0]; movz x0, #handler_exit_idx; b common`).
            let skip_branch = words
                .get(target.checked_sub(1).expect("target > 0"))
                .copied()
                .expect("preceding skip branch");
            assert_eq!(
                skip_branch & 0xfc00_0000,
                0x1400_0000,
                "{label}: word before TBNZ target must be the way back from the second place"
            );
            assert_eq!(
                words.get(target).copied(),
                Some(encode::ldr(11, SP, frame::SCRATCH_2)),
                "{label}: TBNZ x10, #0 target must land on slow-path SCRATCH_2 restore"
            );
            assert_eq!(
                words.get(target + 1).copied(),
                Some(encode::ldp(9, 10, SP, frame::SCRATCH as i32)),
                "{label}: TBNZ x10, #0 target+1 must restore SCRATCH pair"
            );
            assert_eq!(
                words.get(target + 2).copied(),
                Some(encode::stp(0, 1, SP, 0)),
                "{label}: TBNZ x10, #0 target+2 must spill guest x0/x1 into handler exit (not skip branch)"
            );
            let handler_idx = block
                .exits()
                .iter()
                .position(|e| matches!(e, BlockExit::Handler(_)))
                .expect("inline memory block must have a Handler exit");
            assert_eq!(
                words.get(target + 3).copied(),
                Some(encode::movz(0, handler_idx as u16, 0)),
                "{label}: TBNZ x10, #0 target+3 must select the BlockExit::Handler exit index"
            );
            let common_branch = words
                .get(target + 4)
                .copied()
                .expect("handler exit branch to common");
            assert_eq!(
                common_branch & 0xfc00_0000,
                0x1400_0000,
                "{label}: TBNZ x10, #0 target+4 must branch to common exit"
            );
        };

        let read_block = emit_translated(0xc8df_fc00); // ldar x0, [x0]
        let read_words = read_block.words();
        assert!(read_words.contains(&encode::ldr(11, SP, frame::INLINE_READ_TLB)));
        assert!(read_words.contains(&encode::ubfx(10, 9, 12, LOAN_SET_BITS)));
        assert!(read_words.contains(&encode::add_shift(11, 11, 10, 4)));
        assert!(read_words.contains(&encode::add(9, 9, 10)));
        assert_tbnz_bit0_targets_slow(&read_block, "read");

        let write_block = emit_translated(0xc89f_fc41); // stlr x1, [x2]
        let write_words = write_block.words();
        assert!(write_words.contains(&encode::ldr(11, SP, frame::INLINE_WRITE_TLB)));
        assert!(write_words.contains(&encode::ubfx(10, 9, 12, LOAN_SET_BITS)));
        assert!(write_words.contains(&encode::add_shift(11, 11, 10, 4)));
        assert!(write_words.contains(&encode::add(9, 9, 10)));
        assert_tbnz_bit0_targets_slow(&write_block, "write");
    }

    /// #4078: soft-a64's chain target table must hold at least 4,096 slots so
    /// Go and CPython working sets do not thrash with >60% table misses.
    #[test]
    fn chain_table_holds_at_least_4096_slots_for_language_runtimes() {
        let bits = core::hint::black_box(LinkBits::MOST.get());
        let slots = 1_usize << bits;
        assert!(
            bits >= 12 && slots >= 4096,
            "chain target table must have at least 4096 slots (got {bits} bits / {slots} slots)",
        );
        // 256 sequential 16-byte-spaced PCs across pages must occupy distinct slots.
        let mut seen = std::collections::BTreeSet::new();
        for i in 0..256u64 {
            let pc = 0x6000_174000 + i * 16;
            seen.insert(LinkBits::MOST.place(pc));
        }
        assert_eq!(
            seen.len(),
            256,
            "256 sequential hot PCs collided in chain_slot"
        );
    }

    /// #4078 Factor #1: soft-a64's direct-mapped chain `TargetTable` must hold
    /// 65,536 slots (`LinkBits::MOST == 16`, matching the blocks of `CpuBudget::DEFAULT`)
    /// with 16-bit page folding (`CHAIN_PAGE_XOR_SHIFT == 16`) so CPython and
    /// Go's ~80k-block working sets stop thrashing 4K direct-mapped slots, and
    /// emitted `chain_tail` code must encode those exact shift/width constants.
    #[test]
    fn chain_table_holds_65536_slots_and_folds_16bit_pages() {
        let bits = core::hint::black_box(LinkBits::MOST.get());
        let slots = 1_usize << bits;
        let xor_shift = core::hint::black_box(frame::CHAIN_PAGE_XOR_SHIFT);
        assert!(
            bits >= 16 && slots >= 65_536,
            "chain target table must hold at least 65536 slots (got {bits} bits / {slots} slots)",
        );
        assert_eq!(
            xor_shift, 16,
            "chain target table must fold bits [18..34) into [2..18) via CHAIN_PAGE_XOR_SHIFT == 16 (got {xor_shift})"
        );
        // 8,192 sequential 4-byte blocks across 8 contiguous pages must be
        // 100% collision-free in 65,536 slots (4,096 slots cap at <= 4,096).
        let mut seq_seen = std::collections::BTreeSet::new();
        for i in 0..8192u64 {
            seq_seen.insert(LinkBits::MOST.place(0x0002_0000 + i * 4));
        }
        assert_eq!(
            seq_seen.len(),
            8192,
            "8,192 sequential blocks must occupy 8,192 distinct TargetTable slots (got {})",
            seq_seen.len()
        );
        // Same offset (+0x100) across 256 pages spaced by 256 KiB (bit 18+)
        // must fold into 256 distinct slots via `pc >> CHAIN_PAGE_XOR_SHIFT`.
        let mut page_seen = std::collections::BTreeSet::new();
        for page in 0..256u64 {
            page_seen.insert(LinkBits::MOST.place(0x0010_0100 + (page << 18)));
        }
        assert_eq!(
            page_seen.len(),
            256,
            "256 distinct 256 KiB code regions at equal page offset must fold to 256 distinct slots (got {})",
            page_seen.len()
        );
        // Pin emitted `chain_tail` instructions to the 16-bit shift/width.
        let guest = split_block_for_run(
            ProgramCounter(0x1_0000),
            BlockLimits::default(),
            ExceptionLevel::El1,
            InlineAccessPolicy::DISABLED,
            |pc| (pc.0 == 0x1_0000).then_some(0x1400_0001u32), // b .+4
        );
        let block = emit_block_for_run(&guest, Some(LinkBits::MOST)).expect("emit chained block");
        let words = block.words();
        assert!(
            words.contains(&encode::eor_lsr(1, 0, 0, 16)),
            "emitted chain_tail must fold upper PC bits with EOR X1, X0, X0, LSR #16"
        );
        assert!(
            words.contains(&encode::ubfx(1, 1, 2, 16)),
            "emitted chain_tail must extract 16-bit slot index with UBFX X1, X1, #2, #16"
        );
    }

    /// Where the loads or the stores of vector pairs among `words` go: each pair's first register, and how far into the frame.
    /// X1 may be the base after an `ADD X1, SP, #n`, as long as nothing else has gone into it.
    fn vector_pairs(words: &[u32], loads: bool) -> Vec<(u32, i64)> {
        let mut x1 = None;
        let mut pairs = Vec::new();
        for &word in words {
            let (rt, rn) = (word & 31, (word >> 5) & 31);
            // LDP and STP of Q registers with a signed offset, Arm ARM C7.2.
            if word & 0xffc0_0000 == 0xad00_0000 | (u32::from(loads) << 22) {
                let base = match rn {
                    1 => x1.expect("nobody knows what is in X1"),
                    SP => 0,
                    other => panic!("X{other} as the base of a pair"),
                };
                assert_eq!((word >> 10) & 31, rt + 1, "the pair's second register");
                let scaled = ((word >> 15) & 0x7f) as i64;
                pairs.push((rt, base + 16 * (scaled - ((scaled & 0x40) << 1))));
            } else if word & 0xffc0_03ff == 0x9100_03e1 {
                x1 = Some(i64::from((word >> 10) & 0xfff));
            } else if rt == 1 || word == encode::ldp(0, 1, SP, 0) {
                x1 = None;
            }
        }
        pairs
    }

    /// Each vector register has its place in the frame, and the code before and behind a block must use just that one. The
    /// offset in an instruction has few bits, so it can't reach all of them from the stack pointer (#5486).
    #[test]
    fn each_vector_register_has_its_own_place() {
        let places: Vec<_> = (0..32u32)
            .step_by(2)
            .map(|r| (r, i64::from(frame::VECTORS + 16 * r)))
            .collect();
        for (when, words, loads) in [
            ("before a block", entry_stub_for(true), true),
            ("behind a block", common_exit_for(true), false),
        ] {
            assert_eq!(
                vector_pairs(&words, loads),
                places,
                "{when}: a vector register is somewhere else"
            );
        }
        assert_eq!(vector_pairs(&entry_stub_for(false), true), []);
        assert_eq!(vector_pairs(&common_exit_for(false), false), []);
    }

    /// The code before and behind a block needs X1 for itself. So the guest's own is loaded after that, and stored before it.
    #[test]
    fn the_guests_x1_comes_last_and_goes_first() {
        const DOUBLE_V0: u32 = 0x4ee0_8400;
        let before = entry_stub_for(true);
        let behind = common_exit_for(true);
        let guests = encode::ldp(0, 1, SP, 0);
        let loaded = before.iter().position(|&word| word == guests);
        let rest = &before[loaded.expect("the guest's X1 is loaded") + 1..];
        assert!(
            rest.iter().all(|word| word & 31 != 1),
            "the block begins with something else in X1: {rest:08x?}"
        );
        let guest = split_block(ProgramCounter(0x1000), BlockLimits::default(), |pc| {
            (pc.0 == 0x1000).then_some(DOUBLE_V0)
        });
        let block = emit_block(&guest).expect("a block");
        let body = &block.words()[before.len()..block.words().len() - behind.len()];
        assert_eq!(
            body[..2],
            [DOUBLE_V0, encode::stp(0, 1, SP, 0)],
            "the block ends, and the guest's X1 isn't stored"
        );
        assert!(!behind.contains(&encode::stp(0, 1, SP, 0)));
    }

    /// A number that doesn't fit into its instruction is never cut off (#5486, #5501): the first and the last that fit, and those
    /// next to them.
    #[test]
    fn a_number_out_of_reach_is_refused() {
        type Encode<'a> = &'a dyn Fn(i64) -> u32;
        let mut cut_off = Vec::new();
        let mut check = |name: &str, fit: &[(i64, u32)], refused: &[i64], encode: Encode<'_>| {
            let encodes = |number| {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| encode(number))).ok()
            };
            for &(number, word) in fit {
                assert_eq!(encodes(number), Some(word), "{name} {number}");
            }
            let taken = refused.iter().filter(|&&n| encodes(n).is_some());
            cut_off.extend(taken.map(|number| format!("{name} {number}")));
        };
        use encode::*;
        let moved = |word: u32, words: i64| {
            let own = GuestInstruction::decode(ProgramCounter(0x1000), word);
            relocate_conditional(&own, 4 * words).expect("a conditional branch")
        };
        // The words are what the GNU assembler makes of each.
        check(
            "a pair of vectors",
            &[(1_008, 0xad5f_fffe), (-1_024, 0xad60_7ffe)],
            &[1_024, -1_040, 8],
            &|n| ldp_q(30, 31, SP, n as i32),
        );
        check(
            "a pair",
            &[(504, 0xa91f_87e0), (-512, 0xa920_07e0)],
            &[512, -520, 4],
            &|n| stp(0, 1, SP, n as i32),
        );
        check(
            "STP before",
            &[(-512, 0xa9a0_07e0)],
            &[512, -520, 4],
            &|n| stp_pre(0, 1, SP, n as i32),
        );
        check("LDP", &[(504, 0xa95f_87e0)], &[512, -520, 4], &|n| {
            ldp(0, 1, SP, n as i32)
        });
        check("LDP after", &[(504, 0xa8df_87e0)], &[512, -520, 4], &|n| {
            ldp_post(0, 1, SP, n as i32)
        });
        check(
            "STP of vectors",
            &[(1_008, 0xad1f_fffe)],
            &[1_024, -1_040, 8],
            &|n| stp_q(30, 31, SP, n as i32),
        );
        check(
            "STP of vectors before",
            &[(-1_024, 0xada0_7ffe)],
            &[1_024, -1_040, 8],
            &|n| stp_q_pre(30, 31, SP, n as i32),
        );
        check(
            "LDR",
            &[(0, 0xf940_03e1), (32_760, 0xf97f_ffe1)],
            &[32_768, 4],
            &|n| ldr(1, SP, n as u32),
        );
        check("STR", &[(32_760, 0xf93f_ffe1)], &[32_768, 4], &|n| {
            str(1, SP, n as u32)
        });
        check(
            "STR of 4 bytes",
            &[(16_380, 0xb93f_ffe1)],
            &[16_384, 2],
            &|n| str_w(1, SP, n as u32),
        );
        check("ADD of a number", &[(4_095, 0x913f_ffe1)], &[4_096], &|n| {
            add_imm(1, SP, n as u32)
        });
        check("SUB of a number", &[(4_095, 0xd13f_fc41)], &[4_096], &|n| {
            sub_imm(1, 2, n as u32)
        });
        check(
            "UBFX from bit 0, so many bits",
            &[(64, 0xd340_fc41)],
            &[0, 65],
            &|n| ubfx(1, 2, 0, n as u32),
        );
        check("UBFX of one bit, bit", &[(63, 0xd37f_fc41)], &[64], &|n| {
            ubfx(1, 2, n as u32, 1)
        });
        check(
            "UBFX from bit 60, so many bits",
            &[(4, 0xd37c_fc41)],
            &[5, 8],
            &|n| ubfx(1, 2, 60, n as u32),
        );
        check("MOVZ of quarter", &[(3, 0xd2e0_0021)], &[4], &|n| {
            movz(1, 1, n as u32)
        });
        check("MOVK of quarter", &[(3, 0xf2e0_0021)], &[4], &|n| {
            movk(1, 1, n as u32)
        });
        check(
            "MOVZ of an exit",
            &[(65_535, 0xd29f_ffe1)],
            &[65_536],
            &|n| exit_number(1, n as usize),
        );
        check("EOR with LSR", &[(63, 0xca43_fc41)], &[64], &|n| {
            eor_lsr(1, 2, 3, n as u32)
        });
        check("ADD with LSL", &[(63, 0x8b03_fc41)], &[64], &|n| {
            add_shift(1, 2, 3, n as u32)
        });
        check("ADD with UXTX", &[(4, 0x8b23_7041)], &[5], &|n| {
            add_ext(1, 2, 3, 0b011, n as u32)
        });
        check("ADD with kind", &[(7, 0x8b23_e041)], &[8], &|n| {
            add_ext(1, 2, 3, n as u32, 0)
        });
        check("CBZ", &[(262_143, 0xb47f_ffe1)], &[262_144], &|n| {
            cbz(1, false, n as usize)
        });
        check("CBNZ", &[(262_143, 0xb57f_ffe1)], &[262_144], &|n| {
            cbz(1, true, n as usize)
        });
        check("TBNZ", &[(8_191, 0xb7fb_ffe1)], &[8_192], &|n| {
            tbnz(1, 63, n as usize)
        });
        check("TBNZ of bit", &[(63, 0xb7fb_ffe1)], &[64], &|n| {
            tbnz(1, n as u32, 8_191)
        });
        check(
            "B",
            &[(134_217_724, 0x15ff_ffff), (-134_217_728, 0x1600_0000)],
            &[134_217_728, -134_217_732, 2],
            &b,
        );
        check(
            "a program's B.EQ",
            &[(262_143, 0x547f_ffe0), (-262_144, 0x5480_0000)],
            &[262_144, -262_145],
            &|n| moved(0x5400_0000, n),
        );
        check(
            "a program's CBZ",
            &[(262_143, 0xb47f_ffe1)],
            &[262_144, -262_145],
            &|n| moved(0xb400_0001, n),
        );
        check(
            "a program's TBZ",
            &[(8_191, 0x361b_ffe1), (-8_192, 0x361c_0001)],
            &[8_192, -8_193],
            &|n| moved(0x3618_0001, n),
        );
        assert!(cut_off.is_empty(), "these were cut off: {cut_off:#?}");
    }

    #[test]
    fn block_frame_scalar_transfer_skips_vectors_while_simd_transfers_them() {
        let mut cpu = CpuState::default();
        cpu.vectors[0] = 0xdead_beef_cafe_babe_0123_4567_89ab_cdef;
        cpu.vectors[31] = 0xfeed_face_1122_3344_5566_7788_99aa_bbcc;
        cpu.named.fpcr = SystemValue(0x0100_0000);
        cpu.named.fpsr = SystemValue(0x0000_001f);

        let mut frame = BlockFrame::default();
        frame.vectors[0] = 0xaaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa;
        frame.vectors[31] = 0xbbbb_bbbb_bbbb_bbbb_bbbb_bbbb_bbbb_bbbb;
        frame.load_from_for(&cpu, false);
        assert_eq!(
            frame.vectors[0], 0xaaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa,
            "scalar load_from_for(false) must not overwrite frame vectors"
        );
        frame.store_to_for(&mut cpu, false);
        assert_eq!(
            cpu.vectors[0], 0xdead_beef_cafe_babe_0123_4567_89ab_cdef,
            "scalar store_to_for(false) must preserve guest CPU vectors"
        );
        assert_eq!(
            cpu.vectors[31], 0xfeed_face_1122_3344_5566_7788_99aa_bbcc,
            "scalar store_to_for(false) must preserve high guest CPU vectors"
        );

        frame.load_from_for(&cpu, true);
        assert_eq!(frame.vectors[0], cpu.vectors[0]);
        assert_eq!(frame.vectors[31], cpu.vectors[31]);
        frame.vectors[0] = 0x1111_2222_3333_4444_5555_6666_7777_8888;
        frame.store_to_for(&mut cpu, true);
        assert_eq!(
            cpu.vectors[0], 0x1111_2222_3333_4444_5555_6666_7777_8888,
            "simd store_to_for(true) must write back updated vectors"
        );
    }

    /// #4078 Rank #1a translator unit witness:
    /// - With `align_check = false` (`SCTLR_EL1.A == 0`), ordinary `Scalar`
    ///   (2/4/8B) and `Pair` (8/16B) omit `alignment_miss` and emit `span_miss`
    ///   (`ubfx temp, address, #0, #12; add temp, temp, #(span-1); ubfx temp, temp, #12, #1; cbnz`),
    ///   while `AcquireRelease` (`LDAR`/`STLR`) STILL emits `alignment_miss`.
    /// - With `align_check = true` (`SCTLR_EL1.A == 1`), `Scalar` and `Pair`
    ///   both emit `alignment_miss`.
    #[test]
    fn inline_access_policy_controls_alignment_and_span_guards_per_instruction_class() {
        let (address, temp) = (9u32, 10u32);
        // Scalar 2B, 4B, 8B and Pair 8B, 16B: base x0, transfer x1/x2 -> scratches x9, x10.
        for (word, element_bits, span, label) in [
            (0x7940_0001u32, 1u32, 2u32, "ldrh w1, [x0]"),
            (0xb900_0001u32, 2u32, 4u32, "str w1, [x0]"),
            (0xf940_0001u32, 3u32, 8u32, "ldr x1, [x0]"),
            (0x2940_0801u32, 2u32, 8u32, "ldp w1, w2, [x0]"),
            (0xa900_0801u32, 3u32, 16u32, "stp x1, x2, [x0]"),
        ] {
            let align_ubfx = encode::ubfx(temp, address, 0, element_bits);
            let span_ubfx = encode::ubfx(temp, address, 0, 12);
            let span_add = encode::add_imm(temp, temp, span - 1);

            let unaligned = emitted_with(word, POLICY_UNALIGNED_DZE);
            assert!(
                !unaligned.contains(&align_ubfx),
                "{label} with align_check=false must omit alignment_miss ubfx"
            );
            assert!(
                unaligned.contains(&span_ubfx) && unaligned.contains(&span_add),
                "{label} with align_check=false must emit span_miss for span={span}"
            );

            let aligned = emitted_with(word, POLICY_ALIGNED);
            assert!(
                aligned.contains(&align_ubfx),
                "{label} with align_check=true must emit alignment_miss ubfx"
            );
        }

        // LDAR/STLR ALWAYS keep alignment_miss even when align_check=false!
        for (word, element_bits, label) in [
            (0x48df_fc01u32, 1u32, "ldarh w1, [x0]"),
            (0x889f_fc01u32, 2u32, "stlr w1, [x0]"),
            (0xc8df_fc01u32, 3u32, "ldar x1, [x0]"),
            (0xc89f_fc01u32, 3u32, "stlr x1, [x0]"),
        ] {
            let align_ubfx = encode::ubfx(temp, address, 0, element_bits);
            let words = emitted_with(word, POLICY_UNALIGNED_DZE);
            assert!(
                words.contains(&align_ubfx),
                "{label} must ALWAYS emit alignment_miss even when SCTLR_EL1.A == 0"
            );
        }
    }

    /// #4078 Rank #1a translator unit witness for inline `DC ZVA`:
    /// - Admitted iff `policy.dze_allowed`, keeping `DC ZVA` inside a block
    ///   (non-terminating), masking `Xt` down to `DC_ZVA_BYTES` (64B), probing
    ///   `INLINE_WRITE_TLB`, and emitting `DC_ZVA_BYTES / 16` (4) `STP XZR, XZR`
    ///   stores.
    /// - Refused when `dze_allowed = false` (`EL0 && !DZE`), staying a
    ///   block-terminating `BlockExit::Handler`.
    #[test]
    fn inline_dc_zva_honours_dze_policy_and_emits_dczid_block_zero() {
        const DC_ZVA_X3: u32 = 0xd50b_7423;
        const DC_ZVA_XZR: u32 = 0xd50b_743f;
        const ADD_X3_64: u32 = 0x9101_0063; // add x3, x3, #64

        let policy_no_dze = InlineAccessPolicy {
            enabled: true,
            align_check: false,
            dze_allowed: false,
            native_atomics: false,
        };
        let decoded = GuestInstruction::decode_at_level(
            ProgramCounter(0x1000),
            DC_ZVA_X3,
            ExceptionLevel::El0,
        );
        assert!(
            inline_op(&decoded, policy_no_dze).is_none(),
            "DC ZVA must be refused inline when DZP=1 (dze_allowed=false)"
        );
        assert!(
            inline_op(&decoded, POLICY_UNALIGNED_DZE).is_some(),
            "DC ZVA must be admitted inline when DZP=0 (dze_allowed=true)"
        );

        // With dze_allowed=false, DC ZVA terminates the block after 1 instruction.
        let trapped_block = split_block_for_run(
            ProgramCounter(0x1000),
            BlockLimits::default(),
            ExceptionLevel::El0,
            policy_no_dze,
            |pc| match pc.0 {
                0x1000 => Some(DC_ZVA_X3),
                0x1004 => Some(ADD_X3_64),
                _ => None,
            },
        );
        assert_eq!(trapped_block.instructions().len(), 1);
        assert!(trapped_block.terminator().is_some());

        // With dze_allowed=true, DC ZVA continues into the next instruction and emits
        // ubfx/sub masking 64B + INLINE_WRITE_TLB probe + 4 STP XZR, XZR stores.
        let inline_block = split_block_for_run(
            ProgramCounter(0x1000),
            BlockLimits::default(),
            ExceptionLevel::El0,
            POLICY_UNALIGNED_DZE,
            |pc| match pc.0 {
                0x1000 => Some(DC_ZVA_X3),
                0x1004 => Some(ADD_X3_64),
                _ => None,
            },
        );
        assert_eq!(inline_block.instructions().len(), 2);
        assert!(inline_block.terminator().is_none());
        let translated = emit_block_for_run(&inline_block, None).expect("emit inline DC ZVA");
        assert!(translated.has_inline_memory());
        let words = translated.words();
        assert!(words.contains(&encode::ubfx(10, 3, 0, DC_ZVA_BYTES.trailing_zeros())));
        assert!(words.contains(&encode::sub(9, 3, 10)));
        assert!(words.contains(&encode::ldr(11, SP, frame::INLINE_WRITE_TLB)));
        for off in (0..DC_ZVA_BYTES).step_by(16) {
            assert!(
                words.contains(&encode::stp(31, 31, 9, off as i32)),
                "missing STP XZR, XZR, [x9, #{off}] for DC_ZVA_BYTES={DC_ZVA_BYTES}"
            );
        }

        // DC ZVA, XZR uses movz(address, 0, 0) instead of reading register 31 as SP.
        let xzr_words = emitted_with(DC_ZVA_XZR, POLICY_UNALIGNED_DZE);
        assert!(xzr_words.contains(&encode::movz(9, 0, 0)));
        for off in (0..DC_ZVA_BYTES).step_by(16) {
            assert!(xzr_words.contains(&encode::stp(31, 31, 9, off as i32)));
        }
    }

    /// A window runs as it is only if the engine finds a register for the address. Then its load is copied. Otherwise it
    /// leaves for Rust, alone.
    /// Both ways back: as a branch's own target, and as a jump's. A jump to elsewhere has no such way.
    #[test]
    fn a_loop_in_one_block_goes_straight_back() {
        let start = ProgramCounter(0x4000);
        // subs x9, x9, #1; then b.ne, b or b to the instruction after it.
        for (last, back) in [
            (0x54ff_ffe1, true),
            (0x17ff_ffff, true),
            (0x1400_0001, false),
        ] {
            let words = [0xf100_0529, last];
            let guest = split_block(start, BlockLimits::default(), |pc| {
                words.get((pc.0 - start.0) as usize / 4).copied()
            });
            let block = emit_block_for_run(&guest, Some(LinkBits::MOST)).unwrap();
            let body = entry_stub().len();
            assert_eq!(block.words[body], words[0]);
            let to_body =
                |(at, word): (usize, &u32)| *word == encode::b(4 * (body as i64 - at as i64));
            // The one at the end is for whoever comes from another block.
            let from_inside = block
                .words
                .iter()
                .enumerate()
                .filter(|&(at, word)| to_body((at, word)));
            assert_eq!(
                from_inside.count() == 2,
                back,
                "{last:#x}: it looked for itself"
            );
        }
    }

    /// `CASP` names two pairs and a base, and the engine needs three registers more for its address. None may be one of the
    /// four, whichever they are.
    #[test]
    fn a_pair_that_is_swapped_keeps_its_registers() {
        const POLICY: InlineAccessPolicy = InlineAccessPolicy {
            native_atomics: true,
            ..POLICY_UNALIGNED_DZE
        };
        for (rs, rt, rn) in (8..=16).step_by(2).flat_map(|rs| {
            let rest = (8..=16).step_by(2);
            rest.flat_map(move |rt| (8..=17).map(move |rn| (rs, rt, rn)))
        }) {
            // casp x(rs), x(rs + 1), x(rt), x(rt + 1), [x(rn)]
            let word = 0x4820_7c00 | rs << 16 | rn << 5 | rt;
            let words = emitted_with(word, POLICY);
            let find = |what, mask: u32, like: u32| {
                let found = words.iter().find(|&word| word & mask == like & mask);
                *found.unwrap_or_else(|| panic!("{word:#x}: {what}"))
            };
            let two = find(
                "saves two",
                !(31 << 10 | 31),
                encode::stp(0, 0, SP, frame::SCRATCH as i32),
            );
            let one = find("saves a third", !31, encode::str(0, SP, frame::SCRATCH_2));
            let swap = find("swaps", !(31 << 5), word);
            let saved = [two & 31, two >> 10 & 31, one & 31];
            let its = [rs, rs + 1, rt, rt + 1];
            assert!(
                !saved.iter().any(|r| its.contains(r)),
                "{word:#x}: it lost a register of a pair: {saved:?}"
            );
            assert_eq!(swap >> 5 & 31, saved[0], "{word:#x}: the page's address");
        }
    }

    #[test]
    fn a_window_without_a_free_register_takes_the_slow_way() {
        const POLICY: InlineAccessPolicy = InlineAccessPolicy {
            native_atomics: true,
            ..POLICY_UNALIGNED_DZE
        };
        // ldxr x1, [x0]; `count` times madd xa, xb, xc, xd with registers of their own; stxr w2, x1, [x0]
        let window = |count: u32| {
            let mut words = Vec::from([0xc85f_7c01]);
            words.extend((0..count).map(|n| {
                let [d, n, m, a] = [0, 1, 2, 3].map(|i| (3 + 4 * n + i).min(28));
                0x9b00_0000 | m << 16 | a << 10 | n << 5 | d
            }));
            words.push(0xc802_7c01);
            words
        };
        for (count, copied) in [(0, true), (6, true), (7, false)] {
            let words = window(count);
            let start = ProgramCounter(0x1000);
            let block = split_block_for_run(
                start,
                BlockLimits::default(),
                ExceptionLevel::El0,
                POLICY,
                |pc| words.get((pc.0 - start.0) as usize / 4).copied(),
            );
            assert_eq!(block.window_at(start), copied, "{count} instructions");
            let made = emit_block_for_run(&block, None).expect("a block, either way");
            assert!(matches!(made.exits()[0], BlockExit::Handler(i) if i.pc() == start));
            let whole = if copied { words.len() } else { 1 };
            assert_eq!(block.instructions().len(), whole);
        }
    }
}
