//! Level 0 x86_64 block translator and soft-TLB probe emitter.

use carrick_soft::block_cache::{ChainSlot, ChainSlots};
use carrick_wire::wrong;
use iced_x86::{
    Code, ConditionCode, Encoder, Instruction, InstructionInfoFactory, MemoryOperand, Mnemonic,
    OpAccess, OpKind, Register,
};

use crate::address::on_stack;
use crate::bits::bits;
use crate::block::{BlockExit, PlannedBlock};
use crate::context::{
    CTX_ACTIVE_INSNS_LEN_OFF, CTX_ACTIVE_INSNS_PTR_OFF, CTX_BLOCK_START_VA_OFF,
    CTX_BOUNCE_COMMIT_FN_OFF, CTX_CHAIN_ATTENTION_OFF, CTX_CHAIN_FUEL_OFF, CTX_CHAIN_SITE_OFF,
    CTX_COMPLEX_STEP_FN_OFF, CTX_EXIT_INSN_VA_OFF, CTX_EXIT_REASON_OFF, CTX_EXIT_TRAMPOLINE_FN_OFF,
    CTX_FS_BASE_OFF, CTX_GPR_R14_OFF, CTX_GPR_R15_OFF, CTX_GS_BASE_OFF, CTX_PROBE_SPILL0_OFF,
    CTX_PROBE_SPILL1_OFF, CTX_RIP_OFF, CTX_SAVED_LAHF_OFF, CTX_SLOW_PATH_FN_OFF, CTX_TLB_READ_OFF,
    CTX_TLB_TAG_BITS_OFF, CTX_TLB_WRITE_OFF, CTX_VIRT_SPILL0_OFF, CTX_VIRT_SPILL1_OFF,
    EXIT_REASON_CFLOW, EXIT_REASON_CONTINUE, EXIT_REASON_EXCEPTION, EXIT_REASON_SENSITIVE,
    EXIT_REASON_SYSCALL, LINE, META_ON_STACK, pack_slow_path_meta,
};
use crate::decode::{
    CflowKind, gpr_index, is_fp_arithmetic, is_locked, is_memory_kind, register, supported_body,
};
use crate::mmu::is_canonical_va;

/// Failed host JIT operation, distinct from a guest architectural exception.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JitStage {
    Allocate,
    Publish,
}

/// Error returned if a block cannot be emitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmitError {
    EncodeFailed {
        va: u64,
        detail: String,
    },
    HostJit {
        va: u64,
        stage: JitStage,
    },
    /// The memory's physical inventory is not the one this CPU is seated in:
    /// its retirements would never reach this CPU's TLB.
    ForeignInventory {
        va: u64,
    },
    /// The inventory went terminal (it could no longer publish a
    /// retirement): no CPU may translate through it.
    InventoryTerminal {
        va: u64,
    },
    /// The engine panicked while it helped with an instruction of the block at `va`, and this is what it said. The
    /// instruction is done by half, so the CPU never runs again. It says this each time that somebody tries. Nobody waits for
    /// it any more. **Then end the whole machine:** nothing stops its other CPUs, and they would go on beside that half.
    Broken {
        va: u64,
        why: String,
    },
}

/// Output of [`emit_block`].
#[derive(Clone, Debug)]
pub struct EmittedBlock {
    pub code: Vec<u8>,
}

struct ColdSlowPath {
    branch_patch_offsets: Vec<usize>,
    resume_offset: usize,
    meta: u64,
    write_exec_bytes: Option<Vec<u8>>,
}

/// What a block needs to take part in chains inside translated code (#3863).
///
/// With it, the block starts with a *chained-entry prologue* that publishes
/// the per-block words the helpers read (which the dispatcher otherwise
/// stores before it enters a block), and each of its plain exits (a direct
/// `JMP`, either arm of a `Jcc`, a fallthrough) ends in a *chain tail* that
/// jumps through one link word of `slots`.
pub(crate) struct ChainEmit<'a> {
    /// The block's prepared instructions, as the complex-step helper
    /// indexes them. They must stay where they are while the code lives.
    pub(crate) insns_ptr: u64,
    pub(crate) insns_len: u64,
    pub(crate) slots: &'a ChainSlots,
    /// The link words that this block's exits may jump through. Each exit takes the next one.
    pub(crate) exits: core::array::IntoIter<ChainSlot, { ChainSlots::EXITS }>,
}

/// Translate `block` into Level 0 x86_64 machine code. Every exit returns
/// to the dispatcher.
pub fn emit_block(block: &PlannedBlock) -> Result<EmittedBlock, EmitError> {
    emit_block_chained(block, None)
}

/// [`emit_block`], with chained exits when `chain` is given.
pub(crate) fn emit_block_chained(
    block: &PlannedBlock,
    mut chain: Option<&mut ChainEmit<'_>>,
) -> Result<EmittedBlock, EmitError> {
    let mut code = Vec::with_capacity(block.insns.len().strict_mul(64).strict_add(128));
    if let Some(chain) = chain.as_deref() {
        emit_chained_entry(&mut code, block.start, chain);
    }
    let mut info_factory = InstructionInfoFactory::new();
    let mut cold_paths: Vec<ColdSlowPath> = Vec::new();

    let mut helped = 0u32;
    for (idx, decoded) in block.insns.iter().enumerate() {
        let insn = &decoded.raw;
        if !supported_body(insn) {
            emit_exit_stub(&mut code, decoded.va, decoded.va, EXIT_REASON_EXCEPTION);
            break;
        }
        let raw_bytes = &block.insn_bytes[idx][..decoded.len];
        if let Some(stack_op) = InlineStackOp::of(insn) {
            emit_inline_stack_op(
                &mut code,
                stack_op,
                decoded.va,
                block.start,
                &mut info_factory,
                &mut cold_paths,
            )?;
        } else if needs_help(insn) {
            // The block keeps only these instructions, in this order.
            emit_complex_call(&mut code, helped);
            helped = helped.strict_add(1);
        } else if matches!(
            insn.mnemonic(),
            Mnemonic::Nop | Mnemonic::Reservednop | Mnemonic::Endbr64 | Mnemonic::Endbr32
        ) || is_prefetch_mnemonic(insn.mnemonic())
        {
            code.push(0x90);
        } else if insn.mnemonic() == Mnemonic::Lea {
            emit_lea(&mut code, insn, decoded.va, &mut info_factory)?;
        } else if !(0..insn.op_count()).any(|i| is_memory_kind(insn.op_kind(i)))
            && info_factory.info(insn).used_memory().is_empty()
        {
            emit_reg_only_insn(&mut code, insn, raw_bytes, decoded.va, &mut info_factory)?;
        } else {
            emit_mem_insn(
                &mut code,
                insn,
                decoded.va,
                block.start,
                &mut info_factory,
                &mut cold_paths,
            )?;
        }
    }

    // A block whose last instruction is POPF returns to the dispatcher: the
    // flags it loaded (TF, AC) decide how the successor is planned and run.
    let ends_in_popf = block
        .insns
        .last()
        .is_some_and(|last| matches!(last.raw.mnemonic(), Mnemonic::Popf | Mnemonic::Popfq));
    let (next_rip, insn_va, reason, chained) = match &block.exit {
        BlockExit::Syscall { va, resume, .. } => (*resume, *va, EXIT_REASON_SYSCALL, false),
        BlockExit::ControlFlow { va, kind, raw } => match native_direct_branch(raw, *kind) {
            Some(NativeBranch::Jump { target }) => (target, *va, EXIT_REASON_CONTINUE, true),
            Some(NativeBranch::Conditional {
                opcode2,
                target,
                fallthrough,
            }) => {
                // The guest's arithmetic flags are the host's here, so the
                // host evaluates the condition. Each arm stores its own RIP.
                let taken = emit_jcc_rel32(&mut code, opcode2);
                emit_plain_exit(&mut code, fallthrough, *va, chain.as_deref_mut());
                let taken_entry = code.len();
                patch_rel32(&mut code, taken, taken_entry);
                (target, *va, EXIT_REASON_CONTINUE, true)
            }
            Some(NativeBranch::Call { target, return_va }) => {
                // CALL is PUSH of the return address, then JMP: the push
                // uses the block's own soft-TLB probe, and the jump is a
                // plain exit that can be linked to the callee.
                emit_inline_call_push(
                    &mut code,
                    return_va,
                    *va,
                    block.start,
                    &mut info_factory,
                    &mut cold_paths,
                )?;
                (target, *va, EXIT_REASON_CONTINUE, true)
            }
            None => (*va, *va, EXIT_REASON_CFLOW, false),
        },
        BlockExit::Sensitive { va, resume, .. } => (*resume, *va, EXIT_REASON_SENSITIVE, false),
        BlockExit::Continue { target } => (*target, *target, EXIT_REASON_CONTINUE, !ends_in_popf),
        BlockExit::InvalidOpcode { va, .. } => (*va, *va, EXIT_REASON_EXCEPTION, false),
    };
    if chained {
        emit_plain_exit(&mut code, next_rip, insn_va, chain);
    } else {
        emit_exit_stub(&mut code, next_rip, insn_va, reason);
    }

    for cold in cold_paths {
        let slow_entry = code.len();
        for patch_off in cold.branch_patch_offsets {
            patch_rel32(&mut code, patch_off, slow_entry);
        }
        emit_movabs(&mut code, 0x48, 0xB8, cold.meta);
        let lea_patch = emit_lea_rcx_rip_rel(&mut code);
        emit_jmp_r15_disp32(&mut code, CTX_SLOW_PATH_FN_OFF as i32);

        if let Some(write_bytes) = cold.write_exec_bytes {
            let slow_exec_off = code.len();
            patch_rel32(&mut code, lea_patch, slow_exec_off);
            emit_restore_flags_and_rax_rcx(&mut code);
            code.extend_from_slice(&write_bytes);
            emit_mov_r15_disp32_from_gpr(&mut code, CTX_PROBE_SPILL0_OFF as i32, 0);
            emit_mov_r15_disp32_from_gpr(&mut code, CTX_PROBE_SPILL1_OFF as i32, 1);
            let commit_lea = emit_lea_rcx_rip_rel(&mut code);
            patch_rel32(&mut code, commit_lea, cold.resume_offset);
            emit_jmp_r15_disp32(&mut code, CTX_BOUNCE_COMMIT_FN_OFF as i32);
        } else {
            patch_rel32(&mut code, lea_patch, cold.resume_offset);
        }
    }
    Ok(EmittedBlock { code })
}

/// A direct near branch the translated block resolves itself.
enum NativeBranch {
    Jump {
        target: u64,
    },
    Conditional {
        /// Second opcode byte of the host `Jcc rel32` (`0F 8x`).
        opcode2: u8,
        target: u64,
        fallthrough: u64,
    },
    /// `CALL rel32`: the return address is pushed in line, then it is a jump.
    Call {
        target: u64,
        return_va: u64,
    },
}

/// A direct `JMP`, `Jcc` or `CALL rel32` whose destinations are canonical
/// needs nothing from the resolver: its exit stores the destination RIP and
/// reports plain control flow, exactly the state
/// [`crate::cflow::resolve_cflow`] leaves (a call pushes its return address
/// first, see [`emit_inline_call_push`]). Everything else stays with the
/// resolver: a non-canonical destination (`#GP`, raised before a call
/// pushes), `JRCXZ`/`LOOP*` (they read or write RCX), returns (the
/// destination comes from the stack) and indirect branches and calls.
fn native_direct_branch(raw: &Instruction, kind: CflowKind) -> Option<NativeBranch> {
    match kind {
        CflowKind::DirectJump { target } if is_canonical_va(target) => {
            Some(NativeBranch::Jump { target })
        }
        CflowKind::DirectCall { target, return_va } if is_canonical_va(target) => {
            Some(NativeBranch::Call { target, return_va })
        }
        CflowKind::ConditionalBranch {
            target,
            fallthrough,
        } if raw.is_jcc_short_or_near()
            && is_canonical_va(target)
            && is_canonical_va(fallthrough) =>
        {
            let cc: u8 = match raw.condition_code() {
                ConditionCode::None => return None,
                ConditionCode::o => 0x0,
                ConditionCode::no => 0x1,
                ConditionCode::b => 0x2,
                ConditionCode::ae => 0x3,
                ConditionCode::e => 0x4,
                ConditionCode::ne => 0x5,
                ConditionCode::be => 0x6,
                ConditionCode::a => 0x7,
                ConditionCode::s => 0x8,
                ConditionCode::ns => 0x9,
                ConditionCode::p => 0xa,
                ConditionCode::np => 0xb,
                ConditionCode::l => 0xc,
                ConditionCode::ge => 0xd,
                ConditionCode::le => 0xe,
                ConditionCode::g => 0xf,
            };
            Some(NativeBranch::Conditional {
                opcode2: 0x80 | cc,
                target,
                fallthrough,
            })
        }
        _ => None,
    }
}

/// `PUSH r64` / `POP r64` / `LEAVE` translated in line as the `MOV`, `XCHG`
/// and `LEA` they are made of, so they use the block's own soft-TLB probe
/// instead of leaving translated code for [`crate::context`]'s complex-step
/// helper.
#[derive(Clone, Copy)]
enum InlineStackOp {
    Push(Register),
    Pop(Register),
    /// 64-bit `LEAVE`: `RSP = RBP + 8`, `RBP = [RBP]` (#3935: the hottest
    /// helper class on CPython after AVX).
    Leave,
}

impl InlineStackOp {
    /// Only the 64-bit register forms without RSP as the operand: `PUSH RSP`
    /// stores the old RSP and `POP RSP` does not increment it, and the 16-bit,
    /// immediate and memory forms are rare. Those stay with the helper.
    fn of(insn: &Instruction) -> Option<Self> {
        // 64-bit LEAVE only; the 16-bit form stays with the helper.
        if insn.code() == Code::Leaveq {
            return Some(Self::Leave);
        }
        let register = match insn.code() {
            Code::Push_r64 | Code::Pop_r64 => insn.op0_register(),
            _ => return None,
        };
        if register == Register::RSP || !register.is_gpr64() {
            return None;
        }
        Some(if insn.code() == Code::Push_r64 {
            Self::Push(register)
        } else {
            Self::Pop(register)
        })
    }
}

fn emit_inline_stack_op(
    code: &mut Vec<u8>,
    op: InlineStackOp,
    va: u64,
    block_start: u64,
    info_factory: &mut InstructionInfoFactory,
    cold_paths: &mut Vec<ColdSlowPath>,
) -> Result<(), EmitError> {
    let synth = |result: Result<Instruction, iced_x86::IcedError>| {
        result.map_err(|e| EmitError::EncodeFailed {
            va,
            detail: e.to_string(),
        })
    };
    // The memory access comes first: when it faults, RSP and the register
    // are untouched and the instruction restarts whole (SDM Vol. 2B PUSH/POP).
    let (access, displacement) = match op {
        InlineStackOp::Leave => {
            return emit_inline_leave(code, va, block_start, info_factory, cold_paths);
        }
        InlineStackOp::Push(register) => (
            synth(Instruction::with2(
                Code::Mov_rm64_r64,
                MemoryOperand::with_base_displ(Register::RSP, -8),
                register,
            ))?,
            -8,
        ),
        InlineStackOp::Pop(register) => (
            synth(Instruction::with2(
                Code::Mov_r64_rm64,
                register,
                MemoryOperand::with_base(Register::RSP),
            ))?,
            8,
        ),
    };
    emit_mem_insn(code, &access, va, block_start, info_factory, cold_paths)?;
    // LEA moves RSP without touching the flags PUSH/POP preserve.
    let adjust = synth(Instruction::with2(
        Code::Lea_r64_m,
        Register::RSP,
        MemoryOperand::with_base_displ(Register::RSP, displacement),
    ))?;
    emit_lea(code, &adjust, va, info_factory)
}

/// `LEAVE` as `MOV RSP, [RBP]; XCHG RBP, RSP; LEA RSP, [RSP + 8]`. The load
/// comes first and writes only RSP, so a fault leaves RSP and RBP as they
/// were and the instruction restarts whole (SDM Vol. 2A LEAVE). None of the
/// three touches the flags.
fn emit_inline_leave(
    code: &mut Vec<u8>,
    va: u64,
    block_start: u64,
    info_factory: &mut InstructionInfoFactory,
    cold_paths: &mut Vec<ColdSlowPath>,
) -> Result<(), EmitError> {
    let synth = |result: Result<Instruction, iced_x86::IcedError>| {
        result.map_err(|e| EmitError::EncodeFailed {
            va,
            detail: e.to_string(),
        })
    };
    let load = synth(Instruction::with2(
        Code::Mov_r64_rm64,
        Register::RSP,
        MemoryOperand::with_base(Register::RBP),
    ))?;
    emit_mem_insn(code, &load, va, block_start, info_factory, cold_paths)?;
    let swap = synth(Instruction::with2(
        Code::Xchg_rm64_r64,
        Register::RBP,
        Register::RSP,
    ))?;
    emit_reg_only_insn(code, &swap, &[], va, info_factory)?;
    let adjust = synth(Instruction::with2(
        Code::Lea_r64_m,
        Register::RSP,
        MemoryOperand::with_base_displ(Register::RSP, 8),
    ))?;
    emit_lea(code, &adjust, va, info_factory)
}

/// The push half of `CALL rel32`: store `return_va` at `[RSP - 8]` through
/// the block's soft-TLB probe, then move RSP. The store comes first, so a
/// fault leaves RSP and RIP at the call (SDM Vol. 2A CALL). No guest
/// register is free to carry the 64-bit immediate, so guest RAX is parked
/// around the store itself; `MOV` and `LEA` leave the flags alone.
fn emit_inline_call_push(
    code: &mut Vec<u8>,
    return_va: u64,
    va: u64,
    block_start: u64,
    info_factory: &mut InstructionInfoFactory,
    cold_paths: &mut Vec<ColdSlowPath>,
) -> Result<(), EmitError> {
    let synth = |result: Result<Instruction, iced_x86::IcedError>| {
        result.map_err(|e| EmitError::EncodeFailed {
            va,
            detail: e.to_string(),
        })
    };
    let store = synth(Instruction::with2(
        Code::Mov_rm64_r64,
        MemoryOperand::with_base_displ(Register::RSP, -8),
        Register::RAX,
    ))?;
    emit_mem_insn_storing(
        code,
        &store,
        va,
        block_start,
        info_factory,
        cold_paths,
        Some(return_va),
    )?;
    let adjust = synth(Instruction::with2(
        Code::Lea_r64_m,
        Register::RSP,
        MemoryOperand::with_base_displ(Register::RSP, -8),
    ))?;
    emit_lea(code, &adjust, va, info_factory)
}

/// Whether a helper runs this instruction, one step of [`softcpu_step_complex`](crate::context). The helper needs to know
/// the instruction as long as the block lives. For all others the block's code is enough.
pub(crate) fn needs_help(insn: &Instruction) -> bool {
    supported_body(insn) && InlineStackOp::of(insn).is_none() && is_routed_to_complex_helper(insn)
}

fn is_routed_to_complex_helper(insn: &Instruction) -> bool {
    crate::avx::supported(insn)
        || is_fp_arithmetic(insn)
        || crate::decode::is_x87(insn)
        || crate::decode::is_mmx(insn)
        || insn.mnemonic() == Mnemonic::Clflush
        || insn.is_string_instruction()
        || matches!(
            insn.mnemonic(),
            Mnemonic::Tzcnt
                | Mnemonic::Lzcnt
                | Mnemonic::Crc32
                | Mnemonic::Popcnt
                | Mnemonic::Maskmovdqu
                | Mnemonic::Div
                | Mnemonic::Idiv
                | Mnemonic::Push
                | Mnemonic::Pop
                | Mnemonic::Pushfq
                | Mnemonic::Popfq
                | Mnemonic::Pushf
                | Mnemonic::Popf
                | Mnemonic::Leave
                | Mnemonic::Enter
                | Mnemonic::Xlatb
                | Mnemonic::Rdfsbase
                | Mnemonic::Rdgsbase
                | Mnemonic::Wrfsbase
                | Mnemonic::Wrgsbase
        )
}

const fn is_prefetch_mnemonic(m: Mnemonic) -> bool {
    matches!(
        m,
        Mnemonic::Prefetchnta
            | Mnemonic::Prefetcht0
            | Mnemonic::Prefetcht1
            | Mnemonic::Prefetcht2
            | Mnemonic::Prefetch
            | Mnemonic::Prefetchw
            | Mnemonic::Prefetchwt1
    )
}

fn emit_complex_call(code: &mut Vec<u8>, insn_idx: u32) {
    emit_mov_r15_disp32_from_gpr(code, CTX_PROBE_SPILL0_OFF as i32, 0);
    emit_mov_r15_disp32_from_gpr(code, CTX_PROBE_SPILL1_OFF as i32, 1);
    emit_save_flags_into_ctx(code);
    code.push(0xB8);
    code.extend_from_slice(&insn_idx.to_le_bytes());
    let lea_patch = emit_lea_rcx_rip_rel(code);
    emit_jmp_r15_disp32(code, CTX_COMPLEX_STEP_FN_OFF as i32);
    let after_off = code.len();
    patch_rel32(code, lea_patch, after_off);
}

fn emit_lea(
    code: &mut Vec<u8>,
    insn: &Instruction,
    va: u64,
    info_factory: &mut InstructionInfoFactory,
) -> Result<(), EmitError> {
    if insn.is_ip_rel_memory_operand() {
        let target = insn.ip_rel_memory_address();
        let mut temp_insn = *insn;
        let virt = begin_virt_r14_r15(code, &mut temp_insn, info_factory, false);
        let reg_idx = gpr_index(temp_insn.op0_register()).unwrap_or(0) as u8;
        match insn.op0_register().size() {
            8 => emit_movabs(
                code,
                0x48 | if reg_idx >= 8 { 1 } else { 0 },
                0xB8 | (reg_idx & 7),
                target,
            ),
            4 => {
                if reg_idx >= 8 {
                    code.push(0x41);
                }
                code.push(0xB8 | (reg_idx & 7));
                code.extend_from_slice(&(target as u32).to_le_bytes());
            }
            2 => {
                code.push(0x66);
                if reg_idx >= 8 {
                    code.push(0x41);
                }
                code.push(0xB8 | (reg_idx & 7));
                code.extend_from_slice(&(target as u16).to_le_bytes());
            }
            _ => {
                return Err(EmitError::EncodeFailed {
                    va,
                    detail: "invalid LEA destination".to_string(),
                });
            }
        }
        end_virt_r14_r15(code, &virt);
        return Ok(());
    }
    let mut rewritten = *insn;
    let virt = begin_virt_r14_r15(code, &mut rewritten, info_factory, true);
    encode_one(code, &rewritten, va)?;
    end_virt_r14_r15(code, &virt);
    Ok(())
}

fn emit_reg_only_insn(
    code: &mut Vec<u8>,
    insn: &Instruction,
    raw_bytes: &[u8],
    va: u64,
    info_factory: &mut InstructionInfoFactory,
) -> Result<(), EmitError> {
    if !mentions_r14_or_r15(insn, true) {
        code.extend_from_slice(raw_bytes);
        return Ok(());
    }
    let mut rewritten = *insn;
    let virt = begin_virt_r14_r15(code, &mut rewritten, info_factory, true);
    encode_one(code, &rewritten, va)?;
    end_virt_r14_r15(code, &virt);
    Ok(())
}

fn emit_mem_insn(
    code: &mut Vec<u8>,
    insn: &Instruction,
    va: u64,
    block_start: u64,
    info_factory: &mut InstructionInfoFactory,
    cold_paths: &mut Vec<ColdSlowPath>,
) -> Result<(), EmitError> {
    emit_mem_insn_storing(code, insn, va, block_start, info_factory, cold_paths, None)
}

/// [`emit_mem_insn`]. With `rax_immediate`, `insn` is a store from RAX and
/// the value stored is that immediate: guest RAX is parked in the context
/// around the store, on the fast path and in the copy the slow path runs
/// against its bounce buffer.
fn emit_mem_insn_storing(
    code: &mut Vec<u8>,
    insn: &Instruction,
    va: u64,
    block_start: u64,
    info_factory: &mut InstructionInfoFactory,
    cold_paths: &mut Vec<ColdSlowPath>,
    rax_immediate: Option<u64>,
) -> Result<(), EmitError> {
    if !(0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::Memory) {
        emit_exit_stub(code, va, va, EXIT_REASON_EXCEPTION);
        return Ok(());
    }
    let used_mem = info_factory.info(insn).used_memory();
    if used_mem.is_empty() {
        code.push(0x90);
        return Ok(());
    }

    let mem_info = used_mem[0];
    let operand_size = mem_info.memory_size().size();
    if !(1..=64).contains(&operand_size) {
        emit_exit_stub(code, va, va, EXIT_REASON_EXCEPTION);
        return Ok(());
    }
    let size = operand_size as u8;
    let access_code: u8 = match mem_info.access() {
        OpAccess::Write | OpAccess::CondWrite => 1,
        OpAccess::ReadWrite | OpAccess::ReadCondWrite => 2,
        _ => 0,
    };
    let align16 = requires_16byte_alignment(insn, size);
    let locked = is_locked(insn);
    let meta = pack_slow_path_meta(
        va.wrapping_sub(block_start) as u32,
        size,
        access_code,
        align16,
        locked,
    ) | if on_stack(insn) { META_ON_STACK } else { 0 };

    emit_mov_r15_disp32_from_gpr(code, CTX_PROBE_SPILL0_OFF as i32, 0);
    emit_mov_r15_disp32_from_gpr(code, CTX_PROBE_SPILL1_OFF as i32, 1);
    emit_save_flags_into_ctx(code);
    emit_effective_address_into_r14(
        code,
        insn,
        mem_info.address_size() == iced_x86::CodeSize::Code32,
    );

    let mut branch_patches = Vec::with_capacity(4);
    if size > 1 {
        // Guest AC never reaches host flags. Route even a warm TLB hit to
        // the checked helper while AC is set; it also checks CPL and CR0.AM.
        code.extend_from_slice(&[0x41, 0xf7, 0x87]);
        code.extend_from_slice(
            &(std::mem::offset_of!(crate::context::SoftCpuContext, rflags) as i32).to_le_bytes(),
        );
        code.extend_from_slice(&(1u32 << 18).to_le_bytes());
        branch_patches.push(emit_jcc_rel32(code, 0x85));
    }
    if align16 {
        code.extend_from_slice(&[0x41, 0xF6, 0xC6, 0x0F]);
        branch_patches.push(emit_jcc_rel32(code, 0x85));
    }
    if size > 1 {
        // Does it end where it began: in this page, or in this line if it's locked?
        let to_host = wrong!(HostLocksTwoLines) || !(locked && access_code != 0);
        let within = if to_host { 4096 } else { LINE as u32 };
        code.extend_from_slice(&[0x44, 0x89, 0xF1]); // mov ecx, r14d
        code.extend_from_slice(&[0x81, 0xE1]); // and ecx, imm32
        code.extend_from_slice(&within.strict_sub(1).to_le_bytes());
        code.extend_from_slice(&[0x81, 0xF9]); // cmp ecx, imm32
        code.extend_from_slice(&within.strict_sub(u32::from(size)).to_le_bytes());
        branch_patches.push(emit_jcc_rel32(code, 0x87));
    }

    code.extend_from_slice(&[
        0x4C, 0x89, 0xF0, 0x48, 0xC1, 0xE8, 0x0C, 0x25, 0xFF, 0x03, 0x00, 0x00, 0xC1, 0xE0, 0x04,
        0x4C, 0x89, 0xF1, 0x48, 0x81, 0xE1, 0x00, 0xF0, 0xFF, 0xFF, 0x49, 0x0B, 0x8F,
    ]);
    code.extend_from_slice(&(CTX_TLB_TAG_BITS_OFF as i32).to_le_bytes());

    let tlb_off = if access_code == 0 {
        CTX_TLB_READ_OFF as i32
    } else {
        CTX_TLB_WRITE_OFF as i32
    };
    code.extend_from_slice(&[0x49, 0x3B, 0x8C, 0x07]);
    code.extend_from_slice(&tlb_off.to_le_bytes());
    branch_patches.push(emit_jcc_rel32(code, 0x85));

    code.extend_from_slice(&[0x4D, 0x03, 0xB4, 0x07]);
    code.extend_from_slice(&tlb_off.strict_add(8).to_le_bytes());

    let probe_done_off = code.len();
    emit_restore_flags_and_rax_rcx(code);

    let mut exec_bytes = Vec::with_capacity(32);
    if let Some(immediate) = rax_immediate {
        emit_mov_r15_disp32_from_gpr(&mut exec_bytes, CTX_VIRT_SPILL0_OFF as i32, 0);
        emit_movabs(&mut exec_bytes, 0x48, 0xB8, immediate);
    }
    emit_rewritten_mem_op(&mut exec_bytes, insn, va, info_factory)?;
    if rax_immediate.is_some() {
        emit_mov_gpr_from_r15_disp32(&mut exec_bytes, 0, CTX_VIRT_SPILL0_OFF as i32);
    }
    code.extend_from_slice(&exec_bytes);
    let after_insn_off = code.len();

    cold_paths.push(ColdSlowPath {
        branch_patch_offsets: branch_patches,
        resume_offset: if access_code == 0 {
            probe_done_off
        } else {
            after_insn_off
        },
        meta,
        write_exec_bytes: (access_code != 0).then_some(exec_bytes),
    });
    Ok(())
}

fn emit_rewritten_mem_op(
    out: &mut Vec<u8>,
    insn: &Instruction,
    va: u64,
    info_factory: &mut InstructionInfoFactory,
) -> Result<(), EmitError> {
    let mut rewritten = *insn;
    match rewritten.code() {
        Code::Mov_AL_moffs8 => rewritten.set_code(Code::Mov_r8_rm8),
        Code::Mov_AX_moffs16 => rewritten.set_code(Code::Mov_r16_rm16),
        Code::Mov_EAX_moffs32 => rewritten.set_code(Code::Mov_r32_rm32),
        Code::Mov_RAX_moffs64 => rewritten.set_code(Code::Mov_r64_rm64),
        Code::Mov_moffs8_AL => rewritten.set_code(Code::Mov_rm8_r8),
        Code::Mov_moffs16_AX => rewritten.set_code(Code::Mov_rm16_r16),
        Code::Mov_moffs32_EAX => rewritten.set_code(Code::Mov_rm32_r32),
        Code::Mov_moffs64_RAX => rewritten.set_code(Code::Mov_rm64_r64),
        // It takes two bytes, and so many are checked. AMD's CPUs read four all the same.
        Code::Movsxd_r16_rm16 if wrong!(MovsxdReadsFour) => {
            rewritten.set_code(Code::Mov_r32_rm32);
            rewritten.set_op0_register(rewritten.op0_register().full_register32());
        }
        Code::Movsxd_r16_rm16 => rewritten.set_code(Code::Mov_r16_rm16),
        _ => {}
    }

    // Translate the actual bit-string word, then use a bounded native index.
    // RCX is scratch only for these memory-only destinations and is restored
    // with MOV, preserving the instruction's carry output (including LOCK).
    let bit_string = is_register_bit_string(insn);
    if bit_string {
        emit_save_flags_into_ctx(out);
        emit_load_addr_reg_into_rax(out, insn.op1_register());
        out.push(0x25); // and eax, operand_bits - 1
        out.extend_from_slice(&(bits(insn.memory_size().size()).strict_sub(1)).to_le_bytes());
        out.extend_from_slice(&[0x48, 0x89, 0xc1]); // mov rcx, rax
        out.extend_from_slice(&[0x41, 0x8b, 0x87]);
        out.extend_from_slice(&(CTX_SAVED_LAHF_OFF as i32).to_le_bytes());
        out.extend_from_slice(&[0x04, 0x7f, 0x9e]);
        emit_mov_gpr_from_r15_disp32(out, 0, CTX_PROBE_SPILL0_OFF as i32);
        rewritten.set_op1_register(match insn.memory_size().size() {
            2 => Register::CX,
            4 => Register::ECX,
            _ => Register::RCX,
        });
    }
    if wrong!(LockPrefixDropped) && insn.mnemonic() == Mnemonic::Inc {
        rewritten.set_has_lock_prefix(false);
    }
    let virt = begin_virt_r14_r15(out, &mut rewritten, info_factory, false);
    // Rebase before choosing a high-byte stand-in: the original base and
    // index address nothing once R14 holds the translated address, so they
    // are free stand-in candidates.
    rewritten.set_segment_prefix(Register::None);
    rewritten.set_memory_base(Register::R14);
    rewritten.set_memory_index(Register::None);
    rewritten.set_memory_index_scale(1);
    rewritten.set_memory_displacement64(0);
    rewritten.set_memory_displ_size(0);
    let high_byte = begin_high_byte_stand_in(out, &mut rewritten, info_factory);

    encode_one(out, &rewritten, va)?;
    if let Some(stand_in) = high_byte {
        end_high_byte_stand_in(out, stand_in);
    }
    end_virt_r14_r15(out, &virt);
    if bit_string {
        emit_mov_gpr_from_r15_disp32(out, 1, CTX_PROBE_SPILL1_OFF as i32);
    }
    Ok(())
}

fn encode_one(out: &mut Vec<u8>, insn: &Instruction, va: u64) -> Result<(), EmitError> {
    let mut encoder = Encoder::new(64);
    encoder
        .encode(insn, va)
        .map_err(|e| EmitError::EncodeFailed {
            va,
            detail: e.to_string(),
        })?;
    out.extend_from_slice(&encoder.take_buffer());
    Ok(())
}

/// A legacy high-byte register operand carried through a low-byte stand-in.
#[derive(Clone, Copy)]
struct HighByteStandIn {
    /// `AH`/`CH`/`DH`/`BH` encoded as ModRM register codes 4..=7.
    high_code: u8,
    /// RAX..RBX: its low byte (`AL`..`BL`) needs no REX either.
    stand_in: usize,
    written: bool,
}

/// SDM Vol. 2A 2.2.1.2: with any REX prefix, register codes 4..=7 name
/// SPL/BPL/SIL/DIL, so AH/CH/DH/BH cannot share an instruction with the R14
/// memory base. Move the byte into an unused RAX..RBX (`MOVZX r32, r/m8`),
/// let the rewritten instruction use its low byte, and move it back with
/// `MOV r/m8, r8` if the instruction writes it. Neither touches RFLAGS. The
/// stand-in is spilled in `CTX_VIRT_SPILL0`, which is free: an instruction
/// naming a high-byte register cannot also name R14, R15 or SPL.
fn begin_high_byte_stand_in(
    out: &mut Vec<u8>,
    insn: &mut Instruction,
    info_factory: &mut InstructionInfoFactory,
) -> Option<HighByteStandIn> {
    let (operand, high) = (0..insn.op_count()).find_map(|i| {
        (insn.op_kind(i) == OpKind::Register
            && matches!(
                insn.op_register(i),
                Register::AH | Register::CH | Register::DH | Register::BH
            ))
        .then(|| (i, insn.op_register(i)))
    })?;
    let info = info_factory.info(insn);
    let mut used = 0u16;
    let mut written = false;
    for used_register in info.used_registers() {
        if let Some(index) = gpr_index(used_register.register()) {
            used |= 1 << index;
        }
        written |= used_register.register() == high
            && matches!(
                used_register.access(),
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            );
    }
    let stand_in = (0..4).find(|&candidate| used & (1 << candidate) == 0)?;
    let high_code = 4 | gpr_index(high)? as u8;
    emit_mov_r15_disp32_from_gpr(out, CTX_VIRT_SPILL0_OFF as i32, stand_in);
    // movzx stand_in32, high
    out.extend_from_slice(&[0x0f, 0xb6, 0xc0 | ((stand_in as u8) << 3) | high_code]);
    insn.set_op_register(operand, map_reg_width(high, stand_in));
    Some(HighByteStandIn {
        high_code,
        stand_in,
        written,
    })
}

fn end_high_byte_stand_in(out: &mut Vec<u8>, state: HighByteStandIn) {
    if state.written {
        // mov high, stand_in8
        out.extend_from_slice(&[0x88, 0xc0 | ((state.stand_in as u8) << 3) | state.high_code]);
    }
    emit_mov_gpr_from_r15_disp32(out, state.stand_in, CTX_VIRT_SPILL0_OFF as i32);
}

struct VirtSpillState {
    rsp_host: Option<usize>,
    r14_host: Option<usize>,
    r15_host: Option<usize>,
}

fn mentions_r14_or_r15(insn: &Instruction, include_mem: bool) -> bool {
    (0..insn.op_count()).any(|i| {
        insn.op_kind(i) == OpKind::Register
            && matches!(gpr_index(insn.op_register(i)), Some(4 | 14 | 15))
    }) || (include_mem
        && (matches!(gpr_index(insn.memory_base()), Some(4 | 14 | 15))
            || matches!(gpr_index(insn.memory_index()), Some(4 | 14 | 15))))
}

fn begin_virt_r14_r15(
    out: &mut Vec<u8>,
    insn: &mut Instruction,
    info_factory: &mut InstructionInfoFactory,
    rewrite_mem: bool,
) -> VirtSpillState {
    if !mentions_r14_or_r15(insn, rewrite_mem) {
        return VirtSpillState {
            rsp_host: None,
            r14_host: None,
            r15_host: None,
        };
    }

    let mut used_mask =
        (1u16 << 0) | (1u16 << 1) | (1u16 << 2) | (1u16 << 4) | (1u16 << 14) | (1u16 << 15);
    for r in info_factory.info(insn).used_registers() {
        if let Some(idx) = gpr_index(r.register()) {
            used_mask |= 1u16 << idx;
        }
    }

    // AH/CH/DH/BH cannot share an instruction with a REX prefix (SDM Vol. 2A
    // 2.2.1.2): beside one, only a legacy register can host the virtualized
    // operand.
    let high_byte = (0..insn.op_count()).any(|i| {
        insn.op_kind(i) == OpKind::Register
            && matches!(
                insn.op_register(i),
                Register::AH | Register::CH | Register::DH | Register::BH
            )
    });
    let candidates: &[usize] = if high_byte {
        &[3, 5, 6, 7]
    } else {
        &[8, 9, 10, 11, 12, 13, 3, 5, 6, 7]
    };
    let mut pick_free = || -> usize {
        for &cand in candidates {
            if (used_mask & (1u16 << cand)) == 0 {
                used_mask |= 1u16 << cand;
                return cand;
            }
        }
        8
    };

    let (mut need_rsp, mut need_r14, mut need_r15) = (false, false, false);
    for i in 0..insn.op_count() {
        if insn.op_kind(i) == OpKind::Register {
            need_rsp |= gpr_index(insn.op_register(i)) == Some(4);
            need_r14 |= gpr_index(insn.op_register(i)) == Some(14);
            need_r15 |= gpr_index(insn.op_register(i)) == Some(15);
        }
    }
    if rewrite_mem {
        for r in [insn.memory_base(), insn.memory_index()] {
            need_rsp |= gpr_index(r) == Some(4);
            need_r14 |= gpr_index(r) == Some(14);
            need_r15 |= gpr_index(r) == Some(15);
        }
    }

    let rsp_host = need_rsp.then(&mut pick_free);
    let r14_host = need_r14.then(&mut pick_free);
    let r15_host = need_r15.then(&mut pick_free);
    if let Some(h) = rsp_host {
        emit_mov_r15_disp32_from_gpr(out, crate::context::CTX_VIRT_RSP_SPILL_OFF as i32, h);
        emit_mov_gpr_from_r15_disp32(out, h, 4 * 8);
    }
    if let Some(h) = r14_host {
        emit_mov_r15_disp32_from_gpr(out, CTX_VIRT_SPILL0_OFF as i32, h);
        emit_mov_gpr_from_r15_disp32(out, h, CTX_GPR_R14_OFF as i32);
    }
    if let Some(h) = r15_host {
        emit_mov_r15_disp32_from_gpr(out, CTX_VIRT_SPILL1_OFF as i32, h);
        emit_mov_gpr_from_r15_disp32(out, h, CTX_GPR_R15_OFF as i32);
    }

    let remap = |r: Register| match gpr_index(r) {
        Some(4) => rsp_host.map(|h| map_reg_width(r, h)),
        Some(14) => r14_host.map(|h| map_reg_width(r, h)),
        Some(15) => r15_host.map(|h| map_reg_width(r, h)),
        _ => None,
    };

    for i in 0..insn.op_count() {
        if insn.op_kind(i) == OpKind::Register
            && let Some(nr) = remap(insn.op_register(i))
        {
            insn.set_op_register(i, nr);
        }
    }
    if rewrite_mem {
        if let Some(nb) = remap(insn.memory_base()) {
            insn.set_memory_base(nb);
        }
        if let Some(ni) = remap(insn.memory_index()) {
            insn.set_memory_index(ni);
        }
    }

    VirtSpillState {
        rsp_host,
        r14_host,
        r15_host,
    }
}

fn end_virt_r14_r15(out: &mut Vec<u8>, state: &VirtSpillState) {
    if let Some(h) = state.rsp_host {
        emit_mov_r15_disp32_from_gpr(out, 4 * 8, h);
        emit_mov_gpr_from_r15_disp32(out, h, crate::context::CTX_VIRT_RSP_SPILL_OFF as i32);
    }
    if let Some(h) = state.r14_host {
        emit_mov_r15_disp32_from_gpr(out, CTX_GPR_R14_OFF as i32, h);
        emit_mov_gpr_from_r15_disp32(out, h, CTX_VIRT_SPILL0_OFF as i32);
    }
    if let Some(h) = state.r15_host {
        emit_mov_r15_disp32_from_gpr(out, CTX_GPR_R15_OFF as i32, h);
        emit_mov_gpr_from_r15_disp32(out, h, CTX_VIRT_SPILL1_OFF as i32);
    }
}

fn map_reg_width(orig: Register, new_gpr: usize) -> Register {
    let (first, index) = match (orig.size(), new_gpr.checked_sub(4)) {
        (1, None) => (Register::AL, new_gpr),
        (1, Some(from_spl)) if wrong!(ByteOfAnotherRegister) => (Register::SPL, from_spl ^ 1),
        (1, Some(from_spl)) => (Register::SPL, from_spl),
        (2, _) => (Register::AX, new_gpr),
        (4, _) => (Register::EAX, new_gpr),
        (8, _) => (Register::RAX, new_gpr),
        _ => return Register::None,
    };
    register(first, index)
}

fn emit_effective_address_into_r14(code: &mut Vec<u8>, insn: &Instruction, address32: bool) {
    if insn.is_ip_rel_memory_operand() {
        emit_movabs(code, 0x49, 0xBE, insn.ip_rel_memory_address());
        emit_bit_string_word_offset(code, insn);
    } else {
        emit_movabs(code, 0x49, 0xBE, insn.memory_displacement64());
        let (base, index) = (insn.memory_base(), insn.memory_index());
        if base != Register::None {
            emit_load_addr_reg_into_rax(code, base);
            code.extend_from_slice(&[0x49, 0x01, 0xC6]);
        }
        if index != Register::None {
            emit_load_addr_reg_into_rax(code, index);
            let scale_shift: u8 = match insn.memory_index_scale() {
                2 => 1,
                4 => 2,
                8 => 3,
                _ => 0,
            };
            if scale_shift > 0 {
                code.extend_from_slice(&[0x48, 0xC1, 0xE0, scale_shift]);
            }
            code.extend_from_slice(&[0x49, 0x01, 0xC6]);
        }
        emit_bit_string_word_offset(code, insn);
    }
    if address32 {
        code.extend_from_slice(&[0x45, 0x89, 0xf6]); // wrap before segment base
    }

    let seg_disp = match insn.segment_prefix() {
        Register::FS => Some(CTX_FS_BASE_OFF as i32),
        Register::GS => Some(CTX_GS_BASE_OFF as i32),
        _ => None,
    };
    if let Some(disp) = seg_disp {
        code.extend_from_slice(&[0x4D, 0x03, 0xB7]);
        code.extend_from_slice(&disp.to_le_bytes());
    }
}

fn is_register_bit_string(insn: &Instruction) -> bool {
    insn.op0_kind() == OpKind::Memory
        && insn.op1_kind() == OpKind::Register
        && matches!(
            insn.mnemonic(),
            Mnemonic::Bt | Mnemonic::Btc | Mnemonic::Btr | Mnemonic::Bts
        )
}

fn emit_bit_string_word_offset(code: &mut Vec<u8>, insn: &Instruction) {
    if !is_register_bit_string(insn) {
        return;
    }
    emit_load_addr_reg_into_rax(code, insn.op1_register());
    let (word_shift, bit_shift) = match insn.memory_size().size() {
        2 => {
            code.extend_from_slice(&[0x48, 0x0f, 0xbf, 0xc0]); // movsx rax, ax
            (1, 4)
        }
        4 => {
            code.extend_from_slice(&[0x48, 0x63, 0xc0]); // movsxd rax, eax
            (2, 5)
        }
        _ => (3, 6),
    };
    code.extend_from_slice(&[0x48, 0xc1, 0xf8, bit_shift]); // signed word index
    code.extend_from_slice(&[0x48, 0xc1, 0xe0, word_shift]);
    code.extend_from_slice(&[0x49, 0x01, 0xc6]); // add r14, rax
}

fn emit_load_addr_reg_into_rax(code: &mut Vec<u8>, r: Register) {
    match gpr_index(r).unwrap_or(0) {
        0 => emit_mov_gpr_from_r15_disp32(code, 0, CTX_PROBE_SPILL0_OFF as i32),
        1 => emit_mov_gpr_from_r15_disp32(code, 0, CTX_PROBE_SPILL1_OFF as i32),
        4 => emit_mov_gpr_from_r15_disp32(code, 0, 4 * 8),
        14 => emit_mov_gpr_from_r15_disp32(code, 0, CTX_GPR_R14_OFF as i32),
        15 => emit_mov_gpr_from_r15_disp32(code, 0, CTX_GPR_R15_OFF as i32),
        other => {
            let rex = 0x48 | if other >= 8 { 0x04 } else { 0 };
            code.extend_from_slice(&[rex, 0x89, 0xC0 | (((other as u8) & 7) << 3)]);
        }
    }
    if r.size() == 4 {
        code.extend_from_slice(&[0x89, 0xC0]);
    }
}

fn requires_16byte_alignment(insn: &Instruction, size: u8) -> bool {
    if matches!(
        insn.mnemonic(),
        Mnemonic::Cmpxchg16b
            | Mnemonic::Movaps
            | Mnemonic::Movapd
            | Mnemonic::Movdqa
            | Mnemonic::Movntps
            | Mnemonic::Movntpd
            | Mnemonic::Movntdq
            | Mnemonic::Movntdqa
    ) {
        return true;
    }
    if size != 16
        || matches!(
            insn.mnemonic(),
            Mnemonic::Movups | Mnemonic::Movupd | Mnemonic::Movdqu | Mnemonic::Lddqu
        )
    {
        return false;
    }
    (0..insn.op_count())
        .any(|i| insn.op_kind(i) == OpKind::Register && insn.op_register(i).is_xmm())
        && matches!(insn.encoding(), iced_x86::EncodingKind::Legacy)
}

fn emit_save_flags_into_ctx(code: &mut Vec<u8>) {
    code.extend_from_slice(&[0x9F, 0x0F, 0x90, 0xC0, 0x41, 0x89, 0x87]);
    code.extend_from_slice(&(CTX_SAVED_LAHF_OFF as i32).to_le_bytes());
}

fn emit_restore_flags_and_rax_rcx(code: &mut Vec<u8>) {
    code.extend_from_slice(&[0x41, 0x8B, 0x87]);
    code.extend_from_slice(&(CTX_SAVED_LAHF_OFF as i32).to_le_bytes());
    code.extend_from_slice(&[0x04, 0x7F, 0x9E]);
    emit_mov_gpr_from_r15_disp32(code, 0, CTX_PROBE_SPILL0_OFF as i32);
    emit_mov_gpr_from_r15_disp32(code, 1, CTX_PROBE_SPILL1_OFF as i32);
}

/// The chained-entry prologue: what the dispatcher stores before it enters a
/// block, for a block entered from another block. It runs on a dispatcher
/// entry too, storing the same values. R14 is scratch and no flag changes.
fn emit_chained_entry(code: &mut Vec<u8>, start: u64, chain: &ChainEmit<'_>) {
    for (val, disp) in [
        (start, CTX_BLOCK_START_VA_OFF as i32),
        (chain.insns_ptr, CTX_ACTIVE_INSNS_PTR_OFF as i32),
        (chain.insns_len, CTX_ACTIVE_INSNS_LEN_OFF as i32),
        // Whatever exit this block takes, it is not the predecessor's.
        (0, CTX_CHAIN_SITE_OFF as i32),
    ] {
        emit_movabs(code, 0x49, 0xBE, val);
        emit_mov_r15_disp32_from_gpr(code, disp, 14);
    }
}

/// A plain exit: RIP, the exit VA and `EXIT_REASON_CONTINUE` are stored as
/// [`emit_exit_stub`] stores them. With a link word the exit then runs the
/// chain tail instead of leaving:
///
/// 1. publish the link word's address (the dispatcher links through it);
/// 2. take one block of fuel, and leave if none is left;
/// 3. leave if the vCPU's attention word is set (a kick or a latched
///    interrupt, see [`crate::apic::ApicNode`]);
/// 4. jump through the link word: to the successor's entry when linked, to
///    the exit trampoline when not.
///
/// Guest flags are live in the host's here (the successor may test what
/// this block computed), so the tail uses only `MOV`, `LEA`, `XCHG` and
/// `JRCXZ`, with guest RCX parked in R14 around the two tests.
fn emit_plain_exit(
    code: &mut Vec<u8>,
    next_rip: u64,
    insn_va: u64,
    chain: Option<&mut ChainEmit<'_>>,
) {
    let word = chain.and_then(|chain| {
        let address = chain.slots.word_address(chain.exits.next()?)?;
        Some(address as u64)
    });
    let Some(word) = word else {
        emit_exit_stub(code, next_rip, insn_va, EXIT_REASON_CONTINUE);
        return;
    };
    for (val, disp) in [
        (next_rip, CTX_RIP_OFF as i32),
        (insn_va, CTX_EXIT_INSN_VA_OFF as i32),
        (EXIT_REASON_CONTINUE, CTX_EXIT_REASON_OFF as i32),
        (word, CTX_CHAIN_SITE_OFF as i32),
    ] {
        emit_movabs(code, 0x49, 0xBE, val);
        emit_mov_r15_disp32_from_gpr(code, disp, 14);
    }
    emit_mov_gpr_from_r15_disp32(code, 14, CTX_CHAIN_FUEL_OFF as i32);
    code.extend_from_slice(&[0x4D, 0x8D, 0x76, 0xFF]); // lea r14, [r14 - 1]
    emit_mov_r15_disp32_from_gpr(code, CTX_CHAIN_FUEL_OFF as i32, 14);
    code.extend_from_slice(&[0x49, 0x87, 0xCE]); // xchg rcx, r14
    code.extend_from_slice(&[0xE3, 12]); // jrcxz stop: no fuel
    emit_mov_gpr_from_r15_disp32(code, 1, CTX_CHAIN_ATTENTION_OFF as i32);
    code.extend_from_slice(&[0x48, 0x8B, 0x09]); // mov rcx, [rcx]
    code.extend_from_slice(&[0xE3, 10]); // jrcxz go: no attention
    // stop:
    code.extend_from_slice(&[0x4C, 0x89, 0xF1]); // mov rcx, r14
    emit_jmp_r15_disp32(code, CTX_EXIT_TRAMPOLINE_FN_OFF as i32);
    // go:
    code.extend_from_slice(&[0x4C, 0x89, 0xF1]); // mov rcx, r14
    emit_mov_gpr_from_r15_disp32(code, 14, CTX_CHAIN_SITE_OFF as i32);
    code.extend_from_slice(&[0x41, 0xFF, 0x26]); // jmp [r14]
}

fn emit_exit_stub(code: &mut Vec<u8>, next_rip: u64, insn_va: u64, reason: u64) {
    for (val, disp) in [
        (next_rip, CTX_RIP_OFF as i32),
        (insn_va, CTX_EXIT_INSN_VA_OFF as i32),
        (reason, CTX_EXIT_REASON_OFF as i32),
    ] {
        emit_movabs(code, 0x49, 0xBE, val);
        emit_mov_r15_disp32_from_gpr(code, disp, 14);
    }
    emit_jmp_r15_disp32(code, CTX_EXIT_TRAMPOLINE_FN_OFF as i32);
}

fn emit_movabs(code: &mut Vec<u8>, rex: u8, op: u8, val: u64) {
    code.extend_from_slice(&[rex, op]);
    code.extend_from_slice(&val.to_le_bytes());
}

fn emit_mov_r15_disp32_from_gpr(code: &mut Vec<u8>, disp: i32, gpr: usize) {
    let rex = 0x49 | if gpr >= 8 { 0x04 } else { 0 };
    code.extend_from_slice(&[rex, 0x89, 0x87 | (((gpr as u8) & 7) << 3)]);
    code.extend_from_slice(&disp.to_le_bytes());
}

fn emit_mov_gpr_from_r15_disp32(code: &mut Vec<u8>, gpr: usize, disp: i32) {
    let rex = 0x49 | if gpr >= 8 { 0x04 } else { 0 };
    code.extend_from_slice(&[rex, 0x8B, 0x87 | (((gpr as u8) & 7) << 3)]);
    code.extend_from_slice(&disp.to_le_bytes());
}

fn emit_jmp_r15_disp32(code: &mut Vec<u8>, disp: i32) {
    code.extend_from_slice(&[0x41, 0xFF, 0xA7]);
    code.extend_from_slice(&disp.to_le_bytes());
}

fn emit_jcc_rel32(code: &mut Vec<u8>, opcode2: u8) -> usize {
    code.extend_from_slice(&[0x0F, opcode2]);
    room_for_rel32(code)
}

fn emit_lea_rcx_rip_rel(code: &mut Vec<u8>) -> usize {
    code.extend_from_slice(&[0x48, 0x8D, 0x0D]);
    room_for_rel32(code)
}

/// Four bytes that [`patch_rel32`] fills in once somebody knows where the jump goes. This is where they are.
pub(crate) fn room_for_rel32(code: &mut Vec<u8>) -> usize {
    let at = code.len();
    code.extend_from_slice(&[0; 4]);
    at
}

pub(crate) fn patch_rel32(code: &mut [u8], patch_off: usize, target_off: usize) {
    // The CPU counts from the end of the instruction.
    let next = patch_off.strict_add(4);
    let rel = (target_off as isize).strict_sub(next as isize) as i32;
    code[patch_off..next].copy_from_slice(&rel.to_le_bytes());
}
