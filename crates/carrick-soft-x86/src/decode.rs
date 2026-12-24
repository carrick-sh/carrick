//! x86_64 instruction decoder and classifier for `carrick-soft-x86`.

use carrick_wire::wrong;
use iced_x86::{
    Code, CpuidFeature, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind,
    Register,
};

use crate::cpuid::CpuidAuthority;

/// Sub-classification of control-flow terminators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CflowKind {
    DirectJump { target: u64 },
    IndirectJump,
    ConditionalBranch { target: u64, fallthrough: u64 },
    DirectCall { target: u64, return_va: u64 },
    IndirectCall { return_va: u64 },
    Return { pop_bytes: u16 },
}

/// Privileged and sensitive instructions classified as block exits (§3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SensitiveOp {
    Interrupt { vector: u8 },
    Rdpmc,
    Ldmxcsr,
    Stmxcsr,
    Iretq,
    Icebp,
    Clts,
    Invd,
    Wbinvd,
    Lmsw,
    Lldt,
    MovDr,
    Sgdt,
    Sidt,
    Sldt,
    Str,
    Smsw,
    Verr,
    Verw,
    MovSegment,
    Sysret,
    Swapgs,
    Wrmsr,
    Rdmsr,
    MovFromCr { cr: u8, gpr: usize },
    MovToCr { cr: u8, gpr: usize },
    Xsetbv,
    Lgdt,
    Lidt,
    Ltr,
    Invlpg,
    OutImm { port: u8, size: u8 },
    OutDx { size: u8 },
    InImm { port: u8, size: u8 },
    InDx { size: u8 },
    Cli,
    Sti,
    Hlt,
    Clac,
    Stac,
    Cpuid,
    Lar,
    Lsl,
    Rdtsc,
    Rdtscp,
    Xgetbv,
    Rdpkru,
    Wrpkru,
    Rdssp { reg: usize, is_64: bool },
    Fnsave,
    Fnstenv,
    Fldenv,
    Frstor,
    Fwait,
    Fxsave,
    Fxrstor,
    Xsave,
    Xsaveopt,
    Xsavec,
    Xrstor,
}

impl SensitiveOp {
    /// Returns `true` if executing this instruction at `CPL == 3` must raise `#GP(0)`.
    #[must_use]
    pub const fn is_privileged(self) -> bool {
        !matches!(
            self,
            Self::Iretq
                | Self::Icebp
                | Self::Sgdt
                | Self::Sidt
                | Self::Sldt
                | Self::Str
                | Self::Smsw
                | Self::Verr
                | Self::Verw
                | Self::MovSegment
                | Self::Interrupt { .. }
                | Self::Ldmxcsr
                | Self::Stmxcsr
                | Self::Lar
                | Self::Lsl
                | Self::Cpuid
                | Self::Rdtsc
                | Self::Rdtscp
                | Self::Xgetbv
                | Self::Rdpkru
                | Self::Wrpkru
                | Self::Rdssp { .. }
                | Self::Fnsave
                | Self::Fnstenv
                | Self::Fldenv
                | Self::Frstor
                | Self::Fwait
                | Self::Fxsave
                | Self::Fxrstor
                | Self::Xsave
                | Self::Xsaveopt
                | Self::Xsavec
                | Self::Xrstor
        )
    }
}

/// Top-level classification of a decoded x86_64 instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsnClass {
    Body,
    Syscall,
    ControlFlow(CflowKind),
    Sensitive(SensitiveOp),
    InvalidOpcode,
}

/// One decoded x86_64 instruction and its block-planning metadata.
#[derive(Clone, Debug)]
pub struct DecodedInsn {
    pub va: u64,
    pub len: usize,
    pub class: InsnClass,
    pub raw: Instruction,
    pub rip_relative_target: Option<u64>,
    pub fs_relative: bool,
    pub gs_relative: bool,
}

/// Map an `iced_x86::Register` to its 0..16 architectural GPR index.
#[must_use]
pub const fn gpr_index(reg: Register) -> Option<usize> {
    match reg {
        Register::AL | Register::AH | Register::AX | Register::EAX | Register::RAX => Some(0),
        Register::CL | Register::CH | Register::CX | Register::ECX | Register::RCX => Some(1),
        Register::DL | Register::DH | Register::DX | Register::EDX | Register::RDX => Some(2),
        Register::BL | Register::BH | Register::BX | Register::EBX | Register::RBX => Some(3),
        Register::SPL | Register::SP | Register::ESP | Register::RSP => Some(4),
        Register::BPL | Register::BP | Register::EBP | Register::RBP => Some(5),
        Register::SIL | Register::SI | Register::ESI | Register::RSI => Some(6),
        Register::DIL | Register::DI | Register::EDI | Register::RDI => Some(7),
        Register::R8L | Register::R8W | Register::R8D | Register::R8 => Some(8),
        Register::R9L | Register::R9W | Register::R9D | Register::R9 => Some(9),
        Register::R10L | Register::R10W | Register::R10D | Register::R10 => Some(10),
        Register::R11L | Register::R11W | Register::R11D | Register::R11 => Some(11),
        Register::R12L | Register::R12W | Register::R12D | Register::R12 => Some(12),
        Register::R13L | Register::R13W | Register::R13D | Register::R13 => Some(13),
        Register::R14L | Register::R14W | Register::R14D | Register::R14 => Some(14),
        Register::R15L | Register::R15W | Register::R15D | Register::R15 => Some(15),
        _ => None,
    }
}

const fn cr_number(reg: Register) -> Option<u8> {
    match reg {
        Register::CR0 => Some(0),
        Register::CR2 => Some(2),
        Register::CR3 => Some(3),
        Register::CR4 => Some(4),
        Register::CR8 => Some(8),
        _ => None,
    }
}

const fn dr_number(reg: Register) -> Option<u8> {
    match reg {
        Register::DR0 => Some(0),
        Register::DR1 => Some(1),
        Register::DR2 => Some(2),
        Register::DR3 => Some(3),
        Register::DR4 => Some(4),
        Register::DR5 => Some(5),
        Register::DR6 => Some(6),
        Register::DR7 => Some(7),
        _ => None,
    }
}

/// The register with number `index` among those that begin with `first`. If there is none, that is `Register::None`.
pub(crate) fn register(first: Register, index: usize) -> Register {
    Register::try_from((first as usize).strict_add(index)).unwrap_or(Register::None)
}

/// Detect `rdsspd r32` (`F3 0F 1E C8..CF`) and `rdsspq r64` (`F3 48/49 0F 1E C8..CF`).
fn decode_rdssp(bytes: &[u8]) -> Option<(usize, SensitiveOp)> {
    let (len, rex, modrm) = match *bytes {
        [0xF3, 0x0F, 0x1E, modrm @ 0xC8..=0xCF, ..] => (4, 0, modrm),
        [0xF3, rex @ 0x40..=0x4F, 0x0F, 0x1E, modrm @ 0xC8..=0xCF, ..] => (5, rex, modrm),
        _ => return None,
    };
    let reg = ((modrm & 0x07) as usize) | (if (rex & 0x01) != 0 { 8 } else { 0 });
    Some((
        len,
        SensitiveOp::Rdssp {
            reg,
            is_64: (rex & 0x08) != 0,
        },
    ))
}

/// Does the CPU lock the memory that this instruction changes? `XCHG` does so without the prefix as well (Intel's
/// Software Developer's Manual, volume 3A, "Software Controlled Bus Locking").
pub(crate) fn is_locked(insn: &Instruction) -> bool {
    insn.has_lock_prefix() || (insn.mnemonic() == Mnemonic::Xchg && !wrong!(XchgIsntLocked))
}

/// Decode and classify one x86_64 instruction at `va` from `bytes` (up to 15 bytes).
#[must_use]
pub fn classify(bytes: &[u8], va: u64) -> Option<DecodedInsn> {
    if bytes.is_empty() {
        return None;
    }
    if let Some((len, rdssp_op)) = decode_rdssp(bytes) {
        return Some(DecodedInsn {
            va,
            len,
            class: InsnClass::Sensitive(rdssp_op),
            raw: Instruction::default(),
            rip_relative_target: None,
            fs_relative: false,
            gs_relative: false,
        });
    }

    let insn = Decoder::with_ip(64, bytes, va, DecoderOptions::NONE).decode();
    let (len, seg) = (insn.len().max(1), insn.segment_prefix());
    if insn.is_invalid() {
        return Some(DecodedInsn {
            va,
            len,
            class: InsnClass::InvalidOpcode,
            raw: insn,
            rip_relative_target: None,
            fs_relative: false,
            gs_relative: false,
        });
    }

    let next_va = va.wrapping_add(len as u64);
    let rip_relative_target = (0..insn.op_count())
        .any(|i| insn.op_kind(i) == OpKind::Memory && insn.is_ip_rel_memory_operand())
        .then(|| insn.ip_rel_memory_address());

    Some(DecodedInsn {
        va,
        len,
        class: classify_insn(&insn, next_va),
        raw: insn,
        rip_relative_target,
        fs_relative: seg == Register::FS,
        gs_relative: seg == Register::GS,
    })
}

fn classify_insn(insn: &Instruction, next_va: u64) -> InsnClass {
    let simple = match insn.mnemonic() {
        Mnemonic::Syscall => {
            return if insn.has_lock_prefix() {
                InsnClass::InvalidOpcode
            } else {
                InsnClass::Syscall
            };
        }
        Mnemonic::Int1 => Some(SensitiveOp::Icebp),
        Mnemonic::Clts => Some(SensitiveOp::Clts),
        Mnemonic::Invd => Some(SensitiveOp::Invd),
        Mnemonic::Wbinvd => Some(SensitiveOp::Wbinvd),
        Mnemonic::Lmsw => Some(SensitiveOp::Lmsw),
        Mnemonic::Lldt => Some(SensitiveOp::Lldt),
        Mnemonic::Sgdt => Some(SensitiveOp::Sgdt),
        Mnemonic::Sidt => Some(SensitiveOp::Sidt),
        Mnemonic::Sldt => Some(SensitiveOp::Sldt),
        Mnemonic::Str => Some(SensitiveOp::Str),
        Mnemonic::Smsw => Some(SensitiveOp::Smsw),
        Mnemonic::Verr => Some(SensitiveOp::Verr),
        Mnemonic::Verw => Some(SensitiveOp::Verw),
        Mnemonic::Int3 => Some(SensitiveOp::Interrupt { vector: 3 }),
        Mnemonic::Int => Some(SensitiveOp::Interrupt {
            vector: insn.immediate8(),
        }),
        Mnemonic::Rdpmc => Some(SensitiveOp::Rdpmc),
        Mnemonic::Ldmxcsr | Mnemonic::Vldmxcsr => Some(SensitiveOp::Ldmxcsr),
        Mnemonic::Stmxcsr | Mnemonic::Vstmxcsr => Some(SensitiveOp::Stmxcsr),
        Mnemonic::Ud0 | Mnemonic::Ud1 | Mnemonic::Ud2 => return InsnClass::InvalidOpcode,
        Mnemonic::Iretq | Mnemonic::Iretd | Mnemonic::Iret => Some(SensitiveOp::Iretq),
        Mnemonic::Sysretq | Mnemonic::Sysret => Some(SensitiveOp::Sysret),
        Mnemonic::Swapgs => Some(SensitiveOp::Swapgs),
        Mnemonic::Wrmsr => Some(SensitiveOp::Wrmsr),
        Mnemonic::Rdmsr => Some(SensitiveOp::Rdmsr),
        Mnemonic::Xsetbv => Some(SensitiveOp::Xsetbv),
        Mnemonic::Lgdt => Some(SensitiveOp::Lgdt),
        Mnemonic::Lidt => Some(SensitiveOp::Lidt),
        Mnemonic::Ltr => Some(SensitiveOp::Ltr),
        Mnemonic::Invlpg => Some(SensitiveOp::Invlpg),
        Mnemonic::Cli => Some(SensitiveOp::Cli),
        Mnemonic::Sti => Some(SensitiveOp::Sti),
        Mnemonic::Hlt => Some(SensitiveOp::Hlt),
        Mnemonic::Clac => Some(SensitiveOp::Clac),
        Mnemonic::Stac => Some(SensitiveOp::Stac),
        Mnemonic::Lar => Some(SensitiveOp::Lar),
        Mnemonic::Lsl => Some(SensitiveOp::Lsl),
        Mnemonic::Cpuid => Some(SensitiveOp::Cpuid),
        Mnemonic::Rdtsc => Some(SensitiveOp::Rdtsc),
        Mnemonic::Rdtscp => Some(SensitiveOp::Rdtscp),
        Mnemonic::Xgetbv => Some(SensitiveOp::Xgetbv),
        Mnemonic::Rdpkru => Some(SensitiveOp::Rdpkru),
        Mnemonic::Wrpkru => Some(SensitiveOp::Wrpkru),
        Mnemonic::Fnsave => Some(SensitiveOp::Fnsave),
        Mnemonic::Fnstenv => Some(SensitiveOp::Fnstenv),
        Mnemonic::Fldenv => Some(SensitiveOp::Fldenv),
        Mnemonic::Frstor => Some(SensitiveOp::Frstor),
        Mnemonic::Wait => Some(SensitiveOp::Fwait),
        Mnemonic::Fxsave | Mnemonic::Fxsave64 => Some(SensitiveOp::Fxsave),
        Mnemonic::Fxrstor | Mnemonic::Fxrstor64 => Some(SensitiveOp::Fxrstor),
        Mnemonic::Xsave | Mnemonic::Xsave64 => Some(SensitiveOp::Xsave),
        Mnemonic::Xsaveopt | Mnemonic::Xsaveopt64 => Some(SensitiveOp::Xsaveopt),
        Mnemonic::Xsavec | Mnemonic::Xsavec64 => Some(SensitiveOp::Xsavec),
        Mnemonic::Xrstor | Mnemonic::Xrstor64 => Some(SensitiveOp::Xrstor),
        _ => None,
    };
    if let Some(op) = simple {
        if insn.has_lock_prefix() {
            return InsnClass::InvalidOpcode;
        }
        return InsnClass::Sensitive(op);
    }

    match insn.mnemonic() {
        Mnemonic::Out | Mnemonic::In => {
            if insn.has_lock_prefix() {
                return InsnClass::InvalidOpcode;
            }
            let (is_out, size) = match insn.code() {
                Code::Out_imm8_AL | Code::Out_DX_AL => (true, 1),
                Code::Out_imm8_AX | Code::Out_DX_AX => (true, 2),
                Code::Out_imm8_EAX | Code::Out_DX_EAX => (true, 4),
                Code::In_AL_imm8 | Code::In_AL_DX => (false, 1),
                Code::In_AX_imm8 | Code::In_AX_DX => (false, 2),
                Code::In_EAX_imm8 | Code::In_EAX_DX => (false, 4),
                _ => return InsnClass::InvalidOpcode,
            };
            let is_imm =
                insn.op0_kind() == OpKind::Immediate8 || insn.op1_kind() == OpKind::Immediate8;
            let op = match (is_out, is_imm) {
                (true, true) => SensitiveOp::OutImm {
                    port: insn.immediate8(),
                    size,
                },
                (true, false) => SensitiveOp::OutDx { size },
                (false, true) => SensitiveOp::InImm {
                    port: insn.immediate8(),
                    size,
                },
                (false, false) => SensitiveOp::InDx { size },
            };
            return InsnClass::Sensitive(op);
        }
        Mnemonic::Mov => {
            let (k0, k1, r0, r1) = (
                insn.op0_kind(),
                insn.op1_kind(),
                insn.op0_register(),
                insn.op1_register(),
            );
            if r0.is_cr() || r1.is_cr() {
                if insn.has_lock_prefix() || k0 != OpKind::Register || k1 != OpKind::Register {
                    return InsnClass::InvalidOpcode;
                }
                if let (Some(gpr), Some(cr)) = (gpr_index(r0), cr_number(r1)) {
                    return InsnClass::Sensitive(SensitiveOp::MovFromCr { cr, gpr });
                }
                if let (Some(cr), Some(gpr)) = (cr_number(r0), gpr_index(r1)) {
                    return InsnClass::Sensitive(SensitiveOp::MovToCr { cr, gpr });
                }
                return InsnClass::InvalidOpcode;
            }
            if r0.is_dr() || r1.is_dr() {
                // SDM Vol. 2B `MOV—Move to/from Debug Registers`: LOCK or REX.R=1 (DR8-DR15) raises #UD.
                if insn.has_lock_prefix() || k0 != OpKind::Register || k1 != OpKind::Register {
                    return InsnClass::InvalidOpcode;
                }
                let valid = (gpr_index(r0).is_some() && dr_number(r1).is_some())
                    || (dr_number(r0).is_some() && gpr_index(r1).is_some());
                return if valid {
                    InsnClass::Sensitive(SensitiveOp::MovDr)
                } else {
                    InsnClass::InvalidOpcode
                };
            }
            if (k0 == OpKind::Register && r0.is_segment_register())
                || (k1 == OpKind::Register && r1.is_segment_register())
            {
                if insn.has_lock_prefix() {
                    return InsnClass::InvalidOpcode;
                }
                return InsnClass::Sensitive(SensitiveOp::MovSegment);
            }
        }
        _ => {}
    }

    let target = insn.near_branch_target();
    match insn.flow_control() {
        FlowControl::Next if supported_body(insn) => InsnClass::Body,
        FlowControl::Next => InsnClass::InvalidOpcode,
        FlowControl::UnconditionalBranch if insn.is_jmp_short_or_near() => {
            InsnClass::ControlFlow(CflowKind::DirectJump { target })
        }
        FlowControl::IndirectBranch if insn.is_jmp_near_indirect() => {
            InsnClass::ControlFlow(CflowKind::IndirectJump)
        }
        FlowControl::ConditionalBranch
            if insn.is_jcc_short_or_near()
                || insn.is_jcx_short()
                || insn.is_loop()
                || insn.is_loopcc() =>
        {
            InsnClass::ControlFlow(CflowKind::ConditionalBranch {
                target,
                fallthrough: next_va,
            })
        }
        FlowControl::Call if insn.is_call_near() => InsnClass::ControlFlow(CflowKind::DirectCall {
            target,
            return_va: next_va,
        }),
        FlowControl::IndirectCall if insn.is_call_near_indirect() => {
            InsnClass::ControlFlow(CflowKind::IndirectCall { return_va: next_va })
        }
        FlowControl::Return => match insn.code() {
            Code::Retnq | Code::Retnd => InsnClass::ControlFlow(CflowKind::Return { pop_bytes: 0 }),
            Code::Retnq_imm16 | Code::Retnd_imm16 => InsnClass::ControlFlow(CflowKind::Return {
                pop_bytes: insn.immediate16(),
            }),
            _ => InsnClass::InvalidOpcode,
        },
        _ => InsnClass::InvalidOpcode,
    }
}

/// An instruction that the guest may use, by what `CPUID` tells it, and that the engine doesn't have yet.
///
/// The guest gets `#UD`, as if there were no such instruction. That looks like the program's own mistake, so this names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lacking {
    pub rip: u64,
    pub kind: Code,
}

/// Does the table promise this instruction? `UD2` and its like exist to be undefined, so nobody promises them.
pub(crate) fn is_promised(insn: &Instruction, cpuid: &dyn CpuidAuthority) -> bool {
    use CpuidFeature as F;
    if insn.is_invalid()
        || matches!(
            insn.mnemonic(),
            Mnemonic::Ud0 | Mnemonic::Ud1 | Mnemonic::Ud2
        )
    {
        return false;
    }
    let (basic, more, extended) = (
        cpuid.cpuid(1, 0),
        cpuid.cpuid(7, 0),
        cpuid.cpuid(0x8000_0001, 0),
    );
    insn.cpuid_features().iter().all(|feature| {
        let (reg, bit) = match feature {
            // Whatever has 64-bit mode has these.
            F::INTEL8086
            | F::INTEL186
            | F::INTEL286
            | F::INTEL386
            | F::INTEL486
            | F::X64
            | F::CPUID
            | F::MULTIBYTENOP
            | F::PAUSE => return true,
            F::FPU | F::FPU287 | F::FPU387 => (basic.edx, 0),
            F::TSC => (basic.edx, 4),
            F::MSR => (basic.edx, 5),
            F::CX8 => (basic.edx, 8),
            F::SEP => (basic.edx, 11),
            F::CMOV => (basic.edx, 15),
            F::CLFSH => (basic.edx, 19),
            F::MMX => (basic.edx, 23),
            F::FXSR => (basic.edx, 24),
            F::SSE => (basic.edx, 25),
            F::SSE2 => (basic.edx, 26),
            F::SSE3 => (basic.ecx, 0),
            F::PCLMULQDQ => (basic.ecx, 1),
            F::SSSE3 => (basic.ecx, 9),
            F::FMA => (basic.ecx, 12),
            F::CMPXCHG16B => (basic.ecx, 13),
            F::SSE4_1 => (basic.ecx, 19),
            F::SSE4_2 => (basic.ecx, 20),
            F::MOVBE => (basic.ecx, 22),
            F::POPCNT => (basic.ecx, 23),
            F::AES => (basic.ecx, 25),
            F::XSAVE => (basic.ecx, 26),
            F::AVX => (basic.ecx, 28),
            F::F16C => (basic.ecx, 29),
            F::FSGSBASE => (more.ebx, 0),
            F::BMI1 => (more.ebx, 3),
            F::AVX2 => (more.ebx, 5),
            F::BMI2 => (more.ebx, 8),
            F::SMAP => (more.ebx, 20),
            F::LZCNT => (extended.ecx, 5),
            F::SYSCALL => (extended.edx, 11),
            _ => return false,
        };
        reg & 1 << bit != 0
    })
}

/// All iced memory operand kinds, including the implicit string/MASKMOV forms.
#[must_use]
pub const fn is_memory_kind(kind: OpKind) -> bool {
    matches!(
        kind,
        OpKind::Memory
            | OpKind::MemorySegSI
            | OpKind::MemorySegESI
            | OpKind::MemorySegRSI
            | OpKind::MemorySegDI
            | OpKind::MemorySegEDI
            | OpKind::MemorySegRDI
            | OpKind::MemoryESDI
            | OpKind::MemoryESEDI
            | OpKind::MemoryESRDI
    )
}

/// Body admission is explicit. Checked helpers serve FP and implicit memory
/// before native copying. AVX/AVX2 VEX uses the checked vector helper.
/// No EVEX/XOP, host state, unknown
/// memory images, VSIB, or unchecked FP operations reach native execution.
/// Unsupported Level 0 instructions produce guest #UD, never a native fault.
#[rustfmt::skip]
pub(crate) fn supported_body(insn: &Instruction) -> bool {
    if crate::avx::supported(insn) || is_mmx(insn) || insn.mnemonic() == Mnemonic::Clflush { return true; }
    if insn.encoding() != iced_x86::EncodingKind::Legacy || insn.is_vsib() {
        return false;
    }
    if (0..insn.op_count()).any(|i| is_memory_kind(insn.op_kind(i)))
        && insn.mnemonic() != Mnemonic::Lea
        && !(1..=64).contains(&insn.memory_size().size())
    {
        return false;
    }
    if (0..insn.op_count()).any(|i| {
        if insn.op_kind(i) != OpKind::Register {
            return false;
        }
        let r = insn.op_register(i);
        r.is_mm() || r.is_cr() || r.is_dr() || r.is_tr()
    }) {
        return false;
    }
    // Implicit address helpers currently implement only flat 64-bit addressing.
    if (insn.is_string_instruction() || insn.mnemonic() == Mnemonic::Xlatb)
        && (matches!(insn.segment_prefix(), Register::FS | Register::GS)
            || insn.memory_base() == Register::EBX
            || insn.op_kinds().any(|k| matches!(k,
                OpKind::MemorySegESI | OpKind::MemoryESEDI)))
    {
        return false;
    }
    if matches!(insn.mnemonic(), Mnemonic::Push | Mnemonic::Pop)
        && insn.op0_register().is_segment_register()
    {
        return false;
    }
    if is_fp_arithmetic(insn) || is_x87(insn) {
        return true;
    }
    if insn.mnemonic() == Mnemonic::Cmpsd && !insn.is_string_instruction() { return false; }
    // With `66`, `ENTER` saves 16 bits. Intel's manual then sets all of RBP, and AMD's only its lower 16 bits.
    if insn.code() == Code::Enterw_imm16_imm8 { return false; }
    // `0F 18` to `0F 1F` are reserved for hints, and do nothing where nobody knows the hint. `0F 0D` is `PREFETCHW`'s, and
    // with a register AMD's CPUs refuse it.
    if insn.mnemonic() == Mnemonic::Reservednop {
        return !matches!(insn.code(),
            Code::Reservednop_rm16_r16_0F0D | Code::Reservednop_rm32_r32_0F0D | Code::Reservednop_rm64_r64_0F0D);
    }
    matches!(insn.mnemonic(),
        Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd | Mnemonic::Lea
        | Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Endbr32 | Mnemonic::Pause | Mnemonic::Add | Mnemonic::Adc | Mnemonic::Sub
        | Mnemonic::Sbb | Mnemonic::And | Mnemonic::Or | Mnemonic::Xor | Mnemonic::Not
        | Mnemonic::Neg | Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Inc | Mnemonic::Dec
        | Mnemonic::Mul | Mnemonic::Imul | Mnemonic::Div | Mnemonic::Idiv | Mnemonic::Shl
        | Mnemonic::Shr | Mnemonic::Sal | Mnemonic::Sar | Mnemonic::Rol | Mnemonic::Ror
        | Mnemonic::Rcl | Mnemonic::Rcr | Mnemonic::Shld | Mnemonic::Shrd | Mnemonic::Bswap
        | Mnemonic::Xchg | Mnemonic::Xadd | Mnemonic::Cmpxchg | Mnemonic::Cmpxchg8b | Mnemonic::Cmpxchg16b | Mnemonic::Bt
        | Mnemonic::Btc | Mnemonic::Btr | Mnemonic::Bts | Mnemonic::Bsf | Mnemonic::Bsr | Mnemonic::Tzcnt | Mnemonic::Lzcnt | Mnemonic::Popcnt | Mnemonic::Crc32
        | Mnemonic::Cbw | Mnemonic::Cwde | Mnemonic::Cdqe | Mnemonic::Cwd | Mnemonic::Cdq
        | Mnemonic::Cqo | Mnemonic::Clc | Mnemonic::Stc | Mnemonic::Cmc | Mnemonic::Cld
        | Mnemonic::Std | Mnemonic::Lahf | Mnemonic::Sahf | Mnemonic::Cmova | Mnemonic::Cmovae
        | Mnemonic::Cmovb | Mnemonic::Cmovbe | Mnemonic::Cmove | Mnemonic::Cmovg | Mnemonic::Cmovge
        | Mnemonic::Cmovl | Mnemonic::Cmovle | Mnemonic::Cmovne | Mnemonic::Cmovno
        | Mnemonic::Cmovnp | Mnemonic::Cmovns | Mnemonic::Cmovo | Mnemonic::Cmovp | Mnemonic::Cmovs
        | Mnemonic::Seta | Mnemonic::Setae | Mnemonic::Setb | Mnemonic::Setbe | Mnemonic::Sete
        | Mnemonic::Setg | Mnemonic::Setge | Mnemonic::Setl | Mnemonic::Setle | Mnemonic::Setne
        | Mnemonic::Setno | Mnemonic::Setnp | Mnemonic::Setns | Mnemonic::Seto | Mnemonic::Setp
        | Mnemonic::Sets | Mnemonic::Push | Mnemonic::Pop | Mnemonic::Pushfq | Mnemonic::Popfq
        | Mnemonic::Pushf | Mnemonic::Popf | Mnemonic::Enter | Mnemonic::Leave | Mnemonic::Xlatb
        | Mnemonic::Movsb | Mnemonic::Movsw | Mnemonic::Movsd | Mnemonic::Movsq | Mnemonic::Stosb
        | Mnemonic::Stosw | Mnemonic::Stosd | Mnemonic::Stosq | Mnemonic::Lodsb | Mnemonic::Lodsw
        | Mnemonic::Lodsd | Mnemonic::Lodsq | Mnemonic::Cmpsb | Mnemonic::Cmpsw | Mnemonic::Cmpsd
        | Mnemonic::Cmpsq | Mnemonic::Scasb | Mnemonic::Scasw | Mnemonic::Scasd | Mnemonic::Scasq
        | Mnemonic::Movaps | Mnemonic::Movapd | Mnemonic::Movups | Mnemonic::Movupd
        | Mnemonic::Movdqa | Mnemonic::Movdqu | Mnemonic::Movd | Mnemonic::Movq | Mnemonic::Movss
        | Mnemonic::Movlps | Mnemonic::Movhps | Mnemonic::Movlpd | Mnemonic::Movhpd | Mnemonic::Pand
        | Mnemonic::Pandn | Mnemonic::Por | Mnemonic::Pxor | Mnemonic::Andps | Mnemonic::Andpd
        | Mnemonic::Andnps | Mnemonic::Andnpd | Mnemonic::Orps | Mnemonic::Orpd | Mnemonic::Xorps
        | Mnemonic::Xorpd | Mnemonic::Paddb | Mnemonic::Paddw | Mnemonic::Paddd | Mnemonic::Paddq
        | Mnemonic::Psubb | Mnemonic::Psubw | Mnemonic::Psubd | Mnemonic::Psubq | Mnemonic::Pcmpeqb
        | Mnemonic::Pcmpeqw | Mnemonic::Pcmpeqd | Mnemonic::Punpcklbw | Mnemonic::Punpcklwd
        | Mnemonic::Punpckldq | Mnemonic::Punpcklqdq | Mnemonic::Pshufd | Mnemonic::Pshufhw
        | Mnemonic::Pshuflw | Mnemonic::Pshufw | Mnemonic::Pmovmskb | Mnemonic::Pinsrw | Mnemonic::Maskmovdqu
        | Mnemonic::Lfence | Mnemonic::Sfence | Mnemonic::Mfence | Mnemonic::Prefetchnta
        | Mnemonic::Prefetcht0 | Mnemonic::Prefetcht1 | Mnemonic::Prefetcht2 | Mnemonic::Prefetch | Mnemonic::Prefetchw
        | Mnemonic::Prefetchwt1
        | Mnemonic::Rdfsbase | Mnemonic::Rdgsbase | Mnemonic::Wrfsbase | Mnemonic::Wrgsbase
    )
}

/// SSE/SSE2 arithmetic whose only outputs are XMM data and MXCSR status.
/// It executes only in the checked helper with masked native exceptions.
pub(crate) fn is_fp_arithmetic(insn: &Instruction) -> bool {
    if insn.is_string_instruction() {
        return false;
    }
    let m = insn.mnemonic();
    matches!(
        m,
        Mnemonic::Cmpsd
            | Mnemonic::Cmpss
            | Mnemonic::Cmpps
            | Mnemonic::Cmppd
            | Mnemonic::Addps
            | Mnemonic::Addpd
            | Mnemonic::Addss
            | Mnemonic::Addsd
            | Mnemonic::Subps
            | Mnemonic::Subpd
            | Mnemonic::Subss
            | Mnemonic::Subsd
            | Mnemonic::Mulps
            | Mnemonic::Mulpd
            | Mnemonic::Mulss
            | Mnemonic::Mulsd
            | Mnemonic::Divps
            | Mnemonic::Divpd
            | Mnemonic::Divss
            | Mnemonic::Divsd
            | Mnemonic::Sqrtps
            | Mnemonic::Sqrtpd
            | Mnemonic::Sqrtss
            | Mnemonic::Sqrtsd
            | Mnemonic::Minps
            | Mnemonic::Minpd
            | Mnemonic::Minss
            | Mnemonic::Minsd
            | Mnemonic::Maxps
            | Mnemonic::Maxpd
            | Mnemonic::Maxss
            | Mnemonic::Maxsd
    )
}

/// x87 data/control operations served by the checked single-instruction leaf.
/// Environment images and FWAIT remain sensitive exits with their own helpers.
#[rustfmt::skip]
pub(crate) fn is_x87(insn: &Instruction) -> bool {
    matches!(insn.mnemonic(),
        Mnemonic::Fld | Mnemonic::Fst | Mnemonic::Fstp | Mnemonic::Fild
        | Mnemonic::Fist | Mnemonic::Fistp | Mnemonic::Fisttp | Mnemonic::Fbld | Mnemonic::Fbstp
        | Mnemonic::Fldcw | Mnemonic::Fnstcw | Mnemonic::Fnstsw | Mnemonic::Fnclex | Mnemonic::Fninit
        | Mnemonic::Fld1 | Mnemonic::Fldz | Mnemonic::Fldpi | Mnemonic::Fldl2e
        | Mnemonic::Fldl2t | Mnemonic::Fldlg2 | Mnemonic::Fldln2
        | Mnemonic::Fadd | Mnemonic::Faddp | Mnemonic::Fiadd
        | Mnemonic::Fsub | Mnemonic::Fsubp | Mnemonic::Fsubr | Mnemonic::Fsubrp | Mnemonic::Fisub | Mnemonic::Fisubr
        | Mnemonic::Fmul | Mnemonic::Fmulp | Mnemonic::Fimul
        | Mnemonic::Fdiv | Mnemonic::Fdivp | Mnemonic::Fdivr | Mnemonic::Fdivrp | Mnemonic::Fidiv | Mnemonic::Fidivr
        | Mnemonic::Fcom | Mnemonic::Fcomp | Mnemonic::Fcompp | Mnemonic::Ficom | Mnemonic::Ficomp
        | Mnemonic::Fucom | Mnemonic::Fucomp | Mnemonic::Fucompp
        | Mnemonic::Fcomi | Mnemonic::Fcomip | Mnemonic::Fucomi | Mnemonic::Fucomip
        | Mnemonic::Fcmovb | Mnemonic::Fcmovbe | Mnemonic::Fcmove | Mnemonic::Fcmovu
        | Mnemonic::Fcmovnb | Mnemonic::Fcmovnbe | Mnemonic::Fcmovne | Mnemonic::Fcmovnu
        | Mnemonic::Fxam | Mnemonic::Ftst | Mnemonic::Fabs | Mnemonic::Fchs
        | Mnemonic::Fxch | Mnemonic::Ffree | Mnemonic::Ffreep | Mnemonic::Fincstp | Mnemonic::Fdecstp
        | Mnemonic::Fsqrt | Mnemonic::Frndint | Mnemonic::Fscale | Mnemonic::Fxtract
        | Mnemonic::Fprem | Mnemonic::Fprem1 | Mnemonic::F2xm1 | Mnemonic::Fyl2x | Mnemonic::Fyl2xp1
        | Mnemonic::Fsin | Mnemonic::Fcos | Mnemonic::Fsincos | Mnemonic::Fptan | Mnemonic::Fpatan | Mnemonic::Fnop
    )
}

/// MMX shares the physical x87 register file, including tag transitions.
pub(crate) fn is_mmx(insn: &Instruction) -> bool {
    insn.encoding() == iced_x86::EncodingKind::Legacy
        && insn
            .op_kinds()
            .enumerate()
            .all(|(i, k)| k != OpKind::Register || insn.op_register(i as u32).is_mm())
        && (insn.mnemonic() == Mnemonic::Emms
            || (matches!(insn.mnemonic(), Mnemonic::Movq | Mnemonic::Paddb)
                && insn
                    .op_kinds()
                    .enumerate()
                    .any(|(i, k)| k == OpKind::Register && insn.op_register(i as u32).is_mm())))
}
