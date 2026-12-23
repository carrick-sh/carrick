//! SDM-accurate CPL0 privileged and system-instruction emulation for `carrick-soft-x86`.
//!
//! Covers:
//! - `MOV CR0/CR2/CR3/CR4/CR8` and `MOV DR0..DR7`
//! - `RDMSR` / `WRMSR` over [`crate::msr::MsrFile`]
//! - `LGDT`, `LIDT`, `LTR`, `LLDT` and unprivileged/UMIP queries `SGDT`, `SIDT`, `SLDT`, `STR`, `SMSW`
//! - `MOV` to and from a segment register, and what `LAR`, `LSL`, `VERR` and `VERW` say of a segment
//! - `SWAPGS`, `SYSRET` / `SYSRETQ`, `IRET` / `IRETD` / `IRETQ`
//! - `HLT`, `INVLPG`, `CLI`, `STI`, `CLAC`, `STAC`, `XSETBV`, `XGETBV`
//! - `CPUID` routed through [`crate::cpuid::CpuidAuthority`]

use carrick_wire::wrong;
use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::cflow::compute_effective_va;
use crate::context::{
    DescriptorTablePtr, SoftCpuContext, SoftSegment, X86Exception, reg, write_reg_sized,
};
use crate::cpuid::CpuidAuthority;
use crate::decode::{SensitiveOp, gpr_index};
use crate::mmu::{
    SoftAccessKind, SoftMmuMemory, check_guest_alignment, check_system_write, is_canonical_va,
    read_guest_bytes, read_system_bytes, write_guest_bytes, write_system_bytes,
};
use crate::msr::{EFER_LMA, EFER_LME, EFER_SCE, MsrCapabilities, MsrIndex};

const CR0_PE: u64 = 1 << 0;
const CR0_ET: u64 = 1 << 4;
const CR0_WP: u64 = 1 << 16;
const CR0_NW: u64 = 1 << 29;
const CR0_CD: u64 = 1 << 30;
const CR0_PG: u64 = 1 << 31;
// SDM Vol. 3A §2.5: bits [15:6], [17], and [28:19] in CR0[31:0] are reserved zero.
const CR0_WRITABLE_MASK: u64 = 0xe005_003f;

const CR4_VME: u64 = 1 << 0;
const CR4_PVI: u64 = 1 << 1;
const CR4_TSD: u64 = 1 << 2;
const CR4_DE: u64 = 1 << 3;
const CR4_PAE: u64 = 1 << 5;
const CR4_PGE: u64 = 1 << 7;
const CR4_UMIP: u64 = 1 << 11;
const CR4_LA57: u64 = 1 << 12;
const CR4_FSGSBASE: u64 = 1 << 16;
const CR4_PCIDE: u64 = 1 << 17;
const CR4_OSXSAVE: u64 = 1 << 18;
const CR4_SMEP: u64 = 1 << 20;
const CR4_SMAP: u64 = 1 << 21;
const CR4_UNSUPPORTED_MASK: u64 = (0x7 << 13) | (1 << 19) | (0x3ff << 22) | 0xffff_ffff_0000_0000;

/// What a descriptor of the system can be: a table, a task that nobody runs or that somebody runs, or a gate.
const LDT: u8 = 2;
const FREE_TSS: u8 = 0x9;
const BUSY_TSS: u8 = 0xb;
const CALL_GATE: u8 = 0xc;
/// Where the upper half of a descriptor of 16 bytes would have a type, if it were one of 8.
const UPPER_TYPE: u64 = 0x1f << 40;

const RFLAGS_ZF: u64 = 1 << 6;
const RFLAGS_IF: u64 = 1 << 9;
const RFLAGS_NT: u64 = 1 << 14;
const RFLAGS_RF: u64 = 1 << 16;
const RFLAGS_VM: u64 = 1 << 17;
const RFLAGS_AC: u64 = 1 << 18;

const DR6_FIXED_ONES: u64 = 0xffff_0ff0;
const DR6_WRITABLE_MASK: u64 = 0x0000_e00f;
const DR6_BD: u64 = 1 << 13;

const DR7_FIXED_ONES: u64 = 0x0000_0400;
const DR7_WRITABLE_MASK: u64 = 0xffff_23ff;
const DR7_GD: u64 = 1 << 13;

/// Internal step outcome returned by [`emulate_sensitive_op`].
pub(crate) enum PrivilegedOutcome {
    Continue { next_rip: u64 },
    Hlt { rip: u64, next_rip: u64 },
    Exception(X86Exception),
    Unhandled,
}

fn dr_index(r: Register) -> Option<usize> {
    match r {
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

/// Decoded GDT or LDT segment descriptor with deferred Accessed-bit (`bit 40`) writeback,
/// committed only after all instruction/gate checks succeed.
pub(crate) struct LoadedSegment {
    pub desc: u64,
    pub seg: SoftSegment,
    desc_va: u64,
    writeback_desc: Option<u64>,
}

impl LoadedSegment {
    pub(crate) fn precheck_accessed_write<M: SoftMmuMemory>(
        &self,
        ctx: &mut SoftCpuContext,
        mem: &mut M,
        va: u64,
    ) -> Result<(), X86Exception> {
        if self.writeback_desc.is_some() {
            check_system_write(ctx, mem, self.desc_va, 8).map_err(|fault| fault.exception(va))?;
        }
        Ok(())
    }

    pub(crate) fn commit_accessed_write<M: SoftMmuMemory>(
        &self,
        ctx: &mut SoftCpuContext,
        mem: &mut M,
        va: u64,
    ) -> Result<(), X86Exception> {
        if let Some(accessed) = self.writeback_desc {
            write_system_bytes(ctx, mem, self.desc_va, &accessed.to_le_bytes())
                .map_err(|fault| fault.exception(va))?;
        }
        Ok(())
    }
}

/// Where the descriptor of `sel` begins, if its table has `len` bytes there: the GDT, or the LDT if there is one.
fn descriptor_at(ctx: &SoftCpuContext, sel: u16, len: u64) -> Option<u64> {
    let (base, limit) = match sel & 4 {
        0 => (ctx.gdtr.base, u32::from(ctx.gdtr.limit)),
        _ if ctx.ldtr.is_unusable() => return None,
        _ => (ctx.ldtr.base, ctx.ldtr.limit),
    };
    let (offset, last) = (u64::from(sel & !7), len - 1);
    let at = base.wrapping_add(offset);
    let inside = offset + last <= u64::from(limit);
    (inside && is_canonical_va(at) && is_canonical_va(at.wrapping_add(last))).then_some(at)
}

/// The byte that the segment ends with.
fn descriptor_limit(desc: u64) -> u32 {
    let limit = ((desc & 0xffff) | ((desc >> 48) & 0xf) << 16) as u32;
    if desc & 1 << 55 != 0 {
        limit << 12 | 0xfff
    } else {
        limit
    }
}

/// What a register keeps of the descriptor `desc`. The base has 32 bits here, and 64 in the longer ones of a system.
fn segment_of(sel: u16, desc: u64) -> SoftSegment {
    SoftSegment {
        selector: sel,
        base: ((desc >> 16) & 0xff_ffff) | ((desc >> 56) << 24),
        limit: descriptor_limit(desc),
        ar: ((desc >> 40) & 0xf0ff) as u32,
    }
}

/// Read an 8-byte non-system descriptor from the table that `sel` names, staging its
/// architectural Accessed bit (`bit 40`) without mutating memory until commit.
pub(crate) fn load_segment_descriptor<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    sel: u16,
    sel_err: u32,
) -> Result<LoadedSegment, X86Exception> {
    let Some(desc_va) = descriptor_at(ctx, sel, 8) else {
        return Err(X86Exception::general_protection(va, sel_err));
    };
    let mut raw_bytes = [0u8; 8];
    read_system_bytes(ctx, mem, desc_va, &mut raw_bytes).map_err(|fault| fault.exception(va))?;
    let desc = u64::from_le_bytes(raw_bytes);
    let s = ((desc >> 44) & 1) != 0;
    let p = ((desc >> 47) & 1) != 0;
    let writeback_desc = (s && p && (desc & (1 << 40)) == 0).then_some(desc | (1 << 40));
    let final_desc = writeback_desc.unwrap_or(desc);
    Ok(LoadedSegment {
        desc: final_desc,
        seg: segment_of(sel, final_desc),
        desc_va,
        writeback_desc,
    })
}

/// Emulate CPL0 privileged and system instructions on `ctx` before falling back to host exit.
pub(crate) fn emulate_sensitive_op<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    cpuid: &dyn CpuidAuthority,
    va: u64,
    resume: u64,
    op: SensitiveOp,
    raw: &Instruction,
    mem: &mut M,
) -> PrivilegedOutcome {
    let res = match op {
        SensitiveOp::MovFromCr { cr, gpr } => emulate_mov_from_cr(ctx, va, resume, cr, gpr),
        SensitiveOp::MovToCr { cr, gpr } => emulate_mov_to_cr(ctx, cpuid, va, resume, cr, gpr),
        SensitiveOp::MovDr => emulate_mov_dr(ctx, va, resume, raw),
        SensitiveOp::Rdmsr => emulate_rdmsr(ctx, cpuid, va, resume),
        SensitiveOp::Wrmsr => emulate_wrmsr(ctx, cpuid, va, resume),
        SensitiveOp::Rdtsc => emulate_rdtsc(ctx, cpuid, va, resume),
        SensitiveOp::Lgdt => emulate_lgdt_lidt(ctx, mem, va, resume, raw, true),
        SensitiveOp::Lidt => emulate_lgdt_lidt(ctx, mem, va, resume, raw, false),
        SensitiveOp::Sgdt => emulate_sgdt_sidt(ctx, mem, va, resume, raw, true),
        SensitiveOp::Sidt => emulate_sgdt_sidt(ctx, mem, va, resume, raw, false),
        SensitiveOp::Sldt => emulate_sldt_str(ctx, mem, va, resume, raw, true),
        SensitiveOp::Str => emulate_sldt_str(ctx, mem, va, resume, raw, false),
        SensitiveOp::MovSegment => emulate_mov_segment(ctx, mem, va, resume, raw),
        SensitiveOp::Lar | SensitiveOp::Lsl | SensitiveOp::Verr | SensitiveOp::Verw => {
            emulate_ask_segment(ctx, mem, va, resume, op, raw)
        }
        SensitiveOp::Smsw => emulate_smsw(ctx, mem, va, resume, raw),
        SensitiveOp::Ltr => emulate_ltr(ctx, mem, va, resume, raw),
        SensitiveOp::Lldt => emulate_lldt(ctx, mem, va, resume, raw),
        SensitiveOp::Swapgs => emulate_swapgs(ctx, va, resume),
        SensitiveOp::Sysret => emulate_sysret(ctx, va, raw),
        SensitiveOp::Iretq => emulate_iret(ctx, mem, va, raw),
        SensitiveOp::Hlt => {
            if ctx.cpl != 0 {
                return PrivilegedOutcome::Exception(X86Exception::general_protection(va, 0));
            }
            ctx.interrupt_shadow = false;
            ctx.halted = true;
            ctx.halted_rip = va;
            ctx.rip = resume;
            return PrivilegedOutcome::Hlt {
                rip: va,
                next_rip: resume,
            };
        }
        SensitiveOp::Invlpg => emulate_invlpg(ctx, va, resume, raw),
        SensitiveOp::Cpuid => emulate_cpuid(ctx, cpuid, resume),
        SensitiveOp::Cli => emulate_cli_sti(ctx, va, resume, false),
        SensitiveOp::Sti => emulate_cli_sti(ctx, va, resume, true),
        SensitiveOp::Clts => {
            if ctx.cpl != 0 {
                Err(X86Exception::general_protection(va, 0))
            } else {
                ctx.cr0 &= !(1 << 3);
                ctx.rip = resume;
                Ok(resume)
            }
        }
        SensitiveOp::Clac => emulate_clac_stac(ctx, cpuid, va, resume, raw, false),
        SensitiveOp::Stac => emulate_clac_stac(ctx, cpuid, va, resume, raw, true),
        SensitiveOp::Xgetbv => emulate_xgetbv(ctx, va, resume),
        SensitiveOp::Xsetbv => emulate_xsetbv(ctx, cpuid, va, resume),
        _ => return PrivilegedOutcome::Unhandled,
    };

    match res {
        Ok(next_rip) => PrivilegedOutcome::Continue { next_rip },
        Err(exc) => PrivilegedOutcome::Exception(exc),
    }
}

fn emulate_mov_from_cr(
    ctx: &mut SoftCpuContext,
    va: u64,
    resume: u64,
    cr: u8,
    gpr: usize,
) -> Result<u64, X86Exception> {
    if ctx.cpl != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    let val = match cr {
        0 => ctx.cr0,
        2 => ctx.cr2,
        3 => ctx.cr3,
        4 => ctx.cr4,
        8 => u64::from(ctx.lapic.cr8()),
        _ => return Err(X86Exception::invalid_opcode(va)),
    };
    if gpr >= ctx.gpr.len() {
        return Err(X86Exception::invalid_opcode(va));
    }
    ctx.gpr[gpr] = val;
    ctx.rip = resume;
    Ok(resume)
}

fn emulate_mov_to_cr(
    ctx: &mut SoftCpuContext,
    cpuid: &dyn CpuidAuthority,
    va: u64,
    resume: u64,
    cr: u8,
    gpr: usize,
) -> Result<u64, X86Exception> {
    if ctx.cpl != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    if gpr >= ctx.gpr.len() {
        return Err(X86Exception::invalid_opcode(va));
    }
    let val = ctx.gpr[gpr];
    match cr {
        0 => {
            if (val >> 32) != 0 {
                return Err(X86Exception::general_protection(va, 0));
            }
            let pe = (val & CR0_PE) != 0;
            let pg = (val & CR0_PG) != 0;
            let nw = (val & CR0_NW) != 0;
            let cd = (val & CR0_CD) != 0;
            if (pg && !pe) || (nw && !cd) {
                return Err(X86Exception::general_protection(va, 0));
            }
            let efer = ctx.efer();
            let long_mode_active = (efer & EFER_LMA) != 0;
            if pg && (efer & EFER_LME) != 0 && (ctx.cr4 & CR4_PAE) == 0 {
                return Err(X86Exception::general_protection(va, 0));
            }
            if !pg && ((long_mode_active && ctx.cs.is_64bit_code()) || (ctx.cr4 & CR4_PCIDE) != 0) {
                return Err(X86Exception::general_protection(va, 0));
            }
            if !pe && long_mode_active {
                return Err(X86Exception::general_protection(va, 0));
            }
            let next = (val & CR0_WRITABLE_MASK) | CR0_ET;
            let tlb_sensitive = CR0_PG | CR0_WP | CR0_NW | CR0_CD;
            let flush = (ctx.cr0 & tlb_sensitive) != (next & tlb_sensitive);
            ctx.cr0 = next;
            ctx.sync_efer_lma();
            ctx.sync_tlb_tag_bits();
            if flush {
                ctx.flush_tlb();
            }
        }
        2 => {
            ctx.cr2 = val;
        }
        3 => {
            let max_phy = cpuid.max_phy_addr();
            let phy_limit = if max_phy >= 64 {
                u64::MAX
            } else {
                (1u64 << max_phy) - 1
            };
            ctx.walker.set_max_phy_addr(max_phy);
            let pcide = (ctx.cr4 & CR4_PCIDE) != 0;
            let pge = (ctx.cr4 & CR4_PGE) != 0;
            let no_flush = pcide && (val & (1 << 63)) != 0;
            let clean = if pcide { val & !(1 << 63) } else { val };
            if (clean & !phy_limit) != 0 {
                return Err(X86Exception::general_protection(va, 0));
            }
            ctx.cr3 = clean;
            if pcide {
                ctx.select_tlb_regime(no_flush, pge);
            } else if pge {
                ctx.flush_tlb_non_global();
            } else {
                ctx.flush_tlb();
            }
        }
        4 => {
            if (val & CR4_UNSUPPORTED_MASK) != 0 {
                return Err(X86Exception::general_protection(va, 0));
            }
            let long_mode_active = (ctx.efer() & EFER_LMA) != 0;
            // SDM Vol. 3A §4.1.1: clearing CR4.PAE or toggling CR4.LA57 while EFER.LMA=1 raises #GP(0).
            if long_mode_active
                && ((val & CR4_PAE) == 0 || (val & CR4_LA57) != (ctx.cr4 & CR4_LA57))
            {
                return Err(X86Exception::general_protection(va, 0));
            }
            if !long_mode_active && (val & CR4_LA57) != 0 {
                return Err(X86Exception::general_protection(va, 0));
            }
            for (bit, supported) in [
                (CR4_VME, cpuid.supports_vme()),
                (CR4_PVI, cpuid.supports_vme()),
                (CR4_UMIP, cpuid.supports_umip()),
                (CR4_FSGSBASE, cpuid.supports_fsgsbase()),
                (CR4_OSXSAVE, cpuid.supports_xsave()),
                (CR4_SMEP, cpuid.supports_smep()),
                (CR4_SMAP, cpuid.supports_smap()),
            ] {
                if (val & bit) != 0 && !supported {
                    return Err(X86Exception::general_protection(va, 0));
                }
            }
            // SDM Vol. 3A §4.10.1: 0->1 transition of CR4.PCIDE requires LMA=1 and CR3[11:0] == 0.
            if (val & CR4_PCIDE) != 0
                && (!cpuid.supports_pcid()
                    || !long_mode_active
                    || ((ctx.cr4 & CR4_PCIDE) == 0 && (ctx.cr3 & 0xfff) != 0))
            {
                return Err(X86Exception::general_protection(va, 0));
            }
            let tlb_sensitive = CR4_PAE | CR4_PGE | CR4_PCIDE | CR4_SMEP | CR4_SMAP;
            let flush = (ctx.cr4 & tlb_sensitive) != (val & tlb_sensitive);
            ctx.cr4 = val;
            ctx.sync_tlb_tag_bits();
            if flush {
                ctx.flush_tlb();
            }
        }
        8 => {
            if (val & !0xf) != 0 {
                return Err(X86Exception::general_protection(va, 0));
            }
            ctx.set_cr8(val);
        }
        _ => return Err(X86Exception::invalid_opcode(va)),
    }
    ctx.rip = resume;
    Ok(resume)
}

fn emulate_mov_dr(
    ctx: &mut SoftCpuContext,
    va: u64,
    resume: u64,
    raw: &Instruction,
) -> Result<u64, X86Exception> {
    let r0 = raw.op0_register();
    let r1 = raw.op1_register();
    let (is_write, raw_dr, gpr) = if let (Some(dr), Some(gpr)) = (dr_index(r0), gpr_index(r1)) {
        (true, dr, gpr)
    } else if let (Some(gpr), Some(dr)) = (gpr_index(r0), dr_index(r1)) {
        (false, dr, gpr)
    } else {
        return Err(X86Exception::invalid_opcode(va));
    };

    // SDM Vol. 2B `MOV—Move to/from Debug Registers`:
    // 1. CR4.DE == 1 with DR4/DR5 -> #UD (evaluated before CPL check in SDM Operation).
    if (ctx.cr4 & CR4_DE) != 0 && matches!(raw_dr, 4 | 5) {
        return Err(X86Exception::invalid_opcode(va));
    }
    // 2. CPL != 0 -> #GP(0).
    if ctx.cpl != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    // 3. DR7.GD == 1 -> set DR6.BD, clear DR7.GD, raise #DB.
    if (ctx.dr[7] & DR7_GD) != 0 {
        ctx.dr[6] |= DR6_BD;
        ctx.dr[7] &= !DR7_GD;
        ctx.debug_register_fault = true;
        return Err(X86Exception::debug(va));
    }

    let eff_dr = match raw_dr {
        4 => 6,
        5 => 7,
        other => other,
    };

    if is_write {
        let val = ctx.gpr[gpr];
        match eff_dr {
            0..=3 => {
                ctx.dr[eff_dr] = val;
            }
            6 => {
                if (val >> 32) != 0 {
                    return Err(X86Exception::general_protection(va, 0));
                }
                ctx.dr[6] = (val & DR6_WRITABLE_MASK) | DR6_FIXED_ONES;
            }
            7 => {
                if (val >> 32) != 0 {
                    return Err(X86Exception::general_protection(va, 0));
                }
                // SDM Vol. 3B §17.2.4 defines R/Wn and LENn. This lane
                // implements only one-byte instruction breakpoints. Refuse all
                // other configurations with #GP(0), including disabled slots,
                // so a later enable cannot silently arm an ignored condition.
                if val & 0xffff_0000 != 0 {
                    return Err(X86Exception::general_protection(va, 0));
                }
                ctx.dr[7] = (val & DR7_WRITABLE_MASK) | DR7_FIXED_ONES;
            }
            _ => return Err(X86Exception::invalid_opcode(va)),
        }
    } else {
        ctx.gpr[gpr] = ctx.dr[eff_dr];
    }
    ctx.rip = resume;
    Ok(resume)
}

fn emulate_rdmsr(
    ctx: &mut SoftCpuContext,
    cpuid: &dyn CpuidAuthority,
    va: u64,
    resume: u64,
) -> Result<u64, X86Exception> {
    if ctx.cpl != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    let index = MsrIndex::new(ctx.gpr[reg::RCX] as u32);
    let caps = MsrCapabilities::from_cpuid(cpuid);
    let val = ctx
        .msrs()
        .read(index, caps)
        .map_err(|_| X86Exception::general_protection(va, 0))?;
    ctx.gpr[reg::RAX] = val & 0xffff_ffff;
    ctx.gpr[reg::RDX] = val >> 32;
    ctx.rip = resume;
    Ok(resume)
}

fn emulate_wrmsr(
    ctx: &mut SoftCpuContext,
    cpuid: &dyn CpuidAuthority,
    va: u64,
    resume: u64,
) -> Result<u64, X86Exception> {
    if ctx.cpl != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    let index = MsrIndex::new(ctx.gpr[reg::RCX] as u32);
    let val = ((ctx.gpr[reg::RDX] & 0xffff_ffff) << 32) | (ctx.gpr[reg::RAX] & 0xffff_ffff);
    let caps = MsrCapabilities::from_cpuid(cpuid);
    ctx.write_msr(index, val, caps)
        .map_err(|_| X86Exception::general_protection(va, 0))?;
    ctx.rip = resume;
    Ok(resume)
}

fn emulate_rdtsc(
    ctx: &mut SoftCpuContext,
    cpuid: &dyn CpuidAuthority,
    va: u64,
    resume: u64,
) -> Result<u64, X86Exception> {
    if ctx.cpl != 0 && (ctx.cr4 & CR4_TSD) != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    let tsc = ctx.msrs().read_tsc(cpuid.tsc_hz());
    ctx.gpr[reg::RAX] = tsc & 0xffff_ffff;
    ctx.gpr[reg::RDX] = tsc >> 32;
    ctx.rip = resume;
    Ok(resume)
}

fn emulate_lgdt_lidt<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    resume: u64,
    raw: &Instruction,
    is_gdt: bool,
) -> Result<u64, X86Exception> {
    if raw.op0_kind() != OpKind::Memory {
        return Err(X86Exception::invalid_opcode(va));
    }
    if ctx.cpl != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    let ea = compute_effective_va(raw, ctx);
    if !is_canonical_va(ea) || !is_canonical_va(ea.wrapping_add(9)) {
        return Err(X86Exception::general_protection(va, 0));
    }
    let mut buf = [0u8; 10];
    read_guest_bytes(ctx, mem, ea, &mut buf, SoftAccessKind::Read)
        .map_err(|fault| fault.exception(va))?;
    let [l0, l1, b @ ..] = buf;
    let (limit, base) = (u16::from_le_bytes([l0, l1]), u64::from_le_bytes(b));
    if !is_canonical_va(base) {
        return Err(X86Exception::general_protection(va, 0));
    }
    let ptr = DescriptorTablePtr::new(limit, base);
    if is_gdt {
        ctx.gdtr = ptr;
    } else {
        ctx.idtr = ptr;
    }
    ctx.rip = resume;
    Ok(resume)
}

fn emulate_sgdt_sidt<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    resume: u64,
    raw: &Instruction,
    is_gdt: bool,
) -> Result<u64, X86Exception> {
    if raw.op0_kind() != OpKind::Memory {
        return Err(X86Exception::invalid_opcode(va));
    }
    if ctx.cpl != 0 && (ctx.cr4 & CR4_UMIP) != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    let ea = compute_effective_va(raw, ctx);
    if !is_canonical_va(ea) || !is_canonical_va(ea.wrapping_add(9)) {
        return Err(X86Exception::general_protection(va, 0));
    }
    let dt = if is_gdt { ctx.gdtr } else { ctx.idtr };
    let mut buf = [0u8; 10];
    buf[0..2].copy_from_slice(&dt.limit.to_le_bytes());
    buf[2..10].copy_from_slice(&dt.base.to_le_bytes());
    write_guest_bytes(ctx, mem, ea, &buf).map_err(|fault| fault.exception(va))?;
    ctx.rip = resume;
    Ok(resume)
}

fn emulate_sldt_str<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    resume: u64,
    raw: &Instruction,
    is_ldt: bool,
) -> Result<u64, X86Exception> {
    if ctx.cpl != 0 && (ctx.cr4 & CR4_UMIP) != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    let sel = if is_ldt {
        ctx.ldtr.selector
    } else {
        ctx.tr.selector
    };
    write_selector(ctx, mem, va, raw, sel)?;
    ctx.rip = resume;
    Ok(resume)
}

/// Writes a selector to the first operand: 16 bits in memory, or a register of any size, which has zeros above them.
fn write_selector<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    raw: &Instruction,
    sel: u16,
) -> Result<(), X86Exception> {
    if raw.op0_kind() == OpKind::Register {
        let r = raw.op0_register();
        let idx = gpr_index(r).ok_or_else(|| X86Exception::invalid_opcode(va))?;
        let above = if r.size() == 2 {
            ctx.gpr[idx] & !0xffff
        } else {
            0
        };
        ctx.gpr[idx] = above | u64::from(sel);
        return Ok(());
    }
    let ea = selector_in_memory(ctx, mem, va, raw, SoftAccessKind::Write)?;
    write_guest_bytes(ctx, mem, ea, &sel.to_le_bytes()).map_err(|fault| fault.exception(va))
}

/// Reads a selector from this operand: 16 bits, wherever it is.
fn read_selector<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    raw: &Instruction,
    operand: u32,
) -> Result<u16, X86Exception> {
    if raw.op_kind(operand) == OpKind::Register {
        let r = raw.op_register(operand);
        let idx = gpr_index(r).ok_or_else(|| X86Exception::invalid_opcode(va))?;
        return Ok(ctx.gpr[idx] as u16);
    }
    let ea = selector_in_memory(ctx, mem, va, raw, SoftAccessKind::Read)?;
    let mut bytes = [0u8; 2];
    read_guest_bytes(ctx, mem, ea, &mut bytes, SoftAccessKind::Read)
        .map_err(|fault| fault.exception(va))?;
    Ok(u16::from_le_bytes(bytes))
}

fn selector_in_memory<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    raw: &Instruction,
    access: SoftAccessKind,
) -> Result<u64, X86Exception> {
    let ea = compute_effective_va(raw, ctx);
    if !is_canonical_va(ea) || !is_canonical_va(ea.wrapping_add(1)) {
        return Err(X86Exception::general_protection(va, 0));
    }
    check_guest_alignment(ctx, mem, ea, 2, 2, access, va)?;
    Ok(ea)
}

/// May somebody at `cpl` use a segment through a selector with this `rpl`? Everybody may run conforming code.
fn is_visible(desc: u64, cpl: u8, rpl: u8) -> bool {
    let is_conforming_code = (desc >> 42) & 7 == 7;
    is_conforming_code || (desc >> 45) as u8 & 3 >= cpl.max(rpl)
}
/// Not one that the system keeps for itself: a table, a task or a gate.
fn is_code_or_data(desc: u64) -> bool {
    desc & 1 << 44 != 0
}
fn is_writable_data(desc: u64) -> bool {
    is_code_or_data(desc) && (desc >> 40) & 0b1010 == 0b0010
}
/// Data always is.
fn is_readable(desc: u64) -> bool {
    is_code_or_data(desc) && (desc >> 40) & 0b1010 != 0b1000
}

/// Intel's Software Developer's Manual, volume 2B, `MOV`. In 64-bit mode a stack segment may be null outside of ring 3.
fn emulate_mov_segment<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    resume: u64,
    raw: &Instruction,
) -> Result<u64, X86Exception> {
    let from = raw.op1_register();
    if from.is_segment_register() {
        let sel = match from {
            Register::ES => ctx.es,
            Register::CS => ctx.cs,
            Register::SS => ctx.ss,
            Register::DS => ctx.ds,
            Register::FS => ctx.fs,
            _ => ctx.gs,
        }
        .selector;
        write_selector(ctx, mem, va, raw, sel)?;
        ctx.rip = resume;
        return Ok(resume);
    }
    let to = raw.op0_register();
    if to == Register::CS {
        return Err(X86Exception::invalid_opcode(va));
    }
    let sel = read_selector(ctx, mem, va, raw, 1)?;
    let (err, rpl) = (u32::from(sel & !3), (sel & 3) as u8);
    let seg = if err == 0 {
        if to == Register::SS && (ctx.cpl == 3 || rpl != ctx.cpl) {
            return Err(X86Exception::general_protection(va, 0));
        }
        SoftSegment {
            selector: sel,
            ..SoftSegment::null_stack(rpl)
        }
    } else {
        let loaded = load_segment_descriptor(ctx, mem, va, sel, err)?;
        let desc = loaded.desc;
        let fits = if to == Register::SS {
            rpl == ctx.cpl && (desc >> 45) as u8 & 3 == ctx.cpl && is_writable_data(desc)
        } else {
            is_readable(desc) && is_visible(desc, ctx.cpl, rpl)
        };
        if !fits {
            return Err(X86Exception::general_protection(va, err));
        }
        if desc & 1 << 47 == 0 {
            return Err(match to {
                Register::SS => X86Exception::stack_segment_fault(va, err),
                _ => X86Exception::segment_not_present(va, err),
            });
        }
        loaded.commit_accessed_write(ctx, mem, va)?;
        loaded.seg
    };
    // A base from a descriptor has 32 bits, so there is always such an address.
    let no_such_address = |_| X86Exception::general_protection(va, 0);
    match to {
        Register::ES => ctx.es = seg,
        Register::SS => {
            ctx.ss = seg;
            // The next instruction loads RSP, and nothing comes between the two.
            ctx.interrupt_shadow = true;
        }
        Register::DS => ctx.ds = seg,
        Register::FS => {
            ctx.set_fs_base(seg.base).map_err(no_such_address)?;
            ctx.fs = seg;
        }
        _ => {
            ctx.set_gs_base(seg.base).map_err(no_such_address)?;
            ctx.gs = seg;
        }
    }
    ctx.rip = resume;
    Ok(resume)
}

/// `LAR`, `LSL`, `VERR` and `VERW`. ZF says whether there was an answer. A selector that names nothing is no fault.
fn emulate_ask_segment<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    resume: u64,
    op: SensitiveOp,
    raw: &Instruction,
) -> Result<u64, X86Exception> {
    let has_result = matches!(op, SensitiveOp::Lar | SensitiveOp::Lsl);
    let sel = read_selector(ctx, mem, va, raw, u32::from(has_result))?;
    let mut half = |ctx: &mut SoftCpuContext, at: Option<u64>| {
        let mut bytes = [0u8; 8];
        if let Some(at) = at {
            read_system_bytes(ctx, mem, at, &mut bytes).map_err(|fault| fault.exception(va))?;
        }
        Ok(u64::from_le_bytes(bytes))
    };
    // Where there is none it's 0, and that has no type.
    let at = descriptor_at(ctx, sel, 8).filter(|_| sel & !3 != 0);
    let desc = half(ctx, at)?;
    let kind = (desc >> 40) as u8 & 0xf;
    let answer = match op {
        _ if !is_visible(desc, ctx.cpl, (sel & 3) as u8) => None,
        SensitiveOp::Lar => {
            let known = matches!(kind, LDT | FREE_TSS | BUSY_TSS | CALL_GATE);
            // The manual leaves bits 16 to 19 open. Real CPUs show those of the limit.
            (known || is_code_or_data(desc)).then_some((desc >> 32) as u32 & 0xff_ff00)
        }
        SensitiveOp::Lsl if is_code_or_data(desc) => Some(descriptor_limit(desc)),
        SensitiveOp::Lsl if matches!(kind, LDT | FREE_TSS | BUSY_TSS) => {
            // It has 16 bytes, and a type in its upper half must be 0.
            let above = descriptor_at(ctx, sel, 16).map(|at| at.wrapping_add(8));
            let whole = above.is_some() && half(ctx, above)? & UPPER_TYPE == 0;
            whole.then_some(descriptor_limit(desc))
        }
        SensitiveOp::Verr => is_readable(desc).then_some(0),
        SensitiveOp::Verw => is_writable_data(desc).then_some(0),
        _ => None,
    };
    if let Some(answer) = answer.filter(|_| has_result) {
        write_reg_sized(ctx, raw.op0_register(), u64::from(answer));
    }
    ctx.rflags = ctx.rflags & !RFLAGS_ZF | u64::from(answer.is_some()) << 6;
    ctx.rip = resume;
    Ok(resume)
}

fn emulate_smsw<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    resume: u64,
    raw: &Instruction,
) -> Result<u64, X86Exception> {
    if ctx.cpl != 0 && (ctx.cr4 & CR4_UMIP) != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    match raw.op0_kind() {
        OpKind::Register => {
            let r = raw.op0_register();
            let idx = gpr_index(r).ok_or_else(|| X86Exception::invalid_opcode(va))?;
            match r.size() {
                2 => ctx.gpr[idx] = (ctx.gpr[idx] & !0xffff) | (ctx.cr0 & 0xffff),
                4 => ctx.gpr[idx] = ctx.cr0 & 0xffff_ffff,
                _ => ctx.gpr[idx] = ctx.cr0,
            }
        }
        OpKind::Memory => {
            let ea = compute_effective_va(raw, ctx);
            if !is_canonical_va(ea) || !is_canonical_va(ea.wrapping_add(1)) {
                return Err(X86Exception::general_protection(va, 0));
            }
            check_guest_alignment(ctx, mem, ea, 2, 2, SoftAccessKind::Write, va)?;
            let word = (ctx.cr0 as u16).to_le_bytes();
            write_guest_bytes(ctx, mem, ea, &word).map_err(|fault| fault.exception(va))?;
        }
        _ => return Err(X86Exception::invalid_opcode(va)),
    }
    ctx.rip = resume;
    Ok(resume)
}

/// What `sel` names in the GDT, if it's a present table or task of this `kind`, and where that lies. It has 16 bytes, and
/// its limit must be at `least` this.
fn load_system_descriptor<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    sel: u16,
    kind: u8,
    least: u32,
) -> Result<(u64, u64, SoftSegment), X86Exception> {
    let wrong = X86Exception::general_protection(va, u32::from(sel & !3));
    let desc_va = match sel & 4 {
        0 => descriptor_at(ctx, sel, 16).ok_or(wrong)?,
        _ => return Err(wrong),
    };
    let mut desc_bytes = [0u8; 16];
    read_system_bytes(ctx, mem, desc_va, &mut desc_bytes).map_err(|fault| fault.exception(va))?;
    let [l0, l1, l2, l3, l4, l5, l6, l7, h @ ..] = desc_bytes;
    let low = u64::from_le_bytes([l0, l1, l2, l3, l4, l5, l6, l7]);
    let high = u64::from_le_bytes(h);
    let mut seg = segment_of(sel, low);
    seg.base |= high << 32;
    if is_code_or_data(low)
        || (low >> 40) as u8 & 0xf != kind
        || high & UPPER_TYPE != 0
        || seg.limit < least
        || !is_canonical_va(seg.base)
    {
        return Err(wrong);
    }
    if low & 1 << 47 == 0 {
        return Err(X86Exception::segment_not_present(va, u32::from(sel & !3)));
    }
    Ok((desc_va, low, seg))
}

/// Intel's Software Developer's Manual, volume 2A, `LLDT`. A null selector says that there is no LDT.
fn emulate_lldt<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    resume: u64,
    raw: &Instruction,
) -> Result<u64, X86Exception> {
    if ctx.cpl != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    let sel = read_selector(ctx, mem, va, raw, 0)?;
    ctx.ldtr = if sel & !3 == 0 {
        SoftSegment {
            selector: sel,
            ..SoftSegment::unusable()
        }
    } else {
        load_system_descriptor(ctx, mem, va, sel, LDT, 0)?.2
    };
    ctx.rip = resume;
    Ok(resume)
}

fn emulate_ltr<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    resume: u64,
    raw: &Instruction,
) -> Result<u64, X86Exception> {
    if ctx.cpl != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    let sel = read_selector(ctx, mem, va, raw, 0)?;
    // SDM Vol. 2A `LTR`: only Index=0 && TI=0 (`0x0000..=0x0003`) is a null selector (#GP(0));
    // TI=1 (LDT, including `0x0004`) raises #GP(selector & 0xfffc).
    if sel & !3 == 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    // SDM Vol. 3A §7.2.2/§7.2.3: a 64-bit TSS has at least 104 bytes.
    let (desc_va, low, mut seg) = load_system_descriptor(ctx, mem, va, sel, FREE_TSS, 0x67)?;
    // Mark TSS descriptor busy (Type 0x9 -> 0xb) in GDT.
    let busy = low | 0x2 << 40;
    write_system_bytes(ctx, mem, desc_va, &busy.to_le_bytes())
        .map_err(|fault| fault.exception(va))?;
    seg.ar |= 0x2;
    ctx.tr = seg;
    ctx.rip = resume;
    Ok(resume)
}

fn emulate_swapgs(ctx: &mut SoftCpuContext, va: u64, resume: u64) -> Result<u64, X86Exception> {
    if ctx.cpl != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    ctx.swapgs();
    ctx.rip = resume;
    Ok(resume)
}

fn emulate_sysret(
    ctx: &mut SoftCpuContext,
    va: u64,
    raw: &Instruction,
) -> Result<u64, X86Exception> {
    let efer = ctx.efer();
    // SDM Vol. 2B `SYSRET` Operation: EFER.SCE == 0 raises #UD BEFORE checking CPL != 0.
    if (efer & EFER_SCE) == 0 || (efer & EFER_LMA) == 0 || !ctx.cs.is_64bit_code() {
        return Err(X86Exception::invalid_opcode(va));
    }
    if ctx.cpl != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }

    let star_hi = ((ctx.msrs().star() >> 48) & 0xffff) as u16;
    if raw.mnemonic() == Mnemonic::Sysretq {
        let rcx = ctx.gpr[reg::RCX];
        if !is_canonical_va(rcx) {
            return Err(X86Exception::general_protection(va, 0));
        }
        ctx.cs = SoftSegment::user_code64(star_hi.wrapping_add(16));
        ctx.ss = SoftSegment::user_data(star_hi.wrapping_add(8));
        ctx.rflags = (ctx.gpr[reg::R11] & 0x003c_7fd7) | 0x2;
        ctx.rflags &= !(RFLAGS_RF | RFLAGS_VM);
        ctx.set_cpl(3);
        ctx.halted = false;
        ctx.rip = rcx;
        Ok(rcx)
    } else {
        // Non-REX.W SYSRET would drop to 32-bit compatibility mode (`CS.L = 0`), which
        // 64-bit-only SoftCpu refuses with #GP(0) before mutating state.
        Err(X86Exception::general_protection(va, 0))
    }
}

fn clear_outer_data_segments(ctx: &mut SoftCpuContext, new_cpl: u8) {
    for seg in [&mut ctx.ds, &mut ctx.es, &mut ctx.fs, &mut ctx.gs] {
        if !seg.is_unusable() {
            let typ = seg.ar & 0xf;
            let is_conforming_code = (typ & 0xc) == 0xc;
            if !is_conforming_code && seg.dpl() < new_cpl {
                *seg = SoftSegment::unusable();
            }
        }
    }
}

fn emulate_iret<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    raw: &Instruction,
) -> Result<u64, X86Exception> {
    let slot = match raw.mnemonic() {
        Mnemonic::Iretq => 8usize,
        Mnemonic::Iretd => 4usize,
        Mnemonic::Iret => 2usize,
        _ => return Err(X86Exception::invalid_opcode(va)),
    };
    // SDM Vol. 2A `IRET/IRETD/IRETQ` IA-32e-Mode: RFLAGS.NT == 1 raises #GP(0) before popping the stack.
    if (ctx.rflags & RFLAGS_NT) != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    let frame_bytes = slot * 5;
    let rsp = ctx.gpr[reg::RSP];
    if !is_canonical_va(rsp) || !is_canonical_va(rsp.wrapping_add((frame_bytes - 1) as u64)) {
        return Err(X86Exception::stack_segment_fault(va, 0));
    }

    let mut frame = [0u8; 40];
    read_guest_bytes(
        ctx,
        mem,
        rsp,
        &mut frame[..frame_bytes],
        SoftAccessKind::Read,
    )
    .map_err(|fault| fault.exception(va))?;

    let read_slot = |index: usize| -> u64 {
        let s = &frame[index * slot..];
        match slot {
            8 => u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]),
            4 => u64::from(u32::from_le_bytes([s[0], s[1], s[2], s[3]])),
            _ => u64::from(u16::from_le_bytes([s[0], s[1]])),
        }
    };

    let new_rip = read_slot(0);
    let cs_sel = (read_slot(1) & 0xffff) as u16;
    let new_rflags = read_slot(2);
    let new_rsp = read_slot(3);
    let ss_sel = (read_slot(4) & 0xffff) as u16;

    // 1. Validate return CS selector and descriptor (Intel SDM Vol. 2A `IRET` IA-32e Mode).
    if (cs_sel & 0xfffc) == 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    let rpl = (cs_sel & 3) as u8;
    let cs_err = u32::from(cs_sel & 0xfffc);
    if rpl < ctx.cpl {
        return Err(X86Exception::general_protection(va, cs_err));
    }

    let mut cs_loaded = load_segment_descriptor(ctx, mem, va, cs_sel, cs_err)?;
    let cs_desc = cs_loaded.desc;
    let cs_type = ((cs_desc >> 40) & 0xf) as u8;
    let cs_s = ((cs_desc >> 44) & 1) != 0;
    let cs_dpl = ((cs_desc >> 45) & 3) as u8;
    let cs_p = ((cs_desc >> 47) & 1) != 0;
    let cs_l = ((cs_desc >> 53) & 1) != 0;
    let cs_db = ((cs_desc >> 54) & 1) != 0;
    if !cs_s || (cs_type & 0x8) == 0 {
        return Err(X86Exception::general_protection(va, cs_err));
    }
    let conforming = (cs_type & 0x4) != 0;
    if (!conforming && cs_dpl != rpl) || (conforming && cs_dpl > rpl) {
        return Err(X86Exception::general_protection(va, cs_err));
    }
    if !cs_p {
        return Err(X86Exception::segment_not_present(va, cs_err));
    }
    // L=1 && D/B=1 is architecturally #GP(cs_err); L=0 compatibility mode is unsupported in 64-bit SoftCpu.
    if !cs_l || cs_db {
        return Err(X86Exception::general_protection(va, cs_err));
    }
    cs_loaded.seg.selector = cs_sel;

    // 2. Validate return RIP canonicality.
    if !is_canonical_va(new_rip) {
        return Err(X86Exception::general_protection(va, 0));
    }

    // 3. Validate return SS selector and descriptor.
    // SDM Vol. 2A `IRET` IA-32e Mode: NULL SS selector is permitted when returning to CPL < 3,
    // and forbidden (#GP(0)) when returning to CPL == 3.
    let (new_ss, ss_loaded) = if (ss_sel & 0xfffc) == 0 {
        if rpl == 3 || ((ss_sel & 3) as u8 != rpl && ss_sel != 0) {
            return Err(X86Exception::general_protection(va, 0));
        }
        (
            SoftSegment {
                selector: ss_sel,
                base: 0,
                limit: 0,
                ar: SoftSegment::UNUSABLE_BIT | (u32::from(rpl & 3) << 5),
            },
            None,
        )
    } else {
        let ss_err = u32::from(ss_sel & 0xfffc);
        if (ss_sel & 3) as u8 != rpl {
            return Err(X86Exception::general_protection(va, ss_err));
        }
        let mut loaded = load_segment_descriptor(ctx, mem, va, ss_sel, ss_err)?;
        let ss_desc = loaded.desc;
        let ss_type = ((ss_desc >> 40) & 0xf) as u8;
        let ss_s = ((ss_desc >> 44) & 1) != 0;
        let ss_dpl = ((ss_desc >> 45) & 3) as u8;
        let ss_p = ((ss_desc >> 47) & 1) != 0;
        // Must be writable data segment (S=1, code=0, writable=1) with DPL == RPL.
        if !ss_s || (ss_type & 0xa) != 0x2 || ss_dpl != rpl {
            return Err(X86Exception::general_protection(va, ss_err));
        }
        if !ss_p {
            return Err(X86Exception::stack_segment_fault(va, ss_err));
        }
        loaded.seg.selector = ss_sel;
        let seg = loaded.seg;
        (seg, Some(loaded))
    };

    // 4. RSP may be anything. It belongs to whoever is returned to, who gets the fault when they use it.
    // Precheck then commit GDT Accessed bits only after all CS/RIP/SS checks pass.
    cs_loaded.precheck_accessed_write(ctx, mem, va)?;
    if let Some(ss) = &ss_loaded {
        ss.precheck_accessed_write(ctx, mem, va)?;
    }
    cs_loaded.commit_accessed_write(ctx, mem, va)?;
    if let Some(ss) = &ss_loaded {
        ss.commit_accessed_write(ctx, mem, va)?;
    }
    let new_cs = cs_loaded.seg;

    // 5. Commit RFLAGS according to old CPL / IOPL rules (SDM Vol. 2A `IRET`).
    let old_cpl = ctx.cpl;
    let iopl = ((ctx.rflags >> 12) & 3) as u8;
    let mut mask: u64 = if slot == 2 { 0x4dd5 } else { 0x0025_4dd5 };
    if old_cpl <= iopl {
        mask |= RFLAGS_IF;
    }
    if old_cpl == 0 {
        mask |= 3 << 12;
        if slot >= 4 {
            mask |= (1 << 19) | (1 << 20);
        }
    }

    ctx.rflags = ((ctx.rflags & !mask) | (new_rflags & mask) | 0x2) & !RFLAGS_VM;
    ctx.rip = new_rip;
    ctx.gpr[reg::RSP] = new_rsp;
    ctx.cs = new_cs;
    ctx.ss = new_ss;
    if rpl > old_cpl {
        clear_outer_data_segments(ctx, rpl);
    }
    ctx.set_cpl(rpl);
    ctx.halted = false;
    ctx.interrupt_shadow = false;
    Ok(new_rip)
}

fn emulate_invlpg(
    ctx: &mut SoftCpuContext,
    va: u64,
    resume: u64,
    raw: &Instruction,
) -> Result<u64, X86Exception> {
    if raw.op0_kind() != OpKind::Memory {
        return Err(X86Exception::invalid_opcode(va));
    }
    if ctx.cpl != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    let ea = compute_effective_va(raw, ctx);
    // SDM Vol. 2A `INVLPG`: never faults on unmapped or non-canonical addresses;
    // canonical addresses invalidate matching TLB entries.
    if is_canonical_va(ea) && !wrong!(NoFlush) {
        ctx.evict_tlb_va(ea);
    }
    ctx.rip = resume;
    Ok(resume)
}

fn emulate_cpuid(
    ctx: &mut SoftCpuContext,
    cpuid: &dyn CpuidAuthority,
    resume: u64,
) -> Result<u64, X86Exception> {
    let leaf = ctx.gpr[reg::RAX] as u32;
    let subleaf = ctx.gpr[reg::RCX] as u32;
    let mut out = cpuid.cpuid(leaf, subleaf);
    if leaf == 1 && cpuid.mirrors_osxsave() && (out.ecx & (1 << 26)) != 0 {
        if (ctx.cr4 & CR4_OSXSAVE) != 0 {
            out.ecx |= 1 << 27;
        } else {
            out.ecx &= !(1 << 27);
        }
    }
    ctx.gpr[reg::RAX] = u64::from(out.eax);
    ctx.gpr[reg::RBX] = u64::from(out.ebx);
    ctx.gpr[reg::RCX] = u64::from(out.ecx);
    ctx.gpr[reg::RDX] = u64::from(out.edx);
    ctx.rip = resume;
    Ok(resume)
}

fn emulate_cli_sti(
    ctx: &mut SoftCpuContext,
    va: u64,
    resume: u64,
    enable: bool,
) -> Result<u64, X86Exception> {
    let iopl = ((ctx.rflags >> 12) & 3) as u8;
    if ctx.cpl > iopl {
        return Err(X86Exception::general_protection(va, 0));
    }
    if enable {
        let was_clear = (ctx.rflags & RFLAGS_IF) == 0;
        ctx.rflags |= RFLAGS_IF;
        ctx.interrupt_shadow = was_clear;
    } else {
        ctx.rflags &= !RFLAGS_IF;
        ctx.interrupt_shadow = false;
    }
    ctx.rip = resume;
    Ok(resume)
}

fn emulate_clac_stac(
    ctx: &mut SoftCpuContext,
    cpuid: &dyn CpuidAuthority,
    va: u64,
    resume: u64,
    raw: &Instruction,
    set_ac: bool,
) -> Result<u64, X86Exception> {
    // SDM Vol. 2A `CLAC`/`STAC`: #UD when CPL > 0, SMAP unsupported, or prefixed with F2/F3/66/LOCK.
    if ctx.cpl != 0 || !cpuid.supports_smap() || raw.has_rep_prefix() || raw.has_repne_prefix() {
        return Err(X86Exception::invalid_opcode(va));
    }
    if set_ac {
        ctx.rflags |= RFLAGS_AC;
    } else {
        ctx.rflags &= !RFLAGS_AC;
    }
    ctx.sync_tlb_tag_bits();
    ctx.rip = resume;
    Ok(resume)
}

fn emulate_xgetbv(ctx: &mut SoftCpuContext, va: u64, resume: u64) -> Result<u64, X86Exception> {
    if (ctx.cr4 & CR4_OSXSAVE) == 0 {
        return Err(X86Exception::invalid_opcode(va));
    }
    if (ctx.gpr[reg::RCX] as u32) != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    ctx.gpr[reg::RAX] = ctx.xcr0 & 0xffff_ffff;
    ctx.gpr[reg::RDX] = ctx.xcr0 >> 32;
    ctx.rip = resume;
    Ok(resume)
}

fn emulate_xsetbv(
    ctx: &mut SoftCpuContext,
    cpuid: &dyn CpuidAuthority,
    va: u64,
    resume: u64,
) -> Result<u64, X86Exception> {
    // SDM Vol. 2C `XSETBV` Operation: CR4.OSXSAVE == 0 raises #UD before CPL check.
    if (ctx.cr4 & CR4_OSXSAVE) == 0 {
        return Err(X86Exception::invalid_opcode(va));
    }
    if ctx.cpl != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    if (ctx.gpr[reg::RCX] as u32) != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    let val = ((ctx.gpr[reg::RDX] & 0xffff_ffff) << 32) | (ctx.gpr[reg::RAX] & 0xffff_ffff);
    let supported = cpuid.supported_xcr0_mask();
    // XCR0[0] (x87) must always be 1; AVX (bit 2) without SSE (bit 1) is illegal; unsupported bits -> #GP(0).
    if (val & 1) == 0 || (val & 0x6) == 0x4 || (val & !supported) != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    ctx.xcr0 = val;
    ctx.rip = resume;
    Ok(resume)
}
