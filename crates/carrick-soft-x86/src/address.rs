//! Where an instruction finds its operand, and which fault it raises if there can't be anything.
use crate::context::{SoftCpuContext, X86Exception};
use crate::decode::gpr_index;
use crate::mmu::is_canonical_va;
use carrick_wire::wrong;
use iced_x86::{Instruction, Register};

/// A linear address, and whether it counts for the stack segment. Only [`checked`](Linear::checked) gives it away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Linear {
    va: u64,
    stack: bool,
}
impl Linear {
    /// Of `insn`'s memory operand.
    pub(crate) fn of(insn: &Instruction, ctx: &SoftCpuContext) -> Linear {
        Linear {
            va: effective_address(insn, ctx),
            stack: on_stack(insn),
        }
    }
    /// What `PUSH`, `POP`, `CALL` and the others of that kind reach through RSP or RBP.
    pub(crate) const fn stack(va: u64) -> Linear {
        Linear { va, stack: true }
    }
    /// What the string instructions, `XLAT` and `MASKMOVDQU` reach. No prefix makes that the stack.
    pub(crate) const fn data(va: u64) -> Linear {
        Linear { va, stack: false }
    }
    pub(crate) const fn plus(self, bytes: u64) -> Linear {
        Linear {
            va: self.va.wrapping_add(bytes),
            stack: self.stack,
        }
    }
    /// Another address in the same segment.
    pub(crate) const fn at(self, va: u64) -> Linear {
        Linear { va, ..self }
    }
    /// Only for what depends on the number itself, as its alignment does.
    pub(crate) const fn number(self) -> u64 {
        self.va
    }
    /// The address of `len` bytes, if each of them has one. Everything that an instruction reads or writes goes through
    /// here.
    pub(crate) fn checked(self, len: usize, insn_va: u64) -> Result<u64, X86Exception> {
        let last = self.va.wrapping_add(len.saturating_sub(1) as u64);
        if is_canonical_va(self.va) && is_canonical_va(last) {
            Ok(self.va)
        } else if self.stack && !wrong!(NoStackFault) {
            Err(X86Exception::stack_segment_fault(insn_va, 0))
        } else {
            Err(X86Exception::general_protection(insn_va, 0))
        }
    }
}

/// Whether `insn`'s operand lies in the stack segment, as real CPUs see it (#4665): its base is RBP or RSP, and there is
/// no FS or GS. RBP as an index doesn't count. A prefix for any other segment does nothing in 64-bit mode, and that goes
/// for SS too.
///
/// EBP and ESP don't count either. What they reach always has an address, unless FS or GS is added.
pub(crate) fn on_stack(insn: &Instruction) -> bool {
    let based = matches!(insn.memory_base(), Register::RBP | Register::RSP);
    let prefix = insn.segment_prefix();
    if wrong!(PrefixMakesItTheStack) && prefix == Register::SS {
        return true;
    }
    if wrong!(IndexMakesItTheStack) && insn.memory_index() == Register::RBP {
        return true;
    }
    based && (!matches!(prefix, Register::FS | Register::GS) || wrong!(StackInSpiteOfFs))
}

/// The effective 64-bit address of `insn`'s memory operand.
pub(crate) fn effective_address(insn: &Instruction, ctx: &SoftCpuContext) -> u64 {
    let mut addr = if insn.is_ip_rel_memory_operand() {
        insn.ip_rel_memory_address()
    } else {
        let (base_reg, index_reg) = (insn.memory_base(), insn.memory_index());
        let base_val = read_addr_reg(base_reg, ctx);
        let index_val =
            read_addr_reg(index_reg, ctx).wrapping_mul(u64::from(insn.memory_index_scale()));
        let raw = base_val
            .wrapping_add(index_val)
            .wrapping_add(insn.memory_displacement64());
        if base_reg.size() == 4 || index_reg.size() == 4 {
            raw & 0xffff_ffff
        } else {
            raw
        }
    };
    match insn.segment_prefix() {
        Register::FS => addr = addr.wrapping_add(ctx.fs_base()),
        Register::GS => addr = addr.wrapping_add(ctx.gs_base()),
        _ => {}
    }
    addr
}

fn read_addr_reg(r: Register, ctx: &SoftCpuContext) -> u64 {
    gpr_index(r).map_or(0, |idx| {
        if r.size() == 4 {
            ctx.gpr[idx] & 0xffff_ffff
        } else {
            ctx.gpr[idx]
        }
    })
}
