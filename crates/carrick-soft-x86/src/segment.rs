//! Segments: what a selector names, and the instructions that load one or ask about it. `LLDT`, `LTR`, `MOV` to and from a
//! segment register, `LAR`, `LSL`, `VERR` and `VERW`.
use crate::{
    cflow::compute_effective_va,
    context::{SoftCpuContext, SoftSegment, X86Exception, write_reg_sized},
    decode::{SensitiveOp, gpr_index},
    mmu::{
        SoftAccessKind, SoftMmuMemory, check_guest_alignment, check_system_write, is_canonical_va,
        read_guest_bytes, read_system_bytes, write_guest_bytes, write_system_bytes,
    },
};
use iced_x86::{Instruction, OpKind, Register};

const RFLAGS_ZF: u64 = 1 << 6;

/// How much somebody may do. The kernel has 0, and may do everything. A program has 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ring(u8);
impl Ring {
    /// The lower two bits. There are no others.
    pub const fn new(bits: u8) -> Ring {
        Ring(bits & 3)
    }
    pub const fn number(self) -> u8 {
        self.0
    }
}

/// What a segment register holds: a place in the GDT or the LDT, and the rights of whoever asks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Selector(u16);
impl Selector {
    pub const fn new(bits: u16) -> Selector {
        Selector(bits)
    }
    pub const fn bits(self) -> u16 {
        self.0
    }
    /// It names nothing, whatever its rights are.
    pub(crate) const fn is_null(self) -> bool {
        self.0 & !3 == 0
    }
    /// The ring that it asks for.
    pub(crate) const fn rpl(self) -> Ring {
        Ring::new(self.0 as u8)
    }
    pub(crate) const fn with_rpl(self, ring: Ring) -> Selector {
        Selector(self.0 & !3 | ring.0 as u16)
    }
    /// As a fault names it.
    pub(crate) const fn error(self) -> u32 {
        (self.0 & !3) as u32
    }
    /// Where its descriptor begins, if its table has all of it: the GDT, or the LDT if there is one.
    fn find(self, ctx: &SoftCpuContext, size: Size) -> Option<DescriptorAt> {
        let (base, limit) = match self.0 & 4 {
            0 => (ctx.gdtr.base, u32::from(ctx.gdtr.limit)),
            _ if ctx.ldtr.is_unusable() => return None,
            _ => (ctx.ldtr.base, ctx.ldtr.limit),
        };
        let (offset, last) = (u64::from(self.0 & !7), size as u64 - 1);
        let at = base.wrapping_add(offset);
        let inside = offset + last <= u64::from(limit);
        let real = is_canonical_va(at) && is_canonical_va(at.wrapping_add(last));
        (inside && real).then_some(DescriptorAt(at))
    }
}

/// Where one half of a descriptor lies in the guest's memory.
#[derive(Clone, Copy)]
struct DescriptorAt(u64);
impl DescriptorAt {
    /// The half behind this one.
    const fn upper(self) -> DescriptorAt {
        DescriptorAt(self.0.wrapping_add(8))
    }
}

/// How many bytes a descriptor has. Those of a system have a second half, for a longer base.
#[derive(Clone, Copy)]
enum Size {
    Half = 8,
    Whole = 16,
}

/// What a descriptor of the system describes. A task is `Busy` once it's loaded.
#[derive(Clone, Copy, PartialEq, Eq)]
enum System {
    Ldt,
    Task,
    BusyTask,
    CallGate,
    /// A gate that only the IDT may have, or nothing.
    Other,
}

/// The first half of a descriptor, which is all of it for code and data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Descriptor(u64);
impl Descriptor {
    const ACCESSED: u64 = 1 << 40;
    const BUSY: u64 = 1 << 41;

    /// Four bits, and what they mean depends on [`is_code_or_data`](Self::is_code_or_data).
    const fn kind(self) -> u8 {
        (self.0 >> 40) as u8 & 0xf
    }
    const fn is_code_or_data(self) -> bool {
        self.0 & 1 << 44 != 0
    }
    fn system(self) -> System {
        match self.kind() {
            _ if self.is_code_or_data() => System::Other,
            0x2 => System::Ldt,
            0x9 => System::Task,
            0xb => System::BusyTask,
            0xc => System::CallGate,
            _ => System::Other,
        }
    }
    /// The ring that it belongs to.
    pub(crate) const fn dpl(self) -> Ring {
        Ring::new((self.0 >> 45) as u8)
    }
    pub(crate) const fn is_present(self) -> bool {
        self.0 & 1 << 47 != 0
    }
    pub(crate) const fn is_code(self) -> bool {
        self.is_code_or_data() && self.kind() & 0b1000 != 0
    }
    /// Code that whoever calls it runs in their own ring.
    pub(crate) const fn is_conforming(self) -> bool {
        self.is_code() && self.kind() & 0b0100 != 0
    }
    /// Code of 64 bits. Both bits at once mean nothing.
    pub(crate) const fn is_code64(self) -> bool {
        self.is_code() && self.0 >> 53 & 3 == 1
    }
    pub(crate) const fn is_writable_data(self) -> bool {
        self.is_code_or_data() && self.kind() & 0b1010 == 0b0010
    }
    /// Data always is.
    const fn is_readable(self) -> bool {
        self.is_code_or_data() && self.kind() & 0b1010 != 0b1000
    }
    /// May somebody in this ring use it through this selector?
    fn is_visible(self, from: Ring, through: Selector) -> bool {
        self.is_conforming() || self.dpl() >= from.max(through.rpl())
    }
    /// The byte that the segment ends with.
    const fn limit(self) -> u32 {
        let limit = (self.0 & 0xffff | (self.0 >> 48 & 0xf) << 16) as u32;
        if self.0 & 1 << 55 != 0 {
            limit << 12 | 0xfff
        } else {
            limit
        }
    }
    /// What a register keeps of it. The base has 32 bits here.
    fn segment(self, sel: Selector) -> SoftSegment {
        SoftSegment {
            selector: sel,
            base: self.0 >> 16 & 0xff_ffff | self.0 >> 56 << 24,
            limit: self.limit(),
            ar: (self.0 >> 40 & 0xf0ff) as u32,
        }
    }
}

/// The second half of a system's descriptor.
#[derive(Clone, Copy)]
struct UpperHalf(u64);
impl UpperHalf {
    /// Where the first half has its kind this must have zeros, so that nobody takes it for a first half.
    const fn is_one(self) -> bool {
        self.0 & 0x1f << 40 == 0
    }
}

/// Code or data that somebody wants to load. The CPU marks in the table that it was loaded, but only once nothing can go
/// wrong any more.
pub(crate) struct LoadedSegment {
    pub(crate) desc: Descriptor,
    pub(crate) seg: SoftSegment,
    at: DescriptorAt,
    unmarked: bool,
}
impl LoadedSegment {
    pub(crate) fn precheck_accessed_write<M: SoftMmuMemory>(
        &self,
        ctx: &mut SoftCpuContext,
        mem: &mut M,
        va: u64,
    ) -> Result<(), X86Exception> {
        if self.unmarked {
            check_system_write(ctx, mem, self.at.0, 8).map_err(|fault| fault.exception(va))?;
        }
        Ok(())
    }

    pub(crate) fn commit_accessed_write<M: SoftMmuMemory>(
        &self,
        ctx: &mut SoftCpuContext,
        mem: &mut M,
        va: u64,
    ) -> Result<(), X86Exception> {
        if self.unmarked {
            write_half(ctx, mem, va, self.at, self.desc)?;
        }
        Ok(())
    }
}

fn read_half<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    at: DescriptorAt,
) -> Result<u64, X86Exception> {
    let mut bytes = [0; 8];
    read_system_bytes(ctx, mem, at.0, &mut bytes).map_err(|fault| fault.exception(va))?;
    Ok(u64::from_le_bytes(bytes))
}
fn write_half<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    at: DescriptorAt,
    desc: Descriptor,
) -> Result<(), X86Exception> {
    write_system_bytes(ctx, mem, at.0, &desc.0.to_le_bytes()).map_err(|fault| fault.exception(va))
}

/// Reads what `sel` names, for the instruction at `va`. `error` is for the fault if there is nothing.
pub(crate) fn load_segment_descriptor<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    sel: Selector,
    error: u32,
) -> Result<LoadedSegment, X86Exception> {
    let Some(at) = sel.find(ctx, Size::Half) else {
        return Err(X86Exception::general_protection(va, error));
    };
    let desc = Descriptor(read_half(ctx, mem, va, at)?);
    let loads = desc.is_code_or_data() && desc.is_present();
    let marked = Descriptor(desc.0 | Descriptor::ACCESSED);
    let unmarked = loads && marked != desc;
    let desc = if unmarked { marked } else { desc };
    Ok(LoadedSegment {
        desc,
        seg: desc.segment(sel),
        at,
        unmarked,
    })
}

/// Writes a selector to the first operand: 16 bits in memory, or a register of any size, which has zeros above them.
pub(crate) fn write_selector<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    raw: &Instruction,
    sel: Selector,
) -> Result<(), X86Exception> {
    if raw.op0_kind() == OpKind::Register {
        write_reg_sized(ctx, raw.op0_register(), sel.bits().into());
        return Ok(());
    }
    let ea = selector_in_memory(ctx, mem, va, raw, SoftAccessKind::Write)?;
    write_guest_bytes(ctx, mem, ea, &sel.bits().to_le_bytes()).map_err(|fault| fault.exception(va))
}

/// Reads a selector from the last operand: 16 bits, wherever it is.
fn read_selector<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    raw: &Instruction,
) -> Result<Selector, X86Exception> {
    let operand = raw.op_count() - 1;
    if raw.op_kind(operand) == OpKind::Register {
        let r = raw.op_register(operand);
        let idx = gpr_index(r).ok_or_else(|| X86Exception::invalid_opcode(va))?;
        return Ok(Selector(ctx.gpr[idx] as u16));
    }
    let ea = selector_in_memory(ctx, mem, va, raw, SoftAccessKind::Read)?;
    let mut bytes = [0u8; 2];
    read_guest_bytes(ctx, mem, ea, &mut bytes, SoftAccessKind::Read)
        .map_err(|fault| fault.exception(va))?;
    Ok(Selector(u16::from_le_bytes(bytes)))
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

/// Intel's Software Developer's Manual, volume 2B, `MOV`. In 64-bit mode a stack segment may be null outside of ring 3.
pub(crate) fn emulate_mov_segment<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    resume: u64,
    raw: &Instruction,
) -> Result<u64, X86Exception> {
    let from = raw.op1_register();
    if from.is_segment_register() {
        let seg = match from {
            Register::ES => ctx.es,
            Register::CS => ctx.cs,
            Register::SS => ctx.ss,
            Register::DS => ctx.ds,
            Register::FS => ctx.fs,
            _ => ctx.gs,
        };
        write_selector(ctx, mem, va, raw, seg.selector)?;
        ctx.rip = resume;
        return Ok(resume);
    }
    let to = raw.op0_register();
    if to == Register::CS {
        return Err(X86Exception::invalid_opcode(va));
    }
    let sel = read_selector(ctx, mem, va, raw)?;
    let seg = if sel.is_null() {
        if to == Register::SS && (ctx.cpl == 3 || sel.rpl() != ctx.ring()) {
            return Err(X86Exception::general_protection(va, 0));
        }
        SoftSegment::null_stack(sel.rpl())
    } else {
        let loaded = load_segment_descriptor(ctx, mem, va, sel, sel.error())?;
        let desc = loaded.desc;
        let fits = if to == Register::SS {
            sel.rpl() == ctx.ring() && desc.dpl() == ctx.ring() && desc.is_writable_data()
        } else {
            desc.is_readable() && desc.is_visible(ctx.ring(), sel)
        };
        if !fits {
            return Err(X86Exception::general_protection(va, sel.error()));
        }
        if !desc.is_present() {
            return Err(match to {
                Register::SS => X86Exception::stack_segment_fault(va, sel.error()),
                _ => X86Exception::segment_not_present(va, sel.error()),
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
pub(crate) fn emulate_ask_segment<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    resume: u64,
    op: SensitiveOp,
    raw: &Instruction,
) -> Result<u64, X86Exception> {
    let sel = read_selector(ctx, mem, va, raw)?;
    let desc = match sel.find(ctx, Size::Half) {
        Some(at) if !sel.is_null() => Some(Descriptor(read_half(ctx, mem, va, at)?)),
        _ => None,
    };
    let desc = desc.filter(|desc| desc.is_visible(ctx.ring(), sel));
    let answer = match (op, desc) {
        (_, None) => None,
        (SensitiveOp::Lar, Some(desc)) => {
            let known = desc.is_code_or_data() || desc.system() != System::Other;
            // The manual leaves bits 16 to 19 open. Real CPUs show those of the limit.
            known.then_some((desc.0 >> 32) as u32 & 0xff_ff00)
        }
        (SensitiveOp::Lsl, Some(desc)) if desc.is_code_or_data() => Some(desc.limit()),
        (SensitiveOp::Lsl, Some(desc)) => {
            let has_limit = matches!(desc.system(), System::Ldt | System::Task | System::BusyTask);
            let upper = match sel.find(ctx, Size::Whole) {
                Some(at) if has_limit => Some(UpperHalf(read_half(ctx, mem, va, at.upper())?)),
                _ => None,
            };
            (upper.is_some_and(UpperHalf::is_one)).then_some(desc.limit())
        }
        (SensitiveOp::Verr, Some(desc)) => desc.is_readable().then_some(0),
        (_, Some(desc)) => desc.is_writable_data().then_some(0),
    };
    if let (Some(answer), SensitiveOp::Lar | SensitiveOp::Lsl) = (answer, op) {
        write_reg_sized(ctx, raw.op0_register(), answer.into());
    }
    ctx.rflags &= !RFLAGS_ZF;
    if answer.is_some() {
        ctx.rflags |= RFLAGS_ZF;
    }
    ctx.rip = resume;
    Ok(resume)
}

/// A table or a task that somebody wants to load, and where its descriptor lies.
struct LoadedSystem {
    desc: Descriptor,
    at: DescriptorAt,
    seg: SoftSegment,
}

/// What `sel` names in the GDT, if it's a present one of this `kind`. Its limit must be `least` or more.
fn load_system_descriptor<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    sel: Selector,
    kind: System,
    least: u32,
) -> Result<LoadedSystem, X86Exception> {
    let wrong = X86Exception::general_protection(va, sel.error());
    // Not from the LDT.
    let at = (sel.find(ctx, Size::Whole).filter(|_| sel.0 & 4 == 0)).ok_or(wrong)?;
    let desc = Descriptor(read_half(ctx, mem, va, at)?);
    let upper = UpperHalf(read_half(ctx, mem, va, at.upper())?);
    let mut seg = desc.segment(sel);
    seg.base |= upper.0 << 32;
    let fits = desc.system() == kind && upper.is_one() && seg.limit >= least;
    if !fits || !is_canonical_va(seg.base) {
        return Err(wrong);
    }
    if !desc.is_present() {
        return Err(X86Exception::segment_not_present(va, sel.error()));
    }
    Ok(LoadedSystem { desc, at, seg })
}

/// Intel's Software Developer's Manual, volume 2A, `LLDT`. A null selector says that there is no LDT.
pub(crate) fn emulate_lldt<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    resume: u64,
    raw: &Instruction,
) -> Result<u64, X86Exception> {
    if ctx.cpl != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    let sel = read_selector(ctx, mem, va, raw)?;
    ctx.ldtr = if sel.is_null() {
        SoftSegment {
            selector: sel,
            ..SoftSegment::unusable()
        }
    } else {
        load_system_descriptor(ctx, mem, va, sel, System::Ldt, 0)?.seg
    };
    ctx.rip = resume;
    Ok(resume)
}

/// The same volume, `LTR`. A task for 64 bits has at least 104 bytes.
pub(crate) fn emulate_ltr<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    va: u64,
    resume: u64,
    raw: &Instruction,
) -> Result<u64, X86Exception> {
    if ctx.cpl != 0 {
        return Err(X86Exception::general_protection(va, 0));
    }
    let sel = read_selector(ctx, mem, va, raw)?;
    if sel.is_null() {
        return Err(X86Exception::general_protection(va, 0));
    }
    let task = load_system_descriptor(ctx, mem, va, sel, System::Task, 0x67)?;
    let busy = Descriptor(task.desc.0 | Descriptor::BUSY);
    write_half(ctx, mem, va, task.at, busy)?;
    ctx.tr = SoftSegment {
        ar: busy.segment(sel).ar,
        ..task.seg
    };
    ctx.rip = resume;
    Ok(resume)
}
