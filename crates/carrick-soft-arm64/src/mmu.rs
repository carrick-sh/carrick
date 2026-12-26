//! Stage-1 translation for the copy-through engine: once SCTLR_EL1.M is set,
//! handler data accesses and block fetches share the
//! AArch64 walker, [`Aarch64Walker`]
//! (Arm ARM DDI0487G.a D5), over descriptors read from guest physical memory.
//! A walker fault is an architectural abort taken to EL1 (D1.10, ESR/FAR via
//! `exception::syndrome`); a descriptor read the memory cannot serve, or a
//! TCR_EL1 the walker does not admit, is a provider stop, never a guest fault.
//!
//! With M clear, the address is used untranslated (D5.2.9 flat mapping).
//! The dispatcher can cache successful translations during a single run.
use core::cell::RefCell;

use carrick_soft::{
    DescriptorRefusal, GuestVa, LeafAccess, LiveDescriptorWords, Stage1Leaf, Stage1Walker,
    WalkError,
};
use carrick_wire::wrong;

use crate::cpu_profile::PA_BITS;
use crate::exception::{Access, Exception, FaultStatus, LeafLevel, TableLevel};
use crate::handler::GuestMemory;
use crate::stage1_walk::{
    Aarch64AccessClass, Aarch64El, Aarch64Fault, Aarch64FaultKind, Aarch64Leaf, Aarch64Level,
    Aarch64Regime, Aarch64WalkContext, Aarch64Walker, UnsupportedRegime,
};
use crate::state::{CpuState, ExceptionLevel, VirtualAddress};

/// The instruction class of a data access (D5.4.3): LDTR*/STTR* are
/// `Unprivileged`; everything else, and every fetch, is `Ordinary`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessClass {
    Ordinary,
    Unprivileged,
}

/// Architectural stage-1 memory type selected by `MAIR_EL1[AttrIndx]`
/// (Arm ARM DDI0487G.a D13.2.97, B2.5.2).
///
/// Only `Normal` memory permits unaligned ordinary accesses when
/// `SCTLR_EL1.A == 0`, permits `DC ZVA`, and may enter `SoftTlbPlane` inline
/// RAM loans. `Device` memory (`MAIR` byte `attr & 0xf0 == 0`) always raises
/// an `Alignment` fault on unaligned accesses or `DC ZVA` and never enters
/// `SoftTlbPlane`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage1MemoryType {
    Normal,
    Device,
}

impl Stage1MemoryType {
    /// Classify a single 8-bit `MAIR_EL1` attribute byte (`attr & 0xf0 == 0`
    /// selects Device memory; any non-zero upper nibble selects Normal memory).
    #[must_use]
    pub const fn from_mair_attr(attr: u8) -> Self {
        if attr & 0xf0 == 0 {
            Self::Device
        } else {
            Self::Normal
        }
    }

    /// Classify a stage-1 leaf's `AttrIndx` (`0..=7`) against `MAIR_EL1`.
    #[must_use]
    pub const fn from_mair(mair: u64, attr_index: u8) -> Self {
        let attr = (mair >> (8 * (attr_index & 7))) as u8;
        Self::from_mair_attr(attr)
    }

    #[must_use]
    pub const fn is_normal(self) -> bool {
        matches!(self, Self::Normal)
    }

    #[must_use]
    pub const fn is_device(self) -> bool {
        matches!(self, Self::Device)
    }
}

/// The raw stage-1 register set. Both TTBRs include their ASID fields,
/// TCR selects the active ASID and address geometry, SCTLR carries M/A/DZE,
/// and MAIR selects Normal vs Device memory types per `AttrIndx`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Stage1Registers {
    ttbrs: [u64; 2],
    tcr: u64,
    sctlr: u64,
    mair: u64,
}

impl Stage1Registers {
    pub(crate) fn for_cpu(cpu: &CpuState) -> Self {
        Self {
            ttbrs: [cpu.named.ttbr0.0, cpu.named.ttbr1.0],
            tcr: cpu.el1.tcr.0,
            sctlr: cpu.el1.sctlr.0,
            mair: cpu.el1.mair.0,
        }
    }

    /// Current architectural ASID (Arm ARM D13.2.120 / D13.2.131-132):
    /// `TCR_EL1.A1` (bit 22) selects TTBR1 vs TTBR0, and `TCR_EL1.AS` (bit 36)
    /// selects 16-bit vs 8-bit ASID width.
    pub(crate) const fn asid(&self) -> u16 {
        const TCR_A1: u64 = 1 << 22;
        const TCR_AS: u64 = 1 << 36;
        let ttbr = if (self.tcr & TCR_A1) != 0 {
            self.ttbrs[1]
        } else {
            self.ttbrs[0]
        };
        let raw = (ttbr >> 48) as u16;
        if (self.tcr & TCR_AS) != 0 {
            raw
        } else {
            raw & 0xff
        }
    }
}

/// Convert an AArch64 4 KiB-granule translation leaf level to its shift in bits
/// (`L1 = 30` for 1 GiB, `L2 = 21` for 2 MiB, `L3 = 12` for 4 KiB).
pub(crate) const fn leaf_shift(level: Aarch64Level) -> u8 {
    match level {
        Aarch64Level::L1 => 30,
        Aarch64Level::L2 => 21,
        Aarch64Level::L3 | Aarch64Level::L0 => 12,
    }
}

/// Decode the target virtual address from a single-VA `TLBI` register operand
/// (`TLBI VAE1*`, `TLBI VAAE1*`, `TLBI VALE1*`, `TLBI VAALE1*`).
///
/// Arm ARM D5.10.2: bits `[43:0]` hold `VA[55:12]`. Sign-extending bit 55
/// into `[63:56]` yields the canonical 64-bit TTBR0 (`0x0000_...`) or TTBR1
/// (`0xffff_...`) page base.
pub(crate) const fn decode_tlbi_va(operand: u64) -> GuestVa {
    let va_56 = (operand & 0x0000_0fff_ffff_ffff) << 12;
    let canonical = (((va_56 as i64) << 8) >> 8) as u64;
    GuestVa::new(canonical)
}

/// Decode the target ASID from a `TLBI` register operand (`bits [63:48]`),
/// masked to 8 bits when `TCR_EL1.AS == 0` (Arm ARM D5.10.2).
pub(crate) const fn decode_tlbi_asid(operand: u64, tcr: u64) -> u16 {
    const TCR_AS: u64 = 1 << 36;
    let raw = (operand >> 48) as u16;
    if (tcr & TCR_AS) != 0 { raw } else { raw & 0xff }
}

/// Permission inputs outside the stage-1 system registers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct PermissionMode {
    el: ExceptionLevel,
    pan: bool,
    uao: bool,
    class: AccessClass,
}

impl PermissionMode {
    pub(crate) fn for_access(cpu: &CpuState, access: LeafAccess, class: AccessClass) -> Self {
        let data = access != LeafAccess::Execute;
        Self {
            el: cpu.pstate.el,
            pan: data && cpu.pstate.pan,
            uao: data && cpu.pstate.uao,
            class,
        }
    }
}

/// Why an access produced no physical address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage1Error {
    /// The walk faulted: deliver it with [`fault_exception`].
    Abort(Aarch64Fault),
    /// SCTLR_EL1.M is set under a TCR_EL1 this profile does not implement.
    Regime(UnsupportedRegime),
    /// Guest physical memory could not serve a descriptor read.
    Descriptor(DescriptorRefusal),
}

/// Whether stage-1 translation is enabled (SCTLR_EL1.M, D13.2.116).
pub fn enabled(cpu: &CpuState) -> bool {
    cpu.el1.sctlr.0 & 1 != 0
}

/// The admitted regime of `cpu`'s current registers.
pub fn regime(cpu: &CpuState) -> Result<Aarch64Regime, UnsupportedRegime> {
    Aarch64Regime::new(
        cpu.el1.tcr.0,
        cpu.named.ttbr0.0,
        cpu.named.ttbr1.0,
        cpu.el1.sctlr.0,
    )
}

/// Descriptor words read little-endian from guest physical memory.
struct PhysicalWords<'a, M: GuestMemory>(RefCell<&'a mut M>);

impl<M: GuestMemory> LiveDescriptorWords for PhysicalWords<'_, M> {
    fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
        let mut bytes = [0; 8];
        self.0
            .borrow_mut()
            .read(VirtualAddress(pa), &mut bytes)
            .map_err(|_| DescriptorRefusal::MissingTable)?;
        Ok(u64::from_le_bytes(bytes))
    }
    // HA=HD=0 in the admitted profile: the walk never changes a table, so nobody asks.
    fn compare_exchange(&self, _: u64, _: u64, _: u64) -> Result<bool, DescriptorRefusal> {
        Err(DescriptorRefusal::BadRange)
    }
}

/// Arm ARM D5.1.1 / D5.2.9 (`AArch64.S1DisabledOutput`): with stage 1 disabled
/// (`SCTLR_EL1.M == 0`), strip an ignored top byte under `TBI0`/`TBI1` and fault
/// with level-0 address size above `ID_AA64MMFR0_EL1.PARange` (`PA_BITS = 40`).
fn flat_translate(cpu: &CpuState, va: u64, access: LeafAccess) -> Result<u64, Aarch64Fault> {
    let tbi_bit = if (va >> 55) & 1 == 0 { 37 } else { 38 };
    let effective = if (cpu.el1.tcr.0 >> tbi_bit) & 1 != 0 {
        va & 0x00ff_ffff_ffff_ffff
    } else {
        va
    };
    let pa_bits = if wrong!(AtFlatAllows48Bits) {
        48
    } else {
        PA_BITS
    };
    if effective >> pa_bits != 0 {
        return Err(Aarch64Fault {
            kind: Aarch64FaultKind::AddressSize,
            level: Aarch64Level::L0,
            va: GuestVa::new(va),
            access,
        });
    }
    Ok(effective)
}

/// Translate one access at `va` (which must not cross a 4 KiB page) for the
/// current EL, PSTATE.PAN/UAO and `class`. Returns the physical address and
/// its stage-1 memory type (`Device` when `SCTLR_EL1.M == 0`, D5.2.9).
pub fn translate_with_type(
    cpu: &CpuState,
    memory: &mut impl GuestMemory,
    va: u64,
    access: LeafAccess,
    class: AccessClass,
) -> Result<(u64, Stage1MemoryType), Stage1Error> {
    if !enabled(cpu) {
        let pa = flat_translate(cpu, va, access).map_err(Stage1Error::Abort)?;
        return Ok((pa, Stage1MemoryType::Device));
    }
    memory
        .translate_stage1_with_type(cpu, GuestVa::new(va), access, class)
        .map(|(pa, mem_type)| (pa.0, mem_type))
}

/// Translate one access at `va` (which must not cross a 4 KiB page) for the
/// current EL, PSTATE.PAN/UAO and `class`. Returns the physical address.
pub fn translate(
    cpu: &CpuState,
    memory: &mut impl GuestMemory,
    va: u64,
    access: LeafAccess,
    class: AccessClass,
) -> Result<u64, Stage1Error> {
    translate_with_type(cpu, memory, va, access, class).map(|(pa, _)| pa)
}

/// D13.2.103 `PAR_EL1` bit 11 is RES1 in both 64-bit formats (`F=0` and `F=1`).
const PAR_RES1: u64 = 1 << 11;
/// D13.2.103 `PAR_EL1.PA` mask when `F=0`: upper bits above the implemented `PA_BITS` (40) are RES0.
const PAR_PA_MASK: u64 = ((1u64 << PA_BITS) - 1) & !0xfff;
/// D13.2.103 `PAR_EL1.SH` shift (`bits [8:7]`); Outer Shareable is `0b10`.
const PAR_SH_SHIFT: u32 = 7;
const PAR_SH_OUTER: u64 = 0b10;

/// Perform an EL1 `AT S1E*` stage-1 translation (Arm ARM DDI0487G.a C6.2.21,
/// C5.3, D5.2.9, D5.4.2, D13.2.103) and return the 64-bit `PAR_EL1` value.
/// Returns `None` for non-EL1 `AT` encodings (`op1 != 0`), which are undefined
/// at EL1. Stage-1 faults never raise exceptions: they return `Ok(par)` with
/// `PAR_EL1.F=1` and `FST=status_code()`.
pub(crate) fn address_translate(
    cpu: &CpuState,
    memory: &mut impl GuestMemory,
    op: crate::Translation,
    va: u64,
) -> Option<Result<u64, Stage1Error>> {
    use crate::Translation;
    let (el, pan, access) = match op {
        Translation::S1E1R => (Aarch64El::El1, false, LeafAccess::Read),
        Translation::S1E1W => (Aarch64El::El1, false, LeafAccess::Write),
        Translation::S1E0R => (Aarch64El::El0, false, LeafAccess::Read),
        Translation::S1E0W => (Aarch64El::El0, false, LeafAccess::Write),
        Translation::S1E1Rp => (Aarch64El::El1, cpu.pstate.pan, LeafAccess::Read),
        Translation::S1E1Wp => (Aarch64El::El1, cpu.pstate.pan, LeafAccess::Write),
        _ => return None,
    };
    if !enabled(cpu) {
        // D5.1.1 / D5.2.9 (AArch64.S1DisabledOutput): flat data translation strips
        // an ignored top byte under TBI0/TBI1, faults as L0 address-size above
        // ID_AA64MMFR0_EL1.PARange (PA_BITS = 40), and otherwise yields
        // Device-nGnRnE (ATTR=0x00) and Outer Shareable (0b10).
        return Some(Ok(match flat_translate(cpu, va, access) {
            Ok(effective) => (effective & PAR_PA_MASK) | PAR_RES1 | (PAR_SH_OUTER << PAR_SH_SHIFT),
            Err(fault) => PAR_RES1 | (u64::from(fault.status_code()) << 1) | 1,
        }));
    }
    let regime = match regime(cpu) {
        Ok(regime) => regime,
        Err(error) => return Some(Err(Stage1Error::Regime(error))),
    };
    let context = Aarch64WalkContext {
        regime,
        el,
        pan,
        uao: false,
        class: Aarch64AccessClass::Ordinary,
    };
    memory.record_stage1_walk();
    let words = PhysicalWords(RefCell::new(memory));
    Some(
        match Aarch64Walker.walk(&words, &context, GuestVa::new(va), access) {
            Ok(leaf) => {
                let attr = (cpu.el1.mair.0 >> (8 * u32::from(leaf.attr_index()))) & 0xff;
                let raw_sh = (leaf.descriptor() >> 8) & 0b11;
                // D5.5 / D13.2.103: Device memory and Normal Inner+Outer
                // Non-cacheable (0x44) are effectively Outer Shareable (0b10);
                // reserved descriptor SH=0b01 behaves as Non-shareable (0b00).
                let sh = if Stage1MemoryType::from_mair_attr(attr as u8).is_device() || attr == 0x44
                {
                    PAR_SH_OUTER
                } else if raw_sh == 0b01 {
                    0
                } else {
                    raw_sh
                };
                let pa = leaf.output().raw() & PAR_PA_MASK;
                Ok((attr << 56) | pa | PAR_RES1 | (sh << PAR_SH_SHIFT))
            }
            Err(WalkError::Fault(fault)) => {
                Ok(PAR_RES1 | (u64::from(fault.status_code()) << 1) | 1)
            }
            Err(WalkError::Refusal(refusal)) => Err(Stage1Error::Descriptor(refusal)),
        },
    )
}

/// Walk an enabled stage-1 regime, retaining the selected memory attribute.
pub(crate) fn walk(
    cpu: &CpuState,
    memory: &mut impl GuestMemory,
    va: u64,
    access: LeafAccess,
    class: AccessClass,
) -> Result<Aarch64Leaf, Stage1Error> {
    let context = Aarch64WalkContext {
        regime: regime(cpu).map_err(Stage1Error::Regime)?,
        el: match cpu.pstate.el {
            ExceptionLevel::El0 => Aarch64El::El0,
            ExceptionLevel::El1 => Aarch64El::El1,
        },
        pan: cpu.pstate.pan,
        uao: cpu.pstate.uao,
        class: match class {
            AccessClass::Ordinary => Aarch64AccessClass::Ordinary,
            AccessClass::Unprivileged => Aarch64AccessClass::Unprivileged,
        },
    };
    memory.record_stage1_walk();
    let words = PhysicalWords(RefCell::new(memory));
    match Aarch64Walker.walk(&words, &context, GuestVa::new(va), access) {
        Ok(leaf) => Ok(leaf),
        Err(WalkError::Fault(fault)) => Err(Stage1Error::Abort(fault)),
        Err(WalkError::Refusal(refusal)) => Err(Stage1Error::Descriptor(refusal)),
    }
}

fn table_level(level: Aarch64Level) -> TableLevel {
    match level {
        Aarch64Level::L0 => TableLevel::L0,
        Aarch64Level::L1 => TableLevel::L1,
        Aarch64Level::L2 => TableLevel::L2,
        Aarch64Level::L3 => TableLevel::L3,
    }
}

/// The leaf level of an AF or permission fault; L0 is never a leaf in the
/// admitted 4 KiB profile (no LPA2).
fn leaf_level(level: Aarch64Level) -> Option<LeafLevel> {
    match level {
        Aarch64Level::L0 => None,
        Aarch64Level::L1 => Some(LeafLevel::L1),
        Aarch64Level::L2 => Some(LeafLevel::L2),
        Aarch64Level::L3 => Some(LeafLevel::L3),
    }
}

/// The EL1 abort exception for a walker fault: instruction abort for a
/// fetch, data abort otherwise; FAR is the faulting VA as presented.
pub fn fault_exception(fault: Aarch64Fault) -> Option<Exception> {
    Some(Exception::Abort {
        access: match fault.access {
            LeafAccess::Read => Access::Read,
            LeafAccess::Write => Access::Write,
            LeafAccess::Execute => Access::Fetch,
        },
        status: fault_status(fault)?,
        address: VirtualAddress(fault.va.raw()),
    })
}

pub(crate) fn fault_status(fault: Aarch64Fault) -> Option<FaultStatus> {
    Some(match fault.kind {
        Aarch64FaultKind::AddressSize => FaultStatus::AddressSize(table_level(fault.level)),
        Aarch64FaultKind::Translation => FaultStatus::Translation(table_level(fault.level)),
        Aarch64FaultKind::AccessFlag => FaultStatus::AccessFlag(leaf_level(fault.level)?),
        Aarch64FaultKind::Permission => FaultStatus::Permission(leaf_level(fault.level)?),
    })
}
