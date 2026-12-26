//! Virtual EL0/EL1 state. Arm ARM DDI0487G.a D1.6 (PSTATE), C5.2
//! (special-purpose registers), D13.2 (EL1 registers). No host register access.
use crate::cpu_profile;
use crate::exception::Syndrome;
use crate::gic::{GicCpuInterface, VIRTUAL_TIMER_INTID};
use crate::{
    NamedSystemRegister, OperandRegister, SystemDirection, SystemRegister, VectorRegister,
};
use carrick_wire::wrong;

macro_rules! domain {
    ($name:ident) => {
        #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
        pub struct $name(pub u64);
    };
}
domain!(RegisterValue);
domain!(ProgramCounter);
domain!(VirtualAddress);
domain!(StackPointer);
domain!(SavedPstate);
domain!(SystemValue);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ExceptionLevel {
    #[default]
    El0,
    El1,
}
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum StackSelect {
    #[default]
    El0,
    El1,
}
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct InterruptMasks(pub u8);
impl InterruptMasks {
    pub const ALL: Self = Self(15);

    pub const fn irq_masked(self) -> bool {
        self.0 & 2 != 0
    }
}
/// D1.6 PSTATE; C5.2.17 SPSR_EL1 bit layout. SS is outside this profile.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
/// Public fields are raw provider state. Architectural transitions never create
/// EL0+SP=1; banking and save canonicalize that raw combination to EL0t.
pub struct Pstate {
    pub el: ExceptionLevel,
    pub sp: StackSelect,
    pub nzcv: u8,
    pub daif: InterruptMasks,
    pub pan: bool,
    pub uao: bool,
    pub il: bool,
}
impl Pstate {
    pub fn save(self) -> SavedPstate {
        SavedPstate(
            (u64::from(self.nzcv & 15) << 28)
                | (u64::from(self.daif.0 & 15) << 6)
                | (u64::from(self.pan) << 22)
                | (u64::from(self.uao) << 23)
                | (u64::from(self.il) << 20)
                | (u64::from(self.el == ExceptionLevel::El1) << 2)
                | u64::from(self.el == ExceptionLevel::El1 && self.sp == StackSelect::El1),
        )
    }
    pub fn restore(saved: SavedPstate) -> Option<Self> {
        let v = saved.0;
        let (el, sp) = match v & 31 {
            0 => (ExceptionLevel::El0, StackSelect::El0),
            4 => (ExceptionLevel::El1, StackSelect::El0),
            5 => (ExceptionLevel::El1, StackSelect::El1),
            _ => return None,
        };
        Some(Self {
            el,
            sp,
            nzcv: ((v >> 28) & 15) as u8,
            daif: InterruptMasks(((v >> 6) & 15) as u8),
            pan: v & (1 << 22) != 0,
            uao: v & (1 << 23) != 0,
            il: v & (1 << 20) != 0,
        })
    }
}
/// D13.2.116 SCTLR_EL1.SPAN (23), EPAN (57), UMA (9), A (1).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Sctlr(pub u64);
impl Sctlr {
    pub fn alignment_check(self) -> bool {
        self.0 & (1 << 1) != 0
    }

    /// `SA` and `SA0`: an access through a stack pointer that isn't a multiple of 16 faults.
    pub(crate) fn stack_check(self, el: ExceptionLevel) -> bool {
        let bit = match el {
            ExceptionLevel::El0 => 4,
            ExceptionLevel::El1 => 3,
        };
        self.0 & (1 << bit) != 0
    }

    pub fn span(self) -> bool {
        self.0 & (1 << 23) != 0
    }
    pub fn epan(self) -> bool {
        self.0 & (1 << 57) != 0
    }

    pub(crate) fn dze(self) -> bool {
        self.0 & (1 << 14) != 0
    }

    pub(crate) fn uct(self) -> bool {
        self.0 & (1 << 15) != 0
    }

    pub(crate) fn uci(self) -> bool {
        self.0 & (1 << 26) != 0
    }

    pub(crate) fn traps_el0_wait(self, wait: crate::exception::WaitInstruction) -> bool {
        use crate::exception::WaitInstruction;
        let bit = match wait {
            WaitInstruction::Wfi => 16, // nTWI
            WaitInstruction::Wfe => 18, // nTWE
        };
        self.0 & (1 << bit) == 0
    }
}
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct El1Registers {
    pub elr: ProgramCounter,
    pub spsr: SavedPstate,
    pub esr: Syndrome,
    pub far: VirtualAddress,
    pub vbar: VirtualAddress,
    pub sctlr: Sctlr,
    pub tpidr: SystemValue,
    pub tcr: SystemValue,
    pub mair: SystemValue,
    pub cntkctl: SystemValue,
    pub mdscr: SystemValue,
}
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CpuState {
    x: [RegisterValue; 31],
    pub vectors: [u128; 32],
    local_event: bool,
    /// How many `ISB`s translated code has run since the CPU last gave its core away.
    pub(crate) spins: u64,
    pub(crate) undefined_el0_deliveries: u64,
    /// A panic ended this CPU while it was running. Its instruction may be done by half, so it never runs again.
    pub(crate) broken: bool,
    pub sp_el0: StackPointer,
    pub sp_el1: StackPointer,
    pub pc: ProgramCounter,
    pub pstate: Pstate,
    pub el1: El1Registers,
    pub named: NamedRegisters,
    /// This PE's GIC CPU interface and private interrupts.
    pub gic: GicCpuInterface,
    /// 12.2.21 `ICC_SGI1R_EL1` writes whose target set reaches a PE other
    /// than this one, in order. The provider that seats the other PEs
    /// drains them and makes each SGI pending on its targets'
    /// redistributors ([`GicCpuInterface::sgi_for`]); the writer's own SGI
    /// is already pending on its own.
    pub sgi_writes: alloc::vec::Vec<u64>,
    /// The provider's live virtual count.
    pub counter: CounterSource,
}

/// Anything that owns a running arm64 [`CpuState`].
pub(crate) trait GuardedCpu {
    fn break_on_panic(&mut self);
}

impl GuardedCpu for CpuState {
    #[cold]
    #[inline(never)]
    fn break_on_panic(&mut self) {
        if !wrong!(PanicLeavesCpuWhole) {
            self.broken = true;
        }
    }
}

/// Runs `work` on `target`. If `work` panics, the guard's drop marks its CPU
/// broken before the panic goes on to the caller.
///
/// Normal returns disarm the guard at zero cost: the drop glue lives only on
/// the unwind path.
#[inline]
pub(crate) fn guard_panic<T: GuardedCpu, R>(target: &mut T, work: impl FnOnce(&mut T) -> R) -> R {
    struct PanicGuard<'a, T: GuardedCpu> {
        target: &'a mut T,
        armed: bool,
    }
    impl<T: GuardedCpu> Drop for PanicGuard<'_, T> {
        fn drop(&mut self) {
            if self.armed {
                self.target.break_on_panic();
            }
        }
    }
    let mut guard = PanicGuard {
        target,
        armed: true,
    };
    let result = work(guard.target);
    guard.armed = false;
    result
}

/// D11.1.2 The provider's system counter, read live at every guest access
/// of the count, the virtual timer and the IRQ acknowledge, so a guest that
/// polls the counter inside one dispatch quantum sees time pass, and its
/// timer condition is judged against the same count. The virtual count is
/// the physical one less `offset` (D11.2.2, as `CNTVOFF_EL2`). Without a
/// source the provider samples `NamedRegisters::cntvct` itself, between
/// quanta.
#[derive(Clone, Copy, Default)]
pub struct CounterSource {
    read: Option<fn() -> u64>,
    offset: u64,
    hosts: bool,
}

impl CounterSource {
    /// A live count: `read()` less `offset`.
    pub const fn provider(read: fn() -> u64, offset: u64) -> Self {
        Self {
            read: Some(read),
            offset,
            hosts: false,
        }
    }
    /// The host's own `CNTVCT_EL0`, less what that said when the machine began. Translated code reads it by itself.
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    pub const fn host(began: carrick_machine::HostTicks) -> Self {
        Self {
            hosts: true,
            ..Self::provider(host_count, began.0)
        }
    }
    /// What translated code takes from the host's counter, or 0 if it has to ask the handler. The handler is right about any
    /// counter, so it's also right if the host's was at 0 then.
    ///
    /// Bare: a number for the frame of a block.
    pub(crate) const fn hosts_offset(self) -> u64 {
        if self.hosts { self.offset } else { 0 }
    }

    /// The virtual count now, if this source is live.
    pub fn count(self) -> Option<u64> {
        self.read.map(|read| read().wrapping_sub(self.offset))
    }
}

/// Bare: what [`CounterSource::provider`] takes.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn host_count() -> u64 {
    crate::machine::host_ticks().0
}

impl CpuState {
    #[inline]
    pub(crate) fn copy_gprs_to(&self, dst: &mut [u64]) {
        for (slot, reg) in dst.iter_mut().zip(self.x.iter()) {
            *slot = reg.0;
        }
    }

    #[inline]
    pub(crate) fn copy_gprs_from(&mut self, src: &[u64]) {
        for (reg, &slot) in self.x.iter_mut().zip(src.iter()) {
            reg.0 = slot;
        }
    }
}

impl core::fmt::Debug for CounterSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.read {
            Some(_) => write!(f, "CounterSource(live, offset {:#x})", self.offset),
            None => f.write_str("CounterSource(sampled)"),
        }
    }
}

/// Two states are equal whatever counter function each reads: the count
/// they last observed is architectural state, the clock is the provider's.
impl PartialEq for CounterSource {
    fn eq(&self, other: &Self) -> bool {
        self.read.is_some() == other.read.is_some()
            && (self.offset, self.hosts) == (other.offset, other.hosts)
    }
}

impl Eq for CounterSource {}
/// Undefined access raises EC=0; denied allocated MRS/MSR raises EC=0x18.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemAccessException {
    pub syndrome: Syndrome,
}
impl SystemAccessException {
    pub(crate) fn sys64(r: SystemRegister, rt: OperandRegister, read: bool) -> Self {
        let rt = match rt {
            OperandRegister::Gpr(r) => r.number(),
            _ => 31,
        };
        let iss = u64::from(read)
            | (u64::from(r.crm) << 1)
            | (u64::from(rt) << 5)
            | (u64::from(r.crn) << 10)
            | (u64::from(r.op1) << 14)
            | (u64::from(r.op2) << 17)
            | (u64::from(r.op0) << 20);
        Self {
            syndrome: Syndrome(0x6200_0000 | iss),
        }
    }
}

/// D13.8.18 CNTPCT_EL0. Nobody sits between the physical count and the virtual one here.
pub(crate) fn is_physical_count(r: SystemRegister) -> bool {
    (r.op0, r.op1, r.crn, r.crm, r.op2) == (3, 3, 14, 0, 1)
}

/// D13 DCZID_EL0.BS is log2 of the block size in words.
const DC_ZVA_BLOCK_SHIFT: u8 = 4;
pub(crate) const DC_ZVA_BYTES: usize = 4 << DC_ZVA_BLOCK_SHIFT;

/// D13 CTR_EL0: 64-byte I/D lines, PIPT L1 I-cache, baseline RES1 bit 31.
/// Do not claim IDC/DIC or disclose a physical host cache geometry.
const CTR_EL0: u64 = 0x8004_c004;

/// D13.2.30 CPACR_EL1.FPEN: neither level traps when it uses vector registers.
const CPACR_ALL: u64 = 3 << 20;
/// D13.3.20 MDSCR_EL1.TDCC.
const MDSCR_TDCC: u64 = 1 << 12;
/// IHI 0069H 12.2.24 ICC_SRE_EL1: the registers are in use, and nothing goes around them.
const ICC_SRE: u64 = 7;

impl CpuState {
    pub fn read_vector(&self, r: VectorRegister) -> u128 {
        self.vectors[usize::from(r.number())]
    }

    pub fn write_vector(&mut self, r: VectorRegister, value: u128) {
        self.vectors[usize::from(r.number())] = value;
    }

    pub(crate) fn signal_local_event(&mut self) {
        self.local_event = true;
    }

    pub(crate) fn consume_local_event(&mut self) -> bool {
        core::mem::take(&mut self.local_event)
    }

    /// Read the provider's live count into `CNTVCT`, when it has one.
    pub fn sample_counter(&mut self) {
        if let Some(count) = self.counter.count() {
            self.named.cntvct = SystemValue(count);
        }
    }

    /// D11.2.4 ISTATUS: the virtual timer is enabled and its condition
    /// (CNTVCT >= CVAL) is met, whatever IMASK says.
    pub fn virtual_timer_condition(&self) -> bool {
        self.named.cntvctl.0 & 1 != 0 && self.named.cntvct.0 >= self.named.cntvcval.0
    }

    /// The virtual timer's interrupt output: its condition, unmasked.
    pub fn virtual_timer_asserted(&self) -> bool {
        self.virtual_timer_condition() && self.named.cntvctl.0 & 2 == 0
    }

    /// The counter value at which the virtual timer asserts its interrupt,
    /// when it is enabled and unmasked.
    pub fn virtual_timer_deadline(&self) -> Option<u64> {
        (self.named.cntvctl.0 & 3 == 1).then_some(self.named.cntvcval.0)
    }

    /// The level inputs of this PE's private interrupts.
    fn interrupt_lines(&self) -> u32 {
        u32::from(self.virtual_timer_asserted()) << VIRTUAL_TIMER_INTID
    }

    /// Whether the GIC asserts this PE's IRQ input: an IRQ is taken when
    /// `PSTATE.I` is clear, and WFI completes either way.
    pub fn irq_pending(&self) -> bool {
        self.gic.signals_irq(self.interrupt_lines())
    }

    pub fn sp(&self) -> StackPointer {
        if self.pstate.el == ExceptionLevel::El0 || self.pstate.sp == StackSelect::El0 {
            self.sp_el0
        } else {
            self.sp_el1
        }
    }
    pub fn set_sp(&mut self, value: StackPointer) {
        if self.pstate.el == ExceptionLevel::El0 || self.pstate.sp == StackSelect::El0 {
            self.sp_el0 = value;
        } else {
            self.sp_el1 = value;
        }
    }
    pub fn read_operand(&self, r: OperandRegister) -> RegisterValue {
        match r {
            OperandRegister::Zr => RegisterValue(0),
            OperandRegister::Sp => RegisterValue(self.sp().0),
            OperandRegister::Gpr(r) => self
                .x
                .get(usize::from(r.number()))
                .copied()
                .unwrap_or_default(),
        }
    }
    pub fn write_operand(&mut self, r: OperandRegister, value: RegisterValue) {
        match r {
            OperandRegister::Zr => (),
            OperandRegister::Sp => self.set_sp(StackPointer(value.0)),
            OperandRegister::Gpr(r) => {
                if let Some(x) = self.x.get_mut(usize::from(r.number())) {
                    *x = value;
                }
            }
        }
    }
    /// C6.2 MRS/MSR (register), D13 register access pseudocode. Traps carry
    /// D13.2 ESR_EL1 "Trapped MSR, MRS or System instruction" ISS fields.
    /// Rt is required for an exact trapped-instruction syndrome.
    /// `ICC_IAR1_EL1` acknowledges, so a read may change state.
    pub fn mrs(
        &mut self,
        r: SystemRegister,
        rt: OperandRegister,
    ) -> Result<SystemValue, SystemAccessException> {
        let slot = self.access(r, rt, true)?;
        if slot.reads_counter() {
            self.sample_counter();
        }
        Ok(SystemValue(match slot {
            Slot::Named(NamedSlot::IccIar1) => {
                let lines = self.interrupt_lines();
                u64::from(self.gic.acknowledge(lines))
            }
            // D13.8.25: ISTATUS is the timer condition, read-only.
            Slot::Named(NamedSlot::CntvCtl) => {
                (self.named.cntvctl.0 & 3) | (u64::from(self.virtual_timer_condition()) << 2)
            }
            Slot::Named(i) => self.named.read(i).0,
            // D13.8.27: TimerValue is (CVAL - CNTVCT)[31:0].
            Slot::CntvTval => {
                u64::from(self.named.cntvcval.0.wrapping_sub(self.named.cntvct.0) as u32)
            }
            Slot::Elr => self.el1.elr.0,
            Slot::Spsr => self.el1.spsr.0,
            Slot::Esr => self.el1.esr.0,
            Slot::Far => self.el1.far.0,
            Slot::Vbar => self.el1.vbar.0,
            Slot::Sctlr => self.el1.sctlr.0,
            Slot::Tpidr => self.el1.tpidr.0,
            Slot::SpEl0 => self.sp_el0.0,
            Slot::Tcr => self.el1.tcr.0,
            Slot::Mair => self.el1.mair.0,
            Slot::Cntkctl => self.el1.cntkctl.0,
            Slot::Cpacr => CPACR_ALL,
            Slot::Mdscr => self.el1.mdscr.0,
            Slot::IccSre => ICC_SRE,
            Slot::IccPmr => self.gic.priority_mask().into(),
            Slot::IccIgrpen1 => self.gic.group1().into(),
            Slot::Nzcv => u64::from(self.pstate.nzcv & 15) << 28,
            Slot::Ctr => CTR_EL0,
            Slot::Dczid => {
                let prohibited = self.pstate.el == ExceptionLevel::El0 && !self.el1.sctlr.dze();
                (u64::from(prohibited) << 4) | u64::from(DC_ZVA_BLOCK_SHIFT)
            }
            Slot::Daif => u64::from(self.pstate.daif.0 & 15) << 6,
            Slot::Pan => u64::from(self.pstate.pan) << 22,
            Slot::Uao => u64::from(self.pstate.uao) << 23,
            Slot::Spsel => u64::from(self.pstate.sp == StackSelect::El1),
            Slot::CurrentEl => u64::from(self.pstate.el == ExceptionLevel::El1) << 2,
        }))
    }
    pub fn msr(
        &mut self,
        r: SystemRegister,
        rt: OperandRegister,
        value: SystemValue,
    ) -> Result<(), SystemAccessException> {
        let slot = self.access(r, rt, false)?;
        if slot.reads_counter() {
            self.sample_counter();
        }
        let v = value.0;
        match slot {
            Slot::Named(NamedSlot::IccEoir1) => self.gic.end_of_interrupt((v & 0xff_ffff) as u32),
            Slot::Named(NamedSlot::IccSgi1r) => {
                let own = self.named.mpidr.0;
                if let Some(intid) = GicCpuInterface::sgi_for_self(v, own) {
                    self.gic.set_pending(intid, true);
                }
                if GicCpuInterface::sgi_reaches_another(v, own) {
                    self.sgi_writes.push(v);
                }
            }
            Slot::Named(i) => self.named.write(i, value),
            // D13.8.27: CVAL = CNTVCT + SignExtend(TimerValue[31:0]).
            Slot::CntvTval => {
                self.named.cntvcval = SystemValue(
                    self.named
                        .cntvct
                        .0
                        .wrapping_add(i64::from(v as u32 as i32) as u64),
                );
            }
            Slot::Elr => self.el1.elr = ProgramCounter(v),
            Slot::Spsr => self.el1.spsr = SavedPstate(v & 0xffff_ffff),
            Slot::Esr => self.el1.esr = Syndrome(v & 0xffff_ffff),
            Slot::Far => self.el1.far = VirtualAddress(v),
            Slot::Vbar => self.el1.vbar = VirtualAddress(v & !0x7ff),
            Slot::Sctlr => self.el1.sctlr = Sctlr(v),
            Slot::Tpidr => self.el1.tpidr = value,
            Slot::SpEl0 => self.sp_el0 = StackPointer(v),
            Slot::Tcr => self.el1.tcr = value,
            Slot::Mair => self.el1.mair = value,
            Slot::Cntkctl => self.el1.cntkctl = value,
            // `can` has seen that the guest asks for what there is.
            Slot::Cpacr | Slot::IccSre => {}
            Slot::Mdscr => self.el1.mdscr = value,
            Slot::IccPmr => self.gic.configure(v as u8, self.gic.group1()),
            Slot::IccIgrpen1 => {
                self.gic.configure(self.gic.priority_mask(), v & 1 != 0);
            }
            Slot::Nzcv => self.pstate.nzcv = ((v >> 28) & 15) as u8,
            Slot::Daif => self.pstate.daif = InterruptMasks(((v >> 6) & 15) as u8),
            Slot::Pan => self.pstate.pan = v & (1 << 22) != 0,
            Slot::Uao => self.pstate.uao = v & (1 << 23) != 0,
            Slot::Spsel => {
                self.pstate.sp = if v & 1 == 0 {
                    StackSelect::El0
                } else {
                    StackSelect::El1
                }
            }
            Slot::CurrentEl | Slot::Ctr | Slot::Dczid => {
                return Err(SystemAccessException {
                    syndrome: Syndrome(0x0200_0000),
                });
            }
        }
        Ok(())
    }
    /// Whether EL1 finds what it wants there. If not, its machine stops, because the kernel needs something that we
    /// don't have. (A program that uses such a register gets an exception.)
    pub(crate) fn can(
        &self,
        r: SystemRegister,
        direction: SystemDirection,
        rt: OperandRegister,
    ) -> bool {
        let has =
            cpu_profile::read_id(r).is_some() || is_physical_count(r) || Slot::decode(r).is_some();
        let value = self.read_operand(rt).0;
        has && (direction == SystemDirection::Read
            || match Slot::decode(r) {
                // Vector registers never trap.
                Some(Slot::Cpacr) => value == CPACR_ALL,
                // No single steps, breakpoints or watchpoints. Only that EL0 may not use the debugger's channel, which
                // it can't here.
                Some(Slot::Mdscr) => value & !MDSCR_TDCC == 0,
                // The controller has no other way in than these registers.
                Some(Slot::IccSre) => value & 1 != 0,
                _ => true,
            })
    }
    fn access(
        &self,
        r: SystemRegister,
        rt: OperandRegister,
        read: bool,
    ) -> Result<Slot, SystemAccessException> {
        let undefined = SystemAccessException {
            syndrome: Syndrome(0x0200_0000),
        };
        let slot = Slot::decode(r).ok_or(undefined)?;
        if (read && matches!(slot, Slot::Named(NamedSlot::IccEoir1 | NamedSlot::IccSgi1r)))
            || (!read
                && matches!(
                    slot,
                    Slot::CurrentEl
                        | Slot::Ctr
                        | Slot::Dczid
                        | Slot::Named(NamedSlot::Cntvct | NamedSlot::Mpidr | NamedSlot::IccIar1)
                ))
            || (matches!(slot, Slot::SpEl0) && self.pstate.sp == StackSelect::El0)
        {
            return Err(undefined);
        }
        if self.pstate.el == ExceptionLevel::El0
            && !read
            && matches!(slot, Slot::Named(NamedSlot::Cntfrq))
        {
            return Err(undefined);
        }
        let allowed = match slot {
            Slot::Named(NamedSlot::TpidrEl0 | NamedSlot::Fpcr | NamedSlot::Fpsr) | Slot::Nzcv => {
                true
            }
            Slot::Named(NamedSlot::TpidrroEl0) => read,
            Slot::Named(NamedSlot::Cntfrq) => read && self.el1.cntkctl.0 & 3 != 0,
            Slot::Named(NamedSlot::Cntvct) => read && self.el1.cntkctl.0 & 2 != 0,
            Slot::Named(NamedSlot::CntvCtl | NamedSlot::CntvCval) | Slot::CntvTval => {
                self.el1.cntkctl.0 & (1 << 8) != 0
            }
            Slot::Ctr => self.el1.sctlr.uct(),
            Slot::Dczid => true,
            Slot::Daif => self.el1.sctlr.0 & (1 << 9) != 0,
            _ => false,
        };
        let allowed = allowed || (read && wrong!(ProgramsReadTheKernels));
        if self.pstate.el == ExceptionLevel::El0 && !allowed {
            if !matches!(
                slot,
                Slot::Daif
                    | Slot::Ctr
                    | Slot::CntvTval
                    | Slot::Named(
                        NamedSlot::Cntfrq
                            | NamedSlot::Cntvct
                            | NamedSlot::CntvCtl
                            | NamedSlot::CntvCval
                    )
            ) {
                return Err(undefined);
            }
            return Err(SystemAccessException::sys64(r, rt, read));
        }
        Ok(slot)
    }
}
#[derive(Clone, Copy)]
enum Slot {
    Named(NamedSlot),
    Elr,
    Spsr,
    Esr,
    Far,
    Vbar,
    Sctlr,
    Tpidr,
    SpEl0,
    Tcr,
    Mair,
    Cntkctl,
    Cpacr,
    Mdscr,
    IccSre,
    IccPmr,
    IccIgrpen1,
    CntvTval,
    Nzcv,
    Daif,
    Pan,
    Uao,
    Spsel,
    CurrentEl,
    Ctr,
    Dczid,
}
impl Slot {
    /// Whether an access observes the count: the count itself, the timer
    /// condition (ISTATUS), TimerValue, and the IRQ acknowledge, whose
    /// timer line derives from the count.
    fn reads_counter(self) -> bool {
        matches!(
            self,
            Self::Named(NamedSlot::Cntvct | NamedSlot::CntvCtl | NamedSlot::IccIar1)
                | Self::CntvTval
        )
    }

    fn decode(r: SystemRegister) -> Option<Self> {
        use NamedSystemRegister as N;
        Some(match N::from_encoding(r) {
            N::Ttbr0El1 => Self::Named(NamedSlot::Ttbr0),
            N::Ttbr1El1 => Self::Named(NamedSlot::Ttbr1),
            N::SpEl0 => Self::SpEl0,
            N::TpidrEl0 => Self::Named(NamedSlot::TpidrEl0),
            N::TpidrroEl0 => Self::Named(NamedSlot::TpidrroEl0),
            N::ContextidrEl1 => Self::Named(NamedSlot::Contextidr),
            N::CtrEl0 => Self::Ctr,
            N::DczidEl0 => Self::Dczid,
            N::Fpcr => Self::Named(NamedSlot::Fpcr),
            N::Fpsr => Self::Named(NamedSlot::Fpsr),
            N::Daif => Self::Daif,
            N::Pan => Self::Pan,
            N::ParEl1 => Self::Named(NamedSlot::Par),
            N::CntfrqEl0 => Self::Named(NamedSlot::Cntfrq),
            N::CntvctEl0 => Self::Named(NamedSlot::Cntvct),
            N::CntvCtlEl0 => Self::Named(NamedSlot::CntvCtl),
            N::CntvCvalEl0 => Self::Named(NamedSlot::CntvCval),
            N::MpidrEl1 => Self::Named(NamedSlot::Mpidr),
            N::IccIar1El1 => Self::Named(NamedSlot::IccIar1),
            N::IccEoir1El1 => Self::Named(NamedSlot::IccEoir1),
            N::IccSgi1rEl1 => Self::Named(NamedSlot::IccSgi1r),
            N::IccSreEl1 => Self::IccSre,
            N::IccPmrEl1 => Self::IccPmr,
            N::IccIgrpen1El1 => Self::IccIgrpen1,
            N::Unnamed(_) => match (r.op0, r.op1, r.crn, r.crm, r.op2) {
                (3, 0, 4, 0, 1) => Self::Elr,
                (3, 0, 4, 0, 0) => Self::Spsr,
                (3, 0, 5, 2, 0) => Self::Esr,
                (3, 0, 6, 0, 0) => Self::Far,
                (3, 0, 12, 0, 0) => Self::Vbar,
                (3, 0, 1, 0, 0) => Self::Sctlr,
                (3, 0, 13, 0, 4) => Self::Tpidr,
                (3, 0, 2, 0, 2) => Self::Tcr,
                (3, 0, 10, 2, 0) => Self::Mair,
                (3, 0, 14, 1, 0) => Self::Cntkctl,
                (3, 0, 1, 0, 2) => Self::Cpacr,
                (2, 0, 0, 2, 2) => Self::Mdscr,
                (3, 3, 14, 3, 0) => Self::CntvTval,
                (3, 3, 4, 2, 0) => Self::Nzcv,
                (3, 0, 4, 2, 4) => Self::Uao,
                (3, 0, 4, 2, 0) => Self::Spsel,
                (3, 0, 4, 2, 2) => Self::CurrentEl,
                _ => return None,
            },
        })
    }
}

/// D13 named register backing. The provider advances CNTVCT; the virtual
/// timer's condition and the GIC CPU interface (`CpuState::gic`) derive
/// interrupt state from it. FP access is enabled
/// in this EL0/EL1 profile (no EL2/EL3 or FP access traps).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NamedRegisters {
    pub ttbr0: SystemValue,
    pub ttbr1: SystemValue,
    pub tpidrel0: SystemValue,
    pub tpidrroel0: SystemValue,
    pub contextidr: SystemValue,
    pub fpcr: SystemValue,
    pub fpsr: SystemValue,
    pub par: SystemValue,
    pub cntfrq: SystemValue,
    pub cntvct: SystemValue,
    pub cntvctl: SystemValue,
    pub cntvcval: SystemValue,
    pub mpidr: SystemValue,
}
#[derive(Clone, Copy)]
enum NamedSlot {
    Ttbr0,
    Ttbr1,
    TpidrEl0,
    TpidrroEl0,
    Contextidr,
    Fpcr,
    Fpsr,
    Par,
    Cntfrq,
    Cntvct,
    CntvCtl,
    CntvCval,
    Mpidr,
    IccIar1,
    IccEoir1,
    IccSgi1r,
}
// This CPU exposes FPCR exception enables as RAZ/WI. Native blocks
// must not inherit optional host floating-point traps.
pub(crate) const FPCR_MASK: u64 = 0x07c0_0000;
pub(crate) const FPSR_MASK: u64 = 0x0800_009f;

impl NamedRegisters {
    fn read(&self, slot: NamedSlot) -> SystemValue {
        match slot {
            NamedSlot::Ttbr0 => self.ttbr0,
            NamedSlot::Ttbr1 => self.ttbr1,
            NamedSlot::TpidrEl0 => self.tpidrel0,
            NamedSlot::TpidrroEl0 => self.tpidrroel0,
            NamedSlot::Contextidr => self.contextidr,
            NamedSlot::Fpcr => SystemValue(self.fpcr.0 & FPCR_MASK),
            NamedSlot::Fpsr => SystemValue(self.fpsr.0 & FPSR_MASK),
            NamedSlot::Par => self.par,
            NamedSlot::Cntfrq => SystemValue(self.cntfrq.0 & 0xffff_ffff),
            NamedSlot::Cntvct => self.cntvct,
            NamedSlot::CntvCtl => self.cntvctl,
            NamedSlot::CntvCval => self.cntvcval,
            // Aff3, U, MT and Aff2:Aff0 come from the virtual CPU topology.
            // D13.2.99 defines bit 31 as RES1 and other bits as RES0.
            NamedSlot::Mpidr => SystemValue((self.mpidr.0 & 0xff_41ff_ffff) | (1 << 31)),
            // Served by `CpuState::mrs` (IAR) or write-only (EOIR, SGI1R).
            NamedSlot::IccIar1 | NamedSlot::IccEoir1 | NamedSlot::IccSgi1r => SystemValue(0),
        }
    }
    fn write(&mut self, slot: NamedSlot, value: SystemValue) {
        match slot {
            NamedSlot::Ttbr0 => self.ttbr0 = value,
            NamedSlot::Ttbr1 => self.ttbr1 = value,
            NamedSlot::TpidrEl0 => self.tpidrel0 = value,
            NamedSlot::TpidrroEl0 => self.tpidrroel0 = value,
            NamedSlot::Contextidr => self.contextidr = SystemValue(value.0 & 0xffff_ffff),
            // C5.2.7/C5.2.8. This AArch64-only profile exposes baseline
            // FP control/status storage, with AArch32, FP16 and AFP fields RAZ.
            NamedSlot::Fpcr => self.fpcr = SystemValue(value.0 & FPCR_MASK),
            NamedSlot::Fpsr => self.fpsr = SystemValue(value.0 & FPSR_MASK),
            NamedSlot::Par => self.par = value,
            NamedSlot::Cntfrq => self.cntfrq = SystemValue(value.0 & 0xffff_ffff),
            NamedSlot::Cntvct => self.cntvct = value,
            // D13.8.25: ENABLE and IMASK; ISTATUS is derived on read.
            NamedSlot::CntvCtl => self.cntvctl = SystemValue(value.0 & 3),
            NamedSlot::CntvCval => self.cntvcval = value,
            NamedSlot::Mpidr => self.mpidr = value,
            // Served by `CpuState::msr` (EOIR, SGI1R) or read-only (IAR).
            NamedSlot::IccIar1 | NamedSlot::IccEoir1 | NamedSlot::IccSgi1r => {}
        }
    }
}
