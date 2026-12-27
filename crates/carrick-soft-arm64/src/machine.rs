//! The soft CPU as a backend, like a hypervisor's. The numbers are those of `carrick-hvf`, so a kernel sees the same
//! machine.
//!
//! A CPU leaves its blocks for this file to ring, to stop, to sleep, and to take in what has come for it. Only the first
//! two are exits. The rest is inside the machine, as it is under a hypervisor.
use crate::cpu::Cpu;
use crate::dispatch::Stop as Left;
use crate::handler::Event;
use crate::interrupts::{DISTRIBUTOR, HOST_INTERRUPT, REDISTRIBUTORS, affinity};
use crate::memory::Shared;
use crate::state::{
    CounterSource, CpuState, ProgramCounter, Pstate, RegisterValue, SavedPstate, SystemValue,
};
use crate::translate::GuestInstruction;
use crate::{Hint, Immediate16, Instruction, OperandRegister, SystemDirection, SystemRegister};
use carrick_machine::{
    Backend, BackendFault, Bell, Counter, CpuError, CpuId, CreateError, EntryState, Gpa, GuestRam,
    HaltCode, HostFacts, HostTicks, ImageFile, Images, Kick, Machine, MapError, RAM_BASE,
    RegisterFile, Sealed, Seat, Seated, Stop, Ticks, VmConfig, most_ram,
};
use carrick_soft::{LeafAccess, budget::TranslationBudget};
use carrick_wire::{REACH, arm64, wrong};
use core::{arch::asm, num::NonZeroU64};
use std::io;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering::Relaxed},
};
use std::time::Duration;

/// A machine whose CPUs are threads of this process, and nothing else.
pub struct Soft {
    shared: Arc<Shared>,
    bell: Arc<dyn Bell>,
    kicks: Vec<Kick<()>>,
    /// Every ring, halt and kick, on all CPUs.
    exits: AtomicU64,
    clock: NonZeroU64,
    /// The one that every CPU of the guest reads.
    counter: Counter,
}

/// 40 bits, as `ID_AA64MMFR0_EL1` tells the guest.
const PHYSICAL_REACH: u64 = 1 << crate::cpu_profile::PA_BITS;
const _: () = assert!(PHYSICAL_REACH >= REACH);

impl Backend for Soft {
    type Cpu = SoftCpu;
    type Options = ();
    const MACHINE: Machine = Machine::AARCH64;

    fn create(
        cfg: &VmConfig,
        _: (),
        bell: Arc<dyn Bell>,
    ) -> Result<(Soft, HostFacts), CreateError> {
        // The guest's instructions run as they are.
        if let Some(what) = host_lacks() {
            return Err(CreateError::Lacks(what));
        }
        let clock = NonZeroU64::new(clock_hz());
        let clock = clock.ok_or(CreateError::Lacks("a clock whose speed it knows"))?;
        let images = Images::after(cfg.ram, PHYSICAL_REACH)?;
        let ram = Arc::new(GuestRam::new(RAM_BASE, cfg.ram)?);
        let counter = Counter::begin(host_ticks);
        let facts = HostFacts {
            counter_hz: clock,
            max_ram: most_ram(PHYSICAL_REACH),
            images_base: images.base(),
            images_len: images.room(),
            platform: {
                let mut platform = [0; 4];
                platform[arm64::DISTRIBUTOR] = DISTRIBUTOR;
                platform[arm64::REDISTRIBUTORS] = REDISTRIBUTORS;
                platform[arm64::HOST_INTERRUPT] = HOST_INTERRUPT.into();
                platform
            },
        };
        let shared = Shared::new(ram, images, cfg.cpus, TranslationBudget::DEFAULT);
        let shared = shared.ok_or(CreateError::Lacks("memory for the code of so many CPUs"))?;
        let cpus = cfg.cpus.get();
        let soft = Soft {
            shared: Arc::new(shared),
            bell,
            kicks: (0..cpus).map(|_| Kick::new()).collect(),
            exits: AtomicU64::new(0),
            clock,
            counter,
        };
        Ok((soft, facts))
    }
    fn ram(&self) -> &Arc<GuestRam> {
        self.shared.ram()
    }
    fn now(&self) -> Ticks {
        if wrong!(ItsCounterIsTheHosts) {
            return Ticks(host_ticks().0);
        }
        self.counter.now()
    }
    fn map_image(&self, image: ImageFile) -> Result<Gpa, MapError> {
        self.shared.images().add(image, |_, _, _| Ok(()))
    }
    fn bind(self: &Arc<Self>, seat: Seat, entry: &EntryState) -> Result<SoftCpu, CpuError> {
        SoftCpu::new(self.clone(), seat, entry).map_err(CpuError)
    }
    fn interrupt(&self, cpu: CpuId) {
        self.shared.interrupts.host_raises(cpu);
    }
    fn kick(&self, cpu: CpuId) {
        let door = self.shared.interrupts.door(cpu);
        self.kicks[cpu.0 as usize].send(|()| {
            door.control.kick();
            door.wake();
        });
    }
    fn entry_refusals(&self) -> u64 {
        0
    }
    fn entry_moves(&self) -> u64 {
        0
    }
    fn image_misses(&self) -> u64 {
        0
    }
    fn exits(&self) -> u64 {
        self.exits.load(Relaxed)
    }
}

/// Linux answers for the host's CPU, as it does for any program.
fn host_lacks() -> Option<&'static str> {
    // SAFETY: always allowed.
    if unsafe { libc::getauxval(libc::AT_HWCAP) } & libc::HWCAP_CPUID == 0 {
        return Some("a Linux that shows the ID registers of its CPU");
    }
    let read = |register| {
        let value: u64;
        // SAFETY: each only reads a register that Linux shows.
        unsafe {
            match register {
                arm64::ID_AA64PFR0_EL1 => asm!("mrs {}, ID_AA64PFR0_EL1", out(reg) value),
                arm64::ID_AA64ISAR0_EL1 => asm!("mrs {}, ID_AA64ISAR0_EL1", out(reg) value),
                other => unreachable!("nobody has read {other:#x}"),
            }
        }
        value
    };
    arm64::lacks(&arm64::SHOWN, read)
}

pub struct SoftCpu {
    vm: Arc<Soft>,
    seat: Seated,
    cpu: Cpu,
    /// The version of the interrupt controller's settings that the CPU knows.
    settings: u64,
}
impl SoftCpu {
    fn new(vm: Arc<Soft>, seat: Seat, entry: &EntryState) -> io::Result<SoftCpu> {
        let id = seat.id();
        let size = vm.kicks.len();
        let Some(kick) = vm.kicks.get(id.0 as usize) else {
            let what = format!("cpu seat {} exceeds machine size {size}", id.0);
            return Err(io::Error::new(io::ErrorKind::InvalidInput, what));
        };
        let state = start(id, entry, vm.clock, vm.counter.began())?;
        let cpu = Cpu::new(vm.shared.clone(), id, state);
        let cpu =
            cpu.map_err(|why| io::Error::other(format!("no memory for its code: {why:?}")))?;
        kick.listen(()).map_err(|_| {
            let what = "this thread already listens for another CPU, or another one for this";
            io::Error::new(io::ErrorKind::AlreadyExists, what)
        })?;
        vm.shared.interrupts.door(id).sit();
        Ok(SoftCpu {
            seat: seat.sit(),
            cpu,
            settings: 0,
            vm,
        })
    }

    /// Until something has come that the CPU has to look at, or its timer is due.
    fn sleep(&mut self) {
        let id = self.seat.id();
        let interrupts = &self.vm.shared.interrupts;
        let state = &mut self.cpu.state;
        loop {
            interrupts.collect(id, &mut self.settings, &mut state.gic);
            state.sample_counter();
            if state.irq_pending() || interrupts.door(id).control.requested() {
                return;
            }
            // Whoever brings something calls `unpark` after it. So if it came after our look, this returns at once.
            // A timer that is due and brings no interrupt is switched off at the interrupt controller. It won't wake us by itself.
            let now = state.named.cntvct.0;
            match state.virtual_timer_deadline().filter(|&due| due > now) {
                Some(due) => std::thread::park_timeout(time_of(due - now, self.vm.clock)),
                None => std::thread::park(),
            }
        }
    }
    /// Counts an exit, and says why the CPU left if that is the end of it.
    fn called(&mut self, number: Immediate16) -> Option<Stop> {
        match number.value() {
            arm64::HVC_BELL => {
                self.vm.bell.ring(self.seat.id());
                None
            }
            arm64::HVC_HALT => {
                let code = general(&self.cpu.state, 0);
                Some(Stop::Halted(HaltCode((code & 0xffff_ffff) as u32)))
            }
            other => Some(broken(format!("the guest called with {other:#x}"))),
        }
    }
}
impl carrick_soft::GuardedCpu for SoftCpu {
    #[cold]
    #[inline(never)]
    fn break_on_panic(&mut self) {
        self.cpu.break_on_panic();
    }
}

impl carrick_machine::Cpu for SoftCpu {
    fn seat(&self) -> &Seated {
        &self.seat
    }
    fn run(&mut self, _: &Sealed) -> Stop {
        if self.cpu.is_broken() {
            return broken("the soft CPU panicked and cannot run again".to_owned());
        }
        carrick_soft::guard_panic(self, |this| {
            let id = this.seat.id();
            loop {
                if this.vm.kicks[id.0 as usize].wanted() {
                    return Stop::Kicked;
                }
                let interrupts = &this.vm.shared.interrupts;
                interrupts.collect(id, &mut this.settings, &mut this.cpu.state.gic);
                let (_, left) = this.cpu.run(u64::MAX);
                match left {
                    Left::Kicked => {
                        this.vm.exits.fetch_add(1, Relaxed);
                    }
                    Left::SgiSent => {
                        for value in core::mem::take(&mut this.cpu.state.sgi_writes) {
                            this.vm.shared.interrupts.cpu_sends(id, value);
                        }
                    }
                    Left::Event {
                        event: Event::Hint(Hint::Wfi),
                        ..
                    } => this.sleep(),
                    // The CPU may go on whenever it likes. Whoever it waits for may need this one to run.
                    Left::Event {
                        event: Event::Hint(_),
                        ..
                    } => std::thread::yield_now(),
                    Left::Event {
                        event: Event::ProviderExit(call),
                        ..
                    } => {
                        this.vm.exits.fetch_add(1, Relaxed);
                        if let Some(stop) = this.called(call.immediate) {
                            return stop;
                        }
                    }
                    // Something has come, or there is more to run.
                    Left::Reschedule | Left::GoOut | Left::Budget => {}
                    other => {
                        this.vm.exits.fetch_add(1, Relaxed);
                        return broken(this.why(other));
                    }
                }
            }
        })
    }
    fn registers(&mut self) -> Result<RegisterFile, CpuError> {
        let state = &mut self.cpu.state;
        let mut all: Vec<_> = (GENERAL.iter().zip(0..))
            .map(|(&name, number)| (name, general(state, number)))
            .collect();
        all.push(("PC", state.pc.0));
        all.push(("CPSR", state.pstate.save().0));
        all.extend(SPECIAL.map(|(name, _, register)| (name, *register(state))));
        Ok(RegisterFile(all))
    }
}
impl SoftCpu {
    /// Why the CPU can't go on.
    fn why(&self, left: Left<crate::host::HostError>) -> String {
        match left {
            Left::Broken => "the soft CPU panicked and cannot run again".to_owned(),
            Left::Event {
                event: Event::MemoryFault(fault),
                ..
            } => {
                let at = fault.address.0;
                if self.vm.shared.interrupts.is_at(at) {
                    return format!(
                        "the soft CPU's interrupt controller can't do what the guest wants at {at:#x}"
                    );
                }
                match fault.access {
                    LeafAccess::Write => format!("the guest wrote to {at:#x}, which isn't RAM"),
                    LeafAccess::Read => {
                        format!("the guest read {at:#x}, where there is nothing")
                    }
                    LeafAccess::Execute => {
                        format!("the guest ran {at:#x}, where there is nothing")
                    }
                }
            }
            Left::Tables(refused)
            | Left::Event {
                event: Event::Translation(refused),
                ..
            } => format!("the soft CPU can't use the kernel's page tables: {refused:?}"),
            Left::Fetch(at) => format!("the guest ran {:#x}, where there is nothing", at.0),
            Left::Event {
                event: Event::Unsupported,
                instruction,
            } => self.lacks(&instruction),
            other => format!("the soft CPU can't go on: {other:?}"),
        }
    }
    /// For an instruction that a real CPU would run.
    fn lacks(&self, what: &GuestInstruction) -> String {
        let at = what.pc().0;
        if let Instruction::SystemAccess(access) = what.instruction() {
            let SystemRegister {
                op0,
                op1,
                crn,
                crm,
                op2,
            } = access.encoding;
            let name = format!("S{op0}_{op1}_C{crn}_C{crm}_{op2}");
            return match access.direction {
                SystemDirection::Read => {
                    format!("the soft CPU has no {name}, which the kernel reads at {at:#x}")
                }
                SystemDirection::Write => {
                    let value = self.cpu.state.read_operand(access.rt).0;
                    format!(
                        "the soft CPU can't have {value:#x} in {name}, which the kernel writes at {at:#x}"
                    )
                }
            };
        }
        let (word, kind) = (what.word(), what.instruction());
        if kind == Instruction::Unallocated {
            return format!(
                "the kernel runs {word:#010x} at {at:#x}, which the soft CPU doesn't know"
            );
        }
        format!("the soft CPU can't run {word:#010x} at {at:#x}: {kind:?}")
    }
}
impl Drop for SoftCpu {
    fn drop(&mut self) {
        let id = self.seat.id();
        self.vm.kicks[id.0 as usize].stop_listening();
        self.vm.shared.interrupts.door(id).leave();
    }
}

fn broken(why: String) -> Stop {
    Stop::Broken(BackendFault(why))
}

/// What the kernel file asks for, then the arguments.
fn start(
    id: CpuId,
    entry: &EntryState,
    clock: NonZeroU64,
    began: HostTicks,
) -> io::Result<CpuState> {
    let flags = Pstate::restore(SavedPstate(arm64::START_FLAGS));
    let mut state = CpuState::default();
    state.pc = ProgramCounter(entry.pc);
    state.pstate = flags.ok_or_else(|| io::Error::other("no CPU starts like this"))?;
    // All CPUs get the same beginning, so they agree.
    state.counter = if wrong!(OnlyTheFirstSoftCpuBegins) && id != CpuId(0) {
        CounterSource::host(HostTicks(0))
    } else {
        CounterSource::host(began)
    };
    state.named.cntfrq = SystemValue(clock.get());
    state.named.mpidr = SystemValue(affinity(id));
    for wanted in &entry.registers {
        let mut all = SPECIAL.into_iter();
        let Some((_, _, register)) = all.find(|&(_, number, _)| number == wanted.register) else {
            let what = format!("the kernel file sets register {:#x}", wanted.register);
            return Err(io::Error::new(io::ErrorKind::InvalidInput, what));
        };
        *register(&mut state) = wanted.value;
    }
    for (number, value) in [(0, entry.record), (1, id.0.into())] {
        state.write_operand(
            OperandRegister::Gpr(number_of(number)),
            RegisterValue(value),
        );
    }
    Ok(state)
}

fn number_of(number: u8) -> crate::Gpr {
    crate::Gpr::new(number).expect("one of 31")
}
fn general(state: &CpuState, number: u8) -> u64 {
    state
        .read_operand(OperandRegister::Gpr(number_of(number)))
        .0
}
const GENERAL: [&str; 31] = [
    "X0", "X1", "X2", "X3", "X4", "X5", "X6", "X7", "X8", "X9", "X10", "X11", "X12", "X13", "X14",
    "X15", "X16", "X17", "X18", "X19", "X20", "X21", "X22", "X23", "X24", "X25", "X26", "X27",
    "X28", "X29", "X30",
];
/// What a kernel file may set, and what a crash report shows: the name, the number that a [`RegisterValue`] uses, and
/// the place.
///
/// [`RegisterValue`]: carrick_machine::RegisterValue
type Special = (&'static str, u32, fn(&mut CpuState) -> &mut u64);
const SPECIAL: [Special; 14] = [
    ("SCTLR_EL1", arm64::SCTLR_EL1, |s| &mut s.el1.sctlr.0),
    ("TCR_EL1", arm64::TCR_EL1, |s| &mut s.el1.tcr.0),
    ("MAIR_EL1", arm64::MAIR_EL1, |s| &mut s.el1.mair.0),
    ("TTBR0_EL1", arm64::TTBR0_EL1, |s| &mut s.named.ttbr0.0),
    ("TTBR1_EL1", arm64::TTBR1_EL1, |s| &mut s.named.ttbr1.0),
    ("VBAR_EL1", 0xc600, |s| &mut s.el1.vbar.0),
    ("TPIDR_EL1", 0xc684, |s| &mut s.el1.tpidr.0),
    ("SP_EL0", 0xc208, |s| &mut s.sp_el0.0),
    ("SP_EL1", 0xe208, |s| &mut s.sp_el1.0),
    ("ELR_EL1", 0xc201, |s| &mut s.el1.elr.0),
    ("SPSR_EL1", 0xc200, |s| &mut s.el1.spsr.0),
    ("ESR_EL1", 0xc290, |s| &mut s.el1.esr.0),
    ("FAR_EL1", 0xc300, |s| &mut s.el1.far.0),
    ("CNTV_CVAL_EL0", 0xdf1a, |s| &mut s.named.cntvcval.0),
];

/// The host's counter, which every CPU of the host shares.
pub(crate) fn host_ticks() -> HostTicks {
    let now;
    // SAFETY: Linux lets every program read it. The barrier keeps the read from moving before earlier work.
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) now, options(nostack)) };
    HostTicks(now)
}
fn clock_hz() -> u64 {
    let hz: u64;
    // SAFETY: Linux lets every program read it.
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nomem, nostack)) };
    hz
}
/// Never more than a day, so that nothing overflows. Whoever sleeps looks again.
fn time_of(ticks: u64, clock: NonZeroU64) -> Duration {
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);
    // Rounded up, or the CPU would wake just before the time and go back to sleep for nothing.
    Ticks(ticks).since_zero(clock).min(DAY) + Duration::from_nanos(1)
}
