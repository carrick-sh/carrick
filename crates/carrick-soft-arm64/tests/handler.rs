//! Exit-handler known answers, derived from the Arm ARM DDI0487G.a
//! instruction pseudocode (C6.2) and exception entry/return (D1.10/D1.11).
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#![expect(
    clippy::disallowed_methods,
    clippy::little_endian_bytes,
    reason = "imported from spike/4398-arm at 49f34e65f8: 1.7c"
)]
use carrick_soft_arm64::exception::Syndrome;
use carrick_soft_arm64::handler::{
    AtomicOrdering, Event, ExclusiveMonitor, ExclusiveRefusal, ExclusiveShape, ExclusiveValue,
    GuestMemory, MemoryFault, Outcome, execute,
};
use carrick_soft_arm64::state::*;
use carrick_soft_arm64::translate::GuestInstruction;
use carrick_soft_arm64::{Gpr, Hint, OperandRegister, TlbiOperation};
use std::collections::BTreeMap;

mod support;

const PC: u64 = 0x2d04_0000_1000;
const VBAR: u64 = 0x2d04_0000_8000;

/// One 4 KiB page of test memory.
struct TestPage([u8; TEST_PAGE as usize]);
const TEST_PAGE: u64 = 4096;

/// Page-granular test bytes: a page exists once a byte in it was written or
/// exclusively loaded, so `is_empty` still says nothing was touched.
type TestPages = BTreeMap<u64, Box<TestPage>>;

fn page_byte(map: &TestPages, a: u64) -> u8 {
    map.get(&(a & !(TEST_PAGE - 1)))
        .map_or(0, |p| p.0[(a % TEST_PAGE) as usize])
}

fn page_set(map: &mut TestPages, a: u64, v: u8) {
    map.entry(a & !(TEST_PAGE - 1))
        .or_insert_with(|| Box::new(TestPage([0; TEST_PAGE as usize])))
        .0[(a % TEST_PAGE) as usize] = v;
}

/// Flat byte-addressed guest memory over [0x10000, 0x20000) plus the code page.
#[derive(Default)]
struct Flat {
    bytes: TestPages,
}

impl Flat {
    fn mapped(a: u64) -> bool {
        (0x10000..0x20000).contains(&a) || (PC..PC + 0x100).contains(&a)
    }
    fn put(&mut self, a: u64, v: u64) {
        self.write(VirtualAddress(a), &v.to_le_bytes()).unwrap();
    }
    fn get(&self, a: u64) -> u64 {
        u64::from_le_bytes(core::array::from_fn(|i| {
            page_byte(&self.bytes, a + i as u64)
        }))
    }
    fn unmapped(address: VirtualAddress, len: usize) -> Result<(), MemoryFault> {
        match (address.0..address.0 + len as u64).find(|a| !Self::mapped(*a)) {
            Some(a) => Err(MemoryFault {
                access: carrick_soft::LeafAccess::Read,
                address: VirtualAddress(a),
            }),
            None => Ok(()),
        }
    }
    fn read_raw(
        map: &TestPages,
        address: VirtualAddress,
        bytes: &mut [u8],
    ) -> Result<(), MemoryFault> {
        for (i, b) in bytes.iter_mut().enumerate() {
            let a = address.0 + i as u64;
            Self::unmapped(VirtualAddress(a), 1)?;
            *b = page_byte(map, a);
        }
        Ok(())
    }
    fn write_raw(
        map: &mut TestPages,
        address: VirtualAddress,
        bytes: &[u8],
    ) -> Result<(), MemoryFault> {
        Self::unmapped(address, bytes.len())?;
        for (i, b) in bytes.iter().enumerate() {
            page_set(map, address.0 + i as u64, *b);
        }
        Ok(())
    }
}

impl GuestMemory for Flat {
    fn read(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        Self::read_raw(&self.bytes, address, bytes)
    }
    fn write(&mut self, address: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
        Self::write_raw(&mut self.bytes, address, bytes)
    }
    fn exclusive_load(
        &mut self,
        address: VirtualAddress,
        shape: ExclusiveShape,
        _ordering: AtomicOrdering,
    ) -> Result<ExclusiveValue, ExclusiveRefusal> {
        Ok(support::load(self, address, shape)?)
    }
    fn exclusive_store(
        &mut self,
        address: VirtualAddress,
        shape: ExclusiveShape,
        value: ExclusiveValue,
        _ordering: AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        support::store(self, address, shape, value)
    }
}

fn x(n: u8) -> OperandRegister {
    OperandRegister::Gpr(Gpr::new(n).unwrap())
}

struct Rig {
    cpu: CpuState,
    monitor: ExclusiveMonitor,
    memory: Flat,
}

impl Rig {
    fn el1() -> Self {
        let mut cpu = CpuState::default();
        cpu.pstate.el = ExceptionLevel::El1;
        cpu.pstate.sp = StackSelect::El1;
        cpu.el1.vbar = VirtualAddress(VBAR);
        cpu.pc = ProgramCounter(PC);
        Self {
            cpu,
            monitor: ExclusiveMonitor::default(),
            memory: Flat::default(),
        }
    }
    fn el0() -> Self {
        let mut r = Self::el1();
        r.cpu.pstate.el = ExceptionLevel::El0;
        r.cpu.pstate.sp = StackSelect::El0;
        r
    }
    fn set(&mut self, n: u8, v: u64) {
        self.cpu.write_operand(x(n), RegisterValue(v));
    }
    fn get(&self, n: u8) -> u64 {
        self.cpu.read_operand(x(n)).0
    }
    fn run(&mut self, word: u32) -> Outcome {
        let i = GuestInstruction::decode(self.cpu.pc, word);
        execute(&mut self.cpu, &mut self.monitor, &mut self.memory, &i)
    }
    fn pc(&self) -> u64 {
        self.cpu.pc.0
    }
}

#[test]
fn mrs_reads_into_rt_and_advances() {
    let mut r = Rig::el1();
    r.cpu.el1.sctlr = Sctlr(0x30d0_0800);
    assert_eq!(r.run(0xd5381003), Outcome::Continue); // mrs x3, sctlr_el1
    assert_eq!((r.get(3), r.pc()), (0x30d0_0800, PC + 4));
}

/// A kernel that needs more than we have stops there, by name. An exception would say that the kernel is wrong. A program
/// gets one, because the ID registers don't promise it any of these.
#[test]
fn a_kernel_stops_at_an_instruction_that_we_dont_have() {
    // ptrue p0.b; dc cisw, x0; and what no CPU has.
    for word in [0x2518_e3e0, 0xd508_7e40, 0xffff_ffff] {
        let mut r = Rig::el1();
        assert_eq!(r.run(word), Outcome::Event(Event::Unsupported), "{word:#x}");
        assert_eq!(r.pc(), PC);
        assert_eq!(Rig::el0().run(word), Outcome::Fault, "{word:#x}");
    }
    // `udf #0` is there to be undefined.
    assert_eq!(Rig::el1().run(0), Outcome::Fault);
}

/// `SCTLR_EL1.SA` (bit 3) is for EL1 and `SA0` (bit 4) for EL0. Without its bit an odd stack pointer is like any address.
#[test]
fn an_odd_stack_pointer_faults_where_the_kernel_wants_it() {
    // ldr x9, [sp]; stp x9, x10, [sp, #-16]!; ldxr x9, [sp]; ldr d0, [sp]; ld1 {v0.16b}, [sp]
    let words = [
        0xf940_03e9,
        0xa9bf_2be9,
        0xc85f_7fe9,
        0xfd40_03e0,
        0x4c40_73e0,
    ];
    // ldadd x9, x10, [sp]; cas x9, x10, [sp]. Programs don't have them on this CPU.
    let atomics = [0xf829_03ea, 0xc8a9_7fea];
    let prefetch = 0xf980_03e0;
    for (el, bit) in [(0, 0), (0, 8), (0, 16), (1, 0), (1, 8), (1, 16)] {
        let atomics = atomics.iter().filter(|_| el == 1);
        for &word in words.iter().chain(atomics).chain([&prefetch]) {
            let mut r = if el == 0 { Rig::el0() } else { Rig::el1() };
            r.cpu
                .write_operand(OperandRegister::Sp, RegisterValue(0x1_1008));
            r.cpu.el1.sctlr = Sctlr(bit);
            let faults = word != prefetch && (el, bit) == (el, if el == 0 { 16 } else { 8 });
            let want = if faults {
                Outcome::Fault
            } else {
                Outcome::Continue
            };
            assert_eq!(r.run(word), want, "{word:#x} at EL{el}, SCTLR_EL1 {bit:#x}");
            if faults {
                assert_eq!(r.cpu.el1.esr, Syndrome((0x26 << 26) | (1 << 25)));
                assert_eq!(r.cpu.el1.elr, ProgramCounter(PC));
            }
        }
    }
}

#[test]
fn production_sysreg_roundtrips_obey_register_widths() {
    // MSR encodings for the read/write registers in the typed ELF and vector
    // census, with inputs and readback derived from DDI0487G.a C5.2/D13.2.
    for (msr, input, expected) in [
        (0xd5182000, 0x0000_1234_5678_9000, 0x0000_1234_5678_9000), // TTBR0_EL1
        (0xd5184100, 0x1234_8000, 0x1234_8000),                     // SP_EL0
        (0xd518d020, 0x1234_abcd_9876_5432, 0x9876_5432),           // CONTEXTIDR_EL1
        (0xd51bd040, 0x1234_abcd_0000_8000, 0x1234_abcd_0000_8000), // TPIDR_EL0
        (0xd51bd060, 0x1234_abcd_0000_9000, 0x1234_abcd_0000_9000), // TPIDRRO_EL0
        (0xd51b4220, 0xffff_ffff_ffff_fe7f, 0x240),                 // DAIF
        (0xd51b4400, 0xffff_ffff_0440_6000, 0x0440_0000),           // FPCR
        (0xd51b4420, 0xffff_ffff_ffff_ffff, 0x0800_009f),           // FPSR
        (0xd5184020, 0x1234_abcd_0000_3100, 0x1234_abcd_0000_3100), // ELR_EL1
        (0xd5184000, 0xffff_ffff_a000_0145, 0xa000_0145),           // SPSR_EL1
        (0xd5185200, 0xffff_ffff_9200_004f, 0x9200_004f),           // ESR_EL1
        (0xd5186000, 0x1234_abcd_0000_2210, 0x1234_abcd_0000_2210), // FAR_EL1
        (0xd518d080, 0x1234_abcd_0000_9000, 0x1234_abcd_0000_9000), // TPIDR_EL1
    ] {
        let mut r = Rig::el1();
        r.set(0, input);
        r.set(1, !expected);
        assert_eq!(r.run(msr), Outcome::Continue, "MSR {msr:#x}");
        assert_eq!(r.pc(), PC + 4, "MSR {msr:#x}");
        let mrs = msr | (1 << 21) | 1; // MRS to X1
        assert_eq!(r.run(mrs), Outcome::Continue, "MRS {mrs:#x}");
        assert_eq!(r.pc(), PC + 8, "MRS {mrs:#x}");
        assert_eq!(r.get(1), expected, "MRS {mrs:#x}");
    }
}

#[test]
fn production_sysreg_reads_use_virtual_cpu_state() {
    let mut r = Rig::el1();
    r.cpu.named.mpidr = SystemValue(0x1234_12ab_4503_0201);
    r.cpu.named.par = SystemValue(0x8123);
    r.cpu.named.cntfrq = SystemValue(0xffff_ffff_017d_7840);
    r.cpu.named.cntvct = SystemValue(0x2345_6789_abcd_ef00);

    for (mrs, expected) in [
        (0xd53800a1, 0x0000_00ab_c103_0201), // MPIDR_EL1
        (0xd5387401, 0x8123),                // PAR_EL1
        (0xd53be001, 25_000_000),            // CNTFRQ_EL0
        (0xd53be041, 0x2345_6789_abcd_ef00), // CNTVCT_EL0
        (0xd538cc01, 0x3ff),                 // ICC_IAR1_EL1: nothing pending
    ] {
        let pc = r.pc();
        assert_eq!(r.run(mrs), Outcome::Continue, "MRS {mrs:#x}");
        assert_eq!(r.pc(), pc + 4, "MRS {mrs:#x}");
        assert_eq!(r.get(1), expected, "MRS {mrs:#x}");
    }
}

#[test]
fn production_sysreg_writes_update_their_owned_slots() {
    let mut r = Rig::el1();
    for (msr, input) in [
        (0xd5182020, 0x1234_abcd_8000),      // TTBR1_EL1
        (0xd51be320, 0xffff_ffff_ffff_fffb), // CNTV_CTL_EL0
        (0xd51be340, 0x1_2345_6789),         // CNTV_CVAL_EL0
        (0xd518cc20, 0x29),                  // ICC_EOIR1_EL1
        (0xd518cba0, 0x100_0001),            // ICC_SGI1R_EL1
    ] {
        let pc = r.pc();
        r.set(0, input);
        assert_eq!(r.run(msr), Outcome::Continue, "MSR {msr:#x}");
        assert_eq!(r.pc(), pc + 4, "MSR {msr:#x}");
    }
    assert_eq!(r.cpu.named.ttbr1.0, 0x1234_abcd_8000);
    // ISTATUS (bit 2) is not writable: only ENABLE and IMASK are stored.
    assert_eq!(r.cpu.named.cntvctl.0, 3);
    assert_eq!(r.cpu.named.cntvcval.0, 0x1_2345_6789);
    // SGI 1 to TargetList bit 0 of affinity 0.0.0: this PE (MPIDR 0).
    assert!(r.cpu.gic.is_latched(1));
}

/// D11.2.4/D13.8.25-27: the EL1 virtual timer's condition, its TimerValue
/// view and its interrupt through the GIC CPU interface (IHI 0069 12.2).
#[test]
fn virtual_timer_raises_its_ppi_through_the_gic_cpu_interface() {
    const MRS_X1_CNTV_CTL: u32 = 0xd53be321;
    const MRS_X1_CNTV_TVAL: u32 = 0xd53be301;
    const MSR_CNTV_TVAL_X0: u32 = 0xd51be300;
    const MSR_CNTV_CTL_X0: u32 = 0xd51be320;
    const MRS_X1_IAR1: u32 = 0xd538cc01;
    const MSR_EOIR1_X1: u32 = 0xd518cc21;
    let mut r = Rig::el1();
    r.cpu.gic.enable(27, 0x80);
    r.cpu.gic.configure(0xf0, true);
    r.cpu.named.cntvct = SystemValue(1_000);
    // TVAL is signed: CVAL = CNTVCT + SignExtend(-16).
    r.set(0, 0xffff_fff0);
    assert_eq!(r.run(MSR_CNTV_TVAL_X0), Outcome::Continue);
    assert_eq!(r.cpu.named.cntvcval.0, 984);
    r.set(0, 500);
    assert_eq!(r.run(MSR_CNTV_TVAL_X0), Outcome::Continue);
    assert_eq!(r.cpu.named.cntvcval.0, 1_500);
    assert_eq!(r.run(MRS_X1_CNTV_TVAL), Outcome::Continue);
    assert_eq!(r.get(1), 500);
    // Enabled, condition unmet: no ISTATUS, no interrupt.
    r.set(0, 1);
    assert_eq!(r.run(MSR_CNTV_CTL_X0), Outcome::Continue);
    assert_eq!(r.run(MRS_X1_CNTV_CTL), Outcome::Continue);
    assert_eq!(r.get(1), 1);
    assert!(!r.cpu.irq_pending());
    assert_eq!(r.run(MRS_X1_IAR1), Outcome::Continue);
    assert_eq!(r.get(1), 1023);
    // The counter reaches CVAL: ISTATUS, and the PPI is signalled.
    r.cpu.named.cntvct = SystemValue(1_500);
    assert_eq!(r.run(MRS_X1_CNTV_CTL), Outcome::Continue);
    assert_eq!(r.get(1), 5);
    assert!(r.cpu.irq_pending());
    // IMASK hides the interrupt but not ISTATUS.
    r.set(0, 3);
    assert_eq!(r.run(MSR_CNTV_CTL_X0), Outcome::Continue);
    assert_eq!(r.run(MRS_X1_CNTV_CTL), Outcome::Continue);
    assert_eq!(r.get(1), 7);
    assert!(!r.cpu.irq_pending());
    r.set(0, 1);
    assert_eq!(r.run(MSR_CNTV_CTL_X0), Outcome::Continue);
    // Acknowledge: active, no longer signalled; EOI with the line still
    // asserted makes it pending again.
    assert_eq!(r.run(MRS_X1_IAR1), Outcome::Continue);
    assert_eq!(r.get(1), 27);
    assert!(!r.cpu.irq_pending());
    assert_eq!(r.run(MSR_EOIR1_X1), Outcome::Continue);
    assert!(r.cpu.irq_pending());
    // Disabling the timer drops the line.
    r.set(0, 0);
    assert_eq!(r.run(MSR_CNTV_CTL_X0), Outcome::Continue);
    assert!(!r.cpu.irq_pending());
}

/// D11.1.2: with a provider counter source, every guest observation of the
/// count reads it live, so a guest polling the counter inside one dispatch
/// quantum sees time pass, and its timer condition and acknowledge judge the
/// same count, with no provider sampling in between.
#[test]
fn live_counter_source_is_read_at_every_count_observation() {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNT: AtomicU64 = AtomicU64::new(1_000);
    fn live() -> u64 {
        COUNT.load(Ordering::Relaxed)
    }
    const MRS_X1_CNTVCT: u32 = 0xd53be041;
    const MRS_X1_CNTPCT: u32 = 0xd53be021;
    const MRS_X1_CNTV_CTL: u32 = 0xd53be321;
    const MRS_X1_CNTV_TVAL: u32 = 0xd53be301;
    const MSR_CNTV_TVAL_X0: u32 = 0xd51be300;
    const MSR_CNTV_CTL_X0: u32 = 0xd51be320;
    const MRS_X1_IAR1: u32 = 0xd538cc01;
    let mut r = Rig::el1();
    r.cpu.gic.enable(27, 0x80);
    r.cpu.gic.configure(0xf0, true);
    // The virtual count is the live one less its offset.
    r.cpu.counter = CounterSource::provider(live, 0);
    // A stale provider sample: never what the guest reads.
    r.cpu.named.cntvct = SystemValue(7);
    assert_eq!(r.run(MRS_X1_CNTVCT), Outcome::Continue);
    assert_eq!(r.get(1), 1_000);
    COUNT.store(1_100, Ordering::Relaxed);
    assert_eq!(r.run(MRS_X1_CNTPCT), Outcome::Continue);
    assert_eq!(r.get(1), 1_100);
    // TimerValue programs against the live count.
    COUNT.store(2_000, Ordering::Relaxed);
    r.set(0, 500);
    assert_eq!(r.run(MSR_CNTV_TVAL_X0), Outcome::Continue);
    assert_eq!(r.cpu.named.cntvcval.0, 2_500);
    r.set(0, 1);
    assert_eq!(r.run(MSR_CNTV_CTL_X0), Outcome::Continue);
    COUNT.store(2_400, Ordering::Relaxed);
    assert_eq!(r.run(MRS_X1_CNTV_TVAL), Outcome::Continue);
    assert_eq!(r.get(1), 100);
    assert_eq!(r.run(MRS_X1_CNTV_CTL), Outcome::Continue);
    assert_eq!(r.get(1), 1, "the deadline is still ahead");
    // The count passes CVAL with no provider sample: the guest's own polls
    // observe ISTATUS and acknowledge the timer's interrupt.
    COUNT.store(2_600, Ordering::Relaxed);
    assert_eq!(r.run(MRS_X1_CNTV_CTL), Outcome::Continue);
    assert_eq!(r.get(1), 5);
    assert_eq!(r.run(MRS_X1_IAR1), Outcome::Continue);
    assert_eq!(r.get(1), 27);
    // D11.2.2: the virtual count is the live count less the offset.
    r.cpu.counter = CounterSource::provider(live, 600);
    assert_eq!(r.run(MRS_X1_CNTVCT), Outcome::Continue);
    assert_eq!(r.get(1), 2_000);
}

#[test]
fn msr_at_el0_to_an_el1_register_is_undefined() {
    let mut r = Rig::el0();
    r.set(3, 5);
    assert_eq!(r.run(0xd5181003), Outcome::Fault); // msr sctlr_el1, x3
    assert_eq!(r.pc(), VBAR + 0x400);
    assert_eq!(r.cpu.el1.elr, ProgramCounter(PC));
    assert_eq!(r.cpu.el1.esr, Syndrome(0x0200_0000));
    assert_eq!(r.cpu.el1.sctlr, Sctlr(0));
}

#[test]
fn msr_sctlr_setting_m_stops_without_retiring() {
    let mut r = Rig::el1();
    r.set(3, 0x30d0_0801);
    assert_eq!(
        r.run(0xd5181003),
        Outcome::Event(Event::MmuEnable {
            value: SystemValue(0x30d0_0801)
        })
    );
    assert_eq!((r.pc(), r.cpu.el1.sctlr), (PC, Sctlr(0)));
    // Clearing M (or writing without M) retires normally.
    r.set(3, 0x30d0_0800);
    assert_eq!(r.run(0xd5181003), Outcome::Continue);
    assert_eq!((r.pc(), r.cpu.el1.sctlr), (PC + 4, Sctlr(0x30d0_0800)));
}

#[test]
fn svc_from_el0_saves_next_pc_and_enters_lower_el_vector() {
    let mut r = Rig::el0();
    r.cpu.pstate.nzcv = 0b1010;
    assert_eq!(r.run(0xd40000a1), Outcome::Continue); // svc #5
    assert_eq!(r.pc(), VBAR + 0x400);
    assert_eq!(r.cpu.el1.elr, ProgramCounter(PC + 4));
    assert_eq!(r.cpu.el1.esr, Syndrome((0x15 << 26) | (1 << 25) | 5));
    assert_eq!(r.cpu.el1.spsr, SavedPstate(0xa000_0000));
    assert_eq!(r.cpu.pstate.el, ExceptionLevel::El1);
}

#[test]
fn hvc_at_el1_is_a_provider_exit_after_the_instruction() {
    let mut r = Rig::el1();
    let saved = r.cpu.el1.clone();
    let Outcome::Event(Event::ProviderExit(exit)) = r.run(0xd4000022) else {
        panic!("hvc #1 must exit to the provider");
    };
    assert_eq!(exit.immediate.value(), 1);
    assert_eq!((r.pc(), r.cpu.el1.clone()), (PC + 4, saved));
}

#[test]
fn brk_and_smc_take_exceptions_at_the_faulting_pc() {
    let mut r = Rig::el1();
    assert_eq!(r.run(0xd42000e0), Outcome::Fault); // brk #7
    assert_eq!(r.pc(), VBAR + 0x200);
    assert_eq!(r.cpu.el1.elr, ProgramCounter(PC));
    assert_eq!(r.cpu.el1.esr, Syndrome((0x3c << 26) | (1 << 25) | 7));
    let mut r = Rig::el1();
    r.run(0xd4000003); // smc #0: no EL3
    assert_eq!(r.cpu.el1.esr, Syndrome(0x0200_0000));
    assert_eq!(r.cpu.el1.elr, ProgramCounter(PC));
}

#[test]
fn eret_restores_el0_and_clears_the_monitor() {
    let mut r = Rig::el1();
    r.cpu.el1.elr = ProgramCounter(0x4000);
    r.cpu.el1.spsr = SavedPstate(0x6000_0000);
    r.set(0, 0x10000);
    r.run(0xc85f7c01); // ldxr x1, [x0]
    r.cpu.pc = ProgramCounter(PC);
    assert!(r.monitor.is_open());
    assert_eq!(r.run(0xd69f03e0), Outcome::Continue);
    assert_eq!(r.pc(), 0x4000);
    assert_eq!(
        (r.cpu.pstate.el, r.cpu.pstate.nzcv),
        (ExceptionLevel::El0, 0b0110)
    );
    assert!(!r.monitor.is_open());
}

#[test]
fn illegal_eret_restores_uao_from_spsr_el1() {
    for uao in [true, false] {
        let mut r = Rig::el1();
        r.cpu.pstate.uao = !uao;
        r.cpu.el1.elr = ProgramCounter(0x4000);
        // EL2h is illegal when returning from EL1. NZCV=0xb, PAN=1, DAIF=6.
        r.cpu.el1.spsr = SavedPstate(0xb040_0189 | (u64::from(uao) << 23));
        assert_eq!(r.run(0xd69f_03e0), Outcome::Continue); // eret
        assert_eq!(r.pc(), 0x4000);
        assert_eq!(
            r.cpu.pstate,
            Pstate {
                el: ExceptionLevel::El1,
                sp: StackSelect::El1,
                nzcv: 0xb,
                daif: InterruptMasks(6),
                pan: true,
                uao,
                il: true,
            }
        );
    }
}

#[test]
fn indirect_branches_read_rn_before_linking() {
    let mut r = Rig::el1();
    r.set(30, 0x5000);
    assert_eq!(r.run(0xd63f03c0), Outcome::Continue); // blr x30
    assert_eq!((r.pc(), r.get(30)), (0x5000, PC + 4));
    r.set(2, 0x6000);
    r.run(0xd61f0040); // br x2
    assert_eq!((r.pc(), r.get(30)), (0x6000, PC + 4));
    r.run(0xd65f03c0); // ret
    assert_eq!(r.pc(), PC + 4);
}

#[test]
fn loads_zero_and_sign_extend() {
    let mut r = Rig::el1();
    r.memory.put(0x10008, 0x8877_6655_4433_2211);
    r.memory.put(0x10010, 0xf0);
    r.set(0, 0x10000);
    r.run(0xf9400401); // ldr x1, [x0, #8]
    assert_eq!((r.get(1), r.pc()), (0x8877_6655_4433_2211, PC + 4));
    r.set(0, 0x10010);
    r.run(0x39c00001); // ldrsb w1, [x0]
    assert_eq!(r.get(1), 0xffff_fff0);
    r.run(0x39800001); // ldrsb x1, [x0]
    assert_eq!(r.get(1), 0xffff_ffff_ffff_fff0);
    r.run(0x39400001); // ldrb w1, [x0]
    assert_eq!(r.get(1), 0xf0);
}

#[test]
fn pre_and_post_index_write_back_the_base() {
    let mut r = Rig::el1();
    r.memory.put(0x10010, 11);
    r.memory.put(0x10000, 22);
    r.set(0, 0x10000);
    r.run(0xf8410c01); // ldr x1, [x0, #16]!
    assert_eq!((r.get(1), r.get(0)), (11, 0x10010));
    r.set(0, 0x10000);
    r.run(0xf8410401); // ldr x1, [x0], #16
    assert_eq!((r.get(1), r.get(0)), (22, 0x10010));
}

#[test]
fn stores_truncate_to_the_access_size() {
    let mut r = Rig::el1();
    r.memory.put(0x10000, u64::MAX);
    r.set(0, 0x10000);
    r.set(1, 0x1122_3344_5566_7788);
    r.run(0xb9000001); // str w1, [x0]
    assert_eq!(r.memory.get(0x10000), 0xffff_ffff_5566_7788);
}

#[test]
fn register_offset_scales_and_extends() {
    let mut r = Rig::el1();
    r.memory.put(0x10000 + 3 * 8, 99);
    r.set(0, 0x10000);
    r.set(2, 0xffff_ffff_0000_0003);
    r.run(0xf8625801); // ldr x1, [x0, w2, uxtw #3]
    assert_eq!(r.get(1), 99);
}

#[test]
fn pairs_use_consecutive_slots() {
    let mut r = Rig::el1();
    r.set(0, 0x10000);
    r.set(1, 7);
    r.set(2, 9);
    r.run(0xa9010801); // stp x1, x2, [x0, #16]
    assert_eq!((r.memory.get(0x10010), r.memory.get(0x10018)), (7, 9));
    r.run(0xa9411003); // ldp x3, x4, [x0, #16]
    assert_eq!((r.get(3), r.get(4)), (7, 9));
    // stp x29, x30, [sp, #-16]! through the banked EL1 SP.
    r.cpu.sp_el1 = StackPointer(0x10100);
    r.set(29, 1);
    r.set(30, 2);
    r.run(0xa9bf7bfd);
    assert_eq!(r.cpu.sp_el1, StackPointer(0x100f0));
    assert_eq!((r.memory.get(0x100f0), r.memory.get(0x100f8)), (1, 2));
}

#[test]
fn literal_loads_are_pc_relative() {
    let mut r = Rig::el1();
    r.memory.put(PC + 8, 0xabcd);
    r.run(0x58000041); // ldr x1, #8
    assert_eq!(r.get(1), 0xabcd);
}

#[test]
fn exclusive_pairs_succeed_once_and_clrex_breaks_them() {
    let mut r = Rig::el1();
    r.set(0, 0x10000);
    r.set(1, 0);
    r.run(0xc85f7c01); // ldxr x1, [x0]
    r.set(1, 42);
    r.run(0xc8027c01); // stxr w2, x1, [x0]
    assert_eq!((r.get(2), r.memory.get(0x10000)), (0, 42));
    r.set(1, 43);
    r.run(0xc8027c01); // a second stxr has no reservation
    assert_eq!((r.get(2), r.memory.get(0x10000)), (1, 42));
    r.run(0xc85f7c01);
    r.run(0xd503305f); // clrex
    r.run(0xc8027c01);
    assert_eq!((r.get(2), r.memory.get(0x10000)), (1, 42));
}

#[test]
fn ldadd_returns_the_old_value() {
    let mut r = Rig::el1();
    r.memory.put(0x10000, 40);
    r.set(0, 0x10000);
    r.set(1, 2);
    r.run(0xf8210002); // ldadd x1, x2, [x0]
    assert_eq!((r.get(2), r.memory.get(0x10000)), (40, 42));
}

#[test]
fn unmapped_access_stops_with_no_state_change() {
    let mut r = Rig::el1();
    r.set(0, 0x9000_0000);
    r.set(1, 5);
    let before = r.cpu.clone();
    assert_eq!(
        r.run(0xf8410c01), // ldr x1, [x0, #16]!
        Outcome::Event(Event::MemoryFault(MemoryFault {
            access: carrick_soft::LeafAccess::Read,
            address: VirtualAddress(0x9000_0010)
        }))
    );
    assert_eq!(r.cpu, before);
}

#[test]
fn daif_immediates_set_clear_and_trap_at_el0() {
    let mut r = Rig::el1();
    r.run(0xd50343df); // msr daifset, #3
    assert_eq!(r.cpu.pstate.daif, InterruptMasks(3));
    r.run(0xd50342ff); // msr daifclr, #2
    assert_eq!(r.cpu.pstate.daif, InterruptMasks(1));
    let mut r = Rig::el0();
    r.run(0xd50342ff);
    assert_eq!(r.pc(), VBAR + 0x400);
    // EC=0x18, IL, op2=7, op1=3, CRn=4, Rt=31, CRm=2, direction write.
    let iss = (7 << 17) | (3 << 14) | (4 << 10) | (31 << 5) | (2 << 1);
    assert_eq!(r.cpu.el1.esr, Syndrome((0x18 << 26) | (1 << 25) | iss));
}

#[test]
fn tlbi_is_an_event_at_el1_and_undefined_at_el0() {
    let mut r = Rig::el1();
    assert_eq!(
        r.run(0xd508871f),
        Outcome::Event(Event::Tlbi(carrick_soft_arm64::handler::TlbiNotice {
            operation: TlbiOperation::Vmalle1,
            operand: 0,
        }))
    );
    assert_eq!(r.pc(), PC + 4);
    // TLBI VAE1, X3 (0xd508_8723): must capture Xt (X3) accurately before advancing PC.
    let tlbi_arg = (0x0012u64 << 48) | (0x0000_0000_0040_5000u64 >> 12);
    r.cpu.write_operand(
        carrick_soft_arm64::OperandRegister::Gpr(Gpr::new(3).unwrap()),
        RegisterValue(tlbi_arg),
    );
    assert_eq!(
        r.run(0xd5088723),
        Outcome::Event(Event::Tlbi(carrick_soft_arm64::handler::TlbiNotice {
            operation: TlbiOperation::Vae1,
            operand: tlbi_arg,
        }))
    );
    let mut r = Rig::el0();
    assert_eq!(r.run(0xd508871f), Outcome::Fault);
    assert_eq!(r.cpu.el1.esr, Syndrome(0x0200_0000));
}

#[test]
fn waits_are_events_after_the_instruction() {
    let mut r = Rig::el1();
    assert_eq!(r.run(0xd503207f), Outcome::Event(Event::Hint(Hint::Wfi)));
    assert_eq!(r.pc(), PC + 4);
}

#[test]
fn el0_waits_trap_under_their_own_sctlr_control() {
    // DDI0487G.a WFxTrap and ConditionSyndrome: EC=1, IL=1,
    // CV=1, COND=AL, TI=0 for WFI and 1 for WFE.
    for (word, hint, enable, other_enable, esr) in [
        (0xd503207f, Hint::Wfi, 1 << 16, 1 << 18, 0x07e0_0000),
        (0xd503205f, Hint::Wfe, 1 << 18, 1 << 16, 0x07e0_0001),
    ] {
        let mut r = Rig::el0();
        r.cpu.el1.sctlr = Sctlr(other_enable);
        r.cpu.pstate.nzcv = 0xa;
        assert_eq!(r.run(word), Outcome::Fault);
        assert_eq!(r.pc(), VBAR + 0x400);
        assert_eq!(r.cpu.el1.elr, ProgramCounter(PC));
        assert_eq!(r.cpu.el1.esr, Syndrome(esr));
        assert_eq!(r.cpu.el1.spsr, SavedPstate(0xa000_0000));

        let mut r = Rig::el0();
        r.cpu.el1.sctlr = Sctlr(enable);
        assert_eq!(r.run(word), Outcome::Event(Event::Hint(hint)));
        assert_eq!(r.pc(), PC + 4);

        let mut r = Rig::el1();
        assert_eq!(r.run(word), Outcome::Event(Event::Hint(hint)));
        assert_eq!(r.pc(), PC + 4);
    }
}

#[test]
fn wfe_consumes_a_pending_local_event_before_checking_the_trap() {
    for (word, hint) in [(0xd503209f, Hint::Sev), (0xd50320bf, Hint::Sevl)] {
        let mut r = Rig::el0();
        assert_eq!(r.run(word), Outcome::Event(Event::Hint(hint)));
        assert_eq!(r.run(0xd503205f), Outcome::Continue); // WFE consumes the event
        assert_eq!(r.pc(), PC + 8);
        assert_eq!(r.run(0xd503205f), Outcome::Fault); // WFE traps
        assert_eq!(r.pc(), VBAR + 0x400);
        assert_eq!(r.cpu.el1.elr, ProgramCounter(PC + 8));
        assert_eq!(r.cpu.el1.esr, Syndrome(0x07e0_0001));
    }
}

#[test]
fn higher_el_tlbi_and_at_are_undefined_at_el1() {
    for word in [
        0xd50c_871f, // tlbi alle2
        0xd50e_871f, // tlbi alle3
        0xd50c_7800, // at s1e2r, x0
        0xd50c_7880, // at s12e1r, x0
        0xd50c_78e0, // at s12e0w, x0
        0xd50e_7800, // at s1e3r, x0
    ] {
        let mut r = Rig::el1();
        assert_eq!(r.run(word), Outcome::Fault, "{word:#010x}");
        assert_eq!(r.pc(), VBAR + 0x200);
        assert_eq!(r.cpu.el1.elr, ProgramCounter(PC));
        assert_eq!(r.cpu.el1.esr, Syndrome(0x0200_0000));
    }
}

#[test]
fn el1_ic_iallu_retires_and_el0_ic_iallu_is_undefined() {
    for (word, expected) in [
        (0xd508_711f, carrick_soft_arm64::IcOperation::Ialluis),
        (0xd508_751f, carrick_soft_arm64::IcOperation::Iallu),
    ] {
        let mut r = Rig::el1();
        assert_eq!(r.run(word), Outcome::Event(Event::Ic(expected)));
        assert_eq!(r.pc(), PC + 4);

        let mut r = Rig::el0();
        assert_eq!(r.run(word), Outcome::Fault);
        assert_eq!(r.pc(), VBAR + 0x400);
        assert_eq!(r.cpu.el1.elr, ProgramCounter(PC));
        assert_eq!(r.cpu.el1.esr, Syndrome(0x0200_0000));
    }
}

#[test]
fn el1_at_requires_a_walk_and_el0_at_is_undefined() {
    for word in [
        0xd508_7800, // at s1e1r, x0
        0xd508_7820, // at s1e1w, x0
        0xd508_7840, // at s1e0r, x0
        0xd508_7860, // at s1e0w, x0
        0xd508_7900, // at s1e1rp, x0
        0xd508_7920, // at s1e1wp, x0
    ] {
        let mut r = Rig::el1();
        r.set(0, 0x1234_5678);
        assert_eq!(r.run(word), Outcome::Continue);
        assert_eq!(r.pc(), PC + 4);
        // D5.2.9 / D13.2.103: with SCTLR_EL1.M=0, flat data translation yields
        // Device-nGnRnE (ATTR=0), PA[47:12], RES1 bit 11, SH=0b10 (Outer).
        assert_eq!(r.cpu.named.par.0, 0x1234_5000 | (1 << 11) | (0b10 << 7));

        let mut r = Rig::el0();
        assert_eq!(r.run(word), Outcome::Fault);
        assert_eq!(r.pc(), VBAR + 0x400);
        assert_eq!(r.cpu.el1.elr, ProgramCounter(PC));
        assert_eq!(r.cpu.el1.esr, Syndrome(0x0200_0000));
    }
}

#[test]
fn strict_scalar_and_pair_alignment_fault_before_memory_or_writeback() {
    for (word, offset, write) in [
        (0xf940_0020, 0, false), // ldr x0, [x1]
        (0xf800_8c20, 8, true),  // str x0, [x1, #8]!
        (0xa940_0820, 0, false), // ldp x0, x2, [x1]
    ] {
        let mut r = Rig::el1();
        r.cpu.el1.sctlr = Sctlr(1 << 1); // A, with M clear
        r.set(0, 42);
        r.set(1, 0x10001);
        r.set(2, 43);
        assert_eq!(r.run(word), Outcome::Fault);
        assert_eq!(r.pc(), VBAR + 0x200);
        assert_eq!(r.cpu.el1.elr, ProgramCounter(PC));
        assert_eq!(r.cpu.el1.far, VirtualAddress(0x10001 + offset));
        assert_eq!(
            r.cpu.el1.esr,
            Syndrome(0x9600_0021 | (u64::from(write) << 6))
        );
        assert_eq!((r.get(0), r.get(1), r.get(2)), (42, 0x10001, 43));
        assert!(r.memory.bytes.is_empty());
    }

    // Ordinary pair accesses check element alignment, including when A=1.
    let mut r = Rig::el1();
    r.cpu.el1.sctlr = Sctlr(1 << 1);
    r.set(1, 0x10008);
    r.memory.put(0x10008, 17);
    r.memory.put(0x10010, 19);
    assert_eq!(r.run(0xa940_0820), Outcome::Continue);
    assert_eq!((r.pc(), r.get(0), r.get(2)), (PC + 4, 17, 19));

    // With stage-1 translation disabled (M=0), data accesses have Device-nGnRnE
    // memory type (DDI0487G.a D5.2.9 / B2.5.2): aligned accesses succeed with
    // A=0, while unaligned accesses raise an Alignment fault even with A=0.
    r.cpu.el1.sctlr = Sctlr(0);
    r.set(1, 0x10008);
    r.memory.put(0x10008, 23);
    assert_eq!(r.run(0xf940_0020), Outcome::Continue);
    assert_eq!((r.pc(), r.get(0)), (PC + 8, 23));
}

#[test]
fn mmu_off_unaligned_scalar_pair_and_structure_raise_device_alignment_with_a_clear() {
    // DDI0487G.a D5.2.9 / B2.5.2: when SCTLR_EL1.M == 0, data accesses are
    // Device-nGnRnE and ALWAYS raise an Alignment fault if misaligned even when
    // SCTLR_EL1.A == 0, leaving registers, writeback base, and RAM unchanged.
    const SENTINEL: u64 = 0xdead_beef_cafe_babe;
    const WRITE_VAL: u64 = 0x8123_4567_89ab_cdef;
    const UNALIGNED: u64 = 0x10003;

    // 1. Unaligned Scalar (2/4/8/16B, pre-index writeback), Pair (8/16B), and
    //    Structure (element align 8B) all raise Alignment with M=0, A=0.
    for (word, write, far_delta, name) in [
        (0xf900_0020u32, true, 0u64, "str x0, [x1]"),
        (0xf940_0020u32, false, 0u64, "ldr x0, [x1]"),
        (0x7900_0020u32, true, 0u64, "strh w0, [x1]"),
        (0x7940_0020u32, false, 0u64, "ldrh w0, [x1]"),
        (0xb900_0020u32, true, 0u64, "str w0, [x1]"),
        (0xb940_0020u32, false, 0u64, "ldr w0, [x1]"),
        (0xf800_8c20u32, true, 8u64, "str x0, [x1, #8]!"),
        (0xa900_0820u32, true, 0u64, "stp x0, x2, [x1]"),
        (0xa940_0820u32, false, 0u64, "ldp x0, x2, [x1]"),
        (0x3d80_003fu32, true, 0u64, "str q31, [x1]"),
        (0x4c40_7c20u32, false, 0u64, "ld1 {v0.2d}, [x1]"),
    ] {
        let mut r = Rig::el1();
        r.cpu.el1.sctlr = Sctlr(0); // M=0, A=0
        r.memory.put(0x10000, SENTINEL);
        r.memory.put(0x10008, SENTINEL);
        r.memory.put(0x10010, SENTINEL);
        r.set(0, WRITE_VAL);
        r.set(1, UNALIGNED);
        r.set(2, WRITE_VAL ^ 0x5555_5555_5555_5555);
        r.cpu.vectors[0] = 0x1111_2222_3333_4444_5555_6666_7777_8888;
        r.cpu.vectors[31] = u128::MAX;
        assert_eq!(
            r.run(word),
            Outcome::Fault,
            "{name}: unaligned MMU-off access (M=0, A=0) must raise Device Alignment fault"
        );
        assert_eq!(r.pc(), VBAR + 0x200, "{name}: vector");
        assert_eq!(r.cpu.el1.elr, ProgramCounter(PC), "{name}: ELR");
        assert_eq!(
            r.cpu.el1.far,
            VirtualAddress(UNALIGNED + far_delta),
            "{name}: FAR"
        );
        assert_eq!(
            r.cpu.el1.esr,
            Syndrome(0x9600_0021 | (u64::from(write) << 6)),
            "{name}: ESR must be Alignment abort"
        );
        assert_eq!(r.get(0), WRITE_VAL, "{name}: X0 must stay unchanged");
        assert_eq!(r.get(1), UNALIGNED, "{name}: base/writeback must not run");
        assert_eq!(
            r.get(2),
            WRITE_VAL ^ 0x5555_5555_5555_5555,
            "{name}: X2 must stay unchanged"
        );
        assert_eq!(
            r.cpu.vectors[0], 0x1111_2222_3333_4444_5555_6666_7777_8888,
            "{name}: V0 must stay unchanged"
        );
        assert_eq!(r.memory.get(0x10000), SENTINEL, "{name}: RAM[0] changed");
        assert_eq!(r.memory.get(0x10008), SENTINEL, "{name}: RAM[8] changed");
        assert_eq!(r.memory.get(0x10010), SENTINEL, "{name}: RAM[16] changed");
    }

    // 2. Aligned Scalar/Pair accesses with M=0, A=0 still succeed cleanly.
    let mut r = Rig::el1();
    r.cpu.el1.sctlr = Sctlr(0);
    r.set(0, WRITE_VAL);
    r.set(1, 0x10008);
    r.set(2, WRITE_VAL ^ 0x1111_1111_1111_1111);
    assert_eq!(r.run(0xa900_0820), Outcome::Continue); // stp x0, x2, [x1]
    assert_eq!(r.memory.get(0x10008), WRITE_VAL);
    assert_eq!(r.memory.get(0x10010), WRITE_VAL ^ 0x1111_1111_1111_1111);
    r.set(0, 0);
    r.set(2, 0);
    assert_eq!(r.run(0xa940_0820), Outcome::Continue); // ldp x0, x2, [x1]
    assert_eq!(r.get(0), WRITE_VAL);
    assert_eq!(r.get(2), WRITE_VAL ^ 0x1111_1111_1111_1111);
}

#[test]
fn exclusive_ordered_and_lse_accesses_fault_with_alignment_check_disabled() {
    for (word, address, write) in [
        (0xc85f_7c20, 0x10001, false), // ldxr x0, [x1]
        (0xc803_7c20, 0x10001, true),  // stxr w3, x0, [x1]
        (0xc87f_0820, 0x10008, false), // ldxp x0, x2, [x1]
        (0xc823_0820, 0x10008, true),  // stxp w3, x0, x2, [x1]
        (0xc8df_fc20, 0x10001, false), // ldar x0, [x1]
        (0xc89f_fc20, 0x10001, true),  // stlr x0, [x1]
        (0xf822_0020, 0x10001, false), // ldadd x2, x0, [x1]
        (0x4822_7c24, 0x10008, false), // casp x2, x3, x4, x5, [x1]
    ] {
        let mut r = Rig::el0();
        r.set(0, 42);
        r.set(1, address);
        r.set(2, 43);
        r.set(3, 44);
        assert_eq!(r.run(word), Outcome::Fault, "{word:#010x}");
        assert_eq!(r.pc(), VBAR + 0x400, "{word:#010x}");
        assert_eq!(r.cpu.el1.elr, ProgramCounter(PC));
        assert_eq!(r.cpu.el1.far, VirtualAddress(address));
        assert_eq!(
            r.cpu.el1.esr,
            Syndrome(0x9200_0021 | (u64::from(write) << 6))
        );
        assert_eq!((r.get(0), r.get(2), r.get(3)), (42, 43, 44));
        assert!(r.memory.bytes.is_empty());
        assert!(!r.monitor.is_open());
    }
}

#[test]
fn spsel_immediates_switch_the_active_stack_at_el1_only() {
    let mut r = Rig::el1();
    r.cpu.sp_el0 = StackPointer(0x10000);
    r.cpu.sp_el1 = StackPointer(0x11000);
    assert_eq!(r.run(0xd500_40bf), Outcome::Continue); // msr spsel, #0
    assert_eq!((r.pc(), r.cpu.sp()), (PC + 4, StackPointer(0x10000)));
    assert_eq!(r.run(0xd500_41bf), Outcome::Continue); // msr spsel, #1
    assert_eq!((r.pc(), r.cpu.sp()), (PC + 8, StackPointer(0x11000)));
    assert_el0_undefined(0xd500_41bf);
}

#[test]
fn pan_immediates_set_and_clear_at_el1_only() {
    let mut r = Rig::el1();
    assert_eq!(r.run(0xd500_419f), Outcome::Continue); // msr pan, #1
    assert_eq!((r.pc(), r.cpu.pstate.pan), (PC + 4, true));
    assert_eq!(r.run(0xd500_409f), Outcome::Continue); // msr pan, #0
    assert_eq!((r.pc(), r.cpu.pstate.pan), (PC + 8, false));
    assert_el0_undefined(0xd500_419f);
}

#[test]
fn uao_immediates_set_and_clear_at_el1_only() {
    let mut r = Rig::el1();
    assert_eq!(r.run(0xd500_417f), Outcome::Continue); // msr uao, #1
    assert_eq!((r.pc(), r.cpu.pstate.uao), (PC + 4, true));
    assert_eq!(r.run(0xd500_407f), Outcome::Continue); // msr uao, #0
    assert_eq!((r.pc(), r.cpu.pstate.uao), (PC + 8, false));
    assert_el0_undefined(0xd500_417f);
}

#[test]
fn uma_allows_daif_immediates_at_el0() {
    let mut r = Rig::el0();
    r.cpu.el1.sctlr = Sctlr(1 << 9); // UMA
    assert_eq!(r.run(0xd503_43df), Outcome::Continue); // msr daifset, #3
    assert_eq!((r.pc(), r.cpu.pstate.daif), (PC + 4, InterruptMasks(3)));
    assert_eq!(r.run(0xd503_42ff), Outcome::Continue); // msr daifclr, #2
    assert_eq!((r.pc(), r.cpu.pstate.daif), (PC + 8, InterruptMasks(1)));
}

fn assert_el0_undefined(word: u32) {
    let mut r = Rig::el0();
    assert_eq!(r.run(word), Outcome::Fault);
    assert_eq!(r.pc(), VBAR + 0x400);
    assert_eq!(r.cpu.el1.elr, ProgramCounter(PC));
    assert_eq!(r.cpu.el1.esr, Syndrome(0x0200_0000));
}

#[test]
fn eret_and_hvc_are_undefined_at_el0() {
    assert_el0_undefined(0xd69f_03e0); // eret
    assert_el0_undefined(0xd400_0022); // hvc #1
}

#[test]
fn sp_el0_sysreg_access_requires_the_el1_stack_bank() {
    const MSR: u32 = 0xd518_4101; // msr sp_el0, x1
    const MRS: u32 = 0xd538_4102; // mrs x2, sp_el0

    let mut r = Rig::el1();
    r.cpu.sp_el1 = StackPointer(0x11000);
    r.set(1, 0x10000);
    assert_eq!(r.run(MSR), Outcome::Continue);
    assert_eq!(r.run(MRS), Outcome::Continue);
    assert_eq!((r.pc(), r.get(2), r.cpu.sp().0), (PC + 8, 0x10000, 0x11000));

    for word in [MSR, MRS] {
        let mut r = Rig::el1();
        r.cpu.pstate.sp = StackSelect::El0;
        r.cpu.sp_el0 = StackPointer(0x10000);
        r.set(1, 0x11000);
        assert_eq!(r.run(word), Outcome::Fault);
        assert_eq!(r.pc(), VBAR); // current EL with SP_EL0
        assert_eq!(r.cpu.el1.elr, ProgramCounter(PC));
        assert_eq!(r.cpu.el1.esr, Syndrome(0x0200_0000));
        assert_eq!((r.cpu.sp_el0.0, r.get(2)), (0x10000, 0));
        assert_el0_undefined(word);
    }
}

#[test]
fn vbar_el1_write_discards_res0_bits() {
    let mut r = Rig::el1();
    r.set(1, VBAR | 0x7ff);
    assert_eq!(r.run(0xd518_c001), Outcome::Continue); // msr vbar_el1, x1
    assert_eq!(r.cpu.el1.vbar, VirtualAddress(VBAR));
    assert_eq!(r.run(0xd538_c002), Outcome::Continue); // mrs x2, vbar_el1
    assert_eq!((r.pc(), r.get(2)), (PC + 8, VBAR));
}

#[test]
fn el0_reads_virtual_cache_geometry_and_obeys_uct() {
    // DDI0487G.a D13 DCZID_EL0, CTR_EL0 and the trapped SYS64 ISS layout.
    let mut r = Rig::el0();
    r.cpu.el1.sctlr = Sctlr((1 << 14) | (1 << 15));
    assert_eq!(r.run(0xd53b_00e5), Outcome::Continue); // MRS X5, DCZID_EL0
    assert_eq!(r.get(5), 4);
    assert_eq!(r.run(0xd53b_0026), Outcome::Continue); // MRS X6, CTR_EL0
    assert_eq!(r.get(6), 0x8004_c004);
    assert_eq!(r.pc(), PC + 8);

    r.cpu.el1.sctlr = Sctlr(0);
    assert_eq!(r.run(0xd53b_00e5), Outcome::Continue);
    assert_eq!(r.get(5), 0x14); // DZP reflects DZE at EL0
    assert_eq!(r.run(0xd53b_0026), Outcome::Fault);
    assert_eq!(r.cpu.el1.esr, Syndrome(0x6232_c0c1));
    assert_eq!(r.cpu.el1.elr, ProgramCounter(PC + 12));
    assert_eq!(r.pc(), VBAR + 0x400);
    assert_eq!(r.get(6), 0x8004_c004); // trapped MRS never writes Rt
}

#[test]
fn el0_vector_scalar_and_pair_memory_transfer_guest_bytes() {
    // DDI0487G.a C6.2 LDR/STR and LDP/STP (SIMD&FP), aligned in flat mode
    // (`SCTLR_EL1.M == 0`, Device-nGnRnE; unaligned Normal RAM Q/D transfers
    // are covered in `stage1::el0_unaligned_vector_scalar_and_pair_on_normal_ram`).
    let mut r = Rig::el0();
    let a = 0x10_110;
    r.set(0, a);
    r.memory.put(a, 0x0123_4567_89ab_cdef);
    r.memory.put(a + 8, 0xfedc_ba98_7654_3210);
    r.memory.put(a + 16, 0x1122_3344_5566_7788);
    r.memory.put(a + 24, 0xaabb_ccdd_eeff_0102);

    assert_eq!(r.run(0x3dc0_001f), Outcome::Continue); // LDR Q31, [X0]
    assert_eq!(r.run(0x3d80_0c1f), Outcome::Continue); // STR Q31, [X0, #48]
    assert_eq!(r.memory.get(a + 48), 0x0123_4567_89ab_cdef);
    assert_eq!(r.memory.get(a + 56), 0xfedc_ba98_7654_3210);
    assert_eq!(r.run(0xad40_7c1e), Outcome::Continue); // LDP Q30, Q31, [X0]
    assert_eq!(r.run(0xad02_7c1e), Outcome::Continue); // STP Q30, Q31, [X0, #64]
    for offset in [0, 8, 16, 24] {
        assert_eq!(r.memory.get(a + 64 + offset), r.memory.get(a + offset));
    }
    assert_eq!(r.run(0xfd40_001f), Outcome::Continue); // LDR D31, [X0]
    assert_eq!(r.run(0x3d80_181f), Outcome::Continue); // STR Q31, [X0, #96]
    assert_eq!(r.memory.get(a + 96), 0x0123_4567_89ab_cdef);
    assert_eq!(r.memory.get(a + 104), 0);
    assert_eq!(r.pc(), PC + 24);
}

#[test]
fn simd_structures_interleave_replicate_and_commit_only_after_read() {
    let mut rig = Rig::el0();
    let data = 0x11000;
    let values: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
    rig.memory.write(VirtualAddress(data), &values).unwrap();
    rig.set(0, data);

    // ld2 {v0.16b, v1.16b}, [x0], #32
    assert_eq!(rig.run(0x4cdf_8000), Outcome::Continue);
    assert_eq!(rig.pc(), PC + 4);
    assert_eq!(rig.get(0), data + 32);
    for i in 0..2 {
        let want = core::array::from_fn(|lane| values[lane * 2 + i]);
        assert_eq!(rig.cpu.vectors[i].to_le_bytes(), want);
    }
    // st2 {v0.16b, v1.16b}, [x0], x1
    rig.set(1, 48);
    assert_eq!(rig.run(0x4c81_8000), Outcome::Continue);
    let mut stored = [0; 32];
    rig.memory
        .read(VirtualAddress(data + 32), &mut stored)
        .unwrap();
    assert_eq!(stored, values);
    assert_eq!(rig.get(0), data + 80);

    // ld1 {v0.b}[5], [x0]
    let mut expected = rig.cpu.vectors[0].to_le_bytes();
    expected[5] = values[0];
    rig.set(0, data);
    assert_eq!(rig.run(0x0d40_1400), Outcome::Continue);
    assert_eq!(rig.cpu.vectors[0].to_le_bytes(), expected);

    // ld2r {v0.4s, v1.4s}, [x0], #8
    assert_eq!(rig.run(0x4dff_c800), Outcome::Continue);
    assert_eq!(rig.get(0), data + 8);
    assert_eq!(
        rig.cpu.vectors[0].to_le_bytes(),
        [1, 2, 3, 4].repeat(4).as_slice()
    );
    assert_eq!(
        rig.cpu.vectors[1].to_le_bytes(),
        [5, 6, 7, 8].repeat(4).as_slice()
    );

    rig.set(0, 0x1fff8);
    let pc = rig.pc();
    let before = rig.cpu.vectors;
    assert!(matches!(
        rig.run(0x4cdf_8000),
        Outcome::Event(Event::MemoryFault(_))
    ));
    assert_eq!(rig.cpu.vectors, before);
    assert_eq!(rig.pc(), pc);
    assert_eq!(rig.get(0), 0x1fff8);
}

#[test]
fn el0_crc32_and_crc32c_match_standard_check_values() {
    for (double, byte, want) in [
        (0x9ac1_4c02, 0x1ac1_4042, 0xcbf4_3926u32),
        (0x9ac1_5c02, 0x1ac1_5042, 0xe306_9283u32),
    ] {
        let mut rig = Rig::el0();
        rig.set(0, u64::from(u32::MAX));
        rig.set(1, u64::from_le_bytes(*b"12345678"));
        assert_eq!(rig.run(double), Outcome::Continue);
        assert_eq!(rig.pc(), PC + 4);
        rig.set(1, u64::from(b'9'));
        assert_eq!(rig.run(byte), Outcome::Continue);
        assert_eq!(rig.get(2), u64::from(!want));
    }
}

/// A program can't read what the CPU says of itself. The kernel hears which register it wanted, and where the answer goes.
#[test]
fn a_program_that_reads_an_id_register_asks_the_kernel() {
    // The syndrome's details: which of the five numbers is where, the program's register, and that it's a read.
    let details = |op1: u64, crm: u64, op2: u64, rt: u64| {
        3 << 20 | op2 << 17 | op1 << 14 | rt << 5 | crm << 1 | 1
    };
    for (name, word, details) in [
        ("mrs x3, ID_AA64ISAR0_EL1", 0xd538_0603, details(0, 6, 0, 3)),
        ("mrs x4, ID_AA64PFR0_EL1", 0xd538_0404, details(0, 4, 0, 4)),
        ("mrs x5, MPIDR_EL1", 0xd538_00a5, details(0, 0, 5, 5)),
        ("mrs x6, S3_0_C0_C1_0", 0xd538_0106, details(0, 1, 0, 6)),
        ("mrs x7, CLIDR_EL1", 0xd539_0027, details(1, 0, 1, 7)),
    ] {
        let mut rig = Rig::el0();
        assert_eq!(rig.run(word), Outcome::Fault, "{name}");
        assert_eq!(rig.pc(), VBAR + 0x400, "{name}");
        assert_eq!(rig.cpu.el1.elr, ProgramCounter(PC), "{name}");
        let want = Syndrome(0x18 << 26 | 1 << 25 | details);
        assert_eq!(rig.cpu.el1.esr, want, "{name}");
    }
    let mut rig = Rig::el0();
    assert_eq!(rig.run(0xd518_0603), Outcome::Fault); // msr ID_AA64ISAR0_EL1, x3
    assert_eq!(rig.cpu.el1.esr, Syndrome(1 << 25), "nobody may write it");
    // The kernel reads what the program will hear.
    let mut rig = Rig::el1();
    assert_eq!(rig.run(0xd538_0603), Outcome::Continue);
    assert_eq!(rig.get(3), 0x21_1120);
}

#[test]
fn prefetch_modes_ignore_unmapped_addresses() {
    let mut rig = Rig::el0();
    for word in [0xd800_0000, 0xf980_0000, 0xf8a1_7800, 0xf89f_f000] {
        let pc = rig.pc();
        assert_eq!(rig.run(word), Outcome::Continue);
        assert_eq!(rig.pc(), pc + 4);
    }
}

#[test]
fn a_program_adds_with_one_instruction() {
    let mut rig = Rig::el0();
    rig.memory.put(0x10000, 40);
    rig.set(0, 0x10000);
    rig.set(1, 2);
    assert_eq!(rig.run(0xf821_0002), Outcome::Continue); // ldadd x1, x2, [x0]
    assert_eq!([rig.get(2), rig.memory.get(0x10000)], [40, 42]);
}

#[test]
fn el0_physical_counter_obeys_cntkctl_and_uses_the_virtual_clock() {
    let mut rig = Rig::el0();
    rig.cpu.el1.cntkctl = SystemValue(1);
    rig.cpu.named.cntvct = SystemValue(0x2345_6789_abcd_ef00);
    assert_eq!(rig.run(0xd53b_e025), Outcome::Continue); // MRS X5, CNTPCT_EL0
    assert_eq!(rig.pc(), PC + 4);
    assert_eq!(rig.get(5), 0x2345_6789_abcd_ef00);

    rig.cpu.el1.cntkctl = SystemValue(2); // EL0VCTEN does not enable CNTPCT.
    assert_eq!(rig.run(0xd53b_e025), Outcome::Fault);
    assert_eq!(rig.pc(), VBAR + 0x400);
    assert_eq!(rig.cpu.el1.esr, Syndrome(0x6232_f8a1));
}

/// `CASP` stores its two registers only if both that it finds are the ones that it expects. Either way it says what it found.
#[test]
fn a_pair_is_stored_only_if_both_halves_are_as_expected() {
    const AT: u64 = 0x10000;
    const FOUND: [u64; 2] = [0x8000_0001_0000_0002, 0x8000_0003_0000_0004];
    const NEW: [u64; 2] = [0x9000_0005_0000_0006, 0x9000_0007_0000_0008];
    // What it expects, and whether it stores.
    let cases = [
        (FOUND, true),
        ([FOUND[0], 0], false),
        ([0, FOUND[1]], false),
    ];
    let with = |expected: [u64; 2], word| {
        let mut r = Rig::el0();
        for (n, value) in [expected[0], expected[1], NEW[0], NEW[1], AT]
            .into_iter()
            .enumerate()
        {
            r.set(n as u8, value);
        }
        r.memory.put(AT, FOUND[0]);
        r.memory.put(AT + 8, FOUND[1]);
        assert_eq!(r.run(word), Outcome::Continue, "{word:#x}");
        (
            [0, 1].map(|n| r.get(n)),
            [AT, AT + 8].map(|at| r.memory.get(at)),
        )
    };
    for (expected, stores) in cases {
        let left = if stores { NEW } else { FOUND };
        let (says, holds) = with(expected, 0x4860_fc82); // caspal x0, x1, x2, x3, [x4]
        assert_eq!(says, FOUND, "it says what it found");
        assert_eq!(holds, left, "it stored a pair that it may not, or none");
    }
    // Of words it takes the lower halves of its registers, and clears the upper ones.
    let (says, holds) = with([2, 0x7777_7777_8000_0001], 0x0820_7c82); // casp w0, w1, w2, w3, [x4]
    assert_eq!(says, [2, 0x8000_0001]);
    assert_eq!(holds, [0x0000_0008_0000_0006, FOUND[1]]);
}

/// The second of a pair may be the zero register: `casp x30, xzr, x2, x3, [x4]`.
#[test]
fn half_of_a_pair_may_be_zero() {
    let mut r = Rig::el0();
    for (n, value) in [(2, 7), (3, 8), (4, 0x10000), (30, 5)] {
        r.set(n, value);
    }
    r.memory.put(0x10000, 5);
    r.memory.put(0x10008, 0);
    assert_eq!(r.run(0x483e_7c82), Outcome::Continue);
    let memory = [0x10000, 0x10008].map(|at| r.memory.get(at));
    assert_eq!((r.get(30), memory), (5, [7, 8]));
}

#[test]
fn lse_cas_and_rmw_operations_execute_architecturally() {
    let mut r = Rig::el1();
    let addr = 0x10000u64;
    r.set(3, addr);

    // 1. CASAL X (match and mismatch, with asymmetric high-bit values).
    let init = 0x8000_cafe_1234_5678u64;
    let next = 0x9000_dead_beef_aaaau64;
    r.memory.put(addr, init);
    // Mismatch: casal x1, x2, [x3] (0xc8e1_fc62) with x1 != init -> memory untouched, x1 <- old
    r.set(1, 0x8000_0000_0000_0001);
    r.set(2, next);
    assert_eq!(r.run(0xc8e1_fc62), Outcome::Continue);
    assert_eq!(
        r.get(1),
        init,
        "CASAL mismatch must return observed memory value in Rs"
    );
    assert_eq!(
        r.memory.get(addr),
        init,
        "CASAL mismatch must not overwrite memory"
    );

    // Match: casal x1, x2, [x3] with x1 == init -> memory <- next, x1 <- init
    assert_eq!(r.run(0xc8e1_fc62), Outcome::Continue);
    assert_eq!(r.get(1), init, "CASAL match must return old value in Rs");
    assert_eq!(r.memory.get(addr), next, "CASAL match must store Rt");

    // 2. CASB / CASH / CAS W verify sub-64 truncation & zero-extension.
    r.memory.put(addr, 0xffff_ffff_ffff_0081);
    r.set(1, 0x1234_0081); // low byte matches 0x81
    r.set(2, 0x5678_00a5); // store byte 0xa5
    assert_eq!(r.run(0x08e1_fc62), Outcome::Continue); // casalb w1, w2, [x3]
    assert_eq!(r.get(1), 0x81, "casalb must zero-extend old byte into Ws");
    assert_eq!(
        r.memory.get(addr),
        0xffff_ffff_ffff_00a5,
        "casalb must touch only byte 0"
    );

    // 3. LDCLR, LDEOR, LDSET, LDSMAX, LDSMIN, LDUMAX, LDUMIN, SWP (64-bit).
    r.memory.put(addr, 0x8000_0000_0000_00f0);
    r.set(1, 0x0000_0000_0000_0030);
    assert_eq!(r.run(0xf821_1062), Outcome::Continue); // ldclr x1, x2, [x3]
    assert_eq!(r.get(2), 0x8000_0000_0000_00f0);
    assert_eq!(r.memory.get(addr), 0x8000_0000_0000_00c0);

    r.set(1, 0x0000_0000_0000_0005);
    assert_eq!(r.run(0xf821_3062), Outcome::Continue); // ldset x1, x2, [x3]
    assert_eq!(r.get(2), 0x8000_0000_0000_00c0);
    assert_eq!(r.memory.get(addr), 0x8000_0000_0000_00c5);

    r.set(1, 0x0000_0000_0000_00ff);
    assert_eq!(r.run(0xf821_2062), Outcome::Continue); // ldeor x1, x2, [x3]
    assert_eq!(r.get(2), 0x8000_0000_0000_00c5);
    assert_eq!(r.memory.get(addr), 0x8000_0000_0000_003a);

    // Signed vs unsigned max/min with negative i64 (0xffff_ffff_ffff_fff6 == -10i64) vs +5.
    let neg10 = (-10i64) as u64;
    r.memory.put(addr, neg10);
    r.set(1, 5);
    assert_eq!(r.run(0xf821_4062), Outcome::Continue); // ldsmax x1, x2, [x3]
    assert_eq!(r.get(2), neg10);
    assert_eq!(r.memory.get(addr), 5, "ldsmax(-10, 5) == 5");

    r.set(1, neg10);
    assert_eq!(r.run(0xf821_5062), Outcome::Continue); // ldsmin x1, x2, [x3]
    assert_eq!(r.get(2), 5);
    assert_eq!(r.memory.get(addr), neg10, "ldsmin(5, -10) == -10");

    r.set(1, 5);
    assert_eq!(r.run(0xf821_6062), Outcome::Continue); // ldumax x1, x2, [x3]
    assert_eq!(r.get(2), neg10);
    assert_eq!(
        r.memory.get(addr),
        neg10,
        "ldumax(u64::MAX-9, 5) == u64::MAX-9"
    );

    r.set(1, 5);
    assert_eq!(r.run(0xf821_7062), Outcome::Continue); // ldumin x1, x2, [x3]
    assert_eq!(r.get(2), neg10);
    assert_eq!(r.memory.get(addr), 5, "ldumin(u64::MAX-9, 5) == 5");

    r.set(1, 0x8000_abcd_ef01_2345);
    assert_eq!(r.run(0xf821_8062), Outcome::Continue); // swp x1, x2, [x3]
    assert_eq!(r.get(2), 5);
    assert_eq!(r.memory.get(addr), 0x8000_abcd_ef01_2345);

    // 4. Local CAS / SWP invalidates open ExclusiveMonitor on the same 64B granule.
    r.set(0, addr);
    assert_eq!(r.run(0xc85f_fc01), Outcome::Continue); // ldaxr x1, [x0]
    assert!(r.monitor.is_open());
    r.set(1, 0x8000_abcd_ef01_2345);
    r.set(2, 0x8000_abcd_ef01_2345); // same value CASAL
    assert_eq!(r.run(0xc8e1_fc62), Outcome::Continue); // casal x1, x2, [x3]
    assert!(
        !r.monitor.is_open(),
        "CAS on reserved granule must clear local ExclusiveMonitor"
    );

    // 5. EL0 has them too.
    let mut el0 = Rig::el0();
    el0.set(3, addr);
    el0.memory.put(addr, 7);
    el0.set(1, 7);
    el0.set(2, 8);
    assert_eq!(el0.run(0xc8e1_fc62), Outcome::Continue); // casal x1, x2, [x3]
    assert_eq!(el0.run(0xf821_8062), Outcome::Continue); // swp x1, x2, [x3]
    assert_eq!([el0.get(1), el0.get(2), el0.memory.get(addr)], [7, 8, 7]);
}
