//! Stage-1 translation in the copy-through engine's exit handlers and block
//! fetch (#2480): known answers from the Arm ARM DDI0487G.a D5 (translation,
//! permissions, PAN/UAO/LDTR), D13.2.37 (ESR_EL1 ISS) and D1.10 (exception
//! entry), against hand-built tables and the production carrick-mem tables.
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#![expect(
    clippy::disallowed_methods,
    clippy::little_endian_bytes,
    reason = "imported from spike/4398-arm at 49f34e65f8: 1.7c"
)]
use carrick_soft::arena::{ArenaError, CodeArena};
use carrick_soft::budget::HostBytes;
use carrick_soft_arm64::dispatch::{
    DispatchCache, ExecuteBlock, KeptBlock, Report, RunControl, Stop, run,
};
use carrick_soft_arm64::exception::Syndrome;
use carrick_soft_arm64::handler::{
    AtomicOrdering, Event, ExclusiveMonitor, ExclusiveRefusal, ExclusiveShape, ExclusiveValue,
    GuestMemory, MemoryFault, Outcome, RunMemory, execute,
};
use carrick_soft_arm64::mmu::Stage1Error;
use carrick_soft_arm64::state::*;
use carrick_soft_arm64::translate::{BlockLimits, GuestInstruction, TranslatedBlock};
use carrick_soft_arm64::{Gpr, OperandRegister};
use std::collections::BTreeMap;

mod support;

const PAGE: u64 = 4096;

struct Page([u8; PAGE as usize]);

/// Page-granular guest physical memory.
#[derive(Default)]
struct Physical {
    pages: BTreeMap<u64, Box<Page>>,
}

impl Physical {
    fn back(&mut self, pa: u64) {
        self.pages
            .entry(pa & !(PAGE - 1))
            .or_insert_with(|| Box::new(Page([0; PAGE as usize])));
    }
    fn put(&mut self, pa: u64, v: u64) {
        self.write(VirtualAddress(pa), &v.to_le_bytes()).unwrap();
    }
    fn get(&mut self, pa: u64) -> u64 {
        let mut b = [0; 8];
        self.read(VirtualAddress(pa), &mut b).unwrap();
        u64::from_le_bytes(b)
    }
    fn byte(&mut self, a: u64) -> Result<&mut u8, MemoryFault> {
        self.pages
            .get_mut(&(a & !(PAGE - 1)))
            .map(|p| &mut p.0[(a % PAGE) as usize])
            .ok_or(MemoryFault {
                access: carrick_soft::LeafAccess::Read,
                address: VirtualAddress(a),
            })
    }
}

impl GuestMemory for Physical {
    fn stage1_is_local(&self) -> bool {
        true
    }

    fn read(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = *self.byte(address.0 + i as u64)?;
        }
        Ok(())
    }
    fn write(&mut self, address: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
        for i in 0..bytes.len() as u64 {
            self.byte(address.0 + i)?;
        }
        for (i, b) in bytes.iter().enumerate() {
            *self.byte(address.0 + i as u64)? = *b;
        }
        Ok(())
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

impl RunMemory<'_> for Physical {}

/// [`run`] with a new cache, and nobody who asks for anything.
fn run_afresh<X: ExecuteBlock>(
    cpu: &mut CpuState,
    monitor: &mut ExclusiveMonitor,
    memory: &mut Physical,
    executor: &mut X,
    limits: BlockLimits,
    budget: u64,
) -> Report<X::Error> {
    let mut cache = DispatchCache::default();
    run(
        cpu,
        monitor,
        memory,
        executor,
        limits,
        budget,
        &RunControl::default(),
        &mut cache,
    )
}

// D5.3 encodings.
const TABLE: u64 = 0b11;
const LEAF_PAGE: u64 = 0b11;
const AF: u64 = 1 << 10;
const AP_EL1_RW: u64 = 0b00 << 6;
const AP_ALL_RW: u64 = 0b01 << 6;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;
/// T0SZ=T1SZ=16, TG1=4K, IPS=40 bits, TBI0/TBI1 (the bootstrap fields).
const TCR: u64 = 16 | (16 << 16) | (0b10 << 30) | (0b010 << 32) | (1 << 37) | (1 << 38);

const ROOT_A: u64 = 0x10_0000;
const ROOT_B: u64 = 0x20_0000;
/// Code, kernel data and user data pages (VAs) and their nonidentity outputs.
const CODE: u64 = 0x40_0000;
const KDATA: u64 = 0x40_1000;
const UDATA: u64 = 0x40_2000;
const HOLE: u64 = 0x40_3000;
const CODE_PA: u64 = 0x80_0000;
const KDATA_PA: u64 = 0x80_5000;
const UDATA_PA: u64 = 0x80_9000;
const VBAR: u64 = CODE + 0x800;

fn x(n: u8) -> OperandRegister {
    OperandRegister::Gpr(Gpr::new(n).unwrap())
}

/// Tables under `root` (L0..L3 in the four pages from `root`) mapping
/// CODE/KDATA/UDATA to `offset` plus their outputs; HOLE is unmapped.
fn map(memory: &mut Physical, root: u64, offset: u64) {
    for t in 0..4 {
        memory.back(root + t * PAGE);
    }
    let (l1, l2, l3) = (root + PAGE, root + 2 * PAGE, root + 3 * PAGE);
    memory.put(root, l1 | TABLE);
    memory.put(l1, l2 | TABLE);
    memory.put(l2 + 2 * 8, l3 | TABLE); // VA bits 29:21 = 2
    let leaf = |va: u64| l3 + ((va >> 12) & 511) * 8;
    memory.put(
        leaf(CODE),
        (CODE_PA + offset) | LEAF_PAGE | AF | AP_EL1_RW | UXN,
    );
    memory.put(
        leaf(KDATA),
        (KDATA_PA + offset) | LEAF_PAGE | AF | AP_EL1_RW | UXN,
    );
    memory.put(
        leaf(UDATA),
        (UDATA_PA + offset) | LEAF_PAGE | AF | AP_ALL_RW | PXN,
    );
    for pa in [CODE_PA, KDATA_PA, UDATA_PA] {
        memory.back(pa + offset);
    }
}

struct Rig {
    cpu: CpuState,
    monitor: ExclusiveMonitor,
    memory: Physical,
}

impl Rig {
    fn el1() -> Self {
        let mut memory = Physical::default();
        map(&mut memory, ROOT_A, 0);
        map(&mut memory, ROOT_B, 0x10_0000);
        let mut cpu = CpuState::default();
        cpu.pstate.el = ExceptionLevel::El1;
        cpu.pstate.sp = StackSelect::El1;
        cpu.el1.vbar = VirtualAddress(VBAR);
        cpu.el1.mair = SystemValue(0xff); // AttrIndx=0 = Normal WB RAM (matching MAIR_EL1_BOOTSTRAP)
        cpu.el1.tcr = SystemValue(TCR);
        cpu.named.ttbr0 = SystemValue(ROOT_A);
        cpu.el1.sctlr = Sctlr(1);
        cpu.pc = ProgramCounter(CODE);
        Self {
            cpu,
            monitor: ExclusiveMonitor::default(),
            memory,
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
    fn assert_abort(&self, vector: u64, esr: u64, far: u64) {
        assert_eq!(self.cpu.pc.0, VBAR + vector, "vector");
        assert_eq!(
            self.cpu.el1.esr,
            Syndrome(esr),
            "ESR {:#x}",
            self.cpu.el1.esr.0
        );
        assert_eq!(self.cpu.el1.far, VirtualAddress(far), "FAR");
        assert_eq!(
            self.cpu.el1.elr,
            ProgramCounter(CODE),
            "ELR is the faulting PC"
        );
        assert_eq!(self.cpu.pstate.el, ExceptionLevel::El1);
    }
}

const LDR_X1_X0: u32 = 0xf940_0001;
const STR_X1_X0: u32 = 0xf900_0001;
const LDTR_X1_X0: u32 = 0xf840_0801;
const STTR_X1_X0: u32 = 0xf800_0801;
const STUR_X1_X0: u32 = 0xf800_0001;

#[test]
fn translated_loads_and_stores_reach_the_stage1_output() {
    let mut r = Rig::el1();
    r.memory.put(KDATA_PA + 0x18, 0x1122_3344_5566_7788);
    r.set(0, KDATA + 0x18);
    assert_eq!(r.run(LDR_X1_X0), Outcome::Continue);
    assert_eq!((r.get(1), r.cpu.pc.0), (0x1122_3344_5566_7788, CODE + 4));
    r.cpu.pc = ProgramCounter(CODE);
    r.set(1, 0xabcd);
    r.set(0, KDATA + 0x20);
    assert_eq!(r.run(STR_X1_X0), Outcome::Continue);
    assert_eq!(r.memory.get(KDATA_PA + 0x20), 0xabcd);
    // A tagged pointer (TBI0) reaches the same output.
    r.cpu.pc = ProgramCounter(CODE);
    r.set(0, (KDATA + 0x18) | (0x5a << 56));
    assert_eq!(r.run(LDR_X1_X0), Outcome::Continue);
    assert_eq!(r.get(1), 0x1122_3344_5566_7788);
}

#[test]
fn ttbr0_write_switches_the_root_for_the_next_access() {
    let mut r = Rig::el1();
    r.memory.put(KDATA_PA + 8, 1);
    r.memory.put(KDATA_PA + 0x10_0000 + 8, 2);
    r.set(0, KDATA + 8);
    r.run(LDR_X1_X0);
    assert_eq!(r.get(1), 1);
    r.cpu.pc = ProgramCounter(CODE);
    r.set(2, ROOT_B | (5 << 48));
    assert_eq!(r.run(0xd518_2002), Outcome::Continue); // msr ttbr0_el1, x2
    r.cpu.pc = ProgramCounter(CODE);
    r.run(LDR_X1_X0);
    assert_eq!(r.get(1), 2, "the second root's output");
}

#[test]
fn ldtr_at_el1_is_checked_as_el0_and_aborts_at_the_current_el() {
    // EL1 LDTR from a kernel-only page: permission fault, L3, EC 0x25.
    let mut r = Rig::el1();
    r.set(0, KDATA + 0x40);
    assert_eq!(r.run(LDTR_X1_X0), Outcome::Fault);
    r.assert_abort(0x200, 0x9600_000f, KDATA + 0x40);
    // STTR: the same with WnR.
    let mut r = Rig::el1();
    r.set(0, KDATA + 0x48);
    assert_eq!(r.run(STTR_X1_X0), Outcome::Fault);
    r.assert_abort(0x200, 0x9600_004f, KDATA + 0x48);
    // From a user page with PAN set, LDTR succeeds; an ordinary LDR faults.
    let mut r = Rig::el1();
    r.cpu.pstate.pan = true;
    r.memory.put(UDATA_PA, 0x77);
    r.set(0, UDATA);
    assert_eq!(r.run(LDTR_X1_X0), Outcome::Continue);
    assert_eq!((r.get(1), r.cpu.pc.0), (0x77, CODE + 4));
    r.cpu.pc = ProgramCounter(CODE);
    assert_eq!(r.run(LDR_X1_X0), Outcome::Fault);
    r.assert_abort(0x200, 0x9600_000f, UDATA);
    // UAO=1: LDTR is an ordinary EL1 access, PAN included.
    let mut r = Rig::el1();
    r.cpu.pstate.pan = true;
    r.cpu.pstate.uao = true;
    r.set(0, UDATA);
    assert_eq!(r.run(LDTR_X1_X0), Outcome::Fault);
    r.assert_abort(0x200, 0x9600_000f, UDATA);
}

#[test]
fn el0_faults_are_lower_el_data_aborts_with_exact_syndromes() {
    // EL0 store to a kernel page: permission L3, write, EC 0x24.
    let mut r = Rig::el0();
    r.set(0, KDATA);
    assert_eq!(r.run(STR_X1_X0), Outcome::Fault);
    r.assert_abort(0x400, 0x9200_004f, KDATA);
    // EL0 load from the unmapped page: translation L3.
    let mut r = Rig::el0();
    r.set(0, HOLE + 8);
    assert_eq!(r.run(LDR_X1_X0), Outcome::Fault);
    r.assert_abort(0x400, 0x9200_0007, HOLE + 8);
    // EL0 load from a user page succeeds.
    let mut r = Rig::el0();
    r.memory.put(UDATA_PA + 0x10, 9);
    r.set(0, UDATA + 0x10);
    assert_eq!(r.run(LDR_X1_X0), Outcome::Continue);
    assert_eq!(r.get(1), 9);
}

#[test]
fn a_crossing_store_faulting_on_its_second_page_writes_nothing() {
    // STUR of 8 bytes at UDATA_end - 4: the second page (HOLE) is unmapped.
    let mut r = Rig::el1();
    r.memory.put(UDATA_PA + PAGE - 8, 0x0101_0101_0101_0101);
    r.set(0, UDATA + PAGE - 4);
    r.set(1, u64::MAX);
    assert_eq!(r.run(STUR_X1_X0), Outcome::Fault);
    // FAR is the lowest address touched in the faulting page.
    r.assert_abort(0x200, 0x9600_0047, HOLE);
    assert_eq!(r.memory.get(UDATA_PA + PAGE - 8), 0x0101_0101_0101_0101);
}

#[test]
fn msr_sctlr_m_retires_under_an_admitted_tcr() {
    let mut r = Rig::el1();
    r.cpu.el1.sctlr = Sctlr(0);
    r.set(3, 1);
    assert_eq!(r.run(0xd518_1003), Outcome::Continue); // msr sctlr_el1, x3
    assert_eq!(r.cpu.el1.sctlr, Sctlr(1));
    // A 64 KiB TG0 is not admitted: the write stops unretired.
    let mut r = Rig::el1();
    r.cpu.el1.sctlr = Sctlr(0);
    r.cpu.el1.tcr = SystemValue(TCR | (0b01 << 14));
    r.set(3, 1);
    assert_eq!(
        r.run(0xd518_1003),
        Outcome::Event(Event::MmuEnable {
            value: SystemValue(1)
        })
    );
    // Translation already on under an unadmitted TCR: a provider stop.
    let mut r = Rig::el1();
    r.cpu.el1.tcr = SystemValue(TCR | (1 << 39));
    r.set(0, KDATA);
    assert!(matches!(
        r.run(LDR_X1_X0),
        Outcome::Event(Event::Translation(Stage1Error::Regime(_)))
    ));
    assert_eq!(r.cpu.pc.0, CODE, "not retired");
}

/// Never runs a block: the tests below stop before execution.
struct NoBlocks;
impl ExecuteBlock for NoBlocks {
    type Error = ();
    type Code = ();
    fn prepare(
        &mut self,
        _: &TranslatedBlock,
        _: &CodeArena,
        _: HostBytes,
    ) -> Result<(), ArenaError> {
        panic!("no block may be prepared")
    }
    fn execute(&mut self, _: &KeptBlock, _: &(), _: &mut CpuState) -> Result<usize, ()> {
        panic!("no block may run")
    }
}

#[test]
fn fetch_from_an_unmapped_page_takes_an_instruction_abort() {
    let mut r = Rig::el1();
    r.cpu.pc = ProgramCounter(HOLE);
    let report = run_afresh(
        &mut r.cpu,
        &mut r.monitor,
        &mut r.memory,
        &mut NoBlocks,
        BlockLimits::default(),
        1,
    );
    assert_eq!(report.stop, Stop::Budget);
    assert_eq!(report.blocks, 1, "the abort spent one budget step");
    assert_eq!(report.work.stage1_walks, 1);
    assert_eq!(report.work.executed_blocks, 0);
    assert_eq!(report.work.retired_instructions, 0);
    assert_eq!(r.cpu.pc.0, VBAR + 0x200);
    // Instruction abort, current EL: EC 0x21, IFSC translation L3.
    assert_eq!(r.cpu.el1.esr, Syndrome(0x8600_0007));
    assert_eq!(
        (r.cpu.el1.far, r.cpu.el1.elr),
        (VirtualAddress(HOLE), ProgramCounter(HOLE))
    );
    // EL0 fetch from a PXN user page is fine for EL0 but UXN kernel code is
    // not: a lower-EL instruction abort, permission L3 (EC 0x20).
    let mut r = Rig::el0();
    r.cpu.pc = ProgramCounter(CODE);
    run_afresh(
        &mut r.cpu,
        &mut r.monitor,
        &mut r.memory,
        &mut NoBlocks,
        BlockLimits::default(),
        1,
    );
    assert_eq!(r.cpu.el1.esr, Syndrome(0x8200_000f));
    assert_eq!(r.cpu.pc.0, VBAR + 0x400);
}

fn write_guest_words(memory: &mut Physical, pa: u64, code: &[u32]) {
    for (index, word) in code.iter().enumerate() {
        memory
            .write(VirtualAddress(pa + 4 * index as u64), &word.to_le_bytes())
            .unwrap();
    }
}

/// Every block in the fixture ends at a real handler or an unconditional
/// continuation. Only the host instruction launch is substituted.
struct SingleExit;
impl ExecuteBlock for SingleExit {
    type Error = ();
    type Code = ();

    fn prepare(
        &mut self,
        block: &TranslatedBlock,
        _: &CodeArena,
        _: HostBytes,
    ) -> Result<(), ArenaError> {
        assert_eq!(block.exits().len(), 1);
        Ok(())
    }

    fn execute(&mut self, _: &KeptBlock, _: &(), _: &mut CpuState) -> Result<usize, ()> {
        Ok(0)
    }
}

#[test]
fn tlbi_invalidates_a_loaded_translation_before_the_next_load() {
    let mut r = Rig::el1();
    let l3 = ROOT_A + 3 * PAGE;
    // Give the guest a writable alias for the descriptor page. KDATA is
    // index 1, so [x2] is the live KDATA descriptor.
    r.memory
        .put(l3 + 3 * 8, l3 | LEAF_PAGE | AF | AP_EL1_RW | UXN);
    r.memory.put(KDATA_PA, 0xfeed);
    r.set(0, KDATA);
    r.set(2, HOLE + 8);
    let code = [
        LDR_X1_X0,
        0xf900_005f, // str xzr, [x2] (invalidate KDATA descriptor)
        0xd503_3a9f, // dsb ishst
        0xd508_871f, // tlbi vmalle1
        0xd503_3b9f, // dsb ish
        0xf940_0004, // ldr x4, [x0] (must fault)
        0xd400_0042, // hvc #2 (only reached with a stale hit)
    ];
    write_guest_words(&mut r.memory, CODE_PA, &code);
    // HVC #3 at the current-EL SPx abort vector.
    write_guest_words(&mut r.memory, CODE_PA + 0xa00, &[0xd400_0062]);
    let report = run_afresh(
        &mut r.cpu,
        &mut r.monitor,
        &mut r.memory,
        &mut SingleExit,
        BlockLimits::default(),
        16,
    );
    assert!(matches!(
        report.stop,
        Stop::Event {
            event: Event::ProviderExit(_),
            ..
        }
    ));
    assert_eq!(r.get(1), 0xfeed);
    assert_eq!(r.get(4), 0);
    assert_eq!(r.cpu.el1.esr, Syndrome(0x9600_0007));
    assert_eq!(r.cpu.el1.far, VirtualAddress(KDATA));
    assert_eq!(r.cpu.el1.elr, ProgramCounter(CODE + 20));
    assert_eq!(report.pc, ProgramCounter(VBAR + 0x204));
    assert_eq!(report.work.stage1_walks, 5);
}

#[test]
fn dispatcher_tlb_checks_ttbr_asid_and_pan_after_a_hit() {
    let mut r = Rig::el1();
    const ROOT_B_OFFSET: u64 = 0x10_0000;
    r.memory.put(UDATA_PA, 0x1111);
    r.memory.put(UDATA_PA + ROOT_B_OFFSET, 0x2222);
    r.set(0, UDATA);
    r.set(2, ROOT_B | (5 << 48));
    write_guest_words(
        &mut r.memory,
        CODE_PA,
        &[
            LDR_X1_X0,
            0xd518_2002, // msr ttbr0_el1, x2
            0xd400_0042, // HVC #2 if fetch reuses the old execute mapping
        ],
    );
    write_guest_words(
        &mut r.memory,
        CODE_PA + ROOT_B_OFFSET + 8,
        &[
            0xf940_0004, // ldr x4, [x0] under root B
            0xd500_419f, // msr pan, #1
            0xf940_0005, // ldr x5, [x0] (must fault under PAN)
            0xd400_0042, // HVC #2 if the ordinary load reuses the old permission
        ],
    );
    write_guest_words(
        &mut r.memory,
        CODE_PA + ROOT_B_OFFSET + 0xa00,
        &[0xd400_0062],
    );
    let report = run_afresh(
        &mut r.cpu,
        &mut r.monitor,
        &mut r.memory,
        &mut SingleExit,
        BlockLimits::default(),
        16,
    );
    assert!(matches!(
        report.stop,
        Stop::Event {
            event: Event::ProviderExit(_),
            ..
        }
    ));
    assert_eq!([r.get(1), r.get(4), r.get(5)], [0x1111, 0x2222, 0]);
    assert_eq!(r.cpu.el1.esr, Syndrome(0x9600_000f));
    assert_eq!(r.cpu.el1.far, VirtualAddress(UDATA));
    assert_eq!(r.cpu.el1.elr, ProgramCounter(CODE + 16));
    assert_eq!(report.pc, ProgramCounter(VBAR + 0x204));
    assert_eq!(report.work.stage1_walks, 5);
}

#[test]
fn dispatcher_discards_stage1_when_translation_is_disabled() {
    let mut r = Rig::el1();
    r.memory.put(KDATA_PA, 0xfeed);
    r.set(0, KDATA);
    r.set(2, ROOT_B | (5 << 48));
    r.set(3, ROOT_A);
    r.set(4, 1);
    write_guest_words(
        &mut r.memory,
        CODE_PA,
        &[LDR_X1_X0, 0xd518_101f], // msr sctlr_el1, xzr
    );
    r.memory.back(CODE);
    write_guest_words(
        &mut r.memory,
        CODE + 8,
        &[
            0xd518_2002, // msr ttbr0_el1, x2 (while M=0)
            0xd518_2003, // msr ttbr0_el1, x3 (restore the original root)
            0xd518_1004, // msr sctlr_el1, x4
        ],
    );
    write_guest_words(
        &mut r.memory,
        CODE_PA + 20,
        &[0xf940_0005, 0xd400_0042], // ldr x5, [x0]; hvc #2
    );
    let report = run_afresh(
        &mut r.cpu,
        &mut r.monitor,
        &mut r.memory,
        &mut SingleExit,
        BlockLimits::default(),
        16,
    );
    assert!(matches!(
        report.stop,
        Stop::Event {
            event: Event::ProviderExit(_),
            ..
        }
    ));
    assert_eq!([r.get(1), r.get(5)], [0xfeed; 2]);
    assert_eq!(report.pc, ProgramCounter(CODE + 28));
    assert_eq!(report.work.stage1_walks, 4);
}

#[test]
fn el0_dc_zva_zeros_one_translated_block_with_store_faults() {
    // Arm ARM DC ZVA and ESR_EL1.ISS: DC ZVA is a data store (CM=0).
    let mut r = Rig::el0();
    r.cpu.el1.mair = SystemValue(0xff);
    r.cpu.el1.sctlr.0 |= 1 << 14; // DZE
    for offset in (0..80).step_by(8) {
        r.memory.put(UDATA_PA + offset, u64::MAX);
    }
    r.set(3, UDATA + 31);
    assert_eq!(r.run(0xd50b_7423), Outcome::Continue);
    assert_eq!(r.cpu.pc.0, CODE + 4);
    for offset in (0..64).step_by(8) {
        assert_eq!(r.memory.get(UDATA_PA + offset), 0);
    }
    assert_eq!(r.memory.get(UDATA_PA + 64), u64::MAX);

    r.cpu.pc = ProgramCounter(CODE);
    r.set(3, KDATA + 31); // EL0 write permission is denied
    assert_eq!(r.run(0xd50b_7423), Outcome::Fault);
    r.assert_abort(0x400, 0x9200_004f, KDATA + 31);

    let mut r = Rig::el0();
    r.set(3, HOLE + 31);
    assert_eq!(r.run(0xd50b_7423), Outcome::Fault);
    assert_eq!(r.cpu.el1.esr, Syndrome(0x6212_dc68)); // DZE trap before translation
    assert_eq!(r.cpu.el1.elr, ProgramCounter(CODE));
}

#[test]
fn el0_ic_ivau_traps_or_translates_with_cache_maintenance_syndrome() {
    // DDI0487G.a IC IVAU, SCTLR_EL1.UCI and ESR_EL1.ISS.CM.
    let mut r = Rig::el0();
    r.set(3, HOLE + 31);
    assert_eq!(r.run(0xd50b_7523), Outcome::Fault);
    assert_eq!(r.cpu.el1.esr, Syndrome(0x6212_dc6a)); // UCI trap before translation
    assert_eq!(r.cpu.el1.elr, ProgramCounter(CODE));

    let mut r = Rig::el0();
    r.cpu.el1.sctlr.0 |= 1 << 26; // UCI
    r.set(3, UDATA + 31);
    assert!(matches!(r.run(0xd50b_7523), Outcome::Event(Event::Ic(_))));
    assert_eq!(r.cpu.pc.0, CODE + 4);

    r.cpu.pc = ProgramCounter(CODE);
    r.set(3, HOLE + 31);
    assert_eq!(r.run(0xd50b_7523), Outcome::Fault);
    r.assert_abort(0x400, 0x9200_0147, HOLE + 31);
}

#[test]
fn el0_dc_clean_traps_or_translates_with_cache_maintenance_syndrome() {
    // DDI0487G.a DC CVAC, DC CVAU, DC CIVAC, SCTLR_EL1.UCI and ESR_EL1.ISS.CM.
    for (word, trap) in [
        (0xd50b_7a23, 0x6212_dc74),
        (0xd50b_7b23, 0x6212_dc76),
        (0xd50b_7e23, 0x6212_dc7c),
    ] {
        let mut r = Rig::el0();
        r.set(3, HOLE + 31);
        assert_eq!(r.run(word), Outcome::Fault);
        assert_eq!(r.cpu.el1.esr, Syndrome(trap)); // UCI trap before translation

        let mut r = Rig::el0();
        r.cpu.el1.sctlr.0 |= 1 << 26; // UCI
        r.memory.put(UDATA_PA, u64::MAX);
        r.set(3, UDATA + 31);
        assert_eq!(r.run(word), Outcome::Continue);
        assert_eq!(r.cpu.pc.0, CODE + 4);
        assert_eq!(r.memory.get(UDATA_PA), u64::MAX);

        for (address, esr) in [(HOLE, 0x9200_0147), (KDATA, 0x9200_014f)] {
            let mut r = Rig::el0();
            r.cpu.el1.sctlr.0 |= 1 << 26;
            r.set(3, address + 31);
            assert_eq!(r.run(word), Outcome::Fault);
            r.assert_abort(0x400, esr, address + 31);
        }
    }
}

#[test]
fn el0_q_store_crossing_a_stage1_hole_writes_neither_half() {
    use carrick_soft_arm64::VectorRegister;
    let mut r = Rig::el0();
    let address = HOLE - 8;
    let q31 = VectorRegister::new(31).unwrap();
    r.cpu.write_vector(q31, u128::MAX);
    r.memory.put(UDATA_PA + PAGE - 8, 0x1020_3040_5060_7080);
    r.set(0, address);
    assert_eq!(r.run(0x3c81_0c1f), Outcome::Fault); // str q31, [x0, #16]!
    r.assert_abort(0x400, 0x9200_0047, address + 16);
    assert_eq!(r.get(0), address);

    let mut r = Rig::el0();
    r.cpu.write_vector(q31, u128::MAX);
    r.memory.put(UDATA_PA + PAGE - 8, 0x1020_3040_5060_7080);
    r.set(0, address);
    assert_eq!(r.run(0x3d80_001f), Outcome::Fault); // str q31, [x0]
    r.assert_abort(0x400, 0x9200_0047, HOLE);
    assert_eq!(r.memory.get(UDATA_PA + PAGE - 8), 0x1020_3040_5060_7080);
}

#[test]
fn el0_dc_zva_to_device_memory_raises_alignment_before_writing() {
    let mut r = Rig::el0();
    r.cpu.el1.sctlr.0 |= 1 << 14; // DZE
    r.cpu.el1.mair = SystemValue(0); // AttrIndx=0 selects Device-nGnRnE
    r.memory.put(UDATA_PA, u64::MAX);
    r.set(3, UDATA + 31);
    assert_eq!(r.run(0xd50b_7423), Outcome::Fault);
    r.assert_abort(0x400, 0x9200_0061, UDATA + 31);
    assert_eq!(r.memory.get(UDATA_PA), u64::MAX);
}

#[test]
fn el1_at_populates_par_el1_with_stage1_attributes_and_faults() {
    // DDI0487G.a C6.2.21 AT, C5.3 AT S1E*, D5.4.2 PAN, D13.2.103 PAR_EL1.
    let mut r = Rig::el1();
    r.cpu.pstate.pan = true;
    r.cpu.el1.mair = SystemValue(0x00_44_ff);
    let l3 = ROOT_A + 3 * PAGE;
    // UDATA: AttrIndx=0 (0xff Normal WB), SH=0b11 (Inner Shareable), EL0 RW.
    r.memory.put(
        l3 + ((UDATA >> 12) & 511) * 8,
        UDATA_PA | LEAF_PAGE | AF | AP_ALL_RW | (0b11 << 8) | PXN,
    );
    // KDATA: AttrIndx=1 (0x44 Normal NC -> effective Outer Shareable 0b10), EL1 RO.
    r.memory.put(
        l3 + ((KDATA >> 12) & 511) * 8,
        KDATA_PA | LEAF_PAGE | AF | (0b10 << 6) | (1 << 2) | UXN,
    );

    // 1. Production HardwareValidator form (`at s1e0r, x12` = 0xd508_784c):
    // succeeds on EL0-accessible UDATA even with PSTATE.PAN=1, stripping
    // page offset bits [11:0] and preserving ATTR=0xff, PA[47:12], RES1[11], SH=0b11.
    r.set(12, UDATA + 0xcf0);
    assert_eq!(r.run(0xd508_784c), Outcome::Continue);
    assert_eq!(r.cpu.pc.0, CODE + 4);
    assert_eq!(
        r.cpu.named.par.0,
        (0xff << 56) | UDATA_PA | (1 << 11) | (0b11 << 7)
    );

    // 2. `at s1e1r, x12` (0xd508_780c) ignores PSTATE.PAN, whereas
    // `at s1e1rp, x12` (0xd508_790c) enforces PSTATE.PAN and reports an L3
    // permission fault (FST=0x0f, F=1) in PAR_EL1 without taking an abort or
    // touching ESR_EL1 / FAR_EL1.
    r.cpu.pc = ProgramCounter(CODE);
    r.cpu.el1.esr = Syndrome(0x5600_0000);
    r.cpu.el1.far = VirtualAddress(0xaa55);
    assert_eq!(r.run(0xd508_780c), Outcome::Continue);
    assert_eq!(
        r.cpu.named.par.0,
        (0xff << 56) | UDATA_PA | (1 << 11) | (0b11 << 7)
    );
    r.cpu.pc = ProgramCounter(CODE);
    assert_eq!(r.run(0xd508_790c), Outcome::Continue);
    assert_eq!(r.cpu.pc.0, CODE + 4);
    assert_eq!(r.cpu.named.par.0, (1 << 11) | (0x0f << 1) | 1);
    assert_eq!(r.cpu.el1.esr, Syndrome(0x5600_0000));
    assert_eq!(r.cpu.el1.far, VirtualAddress(0xaa55));

    // 3. `at s1e1r` vs `at s1e1w` and `at s1e0r` on EL1-RO KDATA:
    // EL1 read reports ATTR=0x44 and forced SH=0b10; EL1 write and EL0 read
    // both record FST=0x0f (permission L3) in PAR_EL1.
    r.cpu.pc = ProgramCounter(CODE);
    r.set(12, KDATA + 0x28);
    assert_eq!(r.run(0xd508_780c), Outcome::Continue);
    assert_eq!(
        r.cpu.named.par.0,
        (0x44 << 56) | KDATA_PA | (1 << 11) | (0b10 << 7)
    );
    for denied in [0xd508_782c, 0xd508_784c, 0xd508_786c] {
        r.cpu.pc = ProgramCounter(CODE);
        assert_eq!(r.run(denied), Outcome::Continue);
        assert_eq!(r.cpu.named.par.0, (1 << 11) | (0x0f << 1) | 1);
    }

    // 4. Unmapped HOLE (under mapped l2[2] -> l3) reports L3 translation
    // fault (FST=0x07), and Rt=31 (`at s1e0r, xzr` = 0xd508_785f) translates
    // VA=0 (unmapped l2[0], L2 translation fault FST=0x06) rather than SP_EL1.
    r.cpu.sp_el1 = StackPointer(UDATA);
    r.cpu.pc = ProgramCounter(CODE);
    r.set(12, HOLE + 8);
    assert_eq!(r.run(0xd508_784c), Outcome::Continue);
    assert_eq!(r.cpu.named.par.0, (1 << 11) | (0x07 << 1) | 1);
    r.cpu.pc = ProgramCounter(CODE);
    assert_eq!(r.run(0xd508_785f), Outcome::Continue);
    assert_eq!(r.cpu.named.par.0, (1 << 11) | (0x06 << 1) | 1);

    // 5. Missing descriptor backing is a provider stop, not a guest PAR_EL1 fault.
    r.cpu.named.ttbr0 = SystemValue(0xf0_0000);
    r.cpu.named.par = SystemValue(0x1234);
    r.cpu.pc = ProgramCounter(CODE);
    assert!(matches!(
        r.run(0xd508_784c),
        Outcome::Event(Event::Translation(Stage1Error::Descriptor(_)))
    ));
    assert_eq!((r.cpu.pc.0, r.cpu.named.par.0), (CODE, 0x1234));
}

#[test]
fn el1_at_enforces_40_bit_pa_range_with_mmu_off_and_on() {
    // Arm ARM AArch64.S1DisabledOutput / D13.2.103 PAR_EL1 / D13.2.120 TCR_EL1.IPS:
    // ID_AA64MMFR0_EL1.PARange advertises 40 bits (0b0010), so both flat AT (SCTLR_EL1.M == 0)
    // and stage-1 walks with IPS > 0b010 must fault on addresses >= 1 << 40.
    const PA_LIMIT: u64 = 1 << 40;
    const PAR_L0_ADDR_SIZE: u64 = (1 << 11) | 1; // RES1 | F=1 | FST=0b000000 (L0 AddressSize)
    const PAR_L3_ADDR_SIZE: u64 = (1 << 11) | (0x03 << 1) | 1; // RES1 | F=1 | FST=0b000011 (L3 AddressSize)

    // 1. Flat AT (SCTLR_EL1.M == 0) across all six EL1 AT variants.
    let at_variants = [
        ("s1e1r", 0xd508_780cu32),
        ("s1e1w", 0xd508_782c),
        ("s1e0r", 0xd508_784c),
        ("s1e0w", 0xd508_786c),
        ("s1e1rp", 0xd508_790c),
        ("s1e1wp", 0xd508_792c),
    ];
    for (name, word) in at_variants {
        let mut r = Rig::el1();
        r.cpu.el1.sctlr.0 &= !1; // M = 0 (MMU disabled)
        r.cpu.el1.tcr.0 &= !((1 << 37) | (1 << 38)); // TBI0 = TBI1 = 0

        for va in [PA_LIMIT, PA_LIMIT + 0x123, (1 << 47) | 0x1000] {
            r.cpu.pc = ProgramCounter(CODE);
            r.set(12, va);
            assert_eq!(r.run(word), Outcome::Continue);
            assert_eq!(
                r.cpu.named.par.0, PAR_L0_ADDR_SIZE,
                "AT with MMU off allowed an address above 40 bits ({name}, va={va:#x})"
            );
        }

        // Highest 40-bit page still succeeds with Device-nGnRnE (ATTR=0) and Outer Shareable.
        let top_valid = PA_LIMIT - PAGE;
        r.cpu.pc = ProgramCounter(CODE);
        r.set(12, top_valid + 0x456);
        assert_eq!(r.run(word), Outcome::Continue);
        assert_eq!(
            r.cpu.named.par.0,
            top_valid | (1 << 11) | (0b10 << 7),
            "{name} failed on highest valid 40-bit address"
        );
    }

    // 2. TBI0 strips bits [63:56] before the 40-bit check when MMU is off.
    let mut r = Rig::el1();
    r.cpu.el1.sctlr.0 &= !1;
    r.cpu.el1.tcr.0 |= 1 << 37; // TBI0 = 1
    let top_valid = PA_LIMIT - PAGE;
    r.cpu.pc = ProgramCounter(CODE);
    r.set(12, (0xaa << 56) | top_valid | 0x78);
    assert_eq!(r.run(0xd508_780c), Outcome::Continue);
    assert_eq!(r.cpu.named.par.0, top_valid | (1 << 11) | (0b10 << 7));

    r.cpu.pc = ProgramCounter(CODE);
    r.set(12, (0xaa << 56) | PA_LIMIT);
    assert_eq!(r.run(0xd508_780c), Outcome::Continue);
    assert_eq!(
        r.cpu.named.par.0, PAR_L0_ADDR_SIZE,
        "AT with MMU off allowed an address above 40 bits (tagged va)"
    );

    r.cpu.el1.tcr.0 &= !(1 << 37); // TBI0 = 0: tag bits are not ignored
    r.cpu.pc = ProgramCounter(CODE);
    r.set(12, (0xaa << 56) | 0x1000);
    assert_eq!(r.run(0xd508_780c), Outcome::Continue);
    assert_eq!(r.cpu.named.par.0, PAR_L0_ADDR_SIZE);

    // 3. Stage-1 AT (SCTLR_EL1.M == 1) with TCR_EL1.IPS > 40 bits (42, 44, 48):
    //    PARange=40 caps output size at 40 bits, so a leaf PA at 1 << 40 faults at L3.
    for ips in [0b011u64, 0b100, 0b101] {
        let mut r = Rig::el1();
        r.cpu.el1.tcr.0 = (r.cpu.el1.tcr.0 & !(0b111 << 32)) | (ips << 32);
        let l3 = ROOT_A + 3 * PAGE;
        r.memory.put(
            l3 + ((UDATA >> 12) & 511) * 8,
            PA_LIMIT | LEAF_PAGE | AF | AP_ALL_RW,
        );
        r.cpu.pc = ProgramCounter(CODE);
        r.set(12, UDATA + 0x10);
        assert_eq!(r.run(0xd508_780c), Outcome::Continue);
        assert_eq!(
            r.cpu.named.par.0, PAR_L3_ADDR_SIZE,
            "stage-1 walk allowed an output address above the 40-bit PARange (IPS={ips:#b})"
        );
    }
}

#[test]
fn mmu_off_loads_stores_and_fetches_above_40_bits_fault_address_size() {
    // Arm ARM D5.2.9 (AArch64.S1DisabledOutput): with SCTLR_EL1.M == 0, ordinary
    // loads, stores, atomics, and instruction fetches above ID_AA64MMFR0_EL1.PARange
    // (40 bits) must end in a level-0 address size fault (FSC = 0x00).
    const PA_LIMIT: u64 = 1 << 40;
    const TOP_VALID: u64 = PA_LIMIT - PAGE;
    const LDXR_X1_X0: u32 = 0xc85f_7c01;
    const LDP_X1_X2_X0: u32 = 0xa940_0801;
    const NOP: u32 = 0xd503_201f;

    // 1. Loads, stores, and exclusive loads at EL1 and EL0 with MMU off.
    for (is_el0, vector, read_esr, write_esr) in [
        (false, 0x200u64, 0x9600_0000u64, 0x9600_0040u64),
        (true, 0x400, 0x9200_0000, 0x9200_0040),
    ] {
        for va in [PA_LIMIT, (1 << 47) | 0x1000] {
            // Load above 40 bits.
            let mut r = if is_el0 { Rig::el0() } else { Rig::el1() };
            r.cpu.el1.sctlr.0 &= !1;
            r.cpu.el1.tcr.0 &= !((1 << 37) | (1 << 38));
            r.memory.back(va);
            r.memory.put(va, 0x1122_3344_5566_7788);
            r.set(0, va);
            assert_eq!(
                r.run(LDR_X1_X0),
                Outcome::Fault,
                "MMU-off load at {va:#x} (el0={is_el0}) must fault"
            );
            r.assert_abort(vector, read_esr, va);

            // Store above 40 bits must fault without mutating memory.
            let mut r = if is_el0 { Rig::el0() } else { Rig::el1() };
            r.cpu.el1.sctlr.0 &= !1;
            r.cpu.el1.tcr.0 &= !((1 << 37) | (1 << 38));
            r.memory.back(va);
            r.memory.put(va, 0xdead_beef);
            r.set(0, va);
            r.set(1, 0x1234_5678);
            assert_eq!(
                r.run(STR_X1_X0),
                Outcome::Fault,
                "MMU-off store at {va:#x} (el0={is_el0}) must fault"
            );
            r.assert_abort(vector, write_esr, va);
            assert_eq!(r.memory.get(va), 0xdead_beef);

            // Aligned exclusive load (translate_aligned path) above 40 bits.
            let mut r = if is_el0 { Rig::el0() } else { Rig::el1() };
            r.cpu.el1.sctlr.0 &= !1;
            r.cpu.el1.tcr.0 &= !((1 << 37) | (1 << 38));
            r.memory.back(va);
            r.set(0, va);
            assert_eq!(
                r.run(LDXR_X1_X0),
                Outcome::Fault,
                "MMU-off LDXR at {va:#x} (el0={is_el0}) must fault"
            );
            r.assert_abort(vector, read_esr, va);
        }

        // Cross-boundary LDP starting at (1 << 40) - 8 faults on the second page at 1 << 40.
        let mut r = if is_el0 { Rig::el0() } else { Rig::el1() };
        r.cpu.el1.sctlr.0 &= !1;
        r.cpu.el1.tcr.0 &= !((1 << 37) | (1 << 38));
        r.memory.back(TOP_VALID);
        r.memory.back(PA_LIMIT);
        r.set(0, PA_LIMIT - 8);
        assert_eq!(r.run(LDP_X1_X2_X0), Outcome::Fault);
        r.assert_abort(vector, read_esr, PA_LIMIT);
    }

    // 2. Highest valid 40-bit address still succeeds for loads and stores with MMU off.
    let mut r = Rig::el1();
    r.cpu.el1.sctlr.0 &= !1;
    r.cpu.el1.tcr.0 &= !((1 << 37) | (1 << 38));
    r.memory.back(TOP_VALID);
    r.set(0, TOP_VALID + 0x10);
    r.set(1, 0xfeed_face);
    assert_eq!(r.run(STR_X1_X0), Outcome::Continue);
    assert_eq!(r.memory.get(TOP_VALID + 0x10), 0xfeed_face);
    r.cpu.pc = ProgramCounter(CODE);
    r.set(1, 0);
    assert_eq!(r.run(LDR_X1_X0), Outcome::Continue);
    assert_eq!(r.get(1), 0xfeed_face);

    // 3. Instruction fetches above 40 bits with MMU off take an L0 instruction abort.
    for (is_el0, vector, esr) in [
        (false, 0x200u64, 0x8600_0000u64),
        (true, 0x400, 0x8200_0000),
    ] {
        for pc in [PA_LIMIT, (1 << 47) | 0x1000] {
            let mut r = if is_el0 { Rig::el0() } else { Rig::el1() };
            r.cpu.el1.sctlr.0 &= !1;
            r.cpu.el1.tcr.0 &= !((1 << 37) | (1 << 38));
            r.memory.back(pc);
            write_guest_words(&mut r.memory, pc, &[NOP]);
            r.cpu.pc = ProgramCounter(pc);
            let report = run_afresh(
                &mut r.cpu,
                &mut r.monitor,
                &mut r.memory,
                &mut NoBlocks,
                BlockLimits::default(),
                1,
            );
            assert_eq!(report.stop, Stop::Budget);
            assert_eq!(report.blocks, 1);
            assert_eq!(report.work.executed_blocks, 0);
            assert_eq!(r.cpu.pc.0, VBAR + vector);
            assert_eq!(r.cpu.el1.esr, Syndrome(esr));
            assert_eq!(
                (r.cpu.el1.far, r.cpu.el1.elr),
                (VirtualAddress(pc), ProgramCounter(pc))
            );
        }
    }
}

#[test]
fn el0_structure_crossing_a_second_page_fault_preserves_state() {
    let address = HOLE - 8;
    // LD2/ST2 {V0.16B,V1.16B}, [X0], #32.
    for (word, esr) in [(0x4cdf_8000, 0x9200_0007), (0x4c9f_8000, 0x9200_0047)] {
        let mut r = Rig::el0();
        let initial_bytes = 0x1234_5678_8765_4321;
        r.memory.put(UDATA_PA + PAGE - 8, initial_bytes);
        r.set(0, address);
        r.cpu.vectors[0] = u128::MAX;
        r.cpu.vectors[1] = 0x1234;
        let vectors = r.cpu.vectors;
        assert_eq!(r.run(word), Outcome::Fault);
        r.assert_abort(0x400, esr, HOLE);
        assert_eq!(r.get(0), address);
        assert_eq!(r.cpu.vectors, vectors);
        assert_eq!(r.memory.get(UDATA_PA + PAGE - 8), initial_bytes);
    }
}

#[test]
fn el0_unaligned_scalar_and_pair_to_device_memory_raise_alignment_with_a_clear() {
    // DDI0487G.a B2.5.2: unaligned data accesses to Device memory ALWAYS raise
    // an Alignment fault even when SCTLR_EL1.A == 0, leaving memory, transfer
    // registers, and writeback base unchanged.
    const SENTINEL: u64 = 0xdead_beef_cafe_babe;
    const WRITE_VAL: u64 = 0x8123_4567_89ab_cdef;
    let unaligned = UDATA + 3;

    // 1. Single-page Device memory (MAIR[0] = 0x00, SCTLR_EL1.A = 0):
    //    LDR X1, [X0]; STR X1, [X0]; LDRH W1, [X0]; STRH W1, [X0];
    //    LDP X1, X2, [X0]; STP X1, X2, [X0]; STR X1, [X0, #8]! (pre-index);
    //    STR Q31, [X0].
    for (word, write, far_delta, name) in [
        (0xf940_0001u32, false, 0u64, "ldr x1, [x0]"),
        (0xf900_0001u32, true, 0u64, "str x1, [x0]"),
        (0x7940_0001u32, false, 0u64, "ldrh w1, [x0]"),
        (0x7900_0001u32, true, 0u64, "strh w1, [x0]"),
        (0xa940_0801u32, false, 0u64, "ldp x1, x2, [x0]"),
        (0xa900_0801u32, true, 0u64, "stp x1, x2, [x0]"),
        (0xf800_8c01u32, true, 8u64, "str x1, [x0, #8]!"),
        (0x3d80_001fu32, true, 0u64, "str q31, [x0]"),
    ] {
        let mut r = Rig::el0();
        r.cpu.el1.sctlr = Sctlr(1); // M=1, A=0
        r.cpu.el1.mair = SystemValue(0); // AttrIndx=0 -> Device-nGnRnE
        r.memory.put(UDATA_PA, SENTINEL);
        r.memory.put(UDATA_PA + 8, SENTINEL);
        r.memory.put(UDATA_PA + 16, SENTINEL);
        r.set(0, unaligned);
        r.set(1, WRITE_VAL);
        r.set(2, WRITE_VAL ^ 0x5555_5555_5555_5555);
        r.cpu.vectors[31] = u128::MAX;
        assert_eq!(
            r.run(word),
            Outcome::Fault,
            "{name}: unaligned Device access with A=0 must fault"
        );
        r.assert_abort(
            0x400,
            0x9200_0021 | (u64::from(write) << 6),
            unaligned + far_delta,
        );
        assert_eq!(
            r.get(0),
            unaligned,
            "{name}: base/writeback must not change"
        );
        assert_eq!(r.get(1), WRITE_VAL, "{name}: X1 must not change");
        assert_eq!(
            r.get(2),
            WRITE_VAL ^ 0x5555_5555_5555_5555,
            "{name}: X2 must not change"
        );
        assert_eq!(r.memory.get(UDATA_PA), SENTINEL, "{name}: RAM[0] changed");
        assert_eq!(
            r.memory.get(UDATA_PA + 8),
            SENTINEL,
            "{name}: RAM[8] changed"
        );
        assert_eq!(
            r.memory.get(UDATA_PA + 16),
            SENTINEL,
            "{name}: RAM[16] changed"
        );
    }

    // 2. Cross-page Normal (UDATA, AttrIndx=0 -> 0xff) into Device (HOLE, AttrIndx=1 -> 0x00):
    //    unaligned 8-byte store straddling the page boundary must raise Alignment
    //    before modifying either page.
    let mut r = Rig::el0();
    r.cpu.el1.sctlr = Sctlr(1); // M=1, A=0
    r.cpu.el1.mair = SystemValue(0x00_ff); // AttrIndx 0 = Normal WB, AttrIndx 1 = Device
    let dev_pa = 0x80_d000;
    r.memory.back(dev_pa);
    let l3 = ROOT_A + 3 * PAGE;
    r.memory.put(
        l3 + ((HOLE >> 12) & 511) * 8,
        dev_pa | LEAF_PAGE | AF | AP_ALL_RW | (1 << 2) | PXN,
    );
    r.memory.put(UDATA_PA + PAGE - 8, SENTINEL);
    r.memory.put(dev_pa, SENTINEL);
    let cross = HOLE - 4; // 4-byte aligned, NOT 8-byte aligned -> straddles Normal..Device
    r.set(0, cross);
    r.set(1, WRITE_VAL);
    assert_eq!(
        r.run(0xf900_0001), // str x1, [x0]
        Outcome::Fault,
        "unaligned 8-byte store crossing from Normal into Device page must fault with Alignment"
    );
    r.assert_abort(0x400, 0x9200_0061, cross);
    assert_eq!(
        r.memory.get(UDATA_PA + PAGE - 8),
        SENTINEL,
        "page 1 must remain unmodified on second-page Device alignment fault"
    );
    assert_eq!(
        r.memory.get(dev_pa),
        SENTINEL,
        "page 2 must remain unmodified on second-page Device alignment fault"
    );
}

#[test]
fn el0_unaligned_cross_page_write_into_ro_page_faults_without_partial_write() {
    // Unaligned cross-page writes straddling RW Normal Page 1 (UDATA) into RO
    // Normal Page 2 (HOLE, AP_ALL_RO) must raise an L3 Permission fault at
    // HOLE with zero partial write to Page 1, zero write to Page 2, and zero
    // writeback — while cross-page unaligned reads succeed across the boundary.
    const AP_ALL_RO: u64 = 0b11 << 6;
    const SENTINEL_P1: u64 = 0x1122_3344_5566_7788;
    const SENTINEL_P2: u64 = 0x99aa_bbcc_ddee_ff01;
    const WRITE_LO: u64 = 0x8123_4567_89ab_cdef;
    const WRITE_HI: u64 = 0xfeed_face_cafe_beef;
    let ro_pa = 0x80_e000;

    let setup_ro_page2 = || -> Rig {
        let mut r = Rig::el0();
        r.cpu.el1.sctlr = Sctlr(1); // M=1, A=0
        r.cpu.el1.mair = SystemValue(0xff); // AttrIndx 0 = Normal WB
        r.memory.back(ro_pa);
        let l3 = ROOT_A + 3 * PAGE;
        r.memory.put(
            l3 + ((HOLE >> 12) & 511) * 8,
            ro_pa | LEAF_PAGE | AF | AP_ALL_RO | PXN,
        );
        r.memory.put(UDATA_PA + PAGE - 16, SENTINEL_P1);
        r.memory.put(UDATA_PA + PAGE - 8, SENTINEL_P1);
        r.memory.put(ro_pa, SENTINEL_P2);
        r.memory.put(ro_pa + 8, SENTINEL_P2);
        r
    };

    // 1. Cross-page unaligned writes (scalar 2/4/8B, pre-index 8B, pair first-half
    //    straddle, and pair second-half straddle) all raise EL0 L3 Permission fault
    //    (DFSC=0x0f, WnR=1 -> ESR=0x9200_004f) with FAR=HOLE and zero partial write.
    for (word, base, name) in [
        (0x7900_0001u32, HOLE - 1, "strh w1, [x0] cross into RO"),
        (0xb900_0001u32, HOLE - 3, "str w1, [x0] cross into RO"),
        (0xf900_0001u32, HOLE - 5, "str x1, [x0] cross into RO"),
        (
            0xf800_8c01u32,
            HOLE - 5 - 8,
            "str x1, [x0, #8]! pre-index cross into RO",
        ),
        (
            0xa900_0801u32,
            HOLE - 5,
            "stp x1, x2, [x0] first-half cross into RO",
        ),
        (
            0xa900_0801u32,
            HOLE - 11,
            "stp x1, x2, [x0] second-half cross into RO",
        ),
    ] {
        let mut r = setup_ro_page2();
        r.set(0, base);
        r.set(1, WRITE_LO);
        r.set(2, WRITE_HI);
        assert_eq!(
            r.run(word),
            Outcome::Fault,
            "{name}: cross-page write into RO page 2 must fault with Permission"
        );
        r.assert_abort(0x400, 0x9200_004f, HOLE);
        assert_eq!(r.get(0), base, "{name}: base/writeback must stay untouched");
        assert_eq!(
            r.memory.get(UDATA_PA + PAGE - 16),
            SENTINEL_P1,
            "{name}: page 1 [-16] must have zero partial write"
        );
        assert_eq!(
            r.memory.get(UDATA_PA + PAGE - 8),
            SENTINEL_P1,
            "{name}: page 1 [-8] must have zero partial write"
        );
        assert_eq!(
            r.memory.get(ro_pa),
            SENTINEL_P2,
            "{name}: RO page 2 [0] must stay untouched"
        );
        assert_eq!(
            r.memory.get(ro_pa + 8),
            SENTINEL_P2,
            "{name}: RO page 2 [8] must stay untouched"
        );
    }

    // 2. Cross-page unaligned read across RW Page 1 -> RO Page 2 succeeds cleanly.
    let mut r = setup_ro_page2();
    r.set(0, HOLE - 3);
    assert_eq!(
        r.run(0xf940_0001),
        Outcome::Continue,
        "cross-page read into RO page 2 must succeed"
    );
    let mut expected = [0u8; 8];
    expected[..3].copy_from_slice(&SENTINEL_P1.to_le_bytes()[5..8]);
    expected[3..].copy_from_slice(&SENTINEL_P2.to_le_bytes()[..5]);
    assert_eq!(r.get(1), u64::from_le_bytes(expected));
}

#[test]
fn el0_unaligned_vector_scalar_and_pair_on_normal_ram() {
    // DDI0487G.a C6.2 / B2.5.2: unaligned LDR/STR and LDP/STP (SIMD&FP)
    // succeed on stage-1 Normal RAM (`M=1, A=0, MAIR=0xff`) while flat mode
    // (`M=0`, Device-nGnRnE) raises Alignment.
    let mut r = Rig::el0();
    r.cpu.el1.sctlr = Sctlr(1); // M=1, A=0
    r.cpu.el1.mair = SystemValue(0xff); // Normal WB RAM
    let off = 0x113u64;
    let a = UDATA + off;
    let pa = UDATA_PA + off;
    r.set(0, a);
    r.memory.put(pa, 0x0123_4567_89ab_cdef);
    r.memory.put(pa + 8, 0xfedc_ba98_7654_3210);
    r.memory.put(pa + 16, 0x1122_3344_5566_7788);
    r.memory.put(pa + 24, 0xaabb_ccdd_eeff_0102);

    assert_eq!(r.run(0x3dc0_001f), Outcome::Continue); // LDR Q31, [X0]
    assert_eq!(r.run(0x3d80_0c1f), Outcome::Continue); // STR Q31, [X0, #48]
    assert_eq!(r.memory.get(pa + 48), 0x0123_4567_89ab_cdef);
    assert_eq!(r.memory.get(pa + 56), 0xfedc_ba98_7654_3210);
    assert_eq!(r.run(0xad40_7c1e), Outcome::Continue); // LDP Q30, Q31, [X0]
    assert_eq!(r.run(0xad02_7c1e), Outcome::Continue); // STP Q30, Q31, [X0, #64]
    for offset in [0, 8, 16, 24] {
        assert_eq!(r.memory.get(pa + 64 + offset), r.memory.get(pa + offset));
    }
    assert_eq!(r.run(0xfd40_001f), Outcome::Continue); // LDR D31, [X0]
    assert_eq!(r.run(0x3d80_181f), Outcome::Continue); // STR Q31, [X0, #96]
    assert_eq!(r.memory.get(pa + 96), 0x0123_4567_89ab_cdef);
    assert_eq!(r.memory.get(pa + 104), 0);
    assert_eq!(r.cpu.pc, ProgramCounter(CODE + 24));
}

#[test]
fn store_exclusive_fails_when_stage1_remaps_va_to_different_pa() {
    // Negative witness (#4164): ExclusiveMonitor must tag the reservation with
    // physical address `pa`, not guest VA alone. When stage-1 remaps `KDATA`
    // from `KDATA_PA` (under `ROOT_A`) to `KDATA_PA + 0x10_0000` (under
    // `ROOT_B`) holding the *identical* 64-bit value, `STLXR` must still fail
    // (status = 1) and leave both physical pages untouched.
    let mut r = Rig::el1();
    let sentinel = 0x8000_cafe_1234_5678u64;
    let pa_a = KDATA_PA;
    let pa_b = KDATA_PA + 0x10_0000;
    r.memory.put(pa_a, sentinel);
    r.memory.put(pa_b, sentinel);
    r.set(0, KDATA);
    assert_eq!(r.run(0xc85f_fc01), Outcome::Continue); // ldaxr x1, [x0]
    assert_eq!(r.get(1), sentinel);
    assert!(r.monitor.is_open());

    // Switch stage-1 translation root so `KDATA` now maps to `pa_b` (same value!).
    r.cpu.named.ttbr0 = SystemValue(ROOT_B);
    r.set(1, 0x9000_dead_beef_9999);
    assert_eq!(r.run(0xc802_fc01), Outcome::Continue); // stlxr w2, x1, [x0]
    assert_eq!(
        r.get(2),
        1,
        "stlxr must fail when stage-1 VA remaps to a different PA"
    );
    assert!(!r.monitor.is_open());
    assert_eq!(
        r.memory.get(pa_a),
        sentinel,
        "original PA must stay untouched"
    );
    assert_eq!(
        r.memory.get(pa_b),
        sentinel,
        "remapped PA must stay untouched"
    );
}
