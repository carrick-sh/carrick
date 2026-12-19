//! Per-vCPU run seats on the soft AArch64 carrier (#3368, phase E slice E1 S1).
//!
//! Witnesses from #3368 comment 7263091704. Part (a), W1 and W4: each seated
//! vCPU gets its own `SoftRunSeat` and its own `MPIDR_EL1` affinity. Part
//! (b), W2, W3, W5, W6 and W7: the stage-2 borrow's recorded holder, the
//! run-to-run hand-off, the exclusive monitor across it, host borrows as
//! "not now", and cross-seat SGIs, each on two live seats on two host
//! threads. Runs un-ignored on both x86_64 and aarch64 hosts.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use carrick_aarch64::{Aarch64Exit, Aarch64Vcpu, Aarch64Vmm};
use carrick_hal::{Reg, TrapError, VcpuKick};
use carrick_mem::memory::{AddressSpace, El1IrqMode, el1_idle_entry_va};
use carrick_softcpu_aarch64::dispatch::{CHAIN_QUANTUM, ExecuteBlock, SpawnExecutor};
use carrick_softcpu_aarch64::state::{CpuState, RegisterValue};
use carrick_softcpu_aarch64::translate::{Terminator, TranslatedBlock};
use carrick_softcpu_aarch64::{
    AddSubtract, Arithmetic, ArithmeticOperand, Hint, Instruction, Width,
};
use carrick_softcpu_aarch64_host::{GUEST_PAGE_BYTES, SoftAarch64Engine, SoftAarch64Vmm};

const CODE_VA: u64 = 0x0040_0000;
const A64_NOP: u32 = 0xd503_201f;
const A64_WFI: u32 = 0xd503_207f;
/// `hvc #5`: the EL1 idle exit.
const A64_HVC_IDLE: u32 = 0xd400_00a2;

/// `(op0, op1, CRn, CRm, op2)` of the system registers the witnesses use.
const MPIDR_EL1: (u32, u32, u32, u32, u32) = (3, 0, 0, 0, 5);
const CNTV_CTL_EL0: (u32, u32, u32, u32, u32) = (3, 3, 14, 3, 1);
const CNTV_CVAL_EL0: (u32, u32, u32, u32, u32) = (3, 3, 14, 3, 2);
const ICC_IAR1_EL1: (u32, u32, u32, u32, u32) = (3, 0, 12, 12, 0);
const ICC_SGI1R_EL1: (u32, u32, u32, u32, u32) = (3, 0, 12, 11, 5);

/// `b .`: the guest spins in one block, so its run keeps the stage-2 borrow
/// until something takes it.
const A64_B_SELF: u32 = 0x1400_0000;
/// C6.2.135 `ldxr x1, [x0]`.
const A64_LDXR_X1_X0: u32 = 0xc85f_7c01;
/// C6.2.330 `stxr w2, x3, [x0]`.
const A64_STXR_W2_X3_X0: u32 = 0xc802_7c03;
/// C6.2.166 `ldr w4, [x5]`.
const A64_LDR_W4_X5: u32 = 0xb940_00a4;
/// C6.2.329 `tbnz w4, #0, .-4`: back to the `ldr` while the flag is set.
const A64_TBNZ_W4_BACK1: u32 = 0x3707_ffe4;
/// C6.2.321 `str x6, [x0]`.
const A64_STR_X6_X0: u32 = 0xf900_0006;
/// C6.2.321 `str wzr, [x5]`: clear the flag.
const A64_STR_WZR_X5: u32 = 0xb900_00bf;

/// C6.2.193/C6.2.191: MSR/MRS (register), op0 = 2 + o0.
const fn system(read: bool, (op0, op1, crn, crm, op2): (u32, u32, u32, u32, u32), rt: u32) -> u32 {
    0xd510_0000
        | ((read as u32) << 21)
        | ((op0 - 2) << 19)
        | (op1 << 16)
        | (crn << 12)
        | (crm << 8)
        | (op2 << 5)
        | rt
}

const fn msr(register: (u32, u32, u32, u32, u32), rt: u32) -> u32 {
    system(false, register, rt)
}

const fn mrs(rt: u32, register: (u32, u32, u32, u32, u32)) -> u32 {
    system(true, register, rt)
}

/// Reports each block's exit. Every guest word here is a block terminator
/// the soft CPU's handlers retire, or a flagless 64-bit ADD or SUB
/// (immediate), which W9's increment loop needs and this applies itself.
struct TerminatorExecutor;

impl ExecuteBlock for TerminatorExecutor {
    type Error = String;
    type Code = ();

    fn prepare(&mut self, _block: &TranslatedBlock) -> Result<(), Self::Error> {
        Ok(())
    }

    fn execute(
        &mut self,
        block: &TranslatedBlock,
        _code: &(),
        cpu: &mut CpuState,
    ) -> Result<usize, Self::Error> {
        let instructions = block.guest().instructions();
        for ins in instructions {
            match ins.instruction() {
                Instruction::Hint(Hint::Nop) | Instruction::Barrier(_) => {}
                Instruction::Arithmetic(Arithmetic {
                    width: Width::X64,
                    op,
                    set_flags: false,
                    rd,
                    rn,
                    operand: ArithmeticOperand::Immediate(imm),
                }) => {
                    let n = cpu.read_operand(rn).0;
                    let value = match op {
                        AddSubtract::Add => n.wrapping_add(imm.value()),
                        AddSubtract::Subtract => n.wrapping_sub(imm.value()),
                    };
                    cpu.write_operand(rd, RegisterValue(value));
                }
                _ if ins.class().terminates() => {}
                other => {
                    return Err(format!(
                        "unexpected non-terminating instruction {other:?} at PC={:#x}",
                        ins.pc().0
                    ));
                }
            }
        }
        match block.terminator() {
            Terminator::Handler(idx) | Terminator::Jump(idx) | Terminator::Fallthrough(idx) => {
                Ok(idx)
            }
            Terminator::Conditional { fallthrough, taken } => {
                let last = instructions.last().ok_or("empty conditional block")?;
                let word = last.word();
                if word & 0x7f00_0000 != 0x3700_0000 {
                    return Err(format!("unexpected conditional {word:#x}"));
                }
                let bit = ((word >> 31) << 5) | ((word >> 19) & 0x1f);
                let rt = carrick_softcpu_aarch64::Gpr::new((word & 0x1f) as u8)
                    .ok_or("tbnz register")?;
                let value = cpu
                    .read_operand(carrick_softcpu_aarch64::OperandRegister::Gpr(rt))
                    .0;
                Ok(if value >> bit & 1 != 0 {
                    taken
                } else {
                    fallthrough
                })
            }
        }
    }
}

impl SpawnExecutor for TerminatorExecutor {
    type Spawner = ();

    fn spawner(&self) -> Self::Spawner {}

    fn spawn(_spawner: &Self::Spawner) -> Result<Self, Self::Error> {
        Ok(Self)
    }
}

#[derive(Debug)]
enum WfiOrExit {
    EnteredWfi,
    Exited(Result<Aarch64Exit, TrapError>, u64),
}

/// `EnteredExecutor`-style wrapper that notifies a shared channel when the
/// block at `target_pc` (the WFI block) starts executing while armed.
#[derive(Clone)]
struct EnteredExecutor {
    target_pc: u64,
    armed: Arc<AtomicBool>,
    events: Arc<Mutex<Option<mpsc::Sender<WfiOrExit>>>>,
}

impl ExecuteBlock for EnteredExecutor {
    type Error = String;
    type Code = ();

    fn prepare(&mut self, block: &TranslatedBlock) -> Result<(), Self::Error> {
        TerminatorExecutor.prepare(block)
    }

    fn execute(
        &mut self,
        block: &TranslatedBlock,
        code: &(),
        cpu: &mut CpuState,
    ) -> Result<usize, Self::Error> {
        if block.guest().start().0 == self.target_pc && self.armed.swap(false, Ordering::AcqRel) {
            let tx = self.events.lock().unwrap().clone();
            if let Some(tx) = tx {
                let _ = tx.send(WfiOrExit::EnteredWfi);
            }
        }
        TerminatorExecutor.execute(block, code, cpu)
    }
}

struct EnteredSpawner {
    target_pc: u64,
    armed: Arc<AtomicBool>,
    events: Arc<Mutex<Option<mpsc::Sender<WfiOrExit>>>>,
}

impl SpawnExecutor for EnteredExecutor {
    type Spawner = EnteredSpawner;

    fn spawner(&self) -> Self::Spawner {
        EnteredSpawner {
            target_pc: self.target_pc,
            armed: Arc::clone(&self.armed),
            events: Arc::clone(&self.events),
        }
    }

    fn spawn(spawner: &Self::Spawner) -> Result<Self, Self::Error> {
        Ok(Self {
            target_pc: spawner.target_pc,
            armed: Arc::clone(&spawner.armed),
            events: Arc::clone(&spawner.events),
        })
    }
}

static SOFT_CARRIER_TEST_LOCK: Mutex<()> = Mutex::new(());

fn lock_soft_carrier_test() -> std::sync::MutexGuard<'static, ()> {
    SOFT_CARRIER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A static ELF whose only segment is one page of `nop`s at [`CODE_VA`].
fn nop_elf() -> Vec<u8> {
    let mut elf = vec![0u8; 0x2000];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&CODE_VA.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    let phdr = 64;
    elf[phdr..phdr + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[phdr + 4..phdr + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    elf[phdr + 8..phdr + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[phdr + 16..phdr + 24].copy_from_slice(&CODE_VA.to_le_bytes());
    elf[phdr + 24..phdr + 32].copy_from_slice(&CODE_VA.to_le_bytes());
    elf[phdr + 32..phdr + 40].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[phdr + 40..phdr + 48].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[phdr + 48..phdr + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    for at in (0x1000..0x2000).step_by(4) {
        elf[at..at + 4].copy_from_slice(&A64_NOP.to_le_bytes());
    }
    elf
}

fn bring_up_with_idle_wait_on<X>(wait: &[u32], executor: X) -> SoftAarch64Engine<X>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    let image = AddressSpace::load_elf_bytes_with_reader(&nop_elf(), &|_| None)
        .expect("load the witness ELF")
        .with_vdso_auxv(false)
        .with_linux_initial_stack_execfn_page_size(
            &[b"/seats".to_vec()],
            &Vec::<Vec<u8>>::new(),
            b"/seats",
            GUEST_PAGE_BYTES,
        )
        .expect("initial stack")
        .with_el0_trampoline()
        .and_then(|img| img.with_el1_vectors_mailbox_clock(true, true, El1IrqMode::Gic))
        .and_then(AddressSpace::with_identity_page)
        .and_then(AddressSpace::with_syscall_mailbox_arena)
        .and_then(AddressSpace::with_hvpatch_stage1_page_tables)
        .expect("finalize the witness image");
    let engine = SoftAarch64Vmm::bring_up_with_executor(&image, None, None, executor)
        .expect("soft carrier bring-up");
    let bytes: Vec<u8> = wait.iter().flat_map(|word| word.to_le_bytes()).collect();
    use carrick_hal::GuestVmBackend as _;
    engine
        .backend()
        .write_gpa(el1_idle_entry_va(), &bytes)
        .expect("place the idle wait at the idle entry");
    engine
}

#[test]
fn soft_bare_image_bring_up_does_not_require_el1_carrier_zone() {
    let _carrier_lock = lock_soft_carrier_test();
    let image = AddressSpace::load_elf_bytes_with_reader(&nop_elf(), &|_| None)
        .expect("load the bare witness ELF")
        .with_vdso_auxv(false)
        .with_linux_initial_stack_execfn_page_size(
            &[b"/bare".to_vec()],
            &Vec::<Vec<u8>>::new(),
            b"/bare",
            GUEST_PAGE_BYTES,
        )
        .expect("initial stack")
        .with_el0_trampoline()
        .expect("bare image trampoline");
    let engine = SoftAarch64Vmm::bring_up_with_executor(&image, None, None, TerminatorExecutor)
        .expect("bare soft carrier bring-up");
    let result =
        carrick_softcpu_aarch64_host::SoftSeatCarrier::bare(engine).dispatch_capabilities(0);
    let Err(error) = result else {
        panic!("zero syscall budget must end the production standalone driver");
    };
    assert_eq!(
        error,
        "single-process syscall budget (0) exhausted after 0 dispatches"
    );
}

fn program_idle_wait(vcpu: &mut impl Aarch64Vcpu, root: u64, cval: u64, ctl: u64) {
    vcpu.set_reg(Reg::X(1), cval).unwrap();
    vcpu.set_reg(Reg::X(2), ctl).unwrap();
    vcpu.set_sys_reg(
        carrick_hal::SysReg::Tcr,
        carrick_mem::arch_sysregs::TCR_EL1_BOOTSTRAP | (1 << 36),
    )
    .unwrap();
    vcpu.set_sys_reg(carrick_hal::SysReg::Ttbr0, root).unwrap();
    vcpu.set_sys_reg(carrick_hal::SysReg::Ttbr1, root).unwrap();
    vcpu.set_reg(Reg::Pc, el1_idle_entry_va()).unwrap();
    vcpu.set_reg(Reg::Pstate, 0x3c5).unwrap();
}

/// W1: kicking vCPU 1 does not wake vCPU 0; vCPU 1 retains its pending kick
/// until its first `run`, then parks and wakes on its own subsequent kick.
#[test]
fn two_soft_seats_are_kicked_independently() {
    let _carrier_lock = lock_soft_carrier_test();
    const WAIT_TIMEOUT: Duration = Duration::from_secs(60);

    let wait = [
        msr(CNTV_CVAL_EL0, 1),
        msr(CNTV_CTL_EL0, 2),
        A64_WFI,
        A64_HVC_IDLE,
    ];
    let wfi_pc = el1_idle_entry_va() + 8;
    let armed = Arc::new(AtomicBool::new(false));
    let events: Arc<Mutex<Option<mpsc::Sender<WfiOrExit>>>> = Arc::new(Mutex::new(None));
    let executor = EnteredExecutor {
        target_pc: wfi_pc,
        armed: Arc::clone(&armed),
        events: Arc::clone(&events),
    };

    let mut engine = bring_up_with_idle_wait_on(&wait, executor);
    let root = engine.backend().carrier_maintenance_root().unwrap().raw();
    let kick0 = engine.backend().kick_handle();

    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    let kick1 = vcpu1.kick_handle();

    // Kick vCPU 1 while nothing runs.
    kick1.kick();

    // Run vCPU 0 on its own thread, waiting for either its WFI block or early exit.
    let (tx0, rx0) = mpsc::channel();
    *events.lock().unwrap() = Some(tx0.clone());
    armed.store(true, Ordering::Release);
    program_idle_wait(engine.vcpu_mut(), root, 0, 0);

    let exit0 = std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            let exit = engine.vcpu_mut().run();
            let pc = engine.vcpu_mut().get_reg(Reg::Pc).unwrap();
            let _ = tx0.send(WfiOrExit::Exited(exit, pc));
        });

        match rx0.recv_timeout(WAIT_TIMEOUT) {
            Ok(WfiOrExit::EnteredWfi) => {}
            Ok(WfiOrExit::Exited(exit, _pc)) => {
                kick0.kick();
                panic!("vCPU 0 left on another seat's kick before its WFI: {exit:?}");
            }
            Err(err) => {
                kick0.kick();
                panic!("timed out waiting for vCPU 0 to reach its WFI block: {err}");
            }
        }

        kick0.kick();
        let res = match rx0.recv_timeout(WAIT_TIMEOUT) {
            Ok(WfiOrExit::Exited(exit, pc)) => (exit, pc),
            Ok(WfiOrExit::EnteredWfi) => {
                kick0.kick();
                panic!("unexpected second EnteredWfi on vCPU 0");
            }
            Err(err) => {
                kick0.kick();
                panic!("timed out waiting for vCPU 0 to exit after kick: {err}");
            }
        };
        handle.join().unwrap();
        res
    });
    assert!(
        matches!(exit0.0, Ok(Aarch64Exit::Kicked)),
        "vCPU 0 expected Kicked, got {:?}",
        exit0.0
    );
    assert_eq!(exit0.1, el1_idle_entry_va() + 12);

    // vCPU 1's first run returns Kicked immediately because the earlier kick was kept.
    program_idle_wait(&mut vcpu1, root, 0, 0);
    let first_exit1 = vcpu1.run().expect("vCPU 1 first run");
    let first_pc1 = vcpu1.get_reg(Reg::Pc).unwrap();
    assert!(
        matches!(first_exit1, Aarch64Exit::Kicked),
        "vCPU 1 first run expected Kicked, got {first_exit1:?}"
    );
    assert!(
        first_pc1 >= el1_idle_entry_va() && first_pc1 < el1_idle_entry_va() + 12,
        "vCPU 1 first run stopped at {first_pc1:#x}, expected before WFI completion ({:#x})",
        el1_idle_entry_va() + 12
    );

    // vCPU 1's second run enters WFI and waits for its own kick.
    let (tx1, rx1) = mpsc::channel();
    *events.lock().unwrap() = Some(tx1.clone());
    armed.store(true, Ordering::Release);

    let exit1 = std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            let exit = vcpu1.run();
            let pc = vcpu1.get_reg(Reg::Pc).unwrap();
            let _ = tx1.send(WfiOrExit::Exited(exit, pc));
        });

        match rx1.recv_timeout(WAIT_TIMEOUT) {
            Ok(WfiOrExit::EnteredWfi) => {}
            Ok(WfiOrExit::Exited(exit, _pc)) => {
                kick1.kick();
                panic!("vCPU 1 left before its WFI: {exit:?}");
            }
            Err(err) => {
                kick1.kick();
                panic!("timed out waiting for vCPU 1 to reach its WFI block: {err}");
            }
        }

        kick1.kick();
        let res = match rx1.recv_timeout(WAIT_TIMEOUT) {
            Ok(WfiOrExit::Exited(exit, pc)) => (exit, pc),
            Ok(WfiOrExit::EnteredWfi) => {
                kick1.kick();
                panic!("unexpected second EnteredWfi on vCPU 1");
            }
            Err(err) => {
                kick1.kick();
                panic!("timed out waiting for vCPU 1 to exit after kick: {err}");
            }
        };
        handle.join().unwrap();
        res
    });
    assert!(
        matches!(exit1.0, Ok(Aarch64Exit::Kicked)),
        "vCPU 1 second run expected Kicked, got {:?}",
        exit1.0
    );
    assert_eq!(exit1.1, el1_idle_entry_va() + 12);
}

/// W4: each soft seat reads its own MPIDR_EL1 affinity (`0x8000_0000 | slot`).
#[test]
fn each_soft_seat_reads_its_own_affinity() {
    let _carrier_lock = lock_soft_carrier_test();
    let wait = [mrs(0, MPIDR_EL1), A64_HVC_IDLE];
    let mut engine = bring_up_with_idle_wait_on(&wait, TerminatorExecutor);
    let root = engine.backend().carrier_maintenance_root().unwrap().raw();
    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");

    program_idle_wait(engine.vcpu_mut(), root, 0, 1);
    let exit0 = engine.vcpu_mut().run().expect("run vCPU 0");
    assert!(
        matches!(exit0, Aarch64Exit::Halt),
        "vCPU 0 expected Halt, got {exit0:?}"
    );
    assert_eq!(engine.vcpu().get_reg(Reg::X(0)).unwrap(), 0x8000_0000);

    program_idle_wait(&mut vcpu1, root, 0, 1);
    let exit1 = vcpu1.run().expect("run vCPU 1");
    assert!(
        matches!(exit1, Aarch64Exit::Halt),
        "vCPU 1 expected Halt, got {exit1:?}"
    );
    assert_eq!(vcpu1.get_reg(Reg::X(0)).unwrap(), 0x8000_0001);
}

#[test]
fn add_vcpu_refuses_past_soft_vcpu_members() {
    let _carrier_lock = lock_soft_carrier_test();
    let mut engine = bring_up_with_idle_wait_on(&[A64_HVC_IDLE], TerminatorExecutor);
    let mut seated = Vec::with_capacity(carrick_softmmu::SOFT_VCPU_MEMBERS - 1);
    for _ in 1..carrick_softmmu::SOFT_VCPU_MEMBERS {
        seated.push(
            engine
                .backend_mut_for_persistent_factory()
                .add_vcpu()
                .expect("seat sibling vCPU within SOFT_VCPU_MEMBERS"),
        );
    }
    let err = match engine.backend_mut_for_persistent_factory().add_vcpu() {
        Ok(_) => panic!("expected slot exhaustion past SOFT_VCPU_MEMBERS"),
        Err(err) => err,
    };
    assert!(
        err.to_string()
            .contains("soft carrier: every vCPU slot is seated"),
        "unexpected error: {err:?}"
    );
    drop(seated);
}

#[test]
fn add_vcpu_reuses_seat_after_sibling_drop() {
    let _carrier_lock = lock_soft_carrier_test();
    let wait = [mrs(0, MPIDR_EL1), A64_HVC_IDLE];
    let mut engine = bring_up_with_idle_wait_on(&wait, TerminatorExecutor);
    let root = engine.backend().carrier_maintenance_root().unwrap().raw();
    let mut seated = Vec::with_capacity(carrick_softmmu::SOFT_VCPU_MEMBERS - 1);
    for _ in 1..carrick_softmmu::SOFT_VCPU_MEMBERS {
        seated.push(
            engine
                .backend_mut_for_persistent_factory()
                .add_vcpu()
                .expect("seat sibling vCPU within SOFT_VCPU_MEMBERS"),
        );
    }
    assert_eq!(
        engine.backend().seated_arbiter_count(),
        carrick_softmmu::SOFT_VCPU_MEMBERS
    );
    assert!(
        engine
            .backend_mut_for_persistent_factory()
            .add_vcpu()
            .is_err()
    );

    // Run one sibling, then drop it (modeling ThreadExit) to free its seat.
    let mut departing = seated.remove(2);
    program_idle_wait(&mut departing, root, 0, 1);
    assert!(matches!(
        departing.run().expect("run departing"),
        Aarch64Exit::Halt
    ));
    let freed_mpidr = departing.get_reg(Reg::X(0)).unwrap();
    assert_ne!(freed_mpidr, 0x8000_0000, "sibling must not read root MPIDR");
    drop(departing);
    assert_eq!(
        engine.backend().seated_arbiter_count(),
        carrick_softmmu::SOFT_VCPU_MEMBERS - 1,
        "dropped sibling must unseat from arbiter"
    );

    let mut reused = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("freed sibling seat must be reusable after drop");
    assert_eq!(
        engine.backend().seated_arbiter_count(),
        carrick_softmmu::SOFT_VCPU_MEMBERS
    );
    program_idle_wait(&mut reused, root, 0, 1);
    assert!(matches!(
        reused.run().expect("run reused"),
        Aarch64Exit::Halt
    ));
    assert_eq!(reused.get_reg(Reg::X(0)).unwrap(), freed_mpidr);
    assert!(
        engine
            .backend_mut_for_persistent_factory()
            .add_vcpu()
            .is_err()
    );
    drop(reused);
    drop(seated);
}

// --- Part (b): the stage-2 borrow's holder, the run-to-run hand-off, the
// exclusive monitor across it, cross-seat SGIs and the shared affinity
// layout (#3368 c7263091704; #3385, #3388). Each witness runs two live seats
// on two host threads.

/// The failure detector: no witness waits on time to order its events.
const DETECTOR: Duration = Duration::from_secs(60);

/// Where the second seat's program sits: after the idle entry's, in the
/// same EL1 vectors page.
fn sibling_entry_va() -> u64 {
    let va = el1_idle_entry_va() + 0x80;
    assert!(
        va + 0x40
            <= carrick_mem::memory::LINUX_EL1_VECTORS_BASE
                + carrick_mem::memory::LINUX_EL1_VECTORS_SIZE,
        "the sibling's program fits the EL1 vectors region"
    );
    va
}

/// Two data words the witnesses' EL1 code reads and writes, in the syscall
/// mailbox page, which no witness here uses for a syscall.
const DATA_WORD: u64 = carrick_mem::memory::LINUX_SYSCALL_MAILBOX_BASE + 0xf00;
const FLAG_WORD: u64 = carrick_mem::memory::LINUX_SYSCALL_MAILBOX_BASE + 0xf40;

/// The block start PCs any seat has executed, so the main thread orders its
/// steps on what a seat really ran.
#[derive(Default)]
struct Seen {
    pcs: Mutex<std::collections::BTreeSet<u64>>,
    cv: std::sync::Condvar,
    /// The block start PC executed last, by any seat.
    last: std::sync::atomic::AtomicU64,
    /// How many executed blocks started at a PC other than the block
    /// before them: with two seats spinning on different PCs, how many
    /// times the borrow changed hands.
    switches: std::sync::atomic::AtomicU64,
    /// A seat's kick handle and a block start PC: the first time any seat
    /// starts that block, [`Self::probed`] records the handle's untaken SGIs.
    probe: Mutex<Option<(u64, carrick_softcpu_aarch64_host::SoftKickHandle)>>,
    probed: Mutex<Option<u32>>,
    /// Optional block start PC to count executions of (`counted`).
    count_pc: std::sync::atomic::AtomicU64,
    counted: std::sync::atomic::AtomicU64,
    /// Optional seat handle whose `handoff_requested()` flag is sampled on
    /// every executed block, counting all blocks started after the arbiter
    /// requested a hand-off and before that hand-off completes (#3409).
    handoff_watch: Mutex<Option<carrick_softcpu_aarch64_host::SoftKickHandle>>,
    blocks_while_handoff_requested: std::sync::atomic::AtomicU64,
    /// Optional seat handle whose `handoffs()` epoch is sampled on every block
    /// at `count_pc`, recording exact per-tenure block counts and whether a
    /// pending hand-off request was already present at block 0 of each epoch (#3409).
    epoch_watch: Mutex<Option<carrick_softcpu_aarch64_host::SoftKickHandle>>,
    epoch_blocks: Mutex<std::collections::BTreeMap<u64, u64>>,
    contended_epochs: Mutex<std::collections::BTreeSet<u64>>,
}

impl Seen {
    fn wait_for(&self, pc: u64) -> bool {
        let pcs = self.pcs.lock().unwrap();
        let (pcs, _) = self
            .cv
            .wait_timeout_while(pcs, DETECTOR, |pcs| !pcs.contains(&pc))
            .unwrap();
        pcs.contains(&pc)
    }
}

/// A [`TerminatorExecutor`] that records each block it starts in [`Seen`].
/// Every seat of a carrier shares the record.
struct WatchExecutor {
    seen: Arc<Seen>,
}

impl ExecuteBlock for WatchExecutor {
    type Error = String;
    type Code = ();

    fn prepare(&mut self, block: &TranslatedBlock) -> Result<(), Self::Error> {
        TerminatorExecutor.prepare(block)
    }

    fn execute(
        &mut self,
        block: &TranslatedBlock,
        code: &(),
        cpu: &mut CpuState,
    ) -> Result<usize, Self::Error> {
        let start = block.guest().start().0;
        if let Some((pc, handle)) = self.seen.probe.lock().unwrap().as_ref()
            && *pc == start
        {
            self.seen
                .probed
                .lock()
                .unwrap()
                .get_or_insert_with(|| handle.untaken_sgis());
        }
        let mut pcs = self.seen.pcs.lock().unwrap();
        let previous = self.seen.last.swap(start, Ordering::AcqRel);
        let switched = previous != 0 && previous != start;
        if switched {
            self.seen.switches.fetch_add(1, Ordering::AcqRel);
        }
        if let Some(handle) = self.seen.handoff_watch.lock().unwrap().as_ref()
            && handle.handoff_requested()
        {
            self.seen
                .blocks_while_handoff_requested
                .fetch_add(1, Ordering::AcqRel);
        }
        let watched_pc = self.seen.count_pc.load(Ordering::Acquire);
        let mut epoch_advanced = false;
        if watched_pc != 0 && start == watched_pc {
            self.seen.counted.fetch_add(1, Ordering::AcqRel);
            if let Some(handle) = self.seen.epoch_watch.lock().unwrap().as_ref() {
                let epoch = handle.handoffs();
                let contended_at_entry = handle.handoff_requested();
                let mut map = self.seen.epoch_blocks.lock().unwrap();
                let entry = map.entry(epoch).or_insert(0);
                if *entry == 0 {
                    epoch_advanced = true;
                    if contended_at_entry {
                        self.seen.contended_epochs.lock().unwrap().insert(epoch);
                    }
                }
                *entry += 1;
            }
        }
        if pcs.insert(start) || switched || epoch_advanced {
            self.seen.cv.notify_all();
        }
        drop(pcs);
        TerminatorExecutor.execute(block, code, cpu)
    }
}

impl SpawnExecutor for WatchExecutor {
    type Spawner = Arc<Seen>;

    fn spawner(&self) -> Self::Spawner {
        Arc::clone(&self.seen)
    }

    fn spawn(spawner: &Self::Spawner) -> Result<Self, Self::Error> {
        Ok(Self {
            seen: Arc::clone(spawner),
        })
    }
}

fn watched(wait: &[u32]) -> (SoftAarch64Engine<WatchExecutor>, Arc<Seen>, u64) {
    let seen = Arc::new(Seen::default());
    let engine = bring_up_with_idle_wait_on(
        wait,
        WatchExecutor {
            seen: Arc::clone(&seen),
        },
    );
    let root = engine.backend().carrier_maintenance_root().unwrap().raw();
    (engine, seen, root)
}

fn place(engine: &SoftAarch64Engine<WatchExecutor>, va: u64, words: &[u32]) {
    use carrick_hal::GuestVmBackend as _;
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    engine
        .backend()
        .write_gpa(va, &bytes)
        .expect("place a seat's program");
}

/// Enter EL1 at `pc` over the maintenance identity tables, every interrupt
/// masked.
fn program_entry(vcpu: &mut impl Aarch64Vcpu, root: u64, pc: u64) {
    vcpu.set_sys_reg(
        carrick_hal::SysReg::Tcr,
        carrick_mem::arch_sysregs::TCR_EL1_BOOTSTRAP | (1 << 36),
    )
    .unwrap();
    vcpu.set_sys_reg(carrick_hal::SysReg::Ttbr0, root).unwrap();
    vcpu.set_sys_reg(carrick_hal::SysReg::Ttbr1, root).unwrap();
    vcpu.set_reg(Reg::Pc, pc).unwrap();
    vcpu.set_reg(Reg::Pstate, 0x3c5).unwrap();
}

/// One seat's runs, re-entering on every `Kicked` as the engine loop does
/// ("check owed work, re-enter"), until another exit, or a `Kicked` once
/// `stop` is set.
#[derive(Debug)]
struct SeatRuns {
    kicked: u64,
    last: Result<Aarch64Exit, String>,
}

fn run_seat(vcpu: &mut impl Aarch64Vcpu, stop: &AtomicBool) -> SeatRuns {
    let mut kicked = 0;
    loop {
        match vcpu.run() {
            Ok(Aarch64Exit::Kicked) => {
                kicked += 1;
                if stop.load(Ordering::Acquire) {
                    return SeatRuns {
                        kicked,
                        last: Ok(Aarch64Exit::Kicked),
                    };
                }
            }
            other => {
                return SeatRuns {
                    kicked,
                    last: other.map_err(|e| format!("{e:?}")),
                };
            }
        }
    }
}

/// W2: a seat spinning in `b .` holds the only stage-2 borrow; a second
/// seat's run asks for it, the spinner hands it over at a block boundary
/// inside its `run` (a hand-off is not a kick, #3392: it never returns
/// `Kicked` to the engine, which would make it a guest kick IRQ), queues
/// behind the waiter, and never meets its block budget.
#[test]
fn a_spinning_seat_hands_the_stage2_borrow_to_a_waiting_seat() {
    let _carrier_lock = lock_soft_carrier_test();
    let (mut engine, seen, root) = watched(&[A64_B_SELF]);
    place(&engine, sibling_entry_va(), &[A64_HVC_IDLE]);
    let kick0 = engine.backend().kick_handle();
    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    program_entry(engine.vcpu_mut(), root, el1_idle_entry_va());
    program_entry(&mut vcpu1, root, sibling_entry_va());
    let stop0 = AtomicBool::new(false);
    let (runs0, runs1) = std::thread::scope(|scope| {
        let vcpu0 = engine.vcpu_mut();
        let spinner = scope.spawn(|| run_seat(vcpu0, &stop0));
        let end_spinner = || {
            stop0.store(true, Ordering::Release);
            kick0.kick();
        };
        if !seen.wait_for(el1_idle_entry_va()) {
            end_spinner();
            panic!("vCPU 0 never entered its spin");
        }
        let (tx1, rx1) = mpsc::channel();
        let vcpu1 = &mut vcpu1;
        let waiter = scope.spawn(move || {
            let never = AtomicBool::new(false);
            let _ = tx1.send(run_seat(vcpu1, &never));
        });
        let runs1 = match rx1.recv_timeout(DETECTOR) {
            Ok(runs) => runs,
            Err(err) => {
                end_spinner();
                panic!("the spinning seat kept the stage-2 borrow: vCPU 1 never ran ({err})");
            }
        };
        waiter.join().unwrap();
        end_spinner();
        (spinner.join().unwrap(), runs1)
    });
    assert!(
        matches!(runs1.last, Ok(Aarch64Exit::Halt)),
        "vCPU 1 ran its `hvc #5`: {runs1:?}"
    );
    assert!(
        matches!(runs0.last, Ok(Aarch64Exit::Kicked)),
        "the spinner's runs end only on a kick, never on its block budget: {runs0:?}"
    );
    assert_eq!(
        runs0.kicked, 1,
        "only the final kick ended vCPU 0's run, never the hand-off: {runs0:?}"
    );
}

/// W3: vCPU 0 opens an exclusive reservation, then spins on a flag vCPU 1
/// clears after storing to the reserved word. vCPU 0's window stays open in
/// the spin, so the hand-off rule withholds vCPU 1's hand-off at `CAP`
/// boundaries, then forces it (#3392). The hand-off between them is a
/// context switch, so vCPU 0's store-exclusive fails and vCPU 1's value
/// stays. It runs twice on the same seats: a seat's withheld count starts
/// over each time it takes the borrow, so the second window is withheld
/// `CAP` times again.
#[test]
fn a_store_exclusive_after_a_hand_off_fails() {
    use carrick_aarch64::Aarch64Vmm as _;
    use carrick_hal::GuestVmBackend as _;
    let _carrier_lock = lock_soft_carrier_test();
    let (mut engine, seen, root) = watched(&[
        A64_LDXR_X1_X0,
        A64_LDR_W4_X5,
        A64_TBNZ_W4_BACK1,
        A64_STXR_W2_X3_X0,
        A64_HVC_IDLE,
    ]);
    place(
        &engine,
        sibling_entry_va(),
        &[A64_STR_X6_X0, A64_STR_WZR_X5, A64_HVC_IDLE],
    );
    let kick0 = engine.backend().kick_handle();
    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    let cap = u64::from(engine.vcpu().handoff_rule().cap);
    for round in 1..=2_u64 {
        engine
            .backend()
            .write_gpa(DATA_WORD, &0x1111_u64.to_le_bytes())
            .unwrap();
        engine
            .backend()
            .write_gpa(FLAG_WORD, &1_u32.to_le_bytes())
            .unwrap();
        seen.pcs.lock().unwrap().clear();
        program_entry(engine.vcpu_mut(), root, el1_idle_entry_va());
        for (reg, value) in [(0, DATA_WORD), (5, FLAG_WORD), (3, 0xaaaa), (2, 7)] {
            engine.vcpu_mut().set_reg(Reg::X(reg), value).unwrap();
        }
        program_entry(&mut vcpu1, root, sibling_entry_va());
        for (reg, value) in [(0, DATA_WORD), (5, FLAG_WORD), (6, 0xbbbb)] {
            vcpu1.set_reg(Reg::X(reg), value).unwrap();
        }
        let abort0 = AtomicBool::new(false);
        let (runs0, runs1) = std::thread::scope(|scope| {
            let vcpu0 = engine.vcpu_mut();
            let (tx0, rx0) = mpsc::channel();
            let abort = &abort0;
            let first = scope.spawn(move || {
                let _ = tx0.send(run_seat(vcpu0, abort));
            });
            let end_first = || {
                abort0.store(true, Ordering::Release);
                kick0.kick();
            };
            // vCPU 0 has run its `ldxr` and spins on the flag.
            if !seen.wait_for(el1_idle_entry_va() + 4) {
                end_first();
                panic!("round {round}: vCPU 0 never reached its flag spin");
            }
            let (tx1, rx1) = mpsc::channel();
            let vcpu1 = &mut vcpu1;
            let second = scope.spawn(move || {
                let never = AtomicBool::new(false);
                let _ = tx1.send(run_seat(vcpu1, &never));
            });
            let runs1 = match rx1.recv_timeout(DETECTOR) {
                Ok(runs) => runs,
                Err(err) => {
                    end_first();
                    panic!(
                        "round {round}: the spinning seat kept the stage-2 borrow: \
                         vCPU 1 never ran ({err})"
                    );
                }
            };
            second.join().unwrap();
            let runs0 = match rx0.recv_timeout(DETECTOR) {
                Ok(runs) => runs,
                Err(err) => {
                    end_first();
                    panic!(
                        "round {round}: vCPU 0 never saw the cleared flag ({err}); vCPU 1: {runs1:?}"
                    );
                }
            };
            first.join().unwrap();
            (runs0, runs1)
        });
        assert!(
            matches!(runs1.last, Ok(Aarch64Exit::Halt)),
            "round {round}: vCPU 1: {runs1:?}"
        );
        assert!(
            matches!(runs0.last, Ok(Aarch64Exit::Halt)),
            "round {round}: vCPU 0: {runs0:?}"
        );
        let word = engine.backend().read_gpa(DATA_WORD, 8).unwrap();
        assert_eq!(
            (
                engine.vcpu().get_reg(Reg::X(2)).unwrap(),
                u64::from_le_bytes(word.try_into().unwrap())
            ),
            (1, 0xbbbb),
            "round {round}: vCPU 0's store-exclusive after the hand-off fails (status 1), \
             and vCPU 1's store stays"
        );
        let census = engine.vcpu().handoff_census();
        assert_eq!(
            (census.forced, census.withheld),
            (round, round * cap),
            "round {round}: each open window withheld the hand-off CAP times, then the rule \
             forced it: {census:?}"
        );
    }
}

/// W3R (#3397 review P1-2): vCPU 0 opens an exclusive reservation and spins
/// on a flag; a kick ends its `run` there. vCPU 1 then stores to the
/// reserved word and clears the flag, and vCPU 0 runs again. Every return
/// gives the borrow up, a context switch, so vCPU 0's store-exclusive fails
/// and vCPU 1's value stays. Nothing but the return clears the monitor here:
/// no hand-off and no park comes between the LDXR and the STXR.
#[test]
fn a_store_exclusive_across_a_kicked_return_fails() {
    use carrick_aarch64::Aarch64Vmm as _;
    use carrick_hal::GuestVmBackend as _;
    let _carrier_lock = lock_soft_carrier_test();
    let (mut engine, seen, root) = watched(&[
        A64_LDXR_X1_X0,
        A64_LDR_W4_X5,
        A64_TBNZ_W4_BACK1,
        A64_STXR_W2_X3_X0,
        A64_HVC_IDLE,
    ]);
    place(
        &engine,
        sibling_entry_va(),
        &[A64_STR_X6_X0, A64_STR_WZR_X5, A64_HVC_IDLE],
    );
    engine
        .backend()
        .write_gpa(DATA_WORD, &0x1111_u64.to_le_bytes())
        .unwrap();
    engine
        .backend()
        .write_gpa(FLAG_WORD, &1_u32.to_le_bytes())
        .unwrap();
    let kick0 = engine.backend().kick_handle();
    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    program_entry(engine.vcpu_mut(), root, el1_idle_entry_va());
    for (reg, value) in [(0, DATA_WORD), (5, FLAG_WORD), (3, 0xaaaa), (2, 7)] {
        engine.vcpu_mut().set_reg(Reg::X(reg), value).unwrap();
    }
    program_entry(&mut vcpu1, root, sibling_entry_va());
    for (reg, value) in [(0, DATA_WORD), (5, FLAG_WORD), (6, 0xbbbb)] {
        vcpu1.set_reg(Reg::X(reg), value).unwrap();
    }
    let kicked = std::thread::scope(|scope| {
        let vcpu0 = engine.vcpu_mut();
        let first = scope.spawn(move || vcpu0.run().map_err(|e| format!("{e:?}")));
        // vCPU 0 has run its `ldxr` and spins on the flag; only then kick.
        let spinning = seen.wait_for(el1_idle_entry_va() + 4);
        kick0.kick();
        let kicked = first.join().unwrap();
        assert!(spinning, "vCPU 0 never reached its flag spin");
        kicked
    });
    assert!(
        matches!(kicked, Ok(Aarch64Exit::Kicked)),
        "the kick ended vCPU 0's run in its spin: {kicked:?}"
    );
    let exit1 = vcpu1.run().map_err(|e| format!("{e:?}"));
    assert!(matches!(exit1, Ok(Aarch64Exit::Halt)), "vCPU 1: {exit1:?}");
    let exit0 = engine.vcpu_mut().run().map_err(|e| format!("{e:?}"));
    assert!(matches!(exit0, Ok(Aarch64Exit::Halt)), "vCPU 0: {exit0:?}");
    let word = engine.backend().read_gpa(DATA_WORD, 8).unwrap();
    assert_eq!(
        (
            engine.vcpu().get_reg(Reg::X(2)).unwrap(),
            u64::from_le_bytes(word.try_into().unwrap())
        ),
        (1, 0xbbbb),
        "vCPU 0's store-exclusive across the kicked return fails (status 1), and vCPU 1's store stays"
    );
}

/// W3P (#3392 P2, #3397 review P1-2): vCPU 0 opens an exclusive reservation
/// and parks in WFI, IRQs masked, which gives the borrow up. vCPU 1, which
/// can take the borrow only once vCPU 0's park has dropped it, stores to the
/// reserved word and sends vCPU 0 an SGI that ends the park. vCPU 0's
/// store-exclusive, inside the same `run`, fails, and vCPU 1's value stays.
/// Nothing but the park clears the monitor here: vCPU 0 never returns, and
/// no hand-off comes between its LDXR and its STXR.
#[test]
fn a_store_exclusive_across_a_wfi_park_fails() {
    use carrick_aarch64::Aarch64Vmm as _;
    use carrick_hal::GuestVmBackend as _;
    const RESCHED: u64 = carrick_el1_abi::GIC_RESCHED_INTID as u64;
    let _carrier_lock = lock_soft_carrier_test();
    let (mut engine, seen, root) =
        watched(&[A64_LDXR_X1_X0, A64_WFI, A64_STXR_W2_X3_X0, A64_HVC_IDLE]);
    place(
        &engine,
        sibling_entry_va(),
        &[A64_STR_X6_X0, msr(ICC_SGI1R_EL1, 7), A64_HVC_IDLE],
    );
    engine
        .backend()
        .write_gpa(DATA_WORD, &0x1111_u64.to_le_bytes())
        .unwrap();
    let kick0 = engine.backend().kick_handle();
    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    program_entry(engine.vcpu_mut(), root, el1_idle_entry_va());
    for (reg, value) in [(0, DATA_WORD), (3, 0xaaaa), (2, 7)] {
        engine.vcpu_mut().set_reg(Reg::X(reg), value).unwrap();
    }
    program_entry(&mut vcpu1, root, sibling_entry_va());
    for (reg, value) in [
        (0, DATA_WORD),
        (6, 0xbbbb),
        (
            7,
            carrick_guest_arch::sgi_target_of(0x8000_0000) | (RESCHED << 24),
        ),
    ] {
        vcpu1.set_reg(Reg::X(reg), value).unwrap();
    }
    let (exit0, exit1) = std::thread::scope(|scope| {
        let vcpu0 = engine.vcpu_mut();
        let (tx0, rx0) = mpsc::channel();
        let first = scope.spawn(move || {
            let _ = tx0.send(vcpu0.run().map_err(|e| format!("{e:?}")));
        });
        // vCPU 0 has run its `ldxr` and entered its WFI block: no block
        // boundary is left before the park, so vCPU 1's borrow waits for
        // the park to drop vCPU 0's.
        if !seen.wait_for(el1_idle_entry_va() + 4) {
            kick0.kick();
            panic!("vCPU 0 never reached its WFI");
        }
        // vCPU 1 runs on its own thread, so a park that kept the borrow
        // meets the detector instead of blocking this thread.
        let (tx1, rx1) = mpsc::channel();
        let vcpu1 = &mut vcpu1;
        let second = scope.spawn(move || {
            let _ = tx1.send(vcpu1.run().map_err(|e| format!("{e:?}")));
        });
        let exit1 = match rx1.recv_timeout(DETECTOR) {
            Ok(exit) => exit,
            Err(err) => {
                kick0.kick();
                panic!("vCPU 1 never took the borrow vCPU 0's park gave up ({err})");
            }
        };
        second.join().unwrap();
        let exit0 = match rx0.recv_timeout(DETECTOR) {
            Ok(exit) => exit,
            Err(err) => {
                kick0.kick();
                panic!("the SGI never woke vCPU 0 ({err}); vCPU 1: {exit1:?}");
            }
        };
        first.join().unwrap();
        (exit0, exit1)
    });
    assert!(matches!(exit1, Ok(Aarch64Exit::Halt)), "vCPU 1: {exit1:?}");
    assert!(matches!(exit0, Ok(Aarch64Exit::Halt)), "vCPU 0: {exit0:?}");
    assert_eq!(
        engine.vcpu().idle_parks(),
        1,
        "vCPU 0 parked once between its LDXR and its STXR"
    );
    let word = engine.backend().read_gpa(DATA_WORD, 8).unwrap();
    assert_eq!(
        (
            engine.vcpu().get_reg(Reg::X(2)).unwrap(),
            u64::from_le_bytes(word.try_into().unwrap())
        ),
        (1, 0xbbbb),
        "vCPU 0's store-exclusive across the WFI park fails (status 1), and vCPU 1's store stays"
    );
}

/// An anonymous shared host mapping, retained into the soft carrier's EL1
/// metadata aperture.
struct SharedBacking {
    base: usize,
    len: usize,
}

impl SharedBacking {
    fn new(len: usize) -> Self {
        // SAFETY: a fresh anonymous shared mapping.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(raw, libc::MAP_FAILED, "map the retained backing");
        Self {
            base: raw as usize,
            len,
        }
    }
}

impl Drop for SharedBacking {
    fn drop(&mut self) {
        // SAFETY: this owner's own mapping.
        unsafe { libc::munmap(self.base as *mut libc::c_void, self.len) };
    }
}

impl std::fmt::Debug for SharedBacking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SharedBacking({:#x}, {:#x})", self.base, self.len)
    }
}

// SAFETY: a stable MAP_SHARED range until this owner drops, holding only
// bytes the witness never reads.
unsafe impl carrick_hal::retained_metadata::RetainedMetadataBacking for SharedBacking {
    fn host_base(&self) -> carrick_guest_mem::HostVa {
        carrick_guest_mem::HostVa::new(self.base)
    }
    fn mapped_len(&self) -> usize {
        self.len
    }
}

/// W5: vCPU 1 spins holding the borrow while vCPU 0 is parked in its WFI.
/// Mapping and retiring a retained bank kicks the seat that holds the
/// borrow, vCPU 1, and completes; vCPU 0 stays parked until its own kick.
#[test]
fn a_host_borrow_kicks_the_seat_that_holds_the_run() {
    use carrick_hal::retained_metadata::{
        RetainedMetadataExtent as _, RetainedMetadataMapper as _,
    };
    let _carrier_lock = lock_soft_carrier_test();
    let wait = [
        msr(CNTV_CVAL_EL0, 1),
        msr(CNTV_CTL_EL0, 2),
        A64_WFI,
        A64_HVC_IDLE,
    ];
    let (mut engine, seen, root) = watched(&wait);
    place(&engine, sibling_entry_va(), &[A64_B_SELF]);
    let access = engine
        .backend()
        .retained_metadata()
        .expect("the carrier's reservation access");
    let kick0 = engine.backend().kick_handle();
    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    let kick1 = vcpu1.kick_handle();
    program_idle_wait(engine.vcpu_mut(), root, 0, 0);
    program_entry(&mut vcpu1, root, sibling_entry_va());
    let stop1 = AtomicBool::new(false);
    let (exit0, runs1, met_on_map) = std::thread::scope(|scope| {
        let vcpu0 = engine.vcpu_mut();
        let (tx0, rx0) = mpsc::channel();
        let parked = scope.spawn(move || {
            let exit = vcpu0.run().map_err(|e| format!("{e:?}"));
            let pc = vcpu0.get_reg(Reg::Pc).unwrap();
            let _ = tx0.send((exit, pc, vcpu0.idle_parks()));
        });
        let end_all = || {
            stop1.store(true, Ordering::Release);
            kick1.kick();
            kick0.kick();
        };
        if !seen.wait_for(el1_idle_entry_va() + 8) {
            end_all();
            panic!("vCPU 0 never reached its WFI");
        }
        let stop = &stop1;
        let vcpu1 = &mut vcpu1;
        let spinner = scope.spawn(move || run_seat(vcpu1, stop));
        if !seen.wait_for(sibling_entry_va()) {
            end_all();
            panic!("vCPU 1 never entered its spin");
        }
        let (tx, rx) = mpsc::channel();
        let access = &access;
        let mapper = scope.spawn(move || {
            let mapping = access
                .map_retained(Arc::new(SharedBacking::new(0x4000)))
                .expect("mapping waits out the holder's borrow, never Busy");
            let met = access.contended_stage2_borrows();
            if mapping.try_retire().is_err() {
                panic!("retiring the unpinned bank waits out the holder");
            }
            let _ = tx.send(met);
        });
        let met_on_map = match rx.recv_timeout(DETECTOR) {
            Ok(met) => met,
            Err(err) => {
                end_all();
                panic!(
                    "the host borrow never got the stage 2: its holder, vCPU 1, was not kicked ({err})"
                );
            }
        };
        mapper.join().unwrap();
        if let Ok(early) = rx0.try_recv() {
            end_all();
            panic!("vCPU 0 left its park on a borrow vCPU 1 held: {early:?}");
        }
        stop1.store(true, Ordering::Release);
        kick1.kick();
        let runs1 = spinner.join().unwrap();
        kick0.kick();
        let exit0 = match rx0.recv_timeout(DETECTOR) {
            Ok(exit) => exit,
            Err(err) => panic!("vCPU 0's own kick never ended its park ({err})"),
        };
        parked.join().unwrap();
        (exit0, runs1, met_on_map)
    });
    assert_eq!(met_on_map, 1, "the map met vCPU 1's borrow once");
    assert!(
        matches!(runs1.last, Ok(Aarch64Exit::Kicked)),
        "vCPU 1's runs end only on kicks: {runs1:?}"
    );
    assert!(
        matches!(exit0.0, Ok(Aarch64Exit::Kicked)),
        "vCPU 0: {exit0:?}"
    );
    assert_eq!(
        (exit0.1, exit0.2),
        (el1_idle_entry_va() + 12, 1),
        "vCPU 0 parked once and woke after its WFI on its own kick"
    );
}

/// W6: a host stage-2 write while a seat runs is "not now": it kicks the
/// running seat, waits for its release, writes and succeeds. Busy once, then
/// success.
#[test]
fn a_host_stage2_write_kicks_the_running_seat_and_then_succeeds() {
    use carrick_aarch64::Aarch64Vmm as _;
    use carrick_hal::GuestVmBackend as _;
    let _carrier_lock = lock_soft_carrier_test();
    let (mut engine, seen, root) = watched(&[A64_HVC_IDLE]);
    place(&engine, sibling_entry_va(), &[A64_B_SELF]);
    let access = engine.backend().retained_metadata().unwrap();
    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    let kick1 = vcpu1.kick_handle();
    program_entry(&mut vcpu1, root, sibling_entry_va());
    let stop1 = AtomicBool::new(false);
    let backend = engine.backend();
    let (written, runs1) = std::thread::scope(|scope| {
        let stop = &stop1;
        let vcpu1 = &mut vcpu1;
        let spinner = scope.spawn(move || run_seat(vcpu1, stop));
        let end_spinner = || {
            stop1.store(true, Ordering::Release);
            kick1.kick();
        };
        if !seen.wait_for(sibling_entry_va()) {
            end_spinner();
            panic!("vCPU 1 never entered its spin");
        }
        let (tx, rx) = mpsc::channel();
        let writer = scope.spawn(move || {
            let _ = tx.send(
                backend
                    .write_gpa(DATA_WORD, &0x5a5a_a5a5_u64.to_le_bytes())
                    .map_err(|e| format!("{e:?}")),
            );
        });
        let written = rx.recv_timeout(DETECTOR);
        end_spinner();
        writer.join().unwrap();
        (written, spinner.join().unwrap())
    });
    let written = written.expect("the host write finished");
    assert_eq!(written, Ok(()), "the write is not now, never refused");
    assert!(
        matches!(runs1.last, Ok(Aarch64Exit::Kicked)),
        "vCPU 1's runs end only on kicks: {runs1:?}"
    );
    assert_eq!(
        access.contended_stage2_borrows(),
        1,
        "the write met vCPU 1's borrow once"
    );
    let word = engine.backend().read_gpa(DATA_WORD, 8).unwrap();
    assert_eq!(u64::from_le_bytes(word.try_into().unwrap()), 0x5a5a_a5a5);
}

/// W7: vCPU 0 sends the reschedule SGI to affinity 1 while vCPU 1 is parked
/// in its WFI with IRQs masked. vCPU 1 leaves its park and acknowledges it;
/// vCPU 0's own acknowledge reads spurious.
#[test]
fn an_sgi_to_the_sibling_wakes_only_the_sibling() {
    const RESCHED: u64 = carrick_el1_abi::GIC_RESCHED_INTID as u64;
    const SPURIOUS: u64 = carrick_el1_abi::GIC_SPURIOUS_INTID as u64;
    let _carrier_lock = lock_soft_carrier_test();
    let (mut engine, seen, root) =
        watched(&[msr(ICC_SGI1R_EL1, 3), mrs(0, ICC_IAR1_EL1), A64_HVC_IDLE]);
    place(
        &engine,
        sibling_entry_va(),
        &[
            msr(CNTV_CVAL_EL0, 1),
            msr(CNTV_CTL_EL0, 2),
            A64_WFI,
            mrs(0, ICC_IAR1_EL1),
            A64_HVC_IDLE,
        ],
    );
    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    let kick1 = vcpu1.kick_handle();
    program_entry(engine.vcpu_mut(), root, el1_idle_entry_va());
    engine
        .vcpu_mut()
        .set_reg(
            Reg::X(3),
            carrick_guest_arch::sgi_target_of(0x8000_0001) | (RESCHED << 24),
        )
        .unwrap();
    program_entry(&mut vcpu1, root, sibling_entry_va());
    vcpu1.set_reg(Reg::X(2), 0).unwrap();
    let (exit0, exit1) = std::thread::scope(|scope| {
        let (tx1, rx1) = mpsc::channel();
        let vcpu1 = &mut vcpu1;
        let sibling = scope.spawn(move || {
            let exit = vcpu1.run().map_err(|e| format!("{e:?}"));
            let _ = tx1.send(exit);
        });
        if !seen.wait_for(sibling_entry_va() + 8) {
            kick1.kick();
            panic!("vCPU 1 never reached its WFI");
        }
        let exit0 = engine.vcpu_mut().run().map_err(|e| format!("{e:?}"));
        let exit1 = match rx1.recv_timeout(DETECTOR) {
            Ok(exit) => exit,
            Err(err) => {
                kick1.kick();
                panic!("the SGI never woke vCPU 1 ({err}); vCPU 0: {exit0:?}");
            }
        };
        sibling.join().unwrap();
        (exit0, exit1)
    });
    assert!(matches!(exit0, Ok(Aarch64Exit::Halt)), "vCPU 0: {exit0:?}");
    let first_ack0 = engine.vcpu().get_reg(Reg::X(0)).unwrap();
    // The writer acknowledges again after its quantum ended and the write
    // was delivered, so a copy raised on the writer would show here.
    engine
        .vcpu_mut()
        .set_reg(Reg::Pc, el1_idle_entry_va() + 4)
        .unwrap();
    let again0 = engine.vcpu_mut().run().map_err(|e| format!("{e:?}"));
    assert!(
        matches!(again0, Ok(Aarch64Exit::Halt)),
        "vCPU 0: {again0:?}"
    );
    assert_eq!(
        (first_ack0, engine.vcpu().get_reg(Reg::X(0)).unwrap()),
        (SPURIOUS, SPURIOUS),
        "the SGI is not pending on its writer, before or after delivery"
    );
    assert!(matches!(exit1, Ok(Aarch64Exit::Halt)), "vCPU 1: {exit1:?}");
    assert_eq!(
        (vcpu1.get_reg(Reg::X(0)).unwrap(), vcpu1.idle_parks()),
        (RESCHED, 1),
        "vCPU 1 parked once, the SGI ended the park, and vCPU 1 acknowledged it"
    );
}

/// W4 beyond slot 15: soft seats use the one affinity layout HVF does
/// (`carrick_guest_arch::Mpidr`): Aff0 is `slot % 16`, Aff1 `slot / 16`.
#[test]
fn a_soft_seat_past_slot_15_reads_the_shared_affinity_layout() {
    let _carrier_lock = lock_soft_carrier_test();
    let mut engine =
        bring_up_with_idle_wait_on(&[mrs(0, MPIDR_EL1), A64_HVC_IDLE], TerminatorExecutor);
    let root = engine.backend().carrier_maintenance_root().unwrap().raw();
    let mut seated = Vec::new();
    for _ in 1..=16 {
        seated.push(
            engine
                .backend_mut_for_persistent_factory()
                .add_vcpu()
                .expect("seat a sibling"),
        );
    }
    let mut affinity = |slot: usize| {
        let vcpu = &mut seated[slot - 1];
        program_idle_wait(vcpu, root, 0, 0);
        let exit = vcpu.run();
        assert!(
            matches!(exit, Ok(Aarch64Exit::Halt)),
            "slot {slot}: {exit:?}"
        );
        vcpu.get_reg(Reg::X(0)).unwrap()
    };
    assert_eq!(
        (affinity(15), affinity(16)),
        (0x8000_000f, 0x8000_0100),
        "slot 15 is Aff0 15; slot 16 is Aff1 1, Aff0 0"
    );
}

/// W8 (Fable P0-1 on #3391): two seats that both spin keep handing the one
/// borrow to each other. A hand-off owed to a run that queued while nobody
/// held the borrow must still reach the run that takes it next, so neither
/// seat waits forever.
#[test]
fn two_spinning_seats_keep_handing_the_borrow_to_each_other() {
    const EXCHANGES: u64 = 200;
    let _carrier_lock = lock_soft_carrier_test();
    let (mut engine, seen, root) = watched(&[A64_B_SELF]);
    place(&engine, sibling_entry_va(), &[A64_B_SELF]);
    let kick0 = engine.backend().kick_handle();
    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    let kick1 = vcpu1.kick_handle();
    program_entry(engine.vcpu_mut(), root, el1_idle_entry_va());
    program_entry(&mut vcpu1, root, sibling_entry_va());
    let stop = AtomicBool::new(false);
    let kicked = [
        std::sync::atomic::AtomicU64::new(0),
        std::sync::atomic::AtomicU64::new(0),
    ];
    let spin = |vcpu: &mut dyn FnMut() -> Result<Aarch64Exit, TrapError>, seat: usize| loop {
        match vcpu() {
            Ok(Aarch64Exit::Kicked) => {
                kicked[seat].fetch_add(1, Ordering::AcqRel);
                if stop.load(Ordering::Acquire) {
                    return Ok(());
                }
            }
            other => return Err(format!("{other:?}")),
        }
    };
    let (runs, counts) = std::thread::scope(|scope| {
        let vcpu0 = engine.vcpu_mut();
        let first = scope.spawn(|| spin(&mut || vcpu0.run(), 0));
        let vcpu1 = &mut vcpu1;
        let second = scope.spawn(|| spin(&mut || vcpu1.run(), 1));
        let guard = seen.pcs.lock().unwrap();
        let _ = seen
            .cv
            .wait_timeout_while(guard, DETECTOR, |_| {
                seen.switches.load(Ordering::Acquire) < 2 * EXCHANGES
            })
            .unwrap();
        let switches = seen.switches.load(Ordering::Acquire);
        stop.store(true, Ordering::Release);
        kick0.kick();
        kick1.kick();
        let runs = (first.join().unwrap(), second.join().unwrap());
        (runs, switches)
    });
    assert!(
        counts >= 2 * EXCHANGES,
        "both spinning seats keep getting the borrow back: {counts} hand-offs \
         (want {}); runs {runs:?}",
        2 * EXCHANGES
    );
    assert_eq!(runs, (Ok(()), Ok(())), "every run ended on a kick");
    assert_eq!(
        kicked.each_ref().map(|count| count.load(Ordering::Acquire)),
        [1, 1],
        "only the final kicks ended the seats' runs, never a hand-off"
    );
}

/// W9's increments per seat: the loop below stops at bit 11 of `x10`.
const LL_SC_N: u64 = 1 << 11;

/// The LL/SC increment loop both seats of W9 run: `x0` the counter, `x10`
/// the increments done, `x9` the failed store-exclusives. A seat stops
/// (`hvc #5`) after `LL_SC_N` increments, or after 64 failures (bit 6 of
/// `x9`), so a livelock ends the run instead of hanging it.
const LL_SC_INCREMENTS: [u32; 11] = [
    0xc85f_7c01,  // inc:  ldxr x1, [x0]
    0x9100_0421,  //       add x1, x1, #1
    0xc802_7c01,  //       stxr w2, x1, [x0]
    0x3700_0082,  //       tbnz w2, #0, fail
    0x9100_054a,  //       add x10, x10, #1
    0x3758_00aa,  //       tbnz x10, #11, done
    0x17ff_fffa,  //       b inc
    0x9100_0529,  // fail: add x9, x9, #1
    0x3730_0049,  //       tbnz x9, #6, done
    0x17ff_fff7,  //       b inc
    A64_HVC_IDLE, // done
];

/// W9, the LL/SC contract (#3392 item 2; `soft_smp`'s `exclusive-progress`):
/// two seats on two threads each finish `N` LDXR/STXR increments of one
/// counter. vCPU 0 first spins on a flag vCPU 1 clears, so the seats contend
/// from vCPU 1's first block. A hand-off between a seat's LDXR and its STXR
/// clears its monitor and fails the STXR; the hand-off rule withholds it
/// while the window is open, so no store-exclusive fails and the counter
/// ends at `2N`.
#[test]
fn two_soft_seats_finish_their_ll_sc_increments_with_no_failed_store_exclusive() {
    use carrick_aarch64::Aarch64Vmm as _;
    use carrick_hal::GuestVmBackend as _;
    const N: u64 = LL_SC_N;
    let _carrier_lock = lock_soft_carrier_test();
    let mut root_program = vec![A64_LDR_W4_X5, A64_TBNZ_W4_BACK1];
    root_program.extend(LL_SC_INCREMENTS);
    let (mut engine, seen, root) = watched(&root_program);
    let mut sibling_program = vec![A64_STR_WZR_X5];
    sibling_program.extend(LL_SC_INCREMENTS);
    place(&engine, sibling_entry_va(), &sibling_program);
    engine
        .backend()
        .write_gpa(DATA_WORD, &0_u64.to_le_bytes())
        .unwrap();
    engine
        .backend()
        .write_gpa(FLAG_WORD, &1_u32.to_le_bytes())
        .unwrap();
    let kick0 = engine.backend().kick_handle();
    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    let kick1 = vcpu1.kick_handle();
    let registers = [(0, DATA_WORD), (5, FLAG_WORD), (9, 0), (10, 0)];
    program_entry(engine.vcpu_mut(), root, el1_idle_entry_va());
    program_entry(&mut vcpu1, root, sibling_entry_va());
    for (reg, value) in registers {
        engine.vcpu_mut().set_reg(Reg::X(reg), value).unwrap();
        vcpu1.set_reg(Reg::X(reg), value).unwrap();
    }
    let abort = AtomicBool::new(false);
    let (runs0, runs1) = std::thread::scope(|scope| {
        let end_all = || {
            abort.store(true, Ordering::Release);
            kick0.kick();
            kick1.kick();
        };
        let vcpu0 = engine.vcpu_mut();
        let (tx0, rx0) = mpsc::channel();
        let abort0 = &abort;
        let first = scope.spawn(move || {
            let _ = tx0.send(run_seat(vcpu0, abort0));
        });
        if !seen.wait_for(el1_idle_entry_va()) {
            end_all();
            panic!("vCPU 0 never entered its flag spin");
        }
        let (tx1, rx1) = mpsc::channel();
        let vcpu1 = &mut vcpu1;
        let abort1 = &abort;
        let second = scope.spawn(move || {
            let _ = tx1.send(run_seat(vcpu1, abort1));
        });
        let finish = |rx: mpsc::Receiver<SeatRuns>, seat: u32| match rx.recv_timeout(DETECTOR) {
            Ok(runs) => runs,
            Err(err) => {
                end_all();
                panic!("vCPU {seat} never finished its increments ({err})");
            }
        };
        let runs1 = finish(rx1, 1);
        let runs0 = finish(rx0, 0);
        first.join().unwrap();
        second.join().unwrap();
        (runs0, runs1)
    });
    assert!(
        matches!(runs0.last, Ok(Aarch64Exit::Halt)),
        "vCPU 0: {runs0:?}"
    );
    assert!(
        matches!(runs1.last, Ok(Aarch64Exit::Halt)),
        "vCPU 1: {runs1:?}"
    );
    fn progress(vcpu: &impl Aarch64Vcpu) -> (u64, u64) {
        (
            vcpu.get_reg(Reg::X(9)).unwrap(),
            vcpu.get_reg(Reg::X(10)).unwrap(),
        )
    }
    let word = engine.backend().read_gpa(DATA_WORD, 8).unwrap();
    assert_eq!(
        (
            progress(&*engine.vcpu()),
            progress(&vcpu1),
            u64::from_le_bytes(word.try_into().unwrap())
        ),
        ((0, N), (0, N), 2 * N),
        "no store-exclusive failed (x9), each seat finished its increments (x10), \
         and the counter ends at 2N"
    );
    // The cost budget: no hand-off cut an open window, and the hand-offs
    // are at most one per chain quantum of blocks run. How often the seats contend after
    // vCPU 1's first block is the host scheduler's, so no count of
    // hand-offs is asserted; W3 and W8 witness the rule's mechanism.
    let seats = [
        (
            engine.vcpu().handoff_census(),
            engine.vcpu().handoff_rule(),
            engine.vcpu().run_work(),
        ),
        (
            vcpu1.handoff_census(),
            vcpu1.handoff_rule(),
            vcpu1.run_work(),
        ),
    ];
    for (seat, (census, rule, work)) in seats.into_iter().enumerate() {
        assert_eq!(
            census.forced, 0,
            "vCPU {seat}'s hand-off rule never cut an open window: {census:?}"
        );
        // The budget is the dispatcher's chain quantum, not the seat's own
        // `Q`, so a smaller `Q` (the paired A/B's 5x at `Q = 1`) fails it.
        assert!(
            census.handoffs * CHAIN_QUANTUM <= work.executed_blocks,
            "vCPU {seat} handed the borrow on at most once per {CHAIN_QUANTUM} blocks \
             (Q = {}): {census:?}, {} blocks",
            rule.quantum,
            work.executed_blocks
        );
    }
}

/// W10 (#3409): an `ICC_SGI1R_EL1` write that reaches another PE ends the
/// writer's launch, and the SGI reaches its target before the writer starts
/// another block, not when the writer's quantum runs out. vCPU 1 parks in
/// its WFI with IRQs masked; vCPU 0 sends it the reschedule SGI, then spins.
/// vCPU 0 holds the stage-2 borrow from its `msr` to its spin, so vCPU 1
/// cannot take the SGI in between: what vCPU 0's first spin block reads on
/// vCPU 1's seat is exactly what was delivered before it. vCPU 0's run then
/// hands the borrow to vCPU 1, which acknowledges the SGI, and a final kick
/// ends vCPU 0: the SGI stop itself is never a `Kicked` return.
#[test]
fn a_cross_seat_sgi_reaches_its_target_before_the_writers_next_block() {
    const RESCHED: u64 = carrick_el1_abi::GIC_RESCHED_INTID as u64;
    let _carrier_lock = lock_soft_carrier_test();
    let (mut engine, seen, root) = watched(&[msr(ICC_SGI1R_EL1, 3), A64_B_SELF]);
    place(
        &engine,
        sibling_entry_va(),
        &[
            msr(CNTV_CVAL_EL0, 1),
            msr(CNTV_CTL_EL0, 2),
            A64_WFI,
            mrs(0, ICC_IAR1_EL1),
            A64_HVC_IDLE,
        ],
    );
    let kick0 = engine.backend().kick_handle();
    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    let kick1 = vcpu1.kick_handle();
    *seen.probe.lock().unwrap() = Some((el1_idle_entry_va() + 4, kick1.clone()));
    program_entry(engine.vcpu_mut(), root, el1_idle_entry_va());
    engine
        .vcpu_mut()
        .set_reg(
            Reg::X(3),
            carrick_guest_arch::sgi_target_of(0x8000_0001) | (RESCHED << 24),
        )
        .unwrap();
    program_entry(&mut vcpu1, root, sibling_entry_va());
    vcpu1.set_reg(Reg::X(2), 0).unwrap();
    let stop0 = AtomicBool::new(false);
    let (runs0, exit1) = std::thread::scope(|scope| {
        let (tx1, rx1) = mpsc::channel();
        let vcpu1 = &mut vcpu1;
        let sibling = scope.spawn(move || {
            let _ = tx1.send(vcpu1.run().map_err(|e| format!("{e:?}")));
        });
        if !seen.wait_for(sibling_entry_va() + 8) {
            kick1.kick();
            panic!("vCPU 1 never reached its WFI");
        }
        let vcpu0 = engine.vcpu_mut();
        let writer = scope.spawn(|| run_seat(vcpu0, &stop0));
        let end_writer = || {
            stop0.store(true, Ordering::Release);
            kick0.kick();
        };
        let exit1 = match rx1.recv_timeout(DETECTOR) {
            Ok(exit) => exit,
            Err(err) => {
                end_writer();
                kick1.kick();
                panic!("the SGI never woke vCPU 1 ({err})");
            }
        };
        sibling.join().unwrap();
        end_writer();
        (writer.join().unwrap(), exit1)
    });
    assert_eq!(
        (
            *seen.probed.lock().unwrap(),
            runs0.kicked,
            runs0.last.is_ok()
        ),
        (Some(1 << RESCHED), 1, true),
        "vCPU 0's next block ran only after its SGI reached vCPU 1's seat, and only the final kick ended its run: {runs0:?}"
    );
    assert!(matches!(exit1, Ok(Aarch64Exit::Halt)), "vCPU 1: {exit1:?}");
    assert_eq!(
        (vcpu1.get_reg(Reg::X(0)).unwrap(), vcpu1.idle_parks()),
        (RESCHED, 1),
        "vCPU 1 parked once, the SGI ended the park, and vCPU 1 acknowledged it"
    );
}

/// W11 (#3409): the SGI stop keeps the writer's stage-2 borrow, so it is no
/// context switch and keeps the exclusive monitor (D1.7.2). vCPU 0 opens a
/// reservation, sends vCPU 1 (parked, live) the reschedule SGI, and its
/// store-exclusive then succeeds, with no hand-off between them.
#[test]
fn a_cross_seat_sgi_keeps_the_writers_exclusive_monitor() {
    const RESCHED: u64 = carrick_el1_abi::GIC_RESCHED_INTID as u64;
    use carrick_hal::GuestVmBackend as _;
    let _carrier_lock = lock_soft_carrier_test();
    let (mut engine, seen, root) = watched(&[
        A64_LDXR_X1_X0,
        msr(ICC_SGI1R_EL1, 7),
        A64_STXR_W2_X3_X0,
        A64_HVC_IDLE,
    ]);
    place(
        &engine,
        sibling_entry_va(),
        &[
            msr(CNTV_CVAL_EL0, 1),
            msr(CNTV_CTL_EL0, 2),
            A64_WFI,
            mrs(0, ICC_IAR1_EL1),
            A64_HVC_IDLE,
        ],
    );
    engine
        .backend()
        .write_gpa(DATA_WORD, &0x1111_u64.to_le_bytes())
        .unwrap();
    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    let kick1 = vcpu1.kick_handle();
    program_entry(engine.vcpu_mut(), root, el1_idle_entry_va());
    for (reg, value) in [
        (0, DATA_WORD),
        (3, 0xaaaa),
        (2, 7),
        (
            7,
            carrick_guest_arch::sgi_target_of(0x8000_0001) | (RESCHED << 24),
        ),
    ] {
        engine.vcpu_mut().set_reg(Reg::X(reg), value).unwrap();
    }
    program_entry(&mut vcpu1, root, sibling_entry_va());
    vcpu1.set_reg(Reg::X(2), 0).unwrap();
    let (exit0, exit1) = std::thread::scope(|scope| {
        let (tx1, rx1) = mpsc::channel();
        let vcpu1 = &mut vcpu1;
        let sibling = scope.spawn(move || {
            let _ = tx1.send(vcpu1.run().map_err(|e| format!("{e:?}")));
        });
        if !seen.wait_for(sibling_entry_va() + 8) {
            kick1.kick();
            panic!("vCPU 1 never reached its WFI");
        }
        let exit0 = engine.vcpu_mut().run().map_err(|e| format!("{e:?}"));
        let exit1 = match rx1.recv_timeout(DETECTOR) {
            Ok(exit) => exit,
            Err(err) => {
                kick1.kick();
                panic!("the SGI never woke vCPU 1 ({err}); vCPU 0: {exit0:?}");
            }
        };
        sibling.join().unwrap();
        (exit0, exit1)
    });
    assert!(matches!(exit0, Ok(Aarch64Exit::Halt)), "vCPU 0: {exit0:?}");
    assert!(matches!(exit1, Ok(Aarch64Exit::Halt)), "vCPU 1: {exit1:?}");
    let word = engine.backend().read_gpa(DATA_WORD, 8).unwrap();
    assert_eq!(
        (
            engine.vcpu().get_reg(Reg::X(2)).unwrap(),
            u64::from_le_bytes(word.try_into().unwrap()),
            engine.vcpu().handoff_census().handoffs,
        ),
        (0, 0xaaaa, 0),
        "vCPU 0's store-exclusive succeeded across its SGI stop, with no hand-off"
    );
    assert_eq!(
        vcpu1.get_reg(Reg::X(0)).unwrap(),
        RESCHED,
        "vCPU 1 took the SGI"
    );
}

/// W12 (#3409): an SGI stop ends the launch, not the quantum. A guest that
/// sends an SGI on every other block (`msr`; then `add x9, x9, #1; b .-8`)
/// still meets its run's block bound (`block_quantum * max_quanta_per_exit`,
/// here 8 * 2) after exactly 16 blocks, 8 of them the counting block, and
/// the run fails as a runaway instead of running without end.
#[test]
fn a_guest_sending_sgis_without_end_still_meets_its_block_bound() {
    const RESCHED: u64 = carrick_el1_abi::GIC_RESCHED_INTID as u64;
    /// C6.2.4 `add x9, x9, #1`.
    const A64_ADD_X9_1: u32 = 0x9100_0529;
    /// C6.2.26 `b .-8`: back to the `msr`.
    const A64_B_BACK2: u32 = 0x17ff_fffe;
    let _carrier_lock = lock_soft_carrier_test();
    let (mut engine, _seen, root) = watched(&[msr(ICC_SGI1R_EL1, 3), A64_ADD_X9_1, A64_B_BACK2]);
    let kick0 = engine.backend().kick_handle();
    let vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    let kick1 = vcpu1.kick_handle();
    program_entry(engine.vcpu_mut(), root, el1_idle_entry_va());
    engine
        .vcpu_mut()
        .set_reg(
            Reg::X(3),
            carrick_guest_arch::sgi_target_of(0x8000_0001) | (RESCHED << 24),
        )
        .unwrap();
    engine.vcpu_mut().set_block_bound(8, 2);
    let exit0 = std::thread::scope(|scope| {
        let (tx0, rx0) = mpsc::channel();
        let vcpu0 = engine.vcpu_mut();
        let sender = scope.spawn(move || {
            let _ = tx0.send(vcpu0.run().map_err(|e| format!("{e:?}")));
        });
        let exit0 = match rx0.recv_timeout(DETECTOR) {
            Ok(exit) => exit,
            Err(err) => {
                kick0.kick();
                panic!("the SGI loop outran its run's block bound ({err})");
            }
        };
        sender.join().unwrap();
        exit0
    });
    let error = exit0.expect_err("the run ends at its block bound");
    assert_eq!(
        (
            engine.vcpu().get_reg(Reg::X(9)).unwrap(),
            error.contains("soft CPU block budget (16) exhausted"),
        ),
        (8, true),
        "the run met its bound after exactly 16 blocks: {error}"
    );
    assert_eq!(
        kick1.untaken_sgis(),
        1 << RESCHED,
        "every SGI reached vCPU 1's seat"
    );
}

#[derive(Debug)]
struct RetainedTestBacking {
    ptr: std::ptr::NonNull<u8>,
    len: usize,
    layout: std::alloc::Layout,
}

// SAFETY: `ptr` is uniquely owned by `RetainedTestBacking` for `len` bytes and freed on drop.
unsafe impl Send for RetainedTestBacking {}
// SAFETY: `RetainedTestBacking` is immutable after creation.
unsafe impl Sync for RetainedTestBacking {}

impl RetainedTestBacking {
    fn new(len: usize) -> Self {
        let layout =
            std::alloc::Layout::from_size_align(len, carrick_guest_mem::HOST_PAGE_GRANULE as usize)
                .unwrap();
        // SAFETY: non-zero aligned layout.
        let raw = unsafe { std::alloc::alloc_zeroed(layout) };
        let ptr = std::ptr::NonNull::new(raw).expect("allocate retained metadata backing");
        Self { ptr, len, layout }
    }
}

impl Drop for RetainedTestBacking {
    fn drop(&mut self) {
        // SAFETY: allocated with `self.layout` in `RetainedTestBacking::new`.
        unsafe { std::alloc::dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

// SAFETY: `host_base` returns `self.ptr..self.ptr + self.mapped_len()` which stays valid until `self` drops.
unsafe impl carrick_hal::retained_metadata::RetainedMetadataBacking for RetainedTestBacking {
    fn host_base(&self) -> carrick_guest_mem::HostVa {
        carrick_guest_mem::HostVa::new(self.ptr.as_ptr() as usize)
    }

    fn mapped_len(&self) -> usize {
        self.len
    }
}

#[test]
fn soft_carrier_boot_stamps_one_sibling_capability_record() {
    use carrick_hal::GuestVmBackend as _;
    use carrick_hal::SyscallTrap as _;

    let mut engine = bring_up_with_idle_wait_on(&[], TerminatorExecutor);
    engine
        .backend()
        .write_gpa(CODE_VA, &0xd400_0001_u32.to_le_bytes())
        .expect("install a guest SVC at the production entry");
    let pointer = engine
        .backend()
        .host_ptr(
            carrick_el1_abi::EL1_ZONE_BASE,
            core::mem::size_of::<carrick_el1_abi::ZoneTables>(),
        )
        .expect("retained carrier zone");
    // SAFETY: this test owns the live engine and its retained zone mapping.
    let zone = unsafe { &*pointer.cast::<carrick_el1_abi::ZoneTables>() };
    let capabilities = zone.carrier_capabilities().expect("boot stamp");
    let topology = carrick_hal::carrier::carrier_topology(
        &carrick_softcpu_aarch64_host::facade::SoftArmCarrier,
    );
    assert_eq!(capabilities.cpu_count(), topology.cpu_count());
    assert_eq!(capabilities.vcpu_budget(), topology.vcpu_budget());
    assert_eq!(zone.carrier_cpu_count(), Some(1));
    {
        use carrick_guest_arch::carrier_capabilities::{
            CowSupply, ExecVenue, JobControl, PrivateFileVenue, ProcessFork, RootExec,
            SignalDelivery, TimerDelivery,
        };
        // Born threads are adopted by the carrier's executor pool and take
        // turns on its one seat (#3901).
        assert_eq!(
            capabilities.executors(),
            carrick_el1_abi::ThreadExecutors::Siblings
        );
        assert!(usize::from(capabilities.cpu_count().get().get()) <= carrick_hal::MAX_GUEST_CPUS);
        assert_eq!(capabilities.vcpu_budget().get().get(), 1);
        assert_eq!(capabilities.counter_frequency().raw().get(), 1_000_000_000);
        assert_eq!(capabilities.process_fork(), ProcessFork::Native);
        // The ring serves the run root's exec and the loaded lane
        // retargets the seat (#4225).
        assert_eq!(capabilities.exec_venue(), ExecVenue::NativeSuccessor);
        assert_eq!(capabilities.root_exec(), RootExec::Ring);
        assert_eq!(
            capabilities.signal_delivery(),
            SignalDelivery::DefaultActionOnly
        );
        assert_eq!(capabilities.timer_delivery(), TimerDelivery::Refused);
        assert_eq!(capabilities.job_control(), JobControl::Refused);
        assert_eq!(capabilities.cow_supply(), CowSupply::GuestGrant);
        assert_eq!(
            capabilities.private_file_venue(),
            PrivateFileVenue::HostEager
        );
        // The record and the backend's live answer must not drift.
    }
    assert!(!unsafe {
        zone.carrier_capabilities_slot()
            .publish_carrier_capabilities_unchecked(capabilities)
    });
    // This x86-host test executor stops at the first EL1 instruction outside
    // its small instruction set. Reaching that stop proves the shared engine
    // admitted the carrier and executed the guest SVC; a missing or mismatched
    // record instead refuses before the first guest instruction.
    let exit = engine
        .next_syscall()
        .expect_err("the limited test executor stops inside the EL1 vector");
    assert!(
        matches!(&exit, TrapError::UnexpectedExit { reason }
            if reason.contains("unexpected non-terminating instruction")),
        "unexpected entry result: {exit:?}"
    );
}

/// A caller of the public standalone driver need not install the process-
/// global EL1 aperture: its already-brought-up engine owns the stamped zone.
#[test]
fn standalone_soft_driver_reads_its_own_stamped_zone() {
    let _carrier_lock = lock_soft_carrier_test();
    assert_eq!(carrick_el1_abi::get_el1_region_host_ptr(), 0);
    let engine = bring_up_with_idle_wait_on(&[], TerminatorExecutor);
    let result =
        carrick_softcpu_aarch64_host::SoftSeatCarrier::bare(engine).dispatch_capabilities(0);
    let Err(error) = result else {
        panic!("a zero syscall budget must end the standalone drive");
    };
    assert_eq!(
        error,
        "single-process syscall budget (0) exhausted after 0 dispatches"
    );
}

#[test]
fn standalone_soft_driver_refuses_a_mapped_zone_without_stamp() {
    use carrick_hal::GuestVmBackend as _;
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    let _carrier_lock = lock_soft_carrier_test();
    let engine = bring_up_with_idle_wait_on(&[], TerminatorExecutor);
    let slot_ptr = engine
        .backend()
        .host_ptr(
            carrick_el1_abi::EL1_ZONE_BASE
                + carrick_el1_abi::ZoneTables::carrier_capabilities_offset() as u64,
            32,
        )
        .expect("mapped carrier capability slot");
    // SAFETY: `CarrierCapabilitiesSlot` layout is state(AtomicU32 @0),
    // facts(AtomicU64 @8), frequency(AtomicU64 @16), policies(AtomicU64 @24).
    unsafe {
        (&*slot_ptr.cast::<AtomicU32>()).store(0, Ordering::Release);
        (&*slot_ptr.add(8).cast::<AtomicU64>()).store(0, Ordering::Release);
        (&*slot_ptr.add(16).cast::<AtomicU64>()).store(0, Ordering::Release);
    }
    let result =
        carrick_softcpu_aarch64_host::SoftSeatCarrier::bare(engine).dispatch_capabilities(0);
    let Err(error) = result else {
        panic!("a mapped zone without a stamp must be refused before dispatch");
    };
    assert_eq!(
        error,
        "soft carrier capabilities missing before syscall dispatch"
    );
}

#[test]
fn unstamped_soft_carrier_fails_closed_before_guest_entry() {
    use carrick_hal::{GuestVmBackend as _, SyscallTrap as _};
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    let mut engine = bring_up_with_idle_wait_on(&[], TerminatorExecutor);
    let slot_ptr = engine
        .backend()
        .host_ptr(
            carrick_el1_abi::EL1_ZONE_BASE
                + carrick_el1_abi::ZoneTables::carrier_capabilities_offset() as u64,
            32,
        )
        .expect("mapped carrier capability slot");
    // SAFETY: `CarrierCapabilitiesSlot` layout is state(AtomicU32 @0),
    // facts(AtomicU64 @8), frequency(AtomicU64 @16), policies(AtomicU64 @24).
    unsafe {
        (&*slot_ptr.cast::<AtomicU32>()).store(0, Ordering::Release);
        (&*slot_ptr.add(8).cast::<AtomicU64>()).store(0, Ordering::Release);
        (&*slot_ptr.add(16).cast::<AtomicU64>()).store(0, Ordering::Release);
    }
    let pointer = engine
        .backend()
        .host_ptr(
            carrick_el1_abi::EL1_ZONE_BASE,
            core::mem::size_of::<carrick_el1_abi::ZoneTables>(),
        )
        .expect("retained carrier zone");
    // SAFETY: this test owns the stopped engine and its retained zone mapping.
    let zone = unsafe { &*pointer.cast::<carrick_el1_abi::ZoneTables>() };
    assert_eq!(zone.carrier_capabilities(), None);
    let err = engine
        .next_syscall()
        .expect_err("unstamped soft carrier must fail closed before guest entry");
    assert!(
        matches!(&err, TrapError::Hypervisor(reason)
            if reason.contains("carrier capabilities missing before ARM guest entry")),
        "expected fail-closed missing-capabilities error, got {err:?}"
    );
}

/// Admission ties the stamp to the backend: a decodable record whose root
/// exec row advertises `HostForward` on the soft carrier, whose ring serves
/// the root's exec (`RootExec::Ring`, #4225), is refused at the production
/// guest entry, before any guest instruction, naming the row.
#[test]
fn soft_carrier_refuses_a_stamp_advertising_exec_it_does_not_implement() {
    use carrick_guest_arch::carrier_capabilities::RootExec;
    use carrick_hal::{GuestVmBackend as _, SyscallTrap as _};
    use core::sync::atomic::{AtomicU64, Ordering};
    let mut engine = bring_up_with_idle_wait_on(&[], TerminatorExecutor);
    let slot = carrick_el1_abi::EL1_ZONE_BASE
        + carrick_el1_abi::ZoneTables::carrier_capabilities_offset() as u64;
    let pointer = engine
        .backend()
        .host_ptr(
            carrick_el1_abi::EL1_ZONE_BASE,
            core::mem::size_of::<carrick_el1_abi::ZoneTables>(),
        )
        .expect("retained carrier zone");
    // SAFETY: this test owns the stopped engine and its retained zone mapping.
    let zone = unsafe { &*pointer.cast::<carrick_el1_abi::ZoneTables>() };
    let stamped = zone.carrier_capabilities().expect("boot stamp");
    assert_eq!(stamped.root_exec(), RootExec::Ring);
    // Rewrite only the policy word (slot offset 24): root exec row (nibble
    // 13) = HostForward.
    const ROOT_EXEC_NIBBLE: u64 = 0xf << 52;
    let policies =
        (stamped.encode_policies() & !ROOT_EXEC_NIBBLE) | ((RootExec::HostForward as u64) << 52);
    let policy_ptr = engine
        .backend()
        .host_ptr(slot + 24, 8)
        .expect("mapped policy word");
    // SAFETY: aligned `AtomicU64` field `CarrierCapabilitiesSlot::policies`.
    unsafe { (&*policy_ptr.cast::<AtomicU64>()).store(policies, Ordering::Release) };
    let conflicting = zone.carrier_capabilities().expect("still decodable");
    assert_eq!(conflicting.root_exec(), RootExec::HostForward);
    let err = engine
        .next_syscall()
        .expect_err("a conflicting stamp must be refused before guest entry");
    assert!(
        matches!(&err, TrapError::Hypervisor(reason)
            if reason.contains("advertise RootExec beyond the backend's implementation")),
        "expected the root exec row's admission refusal, got {err:?}"
    );
}

#[test]
fn retained_metadata_retire_succeeds_while_caller_holds_backing_clone() {
    use carrick_hal::retained_metadata::{
        RetainedMetadataBacking, RetainedMetadataExtent as _, RetainedMetadataMapper as _,
    };

    let engine = bring_up_with_idle_wait_on(&[], TerminatorExecutor);
    let mapper = engine
        .backend()
        .retained_metadata()
        .expect("retained_metadata");

    let backing: Arc<dyn RetainedMetadataBacking> = Arc::new(RetainedTestBacking::new(
        carrick_guest_mem::HOST_PAGE_GRANULE as usize,
    ));
    let caller_clone = Arc::clone(&backing);

    let extent = mapper.map_retained(backing).expect("map_retained");
    let pin = extent.pin().expect("pin");
    let Err(extent) = extent.try_retire() else {
        panic!("retire while a SoftMetadataPin is alive must be refused");
    };
    drop(pin);

    assert!(
        extent.try_retire().is_ok(),
        "retire with no SoftMetadataPin alive must succeed even while caller keeps a backing clone"
    );
    drop(caller_clone);
}

/// W13 (#3409): a host borrower (`write_gpa`) waiting on a seat spinning with
/// an open exclusive monitor waits at most `Q + CAP` total blocks executed while
/// the arbiter's hand-off request is pending (counting every block, both load
/// and branch), and forces exactly one hand-off after `CAP` withheld boundaries.
#[test]
fn a_host_borrow_waits_at_most_quantum_plus_cap_blocks() {
    use carrick_hal::GuestVmBackend as _;
    let _carrier_lock = lock_soft_carrier_test();
    let (mut engine, seen, root) = watched(&[A64_HVC_IDLE]);
    engine
        .backend()
        .write_gpa(DATA_WORD, &0u64.to_le_bytes())
        .unwrap();
    engine
        .backend()
        .write_gpa(FLAG_WORD, &1u64.to_le_bytes())
        .unwrap();
    place(
        &engine,
        sibling_entry_va(),
        &[
            A64_LDXR_X1_X0,
            A64_LDR_W4_X5,
            A64_TBNZ_W4_BACK1,
            A64_HVC_IDLE,
        ],
    );
    let loop_pc = sibling_entry_va() + 4;
    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    let kick1 = vcpu1.kick_handle();
    let rule = vcpu1.handoff_rule();
    let bound = rule.quantum.get() + u64::from(rule.cap);
    program_entry(&mut vcpu1, root, sibling_entry_va());
    vcpu1.set_reg(Reg::X(0), DATA_WORD).unwrap();
    vcpu1.set_reg(Reg::X(5), FLAG_WORD).unwrap();
    *seen.handoff_watch.lock().unwrap() = Some(kick1);
    let backend = engine.backend();
    let (written, exit1) = std::thread::scope(|scope| {
        let vcpu1 = &mut vcpu1;
        let spinner = scope.spawn(move || vcpu1.run());
        assert!(
            seen.wait_for(loop_pc),
            "vCPU 1 never entered its open-monitor spin"
        );
        let (tx, rx) = mpsc::channel();
        let writer = scope.spawn(move || {
            let res = backend
                .write_gpa(FLAG_WORD, &0u64.to_le_bytes())
                .map_err(|e| format!("{e:?}"));
            let _ = tx.send(res);
        });
        let written = rx.recv_timeout(DETECTOR).expect("host write finished");
        writer.join().unwrap();
        let exit1 = spinner.join().unwrap();
        (written, exit1)
    });
    assert_eq!(written, Ok(()));
    assert!(matches!(exit1, Ok(Aarch64Exit::Halt)), "exit1={exit1:?}");
    let waited = seen.blocks_while_handoff_requested.load(Ordering::Acquire);
    assert!(
        waited <= bound,
        "host borrower waited {waited} blocks after hand-off request (bound Q + CAP = {bound})"
    );
    let census = vcpu1.handoff_census();
    assert_eq!(
        census.forced, 1,
        "open-monitor host borrow must force exactly one hand-off: {census:?}"
    );
    assert_eq!(
        census.withheld,
        u64::from(rule.cap),
        "open-monitor host borrow must withhold exactly CAP={} boundaries: {census:?}",
        rule.cap
    );
}

/// W14 (#3409): with two contending peers (three spinning seats in FIFO), every
/// re-acquisition of seat 0 already has a pending hand-off request before block
/// 0. `run_seated` resets tenure (`tenure.acquire`) after every hand-off so
/// every individual post-handoff epoch runs at least `Q` blocks (catching any
/// single skipped reset even under peer scheduling delay), and hand-offs never
/// consume `max_quanta_per_exit`.
#[test]
fn a_seat_gets_a_fresh_tenure_quantum_after_a_hand_off() {
    let _carrier_lock = lock_soft_carrier_test();
    let (mut engine, seen, root) = watched(&[A64_B_SELF]);
    let sibling2_va = sibling_entry_va() + 0x100;
    place(&engine, sibling_entry_va(), &[A64_B_SELF]);
    place(&engine, sibling2_va, &[A64_B_SELF]);
    let kick0 = engine.backend().kick_handle();
    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    let kick1 = vcpu1.kick_handle();
    let mut vcpu2 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 2");
    let kick2 = vcpu2.kick_handle();
    let quantum = engine.vcpu().handoff_rule().quantum.get();
    engine.vcpu_mut().set_block_bound(100_000, 4);
    program_entry(engine.vcpu_mut(), root, el1_idle_entry_va());
    program_entry(&mut vcpu1, root, sibling_entry_va());
    program_entry(&mut vcpu2, root, sibling2_va);
    *seen.epoch_watch.lock().unwrap() = Some(kick0.clone());
    seen.count_pc.store(el1_idle_entry_va(), Ordering::Release);
    let stop = AtomicBool::new(false);
    let vcpu0_done = AtomicBool::new(false);
    let (runs0, runs1, runs2) = std::thread::scope(|scope| {
        let stop0 = &stop;
        let vcpu0_done_ref = &vcpu0_done;
        let seen0 = Arc::clone(&seen);
        let vcpu0 = engine.vcpu_mut();
        let first = scope.spawn(move || {
            let runs = run_seat(vcpu0, stop0);
            let _guard = seen0.pcs.lock().unwrap();
            vcpu0_done_ref.store(true, Ordering::Release);
            seen0.cv.notify_all();
            runs
        });
        let stop1 = &stop;
        let vcpu1 = &mut vcpu1;
        let second = scope.spawn(move || run_seat(vcpu1, stop1));
        let stop2 = &stop;
        let vcpu2 = &mut vcpu2;
        let third = scope.spawn(move || run_seat(vcpu2, stop2));
        let guard = seen.pcs.lock().unwrap();
        let (guard, wait_res) = seen
            .cv
            .wait_timeout_while(guard, DETECTOR, |_| {
                kick0.handoffs() < 6 && !vcpu0_done.load(Ordering::Acquire)
            })
            .unwrap();
        let timed_out = wait_res.timed_out();
        drop(guard);
        stop.store(true, Ordering::Release);
        kick0.kick();
        kick1.kick();
        kick2.kick();
        let runs = (
            first.join().unwrap(),
            second.join().unwrap(),
            third.join().unwrap(),
        );
        assert!(
            !timed_out,
            "timed out waiting for 6 hand-offs on vCPU 0 (got {})",
            kick0.handoffs()
        );
        runs
    });
    assert!(
        matches!(runs0.last, Ok(Aarch64Exit::Kicked)) && runs0.kicked == 1,
        "hand-offs must not end run() via budget: {runs0:?}"
    );
    assert!(matches!(runs1.last, Ok(Aarch64Exit::Kicked)));
    assert!(matches!(runs2.last, Ok(Aarch64Exit::Kicked)));
    let epoch_blocks = seen.epoch_blocks.lock().unwrap().clone();
    let contended = seen.contended_epochs.lock().unwrap().clone();
    for epoch in 1..6u64 {
        let blocks = epoch_blocks.get(&epoch).copied().unwrap_or(0);
        assert!(
            blocks >= quantum,
            "every hand-off must grant a fresh {quantum}-block tenure: post-handoff epoch {epoch} ran {blocks} blocks (epochs={epoch_blocks:?}, contended={contended:?})"
        );
        assert!(
            contended.contains(&epoch),
            "post-handoff epoch {epoch} must observe a queued peer's hand-off request at block 0 (contended={contended:?})"
        );
    }
}

/// W15 (#3409): after waking from a WFI park inside `run_seated` with two
/// contending sibling seats in FIFO (so a hand-off request is already pending
/// at reacquisition), the seat resets tenure (`tenure.acquire`) and runs a full
/// `Q`-block quantum in epoch 0 before hand-off #1.
#[test]
fn a_seat_gets_a_fresh_tenure_quantum_after_a_wfi_park() {
    const RESCHED: u64 = carrick_el1_abi::GIC_RESCHED_INTID as u64;
    const A64_SUB_X10_X10_1: u32 = 0xd100_054a;
    const A64_TBNZ_X10_8_BACK1: u32 = 0x3747_ffea;
    let _carrier_lock = lock_soft_carrier_test();
    let (mut engine, seen, root) =
        watched(&[A64_SUB_X10_X10_1, A64_TBNZ_X10_8_BACK1, A64_WFI, A64_B_SELF]);
    let wfi_pc = el1_idle_entry_va() + 8;
    let post_wfi_pc = el1_idle_entry_va() + 12;
    let sibling2_va = sibling_entry_va() + 0x100;
    place(
        &engine,
        sibling_entry_va(),
        &[msr(ICC_SGI1R_EL1, 0), A64_B_SELF],
    );
    place(&engine, sibling2_va, &[A64_B_SELF]);
    let kick0 = engine.backend().kick_handle();
    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    let kick1 = vcpu1.kick_handle();
    let mut vcpu2 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 2");
    let kick2 = vcpu2.kick_handle();
    let quantum = engine.vcpu().handoff_rule().quantum.get();
    program_entry(engine.vcpu_mut(), root, el1_idle_entry_va());
    engine.vcpu_mut().set_reg(Reg::X(10), 511).unwrap();
    program_entry(&mut vcpu1, root, sibling_entry_va());
    vcpu1.set_reg(Reg::X(0), (RESCHED << 24) | 1).unwrap();
    program_entry(&mut vcpu2, root, sibling2_va);
    *seen.epoch_watch.lock().unwrap() = Some(kick0.clone());
    seen.count_pc.store(post_wfi_pc, Ordering::Release);
    let stop = AtomicBool::new(false);
    let (runs0, runs1, runs2) = std::thread::scope(|scope| {
        let stop0 = &stop;
        let vcpu0 = engine.vcpu_mut();
        let first = scope.spawn(move || run_seat(vcpu0, stop0));
        assert!(seen.wait_for(wfi_pc), "vCPU 0 never reached its WFI park");
        let stop2 = &stop;
        let vcpu2 = &mut vcpu2;
        let third = scope.spawn(move || run_seat(vcpu2, stop2));
        assert!(
            seen.wait_for(sibling2_va),
            "vCPU 2 never acquired the stage-2 borrow"
        );
        let stop1 = &stop;
        let vcpu1 = &mut vcpu1;
        let second = scope.spawn(move || run_seat(vcpu1, stop1));
        let guard = seen.pcs.lock().unwrap();
        let (guard, wait_res) = seen
            .cv
            .wait_timeout_while(guard, DETECTOR, |_| kick0.handoffs() < 1)
            .unwrap();
        let timed_out = wait_res.timed_out();
        drop(guard);
        stop.store(true, Ordering::Release);
        kick0.kick();
        kick1.kick();
        kick2.kick();
        let runs = (
            first.join().unwrap(),
            second.join().unwrap(),
            third.join().unwrap(),
        );
        assert!(
            !timed_out,
            "timed out waiting for vCPU 0's first post-WFI tenure to hand off"
        );
        runs
    });
    assert!(matches!(runs0.last, Ok(Aarch64Exit::Kicked)));
    assert!(matches!(runs1.last, Ok(Aarch64Exit::Kicked)));
    assert!(matches!(runs2.last, Ok(Aarch64Exit::Kicked)));
    assert!(
        engine.vcpu().idle_parks() >= 1,
        "vCPU 0 must have parked in WFI"
    );
    let first_post_wfi_blocks = seen
        .epoch_blocks
        .lock()
        .unwrap()
        .get(&0)
        .copied()
        .unwrap_or(0);
    let contended = seen.contended_epochs.lock().unwrap().clone();
    assert!(
        first_post_wfi_blocks >= quantum,
        "waking from WFI must grant a fresh {quantum}-block tenure before hand-off #1 (epoch 0 ran {first_post_wfi_blocks} blocks, total handoffs={}, contended={contended:?})",
        kick0.handoffs()
    );
    assert!(
        contended.contains(&0),
        "epoch 0 after WFI must observe a queued peer's hand-off request at block 0 (contended={contended:?})"
    );
}

/// W16 (#3409): verifies the real compiled `carrick:soft-handoff-forced` USDT
/// probe descriptor in the test binary (`.note.stapsdt` on x86_64 Linux/FreeBSD
/// ELF, `__DATA,__dof_carrick` on macOS Mach-O — fails if `probes::soft_handoff_forced`
/// is replaced with a no-op), drives a real forced hand-off on seat 1, checks
/// inline probe wiring in `facade.rs`, and verifies every clause of
/// `scripts/dtrace/soft-handoff-forced.d` (`BEGIN`, probe clause, `tick-30s`, `END`).
/// Live `dtrace` execution is macOS-only (Linux hosts have no `dtrace` binary).
#[test]
fn soft_handoff_forced_probe_and_dtrace_script_are_wired() {
    use carrick_hal::GuestVmBackend as _;
    let _carrier_lock = lock_soft_carrier_test();
    let (mut engine, seen, root) = watched(&[A64_HVC_IDLE]);
    engine
        .backend()
        .write_gpa(DATA_WORD, &0u64.to_le_bytes())
        .unwrap();
    engine
        .backend()
        .write_gpa(FLAG_WORD, &1u64.to_le_bytes())
        .unwrap();
    place(
        &engine,
        sibling_entry_va(),
        &[
            A64_LDXR_X1_X0,
            A64_LDR_W4_X5,
            A64_TBNZ_W4_BACK1,
            A64_HVC_IDLE,
        ],
    );
    let loop_pc = sibling_entry_va() + 4;
    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    let cap = u64::from(vcpu1.handoff_rule().cap);
    program_entry(&mut vcpu1, root, sibling_entry_va());
    vcpu1.set_reg(Reg::X(0), DATA_WORD).unwrap();
    vcpu1.set_reg(Reg::X(5), FLAG_WORD).unwrap();
    let backend = engine.backend();
    let (written, exit1) = std::thread::scope(|scope| {
        let vcpu1 = &mut vcpu1;
        let spinner = scope.spawn(move || vcpu1.run());
        assert!(
            seen.wait_for(loop_pc),
            "vCPU 1 never entered its open-monitor spin"
        );
        let written = backend
            .write_gpa(FLAG_WORD, &0u64.to_le_bytes())
            .map_err(|e| format!("{e:?}"));
        let exit1 = spinner.join().unwrap();
        (written, exit1)
    });
    assert_eq!(written, Ok(()));
    assert!(matches!(exit1, Ok(Aarch64Exit::Halt)));
    let census = vcpu1.handoff_census();
    assert_eq!(census.forced, 1);
    assert_eq!(census.withheld, cap);

    #[cfg(any(
        target_os = "macos",
        all(
            any(target_os = "linux", target_os = "freebsd"),
            target_arch = "x86_64"
        )
    ))]
    {
        let exe_bytes =
            std::fs::read(std::env::current_exe().expect("current_exe")).expect("read test binary");
        let parsed = goblin::Object::parse(&exe_bytes).expect("parse test binary");
        let probe_found = match parsed {
            goblin::Object::Elf(elf) => elf.section_headers.iter().any(|sh| {
                let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("");
                if name != ".note.stapsdt" {
                    return false;
                }
                let start = sh.sh_offset as usize;
                let end = start.saturating_add(sh.sh_size as usize);
                let data = &exe_bytes[start..end.min(exe_bytes.len())];
                let needle = b"carrick\0soft-handoff-forced\0";
                data.windows(needle.len()).any(|w| w == needle)
            }),
            goblin::Object::Mach(goblin::mach::Mach::Binary(macho)) => {
                macho.segments.iter().any(|seg| {
                    seg.sections().into_iter().flatten().any(|(sec, data)| {
                        sec.name().ok() == Some("__dof_carrick")
                            && data
                                .windows(b"soft-handoff-forced\0".len())
                                .any(|w| w == b"soft-handoff-forced\0")
                    })
                })
            }
            _ => false,
        };
        assert!(
            probe_found,
            "compiled test binary must embed the real carrick:soft-handoff-forced USDT probe descriptor"
        );
    }

    let strip_comments = |src: &str| -> String {
        let mut out = String::with_capacity(src.len());
        let mut rest = src;
        while let Some(start) = rest.find("/*") {
            out.push_str(&rest[..start]);
            rest = &rest[start + 2..];
            if let Some(end) = rest.find("*/") {
                rest = &rest[end + 2..];
            } else {
                rest = "";
                break;
            }
        }
        out.push_str(rest);
        out.lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let facade = std::fs::read_to_string(manifest_dir.join("src/facade.rs")).expect("facade.rs");
    let facade_norm: String = strip_comments(&facade)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        facade_norm.contains(
            "self.handoffs.forced += 1; carrick_kernel::probes::soft_handoff_forced( self.seat.mpidr, u64::from(self.tenure.deferred()), );"
        ) || facade_norm.contains(
            "self.handoffs.forced += 1; carrick_kernel::probes::soft_handoff_forced(self.seat.mpidr, u64::from(self.tenure.deferred()));"
        ),
        "facade.rs must emit carrick_kernel::probes::soft_handoff_forced(self.seat.mpidr, u64::from(self.tenure.deferred())) immediately on forced hand-off"
    );
    let script =
        std::fs::read_to_string(manifest_dir.join("../../scripts/dtrace/soft-handoff-forced.d"))
            .expect("soft-handoff-forced.d");
    let script_code = strip_comments(&script);
    let script_norm: String = script_code.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        script_norm.contains("BEGIN { started = 1; }"),
        "soft-handoff-forced.d BEGIN clause must only initialize started = 1 (no early exit): {script_norm}"
    );
    assert!(
        script_norm.contains(
            "carrick*:::soft-handoff-forced /pid == $target || progenyof($target)/ { @by_seat[arg0, arg1] = count(); @forced = count(); }"
        ),
        "soft-handoff-forced.d must count carrick*:::soft-handoff-forced into @by_seat[arg0, arg1] and @forced: {script_norm}"
    );
    assert!(
        script_norm.contains("tick-30s { exit(0); }"),
        "soft-handoff-forced.d must bound capture with tick-30s {{ exit(0); }}: {script_norm}"
    );
    assert!(
        script_norm.contains("@by_seat);") && script_norm.contains("@forced);"),
        "soft-handoff-forced.d END clause must printa both @by_seat and @forced"
    );
    for line in script.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("printf(") || trimmed.starts_with("printa(") {
            assert!(
                trimmed.matches('"').count() == 2,
                "DTrace string literal must not span raw newlines: {trimmed}"
            );
        }
    }
}

#[derive(Clone)]
struct FailNextSpawnExecutor {
    fail_next: Arc<AtomicBool>,
}

impl ExecuteBlock for FailNextSpawnExecutor {
    type Error = String;
    type Code = ();
    fn prepare(&mut self, block: &TranslatedBlock) -> Result<Self::Code, Self::Error> {
        TerminatorExecutor.prepare(block)
    }
    fn execute(
        &mut self,
        block: &TranslatedBlock,
        code: &Self::Code,
        cpu: &mut CpuState,
    ) -> Result<usize, Self::Error> {
        TerminatorExecutor.execute(block, code, cpu)
    }
}

impl SpawnExecutor for FailNextSpawnExecutor {
    type Spawner = Arc<AtomicBool>;
    fn spawner(&self) -> Self::Spawner {
        Arc::clone(&self.fail_next)
    }
    fn spawn(spawner: &Self::Spawner) -> Result<Self, Self::Error> {
        if spawner.swap(false, Ordering::AcqRel) {
            return Err("injected spawn failure".into());
        }
        Ok(Self {
            fail_next: Arc::clone(spawner),
        })
    }
}

#[test]
fn add_vcpu_spawn_failure_releases_reserved_seat_slot() {
    let _carrier_lock = lock_soft_carrier_test();
    let fail_next = Arc::new(AtomicBool::new(false));
    let wait = [A64_HVC_IDLE];
    let mut engine = bring_up_with_idle_wait_on(
        &wait,
        FailNextSpawnExecutor {
            fail_next: Arc::clone(&fail_next),
        },
    );
    let mut seated = Vec::with_capacity(carrick_softmmu::SOFT_VCPU_MEMBERS - 2);
    for _ in 1..(carrick_softmmu::SOFT_VCPU_MEMBERS - 1) {
        seated.push(
            engine
                .backend_mut_for_persistent_factory()
                .add_vcpu()
                .expect("seat sibling within capacity"),
        );
    }
    fail_next.store(true, Ordering::Release);
    let err = match engine.backend_mut_for_persistent_factory().add_vcpu() {
        Ok(_) => panic!("injected spawn failure must fail add_vcpu"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("injected spawn failure"),
        "{err:?}"
    );
    let last = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("failed spawn must release reserved seat slot");
    drop(last);
    drop(seated);
}

/// #3308: a host-alias install (`install_host_alias_with_inventory` ->
/// `SyscallTrap::map_host_alias` -> `SoftAarch64Vmm::add_alias`) that meets a
/// running sibling seat's stage-2 borrow treats contention as "not now" via
/// `SeatArbiter::borrow_when_released`, never as a guest `ENOMEM`.
#[test]
fn a_host_alias_install_under_stage2_contention_succeeds_not_enomem() {
    use carrick_abi::LINUX_ENOMEM;
    use carrick_hal::GuestVmBackend as _;
    use carrick_kernel::compat::CompatReporter;
    use carrick_kernel::dispatch::carrier_loop::install_host_alias_with_inventory;
    use carrick_kernel::dispatch::{DispatchOutcome, SyscallDispatcher, SyscallRequest};
    use carrick_kernel::observe::SyscallArgs;

    const SYS_SHMGET: u64 = 194;
    const SYS_SHMAT: u64 = 196;
    const IPC_PRIVATE: u64 = 0;
    const IPC_CREAT: u64 = 0o1000;
    const SENTINEL: u64 = 0x8000_0000_cafe_babe;

    let _carrier_lock = lock_soft_carrier_test();
    let (mut engine, seen, root) = watched(&[A64_HVC_IDLE]);
    place(&engine, sibling_entry_va(), &[A64_B_SELF]);
    let access = engine.backend().retained_metadata().unwrap();

    let mut dispatcher = SyscallDispatcher::new();
    let kernel_context = dispatcher
        .capture_one_task_context()
        .expect("capture root KernelContext");
    engine
        .backend_mut_for_persistent_factory()
        .bind_kernel_frame_inventory(kernel_context.kernel(), kernel_context.shared().mm().id());

    let reporter = CompatReporter::default();
    let shmget = dispatcher
        .dispatch(
            &kernel_context,
            SyscallRequest::new(
                SYS_SHMGET,
                SyscallArgs([IPC_PRIVATE, GUEST_PAGE_BYTES, IPC_CREAT | 0o600, 0, 0, 0]),
            ),
            &mut engine,
            &reporter,
        )
        .expect("shmget dispatch");
    let DispatchOutcome::Returned { value: shm_id } = shmget else {
        panic!("expected shmget Returned, got {shmget:?}");
    };
    assert!(shm_id >= 0, "shmget failed: {shm_id}");

    let outcome = dispatcher
        .dispatch(
            &kernel_context,
            SyscallRequest::new(SYS_SHMAT, SyscallArgs([shm_id as u64, 0, 0, 0, 0, 0])),
            &mut engine,
            &reporter,
        )
        .expect("shmat dispatch should produce MapHostAlias");
    let DispatchOutcome::MapHostAlias {
        success_retval,
        transaction,
        va,
        ipa,
        len,
        payload,
        backing,
        prot,
        prot_none,
    } = outcome
    else {
        panic!("expected MapHostAlias, got {outcome:?}");
    };
    let alias_va = va.raw();
    assert_eq!(success_retval, alias_va as i64);

    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    let kick1 = vcpu1.kick_handle();
    program_entry(&mut vcpu1, root, sibling_entry_va());
    let stop1 = AtomicBool::new(false);

    let (installed, runs1) = std::thread::scope(|scope| {
        let stop = &stop1;
        let vcpu1 = &mut vcpu1;
        let spinner = scope.spawn(move || run_seat(vcpu1, stop));
        let end_spinner = || {
            stop1.store(true, Ordering::Release);
            kick1.kick();
        };
        if !seen.wait_for(sibling_entry_va()) {
            end_spinner();
            panic!("vCPU 1 never entered its spin");
        }
        let (tx, rx) = mpsc::channel();
        let engine_ref = &mut engine;
        let dispatcher_ref = &mut dispatcher;
        let ctx_ref = &kernel_context;
        let installer = scope.spawn(move || {
            let result = install_host_alias_with_inventory(
                engine_ref,
                dispatcher_ref,
                None,
                ctx_ref,
                transaction,
                va,
                ipa,
                len,
                &payload,
                backing,
                prot,
                prot_none,
                success_retval,
            );
            let _ = tx.send(result);
        });
        let installed = rx.recv_timeout(DETECTOR);
        end_spinner();
        installer.join().unwrap();
        (installed, spinner.join().unwrap())
    });

    let retval = installed
        .expect("host-alias install did not finish within DETECTOR")
        .expect("host-alias install returned carrier error");
    assert_ne!(
        retval,
        LINUX_ENOMEM.guest_retval(),
        "stage-2 borrow contention must never lower a host-alias install to ENOMEM"
    );
    assert_eq!(
        retval, success_retval,
        "host-alias install must return the mapped alias address"
    );
    assert!(
        access.contended_stage2_borrows() >= 1,
        "alias install must meet vCPU 1's stage-2 borrow at least once (busy once, then success), got {}",
        access.contended_stage2_borrows()
    );
    assert!(
        matches!(runs1.last, Ok(Aarch64Exit::Kicked)),
        "vCPU 1's runs must end only on kicks: {runs1:?}"
    );

    let snapshot = kernel_context.kernel().frame_inventory().snapshot();
    assert!(
        !snapshot.mappings.is_empty(),
        "host-alias install must publish its mapping into the kernel frame inventory"
    );
    let alias_mapping = snapshot
        .mappings
        .iter()
        .find(|m| m.gpa.raw() >= carrick_softcpu_aarch64_host::SOFT_ALIAS_GPA_BASE)
        .expect("published alias mapping in kernel frame inventory");
    let alias_gpa = alias_mapping.gpa.raw();
    engine
        .backend()
        .write_gpa(alias_gpa, &SENTINEL.to_le_bytes())
        .expect("write sentinel into installed host alias GPA");
    let read_back = engine
        .backend()
        .read_gpa(alias_gpa, 8)
        .expect("read sentinel back from installed host alias GPA");
    assert_eq!(
        u64::from_le_bytes(read_back.try_into().unwrap()),
        SENTINEL,
        "installed host alias GPA must round-trip asymmetric 64-bit bytes"
    );
    let translated = engine
        .page_tables()
        .with_manager(|mgr| mgr.translate(alias_va))
        .flatten();
    assert_eq!(
        translated,
        Some(alias_gpa),
        "stage-1 page tables must translate installed host alias VA to its stage-2 GPA"
    );
}

/// #3308: a `MAP_FIXED` replacement host-alias install under stage-2 borrow
/// contention exercises both `add_alias`'s initial borrow and predecessor
/// retirement (`retire_host_alias_range`), succeeding instead of returning
/// `ENOMEM`.
#[test]
fn a_host_alias_map_fixed_replacement_under_stage2_contention_succeeds_not_enomem() {
    use carrick_abi::{
        LINUX_ENOMEM, LINUX_MAP_ANONYMOUS, LINUX_MAP_FIXED, LINUX_MAP_SHARED, LINUX_PROT_READ,
        LINUX_PROT_WRITE,
    };
    use carrick_hal::GuestVmBackend as _;
    use carrick_kernel::compat::CompatReporter;
    use carrick_kernel::dispatch::carrier_loop::install_host_alias_with_inventory;
    use carrick_kernel::dispatch::{DispatchOutcome, SyscallDispatcher, SyscallRequest};
    use carrick_kernel::observe::SyscallArgs;

    const SYS_SHMGET: u64 = 194;
    const SYS_SHMAT: u64 = 196;
    const SYS_MMAP: u64 = 222;
    const IPC_PRIVATE: u64 = 0;
    const IPC_CREAT: u64 = 0o1000;
    const FIRST_SENTINEL: u64 = 0x8000_0000_cafe_babe;
    const SECOND_SENTINEL: u64 = 0xdead_beef_0000_0001;

    let _carrier_lock = lock_soft_carrier_test();
    let (mut engine, seen, root) = watched(&[A64_HVC_IDLE]);
    place(&engine, sibling_entry_va(), &[A64_B_SELF]);
    let access = engine.backend().retained_metadata().unwrap();

    let mut dispatcher = SyscallDispatcher::new();
    let kernel_context = dispatcher
        .capture_one_task_context()
        .expect("capture root KernelContext");
    engine
        .backend_mut_for_persistent_factory()
        .bind_kernel_frame_inventory(kernel_context.kernel(), kernel_context.shared().mm().id());
    let reporter = CompatReporter::default();

    // 1) Install the predecessor alias uncontended via shmget+shmat and stamp FIRST_SENTINEL.
    let shmget = dispatcher
        .dispatch(
            &kernel_context,
            SyscallRequest::new(
                SYS_SHMGET,
                SyscallArgs([IPC_PRIVATE, GUEST_PAGE_BYTES, IPC_CREAT | 0o600, 0, 0, 0]),
            ),
            &mut engine,
            &reporter,
        )
        .expect("shmget dispatch");
    let DispatchOutcome::Returned { value: shm_id } = shmget else {
        panic!("expected shmget Returned, got {shmget:?}");
    };
    assert!(shm_id >= 0, "shmget failed: {shm_id}");

    let first = dispatcher
        .dispatch(
            &kernel_context,
            SyscallRequest::new(SYS_SHMAT, SyscallArgs([shm_id as u64, 0, 0, 0, 0, 0])),
            &mut engine,
            &reporter,
        )
        .expect("initial shmat dispatch");
    let DispatchOutcome::MapHostAlias {
        success_retval,
        transaction,
        va,
        ipa,
        len,
        payload,
        backing,
        prot,
        prot_none,
    } = first
    else {
        panic!("expected initial MapHostAlias, got {first:?}");
    };
    let alias_va = va.raw();
    let first_ret = install_host_alias_with_inventory(
        &mut engine,
        &mut dispatcher,
        None,
        &kernel_context,
        transaction,
        va,
        ipa,
        len,
        &payload,
        backing,
        prot,
        prot_none,
        success_retval,
    )
    .expect("initial host-alias install");
    assert_eq!(first_ret, alias_va as i64);
    let first_gpa = engine
        .page_tables()
        .with_manager(|mgr| mgr.translate(alias_va))
        .flatten()
        .expect("initial host alias must be translated in stage-1");
    engine
        .backend()
        .write_gpa(first_gpa, &FIRST_SENTINEL.to_le_bytes())
        .expect("write FIRST_SENTINEL");

    // 2) Dispatch a MAP_FIXED replacement at the exact same VA, then install it
    // while sibling vCPU 1 holds the stage-2 borrow.
    let replacement_request = SyscallRequest::new(
        SYS_MMAP,
        SyscallArgs([
            alias_va,
            GUEST_PAGE_BYTES,
            LINUX_PROT_READ | LINUX_PROT_WRITE,
            LINUX_MAP_FIXED | LINUX_MAP_SHARED | LINUX_MAP_ANONYMOUS,
            u64::MAX,
            0,
        ]),
    );
    let replacement = dispatcher
        .dispatch(&kernel_context, replacement_request, &mut engine, &reporter)
        .expect("replacement mmap dispatch");
    let DispatchOutcome::MapHostAlias {
        success_retval,
        transaction,
        va,
        ipa,
        len,
        payload,
        backing,
        prot,
        prot_none,
    } = replacement
    else {
        panic!("expected replacement MapHostAlias, got {replacement:?}");
    };

    let contended_before = access.contended_stage2_borrows();
    let mut vcpu1 = engine
        .backend_mut_for_persistent_factory()
        .add_vcpu()
        .expect("add sibling vCPU 1");
    let kick1 = vcpu1.kick_handle();
    program_entry(&mut vcpu1, root, sibling_entry_va());
    let stop1 = AtomicBool::new(false);

    let (installed, runs1) = std::thread::scope(|scope| {
        let stop = &stop1;
        let vcpu1 = &mut vcpu1;
        let spinner = scope.spawn(move || run_seat(vcpu1, stop));
        let end_spinner = || {
            stop1.store(true, Ordering::Release);
            kick1.kick();
        };
        if !seen.wait_for(sibling_entry_va()) {
            end_spinner();
            panic!("vCPU 1 never entered its spin");
        }
        let (tx, rx) = mpsc::channel();
        let engine_ref = &mut engine;
        let dispatcher_ref = &mut dispatcher;
        let ctx_ref = &kernel_context;
        let installer = scope.spawn(move || {
            let result = install_host_alias_with_inventory(
                engine_ref,
                dispatcher_ref,
                None,
                ctx_ref,
                transaction,
                va,
                ipa,
                len,
                &payload,
                backing,
                prot,
                prot_none,
                success_retval,
            );
            let _ = tx.send(result);
        });
        let installed = rx.recv_timeout(DETECTOR);
        end_spinner();
        installer.join().unwrap();
        (installed, spinner.join().unwrap())
    });

    let retval = installed
        .expect("replacement host-alias install did not finish within DETECTOR")
        .expect("replacement host-alias install returned carrier error");
    assert_ne!(
        retval,
        LINUX_ENOMEM.guest_retval(),
        "MAP_FIXED replacement under stage-2 contention must not return ENOMEM"
    );
    assert_eq!(retval, alias_va as i64);
    assert!(
        access.contended_stage2_borrows() > contended_before,
        "replacement alias install must meet vCPU 1's stage-2 borrow (before={contended_before}, after={})",
        access.contended_stage2_borrows()
    );
    assert!(
        matches!(runs1.last, Ok(Aarch64Exit::Kicked)),
        "vCPU 1's runs must end only on kicks: {runs1:?}"
    );

    let second_gpa = engine
        .page_tables()
        .with_manager(|mgr| mgr.translate(alias_va))
        .flatten()
        .expect("replaced host alias must be translated in stage-1");
    let after_replace = engine
        .backend()
        .read_gpa(second_gpa, 8)
        .expect("read freshly replaced zeroed alias page");
    assert_eq!(
        u64::from_le_bytes(after_replace.try_into().unwrap()),
        0,
        "MAP_FIXED anonymous replacement must present a fresh zeroed page, not FIRST_SENTINEL"
    );
    engine
        .backend()
        .write_gpa(second_gpa, &SECOND_SENTINEL.to_le_bytes())
        .expect("write SECOND_SENTINEL");
    let read_back = engine
        .backend()
        .read_gpa(second_gpa, 8)
        .expect("read SECOND_SENTINEL back");
    assert_eq!(
        u64::from_le_bytes(read_back.try_into().unwrap()),
        SECOND_SENTINEL,
        "replaced host alias must round-trip SECOND_SENTINEL"
    );
}

/// `hvc #4` (the EL1 vector's IRQ / signal-check hook boundary).
const A64_HVC_KICK: u32 = 0xd400_0082;
/// An EL0 resume point and PSTATE (EL0t, NZCV = 0b0110) the hook leaves in
/// ELR/SPSR_EL1; distinct high bits so a truncated or dropped word shows.
const KICK_EL0_PC: u64 = 0x0000_8c00_0123_4568;
const KICK_EL0_SPSR: u64 = 0x6000_0000;

/// Park the root vCPU at EL1 on an `hvc #4` with the interrupted EL0 state in
/// ELR/SPSR_EL1, as the EL1 IRQ and signal-check hooks leave it.
fn program_el1_kick_boundary(engine: &mut SoftAarch64Engine<TerminatorExecutor>) {
    let root = engine.backend().carrier_maintenance_root().unwrap().raw();
    let vcpu = engine.vcpu_mut();
    program_idle_wait(vcpu, root, 0, 0);
    vcpu.set_reg(Reg::ElrEl1, KICK_EL0_PC).unwrap();
    vcpu.set_reg(Reg::SpsrEl1, KICK_EL0_SPSR).unwrap();
}

/// #3506: the soft carrier decodes the EL1 hook's `hvc #4` as HVF does: the
/// interrupted EL0 state in ELR/SPSR_EL1 becomes the live PC and PSTATE.
/// Red on main: the exit stays at the EL1 vector, so the shared engine
/// absorbs it as a kick inside EL1 and re-pends the kick IRQ.
#[test]
fn soft_hvc4_kick_boundary_resumes_the_interrupted_el0_state() {
    let _carrier_lock = lock_soft_carrier_test();
    let mut engine = bring_up_with_idle_wait_on(&[A64_HVC_KICK], TerminatorExecutor);
    program_el1_kick_boundary(&mut engine);

    let exit = engine.vcpu_mut().run().expect("run to the hvc #4 boundary");
    assert!(
        matches!(exit, Aarch64Exit::Kicked),
        "expected Kicked, got {exit:?}"
    );
    let vcpu = engine.vcpu();
    assert_eq!(vcpu.get_reg(Reg::Pc).unwrap(), KICK_EL0_PC);
    let pstate = vcpu.get_reg(Reg::Pstate).unwrap();
    assert_eq!(pstate & 0xf, 0, "EL0t, got PSTATE {pstate:#x}");
    assert_eq!(pstate & 0xf000_0000, 0x6000_0000, "PSTATE {pstate:#x}");
}

/// #3506 through the production engine loop: an `hvc #4` hook boundary is a
/// kick at EL0 that `next_syscall` reports (`Ok(None)`) so the runner serves
/// its host work, never a kick it re-arms into the same hook forever (the
/// four hosted production-dispatch hangs). The bound only decides a failure.
#[test]
fn soft_hvc4_kick_boundary_returns_to_the_runner() {
    use carrick_hal::SyscallTrap as _;
    let _carrier_lock = lock_soft_carrier_test();
    let mut engine = bring_up_with_idle_wait_on(&[A64_HVC_KICK], TerminatorExecutor);
    program_el1_kick_boundary(&mut engine);

    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let result = engine.next_syscall().map_err(|e| format!("{e:?}"));
        let pc = engine.vcpu().get_reg(Reg::Pc).unwrap();
        let _ = tx.send((result, pc));
        engine
    });
    let (result, pc) = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("next_syscall livelocked on the hvc #4 kick boundary");
    assert_eq!(result, Ok(None));
    assert_eq!(pc, KICK_EL0_PC);
}

/// Run the shared engine's `next_syscall` on its own thread and return its
/// error. The bound only decides a failure: a fatal EL1 exit returns at once.
fn next_syscall_error(mut engine: SoftAarch64Engine<TerminatorExecutor>) -> TrapError {
    use carrick_hal::SyscallTrap as _;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(engine.next_syscall().map(|_| ()));
        engine
    });
    rx.recv_timeout(Duration::from_secs(60))
        .expect("a fatal EL1 exit must end the run, never spin")
        .expect_err("a fatal EL1 exit must not return a syscall")
}

/// #3506: an `hvc #4` boundary whose SPSR_EL1 does not name EL0 is broken
/// EL1 state, not a kick: the soft carrier refuses it by name instead of
/// resuming EL1 state as if it were the interrupted guest.
#[test]
fn soft_hvc4_kick_boundary_with_a_non_el0_spsr_fails_closed() {
    let _carrier_lock = lock_soft_carrier_test();
    let mut engine = bring_up_with_idle_wait_on(&[A64_HVC_KICK], TerminatorExecutor);
    program_el1_kick_boundary(&mut engine);
    engine.vcpu_mut().set_reg(Reg::SpsrEl1, 0x3c5).unwrap();
    let error = next_syscall_error(engine);
    assert!(
        matches!(&error, TrapError::Hypervisor(reason)
            if reason.contains("hvc #4 kick boundary with a non-EL0 SPSR_EL1 0x3c5")),
        "got {error:?}"
    );
}

/// #3506: the EL1 vector's fail-closed `hvc #3` and an unallocated HVC
/// immediate end the run with a named fatal through the production engine
/// loop; neither is serviced as a kick or re-entered.
#[test]
fn soft_fatal_and_unallocated_el1_hvcs_end_the_run_by_name() {
    let _carrier_lock = lock_soft_carrier_test();
    const A64_HVC_FAULT: u32 = 0xd400_0062;
    const A64_HVC_UNALLOCATED: u32 = 0xd400_ffe2; // hvc #0x7ff

    let mut engine = bring_up_with_idle_wait_on(&[A64_HVC_FAULT], TerminatorExecutor);
    program_el1_kick_boundary(&mut engine);
    let error = next_syscall_error(engine);
    assert!(
        matches!(error, TrapError::UnexpectedException { .. }),
        "hvc #3: got {error:?}"
    );

    let mut engine = bring_up_with_idle_wait_on(&[A64_HVC_UNALLOCATED], TerminatorExecutor);
    program_el1_kick_boundary(&mut engine);
    let error = next_syscall_error(engine);
    assert!(
        matches!(&error, TrapError::UnexpectedExit { reason }
            if reason.contains("unallocated HVC #2047")),
        "hvc #0x7ff: got {error:?}"
    );
}

/// s3b-plan commit 5: a soft A64 vCPU is a `carrick_hal::CarrierCpu`. The
/// executor's kick, created before the CPU exists, is armed onto this seat;
/// a kick from another thread after the arm and before the entry makes
/// `CarrierCpu::run` return `Kicked` before any guest block runs, with the
/// PC and X0..X30 exactly the loaded image. Once the token drops, the same
/// kick reaches no seat, and the next entry runs the guest.
#[test]
fn soft_a64_armed_kick_before_entry_retires_nothing() {
    use carrick_hal::{ArmedKick, CarrierCpu};
    let _carrier_lock = lock_soft_carrier_test();
    let entry = sibling_entry_va();
    let (mut engine, seen, root) = watched(&[A64_HVC_IDLE]);
    place(&engine, entry, &[A64_NOP, A64_NOP, A64_NOP, A64_HVC_IDLE]);
    let vcpu = engine.vcpu_mut();
    program_entry(vcpu, root, entry);
    // Asymmetric high-bit values: a truncated or sign-extended register
    // would not compare equal.
    let gpr = |n: u8| 0x8000_0000_0000_0000 | (u64::from(n) << 40) | 0x5a00 | u64::from(n);
    for n in 0..31u8 {
        Aarch64Vcpu::set_reg(vcpu, Reg::X(u32::from(n)), gpr(n)).unwrap();
    }
    let loaded = CarrierCpu::read_image(vcpu).unwrap();
    assert_eq!(loaded.pc, entry);

    let kick = <carrick_softcpu_aarch64_host::SoftAarch64Vcpu<WatchExecutor> as CarrierCpu>::for_current_thread_kick();
    let armed = ArmedKick::arm(vcpu, &kick).expect("arm the soft seat");
    let kicker = kick.clone();
    std::thread::spawn(move || kicker.kick())
        .join()
        .expect("the kicker thread");
    let exit = armed.run(vcpu);
    assert!(
        matches!(exit, Ok(Aarch64Exit::Kicked)),
        "a kick between the arm and the entry must stop the entry, got {exit:?}"
    );
    assert!(
        seen.pcs.lock().unwrap().is_empty(),
        "no guest block may run before the kicked entry returns: {:?}",
        seen.pcs.lock().unwrap()
    );
    let after = CarrierCpu::read_image(vcpu).unwrap();
    assert_eq!(
        after.pc, loaded.pc,
        "the kicked entry retired an instruction"
    );
    assert_eq!(after.gprs, loaded.gprs, "the kicked entry changed X0..X30");
    for n in 0..31u8 {
        assert_eq!(
            CarrierCpu::get_reg(vcpu, Reg::X(u32::from(n))).unwrap(),
            gpr(n)
        );
    }
    drop(armed);

    // Disarmed: the executor's kick no longer names this seat.
    kick.kick();
    let exit = Aarch64Vcpu::run(vcpu);
    assert!(
        matches!(exit, Ok(Aarch64Exit::Halt)),
        "a kick after the disarm must not reach the seat, got {exit:?}"
    );
    assert!(
        seen.pcs.lock().unwrap().contains(&entry),
        "the disarmed entry runs the guest"
    );
}

/// #3669: a soft A64 token is bound to the seat it armed, and the executor's
/// kick binds one seat at a time. Another seat's token is refused before any
/// guest block runs; a second seat cannot arm the same kick while the first
/// is live (the first token's drop would unbind it); once the first drops,
/// the second arms and enters.
#[test]
fn soft_a64_armed_kick_is_bound_to_its_seat() {
    use carrick_hal::{ArmRefusal, ArmedKick, CarrierCpu};
    let _carrier_lock = lock_soft_carrier_test();
    let entry = sibling_entry_va();
    let (mut engine0, seen0, root0) = watched(&[A64_HVC_IDLE]);
    let (mut engine1, seen1, root1) = watched(&[A64_HVC_IDLE]);
    place(&engine0, entry, &[A64_NOP, A64_HVC_IDLE]);
    place(&engine1, entry, &[A64_NOP, A64_HVC_IDLE]);
    program_entry(engine0.vcpu_mut(), root0, entry);
    program_entry(engine1.vcpu_mut(), root1, entry);

    let kick = <carrick_softcpu_aarch64_host::SoftAarch64Vcpu<WatchExecutor> as CarrierCpu>::for_current_thread_kick();
    let armed0 = ArmedKick::arm(engine0.vcpu_mut(), &kick).expect("arm seat 0");
    let foreign = armed0.run(engine1.vcpu_mut());
    assert!(
        matches!(
            foreign,
            Err(carrick_hal::TrapError::ArmedKickRefused(
                ArmRefusal::ForeignCpu
            ))
        ),
        "seat 0's token entered seat 1: {foreign:?}"
    );
    assert!(seen1.pcs.lock().unwrap().is_empty(), "seat 1 ran a block");
    let second = ArmedKick::arm(engine1.vcpu_mut(), &kick);
    assert!(
        matches!(
            second,
            Err(carrick_hal::TrapError::ArmedKickRefused(
                ArmRefusal::AlreadyArmed
            ))
        ),
        "the kick bound a second seat while the first was armed"
    );
    drop(second);
    // Seat 0's arm is intact: a kick still stops its entry.
    kick.kick();
    assert!(matches!(
        armed0.run(engine0.vcpu_mut()),
        Ok(Aarch64Exit::Kicked)
    ));
    assert!(seen0.pcs.lock().unwrap().is_empty());
    drop(armed0);

    let armed1 = ArmedKick::arm(engine1.vcpu_mut(), &kick).expect("arm seat 1");
    let exit = armed1.run(engine1.vcpu_mut());
    assert!(
        matches!(exit, Ok(Aarch64Exit::Halt)),
        "seat 1's own armed entry runs the guest, got {exit:?}"
    );
    assert!(seen1.pcs.lock().unwrap().contains(&entry));
}

#[derive(Debug, PartialEq, Eq)]
enum L9aCodeTokenKind {
    Ident(String),
    Number(String),
    LBrace,
    RBrace,
    LParen,
    RParen,
    Punct(char),
}

#[derive(Debug)]
struct L9aCodeToken {
    kind: L9aCodeTokenKind,
    line: usize,
}

/// Lex Rust source into code tokens, skipping comments and string/char
/// literals so comments or string constants cannot satisfy or evade per-site
/// routing checks.
fn lex_rust_code_tokens(src: &str) -> Vec<L9aCodeToken> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            if b == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }
        // Line comment.
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment.
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                    i += 1;
                } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Raw string literal: r"...", r#"..."#, br"...", br#"..."#, c"...", cr#"..."#.
        let raw_prefix = match (b, bytes.get(i + 1)) {
            (b'b' | b'c', Some(b'r')) => Some(i + 2),
            (b'r', _) => Some(i + 1),
            _ => None,
        };
        if let Some(mut j) = raw_prefix {
            let mut hashes = 0usize;
            while bytes.get(j) == Some(&b'#') {
                hashes += 1;
                j += 1;
            }
            if bytes.get(j) == Some(&b'"') {
                i = j + 1;
                while i < bytes.len() {
                    if bytes[i] == b'\n' {
                        line += 1;
                        i += 1;
                    } else if bytes[i] == b'"' {
                        let mut k = i + 1;
                        let mut seen = 0usize;
                        while seen < hashes && bytes.get(k) == Some(&b'#') {
                            seen += 1;
                            k += 1;
                        }
                        if seen == hashes {
                            i = k;
                            break;
                        }
                        i += 1;
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
        }
        // Regular, byte, or C string literal.
        let str_start = match (b, bytes.get(i + 1)) {
            (b'"', _) => Some(i + 1),
            (b'b' | b'c', Some(b'"')) => Some(i + 2),
            _ => None,
        };
        if let Some(mut j) = str_start {
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    if bytes.get(j + 1) == Some(&b'\n') {
                        line += 1;
                    }
                    j = (j + 2).min(bytes.len());
                } else if bytes[j] == b'"' {
                    j += 1;
                    break;
                } else {
                    if bytes[j] == b'\n' {
                        line += 1;
                    }
                    j += 1;
                }
            }
            i = j;
            continue;
        }
        // Byte literal b'x' / b'\n'.
        if b == b'b' && bytes.get(i + 1) == Some(&b'\'') {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == b'\'' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Char literal 'x' / '\n', distinguished from lifetimes ('a, '_).
        if b == b'\'' {
            if bytes.get(i + 1) == Some(&b'\\') {
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                    } else if bytes[i] == b'\'' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            if let Some(ch) = src[i + 1..].chars().next() {
                let after = i + 1 + ch.len_utf8();
                if ch != '\'' && ch != '\n' && bytes.get(after) == Some(&b'\'') {
                    i = after + 1;
                    continue;
                }
            }
            tokens.push(L9aCodeToken {
                kind: L9aCodeTokenKind::Punct('\''),
                line,
            });
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(L9aCodeToken {
                kind: L9aCodeTokenKind::Ident(src[start..i].to_owned()),
                line,
            });
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(L9aCodeToken {
                kind: L9aCodeTokenKind::Number(src[start..i].to_owned()),
                line,
            });
            continue;
        }
        let ch = src[i..].chars().next().expect("non-empty UTF-8 slice");
        let kind = match ch {
            '{' => L9aCodeTokenKind::LBrace,
            '}' => L9aCodeTokenKind::RBrace,
            '(' => L9aCodeTokenKind::LParen,
            ')' => L9aCodeTokenKind::RParen,
            other => L9aCodeTokenKind::Punct(other),
        };
        tokens.push(L9aCodeToken { kind, line });
        i += ch.len_utf8();
    }

    tokens
}

fn find_fn_body_range(
    tokens: &[L9aCodeToken],
    fn_name: &str,
    file: &str,
) -> std::ops::Range<usize> {
    let mut matches = Vec::new();
    for idx in 0..tokens.len() {
        let is_fn = matches!(&tokens[idx].kind, L9aCodeTokenKind::Ident(s) if s == "fn");
        let is_name = matches!(
            tokens.get(idx + 1).map(|t| &t.kind),
            Some(L9aCodeTokenKind::Ident(s)) if s == fn_name
        );
        if !is_fn || !is_name {
            continue;
        }
        let mut pos = idx + 2;
        // Skip optional generic parameters `<...>`.
        if matches!(
            tokens.get(pos).map(|t| &t.kind),
            Some(L9aCodeTokenKind::Punct('<'))
        ) {
            let mut angle_depth = 0usize;
            while pos < tokens.len() {
                match tokens[pos].kind {
                    L9aCodeTokenKind::Punct('<') => angle_depth += 1,
                    L9aCodeTokenKind::Punct('>') => {
                        angle_depth -= 1;
                        if angle_depth == 0 {
                            pos += 1;
                            break;
                        }
                    }
                    _ => {}
                }
                pos += 1;
            }
        }
        if !matches!(
            tokens.get(pos).map(|t| &t.kind),
            Some(L9aCodeTokenKind::LParen)
        ) {
            continue;
        }
        let mut paren_depth = 0usize;
        while pos < tokens.len() {
            match tokens[pos].kind {
                L9aCodeTokenKind::LParen => paren_depth += 1,
                L9aCodeTokenKind::RParen => {
                    paren_depth -= 1;
                    if paren_depth == 0 {
                        pos += 1;
                        break;
                    }
                }
                _ => {}
            }
            pos += 1;
        }
        while pos < tokens.len() && !matches!(tokens[pos].kind, L9aCodeTokenKind::LBrace) {
            pos += 1;
        }
        assert!(
            pos < tokens.len(),
            "{file}: `fn {fn_name}` missing opening body brace"
        );
        let body_start = pos + 1;
        let mut brace_depth = 1usize;
        pos += 1;
        while pos < tokens.len() && brace_depth > 0 {
            match tokens[pos].kind {
                L9aCodeTokenKind::LBrace => brace_depth += 1,
                L9aCodeTokenKind::RBrace => brace_depth -= 1,
                _ => {}
            }
            pos += 1;
        }
        assert_eq!(
            brace_depth, 0,
            "{file}: `fn {fn_name}` has unbalanced braces"
        );
        let body_end = pos - 1;
        matches.push(body_start..body_end);
    }
    assert_eq!(
        matches.len(),
        1,
        "{file}: expected exactly 1 `fn {fn_name}` definition, found {}",
        matches.len()
    );
    matches.remove(0)
}

fn tokens_call_fn(tokens: &[L9aCodeToken], callee: &str) -> bool {
    tokens.windows(2).any(|pair| {
        matches!(&pair[0].kind, L9aCodeTokenKind::Ident(s) if s == callee)
            && matches!(pair[1].kind, L9aCodeTokenKind::LParen)
    })
}

fn tokens_check_executor_entries_positive(tokens: &[L9aCodeToken]) -> bool {
    tokens.windows(5).any(|win| {
        matches!(&win[0].kind, L9aCodeTokenKind::Ident(s) if s == "metrics")
            && matches!(win[1].kind, L9aCodeTokenKind::Punct('.'))
            && matches!(&win[2].kind, L9aCodeTokenKind::Ident(s) if s == "executor_entries")
            && matches!(win[3].kind, L9aCodeTokenKind::Punct('>'))
            && matches!(&win[4].kind, L9aCodeTokenKind::Number(s) if s == "0")
    })
}

/// #3954 (L9a): every rerouted call site in the four plain-`HostBlockRunner`
/// soft A64 test files must route through the production executor pool entry
/// (`run_soft_a64_root`, asserting `metrics.executor_entries > 0`), never the
/// legacy `run_single_process` single-process lane (neither directly nor via
/// a local function binding or re-export).
#[test]
fn l9a_ported_soft_a64_tests_route_through_run_soft_a64_root_not_run_single_process() {
    let tests_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let legacy_root = concat!("run_single_", "process");
    let prod_entry = "run_soft_a64_root";

    let specs: &[(&str, &str, &[&str])] = &[
        ("common/mod.rs", "run_pool", &[]),
        (
            "soft_zone.rs",
            "soft_zone_host_sigterm_interrupts_spinning_root_and_runs_handler",
            &[],
        ),
        (
            "soft_zone.rs",
            "soft_zone_host_sigterm_during_odd_zone_record_window_reaches_ring_bound_root",
            &[],
        ),
        (
            "soft_pipe_readiness.rs",
            "run_production_soft_root",
            &["soft_root_pipe_readiness_timeouts_match_the_native_oracle"],
        ),
        (
            "soft_topology.rs",
            "run_production_soft_root",
            &["boot_and_check"],
        ),
        (
            "boot_probe.rs",
            "run_production_soft_root",
            &[
                "run_hello_via_hvc2_dispatch",
                "run_alias_fixture",
                "run_default_sigsegv_alias_fixture",
                "soft_cpu_runs_dynamic_cpython_through_production_dispatch",
                "soft_run_resolves_the_pip_row_and_runs_its_python_through_production_dispatch",
                "soft_cpu_cpython_sched_getaffinity_succeeds_through_production_dispatch",
            ],
        ),
    ];

    for (file, setup_sites) in [
        ("boot_probe.rs", 1),
        ("soft_zone.rs", 4),
        ("soft_high_va.rs", 1),
        ("soft_dispatch_witness.rs", 24),
        ("../src/runner.rs", 0),
    ] {
        let src = std::fs::read_to_string(tests_dir.join(file)).unwrap();
        let tokens = lex_rust_code_tokens(&src);
        for token in &tokens {
            if let L9aCodeTokenKind::Ident(name) = &token.kind {
                assert!(
                    !name.starts_with(legacy_root)
                        && name != "SoftRootLane"
                        && !name.starts_with("drive_single_process"),
                    "{file}:{} still uses {name}",
                    token.line
                );
            }
        }
        let calls = tokens
            .windows(2)
            .filter(|pair| {
                matches!(&pair[0].kind, L9aCodeTokenKind::Ident(name) if name == "run_pool" || name == "for_test")
                    && matches!(pair[1].kind, L9aCodeTokenKind::LParen)
            })
            .count();
        assert!(
            calls >= setup_sites,
            "{file} lost a pool setup site ({calls} of {setup_sites})"
        );
    }

    for &(file, helper_fn, site_fns) in specs {
        let path = tests_dir.join(file);
        let src = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let tokens = lex_rust_code_tokens(&src);

        // 1. Check the file's production entry helper invokes `run_soft_a64_root(`
        //    and asserts `metrics.executor_entries > 0`.
        let helper_range = find_fn_body_range(&tokens, helper_fn, file);
        let helper_body = &tokens[helper_range];
        assert!(
            tokens_call_fn(helper_body, prod_entry),
            "{file}::{helper_fn} must invoke `{prod_entry}(`"
        );
        assert!(
            tokens_check_executor_entries_positive(helper_body),
            "{file}::{helper_fn} must assert `metrics.executor_entries > 0`"
        );

        // 2. Check every individual rerouted site invokes that helper by name
        //    so reverting any single site (directly or via a local binding)
        //    turns this witness red naming that site.
        for &site_fn in site_fns {
            let site_range = find_fn_body_range(&tokens, site_fn, file);
            let site_body = &tokens[site_range];
            assert!(
                tokens_call_fn(site_body, helper_fn),
                "{file}::{site_fn} must invoke `{helper_fn}(` (routing through `{prod_entry}`)"
            );
        }

        for token in &tokens {
            if let L9aCodeTokenKind::Ident(name) = &token.kind {
                assert!(
                    !name.starts_with(legacy_root),
                    "{file}:{} still uses {name}",
                    token.line
                );
            }
        }
    }
}

/// #3954 (L9a): `carrick-vmm-bhyve` is `#![cfg(all(target_os = "freebsd", target_arch = "x86_64"))]`,
/// so any `#[cfg(target_arch = "aarch64")]` / `HvVm` / `HvVcpu` block in
/// `crates/carrick-vmm-bhyve/src/vmm.rs` is dead code that never compiles on
/// any target and must stay absent.
#[test]
fn l9a_bhyve_vmm_has_no_dead_aarch64_hvvm_impl() {
    let vmm_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../carrick-vmm-bhyve/src/vmm.rs");
    let src = std::fs::read_to_string(&vmm_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", vmm_path.display()));
    assert!(
        !src.contains("impl HvVm for BhyveVm"),
        "dead `impl HvVm for BhyveVm` still present in {}",
        vmm_path.display()
    );
    assert!(
        !src.contains("impl HvVcpu for BhyveVcpu"),
        "dead `impl HvVcpu for BhyveVcpu` still present in {}",
        vmm_path.display()
    );
    assert!(
        !src.contains("target_arch = \"aarch64\""),
        "dead `target_arch = \"aarch64\"` cfg gate still present in {}",
        vmm_path.display()
    );
}
