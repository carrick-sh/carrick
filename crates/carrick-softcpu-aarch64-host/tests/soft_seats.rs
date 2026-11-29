//! Per-vCPU run seats on the soft AArch64 carrier (#3368, phase E slice E1 S1).
//!
//! Witnesses W1 and W4 from #3368 comment 7263091704: each seated vCPU gets
//! its own `SoftRunSeat` and its own `MPIDR_EL1` affinity (`0x8000_0000 | slot`).
//! Runs un-ignored on both x86_64 and aarch64 hosts.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use carrick_aarch64::{Aarch64Exit, Aarch64Vcpu, Aarch64Vmm};
use carrick_hal::{Reg, TrapError, VcpuKick};
use carrick_mem::memory::{AddressSpace, El1IrqMode, el1_idle_entry_va};
use carrick_softcpu_aarch64::dispatch::{ExecuteBlock, SpawnExecutor};
use carrick_softcpu_aarch64::state::CpuState;
use carrick_softcpu_aarch64::translate::{Terminator, TranslatedBlock};
use carrick_softcpu_aarch64::{Hint, Instruction};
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
/// the soft CPU's handlers retire.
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
