//! Seat-level witnesses for the soft A64 carrier seat and its binding
//! (#3631 L2a). They bring up a real soft carrier engine, so they run only on
//! a Linux arm64 host (`soft-a64-dispatch.yml`, suite `runtime`, `lib`).

use std::sync::Arc;

use carrick_aarch64::Aarch64Vcpu;
use carrick_hal::threaded::{GuestCpuState, ThreadedEngine};
use carrick_hal::{ArmRefusal, ArmedKick, CarrierCpu, Reg, ThreadId, TrapError};
use carrick_kernel::kernel::KernelContext;
use carrick_kernel::kernel::continuation::test_support::bootstrap;
use carrick_kernel::kernel::objects::{ExecutorId, MigratableTaskState, ThreadExecutionLease};
use carrick_mem::memory::AddressSpace;
use carrick_softcpu_aarch64_host::{
    GUEST_PAGE_BYTES, HostBlockRunner, SoftAarch64Engine, SoftAarch64Vmm, finalize_soft_root_image,
};

use super::super::forward::ForwardSeat;
use super::super::{CarrierSeat, CarrierSeatFactory, IsaTaskBinding};
use super::{
    PoolExecutor, SoftA64Cpu, SoftA64ForwardFrame, SoftA64Seat, SoftA64SeatFactory,
    SoftA64TaskBinding,
};

const CODE_VA: u64 = 0x0040_0000;
const A64_NOP: u32 = 0xd503_201f;

/// Asymmetric high-bit register values: a truncated or sign-extended
/// register would not compare equal.
const LOADED_X19: u64 = 0x8000_5a00_0000_1913;
const CLOBBERED_X19: u64 = 0x0000_00a5_ffff_0019;

/// A static ELF whose only segment is one page of `nop`s at [`CODE_VA`].
fn nop_elf() -> Vec<u8> {
    program_elf(&[], &[])
}

/// Where [`program_elf`] places its read-only data, in the code page.
const DATA_OFFSET: usize = 0x800;

/// A static ELF whose only segment is one page at [`CODE_VA`]: `code` from
/// its entry, `nop`s after it, and `data` at [`DATA_OFFSET`].
fn program_elf(code: &[u32], data: &[u8]) -> Vec<u8> {
    let mut elf = vec![0u8; 0x2000];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf[18..20].copy_from_slice(&183u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&CODE_VA.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    let phdr = 64;
    elf[phdr..phdr + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[phdr + 4..phdr + 8].copy_from_slice(&5u32.to_le_bytes());
    elf[phdr + 8..phdr + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[phdr + 16..phdr + 24].copy_from_slice(&CODE_VA.to_le_bytes());
    elf[phdr + 24..phdr + 32].copy_from_slice(&CODE_VA.to_le_bytes());
    elf[phdr + 32..phdr + 40].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[phdr + 40..phdr + 48].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[phdr + 48..phdr + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    for at in (0x1000..0x2000).step_by(4) {
        elf[at..at + 4].copy_from_slice(&A64_NOP.to_le_bytes());
    }
    for (index, word) in code.iter().enumerate() {
        let at = 0x1000 + index * 4;
        elf[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    let data_at = 0x1000 + DATA_OFFSET;
    elf[data_at..data_at + data.len()].copy_from_slice(data);
    elf
}

/// The witness's root image, loaded but not yet finished for a carrier.
fn loaded_image() -> AddressSpace {
    loaded_program(&nop_elf())
}

fn loaded_program(elf: &[u8]) -> AddressSpace {
    AddressSpace::load_elf_bytes_with_reader(elf, &|_| None)
        .expect("load the witness ELF")
        .with_vdso_auxv(false)
        .with_linux_initial_stack_execfn_page_size(
            &[b"/seat".to_vec()],
            &Vec::<Vec<u8>>::new(),
            b"/seat",
            GUEST_PAGE_BYTES,
        )
        .expect("initial stack")
}

/// A soft carrier engine over the production runner, its root image finished
/// by the production seeding path (`finalize_soft_root_image`, the one
/// `run_soft_a64_root` uses), so its CPU carries the EL1 controls (VBAR_EL1,
/// MAIR_EL1, SCTLR_EL1.M) that every task load checks on its destination.
fn engine() -> SoftAarch64Engine {
    let image =
        finalize_soft_root_image(loaded_image()).expect("seed the root image's EL1 surfaces");
    SoftAarch64Vmm::bring_up(&image, None, None).expect("soft carrier bring-up")
}

/// A soft carrier engine whose image was never finished: no EL1 vectors or
/// stage-1 tables, so its CPU carries none of the EL1 controls.
fn unseeded_engine() -> SoftAarch64Engine {
    SoftAarch64Vmm::bring_up(&loaded_image(), None, None).expect("bare soft carrier bring-up")
}

/// One task bound on a claimed seat: its context, a running lease and its
/// published image.
struct Bound<X: PoolExecutor = HostBlockRunner> {
    seat: SoftA64Seat<X>,
    context: KernelContext,
    lease: ThreadExecutionLease,
    state: MigratableTaskState,
    binding: Arc<SoftA64TaskBinding>,
}

fn bound(pid: i32) -> Bound {
    bound_on(pid, engine())
}

fn publish_engine_state<X: PoolExecutor>(
    context: &KernelContext,
    engine: &mut SoftAarch64Engine<X>,
) -> MigratableTaskState {
    let mm = context.shared().mm().id();
    engine.bind_task_snapshot_identity(mm.raw(), mm.raw());
    engine
        .vcpu_mut()
        .set_reg(Reg::X(19), LOADED_X19)
        .expect("stamp X19");
    let state = MigratableTaskState {
        cpu: engine.snapshot_initial_task_state().expect("snapshot"),
        mm,
        asid_generation: mm.raw(),
    };
    context
        .thread()
        .publish_initial_task_state(state.clone())
        .expect("publish the task state");
    state
}

fn bound_on<X: PoolExecutor>(pid: i32, mut engine: SoftAarch64Engine<X>) -> Bound<X> {
    let (_kernel, context) = bootstrap(pid);
    let state = publish_engine_state(&context, &mut engine);
    let lease = context
        .thread()
        .claim_runnable(
            ExecutorId::for_transitional_thread(ThreadId::synthetic_for_tests(pid + 40))
                .expect("transitional executor"),
        )
        .expect("claim the running lease");
    let binding = Arc::new(
        SoftA64TaskBinding::new(
            &context,
            &state,
            Arc::new(carrick_thread::thread::FutexTable::new()),
        )
        .expect("bind the task"),
    );
    let seat = SoftA64SeatFactory::new(engine)
        .claim(0)
        .expect("claim slot 0");
    Bound {
        seat,
        context,
        lease,
        state,
        binding,
    }
}

fn x19(seat: &mut SoftA64Seat) -> u64 {
    Aarch64Vcpu::get_reg(
        seat.engine_mut().expect("the seat engine").vcpu_mut(),
        Reg::X(19),
    )
    .expect("read X19")
}

#[test]
fn soft_a64_seat_factory_claims_slot_zero_once() {
    let factory = SoftA64SeatFactory::new(engine());
    let foreign = factory.claim(1).err().expect("slot 1 is refused");
    assert!(
        foreign.to_string().contains("one seat"),
        "slot 1 refusal: {foreign}"
    );
    let mut seat = factory.claim(0).expect("slot 0 is the seat");
    assert_eq!(seat.physical_slot().map(|cpu| cpu.raw()), Some(0));
    assert!(seat.audit_boundary().is_ok(), "a fresh seat holds no task");
    let again = factory.claim(0).err().expect("a second claim is refused");
    assert!(again.to_string().contains("already claimed"), "{again}");
}

/// The binding's load writes its image onto the engine, and its save takes
/// the image back and frees the seat.
#[test]
fn soft_a64_binding_loads_and_saves_its_image_through_the_engine() {
    let Bound {
        mut seat,
        lease,
        state,
        binding,
        ..
    } = bound(3631);
    seat.engine_mut()
        .expect("the seat engine")
        .vcpu_mut()
        .set_reg(Reg::X(19), CLOBBERED_X19)
        .expect("clobber X19");
    binding
        .load_image(&mut seat, &lease, &state)
        .expect("load the task");
    assert_eq!(x19(&mut seat), LOADED_X19, "the load left the engine's X19");
    let task = binding.task();
    assert!(
        seat.audit_boundary().is_err(),
        "a loaded seat holds its task"
    );
    assert!(seat.leader_save_point(task).expect("loaded").is_saveable());

    seat.engine_mut()
        .expect("the seat engine")
        .vcpu_mut()
        .set_reg(Reg::X(19), CLOBBERED_X19)
        .expect("run-time X19");
    let (saved, ()) = binding.save_image(&mut seat, task).expect("save");
    let GuestCpuState::Aarch64V1(saved) = saved else {
        panic!("a soft A64 save is AArch64 state");
    };
    assert_eq!(
        saved.gprs[19], CLOBBERED_X19,
        "the save missed the live X19"
    );
    assert!(seat.audit_boundary().is_ok(), "the save freed the seat");
}

/// A load onto a destination CPU that carries none of the EL1 controls (an
/// engine whose root image skipped the production seeding) is refused by the
/// destination invariant, and the refused load leaves the seat empty and its
/// engine untouched.
#[test]
fn soft_a64_binding_refuses_a_destination_without_el1_controls() {
    let Bound {
        mut seat,
        lease,
        state,
        binding,
        ..
    } = bound_on(3637, unseeded_engine());
    seat.engine_mut()
        .expect("the seat engine")
        .vcpu_mut()
        .set_reg(Reg::X(19), CLOBBERED_X19)
        .expect("clobber X19");
    let refused = binding
        .load_image(&mut seat, &lease, &state)
        .expect_err("a destination without EL1 controls loaded");
    assert!(
        refused
            .to_string()
            .contains("destination executor invariant mismatch"),
        "{refused}"
    );
    assert!(seat.audit_boundary().is_ok(), "a refused load holds a task");
    assert_eq!(
        x19(&mut seat),
        CLOBBERED_X19,
        "a refused load wrote the image"
    );
}

/// A load is refused when the lease, the state or the seat disagrees with
/// the binding, and a refused load leaves the seat empty and its engine
/// untouched.
#[test]
fn soft_a64_binding_refuses_a_stale_generation_and_leaves_the_seat_empty() {
    let Bound {
        mut seat,
        context,
        lease,
        state,
        binding,
    } = bound(3632);
    let stale = MigratableTaskState {
        asid_generation: state.asid_generation + 1,
        ..state.clone()
    };
    assert!(
        SoftA64TaskBinding::new(
            &context,
            &stale,
            Arc::new(carrick_thread::thread::FutexTable::new())
        )
        .is_err(),
        "a binding over a stale ASID generation was issued"
    );
    seat.engine_mut()
        .expect("the seat engine")
        .vcpu_mut()
        .set_reg(Reg::X(19), CLOBBERED_X19)
        .expect("clobber X19");
    let refused = binding
        .load_image(&mut seat, &lease, &stale)
        .expect_err("a stale image loaded");
    assert!(
        refused.to_string().contains("stale MM/ASID generation"),
        "{refused}"
    );
    assert!(seat.audit_boundary().is_ok(), "a refused load holds a task");
    assert_eq!(
        x19(&mut seat),
        CLOBBERED_X19,
        "a refused load wrote the image"
    );

    binding
        .load_image(&mut seat, &lease, &state)
        .expect("the binding's own image loads");
    let twice = binding
        .load_image(&mut seat, &lease, &state)
        .expect_err("a second load over a held task");
    assert!(twice.to_string().contains("while it holds"), "{twice}");
}

/// Every seat operation on a task names the task it holds; any other task
/// is refused before the CPU is touched.
#[test]
fn soft_a64_seat_refuses_a_task_it_does_not_hold() {
    let Bound {
        mut seat,
        lease,
        state,
        binding,
        ..
    } = bound(3633);
    let task = binding.task();
    let kick = <SoftA64Cpu>::for_current_thread_kick();
    let unloaded = seat
        .arm_loaded_kick(task, &kick)
        .err()
        .expect("an arm with no task loaded");
    assert!(unloaded.to_string().contains("holds None"), "{unloaded}");

    binding
        .load_image(&mut seat, &lease, &state)
        .expect("load the task");
    let Bound {
        binding: foreign, ..
    } = bound(3634);
    let other = foreign.task();
    assert_ne!(other, task);
    for refused in [
        seat.arm_loaded_kick(other, &kick)
            .err()
            .map(|e| e.to_string()),
        seat.reset_for_shutdown(other).err().map(|e| e.to_string()),
        seat.leader_save_point(other).err().map(|e| e.to_string()),
        binding
            .save_image(&mut seat, other)
            .err()
            .map(|e| e.to_string()),
    ] {
        let refused = refused.expect("a foreign task's operation was served");
        assert!(refused.contains("refused"), "{refused}");
    }
    assert!(
        seat.leader_save_point(task)
            .expect("still loaded")
            .is_saveable()
    );
    seat.reset_for_shutdown(task).expect("the held task resets");
    assert!(seat.audit_boundary().is_ok());
}

/// The armed entry runs only on the CPU its token armed: a token armed on
/// another soft CPU is refused, and the seat's CPU does not move.
#[test]
fn soft_a64_seat_refuses_an_entry_armed_on_another_cpu() {
    let Bound {
        mut seat,
        lease,
        state,
        binding,
        ..
    } = bound(3635);
    binding
        .load_image(&mut seat, &lease, &state)
        .expect("load the task");
    let task = binding.task();
    let pc = Aarch64Vcpu::get_reg(
        seat.engine_mut().expect("the seat engine").vcpu_mut(),
        Reg::Pc,
    )
    .expect("pc");

    let mut other = engine();
    let kick = <SoftA64Cpu>::for_current_thread_kick();
    let foreign = ArmedKick::arm(other.vcpu_mut(), &kick).expect("arm the other CPU");
    let stop = seat
        .run_loaded(task, &foreign)
        .expect("the seat holds the task");
    assert!(
        matches!(
            stop.next,
            Err(TrapError::ArmedKickRefused(ArmRefusal::ForeignCpu))
        ),
        "an entry armed on another CPU ran: {:?}",
        stop.next
    );
    assert_eq!(
        Aarch64Vcpu::get_reg(
            seat.engine_mut().expect("the seat engine").vcpu_mut(),
            Reg::Pc
        )
        .expect("pc"),
        pc,
        "the refused entry moved the guest"
    );
}

/// A forward completes only as the engine's pending syscall: the seat itself
/// refuses a frame when the engine owes no return, before the engine is
/// asked to complete anything, and the refusal writes no X0.
#[test]
fn soft_a64_seat_refuses_a_forward_frame_that_is_not_pending() {
    let Bound {
        mut seat,
        lease,
        state,
        binding,
        ..
    } = bound(3636);
    binding
        .load_image(&mut seat, &lease, &state)
        .expect("load the task");
    let task = binding.task();
    assert_eq!(
        seat.engine_mut()
            .expect("the seat engine")
            .last_syscall_nr(),
        None
    );
    let x0 = Aarch64Vcpu::get_reg(
        seat.engine_mut().expect("the seat engine").vcpu_mut(),
        Reg::X(0),
    )
    .expect("x0");
    let frame = SoftA64ForwardFrame { number: 0xdd };
    let refused = seat
        .complete_forward(task, frame, -38)
        .expect_err("a frame with no pending syscall completed");
    assert!(
        refused.to_string().contains("not the engine's pending"),
        "the seat did not refuse a frame with no pending syscall: {refused}"
    );
    assert_eq!(
        Aarch64Vcpu::get_reg(
            seat.engine_mut().expect("the seat engine").vcpu_mut(),
            Reg::X(0)
        )
        .expect("x0"),
        x0,
        "a refused completion wrote X0"
    );
}

/// A retained forward is served only for the engine's pending syscall: the
/// seat refuses to hand its engine to the service of a frame the engine does
/// not owe, so the service never runs.
#[test]
fn soft_a64_seat_refuses_a_retained_forward_that_is_not_pending() {
    let Bound {
        mut seat,
        lease,
        state,
        binding,
        ..
    } = bound(3637);
    binding
        .load_image(&mut seat, &lease, &state)
        .expect("load the task");
    let task = binding.task();
    assert_eq!(
        seat.engine_mut()
            .expect("the seat engine")
            .last_syscall_nr(),
        None
    );
    let frame = SoftA64ForwardFrame { number: 0xdd };
    let mut served = false;
    let refused = seat
        .with_retained_forward(task, &frame, |_| {
            served = true;
            Ok(())
        })
        .expect_err("a retained forward was served for a frame that is not pending");
    assert!(!served, "the refused retained forward ran its service");
    assert!(
        refused.to_string().contains("not the engine's pending"),
        "the seat did not refuse a retained frame with no pending syscall: {refused}"
    );
}

/// #3631 L2b: the soft seat serves `PR_SET_MEM_MODEL` for the task it holds
/// (the soft vCPU has one memory model, so the call
/// returns 0), and refuses it for a task it does not hold, leaving the held
/// task's registers untouched.
#[test]
fn soft_a64_seat_serves_the_memory_model_only_for_the_task_it_holds() {
    use super::super::forward::SeatServed;
    let Bound {
        mut seat,
        lease,
        state,
        binding,
        ..
    } = bound(3635);
    let task = binding.task();
    binding
        .load_image(&mut seat, &lease, &state)
        .expect("load the task");
    let before = x19(&mut seat);
    let Bound {
        binding: foreign, ..
    } = bound(3636);
    let refused = seat
        .set_memory_model(foreign.task(), true)
        .err()
        .expect("a foreign task's memory-model edit was served")
        .to_string();
    assert!(refused.contains("refused"), "{refused}");
    for tso in [true, false] {
        assert_eq!(
            seat.set_memory_model(task, tso)
                .expect("the held task's edit"),
            SeatServed::Return(0)
        );
    }
    assert_eq!(
        x19(&mut seat),
        before,
        "the edit leaves the task's frame alone"
    );
}

/// #3631 L2b: a seat with no task loaded serves no memory-model edit, not
/// even for the task it is about to load.
#[test]
fn soft_a64_seat_refuses_the_memory_model_with_no_task_loaded() {
    let Bound {
        mut seat, binding, ..
    } = bound(3638);
    let unloaded = seat
        .set_memory_model(binding.task(), true)
        .err()
        .expect("a memory-model edit with no task loaded was served");
    assert!(unloaded.to_string().contains("holds None"), "{unloaded}");
}

/// `clock_nanosleep(CLOCK_MONOTONIC, 0, &SLEEP, NULL)` twice, then
/// `exit_group(its return + 42)`: the second sleep's return reaches the exit
/// status, so a sleep completed with anything but 0 is a different status.
const SLEEP_THEN_EXIT: [u32; 14] = [
    0xd280_0020, // movz x0, #1 (CLOCK_MONOTONIC)
    0xd280_0001, // movz x1, #0 (relative)
    0xd2a0_0802, // movz x2, #0x40, lsl #16
    0xf281_0002, // movk x2, #0x800 (CODE_VA + DATA_OFFSET)
    0xd280_0003, // movz x3, #0 (no remainder)
    0xd280_0e68, // movz x8, #115 (clock_nanosleep)
    0xd400_0001, // svc #0
    0xd280_0020, // movz x0, #1 (CLOCK_MONOTONIC), second park
    0xd280_0e68, // movz x8, #115 (clock_nanosleep)
    0xd400_0001, // svc #0
    0x9100_a800, // add x0, x0, #42
    0xd280_0bc8, // movz x8, #94 (exit_group)
    0xd400_0001, // svc #0
    0x1400_0000, // b .
];

/// The sleep: 0 s and 3 ms.
fn sleep_timespec() -> Vec<u8> {
    zerocopy::IntoBytes::as_bytes(&carrick_abi::LinuxTimespec::new(0, 3_000_000)).to_vec()
}

/// What a soft A64 root pool's run settled as.
type PoolCompletion = Result<super::super::forward::GuestTerminal, String>;

/// Run `elf` as the root of a soft A64 carrier pool: the production
/// `CarrierExecutor` and `ExecutorPool` over the soft seat, binding and exit
/// service, assembled by the neutral `assemble_carrier_root_pool`. Returns
/// how the run settled (bounded, so a lost wake fails instead of hanging),
/// how the pool shut down, and the root's thread for its final state. The
/// caller judges the settlement first: a lane error also fails the shutdown
/// (the seat still holds the failed task), and that second report must not
/// hide the first.
fn run_root_pool(elf: &[u8]) -> (PoolCompletion, Result<(), String>, KernelContext) {
    use std::sync::Mutex;
    use std::time::Duration;

    use carrick_kernel::dispatch::SyscallDispatcher;

    use super::super::forward::SharedForwardHost;
    use super::super::{CarrierRootPoolConfig, assemble_carrier_root_pool};
    use crate::vcpu_loop::executor::{
        ExecutorBoundaryAudit, ExecutorPool, ExecutorPoolConfig, PersistentTaskBinding,
        TaskActivationProof,
    };

    let dispatcher = SyscallDispatcher::new();
    let context = dispatcher
        .capture_one_task_context()
        .expect("capture the root context");
    let image = finalize_soft_root_image(loaded_program(elf)).expect("seed the root image");
    let mut engine = SoftAarch64Vmm::bring_up(&image, None, None).expect("soft carrier bring-up");
    let mm = context.shared().mm().id();
    engine.bind_task_snapshot_identity(mm.raw(), mm.raw());
    let state = MigratableTaskState {
        cpu: engine.snapshot_initial_task_state().expect("snapshot"),
        mm,
        asid_generation: mm.raw(),
    };
    let capabilities =
        carrick_softcpu_aarch64_host::soft_carrier_capabilities().expect("soft capabilities");
    let dispatcher = Arc::new(Mutex::new(dispatcher));
    let pool = assemble_carrier_root_pool::<SoftA64Seat, SoftA64TaskBinding>(
        &context,
        CarrierRootPoolConfig {
            seats: Arc::new(SoftA64SeatFactory::new(engine)),
            cpu_count: 1,
            state: state.clone(),
            max_loaded_exits: 4096,
            max_idle_exits: 4096,
            #[cfg(feature = "carrier-pool-test-control")]
            loaded_pre_entry_hook: None,
            #[cfg(feature = "carrier-pool-test-control")]
            injected_death: None,
        },
        |state, _generation| {
            SoftA64TaskBinding::new(
                &context,
                state,
                Arc::new(carrick_thread::thread::FutexTable::new()),
            )
        },
        |_| {
            Ok((
                SharedForwardHost::new(Arc::clone(&dispatcher)),
                capabilities,
                Arc::default(),
                None,
            ))
        },
    )
    .expect("assemble the soft A64 root pool");
    let executors = ExecutorPool::start(
        ExecutorPoolConfig {
            bound_workers: 1,
            spare_executors: 0,
            vcpu_ceiling: 1,
            reserve: 0,
        },
        Arc::clone(&pool.scheduler),
        Arc::clone(&pool.factory),
        Arc::clone(&pool.directory),
        ExecutorBoundaryAudit,
    )
    .expect("start the executor pool");
    let start_gate = context
        .thread()
        .take_opened_start_gate(pool.generation)
        .expect("the root's start gate");
    let proof = TaskActivationProof::validate(
        &context,
        &state,
        pool.generation,
        pool.binding.load_identity(),
        start_gate,
    )
    .expect("the root's activation proof");
    pool.dormant
        .activate(&pool.scheduler, Arc::clone(context.thread()), proof)
        .expect("activate the root");
    let completion = pool
        .completed
        .recv_timeout(Duration::from_secs(30))
        .map_err(|error| format!("the soft A64 root never settled: {error}"))
        .and_then(|settled| settled);
    let shutdown = executors
        .shutdown()
        .map(|_| ())
        .map_err(|error| format!("{error:?}"));
    (completion, shutdown, context)
}

/// #3631 L3: a soft A64 root that sleeps twice parks on its owned continuation
/// through the shared executor (`block_bound_forward`), the worker releases
/// its seat, the timer wakes it, and the resume completes the stopped
/// `clock_nanosleep` with 0 through `resume_retained_forward`. Its exit
/// status, 42, carries the second sleep's return. On main the soft exit service
/// refuses every stop; a carrier error or a refused park is a different
/// verdict.
#[test]
fn soft_a64_root_sleep_parks_and_resumes_through_the_shared_executor() {
    use super::super::forward::{GuestExitStatus, GuestTerminal};

    let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let started = std::time::Instant::now();
    let (completion, shutdown, _context) =
        run_root_pool(&program_elf(&SLEEP_THEN_EXIT, &sleep_timespec()));
    assert_eq!(
        completion,
        Ok(GuestTerminal::Exited(GuestExitStatus::from_linux_code(42))),
        "the sleeping soft A64 root did not park, wake and resume to its exit"
    );
    assert_eq!(shutdown, Ok(()), "clean pool shutdown");
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(6),
        "the root exited before its two 3 ms sleeps elapsed: a sleep never parked"
    );
}

/// The guest sends itself SIGKILL using the native signal owner. A normal
/// exit with the same shell status (137) must be distinguishable.
#[test]
fn soft_a64_native_root_reports_its_death_signal() {
    use super::super::forward::{GuestDeathSignal, GuestTerminal};
    use carrick_abi::LINUX_SIGKILL;
    use carrick_softcpu_aarch64_host::SoftSingleProcessConfig;

    let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let elf = program_elf(
        &[
            0xd280_0140, // movz x0, #10 (SIGUSR1)
            0xd280_0001, // movz x1, #0 (no replacement disposition)
            0xd280_0002, // movz x2, #0 (no old disposition copyout)
            0xd280_0103, // movz x3, #8 (kernel sigset size)
            0xd280_10c8, // movz x8, #134 (rt_sigaction, enter the signal owner)
            0xd400_0001, // svc #0
            0xd280_1588, // movz x8, #172 (getpid)
            0xd400_0001, // svc #0
            0xd280_0121, // movz x1, #9 (SIGKILL)
            0xd280_1028, // movz x8, #129 (kill)
            0xd400_0001, // svc #0
            0xd280_1120, // movz x0, #137 (fall-through exit)
            0xd280_0bc8, // movz x8, #94 (exit_group)
            0xd400_0001, // svc #0
            0x1400_0000, // b .
        ],
        &[],
    );
    let mut config = SoftSingleProcessConfig::new(&elf, "/self-sigkill");
    let el1 = std::env::var_os("CARRICK_A64_ELF")
        .map(|path| std::fs::read(path).expect("read the production EL1 image"));
    config.el1_elf_override = el1.as_deref();
    config.max_syscalls = 128;
    let (run, _, terminal) =
        super::execute_root(&config, super::RootDriverStop::default(), None.into(), None)
            .expect("run self-killing soft A64 root");
    assert_eq!(
        terminal,
        GuestTerminal::Signaled(GuestDeathSignal::from_linux(LINUX_SIGKILL).expect("SIGKILL")),
        "the in-ring signal death must reach the pool completion"
    );
    assert_eq!(run.exit_code, 137);
    assert_eq!(run.reply_census.kernel_dispatched, 0, "kill stays in EL1");
}

/// A root that exits at once with status 42.
#[cfg(feature = "carrier-pool-test-control")]
fn exit_42_elf() -> Vec<u8> {
    program_elf(
        &[
            0xd280_0540, // movz x0, #42
            0xd280_0bc8, // movz x8, #94 (exit_group)
            0xd400_0001, // svc #0
            0x1400_0000, // b .
        ],
        &[],
    )
}

/// W3: a second host thread publishes SIGTERM after the loaded soft A64
/// entry is armed. The root has installed its handler and its readiness
/// write has reached the run's stdout at the preceding host crossing; only
/// the crossing-free EL0 spin remains. The shared pre-entry recheck must
/// republish the signal before that spin.
///
/// The hook picks that entry by what the guest wrote, not by counting
/// entries: soft A64 also crosses at the ring-served `rt_sigaction`, and a
/// signal published there is rightly taken before the readiness write runs
/// (hosted run 49278361537), so a counted entry does not reach this window.
#[test]
#[cfg(feature = "carrier-pool-test-control")]
fn serial_host_soft_a64_loaded_signal_between_arm_and_entry_reaches_handler() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use carrick_softcpu_aarch64_host::SoftSingleProcessConfig;

    let elf = include_bytes!("fixtures/host_signal_entry.elf");
    let el1 = std::env::var_os("CARRICK_A64_ELF")
        .map(|path| std::fs::read(path).expect("read production EL1 image"));
    let calls = Arc::new(AtomicUsize::new(0));
    let hook_calls = Arc::clone(&calls);
    // What the run's stdout held at the armed entry the signal was published
    // in, and that entry's index.
    let signalled = Arc::new(std::sync::OnceLock::<(usize, Vec<u8>)>::new());
    let hook_signalled = Arc::clone(&signalled);
    let tap = super::DispatcherTap::default();
    let hook_tap = Arc::clone(&tap);
    let (signal_request, requested) = std::sync::mpsc::channel();
    let (signal_published, published) = std::sync::mpsc::channel();
    let published = std::sync::Mutex::new(published);
    let hook: super::super::LoadedPreEntryHook<carrick_softcpu_aarch64_host::SoftA64Kick> =
        Arc::new(move |_, _| {
            let call = hook_calls.fetch_add(1, Ordering::AcqRel);
            if hook_signalled.get().is_some() {
                return;
            }
            // The lane holds no dispatcher guard between its arm and entry.
            let stdout = hook_tap
                .get()
                .and_then(std::sync::Weak::upgrade)
                .expect("the soft root driver left its dispatcher tap")
                .lock()
                .expect("soft A64 dispatcher")
                .stdout();
            if stdout.is_empty() {
                return;
            }
            let _ = hook_signalled.set((call, stdout));
            signal_request
                .send(())
                .expect("ask the live host publisher");
            published
                .lock()
                .expect("signal acknowledgement")
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("host publisher must complete before entry probe");
        });
    let signal_guard = crate::vcpu_loop::signal_ingress_producer::HostSignalBridgeGuard::acquire(
        "serial_host_soft_a64_loaded_signal_between_arm_and_entry_reaches_handler",
    );
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut config = SoftSingleProcessConfig::new(elf, "/host_signal_entry");
        config.el1_elf_override = el1.as_deref();
        let result = super::execute_root(
            &config,
            super::RootDriverStop {
                armed: None,
                loaded_pre_entry_hook: Some(hook),
                dispatcher_tap: Some(tap),
            },
            None.into(),
            None,
        )
        .map(|(run, metrics, terminal)| (run.exit_code, run.stdout, metrics, terminal));
        let _ = sender.send(result);
    });
    requested
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the loaded pool never reached an armed entry after the readiness write");
    signal_guard.publish_process_signal(libc::SIGTERM);
    signal_published
        .send(())
        .expect("let the loaded entry recheck the published signal");
    let (status, stdout, metrics, terminal) = receiver
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("armed-entry signal must stop the crossing-free guest spin")
        .expect("production soft A64 root pool signal run");
    let (signal_entry, at_signal) = signalled
        .get()
        .cloned()
        .expect("the hook published no signal");
    // The signal went in after the readiness write's crossing, never before.
    assert_eq!(
        at_signal.as_slice(),
        b"R\n",
        "stdout at the signalled entry"
    );
    assert!(
        signal_entry >= 1,
        "the readiness write needs a crossing before its armed entry"
    );
    assert!(
        metrics.executor_entries > signal_entry as u64,
        "the production pool did not re-enter after the signalled entry ({} entries)",
        metrics.executor_entries
    );
    assert_eq!(
        (status, stdout.as_slice()),
        (0, &b"R\nT\n"[..]),
        "signalled at entry {signal_entry} of {}",
        calls.load(Ordering::Acquire)
    );
    assert_eq!(
        terminal,
        super::super::forward::GuestTerminal::Exited(
            super::super::forward::GuestExitStatus::from_linux_code(0)
        ),
    );
}

/// What one production root run came to.
#[cfg(feature = "carrier-pool-test-control")]
#[derive(Debug, PartialEq, Eq)]
enum RootRun {
    Exited(i32),
    Refused(String),
    Unwound(String),
}

/// Run the production root driver (`execute_root`) on its own thread,
/// stopped at `fault` if one is given. The harness bounds the wait, so a
/// teardown that never finishes is a failure with a name, not a hung run.
#[cfg(feature = "carrier-pool-test-control")]
fn run_root_stopped_at(
    fault: Option<(
        super::root_driver_fault::Stage,
        super::root_driver_fault::Exit,
    )>,
) -> (
    RootRun,
    Vec<carrick_softcpu_aarch64_host::SoftRetirementStep>,
) {
    use std::sync::mpsc;
    use std::time::Duration;

    use carrick_softcpu_aarch64_host::{SoftSingleProcessConfig, take_soft_retirement_trace};

    let _ = take_soft_retirement_trace();
    let (done, outcome) = mpsc::channel();
    let driver = std::thread::spawn(move || {
        let elf = exit_42_elf();
        let mut config = SoftSingleProcessConfig::new(&elf, "/exit-42");
        let el1 = std::env::var_os("CARRICK_A64_ELF")
            .map(|path| std::fs::read(path).expect("read the production EL1 image"));
        config.el1_elf_override = el1.as_deref();
        config.max_syscalls = 128;
        let stop = super::RootDriverStop {
            armed: fault,
            ..Default::default()
        };
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // The run (and the engine it hands back) is dropped in here.
            super::execute_root(&config, stop, None.into(), None).map(|(run, _, _)| run.exit_code)
        }));
        let _ = done.send(match run {
            Ok(Ok(code)) => RootRun::Exited(code),
            Ok(Err(refused)) => RootRun::Refused(refused),
            Err(payload) => RootRun::Unwound(
                payload
                    .downcast_ref::<String>()
                    .cloned()
                    .unwrap_or_else(|| "a foreign panic".to_owned()),
            ),
        });
    });
    let run = outcome
        .recv_timeout(Duration::from_secs(120))
        .unwrap_or_else(|_| panic!("the root driver stopped at {fault:?} never came back"));
    driver.join().expect("join the root driver");
    (run, take_soft_retirement_trace())
}

/// The one order, as a dropped carrier takes it. A retired carrier takes
/// the same steps and hands its engine to the run instead of dropping it.
#[cfg(feature = "carrier-pool-test-control")]
const RETIREMENT_ORDER: [carrick_softcpu_aarch64_host::SoftRetirementStep; 7] = {
    use carrick_softcpu_aarch64_host::SoftRetirementStep as Step;
    [
        Step::Zone,
        Step::RootThread,
        Step::RootContext,
        Step::Dispatcher,
        Step::Kernel,
        Step::Aperture,
        Step::Engine,
    ]
};

/// #3839 review P0 3: a completed production run retires its carrier in the
/// one order, through `SoftSeatCarrier::retire`.
#[cfg(feature = "carrier-pool-test-control")]
#[test]
fn soft_a64_root_retires_its_carrier_in_order_after_a_completed_run() {
    let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let (run, steps) = run_root_stopped_at(None);
    assert_eq!(
        steps,
        RETIREMENT_ORDER[..6],
        "a completed run closes the zone, releases the kernel graph, then retires the aperture \
         (the run: {run:?})"
    );
    assert_eq!(run, RootRun::Exited(42));
}

/// #3839 review P0 3: every early `Err` return of the production root
/// driver retires the carrier in the one order, wherever the carrier is at
/// that point (held by the driver, unclaimed in the seat factory, on the
/// worker's seat, handed back), and leaves the host able to run the next
/// root: the carrier lease is released and nothing is stranded.
#[cfg(feature = "carrier-pool-test-control")]
#[test]
fn soft_a64_root_early_return_retires_its_carrier_in_order() {
    use super::root_driver_fault::{Exit, Stage};

    let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
    // Before the zone starts there is no zone to close. Once the driver
    // took the carrier back, it retires it (the engine goes to the run);
    // before that, the carrier is dropped where it is.
    let cases: [(Stage, &[_]); 6] = [
        (Stage::Booted, &RETIREMENT_ORDER[1..]),
        (Stage::ZoneStarted, &RETIREMENT_ORDER),
        (Stage::Supplied, &RETIREMENT_ORDER[..6]),
        (Stage::PoolRunning, &RETIREMENT_ORDER[..6]),
        (Stage::PoolStopped, &RETIREMENT_ORDER[..6]),
        (Stage::Reclaimed, &RETIREMENT_ORDER[..6]),
    ];
    for (stage, order) in cases {
        let (run, steps) = run_root_stopped_at(Some((stage, Exit::Return)));
        assert_eq!(
            steps, order,
            "retirement after an early return at {stage:?} (the run: {run:?})"
        );
        assert_eq!(
            run,
            RootRun::Refused(format!("root driver stopped at {stage:?}")),
            "the driver's own stop is the run's error"
        );
        let (next, steps) = run_root_stopped_at(None);
        assert_eq!(
            next,
            RootRun::Exited(42),
            "the next root runs after an early return at {stage:?}"
        );
        assert_eq!(steps, RETIREMENT_ORDER[..6]);
    }
}

/// #3839 review P0 3: a panic unwinding through the production root driver
/// retires the carrier in the one order too. While the pool runs, its
/// worker holds the carrier on its seat: the unwind stops and joins the
/// pool first, so the carrier is back before it is dropped.
#[cfg(feature = "carrier-pool-test-control")]
#[test]
fn soft_a64_root_unwind_retires_its_carrier_in_order() {
    use super::root_driver_fault::{Exit, Stage};

    let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let cases: [(Stage, &[_]); 6] = [
        (Stage::Booted, &RETIREMENT_ORDER[1..]),
        (Stage::ZoneStarted, &RETIREMENT_ORDER),
        (Stage::Supplied, &RETIREMENT_ORDER),
        (Stage::PoolRunning, &RETIREMENT_ORDER),
        (Stage::PoolStopped, &RETIREMENT_ORDER),
        (Stage::Reclaimed, &RETIREMENT_ORDER),
    ];
    for (stage, order) in cases {
        let (run, steps) = run_root_stopped_at(Some((stage, Exit::Unwind)));
        assert_eq!(
            steps, order,
            "retirement after an unwind at {stage:?} (the run: {run:?})"
        );
        assert_eq!(
            run,
            RootRun::Unwound(format!("root driver unwound at {stage:?}"))
        );
        let (next, steps) = run_root_stopped_at(None);
        assert_eq!(
            next,
            RootRun::Exited(42),
            "the next root runs after an unwind at {stage:?}"
        );
        assert_eq!(steps, RETIREMENT_ORDER[..6]);
    }
}

/// #3839 review P0 3, path 4: a seat hands its carrier back through a
/// poisoned return slot, and the driver takes it back through one. The
/// worker never drops the carrier itself.
#[test]
fn soft_a64_seat_returns_its_carrier_through_a_poisoned_slot() {
    let factory = SoftA64SeatFactory::new(engine());
    let seat = factory.claim(0).expect("slot 0 is the seat");
    let returned = Arc::clone(&factory.returned);
    let poisoner = std::thread::spawn(move || {
        let _held = returned.lock().expect("lock the return slot");
        std::panic::resume_unwind(Box::new("poison the return slot"));
    });
    assert!(poisoner.join().is_err());
    assert!(
        factory.returned.is_poisoned(),
        "the return slot is poisoned"
    );
    drop(seat);
    let carrier = factory
        .take_back()
        .expect("a poisoned return slot still hands the carrier back");
    assert!(carrier.engine().is_some(), "the carrier came back whole");
    assert!(
        factory.take_back().is_none(),
        "one carrier, taken back once"
    );
}

/// A supply to a factory that already holds a carrier is refused, and the
/// refused carrier stays with its owner.
#[test]
fn soft_a64_seat_factory_refuses_a_second_carrier_and_leaves_it_with_its_owner() {
    use carrick_softcpu_aarch64_host::SoftSeatCarrier;

    let factory = SoftA64SeatFactory::new(engine());
    let mut second = Some(SoftSeatCarrier::bare(engine()));
    let refused = factory.supply(&mut second).expect_err("one carrier only");
    assert!(refused.contains("already held a carrier"), "{refused}");
    assert!(second.is_some(), "the refused carrier is still its owner's");
    let empty = SoftA64SeatFactory::<carrick_softcpu_aarch64_host::HostBlockRunner>::unsupplied();
    empty
        .supply(&mut second)
        .expect("an empty factory takes it");
    assert!(second.is_none(), "the supplied carrier left its owner");
    assert!(
        empty.claim(0).is_ok(),
        "the seat claims the supplied carrier"
    );
}

/// #4141: `CarrierSeat::note_bound_cpu` on `SoftA64Seat` forwards the
/// executor's bound CPU into `SoftZone`, so slot 0 publishes that CPU for
/// `ZoneTables::queued_on_cpu`.
#[test]
fn soft_a64_seat_note_bound_cpu_updates_zone_slot_cpu() {
    use carrick_softcpu_aarch64_host::{HostBlockRunner, SoftSingleProcessConfig, boot_soft_root};

    let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let elf = nop_elf();
    let config = SoftSingleProcessConfig::new(&elf, "/soft-seat-bound-cpu");
    let executor = HostBlockRunner::new().expect("Linux arm64 block runner");
    let mut carrier = boot_soft_root(&config, executor)
        .expect("boot soft root")
        .into_carrier();
    carrier.start_zone().expect("start zone");
    let zone = carrick_el1_abi::zone_tables().expect("zone tables");
    let slot = carrier.zone_slot().expect("soft zone slot");
    assert_eq!(zone.slot(slot).bound_cpu(), Some(0));

    let factory = SoftA64SeatFactory::<HostBlockRunner>::unsupplied();
    let mut supplied = Some(carrier);
    factory.supply(&mut supplied).expect("supply carrier");
    let mut seat = factory.claim(0).expect("claim slot 0");

    seat.note_bound_cpu(Some(3));
    seat.view()
        .expect("seat view")
        .zone
        .expect("soft zone")
        .vacate_task_slot();
    assert_eq!(
        zone.slot(slot).bound_cpu(),
        Some(3),
        "SoftA64Seat::note_bound_cpu must update slot 0's published CPU"
    );

    seat.note_bound_cpu(None);
    seat.view()
        .expect("seat view")
        .zone
        .expect("soft zone")
        .vacate_task_slot();
    assert_eq!(
        zone.slot(slot).bound_cpu(),
        None,
        "SoftA64Seat::note_bound_cpu(None) must clear slot 0's published CPU"
    );

    drop(seat);
    factory
        .take_back()
        .expect("returned carrier")
        .retire()
        .expect("retire carrier");
}

/// #3901 Runtime P0-2 (production Soft A64 path): when a non-last thread's raw
/// `exit(2)` hits `KernelOperationError::TaskBusy`, `SoftA64ExitService` must:
/// 1. leave `clear_child_tid` untouched (joiner stays parked);
/// 2. keep the terminal syscall continuation intact (not discarded);
/// 3. park in `ExecutorExit::Blocked(BlockedReason::ChildState)` subscribed to
///    `reservation_epoch`;
/// 4. wake when the reservation drops, retry via `resume_pending_retry` without
///    re-entering EL0 (never reaching the `brk #0` after `svc #0`), commit
///    retirement, clear `clear_child_tid` to 0, and discard the continuation.
#[test]
fn soft_a64_busy_raw_exit_defers_clear_tid_and_continuation_until_reservation_releases() {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use carrick_guest_mem::GuestMemory as _;
    use carrick_kernel::dispatch::SyscallDispatcher;
    use carrick_kernel::kernel::objects::BlockedReason;

    use super::super::forward::SharedForwardHost;
    use super::super::{CarrierRootPoolConfig, assemble_carrier_root_pool};
    use crate::vcpu_loop::executor::tests::sibling;
    use crate::vcpu_loop::executor::{
        ExecutorBoundaryAudit, ExecutorPool, ExecutorPoolConfig, PersistentTaskBinding as _,
        TaskActivationProof,
    };

    let _host_globals = carrick_test_support::HostGlobalsLease::acquire();

    // Guest code: mov x0, #0; mov x8, #93 (SYS_exit); svc #0; brk #0
    // If a Busy raw exit discarded its continuation and re-entered EL0, the
    // guest would hit `brk #0` instead of retiring cleanly on retry.
    const MOV_X0_0: u32 = 0xd280_0000;
    const MOV_X8_93: u32 = 0xd280_0ba8;
    const SVC_0: u32 = 0xd400_0001;
    const BRK_0: u32 = 0xd420_0000;
    let elf = program_elf(&[MOV_X0_0, MOV_X8_93, SVC_0, BRK_0], &[]);

    let dispatcher = SyscallDispatcher::new();
    let root = dispatcher
        .capture_one_task_context()
        .expect("capture root context");
    let kernel = Arc::clone(root.kernel());

    let image = finalize_soft_root_image(loaded_program(&elf)).expect("seed root image");
    let mut engine = SoftAarch64Vmm::bring_up(&image, None, None).expect("soft carrier bring-up");
    let mm = root.shared().mm().id();
    engine.bind_task_snapshot_identity(mm.raw(), mm.raw());

    // Stamp a non-zero sentinel at a writable stack address and install it as
    // `root`'s `clear_child_tid`.
    let sp = Aarch64Vcpu::get_reg(engine.vcpu_mut(), Reg::Sp).expect("initial sp");
    let tid_va = (sp - 64) & !0xf;
    let sentinel = 0xdead_beef_u32.to_le_bytes();
    engine
        .write_bytes(tid_va, &sentinel)
        .expect("write clear_child_tid sentinel");
    root.thread().control_slot().set_clear_child_tid(tid_va);

    let state = MigratableTaskState {
        cpu: engine.snapshot_initial_task_state().expect("snapshot"),
        mm,
        asid_generation: mm.raw(),
    };
    let capabilities =
        carrick_softcpu_aarch64_host::soft_carrier_capabilities().expect("soft capabilities");
    let dispatcher = Arc::new(Mutex::new(dispatcher));
    let futex = Arc::new(carrick_thread::thread::FutexTable::new());
    let join_wait = futex.prepare_wait(tid_va);
    let seats = Arc::new(SoftA64SeatFactory::new(engine));
    let pool = assemble_carrier_root_pool::<SoftA64Seat, SoftA64TaskBinding>(
        &root,
        CarrierRootPoolConfig {
            seats: Arc::clone(&seats),
            cpu_count: 1,
            state: state.clone(),
            max_loaded_exits: 64,
            max_idle_exits: 64,
            #[cfg(feature = "carrier-pool-test-control")]
            loaded_pre_entry_hook: None,
            #[cfg(feature = "carrier-pool-test-control")]
            injected_death: None,
        },
        {
            let futex = Arc::clone(&futex);
            let root_ref = &root;
            move |state, _generation| SoftA64TaskBinding::new(root_ref, state, futex)
        },
        |_| {
            Ok((
                SharedForwardHost::new(Arc::clone(&dispatcher)),
                capabilities,
                Arc::default(),
                None,
            ))
        },
    )
    .expect("assemble soft A64 pool");

    // Keep a live sibling so `root`'s raw `exit` is a non-last thread exit,
    // and hold an exclusive reservation so `exit_thread` returns `TaskBusy`.
    let sibling_ctx = sibling(&kernel, &root, 39023);
    let reservation = kernel
        .prepare_exec(&sibling_ctx, None)
        .expect("hold exclusive exec reservation");

    let executors = ExecutorPool::start(
        ExecutorPoolConfig {
            bound_workers: 1,
            spare_executors: 0,
            vcpu_ceiling: 1,
            reserve: 0,
        },
        Arc::clone(&pool.scheduler),
        Arc::clone(&pool.factory),
        Arc::clone(&pool.directory),
        ExecutorBoundaryAudit,
    )
    .expect("start soft A64 executor pool");

    let start_gate = root
        .thread()
        .take_opened_start_gate(pool.generation)
        .expect("root start gate");
    let proof = TaskActivationProof::validate(
        &root,
        &state,
        pool.generation,
        pool.binding.load_identity(),
        start_gate,
    )
    .expect("root activation proof");
    pool.dormant
        .activate(&pool.scheduler, Arc::clone(root.thread()), proof)
        .expect("activate exiting thread");

    // Wait for the thread to hit `SYS_exit`, observe `TaskBusy`, and settle
    // into `Blocked(ChildState)` in the scheduler with its pending retry held.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !matches!(
        root.thread().execution_state(),
        carrick_kernel::kernel::objects::ThreadExecutionState::Blocked {
            reason: BlockedReason::ChildState,
            ..
        }
    ) {
        assert!(
            Instant::now() < deadline,
            "exiting thread never settled into Blocked(ChildState): {:?}",
            root.thread().execution_state()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        pool.binding
            .pending_thread_exit()
            .expect("pending slot")
            .is_some(),
        "Busy raw exit must retain its pending retry subscription"
    );
    assert_eq!(
        pool.factory.total_exits(),
        1,
        "thread entered EL0 once for SYS_exit and parked without spinning"
    );
    assert!(
        !futex.is_woken(&join_wait),
        "joiner waiting on clear_child_tid must NOT be woken while TaskBusy"
    );
    let saved_while_busy = pool
        .binding
        .loaded_image()
        .expect("saved image while parked");
    let GuestCpuState::Aarch64V1(saved_v1) = saved_while_busy else {
        panic!("expected Aarch64V1 state");
    };
    assert!(
        saved_v1.syscall_continuation.is_some(),
        "terminal syscall continuation must NOT be discarded while TaskBusy"
    );
    assert!(
        pool.completed.try_recv().is_err(),
        "thread must not fail or exit while reservation is held"
    );

    // Release the reservation: `reservation_epoch` advances, waking `root`.
    drop(reservation);

    let deadline = Instant::now() + Duration::from_secs(10);
    while root.task_binding().capture(root.thread().key().tid).is_ok() {
        assert!(
            Instant::now() < deadline,
            "thread never retired after reservation release: {:?}",
            root.thread().execution_state()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        futex.is_woken(&join_wait),
        "joiner waiting on clear_child_tid MUST be woken once retirement commits"
    );
    assert_eq!(
        pool.factory.total_exits(),
        1,
        "retry must retire through resume_pending_retry without re-entering EL0"
    );
    executors.shutdown().expect("shutdown executor pool");
    let carrier = seats.take_back().expect("reclaim carrier");
    let bytes = carrier
        .engine()
        .expect("reclaimed engine")
        .read_bytes(tid_va, 4)
        .expect("read cleared tid word");
    assert_eq!(
        bytes.as_slice(),
        &[0u8; 4],
        "clear_child_tid must be zeroed once retirement commits"
    );
}

/// #3901 N1 / shared IPC orchestration witness on the real Soft A64 seat:
/// a guest thread entering `SoftA64ExitService::service_syscall` via
/// `IPC_HANDBACK_NR` (`HostTrap`) completes through shared `drive_ipc_route` +
/// `settle_ipc_drive_outcome` -> `complete_forward`, preserving EL0 state
/// (`x19`/`x20`, `sp`, return PC after `svc #0`), copying the pipe payload
/// into guest memory, and exiting 42 (`6 + 36`).
#[test]
fn soft_a64_ipc_handback_route_completes_via_complete_forward_and_preserves_el0_state() {
    use std::sync::Mutex;
    use std::time::Duration;

    use carrick_el1_abi::ipc::fd::{AccessMode, Description, Fd, StatusFlags};
    use carrick_el1_abi::ipc::{
        End, IpcBacking, IpcHandback, IpcMmKey, IpcOpKind, IpcOperation, IpcUserVa, WriteProgress,
    };
    use carrick_guest_mem::GuestMemory as _;
    use carrick_kernel::dispatch::SyscallDispatcher;
    use carrick_kernel::kernel::continuation::ipc::HostIpcWait;

    use super::super::forward::{GuestExitStatus, GuestTerminal, SharedForwardHost};
    use super::super::{CarrierRootPoolConfig, assemble_carrier_root_pool};
    use crate::vcpu_loop::executor::{
        ExecutorBoundaryAudit, ExecutorPool, ExecutorPoolConfig, PersistentTaskBinding as _,
        TaskActivationProof,
    };

    let _host_globals = carrick_test_support::HostGlobalsLease::acquire();

    // Guest code (runs after the EL0 trampoline `eret`s into EL0):
    //   sub x2, sp, #16        (slot where host placed packed IpcOpToken)
    //   ldr x0, [x2]           (x0 = packed IpcOpToken)
    //   movz x8, #0x0002
    //   movk x8, #0xca88, lsl #16 (x8 = IPC_HANDBACK_NR = 0xCA88_0002)
    //   movz x19, #0x5a5
    //   movz x20, #0x5a5
    //   svc #0
    //   eor x1, x19, x20       (0 if EL0 callee-saved regs survived intact)
    //   add x0, x0, x1         (x0 == 6 from pipe read)
    //   sub x2, sp, #64        (buf_va = sp - 64)
    //   ldrb w3, [x2]          (first byte copied from pipe == 'r' = 0x72)
    //   sub w3, w3, #0x72      (0 if payload landed in buf_va)
    //   add x0, x0, x3
    //   add x0, x0, #36        (x0 == 42)
    //   movz x8, #94           (SYS_exit_group)
    //   svc #0
    const SUB_X2_SP_16: u32 = 0xd100_43e2;
    const LDR_X0_X2: u32 = 0xf940_0040;
    const MOVZ_X8_0002: u32 = 0xd280_0048;
    const MOVK_X8_CA88_LSL16: u32 = 0xf2b9_5108;
    const MOVZ_X19_5A5: u32 = 0xd280_b4b3;
    const MOVZ_X20_5A5: u32 = 0xd280_b4b4;
    const SVC_0: u32 = 0xd400_0001;
    const EOR_X1_X19_X20: u32 = 0xca14_0261;
    const ADD_X0_X0_X1: u32 = 0x8b01_0000;
    const SUB_X2_SP_64: u32 = 0xd101_03e2;
    const LDRB_W3_X2: u32 = 0x3940_0043;
    const SUB_W3_W3_R: u32 = 0x5101_c863;
    const ADD_X0_X0_X3: u32 = 0x8b03_0000;
    const ADD_X0_X0_36: u32 = 0x9100_9000;
    const MOV_X8_94: u32 = 0xd280_0bc8;
    assert_eq!(carrick_el1_abi::ipc::IPC_HANDBACK_NR, 0xCA88_0002);
    let elf = program_elf(
        &[
            SUB_X2_SP_16,
            LDR_X0_X2,
            MOVZ_X8_0002,
            MOVK_X8_CA88_LSL16,
            MOVZ_X19_5A5,
            MOVZ_X20_5A5,
            SVC_0,
            EOR_X1_X19_X20,
            ADD_X0_X0_X1,
            SUB_X2_SP_64,
            LDRB_W3_X2,
            SUB_W3_W3_R,
            ADD_X0_X0_X3,
            ADD_X0_X0_36,
            MOV_X8_94,
            SVC_0,
        ],
        &[],
    );

    let dispatcher = SyscallDispatcher::new();
    let root = dispatcher
        .capture_one_task_context()
        .expect("capture root context");
    let mm = root.shared().mm().id();

    let image = loaded_program(&elf)
        .with_el0_trampoline()
        .and_then(|img| img.with_el1_vectors_mailbox_only(carrick_mem::memory::El1IrqMode::Gic))
        .and_then(AddressSpace::with_identity_page)
        .and_then(AddressSpace::with_syscall_mailbox_arena)
        .and_then(AddressSpace::with_hvpatch_stage1_page_tables)
        .expect("seed mailbox-only root image");
    let mut engine = SoftAarch64Vmm::bring_up(&image, None, None).expect("soft carrier bring-up");
    engine.bind_task_snapshot_identity(mm.raw(), mm.raw());

    let sp = Aarch64Vcpu::get_reg(engine.vcpu_mut(), Reg::Sp).expect("initial sp");
    assert_eq!(sp & 0xf, 0, "initial SP_EL0 must be 16-byte aligned");
    let token_slot_va = sp - 16;
    let buf_va = sp - 64;

    let owner = root.kernel().ipc().expect("kernel ipc");
    struct ClearIpcWindow;
    impl Drop for ClearIpcWindow {
        fn drop(&mut self) {
            carrick_el1_abi::record_ipc_window_host(None);
        }
    }
    // SAFETY: `owner` outlives `_ipc_window` across this test.
    let window = unsafe {
        carrick_el1_abi::IpcWindow::new(
            owner.directory_ptr() as usize,
            owner.directory_len(),
            owner.pool_ptr() as usize,
            owner.pool_len(),
        )
    };
    carrick_el1_abi::record_ipc_window_host(window);
    let _ipc_window = ClearIpcWindow;

    let object = owner.create_pipe(65536).expect("create pipe");
    let region = owner.region();
    let pin = region
        .fd(HostIpcWait)
        .create_pinned(Description::new(
            IpcBacking::Pipe {
                object,
                end: End::Reader,
            }
            .encode(),
            AccessMode::ReadOnly,
            StatusFlags::default(),
        ))
        .expect("pin reader");
    let table = owner.create_table(1024, 64).expect("create table");
    region
        .fd(HostIpcWait)
        .install_pin(table, Fd(3), &pin, false)
        .expect("install pin");
    {
        let mut guard = region.lock(object, &HostIpcWait).expect("lock pipe");
        guard.provide_ring_from_stock().expect("pipe ring");
        assert_eq!(
            guard.pipe().expect("pipe").try_write(b"retain").result,
            Ok(6)
        );
    }
    let token = region
        .begin_operation(IpcOperation {
            kind: IpcOpKind::PipeRead,
            pin: pin.into_raw(),
            object: object.to_raw(),
            mm: IpcMmKey(mm.raw()),
            buf: IpcUserVa(buf_va),
            progress: WriteProgress::new(6),
            orig_x0: 3,
            nr: 63,
            handback: IpcHandback::Continue,
            ..IpcOperation::EMPTY
        })
        .expect("begin ipc op");
    let packed = token.into_raw().pack();
    carrick_guest_mem::GuestMemory::write_bytes(&mut engine, token_slot_va, &packed.to_le_bytes())
        .expect("write packed token onto guest stack");

    let state = MigratableTaskState {
        cpu: engine.snapshot_initial_task_state().expect("snapshot"),
        mm,
        asid_generation: mm.raw(),
    };
    let capabilities =
        carrick_softcpu_aarch64_host::soft_carrier_capabilities().expect("soft capabilities");
    let dispatcher = Arc::new(Mutex::new(dispatcher));
    let futex = Arc::new(carrick_thread::thread::FutexTable::new());
    let seats = Arc::new(SoftA64SeatFactory::new(engine));
    let pool = assemble_carrier_root_pool::<SoftA64Seat, SoftA64TaskBinding>(
        &root,
        CarrierRootPoolConfig {
            seats: Arc::clone(&seats),
            cpu_count: 1,
            state: state.clone(),
            max_loaded_exits: 64,
            max_idle_exits: 64,
            #[cfg(feature = "carrier-pool-test-control")]
            loaded_pre_entry_hook: None,
            #[cfg(feature = "carrier-pool-test-control")]
            injected_death: None,
        },
        {
            let futex = Arc::clone(&futex);
            let root_ref = &root;
            move |state, _generation| SoftA64TaskBinding::new(root_ref, state, futex)
        },
        |_| {
            Ok((
                SharedForwardHost::new(Arc::clone(&dispatcher)),
                capabilities,
                Arc::default(),
                None,
            ))
        },
    )
    .expect("assemble soft A64 pool");

    let executors = ExecutorPool::start(
        ExecutorPoolConfig {
            bound_workers: 1,
            spare_executors: 0,
            vcpu_ceiling: 1,
            reserve: 0,
        },
        Arc::clone(&pool.scheduler),
        Arc::clone(&pool.factory),
        Arc::clone(&pool.directory),
        ExecutorBoundaryAudit,
    )
    .expect("start soft A64 executor pool");

    let start_gate = root
        .thread()
        .take_opened_start_gate(pool.generation)
        .expect("root start gate");
    let proof = TaskActivationProof::validate(
        &root,
        &state,
        pool.generation,
        pool.binding.load_identity(),
        start_gate,
    )
    .expect("root activation proof");
    pool.dormant
        .activate(&pool.scheduler, Arc::clone(root.thread()), proof)
        .expect("activate root");

    let settled = pool
        .completed
        .recv_timeout(Duration::from_secs(10))
        .expect("run settled")
        .expect("run succeeded");
    assert_eq!(
        settled,
        GuestTerminal::Exited(GuestExitStatus::from_linux_code(42)),
        "IPC_HANDBACK_NR must complete via complete_forward preserving EL0 state"
    );
    executors.shutdown().expect("shutdown executor pool");
    let carrier = seats.take_back().expect("reclaim carrier");
    let bytes = carrier
        .engine()
        .expect("reclaimed engine")
        .read_bytes(buf_va, 6)
        .expect("read pipe bytes");
    assert_eq!(bytes.as_slice(), b"retain");
}

/// What one `NativeFatal` owner cancel left behind: the settled exit (or
/// its refusal), the seat's idle park, the native ingress queue, the host
/// bridge and the loaded CPU's PC and PSTATE before and after.
struct NativeCancelObserved {
    settled: Result<String, String>,
    idle_parked: bool,
    ingress: Option<i32>,
    bridge: Option<i32>,
    pc: (u64, u64),
    pstate: (u64, u64),
}

/// The CPU's (PC, PSTATE) on `seat`.
fn pc_pstate(seat: &mut SoftA64Seat) -> (u64, u64) {
    let vcpu = seat.engine_mut().expect("the seat engine").vcpu_mut();
    (
        Aarch64Vcpu::get_reg(vcpu, Reg::Pc).expect("pc"),
        Aarch64Vcpu::get_reg(vcpu, Reg::Pstate).expect("pstate"),
    )
}

/// Drive one `OwnerWaitCancellation::NativeFatal` IPC owner-wait cancel
/// through the production soft A64 settlement
/// (`SoftA64ExitService::settle_ipc_drive_outcome`, the arm the shared
/// `drive_ipc_route` result reaches) for a native signal owner loaded on a
/// claimed seat, with the EL1 signal-ingress queue published and a SIGKILL
/// pending on the host bridge. `cancelled` names the task the cancel is for
/// (`None`: the loaded one); `frame` is the forward the settlement carries;
/// `stopped_pstate` (`None`: EL0t, the frame an IPC owner wait stops in) is
/// the PSTATE the CPU stopped in.
fn native_owner_cancel(
    pid: i32,
    origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    frame: Option<SoftA64ForwardFrame>,
    cancelled: Option<super::SoftA64Task>,
    stopped_pstate: Option<u64>,
    test_name: &'static str,
) -> NativeCancelObserved {
    use std::sync::Mutex;

    use carrick_kernel::dispatch::SyscallDispatcher;
    use carrick_kernel::kernel::continuation::OwnerWaitCancellation;

    use super::super::Lane;
    use super::super::forward::SharedForwardHost;
    use crate::vcpu_loop::executor::{ExecutionLeaseAuthoritySlot, ExecutorSubmissionContext};
    use crate::vcpu_loop::zone::IpcDriveOutcome;

    let signal_guard =
        crate::vcpu_loop::signal_ingress_producer::HostSignalBridgeGuard::acquire(test_name);
    let mut region = carrick_test_support::TestEl1Region::zeroed();
    // SAFETY: TestEl1Region provides ABI alignment and exclusively owns the
    // reservation until the guard withdraws the pointer.
    unsafe {
        let ptr = region
            .as_mut_ptr()
            .add(carrick_el1_abi::EL1_SIGNAL_INGRESS_OFFSET as usize)
            .cast::<carrick_el1_abi::SharedSignalIngressQueue>();
        carrick_el1_abi::SharedSignalIngressQueue::initialize_at(ptr);
    }
    let _published = signal_guard.lease().publish_el1_region(region.as_ptr());

    let Bound {
        seat,
        context,
        lease,
        state,
        binding,
    } = bound(pid);
    // A native signal owner: its control names its zone record and commits
    // native signal ownership, as EL1 registration does.
    let control = context.thread().control_slot();
    control.bind_zone_record(carrick_sched_core::RecordRef {
        id: carrick_sched_core::RecordId::from_raw(4).expect("record id"),
        incarnation: 9,
    });
    let custody =
        carrick_core::lifecycle::MemberControlCustody::retain(control).expect("retain control");
    custody.commit_registration();
    custody.commit_native_signal_owner();

    let scheduler = Arc::new(carrick_kernel::kernel::Scheduler::new(Arc::clone(
        context.kernel(),
    )));
    let (completed, _completions) = std::sync::mpsc::channel();
    let mut lane = Lane::<SoftA64Seat, SoftA64TaskBinding> {
        seat,
        idle_kick: <SoftA64Cpu>::for_current_thread_kick(),
        idle_armed: None,
        completed,
        loaded_exits: Arc::default(),
        idle_exits: Arc::default(),
        total_exits: Arc::default(),
        max_loaded_exits: 1,
        max_idle_exits: 1,
        scheduler: Arc::clone(&scheduler),
        binding: None,
        task: None,
        loaded_generation: None,
        completion_sent: false,
        #[cfg(feature = "carrier-pool-test-control")]
        loaded_pre_entry_hook: None,
        #[cfg(feature = "carrier-pool-test-control")]
        injected_death: None,
    };
    binding
        .load_image(lane.seat_mut(), &lease, &state)
        .expect("load the task");
    let task = cancelled.unwrap_or_else(|| binding.task());
    lane.seat_mut().idle_parked = true;
    // The loaded image's initial frame is the EL1 trampoline's; an owner
    // wait stops the task at an EL0 boundary.
    lane.seat_mut()
        .engine_mut()
        .expect("the seat engine")
        .vcpu_mut()
        .set_reg(Reg::Pstate, stopped_pstate.unwrap_or(0))
        .expect("stamp PSTATE");

    let dispatcher = Arc::new(Mutex::new(SyscallDispatcher::new()));
    let capabilities =
        carrick_softcpu_aarch64_host::soft_carrier_capabilities().expect("soft capabilities");
    let host_signal = Arc::clone(&dispatcher.lock().expect("dispatcher").host_signal);
    let mut service = <super::SoftA64ExitService as super::super::IsaExitService<
        SoftA64Seat,
        SoftA64TaskBinding,
    >>::create(&(
        SharedForwardHost::new(dispatcher),
        capabilities,
        Arc::default(),
        None,
    ));
    assert!(
        carrick_el1_abi::signal_ingress_host()
            .expect("the published ingress queue")
            .take()
            .is_none(),
        "the ingress queue starts empty"
    );
    signal_guard.publish_process_signal(carrick_abi::LINUX_SIGKILL);

    let before = pc_pstate(lane.seat_mut());
    let reject = |_: Arc<carrick_kernel::kernel::Thread>,
                  _: carrick_kernel::kernel::objects::ExecutionGeneration|
     -> Result<(), carrick_hal::TrapError> {
        unreachable!("a native owner cancel publishes no descendant")
    };
    let mut submission = ExecutorSubmissionContext {
        scheduler: &scheduler,
        registration: None,
        publish_test_descendant: &reject,
        current: None,
        authority: ExecutionLeaseAuthoritySlot::new(None),
        exec_replacement: None,
    };
    let settled = service
        .settle_ipc_drive_outcome(
            &mut lane,
            &binding,
            task,
            &context,
            frame,
            IpcDriveOutcome::Cancelled {
                cancellation: OwnerWaitCancellation::NativeFatal,
                origin,
            },
            &mut submission,
        )
        .map(|exit| format!("{exit:?}"))
        .map_err(|error| error.to_string());
    let after = pc_pstate(lane.seat_mut());
    let ingress = carrick_el1_abi::signal_ingress_host()
        .expect("the published ingress queue")
        .take()
        .map(|event| event.signal().number());
    let bridge = host_signal
        .take_pending_event_for(0)
        .map(|event| event.signum);
    NativeCancelObserved {
        settled,
        idle_parked: lane.seat().idle_parked,
        ingress,
        bridge,
        pc: (before.0, after.0),
        pstate: (before.1, after.1),
    }
}

/// A refused cancel moved nothing: the idle park, the ingress queue, the
/// SIGKILL still pending on the host bridge, and the loaded CPU's PC and
/// PSTATE are as they were.
fn assert_refused_unchanged(observed: &NativeCancelObserved, reason: &str) {
    let refused = observed
        .settled
        .as_ref()
        .expect_err("a refused native owner cancel settled");
    assert!(refused.contains(reason), "{refused}");
    assert!(observed.idle_parked, "a refused cancel left the idle park");
    assert_eq!(observed.ingress, None, "a refused cancel published ingress");
    assert_eq!(
        observed.bridge,
        Some(carrick_abi::LINUX_SIGKILL),
        "a refused cancel drained the host bridge"
    );
    assert_eq!(observed.pc.0, observed.pc.1, "a refused cancel moved PC");
    assert_eq!(
        observed.pstate.0, observed.pstate.1,
        "a refused cancel moved PSTATE"
    );
}

/// #3918: a `HostEl0` NativeFatal owner-wait cancel transfers to native
/// custody through the shared `transfer_native_fatal`, never a thread exit
/// with a fabricated status 0: the bridge's pending SIGKILL is in the native
/// ingress queue, the engine entered the native owner cancel at EL1h, and
/// the seat left its idle park.
#[test]
fn soft_a64_native_fatal_owner_cancel_transfers_to_native_custody() {
    let observed = native_owner_cancel(
        3918,
        carrick_hal::threaded::NativeOwnerWaitOrigin::HostEl0,
        None,
        None,
        None,
        "soft_a64_native_fatal_owner_cancel_transfers_to_native_custody",
    );
    assert_eq!(
        observed.settled.as_deref(),
        Ok("Syscall"),
        "a NativeFatal cancel must re-enter the task, not exit it"
    );
    assert_eq!(
        observed.ingress,
        Some(carrick_abi::LINUX_SIGKILL),
        "the pending host SIGKILL must reach native ingress before the cancel"
    );
    assert_eq!(observed.bridge, None, "the bridge still held the SIGKILL");
    assert!(!observed.idle_parked, "the transfer kept the idle park");
    assert_eq!(
        observed.pstate.1, 0x3c5,
        "the cancel must enter EL1h with DAIF masked"
    );
    assert_eq!(
        observed.pc.1,
        carrick_mem::memory::native_owner_cancel_entry(),
        "the cancel must enter the native owner cancel"
    );
}

/// A cancel for a task the seat does not hold is refused before anything
/// moves.
#[test]
fn soft_a64_native_fatal_owner_cancel_refuses_a_task_it_does_not_hold() {
    let Bound {
        binding: foreign, ..
    } = bound(3929);
    let observed = native_owner_cancel(
        3919,
        carrick_hal::threaded::NativeOwnerWaitOrigin::HostEl0,
        None,
        Some(foreign.task()),
        None,
        "soft_a64_native_fatal_owner_cancel_refuses_a_task_it_does_not_hold",
    );
    assert_refused_unchanged(&observed, "refused a native owner cancel");
}

/// A trap-origin cancel without its forward frame is refused.
#[test]
fn soft_a64_native_fatal_owner_cancel_refuses_a_host_trap_without_its_frame() {
    let observed = native_owner_cancel(
        3920,
        carrick_hal::threaded::NativeOwnerWaitOrigin::HostTrap,
        None,
        None,
        None,
        "soft_a64_native_fatal_owner_cancel_refuses_a_host_trap_without_its_frame",
    );
    assert_refused_unchanged(&observed, "lost its forward frame");
}

/// A trap-origin cancel whose frame is not the engine's pending syscall is
/// refused.
#[test]
fn soft_a64_native_fatal_owner_cancel_refuses_a_host_trap_frame_that_is_not_pending() {
    let observed = native_owner_cancel(
        3921,
        carrick_hal::threaded::NativeOwnerWaitOrigin::HostTrap,
        Some(SoftA64ForwardFrame { number: 0xdd }),
        None,
        None,
        "soft_a64_native_fatal_owner_cancel_refuses_a_host_trap_frame_that_is_not_pending",
    );
    assert_refused_unchanged(&observed, "not the engine's pending");
}

/// The origin is immutable in the other direction too: an EL0-origin cancel
/// that carries a forward frame is refused, as HVF refuses a changed
/// completion origin.
#[test]
fn soft_a64_native_fatal_owner_cancel_refuses_a_host_el0_cancel_naming_a_forward() {
    let observed = native_owner_cancel(
        3922,
        carrick_hal::threaded::NativeOwnerWaitOrigin::HostEl0,
        Some(SoftA64ForwardFrame { number: 0xdd }),
        None,
        None,
        "soft_a64_native_fatal_owner_cancel_refuses_a_host_el0_cancel_naming_a_forward",
    );
    assert_refused_unchanged(&observed, "HostEl0 native owner cancel names forward");
}

/// A transfer the engine refuses (the CPU did not stop in an EL0 frame, so
/// the native owner cancel has no frame to enter from) keeps the seat's idle
/// park and the CPU's PC and PSTATE: the park is left only after the shared
/// transfer succeeded.
#[test]
fn soft_a64_native_fatal_owner_cancel_keeps_the_idle_park_when_the_engine_refuses() {
    const EL1H: u64 = 0x3c5;
    let observed = native_owner_cancel(
        3923,
        carrick_hal::threaded::NativeOwnerWaitOrigin::HostEl0,
        None,
        None,
        Some(EL1H),
        "soft_a64_native_fatal_owner_cancel_keeps_the_idle_park_when_the_engine_refuses",
    );
    let refused = observed
        .settled
        .as_ref()
        .expect_err("an engine-refused native owner cancel settled");
    assert!(refused.contains("requires an EL0 frame"), "{refused}");
    assert!(
        observed.idle_parked,
        "an engine-refused transfer left the idle park"
    );
    assert_eq!(observed.pc.0, observed.pc.1, "a refused cancel moved PC");
    assert_eq!(
        observed.pstate,
        (EL1H, EL1H),
        "a refused cancel moved PSTATE"
    );
    // The bridge's SIGKILL was already handed to native ingress, which owns
    // it from here: the publish is a one-way custody move, not a rollback
    // point, and the signal is in exactly one place.
    assert_eq!(observed.ingress, Some(carrick_abi::LINUX_SIGKILL));
    assert_eq!(observed.bridge, None);
}

/// #4174: Soft A64 unified syscall settlement (`settle_syscall_decision` +
/// `resume_pending_retry` -> `resume_owner_physical`) handles
/// `OwnerPhysicalWait`, `SharedFutexWake`, and `OwnerCancelled` on the
/// production Soft A64 seat without routing non-blocking outcomes into
/// `block_on_continuation`.
#[test]
fn soft_a64_settle_syscall_decision_handles_physical_wait_shared_futex_and_carrier_cancel() {
    use super::super::forward::{
        ForwardDecision, ForwardRequest, SharedForwardHost, SharedFutexForward,
    };
    use super::{SoftA64ForwardFrame, SoftA64NoReadiness};
    use crate::vcpu_loop::executor::{
        ExecutionLeaseAuthoritySlot, ExecutorExit, ExecutorSubmissionContext,
    };
    use carrick_guest_mem::{HostVa, OwnedMemoryWait, PhysicalMemoryWait, SharedFutexLocation};
    use carrick_hal::threaded::GuestCpuState;
    use carrick_kernel::dispatch::{
        DispatchContention, OwnerMemoryAction, OwnerReadProgress, SharedFutexTarget,
        SyscallDispatcher, SyscallRequest,
    };
    use carrick_kernel::kernel::continuation::OwnerWaitCancellation;
    use carrick_softcpu_aarch64_host::SoftA64Kick;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    fn with_pending_syscall(
        mut state: MigratableTaskState,
        resume_pc: u64,
        nr: u64,
    ) -> MigratableTaskState {
        let GuestCpuState::Aarch64V1(v1) = state.cpu else {
            panic!("expected Aarch64V1 state");
        };
        let mut updated = (*v1).clone();
        updated.pending_resume_pc = Some(resume_pc);
        updated.last_syscall_nr = Some(nr);
        updated.syscall_continuation = Some(carrick_hal::threaded::Aarch64SyscallContinuationV1 {
            sequence: 1,
            state: carrick_aarch64::mailbox::MailboxState::RequestReady.raw(),
            trap_kind: 1,
            response_action: 0,
            flags: 0,
            native_nr: nr,
            args: [0; 6],
            x8: nr,
            resume_pc,
            spsr: 0,
            fp: 0,
            lr: 0,
            sp: 0,
            esr: 0x5600_0000,
            return_value: 0,
            resume_x16: 0,
            resume_x17: 0,
        });
        state.cpu = GuestCpuState::from_aarch64_v1(updated);
        state
    }

    fn completed_syscall_return(binding: &SoftA64TaskBinding, seat: &mut SoftA64Seat) -> u64 {
        let (saved, ()) = binding
            .save_image(seat, binding.task())
            .expect("save image");
        let GuestCpuState::Aarch64V1(v1) = saved else {
            panic!("expected Aarch64V1 state");
        };
        if let Some(cont) = v1.syscall_continuation {
            assert_eq!(
                cont.state,
                carrick_aarch64::mailbox::MailboxState::ResponseReady.raw(),
                "completed forward must transition mailbox slot to ResponseReady"
            );
            cont.return_value
        } else {
            Aarch64Vcpu::get_reg(seat.engine_mut().expect("engine").vcpu_mut(), Reg::X(0))
                .expect("read X0")
        }
    }

    struct GatePhysicalWait {
        ready: Arc<AtomicBool>,
        waker: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    }
    impl std::fmt::Debug for GatePhysicalWait {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("GatePhysicalWait")
                .field("ready", &self.ready.load(Ordering::Acquire))
                .finish()
        }
    }
    impl PhysicalMemoryWait for GatePhysicalWait {
        fn is_ready(&self) -> bool {
            self.ready.load(Ordering::Acquire)
        }
        fn enroll(
            &self,
            wake: Arc<dyn Fn() + Send + Sync>,
        ) -> (Box<dyn std::fmt::Debug + Send + Sync>, bool) {
            let ready = self.ready.load(Ordering::Acquire);
            *self.waker.lock().expect("waker") = Some(wake);
            (Box::new(()), ready)
        }
    }

    // 1. OwnerPhysicalWait parks in PendingOwnerPhysical (Blocked(HostWait)),
    //    then resumes through `resume_pending_retry` -> `resume_owner_physical`
    //    and completes the stopped forward frame with the syscall's return
    //    value (`getpid` > 0).
    {
        let Bound {
            seat,
            context,
            lease,
            state,
            binding,
        } = bound(41741);
        let scheduler = Arc::new(carrick_kernel::kernel::Scheduler::new(Arc::clone(
            context.kernel(),
        )));
        let (completed, _rx) = std::sync::mpsc::channel();
        let mut lane = super::super::Lane {
            seat,
            idle_kick: SoftA64Kick::default(),
            idle_armed: None,
            completed,
            loaded_exits: Arc::default(),
            idle_exits: Arc::default(),
            total_exits: Arc::default(),
            max_loaded_exits: 4,
            max_idle_exits: 4,
            scheduler: Arc::clone(&scheduler),
            binding: Some(Arc::clone(&binding)),
            task: Some(binding.task()),
            loaded_generation: Some(lease.generation()),
            completion_sent: false,
            #[cfg(feature = "carrier-pool-test-control")]
            loaded_pre_entry_hook: None,
            #[cfg(feature = "carrier-pool-test-control")]
            injected_death: None,
        };
        let getpid_nr = carrick_abi::syscall::nr::GETPID.raw();
        let state = with_pending_syscall(state, 0x40_0004, getpid_nr);
        binding
            .load_image(lane.seat_mut(), &lease, &state)
            .expect("load task");
        let dispatcher = Arc::new(Mutex::new(SyscallDispatcher::new()));
        let capabilities =
            carrick_softcpu_aarch64_host::soft_carrier_capabilities().expect("soft capabilities");
        let mut service = <super::SoftA64ExitService as super::super::IsaExitService<
            SoftA64Seat,
            SoftA64TaskBinding,
        >>::create(&(
            SharedForwardHost::new(dispatcher),
            capabilities,
            Arc::default(),
            None,
        ));
        let reject = |_: Arc<carrick_kernel::kernel::Thread>,
                      _: carrick_kernel::kernel::objects::ExecutionGeneration|
         -> Result<(), carrick_hal::TrapError> { unreachable!() };
        let mut submission = ExecutorSubmissionContext {
            scheduler: &scheduler,
            registration: None,
            publish_test_descendant: &reject,
            current: None,
            authority: ExecutionLeaseAuthoritySlot::new(Some(lease)),
            exec_replacement: None,
        };
        let ready = Arc::new(AtomicBool::new(false));
        let gate = Arc::new(GatePhysicalWait {
            ready: Arc::clone(&ready),
            waker: Mutex::new(None),
        });
        let req = SyscallRequest::new(
            getpid_nr,
            carrick_observability::compat::SyscallArgs([0; 6]),
        );
        let parked = service
            .settle_syscall_decision(
                &mut lane,
                &binding,
                binding.task(),
                &context,
                SoftA64ForwardFrame { number: getpid_nr },
                req,
                ForwardDecision::Contention(
                    ForwardRequest::<SoftA64NoReadiness>::Syscall(req),
                    Box::new(DispatchContention::OwnerMemory(
                        OwnerMemoryAction::PhysicalWait {
                            wait: OwnedMemoryWait(gate),
                            committed: 0,
                        },
                    )),
                ),
                OwnerReadProgress::new(),
                &mut submission,
            )
            .expect("OwnerPhysicalWait must park cleanly");
        assert!(matches!(
            parked,
            ExecutorExit::Blocked(carrick_kernel::kernel::objects::BlockedReason::HostWait)
        ));
        assert!(
            binding.pending_owner_physical().expect("slot").is_some(),
            "OwnerPhysicalWait must install PendingOwnerPhysical"
        );
        ready.store(true, Ordering::Release);
        let resumed = <super::SoftA64ExitService as super::super::IsaExitService<
            SoftA64Seat,
            SoftA64TaskBinding,
        >>::resume_pending_retry(
            &mut service,
            &mut lane,
            &binding,
            binding.task(),
            &mut submission,
        )
        .expect("resume_pending_retry must succeed")
        .expect("PendingOwnerPhysical must be consumed");
        assert!(matches!(resumed, ExecutorExit::Syscall));
        let retval = completed_syscall_return(&binding, lane.seat_mut());
        assert_eq!(
            retval,
            context.task().key().id.raw() as u64,
            "resumed getpid must complete with the task's pid"
        );
    }

    // 2. SharedFutexWake settles immediately through serve_shared_futex,
    //    waking a real parked shared waiter and writing count == 1 into X0.
    {
        let Bound {
            seat,
            context,
            lease,
            state,
            binding,
        } = bound(41742);
        let scheduler = Arc::new(carrick_kernel::kernel::Scheduler::new(Arc::clone(
            context.kernel(),
        )));
        let (completed, _rx) = std::sync::mpsc::channel();
        let mut lane = super::super::Lane {
            seat,
            idle_kick: SoftA64Kick::default(),
            idle_armed: None,
            completed,
            loaded_exits: Arc::default(),
            idle_exits: Arc::default(),
            total_exits: Arc::default(),
            max_loaded_exits: 4,
            max_idle_exits: 4,
            scheduler: Arc::clone(&scheduler),
            binding: Some(Arc::clone(&binding)),
            task: Some(binding.task()),
            loaded_generation: Some(lease.generation()),
            completion_sent: false,
            #[cfg(feature = "carrier-pool-test-control")]
            loaded_pre_entry_hook: None,
            #[cfg(feature = "carrier-pool-test-control")]
            injected_death: None,
        };
        let futex_nr = carrick_abi::syscall::nr::FUTEX.raw();
        let state = with_pending_syscall(state, 0x40_0008, futex_nr);
        binding
            .load_image(lane.seat_mut(), &lease, &state)
            .expect("load task");
        let dispatcher = Arc::new(Mutex::new(SyscallDispatcher::new()));
        let word = Box::new(AtomicU32::new(1));
        let word_addr = word.as_ref() as *const AtomicU32 as usize;
        let loc = SharedFutexLocation::Direct {
            word: HostVa::new(word_addr),
            waiter_key: word_addr,
        };
        let key = carrick_thread::platform_futex::carrier_shared_futex_key(loc);
        let shared = dispatcher.lock().expect("dispatcher").shared_futex();
        let prepared = shared.table().prepare_wait(key);
        assert!(!shared.table().is_woken(&prepared));
        let capabilities =
            carrick_softcpu_aarch64_host::soft_carrier_capabilities().expect("soft capabilities");
        let mut service = <super::SoftA64ExitService as super::super::IsaExitService<
            SoftA64Seat,
            SoftA64TaskBinding,
        >>::create(&(
            SharedForwardHost::new(dispatcher),
            capabilities,
            Arc::default(),
            None,
        ));
        let reject = |_: Arc<carrick_kernel::kernel::Thread>,
                      _: carrick_kernel::kernel::objects::ExecutionGeneration|
         -> Result<(), carrick_hal::TrapError> { unreachable!() };
        let mut submission = ExecutorSubmissionContext {
            scheduler: &scheduler,
            registration: None,
            publish_test_descendant: &reject,
            current: None,
            authority: ExecutionLeaseAuthoritySlot::new(Some(lease)),
            exec_replacement: None,
        };
        let req = SyscallRequest::new(futex_nr, carrick_observability::compat::SyscallArgs([0; 6]));
        let exit = service
            .settle_syscall_decision(
                &mut lane,
                &binding,
                binding.task(),
                &context,
                SoftA64ForwardFrame { number: futex_nr },
                req,
                ForwardDecision::SharedFutex(SharedFutexForward::Wake {
                    target: SharedFutexTarget::new(loc, word_addr),
                    count: 1,
                }),
                OwnerReadProgress::new(),
                &mut submission,
            )
            .expect("SharedFutexWake must complete");
        assert!(shared.table().is_woken(&prepared));
        drop(word);
        assert!(matches!(exit, ExecutorExit::Syscall));
        let retval = completed_syscall_return(&binding, lane.seat_mut());
        assert_eq!(
            retval, 1,
            "SharedFutexWake must complete with woken count 1"
        );
    }

    // 3. OwnerCancelled(Carrier) discards the pending syscall continuation and
    //    publishes GuestTerminal::Signaled(SIGKILL) cleanly.
    {
        let Bound {
            seat,
            context,
            lease,
            state,
            binding,
        } = bound(41743);
        let scheduler = Arc::new(carrick_kernel::kernel::Scheduler::new(Arc::clone(
            context.kernel(),
        )));
        let (completed, rx) = std::sync::mpsc::channel();
        let mut lane = super::super::Lane {
            seat,
            idle_kick: SoftA64Kick::default(),
            idle_armed: None,
            completed,
            loaded_exits: Arc::default(),
            idle_exits: Arc::default(),
            total_exits: Arc::default(),
            max_loaded_exits: 4,
            max_idle_exits: 4,
            scheduler: Arc::clone(&scheduler),
            binding: Some(Arc::clone(&binding)),
            task: Some(binding.task()),
            loaded_generation: Some(lease.generation()),
            completion_sent: false,
            #[cfg(feature = "carrier-pool-test-control")]
            loaded_pre_entry_hook: None,
            #[cfg(feature = "carrier-pool-test-control")]
            injected_death: None,
        };
        let getpid_nr = carrick_abi::syscall::nr::GETPID.raw();
        let state = with_pending_syscall(state, 0x40_000c, getpid_nr);
        binding
            .load_image(lane.seat_mut(), &lease, &state)
            .expect("load task");
        let dispatcher = Arc::new(Mutex::new(SyscallDispatcher::new()));
        let capabilities =
            carrick_softcpu_aarch64_host::soft_carrier_capabilities().expect("soft capabilities");
        let mut service = <super::SoftA64ExitService as super::super::IsaExitService<
            SoftA64Seat,
            SoftA64TaskBinding,
        >>::create(&(
            SharedForwardHost::new(dispatcher),
            capabilities,
            Arc::default(),
            None,
        ));
        let reject = |_: Arc<carrick_kernel::kernel::Thread>,
                      _: carrick_kernel::kernel::objects::ExecutionGeneration|
         -> Result<(), carrick_hal::TrapError> { unreachable!() };
        let mut submission = ExecutorSubmissionContext {
            scheduler: &scheduler,
            registration: None,
            publish_test_descendant: &reject,
            current: None,
            authority: ExecutionLeaseAuthoritySlot::new(Some(lease)),
            exec_replacement: None,
        };
        let req = SyscallRequest::new(
            getpid_nr,
            carrick_observability::compat::SyscallArgs([0; 6]),
        );
        let exit = service
            .settle_syscall_decision(
                &mut lane,
                &binding,
                binding.task(),
                &context,
                SoftA64ForwardFrame { number: getpid_nr },
                req,
                ForwardDecision::OwnerCancelled(OwnerWaitCancellation::Carrier),
                OwnerReadProgress::new(),
                &mut submission,
            )
            .expect("OwnerCancelled(Carrier) must settle");
        assert!(matches!(exit, ExecutorExit::Exited));
        let terminal = rx
            .try_recv()
            .expect("published terminal")
            .expect("terminal");
        assert_eq!(
            terminal,
            super::GuestTerminal::Signaled(
                super::GuestDeathSignal::from_linux(carrick_abi::LINUX_SIGKILL).expect("SIGKILL")
            )
        );
    }
}

/// Observes the first launch granted more than [`LONG_LAUNCH`] steps and its
/// native return. This distinguishes an early return from the long launch
/// from a kick served between launches. All execution uses [`HostBlockRunner`].
#[cfg(feature = "carrier-pool-test-control")]
struct LongLaunchFlag {
    inner: HostBlockRunner,
    started: Arc<parking_lot::Mutex<Option<std::sync::mpsc::Sender<()>>>>,
    returned_short: Arc<std::sync::OnceLock<bool>>,
}

#[cfg(feature = "carrier-pool-test-control")]
const LONG_LAUNCH: u64 = 1 << 32;

#[cfg(feature = "carrier-pool-test-control")]
impl carrick_softcpu_aarch64::dispatch::ExecuteBlock for LongLaunchFlag {
    type Error = carrick_softcpu_aarch64_host::HostError;
    type Code = carrick_softcpu_aarch64_host::HostCode;

    fn retain_blocks(&self) -> bool {
        self.inner.retain_blocks()
    }

    fn retain_stage1(&self) -> bool {
        self.inner.retain_stage1()
    }

    fn inline_memory(&self) -> bool {
        self.inner.inline_memory()
    }

    fn execute_with_memory(
        &mut self,
        block: &carrick_softcpu_aarch64::translate::TranslatedBlock,
        code: &Self::Code,
        cpu: &mut carrick_softcpu_aarch64::state::CpuState,
        memory: carrick_softcpu_aarch64::dispatch::BlockMemory<'_>,
    ) -> Result<usize, Self::Error> {
        self.inner.execute_with_memory(block, code, cpu, memory)
    }

    fn chain_blocks(&self) -> bool {
        self.inner.chain_blocks()
    }

    fn select_chain_slot(&mut self, slot: usize) {
        self.inner.select_chain_slot(slot);
    }

    fn unlink_slot(&mut self, slot: usize) -> bool {
        self.inner.unlink_slot(slot)
    }

    fn link_block(
        &mut self,
        resident: &Arc<carrick_softcpu_aarch64::dispatch::ResidentBlock<Self::Code>>,
    ) -> bool {
        self.inner.link_block(resident)
    }

    fn unlink(&mut self, frame: Option<carrick_guest_arch::FrameGpa>) -> bool {
        self.inner.unlink(frame)
    }

    fn execute_chain(
        &mut self,
        block: &carrick_softcpu_aarch64::translate::TranslatedBlock,
        code: &Self::Code,
        cpu: &mut carrick_softcpu_aarch64::state::CpuState,
        memory: carrick_softcpu_aarch64::dispatch::BlockMemory<'_>,
        budget: carrick_softcpu_aarch64::dispatch::ChainBudget<'_>,
    ) -> Result<carrick_softcpu_aarch64::dispatch::ChainExit<Self::Code>, Self::Error> {
        let steps = budget.steps;
        if steps <= LONG_LAUNCH {
            return self.inner.execute_chain(block, code, cpu, memory, budget);
        }
        if let Some(started) = self.started.lock().take() {
            // If the observer timed out, deadline_triggered will be false.
            let _ = started.send(());
        }
        let result = self.inner.execute_chain(block, code, cpu, memory, budget)?;
        let _ = self
            .returned_short
            .set(!result.table_miss && result.preceding_blocks + 1 < steps);
        Ok(result)
    }

    fn prepare(
        &mut self,
        block: &carrick_softcpu_aarch64::translate::TranslatedBlock,
    ) -> Result<Self::Code, Self::Error> {
        self.inner.prepare(block)
    }

    fn execute(
        &mut self,
        block: &carrick_softcpu_aarch64::translate::TranslatedBlock,
        code: &Self::Code,
        cpu: &mut carrick_softcpu_aarch64::state::CpuState,
    ) -> Result<usize, Self::Error> {
        self.inner.execute(block, code, cpu)
    }
}

#[cfg(feature = "carrier-pool-test-control")]
impl carrick_softcpu_aarch64_host::SpawnExecutor for LongLaunchFlag {
    type Spawner = <HostBlockRunner as carrick_softcpu_aarch64_host::SpawnExecutor>::Spawner;

    fn spawner(&self) -> Self::Spawner {
        self.inner.spawner()
    }

    /// Only the seat under test reports its launch to the witness.
    fn spawn(spawner: &Self::Spawner) -> Result<Self, Self::Error> {
        Ok(Self {
            inner: HostBlockRunner::spawn(spawner)?,
            started: Arc::default(),
            returned_short: Arc::default(),
        })
    }
}

/// #4184 review P0: the production preemption sender bounds a long
/// closed-monitor native chain at its next link.
///
/// A real [`PreemptionDriver`](crate::vcpu_loop::executor::preemption::PreemptionDriver)
/// thread delivers a fairness deadline (`Scheduler::deliver_preemption`) to
/// the executor's `WorkerKick`. That kick's published `ExactHardwareKick` is
/// the lane's `SoftA64Kick`, armed onto a real soft seat (`SoftRunSeat::kick`
/// sets its `RunControl::KICK`). The seat is running its loaded task's
/// closed-monitor `add; b` loop on the native JIT, inside one launch granted
/// the rest of a 2^33-block run budget. The kick must end that launch at its
/// next link, through the per-link `KICK` poll in `chain_tail`. Without that
/// poll nothing ends the launch before the budget, so the run spends it.
///
/// The scheduler's resident task and the seat's loaded task use the same
/// execution lease.
#[cfg(feature = "carrier-pool-test-control")]
#[test]
fn production_preemption_kick_ends_a_closed_monitor_native_chain_at_its_next_link() {
    use crate::vcpu_loop::executor::pool::{ReceiptLog, WorkerKick};
    use crate::vcpu_loop::executor::preemption::PreemptionDriver;
    use crate::vcpu_loop::executor::tests as pool_tests;
    use crate::vcpu_loop::executor::{ExactHardwareKick, current_owner_thread_port};
    use carrick_kernel::kernel::Scheduler;
    use carrick_kernel::kernel::scheduler::preemption::ManualClock;
    use carrick_kernel::kernel::scheduler::{CpuAffinity, GuestCpuId, GuestCpuPolicy};
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    const BUDGET: u64 = 1 << 33;
    // add x5, x5, #1; b .-4: no exclusive access, so the monitor stays closed.
    const LOOP: [u32; 2] = [0x9100_04a5, 0x17ff_ffff];

    // The seat: a soft carrier over the native runner, its loaded task the
    // loop, one `run` bounded by `BUDGET` blocks.
    let (launch_tx, launch_rx) = std::sync::mpsc::channel();
    let started = Arc::new(parking_lot::Mutex::new(Some(launch_tx)));
    let returned_short = Arc::new(std::sync::OnceLock::new());
    let image = finalize_soft_root_image(loaded_program(&program_elf(&LOOP, &[])))
        .expect("seed the root image's EL1 surfaces");
    let mut engine = SoftAarch64Vmm::bring_up_with_executor(
        &image,
        None,
        None,
        LongLaunchFlag {
            inner: HostBlockRunner::new().expect("Linux arm64 host runner"),
            started: Arc::clone(&started),
            returned_short: Arc::clone(&returned_short),
        },
    )
    .expect("soft carrier bring-up");
    // The pool: one executor resident on a root, a runnable peer, and a
    // fairness deadline on the test's clock.
    let (kernel, root) = bootstrap(51_840);
    let state = publish_engine_state(&root, &mut engine);
    let binding = SoftA64TaskBinding::new(
        &root,
        &state,
        Arc::new(carrick_thread::thread::FutexTable::new()),
    )
    .expect("bind the root task");
    let task = binding.task();
    let mut seat = SoftA64SeatFactory::new(engine)
        .claim(0)
        .expect("claim slot 0");
    root.thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
    let peer = pool_tests::sibling(&kernel, &root, 61_840);
    pool_tests::publish(&peer, 841);
    let start = Instant::now();
    let clock = Arc::new(ManualClock::new(start));
    let scheduler = Arc::new(Scheduler::new_with_policy_and_clock(
        kernel,
        Arc::new(GuestCpuPolicy::new(1)),
        clock.clone(),
    ));
    clock.attach_condvar(scheduler.preemption_condvar());
    let worker = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
    let executor = scheduler.register_executor(worker.clone()).unwrap();
    scheduler.make_runnable(root.thread().key()).unwrap();
    let running = scheduler.take(&executor).unwrap();
    binding
        .load_image(&mut seat, running.lease(), &state)
        .expect("load the scheduler's claimed task");
    seat.engine_mut()
        .expect("the seat engine")
        .vcpu_mut()
        .set_block_bound(BUDGET, 1);
    // The lane's kick is the worker's exact hardware kick, as the carrier
    // executor's `hardware_kick` publishes it.
    let kick = <SoftA64Cpu<LongLaunchFlag>>::for_current_thread_kick();
    assert!(
        worker.publish_hardware(
            ExactHardwareKick::new(
                Box::new(kick.clone()),
                u64::from(seat.physical_slot().expect("assigned seat slot").raw()),
                current_owner_thread_port(),
            )
            .expect("exact hardware kick")
        ),
        "the lane's kick is the worker's hardware kick"
    );
    scheduler.make_runnable(peer.thread().key()).unwrap();
    let (wait_tx, wait_rx) = std::sync::mpsc::channel();
    scheduler.observe_preemption_waits(wait_tx);
    let mut driver = PreemptionDriver::start(Arc::clone(&scheduler)).unwrap();
    assert!(driver.is_enabled());
    let deadline = wait_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("driver reached deadline wait")
        .expect("installed future deadline");
    assert!(
        !worker.need_resched.load(Ordering::Acquire),
        "nothing was delivered before the deadline"
    );

    let (stop, deadline_triggered) = std::thread::scope(|scope| {
        let scheduler = &scheduler;
        let clock = &clock;
        let launch = scope.spawn(move || {
            if launch_rx.recv_timeout(Duration::from_secs(30)).is_err() {
                return false;
            }
            // The dispatcher has already checked pending work and is
            // entering the long native launch.
            scheduler.advance_preemption_test_clock(clock, deadline.duration_since(start));
            true
        });
        let armed = seat
            .arm_loaded_kick(task, &kick)
            .expect("arm the loaded seat");
        let stop = seat.run_loaded(task, &armed);
        // Disconnect the observer on an early return before the launch.
        drop(started.lock().take());
        (stop, launch.join().expect("the deadline trigger"))
    });
    driver.shutdown();
    let stop = stop.expect("the seat held the task");
    let vcpu = seat.engine_mut().expect("the seat engine").vcpu_mut();
    let work = vcpu.run_work();
    let pc = Aarch64Vcpu::get_reg(vcpu, Reg::Pc).expect("pc");
    assert!(deadline_triggered, "the long native launch was reached");
    assert!(
        worker.need_resched.load(Ordering::Acquire),
        "the driver delivered the deadline to the worker"
    );
    assert!(
        matches!(stop.next, Ok(None)),
        "the kick ended the run inside the budget, at guest EL0: {:?} ({work:?})",
        stop.next
    );
    assert_eq!(
        returned_short.get(),
        Some(&true),
        "the linked native launch itself returned inside its bound: {work:?}"
    );
    assert!(
        work.executed_blocks < BUDGET / 2,
        "the production kick ended the chain at its next link, inside the budget: {work:?}"
    );
    assert!(
        pc == CODE_VA || pc == CODE_VA + 4,
        "the kicked run stopped inside the loop: {pc:#x}"
    );
    seat.reset_for_shutdown(task).expect("the held task resets");
    scheduler.settle_exited(running).unwrap();
    scheduler.unregister_executor(&executor).unwrap();
}

/// #4073 review P0-2 (S4, S6): the idle seat's ticket branches, through the
/// #4073 review P0-2: the soft A64 idle seat's `Ok(None)` return (S2),
/// through the production root driver, on the #3988 terminal-owner harness.
/// The root parks in a host wait (a pipe read into an untouched page), so
/// the vCPU idles while the worker asks getrandom, clones and joins 24
/// threads one after another, and is released over stdin only after the
/// run's report shows the root's wait. The worker then ends that wait, and
/// the root exits 0. A refused idle arm ends the run with a carrier error.
///
/// This harness does not reach the idle ticket branches (S4, S6): four
/// hosted runs left them alive with the worker's calls placed before, after
/// and away from its first host crossing. The mutants fit this harness's
/// threads being host-owned: EL1 hands a thread it switched onto the idle
/// slot back to a host executor at its first host exit, so its tickets are
/// served on a loaded seat (inferred, not traced). S4's witness is the CLI
/// lane (`scripts/mutants/4073-soft-a64-idle-tickets-cli.sh`).
#[test]
fn soft_a64_idle_seat_serves_a_released_workers_tickets() {
    use super::super::forward::{GuestExitStatus, GuestTerminal};
    use carrick_softcpu_aarch64_host::SoftSingleProcessConfig;

    const NAME: &str = "vcpu_loop::executor::carrier::soft_a64::tests::soft_a64_idle_seat_serves_a_released_workers_tickets";
    if std::env::var_os("CARRICK_4073_RELEASE_CHILD").is_none() {
        let dir = tempfile::tempdir().expect("create report directory");
        let report = dir.path().join("root-wait-report");
        let watch = carrick_test_support::report_watch::ReportWatch::new(&report)
            .expect("watch report before starting the root driver");
        let mut child = carrick_test_support::report_watch::bounded_self_test_command(45, NAME)
            .expect("build witnessed root driver command")
            .env("CARRICK_4073_RELEASE_CHILD", "1")
            .env("CARRICK_4073_REPORT", &report)
            .env(
                "CARRICK_RUN_ID",
                format!("4073-idle-seat-{}", std::process::id()),
            )
            .spawn()
            .expect("start witnessed root driver");
        let settled = match watch.wait_for(
            std::time::Duration::from_secs(30),
            carrick_test_support::report_watch::soft_root_has_host_wait,
        ) {
            Ok(report) => report,
            Err(error) => {
                let output = child.wait_with_output().expect("collect bounded child");
                panic!(
                    "the idle-seat fixture never established the root host wait: {error}; child: {:?}; stdout: {}; stderr: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        };
        assert!(
            carrick_test_support::report_watch::soft_root_has_host_wait(&settled),
            "release requires a report of the root's settled host wait"
        );
        use std::io::Write as _;
        child
            .stdin
            .take()
            .expect("release pipe")
            .write_all(b"K")
            .expect("release the worker after the root's host wait");
        let output = child.wait_with_output().expect("witness process");
        assert!(
            output.status.success(),
            "idle-seat witness failed: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let rootfs = tempfile::tempdir().expect("create the idle-seat fixture rootfs");
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../carrick-cli/tests/fixtures/a64_idle_seat_tickets.c");
    let binary = rootfs.path().join("idle_seat_tickets");
    let compile = carrick_test_support::static_fixture_cc_command(&source, &binary)
        .output()
        .expect("compile the idle-seat fixture");
    assert!(
        compile.status.success(),
        "idle-seat fixture compilation failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let elf = std::fs::read(&binary).expect("read the idle-seat fixture ELF");
    let el1 = std::env::var_os("CARRICK_A64_ELF")
        .map(|path| std::fs::read(path).expect("read the production EL1 image"));
    let mut config = SoftSingleProcessConfig::new(&elf, "/idle_seat_tickets");
    config.rootfs_dir = Some(rootfs.path());
    config.el1_elf_override = el1.as_deref();

    let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let report = std::env::var_os("CARRICK_4073_REPORT").expect("root wait report path");
    let (_run, _metrics, terminal) = super::execute_root(
        &config,
        super::RootDriverStop::default(),
        Some(std::path::Path::new(&report)).into(),
        None,
    )
    .expect("the idle-seat fixture must finish through the production root driver");
    assert_eq!(
        terminal,
        GuestTerminal::Exited(GuestExitStatus::from_linux_code(0)),
        "the released worker's idle-seat tickets must be served (81..95 name the failed step)"
    );
}
