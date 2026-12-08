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
    GUEST_PAGE_BYTES, SoftAarch64Engine, SoftAarch64Vmm, finalize_soft_root_image,
};

use super::super::forward::ForwardSeat;
use super::super::{CarrierSeat, CarrierSeatFactory, IsaTaskBinding};
use super::{SoftA64Cpu, SoftA64ForwardFrame, SoftA64Seat, SoftA64SeatFactory, SoftA64TaskBinding};

const CODE_VA: u64 = 0x0040_0000;
const A64_NOP: u32 = 0xd503_201f;

/// Asymmetric high-bit register values: a truncated or sign-extended
/// register would not compare equal.
const LOADED_X19: u64 = 0x8000_5a00_0000_1913;
const CLOBBERED_X19: u64 = 0x0000_00a5_ffff_0019;

/// A static ELF whose only segment is one page of `nop`s at [`CODE_VA`].
fn nop_elf() -> Vec<u8> {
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
    elf
}

/// The witness's root image, loaded but not yet finished for a carrier.
fn loaded_image() -> AddressSpace {
    AddressSpace::load_elf_bytes_with_reader(&nop_elf(), &|_| None)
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
/// `run_single_process` uses), so its CPU carries the EL1 controls (VBAR_EL1,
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
struct Bound {
    seat: SoftA64Seat,
    context: KernelContext,
    lease: ThreadExecutionLease,
    state: MigratableTaskState,
    binding: Arc<SoftA64TaskBinding>,
}

fn bound(pid: i32) -> Bound {
    bound_on(pid, engine())
}

fn bound_on(pid: i32, mut engine: SoftAarch64Engine) -> Bound {
    let (_kernel, context) = bootstrap(pid);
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
    let lease = context
        .thread()
        .claim_runnable(
            ExecutorId::for_transitional_thread(ThreadId::synthetic_for_tests(pid + 40))
                .expect("transitional executor"),
        )
        .expect("claim the running lease");
    let binding = Arc::new(SoftA64TaskBinding::new(&context, &state).expect("bind the task"));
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
    Aarch64Vcpu::get_reg(seat.engine.vcpu_mut(), Reg::X(19)).expect("read X19")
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
    seat.engine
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
    assert!(seat.can_save_loaded_leader(task).expect("loaded"));

    seat.engine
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
    seat.engine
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
        SoftA64TaskBinding::new(&context, &stale).is_err(),
        "a binding over a stale ASID generation was issued"
    );
    seat.engine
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
    let kick = SoftA64Cpu::for_current_thread_kick();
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
        seat.can_save_loaded_leader(other)
            .err()
            .map(|e| e.to_string()),
        binding
            .save_image(&mut seat, other)
            .err()
            .map(|e| e.to_string()),
    ] {
        let refused = refused.expect("a foreign task's operation was served");
        assert!(refused.contains("refused"), "{refused}");
    }
    assert!(seat.can_save_loaded_leader(task).expect("still loaded"));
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
    let pc = Aarch64Vcpu::get_reg(seat.engine.vcpu_mut(), Reg::Pc).expect("pc");

    let mut other = engine();
    let kick = SoftA64Cpu::for_current_thread_kick();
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
        Aarch64Vcpu::get_reg(seat.engine.vcpu_mut(), Reg::Pc).expect("pc"),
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
    assert_eq!(seat.engine.last_syscall_nr(), None);
    let x0 = Aarch64Vcpu::get_reg(seat.engine.vcpu_mut(), Reg::X(0)).expect("x0");
    let frame = SoftA64ForwardFrame { number: 0xdd };
    let refused = seat
        .complete_forward(task, frame, -38)
        .expect_err("a frame with no pending syscall completed");
    assert!(
        refused.to_string().contains("not the engine's pending"),
        "the seat did not refuse a frame with no pending syscall: {refused}"
    );
    assert_eq!(
        Aarch64Vcpu::get_reg(seat.engine.vcpu_mut(), Reg::X(0)).expect("x0"),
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
    assert_eq!(seat.engine.last_syscall_nr(), None);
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
/// (as `SoftRootLane` does: the soft vCPU has one memory model, so the call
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
