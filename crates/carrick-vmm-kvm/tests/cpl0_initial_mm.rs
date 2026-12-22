//! Live KVM witness: a static x86 ELF enters through the shared CPL0 MM owner.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![allow(clippy::expect_used, clippy::panic)]

use carrick_mem::x86_initial_image::prepare_x86_elf;
use carrick_vmm_kvm::cpl0_boot::{Cpl0Carrier, InitialReservationLimits, InitialTaskBinding};
#[path = "common/idle_peer_host_kick.rs"]
mod idle_peer_host_kick;
#[path = "common/kvm_pool_fixture.rs"]
mod kvm_pool_fixture;
#[path = "common/ring_ipc_wake.rs"]
mod ring_ipc_wake;
use carrick_x86::cpl0_entry::OBSERVE_INITIAL_MM;
use carrick_x86_cpl0_host::carrier_cpu::StoppedSeat;
use kvm_pool_fixture::bounded_child::{in_bounded_child, is_bounded_child};
use kvm_pool_fixture::{
    ROOT_AFFINITY_ANY, physical_inventory, run_pool_fixture, run_pool_fixture_with,
};
use std::path::PathBuf;
use std::time::Duration;

/// Only CPU 0 (the loaded lane) may schedule the root and its inherited children.
const ROOT_AFFINITY_LOADED: u64 = 1;
/// Only the idle peer (CPU 1) may schedule the root once it leaves CPU 0;
/// its forked children inherit the mask, so EL1 queues them only there.
const ROOT_AFFINITY_IDLE_PEER: u64 = 2;

fn try_run_pool_fixture_with_root_affinity(
    elf: &[u8],
    max_exits: usize,
    affinity: u64,
) -> Result<
    carrick_runtime::prepare::PreparedKvmPoolOutcome,
    carrick_kernel::run_result::RuntimeError,
> {
    let program = carrick_mem::elf::ElfProgram::load(elf, 62, &|_| None).expect("ELF program");
    kvm_pool_fixture::try_run_program_with_root_affinity(&program, max_exits, affinity, |_| {})
}

fn boot_initial_mm_carrier(
    elf: &[u8],
    affinity: u64,
) -> (
    Cpl0Carrier,
    carrick_kernel::kernel::KernelContext,
    carrick_kernel::dispatch::SyscallDispatcher,
) {
    let program = carrick_mem::elf::ElfProgram::load(elf, 62, &|_| None).expect("ELF program");
    let image = prepare_x86_elf(&program).expect("x86 ELF program");
    let extent =
        Cpl0Carrier::initial_extent_bytes_for(&image, &[], &[]).expect("bounded initial extent");
    // Boot and publish the root's ring descriptor table as production does
    // (`prepare.rs`), so a child's write stages on its own fd-core table.
    let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    let ipc = carrick_kernel::kernel::continuation::ipc::host_window_backing(&dispatcher);
    let mut carrier = Cpl0Carrier::boot_production(physical_inventory(), extent, ipc)
        .expect("production KVM image");
    let root = dispatcher.capture_one_task_context().expect("issued root");
    root.resources()
        .files()
        .publish_ipc(
            root.kernel().ipc().expect("IPC owner"),
            carrick_kernel::kernel::objects::IpcTableMapBinding::Retained(
                carrier.ipc_table_map().expect("retained descriptor map"),
            ),
        )
        .expect("publish exact table");
    root.kernel()
        .bind_initial_birth_source(
            carrier
                .birth_serial_source()
                .expect("stopped carrier source"),
        )
        .expect("bind initial carrier birth and MM source");
    carrier
        .bind_initial_task_identity(InitialTaskBinding {
            task: root.task().key(),
            mm: carrick_hal::MmGeneration::new(root.shared().mm().id().nonzero()),
            thread: carrick_sched_core::ThreadIdentity {
                tid: carrick_el1_abi::El1TaskId::from_linux_tid(root.thread().key().tid.raw())
                    .raw(),
                serial: root.thread().key().serial.raw(),
                mm: 0,
                file_table: root.resources().files().id().raw(),
                generation: carrick_kernel::kernel::objects::ExecutionGeneration::INITIAL.raw(),
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity,
                lifecycle_page: 0,
                control_slot: 0,
            },
            visible: carrick_x86_cpl0_host::cpl0_boot::VisibleRootIdentity::of_namespace(
                carrick_kernel::namespace::pid::ns_visible_task_pid(root.task()),
                carrick_kernel::namespace::pid::ns_visible_thread_tid(root.thread()),
            )
            .expect("root namespace identity"),
        })
        .expect("bind issued root");
    carrier
        .load_guest_mm(&image, &[], &[], InitialReservationLimits::UNLIMITED)
        .expect("initial guest MM");
    (carrier, root, dispatcher)
}

fn try_run_pool_fixture_with_loaded_pre_entry_hook(
    elf: &[u8],
    loaded_exits: usize,
    idle_exits: usize,
    affinity: u64,
    hook: impl Fn(&std::sync::atomic::AtomicBool, &carrick_vmm_kvm::KvmKickHandle)
    + Send
    + Sync
    + 'static,
) -> Result<
    carrick_runtime::prepare::PreparedKvmPoolOutcome,
    carrick_kernel::run_result::RuntimeError,
> {
    let (carrier, root, dispatcher) = boot_initial_mm_carrier(elf, affinity);
    carrick_runtime::prepare::try_run_prepared_kvm_pool_with_loaded_pre_entry_hook(
        carrier,
        root,
        dispatcher,
        loaded_exits,
        idle_exits,
        std::sync::Arc::new(hook),
    )
    .map_err(|failure| failure.error)
}

fn try_run_pool_fixture_with_test_control(
    elf: &[u8],
    max_exits: usize,
    affinity: u64,
    test_control: carrick_runtime::prepare::KvmPoolTestControl,
) -> Result<
    carrick_runtime::prepare::PreparedKvmPoolOutcome,
    carrick_kernel::run_result::RuntimeError,
> {
    let (carrier, root, dispatcher) = boot_initial_mm_carrier(elf, affinity);
    carrick_runtime::prepare::try_run_prepared_kvm_pool_with_test_control(
        carrier,
        root,
        dispatcher,
        max_exits,
        test_control,
    )
    .map_err(|failure| failure.error)
}

fn try_run_pool_fixture_with_lane_exit_budgets(
    elf: &[u8],
    loaded_exits: usize,
    idle_exits: usize,
    affinity: u64,
) -> Result<
    carrick_runtime::prepare::PreparedKvmPoolOutcome,
    carrick_kernel::run_result::RuntimeError,
> {
    try_run_pool_fixture_with_loaded_pre_entry_hook(
        elf,
        loaded_exits,
        idle_exits,
        affinity,
        |_, _| {},
    )
}

fn try_run_pool_fixture_with_typed_failure(
    elf: &[u8],
    max_exits: usize,
    affinity: u64,
) -> Result<
    carrick_runtime::prepare::PreparedKvmPoolOutcome,
    carrick_runtime::prepare::PreparedKvmPoolFailure,
> {
    let program = carrick_mem::elf::ElfProgram::load(elf, 62, &|_| None).expect("ELF program");
    kvm_pool_fixture::try_run_program_with_root_affinity_typed(
        &program,
        max_exits,
        affinity,
        |_| {},
    )
}

const ELF_X86_64_MACHINE: u16 = 62;
const ELF_LOAD_VA: u64 = 0x400000;
const X86_SYS_WRITE: u8 = 1;
const X86_SYS_EXIT_GROUP: u8 = 231;

#[test]
fn serial_host_native_child_advisory_mmap_stays_in_ring() {
    let elf = native_exit_fixture_with_flags("native_child_mmap_hint.S", &[]);
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 128, ROOT_AFFINITY_IDLE_PEER)
        .expect("native fork and anonymous reservation");
    assert_eq!(
        outcome.run.exit_code, 0,
        "child mmap errno or fixture stage"
    );
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    assert_eq!(
        counters.refused[9].load(std::sync::atomic::Ordering::Acquire),
        0,
        "x86 native mmap must not be refused"
    );
}

#[test]
fn serial_host_native_exec_successor_advisory_mmap_stays_in_ring() {
    let directory = tempfile::tempdir().expect("successor directory");
    let successor = directory.path().join("successor");
    let code_range =
        native_exit_fixture_with_flags("native_child_mmap_hint.S", &["-DEXEC_SUCCESSOR"]);
    carrick_test_support::executable::write_executable_mode(&successor, &code_range, 0o700);
    let path = format!("-DSUCCESSOR_PATH=\"{}\"", successor.display());
    let elf = native_exit_fixture_with_flags("native_fork_exec.S", &[&path]);
    let outcome = run_exec_fixture(&elf, 128);
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    let load =
        |counter: &std::sync::atomic::AtomicU64| counter.load(std::sync::atomic::Ordering::Acquire);
    assert_eq!(
        outcome.run.exit_code,
        0,
        "exec successor: mmap errno plus 100. mmap served={}, refused={}, anonymous leaves={:?}",
        load(&counters.served[222]),
        load(&counters.refused[9]),
        counters.anonymous_leaves.each_ref().map(load),
    );
}

/// #2706: the run root's free non-fixed hint outside the reservation arena
/// (V8's cage reservation) is honoured exactly, in ring, as `mmap(2)` places
/// a free hint. It was declined (`RootDeclined`), a counted ENOSYS.
#[test]
fn serial_host_native_root_out_of_arena_hint_is_exact() {
    let elf = native_exit_fixture_with_flags("native_root_mmap_hint.S", &[]);
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 128, ROOT_AFFINITY_LOADED)
        .expect("native root out-of-arena hint");
    assert_root_hint_exact(&outcome, "root");
}

/// The same hint from a root that exec'd in place (`exec node -e`).
#[test]
fn serial_host_native_root_exec_successor_out_of_arena_hint_is_exact() {
    let directory = tempfile::tempdir().expect("successor directory");
    let successor = directory.path().join("successor");
    let image = native_exit_fixture_with_flags("native_root_mmap_hint.S", &[]);
    carrick_test_support::executable::write_executable_mode(&successor, &image, 0o700);
    let path = format!("-DSUCCESSOR_PATH=\"{}\"", successor.display());
    let elf = native_exit_fixture_with_flags("native_root_mmap_hint.S", &["-DROOT_EXEC", &path]);
    let outcome = run_exec_fixture(&elf, 128);
    assert_root_hint_exact(&outcome, "root exec successor");
}

/// The same hint from a forked child while its parent waits live: the
/// descendant's ring placement honours a free outside-layout hint exactly
/// too, rather than relocating it into the arena.
#[test]
fn serial_host_native_forked_child_out_of_arena_hint_is_exact() {
    let elf = native_exit_fixture_with_flags("native_root_mmap_hint.S", &["-DFORKED_CHILD"]);
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 128, ROOT_AFFINITY_LOADED)
        .expect("native forked child out-of-arena hint");
    assert_root_hint_exact(&outcome, "forked child");
}

/// #3017 (npm's `owner grant physical table plan refused: TablesExhausted`):
/// a sparse address space, the shape V8 builds, needs page tables far beyond
/// what the initial image's tables cover. The root touches 64 separate 512 GiB
/// slots (192 tables: one 512-page reserve draw, leaving ~376 stock pages),
/// then forks two live children gated on a pipe before releasing either: child
/// 1's ~200-page fork loan leaves ~176 stock pages, so `ForkStock::loan` for
/// child 2 must draw a second 512-page run from the reserve itself. Once
/// released, both children touch 64 more slots each and rewrite every
/// inherited page without mutating the root's pages.
#[test]
fn serial_host_native_sparse_address_space_gets_its_page_tables() {
    use carrick_hal::fork_stock::TABLE_RESERVE_DRAW_PAGES;

    let elf = native_exit_fixture_with_flags("native_sparse_table_supply.S", &[]);
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 1 << 16, ROOT_AFFINITY_LOADED)
        .expect("a sparse address space must not exhaust the carrier's page tables");
    let counters = outcome
        .physical
        .fork_stock_counters()
        .expect("fork stock counters");
    let refusal = outcome.physical.fork_admission_refusal();
    assert_eq!(
        outcome.run.exit_code, 0,
        "92 = hint placed elsewhere, 91 = wrong byte, 93 = wait/pipe failed or child \
         signalled, 94 = fork failed, else the mmap errno; counters={counters:?} refusal={refusal:?}"
    );
    assert!(
        counters.loans >= 2,
        "at least two fork loans served (including any residency-growth retry): {counters:?}"
    );
    assert_eq!(
        counters.returned_children, 2,
        "both children's tables reclaimed cleanly"
    );
    assert_eq!(counters.capacity_refusals, 0, "fork loans were not refused");
    assert_eq!(
        counters.descriptor_capacity_refusals, 0,
        "sparse backing never refused for table capacity"
    );
    assert!(
        counters.reserve_tables_drawn >= 2 * TABLE_RESERVE_DRAW_PAGES as u64,
        "root descriptor faults and ForkStock::loan on the second live child \
         each draw at least one 512-page run from the table reserve: {counters:?}"
    );
    // rev3022b P0-2: the children's later sparse touches also draw (through
    // descriptor preparation), so the total alone cannot show the second
    // fork's own draw. Only `ForkStock::loan` grows this share, and only
    // the second loan (child 1 still holding its arenas) needs the reserve.
    assert!(
        counters.fork_loan_tables_drawn >= TABLE_RESERVE_DRAW_PAGES as u64,
        "the second live child's fork loan drew its arenas from the reserve \
         itself: {counters:?}"
    );
}

/// #3017 review P0-1: when the carrier's bounded page-table window and reserve
/// are genuinely spent into live committed MM custody (`returnable_tables == 0`),
/// an in-ring pipe copyout into an unbackable sparse slot answers `-EFAULT`
/// without consuming the unread pipe byte, a direct user-mode access delivers
/// `SIGSEGV` to the faulting process, every terminal capacity refusal is
/// counted, and the carrier and waiting parent survive cleanly.
#[test]
fn serial_host_native_terminal_table_exhaustion_signals_or_faults_and_keeps_carrier_alive() {
    let elf = native_exit_fixture("native_terminal_table_exhaustion.S");
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let image = prepare_x86_elf(&program).expect("x86 ELF program");
    // Size a tight 2 MiB window (~407 total table pages across boot grants and
    // reserve) so 160 sparse 512 GiB slots (480 tables) genuinely exhaust it
    // into live committed MM custody with zero returnable tables.
    let extent = 2 * 1024 * 1024;
    let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    let ipc = carrick_kernel::kernel::continuation::ipc::host_window_backing(&dispatcher);
    let mut carrier = Cpl0Carrier::boot_production(physical_inventory(), extent, ipc)
        .expect("production KVM image");
    let root = dispatcher.capture_one_task_context().expect("issued root");
    root.resources()
        .files()
        .publish_ipc(
            root.kernel().ipc().expect("IPC owner"),
            carrick_kernel::kernel::objects::IpcTableMapBinding::Retained(
                carrier.ipc_table_map().expect("retained descriptor map"),
            ),
        )
        .expect("publish exact table");
    root.kernel()
        .bind_initial_birth_source(
            carrier
                .birth_serial_source()
                .expect("stopped carrier source"),
        )
        .expect("bind initial carrier birth and MM source");
    carrier
        .bind_initial_task_identity(InitialTaskBinding {
            task: root.task().key(),
            mm: carrick_hal::MmGeneration::new(root.shared().mm().id().nonzero()),
            thread: carrick_sched_core::ThreadIdentity {
                tid: carrick_el1_abi::El1TaskId::from_linux_tid(root.thread().key().tid.raw())
                    .raw(),
                serial: root.thread().key().serial.raw(),
                mm: 0,
                file_table: root.resources().files().id().raw(),
                generation: carrick_kernel::kernel::objects::ExecutionGeneration::INITIAL.raw(),
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: ROOT_AFFINITY_LOADED,
                lifecycle_page: 0,
                control_slot: 0,
            },
            visible: carrick_x86_cpl0_host::cpl0_boot::VisibleRootIdentity::of_namespace(
                carrick_kernel::namespace::pid::ns_visible_task_pid(root.task()),
                carrick_kernel::namespace::pid::ns_visible_thread_tid(root.thread()),
            )
            .expect("root namespace identity"),
        })
        .expect("bind issued root");
    carrier
        .load_guest_mm(&image, &[], &[], InitialReservationLimits::UNLIMITED)
        .expect("initial guest MM");
    let outcome = carrick_runtime::prepare::try_run_prepared_kvm_pool_with_loaded_pre_entry_hook(
        carrier,
        root,
        dispatcher,
        1 << 16,
        1 << 16,
        std::sync::Arc::new(|_, _| {}),
    )
    .expect("terminal table exhaustion must not kill the carrier");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "88=pipe byte lost, 89=pipe write, 90=wrong read errno, 91=byte mismatch, \
         92=mmap, 93=wait4, 94=setup, 95=no SIGSEGV, 96=child exited 0, 97=not exhausted, \
         100+=wrong signal: {:?}",
        outcome.run
    );
    let counters = outcome
        .physical
        .fork_stock_counters()
        .expect("fork stock counters");
    assert!(
        counters.reserve_tables_drawn > 0,
        "the carrier drew its entire reserve before refusing: {counters:?}"
    );
    assert_eq!(
        counters.descriptor_capacity_refusals, 2,
        "one refusal on the in-ring pipe copyout (-EFAULT) and one on the user #PF (SIGSEGV): {counters:?}"
    );
    assert_eq!(
        outcome
            .physical
            .fork_stock_release_waiters()
            .expect("release waiters"),
        0,
        "terminal exhaustion leaves no waiter enrolled"
    );
}

/// #3017 review P0-1: when returnable custody (an exec successor reservation)
/// temporarily holds the remaining page tables, neither a user-mode fault nor
/// an in-ring pipe copyout may fail or kill the carrier. Both enrol on the
/// stock's release, park on the carrier's reservation-pool queue without
/// counting a capacity refusal, wake when the holder returns its tables, and
/// complete the unchanged access.
#[test]
fn production_temporary_table_shortage_parks_enrols_and_succeeds_after_return() {
    use carrick_sched_core::Claim;
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;

    let elf = native_exit_fixture("native_temporary_table_shortage.S");
    let (parts, root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let child_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let cpu0 = carrick_guest_arch::CpuId::new(0);
    let cpu1 = carrick_guest_arch::CpuId::new(1);
    let mut parent = factory.claim(0).expect("root executor");
    let mut child = factory.claim(1).expect("peer executor");
    let task = root.binding().task();
    parent.cpu_mut().load(root).expect("load root");

    run_to_marker(&mut parent, task, 1, &factory);
    factory
        .fixture_pin_native_thread(child_tid, cpu1)
        .expect("pin child to CPU 1");

    // 1. User-mode #PF on CPU 0 while returnable custody holds all tables.
    let held_parent = factory
        .fixture_hold_fork_stock(0)
        .expect("hold fork stock for parent #PF");
    run_until_idle(
        &factory,
        cpu0,
        || {
            let exit = parent
                .fixture_run_loaded(task)
                .expect("parent #PF under table hold")
                .exit;
            if matches!(exit, CarrierRunExit::PhysicalDoorbell { .. }) {
                assert!(
                    parent
                        .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                        .expect("parent doorbell")
                        .is_none()
                );
            }
            exit
        },
        || false,
    );
    assert_eq!(
        factory
            .fork_stock_release_waiters()
            .expect("parent release waiters"),
        1,
        "parent #PF enrolled on fork-stock release"
    );
    assert!(
        matches!(
            factory
                .fixture_native_wait_state(root_tid)
                .expect("parent wait")
                .0,
            Claim::Parked { .. }
        ),
        "parent parked on reservation pool"
    );
    assert_eq!(
        factory
            .fork_stock_counters()
            .expect("counters")
            .descriptor_capacity_refusals,
        0,
        "temporary shortage is contention, never a capacity refusal"
    );
    factory
        .fixture_release_fork_stock(held_parent)
        .expect("release parent held stock");
    assert_eq!(
        factory
            .fork_stock_release_waiters()
            .expect("woken parent waiters"),
        0,
        "holder return delivered the enrolled wake once"
    );

    // Parent completes its sparse store/load and reaches marker 2, then parks in wait4.
    run_to_marker(&mut parent, task, 2, &factory);
    run_until_wait_enrolled(&mut parent, task, &factory, root_tid, false);

    // 2. In-ring pipe read copyout (`ServiceOperation::Fault`) on CPU 1 while
    //    returnable custody holds all tables.
    let held_child = factory
        .fixture_hold_fork_stock(0)
        .expect("hold fork stock for child copyout");
    run_until_idle(
        &factory,
        cpu1,
        || {
            let exit = child
                .fixture_run_idle_peer()
                .expect("child copyout under table hold");
            if matches!(exit, CarrierRunExit::PhysicalDoorbell { .. }) {
                assert!(
                    child
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("child doorbell")
                        .is_none()
                );
            }
            exit
        },
        || false,
    );
    assert_eq!(
        factory
            .fork_stock_release_waiters()
            .expect("child release waiters"),
        1,
        "child copyout fault enrolled on fork-stock release"
    );
    assert!(
        matches!(
            factory
                .fixture_native_wait_state(child_tid)
                .expect("child wait")
                .0,
            Claim::Parked { .. }
        ),
        "child parked on reservation pool"
    );
    assert_eq!(
        factory
            .fork_stock_counters()
            .expect("counters")
            .descriptor_capacity_refusals,
        0,
        "temporary shortage on copyout is contention, never a capacity refusal"
    );
    factory
        .fixture_release_fork_stock(held_child)
        .expect("release child held stock");
    assert_eq!(
        factory
            .fork_stock_release_waiters()
            .expect("woken child waiters"),
        0,
        "holder return delivered the child's enrolled wake once"
    );

    // Child finishes its retained pipe copyout into the sparse page and exits 0.
    run_until_idle(
        &factory,
        cpu1,
        || {
            let exit = child.fixture_run_idle_peer().expect("child completion");
            if matches!(exit, CarrierRunExit::PhysicalDoorbell { .. }) {
                assert!(
                    child
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("child exit doorbell")
                        .is_none()
                );
            }
            exit
        },
        || false,
    );

    // Parent wakes from wait4, checks child status == 0 and its own sparse page, and exits 0.
    let status = (0..128)
        .find_map(|_| {
            let exit = parent
                .fixture_run_loaded(task)
                .expect("parent completion")
                .exit;
            match exit {
                CarrierRunExit::PhysicalDoorbell { .. } => parent
                    .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                    .expect("parent completion doorbell"),
                CarrierRunExit::Kick => None,
                other => panic!("unexpected parent exit: {other:?}"),
            }
        })
        .expect("root exit");
    assert_eq!(
        status,
        carrick_vmm_kvm::cpl0_boot::PhysicalProcessExit::Exited(
            carrick_sched_core::process::TerminationStatus::exited(0)
        )
    );
    assert_eq!(
        factory
            .fork_stock_counters()
            .expect("final counters")
            .descriptor_capacity_refusals,
        0
    );
}

/// #3030 (rev3022b P0-1): a fault whose only returnable page-table custody
/// is a retired fork child still installed on its slot must wake when that
/// slot vacates, not when some unrelated crossing happens to drain. The child
/// (pinned to CPU 1) touches its own sparse slots and exits: CPU 1 is stopped
/// right after its retire crossing quarantined those tables, while the child
/// is still installed there. The parent (CPU 0) then touches more slots than
/// a tight 2 MiB window holds without the child's tables: the touch that
/// finds the window spent must park on the stock's release (`Returnable`),
/// not fault. Resuming CPU 1 alone must reclaim the child's tables and wake
/// the parent at the vacate, before the child's own exit-work crossing
/// (`WORK_PORT`, which also drains) reaches the host. The parent then
/// completes every touch and exits 0.
#[test]
fn production_fault_parked_on_a_quarantined_child_wakes_when_its_slot_vacates() {
    quarantined_child_vacate_wakes_a_parked_fault(VacateContention::None);
}

/// #3030, contended (rev3022c P0-1): the host holds the quarantined child's
/// reservation root, as a cross-MM owed-return settlement does under
/// physical custody, when the child's last slot vacates. The in-ring
/// retirement finds the root host-held: "not now", never a strand. The CPU
/// crosses the space-retired port at once (the crossing waits for custody,
/// so for the hold's release), reruns its drain, retires the entry and
/// crosses again; the carrier reclaims the tables and wakes the parked
/// parent before the child's exit-work crossing. It used to leave the entry
/// queued with no crossing, and the parent waited for an unrelated drain.
#[test]
fn production_fault_parked_on_a_quarantined_child_wakes_when_a_host_held_root_releases() {
    quarantined_child_vacate_wakes_a_parked_fault(VacateContention::HostRoot);
}

/// rev3022d P0: a notification borrower outlives the retirement. A
/// foreign-holder wait borrows the quarantined child's live notification
/// lease without its reservation root, and holds it while the child's last
/// slot vacates, retires the space in ring and crosses the space-retired
/// port, and while the carrier serves that crossing. The retirement must
/// unpublish the entry itself, so that crossing reclaims the tables and
/// wakes the parked parent. It used to leave the entry published until the
/// borrower's release, which crosses nothing: the crossing deferred the
/// reclaim, and the parent waited for the child's unrelated exit-work drain.
#[test]
fn production_fault_parked_on_a_quarantined_child_wakes_past_a_notification_borrower() {
    quarantined_child_vacate_wakes_a_parked_fault(VacateContention::NotificationBorrower);
}

/// What contends with the quarantined child's last slot vacate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VacateContention {
    None,
    /// The host holds the child's reservation root.
    HostRoot,
    /// A borrower holds the child's live notification lease.
    NotificationBorrower,
}

/// rev3022c P0-2: a stock release can fire a parked exec's wake inside a
/// crossing that used not to probe parked execs (an owner-grant descriptor
/// settlement that returned nothing still advances the release, and the
/// exec's wake only sets its row's flag). The exec then stayed parked until
/// some unrelated probing crossing. The fork child's exec parks with the
/// whole stock held; the stock returns outside any crossing, so its row is
/// flagged and unprobed; the parent's next crossing is an owner-grant table
/// supply. That crossing must probe the row, which reruns and seals, and
/// the successor runs. Every crossing ends with that probe.
#[test]
fn production_owner_grant_crossing_reruns_a_parked_exec_its_release_woke() {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    use carrick_x86_cpl0_host::cpl0_boot::exec_service::{NativeExecLoad, X86ExecImage};

    let directory = tempfile::tempdir().expect("successor directory");
    let successor = directory.path().join("successor");
    let marker = native_exit_fixture("native_exec_marker.S");
    carrick_test_support::executable::write_executable_mode(&successor, &marker, 0o700);
    let define = format!("-DSUCCESSOR_PATH=\"{}\"", successor.display());
    let elf = native_exit_fixture_with_flags("native_exec_parked_owner_grant.S", &[&define]);
    let program =
        carrick_mem::elf::ElfProgram::load(&marker, 62, &|_| None).expect("successor ELF");
    let mut load = |_, _: &[u8]| {
        Ok(NativeExecLoad {
            image: X86ExecImage::from_program(&program, vec![b"/successor".to_vec()], vec![])
                .expect("successor image"),
            root: None,
        })
    };
    let (parts, root_tid, dispatcher) = native_exit_workers_in(&elf, None, None, true);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let child_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let cpu1 = carrick_guest_arch::CpuId::new(1);
    let mut parent = factory.claim(0).expect("root executor");
    let mut child = factory.claim(1).expect("peer executor");
    let task = root.binding().task();
    parent.cpu_mut().load(root).expect("load root");
    let census = || factory.exec_owner_census().expect("exec owner census");
    let mut host_file = |caller: carrick_vmm_kvm::cpl0_boot::NativeHostFileCaller,
                         record: &mut [u8]| {
        dispatcher
            .serve_native_host_file(record, caller.executable)
            .map(|served| served.into_reply())
            .map_err(|_| carrick_hal::fork_stock::NativeHostFileRefused)
    };

    // 1. Fork, seeded with the root's filesystem as the runtime seeds it;
    //    the child runs on CPU 1 only. The seed is read once the child's MM
    //    is prepared, after its stock loan, so a fork that reruns on
    //    contention never crosses for it (#3079).
    let mut loans_before_seed = 0;
    for _ in 0..128 {
        let exit = parent.fixture_run_loaded(task).expect("parent forks").exit;
        match exit {
            CarrierRunExit::PhysicalDoorbell { port, .. }
                if port == carrick_core_abi::service::ROOT_FORK_SEED_PORT =>
            {
                assert_ne!(
                    loans_before_seed, 0,
                    "the root's fork read its seed before its child MM was prepared"
                );
                parent
                    .service_root_fork_seed(StoppedSeat::Loaded(task), |record| {
                        let root = dispatcher.capture_one_task_context().expect("root context");
                        (
                            carrick_kernel::dispatch::resources::HostRootResources::capture(&root)
                                .seed_fork(record),
                            dispatcher.root_executable_seed(),
                        )
                    })
                    .expect("root fork seed");
                break;
            }
            CarrierRunExit::PhysicalDoorbell { port, .. } => {
                if port == carrick_el1_abi::FORK_STOCK_PORT {
                    loans_before_seed += 1;
                }
                assert!(
                    parent
                        .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                        .expect("parent doorbell")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected parent exit before its fork seed: {other:?}"),
        }
    }
    run_to_marker(&mut parent, task, 1, &factory);
    factory
        .fixture_pin_native_thread(child_tid, cpu1)
        .expect("pin child to CPU 1");

    // 2. The child runs to its exec's service crossing. With every table
    //    held from there (returnable custody, never spent), the exec parks
    //    on the stock's release.
    let mut held = None;
    let mut exits = Vec::new();
    for _ in 0..4096 {
        let exit = child.fixture_run_idle_peer().expect("child exec");
        exits.push(format!("{exit:?}"));
        match exit {
            CarrierRunExit::PhysicalDoorbell { port, .. } => {
                if port == carrick_x86::cpl0_entry::NATIVE_SERVICE_PORT && held.is_none() {
                    held = Some(factory.fixture_hold_fork_stock(0).expect("hold the stock"));
                }
                assert!(
                    child
                        .service_doorbell_with_host_file(
                            StoppedSeat::IdlePeer,
                            &exit,
                            |_, _| {},
                            &mut host_file,
                            &mut load,
                        )
                        .expect("child exec service")
                        .is_none()
                );
                if census().parked == 1 {
                    break;
                }
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected child exit before its exec parked: {other:?}; {exits:?}"),
        }
    }
    let parked = census();
    assert_eq!(
        (parked.parked, parked.reruns, parked.sealed),
        (1, 0, 0),
        "the exec parked on the held stock: {parked:?}; {exits:?}"
    );

    // 3. The stock returns outside any crossing: the row's wake fires and
    //    nothing probes it yet.
    factory
        .fixture_release_fork_stock(held.expect("the exec's service crossed"))
        .expect("return the stock");
    assert_eq!(census().reruns, 0, "a release alone reruns nothing");

    // 4. The parent's first crossing is an owner-grant table supply; it
    //    must rerun the parked exec.
    let exit = (0..64)
        .map(|_| {
            parent
                .fixture_run_loaded(task)
                .expect("parent touches")
                .exit
        })
        .find(|exit| matches!(exit, CarrierRunExit::PhysicalDoorbell { .. }))
        .expect("parent crossing");
    assert!(
        matches!(
            exit,
            CarrierRunExit::PhysicalDoorbell { port, .. }
                if port == carrick_x86::cpl0_entry::OWNER_GRANT_PORT
        ),
        "the parent's first crossing supplies tables: {exit:?}"
    );
    assert!(
        parent
            .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
            .expect("owner-grant crossing")
            .is_none()
    );
    let rerun = census();
    assert_eq!(
        (rerun.reruns, rerun.sealed, rerun.refused),
        (1, 1, 0),
        "the owner-grant crossing probed the flagged exec, which reran and sealed: {rerun:?}"
    );

    // 5. The successor runs to its exit; the parent reaps it and exits 0.
    run_until_idle_within(
        4096,
        &factory,
        cpu1,
        || {
            let exit = child.fixture_run_idle_peer().expect("successor");
            if matches!(exit, CarrierRunExit::PhysicalDoorbell { .. }) {
                assert!(
                    child
                        .service_doorbell_with_host_file(
                            StoppedSeat::IdlePeer,
                            &exit,
                            |_, _| {},
                            &mut host_file,
                            &mut load,
                        )
                        .expect("successor service")
                        .is_none()
                );
            }
            exit
        },
        || false,
    );
    assert_eq!(
        census().adopted,
        1,
        "the successor was adopted: {:?}",
        census()
    );
}

fn quarantined_child_vacate_wakes_a_parked_fault(contention: VacateContention) {
    use carrick_sched_core::Claim;
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    use carrick_vmm_kvm::cpl0_boot::PhysicalCrossingFamily;

    let elf = native_exit_fixture("native_quarantined_child_table_shortage.S");
    let (parts, root_tid, _dispatcher) =
        native_exit_workers_in(&elf, None, Some(2 * 1024 * 1024), false);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let child_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let cpu0 = carrick_guest_arch::CpuId::new(0);
    let cpu1 = carrick_guest_arch::CpuId::new(1);
    let mut parent = factory.claim(0).expect("root executor");
    let mut child = factory.claim(1).expect("peer executor");
    let task = root.binding().task();
    parent.cpu_mut().load(root).expect("load root");
    let counters = || factory.fork_stock_counters().expect("fork stock counters");
    let waiters = || {
        factory
            .fork_stock_release_waiters()
            .expect("release waiters")
    };
    let capacity = || factory.fork_table_capacity().expect("table capacity");
    let retired_crossings = || {
        factory
            .physical_crossing_counts()
            .expect("crossing counts")
            .into_iter()
            .find(|(family, _)| *family == PhysicalCrossingFamily::SpaceRetired)
            .map(|(_, count)| count)
    };

    // 1. Fork. CPU 0 then stays stopped until the child has retired.
    run_to_marker(&mut parent, task, 1, &factory);
    factory
        .fixture_pin_native_thread(child_tid, cpu1)
        .expect("pin child to CPU 1");

    // 2. The child touches its slots and exits. Serve its crossings up to
    //    and including the retire crossing, then hold CPU 1 stopped there:
    //    the child is quarantined and still installed on slot 1.
    let mut retired = false;
    for _ in 0..4096 {
        let exit = child.fixture_run_idle_peer().expect("child run");
        match &exit {
            CarrierRunExit::PhysicalDoorbell { port, .. } => {
                let port = *port;
                assert!(
                    child
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("child doorbell")
                        .is_none()
                );
                if port == carrick_el1_abi::NATIVE_CHILD_RETIRE_PORT {
                    retired = true;
                    break;
                }
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected child exit before retire: {other:?}"),
        }
    }
    assert!(retired, "child reached its retire crossing");
    let quarantined = counters();
    assert_eq!(
        (
            quarantined.quarantined_children,
            quarantined.returned_children
        ),
        (1, 0),
        "the retire crossing quarantined the still-installed child: {quarantined:?}"
    );

    // 3. The parent touches its slots until the window is spent; with only
    //    the quarantined child's tables returnable, it parks, never faults.
    run_until_idle_within(
        4096,
        &factory,
        cpu0,
        || {
            let exit = parent
                .fixture_run_loaded(task)
                .expect("parent touches under the quarantine")
                .exit;
            if matches!(exit, CarrierRunExit::PhysicalDoorbell { .. }) {
                assert!(
                    parent
                        .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                        .expect("parent doorbell")
                        .is_none()
                );
            }
            exit
        },
        || false,
    );
    let parked = counters();
    assert_eq!(
        waiters(),
        1,
        "the parent's fault enrolled on the stock's release: capacity {} {parked:?}",
        capacity()
    );
    assert!(
        matches!(
            factory
                .fixture_native_wait_state(root_tid)
                .expect("parent wait")
                .0,
            Claim::Parked { .. }
        ),
        "the parent parked on the reservation pool"
    );
    assert_eq!(
        retired_crossings(),
        Some(0),
        "nothing retired the space yet"
    );
    assert_eq!(
        (
            parked.descriptor_capacity_refusals,
            parked.returned_children
        ),
        (0, 0),
        "a quarantined child's tables are returnable: not now, never a refusal: {parked:?}"
    );

    // 4. Resume only CPU 1: the child leaves its slot in ring, settles its
    //    own exit work (a `WORK_PORT` crossing, which also drains) and idles.
    //    The vacate itself must return the tables and wake the parent: no
    //    later, unrelated crossing may be what delivers the wake.
    if contention == VacateContention::NotificationBorrower {
        // The borrower holds the child's notification lease across the
        // vacate's in-ring retirement, its space-retired crossing and the
        // carrier's service of that crossing, and releases it only after.
        factory
            .fixture_with_quarantined_notifications_borrowed(|| {
                let first = (0..64)
                    .map(|_| child.fixture_run_idle_peer().expect("child vacate"))
                    .find(|exit| matches!(exit, CarrierRunExit::PhysicalDoorbell { .. }))
                    .expect("child crossing under the borrow");
                assert!(
                    matches!(
                        first,
                        CarrierRunExit::PhysicalDoorbell { port, .. }
                            if port == carrick_el1_abi::NATIVE_SPACE_RETIRED_PORT
                    ),
                    "the vacate retired the space and crossed: {first:?}, {:?}",
                    counters()
                );
                assert!(
                    child
                        .service_doorbell(StoppedSeat::IdlePeer, &first, |_, _| {})
                        .expect("space-retired crossing under the borrow")
                        .is_none()
                );
                assert_eq!(
                    (retired_crossings(), waiters(), counters().returned_children),
                    (Some(1), 0, 1),
                    "the space-retired crossing reclaimed the tables and woke the \
                     parent while the borrower still held the lease: {:?}",
                    counters()
                );
            })
            .expect("borrow the quarantined child's notifications");
    }
    if contention == VacateContention::HostRoot {
        // The host holds the child's root while CPU 1 runs to its first
        // crossing; that crossing is serviced only after the hold ends, as
        // the custody it takes would make it wait.
        let first = factory
            .fixture_with_quarantined_root_held(|| {
                (0..64)
                    .map(|_| child.fixture_run_idle_peer().expect("child vacate"))
                    .find(|exit| matches!(exit, CarrierRunExit::PhysicalDoorbell { .. }))
                    .expect("child crossing under the host's hold")
            })
            .expect("hold the quarantined child's root");
        assert!(
            matches!(
                first,
                CarrierRunExit::PhysicalDoorbell { port, .. }
                    if port == carrick_el1_abi::NATIVE_SPACE_RETIRED_PORT
            ),
            "the host-held retirement crossed to wait for the hold, \
             not on to exit work: {first:?}, {:?}",
            counters()
        );
        assert_eq!(
            (retired_crossings(), waiters(), counters().returned_children),
            (Some(0), 1, 0),
            "nothing retired under the hold"
        );
        assert!(
            child
                .service_doorbell(StoppedSeat::IdlePeer, &first, |_, _| {})
                .expect("space-retired crossing after the hold")
                .is_none()
        );
    }
    run_until_idle_within(
        4096,
        &factory,
        cpu1,
        || {
            let exit = child.fixture_run_idle_peer().expect("child vacate");
            if let CarrierRunExit::PhysicalDoorbell { port, .. } = &exit
                && *port == carrick_x86::cpl0_entry::WORK_PORT
            {
                assert_eq!(
                    (waiters(), counters().returned_children),
                    (0, 1),
                    "the child's slot vacate, not its later exit-work crossing, \
                     reclaimed its tables and woke the parent: {:?}",
                    counters()
                );
            }
            if matches!(exit, CarrierRunExit::PhysicalDoorbell { .. }) {
                assert!(
                    child
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("child vacate doorbell")
                        .is_none()
                );
            }
            exit
        },
        || false,
    );
    let vacated = counters();
    assert_eq!(
        retired_crossings(),
        Some(1 + u64::from(contention == VacateContention::HostRoot)),
        "exactly the child's last slot vacate retired its space and crossed, \
         after one crossing for the host's hold"
    );
    assert_eq!(
        (waiters(), vacated.returned_children),
        (0, 1),
        "the child's slot vacate reclaimed its quarantined tables and woke the \
         parked parent: {vacated:?}"
    );

    // 5. The parent reruns its touch, finishes every slot and exits 0.
    run_to_marker(&mut parent, task, 2, &factory);
    let status = (0..256)
        .find_map(|_| {
            let exit = parent
                .fixture_run_loaded(task)
                .expect("parent completion")
                .exit;
            match exit {
                CarrierRunExit::PhysicalDoorbell { .. } => parent
                    .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                    .expect("parent completion doorbell"),
                CarrierRunExit::Kick => None,
                other => panic!("unexpected parent exit: {other:?}"),
            }
        })
        .expect("root exit");
    assert_eq!(
        status,
        carrick_vmm_kvm::cpl0_boot::PhysicalProcessExit::Exited(
            carrick_sched_core::process::TerminationStatus::exited(0)
        )
    );
    assert_eq!(counters().descriptor_capacity_refusals, 0);
}

fn assert_root_hint_exact(outcome: &carrick_runtime::prepare::PreparedKvmPoolOutcome, who: &str) {
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    let load =
        |counter: &std::sync::atomic::AtomicU64| counter.load(std::sync::atomic::Ordering::Acquire);
    assert_eq!(
        outcome.run.exit_code,
        0,
        "{who}: 38=mmap refused, 92=placed elsewhere, 91=later step, 100+=exec errno. \
         mmap refused={}, anonymous leaves={:?}",
        load(&counters.refused[9]),
        counters.anonymous_leaves.each_ref().map(load),
    );
    assert_eq!(
        load(&counters.anonymous_leaves[carrick_el1_abi::AnonymousLeave::RootDeclined as usize]),
        0,
        "{who}: the shared reservation owner served the hint"
    );
}

/// #1846 (V8's `Check failed: 0 == ret`): a live native child's `madvise`
/// is served in ring. Its inherited written page, a PROT_NONE guard page and
/// a touched RW page each read zero after `MADV_DONTNEED`; the live parent's
/// copy is unchanged. A refused `madvise` exits with its errno (38).
#[test]
fn serial_host_native_child_madvise_dontneed_stays_in_ring() {
    native_child_madvise(&[], 7);
}

/// #3312: a live native child discards a touched RW page (its range becomes
/// an owed return), touches it again (a new frame) and then edits it, which
/// settles the owed return. The settlement must return only the retired
/// frame and keep the new page: the child reads its new bytes and exits 0,
/// and the carrier does not die on `holds a live terminal`.
#[test]
fn serial_host_native_child_retouch_after_dontneed_survives_owed_settlement() {
    native_child_madvise(&["-DOWED_RETOUCH"], 7);
}

/// DONTFORK removes only the advised page from a real child. DOFORK restores
/// inheritance of a subrange, and the live parent retains all its bytes.
#[test]
fn serial_host_native_child_madvise_dontfork_omits_page() {
    native_child_madvise(&["-DFORK_ADVICE"], 9);
}

#[test]
fn serial_host_native_child_madvise_dontdump_is_counted_enosys() {
    const NR: usize = 28;
    let elf = native_exit_fixture_with_flags("native_child_madvise.S", &["-DUNROUTED_ADVICE"]);
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 256, ROOT_AFFINITY_IDLE_PEER)
        .expect("native fork and MADV_DONTDUMP");
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    let load =
        |counter: &std::sync::atomic::AtomicU64| counter.load(std::sync::atomic::Ordering::Acquire);
    let census = (
        load(&counters.refused[NR]),
        load(&counters.refused_child[NR]),
        load(&counters.venue_refused[NR]),
        load(&counters.venue_refused_child[NR]),
    );
    assert_eq!(
        (outcome.run.exit_code, census),
        (0, (1, 1, 0, 0)),
        "77 means the child did not receive -ENOSYS; census is (ring, child ring, venue, child venue)"
    );
    assert_eq!(
        load(&counters.anonymous_leaves[carrick_el1_abi::AnonymousLeave::RootDeclined as usize]),
        1,
        "the shared reservation owner declined the advice"
    );
}

fn native_child_madvise(flags: &[&str], expected_advice: u64) {
    let elf = native_exit_fixture_with_flags("native_child_madvise.S", flags);
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 256, ROOT_AFFINITY_IDLE_PEER)
        .expect("native fork and madvise");
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    let load =
        |counter: &std::sync::atomic::AtomicU64| counter.load(std::sync::atomic::Ordering::Acquire);
    assert_eq!(
        outcome.run.exit_code,
        0,
        "38=madvise refused, 60..69 and 71..76=fixture stage; madvise served={}, refused={}, anonymous leaves={:?}",
        load(&counters.served[233]),
        load(&counters.refused[28]),
        counters.anonymous_leaves.each_ref().map(load),
    );
    assert_eq!(
        load(&counters.refused[28]),
        0,
        "x86 native madvise must not be refused"
    );
    assert_eq!(
        load(&counters.served[233]),
        expected_advice,
        "all advice calls ran in ring"
    );
}

// Production child entropy service, including CPL0 entry and host completion.
#[test]
fn serial_host_native_child_getrandom_default_returns_eight_bytes() {
    native_child_entropy_witness(
        "serial_host_native_child_getrandom_default_returns_eight_bytes",
        &[],
    );
}

#[test]
fn serial_host_native_child_getrandom_nonblock_returns_eight_bytes() {
    native_child_entropy_witness(
        "serial_host_native_child_getrandom_nonblock_returns_eight_bytes",
        &["-DENTROPY_FLAGS=1"],
    );
}

#[test]
fn serial_host_native_root_getrandom_returns_eight_bytes() {
    native_child_entropy_witness(
        "serial_host_native_root_getrandom_returns_eight_bytes",
        &["-DENTROPY_ROOT=1"],
    );
}

#[test]
fn serial_host_native_child_getrandom_readonly_returns_efault() {
    native_child_entropy_witness(
        "serial_host_native_child_getrandom_readonly_returns_efault",
        &["-DENTROPY_READONLY=1"],
    );
}

#[test]
fn serial_host_native_child_getrandom_cow_preserves_parent() {
    native_child_entropy_witness(
        "serial_host_native_child_getrandom_cow_preserves_parent",
        &["-DENTROPY_COW=1"],
    );
}

#[test]
fn serial_host_native_child_getrandom_lazy_output_returns_eight_bytes() {
    native_child_entropy_witness(
        "serial_host_native_child_getrandom_lazy_output_returns_eight_bytes",
        &["-DENTROPY_LAZY=1"],
    );
}

#[test]
fn serial_host_native_child_getrandom_boundary_returns_accessible_prefix() {
    native_child_entropy_witness(
        "serial_host_native_child_getrandom_boundary_returns_accessible_prefix",
        &["-DENTROPY_PREFIX=1"],
    );
}

#[test]
fn serial_host_native_root_getrandom_lazy_output_returns_eight_bytes() {
    native_child_entropy_witness(
        "serial_host_native_root_getrandom_lazy_output_returns_eight_bytes",
        &["-DENTROPY_ROOT=1", "-DENTROPY_LAZY=1"],
    );
}

/// #1808: a production x86 fork child's relative nanosleep parks on the
/// shared sleep owner and its timer returns 0; it is never forwarded.
#[test]
fn serial_host_native_child_nanosleep_returns_zero() {
    native_child_sleep_witness("serial_host_native_child_nanosleep_returns_zero", &[]);
}

#[test]
fn serial_host_native_child_zero_nanosleep_returns_zero() {
    native_child_sleep_witness(
        "serial_host_native_child_zero_nanosleep_returns_zero",
        &["-DSLEEP_ZERO=1"],
    );
}

#[test]
fn serial_host_native_root_and_child_clock_getres() {
    native_child_sleep_witness_with_exit(
        "serial_host_native_root_and_child_clock_getres",
        "native_child_sleep.S",
        &["-DCLOCK_GETRES=1"],
        8,
    );
}

#[test]
fn serial_host_native_root_and_child_monotonic_clock_gettime() {
    native_child_sleep_witness_with_exit(
        "serial_host_native_root_and_child_monotonic_clock_gettime",
        "native_child_sleep.S",
        &["-DMONOTONIC_GETTIME=1"],
        0,
    );
}

/// #2028: a live root and its live native fork child read every clock id
/// through raw `clock_gettime` (228), the call a libc makes for a clock the
/// vDSO does not serve, and get native Linux's answers: COARSE, BOOTTIME,
/// ALARM and TAI values on their base clock, their own CPU clocks by static
/// and dynamic id, EINVAL and EFAULT in Linux's order. Exit 38 (root) or
/// 138 (child) is a counted ENOSYS: the npm row's top refusal.
#[test]
fn serial_host_native_root_and_child_clock_gettime_every_clock_id() {
    native_child_sleep_witness_with_exit(
        "serial_host_native_root_and_child_clock_gettime_every_clock_id",
        "native_clock_ids.S",
        &[],
        8,
    );
}

#[test]
fn serial_host_native_root_and_child_vdso_monotonic_matches_raw_clock() {
    native_child_sleep_witness_with_exit(
        "serial_host_native_root_and_child_vdso_monotonic_matches_raw_clock",
        "native_vdso_clock.S",
        &[],
        8,
    );
}

#[test]
fn serial_host_native_root_and_child_vdso_realtime_matches_raw_clock() {
    native_child_sleep_witness_with_exit(
        "serial_host_native_root_and_child_vdso_realtime_matches_raw_clock",
        "native_vdso_clock.S",
        &["-DCLOCK_REALTIME_WITNESS=1"],
        8,
    );
}

/// #2618: the x86 root has no vDSO fallback of its own for a raw
/// `syscall(228, CLOCK_REALTIME)`; the ring serves it (ENOSYS before).
#[test]
fn serial_host_native_root_raw_realtime_clock_gettime() {
    native_child_sleep_witness_with_exit(
        "serial_host_native_root_raw_realtime_clock_gettime",
        "native_root_realtime.S",
        &[],
        8,
    );
}

/// #2618: the syscall realtime clock is carrier calibration, not user
/// memory. The root unmaps its vvar page, then it and a native fork child
/// must still read the real wall clock.
#[test]
fn serial_host_native_root_and_child_realtime_survive_an_unmapped_vvar() {
    native_child_sleep_witness_with_exit(
        "serial_host_native_root_and_child_realtime_survive_an_unmapped_vvar",
        "native_root_realtime.S",
        &["-DUNMAPPED_VVAR=1"],
        8,
    );
}

/// The ring's realtime word follows the container clock after the carrier
/// published its load-time calibration: the domain is moved to 2100-01-01
/// after load (the load-time word carries no delta), and raw REALTIME,
/// REALTIME_COARSE, `gettimeofday` and `time` in the root and in a native
/// fork child read the moved clock. Each guest then tries `clock_settime`,
/// which x86 leaves unserved today (#1981); a served set must move every
/// later read, including the root's after the child's step.
#[test]
fn serial_host_native_root_and_child_realtime_follow_clock_settime() {
    let Some(exit) = run_bounded_realtime_set_witness(
        "serial_host_native_root_and_child_realtime_follow_clock_settime",
        &[],
    ) else {
        return;
    };
    assert_eq!(
        exit, 8,
        "realtime after the domain moved (93 means a ring read kept the load-time wall clock)"
    );
}

/// Characterises today's x86 lane (#2700): a root and a native fork child
/// calling `clock_settime(CLOCK_REALTIME)` (227) and `settimeofday` (164)
/// both get ENOSYS, and no ring realtime read moves off the container clock.
/// While no guest can set the clock, a stale ring REALTIME word after a set
/// cannot be observed; the publish guard is `ClockDomain`'s single writer
/// (`clock_changes_republish_the_x86_zone_realtime_word`). Exit 97 means a
/// set was served: serve-side republication then needs its own witness.
#[test]
fn serial_host_native_root_and_child_clock_settime_and_settimeofday_are_unserved() {
    let Some(exit) = run_bounded_realtime_set_witness(
        "serial_host_native_root_and_child_clock_settime_and_settimeofday_are_unserved",
        &["-DREQUIRE_UNSERVED=1"],
    ) else {
        return;
    };
    assert_ne!(
        exit, 97,
        "x86 now serves a guest clock set: the ring realtime word must follow it (#2618 P0-1)"
    );
    assert_eq!(
        exit, 8,
        "both sets ENOSYS and every ring read on the container clock (93 stale, 100+errno refused)"
    );
}

/// Run `native_realtime_set.S` with `flags` in a bounded child test process,
/// with the container clock moved to the fixture's TARGET before load.
/// Returns the guest exit code inside the child process, for the caller's
/// assertions, and `None` in the parent once that child passed.
fn run_bounded_realtime_set_witness(test: &str, flags: &[&str]) -> Option<i32> {
    if !in_bounded_child(test, Duration::from_secs(15)) {
        return None;
    }
    let elf = native_exit_fixture_with_flags("native_realtime_set.S", flags);
    let program = carrick_mem::elf::ElfProgram::load(&elf, ELF_X86_64_MACHINE, &|_| None)
        .expect("ELF program");
    let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    // The fixture's TARGET: guest realtime is 2100-01-01T00:00:00Z in the
    // root's container.
    const TARGET_NS: i128 = 4_102_444_800_000_000_000;
    let now = std::time::UNIX_EPOCH.elapsed().expect("host realtime");
    dispatcher
        .capture_one_task_context()
        .expect("issued root")
        .task()
        .container()
        .clock()
        .try_set_realtime_offset_ns((TARGET_NS - now.as_nanos() as i128) as i64)
        .expect("uncontrolled clock domain");
    let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
        &program,
        512,
        kvm_pool_fixture::ROOT_AFFINITY_ANY,
        |_| {},
        dispatcher,
    )
    .map_err(|failure| failure.error)
    .expect("settime witness run");
    assert!(outcome.run.stdout.is_empty());
    assert!(outcome.run.stderr.is_empty());
    Some(outcome.run.exit_code)
}

#[test]
fn serial_host_native_exec_successor_vdso_realtime_matches_raw_clock() {
    let directory = tempfile::tempdir().expect("successor directory");
    let successor = directory.path().join("successor");
    let image = native_exit_fixture_with_flags(
        "native_vdso_clock.S",
        &["-DEXEC_SUCCESSOR=1", "-DCLOCK_REALTIME_WITNESS=1"],
    );
    carrick_test_support::executable::write_executable_mode(&successor, &image, 0o700);
    let path = format!("-DSUCCESSOR_PATH=\"{}\"", successor.display());
    let elf = native_exit_fixture_with_flags(
        "native_vdso_clock.S",
        &[&path, "-DCLOCK_REALTIME_WITNESS=1"],
    );
    let outcome = run_exec_fixture(&elf, 128);
    assert_eq!(
        outcome.run.exit_code, 8,
        "root, child and successor realtime"
    );
}

#[test]
fn serial_host_native_root_and_child_gettimeofday_matches_vdso() {
    native_child_sleep_witness_with_exit(
        "serial_host_native_root_and_child_gettimeofday_matches_vdso",
        "native_vdso_clock.S",
        &["-DREALTIME_ALIASES_WITNESS=1"],
        8,
    );
}

#[test]
fn serial_host_native_root_and_child_time_matches_vdso() {
    native_child_sleep_witness_with_exit(
        "serial_host_native_root_and_child_time_matches_vdso",
        "native_vdso_clock.S",
        &["-DREALTIME_ALIASES_WITNESS=1", "-DLEGACY_TIME_WITNESS=1"],
        8,
    );
}

#[test]
fn serial_host_native_root_and_child_cputime_and_times() {
    native_oracle_witness(
        "serial_host_native_root_and_child_cputime_and_times",
        "native_cputime_times.S",
    );
}

/// #2028: MONOTONIC and BOOTTIME keep one epoch across a fork (root T0 <=
/// child T1 <= root T2), and a CPU clock reads the task it names, sampled as
/// it asks: a busy child's process clock against its idle parent's, a busy
/// worker thread's clock against its parked sibling's, a zombie's final time,
/// and EINVAL for a reaped pid, a missing pid, a non-leader tid as a process,
/// and another process's thread. Exit 38 or 138 is a counted ENOSYS.
#[test]
fn serial_host_native_cpu_clocks_read_the_named_task() {
    native_oracle_witness(
        "serial_host_native_cpu_clocks_read_the_named_task",
        "native_cpu_clock_owners.S",
    );
}

/// Run `fixture` natively on this Linux host first (the oracle must exit
/// 8), then under carrick, bounded in a child test process so a lost wake
/// fails instead of hanging CI.
fn native_oracle_witness(test: &str, fixture: &str) {
    if !in_bounded_child(test, Duration::from_secs(15)) {
        return;
    }
    let elf = native_exit_fixture_with_flags(fixture, &[]);
    let directory = tempfile::tempdir().expect("oracle directory");
    let oracle = directory.path().join("native_oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o700);
    let linux_status = std::process::Command::new(&oracle)
        .status()
        .expect("run native Linux oracle");
    assert_eq!(
        linux_status.code(),
        Some(8),
        "native Linux oracle exit code for {fixture}"
    );
    let outcome = run_pool_fixture(&elf, 512);
    assert_eq!(
        outcome.run.exit_code, 8,
        "{fixture} result under carrick (38 means ENOSYS)"
    );
    assert!(outcome.run.stdout.is_empty());
    assert!(outcome.run.stderr.is_empty());
}

/// A root the scheduler never switched in keeps its CPU-time accounting
/// across a host crossing: after polling its standard descriptors it burns
/// CPU, and raw `CLOCK_PROCESS_CPUTIME_ID` and `times` advance.
#[test]
fn serial_host_native_root_cputime_survives_a_host_crossing() {
    let elf = native_exit_fixture_with_flags("native_root_cputime_after_crossing.S", &[]);
    let directory = tempfile::tempdir().expect("oracle directory");
    let oracle = directory.path().join("native_root_cputime_after_crossing");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o700);
    let linux_status = std::process::Command::new(&oracle)
        .status()
        .expect("run native Linux oracle");
    assert_eq!(linux_status.code(), Some(8), "native Linux oracle");
    native_child_sleep_witness_with_exit(
        "serial_host_native_root_cputime_survives_a_host_crossing",
        "native_root_cputime_after_crossing.S",
        &[],
        8,
    );
}

#[test]
fn serial_host_native_exec_successor_vdso_monotonic_matches_raw_clock() {
    let directory = tempfile::tempdir().expect("successor directory");
    let successor = directory.path().join("successor");
    let image = native_exit_fixture_with_flags("native_vdso_clock.S", &["-DEXEC_SUCCESSOR=1"]);
    carrick_test_support::executable::write_executable_mode(&successor, &image, 0o700);
    let path = format!("-DSUCCESSOR_PATH=\"{}\"", successor.display());
    let elf = native_exit_fixture_with_flags("native_fork_exec.S", &[&path]);
    let outcome = run_exec_fixture(&elf, 128);
    assert_eq!(outcome.run.exit_code, 8, "successor vDSO result");
}

/// An expired monotonic deadline completes immediately in CPL0.
#[test]
fn serial_host_native_child_expired_absolute_clock_nanosleep_returns_zero() {
    native_child_sleep_witness_with_exit(
        "serial_host_native_child_expired_absolute_clock_nanosleep_returns_zero",
        "native_child_sleep.S",
        &["-DSLEEP_ABSOLUTE=1"],
        8,
    );
}

#[test]
fn serial_host_native_child_absolute_monotonic_clock_nanosleep_reaches_deadline() {
    native_child_sleep_witness_with_exit(
        "serial_host_native_child_absolute_monotonic_clock_nanosleep_reaches_deadline",
        "native_child_sleep.S",
        &["-DSLEEP_FUTURE_ABSOLUTE=1"],
        8,
    );
}

/// The routed x86 child `clock_nanosleep` answers each clock and flag class
/// with the errno number Linux gives (or the counted refusal where the ring
/// has no authority); the fixture's table lists the rows.
#[test]
fn serial_host_native_child_clock_nanosleep_clocks_and_flags_match_linux() {
    native_child_sleep_witness_with_exit(
        "serial_host_native_child_clock_nanosleep_clocks_and_flags_match_linux",
        "native_child_sleep_witness.S",
        &["-DSLEEP_CLOCK_TABLE=1"],
        8,
    );
}

/// The raw KVM fixture supplies no executable custody. The child's staged
/// readlinkat must be counted as ENOSYS without forwarding or touching the
/// output buffer. The CLI integration witness covers the retained executable.
#[test]
fn serial_host_native_child_readlink_exe_is_a_counted_refusal() {
    const TEST: &str = "serial_host_native_child_readlink_exe_is_a_counted_refusal";
    if !in_bounded_child(TEST, Duration::from_secs(10)) {
        return;
    }
    // Refusals count by native ordinal, forwards by canonical ordinal.
    const READLINKAT_X86: usize = 267;
    const READLINKAT: usize = 78;
    let elf = native_exit_fixture("native_child_readlink_exe.S");
    let outcome = run_pool_fixture(&elf, 128);
    assert_eq!(
        outcome.run.exit_code, 218,
        "child readlink result (218 is ENOSYS, 92 a written buffer, 91 another answer): {:?}",
        outcome.run
    );
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    let load =
        |counter: &std::sync::atomic::AtomicU64| counter.load(std::sync::atomic::Ordering::Acquire);
    // The claim is a counted descendant refusal, not which venue counts it.
    kvm_pool_fixture::refusal_count::assert_refused_total(
        &counters,
        READLINKAT_X86,
        1,
        1,
        "the staged readlinkat is one descendant refusal",
    );
    assert_eq!(
        load(&counters.served[READLINKAT]),
        0,
        "a staged request refused by the carrier is not counted as served"
    );
    let unrecognized = load(&counters.refused[512]);
    assert_eq!(unrecognized, 0, "readlinkat is a recognized x86 call");
    assert_eq!(
        load(&counters.forwarded[READLINKAT]),
        0,
        "readlinkat is never forwarded to the host"
    );
}

fn native_child_sleep_witness(test: &str, flags: &[&str]) {
    native_child_sleep_witness_with_exit(test, "native_child_sleep.S", flags, 8);
}

fn native_child_sleep_witness_with_exit(test: &str, fixture: &str, flags: &[&str], exit: i32) {
    // Bounded in a child test process like the entropy witness: a lost timer
    // wake must fail, never hang CI.
    if !in_bounded_child(test, Duration::from_secs(10)) {
        return;
    }
    let elf = native_exit_fixture_with_flags(fixture, flags);
    let outcome = run_pool_fixture(&elf, 128);
    assert_eq!(
        outcome.run.exit_code, exit,
        "native time result for {flags:?} (MONOTONIC_GETTIME encodes root and child in separate nibbles; 1 means ENOSYS)"
    );
    assert!(outcome.run.stdout.is_empty());
    assert!(outcome.run.stderr.is_empty());
}

fn native_child_entropy_witness(test: &str, flags: &[&str]) {
    // A parked guest need not consume the pool's exit budget. Bound the whole
    // fixture in a separate test process so a lost child wake cannot hang CI.
    // timeout owns that process group; KVM workers are threads in that process.
    if !in_bounded_child(test, Duration::from_secs(10)) {
        return;
    }
    let elf = native_exit_fixture_with_flags("native_child_entropy.S", flags);
    let outcome = run_pool_fixture(&elf, 128);
    assert_eq!(
        outcome.run.exit_code, 8,
        "child getrandom result (218 means ENOSYS)"
    );
    assert!(outcome.run.stdout.is_empty());
    assert!(outcome.run.stderr.is_empty());
}

/// #1845 single-lane check for x86 `pipe2`. The production CPL0 lane serves
/// a native `pipe2` in ring, through the shared constructor in
/// `carrick-el1-linux`, and that constructor binds no readiness lane on x86
/// (the native dispatch has no scheduler zone). So the readiness-lane lock
/// whose contention #1952 turns into a retained host create is never taken
/// by x86 `pipe2`: a live host party of the recycled slot's previous
/// incarnation holds both of its lanes in the production native zone for
/// the whole run, and `pipe2` still returns the pair (3, 4) on the popped
/// slot without waiting for it. The fixture then closes both
/// ends: a release's wake for a lane never bound to the new incarnation
/// (#2082) takes no lock either, so the previous incarnation's holder cannot
/// stall it. Write/read on that pair is #1756.
#[test]
fn native_pipe2_takes_no_readiness_lane_lock_held_by_a_previous_incarnation() {
    use carrick_el1_abi::ipc::{IpcBacking, pipe::End};
    const HOLD_BOUND: std::time::Duration = std::time::Duration::from_secs(20);
    let elf = native_exit_fixture("native_pipe2.S");
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    let owner = dispatcher
        .capture_one_task_context()
        .expect("issued root")
        .kernel()
        .ipc()
        .expect("IPC owner");
    // Free one pipe so the guest's create pops its slot (LIFO) as the next
    // incarnation, exactly as a released pipe's slot is recycled.
    let old = owner.create_pipe(65536).expect("previous incarnation");
    for end in [End::Reader, End::Writer] {
        owner
            .release(IpcBacking::Pipe { object: old, end }.encode())
            .expect("release previous incarnation");
    }
    let hold = std::sync::Mutex::new(None);
    let started = std::time::Instant::now();
    let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
        &program,
        128,
        ROOT_AFFINITY_LOADED,
        |carrier| {
            *hold.lock().unwrap() = Some(
                carrier
                    .fixture_hold_ipc_readiness_lanes(old, HOLD_BOUND)
                    .expect("hold both lanes of the previous incarnation"),
            );
        },
        dispatcher,
    )
    .map_err(|failure| failure.error)
    .expect("native pipe2 run");
    let elapsed = started.elapsed();
    let hold = hold.lock().unwrap().take().expect("holder started");
    assert!(
        hold.release(),
        "the holder gave up at its {HOLD_BOUND:?} bound before pipe2 returned \
         (run took {elapsed:?}): x86 pipe2 waited on a held readiness-lane lock"
    );
    assert_eq!(
        outcome.run.exit_code, 7,
        "pipe2 fixture status (38 is ENOSYS, 90 a pair other than (3, 4))"
    );
    // The guest's pipe popped the recycled slot: closing both ends freed it
    // again, so the next create pops the same index two incarnations on.
    let next = owner.create_pipe(65536).expect("next incarnation");
    assert_eq!(
        (next.index(), next.generation()),
        (old.index(), old.generation().wrapping_add(2)),
        "the guest's pipe2 used the recycled slot whose lanes were held"
    );
}

fn native_exit_fixture(name: &str) -> Vec<u8> {
    native_exit_fixture_with_flags(name, &[])
}

/// #1093 S4c: exercise exec from a real ring-born child, with its parent
/// alive in wait4. A returned exec errno is propagated as the run exit code.
#[test]
fn native_fork_child_execs_static_successor() {
    let directory = tempfile::tempdir().expect("successor directory");
    let successor = directory.path().join("successor");
    let marker = native_exit_fixture("native_exec_marker.S");
    carrick_test_support::executable::write_executable_mode(&successor, &marker, 0o700);
    let define = format!("-DSUCCESSOR_PATH=\"{}\"", successor.display());
    let elf = native_exit_fixture_with_flags("native_fork_exec.S", &[&define]);
    let outcome = run_exec_fixture(&elf, 32);
    assert_eq!(outcome.run.exit_code, 0, "child exec returned errno");
    assert_eq!(outcome.run.stdout, b"X\n");
    assert!(outcome.run.stderr.is_empty());
    // #2305: one receipt, reserved at claim, sealed, adopted and settled with
    // the ring's complete commit effects, which discharge the signal reset.
    let census = outcome
        .physical
        .exec_owner_census()
        .expect("exec owner census");
    assert_eq!(
        (
            census.reserved,
            census.sealed,
            census.adopted,
            census.retired(),
            census.settled,
            census.signal_resets_discharged,
            census.short_effects,
        ),
        (1, 1, 1, 1, 1, 1, 0),
        "exec owner census: {census:?}"
    );
}

/// #2235: a child's exec refused before the arm returns execve(2)'s errno
/// and the child's old image runs on: it exits with that errno, which the
/// parent collects and propagates. Missing is ENOENT (2); a non-ELF file is
/// ENOEXEC (8). Before the native exec service both were ENOSYS (38).
#[test]
fn native_fork_child_exec_refusals_return_their_errno_to_the_old_image() {
    let directory = tempfile::tempdir().expect("successor directory");
    let text = directory.path().join("text");
    carrick_test_support::executable::write_executable_mode(&text, b"not an executable\n", 0o700);
    for (path, errno) in [(directory.path().join("absent"), 2), (text, 8)] {
        let define = format!("-DSUCCESSOR_PATH=\"{}\"", path.display());
        let elf = native_exit_fixture_with_flags("native_fork_exec.S", &[&define]);
        let outcome = run_exec_fixture(&elf, 32);
        assert_eq!(
            (outcome.run.exit_code, outcome.run.stdout.as_slice()),
            (errno, b"".as_slice()),
            "{}: the child's exec returns {errno}; 38 is ENOSYS",
            path.display()
        );
        // #2305: the loader's refusal retires the receipt reserved at claim,
        // unsealed; nothing else was owed.
        let census = outcome
            .physical
            .exec_owner_census()
            .expect("exec owner census");
        assert_eq!(
            (
                census.reserved,
                census.sealed,
                census.refused,
                census.retired()
            ),
            (1, 0, 1, 1),
            "{}: exec owner census: {census:?}",
            path.display()
        );
    }
}

/// #2235: the successor and parent exchange blocked signals while both are live,
/// before the parent collects the child's successful replacement status.
#[test]
fn native_fork_child_execs_while_parent_keeps_running() {
    let directory = tempfile::tempdir().expect("successor directory");
    let successor = directory.path().join("successor");
    let marker = native_exit_fixture("native_exec_live_successor.S");
    carrick_test_support::executable::write_executable_mode(&successor, &marker, 0o700);
    let define = format!("-DSUCCESSOR_PATH=\"{}\"", successor.display());
    let elf = native_exit_fixture_with_flags("native_fork_exec_live.S", &[&define]);
    let outcome = run_exec_fixture(&elf, 128);
    let counters = outcome.physical.syscall_counters().expect("exec census");
    let exec_calls = counters.served[59].load(std::sync::atomic::Ordering::Acquire)
        + counters.refused[59].load(std::sync::atomic::Ordering::Acquire);
    assert!(
        exec_calls > 0,
        "the two-live-process witness must reach execve"
    );
    assert_eq!(outcome.run.exit_code, 0, "two-live-process exec failed");
    assert_eq!(outcome.run.stdout, b"live-exec-ok\n");
    assert!(outcome.run.stderr.is_empty());
}

/// #2799 lead 2: the run root exits its group while its forked child's exec is
/// anywhere between claim and adoption. Two live processes; the root never
/// waits. Whatever instant the exit lands on, the carrier must finish with the
/// root's status and every receipt the exec owner reserved must be retired: a
/// row still live at teardown keeps its prepared successor's frames. A row the
/// ring never adopted is retired by the carrier's exit.
#[test]
fn native_fork_child_exec_outlived_by_its_exiting_root_retires_every_preparation() {
    let directory = tempfile::tempdir().expect("successor directory");
    let successor = directory.path().join("successor");
    let marker = native_exit_fixture("native_exec_marker.S");
    carrick_test_support::executable::write_executable_mode(&successor, &marker, 0o700);
    let define = format!("-DSUCCESSOR_PATH=\"{}\"", successor.display());
    let mut observed = Vec::new();
    for spin in [0_u32, 1 << 4, 1 << 8, 1 << 11, 1 << 14, 1 << 17, 1 << 20] {
        let spin_define = format!("-DPARENT_SPIN={spin}");
        let elf = native_exit_fixture_with_flags(
            "native_fork_exec_root_exits.S",
            &[&define, &spin_define],
        );
        for affinity in [ROOT_AFFINITY_LOADED, kvm_pool_fixture::ROOT_AFFINITY_ANY] {
            let outcome = run_exec_fixture_with_affinity(&elf, 1 << 16, affinity);
            assert_eq!(
                outcome.run.exit_code, 0,
                "spin {spin} affinity {affinity}: the root's own exit status (91 is a refused pipe, fork or read)"
            );
            let census = outcome
                .physical
                .exec_owner_census()
                .expect("exec owner census");
            // The sweep's evidence, one line per run under `--nocapture`.
            println!("root-exits spin={spin} affinity={affinity} {census:?}");
            observed.push((spin, affinity, census));
        }
    }
    let live = observed
        .iter()
        .filter(|(_, _, census)| census.unretired() != 0)
        .collect::<Vec<_>>();
    assert!(
        live.is_empty(),
        "exec preparations still live at carrier exit (spin, affinity, census): {live:?}; every run: {observed:?}"
    );
    assert!(
        observed.iter().any(|(_, _, census)| census.reserved != 0),
        "no run reached the child's exec, so the sweep proved nothing: {observed:?}"
    );
}

/// #2655: a root whose fork needs more residency rows than one table segment
/// holds must fork, and both processes must run on. The fixture commits
/// 2,400 one-page mappings that share no grant window, so the parent holds
/// 2,400 rows and the child needs 2,400 more, against one 4,096-slot segment.
/// Before the fix the carrier died here with `physical fork source residency
/// capacity`; now it refuses "not now", the guest grows the table and the
/// fork reruns. Parent and child both write inherited pages while both live.
#[test]
fn native_fork_of_a_root_wider_than_one_residency_segment_runs_both_sides() {
    let elf = native_exit_fixture("native_fork_wide_residency.S");
    let outcome = run_exec_fixture(&elf, 1 << 20);
    assert_eq!(
        outcome.run.exit_code, 7,
        "wide fork status (9 wrong byte, 10 mmap, 12 wait4, 100 + errno fork)"
    );
    assert!(outcome.run.stderr.is_empty());
    let stock = outcome
        .physical
        .fork_stock_counters()
        .expect("fork stock counters");
    assert!(
        stock.residency_refusals > 0,
        "the fork must have outgrown the first residency segment: {stock:?}"
    );
    assert_eq!(stock.loans, stock.residency_refusals + 1, "{stock:?}");
    // #3231: the census records each admission check against the table.
    // The parent holds a row per page and the fork asks for one more per
    // page (2,440 rows on main's fixture), so the admitted check found a
    // grown table at most half full with both.
    let residency = stock
        .residency
        .expect("the carrier checked the fork's residency");
    assert_eq!(residency.checks, stock.loans, "{residency:?}");
    assert!(residency.max_rows >= 2_400, "{residency:?}");
    assert!(residency.max_slots_used >= 2_400, "{residency:?}");
    assert!(residency.extensions >= 1, "{residency:?}");
    assert!(
        (residency.slots_used + residency.rows) * 2 <= residency.slot_capacity,
        "{residency:?}"
    );
}

/// A second live child holds fork-stock tables while this child's production
/// NATIVE_SERVICE_PORT exec parks. Retirement returns the tables and must
/// resume the exact parked record through its scheduler object queue.
#[test]
fn native_fork_child_exec_wakes_after_stock_holder_retires() {
    let directory = tempfile::tempdir().expect("successor directory");
    let successor = directory.path().join("successor");
    let marker = native_exit_fixture("native_exec_stock_successor.S");
    carrick_test_support::executable::write_executable_mode(&successor, &marker, 0o700);
    let define = format!("-DSUCCESSOR_PATH=\"{}\"", successor.display());
    let elf = native_exit_fixture_with_flags("native_fork_exec_stock.S", &[&define]);
    let outcome = run_exec_fixture_with_stock_pressure(&elf, &marker, 256);
    assert_eq!(
        outcome.run.exit_code, 0,
        "stock holder handshake must finish"
    );
    assert!(
        outcome
            .physical
            .fork_stock_counters()
            .expect("stock census")
            .successor_table_refusals
            > 0,
        "the live exec must actually park for fork stock"
    );
    assert_eq!(
        outcome.run.exit_code, 0,
        "parked exec must wake after stock return"
    );
    assert_eq!(outcome.run.stdout, b"X\n");
    // #2305: the receipt is reserved once, at claim, and the rerun seals
    // with it: a park neither mints nor drops one.
    let census = outcome
        .physical
        .exec_owner_census()
        .expect("exec owner census");
    assert!(census.parked > 0 && census.reruns > 0, "{census:?}");
    assert_eq!(
        (
            census.reserved,
            census.sealed,
            census.adopted,
            census.retired(),
            census.settled,
            census.signal_resets_discharged,
        ),
        (1, 1, 1, 1, 1, 1),
        "exec owner census: {census:?}"
    );
}

/// SIGKILL must acknowledge a parked exec's service ticket even when its
/// stock holder remains live. The parent's wait4 must collect the killed child.
#[test]
fn native_fork_child_exec_killed_while_parked_is_reaped() {
    let directory = tempfile::tempdir().expect("successor directory");
    let successor = directory.path().join("successor");
    let marker = native_exit_fixture("native_exec_stock_successor.S");
    carrick_test_support::executable::write_executable_mode(&successor, &marker, 0o700);
    let define = format!("-DSUCCESSOR_PATH=\"{}\"", successor.display());
    let elf =
        native_exit_fixture_with_flags("native_fork_exec_stock.S", &[&define, "-DCANCEL_PARKED"]);
    let outcome = run_exec_fixture_with_stock_pressure(&elf, &marker, 256);
    assert_eq!(
        outcome.run.exit_code, 0,
        "stock holder handshake must finish"
    );
    assert!(
        outcome
            .physical
            .fork_stock_counters()
            .expect("stock census")
            .successor_table_refusals
            > 0,
        "the killed exec must actually park for fork stock"
    );
    assert_eq!(outcome.run.exit_code, 0, "wait4 must reap the parked child");
    // #2305: the parked row already held its receipt; the ring's
    // cancellation retires it unsealed, so nothing Kernel-side was owed.
    let census = outcome
        .physical
        .exec_owner_census()
        .expect("exec owner census");
    assert_eq!(
        (
            census.reserved,
            census.sealed,
            census.park_cancelled,
            census.retired(),
            census.settled,
        ),
        (1, 0, 1, 1, 0),
        "exec owner census: {census:?}"
    );
}

/// A caught signal cannot cancel the outstanding exec service. Its old
/// handler is reset by exec, so SIGUSR1 terminates the successor image.
#[test]
fn native_fork_child_exec_caught_signal_while_parked() {
    parked_exec_signal_witness("-DCAUGHT_PARKED", b"X\n");
}

/// SIG_IGN survives exec: the successor must write its marker and exit zero.
#[test]
fn native_fork_child_exec_ignored_signal_while_parked() {
    parked_exec_signal_witness("-DIGNORED_PARKED", b"X\n");
}

/// A default-terminate signal cancels the service and reaps the child even
/// while its stock holder is still alive.
#[test]
fn native_fork_child_exec_default_terminate_while_parked() {
    parked_exec_signal_witness("-DTERM_PARKED", b"");
}

/// A pending caught SIGUSR1 has a lower number than fatal SIGTERM. The
/// cancelled exec must end the group without calling the old-image handler.
#[test]
fn native_fork_child_exec_fatal_signal_beats_caught_signal_while_parked() {
    native_parked_exec_linux_oracle(
        "one",
        "case=caught_then_fatal seccomp_exec_parked=1 threads=1 signaled=1 signal=15 old_image_bytes=0\n",
    );
    parked_exec_signal_witness("-DTWO_SIGNALS_PARKED", b"");
}

/// A real sibling can consume group-directed SIGTERM while the exec caller
/// remains parked. Cancellation must retire the caller without RAX=59 even
/// if the pending signal has already been dequeued by that sibling.
#[test]
fn native_fork_child_exec_sibling_fatal_signal_retires_parked_caller() {
    native_parked_exec_linux_oracle(
        "two",
        "case=sibling_fatal seccomp_exec_parked=1 threads=2 signaled=1 signal=15 old_image_bytes=0\n",
    );
    parked_exec_signal_witness("-DTWO_THREAD_TERM_PARKED", b"S\n");
}

fn native_parked_exec_linux_oracle(case: &str, expected: &str) {
    let dir = tempfile::tempdir().expect("native oracle directory");
    let binary = dir.path().join("native_exec_signal_oracle");
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/native_exec_signal_oracle.c");
    let compile = std::process::Command::new("cc")
        .args(["-O2", "-Wall", "-Wextra", "-pthread"])
        .arg(&source)
        .arg("-o")
        .arg(&binary)
        .output()
        .expect("compile native Linux oracle");
    assert!(
        compile.status.success(),
        "{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let oracle = std::process::Command::new("timeout")
        .args(["--kill-after=1", "10"])
        .arg(&binary)
        .arg(case)
        .output()
        .expect("run native Linux oracle");
    assert!(
        oracle.status.success(),
        "native Linux oracle ({case}) failed with status={:?} stdout={:?} stderr={:?}",
        oracle.status.code(),
        String::from_utf8_lossy(&oracle.stdout),
        String::from_utf8_lossy(&oracle.stderr),
    );
    assert_eq!(oracle.stdout, expected.as_bytes(), "native Linux oracle");
}

fn parked_exec_signal_witness(flag: &str, stdout: &[u8]) {
    let directory = tempfile::tempdir().expect("successor directory");
    let successor = directory.path().join("successor");
    let marker = native_exit_fixture("native_exec_stock_successor.S");
    carrick_test_support::executable::write_executable_mode(&successor, &marker, 0o700);
    let define = format!("-DSUCCESSOR_PATH=\"{}\"", successor.display());
    let elf = native_exit_fixture_with_flags("native_fork_exec_stock.S", &[&define, flag]);
    let outcome = run_exec_fixture_with_stock_pressure(&elf, &marker, 256);
    let stock = outcome
        .physical
        .fork_stock_counters()
        .expect("stock census");
    let exec_census = outcome
        .physical
        .exec_owner_census()
        .expect("exec owner census");
    assert!(
        stock.successor_table_refusals > 0,
        "the signal must reach a parked exec ({flag}): exit={}, stdout={:?}, stderr={:?}, stock={stock:?}, exec_census={exec_census:?}",
        outcome.run.exit_code,
        outcome.run.stdout,
        outcome.run.stderr
    );
    assert_eq!(
        outcome.run.exit_code, 0,
        "parked signal/wait4 result ({flag}): stdout={:?}, stderr={:?}, stock={stock:?}, exec_census={exec_census:?}",
        outcome.run.stdout, outcome.run.stderr
    );
    assert_eq!(
        outcome.run.stdout, stdout,
        "successor execution marker ({flag}): exit={}, stderr={:?}, stock={stock:?}, exec_census={exec_census:?}",
        outcome.run.exit_code, outcome.run.stderr
    );
}

/// Run the production CPL0 root, which execs `path` and exits with the
/// refused errno (38 is ENOSYS) if `execve` returns.
fn run_root_exec(path: &std::path::Path) -> carrick_runtime::prepare::PreparedKvmPoolOutcome {
    run_root_exec_with_affinity(path, ROOT_AFFINITY_LOADED)
}

fn run_root_exec_with_affinity(
    path: &std::path::Path,
    affinity: u64,
) -> carrick_runtime::prepare::PreparedKvmPoolOutcome {
    let define = format!("-DEXEC_PATH=\"{}\"", path.display());
    let elf = native_exit_fixture_with_flags("native_root_exec.S", &[&define]);
    run_exec_fixture_with_affinity(&elf, 128, affinity)
}

fn run_exec_fixture(
    elf: &[u8],
    max_exits: usize,
) -> carrick_runtime::prepare::PreparedKvmPoolOutcome {
    run_exec_fixture_with_affinity(elf, max_exits, ROOT_AFFINITY_LOADED)
}

/// Run an exec fixture with the run root schedulable on the `affinity` CPUs.
fn run_exec_fixture_with_affinity(
    elf: &[u8],
    max_exits: usize,
    affinity: u64,
) -> carrick_runtime::prepare::PreparedKvmPoolOutcome {
    let program = carrick_mem::elf::ElfProgram::load(elf, 62, &|_| None).expect("exec caller ELF");
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/"))
            .expect("host filesystem"),
    ));
    kvm_pool_fixture::try_run_program_with_dispatcher(
        &program,
        max_exits,
        affinity,
        |_| {},
        dispatcher,
    )
    .map_err(|failure| failure.error)
    .expect("production CPL0 root exec")
}

fn run_exec_fixture_with_stock_pressure(
    elf: &[u8],
    successor: &[u8],
    max_exits: usize,
) -> carrick_runtime::prepare::PreparedKvmPoolOutcome {
    use carrick_x86_cpl0_host::cpl0_boot::exec_service::X86ExecImage;
    let program =
        carrick_mem::elf::ElfProgram::load(successor, 62, &|_| None).expect("successor ELF");
    let image = X86ExecImage::from_program(&program, vec![b"/successor".to_vec()], vec![])
        .expect("successor image");
    let caller = carrick_mem::elf::ElfProgram::load(elf, 62, &|_| None).expect("exec caller ELF");
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/"))
            .expect("host filesystem"),
    ));
    let held = std::sync::Mutex::new(None);
    let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
        &caller,
        max_exits,
        ROOT_AFFINITY_LOADED,
        |carrier| {
            // Leave capacity for the two fork children and one fewer table
            // than their exec successor needs. The first child's retirement
            // must return its own tables to satisfy that exec. The carrier
            // says what the service stages for the successor: the image's
            // own demand plus the vvar and vDSO the service attaches.
            let demand = carrier
                .fixture_staged_exec_demand(image)
                .expect("staged successor demand");
            let left = demand.tables + 13;
            *held.lock().expect("held stock slot") = Some(
                carrier
                    .fixture_hold_fork_stock(left)
                    .expect("hold excess stock"),
            );
        },
        dispatcher,
    )
    .map_err(|failure| failure.error)
    .expect("stock-contended production exec");
    drop(held);
    outcome
}

/// #2142: root exec must replace the production CPL0 image, not return ENOSYS.
#[test]
fn production_root_exec_replaces_image_and_runs_static_successor() {
    root_exec_replaces_image(ROOT_AFFINITY_LOADED);
}

/// #2142 review P0: the root may run on the idle peer, which holds no root
/// custody. A root exec issued there must still run its successor.
#[test]
fn production_root_exec_on_the_idle_peer_runs_static_successor() {
    root_exec_replaces_image(ROOT_AFFINITY_IDLE_PEER);
}

/// #2142 review P0: production's root affinity (either CPU).
#[test]
fn production_root_exec_on_any_cpu_runs_static_successor() {
    root_exec_replaces_image(ROOT_AFFINITY_ANY);
}

/// The root's exec(s) adopted and settled on the lane holding the root's
/// custody: the exec owner handed none back from a lane without it.
fn assert_root_execs_settled_on_custody_lane(
    outcome: &carrick_runtime::prepare::PreparedKvmPoolOutcome,
    execs: u64,
    affinity: u64,
) {
    let census = outcome
        .physical
        .exec_owner_census()
        .expect("exec owner census");
    assert_eq!(
        (census.adopted, census.settled, census.handed_back),
        (execs, execs, 0),
        "affinity {affinity}: {census:?}"
    );
}

fn root_exec_replaces_image(affinity: u64) {
    let dir = tempfile::tempdir().expect("exec fixture directory");
    let successor = dir.path().join("successor");
    let successor_elf = native_exit_fixture("native_root_exec_successor.S");
    carrick_test_support::executable::write_executable_mode(&successor, &successor_elf, 0o700);
    let outcome = run_root_exec_with_affinity(&successor, affinity);
    assert_eq!(
        (outcome.run.exit_code, outcome.run.stdout.as_slice()),
        (0, b"root-exec-ok\n".as_slice()),
        "root exec must run the successor (affinity {affinity}); 38 is ENOSYS; census={:?}",
        outcome.physical.exec_owner_census(),
    );
    assert!(outcome.run.stderr.is_empty());
    assert_root_execs_settled_on_custody_lane(&outcome, 1, affinity);
}

/// #2142: execve(2) of a missing path fails with ENOENT and the caller keeps
/// running its old image, which exits with that errno.
#[test]
fn production_root_exec_of_a_missing_path_is_enoent() {
    let dir = tempfile::tempdir().expect("exec fixture directory");
    let outcome = run_root_exec(&dir.path().join("absent"));
    assert_eq!(
        (outcome.run.exit_code, outcome.run.stdout.as_slice()),
        (2, b"".as_slice()),
        "a missing exec path is ENOENT (2); 38 is ENOSYS"
    );
}

/// #2142: execve(2) of an executable file in no recognized format fails with
/// ENOEXEC and the caller keeps running its old image.
#[test]
fn production_root_exec_of_a_non_elf_file_is_enoexec() {
    let dir = tempfile::tempdir().expect("exec fixture directory");
    let text = dir.path().join("text");
    carrick_test_support::executable::write_executable_mode(&text, b"not an executable\n", 0o700);
    let outcome = run_root_exec(&text);
    assert_eq!(
        (outcome.run.exit_code, outcome.run.stdout.as_slice()),
        (8, b"".as_slice()),
        "a non-ELF exec is ENOEXEC (8); 38 is ENOSYS"
    );
}

/// Run `elf` natively on this x86_64 host, the Linux oracle for a root exec
/// fixture: (exit code, stdout).
fn root_exec_native_oracle(elf: &[u8]) -> (i32, Vec<u8>) {
    let dir = tempfile::tempdir().expect("native oracle directory");
    let binary = dir.path().join("root");
    carrick_test_support::executable::write_executable_mode(&binary, elf, 0o700);
    let oracle = std::process::Command::new("timeout")
        .args(["--kill-after=1", "10"])
        .arg(&binary)
        .output()
        .expect("run native Linux oracle");
    (oracle.status.code().unwrap_or(-1), oracle.stdout)
}

/// #2142: a root exec successor that execs again. The first successor is
/// the root exec fixture itself, now naming the final successor: the run
/// root replaces its image twice, the second time from an MM the first exec
/// moved into the fork stock.
#[test]
fn production_root_exec_twice_runs_the_second_successor() {
    root_exec_twice(ROOT_AFFINITY_LOADED);
}

#[test]
fn production_root_exec_twice_on_the_idle_peer_runs_the_second_successor() {
    root_exec_twice(ROOT_AFFINITY_IDLE_PEER);
}

#[test]
fn production_root_exec_twice_on_any_cpu_runs_the_second_successor() {
    root_exec_twice(ROOT_AFFINITY_ANY);
}

fn root_exec_twice(affinity: u64) {
    let dir = tempfile::tempdir().expect("exec fixture directory");
    let successor = dir.path().join("successor");
    carrick_test_support::executable::write_executable_mode(
        &successor,
        native_exit_fixture("native_root_exec_successor.S"),
        0o700,
    );
    let relay = dir.path().join("relay");
    let define = format!("-DEXEC_PATH=\"{}\"", successor.display());
    carrick_test_support::executable::write_executable_mode(
        &relay,
        native_exit_fixture_with_flags("native_root_exec.S", &[&define]),
        0o700,
    );
    let define = format!("-DEXEC_PATH=\"{}\"", relay.display());
    let elf = native_exit_fixture_with_flags("native_root_exec.S", &[&define]);
    assert_eq!(
        root_exec_native_oracle(&elf),
        (0, b"root-exec-ok\n".to_vec()),
        "native Linux oracle"
    );
    let outcome = run_exec_fixture_with_affinity(&elf, 256, affinity);
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    let load = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Acquire);
    assert_eq!(
        (outcome.run.exit_code, outcome.run.stdout.as_slice()),
        (0, b"root-exec-ok\n".as_slice()),
        "both root execs must run their successors (affinity {affinity}); 38 is ENOSYS: execve refused={} child={} venue_refused={} served={} census={:?}",
        load(&counters.refused[59]),
        load(&counters.refused_child[59]),
        load(&counters.venue_refused[59]),
        load(&counters.served[221]),
        outcome.physical.exec_owner_census(),
    );
    let census = outcome
        .physical
        .exec_owner_census()
        .expect("exec owner census");
    assert_eq!(
        (census.adopted, census.settled, census.handed_back),
        (2, 2, 0),
        "two root execs adopted and settled on the root's custody lane: {census:?}"
    );
}

/// #2142, two live threads: the run root execs while its second thread is
/// still running in user mode. Exec ends the sibling, and the successor runs
/// alone to its own exit status.
#[test]
fn production_root_exec_with_a_running_sibling_thread_runs_the_successor() {
    root_exec_with_a_running_sibling(ROOT_AFFINITY_LOADED);
}

#[test]
fn production_root_exec_on_the_idle_peer_with_a_running_sibling_runs_the_successor() {
    root_exec_with_a_running_sibling(ROOT_AFFINITY_IDLE_PEER);
}

#[test]
fn production_root_exec_on_any_cpu_with_a_running_sibling_runs_the_successor() {
    root_exec_with_a_running_sibling(ROOT_AFFINITY_ANY);
}

fn root_exec_with_a_running_sibling(affinity: u64) {
    let dir = tempfile::tempdir().expect("exec fixture directory");
    let successor = dir.path().join("successor");
    carrick_test_support::executable::write_executable_mode(
        &successor,
        native_exit_fixture("native_root_exec_successor.S"),
        0o700,
    );
    let define = format!("-DEXEC_PATH=\"{}\"", successor.display());
    let elf = native_exit_fixture_with_flags("native_root_exec_sibling.S", &[&define]);
    assert_eq!(
        root_exec_native_oracle(&elf),
        (0, b"root-exec-ok\n".to_vec()),
        "native Linux oracle"
    );
    let outcome = run_exec_fixture_with_affinity(&elf, 512, affinity);
    assert_eq!(
        (outcome.run.exit_code, outcome.run.stdout.as_slice()),
        (0, b"root-exec-ok\n".as_slice()),
        "the successor runs once its running sibling is gone (affinity {affinity}); 38 is ENOSYS; census={:?}",
        outcome.physical.exec_owner_census(),
    );
    assert!(outcome.run.stderr.is_empty());
    assert_root_execs_settled_on_custody_lane(&outcome, 1, affinity);
}

/// #3654: a root whose Kernel execution generation rolled over before its
/// exec. A preemption settles the running lease as a runnable successor
/// generation and re-keys the root's binding record to it, so the lease the
/// executor reloads is no longer the generation the record was issued at.
/// The loaded hook preempts every other loaded entry, so every quantum of
/// the predecessor (and of the first successor, for the second exec) starts
/// on a rolled-over generation, as a loaded host does at random. The exec
/// transfer must follow the running lease, and the successor runs: never
/// the `executor_exec_transfer` carrier fatal.
#[test]
fn production_root_exec_after_a_preemption_runs_the_successor() {
    root_exec_after_preemptions(
        "production_root_exec_after_a_preemption_runs_the_successor",
        RootExecPreemptionShape::Single,
    );
}

/// #3654, two live threads: the shape the loaded failure hit. The sibling is
/// running when the preempted root execs.
#[test]
fn production_root_exec_after_a_preemption_with_a_running_sibling_runs_the_successor() {
    root_exec_after_preemptions(
        "production_root_exec_after_a_preemption_with_a_running_sibling_runs_the_successor",
        RootExecPreemptionShape::RunningSibling,
    );
}

/// #3654: the first successor is itself preempted before it execs again, so
/// the second transfer starts from a successor whose generation also rolled.
#[test]
fn production_root_exec_twice_after_preemptions_runs_the_second_successor() {
    root_exec_after_preemptions(
        "production_root_exec_twice_after_preemptions_runs_the_second_successor",
        RootExecPreemptionShape::Twice,
    );
}

#[derive(Clone, Copy, Debug)]
enum RootExecPreemptionShape {
    Single,
    RunningSibling,
    Twice,
}

fn root_exec_after_preemptions(test: &str, shape: RootExecPreemptionShape) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // A lost transfer is a carrier fatal (SIGABRT): bound it in a child so
    // the failure is this witness's, with its fatal line, not the binary's.
    if !in_bounded_child(test, Duration::from_secs(30)) {
        return;
    }
    let dir = tempfile::tempdir().expect("exec fixture directory");
    let successor = dir.path().join("successor");
    carrick_test_support::executable::write_executable_mode(
        &successor,
        native_exit_fixture("native_root_exec_successor.S"),
        0o700,
    );
    let define = format!("-DEXEC_PATH=\"{}\"", successor.display());
    let (elf, execs) = match shape {
        RootExecPreemptionShape::Single => (
            native_exit_fixture_with_flags("native_root_exec.S", &[&define]),
            1,
        ),
        RootExecPreemptionShape::RunningSibling => (
            native_exit_fixture_with_flags("native_root_exec_sibling.S", &[&define]),
            1,
        ),
        RootExecPreemptionShape::Twice => {
            let relay = dir.path().join("relay");
            carrick_test_support::executable::write_executable_mode(
                &relay,
                native_exit_fixture_with_flags("native_root_exec.S", &[&define]),
                0o700,
            );
            let define = format!("-DEXEC_PATH=\"{}\"", relay.display());
            (
                native_exit_fixture_with_flags("native_root_exec.S", &[&define]),
                2,
            )
        }
    };
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("exec caller ELF");
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/"))
            .expect("host filesystem"),
    ));
    let (carrier, root) = kvm_pool_fixture::boot_program_carrier(
        &program,
        ROOT_AFFINITY_LOADED,
        |_| {},
        &dispatcher,
        None,
    );
    let entries = std::sync::Arc::new(AtomicUsize::new(0));
    let preempted = std::sync::Arc::clone(&entries);
    let outcome = carrick_runtime::prepare::try_run_prepared_kvm_pool_with_loaded_pre_entry_hook(
        carrier,
        root,
        dispatcher,
        2048,
        2048,
        std::sync::Arc::new(
            move |need_resched: &std::sync::atomic::AtomicBool,
                  _: &carrick_vmm_kvm::KvmKickHandle| {
                // Every other loaded entry is a real preemption: the lane
                // settles the running lease as its runnable successor
                // generation and claims it again.
                if preempted.fetch_add(1, Ordering::AcqRel).is_multiple_of(2) {
                    need_resched.store(true, Ordering::Release);
                }
            },
        ),
    )
    .map_err(|failure| failure.error)
    .expect("production CPL0 root exec after a preemption");
    assert!(
        entries.load(Ordering::Acquire) >= 2,
        "the hook must have preempted at least one loaded entry"
    );
    assert_eq!(
        (outcome.run.exit_code, outcome.run.stdout.as_slice()),
        (0, b"root-exec-ok\n".as_slice()),
        "the preempted root's exec runs its successor ({shape:?}); census={:?}",
        outcome.physical.exec_owner_census(),
    );
    assert!(outcome.run.stderr.is_empty());
    assert_root_execs_settled_on_custody_lane(&outcome, execs, ROOT_AFFINITY_LOADED);
}

/// #2142 review P0: a non-leader thread of the run root's group execs. It
/// inherits the root's affinity but is never its lane's home record, so it
/// holds no root custody, and on the idle peer it runs on a lane that cannot
/// consume a root settlement. Its exec stays unrouted, the counted ENOSYS
/// main gives, before anything is sealed: never a carrier fatal or a kill
/// past the point of no return. The thread exits alone and the leader exits
/// with the errno (38). Linux runs the successor with the thread taking the
/// leader's TID (the oracle); that is #2723's.
#[test]
fn production_root_thread_exec_without_custody_is_a_counted_enosys() {
    root_thread_exec_without_custody(ROOT_AFFINITY_LOADED);
}

#[test]
fn production_root_thread_exec_on_the_idle_peer_is_a_counted_enosys() {
    root_thread_exec_without_custody(ROOT_AFFINITY_IDLE_PEER);
}

#[test]
fn production_root_thread_exec_on_any_cpu_is_a_counted_enosys() {
    root_thread_exec_without_custody(ROOT_AFFINITY_ANY);
}

fn root_thread_exec_without_custody(affinity: u64) {
    let dir = tempfile::tempdir().expect("exec fixture directory");
    let successor = dir.path().join("successor");
    carrick_test_support::executable::write_executable_mode(
        &successor,
        native_exit_fixture("native_root_exec_successor.S"),
        0o700,
    );
    let define = format!("-DEXEC_PATH=\"{}\"", successor.display());
    let elf = native_exit_fixture_with_flags("native_root_exec_from_thread.S", &[&define]);
    assert_eq!(
        root_exec_native_oracle(&elf),
        (0, b"root-exec-ok\n".to_vec()),
        "native Linux oracle"
    );
    let outcome = run_exec_fixture_with_affinity(&elf, 512, affinity);
    let census = outcome
        .physical
        .exec_owner_census()
        .expect("exec owner census");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.stdout.as_slice()),
        (38, b"".as_slice()),
        "the custody-less thread's exec is unrouted (affinity {affinity}): census={census:?}",
    );
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    kvm_pool_fixture::refusal_count::assert_refused_total(
        &counters,
        59,
        1,
        0,
        "the custody-less root thread's execve is the one counted refusal",
    );
    assert_eq!(
        (census.adopted, census.settled, census.handed_back),
        (0, 0, 0),
        "nothing is sealed for a custody-less root exec: {census:?}"
    );
}

/// #2142 review P0, the `sh -c 'cmd; exec prog'` shape: the root forks a
/// child that exits, parks in wait4 until it is reaped, then execs. The wait
/// may resume the root on the idle peer, which holds no root custody.
#[test]
fn production_root_fork_wait_exec_runs_the_successor() {
    root_fork_wait_exec(ROOT_AFFINITY_LOADED);
}

#[test]
fn production_root_fork_wait_exec_on_the_idle_peer_runs_the_successor() {
    root_fork_wait_exec(ROOT_AFFINITY_IDLE_PEER);
}

#[test]
fn production_root_fork_wait_exec_on_any_cpu_runs_the_successor() {
    root_fork_wait_exec(ROOT_AFFINITY_ANY);
}

fn root_fork_wait_exec(affinity: u64) {
    let dir = tempfile::tempdir().expect("exec fixture directory");
    let successor = dir.path().join("successor");
    carrick_test_support::executable::write_executable_mode(
        &successor,
        native_exit_fixture("native_root_exec_successor.S"),
        0o700,
    );
    let define = format!("-DEXEC_PATH=\"{}\"", successor.display());
    let elf = native_exit_fixture_with_flags("native_root_fork_wait_exec.S", &[&define]);
    assert_eq!(
        root_exec_native_oracle(&elf),
        (0, b"root-exec-ok\n".to_vec()),
        "native Linux oracle"
    );
    let outcome = run_exec_fixture_with_affinity(&elf, 512, affinity);
    assert_eq!(
        (outcome.run.exit_code, outcome.run.stdout.as_slice()),
        (0, b"root-exec-ok\n".as_slice()),
        "the reaped child's parent execs its successor (affinity {affinity}); 91: fork or wait failed; 38 is ENOSYS; census={:?}",
        outcome.physical.exec_owner_census(),
    );
    assert!(outcome.run.stderr.is_empty());
    assert_root_execs_settled_on_custody_lane(&outcome, 1, affinity);
}

/// #2142: the run root's descriptors across exec. The Kernel half closes
/// the close-on-exec one in the root's host table and moves the root to its
/// successor table; the ring follows, so the successor sees fd 31 and its
/// stdout, and not fd 30.
#[test]
fn production_root_exec_closes_only_close_on_exec_descriptors() {
    let dir = tempfile::tempdir().expect("exec fixture directory");
    let successor = dir.path().join("successor");
    carrick_test_support::executable::write_executable_mode(
        &successor,
        native_exit_fixture("native_root_exec_fds_successor.S"),
        0o700,
    );
    let define = format!("-DEXEC_PATH=\"{}\"", successor.display());
    let elf = native_exit_fixture_with_flags("native_root_exec_fds.S", &[&define]);
    assert_eq!(
        root_exec_native_oracle(&elf),
        (0, b"root-exec-fds-ok\n".to_vec()),
        "native Linux oracle"
    );
    let outcome = run_exec_fixture(&elf, 256);
    assert_eq!(
        (outcome.run.exit_code, outcome.run.stdout.as_slice()),
        (0, b"root-exec-fds-ok\n".as_slice()),
        "3: fd 30 survived exec; 4: fd 31 did not; 38 is ENOSYS"
    );
}

fn native_exit_fixture_with_flags(name: &str, flags: &[&str]) -> Vec<u8> {
    kvm_pool_fixture::assemble_fixture(name, flags)
}

fn native_exit_workers(
    elf: &[u8],
) -> (
    carrick_vmm_kvm::cpl0_boot::ProductionWorkerParts,
    carrick_el1_abi::El1TaskId,
    carrick_kernel::dispatch::SyscallDispatcher,
) {
    native_exit_workers_on(elf, None)
}

/// As [`native_exit_workers`], on the instrumented build of the production
/// entry (`CARRICK_X86_CPL0_TEST_IMAGE`) when `entry` names it.
fn native_exit_workers_on(
    elf: &[u8],
    entry: Option<&[u8]>,
) -> (
    carrick_vmm_kvm::cpl0_boot::ProductionWorkerParts,
    carrick_el1_abi::El1TaskId,
    carrick_kernel::dispatch::SyscallDispatcher,
) {
    native_exit_workers_in(elf, entry, None, false)
}

/// As [`native_exit_workers_on`], in a carrier of `extent` bytes instead of
/// the image's production extent (a tight page-table window), and with the
/// host filesystem as the issuing owner's backend when `host_fs` (a fork
/// child that execs resolves its path there).
fn native_exit_workers_in(
    elf: &[u8],
    entry: Option<&[u8]>,
    extent: Option<usize>,
    host_fs: bool,
) -> (
    carrick_vmm_kvm::cpl0_boot::ProductionWorkerParts,
    carrick_el1_abi::El1TaskId,
    carrick_kernel::dispatch::SyscallDispatcher,
) {
    let program = carrick_mem::elf::ElfProgram::load(elf, ELF_X86_64_MACHINE, &|_| None)
        .expect("ELF program");
    let image = prepare_x86_elf(&program).expect("static ELF");
    let extent = extent.unwrap_or_else(|| {
        Cpl0Carrier::initial_extent_bytes_for(&image, &[], &[]).expect("extent")
    });
    // Match production preparation: native descriptor owners require the
    // shared IPC window and this exact root table's publication.
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    if host_fs {
        dispatcher.set_fs_backend(Box::new(
            carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/"))
                .expect("host filesystem"),
        ));
    }
    let ipc = carrick_kernel::kernel::continuation::ipc::host_window_backing(&dispatcher);
    let mut carrier = match entry {
        None => Cpl0Carrier::boot_production(physical_inventory(), extent, ipc),
        Some(entry) => Cpl0Carrier::boot_production_image(physical_inventory(), entry, extent, ipc),
    }
    .expect("real KVM");
    let issued = dispatcher.capture_one_task_context().expect("issued root");
    issued
        .resources()
        .files()
        .publish_ipc(
            issued.kernel().ipc().expect("IPC owner"),
            carrick_kernel::kernel::objects::IpcTableMapBinding::Retained(
                carrier.ipc_table_map().expect("retained descriptor map"),
            ),
        )
        .expect("publish exact root descriptor table");
    issued
        .kernel()
        .bind_initial_birth_source(
            carrier
                .birth_serial_source()
                .expect("stopped carrier source"),
        )
        .expect("bind initial carrier birth and MM source");
    carrier
        .bind_initial_task_identity(InitialTaskBinding {
            task: issued.task().key(),
            mm: carrick_guest_arch::MmGeneration::new(issued.shared().mm().id().nonzero()),
            thread: carrick_sched_core::ThreadIdentity {
                tid: issued.thread().key().tid.raw() as u64,
                serial: issued.thread().key().serial.raw(),
                mm: 0,
                file_table: issued.resources().files().id().raw(),
                generation: 77,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 3,
                lifecycle_page: 0,
                control_slot: 0,
            },
            visible: carrick_x86_cpl0_host::cpl0_boot::VisibleRootIdentity::of_namespace(
                carrick_kernel::namespace::pid::ns_visible_task_pid(issued.task()),
                carrick_kernel::namespace::pid::ns_visible_thread_tid(issued.thread()),
            )
            .expect("root namespace identity"),
        })
        .expect("issued root binding");
    carrier
        .load_guest_mm(&image, &[], &[], InitialReservationLimits::UNLIMITED)
        .expect("guest MM");
    assert!(
        carrier.initial_thread_custody(),
        "actual initial native record"
    );
    (
        carrier.into_worker_parts(128).expect("physical workers"),
        carrick_el1_abi::El1TaskId::from_linux_tid(issued.thread().key().tid.raw()),
        // Keep the issuing host owner alive until the stopped-worker fixture
        // finishes; dropping it withdraws the root's IPC table publication.
        dispatcher,
    )
}

/// A booted production carrier with its initial MM loaded and every vCPU
/// stopped, before any worker lane runs, with the issuing host owner.
fn booted_production_carrier(
    elf: &[u8],
) -> (Cpl0Carrier, carrick_kernel::dispatch::SyscallDispatcher) {
    let program = carrick_mem::elf::ElfProgram::load(elf, ELF_X86_64_MACHINE, &|_| None)
        .expect("ELF program");
    let image = prepare_x86_elf(&program).expect("static ELF");
    let extent = Cpl0Carrier::initial_extent_bytes_for(&image, &[], &[]).expect("extent");
    let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    let mut carrier = Cpl0Carrier::boot_production(
        physical_inventory(),
        extent,
        carrick_kernel::kernel::continuation::ipc::host_window_backing(&dispatcher),
    )
    .expect("real KVM");
    let issued = dispatcher.capture_one_task_context().expect("issued root");
    issued
        .kernel()
        .bind_initial_birth_source(
            carrier
                .birth_serial_source()
                .expect("stopped carrier source"),
        )
        .expect("bind initial carrier birth and MM source");
    carrier
        .bind_initial_task_identity(InitialTaskBinding {
            task: issued.task().key(),
            mm: carrick_guest_arch::MmGeneration::new(issued.shared().mm().id().nonzero()),
            thread: carrick_sched_core::ThreadIdentity {
                tid: issued.thread().key().tid.raw() as u64,
                serial: issued.thread().key().serial.raw(),
                mm: 0,
                file_table: issued.resources().files().id().raw(),
                generation: 77,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 3,
                lifecycle_page: 0,
                control_slot: 0,
            },
            visible: carrick_x86_cpl0_host::cpl0_boot::VisibleRootIdentity::of_namespace(
                carrick_kernel::namespace::pid::ns_visible_task_pid(issued.task()),
                carrick_kernel::namespace::pid::ns_visible_thread_tid(issued.thread()),
            )
            .expect("root namespace identity"),
        })
        .expect("issued root binding");
    carrier
        .load_guest_mm(&image, &[], &[], InitialReservationLimits::UNLIMITED)
        .expect("guest MM");
    (carrier, dispatcher)
}

/// #1093 S4c slice c: on a booted production carrier, the host Exec service
/// reserves a static successor from the carrier's own fork stock (the boot
/// table grants it left unused), stages its data frames in the carrier's
/// frame inventory and memory, and imports its rows into a closed successor
/// root in the guest's real CPL0 tables; an unused preparation returns
/// whole. While a holder has the stock it parks with nothing reserved, no
/// errno and its wake enrolled on the stock's release; the holder's return
/// delivers that wake, and only then does one probe hand back the rerun.
#[test]
fn production_exec_service_stages_parks_and_reruns_a_successor() {
    use carrick_hal::fork_stock::StockReleaseWake;
    use carrick_x86_cpl0_host::cpl0_boot::exec_service::{
        X86ExecImage, X86ExecRequest, X86ExecStage,
    };
    let (mut carrier, _dispatcher) =
        booted_production_carrier(&native_exit_fixture("native_exit_order.S"));
    let successor = carrick_el1_abi::ReservationMm::new(900).expect("successor MM");
    let root_generation = carrier
        .fixture_publish_exec_successor(successor)
        .expect("closed successor root");
    let marker = native_exit_fixture("native_exec_marker.S");
    let program = carrick_mem::elf::ElfProgram::load(&marker, ELF_X86_64_MACHINE, &|_| None)
        .expect("successor ELF");
    let request = || X86ExecRequest {
        image: Box::new(
            X86ExecImage::from_program(&program, vec![b"/successor".to_vec()], vec![])
                .expect("checked successor"),
        ),
        successor,
        root_generation,
    };
    // The service attaches the carrier's vvar and vDSO before it reserves,
    // so the staged demand is the carrier's answer, not the bare image's.
    let bare = request().image.demand();
    let demand = carrier
        .fixture_staged_exec_demand(*request().image)
        .expect("staged successor demand");
    assert!(
        demand.tables >= bare.tables && demand.data >= bare.data + 2,
        "the staged successor carries the vvar and vDSO pages: {demand:?} over {bare:?}"
    );
    let stock = carrier.fork_table_capacity();
    assert!(stock >= demand.tables, "boot left the stock {stock} tables");

    let receipt = carrier
        .fixture_claim_exec(successor, root_generation)
        .expect("claim");
    let X86ExecStage::Staged(backing, entry, _) = carrier
        .stage_exec_successor(0, receipt, request(), StockReleaseWake::new(|| {}))
        .expect("service")
    else {
        panic!("the stock grants the successor");
    };
    let (tables, data) = carrier.exec_reservation(successor).expect("retained");
    assert_eq!(tables.len(), demand.tables);
    assert_eq!(data.len(), demand.data);
    assert_eq!(backing.root, tables[0]);
    assert_eq!(entry.entry, request().image.entry().entry);
    assert_eq!(carrier.fork_table_capacity(), stock - demand.tables);
    carrier
        .release_exec_successor(receipt)
        .expect("unused preparation returns");
    assert_eq!(carrier.fork_table_capacity(), stock);
    assert!(carrier.exec_reservation(successor).is_none());

    let held = carrier
        .fixture_hold_fork_stock(demand.tables - 1)
        .expect("hold stock");
    let (woken, wakes) = std::sync::mpsc::sync_channel(1);
    let wake = StockReleaseWake::new(move || {
        let _ = woken.try_send(());
    });
    let receipt = carrier
        .fixture_claim_exec(successor, root_generation)
        .expect("claim");
    let X86ExecStage::Parked(parked) = carrier
        .stage_exec_successor(0, receipt, request(), wake)
        .expect("service")
    else {
        panic!("a holder has the stock: not now");
    };
    assert_eq!(carrier.fork_table_capacity(), demand.tables - 1);
    assert!(carrier.exec_reservation(successor).is_none());
    assert_eq!(carrier.fork_stock_release_waiters(), 1, "enrolled");
    assert!(wakes.try_recv().is_err(), "nothing has returned yet");
    let carrier = std::thread::scope(|scope| {
        let releaser = scope.spawn(move || {
            carrier.fixture_release_fork_stock(held);
            carrier
        });
        wakes
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the holder's return wakes the enrolled exec");
        releaser.join().expect("releaser")
    });
    let mut carrier = carrier;
    assert_eq!(carrier.fork_stock_release_waiters(), 0, "woken once");
    let rerun = carrier.probe_parked_exec(parked).expect("released");
    assert!(matches!(
        carrier
            .stage_exec_successor(0, receipt, rerun, StockReleaseWake::new(|| {}))
            .expect("service"),
        X86ExecStage::Staged(..)
    ));
    assert_eq!(carrier.fork_table_capacity(), stock - demand.tables);
}

fn run_to_marker(
    cpu: &mut carrick_vmm_kvm::cpl0_boot::ProductionCpuLease,
    task: carrick_guest_arch::TaskIdentity,
    expected: u8,
    factory: &carrick_vmm_kvm::cpl0_boot::ProductionCpuFactory,
) {
    run_to_marker_with(cpu, task, expected, factory, None);
}

/// The issued root's host-file authority, for a harness run whose guest maps
/// windows (#4029): the dispatcher that issued the root and the host-root
/// resources its process resolves host files through.
struct HarnessHostFiles<'a> {
    dispatcher: &'a carrick_kernel::dispatch::SyscallDispatcher,
    resources: carrick_kernel::dispatch::resources::HostRootResources,
}

impl<'a> HarnessHostFiles<'a> {
    fn of(dispatcher: &'a carrick_kernel::dispatch::SyscallDispatcher) -> Self {
        let root = dispatcher.capture_one_task_context().expect("issued root");
        Self {
            dispatcher,
            resources: carrick_kernel::dispatch::resources::HostRootResources::capture(&root),
        }
    }
}

/// The rendezvous write's marker byte, and the guest's `%r12`.
fn marker_crossing<M, Mem>(
    venue: &mut carrick_x86_cpl0_host::cpl0_boot::ForwardVenue<'_, M, Mem>,
    frame: &carrick_x86::cpl0_entry::NativeFrame,
) -> Result<(Vec<u8>, i32), carrick_hal::TrapError>
where
    M: carrick_x86_cpl0_host::carrier_cpu::CarrierCpuIo,
    Mem: carrick_x86_cpl0_host::carrier_memory::CarrierMemoryIo,
{
    use carrick_guest_mem::GuestMemory;
    if frame.rax != 1 {
        return Err(carrick_hal::TrapError::Hypervisor(format!(
            "only the rendezvous write may cross, got rax={:#x}",
            frame.rax
        )));
    }
    assert_eq!((frame.rdi, frame.rdx), (1, 1));
    Ok((
        venue.read_bytes_raw(frame.rsi, 1).expect("marker byte"),
        frame.r12 as i32,
    ))
}

type CapturedMarker = (
    (Vec<u8>, i32),
    carrick_x86_cpl0_host::cpl0_boot::ProductionForwardFrame,
);

/// Capture the stopped leader's crossing. With `host_files`, a host-file
/// (window) crossing is served and completed by the runtime's own
/// settlement (`settle_captured_host_file`, the live trap's): `Ok(None)`.
/// Otherwise only the rendezvous write may cross.
fn try_capture_marker_crossing(
    cpu: &mut carrick_vmm_kvm::cpl0_boot::ProductionCpuLease,
    task: carrick_guest_arch::TaskIdentity,
    host_files: Option<&HarnessHostFiles<'_>>,
) -> Result<Option<CapturedMarker>, carrick_hal::TrapError> {
    match host_files {
        Some(host) => carrick_runtime::prepare::fixture_capture_forward_serving_host_file(
            cpu,
            task,
            task,
            host.dispatcher,
            &host.resources,
            marker_crossing,
        ),
        // The non-window harness admits only the rendezvous write: it
        // refuses any other crossing before the receipt is issued, so the
        // stop stays capturable.
        None => cpu
            .capture_admitted_forward(task, rendezvous_admission, marker_crossing)
            .map(Some),
    }
}

/// Admit only the rendezvous write, from the frame alone.
fn rendezvous_admission(
    frame: &carrick_x86::cpl0_entry::NativeFrame,
) -> Result<(), carrick_hal::TrapError> {
    if frame.rax != 1 {
        return Err(carrick_hal::TrapError::Hypervisor(format!(
            "only the rendezvous write may cross, got rax={:#x}",
            frame.rax
        )));
    }
    Ok(())
}

fn capture_marker_crossing(
    cpu: &mut carrick_vmm_kvm::cpl0_boot::ProductionCpuLease,
    task: carrick_guest_arch::TaskIdentity,
    host_files: Option<&HarnessHostFiles<'_>>,
) -> Option<CapturedMarker> {
    try_capture_marker_crossing(cpu, task, host_files).expect("host-file or write crossing")
}

/// [`run_to_marker`], serving the guest's host-file (window) crossings on
/// the way when `host_files` names the issued root's authority.
fn run_to_marker_with(
    cpu: &mut carrick_vmm_kvm::cpl0_boot::ProductionCpuLease,
    task: carrick_guest_arch::TaskIdentity,
    expected: u8,
    factory: &carrick_vmm_kvm::cpl0_boot::ProductionCpuFactory,
    host_files: Option<&HarnessHostFiles<'_>>,
) {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    for _ in 0..128 {
        let exit = cpu
            .fixture_run_loaded(task)
            .expect("native runtime progress")
            .exit;
        match exit {
            CarrierRunExit::SyscallTrap => {
                let Some(((bytes, fork_result), token)) =
                    capture_marker_crossing(cpu, task, host_files)
                else {
                    continue;
                };
                assert!(
                    expected == 0 || fork_result > 0,
                    "guest fork result: {fork_result}; refusal {:?}; stock {:?}",
                    factory.fork_admission_refusal(),
                    factory.fork_stock_counters()
                );
                assert_eq!(
                    bytes,
                    [expected],
                    "guest assertions must reach the next marker"
                );
                cpu.complete_forward(task, token, 1)
                    .expect("write completion");
                return;
            }
            CarrierRunExit::PhysicalDoorbell { .. } => {
                let outcome = cpu
                    .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {
                        panic!("unexpected completed host work before marker")
                    })
                    .expect("physical service");
                assert!(
                    outcome.is_none(),
                    "guest exited before marker {expected}: {outcome:?}"
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected native exit: {other:?}"),
        }
    }
    panic!("marker exit budget");
}

/// Run `cpu` until `tid` parks in its wait and `cpu` idles with nothing it
/// may run, then kick it there. Both conditions are the boundary: an idle
/// CPU steals any queued thread its affinity allows from a stopped peer
/// (`ZoneTables::steal`), so a fixture thread only placed, not pinned, on
/// the other CPU runs here instead, and that CPU never idles. Kicking on the
/// park alone raced that steal: the verdict then followed host scheduling.
fn run_until_wait_enrolled(
    cpu: &mut carrick_vmm_kvm::cpl0_boot::ProductionCpuLease,
    task: carrick_guest_arch::TaskIdentity,
    factory: &carrick_vmm_kvm::cpl0_boot::ProductionCpuFactory,
    tid: carrick_el1_abi::El1TaskId,
    peer: bool,
) {
    use carrick_hal::VcpuKick;
    use carrick_sched_core::Claim;
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    let kick = carrick_vmm_kvm::KvmKickHandle::for_current_thread();
    let stopped = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                let claim = factory
                    .fixture_native_wait_state(tid)
                    .expect("native enrollment")
                    .0;
                if matches!(claim, Claim::Parked { .. })
                    && factory
                        .fixture_native_cpu_idle(carrick_guest_arch::CpuId::new(u32::from(peer)))
                        .expect("idle enrollment boundary")
                {
                    kick.kick();
                    return true;
                }
                if stopped.load(std::sync::atomic::Ordering::Acquire)
                    || std::time::Instant::now() >= deadline
                {
                    kick.kick();
                    return false;
                }
                std::thread::yield_now();
            }
        });
        let exit = if peer {
            cpu.fixture_run_idle_peer().expect("enroll peer wait")
        } else {
            cpu.fixture_run_until_native_kick(task)
                .unwrap_or_else(|error| {
                    panic!(
                        "enroll actual wait: {error:?}\n{}",
                        factory.capture_physical_state().zone_census
                    )
                })
        };
        stopped.store(true, std::sync::atomic::Ordering::Release);
        assert!(
            watcher.join().expect("bounded enrollment watcher"),
            "wait must enroll, and its CPU idle, before retirement completes: exit {exit:?}\n{}",
            factory.capture_physical_state().zone_census
        );
        assert_eq!(exit, CarrierRunExit::Kick);
    });
}

fn run_idle_peer_until_kick(peer: &mut carrick_vmm_kvm::cpl0_boot::ProductionCpuLease) {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    for _ in 0..128 {
        match peer.fixture_run_idle_peer().expect("idle peer progress") {
            CarrierRunExit::Kick => return,
            exit @ CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    peer.service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("idle peer physical service")
                        .is_none()
                );
            }
            other => panic!("unexpected idle peer exit: {other:?}"),
        }
    }
    panic!("idle peer kick budget");
}

#[test]
fn native_runtime_wait_wakes_once_only_after_real_mm_retirement() {
    native_runtime_exit_wake(false);
}

/// #1961 review P0-1 (homed waiter), and the #1973 refactor guard: the
/// production native process owner's exit wake (`publish_signal_channel` ->
/// `native_process::Service::wake_effects`) finds the parent's home run
/// queue busy (the host holds CPU 0's queue lock, as a contending CPU
/// would). The wake waits for that lock and queues the parent at home,
/// never on the waker's slot: it used to queue it there `misplaced`, for a
/// host relocation no boundary performs, and `migrate_queued` never moves
/// a homed record. The exiting waker still leaves for the host at its exit
/// boundary with its doorbell rung (`begin_closing` rings it).
#[test]
fn native_exit_wake_to_a_busy_home_queues_the_parent_at_home() {
    native_runtime_exit_wake(true);
}

/// #1961 review P0-1 (homed waiter, non-exit production entry): a blocked,
/// nonfatal signal still publishes the process channel enrolled by wait4.
/// With CPU 0's home queue held, the child's native `kill` on CPU 1 waits
/// for that lock and queues the parent at home. It used to queue the parent,
/// homed on CPU 0, on CPU 1 `misplaced`, where CPU 1 would switch it in.
/// Neither task exits, so a wake placed at home owes the host nothing.
#[test]
fn native_kill_wake_to_a_busy_home_queues_the_parent_at_home() {
    use carrick_sched_core::Claim;
    let elf = native_exit_fixture("native_kill_wait.S");
    let (parts, root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let child_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let mut parent = factory.claim(0).expect("root executor");
    let mut child = factory.claim(1).expect("sender executor");
    let task = root.binding().task();
    parent.cpu_mut().load(root).expect("load root");
    run_to_marker(&mut parent, task, 1, &factory);
    // Pinned, not only placed: CPU 0 idles once the parent parks and would
    // steal a sender it may run, sending the kill from the parent's home.
    factory
        .fixture_pin_native_thread(child_tid, carrick_guest_arch::CpuId::new(1))
        .expect("sender on peer");
    run_until_wait_enrolled(&mut parent, task, &factory, root_tid, false);
    let (claim, _, wakes_before) = factory
        .fixture_native_wait_state(root_tid)
        .expect("wait4 record");
    assert!(matches!(claim, Claim::Parked { .. }));
    let peer = carrick_guest_arch::CpuId::new(1);
    let (misplaced_before, owed_before) =
        factory.fixture_native_wake_debt(peer).expect("before kill");
    assert!(!owed_before, "non-exit sender doorbell must start clear");
    let ((exit, owed), released_early) =
        with_slot_contended(&factory, carrick_guest_arch::CpuId::new(0), || {
            let exit = child
                .fixture_run_idle_peer()
                .expect("native kill from child");
            let owed = factory
                .fixture_native_wake_debt(peer)
                .expect("after kill")
                .1;
            (exit, owed)
        });
    let (claim, _, wakes) = factory
        .fixture_native_wait_state(root_tid)
        .expect("published parent");
    let (misplaced, _) = factory
        .fixture_native_wake_debt(peer)
        .expect("misplaced wake");
    assert_eq!(
        wakes,
        wakes_before + 1,
        "kill publishes one wait4 channel wake"
    );
    assert!(
        matches!(claim, Claim::Queued { slot, .. } if slot == carrick_sched_core::SlotId::new(0)),
        "the parent is queued at home, never on the sender's CPU: {claim:?}"
    );
    assert_eq!(misplaced, misplaced_before, "nothing misplaced");
    assert!(
        !released_early,
        "the sender waited for the parent's home queue: exit {exit:?}"
    );
    assert!(
        !owed,
        "a wake queued at home owes the host nothing: exit {exit:?}, claim {claim:?}"
    );
}

/// #1961 review P0-1, x86 production witness: a fork child's thread on
/// CPU 1 wakes the child's main thread with `FUTEX_WAKE_PRIVATE`; that
/// waiter may run only on CPU 0, whose run queue is busy (the host holds
/// its lock, as a contending CPU would). x86 CPL0 never leaves the guest
/// state, so a contended queue lock is how this lane meets a waiter no
/// guest CPU may take now. The wake must still queue the waiter on CPU 0,
/// once the lock is free, never on the waker's CPU 1: it used to fall back
/// to CPU 1, `misplaced`, for a host relocation no boundary performs, and
/// CPU 1 then ran the waiter, pinned to CPU 0, itself. The run completes.
/// (The fixture pins the waiter; the guest cannot, as a fork child's
/// `sched_setaffinity` answers ENOSYS on x86 today.)
#[test]
fn native_child_futex_wake_to_a_busy_pinned_cpu_queues_the_waiter_there() {
    use carrick_sched_core::Claim;
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    let elf = native_exit_fixture("native_child_futex_wake.S");
    // The instrumented image answers the waiter's INJECT_CURRENT_CPU.
    let (parts, root_tid, dispatcher) = native_exit_workers_on(
        &elf,
        Some(include_bytes!(env!("CARRICK_X86_CPL0_TEST_IMAGE"))),
    );
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let child_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let (cpu0, cpu1) = (
        carrick_guest_arch::CpuId::new(0),
        carrick_guest_arch::CpuId::new(1),
    );
    let mut parent = factory.claim(0).expect("root executor");
    let mut peer = factory.claim(1).expect("idle peer executor");
    let task = root.binding().task();
    parent.cpu_mut().load(root).expect("load root");
    run_to_marker(&mut parent, task, 1, &factory);
    // CPU 1 runs the child's real thread birth. The new thread (the waker)
    // runs first and stops at its marker with the main thread queued. Its
    // slices end on the way (it spins for many), so CPU 1 runs the main
    // thread meanwhile, which yields CPU 1 back until it runs on CPU 0.
    factory
        .fixture_pin_native_thread(child_tid, cpu1)
        .expect("child on CPU 1");
    let mut marker = false;
    for _ in 0..128 {
        let exit = peer.fixture_run_idle_peer().expect("thread birth on CPU 1");
        assert!(
            matches!(exit, CarrierRunExit::PhysicalDoorbell { .. }),
            "thread birth exit {exit:?}"
        );
        assert!(
            peer.service_doorbell_with_host_file(
                StoppedSeat::IdlePeer,
                &exit,
                |_, _| {},
                &mut |caller, record| {
                    assert_eq!(
                        caller.birth.origin,
                        carrick_core_abi::service::ServiceOrigin::Descendant
                    );
                    let served = dispatcher
                        .serve_native_host_file(record, caller.executable)
                        .map_err(|_| carrick_hal::fork_stock::NativeHostFileRefused)?;
                    marker = true;
                    Ok(served.into_reply())
                },
                &mut |_, _| Err(carrick_abi::LINUX_ENOSYS),
            )
            .expect("thread birth service")
            .is_none()
        );
        if marker {
            break;
        }
    }
    assert_eq!(dispatcher.stdout(), [2], "the waker stopped at its marker");
    // The waiter (the child's main thread) may run only on CPU 0. CPU 0
    // resumes the root into wait4, then runs the waiter into its futex wait.
    factory
        .fixture_pin_native_thread(child_tid, cpu0)
        .expect("pin the waiter to CPU 0");
    run_until_wait_enrolled(&mut parent, task, &factory, child_tid, false);
    assert!(matches!(
        factory
            .fixture_native_wait_state(child_tid)
            .expect("waiter wait")
            .0,
        Claim::Parked { .. }
    ));
    let bucket = parked_bucket(&factory, child_tid);
    let (misplaced_before, _) = factory.fixture_native_wake_debt(cpu1).expect("debt");
    // The host holds CPU 0's run queue while CPU 1 resumes the waker. It
    // lets go once it sees the collected waiter in `Transferring` custody
    // with its futex bucket already released (#3191), so the waker must
    // still take this lock to place it; at its deadline, with the bucket still held; or once the
    // waiter left its park without it.
    #[derive(Debug, PartialEq)]
    enum Waited {
        No,
        UnderBucket,
        BucketReleased,
    }
    let (locked, held) = std::sync::mpsc::channel();
    let waited = std::thread::scope(|scope| {
        let holder = scope.spawn(|| {
            factory
                .fixture_with_slot_locked(cpu0, || {
                    locked.send(()).expect("holder rendezvous");
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                    loop {
                        let claim = factory
                            .fixture_native_wait_state(child_tid)
                            .expect("waiter")
                            .0;
                        let under_bucket = match claim {
                            // Collected: the waker owns the waiter and is
                            // placing it, which waits for this lock. The
                            // waiter stays `Transferring` until this lock is
                            // free, so a free bucket seen once is the waker
                            // placing outside it. Collection sets the state
                            // under the bucket and then releases it, so a
                            // held bucket counts only if it is still held at
                            // the deadline: the waker placing under it, which
                            // #3191 forbids. Neither verdict depends on how
                            // fast this loop samples.
                            Claim::Transferring { .. } => {
                                if !factory.fixture_futex_bucket_held(bucket).expect("bucket") {
                                    return Waited::BucketReleased;
                                }
                                true
                            }
                            Claim::Parked { .. } => false,
                            _ => return Waited::No,
                        };
                        if std::time::Instant::now() >= deadline {
                            return if under_bucket {
                                Waited::UnderBucket
                            } else {
                                Waited::No
                            };
                        }
                        std::thread::yield_now();
                    }
                })
                .expect("hold CPU 0's run queue")
        });
        held.recv().expect("CPU 0's run queue held");
        // CPU 1: the waker's wake and raw exit. The waiter must never run
        // here; CPU 1 idles once the waker is gone.
        run_until_idle(
            &factory,
            cpu1,
            || {
                let exit = peer.fixture_run_idle_peer().expect("waker on CPU 1");
                assert!(
                    !matches!(
                        exit,
                        CarrierRunExit::PhysicalDoorbell {
                            port: carrick_el1_abi::NATIVE_CHILD_RETIRE_PORT,
                            ..
                        }
                    ),
                    "the waiter, pinned to CPU 0, ran and exited the child on CPU 1"
                );
                if matches!(exit, CarrierRunExit::PhysicalDoorbell { .. }) {
                    assert!(
                        peer.service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                            .expect("waker service")
                            .is_none()
                    );
                }
                exit
            },
            || false,
        );
        holder.join().expect("bounded holder")
    });
    let (claim, _, _) = factory
        .fixture_native_wait_state(child_tid)
        .expect("woken waiter");
    let (misplaced, _) = factory.fixture_native_wake_debt(cpu1).expect("debt");
    assert!(
        matches!(claim, Claim::Queued { slot, .. } if slot == carrick_sched_core::SlotId::new(0)),
        "the waiter is queued on CPU 0, the CPU it may run on: {claim:?}, \
         misplaced {misplaced_before} -> {misplaced}"
    );
    assert_eq!(misplaced, misplaced_before, "nothing left to relocate");
    assert_eq!(
        waited,
        Waited::BucketReleased,
        "the waker waited for CPU 0's run queue, with the waiter's futex bucket released"
    );
    // CPU 0 runs the waiter: it exits the child with 19 and stops at the
    // child's exit crossing. The exit reaches the waker thread's remains,
    // which CPU 1 retires; then the root reaps the child and exits 7.
    let run_cpu0 = |parent: &mut carrick_vmm_kvm::cpl0_boot::ProductionCpuLease| {
        let exit = parent
            .fixture_run_loaded(task)
            .expect("waiter and root on CPU 0")
            .exit;
        match exit {
            CarrierRunExit::PhysicalDoorbell { .. } => parent
                .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                .expect("CPU 0 service"),
            other => panic!("unexpected exit on CPU 0: {other:?}"),
        }
    };
    assert_eq!(run_cpu0(&mut parent), None, "the waiter's exit crossing");
    run_until_idle(
        &factory,
        cpu1,
        || {
            let exit = peer.fixture_run_idle_peer().unwrap_or_else(|error| {
                panic!(
                    "CPU 1: {error:?}\n{}",
                    factory.capture_physical_state().zone_census
                )
            });
            if matches!(exit, CarrierRunExit::PhysicalDoorbell { .. }) {
                assert!(
                    peer.service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("CPU 1 service")
                        .is_none()
                );
            }
            exit
        },
        || false,
    );
    let status = (0..128)
        .find_map(|_| run_cpu0(&mut parent))
        .expect("root exit");
    assert_eq!(
        status,
        carrick_vmm_kvm::cpl0_boot::PhysicalProcessExit::Exited(
            carrick_sched_core::process::TerminationStatus::exited(7)
        ),
        "the root reaped the child's 19 and exited 7"
    );
    assert_eq!(dispatcher.stdout(), [2]);
}

/// Run `run` (a guest CPU's next entry) while the host holds `cpu`'s run
/// queue lock, as a contending CPU would, for a bounded interval. The
/// result pairs `run`'s value with whether `run` had returned while the
/// lock was still held: a waker that must queue its waiter on `cpu` waits
/// for the lock instead, so it returns only after the release.
fn with_slot_contended<R>(
    factory: &carrick_vmm_kvm::cpl0_boot::ProductionCpuFactory,
    cpu: carrick_guest_arch::CpuId,
    run: impl FnOnce() -> R,
) -> (R, bool) {
    let returned = std::sync::atomic::AtomicBool::new(false);
    let (locked, held) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let holder = scope.spawn(|| {
            factory
                .fixture_with_slot_locked(cpu, || {
                    locked.send(()).expect("holder rendezvous");
                    let deadline =
                        std::time::Instant::now() + std::time::Duration::from_millis(300);
                    while std::time::Instant::now() < deadline
                        && !returned.load(std::sync::atomic::Ordering::Acquire)
                    {
                        std::thread::yield_now();
                    }
                    returned.load(std::sync::atomic::Ordering::Acquire)
                })
                .expect("hold the run queue")
        });
        held.recv().expect("run queue held");
        let value = run();
        returned.store(true, std::sync::atomic::Ordering::Release);
        (value, holder.join().expect("bounded holder"))
    })
}

/// The futex bucket `tid`'s parked record waits in, from the zone census.
fn parked_bucket(
    factory: &carrick_vmm_kvm::cpl0_boot::ProductionCpuFactory,
    tid: carrick_el1_abi::El1TaskId,
) -> usize {
    let census = factory.capture_physical_state().zone_census;
    let index = census
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix("zone record ")?;
            let (index, fields) = rest.split_once(": ")?;
            fields
                .split(' ')
                .any(|field| field == format!("tid={}", tid.raw()))
                .then(|| index.to_owned())
        })
        .expect("parked record in the census");
    let parked = census
        .lines()
        .find_map(|line| line.strip_prefix(&format!("zone record {index} parked: ")))
        .expect("parked wait in the census");
    let field = |name: &str| {
        parked
            .split(' ')
            .find_map(|field| field.strip_prefix(name))
            .expect("census field")
            .to_owned()
    };
    let mm = field("first_wait_mm=").parse::<u64>().expect("mm");
    let address = u64::from_str_radix(field("first_wait_address=").trim_start_matches("0x"), 16)
        .expect("address");
    carrick_sched_core::ZoneTables::<carrick_sched_core::ParkedContextWords>::bucket_of_with_context(
        mm, address,
    )
}

/// Run the CPU `cpu` through `run` (one guest entry, its doorbell serviced)
/// until it idles with nothing to run, or `done`; a watcher kicks it at that
/// idle boundary.
fn run_until_idle(
    factory: &carrick_vmm_kvm::cpl0_boot::ProductionCpuFactory,
    cpu: carrick_guest_arch::CpuId,
    run: impl FnMut() -> carrick_vmm_kvm::carrier_cpu::CarrierRunExit,
    done: impl Fn() -> bool,
) {
    run_until_idle_within(128, factory, cpu, run, done);
}

/// [`run_until_idle`] for a workload that crosses up to `budget` times.
fn run_until_idle_within(
    budget: usize,
    factory: &carrick_vmm_kvm::cpl0_boot::ProductionCpuFactory,
    cpu: carrick_guest_arch::CpuId,
    mut run: impl FnMut() -> carrick_vmm_kvm::carrier_cpu::CarrierRunExit,
    done: impl Fn() -> bool,
) {
    use carrick_hal::VcpuKick;
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    for _ in 0..budget {
        // Already idle with nothing queued (its work finished earlier): a
        // kick sent before the vCPU enters the guest would be lost.
        if factory.fixture_native_cpu_idle(cpu).expect("idle census") {
            return;
        }
        let kick = carrick_vmm_kvm::KvmKickHandle::for_current_thread();
        let stopped = std::sync::atomic::AtomicBool::new(false);
        let (exit, idle) = std::thread::scope(|scope| {
            let watcher = scope.spawn(|| {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    if factory.fixture_native_cpu_idle(cpu).expect("idle census") {
                        kick.kick();
                        return true;
                    }
                    if stopped.load(std::sync::atomic::Ordering::Acquire)
                        || std::time::Instant::now() >= deadline
                    {
                        return false;
                    }
                    std::thread::yield_now();
                }
            });
            let exit = run();
            stopped.store(true, std::sync::atomic::Ordering::Release);
            (exit, watcher.join().expect("bounded idle watcher"))
        });
        if done() {
            return;
        }
        match exit {
            CarrierRunExit::Kick if idle => return,
            CarrierRunExit::Kick | CarrierRunExit::PhysicalDoorbell { .. } => {}
            other => panic!("unexpected exit before idle: {other:?}"),
        }
    }
    panic!("idle budget");
}

fn native_runtime_exit_wake(hold_home: bool) {
    use carrick_sched_core::Claim;
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    let elf = native_exit_fixture("native_exit_order.S");
    let (parts, root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let child_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let newborn_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 2);
    let mut parent = factory.claim(0).expect("root executor");
    let mut child = factory.claim(1).expect("idle peer executor");
    let task = root.binding().task();
    parent.cpu_mut().load(root).expect("load root");
    run_to_marker(&mut parent, task, 1, &factory);
    factory
        .fixture_place_native_thread(child_tid, carrick_guest_arch::CpuId::new(1))
        .expect("place child on peer");
    let retiring = (0..128)
        .find_map(|_| {
            let exit = child.fixture_run_idle_peer().expect("child on idle peer");
            if matches!(
                exit,
                CarrierRunExit::PhysicalDoorbell {
                    port: carrick_el1_abi::NATIVE_CHILD_RETIRE_PORT,
                    ..
                }
            ) {
                Some(exit)
            } else {
                assert!(
                    child
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("peer physical service")
                        .is_none()
                );
                None
            }
        })
        .expect("real retire_mm must cross before exit notification");
    let (_, _, wakes_before) = factory
        .fixture_native_wait_state(root_tid)
        .expect("parent record");
    // This marker follows actual wait4(WNOHANG)==0 and a successful fork.
    // Retirement is still held at its stopped physical crossing.
    run_to_marker(&mut parent, task, 2, &factory);
    // Pinned, not only placed: CPU 0 idles once the parent parks and would
    // steal the sibling and run it to its own exit.
    factory
        .fixture_pin_native_thread(newborn_tid, carrick_guest_arch::CpuId::new(1))
        .expect("sibling on peer");
    assert!(
        factory
            .fork_admission_refusal()
            .expect("admission evidence")
            .is_none()
    );
    run_until_wait_enrolled(&mut parent, task, &factory, root_tid, false);
    let (claim, _, wakes) = factory
        .fixture_native_wait_state(root_tid)
        .expect("pending wait");
    assert!(matches!(claim, Claim::Parked { .. }));
    assert!(
        matches!(claim, Claim::Parked { seq: 1 }),
        "one wait enrollment: {claim:?}"
    );
    assert_eq!(
        wakes, wakes_before,
        "pending retirement cannot wake the waiter"
    );
    assert!(
        child
            .service_doorbell(StoppedSeat::IdlePeer, &retiring, |_, _| {})
            .expect("retire physical MM")
            .is_none()
    );
    if hold_home {
        let peer_cpu = carrick_guest_arch::CpuId::new(1);
        let (misplaced_before, _) = factory
            .fixture_native_wake_debt(peer_cpu)
            .expect("waker debt before the exit wake");
        let ((exit, owed, retired), released_early) =
            with_slot_contended(&factory, carrick_guest_arch::CpuId::new(0), || {
                // The child's last vacate retires its closed space and
                // crosses the space-retired port before its exit wake
                // (#3030); serve that crossing and run on to the boundary.
                let mut retired = 0;
                let exit = loop {
                    let exit = child.fixture_run_idle_peer().expect("finish child exit");
                    if !matches!(
                        exit,
                        CarrierRunExit::PhysicalDoorbell {
                            port: carrick_el1_abi::NATIVE_SPACE_RETIRED_PORT,
                            ..
                        }
                    ) {
                        break exit;
                    }
                    retired += 1;
                    assert!(
                        child
                            .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                            .expect("space-retired crossing")
                            .is_none()
                    );
                };
                let owed = factory
                    .fixture_native_wake_debt(peer_cpu)
                    .expect("waker debt at its boundary")
                    .1;
                (exit, owed, retired)
            });
        assert_eq!(
            retired, 1,
            "the child's space retired once, before its exit wake"
        );
        let (claim, _, wakes) = factory
            .fixture_native_wait_state(root_tid)
            .expect("woken wait");
        let (misplaced, _) = factory
            .fixture_native_wake_debt(peer_cpu)
            .expect("waker debt after the exit wake");
        assert_eq!(wakes, wakes_before + 1, "one exit publishes one wake");
        assert!(
            misplaced == misplaced_before
                && matches!(claim, Claim::Queued { slot, .. }
                    if slot == carrick_sched_core::SlotId::new(0)),
            "the waiter is queued at home, never on the waker's slot: {claim:?}, \
             misplaced {misplaced_before} -> {misplaced}"
        );
        assert!(
            !released_early,
            "the waker waited for the parent's home queue"
        );
        assert!(
            matches!(
                exit,
                CarrierRunExit::PhysicalDoorbell {
                    port: carrick_x86::cpl0_entry::WORK_PORT,
                    ..
                }
            ) && owed,
            "the exiting waker still owes its exit boundary: exit {exit:?}, doorbell {owed}"
        );
        return;
    }
    // Resume retire_mm to publish slot absence, then runtime readiness/channel.
    // Stop at the next sibling retirement, which has not published a wake.
    let next_retire = (0..128)
        .find_map(|_| {
            let exit = child.fixture_run_idle_peer().expect("finish child exit");
            if matches!(
                exit,
                CarrierRunExit::PhysicalDoorbell {
                    port: carrick_el1_abi::NATIVE_CHILD_RETIRE_PORT,
                    ..
                }
            ) {
                Some(exit)
            } else {
                assert!(
                    child
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("peer completion")
                        .is_none()
                );
                None
            }
        })
        .expect("sibling remains stopped at retirement");
    let (claim, _, wakes) = factory
        .fixture_native_wait_state(root_tid)
        .expect("completed wait");
    assert!(
        matches!(claim, Claim::Queued { .. }),
        "real waiter must be runnable: {claim:?}"
    );
    assert_eq!(
        wakes,
        wakes_before + 1,
        "one exit publishes exactly one wake"
    );
    run_to_marker(&mut parent, task, 3, &factory);
    assert_eq!(
        factory
            .fixture_native_wait_state(root_tid)
            .expect("resumed wait")
            .2,
        wakes_before + 1
    );
    drop(next_retire);
}

#[test]
fn work_port_services_bound_tasks_on_loaded_and_idle_peer_lanes() {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    let elf = native_exit_fixture("native_exit_order.S");
    let (parts, root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let child_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let mut parent = factory.claim(0).expect("root executor");
    let mut peer = factory.claim(1).expect("idle peer executor");
    let task = root.binding().task();
    parent.cpu_mut().load(root).expect("load root");
    run_to_marker(&mut parent, task, 1, &factory);

    factory
        .fixture_mark_current_host_work(carrick_guest_arch::CpuId::new(0))
        .expect("publish root work");
    let mut loaded_deliveries = Vec::new();
    for _ in 0..128 {
        let exit = parent
            .fixture_run_loaded(task)
            .expect("loaded boundary")
            .exit;
        if let CarrierRunExit::PhysicalDoorbell { port, .. } = exit {
            parent
                .service_doorbell(StoppedSeat::Loaded(task), &exit, |served, pending| {
                    loaded_deliveries.push((served, pending));
                })
                .expect("loaded service");
            if port == carrick_x86::cpl0_entry::WORK_PORT {
                break;
            }
        }
    }
    assert_eq!(loaded_deliveries.len(), 1);
    loaded_deliveries[0]
        .1
        .take()
        .expect("loaded task's host work delivered")
        .settled();

    factory
        .fixture_place_native_thread(child_tid, carrick_guest_arch::CpuId::new(1))
        .expect("place child on peer");
    // Enter once to bind the child, then publish a host wake against that
    // exact task while the vCPU is stopped at a real physical doorbell.
    let first = peer.fixture_run_idle_peer().expect("bind idle peer child");
    assert!(matches!(first, CarrierRunExit::PhysicalDoorbell { .. }));
    peer.service_doorbell(StoppedSeat::IdlePeer, &first, |_, pending| {
        assert!(pending.is_none(), "no pending host work on first peer bind");
    })
    .expect("first peer service");
    factory
        .fixture_mark_current_host_work(carrick_guest_arch::CpuId::new(1))
        .expect("publish peer work");
    let mut idle_deliveries = Vec::new();
    for _ in 0..128 {
        let exit = peer.fixture_run_idle_peer().expect("idle peer boundary");
        if let CarrierRunExit::PhysicalDoorbell { port, .. } = exit {
            peer.service_doorbell(StoppedSeat::IdlePeer, &exit, |served, pending| {
                idle_deliveries.push((served, pending));
            })
            .expect("idle peer service");
            if port == carrick_x86::cpl0_entry::WORK_PORT {
                break;
            }
        }
    }
    assert_eq!(idle_deliveries.len(), 1);
    idle_deliveries[0]
        .1
        .take()
        .expect("idle peer's host work delivered")
        .settled();
}

/// #2532 x86 production witness: a live sibling is stopped at the physical
/// boundary for a real native service while the leader's exit_group closes
/// the process. Completing that exact retained service wakes the sibling
/// into its captured entry. It must settle the old service owner and retire;
/// before #2532 a newer entry saw that retained member wait and raised
/// NativeServiceQuarantined. Publishing real host work while the service is
/// retained supplies the observed IRQ CarrierWork entry; the shared host
/// witnesses also drive the mmap SVC shape.
#[test]
fn terminal_close_settles_a_retained_native_service_entry() {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;

    let elf = native_exit_fixture("native_terminal_service_entry.S");
    let (parts, root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let sibling_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let mut leader = factory.claim(0).expect("leader executor");
    let mut sibling = factory.claim(1).expect("sibling executor");
    let task = root.binding().task();
    leader.cpu_mut().load(root).expect("load leader");

    run_to_marker(&mut leader, task, 1, &factory);
    factory
        .fixture_pin_native_thread(sibling_tid, carrick_guest_arch::CpuId::new(1))
        .expect("pin sibling on peer");

    let mut retained_service = None;
    for _ in 0..128 {
        let exit = sibling
            .fixture_run_idle_peer()
            .expect("sibling native service entry");
        match exit {
            CarrierRunExit::PhysicalDoorbell {
                port: carrick_x86::cpl0_entry::NATIVE_SERVICE_PORT,
                ..
            } => {
                retained_service = Some(exit);
                break;
            }
            exit @ CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("sibling setup service")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            CarrierRunExit::SyscallTrap => panic!("getrandom must use native service"),
            other => panic!("unexpected sibling entry exit: {other:?}"),
        }
    }
    let retained_service = retained_service.expect("retained native service boundary");
    factory
        .fixture_mark_current_host_work(carrick_guest_arch::CpuId::new(1))
        .expect("publish CarrierWork while the sibling service is retained");
    factory
        .fixture_inject_irq(
            carrick_guest_arch::CpuId::new(1),
            carrick_x86::interrupts::KICK_VECTOR,
        )
        .expect("inject the CarrierWork IRQ before service completion");

    let leader_exit = leader
        .fixture_run_loaded(task)
        .expect("leader exit_group")
        .exit;
    assert!(
        matches!(leader_exit, CarrierRunExit::PhysicalDoorbell { .. }),
        "exit_group must close before its physical boundary: {leader_exit:?}"
    );
    assert!(
        leader
            .service_doorbell(StoppedSeat::Loaded(task), &leader_exit, |_, _| {})
            .expect("leader terminal boundary")
            .is_none(),
        "the sibling still owns terminal settlement"
    );

    assert!(
        sibling
            .service_doorbell(StoppedSeat::IdlePeer, &retained_service, |_, _| {})
            .expect("complete cancelled native service")
            .is_none()
    );
    let root_claim = factory
        .fixture_native_wait_state(root_tid)
        .expect("root terminal state")
        .0;
    let sibling_claim = factory
        .fixture_native_wait_state(sibling_tid)
        .expect("sibling terminal state")
        .0;
    assert!(
        matches!(root_claim, carrick_sched_core::Claim::Parked { .. })
            && matches!(
                sibling_claim,
                carrick_sched_core::Claim::OnCpu { slot, .. }
                    if slot == carrick_sched_core::SlotId::new(1)
            ),
        "the retained owner resumes on its execution lane first: root={root_claim:?}, sibling={sibling_claim:?}"
    );

    let peer_process_exit = std::cell::Cell::new(None);
    run_until_idle(
        &factory,
        carrick_guest_arch::CpuId::new(1),
        || {
            let exit = sibling
                .fixture_run_idle_peer()
                .unwrap_or_else(|error| panic!("retained service settlement: {error:?}"));
            if matches!(exit, CarrierRunExit::PhysicalDoorbell { .. }) {
                peer_process_exit.set(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, pending| {
                            if let Some(pending) = pending {
                                pending.settled();
                            }
                        })
                        .expect("terminal sibling service"),
                );
            }
            exit
        },
        || peer_process_exit.get().is_some(),
    );

    let mut process_exit = peer_process_exit.get();
    for _ in 0..128 {
        if process_exit.is_some() {
            break;
        }
        let exit = leader
            .fixture_run_loaded(task)
            .unwrap_or_else(|error| panic!("retained service settlement: {error:?}"))
            .exit;
        match exit {
            exit @ CarrierRunExit::PhysicalDoorbell { .. } => {
                process_exit = leader
                    .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                    .expect("terminal sibling service");
                if process_exit.is_some() {
                    break;
                }
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected terminal sibling exit: {other:?}"),
        }
    }
    assert_eq!(
        process_exit,
        Some(carrick_vmm_kvm::cpl0_boot::PhysicalProcessExit::Exited(
            carrick_sched_core::process::TerminationStatus::exited(7)
        )),
        "exit_group status is published after the retained service owner settles"
    );
}

fn peer_retirement(
    peer: &mut carrick_vmm_kvm::cpl0_boot::ProductionCpuLease,
) -> carrick_vmm_kvm::carrier_cpu::CarrierRunExit {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    (0..128)
        .find_map(|_| {
            let exit = peer
                .fixture_run_idle_peer()
                .expect("child runtime progress");
            if matches!(
                exit,
                CarrierRunExit::PhysicalDoorbell {
                    port: carrick_el1_abi::NATIVE_CHILD_RETIRE_PORT,
                    ..
                }
            ) {
                Some(exit)
            } else {
                assert!(
                    peer.service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("physical service")
                        .is_none()
                );
                None
            }
        })
        .expect("child must reach actual MM retirement")
}

fn native_autoreap_waits_for_every_mm(flags: &[&str]) {
    use carrick_hal::VcpuKick;
    use carrick_sched_core::Claim;
    let elf = native_exit_fixture_with_flags("native_autoreap_exit.S", flags);
    let (parts, root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let first_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let second_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 2);
    let mut parent = factory.claim(0).expect("root executor");
    let mut peer = factory.claim(1).expect("peer executor");
    let task = root.binding().task();
    parent.cpu_mut().load(root).expect("load parent");
    run_to_marker(&mut parent, task, 1, &factory);
    factory
        .fixture_pin_native_thread(first_tid, carrick_guest_arch::CpuId::new(1))
        .expect("first child on peer");
    let first_retire = peer_retirement(&mut peer);
    // The parent forks successfully while its first child is retiring.
    run_to_marker(&mut parent, task, 2, &factory);
    factory
        .fixture_pin_native_thread(second_tid, carrick_guest_arch::CpuId::new(1))
        .expect("second child on peer");
    assert!(
        factory
            .fork_admission_refusal()
            .expect("fork evidence")
            .is_none()
    );
    run_until_wait_enrolled(&mut parent, task, &factory, root_tid, false);
    let (claim, _, wakes) = factory
        .fixture_native_wait_state(root_tid)
        .expect("first wait");
    assert_eq!(claim, Claim::Parked { seq: 1 });
    assert_eq!(wakes, 0, "pending MM cannot wake wait");
    assert!(matches!(
        factory
            .fixture_native_wait_state(second_tid)
            .expect("peer-bound second child")
            .0,
        Claim::Queued { slot, .. } if slot == carrick_sched_core::SlotId::new(1)
    ));
    assert!(
        peer.service_doorbell(StoppedSeat::IdlePeer, &first_retire, |_, _| {})
            .expect("first MM retirement")
            .is_none()
    );
    let second_retire = peer_retirement(&mut peer);
    let (claim, _, wakes) = factory
        .fixture_native_wait_state(root_tid)
        .expect("first completion");
    assert!(matches!(claim, Claim::Queued { .. }));
    assert_eq!(wakes, 1);
    // A wake for the first child is insufficient: wait(-1) must enroll again
    // instead of returning ECHILD while the second child's MM is still charged.
    run_until_wait_enrolled(&mut parent, task, &factory, root_tid, false);
    let (claim, _, wakes) = factory
        .fixture_native_wait_state(root_tid)
        .expect("remaining child");
    assert_eq!(claim, Claim::Parked { seq: 2 });
    assert_eq!(wakes, 1);
    assert!(
        peer.service_doorbell(StoppedSeat::IdlePeer, &second_retire, |_, _| {})
            .expect("last MM retirement")
            .is_none()
    );
    // Stop only after the exit lane reaches idle, including its real wake IPI.
    // A queued claim alone precedes finish_wake and is not a safe stop boundary.
    // Neither observer changes the wait population or publishes a wake.
    let kick = carrick_vmm_kvm::KvmKickHandle::for_current_thread();
    let stopped = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                let (claim, _, wakes) = factory
                    .fixture_native_wait_state(root_tid)
                    .expect("completion census");
                if matches!(claim, Claim::Queued { .. })
                    && wakes == 2
                    && factory
                        .fixture_native_cpu_idle(carrick_guest_arch::CpuId::new(1))
                        .expect("completed exit boundary")
                {
                    kick.kick();
                    return true;
                }
                if stopped.load(std::sync::atomic::Ordering::Acquire)
                    || std::time::Instant::now() >= deadline
                {
                    kick.kick();
                    return false;
                }
                std::thread::yield_now();
            }
        });
        run_idle_peer_until_kick(&mut peer);
        stopped.store(true, std::sync::atomic::Ordering::Release);
        assert!(watcher.join().expect("bounded completion observer"));
    });
    // Actual wait returns -10 only now, followed by another successful fork.
    run_to_marker(&mut parent, task, 3, &factory);
    run_to_marker(&mut parent, task, 4, &factory);
    assert!(
        factory
            .fork_admission_refusal()
            .expect("final fork evidence")
            .is_none()
    );
    let stock = factory.fork_stock_counters().expect("stock census");
    assert_eq!(stock.capacity_refusals, 0);
    assert_eq!(stock.retire_refusals, 0);
    assert_eq!(
        factory
            .fixture_native_wait_state(root_tid)
            .expect("resumed wait")
            .2,
        2
    );
}

#[test]
fn native_nocldwait_blocks_until_every_child_mm_retires() {
    native_autoreap_waits_for_every_mm(&[]);
}

#[test]
fn native_sigign_blocks_until_every_child_mm_retires() {
    native_autoreap_waits_for_every_mm(&["-DIGNORE_SIGCHLD"]);
}

#[test]
fn child_born_on_idle_peer_can_fault_and_retire_on_root_executor() {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    let elf = native_exit_fixture("native_peer_birth.S");
    let (parts, root_tid, dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let child_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let newborn_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 2);
    let mut parent = factory.claim(0).expect("root executor");
    let mut peer = factory.claim(1).expect("idle peer");
    let task = root.binding().task();
    parent.cpu_mut().load(root).expect("load root");
    run_to_marker(&mut parent, task, 1, &factory);
    factory
        .fixture_place_native_thread(child_tid, carrick_guest_arch::CpuId::new(1))
        .expect("place child on peer");
    // CPU 1 runs the first child and performs the grandchild's real fork
    // loan and commit. CPU 0 stays stopped at the parent's marker.
    let mut stock_crossings = 0;
    for _ in 0..128 {
        let exit = peer.fixture_run_idle_peer().expect("fork on idle peer");
        if matches!(
            exit,
            CarrierRunExit::PhysicalDoorbell {
                port: carrick_el1_abi::FORK_STOCK_PORT,
                ..
            }
        ) {
            stock_crossings += 1;
        }
        assert!(
            peer.service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                .expect("peer fork service")
                .is_none()
        );
        if stock_crossings == 2 {
            break;
        }
    }
    assert_eq!(
        stock_crossings, 2,
        "loan and commit must both occur on CPU 1"
    );
    let mut served_marker = false;
    for _ in 0..128 {
        let exit = peer.fixture_run_idle_peer().expect("peer fork completion");
        assert!(
            peer.service_doorbell_with_host_file(
                StoppedSeat::IdlePeer,
                &exit,
                |_, _| {},
                &mut |caller, record| {
                    assert_eq!(
                        caller.birth.origin,
                        carrick_core_abi::service::ServiceOrigin::Descendant
                    );
                    let served = dispatcher
                        .serve_native_host_file(record, caller.executable)
                        .map_err(|_| carrick_hal::fork_stock::NativeHostFileRefused)?;
                    served_marker = true;
                    Ok(served.into_reply())
                },
                &mut |_, _| Err(carrick_abi::LINUX_ENOSYS),
            )
            .expect("peer authenticated host-file completion")
            .is_none()
        );
        if served_marker {
            break;
        }
    }
    assert!(
        served_marker,
        "peer parent marker must use the host-file venue"
    );
    let peer_task = peer.idle_peer_task().expect("idle peer child task");
    assert_ne!(peer_task, task);
    assert!(
        peer.capture_forward(task, |_, _| Ok(())).is_err(),
        "idle peer forward must refuse a mismatched task generation"
    );
    assert_eq!(
        dispatcher.stdout(),
        [2],
        "marker reached its destination once"
    );
    // Pinned, not only placed: CPU 1 idles once the child parks and would
    // steal the grandchild back from the stopped root executor.
    factory
        .fixture_pin_native_thread(newborn_tid, carrick_guest_arch::CpuId::new(0))
        .expect("migrate peer-born child to root executor");
    run_until_wait_enrolled(&mut peer, task, &factory, child_tid, true);
    // The newborn is queued on CPU 0; its parent enrolled wait4 on CPU 1.
    // CPU 0 retains its root task lease as it schedules the grandchild.
    let mut root_grants = 0;
    let grandchild_retire = (0..128)
        .find_map(|_| {
            let stopped = parent
                .fixture_run_loaded(task)
                .expect("peer-born child on root executor");
            let exit = stopped.exit;
            if matches!(
                exit,
                CarrierRunExit::PhysicalDoorbell {
                    port: carrick_el1_abi::NATIVE_CHILD_RETIRE_PORT,
                    ..
                }
            ) {
                assert_ne!(
                    stopped.state.as_ref().unwrap().binding().task(),
                    task,
                    "physical image must belong to the grandchild"
                );
                Some(exit)
            } else {
                if matches!(
                    exit,
                    CarrierRunExit::PhysicalDoorbell {
                        port: carrick_x86::cpl0_entry::OWNER_GRANT_PORT,
                        ..
                    }
                ) {
                    root_grants += 1;
                }
                assert!(
                    parent
                        .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {
                            panic!("unexpected completed host work during grandchild retirement")
                        })
                        .expect("registered migrated MM physical service")
                        .is_none()
                );
                None
            }
        })
        .expect("grandchild retirement on CPU 0");
    assert!(
        root_grants > 0,
        "grandchild private first-touch requires physical grant"
    );
    assert!(
        parent
            .service_doorbell(StoppedSeat::Loaded(task), &grandchild_retire, |_, _| {
                panic!("unexpected completed host work during grandchild retirement")
            })
            .expect("grandchild MM retirement")
            .is_none()
    );
    let stock = factory
        .fork_stock_counters()
        .expect("retired grandchild stock");
    assert_eq!(stock.quarantined_children, 1);
    assert_eq!(stock.retire_refusals, 0);
    // The binding witness ends at the authenticated physical retirement.
    // Both vCPUs are stopped; dropping the carrier reclaims the remaining graph.
}

#[test]
fn initial_root_uses_issued_thread_and_file_table_identity() {
    fn assert_send<T: Send>() {}
    assert_send::<carrick_vmm_kvm::cpl0_boot::ProductionWorkerParts>();
    let elf = tiny_elf();
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let image = prepare_x86_elf(&program).expect("static ELF");
    let extent =
        Cpl0Carrier::initial_extent_bytes_for(&image, &[], &[]).expect("initial grant extent");
    let mut carrier = Cpl0Carrier::boot_production(physical_inventory(), extent, None)
        .expect("production KVM boot");
    // These identities are fixture-supplied, with no host registry issuing
    // later MMs. The dispatcher-backed fixtures above bind the stopped source.
    carrier
        .bind_initial_task_identity(InitialTaskBinding {
            mm: carrick_guest_arch::MmGeneration::new(
                std::num::NonZeroU64::new(911).expect("issued fixture MM"),
            ),
            task: carrick_sched_core::process::TaskKey {
                id: carrick_personality_linux::identity::task_id_from_linux_pid(67)
                    .expect("fixture task id"),
                serial: carrick_sched_core::process::TaskSerial::from_registry_allocation(
                    std::num::NonZeroU64::new(700).expect("fixture task serial"),
                ),
            },
            thread: carrick_sched_core::ThreadIdentity {
                tid: 67,
                serial: 701,
                mm: 0,
                file_table: 702,
                generation: 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 3,
                lifecycle_page: 0,
                control_slot: 0,
            },
            visible: carrick_x86_cpl0_host::cpl0_boot::VisibleRootIdentity::of_namespace(
                Some(67),
                Some(67),
            )
            .expect("root namespace identity"),
        })
        .expect("bind issued root");
    carrier
        .load_guest_mm(&image, &[], &[], InitialReservationLimits::UNLIMITED)
        .expect("shared MM owner");
    assert!(carrier.initial_thread_custody());
    let workers = carrier.into_worker_parts(8).expect("worker handoff");
    assert_eq!(workers.root_state().binding().task().task.raw().get(), 700);
    assert_eq!(workers.root_state().state().mm_generation(), 911);
    let (root, factory) = workers.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let factory = std::sync::Arc::new(factory);
    let root_factory = std::sync::Arc::clone(&factory);
    let peer_root = root.clone();
    std::thread::spawn(move || {
        let mut lease = root_factory.claim(0).expect("root CPU claim");
        assert_eq!(lease.physical_slot().map(|slot| slot.raw()), Some(0));
        assert!(root_factory.claim(0).is_err());
        lease.cpu_mut().audit_idle().expect("stopped root CPU");
        lease
            .cpu_mut()
            .load(root.clone())
            .expect("load issued root");
        let mut wrong = root.binding().task();
        wrong.execution = carrick_guest_arch::ExecutionGeneration::new(
            std::num::NonZeroU64::new(2).expect("other execution"),
        );
        let unknown = carrick_vmm_kvm::carrier_cpu::CarrierRunExit::PhysicalDoorbell {
            port: 0xffff,
            data: vec![],
        };
        let wrong_error = lease
            .service_doorbell(StoppedSeat::Loaded(wrong), &unknown, |_, _| {
                panic!("unexpected completed host work for wrong task")
            })
            .expect_err("wrong task cannot enter physical service");
        assert!(wrong_error.to_string().contains("task generation"));
        // The idle peer's seat names a physical peer: the boot CPU holding a
        // loaded task is refused before any crossing is served (#4059).
        let boot_idle = lease
            .service_doorbell(StoppedSeat::IdlePeer, &unknown, |_, _| {
                panic!("unexpected completed host work on the boot CPU's idle seat")
            })
            .expect_err("the boot CPU has no idle peer seat");
        assert!(
            boot_idle
                .to_string()
                .contains("idle peer service requires a physical peer slot"),
            "refusal: {boot_idle}"
        );
        let port_error = lease
            .service_doorbell(
                StoppedSeat::Loaded(root.binding().task()),
                &unknown,
                |_, _| panic!("unexpected completed host work for unknown port"),
            )
            .expect_err("unknown physical crossing must fail closed");
        assert!(port_error.to_string().contains("unexpected physical"));
        let saved = lease
            .cpu_mut()
            .save_and_detach(root.binding().task())
            .expect("save issued root");
        assert_eq!(saved.state(), root.state());
        lease.cpu_mut().audit_idle().expect("detached root CPU");
    })
    .join()
    .expect("root worker ownership transfer");
    std::thread::spawn(move || {
        let mut lease = factory.claim(1).expect("peer CPU claim");
        assert_eq!(lease.physical_slot().map(|slot| slot.raw()), Some(1));
        assert!(factory.claim(1).is_err());
        lease.cpu_mut().audit_idle().expect("stopped peer CPU");
        // Cross-seat crossings on the peer are refused by the seat's own
        // custody check before any crossing is served, and leave the peer's
        // custody as it was (#4059). The doorbell's port is unknown, so a
        // service that ran would fail with a different error.
        let unknown = carrick_vmm_kvm::carrier_cpu::CarrierRunExit::PhysicalDoorbell {
            port: 0xffff,
            data: vec![],
        };
        let task = peer_root.binding().task();
        let unloaded = lease
            .service_doorbell(StoppedSeat::Loaded(task), &unknown, |_, _| {
                panic!("unexpected completed host work for a task the peer does not hold")
            })
            .expect_err("an unloaded peer holds no loaded seat");
        assert!(
            unloaded
                .to_string()
                .contains("physical service requires its loaded task generation"),
            "refusal: {unloaded}"
        );
        lease
            .cpu_mut()
            .audit_idle()
            .expect("the refusal leaves the peer idle");
        lease
            .cpu_mut()
            .load(peer_root.clone())
            .expect("load the root on the peer");
        let loaded_idle = lease
            .service_doorbell(StoppedSeat::IdlePeer, &unknown, |_, _| {
                panic!("unexpected completed host work on a loaded peer's idle seat")
            })
            .expect_err("a loaded peer is not an idle seat");
        assert!(
            loaded_idle
                .to_string()
                .contains("physical peer owns a host task"),
            "refusal: {loaded_idle}"
        );
        let saved = lease
            .cpu_mut()
            .save_and_detach(task)
            .expect("the refusal leaves the root loaded on the peer");
        assert_eq!(saved.state(), peer_root.state());
        lease.cpu_mut().audit_idle().expect("detached peer CPU");
    })
    .join()
    .expect("peer worker ownership transfer");
}

/// Run the loaded root of `native_forward_receipt.S` to its first marker
/// write and capture that stop's crossing receipt, unserved.
fn stopped_first_receipt(
    lease: &mut carrick_vmm_kvm::cpl0_boot::ProductionCpuLease,
    task: carrick_guest_arch::TaskIdentity,
) -> carrick_vmm_kvm::cpl0_boot::ProductionForwardFrame {
    use carrick_guest_mem::GuestMemory;
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    for _ in 0..128 {
        let exit = lease
            .fixture_run_loaded(task)
            .expect("native runtime progress")
            .exit;
        match exit {
            CarrierRunExit::SyscallTrap => {
                let (byte, receipt) = lease
                    .capture_forward(task, |venue, frame| {
                        assert_eq!((frame.rax, frame.rdi, frame.rdx), (1, 1, 1));
                        Ok(venue.read_bytes_raw(frame.rsi, 1).expect("marker byte"))
                    })
                    .expect("the stop's one receipt");
                assert_eq!(byte, [1], "the first marker's stop");
                return receipt;
            }
            CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    lease
                        .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                        .expect("physical service")
                        .is_none(),
                    "guest exited before its first marker"
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected exit before the first marker: {other:?}"),
        }
    }
    panic!("guest did not reach its first marker");
}

/// Serve the root to its retirement through the real exit boundary.
fn run_root_to_retirement(
    lease: &mut carrick_vmm_kvm::cpl0_boot::ProductionCpuLease,
    task: carrick_guest_arch::TaskIdentity,
) {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    let terminal = (0..32).find_map(|_| {
        let exit = lease
            .fixture_run_loaded(task)
            .expect("root retirement")
            .exit;
        match exit {
            CarrierRunExit::PhysicalDoorbell { .. } => lease
                .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                .expect("service root retirement"),
            CarrierRunExit::Kick => None,
            other => panic!("unexpected exit during root retirement: {other:?}"),
        }
    });
    assert!(terminal.is_some(), "root retires through the real boundary");
}

/// One stop issues one crossing receipt (#3948 L4b, design §2.2). On real
/// KVM a second `capture_forward` of the same stop is refused before its
/// service runs; the refusal leaves the outstanding receipt and the seat
/// intact, so the first receipt completes, the guest reaches its second
/// marker and retires.
#[test]
fn production_stop_refuses_a_second_forward_receipt() {
    let elf = native_exit_fixture("native_forward_receipt.S");
    let (parts, _root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let mut lease = factory.claim(0).expect("root executor");
    let task = root.binding().task();
    lease.cpu_mut().load(root).expect("load root");
    let receipt = stopped_first_receipt(&mut lease, task);

    let mut served_again = false;
    let refusal = lease
        .capture_forward(task, |_, _| {
            served_again = true;
            Ok(())
        })
        .expect_err("a stop issues one receipt: the second capture is refused")
        .to_string();
    assert!(
        refusal.contains("already issued its receipt"),
        "refused for the issued stop, not another reason: {refusal}"
    );
    assert!(!served_again, "a refused capture runs no service");

    lease
        .complete_forward(task, receipt, 1)
        .expect("the outstanding receipt still completes");
    run_to_marker(&mut lease, task, 2, &factory);
    run_root_to_retirement(&mut lease, task);
}

/// A receipt held across a guest entry of its own seat is stale: its frame
/// is the guest's again. On real KVM `complete_forward` refuses it without
/// a write (an unanswered one-byte write reads back its own ordinal, 1), the
/// stop the seat holds then issues and completes its own receipt, and the
/// root retires.
#[test]
fn production_stop_refuses_a_receipt_held_across_entry() {
    use carrick_guest_mem::GuestMemory;
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    /// A value no served forward of the fixture returns.
    const STALE_VALUE: i64 = -0x5a5a_0000_0000_0123;

    let elf = native_exit_fixture("native_forward_receipt.S");
    let (parts, _root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let mut lease = factory.claim(0).expect("root executor");
    let task = root.binding().task();
    lease.cpu_mut().load(root).expect("load root");
    let held = stopped_first_receipt(&mut lease, task);

    // Enter the guest with the first receipt unanswered, to its next stop.
    let exit = loop {
        let exit = lease
            .fixture_run_loaded(task)
            .expect("entry beside a held receipt")
            .exit;
        if !matches!(exit, CarrierRunExit::Kick) {
            break exit;
        }
    };
    assert_eq!(
        exit,
        CarrierRunExit::SyscallTrap,
        "the second marker's stop"
    );
    let refusal = lease
        .complete_forward(task, held, STALE_VALUE)
        .expect_err("a receipt held across an entry is refused")
        .to_string();
    assert!(
        refusal.contains("is stale"),
        "refused as stale, not for another reason: {refusal}"
    );

    // The refusal spent nothing: this stop issues its own receipt, whose
    // frame is the second marker's, unwritten by the stale completion.
    let (byte, receipt) = lease
        .capture_forward(task, |venue, frame| {
            assert_eq!((frame.rax, frame.rdi, frame.rdx), (1, 1, 1));
            Ok(venue.read_bytes_raw(frame.rsi, 1).expect("marker byte"))
        })
        .expect("the current stop's receipt");
    assert_eq!(byte, [2], "the second marker's frame is intact");
    lease
        .complete_forward(task, receipt, 1)
        .expect("the current receipt completes");
    run_root_to_retirement(&mut lease, task);
}

/// A load publishes no stop (#4048): a seat that gave up its task at an
/// unserved stop and loaded it again holds no crossing authority, so
/// `capture_forward` refuses before any frame read or service until the
/// guest runs again. The stop's unissued authority does not survive a load.
#[test]
fn production_reloaded_seat_issues_no_receipt_before_it_runs() {
    let elf = native_exit_fixture("native_forward_receipt.S");
    let (parts, _root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let mut lease = factory.claim(0).expect("root executor");
    let task = root.binding().task();
    lease.cpu_mut().load(root).expect("load root");
    run_to_marker(&mut lease, task, 1, &factory);
    // The second marker's stop, its crossing never captured.
    let exit = loop {
        let exit = lease.fixture_run_loaded(task).expect("second marker").exit;
        if !matches!(exit, carrick_vmm_kvm::carrier_cpu::CarrierRunExit::Kick) {
            break exit;
        }
    };
    assert_eq!(
        exit,
        carrick_vmm_kvm::carrier_cpu::CarrierRunExit::SyscallTrap
    );
    let saved = lease
        .cpu_mut()
        .save_and_detach(task)
        .expect("give up the stopped task");
    lease.cpu_mut().load(saved).expect("load it again");

    let mut served = false;
    let refusal = lease
        .capture_forward(task, |_, _| {
            served = true;
            Ok(())
        })
        .expect_err("a loaded seat that has not run holds no stop")
        .to_string();
    assert!(
        refusal.contains("the seat holds no stop"),
        "refused for the missing stop, not another reason: {refusal}"
    );
    assert!(!served, "a refused capture runs no service");
}

/// A retained receipt completes on its task's reloaded seat (#4048): the
/// seat gives the task up after issuing the first marker's receipt, loads
/// it again, and `complete_forward` commits the frame before any entry. The
/// guest then reaches its second marker and retires.
#[test]
fn production_retained_receipt_completes_on_its_reloaded_seat() {
    let elf = native_exit_fixture("native_forward_receipt.S");
    let (parts, _root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let mut lease = factory.claim(0).expect("root executor");
    let task = root.binding().task();
    lease.cpu_mut().load(root).expect("load root");
    let retained = stopped_first_receipt(&mut lease, task);
    let saved = lease
        .cpu_mut()
        .save_and_detach(task)
        .expect("park the stopped task");
    lease.cpu_mut().load(saved).expect("load it again");
    lease
        .complete_forward(task, retained, 1)
        .expect("the retained receipt completes on the reloaded seat");
    run_to_marker(&mut lease, task, 2, &factory);
    run_root_to_retirement(&mut lease, task);
}

/// Enter the loaded root of `native_forward_receipt.S` from its first
/// marker's stop to its second marker's, past kicks, and capture nothing.
/// No doorbell lies between the fixture's two markers.
fn run_to_second_marker_stop(
    lease: &mut carrick_vmm_kvm::cpl0_boot::ProductionCpuLease,
    task: carrick_guest_arch::TaskIdentity,
) {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    let exit = loop {
        let exit = lease
            .fixture_run_loaded(task)
            .expect("entry to the second marker")
            .exit;
        if !matches!(exit, CarrierRunExit::Kick) {
            break exit;
        }
    };
    assert_eq!(
        exit,
        CarrierRunExit::SyscallTrap,
        "the second marker's stop"
    );
}

/// A retained forward is served only on a receipt its seat still admits
/// (#4049 review P0-1). On real KVM a receipt held across a guest entry of
/// its own seat is refused by `with_retained_forward` before its service
/// runs; the refusal spends nothing, so the stop the seat holds then issues
/// and completes its own receipt and the root retires.
#[test]
fn production_retained_forward_refuses_a_receipt_held_across_entry() {
    use carrick_guest_mem::GuestMemory;
    let elf = native_exit_fixture("native_forward_receipt.S");
    let (parts, _root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let mut lease = factory.claim(0).expect("root executor");
    let task = root.binding().task();
    lease.cpu_mut().load(root).expect("load root");
    let held = stopped_first_receipt(&mut lease, task);
    // Enter the guest with the first receipt unanswered, to its next stop.
    run_to_second_marker_stop(&mut lease, task);

    let mut served = false;
    let refusal = lease
        .with_retained_forward(task, &held, |_| {
            served = true;
            Ok(())
        })
        .expect_err("a receipt held across an entry serves nothing")
        .to_string();
    assert!(
        refusal.contains("is stale"),
        "refused as stale, not for another reason: {refusal}"
    );
    assert!(!served, "a refused retained forward runs no service");
    let refusal = lease
        .complete_forward(task, held, 1)
        .expect_err("the held receipt stays stale")
        .to_string();
    assert!(refusal.contains("is stale"), "{refusal}");

    let (byte, receipt) = lease
        .capture_forward(task, |venue, frame| {
            assert_eq!((frame.rax, frame.rdi, frame.rdx), (1, 1, 1));
            Ok(venue.read_bytes_raw(frame.rsi, 1).expect("marker byte"))
        })
        .expect("the current stop's receipt");
    assert_eq!(byte, [2], "the second marker's frame is intact");
    lease
        .complete_forward(task, receipt, 1)
        .expect("the current receipt completes");
    run_root_to_retirement(&mut lease, task);
}

/// A stop's crossing authority moves into its receipt before any service
/// (#4049 review P0-2). On real KVM a capture whose service fails has spent
/// its stop: a second capture of the same stop is refused without running
/// its service, so no stop is served twice. The unanswered frame keeps its
/// own ordinal and the guest runs on to its exit.
#[test]
fn production_failed_capture_spends_its_stop() {
    let elf = native_exit_fixture("native_forward_receipt.S");
    let (parts, _root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let mut lease = factory.claim(0).expect("root executor");
    let task = root.binding().task();
    lease.cpu_mut().load(root).expect("load root");
    let first = stopped_first_receipt(&mut lease, task);
    lease
        .complete_forward(task, first, 1)
        .expect("the first marker completes");
    run_to_second_marker_stop(&mut lease, task);

    let mut services = 0u32;
    let failure = lease
        .capture_forward(task, |_, _| -> Result<(), carrick_hal::TrapError> {
            services += 1;
            Err(carrick_hal::TrapError::Hypervisor(
                "injected service failure".to_owned(),
            ))
        })
        .expect_err("the service failure surfaces")
        .to_string();
    assert!(failure.contains("injected service failure"), "{failure}");
    let refusal = lease
        .capture_forward(task, |_, _| {
            services += 1;
            Ok(())
        })
        .map(|((), _receipt)| ())
        .expect_err("a stop whose service ran issues no second receipt")
        .to_string();
    assert!(
        refusal.contains("already issued its receipt"),
        "refused for the spent stop, not another reason: {refusal}"
    );
    assert_eq!(services, 1, "the stop was served exactly once");

    run_root_to_retirement(&mut lease, task);
}

/// One load completes at most one parked crossing (#4049 review P0-3). On
/// real KVM the seat issues the first marker's receipt, keeps it across an
/// entry, issues the second marker's receipt, gives the task up and loads
/// it again: the current receipt completes, and the stale one is then
/// refused before its frame write, so the root retires on the second
/// marker's answer.
#[test]
fn production_reloaded_seat_discharges_one_receipt() {
    use carrick_guest_mem::GuestMemory;
    /// A value no served forward of the fixture returns.
    const STALE_VALUE: i64 = -0x5a5a_0000_0000_0123;

    let elf = native_exit_fixture("native_forward_receipt.S");
    let (parts, _root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let mut lease = factory.claim(0).expect("root executor");
    let task = root.binding().task();
    lease.cpu_mut().load(root).expect("load root");
    let stale = stopped_first_receipt(&mut lease, task);
    run_to_second_marker_stop(&mut lease, task);
    let (byte, current) = lease
        .capture_forward(task, |venue, frame| {
            assert_eq!((frame.rax, frame.rdi, frame.rdx), (1, 1, 1));
            Ok(venue.read_bytes_raw(frame.rsi, 1).expect("marker byte"))
        })
        .expect("the second marker's receipt");
    assert_eq!(byte, [2], "the second marker's stop");
    let saved = lease
        .cpu_mut()
        .save_and_detach(task)
        .expect("park the stopped task");
    lease.cpu_mut().load(saved).expect("load it again");

    lease
        .complete_forward(task, current, 1)
        .expect("the current receipt completes on the reloaded seat");
    let refusal = lease
        .complete_forward(task, stale, STALE_VALUE)
        .expect_err("one load completes one parked crossing")
        .to_string();
    assert!(
        refusal.contains("already completed its crossing"),
        "refused for the spent load, not another reason: {refusal}"
    );
    run_root_to_retirement(&mut lease, task);
}

/// Production KVM authenticates the retained native control against the
/// scheduler record at every stopped boundary. Retirement revokes that
/// record before a later host signal can treat the old control as a target.
#[test]
fn production_retained_signal_owner_authenticates_live_then_retired_root() {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;

    let elf = native_exit_fixture("native_retained_signal_owner.S");
    let (parts, _root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let mut lease = factory.claim(0).expect("root executor");
    let task = root.binding().task();
    lease.cpu_mut().load(root).expect("load root");
    run_to_marker(&mut lease, task, 1, &factory);
    let live = lease
        .loaded_ring_owner_control(task)
        .expect("authenticate stopped live owner");
    assert!(
        live.is_some(),
        "live root has an authenticated native owner"
    );

    let terminal = (0..32).find_map(|_| {
        let exit = lease
            .fixture_run_loaded(task)
            .expect("root retirement")
            .exit;
        match exit {
            CarrierRunExit::PhysicalDoorbell { port, .. } => {
                if port == carrick_core_abi::NATIVE_ROOT_EXIT_PORT {
                    assert!(
                        lease
                            .loaded_ring_owner_control(task)
                            .expect("authenticate stopped exit boundary")
                            .is_none(),
                        "retired record cannot receive ingress before host exit service"
                    );
                }
                lease
                    .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                    .expect("service root retirement")
            }
            CarrierRunExit::Kick => None,
            other => panic!("unexpected exit during root retirement: {other:?}"),
        }
    });
    assert!(
        terminal.is_some(),
        "root must retire through the real boundary"
    );
    assert!(
        lease
            .loaded_ring_owner_control(task)
            .expect("authenticate stopped retired owner")
            .is_none(),
        "retired scheduler record must not authenticate as the signal owner"
    );
}

/// Production KVM maps an interrupted `HostObjectWriteCrossing` back to the
/// native x86 write ordinal inside `ProductionCpuLease::complete_forward`.
/// Here a real connected loopback TCP socket is filled until blocking in the
/// root host task's `FileTable` at fd 3, guest fd 10 is admitted in CPL0
/// `fd_map` as `HostObjectBinding::from_host_fd(3)` so `write(10, ...)` enters
/// `HostObjectWriteCrossing` -> `Cpl0PersistentExecutor::forward_decision` ->
/// `CarrierWaitService` `HostWait`, and a real host `SIGTERM` interrupts the
/// blocked write. Both `SA_RESTART` (restarts write and delivers `'W'`) and
/// non-`SA_RESTART` (surfaces `-EINTR` without delivering `'W'`) must match
/// native Linux on the exact same ELF binary.
#[test]
fn production_host_object_write_crossing_restarts_after_eintr() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::{Duration, Instant};

    if !kvm_pool_fixture::bounded_child::in_bounded_child(
        "production_host_object_write_crossing_restarts_after_eintr",
        Duration::from_secs(30),
    ) {
        return;
    }

    struct NotifyWriter {
        tx: mpsc::Sender<Vec<u8>>,
        captured: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for NotifyWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.captured
                .lock()
                .expect("captured stdout")
                .extend_from_slice(buf);
            let _ = self.tx.send(buf.to_vec());
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct ScratchMem(Vec<u8>);

    impl carrick_guest_mem::GuestMemory for ScratchMem {
        fn read_bytes_raw(
            &self,
            address: u64,
            length: usize,
        ) -> Result<Vec<u8>, carrick_guest_mem::MemoryError> {
            let start = usize::try_from(address)
                .map_err(|_| carrick_guest_mem::MemoryError::OutOfBounds { address, length })?;
            let end = start
                .checked_add(length)
                .ok_or(carrick_guest_mem::MemoryError::OutOfBounds { address, length })?;
            self.0
                .get(start..end)
                .map(<[u8]>::to_vec)
                .ok_or(carrick_guest_mem::MemoryError::OutOfBounds { address, length })
        }

        fn write_bytes_raw(
            &mut self,
            address: u64,
            bytes: &[u8],
        ) -> Result<(), carrick_guest_mem::MemoryError> {
            let length = bytes.len();
            let start = usize::try_from(address)
                .map_err(|_| carrick_guest_mem::MemoryError::OutOfBounds { address, length })?;
            let end = start
                .checked_add(length)
                .ok_or(carrick_guest_mem::MemoryError::OutOfBounds { address, length })?;
            let slice = self
                .0
                .get_mut(start..end)
                .ok_or(carrick_guest_mem::MemoryError::OutOfBounds { address, length })?;
            slice.copy_from_slice(bytes);
            Ok(())
        }
    }

    impl carrick_guest_mem::CurrentMmMemory for ScratchMem {}

    fn wait_for_marker(rx: &mpsc::Receiver<Vec<u8>>, buf: &mut Vec<u8>, needle: &[u8]) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !buf.windows(needle.len()).any(|w| w == needle) {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .unwrap_or_else(|| {
                    panic!(
                        "timed out waiting for {:?}; saw {:?}",
                        String::from_utf8_lossy(needle),
                        String::from_utf8_lossy(buf)
                    )
                });
            let chunk = rx
                .recv_timeout(remaining)
                .unwrap_or_else(|err| panic!("marker channel closed before {:?}: {err}", needle));
            buf.extend_from_slice(&chunk);
        }
    }

    fn set_small_sockbuf(fd: libc::c_int, opt: libc::c_int) {
        let val: libc::c_int = 4096;
        // SAFETY: valid TCP socket fd and properly sized integer option.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                (&raw const val).cast::<libc::c_void>(),
                std::mem::size_of_val(&val) as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "setsockopt({opt}) failed");
    }

    fn run_case(sa_restart: bool) {
        let expected_stdout: &[u8] = if sa_restart {
            b"R\nT\nD\n"
        } else {
            b"R\nT\nE\n"
        };
        let flags: &[&str] = if sa_restart {
            &[]
        } else {
            &["-DNO_SA_RESTART"]
        };
        let elf = kvm_pool_fixture::assemble_fixture("native_host_object_write_restart.c", flags);

        // 1. Native Linux oracle on the exact same ELF binary.
        {
            let listener = TcpListener::bind("127.0.0.1:0").expect("native oracle listener");
            set_small_sockbuf(listener.as_raw_fd(), libc::SO_RCVBUF);
            let addr = listener.local_addr().expect("oracle addr");
            let client = TcpStream::connect(addr).expect("connect native oracle socket");
            set_small_sockbuf(client.as_raw_fd(), libc::SO_SNDBUF);
            let (mut peer, _) = listener.accept().expect("accept native oracle");
            set_small_sockbuf(peer.as_raw_fd(), libc::SO_RCVBUF);

            // Fill client send + peer recv buffers until EAGAIN, then restore blocking.
            client.set_nonblocking(true).expect("set nonblocking");
            let fill = [b'A'; 4096];
            loop {
                match (&client).write(&fill) {
                    Ok(n) if n > 0 => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    other => panic!("unexpected fill result: {other:?}"),
                }
            }
            client.set_nonblocking(false).expect("restore blocking");

            let dir = tempfile::tempdir().expect("oracle tempdir");
            let bin = dir.path().join("guest");
            carrick_test_support::executable::write_executable(&bin, &elf);

            let client_raw = client.as_raw_fd();
            let mut cmd = Command::new(&bin);
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            // SAFETY: dup2(client_raw, 10) is async-signal-safe in pre_exec.
            unsafe {
                cmd.pre_exec(move || {
                    if libc::dup2(client_raw, 10) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut child = cmd.spawn().expect("spawn native oracle");
            drop(client);
            let mut child_stdout = child.stdout.take().expect("oracle stdout");
            let (out_tx, out_rx) = mpsc::channel();
            let reader = std::thread::spawn(move || {
                let mut tmp = [0u8; 64];
                while let Ok(n) = child_stdout.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    let _ = out_tx.send(tmp[..n].to_vec());
                }
            });

            let mut seen = Vec::new();
            wait_for_marker(&out_rx, &mut seen, b"R\n");
            std::thread::sleep(Duration::from_millis(50));
            // SAFETY: delivering real SIGTERM to our spawned native oracle child.
            let rc = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
            assert_eq!(rc, 0, "kill(oracle, SIGTERM)");
            wait_for_marker(&out_rx, &mut seen, b"T\n");

            let mut received = Vec::new();
            if sa_restart {
                peer.read_to_end(&mut received)
                    .expect("drain oracle socket");
            }
            let status = child.wait().expect("wait native oracle");
            reader.join().expect("join oracle stdout reader");
            while let Ok(chunk) = out_rx.try_recv() {
                seen.extend_from_slice(&chunk);
            }
            if !sa_restart {
                peer.read_to_end(&mut received)
                    .expect("drain oracle socket after EINTR");
            }
            assert_eq!(
                status.code(),
                Some(0),
                "native oracle exit (sa_restart={sa_restart}) stdout={:?}",
                String::from_utf8_lossy(&seen)
            );
            assert_eq!(seen, expected_stdout, "native oracle stdout mismatch");
            assert_eq!(
                received.contains(&b'W'),
                sa_restart,
                "native oracle payload presence mismatch (sa_restart={sa_restart})"
            );
        }

        // 2. Production KVM pool (`Cpl0PersistentExecutor` + `CarrierWaitService`
        //    + `signal_pump`) with real host SIGTERM interrupting a real blocked
        //    `HostObjectWriteCrossing`.
        {
            use carrick_kernel::compat::{CompatReporter, SyscallArgs};
            use carrick_kernel::dispatch::{DispatchOutcome, SyscallRequest};

            let listener = TcpListener::bind("127.0.0.1:0").expect("kvm listener");
            set_small_sockbuf(listener.as_raw_fd(), libc::SO_RCVBUF);
            let port = listener.local_addr().expect("kvm listener addr").port();

            let program =
                carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
            let (out_tx, out_rx) = mpsc::channel();
            let captured_stdout = Arc::new(Mutex::new(Vec::new()));
            let stderr_sink = Arc::new(Mutex::new(Vec::<u8>::new()));
            let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
            dispatcher.set_stdio_sink(carrick_kernel::dispatch::StdioSink::Piped {
                stdout: carrick_kernel::dispatch::PipedOutput::memory(Box::new(NotifyWriter {
                    tx: out_tx,
                    captured: Arc::clone(&captured_stdout),
                })),
                stderr: carrick_kernel::dispatch::PipedOutput::memory(Box::new(NotifyWriter {
                    tx: mpsc::channel().0,
                    captured: Arc::clone(&stderr_sink),
                })),
            });

            let admitted_ft = std::cell::Cell::new(0u64);
            let (carrier, root) = kvm_pool_fixture::boot_program_carrier(
                &program,
                kvm_pool_fixture::ROOT_AFFINITY_ANY,
                |carrier| {
                    let binding = carrier.file_region_binding();
                    let tables = carrier.file_tables(binding).expect("stopped file tables");
                    let file_table = tables
                        .fd_map()
                        .iter()
                        .find_map(|slot| {
                            let inc = slot.incarnation.load(Ordering::Acquire);
                            (inc != 0 && inc != carrick_el1_abi::FdMapSlot::CLAIMED)
                                .then(|| slot.file_table.load(Ordering::Relaxed))
                        })
                        .expect("admitted stdio file table");
                    admitted_ft.set(file_table);
                    let handle = carrick_el1_linux::file_table::admit_host_fd(
                        tables.fd_map(),
                        tables.opens(),
                        tables.objects(),
                        file_table,
                        10,
                        3,
                        carrick_el1_abi::DELEGATED_FLAG_WRITABLE,
                    )
                    .expect("admit guest fd 10 -> host socket fd 3");
                    // A host socket binding has no delegated regular-file cache
                    // inode; clear inode_handle so ring write forwards via
                    // HostObjectWriteCrossing instead of writing to cache RAM.
                    tables.opens()[(handle - 1) as usize]
                        .inode_handle
                        .store(0, Ordering::Release);
                },
                &dispatcher,
                None,
            );

            // Open and fill a real loopback TCP socket at host fd 3 inside the
            // root host task's FileTable via production `SyscallDispatcher::dispatch`.
            let reporter = CompatReporter::default();
            let mut scratch = ScratchMem(vec![0u8; 8192]);
            let sock_fd = match dispatcher
                .dispatch(
                    &root,
                    SyscallRequest::new(198, SyscallArgs::new([2, 1, 0, 0, 0, 0])), // socket
                    &mut scratch,
                    &reporter,
                )
                .expect("dispatch socket")
            {
                DispatchOutcome::Returned { value } => value,
                other => panic!("unexpected socket outcome: {other:?}"),
            };
            assert_eq!(sock_fd, 3, "host socket must land at fd 3");

            // Mirror fd 10 into the root's published IPC descriptor namespace
            // (`IpcBacking::Host`) so ring IPC lookup forwards fd 10 to the
            // delegated `HostObjectWriteCrossing` (which targets host fd 3).
            match dispatcher
                .dispatch(
                    &root,
                    SyscallRequest::new(24, SyscallArgs::new([3, 10, 0, 0, 0, 0])), // dup3
                    &mut scratch,
                    &reporter,
                )
                .expect("dispatch dup3(3, 10, 0)")
            {
                DispatchOutcome::Returned { value: 10 } => {}
                other => panic!("unexpected dup3 outcome: {other:?}"),
            }

            // SO_SNDBUF = 4096, TCP_NODELAY = 1
            scratch.0[0..4].copy_from_slice(&4096i32.to_ne_bytes());
            let _ = dispatcher
                .dispatch(
                    &root,
                    SyscallRequest::new(208, SyscallArgs::new([3, 1, 7, 0, 4, 0])), // setsockopt SO_SNDBUF
                    &mut scratch,
                    &reporter,
                )
                .expect("dispatch setsockopt");
            scratch.0[0..4].copy_from_slice(&1i32.to_ne_bytes());
            let _ = dispatcher
                .dispatch(
                    &root,
                    SyscallRequest::new(208, SyscallArgs::new([3, 6, 1, 0, 4, 0])), // setsockopt TCP_NODELAY
                    &mut scratch,
                    &reporter,
                )
                .expect("dispatch setsockopt TCP_NODELAY");

            // sockaddr_in for 127.0.0.1:port at offset 16
            let mut sa = [0u8; 16];
            sa[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
            sa[2..4].copy_from_slice(&port.to_be_bytes());
            sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
            scratch.0[16..32].copy_from_slice(&sa);
            match dispatcher
                .dispatch(
                    &root,
                    SyscallRequest::new(203, SyscallArgs::new([3, 16, 16, 0, 0, 0])), // connect
                    &mut scratch,
                    &reporter,
                )
                .expect("dispatch connect")
            {
                DispatchOutcome::Returned { value: 0 } | DispatchOutcome::WaitOnFds { .. } => {}
                other => panic!("unexpected connect outcome: {other:?}"),
            }

            let (mut peer, _) = listener.accept().expect("accept kvm guest socket");
            set_small_sockbuf(peer.as_raw_fd(), libc::SO_RCVBUF);
            let _ = peer.set_nodelay(true);

            // Set O_NONBLOCK, fill until EAGAIN, then clear O_NONBLOCK.
            match dispatcher
                .dispatch(
                    &root,
                    SyscallRequest::new(25, SyscallArgs::new([3, 4, 0x800, 0, 0, 0])), // fcntl F_SETFL
                    &mut scratch,
                    &reporter,
                )
                .expect("dispatch fcntl O_NONBLOCK")
            {
                DispatchOutcome::Returned { value: 0 } => {}
                other => panic!("unexpected fcntl O_NONBLOCK outcome: {other:?}"),
            }
            scratch.0[4096..8192].fill(b'A');
            for round in 0..3 {
                if round > 0 {
                    std::thread::sleep(Duration::from_millis(60));
                }
                for chunk in [4096u64, 64, 1] {
                    loop {
                        match dispatcher
                            .dispatch(
                                &root,
                                SyscallRequest::new(
                                    64,
                                    SyscallArgs::new([3, 4096, chunk, 0, 0, 0]),
                                ), // write
                                &mut scratch,
                                &reporter,
                            )
                            .expect("dispatch fill write")
                        {
                            DispatchOutcome::Returned { value } if value > 0 => continue,
                            DispatchOutcome::Errno { errno }
                                if errno == carrick_abi::LINUX_EAGAIN =>
                            {
                                break;
                            }
                            other => panic!("unexpected fill write outcome: {other:?}"),
                        }
                    }
                }
            }
            match dispatcher
                .dispatch(
                    &root,
                    SyscallRequest::new(25, SyscallArgs::new([3, 4, 0, 0, 0, 0])), // fcntl clear O_NONBLOCK
                    &mut scratch,
                    &reporter,
                )
                .expect("dispatch fcntl blocking")
            {
                DispatchOutcome::Returned { value: 0 } => {}
                other => panic!("unexpected fcntl blocking outcome: {other:?}"),
            }

            let expected_ft = root.resources().files().id().raw();
            assert_eq!(
                admitted_ft.get(),
                expected_ft,
                "admitted file_table must match root"
            );
            let post_fill = dispatcher
                .dispatch(
                    &root,
                    SyscallRequest::new(64, SyscallArgs::new([3, 4096, 4096, 0, 0, 0])),
                    &mut scratch,
                    &reporter,
                )
                .expect("dispatch blocking write probe");
            assert!(
                matches!(post_fill, DispatchOutcome::WaitOnFds { .. }),
                "blocking write on fd 3 must yield WaitOnFds, got {post_fill:?} (file_table={expected_ft})"
            );

            std::thread::scope(|scope| {
                let kvm_handle = scope.spawn(move || {
                    carrick_runtime::prepare::try_run_prepared_cpl0_pool(
                        carrier, root, dispatcher, 2048,
                    )
                    .expect("production KVM host-object write run")
                });

                let mut seen = Vec::new();
                wait_for_marker(&out_rx, &mut seen, b"R\n");
                std::thread::sleep(Duration::from_millis(50));
                if kvm_handle.is_finished() {
                    let outcome = kvm_handle.join().expect("join early kvm pool thread");
                    panic!(
                        "KVM guest exited BEFORE SIGTERM (sa_restart={sa_restart}): exit_code={} stdout={:?} stderr={:?}",
                        outcome.run.exit_code,
                        String::from_utf8_lossy(&captured_stdout.lock().unwrap()),
                        String::from_utf8_lossy(&stderr_sink.lock().unwrap()),
                    );
                }
                // Deliver a real host SIGTERM to this isolated child process;
                // `signal_pump` routes it through `pool.host_signal_wake()` to
                // `CarrierWaitService` and the blocked `HostObjectWriteCrossing`.
                // SAFETY: bounded child has installed `signal_pump` for SIGTERM.
                let rc = unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
                assert_eq!(rc, 0, "kill(self, SIGTERM)");
                wait_for_marker(&out_rx, &mut seen, b"T\n");

                let mut received = Vec::new();
                peer.set_read_timeout(Some(Duration::from_millis(200)))
                    .expect("set peer read timeout");
                if sa_restart {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let mut tmp = [0u8; 4096];
                    while !received.contains(&b'W') && Instant::now() < deadline {
                        match peer.read(&mut tmp) {
                            Ok(0) => break,
                            Ok(n) => received.extend_from_slice(&tmp[..n]),
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                                ) =>
                            {
                                if kvm_handle.is_finished() {
                                    break;
                                }
                            }
                            Err(e) => panic!("drain kvm socket: {e}"),
                        }
                    }
                }
                let outcome = kvm_handle.join().expect("join kvm pool thread");
                if !sa_restart {
                    let mut tmp = [0u8; 4096];
                    loop {
                        match peer.read(&mut tmp) {
                            Ok(0) => break,
                            Ok(n) => received.extend_from_slice(&tmp[..n]),
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                                ) =>
                            {
                                break;
                            }
                            Err(e) => panic!("drain kvm socket after EINTR: {e}"),
                        }
                    }
                }
                let stdout = captured_stdout.lock().expect("captured stdout").clone();
                assert_eq!(
                    outcome.run.exit_code,
                    0,
                    "KVM exit_code mismatch (sa_restart={sa_restart}) stdout={:?}",
                    String::from_utf8_lossy(&stdout)
                );
                assert_eq!(
                    stdout, expected_stdout,
                    "KVM stdout must match native Linux (sa_restart={sa_restart})"
                );
                assert_eq!(
                    received.contains(&b'W'),
                    sa_restart,
                    "KVM payload delivery must match native Linux (sa_restart={sa_restart})"
                );
            });
        }
    }

    run_case(true);
    run_case(false);
}

fn image() -> PathBuf {
    PathBuf::from(env!("CARRICK_X86_CPL0_FIXTURE_IMAGE"))
}

#[test]
fn production_initial_image_spans_more_than_one_edit_table_budget() {
    // Sixteen MiB of zero BSS needs more than eight lower-level tables
    // once the independently placed bootstrap stack is included.
    let mut elf = tiny_elf();
    elf[104..112].copy_from_slice(&(16_u64 * 1024 * 1024).to_le_bytes());
    let outcome = run_pool_fixture(&elf, 32);
    assert_eq!(outcome.run.exit_code, 7);
    assert!(outcome.run.stdout.is_empty());
    assert!(outcome.run.stderr.is_empty());
}

fn tiny_elf() -> Vec<u8> {
    let mut bytes = vec![0; 0xc0];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4..7].copy_from_slice(&[2, 1, 1]);
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    bytes[18..20].copy_from_slice(&ELF_X86_64_MACHINE.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[24..32].copy_from_slice(&0x0040_00b0_u64.to_le_bytes());
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    bytes[68..72].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
    bytes[80..88].copy_from_slice(&ELF_LOAD_VA.to_le_bytes());
    bytes[96..104].copy_from_slice(&0xc0u64.to_le_bytes());
    bytes[104..112].copy_from_slice(&0x1000u64.to_le_bytes());
    bytes[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
    // mov eax,231; mov edi,7; syscall; ud2. No libc or host ELF loader.
    bytes[0xb0..0xbe].copy_from_slice(&[
        0xb8,
        X86_SYS_EXIT_GROUP,
        0,
        0,
        0,
        0xbf,
        7,
        0,
        0,
        0,
        0x0f,
        0x05,
        0x0f,
        0x0b,
    ]);
    bytes
}

fn write_then_exit_elf(pointer: u64, count: u32) -> Vec<u8> {
    let mut bytes = tiny_elf();
    let mut code = vec![0xb8, X86_SYS_WRITE, 0, 0, 0, 0xbf, 1, 0, 0, 0];
    code.extend_from_slice(&[0x48, 0xbe]); // movabs rsi, pointer
    code.extend_from_slice(&pointer.to_le_bytes());
    code.push(0xba); // mov edx, count
    code.extend_from_slice(&count.to_le_bytes());
    code.extend_from_slice(&[0x0f, 0x05, 0x89, 0xc7]); // syscall; mov edi, eax
    code.extend_from_slice(&[0xb8, X86_SYS_EXIT_GROUP, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b]);
    let end = 0xb0 + code.len();
    bytes.resize(end, 0);
    bytes[96..104].copy_from_slice(&(end as u64).to_le_bytes());
    bytes[0xb0..end].copy_from_slice(&code);
    bytes
}

#[test]
fn initial_write_returns_prefix_or_efault_without_aborting_carrier() {
    for (pointer, count, expected_exit, expected_bytes) in [
        (0x400ff0, 0x10_0001, 16, 16),
        (0x7_0000, 32, 242, 0), // -EFAULT = -14, low exit byte 242
    ] {
        let elf = write_then_exit_elf(pointer, count);
        let outcome = run_pool_fixture(&elf, 8);
        assert_eq!(outcome.run.exit_code, expected_exit);
        assert_eq!(outcome.run.stdout.len(), expected_bytes);
    }
}

#[test]
fn explicit_initial_process_kick_preempts_and_resumes_under_pool() {
    let elf = tiny_elf();
    let outcome = run_pool_fixture_with(&elf, 8, |carrier| {
        carrier
            .fixture_cancel_next_run(0)
            .expect("cancel stopped vCPU");
    });
    assert_eq!(outcome.run.exit_code, 7);
}

#[test]
fn shared_guest_owner_loads_static_elf_and_exits_seven() {
    let elf = tiny_elf();
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let plan = prepare_x86_elf(&program).expect("shared ELF parser");
    assert_eq!(
        (plan.entry, plan.phdr, plan.phent, plan.phnum),
        (0x4000b0, 0x400040, 56, 1)
    );
    assert_eq!(plan.regions.len(), 1);
    assert!(plan.regions[0].perms.execute && !plan.regions[0].perms.write);
    let mut program = vec![0x48, 0xbf]; // mov rdi, staged ELF pointer
    program.extend_from_slice(&0x10100u64.to_le_bytes());
    program.extend_from_slice(&[0x48, 0xbe]); // mov rsi, ELF length
    program.extend_from_slice(&(elf.len() as u64).to_le_bytes());
    program.extend_from_slice(&[0x48, 0xb8]); // mov rax, owner request
    program.extend_from_slice(&OBSERVE_INITIAL_MM.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    program.resize(0x100, 0x90);
    program.extend_from_slice(&elf);
    let mut carrier = Cpl0Carrier::boot(physical_inventory(), &image(), [&program, &program])
        .expect("real KVM image");
    let observed = carrier.observe(0).expect("static ELF exit");
    assert_eq!(observed.result, 7);
    assert_eq!(observed.semantic_host_exits, 0);
}

#[test]
fn production_static_pie_loads_at_its_high_base_and_exits_seven() {
    let mut elf = tiny_elf();
    elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN without PT_INTERP
    elf[24..32].copy_from_slice(&0xb0u64.to_le_bytes());
    elf[80..88].copy_from_slice(&0u64.to_le_bytes());
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let plan = prepare_x86_elf(&program).expect("static PIE parser");
    assert_eq!(plan.entry, carrick_mem::elf::LINUX_PIE_DEFAULT_BASE + 0xb0);
    let outcome = run_pool_fixture(&elf, 8);
    assert_eq!(outcome.run.exit_code, 7);
}

#[test]
fn production_enters_pt_interp_instead_of_executable_entry() {
    let mut elf = tiny_elf();
    elf.resize(0x200, 0);
    elf.copy_within(64..120, 120);
    elf[64..120].fill(0);
    elf[64..68].copy_from_slice(&3u32.to_le_bytes());
    elf[72..80].copy_from_slice(&0x180u64.to_le_bytes());
    let path = b"/lib/ld-test.so\0";
    elf[96..104].copy_from_slice(&(path.len() as u64).to_le_bytes());
    elf[0x180..0x180 + path.len()].copy_from_slice(path);
    elf[56..58].copy_from_slice(&2u16.to_le_bytes());
    elf[24..32].copy_from_slice(&0x400100u64.to_le_bytes());
    elf[152..160].copy_from_slice(&0x200u64.to_le_bytes());
    elf[0x100..0x102].copy_from_slice(&[0x0f, 0x0b]); // Main must not enter ud2.

    let mut interpreter = tiny_elf();
    interpreter[16..18].copy_from_slice(&3u16.to_le_bytes());
    interpreter[24..32].copy_from_slice(&0xb0u64.to_le_bytes());
    interpreter[80..88].copy_from_slice(&0u64.to_le_bytes());
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|requested| {
        assert_eq!(requested, "/lib/ld-test.so");
        Some(interpreter.clone())
    })
    .expect("shared ELF loader");
    let outcome = kvm_pool_fixture::try_run_program_with(&program, 8, |_| {})
        .expect("PT_INTERP production entry");
    assert_eq!(outcome.run.exit_code, 7);
}

#[test]
fn production_bootstrap_stack_prefix_accepts_user_writes() {
    let mut elf = tiny_elf();
    let exit = elf[0xb0..0xbe].to_vec();
    elf.resize(0x100, 0);
    elf[96..104].copy_from_slice(&0x100u64.to_le_bytes());
    // sub rsp,8192; mov qword [rsp],0x5a; exit_group(7).
    let mut code = vec![
        0x48, 0x81, 0xec, 0, 0x20, 0, 0, 0x48, 0xc7, 0x04, 0x24, 0x5a, 0, 0, 0,
    ];
    code.extend_from_slice(&exit);
    elf[0xb0..0xb0 + code.len()].copy_from_slice(&code);
    assert_eq!(run_pool_fixture(&elf, 8).run.exit_code, 7);
}

#[test]
fn production_extent_cannot_alias_kernel_metadata() {
    use carrick_el1_abi::{EL1_DYNAMIC_METADATA_SIZE, X86_CPL0_DYNAMIC_METADATA_BASE};

    let extent_bytes = 192 * 1024 * 1024 + 4096;
    let mut carrier = Cpl0Carrier::boot_production(physical_inventory(), extent_bytes, None)
        .expect("production KVM image");
    let elf = tiny_elf();
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let image = prepare_x86_elf(&program).expect("static ELF");
    carrier
        .load_guest_mm(&image, &[], &[], InitialReservationLimits::UNLIMITED)
        .expect("shared MM owner");

    let extent_va = carrick_core_abi::X86_CPL0_INITIAL_EXTENT_VA;
    let extent_end = extent_va + extent_bytes as u64;
    let metadata_end = X86_CPL0_DYNAMIC_METADATA_BASE + EL1_DYNAMIC_METADATA_SIZE;
    assert!(
        extent_end <= X86_CPL0_DYNAMIC_METADATA_BASE || extent_va >= metadata_end,
        "initial extent aliases the dynamic metadata aperture"
    );
}

#[test]
fn production_boot_binds_both_kvm_local_apics() {
    let carrier = Cpl0Carrier::boot_production(physical_inventory(), 0x20_000, None)
        .expect("production KVM boot");
    assert!(
        carrier
            .bootstrap_lapic_mapped()
            .expect("bootstrap LAPIC table walk"),
        "production CPL0 needs a writable supervisor mapping to xAPIC MMIO"
    );
    for slot in 0..2 {
        let version = carrier
            .lapic_register(slot, 0x30)
            .expect("production vCPU needs a live local APIC");
        assert_ne!(version & 0xff, 0, "missing LAPIC version on slot {slot}");
    }
}

#[test]
fn production_irq_entry_retains_each_native_vector_from_live_user_mode() {
    for (vector, bit) in [(0xe0, 1), (0xe1, 2), (0xe2, 4), (0xe3, 8)] {
        let elf = tiny_elf();
        let outcome = run_pool_fixture_with(&elf, 8, |carrier| {
            carrier
                .fixture_inject_irq(0, vector)
                .expect("native IRQ edge into stopped vCPU");
        });
        assert_eq!(outcome.run.exit_code, 7, "vector {vector:#x}");
        assert_eq!(
            outcome.physical.fixture_pending_irqs(0).unwrap() & bit,
            bit,
            "vector {vector:#x}"
        );
    }
}

#[test]
fn production_initial_mm_admits_one_shared_reservation_root() {
    let elf = tiny_elf();
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let plan = prepare_x86_elf(&program).expect("static ELF plan");
    let argv = vec!["/tiny".to_owned()];
    let extent =
        Cpl0Carrier::initial_extent_bytes_for(&plan, &argv, &[]).expect("typed initial extent");
    let mut carrier = Cpl0Carrier::boot_production(physical_inventory(), extent, None)
        .expect("production CPL0 image");
    carrier
        .load_guest_mm(&plan, &argv, &[], InitialReservationLimits::UNLIMITED)
        .expect("guest initial MM publication");
    let mappings = carrier.initial_reservation_census().expect("fork census");
    assert_eq!(
        mappings.len(),
        plan.regions.len() + 4,
        "fork must inherit every ELF region, the vvar and vDSO regions, the built stack top and the stack's growable rest"
    );
    {
        use carrick_mem::vdso::{
            LINUX_VDSO_BASE, LINUX_VDSO_SIZE, LINUX_VVAR_BASE, LINUX_VVAR_SIZE,
        };
        let write = carrick_el1_abi::ReservationProtection::WRITE;
        for (name, base, size) in [
            ("vvar", LINUX_VVAR_BASE, LINUX_VVAR_SIZE),
            ("vDSO", LINUX_VDSO_BASE, LINUX_VDSO_SIZE),
        ] {
            let mapping = mappings
                .iter()
                .find(|mapping| mapping.range.start() == base)
                .unwrap_or_else(|| panic!("the carrier maps the {name} region at load"));
            assert_eq!(mapping.range.end(), base + size, "{name} extent");
            assert!(
                !mapping.protection.permits(write),
                "{name} is read-only to the guest"
            );
        }
    }
    let stack_top = carrick_vmm_kvm::cpl0_boot::INITIAL_STACK_TOP;
    assert!(mappings.iter().any(|mapping| {
        mapping.range.start() == stack_top - carrick_vmm_kvm::cpl0_boot::INITIAL_STACK_RESERVATION
            && mapping.range.end() == stack_top - carrick_vmm_kvm::cpl0_boot::INITIAL_STACK_SIZE
    }));
    for region in &plan.regions {
        assert!(
            mappings
                .iter()
                .any(|mapping| mapping.range.start() == region.start
                    && mapping.range.end() == region.end)
        );
    }
    assert!(mappings.iter().any(|mapping| {
        mapping.range.len() >= 4096
            && mapping
                .protection
                .permits(carrick_el1_abi::ReservationProtection::WRITE)
    }));
    assert!(carrier.initial_reservation_admitted());
    assert!(carrier.initial_inventory_custody());
    assert!(
        carrier.initial_thread_custody(),
        "initial x86 task must own one typed scheduler record"
    );
}

#[test]
fn production_user_page_fault_terminates_with_sigsegv_in_ring() {
    let elf = production_fault_elf();
    let outcome = run_pool_fixture(&elf, 32);
    assert!(outcome.fault_record.is_none(), "SIGSEGV stays in-ring");
    let exits = outcome.run.traps;
    assert_eq!(outcome.run.terminating_signal, Some(libc::SIGSEGV));
    assert_eq!(
        outcome.physical.user_fault_state(0).expect("fault custody"),
        (1, 0xdead000, 6, 0x4000b0 + 26, 0)
    );
    assert_eq!(exits, 2);
}

/// #1714: the run root's stack grows below the 64 KiB the carrier built, up
/// to Linux's default `RLIMIT_STACK`, as Linux grows the stack VMA. Before,
/// the first touch below the built stack was a SIGSEGV: CPython's compiler
/// died there compiling its startup modules.
#[test]
fn production_initial_stack_grows_below_the_built_pages() {
    let elf = native_exit_fixture("native_stack_growth.S");
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 64, ROOT_AFFINITY_LOADED)
        .expect("stack growth run");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "1 MiB of stack below the entry pointer: {:?}",
        outcome.run
    );
}

/// #2716: a kernel copy-out resolves a fork parent's copy-on-write with a
/// host grant (`prepare_user_write`), and the parent's next user-mode store
/// to another inherited page needs a grant of its own. The copy-out's
/// preparation path never rang its settlement crossing, so the host still
/// held that CPU's grant as pending and read the user fault's supply request
/// as the missing settlement: it supplied nothing, the rerun found the pool
/// empty, and the carrier refused the fault (`reason 9`, glibc's first
/// `printf` after a `read`). Two live processes: the child is blocked on a
/// pipe while the parent copies and stores, and checks its own pages after.
#[test]
fn production_fork_parent_stores_after_a_kernel_copy_on_write() {
    let elf = native_exit_fixture("native_fork_parent_copyout_then_store.S");
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o755);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .output()
        .expect("run native oracle");
    assert_eq!(
        native.status.code(),
        Some(0),
        "native Linux oracle: {:?}",
        native.status
    );
    // The loaded CPU runs the parent through the fork, the copy-out and the
    // store, so one CPU's grant custody sees all three.
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 256, ROOT_AFFINITY_LOADED)
        .expect("fork parent copy-out then store run");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "first step that differs from Linux (see native_fork_parent_copyout_then_store.S): {:?}",
        outcome.run
    );
}

/// #3061 PR 1a: a copy-on-write supply's own exclusion of its MM can meet
/// the MM's editor held. That is "not now": nothing is supplied, the member
/// withdraws its selection and parks on the editor's release (the wait it
/// sampled before the crossing, #3100), and the rerun's supply is published
/// for the same demand. It never re-rings the carrier while that editor is
/// held.
///
/// The host seam holds a real in-ring edit across `probes` consecutive
/// supply probes of exactly one demand (two refusals in a row: the rerun
/// after the first park meets the editor held again): the `nth` supply of one MM, here the single-threaded
/// parent's, so no sibling can supply its page (the forked child is another
/// MM and touches nothing before the parent's stores are done). The seam
/// stays armed until it holds the editor, and records the demand (MM, page,
/// member). The row asserts, for that exact demand: `probes` holds, its own supply
/// published after it, and no carrier work its member rang while it stayed
/// unsupplied (a bare re-ring instead of the editor-release wait).
/// Run in a child process: the seam is process-global.
fn cow_supply_waits_out_a_held_editor(test: &str, nth: u64, probes: u64) {
    use carrick_x86_cpl0_host::cpl0_boot::anonymous_owner::{
        EditorHoldSite, editor_holds_for_test, held_cow_demand_for_test,
        hold_editor_at_nth_cow_supply_for_test,
    };
    const CHILD: &str = "CARRICK_3061_COW_EDITOR_CHILD";
    const FIXTURE: &str = "native_fork_parent_copyout_then_store.S";
    if std::env::var_os(CHILD).is_some() {
        let elf = native_exit_fixture(FIXTURE);
        hold_editor_at_nth_cow_supply_for_test(nth, probes);
        let outcome = try_run_pool_fixture_with_root_affinity(&elf, 256, ROOT_AFFINITY_ANY)
            .expect("COW supply beside a held editor run");
        let (supplied, rerung) = held_cow_demand_for_test();
        assert_eq!(
            editor_holds_for_test(EditorHoldSite::CowSupply),
            probes,
            "the seam held the demand's editor a different number of times than armed"
        );
        assert_eq!(
            rerung, 0,
            "the held demand's member re-rang carrier work {rerung} time(s) while the \
             editor was held, instead of parking on the editor's release"
        );
        assert_eq!(
            supplied, 1,
            "the held demand itself was supplied {supplied} time(s) after its editor's release"
        );
        assert_eq!(
            (outcome.run.exit_code, outcome.run.terminating_signal),
            (0, None),
            "COW supply beside a held editor (see {FIXTURE}): {:?}",
            outcome.run
        );
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .output()
        .expect("COW editor child");
    assert!(
        output.status.success(),
        "child failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The held demand is the parent's first supply after the fork: its
/// user-mode store to page C, refused twice.
#[test]
fn production_fork_cow_store_waits_out_a_held_editor_then_is_supplied() {
    cow_supply_waits_out_a_held_editor(
        "production_fork_cow_store_waits_out_a_held_editor_then_is_supplied",
        1,
        2,
    );
}

/// The held demand is the parent's second supply after the fork: the
/// kernel's `read(2)` copy into page A, refused twice, so the copy parks on
/// the editor's release twice.
#[test]
fn production_fork_kernel_copy_waits_out_a_held_editor_then_is_supplied() {
    cow_supply_waits_out_a_held_editor(
        "production_fork_kernel_copy_waits_out_a_held_editor_then_is_supplied",
        2,
        2,
    );
}

/// The kernel copy's demand refused once: one park, then the rerun
/// supplies it.
#[test]
fn production_fork_kernel_copy_waits_out_one_held_probe() {
    cow_supply_waits_out_a_held_editor(
        "production_fork_kernel_copy_waits_out_one_held_probe",
        2,
        1,
    );
}

/// #3040: a native fork child's two live threads `read(2)` into one
/// copy-on-write page at once, so the kernel's copy is the page's first write
/// in the child, and the user-copy supply (`supply_cow_selection` on the
/// lane's leased selection) serves the fork child's own COW stock while its
/// sibling contends for the same page. Both reads land, the rest of the
/// child's page is the parent's, and the parent's page is unchanged. x86's
/// synchronous supply served fork children before the lease, so this is the
/// production-entry non-regression row; the ARM half is #3042.
#[test]
fn production_fork_child_threads_read_into_one_copy_on_write_page() {
    let elf = native_exit_fixture("native_fork_child_threads_read_cow.S");
    assert_eq!(
        native_oracle_status(&elf),
        Some(7),
        "native Linux oracle (see native_fork_child_threads_read_cow.S)"
    );
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 4096, ROOT_AFFINITY_ANY)
        .expect("fork child threads read into one COW page run");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (7, None),
        "first step that differs from Linux (see native_fork_child_threads_read_cow.S): {:?}",
        outcome.run
    );
}

/// #2749: a copy-on-write replacement grant is the MM's, in its pool: any
/// member of the MM may claim one that is ready. The x86 host kept each
/// supplied grant as pending on the CPU that asked for it, for that CPU's
/// page, so a sibling that claimed it and rang its settlement from the other
/// CPU found nothing pending there and no selection, and the carrier died
/// with `owner fault selection absent`. Two live threads and two live
/// processes: the worker is held between its supply and its resolution while
/// the leader stores to another copy-on-write page.
#[test]
fn production_sibling_claims_a_cow_grant_another_cpu_asked_for() {
    let elf = native_exit_fixture("native_cow_supply_claimed_by_sibling.S");
    let outcome = kvm_pool_fixture::try_run_instrumented_pool_fixture(&elf, 4096)
        .map_err(|failure| failure.error)
        .expect("sibling claim of a held COW supply run");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (7, None),
        "see native_cow_supply_claimed_by_sibling.S for the failed step: {:?}",
        outcome.run
    );
}

/// #2716 (review P0), #2749: a sibling's kernel copy sees the MM's COW
/// completion and rings its settlement from a CPU that asked the host for
/// nothing. While the host held each supplied grant as pending on the CPU
/// that asked for it, that crossing found nothing pending and no selection,
/// and the carrier died with `owner fault selection absent`. The grant and
/// its completion are the MM's: the sibling's crossing settles it, and the
/// worker's own later crossing finds nothing left. Two live threads and two
/// live processes: the worker is held between its COW completion and its
/// settlement while the leader `read(2)`s into another copy-on-write page,
/// whose preparation selects before the leader's CPU has asked the host for
/// anything.
#[test]
fn production_sibling_copy_leaves_another_cpus_cow_settlement_alone() {
    let elf = native_exit_fixture("native_cow_sibling_copy_settle.S");
    let outcome = kvm_pool_fixture::try_run_instrumented_pool_fixture(&elf, 4096)
        .map_err(|failure| failure.error)
        .expect("sibling copy during a held COW settlement run");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (7, None),
        "see native_cow_sibling_copy_settle.S for the failed step: {:?}",
        outcome.run
    );
}

/// #2947 (review P0): a native fork whose parent has a guest COW completion
/// the carrier has not settled waits for that settlement through the
/// production path, end to end: the fork refuses "not now" and rings the
/// settlement crossing; the carrier meets the parent's editor held and
/// settles nothing; the fork parks on the editor's release through the
/// shared native service; the release wakes it; its rerun rings the crossing
/// again, the carrier settles, and the fork completes and is reaped. The
/// fixture image holds a sibling's COW before its own settlement crossing
/// and holds the parent's real editor across the fork's first crossing,
/// released through the editor's own release once the fork has parked.
#[test]
fn production_fork_parks_on_a_held_parent_editor_and_forks_once_the_carrier_settles() {
    // The guest orders every step on events and its hold has no time bound,
    // so a regression parks the run forever. The production pool waits on
    // its completion without a deadline; this reporting bound turns that
    // hang into a failure with the step named. It changes no ordering.
    const REPORT_HANG_AFTER: std::time::Duration = std::time::Duration::from_secs(300);
    let elf = native_exit_fixture("native_fork_cow_settle_editor_wait.S");
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("fork-cow-settle-editor-wait".into())
        .spawn(move || {
            let _ = done_tx.send(
                kvm_pool_fixture::try_run_instrumented_pool_fixture(&elf, 4096)
                    .map_err(|failure| failure.error),
            );
        })
        .expect("spawn the fixture run");
    let outcome = match done_rx.recv_timeout(REPORT_HANG_AFTER) {
        Ok(run) => run.expect("fork beside an unsettled parent COW completion run"),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!(
            "the fork beside a held parent editor never finished in {REPORT_HANG_AFTER:?}: \
             it did not park on the editor's release, or the release never woke it \
             (see native_fork_cow_settle_editor_wait.S)"
        ),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            panic!("the fixture run panicked before reporting an outcome")
        }
    };
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (7, None),
        "see native_fork_cow_settle_editor_wait.S for the failed step: {:?}",
        outcome.run
    );
}

/// #3082 (pre-review P0-1): a kernel copy into user memory that meets its
/// MM's editor held at the COW settlement crossing parks on that editor's
/// release through the shared native service, and the release wakes it:
/// the shared user-write protocol observes the editor before the crossing
/// and answers the venue's `EditorHeld` with that wait, where it reran a
/// bare `Busy` as carrier work and spun while the holder kept the editor.
/// The leader's `read(2)` into a copy-on-write page returns its eight bytes
/// and leaves the page's other bytes alone. Two live processes and two live
/// threads, ordered on the fixture image's holds: a sibling's COW is held
/// before its settlement crossing, and the MM's real editor is held across
/// the copy's first crossing and released only once the reader has parked.
#[test]
fn production_copyout_parks_on_a_held_editor_and_completes_once_the_carrier_settles() {
    // The guest orders every step on events and its holds have no time
    // bound, so a regression spins or parks the run forever. This reporting
    // bound turns that hang into a failure with the step named. It changes
    // no ordering.
    const REPORT_HANG_AFTER: std::time::Duration = std::time::Duration::from_secs(300);
    let elf = native_exit_fixture("native_copy_cow_settle_editor_wait.S");
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("copy-cow-settle-editor-wait".into())
        .spawn(move || {
            let _ = done_tx.send(
                kvm_pool_fixture::try_run_instrumented_pool_fixture(&elf, 4096)
                    .map_err(|failure| failure.error),
            );
        })
        .expect("spawn the fixture run");
    let outcome = match done_rx.recv_timeout(REPORT_HANG_AFTER) {
        Ok(run) => run.expect("copy-out beside a held MM editor run"),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!(
            "the copy-out beside a held MM editor never finished in {REPORT_HANG_AFTER:?}: \
             it did not park on the editor's release, or the release never woke it \
             (see native_copy_cow_settle_editor_wait.S)"
        ),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            panic!("the fixture run panicked before reporting an outcome")
        }
    };
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (7, None),
        "see native_copy_cow_settle_editor_wait.S for the failed step: {:?}",
        outcome.run
    );
}

/// #2923: a sibling's copy-on-write that the carrier supplied before a fork
/// selected its parent's frames resolves only after that fork commits. The
/// fork selects the frame the sibling's leaf names, publishes the parent
/// fork-pending, and the carrier then checks each inherited frame against
/// the parent's live leaf. A sibling that repointed the leaf in between
/// (its grant was ready in the pool, so it needed no selection that a
/// pending fork refuses) killed the carrier with `selected source does not
/// name retained storage`. Now the sibling's MM-editor admission sees the
/// pending publication, waits on its release, and resolves after the
/// commit: two live processes and two live threads, ordered on the fixture
/// image's holds, and each child reads the value from before the write.
#[test]
fn production_sibling_cow_waits_out_a_fork_published_after_its_supply() {
    // The guest orders every step on events and the holds have no time
    // bound, so a regression can park the run forever. This reporting
    // bound turns that hang into a failure with the step named. It changes
    // no ordering.
    const REPORT_HANG_AFTER: std::time::Duration = std::time::Duration::from_secs(300);
    let elf = native_exit_fixture("native_fork_pending_cow_supply_repoint.S");
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("fork-pending-cow-supply-repoint".into())
        .spawn(move || {
            let _ = done_tx.send(
                kvm_pool_fixture::try_run_instrumented_pool_fixture(&elf, 4096)
                    .map_err(|failure| failure.error),
            );
        })
        .expect("spawn the fixture run");
    let outcome = match done_rx.recv_timeout(REPORT_HANG_AFTER) {
        Ok(run) => run.expect("sibling COW supplied before a pending fork run"),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!(
            "the sibling COW beside a held fork never finished in {REPORT_HANG_AFTER:?}: \
             it did not park on the fork's release, or the release never woke it \
             (see native_fork_pending_cow_supply_repoint.S)"
        ),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            panic!("the fixture run panicked before reporting an outcome")
        }
    };
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (7, None),
        "see native_fork_pending_cow_supply_repoint.S for the failed step: {:?}",
        outcome.run
    );
}

/// #2217: a brk shrink retires its resident pages as an owed return. Before
/// #1482 nothing on x86 settled it, so regrowing the break over those pages
/// was refused `Busy`, forwarded and answered ENOSYS; glibc stored that errno
/// as its break and the next allocation faulted (CPython's compiler exited
/// 139). The regrowth now rings the owed-return settlement doorbell, which
/// settles the shrink's return, and is then served in the ring.
#[test]
fn production_brk_regrows_over_its_released_pages() {
    let elf = native_exit_fixture("native_brk_regrow.S");
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o755);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .output()
        .expect("run native oracle");
    assert_eq!(
        native.status.code(),
        Some(0),
        "native Linux oracle: {:?}",
        native.status
    );
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 64, ROOT_AFFINITY_LOADED)
        .expect("brk regrow run");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "first step that differs from Linux (see native_brk_regrow.S): {:?}",
        outcome.run
    );
    // One shrink, one regrowth over it: exactly one settlement doorbell.
    let families = outcome
        .run
        .report
        .execution_witness
        .as_ref()
        .expect("execution witness")
        .physical_crossing_families
        .iter()
        .map(|row| (row.family.as_str(), row.count))
        .collect::<Vec<_>>();
    assert!(
        families.contains(&("return_settlement", 1)),
        "settlement doorbells: {families:?}"
    );
}

/// Run `elf` natively: the Linux oracle for a fixture's exit status.
fn native_oracle_status(elf: &[u8]) -> Option<i32> {
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, elf, 0o755);
    std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .output()
        .expect("run native oracle")
        .status
        .code()
}

/// #2668 (R1): a fork arms the parent's writable-and-executable private page
/// copy-on-write, and the parent's next store to it must resolve that copy.
/// The shared COW policy declined every executable armed leaf on the user
/// fault path (`CowDecline::Executable`), which had no executable publication
/// step; on x86 the fault then had no owner and the carrier refused it
/// (`kernel fault policy refused`), on ARM the host refused the fault service
/// and the parent took SIGSEGV. Two live processes: the child is blocked on a
/// pipe while the parent stores, and is reaped before the second store.
#[test]
fn production_fork_parent_writes_its_rwx_private_page() {
    let elf = native_exit_fixture("native_fork_parent_rwx_write.S");
    assert_eq!(native_oracle_status(&elf), Some(0), "native Linux oracle");
    let outcome =
        try_run_pool_fixture_with_root_affinity(&elf, 256, kvm_pool_fixture::ROOT_AFFINITY_ANY)
            .expect("fork parent RWX write run");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "first step that differs from Linux (see native_fork_parent_rwx_write.S): {:?}",
        outcome.run
    );
}

/// #2701 / #2668: a kernel copy-out after a fork into a parent page that is
/// mapped and never touched. The shared owner selection committed the
/// inherited prepared leaf, which the fork had left to be armed copy-on-write
/// at residency, and then answered `MmError::Fault` for the read-only leaf it
/// had just made: read(2) returned EFAULT (Go's "read |0: bad address").
#[test]
fn production_fork_parent_copyout_commits_and_copies_an_untouched_page() {
    let elf = native_exit_fixture("native_fork_parent_prepared_copyout.S");
    assert_eq!(native_oracle_status(&elf), Some(0), "native Linux oracle");
    let outcome =
        try_run_pool_fixture_with_root_affinity(&elf, 256, kvm_pool_fixture::ROOT_AFFINITY_ANY)
            .expect("fork parent copy-out run");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "first step that differs from Linux (see native_fork_parent_prepared_copyout.S): {:?}",
        outcome.run
    );
}

/// #2701 / #2668 (R2): the same selection writes the signal frame. A SIGCHLD
/// handler with `SA_ONSTACK` on a mapped, never-touched signal stack must run
/// after the fork; before the fix the frame write faulted and the ring forced
/// SIGSEGV (`si_code` SI_KERNEL), which killed Go on its first child exit.
#[test]
fn production_fork_sigchld_handler_runs_on_an_untouched_signal_stack() {
    let elf = native_exit_fixture("native_fork_sigchld_onstack.S");
    assert_eq!(native_oracle_status(&elf), Some(0), "native Linux oracle");
    let outcome =
        try_run_pool_fixture_with_root_affinity(&elf, 256, kvm_pool_fixture::ROOT_AFFINITY_ANY)
            .expect("fork SIGCHLD on-stack run");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "first step that differs from Linux (see native_fork_sigchld_onstack.S): {:?}",
        outcome.run
    );
}

/// #2359: two clone threads of the root raw-exit at the same moment on the
/// two CPUs. Each clears its child-tid word through the MM owner while its
/// sibling's exit can hold that MM's editor. Contention is "not now": the
/// exit keeps its owned call, waits on the editor's release and reruns in
/// ring. Before, the exit declined to the host, which has no task for a
/// clone thread, and the carrier stopped with a forward binding mismatch.
#[test]
fn production_sibling_raw_exits_clear_tid_under_editor_contention() {
    let elf = native_exit_fixture("native_sibling_raw_exit.S");
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o755);
    let native = std::process::Command::new("timeout")
        .args(["10", "taskset", "-c", "0,1"])
        .arg(&oracle)
        .output()
        .expect("run native oracle");
    assert_eq!(
        native.status.code(),
        Some(0),
        "native Linux oracle: {:?}",
        native.status
    );
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 4096, ROOT_AFFINITY_LOADED)
        .expect("sibling raw exits retire in ring");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "{:?}",
        outcome.run
    );
}

/// #2359, the owner-wait branch: each round's first clear-tid copy-out finds
/// the MM editor held (`INJECT_EDITOR_BUSY_ONCE` holds it until the waiter
/// parks). The exit enrols on the holder's release, parks, and reruns in
/// ring once the holder releases; the fixture checks the zone parked at least
/// once per round (exit 4 otherwise).
#[test]
fn production_raw_exit_clear_tid_editor_wait_parks_and_reruns() {
    let elf = native_exit_fixture_with_flags("native_sibling_raw_exit.S", &["-DEDITOR_BUSY_ONCE"]);
    // The injection hooks live only in the test-support image.
    let outcome = kvm_pool_fixture::try_run_instrumented_pool_fixture(&elf, 4096)
        .expect("a clear-tid copy-out parks on the editor and reruns in ring");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "{:?}",
        outcome.run
    );
}

/// #2359, "Busy once, then success": each round's first clear-tid copy-out
/// is refused Busy once (`INJECT_OWNED_COPY_BUSY_ONCE`). The exit keeps its
/// owned call and reruns; the fixture checks that every refusal was followed
/// by a completed copy (exit 3 otherwise).
#[test]
fn production_raw_exit_clear_tid_busy_once_reruns_in_ring() {
    let elf =
        native_exit_fixture_with_flags("native_sibling_raw_exit.S", &["-DOWNED_COPY_BUSY_ONCE"]);
    // The injection hooks live only in the test-support image.
    let outcome = kvm_pool_fixture::try_run_instrumented_pool_fixture(&elf, 4096)
        .expect("a Busy clear-tid copy-out reruns in ring");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "{:?}",
        outcome.run
    );
}

/// #2648: the refused clear-tid copy-out's rerun is held right after the zero
/// reached the CLEARTID word, and the root, which sees that zero, reads the
/// census then. The rerun must already be counted: nothing orders a joiner
/// that read the zero in userspace after the copy's own completion. Before,
/// the completion was recorded after the publication, so a vCPU preempted in
/// between left the census one short (exit 3), as the sibling test saw once
/// in CI.
#[test]
fn production_raw_exit_clear_tid_rerun_is_counted_before_publication() {
    let elf =
        native_exit_fixture_with_flags("native_sibling_raw_exit.S", &["-DOWNED_COPY_PUBLISH_GATE"]);
    // The injection hooks live only in the test-support image.
    let outcome = kvm_pool_fixture::try_run_instrumented_pool_fixture(&elf, 4096)
        .expect("a held clear-tid copy-out publishes after its rerun is counted");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "{:?}",
        outcome.run
    );
}

/// #2359 round 4: a thread clone's `CLONE_PARENT_SETTID` copy-out refused
/// Busy once (`INJECT_OWNED_COPY_BUSY_ONCE`) is "not now": the clone keeps
/// its call and reruns in ring, and the parent sees the child's tid in its
/// word. Before, the refusal returned EFAULT (exit 114) from a clone that
/// created no thread; the sibling raw-exit witnesses' root then joined a
/// thread that never existed and its sibling waited in the barrier forever.
#[test]
fn production_clone_parent_tid_busy_once_reruns_in_ring() {
    let oracle = native_exit_fixture("native_clone_parent_tid_busy.S");
    let dir = tempfile::tempdir().expect("oracle directory");
    let path = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&path, &oracle, 0o755);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&path)
        .output()
        .expect("run native oracle");
    assert_eq!(
        native.status.code(),
        Some(0),
        "native Linux oracle: {:?}",
        native.status
    );
    let elf = native_exit_fixture_with_flags("native_clone_parent_tid_busy.S", &["-DINJECT"]);
    // The injection hooks live only in the test-support image.
    let outcome = kvm_pool_fixture::try_run_instrumented_pool_fixture(&elf, 4096)
        .expect("a Busy parent-tid copy-out reruns the clone in ring");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "{:?}",
        outcome.run
    );
}

/// Run `native_robust_raw_exit.S` (with `flags`) on native Linux and through
/// the production KVM pool; both must exit 0.
fn robust_raw_exit_witness(flags: &[&str]) {
    let elf = native_exit_fixture_with_flags("native_robust_raw_exit.S", flags);
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o755);
    let native = std::process::Command::new("timeout")
        .args(["10", "taskset", "-c", "0,1"])
        .arg(&oracle)
        .output()
        .expect("run native oracle");
    assert_eq!(
        native.status.code(),
        Some(0),
        "native Linux oracle: {:?}",
        native.status
    );
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 4096, ROOT_AFFINITY_LOADED)
        .expect("a robust-registered clone thread's raw exit retires in ring");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "{:?}",
        outcome.run
    );
}

/// #2109: glibc registers a robust list for every thread. A clone thread
/// (`CLONE_CHILD_CLEARTID`, as glibc) runs `set_robust_list` and then a raw
/// `exit` while the root stays live, and the root joins it on its CLEARTID
/// word. No lane walks the list, so it is no reason to leave the ring. Before,
/// the exit declined to host custody, the host had no task for a clone
/// thread, and the carrier stopped with a forward binding mismatch.
#[test]
fn production_robust_registered_clone_raw_exit_retires_in_ring() {
    robust_raw_exit_witness(&[]);
}

/// #2109, two live threads: a robust-registered sibling stays live on a gate
/// while the first worker's raw exit retires, then exits raw in turn.
#[test]
fn production_robust_raw_exit_with_a_live_sibling_retires_in_ring() {
    robust_raw_exit_witness(&["-DTWO_LIVE"]);
}

/// #1482 item 1: every exclusion settles owed returns. A brk shrink journals
/// an owed return; a fresh page's first touch then crosses to the carrier for
/// its backing, whose exclusion of the MM's editor settles that return. The
/// regrowth over the released pages is served with no settlement doorbell.
#[test]
fn production_exclusion_settles_owed_returns_before_the_doorbell_is_needed() {
    let elf = native_exit_fixture("native_brk_settle_at_exclusion.S");
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o755);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .output()
        .expect("run native oracle");
    assert_eq!(native.status.code(), Some(0), "native Linux oracle");
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 64, ROOT_AFFINITY_LOADED)
        .expect("settle at exclusion run");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "first step that differs from Linux (see native_brk_settle_at_exclusion.S): {:?}",
        outcome.run
    );
    let families = outcome
        .run
        .report
        .execution_witness
        .as_ref()
        .expect("execution witness")
        .physical_crossing_families
        .iter()
        .map(|row| (row.family.as_str(), row.count))
        .collect::<Vec<_>>();
    assert!(
        !families
            .iter()
            .any(|(family, _)| *family == "return_settlement"),
        "the backing grant's exclusion settled the shrink; no doorbell: {families:?}"
    );
}

#[test]
fn block_then_user_page_fault_terminates_with_sigsegv_in_ring() {
    let elf = block_then_fault_elf();
    let outcome = run_pool_fixture(&elf, 32);
    assert!(outcome.fault_record.is_none(), "SIGSEGV stays in-ring");
    let exits = outcome.run.traps;
    assert_eq!(outcome.run.terminating_signal, Some(libc::SIGSEGV));
    assert_eq!(
        outcome.physical.user_fault_state(0).expect("fault custody"),
        (1, 0xdead000, 6, 0x4000b0 + 17, 0)
    );
    assert_eq!(exits, 1);
}

fn block_then_fault_elf() -> Vec<u8> {
    let mut elf = tiny_elf();
    let mut code = vec![0xb8, 24, 0, 0, 0, 0x0f, 0x05, 0x48, 0xb8];
    code.extend_from_slice(&0xdead000u64.to_le_bytes());
    code.extend_from_slice(&[0xc6, 0x00, 1, 0x0f, 0x0b]);
    elf.truncate(0xb0);
    elf.extend_from_slice(&code);
    let size = elf.len() as u64;
    elf[96..104].copy_from_slice(&size.to_le_bytes());
    elf
}

fn production_fault_elf() -> Vec<u8> {
    let mut elf = tiny_elf();
    let mut code = vec![
        0xbf, 1, 0, 0, 0, 0x31, 0xf6, 0x31, 0xd2, 0xb8, 1, 0, 0, 0, 0x0f, 0x05, 0x48, 0xb8,
    ];
    code.extend_from_slice(&0xdead000u64.to_le_bytes());
    code.extend_from_slice(&[0xc6, 0x00, 1, 0x0f, 0x0b]);
    elf.truncate(0xb0);
    elf.extend_from_slice(&code);
    let size = elf.len() as u64;
    elf[96..104].copy_from_slice(&size.to_le_bytes());
    elf
}

#[test]
fn file_region_guest_fork_dup_and_child_retirement_preserve_parent() {
    use carrick_el1_abi::fd_map_lookup;
    use carrick_hal::VcpuKick;
    use std::sync::atomic::Ordering;
    let elf = native_exit_fixture("native_file_fork.S");
    let (parts, root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let task = root.binding().task();
    let child_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let mut parent = factory.claim(0).expect("root executor");
    let mut peer = factory.claim(1).expect("peer executor");
    parent.cpu_mut().load(root).expect("load issued root");
    run_to_marker(&mut parent, task, 0, &factory);
    let (stdout, incarnation) = factory
        .with_stopped_file_tables(|tables| {
            let slot = tables
                .fd_map()
                .iter()
                .find(|slot| {
                    slot.incarnation.load(Ordering::Acquire) != 0
                        && slot.fd.load(Ordering::Relaxed) == 1
                })
                .expect("initial stdout descriptor");
            let stdout = slot.handle.load(Ordering::Relaxed);
            let open = &tables.opens()[stdout as usize - 1];
            let incarnation = open.generation.load(Ordering::Acquire);
            assert_eq!(open.lifetime.ring_references(incarnation), Some(1));
            (stdout, incarnation)
        })
        .expect("pre-fork open lifetime");
    run_to_marker(&mut parent, task, 1, &factory);
    factory
        .fixture_pin_native_thread(child_tid, carrick_guest_arch::CpuId::new(1))
        .expect("child on independent physical lane");
    let retiring = peer_retirement(&mut peer); // real child dup then exit(3)
    let (parent_table, child_table, parent_slot, child_slot) = factory
        .with_stopped_file_tables(|tables| {
            let slots: Vec<_> = tables
                .fd_map()
                .iter()
                .enumerate()
                .filter(|(_, s)| {
                    s.incarnation.load(Ordering::Acquire) != 0 && s.fd.load(Ordering::Relaxed) == 3
                })
                .map(|(i, s)| (s.file_table.load(Ordering::Acquire), i))
                .collect();
            assert_eq!(
                slots.len(),
                2,
                "parent and child each published dup(stdout)"
            );
            let [(parent_table, parent_slot), (child_table, child_slot)] = slots[..] else {
                unreachable!()
            };
            assert_ne!(parent_table, child_table);
            assert_ne!(parent_slot, child_slot);
            let stdout = fd_map_lookup(tables.fd_map(), parent_table, 1)
                .expect("parent stdout")
                .0;
            for table in [parent_table, child_table] {
                assert_eq!(
                    fd_map_lookup(tables.fd_map(), table, 1)
                        .expect("inherited stdout")
                        .0,
                    stdout
                );
                assert_eq!(
                    fd_map_lookup(tables.fd_map(), table, 3)
                        .expect("independent dup reference")
                        .0,
                    stdout
                );
            }
            let open = &tables.opens()[stdout as usize - 1];
            assert_eq!(open.lifetime.ring_references(incarnation), Some(4));
            assert!(
                open.inode_handle.load(Ordering::Acquire) > 0,
                "stdout open must reside in the retained region"
            );
            assert!(open.is_bound_to(
                &tables.objects()[open.inode_handle.load(Ordering::Acquire) as usize - 1]
            ));
            (parent_table, child_table, parent_slot, child_slot)
        })
        .expect("both live tables in retained region");
    run_until_wait_enrolled(&mut parent, task, &factory, root_tid, false);
    assert!(
        peer.service_doorbell(StoppedSeat::IdlePeer, &retiring, |_, _| {})
            .expect("real MM retirement")
            .is_none()
    );
    // Complete the real child's retirement and stop its now-idle executor.
    // The watcher only bounds the fixture; it does not complete guest exit.
    let kick = carrick_vmm_kvm::KvmKickHandle::for_current_thread();
    let stopped = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !factory
                .fixture_native_cpu_idle(carrick_guest_arch::CpuId::new(1))
                .expect("idle state")
            {
                if stopped.load(Ordering::Acquire) || std::time::Instant::now() >= deadline {
                    kick.kick();
                    return false;
                }
                std::thread::yield_now();
            }
            kick.kick();
            true
        });
        run_idle_peer_until_kick(&mut peer);
        stopped.store(true, Ordering::Release);
        assert!(
            watcher.join().expect("idle watcher"),
            "child retirement deadline"
        );
    });
    run_to_marker(&mut parent, task, 2, &factory);
    factory
        .with_stopped_file_tables(|tables| {
            // The parent owns its issued file table (2) before and after
            // wait4; retiring the child table leaves only the parent's two
            // references (stdout and dup(stdout)).
            assert_eq!(parent_table, 2);
            assert_ne!(child_table, 2);
            assert_eq!(
                tables.opens()[stdout as usize - 1]
                    .lifetime
                    .ring_references(incarnation),
                Some(2)
            );
            assert_eq!(
                tables.fd_map()[child_slot]
                    .incarnation
                    .load(Ordering::Acquire),
                0
            );
            assert_eq!(
                tables.fd_map()[child_slot]
                    .file_table
                    .load(Ordering::Acquire),
                0
            );
            assert_eq!(
                tables.fd_map()[parent_slot]
                    .file_table
                    .load(Ordering::Acquire),
                parent_table
            );
            for fd in 0..=3 {
                assert!(
                    fd_map_lookup(tables.fd_map(), parent_table, fd).is_some(),
                    "parent fd {fd} survives"
                );
                assert!(
                    fd_map_lookup(tables.fd_map(), child_table, fd).is_none(),
                    "child fd {fd} retired"
                );
            }
        })
        .expect("parent survives child file-table retirement");
}

/// #143: the forked child's retained host-file write is served on CPU 1.
/// Root affinity 2 makes EL1 queue the inherited child only on CPU 1, so
/// the idle-peer lane, not a timing race, serves it.
#[test]
fn idle_peer_syscall_trap_hands_task_back_to_host_and_delivers_stdout() {
    let elf = native_exit_fixture("../../../carrick-cli/tests/fixtures/x86_forked_child_stdout.S");
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 32, ROOT_AFFINITY_IDLE_PEER)
        .expect("idle peer handback run");
    assert_eq!(outcome.run.exit_code, 7);
    assert_eq!(outcome.run.stdout, b"E");
    assert!(outcome.run.stderr.is_empty());
    assert_eq!(
        outcome
            .physical
            .idle_peer_host_file_witness()
            .expect("idle peer host-file witness"),
        1,
        "the child's write must be served from the idle peer"
    );
}

/// #143: when root affinity is 1 (CPU 0 only), the forked child inherits
/// affinity 1 and runs on CPU 0 after the parent enters CPL0 `wait4`. Its
/// `SyscallTrap` deterministically crosses the loaded-lane `SyscallTrap` arm
/// in `carrier_cpu.rs` and `with_forward_vcpu` (with zero idle-peer forwards).
#[test]
fn loaded_lane_child_syscall_trap_hands_task_back_to_host_and_delivers_stdout() {
    let elf = native_exit_fixture("../../../carrick-cli/tests/fixtures/x86_forked_child_stdout.S");
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 32, ROOT_AFFINITY_LOADED)
        .expect("loaded lane child handback run");
    assert_eq!(outcome.run.exit_code, 7);
    assert_eq!(outcome.run.stdout, b"E");
    assert!(outcome.run.stderr.is_empty());
    assert_eq!(
        outcome
            .physical
            .idle_peer_forward_witness()
            .expect("idle peer forward witness"),
        0,
        "affinity 1 must route the child's SyscallTrap through the loaded lane on CPU 0"
    );
    // #4057: the one doorbell arm counts a host file served on an idle peer
    // seat only; this child's write was served on the loaded seat.
    assert_eq!(
        outcome
            .physical
            .idle_peer_host_file_witness()
            .expect("idle peer host-file witness"),
        0,
        "a loaded seat's host file must not count as an idle peer's"
    );
}

/// #2635: when root affinity is 1 (CPU 0 only), a forked child that execs a
/// successor ELF and maps it privately (`HostFileCrossing` -> `capture_forward`
/// -> `with_retained_forward` -> `complete_forward`) runs on the loaded lane
/// (`carrier_cpu` `with_stopped_io` / `with_forward_io` / `with_retained_forward`)
/// with zero idle-peer forwards while the parent waits in CPL0 `wait4`.
#[test]
fn loaded_lane_fork_exec_child_retained_host_file_forward_reads_host_file() {
    let dir = tempfile::tempdir().expect("fork-exec host-read fixture dir");
    let target = dir.path().join("fork-exec-target");
    let define = format!("-DEXEC_TARGET_PATH=\"{}\"", target.display());
    let elf = kvm_pool_fixture::assemble_fixture(
        "../../../carrick-cli/tests/fixtures/x86_fork_exec_host_read.S",
        &[&define],
    );
    carrick_test_support::executable::write_executable_mode(&target, &elf, 0o700);
    let program =
        carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("fork-exec host-read ELF");
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/"))
            .expect("host filesystem"),
    ));
    let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
        &program,
        32,
        ROOT_AFFINITY_LOADED,
        |_| {},
        dispatcher,
    )
    .map_err(|failure| failure.error)
    .expect("loaded-lane fork-exec child host-file read");
    assert_eq!(outcome.run.exit_code, 7);
    assert_eq!(outcome.run.stdout, b"F");
    assert!(outcome.run.stderr.is_empty());
    let (_, host_forwards) = outcome
        .physical
        .initial_execution_witness()
        .expect("loaded-lane execution witness");
    assert!(
        host_forwards >= 1,
        "exec'd child's MAP_PRIVATE host-file read must cross as a retained forward, got {host_forwards}"
    );
    assert_eq!(
        outcome
            .physical
            .idle_peer_forward_witness()
            .expect("idle peer forward witness"),
        0,
        "affinity 1 must serve the exec'd child's retained forward on the loaded lane (CPU 0)"
    );
    let census = outcome
        .physical
        .exec_owner_census()
        .expect("exec owner census");
    assert_eq!(
        (
            census.reserved,
            census.sealed,
            census.adopted,
            census.settled
        ),
        (1, 1, 1, 1),
        "{census:?}"
    );
}

/// Ruling 3 on #542: every idle-lane early return completes the run. A
/// zero-exit budget is independent per lane, so the child's first carrier
/// `SyscallTrap` exit (its last-reference `close(1)` `HostObjectReleaseCrossing`,
/// since #2157 served child writes in ring and #3599 serves `ppoll` in ring via
/// `ReadinessSetCtl`) exhausts the idle budget while the loaded root is parked
/// in `wait4`; before the single `settle_lane` path an idle lane error skipped
/// the `Err` completion and the run hung, and before the shutdown kick the root
/// vCPU stayed in `KVM_RUN` under the halted parent.
#[test]
fn idle_lane_exit_budget_failure_completes_the_run() {
    let elf = forward_authority_fixture("CHILD_STDIO_RELEASE");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result =
            try_run_pool_fixture_with_lane_exit_budgets(&elf, 64, 0, ROOT_AFFINITY_IDLE_PEER);
        let _ = tx.send(result);
    });
    let result = rx.recv_timeout(std::time::Duration::from_secs(30)).expect(
        "idle-lane exit-budget failure must complete within 30s deadline instead of hanging",
    );
    match result {
        Ok(outcome) => panic!(
            "a zero-exit idle budget cannot finish the forked run, got exit {}",
            outcome.run.exit_code
        ),
        Err(error) => assert!(
            error
                .to_string()
                .contains("idle carrier lane guest exit budget exceeded"),
            "expected the exit budget failure, got {error}"
        ),
    }
}

#[derive(Debug, Default)]
struct IdleProofTrace {
    sequence: u64,
    slot: String,
    slot_id: Option<u64>,
    zone_present: Option<bool>,
    accepted: Option<bool>,
    current_present: Option<bool>,
    installed: Option<u64>,
}

impl tracing::field::Visit for IdleProofTrace {
    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        match field.name() {
            "zone_present" => self.zone_present = Some(value),
            "accepted" => self.accepted = Some(value),
            "current_present" => self.current_present = Some(value),
            _ => {}
        }
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        match field.name() {
            "installed" => self.installed = Some(value),
            "slot_id" => self.slot_id = Some(value),
            _ => {}
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "slot" {
            self.slot = format!("{value:?}");
        }
    }
}

struct IdleProofTraces {
    events: std::sync::Arc<std::sync::Mutex<Vec<IdleProofTrace>>>,
    host_probes: std::sync::Arc<std::sync::Mutex<Vec<(u64, u64)>>>,
    entry_waits: std::sync::Arc<std::sync::Mutex<Vec<(u64, u64, String)>>>,
    sequence: std::sync::Arc<std::sync::atomic::AtomicU64>,
    occupied_pending: std::sync::Arc<std::sync::atomic::AtomicBool>,
    reentry_kick: Option<std::sync::Arc<std::sync::Mutex<Option<carrick_vmm_kvm::KvmKickHandle>>>>,
    reentry_kicked: std::sync::Arc<std::sync::atomic::AtomicBool>,
    resched_before: std::sync::Arc<std::sync::atomic::AtomicU64>,
    busy_hold: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    busy_hold_once: std::sync::Arc<std::sync::atomic::AtomicBool>,
    kicked: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Default)]
struct HostProbeTrace {
    cpu: Option<u64>,
}

#[derive(Default)]
struct EntryWaitTrace {
    vcpu: Option<u64>,
    venue: String,
}

impl tracing::field::Visit for EntryWaitTrace {
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        if field.name() == "vcpu" {
            self.vcpu = Some(value);
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "venue" {
            self.venue = format!("{value:?}");
        }
    }
}

impl tracing::field::Visit for HostProbeTrace {
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        if field.name() == "cpu" {
            self.cpu = Some(value);
        }
    }

    fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
}

impl tracing::Subscriber for IdleProofTraces {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.is_event()
            && matches!(
                metadata.target(),
                "carrick::idle_proof"
                    | "carrick::scheduler_probe"
                    | "carrick::scheduler_take"
                    | "carrick::idle_reentry_armed"
                    | "carrick::entry_wait"
            )
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if !self.kicked.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let sequence = self
            .sequence
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        if event.metadata().target() == "carrick::idle_reentry_armed" {
            if let Some(handle) = &self.reentry_kick
                && !self
                    .reentry_kicked
                    .swap(true, std::sync::atomic::Ordering::AcqRel)
            {
                let handle = handle.lock().expect("reentry kick handle").clone();
                carrick_hal::VcpuKick::kick(&handle.expect("admitted idle peer kick handle"));
            }
            return;
        }
        if event.metadata().target() == "carrick::entry_wait" {
            let mut observed = EntryWaitTrace::default();
            event.record(&mut observed);
            if let Some(vcpu) = observed.vcpu {
                self.entry_waits.lock().expect("entry wait events").push((
                    sequence,
                    vcpu,
                    observed.venue,
                ));
            }
            return;
        }
        if matches!(
            event.metadata().target(),
            "carrick::scheduler_probe" | "carrick::scheduler_take"
        ) {
            let mut observed = HostProbeTrace::default();
            event.record(&mut observed);
            if let Some(cpu) = observed.cpu {
                if event.metadata().target() == "carrick::scheduler_take" {
                    assert!(
                        cpu != 1
                            || !self
                                .occupied_pending
                                .load(std::sync::atomic::Ordering::Acquire),
                        "CPU 1 entered host scheduler take before its physical slot was vacant"
                    );
                } else {
                    self.host_probes
                        .lock()
                        .expect("host probe events")
                        .push((sequence, cpu));
                }
            }
            return;
        }
        let mut observed = IdleProofTrace {
            sequence,
            ..Default::default()
        };
        event.record(&mut observed);
        if observed.slot_id == Some(1) {
            if observed.current_present == Some(true)
                && self.events.lock().expect("idle proof events").is_empty()
            {
                let delivered = carrick_x86_cpl0_host::cpl0_boot::anonymous_owner::fixture_resched_msi_observation();
                let before = self
                    .resched_before
                    .load(std::sync::atomic::Ordering::Acquire);
                assert!(
                    delivered.0 > before
                        && delivered.1 == 1
                        && delivered.2 == 1
                        && delivered.3 == u32::from(carrick_x86::interrupts::RESCHED_VECTOR),
                    "the occupied idle peer did not submit its APIC reschedule MSI before proof: before={before} delivered={delivered:?}"
                );
                if let Some(hold) = &self.busy_hold
                    && !self
                        .busy_hold_once
                        .swap(true, std::sync::atomic::Ordering::AcqRel)
                {
                    hold();
                }
            }
            self.occupied_pending.store(
                observed.accepted == Some(false),
                std::sync::atomic::Ordering::Release,
            );
        }
        self.events
            .lock()
            .expect("idle proof events")
            .push(observed);
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// #925: a real KVM kick of the idle peer while its physical slot still has
/// a switched native record must settle that slot before the next host load.
/// A read-only trace at the real shared issuer compares its input and verdict
/// with the retained zone words; the production pool still owns arm and load.
#[test]
fn idle_kick_with_switched_native_record_settles_before_next_load() {
    idle_kick_with_switched_native_record_case(false, false);
}

/// A second real KVM kick that stops the owed reentry before the guest takes
/// its reschedule vector leaves the issuer's occupied words unchanged. That
/// is the guest still owning its CPU, not a failure: the same lease re-enters
/// and still settles the slot before any host queue probe or load.
#[test]
fn idle_kick_with_switched_native_record_reenters_after_second_kick() {
    idle_kick_with_switched_native_record_case(true, false);
}

#[test]
fn idle_kick_with_switched_native_record_waits_for_busy_holder_release() {
    idle_kick_with_switched_native_record_case(false, true);
}

/// #4010: the KVM row of the shared host-kick witness
/// (`common/idle_peer_host_kick.rs`; soft x86 row:
/// `cpl0_soft_pool::soft_idle_host_kick_with_switched_native_record_settles_before_next_load`).
/// A real host SIGHUP, which the guest ignores, makes the pool's signal pump
/// kick the idle peer while its slot still holds the child's switched native
/// record; the shared issuer settles the slot before any host probe or load.
#[test]
fn idle_host_kick_with_switched_native_record_settles_before_next_load() {
    const TEST: &str = "idle_host_kick_with_switched_native_record_settles_before_next_load";
    carrick_test_support::require_kvm!();
    if !is_bounded_child(TEST) {
        let child = kvm_pool_fixture::bounded_child::run_bounded_child_with(
            TEST,
            Duration::from_secs(60),
            |command| {
                command.env("CARRICK_EXPOSED_CPUS", "2");
            },
        );
        assert!(child.passed(), "{child}");
        return;
    }
    let elf = idle_peer_host_kick::fixture(3_000_000_000);
    let (carrier, root, dispatcher) =
        boot_initial_mm_carrier(&elf, idle_peer_host_kick::ROOT_AFFINITY_IDLE_PEER);
    idle_peer_host_kick::host_kick_on_occupied_idle_peer_settles(carrier, root, dispatcher);
}

/// #4000 (#3948 L3c): the KVM row of the shared ring IPC wake witness
/// (`common/ring_ipc_wake.rs`; soft x86 row:
/// `cpl0_soft_pool::soft_two_thread_pipe_epoll_wake_stays_in_ring`). A
/// CLONE_THREAD reader parks in `epoll_pwait` on a zone pipe; the host opens
/// the writer's gate only once that record is enrolled on its zone wait, and
/// the root's write must wake it. Every IPC call stays in ring (no host
/// forward or refusal) and the zone hands no thread to a host continuation.
#[test]
fn two_thread_pipe_epoll_wake_stays_in_ring() {
    const TEST: &str = "two_thread_pipe_epoll_wake_stays_in_ring";
    carrick_test_support::require_kvm!();
    if !is_bounded_child(TEST) {
        ring_ipc_wake::native_oracle();
        let child = kvm_pool_fixture::bounded_child::run_bounded_child_with(
            TEST,
            Duration::from_secs(90),
            |command| {
                command.env("CARRICK_EXPOSED_CPUS", "2");
            },
        );
        println!("{child}");
        assert!(child.passed(), "{child}");
        return;
    }
    let gate = ring_ipc_wake::Gate::new();
    let (carrier, root, dispatcher) =
        boot_initial_mm_carrier(&gate.elf, ring_ipc_wake::ROOT_AFFINITY_ANY);
    ring_ipc_wake::two_thread_pipe_epoll_wake_stays_in_ring(carrier, root, dispatcher, gate);
}

fn idle_kick_with_switched_native_record_case(second_kick: bool, expect_busy: bool) {
    use carrick_hal::{TrapError, VcpuKick};
    use carrick_vmm_kvm::cpl0_boot::Cpl0BootCarrier;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc};

    carrick_test_support::require_kvm!();
    let test = if expect_busy {
        "idle_kick_with_switched_native_record_waits_for_busy_holder_release"
    } else if second_kick {
        "idle_kick_with_switched_native_record_reenters_after_second_kick"
    } else {
        "idle_kick_with_switched_native_record_settles_before_next_load"
    };
    if !is_bounded_child(test) {
        let child = kvm_pool_fixture::bounded_child::run_bounded_child_with(
            test,
            Duration::from_secs(60),
            |command| {
                command.env("CARRICK_EXPOSED_CPUS", "2");
            },
        );
        assert!(child.passed(), "{child}");
        return;
    }

    let elf = native_exit_fixture("native_idle_peer_spin.S");
    let (mut carrier, root, dispatcher) = boot_initial_mm_carrier(&elf, ROOT_AFFINITY_IDLE_PEER);
    let ram = Arc::clone(carrier.custody().ram());
    let actual_runs = Arc::clone(carrier.custody().actual_run());
    let slot_state = Arc::new(move || {
        let ptr = ram
            .host_ptr(
                carrick_x86_cpl0_host::cpl0_boot::META_GPA + carrick_core_abi::X86_CPL0_ZONE_OFFSET,
                std::mem::size_of::<carrick_x86_cpl0_host::cpl0_boot::X86Cpl0Zone>(),
            )
            .expect("retained initialized CPL0 zone");
        // SAFETY: boot initialized this aligned zone before the pool starts;
        // the cloned RAM owner retains it and these readers are atomic.
        let zone = unsafe { &*ptr.cast::<carrick_x86_cpl0_host::cpl0_boot::X86Cpl0Zone>() };
        let slot = carrick_sched_core::SlotId::new(1);
        (zone.slot(slot).current(), zone.installed_space(slot))
    });
    let kicked = Arc::new(AtomicBool::new(false));
    let proof_events = Arc::new(Mutex::new(Vec::new()));
    let host_probes = Arc::new(Mutex::new(Vec::new()));
    let entry_waits = Arc::new(Mutex::new(Vec::new()));
    let reentry_kick = Arc::new(Mutex::new(None));
    let reentry_kicked = Arc::new(AtomicBool::new(false));
    let resched_before = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let busy_hold_once = Arc::new(AtomicBool::new(false));
    let busy_refusals = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (busy_request_tx, busy_request_rx) = mpsc::channel::<()>();
    let (busy_acquired_tx, busy_acquired_rx) = mpsc::channel::<()>();
    let (busy_release_tx, busy_release_rx) = mpsc::channel::<()>();
    let (cpu0_stopped_tx, cpu0_stopped_rx) = mpsc::channel::<()>();
    let (allow_cpu0_tx, allow_cpu0_rx) = mpsc::channel::<()>();
    let cpu0_kick = Arc::new(Mutex::new(None));
    let cpu0_stop_requested = Arc::new(AtomicBool::new(false));
    let busy_acquired_rx = Mutex::new(busy_acquired_rx);
    let busy_hold = expect_busy.then(|| {
        Arc::new(move || {
            busy_request_tx
                .send(())
                .expect("request real admission writer");
            busy_acquired_rx
                .lock()
                .expect("writer acquisition receiver")
                .recv_timeout(Duration::from_secs(8))
                .expect("real admission writer held before owed reentry");
        }) as Arc<dyn Fn() + Send + Sync>
    });
    let execution = Arc::clone(carrier.custody().file_execution());
    let enrolled = expect_busy.then(|| execution.fixture_observe_enrollment());
    tracing::subscriber::set_global_default(IdleProofTraces {
        events: Arc::clone(&proof_events),
        host_probes: Arc::clone(&host_probes),
        entry_waits: Arc::clone(&entry_waits),
        sequence: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        occupied_pending: Arc::new(AtomicBool::new(false)),
        reentry_kick: second_kick.then(|| Arc::clone(&reentry_kick)),
        reentry_kicked: Arc::clone(&reentry_kicked),
        resched_before: Arc::clone(&resched_before),
        busy_hold,
        busy_hold_once: Arc::clone(&busy_hold_once),
        kicked: Arc::clone(&kicked),
    })
    .expect("one bounded child tracing subscriber");
    let (kick_tx, kick_rx) = mpsc::sync_channel(1);
    let kick_tx = Mutex::new(Some(kick_tx));
    let reentry_kick_for_admission = Arc::clone(&reentry_kick);
    let busy_refusals_observed = Arc::clone(&busy_refusals);
    let cpu0_kick_for_admission = Arc::clone(&cpu0_kick);
    let cpu0_stop_for_admission = Arc::clone(&cpu0_stop_requested);
    let allow_cpu0_rx = Mutex::new(allow_cpu0_rx);
    carrier.fixture_observe_worker_admission(move |cpu, error| {
        if cpu == 0 && error.is_none() {
            *cpu0_kick_for_admission.lock().expect("CPU 0 kick handle") =
                Some(carrick_vmm_kvm::KvmKickHandle::for_current_thread());
            if cpu0_stop_for_admission.load(Ordering::Acquire) {
                cpu0_stopped_tx
                    .send(())
                    .expect("CPU 0 stopped before writer");
                allow_cpu0_rx
                    .lock()
                    .expect("CPU 0 release receiver")
                    .recv_timeout(Duration::from_secs(8))
                    .expect("CPU 0 released after writer");
            }
            return;
        }
        if cpu == 1 && matches!(error, Some(TrapError::ExecutionAdmissionBusy)) {
            busy_refusals_observed.fetch_add(1, Ordering::Release);
            if expect_busy {
                busy_release_tx
                    .send(())
                    .expect("release real writer after Busy");
            }
            return;
        }
        if cpu != 1 || error.is_some() {
            return;
        }
        if let Some(tx) = kick_tx.lock().expect("kick sender").take() {
            let handle = carrick_vmm_kvm::KvmKickHandle::for_current_thread();
            *reentry_kick_for_admission
                .lock()
                .expect("reentry kick handle") = Some(handle.clone());
            tx.send(handle).expect("idle worker kick handle");
        }
    });
    let result = std::thread::scope(|scope| {
        let holder = expect_busy.then(|| {
            scope.spawn(move || {
                busy_request_rx
                    .recv_timeout(Duration::from_secs(8))
                    .expect("first occupied issuer requested admission writer");
                cpu0_stop_requested.store(true, Ordering::Release);
                cpu0_kick
                    .lock()
                    .expect("CPU 0 kick handle")
                    .clone()
                    .expect("admitted CPU 0 hardware kick")
                    .kick();
                cpu0_stopped_rx
                    .recv_timeout(Duration::from_secs(8))
                    .expect("real CPU 0 stop before writer");
                let guard = execution
                    .fixture_try_write()
                    .expect("both CPUs stopped at proof");
                busy_acquired_tx.send(()).expect("writer held");
                busy_release_rx
                    .recv_timeout(Duration::from_secs(8))
                    .expect("owed reentry must report Busy");
                enrolled
                    .expect("owed release observer")
                    .recv_timeout(Duration::from_secs(8))
                    .expect("owed Busy must enroll on holder release");
                drop(guard);
                cpu0_stop_requested.store(false, Ordering::Release);
                allow_cpu0_tx.send(()).expect("release CPU 0 admission");
            })
        });
        let worker = scope.spawn(|| {
            carrick_runtime::prepare::try_run_prepared_cpl0_pool(carrier, root, dispatcher, 64)
        });
        let handle = kick_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("idle worker admission");
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let occupied = loop {
            let state = slot_state();
            if state.0.is_some() && state.1 != 0 && actual_runs[1].is_running() {
                break state;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "native record never occupied idle slot: {state:?}, actual_run=[{}, {}]",
                actual_runs[0].is_running(),
                actual_runs[1].is_running()
            );
            std::thread::yield_now();
        };
        resched_before.store(
            carrick_x86_cpl0_host::cpl0_boot::anonymous_owner::fixture_resched_msi_observation().0,
            Ordering::Release,
        );
        kicked.store(true, Ordering::Release);
        handle.kick();
        let outcome = worker.join().expect("KVM pool worker");
        if let Some(holder) = holder {
            holder.join().expect("real admission writer holder");
        }
        (outcome, occupied)
    });
    let (outcome, occupied) = result;
    if expect_busy {
        assert_eq!(
            busy_refusals.load(Ordering::Acquire),
            1,
            "owed guest reentry must refuse Busy exactly once"
        );
        assert!(
            busy_hold_once.load(Ordering::Acquire),
            "the occupied issuer did not hold the real admission writer"
        );
    }
    let outcome = outcome.unwrap_or_else(|failure| {
        panic!(
            "kicked production pool: {failure:?}; issuer events: {:?}",
            proof_events.lock().expect("idle proof events")
        )
    });
    assert_eq!(outcome.run.exit_code, 7);
    assert!(
        occupied.0.is_some() && occupied.1 != 0,
        "real occupied slot: {occupied:?}"
    );
    let admissions = proof_events.lock().expect("idle proof events");
    assert!(
        !admissions.is_empty(),
        "kick must reach the production idle proof issuer"
    );
    if second_kick {
        assert!(
            reentry_kicked.load(Ordering::Acquire),
            "the real armed KVM reentry was not kicked"
        );
        assert!(
            admissions.len() >= 3
                && admissions[0].slot_id == Some(1)
                && admissions[0].current_present == Some(true)
                && admissions[1].slot_id == Some(1)
                && admissions[1].current_present == Some(true)
                && admissions[0].installed == admissions[1].installed,
            "the kicked reentry must exit with the occupied issuer words unchanged: {admissions:?}"
        );
    }
    let first = &admissions[0];
    assert_eq!(
        first.accepted,
        Some(false),
        "the first post-kick idle issuer must refuse the occupied slot: {admissions:?}"
    );
    assert!(
        first.slot != "None"
            && first.current_present == Some(true)
            && first.installed.unwrap_or(0) != 0,
        "the refused issuer input must be the occupied physical peer: {admissions:?}"
    );
    assert!(
        admissions.iter().any(|event| event.accepted == Some(true)),
        "the resumed idle peer never reached an admitted boundary: {admissions:?}"
    );
    assert!(
        admissions
            .iter()
            .filter(|event| event.accepted == Some(true))
            .all(|event| {
                event.slot != "None"
                    && event.current_present == Some(false)
                    && event.installed == Some(0)
            }),
        "the shared issuer admitted an idle slot without an authenticated vacant CPL0 slot: {admissions:?}"
    );
    assert!(
        admissions.iter().any(|event| {
            event.accepted == Some(false)
                && event.current_present == Some(false)
                && event.installed.unwrap_or(0) != 0
        }),
        "a real KVM exit must expose the intermediate installed-space state: {admissions:?}"
    );
    let vacant = admissions
        .iter()
        .find(|event| event.accepted == Some(true))
        .expect("vacant idle proof");
    if expect_busy {
        let waits = entry_waits.lock().expect("entry wait events");
        assert!(
            waits.iter().any(|(sequence, vcpu, venue)| {
                *vcpu == 1
                    && venue == "OwedIdle"
                    && *sequence > first.sequence
                    && *sequence < vacant.sequence
            }),
            "CPU 1 did not publish an owed holder-release wait before vacancy: {waits:?}; proofs: {admissions:?}"
        );
    }
    let premature_probes: Vec<_> = host_probes
        .lock()
        .expect("host probe events")
        .iter()
        .copied()
        .filter(|(sequence, cpu)| {
            *cpu == 1 && *sequence > first.sequence && *sequence < vacant.sequence
        })
        .collect();
    assert!(
        premature_probes.is_empty(),
        "CPU 1 probed the host scheduler before its physical slot was vacant: {premature_probes:?}; proofs: {admissions:?}"
    );
}

/// A shutdown arriving after the loaded lane's first reschedule check must be
/// retained by KVM's `immediate_exit` byte until the impending `KVM_RUN`.
#[test]
fn loaded_lane_shutdown_kick_between_check_and_entry_is_sticky() {
    use carrick_hal::VcpuKick;
    use std::sync::atomic::{AtomicBool, Ordering};

    let elf = native_exit_fixture("../../../carrick-cli/tests/fixtures/x86_forked_child_stdout.S");
    let injected = std::sync::Arc::new(AtomicBool::new(false));
    let observed = std::sync::Arc::clone(&injected);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = try_run_pool_fixture_with_loaded_pre_entry_hook(
            &elf,
            64,
            64,
            ROOT_AFFINITY_IDLE_PEER,
            move |need_resched, kick| {
                if !injected.swap(true, Ordering::AcqRel) {
                    need_resched.store(true, Ordering::Release);
                    kick.kick();
                    assert_eq!(
                        kick.fixture_run_exit_byte(),
                        Some(1),
                        "loaded entry must publish immediate_exit before the shutdown kick"
                    );
                }
            },
        );
        let _ = tx.send(result);
    });
    let outcome = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("loaded pre-entry shutdown kick must complete the run")
        .expect("loaded pre-entry shutdown kick run");
    assert!(
        observed.load(Ordering::Acquire),
        "hook did not inject the kick"
    );
    assert_eq!(outcome.run.exit_code, 7);
}

/// #3258: a host signal that became pending after the loaded lane's ingress
/// publication, whose pump kick reached the lane before its kick was armed,
/// must still reach the ring before the guest is entered. The hook runs after
/// the arm and publishes the process-directed SIGTERM with no kick at all, as
/// that lost kick leaves it. The root then sits in a ring-served `getppid`
/// spin with no host exit, so only the pre-entry recheck can deliver it: the
/// handler writes `T` and exits 0. Without the recheck the run never exits.
///
/// `serial_host`: the signal is process-directed host state
/// (`PROC_PENDING`), so any concurrent pool run in this binary could take
/// it at its own boundary.
#[test]
fn serial_host_loaded_lane_host_signal_pending_before_its_armed_entry_reaches_the_ring() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let elf =
        native_exit_fixture("../../../carrick-cli/tests/fixtures/x86_signal_host_term_ring.S");
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let hook_calls = std::sync::Arc::clone(&calls);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = try_run_pool_fixture_with_loaded_pre_entry_hook(
            &elf,
            64,
            64,
            ROOT_AFFINITY_LOADED,
            move |_, _| {
                // Entry 1 starts the root; entry 2 follows its `R` write, so
                // its handler is installed and only the spin remains.
                if hook_calls.fetch_add(1, Ordering::AcqRel) + 1 == 2 {
                    carrick_signal_linux::publish_process_signal(libc::SIGTERM);
                }
            },
        );
        let _ = tx.send(result);
    });
    let outcome = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("a host signal pending before the armed entry must reach the ring-bound root")
        .expect("pending host signal run");
    assert!(
        calls.load(Ordering::Acquire) >= 2,
        "the hook never published the signal"
    );
    assert_eq!(
        (outcome.run.exit_code, outcome.run.stdout.as_slice()),
        (0, &b"R\nT\n"[..])
    );
}

/// #3380: a host signal whose one-shot pump kick landed while the loaded lane
/// had no authenticated ring-owner target (for example, before initial native
/// admission or while `bind_zone_record`'s seqlock was odd) leaves
/// `PROC_PENDING` unconsumed when the lane enters the guest. The lane must
/// mark `pending_host_kick` (not owed return work) before entering so the
/// in-flight syscall (`rt_sigaction`) finishes and installs its handler, then
/// the guest returns at its next boundary and consumes the signal instead of
/// spinning forever.
///
/// `serial_host`: `PROC_PENDING` is process-global.
#[test]
fn serial_host_loaded_lane_host_signal_pending_before_ring_owner_admission_reaches_the_ring() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let elf = native_exit_fixture_with_flags(
        "../../../carrick-cli/tests/fixtures/x86_signal_host_term_ring.S",
        &["-DNO_READY_WRITE"],
    );
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let hook_calls = std::sync::Arc::clone(&calls);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = try_run_pool_fixture_with_loaded_pre_entry_hook(
            &elf,
            64,
            64,
            ROOT_AFFINITY_LOADED,
            move |_, _| {
                // Entry 1 precedes the root's first ring-served syscall
                // (`rt_sigaction`), so `ingress.target` is `None` here.
                if hook_calls.fetch_add(1, Ordering::AcqRel) == 0 {
                    carrick_signal_linux::publish_process_signal(libc::SIGTERM);
                }
            },
        );
        let _ = tx.send(result);
    });
    let outcome = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("a host signal pending while ingress.target is None must reach the ring-bound root")
        .expect("pending host signal before admission run");
    assert!(
        calls.load(Ordering::Acquire) >= 2,
        "the guest must return at a work boundary to publish the pending signal"
    );
    // `entering_loaded` raises `mark_pending_host_kick` (not owed work), so
    // `rt_sigaction` finishes and installs the handler before the kick returns
    // to the host boundary, where SIGTERM is published and delivered (`T\n`).
    assert_eq!(
        (outcome.run.exit_code, outcome.run.stdout.as_slice()),
        (0, &b"T\n"[..])
    );
}

/// #4412 / #4413 finding 1(a): on a single x86 CPU (`ROOT_AFFINITY_LOADED`),
/// the root waits for a forked child that writes to a host file (stdout) and
/// exits. While the child runs on CPU 0, `loaded_ring_owner_control` returns
/// `None`, so a pending host SIGTERM hits `MarkPendingHostWorkAndEnter`.
/// Raising `pending_host_work` instead of `pending_host_kick` makes the
/// child's `write(1, ...)` (and on main, its `exit_group(0)`) rerun forever
/// while the root stays parked. With `mark_pending_host_kick` and
/// `has_owed_return_work()` gates, the child finishes and exits 0, the root
/// reaps it, and SIGTERM is delivered to the root once it returns.
///
/// `serial_host`: `PROC_PENDING` is process-global.
#[test]
fn serial_host_single_cpu_child_write_and_exit_finish_under_pending_host_sigterm() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let elf = native_exit_fixture("x86_child_write_host_sigterm.S");
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let hook_calls = std::sync::Arc::clone(&calls);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = try_run_pool_fixture_with_loaded_pre_entry_hook(
            &elf,
            128,
            64,
            ROOT_AFFINITY_LOADED,
            move |_, _| {
                // Entries 1-4 run the root through fork setup (`FORK_STOCK_PORT` /
                // `ROOT_FORK_SEED_PORT`); entry 5 runs `fork()` and the child's
                // first `write(1, "C", 1)` (`NATIVE_SERVICE_PORT`). Entry 6
                // resumes the child on CPU 0 while the root stays parked in
                // `wait4`, so `loaded_ring_owner_control` is `None` right before
                // the child's second `write(1, "C", 1)` and `exit_group(0)`.
                if hook_calls.fetch_add(1, Ordering::AcqRel) + 1 == 6 {
                    carrick_signal_linux::publish_process_signal(libc::SIGTERM);
                }
            },
        );
        let _ = tx.send(result);
    });
    let outcome = rx
        .recv_timeout(std::time::Duration::from_secs(15))
        .expect("child writing to a host file and exiting must not hang under pending host SIGTERM")
        .expect("single-cpu child write under host SIGTERM");
    assert!(
        calls.load(Ordering::Acquire) >= 6,
        "the hook never published SIGTERM while the child ran"
    );
    let stdout = String::from_utf8_lossy(&outcome.run.stdout);
    assert_eq!(outcome.run.exit_code, 0, "stdout={stdout:?}");
    assert!(
        stdout.starts_with("CC") && stdout.contains("P\n"),
        "expected child writes and parent reap marker, got stdout={stdout:?}"
    );
}

/// #3297: the host signal pump's self-pipe is a shared doorbell. A host
/// SIGCHLD rings it too (any host child's exit, here the test binary's own
/// tooling), and so does every pump binding. A pass that finds no host signal
/// and no xsignal entry pending must wake nobody: before, every pass kicked
/// the bound pool, so a loaded lane armed for entry took a hardware `Kick` as
/// one extra guest exit. That is what moved
/// `production_user_page_fault_terminates_with_sigsegv_in_ring` to three exits
/// in the parallel partition (the exit kinds read `[Kick, SyscallTrap,
/// doorbell(0xd3)]` against `[SyscallTrap, doorbell(0xd3)]`).
///
/// The hook runs on the loaded lane after its kick is armed. It raises a real
/// host SIGCHLD with nothing pending and orders on two completed pump passes,
/// then lets the lane enter. The run must keep exactly the fault fixture's two
/// exits. `serial_host`: the pump and its binding are process-global.
#[test]
fn serial_host_pump_pass_with_nothing_pending_never_kicks_the_loaded_lane() {
    use carrick_hal::signal_pump::pump_passes;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let elf = production_fault_elf();
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let passes_seen = std::sync::Arc::new(AtomicUsize::new(0));
    let (hook_calls, hook_passes) = (
        std::sync::Arc::clone(&calls),
        std::sync::Arc::clone(&passes_seen),
    );
    let outcome = try_run_pool_fixture_with_loaded_pre_entry_hook(
        &elf,
        32,
        32,
        ROOT_AFFINITY_LOADED,
        move |_, _| {
            if hook_calls.fetch_add(1, Ordering::AcqRel) != 0 {
                return;
            }
            assert!(
                !carrick_signal_linux::has_process_pending(),
                "precondition: no host signal pending"
            );
            for _ in 0..2 {
                let before = pump_passes();
                // SAFETY: a process-directed SIGCHLD to this test process,
                // caught by the pump's SIGCHLD handler.
                assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGCHLD) }, 0);
                while pump_passes() <= before {
                    std::thread::yield_now();
                }
                hook_passes.fetch_add(1, Ordering::AcqRel);
            }
        },
    )
    .expect("fault run beside an empty pump pass");
    assert_eq!(passes_seen.load(Ordering::Acquire), 2, "the pump never ran");
    assert_eq!(outcome.run.terminating_signal, Some(libc::SIGSEGV));
    assert_eq!(
        outcome.run.traps, 2,
        "an empty pump pass kicked the loaded lane into an extra exit"
    );
}

/// #2962: a real reschedule whose kick stopped the loaded CPU inside CPL0
/// supervisor code (after a crossing, before the guest returned to user
/// space) must preempt there, not wait for the guest's next voluntary
/// crossing. The guest then spins in user space with no host crossing for
/// most of the run, so a reschedule left owed at that stop has no boundary
/// until the spin ends.
///
/// Call 2 kicks the run at its armed entry (an immediate exit inside CPL0);
/// call 3 publishes the reschedule at that stop. The lease must be saved,
/// which clears `need_resched` through unbind, so call 4 must see it clear,
/// and call 4 must come before the spin ends rather than after the second
/// write: the gap to call 4 is under half the gap to the run's end. Both gaps
/// stretch together under load; only a boundary taken after the spin makes
/// them equal. Red on the PR head: the reschedule was never honoured, not
/// even at the guest's later crossings.
#[test]
fn reschedule_owed_inside_cpl0_preempts_inside_a_crossing_free_user_spin() {
    use carrick_hal::VcpuKick;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    let elf = native_exit_fixture("owed_reschedule_spin.S");
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (hook_calls, hook_seen) = (std::sync::Arc::clone(&calls), std::sync::Arc::clone(&seen));
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = try_run_pool_fixture_with_loaded_pre_entry_hook(
            &elf,
            256,
            256,
            ROOT_AFFINITY_LOADED,
            move |need_resched, kick| {
                let call = hook_calls.fetch_add(1, Ordering::AcqRel) + 1;
                hook_seen
                    .lock()
                    .expect("hook record")
                    .push((need_resched.load(Ordering::Acquire), Instant::now()));
                match call {
                    2 => kick.kick(),
                    3 => need_resched.store(true, Ordering::Release),
                    _ => {}
                }
            },
        );
        let _ = tx.send(result);
    });
    let outcome = rx
        .recv_timeout(std::time::Duration::from_secs(120))
        .expect("owed reschedule run must complete")
        .expect("owed reschedule run");
    let ended = Instant::now();
    assert_eq!(outcome.run.exit_code, 7);
    assert_eq!(outcome.run.stdout, b"A\nB\n");
    let seen = seen.lock().expect("hook record").clone();
    let owed: Vec<bool> = seen.iter().map(|(owed, _)| *owed).collect();
    assert!(
        seen.len() >= 4,
        "the hook ran only {} times: {owed:?}",
        seen.len()
    );
    assert_eq!(
        &owed[..3],
        &[false, false, false],
        "nothing was owed before the injected reschedule"
    );
    assert!(
        !owed[3],
        "the reschedule published inside CPL0 was still owed at the next entry: {owed:?}"
    );
    let published = seen[2].1;
    let honoured = seen[3].1.duration_since(published);
    let run_rest = ended.duration_since(published);
    assert!(
        honoured * 2 < run_rest,
        "the reschedule waited for the guest's next crossing instead of a boundary inside the spin: honoured after {honoured:?} of {run_rest:?}"
    );
}

/// #4233: a kick stops the loaded CPU wherever it stands, also inside a CPL0
/// critical section holding a zone lock, and only this lane's next entry can
/// finish that section. A peer serving a guest call holds the run's shared
/// dispatcher while it spins on such a lock (a socket send's
/// `notify_host_ready` waiting for the receiver's host-readiness queue, which
/// the kicked receiver holds), so the lane's way back into the guest must
/// not wait for the dispatcher. It did: `publish_ingress` locked it to read
/// the host signal bridge, and the three threads deadlocked.
///
/// Call 2 holds the dispatcher on a peer thread, as that serving peer does,
/// and kicks the armed entry: an immediate stop inside CPL0. Call 3, the
/// entry after that kicked stop, must come while the peer still holds the
/// dispatcher. The peer gives up after a bound, so the red verdict is a
/// failed assertion, not a hang.
#[test]
fn kicked_cpl0_stop_reenters_while_a_peer_holds_the_dispatcher() {
    use carrick_hal::VcpuKick;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock, mpsc};

    let elf = native_exit_fixture("owed_reschedule_spin.S");
    let dispatcher: Arc<
        OnceLock<Arc<std::sync::Mutex<carrick_kernel::dispatch::SyscallDispatcher>>>,
    > = Arc::new(OnceLock::new());
    let held = Arc::new(AtomicBool::new(false));
    let reentered_while_held = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let (release, released) = mpsc::channel::<()>();
    let release = Mutex::new(Some(release));
    let released = Arc::new(Mutex::new(Some(released)));
    let tap_dispatcher = Arc::clone(&dispatcher);
    let (hook_dispatcher, hook_held, hook_reentered, hook_calls) = (
        Arc::clone(&dispatcher),
        Arc::clone(&held),
        Arc::clone(&reentered_while_held),
        Arc::clone(&calls),
    );
    let test_control = carrick_runtime::prepare::KvmPoolTestControl {
        dispatcher_tap: Some(Arc::new(move |shared| {
            let _ = tap_dispatcher.set(Arc::clone(shared));
        })),
        loaded_pre_entry_hook: Some(Arc::new(move |_, kick| {
            match hook_calls.fetch_add(1, Ordering::AcqRel) + 1 {
                2 => {
                    let shared = Arc::clone(hook_dispatcher.get().expect("dispatcher tapped"));
                    let peer_held = Arc::clone(&hook_held);
                    let released = released.lock().unwrap().take().expect("one holder");
                    let (holding, is_holding) = mpsc::channel();
                    std::thread::spawn(move || {
                        let guard = shared.lock().expect("dispatcher");
                        peer_held.store(true, Ordering::Release);
                        holding.send(()).expect("report the hold");
                        // Bounded: on the red path the lane never re-enters
                        // while this is held.
                        let _ = released.recv_timeout(Duration::from_secs(10));
                        peer_held.store(false, Ordering::Release);
                        drop(guard);
                    });
                    is_holding.recv().expect("peer holds the dispatcher");
                    kick.kick();
                }
                3 => {
                    hook_reentered.store(hook_held.load(Ordering::Acquire), Ordering::Release);
                    if let Some(release) = release.lock().unwrap().take() {
                        let _ = release.send(());
                    }
                }
                _ => {}
            }
        })),
        ..Default::default()
    };
    let outcome =
        try_run_pool_fixture_with_test_control(&elf, 256, ROOT_AFFINITY_LOADED, test_control)
            .expect("kicked CPL0 stop run");
    assert_eq!(outcome.run.exit_code, 7);
    assert_eq!(outcome.run.stdout, b"A\nB\n");
    assert!(
        calls.load(Ordering::Acquire) >= 3,
        "the lane never re-entered after the kick"
    );
    assert!(
        reentered_while_held.load(Ordering::Acquire),
        "the lane's entry after a kicked CPL0 stop waited for the dispatcher a peer held"
    );
}

/// #2991: a reschedule published while the loaded x86 CPL0 leader is stopped
/// inside `carrick_x86_user_page_fault` (`OWNER_GRANT_PORT`, outer frame on
/// TSS `RSP0` `fault_stack` and `fault_active == 1`) must NOT save and preempt
/// on the fault stack; it must defer (`need_resched` stays set on the very
/// next entry after the fault resolves), enrol a deferred reschedule kick
/// (`mark_pending_host_kick` + LAPIC `RESCHED_VECTOR`), and preempt at the
/// next save point inside the crossing-free user spin rather than waiting for
/// the guest's later `write("B\n")`.
#[test]
fn reschedule_owed_during_user_page_fault_defers_and_preempts_in_user_spin() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    let elf = native_exit_fixture("owed_reschedule_user_pf_spin.S");
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (hook_calls, hook_seen) = (std::sync::Arc::clone(&calls), std::sync::Arc::clone(&seen));
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = try_run_pool_fixture_with_loaded_pre_entry_hook(
            &elf,
            256,
            256,
            ROOT_AFFINITY_LOADED,
            move |need_resched, _kick| {
                let call = hook_calls.fetch_add(1, Ordering::AcqRel) + 1;
                hook_seen
                    .lock()
                    .expect("hook record")
                    .push((need_resched.load(Ordering::Acquire), Instant::now()));
                // Call 1: initial entry -> write("A\n").
                // Call 2: after write("A\n") -> ring mmap + user #PF -> OWNER_GRANT_PORT.
                // Call 3: stopped inside carrick_x86_user_page_fault (fault_active=1):
                //         publish reschedule here; must defer (not preempt on fault_stack)
                //         and enrol a deferred kick so Call 4 preempts in the user spin.
                if call == 3 {
                    need_resched.store(true, Ordering::Release);
                }
            },
        );
        let _ = tx.send(result);
    });
    let outcome = rx
        .recv_timeout(std::time::Duration::from_secs(120))
        .expect("user #PF deferred reschedule run must complete")
        .expect("user #PF deferred reschedule run");
    let ended = Instant::now();
    assert_eq!(outcome.run.exit_code, 7);
    assert_eq!(outcome.run.stdout, b"A\nB\n");
    let seen = seen.lock().expect("hook record").clone();
    let owed: Vec<bool> = seen.iter().map(|(owed, _)| *owed).collect();
    assert!(
        seen.len() >= 5,
        "expected defer at #PF (call 3 -> 4) then preempt in spin (call 4 -> 5): {owed:?}"
    );
    assert_eq!(
        &owed[..3],
        &[false, false, false],
        "nothing was owed before the #PF stop: {owed:?}"
    );
    assert!(
        owed[3],
        "reschedule published during user #PF (fault_active=1) must defer instead of preempting on fault_stack: {owed:?}"
    );
    assert!(
        !owed[4],
        "deferred reschedule must preempt on the enrolled kick after iretq from #PF: {owed:?}"
    );
    let published = seen[2].1;
    let honoured = seen[4].1.duration_since(published);
    let run_rest = ended.duration_since(published);
    assert!(
        honoured * 2 < run_rest,
        "deferred reschedule waited for write(\"B\\n\") instead of preempting in the user spin: honoured after {honoured:?} of {run_rest:?}; owed={owed:?}"
    );
}

/// #2991 / #4142: a stopped KVM CPL0 leader with an in-flight architectural
/// event (`KVM_GET_VCPU_EVENTS`: injected `RESCHED_VECTOR` or `KICK_VECTOR`)
/// must classify as `LeaderSavePoint::DeferredTransient(InFlightEvent)`,
/// refuse `save_kernel_stack` and `save_and_detach` without losing loaded
/// custody, and become `Saveable` once `enrol_deferred_reschedule_kick` and a
/// real guest entry settle the in-flight event. (Injected `#PF` with `CR2`
/// preservation, NMI, and post-load `MOV SS` shadow are covered directly in
/// `carrick_vmm_kvm::carrier_cpu::in_flight_event_tests`.)
#[test]
fn leader_save_point_defers_and_refuses_detach_on_kvm_in_flight_event_and_shadow() {
    use carrick_hal::carrier::stop::{LeaderSavePoint, TransientSaveReason};
    use carrick_vmm_kvm::cpl0_boot::{PendingEvent, StoppedCpu};
    use carrick_x86::interrupts::{KICK_VECTOR, RESCHED_VECTOR};

    for vector in [RESCHED_VECTOR, KICK_VECTOR] {
        let elf = tiny_elf();
        let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
        let image = prepare_x86_elf(&program).expect("static ELF");
        let extent =
            Cpl0Carrier::initial_extent_bytes_for(&image, &[], &[]).expect("initial grant extent");
        let mut carrier = Cpl0Carrier::boot_production(physical_inventory(), extent, None)
            .expect("production KVM boot");
        carrier
            .bind_initial_task_identity(InitialTaskBinding {
                mm: carrick_guest_arch::MmGeneration::new(
                    std::num::NonZeroU64::new(911).expect("issued fixture MM"),
                ),
                task: carrick_sched_core::process::TaskKey {
                    id: carrick_core::TaskId::from_registry_allocation(
                        std::num::NonZeroI32::new(67).expect("fixture task id"),
                    ),
                    serial: carrick_sched_core::process::TaskSerial::from_registry_allocation(
                        std::num::NonZeroU64::new(700).expect("fixture task serial"),
                    ),
                },
                thread: carrick_sched_core::ThreadIdentity {
                    tid: 67,
                    serial: 701,
                    mm: 0,
                    file_table: 702,
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 3,
                    lifecycle_page: 0,
                    control_slot: 0,
                },
                visible: carrick_x86_cpl0_host::cpl0_boot::VisibleRootIdentity::of_namespace(
                    Some(67),
                    Some(67),
                )
                .expect("root namespace identity"),
            })
            .expect("bind issued root");
        carrier
            .load_guest_mm(&image, &[], &[], InitialReservationLimits::UNLIMITED)
            .expect("shared MM owner");
        carrier
            .fixture_stop_before_user_rip(0, image.entry)
            .expect("reach the real user entry before interrupt delivery");
        assert_eq!(
            carrier.fixture_stopped_cpu(0).expect("pre-injection state"),
            StoppedCpu::UserInterruptible,
            "an accepted external interrupt requires an interruptible user stop"
        );
        carrier
            .fixture_stop_delivering_interrupt(0, vector)
            .expect("arm injected interrupt on slot 0");
        assert_eq!(
            carrier.fixture_stopped_cpu(0).expect("in-flight vector"),
            StoppedCpu::UserEventPending {
                event: PendingEvent::Interrupt { vector },
                rip: image.entry,
            }
        );
        let workers = carrier.into_worker_parts(8).expect("worker handoff");
        let (root, factory) = workers.into_factory(carrick_kernel::dispatch::serve_native_entropy);
        let task = root.binding().task();
        let mut lease = factory.claim(0).expect("claim slot 0");
        lease
            .cpu_mut()
            .load(root.clone())
            .expect("load root on slot 0");

        assert_eq!(
            lease.leader_save_point(task).expect("classify save point"),
            LeaderSavePoint::DeferredTransient(TransientSaveReason::InFlightEvent),
            "vector={vector:#x}: in-flight KVM event must defer save point"
        );
        assert!(
            lease.save_kernel_stack(task).is_err(),
            "vector={vector:#x}: save_kernel_stack must refuse in-flight event"
        );
        assert!(
            lease.cpu_mut().save_and_detach(task).is_err(),
            "vector={vector:#x}: save_and_detach must refuse in-flight event"
        );
        assert_eq!(
            lease.cpu().loaded_binding(),
            Some(root.binding()),
            "vector={vector:#x}: refused detach must keep loaded custody"
        );

        // Enrolling the deferred reschedule kick and entering KVM settles the
        // in-flight event and exits cleanly at a saveable boundary.
        lease
            .enrol_deferred_reschedule_kick(task, TransientSaveReason::InFlightEvent)
            .expect("enrol deferred reschedule kick");
        let stopped = lease
            .fixture_run_loaded(task)
            .expect("re-enter KVM to settle in-flight event");
        assert!(
            !matches!(
                stopped.exit,
                carrick_vmm_kvm::carrier_cpu::CarrierRunExit::FaultException { .. }
            ),
            "vector={vector:#x}: settling in-flight event must not fault: {:?}",
            stopped.exit
        );
        assert_eq!(
            lease
                .leader_save_point(task)
                .expect("classify settled save point"),
            LeaderSavePoint::Saveable,
            "vector={vector:#x}: settled boundary must be saveable"
        );
        let _saved = lease
            .cpu_mut()
            .save_and_detach(task)
            .expect("settled leader must save and detach");
        lease.cpu_mut().audit_idle().expect("detached CPU is idle");
    }
}

/// #4197: a host kick stops the loaded x86 CPL0 leader wherever it stands,
/// including inside a Ring 0 critical section on its private kernel stack:
/// here its idle pass's timer read, spinning on the slot-0 timer tree lock,
/// which the host holds exactly as that guest CPU held it in the stalled
/// owed-return full-table runs. Saving the leader there parked the lock
/// holder off its vCPU, and the same executor's next timer lend
/// (`lend_carrier_slot_timers`) then spun on that lock forever. A kicked
/// Ring 0 stop is a suspended ring operation: the reschedule defers and
/// enrols its kick, and once the critical section ends the leader crosses to
/// the host at a doorbell, where it saves.
#[test]
fn production_kick_inside_a_ring0_critical_section_defers_the_leader_save() {
    use carrick_hal::VcpuKick;
    use carrick_hal::carrier::stop::{LeaderSavePoint, TransientSaveReason};
    use carrick_sched_core::Claim;
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    let elf = native_exit_fixture("native_kill_wait.S");
    let (parts, root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let child_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let mut parent = factory.claim(0).expect("root executor");
    let task = root.binding().task();
    parent.cpu_mut().load(root).expect("load root");
    run_to_marker(&mut parent, task, 1, &factory);
    // Pinned: CPU 0 would otherwise switch to the child once the parent
    // parks, and the kick would stop the child instead of the leader.
    factory
        .fixture_pin_native_thread(child_tid, carrick_guest_arch::CpuId::new(1))
        .expect("child on peer");
    let cpu0 = carrick_guest_arch::CpuId::new(0);
    let kick = carrick_vmm_kvm::KvmKickHandle::for_current_thread();
    let (exit, save_point) = factory
        .fixture_with_slot_timers_held(cpu0, || {
            std::thread::scope(|scope| {
                // The parent parks in wait4, then its idle pass on CPU 0
                // spins in Ring 0 on the held timer tree lock: it cannot
                // reach `leave_space` or any crossing until the lock is
                // released, so a kick after the park stops it in Ring 0 on
                // its own root.
                let watcher = scope.spawn(|| {
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                    loop {
                        let claim = factory
                            .fixture_native_wait_state(root_tid)
                            .expect("wait4 record")
                            .0;
                        let parked = matches!(claim, Claim::Parked { .. });
                        if parked || std::time::Instant::now() >= deadline {
                            kick.kick();
                            return parked;
                        }
                        std::thread::yield_now();
                    }
                });
                let exit = parent.fixture_run_loaded(task).expect("kicked leader").exit;
                assert!(
                    watcher.join().expect("bounded park watcher"),
                    "the parent must park in wait4 before the kick: exit {exit:?}"
                );
                let save_point = parent.leader_save_point(task).expect("classify save point");
                if save_point
                    == LeaderSavePoint::DeferredTransient(
                        TransientSaveReason::SuspendedRingOperation,
                    )
                {
                    parent
                        .enrol_deferred_reschedule_kick(
                            task,
                            TransientSaveReason::SuspendedRingOperation,
                        )
                        .expect("enrol deferred reschedule kick");
                }
                (exit, save_point)
            })
        })
        .expect("slot 0 timer tree held");
    assert_eq!(exit, CarrierRunExit::Kick);
    assert_eq!(
        save_point,
        LeaderSavePoint::DeferredTransient(TransientSaveReason::SuspendedRingOperation),
        "a kick inside a Ring 0 critical section must defer the leader save"
    );
    // Released: the idle pass finishes its timer read and crosses with the
    // enrolled host work before it sleeps, at a saveable doorbell.
    for _ in 0..16 {
        let exit = parent
            .fixture_run_loaded(task)
            .expect("deferred leader progress")
            .exit;
        match exit {
            CarrierRunExit::PhysicalDoorbell { .. } => {
                if parent.leader_save_point(task).expect("doorbell save point")
                    == LeaderSavePoint::Saveable
                {
                    parent
                        .cpu_mut()
                        .save_and_detach(task)
                        .expect("leader saves at its crossing");
                    return;
                }
                assert!(
                    parent
                        .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {
                            panic!("unexpected completed host work")
                        })
                        .expect("physical service")
                        .is_none()
                );
            }
            other => panic!("deferred leader must cross at a doorbell: {other:?}"),
        }
    }
    panic!("deferred leader never reached a saveable crossing");
}

/// #2962, pre-review P0 3: a kick that stops the production carrier off the
/// loaded task's root keeps loaded custody for the same loaded generation,
/// returns `StoppedTaskExit { state: None, exit: CarrierRunExit::Kick }`, and
/// the run continues to its real exit.
///
/// Two off-root boundaries are triggered deterministically through
/// `KvmOffRootKickProbe` on the exact next actual entry of the same loaded CPU:
/// - `WORK_PORT` while standing on `maintenance_root`;
/// - `NATIVE_CHILD_RETIRE_PORT` while CR3 still stands on the retiring
///   child's root, whose binding stays registered until its release (#3249).
fn assert_off_root_kicks(arm_maintenance: bool, arm_retired_child: bool) {
    use carrick_runtime::prepare::{KvmOffRootKickProbe, KvmOffRootKickTarget, KvmPoolTestControl};

    let elf = native_exit_fixture("native_child_sleep.S");
    let probe = KvmOffRootKickProbe::new(arm_maintenance, arm_retired_child);
    let run_probe = probe.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = try_run_pool_fixture_with_test_control(
            &elf,
            1024,
            ROOT_AFFINITY_LOADED,
            KvmPoolTestControl {
                off_root_kick_probe: Some(run_probe),
                ..KvmPoolTestControl::default()
            },
        );
        let _ = tx.send(result);
    });
    let outcome = rx
        .recv_timeout(std::time::Duration::from_secs(120))
        .expect("kicked run must complete")
        .expect("kicked run");
    assert_eq!(outcome.run.exit_code, 8, "child nanosleep and parent wait");
    let observations = probe.observations();
    eprintln!("off-root kick observations: {observations:?}");
    let assert_target = |target: KvmOffRootKickTarget| {
        let matched: Vec<_> = observations
            .iter()
            .filter(|obs| obs.target == target)
            .collect();
        assert_eq!(
            matched.len(),
            1,
            "expected exactly one {target:?} kick observation, got {observations:?}"
        );
        let obs = matched[0];
        assert!(obs.exit_is_kick, "{target:?}: {obs:?}");
        assert!(
            obs.state_is_none,
            "{target:?} must return state: None: {obs:?}"
        );
        assert_eq!(obs.stopped_root, obs.expected_root, "{target:?}: {obs:?}");
        // The maintenance root never has a child binding; a retiring
        // child's root keeps its binding until its release proves the root
        // absent from every CPU (#3249).
        assert_eq!(
            obs.child_binding_present,
            target == KvmOffRootKickTarget::RetiredChildRoot,
            "{target:?}: {obs:?}"
        );
        assert!(!obs.can_save_loaded, "{target:?}: {obs:?}");
        assert!(obs.retained_loaded_custody, "{target:?}: {obs:?}");
        obs.stopped_root
    };
    let expected_count = usize::from(arm_maintenance) + usize::from(arm_retired_child);
    assert_eq!(
        observations.len(),
        expected_count,
        "unexpected observation count: {observations:?}"
    );
    let maintenance = arm_maintenance.then(|| assert_target(KvmOffRootKickTarget::MaintenanceRoot));
    let retired = arm_retired_child.then(|| assert_target(KvmOffRootKickTarget::RetiredChildRoot));
    if let (Some(maintenance_root), Some(retired_child_root)) = (maintenance, retired) {
        assert_ne!(
            maintenance_root, retired_child_root,
            "maintenance and retired child roots must be distinct physical roots"
        );
    }
}

#[test]
fn maintenance_root_kick_keeps_loaded_custody_without_a_task_snapshot() {
    assert_off_root_kicks(true, false);
}

#[test]
fn kick_off_the_loaded_root_keeps_loaded_custody_without_a_task_snapshot() {
    assert_off_root_kicks(true, true);
}

fn forward_authority_fixture(variant: &str) -> Vec<u8> {
    native_exit_fixture_with_flags(
        "../../../carrick-cli/tests/fixtures/x86_forked_child_forward_authority.S",
        &[&format!("-D{variant}")],
    )
}

/// Ruling 2 on #542: a forked child's forward never borrows the root's host
/// `KernelContext`. The child's `read(0)` needs a host task context the
/// child does not own. Before the ruling the root's context served it; until
/// #2157 B0 the run failed with a typed `HostTaskContext` refusal. Now the
/// ring answers it like ARM: a counted ENOSYS (38) in ring, and the run
/// completes with the parent reaping that status.
#[test]
fn in_zone_child_host_read_is_counted_enosys_not_served_under_root_context() {
    let elf = forward_authority_fixture("CHILD_STDIN_READ");
    let outcome = try_run_pool_fixture_with_typed_failure(&elf, 64, ROOT_AFFINITY_IDLE_PEER)
        .unwrap_or_else(|failure| {
            panic!(
                "the child's read must be answered in ring: {:?} ({})",
                failure.authority_refusals, failure.error
            )
        });
    assert_eq!(
        outcome.run.exit_code, 7,
        "91 = the child's status was not ENOSYS: {:?}",
        outcome.run
    );
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    assert_eq!(
        counters.refused_child[0].load(std::sync::atomic::Ordering::Acquire),
        1,
        "the child's read is a counted descendant refusal"
    );
}

/// Native child pipe writes use the source-backed shared IPC executor.
#[test]
fn in_zone_child_pipe_write_uses_shared_ipc_execution() {
    let elf = native_exit_fixture("native_pipe_child_write.S");
    let outcome = try_run_pool_fixture_with_typed_failure(&elf, 64, ROOT_AFFINITY_IDLE_PEER)
        .unwrap_or_else(|failure| {
            panic!(
                "the in-ring pipe write must be answered in ring, not refused at the \
                 forward-authority check: {:?} ({})",
                failure.authority_refusals, failure.error
            )
        });
    assert_eq!(outcome.run.exit_code, 0, "child pipe write must complete");
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    let write_nr = usize::from(X86_SYS_WRITE);
    assert_eq!(
        counters.refused[write_nr].load(std::sync::atomic::Ordering::Acquire),
        0,
        "x86 pipe write must not be refused"
    );
    assert_eq!(
        counters.refused_child[write_nr].load(std::sync::atomic::Ordering::Acquire),
        0,
        "native child pipe write must not be refused"
    );
    assert_eq!(
        counters.venue_refused[write_nr].load(std::sync::atomic::Ordering::Acquire),
        0,
        "in-ring refusal must not be recorded as a carrier venue refusal"
    );
    assert_eq!(
        counters.venue_refused_child[write_nr].load(std::sync::atomic::Ordering::Acquire),
        0,
        "in-ring refusal must not be recorded as a child carrier venue refusal"
    );
    let total_refusals: u64 = counters
        .refused
        .iter()
        .map(|counter| counter.load(std::sync::atomic::Ordering::Acquire))
        .sum();
    assert_eq!(
        total_refusals, 0,
        "the guest must run without ring refusals"
    );
}

/// Ruling 2 on #542: a child's blocking wait never parks on another task's
/// lease or takes a forward token. Previously the child's `ppoll` on
/// never-readable stdout fell through to `HostReadinessCrossing` and hit
/// `ForwardAuthorityRefusal::BlockingWait`. Now every in-zone `poll`/`ppoll`
/// (including host-backed descriptors) is served in ring via `ReadinessSetCtl`,
/// so no in-zone wait reaches the blocking-forward path anymore. Running with a
/// zero idle-lane `SyscallTrap` exit budget proves the 50 ms wait completes in
/// ring with no forward token taken and zero ring refusals.
#[test]
fn in_zone_child_blocking_wait_is_refused_before_any_token() {
    let elf = forward_authority_fixture("CHILD_POLL_WAIT");
    let outcome = try_run_pool_fixture_with_lane_exit_budgets(&elf, 64, 0, ROOT_AFFINITY_IDLE_PEER)
        .expect("in-zone child ppoll must complete in ring with zero idle-lane SyscallTrap exits");
    assert_eq!(
        outcome.run.exit_code, 7,
        "child ppoll must time out cleanly (0) and be reaped by parent: {:?}",
        outcome.run
    );
    assert!(outcome.run.stdout.is_empty());
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    let ppoll_nr = 271usize;
    assert_eq!(
        counters.refused_child[ppoll_nr].load(std::sync::atomic::Ordering::Acquire),
        0,
        "in-zone child ppoll must not be refused"
    );
    assert_eq!(
        counters.venue_refused_child[ppoll_nr].load(std::sync::atomic::Ordering::Acquire),
        0,
        "in-zone child ppoll must not record a venue refusal"
    );
    let total_refusals: u64 = counters
        .refused
        .iter()
        .map(|counter| counter.load(std::sync::atomic::Ordering::Acquire))
        .sum();
    assert_eq!(
        total_refusals, 0,
        "in-zone child ppoll must run without ring refusals"
    );
}

/// Ruling 2 on #542: only the root's exit publishes the run's exit. The
/// child's `exit_group(3)` is reaped by the waiting parent as status 3<<8 and
/// the run exits with the parent's 7.
#[test]
fn in_zone_child_exit_is_reaped_by_parent_not_published_as_run_exit() {
    let elf = forward_authority_fixture("CHILD_EXIT_STATUS");
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 64, ROOT_AFFINITY_IDLE_PEER)
        .expect("child exit run");
    assert_eq!(outcome.run.exit_code, 7);
    assert!(outcome.run.stdout.is_empty());
}

/// Ruling 2 on #542 (director correction): a child's write to fd 1 is not
/// assumed to be host stdout. After `dup2(2, 1)` in the child, fd 1 resolves
/// through the child's own table to the stderr binding, so "P" reaches stderr
/// and stdout stays empty.
#[test]
fn in_zone_child_stdout_write_resolves_through_childs_own_table() {
    let elf = forward_authority_fixture("CHILD_STDOUT_REDIRECT");
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 64, ROOT_AFFINITY_IDLE_PEER)
        .expect("child redirect run");
    assert_eq!(outcome.run.exit_code, 7);
    assert!(outcome.run.stdout.is_empty(), "{:?}", outcome.run.stdout);
    assert_eq!(outcome.run.stderr, b"P");
}

/// Un-workarounded witness for #599/#586: in-guest `pipe2` (currently
/// `-ENOSYS`) and
/// parent `read(pipefd[0], buffer, 1)` into an unfaulted post-`fork` COW `.data`
/// page (currently `-EFAULT` in `ForwardVenue::write_bytes_raw`).
#[test]
#[ignore = "#599/#586"]
fn in_zone_child_pipe2_and_unfaulted_cow_read_matches_native_oracle() {
    let elf = native_exit_fixture_with_flags(
        "../../../carrick-cli/tests/fixtures/x86_forked_child_forward_authority.S",
        &["-DCHILD_PIPE_DUP2_STDOUT", "-DCHILD_PIPE_UNFAULTED_COW"],
    );
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 64, ROOT_AFFINITY_IDLE_PEER)
        .expect("child raw pipe2 and unfaulted COW read run");
    assert_eq!(outcome.run.exit_code, 7);
    assert_eq!(outcome.run.stdout, b"P");
    assert!(outcome.run.stderr.is_empty());
}

/// #1877 / #2019 on x86: the shared poll/select owner must park a blocked
/// `ppoll` or `poll` on a not-ready zone pipe and wake it when the last
/// writer closes (or on a peer write once #1756 lands). The parent must
/// return 1 with `revents == POLLHUP` (or `POLLIN`) and its `fd`/`events`
/// intact, then reap the child. The same source runs natively first as the
/// oracle. Exit codes name the failed stage (see `native_pipe_poll_wake.S`).
fn zone_pipe_poll_wake(flags: &[&str]) {
    zone_pipe_poll_wake_with_affinity(flags, ROOT_AFFINITY_IDLE_PEER);
}

fn zone_pipe_poll_wake_with_affinity(flags: &[&str], affinity: u64) {
    let elf = native_exit_fixture_with_flags("native_pipe_poll_wake.S", flags);
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o700);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .status()
        .expect("bounded native oracle");
    assert_eq!(native.code(), Some(7), "native oracle: {native:?}");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(try_run_pool_fixture_with_root_affinity(&elf, 256, affinity));
    });
    let outcome = rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("blocked zone pipe poll must complete, not hang")
        .expect("zone pipe poll run");
    assert_eq!(
        outcome.run.exit_code, 7,
        "stdout {:?} stderr {:?}",
        outcome.run.stdout, outcome.run.stderr
    );
}

/// #1671: x86 `epoll_pwait` (281) on a ring epoll, reporting into a fresh
/// anonymous page nothing touched. The native owner prepares the page, the
/// packed 12-byte report arrives exactly once (EPOLLET), an unmapped buffer
/// is EFAULT with the report kept queued for the next valid wait, and no
/// call is forwarded to the host.
#[test]
fn zone_epoll_pwait_copy_out_into_an_untouched_page_stays_in_ring() {
    let elf = native_exit_fixture("native_epoll_copyout.S");
    let outcome = try_run_pool_fixture_with_typed_failure(&elf, 64, ROOT_AFFINITY_LOADED)
        .unwrap_or_else(|failure| panic!("epoll copy-out run: {}", failure.error));
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    let forwarded = counters.forwarded[22].load(std::sync::atomic::Ordering::Acquire);
    assert_eq!(
        (outcome.run.exit_code, forwarded),
        (7, 0),
        "fixture stage (100 + errno: the first wait failed; see \
         native_epoll_copyout.S) and epoll_pwait host forwards"
    );
    assert_eq!(
        counters
            .refused
            .iter()
            .map(|c| c.load(std::sync::atomic::Ordering::Acquire))
            .sum::<u64>(),
        0,
        "the guest must run without ring refusals"
    );
}

#[test]
fn zone_epoll_pwait_blocks_until_child_pipe_write() {
    assert_zone_epoll_pipe_wake(&["-DUSE_EPOLL"]);
}

#[test]
fn zone_pipe_child_write_parent_read_moves_exact_byte() {
    let elf = native_exit_fixture_with_flags("native_pipe_child_write.S", &["-DREAD_CHILD"]);
    let outcome = try_run_pool_fixture_with_typed_failure(&elf, 64, ROOT_AFFINITY_IDLE_PEER)
        .unwrap_or_else(|failure| panic!("child write parent read: {}", failure.error));
    assert_eq!(outcome.run.exit_code, 0, "child write/parent read stage");
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    assert_eq!(
        counters.forwarded[63].load(std::sync::atomic::Ordering::Acquire),
        0
    );
    assert_eq!(
        counters.forwarded[64].load(std::sync::atomic::Ordering::Acquire),
        0
    );
}

/// #2361: `socketpair(AF_UNIX, SOCK_STREAM)` is a ring object on x86 too,
/// through the production CPL0 lane and the shared IPC venue: a forked
/// child writes its inherited end and the live parent reads the byte on
/// the other end. Before #2361 the x86 socketpair was a counted ENOSYS
/// (no x86 socket crossing): the fixture exited 90.
#[test]
fn zone_socketpair_child_write_parent_read_moves_exact_byte() {
    let elf = native_exit_fixture_with_flags(
        "native_pipe_child_write.S",
        &["-DREAD_CHILD", "-DSOCKETPAIR"],
    );
    let outcome = try_run_pool_fixture_with_typed_failure(&elf, 64, ROOT_AFFINITY_IDLE_PEER)
        .unwrap_or_else(|failure| panic!("socketpair child write parent read: {}", failure.error));
    assert_eq!(
        outcome.run.exit_code, 0,
        "socketpair (90), child write (errno) or parent read (92)"
    );
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    for ordinal in [63, 64, 199] {
        assert_eq!(
            counters.forwarded[ordinal].load(std::sync::atomic::Ordering::Acquire),
            0,
            "ordinal {ordinal} is served in ring"
        );
    }
}

/// #2361 on #2401's ring-wide FIOCLEX/FIONCLEX, through the production
/// CPL0 lane: a ring stream end is a ring description like any other, so
/// `ioctl(FIOCLEX)` and `ioctl(FIONCLEX)` on it set and clear its
/// close-on-exec flag in ring (`F_GETFD` reads it back) before the pair
/// carries the child's byte.
#[test]
fn zone_socketpair_end_fioclex_sets_and_clears_cloexec() {
    let elf = native_exit_fixture_with_flags(
        "native_pipe_child_write.S",
        &["-DREAD_CHILD", "-DSOCKETPAIR", "-DSOCKET_FIOCLEX"],
    );
    let outcome = try_run_pool_fixture_with_typed_failure(&elf, 64, ROOT_AFFINITY_IDLE_PEER)
        .unwrap_or_else(|failure| panic!("socketpair FIOCLEX: {}", failure.error));
    assert_eq!(
        outcome.run.exit_code, 0,
        "socketpair (90), FIOCLEX/FIONCLEX/F_GETFD (93), child write (errno) or parent read (92)"
    );
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    for ordinal in [25, 29, 199] {
        assert_eq!(
            counters.forwarded[ordinal].load(std::sync::atomic::Ordering::Acquire),
            0,
            "ordinal {ordinal} is served in ring"
        );
    }
}

/// #2385 review P0-1 and P0-2 on x86, through the production CPL0 lane and
/// the shared IPC venue: the shared stream read stops MSG_WAITALL at this
/// end's SHUT_RD and returns the buffered prefix (native Linux: 3, then 0),
/// and the shared zero-length write checks the stream's state (EPIPE after
/// the peer closed, MSG_NOSIGNAL) while a pipe's stays 0.
#[test]
fn zone_socketpair_terminal_receive_and_zero_length_write_states() {
    let elf = native_exit_fixture_with_flags(
        "native_pipe_child_write.S",
        &["-DSOCKETPAIR", "-DSOCKET_TERMINAL"],
    );
    let outcome = try_run_pool_fixture_with_typed_failure(&elf, 64, ROOT_AFFINITY_IDLE_PEER)
        .unwrap_or_else(|failure| panic!("socketpair terminal states: {}", failure.error));
    assert_eq!(
        outcome.run.exit_code, 0,
        "socketpair (90), WAITALL after SHUT_RD (94) or zero-length write (95)"
    );
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    for ordinal in [64, 199, 206, 207, 210] {
        assert_eq!(
            counters.forwarded[ordinal].load(std::sync::atomic::Ordering::Acquire),
            0,
            "ordinal {ordinal} is served in ring"
        );
    }
}

#[test]
fn zone_epoll_legacy_wait_blocks_until_child_pipe_write() {
    assert_zone_epoll_pipe_wake(&["-DUSE_EPOLL", "-DUSE_LEGACY_EPOLL"]);
}

#[test]
fn zone_epoll_pwait2_bad_timeout_returns_input_owner_fault() {
    assert_zone_epoll_pipe_wake(&["-DUSE_EPOLL", "-DEPOLL_INPUT_FAULT"]);
}

fn assert_zone_epoll_pipe_wake(flags: &[&str]) {
    let elf = native_exit_fixture_with_flags("native_pipe_poll_wake.S", flags);
    let outcome = try_run_pool_fixture_with_typed_failure(&elf, 64, ROOT_AFFINITY_IDLE_PEER)
        .unwrap_or_else(|failure| panic!("epoll pipe wake: {}", failure.error));
    assert_eq!(outcome.run.exit_code, 7, "epoll readiness/wake stage");
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    assert_eq!(
        counters
            .refused
            .iter()
            .map(|c| c.load(std::sync::atomic::Ordering::Acquire))
            .sum::<u64>(),
        0
    );
    for ordinal in [20, 21, 22] {
        assert_eq!(
            counters.forwarded[ordinal].load(std::sync::atomic::Ordering::Acquire),
            0,
            "epoll_create1, epoll_ctl, and epoll_pwait stay in ring"
        );
    }
}

#[test]
fn zone_pipe_ppoll_blocks_until_peer_write_and_preserves_pollfd() {
    zone_pipe_poll_wake(&[]);
}

#[test]
fn zone_pipe_poll_blocks_until_peer_write_and_preserves_pollfd() {
    zone_pipe_poll_wake(&["-DUSE_POLL"]);
}

#[test]
fn zone_pipe_poll_multi_fd_blocks_until_second_pipe_write() {
    zone_pipe_poll_wake(&["-DUSE_POLL", "-DMULTI_FD_POLL"]);
}

#[test]
fn zone_pipe_ppoll_multi_fd_blocks_until_second_pipe_write() {
    zone_pipe_poll_wake(&["-DMULTI_FD_POLL"]);
}

#[test]
fn zone_pipe_poll_alias_does_not_widen_interest() {
    zone_pipe_poll_wake(&["-DUSE_POLL", "-DALIAS_MIXED_EVENTS_POLL"]);
}

#[test]
fn zone_pipe_ppoll_alias_does_not_widen_interest() {
    zone_pipe_poll_wake(&["-DALIAS_MIXED_EVENTS_POLL"]);
}

#[test]
fn zone_pipe_ppoll_blocks_until_last_writer_closes() {
    zone_pipe_poll_wake(&["-DWAKE_BY_CLOSE"]);
}

#[test]
fn zone_pipe_poll_blocks_until_last_writer_closes() {
    zone_pipe_poll_wake(&["-DUSE_POLL", "-DWAKE_BY_CLOSE"]);
}

/// Pinning parent and child to CPU 0 (`ROOT_AFFINITY_LOADED`) keeps the forked
/// child queued behind the running parent until the parent parks in `ppoll`,
/// deterministically forcing the parent-first interleaving without any sleep.
#[test]
fn zone_pipe_ppoll_loaded_affinity_parks_before_last_writer_closes() {
    zone_pipe_poll_wake_with_affinity(
        &["-DWAKE_BY_CLOSE", "-DNO_CHILD_SLEEP"],
        ROOT_AFFINITY_LOADED,
    );
}

#[test]
fn zone_pipe_poll_loaded_affinity_parks_before_last_writer_closes() {
    zone_pipe_poll_wake_with_affinity(
        &["-DUSE_POLL", "-DWAKE_BY_CLOSE", "-DNO_CHILD_SLEEP"],
        ROOT_AFFINITY_LOADED,
    );
}

#[test]
fn zone_pipe_ppoll_zero_timeout_returns_immediately() {
    zone_pipe_poll_wake(&["-DWAKE_BY_CLOSE", "-DZERO_TIMEOUT"]);
}

#[test]
fn zone_pipe_poll_zero_timeout_returns_immediately() {
    zone_pipe_poll_wake(&["-DUSE_POLL", "-DWAKE_BY_CLOSE", "-DZERO_TIMEOUT"]);
}

fn run_poll_revents_only_fixture(flags: &[&str]) {
    let elf = native_exit_fixture_with_flags("native_poll_revents_only.S", flags);
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o755);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .output()
        .expect("run native oracle");
    assert_eq!(
        native.status.code(),
        Some(0),
        "native Linux oracle failed (flags={flags:?}): {:?}",
        native.status
    );

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(try_run_pool_fixture_with_root_affinity(
            &elf,
            512,
            kvm_pool_fixture::ROOT_AFFINITY_ANY,
        ));
    });
    let outcome = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("CPL0 poll revents witness hung past 10 s")
        .expect("CPL0 poll revents witness refused");
    assert_eq!(
        outcome.run.exit_code, 0,
        "CPL0 poll revents witness failed at stage {} (flags={flags:?}; see native_poll_revents_only.S)",
        outcome.run.exit_code
    );
}

#[test]
fn x86_cpl0_poll_and_ppoll_write_only_writable_revents_page() {
    run_poll_revents_only_fixture(&["-DREADONLY_INPUT_PAGE"]);
}

#[test]
fn x86_cpl0_poll_preserves_fields_changed_during_host_wait() {
    run_poll_revents_only_fixture(&[]);
}

#[test]
fn zone_pipe_ppoll_finite_timeout_expires() {
    zone_pipe_poll_wake(&["-DWAKE_BY_CLOSE", "-DFINITE_TIMEOUT"]);
}

#[test]
fn zone_pipe_poll_finite_timeout_expires() {
    zone_pipe_poll_wake(&["-DUSE_POLL", "-DWAKE_BY_CLOSE", "-DFINITE_TIMEOUT"]);
}

#[test]
fn zone_pipe_ppoll_finite_timeout_writer_close_wins() {
    zone_pipe_poll_wake(&[
        "-DWAKE_BY_CLOSE",
        "-DNO_CHILD_SLEEP",
        "-DFINITE_TIMEOUT_LONG",
    ]);
}

#[test]
fn zone_pipe_poll_finite_timeout_writer_close_wins() {
    zone_pipe_poll_wake(&[
        "-DUSE_POLL",
        "-DWAKE_BY_CLOSE",
        "-DNO_CHILD_SLEEP",
        "-DFINITE_TIMEOUT_LONG",
    ]);
}

fn private_file_fixture(cow: bool) {
    private_file_fixture_with(cow, &[], 0);
}

fn private_file_fixture_with(cow: bool, scenario: &[&str], open_flags: u64) {
    let dir = tempfile::tempdir().expect("private source directory");
    let path = dir.path().join("source");
    let mut bytes = vec![0x37; 4096];
    bytes[0] = 0x41;
    bytes[4095] = 0x5a;
    std::fs::write(&path, &bytes).expect("private source file");
    let define = format!("-DFILE_PATH=\"{}\"", path.display());
    let mut flags = vec![define.as_str()];
    flags.extend_from_slice(scenario);
    if cow {
        flags.push("-DCOW_WRITE");
    }
    let mut oracle_flags = flags.clone();
    if scenario.contains(&"-DEXPECT_SOURCE_LIMIT") {
        oracle_flags.push("-DNATIVE_SOURCE_LIMIT_CONTROL");
    }
    let elf = native_exit_fixture_with_flags("native_private_file.S", &oracle_flags);
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o700);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .output()
        .expect("bounded native oracle");
    let expects_bus = scenario.contains(&"-DEXPECT_BUS");
    if expects_bus {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(native.status.signal(), Some(7), "native SIGBUS control");
    } else {
        assert!(
            native.status.success(),
            "native oracle: {:?}",
            native.status
        );
    }
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/"))
            .expect("host filesystem"),
    ));
    // File opening has a separate native-service binding. Seed this exact
    // task's real descriptor through production dispatch before guest entry,
    // so the witness isolates mmap and its physical fault service.
    let root = dispatcher.capture_one_task_context().expect("source task");
    let mut path_bytes = path.as_os_str().as_encoded_bytes().to_vec();
    path_bytes.push(0);
    let mut setup_memory = carrick_kernel::dispatch::LinearMemory::new(0x4000, path_bytes);
    let opened = dispatcher
        .dispatch(
            &root,
            carrick_kernel::dispatch::SyscallRequest::new(
                56,
                carrick_kernel::compat::SyscallArgs::from([
                    (-100_i64) as u64,
                    0x4000,
                    open_flags,
                    0,
                    0,
                    0,
                ]),
            ),
            &mut setup_memory,
            &carrick_kernel::compat::CompatReporter::default(),
        )
        .expect("production source open");
    let carrick_kernel::dispatch::DispatchOutcome::Returned { value: fd } = opened else {
        panic!("source open failed: {opened:?}");
    };
    assert_eq!(fd, 3);
    let preopened = format!("-DPREOPENED_FD={fd}");
    flags.push(&preopened);
    let elf = native_exit_fixture_with_flags("native_private_file.S", &flags);
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
        &program,
        if scenario.contains(&"-DEXPECT_SOURCE_LIMIT") {
            4096
        } else {
            128
        },
        ROOT_AFFINITY_LOADED,
        |_| {},
        dispatcher,
    )
    .expect("private mapping production runtime");
    assert_eq!(
        outcome.run.exit_code,
        if expects_bus { 135 } else { 0 },
        "31=open, 32=mmap, 33=bytes; run={:?}",
        outcome.run
    );
    if scenario.contains(&"-DEXPECT_SOURCE_LIMIT") {
        let witness = outcome
            .run
            .report
            .execution_witness
            .as_ref()
            .expect("source-bound execution population");
        let crossings = witness
            .host_forward_families
            .iter()
            .find(|row| row.family == "host-file")
            .expect("private-source host service");
        // 1,024 admitted sources, one errno-12 request, then one request
        // releasing the unmapped source and admitting its replacement.
        // Metadata growth must retain its original source, not stage again.
        assert_eq!(crossings.count, 1026);
        assert!(witness.guest_refusal_families.is_empty());
        assert!(!outcome.run.trap_limit_hit);
        assert!(outcome.run.stdout.is_empty());
        assert!(outcome.run.stderr.is_empty());
    }
    assert_eq!(std::fs::read(&path).expect("source after guest"), bytes);
}

#[test]
fn private_file_read_only_faults_in_source_bytes() {
    private_file_fixture(false);
}

#[test]
fn private_file_write_preserves_source_bytes() {
    private_file_fixture(true);
}

#[test]
fn private_file_write_only_mapping_returns_eacces() {
    private_file_fixture_with(
        false,
        &["-DEXPECT_ACCESS_FAILURE"],
        carrick_abi::LINUX_O_WRONLY,
    );
}

#[test]
fn private_file_path_only_mapping_returns_ebadf() {
    private_file_fixture_with(false, &["-DEXPECT_PATH_FAILURE"], carrick_abi::LINUX_O_PATH);
}

#[test]
fn private_file_child_first_touch_after_parent_unmap() {
    private_file_fixture_with(true, &["-DCHILD_FIRST_TOUCH"], 0);
}

/// #1846: `MADV_DONTNEED` over a written private file page discards the
/// private copy; the next read faults the file's bytes in again.
#[test]
fn private_file_dontneed_restores_source_bytes() {
    private_file_fixture_with(true, &["-DDONTNEED_RESTORES"], 0);
}

/// #1846: the same discard in a live native child, served in ring.
#[test]
fn private_file_child_dontneed_restores_source_bytes() {
    private_file_fixture_with(true, &["-DCHILD_FIRST_TOUCH", "-DDONTNEED_RESTORES"], 0);
}

#[test]
fn private_file_page_beyond_eof_delivers_sigbus() {
    private_file_fixture_with(false, &["-DEXPECT_BUS"], 0);
}

/// Reach the retained-source bound through production mmap admission, report
/// ENOMEM, then reclaim a source and admit another mapping. An earlier
/// metadata/admission failure must remain visible rather than skipping the bound.
#[test]
fn private_file_source_limit_returns_enomem() {
    private_file_fixture_with(false, &["-DEXPECT_SOURCE_LIMIT"], 0);
}

#[test]
fn serial_host_loader_open_close_reopen_uses_one_native_descriptor_namespace() {
    loader_reopen_with_publication(false);
}

#[test]
fn serial_host_loader_open_survives_colliding_publication() {
    loader_reopen_with_publication(true);
}

fn loader_reopen_with_publication(contended: bool) {
    let dir = tempfile::tempdir().expect("loader file directory");
    let path = dir.path().join("library");
    std::fs::write(&path, b"loader library").expect("loader source file");
    let define = format!("-DFILE_PATH=\"{}\"", path.display());
    let elf = native_exit_fixture_with_flags("native_loader_reopen.S", &[&define]);
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o700);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .output()
        .expect("bounded native loader control");
    assert!(native.status.success(), "native result: {native:?}");
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/"))
            .expect("host filesystem"),
    ));
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let key = dispatcher
        .capture_one_task_context()
        .expect("root")
        .resources()
        .files()
        .id()
        .raw();
    let (release, released) = std::sync::mpsc::channel();
    let outcome = std::thread::scope(|scope| {
        let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
            &program,
            128,
            ROOT_AFFINITY_LOADED,
            |carrier| {
                if !contended {
                    return;
                }
                let backing = carrier.ipc_table_map().expect("retained map");
                let map = backing.table_map();
                let home = |key: u64| {
                    (key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) as usize
                        % carrick_el1_abi::ipc_tables::IPC_TABLE_MAP_ENTRIES
                };
                let blocker = (1..u64::MAX)
                    .find(|other| *other != key && home(*other) == home(key))
                    .expect("collision");
                let raw = map.withdraw_table(key).expect("root binding");
                map.publish(blocker, raw).expect("blocker");
                map.publish(key, raw).expect("displaced root binding");
                let (ready, entered) = std::sync::mpsc::channel();
                scope.spawn(move || {
                    use carrick_el1_abi::ipc_tables::{
                        IPC_TABLE_MAP_ENTRIES, IpcTableMap, IpcTableMapEntry,
                    };
                    use std::sync::atomic::{AtomicU64, Ordering};
                    let map = backing.table_map();
                    // Test-only fault injection into repr(C) shared storage. The
                    // entries follow the aligned header; seq is each entry's
                    // first word. No guest runs until the odd sequence is visible.
                    let offset = std::mem::size_of::<IpcTableMap>()
                        - IPC_TABLE_MAP_ENTRIES * std::mem::size_of::<IpcTableMapEntry>()
                        + home(blocker) * std::mem::size_of::<IpcTableMapEntry>();
                    // SAFETY: retained backing keeps this aligned atomic live;
                    // the blocker has no other publisher during this schedule.
                    let seq = unsafe {
                        &*((map as *const IpcTableMap)
                            .cast::<u8>()
                            .add(offset)
                            .cast::<AtomicU64>())
                    };
                    seq.fetch_add(1, Ordering::Release);
                    ready.send(()).expect("reader alive");
                    let result = released.recv_timeout(std::time::Duration::from_secs(5));
                    seq.fetch_add(1, Ordering::Release);
                    map.withdraw_table(blocker).expect("remove blocker");
                    result.expect("guest completed while publisher held");
                });
                entered
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .expect("publisher entered");
            },
            dispatcher,
        );
        if contended {
            release.send(()).expect("publisher alive");
        }
        outcome.expect("production loader runtime")
    });
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    let refusals: u64 = counters
        .refused
        .iter()
        .map(|counter| counter.load(std::sync::atomic::Ordering::Acquire))
        .sum();
    assert_eq!(
        refusals, 0,
        "native syscall refusal counters; run={:?}",
        outcome.run
    );
    assert_eq!(
        outcome.run.exit_code, 0,
        "open returns its errno as the exit code; 42=close failure, 43=fd reuse failure: {:?}",
        outcome.run
    );
    assert!(!outcome.run.trap_limit_hit);
    let witness = outcome
        .run
        .report
        .execution_witness
        .expect("KVM execution population");
    assert_eq!(witness.backend, "kvm-x86-cpl0");
    assert_eq!(witness.guest_entries, 7, "three pairs and exit_group");
    assert!(witness.guest_refusal_families.is_empty());
}

/// #1714: glibc's dynamic loader as the run root, on the production CPL0
/// path. The root opens a library in its ring namespace, then reads, preads,
/// seeks, `fstat`s (x86's 144-byte record) and `AT_EMPTY_PATH`-stats that
/// descriptor there, reports through `writev`, and narrows a page of its own
/// ELF image with the RELRO `mprotect`. Before the fix every descriptor call
/// went to the host table (EBADF, exit 11), `writev` and the image
/// `mprotect` were counted ENOSYS (exit 18, 19), and every staged output came
/// back EFAULT.
#[test]
fn serial_host_root_loader_reads_stats_and_protects_through_the_ring() {
    let dir = tempfile::tempdir().expect("loader file directory");
    let path = dir.path().join("library");
    std::fs::write(&path, b"loader library").expect("loader source file");
    let define = format!("-DFILE_PATH=\"{}\"", path.display());
    let out = dir.path().join("written");
    let out_define = format!("-DOUT_PATH=\"{}\"", out.display());
    let elf = native_exit_fixture_with_flags("native_root_loader_io.S", &[&define, &out_define]);
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o700);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .output()
        .expect("bounded native loader control");
    assert!(native.status.success(), "native result: {native:?}");
    assert_eq!(native.stdout, b"wv-ok\n");
    std::fs::remove_file(&out).expect("native control output");
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/"))
            .expect("host filesystem"),
    ));
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
        &program,
        128,
        ROOT_AFFINITY_LOADED,
        |_| {},
        dispatcher,
    )
    .expect("production loader runtime");
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    let refused: Vec<(usize, u64)> = counters
        .refused
        .iter()
        .enumerate()
        .map(|(nr, counter)| (nr, counter.load(std::sync::atomic::Ordering::Acquire)))
        .filter(|(_, count)| *count != 0)
        .collect();
    assert_eq!(
        (outcome.run.exit_code, refused.as_slice()),
        (0, &[][..]),
        "exit is the failed step (11 read, 15/16 fstat, 17 newfstatat, 18 writev, \
         19 mprotect, 22 write); refusals are (x86 nr, count): {:?}",
        outcome.run
    );
    assert_eq!(outcome.run.stdout, native.stdout);
    assert_eq!(std::fs::read(&out).expect("guest output"), b"data");
    assert!(!outcome.run.trap_limit_hit);
}

/// #2418: the run's injected `/etc/resolv.conf` read by the root on the
/// production CPL0 path. The image ships its own file; the run's resolver
/// snapshot replaces it, as Docker's bind mount does. The guest opens it,
/// reads it, writes what it read to stdout, and a second read is end of file.
/// Before the carrier read was served the open succeeded but the read was a
/// counted ENOSYS (exit 11, -38). No in-test native oracle applies: the
/// injection is Carrick's, and Docker's `--network host` oracle shows the
/// same file semantics.
#[test]
fn serial_host_root_reads_the_injected_resolv_conf_over_the_images() {
    let lower = tempfile::tempdir().expect("image root directory");
    std::fs::create_dir(lower.path().join("etc")).expect("image /etc");
    std::fs::write(
        lower.path().join("etc/resolv.conf"),
        b"nameserver 203.0.113.9\n",
    )
    .expect("image resolv.conf");
    let rootfs = carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path())
        .expect("immutable image rootfs");
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::with_rootfs(rootfs);
    dispatcher.set_host_resolver_snapshot(&carrick_vfs::HostResolverSnapshot::from_resolv_conf(
        "nameserver 192.0.2.53\n",
    ));
    let elf = native_exit_fixture_with_flags("native_resolv_read.S", &[]);
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
        &program,
        128,
        ROOT_AFFINITY_LOADED,
        |_| {},
        dispatcher,
    )
    .expect("production resolv.conf runtime");
    let failed = outcome
        .run
        .stderr
        .get(..8)
        .map(|raw| i64::from_le_bytes(raw.try_into().expect("8 bytes")));
    assert_eq!(
        (outcome.run.exit_code, failed),
        (0, None),
        "exit is the failed step (10 open, 11 read, 12 write, 13 second read) \
         and its result: {:?}",
        outcome.run
    );
    let text = String::from_utf8(outcome.run.stdout.clone()).expect("resolv.conf text");
    assert!(
        text.lines().any(|line| line == "nameserver 192.0.2.53"),
        "{text:?}"
    );
    assert!(!text.contains("203.0.113.9"), "{text:?}");
    assert!(!outcome.run.trap_limit_hit);
}

/// Run one `native_ring_descriptors.S` mode on the production CPL0 path,
/// after the native oracle exits 0 with it. Returns the guest's exit code
/// (the failed step) and its nonzero refusal counters as (x86 nr, count).
fn ring_descriptor_run(mode: &str) -> (i32, Vec<(usize, u64)>) {
    let dir = tempfile::tempdir().expect("ring descriptor directory");
    let path = dir.path().join("library");
    std::fs::write(&path, b"loader library").expect("ring descriptor file");
    let file = format!("-DFILE_PATH=\"{}\"", path.display());
    let directory = format!("-DDIR_PATH=\"{}\"", dir.path().display());
    let oracle_elf =
        native_exit_fixture_with_flags("native_ring_descriptors.S", &[mode, &file, &directory]);
    let sibling = dir.path().join("parent-sibling");
    if mode == "-DDIRFD" {
        std::fs::write(&sibling, []).expect("parent's sibling file");
    }
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &oracle_elf, 0o700);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .output()
        .expect("bounded native ring descriptor control");
    assert!(native.status.success(), "{mode} native result: {native:?}");
    let elf = if mode == "-DHOST_IOCTL" {
        native_exit_fixture_with_flags(
            "native_ring_descriptors.S",
            &[mode, "-DCARRICK_GUEST", &file, &directory],
        )
    } else {
        oracle_elf
    };
    if mode == "-DDIRFD" {
        assert!(!sibling.exists(), "the native parent removed its sibling");
        std::fs::write(&sibling, []).expect("parent's sibling file for Carrick");
    }
    if mode == "-DXATTRS" {
        std::fs::remove_file(&path).expect("detach the native control's xattrs");
        std::fs::write(&path, b"loader library").expect("new Carrick fixture file");
    }
    if matches!(mode, "-DFILEOPS" | "-DVECTORS") {
        std::fs::write(&path, b"loader library").expect("reset native control's file");
    }
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/"))
            .expect("host filesystem"),
    ));
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
        &program,
        128,
        ROOT_AFFINITY_LOADED,
        |_| {},
        dispatcher,
    )
    .expect("ring descriptor production runtime");
    assert!(!outcome.run.trap_limit_hit, "{mode}: {:?}", outcome.run);
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    let refused = counters
        .refused
        .iter()
        .enumerate()
        .map(|(nr, counter)| (nr, counter.load(std::sync::atomic::Ordering::Acquire)))
        .filter(|(_, count)| *count != 0)
        .collect();
    (outcome.run.exit_code, refused)
}

/// #2138 P0-1: a bad descriptor on a ring-served call is the ring's EBADF.
/// The run root's `writev`, `getdents64` and `statx(AT_EMPTY_PATH)` on fd
/// -1 and on a closed descriptor each return -EBADF (9) with no refusal.
/// Red before the fix: an absent descriptor declined the stage, so these
/// calls, which have no x86 host crossing, were counted ENOSYS (exit 20).
#[test]
fn serial_host_root_bad_descriptor_on_ring_served_calls_is_ebadf() {
    assert_eq!(
        ring_descriptor_run("-DBAD_FD"),
        (0, vec![]),
        "exit is the failed step (20-22 fd -1, 30-32 closed fd: writev, getdents64, \
         statx); refusals are (x86 nr, count)"
    );
}

/// #2138 P0-2: the run root opens a directory in its ring namespace and
/// `getdents64` copies its `linux_dirent64` entries out, then reports the
/// end. Red on main: root `getdents64` was a counted ENOSYS (exit 31).
#[test]
fn serial_host_root_getdents64_lists_a_ring_directory() {
    assert_eq!(
        ring_descriptor_run("-DROOT_DIR"),
        (0, vec![]),
        "exit is the failed step (30 open, 31 getdents64, 32 no \"library\", 33 not at \
         the end); refusals are (x86 nr, count)"
    );
}

/// #2138 P0-2: a fork child's inherited ring descriptors are served in
/// ring. The run root opens a file and a directory in its ring namespace and
/// forks; the child reads, preads (keeping the cursor), seeks, `fstat`s (x86
/// layout) and `getdents64`s them. Red on main: the descendant's `read`
/// crossed with no host task context and was refused (exit 51).
#[test]
fn serial_host_fork_child_reads_its_inherited_ring_descriptors() {
    assert_eq!(
        ring_descriptor_run("-DCHILD"),
        (0, vec![]),
        "exit is the failed step (38/39 root opens, 40-42 fork and wait, 51 read, \
         52 pread64, 53/54 lseek, 55/56 fstat, 61-63 getdents64); refusals are \
         (x86 nr, count)"
    );
}

/// The production CPL0 child uses the inherited directory description.
#[test]
fn serial_host_fork_child_resolves_relative_paths_through_dirfds() {
    assert_eq!(
        ring_descriptor_run("-DDIRFD"),
        (0, vec![]),
        "70 mkdirat, 71 openat, 72 newfstatat, 73 renameat, 74 unlinkat file, \
         75 unlinkat directory, 76 second directory fd, 77 parent's sibling unlinkat, \
         87 symlinkat, 88 readlinkat, 89 unlinkat symlink"
    );
}

/// The CPL0 fork child operates on the ring file's pinned description.
#[test]
fn serial_host_fork_child_syncs_and_queries_its_host_file() {
    assert_eq!(
        ring_descriptor_run("-DFILEOPS"),
        (0, vec![]),
        "78 writable openat, 79 fsync, 80 fdatasync, 81 sync_file_range, 82 syncfs, \
         83 statfs, 84 fstatfs, 85 fallocate, 86 allocated file size"
    );
}

/// Positional scatter and gather through the production CPL0 ring.
#[test]
fn serial_host_fork_child_uses_positioned_and_vectored_io() {
    assert_eq!(
        ring_descriptor_run("-DVECTORS"),
        (0, vec![]),
        "91 open, 92 seed bytes, 93 pwrite64, 94 pwritev, 95 preadv, \
         96 positional cursor, 97 rewind, 98 readv"
    );
}

/// A native fork child reads an xattr back through its filesystem name.
#[test]
fn serial_host_fork_child_uses_host_file_xattrs() {
    assert_eq!(
        ring_descriptor_run("-DXATTRS"),
        (0, vec![]),
        "101 listxattr empty, 102 fsetxattr, 103 getxattr length, 104 flistxattr, \
         111 getxattr on a writable but untouched page, 112 getxattr payload"
    );
}

/// Host-backed implicit stdio updates its guest OFD flags through FIONBIO;
/// an unlisted request stays a counted ENOSYS refusal.
#[test]
fn serial_host_fork_child_uses_allowlisted_host_ioctls() {
    assert_eq!(
        ring_descriptor_run("-DHOST_IOCTL"),
        (0, vec![(16, 1)]),
        "105 FIONBIO stdout, 106 F_GETFL, 107 unlisted ioctl ENOSYS, \
         108 TCGETS regular file, 109 pipe2, 110 TCGETS pipe"
    );
}

/// One `native_file_metadata.S` report: (exit code, step bytes, nonzero
/// refusal counters as (x86 nr, count)). `oracle` runs the fixture natively.
type FileMetadataReport = (i32, Vec<u8>, Vec<(usize, u64)>);

/// Run one `native_file_metadata.S` mode natively and on the production
/// CPL0 path, each against its own fresh file and lock path. Returns
/// (native report, carrick report).
fn file_metadata_run(flags: &[&str]) -> (FileMetadataReport, FileMetadataReport) {
    ring_file_fixture_run("native_file_metadata.S", flags, |dir, name| {
        let path = dir.join(format!("{name}-script"));
        std::fs::write(&path, b"#!/usr/local/bin/python3.12\n").expect("script file");
        let lock = dir.join(format!("{name}-lock"));
        vec![
            format!("-DFILE_PATH=\"{}\"", path.display()),
            format!("-DLOCK_PATH=\"{}\"", lock.display()),
        ]
    })
}

/// Run one mode of a ring-file fixture natively and on the production CPL0
/// path. `defines(dir, name)` prepares that run's own files in `dir` and
/// returns the fixture's path defines. Returns (native report, carrick
/// report).
fn ring_file_fixture_run(
    fixture: &str,
    flags: &[&str],
    defines: impl Fn(&std::path::Path, &str) -> Vec<String>,
) -> (FileMetadataReport, FileMetadataReport) {
    // Under `/tmp`, whose ancestors anyone may search: a fixture that drops
    // its uid still resolves its files (`$TMPDIR` may sit below a 0700
    // directory only the oracle's user may search).
    let dir = tempfile::tempdir_in("/tmp").expect("ring file fixture directory");
    let run = |name: &str, native: bool| -> FileMetadataReport {
        let defines = defines(dir.path(), name);
        let mut all: Vec<&str> = defines.iter().map(String::as_str).collect();
        all.extend_from_slice(flags);
        let elf = native_exit_fixture_with_flags(fixture, &all);
        if native {
            native_file_report(dir.path(), name, &elf)
        } else {
            production_file_report(&elf)
        }
    };
    (run("native", true), run("carrick", false))
}

/// Run a file fixture natively as the oracle, bounded.
fn native_file_report(dir: &std::path::Path, name: &str, elf: &[u8]) -> FileMetadataReport {
    let oracle = dir.join(format!("{name}-oracle"));
    carrick_test_support::executable::write_executable_mode(&oracle, elf, 0o700);
    let out = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("bounded native file oracle");
    (out.status.code().unwrap_or(-1), out.stdout, Vec::new())
}

/// Run a file fixture on the production CPL0 path against the host
/// filesystem, reporting its exit, stdout and nonzero refusal counters.
fn production_file_report(elf: &[u8]) -> FileMetadataReport {
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/"))
            .expect("host filesystem"),
    ));
    let program = carrick_mem::elf::ElfProgram::load(elf, 62, &|_| None).expect("ELF");
    let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
        &program,
        128,
        ROOT_AFFINITY_LOADED,
        |_| {},
        dispatcher,
    )
    .expect("file fixture production runtime");
    assert!(!outcome.run.trap_limit_hit, "{:?}", outcome.run);
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    let refused = counters
        .refused
        .iter()
        .enumerate()
        .map(|(nr, counter)| (nr, counter.load(std::sync::atomic::Ordering::Acquire)))
        .filter(|(_, count)| *count != 0)
        .collect();
    (outcome.run.exit_code, outcome.run.stdout.clone(), refused)
}

/// Steps 1-5 of `native_file_metadata.S` (open, FIOCLEX, F_GETFD, FIONCLEX,
/// F_GETFD) and whether any `ioctl` (x86 16) was refused.
fn cloexec_steps(report: &FileMetadataReport) -> (i32, Vec<u8>, bool) {
    (
        report.0,
        report.1.get(..5).unwrap_or(&report.1).to_vec(),
        report.2.iter().any(|(nr, _)| *nr == 16),
    )
}

/// #231 parity (pip): CPython `fopen`s the script and marks it close-on-exec
/// with `ioctl(fd, FIOCLEX)`. The run root's file is a ring descriptor; red
/// on main: both ioctls were counted ENOSYS (steps 2 and 4 byte 38), and
/// `pip` died with "can't open file ...: [Errno 38]". The remaining steps
/// (fchmod, fchown, record locks, flock) are the reported follow-up census.
#[test]
fn serial_host_root_ioctl_cloexec_on_a_ring_file_matches_native() {
    let (native, carrick) = file_metadata_run(&[]);
    assert_eq!(native.0, 0, "native oracle: {native:?}");
    assert_eq!(
        cloexec_steps(&carrick),
        cloexec_steps(&native),
        "(exit, steps 1-5 errno or F_GETFD value, ioctl refused); full census: {carrick:?}"
    );
}

/// #231 parity (pip): the same calls in a fork child, whose descriptor
/// namespace is the ring's.
#[test]
fn serial_host_fork_child_ioctl_cloexec_on_a_ring_file_matches_native() {
    let (native, carrick) = file_metadata_run(&["-DCHILD"]);
    assert_eq!(native.0, 0, "native oracle: {native:?}");
    assert_eq!(
        cloexec_steps(&carrick),
        cloexec_steps(&native),
        "(exit, steps 1-5 errno or F_GETFD value, ioctl refused); full census: {carrick:?}"
    );
}

/// Run one `native_file_attr.S` mode natively and on the production CPL0
/// path, each against its own fresh mode-0644 file. The directory is
/// searchable by anyone, so a caller that dropped to uid 65534 still
/// resolves the file (the oracle's user owns it either way). A root caller
/// takes the oracle's egid and one other of its groups, so the group
/// changes after the drop are the ones the oracle may make.
fn file_attr_run(flags: &[&str]) -> (FileMetadataReport, FileMetadataReport) {
    let (drop_gid, alt_gid) = oracle_groups();
    ring_file_fixture_run("native_file_attr.S", flags, |dir, name| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
            .expect("searchable fixture directory");
        let path = dir.join(format!("{name}-file"));
        std::fs::write(&path, b"apt status\n").expect("attribute file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("file mode 0644");
        let nosearch = dir.join(format!("{name}-nosearch"));
        std::fs::create_dir(&nosearch).expect("no-search directory");
        std::fs::set_permissions(&nosearch, std::fs::Permissions::from_mode(0o600))
            .expect("no-search directory mode 0600");
        vec![
            format!("-DFILE_PATH=\"{}\"", path.display()),
            format!(
                "-DLINK_PATH=\"{}\"",
                dir.join(format!("{name}-link")).display()
            ),
            format!(
                "-DMISSING_PATH=\"{}\"",
                dir.join(format!("{name}-missing")).display()
            ),
            format!("-DNOTDIR_PATH=\"{}/x\"", path.display()),
            format!("-DNOSEARCH_PATH=\"{}/x\"", nosearch.display()),
            format!("-DDROP_GID={drop_gid}"),
            format!("-DALT_GID={alt_gid}"),
        ]
    })
}

/// The oracle user's egid and another group it is in (its egid again when
/// it has none other than root's).
fn oracle_groups() -> (u32, u32) {
    // SAFETY: getegid and getgroups write only into the sized buffer.
    let egid = unsafe { libc::getegid() };
    let mut groups = [0 as libc::gid_t; 256];
    let count = unsafe { libc::getgroups(groups.len() as i32, groups.as_mut_ptr()) };
    assert!(count >= 0, "getgroups: {}", std::io::Error::last_os_error());
    let alt = groups[..count as usize]
        .iter()
        .copied()
        .find(|&gid| gid != egid && gid != 0)
        .unwrap_or(egid);
    (egid, alt)
}

/// A `native_file_attr.S` report as (exit, the first `steps` step bytes,
/// the chmod and chown family's refusal counters: x86 chmod 90, fchmod 91,
/// chown 92, fchown 93, lchown 94, fchownat 260, fchmodat 268, fchmodat2
/// 452).
fn attr_steps(report: &FileMetadataReport, steps: usize) -> (i32, Vec<u8>, Vec<(usize, u64)>) {
    (
        report.0,
        report.1.get(..steps).unwrap_or(&report.1).to_vec(),
        report
            .2
            .iter()
            .copied()
            .filter(|(nr, _)| matches!(nr, 90..=94 | 260 | 268 | 452))
            .collect(),
    )
}

/// #231 parity (apt): `fchmod`/`fchown` of the run root's ring file, its
/// path `fchmodat`/`fchownat` (and the legacy x86 `chmod`/`chown`/`lchown`),
/// their EBADF, ENOENT and EOPNOTSUPP answers, and the legacy calls'
/// ENOENT, ENOTDIR, EFAULT and ENAMETOOLONG, against the native oracle.
/// Red on main: the ring-file calls and the legacy numbers were counted
/// ENOSYS. Steps 31-50 (ownership and EPERM/EACCES after the root drops to
/// uid 65534) are not compared here: the run root's filesystem calls are served under
/// its host task's credentials, which its ring `setresuid` does not reach
/// (root resource authority transfer, #1861). The fork child, whose
/// credentials the ring owns, covers EPERM.
#[test]
fn serial_host_root_chmod_chown_on_ring_files_matches_native() {
    let (native, carrick) = file_attr_run(&[]);
    assert_eq!(native.0, 0, "native oracle: {native:?}");
    assert_eq!(
        attr_steps(&carrick, 30),
        attr_steps(&native, 30),
        "(exit, step bytes, chmod/chown refusals); full report: {carrick:?}"
    );
}

/// #231 parity (apt): the same calls in a fork child, whose descriptors and
/// path calls are the ring's. apt's `chown ... (38)` and `chmod 0755 ...
/// (38)` were this child's `fchownat`/`fchmodat`, unclaimed on main. After
/// the child drops to uid 65534 it still owns the file and the link:
/// chown(2) lets it "change" the uid to its own and the group to one it is
/// in (steps 31-39, EPERM on the PR's first head), lchown changes the link
/// and chown the file it names, and a non-owner or a foreign uid or group
/// is EPERM; a directory it may not search is EACCES.
#[test]
fn serial_host_fork_child_chmod_chown_on_ring_files_matches_native() {
    let (native, carrick) = file_attr_run(&["-DCHILD"]);
    assert_eq!(native.0, 0, "native oracle: {native:?}");
    assert_eq!(
        attr_steps(&carrick, usize::MAX),
        attr_steps(&native, usize::MAX),
        "(exit, step bytes, chmod/chown refusals); full report: {carrick:?}"
    );
}

/// #231 parity (apt's lock files): the run root and its fork child contend
/// POSIX record locks and `flock(2)` on one host file, in one lock table.
/// `native_record_lock.S` covers cross-process F_SETLK refusal, F_GETLK's
/// holder and `l_pid`, a child F_SETLKW parked until the root unlocks,
/// release on close of any fd of the file and at exit, and flock conflict
/// between open file descriptions until the holder's last close. Red on
/// main: the fork child's fcntl(F_SETLK) and flock on a ring descriptor were
/// a counted ENOSYS.
#[test]
fn serial_host_root_and_fork_child_contend_record_locks_and_flock() {
    bounded_witness(
        "serial_host_root_and_fork_child_contend_record_locks_and_flock",
        || {
            let (native, carrick) =
                ring_file_fixture_run("native_record_lock.S", &[], |dir, name| {
                    vec![format!(
                        "-DLOCK_PATH=\"{}\"",
                        dir.join(format!("{name}-lock")).display()
                    )]
                });
            assert_eq!(native.0, 0, "native oracle: {native:?}");
            assert_eq!(native.1.len(), 34, "native oracle: {native:?}");
            assert_eq!(
                (carrick.0, &carrick.1, &carrick.2),
                (native.0, &native.1, &Vec::new()),
                "(exit, child then parent step bytes, refused counters)"
            );
        },
    );
}

/// #231: a record lock belongs to its process across that process's threads
/// and exits (`native_record_lock.S -DLIFECYCLE`). A fork child's CLONE_THREAD
/// worker takes the lock and raw-exits (a non-last thread's exit): the lock
/// stays, held by the child's pid. dup2(2) over a descriptor of the file
/// releases it. The parent then parks in F_SETLKW on the lock the child took
/// again, until the child's exit_group(2), with a worker still running,
/// releases it and wakes the parent. Compared with the native oracle.
#[test]
fn serial_host_fork_child_record_lock_outlives_its_thread_and_ends_with_dup2_and_exit_group() {
    bounded_witness(
        "serial_host_fork_child_record_lock_outlives_its_thread_and_ends_with_dup2_and_exit_group",
        || {
            let (native, carrick) =
                ring_file_fixture_run("native_record_lock.S", &["-DLIFECYCLE"], |dir, name| {
                    vec![format!(
                        "-DLOCK_PATH=\"{}\"",
                        dir.join(format!("{name}-lock")).display()
                    )]
                });
            assert_eq!(native.0, 0, "native oracle: {native:?}");
            assert_eq!(native.1.len(), 25, "native oracle: {native:?}");
            assert_eq!(
                (carrick.0, &carrick.1, &carrick.2),
                (native.0, &native.1, &Vec::new()),
                "(exit, child then parent step bytes, refused counters)"
            );
        },
    );
}

/// #2452 review P0-4: exec(2) and advisory locks (`native_record_lock.S
/// -DEXEC`). A fork child takes a record lock through one descriptor of the
/// file, a flock and an OFD lock through two others, opens a fourth with
/// O_CLOEXEC and execs this fixture again. Exec's close-on-exec sweep closes
/// a descriptor of the file, so the process's record lock ends (fcntl(2));
/// the flock and the OFD lock belong to descriptions the successor keeps,
/// and end only with its exit. Compared with the native oracle. Red with
/// exec's record-lock release removed: E8 reported the lock still held.
#[test]
fn serial_host_exec_close_on_exec_ends_record_locks_and_keeps_flock_and_ofd_locks() {
    bounded_witness(
        "serial_host_exec_close_on_exec_ends_record_locks_and_keeps_flock_and_ofd_locks",
        || {
            let dir = tempfile::tempdir_in("/tmp").expect("exec lock fixture directory");
            let run = |name: &str, native: bool| -> FileMetadataReport {
                let successor = dir.path().join(format!("{name}-exec"));
                let lock = format!(
                    "-DLOCK_PATH=\"{}\"",
                    dir.path().join(format!("{name}-lock")).display()
                );
                let path = format!("-DSUCCESSOR_PATH=\"{}\"", successor.display());
                let elf = native_exit_fixture_with_flags(
                    "native_record_lock.S",
                    &["-DEXEC", &lock, &path],
                );
                carrick_test_support::executable::write_executable_mode(&successor, &elf, 0o700);
                if native {
                    native_file_report(dir.path(), name, &elf)
                } else {
                    production_file_report(&elf)
                }
            };
            let (native, carrick) = (run("native", true), run("carrick", false));
            assert_eq!(native.0, 0, "native oracle: {native:?}");
            assert_eq!(native.1.len(), 2 + 6 + 2 + 12, "native oracle: {native:?}");
            assert_eq!(
                (carrick.0, &carrick.1, &carrick.2),
                (native.0, &native.1, &Vec::new()),
                "(exit, child then parent step bytes, refused counters)"
            );
        },
    );
}

/// #2452 re-review: the ring lock owner answers fcntl(2)'s served
/// `SEEK_SET` ranges and the order of fcntl's and flock(2)'s refusals as
/// native Linux does (`native_record_lock.S -DRANGES`, in a fork child): a
/// range past the largest offset is EOVERFLOW (G1, G4), checked before an
/// OFD lock's `l_pid` (G5) and an F_SETLK's type (G6); F_GETLK checks its
/// type first (G7); a description's access before an OFD `l_pid` (G8);
/// flock's operation before its descriptor (G9). Compared with the native
/// oracle. Red on 820b8bb11 in G1, G4 to G6, G8 and G9.
#[test]
fn serial_host_fork_child_record_lock_ranges_and_refusal_order_match_native() {
    bounded_witness(
        "serial_host_fork_child_record_lock_ranges_and_refusal_order_match_native",
        || {
            let (native, carrick) =
                ring_file_fixture_run("native_record_lock.S", &["-DRANGES"], |dir, name| {
                    vec![format!(
                        "-DLOCK_PATH=\"{}\"",
                        dir.join(format!("{name}-lock")).display()
                    )]
                });
            assert_eq!(native.0, 0, "native oracle: {native:?}");
            // Child G1..G11, then the parent's R1, R2 and R3.
            assert_eq!(
                native.1,
                [75, 0, 22, 75, 75, 75, 22, 9, 22, 22, 0, 0, 0, 0],
                "native oracle: {native:?}"
            );
            assert_eq!(
                (carrick.0, &carrick.1, &carrick.2),
                (native.0, &native.1, &Vec::new()),
                "(exit, child then parent step bytes, refused counters)"
            );
        },
    );
}

/// #231: lock waiters hold no execution capacity. Six fork children park in
/// F_SETLKW on the parent's write lock, more than the pool has vCPUs; the
/// parent still runs and unlocks, and each waiter in turn takes the lock and
/// exits, its exit releasing the lock and waking the next (`-DPOOL`).
/// Compared with the native oracle. Blocked on main's x86 multi-waiter wake
/// (#2458), which its pipe control reproduces without any lock.
#[test]
#[ignore = "#2458: one x86 wake of two parked fork children fails the carrier"]
fn serial_host_lock_waiters_beyond_the_pool_hold_no_capacity() {
    bounded_witness(
        "serial_host_lock_waiters_beyond_the_pool_hold_no_capacity",
        || {
            let (native, carrick) =
                ring_file_fixture_run("native_record_lock.S", &["-DPOOL"], |dir, name| {
                    vec![format!(
                        "-DLOCK_PATH=\"{}\"",
                        dir.join(format!("{name}-lock")).display()
                    )]
                });
            assert_eq!(native.0, 0, "native oracle: {native:?}");
            assert_eq!(native.1, [0, 0, 0, 0, 6, 0], "native oracle: {native:?}");
            assert_eq!(
                (carrick.0, &carrick.1, &carrick.2),
                (native.0, &native.1, &Vec::new()),
                "(exit, step bytes, refused counters)"
            );
        },
    );
}

/// The control for [`serial_host_lock_waiters_beyond_the_pool_hold_no_capacity`]:
/// the same six fork children park in `read(2)` on one pipe instead of on the
/// lock, and the parent feeds them one byte at a time (`-DPOOL -DPIPE`).
/// Red on main 9a4b3783e: `owner grant stale execution/root` (#2458).
#[test]
#[ignore = "#2458: one x86 wake of two parked fork children fails the carrier"]
fn serial_host_pipe_readers_beyond_the_pool_hold_no_capacity() {
    bounded_witness(
        "serial_host_pipe_readers_beyond_the_pool_hold_no_capacity",
        || {
            let (native, carrick) = ring_file_fixture_run(
                "native_record_lock.S",
                &["-DPOOL", "-DPIPE"],
                |dir, name| {
                    vec![format!(
                        "-DLOCK_PATH=\"{}\"",
                        dir.join(format!("{name}-lock")).display()
                    )]
                },
            );
            assert_eq!(native.1, [0, 0, 0, 0, 6, 0], "native oracle: {native:?}");
            assert_eq!(
                (carrick.0, &carrick.1, &carrick.2),
                (native.0, &native.1, &Vec::new()),
                "(exit, step bytes, refused counters)"
            );
        },
    );
}

/// Run `test` in a separate `timeout`-bounded process: a parked guest need
/// not consume the pool's exit budget, so a lost wake must not hang CI.
fn bounded_witness(test: &str, witness: impl FnOnce()) {
    if is_bounded_child(test) {
        witness();
        return;
    }
    assert!(!in_bounded_child(test, Duration::from_secs(30)));
}

/// Production x86 dispatch with fd 1 redirected to a real host file (seeded
/// through production dispatch like a shell's `>`), returning the guest exit
/// code and the destination file's bytes.
fn redirected_stdout_fixture(flags: &[&str]) -> (i32, Vec<u8>) {
    let dir = tempfile::tempdir().expect("redirect directory");
    let path = dir.path().join("stdout");
    let elf = native_exit_fixture_with_flags("native_redirect_write.S", flags);
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/"))
            .expect("host filesystem"),
    ));
    let root = dispatcher
        .capture_one_task_context()
        .expect("redirect task");
    let mut path_bytes = path.as_os_str().as_encoded_bytes().to_vec();
    path_bytes.push(0);
    let mut memory = carrick_kernel::dispatch::LinearMemory::new(0x4000, path_bytes);
    let mut call = |nr: u64, args: [u64; 6]| {
        let outcome = dispatcher
            .dispatch(
                &root,
                carrick_kernel::dispatch::SyscallRequest::new(
                    nr,
                    carrick_kernel::compat::SyscallArgs::from(args),
                ),
                &mut memory,
                &carrick_kernel::compat::CompatReporter::default(),
            )
            .expect("production setup call");
        let carrick_kernel::dispatch::DispatchOutcome::Returned { value } = outcome else {
            panic!("setup call {nr} failed: {outcome:?}");
        };
        value
    };
    // openat(AT_FDCWD, path, O_WRONLY | O_CREAT | O_TRUNC, 0644), then
    // dup3(fd, 1, 0) and close(fd): canonical (aarch64) numbering.
    let fd = call(56, [(-100_i64) as u64, 0x4000, 0x241, 0o644, 0, 0]);
    assert_eq!(fd, 3);
    assert_eq!(call(24, [3, 1, 0, 0, 0, 0]), 1);
    assert_eq!(call(57, [3, 0, 0, 0, 0, 0]), 0);
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
        &program,
        128,
        ROOT_AFFINITY_LOADED,
        |_| {},
        dispatcher,
    )
    .expect("redirected stdout production runtime");
    assert!(!outcome.run.trap_limit_hit, "{:?}", outcome.run);
    assert!(outcome.run.stdout.is_empty(), "{:?}", outcome.run.stdout);
    (
        outcome.run.exit_code,
        std::fs::read(&path).expect("redirect destination"),
    )
}

/// #1954 P0-1: a native child's `writev` to a host-file stdout is staged on
/// the retained host-file venue ahead of the strict x86 crossing refusal.
/// Red before the fix: counted ENOSYS (exit 218) and an empty file.
#[test]
fn serial_host_native_child_writev_reaches_redirected_host_file() {
    bounded_witness(
        "serial_host_native_child_writev_reaches_redirected_host_file",
        || {
            let (exit, bytes) = redirected_stdout_fixture(&[]);
            assert_eq!(exit, 12, "writev result (218 = ENOSYS, 242 = EFAULT)");
            assert_eq!(bytes, b"hello world\n");
        },
    );
}

/// #1954 P0-3: an untouched readable anonymous page is a valid source. The
/// staged copy's fault is supplied through the owner fault path and the
/// syscall retried, so the file receives zeros instead of EFAULT (exit 242).
#[test]
fn serial_host_native_child_write_from_untouched_page_supplies_zeros() {
    bounded_witness(
        "serial_host_native_child_write_from_untouched_page_supplies_zeros",
        || {
            let (exit, bytes) = redirected_stdout_fixture(&["-DUNTOUCHED"]);
            assert_eq!(exit, 100, "write result (218 = ENOSYS, 242 = EFAULT)");
            assert_eq!(bytes, vec![0; 100]);
        },
    );
}

/// #1954: a native child's write whose buffer is readable for 16 bytes and
/// then unmapped returns that prefix and writes it, as Linux's short write;
/// a writev whose second vector starts on the unmapped page returns the
/// first vector's 5 bytes. The refused supply never discards the prefix.
#[test]
fn serial_host_native_child_write_prefix_before_unmapped_page_is_short() {
    bounded_witness(
        "serial_host_native_child_write_prefix_before_unmapped_page_is_short",
        || {
            let (exit, bytes) = redirected_stdout_fixture(&["-DPREFIX"]);
            assert_eq!(exit, 16, "write result (218 = ENOSYS, 242 = EFAULT)");
            assert_eq!(bytes, b"0123456789abcdef");
            let (exit, bytes) = redirected_stdout_fixture(&["-DPREFIXV"]);
            assert_eq!(exit, 5, "writev result (218 = ENOSYS, 242 = EFAULT)");
            assert_eq!(bytes, b"hello");
        },
    );
}

/// #1954 P0-2: with no ring descriptor table published for the initial task,
/// its stdout write keeps the existing route instead of counted ENOSYS (-38).
#[test]
fn serial_host_initial_write_without_ring_table_keeps_stdout_route() {
    bounded_witness(
        "serial_host_initial_write_without_ring_table_keeps_stdout_route",
        || {
            let elf = native_exit_fixture_with_flags("native_redirect_write.S", &["-DROOT_WRITE"]);
            let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
            let key = dispatcher
                .capture_one_task_context()
                .expect("root")
                .resources()
                .files()
                .id()
                .raw();
            let program =
                carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
            let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
                &program,
                64,
                ROOT_AFFINITY_LOADED,
                |carrier| {
                    carrier
                        .ipc_table_map()
                        .expect("retained map")
                        .table_map()
                        .withdraw_table(key)
                        .expect("root binding");
                },
                dispatcher,
            )
            .expect("unpublished-table production runtime");
            assert_eq!(
                outcome.run.exit_code, 12,
                "write result (218 = ENOSYS): {:?}",
                outcome.run
            );
            assert_eq!(outcome.run.stdout, b"hello world\n");
        },
    );
}

/// #2157 B0 T1: a fork child's x86-allowed crossing that no ring stage serves
/// is a counted ENOSYS in ring, as ARM answers a fork child's unclaimed
/// native call, never a carrier failure. Two children (A's `read(0, buf, 0)`,
/// B's `lseek(0, 0, SEEK_CUR)`) each report to the root by signal and then
/// block until their sibling has made its own call, so children that ran one
/// after another fail. The handshake, not a delay, proves both were live;
/// every wait is a bounded 5 s `rt_sigtimedwait`. Each child exits with errno
/// 38, and the root's own `read(0, buf, 0)` keeps its host route and returns
/// 0. Red on main: the run failed with a typed `HostTaskContext`.
#[test]
fn two_live_children_unstaged_crossings_are_counted_enosys_and_root_is_served() {
    let elf = native_exit_fixture("native_child_unstaged_crossing.S");
    let outcome = try_run_pool_fixture_with_typed_failure(&elf, 256, ROOT_AFFINITY_IDLE_PEER)
        .unwrap_or_else(|failure| {
            panic!(
                "a child's unstaged crossing must be answered in ring, not fail the run: \
                 {:?} ({})",
                failure.authority_refusals, failure.error
            )
        });
    assert_eq!(
        outcome.run.exit_code, 7,
        "81/82 root read, 83/84 child A/B result, 91 fork/wait/pipe, 92 report timeout, \
         95 child status: {:?}",
        outcome.run
    );
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    let load = |counter: &[std::sync::atomic::AtomicU64], nr: usize| {
        counter[nr].load(std::sync::atomic::Ordering::Acquire)
    };
    const X86_SYS_READ: usize = 0;
    const X86_SYS_LSEEK: usize = 8;
    for (name, nr) in [("read", X86_SYS_READ), ("lseek", X86_SYS_LSEEK)] {
        assert_eq!(
            load(&counters.refused_child, nr),
            1,
            "child {name} refusal credits descendant origin"
        );
        assert_eq!(
            load(&counters.refused, nr),
            1,
            "only the child's {name} is refused; the root's read is served"
        );
        assert_eq!(
            load(&counters.venue_refused, nr),
            0,
            "child {name} is refused in ring, not by the carrier venue"
        );
    }
}

/// Assemble one `native_crossing_operand.S` variant, run it natively as the
/// Linux oracle, and return the ELF with the oracle's exit code.
fn crossing_operand_fixture(flags: &[&str]) -> (Vec<u8>, i32) {
    let elf = native_exit_fixture_with_flags("native_crossing_operand.S", flags);
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o700);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("bounded native oracle");
    (elf, native.status.code().expect("native oracle exit code"))
}

/// #2157 B0 T2, stdio host object: fd 5 names the stderr host object, so the
/// resolver sends the write as a host-object write and "S" reaches stderr.
#[test]
fn crossing_operand_stdio_host_object_writes_through_its_binding() {
    let (elf, oracle) = crossing_operand_fixture(&["-DSTDIO_OBJECT"]);
    assert_eq!(oracle, 1, "native oracle");
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 64, ROOT_AFFINITY_LOADED)
        .expect("stdio host object run");
    assert_eq!(outcome.run.exit_code, oracle, "{:?}", outcome.run);
    assert_eq!(outcome.run.stderr, b"S");
    assert!(outcome.run.stdout.is_empty(), "{:?}", outcome.run.stdout);
}

/// #2157 B0 T2, host-backed: a host file seeded before entry passes to the
/// host unchanged, and `pread64` returns its first four bytes.
#[test]
fn crossing_operand_host_backed_fd_passes_to_the_host() {
    let dir = tempfile::tempdir().expect("host-backed directory");
    let path = dir.path().join("source");
    std::fs::write(&path, b"ABCDEFGH").expect("host-backed source");
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/"))
            .expect("host filesystem"),
    ));
    let root = dispatcher.capture_one_task_context().expect("source task");
    let mut path_bytes = path.as_os_str().as_encoded_bytes().to_vec();
    path_bytes.push(0);
    let mut memory = carrick_kernel::dispatch::LinearMemory::new(0x4000, path_bytes);
    let opened = dispatcher
        .dispatch(
            &root,
            carrick_kernel::dispatch::SyscallRequest::new(
                56,
                carrick_kernel::compat::SyscallArgs::from([(-100_i64) as u64, 0x4000, 0, 0, 0, 0]),
            ),
            &mut memory,
            &carrick_kernel::compat::CompatReporter::default(),
        )
        .expect("production source open");
    let carrick_kernel::dispatch::DispatchOutcome::Returned { value: fd } = opened else {
        panic!("source open failed: {opened:?}");
    };
    let preopened = format!("-DPREOPENED_FD={fd}");
    let elf =
        native_exit_fixture_with_flags("native_crossing_operand.S", &["-DHOST_BACKED", &preopened]);
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
        &program,
        64,
        ROOT_AFFINITY_LOADED,
        |_| {},
        dispatcher,
    )
    .expect("host-backed run");
    assert_eq!(
        outcome.run.exit_code, 4,
        "pread64 result (70 = wrong bytes, 9 = EBADF, 38 = ENOSYS): {:?}",
        outcome.run
    );
}

/// #2157 B0 T2, in-zone: a pipe is the ring's object, so its `lseek` is
/// answered in ring and never reaches the host under the guest's number.
#[test]
fn crossing_operand_in_zone_fd_is_answered_in_ring() {
    let (elf, oracle) = crossing_operand_fixture(&["-DIN_ZONE"]);
    assert_eq!(oracle, 29, "native oracle: ESPIPE");
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 64, ROOT_AFFINITY_LOADED)
        .expect("in-zone run");
    assert_eq!(
        outcome.run.exit_code, oracle,
        "lseek errno on a pipe (29 = ESPIPE, 38 = ENOSYS, 9 = EBADF): {:?}",
        outcome.run
    );
}

/// #2157 B0 T2, absent: a closed descriptor is EBADF (errno 9).
#[test]
fn crossing_operand_absent_fd_is_ebadf() {
    let (elf, oracle) = crossing_operand_fixture(&["-DABSENT"]);
    assert_eq!(oracle, 9, "native oracle: EBADF");
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 64, ROOT_AFFINITY_LOADED)
        .expect("absent run");
    assert_eq!(outcome.run.exit_code, oracle, "{:?}", outcome.run);
}

/// #2157 B0 T2: a stdio host object under a number outside 0..=2 resolves
/// through its binding for every fd-operand crossing, not only for a
/// hand-listed call and fd range. `dup2(0, 5); read(5, buf, 0)` reads the
/// stdin object (0, as Linux with stdin on /dev/null). Red on main: the
/// guest's fd 5 crossed to the host unchanged.
#[test]
fn crossing_operand_duplicated_stdin_reads_through_its_binding() {
    let (elf, oracle) = crossing_operand_fixture(&["-DDUP_STDIN"]);
    assert_eq!(oracle, 0, "native oracle");
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 64, ROOT_AFFINITY_LOADED)
        .expect("duplicated stdin run");
    assert_eq!(
        outcome.run.exit_code, oracle,
        "read(5) errno (9 = EBADF, 38 = ENOSYS): {:?}",
        outcome.run
    );
}

fn cwd_run(mode: &[&str]) {
    let dir = tempfile::tempdir().expect("cwd witness directory");
    let mut flags = mode.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    for (name, leaf) in [("BASE", "a"), ("PARENT", "b"), ("CHILD", "c")] {
        let path = dir.path().join(leaf);
        std::fs::create_dir(&path).expect("create cwd directory");
        std::fs::write(path.join("marker"), leaf.as_bytes())
            .expect("write directory-specific marker");
        flags.push(format!("-D{name}_PATH=\"{}\"", path.display()));
    }
    let flags = flags.iter().map(String::as_str).collect::<Vec<_>>();
    let elf = native_exit_fixture_with_flags("native_cwd.S", &flags);
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o700);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .output()
        .expect("bounded native cwd control");
    assert!(native.status.success(), "native: {native:?}");
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/"))
            .expect("host filesystem"),
    ));
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("cwd ELF program");
    let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
        &program,
        512,
        if mode.contains(&"-DCONCURRENT") {
            3
        } else {
            ROOT_AFFINITY_LOADED
        },
        |_| {},
        dispatcher,
    )
    .expect("cwd production runtime");
    assert_eq!(outcome.run.exit_code, 0, "{mode:?}: {:?}", outcome.run);
    assert!(!outcome.run.trap_limit_hit);
}

#[test]
fn serial_host_root_cwd_and_relative_open_agree() {
    bounded_witness("serial_host_root_cwd_and_relative_open_agree", || {
        cwd_run(&[])
    });
}
#[test]
fn serial_host_fork_cwd_is_inherited_and_isolated() {
    bounded_witness("serial_host_fork_cwd_is_inherited_and_isolated", || {
        cwd_run(&["-DCHILD"])
    });
}
#[test]
fn serial_host_two_live_processes_keep_distinct_cwds() {
    bounded_witness("serial_host_two_live_processes_keep_distinct_cwds", || {
        cwd_run(&["-DCHILD", "-DCONCURRENT"])
    });
}

#[test]
fn root_fcntl_redirect_restore_preserves_one_description_owner() {
    let elf = native_exit_fixture("native_root_fcntl.S");
    let outcome = try_run_pool_fixture_with_typed_failure(&elf, 64, ROOT_AFFINITY_IDLE_PEER)
        .unwrap_or_else(|failure| panic!("root fcntl: {}", failure.error));
    assert_eq!(outcome.run.exit_code, 7, "root fcntl stage");
    assert!(outcome.run.stdout.is_empty(), "redirect must reach pipe");
}

#[test]
fn zone_pipe_readv_scatters_child_bytes_through_shared_owner() {
    let elf = native_exit_fixture_with_flags(
        "native_pipe_child_write.S",
        &["-DREAD_CHILD", "-DREADV_CHILD"],
    );
    let outcome = try_run_pool_fixture_with_typed_failure(&elf, 64, ROOT_AFFINITY_IDLE_PEER)
        .unwrap_or_else(|failure| panic!("child write parent readv: {}", failure.error));
    assert_eq!(outcome.run.exit_code, 0, "readv exact scatter stage");
}

#[test]
fn zone_exec_status_pipe_reports_child_exec_failure_then_eof() {
    let elf = native_exit_fixture_with_flags(
        "native_pipe_child_write.S",
        &["-DREAD_CHILD", "-DEXEC_STATUS"],
    );
    let outcome = try_run_pool_fixture_with_typed_failure(&elf, 64, ROOT_AFFINITY_IDLE_PEER)
        .unwrap_or_else(|failure| panic!("exec-status pipe: {}", failure.error));
    assert_eq!(
        outcome.run.exit_code, 0,
        "exec failure report and EOF stage"
    );
}

/// The sibling writer waits for a datagram before writing the pipe. The
/// host sends only after observing the reader's production wait enrollment.
#[test]
fn native_child_pselect6_wakes_on_sibling_pipe_write() {
    use carrick_sched_core::{RecordId, ZONE_RECORDS};
    use std::time::{Duration, Instant};

    let peer = std::net::UdpSocket::bind("127.0.0.1:0").expect("select gate peer");
    peer.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let port = format!(
        "-DSELECT_GATE_PORT={}",
        peer.local_addr().unwrap().port().swap_bytes()
    );
    let elf = native_exit_fixture_with_flags(
        "native_pipe_poll_wake.S",
        &["-DUSE_PSELECT", "-DCHILD_POLLS", &port],
    );
    let program = carrick_mem::elf::ElfProgram::load(&elf, ELF_X86_64_MACHINE, &|_| None)
        .expect("pselect6 fixture");
    let mut sender = None;
    let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
        &program,
        256,
        kvm_pool_fixture::ROOT_AFFINITY_ANY,
        |carrier| {
            let zone = carrier.carrier_zone_wake().expect("carrier wake domain");
            sender = Some(std::thread::spawn(move || {
                let mut pid = [0; 4];
                let (count, client) = peer.recv_from(&mut pid).expect("sibling writer");
                assert_eq!(count, pid.len());
                let tid = u64::from(u32::from_ne_bytes(pid));
                let deadline = Instant::now() + Duration::from_secs(4);
                let parked = loop {
                    let enrolled =
                        (1..ZONE_RECORDS as u32)
                            .filter_map(RecordId::from_raw)
                            .any(|id| {
                                let record = zone.zone().record(id);
                                record.identity().tid == tid
                                    && record.has_adapter_operation()
                                    && record
                                        .object_wait_census()
                                        .is_some_and(|wait| wait.queue != 0)
                            });
                    if enrolled || Instant::now() >= deadline {
                        break enrolled;
                    }
                    std::thread::yield_now();
                };
                assert_eq!(peer.send_to(b"w", client).unwrap(), 1);
                parked
            }));
        },
        carrick_kernel::dispatch::SyscallDispatcher::default(),
    )
    .expect("pselect6 run");
    assert_eq!(outcome.run.exit_code, 7, "child select: {:?}", outcome.run);
    assert!(
        sender.unwrap().join().unwrap(),
        "child pselect6 never enrolled"
    );
}

/// Director follow-up: reverse the existing peers so a fork child owns the
/// blocked poll and read, while its live parent produces the exact byte.
#[test]
fn zone_pipe_child_poll_wakes_on_parent_write_within_five_seconds() {
    let elf =
        native_exit_fixture_with_flags("native_pipe_poll_wake.S", &["-DUSE_POLL", "-DCHILD_POLLS"]);
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o700);
    let native = std::process::Command::new("timeout")
        .arg("5")
        .arg(&oracle)
        .status()
        .expect("bounded native oracle");
    assert_eq!(
        native.code(),
        Some(7),
        "native child poll oracle: {native:?}"
    );
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(try_run_pool_fixture_with_root_affinity(
            &elf,
            256,
            ROOT_AFFINITY_IDLE_PEER,
        ));
    });
    let outcome = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("fork child poll must wake within five seconds")
        .expect("child poll run");
    assert_eq!(
        outcome.run.exit_code, 7,
        "child poll/read and parent write/reap"
    );
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    for ordinal in [63, 64, 73] {
        assert_eq!(
            counters.forwarded[ordinal].load(std::sync::atomic::Ordering::Acquire),
            0,
            "zone pipe read/write/poll must stay in ring",
        );
    }
}

/// #1482 P0-2: a merged GiB must settle in one crossing with bounded pauses.
#[test]
fn production_gib_owed_extent_settles_one_chunk_per_pause_in_one_doorbell() {
    // Loaded at 4 GiB since the days a low initial stack clipped a low
    // image's arena below a GiB (#2722); any load address has the room now.
    let elf = native_exit_fixture_with_flags(
        "native_owed_return_gib.S",
        &["-Wl,-Ttext-segment=0x100000000"],
    );
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o755);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .output()
        .expect("run native oracle");
    assert_eq!(native.status.code(), Some(0), "native Linux oracle");
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 4096, ROOT_AFFINITY_LOADED)
        .expect("GiB owed extent run");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "{:?}",
        outcome.run
    );
    let counts = outcome
        .physical
        .return_settlement_counters()
        .expect("settlement counts");
    assert_eq!(
        counts.doorbells, 1,
        "one crossing settles the GiB: {counts:?}"
    );
    assert!(
        counts.max_pause_pages > 0,
        "settlement was measured: {counts:?}"
    );
    assert!(
        counts.max_pause_pages <= 512,
        "one chunk per exclusion: {counts:?}"
    );
}

/// #1482 P0-1, Busy once, then success, on the production doorbell: a full
/// owed-return table whose holders are busy. Eight holder processes fill
/// the shared 64-slot table and sleep. The root retires a resident page,
/// which needs a slot; the drain finds every holder's editor held (by the
/// fixture, at the first full-table drain, as active ring editors hold it).
/// The root must ring exactly once and park on the oldest busy holder's
/// release, releasing its execution lane: nothing reruns while the holder
/// holds. The fixture releases only once the root is parked on that
/// release (or at its bound, which fails the witness); the root then reruns,
/// its second doorbell drains a holder and its retirement is served.
#[test]
fn production_full_owed_return_table_parks_on_its_busy_holder_until_release() {
    let elf = native_exit_fixture("native_owed_return_table_full.S");
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o755);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .output()
        .expect("run native oracle");
    assert_eq!(native.status.code(), Some(0), "native Linux oracle");
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let program = carrick_mem::elf::ElfProgram::load(&elf, ELF_X86_64_MACHINE, &|_| None)
            .expect("ELF program");
        let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
            &program,
            4096,
            ROOT_AFFINITY_LOADED,
            |carrier| {
                let _ = held_tx.send(carrier.fixture_hold_owed_return_holders());
            },
            carrick_kernel::dispatch::SyscallDispatcher::default(),
        )
        .map_err(|failure| failure.error);
        let _ = tx.send(outcome);
    });
    let hold = held_rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("holder fixture armed");
    // The releasing party: once the first full-table drain holds the
    // editors, give them back only when the root is parked on a held
    // holder's release (the real queue census), or at the bound.
    let bound = std::time::Duration::from_secs(20);
    let deadline = std::time::Instant::now() + bound;
    let mut released_on_park = false;
    if hold.wait_claimed(bound) {
        loop {
            if hold.enrolled().expect("holder release census") >= 1 {
                released_on_park = true;
                break;
            }
            if std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::yield_now();
        }
    }
    let while_held = hold.doorbells_while_held();
    hold.release().expect("fixture release");
    let outcome = rx
        .recv_timeout(std::time::Duration::from_secs(120))
        .expect("the full-table run must complete, not hang");
    // Before #1482 P0-1 the drain skipped the busy holders and answered
    // `Settled`, so the root reran and rang again until the guest exit
    // budget ran out.
    let outcome =
        outcome.expect("full owed-return table run (an exit budget overrun is a rerun loop)");
    let held = hold.held();
    let counts = outcome
        .physical
        .return_settlement_counters()
        .expect("settlement counts");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "first step that differs from Linux (see native_owed_return_table_full.S): \
         held {held:?}, doorbells while held {while_held}, released on park \
         {released_on_park}, {counts:?}: {:?}",
        outcome.run
    );
    assert_eq!(held.len(), 8, "the drain met eight busy holders: {held:?}");
    assert!(
        released_on_park,
        "the holders were released at the fixture's bound, not because the root \
         parked on their release: doorbells while held {while_held}, {counts:?}"
    );
    assert_eq!(
        (while_held, counts.holder_waits),
        (1, 1),
        "the root rang once and parked on the holder; it never reran while the \
         holder held: {counts:?}"
    );
    assert_eq!(
        counts.doorbells, 2,
        "busy once, then success: one refused doorbell, one after the release: {counts:?}"
    );
}

/// #3260, on the x86 venue: an anonymous `mmap` that needs an owed return
/// settled, while its sibling's settlement doorbell holds the MM's claim,
/// parks on `Reservations` without funding its own wake, parks again after a
/// release that does not end the settlement, and is served once the
/// carrier's epilogue releases the claim and publishes. Two live threads on
/// two CPUs, ordered on the fixture image's hold of the sibling's claimed
/// doorbell. Before, the call classified the held claim under the root and
/// the root's drop published the release it had observed, so it reprobed on
/// its own release and never parked: the hold reached its bound (exit 96).
#[test]
fn production_anonymous_mmap_parks_on_a_held_settlement_claim_until_its_epilogue() {
    // The holds order every step and the polls have no bound, so a
    // regression can hang; this reporting bound names it. It orders nothing.
    const REPORT_HANG_AFTER: std::time::Duration = std::time::Duration::from_secs(300);
    let elf = native_exit_fixture("native_settlement_claim_held_park.S");
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("settlement-claim-held-park".into())
        .spawn(move || {
            let _ = done_tx.send(
                kvm_pool_fixture::try_run_instrumented_pool_fixture(&elf, 4096)
                    .map_err(|failure| failure.error),
            );
        })
        .expect("spawn the fixture run");
    let outcome = match done_rx.recv_timeout(REPORT_HANG_AFTER) {
        Ok(run) => run.expect("mmap beside a held settlement claim run"),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!(
            "the mmap beside a held settlement claim never finished in {REPORT_HANG_AFTER:?} \
             (see native_settlement_claim_held_park.S)"
        ),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            panic!("the fixture run panicked before reporting an outcome")
        }
    };
    let counts = outcome
        .physical
        .return_settlement_counters()
        .expect("settlement counts");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (7, None),
        "96 = the call never parked on the held claim (a self-funded reprobe); \
         see native_settlement_claim_held_park.S for the failed step: {counts:?}, {:?}",
        outcome.run
    );
    assert_eq!(
        counts.doorbells, 1,
        "a held claim rings no second doorbell, and its one settlement serves both calls: \
         {counts:?}"
    );
}

/// #1482 P0-3: a sibling retires a COW replacement leaf while the COW's
/// completion is outstanding. The fixture image holds the leader's user-fault
/// COW after its guest copy and repoint completed, before its settlement
/// crossing; the worker then unmaps the page (an owed return naming the
/// replacement frame) and maps it again. Every exclusion must settle the
/// outstanding COW completion before it settles owed returns: before the fix
/// an exclusion cleared the retired replacement leaf first, so publishing the
/// completion found no live descriptor and the carrier quarantined.
#[test]
fn production_exclusion_settles_an_outstanding_cow_before_its_retired_leaf() {
    let elf = native_exit_fixture("native_cow_retire_race.S");
    let outcome = kvm_pool_fixture::try_run_instrumented_pool_fixture(&elf, 4096)
        .map_err(|failure| failure.error)
        .expect("COW completion and sibling retirement run");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (7, None),
        "see native_cow_retire_race.S for the failed step: {:?}",
        outcome.run
    );
    let counts = outcome
        .physical
        .return_settlement_counters()
        .expect("settlement counts");
    assert_eq!(
        counts.extents, 1,
        "the competing COW and retirement exclusions acknowledge the one owed range once: {counts:?}"
    );
}

/// One second of this host's TSC, which a KVM guest reads unscaled.
fn tsc_ticks_per_second() -> u64 {
    // SAFETY: RDTSC has no memory effects; x86_64 Linux enables it at CPL3.
    let start = unsafe { core::arch::x86_64::_rdtsc() };
    let clock = std::time::Instant::now();
    std::thread::sleep(std::time::Duration::from_millis(100));
    // SAFETY: as above.
    let ticks = unsafe { core::arch::x86_64::_rdtsc() } - start;
    (u128::from(ticks) * 1_000_000_000 / clock.elapsed().as_nanos()) as u64
}

/// #2354: three threads on two guest CPUs (the root pinned to CPU 0) take
/// turns, each making no call but `sched_yield` until the turn is its own.
/// Linux runs a runnable sibling queued behind a yielder on its CPU; the
/// fixture fails a turn not taken within one second (of the TSC).
#[test]
fn production_sched_yield_hands_the_cpu_to_a_queued_sibling() {
    let bound = format!("-DBOUND_TICKS={}", tsc_ticks_per_second());
    let elf = native_exit_fixture_with_flags("native_yield_sibling_progress.S", &[&bound]);
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o755);
    let native = std::process::Command::new("timeout")
        .args(["10", "taskset", "-c", "0"])
        .arg(&oracle)
        .output()
        .expect("Linux oracle");
    assert_eq!(native.status.code(), Some(0), "native Linux oracle");
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 4096, ROOT_AFFINITY_LOADED)
        .unwrap_or_else(|error| panic!("yield turns: {error:?}"));
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "91: the root waited 1 s for its turn behind a yielder; 92: a clone did; \
         93: a clone's exit was not observed (see native_yield_sibling_progress.S): {:?}",
        outcome.run
    );
}

/// A full journal held by exited children must reclaim their fork quarantine
/// without depending on another fork to drive the existing reclaim path.
#[test]
fn production_full_owed_return_table_reclaims_exited_fork_holders() {
    let elf = native_exit_fixture("native_owed_return_retired_holders.S");
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o755);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .output()
        .expect("Linux oracle");
    assert_eq!(native.status.code(), Some(0), "native Linux oracle");
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 4096, ROOT_AFFINITY_LOADED)
        .unwrap_or_else(|error| panic!("retired holder settlement: {error:?}"));
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None)
    );
    let stock = outcome
        .physical
        .fork_stock_counters()
        .expect("fork stock census");
    assert_eq!(
        stock.returned_children, 8,
        "every exited holder is reclaimed"
    );
    let settlement = outcome
        .physical
        .return_settlement_counters()
        .expect("settlement census");
    assert_eq!(
        settlement.drain_retiring, 0,
        "no empty-progress Retiring rerun"
    );
}

/// Real production venues, not ARM NativeProcess refusal or a test preparer.
#[test]
fn serial_host_direct_output_venues_supply_untouched_pages() {
    bounded_witness(
        "serial_host_direct_output_venues_supply_untouched_pages",
        || {
            let dir = tempfile::tempdir().expect("native direct output control");
            let file = dir.path().join("data");
            std::fs::write(&file, b"direct-range-outputs").expect("file output payload");
            let file_define = format!("-DFILE_PATH=\"{}\"", file.display());
            let dir_define = format!("-DDIR_PATH=\"{}\"", dir.path().display());
            for flags in [
                vec!["-DSTATX_OUTPUT"],
                vec![],
                vec!["-DDIRECT_FILES", &file_define, &dir_define],
                vec!["-DDIRECT_STDIO"],
            ] {
                let elf = native_exit_fixture_with_flags("native_direct_outputs.S", &flags);
                let oracle = dir.path().join("oracle");
                carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o700);
                let native = std::process::Command::new("timeout")
                    .arg("10")
                    .arg(&oracle)
                    .stdin(std::fs::File::open(&file).expect("native stdin payload"))
                    .output()
                    .expect("native control");
                assert!(native.status.success(), "{flags:?}: {native:?}");
                let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
                dispatcher.set_fs_backend(Box::new(
                    carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/"))
                        .expect("host files"),
                ));
                let stdio_crossing = flags.contains(&"-DDIRECT_STDIO");
                if stdio_crossing {
                    // Seed the carrier's fd 0 through the same production
                    // open/dup/close path as shell redirection, before boot.
                    let root = dispatcher.capture_one_task_context().expect("stdio root");
                    let mut path_bytes = file.as_os_str().as_encoded_bytes().to_vec();
                    path_bytes.push(0);
                    let mut memory =
                        carrick_kernel::dispatch::LinearMemory::new(0x4000, path_bytes);
                    let mut call = |number, args| {
                        let outcome = dispatcher
                            .dispatch(
                                &root,
                                carrick_kernel::dispatch::SyscallRequest::new(
                                    number,
                                    carrick_kernel::compat::SyscallArgs::from(args),
                                ),
                                &mut memory,
                                &carrick_kernel::compat::CompatReporter::default(),
                            )
                            .expect("stdio setup");
                        let carrick_kernel::dispatch::DispatchOutcome::Returned { value } = outcome
                        else {
                            panic!("stdio setup outcome: {outcome:?}");
                        };
                        value
                    };
                    let fd = call(56, [(-100_i64) as u64, 0x4000, 0, 0, 0, 0]);
                    assert!(fd >= 3);
                    assert_eq!(call(24, [fd as u64, 0, 0, 0, 0, 0]), 0);
                    assert_eq!(call(57, [fd as u64, 0, 0, 0, 0, 0]), 0);
                }
                let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None)
                    .expect("direct output program");
                let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
                    &program,
                    128,
                    ROOT_AFFINITY_LOADED,
                    |_| {},
                    dispatcher,
                )
                .expect("production direct output runtime");
                assert_eq!(outcome.run.exit_code, 0, "{flags:?}: {:?}", outcome.run);
                assert!(!outcome.run.trap_limit_hit);
                if stdio_crossing {
                    let counters = outcome
                        .physical
                        .syscall_counters()
                        .expect("crossing counters");
                    // Forwarded counts entry attempts before native staging:
                    // one supplies the untouched page and rewinds, the next
                    // crosses. Bounded host tracing verifies one actual I/O.
                    for ordinal in [63, 67] {
                        assert_eq!(
                            counters.forwarded[ordinal].load(std::sync::atomic::Ordering::Acquire),
                            2,
                            "one preparation entry and one crossing entry: {ordinal}"
                        );
                    }
                }
            }
        },
    );
}

/// Loopback peers for `native_child_inet.S`: a TCP listener that answers
/// "ping" with "pong" and closes after the client's EOF, and a UDP responder
/// that answers each datagram with "a". Each serves one exchange on its own
/// thread; the ports are the fixture's network-order `-D` values.
struct InetPeers {
    defines: Vec<String>,
}

impl InetPeers {
    fn tcp(listener: std::net::TcpListener) {
        use std::io::{Read, Write};
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("guest connect");
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(30)))
                .expect("peer read timeout");
            let mut ping = [0u8; 4];
            stream.read_exact(&mut ping).expect("guest ping");
            assert_eq!(&ping, b"ping");
            stream.write_all(b"pong").expect("pong");
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).expect("guest shutdown");
        });
    }

    fn start() -> Self {
        let wire = |port: u16| port.swap_bytes().to_string();
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("tcp listener");
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp responder");
        // The non-blocking dialer's peer only accepts.
        let tcp_nb = std::net::TcpListener::bind("127.0.0.1:0").expect("tcp listener");
        let mut defines = vec![
            format!(
                "-DTCP_PORT={}",
                wire(tcp.local_addr().expect("bound address").port())
            ),
            format!(
                "-DUDP_PORT={}",
                wire(udp.local_addr().expect("bound address").port())
            ),
            format!(
                "-DTCP_NB_PORT={}",
                wire(tcp_nb.local_addr().expect("bound address").port())
            ),
        ];
        Self::tcp(tcp);
        std::thread::spawn(move || {
            let _ = tcp_nb.accept();
        });
        std::thread::spawn(move || {
            let mut query = [0u8; 16];
            let (_, from) = udp.recv_from(&mut query).expect("guest query");
            udp.send_to(b"a", from).expect("answer");
        });
        // IPv6 loopback when the host has it.
        if let Ok(tcp6) = std::net::TcpListener::bind("[::1]:0") {
            defines.push(format!(
                "-DTCP6_PORT={}",
                wire(tcp6.local_addr().expect("bound address").port())
            ));
            Self::tcp(tcp6);
        }
        Self { defines }
    }
}

/// #231, director ruling D2: a forked native child's socket calls are its
/// own, never the run root's. Its blocking TCP socket's SO_PEERCRED is
/// Linux's `{0, -1, -1}`, a recv into a 64 KiB buffer returns data, a
/// 100000-byte blocking send returns 100000, a send after
/// `shutdown(SHUT_WR)` raises the child's own SIGPIPE with EPIPE (none with
/// `MSG_NOSIGNAL`, and `write` raises it too), and once it drops to uid
/// 1000 `socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)` is EPERM while a TCP
/// socket still opens. Red before the caller identity: the raw socket ran
/// under the run root's capabilities and reached the host (EACCES here,
/// exit 59), and a 64 KiB recv did not fit one record (EINVAL, exit 48).
#[test]
fn native_child_inet_calls_run_under_the_childs_own_identity() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("identity peer");
    let port = listener.local_addr().expect("bound address").port();
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("guest connect");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .expect("peer read timeout");
        stream.write_all(&[0x5a; 70_000]).expect("peer data");
        let mut received = Vec::new();
        let _ = stream.read_to_end(&mut received);
        received.len()
    });
    let defines = [
        "-DTCP_PORT=0".to_owned(),
        "-DUDP_PORT=0".to_owned(),
        "-DTCP_NB_PORT=0".to_owned(),
        format!("-DID_PORT={}", port.swap_bytes()),
    ];
    let defines: Vec<&str> = defines.iter().map(String::as_str).collect();
    let elf = native_exit_fixture_with_flags("native_child_inet.S", &defines);
    let outcome = run_exec_fixture(&elf, 256);
    assert_eq!(
        outcome.run.exit_code, 0,
        "child identity stage (100 + stage = ENOSYS; see native_child_inet.S): {:?}",
        outcome.run
    );
    let received = peer.join().expect("identity peer");
    assert_eq!(
        received, 100_000,
        "the 100000-byte blocking send delivered its whole buffer"
    );
}

/// #2414 review P0-1: a forked native child's transfers keep their whole
/// extent across host-file records. A 65000-byte UDP datagram is sent and
/// received whole; a 100000-byte one is EMSGSIZE and transmits nothing; a
/// short receive buffer truncates a datagram and discards its rest; a
/// blocking 409600-byte TCP send into a small receive window returns its
/// full count; a 200000-byte MSG_WAITALL receive returns its full count.
/// The child exits 128 + the mask of failed checks (see
/// native_child_inet.S). Red before the fix: the record cap clipped each
/// transfer to 61440 bytes.
#[test]
fn native_child_inet_transfers_keep_their_whole_extent() {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp peer");
    let udp_port = udp.local_addr().expect("bound address").port();
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("tcp peer");
    let tcp_port = tcp.local_addr().expect("bound address").port();
    // A small receive window: the guest's blocking send fills it and waits
    // for the peer to drain it.
    let window: libc::c_int = 8192;
    // SAFETY: a live socket and a correctly sized option value.
    let set = unsafe {
        libc::setsockopt(
            tcp.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw const window).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(set, 0, "small receive window");
    let udp_peer = std::thread::spawn(move || {
        udp.set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .expect("peer read timeout");
        let mut sizes = Vec::new();
        let mut datagram = vec![0u8; 70_000];
        let from = loop {
            let (len, from) = udp.recv_from(&mut datagram).expect("guest datagram");
            sizes.push(len);
            if len == 1 {
                break from;
            }
        };
        udp.send_to(&[b'A'; 65_000], from).expect("large answer");
        udp.send_to(&[b'C'; 3_000], from).expect("truncated answer");
        sizes
    });
    let tcp_peer = std::thread::spawn(move || {
        let (mut stream, _) = tcp.accept().expect("guest connect");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .expect("peer read timeout");
        // Let the guest's send fill the window before draining it.
        std::thread::sleep(std::time::Duration::from_millis(300));
        let mut received = 0;
        let mut chunk = [0u8; 4096];
        while received < 409_600 {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => received += read,
            }
        }
        // The MSG_WAITALL receive waits across these slices.
        for _ in 0..4 {
            if stream.write_all(&[b'B'; 50_000]).is_err() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest);
        received
    });
    let defines = [
        "-DTCP_PORT=0".to_owned(),
        "-DUDP_PORT=0".to_owned(),
        "-DTCP_NB_PORT=0".to_owned(),
        format!("-DXFER_TCP_PORT={}", tcp_port.swap_bytes()),
        format!("-DXFER_UDP_PORT={}", udp_port.swap_bytes()),
    ];
    let defines: Vec<&str> = defines.iter().map(String::as_str).collect();
    let elf = native_exit_fixture_with_flags("native_child_inet.S", &defines);
    let outcome = run_exec_fixture(&elf, 256);
    assert_eq!(
        outcome.run.exit_code, 0,
        "child transfer checks (128 + failed-check mask, or a stage; see native_child_inet.S): {:?}",
        outcome.run
    );
    assert_eq!(
        udp_peer.join().expect("udp peer"),
        [65_000, 1],
        "the 65000-byte datagram arrived whole, nothing of the 100000-byte one"
    );
    assert_eq!(
        tcp_peer.join().expect("tcp peer"),
        409_600,
        "the blocking send delivered its whole buffer"
    );
}

/// #2414 review P0-2: a poll a forked native child issues again after an
/// interrupted one waits its own timeout. `poll(u, POLLIN, 1000)` on a UDP
/// socket nothing has arrived on is interrupted by SIGUSR1 (EINTR, its
/// handler ran); 800 ms later, past the interrupted call's deadline, the
/// same poll still waits for a datagram a grandchild sends after 500 ms
/// (1, POLLIN). Red before the fix: the signal's cancellation of the
/// host-readiness wait was refused (Stale), which failed the run; and the
/// re-issued poll inherited the interrupted call's spent deadline and
/// returned 0 at once.
#[test]
fn native_child_inet_repoll_after_eintr_waits_its_own_timeout() {
    let defines = [
        "-DTCP_PORT=0",
        "-DUDP_PORT=0",
        "-DTCP_NB_PORT=0",
        "-DREPOLL",
    ];
    let elf = native_exit_fixture_with_flags("native_child_inet.S", &defines);
    let outcome = run_exec_fixture(&elf, 256);
    assert_eq!(
        outcome.run.exit_code, 0,
        "child re-poll checks (128 + failed-check mask, or a stage; see native_child_inet.S): {:?}",
        outcome.run
    );
}

/// A resolver's name servers on loopback (#2418): a UDP responder on
/// 127.0.0.1 and one on `::1`, each answering every datagram with `R` and
/// its payload until the test ends.
struct DnsResponders {
    defines: Vec<String>,
}

impl DnsResponders {
    fn start() -> Self {
        let wire = |port: u16| port.swap_bytes().to_string();
        let answer = |socket: std::net::UdpSocket| {
            std::thread::spawn(move || {
                let mut query = [0u8; 512];
                while let Ok((len, from)) = socket.recv_from(&mut query) {
                    let mut reply = vec![b'R'];
                    reply.extend_from_slice(&query[..len]);
                    let _ = socket.send_to(&reply, from);
                }
            });
        };
        let v4 = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp responder");
        let v6 = std::net::UdpSocket::bind("[::1]:0").expect("udp6 responder");
        let defines = vec![
            format!(
                "-DDNS_PORT={}",
                wire(v4.local_addr().expect("bound").port())
            ),
            format!(
                "-DDNS6_PORT={}",
                wire(v6.local_addr().expect("bound").port())
            ),
        ];
        answer(v4);
        answer(v6);
        Self { defines }
    }
}

/// What Linux answers each step of the `DNS_PORT` mode of
/// `native_child_inet.S`, as the Docker oracle ran the same fixture: a
/// descriptor-valued step is any descriptor (`None` here), every other step
/// its exact result.
const DNS_STEP_ORACLE: [Option<i64>; 33] = [
    None,      // 0 socket(AF_INET6, SOCK_DGRAM)
    Some(0),   // 1 connect [::1]
    Some(3),   // 2 write
    Some(1),   // 3 poll(POLLIN)
    Some(4),   // 4 read "Rgo6"
    None,      // 5 epoll_create1
    None,      // 6 socket(AF_INET, SOCK_DGRAM)
    Some(0),   // 7 connect 127.0.0.1
    Some(0),   // 8 epoll_ctl(ADD)
    Some(3),   // 9 write
    Some(1),   // 10 epoll_wait
    Some(5),   // 11 its events: EPOLLIN|EPOLLOUT
    Some(4),   // 12 read "Rgo4"
    None,      // 13 socket(AF_INET, SOCK_DGRAM)
    Some(0),   // 14 connect
    Some(2),   // 15 sendmmsg of two
    Some(7),   // 16 msg_len of the A query
    Some(10),  // 17 msg_len of the AAAA query
    Some(1),   // 18 poll(POLLIN)
    Some(8),   // 19 recvfrom "RA-query"
    Some(1),   // 20 poll(POLLIN)
    Some(11),  // 21 recvfrom "RAAAA-query"
    Some(7),   // 22 sendmsg
    Some(1),   // 23 poll(POLLIN)
    Some(8),   // 24 recvmsg
    Some(16),  // 25 its msg_namelen
    Some(1),   // 26 sendto
    Some(1),   // 27 poll(POLLIN)
    Some(1),   // 28 recvmmsg of one
    Some(2),   // 29 its msg_len "Rq"
    Some(1),   // 30 sendmmsg of two, the second unmapped
    Some(7),   // 31 msg_len of the one sent
    Some(-90), // 32 sendmsg larger than any datagram: EMSGSIZE
];

/// Run the `DNS_PORT` mode (`root`: in the run root, else in a forked
/// native child) and return each step's raw result.
fn dns_style_udp_steps(root: bool) -> Vec<i64> {
    let responders = DnsResponders::start();
    let mut defines = vec!["-DTCP_PORT=0", "-DUDP_PORT=0", "-DTCP_NB_PORT=0"];
    defines.extend(responders.defines.iter().map(String::as_str));
    if root {
        defines.push("-DDNS_ROOT");
    }
    let elf = native_exit_fixture_with_flags("native_child_inet.S", &defines);
    let outcome = run_exec_fixture(&elf, 256);
    assert_eq!(outcome.run.exit_code, 0, "{:?}", outcome.run);
    outcome
        .run
        .stdout
        .chunks_exact(8)
        .map(|word| i64::from_le_bytes(word.try_into().expect("one step")))
        .collect()
}

/// Go's resolver dial: a connected AF_INET6 datagram socket, write, poll
/// and read.
const GO_DIAL_STEPS: core::ops::RangeInclusive<usize> = 0..=4;
/// Go's netpoller: a connected AF_INET datagram socket in an epoll set.
const GO_NETPOLL_STEPS: core::ops::RangeInclusive<usize> = 5..=12;
/// glibc's resolver: sendmmsg of A and AAAA, recvfrom, and the other
/// message calls (sendmsg, recvmsg, recvmmsg), each header on a page the
/// call writes first (#2418 review P0-1); then a batch whose later entry
/// faults (P0-3) and a send larger than any datagram (P0-5).
const GLIBC_STEPS: core::ops::RangeInclusive<usize> = 13..=32;

fn assert_dns_steps_are_linux(steps: &[i64], ranges: &[core::ops::RangeInclusive<usize>]) {
    assert_eq!(steps.len(), DNS_STEP_ORACLE.len(), "{steps:?}");
    let mismatched: Vec<(usize, i64, Option<i64>)> = ranges
        .iter()
        .flat_map(|range| range.clone())
        .map(|step| (step, steps[step], DNS_STEP_ORACLE[step]))
        .filter(|(_, got, want)| match want {
            Some(want) => got != want,
            None => *got < 0,
        })
        .collect();
    assert!(
        mismatched.is_empty(),
        "(step, carrick, linux) where they differ (-38 is ENOSYS): {mismatched:?}; all: {steps:?}"
    );
}

/// #2418: a forked native child makes glibc's resolver calls (sendmmsg of
/// A and AAAA queries on a connected UDP socket, poll, recvfrom, and
/// sendmsg, recvmsg and recvmmsg) and Go's resolver dial (a connected
/// AF_INET6 socket, write, poll, read) against loopback name servers, with
/// the Docker oracle's results. Red before the message calls were staged:
/// sendmmsg, sendmsg, recvmsg and recvmmsg were each a counted ENOSYS.
#[test]
fn native_child_glibc_resolver_calls_answer_as_linux() {
    assert_dns_steps_are_linux(&dns_style_udp_steps(false), &[GO_DIAL_STEPS, GLIBC_STEPS]);
}

/// #2418 item 2: Go's netpoller adds the dialed socket to its epoll set.
/// A native child's `epoll_ctl(EPOLL_CTL_ADD)` of a host socket is a
/// counted ENOSYS, which Go's dial returns unwrapped (`dial udp [::1]:53:
/// function not implemented`).
#[test]
fn native_child_go_netpoller_adds_a_udp_socket_to_epoll() {
    assert_dns_steps_are_linux(&dns_style_udp_steps(false), &[GO_NETPOLL_STEPS]);
}

#[test]
fn native_child_epoll_ctl_validates_exclusive_on_host_socket() {
    let elf = native_exit_fixture_with_flags(
        "native_child_inet.S",
        &[
            "-DTCP_PORT=0",
            "-DUDP_PORT=0",
            "-DTCP_NB_PORT=0",
            "-DEPOLL_EXCLUSIVE",
        ],
    );
    let outcome = run_exec_fixture(&elf, 128);
    assert_eq!(outcome.run.exit_code, 0, "{:?}", outcome.run);
}

/// A real UDP peer supplies a datagram after two fork-related native
/// threads release their execution lanes into the inherited epoll's queue.
#[test]
fn native_child_host_epoll_wakes_two_parked_waiters() {
    use std::time::{Duration, Instant};
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp peer");
    peer.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let port = format!(
        "-DEPOLL_WAIT_PORT={}",
        peer.local_addr().unwrap().port().swap_bytes()
    );
    let elf = native_exit_fixture_with_flags(
        "native_child_inet.S",
        &["-DTCP_PORT=0", "-DUDP_PORT=0", "-DTCP_NB_PORT=0", &port],
    );
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF");
    let mut sender = None;
    let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
        &program,
        256,
        ROOT_AFFINITY_LOADED,
        |carrier| {
            let zone = carrier.carrier_zone_wake().expect("carrier wake domain");
            sender = Some(std::thread::spawn(move || {
                let mut ping = [0u8];
                let (len, client) = peer.recv_from(&mut ping).expect("native child ping");
                assert_eq!((len, ping), (1, [1]));
                // A witness-only observation of guest scheduler records.
                // The application neither probes nor sleeps for readiness.
                let bound = Instant::now() + Duration::from_secs(4);
                loop {
                    let waits = (1..=carrick_sched_core::ZONE_RECORDS).filter_map(|index| {
                        let id = carrick_sched_core::RecordId::from_raw(index as u32)?;
                        let record = zone.zone().record(id);
                        let wait = record.object_wait_census()?;
                        (record.has_adapter_operation() && wait.queue != 0)
                            .then_some((wait.queue, wait.generation))
                    });
                    let mut counts = std::collections::HashMap::new();
                    if waits.into_iter().any(|key| {
                        let count = counts.entry(key).or_insert(0);
                        *count += 1;
                        *count == 2
                    }) {
                        break;
                    }
                    assert!(
                        Instant::now() < bound,
                        "both waits must enrol before the host reply"
                    );
                    std::thread::yield_now();
                }
                assert_eq!(peer.send_to(b"r", client).unwrap(), 1);
            }));
        },
        carrick_kernel::dispatch::SyscallDispatcher::default(),
    )
    .map_err(|failure| failure.error)
    .expect("run native epoll waiters");
    assert_eq!(outcome.run.exit_code, 0, "{:?}", outcome.run);
    sender
        .unwrap()
        .join()
        .expect("host supplied readiness after both parks");
}

#[test]
fn native_child_host_epoll_reports_unrequested_hup_and_error() {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::time::Duration;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("reset peer");
    let port = format!(
        "-DEPOLL_HUP_PORT={}",
        listener.local_addr().unwrap().port().swap_bytes()
    );
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("native child connected");
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut ping = [0];
        socket
            .read_exact(&mut ping)
            .expect("epoll registration is live");
        assert_eq!(ping, [1]);
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: the peer owns the live TCP descriptor and linger value.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&linger as *const libc::linger).cast(),
                core::mem::size_of::<libc::linger>() as libc::socklen_t,
            )
        };
        assert_eq!(result, 0);
    });
    let elf = native_exit_fixture_with_flags(
        "native_child_inet.S",
        &["-DTCP_PORT=0", "-DUDP_PORT=0", "-DTCP_NB_PORT=0", &port],
    );
    let outcome = run_exec_fixture(&elf, 128);
    assert_eq!(outcome.run.exit_code, 0, "{:?}", outcome.run);
    server.join().expect("TCP peer reset after registration");
}

/// #2418 item 3: the x86 run root makes the same resolver calls itself.
/// Its `socket()` is a counted ENOSYS: x86 has no crossing for the socket
/// family, and the venue serves only a native child's.
#[test]
#[ignore = "#2418 item 3: the x86 run root's sockets are not served yet"]
fn run_root_resolver_calls_answer_as_linux() {
    assert_dns_steps_are_linux(
        &dns_style_udp_steps(true),
        &[GO_DIAL_STEPS, GO_NETPOLL_STEPS, GLIBC_STEPS],
    );
}

/// #231: a forked native child's blocking AF_INET/AF_INET6 TCP and UDP
/// sockets cross to the host network: socket, setsockopt, connect,
/// getsockopt(SO_ERROR), getpeername, send, recv (MSG_WAITALL), shutdown,
/// recv EOF and close against a loopback listener; a DNS-style UDP
/// sendto, poll(POLLIN) until the answer, recvfrom, getsockname and a poll
/// that times out; a non-blocking connect completed through poll(POLLOUT)
/// and getsockopt(SO_ERROR); then TCP over `::1`. The blocking calls and
/// polls wait on the member's host-readiness queue. Red on main: the
/// child's `socket` was a counted ENOSYS (exit 101).
#[test]
fn native_child_inet_tcp_and_udp_cross_to_the_host_network() {
    let peers = InetPeers::start();
    let defines: Vec<&str> = peers.defines.iter().map(String::as_str).collect();
    let elf = native_exit_fixture_with_flags("native_child_inet.S", &defines);
    let outcome = run_exec_fixture(&elf, 256);
    assert_eq!(
        outcome.run.exit_code, 0,
        "child inet stage (100 + stage = ENOSYS; see native_child_inet.S): {:?}",
        outcome.run
    );
}

/// #2620 part A (x86 twin; x86 has a physical service doorbell so this passes
/// before and after the neutral host-work mark fix): parent forks, child execs
/// a program that runs 20 rounds of `poll(fd, POLLIN, 50ms)` on a never-ready
/// host UDP socket and calls `_exit(7)`, and parent's `wait4(-1)` returns 7
/// within ~2 s.
#[test]
fn native_fork_exec_child_polls_never_ready_host_socket_twenty_rounds() {
    bounded_witness(
        "native_fork_exec_child_polls_never_ready_host_socket_twenty_rounds",
        || {
            run_x86_fork_exec_poll_witness(false);
        },
    );
}

/// Readiness variant of [`native_fork_exec_child_polls_never_ready_host_socket_twenty_rounds`]:
/// on each of 20 rounds a loopback UDP responder replies 10 ms after the
/// child's trigger so `poll` parks on host readiness, wakes on socket
/// readiness, republishes via `publish_pending_host_file`, drains one byte, and
/// exits 7 within ~2 s.
#[test]
fn native_fork_exec_child_polls_ready_host_socket_twenty_rounds() {
    bounded_witness(
        "native_fork_exec_child_polls_ready_host_socket_twenty_rounds",
        || {
            run_x86_fork_exec_poll_witness(true);
        },
    );
}

fn run_x86_fork_exec_poll_witness(become_ready: bool) {
    let dir = tempfile::tempdir_in("/tmp").expect("exec poll fixture directory");
    let responder_port = become_ready.then(|| {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind udp responder");
        let port = sock.local_addr().expect("local addr").port().swap_bytes();
        std::thread::spawn(move || {
            let mut buf = [0u8; 8];
            while let Ok((_, peer)) = sock.recv_from(&mut buf) {
                std::thread::sleep(std::time::Duration::from_millis(10));
                let _ = sock.send_to(b"a", peer);
            }
        });
        format!("-DPEER_PORT={port}")
    });

    let successor_path = dir.path().join("poll-child");
    let mut succ_flags = vec!["-DSUCCESSOR"];
    if let Some(ref port_flag) = responder_port {
        succ_flags.push(port_flag.as_str());
    }
    let successor_elf = native_exit_fixture_with_flags("native_exec_poll.S", &succ_flags);
    carrick_test_support::executable::write_executable_mode(&successor_path, &successor_elf, 0o700);

    let path_define = format!("-DSUCCESSOR_PATH=\"{}\"", successor_path.display());
    let parent_elf = native_exit_fixture_with_flags("native_exec_poll.S", &[&path_define]);
    let parent_bin = dir.path().join("poll-parent");
    carrick_test_support::executable::write_executable_mode(&parent_bin, &parent_elf, 0o700);

    let native_start = std::time::Instant::now();
    let native_status = std::process::Command::new(&parent_bin)
        .status()
        .expect("run native Linux oracle");
    assert_eq!(
        native_status.code(),
        Some(7),
        "native Linux oracle must reap child _exit(7): {native_status:?}"
    );
    assert!(
        native_start.elapsed() < std::time::Duration::from_secs(2),
        "native Linux oracle exceeded 2s: {:?}",
        native_start.elapsed()
    );

    let carrick_start = std::time::Instant::now();
    let outcome = run_exec_fixture(&parent_elf, 512);
    let elapsed = carrick_start.elapsed();
    assert_eq!(
        outcome.run.exit_code, 7,
        "parent wait4(-1) must observe child _exit(7): {:?}",
        outcome.run
    );
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "Carrick KVM fork+exec+20x poll+wait4(-1) must finish within 2s, took {elapsed:?}"
    );
}

/// #2722: a large `PROT_NONE|MAP_NORESERVE` reservation must find a gap in the
/// initial mmap arena. The fixture reserves, commits a part and writes it, and
/// exits 7 on success, or with the errno of the first failing call (see
/// `native_child_mprotect_shapes.S` for the cases). The same binary runs
/// natively first, as the Linux oracle.
fn run_reservation_shape(case: u32) -> carrick_runtime::prepare::PreparedKvmPoolOutcome {
    run_reservation_shape_on(case, ROOT_AFFINITY_LOADED)
}

/// [`run_reservation_shape`] with the run root schedulable on `affinity`.
fn run_reservation_shape_on(
    case: u32,
    affinity: u64,
) -> carrick_runtime::prepare::PreparedKvmPoolOutcome {
    let define = format!("-DCASE={case}");
    let elf = native_exit_fixture_with_flags("native_child_mprotect_shapes.S", &[&define]);
    run_beside_native_oracle(&elf, &format!("case {case}"), affinity)
}

/// Run `elf` natively (it must exit 7, Linux's answer), then on the
/// production KVM pool with the run root schedulable on `affinity`.
fn run_beside_native_oracle(
    elf: &[u8],
    label: &str,
    affinity: u64,
) -> carrick_runtime::prepare::PreparedKvmPoolOutcome {
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, elf, 0o755);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .output()
        .expect("run native oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle {label}");
    try_run_pool_fixture_with_root_affinity(elf, 4096, affinity)
        .unwrap_or_else(|error| panic!("{label} run: {error:?}"))
}

/// #3133: a sibling thread first-touches the pages of a 16 MiB private RW
/// region while the main thread toggles its protection RWX/RW; every
/// mprotect must return 0. On x86 the CPU's page walker sets ACCESSED and
/// DIRTY in a just-published leaf, possibly between an edit's snapshot and
/// its store, which the descriptor editor took for contention (an ENOSYS
/// from mprotect). Today the run ends before that is reachable: the host's
/// settlement of the sibling's first touch reads a leaf the main thread's
/// mprotect already edited and quarantines the carrier (`guest MMU
/// publication live descriptor mismatch`), or the first touch is refused
/// (`reason 0x9`), 5 of 5 runs either way (#2766).
#[test]
#[ignore = "#2766: a first touch's host settlement meets the sibling's mprotect first"]
fn production_mprotect_beside_a_sibling_threads_first_writes_always_lands() {
    let elf = native_exit_fixture_with_flags("native_sibling_mprotect_walker.S", &[]);
    let outcome = run_beside_native_oracle(&elf, "sibling walker", ROOT_AFFINITY_LOADED);
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (7, None),
        "exit (7 = Linux; 38 = an mprotect ENOSYS; 92 = a lost byte; 94 = no finish): {:?}",
        outcome.run
    );
}

macro_rules! reservation_shape_witness {
    ($name:ident, $case:expr, $doc:expr) => {
        #[doc = $doc]
        #[test]
        fn $name() {
            let outcome = run_reservation_shape($case);
            assert_eq!(
                (outcome.run.exit_code, outcome.run.terminating_signal),
                (7, None),
                "case {} exit (7 = Linux; else the errno, +100 from mmap): {:?}",
                $case,
                outcome.run
            );
        }
    };
}

reservation_shape_witness!(
    production_mprotect_commits_inside_a_gib_noreserve_reservation,
    1,
    "A forked child's 1 GiB PROT_NONE|MAP_NORESERVE reserve, 1 MiB committed RW inside it."
);
reservation_shape_witness!(
    production_mprotect_commits_inside_a_16_mib_reservation,
    6,
    "Size probe: as the GiB reserve, at 16 MiB."
);
reservation_shape_witness!(
    production_mprotect_commits_inside_a_256_mib_reservation,
    7,
    "Size probe: as the GiB reserve, at 256 MiB."
);
reservation_shape_witness!(
    production_mprotect_commits_inside_a_gib_reservation_in_the_root,
    8,
    "The GiB reserve issued by the run root, no fork."
);
reservation_shape_witness!(
    production_mprotect_commits_three_gib_into_a_4gib_reservation,
    10,
    "A 4 GiB reserve, 1 MiB committed RW 3 GiB into it."
);
reservation_shape_witness!(
    production_mprotect_makes_written_anonymous_memory_executable,
    11,
    "#2874: the root maps 1.875 MiB anonymous RW, writes it, mprotects it PROT_READ|PROT_EXEC \
     and runs it (V8's code range; ENOSYS before the fix)."
);
reservation_shape_witness!(
    production_mprotect_makes_a_committed_reserve_executable,
    12,
    "#2874: as the anonymous RW case, committed RW inside a 16 MiB PROT_NONE reserve."
);
reservation_shape_witness!(
    production_mprotect_makes_a_forked_childs_anonymous_memory_executable,
    13,
    "#2874: as the anonymous RW case, in a forked child while its parent waits."
);
reservation_shape_witness!(
    production_mprotect_and_munmap_cover_a_sparse_resident_range,
    14,
    "#3073: the root writes pages 0 and 2 of a 256 KiB RW map (two resident runs with a hole), \
     mprotects the whole range PROT_READ (the bytes and the hole read back), munmaps it, and its \
     read of page 0 faults (ENOSYS before the fix)."
);
reservation_shape_witness!(
    production_mprotect_and_munmap_cover_a_forked_childs_sparse_resident_range,
    15,
    "#3073: as the root's sparse range, in a forked child while its parent waits."
);
reservation_shape_witness!(
    production_mprotect_and_munmap_cover_a_range_of_many_resident_runs,
    16,
    "#3073: as the root's sparse range with every other page written: 32 resident runs."
);
/// #3108: as the root's sparse range, then one `mprotect(PROT_READ|PROT_WRITE)`
/// over it after the `PROT_READ`; pages 0 to 2 take a write (ENOSYS on x86).
/// The refusing leaf is the hole, first touched by a read under `PROT_READ`:
/// its grant records no write ceiling, so the widening is refused.
#[test]
#[ignore = "x86 mprotect RW after PROT_READ over a sparse range, see #3108"]
fn production_mprotect_widens_a_sparse_resident_range_back_to_rw() {
    let outcome = run_reservation_shape(19);
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (7, None),
        "case 19 exit (7 = Linux; else the errno, +100 from mmap): {:?}",
        outcome.run
    );
}
reservation_shape_witness!(
    production_munmap_retires_every_run_of_a_sparse_resident_range,
    18,
    "#3073: the root writes pages 0 and 2 of a 256 KiB RW map and munmaps the whole range with \
     no mprotect first; its read of page 2, the second resident run, then faults (ENOSYS from \
     the munmap before the fix)."
);

/// #2875, V8's `FreePages`: one `mprotect(PROT_NONE)` over the root's sparse
/// resident range returns 0 (ENOSYS before the fix). A kernel read and write
/// of it are EFAULT, a read faults `SEGV_ACCERR` at page 0, and widening it
/// back to RW finds both resident pages' bytes.
#[test]
fn production_mprotect_none_covers_a_sparse_resident_range() {
    let outcome = run_reservation_shape(17);
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (7, None),
        "case 17 exit (7 = Linux; else the errno, +100 from mmap): {:?}",
        outcome.run
    );
}

/// #2875, two live threads, with the root schedulable on either vCPU: a
/// sibling that has read a resident page keeps reading it while the main
/// thread mprotects it `PROT_NONE`. A sibling read during or after the
/// change must fault `SEGV_ACCERR` at the page (93: the read after the
/// mprotect returned did not fault, a stale translation), and widening it
/// back finds its byte. The fault may come before the mprotect returns; the
/// handler does not tell the two apart. The x86 ring doesn't yet serve
/// getcpu(2) or sched_setaffinity(2) (#3131), so the threads are not forced
/// onto different vCPUs and this is not a cross-vCPU invalidation witness.
#[test]
fn production_mprotect_none_faults_a_spinning_sibling_thread_with_accerr() {
    let outcome = run_reservation_shape_on(20, kvm_pool_fixture::ROOT_AFFINITY_ANY);
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (7, None),
        "case 20 exit (7 = Linux; 93 = no fault after the mprotect): {:?}",
        outcome.run
    );
}

/// #2875: forking a `PROT_NONE` private page. Until slice B (the fork arm
/// of a no-access leaf, through #3061's core fork), the core refuses the
/// fork as `MmError::Core`, and the refusal must be clean: `wait4(-1,
/// WNOHANG)` is ECHILD (88 if a child was left), the parent widens the page
/// and still reads its byte (92 if it is gone), and a second fork succeeds
/// (89) and its child reads the byte and exits 7 (87 otherwise). No fork
/// refusal answers EFAULT (#3085): a core refusal is `Quarantined`, EIO, so
/// the exit is 120 + EIO; 7 once slice B makes the first fork succeed as on
/// Linux. The core's typing of this leaf is #3194.
#[test]
fn production_fork_of_a_prot_none_page_refuses_cleanly_and_keeps_the_parents_page() {
    let outcome = run_reservation_shape(22);
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (120 + 5, None),
        "case 22 exit (125 = a clean EIO refusal; 7 = Linux): {:?}",
        outcome.run
    );
    // 125 is also a failed run's status; a failed run names its cause on
    // stderr, and this one must have none.
    assert!(
        outcome.run.stderr.is_empty(),
        "case 22 is the guest's exit, not a failed run: {}",
        String::from_utf8_lossy(&outcome.run.stderr)
    );
}

/// #2875 slice B: the Linux contract for case 22. The child inherits the
/// no-access page, widens it and reads the parent's byte; the parent keeps
/// its own copy.
#[test]
#[ignore = "x86 fork of a PROT_NONE private page, #2875 slice B"]
fn production_fork_of_a_prot_none_page_inherits_it_as_on_linux() {
    let outcome = run_reservation_shape(22);
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (7, None),
        "case 22 exit (7 = Linux): {:?}",
        outcome.run
    );
}
reservation_shape_witness!(
    production_mprotect_widening_in_a_forked_child_keeps_the_parents_page,
    21,
    "#3121: a forked child widens a page its parent wrote and made `PROT_READ` back to RW and \
     writes it; the parent still reads its own byte (92, now 99, before the fix: the fork \
     shared the read-only leaf unarmed)."
);
reservation_shape_witness!(
    production_fork_child_runs_beside_a_parent_holding_a_4gib_reservation,
    9,
    "The root reserves 4 GiB, grows brk and the stack, then forks; both processes keep their own \
     committed page and the child reserves 1 GiB more."
);

/// #2763: two threads of one forked child churn `mmap`, first touch,
/// `mprotect` and `munmap` on their shared MM for every round, whatever a call
/// returns. A fault that one cause refused, and whose probe then named
/// another, parked rechecking the first cause: the recheck never matched, the
/// CPU spun with interrupts masked and never acknowledged its sibling's TLB
/// shootdown, and the sender's CPL0 kernel died at the fatal port (`0xcc`).
///
/// Scoped to that claim: the path must be taken (some fault parks on the key
/// its probe named for another cause, counted by the ring as
/// `fault_parks_on_probed_cause`), and each run must end without a CPL0
/// kernel fatal. A run may still end on a host-owner refusal (#2766) or with
/// a returned errno; the full contract is the ignored test below.
#[test]
fn native_child_threaded_mm_faults_acknowledge_every_shootdown() {
    let elf = native_exit_fixture_with_flags("native_child_threaded_mm.S", &["-DKEEP_CHURNING"]);
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let cpl0_fatal = |text: &str| {
        [
            "port 0xcc",
            "doorbell 0xcc",
            "CPL0 kernel panic",
            "CPL0 fatal exit",
        ]
        .iter()
        .any(|needle| text.contains(needle))
    };
    let probed_parks = |physical: &carrick_vmm_kvm::cpl0_boot::ProductionCpuFactory| {
        physical
            .syscall_counters()
            .expect("counters")
            .fault_parks_on_probed_cause
            .load(std::sync::atomic::Ordering::Acquire)
    };
    let endings: Vec<(String, u64)> = (0..3)
        .map(|_| {
            match kvm_pool_fixture::try_run_program_with_root_affinity_typed(
                &program,
                1 << 20,
                kvm_pool_fixture::ROOT_AFFINITY_ANY,
                |_| {},
            ) {
                Ok(outcome) => (
                    format!(
                        "exit {} signal {:?}",
                        outcome.run.exit_code, outcome.run.terminating_signal
                    ),
                    probed_parks(&outcome.physical),
                ),
                Err(failure) => (
                    format!("{:?}", failure.error),
                    failure.physical.as_deref().map_or(0, probed_parks),
                ),
            }
        })
        .collect();
    eprintln!("#2763 threaded mm endings (ending, probed-cause parks): {endings:?}");
    assert!(
        !endings.iter().any(|(ending, _)| cpl0_fatal(ending)),
        "a run ended in a CPL0 kernel fatal (an unacknowledged shootdown is #2763): {endings:?}"
    );
    assert!(
        endings.iter().map(|(_, parks)| parks).sum::<u64>() > 0,
        "no fault parked on a probed cause other than its refusal's, so the #2763 path was \
         never taken: {endings:?}"
    );
}

/// #2749 fatal 1: two threads of one forked child run `mmap`, first touch,
/// `mprotect` and `munmap` at once on their shared MM. They contend for the
/// MM's reservation root and descriptor editor. Contention is "not now": no
/// call may come back as an errno, and none may leave the ring.
#[test]
#[ignore = "#2766: a fault crossing races the sibling's ring edit and the host owner fails the run"]
fn native_child_threaded_mm_calls_never_return_contention_as_an_errno() {
    let elf = native_exit_fixture("native_child_threaded_mm.S");
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o755);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .output()
        .expect("run native oracle");
    assert_eq!(native.status.code(), Some(0), "native Linux oracle");
    let outcome =
        try_run_pool_fixture_with_root_affinity(&elf, 1 << 20, kvm_pool_fixture::ROOT_AFFINITY_ANY)
            .expect("threaded mm run");
    let counters = outcome.physical.syscall_counters().expect("counters");
    let load =
        |counter: &std::sync::atomic::AtomicU64| counter.load(std::sync::atomic::Ordering::Acquire);
    // x86 numbers: 9 mmap, 10 mprotect, 11 munmap.
    let mm = |bucket: &[std::sync::atomic::AtomicU64]| [9, 10, 11].map(|nr| load(&bucket[nr]));
    let leaves = counters.anonymous_leaves.each_ref().map(load);
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "child exit (0 = Linux; else the first errno). mmap/mprotect/munmap served {:?} \
         refused {:?} refused_child {:?}; anonymous leaves {leaves:?}",
        mm(&counters.served),
        mm(&counters.refused),
        mm(&counters.refused_child),
    );
    assert_eq!(
        [mm(&counters.refused), mm(&counters.refused_child)],
        [[0; 3]; 2],
        "mmap/mprotect/munmap refusals; anonymous leaves {leaves:?}"
    );
}

/// #2900: a context standing on its `SYSCALL` (a sigreturn to a parked
/// boundary, as a Go `Syscall6` site) is persisted by a signal checkpoint
/// whose frame copy is contended, resumed, and persisted again, `ROUNDS`
/// times. It must re-enter that `SYSCALL` exactly once with every argument
/// register intact, and each switch-in must find it labelled at its
/// `SYSCALL`, so no rerun can rewind it into the argument shuffle in front of
/// the instruction. Red before the fix: the return checkpoint labelled every
/// captured frame "after `SYSCALL`", and the census counted the boundary
/// context resumed under that label (exit 14).
fn syscall_boundary_rerun(flags: &[&str]) {
    let elf = native_exit_fixture_with_flags("native_syscall_boundary_rerun.S", flags);
    assert_eq!(native_oracle_status(&elf), Some(0), "native Linux oracle");
    let outcome = kvm_pool_fixture::try_run_instrumented_pool_fixture(&elf, 4096)
        .map_err(|failure| failure.error)
        .expect("syscall boundary rerun");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "first step that differs from Linux (see native_syscall_boundary_rerun.S): {:?}",
        outcome.run
    );
}

#[test]
fn production_syscall_boundary_reenters_once_after_contended_signal_copies() {
    syscall_boundary_rerun(&[]);
}

#[test]
fn production_syscall_boundary_reenters_once_after_owner_waited_signal_copies() {
    syscall_boundary_rerun(&["-DEDITOR_BUSY"]);
}

/// #2900 acceptance guard: Go's netpoller shape. The root blocks in
/// `epoll_pwait` through Go's `Syscall6` argument shuffle while a peer
/// thread on the other CPU interrupts it with an `SA_RESTART` signal and
/// wakes it through an eventfd. Every return keeps every argument register,
/// `events` above all: #2900 saw it hold the call's own return RIP.
#[test]
fn production_go_shaped_epoll_pwait_keeps_its_arguments_under_signals() {
    let elf = native_exit_fixture("native_epoll_wait_args.S");
    assert_eq!(native_oracle_status(&elf), Some(0), "native Linux oracle");
    let outcome = kvm_pool_fixture::try_run_instrumented_pool_fixture(&elf, 1 << 16)
        .map_err(|failure| failure.error)
        .expect("Go-shaped epoll_pwait run");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "first step that differs from Linux (see native_epoll_wait_args.S): {:?}",
        outcome.run
    );
}

/// Build the soft lane's `read_only_alias.rs` fixture (#3299) as a static
/// x86_64 musl binary with `shape` baked in (the pool passes no argv).
fn read_only_alias_fixture(shape: &str) -> Vec<u8> {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../carrick-softcpu-aarch64-host/tests/fixtures/read_only_alias.rs");
    let dir = tempfile::tempdir().expect("fixture directory");
    let out = dir.path().join("read-only-alias");
    let status = std::process::Command::new("rustc")
        .args([
            "--target",
            "x86_64-unknown-linux-musl",
            "-C",
            "relocation-model=static",
            "-C",
            "linker=rust-lld",
            "-C",
            "linker-flavor=ld.lld",
            "-C",
            "link-arg=--no-pie",
            "-o",
        ])
        .arg(&out)
        .arg(&source)
        .env("READ_ONLY_ALIAS_SHAPE", shape)
        .status()
        .expect("compile the read-only alias fixture");
    assert!(status.success(), "rustc read_only_alias.rs: {status}");
    std::fs::read(&out).expect("read the read-only alias fixture")
}

/// #3299 on x86: a store to a page whose protection forbids writing faults
/// `SIGSEGV`/`SEGV_ACCERR` at the target with the byte unchanged (the
/// fixture exits 0; 2-5 name the wrong ending, 1 = the store landed), on
/// the native oracle and as the KVM pool's run root.
fn run_read_only_alias_on_kvm(shape: &str) {
    let elf = read_only_alias_fixture(shape);
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o755);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .output()
        .expect("run native oracle");
    println!(
        "read-only alias {shape}: native {} {:?}",
        native.status,
        String::from_utf8_lossy(&native.stdout)
    );
    assert_eq!(native.status.code(), Some(0), "native oracle {shape}");
    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 4096, ROOT_AFFINITY_LOADED)
        .unwrap_or_else(|error| panic!("read-only alias {shape} run: {error:?}"));
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (0, None),
        "read-only alias {shape} (0 = Linux; 1 = the store landed; 2-5 = wrong fault): {:?}",
        outcome.run
    );
}

macro_rules! read_only_alias_kvm_witness {
    ($name:ident, $shape:literal) => {
        #[doc = concat!("#3299 on x86 KVM, shape `", $shape, "` of `read_only_alias.rs`.")]
        #[test]
        fn $name() {
            run_read_only_alias_on_kvm($shape);
        }
    };
    ($name:ident, $shape:literal, ignore = $why:literal) => {
        #[doc = concat!("#3299 on x86 KVM, shape `", $shape, "` of `read_only_alias.rs`.")]
        #[test]
        #[ignore = $why]
        fn $name() {
            run_read_only_alias_on_kvm($shape);
        }
    };
}
read_only_alias_kvm_witness!(
    production_store_to_fresh_private_read_only_high_page_faults_accerr,
    "private-read"
);
read_only_alias_kvm_witness!(
    production_store_after_private_high_page_downgrade_faults_accerr,
    "private-downgrade"
);
read_only_alias_kvm_witness!(
    production_store_to_private_high_reservation_committed_read_only_faults_accerr,
    "private-reserve-read"
);
read_only_alias_kvm_witness!(
    production_store_to_fresh_shared_read_only_high_page_faults_accerr,
    "shared-read",
    ignore = "x86 root MAP_SHARED|MAP_ANONYMOUS mmap is ENOSYS, see #3176"
);
read_only_alias_kvm_witness!(
    production_store_after_shared_high_page_downgrade_faults_accerr,
    "shared-downgrade",
    ignore = "x86 root MAP_SHARED|MAP_ANONYMOUS mmap is ENOSYS, see #3176"
);
read_only_alias_kvm_witness!(
    production_store_to_shared_high_reservation_committed_read_only_faults_accerr,
    "shared-reserve-read",
    ignore = "x86 root MAP_SHARED|MAP_ANONYMOUS mmap is ENOSYS, see #3176"
);
read_only_alias_kvm_witness!(
    production_caught_sigsegv_private_downgrade_high_page_resumes_after_mprotect,
    "private-downgrade-resume"
);
read_only_alias_kvm_witness!(
    production_caught_sigsegv_private_prot_none_high_page_reports_accerr_and_resumes,
    "private-prot-none-resume"
);
read_only_alias_kvm_witness!(
    production_caught_sigsegv_unmapped_high_page_reports_maperr_and_resumes,
    "private-unmapped-maperr-resume"
);

/// #3079 (B) x86 CPL0 production-entry witness: a sibling thread edits the
/// parent MM (`mprotect` widening an unpopulated page plus `getrandom`
/// claiming a transfer sequence) while the parent's fork is stopped at its
/// `FORK_STOCK_PORT` loan doorbell on KVM. The loaned fork rebases in place
/// under the held parent editor and settles on the real host stock with
/// 1 loan, 1 reserve, 1 commit, 0 aborts, and a live child that inherits
/// the rebased protection and passes COW.
#[test]
fn x86_fork_rebased_during_its_stock_crossing_settles_with_one_loan() {
    use carrick_guest_mem::GuestMemory;
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    use carrick_vmm_kvm::cpl0_boot::PhysicalProcessExit;

    let elf = native_exit_fixture("native_fork_rebase_during_loan.S");
    let (parts, root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let sibling_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let cpu1 = carrick_guest_arch::CpuId::new(1);
    let mut parent = factory.claim(0).expect("root executor");
    let mut peer = factory.claim(1).expect("peer executor");
    let task = root.binding().task();
    let parent_mm = root.binding().context().mm.raw();
    let pending_edits = || {
        factory
            .fixture_space_notification_revisions(
                carrick_sched_core::spaces::notification::SpaceWaitCause::PendingEdit,
            )
            .expect("PendingEdit revisions")
    };
    parent.cpu_mut().load(root).expect("load root");

    // 1. Root maps its pages, clones the sibling, and pauses at marker 1 so
    //    we can pin the sibling to CPU 1 before fork(2) begins.
    run_to_marker(&mut parent, task, 1, &factory);
    factory
        .fixture_pin_native_thread(sibling_tid, cpu1)
        .expect("pin sibling to CPU 1");

    // 2. Drive the parent's fork(2) through its FORK_STOCK_PORT doorbells up
    //    to marker 2. Right after servicing the first Loan doorbell, run the
    //    sibling on CPU 1 to edit the parent MM (mprotect + getrandom transfer
    //    sequence) and raw-exit before CPU 0 resumes into prepare/publish.
    let mut loans = 0u64;
    let mut reserves = 0u64;
    let mut commits = 0u64;
    let mut aborts = 0u64;
    let mut sibling_ran = false;
    let mut forked_pid = None;
    for _ in 0..256 {
        let exit = parent.fixture_run_loaded(task).expect("parent fork").exit;
        match exit {
            CarrierRunExit::PhysicalDoorbell { port, .. }
                if port == carrick_el1_abi::FORK_STOCK_PORT =>
            {
                let before = factory.fork_stock_counters().expect("counters before");
                let before_reserves = before.residency.map_or(0, |r| r.checks);
                let edits_before = pending_edits();
                let outcome = parent
                    .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                    .expect("fork stock doorbell");
                assert!(outcome.is_none(), "parent exited during fork: {outcome:?}");
                let after = factory.fork_stock_counters().expect("counters after");
                let after_reserves = after.residency.map_or(0, |r| r.checks);
                let edits_after = pending_edits();
                if after.loans == before.loans + 1 {
                    loans += 1;
                    if !sibling_ran {
                        sibling_ran = true;
                        run_until_idle_within(
                            256,
                            &factory,
                            cpu1,
                            || {
                                let peer_exit = peer
                                    .fixture_run_idle_peer()
                                    .expect("sibling parent-MM edit");
                                if matches!(peer_exit, CarrierRunExit::PhysicalDoorbell { .. }) {
                                    assert!(
                                        peer.service_doorbell(
                                            StoppedSeat::IdlePeer,
                                            &peer_exit,
                                            |_, _| {}
                                        )
                                        .expect("sibling doorbell")
                                        .is_none(),
                                        "sibling must raw-exit without exiting the process"
                                    );
                                }
                                peer_exit
                            },
                            || false,
                        );
                    }
                } else if after_reserves == before_reserves + 1 {
                    reserves += 1;
                } else if reserves > commits {
                    commits += 1;
                    // The settled commit publishes its `PendingEdit` release
                    // on the parent MM and on the committed child MM.
                    let moved = |mm: &std::num::NonZeroU64| {
                        let before = edits_before.iter().find(|(key, _)| key == mm);
                        let after = edits_after.iter().find(|(key, _)| key == mm);
                        matches!((before, after), (Some((_, b)), Some((_, a))) if a > b)
                    };
                    assert!(
                        moved(&parent_mm),
                        "a settled fork commit must publish the parent MM's PendingEdit \
                         release: before {edits_before:?}, after {edits_after:?}"
                    );
                    assert!(
                        edits_after
                            .iter()
                            .any(|(mm, _)| *mm != parent_mm && moved(mm)),
                        "a settled fork commit must publish the committed child MM's \
                         PendingEdit release: before {edits_before:?}, after {edits_after:?}"
                    );
                } else {
                    aborts += 1;
                }
            }
            CarrierRunExit::PhysicalDoorbell { .. } => {
                let outcome = parent
                    .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                    .expect("parent doorbell");
                assert!(outcome.is_none(), "unexpected parent exit: {outcome:?}");
            }
            CarrierRunExit::SyscallTrap => {
                let ((bytes, child_pid), token) = parent
                    .capture_forward(task, |venue, frame| {
                        assert_eq!(frame.rax, 1, "only marker 2 may forward");
                        assert_eq!((frame.rdi, frame.rdx), (1, 1));
                        Ok((
                            venue.read_bytes_raw(frame.rsi, 1).expect("marker 2"),
                            frame.r12 as i32,
                        ))
                    })
                    .expect("marker 2 forward");
                assert_eq!(bytes, [2], "expected marker 2 after fork");
                assert!(
                    child_pid > sibling_tid.raw() as i32,
                    "fork must return a live child PID > sibling_tid; got {child_pid}"
                );
                parent
                    .complete_forward(task, token, 1)
                    .expect("complete marker 2");
                forked_pid = Some(child_pid);
                break;
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected parent exit during fork: {other:?}"),
        }
    }
    assert!(sibling_ran, "sibling must edit parent MM during loan");
    let child_tid = carrick_el1_abi::El1TaskId::from_linux_tid(
        forked_pid.expect("parent must complete fork and reach marker 2"),
    );

    // 3. Pin the newborn child to CPU 1 and run it to completion: it verifies
    //    the sibling's completion flag, exercises COW, writes to the page
    //    widened from PROT_READ to RW during the loan, and exits 19.
    factory
        .fixture_pin_native_thread(child_tid, cpu1)
        .expect("pin child to CPU 1");
    run_until_idle_within(
        512,
        &factory,
        cpu1,
        || {
            let child_exit = peer.fixture_run_idle_peer().expect("child progress");
            if matches!(child_exit, CarrierRunExit::PhysicalDoorbell { .. }) {
                assert!(
                    peer.service_doorbell(StoppedSeat::IdlePeer, &child_exit, |_, _| {})
                        .expect("child doorbell")
                        .is_none()
                );
            }
            child_exit
        },
        || false,
    );

    // 4. Parent reaps the child (status 19), checks its COW byte, and exits 7.
    let mut parent_exit = None;
    for _ in 0..256 {
        let exit = parent.fixture_run_loaded(task).expect("parent wait").exit;
        match exit {
            CarrierRunExit::PhysicalDoorbell { .. } => {
                if let Some(done) = parent
                    .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                    .expect("parent exit doorbell")
                {
                    parent_exit = Some(done);
                    break;
                }
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected parent exit after fork: {other:?}"),
        }
    }
    assert_eq!(
        parent_exit,
        Some(PhysicalProcessExit::Exited(
            carrick_sched_core::process::TerminationStatus::exited(7)
        )),
        "parent must reap live child (exit 19) and exit 7; got {parent_exit:?}"
    );

    // 5. Assert the rebased fork settled on its single loan: 1 loan, 1 reserve,
    //    1 commit, 0 aborts (on origin/main without (B), the sibling edit
    //    triggers ParentChanged, aborting the first loan and taking 2 loans).
    assert_eq!(
        (loans, reserves, commits, aborts),
        (1, 1, 1, 0),
        "parent MM edit during FORK_STOCK_PORT loan must rebase in place with \
         (loans, reserves, commits, aborts) == (1, 1, 1, 0), got \
         ({loans}, {reserves}, {commits}, {aborts})"
    );
    let stock = factory.fork_stock_counters().expect("final fork stock");
    assert_eq!(stock.loans, 1);
    assert_eq!(stock.capacity_refusals, 0);
    assert_eq!(stock.invalid_refusals, 0);
    assert_eq!(stock.stale_refusals, 0);
    assert!(
        factory
            .fork_admission_refusal()
            .expect("fork admission refusal")
            .is_none()
    );
}

/// #3590: production x86_64 CPL0 root over a layered host root (immutable
/// lower under writable host upper) renames lower files in all three cases
/// (same directory, across directories, and over an existing lower file),
/// preserving content and guest `st_ino` (via `newfstatat` and `fstat`) and
/// leaving the immutable lower untouched.
#[test]
fn serial_host_root_renames_lower_file_and_keeps_inode() {
    let lower = tempfile::tempdir().expect("lower root");
    std::fs::create_dir_all(lower.path().join("etc")).expect("lower /etc");
    std::fs::create_dir_all(lower.path().join("usr/share/base-files")).expect("lower base-files");
    std::fs::create_dir_all(lower.path().join("tmp")).expect("lower /tmp");
    std::fs::write(lower.path().join("etc/debian_version"), b"13.8\n").expect("debian_version");
    std::fs::write(
        lower.path().join("usr/share/base-files/profile"),
        b"profile-body\n",
    )
    .expect("profile");
    std::fs::write(
        lower.path().join("usr/share/base-files/src_over"),
        b"winner-body\n",
    )
    .expect("src_over");
    std::fs::write(
        lower.path().join("usr/share/base-files/dst_over"),
        b"loser-body\n",
    )
    .expect("dst_over");
    let upper = tempfile::tempdir().expect("upper scratch");
    let rootfs = carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path())
        .expect("immutable image rootfs");
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::with_rootfs(rootfs);
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(upper.path()).expect("host upper"),
    ));
    let elf = native_exit_fixture_with_flags("native_lower_file_rename.S", &[]);
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
        &program,
        128,
        ROOT_AFFINITY_LOADED,
        |_| {},
        dispatcher,
    )
    .expect("production lower-file rename runtime");
    let failed = outcome
        .run
        .stderr
        .get(..8)
        .map(|raw| i64::from_le_bytes(raw.try_into().expect("8 bytes")));
    assert_eq!(
        (outcome.run.exit_code, failed),
        (0, None),
        "failed step and result: {:?}",
        outcome.run
    );
    assert_eq!(
        String::from_utf8(outcome.run.stdout.clone()).expect("utf8 stdout"),
        "13.8\nwinner-body\n"
    );
    assert!(!outcome.run.trap_limit_hit);
    assert!(lower.path().join("etc/debian_version").exists());
    assert_eq!(
        std::fs::read(lower.path().join("usr/share/base-files/dst_over")).expect("lower dst"),
        b"loser-body\n"
    );
}

/// Host-side identity of one lower file: mode, uid, gid, mtime (seconds and
/// nanoseconds) and its sorted xattr name list. The layered root must never
/// change any of these (#3963): the lower is the shared image-layer cache.
fn lower_file_identity(path: &std::path::Path) -> (u32, u32, u32, i64, i64, Vec<String>) {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::symlink_metadata(path).expect("lower metadata");
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).expect("lower path");
    let mut names = vec![0u8; 4096];
    // SAFETY: `c` is NUL-terminated and `names` is a writable buffer of the
    // length passed.
    let len = unsafe { libc::llistxattr(c.as_ptr(), names.as_mut_ptr().cast(), names.len()) };
    assert!(len >= 0, "llistxattr: {}", std::io::Error::last_os_error());
    names.truncate(len as usize);
    let mut list: Vec<String> = names
        .split(|&b| b == 0)
        .filter(|name| !name.is_empty())
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .collect();
    list.sort();
    (
        meta.mode(),
        meta.uid(),
        meta.gid(),
        meta.mtime(),
        meta.mtime_nsec(),
        list,
    )
}

/// #3963: production x86_64 CPL0 root over a layered host root (immutable
/// lower under writable host upper). `fchmod`, `fchown`, `futimens` and
/// `fsetxattr` through an `O_RDONLY` descriptor of a lower file answer 0 and
/// land on the file as Docker's overlay2 copy-up does (`fstat(fd)` and
/// `stat(path)` report the new mode, owner and mtime with `st_ino`
/// unchanged; `fgetxattr` reads the value back; the fd's nonzero file
/// position survives the copy-up and the next read continues there), while
/// the lower file's host mode, owner, mtime, xattr list and contents stay
/// exactly as they were.
#[test]
fn serial_host_root_fd_metadata_on_lower_copies_up_and_keeps_lower() {
    let lower = tempfile::tempdir().expect("lower root");
    std::fs::create_dir_all(lower.path().join("etc")).expect("lower /etc");
    let passwd = lower.path().join("etc/passwd");
    std::fs::write(&passwd, b"root:x:0:0:root:/root:/bin/sh\n").expect("lower passwd");
    std::fs::set_permissions(&passwd, std::os::unix::fs::PermissionsExt::from_mode(0o644))
        .expect("lower passwd mode");
    let before = lower_file_identity(&passwd);
    let upper = tempfile::tempdir().expect("upper scratch");
    let rootfs = carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path())
        .expect("immutable image rootfs");
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::with_rootfs(rootfs);
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(upper.path()).expect("host upper"),
    ));
    let elf = native_exit_fixture_with_flags("native_lower_fd_meta.S", &[]);
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let outcome = kvm_pool_fixture::try_run_program_with_dispatcher(
        &program,
        128,
        ROOT_AFFINITY_LOADED,
        |_| {},
        dispatcher,
    )
    .expect("production lower fd-metadata runtime");
    let failed = outcome
        .run
        .stderr
        .get(..8)
        .map(|raw| i64::from_le_bytes(raw.try_into().expect("8 bytes")));
    assert!(!outcome.run.trap_limit_hit);
    // The shared lower first: a guest row can pass only by rewriting it.
    assert_eq!(
        lower_file_identity(&passwd),
        before,
        "the immutable lower's mode, owner, mtime or xattrs changed"
    );
    assert_eq!(
        std::fs::read(&passwd).expect("lower passwd"),
        b"root:x:0:0:root:/root:/bin/sh\n"
    );
    assert_eq!(
        (outcome.run.exit_code, failed),
        (0, None),
        "failed step and result: {:?}",
        outcome.run
    );
}

/// S3a (#3592) `carrick_hal::CarrierCpu` contract, KVM x86: a kick delivered
/// after `arm_run_kick` returns makes the next guest entry return `Kick`
/// before any guest instruction retires. Driven through the production worker
/// custody (`into_factory`, `claim`, `load`, `arm_loaded_kick`, `run_loaded`,
/// `save_and_detach`); the kick is sent from a second thread before entry.
/// The soft x86 twin is `soft_siblings.rs::soft_x86_armed_kick_before_entry_retires_nothing`.
#[test]
fn kvm_x86_armed_kick_before_entry_retires_nothing() {
    use carrick_hal::VcpuKick;
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let elf = native_exit_fixture("native_temporary_table_shortage.S");
        let (parts, _root_tid, _dispatcher) = native_exit_workers(&elf);
        let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
        let mut lease = factory.claim(0).expect("root executor");
        let task = root.binding().task();
        let loaded = root.hardware_image();
        lease.cpu_mut().load(root).expect("load root");
        let kick = carrick_vmm_kvm::KvmKickHandle::for_current_thread();
        let armed = lease.arm_loaded_kick(task, &kick).expect("arm loaded kick");
        let remote = kick.clone();
        std::thread::spawn(move || remote.kick())
            .join()
            .expect("kicker thread");
        let exit = lease
            .cpu_mut()
            .run_loaded(task, &armed)
            .map(|stopped| stopped.exit);
        drop(armed);
        let saved = lease
            .cpu_mut()
            .save_and_detach(task)
            .expect("detach after kick")
            .hardware_image();
        let _ = tx.send((exit, loaded, saved));
    });
    let (exit, loaded, saved) = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("an armed kick must stop the entry; the guest ran on instead");
    assert_eq!(exit.expect("run_loaded"), CarrierRunExit::Kick);
    assert_eq!(
        (saved.rip, saved.rsp, saved.gprs, saved.cr3),
        (loaded.rip, loaded.rsp, loaded.gprs, loaded.cr3),
        "no guest instruction may retire after an armed kick"
    );
}

/// #3623 / #3105: the production anonymous grant cannot reclaim X's private
/// memslot while a sibling that read X is stopped in the host with an unserved
/// MM shootdown, and must park on shootdown settlement rather than allocate a
/// fresh memslot. Once that sibling reenters and serves its debt, its drain
/// wakes the leader, which reuses X's vacated slot with zero fresh memslots.
/// The two live vCPUs run real clone, mmap, munmap, fault and native-service
/// instructions.
#[test]
fn production_stopped_sibling_defers_private_slot_reuse_until_shootdown_served() {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;

    let elf = native_exit_fixture("native_stopped_reuse.S");
    let (parts, root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let sibling_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let mut leader = factory.claim(0).expect("leader executor");
    let mut sibling = factory.claim(1).expect("sibling executor");
    let task = root.binding().task();
    leader.cpu_mut().load(root).expect("load leader");
    run_to_marker(&mut leader, task, 1, &factory);
    factory
        .fixture_pin_native_thread(sibling_tid, carrick_guest_arch::CpuId::new(1))
        .expect("pin sibling to peer vCPU");

    let mut retained_service = None;
    for _ in 0..128 {
        let exit = sibling
            .fixture_run_idle_peer()
            .expect("sibling warm read and service");
        match exit {
            CarrierRunExit::PhysicalDoorbell {
                port: carrick_x86::cpl0_entry::NATIVE_SERVICE_PORT,
                ..
            } => {
                retained_service = Some(exit);
                break;
            }
            exit @ CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("sibling setup service")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected sibling exit before service: {other:?}"),
        }
    }
    let retained_service = retained_service.expect("warm sibling stopped in host service");
    let before = factory.live_memslots().expect("before unmap memslots");
    let saw_marker_while_stopped = std::cell::Cell::new(false);
    run_until_idle(
        &factory,
        carrick_guest_arch::CpuId::new(0),
        || {
            let exit = leader
                .fixture_run_loaded(task)
                .expect("leader unmaps and parks on shootdown settlement")
                .exit;
            match exit {
                CarrierRunExit::PhysicalDoorbell { .. } => {
                    assert!(
                        leader
                            .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                            .expect("leader doorbell while sibling stopped")
                            .is_none()
                    );
                }
                CarrierRunExit::SyscallTrap => {
                    saw_marker_while_stopped.set(true);
                }
                CarrierRunExit::Kick => {}
                other => panic!("unexpected leader exit while sibling stopped: {other:?}"),
            }
            exit
        },
        || saw_marker_while_stopped.get(),
    );
    assert!(
        !saw_marker_while_stopped.get(),
        "leader must park on shootdown settlement instead of reaching marker 2 while sibling owes drain"
    );
    let while_stopped = factory.live_memslots().expect("memslots while stopped");
    assert_eq!(
        while_stopped, before,
        "a stopped sibling still owes X's drain; reuse must park without allocating a fresh memslot: {before} -> {while_stopped}"
    );

    assert!(
        sibling
            .service_doorbell(StoppedSeat::IdlePeer, &retained_service, |_, _| {})
            .expect("complete retained service")
            .is_none()
    );
    run_until_idle(
        &factory,
        carrick_guest_arch::CpuId::new(1),
        || {
            let exit = sibling
                .fixture_run_idle_peer()
                .expect("sibling serves debt and exits");
            if matches!(exit, CarrierRunExit::PhysicalDoorbell { .. }) {
                sibling
                    .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                    .expect("sibling exit service");
            }
            exit
        },
        || false,
    );
    run_to_marker(&mut leader, task, 2, &factory);
    let after_first_reuse = factory.live_memslots().expect("after first reuse memslots");
    assert_eq!(
        after_first_reuse, before,
        "once sibling serves shootdown, leader wakes and reuses X's vacated slot with zero fresh memslots: {before} -> {after_first_reuse}"
    );
    run_to_marker(&mut leader, task, 3, &factory);
    let after_drain = factory
        .live_memslots()
        .expect("after second reuse memslots");
    assert_eq!(
        after_drain, before,
        "subsequent same-size reuse continues reusing the vacated slot: {before} -> {after_drain}"
    );
}

/// #3623: a stopped sibling that warmed `old_map` owes a shootdown from the
/// leader's `munmap(old_map)`. Before the sibling reenters, the sender's
/// request cell is overwritten with a newer generation for a foreign owner
/// tuple (staging the >2-CPU sender overwrite, since on `CPL0_CPU_COUNT=2`
/// no third CPU holds another MM for `rendezvous_context`). The debt check
/// keeps blocking reuse across the overwrite; when the sibling reenters and
/// serves the newer generation, `service_shootdowns` reloads its current CR3
/// before acknowledging, so the leader can reclaim `old_map`'s vacated slot
/// and the sibling's later user-mode load of `old_map` faults with `SIGSEGV`
/// rather than reading through a stale TLB entry.
#[test]
fn production_overwritten_shootdown_drains_stopped_sibling_before_reuse() {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    use carrick_vmm_kvm::cpl0_boot::PhysicalProcessExit;

    let elf = native_exit_fixture("native_overwritten_reuse.S");
    let (parts, root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let sibling_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let mut leader = factory.claim(0).expect("leader executor");
    let mut sibling = factory.claim(1).expect("sibling executor");
    let task = root.binding().task();
    leader.cpu_mut().load(root).expect("load leader");
    run_to_marker(&mut leader, task, 1, &factory);
    factory
        .fixture_pin_native_thread(sibling_tid, carrick_guest_arch::CpuId::new(1))
        .expect("pin sibling to peer vCPU");

    // 1. Sibling warms CPU 1's hardware TLB on old_map and stops at forwarded
    //    write #1 (keeping MM installed on CPU 1 with no context switch on return).
    let mut write1 = None;
    for _ in 0..128 {
        let exit = sibling
            .fixture_run_idle_peer()
            .expect("sibling warm read and write #1");
        match exit {
            CarrierRunExit::SyscallTrap => {
                write1 = Some(exit);
                break;
            }
            exit @ CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("sibling setup service")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected sibling exit before write #1: {other:?}"),
        }
    }
    let write1 = write1.expect("warm sibling stopped at forwarded write #1");

    // 2. Leader unmaps old_map (publishing G1 into requests[0]) and stops at
    //    marker 2 while sibling is still stopped with unserved debt.
    run_to_marker(&mut leader, task, 2, &factory);
    let first_gen = factory.shootdown_rendezvous().expect("first shootdown gen");
    assert!(first_gen >= 1, "munmap must publish a shootdown request");
    assert!(
        factory
            .fixture_shootdown_served(0, 1)
            .expect("served before overwrite")
            < first_gen
    );

    // 3. Stage the foreign-owner overwrite (G2 > G1) into sender 0's row.
    let overwritten_gen = factory
        .fixture_overwrite_shootdown_request(
            0,
            0xdead_0000,
            0x8000_0000_0000_beef,
            0x7000_0000_0000_cafe,
        )
        .expect("stage foreign-owner shootdown overwrite");
    assert!(overwritten_gen > first_gen);

    // 4. Leader maps mid_map while sibling still owes G2: reuse must park on
    //    shootdown settlement without allocating a fresh memslot.
    let before = factory.live_memslots().expect("memslots before mid_map");
    let saw_marker_while_stopped = std::cell::Cell::new(false);
    run_until_idle(
        &factory,
        carrick_guest_arch::CpuId::new(0),
        || {
            let exit = leader
                .fixture_run_loaded(task)
                .expect("leader touches mid_map and parks on overwritten shootdown")
                .exit;
            match exit {
                CarrierRunExit::PhysicalDoorbell { .. } => {
                    assert!(
                        leader
                            .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                            .expect("leader doorbell while overwritten debt pending")
                            .is_none()
                    );
                }
                CarrierRunExit::SyscallTrap => {
                    saw_marker_while_stopped.set(true);
                }
                CarrierRunExit::Kick => {}
                other => panic!("unexpected leader exit while sibling stopped: {other:?}"),
            }
            exit
        },
        || saw_marker_while_stopped.get(),
    );
    assert!(
        !saw_marker_while_stopped.get(),
        "leader must park on overwritten shootdown settlement instead of reaching marker 3"
    );
    let while_stopped = factory.live_memslots().expect("memslots while stopped");
    assert_eq!(
        while_stopped, before,
        "overwritten debt must park reuse without allocating a fresh memslot: {before} -> {while_stopped}"
    );

    // 5. Complete write #1 so sibling reenters KVM directly through
    //    check_user_return_generation -> service_shootdowns (no context switch),
    //    wakes leader on the carrier pool queue, and pauses at forwarded write #2.
    assert_eq!(
        sibling
            .fixture_idle_peer_write(&write1)
            .expect("complete sibling write #1"),
        vec![11]
    );
    let mut write2 = None;
    for _ in 0..128 {
        let exit = sibling
            .fixture_run_idle_peer()
            .expect("sibling serves overwritten shootdown to write #2");
        match exit {
            CarrierRunExit::SyscallTrap => {
                write2 = Some(exit);
                break;
            }
            exit @ CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("sibling intermediate service")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected sibling exit before write #2: {other:?}"),
        }
    }
    let write2 = write2.expect("sibling stopped at forwarded write #2");
    assert_eq!(
        factory
            .fixture_shootdown_served(0, 1)
            .expect("served after write #1"),
        overwritten_gen,
        "sibling must serve the overwritten generation on reentry"
    );
    let last_seen = factory
        .fixture_last_seen_generation(1)
        .expect("last_seen_generation after write #1");
    assert!(
        last_seen >= overwritten_gen,
        "service_shootdowns must reload CR3 and advance last_seen_generation across an overwritten tuple: last_seen={last_seen}, overwritten_gen={overwritten_gen}, first_gen={first_gen}, served={}",
        factory.fixture_shootdown_served(0, 1).unwrap()
    );

    // 6. Leader was woken by sibling's shootdown settlement: it finishes
    //    mid_map by reclaiming old_map's vacated slot (zero fresh memslots),
    //    then maps reuse_map and stops at marker 4.
    run_to_marker(&mut leader, task, 3, &factory);
    let after_mid = factory.live_memslots().expect("memslots after mid_map");
    assert_eq!(
        after_mid, before,
        "served sibling wakes leader to reclaim old_map's vacated slot for mid_map with zero fresh memslots: {before} -> {after_mid}"
    );
    run_to_marker(&mut leader, task, 4, &factory);

    // 7. Complete write #2 so sibling executes its user-mode load of old_map.
    //    With CR3 reloaded across the overwrite, the load takes a hardware #PF
    //    into segv_handler (writing marker 77) rather than reading the stale
    //    TLB entry (marker 92).
    assert_eq!(
        sibling
            .fixture_idle_peer_write(&write2)
            .expect("complete sibling write #2"),
        vec![12]
    );
    let mut probe_marker = None;
    for _ in 0..128 {
        let exit = sibling
            .fixture_run_idle_peer()
            .expect("sibling stale-VA load");
        match exit {
            CarrierRunExit::SyscallTrap => {
                probe_marker = Some(
                    sibling
                        .fixture_idle_peer_write(&exit)
                        .expect("sibling probe marker"),
                );
                break;
            }
            exit @ CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("sibling fault doorbell")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected sibling exit during stale-VA load: {other:?}"),
        }
    }
    assert_eq!(
        probe_marker,
        Some(vec![77]),
        "sibling reading unmapped old_map after serving overwritten shootdown must fault into SIGSEGV handler (77), not read stale TLB (92); got {probe_marker:?}"
    );
    run_until_idle(
        &factory,
        carrick_guest_arch::CpuId::new(1),
        || {
            let exit = sibling
                .fixture_run_idle_peer()
                .expect("sibling exit after probe");
            if matches!(exit, CarrierRunExit::PhysicalDoorbell { .. }) {
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("sibling exit doorbell")
                        .is_none()
                );
            }
            exit
        },
        || false,
    );
    let mut process_exit = None;
    for _ in 0..128 {
        let exit = leader
            .fixture_run_loaded(task)
            .expect("leader final exit")
            .exit;
        match exit {
            CarrierRunExit::PhysicalDoorbell { .. } => {
                if let Some(done) = leader
                    .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                    .expect("leader exit doorbell")
                {
                    process_exit = Some(done);
                    break;
                }
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected leader exit: {other:?}"),
        }
    }
    assert_eq!(
        process_exit,
        Some(PhysicalProcessExit::Exited(
            carrick_sched_core::process::TerminationStatus::exited(7)
        )),
        "leader must exit 7 after sibling probe; got {process_exit:?}"
    );
}

/// #3105: when an unmapped region spans more than `SETTLEMENT_CHUNK_PAGES`
/// (512 pages), chunk 1 of `settled_pause` settles only the first 512 pages
/// (vacating the leading 2 MiB slot) and leaves `owed_remains = true`.
/// Touching a fresh 1 MiB window must drain the remaining bounded 512-page
/// chunk (lowering exclusion between chunks) until the trailing 1 MiB slot is
/// vacated, then reclaim it with zero fresh memslots and `max_pause_pages <= 512`.
#[test]
fn production_multichunk_owed_return_reclaims_vacated_slot_without_fresh_memslot() {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;
    use carrick_vmm_kvm::cpl0_boot::PhysicalProcessExit;

    let elf = native_exit_fixture("native_multichunk_reuse.S");
    let (parts, _root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let mut leader = factory.claim(0).expect("leader executor");
    let task = root.binding().task();
    leader.cpu_mut().load(root).expect("load leader");

    run_to_marker(&mut leader, task, 1, &factory);
    let before = factory
        .live_memslots()
        .expect("memslots before 3 MiB munmap");
    run_to_marker(&mut leader, task, 2, &factory);
    let after = factory.live_memslots().expect("memslots after 1 MiB reuse");
    assert_eq!(
        after, before,
        "multi-chunk owed return must drain chunk 2 and reclaim the trailing 1 MiB vacated slot with zero fresh memslots: {before} -> {after}"
    );
    let counts = factory
        .return_settlement_counters()
        .expect("settlement counters");
    assert!(
        counts.max_pause_pages > 0 && counts.max_pause_pages <= 512,
        "each settlement pause chunk remains bounded at <= 512 pages: {counts:?}"
    );
    let mut process_exit = None;
    for _ in 0..128 {
        let exit = leader.fixture_run_loaded(task).expect("leader exit").exit;
        match exit {
            CarrierRunExit::PhysicalDoorbell { .. } => {
                if let Some(done) = leader
                    .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                    .expect("leader exit doorbell")
                {
                    process_exit = Some(done);
                    break;
                }
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected leader exit: {other:?}"),
        }
    }
    assert_eq!(
        process_exit,
        Some(PhysicalProcessExit::Exited(
            carrick_sched_core::process::TerminationStatus::exited(0)
        )),
        "guest must exit 0: {process_exit:?}"
    );
}

/// #3105: when an MM has an unsettled owed return and a concurrent fork holds
/// a pending fork loan (`ForkLoanPending`), a sibling's first touch on a
/// same-size fresh anonymous window must park on `SpaceWaitCause::PendingEdit`
/// with zero fresh memslots rather than allocating a new memslot. Once the
/// fork commits and releases `PendingEdit`, the sibling wakes, settles the
/// owed return, and reclaims the vacated slot with zero fresh memslots.
#[test]
fn production_fork_loan_pending_parks_reuse_until_fork_commits() {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;

    let elf = native_exit_fixture("native_fork_loan_reuse.S");
    let (parts, root_tid, dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let sibling_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let mut leader = factory.claim(0).expect("leader executor");
    let mut sibling = factory.claim(1).expect("sibling executor");
    let task = root.binding().task();
    leader.cpu_mut().load(root).expect("load leader");

    run_to_marker(&mut leader, task, 1, &factory);
    factory
        .fixture_pin_native_thread(sibling_tid, carrick_guest_arch::CpuId::new(1))
        .expect("pin sibling to CPU 1");
    let before = factory.live_memslots().expect("memslots before fork");

    // 1. Run sibling first so it selects its fault window on `new_map` in CPL0
    //    and stops at `OWNER_GRANT_PORT` (before `fork_pending` is set, so
    //    CPL0 fault selection itself succeeds and reaches the host).
    let mut sibling_grant = None;
    for _ in 0..128 {
        let exit = sibling
            .fixture_run_idle_peer()
            .expect("sibling selects fault window");
        match exit {
            CarrierRunExit::PhysicalDoorbell { port, .. }
                if port == carrick_x86::cpl0_entry::OWNER_GRANT_PORT =>
            {
                sibling_grant = Some(exit);
                break;
            }
            CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("sibling doorbell before grant")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected sibling exit before grant: {other:?}"),
        }
    }
    let sibling_grant = sibling_grant.expect("sibling reached OWNER_GRANT_PORT");

    // 2. Run leader through fork lend (1st FORK_STOCK_PORT) and hold at fork
    //    reserve (2nd FORK_STOCK_PORT, where the parent root is published
    //    fork-pending and `fork_stock.loan_names(mm)` is true).
    let mut fork_stock_seen = 0usize;
    let mut held_reserve = None;
    for _ in 0..128 {
        let exit = leader.fixture_run_loaded(task).expect("leader forks").exit;
        match exit {
            CarrierRunExit::PhysicalDoorbell { port, .. }
                if port == carrick_core_abi::service::ROOT_FORK_SEED_PORT =>
            {
                leader
                    .service_root_fork_seed(StoppedSeat::Loaded(task), |record| {
                        let root = dispatcher.capture_one_task_context().expect("root context");
                        (
                            carrick_kernel::dispatch::resources::HostRootResources::capture(&root)
                                .seed_fork(record),
                            dispatcher.root_executable_seed(),
                        )
                    })
                    .expect("root fork seed");
            }
            CarrierRunExit::PhysicalDoorbell { port, .. }
                if port == carrick_el1_abi::FORK_STOCK_PORT =>
            {
                fork_stock_seen += 1;
                if fork_stock_seen == 1 {
                    assert!(
                        leader
                            .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                            .expect("serve fork lend")
                            .is_none()
                    );
                } else {
                    held_reserve = Some(exit);
                    break;
                }
            }
            CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    leader
                        .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                        .expect("leader doorbell")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected leader exit before fork reserve: {other:?}"),
        }
    }
    let held_reserve = held_reserve.expect("leader reached fork reserve with fork_pending");

    // 3. Service sibling's held `OWNER_GRANT_PORT` while `fork_pending` is
    //    active: `prepare_native_backing_grant` sees `ForkLoanPending` + live
    //    owed returns and returns `PortalOwnerWait(PendingEdit)`. Resuming the
    //    sibling must park directly with zero extra `OWNER_GRANT_PORT`
    //    crossings (no fresh extent allocated or withdrawn).
    assert!(
        sibling
            .service_doorbell(StoppedSeat::IdlePeer, &sibling_grant, |_, _| {})
            .expect("serve sibling grant while fork pending")
            .is_none()
    );
    let saw_sibling_marker = std::cell::Cell::new(false);
    let owner_grants_while_pending = std::cell::Cell::new(0usize);
    run_until_idle(
        &factory,
        carrick_guest_arch::CpuId::new(1),
        || {
            let exit = sibling
                .fixture_run_idle_peer()
                .expect("sibling parks on PendingEdit while fork pending");
            match exit {
                CarrierRunExit::PhysicalDoorbell { port, .. } => {
                    if port == carrick_x86::cpl0_entry::OWNER_GRANT_PORT {
                        owner_grants_while_pending.set(owner_grants_while_pending.get() + 1);
                    }
                    assert!(
                        sibling
                            .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                            .expect("sibling doorbell while fork pending")
                            .is_none()
                    );
                }
                CarrierRunExit::SyscallTrap => {
                    saw_sibling_marker.set(true);
                }
                CarrierRunExit::Kick => {}
                other => panic!("unexpected sibling exit while fork pending: {other:?}"),
            }
            exit
        },
        || saw_sibling_marker.get(),
    );
    assert!(
        !saw_sibling_marker.get(),
        "sibling must park on PendingEdit instead of reaching marker while fork_pending blocks owed-return settlement"
    );
    assert_eq!(
        owner_grants_while_pending.get(),
        0,
        "ForkLoanPending must return PortalOwnerWait(PendingEdit) directly without preparing/withdrawing a fresh backing grant"
    );
    let while_pending = factory
        .live_memslots()
        .expect("memslots while fork pending");
    assert_eq!(
        while_pending, before,
        "ForkLoanPending with owed returns must park reuse without allocating a fresh memslot: {before} -> {while_pending}"
    );

    // Serve leader's held fork reserve so fork commits and wakes PendingEdit.
    assert!(
        leader
            .service_doorbell(StoppedSeat::Loaded(task), &held_reserve, |_, _| {})
            .expect("serve held fork reserve")
            .is_none()
    );
    run_to_marker(&mut leader, task, 2, &factory);
    // Snapshot memslots after the fork commit (and leader's COW write to
    // `marker`): the sibling's subsequent fault must reclaim `old_map`'s
    // vacated 1 MiB slot with zero additional memslots.
    let before_sibling_resume = factory.live_memslots().expect("memslots after fork commit");

    // Sibling wakes, settles old_map's owed return, reclaims its vacated 1 MiB
    // slot with zero fresh memslots, and reaches its write marker (0x77).
    let mut sibling_marker = None;
    for _ in 0..128 {
        let exit = sibling
            .fixture_run_idle_peer()
            .expect("sibling resumes after fork commit");
        match exit {
            CarrierRunExit::SyscallTrap => {
                sibling_marker = Some(
                    sibling
                        .fixture_idle_peer_write(&exit)
                        .expect("sibling write marker"),
                );
                break;
            }
            exit @ CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("sibling doorbell after fork commit")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected sibling exit after fork commit: {other:?}"),
        }
    }
    assert_eq!(
        sibling_marker,
        Some(vec![0x77]),
        "sibling must wake after fork commit and write marker 0x77: {sibling_marker:?}"
    );
    let after_reuse = factory.live_memslots().expect("memslots after reuse");
    assert_eq!(
        after_reuse, before_sibling_resume,
        "after fork commit, sibling reclaims old_map's vacated slot with zero fresh memslots: {before_sibling_resume} -> {after_reuse}"
    );
}

/// #4029: harness witness that `run_to_marker_with` serves shared-anonymous
/// window `mmap` (`HostFileCrossing`) through the runtime's own
/// `serve_captured_host_file` settlement (`settle_captured_host_file`),
/// installs real window slots, persists stores, and reclaims slots down to
/// zero. Negative check: without host-file authority (`None`), the harness
/// refuses a `HostFileCrossing` without advancing or mutating the stopped CPU.
#[test]
fn production_kvm_asm_harness_serves_shared_window_crossings() {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;

    let elf = native_exit_fixture("native_window_harness_smoke.S");
    let (parts, _root_tid, dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let host_files = HarnessHostFiles::of(&dispatcher);
    let mut leader = factory.claim(0).expect("leader executor");
    let task = root.binding().task();
    leader.cpu_mut().load(root).expect("load leader");
    let windows = || factory.live_window_slots().expect("live window slots");
    let reclaimed = || {
        factory
            .reclaimed_window_slots()
            .expect("reclaimed window slots")
    };
    let extents = || {
        factory
            .return_settlement_counters()
            .expect("settlement counters")
            .extents
    };

    run_to_marker(&mut leader, task, 9, &factory);
    assert_eq!((windows(), reclaimed()), (0, 0), "no window before OLD");

    // Negative check: stop at OLD's HostFileCrossing and confirm that the
    // non-window harness (`host_files = None`) refuses it cleanly without
    // consuming the crossing, so serving the same stop with `Some(&host_files)`
    // installs OLD's window slot.
    let mut saw_host_file = false;
    for _ in 0..128 {
        let exit = leader
            .fixture_run_loaded(task)
            .expect("leader reaches OLD's host-file crossing")
            .exit;
        match exit {
            CarrierRunExit::SyscallTrap => {
                let refusal = match try_capture_marker_crossing(&mut leader, task, None) {
                    Err(refusal) => refusal,
                    Ok(_) => panic!("non-window harness must refuse a host-file crossing"),
                };
                assert!(
                    refusal
                        .to_string()
                        .contains("only the rendezvous write may cross"),
                    "unexpected refusal for host-file crossing: {refusal}"
                );
                assert_eq!(windows(), 0, "refused crossing must not install a window");
                assert!(
                    try_capture_marker_crossing(&mut leader, task, Some(&host_files))
                        .expect("window-capable harness serves OLD's host-file crossing")
                        .is_none(),
                    "host-file crossing must be settled internally, not returned as a marker"
                );
                saw_host_file = true;
                break;
            }
            CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    leader
                        .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                        .expect("leader doorbell before OLD")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected leader exit before OLD: {other:?}"),
        }
    }
    assert!(saw_host_file, "guest must issue a HostFileCrossing for OLD");
    assert_eq!(
        (windows(), reclaimed()),
        (1, 0),
        "serving OLD's HostFileCrossing installs one live window slot"
    );

    // Marker 1: OLD stored and read back.
    run_to_marker_with(&mut leader, task, 1, &factory, Some(&host_files));
    assert_eq!((windows(), reclaimed()), (1, 0));

    // Marker 2: OLD unmapped, NEW mapped and stored (settling OLD's owed
    // return and reclaiming OLD).
    let extents_before = extents();
    run_to_marker_with(&mut leader, task, 2, &factory, Some(&host_files));
    assert!(
        extents() > extents_before,
        "NEW's grant must settle OLD's owed return: {extents_before} -> {}",
        extents()
    );
    assert_eq!(
        (windows(), reclaimed()),
        (1, 1),
        "OLD is reclaimed leaving only NEW live"
    );

    // Marker 3: NEW unmapped, settled via a private grant, and its source
    // release flushed via stdin MapPrivate.
    run_to_marker_with(&mut leader, task, 3, &factory, Some(&host_files));
    assert_eq!(
        (windows(), reclaimed()),
        (0, 2),
        "both windows are reclaimed with zero live windows at the end"
    );
}

/// #3977 edge B, #4029: a shared-anonymous window grant whose exclusion's
/// owed-return settlement meets a held root (`SettlementDoorbellReply::Reservations`)
/// must enrol on that root's release while returns are owed, then settle and
/// reclaim the released window once the holder releases. Two live threads;
/// host-file crossings run through `run_to_marker_with` (`serve_captured_host_file`).
///
/// Covers four properties in one deterministic KVM run:
/// 1. Negative check (0 owed returns): holding the root across OLD's grant
///    does not park (commits with 1 completion doorbell, not a 2-doorbell rerun).
/// 2. Sustained hold (OLD owed): holding the root across sibling's NEW grant
///    parks directly on `PortalOwnerWait(Reservations)` (`grants_while_held == 0`,
///    zero prepare/withdraw), then `hold.release()` wakes sibling, settles OLD,
///    and reclaims OLD (`(1, 1)`).
/// 3. Transient hold (NEW owed — exact #3977 `live_windows: 2` race): holding
///    the root only across `NEW2`'s `OWNER_GRANT_PORT` and releasing before
///    CPL0 commits still forces a 2-doorbell rerun, settles NEW, and reclaims
///    NEW (`(1, 2)` instead of `main`'s `(2, 1)`).
/// 4. End-of-run zero live windows: `(live, reclaimed) == (0, 3)`.
#[test]
fn production_window_grant_parks_on_a_held_root_until_its_release() {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;

    let elf = native_exit_fixture("native_window_grant_root_held.S");
    let (parts, root_tid, dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let mm = carrick_el1_abi::ReservationMm::new(root.binding().context().mm.raw().get())
        .expect("root MM key");
    let sibling_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let host_files = HarnessHostFiles::of(&dispatcher);
    let mut leader = factory.claim(0).expect("leader executor");
    let mut sibling = factory.claim(1).expect("sibling executor");
    let task = root.binding().task();
    leader.cpu_mut().load(root).expect("load leader");
    let windows = || factory.live_window_slots().expect("live window slots");
    let reclaimed = || {
        factory
            .reclaimed_window_slots()
            .expect("reclaimed window slots")
    };
    let extents = || {
        factory
            .return_settlement_counters()
            .expect("settlement counters")
            .extents
    };

    run_to_marker(&mut leader, task, 9, &factory);
    assert_eq!(windows(), 0, "no window before the first shared map");

    let leader_step = |leader: &mut carrick_vmm_kvm::cpl0_boot::ProductionCpuLease,
                       serve_grants: bool| {
        let exit = leader
            .fixture_run_loaded(task)
            .expect("leader progress")
            .exit;
        let mut marker = None;
        match exit {
            CarrierRunExit::SyscallTrap => {
                if let Some(((bytes, _), token)) =
                    capture_marker_crossing(leader, task, Some(&host_files))
                {
                    leader
                        .complete_forward(task, token, 1)
                        .expect("write completion");
                    marker = Some(bytes[0]);
                }
            }
            CarrierRunExit::PhysicalDoorbell { port, .. }
                if port == carrick_x86::cpl0_entry::OWNER_GRANT_PORT && !serve_grants => {}
            CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    leader
                        .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                        .expect("leader doorbell")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected leader exit: {other:?}"),
        }
        (exit, marker)
    };
    let is_grant = |exit: &CarrierRunExit| {
        matches!(exit, CarrierRunExit::PhysicalDoorbell { port, .. }
            if *port == carrick_x86::cpl0_entry::OWNER_GRANT_PORT)
    };

    // 1. Negative check: OLD's first window grant with zero owed returns.
    let first_grant = (0..128)
        .find_map(|_| {
            let (exit, marker) = leader_step(&mut leader, false);
            assert_eq!(marker, None, "the first window grant precedes marker 1");
            is_grant(&exit).then_some(exit)
        })
        .expect("leader reached the first window's grant");
    assert_eq!(windows(), 1, "OLD is the one live window");
    {
        let hold = factory
            .fixture_hold_root_reservations(mm)
            .expect("hold the root with no owed return");
        assert!(
            leader
                .service_doorbell(StoppedSeat::Loaded(task), &first_grant, |_, _| {})
                .expect("serve the first window grant under the hold")
                .is_none()
        );
        hold.release().expect("release the first root hold");
        let mut reached = None;
        let mut grants_after_release = 0usize;
        for _ in 0..128 {
            let (exit, marker) = leader_step(&mut leader, true);
            if is_grant(&exit) {
                grants_after_release += 1;
            }
            if marker.is_some() {
                reached = marker;
                break;
            }
        }
        assert_eq!(reached, Some(1), "leader must reach marker 1 after OLD");
        assert_eq!(
            grants_after_release, 1,
            "with no return owed, a held root must not park the window grant \
             (expected 1 completion doorbell, not a 2-doorbell rerun)"
        );
    }

    // 2. Sustained hold: OLD unmapped (owed), NEW mapped (delivers OLD's
    //    source release), sibling cloned and pinned to CPU 1.
    let extents_before = extents();
    run_to_marker_with(&mut leader, task, 2, &factory, Some(&host_files));
    assert_eq!(
        (windows(), reclaimed(), extents()),
        (2, 0, extents_before),
        "OLD's return is owed and holds its alias: OLD and NEW are live"
    );
    factory
        .fixture_pin_native_thread(sibling_tid, carrick_guest_arch::CpuId::new(1))
        .expect("pin sibling to CPU 1");

    let mut sibling_grant = None;
    for _ in 0..128 {
        let exit = sibling
            .fixture_run_idle_peer()
            .expect("sibling faults the second window");
        match exit {
            CarrierRunExit::PhysicalDoorbell { port, .. }
                if port == carrick_x86::cpl0_entry::OWNER_GRANT_PORT =>
            {
                sibling_grant = Some(exit);
                break;
            }
            CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("sibling doorbell before its grant")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected sibling exit before its grant: {other:?}"),
        }
    }
    let sibling_grant = sibling_grant.expect("sibling reached the second window's grant");

    let hold = factory
        .fixture_hold_root_reservations(mm)
        .expect("hold the root with OLD's return owed");
    assert!(
        sibling
            .service_doorbell(StoppedSeat::IdlePeer, &sibling_grant, |_, _| {})
            .expect("serve the second window grant under the hold")
            .is_none()
    );
    let stored_while_held = std::cell::Cell::new(false);
    let grants_while_held = std::cell::Cell::new(0usize);
    run_until_idle(
        &factory,
        carrick_guest_arch::CpuId::new(1),
        || {
            let exit = sibling
                .fixture_run_idle_peer()
                .expect("sibling under the held root");
            match exit {
                CarrierRunExit::PhysicalDoorbell { port, .. } => {
                    if port == carrick_x86::cpl0_entry::OWNER_GRANT_PORT {
                        grants_while_held.set(grants_while_held.get() + 1);
                    }
                    assert!(
                        sibling
                            .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                            .expect("sibling doorbell under the held root")
                            .is_none()
                    );
                }
                CarrierRunExit::SyscallTrap => stored_while_held.set(true),
                CarrierRunExit::Kick => {}
                other => panic!("unexpected sibling exit under the held root: {other:?}"),
            }
            exit
        },
        || stored_while_held.get(),
    );
    assert!(
        !stored_while_held.get(),
        "window grant dropped its contended settlement and ran on: live {}, reclaimed {}, extents {} -> {}",
        windows(),
        reclaimed(),
        extents_before,
        extents()
    );
    assert_eq!(
        grants_while_held.get(),
        0,
        "contended window grant must park directly via PortalOwnerWait(Reservations) \
         without preparing/withdrawing a window grant"
    );
    assert_eq!(
        (windows(), reclaimed(), extents()),
        (2, 0, extents_before),
        "parked: nothing settled and nothing reclaimed while the root is held"
    );

    hold.release().expect("release the root");
    let mut sibling_marker = None;
    for _ in 0..128 {
        let exit = sibling
            .fixture_run_idle_peer()
            .expect("sibling resumes after the release");
        match exit {
            CarrierRunExit::SyscallTrap => {
                sibling_marker = Some(
                    sibling
                        .fixture_idle_peer_write(&exit)
                        .expect("sibling marker"),
                );
                break;
            }
            CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("sibling doorbell after the release")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected sibling exit after the release: {other:?}"),
        }
    }
    assert_eq!(
        sibling_marker,
        Some(vec![0x77]),
        "the sibling's store lands once the holder released"
    );
    assert_eq!(
        extents(),
        extents_before + 1,
        "the rerun grant's exclusion settled OLD's one owed extent"
    );
    assert_eq!(
        (windows(), reclaimed()),
        (1, 1),
        "OLD is reclaimed once its alias settles, leaving only NEW live"
    );

    // Let sibling exit, then leader joins, verifies W2_VAL, unmaps NEW, and
    // maps NEW2 (marker 3).
    run_until_idle(
        &factory,
        carrick_guest_arch::CpuId::new(1),
        || {
            let exit = sibling.fixture_run_idle_peer().expect("sibling exits");
            if let CarrierRunExit::PhysicalDoorbell { .. } = exit {
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("sibling exit doorbell")
                        .is_none()
                );
            }
            exit
        },
        || false,
    );
    run_to_marker_with(&mut leader, task, 3, &factory, Some(&host_files));
    assert_eq!(
        (windows(), reclaimed(), extents()),
        (2, 1, extents_before + 1),
        "NEW's return is owed and holds its alias: NEW and NEW2 are live"
    );

    // 3. Transient hold (exact #3977 live_windows=2 race): hold the root ONLY
    //    across NEW2's OWNER_GRANT_PORT and release before CPL0 runs
    //    `serve_grant_with_venue`. Before #4030, NEW2 commits directly with 1
    //    completion doorbell and leaves NEW unsettled with 2 live windows;
    //    with #4030, PortalOwnerWait forces a 2-doorbell rerun that settles
    //    and reclaims NEW.
    let third_grant = (0..128)
        .find_map(|_| {
            let (exit, marker) = leader_step(&mut leader, false);
            assert_eq!(marker, None, "NEW2's grant precedes marker 4");
            is_grant(&exit).then_some(exit)
        })
        .expect("leader reached NEW2's grant");
    {
        let hold = factory
            .fixture_hold_root_reservations(mm)
            .expect("transient root hold across NEW2's grant");
        assert!(
            leader
                .service_doorbell(StoppedSeat::Loaded(task), &third_grant, |_, _| {})
                .expect("serve NEW2's grant under transient root hold")
                .is_none()
        );
        hold.release().expect("release transient root hold");
        let mut reached = None;
        let mut grants_after_release = 0usize;
        for _ in 0..128 {
            let (exit, marker) = leader_step(&mut leader, true);
            if is_grant(&exit) {
                grants_after_release += 1;
            }
            if marker.is_some() {
                reached = marker;
                break;
            }
        }
        assert_eq!(reached, Some(4), "leader must reach marker 4 after NEW2");
        assert_eq!(
            grants_after_release, 2,
            "contended window grant must return PortalOwnerWait and rerun (prepare + complete), \
             not commit directly with 1 completion doorbell"
        );
        assert_eq!(
            extents(),
            extents_before + 2,
            "the rerun grant settled NEW's owed return"
        );
        assert_eq!(
            (windows(), reclaimed()),
            (1, 2),
            "NEW is reclaimed instead of leaving 2 live windows"
        );
    }

    // 4. End-of-run zero live windows: munmap NEW2, settle via private grant,
    //    flush NEW2's source release via stdin MapPrivate.
    run_to_marker_with(&mut leader, task, 5, &factory, Some(&host_files));
    assert_eq!(
        (windows(), reclaimed()),
        (0, 3),
        "all three windows are reclaimed with zero live windows at the end"
    );
}

/// #3977 edge B, #4029: a shared-anonymous window grant whose exclusion's
/// owed-return settlement meets a live fork loan
/// (`SettlementDoorbellReply::ForkLoanPending`) must park on `PendingEdit`
/// instead of committing while fork is pending with the previous window's
/// return still owed. Before #4030, `serve_grant_with_venue` did not block on
/// `PendingEdit`, so the sibling stored through NEW while fork was pending and
/// left both windows live (`(2, 0)`). Once fork commits, the sibling wakes,
/// settles OLD, reclaims OLD, and the run ends with zero live windows.
#[test]
fn production_window_grant_parks_on_fork_loan_pending_until_fork_commits() {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;

    let elf = native_exit_fixture("native_window_grant_fork_pending.S");
    let (parts, root_tid, dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let sibling_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let host_files = HarnessHostFiles::of(&dispatcher);
    let mut leader = factory.claim(0).expect("leader executor");
    let mut sibling = factory.claim(1).expect("sibling executor");
    let task = root.binding().task();
    leader.cpu_mut().load(root).expect("load leader");
    let windows = || factory.live_window_slots().expect("live window slots");
    let reclaimed = || {
        factory
            .reclaimed_window_slots()
            .expect("reclaimed window slots")
    };
    let extents = || {
        factory
            .return_settlement_counters()
            .expect("settlement counters")
            .extents
    };

    let extents_before = extents();
    run_to_marker_with(&mut leader, task, 1, &factory, Some(&host_files));
    assert_eq!(
        (windows(), reclaimed(), extents()),
        (2, 0, extents_before),
        "OLD is owed and holds its alias: OLD and NEW are live"
    );
    factory
        .fixture_pin_native_thread(sibling_tid, carrick_guest_arch::CpuId::new(1))
        .expect("pin sibling to CPU 1");

    // 1. Sibling faults NEW and stops at OWNER_GRANT_PORT before fork_pending.
    let mut sibling_grant = None;
    for _ in 0..128 {
        let exit = sibling
            .fixture_run_idle_peer()
            .expect("sibling selects NEW window grant");
        match exit {
            CarrierRunExit::PhysicalDoorbell { port, .. }
                if port == carrick_x86::cpl0_entry::OWNER_GRANT_PORT =>
            {
                sibling_grant = Some(exit);
                break;
            }
            CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("sibling doorbell before grant")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected sibling exit before grant: {other:?}"),
        }
    }
    let sibling_grant = sibling_grant.expect("sibling reached OWNER_GRANT_PORT");

    // 2. Leader forks through lend (1st FORK_STOCK_PORT) and holds at reserve
    //    (2nd FORK_STOCK_PORT), where fork_pending is active.
    let mut fork_stock_seen = 0usize;
    let mut held_reserve = None;
    for _ in 0..128 {
        let exit = leader.fixture_run_loaded(task).expect("leader forks").exit;
        match exit {
            CarrierRunExit::PhysicalDoorbell { port, .. }
                if port == carrick_core_abi::service::ROOT_FORK_SEED_PORT =>
            {
                leader
                    .service_root_fork_seed(StoppedSeat::Loaded(task), |record| {
                        let root = dispatcher.capture_one_task_context().expect("root context");
                        (
                            carrick_kernel::dispatch::resources::HostRootResources::capture(&root)
                                .seed_fork(record),
                            dispatcher.root_executable_seed(),
                        )
                    })
                    .expect("root fork seed");
            }
            CarrierRunExit::PhysicalDoorbell { port, .. }
                if port == carrick_el1_abi::FORK_STOCK_PORT =>
            {
                fork_stock_seen += 1;
                if fork_stock_seen == 1 {
                    assert!(
                        leader
                            .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                            .expect("serve fork lend")
                            .is_none()
                    );
                } else {
                    held_reserve = Some(exit);
                    break;
                }
            }
            CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    leader
                        .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                        .expect("leader doorbell")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected leader exit before fork reserve: {other:?}"),
        }
    }
    let held_reserve = held_reserve.expect("leader reached fork reserve with fork_pending");

    // 3. Service sibling's window grant while fork_pending is active: must park
    //    on PendingEdit instead of committing NEW and leaving 2 live windows.
    assert!(
        sibling
            .service_doorbell(StoppedSeat::IdlePeer, &sibling_grant, |_, _| {})
            .expect("serve sibling window grant while fork pending")
            .is_none()
    );
    let stored_while_pending = std::cell::Cell::new(false);
    let grants_while_pending = std::cell::Cell::new(0usize);
    run_until_idle(
        &factory,
        carrick_guest_arch::CpuId::new(1),
        || {
            let exit = sibling
                .fixture_run_idle_peer()
                .expect("sibling parks on PendingEdit");
            match exit {
                CarrierRunExit::PhysicalDoorbell { port, .. } => {
                    if port == carrick_x86::cpl0_entry::OWNER_GRANT_PORT {
                        grants_while_pending.set(grants_while_pending.get() + 1);
                    }
                    assert!(
                        sibling
                            .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                            .expect("sibling doorbell while fork pending")
                            .is_none()
                    );
                }
                CarrierRunExit::SyscallTrap => stored_while_pending.set(true),
                CarrierRunExit::Kick => {}
                other => panic!("unexpected sibling exit while fork pending: {other:?}"),
            }
            exit
        },
        || stored_while_pending.get(),
    );
    assert!(
        !stored_while_pending.get(),
        "window grant dropped ForkLoanPending and ran on with OLD owed: \
         live windows {}, reclaimed {}, extents {} -> {}",
        windows(),
        reclaimed(),
        extents_before,
        extents()
    );
    assert_eq!(
        grants_while_pending.get(),
        0,
        "ForkLoanPending on a window grant must park directly via PortalOwnerWait(PendingEdit)"
    );
    assert_eq!(
        (windows(), reclaimed(), extents()),
        (2, 0, extents_before),
        "parked while fork pending: nothing settled and nothing reclaimed"
    );

    // 4. Commit fork (waking PendingEdit), run leader to marker 2, then resume
    //    sibling to settle OLD, reclaim OLD, store W2_VAL, and exit (along
    //    with the forked child).
    assert!(
        leader
            .service_doorbell(StoppedSeat::Loaded(task), &held_reserve, |_, _| {})
            .expect("serve held fork reserve")
            .is_none()
    );
    run_to_marker_with(&mut leader, task, 2, &factory, Some(&host_files));

    let mut sibling_marker = None;
    for _ in 0..128 {
        let exit = sibling
            .fixture_run_idle_peer()
            .expect("sibling resumes after fork commit");
        match exit {
            CarrierRunExit::SyscallTrap => {
                sibling_marker = Some(
                    sibling
                        .fixture_idle_peer_write(&exit)
                        .expect("sibling marker"),
                );
                break;
            }
            CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("sibling doorbell after fork commit")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected sibling exit after fork commit: {other:?}"),
        }
    }
    assert_eq!(
        sibling_marker,
        Some(vec![0x77]),
        "sibling must wake after fork commit and write marker 0x77"
    );
    assert_eq!(
        extents(),
        extents_before + 1,
        "after fork commit, rerun window grant settles OLD's owed extent"
    );
    assert_eq!(
        (windows(), reclaimed()),
        (1, 1),
        "OLD is reclaimed once its alias settles, leaving only NEW live"
    );

    // Let sibling and the forked child finish exiting on CPU 1.
    run_until_idle(
        &factory,
        carrick_guest_arch::CpuId::new(1),
        || {
            let exit = sibling
                .fixture_run_idle_peer()
                .expect("sibling and child exit");
            if let CarrierRunExit::PhysicalDoorbell { .. } = exit {
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("sibling/child exit doorbell")
                        .is_none()
                );
            }
            exit
        },
        || false,
    );

    // 5. Leader verifies W2_VAL, unmaps NEW, drains retired child + settles
    //    NEW via private grant, and flushes NEW's source release via stdin
    //    MapPrivate -> zero live windows.
    run_to_marker_with(&mut leader, task, 3, &factory, Some(&host_files));
    assert_eq!(
        (windows(), reclaimed()),
        (0, 2),
        "both windows are reclaimed with zero live windows at the end"
    );
}

/// #3105: when an MM has unsettled owed returns and another holder holds its
/// `Reservations` root lock, `prepare_native_backing_grant` receives
/// `SettlementDoorbellReply::Reservations` and must park the faulting lane on
/// `SpaceWaitCause::Reservations` with zero fresh memslots rather than
/// allocating a fresh memslot. Negative check: when the MM has no owed returns
/// (`mm_has_owed_returns == false`), holding `Reservations` across the grant
/// crossing does not park — it serves the initial window directly.
#[test]
fn production_reservations_busy_parks_reuse_until_root_released() {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;

    let elf = native_exit_fixture("native_multichunk_reuse.S");
    let (parts, _root_tid, _dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let mm = carrick_el1_abi::ReservationMm::new(root.binding().context().mm.raw().get())
        .expect("root MM key");
    let mut leader = factory.claim(0).expect("leader executor");
    let task = root.binding().task();
    leader.cpu_mut().load(root).expect("load leader");

    // Negative check: on the very first anonymous fault (zero owed returns),
    // holding `Reservations` across `OWNER_GRANT_PORT` must NOT park on
    // `Reservations` — it allocates the initial 2 MiB window immediately.
    let initial_slots = factory.live_memslots().expect("initial memslots");
    let mut first_grant = None;
    for _ in 0..128 {
        let exit = leader
            .fixture_run_loaded(task)
            .expect("leader first fault")
            .exit;
        match exit {
            CarrierRunExit::PhysicalDoorbell { port, .. }
                if port == carrick_x86::cpl0_entry::OWNER_GRANT_PORT =>
            {
                first_grant = Some(exit);
                break;
            }
            CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    leader
                        .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                        .expect("leader doorbell before first grant")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected leader exit before first grant: {other:?}"),
        }
    }
    let first_grant = first_grant.expect("leader reached initial OWNER_GRANT_PORT");
    {
        let hold = factory
            .fixture_hold_root_reservations(mm)
            .expect("hold root reservations with no owed returns");
        assert!(
            leader
                .service_doorbell(StoppedSeat::Loaded(task), &first_grant, |_, _| {})
                .expect("serve first grant while reservations held")
                .is_none()
        );
        let after_first = factory
            .live_memslots()
            .expect("memslots after initial grant");
        assert!(
            after_first > initial_slots,
            "with zero owed returns, held Reservations must not stall initial allocation: {initial_slots} -> {after_first}"
        );
        hold.release().expect("release initial root hold");
    }

    // Advance through marker 1 (3 MiB mapped and touched), then unmap 3 MiB
    // and stop at the fresh 1 MiB window's `OWNER_GRANT_PORT`.
    run_to_marker(&mut leader, task, 1, &factory);
    let before = factory
        .live_memslots()
        .expect("memslots before 3 MiB munmap");
    let mut reuse_grant = None;
    for _ in 0..128 {
        let exit = leader
            .fixture_run_loaded(task)
            .expect("leader reuse fault")
            .exit;
        match exit {
            CarrierRunExit::PhysicalDoorbell { port, .. }
                if port == carrick_x86::cpl0_entry::OWNER_GRANT_PORT =>
            {
                reuse_grant = Some(exit);
                break;
            }
            CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    leader
                        .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                        .expect("leader doorbell before reuse grant")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected leader exit before reuse grant: {other:?}"),
        }
    }
    let reuse_grant = reuse_grant.expect("leader reached reuse OWNER_GRANT_PORT");

    // Positive check: hold `Reservations` while owed returns are live on `mm`.
    // `prepare_native_backing_grant` must return `PortalOwnerWait(Reservations)`
    // and the leader must park with zero fresh memslots.
    let hold = factory
        .fixture_hold_root_reservations(mm)
        .expect("hold root reservations with live owed returns");
    assert!(
        leader
            .service_doorbell(StoppedSeat::Loaded(task), &reuse_grant, |_, _| {})
            .expect("serve reuse grant while reservations held")
            .is_none()
    );
    let saw_marker_while_held = std::cell::Cell::new(false);
    let owner_grants_while_held = std::cell::Cell::new(0usize);
    run_until_idle(
        &factory,
        carrick_guest_arch::CpuId::new(0),
        || {
            let exit = leader
                .fixture_run_loaded(task)
                .expect("leader parks on Reservations")
                .exit;
            match exit {
                CarrierRunExit::PhysicalDoorbell { port, .. } => {
                    if port == carrick_x86::cpl0_entry::OWNER_GRANT_PORT {
                        owner_grants_while_held.set(owner_grants_while_held.get() + 1);
                    }
                    assert!(
                        leader
                            .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                            .expect("leader doorbell while reservations held")
                            .is_none()
                    );
                }
                CarrierRunExit::SyscallTrap => {
                    saw_marker_while_held.set(true);
                }
                CarrierRunExit::Kick => {}
                other => panic!("unexpected leader exit while reservations held: {other:?}"),
            }
            exit
        },
        || saw_marker_while_held.get(),
    );
    assert!(
        !saw_marker_while_held.get(),
        "leader must park on Reservations instead of reaching marker 2 while owed returns cannot settle"
    );
    assert_eq!(
        owner_grants_while_held.get(),
        0,
        "Reservations contention with live owed returns must return PortalOwnerWait(Reservations) directly without preparing/withdrawing a fresh backing grant"
    );
    let while_held = factory
        .live_memslots()
        .expect("memslots while reservations held");
    assert_eq!(
        while_held, before,
        "Reservations contention with live owed returns must park without allocating a fresh memslot: {before} -> {while_held}"
    );

    // Release the real `RootReturns` guard (publishing `SpaceWaitCause::Reservations`):
    // leader wakes, drains the 768-page owed return across bounded chunks, and
    // reclaims the 1 MiB vacated slot with zero fresh memslots.
    hold.release().expect("release root reservations");
    run_to_marker(&mut leader, task, 2, &factory);
    let after_reuse = factory.live_memslots().expect("memslots after reuse");
    assert_eq!(
        after_reuse, before,
        "after Reservations release, leader wakes and reclaims vacated 1 MiB slot with zero fresh memslots: {before} -> {after_reuse}"
    );
}

/// #3623: a live sibling's first touch links a page table into the parent
/// after the fork's census released the editor, while the leader's fork is
/// stopped at its real stock crossing. Two live vCPUs run the real clone,
/// mmap, first-touch fault (two owner-grant crossings) and fork
/// instructions; nothing edits a table by hand. The sibling's grant crossings
/// advance the parent's operation sequence, so the loaned fork sees a moved
/// parent whose copy outgrew the census (`ForkError::Outgrown` ->
/// `MmError::RebaseOutgrewLoan`), reruns on a fresh census and loan, and
/// returns a child pid, never ENOMEM.
#[test]
fn production_fork_reruns_when_a_live_sibling_faults_between_its_census_and_copy() {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;

    let elf = native_exit_fixture("native_fork_sibling_grows.S");
    let (parts, root_tid, dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let sibling_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let mut leader = factory.claim(0).expect("leader executor");
    let mut sibling = factory.claim(1).expect("sibling executor");
    let task = root.binding().task();
    leader.cpu_mut().load(root).expect("load leader");
    run_to_marker(&mut leader, task, 1, &factory);
    factory
        .fixture_pin_native_thread(sibling_tid, carrick_guest_arch::CpuId::new(1))
        .expect("pin sibling to peer vCPU");
    let loans_before = factory
        .fork_stock_counters()
        .expect("fork stock counters")
        .loans;

    // 1. The leader censuses its tables, releases its editor and stops at
    //    the fork's stock crossing, which the host holds.
    let mut held = None;
    for _ in 0..128 {
        let exit = leader.fixture_run_loaded(task).expect("leader forks").exit;
        match exit {
            CarrierRunExit::PhysicalDoorbell { port, .. }
                if port == carrick_core_abi::service::ROOT_FORK_SEED_PORT =>
            {
                leader
                    .service_root_fork_seed(StoppedSeat::Loaded(task), |record| {
                        let root = dispatcher.capture_one_task_context().expect("root context");
                        (
                            carrick_kernel::dispatch::resources::HostRootResources::capture(&root)
                                .seed_fork(record),
                            dispatcher.root_executable_seed(),
                        )
                    })
                    .expect("root fork seed");
            }
            CarrierRunExit::PhysicalDoorbell { port, .. }
                if port == carrick_el1_abi::FORK_STOCK_PORT =>
            {
                held = Some(exit);
                break;
            }
            CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    leader
                        .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                        .expect("leader doorbell")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected leader exit before its stock crossing: {other:?}"),
        }
    }
    let held = held.expect("the fork reached its stock crossing");

    // 2. The sibling's first touch 4 MiB into the map links a new table in
    //    the parent; it then stops at its native service.
    let mut touched = false;
    for _ in 0..128 {
        let exit = sibling
            .fixture_run_idle_peer()
            .expect("sibling first touch");
        match exit {
            CarrierRunExit::PhysicalDoorbell {
                port: carrick_x86::cpl0_entry::NATIVE_SERVICE_PORT,
                ..
            } => {
                touched = true;
                break;
            }
            exit @ CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("sibling fault service")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected sibling exit before its service: {other:?}"),
        }
    }
    assert!(
        touched,
        "the sibling touched and reached its native service"
    );

    // 3. The held crossing is served. The copy outgrows the census: the
    //    fork reruns (a second loan) and returns a child pid at marker 2.
    assert!(
        leader
            .service_doorbell(StoppedSeat::Loaded(task), &held, |_, _| {})
            .expect("held stock crossing")
            .is_none()
    );
    run_to_marker(&mut leader, task, 2, &factory);
    let loans = factory
        .fork_stock_counters()
        .expect("fork stock counters")
        .loans;
    assert!(
        loans >= loans_before + 2,
        "the grown parent's first copy was answered \"not now\" and the fork \
         reran on a fresh loan: {loans_before} -> {loans}"
    );
}

/// #3836: a live sibling selects its first-touch fault window (claiming its
/// transfer sequence) *before* the leader's fork census, and applies the
/// host-supplied grant (linking a new page table and leaf into the parent)
/// *after* the fork's census released the editor, while the leader is stopped
/// at its real stock crossing. Because the selection preceded the census, the
/// fork must still see the parent as moved when the grant is applied, answer
/// `RebaseOutgrewLoan` ("not now"), rerun on a fresh census and loan, and
/// return a child pid, never `-ENOMEM` (`-12`).
#[test]
fn production_fork_reruns_when_a_sibling_applies_a_preselected_grant_after_census() {
    use carrick_vmm_kvm::carrier_cpu::CarrierRunExit;

    let elf =
        native_exit_fixture_with_flags("native_fork_sibling_grows.S", &["-DSIBLING_SYSCALL_TRAP"]);
    let (parts, root_tid, dispatcher) = native_exit_workers(&elf);
    let (root, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let sibling_tid = carrick_el1_abi::El1TaskId::from_linux_tid(root_tid.raw() as i32 + 1);
    let mut leader = factory.claim(0).expect("leader executor");
    let mut sibling = factory.claim(1).expect("sibling executor");
    let task = root.binding().task();
    leader.cpu_mut().load(root).expect("load leader");
    run_to_marker(&mut leader, task, 1, &factory);
    factory
        .fixture_pin_native_thread(sibling_tid, carrick_guest_arch::CpuId::new(1))
        .expect("pin sibling to peer vCPU");
    let loans_before = factory
        .fork_stock_counters()
        .expect("fork stock counters")
        .loans;

    // 1. The sibling touches 4 MiB into the map, selects its fault window
    //    (advancing `operation_sequence` before the fork census), and stops at
    //    its first `OWNER_GRANT_PORT` doorbell. Serve that crossing so the
    //    host prepares the grant in the slot, without resuming the sibling
    //    into `apply_grant` yet.
    let mut grant_prepared = false;
    for _ in 0..128 {
        let exit = sibling
            .fixture_run_idle_peer()
            .expect("sibling selects fault window");
        match exit {
            exit @ CarrierRunExit::PhysicalDoorbell {
                port: carrick_x86::cpl0_entry::OWNER_GRANT_PORT,
                ..
            } => {
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("prepare sibling fault grant")
                        .is_none()
                );
                grant_prepared = true;
                break;
            }
            exit @ CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("sibling doorbell before grant")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected sibling exit before first grant crossing: {other:?}"),
        }
    }
    assert!(
        grant_prepared,
        "the sibling selected its fault window and prepared its grant before the fork census"
    );

    // 2. The leader now censuses the parent (after the sibling's selection,
    //    before the sibling applies its grant), releases its editor, and stops
    //    at `FORK_STOCK_PORT`, which the host holds.
    let mut held = None;
    for _ in 0..128 {
        let exit = leader.fixture_run_loaded(task).expect("leader forks").exit;
        match exit {
            CarrierRunExit::PhysicalDoorbell { port, .. }
                if port == carrick_core_abi::service::ROOT_FORK_SEED_PORT =>
            {
                leader
                    .service_root_fork_seed(StoppedSeat::Loaded(task), |record| {
                        let root = dispatcher.capture_one_task_context().expect("root context");
                        (
                            carrick_kernel::dispatch::resources::HostRootResources::capture(&root)
                                .seed_fork(record),
                            dispatcher.root_executable_seed(),
                        )
                    })
                    .expect("root fork seed");
            }
            CarrierRunExit::PhysicalDoorbell { port, .. }
                if port == carrick_el1_abi::FORK_STOCK_PORT =>
            {
                held = Some(exit);
                break;
            }
            CarrierRunExit::PhysicalDoorbell { .. } => {
                assert!(
                    leader
                        .service_doorbell(StoppedSeat::Loaded(task), &exit, |_, _| {})
                        .expect("leader doorbell")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected leader exit before its stock crossing: {other:?}"),
        }
    }
    let held = held.expect("the fork reached its stock crossing");

    // 3. Resume the sibling through its grant application and settlement
    //    until the sibling finishes its `exit(0)` and its vCPU returns idle
    //    (with no `getrandom` or other syscall calling `MmPortal::begin`).
    let mut applied = false;
    let mut step3_grants = 0usize;
    for _ in 0..128 {
        let exit = sibling
            .fixture_run_idle_peer()
            .expect("sibling applies prepared grant");
        match exit {
            CarrierRunExit::SyscallTrap => {
                applied = true;
                break;
            }
            exit @ CarrierRunExit::PhysicalDoorbell { port, .. } => {
                if port == carrick_x86::cpl0_entry::OWNER_GRANT_PORT {
                    step3_grants += 1;
                }
                assert!(
                    sibling
                        .service_doorbell(StoppedSeat::IdlePeer, &exit, |_, _| {})
                        .expect("sibling grant settlement")
                        .is_none()
                );
            }
            CarrierRunExit::Kick => {}
            other => panic!("unexpected sibling exit while applying grant: {other:?}"),
        }
    }
    assert!(
        applied,
        "the sibling applied its preselected grant and exited cleanly"
    );
    assert_eq!(
        step3_grants, 1,
        "step 3 must only settle the preselected grant, not select a fresh fault"
    );

    // 4. Serve the leader's held stock crossing. The copy outgrows the census;
    //    the fork must treat that as contention (rerunning on a fresh loan)
    //    and return a child pid at marker 2, never -ENOMEM (-12).
    assert!(
        leader
            .service_doorbell(StoppedSeat::Loaded(task), &held, |_, _| {})
            .expect("held stock crossing")
            .is_none()
    );
    run_to_marker(&mut leader, task, 2, &factory);
    let loans = factory
        .fork_stock_counters()
        .expect("fork stock counters")
        .loans;
    assert!(
        loans >= loans_before + 2,
        "the grown parent's first copy was answered \"not now\" and the fork \
         reran on a fresh loan: {loans_before} -> {loans}"
    );
}

#[test]
fn loaded_pool_preserves_run_on_file_admission_busy() {
    use carrick_runtime::prepare::try_run_prepared_kvm_pool_with_loaded_pre_entry_hook;
    use carrick_x86_cpl0_host::cpl0_boot::Cpl0BootCarrier;
    use std::sync::{Arc, Once, mpsc};

    // The marker fixture takes three actual entries on the sole loaded CPU.
    // Leaving the refused attempt charged would exhaust that same budget.
    const ENTRY_BUDGET: usize = 3;
    carrick_test_support::require_kvm!();
    let test = "loaded_pool_preserves_run_on_file_admission_busy";
    if !is_bounded_child(test) {
        let child = kvm_pool_fixture::bounded_child::run_bounded_child_with(
            test,
            Duration::from_secs(30),
            |command| {
                command.env("CARRICK_EXPOSED_CPUS", "1");
            },
        );
        assert!(child.passed(), "{child}");
        return;
    }
    let elf = native_exit_fixture("native_exec_marker.S");
    let (carrier, root, dispatcher) = boot_initial_mm_carrier(&elf, ROOT_AFFINITY_LOADED);
    let execution = Arc::clone(carrier.custody().file_execution());
    let enrolled = execution.fixture_observe_enrollment();
    let kernel = Arc::clone(root.kernel());
    let owner = root.thread().key();
    let first = Once::new();

    let result = std::thread::scope(|scope| {
        let (request, requested) = mpsc::channel();
        let (acquired, held) = mpsc::channel();
        scope.spawn(move || {
            requested.recv().expect("loaded seat requested contention");
            let guard = execution
                .fixture_try_write()
                .expect("exclusive admission on the stopped single CPU");
            acquired.send(()).expect("report exclusive file admission");
            let enrollment = enrolled.recv_timeout(Duration::from_secs(8));
            let rows = kernel
                .debug_aux_provider()
                .map(|provider| provider.scheduler_rows());
            drop(guard);
            enrollment.expect("the pool did not enroll on the writer's release");
            let rows = rows.expect("installed scheduler census");
            let wait = rows[0].host_wait.as_ref().expect("host wait census");
            assert_eq!((wait.entered, wait.resumed), (1, 0));
            let [slot] = wait.slots.as_slice() else {
                panic!("expected one lent CPU slot: {:?}", wait.slots);
            };
            assert_eq!((slot.cpu, slot.owner), (0, None));
            let [waiter] = slot.waiters.as_slice() else {
                panic!("expected exactly the loaded owner: {:?}", slot.waiters);
            };
            assert_eq!(
                (waiter.thread.tid, waiter.thread.serial),
                (owner.tid.raw(), owner.serial.raw())
            );
            assert!(!waiter.returning);
        });
        let held = std::sync::Mutex::new(held);
        try_run_prepared_kvm_pool_with_loaded_pre_entry_hook(
            carrier,
            root,
            dispatcher,
            ENTRY_BUDGET,
            64,
            Arc::new(move |_, _| {
                first.call_once(|| {
                    request.send(()).expect("request exclusive file admission");
                    held.lock().unwrap().recv().expect("file admission is held");
                });
            }),
        )
    });

    let outcome = result.expect("pre-entry contention must not end the run");
    assert_eq!(outcome.teardown_death, None);
    assert_eq!(outcome.run.traps, ENTRY_BUDGET);
    assert_eq!(
        (outcome.run.exit_code, outcome.run.stdout.as_slice()),
        (0, &b"X\n"[..])
    );
}

#[test]
fn idle_pool_reruns_when_file_admission_releases_before_enrollment() {
    use carrick_hal::TrapError;
    use carrick_runtime::prepare::try_run_prepared_cpl0_pool;
    use carrick_x86_cpl0_host::cpl0_boot::Cpl0BootCarrier;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, Once, mpsc};

    carrick_test_support::require_kvm!();
    let test = "idle_pool_reruns_when_file_admission_releases_before_enrollment";
    if !is_bounded_child(test) {
        let child = kvm_pool_fixture::bounded_child::run_bounded_child_with(
            test,
            Duration::from_secs(45),
            |command| {
                command.env("CARRICK_EXPOSED_CPUS", "2");
            },
        );
        assert!(child.passed(), "{child}");
        return;
    }
    let elf = native_exit_fixture("native_exec_marker.S");
    let (mut carrier, root, dispatcher) = boot_initial_mm_carrier(&elf, ROOT_AFFINITY_LOADED);
    let execution = Arc::clone(carrier.custody().file_execution());
    let idle_entries = Arc::new(AtomicUsize::new(0));
    let idle_refusals = Arc::new(AtomicUsize::new(0));
    let idle_reran_before_root = Arc::new(AtomicBool::new(false));

    let result = std::thread::scope(|scope| {
        let (request, requested) = mpsc::channel();
        let (acquired, held) = mpsc::channel();
        let (release, relinquish) = mpsc::channel();
        let (released, dropped) = mpsc::channel();
        let (peer_entering, peer_ready) = mpsc::channel();
        scope.spawn(move || {
            requested.recv().expect("idle peer requested contention");
            let guard = execution
                .fixture_try_write()
                .expect("both CPUs are stopped");
            acquired.send(()).expect("holder acquired writer");
            relinquish.recv().expect("idle peer refusal observed");
            drop(guard);
            released.send(()).expect("report writer release");
        });
        let entered = Arc::clone(&idle_entries);
        let refused = Arc::clone(&idle_refusals);
        let early_rerun = Arc::clone(&idle_reran_before_root);
        let first_root = Once::new();
        let held = Mutex::new(held);
        let dropped = Mutex::new(dropped);
        let peer_ready = Mutex::new(peer_ready);
        carrier.fixture_observe_worker_admission(move |slot, error| match (slot, error) {
            (0, None) => first_root.call_once(|| {
                // In the red path the idle worker fails. Unblock root so the
                // pool can finish reporting that verdict and join.
                let did_rerun = peer_ready
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(8))
                    .is_ok();
                early_rerun.store(did_rerun, Ordering::Release);
            }),
            (1, None) => match entered.fetch_add(1, Ordering::AcqRel) {
                0 => {
                    request.send(()).expect("arrange idle admission contention");
                    held.lock().unwrap().recv().expect("admission is held");
                }
                1 => {
                    peer_entering.send(()).expect("idle peer retried admission");
                }
                _ => {}
            },
            (1, Some(TrapError::ExecutionAdmissionBusy)) => {
                refused.fetch_add(1, Ordering::Release);
                release.send(()).expect("release before pool enrollment");
                dropped.lock().unwrap().recv().expect("admission released");
            }
            other => panic!("unexpected admission fixture event: {other:?}"),
        });
        try_run_prepared_cpl0_pool(carrier, root, dispatcher, 64)
    });
    let outcome = result.expect("idle pre-entry contention must not end the run");
    assert_eq!(outcome.teardown_death, None);
    assert_eq!(idle_refusals.load(Ordering::Acquire), 1);
    assert!(
        idle_reran_before_root.load(Ordering::Acquire),
        "idle peer never reran before the root resumed",
    );
    assert!(
        idle_entries.load(Ordering::Acquire) >= 2,
        "idle peer never reran"
    );
    assert_eq!(
        (outcome.run.exit_code, outcome.run.stdout.as_slice()),
        (0, &b"X\n"[..])
    );
}

#[test]
fn loaded_pool_preserves_the_poisoned_admission_error() {
    use carrick_runtime::prepare::try_run_prepared_kvm_pool_with_loaded_pre_entry_hook;
    use carrick_x86_cpl0_host::cpl0_boot::Cpl0BootCarrier;
    use std::sync::{Arc, Once};

    carrick_test_support::require_kvm!();
    let test = "loaded_pool_preserves_the_poisoned_admission_error";
    if !is_bounded_child(test) {
        let child = kvm_pool_fixture::bounded_child::run_bounded_child_with(
            test,
            Duration::from_secs(30),
            |command| {
                command.env("CARRICK_EXPOSED_CPUS", "1");
            },
        );
        assert!(child.passed(), "{child}");
        return;
    }
    let elf = native_exit_fixture("native_exec_marker.S");
    let (carrier, root, dispatcher) = boot_initial_mm_carrier(&elf, ROOT_AFFINITY_LOADED);
    let execution = Arc::clone(carrier.custody().file_execution());
    let first = Once::new();
    let failure = try_run_prepared_kvm_pool_with_loaded_pre_entry_hook(
        carrier,
        root,
        dispatcher,
        64,
        64,
        Arc::new(move |_, _| {
            first.call_once(|| {
                let poison = std::panic::catch_unwind(|| {
                    let _writer = execution
                        .fixture_try_write()
                        .expect("real admission writer");
                    panic!("fixture writer exits while holding the lock");
                });
                assert!(poison.is_err());
                let revision = execution.release_revision();
                assert!(execution.fixture_try_write().is_none());
                assert_ne!(
                    execution.release_revision(),
                    revision,
                    "the poisoned writer's transient guard release must notify admission waiters",
                );
            });
        }),
    )
    .err()
    .expect("poisoned admission must end the loaded run");
    let error = failure.error.to_string();
    assert!(
        error.contains("fatal vCPU execution admission: protection lock poisoned"),
        "expected the poisoned admission verdict, got {error}",
    );
}

fn run_physical_idle_peer_arm_probe_witness(test: &str, publish_during_probe: bool) {
    use carrick_kernel::dispatch::{PipedOutput, StdioSink, SyscallDispatcher};
    use carrick_runtime::prepare::{
        KvmGuestIdleEnterHook, KvmGuestIdleTestHooks, KvmGuestIdleWokenHook, KvmPoolTestControl,
        try_run_prepared_kvm_pool_with_test_control,
    };
    use std::io::Write;
    use std::os::fd::FromRawFd;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier, Condvar, Mutex, mpsc};
    use std::time::Instant;

    struct MarkerStdoutWriter {
        captured: Arc<Mutex<Vec<u8>>>,
        first_r_paused: AtomicBool,
        r_entered_tx: mpsc::Sender<()>,
        release_writer_rx: Arc<Mutex<mpsc::Receiver<()>>>,
    }

    impl Write for MarkerStdoutWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let reached_r = {
                let mut captured = self.captured.lock().expect("stdout capture lock");
                captured.extend_from_slice(buf);
                captured.windows(2).any(|window| window == b"R\n")
            };
            if reached_r && !self.first_r_paused.swap(true, Ordering::AcqRel) {
                // Worker 0 is inside `service_syscall_trap` for `write(1, "R\n", 2)`
                // right before `lane.scheduler().poke_executor_control()` (`cpl0.rs:825`).
                let _ = self.r_entered_tx.send(());
                self.release_writer_rx
                    .lock()
                    .expect("release_writer rx lock")
                    .recv_timeout(Duration::from_secs(10))
                    .expect("release Worker 0 to run poke_executor_control");
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct VecWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for VecWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("stderr capture lock")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn wait_for_woken_after(pair: &(Mutex<usize>, Condvar), baseline: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut count = pair.0.lock().expect("woken counter lock");
        while *count <= baseline {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .expect("timed out waiting for poke_executor_control to kick physical idle peer");
            let (guard, _) = pair
                .1
                .wait_timeout(count, remaining)
                .expect("woken condvar wait");
            count = guard;
        }
    }

    carrick_test_support::require_kvm!();
    if !is_bounded_child(test) {
        let child = kvm_pool_fixture::bounded_child::run_bounded_child_with(
            test,
            Duration::from_secs(12),
            |command| {
                command.env("CARRICK_EXPOSED_CPUS", "2");
            },
        );
        assert!(child.passed(), "{child}");
        return;
    }

    let mut pipe_fds = [0i32; 2];
    // SAFETY: `pipe_fds` points to two writable descriptors in local stack storage.
    assert_eq!(
        unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) },
        0,
        "create host pipe for guest stdin readiness"
    );
    // SAFETY: this isolated bounded-child subprocess owns its fd 0; installing
    // the empty pipe read end before carrier boot binds CPL0's STDIN readiness
    // handle to our pipe.
    assert_eq!(
        unsafe { libc::dup2(pipe_fds[0], libc::STDIN_FILENO) },
        libc::STDIN_FILENO,
        "install pipe read end on child fd 0"
    );
    // SAFETY: `pipe_fds[0]` was duplicated onto fd 0 and is not wrapped elsewhere.
    unsafe {
        libc::close(pipe_fds[0]);
    }
    // SAFETY: `pipe_fds[1]` is a fresh descriptor owned exclusively by `stdin_writer`.
    let mut stdin_writer =
        std::fs::File::from(unsafe { std::os::fd::OwnedFd::from_raw_fd(pipe_fds[1]) });

    let elf = kvm_pool_fixture::assemble_fixture("native_idle_peer_stdin_poll.c", &[]);
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");

    let (r_entered_tx, r_entered_rx) = mpsc::channel();
    let r_entered_rx = Arc::new(Mutex::new(r_entered_rx));
    let (release_writer_tx, release_writer_rx) = mpsc::channel();
    let release_writer_rx = Arc::new(Mutex::new(release_writer_rx));

    let captured_stdout = Arc::new(Mutex::new(Vec::new()));
    let captured_stderr = Arc::new(Mutex::new(Vec::new()));
    let dispatcher = SyscallDispatcher::default();
    dispatcher.set_stdio_sink(StdioSink::Piped {
        stdout: PipedOutput::memory(Box::new(MarkerStdoutWriter {
            captured: Arc::clone(&captured_stdout),
            first_r_paused: AtomicBool::new(false),
            r_entered_tx,
            release_writer_rx,
        })),
        stderr: PipedOutput::memory(Box::new(VecWriter(Arc::clone(&captured_stderr)))),
    });

    let (carrier, root) = kvm_pool_fixture::boot_program_carrier(
        &program,
        ROOT_AFFINITY_LOADED,
        |_| {},
        &dispatcher,
        None,
    );

    let woken_pair = Arc::new((Mutex::new(0usize), Condvar::new()));
    let woken_for_hook = Arc::clone(&woken_pair);
    let on_woken: KvmGuestIdleWokenHook = Arc::new(move || {
        let (lock, cvar) = &*woken_for_hook;
        let mut count = lock.lock().expect("woken lock");
        *count += 1;
        cvar.notify_all();
    });

    let enter_pair = Arc::new((Mutex::new(0usize), Condvar::new()));
    let hook_enters = Arc::clone(&enter_pair);
    let gate_installed = Arc::new(AtomicBool::new(false));

    let (on_enter, waker): (KvmGuestIdleEnterHook, std::thread::JoinHandle<()>) =
        if publish_during_probe {
            let arrived = Arc::new(Barrier::new(2));
            let resume = Arc::new(Barrier::new(2));
            let (gate_tx, gate_rx) = mpsc::channel();
            let hook_arrived = Arc::clone(&arrived);
            let hook_resume = Arc::clone(&resume);
            let hook_r_entered = Arc::clone(&r_entered_rx);
            let hook_installed = Arc::clone(&gate_installed);
            let on_enter: KvmGuestIdleEnterHook = Arc::new(move |sched, zone_slot| {
                assert_eq!(
                    zone_slot, None,
                    "physical idle peer must publish GuestIdleTarget::Physical"
                );
                {
                    let (lock, cvar) = &*hook_enters;
                    let mut enters = lock.lock().expect("enter counter lock");
                    *enters += 1;
                    cvar.notify_all();
                }
                if !hook_installed.swap(true, Ordering::AcqRel) {
                    hook_r_entered
                        .lock()
                        .expect("r_entered rx lock")
                        .recv_timeout(Duration::from_secs(10))
                        .expect("Worker 0 entered write(R) before poke_executor_control");
                    sched
                        .install_pre_park_gate(Arc::clone(&hook_arrived), Arc::clone(&hook_resume));
                    let _ = gate_tx.send(());
                }
            });
            let waker_woken = Arc::clone(&woken_pair);
            let waker_enters = Arc::clone(&enter_pair);
            let waker = std::thread::spawn(move || {
                if gate_rx.recv_timeout(Duration::from_secs(10)).is_err() {
                    return;
                }
                arrived.wait();
                let enter_baseline = *waker_enters.0.lock().expect("enter counter lock");
                let woken_baseline = *waker_woken.0.lock().expect("woken counter lock");
                release_writer_tx
                    .send(())
                    .expect("release Worker 0 to publish poke_executor_control");
                wait_for_woken_after(&waker_woken, woken_baseline);
                resume.wait();
                wait_for_woken_after(&waker_enters, enter_baseline);
                stdin_writer
                    .write_all(b"W")
                    .expect("write readiness byte to guest stdin pipe");
                stdin_writer.flush().expect("flush guest stdin pipe");
            });
            (on_enter, waker)
        } else {
            let (pass1_ready_tx, pass1_ready_rx) = mpsc::channel();
            let (poke_done_tx, poke_done_rx) = mpsc::channel();
            let poke_done_rx = Mutex::new(poke_done_rx);
            let hook_r_entered = Arc::clone(&r_entered_rx);
            let hook_installed = Arc::clone(&gate_installed);
            let on_enter: KvmGuestIdleEnterHook = Arc::new(move |_sched, zone_slot| {
                assert_eq!(
                    zone_slot, None,
                    "physical idle peer must publish GuestIdleTarget::Physical"
                );
                {
                    let (lock, cvar) = &*hook_enters;
                    let mut enters = lock.lock().expect("enter counter lock");
                    *enters += 1;
                    cvar.notify_all();
                }
                if !hook_installed.swap(true, Ordering::AcqRel) {
                    hook_r_entered
                        .lock()
                        .expect("r_entered rx lock")
                        .recv_timeout(Duration::from_secs(10))
                        .expect("Worker 0 entered write(R) before poke_executor_control");
                    pass1_ready_tx
                        .send(())
                        .expect("signal physical idle arm->probe edge");
                    poke_done_rx
                        .lock()
                        .expect("poke_done rx lock")
                        .recv_timeout(Duration::from_secs(10))
                        .expect("Worker 0 poke_executor_control completed before arm_guest_idle");
                }
            });
            let waker_woken = Arc::clone(&woken_pair);
            let waker_enters = Arc::clone(&enter_pair);
            let waker = std::thread::spawn(move || {
                if pass1_ready_rx
                    .recv_timeout(Duration::from_secs(10))
                    .is_err()
                {
                    return;
                }
                let enter_baseline = *waker_enters.0.lock().expect("enter counter lock");
                let woken_baseline = *waker_woken.0.lock().expect("woken counter lock");
                release_writer_tx
                    .send(())
                    .expect("release Worker 0 to publish poke_executor_control");
                wait_for_woken_after(&waker_woken, woken_baseline);
                poke_done_tx
                    .send(())
                    .expect("release physical idle peer to arm and post-arm probe");
                wait_for_woken_after(&waker_enters, enter_baseline);
                stdin_writer
                    .write_all(b"W")
                    .expect("write readiness byte to guest stdin pipe");
                stdin_writer.flush().expect("flush guest stdin pipe");
            });
            (on_enter, waker)
        };

    let outcome = try_run_prepared_kvm_pool_with_test_control(
        carrier,
        root,
        dispatcher,
        128,
        KvmPoolTestControl {
            guest_idle_hooks: Some(KvmGuestIdleTestHooks {
                on_enter: Some(on_enter),
                on_woken: Some(on_woken),
            }),
            ..KvmPoolTestControl::default()
        },
    )
    .expect("physical idle peer arm/probe witness run");

    waker.join().expect("join host pipe waker");
    assert_eq!(outcome.teardown_death, None);
    assert!(
        *enter_pair.0.lock().expect("enter counter lock") >= 2,
        "physical idle peer never re-entered next_runnable after cross-CPU control poke"
    );
    let stdout = captured_stdout.lock().expect("captured stdout").clone();
    let stderr = captured_stderr.lock().expect("captured stderr").clone();
    assert!(
        stderr.is_empty(),
        "unexpected guest stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    assert_eq!(
        (outcome.run.exit_code, stdout.as_slice()),
        (0, &b"R\nD\n"[..]),
        "guest poll must wake after physical idle peer observes cross-CPU poke"
    );
}

/// Real KVM `ExecutorPool` physical-idle-peer witness for arm-before-probe (P1):
/// CPU 0 runs the guest root while CPU 1 (`has_physical_idle_lane() == true`)
/// enters `next_runnable`. When CPU 0's guest `write(1, "R\n", 2)` publishes a
/// real `Scheduler::poke_executor_control()` (`control_epoch` +
/// `wake_from_guest_idle` -> `KvmKickHandle::kick()`) during CPU 1's post-arm
/// `scheduler.try_take` probe after its scan and before `wait_in_guest`,
/// `arm_guest_idle` has already armed KVM's `immediate_exit` window so
/// `wait_in_guest` returns immediately (`VcpuExit::Kicked`) instead of hanging
/// in guest `hlt`.
#[test]
fn physical_idle_peer_wakes_when_host_work_is_published_between_arm_and_wait() {
    run_physical_idle_peer_arm_probe_witness(
        "physical_idle_peer_wakes_when_host_work_is_published_between_arm_and_wait",
        true,
    );
}

/// Real KVM `ExecutorPool` physical-idle-peer witness for the post-arm probe (P2):
/// when CPU 0's guest `write(1, "R\n", 2)` publishes
/// `Scheduler::poke_executor_control()` after CPU 1's `enter_guest_idle(Physical)`
/// and before `arm_guest_idle` (which resets `immediate_exit` to 0), CPU 1's
/// post-arm `scheduler.try_take` probe observes `RunQueueError::ControlPoked`,
/// disarms, and re-enters `next_runnable` without entering `wait_in_guest`.
#[test]
fn physical_idle_peer_post_arm_probe_claims_host_work_without_guest_wait() {
    run_physical_idle_peer_arm_probe_witness(
        "physical_idle_peer_post_arm_probe_claims_host_work_without_guest_wait",
        false,
    );
}

/// #4142 review P0-2: real KVM x86 production-pool witness that a ring-owned
/// sibling queued on CPU 0's slot in the CPL0 retained carrier zone reaches
/// the host scheduler's fairness preemption through the shared neutral read
/// (`zone_demand_on_cpu`) and the `WORK_PORT` boundary notice
/// (`el1_delegation::deliver_boundary_wakes`).
///
/// The guest opens `/dev/null` before `clone` (so any host forward happens
/// while zone demand is 0), clones a sibling onto pinned CPU 0, closes the
/// delegated fd in ring (ringing `WORK_PORT` with no forwarded syscall), and
/// both threads spin in ring for 40 ms (10x the host 4 ms quantum). With the
/// neutral carrier-zone read and boundary notice intact, `PreemptionDriver`
/// fires host fairness preemption on the real KVM vCPU (`settled_runnable_count >= 1`).
#[test]
fn kvm_carrier_zone_queued_member_preempts_host_loaded_leader_through_neutral_demand() {
    let elf = native_exit_fixture("native_zone_demand_preemption.S");
    // Native oracle: verify the fixture exits 42 on host Linux.
    let dir = tempfile::tempdir().expect("zone demand oracle dir");
    let oracle = dir.path().join("native_zone_demand_preemption");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o700);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .status()
        .expect("run native zone demand oracle");
    assert_eq!(native.code(), Some(42), "native oracle: {native:?}");

    let outcome = try_run_pool_fixture_with_root_affinity(&elf, 256, ROOT_AFFINITY_LOADED)
        .expect("KVM production pool run for CPL0 carrier-zone demand");
    assert_eq!(outcome.teardown_death, None);
    assert_eq!(
        outcome.run.exit_code,
        42,
        "guest exited unexpectedly; stderr={}",
        String::from_utf8_lossy(&outcome.run.stderr)
    );
    assert!(
        outcome.run.stderr.is_empty(),
        "unexpected guest stderr: {}",
        String::from_utf8_lossy(&outcome.run.stderr)
    );
    let witness = outcome
        .run
        .report
        .execution_witness
        .as_ref()
        .expect("execution witness");
    assert_eq!(
        witness.host_forwards, 0,
        "no forwarded syscall may run; close must ring WORK_PORT in ring: {witness:?}"
    );
    assert!(
        outcome.settled_runnable_count >= 1,
        "a ring member queued on the CPL0 retained carrier zone must trigger host fairness preemption (settled_runnable_count=0, witness={witness:?}, zone={:?})",
        outcome.physical.capture_physical_state().zone_census
    );
}

/// #4118 / #4142 Bug 1 (real KVM x86 witness): a never-yielding,
/// compute-spinning leader (zero syscalls in its spin loop) is terminated
/// promptly by a sibling member's `exit_group(42)` through the one terminal
/// owner, on both 2 vCPUs (running leader preempted immediately by Closing
/// kick) and pinned 1 vCPU (shared slot).
#[test]
fn serial_host_kvm_closing_terminates_spinning_leader_promptly() {
    if !in_bounded_child(
        "serial_host_kvm_closing_terminates_spinning_leader_promptly",
        Duration::from_secs(15),
    ) {
        return;
    }
    let elf = native_exit_fixture("native_closing_spinning_leader.S");
    let dir = tempfile::tempdir().expect("closing spinning leader oracle dir");
    let oracle = dir.path().join("native_closing_spinning_leader");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o700);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .status()
        .expect("run native closing spinning leader oracle");
    assert_eq!(native.code(), Some(42), "native oracle: {native:?}");

    for (label, affinity) in [
        ("2-vCPU (ROOT_AFFINITY_ANY)", ROOT_AFFINITY_ANY),
        ("1-vCPU pinned (ROOT_AFFINITY_LOADED)", ROOT_AFFINITY_LOADED),
    ] {
        let outcome = try_run_pool_fixture_with_root_affinity(&elf, 256, affinity)
            .unwrap_or_else(|err| panic!("KVM {label} closing spinning leader failed: {err:?}"));
        assert_eq!(outcome.teardown_death, None, "{label}: teardown death");
        assert_eq!(
            outcome.run.exit_code,
            42,
            "{label}: expected exit 42, got {}; stderr={}",
            outcome.run.exit_code,
            String::from_utf8_lossy(&outcome.run.stderr)
        );
        assert!(
            outcome.run.stderr.is_empty(),
            "{label}: unexpected stderr: {}",
            String::from_utf8_lossy(&outcome.run.stderr)
        );
    }
}
