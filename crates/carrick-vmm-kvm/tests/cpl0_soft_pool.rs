//! #4010: the shared CPL0 production pool witnesses on the soft x86 CPU.
//!
//! The soft carrier enters the same `try_run_prepared_cpl0_pool` as KVM, so
//! the shared executor, idle issuer and owed-KICK reentry run unchanged; the
//! KVM rows of each witness live in `cpl0_initial_mm`. No `/dev/kvm`: this
//! target runs in the `soft-x86` lane.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![allow(clippy::expect_used, clippy::panic)]

#[allow(
    dead_code,
    reason = "this target uses only the configured bounded child runner"
)]
#[path = "common/bounded_child.rs"]
mod bounded_child;
#[path = "common/idle_peer_host_kick.rs"]
mod idle_peer_host_kick;
#[path = "common/physical_inventory.rs"]
mod physical_inventory;
#[path = "common/ring_ipc_wake.rs"]
mod ring_ipc_wake;

use std::time::Duration;

/// The soft CPU runs the child's spin far slower than KVM; this count keeps
/// it spinning well past the host kick in debug and release builds.
const SOFT_SPIN_COUNT: u64 = 400_000_000;

/// #4010: a real host kick of the soft idle peer while its slot still holds
/// the child's switched native record settles that slot through the shared
/// issuer before any host probe or load. KVM row:
/// `cpl0_initial_mm::idle_host_kick_with_switched_native_record_settles_before_next_load`.
#[test]
fn soft_idle_host_kick_with_switched_native_record_settles_before_next_load() {
    const TEST: &str = "soft_idle_host_kick_with_switched_native_record_settles_before_next_load";
    if !bounded_child::is_bounded_child(TEST) {
        let child =
            bounded_child::run_bounded_child_with(TEST, Duration::from_secs(120), |command| {
                command.env("CARRICK_EXPOSED_CPUS", "2");
            });
        assert!(child.passed(), "{child}");
        return;
    }
    let elf = idle_peer_host_kick::fixture(SOFT_SPIN_COUNT);
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let image = carrick_mem::x86_initial_image::prepare_x86_elf(&program).expect("x86 image");
    let extent = carrick_x86_cpl0_host::cpl0_boot::initial_extent_bytes_for(&image, &[], &[])
        .expect("bounded initial extent");
    let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    let ipc = carrick_kernel::kernel::continuation::ipc::host_window_backing(&dispatcher);
    let topology =
        carrick_hal::carrier::carrier_topology(&carrick_vmm_soft::carrier::SoftX86Carrier);
    let mut carrier = carrick_vmm_soft::SoftCarrier::boot_production_with_topology(
        physical_inventory::physical_inventory(),
        extent,
        ipc,
        &topology,
    )
    .expect("production soft image");
    let root = dispatcher.capture_one_task_context().expect("issued root");
    idle_peer_host_kick::bind_and_load(
        &mut carrier,
        &root,
        &image,
        idle_peer_host_kick::ROOT_AFFINITY_IDLE_PEER,
    );
    idle_peer_host_kick::host_kick_on_occupied_idle_peer_settles(carrier, root, dispatcher);
}

/// Boot a production soft x86 carrier with two CPUs and bind `elf`'s root
/// with `affinity`, as `prepare.rs` does before handing it to the pool.
fn boot_soft_pool_carrier(
    elf: &[u8],
    affinity: u64,
) -> (
    carrick_vmm_soft::SoftCarrier,
    carrick_kernel::kernel::KernelContext,
    carrick_kernel::dispatch::SyscallDispatcher,
) {
    let program = carrick_mem::elf::ElfProgram::load(elf, 62, &|_| None).expect("ELF program");
    let image = carrick_mem::x86_initial_image::prepare_x86_elf(&program).expect("x86 image");
    let extent = carrick_x86_cpl0_host::cpl0_boot::initial_extent_bytes_for(&image, &[], &[])
        .expect("bounded initial extent");
    let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    let ipc = carrick_kernel::kernel::continuation::ipc::host_window_backing(&dispatcher);
    let topology =
        carrick_hal::carrier::carrier_topology(&carrick_vmm_soft::carrier::SoftX86Carrier);
    let mut carrier = carrick_vmm_soft::SoftCarrier::boot_production_with_topology(
        physical_inventory::physical_inventory(),
        extent,
        ipc,
        &topology,
    )
    .expect("production soft image");
    let root = dispatcher.capture_one_task_context().expect("issued root");
    idle_peer_host_kick::bind_and_load(&mut carrier, &root, &image, affinity);
    (carrier, root, dispatcher)
}

/// #4000 (#3948 L3c): the soft x86 row of the shared ring IPC wake witness
/// (`common/ring_ipc_wake.rs`; KVM row:
/// `cpl0_initial_mm::two_thread_pipe_epoll_wake_stays_in_ring`). A
/// CLONE_THREAD reader parks in `epoll_pwait` on a zone pipe; the host opens
/// the writer's gate only once that record is enrolled on its zone wait, and
/// the root's write must wake it. Every IPC call stays in ring (no host
/// forward or refusal) and the zone hands no thread to a host continuation.
#[test]
fn soft_two_thread_pipe_epoll_wake_stays_in_ring() {
    const TEST: &str = "soft_two_thread_pipe_epoll_wake_stays_in_ring";
    if !bounded_child::is_bounded_child(TEST) {
        ring_ipc_wake::native_oracle();
        let child =
            bounded_child::run_bounded_child_with(TEST, Duration::from_secs(180), |command| {
                command.env("CARRICK_EXPOSED_CPUS", "2");
            });
        println!("{child}");
        assert!(child.passed(), "{child}");
        return;
    }
    let gate = ring_ipc_wake::Gate::new();
    let (carrier, root, dispatcher) =
        boot_soft_pool_carrier(&gate.elf, ring_ipc_wake::ROOT_AFFINITY_ANY);
    ring_ipc_wake::two_thread_pipe_epoll_wake_stays_in_ring(carrier, root, dispatcher, gate);
}
