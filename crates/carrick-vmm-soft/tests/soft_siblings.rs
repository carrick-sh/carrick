//! Sibling-vCPU, shared-view invalidation, and parallel multi-thread witnesses
//! on the soft x86 carrier (#3386).

#![cfg(all(target_arch = "x86_64", target_os = "linux"))]
#![allow(clippy::expect_used, clippy::panic)]

use carrick_guest_arch::FrameGpa;
use carrick_guest_mem::GuestMemory as _;
use carrick_hal::x8664_arch::{SyscallNorm, X8664GuestArch};
use carrick_hal::{VcpuExit, VcpuKick as _};
use carrick_kernel::dispatch::{DispatchOutcome, StdioReadiness, SyscallDispatcher};
use carrick_kernel::kernel::KernelContext;
use carrick_vmm_soft::carrier::soft_cpuid_for;
use carrick_vmm_soft::{
    FirstUserBlock, SoftBootImage, SoftCarrier, SoftKick, publish_worker_backings,
};
use carrick_x86_cpl0_host::carrier_cpu::CarrierRunExit;
use carrick_x86_cpl0_host::cpl0_boot::{
    Cpl0BootCarrier, InitialReservationLimits, KernelEntry, PhysicalProcessExit, USER_CODE,
    initial_extent_bytes_for, load_guest_mm,
};
use carrick_x86_cpl0_host::host_readiness::{
    BoundHostFds, HostReadinessStep, ReadinessCrossing, ReadinessWait, StdioBinding,
    sample_host_readiness,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

mod common;
#[path = "../../carrick-cli/tests/fixtures/x86_process_entry.rs"]
mod x86_process_entry;
use common::{bind_issued_root, inventory, static_elf};

const FIXTURE: &[u8] = include_bytes!(env!("CARRICK_X86_CPL0_FIXTURE_IMAGE"));
const PRODUCTION: &[u8] = include_bytes!(env!("CARRICK_X86_CPL0_IMAGE"));
const FIXTURE_MAX_BLOCKS: u64 = 1_000;
/// The hang guard for a production fixture run, in blocks. It was 8,000,000
/// while every block paid a dispatcher round trip (about two seconds of
/// spinning). A block chained inside translated code (#3863) costs a few
/// nanoseconds, so a guest that spins while its sibling vCPU's host thread
/// does something slow (a fork, a wake) spent that many blocks in tens of
/// milliseconds: `cow_break_of_an_executed_page_retranslates_on_two_live_cpus`
/// stopped on `StepBudget` in 2 of 3 runs. No row expects the guard to fire.
const MAX_BLOCKS: u64 = 400_000_000;
const MAX_EXITS: usize = 512;
const EXIT_SEVEN: &[u8] = &[
    0xbf, 7, 0, 0, 0, 0xb8, 0xe7, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b,
];

fn run_with_exposed_cpus(test: &str, cpus: &str) -> bool {
    if std::env::var("CARRICK_TWO_CPU_FIXTURE_TEST").as_deref() == Ok(test) {
        return false;
    }
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", test, "--nocapture"])
        .env("CARRICK_EXPOSED_CPUS", cpus)
        .env("CARRICK_TWO_CPU_FIXTURE_TEST", test)
        .output()
        .expect("run CPU-count fixture in a fresh process");
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

fn run_with_two_exposed_cpus(test: &str) -> bool {
    run_with_exposed_cpus(test, "2")
}

#[test]
fn soft_x86_boot_publishes_carrier_frequency_before_cpl0() {
    let carrier = SoftCarrier::boot(
        inventory(),
        SoftBootImage {
            elf: FIXTURE,
            programs: [EXIT_SEVEN, EXIT_SEVEN],
            initial_extent_bytes: None,
            fixture_image: true,
            ipc: None,
        },
        FIXTURE_MAX_BLOCKS,
    )
    .expect("soft CPL0 boot");
    let facts = carrier.carrier_capabilities().expect("one boot stamp");
    let topology =
        carrick_hal::carrier::carrier_topology(&carrick_vmm_soft::carrier::SoftX86Carrier);
    assert_eq!(facts.cpu_count(), topology.cpu_count());
    assert_eq!(facts.vcpu_budget(), topology.vcpu_budget());
    assert_eq!(
        facts.cpu_count().get().get() as usize,
        Cpl0BootCarrier::cpu_count(&carrier),
        "stamped CPUs must equal the soft carrier's live vCPUs"
    );
    {
        use carrick_guest_arch::carrier_capabilities::{
            CowSupply, ExecVenue, JobControl, PrivateFileVenue, ProcessFork, SignalDelivery,
            TimerDelivery,
        };
        assert_eq!(
            facts.executors(),
            carrick_el1_abi::ThreadExecutors::RingScheduled
        );
        let expected = std::env::var("CARRICK_EXPOSED_CPUS")
            .ok()
            .map_or(2, |value| value.parse::<usize>().expect("CPU exposure"))
            .min(carrick_x86::cpl0_entry::CPL0_MAX_CPUS) as u8;
        assert_eq!(facts.cpu_count().get().get(), expected);
        assert_eq!(facts.vcpu_budget().get().get(), u32::from(expected));
        assert_ne!(facts.counter_frequency().raw().get(), 0);
        assert_eq!(facts.process_fork(), ProcessFork::Native);
        assert_eq!(facts.exec_venue(), ExecVenue::NativeSuccessor);
        assert_eq!(facts.signal_delivery(), SignalDelivery::Full);
        assert_eq!(facts.timer_delivery(), TimerDelivery::Full);
        assert_eq!(facts.job_control(), JobControl::Served);
        assert_eq!(facts.cow_supply(), CowSupply::HostOnly);
        assert_eq!(facts.private_file_venue(), PrivateFileVenue::HostEager);
    }
}

#[test]
fn soft_x86_production_boot_uses_topology_count() {
    let dispatcher = SyscallDispatcher::default();
    let root = dispatcher.capture_one_task_context().expect("issued root");
    let mut carrier = boot_initial_mm(&static_elf(EXIT_SEVEN), &dispatcher, &root)
        .expect("production soft CPL0 boot and initial MM");
    let expected = std::env::var("CARRICK_EXPOSED_CPUS")
        .ok()
        .map_or(2, |value| value.parse::<usize>().expect("CPU exposure"))
        .min(carrick_x86::cpl0_entry::CPL0_MAX_CPUS);
    // The multi-CPU parent names the count it exposed: the carrier must
    // reach it, not a smaller clamp.
    if let Ok(required) = std::env::var("CARRICK_SOFT_REQUIRED_CPUS") {
        assert_eq!(
            expected,
            required.parse::<usize>().expect("required CPUs"),
            "the soft carrier clamped the exposed CPUs"
        );
    }
    assert_eq!(
        carrier
            .carrier_capabilities()
            .expect("stamp")
            .cpu_count()
            .get()
            .get() as usize,
        expected
    );
    assert_eq!(Cpl0BootCarrier::cpu_count(&carrier), expected);
    assert!(
        Cpl0BootCarrier::run_cpu(&mut carrier, expected).is_err(),
        "a CPU past the topology must be refused without entering a soft CPU"
    );
    // The neutral handoff runs every non-boot CPU to READY on its own slot.
    let parts = carrier.into_worker_parts().expect("worker handoff");
    assert_eq!(parts.cpu_count(), expected);
    let (_, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    assert_eq!(factory.capture_physical_state().vcpus.len(), expected);
}

/// #3680: the soft x86 carrier builds one soft core per CPU the shared
/// topology selects, so three, four and eight CPUs boot and every peer
/// reports READY on its own slot. Before, the soft carrier held two cores and
/// clamped the topology to two.
#[test]
fn soft_x86_production_boot_reaches_three_four_and_eight_cpus() {
    for cpus in ["3", "4", "8"] {
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .arg("--exact")
            .arg("soft_x86_production_boot_uses_topology_count")
            .env("CARRICK_EXPOSED_CPUS", cpus)
            .env("CARRICK_SOFT_REQUIRED_CPUS", cpus)
            .output()
            .expect("multi-CPU production boot subprocess");
        assert!(
            output.status.success(),
            "cpus={cpus}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "cpus={cpus}: the boot witness did not run"
        );
    }
}

#[test]
fn soft_x86_one_cpu_worker_handoff() {
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .arg("--exact")
        .arg("soft_x86_production_boot_uses_topology_count")
        .env("CARRICK_EXPOSED_CPUS", "1")
        .output()
        .expect("one CPU production boot subprocess");
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn two_views_one_host_write_retranslates_both() {
    let program = [0xb8, 7, 0, 0, 0, 0xe7, 0x80, 0xeb, 0xf7];
    let mut carrier = SoftCarrier::boot(
        inventory(),
        SoftBootImage {
            elf: FIXTURE,
            programs: [&program, EXIT_SEVEN],
            initial_extent_bytes: None,
            fixture_image: true,
            ipc: None,
        },
        FIXTURE_MAX_BLOCKS,
    )
    .expect("soft fixture boot");
    for cpu in [0, 1] {
        carrier
            .enter_kernel(
                cpu,
                KernelEntry {
                    rip: USER_CODE,
                    rdi: 0,
                    rsp: 0,
                    gs_base: 0,
                },
            )
            .expect("enter fixture code at CPL0");
        let exit = carrier.run_cpu(cpu).expect("cpu exit");
        assert!(
            matches!(&exit, VcpuExit::IoOut { port: 0x80, data } if data.as_slice() == 7u32.to_le_bytes()),
            "cpu {cpu} expected 7"
        );
    }
    carrier
        .custody_mut()
        .memory_mut()
        .write(FrameGpa::new(USER_CODE + 1), &[9])
        .expect("stopped physical write");
    for cpu in [0, 1] {
        let exit = carrier.run_cpu(cpu).expect("cpu exit after write");
        assert!(
            matches!(&exit, VcpuExit::IoOut { port: 0x80, data } if data.as_slice() == 9u32.to_le_bytes()),
            "cpu {cpu} expected 9 after host write"
        );
    }
}

/// #3703 through the production block loop, `SoftRunner::run`, on both of a
/// carrier's soft vCPUs. Each vCPU runs 40 plain jump blocks and then `RDTSC`
/// inside one chained launch. The counter's floor step is 2^40 ticks a block,
/// so every value read is the block floor's alone:
///
/// - a read includes the blocks its own chain retired before it;
/// - a read on one vCPU includes every block the other retired before it
///   stopped, and is never below the other's last read.
#[test]
fn soft_runner_counter_reads_include_chained_and_sibling_blocks() {
    const SPIN: u64 = 40;
    const TICKS: u64 = 1 << 40;
    let mut program = Vec::new();
    for _ in 0..SPIN {
        program.extend_from_slice(&[0xeb, 0x00]); // jmp +0: one block
    }
    // rdtsc; out 0x80, eax; mov eax, edx; out 0x80, eax
    program.extend_from_slice(&[0x0f, 0x31, 0xe7, 0x80, 0x89, 0xd0, 0xe7, 0x80]);
    let back = -(i32::try_from(program.len()).unwrap() + 5);
    program.push(0xe9); // jmp top
    program.extend_from_slice(&back.to_le_bytes());

    let mut carrier = SoftCarrier::boot(
        inventory(),
        SoftBootImage {
            elf: FIXTURE,
            programs: [&program, EXIT_SEVEN],
            initial_extent_bytes: None,
            fixture_image: true,
            ipc: None,
        },
        FIXTURE_MAX_BLOCKS,
    )
    .expect("soft fixture boot");
    carrier.set_execution_clock(
        std::num::NonZeroU64::new(TICKS).unwrap(),
        FIXTURE_MAX_BLOCKS,
    );
    for cpu in [0, 1] {
        carrier
            .enter_kernel(
                cpu,
                KernelEntry {
                    rip: USER_CODE,
                    rdi: 0,
                    rsp: 0,
                    gs_base: 0,
                },
            )
            .expect("enter fixture code at CPL0");
    }
    let read = |carrier: &mut SoftCarrier, cpu: usize| -> u64 {
        let mut halves = [0u64; 2];
        for half in &mut halves {
            match carrier.run_cpu(cpu).expect("cpu exit") {
                VcpuExit::IoOut { port: 0x80, data } => {
                    *half = u64::from(u32::from_le_bytes(
                        data.as_slice().try_into().expect("a 32-bit out"),
                    ));
                }
                _ => panic!("cpu {cpu}: an exit other than the 32-bit out on port 0x80"),
            }
        }
        let value = (halves[1] << 32) | halves[0];
        assert_eq!(value % TICKS, 0, "cpu {cpu} read host time, not the floor");
        value
    };

    let first = read(&mut carrier, 0);
    assert!(
        first >= SPIN * TICKS,
        "cpu 0 read {first:#x}: the read misses the {SPIN} blocks its own chain retired"
    );
    let trace = carrier.trace();
    assert!(
        trace.blocks > SPIN && trace.launches * 8 <= trace.blocks,
        "cpu 0 did not run chained: {} blocks in {} launches",
        trace.blocks,
        trace.launches
    );
    // Between two reads the reading vCPU retires its own 40 jumps, and the
    // other retired at least the block after its read before it stopped.
    let mut last = first;
    for (round, cpu) in [(1, 1usize), (2, 0), (3, 1), (4, 0)] {
        let now = read(&mut carrier, cpu);
        assert!(
            now >= last + (SPIN + 1) * TICKS,
            "round {round}: cpu {cpu} read {now:#x} after its sibling read {last:#x}: \
             the read misses blocks the sibling or its own chain retired"
        );
        last = now;
    }
}

#[test]
fn per_seat_apic_id_and_per_seat_kick() {
    if run_with_two_exposed_cpus("per_seat_apic_id_and_per_seat_kick") {
        return;
    }
    let apic0 = (soft_cpuid_for(0).cpuid(1, 0).ebx >> 24) & 0xff;
    let apic1 = (soft_cpuid_for(1).cpuid(1, 0).ebx >> 24) & 0xff;
    assert_eq!(apic0, 0);
    assert_eq!(apic1, 1);

    // Guest parks slot 0 in SYS_nanosleep(5s) inside the zone.
    let park_code: &[u8] = &[
        0x48, 0x83, 0xec, 0x10, // sub rsp, 16
        0x48, 0xc7, 0x04, 0x24, 5, 0, 0, 0, // mov qword [rsp], 5 (tv_sec)
        0x48, 0xc7, 0x44, 0x24, 0x08, 0, 0, 0, 0, // mov qword [rsp+8], 0 (tv_nsec)
        0x48, 0x89, 0xe7, // mov rdi, rsp
        0x31, 0xf6, // xor esi, esi
        0xb8, 35, 0, 0, 0, // mov eax, 35 (nanosleep)
        0x0f, 0x05, // syscall
        0x31, 0xff, // xor edi, edi
        0xb8, 231, 0, 0, 0, // mov eax, 231 (exit_group)
        0x0f, 0x05, // syscall
        0x0f, 0x0b, // ud2
    ];
    let dispatcher = SyscallDispatcher::default();
    let root = dispatcher.capture_one_task_context().expect("issued root");
    let carrier = boot_initial_mm(&static_elf(park_code), &dispatcher, &root).expect("initial MM");
    assert_eq!(carrier.cpu_count(), 2);

    let (root_state, factory) = carrier
        .into_worker_parts()
        .expect("worker hand-off")
        .into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let mut slot0 = factory.claim(0).expect("slot 0 lease");
    let task = root_state.binding().task();
    slot0.cpu_mut().load(root_state).expect("load root");
    let mut slot1 = factory.claim(1).expect("slot 1 lease");
    let kick0 = SoftKick::default();
    let kick1 = SoftKick::default();
    let armed0 = slot0
        .arm_loaded_kick(task, &kick0)
        .expect("arm slot 0 kick");
    let armed1 = slot1.arm_idle_kick(&kick1).expect("arm slot 1 kick");

    let slot0_exited = Arc::new(AtomicBool::new(false));
    let slot0_exited_bg = Arc::clone(&slot0_exited);
    let h0 = std::thread::spawn(move || {
        let res = slot0.cpu_mut().run_loaded(task, &armed0);
        drop(armed0);
        slot0_exited_bg.store(true, Ordering::Release);
        res
    });
    let h1 = std::thread::spawn(move || {
        let r = slot1.run_idle_peer(&armed1);
        if let Ok(CarrierRunExit::FaultDoorbellWord(w)) = r {
            let rec = slot1
                .capture_fault_record(carrick_x86_cpl0_host::carrier_cpu::StoppedSeat::IdlePeer, w);
            panic!("slot1 fault: {rec:?}");
        }
        r
    });

    assert!(
        kick1.wait_until_parked(Duration::from_secs(5)),
        "slot 1 did not park in HLT"
    );
    kick1.kick();
    let exit1 = h1.join().expect("slot 1 thread");
    assert!(
        matches!(exit1, Ok(CarrierRunExit::Kick)),
        "expected slot 1 kick exit"
    );
    std::thread::sleep(Duration::from_millis(20));
    assert!(
        !slot0_exited.load(Ordering::Acquire),
        "kicking slot 1 must not wake slot 0"
    );

    kick0.kick();
    let exit0 = h0.join().expect("slot 0 thread").expect("slot 0 run");
    assert!(
        matches!(exit0.exit, CarrierRunExit::Kick),
        "expected slot 0 kick exit, got {:?}",
        exit0.exit
    );
}

fn boot_initial_mm(
    elf: &[u8],
    dispatcher: &SyscallDispatcher,
    root: &KernelContext,
) -> Result<SoftCarrier, String> {
    let program = carrick_mem::elf::ElfProgram::load(elf, 62, &|_| None)
        .map_err(|error| format!("setup: user ELF {error:?}"))?;
    let image = carrick_mem::x86_initial_image::prepare_x86_elf(&program)
        .map_err(|error| format!("setup: user ELF image {error:?}"))?;
    let extent = initial_extent_bytes_for(&image, &[], &[]).map_err(|error| error.to_string())?;
    let ipc = carrick_kernel::kernel::continuation::ipc::host_window_backing(dispatcher);
    let mut carrier = SoftCarrier::boot(
        inventory(),
        SoftBootImage {
            elf: PRODUCTION,
            programs: [&[], &[]],
            initial_extent_bytes: Some(extent),
            fixture_image: false,
            ipc,
        },
        MAX_BLOCKS,
    )
    .map_err(|error| format!("setup: {error}"))?;
    bind_issued_root(&mut carrier, root).map_err(|error| format!("setup: {error}"))?;
    load_guest_mm(
        &mut carrier,
        &image,
        &[],
        &[],
        InitialReservationLimits::UNLIMITED,
    )
    .map_err(|error| format!("initial-MM admission: {error}"))?;
    Ok(carrier)
}

/// #4167: the ring defers a wake it cannot place on a running CPU to the
/// carrier's completion chain and rings only the waker's host-work
/// doorbell. Every fixture run here serves that doorbell through
/// `settle_host_work_boundary`, which settles the chain only through the
/// carrier zone bound to the kernel's IPC authority, as the production
/// runtime binds it. A harness that skips the binding consumes the doorbell
/// and leaves the waiter `Transferring` while both vCPUs halt: the SIMD
/// boundary fixture's main thread waited on `threads_done` for a worker
/// stranded there until the CI job limit.
///
/// This drives that deferral on the carrier this file's runs boot: a waiter
/// parked on a pipe's readable lane, allowed on CPU 1 only, is woken by the
/// ring on CPU 0 while no executor drives CPU 1. The same boundary the
/// fixture loops serve must take it off the chain.
#[test]
fn work_boundary_settles_the_soft_carrier_completion_chain() {
    use carrick_sched_core::object_wait::{OperationToken, OwnedObjectWakeEffects};
    use carrick_sched_core::{
        Claim, OwedPasses, ParkedContextWords, ShortLockSpin, SlotId, ThreadIdentity, WakeEffects,
    };
    const MM: u64 = 0x4167;
    let dispatcher = SyscallDispatcher::default();
    let root = dispatcher.capture_one_task_context().expect("issued root");
    let carrier =
        boot_initial_mm(&static_elf(EXIT_SEVEN), &dispatcher, &root).expect("initial MM");
    if Cpl0BootCarrier::cpu_count(&carrier) < 2 {
        return;
    }
    let wake = carrier
        .custody()
        .carrier_zone_wake()
        .expect("carrier zone wake domain");
    let zone = wake.zone();
    let kernel = root.kernel();
    let object = kernel
        .ipc()
        .expect("kernel IPC owner")
        .create_pipe(65536)
        .expect("pipe");
    let key = carrick_el1_abi::ipc::object_wait_key(
        object,
        carrick_el1_abi::ipc::pipe::WaitFor::Readable,
    )
    .expect("lane key");
    let discard = |owned: OwnedObjectWakeEffects<'_, ParkedContextWords>| {
        let _ = owned.into_parts();
    };
    zone.bind_object_wait(key, &ShortLockSpin, &discard)
        .expect("ring binds the lane");
    let record = zone
        .alloc_record(ThreadIdentity {
            tid: 4167,
            serial: 4167,
            mm: MM,
            file_table: 4167,
            generation: 1,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1 << 1,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .expect("record");
    assert!(zone.mark_native_owned(record));
    {
        let queue = zone
            .object_wait(key, &ShortLockSpin, &discard)
            .expect("lane");
        queue
            .park(
                queue.snapshot(),
                record,
                OperationToken::new(4167, 1).expect("token"),
            )
            .expect("park");
    }
    // The waker is the ring on CPU 0, running another address space; the
    // waiter may run only on CPU 1, which no executor drives.
    let here = SlotId::new(0);
    zone.drive(here, 1, &OwedPasses::new());
    zone.publish_slot(here, MM + 1, Some(0), 1, &OwedPasses::new());
    zone.enter_guest(here);
    let chained = std::cell::Cell::new(false);
    let completion = |owned: OwnedObjectWakeEffects<'_, ParkedContextWords>| {
        let (_, _, deferred) = owned.defer_handbacks();
        chained.set(chained.get() || deferred);
    };
    let mut effects = WakeEffects::default();
    {
        let queue = zone
            .object_wait(key, &ShortLockSpin, &completion)
            .expect("lane");
        queue.notify_object(here, &mut effects).expect("notify");
    }
    assert!(
        effects.owes_host_boundary() || chained.get(),
        "the wake owes the host boundary: {effects:?}"
    );
    assert!(
        matches!(zone.record(record).claim(), Claim::Transferring { .. }),
        "deferred to the completion chain: {:?}",
        zone.record(record).claim()
    );
    // The boundary every fixture loop here runs for a consumed doorbell.
    carrick_kernel::el1_delegation::settle_host_work_boundary(kernel, true, None);
    assert!(
        matches!(zone.record(record).claim(), Claim::Held { .. }),
        "the host boundary left the deferred waiter {:?}",
        zone.record(record).claim()
    );
}

#[test]
fn two_threads_execute_in_parallel_on_soft_x86() {
    if run_with_two_exposed_cpus("two_threads_execute_in_parallel_on_soft_x86") {
        return;
    }
    let run = run_production_c_fixture_diag("tests/fixtures/soft_two_threads.c", &["-nostdlib"]);
    assert_eq!(run.exit_code, Some(7), "{}", run.summary());
    assert_eq!(run.stdout, b"ok", "{}", run.summary());
    let mut apic_mask = 0u32;
    for entry in &run.first_user_blocks {
        apic_mask |= 1u32 << entry.apic_id();
    }
    assert_eq!(
        apic_mask,
        0b11,
        "both vCPUs must run at least one thread's first user block; {}",
        run.summary()
    );
}

/// Negative witness (#3746): with only one exposed soft vCPU, the rendezvous
/// in `soft_two_threads.c` still terminates via timer preemption and exits 93
/// (`apic_mask == 1 != 3`), and the first-user-block diagnostic reports both
/// threads on vCPU 0.
#[test]
fn two_threads_on_one_exposed_cpu_fail_with_single_apic_and_one_vcpu() {
    if run_with_exposed_cpus(
        "two_threads_on_one_exposed_cpu_fail_with_single_apic_and_one_vcpu",
        "1",
    ) {
        return;
    }
    let run = run_production_c_fixture_diag("tests/fixtures/soft_two_threads.c", &["-nostdlib"]);
    assert_eq!(run.exit_code, Some(93), "{}", run.summary());
    assert!(
        run.first_user_blocks.len() >= 2,
        "expected both parent and child user stacks recorded; {}",
        run.summary()
    );
    assert!(
        run.first_user_blocks
            .iter()
            .all(|entry| entry.apic_id() == 0),
        "single-CPU run must record every thread's first user block on vCPU 0; {}",
        run.summary()
    );
}

/// Two live threads on two soft vCPUs read `CLOCK_MONOTONIC` in a loop through
/// chained code (`> CHAIN_QUANTUM` blocks per turn) and cross-check
/// happens-before order via a shared sequence counter (#3644 P0-2, Director
/// Ruling 2). Neither per-CPU nor cross-CPU time may regress.
#[test]
fn two_threads_observe_monotonic_clock_through_chained_code() {
    if run_with_two_exposed_cpus("two_threads_observe_monotonic_clock_through_chained_code") {
        return;
    }
    let (exit_code, stdout) =
        run_production_c_fixture("tests/fixtures/soft_two_threads_monotonic_clock.c");
    assert_eq!(exit_code, Some(7));
    assert_eq!(stdout, b"ok");
}

/// #3703 on the production worker path with both vCPUs live: two guest
/// threads, each on its own soft vCPU and host thread through
/// `SoftRunner::run`, take strict turns reading `RDTSC`. The turn passes in a
/// few blocks, so the sibling of every reader is mid-chain with blocks it has
/// not published. The carrier's counter steps 2^20 ticks a block, far ahead
/// of host time, so the reads are the block floor's (the guest exits 90
/// unless at least half are). No read may be below the sibling's earlier
/// read (exit 98) or the thread's own (exit 97).
#[test]
fn two_live_vcpus_never_read_the_counter_below_a_siblings_earlier_read() {
    if run_with_two_exposed_cpus(
        "two_live_vcpus_never_read_the_counter_below_a_siblings_earlier_read",
    ) {
        return;
    }
    // Must match FLOOR_TICKS in the fixture.
    const FLOOR_TICKS: u64 = 1 << 20;
    let (exit_code, stdout) = run_production_c_fixture_on(
        "tests/fixtures/soft_two_threads_counter_turns.c",
        &["-nostdlib"],
        std::num::NonZeroU64::new(FLOOR_TICKS),
    );
    assert_eq!(
        exit_code,
        Some(7),
        "98: a read below the sibling's earlier read; 97: below the thread's own; \
         90: host time, not the block floor, decided most reads"
    );
    assert_eq!(stdout, b"ok");
}

/// #3955 / #2547 (L5c): two live soft x86 vCPUs agree on
/// `clock_gettime(CLOCK_MONOTONIC)` when the carrier's block floor outruns
/// host time (`FLOOR_TICKS = 1 << 20`, matching `RDTSC` above). Thread 0 burns
/// more than `CHAIN_QUANTUM` blocks per turn while thread 1 reads `CLOCK_MONOTONIC`
/// immediately upon handoff. A cross-vCPU step back fails with exit 98, and
/// the same samples must land on the floor's step boundaries at least half
/// the time.
#[test]
fn two_soft_vcpus_agree_on_clock_monotonic_under_block_floor() {
    if run_with_two_exposed_cpus("two_soft_vcpus_agree_on_clock_monotonic_under_block_floor") {
        return;
    }
    const FLOOR_TICKS: u64 = 1 << 20;
    let floor_ns = FLOOR_TICKS * 1_000_000_000 / carrick_vmm_soft::carrier::SOFT_TSC_HZ;
    let (exit_code, stdout) = run_production_c_fixture_on(
        "../carrick-cli/tests/fixtures/x86_clock_monotonic_two_vcpus.c",
        &[
            "-nostdlib",
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
            "-DREQUIRE_VCPU_01=1",
            &format!("-DBLOCK_FLOOR_NS={floor_ns}ul"),
        ],
        std::num::NonZeroU64::new(FLOOR_TICKS),
    );
    assert_eq!(
        exit_code,
        Some(7),
        "98: cross-vCPU CLOCK_MONOTONIC step back (independent clocks); \
         97: per-CPU step back; 93: did not run on both vCPU 0 and vCPU 1; \
         90: block floor did not drive CLOCK_MONOTONIC"
    );
    assert_eq!(stdout, b"clock=ok\n");
}

#[test]
fn peer_code_write_invalidates_cached_instruction_and_executes_new_bytes() {
    if run_with_two_exposed_cpus(
        "peer_code_write_invalidates_cached_instruction_and_executes_new_bytes",
    ) {
        return;
    }
    let run = run_production_c_fixture_diag("tests/fixtures/soft_code_gen_race.c", &["-nostdlib"]);
    assert_eq!(run.exit_code, Some(7), "{}", run.summary());
    assert_eq!(run.stdout, b"ok", "{}", run.summary());
    let mut apic_mask = 0u32;
    for entry in &run.first_user_blocks {
        apic_mask |= 1u32 << entry.apic_id();
    }
    assert_eq!(
        apic_mask,
        0b11,
        "both vCPUs must run at least one thread's first user block; {}",
        run.summary()
    );
}

/// A COW break moves the writer's VA to a new frame without any code write
/// on the old one: the cached translation is refused only by the TLB
/// re-authentication at block entry, on both live CPUs, while the forked
/// child keeps running the old frame's bytes.
#[test]
fn cow_break_of_an_executed_page_retranslates_on_two_live_cpus() {
    let (exit_code, stdout) = run_production_c_fixture("tests/fixtures/soft_cow_break_two_cpus.c");
    assert_eq!(exit_code, Some(7));
    assert_eq!(stdout, b"ok");
}

/// #3863: links between blocks inside translated code do not survive a
/// concurrent `munmap`/`mmap` of the page they lead to. One thread spins in
/// generated code (a self-loop that runs chained inside translated code) on
/// its own vCPU while the other replaces the page that loop jumps to, 16
/// times; every visit after a replacement must run the new page's code. See
/// the fixture for the protocol.
#[test]
fn chained_blocks_are_unlinked_under_a_concurrent_munmap_and_mmap() {
    if run_with_two_exposed_cpus("chained_blocks_are_unlinked_under_a_concurrent_munmap_and_mmap") {
        return;
    }
    let run = run_production_c_fixture_diag("tests/fixtures/soft_chain_remap.c", &["-nostdlib"]);
    assert_eq!(
        run.exit_code,
        Some(7),
        "93: a visit ran the replaced page's old code; {}",
        run.summary()
    );
    assert_eq!(run.stdout, b"ok", "{}", run.summary());
}

/// Guest XMM and MXCSR state set in SIMD blocks survives integer-only blocks
/// and is what each boundary that reads the soft CPU's context image sees.
/// `only` runs one boundary alone, so each is its own witness; the
/// fixture's exit code names the check that lost the state.
fn run_simd_boundary(only: u8) {
    let only = format!("-DONLY={only}");
    let (exit_code, stdout) = run_production_c_fixture_with(
        "tests/fixtures/soft_simd_boundaries.c",
        &["-nostdlib", "-mno-sse", "-mno-mmx", "-mno-80387", &only],
    );
    assert_eq!(exit_code, Some(7));
    assert_eq!(stdout, b"ok");
}

/// The FXSAVE and XSAVE instructions store the state the last SIMD block left.
#[test]
fn guest_simd_state_reaches_the_fxsave_and_xsave_images() {
    run_simd_boundary(1);
}

/// A signal frame carries it, and sigreturn loads the frame's image back.
#[test]
fn guest_simd_state_crosses_signal_delivery_and_sigreturn() {
    run_simd_boundary(2);
}

/// A forked child inherits it; parent and child then diverge.
#[test]
fn guest_simd_state_crosses_fork() {
    run_simd_boundary(3);
}

/// Three threads with distinct state keep it while switching on two CPUs.
#[test]
fn guest_simd_state_crosses_thread_switches() {
    run_simd_boundary(4);
}

/// All four boundaries in one process, each inheriting the state the
/// previous one left.
#[test]
fn guest_simd_state_crosses_every_boundary_in_one_process() {
    run_simd_boundary(0);
}

/// Ends the peer vCPU's loop when dropped: sets `done`, then kicks the peer
/// out of `run_idle_peer`. Dropping it on unwind is the point.
struct ReleasePeer<'a> {
    done: &'a AtomicBool,
    kick: &'a SoftKick,
}

impl Drop for ReleasePeer<'_> {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        self.kick.kick();
    }
}

struct ZoneSchedSummary {
    parks: u64,
    wakes: u64,
    switches: u64,
    steals: u64,
    misplaced: u64,
}

struct FixtureRun {
    exit_code: Option<i32>,
    stdout: Vec<u8>,
    first_user_blocks: Vec<FirstUserBlock>,
    cpu_blocks: [u64; 2],
    cpu_irqs: [u64; 2],
    zone: ZoneSchedSummary,
}

impl FixtureRun {
    fn summary(&self) -> String {
        format!(
            "exit={:?} cpu0(blocks={}, irqs={}) cpu1(blocks={}, irqs={}) \
             zone(parks={}, wakes={}, switches={}, steals={}, misplaced={}) \
             first_user_blocks={:?}",
            self.exit_code,
            self.cpu_blocks[0],
            self.cpu_irqs[0],
            self.cpu_blocks[1],
            self.cpu_irqs[1],
            self.zone.parks,
            self.zone.wakes,
            self.zone.switches,
            self.zone.steals,
            self.zone.misplaced,
            self.first_user_blocks,
        )
    }
}

fn run_production_c_fixture(rel_source: &str) -> (Option<i32>, Vec<u8>) {
    run_production_c_fixture_with(rel_source, &["-nostdlib"])
}

fn run_production_c_fixture_with(rel_source: &str, flags: &[&str]) -> (Option<i32>, Vec<u8>) {
    run_production_c_fixture_on(rel_source, flags, None)
}

/// `floor_ticks` moves the carrier's vCPUs to a counter with that block floor
/// before the worker hand-off.
fn run_production_c_fixture_on(
    rel_source: &str,
    flags: &[&str],
    floor_ticks: Option<std::num::NonZeroU64>,
) -> (Option<i32>, Vec<u8>) {
    let run = run_production_c_fixture_diag_on(rel_source, flags, floor_ticks);
    (run.exit_code, run.stdout)
}

fn run_production_c_fixture_diag(rel_source: &str, flags: &[&str]) -> FixtureRun {
    run_production_c_fixture_diag_on(rel_source, flags, None)
}

fn run_production_c_fixture_diag_on(
    rel_source: &str,
    flags: &[&str],
    floor_ticks: Option<std::num::NonZeroU64>,
) -> FixtureRun {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel_source);
    // The flags are part of the name: tests of one source run in parallel.
    let output = std::path::Path::new(env!("OUT_DIR")).join(format!(
        "soft-fixture-{}-{}{}",
        std::process::id(),
        rel_source.replace("/", "_"),
        flags.concat().replace('=', "_")
    ));
    x86_process_entry::compile_static_fixture(&source, &output, flags);
    let elf = std::fs::read(&output).expect("read compiled threads fixture");
    std::fs::remove_file(&output).expect("remove compiled threads fixture");

    let mut dispatcher = SyscallDispatcher::default();
    let reporter = carrick_kernel::compat::CompatReporter::default();
    let root = dispatcher.capture_one_task_context().expect("issued root");
    let mut carrier = boot_initial_mm(&elf, &dispatcher, &root).expect("initial MM");
    if let Some(ticks) = floor_ticks {
        carrier.set_execution_clock(ticks, MAX_BLOCKS);
    }
    let ram = Arc::clone(carrier.custody().ram());
    let first_block_log = carrier.record_first_user_blocks();
    let cpu_count = Cpl0BootCarrier::cpu_count(&carrier);
    let parts = carrier.into_worker_parts().expect("worker hand-off");
    let (root_state, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let factory = Arc::new(factory);

    let done = Arc::new(AtomicBool::new(false));
    let peer_kick = SoftKick::default();
    let mut exit_code = None;
    std::thread::scope(|scope| {
        let peer_handle = if cpu_count > 1 {
            let mut peer = factory.claim(1).expect("peer CPU claim");
            let peer_armed = peer.arm_idle_kick(&peer_kick).expect("arm peer kick");
            let done_peer = Arc::clone(&done);
            let factory_peer = Arc::clone(&factory);
            let kernel_peer = root.kernel();
            Some(scope.spawn(move || -> Result<(), String> {
                while !done_peer.load(Ordering::Acquire) {
                    match peer
                        .run_idle_peer(&peer_armed)
                        .map_err(|error| format!("peer run: {error}"))?
                    {
                        CarrierRunExit::Kick => continue,
                        exit @ CarrierRunExit::PhysicalDoorbell { .. } => {
                            let _ = peer
                                .service_doorbell_with_host_file(
                                    carrick_x86_cpl0_host::carrier_cpu::StoppedSeat::IdlePeer,
                                    &exit,
                                    |served, doorbell| {
                                        carrick_kernel::el1_delegation::settle_host_work_boundary(
                                            kernel_peer,
                                            served,
                                            doorbell,
                                        );
                                    },
                                    &mut |_, _| Err(carrick_hal::fork_stock::NativeHostFileRefused),
                                    &mut |_, _| Err(carrick_abi::LINUX_ENOSYS),
                                )
                                .map_err(|error| format!("peer doorbell: {error}"))?;
                            publish_worker_backings(&factory_peer)
                                .map_err(|error| format!("peer slot publication: {error}"))?;
                        }
                        other => return Err(format!("unexpected peer exit {other:?}")),
                    }
                }
                Ok(())
            }))
        } else {
            None
        };

        // From here the root side owns the peer's release on every exit,
        // unwinding included: a root failure must fail the test, not leave
        // the scope joining an idle peer nobody kicks (#3810).
        let release_peer = ReleasePeer {
            done: &done,
            kick: &peer_kick,
        };
        let mut lease = factory.claim(0).expect("root CPU claim");
        let task = root_state.binding().task();
        lease.cpu_mut().load(root_state).expect("root load");
        let host_fds = BoundHostFds::from_stdio([0, 1, 2].map(|fd| {
            dispatcher
                .stdio_readiness(fd)
                .map(|readiness| match readiness {
                    StdioReadiness::AlwaysWritable => StdioBinding::AlwaysWritable,
                    StdioReadiness::Host(fd) => StdioBinding::Host(fd),
                })
        }))
        .expect("stdio readiness");

        for _ in 0..MAX_EXITS {
            let stopped = lease.fixture_run_loaded(task).expect("root run");
            match stopped.exit {
                CarrierRunExit::SyscallTrap => {
                    let (value, token) = lease
                        .capture_forward(task, |venue, frame| {
                            let now = Instant::now();
                            match ReadinessCrossing::decode(frame, || now).map_err(|e| {
                                carrick_x86_cpl0_host::cpl0_boot::fail(e.to_string())
                            })? {
                                ReadinessCrossing::Other => {}
                                ReadinessCrossing::Refused(errno) => {
                                    return Ok((frame.rax, errno.guest_retval()));
                                }
                                ReadinessCrossing::Request(request) => {
                                    return match sample_host_readiness(venue, &request, &host_fds)
                                        .map_err(|e| {
                                        carrick_x86_cpl0_host::cpl0_boot::fail(e.to_string())
                                    })? {
                                        HostReadinessStep::Ready(value) => Ok((frame.rax, value)),
                                        HostReadinessStep::Wait(_) => match request.wait(now) {
                                            ReadinessWait::Expired => Ok((frame.rax, 0)),
                                            ReadinessWait::Until(t) => {
                                                Err(carrick_x86_cpl0_host::cpl0_boot::fail(
                                                    format!("unserved host readiness wait {t:?}"),
                                                ))
                                            }
                                        },
                                    };
                                }
                            }
                            if frame.rax == carrick_el1_abi::HostObjectWriteCrossing::NUMBER
                                && frame.rcx == carrick_el1_abi::HostObjectWriteCrossing::FRAME_TAG
                            {
                                let object = carrick_el1_abi::HostObjectBinding::from_encoded(
                                    frame.rdi as u32,
                                )
                                .and_then(carrick_el1_abi::HostObjectBinding::stdio_fd)
                                .filter(|fd| *fd == 1 || *fd == 2)
                                .ok_or_else(|| {
                                    carrick_x86_cpl0_host::cpl0_boot::fail(format!(
                                        "unserved host object write {:#x}",
                                        frame.rdi
                                    ))
                                })?;
                                let bytes = venue
                                    .read_bytes_prefix(frame.rsi, frame.rdx as usize)
                                    .map_err(|error| {
                                        carrick_x86_cpl0_host::cpl0_boot::fail(error.to_string())
                                    })?;
                                return Ok((
                                    frame.rax,
                                    dispatcher.forward_stdio_bytes(object, &bytes),
                                ));
                            }
                            let syscall = carrick_guest_mem::X8664SyscallFrame {
                                rax: frame.rax,
                                rdi: frame.rdi,
                                rsi: frame.rsi,
                                rdx: frame.rdx,
                                r10: frame.r10,
                                r8: frame.r8,
                                r9: frame.r9,
                            };
                            let SyscallNorm::Plain(raw) =
                                X8664GuestArch::normalize_syscall(&syscall)
                            else {
                                return Err(carrick_x86_cpl0_host::cpl0_boot::fail(
                                    "unserved arch_prctl forward".to_owned(),
                                ));
                            };
                            let request = carrick_kernel::dispatch::SyscallRequest::from_raw(raw)
                                .with_current_guest_sp(Some(frame.rsp));
                            let outcome = dispatcher
                                .dispatch(&root, request, venue, &reporter)
                                .map_err(|error| {
                                    carrick_x86_cpl0_host::cpl0_boot::fail(error.to_string())
                                })?;
                            Ok(match outcome {
                                DispatchOutcome::Returned { value } => (frame.rax, value),
                                DispatchOutcome::Errno { errno } => {
                                    (frame.rax, errno.guest_retval())
                                }
                                other => {
                                    return Err(carrick_x86_cpl0_host::cpl0_boot::fail(format!(
                                        "unserved forward outcome {other:?}"
                                    )));
                                }
                            })
                        })
                        .expect("forward capture");
                    lease
                        .complete_forward(task, token, value.1)
                        .expect("forward completion");
                }
                CarrierRunExit::PhysicalDoorbell { .. } => {
                    let kernel = root.kernel();
                    let status = lease
                        .service_doorbell_with_host_file(
                            carrick_x86_cpl0_host::carrier_cpu::StoppedSeat::Loaded(task),
                            &stopped.exit,
                            |served, doorbell| {
                                carrick_kernel::el1_delegation::settle_host_work_boundary(
                                    kernel, served, doorbell,
                                );
                            },
                            &mut |caller, record| {
                                dispatcher
                                    .serve_native_host_file_for(
                                        record,
                                        caller.executable,
                                        caller.birth.record,
                                    )
                                    .map(|reply| reply.into_reply())
                                    .map_err(|_| carrick_hal::fork_stock::NativeHostFileRefused)
                            },
                            &mut |_, _| Err(carrick_abi::LINUX_ENOSYS),
                        )
                        .expect("doorbell");
                    match status {
                        None => publish_worker_backings(&factory).expect("slot publication"),
                        Some(PhysicalProcessExit::Exited(status)) => {
                            exit_code = Some(status.code() as i32);
                            break;
                        }
                        Some(PhysicalProcessExit::RunFailed(cause)) => {
                            panic!("run failed {cause}");
                        }
                    }
                }
                CarrierRunExit::Kick => {}
                other => panic!("unexpected root exit {other:?}"),
            }
        }
        drop(release_peer);
        if let Some(peer_handle) = peer_handle {
            peer_handle.join().expect("peer thread").expect("peer ok");
        }
    });
    let zone = {
        use carrick_sched_core::{ParkedContextWords, ZoneTables};
        use carrick_x86_cpl0_host::cpl0_boot::PRODUCTION_METADATA_GPA;
        type SoftCpl0Zone = ZoneTables<ParkedContextWords>;
        let zone_bytes = std::mem::size_of::<SoftCpl0Zone>();
        let zone_pages = zone_bytes.next_multiple_of(4096);
        let (_, _, window_len) = ram
            .slot_windows()
            .into_iter()
            .find(|(base, _, _)| *base == PRODUCTION_METADATA_GPA)
            .expect("production metadata window");
        let zone_gpa = PRODUCTION_METADATA_GPA + (window_len - zone_pages) as u64;
        let zone_ptr = ram
            .host_ptr(zone_gpa, zone_bytes)
            .expect("production CPL0 zone backing")
            .cast::<SoftCpl0Zone>();
        // SAFETY: `ram` retains the boot-initialized zone and both vCPU threads
        // have joined before reading these atomic counters.
        let zone = unsafe { &*zone_ptr };
        let c = &zone.counters;
        ZoneSchedSummary {
            parks: c.el1_parks.load(Ordering::Acquire),
            wakes: c.el1_wakes.load(Ordering::Acquire),
            switches: c.el1_switches.load(Ordering::Acquire),
            steals: c.el1_steals.load(Ordering::Acquire),
            misplaced: c.el1_misplaced.load(Ordering::Acquire),
        }
    };
    let run = FixtureRun {
        exit_code,
        stdout: dispatcher.stdout().to_vec(),
        first_user_blocks: first_block_log.snapshot(),
        cpu_blocks: [first_block_log.cpu_blocks(0), first_block_log.cpu_blocks(1)],
        cpu_irqs: [first_block_log.cpu_irqs(0), first_block_log.cpu_irqs(1)],
        zone,
    };
    if std::env::var_os("CARRICK_SOFT_SIBLING_DIAG").is_some() {
        eprintln!("[soft_siblings diag] {}", run.summary());
    }
    run
}

/// S3a (#3592) `carrick_hal::CarrierCpu` contract, soft x86: a kick delivered
/// after `arm_run_kick` returns makes the next guest entry return `Kick`
/// before any guest instruction retires. Same production custody path as the
/// KVM twin, `cpl0_initial_mm.rs::kvm_x86_armed_kick_before_entry_retires_nothing`.
/// The guest's first instruction is `exit_group`, so any retired instruction
/// would end in a non-kick exit or a moved image.
#[test]
fn soft_x86_armed_kick_before_entry_retires_nothing() {
    let exit_code: &[u8] = &[
        0x31, 0xff, // xor edi, edi
        0xb8, 231, 0, 0, 0, // mov eax, 231 (exit_group)
        0x0f, 0x05, // syscall
        0x0f, 0x0b, // ud2
    ];
    let dispatcher = SyscallDispatcher::default();
    let root = dispatcher.capture_one_task_context().expect("issued root");
    let carrier = boot_initial_mm(&static_elf(exit_code), &dispatcher, &root).expect("initial MM");
    let (root_state, factory) = carrier
        .into_worker_parts()
        .expect("worker hand-off")
        .into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let mut lease = factory.claim(0).expect("root lease");
    let task = root_state.binding().task();
    let loaded = root_state.hardware_image();
    lease.cpu_mut().load(root_state).expect("load root");
    let kick = SoftKick::default();
    let armed = lease.arm_loaded_kick(task, &kick).expect("arm loaded kick");
    let remote = kick.clone();
    std::thread::spawn(move || remote.kick())
        .join()
        .expect("kicker thread");
    let exit = lease
        .cpu_mut()
        .run_loaded(task, &armed)
        .expect("run_loaded")
        .exit;
    drop(armed);
    let saved = lease
        .cpu_mut()
        .save_and_detach(task)
        .expect("detach after kick")
        .hardware_image();
    assert_eq!(exit, CarrierRunExit::Kick);
    assert_eq!(
        (saved.rip, saved.rsp, saved.gprs, saved.cr3),
        (loaded.rip, loaded.rsp, loaded.gprs, loaded.cr3),
        "no guest instruction may retire after an armed kick"
    );
}
